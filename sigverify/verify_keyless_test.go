// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package sigverify

import (
	"bytes"
	"crypto/elliptic"
	"strconv"
	"strings"
	"testing"
	"time"
)

type keylessFixture struct {
	pki    testPKI
	policy *Policy
	signed time.Time
}

func newKeylessFixture(t *testing.T) keylessFixture {
	t.Helper()
	pki := newTestPKI(t)
	return keylessFixture{
		pki:    pki,
		policy: &Policy{TrustedRoot: pki.trustedRoot(t), CertificateIdentity: testIdentity, CertificateOIDCIssuer: testIssuer},
		signed: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC),
	}
}

// bundle signs payload with a fresh leaf for san/issuer and logs it at
// integrated, returning the bundle JSON.
func (f keylessFixture) bundle(t *testing.T, san, issuer string, payload []byte, integrated time.Time) []byte {
	t.Helper()
	leaf, key := f.pki.leaf(t, san, issuer, f.signed)
	sig := signPAE(t, key, payload)
	entry := rekorEntry(t, f.pki.rekorKey, f.pki.logID, payload, sig, certPEM(leaf), integrated.Unix())
	return bundleJSON(t, leaf, envelopeMap(payload, sig), entry)
}

func TestVerifyKeylessPasses(t *testing.T) {
	t.Parallel()
	f := newKeylessFixture(t)
	raw := f.bundle(t, testIdentity, testIssuer, testStatement, f.signed.Add(time.Minute))
	result := Verify(mustUnwrap(t, raw), f.policy)
	if result.Status != StatusPassed {
		t.Fatalf("Verify() = %+v, want passed", result)
	}
	if result.VerifierIdentity != testIdentity || result.SubjectAlternativeName != testIdentity || result.Issuer != testIssuer {
		t.Fatalf("identity fields = %+v", result)
	}
	if result.Policy != ModeSigstoreKeyless || !*result.EnvelopeVerified || !*result.TransparencyLogVerified {
		t.Fatalf("result flags = %+v", result)
	}
	if result.RekorLogIndex == nil || *result.RekorLogIndex != 4242 || result.RekorIntegratedTime != "2026-06-01T12:01:00Z" {
		t.Fatalf("rekor fields = %+v", result)
	}

	regexpPolicy := *f.policy
	regexpPolicy.CertificateIdentity = ""
	re, err := CompileIdentityRegexp(`https://github\.com/example-org/.+`)
	if err != nil {
		t.Fatalf("CompileIdentityRegexp() error = %v", err)
	}
	regexpPolicy.CertificateIdentityRegexp = re
	if result := Verify(mustUnwrap(t, raw), &regexpPolicy); result.Status != StatusPassed {
		t.Fatalf("Verify(regexp) = %+v, want passed", result)
	}
}

func TestVerifyKeylessRejections(t *testing.T) {
	t.Parallel()
	f := newKeylessFixture(t)
	inWindow := f.signed.Add(time.Minute)
	tampered := bytes.Replace(testStatement, []byte("app"), []byte("evil"), 1)

	partialRE, err := CompileIdentityRegexp(`https://github\.com/example-org`)
	if err != nil {
		t.Fatalf("CompileIdentityRegexp() error = %v", err)
	}
	partialPolicy := *f.policy
	partialPolicy.CertificateIdentity = ""
	partialPolicy.CertificateIdentityRegexp = partialRE

	other := newTestPKI(t)
	untrustedPolicy := *f.policy
	untrustedPolicy.TrustedRoot = &TrustedRoot{
		CertificateAuthorities: other.trustedRoot(t).CertificateAuthorities,
		TransparencyLogs:       f.policy.TrustedRoot.TransparencyLogs,
	}
	untrustedLogPolicy := *f.policy
	untrustedLogPolicy.TrustedRoot = &TrustedRoot{
		CertificateAuthorities: f.policy.TrustedRoot.CertificateAuthorities,
		TransparencyLogs:       other.trustedRoot(t).TransparencyLogs,
	}

	// A bundle whose envelope payload was swapped after signing and logging.
	leaf, key := f.pki.leaf(t, testIdentity, testIssuer, f.signed)
	sig := signPAE(t, key, testStatement)
	entry := rekorEntry(t, f.pki.rekorKey, f.pki.logID, testStatement, sig, certPEM(leaf), inWindow.Unix())
	swapped := bundleJSON(t, leaf, envelopeMap(tampered, sig), entry)
	// A bundle whose log entry records a different payload hash.
	otherSig := signPAE(t, key, tampered)
	mismatched := bundleJSON(t, leaf, envelopeMap(testStatement, sig),
		rekorEntry(t, f.pki.rekorKey, f.pki.logID, tampered, otherSig, certPEM(leaf), inWindow.Unix()))
	noTlog := bundleJSON(t, leaf, envelopeMap(testStatement, sig))
	setTampered := bundleJSON(t, leaf, envelopeMap(testStatement, sig), withIntegratedTime(entry, inWindow.Unix()+1))

	cases := map[string]struct {
		raw        []byte
		policy     *Policy
		reasonPart string
	}{
		"tampered payload":      {swapped, f.policy, "does not verify with the signing certificate"},
		"wrong identity":        {f.bundle(t, "https://github.com/evil/repo/.github/workflows/x.yml@refs/heads/main", testIssuer, testStatement, inWindow), f.policy, "identity"},
		"wrong issuer":          {f.bundle(t, testIdentity, "https://accounts.example.test", testStatement, inWindow), f.policy, "issuer"},
		"partial regexp":        {f.bundle(t, testIdentity, testIssuer, testStatement, inWindow), &partialPolicy, "identity"},
		"untrusted root":        {f.bundle(t, testIdentity, testIssuer, testStatement, inWindow), &untrustedPolicy, "chain"},
		"untrusted log":         {f.bundle(t, testIdentity, testIssuer, testStatement, inWindow), &untrustedLogPolicy, "untrusted log"},
		"cert expired at log":   {f.bundle(t, testIdentity, testIssuer, testStatement, f.signed.Add(time.Hour)), f.policy, "chain"},
		"log payload mismatch":  {mismatched, f.policy, "payload hash"},
		"no transparency log":   {noTlog, f.policy, "no transparency log entry"},
		"tampered SET":          {setTampered, f.policy, "signed entry timestamp does not verify"},
		"no keyless root":       {f.bundle(t, testIdentity, testIssuer, testStatement, inWindow), keyPolicy(t, mustECKey(t, elliptic.P256()).Public()), "no Sigstore trusted root"},
		"leaf without issuer":   {leafWithoutIssuerBundle(t, f, inWindow), f.policy, "OIDC issuer extension"},
		"log records other sig": {otherSignatureBundle(t, f, inWindow), f.policy, "does not record this signature"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			result := Verify(mustUnwrap(t, tc.raw), tc.policy)
			if result.Status != StatusFailed {
				t.Fatalf("Verify() = %+v, want failed", result)
			}
			if !strings.Contains(result.Reason, tc.reasonPart) {
				t.Fatalf("reason = %q, want it to mention %q", result.Reason, tc.reasonPart)
			}
			if result.VerifierIdentity != "" {
				t.Fatalf("VerifierIdentity = %q on failure", result.VerifierIdentity)
			}
		})
	}
}

// withIntegratedTime changes the logged time without re-signing the SET.
func withIntegratedTime(entry map[string]any, integrated int64) map[string]any {
	out := map[string]any{}
	for k, v := range entry {
		out[k] = v
	}
	out["integratedTime"] = strconv.FormatInt(integrated, 10)
	return out
}

func leafWithoutIssuerBundle(t *testing.T, f keylessFixture, integrated time.Time) []byte {
	t.Helper()
	leaf, key := f.pki.leafWithoutIssuer(t, f.signed)
	sig := signPAE(t, key, testStatement)
	entry := rekorEntry(t, f.pki.rekorKey, f.pki.logID, testStatement, sig, certPEM(leaf), integrated.Unix())
	return bundleJSON(t, leaf, envelopeMap(testStatement, sig), entry)
}

// otherSignatureBundle logs a different signature over the same payload, so
// the SET and payload hash verify but the entry is not about this signature.
func otherSignatureBundle(t *testing.T, f keylessFixture, integrated time.Time) []byte {
	t.Helper()
	leaf, key := f.pki.leaf(t, testIdentity, testIssuer, f.signed)
	sig := signPAE(t, key, testStatement)
	loggedSig := signPAE(t, key, testStatement) // ECDSA is randomized: a distinct valid signature.
	entry := rekorEntry(t, f.pki.rekorKey, f.pki.logID, testStatement, loggedSig, certPEM(leaf), integrated.Unix())
	return bundleJSON(t, leaf, envelopeMap(testStatement, sig), entry)
}
