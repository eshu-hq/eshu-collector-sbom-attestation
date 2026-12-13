// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package sigverify

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"
)

func keyPolicy(t *testing.T, pub crypto.PublicKey) *Policy {
	t.Helper()
	keys, err := ParsePublicKeys(publicKeyPEM(t, pub))
	if err != nil {
		t.Fatalf("ParsePublicKeys() error = %v", err)
	}
	return &Policy{PublicKeys: keys}
}

func TestVerifyKeyModeAcceptsEachKeyType(t *testing.T) {
	t.Parallel()
	ecP256 := mustECKey(t, elliptic.P256())
	ecP384 := mustECKey(t, elliptic.P384())
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey() error = %v", err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey() error = %v", err)
	}
	for name, key := range map[string]crypto.Signer{"ecdsa-p256": ecP256, "ecdsa-p384": ecP384, "ed25519": edKey, "rsa": rsaKey} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			raw := mustJSON(t, envelopeMap(testStatement, signPAE(t, key, testStatement)))
			result := Verify(mustUnwrap(t, raw), keyPolicy(t, key.Public()))
			if result.Status != StatusPassed {
				t.Fatalf("Verify() = %+v, want passed", result)
			}
			if result.EnvelopeVerified == nil || !*result.EnvelopeVerified {
				t.Fatalf("EnvelopeVerified = %v, want true", result.EnvelopeVerified)
			}
			if result.VerifierIdentity != KeyFingerprint(key.Public()) || result.Policy != ModeCosignKey {
				t.Fatalf("identity/policy = %q/%q", result.VerifierIdentity, result.Policy)
			}
			if result.TransparencyLogVerified != nil {
				t.Fatalf("TransparencyLogVerified = %v, want nil (not checked)", *result.TransparencyLogVerified)
			}
		})
	}
}

func TestVerifyKeyModeRejectsTamperedAndWrongKey(t *testing.T) {
	t.Parallel()
	key := mustECKey(t, elliptic.P256())
	other := mustECKey(t, elliptic.P256())
	sig := signPAE(t, key, testStatement)
	tampered := bytes.Replace(testStatement, []byte("app"), []byte("evil"), 1)

	cases := map[string]struct {
		raw    []byte
		policy *Policy
	}{
		"tampered payload": {mustJSON(t, envelopeMap(tampered, sig)), keyPolicy(t, key.Public())},
		"wrong key":        {mustJSON(t, envelopeMap(testStatement, sig)), keyPolicy(t, other.Public())},
		"no signatures":    {mustJSON(t, envelopeMap(testStatement)), keyPolicy(t, key.Public())},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			result := Verify(mustUnwrap(t, tc.raw), tc.policy)
			if result.Status != StatusFailed || result.Reason == "" {
				t.Fatalf("Verify() = %+v, want failed with reason", result)
			}
			if result.EnvelopeVerified == nil || *result.EnvelopeVerified {
				t.Fatalf("EnvelopeVerified = %v, want false", result.EnvelopeVerified)
			}
			if result.VerifierIdentity != "" {
				t.Fatalf("VerifierIdentity = %q on failure", result.VerifierIdentity)
			}
		})
	}
}

func TestVerifyWithoutPolicyIsUnverified(t *testing.T) {
	t.Parallel()
	key := mustECKey(t, elliptic.P256())
	raw := mustJSON(t, envelopeMap(testStatement, signPAE(t, key, testStatement)))
	for _, policy := range []*Policy{nil, {}} {
		result := Verify(mustUnwrap(t, raw), policy)
		if result.Status != StatusUnverified || result.EnvelopeVerified != nil {
			t.Fatalf("Verify(no policy) = %+v, want unverified with nil envelope flag", result)
		}
	}
}

func TestUnsignedStatement(t *testing.T) {
	t.Parallel()
	if _, ok := Unsigned(nil); ok {
		t.Fatal("Unsigned(nil) ok = true, want no fact")
	}
	key := mustECKey(t, elliptic.P256())
	result, ok := Unsigned(keyPolicy(t, key.Public()))
	if !ok || result.Status != StatusFailed || *result.EnvelopeVerified {
		t.Fatalf("Unsigned(policy) = %+v, %v; want failed", result, ok)
	}
}

func TestVerifyKeyModeChecksBundleTransparencyLog(t *testing.T) {
	t.Parallel()
	pki := newTestPKI(t)
	key := mustECKey(t, elliptic.P256())
	sig := signPAE(t, key, testStatement)
	integrated := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC).Unix()
	good := rekorEntry(t, pki.rekorKey, pki.logID, testStatement, sig, publicKeyPEM(t, key.Public()), integrated)
	untrustedLog := mustECKey(t, elliptic.P256())
	bad := rekorEntry(t, untrustedLog, pki.logID, testStatement, sig, publicKeyPEM(t, key.Public()), integrated)

	policy := keyPolicy(t, key.Public())
	policy.TrustedRoot = pki.trustedRoot(t)

	result := Verify(mustUnwrap(t, bundleJSON(t, nil, envelopeMap(testStatement, sig), good)), policy)
	if result.Status != StatusPassed || result.TransparencyLogVerified == nil || !*result.TransparencyLogVerified {
		t.Fatalf("Verify(good tlog) = %+v", result)
	}
	if result.RekorLogIndex == nil || *result.RekorLogIndex != 4242 || result.RekorLogID == "" ||
		result.RekorIntegratedTime != "2026-06-01T00:00:00Z" {
		t.Fatalf("rekor fields = %v %q %q", result.RekorLogIndex, result.RekorLogID, result.RekorIntegratedTime)
	}

	result = Verify(mustUnwrap(t, bundleJSON(t, nil, envelopeMap(testStatement, sig), bad)), policy)
	if result.Status != StatusPassed || result.TransparencyLogVerified == nil || *result.TransparencyLogVerified {
		t.Fatalf("Verify(bad SET, not required) = %+v, want passed with tlog false", result)
	}
	if result.RekorLogIndex != nil {
		t.Fatal("unverified tlog entry leaked rekor_log_index")
	}

	required := *policy
	required.RequireTransparencyLog = true
	result = Verify(mustUnwrap(t, bundleJSON(t, nil, envelopeMap(testStatement, sig), bad)), &required)
	if result.Status != StatusFailed {
		t.Fatalf("Verify(bad SET, required) = %+v, want failed", result)
	}
	result = Verify(mustUnwrap(t, mustJSON(t, envelopeMap(testStatement, sig))), &required)
	if result.Status != StatusFailed || result.TransparencyLogVerified == nil || *result.TransparencyLogVerified {
		t.Fatalf("Verify(no tlog, required) = %+v, want failed", result)
	}
}

func TestPolicyValidate(t *testing.T) {
	t.Parallel()
	pki := newTestPKI(t)
	root := pki.trustedRoot(t)
	noLogs := &TrustedRoot{CertificateAuthorities: root.CertificateAuthorities}
	cases := map[string]struct {
		policy  *Policy
		wantErr bool
	}{
		"nil":                     {nil, false},
		"keyless complete":        {&Policy{TrustedRoot: root, CertificateIdentity: testIdentity, CertificateOIDCIssuer: testIssuer}, false},
		"keyless no issuer":       {&Policy{TrustedRoot: root, CertificateIdentity: testIdentity}, true},
		"keyless no identity":     {&Policy{TrustedRoot: root, CertificateOIDCIssuer: testIssuer}, true},
		"keyless no logs":         {&Policy{TrustedRoot: noLogs, CertificateIdentity: testIdentity, CertificateOIDCIssuer: testIssuer}, true},
		"require tlog no root":    {&Policy{PublicKeys: []crypto.PublicKey{mustECKey(t, elliptic.P256()).Public()}, RequireTransparencyLog: true}, true},
		"identity without a root": {&Policy{CertificateIdentity: testIdentity}, true},
	}
	for name, tc := range cases {
		if err := tc.policy.Validate(); (err != nil) != tc.wantErr {
			t.Fatalf("%s: Validate() error = %v, wantErr %v", name, err, tc.wantErr)
		}
	}
}
