// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package sigverify

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// intotoEntry builds an intoto v0.0.2 tlog entry: the DSSE sig is stored
// base64-encoded a second time and the verifier is a PEM public key.
func intotoEntry(t *testing.T, pki testPKI, payload, sig, verifierPEM []byte, integrated int64) map[string]any {
	t.Helper()
	sum := sha256.Sum256(payload)
	body := mustJSON(t, map[string]any{
		"apiVersion": "0.0.2", "kind": "intoto",
		"spec": map[string]any{"content": map[string]any{
			"envelope": map[string]any{
				"payloadType": InTotoPayloadType,
				"signatures":  []any{map[string]any{"sig": b64([]byte(b64(sig))), "publicKey": b64(verifierPEM)}},
			},
			"payloadHash": map[string]any{"algorithm": "sha256", "value": hex.EncodeToString(sum[:])},
		}},
	})
	return signedEntry(t, pki, "intoto", body, integrated)
}

func signedEntry(t *testing.T, pki testPKI, kind string, body []byte, integrated int64) map[string]any {
	t.Helper()
	entry := TlogEntry{LogIndex: 9, LogID: pki.logID, IntegratedTime: integrated, CanonicalizedBodyB64: b64(body)}
	canonical, err := canonicalSETPayload(entry)
	if err != nil {
		t.Fatalf("canonicalSETPayload() error = %v", err)
	}
	set, err := ecdsa.SignASN1(rand.Reader, pki.rekorKey, ecdsaDigest(pki.rekorKey.Curve, canonical))
	if err != nil {
		t.Fatalf("SignASN1() error = %v", err)
	}
	return map[string]any{
		"logIndex": "9", "logId": map[string]any{"keyId": b64(pki.logID)},
		"kindVersion":       map[string]any{"kind": kind, "version": "0.0.2"},
		"integratedTime":    strconv.FormatInt(integrated, 10),
		"inclusionPromise":  map[string]any{"signedEntryTimestamp": b64(set)},
		"canonicalizedBody": b64(body),
	}
}

func TestVerifyKeyModeAcceptsIntotoLogEntry(t *testing.T) {
	t.Parallel()
	pki := newTestPKI(t)
	key := mustECKey(t, elliptic.P256())
	sig := signPAE(t, key, testStatement)
	integrated := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC).Unix()
	policy := keyPolicy(t, key.Public())
	policy.TrustedRoot = pki.trustedRoot(t)
	policy.RequireTransparencyLog = true

	good := intotoEntry(t, pki, testStatement, sig, publicKeyPEM(t, key.Public()), integrated)
	result := Verify(mustUnwrap(t, bundleJSON(t, nil, envelopeMap(testStatement, sig), good)), policy)
	if result.Status != StatusPassed || !*result.TransparencyLogVerified {
		t.Fatalf("Verify(intoto entry) = %+v", result)
	}

	otherKey := mustECKey(t, elliptic.P256())
	wrongVerifier := intotoEntry(t, pki, testStatement, sig, publicKeyPEM(t, otherKey.Public()), integrated)
	unknownKind := signedEntry(t, pki, "rekord", mustJSON(t, map[string]any{"kind": "rekord", "spec": map[string]any{}}), integrated)
	notPEM := intotoEntry(t, pki, testStatement, sig, []byte("not pem"), integrated)
	for name, entry := range map[string]map[string]any{"wrong verifier": wrongVerifier, "unknown kind": unknownKind, "verifier not pem": notPEM} {
		result := Verify(mustUnwrap(t, bundleJSON(t, nil, envelopeMap(testStatement, sig), entry)), policy)
		if result.Status != StatusFailed || *result.TransparencyLogVerified {
			t.Fatalf("%s: Verify() = %+v, want failed tlog", name, result)
		}
	}
}

// TestVerifyKeylessAcceptsV01ChainAndLegacyIssuer covers bundles that carry
// the chain in x509CertificateChain (v0.1/v0.2) and leaves with only the
// deprecated raw-string issuer extension.
func TestVerifyKeylessAcceptsV01ChainAndLegacyIssuer(t *testing.T) {
	t.Parallel()
	f := newKeylessFixture(t)
	key := mustECKey(t, elliptic.P256())
	uri, err := url.Parse(testIdentity)
	if err != nil {
		t.Fatalf("url.Parse() error = %v", err)
	}
	leaf := mustCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(77), NotBefore: f.signed, NotAfter: f.signed.Add(10 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		URIs:            []*url.URL{uri},
		ExtraExtensions: []pkix.Extension{{Id: oidIssuerV1, Value: []byte(testIssuer)}},
	}, f.pki.intermediate, &key.PublicKey, f.pki.intermediateKey)
	sig := signPAE(t, key, testStatement)
	entry := rekorEntry(t, f.pki.rekorKey, f.pki.logID, testStatement, sig, certPEM(leaf), f.signed.Add(time.Minute).Unix())
	raw := mustJSON(t, map[string]any{
		"mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.1",
		"verificationMaterial": map[string]any{
			"x509CertificateChain": map[string]any{"certificates": []any{
				map[string]any{"rawBytes": b64(leaf.Raw)}, map[string]any{"rawBytes": b64(f.pki.intermediate.Raw)},
			}},
			"tlogEntries": []any{entry},
		},
		"dsseEnvelope": envelopeMap(testStatement, sig),
	})
	// Trust only the root: the bundle's intermediate must complete the path.
	rootOnly := *f.policy.TrustedRoot
	rootOnly.CertificateAuthorities = []CertificateAuthority{{Roots: f.policy.TrustedRoot.CertificateAuthorities[0].Roots}}
	policy := *f.policy
	policy.TrustedRoot = &rootOnly
	result := Verify(mustUnwrap(t, raw), &policy)
	if result.Status != StatusPassed || result.Issuer != testIssuer {
		t.Fatalf("Verify(v0.1 chain, legacy issuer) = %+v", result)
	}
}

func TestParsePublicKeysRejectsWeakRSA(t *testing.T) {
	t.Parallel()
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("rsa.GenerateKey() error = %v", err)
	}
	if _, err := ParsePublicKeys(publicKeyPEM(t, &weak.PublicKey)); err == nil || !strings.Contains(err.Error(), "2048") {
		t.Fatalf("ParsePublicKeys(rsa-1024) error = %v", err)
	}
}

func TestPolicyNameCombinesModes(t *testing.T) {
	t.Parallel()
	pki := newTestPKI(t)
	policy := &Policy{PublicKeys: keyPolicy(t, mustECKey(t, elliptic.P256()).Public()).PublicKeys, TrustedRoot: pki.trustedRoot(t)}
	if got := policy.PolicyName(); got != ModeCosignKey+"+"+ModeSigstoreKeyless {
		t.Fatalf("PolicyName() = %q", got)
	}
	var nilPolicy *Policy
	if nilPolicy.PolicyName() != "" || nilPolicy.Configured() {
		t.Fatal("nil policy reports a name or configuration")
	}
}
