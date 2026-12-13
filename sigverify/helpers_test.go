// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package sigverify

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/url"
	"strconv"
	"testing"
	"time"
)

// Test PKI: a Fulcio-shaped root -> intermediate -> leaf chain plus a Rekor
// log key, all generated per test so nothing secret is checked in.

const (
	testIssuer   = "https://token.actions.githubusercontent.com"
	testIdentity = "https://github.com/example-org/example-repo/.github/workflows/release.yml@refs/heads/main"
)

var testStatement = []byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"app","digest":{"sha256":"` +
	"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + `"}}],"predicateType":"https://slsa.dev/provenance/v1","predicate":{}}`)

type testPKI struct {
	root, intermediate       *x509.Certificate
	rootKey, intermediateKey *ecdsa.PrivateKey
	rekorKey                 *ecdsa.PrivateKey
	logID                    []byte
}

func mustECKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	return key
}

func mustCert(t *testing.T, tmpl, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatalf("CreateCertificate() error = %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate() error = %v", err)
	}
	return cert
}

func newTestPKI(t *testing.T) testPKI {
	t.Helper()
	start := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	end := time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC)
	rootKey := mustECKey(t, elliptic.P384())
	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-fulcio-root"},
		NotBefore: start, NotAfter: end, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	root := mustCert(t, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	intKey := mustECKey(t, elliptic.P384())
	intTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "test-fulcio-intermediate"},
		NotBefore: start, NotAfter: end, IsCA: true, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	intermediate := mustCert(t, intTmpl, root, &intKey.PublicKey, rootKey)
	rekorKey := mustECKey(t, elliptic.P256())
	der, err := x509.MarshalPKIXPublicKey(&rekorKey.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey() error = %v", err)
	}
	sum := sha256.Sum256(der)
	return testPKI{
		root: root, intermediate: intermediate, rootKey: rootKey, intermediateKey: intKey,
		rekorKey: rekorKey, logID: sum[:],
	}
}

// leaf issues a Fulcio-shaped signing certificate valid for ten minutes
// from notBefore, with the v2 issuer extension.
func (p testPKI) leaf(t *testing.T, san, issuer string, notBefore time.Time) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key := mustECKey(t, elliptic.P256())
	issuerDER, err := asn1.MarshalWithParams(issuer, "utf8")
	if err != nil {
		t.Fatalf("asn1.Marshal() error = %v", err)
	}
	uri, err := url.Parse(san)
	if err != nil {
		t.Fatalf("url.Parse() error = %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: notBefore, NotAfter: notBefore.Add(10 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		URIs:            []*url.URL{uri},
		ExtraExtensions: []pkix.Extension{{Id: oidIssuerV2, Value: issuerDER}},
	}
	return mustCert(t, tmpl, p.intermediate, &key.PublicKey, p.intermediateKey), key
}

// leafWithoutIssuer issues a signing certificate with no issuer extension.
func (p testPKI) leafWithoutIssuer(t *testing.T, notBefore time.Time) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key := mustECKey(t, elliptic.P256())
	uri, err := url.Parse(testIdentity)
	if err != nil {
		t.Fatalf("url.Parse() error = %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: notBefore, NotAfter: notBefore.Add(10 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		URIs: []*url.URL{uri},
	}
	return mustCert(t, tmpl, p.intermediate, &key.PublicKey, p.intermediateKey), key
}

func (p testPKI) trustedRootJSON(t *testing.T) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&p.rekorKey.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey() error = %v", err)
	}
	doc := map[string]any{
		"mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
		"tlogs": []any{map[string]any{
			"baseUrl": "https://rekor.example.test", "hashAlgorithm": "SHA2_256",
			"publicKey": map[string]any{"rawBytes": b64(der), "validFor": map[string]any{"start": "2020-01-01T00:00:00Z"}},
			"logId":     map[string]any{"keyId": b64(p.logID)},
		}},
		"certificateAuthorities": []any{map[string]any{
			"certChain": map[string]any{"certificates": []any{
				map[string]any{"rawBytes": b64(p.intermediate.Raw)},
				map[string]any{"rawBytes": b64(p.root.Raw)},
			}},
			"validFor": map[string]any{"start": "2020-01-01T00:00:00Z"},
		}},
	}
	return mustJSON(t, doc)
}

func (p testPKI) trustedRoot(t *testing.T) *TrustedRoot {
	t.Helper()
	root, err := ParseTrustedRoot(p.trustedRootJSON(t))
	if err != nil {
		t.Fatalf("ParseTrustedRoot() error = %v", err)
	}
	return root
}

// signPAE signs the DSSE PAE of an in-toto payload with key.
func signPAE(t *testing.T, key crypto.Signer, payload []byte) []byte {
	t.Helper()
	pae := PAE(InTotoPayloadType, payload)
	var (
		sig []byte
		err error
	)
	switch typed := key.(type) {
	case *ecdsa.PrivateKey:
		sig, err = ecdsa.SignASN1(rand.Reader, typed, ecdsaDigest(typed.Curve, pae))
	case ed25519.PrivateKey:
		sig = ed25519.Sign(typed, pae)
	case *rsa.PrivateKey:
		sum := sha256.Sum256(pae)
		sig, err = rsa.SignPKCS1v15(rand.Reader, typed, crypto.SHA256, sum[:])
	default:
		t.Fatalf("unsupported signer %T", key)
	}
	if err != nil {
		t.Fatalf("sign error = %v", err)
	}
	return sig
}

func envelopeMap(payload []byte, sigs ...[]byte) map[string]any {
	list := make([]any, 0, len(sigs))
	for _, sig := range sigs {
		list = append(list, map[string]any{"keyid": "", "sig": b64(sig)})
	}
	return map[string]any{"payloadType": InTotoPayloadType, "payload": b64(payload), "signatures": list}
}

// rekorEntry builds a dsse v0.0.1 tlog entry for payload and sig, signed by
// logKey with the given log identity.
func rekorEntry(t *testing.T, logKey *ecdsa.PrivateKey, logID, payload, sig []byte, verifierPEM []byte, integrated int64) map[string]any {
	t.Helper()
	sum := sha256.Sum256(payload)
	body := mustJSON(t, map[string]any{
		"apiVersion": "0.0.1", "kind": "dsse",
		"spec": map[string]any{
			"payloadHash": map[string]any{"algorithm": "sha256", "value": hex.EncodeToString(sum[:])},
			"signatures":  []any{map[string]any{"signature": b64(sig), "verifier": b64(verifierPEM)}},
		},
	})
	entry := TlogEntry{LogIndex: 4242, LogID: logID, IntegratedTime: integrated, CanonicalizedBodyB64: b64(body)}
	canonical, err := canonicalSETPayload(entry)
	if err != nil {
		t.Fatalf("canonicalSETPayload() error = %v", err)
	}
	set, err := ecdsa.SignASN1(rand.Reader, logKey, ecdsaDigest(logKey.Curve, canonical))
	if err != nil {
		t.Fatalf("SignASN1() error = %v", err)
	}
	return map[string]any{
		"logIndex": "4242", "logId": map[string]any{"keyId": b64(logID)},
		"kindVersion":       map[string]any{"kind": "dsse", "version": "0.0.1"},
		"integratedTime":    strconv.FormatInt(integrated, 10),
		"inclusionPromise":  map[string]any{"signedEntryTimestamp": b64(set)},
		"canonicalizedBody": b64(body),
	}
}

func bundleJSON(t *testing.T, cert *x509.Certificate, envelope map[string]any, entries ...map[string]any) []byte {
	t.Helper()
	material := map[string]any{"tlogEntries": anySlice(entries)}
	if cert != nil {
		material["certificate"] = map[string]any{"rawBytes": b64(cert.Raw)}
	} else {
		material["publicKey"] = map[string]any{"hint": "key"}
	}
	return mustJSON(t, map[string]any{
		"mediaType":            "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": material,
		"dsseEnvelope":         envelope,
	})
}

func anySlice(entries []map[string]any) []any {
	out := make([]any, 0, len(entries))
	for _, entry := range entries {
		out = append(out, entry)
	}
	return out
}

func certPEM(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func publicKeyPEM(t *testing.T, key crypto.PublicKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey() error = %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func mustUnwrap(t *testing.T, raw []byte) Signed {
	t.Helper()
	signed, err := Unwrap(raw)
	if err != nil {
		t.Fatalf("Unwrap() error = %v", err)
	}
	return signed
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	return raw
}

func b64(raw []byte) string { return base64.StdEncoding.EncodeToString(raw) }
