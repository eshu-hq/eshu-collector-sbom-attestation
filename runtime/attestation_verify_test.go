// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package runtime

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"testing"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/document"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/sigverify"
	"github.com/eshu-hq/eshu-sdk/factschema"
)

var verifyStatement = []byte(`{
	"_type": "https://in-toto.io/Statement/v1",
	"subject": [{"name": "app", "digest": {"sha256": "1111111111111111111111111111111111111111111111111111111111111111"}}],
	"predicateType": "https://slsa.dev/provenance/v1",
	"predicate": {"runDetails": {"builder": {"id": "https://example.test/builder"}}}
}`)

func signedEnvelope(t *testing.T, key *ecdsa.PrivateKey, payload []byte) []byte {
	t.Helper()
	pae := sigverify.PAE(sigverify.InTotoPayloadType, payload)
	sum := sha256.Sum256(pae)
	sig, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatalf("SignASN1() error = %v", err)
	}
	raw, err := json.Marshal(map[string]any{
		"payloadType": sigverify.InTotoPayloadType,
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"signatures":  []any{map[string]any{"keyid": "", "sig": base64.StdEncoding.EncodeToString(sig)}},
	})
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	return raw
}

func keyOnlyPolicy(t *testing.T, key *ecdsa.PrivateKey) *sigverify.Policy {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey() error = %v", err)
	}
	keys, err := sigverify.ParsePublicKeys(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	if err != nil {
		t.Fatalf("ParsePublicKeys() error = %v", err)
	}
	return &sigverify.Policy{Name: "release-key", PublicKeys: keys}
}

func newTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	return key
}

// TestDSSEEnvelopeStatementIsUnwrappedAndVerified proves a DSSE-wrapped
// statement is parsed from its payload (not reported malformed) and that the
// verification fact carries the real cryptographic outcome.
func TestDSSEEnvelopeStatementIsUnwrappedAndVerified(t *testing.T) {
	t.Parallel()
	key := newTestKey(t)
	target := baseSLSATarget()
	target.Verification = keyOnlyPolicy(t, key)
	collected := collectAttestation(t, target, signedEnvelope(t, key, verifyStatement))

	statement := requireFactKind(t, collected, document.AttestationStatementFactKind)
	if got := payloadString(statement.Payload, "parse_status"); got != "parsed" {
		t.Fatalf("parse_status = %q, want parsed", got)
	}
	if got := payloadString(statement.Payload, "predicate_type"); got != "https://slsa.dev/provenance/v1" {
		t.Fatalf("predicate_type = %q", got)
	}
	if got, want := payloadString(statement.Payload, "statement_digest"), documentDigest(verifyStatement); got != want {
		t.Fatalf("statement_digest = %q, want the payload digest %q", got, want)
	}
	if got := payloadString(statement.Payload, "verification_status"); got != "" {
		t.Fatalf("statement verification_status = %q, want blank: the verification fact carries the outcome", got)
	}
	requireFactKind(t, collected, document.AttestationSLSAProvenanceFactKind)

	verification := requireFactKind(t, collected, document.AttestationSignatureVerificationFactKind)
	if got := payloadString(verification.Payload, "verification_result"); got != "passed" {
		t.Fatalf("verification_result = %q, want passed", got)
	}
	if got := payloadString(verification.Payload, "verification_policy"); got != "release-key" {
		t.Fatalf("verification_policy = %q", got)
	}
	if got, ok := verification.Payload["dsse_envelope_verified"].(bool); !ok || !got {
		t.Fatalf("dsse_envelope_verified = %v, want true", verification.Payload["dsse_envelope_verified"])
	}
	if got := payloadString(verification.Payload, "verifier_identity"); got != sigverify.KeyFingerprint(&key.PublicKey) {
		t.Fatalf("verifier_identity = %q", got)
	}
	if got := payloadString(verification.Payload, "statement_id"); got != payloadString(statement.Payload, "statement_id") {
		t.Fatalf("verification statement_id = %q, want the statement's", got)
	}
	decoded, err := factschema.DecodeAttestationSignatureVerification(factschema.Envelope{
		FactKind:      verification.FactKind,
		SchemaVersion: verification.SchemaVersion,
		Payload:       verification.Payload,
	})
	if err != nil {
		t.Fatalf("DecodeAttestationSignatureVerification() error = %v", err)
	}
	if decoded.DSSEEnvelopeVerified == nil || !*decoded.DSSEEnvelopeVerified ||
		decoded.VerifierIdentity == nil || *decoded.VerifierIdentity != sigverify.KeyFingerprint(&key.PublicKey) {
		t.Fatalf("decoded verification = %+v, want the verified envelope and key fingerprint", decoded)
	}
	if decoded.RekorLogIndex != nil || decoded.TransparencyLogVerified != nil {
		t.Fatalf("decoded rekor fields = %v %v, want nil without a transparency log entry", decoded.RekorLogIndex, decoded.TransparencyLogVerified)
	}
}

func TestDSSEVerificationOutcomes(t *testing.T) {
	t.Parallel()
	key := newTestKey(t)
	other := newTestKey(t)
	signed := signedEnvelope(t, key, verifyStatement)
	tampered := signedEnvelope(t, key, verifyStatement)
	var env map[string]any
	if err := json.Unmarshal(tampered, &env); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	env["payload"] = base64.StdEncoding.EncodeToString(bytes.Replace(verifyStatement, []byte(`"app"`), []byte(`"evil"`), 1))
	tampered, _ = json.Marshal(env)

	cases := map[string]struct {
		raw         []byte
		policy      *sigverify.Policy
		wantResult  string
		wantEnvelop any
	}{
		"wrong key":         {signed, keyOnlyPolicy(t, other), "failed", false},
		"tampered payload":  {tampered, keyOnlyPolicy(t, key), "failed", false},
		"no policy":         {signed, nil, "unverified", nil},
		"unsigned + policy": {verifyStatement, keyOnlyPolicy(t, key), "failed", false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			target := baseSLSATarget()
			target.Verification = tc.policy
			collected := collectAttestation(t, target, tc.raw)
			verification := requireFactKind(t, collected, document.AttestationSignatureVerificationFactKind)
			if got := payloadString(verification.Payload, "verification_result"); got != tc.wantResult {
				t.Fatalf("verification_result = %q, want %q", got, tc.wantResult)
			}
			if got := verification.Payload["dsse_envelope_verified"]; got != tc.wantEnvelop {
				t.Fatalf("dsse_envelope_verified = %v, want %v", got, tc.wantEnvelop)
			}
			if got := payloadString(verification.Payload, "verifier_identity"); got != "" {
				t.Fatalf("verifier_identity = %q on a non-passing result", got)
			}
		})
	}
}

// TestUnsignedStatementWithoutPolicyEmitsNoVerificationFact proves nothing
// is claimed about a bare statement when no policy asks for a signature.
func TestUnsignedStatementWithoutPolicyEmitsNoVerificationFact(t *testing.T) {
	t.Parallel()
	collected := collectAttestation(t, baseSLSATarget(), verifyStatement)
	if fact := optionalFactKind(collected, document.AttestationSignatureVerificationFactKind); fact.FactID != "" {
		t.Fatalf("unexpected verification fact: %+v", fact.Payload)
	}
	statement := requireFactKind(t, collected, document.AttestationStatementFactKind)
	if got := payloadString(statement.Payload, "verification_status"); got != "" {
		t.Fatalf("verification_status = %q, want blank", got)
	}
}

func TestMalformedEnvelopeIsReportedMalformed(t *testing.T) {
	t.Parallel()
	raw := []byte(`{"payloadType":"application/vnd.in-toto+json","payload":"%%%","signatures":[]}`)
	collected := collectAttestation(t, baseSLSATarget(), raw)
	statement := requireFactKind(t, collected, document.AttestationStatementFactKind)
	if got := payloadString(statement.Payload, "parse_status"); got != "malformed" {
		t.Fatalf("parse_status = %q, want malformed", got)
	}
	requireFactKind(t, collected, document.SBOMWarningFactKind)
}

func TestTargetValidateRejectsPolicyOnSBOMTargets(t *testing.T) {
	t.Parallel()
	target := validConfiguredTarget()
	target.Verification = keyOnlyPolicy(t, newTestKey(t))
	if _, err := target.validate(); err == nil {
		t.Fatal("validate(sbom + policy) error = nil")
	}
}
