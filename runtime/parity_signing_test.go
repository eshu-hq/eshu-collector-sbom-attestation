// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package runtime

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"testing"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/sigverify"
)

// parity8865SignedEnvelope wraps payload in a DSSE envelope signed by an
// Ed25519 key derived from a fixed, public test seed, and returns the key
// policy that verifies it. Ed25519 signatures are deterministic, so the
// envelope and every emitted payload byte stay reproducible for the parity
// fixture. The seed is test data, not a secret.
func parity8865SignedEnvelope(t *testing.T, payload []byte) ([]byte, *sigverify.Policy) {
	t.Helper()
	seed := sha256.Sum256([]byte("eshu sbom-attestation parity 8865 test seed"))
	key := ed25519.NewKeyFromSeed(seed[:])
	sig := ed25519.Sign(key, sigverify.PAE(sigverify.InTotoPayloadType, payload))
	raw, err := json.Marshal(map[string]any{
		"payloadType": sigverify.InTotoPayloadType,
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"signatures":  []any{map[string]any{"keyid": "", "sig": base64.StdEncoding.EncodeToString(sig)}},
	})
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey() error = %v", err)
	}
	keys, err := sigverify.ParsePublicKeys(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	if err != nil {
		t.Fatalf("ParsePublicKeys() error = %v", err)
	}
	return raw, &sigverify.Policy{PublicKeys: keys}
}
