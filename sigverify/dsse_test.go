// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package sigverify

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// TestPAEMatchesSpecVector pins the DSSE v1 protocol example.
func TestPAEMatchesSpecVector(t *testing.T) {
	t.Parallel()
	got := PAE("http://example.com/HelloWorld", []byte("hello world"))
	want := "DSSEv1 29 http://example.com/HelloWorld 11 hello world"
	if string(got) != want {
		t.Fatalf("PAE() = %q, want %q", got, want)
	}
}

func TestUnwrapBareStatementIsNotSigned(t *testing.T) {
	t.Parallel()
	if _, err := Unwrap(testStatement); !errors.Is(err, ErrNotSigned) {
		t.Fatalf("Unwrap(statement) error = %v, want ErrNotSigned", err)
	}
	if _, err := Unwrap([]byte("not json")); !errors.Is(err, ErrNotSigned) {
		t.Fatalf("Unwrap(garbage) error = %v, want ErrNotSigned", err)
	}
}

func TestUnwrapEnvelopeDecodesPayloadAndSignatures(t *testing.T) {
	t.Parallel()
	raw := mustJSON(t, envelopeMap(testStatement, []byte("sig-bytes")))
	signed := mustUnwrap(t, raw)
	if signed.Bundle != nil {
		t.Fatal("bare envelope decoded with a bundle")
	}
	if !bytes.Equal(signed.Envelope.Payload, testStatement) {
		t.Fatalf("payload = %q", signed.Envelope.Payload)
	}
	if signed.Envelope.PayloadType != InTotoPayloadType {
		t.Fatalf("payloadType = %q", signed.Envelope.PayloadType)
	}
	if len(signed.Envelope.Signatures) != 1 || string(signed.Envelope.Signatures[0].Sig) != "sig-bytes" {
		t.Fatalf("signatures = %+v", signed.Envelope.Signatures)
	}
}

func TestUnwrapRejectsMalformedEnvelopes(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"bad payload base64":   `{"payloadType":"x","payload":"%%%","signatures":[]}`,
		"bad sig base64":       `{"payloadType":"x","payload":"e30=","signatures":[{"sig":"%%%"}]}`,
		"blank payload type":   `{"payloadType":"  ","payload":"e30=","signatures":[]}`,
		"message signature":    `{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","messageSignature":{}}`,
		"bundle bad mediatype": `{"mediaType":"text/plain","dsseEnvelope":{"payloadType":"x","payload":"e30="}}`,
		"bundle bad cert":      `{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","verificationMaterial":{"certificate":{"rawBytes":"AAAA"}},"dsseEnvelope":{"payloadType":"x","payload":"e30="}}`,
		"bundle bad logIndex":  `{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","verificationMaterial":{"tlogEntries":[{"logIndex":"x"}]},"dsseEnvelope":{"payloadType":"x","payload":"e30="}}`,
		"bundle no logIndex":   `{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","verificationMaterial":{"tlogEntries":[{}]},"dsseEnvelope":{"payloadType":"x","payload":"e30="}}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := Unwrap([]byte(raw))
			if err == nil || errors.Is(err, ErrNotSigned) {
				t.Fatalf("Unwrap() error = %v, want a malformed-envelope error", err)
			}
		})
	}
}

func TestUnwrapBundleAcceptsNumericAndStringIntegers(t *testing.T) {
	t.Parallel()
	raw := `{"mediaType":"application/vnd.dev.sigstore.bundle+json;version=0.1","verificationMaterial":{` +
		`"tlogEntries":[{"logIndex":7,"integratedTime":"1700000000","logId":{"keyId":"AQI="}}]},` +
		`"dsseEnvelope":{"payloadType":"x","payload":"e30=","signatures":[{"sig":"AQ=="}]}}`
	signed := mustUnwrap(t, []byte(raw))
	entry := signed.Bundle.TlogEntries[0]
	if entry.LogIndex != 7 || entry.IntegratedTime != 1700000000 || len(entry.LogID) != 2 {
		t.Fatalf("entry = %+v", entry)
	}
}

func TestParsePublicKeysRejectsWrongBlocks(t *testing.T) {
	t.Parallel()
	if _, err := ParsePublicKeys([]byte("no pem here")); err == nil {
		t.Fatal("ParsePublicKeys(no pem) error = nil")
	}
	pki := newTestPKI(t)
	if _, err := ParsePublicKeys(certPEM(pki.root)); err == nil || !strings.Contains(err.Error(), "CERTIFICATE") {
		t.Fatalf("ParsePublicKeys(cert) error = %v", err)
	}
}
