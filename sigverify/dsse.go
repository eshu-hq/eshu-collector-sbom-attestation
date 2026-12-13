// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package sigverify

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// InTotoPayloadType is the DSSE payload type of an in-toto statement.
const InTotoPayloadType = "application/vnd.in-toto+json"

// ErrNotSigned reports a document that is neither a DSSE envelope nor a
// Sigstore bundle: a bare statement with no signature to verify.
var ErrNotSigned = errors.New("document is not a DSSE envelope or Sigstore bundle")

// Envelope is a decoded DSSE envelope. Payload holds the decoded statement
// bytes; Signatures hold decoded signature bytes.
type Envelope struct {
	PayloadType string
	Payload     []byte
	Signatures  []Signature
}

// Signature is one decoded DSSE signature.
type Signature struct {
	KeyID string
	Sig   []byte
}

// Signed is a DSSE envelope together with the Sigstore bundle verification
// material that accompanied it, if any.
type Signed struct {
	Envelope Envelope
	// Bundle is nil for a bare DSSE envelope.
	Bundle *Bundle
}

type rawEnvelope struct {
	PayloadType *string        `json:"payloadType"`
	Payload     *string        `json:"payload"`
	Signatures  []rawSignature `json:"signatures"`
}

type rawSignature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// Unwrap detects a DSSE envelope or Sigstore bundle in raw and decodes it.
// It returns ErrNotSigned (wrapped) for anything else so callers can fall
// back to parsing raw as a bare statement. A document that is shaped like an
// envelope or bundle but malformed returns a different error.
func Unwrap(raw []byte) (Signed, error) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return Signed{}, fmt.Errorf("%w: %v", ErrNotSigned, err)
	}
	if _, ok := probe["dsseEnvelope"]; ok {
		bundle, err := decodeBundle(raw)
		if err != nil {
			return Signed{}, err
		}
		return Signed{Envelope: bundle.envelope, Bundle: &bundle}, nil
	}
	if _, ok := probe["messageSignature"]; ok {
		return Signed{}, fmt.Errorf("sigstore bundle carries a message signature, not a DSSE envelope")
	}
	_, hasPayload := probe["payload"]
	_, hasType := probe["payloadType"]
	if !hasPayload || !hasType {
		return Signed{}, ErrNotSigned
	}
	envelope, err := decodeEnvelope(raw)
	if err != nil {
		return Signed{}, err
	}
	return Signed{Envelope: envelope}, nil
}

func decodeEnvelope(raw []byte) (Envelope, error) {
	var env rawEnvelope
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&env); err != nil {
		return Envelope{}, fmt.Errorf("decode dsse envelope: %w", err)
	}
	return env.decode()
}

func (env rawEnvelope) decode() (Envelope, error) {
	if env.PayloadType == nil || strings.TrimSpace(*env.PayloadType) == "" {
		return Envelope{}, fmt.Errorf("dsse envelope missing payloadType")
	}
	if env.Payload == nil {
		return Envelope{}, fmt.Errorf("dsse envelope missing payload")
	}
	payload, err := decodeBase64(*env.Payload)
	if err != nil {
		return Envelope{}, fmt.Errorf("dsse envelope payload is not base64: %w", err)
	}
	out := Envelope{PayloadType: strings.TrimSpace(*env.PayloadType), Payload: payload}
	for i, sig := range env.Signatures {
		decoded, err := decodeBase64(sig.Sig)
		if err != nil || len(decoded) == 0 {
			return Envelope{}, fmt.Errorf("dsse envelope signatures[%d].sig is not base64", i)
		}
		out.Signatures = append(out.Signatures, Signature{KeyID: sig.KeyID, Sig: decoded})
	}
	return out, nil
}

// PAE returns the DSSE v1 pre-authentication encoding of payloadType and
// payload: "DSSEv1 <len(type)> <type> <len(body)> <body>", lengths in ASCII
// decimal bytes. This is the exact byte string a DSSE signature covers.
func PAE(payloadType string, payload []byte) []byte {
	var buf bytes.Buffer
	buf.WriteString("DSSEv1 ")
	buf.WriteString(strconv.Itoa(len(payloadType)))
	buf.WriteByte(' ')
	buf.WriteString(payloadType)
	buf.WriteByte(' ')
	buf.WriteString(strconv.Itoa(len(payload)))
	buf.WriteByte(' ')
	buf.Write(payload)
	return buf.Bytes()
}

// decodeBase64 accepts standard and URL-safe alphabets, padded or not, as
// the DSSE specification allows either.
func decodeBase64(value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	var lastErr error
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
	} {
		decoded, err := enc.DecodeString(value)
		if err == nil {
			return decoded, nil
		}
		lastErr = err
	}
	return nil, lastErr
}
