// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package sigverify

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

// setPayload is the Rekor signed entry timestamp payload. Field order is the
// RFC 8785 canonical (lexicographic) key order, so encoding/json with HTML
// escaping off produces the exact canonical bytes Rekor signed: every value
// is a base64 string, a hex string, or an integer, none of which canonical
// JSON re-encodes.
type setPayload struct {
	Body           string `json:"body"`
	IntegratedTime int64  `json:"integratedTime"`
	LogID          string `json:"logID"`
	LogIndex       int64  `json:"logIndex"`
}

// tlogCheck is the outcome of checking one Rekor entry.
type tlogCheck struct {
	entry    TlogEntry
	verified bool
	reason   string
}

// signer identifies who produced the verified DSSE signature, so a Rekor
// entry can be bound to it.
type signer struct {
	key  crypto.PublicKey
	leaf *x509.Certificate
	sig  []byte
}

// verifyTlog checks bundle entries against the trusted root and returns the
// first entry that verifies, or the last failure when none does. An entry
// verifies only when its log key is trusted at the integrated time, its SET
// signature verifies, and its body binds to payload and the signer.
func verifyTlog(root *TrustedRoot, entries []TlogEntry, payload []byte, who signer) (tlogCheck, bool) {
	if len(entries) == 0 {
		return tlogCheck{reason: "bundle carries no transparency log entry"}, false
	}
	var last tlogCheck
	for _, entry := range entries {
		check := tlogCheck{entry: entry}
		if err := verifyEntry(root, entry, payload, who); err != nil {
			check.reason = err.Error()
			last = check
			continue
		}
		check.verified = true
		return check, true
	}
	return last, false
}

func verifyEntry(root *TrustedRoot, entry TlogEntry, payload []byte, who signer) error {
	if len(entry.SignedEntryStamp) == 0 {
		return errors.New("transparency log entry has no signed entry timestamp")
	}
	if entry.CanonicalizedBodyB64 == "" {
		return errors.New("transparency log entry has no canonicalized body")
	}
	tlog, ok := root.tlogByID(entry.LogID)
	if !ok {
		return errors.New("transparency log entry names an untrusted log")
	}
	integrated := time.Unix(entry.IntegratedTime, 0).UTC()
	if !tlog.ValidFor.Contains(integrated) {
		return errors.New("transparency log key was not valid at the integrated time")
	}
	canonical, err := canonicalSETPayload(entry)
	if err != nil {
		return err
	}
	if !verifySignature(tlog.PublicKey, canonical, entry.SignedEntryStamp) {
		return errors.New("transparency log signed entry timestamp does not verify")
	}
	return bindBody(entry.CanonicalizedBody, payload, who)
}

func canonicalSETPayload(entry TlogEntry) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(setPayload{
		Body:           entry.CanonicalizedBodyB64,
		IntegratedTime: entry.IntegratedTime,
		LogID:          hex.EncodeToString(entry.LogID),
		LogIndex:       entry.LogIndex,
	}); err != nil {
		return nil, fmt.Errorf("encode signed entry timestamp payload: %w", err)
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

type rekorBody struct {
	Kind string          `json:"kind"`
	Spec json.RawMessage `json:"spec"`
}

type rekorHash struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"value"`
}

type dsseSpec struct {
	PayloadHash *rekorHash `json:"payloadHash"`
	Signatures  []struct {
		Signature string `json:"signature"`
		Verifier  string `json:"verifier"`
	} `json:"signatures"`
}

type intotoSpec struct {
	Content struct {
		Envelope struct {
			Signatures []struct {
				Sig       string `json:"sig"`
				PublicKey string `json:"publicKey"`
			} `json:"signatures"`
		} `json:"envelope"`
		PayloadHash *rekorHash `json:"payloadHash"`
	} `json:"content"`
}

// bindBody proves the logged entry is about this statement and signature:
// the logged payload hash must equal SHA-256(payload) and one logged
// (signature, verifier) pair must equal the verified signature and signer.
func bindBody(raw, payload []byte, who signer) error {
	var body rekorBody
	if err := json.Unmarshal(raw, &body); err != nil {
		return fmt.Errorf("decode transparency log body: %w", err)
	}
	type pair struct{ sig, verifier string }
	var hash *rekorHash
	var pairs []pair
	switch strings.TrimSpace(body.Kind) {
	case "dsse":
		var spec dsseSpec
		if err := json.Unmarshal(body.Spec, &spec); err != nil {
			return fmt.Errorf("decode dsse log entry: %w", err)
		}
		hash = spec.PayloadHash
		for _, s := range spec.Signatures {
			pairs = append(pairs, pair{s.Signature, s.Verifier})
		}
	case "intoto":
		var spec intotoSpec
		if err := json.Unmarshal(body.Spec, &spec); err != nil {
			return fmt.Errorf("decode intoto log entry: %w", err)
		}
		hash = spec.Content.PayloadHash
		for _, s := range spec.Content.Envelope.Signatures {
			pairs = append(pairs, pair{s.Sig, s.PublicKey})
		}
	default:
		return fmt.Errorf("transparency log entry kind %q is not supported", body.Kind)
	}
	sum := sha256.Sum256(payload)
	if hash == nil || !strings.EqualFold(strings.TrimSpace(hash.Algorithm), "sha256") ||
		!strings.EqualFold(strings.TrimSpace(hash.Value), hex.EncodeToString(sum[:])) {
		return errors.New("transparency log entry payload hash does not match the statement")
	}
	for _, p := range pairs {
		if logSignatureMatches(p.sig, who.sig) && logVerifierMatches(p.verifier, who) {
			return nil
		}
	}
	return errors.New("transparency log entry does not record this signature and signer")
}

// logSignatureMatches compares a logged signature to the verified one. The
// intoto entry type stores the DSSE sig base64-encoded a second time, so one
// extra decoding layer is accepted.
func logSignatureMatches(encoded string, want []byte) bool {
	once, err := decodeBase64(encoded)
	if err != nil {
		return false
	}
	if bytes.Equal(once, want) {
		return true
	}
	twice, err := decodeBase64(string(once))
	return err == nil && bytes.Equal(twice, want)
}

func logVerifierMatches(encoded string, who signer) bool {
	pemBytes, err := decodeBase64(encoded)
	if err != nil {
		return false
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return false
	}
	switch block.Type {
	case "CERTIFICATE":
		if who.leaf != nil {
			return bytes.Equal(block.Bytes, who.leaf.Raw)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		return err == nil && sameKey(who.key, cert.PublicKey)
	case "PUBLIC KEY":
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		return err == nil && sameKey(who.key, key)
	default:
		return false
	}
}
