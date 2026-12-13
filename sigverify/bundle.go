// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package sigverify

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// Bundle is the verification material of a Sigstore bundle (media types
// application/vnd.dev.sigstore.bundle+json;version=0.1 through 0.3): the
// signing certificate chain, when keyless, and the Rekor log entries.
type Bundle struct {
	MediaType string
	// Certificates is the signing chain, leaf first. Empty for a bundle
	// signed with a key (publicKey hint).
	Certificates []*x509.Certificate
	TlogEntries  []TlogEntry
	envelope     Envelope
}

// TlogEntry is one Rekor transparency log entry from a bundle.
type TlogEntry struct {
	LogIndex          int64
	LogID             []byte
	Kind              string
	Version           string
	IntegratedTime    int64
	SignedEntryStamp  []byte
	CanonicalizedBody []byte
	// CanonicalizedBodyB64 is the base64 body exactly as the bundle carries
	// it; the SET covers this string, not the decoded bytes.
	CanonicalizedBodyB64 string
}

type rawBundle struct {
	MediaType            string `json:"mediaType"`
	VerificationMaterial struct {
		Certificate *struct {
			RawBytes string `json:"rawBytes"`
		} `json:"certificate"`
		X509CertificateChain *struct {
			Certificates []struct {
				RawBytes string `json:"rawBytes"`
			} `json:"certificates"`
		} `json:"x509CertificateChain"`
		TlogEntries []rawTlogEntry `json:"tlogEntries"`
	} `json:"verificationMaterial"`
	DSSEEnvelope *rawEnvelope `json:"dsseEnvelope"`
}

type rawTlogEntry struct {
	LogIndex flexInt `json:"logIndex"`
	LogID    *struct {
		KeyID string `json:"keyId"`
	} `json:"logId"`
	KindVersion *struct {
		Kind    string `json:"kind"`
		Version string `json:"version"`
	} `json:"kindVersion"`
	IntegratedTime   flexInt `json:"integratedTime"`
	InclusionPromise *struct {
		SignedEntryTimestamp string `json:"signedEntryTimestamp"`
	} `json:"inclusionPromise"`
	CanonicalizedBody string `json:"canonicalizedBody"`
}

// flexInt decodes a protobuf-JSON int64, which arrives as a decimal string,
// while still accepting a bare JSON number.
type flexInt struct {
	set   bool
	value int64
}

func (f *flexInt) UnmarshalJSON(raw []byte) error {
	text := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	if text == "" || text == "null" {
		return nil
	}
	parsed, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return fmt.Errorf("integer field %q: %w", text, err)
	}
	f.set, f.value = true, parsed
	return nil
}

func decodeBundle(raw []byte) (Bundle, error) {
	var rb rawBundle
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&rb); err != nil {
		return Bundle{}, fmt.Errorf("decode sigstore bundle: %w", err)
	}
	if !strings.HasPrefix(strings.TrimSpace(rb.MediaType), "application/vnd.dev.sigstore.bundle") {
		return Bundle{}, fmt.Errorf("sigstore bundle has unsupported mediaType")
	}
	if rb.DSSEEnvelope == nil {
		return Bundle{}, fmt.Errorf("sigstore bundle missing dsseEnvelope")
	}
	envelope, err := rb.DSSEEnvelope.decode()
	if err != nil {
		return Bundle{}, fmt.Errorf("sigstore bundle: %w", err)
	}
	out := Bundle{MediaType: strings.TrimSpace(rb.MediaType), envelope: envelope}
	material := rb.VerificationMaterial
	var rawCerts []string
	if material.Certificate != nil {
		rawCerts = append(rawCerts, material.Certificate.RawBytes)
	} else if material.X509CertificateChain != nil {
		for _, cert := range material.X509CertificateChain.Certificates {
			rawCerts = append(rawCerts, cert.RawBytes)
		}
	}
	for i, encoded := range rawCerts {
		der, err := decodeBase64(encoded)
		if err != nil {
			return Bundle{}, fmt.Errorf("sigstore bundle certificate[%d] is not base64", i)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return Bundle{}, fmt.Errorf("sigstore bundle certificate[%d]: %w", i, err)
		}
		out.Certificates = append(out.Certificates, cert)
	}
	for i, entry := range material.TlogEntries {
		decoded, err := entry.decode()
		if err != nil {
			return Bundle{}, fmt.Errorf("sigstore bundle tlogEntries[%d]: %w", i, err)
		}
		out.TlogEntries = append(out.TlogEntries, decoded)
	}
	return out, nil
}

func (e rawTlogEntry) decode() (TlogEntry, error) {
	out := TlogEntry{
		LogIndex:             e.LogIndex.value,
		IntegratedTime:       e.IntegratedTime.value,
		CanonicalizedBodyB64: strings.TrimSpace(e.CanonicalizedBody),
	}
	if !e.LogIndex.set {
		return TlogEntry{}, fmt.Errorf("missing logIndex")
	}
	if e.LogID != nil {
		id, err := decodeBase64(e.LogID.KeyID)
		if err != nil {
			return TlogEntry{}, fmt.Errorf("logId.keyId is not base64")
		}
		out.LogID = id
	}
	if e.KindVersion != nil {
		out.Kind = strings.TrimSpace(e.KindVersion.Kind)
		out.Version = strings.TrimSpace(e.KindVersion.Version)
	}
	if e.InclusionPromise != nil && strings.TrimSpace(e.InclusionPromise.SignedEntryTimestamp) != "" {
		set, err := decodeBase64(e.InclusionPromise.SignedEntryTimestamp)
		if err != nil {
			return TlogEntry{}, fmt.Errorf("inclusionPromise.signedEntryTimestamp is not base64")
		}
		out.SignedEntryStamp = set
	}
	if out.CanonicalizedBodyB64 != "" {
		body, err := decodeBase64(out.CanonicalizedBodyB64)
		if err != nil {
			return TlogEntry{}, fmt.Errorf("canonicalizedBody is not base64")
		}
		out.CanonicalizedBody = body
	}
	return out, nil
}
