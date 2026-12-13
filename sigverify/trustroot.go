// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package sigverify

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// TrustedRoot is the subset of a Sigstore trusted root
// (application/vnd.dev.sigstore.trustedroot+json) keyless verification uses:
// Fulcio certificate authorities and Rekor transparency log keys.
type TrustedRoot struct {
	CertificateAuthorities []CertificateAuthority
	TransparencyLogs       []TransparencyLog
}

// CertificateAuthority is one Fulcio CA: its root and intermediates and the
// window it was trusted to issue certificates.
type CertificateAuthority struct {
	Roots         []*x509.Certificate
	Intermediates []*x509.Certificate
	ValidFor      Window
}

// TransparencyLog is one Rekor log key and the window it was trusted.
type TransparencyLog struct {
	LogID     []byte
	PublicKey crypto.PublicKey
	ValidFor  Window
}

// Window is a validity interval; a zero End means open-ended.
type Window struct {
	Start time.Time
	End   time.Time
}

// Contains reports whether t falls inside the window.
func (w Window) Contains(t time.Time) bool {
	if !w.Start.IsZero() && t.Before(w.Start) {
		return false
	}
	if !w.End.IsZero() && t.After(w.End) {
		return false
	}
	return true
}

type rawTrustedRoot struct {
	MediaType string `json:"mediaType"`
	Tlogs     []struct {
		PublicKey struct {
			RawBytes string    `json:"rawBytes"`
			ValidFor rawWindow `json:"validFor"`
		} `json:"publicKey"`
		LogID struct {
			KeyID string `json:"keyId"`
		} `json:"logId"`
	} `json:"tlogs"`
	CertificateAuthorities []struct {
		CertChain struct {
			Certificates []struct {
				RawBytes string `json:"rawBytes"`
			} `json:"certificates"`
		} `json:"certChain"`
		ValidFor rawWindow `json:"validFor"`
	} `json:"certificateAuthorities"`
}

type rawWindow struct {
	Start string `json:"start"`
	End   string `json:"end"`
}

func (w rawWindow) parse() (Window, error) {
	var out Window
	var err error
	if s := strings.TrimSpace(w.Start); s != "" {
		if out.Start, err = time.Parse(time.RFC3339Nano, s); err != nil {
			return Window{}, fmt.Errorf("validFor.start: %w", err)
		}
	}
	if s := strings.TrimSpace(w.End); s != "" {
		if out.End, err = time.Parse(time.RFC3339Nano, s); err != nil {
			return Window{}, fmt.Errorf("validFor.end: %w", err)
		}
	}
	return out, nil
}

// ParseTrustedRoot decodes a Sigstore trusted_root.json document. At least
// one certificate authority or one transparency log is required. A log
// entry's keyId must equal the SHA-256 of its DER public key, so a
// mislabelled key cannot vouch for another log's entries.
func ParseTrustedRoot(raw []byte) (*TrustedRoot, error) {
	var rt rawTrustedRoot
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&rt); err != nil {
		return nil, fmt.Errorf("decode trusted root: %w", err)
	}
	if !strings.HasPrefix(strings.TrimSpace(rt.MediaType), "application/vnd.dev.sigstore.trustedroot") {
		return nil, errors.New("trusted root has unsupported mediaType")
	}
	out := &TrustedRoot{}
	for i, tlog := range rt.Tlogs {
		der, err := decodeBase64(tlog.PublicKey.RawBytes)
		if err != nil || len(der) == 0 {
			return nil, fmt.Errorf("tlogs[%d].publicKey.rawBytes is not base64", i)
		}
		key, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return nil, fmt.Errorf("tlogs[%d].publicKey: %w", i, err)
		}
		logID, err := decodeBase64(tlog.LogID.KeyID)
		if err != nil {
			return nil, fmt.Errorf("tlogs[%d].logId.keyId is not base64", i)
		}
		sum := sha256.Sum256(der)
		if !bytes.Equal(sum[:], logID) {
			return nil, fmt.Errorf("tlogs[%d].logId.keyId does not match its public key", i)
		}
		window, err := tlog.PublicKey.ValidFor.parse()
		if err != nil {
			return nil, fmt.Errorf("tlogs[%d].publicKey.%w", i, err)
		}
		out.TransparencyLogs = append(out.TransparencyLogs, TransparencyLog{LogID: logID, PublicKey: key, ValidFor: window})
	}
	for i, ca := range rt.CertificateAuthorities {
		entry := CertificateAuthority{}
		for j, cert := range ca.CertChain.Certificates {
			der, err := decodeBase64(cert.RawBytes)
			if err != nil {
				return nil, fmt.Errorf("certificateAuthorities[%d].certChain[%d] is not base64", i, j)
			}
			parsed, err := x509.ParseCertificate(der)
			if err != nil {
				return nil, fmt.Errorf("certificateAuthorities[%d].certChain[%d]: %w", i, j, err)
			}
			if isSelfSigned(parsed) {
				entry.Roots = append(entry.Roots, parsed)
			} else {
				entry.Intermediates = append(entry.Intermediates, parsed)
			}
		}
		if len(entry.Roots) == 0 {
			return nil, fmt.Errorf("certificateAuthorities[%d] has no self-signed root", i)
		}
		window, err := ca.ValidFor.parse()
		if err != nil {
			return nil, fmt.Errorf("certificateAuthorities[%d].%w", i, err)
		}
		entry.ValidFor = window
		out.CertificateAuthorities = append(out.CertificateAuthorities, entry)
	}
	if len(out.CertificateAuthorities) == 0 && len(out.TransparencyLogs) == 0 {
		return nil, errors.New("trusted root has no certificate authorities or transparency logs")
	}
	return out, nil
}

func isSelfSigned(cert *x509.Certificate) bool {
	return bytes.Equal(cert.RawIssuer, cert.RawSubject) && cert.CheckSignatureFrom(cert) == nil
}

func (r *TrustedRoot) tlogByID(id []byte) (TransparencyLog, bool) {
	if r == nil {
		return TransparencyLog{}, false
	}
	for _, tlog := range r.TransparencyLogs {
		if bytes.Equal(tlog.LogID, id) {
			return tlog, true
		}
	}
	return TransparencyLog{}, false
}
