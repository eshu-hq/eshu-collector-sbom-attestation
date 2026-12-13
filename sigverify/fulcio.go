// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package sigverify

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	// oidIssuerV1 is Fulcio's deprecated OIDC issuer extension: the raw
	// extension value is the issuer string itself.
	oidIssuerV1 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}
	// oidIssuerV2 is Fulcio's OIDC issuer extension: a DER UTF8String.
	oidIssuerV2 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
)

// certIdentity is the signer identity bound into a Fulcio certificate.
type certIdentity struct {
	san    string
	issuer string
}

// verifyChain checks leaf chains to one trusted Fulcio CA at signedAt (the
// Rekor integrated time, since Fulcio certificates live minutes), with the
// code-signing extended key usage, and that the CA was trusted then.
func verifyChain(root *TrustedRoot, chain []*x509.Certificate, signedAt time.Time) error {
	if root == nil || len(root.CertificateAuthorities) == 0 {
		return errors.New("no trusted certificate authority is configured")
	}
	leaf := chain[0]
	var lastErr error
	for _, ca := range root.CertificateAuthorities {
		if !ca.ValidFor.Contains(signedAt) {
			lastErr = errors.New("certificate authority was not valid at the signing time")
			continue
		}
		roots := x509.NewCertPool()
		for _, cert := range ca.Roots {
			roots.AddCert(cert)
		}
		intermediates := x509.NewCertPool()
		for _, cert := range ca.Intermediates {
			intermediates.AddCert(cert)
		}
		// Bundle-supplied intermediates (v0.1/v0.2 chains) may only help
		// build a path; trust still anchors in the configured roots.
		for _, cert := range chain[1:] {
			intermediates.AddCert(cert)
		}
		_, err := leaf.Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: intermediates,
			CurrentTime:   signedAt,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		})
		if err == nil {
			return nil
		}
		lastErr = err
	}
	return fmt.Errorf("signing certificate does not chain to a trusted root: %w", lastErr)
}

// identityOf reads the subject alternative name (URI, then email) and the
// Fulcio OIDC issuer extension (v2, then the deprecated v1) from leaf.
func identityOf(leaf *x509.Certificate) (certIdentity, error) {
	var out certIdentity
	switch {
	case len(leaf.URIs) > 0:
		out.san = leaf.URIs[0].String()
	case len(leaf.EmailAddresses) > 0:
		out.san = leaf.EmailAddresses[0]
	}
	var v1 string
	for _, ext := range leaf.Extensions {
		switch {
		case ext.Id.Equal(oidIssuerV2):
			var issuer string
			if rest, err := asn1.UnmarshalWithParams(ext.Value, &issuer, "utf8"); err != nil || len(rest) != 0 {
				return certIdentity{}, errors.New("signing certificate issuer extension is malformed")
			}
			out.issuer = issuer
		case ext.Id.Equal(oidIssuerV1):
			v1 = string(ext.Value)
		}
	}
	if out.issuer == "" {
		out.issuer = v1
	}
	out.san = strings.TrimSpace(out.san)
	out.issuer = strings.TrimSpace(out.issuer)
	if out.san == "" {
		return certIdentity{}, errors.New("signing certificate has no URI or email subject alternative name")
	}
	if out.issuer == "" {
		return certIdentity{}, errors.New("signing certificate has no OIDC issuer extension")
	}
	return out, nil
}
