// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package sigverify

import (
	"crypto"
	"errors"
	"regexp"
	"strings"
	"time"
)

// Status is a verification outcome, in the vocabulary the Eshu reducer
// normalizes ("passed", "failed", "unverified").
type Status string

const (
	// StatusPassed means a configured policy verified the signature.
	StatusPassed Status = "passed"
	// StatusFailed means a configured policy rejected the evidence.
	StatusFailed Status = "failed"
	// StatusUnverified means the document is signed but no policy was
	// configured, so nothing was checked.
	StatusUnverified Status = "unverified"
)

// Policy modes reported when an operator gives the policy no name.
const (
	ModeCosignKey       = "cosign_key"
	ModeSigstoreKeyless = "sigstore_keyless"
)

// Policy is the trust configuration for one target. A nil or empty policy
// verifies nothing.
type Policy struct {
	// Name labels the policy on emitted results; empty derives it from the
	// configured mode.
	Name string
	// PublicKeys verify key-signed envelopes (Cosign key pairs).
	PublicKeys []crypto.PublicKey
	// TrustedRoot holds the Fulcio CAs and Rekor log keys. Keyless
	// verification requires CAs and logs; key mode uses its logs, when
	// present, to check bundle transparency log entries.
	TrustedRoot *TrustedRoot
	// CertificateIdentity is the exact signing certificate SAN to accept.
	CertificateIdentity string
	// CertificateIdentityRegexp must match the whole SAN when set; build
	// it with CompileIdentityRegexp so it is anchored.
	CertificateIdentityRegexp *regexp.Regexp
	// CertificateOIDCIssuer is the exact OIDC issuer to accept.
	CertificateOIDCIssuer string
	// RequireTransparencyLog fails key-mode verification that has no
	// verified Rekor entry. Keyless verification always requires one.
	RequireTransparencyLog bool
}

// Configured reports whether the policy can verify anything.
func (p *Policy) Configured() bool {
	return p != nil && (len(p.PublicKeys) > 0 || p.keyless())
}

func (p *Policy) keyless() bool {
	return p != nil && p.TrustedRoot != nil && len(p.TrustedRoot.CertificateAuthorities) > 0
}

// Validate rejects a policy that could never pass or would pass too much: a
// keyless trust root without an identity and issuer constraint would accept
// any Sigstore signer, and without a log key there is no trusted signing
// time to check a short-lived certificate against.
func (p *Policy) Validate() error {
	if p == nil {
		return nil
	}
	if p.keyless() {
		if strings.TrimSpace(p.CertificateOIDCIssuer) == "" {
			return errors.New("keyless verification requires a certificate OIDC issuer")
		}
		if strings.TrimSpace(p.CertificateIdentity) == "" && p.CertificateIdentityRegexp == nil {
			return errors.New("keyless verification requires a certificate identity or identity regexp")
		}
		if len(p.TrustedRoot.TransparencyLogs) == 0 {
			return errors.New("keyless verification requires a transparency log key in the trusted root")
		}
	}
	if p.RequireTransparencyLog && (p.TrustedRoot == nil || len(p.TrustedRoot.TransparencyLogs) == 0) {
		return errors.New("requiring a transparency log needs a transparency log key in the trusted root")
	}
	if !p.Configured() && (p.CertificateIdentity != "" || p.CertificateIdentityRegexp != nil || p.CertificateOIDCIssuer != "") {
		return errors.New("certificate identity constraints need a trusted root with certificate authorities")
	}
	return nil
}

// PolicyName is the label results carry for this policy.
func (p *Policy) PolicyName() string {
	if p == nil {
		return ""
	}
	if name := strings.TrimSpace(p.Name); name != "" {
		return name
	}
	var modes []string
	if len(p.PublicKeys) > 0 {
		modes = append(modes, ModeCosignKey)
	}
	if p.keyless() {
		modes = append(modes, ModeSigstoreKeyless)
	}
	return strings.Join(modes, "+")
}

// Result records what verification checked. Pointer fields stay nil when the
// check was not attempted, so "not checked" never reads as "false" or 0.
type Result struct {
	Status                  Status
	Policy                  string
	Reason                  string
	EnvelopeVerified        *bool
	VerifierIdentity        string
	Issuer                  string
	SubjectAlternativeName  string
	RekorLogIndex           *int64
	RekorLogID              string
	RekorIntegratedTime     string
	TransparencyLogVerified *bool
}

// Unsigned is the result for a bare statement under policy: failed when a
// policy demands a signature, and ok=false (emit nothing) otherwise.
func Unsigned(policy *Policy) (Result, bool) {
	if !policy.Configured() {
		return Result{}, false
	}
	return Result{
		Status:           StatusFailed,
		Policy:           policy.PolicyName(),
		Reason:           "statement is not signed: no DSSE envelope or Sigstore bundle",
		EnvelopeVerified: boolPtr(false),
	}, true
}

// Verify checks signed against policy. It never returns an error: every
// rejection is a StatusFailed result with a bounded reason.
func Verify(signed Signed, policy *Policy) Result {
	if !policy.Configured() {
		return Result{Status: StatusUnverified, Reason: "no verification policy is configured"}
	}
	result := Result{Policy: policy.PolicyName()}
	if len(signed.Envelope.Signatures) == 0 {
		return result.fail("dsse envelope carries no signatures", boolPtr(false))
	}
	pae := PAE(signed.Envelope.PayloadType, signed.Envelope.Payload)
	if signed.Bundle != nil && len(signed.Bundle.Certificates) > 0 {
		return verifyKeyless(result, signed, pae, policy)
	}
	return verifyKey(result, signed, pae, policy)
}

func verifyKey(result Result, signed Signed, pae []byte, policy *Policy) Result {
	if len(policy.PublicKeys) == 0 {
		return result.fail("envelope is key-signed but no public key is configured", boolPtr(false))
	}
	who, ok := firstVerifying(signed.Envelope.Signatures, policy.PublicKeys, pae)
	if !ok {
		return result.fail("dsse signature does not verify with any configured public key", boolPtr(false))
	}
	result.EnvelopeVerified = boolPtr(true)
	if signed.Bundle != nil && policy.TrustedRoot != nil && len(policy.TrustedRoot.TransparencyLogs) > 0 &&
		len(signed.Bundle.TlogEntries) > 0 {
		check, ok := verifyTlog(policy.TrustedRoot, signed.Bundle.TlogEntries, signed.Envelope.Payload, who)
		result.TransparencyLogVerified = boolPtr(ok)
		if ok {
			result.recordTlog(check.entry)
		} else if policy.RequireTransparencyLog {
			return result.fail("transparency log entry did not verify: "+check.reason, result.EnvelopeVerified)
		}
	} else if policy.RequireTransparencyLog {
		result.TransparencyLogVerified = boolPtr(false)
		return result.fail("a verified transparency log entry is required but none is present", result.EnvelopeVerified)
	}
	result.Status = StatusPassed
	result.VerifierIdentity = KeyFingerprint(who.key)
	return result
}

func verifyKeyless(result Result, signed Signed, pae []byte, policy *Policy) Result {
	if !policy.keyless() {
		return result.fail("envelope is certificate-signed but no Sigstore trusted root is configured", boolPtr(false))
	}
	chain := signed.Bundle.Certificates
	leaf := chain[0]
	identity, err := identityOf(leaf)
	if err != nil {
		return result.fail(err.Error(), boolPtr(false))
	}
	result.SubjectAlternativeName = identity.san
	result.Issuer = identity.issuer
	who, ok := firstVerifying(signed.Envelope.Signatures, []crypto.PublicKey{leaf.PublicKey}, pae)
	if !ok {
		return result.fail("dsse signature does not verify with the signing certificate key", boolPtr(false))
	}
	who.leaf = leaf
	result.EnvelopeVerified = boolPtr(true)
	check, ok := verifyTlog(policy.TrustedRoot, signed.Bundle.TlogEntries, signed.Envelope.Payload, who)
	result.TransparencyLogVerified = boolPtr(ok)
	if !ok {
		return result.fail("no verified transparency log entry to time the short-lived certificate: "+check.reason, result.EnvelopeVerified)
	}
	result.recordTlog(check.entry)
	signedAt := time.Unix(check.entry.IntegratedTime, 0).UTC()
	if err := verifyChain(policy.TrustedRoot, chain, signedAt); err != nil {
		return result.fail(err.Error(), result.EnvelopeVerified)
	}
	if identity.issuer != strings.TrimSpace(policy.CertificateOIDCIssuer) {
		return result.fail("signing certificate OIDC issuer does not match the policy", result.EnvelopeVerified)
	}
	if !identityMatches(policy, identity.san) {
		return result.fail("signing certificate identity does not match the policy", result.EnvelopeVerified)
	}
	result.Status = StatusPassed
	result.VerifierIdentity = identity.san
	return result
}

func identityMatches(policy *Policy, san string) bool {
	if want := strings.TrimSpace(policy.CertificateIdentity); want != "" && want == san {
		return true
	}
	return policy.CertificateIdentityRegexp != nil && policy.CertificateIdentityRegexp.MatchString(san)
}

// CompileIdentityRegexp compiles expr anchored at both ends, so it must
// match the whole SAN: "https://github.com/org/" never accepts
// "https://github.com/org/../evil".
func CompileIdentityRegexp(expr string) (*regexp.Regexp, error) {
	return regexp.Compile("^(?:" + expr + ")$")
}

func firstVerifying(sigs []Signature, keys []crypto.PublicKey, pae []byte) (signer, bool) {
	for _, sig := range sigs {
		for _, key := range keys {
			if verifySignature(key, pae, sig.Sig) {
				return signer{key: key, sig: sig.Sig}, true
			}
		}
	}
	return signer{}, false
}

func (r Result) fail(reason string, envelopeVerified *bool) Result {
	r.Status = StatusFailed
	r.Reason = reason
	r.EnvelopeVerified = envelopeVerified
	return r
}

func (r *Result) recordTlog(entry TlogEntry) {
	index := entry.LogIndex
	r.RekorLogIndex = &index
	r.RekorLogID = hexString(entry.LogID)
	r.RekorIntegratedTime = time.Unix(entry.IntegratedTime, 0).UTC().Format(time.RFC3339)
}

func boolPtr(v bool) *bool { return &v }
