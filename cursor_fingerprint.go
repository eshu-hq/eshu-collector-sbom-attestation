// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/sigverify"
)

// fingerprintedTargetFields are the runtime.TargetConfig fields that decide
// what a claim reads or emits; any change forces a full collection.
var fingerprintedTargetFields = []string{
	"ScopeID", "SourceType", "ArtifactKind", "DocumentFormat", "Provider",
	"Registry", "Region", "Repository", "DocumentURL", "SourceURI",
	"SourceRecordID", "SubjectDigest", "SubjectKind", "SubjectID",
	"ReferrerDigest", "ArtifactType", "VerificationPolicy", "Verification",
	"MaxBytes",
}

// excludedTargetFields are credentials. The fingerprint is persisted by the
// host beside the cursor, so no secret may feed it, not even hashed.
// TestFingerprintFieldClassification keeps both lists in step with
// runtime.TargetConfig.
var excludedTargetFields = []string{
	"Username", "Password", "BearerToken",
	"AWSAccessKeyID", "AWSSecretAccessKey", "AWSSessionToken",
}

// configFingerprint digests the effective non-secret target config, the
// verification policy material, the scope ID, and the collector instance.
// The cursor guard compares it on every claim, so a changed target, key
// rotation, or new trust policy cannot hide behind an unchanged document.
func configFingerprint(instanceID string, target runtime.TargetConfig) string {
	h := newFieldHasher()
	h.field("instance", instanceID)
	h.field("ScopeID", target.ScopeID)
	h.field("SourceType", string(target.SourceType))
	h.field("ArtifactKind", string(target.ArtifactKind))
	h.field("DocumentFormat", string(target.DocumentFormat))
	h.field("Provider", target.Provider)
	h.field("Registry", target.Registry)
	h.field("Region", target.Region)
	h.field("Repository", target.Repository)
	h.field("DocumentURL", target.DocumentURL)
	h.field("SourceURI", target.SourceURI)
	h.field("SourceRecordID", target.SourceRecordID)
	h.field("SubjectDigest", target.SubjectDigest)
	h.field("SubjectKind", target.SubjectKind)
	h.field("SubjectID", target.SubjectID)
	h.field("ReferrerDigest", target.ReferrerDigest)
	h.field("ArtifactType", target.ArtifactType)
	h.field("VerificationPolicy", target.VerificationPolicy)
	h.field("MaxBytes", strconv.FormatInt(target.MaxBytes, 10))
	h.field("Verification", policyDigest(target.Verification))
	return h.sum()
}

// policyDigest digests every input that can change a verification outcome.
func policyDigest(policy *sigverify.Policy) string {
	if policy == nil {
		return ""
	}
	h := newFieldHasher()
	h.field("name", policy.Name)
	h.field("identity", policy.CertificateIdentity)
	h.field("issuer", policy.CertificateOIDCIssuer)
	h.field("tlog", strconv.FormatBool(policy.RequireTransparencyLog))
	if policy.CertificateIdentityRegexp != nil {
		h.field("identity_regexp", policy.CertificateIdentityRegexp.String())
	}
	keys := make([]string, 0, len(policy.PublicKeys))
	for _, key := range policy.PublicKeys {
		keys = append(keys, keyDigest(key))
	}
	sort.Strings(keys)
	for _, key := range keys {
		h.field("key", key)
	}
	if root := policy.TrustedRoot; root != nil {
		for _, ca := range root.CertificateAuthorities {
			for _, cert := range ca.Roots {
				h.field("ca_root", string(cert.Raw))
			}
			for _, cert := range ca.Intermediates {
				h.field("ca_intermediate", string(cert.Raw))
			}
			h.field("ca_window", ca.ValidFor.Start.UTC().String()+"/"+ca.ValidFor.End.UTC().String())
		}
		for _, log := range root.TransparencyLogs {
			h.field("log_id", string(log.LogID))
			h.field("log_key", keyDigest(log.PublicKey))
			h.field("log_window", log.ValidFor.Start.UTC().String()+"/"+log.ValidFor.End.UTC().String())
		}
	}
	return h.sum()
}

func keyDigest(key crypto.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		// An unencodable key cannot be compared by content; its type keeps
		// the digest stable without hiding a different key kind.
		return fmt.Sprintf("unencodable:%T", key)
	}
	return string(der)
}

// fieldDigest hashes length-prefixed name/value pairs, so no value can
// forge the boundary of its neighbour.
type fieldDigest struct {
	buf []byte
}

func newFieldHasher() *fieldDigest { return &fieldDigest{} }

func (d *fieldDigest) field(name, value string) {
	d.buf = strconv.AppendInt(d.buf, int64(len(name)), 10)
	d.buf = append(d.buf, ':')
	d.buf = append(d.buf, name...)
	d.buf = strconv.AppendInt(d.buf, int64(len(value)), 10)
	d.buf = append(d.buf, ':')
	d.buf = append(d.buf, value...)
	d.buf = append(d.buf, '\n')
}

func (d *fieldDigest) sum() string {
	sum := sha256.Sum256(d.buf)
	return "sha256:" + hex.EncodeToString(sum[:])
}
