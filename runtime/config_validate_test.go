// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package runtime

import (
	"encoding/json"
	"strings"
	"testing"
)

// validConfiguredTarget returns a target that passes validation, so each
// failure case below breaks exactly one rule.
func validConfiguredTarget() TargetConfig {
	return TargetConfig{
		ScopeID:        "sbom://configured/example",
		SourceType:     SourceTypeConfigured,
		ArtifactKind:   ArtifactKindSBOM,
		DocumentFormat: DocumentFormatCycloneDX,
		DocumentURL:    "https://example.com/sbom.json",
	}
}

// TestTargetValidateFailsClosed proves every required target field is
// enforced: a missing or mistyped field rejects the target with a named
// error instead of fetching from a guessed source.
func TestTargetValidateFailsClosed(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		mutate func(*TargetConfig)
		want   string
	}{
		{"scope required", func(t *TargetConfig) { t.ScopeID = "  " }, "scope_id is required"},
		{"artifact kind required", func(t *TargetConfig) { t.ArtifactKind = "" }, "artifact_kind is required"},
		{"artifact kind unknown", func(t *TargetConfig) { t.ArtifactKind = "nope" }, "unsupported artifact_kind"},
		{"format required", func(t *TargetConfig) { t.DocumentFormat = "" }, "document_format is required"},
		{"format unknown", func(t *TargetConfig) { t.DocumentFormat = "nope" }, "unsupported document_format"},
		{"cyclonedx needs sbom kind", func(t *TargetConfig) {
			t.ArtifactKind = ArtifactKindAttestation
			t.DocumentFormat = DocumentFormatSPDX
		}, "only valid for SBOM targets"},
		{"intoto needs attestation kind", func(t *TargetConfig) {
			t.DocumentFormat = DocumentFormatInToto
		}, "only valid for attestation targets"},
		{"configured needs url", func(t *TargetConfig) { t.DocumentURL = "" }, "document_url is required"},
		{"source type unknown", func(t *TargetConfig) { t.SourceType = "nope" }, "unsupported source_type"},
		{"negative max bytes", func(t *TargetConfig) { t.MaxBytes = -1 }, "max_bytes must not be negative"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			target := validConfiguredTarget()
			tc.mutate(&target)
			if _, err := target.validate(); err == nil {
				t.Fatal("validate() error = nil, want failure")
			} else if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("validate() error = %q, want substring %q", err, tc.want)
			}
		})
	}
}

// TestTargetValidateOCIRequiresFields proves each OCI referrer field is
// enforced independently, so a half-configured referrer cannot fetch.
func TestTargetValidateOCIRequiresFields(t *testing.T) {
	t.Parallel()

	base := TargetConfig{
		ScopeID:        "sbom://attestation/slsa",
		SourceType:     SourceTypeOCIReferrer,
		ArtifactKind:   ArtifactKindAttestation,
		DocumentFormat: DocumentFormatInToto,
		Provider:       "oci",
		Registry:       "https://registry.example.com",
		Repository:     "library/example",
		SubjectDigest:  "sha256:1111",
		ReferrerDigest: "sha256:2222",
	}
	for field, blank := range map[string]func(*TargetConfig){
		"provider":       func(t *TargetConfig) { t.Provider = "" },
		"registry":       func(t *TargetConfig) { t.Registry = "" },
		"repository":     func(t *TargetConfig) { t.Repository = "" },
		"subject_digest": func(t *TargetConfig) { t.SubjectDigest = "" },
	} {
		target := base
		blank(&target)
		if _, err := target.validate(); err == nil {
			t.Errorf("validate() without %s error = nil, want failure", field)
		} else if !strings.Contains(err.Error(), field) {
			t.Errorf("validate() without %s error = %q, want the field named", field, err)
		}
	}
}

// TestTargetValidateOCIReferrerDigestIsOptional proves a referrer target
// without a pinned referrer_digest validates: the provider discovers it from
// the subject's referrers instead.
func TestTargetValidateOCIReferrerDigestIsOptional(t *testing.T) {
	t.Parallel()
	target := TargetConfig{
		ScopeID:        "sbom://attestation/discover",
		SourceType:     SourceTypeOCIReferrer,
		ArtifactKind:   ArtifactKindSBOM,
		DocumentFormat: DocumentFormatCycloneDX,
		Provider:       "ghcr",
		Registry:       "ghcr.io",
		Repository:     "example-org/app",
		SubjectDigest:  "sha256:1111",
	}
	got, err := target.validate()
	if err != nil {
		t.Fatalf("validate() error = %v", err)
	}
	if got.SourceRecordID != target.ScopeID {
		t.Fatalf("SourceRecordID = %q, want the scope fallback until discovery names the referrer", got.SourceRecordID)
	}
}

// TestTargetValidateAppliesDefaults proves validation fills the byte budget
// and derives the source URI and record ID, keeping explicit values intact.
func TestTargetValidateAppliesDefaults(t *testing.T) {
	t.Parallel()

	target := validConfiguredTarget()
	got, err := target.validate()
	if err != nil {
		t.Fatalf("validate() error = %v", err)
	}
	if got.MaxBytes != defaultMaxDocumentBytes {
		t.Errorf("MaxBytes = %d, want default %d", got.MaxBytes, defaultMaxDocumentBytes)
	}
	if got.SourceURI != "https://example.com/sbom.json" {
		t.Errorf("SourceURI = %q, want the document URL", got.SourceURI)
	}
	// Derivation order is referrer digest, document URL, then scope: the
	// configured URL wins here because no referrer digest is set.
	if got.SourceRecordID != "https://example.com/sbom.json" {
		t.Errorf("SourceRecordID = %q, want the document URL fallback", got.SourceRecordID)
	}

	explicit := validConfiguredTarget()
	explicit.SourceURI = "https://example.com/explicit"
	explicit.SourceRecordID = "record-9"
	explicit.MaxBytes = 1024
	got, err = explicit.validate()
	if err != nil {
		t.Fatalf("validate() error = %v", err)
	}
	if got.SourceURI != explicit.SourceURI || got.SourceRecordID != explicit.SourceRecordID || got.MaxBytes != 1024 {
		t.Errorf("validate() rewrote explicit fields: %+v", got)
	}
}

func TestTargetValidateSubjectKindAndID(t *testing.T) {
	t.Parallel()

	validCases := []struct {
		name     string
		kind     string
		id       string
		wantKind string
		wantID   string
	}{
		{name: "both empty", kind: "", id: "", wantKind: "", wantID: ""},
		{name: "ami", kind: "ami", id: "ami-0123456789abcdef0", wantKind: "ami", wantID: "ami-0123456789abcdef0"},
		{name: "normalized uppercase kind and trimmed id", kind: "  AMI  ", id: " ami-0123456789abcdef0 ", wantKind: "ami", wantID: "ami-0123456789abcdef0"},
		{name: "host with instance id", kind: "host", id: "i-0123456789abcdef0", wantKind: "host", wantID: "i-0123456789abcdef0"},
		{name: "ec2 synonym", kind: "EC2", id: "i-0123456789abcdef0", wantKind: "ec2", wantID: "i-0123456789abcdef0"},
		{name: "ec2_instance", kind: "ec2_instance", id: "i-0123456789abcdef0", wantKind: "ec2_instance", wantID: "i-0123456789abcdef0"},
		{name: "vm_host", kind: "vm_host", id: "vm-host-prod-01", wantKind: "vm_host", wantID: "vm-host-prod-01"},
		{name: "ami arn", kind: "ami", id: "arn:aws:ec2:us-east-1:123456789012:image/ami-0123456789abcdef0", wantKind: "ami", wantID: "arn:aws:ec2:us-east-1:123456789012:image/ami-0123456789abcdef0"},
		{name: "ec2 synonym arn", kind: "ec2", id: "arn:aws:ec2:us-east-1:123456789012:instance/i-0123456789abcdef0", wantKind: "ec2", wantID: "arn:aws:ec2:us-east-1:123456789012:instance/i-0123456789abcdef0"},
		{name: "ec2_instance arn", kind: "ec2_instance", id: "arn:aws:ec2:us-east-1:123456789012:instance/i-0123456789abcdef0", wantKind: "ec2_instance", wantID: "arn:aws:ec2:us-east-1:123456789012:instance/i-0123456789abcdef0"},
		{name: "container_image digest", kind: "container_image", id: "sha256:1111111111111111111111111111111111111111111111111111111111111111", wantKind: "container_image", wantID: "sha256:1111111111111111111111111111111111111111111111111111111111111111"},
		{name: "container_image sha256 hex digest", kind: "container_image", id: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", wantKind: "container_image", wantID: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
		{name: "container_image sha384 digest", kind: "container_image", id: "sha384:" + strings.Repeat("a", 96), wantKind: "container_image", wantID: "sha384:" + strings.Repeat("a", 96)},
		{name: "container_image sha512 digest", kind: "container_image", id: "sha512:" + strings.Repeat("f", 128), wantKind: "container_image", wantID: "sha512:" + strings.Repeat("f", 128)},
	}

	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			t.Parallel()
			target := validConfiguredTarget()
			target.SubjectKind = tc.kind
			target.SubjectID = tc.id
			got, err := target.validate()
			if err != nil {
				t.Fatalf("validate() error = %v", err)
			}
			if got.SubjectKind != tc.wantKind || got.SubjectID != tc.wantID {
				t.Fatalf("Subject = (%q, %q), want (%q, %q)", got.SubjectKind, got.SubjectID, tc.wantKind, tc.wantID)
			}
		})
	}

	const canary = "CRED-CANARY-9918"
	const validSHA256 = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	invalidCases := []struct {
		name         string
		kind         string
		id           string
		wantSub      string
		noLeakCanary bool
		noLeakKind   bool
	}{
		{name: "kind without id", kind: "ami", id: "", wantSub: "subject_kind and subject_id must both be set or both be empty"},
		{name: "id without kind", kind: "", id: "ami-0123456789abcdef0", wantSub: "subject_kind and subject_id must both be set or both be empty"},
		{name: "whitespace-only id", kind: "ami", id: "   \t ", wantSub: "subject_kind and subject_id must both be set or both be empty"},
		{name: "whitespace-only kind", kind: "   ", id: "ami-0123456789abcdef0", wantSub: "subject_kind and subject_id must both be set or both be empty"},
		{name: "unknown kind", kind: "git_commit", id: "deadbeef", wantSub: "unsupported subject_kind", noLeakKind: true},
		{name: "credential in subject_kind does not leak", kind: "Bearer-" + canary, id: "ami-0123456789abcdef0", wantSub: "unsupported subject_kind", noLeakCanary: true, noLeakKind: true},
		{name: "legacy image alias rejected", kind: "image", id: "sha256:1111", wantSub: "unsupported subject_kind", noLeakKind: true},
		{name: "internal space in id", kind: "host", id: "bad host id", wantSub: "whitespace"},
		{name: "newline in id", kind: "host", id: "host\nid", wantSub: "whitespace"},
		{name: "tab in id", kind: "vm_host", id: "vm\thost", wantSub: "whitespace"},
		{name: "control char in id", kind: "vm_host", id: "vm\x00host", wantSub: "whitespace"},
		{name: "url userinfo in id", kind: "host", id: "https://user:" + canary + "@host.internal/id", wantSub: "subject_id", noLeakCanary: true},
		{name: "opaque userinfo in id", kind: "host", id: "svc:" + canary + "@host.internal", wantSub: "subject_id", noLeakCanary: true},
		{name: "bare user@host in id", kind: "host", id: "root@" + canary + ".internal", wantSub: "subject_id", noLeakCanary: true},
		{name: "query token in id", kind: "ami", id: "ami-0123?token=" + canary, wantSub: "subject_id", noLeakCanary: true},
		{name: "fragment in id", kind: "ami", id: "ami-0123#" + canary, wantSub: "subject_id", noLeakCanary: true},
		{name: "inline secret assignment in id", kind: "host", id: "secret=" + canary, wantSub: "subject_id", noLeakCanary: true},
		{name: "github pat prefix in id", kind: "host", id: "ghp_" + canary, wantSub: "subject_id", noLeakCanary: true},
		{name: "aws access key prefix in id", kind: "host", id: "AKIAIOSFODNN7EXAMPLE", wantSub: "subject_id"},
		{name: "ami rejects ec2 instance id", kind: "ami", id: "i-0123456789abcdef0", wantSub: "subject_id"},
		{name: "ami rejects bare prefix", kind: "ami", id: "ami-", wantSub: "subject_id"},
		{name: "ami rejects ec2 instance arn", kind: "ami", id: "arn:aws:ec2:us-east-1:123456789012:instance/i-0123456789abcdef0", wantSub: "subject_id"},
		{name: "ami rejects bare image arn", kind: "ami", id: "arn:aws:ec2:us-east-1:123456789012:image/ami-", wantSub: "subject_id"},
		{name: "ami rejects non-ami image arn", kind: "ami", id: "arn:aws:ec2:us-east-1:123456789012:image/not-an-ami", wantSub: "subject_id"},
		{name: "ami rejects invalid token chars without leaking", kind: "ami", id: "ami-bad." + canary, wantSub: "subject_id", noLeakCanary: true},
		{name: "ec2 rejects ami id", kind: "ec2", id: "ami-0123456789abcdef0", wantSub: "subject_id"},
		{name: "ec2_instance rejects ami id", kind: "ec2_instance", id: "ami-0123456789abcdef0", wantSub: "subject_id"},
		{name: "ec2 rejects bare prefix", kind: "ec2", id: "i-", wantSub: "subject_id"},
		{name: "ec2_instance rejects bare prefix", kind: "ec2_instance", id: "i-", wantSub: "subject_id"},
		{name: "ec2 rejects ami arn", kind: "ec2", id: "arn:aws:ec2:us-east-1:123456789012:image/ami-0123456789abcdef0", wantSub: "subject_id"},
		{name: "ec2_instance rejects bare instance arn", kind: "ec2_instance", id: "arn:aws:ec2:us-east-1:123456789012:instance/i-", wantSub: "subject_id"},
		{name: "ec2_instance rejects non-instance arn without leaking", kind: "ec2_instance", id: "arn:aws:ec2:us-east-1:123456789012:instance/bad-" + canary, wantSub: "subject_id", noLeakCanary: true},
		{name: "host rejects sha256 digest", kind: "host", id: validSHA256, wantSub: "subject_id"},
		{name: "host rejects uppercase sha384 digest without leaking", kind: "host", id: "SHA384:" + canary, wantSub: "subject_id", noLeakCanary: true},
		{name: "vm_host rejects sha512 digest", kind: "vm_host", id: "sha512:" + strings.Repeat("f", 128), wantSub: "subject_id"},
		{name: "vm_host rejects short sha256 digest", kind: "vm_host", id: "sha256:1111", wantSub: "subject_id"},
		{name: "container_image rejects pinned image ref", kind: "container_image", id: "ghcr.io/org/app@" + validSHA256, wantSub: "subject_id"},
		{name: "container_image rejects pinned image ref without leaking", kind: "container_image", id: "ghcr.io/org/" + canary + "@" + validSHA256, wantSub: "subject_id", noLeakCanary: true},
		{name: "container_image rejects tagged ref", kind: "container_image", id: "ghcr.io/org/app:v1.0.0", wantSub: "subject_id"},
		{name: "container_image rejects ami id", kind: "container_image", id: "ami-0123456789abcdef0", wantSub: "subject_id"},
		{name: "container_image rejects bare sha256 prefix", kind: "container_image", id: "sha256:", wantSub: "subject_id"},
		{name: "container_image rejects short sha256 digest", kind: "container_image", id: "sha256:1111", wantSub: "subject_id"},
		{name: "container_image rejects non-hex sha256 digest", kind: "container_image", id: "sha256:" + strings.Repeat("z", 64), wantSub: "subject_id"},
		{name: "container_image rejects unsupported md5 digest", kind: "container_image", id: "md5:d41d8cd98f00b204e9800998ecf8427e", wantSub: "subject_id"},
	}

	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			t.Parallel()
			target := validConfiguredTarget()
			target.SubjectKind = tc.kind
			target.SubjectID = tc.id
			_, err := target.validate()
			if err == nil {
				t.Fatal("validate() error = nil, want failure")
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("validate() error = %q, want substring %q", err, tc.wantSub)
			}
			if tc.noLeakCanary && (strings.Contains(err.Error(), canary) || strings.Contains(strings.ToLower(err.Error()), strings.ToLower(canary))) {
				t.Errorf("validate() error = %q leaked canary value", err)
			}
			if trimmedID := strings.TrimSpace(tc.id); trimmedID != "" && strings.Contains(err.Error(), trimmedID) {
				t.Errorf("validate() error = %q leaked subject_id value", err)
			}
			if tc.noLeakKind {
				trimmedKind := strings.TrimSpace(tc.kind)
				if strings.Contains(err.Error(), trimmedKind) || strings.Contains(strings.ToLower(err.Error()), strings.ToLower(trimmedKind)) {
					t.Errorf("validate() error = %q leaked subject_kind value", err)
				}
			}
		})
	}
}

func TestTargetConfigJSONRoundTripsSubjectFields(t *testing.T) {
	t.Parallel()

	withoutSubject, err := json.Marshal(TargetConfig{ScopeID: "s"})
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	if strings.Contains(string(withoutSubject), "subject_kind") || strings.Contains(string(withoutSubject), "subject_id") {
		t.Fatalf("empty subject fields were not omitted: %s", withoutSubject)
	}

	raw := `{"ScopeID":"s","subject_kind":"ami","subject_id":"ami-0123456789abcdef0"}`
	var decoded TargetConfig
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	if decoded.SubjectKind != "ami" || decoded.SubjectID != "ami-0123456789abcdef0" {
		t.Fatalf("decoded subject = (%q, %q), want (%q, %q)", decoded.SubjectKind, decoded.SubjectID, "ami", "ami-0123456789abcdef0")
	}
}
