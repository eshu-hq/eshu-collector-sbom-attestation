// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package document

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/eshu-hq/eshu-sdk/factschema"
)

func TestCycloneDXAndSPDXHostSubjectEmissionAndOmission(t *testing.T) {
	t.Parallel()

	cdxHostRaw := readFixture(t, "testdata/cyclonedx_missing_subject.json")
	spdxHostRaw := readFixture(t, "testdata/spdx_missing_subject.json")
	cdxImgRaw := readFixture(t, "testdata/cyclonedx_image_subject.json")
	spdxImgRaw := readFixture(t, "testdata/spdx_image_subject.json")

	// Without SubjectKind/SubjectID, payloads must omit both keys entirely.
	for name, envs := range map[string][]Envelope{
		"cyclonedx_image": mustCDXEnvelopes(t, cdxImgRaw, validFixtureContext()),
		"spdx_image":      mustSPDXEnvelopes(t, spdxImgRaw, validFixtureContext()),
	} {
		t.Run("omitted/"+name, func(t *testing.T) {
			t.Parallel()
			doc := envelopesByKind(envs)[SBOMDocumentFactKind][0]
			if _, exists := doc.Payload["subject_kind"]; exists {
				t.Fatalf("unexpected subject_kind key in %s payload: %#v", name, doc.Payload["subject_kind"])
			}
			if _, exists := doc.Payload["subject_id"]; exists {
				t.Fatalf("unexpected subject_id key in %s payload: %#v", name, doc.Payload["subject_id"])
			}
			decoded, err := factschema.DecodeSBOMDocument(factschema.Envelope{
				FactKind:      doc.FactKind,
				SchemaVersion: doc.SchemaVersion,
				Payload:       doc.Payload,
			})
			if err != nil {
				t.Fatalf("DecodeSBOMDocument() error = %v", err)
			}
			if decoded.SubjectKind != nil || decoded.SubjectID != nil {
				t.Fatalf("decoded Subject = (%v, %v), want (nil, nil)", decoded.SubjectKind, decoded.SubjectID)
			}
		})
	}

	cases := []struct {
		name     string
		format   Format
		raw      []byte
		inKind   string
		inID     string
		wantKind string
		wantID   string
	}{
		{
			name:     "cyclonedx_ami",
			format:   FormatCycloneDX,
			raw:      cdxHostRaw,
			inKind:   " AMI ",
			inID:     " ami-0123456789abcdef0 ",
			wantKind: "ami",
			wantID:   "ami-0123456789abcdef0",
		},
		{
			name:     "cyclonedx_host",
			format:   FormatCycloneDX,
			raw:      cdxHostRaw,
			inKind:   "host",
			inID:     "i-0123456789abcdef0",
			wantKind: "host",
			wantID:   "i-0123456789abcdef0",
		},
		{
			name:     "spdx_ec2",
			format:   FormatSPDX,
			raw:      spdxHostRaw,
			inKind:   "EC2",
			inID:     "i-0123456789abcdef0",
			wantKind: "ec2",
			wantID:   "i-0123456789abcdef0",
		},
		{
			name:     "spdx_vm_host",
			format:   FormatSPDX,
			raw:      spdxHostRaw,
			inKind:   "vm_host",
			inID:     "vm-host-prod-01",
			wantKind: "vm_host",
			wantID:   "vm-host-prod-01",
		},
	}

	for _, tc := range cases {
		t.Run("set/"+tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := validFixtureContext()
			ctx.SubjectKind = tc.inKind
			ctx.SubjectID = tc.inID

			var first, second []Envelope
			var err error
			if tc.format == FormatCycloneDX {
				first, err = CycloneDXFixtureEnvelopes(tc.raw, ctx)
				if err == nil {
					second, err = CycloneDXFixtureEnvelopes(tc.raw, ctx)
				}
			} else {
				first, err = SPDXFixtureEnvelopes(tc.raw, ctx)
				if err == nil {
					second, err = SPDXFixtureEnvelopes(tc.raw, ctx)
				}
			}
			if err != nil {
				t.Fatalf("envelopes error = %v", err)
			}

			byKind := envelopesByKind(first)
			doc := byKind[SBOMDocumentFactKind][0]
			assertPayload(t, doc.Payload, "subject_kind", tc.wantKind)
			assertPayload(t, doc.Payload, "subject_id", tc.wantID)

			anchors, ok := doc.Payload["correlation_anchors"].([]string)
			if !ok {
				t.Fatalf("correlation_anchors type = %T, want []string", doc.Payload["correlation_anchors"])
			}
			if !slices.Contains(anchors, tc.wantID) {
				t.Fatalf("correlation_anchors = %v, want %q present", anchors, tc.wantID)
			}
			if !slices.IsSorted(anchors) {
				t.Fatalf("correlation_anchors = %v is not sorted", anchors)
			}

			// Host-subject documents without container digests must not emit
			// spurious missing_subject warnings.
			if containsString(warningReasons(byKind[SBOMWarningFactKind]), string(WarningReasonMissingSubject)) {
				t.Fatalf("unexpected missing_subject warning for host subject (%q, %q)", tc.wantKind, tc.wantID)
			}

			decoded, err := factschema.DecodeSBOMDocument(factschema.Envelope{
				FactKind:      doc.FactKind,
				SchemaVersion: doc.SchemaVersion,
				Payload:       doc.Payload,
			})
			if err != nil {
				t.Fatalf("DecodeSBOMDocument() error = %v", err)
			}
			if decoded.SubjectKind == nil || *decoded.SubjectKind != tc.wantKind {
				t.Fatalf("decoded SubjectKind = %v, want %q", decoded.SubjectKind, tc.wantKind)
			}
			if decoded.SubjectID == nil || *decoded.SubjectID != tc.wantID {
				t.Fatalf("decoded SubjectID = %v, want %q", decoded.SubjectID, tc.wantID)
			}

			secondDoc := envelopesByKind(second)[SBOMDocumentFactKind][0]
			if doc.StableFactKey != secondDoc.StableFactKey || doc.FactID != secondDoc.FactID {
				t.Fatalf("non-deterministic keys: first=(%q,%q) second=(%q,%q)", doc.StableFactKey, doc.FactID, secondDoc.StableFactKey, secondDoc.FactID)
			}
			firstJSON, _ := json.Marshal(doc.Payload)
			secondJSON, _ := json.Marshal(secondDoc.Payload)
			if !bytes.Equal(firstJSON, secondJSON) {
				t.Fatalf("non-deterministic payload:\n  first=%s\n  second=%s", firstJSON, secondJSON)
			}
		})
	}
}

func TestContainerImageSubjectWithoutDigestStillWarnsMissingSubject(t *testing.T) {
	t.Parallel()

	ctx := validFixtureContext()
	ctx.SubjectKind = SubjectKindContainerImage
	ctx.SubjectID = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

	cdxEnvs := mustCDXEnvelopes(t, readFixture(t, "testdata/cyclonedx_missing_subject.json"), ctx)
	if !containsString(warningReasons(envelopesByKind(cdxEnvs)[SBOMWarningFactKind]), string(WarningReasonMissingSubject)) {
		t.Fatal("cyclonedx container_image without digest did not emit missing_subject warning")
	}
	spdxEnvs := mustSPDXEnvelopes(t, readFixture(t, "testdata/spdx_missing_subject.json"), ctx)
	if !containsString(warningReasons(envelopesByKind(spdxEnvs)[SBOMWarningFactKind]), string(WarningReasonMissingSubject)) {
		t.Fatal("spdx container_image without digest did not emit missing_subject warning")
	}
}

func TestMalformedDocumentsPreserveConfiguredHostSubject(t *testing.T) {
	t.Parallel()

	ctx := validFixtureContext()
	ctx.SubjectKind = SubjectKindAMI
	ctx.SubjectID = "ami-0123456789abcdef0"

	cdxDoc := envelopesByKind(mustCDXEnvelopes(t, readFixture(t, "testdata/cyclonedx_malformed.json"), ctx))[SBOMDocumentFactKind][0]
	assertPayload(t, cdxDoc.Payload, "parse_status", string(ParseStatusMalformed))
	assertPayload(t, cdxDoc.Payload, "subject_kind", SubjectKindAMI)
	assertPayload(t, cdxDoc.Payload, "subject_id", "ami-0123456789abcdef0")

	spdxDoc := envelopesByKind(mustSPDXEnvelopes(t, readFixture(t, "testdata/spdx_malformed.json"), ctx))[SBOMDocumentFactKind][0]
	assertPayload(t, spdxDoc.Payload, "parse_status", string(ParseStatusMalformed))
	assertPayload(t, spdxDoc.Payload, "subject_kind", SubjectKindAMI)
	assertPayload(t, spdxDoc.Payload, "subject_id", "ami-0123456789abcdef0")
}

func TestFixtureEnvelopesRejectInvalidSubjectContext(t *testing.T) {
	t.Parallel()

	for name, mutate := range map[string]func(*FixtureContext){
		"half_kind":        func(c *FixtureContext) { c.SubjectKind = "ami" },
		"half_id":          func(c *FixtureContext) { c.SubjectID = "ami-0123456789abcdef0" },
		"unknown_kind":     func(c *FixtureContext) { c.SubjectKind = "unknown"; c.SubjectID = "id-1" },
		"whitespace_id":    func(c *FixtureContext) { c.SubjectKind = "host"; c.SubjectID = "bad host" },
		"credential_in_id": func(c *FixtureContext) { c.SubjectKind = "host"; c.SubjectID = "https://u:p@host/id" },
		"ami_with_ec2_id":  func(c *FixtureContext) { c.SubjectKind = "ami"; c.SubjectID = "i-0123456789abcdef0" },
		"ec2_with_ami_id":  func(c *FixtureContext) { c.SubjectKind = "ec2"; c.SubjectID = "ami-0123456789abcdef0" },
		"host_with_digest": func(c *FixtureContext) {
			c.SubjectKind = "host"
			c.SubjectID = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
		},
		"container_image_pinned_ref": func(c *FixtureContext) {
			c.SubjectKind = "container_image"
			c.SubjectID = "ghcr.io/org/app@sha256:1111111111111111111111111111111111111111111111111111111111111111"
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := validFixtureContext()
			mutate(&ctx)
			if _, err := CycloneDXFixtureEnvelopes([]byte("{}"), ctx); err == nil {
				t.Fatalf("CycloneDXFixtureEnvelopes() error = nil for %s", name)
			}
			if _, err := SPDXFixtureEnvelopes([]byte("{}"), ctx); err == nil {
				t.Fatalf("SPDXFixtureEnvelopes() error = nil for %s", name)
			}
		})
	}
}

func TestValidateAndNormalizeSubjectKindParity(t *testing.T) {
	t.Parallel()

	validCases := []struct {
		kind string
		id   string
	}{
		{SubjectKindAMI, "ami-0123ABC_def-0"},
		{SubjectKindAMI, "arn:aws:ec2:us-east-1:123456789012:image/ami-0123456789abcdef0"},
		{SubjectKindEC2, "arn:aws:ec2:us-east-1:123456789012:instance/i-0123456789abcdef0"},
		{SubjectKindEC2Instance, "i-0123456789abcdef0"},
		{SubjectKindHost, "host-prod-01"},
		{SubjectKindVMHost, "vm-host-01"},
		{SubjectKindContainerImage, "sha256:" + strings.Repeat("a", 64)},
		{SubjectKindContainerImage, "sha384:" + strings.Repeat("b", 96)},
		{SubjectKindContainerImage, "sha512:" + strings.Repeat("C", 128)},
	}
	for _, tc := range validCases {
		if gotKind, gotID, err := ValidateAndNormalizeSubject(tc.kind, tc.id); err != nil {
			t.Errorf("ValidateAndNormalizeSubject(%q, %q) error = %v", tc.kind, tc.id, err)
		} else if gotKind != tc.kind || gotID != tc.id {
			t.Errorf("ValidateAndNormalizeSubject(%q, %q) = (%q, %q)", tc.kind, tc.id, gotKind, gotID)
		}
	}

	const canary = "SECRET-CANARY-4421"
	invalidCases := []struct {
		kind string
		id   string
	}{
		{"bad-" + canary, "ami-0123456789abcdef0"},
		{SubjectKindAMI, "ami-"},
		{SubjectKindAMI, "ami-bad." + canary},
		{SubjectKindAMI, "arn:aws:ec2:us-east-1:123456789012:image/ami-"},
		{SubjectKindAMI, "arn:aws:ec2:us-east-1:123456789012:instance/i-0123456789abcdef0"},
		{SubjectKindEC2, "i-"},
		{SubjectKindEC2Instance, "arn:aws:ec2:us-east-1:123456789012:instance/i-"},
		{SubjectKindEC2Instance, "arn:aws:ec2:us-east-1:123456789012:image/ami-0123456789abcdef0"},
		{SubjectKindHost, "sha256:" + canary},
		{SubjectKindVMHost, "sha384:" + canary},
		{SubjectKindContainerImage, "not-a-digest"},
		{SubjectKindContainerImage, "md5:d41d8cd98f00b204e9800998ecf8427e"},
		{SubjectKindContainerImage, "sha256:1234"},
		{SubjectKindContainerImage, "sha256:" + strings.Repeat("g", 64)},
	}
	for _, tc := range invalidCases {
		_, _, err := ValidateAndNormalizeSubject(tc.kind, tc.id)
		if err == nil {
			t.Errorf("ValidateAndNormalizeSubject(%q, %q) error = nil, want failure", tc.kind, tc.id)
			continue
		}
		if strings.Contains(err.Error(), tc.id) || strings.Contains(strings.ToLower(err.Error()), strings.ToLower(canary)) {
			t.Errorf("ValidateAndNormalizeSubject(%q, %q) error = %q leaked input", tc.kind, tc.id, err)
		}
	}
}

func mustCDXEnvelopes(t *testing.T, raw []byte, ctx FixtureContext) []Envelope {
	t.Helper()
	envs, err := CycloneDXFixtureEnvelopes(raw, ctx)
	if err != nil {
		t.Fatalf("CycloneDXFixtureEnvelopes() error = %v", err)
	}
	return envs
}

func mustSPDXEnvelopes(t *testing.T, raw []byte, ctx FixtureContext) []Envelope {
	t.Helper()
	envs, err := SPDXFixtureEnvelopes(raw, ctx)
	if err != nil {
		t.Fatalf("SPDXFixtureEnvelopes() error = %v", err)
	}
	return envs
}

func TestValidateAndNormalizeSubjectRejectsOpaqueAuthorityAndMalformedCredentialIDs(t *testing.T) {
	t.Parallel()

	const canary = "sbom-subject-secret-canary"
	for _, raw := range []string{
		"svc:" + canary + "@host.internal:5432/node",
		"https://user:" + canary + "@host.internal:notaport/node",
	} {
		_, _, err := ValidateAndNormalizeSubject(SubjectKindHost, raw)
		if err == nil {
			t.Fatalf("ValidateAndNormalizeSubject(host, %q) = nil, want error", raw)
		}
		if strings.Contains(err.Error(), canary) {
			t.Fatalf("error leaked secret canary: %v", err)
		}
	}
}
