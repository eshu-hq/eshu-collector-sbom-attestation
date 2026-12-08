// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/eshu-hq/eshu-sdk/factschema"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/document"
)

func TestClaimedSourceEmitsAndOmitsSubjectKindAndIDOnSBOMAndAttestation(t *testing.T) {
	t.Parallel()

	cdxHost := readFixture(t, "../document/testdata/cyclonedx_missing_subject.json")
	spdxHost := readFixture(t, "../document/testdata/spdx_missing_subject.json")
	inTotoHost := []byte(`{
		"_type": "https://in-toto.io/Statement/v1",
		"subject": [{"name": "ami-0123456789abcdef0"}],
		"predicateType": "https://slsa.dev/provenance/v1",
		"predicate": {"runDetails": {"builder": {"id": "https://github.com/actions/runner/v1"}}}
	}`)

	t.Run("attestation_without_subject_omits_keys", func(t *testing.T) {
		t.Parallel()
		target := baseSLSATarget()
		collected := collectAttestation(t, target, inTotoHost)
		stmt := requireFactKind(t, collected, document.AttestationStatementFactKind)
		if _, exists := stmt.Payload["subject_kind"]; exists {
			t.Fatalf("unexpected subject_kind in payload: %#v", stmt.Payload["subject_kind"])
		}
		if _, exists := stmt.Payload["subject_id"]; exists {
			t.Fatalf("unexpected subject_id in payload: %#v", stmt.Payload["subject_id"])
		}
		decoded, err := factschema.DecodeAttestationStatement(factschema.Envelope{
			FactKind:      stmt.FactKind,
			SchemaVersion: stmt.SchemaVersion,
			Payload:       stmt.Payload,
		})
		if err != nil {
			t.Fatalf("DecodeAttestationStatement() error = %v", err)
		}
		if decoded.SubjectKind != nil || decoded.SubjectID != nil {
			t.Fatalf("decoded Subject = (%v, %v), want (nil, nil)", decoded.SubjectKind, decoded.SubjectID)
		}
	})

	cases := []struct {
		name           string
		artifactKind   ArtifactKind
		documentFormat DocumentFormat
		body           []byte
		kind           string
		id             string
		wantKind       string
		wantID         string
		factKind       string
	}{
		{
			name:           "cyclonedx_ami",
			artifactKind:   ArtifactKindSBOM,
			documentFormat: DocumentFormatCycloneDX,
			body:           cdxHost,
			kind:           "ami",
			id:             "ami-0123456789abcdef0",
			wantKind:       "ami",
			wantID:         "ami-0123456789abcdef0",
			factKind:       document.SBOMDocumentFactKind,
		},
		{
			name:           "spdx_host",
			artifactKind:   ArtifactKindSBOM,
			documentFormat: DocumentFormatSPDX,
			body:           spdxHost,
			kind:           "host",
			id:             "i-0123456789abcdef0",
			wantKind:       "host",
			wantID:         "i-0123456789abcdef0",
			factKind:       document.SBOMDocumentFactKind,
		},
		{
			name:           "in_toto_ec2_instance",
			artifactKind:   ArtifactKindAttestation,
			documentFormat: DocumentFormatInToto,
			body:           inTotoHost,
			kind:           " EC2_INSTANCE ",
			id:             " i-0123456789abcdef0 ",
			wantKind:       "ec2_instance",
			wantID:         "i-0123456789abcdef0",
			factKind:       document.AttestationStatementFactKind,
		},
		{
			name:           "in_toto_malformed_preserves_subject",
			artifactKind:   ArtifactKindAttestation,
			documentFormat: DocumentFormatInToto,
			body:           []byte("{not-json"),
			kind:           "vm_host",
			id:             "vm-host-prod-01",
			wantKind:       "vm_host",
			wantID:         "vm-host-prod-01",
			factKind:       document.AttestationStatementFactKind,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			target := TargetConfig{
				ScopeID:        "sbom://host/" + tc.name,
				SourceType:     SourceTypeConfigured,
				ArtifactKind:   tc.artifactKind,
				DocumentFormat: tc.documentFormat,
				DocumentURL:    "https://example.com/" + tc.name + ".json",
				SubjectKind:    tc.kind,
				SubjectID:      tc.id,
			}
			source, err := NewClaimedSource(SourceConfig{
				CollectorInstanceID: "sbom-attestation-test",
				Targets:             []TargetConfig{target},
				Provider:            &recordingProvider{doc: Document{Body: tc.body, ObservedAt: fixedNow()}},
				Now:                 fixedNow,
			})
			if err != nil {
				t.Fatalf("NewClaimedSource() error = %v", err)
			}
			first := collectClaimed(t, source, target.ScopeID)
			second := collectClaimed(t, source, target.ScopeID)
			fact1 := requireFactKind(t, first, tc.factKind)
			fact2 := requireFactKind(t, second, tc.factKind)

			if got := payloadString(fact1.Payload, "subject_kind"); got != tc.wantKind {
				t.Fatalf("subject_kind = %q, want %q", got, tc.wantKind)
			}
			if got := payloadString(fact1.Payload, "subject_id"); got != tc.wantID {
				t.Fatalf("subject_id = %q, want %q", got, tc.wantID)
			}
			if fact1.StableFactKey != fact2.StableFactKey || fact1.FactID != fact2.FactID {
				t.Fatalf("duplicate claim changed stable identity: (%q,%q) vs (%q,%q)", fact1.StableFactKey, fact1.FactID, fact2.StableFactKey, fact2.FactID)
			}
			raw1, _ := json.Marshal(fact1.Payload)
			raw2, _ := json.Marshal(fact2.Payload)
			if !bytes.Equal(raw1, raw2) {
				t.Fatalf("duplicate claim emitted different payload bytes:\n  %s\n  %s", raw1, raw2)
			}

			if tc.factKind == document.AttestationStatementFactKind {
				decoded, err := factschema.DecodeAttestationStatement(factschema.Envelope{
					FactKind:      fact1.FactKind,
					SchemaVersion: fact1.SchemaVersion,
					Payload:       fact1.Payload,
				})
				if err != nil {
					t.Fatalf("DecodeAttestationStatement() error = %v", err)
				}
				if decoded.SubjectKind == nil || *decoded.SubjectKind != tc.wantKind || decoded.SubjectID == nil || *decoded.SubjectID != tc.wantID {
					t.Fatalf("decoded Statement subject = (%v, %v), want (%q, %q)", decoded.SubjectKind, decoded.SubjectID, tc.wantKind, tc.wantID)
				}
			}
		})
	}
}

func TestNewClaimedSourceRejectsInvalidSubjectConfig(t *testing.T) {
	t.Parallel()

	_, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "sbom-attestation-test",
		Targets: []TargetConfig{{
			ScopeID:        "sbom://host/invalid",
			SourceType:     SourceTypeConfigured,
			ArtifactKind:   ArtifactKindSBOM,
			DocumentFormat: DocumentFormatCycloneDX,
			DocumentURL:    "https://example.com/doc.json",
			SubjectKind:    "ami",
		}},
		Provider: &recordingProvider{},
	})
	if err == nil {
		t.Fatal("NewClaimedSource() error = nil, want subject validation error")
	}
}

func TestAttestationEnvelopesRejectInvalidSubjectDirectCall(t *testing.T) {
	t.Parallel()

	target := baseSLSATarget()
	target.SubjectKind = "unknown_kind"
	target.SubjectID = "id-1"
	if _, err := attestationEnvelopes(workItem{ScopeID: target.ScopeID, GenerationID: "g"}, target, []byte(`{}`), fixedNow(), "https://example.com", "rec-1"); err == nil {
		t.Fatal("attestationEnvelopes() error = nil, want subject validation failure")
	}
	if _, ok, err := (&ClaimedSource{
		collectorInstanceID: "sbom-attestation-test",
		targets:             map[string]TargetConfig{target.ScopeID: target},
		provider:            &recordingProvider{doc: Document{Body: []byte(`{}`), ObservedAt: fixedNow()}},
		now:                 fixedNow,
	}).NextClaimed(context.Background(), testClaim(CollectorKind, "sbom-attestation-test", target.ScopeID, "g", 1)); err == nil || ok {
		t.Fatalf("NextClaimed() = (%v, %v), want fail-closed error", ok, err)
	}
}
