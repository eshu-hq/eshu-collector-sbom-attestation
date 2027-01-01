// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package runtime

import (
	"context"
	"encoding/json"
	"os"
	"strconv"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	sdkcollector "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
	"github.com/eshu-hq/eshu-sdk/factschema"
	"github.com/eshu-hq/eshu-sdk/factschema/fixturepack"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/document"
)

// This file proves the SDK wire conversion and that every emitted fact
// payload satisfies the repository manifest and pinned fixture-pack schemas.

// loadProofManifest decodes the repository manifest.yaml so the conformance
// harness validates against the shipped single-kind manifest (version 0.3.1,
// collector kind sbom_attestation) rather than a drifted synthetic copy.
func loadProofManifest(t *testing.T) conformance.Manifest {
	t.Helper()

	raw, err := os.ReadFile("../manifest.yaml")
	if err != nil {
		t.Fatalf("os.ReadFile(../manifest.yaml) error = %v", err)
	}
	var manifest conformance.Manifest
	if err := yaml.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("yaml.Unmarshal(../manifest.yaml) error = %v", err)
	}
	if len(manifest.Spec.CollectorKinds) != 1 || manifest.Spec.CollectorKinds[0] != CollectorKind {
		t.Fatalf("manifest collectorKinds = %v, want [%q]", manifest.Spec.CollectorKinds, CollectorKind)
	}
	return manifest
}

func proofCoreFacts(t *testing.T, manifest conformance.Manifest) (*conformance.CoreFactContext, map[string]json.RawMessage) {
	t.Helper()

	authorizations := make([]conformance.CoreFactAuthorization, 0, len(manifest.Spec.EmittedFacts))
	schemas := map[string]json.RawMessage{}
	for _, family := range manifest.Spec.EmittedFacts {
		schema, ok := fixturepack.SchemaFor(family.Kind)
		if !ok {
			t.Fatalf("pinned fixture pack ships no schema for %q", family.Kind)
		}
		schemas[family.Kind] = schema
		emissions := []conformance.CoreFactEmission{{CollectorKind: CollectorKind, SchemaVersions: family.SchemaVersions}}
		authorizations = append(authorizations, conformance.CoreFactAuthorization{
			Kind:             family.Kind,
			Emissions:        emissions,
			ReducerPhases:    []string{"sbom_attestation_attachment"},
			PayloadSchemaRef: family.PayloadSchemaRef,
		})
	}
	return &conformance.CoreFactContext{
		ComponentID:      manifest.Metadata.ID,
		ComponentVersion: manifest.Metadata.Version,
		Facts:            authorizations,
	}, schemas
}

// proofClaim builds the host-owned work-item identity for one collected
// snapshot, matching the wire claim passed by the Eshu host.
func proofClaim(collected CollectedSnapshot, fencingToken int64) sdkcollector.Claim {
	observedAt := collected.Generation.ObservedAt
	return sdkcollector.Claim{
		ComponentID:   "dev.eshu.collector.sbom-attestation",
		InstanceID:    parityInstanceID,
		CollectorKind: CollectorKind,
		SourceSystem:  CollectorKind,
		Scope:         sdkcollector.Scope{ID: collected.Scope.ScopeID, Kind: collected.Scope.ScopeKind},
		SourceRunID:   "run-proof-1",
		GenerationID:  collected.Generation.GenerationID,
		WorkItemID:    "work-proof-1",
		FencingToken:  strconv.FormatInt(fencingToken, 10),
		Attempt:       1,
		Deadline:      observedAt.Add(time.Hour),
		ConfigHandle:  "proof-config:sbom-attestation",
	}
}

func proofSnapshots(t *testing.T) []sdkcollector.Result {
	t.Helper()

	plan := parityPlan(t)
	source := paritySource(t, plan)
	var fixtures []sdkcollector.Result
	for _, c := range plan {
		collected := parityCollect(t, source, c)
		claim := proofClaim(collected, parityFencingToken)
		result, err := ToSDKResult(claim, collected)
		if err != nil {
			t.Fatalf("ToSDKResult() error = %v", err)
		}
		fixtures = append(fixtures, result)
	}
	if len(fixtures) != len(plan) {
		t.Fatalf("fixtures = %d, want %d plan cases", len(fixtures), len(plan))
	}
	return fixtures
}

// TestExtractedSDKResultBoundary proves the SDK wire conversion: complete
// state, 1:1 envelope mapping with identity and source ref preserved
// (source system claim-aligned per the published contract), fencing
// round-trip failure closed, and exhaustion yielding a fact-free complete.
func TestExtractedSDKResultBoundary(t *testing.T) {
	t.Parallel()

	plan := parityPlan(t)
	source := paritySource(t, plan)
	collected := parityCollect(t, source, plan[0])
	claim := proofClaim(collected, parityFencingToken)
	result, err := ToSDKResult(claim, collected)
	if err != nil {
		t.Fatalf("ToSDKResult() error = %v", err)
	}
	if result.ProtocolVersion != sdkcollector.ProtocolVersionV1Alpha1 {
		t.Fatalf("ProtocolVersion = %q, want v1alpha1", result.ProtocolVersion)
	}
	if result.State != sdkcollector.ResultComplete {
		t.Fatalf("State = %q, want complete", result.State)
	}
	if len(result.Facts) != len(collected.Envelopes) {
		t.Fatalf("Facts = %d, want %d (1:1 envelope mapping)", len(result.Facts), len(collected.Envelopes))
	}
	for i, fact := range result.Facts {
		envelope := collected.Envelopes[i]
		if fact.Kind != envelope.FactKind || fact.StableKey != envelope.StableFactKey ||
			fact.SchemaVersion != envelope.SchemaVersion {
			t.Fatalf("fact[%d] identity mismatch: %v/%v/%v", i, fact.Kind, fact.StableKey, fact.SchemaVersion)
		}
		if fact.SourceRef.SourceSystem != claim.SourceSystem ||
			fact.SourceRef.ScopeID != envelope.SourceRef.ScopeID ||
			fact.SourceRef.GenerationID != envelope.SourceRef.GenerationID ||
			fact.SourceRef.FactKey != envelope.SourceRef.FactKey ||
			fact.SourceRef.URI != envelope.SourceRef.SourceURI ||
			fact.SourceRef.RecordID != envelope.SourceRef.SourceRecordID {
			t.Fatalf("fact[%d] source ref not preserved: %#v", i, fact.SourceRef)
		}
		if string(fact.SourceConfidence) != document.SourceConfidenceReported {
			t.Fatalf("fact[%d] confidence = %q, want reported", i, fact.SourceConfidence)
		}
	}

	bad := proofClaim(collected, parityFencingToken)
	bad.FencingToken = "not-an-int"
	if _, err := ToSDKResult(bad, collected); err == nil {
		t.Fatal("ToSDKResult with unparseable fencing token succeeded, want terminal caller error")
	}

	exhausted := ExhaustedResult(claim)
	if exhausted.State != sdkcollector.ResultComplete || len(exhausted.Facts) != 0 {
		t.Fatalf("ExhaustedResult = %#v, want complete with zero facts", exhausted)
	}
}

// TestExtractedPayloadsPassConformance proves every emitted fact payload
// satisfies the shipped manifest.yaml and JSON Schema shapes from the pinned
// fixture pack through conformance.Run(ModeFixture).
func TestExtractedPayloadsPassConformance(t *testing.T) {
	t.Parallel()

	manifest := loadProofManifest(t)
	coreFacts, schemas := proofCoreFacts(t, manifest)
	fixtures := proofSnapshots(t)
	for i, fixture := range fixtures {
		if err := conformance.ValidatePayloadSchemas(schemas, fixture); err != nil {
			t.Fatalf("fixture[%d] payload schema: %v", i, err)
		}
		if len(fixture.Facts) == 0 {
			t.Fatalf("fixture[%d] has no facts, want every emitted fact validated", i)
		}
	}

	report := conformance.Run(conformance.Request{
		Mode:              conformance.ModeFixture,
		Manifest:          manifest,
		Fixtures:          fixtures,
		ReservedFactKinds: document.SBOMAttestationFactKinds(),
		CoreFacts:         coreFacts,
		PayloadSchemas:    schemas,
	})
	if !report.OK() {
		t.Fatalf("core-facts conformance.Run() status=%q findings=%+v", report.Status, report.Findings)
	}

	// Negative proof: omitting host CoreFacts fails closed because the manifest
	// declares a core-owned reducer phase rather than source_evidence_only.
	withoutCoreFacts := conformance.Run(conformance.Request{
		Mode:              conformance.ModeFixture,
		Manifest:          manifest,
		Fixtures:          fixtures,
		ReservedFactKinds: document.SBOMAttestationFactKinds(),
		PayloadSchemas:    schemas,
	})
	if withoutCoreFacts.OK() {
		t.Fatal("conformance.Run() without CoreFacts unexpectedly succeeded; want missing_reducer_consumer")
	}
}

// TestExtractedHostSubjectPayloadsPassConformance proves CycloneDX, SPDX, and
// in-toto host/AMI subject payloads validate against the upgraded
// eshu-sdk/factschema fixture-pack schemas and round-trip through factschema
// decoders.
func TestExtractedHostSubjectPayloadsPassConformance(t *testing.T) {
	t.Parallel()

	manifest := loadProofManifest(t)
	_, schemas := proofCoreFacts(t, manifest)

	cdxRaw := readFixture(t, "../document/testdata/cyclonedx_missing_subject.json")
	spdxRaw := readFixture(t, "../document/testdata/spdx_missing_subject.json")
	inTotoRaw := []byte(`{
		"_type": "https://in-toto.io/Statement/v1",
		"subject": [{"name": "ami-0123456789abcdef0"}],
		"predicateType": "https://slsa.dev/provenance/v1",
		"predicate": {"runDetails": {"builder": {"id": "https://github.com/actions/runner/v1"}}}
	}`)

	cases := []struct {
		name           string
		artifactKind   ArtifactKind
		documentFormat DocumentFormat
		body           []byte
		subjectKind    string
		subjectID      string
		factKind       string
	}{
		{"cdx_ami", ArtifactKindSBOM, DocumentFormatCycloneDX, cdxRaw, "ami", "ami-0123456789abcdef0", document.SBOMDocumentFactKind},
		{"spdx_host", ArtifactKindSBOM, DocumentFormatSPDX, spdxRaw, "host", "i-0123456789abcdef0", document.SBOMDocumentFactKind},
		{"spdx_ec2_instance", ArtifactKindSBOM, DocumentFormatSPDX, spdxRaw, "ec2_instance", "i-0123456789abcdef0", document.SBOMDocumentFactKind},
		{"intoto_ec2", ArtifactKindAttestation, DocumentFormatInToto, inTotoRaw, "ec2", "i-0123456789abcdef0", document.AttestationStatementFactKind},
		{"intoto_vm_host", ArtifactKindAttestation, DocumentFormatInToto, inTotoRaw, "vm_host", "vm-host-prod-01", document.AttestationStatementFactKind},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			target := TargetConfig{
				ScopeID:        "sbom://conformance/" + tc.name,
				SourceType:     SourceTypeConfigured,
				ArtifactKind:   tc.artifactKind,
				DocumentFormat: tc.documentFormat,
				DocumentURL:    "https://example.com/" + tc.name + ".json",
				SubjectKind:    tc.subjectKind,
				SubjectID:      tc.subjectID,
			}
			source, err := NewClaimedSource(SourceConfig{
				CollectorInstanceID: parityInstanceID,
				Targets:             []TargetConfig{target},
				Provider:            &recordingProvider{doc: Document{Body: tc.body, ObservedAt: parityObservedAt}},
				Now:                 func() time.Time { return parityObservedAt },
			})
			if err != nil {
				t.Fatalf("NewClaimedSource() error = %v", err)
			}
			collected, ok, err := source.NextClaimed(context.Background(), testClaim(
				CollectorKind, parityInstanceID, target.ScopeID, "gen-conformance-"+tc.name, parityFencingToken,
			))
			if err != nil || !ok {
				t.Fatalf("NextClaimed() = (%v, %v), want ok", ok, err)
			}
			result, err := ToSDKResult(proofClaim(collected, parityFencingToken), collected)
			if err != nil {
				t.Fatalf("ToSDKResult() error = %v", err)
			}
			if err := conformance.ValidatePayloadSchemas(schemas, result); err != nil {
				t.Fatalf("ValidatePayloadSchemas() error = %v", err)
			}
			var checked bool
			for _, fact := range result.Facts {
				if fact.Kind != tc.factKind {
					continue
				}
				checked = true
				env := factschema.Envelope{FactKind: fact.Kind, SchemaVersion: fact.SchemaVersion, Payload: fact.Payload}
				if tc.factKind == document.SBOMDocumentFactKind {
					doc, err := factschema.DecodeSBOMDocument(env)
					if err != nil {
						t.Fatalf("DecodeSBOMDocument() error = %v", err)
					}
					if doc.SubjectKind == nil || *doc.SubjectKind != tc.subjectKind || doc.SubjectID == nil || *doc.SubjectID != tc.subjectID {
						t.Fatalf("decoded Subject = (%v, %v), want (%q, %q)", doc.SubjectKind, doc.SubjectID, tc.subjectKind, tc.subjectID)
					}
				} else {
					stmt, err := factschema.DecodeAttestationStatement(env)
					if err != nil {
						t.Fatalf("DecodeAttestationStatement() error = %v", err)
					}
					if stmt.SubjectKind == nil || *stmt.SubjectKind != tc.subjectKind || stmt.SubjectID == nil || *stmt.SubjectID != tc.subjectID {
						t.Fatalf("decoded Subject = (%v, %v), want (%q, %q)", stmt.SubjectKind, stmt.SubjectID, tc.subjectKind, tc.subjectID)
					}
				}
			}
			if !checked {
				t.Fatalf("result missing fact kind %q", tc.factKind)
			}
		})
	}
}
