// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package document

import (
	"strings"
	"testing"
	"time"

	"github.com/eshu-hq/eshu-sdk/factschema"
)

func TestSPDXFixtureBuildsReducerConsumableFacts(t *testing.T) {
	t.Parallel()

	raw := readFixture(t, "testdata/spdx_image_subject.json")
	observedAt := time.Date(2026, 5, 15, 12, 0, 0, 0, time.UTC)
	envelopes, err := SPDXFixtureEnvelopes(raw, FixtureContext{
		ScopeID:             "sbom://registry.example.com/library/example@sha256:1111",
		GenerationID:        "gen-1",
		CollectorInstanceID: "fixture-spdx",
		FencingToken:        43,
		ObservedAt:          observedAt,
		SourceURI:           "https://example.com/sboms/spdx_image_subject.json",
		SourceRecordID:      "https://example.com/spdx/example-1.2.3-7d83",
	})
	if err != nil {
		t.Fatalf("SPDXFixtureEnvelopes() error = %v", err)
	}
	byKind := envelopesByKind(envelopes)

	docs := byKind[SBOMDocumentFactKind]
	if len(docs) != 1 {
		t.Fatalf("document facts = %d, want 1", len(docs))
	}
	doc := docs[0]
	assertCommonEnvelope(t, doc, observedAt)
	assertPayload(t, doc.Payload, "format", string(FormatSPDX))
	assertPayload(t, doc.Payload, "spec_version", "SPDX-2.3")
	assertPayload(t, doc.Payload, "document_namespace", "https://example.com/spdx/example-1.2.3-7d83")
	assertPayload(t, doc.Payload, "parse_status", string(ParseStatusParsed))
	assertPayload(t, doc.Payload, "subject_digest", "sha256:1111111111111111111111111111111111111111111111111111111111111111")

	components := byKind[SBOMComponentFactKind]
	// Expect 5 components: Image, lodash, lodash-dup, requests, alpine (noident dropped).
	if len(components) != 5 {
		t.Fatalf("component facts = %d, want 5", len(components))
	}
	componentByPURL := indexComponentsByPURL(components)
	requests, ok := componentByPURL["pkg:pypi/requests@2.31.0"]
	if !ok {
		t.Fatalf("expected requests component, got %#v", componentByPURL)
	}
	assertPayload(t, requests.Payload, "cpe", "cpe:2.3:a:python-requests:requests:2.31.0:*:*:*:*:*:*:*")

	deps := byKind[SBOMDependencyRelationshipFactKind]
	// CONTAINS lodash, CONTAINS requests, DEPENDS_ON requests → 3 edges.
	if len(deps) != 3 {
		t.Fatalf("dependency facts = %d, want 3", len(deps))
	}

	refs := byKind[SBOMExternalReferenceFactKind]
	if len(refs) == 0 {
		t.Fatalf("expected external reference facts")
	}

	warnings := byKind[SBOMWarningFactKind]
	reasons := warningReasons(warnings)
	wantReasons := []string{
		string(WarningReasonDuplicateComponent),
		string(WarningReasonComponentMissingIdentity),
	}
	for _, want := range wantReasons {
		if !containsString(reasons, want) {
			t.Fatalf("warning reasons missing %q in %#v", want, reasons)
		}
	}
}

func TestSPDXFixtureMissingSubjectEmitsWarning(t *testing.T) {
	t.Parallel()

	raw := readFixture(t, "testdata/spdx_missing_subject.json")
	envelopes, err := SPDXFixtureEnvelopes(raw, validFixtureContext())
	if err != nil {
		t.Fatalf("SPDXFixtureEnvelopes() error = %v", err)
	}
	byKind := envelopesByKind(envelopes)
	doc := byKind[SBOMDocumentFactKind][0]
	if got := doc.Payload["subject_digest"]; got != "" {
		t.Fatalf("subject_digest = %q, want empty for missing-subject document", got)
	}
	if !containsString(warningReasons(byKind[SBOMWarningFactKind]), string(WarningReasonMissingSubject)) {
		t.Fatalf("expected missing_subject warning, got %#v", byKind[SBOMWarningFactKind])
	}
}

func TestSPDXFixtureMalformedEmitsUnparseableDocument(t *testing.T) {
	t.Parallel()

	raw := readFixture(t, "testdata/spdx_malformed.json")
	envelopes, err := SPDXFixtureEnvelopes(raw, validFixtureContext())
	if err != nil {
		t.Fatalf("SPDXFixtureEnvelopes() error = %v", err)
	}
	byKind := envelopesByKind(envelopes)
	if len(byKind[SBOMDocumentFactKind]) != 1 {
		t.Fatalf("malformed spdx should emit one document fact, got %d", len(byKind[SBOMDocumentFactKind]))
	}
	if got := byKind[SBOMDocumentFactKind][0].Payload["parse_status"]; got != string(ParseStatusMalformed) {
		t.Fatalf("parse_status = %v, want %q", got, ParseStatusMalformed)
	}
	if !containsString(warningReasons(byKind[SBOMWarningFactKind]), string(WarningReasonMalformedDocument)) {
		t.Fatalf("expected malformed_document warning, got %#v", byKind[SBOMWarningFactKind])
	}
}

func TestSPDXFixtureRejectsSPDX3JSONLDAsMalformed(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		raw         []byte
		wantSubstrs []string
	}{
		{
			name:        "spdx_3_0_1_jsonld_fixture",
			raw:         readFixture(t, "testdata/spdx3_jsonld.json"),
			wantSubstrs: []string{"spdx 3.0", "json-ld", "unsupported"},
		},
		{
			name:        "spdx_3_0_array_context_and_graph",
			raw:         []byte(`{"@context":["https://spdx.org/rdf/3.0.1/spdx-context.jsonld",{"ext":"https://example.org/ext#"}],"@graph":[{"type":"SpdxDocument","spdxId":"urn:spdx:doc:1"}]}`),
			wantSubstrs: []string{"spdx 3.0", "json-ld", "unsupported"},
		},
		{
			name:        "jsonld_custom_context_and_graph",
			raw:         []byte(`{"@context":"https://example.org/custom-context.jsonld","@graph":[{"type":"software_Package","name":"lodash"}]}`),
			wantSubstrs: []string{"spdx 3.0", "json-ld", "unsupported"},
		},
		{
			name:        "jsonld_context_only",
			raw:         []byte(`{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","type":"SpdxDocument","spdxId":"urn:spdx:doc:1"}`),
			wantSubstrs: []string{"spdx 3.0", "json-ld", "unsupported"},
		},
		{
			name:        "jsonld_graph_only",
			raw:         []byte(`{"@graph":[{"type":"software_Package","name":"lodash"}]}`),
			wantSubstrs: []string{"spdx 3.0", "json-ld", "unsupported"},
		},
		{
			name:        "explicit_spdx_3_version",
			raw:         []byte(`{"spdxVersion":"SPDX-3.0.1","packages":[]}`),
			wantSubstrs: []string{"spdx 3.0", "unsupported"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			envelopes, err := SPDXFixtureEnvelopes(tc.raw, validFixtureContext())
			if err != nil {
				t.Fatalf("SPDXFixtureEnvelopes() error = %v", err)
			}
			byKind := envelopesByKind(envelopes)
			if len(byKind[SBOMDocumentFactKind]) != 1 {
				t.Fatalf("document facts = %d, want 1", len(byKind[SBOMDocumentFactKind]))
			}
			if len(byKind[SBOMComponentFactKind]) != 0 {
				t.Fatalf("component facts = %d, want 0", len(byKind[SBOMComponentFactKind]))
			}
			doc := byKind[SBOMDocumentFactKind][0]
			assertPayload(t, doc.Payload, "parse_status", string(ParseStatusMalformed))
			assertPayload(t, doc.Payload, "component_count", 0)
			assertPayload(t, doc.Payload, "warning_count", 1)
			assertPayload(t, doc.Payload, "subject_digest", "")

			warnings := byKind[SBOMWarningFactKind]
			if len(warnings) != 1 {
				t.Fatalf("warning facts = %d, want 1", len(warnings))
			}
			warning := warnings[0]
			assertPayload(t, warning.Payload, "reason", string(WarningReasonMalformedDocument))
			summary := strings.ToLower(toString(warning.Payload["summary"]))
			for _, want := range tc.wantSubstrs {
				if !strings.Contains(summary, want) {
					t.Fatalf("warning summary %q missing %q", summary, want)
				}
			}

			decodedDoc, err := factschema.DecodeSBOMDocument(factschema.Envelope{
				FactKind:      doc.FactKind,
				SchemaVersion: doc.SchemaVersion,
				Payload:       doc.Payload,
			})
			if err != nil {
				t.Fatalf("DecodeSBOMDocument() error = %v", err)
			}
			if decodedDoc.ParseStatus == nil || *decodedDoc.ParseStatus != string(ParseStatusMalformed) {
				t.Fatalf("decoded ParseStatus = %v, want %q", decodedDoc.ParseStatus, ParseStatusMalformed)
			}
			decodedWarning, err := factschema.DecodeSBOMWarning(factschema.Envelope{
				FactKind:      warning.FactKind,
				SchemaVersion: warning.SchemaVersion,
				Payload:       warning.Payload,
			})
			if err != nil {
				t.Fatalf("DecodeSBOMWarning() error = %v", err)
			}
			if decodedWarning.Reason == nil || *decodedWarning.Reason != string(WarningReasonMalformedDocument) {
				t.Fatalf("decoded warning Reason = %v, want %q", decodedWarning.Reason, WarningReasonMalformedDocument)
			}
		})
	}
}

func TestSPDXFixtureMinimalSPDX2WithoutVersionStillParses(t *testing.T) {
	t.Parallel()

	raw := []byte(`{"SPDXID":"SPDXRef-DOCUMENT","packages":[{"SPDXID":"SPDXRef-Pkg","name":"leftpad","versionInfo":"1.0.0"}]}`)
	envelopes, err := SPDXFixtureEnvelopes(raw, validFixtureContext())
	if err != nil {
		t.Fatalf("SPDXFixtureEnvelopes() error = %v", err)
	}
	byKind := envelopesByKind(envelopes)
	doc := byKind[SBOMDocumentFactKind][0]
	assertPayload(t, doc.Payload, "parse_status", string(ParseStatusParsed))
	assertPayload(t, doc.Payload, "component_count", 1)
}

func TestSPDXFixtureValidatesBoundary(t *testing.T) {
	t.Parallel()
	cases := map[string]FixtureContext{
		"missing scope":      {GenerationID: "g", CollectorInstanceID: "c"},
		"missing generation": {ScopeID: "s", CollectorInstanceID: "c"},
		"missing collector":  {ScopeID: "s", GenerationID: "g"},
	}
	for name, ctx := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := SPDXFixtureEnvelopes([]byte("{}"), ctx); err == nil {
				t.Fatalf("expected validation error for %s", name)
			}
		})
	}
}
