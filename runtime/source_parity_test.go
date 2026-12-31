// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// Package runtime parity pin.
//
// These tests prove the claimed-source behavior that must be reproduced
// exactly: the same scopes, kinds, stable keys, fencing tokens, collector
// kinds, and payload bytes as the recorded fixture
// (testdata/parity-sbom-attestation.json, cut from a live run with the
// same fixed clock). The collector is claim-driven, so every scope is
// collected through ClaimedSource.NextClaimed with a fixed work item.
// Regenerate with UPDATE_PARITY=1, then rerun normally to verify the
// committed bytes. Grant enforcement and durable commit/lease semantics are
// host-owned and out of scope.

const parityFixturePath = "testdata/parity-sbom-attestation.json"

const (
	parityInstanceID   = "sbom-parity"
	parityFencingToken = int64(7)
)

var parityObservedAt = time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)

// parityProvider serves one fixed document per scope so every collection
// is byte-deterministic under the fixed clock.
type parityProvider struct {
	docs map[string]Document
}

func (p *parityProvider) FetchDocument(_ context.Context, target TargetConfig) (Document, error) {
	doc, ok := p.docs[target.ScopeID]
	if !ok {
		return Document{}, fmt.Errorf("parity provider has no document for scope %q", target.ScopeID)
	}
	return doc, nil
}

type parityCase struct {
	target       TargetConfig
	generationID string
	body         []byte
	sourceURI    string
}

// parityPlan rebuilds the exact inputs the fixture was cut from, so
// stable keys and payload bytes reproduce deterministically.
func parityPlan(t *testing.T) []parityCase {
	t.Helper()

	slsa := []byte(`{
		"_type": "https://in-toto.io/Statement/v1",
		"subject": [{
			"name": "registry.example.test/library/parity",
			"digest": {"sha256": "1111111111111111111111111111111111111111111111111111111111111111"}
		}],
		"predicateType": "https://slsa.dev/provenance/v1",
		"predicate": {
			"runDetails": {
				"builder": {"id": "https://github.com/actions/runner/v1"}
			}
		}
	}`)
	signedSLSA, slsaPolicy := paritySignedEnvelope(t, slsa)
	return []parityCase{
		{
			target: TargetConfig{
				ScopeID:        "sbom-attestation://parity/cyclonedx-configured",
				SourceType:     SourceTypeConfigured,
				ArtifactKind:   ArtifactKindSBOM,
				DocumentFormat: DocumentFormatCycloneDX,
				DocumentURL:    "https://user:secret@sbom.example.test/private/demo-cyclonedx.json?token=secret#frag",
				// Explicit record ID: credential-bearing record IDs are
				// refused, so the parity plan carries its own while the URI
				// still proves safeSourceURI redaction.
				SourceRecordID: "parity-demo-cyclonedx",
			},
			generationID: "sbom-attestation:parity-gen-1",
			body:         readFixture(t, "../document/testdata/cyclonedx_image_subject.json"),
			sourceURI:    "https://user:secret@sbom.example.test/private/demo-cyclonedx.json?token=secret#frag",
		},
		{
			target: TargetConfig{
				ScopeID:        "sbom-attestation://parity/spdx-referrer",
				SourceType:     SourceTypeOCIReferrer,
				ArtifactKind:   ArtifactKindSBOM,
				DocumentFormat: DocumentFormatSPDX,
				Provider:       "oci",
				Registry:       "https://registry.example.test",
				Repository:     "library/parity",
				SubjectDigest:  testSubjectDigest,
				ReferrerDigest: testReferrerDigest,
			},
			generationID: "sbom-attestation:parity-gen-2",
			body:         readFixture(t, "../document/testdata/spdx_image_subject.json"),
		},
		{
			target: TargetConfig{
				ScopeID:            "sbom-attestation://parity/slsa-attestation",
				SourceType:         SourceTypeOCIReferrer,
				ArtifactKind:       ArtifactKindAttestation,
				DocumentFormat:     DocumentFormatInToto,
				Provider:           "oci",
				Registry:           "https://registry.example.test",
				Repository:         "library/parity",
				SubjectDigest:      testSubjectDigest,
				ReferrerDigest:     testReferrerDigest,
				VerificationPolicy: "cosign-key",
				Verification:       slsaPolicy,
			},
			generationID: "sbom-attestation:parity-gen-3",
			body:         signedSLSA,
		},
		{
			target: TargetConfig{
				ScopeID:        "sbom-attestation://parity/malformed",
				SourceType:     SourceTypeConfigured,
				ArtifactKind:   ArtifactKindSBOM,
				DocumentFormat: DocumentFormatCycloneDX,
				DocumentURL:    "https://sbom.example.test/private/malformed.json",
			},
			generationID: "sbom-attestation:parity-gen-4",
			body:         readFixture(t, "../document/testdata/cyclonedx_malformed.json"),
			sourceURI:    "https://sbom.example.test/private/malformed.json",
		},
	}
}

// paritySource builds one claimed source over the plan with the fixed clock.
func paritySource(t *testing.T, plan []parityCase) *ClaimedSource {
	t.Helper()

	targets := make([]TargetConfig, 0, len(plan))
	docs := make(map[string]Document, len(plan))
	for _, c := range plan {
		targets = append(targets, c.target)
		docs[c.target.ScopeID] = Document{
			Body:       c.body,
			SourceURI:  c.sourceURI,
			ObservedAt: parityObservedAt,
		}
	}
	source, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: parityInstanceID,
		Targets:             targets,
		Provider:            &parityProvider{docs: docs},
		Now:                 func() time.Time { return parityObservedAt },
	})
	if err != nil {
		t.Fatalf("NewClaimedSource() error = %v", err)
	}
	return source
}

func parityCollect(t *testing.T, source *ClaimedSource, c parityCase) CollectedSnapshot {
	t.Helper()

	collected, ok, err := source.NextClaimed(context.Background(), testClaim(
		CollectorKind, parityInstanceID, c.target.ScopeID, c.generationID, parityFencingToken,
	))
	if err != nil {
		t.Fatalf("NextClaimed(%q) error = %v", c.target.ScopeID, err)
	}
	if !ok {
		t.Fatalf("NextClaimed(%q) ok = false, want true", c.target.ScopeID)
	}
	return collected
}

func parityDrain(collected CollectedSnapshot) []Envelope {
	envelopes := append([]Envelope(nil), collected.Envelopes...)
	slices.SortFunc(envelopes, func(a, b Envelope) int {
		return strings.Compare(a.StableFactKey, b.StableFactKey)
	})
	return envelopes
}

func parityKindMultiset(envelopes []Envelope) map[string]int {
	counts := map[string]int{}
	for _, envelope := range envelopes {
		counts[envelope.FactKind]++
	}
	return counts
}

func parityStableKeys(envelopes []Envelope) []string {
	keys := make([]string, 0, len(envelopes))
	for _, envelope := range envelopes {
		keys = append(keys, envelope.StableFactKey)
	}
	slices.Sort(keys)
	return keys
}

func parityCanonicalJSON(t *testing.T, payload map[string]any) []byte {
	t.Helper()

	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return raw
}

// parityAttrKey binds the host-enforced boundary attributes to the stable
// key. Payload bytes compare separately, so counts survive the int/float64
// JSON round-trip instead of failing on Go type identity.
func parityAttrKey(envelope Envelope) string {
	return strings.Join([]string{
		envelope.StableFactKey,
		envelope.FactKind,
		envelope.SchemaVersion,
		envelope.CollectorKind,
		string(envelope.SourceConfidence),
		envelope.SourceRef.SourceURI,
		envelope.SourceRef.SourceRecordID,
	}, "\x00")
}

type parityRecordedEnvelope struct {
	FactKind         string         `json:"fact_kind"`
	StableKey        string         `json:"stable_key"`
	SchemaVersion    string         `json:"schema_version"`
	CollectorKind    string         `json:"collector_kind"`
	FencingToken     int64          `json:"fencing_token"`
	SourceConfidence string         `json:"source_confidence"`
	SourceURI        string         `json:"source_uri"`
	SourceRecordID   string         `json:"source_record_id"`
	Payload          map[string]any `json:"payload"`
}

type parityRecordedScope struct {
	ScopeID      string                   `json:"scope_id"`
	GenerationID string                   `json:"generation_id"`
	Envelopes    []parityRecordedEnvelope `json:"envelopes"`
}

type parityFixture struct {
	Scopes []parityRecordedScope `json:"scopes"`
}

func parityRecord(collected CollectedSnapshot) parityRecordedScope {
	envelopes := parityDrain(collected)
	recorded := make([]parityRecordedEnvelope, 0, len(envelopes))
	for _, envelope := range envelopes {
		recorded = append(recorded, parityRecordedEnvelope{
			FactKind:         envelope.FactKind,
			StableKey:        envelope.StableFactKey,
			SchemaVersion:    envelope.SchemaVersion,
			CollectorKind:    envelope.CollectorKind,
			FencingToken:     envelope.FencingToken,
			SourceConfidence: string(envelope.SourceConfidence),
			SourceURI:        envelope.SourceRef.SourceURI,
			SourceRecordID:   envelope.SourceRef.SourceRecordID,
			Payload:          envelope.Payload,
		})
	}
	return parityRecordedScope{
		ScopeID:      collected.Scope.ScopeID,
		GenerationID: collected.Generation.GenerationID,
		Envelopes:    recorded,
	}
}

func parityLoadFixture(t *testing.T) parityFixture {
	t.Helper()

	raw, err := os.ReadFile(parityFixturePath)
	if err != nil {
		t.Fatalf("read fixture %s: %v (regenerate with UPDATE_PARITY=1)", parityFixturePath, err)
	}
	var fixture parityFixture
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&fixture); err != nil {
		t.Fatalf("decode fixture %s: %v", parityFixturePath, err)
	}
	return fixture
}
