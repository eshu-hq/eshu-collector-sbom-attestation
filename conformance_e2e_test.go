// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
	"github.com/eshu-hq/eshu-sdk/factschema/fixturepack"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/document"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/sigverify"
)

var conformanceObservedAt = time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)

// TestEndToEndConformanceCoversAllEightFactKinds runs the real Handler.Handle
// path against a deterministic local HTTP server, verifies all 8 emitted fact
// kinds against the shipped manifest.yaml and factschema/fixturepack schemas
// via conformance.Run(ModeFixture), and proves negative schema mutations fail
// closed with FindingPayloadSchemaInvalid.
func TestEndToEndConformanceCoversAllEightFactKinds(t *testing.T) {
	t.Parallel()

	manifest := loadManifest(t)
	if manifest.Metadata.Version != manifestVersion {
		t.Fatalf("manifest version = %q, want %q", manifest.Metadata.Version, manifestVersion)
	}
	if len(manifest.Spec.CollectorKinds) != 1 || manifest.Spec.CollectorKinds[0] != runtime.CollectorKind {
		t.Fatalf("manifest collectorKinds = %v, want [%q]", manifest.Spec.CollectorKinds, runtime.CollectorKind)
	}

	cdxBody, err := os.ReadFile("document/testdata/cyclonedx_image_subject.json")
	if err != nil {
		t.Fatalf("os.ReadFile(cyclonedx_image_subject.json) error = %v", err)
	}
	spdxBody, err := os.ReadFile("document/testdata/spdx_image_subject.json")
	if err != nil {
		t.Fatalf("os.ReadFile(spdx_image_subject.json) error = %v", err)
	}
	malformedBody, err := os.ReadFile("document/testdata/cyclonedx_malformed.json")
	if err != nil {
		t.Fatalf("os.ReadFile(cyclonedx_malformed.json) error = %v", err)
	}
	signedSLSA, pubKeyPEM := conformanceSignedSLSA(t)

	routes := map[string][]byte{
		"/cyclonedx.json": cdxBody,
		"/spdx.json":      spdxBody,
		"/slsa-dsse.json": signedSLSA,
		"/malformed.json": malformedBody,
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := routes[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	t.Cleanup(server.Close)

	config := map[string]any{
		"collector_instance_id": "sbom-conformance-e2e",
		"targets": []any{
			map[string]any{
				"scope_id":        "sbom://e2e/cyclonedx",
				"source_type":     "configured_source",
				"artifact_kind":   "sbom",
				"document_format": "cyclonedx",
				"document_url":    server.URL + "/cyclonedx.json",
			},
			map[string]any{
				"scope_id":        "sbom://e2e/spdx",
				"source_type":     "configured_source",
				"artifact_kind":   "sbom",
				"document_format": "spdx",
				"document_url":    server.URL + "/spdx.json",
			},
			map[string]any{
				"scope_id":              "sbom://e2e/slsa-attestation",
				"source_type":           "configured_source",
				"artifact_kind":         "attestation",
				"document_format":       "in_toto",
				"document_url":          server.URL + "/slsa-dsse.json",
				"subject_digest":        "sha256:1111111111111111111111111111111111111111111111111111111111111111",
				"verification_policy":   "cosign-key",
				"cosign_public_key_env": "CONFORMANCE_COSIGN_PUBKEY",
			},
			map[string]any{
				"scope_id":        "sbom://e2e/malformed",
				"source_type":     "configured_source",
				"artifact_kind":   "sbom",
				"document_format": "cyclonedx",
				"document_url":    server.URL + "/malformed.json",
			},
		},
	}

	handler := Handler{
		Getenv: func(key string) string {
			if key == "CONFORMANCE_COSIGN_PUBKEY" {
				return pubKeyPEM
			}
			return ""
		},
		Now: func() time.Time { return conformanceObservedAt },
	}

	scopes := []struct {
		scopeID      string
		generationID string
	}{
		{"sbom://e2e/cyclonedx", "sbom-attestation:e2e-gen-1"},
		{"sbom://e2e/spdx", "sbom-attestation:e2e-gen-2"},
		{"sbom://e2e/slsa-attestation", "sbom-attestation:e2e-gen-3"},
		{"sbom://e2e/malformed", "sbom-attestation:e2e-gen-4"},
	}

	results := make([]sdk.Result, 0, len(scopes))
	emittedKinds := map[string]int{}
	for i, s := range scopes {
		claim := sdk.Claim{
			ComponentID:   manifest.Metadata.ID,
			InstanceID:    "sbom-conformance-e2e",
			CollectorKind: runtime.CollectorKind,
			SourceSystem:  runtime.CollectorKind,
			Scope:         sdk.Scope{ID: s.scopeID, Kind: runtime.ScopeKind},
			SourceRunID:   "run-conformance-e2e",
			GenerationID:  s.generationID,
			WorkItemID:    "work-conformance-e2e-" + s.generationID,
			FencingToken:  "11",
			Attempt:       1,
			Deadline:      conformanceObservedAt.Add(time.Hour),
			ConfigHandle:  "e2e-config:sbom-attestation",
		}
		result, err := handler.Handle(context.Background(), sdk.Request{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
			Claim:           claim,
			Config:          config,
		})
		if err != nil {
			t.Fatalf("scope[%d] %s: Handle() error = %v", i, s.scopeID, err)
		}
		if result.State != sdk.ResultComplete {
			t.Fatalf("scope[%d] %s: State = %q, want complete (statuses=%+v)", i, s.scopeID, result.State, result.Statuses)
		}
		if len(result.Facts) == 0 {
			t.Fatalf("scope[%d] %s: emitted 0 facts", i, s.scopeID)
		}
		for _, fact := range result.Facts {
			emittedKinds[fact.Kind]++
		}
		results = append(results, result)
	}

	// Assert ALL 8 declared fact kinds were actually emitted end-to-end.
	for _, kind := range document.SBOMAttestationFactKinds() {
		if emittedKinds[kind] == 0 {
			t.Fatalf("end-to-end results missed fact kind %q (emitted=%v)", kind, emittedKinds)
		}
	}

	coreFacts, schemas := e2eCoreFactsAndSchemas(t, manifest)

	// 1. Validate the unmodified manifest.yaml with host-owned ReservedFactKinds and CoreFacts.
	coreReport := conformance.Run(conformance.Request{
		Mode:              conformance.ModeFixture,
		Manifest:          manifest,
		Fixtures:          results,
		ReservedFactKinds: document.SBOMAttestationFactKinds(),
		CoreFacts:         coreFacts,
		PayloadSchemas:    schemas,
	})
	if !coreReport.OK() {
		t.Fatalf("core-facts conformance.Run() status=%q findings=%+v", coreReport.Status, coreReport.Findings)
	}

	// 2. Fail-closed check: declaring a non-source-evidence reducer phase
	// without trusted CoreFacts must fail with missing_reducer_consumer.
	noCorePhaseReport := conformance.Run(conformance.Request{
		Mode:           conformance.ModeFixture,
		Manifest:       manifest,
		Fixtures:       results,
		PayloadSchemas: schemas,
	})
	if noCorePhaseReport.OK() {
		t.Fatal("conformance.Run() without CoreFacts passed for sbom_attestation_attachment, want missing_reducer_consumer")
	}
	if !hasFindingCode(noCorePhaseReport, conformance.FindingMissingReducerConsumer) {
		t.Fatalf("findings = %+v, want %q", noCorePhaseReport.Findings, conformance.FindingMissingReducerConsumer)
	}

	// 3. Fail-closed check: ReservedFactKinds without CoreFacts must fail with manifest_invalid.
	unauthReport := conformance.Run(conformance.Request{
		Mode:              conformance.ModeFixture,
		Manifest:          manifest,
		Fixtures:          results,
		ReservedFactKinds: document.SBOMAttestationFactKinds(),
		PayloadSchemas:    schemas,
	})
	if unauthReport.OK() {
		t.Fatal("conformance.Run() with ReservedFactKinds and nil CoreFacts passed, want manifest_invalid")
	}
	if !hasFindingCode(unauthReport, conformance.FindingManifestInvalid) {
		t.Fatalf("findings = %+v, want %q", unauthReport.Findings, conformance.FindingManifestInvalid)
	}

	// 4. Negative schema proofs: deleting a required field or mutating a field
	// to the wrong type must fail conformance.Run with payload_schema_invalid.
	for name, mutate := range map[string]func(payload map[string]any){
		"missing_required_field": func(payload map[string]any) {
			delete(payload, "document_id")
		},
		"wrong_field_type": func(payload map[string]any) {
			payload["parse_status"] = 12345
		},
	} {
		t.Run("negative/"+name, func(t *testing.T) {
			t.Parallel()
			mutated := cloneResults(t, results)
			var mutatedOne bool
			for i := range mutated {
				for j := range mutated[i].Facts {
					if mutated[i].Facts[j].Kind == document.SBOMDocumentFactKind {
						mutate(mutated[i].Facts[j].Payload)
						mutatedOne = true
						break
					}
				}
				if mutatedOne {
					break
				}
			}
			if !mutatedOne {
				t.Fatal("no sbom.document fact found to mutate")
			}
			badReport := conformance.Run(conformance.Request{
				Mode:              conformance.ModeFixture,
				Manifest:          manifest,
				Fixtures:          mutated,
				ReservedFactKinds: document.SBOMAttestationFactKinds(),
				CoreFacts:         coreFacts,
				PayloadSchemas:    schemas,
			})
			if badReport.OK() {
				t.Fatalf("mutated fixture (%s) passed conformance.Run, want %q finding", name, conformance.FindingPayloadSchemaInvalid)
			}
			if !hasFindingCode(badReport, conformance.FindingPayloadSchemaInvalid) {
				t.Fatalf("mutated fixture (%s) findings = %+v, want %q", name, badReport.Findings, conformance.FindingPayloadSchemaInvalid)
			}
		})
	}
}

func e2eCoreFactsAndSchemas(t *testing.T, manifest conformance.Manifest) (*conformance.CoreFactContext, map[string]json.RawMessage) {
	t.Helper()

	authorizations := make([]conformance.CoreFactAuthorization, 0, len(manifest.Spec.EmittedFacts))
	schemas := make(map[string]json.RawMessage, len(manifest.Spec.EmittedFacts))
	for _, family := range manifest.Spec.EmittedFacts {
		schema, ok := fixturepack.SchemaFor(family.Kind)
		if !ok {
			t.Fatalf("pinned fixture pack ships no schema for %q", family.Kind)
		}
		schemas[family.Kind] = schema
		authorizations = append(authorizations, conformance.CoreFactAuthorization{
			Kind: family.Kind,
			Emissions: []conformance.CoreFactEmission{{
				CollectorKind:  runtime.CollectorKind,
				SchemaVersions: family.SchemaVersions,
			}},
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

func conformanceSignedSLSA(t *testing.T) ([]byte, string) {
	t.Helper()

	statement := []byte(`{
		"_type": "https://in-toto.io/Statement/v1",
		"subject": [{
			"name": "registry.example.test/library/conformance",
			"digest": {"sha256": "1111111111111111111111111111111111111111111111111111111111111111"}
		}],
		"predicateType": "https://slsa.dev/provenance/v1",
		"predicate": {
			"runDetails": {
				"builder": {"id": "https://github.com/actions/runner/v1"}
			}
		}
	}`)
	seed := sha256.Sum256([]byte("eshu sbom-attestation conformance e2e test seed"))
	key := ed25519.NewKeyFromSeed(seed[:])
	sig := ed25519.Sign(key, sigverify.PAE(sigverify.InTotoPayloadType, statement))
	envelope, err := json.Marshal(map[string]any{
		"payloadType": sigverify.InTotoPayloadType,
		"payload":     base64.StdEncoding.EncodeToString(statement),
		"signatures":  []any{map[string]any{"keyid": "", "sig": base64.StdEncoding.EncodeToString(sig)}},
	})
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey() error = %v", err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	return envelope, pubPEM
}

func cloneResults(t *testing.T, results []sdk.Result) []sdk.Result {
	t.Helper()

	raw, err := json.Marshal(results)
	if err != nil {
		t.Fatalf("json.Marshal(results) error = %v", err)
	}
	var cloned []sdk.Result
	if err := json.Unmarshal(raw, &cloned); err != nil {
		t.Fatalf("json.Unmarshal(results) error = %v", err)
	}
	return cloned
}

func hasFindingCode(report conformance.Report, code conformance.FindingCode) bool {
	for _, f := range report.Findings {
		if f.Code == code {
			return true
		}
	}
	return false
}
