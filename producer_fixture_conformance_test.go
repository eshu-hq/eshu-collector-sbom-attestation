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
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/document"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/sigverify"
)

const (
	producerFixturePath    = "testdata/contract-fixture.json"
	producerFixturePinPath = "testdata/contract-fixture.pin.json"
	producerPlaceholderURL = "https://sbom-attestation.example.test"
)

type rewriteHostTransport struct {
	target *url.URL
	base   http.RoundTripper
}

func (rt rewriteHostTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	cloned := req.Clone(req.Context())
	cloned.URL.Scheme = rt.target.Scheme
	cloned.URL.Host = rt.target.Host
	cloned.Host = rt.target.Host
	return rt.base.RoundTrip(cloned)
}

// TestProducerFixtureConformance proves deterministic, share-safe producer
// fixture emission across all eight declared SBOM and attestation fact kinds
// through the real HTTPProvider and Handler.Handle pipeline, and verifies the
// committed fixture and SHA-256 pin against drift.
func TestProducerFixtureConformance(t *testing.T) {
	t.Parallel()

	manifest := loadManifest(t)
	coreFacts, schemas := e2eCoreFactsAndSchemas(t, manifest)
	contract := producerFixtureContract(manifest)

	cdxBody, err := os.ReadFile("document/testdata/cyclonedx_image_subject.json")
	if err != nil {
		t.Fatalf("read cyclonedx fixture: %v", err)
	}
	spdxBody, err := os.ReadFile("document/testdata/spdx_image_subject.json")
	if err != nil {
		t.Fatalf("read spdx fixture: %v", err)
	}
	malformedBody, err := os.ReadFile("document/testdata/cyclonedx_malformed.json")
	if err != nil {
		t.Fatalf("read malformed fixture: %v", err)
	}
	signedSLSA, pubKeyPEM := producerFixtureSignedSLSA(t)

	placeholderReplacer := strings.NewReplacer(
		"https://openjsf.org/", "https://openjsf.example.test/",
		"https://github.com/lodash/lodash", "https://git.example.test/lodash/lodash",
		"https://registry.npmjs.org/", "https://registry.example.test/",
	)
	routes := map[string][]byte{
		"/cyclonedx.json": []byte(placeholderReplacer.Replace(string(cdxBody))),
		"/spdx.json":      []byte(placeholderReplacer.Replace(string(spdxBody))),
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

	serverURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	httpClient := &http.Client{
		Transport: rewriteHostTransport{
			target: serverURL,
			base:   server.Client().Transport,
		},
	}

	const (
		sharedScopeID      = "sbom://conformance/producer-fixture"
		sharedGenerationID = "sbom-attestation:producer-fixture-gen-1"
	)

	targets := []map[string]any{
		{
			"scope_id":        sharedScopeID,
			"source_type":     "configured_source",
			"artifact_kind":   "sbom",
			"document_format": "cyclonedx",
			"document_url":    producerPlaceholderURL + "/cyclonedx.json",
		},
		{
			"scope_id":        sharedScopeID,
			"source_type":     "configured_source",
			"artifact_kind":   "sbom",
			"document_format": "spdx",
			"document_url":    producerPlaceholderURL + "/spdx.json",
		},
		{
			"scope_id":              sharedScopeID,
			"source_type":           "configured_source",
			"artifact_kind":         "attestation",
			"document_format":       "in_toto",
			"document_url":          producerPlaceholderURL + "/slsa-dsse.json",
			"subject_digest":        "sha256:1111111111111111111111111111111111111111111111111111111111111111",
			"verification_policy":   "cosign-key",
			"cosign_public_key_env": "CONFORMANCE_COSIGN_PUBKEY",
		},
		{
			"scope_id":        sharedScopeID,
			"source_type":     "configured_source",
			"artifact_kind":   "sbom",
			"document_format": "cyclonedx",
			"document_url":    producerPlaceholderURL + "/malformed.json",
		},
	}

	getenv := func(key string) string {
		if key == "CONFORMANCE_COSIGN_PUBKEY" {
			return pubKeyPEM
		}
		return ""
	}
	nowFn := func() time.Time { return conformanceObservedAt }
	handler := Handler{
		Getenv:   getenv,
		Now:      nowFn,
		Provider: HTTPProvider{HTTPClient: httpClient, Now: nowFn, Getenv: getenv},
	}

	claim := sdk.Claim{
		ComponentID:   manifest.Metadata.ID,
		InstanceID:    "sbom-conformance-e2e",
		CollectorKind: runtime.CollectorKind,
		SourceSystem:  runtime.CollectorKind,
		Scope:         sdk.Scope{ID: sharedScopeID, Kind: runtime.ScopeKind},
		SourceRunID:   "run-conformance-producer-fixture",
		GenerationID:  sharedGenerationID,
		WorkItemID:    "work-conformance-producer-fixture",
		FencingToken:  "11",
		Attempt:       1,
		Deadline:      conformanceObservedAt.Add(time.Hour),
		ConfigHandle:  "e2e-config:sbom-attestation",
	}

	// Each Handler.Handle call collects one artifact kind (SBOM or attestation).
	// Run all four real target artifacts against the local HTTP server and
	// assemble their emitted facts into one canonical Result covering all eight
	// declared fact kinds.
	collect := func() (sdk.Result, error) {
		var combined sdk.Result
		for i, target := range targets {
			res, err := handler.Handle(context.Background(), sdk.Request{
				ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
				Claim:           claim,
				Config: map[string]any{
					"collector_instance_id": "sbom-conformance-e2e",
					"targets":               []any{target},
				},
			})
			if err != nil {
				return sdk.Result{}, fmt.Errorf("target[%d]: Handle() error = %w", i, err)
			}
			if res.State != sdk.ResultComplete {
				return sdk.Result{}, fmt.Errorf("target[%d]: state = %q, want complete (statuses=%+v)", i, res.State, res.Statuses)
			}
			for j := range res.Statuses {
				if res.Statuses[j].SourceLatencyMS < 0 {
					return sdk.Result{}, fmt.Errorf("target[%d].statuses[%d].SourceLatencyMS = %d, want >= 0", i, j, res.Statuses[j].SourceLatencyMS)
				}
				res.Statuses[j].SourceLatencyMS = 0
			}
			if i == 0 {
				combined = res
				combined.Facts = append([]sdk.Fact(nil), res.Facts...)
				combined.Statuses = append([]sdk.Status(nil), res.Statuses...)
				continue
			}
			combined.Facts = append(combined.Facts, res.Facts...)
		}
		if len(combined.Statuses) > 0 {
			combined.Statuses[0].FactCount = len(combined.Facts)
		}
		return combined, nil
	}

	opts := conformance.VerifyProducerFixtureOptions{
		ProducerFixtureOptions: conformance.ProducerFixtureOptions{
			PayloadSchemas:          schemas,
			Contract:                &contract,
			Manifest:                &manifest,
			CoreFacts:               coreFacts,
			ReservedFactKinds:       document.SBOMAttestationFactKinds(),
			HostRewrites:            map[string]string{server.URL: producerPlaceholderURL},
			AllowedURLHosts:         []string{"in-toto.io", "slsa.dev"},
			EnforcePlaceholderHosts: true,
		},
		Collect: collect,
	}

	update := os.Getenv("ESHU_UPDATE_PRODUCER_FIXTURE") == "1"
	var committedPin conformance.ProducerFixturePin
	if !update {
		committedJSON, err := os.ReadFile(producerFixturePath)
		if err != nil {
			t.Fatalf("read %s: %v (run ESHU_UPDATE_PRODUCER_FIXTURE=1 go test -run TestProducerFixtureConformance ./... to generate)", producerFixturePath, err)
		}
		pinRaw, err := os.ReadFile(producerFixturePinPath)
		if err != nil {
			t.Fatalf("read %s: %v (run ESHU_UPDATE_PRODUCER_FIXTURE=1 go test -run TestProducerFixtureConformance ./... to generate)", producerFixturePinPath, err)
		}
		if err := json.Unmarshal(pinRaw, &committedPin); err != nil {
			t.Fatalf("unmarshal %s: %v", producerFixturePinPath, err)
		}
		opts.CommittedJSON = committedJSON
		opts.CommittedSHA256 = committedPin.SHA256
	}

	artifact, err := conformance.VerifyProducerFixture(opts)
	if err != nil {
		t.Fatalf("VerifyProducerFixture() error = %v", err)
	}

	wantKinds := make([]string, 0, len(manifest.Spec.EmittedFacts))
	for _, family := range manifest.Spec.EmittedFacts {
		wantKinds = append(wantKinds, family.Kind)
	}
	slices.Sort(wantKinds)
	if !slices.Equal(artifact.FactKinds, wantKinds) {
		t.Fatalf("artifact.FactKinds = %v, want %v", artifact.FactKinds, wantKinds)
	}

	if update {
		writeProducerFixtureFiles(t, artifact)
		return
	}

	if committedPin.SchemaVersion != conformance.ProducerFixturePinSchemaVersion {
		t.Fatalf("pin.SchemaVersion = %q, want %q", committedPin.SchemaVersion, conformance.ProducerFixturePinSchemaVersion)
	}
	if committedPin.FixturePath != producerFixturePath {
		t.Fatalf("pin.FixturePath = %q, want %q", committedPin.FixturePath, producerFixturePath)
	}
	if committedPin.FactCount != artifact.FactCount {
		t.Fatalf("pin.FactCount = %d, want %d", committedPin.FactCount, artifact.FactCount)
	}
	if !slices.Equal(committedPin.FactKinds, artifact.FactKinds) {
		t.Fatalf("pin.FactKinds = %v, want %v", committedPin.FactKinds, artifact.FactKinds)
	}
	if committedPin.SHA256 != artifact.SHA256 {
		t.Fatalf("pin.SHA256 = %q, want %q", committedPin.SHA256, artifact.SHA256)
	}
}

func producerFixtureContract(manifest conformance.Manifest) sdk.Contract {
	declarations := make([]sdk.FactDeclaration, 0, len(manifest.Spec.EmittedFacts))
	for _, family := range manifest.Spec.EmittedFacts {
		confidences := make([]sdk.SourceConfidence, 0, len(family.SourceConfidence))
		for _, confidence := range family.SourceConfidence {
			confidences = append(confidences, sdk.SourceConfidence(confidence))
		}
		declarations = append(declarations, sdk.FactDeclaration{
			Kind:             family.Kind,
			SchemaVersions:   append([]string(nil), family.SchemaVersions...),
			SourceConfidence: confidences,
		})
	}
	return sdk.Contract{
		ProtocolVersion: manifest.Spec.Runtime.SDKProtocol,
		Facts:           declarations,
	}
}

func producerFixtureSignedSLSA(t *testing.T) ([]byte, string) {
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
				"builder": {"id": "https://runner.example.test/actions/v1"}
			}
		}
	}`)
	seed := sha256.Sum256([]byte("eshu sbom-attestation producer fixture test seed"))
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

func writeProducerFixtureFiles(t *testing.T, artifact conformance.ProducerFixtureArtifact) {
	t.Helper()

	if err := os.MkdirAll(filepath.Dir(producerFixturePath), 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(producerFixturePath), err)
	}
	if err := os.WriteFile(producerFixturePath, artifact.CanonicalJSON, 0o600); err != nil {
		t.Fatalf("write %s: %v", producerFixturePath, err)
	}
	pinBytes, err := json.MarshalIndent(artifact.Pin(producerFixturePath), "", "  ")
	if err != nil {
		t.Fatalf("marshal pin: %v", err)
	}
	pinBytes = append(pinBytes, '\n')
	if err := os.WriteFile(producerFixturePinPath, pinBytes, 0o600); err != nil {
		t.Fatalf("write %s: %v", producerFixturePinPath, err)
	}
}
