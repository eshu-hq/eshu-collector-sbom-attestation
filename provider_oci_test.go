// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/document"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime"
)

const (
	ociRepo    = "example-org/app"
	ociSubject = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
)

// ociRegistry is a minimal anonymous OCI registry: one referrers index per
// subject plus content-addressed manifests and blobs.
type ociRegistry struct {
	srv       *httptest.Server
	mu        sync.Mutex
	content   map[string][]byte
	referrers []map[string]any
	// paths records every request path, so a test can prove which reads a
	// claim made.
	paths []string
}

func newOCIRegistry(t *testing.T) *ociRegistry {
	t.Helper()
	reg := &ociRegistry{content: map[string][]byte{}}
	reg.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reg.mu.Lock()
		defer reg.mu.Unlock()
		reg.paths = append(reg.paths, r.URL.Path)
		prefix := "/v2/" + ociRepo + "/"
		rest, ok := strings.CutPrefix(r.URL.Path, prefix)
		if !ok {
			http.NotFound(w, r)
			return
		}
		kind, ref, _ := strings.Cut(rest, "/")
		if kind == "referrers" {
			_ = json.NewEncoder(w).Encode(map[string]any{"schemaVersion": 2, "manifests": reg.referrers})
			return
		}
		body, ok := reg.content[ref]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(reg.srv.Close)
	return reg
}

func ociDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// attach stores body as a one-layer referrer of ociSubject.
func (r *ociRegistry) attach(t *testing.T, artifactType string, body []byte, created string) string {
	t.Helper()
	manifest, err := json.Marshal(map[string]any{
		"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "artifactType": artifactType,
		"config":  map[string]any{"mediaType": "application/vnd.oci.empty.v1+json", "digest": ociDigest([]byte("{}")), "size": 2},
		"layers":  []any{map[string]any{"mediaType": artifactType, "digest": ociDigest(body), "size": len(body)}},
		"subject": map[string]any{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": ociSubject, "size": 10},
	})
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	digest := ociDigest(manifest)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.content[digest] = manifest
	r.content[ociDigest(body)] = body
	desc := map[string]any{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": digest, "size": len(manifest), "artifactType": artifactType}
	if created != "" {
		desc["annotations"] = map[string]string{"org.opencontainers.image.created": created}
	}
	r.referrers = append(r.referrers, desc)
	return digest
}

func (r *ociRegistry) target(format, kind string) runtime.TargetConfig {
	return runtime.TargetConfig{
		ScopeID: "sbom://oci/app", SourceType: runtime.SourceTypeOCIReferrer,
		ArtifactKind: runtime.ArtifactKind(kind), DocumentFormat: runtime.DocumentFormat(format),
		Provider: "oci", Registry: r.srv.URL, Repository: ociRepo, SubjectDigest: ociSubject,
	}
}

func TestFetchDocumentDiscoversOCIReferrer(t *testing.T) {
	t.Parallel()
	reg := newOCIRegistry(t)
	sbom := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5"}`)
	reg.attach(t, "application/vnd.in-toto+json", []byte(`{"_type":"x"}`), "")
	manifestDigest := reg.attach(t, "application/vnd.cyclonedx+json", sbom, "")
	provider := HTTPProvider{HTTPClient: reg.srv.Client(), Now: func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) }}
	doc, err := provider.FetchDocument(context.Background(), reg.target("cyclonedx", "sbom"))
	if err != nil {
		t.Fatalf("FetchDocument() error = %v", err)
	}
	if !bytes.Equal(doc.Body, sbom) || doc.SourceRecordID != manifestDigest || doc.MediaType != "application/vnd.cyclonedx+json" {
		t.Fatalf("FetchDocument() = %+v", doc)
	}
	if !strings.HasPrefix(doc.SourceURI, "oci://") || !strings.HasSuffix(doc.SourceURI, "@"+manifestDigest) {
		t.Fatalf("SourceURI = %q", doc.SourceURI)
	}
	if !doc.ObservedAt.Equal(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("ObservedAt = %v", doc.ObservedAt)
	}
}

func TestDefaultArtifactTypes(t *testing.T) {
	t.Parallel()
	for format, want := range map[runtime.DocumentFormat]string{
		runtime.DocumentFormatCycloneDX: "application/vnd.cyclonedx+json",
		runtime.DocumentFormatSPDX:      "application/spdx+json",
		runtime.DocumentFormatInToto:    "application/vnd.dev.sigstore.bundle.v0.3+json",
	} {
		types := artifactTypes(runtime.TargetConfig{DocumentFormat: format})
		found := false
		for _, typ := range types {
			found = found || typ == want
		}
		if !found {
			t.Fatalf("artifactTypes(%s) = %v, missing %s", format, types, want)
		}
	}
	if got := artifactTypes(runtime.TargetConfig{DocumentFormat: runtime.DocumentFormatSPDX, ArtifactType: "application/x-custom"}); len(got) != 1 || got[0] != "application/x-custom" {
		t.Fatalf("artifactTypes(override) = %v", got)
	}
}

func ociHandle(t *testing.T, reg *ociRegistry, target map[string]any) sdk.Result {
	t.Helper()
	base := map[string]any{
		"scope_id": "sbom://oci/app", "source_type": "oci_referrer", "provider": "oci",
		"registry": reg.srv.URL, "repository": ociRepo, "subject_digest": ociSubject,
	}
	for k, v := range target {
		base[k] = v
	}
	handler := Handler{NewSource: func(config runtime.SourceConfig) (*runtime.ClaimedSource, error) {
		config.Provider = HTTPProvider{HTTPClient: reg.srv.Client()}
		return runtime.NewClaimedSource(config)
	}}
	result, err := handler.Handle(context.Background(), sdk.Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           testClaim("sbom://oci/app"),
		Config:          map[string]any{"collector_instance_id": "sbom-attestation-test", "targets": []any{base}},
	})
	if err != nil {
		t.Fatalf("Handle() error = %v", err)
	}
	return result
}

// TestHandleCollectsOCIReferrerSBOM is the end-to-end oci_referrer path:
// config admission, discovery, fetch, parse, and a content freshness hint.
func TestHandleCollectsOCIReferrerSBOM(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("document/testdata/cyclonedx_image_subject.json")
	if err != nil {
		t.Fatalf("os.ReadFile() error = %v", err)
	}
	reg := newOCIRegistry(t)
	reg.attach(t, "application/vnd.cyclonedx+json", raw, "")
	result := ociHandle(t, reg, map[string]any{"artifact_kind": "sbom", "document_format": "cyclonedx"})
	if result.State != sdk.ResultComplete || len(result.Facts) == 0 {
		t.Fatalf("Handle() = %s with %d facts, statuses %+v", result.State, len(result.Facts), result.Statuses)
	}
	if !strings.HasPrefix(result.Generation.FreshnessHint, "sha256:") {
		t.Fatalf("FreshnessHint = %q", result.Generation.FreshnessHint)
	}
	for _, fact := range result.Facts {
		if fact.Kind == document.SBOMDocumentFactKind && !strings.HasPrefix(fact.SourceRef.URI, "oci://") {
			t.Fatalf("document SourceRef.URI = %q, want the oci:// referrer", fact.SourceRef.URI)
		}
	}
}

func TestHandleClassifiesOCIReferrerFailures(t *testing.T) {
	t.Parallel()
	empty := newOCIRegistry(t)
	result := ociHandle(t, empty, map[string]any{"artifact_kind": "sbom", "document_format": "spdx"})
	if result.State != sdk.ResultRetryable || result.Statuses[0].FailureClass != FailureReferrerNotFound || result.Statuses[0].RetryAfterSeconds <= 0 {
		t.Fatalf("missing referrer = %s %+v, want retryable %s", result.State, result.Statuses, FailureReferrerNotFound)
	}

	ambiguous := newOCIRegistry(t)
	ambiguous.attach(t, "application/spdx+json", []byte(`{"a":1}`), "")
	ambiguous.attach(t, "application/spdx+json", []byte(`{"a":2}`), "")
	result = ociHandle(t, ambiguous, map[string]any{"artifact_kind": "sbom", "document_format": "spdx"})
	if result.State != sdk.ResultTerminal || result.Statuses[0].FailureClass != FailureAmbiguousReferrer {
		t.Fatalf("ambiguous = %s %+v, want terminal %s", result.State, result.Statuses, FailureAmbiguousReferrer)
	}

	tampered := newOCIRegistry(t)
	body := []byte(`{"spdxVersion":"SPDX-2.3"}`)
	tampered.attach(t, "application/spdx+json", body, "")
	tampered.mu.Lock()
	tampered.content[ociDigest(body)] = []byte(`{"spdxVersion":"SPDX-9.9"}`)
	tampered.mu.Unlock()
	result = ociHandle(t, tampered, map[string]any{"artifact_kind": "sbom", "document_format": "spdx"})
	if result.State != sdk.ResultTerminal || result.Statuses[0].FailureClass != FailureIntegrity {
		t.Fatalf("tampered = %s %+v, want terminal %s", result.State, result.Statuses, FailureIntegrity)
	}
	if len(result.Facts) != 0 {
		t.Fatal("failure result carries facts")
	}
}

// countPaths reports how many recorded requests contain part.
func (r *ociRegistry) countPaths(part string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, p := range r.paths {
		if strings.Contains(p, part) {
			n++
		}
	}
	return n
}

// resetPaths forgets recorded requests, so a test can count one claim alone.
func (r *ociRegistry) resetPaths() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.paths = nil
}
