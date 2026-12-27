// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/internal/scopecursor"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime"
)

func bodyDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func indexTarget(serverURL string) runtime.TargetConfig {
	return configuredTarget("sbom://configured/example", serverURL+"/sbom.json")
}

// etagServer answers 200 with an ETag, or 304 when If-None-Match matches.
func etagServer(t *testing.T, etag string, body []byte, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if etag != "" {
			w.Header().Set("ETag", etag)
			if r.Header.Get("If-None-Match") == etag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(server.Close)
	return server
}

func TestFetchDocumentRecordsContentDigestAndETag(t *testing.T) {
	t.Parallel()
	body := []byte(`{"bomFormat":"CycloneDX"}`)
	var hits atomic.Int32
	server := etagServer(t, `"v1"`, body, &hits)
	doc, err := HTTPProvider{}.FetchDocument(context.Background(), indexTarget(server.URL))
	if err != nil {
		t.Fatalf("FetchDocument() error = %v", err)
	}
	if doc.IndexDigest != bodyDigest(body) || doc.ETag != `"v1"` {
		t.Fatalf("IndexDigest = %q ETag = %q, want body digest and upstream ETag", doc.IndexDigest, doc.ETag)
	}
}

func TestProbeIndexConfiguredSourceUsesConditionalRequest(t *testing.T) {
	t.Parallel()
	body := []byte(`{"bomFormat":"CycloneDX"}`)
	var hits atomic.Int32
	server := etagServer(t, `"v1"`, body, &hits)
	target := indexTarget(server.URL)

	cold, err := HTTPProvider{}.ProbeIndex(context.Background(), target, "")
	if err != nil {
		t.Fatalf("ProbeIndex(cold) error = %v", err)
	}
	if cold.NotModified || cold.Document == nil || string(cold.Document.Body) != string(body) ||
		cold.Digest != bodyDigest(body) || cold.ETag != `"v1"` {
		t.Fatalf("cold probe = %+v, want the fetched document with its digest and ETag", cold)
	}

	warm, err := HTTPProvider{}.ProbeIndex(context.Background(), target, `"v1"`)
	if err != nil {
		t.Fatalf("ProbeIndex(warm) error = %v", err)
	}
	if !warm.NotModified || warm.Document != nil || warm.ETag != `"v1"` {
		t.Fatalf("warm probe = %+v, want not-modified with no document", warm)
	}

	stale, err := HTTPProvider{}.ProbeIndex(context.Background(), target, `"old"`)
	if err != nil {
		t.Fatalf("ProbeIndex(stale) error = %v", err)
	}
	if stale.NotModified || stale.Document == nil || stale.Digest != bodyDigest(body) {
		t.Fatalf("stale probe = %+v, want a full 200 document", stale)
	}
}

func TestProbeIndexBareNotModifiedIsAnError(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotModified)
	}))
	t.Cleanup(server.Close)
	// No If-None-Match was sent, so a 304 is not a statement about our copy.
	if _, err := (HTTPProvider{}).ProbeIndex(context.Background(), indexTarget(server.URL), ""); err == nil {
		t.Fatal("ProbeIndex() accepted an unsolicited 304")
	}
	if _, err := (HTTPProvider{}).FetchDocument(context.Background(), indexTarget(server.URL)); err == nil {
		t.Fatal("FetchDocument() accepted an unsolicited 304")
	}
}

func TestProbeIndexDropsUnusableETag(t *testing.T) {
	t.Parallel()
	body := []byte(`{}`)
	for name, etag := range map[string]string{
		"oversized": `"` + strings.Repeat("a", scopecursor.MaxETagBytes) + `"`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var hits atomic.Int32
			server := etagServer(t, etag, body, &hits)
			probe, err := HTTPProvider{}.ProbeIndex(context.Background(), indexTarget(server.URL), "")
			if err != nil {
				t.Fatalf("ProbeIndex() error = %v, want the ETag dropped, not a failure", err)
			}
			if probe.ETag != "" || probe.Digest != bodyDigest(body) {
				t.Fatalf("probe = %+v, want no ETag and a body digest", probe)
			}
		})
	}
	if got := usableETag("a\r\nb"); got != "" {
		t.Fatalf("usableETag(CRLF) = %q, want empty", got)
	}
	if got := usableETag("  W/\"x\" "); got != `W/"x"` {
		t.Fatalf("usableETag(weak) = %q", got)
	}
}

func TestProbeIndexOCIListsWithoutReadingContent(t *testing.T) {
	t.Parallel()
	reg := newOCIRegistry(t)
	reg.attach(t, "application/vnd.cyclonedx+json", []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5"}`), "")
	provider := HTTPProvider{HTTPClient: reg.srv.Client()}
	target := reg.target("cyclonedx", "sbom")
	reg.resetPaths()

	probe, err := provider.ProbeIndex(context.Background(), target, "")
	if err != nil {
		t.Fatalf("ProbeIndex() error = %v", err)
	}
	if probe.Digest == "" || probe.Document != nil || probe.NotModified {
		t.Fatalf("probe = %+v, want only an index digest", probe)
	}
	if reg.countPaths("/manifests/") != 0 || reg.countPaths("/blobs/") != 0 || reg.countPaths("/referrers/") == 0 {
		t.Fatalf("probe read content: %v", reg.paths)
	}
	doc, err := provider.FetchDocument(context.Background(), target)
	if err != nil {
		t.Fatalf("FetchDocument() error = %v", err)
	}
	if doc.IndexDigest != probe.Digest {
		t.Fatalf("FetchDocument().IndexDigest = %q, want the probe digest %q", doc.IndexDigest, probe.Digest)
	}
}

func TestProbeIndexRejectsUnsupportedSource(t *testing.T) {
	t.Parallel()
	if _, err := (HTTPProvider{}).ProbeIndex(context.Background(), runtime.TargetConfig{SourceType: "ftp"}, ""); err == nil {
		t.Fatal("ProbeIndex() accepted an unsupported source_type")
	}
}
