// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package ociref

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

const (
	testRepo     = "example-org/app"
	testSubject  = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	cdxType      = "application/vnd.cyclonedx+json"
	inTotoType   = "application/vnd.in-toto+json"
	testToken    = "registry-token"
	testUser     = "robot"
	testPassword = "robot-password"
)

// fakeRegistry is an in-memory OCI distribution registry over TLS.
type fakeRegistry struct {
	t   *testing.T
	srv *httptest.Server

	mu        sync.Mutex
	manifests map[string][]byte
	blobs     map[string][]byte
	// referrers holds referrers API index pages by subject digest; a nil
	// map means the registry has no referrers API (404).
	referrers map[string][][]byte
	// requireToken makes every /v2 request need "Bearer testToken",
	// obtained from /token with Basic testUser:testPassword.
	requireToken bool
	// requireBasic makes every /v2 request need Basic basicUser:basicPass.
	basicUser, basicPass string
	paths                []string
}

func newFakeRegistry(t *testing.T) *fakeRegistry {
	t.Helper()
	reg := &fakeRegistry{t: t, manifests: map[string][]byte{}, blobs: map[string][]byte{}, referrers: map[string][][]byte{}}
	reg.srv = httptest.NewTLSServer(http.HandlerFunc(reg.serve))
	t.Cleanup(reg.srv.Close)
	return reg
}

func (r *fakeRegistry) client() Client { return Client{HTTPClient: r.srv.Client()} }

func (r *fakeRegistry) request(types ...string) Request {
	return Request{
		Provider: ProviderOCI, Registry: r.srv.URL, Repository: testRepo, SubjectDigest: testSubject,
		ArtifactTypes: types, MaxBytes: 1 << 20,
	}
}

func (r *fakeRegistry) serve(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	r.paths = append(r.paths, req.URL.Path)
	r.mu.Unlock()
	if req.URL.Path == "/token" {
		user, pass, ok := req.BasicAuth()
		if !ok || user != testUser || pass != testPassword || req.URL.Query().Get("scope") != "repository:"+testRepo+":pull" {
			http.Error(w, "denied", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"token": testToken})
		return
	}
	if r.requireToken && req.Header.Get("Authorization") != "Bearer "+testToken {
		w.Header().Set("WWW-Authenticate", `Bearer realm="`+r.srv.URL+`/token",service="fake",scope="repository:`+testRepo+`:pull"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.basicUser != "" {
		if user, pass, ok := req.BasicAuth(); !ok || user != r.basicUser || pass != r.basicPass {
			w.Header().Set("WWW-Authenticate", `Basic realm="fake"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
	}
	prefix := "/v2/" + testRepo + "/"
	rest, ok := strings.CutPrefix(req.URL.Path, prefix)
	if !ok {
		http.NotFound(w, req)
		return
	}
	kind, ref, _ := strings.Cut(rest, "/")
	r.mu.Lock()
	defer r.mu.Unlock()
	switch kind {
	case "referrers":
		if r.referrers == nil {
			http.NotFound(w, req)
			return
		}
		pages := r.referrers[ref]
		page := 0
		if p := req.URL.Query().Get("page"); p != "" {
			page = int(p[0] - '0')
		}
		if page >= len(pages) {
			_, _ = w.Write([]byte(`{"schemaVersion":2,"mediaType":"` + mediaTypeImageIndex + `","manifests":[]}`))
			return
		}
		if page+1 < len(pages) {
			w.Header().Set("Link", `</v2/`+testRepo+`/referrers/`+ref+`?page=`+string(rune('0'+page+1))+`>; rel="next"`)
		}
		_, _ = w.Write(pages[page])
	case "manifests":
		body, ok := r.manifests[ref]
		if !ok {
			http.NotFound(w, req)
			return
		}
		_, _ = w.Write(body)
	case "blobs":
		body, ok := r.blobs[ref]
		if !ok {
			http.NotFound(w, req)
			return
		}
		_, _ = w.Write(body)
	default:
		http.NotFound(w, req)
	}
}

func digestOf(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// push stores a referrer artifact (one layer holding body) for subject and
// returns its index descriptor.
func (r *fakeRegistry) push(subject, artifactType, layerType string, body []byte, annotations map[string]string) Descriptor {
	r.t.Helper()
	layer := Descriptor{MediaType: layerType, Digest: digestOf(body), Size: int64(len(body))}
	manifest := map[string]any{
		"schemaVersion": 2, "mediaType": mediaTypeImageManifest, "artifactType": artifactType,
		"config":  map[string]any{"mediaType": "application/vnd.oci.empty.v1+json", "digest": digestOf([]byte("{}")), "size": 2},
		"layers":  []any{layer},
		"subject": map[string]any{"mediaType": mediaTypeImageManifest, "digest": subject, "size": 100},
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		r.t.Fatalf("json.Marshal() error = %v", err)
	}
	desc := Descriptor{MediaType: mediaTypeImageManifest, Digest: digestOf(raw), Size: int64(len(raw)), ArtifactType: artifactType, Annotations: annotations}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.manifests[desc.Digest] = raw
	r.blobs[layer.Digest] = body
	return desc
}

// index renders an image index listing descs.
func (r *fakeRegistry) index(descs ...Descriptor) []byte {
	r.t.Helper()
	raw, err := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": mediaTypeImageIndex, "manifests": descs})
	if err != nil {
		r.t.Fatalf("json.Marshal() error = %v", err)
	}
	return raw
}

func (r *fakeRegistry) setManifest(ref string, body []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.manifests[ref] = body
}

func (r *fakeRegistry) setBlob(digest string, body []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.blobs[digest] = body
}

func (r *fakeRegistry) getManifest(ref string) []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.manifests[ref]
}

func (r *fakeRegistry) setReferrers(subject string, pages ...[]byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.referrers[subject] = pages
}

func (r *fakeRegistry) sawPath(part string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.paths {
		if strings.Contains(p, part) {
			return true
		}
	}
	return false
}
