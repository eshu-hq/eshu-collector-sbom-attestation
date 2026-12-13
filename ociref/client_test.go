// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package ociref

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime/transport"
)

var (
	sbomBody        = []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5"}`)
	attestationBody = []byte(`{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[]}`)
)

func TestFetchDiscoversThroughReferrersAPIWithTokenExchange(t *testing.T) {
	t.Parallel()
	reg := newFakeRegistry(t)
	reg.requireToken = true
	sbom := reg.push(testSubject, cdxType, cdxType, sbomBody, nil)
	att := reg.push(testSubject, inTotoType, "application/vnd.dsse.envelope.v1+json", attestationBody, nil)
	reg.setReferrers(testSubject, reg.index(att, sbom))

	req := reg.request(cdxType)
	req.Username, req.Password = testUser, testPassword
	got, err := reg.client().Fetch(context.Background(), req)
	if err != nil {
		t.Fatalf("Fetch() error = %v", err)
	}
	if string(got.Body) != string(sbomBody) || got.ManifestDigest != sbom.Digest || got.ArtifactType != cdxType || got.MediaType != cdxType {
		t.Fatalf("Fetch() = %+v", got)
	}
	host := strings.TrimPrefix(reg.srv.URL, "https://")
	if got.SourceURI != "oci://"+host+"/"+testRepo+"@"+sbom.Digest {
		t.Fatalf("SourceURI = %q", got.SourceURI)
	}
	if reg.sawPath("/manifests/sha256-") {
		t.Fatal("tag fallback used although the referrers API answered")
	}
}

func TestFetchFallsBackToReferrersTagSchema(t *testing.T) {
	t.Parallel()
	reg := newFakeRegistry(t)
	reg.referrers = nil // no referrers API: 404
	att := reg.push(testSubject, inTotoType, inTotoType, attestationBody, nil)
	reg.setManifest(strings.Replace(testSubject, ":", "-", 1), reg.index(att))

	got, err := reg.client().Fetch(context.Background(), reg.request(inTotoType))
	if err != nil {
		t.Fatalf("Fetch() error = %v", err)
	}
	if got.ManifestDigest != att.Digest || !reg.sawPath("/manifests/sha256-1111") {
		t.Fatalf("Fetch() = %+v, want the tag-schema referrer", got)
	}
}

func TestFetchReportsMissingReferrer(t *testing.T) {
	t.Parallel()
	reg := newFakeRegistry(t)
	reg.setReferrers(testSubject, reg.index(reg.push(testSubject, inTotoType, inTotoType, attestationBody, nil)))
	if _, err := reg.client().Fetch(context.Background(), reg.request(cdxType)); !errors.Is(err, ErrReferrerNotFound) {
		t.Fatalf("Fetch(no sbom) error = %v, want ErrReferrerNotFound", err)
	}
	none := newFakeRegistry(t)
	none.referrers = nil
	if _, err := none.client().Fetch(context.Background(), none.request(cdxType)); !errors.Is(err, ErrReferrerNotFound) {
		t.Fatalf("Fetch(no api, no tag) error = %v, want ErrReferrerNotFound", err)
	}
}

func TestFetchResolvesSeveralMatchesByNewestCreated(t *testing.T) {
	t.Parallel()
	reg := newFakeRegistry(t)
	older := reg.push(testSubject, cdxType, cdxType, []byte(`{"v":1}`), map[string]string{annotationCreated: "2026-01-01T00:00:00Z"})
	newer := reg.push(testSubject, cdxType, cdxType, []byte(`{"v":2}`), map[string]string{annotationCreated: "2026-02-01T00:00:00Z"})
	reg.setReferrers(testSubject, reg.index(older), reg.index(newer)) // two pages
	got, err := reg.client().Fetch(context.Background(), reg.request(cdxType))
	if err != nil {
		t.Fatalf("Fetch() error = %v", err)
	}
	if got.ManifestDigest != newer.Digest {
		t.Fatalf("Fetch() chose %s, want the newest %s", got.ManifestDigest, newer.Digest)
	}
}

func TestFetchRefusesAmbiguousReferrers(t *testing.T) {
	t.Parallel()
	for name, created := range map[string][2]string{
		"missing annotation": {"", "2026-02-01T00:00:00Z"},
		"tied newest":        {"2026-02-01T00:00:00Z", "2026-02-01T00:00:00Z"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			reg := newFakeRegistry(t)
			a := reg.push(testSubject, cdxType, cdxType, []byte(`{"v":1}`), map[string]string{annotationCreated: created[0]})
			b := reg.push(testSubject, cdxType, cdxType, []byte(`{"v":2}`), map[string]string{annotationCreated: created[1]})
			reg.setReferrers(testSubject, reg.index(a, b))
			if _, err := reg.client().Fetch(context.Background(), reg.request(cdxType)); !errors.Is(err, ErrAmbiguousReferrer) {
				t.Fatalf("Fetch() error = %v, want ErrAmbiguousReferrer", err)
			}
		})
	}
}

func TestFetchPinnedReferrerSkipsDiscoveryAndChecksSubject(t *testing.T) {
	t.Parallel()
	reg := newFakeRegistry(t)
	sbom := reg.push(testSubject, cdxType, cdxType, sbomBody, nil)
	req := reg.request(cdxType)
	req.ReferrerDigest = sbom.Digest
	if _, err := reg.client().Fetch(context.Background(), req); err != nil {
		t.Fatalf("Fetch(pinned) error = %v", err)
	}
	if reg.sawPath("/referrers/") {
		t.Fatal("pinned fetch still listed referrers")
	}
	otherSubject := "sha256:" + strings.Repeat("2", 64)
	foreign := reg.push(otherSubject, cdxType, cdxType, []byte(`{"other":true}`), nil)
	req.ReferrerDigest = foreign.Digest
	if _, err := reg.client().Fetch(context.Background(), req); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("Fetch(foreign subject) error = %v, want ErrIntegrity", err)
	}
	attOnly := reg.push(testSubject, inTotoType, inTotoType, attestationBody, nil)
	req.ReferrerDigest = attOnly.Digest
	if _, err := reg.client().Fetch(context.Background(), req); !errors.Is(err, ErrReferrerNotFound) {
		t.Fatalf("Fetch(pinned wrong type) error = %v, want ErrReferrerNotFound", err)
	}
}

func TestFetchVerifiesDigestsAndLimits(t *testing.T) {
	t.Parallel()
	reg := newFakeRegistry(t)
	sbom := reg.push(testSubject, cdxType, cdxType, sbomBody, nil)
	reg.setReferrers(testSubject, reg.index(sbom))

	// Tampered blob: same digest key, different bytes of equal length.
	tamperedBody := []byte(strings.Replace(string(sbomBody), "1.5", "1.6", 1))
	reg.setBlob(digestOf(sbomBody), tamperedBody)
	if _, err := reg.client().Fetch(context.Background(), reg.request(cdxType)); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("Fetch(tampered blob) error = %v, want ErrIntegrity", err)
	}
	reg.setBlob(digestOf(sbomBody), sbomBody)

	small := reg.request(cdxType)
	small.MaxBytes = 8
	if _, err := reg.client().Fetch(context.Background(), small); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("Fetch(max_bytes) error = %v, want ErrTooLarge", err)
	}

	// Tampered manifest: served under a digest it does not hash to.
	reg.setManifest(sbom.Digest, append(append([]byte(nil), reg.getManifest(sbom.Digest)...), ' '))
	if _, err := reg.client().Fetch(context.Background(), reg.request(cdxType)); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("Fetch(tampered manifest) error = %v, want ErrIntegrity", err)
	}
}

func TestFetchSendsConfiguredBearerAndKeepsHTTPStatus(t *testing.T) {
	t.Parallel()
	reg := newFakeRegistry(t)
	reg.requireToken = true
	sbom := reg.push(testSubject, cdxType, cdxType, sbomBody, nil)
	reg.setReferrers(testSubject, reg.index(sbom))
	req := reg.request(cdxType)
	req.BearerToken = testToken
	if _, err := reg.client().Fetch(context.Background(), req); err != nil {
		t.Fatalf("Fetch(bearer) error = %v", err)
	}
	if reg.sawPath("/token") {
		t.Fatal("configured bearer token was exchanged instead of sent")
	}
	req.BearerToken = "stale"
	_, err := reg.client().Fetch(context.Background(), req)
	var httpErr transport.HTTPError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("Fetch(stale bearer) error = %v, want HTTP 401", err)
	}
	if strings.Contains(err.Error(), "stale") {
		t.Fatal("error leaked the bearer token")
	}
}

func TestFetchAnswersBasicChallenge(t *testing.T) {
	t.Parallel()
	reg := newFakeRegistry(t)
	reg.basicUser, reg.basicPass = testUser, testPassword
	sbom := reg.push(testSubject, cdxType, cdxType, sbomBody, nil)
	reg.setReferrers(testSubject, reg.index(sbom))
	req := reg.request(cdxType)
	if _, err := reg.client().Fetch(context.Background(), req); err == nil {
		t.Fatal("Fetch(no creds) error = nil, want 401")
	}
	req.Username, req.Password = testUser, testPassword
	if _, err := reg.client().Fetch(context.Background(), req); err != nil {
		t.Fatalf("Fetch(basic) error = %v", err)
	}
}

func TestFetchRejectsInvalidRequests(t *testing.T) {
	t.Parallel()
	reg := newFakeRegistry(t)
	base := reg.request(cdxType)
	cases := map[string]func(*Request){
		"basic and bearer":   func(r *Request) { r.Username, r.Password, r.BearerToken = "u", "p", "t" },
		"username only":      func(r *Request) { r.Username = "u" },
		"http registry":      func(r *Request) { r.Registry = "http://registry.example.test" },
		"registry path":      func(r *Request) { r.Registry = "registry.example.test/v2" },
		"registry userinfo":  func(r *Request) { r.Registry = "user@registry.example.test" },
		"bad repository":     func(r *Request) { r.Repository = "Upper/Case" },
		"bad subject":        func(r *Request) { r.SubjectDigest = "sha256:abc" },
		"bad referrer":       func(r *Request) { r.ReferrerDigest = "latest" },
		"no artifact types":  func(r *Request) { r.ArtifactTypes = nil },
		"unknown provider":   func(r *Request) { r.Provider = "dockerhub" },
		"ecr with user/pass": func(r *Request) { r.Provider, r.Username, r.Password = ProviderECR, "u", "p" },
	}
	for name, edit := range cases {
		req := base
		edit(&req)
		if _, err := reg.client().Fetch(context.Background(), req); err == nil {
			t.Fatalf("%s: Fetch() error = nil", name)
		}
	}
}

func TestParseChallenge(t *testing.T) {
	t.Parallel()
	scheme, params := parseChallenge(`Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:a/b:pull,push"`)
	if scheme != "bearer" || params["realm"] != "https://ghcr.io/token" || params["service"] != "ghcr.io" || params["scope"] != "repository:a/b:pull,push" {
		t.Fatalf("parseChallenge() = %q %v", scheme, params)
	}
	scheme, params = parseChallenge(`Basic realm=fake`)
	if scheme != "basic" || params["realm"] != "fake" {
		t.Fatalf("parseChallenge(unquoted) = %q %v", scheme, params)
	}
}

func TestExchangeTokenRequiresHTTPSRealm(t *testing.T) {
	t.Parallel()
	s := &session{repo: testRepo}
	for _, realm := range []string{"http://auth.example.test/token", "https://user:pw@auth.example.test/token", "::"} {
		if _, err := s.exchangeToken(context.Background(), map[string]string{"realm": realm}); err == nil {
			t.Fatalf("exchangeToken(%q) error = nil", realm)
		}
	}
}

func TestNextLinkStaysOnRegistry(t *testing.T) {
	t.Parallel()
	s := &session{host: "registry.example.test"}
	current := "https://registry.example.test/v2/a/referrers/x"
	if got, err := s.nextLink(current, `</v2/a/referrers/x?n=2>; rel="next"`); err != nil || got != "https://registry.example.test/v2/a/referrers/x?n=2" {
		t.Fatalf("nextLink(relative) = %q, %v", got, err)
	}
	if _, err := s.nextLink(current, `<https://evil.example.test/v2/a>; rel="next"`); err == nil {
		t.Fatal("nextLink(cross-host) error = nil")
	}
	if got, err := s.nextLink(current, `<https://registry.example.test/x>; rel="prev"`); err != nil || got != "" {
		t.Fatalf("nextLink(prev only) = %q, %v", got, err)
	}
}

// TestCheckRequestNamesFieldsWithoutValues proves the setup-time check
// accepts a well-formed request and refuses a malformed one without echoing
// the configured value.
func TestCheckRequestNamesFieldsWithoutValues(t *testing.T) {
	t.Parallel()
	valid := Request{
		Provider:      ProviderGHCR,
		Registry:      "https://ghcr.io",
		Repository:    "example-org/app",
		SubjectDigest: "sha256:" + strings.Repeat("1", 64),
	}
	if err := CheckRequest(valid); err != nil {
		t.Fatalf("CheckRequest(valid) error = %v", err)
	}
	for field, edit := range map[string]func(*Request) string{
		"provider":        func(r *Request) string { r.Provider = "private-mirror"; return r.Provider },
		"registry":        func(r *Request) string { r.Registry = "http://plain.example.test"; return "plain.example.test" },
		"repository":      func(r *Request) string { r.Repository = "Secret Repo"; return r.Repository },
		"subject_digest":  func(r *Request) string { r.SubjectDigest = "sha256:deadbeef"; return "deadbeef" },
		"referrer_digest": func(r *Request) string { r.ReferrerDigest = "sha1:cafebabe"; return "cafebabe" },
	} {
		req := valid
		value := edit(&req)
		err := CheckRequest(req)
		if err == nil {
			t.Fatalf("%s: CheckRequest() error = nil", field)
		}
		if !strings.Contains(err.Error(), field) || strings.Contains(err.Error(), value) {
			t.Fatalf("%s: error %q must name the field and not echo the value", field, err)
		}
	}
}
