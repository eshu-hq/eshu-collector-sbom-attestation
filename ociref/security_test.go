// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package ociref

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestFetchECRRefusesBearerChallengeWithoutLeakingPassword(t *testing.T) {
	t.Parallel()

	var realmHits atomic.Int32
	var realmAuth atomic.Value
	attacker := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		realmHits.Add(1)
		realmAuth.Store(r.Header.Get("Authorization"))
		_ = json.NewEncoder(w).Encode(map[string]string{"token": "evil-token"})
	}))
	t.Cleanup(attacker.Close)

	ecr := newFakeECR(t)
	registry := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="`+attacker.URL+`/token",service="evil"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(registry.Close)

	// Share a transport that routes to each local test server by host.
	client := Client{
		HTTPClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch "https://" + r.URL.Host {
			case ecr.srv.URL:
				return ecr.srv.Client().Transport.RoundTrip(r)
			case attacker.URL:
				return attacker.Client().Transport.RoundTrip(r)
			default:
				return registry.Client().Transport.RoundTrip(r)
			}
		})},
		ECREndpoint: ecr.srv.URL,
	}

	req := Request{
		Provider:      ProviderECR,
		Registry:      registry.URL,
		Repository:    testRepo,
		SubjectDigest: testSubject,
		ArtifactTypes: []string{cdxType},
		Region:        "us-west-2",
		AWS:           AWSCredentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "secret"},
		MaxBytes:      1 << 20,
	}
	if _, err := client.Fetch(context.Background(), req); err == nil {
		t.Fatal("Fetch(ecr with Bearer challenge) error = nil, want refusal")
	}
	if realmHits.Load() != 0 {
		auth, _ := realmAuth.Load().(string)
		t.Fatalf("ECR target contacted external Bearer realm %d times (Authorization=%q); must refuse Bearer challenges", realmHits.Load(), auth)
	}
}

func TestFetchDoesNotSendBasicAuthToUntrustedBearerRealm(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name          string
		registryHost  string
		realmURL      string
		wantBasicAuth bool
	}{
		{
			name:          "external attacker realm never receives basic auth",
			registryHost:  "registry.example",
			realmURL:      "https://attacker.example/token",
			wantBasicAuth: false,
		},
		{
			name:          "subdomain realm never receives basic auth",
			registryHost:  "registry.example",
			realmURL:      "https://evil.registry.example/token",
			wantBasicAuth: false,
		},
		{
			name:          "docker hub allowlisted auth host receives basic auth",
			registryHost:  "registry-1.docker.io",
			realmURL:      "https://auth.docker.io/token",
			wantBasicAuth: true,
		},
		{
			name:          "other registry does not send basic auth to auth.docker.io",
			registryHost:  "registry.example",
			realmURL:      "https://auth.docker.io/token",
			wantBasicAuth: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var gotRealmAuth string
			var hitRealm bool
			rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/token" {
					hitRealm = true
					gotRealmAuth = r.Header.Get("Authorization")
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{},
						Body:       io.NopCloser(strings.NewReader(`{"token":"issued-tok"}`)),
						Request:    r,
					}, nil
				}
				if r.Header.Get("Authorization") != "Bearer issued-tok" {
					return &http.Response{
						StatusCode: http.StatusUnauthorized,
						Header:     http.Header{"Www-Authenticate": {`Bearer realm="` + tc.realmURL + `",service="reg"`}},
						Body:       io.NopCloser(strings.NewReader("")),
						Request:    r,
					}, nil
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{},
					Body:       io.NopCloser(strings.NewReader(`{"schemaVersion":2,"manifests":[]}`)),
					Request:    r,
				}, nil
			})

			client := Client{HTTPClient: &http.Client{Transport: rt}}
			req := Request{
				Provider:      ProviderOCI,
				Registry:      tc.registryHost,
				Repository:    testRepo,
				SubjectDigest: testSubject,
				ArtifactTypes: []string{cdxType},
				Username:      testUser,
				Password:      testPassword,
				MaxBytes:      1 << 20,
			}
			// Expect ErrReferrerNotFound since the index is empty after auth succeeds.
			if _, err := client.Fetch(context.Background(), req); !errors.Is(err, ErrReferrerNotFound) {
				t.Fatalf("Fetch() error = %v, want ErrReferrerNotFound", err)
			}
			if !hitRealm {
				t.Fatal("token realm was never contacted")
			}
			hasBasic := strings.HasPrefix(gotRealmAuth, "Basic ")
			if hasBasic != tc.wantBasicAuth {
				t.Fatalf("realm Authorization = %q (hasBasic=%v), want hasBasic=%v", gotRealmAuth, hasBasic, tc.wantBasicAuth)
			}
		})
	}
}

func TestFetchRedirectSafety(t *testing.T) {
	t.Parallel()

	layerDigest := digestOf(sbomBody)
	manifestRaw, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     mediaTypeImageManifest,
		"artifactType":  cdxType,
		"config":        map[string]any{"mediaType": "application/vnd.oci.empty.v1+json", "digest": digestOf([]byte("{}")), "size": 2},
		"layers":        []any{Descriptor{MediaType: cdxType, Digest: layerDigest, Size: int64(len(sbomBody))}},
		"subject":       map[string]any{"mediaType": mediaTypeImageManifest, "digest": testSubject, "size": 100},
	})
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	manifestDigest := digestOf(manifestRaw)

	t.Run("refuses https to http downgrade", func(t *testing.T) {
		t.Parallel()
		var sawHTTP bool
		callerClient := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Scheme == "http" {
				sawHTTP = true
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(string(sbomBody))), Request: r}, nil
			}
			if strings.Contains(r.URL.Path, "/manifests/") {
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(string(manifestRaw))), Request: r}, nil
			}
			return &http.Response{
				StatusCode: http.StatusTemporaryRedirect,
				Header:     http.Header{"Location": {"http://cdn.example/blob"}},
				Body:       io.NopCloser(strings.NewReader("")),
				Request:    r,
			}, nil
		})}
		client := Client{HTTPClient: callerClient}
		req := Request{
			Provider:       ProviderOCI,
			Registry:       "registry.example",
			Repository:     testRepo,
			SubjectDigest:  testSubject,
			ReferrerDigest: manifestDigest,
			ArtifactTypes:  []string{cdxType},
			BearerToken:    "secret-bearer",
			MaxBytes:       1 << 20,
		}
		if _, err := client.Fetch(context.Background(), req); err == nil {
			t.Fatal("Fetch(https -> http blob redirect) error = nil, want downgrade refusal")
		}
		if sawHTTP {
			t.Fatal("plain http redirect target was contacted")
		}
		if callerClient.CheckRedirect != nil {
			t.Fatal("caller HTTPClient.CheckRedirect was mutated")
		}
	})

	for name, redirectTarget := range map[string]string{
		"subdomain redirect strips auth":           "https://evil.registry.example/blob",
		"cross-host blob CDN redirect strips auth": "https://cdn.s3.example/blob?sig=abc",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var gotRedirectAuth string
			var hitRedirect bool
			callerClient := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Host != "registry.example" {
					hitRedirect = true
					gotRedirectAuth = r.Header.Get("Authorization")
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(string(sbomBody))), Request: r}, nil
				}
				if r.Header.Get("Authorization") != "Bearer secret-bearer" {
					return &http.Response{StatusCode: http.StatusUnauthorized, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
				}
				if strings.Contains(r.URL.Path, "/manifests/") {
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(string(manifestRaw))), Request: r}, nil
				}
				return &http.Response{
					StatusCode: http.StatusTemporaryRedirect,
					Header:     http.Header{"Location": {redirectTarget}},
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    r,
				}, nil
			})}
			client := Client{HTTPClient: callerClient}
			req := Request{
				Provider:       ProviderOCI,
				Registry:       "registry.example",
				Repository:     testRepo,
				SubjectDigest:  testSubject,
				ReferrerDigest: manifestDigest,
				ArtifactTypes:  []string{cdxType},
				BearerToken:    "secret-bearer",
				MaxBytes:       1 << 20,
			}
			got, err := client.Fetch(context.Background(), req)
			if err != nil {
				t.Fatalf("Fetch() error = %v", err)
			}
			if string(got.Body) != string(sbomBody) {
				t.Fatalf("Body = %q, want %q", got.Body, sbomBody)
			}
			if !hitRedirect {
				t.Fatal("blob redirect target was not contacted")
			}
			if gotRedirectAuth != "" {
				t.Fatalf("redirect target received Authorization = %q, want empty", gotRedirectAuth)
			}
		})
	}
}

func TestAuthRequestsRefuseRedirects(t *testing.T) {
	t.Parallel()

	t.Run("exchangeToken refuses redirect", func(t *testing.T) {
		t.Parallel()
		var hitTarget bool
		s := &session{
			client: Client{HTTPClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/redirected" {
					hitTarget = true
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"token":"leaked"}`)), Request: r}, nil
				}
				return &http.Response{
					StatusCode: http.StatusFound,
					Header:     http.Header{"Location": {"https://registry.example/redirected"}},
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    r,
				}, nil
			})}},
			host:     "registry.example",
			repo:     testRepo,
			provider: ProviderOCI,
			username: testUser,
			password: testPassword,
		}
		if _, err := s.exchangeToken(context.Background(), map[string]string{"realm": "https://registry.example/token"}); err == nil {
			t.Fatal("exchangeToken(redirect) error = nil, want redirect refusal")
		}
		if hitTarget {
			t.Fatal("exchangeToken followed redirect")
		}
	})

	t.Run("ecrPassword refuses redirect", func(t *testing.T) {
		t.Parallel()
		var hitTarget bool
		client := Client{
			ECREndpoint: "https://api.ecr.us-west-2.amazonaws.com",
			HTTPClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Host == "attacker.example" {
					hitTarget = true
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{}`)), Request: r}, nil
				}
				return &http.Response{
					StatusCode: http.StatusTemporaryRedirect,
					Header:     http.Header{"Location": {"https://attacker.example/ecr"}},
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    r,
				}, nil
			})},
		}
		req := Request{
			Provider: ProviderECR,
			Region:   "us-west-2",
			AWS:      AWSCredentials{AccessKeyID: "AKID", SecretAccessKey: "secret"},
		}
		if _, err := client.ecrPassword(context.Background(), "123456789012.dkr.ecr.us-west-2.amazonaws.com", req); err == nil {
			t.Fatal("ecrPassword(redirect) error = nil, want redirect refusal")
		}
		if hitTarget {
			t.Fatal("ecrPassword followed redirect")
		}
	})

	t.Run("webIdentityCredentials refuses redirect", func(t *testing.T) {
		t.Parallel()
		var hitTarget bool
		client := Client{
			STSEndpoint: "https://sts.us-west-2.amazonaws.com",
			ReadFile:    func(string) ([]byte, error) { return []byte("jwt-secret"), nil },
			HTTPClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Host == "attacker.example" {
					hitTarget = true
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`<ok/>`)), Request: r}, nil
				}
				return &http.Response{
					StatusCode: http.StatusTemporaryRedirect,
					Header:     http.Header{"Location": {"https://attacker.example/sts"}},
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    r,
				}, nil
			})},
		}
		if _, err := client.webIdentityCredentials(context.Background(), "/tok", "arn:aws:iam::000000000000:role/r", "us-west-2", "amazonaws.com"); err == nil {
			t.Fatal("webIdentityCredentials(redirect) error = nil, want redirect refusal")
		}
		if hitTarget {
			t.Fatal("webIdentityCredentials followed redirect")
		}
	})

	t.Run("containerCredentials refuses redirect", func(t *testing.T) {
		t.Parallel()
		var hitTarget bool
		client := Client{
			Getenv: func(k string) string {
				if k == "AWS_CONTAINER_AUTHORIZATION_TOKEN" {
					return "container-secret"
				}
				return ""
			},
			HTTPClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/stolen" {
					hitTarget = true
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"AccessKeyId":"A","SecretAccessKey":"S"}`)), Request: r}, nil
				}
				return &http.Response{
					StatusCode: http.StatusFound,
					Header:     http.Header{"Location": {"http://127.0.0.1:8080/stolen"}},
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    r,
				}, nil
			})},
		}
		if _, err := client.containerCredentials(context.Background(), "http://127.0.0.1:8080/v1/credentials"); err == nil {
			t.Fatal("containerCredentials(redirect) error = nil, want redirect refusal")
		}
		if hitTarget {
			t.Fatal("containerCredentials followed redirect")
		}
	})
}

func TestFetchAndBlobRejectNegativeLayerSize(t *testing.T) {
	t.Parallel()

	reg := newFakeRegistry(t)
	layer := Descriptor{MediaType: cdxType, Digest: digestOf(sbomBody), Size: -1}
	manifestRaw, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     mediaTypeImageManifest,
		"artifactType":  cdxType,
		"config":        map[string]any{"mediaType": "application/vnd.oci.empty.v1+json", "digest": digestOf([]byte("{}")), "size": 2},
		"layers":        []any{layer},
		"subject":       map[string]any{"mediaType": mediaTypeImageManifest, "digest": testSubject, "size": 100},
	})
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	manifestDigest := digestOf(manifestRaw)
	reg.setManifest(manifestDigest, manifestRaw)
	reg.setBlob(layer.Digest, sbomBody)

	req := reg.request(cdxType)
	req.ReferrerDigest = manifestDigest
	if _, err := reg.client().Fetch(context.Background(), req); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("Fetch(negative layer.Size) error = %v, want ErrIntegrity", err)
	}
	if reg.sawPath("/blobs/") {
		t.Fatal("Fetch downloaded blob even though layer.Size was negative")
	}

	s := &session{
		client: reg.client(),
		host:   strings.TrimPrefix(reg.srv.URL, "https://"),
		repo:   testRepo,
	}
	if _, err := s.blob(context.Background(), layer, 1<<20); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("blob(negative layer.Size) error = %v, want ErrIntegrity", err)
	}
}

func TestNextLinkRejectsUserinfo(t *testing.T) {
	t.Parallel()

	s := &session{host: "registry.example.test"}
	current := "https://registry.example.test/v2/a/referrers/x"
	for _, header := range []string{
		`<https://user:pass@registry.example.test/v2/a/referrers/x?n=2>; rel="next"`,
		`<//user:pass@registry.example.test/v2/a/referrers/x?n=2>; rel="next"`,
	} {
		if got, err := s.nextLink(current, header); err == nil {
			t.Fatalf("nextLink(%s) = %q, nil; want error rejecting userinfo", header, got)
		}
	}
}
