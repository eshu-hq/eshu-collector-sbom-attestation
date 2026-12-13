// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package ociref

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPickLayer(t *testing.T) {
	t.Parallel()
	cdx := Descriptor{MediaType: cdxType, Digest: digestOf([]byte("a"))}
	tar := Descriptor{MediaType: "application/vnd.oci.image.layer.v1.tar", Digest: digestOf([]byte("b"))}
	if got, err := pickLayer([]Descriptor{tar, cdx}, []string{cdxType}); err != nil || got.Digest != cdx.Digest {
		t.Fatalf("pickLayer(typed) = %+v, %v", got, err)
	}
	if got, err := pickLayer([]Descriptor{tar}, []string{cdxType}); err != nil || got.Digest != tar.Digest {
		t.Fatalf("pickLayer(single untyped) = %+v, %v", got, err)
	}
	if _, err := pickLayer(nil, []string{cdxType}); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("pickLayer(none) error = %v", err)
	}
	if _, err := pickLayer([]Descriptor{tar, tar}, []string{cdxType}); !errors.Is(err, ErrAmbiguousReferrer) {
		t.Fatalf("pickLayer(two untyped) error = %v", err)
	}
}

func TestEffectiveArtifactTypeFallsBackToConfig(t *testing.T) {
	t.Parallel()
	m := imageManifest{Config: Descriptor{MediaType: "application/spdx+json"}}
	if got := m.effectiveArtifactType(); got != "application/spdx+json" {
		t.Fatalf("effectiveArtifactType() = %q", got)
	}
}

func TestCheckDigestAlgorithms(t *testing.T) {
	t.Parallel()
	body := []byte("content")
	sum := sha512.Sum512(body)
	if err := checkDigest("sha512:"+hex.EncodeToString(sum[:]), body); err != nil {
		t.Fatalf("checkDigest(sha512) error = %v", err)
	}
	if err := checkDigest("md5:abc", body); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("checkDigest(md5) error = %v", err)
	}
}

func TestTypeAcceptedIgnoresParameters(t *testing.T) {
	t.Parallel()
	accepted := []string{"application/vnd.dev.sigstore.bundle+json"}
	if !typeAccepted("application/vnd.dev.sigstore.bundle+json;version=0.2", accepted) {
		t.Fatal("parameterized bundle type not accepted")
	}
	if typeAccepted("", accepted) {
		t.Fatal("empty type accepted")
	}
}

func TestReadResponseRefusesDeclaredOversize(t *testing.T) {
	t.Parallel()
	resp := &http.Response{StatusCode: http.StatusOK, ContentLength: 100, Body: io.NopCloser(strings.NewReader("x"))}
	if _, err := readResponse(resp, "test", 10); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("readResponse() error = %v, want ErrTooLarge", err)
	}
}

func TestFetchRejectsMalformedRegistryResponses(t *testing.T) {
	t.Parallel()
	for name, handler := range map[string]http.HandlerFunc{
		"bad referrers json": func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("{")) },
		"bad tag index": func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "/referrers/") {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte("{"))
		},
		"server error": func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusBadGateway) },
	} {
		srv := httptest.NewTLSServer(handler)
		client := Client{HTTPClient: srv.Client()}
		req := Request{Provider: ProviderOCI, Registry: srv.URL, Repository: testRepo, SubjectDigest: testSubject, ArtifactTypes: []string{cdxType}}
		if _, err := client.Fetch(context.Background(), req); err == nil {
			t.Fatalf("%s: Fetch() error = nil", name)
		}
		srv.Close()
	}
}

func TestExchangeTokenAcceptsAccessTokenAndRejectsEmpty(t *testing.T) {
	t.Parallel()
	for body, wantErr := range map[string]bool{`{"access_token":"abc"}`: false, `{}`: true, `{`: true} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
		s := &session{client: Client{HTTPClient: srv.Client()}, repo: testRepo}
		token, err := s.exchangeToken(context.Background(), map[string]string{"realm": srv.URL + "/token", "service": "svc"})
		if (err != nil) != wantErr || (!wantErr && token != "abc") {
			t.Fatalf("exchangeToken(%s) = %q, %v", body, token, err)
		}
		srv.Close()
	}
}

func TestContainerCredentialsRelativeURIAndHosts(t *testing.T) {
	t.Parallel()
	var sawPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawPath = r.URL.Path
		_, _ = w.Write([]byte(`{"AccessKeyId":"A","SecretAccessKey":"S"}`))
	}))
	defer srv.Close()
	client := Client{Getenv: func(k string) string {
		if k == "AWS_CONTAINER_AUTHORIZATION_TOKEN" {
			return "inline-token"
		}
		return ""
	}}
	creds, err := client.containerCredentials(context.Background(), srv.URL+"/v2/creds")
	if err != nil || creds.AccessKeyID != "A" || sawPath != "/v2/creds" {
		t.Fatalf("containerCredentials() = %+v, %v (path %q)", creds, err, sawPath)
	}
	for host, want := range map[string]bool{"169.254.170.2": true, "fd00:ec2::23": true, "127.0.0.1": true, "10.0.0.1": false, "metadata": false} {
		if got := allowedHTTPCredentialHost(host); got != want {
			t.Fatalf("allowedHTTPCredentialHost(%q) = %v, want %v", host, got, want)
		}
	}
	relative := Client{Getenv: func(k string) string {
		if k == "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI" {
			return "/v2/credentials/x"
		}
		return ""
	}, HTTPClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "http://169.254.170.2/v2/credentials/x" {
			return nil, errors.New("unexpected URL " + r.URL.String())
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"AccessKeyId":"R","SecretAccessKey":"S"}`)), Header: http.Header{}}, nil
	})}}
	creds, err = relative.awsCredentials(context.Background(), Request{}, "us-east-1", "amazonaws.com")
	if err != nil || creds.AccessKeyID != "R" {
		t.Fatalf("awsCredentials(relative) = %+v, %v", creds, err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestWebIdentityRejectsEmptyCredentials(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`<AssumeRoleWithWebIdentityResponse></AssumeRoleWithWebIdentityResponse>`))
	}))
	defer srv.Close()
	client := Client{HTTPClient: srv.Client(), STSEndpoint: srv.URL, ReadFile: func(string) ([]byte, error) { return []byte("jwt"), nil }}
	if _, err := client.webIdentityCredentials(context.Background(), "/t", "arn", "us-east-1", "amazonaws.com"); err == nil {
		t.Fatal("webIdentityCredentials(empty) error = nil")
	}
}
