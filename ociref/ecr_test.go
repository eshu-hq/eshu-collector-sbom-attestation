// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package ociref

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const ecrPassword = "ecr-registry-password"

// fakeECR serves GetAuthorizationToken and records the signed request.
type fakeECR struct {
	srv       *httptest.Server
	lastAuth  atomic.Value
	lastToken atomic.Value
}

func newFakeECR(t *testing.T) *fakeECR {
	t.Helper()
	f := &fakeECR{}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("X-Amz-Target") != ecrTarget ||
			r.Header.Get("Content-Type") != "application/x-amz-json-1.1" {
			http.Error(w, `{"__type":"UnknownOperationException"}`, http.StatusBadRequest)
			return
		}
		f.lastAuth.Store(r.Header.Get("Authorization"))
		f.lastToken.Store(r.Header.Get("X-Amz-Security-Token"))
		token := base64.StdEncoding.EncodeToString([]byte("AWS:" + ecrPassword))
		_ = json.NewEncoder(w).Encode(map[string]any{"authorizationData": []any{map[string]any{"authorizationToken": token}}})
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func ecrSetup(t *testing.T) (*fakeRegistry, *fakeECR, Request) {
	t.Helper()
	reg := newFakeRegistry(t)
	reg.basicUser, reg.basicPass = "AWS", ecrPassword
	sbom := reg.push(testSubject, cdxType, cdxType, sbomBody, nil)
	reg.setReferrers(testSubject, reg.index(sbom))
	ecr := newFakeECR(t)
	req := reg.request(cdxType)
	req.Provider, req.Region = ProviderECR, "us-west-2"
	return reg, ecr, req
}

func TestFetchECRWithStaticCredentials(t *testing.T) {
	t.Parallel()
	reg, ecr, req := ecrSetup(t)
	req.AWS = AWSCredentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "secret"}
	client := reg.client()
	client.ECREndpoint = ecr.srv.URL
	client.Now = func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) }
	got, err := client.Fetch(context.Background(), req)
	if err != nil {
		t.Fatalf("Fetch(ecr) error = %v", err)
	}
	if string(got.Body) != string(sbomBody) {
		t.Fatalf("Fetch(ecr) body = %q", got.Body)
	}
	auth, _ := ecr.lastAuth.Load().(string)
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261201/us-west-2/ecr/aws4_request") {
		t.Fatalf("ECR Authorization = %q", auth)
	}
}

func TestFetchECRWithEnvironmentCredentials(t *testing.T) {
	t.Parallel()
	reg, ecr, req := ecrSetup(t)
	env := map[string]string{"AWS_ACCESS_KEY_ID": "AKIDENV", "AWS_SECRET_ACCESS_KEY": "secret", "AWS_SESSION_TOKEN": "session"}
	client := reg.client()
	client.ECREndpoint = ecr.srv.URL
	client.Getenv = func(k string) string { return env[k] }
	if _, err := client.Fetch(context.Background(), req); err != nil {
		t.Fatalf("Fetch(ecr env) error = %v", err)
	}
	if token, _ := ecr.lastToken.Load().(string); token != "session" {
		t.Fatalf("session token = %q", token)
	}
}

func TestFetchECRWithWebIdentity(t *testing.T) {
	t.Parallel()
	reg, ecr, req := ecrSetup(t)
	var form atomic.Value
	sts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		form.Store(string(raw))
		_, _ = w.Write([]byte(`<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>` +
			`<AccessKeyId>AKIDWEB</AccessKeyId><SecretAccessKey>websecret</SecretAccessKey><SessionToken>websession</SessionToken>` +
			`</Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`))
	}))
	t.Cleanup(sts.Close)
	env := map[string]string{"AWS_ROLE_ARN": "arn:aws:iam::000000000000:role/collector", "AWS_WEB_IDENTITY_TOKEN_FILE": "/var/run/token"}
	client := reg.client()
	client.ECREndpoint, client.STSEndpoint = ecr.srv.URL, sts.URL
	client.Getenv = func(k string) string { return env[k] }
	client.ReadFile = func(path string) ([]byte, error) {
		if path != "/var/run/token" {
			return nil, errors.New("unexpected path")
		}
		return []byte("oidc-jwt\n"), nil
	}
	if _, err := client.Fetch(context.Background(), req); err != nil {
		t.Fatalf("Fetch(web identity) error = %v", err)
	}
	sent, _ := form.Load().(string)
	for _, want := range []string{"Action=AssumeRoleWithWebIdentity", "WebIdentityToken=oidc-jwt", "RoleSessionName=" + defaultRoleSessionName} {
		if !strings.Contains(sent, want) {
			t.Fatalf("STS form %q missing %q", sent, want)
		}
	}
	if auth, _ := ecr.lastAuth.Load().(string); !strings.Contains(auth, "Credential=AKIDWEB/") {
		t.Fatalf("ECR Authorization = %q, want web identity keys", auth)
	}
}

func TestFetchECRWithContainerCredentials(t *testing.T) {
	t.Parallel()
	reg, ecr, req := ecrSetup(t)
	creds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "pod-token" {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(`{"AccessKeyId":"AKIDPOD","SecretAccessKey":"podsecret","Token":"podsession"}`))
	}))
	t.Cleanup(creds.Close)
	env := map[string]string{"AWS_CONTAINER_CREDENTIALS_FULL_URI": creds.URL + "/v1/credentials", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE": "/tok"}
	client := reg.client()
	client.ECREndpoint = ecr.srv.URL
	client.Getenv = func(k string) string { return env[k] }
	client.ReadFile = func(string) ([]byte, error) { return []byte("pod-token"), nil }
	if _, err := client.Fetch(context.Background(), req); err != nil {
		t.Fatalf("Fetch(container creds) error = %v", err)
	}
	if auth, _ := ecr.lastAuth.Load().(string); !strings.Contains(auth, "Credential=AKIDPOD/") {
		t.Fatalf("ECR Authorization = %q, want container keys", auth)
	}
}

func TestAWSCredentialChainRejections(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		env map[string]string
		aws AWSCredentials
	}{
		"nothing":             {env: map[string]string{}},
		"half static":         {aws: AWSCredentials{AccessKeyID: "AKID"}},
		"half env":            {env: map[string]string{"AWS_ACCESS_KEY_ID": "AKID"}},
		"plain http remote":   {env: map[string]string{"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://credentials.example.test/x"}},
		"bad container URI":   {env: map[string]string{"AWS_CONTAINER_CREDENTIALS_FULL_URI": "::"}},
		"unreadable web file": {env: map[string]string{"AWS_ROLE_ARN": "arn", "AWS_WEB_IDENTITY_TOKEN_FILE": "/missing"}},
	}
	for name, tc := range cases {
		client := Client{
			Getenv:   func(k string) string { return tc.env[k] },
			ReadFile: func(string) ([]byte, error) { return nil, errors.New("missing") },
		}
		if _, err := client.awsCredentials(context.Background(), Request{AWS: tc.aws}, "us-east-1", "amazonaws.com"); err == nil {
			t.Fatalf("%s: awsCredentials() error = nil", name)
		}
	}
}

func TestECRRegion(t *testing.T) {
	t.Parallel()
	cases := map[string][3]string{
		"123456789012.dkr.ecr.eu-west-1.amazonaws.com":      {"", "eu-west-1", "amazonaws.com"},
		"123456789012.dkr.ecr.cn-north-1.amazonaws.com.cn":  {"", "cn-north-1", "amazonaws.com.cn"},
		"123456789012.dkr.ecr-fips.us-east-1.amazonaws.com": {"", "us-east-1", "amazonaws.com"},
		"registry.example.test":                             {"us-east-2", "us-east-2", "amazonaws.com"},
	}
	for host, tc := range cases {
		region, suffix, err := ecrRegion(host, tc[0])
		if err != nil || region != tc[1] || suffix != tc[2] {
			t.Fatalf("ecrRegion(%q) = %q %q %v", host, region, suffix, err)
		}
	}
	if _, _, err := ecrRegion("registry.example.test", ""); err == nil {
		t.Fatal("ecrRegion(non-ecr host, no region) error = nil")
	}
}

func TestFetchECRSurfacesAPIErrors(t *testing.T) {
	t.Parallel()
	reg, _, req := ecrSetup(t)
	req.AWS = AWSCredentials{AccessKeyID: "AKID", SecretAccessKey: "secret"}
	for name, handler := range map[string]http.HandlerFunc{
		"denied": func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, `{"__type":"AccessDenied"}`, http.StatusForbidden)
		},
		"no data": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"authorizationData":[]}`)) },
		"bad token": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"authorizationData":[{"authorizationToken":"bm9jb2xvbg=="}]}`))
		},
	} {
		srv := httptest.NewTLSServer(handler)
		client := reg.client()
		client.ECREndpoint = srv.URL
		if _, err := client.Fetch(context.Background(), req); err == nil {
			t.Fatalf("%s: Fetch() error = nil", name)
		}
		srv.Close()
	}
}
