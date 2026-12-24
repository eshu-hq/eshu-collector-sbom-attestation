// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package transport

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	sdktransport "github.com/eshu-hq/eshu-sdk/collector/transport"
)

type redirectRoundTripFunc func(*http.Request) (*http.Response, error)

func (f redirectRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDefaultHTTPClientRefusesHTTPSDowngrade(t *testing.T) {
	t.Parallel()

	var sawPlainHTTP bool
	client := DefaultHTTPClient(5 * time.Second)
	client.Transport = redirectRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme == "http" {
			sawPlainHTTP = true
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("downgraded")),
				Header:     http.Header{},
				Request:    r,
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": {"http://registry.example/doc"}},
			Body:       io.NopCloser(strings.NewReader("")),
			Request:    r,
		}, nil
	})

	req, err := http.NewRequest(http.MethodGet, "https://registry.example/doc", nil)
	if err != nil {
		t.Fatalf("http.NewRequest() error = %v", err)
	}
	req.Header.Set("Authorization", "Bearer top-secret")

	resp, err := client.Do(req)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err == nil {
		t.Fatal("Do(https -> http redirect) error = nil, want downgrade refusal")
	}
	if sawPlainHTTP {
		t.Fatal("redirect followed plain http target after https request")
	}
}

func TestDefaultHTTPClientStripsAuthOnCrossHostAndSubdomainRedirects(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		hops       []string
		wantAuth   string
		wantProxy  string
		wantCookie string
	}{
		{
			name:       "subdomain strips credentials",
			hops:       []string{"https://evil.registry.example/doc"},
			wantAuth:   "",
			wantProxy:  "",
			wantCookie: "",
		},
		{
			name:       "cross-host CDN strips credentials",
			hops:       []string{"https://cdn.storage.example/blob?sig=1"},
			wantAuth:   "",
			wantProxy:  "",
			wantCookie: "",
		},
		{
			name:       "different port strips credentials",
			hops:       []string{"https://registry.example:8443/doc"},
			wantAuth:   "",
			wantProxy:  "",
			wantCookie: "",
		},
		{
			name:       "cross-host bounce back to origin keeps credentials stripped",
			hops:       []string{"https://cdn.storage.example/hop", "https://registry.example/doc"},
			wantAuth:   "",
			wantProxy:  "",
			wantCookie: "",
		},
		{
			name:       "same host canonical default port keeps credentials",
			hops:       []string{"https://registry.example:443/doc"},
			wantAuth:   "Bearer top-secret",
			wantProxy:  "Basic cHJveHk=",
			wantCookie: "sid=1",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			hop := 0
			var finalAuth, finalProxy, finalCookie string
			client := DefaultHTTPClient(5 * time.Second)
			client.Transport = redirectRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				if hop < len(tc.hops) {
					next := tc.hops[hop]
					hop++
					return &http.Response{
						StatusCode: http.StatusFound,
						Header:     http.Header{"Location": {next}},
						Body:       io.NopCloser(strings.NewReader("")),
						Request:    r,
					}, nil
				}
				finalAuth = r.Header.Get("Authorization")
				finalProxy = r.Header.Get("Proxy-Authorization")
				finalCookie = r.Header.Get("Cookie")
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader("ok")),
					Header:     http.Header{},
					Request:    r,
				}, nil
			})

			req, err := http.NewRequest(http.MethodGet, "https://registry.example/start", nil)
			if err != nil {
				t.Fatalf("http.NewRequest() error = %v", err)
			}
			req.Header.Set("Authorization", "Bearer top-secret")
			req.Header.Set("Proxy-Authorization", "Basic cHJveHk=")
			req.Header.Set("Cookie", "sid=1")

			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("Do() error = %v", err)
			}
			_ = resp.Body.Close()

			if finalAuth != tc.wantAuth {
				t.Fatalf("final Authorization = %q, want %q", finalAuth, tc.wantAuth)
			}
			if finalProxy != tc.wantProxy {
				t.Fatalf("final Proxy-Authorization = %q, want %q", finalProxy, tc.wantProxy)
			}
			if finalCookie != tc.wantCookie {
				t.Fatalf("final Cookie = %q, want %q", finalCookie, tc.wantCookie)
			}
		})
	}
}

func TestHTTPClientWithTLSRefusesHTTPSDowngrade(t *testing.T) {
	t.Parallel()

	var sawPlainHTTP bool
	rawClient, _, err := sdktransport.HTTPClientWithTLS(5*time.Second, sdktransport.TLSOptions{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("HTTPClientWithTLS() error = %v", err)
	}
	client := WithSafeRedirects(rawClient)
	client.Transport = redirectRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme == "http" {
			sawPlainHTTP = true
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("downgraded")), Header: http.Header{}, Request: r}, nil
		}
		return &http.Response{
			StatusCode: http.StatusMovedPermanently,
			Header:     http.Header{"Location": {"http://registry.example/doc"}},
			Body:       io.NopCloser(strings.NewReader("")),
			Request:    r,
		}, nil
	})

	req, err := http.NewRequest(http.MethodGet, "https://registry.example/doc", nil)
	if err != nil {
		t.Fatalf("http.NewRequest() error = %v", err)
	}
	resp, err := client.Do(req)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, ErrRedirectDowngrade) {
		t.Fatalf("WithSafeRedirects(HTTPClientWithTLS) Do(https -> http) error = %v, want ErrRedirectDowngrade", err)
	}
	if sawPlainHTTP {
		t.Fatal("WithSafeRedirects(HTTPClientWithTLS) followed plain http redirect")
	}
}

func TestSDKTransportEquivalencePins(t *testing.T) {
	t.Parallel()

	// DefaultHTTPClient bounds timeout and preserves safe redirect enforcement.
	if got := DefaultHTTPClient(0).Timeout; got != defaultHTTPTimeout {
		t.Fatalf("DefaultHTTPClient(0).Timeout = %v, want %v", got, defaultHTTPTimeout)
	}
	if got := DefaultHTTPClient(5 * time.Second).Timeout; got != 5*time.Second {
		t.Fatalf("DefaultHTTPClient(5s).Timeout = %v, want 5s", got)
	}

	// ParseBaseURL rejects credential-bearing malformed URLs without leaking credentials.
	const secret = "transport-secret-canary"
	if _, err := sdktransport.ParseBaseURL("oci", "https://user:"+secret+"@registry.example:badport"); err == nil || !errors.Is(err, sdktransport.ErrInvalidBaseURL) || strings.Contains(err.Error(), secret) {
		t.Fatalf("ParseBaseURL(malformed credential) = %v, want ErrInvalidBaseURL without secret", err)
	}

	// MaxResponseBytes enforces bounded response reads and classifies ErrResponseTooLarge as terminal.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":"0123456789abcdef"}`))
	}))
	defer srv.Close()
	baseURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	err = sdktransport.DoJSON(context.Background(), sdktransport.JSONRequest{
		Provider:         "oci",
		BaseURL:          baseURL,
		Client:           srv.Client(),
		Out:              &out,
		MaxResponseBytes: 8,
	})
	if !errors.Is(err, sdktransport.ErrResponseTooLarge) {
		t.Fatalf("DoJSON(MaxResponseBytes=8) = %v, want ErrResponseTooLarge", err)
	}
	classified := sdktransport.ClassifyProviderFailure("oci", err, sdktransport.StatusPolicy{TerminalRedirects: true}, sdktransport.FailureRetryable)
	if !classified.TerminalFailure() || classified.FailureClass() != string(sdktransport.FailureTerminal) {
		t.Fatalf("ClassifyProviderFailure(ErrResponseTooLarge) = %+v, want terminal", classified)
	}
	if got := (sdktransport.StatusPolicy{TerminalRedirects: true}).ClassifyStatus(http.StatusFound); !got.Terminal {
		t.Fatalf("ClassifyStatus(302, TerminalRedirects=true) = %+v, want terminal", got)
	}
}

func TestRedirectWrappersAndCanonicalAuthority(t *testing.T) {
	t.Parallel()

	if got := WithSafeRedirects(nil); got == nil || got.CheckRedirect == nil || got.Timeout != defaultHTTPTimeout {
		t.Fatalf("WithSafeRedirects(nil) = %+v", got)
	}
	if got := WithNoRedirects(nil); got == nil || got.CheckRedirect == nil || got.Timeout != defaultHTTPTimeout {
		t.Fatalf("WithNoRedirects(nil) = %+v", got)
	}
	if err := WithNoRedirects(nil).CheckRedirect(nil, nil); !errors.Is(err, ErrRedirectRefused) {
		t.Fatalf("WithNoRedirects(nil) CheckRedirect() error = %v, want ErrRedirectRefused", err)
	}
	plain := &http.Client{Timeout: 7 * time.Second}
	if wrapped := WithSafeRedirects(plain); wrapped.Timeout != 7*time.Second || wrapped.CheckRedirect == nil || plain.CheckRedirect != nil {
		t.Fatalf("WithSafeRedirects(plain) mutated caller or lost timeout: %+v", wrapped)
	}
	if noRedir := WithNoRedirects(plain); noRedir.Timeout != 7*time.Second || !errors.Is(noRedir.CheckRedirect(nil, nil), ErrRedirectRefused) || plain.CheckRedirect != nil {
		t.Fatalf("WithNoRedirects(plain) = %+v", noRedir)
	}

	// Chained CheckRedirect runs after SafeCheckRedirect on allowed hops and is
	// bypassed when SafeCheckRedirect rejects a downgrade.
	customErr := errors.New("custom refusal")
	var customCalled bool
	base := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			customCalled = true
			return customErr
		},
		Transport: redirectRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusFound,
				Header:     http.Header{"Location": {"https://registry.example/next"}},
				Body:       io.NopCloser(strings.NewReader("")),
				Request:    r,
			}, nil
		}),
	}
	wrapped := WithSafeRedirects(base)
	req, _ := http.NewRequest(http.MethodGet, "https://registry.example/start", nil)
	resp, err := wrapped.Do(req)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, customErr) || !customCalled {
		t.Fatalf("WithSafeRedirects(chained) = %v (called=%v), want customErr", err, customCalled)
	}

	customCalled = false
	downgradeReq, _ := http.NewRequest(http.MethodGet, "http://registry.example/plain", nil)
	origHTTPS, _ := http.NewRequest(http.MethodGet, "https://registry.example/start", nil)
	if err := wrapped.CheckRedirect(downgradeReq, []*http.Request{origHTTPS}); !errors.Is(err, ErrRedirectDowngrade) || customCalled {
		t.Fatalf("WithSafeRedirects(downgrade) = %v (called=%v), want ErrRedirectDowngrade without calling custom hook", err, customCalled)
	}

	if err := SafeCheckRedirect(origHTTPS, nil); err != nil {
		t.Fatalf("SafeCheckRedirect(empty via) error = %v", err)
	}
	if err := SafeCheckRedirect(origHTTPS, make([]*http.Request, maxRedirects)); err == nil {
		t.Fatal("SafeCheckRedirect(10 hops) error = nil, want redirect cap error")
	}

	for in, want := range map[[2]string]string{
		{"https", "REGISTRY.EXAMPLE:443"}:  "registry.example",
		{"https", "registry.example:8443"}: "registry.example:8443",
		{"http", "example.test:80"}:        "example.test",
		{"https", "[::1]:443"}:             "[::1]",
		{"https", "[::1]:8443"}:            "[::1]:8443",
		{"https", ""}:                      "",
	} {
		if got := CanonicalAuthority(in[0], in[1]); got != want {
			t.Fatalf("CanonicalAuthority(%q, %q) = %q, want %q", in[0], in[1], got, want)
		}
	}
}
