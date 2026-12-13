// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package transport

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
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
	client, _, err := HTTPClientWithTLS(5*time.Second, TLSOptions{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("HTTPClientWithTLS() error = %v", err)
	}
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
		t.Fatalf("HTTPClientWithTLS Do(https -> http) error = %v, want ErrRedirectDowngrade", err)
	}
	if sawPlainHTTP {
		t.Fatal("HTTPClientWithTLS followed plain http redirect")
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
