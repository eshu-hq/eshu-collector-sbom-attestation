// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package transport

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	sdktransport "github.com/eshu-hq/eshu-sdk/collector/transport"
)

const (
	defaultHTTPTimeout = 30 * time.Second
	maxRedirects       = 10
)

// DefaultHTTPClient returns a bounded collector HTTP client with
// SafeCheckRedirect enforced so HTTPS downgrades are refused and cross-host
// redirects strip credentials.
func DefaultHTTPClient(timeout time.Duration) *http.Client {
	return WithSafeRedirects(sdktransport.DefaultHTTPClient(timeout))
}

var (
	// ErrRedirectDowngrade is returned when a redirect tries to leave https
	// for a non-https scheme such as plain http.
	ErrRedirectDowngrade = errors.New("refusing redirect downgrade from https")
	// ErrRedirectRefused is returned when a redirect is attempted on a client
	// configured to forbid redirects (for example token or cloud credential
	// exchanges).
	ErrRedirectRefused = errors.New("redirects are not allowed")
)

// SafeCheckRedirect enforces redirect safety for data requests: it caps hops
// at 10, refuses any redirect away from https, and strips credential headers
// whenever a redirect leaves the original request's exact host authority
// (including subdomains). Unauthenticated https redirects to another host
// (such as OCI blob CDN or object storage URLs) remain allowed.
func SafeCheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return errors.New("stopped after 10 redirects")
	}
	if len(via) == 0 || req == nil || req.URL == nil {
		return nil
	}
	for _, prev := range via {
		if prev != nil && prev.URL != nil && strings.EqualFold(prev.URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
			return ErrRedirectDowngrade
		}
	}
	orig := via[0]
	sameHost := orig != nil && orig.URL != nil && sameAuthority(orig.URL, req.URL)
	if sameHost {
		for _, prev := range via[1:] {
			if prev == nil || prev.URL == nil || !sameAuthority(orig.URL, prev.URL) {
				sameHost = false
				break
			}
		}
	}
	if !sameHost {
		req.Header.Del("Authorization")
		req.Header.Del("Proxy-Authorization")
		req.Header.Del("Cookie")
	}
	return nil
}

// RefuseRedirects rejects every HTTP redirect so credential-bearing requests
// cannot be redirected to another endpoint.
func RefuseRedirects(_ *http.Request, _ []*http.Request) error {
	return ErrRedirectRefused
}

// WithSafeRedirects returns a shallow copy of client with SafeCheckRedirect
// enforced before any caller-supplied CheckRedirect. A nil client gets
// DefaultHTTPClient(0). The caller's client is never mutated.
func WithSafeRedirects(client *http.Client) *http.Client {
	if client == nil {
		return DefaultHTTPClient(0)
	}
	clone := *client
	prev := clone.CheckRedirect
	if prev == nil {
		clone.CheckRedirect = SafeCheckRedirect
		return &clone
	}
	clone.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := SafeCheckRedirect(req, via); err != nil {
			return err
		}
		return prev(req, via)
	}
	return &clone
}

// WithNoRedirects returns a shallow copy of client that refuses all HTTP
// redirects. A nil client gets a default-timeout client that refuses redirects.
// The caller's client is never mutated.
func WithNoRedirects(client *http.Client) *http.Client {
	if client == nil {
		return &http.Client{Timeout: defaultHTTPTimeout, CheckRedirect: RefuseRedirects}
	}
	clone := *client
	clone.CheckRedirect = RefuseRedirects
	return &clone
}

// CanonicalAuthority normalizes a URL host authority for exact-origin checks:
// it lowercases the host and omits the scheme's default port (:443 for https,
// :80 for http) while preserving any non-default port.
func CanonicalAuthority(scheme, rawHost string) string {
	trimmed := strings.ToLower(strings.TrimSpace(rawHost))
	if trimmed == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(trimmed)
	if err != nil {
		return trimmed
	}
	if port == "" || (strings.EqualFold(scheme, "https") && port == "443") || (strings.EqualFold(scheme, "http") && port == "80") {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, port)
}

func sameAuthority(a, b *url.URL) bool {
	left := CanonicalAuthority(a.Scheme, a.Host)
	right := CanonicalAuthority(b.Scheme, b.Host)
	return left != "" && left == right
}
