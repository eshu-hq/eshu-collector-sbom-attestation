// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package ociref

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	localtransport "github.com/eshu-hq/eshu-collector-sbom-attestation/runtime/transport"
	"github.com/eshu-hq/eshu-sdk/collector/transport"
)

// registryProvider labels registry HTTP errors; it is a bounded token, never
// a host or URL.
const registryProvider = "oci_registry"

// session carries the per-fetch registry authentication state. One fetch
// reads one repository, so one pull-scoped token covers every request.
type session struct {
	client   Client
	host     string
	repo     string
	provider string
	username string
	password string
	// bearer is the configured or exchanged registry token.
	bearer string
	// exchanged records that a challenge was already answered, so a second
	// 401 fails instead of looping.
	exchanged bool
}

func (s *session) initAuth(ctx context.Context, req Request) error {
	hasBasic := req.Username != "" || req.Password != ""
	if hasBasic && req.BearerToken != "" {
		return errors.New("configure either username/password or a bearer token, not both")
	}
	if hasBasic && (req.Username == "" || req.Password == "") {
		return errors.New("username and password must be configured together")
	}
	switch strings.TrimSpace(req.Provider) {
	case ProviderECR:
		if hasBasic || req.BearerToken != "" {
			return errors.New("provider ecr authenticates with AWS credentials; registry credentials must not be configured")
		}
		password, err := s.client.ecrPassword(ctx, s.host, req)
		if err != nil {
			return err
		}
		s.username, s.password = "AWS", password
	case ProviderOCI, ProviderGHCR:
		s.username, s.password, s.bearer = req.Username, req.Password, req.BearerToken
	default:
		return errors.New("provider must be oci, ghcr, or ecr")
	}
	return nil
}

func (s *session) registryURL(path string) string {
	return "https://" + s.host + "/v2/" + s.repo + path
}

// get performs one authenticated GET, answering at most one auth challenge,
// and returns the body read under limit. A 404 returns a transport.HTTPError
// with StatusCode 404 so callers can choose a fallback.
func (s *session) get(ctx context.Context, rawURL, accept string, limit int64) ([]byte, http.Header, error) {
	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, nil, transport.HTTPError{Provider: registryProvider, Message: "request failed", Cause: err}
		}
		req.Header.Set("Accept", accept)
		s.authorize(req)
		resp, err := s.client.httpClient().Do(req)
		if err != nil {
			return nil, nil, transport.HTTPError{Provider: registryProvider, Message: "request failed", Cause: err}
		}
		if resp.StatusCode == http.StatusUnauthorized && !s.exchanged {
			challenge := resp.Header.Get("WWW-Authenticate")
			drain(resp)
			if err := s.answerChallenge(ctx, challenge); err != nil {
				return nil, nil, err
			}
			continue
		}
		body, err := readResponse(resp, registryProvider, limit)
		if err != nil {
			return nil, nil, err
		}
		return body, resp.Header, nil
	}
	return nil, nil, transport.HTTPError{Provider: registryProvider, StatusCode: http.StatusUnauthorized, Message: "unauthorized"}
}

func (s *session) authorize(req *http.Request) {
	switch {
	case s.bearer != "":
		req.Header.Set("Authorization", "Bearer "+s.bearer)
	case s.exchanged && s.username != "":
		req.SetBasicAuth(s.username, s.password)
	}
}

// trustedTokenAuthHosts maps registry authorities whose official token service
// lives on a separate host to that allowlisted auth authority.
var trustedTokenAuthHosts = map[string]string{
	"registry-1.docker.io": "auth.docker.io",
	"index.docker.io":      "auth.docker.io",
	"docker.io":            "auth.docker.io",
}

// answerChallenge handles a 401: Bearer challenges exchange (optionally
// Basic-authenticated, only against the registry's own host or an allowlisted
// auth host) credentials for a pull token at an https realm; Basic challenges
// send the configured username and password. ECR registries only use Basic
// AWS:<token> and never perform Bearer token exchange.
func (s *session) answerChallenge(ctx context.Context, header string) error {
	s.exchanged = true
	scheme, params := parseChallenge(header)
	switch scheme {
	case "bearer":
		if strings.EqualFold(strings.TrimSpace(s.provider), ProviderECR) {
			return transport.HTTPError{Provider: registryProvider, StatusCode: http.StatusUnauthorized, Message: "ecr registry must not use bearer token exchange"}
		}
		if s.bearer != "" {
			return transport.HTTPError{Provider: registryProvider, StatusCode: http.StatusUnauthorized, Message: "configured bearer token rejected"}
		}
		token, err := s.exchangeToken(ctx, params)
		if err != nil {
			return err
		}
		s.bearer = token
		return nil
	case "basic":
		if s.username == "" {
			return transport.HTTPError{Provider: registryProvider, StatusCode: http.StatusUnauthorized, Message: "registry requires credentials"}
		}
		return nil
	default:
		return transport.HTTPError{Provider: registryProvider, StatusCode: http.StatusUnauthorized, Message: "unsupported auth challenge"}
	}
}

func (s *session) exchangeToken(ctx context.Context, params map[string]string) (string, error) {
	if strings.EqualFold(strings.TrimSpace(s.provider), ProviderECR) {
		return "", transport.HTTPError{Provider: registryProvider, StatusCode: http.StatusUnauthorized, Message: "ecr registry must not use bearer token exchange"}
	}
	realm, err := url.Parse(params["realm"])
	if err != nil || !strings.EqualFold(realm.Scheme, "https") || realm.Host == "" || realm.User != nil {
		return "", errors.New("registry token realm must be an https URL without credentials")
	}
	query := realm.Query()
	if service := params["service"]; service != "" {
		query.Set("service", service)
	}
	query.Set("scope", "repository:"+s.repo+":pull")
	realm.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
	if err != nil {
		return "", transport.HTTPError{Provider: "oci_token", Message: "request failed", Cause: err}
	}
	if s.username != "" && s.trustedTokenRealm(realm) {
		req.SetBasicAuth(s.username, s.password)
	}
	resp, err := s.client.authHTTPClient().Do(req)
	if err != nil {
		return "", transport.HTTPError{Provider: "oci_token", Message: "request failed", Cause: err}
	}
	body, err := readResponse(resp, "oci_token", maxTokenBytes)
	if err != nil {
		return "", err
	}
	var token struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &token); err != nil {
		return "", transport.HTTPError{Provider: "oci_token", Message: "decode response", Cause: err}
	}
	value := strings.TrimSpace(token.Token)
	if value == "" {
		value = strings.TrimSpace(token.AccessToken)
	}
	if value == "" {
		return "", transport.HTTPError{Provider: "oci_token", Message: "token response carried no token"}
	}
	return value, nil
}

// parseChallenge parses `Scheme k="v", k2="v2"` into a lowercased scheme
// and its parameters. Quoted values may contain commas.
func parseChallenge(header string) (string, map[string]string) {
	header = strings.TrimSpace(header)
	scheme, rest, _ := strings.Cut(header, " ")
	params := map[string]string{}
	for rest = strings.TrimSpace(rest); rest != ""; {
		key, after, ok := strings.Cut(rest, "=")
		if !ok {
			break
		}
		key = strings.ToLower(strings.TrimSpace(key))
		after = strings.TrimSpace(after)
		var value string
		if strings.HasPrefix(after, `"`) {
			end := strings.Index(after[1:], `"`)
			if end < 0 {
				break
			}
			value, after = after[1:end+1], after[end+2:]
		} else {
			value, after, _ = strings.Cut(after, ",")
			after = "," + after
		}
		params[key] = strings.TrimSpace(value)
		rest = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(after), ","))
	}
	return strings.ToLower(scheme), params
}

// readResponse maps a non-2xx status to transport.HTTPError and reads a 2xx
// body under limit, failing (not truncating) when it is longer.
func readResponse(resp *http.Response, provider string, limit int64) ([]byte, error) {
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, transport.HTTPError{
			Provider:        provider,
			StatusCode:      resp.StatusCode,
			Message:         http.StatusText(resp.StatusCode),
			RetryAfter:      transport.ParseRetryAfterHeader(resp.Header.Get("Retry-After")),
			RateLimitReason: strings.TrimSpace(resp.Header.Get("RateLimit-Reason")),
		}
	}
	if resp.ContentLength > limit {
		return nil, fmt.Errorf("%w: %s response of %d bytes exceeds its %d byte limit", ErrTooLarge, provider, resp.ContentLength, limit)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, transport.HTTPError{Provider: provider, Message: "decode response", Cause: err}
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("%w: %s response exceeds its %d byte limit", ErrTooLarge, provider, limit)
	}
	return body, nil
}

func (s *session) trustedTokenRealm(realm *url.URL) bool {
	if strings.EqualFold(strings.TrimSpace(s.provider), ProviderECR) || realm == nil {
		return false
	}
	registryAuthority := localtransport.CanonicalAuthority("https", s.host)
	realmAuthority := localtransport.CanonicalAuthority(realm.Scheme, realm.Host)
	if registryAuthority == "" || realmAuthority == "" {
		return false
	}
	if registryAuthority == realmAuthority {
		return true
	}
	return trustedTokenAuthHosts[registryAuthority] == realmAuthority
}

func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
}
