// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package ociref

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime/transport"
)

// Byte limits for registry reads other than the document blob, which is
// bounded by Request.MaxBytes. 4 MiB is the OCI distribution spec's
// recommended manifest ceiling.
const (
	maxManifestBytes = 4 << 20
	maxTokenBytes    = 1 << 20
	maxReferrerPages = 16
	defaultTimeout   = 30 * time.Second
	defaultMaxBytes  = 10 << 20
)

// Provider names.
const (
	ProviderOCI  = "oci"
	ProviderGHCR = "ghcr"
	ProviderECR  = "ecr"
)

var (
	// ErrReferrerNotFound means the subject has no referrer of an accepted
	// artifact type yet. Retryable: documents are often attached after the
	// image is pushed.
	ErrReferrerNotFound = errors.New("no OCI referrer of an accepted artifact type")
	// ErrAmbiguousReferrer means several referrers match and no single
	// newest one can be chosen; pin referrer_digest.
	ErrAmbiguousReferrer = errors.New("several OCI referrers match")
	// ErrIntegrity means registry content did not match its digest, size,
	// or subject binding.
	ErrIntegrity = errors.New("OCI content integrity check failed")
	// ErrTooLarge means a registry response or the document layer exceeds
	// its byte limit; the read fails instead of truncating evidence.
	ErrTooLarge = errors.New("OCI content exceeds its byte limit")
)

var (
	repositoryPattern = regexp.MustCompile(`^[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*)*$`)
	digestPattern     = regexp.MustCompile(`^(?:sha256:[a-f0-9]{64}|sha512:[a-f0-9]{128})$`)
)

// Client fetches OCI referrers. The zero value uses a 30 second HTTP client,
// the process environment, and the wall clock.
type Client struct {
	HTTPClient *http.Client
	// Getenv resolves the AWS credential chain environment.
	Getenv func(string) string
	// ReadFile reads web identity and container token files.
	ReadFile func(string) ([]byte, error)
	Now      func() time.Time
	// ECREndpoint and STSEndpoint override the regional AWS endpoints
	// (VPC endpoints, tests). Empty selects https://api.ecr.<region>... and
	// https://sts.<region>....
	ECREndpoint string
	STSEndpoint string
}

// Request names one referrer document to fetch.
type Request struct {
	Provider       string
	Registry       string
	Repository     string
	SubjectDigest  string
	ReferrerDigest string
	// ArtifactTypes are the accepted referrer artifact (and layer media)
	// types; parameters after ";" are ignored when comparing.
	ArtifactTypes []string
	Username      string
	Password      string
	BearerToken   string
	// Region is the AWS region for provider "ecr"; empty derives it from
	// the registry host.
	Region   string
	AWS      AWSCredentials
	MaxBytes int64
}

// Result is the fetched document and where it came from.
type Result struct {
	Body           []byte
	MediaType      string
	ArtifactType   string
	ManifestDigest string
	LayerDigest    string
	// IndexDigest is the [Client.Index] value of the referrer listing this
	// document was chosen from.
	IndexDigest string
	SourceURI   string
}

// Fetch discovers (unless pinned), verifies, and downloads one referrer
// document.
func (c Client) Fetch(ctx context.Context, req Request) (Result, error) {
	if err := CheckRequest(req); err != nil {
		return Result{}, err
	}
	s, err := c.newSession(ctx, req)
	if err != nil {
		return Result{}, err
	}
	subject := strings.TrimSpace(req.SubjectDigest)
	pinned := strings.TrimSpace(req.ReferrerDigest)
	limit := req.MaxBytes
	if limit <= 0 {
		limit = defaultMaxBytes
	}
	manifestDigest := pinned
	indexDigest := pinnedIndexDigest(subject, pinned)
	if manifestDigest == "" {
		descs, err := s.referrers(ctx, subject)
		if err != nil {
			return Result{}, err
		}
		// Taken from the very listing the document is chosen from, so the
		// recorded index can never be newer than the content read.
		indexDigest = listingIndexDigest(subject, descs)
		chosen, err := chooseReferrer(descs, req.ArtifactTypes)
		if err != nil {
			return Result{}, err
		}
		manifestDigest = chosen.Digest
	}
	manifest, err := s.manifest(ctx, manifestDigest)
	if err != nil {
		return Result{}, err
	}
	if manifest.Subject == nil || manifest.Subject.Digest != subject {
		return Result{}, fmt.Errorf("%w: referrer manifest does not name the configured subject", ErrIntegrity)
	}
	artifactType := manifest.effectiveArtifactType()
	if !typeAccepted(artifactType, req.ArtifactTypes) {
		return Result{}, fmt.Errorf("%w: referrer artifact type %q is not accepted", ErrReferrerNotFound, boundedType(artifactType))
	}
	layer, err := pickLayer(manifest.Layers, req.ArtifactTypes)
	if err != nil {
		return Result{}, err
	}
	if layer.Size < 0 {
		return Result{}, fmt.Errorf("%w: document layer size %d is negative", ErrIntegrity, layer.Size)
	}
	if layer.Size > limit {
		return Result{}, fmt.Errorf("%w: document layer size %d exceeds max_bytes", ErrTooLarge, layer.Size)
	}
	body, err := s.blob(ctx, layer, limit)
	if err != nil {
		return Result{}, err
	}
	return Result{
		Body:           body,
		MediaType:      boundedType(layer.MediaType),
		ArtifactType:   boundedType(artifactType),
		ManifestDigest: manifestDigest,
		LayerDigest:    layer.Digest,
		IndexDigest:    indexDigest,
		SourceURI:      "oci://" + s.host + "/" + s.repo + "@" + manifestDigest,
	}, nil
}

// CheckRequest validates the static shape of a referrer request (provider,
// registry, repository, and digests) without any network access, so a
// caller can refuse a malformed target at setup. Errors name the field,
// never the configured value.
func CheckRequest(req Request) error {
	switch strings.TrimSpace(req.Provider) {
	case ProviderOCI, ProviderGHCR, ProviderECR:
	default:
		return errors.New("provider must be oci, ghcr, or ecr")
	}
	if _, err := parseRegistry(req.Registry); err != nil {
		return err
	}
	if !repositoryPattern.MatchString(strings.Trim(strings.TrimSpace(req.Repository), "/")) {
		return errors.New("repository is not a valid OCI repository name")
	}
	if !digestPattern.MatchString(strings.TrimSpace(req.SubjectDigest)) {
		return errors.New("subject_digest must be sha256:<64 hex> or sha512:<128 hex>")
	}
	if pinned := strings.TrimSpace(req.ReferrerDigest); pinned != "" && !digestPattern.MatchString(pinned) {
		return errors.New("referrer_digest must be sha256:<64 hex> or sha512:<128 hex>")
	}
	return nil
}

// parseRegistry accepts "host[:port]" or "https://host[:port]" and returns
// the authority. Plain http, paths, queries, and userinfo are refused.
func parseRegistry(raw string) (string, error) {
	value := strings.TrimRight(strings.TrimSpace(raw), "/")
	if value == "" {
		return "", errors.New("registry is required")
	}
	if scheme, rest, ok := strings.Cut(value, "://"); ok {
		if !strings.EqualFold(scheme, "https") {
			return "", errors.New("registry must use https")
		}
		value = rest
	}
	if value == "" || strings.ContainsAny(value, "/?#@ \t") {
		return "", errors.New("registry must be a host[:port] without path, query, or credentials")
	}
	return strings.ToLower(value), nil
}

func (c Client) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return transport.WithSafeRedirects(c.HTTPClient)
	}
	return transport.DefaultHTTPClient(defaultTimeout)
}

func (c Client) authHTTPClient() *http.Client {
	if c.HTTPClient != nil {
		return transport.WithNoRedirects(c.HTTPClient)
	}
	return transport.WithNoRedirects(transport.DefaultHTTPClient(defaultTimeout))
}

func (c Client) getenv(key string) string {
	if c.Getenv != nil {
		return c.Getenv(key)
	}
	return os.Getenv(key)
}

func (c Client) readFile(path string) ([]byte, error) {
	if c.ReadFile != nil {
		return c.ReadFile(path)
	}
	// The path is the worker's own AWS token file setting, never claim input.
	return os.ReadFile(filepath.Clean(path))
}

func (c Client) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

// boundedType caps an operator-visible media type label.
func boundedType(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 128 {
		value = value[:128]
	}
	return value
}
