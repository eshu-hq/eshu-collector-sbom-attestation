// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/ociref"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime/transport"
	"github.com/eshu-hq/eshu-sdk/collector/urlredact"
)

const defaultFetchTimeout = 30 * time.Second

// maxMediaTypeLength caps the Content-Type recorded on a fetched document.
// The value is operator-visible metadata, never a fact, and an unbounded
// header must not flow into the snapshot.
const maxMediaTypeLength = 128

// HTTPProvider fetches SBOM and attestation documents. It implements
// runtime.DocumentProvider: configured_source targets are one HTTPS GET of
// the configured URL; oci_referrer targets go through ociref, which discovers
// the subject's referrer, authenticates (bearer challenge, Basic, or ECR),
// and verifies every manifest and blob digest. Any other source type is
// refused, never silently skipped.
type HTTPProvider struct {
	HTTPClient *http.Client
	Now        func() time.Time
	// Getenv resolves the AWS credential chain for provider "ecr"; nil
	// reads the process environment.
	Getenv func(string) string
}

// Default accepted OCI referrer artifact types per document format. The
// in-toto set covers bare statements, DSSE envelopes, and Sigstore bundles
// (any bundle version: parameters after ";" are ignored when matching).
var defaultArtifactTypes = map[runtime.DocumentFormat][]string{
	runtime.DocumentFormatCycloneDX: {"application/vnd.cyclonedx+json"},
	runtime.DocumentFormatSPDX:      {"application/spdx+json"},
	runtime.DocumentFormatInToto: {
		"application/vnd.in-toto+json",
		"application/vnd.dsse.envelope.v1+json",
		"application/vnd.dev.sigstore.bundle.v0.3+json",
		"application/vnd.dev.sigstore.bundle+json",
	},
}

// FetchDocument fetches one configured document URL with the target's
// credentials on the Authorization header. The body is read bounded by the
// target's MaxBytes (plus one probe byte): an over-limit body is returned
// over-long so the runtime choke point fails closed with its standard
// max_bytes error instead of this path truncating evidence silently.
func (p HTTPProvider) FetchDocument(ctx context.Context, target runtime.TargetConfig) (runtime.Document, error) {
	switch target.SourceType {
	case runtime.SourceTypeConfigured:
		return p.fetchURL(ctx, target, target.DocumentURL)
	case runtime.SourceTypeOCIReferrer:
		return p.fetchReferrer(ctx, target)
	default:
		return runtime.Document{}, fmt.Errorf("unsupported source_type %q", target.SourceType)
	}
}

// fetchReferrer fetches one OCI referrer document. The record ID is the
// referrer manifest digest, so facts stay keyed to the exact artifact read.
func (p HTTPProvider) fetchReferrer(ctx context.Context, target runtime.TargetConfig) (runtime.Document, error) {
	client := ociref.Client{HTTPClient: p.client(), Getenv: p.Getenv, Now: p.Now}
	result, err := client.Fetch(ctx, p.ociRequest(target))
	if err != nil {
		return runtime.Document{}, fmt.Errorf("oci referrer: %w", err)
	}
	return runtime.Document{
		Body:           result.Body,
		SourceURI:      result.SourceURI,
		SourceRecordID: result.ManifestDigest,
		MediaType:      boundedMediaType(result.MediaType),
		ObservedAt:     p.observedAt(),
		IndexDigest:    result.IndexDigest,
	}, nil
}

// ociRequest maps an oci_referrer target onto the registry request, shared by
// the document fetch and the index probe so both authenticate and discover
// identically.
func (p HTTPProvider) ociRequest(target runtime.TargetConfig) ociref.Request {
	return ociref.Request{
		Provider:       target.Provider,
		Registry:       target.Registry,
		Repository:     target.Repository,
		SubjectDigest:  target.SubjectDigest,
		ReferrerDigest: target.ReferrerDigest,
		ArtifactTypes:  artifactTypes(target),
		Username:       target.Username,
		Password:       target.Password,
		BearerToken:    target.BearerToken,
		Region:         target.Region,
		AWS: ociref.AWSCredentials{
			AccessKeyID:     target.AWSAccessKeyID,
			SecretAccessKey: target.AWSSecretAccessKey,
			SessionToken:    target.AWSSessionToken,
		},
		MaxBytes: target.MaxBytes,
	}
}

// artifactTypes is the target's explicit artifact_type, else the format's
// defaults.
func artifactTypes(target runtime.TargetConfig) []string {
	if explicit := strings.TrimSpace(target.ArtifactType); explicit != "" {
		return []string{explicit}
	}
	return defaultArtifactTypes[target.DocumentFormat]
}

func (p HTTPProvider) observedAt() time.Time {
	if p.Now != nil {
		return p.Now().UTC()
	}
	return time.Now().UTC()
}

func (p HTTPProvider) fetchURL(ctx context.Context, target runtime.TargetConfig, rawURL string) (runtime.Document, error) {
	doc, _, err := p.getURL(ctx, target, rawURL, "")
	return doc, err
}

// getURL is one GET of the configured document URL. A non-empty ifNoneMatch
// revalidates a stored copy: a 304 then reports notModified with no document.
// Without it a 304 is not a statement about any copy we hold, so it stays the
// ordinary status error.
func (p HTTPProvider) getURL(ctx context.Context, target runtime.TargetConfig, rawURL, ifNoneMatch string) (doc runtime.Document, notModified bool, err error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return runtime.Document{}, false, fmt.Errorf("document_url is required")
	}
	if urlredact.CarriesUserinfo(trimmed) {
		return runtime.Document{}, false, fmt.Errorf("document_url carries a credential: configure an explicit source_record_id and carry credentials by *_env reference")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, trimmed, nil)
	if err != nil {
		return runtime.Document{}, false, sourceHTTPTransportError("sbom_attestation", err)
	}
	request.Header.Set("Accept", "application/json")
	if ifNoneMatch != "" {
		request.Header.Set("If-None-Match", ifNoneMatch)
	}
	// Validation admits at most one credential shape, so exactly one of
	// these sets Authorization.
	switch {
	case target.BearerToken != "":
		request.Header.Set("Authorization", "Bearer "+target.BearerToken)
	case target.Username != "" || target.Password != "":
		request.SetBasicAuth(target.Username, target.Password)
	}
	response, err := p.client().Do(request)
	if err != nil {
		return runtime.Document{}, false, sourceHTTPTransportError("sbom_attestation", err)
	}
	defer func() { _ = response.Body.Close() }()
	if ifNoneMatch != "" && response.StatusCode == http.StatusNotModified {
		return runtime.Document{}, true, nil
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return runtime.Document{}, false, sourceHTTPStatusError("sbom_attestation", response.StatusCode, response.Header)
	}
	limit := target.MaxBytes
	if limit <= 0 {
		limit = 10 * 1024 * 1024
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return runtime.Document{}, false, sourceHTTPDecodeError("sbom_attestation", err)
	}
	return runtime.Document{
		Body:           body,
		SourceURI:      trimmed,
		SourceRecordID: "",
		MediaType:      boundedMediaType(response.Header.Get("Content-Type")),
		ObservedAt:     p.observedAt(),
		IndexDigest:    contentDigest(body),
		ETag:           usableETag(response.Header.Get("ETag")),
	}, false, nil
}

func (p HTTPProvider) client() *http.Client {
	if p.HTTPClient != nil {
		return transport.WithSafeRedirects(p.HTTPClient)
	}
	return defaultSourceHTTPClient(defaultFetchTimeout)
}

func boundedMediaType(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) > maxMediaTypeLength {
		trimmed = trimmed[:maxMediaTypeLength]
	}
	return trimmed
}
