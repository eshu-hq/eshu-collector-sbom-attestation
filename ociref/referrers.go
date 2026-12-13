// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package ociref

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime/transport"
)

const (
	mediaTypeImageIndex    = "application/vnd.oci.image.index.v1+json"
	mediaTypeImageManifest = "application/vnd.oci.image.manifest.v1+json"
	annotationCreated      = "org.opencontainers.image.created"
)

// Descriptor is an OCI content descriptor.
type Descriptor struct {
	MediaType    string            `json:"mediaType"`
	Digest       string            `json:"digest"`
	Size         int64             `json:"size"`
	ArtifactType string            `json:"artifactType"`
	Annotations  map[string]string `json:"annotations"`
}

type imageIndex struct {
	Manifests []Descriptor `json:"manifests"`
}

type imageManifest struct {
	MediaType    string       `json:"mediaType"`
	ArtifactType string       `json:"artifactType"`
	Config       Descriptor   `json:"config"`
	Layers       []Descriptor `json:"layers"`
	Subject      *Descriptor  `json:"subject"`
}

// effectiveArtifactType follows the OCI image spec: artifactType, else the
// config media type.
func (m imageManifest) effectiveArtifactType() string {
	if t := strings.TrimSpace(m.ArtifactType); t != "" {
		return t
	}
	return strings.TrimSpace(m.Config.MediaType)
}

// referrers lists the subject's referrers through the referrers API,
// following Link pagination, and falls back to the referrers tag schema
// when the registry answers 404 (no referrers API support).
func (s *session) referrers(ctx context.Context, subject string) ([]Descriptor, error) {
	next := s.registryURL("/referrers/" + subject)
	var out []Descriptor
	for page := 0; next != ""; page++ {
		if page == maxReferrerPages {
			return nil, fmt.Errorf("%w: referrers listing exceeds %d pages", ErrTooLarge, maxReferrerPages)
		}
		body, header, err := s.get(ctx, next, mediaTypeImageIndex, maxManifestBytes)
		if err != nil {
			if page == 0 && isNotFound(err) {
				return s.referrersTag(ctx, subject)
			}
			return nil, err
		}
		var index imageIndex
		if err := json.Unmarshal(body, &index); err != nil {
			return nil, transport.HTTPError{Provider: registryProvider, Message: "decode response", Cause: err}
		}
		out = append(out, index.Manifests...)
		next, err = s.nextLink(next, header.Get("Link"))
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// referrersTag reads the OCI 1.0 fallback: an image index tagged
// "<alg>-<hex>" listing the subject's referrers. A missing tag is no
// referrers.
func (s *session) referrersTag(ctx context.Context, subject string) ([]Descriptor, error) {
	tag := strings.Replace(subject, ":", "-", 1)
	body, _, err := s.get(ctx, s.registryURL("/manifests/"+tag), mediaTypeImageIndex, maxManifestBytes)
	if err != nil {
		if isNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	var index imageIndex
	if err := json.Unmarshal(body, &index); err != nil {
		return nil, transport.HTTPError{Provider: registryProvider, Message: "decode response", Cause: err}
	}
	return index.Manifests, nil
}

// nextLink resolves a `<url>; rel="next"` Link header against current. The
// next page must stay on the same registry host.
func (s *session) nextLink(current, header string) (string, error) {
	for _, part := range strings.Split(header, ",") {
		target, params, ok := strings.Cut(strings.TrimSpace(part), ";")
		if !ok || !strings.Contains(strings.ReplaceAll(params, " ", ""), `rel="next"`) {
			continue
		}
		target = strings.Trim(strings.TrimSpace(target), "<>")
		base, err := url.Parse(current)
		if err != nil {
			return "", err
		}
		ref, err := url.Parse(target)
		if err != nil {
			return "", fmt.Errorf("referrers Link header is not a URL")
		}
		resolved := base.ResolveReference(ref)
		if resolved.Scheme != "https" || !strings.EqualFold(resolved.Host, s.host) || resolved.User != nil {
			return "", errors.New("referrers Link header leaves the registry host or carries credentials")
		}
		return resolved.String(), nil
	}
	return "", nil
}

// chooseReferrer filters descriptors by accepted artifact type. One match is
// used. Several resolve to the single strictly newest created annotation;
// otherwise the choice is ambiguous and refused rather than guessed.
func chooseReferrer(descs []Descriptor, accepted []string) (Descriptor, error) {
	var matches []Descriptor
	for _, desc := range descs {
		if typeAccepted(desc.ArtifactType, accepted) && digestPattern.MatchString(desc.Digest) {
			matches = append(matches, desc)
		}
	}
	switch len(matches) {
	case 0:
		return Descriptor{}, ErrReferrerNotFound
	case 1:
		return matches[0], nil
	}
	var newest Descriptor
	var newestAt time.Time
	tie := false
	for _, desc := range matches {
		created, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(desc.Annotations[annotationCreated]))
		if err != nil {
			return Descriptor{}, fmt.Errorf("%w: %d candidates and one lacks a %s annotation; pin referrer_digest", ErrAmbiguousReferrer, len(matches), annotationCreated)
		}
		switch {
		case newest.Digest == "" || created.After(newestAt):
			newest, newestAt, tie = desc, created, false
		case created.Equal(newestAt):
			tie = true
		}
	}
	if tie {
		return Descriptor{}, fmt.Errorf("%w: %d candidates share the newest %s; pin referrer_digest", ErrAmbiguousReferrer, len(matches), annotationCreated)
	}
	return newest, nil
}

// pickLayer selects the document layer: the one layer whose media type is
// accepted, else the only layer.
func pickLayer(layers []Descriptor, accepted []string) (Descriptor, error) {
	var matches []Descriptor
	for _, layer := range layers {
		if typeAccepted(layer.MediaType, accepted) {
			matches = append(matches, layer)
		}
	}
	switch {
	case len(matches) == 1:
		return matches[0], nil
	case len(matches) == 0 && len(layers) == 1:
		return layers[0], nil
	case len(layers) == 0:
		return Descriptor{}, fmt.Errorf("%w: referrer manifest has no layers", ErrIntegrity)
	default:
		return Descriptor{}, fmt.Errorf("%w: referrer manifest has %d candidate document layers", ErrAmbiguousReferrer, len(layers))
	}
}

func (s *session) manifest(ctx context.Context, digest string) (imageManifest, error) {
	body, _, err := s.get(ctx, s.registryURL("/manifests/"+digest), mediaTypeImageManifest, maxManifestBytes)
	if err != nil {
		return imageManifest{}, err
	}
	if err := checkDigest(digest, body); err != nil {
		return imageManifest{}, err
	}
	var manifest imageManifest
	if err := json.Unmarshal(body, &manifest); err != nil {
		return imageManifest{}, transport.HTTPError{Provider: registryProvider, Message: "decode response", Cause: err}
	}
	return manifest, nil
}

func (s *session) blob(ctx context.Context, layer Descriptor, limit int64) ([]byte, error) {
	if !digestPattern.MatchString(layer.Digest) {
		return nil, fmt.Errorf("%w: document layer digest is malformed", ErrIntegrity)
	}
	if layer.Size < 0 {
		return nil, fmt.Errorf("%w: document layer size %d is negative", ErrIntegrity, layer.Size)
	}
	body, _, err := s.get(ctx, s.registryURL("/blobs/"+layer.Digest), "*/*", limit)
	if err != nil {
		return nil, err
	}
	if layer.Size > 0 && int64(len(body)) != layer.Size {
		return nil, fmt.Errorf("%w: document layer is %d bytes, descriptor says %d", ErrIntegrity, len(body), layer.Size)
	}
	if err := checkDigest(layer.Digest, body); err != nil {
		return nil, err
	}
	return body, nil
}

// checkDigest verifies body against an "alg:hex" digest.
func checkDigest(digest string, body []byte) error {
	alg, want, _ := strings.Cut(digest, ":")
	var got string
	switch alg {
	case "sha256":
		sum := sha256.Sum256(body)
		got = hex.EncodeToString(sum[:])
	case "sha512":
		sum := sha512.Sum512(body)
		got = hex.EncodeToString(sum[:])
	default:
		return fmt.Errorf("%w: unsupported digest algorithm", ErrIntegrity)
	}
	if !bytes.Equal([]byte(got), []byte(strings.ToLower(want))) {
		return fmt.Errorf("%w: content does not match digest %s", ErrIntegrity, digest)
	}
	return nil
}

// typeAccepted compares media types case-insensitively, ignoring
// parameters after ";".
func typeAccepted(value string, accepted []string) bool {
	base := mediaBase(value)
	if base == "" {
		return false
	}
	for _, want := range accepted {
		if mediaBase(want) == base {
			return true
		}
	}
	return false
}

func mediaBase(value string) string {
	base, _, _ := strings.Cut(value, ";")
	return strings.ToLower(strings.TrimSpace(base))
}

func isNotFound(err error) bool {
	var httpErr transport.HTTPError
	return errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusNotFound
}
