// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package ociref

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strconv"
	"strings"
)

// indexDomain separates this digest from every other sha256 the collector
// computes, and versions the tuple layout below.
const indexDomain = "eshu-oci-referrer-index/1"

// Index returns the freshness digest of the subject's referrer set: a sha256
// over the subject digest and every listed referrer descriptor (digest,
// media type, artifact type, size, and the created annotation that
// [chooseReferrer] keys on). The subject digest alone is not enough, because
// SBOMs and attestations are attached to an unchanged image later.
//
// Index authenticates and lists referrers only; it never reads a manifest or
// blob, so a caller can decide "nothing changed" without downloading the
// document. A pinned ReferrerDigest names immutable content and is also what
// [Client.Fetch] reads without listing, so its index is the subject plus the
// pin and needs no network access at all. Errors name the failing field or
// HTTP status and never carry credentials.
func (c Client) Index(ctx context.Context, req Request) (string, error) {
	if err := CheckRequest(req); err != nil {
		return "", err
	}
	subject := strings.TrimSpace(req.SubjectDigest)
	if pinned := strings.TrimSpace(req.ReferrerDigest); pinned != "" {
		return pinnedIndexDigest(subject, pinned), nil
	}
	s, err := c.newSession(ctx, req)
	if err != nil {
		return "", err
	}
	descs, err := s.referrers(ctx, subject)
	if err != nil {
		return "", err
	}
	return listingIndexDigest(subject, descs), nil
}

func (c Client) newSession(ctx context.Context, req Request) (*session, error) {
	host, err := parseRegistry(req.Registry)
	if err != nil {
		return nil, err
	}
	if len(req.ArtifactTypes) == 0 {
		return nil, errors.New("at least one accepted artifact type is required")
	}
	s := &session{
		client:   c,
		host:     host,
		repo:     strings.Trim(strings.TrimSpace(req.Repository), "/"),
		provider: strings.TrimSpace(req.Provider),
	}
	if err := s.initAuth(ctx, req); err != nil {
		return nil, err
	}
	return s, nil
}

func pinnedIndexDigest(subject, pinned string) string {
	return indexDigest("pinned", subject, []string{pinned})
}

func listingIndexDigest(subject string, descs []Descriptor) string {
	tuples := make([]string, 0, len(descs))
	for _, desc := range descs {
		tuples = append(tuples, strings.Join([]string{
			desc.Digest,
			desc.MediaType,
			desc.ArtifactType,
			strconv.FormatInt(desc.Size, 10),
			strings.TrimSpace(desc.Annotations[annotationCreated]),
		}, "\x1f"))
	}
	sort.Strings(tuples)
	return indexDigest("listing", subject, tuples)
}

func indexDigest(mode, subject string, tuples []string) string {
	sum := sha256.New()
	for _, part := range append([]string{indexDomain, mode, subject}, tuples...) {
		sum.Write([]byte(strconv.Itoa(len(part))))
		sum.Write([]byte{':'})
		sum.Write([]byte(part))
		sum.Write([]byte{'\n'})
	}
	return "sha256:" + hex.EncodeToString(sum.Sum(nil))
}
