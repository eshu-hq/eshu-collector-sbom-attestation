// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/internal/scopecursor"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/ociref"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime"
)

var _ runtime.IndexProber = HTTPProvider{}

// ProbeIndex observes whether a target changed without parsing or verifying
// anything. An OCI referrer target lists the subject's referrers and reads no
// manifest or blob. A configured_source target is one GET, conditional on
// ifNoneMatch when given; a 200 hands back the downloaded document so the
// claim does not fetch it twice.
func (p HTTPProvider) ProbeIndex(ctx context.Context, target runtime.TargetConfig, ifNoneMatch string) (runtime.IndexProbe, error) {
	switch target.SourceType {
	case runtime.SourceTypeConfigured:
		doc, notModified, err := p.getURL(ctx, target, target.DocumentURL, ifNoneMatch)
		if err != nil {
			return runtime.IndexProbe{}, err
		}
		if notModified {
			return runtime.IndexProbe{ETag: ifNoneMatch, NotModified: true}, nil
		}
		return runtime.IndexProbe{Digest: doc.IndexDigest, ETag: doc.ETag, Document: &doc}, nil
	case runtime.SourceTypeOCIReferrer:
		client := ociref.Client{HTTPClient: p.client(), Getenv: p.Getenv, Now: p.Now}
		digest, err := client.Index(ctx, p.ociRequest(target))
		if err != nil {
			return runtime.IndexProbe{}, fmt.Errorf("oci referrer index: %w", err)
		}
		return runtime.IndexProbe{Digest: digest}, nil
	default:
		return runtime.IndexProbe{}, fmt.Errorf("unsupported source_type %q", target.SourceType)
	}
}

// contentDigest is the "sha256:<hex>" digest of a document body.
func contentDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// usableETag trims an upstream ETag and drops one the cursor wire would
// refuse (over MaxETagBytes, or carrying CR, LF, or NUL). Dropping loses only
// the conditional request; it must never fail a claim.
func usableETag(raw string) string {
	etag := strings.TrimSpace(raw)
	if etag == "" || len(etag) > scopecursor.MaxETagBytes || strings.ContainsAny(etag, "\x00\r\n") {
		return ""
	}
	return etag
}
