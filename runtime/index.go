// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package runtime

import "context"

// IndexProbe is a provider's cheap freshness observation of one target.
type IndexProbe struct {
	// Digest identifies the current upstream state: an OCI referrer index
	// digest, or the sha256 of the fetched document body. Empty when the
	// upstream answered not-modified (see NotModified).
	Digest string
	// ETag is the usable upstream validator, or empty.
	ETag string
	// NotModified reports an upstream 304 to the ifNoneMatch the caller
	// supplied: the caller's stored digest is still current.
	NotModified bool
	// Document is the document the probe already downloaded, when probing
	// meant fetching it (a plain HTTP URL). The claim reuses it instead of
	// downloading twice. Nil for OCI referrer probes and for NotModified.
	Document *Document
}

// IndexProber is the optional provider capability behind the host scope
// cursor: it observes whether a target changed without the parse and verify
// work. ifNoneMatch is the stored upstream ETag to revalidate, or empty.
type IndexProber interface {
	ProbeIndex(ctx context.Context, target TargetConfig, ifNoneMatch string) (IndexProbe, error)
}
