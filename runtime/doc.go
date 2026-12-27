// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package runtime fetches hosted SBOM and attestation documents for
// claim-driven collector work and converts them into reported-confidence source
// facts.
//
// The runtime owns fetching, source redaction, target validation (including
// optional host/AMI subject_kind and subject_id pairs propagated onto
// sbom.document and attestation.statement payloads), claim-boundary
// construction, in-toto statement envelope emission, and DSSE/Sigstore
// signature verification through sigverify when a target carries a trust
// policy. SBOM parsing stays in document; OCI referrer discovery and fetch
// live in ociref, behind the root package's provider. Reducers remain the
// only stage that attaches SBOM or attestation facts to image or host truth.
//
// ToSDKResult sets Generation.FreshnessHint to a content digest over the
// emitted facts that excludes generation IDs, fencing tokens, and observed
// times, so an unchanged document yields the same hint on every read.
//
// IndexProber is the optional provider capability behind the host scope
// cursor: it reports whether a target changed (an OCI referrer index digest,
// or a conditional document GET) without the parse and verify work. Document
// carries the freshness digest and ETag of what a fetch read.
package runtime
