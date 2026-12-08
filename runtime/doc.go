// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package runtime fetches hosted SBOM and attestation documents for
// claim-driven collector work and converts them into reported-confidence source
// facts.
//
// The runtime owns fetching, source redaction, target validation (including
// optional host/AMI subject_kind and subject_id pairs propagated onto
// sbom.document and attestation.statement payloads), claim-boundary
// construction, and in-toto statement envelope emission. SBOM parsing stays
// in document, and OCI referrer discovery stays core-side. Reducers remain
// the only stage that attaches SBOM or attestation facts to image or host
// truth.
package runtime
