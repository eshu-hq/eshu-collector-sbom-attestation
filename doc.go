// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package collector is the standalone SBOM attestation collector
// entrypoint surface: the process adapter the Eshu component-extension host
// runs. The host writes one bounded collector-sdk/v1alpha1 request to stdin
// and reads one result from stdout. The collector gets no Postgres, graph,
// queue, lease, or workflow handle, and it never imports
// github.com/eshu-hq/eshu/go/internal/... (boundary_test.go enforces this).
// In-process OTEL metrics (eshu_dp_sbom_attestation_*) are relayed in
// Result.Telemetry, spans (sbom_attestation.observe, sbom_attestation.probe,
// sbom_attestation.fetch) parent to the host W3C trace context, and canonical
// trace-correlated JSON logs write to stderr. The host builds the core fact
// envelope, validates the result, and owns claims and commits.
//
// Claim flow: Handler parses the request config into a runtime.SourceConfig,
// serves the named scope through runtime.ClaimedSource, and converts the
// snapshot with runtime.ToSDKResult. HTTPProvider serves configured_source
// targets over HTTPS and oci_referrer targets through ociref/. Document
// parsing stays in document/, signature verification in sigverify/, source
// redaction uses the SDK urlredact package, and stable identity comes from
// the SDK factschema/packageidentity package.
//
// Host scope cursor (Class B): Handler.HandleWithCursor reads the optional
// Config["host_scope_cursor"] note the host injects, strips it before config
// parsing, and fails open on a malformed one. The note is trusted only when
// its config_fingerprint and digest_version guards match and its full_at is
// under BackstopAge old. A trusted note whose freshness digest still holds
// (an OCI referrer index, or the document body or its ETag) short-circuits
// the claim to an unchanged result with no facts and, for OCI referrers, no
// manifest or blob read. Anything else collects in full and advances the
// cursor; a partial or degraded scan emits the unconfirmed sentinel
// ("sbom-attestation-unconfirmed" with hold: false and empty etag/metadata)
// to clear any prior clean cursor; retryable and terminal failures carry none.
// cursor.go holds the decision logic and cursor_fingerprint.go the persisted
// guard.
package collector
