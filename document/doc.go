// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package document parses fixture-backed CycloneDX and SPDX 2.x JSON
// documents into Eshu's reported-confidence SBOM source facts. SPDX 3.0
// JSON-LD documents fail closed with parse_status="malformed" and a
// malformed_document warning instead of parsing with zero components.
//
// The package owns one slice of the
// sync -> discover -> parse -> emit facts -> enqueue work -> reducer
// flow: turning a single SBOM document body into stable
// [Envelope] envelopes that the SBOM and
// attestation attachment reducer can later classify.
//
// # Source confidence
//
// Parser facts are always emitted with [SourceConfidenceReported]. A
// successfully parsed SBOM does not by itself prove the document is bound to
// any artifact. Only the reducer, after observing attestation or signature
// evidence, may promote a document to verified truth. The parser leaves
// verification_status blank on every fact it emits.
//
// # Fact kinds
//
// CycloneDXFixtureEnvelopes and SPDXFixtureEnvelopes emit a subset of the
// SBOM fact kinds declared in [SBOMAttestationFactKinds]:
//
//   - [SBOMDocumentFactKind] — one per source document with subject
//     digest, format, spec version, parse status, and counts.
//   - [SBOMComponentFactKind] — one per projected component or SPDX
//     package, including the metadata.component or SPDXRef-DOCUMENT subject.
//   - [SBOMExternalReferenceFactKind] — one per CycloneDX external
//     reference or SPDX external ref locator.
//   - [SBOMDependencyRelationshipFactKind] — one per resolved
//     dependency or SPDX relationship edge.
//   - [SBOMWarningFactKind] — one per parser-level warning
//     (malformed_document, missing_subject, ambiguous_subject,
//     duplicate_component_identity, unsupported_field,
//     component_missing_identity, unattached_relationship,
//     nesting_depth_exceeded).
//
// # Nested CycloneDX components
//
// CycloneDX components nested under metadata.component.components[] and
// components[].components[], and dependencies nested under
// dependencies[].dependencies[], are flattened in document order. Each
// nested dependency adds a parent-to-child edge. Repeated edges are
// emitted once, and nesting deeper than 64 levels stops with a
// nesting_depth_exceeded warning instead of recursing further.
//
// # Subject identity
//
// CycloneDX subject digests are derived from metadata.component.hashes.
// SPDX subject digests are derived from the checksums of packages
// referenced via DESCRIBES relationships from SPDXRef-DOCUMENT. When
// [FixtureContext.SubjectKind] and [FixtureContext.SubjectID] are configured,
// they are validated as a pair and emitted on [SBOMDocumentFactKind] alongside
// the subject ID in correlation_anchors (and omitted when unset). When zero
// or more than one distinct subject digest is found without a configured host
// subject, the document fact carries an empty subject_digest and a
// missing_subject or ambiguous_subject warning is emitted so the reducer can
// classify the document as unknown_subject or ambiguous_subject; when a host
// subject kind (ami, host, ec2, ec2_instance, vm_host) and subject_id are
// configured, missing_subject is not emitted for an absent digest.
//
// # Duplicates and unsupported fields
//
// Components or packages that share a canonical identity within one document
// are still emitted but flagged with is_duplicate=true and a
// duplicate_component_identity warning. CycloneDX vulnerabilities, services,
// compositions, formulation, and annotations sections — and the equivalent
// SPDX hasExtractedLicensingInfos, files, snippets, and annotations sections
// — are intentionally not projected into stable facts; the parser instead
// emits unsupported_field warnings so the reducer can surface coverage gaps.
package document
