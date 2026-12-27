// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package ociref discovers and fetches one SBOM or attestation document that
// is attached to a container image as an OCI referrer.
//
// [Client.Fetch] runs one bounded read path against an OCI Distribution
// registry:
//
//  1. Authenticate: anonymous first, then the registry's WWW-Authenticate
//     challenge (Bearer token exchange against an https realm, or Basic),
//     with optional username/password or a pre-issued bearer token. For
//     provider "ecr" the password comes from ECR GetAuthorizationToken,
//     signed with AWS Signature Version 4 from static, web identity, or
//     container credentials.
//  2. Discover: GET /v2/<repo>/referrers/<subject-digest>, following Link
//     pagination; on 404 fall back to the OCI 1.0 referrers tag schema
//     (manifest tag "<alg>-<hex>"). Candidates are filtered by artifact
//     type. One match is used; several are resolved to the single newest
//     org.opencontainers.image.created annotation or refused as ambiguous.
//     A pinned referrer digest skips discovery.
//  3. Fetch: the referrer manifest and its one document layer. Every
//     manifest, index, token, and blob read has an explicit byte limit, and
//     every manifest and blob is checked against its content digest. The
//     referrer manifest must name the configured subject.
//
// [Client.Index] runs steps 1 and 2 only and digests the whole referrer
// listing (see its comment), so a caller can tell that nothing was attached,
// removed, or replaced without reading any manifest or blob. [Client.Fetch]
// reports the same digest for the listing it chose its document from.
//
// HTTP failures surface as transport.HTTPError so callers keep the
// retryable/terminal status mapping. [ErrReferrerNotFound],
// [ErrAmbiguousReferrer], [ErrIntegrity], and [ErrTooLarge] classify the
// rest. Errors never carry credentials, tokens, or response bodies.
package ociref
