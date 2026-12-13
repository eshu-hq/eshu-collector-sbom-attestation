// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package sigverify unwraps DSSE envelopes and Sigstore bundles that carry
// in-toto attestation statements and verifies their signatures with the Go
// standard library only.
//
// Two trust modes are supported, selected by [Policy]:
//
//   - Key mode: one or more PEM public keys (Cosign key pairs: ECDSA, Ed25519,
//     or RSA). A DSSE signature over the pre-authentication encoding
//     ("DSSEv1 <len(type)> <type> <len(body)> <body>") must verify with one of
//     them.
//   - Keyless mode: a Sigstore trusted root (Fulcio certificate authorities
//     and Rekor transparency log keys). The bundle's signing certificate must
//     chain to a trusted Fulcio root at the Rekor integrated time, its subject
//     alternative name and OIDC issuer must match the policy, and the Rekor
//     signed entry timestamp (SET) must verify against a trusted log key and
//     bind to the same signature and payload.
//
// [Verify] never fails on bad evidence: a tampered payload, wrong key,
// untrusted chain, or identity mismatch yields a [Result] with
// [StatusFailed] and a bounded reason. Only the absence of a policy yields
// [StatusUnverified]. Results carry what was checked, never signature,
// certificate, or envelope bytes.
//
// Not verified here: Rekor Merkle inclusion proofs and checkpoints, RFC 3161
// timestamp authority responses, and certificate transparency SCTs. A bundle
// whose only log evidence is an inclusion proof (no SET) reports
// TransparencyLogVerified false.
package sigverify
