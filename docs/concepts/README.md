# Concepts

This page explains what this collector is for and how it behaves, in plain words. If you want the pictures, they're all on the [diagrams page](../diagrams/README.md), and section headings below link to the matching one.

## The short story

Eshu is the core system. A collector is a small helper program: it reads one outside source, turns what it finds into facts (small, typed records), and gives those facts back to Eshu. The [system context diagram](../diagrams/README.md#system-context) shows where this one sits.

A few words first, since supply-chain talk gets dense fast. An SBOM (software bill of materials) lists the parts inside one piece of software. An attestation is a signed statement about how software was built, and SLSA provenance is the build-history part of that statement: what built it, and from what inputs. A claim is one unit of work Eshu sends the collector.

One run covers one document, named by the claim. The collector fetches that one document over bounded HTTPS and parses it. The document comes either from a configured URL or from an OCI registry, where it's attached to a container image as a referrer. Only Eshu core may later promote a parsed document to verified truth. This collector only reports what the document says, which is why every fact carries confidence `reported` plus where it came from: source system, scope, generation, a stable key, a cleaned source address, and a source record ID.

For an `oci_referrer` target the collector asks the registry which documents are attached to one image digest and picks the single match, checking every digest on the way. A signed attestation is unwrapped from its DSSE envelope or Sigstore bundle. When the target carries a trust policy, the signature is checked against a Cosign public key or a Sigstore trusted root, and the result is recorded on an `attestation.signature_verification` fact. The [configuration reference](../reference/configuration.md#oci-referrer-targets) has the details.

## How a run can end

A run ends as `complete`, `unchanged` (the saved note still matches, see below), `retryable` (try again later, say after throttling or for a scope with no configured target), or `terminal` (stop, a person needs to fix the setup first). Requests are capped at 1 MiB and results at 32 MiB.

## Skipping work that has not changed

Eshu can hand the collector a small saved note about the last full collection of a scope. It arrives in the request config as `host_scope_cursor`; the collector reads it, removes it before parsing the rest of the config, and treats anything malformed as no note at all, so a bad note costs one full collection and never fails a claim.

The note holds a fingerprint of the target (its settings and trust policy, never a credential or a URL), a digest of what the source looked like, and the time of the last full collection. When all three still match, the 24 hour limit has not passed, and the source digest is the same, the claim ends as `unchanged` with no facts, and Eshu keeps what it already has.

What "the same" means depends on the target:

- An `oci_referrer` target digests the image digest together with every referrer attached to it (digest, media type, artifact type, size, created time), because SBOMs and attestations are often attached to an image that never changes. The check lists referrers and reads no manifest or blob. A pinned `referrer_digest` names fixed content, so its check needs no network at all.
- A `configured_source` target digests the document body. When the server sent an `ETag` the collector asks again with `If-None-Match`, and a `304` ends the claim without a download.

Routine parser `sbom.warning` facts on a valid parsed SBOM (such as `unsupported_field`, `duplicate_component_identity`, `component_missing_identity`, `missing_subject`, `ambiguous_subject`, `unattached_relationship`, or `nesting_depth_exceeded`) are deterministic properties of that document, so a complete verified scan carrying only those warnings still advances the cursor and can answer `unchanged` on the next claim.

A scan that is partial or degraded (a malformed document or SLSA predicate, a failed signature verification, an unrecognized warning reason, a warning/failure/partial status row, or a missing digest) never emits `hold: true`. Instead, it writes the unconfirmed sentinel (`cursor_value: "sbom-attestation-unconfirmed"` with `hold: false` and empty `etag`, `serial`, `watermark_at`, and `metadata`). Writing that sentinel overwrites and clears any prior clean cursor, so if the source later returns to an earlier clean document, the next claim collects in full instead of short-circuiting as `unchanged` against stale pre-degradation state. A stored unconfirmed sentinel never triggers a conditional `If-None-Match` GET and never matches as `unchanged`. Retryable and terminal results never carry a `"cursor"` object. Bump `DigestVersion` in `cursor.go` whenever a change alters what an unchanged document produces.

## The facts, in one breath

This collector returns its facts at schema `1.1.0` with confidence `reported`, which means the source said so and Eshu hasn't checked it directly. Every fact carries where it came from: source system, scope, generation, a stable key, a cleaned source address, and a source record ID. The full list lives in [the fact kinds reference](../reference/facts.md), which mirrors `manifest.yaml`.

## A worked example

This one comes straight from the test fixtures, so you can open the files yourself. The input document is [document/testdata/cyclonedx_image_subject.json](../../document/testdata/cyclonedx_image_subject.json): a CycloneDX 1.5 SBOM whose subject is a container image, `registry.example.com/library/example` at version `1.2.3`, with a `lodash` library component listed inside.

Say a claim names the scope configured for that document. The collector fetches it, parses it, and returns facts about the document itself plus one `sbom.component` fact per part it lists, dependency links between them, and any outside references. You can see the expected output shape in the parity fixture at [runtime/testdata/8865-parity-sbom-attestation.json](../../runtime/testdata/8865-parity-sbom-attestation.json), where the same image subject shows up as an `sbom.component` fact with its package URL, version `1.2.3`, and SHA-256 hash. Malformed and subject-less variants sit right beside the good fixture, and those cover the warning and failed-read paths.

## What it never does

It never writes, signs, or changes a document, and it stores nothing itself. The host validates and commits. It never follows a document to discover more documents. For `oci_referrer` targets it reads only the one image the target names. It never imports Eshu core internals (`github.com/eshu-hq/eshu/go/internal/...`); `boundary_test.go` fails the build if that changes. And it never puts credentials into facts, logs, source addresses, or status messages, nor promotes a document's claims to verified truth.

One more boundary worth knowing: all 8 fact kinds belong to Eshu core, so the host refuses them without a producer grant, which is written permission for this component to publish that kind. Eshu core issues grants. This repository mints none and carries no grant material.
