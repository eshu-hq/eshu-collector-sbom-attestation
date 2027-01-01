# Guides

Step-by-step help for the jobs you'll actually do with this collector. Each one assumes you've skimmed [getting started](../getting-started/README.md).

## Seed it into a component folder

The published image is `ghcr.io/eshu-hq/eshu-collector-sbom-attestation`. It holds one static binary with no shell, and the binary can install itself into a component folder, which is how a startup (init) container usually sets it up:

```bash
collector seed --dest /component [--image-ref ghcr.io/eshu-hq/eshu-collector-sbom-attestation@sha256:<digest>]
```

That writes `/component/collector` (mode 0755) and `/component/manifest.yaml`. The `--image-ref` flag, or the `COLLECTOR_IMAGE_REF` environment variable when the flag is absent, stamps the exact deployed image reference into the manifest. The flag wins when both are set. This step exists because an image can't contain its own digest, so the committed manifest carries either the pre-release placeholder (before tagging) or the post-tag pinned release digest and deployments can always stamp the exact running digest at seed time. A bad image reference fails before any file is written. The [deployment diagram](../diagrams/README.md#deployment-and-seed) draws the whole flow.

## Operate it day to day

Start with the claim result. It's either `complete`, or it carries a failure class that tells you where to look: `invalid_config` means the setup is wrong and retrying won't help; `unknown_scope` means the claim names a scope no target covers, and it stays retryable so the coordinator can add the target later; `rate_limited` and `retryable` mean the document server pushed back, so let it retry with the suggested wait; `non_retryable` means the document or the answer can't become facts as-is. For `oci_referrer` targets, `referrer_not_found` means nothing matching is attached to the image yet (retryable), `ambiguous_referrer` means several documents match and you need to pin one, and `integrity_failure` means a digest didn't match.

The collector also writes bounded JSON diagnostic lines per claim to standard error:

- Claim outcome lines: `complete` (with fact counts, latency, and `freshness_hint`), `unchanged` (with zero facts and latency), `failure` (with class, HTTP status, and a bounded `result` such as `rate_limited`), `config_failure`, and `unknown_scope`.
- Cursor decision lines (`"event":"scope_cursor"`): `cursor_decision` is one of `miss` (with optional reason `unconfirmed_cursor`, `guard_mismatch`, or `no_cursor_value`), `ignored_invalid` (malformed or oversized `host_scope_cursor`), `backstop_forced`, `unchanged`, `advanced`, or `held` (with `"reason":"unconfirmed_sentinel"` when a partial or degraded commit writes `"sbom-attestation-unconfirmed"` to clear any prior clean cursor). On `retryable` and `terminal` results, no `"cursor"` object is written on stdout and no `advanced` or `held` outcome line is emitted on stderr (only any earlier lookup line such as `miss`, `ignored_invalid`, or `backstop_forced` if the claim got far enough to inspect `host_scope_cursor` before failing).

The host keeps only the byte count and drops stderr text, so those lines really help only in a local run (`collector --sdk-stdio < request.json`) or in tests.

The collector emits live bounded OpenTelemetry metrics under `eshu_dp_sbom_attestation_*` (relayed in `Result.Telemetry`), bracketed spans (`sbom_attestation.observe`, `sbom_attestation.probe`, `sbom_attestation.fetch`) parented to the host W3C trace context, and canonical trace-correlated JSON `slog` records on `stderr`. See the [telemetry reference](../reference/telemetry.md) for the exact metric names, histogram buckets, closed label allowlists, and environment variables.

## Troubleshoot a failing feed

If every claim comes back `invalid_config`, read the key named in the message first. It's usually a missing required target key, a leftover `verification_result` key, a malformed `oci_referrer` target, or a credential written inline where an environment reference belongs. If you see `unknown_scope`, check that some target's `scope_id` matches the claim exactly. Repeated `rate_limited` results point at the document server, not at your setup, so check its limits before touching caps.

## Release a new version

Releases run from `.github/workflows/release.yml` on every push to `main` and on version tags. Nothing runs for a pull request, and the workflow deploys nothing. A `main` push publishes the moving `main`, `latest`, and `sha-<full-sha>` image tags. Use moving tags only where floating is intended, and pin real deployments to digests.

To publish a version release, tag `v<manifest version>` on the protected `main` head. A `v<version>-*` suffix makes a pre-release, for example for QA. A tag on any other commit publishes nothing. The workflow pushes the image with build-provenance and SBOM attestations and reports the digest in the job summary. Copy that digest into the deployment's seed image reference.
