# Configuration

[config.example.yaml](../../config.example.yaml) at the repository root shows this shape with placeholder values. The host passes the setup to the collector as the request `config` object (JSON), one claim at a time, so you'll write the equivalent JSON wherever you configure your Eshu host activations, not in a file that sits next to the binary.

The shape is small. One required top-level key names the setup, and a list of targets says which documents to serve.

| Key | Meaning |
| --- | --- |
| `collector_instance_id` | Required. Names this collector setup |
| `targets` | List of targets. Each claim serves the one target whose `scope_id` matches the claim |

Each target uses these keys:

| Target key | Meaning |
| --- | --- |
| `scope_id` | Required. The claim scope this target serves; part of every stored fact key, so choose it once and keep it |
| `source_type` | Required. `configured_source` fetches one HTTPS URL; `oci_referrer` discovers a document attached to a container image in an OCI registry (see below) |
| `artifact_kind` | Required. `sbom` or `attestation` |
| `document_format` | Required. `cyclonedx` or `spdx` for SBOMs; `in_toto` for attestations |
| `document_url` | Required for `configured_source`. The web address to fetch |
| `source_uri`, `source_record_id` | Optional provenance labels; sensible values are filled in from the URL and scope when left empty |
| `provider`, `registry` | Labels naming where the document lives. Required for `oci_referrer`: `provider` is `oci`, `ghcr`, or `ecr`, and `registry` is a `host[:port]` or `https://host[:port]` |
| `repository` | Required for `oci_referrer`. The image repository inside the registry, for example `example-org/app` |
| `region` | Optional for `provider: ecr`. The AWS region; left empty, it's read from the ECR registry host |
| `artifact_type` | Optional for `oci_referrer`. The one referrer artifact type to accept; left empty, the defaults for the `document_format` apply (see below) |
| `subject_digest`, `referrer_digest` | Digests of the software and document the facts describe. For `oci_referrer`, `subject_digest` is required (the image manifest digest) and `referrer_digest` optionally pins one referrer manifest, which skips discovery |
| `subject_kind`, `subject_id` | Optional paired subject classification and identifier emitted onto `sbom.document` and `attestation.statement` facts; both must be set together or left empty. Host/AMI kinds (`ami`, `host`, `ec2`, `ec2_instance`, `vm_host`) take non-digest host or AMI identifiers matching their kind (`ami-...` or AMI ARN for `ami`, `i-...` or instance ARN for `ec2`/`ec2_instance`, non-digest host identifiers for `host`/`vm_host`), while `container_image` takes a content digest (`sha256:...`, `sha384:...`, `sha512:...`) |
| `verification_policy` | Optional name for the signature trust policy; it's recorded on the `attestation.signature_verification` fact |
| `cosign_public_key_file`, `cosign_public_key_env`, `sigstore_trusted_root_file`, `certificate_identity`, `certificate_identity_regexp`, `certificate_oidc_issuer`, `require_transparency_log` | Optional signature trust policy for attestation targets (see below) |
| `max_bytes` | Optional size cap for the fetched document. Default 10 MiB; an oversize document fails instead of being cut short |
| `username_env`, `password_env`, `bearer_token_env` | Optional. Names of environment variables that hold fetch credentials (see below) |
| `aws_access_key_id_env`, `aws_secret_access_key_env`, `aws_session_token_env` | Optional for `provider: ecr`. Names of environment variables that hold AWS credentials |

Here's the shape with placeholder values:

```json
{
  "collector_instance_id": "sbom-1",
  "targets": [{
    "scope_id": "sbom:example/app",
    "source_type": "configured_source",
    "artifact_kind": "sbom",
    "document_format": "cyclonedx",
    "document_url": "https://example.com/app.cdx.json",
    "bearer_token_env": "SBOM_FETCH_TOKEN"
  }]
}
```

Setup errors fail the claim as terminal `invalid_config` before any fetch. Error messages name the config key, never the value, so they're safe to log.

`verification_result` is no longer accepted. The result is now computed from the signature, so a target that still sets it is refused. Configure a trust policy instead.

## OCI referrer targets

An `oci_referrer` target finds one SBOM or attestation that is attached to a container image, and fetches it. Here's the shape:

```json
{
  "scope_id": "sbom:example/app",
  "source_type": "oci_referrer",
  "artifact_kind": "attestation",
  "document_format": "in_toto",
  "provider": "ghcr",
  "registry": "ghcr.io",
  "repository": "example-org/app",
  "subject_digest": "sha256:<64 hex>",
  "bearer_token_env": "GHCR_PULL_TOKEN"
}
```

The collector asks the registry's referrers API (`/v2/<repository>/referrers/<subject_digest>`) for the documents attached to that image. When the registry answers 404, it falls back to the older OCI 1.0 tag schema (a `sha256-<hex>` tag). Candidates are filtered by artifact type. When `artifact_type` is empty, these defaults apply:

| `document_format` | Accepted artifact types |
| --- | --- |
| `cyclonedx` | `application/vnd.cyclonedx+json` |
| `spdx` | `application/spdx+json` |
| `in_toto` | `application/vnd.in-toto+json`, `application/vnd.dsse.envelope.v1+json`, `application/vnd.dev.sigstore.bundle.v0.3+json`, `application/vnd.dev.sigstore.bundle+json` |

If exactly one referrer matches, it's used. If several match, the one with the newest `org.opencontainers.image.created` annotation wins. If no single newest one exists, the claim fails. Set `referrer_digest` to pin one referrer and skip discovery. The referrer manifest must name the configured `subject_digest`, and every manifest and blob is checked against its digest. The document layer is capped by `max_bytes`.

Three failure classes are specific to these targets:

| Failure class | Meaning |
| --- | --- |
| `referrer_not_found` | No referrer with an accepted artifact type is attached yet. Retryable after 60 seconds, since the document is often pushed after the image |
| `ambiguous_referrer` | Several referrers match and none is strictly newest. Terminal: set `artifact_type` or `referrer_digest` |
| `integrity_failure` | A digest didn't match, or the referrer doesn't name the configured subject. Terminal |

Registry login works like this. The collector first tries without credentials, then answers the registry's `WWW-Authenticate` challenge. For a Bearer challenge it exchanges credentials for a pull token at the token service, which must use https. For a Basic challenge it sends the login directly. For `provider: ecr` it gets the registry password from ECR `GetAuthorizationToken`. It looks for AWS credentials in this order:

1. `aws_access_key_id_env` and `aws_secret_access_key_env` (plus optional `aws_session_token_env`), when configured on the target.
2. The worker's `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` (plus optional `AWS_SESSION_TOKEN`) environment variables.
3. A web identity token (`AWS_WEB_IDENTITY_TOKEN_FILE` with `AWS_ROLE_ARN`, and optional `AWS_ROLE_SESSION_NAME` defaulting to `eshu-sbom-attestation`), as on EKS IRSA.
4. Container credentials (`AWS_CONTAINER_CREDENTIALS_FULL_URI` or `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`, with optional `AWS_CONTAINER_AUTHORIZATION_TOKEN` or `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE` for the `Authorization` header; file takes precedence when both are set), as on ECS or EKS Pod Identity.

Shared AWS config profiles and EC2 IMDS are not read. An `ecr` target can't also set registry credentials.

## Signature verification

Attestation targets can carry a trust policy. With a policy, the collector unwraps the DSSE envelope or Sigstore bundle and checks the signature before it reports the result. Without a policy, a signed statement is still parsed, and its verification fact says `unverified`. An unsigned statement with no policy gets no verification fact. A policy on an SBOM target is refused.

There are two trust modes:

- **Key.** Set `cosign_public_key_file` or `cosign_public_key_env` (one of them, not both) to a PEM `PUBLIC KEY`. ECDSA, Ed25519, and RSA (2048 bits or more) keys work. The signature over the DSSE envelope must verify with that key.
- **Keyless.** Set `sigstore_trusted_root_file` to a Sigstore `trusted_root.json`. Also set `certificate_oidc_issuer`, and set `certificate_identity` or `certificate_identity_regexp`. The signing certificate must chain to a trusted Fulcio authority at the time Rekor logged it. Its identity and issuer must match the policy. The Rekor signed entry timestamp must verify and must cover the same signature and payload.

`require_transparency_log: true` makes a verified Rekor entry required in key mode too (it needs `sigstore_trusted_root_file` for the log keys). The identity regexp is matched against the whole identity. Rekor inclusion proofs, timestamp-authority responses, and certificate transparency SCTs aren't checked.

A signature that fails verification gives a `failed` verification fact plus an `sbom.warning` with reason `signature_verification_failed`. The claim itself still completes.

## Credentials

Secrets never go in the config. Instead, `username_env`, `password_env`, and `bearer_token_env` name environment variables the worker process already has. So `bearer_token_env: SBOM_FETCH_TOKEN` means "read the token from the variable called `SBOM_FETCH_TOKEN`."

A few guardrails keep this honest. Writing `username`, `password`, `bearer_token`, `aws_access_key_id`, `aws_secret_access_key`, or `aws_session_token` directly in the config is rejected. Set a username and password together, or a bearer token, but not both. A named variable that's unset or blank also fails, so a typo can't silently turn a protected fetch into an anonymous one. A `document_url` that itself carries a login is refused too. The collector sends credentials only on the HTTP `Authorization` header (basic login or bearer token) of the document fetch, and the values never appear in facts, logs, or status messages.

## Time and size limits

Each claim has a deadline set by the host. One document fetch times out after 30 seconds, and the document body is capped by `max_bytes` (default 10 MiB). Server throttling (HTTP 429) and short-lived server failures return `retryable` with a suggested wait (`retry_after_seconds`; 60 seconds when the server gives none). Other 4xx answers are terminal. When in doubt, narrow the target rather than raising caps, since one claim is meant to cover exactly one document.

## Host scope cursor

`host_scope_cursor` is not something you configure. When the host has a saved note about the last full collection of a scope, it adds that note to the claim config under this key. The collector removes it before reading the rest of the config, ignores one that is malformed or oversized, and may answer `unchanged` when the note still matches. It never reads the key from your own config files. See [Skipping work that has not changed](../concepts/README.md#skipping-work-that-has-not-changed) for what it checks. A clean note holds only a digest, an optional `ETag`, and three guard values: `config_fingerprint`, `digest_version` (`sbom-cursor-v1`), and `full_at`. A full collection is forced at least every 24 hours. When a committed scan is partial or degraded, the collector emits the unconfirmed sentinel (`cursor_value: "sbom-attestation-unconfirmed"`, `hold: false`, with `etag`, `serial`, `watermark_at`, and `metadata` omitted) to clear any prior clean note; a stored sentinel forces a full collection without a conditional GET and never matches as `unchanged`. Retryable and terminal results never emit `"cursor"`.

## CLI modes and runtime environment variables

The binary supports two CLI modes:

- `collector --sdk-stdio` (default when no subcommand is given): reads one `collector-sdk/v1alpha1` JSON request from `stdin`, serves one claim, and writes one JSON result line to `stdout`.
- `collector seed --dest <dir> [--image-ref <ref@sha256:...>]`: installs the binary and embedded `manifest.yaml` into `<dir>`, stamping the digest-pinned image reference from `--image-ref` or `COLLECTOR_IMAGE_REF` (`--image-ref` takes precedence).

| Environment variable | Scope | Purpose |
| --- | --- | --- |
| `COLLECTOR_IMAGE_REF` | `seed` | Digest-pinned image reference stamped into `manifest.yaml` when `--image-ref` is omitted |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | `--sdk-stdio` | Optional OTLP trace export endpoint (`host:port` or `http(s)://host:port[/path]`, no userinfo/query/fragment) |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | `--sdk-stdio` | Optional OTLP protocol: `grpc` (default) or `http/protobuf` |
| `OTEL_EXPORTER_OTLP_INSECURE` | `--sdk-stdio` | Set `true` to disable TLS for bare `host:port` OTLP endpoints |
| `TRACEPARENT`, `TRACESTATE` | `--sdk-stdio` | Optional W3C trace context fallback headers when `Request.TraceContext` is absent |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | `provider: ecr` | Worker-level static/session AWS credentials when target `aws_*_env` keys are unset |
| `AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_ROLE_ARN`, `AWS_ROLE_SESSION_NAME` | `provider: ecr` | IRSA web-identity credentials (`AWS_ROLE_SESSION_NAME` defaults to `eshu-sbom-attestation`) |
| `AWS_CONTAINER_CREDENTIALS_FULL_URI`, `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` | `provider: ecr` | ECS / EKS Pod Identity container credential endpoint (`https` or loopback/link-local `http`) |
| `AWS_CONTAINER_AUTHORIZATION_TOKEN`, `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE` | `provider: ecr` | Optional `Authorization` header value or token file path for container credential requests (file takes precedence) |

See the [telemetry reference](telemetry.md) for OTEL bootstrap details, metrics, spans, and redaction guarantees.
