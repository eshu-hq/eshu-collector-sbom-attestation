# eshu-collector-sbom-attestation

A standalone, read-only Eshu collector satellite (`dev.eshu.collector.sbom-attestation`, collector kind `sbom_attestation`) that fetches and parses SBOM and in-toto attestation documents into reported-confidence facts for Eshu. It never generates, modifies, or signs documents, and it has no direct access to Eshu databases.

Inside Eshu's context graph, this collector supplies the supply-chain evidence that links SBOM packages and SLSA/in-toto attestations to container images, source repositories, and CVEs (see [Supply-Chain Traceability](https://github.com/eshu-hq/eshu/blob/main/docs/public/supply-chain-traceability.md) in the [central Eshu documentation](https://github.com/eshu-hq/eshu/blob/main/docs/public/index.md)).

## Capabilities

- Parses CycloneDX and SPDX SBOM documents into document, component, dependency relationship, and external reference facts.
- Parses in-toto attestation statements and SLSA provenance predicates, verifying DSSE envelopes and Sigstore bundles against a configured Cosign public key or Sigstore trusted root.
- Emits non-fatal parsing and verification issues as `sbom.warning` facts so partial issues do not discard valid evidence.
- Stamps every emitted fact with provenance metadata and confidence `reported`.
- Runs strictly read-only with no database, queue, or graph handles; the Eshu host validates and commits all results.

```mermaid
flowchart LR
  A["SBOM or attestation URL / OCI referrer"] --> B["eshu-collector-sbom-attestation"] --> C["Eshu host"] --> D["Eshu core"]
```

Use this collector when SBOMs or attestations already exist at HTTPS endpoints or as OCI referrers attached to container images and you want Eshu to ingest them on its collection schedule.

## How Eshu runs it

The Eshu host invokes the binary per claim using `--sdk-stdio`:

- Reads one bounded `collector-sdk/v1alpha1` JSON request (max 1 MiB) from `stdin`.
- Fetches and parses the single document named by the claim target.
- Writes one single-line JSON `collector.Result` (max 32 MiB, with optional top-level `"cursor"` and `Result.Telemetry`) to `stdout` and canonical JSON diagnostic logs to `stderr`.
- Exits immediately after the claim completes; there is no daemon or persistent local state.

For container deployments, `collector seed --dest <dir>` installs the static binary and embedded `manifest.yaml` into `<dir>`, stamping the deployed image digest from `--image-ref` or `COLLECTOR_IMAGE_REF`.

## Local quickstart

Requires Go at the version pinned in `go.mod` and `golangci-lint` v2.13.0 for `make ci`:

```sh
# Build the binary and run the full CI contract (lint, test, race, coverage floor)
make ci

# Verify the committed producer fixture and digest pin against loopback collection
go test -v -count=1 -run TestProducerFixtureConformance ./...

# Build the collector binary locally
go build -o ./bin/collector ./cmd/collector

# Serve one collector-sdk/v1alpha1 claim request over stdin/stdout
./bin/collector --sdk-stdio < request.json

# Seed the binary and manifest into a local component directory
COLLECTOR_IMAGE_REF="ghcr.io/eshu-hq/eshu-collector-sbom-attestation@sha256:<64-hex-digest>" \
  ./bin/collector seed --dest /tmp/component
```

See [config.example.yaml](config.example.yaml) for the activation target configuration shape passed inside the claim request `config` object.

## Required permissions and least-privilege scopes

This collector is strictly read-only. It never pushes images, writes documents, signs artifacts, or connects to Eshu databases. Credentials are passed only by `*_env` environment-variable references (inline credentials and URL userinfo are rejected).

| Target mode / provider | Least-privilege permission or scope | Credential configuration |
| --- | --- | --- |
| `configured_source` (HTTPS URL) | Read-only HTTP `GET` on the single configured `document_url` | Anonymous, `bearer_token_env`, or `username_env` + `password_env` |
| `oci_referrer` (`provider: oci`) | Pull-only repository scope (`repository:<repository>:pull`) for `GET /v2/<repository>/referrers/<digest>`, `/manifests/...`, and `/blobs/...` | Anonymous, `bearer_token_env`, or `username_env` + `password_env` |
| `oci_referrer` (`provider: ghcr`) | Read-only package pull (`read:packages`) for private images; none for public images | Anonymous, `bearer_token_env`, or `username_env` + `password_env` |
| `oci_referrer` (`provider: ecr`) | IAM `ecr:GetAuthorizationToken` (`Resource: "*"`) plus repository-scoped pull permissions (`ecr:BatchGetImage`, `ecr:GetDownloadUrlForLayer`, and `ecr:BatchCheckLayerAvailability` if required by policy) | `aws_access_key_id_env` + `aws_secret_access_key_env` (+ optional `aws_session_token_env`), worker `AWS_*` env vars, IRSA (`sts:AssumeRoleWithWebIdentity` via `AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_ROLE_ARN`, optional `AWS_ROLE_SESSION_NAME`), or ECS/EKS Pod Identity container credentials (`AWS_CONTAINER_CREDENTIALS_FULL_URI` / `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` with optional `AWS_CONTAINER_AUTHORIZATION_TOKEN` / `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`); do not set registry credentials |
| Local filesystem | Read-only access only for optional verification files (`cosign_public_key_file`, `sigstore_trusted_root_file`) and AWS workload token files (`AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`). Production runs fetch SBOMs and attestations over HTTPS, not local file paths (local fixtures are test-only). `collector seed --dest <dir>` writes only to `<dir>`. | File paths in target config or AWS workload-identity env vars |

## Runtime environment variables

| Variable | Purpose |
| --- | --- |
| `COLLECTOR_IMAGE_REF` | Digest-pinned image reference stamped into `manifest.yaml` by `collector seed` when `--image-ref` is not passed |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | Optional OTLP trace export endpoint (`host:port` or `http(s)://host:port[/path]`, no userinfo/query/fragment) |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | Optional OTLP trace protocol: `grpc` (default) or `http/protobuf` |
| `OTEL_EXPORTER_OTLP_INSECURE` | Set `true` to disable TLS for bare `host:port` OTLP endpoints |
| `TRACEPARENT`, `TRACESTATE` | Optional W3C trace context fallback headers when `Request.TraceContext` is absent |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | Worker-level static/session AWS credentials for `provider: ecr` when target `aws_*_env` keys are unset |
| `AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_ROLE_ARN`, `AWS_ROLE_SESSION_NAME` | IRSA web-identity credentials for `provider: ecr` (`AWS_ROLE_SESSION_NAME` defaults to `eshu-sbom-attestation`) |
| `AWS_CONTAINER_CREDENTIALS_FULL_URI`, `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` | ECS / EKS Pod Identity container credential endpoint for `provider: ecr` |
| `AWS_CONTAINER_AUTHORIZATION_TOKEN`, `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE` | Optional `Authorization` header value or token file path for container credential endpoints |

See [Configuration reference](docs/reference/configuration.md) and [Telemetry reference](docs/reference/telemetry.md) for full details and guardrails.

## Documentation

Start at the [documentation index](docs/README.md) or jump directly to a topic:

| Guide | Contents |
| --- | --- |
| [Getting started](docs/getting-started/README.md) | Building, testing, and running locally from a fresh checkout |
| [Concepts](docs/concepts/README.md) | Claim lifecycle, scope cursors, and a worked fixture example |
| [Guides](docs/guides/README.md) | Seeding, day-to-day operation, troubleshooting, and releasing |
| [Configuration reference](docs/reference/configuration.md) | Activation config keys, OCI referrers, signature policies, credentials, and environment variables |
| [Fact kinds reference](docs/reference/facts.md) | Every emitted fact kind, mirroring `manifest.yaml` |
| [Telemetry reference](docs/reference/telemetry.md) | OTEL bootstrap, `eshu_dp_sbom_attestation_*` metrics, spans, canonical logs, and env vars |
| [Architecture](docs/architecture/README.md) | Component boundaries, package layout, and pinned module versions |
| [Diagrams](docs/diagrams/README.md) | System context, claim lifecycle, and deployment diagrams |
| [Examples](examples/README.md) | Canonical test fixtures and expected fact output |

## Related projects

- [Central Eshu documentation](https://github.com/eshu-hq/eshu/blob/main/docs/public/index.md) — main documentation hub, including [Supply-Chain Traceability](https://github.com/eshu-hq/eshu/blob/main/docs/public/supply-chain-traceability.md), [Start Here](https://github.com/eshu-hq/eshu/blob/main/docs/public/start-here.md), and [Collector and Reducer Readiness](https://github.com/eshu-hq/eshu/blob/main/docs/public/reference/collector-reducer-readiness.md).
- [Eshu core](https://github.com/eshu-hq/eshu) — runs this collector and owns validation, grants, and storage.
- [eshu-sdk](https://github.com/eshu-hq/eshu-sdk) — shared collector, fact-schema, OTEL, and runtime contract modules.
- [eshu-deploy](https://github.com/eshu-hq/eshu-deploy) — deployment manifests and configuration examples.
- [Repository Map](https://github.com/eshu-hq/eshu/blob/main/REPOSITORIES.md) — overview of all repositories in the Eshu organization.

## Contributing, security, and license

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request, and always pass credentials by environment reference rather than inline values. Report security issues privately through [GitHub Private Vulnerability Reporting](https://github.com/eshu-hq/eshu/security/advisories/new); see the organization [SECURITY.md](https://github.com/eshu-hq/.github/blob/main/SECURITY.md) for the full policy. This project is MIT licensed; see [LICENSE](LICENSE).
