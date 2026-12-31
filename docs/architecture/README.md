# Architecture

## Where it sits in Eshu

This collector is a satellite. It runs outside Eshu core, as its own little program, and the two meet at exactly one narrow seam: the host starts it per claim, talks `collector-sdk/v1alpha1` over stdin and stdout, and takes responsibility for everything after the result comes back. The [system context diagram](../diagrams/README.md#system-context) shows that seam, and the [claim lifecycle](../diagrams/README.md#claim-lifecycle) shows a single exchange across it.

That narrowness is the point. The collector can be wrong, slow, or downright broken, and the worst it can do is fail a claim. It can't write to Eshu's stores, because nothing here knows how.

## What it's made of

The code splits along the work itself. `cmd/collector` is the entry point, OTEL telemetry bootstrap, and the seed command. The `document` package parses CycloneDX, SPDX, and in-toto documents into a shared model, the SDK `factschema/packageidentity` module works out package identities and package URLs, `ociref` discovers and fetches OCI referrers (registry auth, including ECR), `sigverify` unwraps DSSE envelopes and Sigstore bundles and checks their signatures with the Go standard library, and `runtime` fetches the document and builds the SDK result, with HTTP handling under `runtime/transport`. The collector gets no database, graph, queue, lease, or workflow handle; in-process OTEL metrics are relayed to the host in `Result.Telemetry`, and optional OTLP trace export runs with a bounded non-fatal shutdown timeout (see the [telemetry reference](../reference/telemetry.md)). The host builds the final fact envelope (the wrapper Eshu stores), checks the result, and owns claims and commits.

## Tech stack

The binary is a static, pure-Go build. The [Dockerfile](../../Dockerfile) compiles `./cmd/collector` with `CGO_ENABLED=0` and `-trimpath` on `golang:1.26.12-alpine`, then copies the result onto a distroless static base (`gcr.io/distroless/static-debian12:nonroot`) with no shell and no package manager. It runs as user `65532`, and the entrypoint serves one claim from stdin by default (`--sdk-stdio`), with `seed --dest DIR` as the self-install path an init container uses.

## Versions it pins

Exact versions from `go.mod`. Please don't substitute another SDK line.

| Module | Version |
| --- | --- |
| Go | `1.26.12` |
| `github.com/eshu-hq/eshu-sdk/collector` | `v0.6.1-0.20261231031356-9fb3a9305f32` |
| `github.com/eshu-hq/eshu-sdk/factschema` | `v0.4.0` |
| `github.com/eshu-hq/eshu-sdk/otel` | `v0.1.0` |
| `github.com/eshu-hq/eshu-sdk/runtimecontract` | `v0.5.0` |
| `gopkg.in/yaml.v3` | `v3.0.1` |

The component ID is `dev.eshu.collector.sbom-attestation`, version `0.3.0`, collector kind `sbom_attestation`. It declares support for Eshu core `>=0.1.1 <0.2.0` and speaks `collector-sdk/v1alpha1` over the process adapter, all recorded in [manifest.yaml](../../manifest.yaml). The `>=0.1.1` floor exists because this collector emits the additive top-level `"cursor"` object, which tagged cores before `v0.1.1` reject fail-closed on decode; `"dev"` cores bypass semver gating and rely on the deploy pin supporting the cursor contract. Check that range against your core version before enabling it. A mismatch makes the host refuse the component.
