# cmd/collector

Binary entrypoint for `eshu-collector-sbom-attestation`.

- Default / `--sdk-stdio`: reads one bounded `collector-sdk/v1alpha1` request from `stdin`, bootstraps OpenTelemetry via `github.com/eshu-hq/eshu-sdk/otel.BootstrapCollector`, runs `collector.Handler.HandleWithCursor`, attaches `Result.Telemetry` (enforcing `MaxResultBytes` after attachment and dropping telemetry with a bounded `WARN` if telemetry alone exceeds budget), and writes one single-line JSON `collector.Result` (with optional top-level `"cursor"`) to `stdout`. All diagnostic logs go to `stderr` as canonical JSON.
- `seed --dest <dir> [--image-ref <ref@sha256:...>]`: installs the static binary and embedded `manifest.yaml` into `<dir>` for init-container deployment.

See [docs/reference/telemetry.md](../../docs/reference/telemetry.md) for metrics, spans, logs, and environment variables.
