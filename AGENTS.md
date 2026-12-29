# Repository Agent Rules

`eshu-collector-sbom-attestation` is a standalone, read-only Eshu collector satellite (`dev.eshu.collector.sbom-attestation`, collector kind `sbom_attestation`) speaking `collector-sdk/v1alpha1` over stdin/stdout (`--sdk-stdio`) with a `seed` subcommand for init-container installation.

## Required checks

Run `make ci` (lint, fmt, `go mod tidy -diff`, 500-line `.go` file cap, build, unit tests, `-race`, and coverage floor `90.4%`) after your final edit before committing or pushing.

## Invariants

- **Import boundary:** Never import `github.com/eshu-hq/eshu/go/...` or any other collector repository. Only published `github.com/eshu-hq/eshu-sdk/...` modules (zero `replace` directives in `go.mod`), standard library, OTEL, `logr`, and `yaml.v3` are allowed (`boundary_test.go`).
- **Scope cursor:** Use `github.com/eshu-hq/eshu-sdk/collector/scopecursor` (never vendor a local copy). Clean complete scans (including routine deterministic parser warnings) advance; degraded/partial scans emit the non-hold `sbom-attestation-unconfirmed` sentinel; retryable/terminal results emit no cursor.
- **Telemetry & stdout purity:**
  - `stdout` carries strictly one single-line JSON `collector.Result` (plus optional top-level `"cursor"`). All logs go to `stderr` as canonical JSON `slog`.
  - All metrics use the `eshu_dp_sbom_attestation_` prefix matching `manifest.yaml`, explicit histogram bucket boundaries on seconds and bytes histograms, and strict `switch`-enforced closed-set label allowlists.
  - Enforce `MaxResultBytes` after attaching `Result.Telemetry`; drop `Result.Telemetry` with a bounded `WARN` if telemetry alone pushes encoded JSON over budget.
  - Pass `context.WithoutCancel(ctx)` to both `CollectTelemetry` and `Shutdown`.
  - Emit real bracketed spans (`sbom_attestation.observe`, `sbom_attestation.probe`, `sbom_attestation.fetch`) and set `codes.Error` with a bounded class on all failure paths.
  - Never echo raw input, URLs, credentials, or raw `err.Error()` from `BootstrapCollector`, protocol/flag validation, file I/O, or HTTP clients on `stderr` or `stdout`.
- **Code quality:** MIT SPDX header on every `.go` file, `<= 500` lines per `.go` file, zero `//nolint` directives, never lower the coverage floor.

## Package map

- `.` (`collector`): `Handler`, config parsing, HTTP/OCI provider, cursor logic, and OTEL metric/span helpers.
- `cmd/collector`: CLI entrypoint (`--sdk-stdio` claim runner, OTEL bootstrap, `seed` subcommand).
- `document`: CycloneDX and SPDX 2.x JSON parsers into reported-confidence SBOM fact envelopes.
- `ociref`: OCI Distribution referrer discovery, digest verification, and registry/ECR authentication.
- `runtime`: Claimed source execution, in-toto attestation handling, and SDK result conversion.
- `runtime/transport`: Safe HTTP redirect and credential-stripping policy.
- `sigverify`: Pure-Go DSSE and Sigstore bundle signature verification.
