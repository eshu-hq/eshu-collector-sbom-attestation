# Telemetry reference

This collector emits live OpenTelemetry metrics (relayed to Eshu host via `Result.Telemetry`), bracketed trace spans (parented to the host W3C trace context), and canonical trace-correlated JSON logs on `stderr`.

## Bootstrap lifecycle

Each `--sdk-stdio` claim invocation calls `github.com/eshu-hq/eshu-sdk/otel.BootstrapCollector` with:

- `service.name`: `eshu-collector-sbom-attestation`
- `service.namespace`: `eshu`
- `service.version`: `0.3.1` (matches `metadata.version` in `manifest.yaml`)
- `component`: `collector`
- `runtime_role`: `collector`
- `LogWriter`: `stderr` (never `stdout`)
- `DisableGlobalProviders`: `true`

Trace context is extracted from `Request.TraceContext` (`traceparent` / `tracestate`) when present, falling back to the `TRACEPARENT` and `TRACESTATE` environment variables.

In-process metrics are recorded into an `sdkmetric.ManualReader` and snapshotted into `Result.Telemetry` using `context.WithoutCancel(ctx)` so metrics survive context cancellation at the claim boundary. Optional OTLP trace export shuts down with `context.WithoutCancel(ctx)` and a bounded non-fatal timeout (`DefaultCollectorShutdownTimeout`, 500 ms).

### Post-telemetry byte cap

`MaxResultBytes` (32 MiB) is enforced **after** attaching `Result.Telemetry` and any host scope `"cursor"` object. If attaching `Result.Telemetry` pushes the encoded JSON line over `MaxResultBytes`, the runner drops `result.Telemetry = nil`, logs a bounded canonical `WARN` (`event_name="telemetry_dropped"`, `reason="result_limit_exceeded"`), and re-marshals so collected facts survive.

## Metrics (`eshu_dp_sbom_attestation_*`)

All metrics share the `eshu_dp_sbom_attestation_` prefix declared in `manifest.yaml` (`spec.telemetry.metricsPrefix`). Every histogram declares explicit bucket boundaries:

- Seconds histograms (`unit: "s"`): `0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60`
- Bytes histograms (`unit: "By"`): `256, 1024, 4096, 16384, 65536, 262144, 1048576, 4194304`

| Metric | Type | Unit | Labels |
| --- | --- | --- | --- |
| `eshu_dp_sbom_attestation_claims_total` | Counter | `{claim}` | `outcome`, `failure_class` |
| `eshu_dp_sbom_attestation_claim_duration_seconds` | Histogram | `s` | `outcome` |
| `eshu_dp_sbom_attestation_facts_total` | Counter | `{fact}` | `fact_kind` |
| `eshu_dp_sbom_attestation_warnings_total` | Counter | `{warning}` | `reason` |
| `eshu_dp_sbom_attestation_fetches_total` | Counter | `{request}` | `source_type`, `operation`, `result` |
| `eshu_dp_sbom_attestation_fetch_duration_seconds` | Histogram | `s` | `source_type`, `operation`, `result` |
| `eshu_dp_sbom_attestation_document_bytes` | Histogram | `By` | `source_type`, `document_format` |
| `eshu_dp_sbom_attestation_cursor_decisions_total` | Counter | `{decision}` | `decision`, `reason` |

### Exact closed-set label allowlists

Every label value passes through an explicit `switch` allowlist before recording. Repositories, organizations, image digests, URIs, file paths, scope IDs, and credentials are never emitted as metric labels or span attributes.

| Label | Allowed values |
| --- | --- |
| `outcome` | `complete`, `unchanged`, `retryable`, `terminal`, `error` |
| `failure_class` | `none`, `invalid_config`, `unknown_scope`, `referrer_not_found`, `ambiguous_referrer`, `integrity_failure`, `rate_limited`, `retryable`, `non_retryable`, `foreign_collector_kind`, `other` |
| `fact_kind` | `sbom.document`, `sbom.component`, `sbom.dependency_relationship`, `sbom.external_reference`, `attestation.statement`, `attestation.slsa_provenance`, `attestation.signature_verification`, `sbom.warning`, `other` |
| `reason` (warnings) | `missing_subject`, `ambiguous_subject`, `duplicate_component_identity`, `unsupported_field`, `component_missing_identity`, `unattached_relationship`, `nesting_depth_exceeded`, `malformed_document`, `malformed_slsa_predicate`, `signature_verification_failed`, `other` |
| `source_type` | `configured_source`, `oci_referrer`, `other` |
| `document_format` | `cyclonedx`, `spdx`, `in_toto`, `other` |
| `operation` | `fetch`, `probe` |
| `result` | `success`, `not_modified`, `rate_limited`, `error` |
| `decision` | `miss`, `unchanged`, `advanced`, `held`, `ignored_invalid`, `backstop_forced`, `other` |
| `reason` (cursor) | `none`, `not_object`, `decode_failed`, `bounds_exceeded`, `invalid_timestamp`, `invalid_metadata`, `unconfirmed_sentinel`, `unconfirmed_cursor`, `guard_mismatch`, `no_cursor_value`, `other` |

## Spans

| Span | Parent | Bounded attributes | Status on failure |
| --- | --- | --- | --- |
| `sbom_attestation.observe` | Host W3C trace context | `eshu.collector.kind`, `eshu.outcome`, `eshu.failure_class` (on failure), `eshu.fact_count`, `eshu.warning_count`, `eshu.cursor.decision` | `codes.Error` with bounded `failure_class` |
| `sbom_attestation.probe` | `sbom_attestation.observe` | `eshu.collector.kind`, `eshu.source_type`, `eshu.document_format`, `eshu.fetch.result`, `eshu.document.bytes`, `eshu.failure_class` (on failure) | `codes.Error` with bounded `failure_class` |
| `sbom_attestation.fetch` | `sbom_attestation.observe` | `eshu.collector.kind`, `eshu.source_type`, `eshu.document_format`, `eshu.fetch.result`, `eshu.document.bytes`, `eshu.failure_class` (on failure) | `codes.Error` with bounded `failure_class` |

## Canonical stderr logging

All diagnostic logs are emitted as single-line canonical JSON `slog` records to `stderr` via `telemetrycontract.NewLoggerWithWriter`.

Top-level keys:

- `timestamp` (UTC RFC3339Nano), `severity_text`, `message`
- `service_name`, `service_namespace`, `component`, `runtime_role`
- `trace_id`, `span_id`, `severity_number` (injected automatically whenever an active span context is present)
- Structured fields: `event_name`, `event`, `pipeline_phase`, `collector_kind`, `scope_id`, `generation_id`, `source_system`, `failure_class`, `cursor_decision`, `reason`, `facts`, `warnings`, `latency_ms`, `http_status`, `result`, `freshness_hint`

## Redaction and stdout purity

- `stdout` carries strictly one single-line JSON `collector.Result` (with optional top-level `"cursor"`). Logs, warnings, and flag errors never write to `stdout`.
- `stderr` stays 100% canonical JSON during claim execution. The collector installs a no-op `otel.SetErrorHandler` and `otel.SetLogger(logr.Discard())` so internal OTEL SDK or OTLP export failures never print raw text to `stderr`.
- Raw `err.Error()` strings from `BootstrapCollector`, protocol validation, flag parsing, file opens, and HTTP clients are never logged; only bounded closed-set reason codes are emitted.
- Unsafe `OTEL_EXPORTER_OTLP_ENDPOINT` values (containing userinfo `@`, query strings `?`, fragments `#`, control/whitespace characters, or invalid URLs) degrade cleanly to the local in-process runtime with a bounded `WARN` (`reason="unsafe_otlp_endpoint"`) and zero echo of the endpoint value.

## Environment variables

| Variable | Purpose |
| --- | --- |
| `TRACEPARENT` | Optional W3C `traceparent` header fallback when `Request.TraceContext` is absent |
| `TRACESTATE` | Optional W3C `tracestate` header fallback when `Request.TraceContext` is absent |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | Optional OTLP trace export endpoint (`host:port` or `http(s)://host:port[/path]`, no userinfo/query/fragment) |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | Optional OTLP protocol: `grpc` (default) or `http/protobuf` |
| `OTEL_EXPORTER_OTLP_INSECURE` | Set `true` to disable TLS for bare `host:port` OTLP endpoints |
