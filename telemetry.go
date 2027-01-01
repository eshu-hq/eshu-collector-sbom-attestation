// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"log/slog"
	"strings"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
	"github.com/eshu-hq/eshu-sdk/runtimecontract/telemetrycontract"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/trace"
	tracenoop "go.opentelemetry.io/otel/trace/noop"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/document"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime"
)

// Telemetry identity and canonical instrument names aligned with manifest.yaml.
const (
	// ServiceName is the canonical OTEL service.name for this collector.
	ServiceName = "eshu-collector-sbom-attestation"
	// ComponentVersion mirrors metadata.version in manifest.yaml.
	ComponentVersion = "0.3.1"
	// TelemetryMetricsPrefix mirrors spec.telemetry.metricsPrefix in manifest.yaml.
	TelemetryMetricsPrefix = "eshu_dp_sbom_attestation_"

	// MetricClaimsTotal counts completed claims by closed outcome and failure_class.
	MetricClaimsTotal = TelemetryMetricsPrefix + "claims_total"
	// MetricClaimDurationSeconds measures end-to-end claim latency in seconds.
	MetricClaimDurationSeconds = TelemetryMetricsPrefix + "claim_duration_seconds"
	// MetricFactsTotal counts emitted facts by closed fact_kind.
	MetricFactsTotal = TelemetryMetricsPrefix + "facts_total"
	// MetricWarningsTotal counts emitted sbom.warning facts by closed reason.
	MetricWarningsTotal = TelemetryMetricsPrefix + "warnings_total"
	// MetricFetchesTotal counts upstream fetch and probe requests by source_type, operation, and result.
	MetricFetchesTotal = TelemetryMetricsPrefix + "fetches_total"
	// MetricFetchDurationSeconds measures upstream fetch and probe latency in seconds.
	MetricFetchDurationSeconds = TelemetryMetricsPrefix + "fetch_duration_seconds"
	// MetricDocumentBytes measures fetched document body sizes in bytes.
	MetricDocumentBytes = TelemetryMetricsPrefix + "document_bytes"
	// MetricCursorDecisionsTotal counts host scope cursor decisions by decision and reason.
	MetricCursorDecisionsTotal = TelemetryMetricsPrefix + "cursor_decisions_total"

	// SpanObserve wraps one end-to-end claim observation.
	SpanObserve = "sbom_attestation.observe"
	// SpanProbe wraps one upstream cursor freshness probe.
	SpanProbe = "sbom_attestation.probe"
	// SpanFetch wraps one upstream document fetch.
	SpanFetch = "sbom_attestation.fetch"

	// FailureForeignCollectorKind marks a claim whose collector_kind does not match sbom_attestation.
	FailureForeignCollectorKind = "foreign_collector_kind"
)

// Explicit histogram bucket boundaries required on all duration (seconds) and
// size (bytes) histograms so OTEL never falls back to default millisecond buckets.
var (
	DurationHistogramBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60}
	BytesHistogramBuckets    = []float64{256, 1024, 4096, 16384, 65536, 262144, 1048576, 4194304}
)

type collectorTelemetry struct {
	tracer          trace.Tracer
	logger          *slog.Logger
	claimsTotal     metric.Int64Counter
	claimDuration   metric.Float64Histogram
	factsTotal      metric.Int64Counter
	warningsTotal   metric.Int64Counter
	fetchesTotal    metric.Int64Counter
	fetchDuration   metric.Float64Histogram
	documentBytes   metric.Int64Histogram
	cursorDecisions metric.Int64Counter
}

func newCollectorTelemetry(tracer trace.Tracer, meter metric.Meter, logger *slog.Logger) *collectorTelemetry {
	if tracer == nil {
		tracer = tracenoop.NewTracerProvider().Tracer(ServiceName)
	}
	if meter == nil {
		meter = metricnoop.NewMeterProvider().Meter(ServiceName)
	}
	claimsTotal, _ := meter.Int64Counter(
		MetricClaimsTotal,
		metric.WithUnit("{claim}"),
		metric.WithDescription("Total SBOM and attestation claims handled by outcome and failure class."),
	)
	claimDuration, _ := meter.Float64Histogram(
		MetricClaimDurationSeconds,
		metric.WithUnit("s"),
		metric.WithDescription("Duration of SBOM and attestation claim handling in seconds."),
		metric.WithExplicitBucketBoundaries(DurationHistogramBuckets...),
	)
	factsTotal, _ := meter.Int64Counter(
		MetricFactsTotal,
		metric.WithUnit("{fact}"),
		metric.WithDescription("Total emitted SBOM and attestation facts by fact kind."),
	)
	warningsTotal, _ := meter.Int64Counter(
		MetricWarningsTotal,
		metric.WithUnit("{warning}"),
		metric.WithDescription("Total emitted sbom.warning facts by warning reason."),
	)
	fetchesTotal, _ := meter.Int64Counter(
		MetricFetchesTotal,
		metric.WithUnit("{request}"),
		metric.WithDescription("Total upstream document fetch and probe attempts by source type, operation, and result."),
	)
	fetchDuration, _ := meter.Float64Histogram(
		MetricFetchDurationSeconds,
		metric.WithUnit("s"),
		metric.WithDescription("Latency of upstream document fetch and probe requests in seconds."),
		metric.WithExplicitBucketBoundaries(DurationHistogramBuckets...),
	)
	documentBytes, _ := meter.Int64Histogram(
		MetricDocumentBytes,
		metric.WithUnit("By"),
		metric.WithDescription("Size in bytes of fetched SBOM and attestation documents."),
		metric.WithExplicitBucketBoundaries(BytesHistogramBuckets...),
	)
	cursorDecisions, _ := meter.Int64Counter(
		MetricCursorDecisionsTotal,
		metric.WithUnit("{decision}"),
		metric.WithDescription("Total host scope cursor decisions by decision and reason."),
	)
	return &collectorTelemetry{
		tracer:          tracer,
		logger:          logger,
		claimsTotal:     claimsTotal,
		claimDuration:   claimDuration,
		factsTotal:      factsTotal,
		warningsTotal:   warningsTotal,
		fetchesTotal:    fetchesTotal,
		fetchDuration:   fetchDuration,
		documentBytes:   documentBytes,
		cursorDecisions: cursorDecisions,
	}
}

func (t *collectorTelemetry) startObserveSpan(ctx context.Context) (context.Context, trace.Span) {
	return t.tracer.Start(ctx, SpanObserve, trace.WithAttributes(
		attribute.String("eshu.collector.kind", runtime.CollectorKind),
	))
}

func (t *collectorTelemetry) startFetchSpan(ctx context.Context, op string, target runtime.TargetConfig) (context.Context, trace.Span) {
	spanName := SpanFetch
	if op == "probe" {
		spanName = SpanProbe
	}
	return t.tracer.Start(ctx, spanName, trace.WithAttributes(
		attribute.String("eshu.collector.kind", runtime.CollectorKind),
		attribute.String("eshu.source_type", sanitizeSourceType(target.SourceType)),
		attribute.String("eshu.document_format", sanitizeDocumentFormat(target.DocumentFormat)),
	))
}

func (t *collectorTelemetry) finishSpanSuccess(span trace.Span, outcome string, factCount, warningCount int) {
	span.SetAttributes(
		attribute.String("eshu.outcome", sanitizeOutcome(outcome)),
		attribute.Int("eshu.fact_count", factCount),
		attribute.Int("eshu.warning_count", warningCount),
	)
	span.SetStatus(codes.Ok, "")
	span.End()
}

func (t *collectorTelemetry) finishSpanError(span trace.Span, outcome, failureClass string) {
	boundedOutcome := sanitizeOutcome(outcome)
	boundedClass := sanitizeFailureClass(failureClass)
	span.SetAttributes(
		attribute.String("eshu.outcome", boundedOutcome),
		attribute.String("eshu.failure_class", boundedClass),
	)
	span.SetStatus(codes.Error, boundedClass)
	span.End()
}

func (t *collectorTelemetry) recordClaim(ctx context.Context, outcome, failureClass string, duration time.Duration) {
	boundedOutcome := sanitizeOutcome(outcome)
	boundedClass := sanitizeFailureClass(failureClass)
	secs := duration.Seconds()
	if secs < 0 {
		secs = 0
	}
	t.claimsTotal.Add(ctx, 1, metric.WithAttributes(
		attribute.String("outcome", boundedOutcome),
		attribute.String("failure_class", boundedClass),
	))
	t.claimDuration.Record(ctx, secs, metric.WithAttributes(
		attribute.String("outcome", boundedOutcome),
	))
}

func (t *collectorTelemetry) recordFacts(ctx context.Context, facts []sdk.Fact) int {
	if len(facts) == 0 {
		return 0
	}
	kindCounts := make(map[string]int64, len(facts))
	warningCounts := map[string]int64{}
	totalWarnings := 0
	for _, fact := range facts {
		kindCounts[sanitizeFactKind(fact.Kind)]++
		if fact.Kind == document.SBOMWarningFactKind {
			totalWarnings++
			rawReason, _ := fact.Payload["reason"].(string)
			warningCounts[sanitizeWarningReason(rawReason)]++
		}
	}
	for kind, count := range kindCounts {
		t.factsTotal.Add(ctx, count, metric.WithAttributes(
			attribute.String("fact_kind", kind),
		))
	}
	for reason, count := range warningCounts {
		t.warningsTotal.Add(ctx, count, metric.WithAttributes(
			attribute.String("reason", reason),
		))
	}
	return totalWarnings
}

func (t *collectorTelemetry) recordFetch(
	ctx context.Context,
	op string,
	target runtime.TargetConfig,
	result string,
	duration time.Duration,
	bodyBytes int,
) {
	boundedOp := sanitizeFetchOperation(op)
	boundedSource := sanitizeSourceType(target.SourceType)
	boundedResult := sanitizeFetchResult(result)
	secs := duration.Seconds()
	if secs < 0 {
		secs = 0
	}
	attrs := metric.WithAttributes(
		attribute.String("source_type", boundedSource),
		attribute.String("operation", boundedOp),
		attribute.String("result", boundedResult),
	)
	t.fetchesTotal.Add(ctx, 1, attrs)
	t.fetchDuration.Record(ctx, secs, attrs)
	if bodyBytes >= 0 {
		t.documentBytes.Record(ctx, int64(bodyBytes), metric.WithAttributes(
			attribute.String("source_type", boundedSource),
			attribute.String("document_format", sanitizeDocumentFormat(target.DocumentFormat)),
		))
	}
}

func (t *collectorTelemetry) recordCursorDecision(ctx context.Context, decision scopecursor.Decision, reason string) {
	boundedDecision := sanitizeCursorDecision(decision)
	boundedReason := sanitizeCursorReason(reason)
	t.cursorDecisions.Add(ctx, 1, metric.WithAttributes(
		attribute.String("decision", boundedDecision),
		attribute.String("reason", boundedReason),
	))
	if t.logger == nil {
		return
	}
	attrs := []any{
		telemetrycontract.EventAttr("scope_cursor"),
		slog.String("event", "scope_cursor"),
		telemetrycontract.PhaseAttr(telemetrycontract.PhaseEmission),
		slog.String(telemetrycontract.LogKeyCollectorKind, runtime.CollectorKind),
		slog.String("cursor_decision", boundedDecision),
	}
	if boundedReason != "none" {
		attrs = append(attrs, slog.String("reason", boundedReason))
	}
	t.logger.InfoContext(ctx, "scope cursor decision", attrs...)
}

func sanitizeOutcome(raw string) string {
	switch strings.TrimSpace(raw) {
	case string(sdk.ResultComplete):
		return string(sdk.ResultComplete)
	case string(sdk.ResultUnchanged):
		return string(sdk.ResultUnchanged)
	case string(sdk.ResultRetryable):
		return string(sdk.ResultRetryable)
	case string(sdk.ResultTerminal):
		return string(sdk.ResultTerminal)
	case "error":
		return "error"
	default:
		return "error"
	}
}

func sanitizeFailureClass(raw string) string {
	switch strings.TrimSpace(raw) {
	case "", "none":
		return "none"
	case FailureInvalidConfig:
		return FailureInvalidConfig
	case FailureUnknownScope:
		return FailureUnknownScope
	case FailureReferrerNotFound:
		return FailureReferrerNotFound
	case FailureAmbiguousReferrer:
		return FailureAmbiguousReferrer
	case FailureIntegrity:
		return FailureIntegrity
	case ErrorClassRateLimited:
		return ErrorClassRateLimited
	case ErrorClassRetryable:
		return ErrorClassRetryable
	case ErrorClassNonRetryable:
		return ErrorClassNonRetryable
	case FailureForeignCollectorKind:
		return FailureForeignCollectorKind
	default:
		return "other"
	}
}

func sanitizeFactKind(raw string) string {
	switch strings.TrimSpace(raw) {
	case document.SBOMDocumentFactKind:
		return document.SBOMDocumentFactKind
	case document.SBOMComponentFactKind:
		return document.SBOMComponentFactKind
	case document.SBOMDependencyRelationshipFactKind:
		return document.SBOMDependencyRelationshipFactKind
	case document.SBOMExternalReferenceFactKind:
		return document.SBOMExternalReferenceFactKind
	case document.AttestationStatementFactKind:
		return document.AttestationStatementFactKind
	case document.AttestationSLSAProvenanceFactKind:
		return document.AttestationSLSAProvenanceFactKind
	case document.AttestationSignatureVerificationFactKind:
		return document.AttestationSignatureVerificationFactKind
	case document.SBOMWarningFactKind:
		return document.SBOMWarningFactKind
	default:
		return "other"
	}
}

func sanitizeWarningReason(raw string) string {
	switch document.WarningReason(strings.TrimSpace(raw)) {
	case document.WarningReasonMissingSubject:
		return string(document.WarningReasonMissingSubject)
	case document.WarningReasonAmbiguousSubject:
		return string(document.WarningReasonAmbiguousSubject)
	case document.WarningReasonDuplicateComponent:
		return string(document.WarningReasonDuplicateComponent)
	case document.WarningReasonUnsupportedField:
		return string(document.WarningReasonUnsupportedField)
	case document.WarningReasonComponentMissingIdentity:
		return string(document.WarningReasonComponentMissingIdentity)
	case document.WarningReasonUnattachedRelationship:
		return string(document.WarningReasonUnattachedRelationship)
	case document.WarningReasonNestingDepthExceeded:
		return string(document.WarningReasonNestingDepthExceeded)
	case document.WarningReasonMalformedDocument:
		return string(document.WarningReasonMalformedDocument)
	case document.WarningReason("malformed_slsa_predicate"):
		return "malformed_slsa_predicate"
	case document.WarningReason("signature_verification_failed"):
		return "signature_verification_failed"
	default:
		return "other"
	}
}

func sanitizeSourceType(raw runtime.SourceType) string {
	switch raw {
	case runtime.SourceTypeConfigured:
		return string(runtime.SourceTypeConfigured)
	case runtime.SourceTypeOCIReferrer:
		return string(runtime.SourceTypeOCIReferrer)
	default:
		return "other"
	}
}

func sanitizeDocumentFormat(raw runtime.DocumentFormat) string {
	switch raw {
	case runtime.DocumentFormatCycloneDX:
		return string(runtime.DocumentFormatCycloneDX)
	case runtime.DocumentFormatSPDX:
		return string(runtime.DocumentFormatSPDX)
	case runtime.DocumentFormatInToto:
		return string(runtime.DocumentFormatInToto)
	default:
		return "other"
	}
}

func sanitizeFetchOperation(raw string) string {
	switch strings.TrimSpace(raw) {
	case "probe":
		return "probe"
	case "fetch":
		return "fetch"
	default:
		return "fetch"
	}
}

func sanitizeFetchResult(raw string) string {
	switch strings.TrimSpace(raw) {
	case "success":
		return "success"
	case "not_modified":
		return "not_modified"
	case "rate_limited":
		return "rate_limited"
	case "error":
		return "error"
	default:
		return "error"
	}
}

func sanitizeCursorDecision(decision scopecursor.Decision) string {
	switch decision {
	case scopecursor.DecisionMiss:
		return string(scopecursor.DecisionMiss)
	case scopecursor.DecisionUnchanged:
		return string(scopecursor.DecisionUnchanged)
	case scopecursor.DecisionAdvanced:
		return string(scopecursor.DecisionAdvanced)
	case scopecursor.DecisionHeld:
		return string(scopecursor.DecisionHeld)
	case scopecursor.DecisionIgnoredInvalid:
		return string(scopecursor.DecisionIgnoredInvalid)
	case scopecursor.DecisionBackstopForced:
		return string(scopecursor.DecisionBackstopForced)
	default:
		return "other"
	}
}

func sanitizeCursorReason(raw string) string {
	switch strings.TrimSpace(raw) {
	case "", "none":
		return "none"
	case scopecursor.InvalidReasonNotObject:
		return scopecursor.InvalidReasonNotObject
	case scopecursor.InvalidReasonDecodeFailed:
		return scopecursor.InvalidReasonDecodeFailed
	case scopecursor.InvalidReasonBoundsExceeded:
		return scopecursor.InvalidReasonBoundsExceeded
	case scopecursor.InvalidReasonInvalidTime:
		return scopecursor.InvalidReasonInvalidTime
	case scopecursor.InvalidReasonInvalidMetadata:
		return scopecursor.InvalidReasonInvalidMetadata
	case "unconfirmed_sentinel":
		return "unconfirmed_sentinel"
	case "unconfirmed_cursor":
		return "unconfirmed_cursor"
	case "guard_mismatch":
		return "guard_mismatch"
	case "no_cursor_value":
		return "no_cursor_value"
	default:
		return "other"
	}
}
