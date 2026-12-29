// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	collector "github.com/eshu-hq/eshu-collector-sbom-attestation"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	tracenoop "go.opentelemetry.io/otel/trace/noop"
)

func assertAllStderrLinesValidJSON(t *testing.T, stderr string) []map[string]any {
	t.Helper()
	trimmed := strings.TrimSpace(stderr)
	if trimmed == "" {
		return nil
	}
	lines := strings.Split(trimmed, "\n")
	records := make([]map[string]any, 0, len(lines))
	for i, line := range lines {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("stderr line %d is not valid JSON: %v\nline: %q", i, err, line)
		}
		records = append(records, rec)
	}
	return records
}

func TestRunClaimEmitsResultTelemetrySpansAndCanonicalStderr(t *testing.T) {
	t.Parallel()

	rawDoc, err := os.ReadFile(filepath.Join("..", "..", "document", "testdata", "cyclonedx_image_subject.json"))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(rawDoc)
	}))
	t.Cleanup(server.Close)

	const wantTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	const parentSpanID = "00f067aa0ba902b7"

	reqBytes, err := json.Marshal(map[string]any{
		"protocol_version": sdk.ProtocolVersionV1Alpha1,
		"claim": map[string]any{
			"component_id":   "dev.eshu.collector.sbom-attestation",
			"instance_id":    "sbom-attestation-test",
			"collector_kind": "sbom_attestation",
			"source_system":  "sbom_attestation",
			"scope":          map[string]any{"id": "sbom://configured/example", "kind": "sbom_attestation"},
			"source_run_id":  "run-otel",
			"generation_id":  "sbom-attestation:gen-otel",
			"work_item_id":   "work-otel",
			"fencing_token":  "7",
			"attempt":        1,
			"deadline":       time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano),
			"config_handle":  "test-config",
		},
		"contract": map[string]any{"protocol_version": sdk.ProtocolVersionV1Alpha1},
		"config": map[string]any{
			"collector_instance_id": "sbom-attestation-test",
			"targets": []any{map[string]any{
				"scope_id":        "sbom://configured/example",
				"source_type":     "configured_source",
				"artifact_kind":   "sbom",
				"document_format": "cyclonedx",
				"document_url":    server.URL + "/sbom.json",
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	recorder := tracetest.NewSpanRecorder()
	var stdout, stderr bytes.Buffer
	getenv := func(key string) string {
		switch key {
		case "TRACEPARENT":
			return "00-" + wantTraceID + "-" + parentSpanID + "-01"
		case "TRACESTATE":
			return "eshu=active"
		default:
			return ""
		}
	}
	err = runClaimWithOptions(
		context.Background(),
		[]string{"--sdk-stdio"},
		bytes.NewReader(reqBytes),
		&stdout,
		&stderr,
		getenv,
		telemetryOptions{spanProcessors: []sdktrace.SpanProcessor{recorder}},
	)
	if err != nil {
		t.Fatalf("runClaimWithOptions() error = %v (stderr=%q)", err, stderr.String())
	}

	// stdout must be a single JSON document.
	if strings.Count(stdout.String(), "\n") != 1 {
		t.Fatalf("stdout must be single-line JSON, got %q", stdout.String())
	}
	var result sdk.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("stdout unmarshal error = %v", err)
	}
	if result.State != sdk.ResultComplete || len(result.Facts) == 0 {
		t.Fatalf("result = %s with %d facts", result.State, len(result.Facts))
	}
	if len(result.Statuses) != 1 || result.Statuses[0].WarningCount != 3 {
		t.Fatalf("Statuses = %+v, want WarningCount=3", result.Statuses)
	}
	if result.Telemetry == nil {
		t.Fatal("Result.Telemetry is nil, want populated eshu_dp_sbom_attestation_* metrics")
	}
	if err := result.Telemetry.Validate(); err != nil {
		t.Fatalf("Result.Telemetry.Validate() error = %v", err)
	}
	for _, h := range result.Telemetry.Histograms {
		switch h.Name {
		case collector.MetricClaimDurationSeconds, collector.MetricFetchDurationSeconds:
			if !reflect.DeepEqual(h.Bounds, collector.DurationHistogramBuckets) {
				t.Errorf("%s bounds = %v, want %v", h.Name, h.Bounds, collector.DurationHistogramBuckets)
			}
		case collector.MetricDocumentBytes:
			if !reflect.DeepEqual(h.Bounds, collector.BytesHistogramBuckets) {
				t.Errorf("%s bounds = %v, want %v", h.Name, h.Bounds, collector.BytesHistogramBuckets)
			}
		}
	}

	// Post-shutdown spans must be parented to TRACEPARENT.
	ended := recorder.Ended()
	if len(ended) < 2 {
		t.Fatalf("ended spans = %d, want at least observe + fetch", len(ended))
	}
	for _, sp := range ended {
		if sp.SpanContext().TraceID().String() != wantTraceID {
			t.Errorf("span %q trace_id = %s, want %s", sp.Name(), sp.SpanContext().TraceID(), wantTraceID)
		}
		if sp.Status().Code != codes.Ok {
			t.Errorf("span %q status = %v, want Ok", sp.Name(), sp.Status())
		}
	}

	// Every stderr line must be canonical JSON carrying the inherited trace_id.
	records := assertAllStderrLinesValidJSON(t, stderr.String())
	if len(records) == 0 {
		t.Fatal("expected canonical JSON stderr logs")
	}
	for i, rec := range records {
		if rec["trace_id"] != wantTraceID {
			t.Errorf("stderr record %d trace_id = %v, want %s", i, rec["trace_id"], wantTraceID)
		}
		if rec["service_name"] != collector.ServiceName {
			t.Errorf("stderr record %d service_name = %v, want %s", i, rec["service_name"], collector.ServiceName)
		}
	}
}

// Trap 1: Post-telemetry byte cap drops Result.Telemetry with a bounded WARN so facts survive.
func TestPostTelemetryByteCapDropsTelemetryAndPreservesFacts(t *testing.T) {
	t.Parallel()

	rig := newE2ERig(t)
	reqBytes := rig.request(t, nil)

	var withTelOut, withTelErr bytes.Buffer
	if err := runClaimWithOptions(context.Background(), nil, bytes.NewReader(reqBytes), &withTelOut, &withTelErr, func(string) string { return "" }, telemetryOptions{}); err != nil {
		t.Fatalf("baseline run error = %v", err)
	}
	var baseline sdk.Result
	if err := json.Unmarshal(withTelOut.Bytes(), &baseline); err != nil {
		t.Fatal(err)
	}
	if baseline.Telemetry == nil {
		t.Fatal("baseline result unexpectedly missing Telemetry")
	}

	var plainOut bytes.Buffer
	fixedNow := func() time.Time { return runnerObservedAt }
	handler := collector.Handler{Now: fixedNow, Getenv: func(string) string { return "" }}
	if err := serveClaim(context.Background(), bytes.NewReader(reqBytes), &plainOut, handler.HandleWithCursor, defaultOptions()); err != nil {
		t.Fatal(err)
	}
	sizeWithoutTel := int64(plainOut.Len())
	sizeWithTel := int64(withTelOut.Len())
	if sizeWithTel <= sizeWithoutTel {
		t.Fatalf("expected telemetry to add bytes: with=%d without=%d", sizeWithTel, sizeWithoutTel)
	}

	var cappedOut, cappedErr bytes.Buffer
	opts := runnerOptions{
		SupportedProtocols: []string{sdk.ProtocolVersionV1Alpha1},
		MaxRequestBytes:    1 << 20,
		MaxResultBytes:     sizeWithoutTel,
		Telemetry: &claimTelemetryHooks{
			bootstrap: func(bctx context.Context, req sdk.Request) (context.Context, claimTelemetryRuntime) {
				return bootstrapClaimTelemetry(bctx, req, &cappedErr, func(string) string { return "" }, telemetryOptions{})
			},
			handle: func(hctx context.Context, req sdk.Request, rt claimTelemetryRuntime) (sdk.Result, *scopecursor.Update, error) {
				h := collector.Handler{Now: fixedNow, Logger: rt.Logger(), Tracer: rt.Tracer(""), Meter: rt.Meter("")}
				return h.HandleWithCursor(hctx, req)
			},
		},
	}
	if err := serveClaim(context.Background(), bytes.NewReader(reqBytes), &cappedOut, nil, opts); err != nil {
		t.Fatalf("serveClaim(capped) error = %v (stderr=%q)", err, cappedErr.String())
	}
	var capped sdk.Result
	if err := json.Unmarshal(cappedOut.Bytes(), &capped); err != nil {
		t.Fatalf("capped stdout invalid JSON: %v", err)
	}
	if capped.Telemetry != nil {
		t.Fatalf("capped Result.Telemetry = %+v, want nil after byte-cap drop", capped.Telemetry)
	}
	if len(capped.Facts) != len(baseline.Facts) || len(capped.Facts) == 0 {
		t.Fatalf("capped Facts = %d, want all %d facts preserved", len(capped.Facts), len(baseline.Facts))
	}
	records := assertAllStderrLinesValidJSON(t, cappedErr.String())
	foundDropWarn := false
	for _, rec := range records {
		if rec["event_name"] == "telemetry_dropped" && rec["reason"] == "result_limit_exceeded" && rec["severity_text"] == "WARN" {
			foundDropWarn = true
		}
	}
	if !foundDropWarn {
		t.Fatalf("stderr missing bounded telemetry_dropped WARN:\n%s", cappedErr.String())
	}

	opts.MaxResultBytes = sizeWithoutTel - 1
	cappedOut.Reset()
	cappedErr.Reset()
	if err := serveClaim(context.Background(), bytes.NewReader(reqBytes), &cappedOut, nil, opts); errText(err) != "command result limit exceeded" || cappedOut.Len() != 0 {
		t.Fatalf("below-facts budget = (%v, %q), want result limit exceeded and empty stdout", err, cappedOut.String())
	}
}

// Trap 2: Cancel-safe collect & shutdown preserve metrics and spans even under a canceled context.
func TestCancelSafeCollectAndShutdownPreserveMetricsAndSpans(t *testing.T) {
	t.Parallel()

	recorder := tracetest.NewSpanRecorder()
	var stderr bytes.Buffer
	ctx, rt := bootstrapClaimTelemetry(
		context.Background(),
		sdk.Request{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha3,
			TraceContext: &sdk.TraceContext{
				Traceparent: "00-11111111111111111111111111111111-2222222222222222-01",
			},
		},
		&stderr,
		func(string) string { return "" },
		telemetryOptions{spanProcessors: []sdktrace.SpanProcessor{recorder}},
	)

	c, err := rt.Meter("").Int64Counter(collector.MetricClaimsTotal, metric.WithUnit("{claim}"))
	if err != nil {
		t.Fatal(err)
	}
	c.Add(ctx, 1)
	_, span := rt.Tracer("").Start(ctx, collector.SpanObserve)
	span.End()

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()

	tel := collectTelemetrySafe(canceledCtx, rt)
	if tel == nil || len(tel.Counters) != 1 || tel.Counters[0].Name != collector.MetricClaimsTotal {
		t.Fatalf("collectTelemetrySafe(canceledCtx) = %+v, want surviving counter", tel)
	}
	shutdownTelemetrySafe(canceledCtx, rt)
	if len(recorder.Ended()) != 1 || recorder.Ended()[0].SpanContext().TraceID().String() != "11111111111111111111111111111111" {
		t.Fatalf("spans after canceled shutdown = %+v, want 1 surviving span with parent trace", recorder.Ended())
	}
}

type failingTelemetryRuntime struct {
	logger *slog.Logger
}

func (f failingTelemetryRuntime) Tracer(string, ...trace.TracerOption) trace.Tracer {
	return tracenoop.NewTracerProvider().Tracer("noop")
}

func (f failingTelemetryRuntime) Meter(string, ...metric.MeterOption) metric.Meter {
	return metricnoop.NewMeterProvider().Meter("noop")
}

func (f failingTelemetryRuntime) CollectTelemetry(context.Context) (*sdk.Telemetry, error) {
	return nil, errors.New("CANARY_COLLECT_SECRET_999")
}

func (f failingTelemetryRuntime) Shutdown(context.Context) error {
	return errors.New("CANARY_SHUTDOWN_SECRET_888")
}

func (f failingTelemetryRuntime) Logger() *slog.Logger {
	return f.logger
}

func TestCollectAndShutdownErrorsNeverEchoRawErrors(t *testing.T) {
	t.Parallel()

	var stderr bytes.Buffer
	rt := failingTelemetryRuntime{logger: newCanonicalLogger(&stderr)}
	if tel := collectTelemetrySafe(context.Background(), rt); tel != nil {
		t.Fatalf("expected nil telemetry on collect error, got %+v", tel)
	}
	shutdownTelemetrySafe(context.Background(), rt)

	out := stderr.String()
	if strings.Contains(out, "CANARY_COLLECT_SECRET_999") || strings.Contains(out, "CANARY_SHUTDOWN_SECRET_888") {
		t.Fatalf("stderr leaked raw error text: %s", out)
	}
	records := assertAllStderrLinesValidJSON(t, out)
	if len(records) != 2 {
		t.Fatalf("expected 2 canonical WARN records, got %d: %s", len(records), out)
	}
	if records[0]["reason"] != "collect_failed" || records[1]["reason"] != "shutdown_failed" {
		t.Fatalf("unexpected reasons: %v, %v", records[0]["reason"], records[1]["reason"])
	}
}
