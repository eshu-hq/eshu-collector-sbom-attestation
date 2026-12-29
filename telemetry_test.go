// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	sdkotel "github.com/eshu-hq/eshu-sdk/otel"
	"github.com/eshu-hq/eshu-sdk/runtimecontract/telemetrycontract"
	"go.opentelemetry.io/otel/codes"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/document"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime"
)

type telemetryTestHarness struct {
	t        *testing.T
	recorder *tracetest.SpanRecorder
	tp       *sdktrace.TracerProvider
	reader   *sdkmetric.ManualReader
	mp       *sdkmetric.MeterProvider
	logBuf   bytes.Buffer
	handler  Handler
}

func newTelemetryTestHarness(t *testing.T) *telemetryTestHarness {
	t.Helper()
	recorder := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	b, err := telemetrycontract.NewBootstrap(ServiceName)
	if err != nil {
		t.Fatal(err)
	}
	h := &telemetryTestHarness{
		t:        t,
		recorder: recorder,
		tp:       tp,
		reader:   reader,
		mp:       mp,
	}
	h.handler = Handler{
		Now:    func() time.Time { return cursorNow },
		Logger: telemetrycontract.NewLoggerWithWriter(b, "collector", "collector", &h.logBuf),
		Tracer: tp.Tracer(ServiceName),
		Meter:  mp.Meter(ServiceName),
	}
	return h
}

func (h *telemetryTestHarness) collectTelemetry() *sdk.Telemetry {
	h.t.Helper()
	var rm metricdata.ResourceMetrics
	if err := h.reader.Collect(context.Background(), &rm); err != nil {
		h.t.Fatalf("ManualReader.Collect() error = %v", err)
	}
	tel, err := sdkotel.ConvertResourceMetrics(rm)
	if err != nil {
		h.t.Fatalf("ConvertResourceMetrics() error = %v", err)
	}
	return tel
}

func (h *telemetryTestHarness) shutdown() {
	h.t.Helper()
	if err := h.tp.Shutdown(context.Background()); err != nil {
		h.t.Fatalf("TracerProvider.Shutdown() error = %v", err)
	}
	if err := h.mp.Shutdown(context.Background()); err != nil {
		h.t.Fatalf("MeterProvider.Shutdown() error = %v", err)
	}
}

func TestStatusWarningCountMatchesEmittedWarnings(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		fixture        string
		wantWarnings   int
		wantAdvance    bool
		wantUnconfSent bool
	}{
		{
			name:         "clean sbom has zero warnings",
			fixture:      goodSBOM,
			wantWarnings: 0,
			wantAdvance:  true,
		},
		{
			name:         "routine parser warnings populate WarningCount and still advance",
			fixture:      "document/testdata/cyclonedx_image_subject.json",
			wantWarnings: 3,
			wantAdvance:  true,
		},
		{
			name:           "malformed sbom populates WarningCount and emits unconfirmed sentinel",
			fixture:        "document/testdata/cyclonedx_malformed.json",
			wantWarnings:   1,
			wantUnconfSent: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			body := mustRead(t, tc.fixture)
			server := newDocServer(t, body, `"v1"`)
			rig := newCursorRig(t)

			result, update := rig.claim(testConfig(server.URL), nil)
			if result.State != sdk.ResultComplete {
				t.Fatalf("State = %q, want complete", result.State)
			}
			if len(result.Statuses) != 1 {
				t.Fatalf("len(Statuses) = %d, want 1", len(result.Statuses))
			}
			factWarnings := 0
			for _, f := range result.Facts {
				if f.Kind == document.SBOMWarningFactKind {
					factWarnings++
				}
			}
			if factWarnings != tc.wantWarnings {
				t.Fatalf("sbom.warning facts = %d, want %d", factWarnings, tc.wantWarnings)
			}
			if result.Statuses[0].WarningCount != tc.wantWarnings {
				t.Fatalf("Status.WarningCount = %d, want %d", result.Statuses[0].WarningCount, tc.wantWarnings)
			}
			if tc.wantAdvance && (update == nil || update.CursorValue != bodyDigest(body)) {
				t.Fatalf("cursor = %+v, want clean advance to body digest", update)
			}
			if tc.wantUnconfSent && (update == nil || update.CursorValue != UnconfirmedCursorValue) {
				t.Fatalf("cursor = %+v, want unconfirmed sentinel", update)
			}
		})
	}
}

func TestTelemetryMetricsSpansAndTraceCorrelatedLogsOnCompleteAndUnchanged(t *testing.T) {
	t.Parallel()

	const parentTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	const parentSpanID = "00f067aa0ba902b7"
	parentCtx := sdkotel.ExtractTraceContext(context.Background(), &sdk.TraceContext{
		Traceparent: "00-" + parentTraceID + "-" + parentSpanID + "-01",
		Tracestate:  "eshu=test",
	})

	body := mustRead(t, "document/testdata/cyclonedx_image_subject.json")
	server := newDocServer(t, body, `"v1"`)
	cfg := testConfig(server.URL)
	h := newTelemetryTestHarness(t)

	res1, upd1, err := h.handler.HandleWithCursor(parentCtx, sdk.Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           fullClaim("sbom://configured/example"),
		Config:          cfg,
	})
	if err != nil {
		t.Fatalf("HandleWithCursor(1) error = %v", err)
	}
	if res1.State != sdk.ResultComplete || res1.Statuses[0].WarningCount != 3 {
		t.Fatalf("res1 state=%q warning_count=%d, want complete with 3 warnings", res1.State, res1.Statuses[0].WarningCount)
	}

	res2, _, err := h.handler.HandleWithCursor(parentCtx, sdk.Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           fullClaim("sbom://configured/example"),
		Config:          withHostCursor(cfg, hostState(t, upd1)),
	})
	if err != nil {
		t.Fatalf("HandleWithCursor(2) error = %v", err)
	}
	if res2.State != sdk.ResultUnchanged {
		t.Fatalf("res2 state = %q, want unchanged", res2.State)
	}

	tel := h.collectTelemetry()
	h.shutdown()

	if tel == nil {
		t.Fatal("CollectTelemetry() returned nil")
	}
	if err := tel.Validate(); err != nil {
		t.Fatalf("Telemetry.Validate() error = %v", err)
	}

	counterNames := map[string]bool{}
	for _, c := range tel.Counters {
		if !strings.HasPrefix(c.Name, TelemetryMetricsPrefix) {
			t.Errorf("counter %q missing canonical prefix %q", c.Name, TelemetryMetricsPrefix)
		}
		counterNames[c.Name] = true
		for k, v := range c.Labels {
			if strings.Contains(v, server.URL) || strings.Contains(v, "sbom://") {
				t.Errorf("counter %s label %s=%q leaked high-cardinality value", c.Name, k, v)
			}
		}
	}
	for _, want := range []string{
		MetricClaimsTotal,
		MetricFactsTotal,
		MetricWarningsTotal,
		MetricFetchesTotal,
		MetricCursorDecisionsTotal,
	} {
		if !counterNames[want] {
			t.Errorf("missing expected counter %q (got %v)", want, counterNames)
		}
	}

	histNames := map[string]bool{}
	for _, hist := range tel.Histograms {
		if !strings.HasPrefix(hist.Name, TelemetryMetricsPrefix) {
			t.Errorf("histogram %q missing canonical prefix %q", hist.Name, TelemetryMetricsPrefix)
		}
		histNames[hist.Name] = true
		switch hist.Name {
		case MetricClaimDurationSeconds, MetricFetchDurationSeconds:
			if !reflect.DeepEqual(hist.Bounds, DurationHistogramBuckets) {
				t.Errorf("%s bounds = %v, want explicit seconds buckets %v", hist.Name, hist.Bounds, DurationHistogramBuckets)
			}
		case MetricDocumentBytes:
			if !reflect.DeepEqual(hist.Bounds, BytesHistogramBuckets) {
				t.Errorf("%s bounds = %v, want explicit bytes buckets %v", hist.Name, hist.Bounds, BytesHistogramBuckets)
			}
		}
	}
	for _, want := range []string{
		MetricClaimDurationSeconds,
		MetricFetchDurationSeconds,
		MetricDocumentBytes,
	} {
		if !histNames[want] {
			t.Errorf("missing expected histogram %q (got %v)", want, histNames)
		}
	}

	ended := h.recorder.Ended()
	spanNames := map[string]int{}
	for _, sp := range ended {
		spanNames[sp.Name()]++
		if sp.SpanContext().TraceID().String() != parentTraceID {
			t.Errorf("span %q trace_id = %s, want parent %s", sp.Name(), sp.SpanContext().TraceID(), parentTraceID)
		}
		if sp.Status().Code != codes.Ok {
			t.Errorf("span %q status = %v, want Ok", sp.Name(), sp.Status())
		}
		for _, attr := range sp.Attributes() {
			val := attr.Value.String()
			if strings.Contains(val, server.URL) || strings.Contains(val, "sbom://") {
				t.Errorf("span %q attr %s=%q leaked high-cardinality value", sp.Name(), attr.Key, val)
			}
		}
	}
	if spanNames[SpanObserve] != 2 || spanNames[SpanFetch] != 1 || spanNames[SpanProbe] != 1 {
		t.Fatalf("ended spans = %v, want observe=2 fetch=1 probe=1", spanNames)
	}

	lines := strings.Split(strings.TrimSpace(h.logBuf.String()), "\n")
	if len(lines) == 0 {
		t.Fatal("expected canonical JSON log lines")
	}
	for i, line := range lines {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("log line %d is not JSON: %v (%q)", i, err, line)
		}
		if entry["trace_id"] != parentTraceID {
			t.Errorf("log line %d trace_id = %v, want %s", i, entry["trace_id"], parentTraceID)
		}
		if entry["service_name"] != ServiceName {
			t.Errorf("log line %d service_name = %v, want %s", i, entry["service_name"], ServiceName)
		}
		if entry["span_id"] == "" || entry["span_id"] == parentSpanID {
			t.Errorf("log line %d span_id = %v, want active child span id", i, entry["span_id"])
		}
	}
}

func TestFailurePathsSetSpanCodesErrorWithBoundedClasses(t *testing.T) {
	t.Parallel()

	t.Run("foreign collector kind", func(t *testing.T) {
		t.Parallel()
		h := newTelemetryTestHarness(t)
		claim := fullClaim("sbom://configured/example")
		claim.CollectorKind = "other_collector"
		_, _, err := h.handler.HandleWithCursor(context.Background(), sdk.Request{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
			Claim:           claim,
		})
		if err == nil {
			t.Fatal("expected error for foreign collector_kind")
		}
		h.shutdown()
		assertEndedSpanError(t, h.recorder.Ended(), SpanObserve, FailureForeignCollectorKind)
	})

	t.Run("invalid config", func(t *testing.T) {
		t.Parallel()
		h := newTelemetryTestHarness(t)
		res, _, err := h.handler.HandleWithCursor(context.Background(), sdk.Request{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
			Claim:           fullClaim("sbom://configured/example"),
			Config:          map[string]any{},
		})
		if err != nil || res.State != sdk.ResultTerminal {
			t.Fatalf("got (%q, %v), want terminal", res.State, err)
		}
		h.shutdown()
		assertEndedSpanError(t, h.recorder.Ended(), SpanObserve, FailureInvalidConfig)
	})

	t.Run("newSource error", func(t *testing.T) {
		t.Parallel()
		h := newTelemetryTestHarness(t)
		h.handler.NewSource = func(runtime.SourceConfig) (*runtime.ClaimedSource, error) {
			return nil, errors.New("secret-source-init-boom")
		}
		res, _, err := h.handler.HandleWithCursor(context.Background(), sdk.Request{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
			Claim:           fullClaim("sbom://configured/example"),
			Config:          testConfig("https://example.invalid"),
		})
		if err != nil || res.State != sdk.ResultTerminal {
			t.Fatalf("got (%q, %v), want terminal", res.State, err)
		}
		h.shutdown()
		assertEndedSpanError(t, h.recorder.Ended(), SpanObserve, FailureInvalidConfig)
		if strings.Contains(h.logBuf.String(), "secret-source-init-boom") {
			t.Fatalf("stderr echoed raw error: %s", h.logBuf.String())
		}
	})

	t.Run("upstream 429 fetch failure sets codes.Error on observe and fetch spans", func(t *testing.T) {
		t.Parallel()
		server := serveDocument(t, http.StatusTooManyRequests, map[string]string{"Retry-After": "10"}, []byte(`{}`))
		h := newTelemetryTestHarness(t)
		res, _, err := h.handler.HandleWithCursor(context.Background(), sdk.Request{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
			Claim:           fullClaim("sbom://configured/example"),
			Config:          testConfig(server.URL),
		})
		if err != nil || res.State != sdk.ResultRetryable {
			t.Fatalf("got (%q, %v), want retryable", res.State, err)
		}
		h.shutdown()
		assertEndedSpanError(t, h.recorder.Ended(), SpanObserve, ErrorClassRateLimited)
		assertEndedSpanError(t, h.recorder.Ended(), SpanFetch, ErrorClassRateLimited)
	})

	t.Run("upstream 503 probe failure sets codes.Error on observe and probe spans", func(t *testing.T) {
		t.Parallel()
		server := newDocServer(t, mustRead(t, goodSBOM), `"v1"`)
		cfg := testConfig(server.URL)
		rig := newCursorRig(t)
		stored := hostState(t, mustAdvance(t, rig, cfg))

		server.status.Store(http.StatusServiceUnavailable)
		h := newTelemetryTestHarness(t)
		res, _, err := h.handler.HandleWithCursor(context.Background(), sdk.Request{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
			Claim:           fullClaim("sbom://configured/example"),
			Config:          withHostCursor(cfg, stored),
		})
		if err != nil || res.State != sdk.ResultRetryable {
			t.Fatalf("got (%q, %v), want retryable", res.State, err)
		}
		h.shutdown()
		assertEndedSpanError(t, h.recorder.Ended(), SpanObserve, ErrorClassRetryable)
		assertEndedSpanError(t, h.recorder.Ended(), SpanProbe, ErrorClassRetryable)
	})

	t.Run("invalid fencing token ToSDKResult failure", func(t *testing.T) {
		t.Parallel()
		server := newDocServer(t, mustRead(t, goodSBOM), `"v1"`)
		h := newTelemetryTestHarness(t)
		claim := fullClaim("sbom://configured/example")
		claim.FencingToken = "not-an-int"
		res, _, err := h.handler.HandleWithCursor(context.Background(), sdk.Request{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
			Claim:           claim,
			Config:          testConfig(server.URL),
		})
		if err != nil || res.State != sdk.ResultTerminal {
			t.Fatalf("got (%q, %v), want terminal", res.State, err)
		}
		h.shutdown()
		assertEndedSpanError(t, h.recorder.Ended(), SpanObserve, FailureInvalidConfig)
	})
}

func assertEndedSpanError(t *testing.T, spans []sdktrace.ReadOnlySpan, name, wantClass string) {
	t.Helper()
	for _, sp := range spans {
		if sp.Name() != name {
			continue
		}
		if sp.Status().Code != codes.Error || sp.Status().Description != wantClass {
			t.Fatalf("span %q status = (%v, %q), want (Error, %q)", name, sp.Status().Code, sp.Status().Description, wantClass)
		}
		return
	}
	t.Fatalf("span %q not found in ended spans", name)
}
