// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	collector "github.com/eshu-hq/eshu-collector-sbom-attestation"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/urlredact"
	sdkotel "github.com/eshu-hq/eshu-sdk/otel"
	"github.com/eshu-hq/eshu-sdk/runtimecontract/telemetrycontract"
	"github.com/go-logr/logr"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

var silenceOTELOnce sync.Once

// silenceOTELGlobals installs no-op OTEL global error and logger handlers once
// so internal SDK or OTLP export failures never write raw non-JSON text to
// stderr.
func silenceOTELGlobals() {
	silenceOTELOnce.Do(func() {
		otel.SetErrorHandler(otel.ErrorHandlerFunc(func(error) {}))
		otel.SetLogger(logr.Discard())
	})
}

type telemetryOptions struct {
	shutdownTimeout time.Duration
	spanProcessors  []sdktrace.SpanProcessor
}

type claimTelemetryRuntime interface {
	Tracer(name string, opts ...trace.TracerOption) trace.Tracer
	Meter(name string, opts ...metric.MeterOption) metric.Meter
	CollectTelemetry(ctx context.Context) (*sdk.Telemetry, error)
	Shutdown(ctx context.Context) error
	Logger() *slog.Logger
}

type sdkRuntimeAdapter struct {
	rt *sdkotel.CollectorRuntime
}

func (a sdkRuntimeAdapter) Tracer(name string, opts ...trace.TracerOption) trace.Tracer {
	return a.rt.Tracer(name, opts...)
}

func (a sdkRuntimeAdapter) Meter(name string, opts ...metric.MeterOption) metric.Meter {
	return a.rt.Meter(name, opts...)
}

func (a sdkRuntimeAdapter) CollectTelemetry(ctx context.Context) (*sdk.Telemetry, error) {
	return a.rt.CollectTelemetry(ctx)
}

func (a sdkRuntimeAdapter) Shutdown(ctx context.Context) error {
	return a.rt.Shutdown(ctx)
}

func (a sdkRuntimeAdapter) Logger() *slog.Logger {
	return a.rt.Logger
}

type localTelemetryRuntime struct {
	bootstrap telemetrycontract.Bootstrap
	logger    *slog.Logger
	tp        *sdktrace.TracerProvider
	mp        *sdkmetric.MeterProvider
	reader    *sdkmetric.ManualReader
	once      sync.Once
}

func (l *localTelemetryRuntime) Tracer(name string, opts ...trace.TracerOption) trace.Tracer {
	if strings.TrimSpace(name) == "" {
		name = l.bootstrap.TracerName
	}
	return l.tp.Tracer(name, opts...)
}

func (l *localTelemetryRuntime) Meter(name string, opts ...metric.MeterOption) metric.Meter {
	if strings.TrimSpace(name) == "" {
		name = l.bootstrap.MeterName
	}
	return l.mp.Meter(name, opts...)
}

func (l *localTelemetryRuntime) CollectTelemetry(ctx context.Context) (*sdk.Telemetry, error) {
	var rm metricdata.ResourceMetrics
	if err := l.reader.Collect(ctx, &rm); err != nil {
		return nil, err
	}
	return sdkotel.ConvertResourceMetrics(rm)
}

func (l *localTelemetryRuntime) Shutdown(ctx context.Context) error {
	var shutdownErr error
	l.once.Do(func() {
		shutdownErr = errors.Join(l.tp.Shutdown(ctx), l.mp.Shutdown(ctx))
	})
	return shutdownErr
}

func (l *localTelemetryRuntime) Logger() *slog.Logger {
	return l.logger
}

func newCanonicalLogger(stderr io.Writer) *slog.Logger {
	if stderr == nil {
		stderr = io.Discard
	}
	b, err := telemetrycontract.NewBootstrap(collector.ServiceName)
	if err != nil {
		return slog.New(slog.NewJSONHandler(stderr, nil))
	}
	return telemetrycontract.NewLoggerWithWriter(b, "collector", "collector", stderr)
}

func newLocalTelemetryRuntime(
	ctx context.Context,
	req sdk.Request,
	stderr io.Writer,
	processors ...sdktrace.SpanProcessor,
) (context.Context, claimTelemetryRuntime) {
	if stderr == nil {
		stderr = io.Discard
	}
	b, _ := telemetrycontract.NewBootstrap(collector.ServiceName)
	logger := telemetrycontract.NewLoggerWithWriter(b, "collector", "collector", stderr)
	tracedCtx := sdkotel.ExtractTraceContext(ctx, req.TraceContext)
	res := resource.NewWithAttributes("",
		attribute.String("service.name", b.ServiceName),
		attribute.String("service.namespace", b.ServiceNamespace),
		attribute.String("service.version", collector.ComponentVersion),
	)
	tpOpts := []sdktrace.TracerProviderOption{sdktrace.WithResource(res)}
	for _, sp := range processors {
		if sp != nil {
			tpOpts = append(tpOpts, sdktrace.WithSpanProcessor(sp))
		}
	}
	tp := sdktrace.NewTracerProvider(tpOpts...)
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(
		sdkmetric.WithResource(res),
		sdkmetric.WithReader(reader),
	)
	return tracedCtx, &localTelemetryRuntime{
		bootstrap: b,
		logger:    logger,
		tp:        tp,
		mp:        mp,
		reader:    reader,
	}
}

// hasUnsafeOTLPEndpoint reports whether an OTLP endpoint string carries
// userinfo, query parameters, fragments, whitespace, control characters, or
// malformed URL syntax that could echo credentials or untrusted input through
// exporter errors.
func hasUnsafeOTLPEndpoint(raw string) bool {
	ep := strings.TrimSpace(raw)
	if ep == "" {
		return false
	}
	if strings.ContainsAny(ep, "@?#") {
		return true
	}
	for i := 0; i < len(ep); i++ {
		if ep[i] <= 0x20 || ep[i] == 0x7f {
			return true
		}
	}
	if strings.Contains(ep, "://") {
		if urlredact.CarriesUserinfo(ep) {
			return true
		}
		u, err := url.Parse(ep)
		if err != nil {
			return true
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return true
		}
		if u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.TrimSpace(u.Host) == "" {
			return true
		}
	}
	return false
}

func bootstrapClaimTelemetry(
	ctx context.Context,
	req sdk.Request,
	stderr io.Writer,
	getenv func(string) string,
	opts telemetryOptions,
) (context.Context, claimTelemetryRuntime) {
	silenceOTELGlobals()
	if stderr == nil {
		stderr = io.Discard
	}
	envLookup := os.Getenv
	if getenv != nil {
		envLookup = getenv
	}
	reqForTrace := req
	if reqForTrace.TraceContext == nil && getenv != nil {
		if tp := strings.TrimSpace(getenv("TRACEPARENT")); tp != "" {
			reqForTrace.TraceContext = &sdk.TraceContext{
				Traceparent: tp,
				Tracestate:  strings.TrimSpace(getenv("TRACESTATE")),
			}
		}
	}
	ep := strings.TrimSpace(envLookup("OTEL_EXPORTER_OTLP_ENDPOINT"))
	osEP := strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"))
	if hasUnsafeOTLPEndpoint(ep) || (ep == "" && hasUnsafeOTLPEndpoint(osEP)) {
		tracedCtx, localRT := newLocalTelemetryRuntime(ctx, reqForTrace, stderr, opts.spanProcessors...)
		localRT.Logger().WarnContext(tracedCtx, "disabling OTLP export due to unsafe endpoint configuration",
			telemetrycontract.EventAttr("telemetry_bootstrap_degraded"),
			slog.String("reason", "unsafe_otlp_endpoint"),
		)
		return tracedCtx, localRT
	}

	// When a test supplies a custom getenv returning empty OTLP endpoint while
	// the process environment still carries one, stay local rather than leaking
	// process env into BootstrapCollector.
	if ep == "" && getenv != nil && osEP != "" {
		return newLocalTelemetryRuntime(ctx, reqForTrace, stderr, opts.spanProcessors...)
	}

	cfg := sdkotel.CollectorConfig{
		ServiceName:            collector.ServiceName,
		ServiceVersion:         collector.ComponentVersion,
		Component:              "collector",
		RuntimeRole:            "collector",
		LogWriter:              stderr,
		OTLPEndpoint:           ep,
		OTLPProtocol:           sdkotel.OTLPProtocol(strings.TrimSpace(envLookup("OTEL_EXPORTER_OTLP_PROTOCOL"))),
		OTLPInsecure:           strings.EqualFold(strings.TrimSpace(envLookup("OTEL_EXPORTER_OTLP_INSECURE")), "true"),
		ShutdownTimeout:        opts.shutdownTimeout,
		DisableGlobalProviders: true,
	}
	tracedCtx, rt, err := sdkotel.BootstrapCollector(ctx, cfg, reqForTrace)
	if err != nil {
		// Never log raw err.Error() from BootstrapCollector.
		fallbackCtx, localRT := newLocalTelemetryRuntime(ctx, reqForTrace, stderr, opts.spanProcessors...)
		localRT.Logger().WarnContext(fallbackCtx, "collector telemetry bootstrap degraded to local runtime",
			telemetrycontract.EventAttr("telemetry_bootstrap_degraded"),
			slog.String("reason", "bootstrap_failed"),
		)
		return fallbackCtx, localRT
	}
	for _, sp := range opts.spanProcessors {
		if sp != nil {
			rt.TracerProvider.RegisterSpanProcessor(sp)
		}
	}
	return tracedCtx, sdkRuntimeAdapter{rt: rt}
}

// collectTelemetrySafe snapshots in-process metrics using context.WithoutCancel
// so metrics survive even if the claim context cancels at the boundary.
func collectTelemetrySafe(ctx context.Context, rt claimTelemetryRuntime) *sdk.Telemetry {
	if rt == nil {
		return nil
	}
	collectCtx := context.WithoutCancel(ctx)
	tel, err := rt.CollectTelemetry(collectCtx)
	if err != nil {
		if logger := rt.Logger(); logger != nil {
			logger.WarnContext(collectCtx, "collector telemetry collection failed",
				telemetrycontract.EventAttr("telemetry_collect_failed"),
				slog.String("reason", "collect_failed"),
			)
		}
		return nil
	}
	return tel
}

// shutdownTelemetrySafe flushes telemetry using context.WithoutCancel so spans
// flush cleanly even when the claim context has been canceled.
func shutdownTelemetrySafe(ctx context.Context, rt claimTelemetryRuntime) {
	if rt == nil {
		return
	}
	shutdownCtx := context.WithoutCancel(ctx)
	if err := rt.Shutdown(shutdownCtx); err != nil {
		if logger := rt.Logger(); logger != nil {
			logger.WarnContext(shutdownCtx, "collector telemetry shutdown failed",
				telemetrycontract.EventAttr("telemetry_shutdown_failed"),
				slog.String("reason", "shutdown_failed"),
			)
		}
	}
}

func runnerErrorReason(err error) string {
	if err == nil {
		return "none"
	}
	switch err.Error() {
	case "command options invalid", "command options protocol invalid":
		return "options_invalid"
	case "command read failed":
		return "read_failed"
	case "command request limit exceeded":
		return "request_limit_exceeded"
	case "command decode failed":
		return "decode_failed"
	case "command trailing data":
		return "trailing_data"
	case "command request invalid":
		return "request_invalid"
	case "command protocol unsupported":
		return "protocol_unsupported"
	case "command deadline expired":
		return "deadline_expired"
	case "command handler failed":
		return "handler_failed"
	case "command encode failed":
		return "encode_failed"
	case "command result limit exceeded":
		return "result_limit_exceeded"
	case "command write failed":
		return "write_failed"
	case "command canceled":
		return "canceled"
	case "collector invalid flags":
		return "invalid_flags"
	case "collector unexpected argument":
		return "unexpected_argument"
	default:
		return "other"
	}
}

func logRunnerError(ctx context.Context, stderr io.Writer, err error) {
	if err == nil || stderr == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	reason := runnerErrorReason(err)
	newCanonicalLogger(stderr).ErrorContext(ctx, "collector claim runner failed",
		telemetrycontract.EventAttr("runner_error"),
		slog.String("event", "runner_error"),
		telemetrycontract.PhaseAttr(telemetrycontract.PhaseEmission),
		slog.String("reason", reason),
	)
}
