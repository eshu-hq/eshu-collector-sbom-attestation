// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/transport"
	"github.com/eshu-hq/eshu-sdk/runtimecontract/telemetrycontract"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/ociref"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime"
)

// defaultRetryAfterSeconds bounds the host backoff when upstream gives no
// Retry-After guidance. The SDK requires a positive retry_after_seconds on
// retryable failure statuses, so a missing header cannot mean zero.
const defaultRetryAfterSeconds = 60

// Handler failure classes. They name the failure in operator status rows and
// never carry upstream bodies, URLs, or credentials.
const (
	// FailureInvalidConfig marks a claim whose activation config is missing
	// or malformed. It is terminal: retrying the same config cannot succeed.
	FailureInvalidConfig = "invalid_config"
	// FailureUnknownScope marks a claim scope no configured target covers.
	// It is retryable: the coordinator may configure it later, and a tight
	// terminal loop must not spin on it.
	FailureUnknownScope = "unknown_scope"
	// FailureReferrerNotFound marks an image with no referrer of the target's
	// artifact type yet. Retryable: SBOMs and attestations are often
	// attached after the image is pushed.
	FailureReferrerNotFound = "referrer_not_found"
	// FailureAmbiguousReferrer marks several matching referrers with no
	// single newest one. Terminal until referrer_digest pins one.
	FailureAmbiguousReferrer = "ambiguous_referrer"
	// FailureIntegrity marks registry content that did not match its
	// digest, size, or subject. Terminal: retrying reads the same bytes.
	FailureIntegrity = "integrity_failure"
)

// Source error classes for collected failures.
const (
	// ErrorClassRateLimited marks provider throttling as retryable.
	ErrorClassRateLimited = "rate_limited"
	// ErrorClassRetryable marks transient failures as retryable.
	ErrorClassRetryable = "retryable"
	// ErrorClassNonRetryable marks malformed input or non-retryable
	// provider failures as terminal.
	ErrorClassNonRetryable = "non_retryable"
)

// Handler runs one SDK claim. The zero value is usable: it reads the process
// environment, the wall clock, and the real HTTPS document fetch path.
type Handler struct {
	// Getenv resolves credential environment variables; nil selects
	// os.Getenv, so the zero value reads the process environment.
	Getenv func(string) string
	// Now supplies the clock; nil selects time.Now.
	Now func() time.Time
	// Log receives canonical structured JSON diagnostic lines per claim when
	// Logger is nil; nil discards logs. The binary supplies Logger directly
	// from sdkotel.BootstrapCollector writing to stderr.
	Log io.Writer
	// Logger emits canonical trace-correlated JSON logs on stderr; nil falls
	// back to a canonical logger writing to Log (or discards when both are nil).
	Logger *slog.Logger
	// Tracer creates bracketed collector spans parented to the request trace
	// context; nil uses a no-op tracer.
	Tracer trace.Tracer
	// Meter records bounded eshu_dp_sbom_attestation_* metrics into the
	// collector's ManualReader; nil uses a no-op meter.
	Meter metric.Meter
	// NewSource builds the claim-driven source; nil uses
	// runtime.NewClaimedSource with the standalone HTTP provider. Tests stub
	// it to inject a fake provider without HTTP.
	NewSource func(runtime.SourceConfig) (*runtime.ClaimedSource, error)
	// Provider fetches documents; nil uses HTTPProvider. Tests set it to
	// point the real provider at a local registry.
	Provider runtime.DocumentProvider
}

func (h Handler) now() time.Time {
	if h.Now != nil {
		return h.Now().UTC()
	}
	return time.Now().UTC()
}

func (h Handler) getenv(key string) string {
	if h.Getenv != nil {
		return h.Getenv(key)
	}
	return os.Getenv(key)
}

func (h Handler) newSource(config runtime.SourceConfig) (*runtime.ClaimedSource, error) {
	if config.Provider == nil {
		config.Provider = HTTPProvider{Now: h.Now, Getenv: h.getenv}
	}
	if h.NewSource != nil {
		return h.NewSource(config)
	}
	return runtime.NewClaimedSource(config)
}

// Handle is [Handler.HandleWithCursor] without the cursor update: the SDK
// result alone, for callers that do not speak the host scope cursor.
func (h Handler) Handle(ctx context.Context, request sdk.Request) (sdk.Result, error) {
	result, _, err := h.HandleWithCursor(ctx, request)
	return result, err
}

func (h Handler) resolvedLogger() *slog.Logger {
	if h.Logger != nil {
		return h.Logger
	}
	if h.Log == nil {
		return nil
	}
	b, err := telemetrycontract.NewBootstrap(ServiceName)
	if err != nil {
		return nil
	}
	return telemetrycontract.NewLoggerWithWriter(b, "collector", "collector", h.Log)
}

func (h Handler) telemetry() *collectorTelemetry {
	return newCollectorTelemetry(h.Tracer, h.Meter, h.resolvedLogger())
}

func (h Handler) failureResult(ctx context.Context, tel *collectorTelemetry, claim sdk.Claim, started time.Time, err error) (sdk.Result, string) {
	class, terminal, retryAfter := failureClass(err)
	now := h.now()
	latency := elapsedMS(started, now)
	duration := elapsedDuration(started, now)
	h.logClaimEvent(ctx, tel.logger, slog.LevelWarn, "failure", "claim failed", claim,
		telemetrycontract.FailureClassAttr(sanitizeFailureClass(class)),
		slog.String("class", sanitizeFailureClass(class)),
		slog.Int("http_status", responseStatusCode(err)),
		slog.Int("latency_ms", latency),
		slog.String("result", sanitizeFetchResult(requestResult(err))),
	)
	if terminal {
		tel.recordClaim(ctx, string(sdk.ResultTerminal), class, duration)
		return terminalResult(claim, started, failureStatus(class, 0, latency)), class
	}
	tel.recordClaim(ctx, string(sdk.ResultRetryable), class, duration)
	return retryableResult(claim, started, failureStatus(class, retryAfter, latency)), class
}

// failureClass maps a NextClaimed error onto a bounded failure class. An
// unconfigured scope stays retryable so the coordinator can add it later;
// provider HTTP statuses follow the sibling status mapping (429 and 5xx+
// retryable, other 4xx terminal); everything else is terminal
// invalid_config, because retrying the same claim against the same config
// cannot succeed (credential-bearing record, over-limit document,
// unparseable fencing token, unsupported artifact kind). Provider transport
// and decode failures arrive as status-less HTTPErrors and stay retryable.
func failureClass(err error) (class string, terminal bool, retryAfter int) {
	if strings.Contains(err.Error(), "is not configured for collector instance") {
		return FailureUnknownScope, false, defaultRetryAfterSeconds
	}
	switch {
	case errors.Is(err, ociref.ErrReferrerNotFound):
		return FailureReferrerNotFound, false, defaultRetryAfterSeconds
	case errors.Is(err, ociref.ErrAmbiguousReferrer):
		return FailureAmbiguousReferrer, true, 0
	case errors.Is(err, ociref.ErrIntegrity):
		return FailureIntegrity, true, 0
	}
	var httpErr transport.HTTPError
	if errors.As(err, &httpErr) {
		retryAfter := defaultRetryAfterSeconds
		if httpErr.RetryAfterDelay() > 0 {
			if seconds := int(httpErr.RetryAfterDelay().Seconds()); seconds > 0 {
				retryAfter = seconds
			}
		}
		switch code := httpErr.StatusCode; {
		case code == http.StatusTooManyRequests:
			return ErrorClassRateLimited, false, retryAfter
		case code >= 400 && code < 500 && code != http.StatusRequestTimeout:
			return ErrorClassNonRetryable, true, 0
		default:
			return ErrorClassRetryable, false, retryAfter
		}
	}
	return FailureInvalidConfig, true, 0
}

// requestResult classifies a provider error for operator status rows. It is
// the sibling observe helper's shape: throttling stays distinct from
// terminal failure so the handler can choose retryable status.
func requestResult(err error) string {
	if err == nil {
		return "success"
	}
	var httpErr transport.HTTPError
	if errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusTooManyRequests {
		return "rate_limited"
	}
	return "error"
}

func responseStatusCode(err error) int {
	var httpErr transport.HTTPError
	if !errors.As(err, &httpErr) {
		return 0
	}
	return httpErr.StatusCode
}

func terminalResult(claim sdk.Claim, observedAt time.Time, status sdk.Status) sdk.Result {
	return sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		State:           sdk.ResultTerminal,
		Claim:           claim,
		Generation: sdk.Generation{
			ID:         claim.GenerationID,
			ObservedAt: observedAt.UTC(),
		},
		Statuses: []sdk.Status{status},
	}
}

func retryableResult(claim sdk.Claim, observedAt time.Time, status sdk.Status) sdk.Result {
	return sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		State:           sdk.ResultRetryable,
		Claim:           claim,
		Generation: sdk.Generation{
			ID:         claim.GenerationID,
			ObservedAt: observedAt.UTC(),
		},
		Statuses: []sdk.Status{status},
	}
}

func failureStatus(class string, retryAfterSeconds, latencyMS int) sdk.Status {
	return sdk.Status{
		Class:             sdk.StatusFailure,
		FailureClass:      class,
		RetryAfterSeconds: retryAfterSeconds,
		SourceLatencyMS:   latencyMS,
	}
}

func elapsedMS(started, now time.Time) int {
	if now.Before(started) {
		return 0
	}
	return int(now.Sub(started).Milliseconds())
}

func elapsedDuration(started, now time.Time) time.Duration {
	if now.Before(started) {
		return 0
	}
	return now.Sub(started)
}

func (h Handler) logClaimEvent(
	ctx context.Context,
	logger *slog.Logger,
	level slog.Level,
	event string,
	msg string,
	claim sdk.Claim,
	extra ...slog.Attr,
) {
	if logger == nil {
		return
	}
	attrs := make([]slog.Attr, 0, 6+len(extra))
	attrs = append(attrs,
		telemetrycontract.EventAttr(event),
		slog.String("event", event),
		telemetrycontract.PhaseAttr(telemetrycontract.PhaseEmission),
		slog.String(telemetrycontract.LogKeyCollectorKind, runtime.CollectorKind),
	)
	attrs = append(attrs, telemetrycontract.ScopeAttrs(claim.Scope.ID, claim.GenerationID, claim.SourceSystem)...)
	attrs = append(attrs, extra...)
	logger.LogAttrs(ctx, level, msg, attrs...)
}
