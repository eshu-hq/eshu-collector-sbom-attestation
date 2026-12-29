// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
	"github.com/eshu-hq/eshu-sdk/runtimecontract/telemetrycontract"
	"go.opentelemetry.io/otel/attribute"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime"
)

// HandleWithCursor collects the SBOM or attestation target named by the claim
// and returns the SDK result the host validates and commits, plus the
// optional host scope cursor update to emit beside it. It never returns facts
// together with a failure state, never lets a credential into a result, and
// echoes the claim unchanged so the host's identity check passes.
//
// The host injects stored cursor state as Config["host_scope_cursor"]. It is
// stripped before config parsing, and malformed state fails open to a full
// collection, never to a terminal result. When the stored cursor's guards
// match, the backstop is not due, and the target's freshness digest still
// equals the cursor value, the claim completes as unchanged with no facts and
// without downloading, parsing, or verifying the document where the provider
// can tell (an OCI referrer listing reads no manifest or blob). Otherwise it
// collects in full and advances the cursor, emits the unconfirmed sentinel
// ("sbom-attestation-unconfirmed", hold: false, empty etag/metadata) when the
// scan is partial or degraded so any prior clean cursor is cleared, and emits
// no cursor on a retryable or terminal result.
func (h Handler) HandleWithCursor(ctx context.Context, request sdk.Request) (sdk.Result, *scopecursor.Update, error) {
	started := h.now()
	claim := request.Claim
	tel := h.telemetry()
	obsCtx, obsSpan := tel.startObserveSpan(ctx)

	if strings.TrimSpace(claim.CollectorKind) != runtime.CollectorKind {
		tel.recordClaim(obsCtx, "error", FailureForeignCollectorKind, elapsedDuration(started, h.now()))
		tel.finishSpanError(obsSpan, "error", FailureForeignCollectorKind)
		return sdk.Result{}, nil, fmt.Errorf("claim.collector_kind %q is not %q", claim.CollectorKind, runtime.CollectorKind)
	}
	state, found, config, invalid := scopecursor.ExtractFromConfig(request.Config)
	if invalid != "" {
		tel.recordCursorDecision(obsCtx, scopecursor.DecisionIgnoredInvalid, invalid)
	}
	settings, err := ParseSettings(config, h.getenv)
	if err != nil {
		// Parse errors name config keys only and never quote a configured
		// value, so we emit only the closed failure class on stderr.
		now := h.now()
		latency := elapsedMS(started, now)
		h.logClaimEvent(obsCtx, tel.logger, slog.LevelWarn, "config_failure", "invalid collector configuration", claim,
			telemetrycontract.FailureClassAttr(FailureInvalidConfig),
			slog.String("class", FailureInvalidConfig),
			slog.Int("latency_ms", latency),
		)
		tel.recordClaim(obsCtx, string(sdk.ResultTerminal), FailureInvalidConfig, elapsedDuration(started, now))
		tel.finishSpanError(obsSpan, string(sdk.ResultTerminal), FailureInvalidConfig)
		return terminalResult(claim, started, failureStatus(FailureInvalidConfig, 0, latency)), nil, nil
	}
	run := h.newCursorRun(obsCtx, tel, settings, claim, state, found && invalid == "", invalid)
	settings.Source.Provider = run.rec
	source, err := h.newSource(settings.Source)
	if err != nil {
		now := h.now()
		latency := elapsedMS(started, now)
		h.logClaimEvent(obsCtx, tel.logger, slog.LevelWarn, "config_failure", "invalid collector source configuration", claim,
			telemetrycontract.FailureClassAttr(FailureInvalidConfig),
			slog.String("class", FailureInvalidConfig),
			slog.Int("latency_ms", latency),
		)
		tel.recordClaim(obsCtx, string(sdk.ResultTerminal), FailureInvalidConfig, elapsedDuration(started, now))
		tel.finishSpanError(obsSpan, string(sdk.ResultTerminal), FailureInvalidConfig)
		return terminalResult(claim, started, failureStatus(FailureInvalidConfig, 0, latency)), nil, nil
	}
	probe, same := run.probe(obsCtx)
	if same {
		now := h.now()
		latency := elapsedMS(started, now)
		result, update := run.unchanged(claim, probe, now, latency)
		h.logClaimEvent(obsCtx, tel.logger, slog.LevelInfo, "unchanged", "claim unchanged", claim,
			slog.Int("facts", 0),
			slog.Int("latency_ms", latency),
		)
		tel.recordCursorDecision(obsCtx, scopecursor.DecisionUnchanged, "")
		obsSpan.SetAttributes(attribute.String("eshu.cursor.decision", string(scopecursor.DecisionUnchanged)))
		tel.recordClaim(obsCtx, string(sdk.ResultUnchanged), "", elapsedDuration(started, now))
		tel.finishSpanSuccess(obsSpan, string(sdk.ResultUnchanged), 0, 0)
		return result, update, nil
	}
	snapshot, ok, err := source.NextClaimed(obsCtx, claim)
	if err != nil {
		result, class := h.failureResult(obsCtx, tel, claim, started, err)
		tel.finishSpanError(obsSpan, string(result.State), class)
		return result, nil, nil
	}
	if !ok {
		// NextClaimed reports every miss as an error; this is the late
		// safety net for a future false-without-error return.
		now := h.now()
		latency := elapsedMS(started, now)
		h.logClaimEvent(obsCtx, tel.logger, slog.LevelWarn, "unknown_scope", "claim scope is not configured", claim,
			telemetrycontract.FailureClassAttr(FailureUnknownScope),
			slog.String("class", FailureUnknownScope),
			slog.Int("latency_ms", latency),
		)
		tel.recordClaim(obsCtx, string(sdk.ResultRetryable), FailureUnknownScope, elapsedDuration(started, now))
		tel.finishSpanError(obsSpan, string(sdk.ResultRetryable), FailureUnknownScope)
		return retryableResult(claim, started, failureStatus(FailureUnknownScope, defaultRetryAfterSeconds, latency)), nil, nil
	}
	result, err := runtime.ToSDKResult(claim, snapshot)
	if err != nil {
		now := h.now()
		latency := elapsedMS(started, now)
		h.logClaimEvent(obsCtx, tel.logger, slog.LevelWarn, "config_failure", "failed to convert snapshot to SDK result", claim,
			telemetrycontract.FailureClassAttr(FailureInvalidConfig),
			slog.String("class", FailureInvalidConfig),
			slog.Int("latency_ms", latency),
		)
		tel.recordClaim(obsCtx, string(sdk.ResultTerminal), FailureInvalidConfig, elapsedDuration(started, now))
		tel.finishSpanError(obsSpan, string(sdk.ResultTerminal), FailureInvalidConfig)
		return terminalResult(claim, started, failureStatus(FailureInvalidConfig, 0, latency)), nil, nil
	}
	warningCount := tel.recordFacts(obsCtx, result.Facts)
	now := h.now()
	latency := elapsedMS(started, now)
	result.Statuses = append(result.Statuses, sdk.Status{
		Class:           sdk.StatusComplete,
		FactCount:       len(result.Facts),
		WarningCount:    warningCount,
		SourceLatencyMS: latency,
	})
	h.logClaimEvent(obsCtx, tel.logger, slog.LevelInfo, "complete", "claim completed", claim,
		slog.Int("facts", len(result.Facts)),
		slog.Int("warnings", warningCount),
		slog.Int("latency_ms", latency),
		slog.String("freshness_hint", result.Generation.FreshnessHint),
	)
	update := cursorUpdateFor(result, run.rec.obs, run.fingerprint, now)
	switch {
	case update == nil:
	case update.CursorValue == UnconfirmedCursorValue:
		tel.recordCursorDecision(obsCtx, scopecursor.DecisionHeld, "unconfirmed_sentinel")
		obsSpan.SetAttributes(attribute.String("eshu.cursor.decision", string(scopecursor.DecisionHeld)))
	default:
		tel.recordCursorDecision(obsCtx, scopecursor.DecisionAdvanced, "")
		obsSpan.SetAttributes(attribute.String("eshu.cursor.decision", string(scopecursor.DecisionAdvanced)))
	}
	tel.recordClaim(obsCtx, string(sdk.ResultComplete), "", elapsedDuration(started, now))
	tel.finishSpanSuccess(obsSpan, string(sdk.ResultComplete), len(result.Facts), warningCount)
	return result, update, nil
}
