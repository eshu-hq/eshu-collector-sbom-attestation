// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"fmt"
	"strings"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/internal/scopecursor"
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
	if strings.TrimSpace(claim.CollectorKind) != runtime.CollectorKind {
		return sdk.Result{}, nil, fmt.Errorf("claim.collector_kind %q is not %q", claim.CollectorKind, runtime.CollectorKind)
	}
	state, found, config, invalid := scopecursor.ExtractFromConfig(request.Config)
	if invalid != "" {
		scopecursor.LogDecision(h.Log, scopecursor.DecisionIgnoredInvalid, invalid)
	}
	settings, err := ParseSettings(config, h.getenv)
	if err != nil {
		// Parse errors name config keys only and never quote a configured
		// value, so they are safe for the diagnostic log line.
		h.logLine(map[string]any{
			"event": "config_failure", "scope": claim.Scope.ID,
			"generation": claim.GenerationID, "class": FailureInvalidConfig,
		})
		return terminalResult(claim, started, failureStatus(FailureInvalidConfig, 0, elapsedMS(started, h.now()))), nil, nil
	}
	run := h.newCursorRun(settings, claim, state, found && invalid == "", invalid)
	settings.Source.Provider = run.rec
	source, err := h.newSource(settings.Source)
	if err != nil {
		h.logLine(map[string]any{
			"event": "config_failure", "scope": claim.Scope.ID,
			"generation": claim.GenerationID, "class": FailureInvalidConfig,
		})
		return terminalResult(claim, started, failureStatus(FailureInvalidConfig, 0, elapsedMS(started, h.now()))), nil, nil
	}
	probe, same := run.probe(ctx)
	if same {
		latency := elapsedMS(started, h.now())
		result, update := run.unchanged(claim, probe, h.now(), latency)
		h.logLine(map[string]any{
			"event": "unchanged", "scope": claim.Scope.ID,
			"generation": claim.GenerationID, "facts": 0, "latency_ms": latency,
		})
		scopecursor.LogDecision(h.Log, scopecursor.DecisionUnchanged, "")
		return result, update, nil
	}
	snapshot, ok, err := source.NextClaimed(ctx, claim)
	if err != nil {
		return h.failureResult(claim, started, err), nil, nil
	}
	if !ok {
		// NextClaimed reports every miss as an error; this is the late
		// safety net for a future false-without-error return.
		h.logLine(map[string]any{
			"event": "unknown_scope", "scope": claim.Scope.ID,
			"generation": claim.GenerationID, "class": FailureUnknownScope,
		})
		return retryableResult(claim, started, failureStatus(FailureUnknownScope, defaultRetryAfterSeconds, elapsedMS(started, h.now()))), nil, nil
	}
	result, err := runtime.ToSDKResult(claim, snapshot)
	if err != nil {
		h.logLine(map[string]any{
			"event": "config_failure", "scope": claim.Scope.ID,
			"generation": claim.GenerationID, "class": FailureInvalidConfig,
		})
		return terminalResult(claim, started, failureStatus(FailureInvalidConfig, 0, elapsedMS(started, h.now()))), nil, nil
	}
	latency := elapsedMS(started, h.now())
	h.logLine(map[string]any{
		"event": "complete", "scope": claim.Scope.ID,
		"generation": claim.GenerationID, "facts": len(result.Facts), "latency_ms": latency,
		"freshness_hint": result.Generation.FreshnessHint,
	})
	result.Statuses = append(result.Statuses, sdk.Status{
		Class:           sdk.StatusComplete,
		FactCount:       len(result.Facts),
		SourceLatencyMS: latency,
	})
	update := cursorUpdateFor(result, run.rec.obs, run.fingerprint, h.now())
	switch {
	case update == nil:
	case update.CursorValue == UnconfirmedCursorValue:
		scopecursor.LogDecision(h.Log, scopecursor.DecisionHeld, "unconfirmed_sentinel")
	default:
		scopecursor.LogDecision(h.Log, scopecursor.DecisionAdvanced, "")
	}
	return result, update, nil
}
