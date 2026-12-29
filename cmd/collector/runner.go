// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
	"github.com/eshu-hq/eshu-sdk/runtimecontract/telemetrycontract"
)

// claimHandler serves one decoded claim and returns the result plus the
// optional host scope cursor update to emit beside it.
type claimHandler func(context.Context, sdk.Request) (sdk.Result, *scopecursor.Update, error)

// claimTelemetryHooks wires OTEL bootstrap, per-claim handler construction,
// cancel-safe metric collection, and bounded shutdown into serveClaim. When
// nil, serveClaim stays byte-identical to command.Run (with optional cursor).
type claimTelemetryHooks struct {
	bootstrap func(context.Context, sdk.Request) (context.Context, claimTelemetryRuntime)
	handle    func(context.Context, sdk.Request, claimTelemetryRuntime) (sdk.Result, *scopecursor.Update, error)
}

// runnerOptions are the wire bounds for one claim. They mirror
// command.Options field for field, with optional OTEL telemetry hooks.
type runnerOptions struct {
	SupportedProtocols []string
	MaxRequestBytes    int64
	MaxResultBytes     int64
	Telemetry          *claimTelemetryHooks
}

// serveClaim replaces command.Run so the result can carry the additive
// top-level "cursor" object, which sdk.Result cannot, and attach OTEL
// Result.Telemetry with post-telemetry byte-cap enforcement. Everything else
// is held to command.Run's behavior, error text included, and
// TestRunnerMatchesCommandRunByteForByte pins it against the SDK runner:
//
//   - the request is read bounded by MaxRequestBytes, decoded strictly
//     (unknown fields rejected, numbers kept as json.Number, trailing data
//     rejected), validated, and admitted by protocol;
//   - an expired claim deadline is refused, and the handler runs under that
//     deadline;
//   - the result is staged in memory and size-checked (newline included)
//     AFTER attaching Result.Telemetry; if attaching telemetry pushes encoded
//     JSON over MaxResultBytes, Result.Telemetry is dropped with a bounded
//     canonical WARN so facts survive;
//   - a refused result writes nothing.
//
// A nil cursor and nil Telemetry hooks make the staged bytes identical to
// command.Run's. Errors carry fixed text and never any request or result
// content.
func serveClaim(
	ctx context.Context,
	reader io.Reader,
	writer io.Writer,
	handler claimHandler,
	opts runnerOptions,
) error {
	if ctx == nil || reader == nil || writer == nil ||
		(handler == nil && (opts.Telemetry == nil || opts.Telemetry.handle == nil)) ||
		opts.MaxRequestBytes <= 0 || opts.MaxRequestBytes == math.MaxInt64 ||
		opts.MaxResultBytes <= 0 || len(opts.SupportedProtocols) == 0 {
		return errors.New("command options invalid")
	}
	for _, protocol := range opts.SupportedProtocols {
		if !admittedProtocol(protocol) {
			return errors.New("command options protocol invalid")
		}
	}
	if ctx.Err() != nil {
		return errors.New("command canceled")
	}
	request, err := readRequest(reader, opts)
	if err != nil {
		return err
	}
	admitted := false
	for _, protocol := range opts.SupportedProtocols {
		if request.ProtocolVersion == protocol {
			admitted = true
			break
		}
	}
	if !admitted {
		return errors.New("command protocol unsupported")
	}
	if !request.Claim.Deadline.After(time.Now()) {
		return errors.New("command deadline expired")
	}
	callCtx, cancel := context.WithDeadline(ctx, request.Claim.Deadline)
	defer cancel()
	if callCtx.Err() != nil {
		return errors.New("command canceled")
	}

	runCtx := callCtx
	var rt claimTelemetryRuntime
	if opts.Telemetry != nil && opts.Telemetry.bootstrap != nil {
		runCtx, rt = opts.Telemetry.bootstrap(callCtx, *request)
		defer shutdownTelemetrySafe(runCtx, rt)
	}

	var (
		result sdk.Result
		update *scopecursor.Update
	)
	if opts.Telemetry != nil && opts.Telemetry.handle != nil {
		result, update, err = opts.Telemetry.handle(runCtx, *request, rt)
	} else {
		result, update, err = handler(runCtx, *request)
	}
	if err != nil {
		return errors.New("command handler failed")
	}
	if rt != nil {
		result.Telemetry = collectTelemetrySafe(runCtx, rt)
	}
	if callCtx.Err() != nil {
		return errors.New("command canceled")
	}

	staged, err := stageResultWithTelemetryBudget(runCtx, result, update, opts.MaxResultBytes, rt)
	if err != nil {
		return err
	}
	if callCtx.Err() != nil {
		return errors.New("command canceled")
	}
	n, err := writer.Write(staged)
	if err != nil || n != len(staged) {
		return errors.New("command write failed")
	}
	return nil
}

// stageResultWithTelemetryBudget marshals result+cursor (including Result.Telemetry)
// and enforces MaxResultBytes AFTER attaching telemetry. If telemetry alone
// pushes the encoded line over MaxResultBytes, it drops Result.Telemetry and
// logs a bounded canonical WARN so facts survive.
func stageResultWithTelemetryBudget(
	ctx context.Context,
	result sdk.Result,
	update *scopecursor.Update,
	maxResultBytes int64,
	rt claimTelemetryRuntime,
) ([]byte, error) {
	staged, err := scopecursor.MarshalResult(result, update)
	if err != nil {
		return nil, errors.New("command encode failed")
	}
	staged = append(staged, '\n')
	if int64(len(staged)) > maxResultBytes && result.Telemetry != nil {
		if rt != nil && rt.Logger() != nil {
			rt.Logger().WarnContext(context.WithoutCancel(ctx), "dropping collector telemetry to stay within result byte limit",
				telemetrycontract.EventAttr("telemetry_dropped"),
				slog.String("event", "telemetry_dropped"),
				telemetrycontract.PhaseAttr(telemetrycontract.PhaseEmission),
				slog.String("reason", "result_limit_exceeded"),
			)
		}
		result.Telemetry = nil
		staged, err = scopecursor.MarshalResult(result, update)
		if err != nil {
			return nil, errors.New("command encode failed")
		}
		staged = append(staged, '\n')
	}
	if int64(len(staged)) > maxResultBytes {
		return nil, errors.New("command result limit exceeded")
	}
	return staged, nil
}

// readRequest reads, strictly decodes, and validates one request.
func readRequest(reader io.Reader, opts runnerOptions) (*sdk.Request, error) {
	raw, err := io.ReadAll(io.LimitReader(reader, opts.MaxRequestBytes+1))
	if err != nil {
		return nil, errors.New("command read failed")
	}
	if int64(len(raw)) > opts.MaxRequestBytes {
		return nil, errors.New("command request limit exceeded")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	decoder.UseNumber()
	var request *sdk.Request
	if decoder.Decode(&request) != nil || request == nil {
		return nil, errors.New("command decode failed")
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return nil, errors.New("command trailing data")
	}
	if request.Validate() != nil {
		return nil, errors.New("command request invalid")
	}
	return request, nil
}

// admittedProtocol mirrors the protocol versions command.Run accepts in its
// options.
func admittedProtocol(protocol string) bool {
	switch protocol {
	case sdk.ProtocolVersionV1Alpha1, sdk.ProtocolVersionV1Alpha2, sdk.ProtocolVersionV1Alpha3:
		return true
	default:
		return false
	}
}
