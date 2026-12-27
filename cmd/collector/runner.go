// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/internal/scopecursor"
)

// claimHandler serves one decoded claim and returns the result plus the
// optional host scope cursor update to emit beside it.
type claimHandler func(context.Context, sdk.Request) (sdk.Result, *scopecursor.Update, error)

// runnerOptions are the wire bounds for one claim. They mirror
// command.Options field for field.
type runnerOptions struct {
	SupportedProtocols []string
	MaxRequestBytes    int64
	MaxResultBytes     int64
}

// serveClaim replaces command.Run so the result can carry the additive
// top-level "cursor" object, which sdk.Result cannot. Everything else is held
// to command.Run's behavior, error text included, and
// TestRunnerMatchesCommandRunByteForByte pins it against the SDK runner:
//
//   - the request is read bounded by MaxRequestBytes, decoded strictly
//     (unknown fields rejected, numbers kept as json.Number, trailing data
//     rejected), validated, and admitted by protocol;
//   - an expired claim deadline is refused, and the handler runs under that
//     deadline;
//   - the result is staged in memory and size-checked (newline included)
//     before a single byte reaches the writer, so a refused result writes
//     nothing.
//
// A nil cursor makes the staged bytes identical to command.Run's. Errors
// carry fixed text and never any request or result content.
func serveClaim(
	ctx context.Context,
	reader io.Reader,
	writer io.Writer,
	handler claimHandler,
	opts runnerOptions,
) error {
	if ctx == nil || reader == nil || writer == nil || handler == nil ||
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
	result, update, err := handler(callCtx, *request)
	if err != nil {
		return errors.New("command handler failed")
	}
	if callCtx.Err() != nil {
		return errors.New("command canceled")
	}
	staged, err := scopecursor.MarshalResult(result, update)
	if err != nil {
		return errors.New("command encode failed")
	}
	staged = append(staged, '\n')
	if int64(len(staged)) > opts.MaxResultBytes {
		return errors.New("command result limit exceeded")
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
