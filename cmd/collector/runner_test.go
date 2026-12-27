// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/command"

	collector "github.com/eshu-hq/eshu-collector-sbom-attestation"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/internal/scopecursor"
)

var runnerObservedAt = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

func runnerRequest(t *testing.T, mutate func(*sdk.Request)) []byte {
	t.Helper()
	request := sdk.Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim: sdk.Claim{
			ComponentID: "dev.eshu.collector.sbom-attestation", InstanceID: "inst", CollectorKind: "sbom_attestation",
			SourceSystem: "sbom_attestation", Scope: sdk.Scope{ID: "scope", Kind: "sbom_attestation"},
			SourceRunID: "run", GenerationID: "gen", WorkItemID: "work", FencingToken: "7", Attempt: 1,
			Deadline: time.Now().Add(time.Hour), ConfigHandle: "config",
		},
		Contract: sdk.Contract{ProtocolVersion: sdk.ProtocolVersionV1Alpha1},
		Config:   map[string]any{"big": json.Number("9007199254740993"), "html": "<&>"},
	}
	if mutate != nil {
		mutate(&request)
	}
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func okResult(request sdk.Request) sdk.Result {
	return sdk.Result{
		ProtocolVersion: request.ProtocolVersion, State: sdk.ResultComplete, Claim: request.Claim,
		Generation: sdk.Generation{ID: request.Claim.GenerationID, ObservedAt: runnerObservedAt, FreshnessHint: "sha256:<&>"},
		Facts:      []sdk.Fact{{Kind: "sbom.document", SchemaVersion: "1.1.0", StableKey: "k", Payload: map[string]any{"html": "<b>&</b>", "n": 1}}},
		Statuses:   []sdk.Status{{Class: sdk.StatusComplete, FactCount: 1}},
	}
}

func stateResult(state sdk.ResultState) func(context.Context, sdk.Request) (sdk.Result, error) {
	return func(_ context.Context, request sdk.Request) (sdk.Result, error) {
		result := okResult(request)
		result.State = state
		result.Facts = nil
		switch state {
		case sdk.ResultRetryable:
			result.Statuses = []sdk.Status{{Class: sdk.StatusFailure, FailureClass: "retryable", RetryAfterSeconds: 60}}
		case sdk.ResultTerminal:
			result.Statuses = []sdk.Status{{Class: sdk.StatusFailure, FailureClass: "invalid_config"}}
		case sdk.ResultUnchanged:
			result.Statuses = []sdk.Status{{Class: sdk.StatusProgress}}
		}
		return result, nil
	}
}

type failingWriter struct{ short bool }

func (w failingWriter) Write(p []byte) (int, error) {
	if w.short {
		return len(p) - 1, nil
	}
	return 0, errors.New("disk full")
}

func defaultOptions() runnerOptions {
	return runnerOptions{
		SupportedProtocols: []string{sdk.ProtocolVersionV1Alpha1},
		MaxRequestBytes:    1 << 20,
		MaxResultBytes:     32 << 20,
	}
}

func oldOptions(o runnerOptions) command.Options {
	return command.Options{SupportedProtocols: o.SupportedProtocols, MaxRequestBytes: o.MaxRequestBytes, MaxResultBytes: o.MaxResultBytes}
}

func errText(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}

// TestRunnerMatchesCommandRunByteForByte is the differential golden test for
// the command.Run replacement: with no cursor, the same handler must produce
// the same stdout bytes and the same error for every outcome.
func TestRunnerMatchesCommandRunByteForByte(t *testing.T) {
	t.Parallel()
	valid := runnerRequest(t, nil)
	good := func(_ context.Context, request sdk.Request) (sdk.Result, error) { return okResult(request), nil }
	oversizedResult := func(_ context.Context, request sdk.Request) (sdk.Result, error) {
		result := okResult(request)
		result.Facts[0].Payload = map[string]any{"blob": strings.Repeat("x", 4096)}
		return result, nil
	}
	cancelling := func(cancel context.CancelFunc) func(context.Context, sdk.Request) (sdk.Result, error) {
		return func(_ context.Context, request sdk.Request) (sdk.Result, error) {
			cancel()
			return okResult(request), nil
		}
	}
	failing := func(context.Context, sdk.Request) (sdk.Result, error) {
		return sdk.Result{}, errors.New("secret detail")
	}
	unencodable := func(_ context.Context, request sdk.Request) (sdk.Result, error) {
		result := okResult(request)
		result.Facts[0].Payload = map[string]any{"bad": make(chan int)}
		return result, nil
	}
	expired := runnerRequest(t, func(r *sdk.Request) { r.Claim.Deadline = time.Now().Add(-time.Minute) })
	withBogus := bytes.Replace(valid, []byte(`{"protocol_version"`), []byte(`{"bogus":1,"protocol_version"`), 1)
	withUnsupportedProtocol := runnerRequest(t, func(r *sdk.Request) {
		r.ProtocolVersion, r.Contract.ProtocolVersion = sdk.ProtocolVersionV1Alpha2, sdk.ProtocolVersionV1Alpha2
	})
	noComponent := runnerRequest(t, func(r *sdk.Request) { r.Claim.ComponentID = "" })

	type input struct {
		name    string
		raw     []byte
		handler func(context.Context, sdk.Request) (sdk.Result, error)
		opts    func(*runnerOptions)
		writer  func() io.Writer
		cancel  bool // cancel the parent context before running
	}
	resultSize := func() int64 {
		var out bytes.Buffer
		if err := command.Run(context.Background(), bytes.NewReader(valid), &out, good, oldOptions(defaultOptions())); err != nil {
			t.Fatal(err)
		}
		return int64(out.Len())
	}()
	cases := []input{
		{name: "complete result", raw: valid, handler: good},
		{name: "unchanged result", raw: valid, handler: stateResult(sdk.ResultUnchanged)},
		{name: "retryable result", raw: valid, handler: stateResult(sdk.ResultRetryable)},
		{name: "terminal result", raw: valid, handler: stateResult(sdk.ResultTerminal)},
		{name: "result exactly at the limit", raw: valid, handler: good, opts: func(o *runnerOptions) { o.MaxResultBytes = resultSize }},
		{name: "result one byte over the limit", raw: valid, handler: good, opts: func(o *runnerOptions) { o.MaxResultBytes = resultSize - 1 }},
		{name: "oversized result", raw: valid, handler: oversizedResult, opts: func(o *runnerOptions) { o.MaxResultBytes = 2048 }},
		{name: "request at the limit", raw: valid, handler: good, opts: func(o *runnerOptions) { o.MaxRequestBytes = int64(len(valid)) }},
		{name: "request over the limit", raw: valid, handler: good, opts: func(o *runnerOptions) { o.MaxRequestBytes = int64(len(valid)) - 1 }},
		{name: "unknown request field", raw: withBogus, handler: good},
		{name: "trailing data", raw: append(append([]byte{}, valid...), []byte(` {}`)...), handler: good},
		{name: "trailing garbage", raw: append(append([]byte{}, valid...), []byte(`x`)...), handler: good},
		{name: "empty input", raw: nil, handler: good},
		{name: "null request", raw: []byte(`null`), handler: good},
		{name: "not json", raw: []byte(`{`), handler: good},
		{name: "invalid claim", raw: noComponent, handler: good},
		{name: "unsupported protocol", raw: withUnsupportedProtocol, handler: good},
		{name: "expired deadline", raw: expired, handler: good},
		{name: "handler error", raw: valid, handler: failing},
		{name: "unencodable result", raw: valid, handler: unencodable},
		{name: "write failure", raw: valid, handler: good, writer: func() io.Writer { return failingWriter{} }},
		{name: "short write", raw: valid, handler: good, writer: func() io.Writer { return failingWriter{short: true} }},
		{name: "canceled before start", raw: valid, handler: good, cancel: true},
		{name: "no supported protocols", raw: valid, handler: good, opts: func(o *runnerOptions) { o.SupportedProtocols = nil }},
		{name: "unadmitted protocol option", raw: valid, handler: good, opts: func(o *runnerOptions) { o.SupportedProtocols = []string{"collector-sdk/v9"} }},
		{name: "zero request limit", raw: valid, handler: good, opts: func(o *runnerOptions) { o.MaxRequestBytes = 0 }},
		{name: "unbounded request limit", raw: valid, handler: good, opts: func(o *runnerOptions) { o.MaxRequestBytes = 1<<63 - 1 }},
		{name: "zero result limit", raw: valid, handler: good, opts: func(o *runnerOptions) { o.MaxResultBytes = 0 }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			opts := defaultOptions()
			if test.opts != nil {
				test.opts(&opts)
			}
			ctx := func() context.Context {
				if !test.cancel {
					return context.Background()
				}
				canceled, cancel := context.WithCancel(context.Background())
				cancel()
				return canceled
			}
			var oldOut, newOut bytes.Buffer
			var oldWriter, newWriter io.Writer = &oldOut, &newOut
			if test.writer != nil {
				oldWriter, newWriter = test.writer(), test.writer()
			}
			oldErr := command.Run(ctx(), bytes.NewReader(test.raw), oldWriter, test.handler, oldOptions(opts))
			newErr := serveClaim(ctx(), bytes.NewReader(test.raw), newWriter, func(c context.Context, r sdk.Request) (sdk.Result, *scopecursor.Update, error) {
				result, err := test.handler(c, r)
				return result, nil, err
			}, opts)
			if errText(oldErr) != errText(newErr) {
				t.Fatalf("error = %q, command.Run says %q", errText(newErr), errText(oldErr))
			}
			if !bytes.Equal(oldOut.Bytes(), newOut.Bytes()) {
				t.Fatalf("stdout differs from command.Run:\nnew: %q\nold: %q", newOut.String(), oldOut.String())
			}
		})
	}

	t.Run("handler cancels its own context", func(t *testing.T) {
		t.Parallel()
		var oldOut, newOut bytes.Buffer
		var cancelOld, cancelNew context.CancelFunc
		oldCtx, cancelOld := context.WithCancel(context.Background())
		newCtx, cancelNew := context.WithCancel(context.Background())
		oldErr := command.Run(oldCtx, bytes.NewReader(valid), &oldOut, cancelling(cancelOld), oldOptions(defaultOptions()))
		newErr := serveClaim(newCtx, bytes.NewReader(valid), &newOut, func(c context.Context, r sdk.Request) (sdk.Result, *scopecursor.Update, error) {
			result, err := cancelling(cancelNew)(c, r)
			return result, nil, err
		}, defaultOptions())
		if errText(oldErr) != errText(newErr) || !bytes.Equal(oldOut.Bytes(), newOut.Bytes()) {
			t.Fatalf("new = (%q, %q), old = (%q, %q)", errText(newErr), newOut.String(), errText(oldErr), oldOut.String())
		}
	})
}

// TestRunnerNilHandlerAndContextAreInvalidOptions mirrors command.Run's
// argument checks that the table above cannot express.
func TestRunnerNilHandlerAndContextAreInvalidOptions(t *testing.T) {
	t.Parallel()
	valid := runnerRequest(t, nil)
	var out bytes.Buffer
	if err := serveClaim(context.Background(), bytes.NewReader(valid), &out, nil, defaultOptions()); errText(err) != "command options invalid" {
		t.Fatalf("nil handler error = %v", err)
	}
	if err := serveClaim(context.Background(), nil, &out, func(context.Context, sdk.Request) (sdk.Result, *scopecursor.Update, error) {
		return sdk.Result{}, nil, nil
	}, defaultOptions()); errText(err) != "command options invalid" {
		t.Fatalf("nil reader error = %v", err)
	}
	if err := serveClaim(context.Background(), bytes.NewReader(valid), nil, func(context.Context, sdk.Request) (sdk.Result, *scopecursor.Update, error) {
		return sdk.Result{}, nil, nil
	}, defaultOptions()); errText(err) != "command options invalid" {
		t.Fatalf("nil writer error = %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("invalid options wrote %q", out.String())
	}
}

func TestRunnerEmitsTheCursorBesideTheResult(t *testing.T) {
	t.Parallel()
	valid := runnerRequest(t, nil)
	update := &scopecursor.Update{
		CursorValue: "sha256:abc", ETag: `"v1"`,
		Metadata: scopecursor.NewMetadata("sha256:fp", "sbom-cursor-v1", runnerObservedAt, nil),
	}
	for name, test := range map[string]struct {
		update *scopecursor.Update
		want   string
	}{
		"advance":  {update, `"cursor":{"cursor_value":"sha256:abc","etag":"\"v1\"","metadata":`},
		"sentinel": {&scopecursor.Update{CursorValue: collector.UnconfirmedCursorValue}, `"cursor":{"cursor_value":"sbom-attestation-unconfirmed"}`},
		"hold":     {scopecursor.Hold(), `"cursor":{"hold":true}`},
	} {
		var plain, withCursor bytes.Buffer
		handler := func(_ context.Context, request sdk.Request) (sdk.Result, error) { return okResult(request), nil }
		if err := command.Run(context.Background(), bytes.NewReader(valid), &plain, handler, oldOptions(defaultOptions())); err != nil {
			t.Fatal(err)
		}
		err := serveClaim(context.Background(), bytes.NewReader(valid), &withCursor, func(c context.Context, r sdk.Request) (sdk.Result, *scopecursor.Update, error) {
			result, err := handler(c, r)
			return result, test.update, err
		}, defaultOptions())
		if err != nil {
			t.Fatalf("%s: serveClaim() error = %v", name, err)
		}
		out := withCursor.String()
		if !strings.Contains(out, test.want) || strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "}\n") {
			t.Fatalf("%s: stdout = %q, want one line carrying %q", name, out, test.want)
		}
		var oldFields, newFields map[string]json.RawMessage
		if err := json.Unmarshal(plain.Bytes(), &oldFields); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(withCursor.Bytes(), &newFields); err != nil {
			t.Fatal(err)
		}
		delete(newFields, "cursor")
		if len(newFields) != len(oldFields) {
			t.Fatalf("%s: the cursor changed other result fields", name)
		}
		for key, raw := range oldFields {
			if !bytes.Equal(raw, newFields[key]) {
				t.Fatalf("%s: field %s changed beside the cursor", name, key)
			}
		}
	}
}

func TestRunnerRefusesACursorItCannotSend(t *testing.T) {
	t.Parallel()
	valid := runnerRequest(t, nil)
	bad := &scopecursor.Update{CursorValue: strings.Repeat("x", scopecursor.MaxCursorValueBytes+1)}
	for name, test := range map[string]struct {
		state  sdk.ResultState
		update *scopecursor.Update
	}{
		"retryable": {sdk.ResultRetryable, scopecursor.Hold()},
		"terminal":  {sdk.ResultTerminal, &scopecursor.Update{CursorValue: "x"}},
		"oversized": {sdk.ResultUnchanged, bad},
	} {
		var out bytes.Buffer
		err := serveClaim(context.Background(), bytes.NewReader(valid), &out, func(c context.Context, r sdk.Request) (sdk.Result, *scopecursor.Update, error) {
			result, herr := stateResult(test.state)(c, r)
			return result, test.update, herr
		}, defaultOptions())
		if errText(err) != "command encode failed" || out.Len() != 0 {
			t.Errorf("%s: error = %v stdout = %q, want an encode failure and no output", name, err, out.String())
		}
	}
}

func TestRunnerResultLimitCountsTheCursor(t *testing.T) {
	t.Parallel()
	valid := runnerRequest(t, nil)
	handler := func(c context.Context, r sdk.Request) (sdk.Result, *scopecursor.Update, error) {
		result, err := stateResult(sdk.ResultUnchanged)(c, r)
		return result, &scopecursor.Update{CursorValue: strings.Repeat("c", 1024)}, err
	}
	var plain bytes.Buffer
	if err := serveClaim(context.Background(), bytes.NewReader(valid), &plain, handler, defaultOptions()); err != nil {
		t.Fatal(err)
	}
	opts := defaultOptions()
	opts.MaxResultBytes = int64(plain.Len())
	var out bytes.Buffer
	if err := serveClaim(context.Background(), bytes.NewReader(valid), &out, handler, opts); err != nil || !bytes.Equal(out.Bytes(), plain.Bytes()) {
		t.Fatalf("a result exactly at the limit: err = %v", err)
	}
	opts.MaxResultBytes--
	out.Reset()
	if err := serveClaim(context.Background(), bytes.NewReader(valid), &out, handler, opts); errText(err) != "command result limit exceeded" || out.Len() != 0 {
		t.Fatalf("a result over the limit: err = %v stdout = %q", err, out.String())
	}
}
