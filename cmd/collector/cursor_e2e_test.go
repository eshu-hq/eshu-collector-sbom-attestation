// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/command"

	collector "github.com/eshu-hq/eshu-collector-sbom-attestation"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/internal/scopecursor"
)

type e2eRig struct {
	url    string
	full   *atomic.Int32
	notMod *atomic.Int32
}

func newE2ERig(t *testing.T) e2eRig {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "document", "testdata", "cyclonedx_nested.json"))
	if err != nil {
		t.Fatal(err)
	}
	var full, notMod atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"e2e-1"`)
		if r.Header.Get("If-None-Match") == `"e2e-1"` {
			notMod.Add(1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		full.Add(1)
		_, _ = w.Write(raw)
	}))
	t.Cleanup(server.Close)
	return e2eRig{url: server.URL, full: &full, notMod: &notMod}
}

func (r e2eRig) request(t *testing.T, hostCursor any) []byte {
	t.Helper()
	config := map[string]any{
		"collector_instance_id": "sbom-attestation-test",
		"targets": []any{map[string]any{
			"scope_id": "sbom://configured/example", "source_type": "configured_source",
			"artifact_kind": "sbom", "document_format": "cyclonedx", "document_url": r.url + "/sbom.json",
		}},
	}
	if hostCursor != nil {
		config[scopecursor.HostConfigKey] = hostCursor
	}
	raw, err := json.Marshal(map[string]any{
		"protocol_version": sdk.ProtocolVersionV1Alpha1,
		"claim": map[string]any{
			"component_id": "dev.eshu.collector.sbom-attestation", "instance_id": "sbom-attestation-test",
			"collector_kind": "sbom_attestation", "source_system": "sbom_attestation",
			"scope":         map[string]any{"id": "sbom://configured/example", "kind": "sbom_attestation"},
			"source_run_id": "run-e2e", "generation_id": "sbom-attestation:gen-e2e", "work_item_id": "work-e2e",
			"fencing_token": "7", "attempt": 1, "config_handle": "test-config",
			"deadline": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano),
		},
		"contract": map[string]any{"protocol_version": sdk.ProtocolVersionV1Alpha1},
		"config":   config,
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func fixedHandler() collector.Handler {
	return collector.Handler{Now: func() time.Time { return runnerObservedAt }}
}

// TestRealHandlerMatchesCommandRunWithoutACursor runs the real handler
// through both runners and compares stdout bytes: with the cursor dropped the
// replacement must be indistinguishable from command.Run.
func TestRealHandlerMatchesCommandRunWithoutACursor(t *testing.T) {
	t.Parallel()
	rig := newE2ERig(t)
	raw := rig.request(t, nil)
	handler := fixedHandler()
	var oldOut, newOut bytes.Buffer
	if err := command.Run(context.Background(), bytes.NewReader(raw), &oldOut, handler.Handle, oldOptions(defaultOptions())); err != nil {
		t.Fatalf("command.Run() error = %v", err)
	}
	err := serveClaim(context.Background(), bytes.NewReader(raw), &newOut, func(ctx context.Context, request sdk.Request) (sdk.Result, *scopecursor.Update, error) {
		result, err := handler.Handle(ctx, request)
		return result, nil, err
	}, defaultOptions())
	if err != nil {
		t.Fatalf("serveClaim() error = %v", err)
	}
	if !bytes.Equal(oldOut.Bytes(), newOut.Bytes()) {
		t.Fatalf("stdout differs from command.Run:\nnew: %.300q\nold: %.300q", newOut.String(), oldOut.String())
	}
}

// TestBinaryPathEmitsThenHonoursTheCursor drives two claims through the
// runner the binary uses: the first emits the cursor, the host stores it and
// injects it back, and the second is unchanged without a download.
func TestBinaryPathEmitsThenHonoursTheCursor(t *testing.T) {
	t.Parallel()
	rig := newE2ERig(t)
	handler := fixedHandler()

	var first bytes.Buffer
	if err := serveClaim(context.Background(), bytes.NewReader(rig.request(t, nil)), &first, handler.HandleWithCursor, defaultOptions()); err != nil {
		t.Fatalf("first claim error = %v", err)
	}
	var wire struct {
		State  sdk.ResultState   `json:"state"`
		Facts  []json.RawMessage `json:"facts"`
		Cursor json.RawMessage   `json:"cursor"`
	}
	if err := json.Unmarshal(first.Bytes(), &wire); err != nil {
		t.Fatalf("stdout is not a result: %v", err)
	}
	if wire.State != sdk.ResultComplete || len(wire.Facts) == 0 || len(wire.Cursor) == 0 {
		t.Fatalf("first claim = %s with %d facts and cursor %q, want a complete result with a cursor", wire.State, len(wire.Facts), wire.Cursor)
	}
	if strings.Contains(string(wire.Cursor), rig.url) {
		t.Fatalf("cursor %s carries the document URL", wire.Cursor)
	}

	stored := map[string]any{}
	if err := json.Unmarshal(wire.Cursor, &stored); err != nil {
		t.Fatal(err)
	}
	stored["cas_version"] = 1
	stored["updated_at"] = runnerObservedAt.Format(time.RFC3339Nano)

	fullBefore := rig.full.Load()
	var second bytes.Buffer
	if err := serveClaim(context.Background(), bytes.NewReader(rig.request(t, stored)), &second, handler.HandleWithCursor, defaultOptions()); err != nil {
		t.Fatalf("second claim error = %v", err)
	}
	var unchanged struct {
		State  sdk.ResultState    `json:"state"`
		Facts  []json.RawMessage  `json:"facts"`
		Cursor scopecursor.Update `json:"cursor"`
	}
	if err := json.Unmarshal(second.Bytes(), &unchanged); err != nil {
		t.Fatalf("stdout is not a result: %v", err)
	}
	if unchanged.State != sdk.ResultUnchanged || len(unchanged.Facts) != 0 || unchanged.Cursor.CursorValue == "" {
		t.Fatalf("second claim = %s with %d facts and cursor %+v, want unchanged with the preserved cursor", unchanged.State, len(unchanged.Facts), unchanged.Cursor)
	}
	if rig.full.Load() != fullBefore || rig.notMod.Load() != 1 {
		t.Fatalf("downloads = %d (was %d), revalidations = %d: the unchanged claim must not download", rig.full.Load(), fullBefore, rig.notMod.Load())
	}
}
