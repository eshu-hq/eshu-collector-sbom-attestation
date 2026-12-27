// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/internal/scopecursor"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime"
)

// cursorRig drives HandleWithCursor with a controllable clock and log.
type cursorRig struct {
	t        *testing.T
	now      time.Time
	log      bytes.Buffer
	provider runtime.DocumentProvider
	getenv   func(string) string
}

func newCursorRig(t *testing.T) *cursorRig {
	t.Helper()
	return &cursorRig{t: t, now: cursorNow}
}

// claim runs one claim for config. state, when non-nil, is injected the way
// the host does: as Config["host_scope_cursor"] with its CAS bookkeeping.
func (g *cursorRig) claim(config map[string]any, state any) (sdk.Result, *scopecursor.Update) {
	g.t.Helper()
	g.log.Reset()
	request := sdk.Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           fullClaim("sbom://configured/example"),
		Config:          config,
	}
	if scope, ok := scopeOf(config); ok {
		request.Claim = fullClaim(scope)
	}
	if state != nil {
		cfg := map[string]any{}
		for k, v := range config {
			cfg[k] = v
		}
		cfg[scopecursor.HostConfigKey] = state
		request.Config = cfg
	}
	handler := Handler{Now: func() time.Time { return g.now }, Log: &g.log, Provider: g.provider, Getenv: g.getenv}
	result, update, err := handler.HandleWithCursor(context.Background(), request)
	if err != nil {
		g.t.Fatalf("HandleWithCursor() error = %v", err)
	}
	if _, err := scopecursor.MarshalResult(result, update); err != nil {
		g.t.Fatalf("result and cursor do not marshal: %v", err)
	}
	return result, update
}

func scopeOf(config map[string]any) (string, bool) {
	targets, _ := config["targets"].([]any)
	if len(targets) == 0 {
		return "", false
	}
	target, _ := targets[0].(map[string]any)
	scope, ok := target["scope_id"].(string)
	return scope, ok
}

func fullClaim(scopeID string) sdk.Claim {
	claim := testClaim(scopeID)
	claim.SourceRunID, claim.WorkItemID, claim.ConfigHandle, claim.Attempt = "run-1", "work-1", "config", 1
	return claim
}

// hostState renders a stored cursor the way the host injects it.
func hostState(t *testing.T, update *scopecursor.Update) map[string]any {
	t.Helper()
	if update == nil {
		t.Fatal("no cursor to store")
	}
	raw, err := json.Marshal(update)
	if err != nil {
		t.Fatal(err)
	}
	state := map[string]any{}
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatal(err)
	}
	state["cas_version"] = 3
	state["updated_at"] = cursorNow.Format(time.RFC3339Nano)
	return state
}

// applyHostCursor models the host cursor store on a committed result: a nil
// or hold update leaves the stored state untouched, while a non-hold update
// overwrites the stored cursor (including clearing etag and metadata when
// omitted).
func applyHostCursor(t *testing.T, prev map[string]any, update *scopecursor.Update) map[string]any {
	t.Helper()
	if update == nil || update.Hold {
		return prev
	}
	return hostState(t, update)
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("os.ReadFile(%s) error = %v", path, err)
	}
	return raw
}

// docServer serves one document and counts full downloads, revalidations,
// conditional headers, and every request.
type docServer struct {
	*httptest.Server
	body        atomic.Value // []byte
	etag        atomic.Value // string
	status      atomic.Int32
	full        atomic.Int32
	notMod      atomic.Int32
	ifNoneMatch atomic.Int32
	all         atomic.Int32
}

func newDocServer(t *testing.T, body []byte, etag string) *docServer {
	t.Helper()
	s := &docServer{}
	s.body.Store(body)
	s.etag.Store(etag)
	s.status.Store(http.StatusOK)
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.all.Add(1)
		if r.Header.Get("If-None-Match") != "" {
			s.ifNoneMatch.Add(1)
		}
		if status := int(s.status.Load()); status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		if tag, _ := s.etag.Load().(string); tag != "" {
			w.Header().Set("ETag", tag)
			if r.Header.Get("If-None-Match") == tag {
				s.notMod.Add(1)
				w.WriteHeader(http.StatusNotModified)
				return
			}
		}
		s.full.Add(1)
		_, _ = w.Write(s.body.Load().([]byte))
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *docServer) set(body []byte, etag string) {
	s.body.Store(body)
	s.etag.Store(etag)
}
