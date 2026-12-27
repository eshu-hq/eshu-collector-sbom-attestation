// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/document"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/internal/scopecursor"
)

// goodSBOM and otherSBOM collect without warning facts; cyclonedx_image_subject
// carries only routine deterministic parser warnings and also advances.
const (
	goodSBOM  = "document/testdata/cyclonedx_nested.json"
	otherSBOM = "document/testdata/cyclonedx_properties.json"
)

func expectedFingerprint(t *testing.T, config map[string]any) string {
	t.Helper()
	settings, err := ParseSettings(config, func(string) string { return "" })
	if err != nil {
		t.Fatalf("ParseSettings() error = %v", err)
	}
	return configFingerprint(settings.Source.CollectorInstanceID, settings.Source.Targets[0])
}

func requireComplete(t *testing.T, result sdk.Result) {
	t.Helper()
	if result.State != sdk.ResultComplete || len(result.Facts) == 0 {
		t.Fatalf("result = %s with %d facts, want a full complete collection", result.State, len(result.Facts))
	}
}

func requireUnchanged(t *testing.T, result sdk.Result) {
	t.Helper()
	if result.State != sdk.ResultUnchanged || len(result.Facts) != 0 {
		t.Fatalf("result = %s with %d facts, want unchanged with none", result.State, len(result.Facts))
	}
	if len(result.Statuses) != 1 || result.Statuses[0].Class != sdk.StatusProgress || result.Statuses[0].FactCount != 0 {
		t.Fatalf("Statuses = %+v, want one progress row with zero facts", result.Statuses)
	}
	if _, err := sdk.NewValidator(sdk.Contract{ProtocolVersion: sdk.ProtocolVersionV1Alpha1}).ValidateResult(result); err != nil {
		t.Fatalf("the SDK validator refused the unchanged result: %v", err)
	}
}

func TestFirstClaimAdvancesAndSecondClaimIsUnchangedWithoutDownload(t *testing.T) {
	t.Parallel()
	body := mustRead(t, goodSBOM)
	server := newDocServer(t, body, `"v1"`)
	config := testConfig(server.URL)
	rig := newCursorRig(t)

	first, advance := rig.claim(config, nil)
	requireComplete(t, first)
	if advance == nil || advance.Hold || advance.CursorValue != bodyDigest(body) || advance.ETag != `"v1"` {
		t.Fatalf("first-claim cursor = %+v, want an advance to the document digest and ETag", advance)
	}
	wantMeta := scopecursor.NewMetadata(expectedFingerprint(t, config), DigestVersion, cursorNow, nil)
	for key, want := range wantMeta {
		if advance.Metadata[key] != want {
			t.Fatalf("Metadata[%s] = %q, want %q", key, advance.Metadata[key], want)
		}
	}
	if !strings.Contains(rig.log.String(), `"cursor_decision":"miss"`) || !strings.Contains(rig.log.String(), `"cursor_decision":"advanced"`) {
		t.Fatalf("log = %q, want miss then advanced decisions", rig.log.String())
	}

	rig.now = rig.now.Add(time.Hour)
	fullBefore := server.full.Load()
	second, preserved := rig.claim(config, hostState(t, advance))
	requireUnchanged(t, second)
	if server.full.Load() != fullBefore || server.notMod.Load() != 1 {
		t.Fatalf("downloads = %d (was %d), 304s = %d: the unchanged claim must revalidate, not download", server.full.Load(), fullBefore, server.notMod.Load())
	}
	if preserved == nil || preserved.Hold || preserved.CursorValue != advance.CursorValue || preserved.ETag != `"v1"` {
		t.Fatalf("preserved cursor = %+v, want the stored one", preserved)
	}
	if preserved.Metadata[scopecursor.MetaFullAt] != advance.Metadata[scopecursor.MetaFullAt] {
		t.Fatalf("full_at = %q, want the stored %q: refreshing it would defeat the backstop",
			preserved.Metadata[scopecursor.MetaFullAt], advance.Metadata[scopecursor.MetaFullAt])
	}
	if !strings.Contains(rig.log.String(), `"cursor_decision":"unchanged"`) {
		t.Fatalf("log = %q, want the unchanged decision", rig.log.String())
	}
}

func TestUnchangedWithoutAnUpstreamETagComparesTheDocumentDigest(t *testing.T) {
	t.Parallel()
	body := mustRead(t, goodSBOM)
	server := newDocServer(t, body, "")
	config := testConfig(server.URL)
	rig := newCursorRig(t)
	_, advance := rig.claim(config, nil)
	if advance == nil || advance.ETag != "" {
		t.Fatalf("cursor = %+v, want an advance without an ETag", advance)
	}
	result, preserved := rig.claim(config, hostState(t, advance))
	requireUnchanged(t, result)
	if server.full.Load() != 2 || preserved == nil || preserved.CursorValue != advance.CursorValue {
		t.Fatalf("downloads = %d cursor = %+v, want the body compared but never parsed", server.full.Load(), preserved)
	}
}

func TestChangedDocumentCollectsInFull(t *testing.T) {
	t.Parallel()
	server := newDocServer(t, mustRead(t, goodSBOM), `"v1"`)
	config := testConfig(server.URL)
	rig := newCursorRig(t)
	_, advance := rig.claim(config, nil)

	changed := mustRead(t, otherSBOM)
	server.set(changed, `"v2"`)
	result, next := rig.claim(config, hostState(t, advance))
	requireComplete(t, result)
	if next == nil || next.CursorValue != bodyDigest(changed) || next.CursorValue == advance.CursorValue || next.ETag != `"v2"` {
		t.Fatalf("cursor = %+v, want an advance to the new document", next)
	}
	if server.full.Load() != 2 {
		t.Fatalf("downloads = %d, want the changed body read once, not once to probe and once to collect", server.full.Load())
	}
}

func TestGuardMismatchForcesFullCollection(t *testing.T) {
	t.Parallel()
	body := mustRead(t, goodSBOM)
	server := newDocServer(t, body, `"v1"`)
	config := testConfig(server.URL)
	rig := newCursorRig(t)
	_, advance := rig.claim(config, nil)

	tamper := func(key, value string) map[string]any {
		state := hostState(t, advance)
		meta := state["metadata"].(map[string]any)
		meta[key] = value
		return state
	}
	for name, state := range map[string]map[string]any{
		"config fingerprint": tamper(scopecursor.MetaConfigFingerprint, "sha256:other"),
		"digest version":     tamper(scopecursor.MetaDigestVersion, "sbom-cursor-v0"),
		"missing guards":     {"cursor_value": advance.CursorValue},
	} {
		result, next := rig.claim(config, state)
		requireComplete(t, result)
		if next == nil || next.Metadata[scopecursor.MetaConfigFingerprint] != expectedFingerprint(t, config) ||
			next.Metadata[scopecursor.MetaDigestVersion] != DigestVersion {
			t.Errorf("%s: cursor = %+v, want it re-advanced under the current guards", name, next)
		}
	}

	// A changed effective config changes the fingerprint, so the stored
	// cursor no longer matches even though the document is identical.
	changed := testConfig(server.URL)
	changed["targets"].([]any)[0].(map[string]any)["max_bytes"] = 5 << 20
	result, next := rig.claim(changed, hostState(t, advance))
	requireComplete(t, result)
	if next == nil || next.Metadata[scopecursor.MetaConfigFingerprint] == advance.Metadata[scopecursor.MetaConfigFingerprint] {
		t.Fatalf("cursor = %+v, want a new config fingerprint", next)
	}
}

func TestBackstopForcesFullCollectionAfterTwentyFourHours(t *testing.T) {
	t.Parallel()
	server := newDocServer(t, mustRead(t, goodSBOM), `"v1"`)
	config := testConfig(server.URL)
	rig := newCursorRig(t)
	_, advance := rig.claim(config, nil)

	rig.now = cursorNow.Add(BackstopAge - time.Minute)
	result, _ := rig.claim(config, hostState(t, advance))
	requireUnchanged(t, result)

	rig.now = cursorNow.Add(BackstopAge)
	result, next := rig.claim(config, hostState(t, advance))
	requireComplete(t, result)
	if next == nil || next.Metadata[scopecursor.MetaFullAt] != rig.now.Format(time.RFC3339) {
		t.Fatalf("cursor = %+v, want full_at refreshed by the full collection", next)
	}
	if !strings.Contains(rig.log.String(), `"cursor_decision":"backstop_forced"`) {
		t.Fatalf("log = %q, want the backstop decision", rig.log.String())
	}
}

func TestMalformedHostCursorFailsOpenToFullCollection(t *testing.T) {
	t.Parallel()
	server := newDocServer(t, mustRead(t, goodSBOM), `"v1"`)
	config := testConfig(server.URL)
	rig := newCursorRig(t)
	good := hostState(t, mustAdvance(t, rig, config))

	with := func(key string, value any) map[string]any {
		state := map[string]any{}
		for k, v := range good {
			state[k] = v
		}
		state[key] = value
		return state
	}
	for name, state := range map[string]any{
		"not an object":      "garbage",
		"unknown field":      with("surprise", true),
		"oversized value":    with("cursor_value", strings.Repeat("x", scopecursor.MaxCursorValueBytes+1)),
		"bad timestamp":      with("updated_at", "yesterday"),
		"bad watermark":      with("watermark_at", "soon"),
		"oversized metadata": with("metadata", map[string]any{"k": strings.Repeat("v", scopecursor.MaxMetadataValBytes+1)}),
		"wrong field type":   with("cas_version", "three"),
	} {
		result, next := rig.claim(config, state)
		requireComplete(t, result)
		if next == nil || next.Hold || next.CursorValue == "" {
			t.Errorf("%s: cursor = %+v, want a full collection that re-advances", name, next)
		}
		if !strings.Contains(rig.log.String(), `"cursor_decision":"ignored_invalid"`) {
			t.Errorf("%s: log = %q, want an ignored_invalid decision", name, rig.log.String())
		}
	}
	// A nil value is absent, not invalid.
	result, _ := rig.claim(config, nil)
	requireComplete(t, result)
	result, _ = rig.claim(map[string]any{scopecursor.HostConfigKey: nil, "collector_instance_id": config["collector_instance_id"], "targets": config["targets"]}, nil)
	requireComplete(t, result)
}

func mustAdvance(t *testing.T, rig *cursorRig, config map[string]any) *scopecursor.Update {
	t.Helper()
	_, update := rig.claim(config, nil)
	if update == nil {
		t.Fatal("first claim emitted no cursor")
	}
	return update
}

func TestRoutineParserWarningsStillAdvanceAndShortCircuit(t *testing.T) {
	t.Parallel()
	body := mustRead(t, "document/testdata/cyclonedx_image_subject.json")
	server := newDocServer(t, body, `"v1"`)
	config := testConfig(server.URL)
	rig := newCursorRig(t)

	first, advance := rig.claim(config, nil)
	requireComplete(t, first)
	if advance == nil || advance.Hold || advance.CursorValue != bodyDigest(body) || advance.ETag != `"v1"` {
		t.Fatalf("routine-warning cursor = %+v, want clean advance to body digest", advance)
	}
	second, preserved := rig.claim(config, applyHostCursor(t, nil, advance))
	requireUnchanged(t, second)
	if preserved == nil || preserved.CursorValue != advance.CursorValue {
		t.Fatalf("preserved cursor = %+v, want %+v", preserved, advance)
	}
}

func TestDegradedScanEmitsUnconfirmedSentinel(t *testing.T) {
	t.Parallel()
	t.Run("malformed_sbom", func(t *testing.T) {
		t.Parallel()
		server := newDocServer(t, mustRead(t, "document/testdata/cyclonedx_malformed.json"), `"v1"`)
		requireSentinel(t, newCursorRig(t), testConfig(server.URL))
	})
	t.Run("signature_verification_failed", func(t *testing.T) {
		t.Parallel()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
		stmt := []byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"app","digest":{"sha256":"` + strings.Repeat("a", 64) + `"}}],"predicateType":"https://example.com/pred","predicate":{}}`)
		server := newDocServer(t, stmt, `"v1"`)
		config := map[string]any{
			"collector_instance_id": "sbom-attestation-test",
			"targets": []any{map[string]any{
				"scope_id": "sbom://configured/attestation", "source_type": "configured_source",
				"artifact_kind": "attestation", "document_format": "in_toto",
				"document_url": server.URL + "/att.json", "cosign_public_key_env": "TEST_COSIGN_PUBKEY",
			}},
		}
		rig := newCursorRig(t)
		rig.getenv = func(k string) string {
			if k == "TEST_COSIGN_PUBKEY" {
				return pubPEM
			}
			return ""
		}
		requireSentinel(t, rig, config)
	})
}

func requireSentinel(t *testing.T, rig *cursorRig, config map[string]any) {
	t.Helper()
	result, update := rig.claim(config, nil)
	warned := false
	for _, fact := range result.Facts {
		warned = warned || fact.Kind == document.SBOMWarningFactKind
	}
	if result.State != sdk.ResultComplete || !warned {
		t.Fatalf("result = %s warned=%v, want a complete scan carrying a warning fact", result.State, warned)
	}
	if update == nil || update.Hold || update.CursorValue != UnconfirmedCursorValue ||
		update.ETag != "" || update.Serial != "" || update.WatermarkAt != "" || len(update.Metadata) != 0 {
		t.Fatalf("cursor = %+v, want unconfirmed sentinel with empty etag/metadata and hold=false", update)
	}
	raw, err := scopecursor.MarshalResult(result, update)
	if err != nil || !strings.Contains(string(raw), `"cursor":{"cursor_value":"sbom-attestation-unconfirmed"}`) {
		t.Fatalf("wire = %v, %v, want exact unconfirmed sentinel cursor", string(raw), err)
	}
	if !strings.Contains(rig.log.String(), `"cursor_decision":"held"`) || !strings.Contains(rig.log.String(), `"reason":"unconfirmed_sentinel"`) {
		t.Fatalf("log = %q, want held decision with unconfirmed_sentinel reason", rig.log.String())
	}
}

// TestCleanDegradedCleanCommitsFullAndNeverUnchanged proves the binding
// stale-cursor sentinel invariant: clean(A) -> degraded(B) -> clean(A) MUST
// overwrite the stored cursor with the unconfirmed sentinel during B so that
// returning to A commits A in full instead of emitting ResultUnchanged against
// stale pre-degradation state (and never sends If-None-Match on a stored sentinel).
func TestCleanDegradedCleanCommitsFullAndNeverUnchanged(t *testing.T) {
	t.Parallel()
	cleanA := mustRead(t, goodSBOM)
	degradedB := mustRead(t, "document/testdata/cyclonedx_malformed.json")
	server := newDocServer(t, cleanA, `"v1"`)
	config := testConfig(server.URL)
	rig := newCursorRig(t)

	// Claim 1: clean(A) advances the cursor to A's digest and ETag.
	res1, upd1 := rig.claim(config, nil)
	requireComplete(t, res1)
	if upd1 == nil || upd1.CursorValue != bodyDigest(cleanA) || upd1.ETag != `"v1"` {
		t.Fatalf("claim 1 cursor = %+v, want clean advance for A", upd1)
	}
	stored := applyHostCursor(t, nil, upd1)

	// Claim 2: upstream becomes degraded(B); must emit the unconfirmed sentinel
	// (hold: false, empty etag/metadata) and never copy A's digest into freshness_hint.
	server.set(degradedB, `"v2"`)
	res2, upd2 := rig.claim(config, stored)
	requireComplete(t, res2)
	if upd2 == nil || upd2.Hold || upd2.CursorValue != UnconfirmedCursorValue ||
		upd2.ETag != "" || len(upd2.Metadata) != 0 {
		t.Fatalf("claim 2 cursor = %+v, want unconfirmed sentinel", upd2)
	}
	if res2.Generation.FreshnessHint == res1.Generation.FreshnessHint || res2.Generation.FreshnessHint == upd1.CursorValue {
		t.Fatalf("degraded claim 2 copied stale clean digest into freshness_hint: %q", res2.Generation.FreshnessHint)
	}
	stored = applyHostCursor(t, stored, upd2)

	// Claim 3a: still degraded(B) with stored sentinel; must NOT send If-None-Match
	// and must NOT return ResultUnchanged.
	condBefore := server.ifNoneMatch.Load()
	res3a, upd3a := rig.claim(config, stored)
	requireComplete(t, res3a)
	if server.ifNoneMatch.Load() != condBefore {
		t.Fatalf("stored sentinel triggered conditional GET: ifNoneMatch = %d (was %d)", server.ifNoneMatch.Load(), condBefore)
	}
	if upd3a == nil || upd3a.CursorValue != UnconfirmedCursorValue {
		t.Fatalf("claim 3a cursor = %+v, want unconfirmed sentinel", upd3a)
	}
	if !strings.Contains(rig.log.String(), `"reason":"unconfirmed_cursor"`) {
		t.Fatalf("claim 3a log = %q, want unconfirmed_cursor miss reason", rig.log.String())
	}
	stored = applyHostCursor(t, stored, upd3a)

	// Claim 3b: upstream returns to clean(A) with original ETag "v1"; must NOT
	// send If-None-Match, must NOT emit ResultUnchanged, and MUST commit A in full.
	server.set(cleanA, `"v1"`)
	condBefore = server.ifNoneMatch.Load()
	res3b, upd3b := rig.claim(config, stored)
	requireComplete(t, res3b)
	if server.ifNoneMatch.Load() != condBefore || server.notMod.Load() != 0 {
		t.Fatalf("claim 3b sent conditional GET or got 304: ifNoneMatch=%d notMod=%d", server.ifNoneMatch.Load(), server.notMod.Load())
	}
	if res3b.Generation.FreshnessHint != res1.Generation.FreshnessHint || len(res3b.Facts) != len(res1.Facts) {
		t.Fatalf("claim 3b facts=%d hint=%q, want full A facts=%d hint=%q", len(res3b.Facts), res3b.Generation.FreshnessHint, len(res1.Facts), res1.Generation.FreshnessHint)
	}
	if upd3b == nil || upd3b.Hold || upd3b.CursorValue != bodyDigest(cleanA) || upd3b.ETag != `"v1"` {
		t.Fatalf("claim 3b cursor = %+v, want re-advance to clean A", upd3b)
	}

	// Adversarial stored sentinel carrying matching guard metadata and ETag
	// must still be untrusted and never issue a conditional GET.
	tampered := hostState(t, upd1)
	tampered["cursor_value"] = UnconfirmedCursorValue
	condBefore = server.ifNoneMatch.Load()
	resAdv, _ := rig.claim(config, tampered)
	requireComplete(t, resAdv)
	if server.ifNoneMatch.Load() != condBefore {
		t.Fatalf("tampered sentinel triggered conditional GET")
	}
}

// TestFailuresNeverCarryACursor covers retryable and terminal results, with
// and without a trusted stored cursor.
func TestFailuresNeverCarryACursor(t *testing.T) {
	t.Parallel()
	server := newDocServer(t, mustRead(t, goodSBOM), `"v1"`)
	config := testConfig(server.URL)
	rig := newCursorRig(t)
	state := hostState(t, mustAdvance(t, rig, config))

	for name, test := range map[string]struct {
		status int
		want   sdk.ResultState
	}{
		"upstream 503": {http.StatusServiceUnavailable, sdk.ResultRetryable},
		"upstream 429": {http.StatusTooManyRequests, sdk.ResultRetryable},
		"upstream 404": {http.StatusNotFound, sdk.ResultTerminal},
	} {
		server.status.Store(int32(test.status))
		before := server.all.Load()
		result, update := rig.claim(config, state)
		if result.State != test.want || update != nil {
			t.Errorf("%s: result = %s cursor = %+v, want %s with no cursor", name, result.State, update, test.want)
		}
		if got := server.all.Load() - before; got != 1 {
			t.Errorf("%s: upstream requests = %d, want the probe's failure replayed rather than re-fetched", name, got)
		}
		if result, update = rig.claim(config, nil); result.State != test.want || update != nil {
			t.Errorf("%s without a cursor: result = %s cursor = %+v", name, result.State, update)
		}
	}

	if result, update := rig.claim(map[string]any{"collector_instance_id": "x"}, state); result.State != sdk.ResultTerminal || update != nil {
		t.Errorf("invalid config: result = %s cursor = %+v, want terminal with no cursor", result.State, update)
	}
	unknown := testConfig(server.URL)
	unknown["targets"].([]any)[0].(map[string]any)["scope_id"] = "sbom://configured/other"
	handler := Handler{Now: func() time.Time { return cursorNow }}
	result, update, err := handler.HandleWithCursor(t.Context(), sdk.Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1, Claim: fullClaim("sbom://configured/example"),
		Config: withHostCursor(unknown, state),
	})
	if err != nil || result.State != sdk.ResultRetryable || update != nil {
		t.Errorf("unknown scope: result = %s cursor = %+v err = %v, want retryable with no cursor", result.State, update, err)
	}
}

func withHostCursor(config map[string]any, state any) map[string]any {
	out := map[string]any{scopecursor.HostConfigKey: state}
	for k, v := range config {
		out[k] = v
	}
	return out
}
