// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"maps"
	"strconv"
	"strings"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/document"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/internal/scopecursor"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime"
)

const (
	// DigestVersion names the cursor digest scheme: the config fingerprint
	// fields and the index digest layouts. Bump it whenever either changes
	// or whenever a parser change alters facts for an unchanged document, so
	// stored cursors stop matching and the next claim collects in full.
	DigestVersion = "sbom-cursor-v1"
	// BackstopAge is the longest a stored cursor may suppress a full
	// collection. Signature verification depends on the clock (certificate
	// windows) and on trust material the cursor cannot see.
	BackstopAge = 24 * time.Hour
)

// observation is what a claim saw upstream: the freshness digest of the
// document it collected and the validator that goes with it.
type observation struct {
	digest string
	etag   string
}

// indexRecorder decorates the real provider for one claim. It records the
// freshness digest of the document the claim actually collected, and replays
// what an earlier probe already downloaded or failed with, so a claim never
// reads upstream twice for the same answer.
type indexRecorder struct {
	inner     runtime.DocumentProvider
	preloaded *runtime.Document
	replayErr error
	obs       observation
}

func (r *indexRecorder) FetchDocument(ctx context.Context, target runtime.TargetConfig) (runtime.Document, error) {
	if r.replayErr != nil {
		return runtime.Document{}, r.replayErr
	}
	var doc runtime.Document
	if r.preloaded != nil {
		doc = *r.preloaded
	} else {
		fetched, err := r.inner.FetchDocument(ctx, target)
		if err != nil {
			return runtime.Document{}, err
		}
		doc = fetched
	}
	digest := strings.TrimSpace(doc.IndexDigest)
	if digest == "" && len(doc.Body) > 0 {
		// A provider with no index of its own (a stub, a fixture) is still
		// compared by the document it returned.
		digest = contentDigest(doc.Body)
	}
	r.obs = observation{digest: digest, etag: usableETag(doc.ETag)}
	return doc, nil
}

// cursorUpdateFor maps a finished result onto the cursor the host should
// store. It is pure so every result state is testable without a claim:
//
//   - complete and clean advances to the observed digest, with the guards;
//   - partial, or complete with warnings, holds, because a degraded scan
//     must never become the baseline a later claim short-circuits against;
//   - retryable, terminal, and unchanged carry no cursor here (unchanged
//     preserves the stored one in [cursorRun.unchanged]).
//
// A cursor that cannot be built or validated is dropped, never emitted: the
// host would refuse the whole result over it.
func cursorUpdateFor(result sdk.Result, obs observation, fingerprint string, now time.Time) *scopecursor.Update {
	switch result.State {
	case sdk.ResultPartial:
		return scopecursor.Hold()
	case sdk.ResultComplete:
	default:
		return nil
	}
	if degraded(result) {
		return scopecursor.Hold()
	}
	if obs.digest == "" || fingerprint == "" {
		return nil
	}
	update := &scopecursor.Update{
		CursorValue: obs.digest,
		ETag:        obs.etag,
		Metadata:    scopecursor.NewMetadata(fingerprint, DigestVersion, now, nil),
	}
	if scopecursor.ValidateUpdate(update) != nil {
		update.ETag = ""
		if scopecursor.ValidateUpdate(update) != nil {
			return nil
		}
	}
	return update
}

// degraded reports a result that completed with warnings: a parse or
// verification warning fact, or any warning or partial status row.
func degraded(result sdk.Result) bool {
	for _, fact := range result.Facts {
		if fact.Kind == document.SBOMWarningFactKind {
			return true
		}
	}
	for _, status := range result.Statuses {
		if status.Class == sdk.StatusWarning || status.Partial || status.WarningCount > 0 {
			return true
		}
	}
	return false
}

// cursorRun is the per-claim cursor state. A zero fingerprint means the claim
// cannot be guarded (no matching target, or a claim the source would refuse)
// and the cursor machinery stays out of the way.
type cursorRun struct {
	fingerprint string
	state       scopecursor.State
	trusted     bool
	target      runtime.TargetConfig
	base        runtime.DocumentProvider
	rec         *indexRecorder
}

// newCursorRun decides whether the stored cursor may short-circuit this
// claim. trusted needs a cursor, matching guards, and a backstop not yet due.
func (h Handler) newCursorRun(settings Settings, claim sdk.Claim, state scopecursor.State, found bool) *cursorRun {
	base := h.Provider
	if base == nil {
		base = HTTPProvider{Now: h.Now, Getenv: h.getenv}
	}
	run := &cursorRun{state: state, base: base, rec: &indexRecorder{inner: base}}
	target, ok := settings.target(claim.Scope.ID)
	if !ok || !claimGuardable(settings, claim) {
		return run
	}
	run.target = target
	run.fingerprint = configFingerprint(settings.Source.CollectorInstanceID, target)
	now := h.now()
	switch {
	case !found:
		scopecursor.LogDecision(h.Log, scopecursor.DecisionMiss, "")
	case !scopecursor.GuardMatch(state, run.fingerprint, DigestVersion):
		scopecursor.LogDecision(h.Log, scopecursor.DecisionMiss, "guard_mismatch")
	case scopecursor.BackstopDue(state, now, BackstopAge):
		scopecursor.LogDecision(h.Log, scopecursor.DecisionBackstopForced, "")
	case strings.TrimSpace(state.CursorValue) == "":
		scopecursor.LogDecision(h.Log, scopecursor.DecisionMiss, "no_cursor_value")
	default:
		run.trusted = true
	}
	return run
}

// claimGuardable mirrors the claim checks ClaimedSource.NextClaimed makes
// before it touches the provider. The unchanged short-circuit skips
// NextClaimed, so a claim it would refuse must not reach it.
func claimGuardable(settings Settings, claim sdk.Claim) bool {
	if strings.TrimSpace(claim.InstanceID) != settings.Source.CollectorInstanceID {
		return false
	}
	if claim.SourceSystem != runtime.CollectorKind || strings.TrimSpace(claim.GenerationID) == "" {
		return false
	}
	if raw := strings.TrimSpace(string(claim.FencingToken)); raw != "" {
		if _, err := strconv.ParseInt(raw, 10, 64); err != nil {
			return false
		}
	}
	return true
}

func (s Settings) target(scopeID string) (runtime.TargetConfig, bool) {
	scopeID = strings.TrimSpace(scopeID)
	for _, target := range s.Source.Targets {
		if strings.TrimSpace(target.ScopeID) == scopeID {
			return target, true
		}
	}
	return runtime.TargetConfig{}, false
}

// probe asks the provider whether the target still matches the stored
// cursor. It reports true only for a trusted cursor whose digest (or
// not-modified answer) still holds. Otherwise the claim collects in full,
// reusing whatever the probe already downloaded or failed with.
func (r *cursorRun) probe(ctx context.Context) (runtime.IndexProbe, bool) {
	if !r.trusted {
		return runtime.IndexProbe{}, false
	}
	prober, ok := r.base.(runtime.IndexProber)
	if !ok {
		return runtime.IndexProbe{}, false
	}
	ifNoneMatch := ""
	if r.target.SourceType == runtime.SourceTypeConfigured {
		ifNoneMatch = r.state.ETag
	}
	probe, err := prober.ProbeIndex(ctx, r.target, ifNoneMatch)
	if err != nil {
		r.rec.replayErr = err
		return runtime.IndexProbe{}, false
	}
	if (probe.NotModified && ifNoneMatch != "") || (probe.Digest != "" && probe.Digest == r.state.CursorValue) {
		return probe, true
	}
	r.rec.preloaded = probe.Document
	return probe, false
}

// unchanged builds the result and the preserved cursor for a claim whose
// target still matches the stored cursor. The stored metadata, full_at
// included, is carried forward verbatim: refreshing full_at here would keep
// the backstop from ever firing.
func (r *cursorRun) unchanged(claim sdk.Claim, probe runtime.IndexProbe, now time.Time, latencyMS int) (sdk.Result, *scopecursor.Update) {
	result := sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		State:           sdk.ResultUnchanged,
		Claim:           claim,
		Generation:      sdk.Generation{ID: claim.GenerationID, ObservedAt: now.UTC()},
		Statuses:        []sdk.Status{{Class: sdk.StatusProgress, FactCount: 0, SourceLatencyMS: latencyMS}},
	}
	etag := usableETag(probe.ETag)
	if etag == "" && probe.NotModified {
		etag = r.state.ETag
	}
	update := &scopecursor.Update{
		CursorValue: r.state.CursorValue,
		ETag:        etag,
		Metadata:    maps.Clone(r.state.Metadata),
	}
	if scopecursor.ValidateUpdate(update) != nil {
		return result, nil
	}
	return result, update
}
