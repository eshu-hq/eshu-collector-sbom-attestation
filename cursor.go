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
	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/document"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/sigverify"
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
	// UnconfirmedCursorValue is the non-hold sentinel cursor_value emitted on
	// committed partial or degraded claims (or when no digest/guard can be
	// computed). Overwriting the host cursor with this sentinel and empty
	// etag/metadata clears any prior clean cursor so a later clean claim
	// never short-circuits against stale pre-degradation state.
	UnconfirmedCursorValue = "sbom-attestation-unconfirmed"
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
	tel       *collectorTelemetry
	now       func() time.Time
}

func (r *indexRecorder) FetchDocument(ctx context.Context, target runtime.TargetConfig) (runtime.Document, error) {
	if r.replayErr != nil {
		return runtime.Document{}, r.replayErr
	}
	var doc runtime.Document
	if r.preloaded != nil {
		doc = *r.preloaded
	} else {
		started := r.clockNow()
		if r.tel != nil {
			fetchCtx, s := r.tel.startFetchSpan(ctx, "fetch", target)
			fetched, err := r.inner.FetchDocument(fetchCtx, target)
			dur := elapsedDuration(started, r.clockNow())
			if err != nil {
				class, _, _ := failureClass(err)
				boundedClass := sanitizeFailureClass(class)
				resLabel := sanitizeFetchResult(requestResult(err))
				r.tel.recordFetch(fetchCtx, "fetch", target, resLabel, dur, -1)
				s.SetAttributes(
					attribute.String("eshu.fetch.result", resLabel),
					attribute.String("eshu.failure_class", boundedClass),
				)
				s.SetStatus(codes.Error, boundedClass)
				s.End()
				return runtime.Document{}, err
			}
			r.tel.recordFetch(fetchCtx, "fetch", target, "success", dur, len(fetched.Body))
			s.SetAttributes(
				attribute.String("eshu.fetch.result", "success"),
				attribute.Int("eshu.document.bytes", len(fetched.Body)),
			)
			s.SetStatus(codes.Ok, "")
			s.End()
			doc = fetched
		} else {
			fetched, err := r.inner.FetchDocument(ctx, target)
			if err != nil {
				return runtime.Document{}, err
			}
			doc = fetched
		}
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

func (r *indexRecorder) clockNow() time.Time {
	if r.now != nil {
		return r.now().UTC()
	}
	return time.Now().UTC()
}

// unconfirmedCursor returns the non-hold sentinel cursor update that clears
// any prior clean cursor, etag, and guard metadata on committed partial or
// degraded results.
func unconfirmedCursor() *scopecursor.Update {
	return &scopecursor.Update{CursorValue: UnconfirmedCursorValue}
}

// cursorUpdateFor maps a finished result onto the cursor the host should
// store. It is pure so every result state is testable without a claim:
//
//   - complete and clean (including deterministic parser-only sbom.warning
//     facts on a valid parsed document) advances to the observed digest, with
//     the guards;
//   - partial, or degraded complete (malformed document/predicate, failed
//     signature verification, unrecognized warning reason, warning/failure/
//     partial status rows, or missing digest/guard), emits the unconfirmed
//     sentinel (hold: false, empty etag/serial/watermark_at/metadata) so the
//     host clears any prior clean cursor instead of holding a stale one;
//   - retryable, terminal, and unchanged carry no cursor here (unchanged
//     preserves the stored one in [cursorRun.unchanged]).
func cursorUpdateFor(result sdk.Result, obs observation, fingerprint string, now time.Time) *scopecursor.Update {
	switch result.State {
	case sdk.ResultPartial:
		return unconfirmedCursor()
	case sdk.ResultComplete:
	default:
		return nil
	}
	if degraded(result) {
		return unconfirmedCursor()
	}
	if strings.TrimSpace(obs.digest) == "" || strings.TrimSpace(fingerprint) == "" {
		return unconfirmedCursor()
	}
	update := &scopecursor.Update{
		CursorValue: obs.digest,
		ETag:        obs.etag,
		Metadata:    scopecursor.NewMetadata(fingerprint, DigestVersion, now, nil),
	}
	if scopecursor.ValidateUpdate(update) != nil {
		update.ETag = ""
		if scopecursor.ValidateUpdate(update) != nil {
			return unconfirmedCursor()
		}
	}
	return update
}

// degraded reports a committed result whose baseline cannot be trusted: any
// warning, failure, or partial status row; any failed signature verification
// fact; any sbom.warning fact outside the closed set of deterministic parser
// observations on a valid parsed SBOM; or any status WarningCount that exceeds
// the routine deterministic parser warnings accounted for in result.Facts.
func degraded(result sdk.Result) bool {
	routineWarnings := 0
	for _, fact := range result.Facts {
		if fact.Kind == document.SBOMWarningFactKind {
			if !isRoutineParserWarning(fact) {
				return true
			}
			routineWarnings++
		}
		if fact.Kind == document.AttestationSignatureVerificationFactKind && isFailedVerificationFact(fact) {
			return true
		}
	}
	for _, status := range result.Statuses {
		if status.Class == sdk.StatusWarning ||
			status.Class == sdk.StatusFailure ||
			status.Partial ||
			status.WarningCount > routineWarnings {
			return true
		}
	}
	return false
}

// isRoutineParserWarning reports whether an sbom.warning fact carries a
// closed, deterministic parser observation of a valid parsed SBOM covered by
// the body hash or referrer index digest. Malformed documents, malformed SLSA
// predicates, signature verification failures, and any missing or unknown
// reason fail closed as degraded.
func isRoutineParserWarning(fact sdk.Fact) bool {
	if fact.Payload == nil {
		return false
	}
	reason, _ := fact.Payload["reason"].(string)
	switch document.WarningReason(strings.TrimSpace(reason)) {
	case document.WarningReasonMissingSubject,
		document.WarningReasonAmbiguousSubject,
		document.WarningReasonDuplicateComponent,
		document.WarningReasonUnsupportedField,
		document.WarningReasonComponentMissingIdentity,
		document.WarningReasonUnattachedRelationship,
		document.WarningReasonNestingDepthExceeded:
		return true
	default:
		return false
	}
}

func isFailedVerificationFact(fact sdk.Fact) bool {
	if fact.Payload == nil {
		return false
	}
	for _, key := range []string{"verification_status", "verification_result"} {
		if value, _ := fact.Payload[key].(string); strings.TrimSpace(value) == string(sigverify.StatusFailed) {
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
	tel         *collectorTelemetry
	now         func() time.Time
}

// newCursorRun decides whether the stored cursor may short-circuit this
// claim. trusted needs a non-sentinel cursor, matching guards, and a backstop
// not yet due.
func (h Handler) newCursorRun(
	ctx context.Context,
	tel *collectorTelemetry,
	settings Settings,
	claim sdk.Claim,
	state scopecursor.State,
	found bool,
	invalid string,
) *cursorRun {
	base := h.Provider
	if base == nil {
		base = HTTPProvider{Now: h.Now, Getenv: h.getenv}
	}
	run := &cursorRun{
		state: state,
		base:  base,
		rec:   &indexRecorder{inner: base, tel: tel, now: h.now},
		tel:   tel,
		now:   h.now,
	}
	target, ok := settings.target(claim.Scope.ID)
	if !ok || !claimGuardable(settings, claim) {
		return run
	}
	run.target = target
	run.fingerprint = configFingerprint(settings.Source.CollectorInstanceID, target)
	now := h.now()
	switch {
	case invalid != "":
		// Already logged as ignored_invalid by HandleWithCursor.
	case !found:
		tel.recordCursorDecision(ctx, scopecursor.DecisionMiss, "")
	case strings.TrimSpace(state.CursorValue) == UnconfirmedCursorValue:
		tel.recordCursorDecision(ctx, scopecursor.DecisionMiss, "unconfirmed_cursor")
	case !scopecursor.GuardMatch(state, run.fingerprint, DigestVersion):
		tel.recordCursorDecision(ctx, scopecursor.DecisionMiss, "guard_mismatch")
	case scopecursor.BackstopDue(state, now, BackstopAge):
		tel.recordCursorDecision(ctx, scopecursor.DecisionBackstopForced, "")
	case strings.TrimSpace(state.CursorValue) == "":
		tel.recordCursorDecision(ctx, scopecursor.DecisionMiss, "no_cursor_value")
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
	if !r.trusted || strings.TrimSpace(r.state.CursorValue) == UnconfirmedCursorValue {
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
	started := r.clockNow()
	probeCtx := ctx
	var probeSpan trace.Span
	if r.tel != nil {
		probeCtx, probeSpan = r.tel.startFetchSpan(ctx, "probe", r.target)
	}
	probe, err := prober.ProbeIndex(probeCtx, r.target, ifNoneMatch)
	dur := elapsedDuration(started, r.clockNow())
	if err != nil {
		if r.tel != nil {
			class, _, _ := failureClass(err)
			boundedClass := sanitizeFailureClass(class)
			resLabel := sanitizeFetchResult(requestResult(err))
			r.tel.recordFetch(probeCtx, "probe", r.target, resLabel, dur, -1)
			probeSpan.SetAttributes(
				attribute.String("eshu.fetch.result", resLabel),
				attribute.String("eshu.failure_class", boundedClass),
			)
			probeSpan.SetStatus(codes.Error, boundedClass)
			probeSpan.End()
		}
		r.rec.replayErr = err
		return runtime.IndexProbe{}, false
	}
	if r.tel != nil {
		resLabel := "success"
		bodyBytes := -1
		if probe.NotModified {
			resLabel = "not_modified"
		} else if probe.Document != nil {
			bodyBytes = len(probe.Document.Body)
		}
		r.tel.recordFetch(probeCtx, "probe", r.target, resLabel, dur, bodyBytes)
		probeSpan.SetAttributes(attribute.String("eshu.fetch.result", resLabel))
		if bodyBytes >= 0 {
			probeSpan.SetAttributes(attribute.Int("eshu.document.bytes", bodyBytes))
		}
		probeSpan.SetStatus(codes.Ok, "")
		probeSpan.End()
	}
	if (probe.NotModified && ifNoneMatch != "") || (probe.Digest != "" && probe.Digest == r.state.CursorValue) {
		return probe, true
	}
	r.rec.preloaded = probe.Document
	return probe, false
}

func (r *cursorRun) clockNow() time.Time {
	if r.now != nil {
		return r.now().UTC()
	}
	return time.Now().UTC()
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
