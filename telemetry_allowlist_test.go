// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
	"go.opentelemetry.io/otel/trace"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/document"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime"
)

func TestClosedSetAllowlistsRejectHighCardinalityAndSecrets(t *testing.T) {
	t.Parallel()

	hostile := []string{
		"org/repo-name",
		"sha256:" + strings.Repeat("a", 64),
		"https://user:SECRET_TOKEN@registry.example.com/v2/app",
		"/etc/secrets/cosign.pub",
		"ghp_12345678901234567890",
	}

	for _, raw := range hostile {
		if got := sanitizeOutcome(raw); got != "error" {
			t.Errorf("sanitizeOutcome(%q) = %q, want error", raw, got)
		}
		if got := sanitizeFailureClass(raw); got != "other" {
			t.Errorf("sanitizeFailureClass(%q) = %q, want other", raw, got)
		}
		if got := sanitizeFactKind(raw); got != "other" {
			t.Errorf("sanitizeFactKind(%q) = %q, want other", raw, got)
		}
		if got := sanitizeWarningReason(raw); got != "other" {
			t.Errorf("sanitizeWarningReason(%q) = %q, want other", raw, got)
		}
		if got := sanitizeSourceType(runtime.SourceType(raw)); got != "other" {
			t.Errorf("sanitizeSourceType(%q) = %q, want other", raw, got)
		}
		if got := sanitizeDocumentFormat(runtime.DocumentFormat(raw)); got != "other" {
			t.Errorf("sanitizeDocumentFormat(%q) = %q, want other", raw, got)
		}
		if got := sanitizeFetchOperation(raw); got != "fetch" {
			t.Errorf("sanitizeFetchOperation(%q) = %q, want fetch", raw, got)
		}
		if got := sanitizeFetchResult(raw); got != "error" {
			t.Errorf("sanitizeFetchResult(%q) = %q, want error", raw, got)
		}
		if got := sanitizeCursorDecision(scopecursor.Decision(raw)); got != "other" {
			t.Errorf("sanitizeCursorDecision(%q) = %q, want other", raw, got)
		}
		if got := sanitizeCursorReason(raw); got != "other" {
			t.Errorf("sanitizeCursorReason(%q) = %q, want other", raw, got)
		}
	}

	for _, v := range []string{"complete", "unchanged", "retryable", "terminal", "error"} {
		if got := sanitizeOutcome(v); got != v {
			t.Errorf("sanitizeOutcome(%q) = %q", v, got)
		}
	}
	for _, v := range []string{
		FailureInvalidConfig, FailureUnknownScope, FailureReferrerNotFound,
		FailureAmbiguousReferrer, FailureIntegrity, ErrorClassRateLimited,
		ErrorClassRetryable, ErrorClassNonRetryable, FailureForeignCollectorKind,
	} {
		if got := sanitizeFailureClass(v); got != v {
			t.Errorf("sanitizeFailureClass(%q) = %q", v, got)
		}
	}
	if sanitizeFailureClass("") != "none" || sanitizeCursorReason("") != "none" {
		t.Fatal("empty failure_class/cursor_reason must map to none")
	}
	for _, kind := range document.SBOMAttestationFactKinds() {
		if got := sanitizeFactKind(kind); got != kind {
			t.Errorf("sanitizeFactKind(%q) = %q", kind, got)
		}
	}
	for _, reason := range []string{
		string(document.WarningReasonMissingSubject),
		string(document.WarningReasonAmbiguousSubject),
		string(document.WarningReasonDuplicateComponent),
		string(document.WarningReasonUnsupportedField),
		string(document.WarningReasonComponentMissingIdentity),
		string(document.WarningReasonUnattachedRelationship),
		string(document.WarningReasonNestingDepthExceeded),
		string(document.WarningReasonMalformedDocument),
		"malformed_slsa_predicate",
		"signature_verification_failed",
	} {
		if got := sanitizeWarningReason(reason); got != reason {
			t.Errorf("sanitizeWarningReason(%q) = %q", reason, got)
		}
	}
	for _, st := range []runtime.SourceType{runtime.SourceTypeConfigured, runtime.SourceTypeOCIReferrer} {
		if got := sanitizeSourceType(st); got != string(st) {
			t.Errorf("sanitizeSourceType(%q) = %q", st, got)
		}
	}
	for _, df := range []runtime.DocumentFormat{runtime.DocumentFormatCycloneDX, runtime.DocumentFormatSPDX, runtime.DocumentFormatInToto} {
		if got := sanitizeDocumentFormat(df); got != string(df) {
			t.Errorf("sanitizeDocumentFormat(%q) = %q", df, got)
		}
	}
	for _, op := range []string{"fetch", "probe"} {
		if got := sanitizeFetchOperation(op); got != op {
			t.Errorf("sanitizeFetchOperation(%q) = %q", op, got)
		}
	}
	for _, res := range []string{"success", "not_modified", "rate_limited", "error"} {
		if got := sanitizeFetchResult(res); got != res {
			t.Errorf("sanitizeFetchResult(%q) = %q", res, got)
		}
	}
	for _, dec := range []scopecursor.Decision{
		scopecursor.DecisionMiss, scopecursor.DecisionUnchanged, scopecursor.DecisionAdvanced,
		scopecursor.DecisionHeld, scopecursor.DecisionIgnoredInvalid, scopecursor.DecisionBackstopForced,
	} {
		if got := sanitizeCursorDecision(dec); got != string(dec) {
			t.Errorf("sanitizeCursorDecision(%q) = %q", dec, got)
		}
	}
	for _, reason := range []string{
		scopecursor.InvalidReasonNotObject, scopecursor.InvalidReasonDecodeFailed,
		scopecursor.InvalidReasonBoundsExceeded, scopecursor.InvalidReasonInvalidTime,
		scopecursor.InvalidReasonInvalidMetadata, "unconfirmed_sentinel",
		"unconfirmed_cursor", "guard_mismatch", "no_cursor_value",
	} {
		if got := sanitizeCursorReason(reason); got != reason {
			t.Errorf("sanitizeCursorReason(%q) = %q", reason, got)
		}
	}
	if elapsedDuration(cursorNow.Add(time.Second), cursorNow) != 0 {
		t.Fatal("negative elapsedDuration must clamp to 0")
	}
	if trace.SpanFromContext(context.Background()).SpanContext().IsValid() {
		t.Fatal("background context should not have valid span context")
	}
}
