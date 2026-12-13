// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package runtime

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"
)

var freshnessPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// collectForHint collects target once under generationID at observedAt and
// returns the SDK result's freshness hint.
func collectForHint(t *testing.T, target TargetConfig, body []byte, generationID string, observedAt time.Time) string {
	t.Helper()
	source, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "sbom-attestation-test",
		Targets:             []TargetConfig{target},
		Provider:            &recordingProvider{doc: Document{Body: body, ObservedAt: observedAt}},
		Now:                 func() time.Time { return observedAt },
	})
	if err != nil {
		t.Fatalf("NewClaimedSource() error = %v", err)
	}
	claim := testClaim(CollectorKind, "sbom-attestation-test", target.ScopeID, generationID, 7)
	snapshot, ok, err := source.NextClaimed(context.Background(), claim)
	if err != nil || !ok {
		t.Fatalf("NextClaimed() = %v, %v", ok, err)
	}
	result, err := ToSDKResult(claim, snapshot)
	if err != nil {
		t.Fatalf("ToSDKResult() error = %v", err)
	}
	return result.Generation.FreshnessHint
}

// TestFreshnessHintIsDeterministicContentDigest proves the hint depends on
// the emitted content only: a new generation ID, fencing token, or
// observation time leaves it unchanged, and changed content changes it.
func TestFreshnessHintIsDeterministicContentDigest(t *testing.T) {
	t.Parallel()
	target := validConfiguredTarget()
	body := readFixture(t, "../document/testdata/cyclonedx_image_subject.json")
	first := collectForHint(t, target, body, "gen-1", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if !freshnessPattern.MatchString(first) {
		t.Fatalf("FreshnessHint = %q, want sha256:<hex>", first)
	}
	second := collectForHint(t, target, body, "gen-2", time.Date(2026, 3, 9, 4, 5, 6, 0, time.UTC))
	if first != second {
		t.Fatalf("FreshnessHint changed with only generation/time: %q vs %q", first, second)
	}
	changed := []byte(strings.Replace(string(body), `"version": "1.2.3"`, `"version": "1.2.4"`, 1))
	if string(changed) == string(body) {
		t.Fatal("fixture edit did not apply; adjust the replaced text")
	}
	third := collectForHint(t, target, changed, "gen-3", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if third == first {
		t.Fatal("FreshnessHint did not change when the document content changed")
	}
}

func TestFreshnessHintEmptyForNoFacts(t *testing.T) {
	t.Parallel()
	if got := freshnessHint(nil); got != "" {
		t.Fatalf("freshnessHint(nil) = %q, want empty", got)
	}
}

// TestTargetValidateRejectsMixedAuth proves Basic and Bearer credentials
// are mutually exclusive and a half Basic pair fails closed instead of the
// bearer silently overriding Basic on the wire.
func TestTargetValidateRejectsMixedAuth(t *testing.T) {
	t.Parallel()
	cases := map[string]func(*TargetConfig){
		"basic and bearer": func(c *TargetConfig) { c.Username, c.Password, c.BearerToken = "u", "p", "t" },
		"password+bearer":  func(c *TargetConfig) { c.Password, c.BearerToken = "p", "t" },
		"username only":    func(c *TargetConfig) { c.Username = "u" },
		"password only":    func(c *TargetConfig) { c.Password = "p" },
	}
	for name, edit := range cases {
		target := validConfiguredTarget()
		edit(&target)
		if _, err := target.validate(); err == nil {
			t.Fatalf("%s: validate() error = nil, want auth rejection", name)
		}
	}
	ok := validConfiguredTarget()
	ok.Username, ok.Password = "u", "p"
	if _, err := ok.validate(); err != nil {
		t.Fatalf("validate(basic pair) error = %v", err)
	}
}
