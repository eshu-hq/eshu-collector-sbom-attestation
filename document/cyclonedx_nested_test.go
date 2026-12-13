// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package document

import (
	"sort"
	"strings"
	"testing"
	"time"
)

func nestedEnvelopes(t *testing.T) []Envelope {
	t.Helper()
	envelopes, err := CycloneDXFixtureEnvelopes(readFixture(t, "testdata/cyclonedx_nested.json"), FixtureContext{
		ScopeID:             "sbom://nested",
		GenerationID:        "gen-1",
		CollectorInstanceID: "fixture-nested",
		ObservedAt:          time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		SourceRecordID:      "nested-record",
	})
	if err != nil {
		t.Fatalf("CycloneDXFixtureEnvelopes() error = %v", err)
	}
	return envelopes
}

// TestCycloneDXNestedComponentsAreProjected proves sub-components under
// metadata.component.components[] and components[].components[] (at any
// depth) become component facts instead of being dropped.
func TestCycloneDXNestedComponentsAreProjected(t *testing.T) {
	t.Parallel()
	byKind := envelopesByKind(nestedEnvelopes(t))
	var refs []string
	for _, comp := range byKind[SBOMComponentFactKind] {
		refs = append(refs, comp.Payload["bom_ref"].(string))
	}
	sort.Strings(refs)
	want := []string{"app", "app-bin", "pkg-a", "pkg-a-deep", "pkg-a-inner", "pkg-b"}
	if strings.Join(refs, ",") != strings.Join(want, ",") {
		t.Fatalf("component bom-refs = %v, want %v", refs, want)
	}
	doc := byKind[SBOMDocumentFactKind][0]
	if got := doc.Payload["component_count"]; got != len(want) {
		t.Fatalf("component_count = %v, want %d", got, len(want))
	}
}

// TestCycloneDXNestedDependenciesKeepTransitiveEdges proves
// dependencies[].dependencies[] children contribute both the parent->child
// edge and the child's own dependsOn edges, that a dependency cycle
// (pkg-a-inner -> app) is emitted once without looping, and that a repeated
// edge (pkg-a -> pkg-a-inner, declared twice) is not duplicated.
func TestCycloneDXNestedDependenciesKeepTransitiveEdges(t *testing.T) {
	t.Parallel()
	envelopes := nestedEnvelopes(t)
	byKind := envelopesByKind(envelopes)
	refByID := map[string]string{}
	for _, comp := range byKind[SBOMComponentFactKind] {
		refByID[comp.Payload["component_id"].(string)] = comp.Payload["bom_ref"].(string)
	}
	var edges []string
	for _, dep := range byKind[SBOMDependencyRelationshipFactKind] {
		edges = append(edges, refByID[dep.Payload["from_component_id"].(string)]+"->"+refByID[dep.Payload["to_component_id"].(string)])
	}
	sort.Strings(edges)
	want := []string{
		"app->pkg-a", "app->pkg-b", "pkg-a->pkg-a-inner", "pkg-a-inner->app", "pkg-a-inner->pkg-a-deep",
	}
	if strings.Join(edges, ",") != strings.Join(want, ",") {
		t.Fatalf("edges = %v, want %v", edges, want)
	}
	seen := map[string]bool{}
	for _, dep := range byKind[SBOMDependencyRelationshipFactKind] {
		if seen[dep.StableFactKey] {
			t.Fatalf("duplicate dependency stable key %s", dep.StableFactKey)
		}
		seen[dep.StableFactKey] = true
	}
	doc := byKind[SBOMDocumentFactKind][0]
	if got := doc.Payload["dependency_count"]; got != len(want) {
		t.Fatalf("dependency_count = %v, want %d", got, len(want))
	}
}

// TestCycloneDXNestingDepthIsBounded proves a pathologically deep component
// tree stops at the depth cap with a warning instead of recursing without
// bound.
func TestCycloneDXNestingDepthIsBounded(t *testing.T) {
	t.Parallel()
	root := cycloneDXComponent{Name: "root", Version: "0"}
	current := &root
	for i := 0; i < maxCycloneDXNestingDepth+5; i++ {
		current.Components = []cycloneDXComponent{{Name: "n", Version: strings.Repeat("1", i+1)}}
		current = &current.Components[0]
	}
	flat, truncated := flattenCycloneDXComponents([]cycloneDXComponent{root}, []string{"component[0]"})
	if !truncated {
		t.Fatal("flattenCycloneDXComponents() truncated = false past the depth cap")
	}
	if len(flat) != maxCycloneDXNestingDepth+1 {
		t.Fatalf("flattened = %d, want %d", len(flat), maxCycloneDXNestingDepth+1)
	}
}

// TestCycloneDXDeepDocumentWarnsInsteadOfDropping proves both depth caps
// surface as nesting_depth_exceeded warnings on a parsed document.
func TestCycloneDXDeepDocumentWarnsInsteadOfDropping(t *testing.T) {
	t.Parallel()
	depth := maxCycloneDXNestingDepth + 3
	components := strings.Repeat(`{"type":"library","name":"n","version":"1","components":[`, depth) + `{"name":"leaf","version":"1"}` + strings.Repeat(`]}`, depth)
	deps := strings.Repeat(`{"ref":"x","dependencies":[`, depth) + `{"ref":"x"}` + strings.Repeat(`]}`, depth)
	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[` + components + `],"dependencies":[` + deps + `]}`)
	envelopes, err := CycloneDXFixtureEnvelopes(raw, FixtureContext{
		ScopeID: "sbom://deep", GenerationID: "gen-1", CollectorInstanceID: "fixture-deep",
		ObservedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), SourceRecordID: "deep",
	})
	if err != nil {
		t.Fatalf("CycloneDXFixtureEnvelopes() error = %v", err)
	}
	depthWarnings := map[string]bool{}
	for _, warning := range envelopesByKind(envelopes)[SBOMWarningFactKind] {
		if warning.Payload["reason"] == string(WarningReasonNestingDepthExceeded) {
			depthWarnings[warning.StableFactKey] = true
		}
	}
	if len(depthWarnings) != 2 {
		t.Fatalf("nesting_depth_exceeded warnings = %d, want 2 (components and dependencies)", len(depthWarnings))
	}
}
