// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package document

import "fmt"

// maxCycloneDXNestingDepth caps how deep nested components[] and
// dependencies[] trees are walked. Real SBOMs nest a handful of levels; the
// cap only stops a hostile document from driving unbounded recursion, and
// crossing it is reported as a warning, never silently.
const maxCycloneDXNestingDepth = 64

// flatCycloneDXComponent is one component from anywhere in the nested tree,
// with the positional identifier used when it has no bom-ref.
type flatCycloneDXComponent struct {
	component  cycloneDXComponent
	fallbackID string
}

// flattenCycloneDXComponents walks roots and every components[] subtree in
// pre-order (parent before children, children in document order) and
// reports whether any subtree was cut at maxCycloneDXNestingDepth. Roots keep
// the positional IDs they are given; a nested component's positional ID
// extends its parent's ("component[2].components[0]").
func flattenCycloneDXComponents(roots []cycloneDXComponent, rootIDs []string) ([]flatCycloneDXComponent, bool) {
	out := make([]flatCycloneDXComponent, 0, len(roots))
	truncated := false
	var walk func(comp cycloneDXComponent, id string, depth int)
	walk = func(comp cycloneDXComponent, id string, depth int) {
		out = append(out, flatCycloneDXComponent{component: comp, fallbackID: id})
		if len(comp.Components) == 0 {
			return
		}
		if depth == maxCycloneDXNestingDepth {
			truncated = true
			return
		}
		for j, child := range comp.Components {
			walk(child, fmt.Sprintf("%s.components[%d]", id, j), depth+1)
		}
	}
	for i, root := range roots {
		walk(root, rootIDs[i], 0)
	}
	return out, truncated
}

func cycloneDXDependencyEnvelopes(
	ctx FixtureContext,
	docID string,
	deps []cycloneDXDependency,
	index map[string]componentIndexEntry,
) ([]Envelope, []Envelope) {
	walker := dependencyWalker{
		ctx: ctx, docID: docID, index: index,
		edges: map[[2]string]bool{}, warned: map[string]bool{},
	}
	for _, dep := range deps {
		walker.walk(dep, 0)
	}
	return walker.envelopes, walker.warnings
}

// dependencyWalker emits each resolved edge and each warning once. A nested
// dependencies[] child means the parent depends on the child's ref, and the
// child's own dependsOn/dependencies apply to the child. Dependency cycles
// (A -> B -> A) are plain edges here: the input is a finite JSON tree, so
// the walk terminates, and edge de-duplication keeps a cycle declared from
// both sides from repeating.
type dependencyWalker struct {
	ctx       FixtureContext
	docID     string
	index     map[string]componentIndexEntry
	edges     map[[2]string]bool
	warned    map[string]bool
	envelopes []Envelope
	warnings  []Envelope
}

func (w *dependencyWalker) walk(dep cycloneDXDependency, depth int) {
	fromID, fromOK := lookupComponent(w.index, dep.Ref)
	if !fromOK {
		w.warn("dependency:"+dep.Ref, WarningReasonUnattachedRelationship,
			fmt.Sprintf("cyclonedx dependency ref %q does not resolve to a known component", dep.Ref))
	}
	targets := append([]string(nil), dep.DependsOn...)
	for _, child := range dep.Children {
		targets = append(targets, child.Ref)
	}
	if fromOK {
		for _, target := range targets {
			toID, ok := lookupComponent(w.index, target)
			if !ok {
				w.warn("dependency:"+dep.Ref+"->"+target, WarningReasonUnattachedRelationship,
					fmt.Sprintf("cyclonedx dependency target %q does not resolve to a known component", target))
				continue
			}
			edge := [2]string{fromID, toID}
			if w.edges[edge] {
				continue
			}
			w.edges[edge] = true
			w.envelopes = append(w.envelopes, dependencyFact(w.ctx, w.docID, fromID, toID, "DEPENDS_ON", "cyclonedx.dependency"))
		}
	}
	if len(dep.Children) == 0 {
		return
	}
	if depth == maxCycloneDXNestingDepth {
		w.warn("dependency:"+dep.Ref+":depth", WarningReasonNestingDepthExceeded,
			fmt.Sprintf("cyclonedx dependency tree under %q nests deeper than %d levels; deeper entries ignored", dep.Ref, maxCycloneDXNestingDepth))
		return
	}
	for _, child := range dep.Children {
		w.walk(child, depth+1)
	}
}

func (w *dependencyWalker) warn(key string, reason WarningReason, summary string) {
	if w.warned[key] {
		return
	}
	w.warned[key] = true
	w.warnings = append(w.warnings, warningFact(w.ctx, w.docID, key, reason, summary))
}
