// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package ociref

import (
	"context"
	"strings"
	"testing"
)

func TestIndexIgnoresReferrerOrderAndNeverReadsContent(t *testing.T) {
	t.Parallel()
	reg := newFakeRegistry(t)
	sbom := reg.push(testSubject, cdxType, cdxType, sbomBody, nil)
	att := reg.push(testSubject, inTotoType, inTotoType, attestationBody, nil)

	reg.setReferrers(testSubject, reg.index(sbom, att))
	first, err := reg.client().Index(context.Background(), reg.request(cdxType))
	if err != nil {
		t.Fatalf("Index() error = %v", err)
	}
	reg.setReferrers(testSubject, reg.index(att), reg.index(sbom)) // reordered across pages
	second, err := reg.client().Index(context.Background(), reg.request(cdxType))
	if err != nil {
		t.Fatalf("Index() error = %v", err)
	}
	if first == "" || !strings.HasPrefix(first, "sha256:") {
		t.Fatalf("Index() = %q, want a sha256 digest", first)
	}
	if first != second {
		t.Fatalf("Index() changed with listing order: %q != %q", first, second)
	}
	if !reg.sawPath("/referrers/") || reg.sawPath("/blobs/") || reg.sawPath("/manifests/") {
		t.Fatalf("Index() must list referrers and read no content, paths = %v", reg.paths)
	}
}

// TestIndexChangesWhenAnyReferrerIsAttached pins the freshness rule: the
// subject digest alone is not a freshness signal, because SBOMs and
// attestations are attached to an unchanged image later.
func TestIndexChangesWhenAnyReferrerIsAttached(t *testing.T) {
	t.Parallel()
	reg := newFakeRegistry(t)
	sbom := reg.push(testSubject, cdxType, cdxType, sbomBody, nil)
	reg.setReferrers(testSubject, reg.index(sbom))
	before, err := reg.client().Index(context.Background(), reg.request(cdxType))
	if err != nil {
		t.Fatalf("Index() error = %v", err)
	}

	att := reg.push(testSubject, inTotoType, inTotoType, attestationBody, nil)
	reg.setReferrers(testSubject, reg.index(sbom, att))
	after, err := reg.client().Index(context.Background(), reg.request(cdxType))
	if err != nil {
		t.Fatalf("Index() error = %v", err)
	}
	if before == after {
		t.Fatal("Index() did not change when a referrer was attached to the same subject")
	}
}

func TestIndexChangesWithDescriptorFields(t *testing.T) {
	t.Parallel()
	reg := newFakeRegistry(t)
	base := reg.push(testSubject, cdxType, cdxType, sbomBody, nil)
	digestFor := func(d Descriptor) string {
		t.Helper()
		reg.setReferrers(testSubject, reg.index(d))
		got, err := reg.client().Index(context.Background(), reg.request(cdxType))
		if err != nil {
			t.Fatalf("Index() error = %v", err)
		}
		return got
	}
	want := digestFor(base)
	for name, mutate := range map[string]func(Descriptor) Descriptor{
		"media type":    func(d Descriptor) Descriptor { d.MediaType += "+x"; return d },
		"artifact type": func(d Descriptor) Descriptor { d.ArtifactType = inTotoType; return d },
		"size":          func(d Descriptor) Descriptor { d.Size++; return d },
		"created": func(d Descriptor) Descriptor {
			d.Annotations = map[string]string{annotationCreated: "2026-01-01T00:00:00Z"}
			return d
		},
		"digest": func(d Descriptor) Descriptor { d.Digest = "sha256:" + strings.Repeat("a", 64); return d },
	} {
		if got := digestFor(mutate(base)); got == want {
			t.Errorf("Index() did not change when the descriptor %s changed", name)
		}
	}
}

func TestIndexIsBoundToTheSubject(t *testing.T) {
	t.Parallel()
	reg := newFakeRegistry(t)
	other := "sha256:" + strings.Repeat("2", 64)
	sbom := reg.push(testSubject, cdxType, cdxType, sbomBody, nil)
	reg.setReferrers(testSubject, reg.index(sbom))
	reg.setReferrers(other, reg.index(sbom))
	a, err := reg.client().Index(context.Background(), reg.request(cdxType))
	if err != nil {
		t.Fatalf("Index() error = %v", err)
	}
	req := reg.request(cdxType)
	req.SubjectDigest = other
	b, err := reg.client().Index(context.Background(), req)
	if err != nil {
		t.Fatalf("Index() error = %v", err)
	}
	if a == b {
		t.Fatal("Index() is the same for two subjects with the same referrers")
	}
}

// TestIndexPinnedReferrerNeedsNoNetwork: a pinned referrer_digest names
// immutable content, so the index is the subject plus the pin and listing the
// referrers (which Fetch also skips) is not required.
func TestIndexPinnedReferrerNeedsNoNetwork(t *testing.T) {
	t.Parallel()
	reg := newFakeRegistry(t)
	sbom := reg.push(testSubject, cdxType, cdxType, sbomBody, nil)
	other := reg.push(testSubject, cdxType, cdxType, []byte(`{"v":2}`), nil)
	req := reg.request(cdxType)
	req.ReferrerDigest = sbom.Digest
	a, err := reg.client().Index(context.Background(), req)
	if err != nil {
		t.Fatalf("Index() error = %v", err)
	}
	req.ReferrerDigest = other.Digest
	b, err := reg.client().Index(context.Background(), req)
	if err != nil {
		t.Fatalf("Index() error = %v", err)
	}
	if a == b || a == "" {
		t.Fatalf("pinned indexes = %q, %q, want two distinct digests", a, b)
	}
	if len(reg.paths) != 0 {
		t.Fatalf("pinned Index() made requests: %v", reg.paths)
	}
}

func TestIndexRejectsMalformedRequest(t *testing.T) {
	t.Parallel()
	reg := newFakeRegistry(t)
	req := reg.request(cdxType)
	req.SubjectDigest = "latest"
	if _, err := reg.client().Index(context.Background(), req); err == nil {
		t.Fatal("Index() with a tag as subject error = nil")
	}
}

// TestFetchReportsTheIndexOfTheListingItRead pins the freshness direction:
// the digest recorded with a fetched document comes from the same listing
// Fetch chose the document from, so it can never be newer than the content.
func TestFetchReportsTheIndexOfTheListingItRead(t *testing.T) {
	t.Parallel()
	reg := newFakeRegistry(t)
	sbom := reg.push(testSubject, cdxType, cdxType, sbomBody, nil)
	reg.setReferrers(testSubject, reg.index(sbom))
	want, err := reg.client().Index(context.Background(), reg.request(cdxType))
	if err != nil {
		t.Fatalf("Index() error = %v", err)
	}
	got, err := reg.client().Fetch(context.Background(), reg.request(cdxType))
	if err != nil {
		t.Fatalf("Fetch() error = %v", err)
	}
	if got.IndexDigest != want {
		t.Fatalf("Fetch().IndexDigest = %q, want %q", got.IndexDigest, want)
	}

	pinned := reg.request(cdxType)
	pinned.ReferrerDigest = sbom.Digest
	wantPinned, err := reg.client().Index(context.Background(), pinned)
	if err != nil {
		t.Fatalf("Index(pinned) error = %v", err)
	}
	gotPinned, err := reg.client().Fetch(context.Background(), pinned)
	if err != nil {
		t.Fatalf("Fetch(pinned) error = %v", err)
	}
	if gotPinned.IndexDigest != wantPinned {
		t.Fatalf("Fetch(pinned).IndexDigest = %q, want %q", gotPinned.IndexDigest, wantPinned)
	}
}
