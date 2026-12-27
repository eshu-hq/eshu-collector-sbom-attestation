// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/internal/scopecursor"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime"
)

const (
	cdxArtifactType = "application/vnd.cyclonedx+json"
	nestedSBOMBody  = "document/testdata/cyclonedx_nested.json"
)

func ociConfig(reg *ociRegistry, extra map[string]any) map[string]any {
	target := map[string]any{
		"scope_id": "sbom://oci/app", "source_type": "oci_referrer", "artifact_kind": "sbom",
		"document_format": "cyclonedx", "provider": "oci", "registry": reg.srv.URL,
		"repository": ociRepo, "subject_digest": ociSubject,
	}
	for k, v := range extra {
		target[k] = v
	}
	return map[string]any{"collector_instance_id": "sbom-attestation-test", "targets": []any{target}}
}

func ociRig(t *testing.T, reg *ociRegistry) *cursorRig {
	t.Helper()
	rig := newCursorRig(t)
	rig.provider = HTTPProvider{HTTPClient: reg.srv.Client(), Now: func() time.Time { return cursorNow }}
	return rig
}

// TestOCIUnchangedClaimReadsNoManifestOrBlob is the point of the cursor for
// registry targets: the second claim lists referrers and stops.
func TestOCIUnchangedClaimReadsNoManifestOrBlob(t *testing.T) {
	t.Parallel()
	reg := newOCIRegistry(t)
	reg.attach(t, cdxArtifactType, mustRead(t, nestedSBOMBody), "")
	rig := ociRig(t, reg)
	config := ociConfig(reg, nil)

	first, advance := rig.claim(config, nil)
	requireComplete(t, first)
	if advance == nil || advance.Hold || !strings.HasPrefix(advance.CursorValue, "sha256:") || advance.ETag != "" {
		t.Fatalf("first-claim cursor = %+v, want an index-digest advance", advance)
	}
	if reg.countPaths("/blobs/") == 0 {
		t.Fatal("the first claim never read the document blob")
	}

	reg.resetPaths()
	rig.now = rig.now.Add(2 * time.Hour)
	second, preserved := rig.claim(config, hostState(t, advance))
	requireUnchanged(t, second)
	if reg.countPaths("/manifests/") != 0 || reg.countPaths("/blobs/") != 0 {
		t.Fatalf("unchanged claim read content: %v", reg.paths)
	}
	if reg.countPaths("/referrers/") != 1 {
		t.Fatalf("unchanged claim listed referrers %d times, want once: %v", reg.countPaths("/referrers/"), reg.paths)
	}
	if preserved == nil || preserved.CursorValue != advance.CursorValue ||
		preserved.Metadata[scopecursor.MetaFullAt] != advance.Metadata[scopecursor.MetaFullAt] {
		t.Fatalf("preserved cursor = %+v, want the stored cursor with its full_at untouched", preserved)
	}
}

// TestOCIReferrerAttachedToSameImageForcesFullCollection pins the arbiter
// rule: the image digest did not move, a new referrer did.
func TestOCIReferrerAttachedToSameImageForcesFullCollection(t *testing.T) {
	t.Parallel()
	reg := newOCIRegistry(t)
	reg.attach(t, cdxArtifactType, mustRead(t, nestedSBOMBody), "")
	rig := ociRig(t, reg)
	config := ociConfig(reg, nil)
	_, advance := rig.claim(config, nil)

	reg.attach(t, "application/vnd.in-toto+json", []byte(`{"_type":"https://in-toto.io/Statement/v1"}`), "")
	reg.resetPaths()
	result, next := rig.claim(config, hostState(t, advance))
	requireComplete(t, result)
	if reg.countPaths("/blobs/") == 0 {
		t.Fatalf("a new referrer did not force a full read: %v", reg.paths)
	}
	if next == nil || next.CursorValue == advance.CursorValue {
		t.Fatalf("cursor = %+v, want an advance to the new referrer index", next)
	}

	// The advanced cursor is trusted again: nothing more changed.
	reg.resetPaths()
	again, _ := rig.claim(config, hostState(t, next))
	requireUnchanged(t, again)
}

func TestOCINewerSBOMReferrerIsCollected(t *testing.T) {
	t.Parallel()
	reg := newOCIRegistry(t)
	reg.attach(t, cdxArtifactType, mustRead(t, nestedSBOMBody), "2026-01-01T00:00:00Z")
	rig := ociRig(t, reg)
	config := ociConfig(reg, nil)
	_, advance := rig.claim(config, nil)

	newer := reg.attach(t, cdxArtifactType, mustRead(t, otherSBOM), "2026-02-01T00:00:00Z")
	result, next := rig.claim(config, hostState(t, advance))
	requireComplete(t, result)
	if next == nil || next.CursorValue == advance.CursorValue {
		t.Fatalf("cursor = %+v, want the new SBOM to advance it", next)
	}
	for _, fact := range result.Facts {
		if fact.SourceRef.RecordID == newer {
			return
		}
	}
	t.Fatalf("no fact is keyed to the newer referrer %s", newer)
}

func TestOCIPinnedReferrerUnchangedNeedsNoNetwork(t *testing.T) {
	t.Parallel()
	reg := newOCIRegistry(t)
	pin := reg.attach(t, cdxArtifactType, mustRead(t, nestedSBOMBody), "")
	rig := ociRig(t, reg)
	config := ociConfig(reg, map[string]any{"referrer_digest": pin})
	_, advance := rig.claim(config, nil)
	if advance == nil || advance.Hold {
		t.Fatalf("cursor = %+v, want an advance", advance)
	}
	reg.resetPaths()
	result, _ := rig.claim(config, hostState(t, advance))
	requireUnchanged(t, result)
	if len(reg.paths) != 0 {
		t.Fatalf("a pinned unchanged claim made requests: %v", reg.paths)
	}
}

// TestRegistryListingFailureIsClassifiedNotRetried: a probe that fails is the
// claim's failure, replayed once, and carries no cursor.
func TestRegistryListingFailureIsClassifiedNotRetried(t *testing.T) {
	t.Parallel()
	reg := newOCIRegistry(t)
	reg.attach(t, cdxArtifactType, mustRead(t, nestedSBOMBody), "")
	rig := ociRig(t, reg)
	config := ociConfig(reg, nil)
	_, advance := rig.claim(config, nil)

	reg.mu.Lock()
	reg.content = map[string][]byte{}
	reg.mu.Unlock()
	reg.srv.Close() // listing now fails at the transport
	reg.resetPaths()
	result, update := rig.claim(config, hostState(t, advance))
	if result.State != sdk.ResultRetryable || update != nil {
		t.Fatalf("result = %s cursor = %+v, want retryable and no cursor", result.State, update)
	}
}

// stubProvider is a fixture provider with no index capability.
type stubProvider struct {
	body  []byte
	calls int
}

func (p *stubProvider) FetchDocument(context.Context, runtime.TargetConfig) (runtime.Document, error) {
	p.calls++
	return runtime.Document{Body: p.body, ObservedAt: cursorNow}, nil
}

// TestFixtureProviderIsComparedByDocumentDigest: a provider with no index of
// its own still yields a cursor from the document it returned, and since it
// cannot be probed it is collected in full each claim.
func TestFixtureProviderIsComparedByDocumentDigest(t *testing.T) {
	t.Parallel()
	body := mustRead(t, nestedSBOMBody)
	stub := &stubProvider{body: body}
	rig := newCursorRig(t)
	rig.provider = stub
	config := testConfig("https://sbom.example.com")

	first, advance := rig.claim(config, nil)
	requireComplete(t, first)
	if advance == nil || advance.CursorValue != bodyDigest(body) {
		t.Fatalf("cursor = %+v, want the fixture body digest", advance)
	}
	second, next := rig.claim(config, hostState(t, advance))
	requireComplete(t, second)
	if stub.calls != 2 || next == nil || next.CursorValue != advance.CursorValue {
		t.Fatalf("calls = %d cursor = %+v, want a full read that re-advances to the same digest", stub.calls, next)
	}
}

// TestCursorCarriesNoSecretOrURL proves the wire cursor holds a digest, a
// validator, and guard metadata, never a URL or a credential.
func TestCursorCarriesNoSecretOrURL(t *testing.T) {
	t.Parallel()
	server := newDocServer(t, mustRead(t, nestedSBOMBody), `"v1"`)
	config := testConfig(server.URL)
	target := config["targets"].([]any)[0].(map[string]any)
	target["bearer_token_env"] = "SBOM_TOKEN"
	rig := newCursorRig(t)
	rig.getenv = func(key string) string {
		if key == "SBOM_TOKEN" {
			return "super-secret-token"
		}
		return ""
	}
	_, update := rig.claim(config, nil)
	raw, err := json.Marshal(update)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"super-secret-token", "SBOM_TOKEN", server.URL, "http://", "https://", "127.0.0.1"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("cursor %s contains %q", raw, forbidden)
		}
	}
	if len(update.Metadata) != 3 {
		t.Fatalf("Metadata = %v, want exactly the three guard keys", update.Metadata)
	}
}

// TestOCICleanDegradedCleanCommitsFull proves the stale-cursor sentinel
// invariant for oci_referrer targets: when a newer malformed referrer is
// attached and then removed (restoring the original clean referrer index),
// the third claim collects in full rather than returning ResultUnchanged.
func TestOCICleanDegradedCleanCommitsFull(t *testing.T) {
	t.Parallel()
	reg := newOCIRegistry(t)
	reg.attach(t, cdxArtifactType, mustRead(t, nestedSBOMBody), "2026-01-01T00:00:00Z")
	rig := ociRig(t, reg)
	config := ociConfig(reg, nil)

	res1, upd1 := rig.claim(config, nil)
	requireComplete(t, res1)
	if upd1 == nil || upd1.Hold || !strings.HasPrefix(upd1.CursorValue, "sha256:") {
		t.Fatalf("claim 1 cursor = %+v, want clean OCI index advance", upd1)
	}
	stored := applyHostCursor(t, nil, upd1)

	// Attach a newer malformed SBOM referrer so claim 2 collects a degraded scan.
	reg.attach(t, cdxArtifactType, mustRead(t, "document/testdata/cyclonedx_malformed.json"), "2026-02-01T00:00:00Z")
	res2, upd2 := rig.claim(config, stored)
	requireComplete(t, res2)
	if upd2 == nil || upd2.Hold || upd2.CursorValue != UnconfirmedCursorValue || len(upd2.Metadata) != 0 {
		t.Fatalf("claim 2 cursor = %+v, want unconfirmed sentinel", upd2)
	}
	stored = applyHostCursor(t, stored, upd2)

	// Restore the referrer list to the exact initial clean state A.
	reg.mu.Lock()
	reg.referrers = reg.referrers[:1]
	reg.mu.Unlock()
	reg.resetPaths()

	res3, upd3 := rig.claim(config, stored)
	requireComplete(t, res3)
	if reg.countPaths("/blobs/") == 0 {
		t.Fatalf("claim 3 did not read the restored clean blob: %v", reg.paths)
	}
	if upd3 == nil || upd3.Hold || upd3.CursorValue != upd1.CursorValue {
		t.Fatalf("claim 3 cursor = %+v, want re-advance to %q", upd3, upd1.CursorValue)
	}
}
