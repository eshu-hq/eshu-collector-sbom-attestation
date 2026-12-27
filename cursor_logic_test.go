// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"reflect"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/document"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/internal/scopecursor"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/sigverify"
)

var cursorNow = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

func completeResult(kinds ...string) sdk.Result {
	result := sdk.Result{State: sdk.ResultComplete, Statuses: []sdk.Status{{Class: sdk.StatusComplete}}}
	for _, kind := range kinds {
		result.Facts = append(result.Facts, sdk.Fact{Kind: kind})
	}
	return result
}

func warningFactWithReason(reason string) sdk.Fact {
	return sdk.Fact{
		Kind:    document.SBOMWarningFactKind,
		Payload: map[string]any{"reason": reason},
	}
}

func requireUnconfirmedSentinel(t *testing.T, label string, got *scopecursor.Update) {
	t.Helper()
	want := &scopecursor.Update{CursorValue: UnconfirmedCursorValue}
	if got == nil || got.Hold || !reflect.DeepEqual(*got, *want) {
		t.Errorf("%s update = %+v, want unconfirmed sentinel %+v", label, got, want)
		return
	}
	if err := scopecursor.ValidateUpdate(got); err != nil {
		t.Errorf("%s ValidateUpdate() error = %v", label, err)
	}
}

// TestCursorUpdateForMapsEveryResultState pins the cursor contract per
// result state: complete and clean (including routine deterministic parser
// warnings) advances, partial or degraded emits the unconfirmed sentinel
// (never hold:true), and retryable/terminal/unchanged emit none here.
func TestCursorUpdateForMapsEveryResultState(t *testing.T) {
	t.Parallel()
	obs := observation{digest: "sha256:" + strings.Repeat("a", 64), etag: `"v1"`}
	const fp = "sha256:fp"

	advanced := cursorUpdateFor(completeResult("sbom.document", "sbom.component"), obs, fp, cursorNow)
	if advanced == nil || advanced.Hold || advanced.CursorValue != obs.digest || advanced.ETag != `"v1"` {
		t.Fatalf("complete update = %+v, want an advance to the observed digest", advanced)
	}
	want := scopecursor.NewMetadata(fp, DigestVersion, cursorNow, nil)
	if !reflect.DeepEqual(advanced.Metadata, want) {
		t.Fatalf("Metadata = %v, want %v", advanced.Metadata, want)
	}
	if err := scopecursor.ValidateUpdate(advanced); err != nil {
		t.Fatalf("ValidateUpdate() error = %v", err)
	}

	// Deterministic parser-only warnings on a valid parsed SBOM still advance
	// cleanly under the body hash / referrer index digest.
	for _, reason := range []document.WarningReason{
		document.WarningReasonMissingSubject,
		document.WarningReasonAmbiguousSubject,
		document.WarningReasonDuplicateComponent,
		document.WarningReasonUnsupportedField,
		document.WarningReasonComponentMissingIdentity,
		document.WarningReasonUnattachedRelationship,
		document.WarningReasonNestingDepthExceeded,
	} {
		withRoutine := completeResult("sbom.document")
		withRoutine.Facts = append(withRoutine.Facts, warningFactWithReason(string(reason)))
		got := cursorUpdateFor(withRoutine, obs, fp, cursorNow)
		if got == nil || got.Hold || got.CursorValue != obs.digest || got.ETag != `"v1"` {
			t.Errorf("routine warning %s update = %+v, want clean advance", reason, got)
		}
	}

	partial := completeResult("sbom.document")
	partial.State = sdk.ResultPartial
	warningStatus := completeResult("sbom.document")
	warningStatus.Statuses = []sdk.Status{{Class: sdk.StatusWarning}}
	failureStatusRow := completeResult("sbom.document")
	failureStatusRow.Statuses = []sdk.Status{{Class: sdk.StatusFailure}}
	warningCount := completeResult("sbom.document")
	warningCount.Statuses = []sdk.Status{{Class: sdk.StatusComplete, WarningCount: 1}}
	partialStatus := completeResult("sbom.document")
	partialStatus.Statuses = []sdk.Status{{Class: sdk.StatusComplete, Partial: true}}
	malformedDoc := completeResult("sbom.document")
	malformedDoc.Facts = append(malformedDoc.Facts, warningFactWithReason(string(document.WarningReasonMalformedDocument)))
	malformedSLSA := completeResult("attestation.statement")
	malformedSLSA.Facts = append(malformedSLSA.Facts, warningFactWithReason("malformed_slsa_predicate"))
	sigFailedWarn := completeResult("attestation.statement")
	sigFailedWarn.Facts = append(sigFailedWarn.Facts, warningFactWithReason("signature_verification_failed"))
	unknownWarn := completeResult("sbom.document")
	unknownWarn.Facts = append(unknownWarn.Facts, warningFactWithReason("upstream_fetch_truncated"))
	sigFailedFact := completeResult("attestation.statement")
	sigFailedFact.Facts = append(sigFailedFact.Facts, sdk.Fact{
		Kind:    document.AttestationSignatureVerificationFactKind,
		Payload: map[string]any{"verification_status": string(sigverify.StatusFailed)},
	})

	for name, result := range map[string]sdk.Result{
		"partial state":                 partial,
		"sbom.warning without payload":  completeResult("sbom.document", document.SBOMWarningFactKind),
		"malformed_document warning":    malformedDoc,
		"malformed_slsa_predicate":      malformedSLSA,
		"signature_verification_failed": sigFailedWarn,
		"unknown sbom.warning reason":   unknownWarn,
		"failed verification fact":      sigFailedFact,
		"warning status":                warningStatus,
		"failure status row":            failureStatusRow,
		"warning count":                 warningCount,
		"partial status row":            partialStatus,
	} {
		requireUnconfirmedSentinel(t, name, cursorUpdateFor(result, obs, fp, cursorNow))
	}

	for _, state := range []sdk.ResultState{sdk.ResultRetryable, sdk.ResultTerminal, sdk.ResultUnchanged} {
		if got := cursorUpdateFor(sdk.Result{State: state}, obs, fp, cursorNow); got != nil {
			t.Errorf("%s update = %+v, want none", state, got)
		}
	}
}

func TestCursorUpdateForEmptyOrInvalidDigestEmitsUnconfirmedSentinel(t *testing.T) {
	t.Parallel()
	requireUnconfirmedSentinel(t, "empty digest", cursorUpdateFor(completeResult("sbom.document"), observation{}, "sha256:fp", cursorNow))

	obs := observation{digest: "sha256:" + strings.Repeat("a", 64)}
	requireUnconfirmedSentinel(t, "empty fingerprint", cursorUpdateFor(completeResult("sbom.document"), obs, "", cursorNow))
	requireUnconfirmedSentinel(t, "degraded without guard", cursorUpdateFor(completeResult(document.SBOMWarningFactKind), obs, "", cursorNow))
	requireUnconfirmedSentinel(t, "oversized digest", cursorUpdateFor(completeResult("sbom.document"), observation{digest: strings.Repeat("x", scopecursor.MaxCursorValueBytes+1)}, "sha256:fp", cursorNow))

	// An ETag the wire refuses is dropped, not carried.
	obs.etag = strings.Repeat("e", scopecursor.MaxETagBytes+1)
	got := cursorUpdateFor(completeResult("sbom.document"), obs, "sha256:fp", cursorNow)
	if got == nil || got.CursorValue != obs.digest || got.ETag != "" || scopecursor.ValidateUpdate(got) != nil {
		t.Fatalf("update with an oversized ETag = %+v, want a valid advance without it", got)
	}
}

func fingerprintTarget() runtime.TargetConfig {
	return runtime.TargetConfig{
		ScopeID: "sbom://oci/app", SourceType: runtime.SourceTypeOCIReferrer,
		ArtifactKind: runtime.ArtifactKindAttestation, DocumentFormat: runtime.DocumentFormatInToto,
		Provider: "oci", Registry: "registry.example.com", Repository: "example-org/app",
		SubjectDigest: "sha256:" + strings.Repeat("1", 64), MaxBytes: 1 << 20,
	}
}

// TestFingerprintFieldClassification fails when a TargetConfig field is added
// without deciding whether it belongs in the persisted config fingerprint.
func TestFingerprintFieldClassification(t *testing.T) {
	t.Parallel()
	classified := map[string]bool{}
	for _, name := range fingerprintedTargetFields {
		classified[name] = true
	}
	for _, name := range excludedTargetFields {
		if classified[name] {
			t.Fatalf("field %s is both fingerprinted and excluded", name)
		}
		classified[name] = true
	}
	typ := reflect.TypeOf(runtime.TargetConfig{})
	for i := 0; i < typ.NumField(); i++ {
		if !classified[typ.Field(i).Name] {
			t.Errorf("TargetConfig.%s is neither fingerprinted nor excluded", typ.Field(i).Name)
		}
	}
}

func TestConfigFingerprintTracksEffectiveNonSecretConfig(t *testing.T) {
	t.Parallel()
	base := fingerprintTarget()
	want := configFingerprint("instance-1", base)
	if !strings.HasPrefix(want, "sha256:") || len(want) > scopecursor.MaxMetadataValBytes {
		t.Fatalf("configFingerprint() = %q, want a bounded sha256 digest", want)
	}
	if got := configFingerprint("instance-1", base); got != want {
		t.Fatal("configFingerprint() is not deterministic")
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	withPolicy := func(keys ...*ecdsa.PublicKey) runtime.TargetConfig {
		target := fingerprintTarget()
		policy := &sigverify.Policy{Name: "p", RequireTransparencyLog: false}
		for _, k := range keys {
			policy.PublicKeys = append(policy.PublicKeys, k)
		}
		target.Verification = policy
		return target
	}

	changes := map[string]runtime.TargetConfig{}
	add := func(name string, mutate func(*runtime.TargetConfig)) {
		target := fingerprintTarget()
		mutate(&target)
		changes[name] = target
	}
	add("scope", func(t *runtime.TargetConfig) { t.ScopeID = "sbom://oci/other" })
	add("source type", func(t *runtime.TargetConfig) { t.SourceType = runtime.SourceTypeConfigured })
	add("artifact kind", func(t *runtime.TargetConfig) { t.ArtifactKind = runtime.ArtifactKindSBOM })
	add("document format", func(t *runtime.TargetConfig) { t.DocumentFormat = runtime.DocumentFormatSPDX })
	add("registry", func(t *runtime.TargetConfig) { t.Registry = "other.example.com" })
	add("region", func(t *runtime.TargetConfig) { t.Region = "us-east-2" })
	add("repository", func(t *runtime.TargetConfig) { t.Repository = "example-org/other" })
	add("subject digest", func(t *runtime.TargetConfig) { t.SubjectDigest = "sha256:" + strings.Repeat("2", 64) })
	add("referrer pin", func(t *runtime.TargetConfig) { t.ReferrerDigest = "sha256:" + strings.Repeat("3", 64) })
	add("artifact type", func(t *runtime.TargetConfig) { t.ArtifactType = "application/x-custom" })
	add("document url", func(t *runtime.TargetConfig) { t.DocumentURL = "https://example.com/sbom.json" })
	add("source uri", func(t *runtime.TargetConfig) { t.SourceURI = "https://example.com/uri" })
	add("source record id", func(t *runtime.TargetConfig) { t.SourceRecordID = "record-2" })
	add("subject kind", func(t *runtime.TargetConfig) { t.SubjectKind = "image" })
	add("subject id", func(t *runtime.TargetConfig) { t.SubjectID = "img-2" })
	add("max bytes", func(t *runtime.TargetConfig) { t.MaxBytes = 2 << 20 })
	add("verification policy label", func(t *runtime.TargetConfig) { t.VerificationPolicy = "strict" })
	changes["verification key"] = withPolicy(&key.PublicKey)
	changes["other verification key"] = withPolicy(&otherKey.PublicKey)
	for name, target := range changes {
		if got := configFingerprint("instance-1", target); got == want {
			t.Errorf("fingerprint did not change when %s changed", name)
		}
	}
	if configFingerprint("instance-2", base) == want {
		t.Error("fingerprint did not change with the collector instance")
	}
	if configFingerprint("instance-1", withPolicy(&key.PublicKey)) == configFingerprint("instance-1", withPolicy(&otherKey.PublicKey)) {
		t.Error("a key rotation did not change the fingerprint")
	}

	identity := withPolicy(&key.PublicKey)
	identity.Verification.CertificateIdentity = "ci@example.com"
	issuer := withPolicy(&key.PublicKey)
	issuer.Verification.CertificateOIDCIssuer = "https://issuer.example.com"
	tlog := withPolicy(&key.PublicKey)
	tlog.Verification.RequireTransparencyLog = true
	seen := map[string]string{configFingerprint("instance-1", withPolicy(&key.PublicKey)): "base policy"}
	for name, target := range map[string]runtime.TargetConfig{"identity": identity, "issuer": issuer, "tlog": tlog} {
		fp := configFingerprint("instance-1", target)
		if prior, dup := seen[fp]; dup {
			t.Errorf("policy %s collides with %s", name, prior)
		}
		seen[fp] = name
	}
}

// TestConfigFingerprintExcludesCredentials proves a rotated credential does
// not force a rescan and, more importantly, that no secret feeds the digest
// that is persisted next to the cursor.
func TestConfigFingerprintExcludesCredentials(t *testing.T) {
	t.Parallel()
	base := fingerprintTarget()
	want := configFingerprint("instance-1", base)
	secret := base
	secret.Username, secret.Password, secret.BearerToken = "robot", "robot-password", "bearer-secret"
	secret.AWSAccessKeyID, secret.AWSSecretAccessKey, secret.AWSSessionToken = "AKIA", "aws-secret", "aws-session"
	if got := configFingerprint("instance-1", secret); got != want {
		t.Fatal("a credential changed the config fingerprint")
	}
}
