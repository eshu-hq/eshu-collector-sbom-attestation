// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime"
)

func testTargetConfig() map[string]any {
	return map[string]any{
		"scope_id":        "sbom://configured/example",
		"source_type":     "configured_source",
		"artifact_kind":   "sbom",
		"document_format": "cyclonedx",
		"document_url":    "https://sbom.example.com/sbom.json",
	}
}

func parseOneTarget(t *testing.T, target map[string]any, getenv func(string) string) runtime.TargetConfig {
	t.Helper()
	settings, err := ParseSettings(map[string]any{
		"collector_instance_id": "sbom-attestation-test",
		"targets":               []any{target},
	}, getenv)
	if err != nil {
		t.Fatalf("ParseSettings() error = %v", err)
	}
	if len(settings.Source.Targets) != 1 {
		t.Fatalf("ParseSettings() targets = %d, want 1", len(settings.Source.Targets))
	}
	return settings.Source.Targets[0]
}

func TestParseSettingsRequiresCollectorInstanceID(t *testing.T) {
	t.Parallel()

	_, err := ParseSettings(map[string]any{}, nil)
	if err == nil || !strings.Contains(err.Error(), "collector_instance_id") {
		t.Fatalf("ParseSettings() error = %v, want collector_instance_id complaint", err)
	}
}

func TestParseSettingsRejectsNonListTargets(t *testing.T) {
	t.Parallel()

	_, err := ParseSettings(map[string]any{
		"collector_instance_id": "sbom-attestation-test",
		"targets":               "sbom://configured/example",
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "targets must be a list") {
		t.Fatalf("ParseSettings() error = %v, want targets-must-be-a-list", err)
	}
}

func TestParseSettingsParsesConfiguredTarget(t *testing.T) {
	t.Parallel()

	target := parseOneTarget(t, testTargetConfig(), nil)
	if target.ScopeID != "sbom://configured/example" {
		t.Fatalf("ScopeID = %q", target.ScopeID)
	}
	if target.SourceType != runtime.SourceTypeConfigured {
		t.Fatalf("SourceType = %q", target.SourceType)
	}
	if target.ArtifactKind != runtime.ArtifactKindSBOM || target.DocumentFormat != runtime.DocumentFormatCycloneDX {
		t.Fatalf("ArtifactKind = %q DocumentFormat = %q", target.ArtifactKind, target.DocumentFormat)
	}
	if target.DocumentURL != "https://sbom.example.com/sbom.json" {
		t.Fatalf("DocumentURL = %q", target.DocumentURL)
	}
	if target.MaxBytes != 0 {
		t.Fatalf("MaxBytes = %d, want 0 (runtime default)", target.MaxBytes)
	}
	if target.SubjectKind != "" || target.SubjectID != "" {
		t.Fatalf("Subject = (%q, %q), want empty when omitted", target.SubjectKind, target.SubjectID)
	}

	withSubject := testTargetConfig()
	withSubject["subject_kind"] = " ami "
	withSubject["subject_id"] = " ami-0123456789abcdef0 "
	parsedSubject := parseOneTarget(t, withSubject, nil)
	if parsedSubject.SubjectKind != "ami" || parsedSubject.SubjectID != "ami-0123456789abcdef0" {
		t.Fatalf("Subject = (%q, %q), want (%q, %q)", parsedSubject.SubjectKind, parsedSubject.SubjectID, "ami", "ami-0123456789abcdef0")
	}
}

func TestParseSettingsResolvesCredentialEnvReferences(t *testing.T) {
	t.Parallel()

	getenv := func(key string) string {
		return map[string]string{
			"SBOM_USER":  "svc-user",
			"SBOM_PASS":  "svc-pass",
			"SBOM_TOKEN": "svc-token",
		}[key]
	}
	basicMap := testTargetConfig()
	basicMap["username_env"] = "SBOM_USER"
	basicMap["password_env"] = "SBOM_PASS"
	basic := parseOneTarget(t, basicMap, getenv)
	if basic.Username != "svc-user" || basic.Password != "svc-pass" || basic.BearerToken != "" {
		t.Fatalf("basic credentials = %q/%q/%q", basic.Username, basic.Password, basic.BearerToken)
	}
	bearerMap := testTargetConfig()
	bearerMap["bearer_token_env"] = "SBOM_TOKEN"
	bearer := parseOneTarget(t, bearerMap, getenv)
	if bearer.BearerToken != "svc-token" || bearer.Username != "" {
		t.Fatalf("bearer credentials = %q/%q", bearer.Username, bearer.BearerToken)
	}
}

// TestParseSettingsRejectsBasicAndBearerTogether proves the two auth shapes
// are mutually exclusive at admission: previously the bearer header silently
// replaced Basic on the wire.
func TestParseSettingsRejectsBasicAndBearerTogether(t *testing.T) {
	t.Parallel()
	getenv := func(string) string { return "value" }
	cases := map[string][]string{
		"basic and bearer": {"username_env", "password_env", "bearer_token_env"},
		"half basic":       {"username_env"},
		"password+bearer":  {"password_env", "bearer_token_env"},
	}
	for name, keys := range cases {
		targetMap := testTargetConfig()
		for _, key := range keys {
			targetMap[key] = "SOME_VAR"
		}
		_, err := ParseSettings(map[string]any{
			"collector_instance_id": "sbom-attestation-test",
			"targets":               []any{targetMap},
		}, getenv)
		if err == nil {
			t.Fatalf("%s: ParseSettings() error = nil, want auth rejection", name)
		}
		if strings.Contains(err.Error(), "value") {
			t.Fatalf("%s: error quoted a credential value: %v", name, err)
		}
	}
}

func TestParseSettingsRefusesNamedButUnsetCredentialEnv(t *testing.T) {
	t.Parallel()

	// A typo'd or unset variable name must fail closed at config time: an
	// empty resolution proceeding to an anonymous fetch would silently
	// downgrade an authenticated source (Refs #8865, P1 fix-forward).
	for _, key := range []string{"username_env", "password_env", "bearer_token_env"} {
		targetMap := testTargetConfig()
		targetMap[key] = "SBOM_DEFINITELY_UNSET_VAR"
		_, err := ParseSettings(map[string]any{
			"collector_instance_id": "sbom-attestation-test",
			"targets":               []any{targetMap},
		}, func(string) string { return "" })
		if err == nil || !strings.Contains(err.Error(), "SBOM_DEFINITELY_UNSET_VAR") {
			t.Fatalf("key %s: ParseSettings() error = %v, want fail-closed naming the unset variable", key, err)
		}
	}
}

func TestParseSettingsRejectsInlineCredentials(t *testing.T) {
	t.Parallel()

	for _, key := range []string{"username", "password", "bearer_token", "aws_access_key_id", "aws_secret_access_key", "aws_session_token"} {
		targetMap := testTargetConfig()
		targetMap[key] = "inline-secret"
		_, err := ParseSettings(map[string]any{
			"collector_instance_id": "sbom-attestation-test",
			"targets":               []any{targetMap},
		}, nil)
		if err == nil || !strings.Contains(err.Error(), key+"_env") {
			t.Fatalf("key %s: ParseSettings() error = %v, want *_env refusal", key, err)
		}
	}
}

func TestParseSettingsRejectsUnknownSourceType(t *testing.T) {
	t.Parallel()

	targetMap := testTargetConfig()
	delete(targetMap, "source_type")
	_, err := ParseSettings(map[string]any{
		"collector_instance_id": "sbom-attestation-test",
		"targets":               []any{targetMap},
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "source_type") {
		t.Fatalf("ParseSettings() error = %v, want source_type complaint", err)
	}
}

func TestParseSettingsParsesMaxBytesShapes(t *testing.T) {
	t.Parallel()

	for name, value := range map[string]any{
		"json number": json.Number("1048576"),
		"float64":     float64(1048576),
		"int":         int(1048576),
		"int64":       int64(1048576),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			targetMap := testTargetConfig()
			targetMap["max_bytes"] = value
			target := parseOneTarget(t, targetMap, nil)
			if target.MaxBytes != 1048576 {
				t.Fatalf("MaxBytes = %d, want 1048576", target.MaxBytes)
			}
		})
	}
}

func TestParseSettingsRejectsNonIntegerMaxBytes(t *testing.T) {
	t.Parallel()

	for name, value := range map[string]any{
		"string":   "1048576",
		"fraction": float64(1.5),
		"bad json": json.Number("many"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			targetMap := testTargetConfig()
			targetMap["max_bytes"] = value
			_, err := ParseSettings(map[string]any{
				"collector_instance_id": "sbom-attestation-test",
				"targets":               []any{targetMap},
			}, nil)
			if err == nil || !strings.Contains(err.Error(), "max_bytes") {
				t.Fatalf("ParseSettings() error = %v, want max_bytes complaint", err)
			}
		})
	}
}

func TestParseSettingsRejectsNonStringValues(t *testing.T) {
	t.Parallel()

	targetMap := testTargetConfig()
	targetMap["scope_id"] = 42
	_, err := ParseSettings(map[string]any{
		"collector_instance_id": "sbom-attestation-test",
		"targets":               []any{targetMap},
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "scope_id") {
		t.Fatalf("ParseSettings() error = %v, want scope_id complaint", err)
	}
}

func TestParseSettingsRejectsNonStringSubjectFields(t *testing.T) {
	t.Parallel()

	for _, key := range []string{"subject_kind", "subject_id"} {
		targetMap := testTargetConfig()
		targetMap[key] = 42
		_, err := ParseSettings(map[string]any{
			"collector_instance_id": "sbom-attestation-test",
			"targets":               []any{targetMap},
		}, nil)
		if err == nil || !strings.Contains(err.Error(), key) {
			t.Fatalf("key %s: ParseSettings() error = %v, want %s complaint", key, err, key)
		}
	}
}
