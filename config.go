// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime"
)

// Settings is the validated activation config for one claim: the standalone
// source config the handler runs. Parse errors name config keys only and
// never quote a configured value, so they are safe for diagnostic logs.
type Settings struct {
	Source runtime.SourceConfig
}

// ParseSettings decodes the host-supplied config object into validated source
// settings. It accepts the JSON shapes command.Run produces (numbers arrive
// as json.Number) as well as plain decoded maps. Credential material is
// resolved from the environment at call time into runtime-only fields: it
// never reaches facts, logs, metric labels, or docs. Inline credential keys
// are rejected outright; operators carry credentials by *_env reference.
//
// Both configured_source (one HTTPS URL) and oci_referrer (a document
// attached to an image in an OCI registry, discovered through the referrers
// API) targets are served. Signature verification policy keys
// (cosign_public_key_file/_env, sigstore_trusted_root_file, certificate_*)
// build a sigverify.Policy; a static verification_result is refused because
// the outcome is computed from the signature, never configured.
func ParseSettings(config map[string]any, getenv func(string) string) (Settings, error) {
	return parseSettings(config, getenv, nil)
}

// parseSettings is ParseSettings with an injectable file reader for policy
// files (public keys, trusted roots); nil reads the filesystem.
func parseSettings(config map[string]any, getenv func(string) string, readFile func(string) ([]byte, error)) (Settings, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if readFile == nil {
		readFile = os.ReadFile
	}
	collectorID, err := configString(config, "collector_instance_id")
	if err != nil {
		return Settings{}, err
	}
	if strings.TrimSpace(collectorID) == "" {
		return Settings{}, fmt.Errorf("config: collector_instance_id is required")
	}
	targets, err := parseTargets(config, getenv, readFile)
	if err != nil {
		return Settings{}, err
	}
	return Settings{Source: runtime.SourceConfig{
		CollectorInstanceID: strings.TrimSpace(collectorID),
		Targets:             targets,
	}}, nil
}

func parseTargets(config map[string]any, getenv func(string) string, readFile func(string) ([]byte, error)) ([]runtime.TargetConfig, error) {
	raw, ok := config["targets"]
	if !ok || raw == nil {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("config: targets must be a list")
	}
	targets := make([]runtime.TargetConfig, 0, len(list))
	for i, item := range list {
		mapped, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("config: targets[%d] must be an object", i)
		}
		target, err := parseTarget(mapped, getenv, readFile)
		if err != nil {
			return nil, fmt.Errorf("config: targets[%d]: %w", i, err)
		}
		targets = append(targets, target)
	}
	return targets, nil
}

func parseTarget(raw map[string]any, getenv func(string) string, readFile func(string) ([]byte, error)) (runtime.TargetConfig, error) {
	for _, key := range inlineCredentialKeys {
		if value, ok := raw[key]; ok && hasInlineValue(value) {
			return runtime.TargetConfig{}, fmt.Errorf("config: %s must be carried by %s_env reference, never inline", key, key)
		}
	}
	if value, ok := raw["verification_result"]; ok && hasInlineValue(value) {
		return runtime.TargetConfig{}, fmt.Errorf("config: verification_result is computed from the signature and cannot be configured; configure a verification policy instead")
	}
	scopeID, err := configString(raw, "scope_id")
	if err != nil {
		return runtime.TargetConfig{}, err
	}
	sourceType, err := configString(raw, "source_type")
	if err != nil {
		return runtime.TargetConfig{}, err
	}
	switch runtime.SourceType(strings.TrimSpace(sourceType)) {
	case runtime.SourceTypeConfigured, runtime.SourceTypeOCIReferrer:
	default:
		return runtime.TargetConfig{}, fmt.Errorf("config: source_type is required")
	}
	artifactKind, err := configString(raw, "artifact_kind")
	if err != nil {
		return runtime.TargetConfig{}, err
	}
	documentFormat, err := configString(raw, "document_format")
	if err != nil {
		return runtime.TargetConfig{}, err
	}
	documentURL, err := configString(raw, "document_url")
	if err != nil {
		return runtime.TargetConfig{}, err
	}
	sourceURI, err := configString(raw, "source_uri")
	if err != nil {
		return runtime.TargetConfig{}, err
	}
	sourceRecordID, err := configString(raw, "source_record_id")
	if err != nil {
		return runtime.TargetConfig{}, err
	}
	provider, err := configString(raw, "provider")
	if err != nil {
		return runtime.TargetConfig{}, err
	}
	registry, err := configString(raw, "registry")
	if err != nil {
		return runtime.TargetConfig{}, err
	}
	subjectDigest, err := configString(raw, "subject_digest")
	if err != nil {
		return runtime.TargetConfig{}, err
	}
	subjectKind, err := configString(raw, "subject_kind")
	if err != nil {
		return runtime.TargetConfig{}, err
	}
	subjectID, err := configString(raw, "subject_id")
	if err != nil {
		return runtime.TargetConfig{}, err
	}
	referrerDigest, err := configString(raw, "referrer_digest")
	if err != nil {
		return runtime.TargetConfig{}, err
	}
	verificationPolicy, err := configString(raw, "verification_policy")
	if err != nil {
		return runtime.TargetConfig{}, err
	}
	maxBytes, err := configInt(raw, "max_bytes")
	if err != nil {
		return runtime.TargetConfig{}, err
	}
	username, err := configEnvRef(raw, "username_env", getenv)
	if err != nil {
		return runtime.TargetConfig{}, err
	}
	password, err := configEnvRef(raw, "password_env", getenv)
	if err != nil {
		return runtime.TargetConfig{}, err
	}
	bearerToken, err := configEnvRef(raw, "bearer_token_env", getenv)
	if err != nil {
		return runtime.TargetConfig{}, err
	}
	if err := checkAuthShape(username, password, bearerToken); err != nil {
		return runtime.TargetConfig{}, err
	}
	oci, err := parseOCIFields(raw, getenv)
	if err != nil {
		return runtime.TargetConfig{}, err
	}
	verification, err := parseVerification(raw, getenv, readFile)
	if err != nil {
		return runtime.TargetConfig{}, err
	}
	if verification != nil {
		if runtime.ArtifactKind(strings.TrimSpace(artifactKind)) != runtime.ArtifactKindAttestation {
			return runtime.TargetConfig{}, fmt.Errorf("config: signature verification keys apply to attestation targets only")
		}
		verification.Name = strings.TrimSpace(verificationPolicy)
	}
	target := runtime.TargetConfig{
		ScopeID:            strings.TrimSpace(scopeID),
		SourceType:         runtime.SourceType(strings.TrimSpace(sourceType)),
		ArtifactKind:       runtime.ArtifactKind(strings.TrimSpace(artifactKind)),
		DocumentFormat:     runtime.DocumentFormat(strings.TrimSpace(documentFormat)),
		Provider:           strings.TrimSpace(provider),
		Registry:           strings.TrimSpace(registry),
		Region:             oci.region,
		Repository:         oci.repository,
		ArtifactType:       oci.artifactType,
		DocumentURL:        strings.TrimSpace(documentURL),
		SourceURI:          strings.TrimSpace(sourceURI),
		SourceRecordID:     strings.TrimSpace(sourceRecordID),
		SubjectDigest:      strings.TrimSpace(subjectDigest),
		SubjectKind:        strings.TrimSpace(subjectKind),
		SubjectID:          strings.TrimSpace(subjectID),
		ReferrerDigest:     strings.TrimSpace(referrerDigest),
		VerificationPolicy: strings.TrimSpace(verificationPolicy),
		Verification:       verification,
		Username:           username,
		Password:           password,
		BearerToken:        bearerToken,
		AWSAccessKeyID:     oci.awsAccessKeyID,
		AWSSecretAccessKey: oci.awsSecretAccessKey,
		AWSSessionToken:    oci.awsSessionToken,
		MaxBytes:           maxBytes,
	}
	if err := checkOCITarget(target); err != nil {
		return runtime.TargetConfig{}, err
	}
	return target, nil
}

// configEnvRef resolves a *_env key into its environment value. A missing or
// blank key means no credential; a named-but-unset variable fails closed so a
// typo cannot silently downgrade an authenticated fetch to an anonymous one.
func configEnvRef(raw map[string]any, key string, getenv func(string) string) (string, error) {
	name, err := configString(raw, key)
	if err != nil {
		return "", err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return "", nil
	}
	value := getenv(name)
	if strings.TrimSpace(value) == "" {
		return "", fmt.Errorf("%s names environment variable %q, which is unset or blank; refusing to downgrade to an anonymous fetch", key, name)
	}
	return value, nil
}

// hasInlineValue reports whether an inline credential key carries anything to
// reject: any non-string value, or any non-blank string. A blank string is
// the same as absent.
func hasInlineValue(value any) bool {
	if value == nil {
		return false
	}
	str, ok := value.(string)
	return !ok || strings.TrimSpace(str) != ""
}

// configString reads an optional string key. A missing key is empty; a
// present non-string value fails naming the key, never quoting the value.
func configString(raw map[string]any, key string) (string, error) {
	value, ok := raw[key]
	if !ok || value == nil {
		return "", nil
	}
	str, ok := value.(string)
	if !ok {
		return "", fmt.Errorf("config: %s must be a string", key)
	}
	return str, nil
}

// configInt reads an optional integer key, accepting the json.Number shape
// command.Run decodes as well as plain float64 and int values.
func configInt(raw map[string]any, key string) (int64, error) {
	value, ok := raw[key]
	if !ok || value == nil {
		return 0, nil
	}
	switch num := value.(type) {
	case json.Number:
		parsed, err := num.Int64()
		if err != nil {
			return 0, fmt.Errorf("config: %s must be an integer", key)
		}
		return parsed, nil
	case float64:
		if parsed := int64(num); float64(parsed) == num {
			return parsed, nil
		}
		return 0, fmt.Errorf("config: %s must be an integer", key)
	case int:
		return int64(num), nil
	case int64:
		return num, nil
	default:
		return 0, fmt.Errorf("config: %s must be an integer", key)
	}
}
