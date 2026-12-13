// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"fmt"
	"strings"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/ociref"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/sigverify"
)

// inlineCredentialKeys may only arrive by *_env reference.
var inlineCredentialKeys = []string{
	"username", "password", "bearer_token",
	"aws_access_key_id", "aws_secret_access_key", "aws_session_token",
}

// ociFields are the oci_referrer-specific target keys.
type ociFields struct {
	repository         string
	region             string
	artifactType       string
	awsAccessKeyID     string
	awsSecretAccessKey string
	awsSessionToken    string
}

func parseOCIFields(raw map[string]any, getenv func(string) string) (ociFields, error) {
	var out ociFields
	var err error
	for key, dst := range map[string]*string{
		"repository":    &out.repository,
		"region":        &out.region,
		"artifact_type": &out.artifactType,
	} {
		value, err := configString(raw, key)
		if err != nil {
			return ociFields{}, err
		}
		*dst = strings.TrimSpace(value)
	}
	if out.awsAccessKeyID, err = configEnvRef(raw, "aws_access_key_id_env", getenv); err != nil {
		return ociFields{}, err
	}
	if out.awsSecretAccessKey, err = configEnvRef(raw, "aws_secret_access_key_env", getenv); err != nil {
		return ociFields{}, err
	}
	if out.awsSessionToken, err = configEnvRef(raw, "aws_session_token_env", getenv); err != nil {
		return ociFields{}, err
	}
	if (out.awsAccessKeyID == "") != (out.awsSecretAccessKey == "") {
		return ociFields{}, fmt.Errorf("config: aws_access_key_id_env and aws_secret_access_key_env must be configured together")
	}
	return out, nil
}

// checkOCITarget refuses a malformed oci_referrer target at setup, before
// any registry fetch. A blank required key is left to target validation so
// its "is required" message stays the one operators see.
func checkOCITarget(target runtime.TargetConfig) error {
	if target.SourceType != runtime.SourceTypeOCIReferrer ||
		target.Provider == "" || target.Registry == "" || target.Repository == "" || target.SubjectDigest == "" {
		return nil
	}
	if err := ociref.CheckRequest(ociref.Request{
		Provider:       target.Provider,
		Registry:       target.Registry,
		Repository:     target.Repository,
		SubjectDigest:  target.SubjectDigest,
		ReferrerDigest: target.ReferrerDigest,
	}); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	return nil
}

// checkAuthShape enforces one registry credential shape: a complete
// username/password pair or a bearer token, never both.
func checkAuthShape(username, password, bearer string) error {
	hasBasic := username != "" || password != ""
	if hasBasic && bearer != "" {
		return fmt.Errorf("config: configure username_env/password_env or bearer_token_env, not both")
	}
	if hasBasic && (username == "" || password == "") {
		return fmt.Errorf("config: username_env and password_env must be configured together")
	}
	return nil
}

// parseVerification builds the signature trust policy from the target's
// policy keys; no policy key means nil (nothing verified). Errors name keys,
// never paths or key material.
func parseVerification(raw map[string]any, getenv func(string) string, readFile func(string) ([]byte, error)) (*sigverify.Policy, error) {
	keys := map[string]string{}
	for _, key := range []string{
		"cosign_public_key_file", "cosign_public_key_env", "sigstore_trusted_root_file",
		"certificate_identity", "certificate_identity_regexp", "certificate_oidc_issuer",
	} {
		value, err := configString(raw, key)
		if err != nil {
			return nil, err
		}
		keys[key] = strings.TrimSpace(value)
	}
	requireTlog, err := configBool(raw, "require_transparency_log")
	if err != nil {
		return nil, err
	}
	empty := !requireTlog
	for _, value := range keys {
		empty = empty && value == ""
	}
	if empty {
		return nil, nil
	}
	policy := &sigverify.Policy{
		CertificateIdentity:    keys["certificate_identity"],
		CertificateOIDCIssuer:  keys["certificate_oidc_issuer"],
		RequireTransparencyLog: requireTlog,
	}
	if keys["cosign_public_key_file"] != "" && keys["cosign_public_key_env"] != "" {
		return nil, fmt.Errorf("config: configure cosign_public_key_file or cosign_public_key_env, not both")
	}
	if pem, err := readPolicyMaterial(keys, "cosign_public_key", getenv, readFile); err != nil {
		return nil, err
	} else if pem != nil {
		if policy.PublicKeys, err = sigverify.ParsePublicKeys(pem); err != nil {
			return nil, fmt.Errorf("config: cosign public key is not a PEM PUBLIC KEY: %w", err)
		}
	}
	if path := keys["sigstore_trusted_root_file"]; path != "" {
		rawRoot, err := readFile(path)
		if err != nil {
			return nil, fmt.Errorf("config: sigstore_trusted_root_file could not be read")
		}
		if policy.TrustedRoot, err = sigverify.ParseTrustedRoot(rawRoot); err != nil {
			return nil, fmt.Errorf("config: sigstore_trusted_root_file: %w", err)
		}
	}
	if expr := keys["certificate_identity_regexp"]; expr != "" {
		if policy.CertificateIdentityRegexp, err = sigverify.CompileIdentityRegexp(expr); err != nil {
			return nil, fmt.Errorf("config: certificate_identity_regexp does not compile")
		}
	}
	if err := policy.Validate(); err != nil {
		return nil, fmt.Errorf("config: verification policy: %w", err)
	}
	if !policy.Configured() {
		return nil, fmt.Errorf("config: verification policy needs cosign_public_key_file/_env or sigstore_trusted_root_file")
	}
	return policy, nil
}

// readPolicyMaterial reads <prefix>_file or the variable named by
// <prefix>_env; nil, nil when neither is set.
func readPolicyMaterial(keys map[string]string, prefix string, getenv func(string) string, readFile func(string) ([]byte, error)) ([]byte, error) {
	if path := keys[prefix+"_file"]; path != "" {
		raw, err := readFile(path)
		if err != nil {
			return nil, fmt.Errorf("config: %s_file could not be read", prefix)
		}
		return raw, nil
	}
	if name := keys[prefix+"_env"]; name != "" {
		value := getenv(name)
		if strings.TrimSpace(value) == "" {
			return nil, fmt.Errorf("config: %s_env names an environment variable that is unset or blank", prefix)
		}
		return []byte(value), nil
	}
	return nil, nil
}

// configBool reads an optional boolean key; a present non-bool fails naming
// the key.
func configBool(raw map[string]any, key string) (bool, error) {
	value, ok := raw[key]
	if !ok || value == nil {
		return false, nil
	}
	typed, ok := value.(bool)
	if !ok {
		return false, fmt.Errorf("config: %s must be a boolean", key)
	}
	return typed, nil
}
