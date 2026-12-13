// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/sigverify"
)

func ociTargetConfig() map[string]any {
	return map[string]any{
		"scope_id":        "sbom://ghcr/example-org/app",
		"source_type":     "oci_referrer",
		"artifact_kind":   "attestation",
		"document_format": "in_toto",
		"provider":        "ghcr",
		"registry":        "ghcr.io",
		"repository":      "example-org/app",
		"subject_digest":  "sha256:" + strings.Repeat("1", 64),
	}
}

func parseTargetWith(t *testing.T, target map[string]any, getenv func(string) string, files map[string][]byte) (runtime.TargetConfig, error) {
	t.Helper()
	settings, err := parseSettings(map[string]any{
		"collector_instance_id": "sbom-attestation-test",
		"targets":               []any{target},
	}, getenv, func(path string) ([]byte, error) {
		if raw, ok := files[path]; ok {
			return raw, nil
		}
		return nil, errors.New("no such file")
	})
	if err != nil {
		return runtime.TargetConfig{}, err
	}
	return settings.Source.Targets[0], nil
}

func testPublicKeyPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey() error = %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// testTrustedRoot builds a minimal Sigstore trusted root: one self-signed
// CA and one log key.
func testTrustedRoot(t *testing.T) []byte {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate() error = %v", err)
	}
	logDER, err := x509.MarshalPKIXPublicKey(&caKey.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey() error = %v", err)
	}
	logID := sha256.Sum256(logDER)
	raw, err := json.Marshal(map[string]any{
		"mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
		"tlogs": []any{map[string]any{
			"publicKey": map[string]any{"rawBytes": base64.StdEncoding.EncodeToString(logDER)},
			"logId":     map[string]any{"keyId": base64.StdEncoding.EncodeToString(logID[:])},
		}},
		"certificateAuthorities": []any{map[string]any{
			"certChain": map[string]any{"certificates": []any{map[string]any{"rawBytes": base64.StdEncoding.EncodeToString(caDER)}}},
		}},
	})
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	return raw
}

func TestParseSettingsAcceptsOCIReferrerTargets(t *testing.T) {
	t.Parallel()
	raw := ociTargetConfig()
	raw["artifact_type"] = "application/vnd.dev.sigstore.bundle.v0.3+json"
	raw["username_env"] = "GHCR_USER"
	raw["password_env"] = "GHCR_TOKEN"
	env := map[string]string{"GHCR_USER": "robot", "GHCR_TOKEN": "pat"}
	target, err := parseTargetWith(t, raw, func(k string) string { return env[k] }, nil)
	if err != nil {
		t.Fatalf("parseSettings() error = %v", err)
	}
	if target.SourceType != runtime.SourceTypeOCIReferrer || target.Provider != "ghcr" || target.Registry != "ghcr.io" ||
		target.Repository != "example-org/app" || target.ArtifactType != "application/vnd.dev.sigstore.bundle.v0.3+json" {
		t.Fatalf("target = %+v", target)
	}
	if target.Username != "robot" || target.Password != "pat" {
		t.Fatal("registry credentials were not resolved from the environment")
	}
	if target.Verification != nil {
		t.Fatal("Verification set without any policy key")
	}
}

func TestParseSettingsResolvesECRCredentialReferences(t *testing.T) {
	t.Parallel()
	raw := ociTargetConfig()
	raw["provider"] = "ecr"
	raw["registry"] = "123456789012.dkr.ecr.us-east-1.amazonaws.com"
	raw["region"] = "us-east-1"
	raw["aws_access_key_id_env"] = "ECR_KEY"
	raw["aws_secret_access_key_env"] = "ECR_SECRET"
	raw["aws_session_token_env"] = "ECR_SESSION"
	env := map[string]string{"ECR_KEY": "AKID", "ECR_SECRET": "secret", "ECR_SESSION": "session"}
	target, err := parseTargetWith(t, raw, func(k string) string { return env[k] }, nil)
	if err != nil {
		t.Fatalf("parseSettings() error = %v", err)
	}
	if target.Region != "us-east-1" || target.AWSAccessKeyID != "AKID" || target.AWSSecretAccessKey != "secret" || target.AWSSessionToken != "session" {
		t.Fatalf("aws fields = %q %q %q %q", target.Region, target.AWSAccessKeyID, target.AWSSecretAccessKey, target.AWSSessionToken)
	}
	delete(raw, "aws_secret_access_key_env")
	if _, err := parseTargetWith(t, raw, func(k string) string { return env[k] }, nil); err == nil {
		t.Fatal("parseSettings(half AWS key pair) error = nil")
	}
}

func TestParseSettingsRejectsStaticVerificationResult(t *testing.T) {
	t.Parallel()
	raw := ociTargetConfig()
	raw["verification_result"] = "passed"
	_, err := parseTargetWith(t, raw, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "verification_result") {
		t.Fatalf("parseSettings() error = %v, want verification_result refusal", err)
	}
	if strings.Contains(err.Error(), "passed") {
		t.Fatalf("error quoted the configured value: %v", err)
	}
}

func TestParseSettingsBuildsCosignKeyPolicy(t *testing.T) {
	t.Parallel()
	raw := ociTargetConfig()
	raw["cosign_public_key_file"] = "/etc/eshu/cosign.pub"
	raw["verification_policy"] = "release-key"
	target, err := parseTargetWith(t, raw, nil, map[string][]byte{"/etc/eshu/cosign.pub": testPublicKeyPEM(t)})
	if err != nil {
		t.Fatalf("parseSettings() error = %v", err)
	}
	if target.Verification == nil || len(target.Verification.PublicKeys) != 1 || target.Verification.PolicyName() != "release-key" {
		t.Fatalf("Verification = %+v", target.Verification)
	}

	fromEnv := ociTargetConfig()
	fromEnv["cosign_public_key_env"] = "COSIGN_PUB"
	pub := string(testPublicKeyPEM(t))
	target, err = parseTargetWith(t, fromEnv, func(k string) string {
		if k == "COSIGN_PUB" {
			return pub
		}
		return ""
	}, nil)
	if err != nil || target.Verification == nil || target.Verification.PolicyName() != sigverify.ModeCosignKey {
		t.Fatalf("parseSettings(env key) = %+v, %v", target.Verification, err)
	}
}

func TestParseSettingsBuildsKeylessPolicy(t *testing.T) {
	t.Parallel()
	raw := ociTargetConfig()
	raw["sigstore_trusted_root_file"] = "/etc/eshu/trusted_root.json"
	raw["certificate_identity_regexp"] = `https://github\.com/example-org/.*`
	raw["certificate_oidc_issuer"] = "https://token.actions.githubusercontent.com"
	raw["require_transparency_log"] = true
	target, err := parseTargetWith(t, raw, nil, map[string][]byte{"/etc/eshu/trusted_root.json": testTrustedRoot(t)})
	if err != nil {
		t.Fatalf("parseSettings() error = %v", err)
	}
	policy := target.Verification
	if policy == nil || policy.TrustedRoot == nil || policy.CertificateIdentityRegexp == nil ||
		policy.CertificateOIDCIssuer != "https://token.actions.githubusercontent.com" || !policy.RequireTransparencyLog {
		t.Fatalf("Verification = %+v", policy)
	}
	if !policy.CertificateIdentityRegexp.MatchString("https://github.com/example-org/x") ||
		policy.CertificateIdentityRegexp.MatchString("prefix https://github.com/example-org/x") {
		t.Fatal("identity regexp is not anchored")
	}
}

func TestParseSettingsRejectsBadVerificationConfig(t *testing.T) {
	t.Parallel()
	root := testTrustedRoot(t)
	files := map[string][]byte{"/root.json": root, "/key.pub": testPublicKeyPEM(t), "/bad.pub": []byte("nope")}
	cases := map[string]map[string]any{
		"missing key file":    {"cosign_public_key_file": "/missing"},
		"bad key file":        {"cosign_public_key_file": "/bad.pub"},
		"key file and env":    {"cosign_public_key_file": "/key.pub", "cosign_public_key_env": "X"},
		"bad trusted root":    {"sigstore_trusted_root_file": "/key.pub", "certificate_identity": "a", "certificate_oidc_issuer": "b"},
		"keyless no issuer":   {"sigstore_trusted_root_file": "/root.json", "certificate_identity": "a"},
		"keyless no identity": {"sigstore_trusted_root_file": "/root.json", "certificate_oidc_issuer": "b"},
		"bad regexp":          {"sigstore_trusted_root_file": "/root.json", "certificate_identity_regexp": "(", "certificate_oidc_issuer": "b"},
		"identity no root":    {"certificate_identity": "a"},
		"non-bool require":    {"cosign_public_key_file": "/key.pub", "require_transparency_log": "yes"},
		"sbom with policy":    {"cosign_public_key_file": "/key.pub", "artifact_kind": "sbom", "document_format": "cyclonedx"},
	}
	for name, extra := range cases {
		raw := ociTargetConfig()
		for k, v := range extra {
			raw[k] = v
		}
		_, err := parseTargetWith(t, raw, func(string) string { return "" }, files)
		if err == nil {
			t.Fatalf("%s: parseSettings() error = nil", name)
		}
		if strings.Contains(err.Error(), "/key.pub") || strings.Contains(err.Error(), "/missing") {
			t.Fatalf("%s: error quoted a configured value: %v", name, err)
		}
	}
}

// TestParseSettingsRejectsMalformedOCITarget proves a malformed oci_referrer
// target fails at setup, before any registry fetch, with an error that names
// the key and never echoes the configured value.
func TestParseSettingsRejectsMalformedOCITarget(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ key, value string }{
		"unknown provider":       {"provider", "quay-mirror"},
		"plain http registry":    {"registry", "http://insecure.example"},
		"registry with path":     {"registry", "ghcr.io/nested-path"},
		"invalid repository":     {"repository", "Upper Case Repo"},
		"short subject digest":   {"subject_digest", "sha256:abcdef"},
		"unknown referrer alg":   {"referrer_digest", "md5:" + strings.Repeat("a", 32)},
		"uppercase subject hex":  {"subject_digest", "sha256:" + strings.Repeat("A", 64)},
		"referrer missing alg":   {"referrer_digest", strings.Repeat("b", 64)},
		"repository with spaces": {"repository", "example-org/ app"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			raw := ociTargetConfig()
			raw[tc.key] = tc.value
			_, err := parseTargetWith(t, raw, func(string) string { return "" }, nil)
			if err == nil {
				t.Fatalf("parseSettings() error = nil, want a setup error for %s", tc.key)
			}
			if !strings.Contains(err.Error(), tc.key) {
				t.Fatalf("error %q does not name the key %s", err, tc.key)
			}
			if strings.Contains(err.Error(), tc.value) {
				t.Fatalf("error %q echoes the configured value", err)
			}
		})
	}
}
