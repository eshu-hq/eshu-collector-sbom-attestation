// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package document

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/urlredact"
)

// Canonical subject_kind values recognized by the Eshu SBOM attachment
// reducer (go/internal/reducer/sbomattest/host_subject.go).
const (
	// SubjectKindAMI identifies an AWS Machine Image (AMI) subject.
	SubjectKindAMI = "ami"
	// SubjectKindHost identifies a generic host subject.
	SubjectKindHost = "host"
	// SubjectKindEC2 is the EC2 instance synonym normalized to ec2_instance downstream.
	SubjectKindEC2 = "ec2"
	// SubjectKindEC2Instance identifies an AWS EC2 instance subject.
	SubjectKindEC2Instance = "ec2_instance"
	// SubjectKindVMHost identifies a virtual machine host subject.
	SubjectKindVMHost = "vm_host"
	// SubjectKindContainerImage identifies an OCI container image digest subject.
	SubjectKindContainerImage = "container_image"
)

// ValidateAndNormalizeSubject trims and normalizes an optional
// (subject_kind, subject_id) pair, failing closed if only one side is set,
// subject_kind is outside the supported vocabulary, or subject_id contains
// whitespace, control characters, credential-like values, or an identifier
// shape incompatible with subject_kind (AMI ID/ARN for ami, EC2 instance
// ID/ARN for ec2/ec2_instance, non-digest for host/vm_host, and content digest
// for container_image). Error messages never quote raw user input so sensitive
// material cannot reach diagnostic logs.
func ValidateAndNormalizeSubject(kind, id string) (string, string, error) {
	normalizedKind := strings.ToLower(strings.TrimSpace(kind))
	trimmedID := strings.TrimSpace(id)
	if normalizedKind == "" && trimmedID == "" {
		return "", "", nil
	}
	if normalizedKind == "" || trimmedID == "" {
		return "", "", fmt.Errorf("subject_kind and subject_id must both be set or both be empty")
	}
	if !isSupportedSubjectKind(normalizedKind) {
		return "", "", fmt.Errorf("unsupported subject_kind")
	}
	if hasWhitespaceOrControl(trimmedID) {
		return "", "", fmt.Errorf("subject_id must not contain whitespace or control characters")
	}
	if looksLikeCredentialSubjectID(trimmedID) {
		return "", "", fmt.Errorf("subject_id must not contain credential-like values")
	}
	if err := validateSubjectIDForKind(normalizedKind, trimmedID); err != nil {
		return "", "", err
	}
	return normalizedKind, trimmedID, nil
}

// IsHostSubjectKind reports whether kind identifies a non-container host or
// AMI subject rather than container_image.
func IsHostSubjectKind(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case SubjectKindAMI, SubjectKindHost, SubjectKindEC2, SubjectKindEC2Instance, SubjectKindVMHost:
		return true
	default:
		return false
	}
}

func isSupportedSubjectKind(kind string) bool {
	switch kind {
	case SubjectKindAMI, SubjectKindHost, SubjectKindEC2, SubjectKindEC2Instance, SubjectKindVMHost, SubjectKindContainerImage:
		return true
	default:
		return false
	}
}

func hasWhitespaceOrControl(value string) bool {
	for _, r := range value {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func looksLikeCredentialSubjectID(id string) bool {
	if urlredact.CarriesUserinfo(id) {
		return true
	}
	if strings.ContainsAny(id, "?#") {
		return true
	}
	lower := strings.ToLower(id)
	for _, marker := range []string{
		"password=",
		"passwd=",
		"secret=",
		"token=",
		"bearer=",
		"api_key=",
		"apikey=",
		"access_key=",
		"private_key=",
		"authorization=",
		"credential=",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	for _, prefix := range []string{"ghp_", "github_pat_", "glpat-", "xoxb-", "xoxp-"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	if strings.HasPrefix(id, "AKIA") && len(id) >= 16 {
		return true
	}
	if at := strings.IndexByte(id, '@'); at >= 0 {
		if !isDigestToken(id[at+1:]) {
			return true
		}
	}
	return false
}

func validateSubjectIDForKind(kind, id string) error {
	switch kind {
	case SubjectKindAMI:
		if !isValidAMIID(id) {
			return fmt.Errorf("subject_id for subject_kind %q must be an AMI ID or AMI ARN", kind)
		}
	case SubjectKindEC2, SubjectKindEC2Instance:
		if !isValidEC2InstanceID(id) {
			return fmt.Errorf("subject_id for subject_kind %q must be an EC2 instance ID or instance ARN", kind)
		}
	case SubjectKindHost, SubjectKindVMHost:
		if isDigestToken(id) {
			return fmt.Errorf("subject_id for subject_kind %q must not be a content digest", kind)
		}
	case SubjectKindContainerImage:
		if !isValidContentDigest(id) {
			return fmt.Errorf("subject_id for subject_kind %q must be a content digest", kind)
		}
	}
	return nil
}

func isValidAMIID(id string) bool {
	if isValidPrefixToken(id, "ami-") {
		return true
	}
	if strings.HasPrefix(id, "arn:") {
		if idx := strings.LastIndex(id, ":image/"); idx >= 0 {
			return isValidPrefixToken(id[idx+len(":image/"):], "ami-")
		}
	}
	return false
}

func isValidEC2InstanceID(id string) bool {
	if isValidPrefixToken(id, "i-") {
		return true
	}
	if strings.HasPrefix(id, "arn:") {
		if idx := strings.LastIndex(id, ":instance/"); idx >= 0 {
			return isValidPrefixToken(id[idx+len(":instance/"):], "i-")
		}
	}
	return false
}

func isValidPrefixToken(value, prefix string) bool {
	rest, ok := strings.CutPrefix(value, prefix)
	if !ok || rest == "" {
		return false
	}
	for _, r := range rest {
		if !isHostIDTokenRune(r) {
			return false
		}
	}
	return true
}

func isHostIDTokenRune(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_' || r == '-'
}

func isDigestToken(value string) bool {
	lower := strings.ToLower(strings.TrimSpace(value))
	return strings.HasPrefix(lower, "sha256:") ||
		strings.HasPrefix(lower, "sha512:") ||
		strings.HasPrefix(lower, "sha384:")
}

func isValidContentDigest(value string) bool {
	algo, hexPart, ok := strings.Cut(value, ":")
	if !ok {
		return false
	}
	var wantLen int
	switch strings.ToLower(algo) {
	case "sha256":
		wantLen = 64
	case "sha384":
		wantLen = 96
	case "sha512":
		wantLen = 128
	default:
		return false
	}
	if len(hexPart) != wantLen {
		return false
	}
	for _, r := range hexPart {
		if !isHexRune(r) {
			return false
		}
	}
	return true
}

func isHexRune(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
}
