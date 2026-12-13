// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package runtime

import (
	"errors"
	"strings"
	"time"

	"github.com/eshu-hq/eshu-sdk/factschema"
	sbomv1 "github.com/eshu-hq/eshu-sdk/factschema/sbom/v1"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/document"
	"github.com/eshu-hq/eshu-collector-sbom-attestation/sigverify"
)

// warningReasonSignatureVerificationFailed classifies the sbom.warning that
// carries a failed verification's bounded reason next to the verification
// fact.
const warningReasonSignatureVerificationFailed = "signature_verification_failed"

// unwrappedAttestation is a fetched attestation after DSSE/bundle detection:
// the statement bytes to parse and, when there is anything to report, the
// verification outcome.
type unwrappedAttestation struct {
	statement    []byte
	verification *sigverify.Result
	err          error
}

// unwrapAttestation detects a DSSE envelope or Sigstore bundle around raw.
// A signed document yields its payload as the statement and a verification
// result (unverified when policy is nil). A bare statement yields itself and
// a failed result only when policy demands a signature. A malformed
// envelope yields err, so the statement is reported malformed rather than
// parsed from bytes nobody signed.
func unwrapAttestation(raw []byte, policy *sigverify.Policy) unwrappedAttestation {
	signed, err := sigverify.Unwrap(raw)
	switch {
	case err == nil:
		result := sigverify.Verify(signed, policy)
		return unwrappedAttestation{statement: signed.Envelope.Payload, verification: &result}
	case errors.Is(err, sigverify.ErrNotSigned):
		out := unwrappedAttestation{statement: raw}
		if result, ok := sigverify.Unsigned(policy); ok {
			out.verification = &result
		}
		return out
	default:
		return unwrappedAttestation{statement: raw, err: err}
	}
}

func attestationVerificationEnvelope(
	item workItem,
	target TargetConfig,
	result sigverify.Result,
	statementID string,
	statementDigest string,
	sourceURI string,
	sourceRecordID string,
	observedAt time.Time,
) Envelope {
	status := string(result.Status)
	subject := strings.TrimSpace(target.SubjectDigest)
	payload := map[string]any{
		"statement_id":         statementID,
		"statement_digest":     statementDigest,
		"verification_result":  status,
		"verification_status":  status,
		"verification_policy":  result.Policy,
		"verification_subject": subject,
	}
	typed := sbomv1.SignatureVerification{
		StatementID:             statementID,
		StatementDigest:         stringPtr(statementDigest),
		VerificationResult:      stringPtr(status),
		VerificationStatus:      stringPtr(status),
		VerificationPolicy:      stringPtr(result.Policy),
		VerificationSubject:     stringPtr(subject),
		DSSEEnvelopeVerified:    result.EnvelopeVerified,
		VerifierIdentity:        optionalString(result.VerifierIdentity),
		Issuer:                  optionalString(result.Issuer),
		SubjectAlternativeName:  optionalString(result.SubjectAlternativeName),
		RekorLogIndex:           result.RekorLogIndex,
		RekorLogID:              optionalString(result.RekorLogID),
		RekorIntegratedTime:     optionalString(result.RekorIntegratedTime),
		TransparencyLogVerified: result.TransparencyLogVerified,
	}
	addOptional(payload, "dsse_envelope_verified", typed.DSSEEnvelopeVerified)
	addOptional(payload, "verifier_identity", typed.VerifierIdentity)
	addOptional(payload, "issuer", typed.Issuer)
	addOptional(payload, "subject_alternative_name", typed.SubjectAlternativeName)
	addOptional(payload, "rekor_log_index", typed.RekorLogIndex)
	addOptional(payload, "rekor_log_id", typed.RekorLogID)
	addOptional(payload, "rekor_integrated_time", typed.RekorIntegratedTime)
	addOptional(payload, "transparency_log_verified", typed.TransparencyLogVerified)
	mergeContractPayloadNoError(payload, func() (map[string]any, error) {
		return factschema.EncodeAttestationSignatureVerification(typed)
	})
	stableKey := stableID(document.AttestationSignatureVerificationFactKind, map[string]any{
		"statement_id":        statementID,
		"verification_policy": result.Policy,
		"verification_result": status,
	})
	return runtimeEnvelope(item, target, document.AttestationSignatureVerificationFactKind, stableKey, sourceRecordID, sourceURI, observedAt, payload)
}

func verificationWarningEnvelope(
	item workItem,
	target TargetConfig,
	statementID string,
	sourceURI string,
	sourceRecordID string,
	observedAt time.Time,
	reason string,
) Envelope {
	summary := "attestation signature verification failed: " + reason
	payload := map[string]any{
		"statement_id": statementID,
		"reason":       warningReasonSignatureVerificationFailed,
		"summary":      summary,
	}
	mergeContractPayloadNoError(payload, func() (map[string]any, error) {
		return factschema.EncodeSBOMWarning(sbomv1.Warning{
			StatementID: stringPtr(statementID),
			Reason:      stringPtr(warningReasonSignatureVerificationFailed),
			Summary:     stringPtr(summary),
		})
	})
	stableKey := stableID(document.SBOMWarningFactKind, map[string]any{
		"reason":       warningReasonSignatureVerificationFailed,
		"statement_id": statementID,
	})
	return runtimeEnvelope(item, target, document.SBOMWarningFactKind, stableKey, sourceRecordID, sourceURI, observedAt, payload)
}

// addOptional sets key only for a non-nil pointer, so "not checked" stays
// absent instead of reading as false, 0, or "".
func addOptional[T any](payload map[string]any, key string, value *T) {
	if value != nil {
		payload[key] = *value
	}
}

func optionalString(value string) *string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return &value
}
