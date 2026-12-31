// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package document

// All eight SBOM and attestation fact kinds share schema 1.1.0
// (SBOMAttestationSchemaVersionV1); producer grant enforcement lives host-side.

const (
	// SBOMDocumentFactKind identifies one parsed or attempted SBOM document.
	SBOMDocumentFactKind = "sbom.document"
	// SBOMComponentFactKind identifies one component from an SBOM document.
	SBOMComponentFactKind = "sbom.component"
	// SBOMDependencyRelationshipFactKind identifies one SBOM dependency edge.
	SBOMDependencyRelationshipFactKind = "sbom.dependency_relationship"
	// SBOMExternalReferenceFactKind identifies one SBOM external reference.
	SBOMExternalReferenceFactKind = "sbom.external_reference"
	// AttestationStatementFactKind identifies one in-toto statement envelope.
	AttestationStatementFactKind = "attestation.statement"
	// AttestationSLSAProvenanceFactKind identifies one SLSA provenance predicate.
	AttestationSLSAProvenanceFactKind = "attestation.slsa_provenance"
	// AttestationSignatureVerificationFactKind identifies one signature verification result.
	AttestationSignatureVerificationFactKind = "attestation.signature_verification"
	// SBOMWarningFactKind identifies non-fatal SBOM or attestation warnings.
	SBOMWarningFactKind = "sbom.warning"

	// SBOMAttestationSchemaVersionV1 is the shared schema version for all
	// eight kinds.
	SBOMAttestationSchemaVersionV1 = "1.1.0"
)

// SBOMAttestationFactKinds returns the eight fact kinds this collector emits.
func SBOMAttestationFactKinds() []string {
	return []string{
		SBOMDocumentFactKind,
		SBOMComponentFactKind,
		SBOMDependencyRelationshipFactKind,
		SBOMExternalReferenceFactKind,
		AttestationStatementFactKind,
		AttestationSLSAProvenanceFactKind,
		AttestationSignatureVerificationFactKind,
		SBOMWarningFactKind,
	}
}

// SBOMAttestationSchemaVersion returns the schema version for one fact kind.
func SBOMAttestationSchemaVersion(factKind string) (string, bool) {
	switch factKind {
	case SBOMDocumentFactKind,
		SBOMComponentFactKind,
		SBOMDependencyRelationshipFactKind,
		SBOMExternalReferenceFactKind,
		AttestationStatementFactKind,
		AttestationSLSAProvenanceFactKind,
		AttestationSignatureVerificationFactKind,
		SBOMWarningFactKind:
		return SBOMAttestationSchemaVersionV1, true
	default:
		return "", false
	}
}
