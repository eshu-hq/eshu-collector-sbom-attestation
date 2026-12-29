# runtime

Claim-driven document collection runtime and SDK wire conversion boundary.

- Validates target configurations, optional host/AMI subject overrides (`subject_kind` + `subject_id`), and source URL redaction.
- Emits in-toto attestation statement, SLSA provenance, signature verification, and warning envelopes, delegating SBOM parsing to `document/` and signature checks to `sigverify/`.
- Converts collected snapshots to `collector.Result` with a deterministic `Generation.FreshnessHint` content digest.
