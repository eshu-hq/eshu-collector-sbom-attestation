# document

Parses CycloneDX and SPDX 2.x JSON SBOM documents into reported-confidence Eshu fact envelopes (`sbom.document`, `sbom.component`, `sbom.dependency_relationship`, `sbom.external_reference`, `sbom.warning`).

- SPDX 3.0 JSON-LD and malformed JSON inputs fail closed with `parse_status="malformed"` and a `malformed_document` warning fact.
- Nested CycloneDX components and dependencies are flattened deterministically up to a bounded depth (64 levels).
- Source confidence is always `reported`; only Eshu core reducers promote documents to verified truth.
