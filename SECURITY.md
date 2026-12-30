# Security Policy

## Supported Versions

Security fixes target the latest tagged release and `main`.

| Version | Supported |
| ------- | --------- |
| Latest  | Yes       |
| Older   | No        |

## Reporting a Vulnerability

Do not open a public GitHub issue for security problems.

1. Use [GitHub private vulnerability reporting](https://github.com/eshu-hq/eshu-collector-sbom-attestation/security/advisories/new) or follow the [organization security policy](https://github.com/eshu-hq/.github/blob/main/SECURITY.md).
2. Include impact, reproduction steps, affected components, and any suggested mitigation.

## Security Expectations for `eshu-collector-sbom-attestation`

- Credentials are referenced by `*_env` names in stdin `Request.Config`,
  never passed inline or on argv, and never logged.
- Attestation and SBOM parsing is bounded: oversized, malformed, or
  undecodable predicates and documents are rejected or reported as warnings,
  never silently accepted as empty-but-present facts.
- Never commit credentials, tokens, or private keys to the repository or tests.
