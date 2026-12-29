# sigverify

Pure-Go standard-library verification for DSSE envelopes and Sigstore bundles carrying in-toto attestation statements.

- **Key mode:** verifies DSSE pre-authentication encoding signatures against configured Cosign PEM public keys (ECDSA, Ed25519, RSA).
- **Keyless mode:** validates Fulcio certificate chains, SAN/OIDC issuer policy, and Rekor signed entry timestamps (SET) against a Sigstore trusted root.
- Tampered or untrusted evidence yields a bounded `StatusFailed` result rather than leaking raw signature or certificate material.
