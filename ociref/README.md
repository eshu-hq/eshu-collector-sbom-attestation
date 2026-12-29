# ociref

Bounded read-only OCI Distribution referrer discovery and fetch client for container image SBOMs and attestations.

- Authenticates anonymously, via Bearer/Basic `WWW-Authenticate` challenges, or via AWS ECR `GetAuthorizationToken` (SigV4 static, web identity / IRSA, or container credentials).
- Discovers referrers through `/v2/<repo>/referrers/<digest>` (with OCI 1.0 tag-schema fallback) and verifies every manifest and blob digest against explicit byte limits.
- Supports `Client.Index` for host scope cursor freshness checks without downloading manifests or blobs.
