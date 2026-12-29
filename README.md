# eshu-collector-sbom-attestation

Eshu keeps track of what your software is made of, and this little helper reads the paperwork. You point it at one SBOM or attestation document, it fetches and parses that document, and it hands Eshu a tidy, checked summary of what's inside. It only ever reads. Creating or signing documents isn't its job.

Inside Eshu's end-to-end context graph, this collector supplies the supply-chain evidence that lets Eshu link SBOM packages and SLSA/in-toto attestations to container images, source repositories, and CVEs (see [Supply-Chain Traceability](https://github.com/eshu-hq/eshu/blob/main/docs/public/supply-chain-traceability.md) in the [central Eshu documentation](https://github.com/eshu-hq/eshu/blob/main/docs/public/index.md)).

What you get:

- CycloneDX and SPDX SBOMs turned into parts, dependency links, and outside references
- in-toto attestations, including SLSA build history, with DSSE and Sigstore signatures checked against your trust policy
- Warnings as facts, so one messy corner of a document doesn't sink the whole read
- Every fact labelled with where it came from, at confidence `reported`
- No database access at all. Eshu's host checks and stores everything

```mermaid
flowchart LR
  A["Your SBOM or attestation URL"] --> B["This collector"] --> C["Eshu host"] --> D["Eshu core"]
```

Reach for it when the documents already exist, at known web addresses or attached to container images in an OCI registry, and you want Eshu to read them on its own schedule. It can check attestation signatures against a Cosign key or a Sigstore trusted root. Skip it if you need to build an SBOM from scratch or sign something.

## How Eshu runs it

The host starts the program for one claim at a time.
It sends one bounded `collector-sdk/v1alpha1` request on stdin and reads one result from stdout.
The collector fetches just the one document the claim names.
Then the host validates the result and commits it, and the collector exits having stored nothing itself.

In other words, there's no long-running service to babysit here.
You enable it, Eshu calls it claim by claim, and each call either
comes back with checked facts or with a plain explanation of why not.
If that loop is new to you, the concepts page in the table below
walks through one claim from start to finish.

## Required permissions and least-privilege scopes

This collector is strictly read-only. It never pushes images, writes documents, signs artifacts, or connects to Eshu databases. Credentials are passed only by `*_env` environment-variable references (inline credentials and URL userinfo are rejected).

| Target mode / provider | Least-privilege permission or scope | Credential configuration |
| --- | --- | --- |
| `configured_source` (HTTPS URL) | Read-only HTTP `GET` on the single configured `document_url` | Anonymous, `bearer_token_env`, or `username_env` + `password_env` |
| `oci_referrer` (`provider: oci`) | Pull-only repository scope (`repository:<repository>:pull`) for `GET /v2/<repository>/referrers/<digest>`, `/manifests/...`, and `/blobs/...` | Anonymous, `bearer_token_env`, or `username_env` + `password_env` |
| `oci_referrer` (`provider: ghcr`) | Read-only package pull (`read:packages`) for private images; none for public images | Anonymous, `bearer_token_env`, or `username_env` + `password_env` |
| `oci_referrer` (`provider: ecr`) | IAM `ecr:GetAuthorizationToken` (`Resource: "*"`) plus repository-scoped pull permissions (`ecr:BatchGetImage`, `ecr:GetDownloadUrlForLayer`, and `ecr:BatchCheckLayerAvailability` if required by policy) | `aws_access_key_id_env` + `aws_secret_access_key_env` (+ optional `aws_session_token_env`), worker `AWS_*` env vars, IRSA (`sts:AssumeRoleWithWebIdentity`), or ECS/EKS Pod Identity container credentials; do not set registry credentials |
| Local filesystem | Read-only access only for optional verification files (`cosign_public_key_file`, `sigstore_trusted_root_file`) and AWS workload token files (`AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`). Production runs fetch SBOMs and attestations over HTTPS, not local file paths (local fixtures are test-only). `collector seed --dest <dir>` writes only to `<dir>`. | File paths in target config or AWS workload-identity env vars |

See [Configuration reference](docs/reference/configuration.md#credentials) for full credential guardrails and `oci_referrer` behavior.

## Documentation

Start at the [documentation index](docs/README.md) if you'd like a map, or jump straight to what you need:

| Guide | What you will find |
| --- | --- |
| [Getting started](docs/getting-started/README.md) | The fastest honest path from a fresh checkout to something working |
| [Concepts](docs/concepts/README.md) | What it collects, how a claim plays out, and a worked example from the fixtures |
| [Guides](docs/guides/README.md) | Seeding, operating, and troubleshooting, plus how releases work |
| [Configuration reference](docs/reference/configuration.md) | Every config key, credentials, and the size limits |
| [Fact kinds reference](docs/reference/facts.md) | Every fact kind it can return, mirroring the manifest |
| [Telemetry reference](docs/reference/telemetry.md) | OTEL bootstrap, `eshu_dp_sbom_attestation_*` metrics, spans, canonical logs, and env vars |
| [Architecture](docs/architecture/README.md) | Where it sits inside Eshu, what it's made of, and the versions it pins |
| [Diagrams](docs/diagrams/README.md) | System context, claim lifecycle, and deployment, each with a text version |
| [Examples](examples/README.md) | The real sample files in this repo and what each one is for |

## Related projects

- [Central Eshu documentation](https://github.com/eshu-hq/eshu/blob/main/docs/public/index.md) is the main documentation hub, including [Supply-Chain Traceability](https://github.com/eshu-hq/eshu/blob/main/docs/public/supply-chain-traceability.md), [Start Here](https://github.com/eshu-hq/eshu/blob/main/docs/public/start-here.md), and [Collector and Reducer Readiness](https://github.com/eshu-hq/eshu/blob/main/docs/public/reference/collector-reducer-readiness.md).
- [Eshu core](https://github.com/eshu-hq/eshu) runs this collector and owns the final say on what's stored.
- [eshu-sdk](https://github.com/eshu-hq/eshu-sdk) holds the shared collector and fact-schema modules.
- [eshu-deploy](https://github.com/eshu-hq/eshu-deploy) has deployment examples you can copy from.
- [Repository Map](https://github.com/eshu-hq/eshu/blob/main/REPOSITORIES.md) lists all repositories across the Eshu organization.

## Development

Run `make ci` and you're running the same lint, test, and race checks that CI runs.
[CONTRIBUTING.md](CONTRIBUTING.md) covers setup in a bit more detail,
including the tools you'll want installed first. See also
[config.example.yaml](config.example.yaml) for a copy-paste activation config.

## Contributing, security, and license

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) first, and keep credentials as environment references, never inline values. If you spot a security issue, please don't file it as a public issue. Report it through [GitHub Private Vulnerability Reporting](https://github.com/eshu-hq/eshu/security/advisories/new); see the organization [SECURITY.md](https://github.com/eshu-hq/.github/blob/main/SECURITY.md) for the full policy. This project is MIT licensed. See [LICENSE](LICENSE).
