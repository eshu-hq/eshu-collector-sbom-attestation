# Diagrams

Every diagram for this collector lives on this page, so we never end up with three slightly different copies of the same picture. Other pages link here instead of redrawing anything. Each picture comes with a plain-words version right underneath it, for screen readers and for anyone reading in a terminal.

## System context

Where this collector sits, and what it talks to.

```mermaid
flowchart LR
  A["Your SBOM or attestation URL"] --> B["This collector"] --> C["Eshu host process"] --> D["Eshu core"]
```

In words: a configured document URL feeds this collector, the collector hands its result to the Eshu host process, and the host passes checked facts on to Eshu core. The collector never talks to Eshu's database directly. Everything it knows leaves through that one result.

## Claim lifecycle

What happens between Eshu asking and Eshu storing.

```mermaid
sequenceDiagram
  participant H as Eshu host
  participant C as This collector
  participant S as Document server
  H->>C: one claim on stdin
  C->>S: fetch the one named document
  S-->>C: document bytes
  C-->>H: facts, or a failure class
  H->>H: validate and commit
```

In words: the host starts the collector for one claim and sends one bounded request on stdin. The collector does its one bounded read, turns the answer into facts (or into a failure class explaining why it couldn't), and writes one result to stdout. The host then validates and commits, and the collector process is done.

## Deployment and seed

How the binary gets from a published image into a component folder the host can run.

```mermaid
flowchart LR
  A["Published image (one static binary)"] --> B["collector seed --dest /component"] --> C["/component/collector plus manifest.yaml"] --> D["Eshu host runs one claim at a time"]
```

In words: the published image holds a single static binary and nothing else. Running it with `seed` copies that binary into the component folder as `collector` (mode 0755) and writes `manifest.yaml` beside it, stamping in the exact image reference when you pass one. After that, the Eshu host runs the seeded binary claim by claim, as shown in the lifecycle above.

## Auth and permissions

How credentials and local verification keys reach the collector without leaking into facts or logs.

```mermaid
flowchart LR
  ENV["Env refs / workload tokens / key files"] --> C["This collector (read-only)"]
  C -->|"GET / pull only"| SRC["Document URL or OCI registry"]
  SRC -->|"SBOM / DSSE / Sigstore bytes"| C
  C -->|"verified facts (no secrets)"| H["Eshu host (producer grants)"]
```

In words: optional registry tokens arrive via environment variables or AWS workload identity token files, and verification keys (`cosign_public_key_file`, `sigstore_trusted_root_file`) are read-only local files. The collector performs read-only HTTP `GET` or OCI pull calls only, verifies signatures locally, and returns facts with no secrets. The host accepts the 8 emitted fact kinds only with matching core producer grants (`grant.example.json`).
