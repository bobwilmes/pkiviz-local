# Architecture

PKIViz is a local, non-mutating command-line prototype. It requires no web
service, database, API keys, daemon, or root access at runtime.

```mermaid
flowchart TD
    A[Local leaf and untrusted intermediates] --> D[Parse certificate inventory]
    B[Explicit self-signed trust anchors] --> D
    C[Optional TLS capture] --> D
    D --> E[Issuer DN index and direct signature checks]
    E --> F[Enumerate candidate paths]
    F --> G[OpenSSL verify at evaluation date]
    H[Local CRLs] --> I[CRL inspection and full-chain check]
    F --> I
    J[JSON policy profiles] --> K[Evaluate per-path deadline and rules]
    G --> L[Combine configured results]
    I --> L
    K --> L
    F --> K
    L --> M[JSON report]
    L --> N[Graphviz DOT and SVG]
```

The certificate identity is its SHA-256 fingerprint. An issuer relationship is
a candidate only when the subject/issuer distinguished names agree and the
certificate signature verifies against the issuer public key. Trust paths
terminate at explicitly trusted self-signed CA certificates, not a CA simply
because it signs a leaf. Cross-signatures can create alternate paths.

OpenSSL is invoked without the ambient system trust store using a temporary
set of inputs for each candidate. CRLs are inspected independently and, when
supplied, OpenSSL performs full-chain CRL checking. Missing or stale CRLs fail
when configured; without supplied CRLs the report explicitly marks revocation
as unchecked.

A path must pass baseline validation, requested revocation checks, and the
selected policy to be marked usable. The overall result is usable if at least
one candidate is usable. The report preserves individual path errors and
policy hits rather than treating one rejected route as a failure of every route.

## Exit status

- 0: at least one usable configured candidate
- 1: malformed input, analysis limit, missing tool, or rendering error
- 2: no usable configured candidate

## Boundaries

Explicit anchors only; no ambient or browser trust-store membership checks.
A TLS capture is the server's current presented chain, not a full picture of
alternate client/CDN routes. OpenSSL verification behavior is not identical
to browser policy. The candidate search is bounded to 20 certificates in a path
and 5000 explored branches. Unsupported algorithms cannot establish a verified
signature link. A CRL's update window is not a prediction of future revocation.

The program never edits inputs, requests certificate issuance, changes trust
stores or sends reports to other services. Runtime artifacts are written only
to a new output directory and transient verification files.
