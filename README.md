# PKIViz

**Inspect X.509 certificate chains, visualize trust dependencies, and evaluate future cryptographic policy deadlines — locally.**

PKIViz is a small, read-only Python command-line prototype inspired by the dependency-oriented approach of DNSViz. It is not affiliated with DNSViz, any browser vendor, or certificate authority.

It combines Python's `cryptography`, OpenSSL, and Graphviz to answer a practical question: **Can a certificate chain that validates today become unacceptable before the leaf certificate expires?**

![Synthetic certificate chain before the policy cutoff](examples/before/chain.svg)

*Example only: a synthetic certificate chain with a P-256 issuing CA, evaluated against the announced Chrome policy before March 15, 2027. No production certificates are included.*

## Features

- Discover candidate paths through locally supplied X.509 certificates and explicit trust anchors.
- Verify cryptographic signatures and validate each candidate using OpenSSL.
- Inventory algorithms, curves, key sizes, signature OIDs, expiration dates, SANs and EKUs.
- Evaluate paths at future times and apply configurable key-policy deadlines.
- Inspect CRL signatures, validity windows and revocation status.
- Generate Graphviz DOT, SVG dependency graphs and structured JSON reports.
- Optionally retrieve a currently presented TLS chain from an explicitly named host.

## Quick start

**Supported installation targets:** Windows PowerShell (Windows 10/11),
macOS (Apple Silicon and Intel), and Ubuntu 24.04 / WSL2. Python 3.12,
OpenSSL 3.x and Graphviz are the tested baseline.

Clone the repository or download and extract the source archive first:

```bash
git clone https://github.com/bobwilmes/pkiviz-local.git
cd pkiviz-local
```

#### Windows PowerShell

```powershell
.\install.ps1 -InstallDependencies
.\pkiviz.ps1 --help
```

If Python, OpenSSL and Graphviz are already present, omit
`-InstallDependencies`. This option acquires missing native dependencies
through Windows Package Manager (winget). Run the reviewed local script
according to your organization's PowerShell execution policy; the project
does not change that policy. No activation is necessary.

#### macOS

```bash
bash install.sh --install-deps
bash pkiviz.sh --help
```

Automatic native dependency installation requires [Homebrew](https://brew.sh/).
The launcher locates Homebrew's OpenSSL 3 instead of the system LibreSSL.

#### Ubuntu / WSL2

```bash
bash install.sh --install-deps
bash pkiviz.sh --help
```

The optional flag installs Python, its venv module, OpenSSL and Graphviz
using apt. If dependencies are already available, omit the flag. All
installers create a repository-local `.venv`, install Python dependencies,
and run the offline test suite. No trust-store changes are performed.

For check-only mode, troubleshooting, package references, and native Windows
example commands, see [Cross-platform installation](docs/install.md).

### Run the synthetic demonstration

No network access, production certificates or private keys are needed.

```bash
bash pkiviz.sh \
  --leaf examples/demo-input/leaf.pem \
  --chain examples/demo-input/issuing.pem \
  --trust examples/demo-input/root.pem \
  --crl examples/demo-input/crls.pem \
  --hostname example.test \
  --profile chrome \
  --at 2027-01-01 \
  --out review-before
```

Open `review-before/chain.svg` in a browser. Inspect `report.json` for the
detailed path validation and policy results. Use a new output directory on
each invocation; existing output directories are never overwritten.

Repeat with `--at 2027-03-15 --out review-cutoff`. OpenSSL still validates
the demo chain, but the selected policy now rejects it (expected exit code 2).

![Synthetic certificate chain at the modeled cutoff](examples/cutoff/chain.svg)

The demonstration uses a P-384 root, P-256 intermediate and P-256 subscriber
certificate. The subscriber key itself is not the target of the modeled
CA-key policy.

### Assess your own certificate chain

Use only public certificates and CRLs — **do not supply private keys**.
Explicitly select a trust anchor from an authoritative source; do not
automatically trust a root presented by a remote server.

```bash
bash pkiviz.sh \
  --leaf server.pem --chain intermediates.pem --trust trusted-root.pem \
  --hostname server.example.test --profile private \
  --crl combined-crls.pem --require-crl \
  --at 2027-06-01 --out assessment
```

The `private` profile contains no preloaded browser cutoff rules. The public
profiles model an announced trust-policy snapshot; they are not authoritative
browser emulators and do not determine root program membership. See
[Policy model](docs/policies.md) and the [complete user guide](docs/user-guide.md)
for public TLS capture, private mTLS, examples, limitations and JSON fields.

## Project layout

| Path | Description |
|---|---|
| `pkiviz.py` | Read-only CLI, analysis engine and Graphviz renderer |
| `policies.json` | Editable, sourced policy profiles |
| `requirements.txt` | Python dependency |
| `demo.py` | Generate new synthetic certificates and CRLs without exporting keys |
| `examples/` | Synthetic sample inputs and rendered output |
| `tests/` | Automated offline regression tests |
| `docs/` | User guide, architecture, policy provenance and test results |

## Safety and scope

- Nothing is installed into a trust store or PKI server. No issuance, renewal,
  revocation, configuration change or deployment is performed.
- Analysis is offline by default. Only an explicitly requested `--host`
  initiates a network connection.
- `candidate_usable` means at least one path passed configured checks, not
  that the site will be accepted by every browser. CRL checks are not performed
  when no CRLs are supplied unless explicitly required.
- The prototype does not implement complete browser root-store rules,
  Certificate Transparency, OCSP, AIA retrieval, MTCs or PQC TLS negotiation.
- Reports may expose internal hostnames and certificate details. Keep
  production reports private and do not submit them with public issues.
- Do not use this prototype as the sole basis for compliance signoff.

## Development

The initial release passed 21 offline regression tests. See
[architecture](docs/architecture.md), [test results](docs/test-results.txt),
[contributing](CONTRIBUTING.md), and [security reporting](SECURITY.md).
The GitHub Actions workflow is configured to run the offline tests on Ubuntu, macOS and Windows on pushes and pull requests; hosted runs must be verified.

## License

MIT — see [LICENSE](LICENSE).
