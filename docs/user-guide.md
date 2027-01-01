# PKIViz — User Guide
**Version 0.1.1 | Prototype | January 1, 2027**

DNSViz-inspired, local X.509 dependency analysis for Ubuntu 24.04 under WSL2.
Read-only with respect to input certificates, trust stores, CRLs and servers.
No installation into system PKI, no certificate enrollment, no database writes.
Only an explicitly requested `--host` initiates a TLS connection. All reports
remain local unless you choose to share them.

## Install
For native Windows, macOS and Ubuntu installer scripts, see [Cross-platform installation](install.md). The manual steps below are for Ubuntu/WSL2.
Copy the ZIP to your WSL home directory (not into a CA or PostgreSQL directory).
Run from an ordinary user account. Administrator access is needed only to
install missing Ubuntu packages; these commands are for you to run, not
actions the prototype performs.

```bash
sudo apt update
sudo apt install python3 python3-venv openssl graphviz unzip
mkdir -p ~/tools
cd ~/tools
unzip /path/to/pkiviz-local-v0.1.1.zip
cd pkiviz-local
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python pkiviz.py --help
python -m unittest discover -s tests -v
```

Python 3.12 and OpenSSL 3.x target. Uses cryptography's direct certificate
signature verification and CRL inspection, the OpenSSL verify executable,
and Graphviz dot. Development environment: Python 3.12.16,
cryptography 50.0.0, OpenSSL 3.5.10, Graphviz 2.42.4.
Ubuntu 24.04's packaged OpenSSL 3.0 is the intended baseline but was not
independently tested here. No Python package installation is performed by
PKIViz itself. For a controlled environment, pin and review the exact wheel
versions and hashes before installing.

## First run — synthetic PKI
Included examples/demo-input/ contains public synthetic certificates and CRLs, no
private keys. Alternatively generate a fresh synthetic bundle using
`python demo.py another-demo`. Use a NEW output directory each invocation.

```bash
python pkiviz.py --leaf examples/demo-input/leaf.pem \
  --chain examples/demo-input/issuing.pem --trust examples/demo-input/root.pem \
  --crl examples/demo-input/crls.pem --hostname example.test \
  --profile chrome --at 2027-01-01 --out run-before

python pkiviz.py --leaf examples/demo-input/leaf.pem \
  --chain examples/demo-input/issuing.pem --trust examples/demo-input/root.pem \
  --crl examples/demo-input/crls.pem --hostname example.test \
  --profile chrome --at 2027-03-15 --out run-cutoff

explorer.exe "$(wslpath -w "$PWD/run-before/chain.svg")"
```

The leaf expires June 1, 2027. The intermediate uses P-256 and its
certificate signature uses SHA-384. The P-384 root and P-256 leaf themselves
do not trigger the CA-key rule. The first analysis reports a usable candidate;
the second reports no usable candidate although OpenSSL path validation passes.
The second command intentionally returns exit status 2. Compare examples/before/
and examples/cutoff/ included in this archive. Re-run with `--profile private`
and a new output directory to see that the public rule is not imported into
private policy.

## Public WebPKI — TLS server assessment
First export the relevant verified browser trust anchor(s) as PEM from an
authoritative source. Do not trust a root merely because a remote server
supplies it. The prototype requires explicitly supplied self-signed CA roots;
it does not download or decide membership of browser root programs.

```bash
python pkiviz.py --host example.com \
  --trust /path/to/verified-public-roots.pem \
  --profile chrome --at 2027-03-15 --out public-march15
```

This retrieves the chain presented **now**, then evaluates that snapshot at
the selected date. It neither predicts the hosting provider's future issuance nor
provides a browser trust guarantee. Check www, API and redirect hostnames
separately if applicable. Test the other certificate options offered to
different clients with separate captures, for example via OpenSSL
`--sigalgs ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384` or
`--sigalgs rsa_pss_rsae_sha256:rsa_pss_rsae_sha384`; a restrictive list
may cause a handshake failure. CDNs may select chains based on client
capabilities, geography and time. Include independently acquired missing
intermediates via `--chain`. No AIA fetching is performed. Use an authoritative
browser trust store snapshot when feasible; the Ubuntu OS bundle is not
a substitute for a browser's exact trust store. If a bundle contains non-self-
signed trust entries, export the appropriate self-signed anchors individually.

## Private PKI — PostgreSQL mTLS
Use copies of public certificates and CRLs, not private keys, and replace
the illustrative file names with your actual paths. No server connection is
needed. Use a dedicated working directory with permissions appropriate for
internal names and serials.

```bash
python pkiviz.py --leaf /path/to/postgres-server.pem \
  --chain /path/to/issuing-ca.pem --trust /path/to/root-ca.pem \
  --crl /path/to/combined-crls.pem --require-crl \
  --purpose sslserver --hostname postgres.example.test \
  --profile private --at 2027-03-15 --out postgres-future

python pkiviz.py --leaf /path/to/postgres-client.pem \
  --chain /path/to/issuing-ca.pem --trust /path/to/root-ca.pem \
  --crl /path/to/combined-crls.pem --require-crl \
  --purpose sslclient --profile private --out postgres-client-check
```

OpenSSL validates the certificate path and purpose; this is not a test of
PostgreSQL pg_hba.conf, SCRAM, CN/role mapping, TLS negotiation or server
configuration. For a future date, current CRLs can become stale. Generate
new CRLs only through the usual authorized CA process, not through PKIViz.

## Policy provenance and configuration
The supplied policy is a January 1, 2027 snapshot, not a live policy feed.
The rule applies to the **public key inside a CA certificate in the candidate
path**, including its root, not merely to the signature algorithm or end
entity key. The scope is public TLS server authentication; choose the browser
profile only for a chain intended to terminate in that root program.

| Profile | Planning cutoff | Primary announcement |
|---|---|---|
| Chrome | 2027-03-15 00:00 UTC | [Chrome Root Program, December 3](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o), [private CA clarification](https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/CncDkKI6ivc) |
| Firefox | March 15, 2027 | [Mozilla announcement, December 10](https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c) |
| Edge | By March 15, 2027 | [Microsoft Edge guidance](https://learn.microsoft.com/microsoft-edge/web-platform/post-quantum-cryptography) |
| Apple | March 15, 2027 | [Apple Root Program policy, section 1.7.1](https://github.com/apple/apple-root-program/blob/main/policy.md) |
| Private | None preloaded | Local approved standards must be supplied separately |

Chrome expects enforcement in v164+. For announcements specifying only the
date, midnight UTC is a conservative planning assumption, not a verified
rollout instant. Edge's wording is "by" March 15; earlier enforcement is possible.
Apple also imposes a January 15, 2027 subscriber issuance restriction on
P-256 CA keys; that is not the same as the March trust block and this prototype
does not implement CA issuance compliance. Apple's block covers more than TLS;
this prototype only models TLS. The [Cloudflare update](https://blog.cloudflare.com/pq-your-domain/)
also identifies a Windows February 23 deadline, but the separate Windows trust
program cutoff was not independently established from a primary Microsoft
notice here, and is intentionally not encoded. GTS's own CA-specific revocation
plans are [documented separately](https://developers.google.com/public-key-infrastructure/updates/december2026-issuing-ca-defaults).
No claim is made that these are exhaustive policies or guaranteed future dates.
Review before relying on them; re-check root-program notices regularly.

To add an internal rule, copy policies.json into a new file, edit the private
array, and invoke `--policy local-policies.json --profile private`. Example
entry (illustrative only, NOT an approved organizational deadline):

```json
{
  "id": "example-private-ca-migration",
  "match": "p256-ca",
  "deadline": "2028-01-01T00:00:00Z",
  "source": "Proposed internal policy; replace with approved source",
  "status": "illustrative"
}
```

Supported matches: p256-ca, p256-leaf, rsa-ca-under-3072,
rsa-leaf-under-3072 and sha1-signature (matches every path certificate's
signature digest, including the anchor). Rules supplied in the selected
profile are enforced at their configured deadline whether status says
proposed or approved; use only approved rules for actual policy decisions.
No implied internal deadlines are preloaded. Public profiles can be edited
through a separate policy file. Rule source/status are included in each hit.

## Outputs and interpretation
* report.json: fingerprints (SHA-256), subjects/issuers, key type/size/curve,
  signature OID/digest, time windows, SANs, EKUs, candidate paths, verified
  signature edges, policy matches, OpenSSL and CRL diagnostics.
* chain.dot and chain.svg: issuer-to-subject graph. Green certificate nodes
  are on at least one usable candidate, orange indicate a pending policy
  cutoff, red indicate an active policy cutoff or invalid evaluation time,
  gray are other certificates. Blue CRLs have a fresh window and a candidate
  signer with a valid signature and suitable key usage. Red CRLs lack that
  evidence. Green solid edges indicate direct signature verification, not
  trust; dashed red edges fail signature validation; dotted lines link CRLs.
* Per-path operational_deadline is the minimum of certificate expirations
  and matching policy dates. It is a planning bound, NOT a guarantee of
  continued operation, and intentionally does not include CRL nextUpdate
  (a renewable artifact). Consult CRL freshness and revocation independently.
* Every candidate must end at a user-supplied self-signed anchor. Candidate
  branches are based on issuer DN and actual signature verification, not
  name matching alone. OpenSSL performs purpose, validity, hostname (when
  provided), constraints and chain validation on each candidate. When
  supplied, CRLs are checked using OpenSSL -crl_check_all as well as separately
  inspected for their signature, update times, signer usage and entries.
* candidate_usable means at least one candidate passed **the configured**
  checks. Without CRLs, the status does not establish revocation and
  crl_valid is null. Supplying CRLs opts into full-chain CRL checking, so
  missing or stale issuer CRLs fail that candidate. --require-crl fails
  when none are supplied. No OCSP, CRL download, indirect/delta CRL-specific
  interpretation, or revocation freshness beyond the available snapshot.
* Exit codes: 0 usable candidate; 2 none; 1 input/tool/error. Output
  directories are new (mode 0700 on Linux); no overwrites. If rendering
  fails after JSON output, preserve the diagnostics and use a new directory
  for retry. Paths are limited to 20 certificates / 5000 explored branches.
* This is not a full RFC 5280 or browser emulator: OpenSSL trust semantics,
  browser-specific root constraints, CT, network fetch, policies, application
  revocation logic, PQC negotiation, native trust stores and browser version
  rollout may differ. Unsupported key/signature algorithms cannot establish
  a verified chain; inventory may report unsupported. No MTC or PQ handshake
  assessment. The graph only covers locally supplied material, not all CT
  certificates or every alternative chain available worldwide. Keep reports
  private. Do not use this prototype as the sole basis for compliance signoff.

## Contents and test
pkiviz.py, policies.json, requirements.txt, demo.py, tests/, docs/test-results.txt,
examples/demo-input/, examples/before/, examples/cutoff/. Test suite creates independent
synthetic keys in memory, tests no real infrastructure, and does not export
private keys. The live capture path is optional and not tested against
any external endpoints in development.
