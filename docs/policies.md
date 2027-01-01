# Public trust policy model

**Snapshot reviewed: 2027-01-01.** These are announced changes, not a live
policy feed or comprehensive browser trust implementation. Review vendor
announcements before relying on an analysis for an operational decision.

| Profile | Modeled deadline (UTC) | Primary source | Scope |
|---|---|---|---|
| chrome | 2027-03-15 00:00 | [Chrome Root Program announcement](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o) | Public TLS, CA keys including roots |
| firefox | 2027-03-15 00:00* | [Mozilla announcement](https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c) | Public TLS, CA keys including roots |
| edge | 2027-03-15 00:00* | [Microsoft Edge guidance](https://learn.microsoft.com/microsoft-edge/web-platform/post-quantum-cryptography) | Public TLS, CA keys including roots; planned by this date |
| apple | 2027-03-15 00:00* | [Apple Root Program policy §1.7.1](https://github.com/apple/apple-root-program/blob/main/policy.md) | Public TLS subset of Apple's broader CA-key block |
| private | None | Operator-controlled | Explicitly trusted private CAs; no public rule preloaded |

\* For announcements specifying only a date, midnight UTC is a planning
assumption, not an established exact rollout instant. Chrome expects
enforcement starting in version 164. Edge may enforce earlier than its
announced "by" date. Browser deployments may differ.

The policy matcher checks the **public key contained in each CA in the path**,
including the explicit trust anchor. A P-256 leaf is not blocked by the
modeled CA-key rule. A certificate's signature OID and contained public key
are separate facts; do not infer one from the other.
[Chrome explicitly clarified private trust scope](https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/CncDkKI6ivc).

Apple's January 15 restriction on CA issuance is separate from the March
trust cutoff; issuance compliance is not implemented. A separate Windows
February 23 date has been reported by [Cloudflare](https://blog.cloudflare.com/pq-your-domain/)
but was not independently established against a primary Windows Root Program
notice and is intentionally not encoded. CA-specific revocation schedules
may impose earlier deadlines; [Google Trust Services](https://developers.google.com/public-key-infrastructure/updates/december2026-issuing-ca-defaults)
is one example.

## Configuring rules

Copy `policies.json` to a separate file, adjust the profile and pass
`--policy custom-policies.json`. An illustrative (not authoritative)
private-profile rule:

```json
{
  "id": "internal-ca-curve-transition",
  "match": "p256-ca",
  "deadline": "2028-01-01T00:00:00Z",
  "source": "Replace with your approved internal policy reference",
  "status": "illustrative"
}
```

The supported match identifiers are `p256-ca`, `p256-leaf`,
`rsa-ca-under-3072`, `rsa-leaf-under-3072`, and `sha1-signature`.
The last checks the signature digest on each path certificate, including
the trust anchor. Dates must include a time zone unless written YYYY-MM-DD
(which means UTC midnight). Any rule loaded under the chosen profile is
enforced regardless of its status label, so distinguish illustrative
rules from authorized policy. Unknown matches and duplicate IDs fail closed.

A per-path deadline is the earliest of certificate expirations and applicable
policy dates. OpenSSL separately checks certificate validity, purpose and
hostnames. Current CRL freshness and revocation are checked independently:
CRL nextUpdate is not part of the planning deadline because CRLs are renewable.
A deadline is a bound, not a guarantee of trust.
