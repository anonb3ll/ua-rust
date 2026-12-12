# Compliance Evidence Mapping Packs (`ua Evidence`)

> **Not legal advice.** Compliance packs in `packs/compliance/` are technical
> evidence mappings showing which hub ledger channels, bundle artifacts, and
> offline verifier claims provide evidence toward named control areas, together
> with explicit known gaps. They are not legal advice, audit guidance, or a
> compliance certification.

---

## Included Packs

| Pack ID | File | Scope |
|---|---|---|
| `soc2-cc6-cc7-cc8` | `packs/compliance/soc2-cc6-cc7-cc8.yaml` | AICPA SOC 2 Trust Services Criteria `CC6` (Logical Access), `CC7` (System Operations), `CC8` (Change Management) |
| `eu-ai-act-art12` | `packs/compliance/eu-ai-act-art12.yaml` | Regulation (EU) 2024/1689 Article 12 Record-Keeping (with Digital Omnibus Reg. (EU) 2026/1744 schedule caveat) |
| `iso-42001` | `packs/compliance/iso-42001.yaml` | ISO/IEC 42001:2023 AIMS domain areas (`AIMS-LOG`, `AIMS-OVERSIGHT`, `AIMS-CHANGE`; no paywalled clause text) |

---

## How Pack Evaluation Works

The compliance pack evaluator (`ua_tools::families::compliance_packs`) operates
entirely offline against an exported `ua.evidence.bundle.v1` directory:

1. **Verifies the bundle first** via `ua_store::evidence_bundle::verify_bundle_dir`
   against the caller's trust store (`TrustStore`), preserving all 7 independent
   `ClaimReport` verdicts (`integrity`, `authorship`, `completeness`,
   `separation_of_duties`, `approvals`, `artifacts`, `anchor`).
2. **Validates the pack against `export_schema::CHANNEL_RULES`:** every
   `(channel, field)` cited by a pack control must exist in a
   `Disposition::Export` allow-list rule in `ua-store`, so packs cannot drift
   from the bundle export schema or cite stubbed channels as clear evidence.
3. **Evaluates each control** against the bundle's clear `ledger/events.jsonl`
   rows, `approvals/*.json`, `policy/revisions.json`, `artifacts/index.json`,
   `withheld.json`, and verifier claims, producing a structured JSON or Markdown
   report.
4. **Honest coverage classification** (never emits `"compliant"`):
   - `bundle_refused`: the underlying bundle failed offline verification (`verdict.ok == false`).
   - `evidenced`: bundle verified, one or more matching clear ledger events were found, and all linked verifier claims are `verified` or `not-applicable` with zero redacted events.
   - `evidenced_partial`: bundle verified with matching clear events, but one or more linked verifier claims are `partial` / `hub-asserted` / `unverified` or the bundle contains redacted events.
   - `no_matching_events`: bundle verified, but no clear ledger events in the bundle window matched the control's cited channels.

- **Offline-first, optional analytics sink:** Pack evaluation runs 100% offline against exported bundles with zero cloud dependency. Organizations that export compliance reports to a data warehouse can target the optional `ua_audit` dataset as a downstream reporting sink while keeping local bundles and the hub SQLite ledger authoritative.

---

## Pack YAML Schema (`schema_version: 1`)

Each pack is a strict YAML document (`#[serde(deny_unknown_fields)]`):

- `schema_version`: `1`
- `id`: unique pack slug (`soc2-cc6-cc7-cc8`, `eu-ai-act-art12`, `iso-42001`)
- `title`: human-readable pack title
- `framework`: `{ name, version, reference_date, sources: [...] }`
- `disclaimer`: mandatory non-legal-advice notice rendered at the top of every report
- `controls`: list of control mappings, each containing:
  - `id`, `title`, `description`, `status_note`
  - `evidence_events`: list of `{ channel, fields: [...], role }` (every `channel` and `field` verified against `export_schema::CHANNEL_RULES`)
  - `bundle_artifacts`: bundle files inspected for this control
  - `verdict_claims`: subset of `integrity | authorship | completeness | separation_of_duties | approvals | artifacts | anchor`
  - `query_hint`: reproducible command hint
  - `known_gaps`: explicit scope boundaries and stubbed-channel caveats
