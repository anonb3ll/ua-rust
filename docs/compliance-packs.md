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
entirely offline against an exported `ua.evidence.bundle` directory and is
exposed as the governed read-only operator tool `compliance_pack_report`
(registered in `ua_tools::families::evidence`):

```text
compliance_pack_report(pack="soc2-cc6-cc7-cc8", bundle_dir="<dir>", trust_file="<trust.json>", format="markdown")
```

All filesystem paths passed to the MCP tool (`bundle_dir`, `pack_path`, and
`trust_file`) must reside within the hub workspace; paths outside the workspace,
secret-named files, and symlinks are refused before opening. `expected_org_id`
defaults to the caller's organization, and bundles belonging to a different
organization are refused (`org_mismatch`).

A standalone `ua evidence compliance` CLI wrapper is a planned follow-up slice.

Evaluation proceeds in four steps:

1. **Verifies the bundle first** via `ua_store::evidence_bundle::verify_bundle_dir`
   against the caller's trust store (`TrustFile` / `BundleVerifyTrust`),
   preserving all 7 independent `ClaimReport` verdicts (`integrity`,
   `authorship`, `completeness`, `separation_of_duties`, `approvals`,
   `artifacts`, `anchor`). Subsequent reads of `manifest.json` and
   `ledger/events.jsonl` are hash-bound to the verified bundle digest so any
   concurrent mutation after verification refuses the bundle.
2. **Validates the pack against `export_schema::CHANNEL_RULES`:** every
   `(channel, field)` cited by a pack control must exist in a
   `Disposition::Export` allow-list rule in `ua-store`, and every control must
   mark at least one primary channel as `required: true`, so packs cannot drift
   from the bundle export schema or cite stubbed channels as clear evidence.
3. **Evaluates each control** against the bundle's clear `ledger/events.jsonl`
   rows, `approvals/*.json`, `policy/revisions.json`, `artifacts/index.json`,
   `withheld.json`, and verifier claims, producing a structured JSON or Markdown
   report. Each control row retains up to `MAX_SAMPLE_CITATIONS = 10` matching
   events in `sample_citations` as a **sample**, not an exhaustive listing
   (`matched_events_total` and `matched_by_channel` hold the full counts).
4. **Honest coverage classification** (never emits `"compliant"`):
   - `bundle_refused`: the underlying bundle failed offline verification (`verdict.ok == false`) or its hashed files changed between verification and read.
   - `evidenced`: bundle verified, one or more matching clear ledger events were found, every `required: true` channel on the control matched at least once (`missing_required_channels` is empty), and all linked verifier claims are `verified` or `not-applicable` with zero redacted events.
   - `evidenced_partial`: bundle verified with matching clear events, but one or more `required: true` channels had zero matches (listed in `missing_required_channels`), one or more linked verifier claims are `partial` / `hub-asserted` / `unverified`, or the bundle contains redacted events.
   - `no_matching_events`: bundle verified, but no clear ledger events in the bundle window matched the control's cited channels (`missing_required_channels` lists all required channels).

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
  - `evidence_events`: list of `{ channel, fields: [...], role, required: true|false }` (every `channel` and `field` verified against `export_schema::CHANNEL_RULES`; at least one entry per control must set `required: true`)
  - `bundle_artifacts`: bundle files inspected for this control (any missing files are reported in `missing_artifacts` in both JSON and Markdown)
  - `verdict_claims`: subset of `integrity | authorship | completeness | separation_of_duties | approvals | artifacts | anchor`
  - `query_hint`: reproducible `compliance_pack_report(...)` invocation hint
  - `known_gaps`: explicit scope boundaries and stubbed-channel caveats
