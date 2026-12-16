# Per-organization approval ledger events and evidence bundle migration

Task #3106 (follow-up to #3102 slice B; prerequisite for #3107 deliverables).

This is a design. Code follows after the CTO read. Moving approval ledger writes out of `DEFAULT_ORG` touches the ledger boundary (`org_guard.rs`) and the evidence-export verification contract (`docs/evidence-export.md`), so the implementation PR is red tier and needs an exact-head go once reviewed.

## Today

The four approval ledger writes in `crates/ua-tools/src/approvals.rs` (`LEGACY_DEFAULT_EVENT_FILES` cap 4 at main `7f735c30`) append every organization's approval events to `DEFAULT_ORG` (`ORG-EVENT-DEFAULT`):

- `refused` (`approvals.rs:381`): `agent.approval.refused`
- `gate` (`approvals.rs:571`): `agent.approval.consumed`
- `park` (`approvals.rs:647`): `agent.approval.requested`
- `resolve` (`approvals.rs:1120`): `agent.approval.resolved`

Because another organization's rows sit in the default organization's ledger, `approvals.rs` currently strips non-default identities at write time: `ledger_label` writes `null` for `requested_by` and `resolved_by`, `put_pair` writes `null` for `requested_by_kind`/`_id` and `resolved_by_kind`/`_id`, and `ledger_originator` substitutes `NEUTRAL_ORIGINATOR` (`"system"`).

That forces `crates/ua-store/src/evidence_bundle/` to treat every non-default organization's approvals as unprovable in an `org` bundle:

- `snapshot.rs:577-579` counts every resolved approval of `org != DEFAULT_ORG` under `CLASS_APPROVALS_IN_DEFAULT_LEDGER` (`approvals_in_default_ledger`).
- `export.rs:911-918` stubs foreign approval rows in a default-org `org` bundle as `CLASS_CROSS_ORG_EVENTS`.
- `export.rs:1512`, `:1554` force `LABEL_PLACEHOLDER` in `hub` bundles and omit `requester_pair`, `resolver_pair`, `requester_pair_source`, `requested_id_source`, and `requester_pair_ref` for every `row_org != DEFAULT_ORG`.
- `verify.rs:3428-3450` refuses any receipt for `org_id != DEFAULT_ORG` that carries principal pairs or pair provenance fields.
- `verify.rs:3849-3861`, `:3909-3910` unconditionally mark `verdict.approvals = Unverified` and `verdict.separation_of_duties = NotApplicable` for every non-default `org` bundle.

## Design

### 1. Ledger writes (`crates/ua-tools/src/approvals.rs`)

Each of the four sites writes to the approval row's organization with its real labels, real originator, and real verified `(kind, id)` pairs:

| Site | Channel | Row org expression | Payload and originator change |
| --- | --- | --- | --- |
| `approvals.rs:381` (`refused`) | `agent.approval.refused` | `org` | `EventInput::new(org, REFUSED, r.payload(requested_by)).by(requested_by)` — `Refusal::payload` writes `requested_by` in clear without `ledger_label`. |
| `approvals.rs:571` (`gate`) | `agent.approval.consumed` | `org` | `EventInput::new(org, "agent.approval.consumed", event).by(&caller.label)` |
| `approvals.rs:647` (`park`) | `agent.approval.requested` | `org` | `EventInput::new(org, "agent.approval.requested", event).by(&caller.label)`; `requested_by` is `caller.label`; `put_pair` writes `(kind, id)` directly whenever `caller.actor_pair` is `Some` (absent when `None`, never nulled by org). |
| `approvals.rs:1120` (`resolve`) | `agent.approval.resolved` | `&row.org_id` | `EventInput::new(&row.org_id, "agent.approval.resolved", event).by(&caller.label)`; `resolved_by` is `resolver`; `put_pair` writes `(kind, id)` directly whenever `caller.actor_pair` is `Some`. |

**Keep shared helpers for remaining ORG-EVENT-DEFAULT families.** Other families (`skill_registry.rs`, `routines.rs`, `messaging.rs`, `managed_secrets.rs`, `harness_config/mod.rs`, `github/credentials.rs`, `notify.rs`, `relay/mod.rs`) still import `approvals::ledger_originator` and `approvals::NEUTRAL_ORIGINATOR`. Those stay public until their own migrations complete. The private `approvals::ledger_label` helper has no other callers and is removed.

**`org_guard.rs` ratchet.** Remove `("ua-tools/src/approvals.rs", 4)` from `LEGACY_DEFAULT_EVENT_FILES` and add `("ua-tools/src/approvals.rs", "org", 3)` and `("ua-tools/src/approvals.rs", "&row.org_id", 1)` to `EVENT_ORG_ALLOWED`.

### 2. Historical compatibility (immutable ledger boundary)

An upgraded hub's `event_log` is append-only and hash-chained, so pre-migration approval events for non-default organizations remain permanently in `DEFAULT_ORG` with `null` labels/pairs and `originator = "system"`, and previously exported checkpoints/bundles must keep verifying.

The hash-verified ledger event itself carries `org_id`. That gives a tamper-proof discriminator between legacy and migrated rows without touching live mutable tables:

```text
is_legacy_default_row(receipt_org, resolved_event_org) :=
    receipt_org != DEFAULT_ORG && resolved_event_org == DEFAULT_ORG
```

- **Default-organization `org` bundles** keep `row_owner` (`evidence_bundle/mod.rs`) unchanged: any pre-migration foreign `agent.approval.*` row still sitting in `DEFAULT_ORG` continues to be stubbed as `CLASS_CROSS_ORG_EVENTS`. Post-migration non-default approval rows sit in their own organization's ledger, so a default-org `org` bundle never reads them.
- **Snapshot withheld stamps (`snapshot.rs:523-580`)**: `ApprovalEventHistory` records the resolved event's `org_id` (`event_log.org_id`) alongside `seq` and `created_at`. For a non-default org checkpoint, `resolved_approval_stamps` adds an approval to `withheld_approval_stamps` (`CLASS_APPROVALS_IN_DEFAULT_LEDGER`) **only** when its resolved event sits in `DEFAULT_ORG` (or when no resolved event exists in `org`'s own ledger for a pre-migration row). Approvals resolved in `org`'s own ledger are exported in clear and are not counted as withheld.

### 3. Exporter changes (`crates/ua-store/src/evidence_bundle/export.rs`)

1. **`requested_events_up_to(conn, head_seq, target_org: Option<&str>)`** (`export.rs:1717`):
   - When `target_org` is `Some(org)` (`CheckpointClass::Org`), filter `AND org_id = ?` so `requester_pair_ref.org_seq` (`org_seq_of(conn, &row_org, row.seq)`) always resolves a row in `org`'s own ledger and never reads `DEFAULT_ORG` for another organization.
   - When `target_org` is `None` (`CheckpointClass::Hub`), scan all orgs up to `head_seq` using global `seq`.
2. **Receipt construction (`collect_approval_receipts`, `export.rs:1450-1699`)**:
   - Let `ev_org = ev_ref.org_id` (carried on `ApprovalEventRef` from the resolved event in the bundle) and `legacy_default = row_org != DEFAULT_ORG && ev_org == DEFAULT_ORG`.
   - Labels: `redact_for_hub` applies **only** when `class == CheckpointClass::Hub && legacy_default`. When the resolved event is in `row_org`'s own ledger, its labels are already recorded in clear in `ledger/events.jsonl` for both `org` and `hub` bundles, so the receipt carries the event's clear labels.
   - Principal pairs and provenance (`requester_pair`, `resolver_pair`, `requester_pair_source`, `requester_pair_ref`, `requested_id_source`): populated whenever `!legacy_default` (i.e. both `DEFAULT_ORG` approvals and migrated per-org approvals in `row_org`'s own ledger). Omitted (`None`) only when `legacy_default` is true.
   - Transition edge case (an approval requested in `DEFAULT_ORG` before upgrade and resolved in `org-b` after upgrade): in an `org-b` `org` bundle, `requested_events_up_to(..., Some("org-b"))` finds no requested event in `org-b`'s ledger and fails closed with `requester_pair_unavailable`, matching the existing fail-closed contract when a requested event is absent. Operators should resolve or expire pending non-default approvals before upgrading; a `hub` bundle still sees both rows across the global ledger.
3. **`collect_artifacts` (`export.rs:1217`)**:
   - Non-default `org` bundles now carry their own approval receipts (`inp.receipts_for`), so remove the `org_bundle_without_approvals` assumption that an `org` bundle never proves approvals. Keep `ordinal_revision_ids` keyed on `inp.revised_pos.is_empty() && inp.releases.is_empty()` until #3107 moves deliverable events out of `DEFAULT_ORG`.
4. **`collect_evidence_rows` (`export.rs:1775`)**:
   - Map `row.approval_id = row.approval_id.and_then(|aid| id_mapper.approval_id(aid))` for `org` bundles (matching `row.task_id`), so `evidence/rows.jsonl` carries dense organization-local approval ordinals and never leaks raw hub approval ids.

### 4. Verifier changes (`crates/ua-store/src/evidence_bundle/verify.rs`)

1. **Per-receipt pair rules (`verify.rs:3426-3560`)**:
   - Replace `let default_org = receipt.org_id == DEFAULT_ORG;` with `let legacy_default = receipt.org_id != DEFAULT_ORG && resolved_event.org_id == DEFAULT_ORG;`.
   - When `legacy_default` is true: keep the existing refusal if any of `requester_pair`, `resolver_pair`, `requester_pair_source`, `requester_pair_ref`, `requested_id_source` is set (`receipt_event_mismatch`).
   - When `!legacy_default`: enforce the exact same v2 pair binding, `requester_pair_source`, `requested_id_source`, and `requester_pair_ref` (`org_seq` in `org` bundles, `seq` in `hub` bundles) rules for non-default org receipts as for `DEFAULT_ORG` receipts.
2. **Claim verdicts (`verify.rs:3849-3925`)**:
   - Replace the hardcoded `org_without_approvals = class == Org && bundle_org_id != DEFAULT_ORG` with the withheld count: `let withheld_default = withheld.classes.get(CLASS_APPROVALS_IN_DEFAULT_LEDGER).copied().unwrap_or(0);`.
   - `withheld_default > 0 && receipts.is_empty()`: preserve the existing `Unverified` verdict for `approvals` and `NotApplicable` for `separation_of_duties` (pre-migration non-default `org` bundle).
   - `withheld_default > 0 && !receipts.is_empty()` (migration-spanning window): `verdict.approvals` is `Unverified` (reporting both the `receipts.len()` bound per-org receipts and the `withheld_default` pre-migration approvals still in `DEFAULT_ORG`); `verdict.separation_of_duties` still checks every approve in clear (any SoD violation still fails outright) and caps a clean result at `HubAsserted` noting the withheld pre-migration approvals.
   - `withheld_default == 0`: run the full `Verified` / `HubAsserted` / `NotApplicable` verification for both `verdict.approvals` and `verdict.separation_of_duties` (Check 7), identical to `DEFAULT_ORG`.

### 5. Documentation updates (`docs/evidence-export.md`)

Update the sections that state non-default organizations never record approval events in their own ledger:

- Remove "No approvals for a non-default organization" as a blanket rule and document per-org approval events vs. pre-migration `approvals_in_default_ledger` history.
- Update the receipt table (`requester_pair_source`, `requested_id_source`) to say "every organization whose approval events sit in its own ledger (excluding pre-migration `ORG-EVENT-DEFAULT` rows)".
- Document the migration-spanning window verdict and the transition note for pending non-default approvals across upgrade.

## Tests

Named tests written with the implementation PR:

- **Approvals tenant suite (`crates/ua-tools/tests/approvals_tenant.rs`)**:
  - `non_default_org_approval_events_land_on_row_org_with_labels_and_pairs`: `requested`, `resolved`, `consumed`, and `refused` for `org-b` all write `event_log.org_id = 'org-b'` with clear labels, non-system originator, and verified `(kind, id)` pairs; zero rows land on `DEFAULT_ORG`.
- **Evidence bundle suite (`crates/ua-store/tests/evidence_bundle.rs`)**:
  - `non_default_org_bundle_verifies_approvals_and_separation_of_duties`: an `org` bundle for `org-b` exports its own approval receipts with `requester_pair`/`resolver_pair`, `org_seq` refs, and verifies both `verdict.approvals == Verified` and `verdict.separation_of_duties == Verified`, with `approvals_in_default_ledger` absent (0).
  - `non_default_org_incremental_bundle_binds_ledger_requester_pair_by_org_seq`: an incremental `org-b` bundle starting after `requested` records `requester_pair_source = "ledger"` with `requester_pair_ref.org_seq` in `org-b`'s ledger and verifies cleanly; tampering `org_seq` or `head_hash` refuses.
  - `default_org_bundle_never_sees_migrated_non_default_approvals`: `org-b`'s migrated approval events do not appear in `default`'s `org` bundle (not even as `cross_org_events` stubs), while pre-migration `DEFAULT_ORG` rows for `org-b` still stub as `cross_org_events`.
  - `legacy_default_ledger_approval_rows_preserve_withheld_and_unverified_verdicts`: a fixture with pre-migration `org-b` approvals in `DEFAULT_ORG` keeps `approvals_in_default_ledger > 0`, `verdict.approvals == Unverified`, and refuses pairs on legacy rows; a migration-spanning window reports both bound receipts and withheld legacy count.
  - `hub_bundle_verifies_migrated_non_default_org_approval_pairs`: a `hub` bundle carries migrated `org-b` receipts with clear labels and verified pairs and checks Check 7 across both orgs.
- **Guard ratchet (`crates/ua-core/tests/org_guard.rs`)**:
  - `org_guard` passes with `ua-tools/src/approvals.rs` removed from `LEGACY_DEFAULT_EVENT_FILES` and pinned in `EVENT_ORG_ALLOWED`.

## Out of scope

- Moving `agent.deliverable.*` events out of `DEFAULT_ORG` and lifting `ua-deliverables::row_org` (task #3107, sequenced directly after this task).
- Rewriting historical `event_log` rows in `DEFAULT_ORG` (the ledger is append-only and hash-chained).
- Removing `approvals::ledger_originator` or `approvals::NEUTRAL_ORIGINATOR` while other families remain in `LEGACY_DEFAULT_EVENT_FILES`.
