# Per-organization approval ledger events and evidence bundle migration

Task #3106 (follow-up to #3102 slice B; prerequisite for #3107 deliverables).

This is a design. Code follows after the CTO read. Moving approval ledger writes out of `DEFAULT_ORG` touches the ledger boundary (`org_guard.rs`) and the evidence-export verification contract (`docs/evidence-export.md`), so the implementation PR is red tier and needs an exact-head go once reviewed.

## Today

At main `7f735c30`, the four approval ledger writes in `crates/ua-tools/src/approvals.rs` (`org_guard.rs:342`, `LEGACY_DEFAULT_EVENT_FILES` cap 4) append every organization's approval events to `DEFAULT_ORG` (`ORG-EVENT-DEFAULT`):

- `refused` (`approvals.rs:390`, event at `:400`): `agent.approval.refused`
- `gate` (`approvals.rs:623`): `agent.approval.consumed`
- `park` (`approvals.rs:667`, event at `:705`): `agent.approval.requested`
- `resolve` (`approvals.rs:1317`): `agent.approval.resolved`

Because another organization's rows sit in the default organization's ledger, `approvals.rs` currently strips non-default identities at write time: `ledger_label` writes `null` for `requested_by` and `resolved_by` (including inside `Refusal::payload` at `:356-361`), `put_pair` writes `null` for `requested_by_kind`/`_id` and `resolved_by_kind`/`_id`, and `ledger_originator` substitutes `NEUTRAL_ORIGINATOR` (`"system"`).

That forces `crates/ua-store/src/evidence_bundle/` to treat every non-default organization's approvals as unprovable in an `org` bundle:

- `snapshot.rs:577-579` counts every resolved approval of `org != DEFAULT_ORG` under `CLASS_APPROVALS_IN_DEFAULT_LEDGER` (`approvals_in_default_ledger`).
- `export.rs:911-918` stubs foreign approval rows in a default-org `org` bundle as `CLASS_CROSS_ORG_EVENTS`.
- `export.rs:1512`, `:1554` force `LABEL_PLACEHOLDER` in `hub` bundles and omit `requester_pair`, `resolver_pair`, `requester_pair_source`, `requested_id_source`, and `requester_pair_ref` for every `row_org != DEFAULT_ORG`.
- `verify.rs:3442` refuses any receipt for `org_id != DEFAULT_ORG` that carries principal pairs or pair provenance fields.
- `verify.rs:3864`, `:3924` unconditionally mark `verdict.approvals = Unverified` and `verdict.separation_of_duties = NotApplicable` for every non-default `org` bundle.
- `verify.rs:4515-4564` (`verify_evidence_rows`) requires `row.approval_id.is_none()` on every `CheckpointClass::Org` row.

## Design

### 1. Ledger writes (`crates/ua-tools/src/approvals.rs`)

Each of the four sites writes to the approval row's organization with its real labels, real originator, and real verified `(kind, id)` pairs:

| Site (at `7f735c30`) | Channel | Row org expression | Payload and originator change |
| --- | --- | --- | --- |
| `approvals.rs:390` / `:400` (`refused`) | `agent.approval.refused` | `org` | `EventInput::new(org, REFUSED, r.payload(requested_by)).by(requested_by)` — `Refusal::payload` (`:356`, called only by `refused`) drops its `org` parameter and writes `requested_by` in clear without `ledger_label`. |
| `approvals.rs:623` (`gate`) | `agent.approval.consumed` | `org` | `EventInput::new(org, "agent.approval.consumed", event).by(&caller.label)` |
| `approvals.rs:667` / `:705` (`park`) | `agent.approval.requested` | `org` | `EventInput::new(org, "agent.approval.requested", event).by(&caller.label)`; `requested_by` is `caller.label`; `put_pair` writes `(kind, id)` directly whenever `caller.actor_pair` is `Some` (absent when `None`, never nulled by org). |
| `approvals.rs:1317` (`resolve`) | `agent.approval.resolved` | `&row.org_id` | `EventInput::new(&row.org_id, "agent.approval.resolved", event).by(&caller.label)`; `resolved_by` is `resolver`; `put_pair` writes `(kind, id)` directly whenever `caller.actor_pair` is `Some`. |

**Keep shared helpers for remaining ORG-EVENT-DEFAULT families.** Other families (`github/credentials.rs`, `harness_config/mod.rs`, `managed_secrets.rs`, `messaging.rs`, `notify.rs`, `relay/mod.rs`, `routines.rs`, `skill_registry.rs`) still import `approvals::ledger_originator` and `approvals::NEUTRAL_ORIGINATOR`. Those stay public until their own migrations complete. The private `approvals::ledger_label` helper has no other callers and is removed.

**`org_guard.rs` ratchet.** Remove `("ua-tools/src/approvals.rs", 4)` from `LEGACY_DEFAULT_EVENT_FILES` (`org_guard.rs:342`) and add `("ua-tools/src/approvals.rs", "org", 3)` and `("ua-tools/src/approvals.rs", "&row.org_id", 1)` to `EVENT_ORG_ALLOWED`.

### 2. Historical compatibility and migration-spanning approvals

An upgraded hub's `event_log` is append-only and hash-chained, so pre-migration approval events for non-default organizations remain permanently in `DEFAULT_ORG` with `null` labels/pairs and `originator = "system"`, and previously exported checkpoints/bundles must keep verifying.

The ledger event's `org_id` is hash-covered on `hash_v = 2` rows (`ledger.rs:12-18`), making it tamper-evident for every post-organization event (pre-organization / imported `hash_v = 1` rows do not cover `org_id` in the entry hash and belong to `DEFAULT_ORG` only).

Because an approval spans two events (`agent.approval.requested` and `agent.approval.resolved`), a non-default organization's approval falls into one of three states across an upgrade:

| Case | `requested` event org | `resolved` event org | Treatment |
| --- | --- | --- | --- |
| **A. Fully legacy** | `DEFAULT_ORG` (or absent) | `DEFAULT_ORG` (or legacy row without org-ledger event) | **Org bundle:** neither event is in `org`'s ledger; counted in `withheld_approval_stamps` (`CLASS_APPROVALS_IN_DEFAULT_LEDGER`); no receipt emitted. **Hub bundle:** `redact_for_hub = true` (`LABEL_PLACEHOLDER`), no pairs, `resolver_is_requester_source = "snapshot"`, verifier refuses pairs. |
| **B. Split transition** (requested pre-upgrade, resolved post-upgrade) | `DEFAULT_ORG` (absent from `org`'s own ledger) | `org` (in `org`'s own ledger) | **Snapshot:** counted in `withheld_approval_stamps` (`CLASS_APPROVALS_IN_DEFAULT_LEDGER`, which counts every approval in the window with at least one event still in `DEFAULT_ORG` — both fully withheld Case A and split-provenance Case B). **Org bundle:** receipt **is** emitted (satisfying Check 8a, never aborting export with `requester_pair_unavailable`), stamped with the positive per-receipt marker `requester_pair_source = "legacy_default"` (hashed into `receipt_id` and covered by the signed manifest), clear `resolver.label` + `resolver_pair` from the org-ledger resolved event, hub-asserted `requester.label`, and `requester_pair` / `requester_pair_ref` / `requested_id_source` omitted (`None`). **Hub bundle:** both rows are visible in the global ledger, so `requester_pair_source` is `"bundle"` (when `requested` is inside the window) or `"ledger"` (naming the global `DEFAULT_ORG` row by `requester_pair_ref.seq` when `requested` precedes the window), `requester_pair` is `None` (the pre-migration `DEFAULT_ORG` row nulled it), `resolver_pair` is populated from the org-ledger resolved event, and Check 7 / `verdict.approvals` report `HubAsserted` (naming `pair_missing_requester`, still refusing any self-approval). |
| **C. Fully migrated** | `org` | `org` | Not withheld (`withheld_approval_stamps` omits it). Full v2 receipt (`requester_pair`, `resolver_pair`, `requester_pair_source`, `requested_id_source`, `requester_pair_ref` by `org_seq` in `org` bundles / `seq` in `hub` bundles) and full Check 7 SoD verification in both `org` and `hub` bundles. |

- **Default-organization `org` bundles** keep `row_owner` (`evidence_bundle/mod.rs`) unchanged: any pre-migration foreign `agent.approval.*` row still sitting in `DEFAULT_ORG` continues to be stubbed as `CLASS_CROSS_ORG_EVENTS`. Post-migration non-default approval rows sit in their own organization's ledger, so a default-org `org` bundle never reads them.
- **Snapshot withheld stamps (`snapshot.rs:523-580`)**: `ApprovalEventHistory` records the resolved event's `org_id` alongside `seq` and `created_at`, and snapshot capture also checks each non-default org approval's latest `agent.approval.requested` event `org_id` up to `cutoff_seq`. `resolved_approval_stamps` adds an approval to `withheld_approval_stamps` (`CLASS_APPROVALS_IN_DEFAULT_LEDGER`) whenever **either** its resolved event sits in `DEFAULT_ORG` (Case A) **or** its requested event sits in `DEFAULT_ORG` / is absent from `org`'s own ledger (Case B). Approvals whose requested and resolved events both sit in `org`'s own ledger (Case C) are not withheld.

### 3. Exporter changes (`crates/ua-store/src/evidence_bundle/export.rs`)

1. **`requested_events_up_to(conn, head_seq, target_org: Option<&str>)`** (`export.rs:1717`):
   - When `target_org` is `Some(org)` (`CheckpointClass::Org`), filter `AND org_id = ?` so `requester_pair_ref.org_seq` (`org_seq_of(conn, &row_org, row.seq)`) always resolves a row in `org`'s own ledger and never reads `DEFAULT_ORG` for another organization.
   - When `target_org` is `None` (`CheckpointClass::Hub`), scan all orgs up to `head_seq` using global `seq`.
   - For Case B detection during a non-default `org` bundle export, also check whether a pre-migration `agent.approval.requested` row for `raw_aid` exists in `DEFAULT_ORG` at or before `head_seq` (read only as a boolean `legacy_request_in_default`, never copying any `DEFAULT_ORG` seq, hash, or payload into the `org` bundle).
2. **Receipt construction (`collect_approval_receipts`, `export.rs:1450-1699`)**:
   - Let `ev_org = ev_ref.org_id` (carried on `ApprovalEventRef` from the resolved event in the bundle) and `legacy_resolved = row_org != DEFAULT_ORG && ev_org == DEFAULT_ORG`.
   - **Case A (`legacy_resolved`)**: exact existing behavior (`redact_for_hub` in `hub` bundles -> `LABEL_PLACEHOLDER`, all five pair/source/ref fields `None`, `resolver_is_requester` via `snapshot`).
   - **Case B (`!legacy_resolved`, `class == CheckpointClass::Org`, `row_org != DEFAULT_ORG`, `ev_ref.requested.is_none()`, not in `prior_requested` for `row_org`, and `legacy_request_in_default == true`)**: emit the receipt bound to the org-ledger resolved event with clear `resolver.label`, `resolver_pair = ReceiptPair::from_event(ev_payload, "resolved_by")`, hub-asserted `requester.label`, `requester_pair_source = Some("legacy_default")`, and `requester_pair = None`, `requester_pair_ref = None`, `requested_id_source = None`. `resolver_is_requester` follows `receipt_resolver_is_requester` (falling back to clear labels / snapshot fact). Export does **not** abort with `requester_pair_unavailable`; an approval whose requested event is genuinely missing from **both** `row_org` and `DEFAULT_ORG` still fails closed with `requester_pair_unavailable`.
   - **Case C (`!legacy_resolved`, requested event in bundle or in `prior_requested`)**: clear labels (never `redact_for_hub`), full `requester_pair`, `resolver_pair`, `requester_pair_source`, `requested_id_source`, and `requester_pair_ref` (`org_seq` in `org` bundles, `seq` in `hub` bundles).
3. **Artifact path stays unchanged until #3107 (`export.rs:1217-1224`, `:1383-1386`)**:
   - Deliverable events (`agent.deliverable.*`) remain in `DEFAULT_ORG` until task #3107. Therefore `export.rs:1217-1224` (`ordinal_revision_ids` and release-status handling) and `:1383-1386` stay unchanged in #3106 (optionally renaming the local boolean to `org_bundle_without_deliverable_events` for clarity). Only the approval receipts and approval/SoD claims change in #3106.
4. **`collect_evidence_rows` (`export.rs:1775`)**:
   - For `org` bundles (`id_mapper.is_org()`), map `row.approval_id = row.approval_id.and_then(|aid| id_mapper.approval_id(aid))` (mirroring `row.task_id`), emitting dense per-organization ordinals and never raw hub approval ids.

### 4. Verifier changes (`crates/ua-store/src/evidence_bundle/verify.rs` and `crates/ua-verify/src/verify.rs`)

Both the hub verifier (`crates/ua-store/src/evidence_bundle/verify.rs`) and the standalone spec verifier (`crates/ua-verify/src/verify.rs`, `check_v2_receipt` at `:1625-1724` and its caller at `:1530`) enforce the same §8.5 A/B/C rules:

1. **Per-receipt pair rules (`ua-store` `verify.rs:3442-3575`, `ua-verify` `verify.rs:1625-1724`)**:
   - Compute `legacy_resolved = receipt.org_id != DEFAULT_ORG && resolved_event.org_id == DEFAULT_ORG` and `withheld_default = withheld.classes.get(CLASS_APPROVALS_IN_DEFAULT_LEDGER).copied().unwrap_or(0)`.
   - **Case A (`legacy_resolved`)**: keep the existing refusal if any of `requester_pair`, `resolver_pair`, `requester_pair_source`, `requester_pair_ref`, `requested_id_source` is set (`receipt_event_mismatch`).
   - **Case B (`!legacy_resolved`, `receipt.requester_pair_source.as_deref() == Some("legacy_default")`)**: accepted **only** when `class == CheckpointClass::Org`, `receipt.org_id != DEFAULT_ORG`, `requested_payload.is_none()`, and `requester_pair`, `requester_pair_ref`, and `requested_id_source` are all `None` (refuse with `receipt_event_mismatch` on `DEFAULT_ORG`, in a `hub` bundle, when `requested_payload.is_some()`, or on any partial mix). Still require `receipt.resolver_pair == ReceiptPair::from_event(ev_payload, "resolved_by")`. After checking all receipts, require `legacy_default_receipt_count <= withheld_default` (refuse with `receipt_event_mismatch` if more receipts claim `legacy_default` than `CLASS_APPROVALS_IN_DEFAULT_LEDGER` records).
   - **No stripped provenance on Case C**: omitting `requester_pair_source` (`None`) on any `!legacy_resolved` v2 receipt is **always** refused with `receipt_event_mismatch`, even in a migration-spanning bundle where `withheld_default > 0`. Thus an incremental Case C receipt whose `requester_pair_source` / `requester_pair_ref` is stripped can never slip past Case B.
   - **Case C (`!legacy_resolved`, `requester_pair_source` is `"bundle"` or `"ledger"`)**: enforce the exact same v2 `resolver_pair`, `requester_pair`, `requester_pair_source`, `requested_id_source`, and `requester_pair_ref` (`org_seq` in `org` bundles, `seq` in `hub` bundles) checks as `DEFAULT_ORG`.
2. **Check 8a (`verify.rs:3727-3744`)**:
   - Unchanged: every unredacted `agent.approval.resolved` event in the bundle must have a matching receipt. Because Case B emits a receipt bound to its org-ledger resolved event, Check 8a passes on migration-spanning bundles without loosening the invariant.
3. **Approval and SoD claim verdicts (`verify.rs:3864-3935`)**:
   - Switch **only** `verdict.approvals` and `verdict.separation_of_duties` from the hardcoded `class == Org && org != DEFAULT_ORG` check to `withheld_default`:
     - `withheld_default > 0 && receipts.is_empty()` (pure Case A pre-migration `org` bundle): preserve the existing `Unverified` verdict for `approvals` and `NotApplicable` for `separation_of_duties`.
     - `withheld_default > 0 && !receipts.is_empty()` (migration-spanning window with Case A and/or Case B approvals): `verdict.approvals` is `Unverified` (reporting both the `receipts.len()` bound per-org receipts and the `withheld_default` approvals whose request or resolution sits in `DEFAULT_ORG`); `verdict.separation_of_duties` still checks every approve in clear (any real self-approval still fails outright!) and caps a passing result at `HubAsserted` noting the `withheld_default` pre-migration approvals.
     - `withheld_default == 0` (every fresh or post-migration non-default `org` bundle and every `DEFAULT_ORG` bundle): full `Verified` / `HubAsserted` / `NotApplicable` verification for both `verdict.approvals` and `verdict.separation_of_duties` (Check 7).
4. **Artifact claim and release status (`verify.rs:4118, 4283, 4325, 4473`)**:
   - Unchanged in #3106: `RELEASE_NOT_PROVABLE_IN_ORG_BUNDLE` and `verdict.artifacts = Unverified` remain in effect for non-default `org` bundles until #3107 moves deliverable events out of `DEFAULT_ORG`.
5. **`verify_evidence_rows` (`verify.rs:4515-4564`)**:
   - Update the `CheckpointClass::Org` arm (and its doc comment at `:4515-4516`) to mirror `task_id`:
     ```rust
     match want.approval_id {
         None => row.approval_id.is_none(),
         Some(_) => row.approval_id.is_none_or(|a| a > 0),
     }
     ```
     Never accept a raw hub id when `want.approval_id` is `None`, and reject non-positive ordinals.

### 5. Spec, vector, and documentation updates (`spec/evidence/SPEC.md`, `spec/evidence/vectors/`, `docs/evidence-export.md`)

1. **`spec/evidence/SPEC.md`**:
   - **§8.1 (`SPEC.md:535`)**: extend `requester_pair_source` to `bundle` | `ledger` | `legacy_default`.
   - **§8.5 rule 1 (`SPEC.md:596-597`)**: replace the blanket rule forbidding pairs, pair source, pair ref, and `requested_id_source` on every non-default organization's receipt with the A/B/C rules:
     - **Case A** (a non-default organization's receipt whose bound resolved event has `org_id == default`): MUST carry no pair, pair source, pair ref, or `requested_id_source` (`receipt_event_mismatch`).
     - **Case B** (`requester_pair_source` is `legacy_default`): permitted ONLY in an `org` bundle for a non-default organization whose bound resolved event is in that organization's ledger, when no requested event is in the bundle, and `requester_pair`, `requester_pair_ref`, and `requested_id_source` are all absent; `resolver_pair` MUST still match the resolved event; and the total count of `legacy_default` receipts in the bundle MUST NOT exceed `withheld.classes["approvals_in_default_ledger"]` (else `receipt_event_mismatch`).
     - **No absent source on non-legacy v2 receipts**: omitting `requester_pair_source` on any v2 receipt outside Case A is `receipt_event_mismatch`.
   - **§8.5 rule 3 (`SPEC.md:600-608`)**: generalize from `For org default:` to every non-Case-A, non-Case-B v2 receipt (Case C: all `default` receipts and all non-default org receipts whose bound resolved event is in their own organization's ledger and whose `requester_pair_source` is `bundle` or `ledger`), noting that `requester_pair_ref` names `seq` in a `hub` bundle and `org_seq` in an `org` bundle.
2. **`spec/evidence/vectors/`**:
   - Existing vectors (`valid-org` has no approvals, `valid-hub` and `receipt-pair-source` use `default`) stay byte-identical and continue to pass.
   - Add Case B and Case C conformance vectors in `crates/ua-verify/tests/it/vectors.rs` (regenerated into `spec/evidence/vectors/bundles/` and `expected.json`):
     - `valid-org-approval` (Case C: non-default `org` bundle with a migrated approval receipt carrying `requester_pair`, `resolver_pair`, `requester_pair_source = "bundle"`, `requested_id_source`, exit `0`).
     - `valid-org-legacy-default` (Case B: non-default `org` bundle with `approvals_in_default_ledger = 1` and a receipt carrying `requester_pair_source = "legacy_default"` and `resolver_pair`, exit `0`).
     - `receipt-legacy-default-excess` (negative Case B: `legacy_default` receipt count exceeds `approvals_in_default_ledger`, exit `1`, `receipt_event_mismatch`).
     - `receipt-legacy-default-in-hub` (negative Case B: `legacy_default` used in a `hub` bundle, exit `1`, `receipt_event_mismatch`).
     - `receipt-org-missing-pair-source` (negative Case C: non-default `org` receipt with `requester_pair_source` omitted while `approvals_in_default_ledger = 1`, exit `1`, `receipt_event_mismatch`).
3. **`docs/evidence-export.md`**:
   - Replace the blanket "No approvals for a non-default organization" note with per-org approval events vs. pre-migration `approvals_in_default_ledger` history (Cases A/B/C), keeping the note that deliverable release proofs wait for #3107.
   - Update the receipt table (`requester_pair_source`, `requested_id_source`) to cover every organization whose approval events sit in its own ledger (including `legacy_default` for Case B).
   - Update the `evidence/rows.jsonl` org-bundle description to record that `approval_id` maps to dense per-organization ordinals (like `task_id`).
   - Document the migration-spanning window verdict (`Unverified` approvals / `HubAsserted` SoD while still refusing any SoD violation).

## Tests

Named tests written with the implementation PR:

- **Approvals tenant suite (`crates/ua-tools/tests/it/approvals_tenant.rs`)**:
  - `non_default_org_approval_events_land_on_row_org_with_labels_and_pairs`: `requested`, `resolved`, `consumed`, and `refused` for `org-b` all write `event_log.org_id = 'org-b'` with clear labels, non-system originator, and verified `(kind, id)` pairs; zero rows land on `DEFAULT_ORG`.
- **Evidence bundle suite (`crates/ua-store/tests/it/evidence_bundle.rs`)**:
  - `non_default_org_bundle_verifies_approvals_and_separation_of_duties`: an `org` bundle for `org-b` exports its own approval receipts with `requester_pair`/`resolver_pair`, `org_seq` refs, verifies both `verdict.approvals == Verified` and `verdict.separation_of_duties == Verified` with `approvals_in_default_ledger` absent (0), and asserts `verdict.artifacts` remains `Unverified` until #3107.
  - `migrated_org_bundle_verifies_dense_approval_ordinals_in_evidence_rows`: verifies `evidence/rows.jsonl` carries dense positive org-local `approval_id` ordinals (not raw hub ids) on approval evidence events, rejects a zero/negative ordinal or an ordinal on a non-approval event, and passes `verify_bundle`.
  - `non_default_org_incremental_bundle_binds_ledger_requester_pair_by_org_seq`: an incremental `org-b` bundle starting after `requested` records `requester_pair_source = "ledger"` with `requester_pair_ref.org_seq` in `org-b`'s ledger and verifies cleanly; tampering `org_seq` or `head_hash` refuses.
  - `request_in_default_resolve_in_org_degrades_cleanly_without_aborting_export`: a migration-spanning fixture with an approval requested in `DEFAULT_ORG` (pre-upgrade) and resolved in `org-b` (post-upgrade) plus a fully migrated approval succeeds export (no `requester_pair_unavailable` abort), counts the split approval in `approvals_in_default_ledger`, passes Check 8a with a receipt carrying `resolver_pair` and `requester_pair_source = "legacy_default"` (with `requester_pair`, `requester_pair_ref`, `requested_id_source` absent), degrades `verdict.approvals` to `Unverified` and `verdict.separation_of_duties` to `HubAsserted` (and still refuses if a self-approval occurred); also checks the same fixture exported as a `hub` bundle (`requester_pair_source = "bundle"`/`"ledger"`, `HubAsserted` approvals/SoD).
  - `migration_spanning_org_bundle_refuses_stripped_case_c_receipt_and_excess_legacy_default`: negative verifier test on a migration-spanning `org-b` bundle (`withheld_default == 1`) asserting `receipt_event_mismatch` when (a) an incremental Case C receipt has its `requester_pair_source`/`requester_pair_ref` stripped to `None`, (b) a second receipt is forged with `requester_pair_source = "legacy_default"` exceeding `withheld_default`, or (c) `"legacy_default"` is placed on a `hub` or `DEFAULT_ORG` receipt or alongside a present `requested` event.
  - `default_org_bundle_never_sees_migrated_non_default_approvals`: `org-b`'s migrated approval events do not appear in `default`'s `org` bundle (not even as `cross_org_events` stubs), while pre-migration `DEFAULT_ORG` rows for `org-b` still stub as `cross_org_events`.
  - `legacy_default_ledger_approval_rows_preserve_withheld_and_unverified_verdicts`: a fixture with pre-migration `org-b` approvals in `DEFAULT_ORG` keeps `approvals_in_default_ledger > 0`, `verdict.approvals == Unverified`, `verdict.separation_of_duties == NotApplicable`, and refuses pairs on legacy rows.
  - `hub_bundle_verifies_migrated_non_default_org_approval_pairs`: a `hub` bundle carries migrated `org-b` receipts with clear labels and verified pairs and checks Check 7 across both orgs.
- **Spec conformance vectors (`crates/ua-verify/tests/it/vectors.rs`, `crates/ua-store/tests/it/spec_vectors.rs`)**:
  - `cargo test -p ua-verify --test it vectors::` and `cargo test -p ua-store --test it spec_vectors::` pass on all existing vectors plus the 5 new Case B/C vectors (`valid-org-approval`, `valid-org-legacy-default`, `receipt-legacy-default-excess`, `receipt-legacy-default-in-hub`, `receipt-org-missing-pair-source`), proving both verifiers agree with `spec/evidence/SPEC.md` §8.1 and §8.5.
- **Guard ratchet (`crates/ua-core/tests/it/org_guard.rs`)**:
  - `org_guard` passes with `ua-tools/src/approvals.rs` removed from `LEGACY_DEFAULT_EVENT_FILES` and pinned in `EVENT_ORG_ALLOWED`.

## Out of scope

- Moving `agent.deliverable.*` events out of `DEFAULT_ORG`, lifting `ua-deliverables::row_org`, and flipping `verdict.artifacts` / `RELEASE_NOT_PROVABLE_IN_ORG_BUNDLE` for non-default orgs (task #3107, sequenced directly after this task).
- Rewriting historical `event_log` rows in `DEFAULT_ORG` (the ledger is append-only and hash-chained).
- Removing `approvals::ledger_originator` or `approvals::NEUTRAL_ORIGINATOR` while other families remain in `LEGACY_DEFAULT_EVENT_FILES`.
