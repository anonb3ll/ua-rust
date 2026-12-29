# Per-organization deliverables, deliverable ledger events, and artifact verification

Task #3107 (follow-up to #3102 slice A; sequenced after #3106 approval events and #3101 per-organization workspaces).

This is a design. Code follows after the CTO read and after #3106 lands. Lifting `ua-deliverables::row_org`, moving six `agent.deliverable.*` ledger writes out of `DEFAULT_ORG` (`org_guard.rs`), and enabling full `verdict.artifacts` verification for non-default `org` bundles touch the ledger boundary and evidence-export verifier, so the implementation PR is red tier and needs an exact-head go once reviewed.

## Today

At main `a561a0a8`:

1. **`ua-deliverables::row_org` (`crates/ua-deliverables/src/lib.rs:104-115`)** calls `require_org_exists`, then refuses every `org_id != DEFAULT_ORG` with `org_mismatch` (`"only the \"default\" organization holds tasks; refusing a deliverable in ..."`). Even though `deliverables`, `deliverable_revisions`, `deliverable_files`, and `deliverable_releases` already carry `org_id` columns and triggers, and #3102 lifted `require_same_org` in `ua-tools`, no non-default organization can create or revise a deliverable.
2. **Six deliverable ledger writes sit in `ORG-EVENT-DEFAULT` (`crates/ua-core/tests/it/org_guard.rs:336-337`)** — appending every `agent.deliverable.*` event to `DEFAULT_ORG` with `"org_id"` in the payload (for `created`/`revised`) or no `org_id` field (for release/tamper):
   - `crates/ua-deliverables/src/lib.rs:343` (`create`): `agent.deliverable.created`
   - `crates/ua-deliverables/src/lib.rs:448` (`record_revision`): `agent.deliverable.revised`
   - `crates/ua-deliverables/src/files.rs:83` (`submit`, first revision): `agent.deliverable.created`
   - `crates/ua-deliverables/src/files.rs:133` (`submit`, revision): `agent.deliverable.revised`
   - `crates/ua-deliverables/src/files.rs:293` (`release_event` for `authorize`, `complete`, `cancel`): `agent.deliverable.release_authorized`, `agent.deliverable.released`, `agent.deliverable.release_cancelled`
   - `crates/ua-deliverables/src/files.rs:308` (`record_tamper`): `agent.deliverable.tampered`
3. **File deliverable tool gate (`crates/ua-tools/src/families/deliverables/files.rs:60-68`)**: `require_file_caller` hardcodes `if caller.org_id != ua_core::DEFAULT_ORG` and refuses with `workspace_org_unsupported()`, blocking both `deliverable_submit` (workspace read) and `deliverable_release` / `deliverable_release_cancel` / `deliverable_verify` (which share the single flat hub-wide `deliverable_release_root` via `file_io::Destination::configured`, `file_io.rs:108-160`).
4. **Evidence bundle exporter and verifier (`crates/ua-store/src/evidence_bundle/`)** hardcode `org_bundle_without_approvals` / `org_without_approvals` (`class == Org && org != DEFAULT_ORG`):
   - `export.rs:1217-1224`: forces `ordinal_revision_ids` when `inp.revised_pos.is_empty() && inp.releases.is_empty()`.
   - `export.rs:1383-1388`: emits `release_status = "not_provable_in_org_bundle"` for any non-default `org` bundle with a live release outside the bundle.
   - `verify.rs:4118-4119`, `:4281-4284`, `:4325-4334`: allows `RELEASE_NOT_PROVABLE_IN_ORG_BUNDLE` for any non-default `org` bundle.
   - `verify.rs:4473-4486`: unconditionally sets `verdict.artifacts = ClaimStatus::Unverified` (`"not covered: this organization's deliverable rows sit in the default ledger..."`) for every non-default `org` bundle, even when its deliverable events are hash-verified in its own ledger.

## Design

### 1. Domain and ledger writes (`crates/ua-deliverables`)

1. **Lift `row_org` (`crates/ua-deliverables/src/lib.rs:104-115`)**:
   ```rust
   fn row_org<'a>(conn: &Connection, org_id: &'a str) -> UaResult<&'a str> {
       require_org_exists(conn, org_id)?;
       Ok(org_id)
   }
   ```
   Unknown organizations continue to fail closed with `unknown_organization`. All existing SQLite foreign-key and `org_id`-immutability triggers on `deliverables`, `deliverable_revisions`, `deliverable_files`, and `deliverable_releases` remain unchanged.

2. **Write all six deliverable event sites to the deliverable's own organization (`org`)**:

| Site (at `a561a0a8`) | Channel(s) | Org expression | Payload change |
| --- | --- | --- | --- |
| `ua-deliverables/src/lib.rs:343` (`create`) | `agent.deliverable.created` | `org` | None (`org_id`, `deliverable_id`, `task_id`, `kind`, `repo` stay identical) |
| `ua-deliverables/src/lib.rs:448` (`record_revision`) | `agent.deliverable.revised` | `org` | None (`org_id`, `deliverable_id`, `task_id`, `revision_id`, `rev_no`, `kind`, `identity`, `repo` stay identical) |
| `ua-deliverables/src/files.rs:83` (`submit` create) | `agent.deliverable.created` | `org` | None |
| `ua-deliverables/src/files.rs:133` (`submit` revise) | `agent.deliverable.revised` | `org` | None |
| `ua-deliverables/src/files.rs:293` (`release_event`, called by `authorize`, `complete`, `cancel`) | `agent.deliverable.release_authorized`, `.released`, `.release_cancelled` | `org` (passed from caller's `row_org(tx, &file.deliverable.org_id)?`) | None (`DELIVERABLE_RELEASE_FIELDS` in `export_schema.rs:123-134` stays unchanged; `event_log.org_id` is hash-covered on `hash_v = 2`) |
| `ua-deliverables/src/files.rs:308` (`record_tamper`) | `agent.deliverable.tampered` | `org` (from `let org = row_org(tx, &file.deliverable.org_id)?;`) | None (`export_schema.rs:330-332` stays unchanged) |

3. **`org_guard.rs` ratchet (`crates/ua-core/tests/it/org_guard.rs`)**:
   - Remove `("ua-deliverables/src/files.rs", 4)` and `("ua-deliverables/src/lib.rs", 2)` from `LEGACY_DEFAULT_EVENT_FILES` (`:336-337`).
   - Add `("ua-deliverables/src/files.rs", "org", 4)` and `("ua-deliverables/src/lib.rs", "org", 2)` to `EVENT_ORG_ALLOWED`.

### 2. Tool layer and release-root isolation (`crates/ua-tools/src/families/deliverables/`)

- **Commit deliverables (`deliverables.rs`)**: `deliverable_create`, `deliverable_revise`, `deliverable_get`, and `deliverable_list` already enforce organization equality on the task and deliverable (`#3102`). Lifting `row_org` enables commit deliverables for any non-default organization once its project binds a repository (`project_repo_bind`).
- **File submission (`deliverables/files.rs:109`, `deliverable_submit`)**:
  - Split `require_file_caller` (`:60-68`) into:
    - `require_verified_file_caller(caller)`: checks `ua_org::authz::verified_label(caller).is_some()` (no `DEFAULT_ORG` hardcode). `deliverable_submit` delegates workspace confinement directly to `file_io::source` -> `workspace::sandbox(ctx)`, which after `#3101` allows organizations configured in `[org_workspaces]` and fails closed (`org_unsupported`) for unconfigured non-default organizations.
    - `require_default_org_release(caller)`: keeps `deliverable_release` (`:141`), `deliverable_release_cancel` (`:331`), and `deliverable_verify` (`:420`) restricted to `DEFAULT_ORG` (`org_unsupported` for other organizations).
  - **Why file release stays `DEFAULT_ORG`-only in #3107:** `file_io::Destination::configured` (`file_io.rs:108-160`) writes into a single flat hub-wide directory (`cfg.deliverable_release_root`), and `destination_reserved` (`files.rs:211-219`) scopes uniqueness by `(org_id, root_identity, destination)`. Allowing two organizations to release into one flat directory would create cross-organization filename collisions and let one organization probe another's released filenames via `EEXIST`. Per-organization release roots belong in a dedicated follow-up with explicit `[org_release_roots]` (or disjoint path) configuration.

### 3. Evidence bundle export and verification (`crates/ua-store/src/evidence_bundle/`)

Because `row_org` refused non-default deliverables prior to #3107, live hubs carry no post-org non-default deliverable rows in `DEFAULT_ORG`; however, imported/historical or synthetic test databases (such as `evidence_bundle.rs:4410-4491`) may contain pre-migration non-default deliverable events sitting in `DEFAULT_ORG`.

1. **New withheld class `CLASS_DELIVERABLES_IN_DEFAULT_LEDGER`** (`crates/ua-store/src/evidence_bundle/egress.rs`):
   - Add `pub const CLASS_DELIVERABLES_IN_DEFAULT_LEDGER: &str = "deliverables_in_default_ledger";` alongside `CLASS_APPROVALS_IN_DEFAULT_LEDGER` (`egress.rs:77`).
   - In `snapshot.rs` (`capture_snapshot`), for a non-default `org` checkpoint, scan `event_log` up to `cutoff_seq` for `agent.deliverable.{revised,release_authorized,released,release_cancelled,tampered}` rows with `event_log.org_id == DEFAULT_ORG` whose `revision_id` belongs to `deliverable_revisions WHERE org_id = ?1`. Record one timestamp stamp per distinct revision (mirroring `withheld_rows` / `withheld_approval_stamps`) under `CLASS_DELIVERABLES_IN_DEFAULT_LEDGER`.
   - Because `withheld.json` is hashed into the signed manifest, the count `deliverables_in_default_ledger` is tamper-evident offline without any `SPEC.md` v2 format break (`ua-verify` already validates `withheld.json` `total == sum(classes)` and `counts.withheld_total == total`).

2. **Exporter (`crates/ua-store/src/evidence_bundle/export.rs`)**:
   - Extend `ledger_positions` (`:1009-1050`) so `revised` and `releases` also record each event's `org_id` (`(seq, created_at, org_id)` / `Vec<(i64, String)>`). For a non-default `org` bundle, compute `has_legacy_deliverables` from the snapshot's `CLASS_DELIVERABLES_IN_DEFAULT_LEDGER` count in window (`> 0`) and `has_legacy_approvals` from `CLASS_APPROVALS_IN_DEFAULT_LEDGER` (`> 0`).
   - **`ordinal_revision_ids` (`:1223-1224`)**: set to `class == CheckpointClass::Org && org != DEFAULT_ORG && has_legacy_deliverables && inp.revised_pos.is_empty() && inp.releases.is_empty()`.
     - Migrated non-default `org` bundles (`has_legacy_deliverables == false`) carry their own `agent.deliverable.*` rows and emit the revision row id matching those hash-verified payloads.
     - Legacy pre-migration non-default `org` bundles (`has_legacy_deliverables == true`, zero in-org deliverable rows) keep `local_revision_id` ordinals so previously specified legacy behavior stays intact.
   - **`release_status` (`:1380-1390`)**: emit `RELEASE_NOT_PROVABLE_IN_ORG_BUNDLE` ONLY when `class == CheckpointClass::Org && org != DEFAULT_ORG && (has_legacy_deliverables || has_legacy_approvals)`. When both legacy counts are `0`, emit `RELEASE_NOT_IN_BUNDLE` (matching `DEFAULT_ORG`).
   - **Default-org `org` bundles**: migrated non-default deliverable events sit in their own organization's ledger and are never read by a `default` `org` bundle (not even as `cross_org_events` stubs). Pre-migration foreign deliverable rows sitting in `DEFAULT_ORG` continue to stub as `CLASS_CROSS_ORG_EVENTS` via `row_owner` (`mod.rs:529-530`).

3. **Verifier (`crates/ua-store/src/evidence_bundle/verify.rs`)**:
   - Read both counts from `withheld.json`:
     - `legacy_deliverables = withheld.classes.get(CLASS_DELIVERABLES_IN_DEFAULT_LEDGER).copied().unwrap_or(0)`
     - `legacy_approvals = withheld.classes.get(CLASS_APPROVALS_IN_DEFAULT_LEDGER).copied().unwrap_or(0)`
   - Define `allow_not_provable = class == CheckpointClass::Org && bundle_org_id.is_some_and(|o| o != DEFAULT_ORG) && (legacy_deliverables > 0 || legacy_approvals > 0)`.
   - Replace `org_without_approvals` at `verify.rs:4283` and `:4325` with `allow_not_provable`. Thus a migrated non-default `org` bundle (`legacy_deliverables == 0 && legacy_approvals == 0`) refuses `not_provable_in_org_bundle` with `broken_artifact_trace` (preventing a signer from downgrading a provable release state).
   - **Completeness check (Check 8 / ADV-3, `verify.rs:4412-4459`)**: unchanged — `in_scope` already checks `bundle_org_id == ev.org_id`, so every hash-verified `agent.deliverable.{revised,release_authorized,released,release_cancelled,tampered}` row in a migrated non-default `org` bundle MUST have a matching entry in `artifacts/index.json` (else `artifact_index_incomplete`).
   - **`verdict.artifacts` (`verify.rs:4473-4508`)**:
     - Switch from the hardcoded `if org_without_approvals` to `if legacy_deliverables > 0`:
       - `legacy_deliverables > 0`: `ClaimStatus::Unverified` (noting the `legacy_deliverables` pre-migration deliverable rows in `DEFAULT_ORG` alongside any verified in-org entries).
       - `legacy_deliverables == 0`: exact same evaluation as `DEFAULT_ORG` — `NotApplicable` when `artifacts.is_empty()`, `Verified` when `unbound == 0 && notes.is_empty()`, and `HubAsserted` when `unbound > 0` or when `released_without_run > 0` or `policy_unbound > 0`.
     - **Attestation vs. independent verification boundary (#3103/#424 constraint):** missing run links, unbound policy citations, and artifacts whose `agent.deliverable.revised` event lies outside the bundle window remain explicitly `HubAsserted`, never promoted to `Verified`.

4. **Standalone verifier (`crates/ua-verify`) and `spec/evidence/SPEC.md`**:
   - `crates/ua-verify/src/verify.rs:596-603` validates `artifacts/index.json` shape/count and `withheld.json` totals without hardcoding `org != DEFAULT_ORG` artifact rules or a fixed withheld-class allowlist, so existing conformance vectors remain byte-identical and passing.
   - Add a `docs/evidence-export.md` update replacing the blanket "deliverable events sit in the default ledger" statement with the migrated per-org contract vs. `deliverables_in_default_ledger` legacy history, and update `docs/deliverables.md` to record non-default org support for commit deliverables and `deliverable_submit` (with `deliverable_release` still `default`-only pending per-org release roots).

### 4. Factory scenario update (`crates/ua-server/tests/factory_scenario.rs`)

Update `second_organization_factory_phase1_and_measured_blockers` (`factory_scenario.rs:2790-2862`) to bind a repository on `org-b`'s project (after `#3101` provides `org-b`'s workspace root), execute `deliverable_create` and `deliverable_revise` in `org-b`, assert both succeed and append `agent.deliverable.created` and `agent.deliverable.revised` to `org-b`'s ledger (zero rows on `DEFAULT_ORG`), and confirm `default` cannot observe `org-b`'s deliverables.

## Tests

Named tests written with the implementation PR:

- **Domain crate (`crates/ua-deliverables/tests/it/domain.rs`)**:
  - `non_default_org_commit_and_file_deliverables_write_to_row_org`: creating, revising, submitting, authorizing, completing, cancelling, and recording tamper for `org-b` all succeed when `org-b` exists in `orgs` and write every `agent.deliverable.*` event with `event_log.org_id = 'org-b'` (zero rows on `DEFAULT_ORG`); an unknown org still refuses with `unknown_organization`; cross-org deliverable reads and revision inserts remain blocked.
- **Tool suite (`crates/ua-tools/tests/it/deliverables_tenant.rs`, new or existing deliverables integration suite)**:
  - `two_org_commit_deliverables_are_isolated_and_ledgered_per_org`: `org-a` (`default`) and `org-b` each create and revise commit deliverables on their own bound projects; each sees only its own deliverables (`deliverable_get`/`deliverable_list` preserve foreign-vs-absent parity); `agent.deliverable.created` and `.revised` land strictly on each org's ledger.
  - `non_default_org_file_submit_uses_org_workspace_while_release_stays_default_only`: `org-b` with `[org_workspaces]` succeeds on `deliverable_submit` (writing events to `org-b`), fails closed (`org_unsupported`) when unconfigured, and `deliverable_release` / `deliverable_release_cancel` / `deliverable_verify` remain refused (`org_unsupported`) for `org-b`.
- **Evidence bundle suite (`crates/ua-store/tests/it/evidence_bundle.rs`)**:
  - `non_default_org_bundle_verifies_migrated_artifacts_and_completeness`: an `org` bundle for `org-b` with migrated `agent.deliverable.revised` (and `agent.deliverable.released` + migrated approval from `#3106`) verifies `verdict.artifacts == ClaimStatus::Verified` (or `HubAsserted` when a run link is absent, never `Unverified`), refuses `not_provable_in_org_bundle` with `broken_artifact_trace` when `deliverables_in_default_ledger == 0 && approvals_in_default_ledger == 0`, and refuses `artifact_index_incomplete` if an `org-b` deliverable revision is dropped from `artifacts/index.json`.
  - `legacy_default_ledger_deliverables_preserve_not_provable_and_unverified`: existing test at `evidence_bundle.rs:4410-4491` updated/verified to assert `deliverables_in_default_ledger == 1`, `approvals_in_default_ledger == 1`, `release_status == "not_provable_in_org_bundle"`, and `verdict.artifacts == ClaimStatus::Unverified` (while still refusing `not_provable_in_org_bundle` in `hub` bundles).
  - `default_org_bundle_never_sees_migrated_non_default_deliverables`: `org-b`'s migrated `agent.deliverable.*` events do not appear in `default`'s `org` bundle (not even as `cross_org_events` stubs), while pre-migration `DEFAULT_ORG` rows still stub as `cross_org_events`.
- **Factory scenario (`crates/ua-server/tests/factory_scenario.rs`)**:
  - `second_organization_factory_phase1_and_measured_blockers` flips `deliverable_create` + `deliverable_revise` on `org-b` to passing and asserts per-org ledger isolation.
- **Guard ratchet (`crates/ua-core/tests/it/org_guard.rs`)**:
  - `org_guard` passes with both `ua-deliverables/src/files.rs` and `ua-deliverables/src/lib.rs` removed from `LEGACY_DEFAULT_EVENT_FILES` and pinned in `EVENT_ORG_ALLOWED`.

## Out of scope

- Per-organization file release roots (`[org_release_roots]` / lifting `deliverable_release`, `deliverable_release_cancel`, and `deliverable_verify` off `DEFAULT_ORG`) — requires disjoint per-org release directory configuration so two organizations cannot collide or probe filenames in a shared flat `deliverable_release_root`.
- Rewriting historical `agent.deliverable.*` rows in `DEFAULT_ORG` (the ledger is append-only and hash-chained).
- Changing `ua-verify` v2 bundle file layout or adding non-v2 proof types (handled separately under #3103).
