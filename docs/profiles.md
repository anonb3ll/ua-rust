# User-defined session profiles (#2743)

**Status:** Slices 1 and 2 have landed (`[profile_definitions.<name>]` in `config.toml`, `ProfileCatalog`, declarative constraints/actions, tenant-scoped `org_profiles` / `org_profile_revisions`, `profile_definition_{list,get,put,delete,rollback}`, and `orgs.allowed_profiles`). Slice 3 (Control Center profile management UI and remaining follow-ups on `#2743` / `#3259`) is not yet built.

## 1. Problem and goal

Today, session profiles in `ua-rust` are a closed, compiled-in 10-variant Rust enum (`Profile` in `crates/ua-core/src/profiles.rs`) backed by a static table (`crates/ua-core/src/profiles.json`). Hub configuration (`[profiles]` in `config.toml`) and organization records (`orgs.allowed_profiles`, `offices.profiles`, `org_seats.profile`, `org_memberships.profile`, `session_profiles.profile`) can only pick among those 10 fixed names.

Deployments and organizations need to define their own session profiles as data: a profile name, the exact tools and consolidated-manager actions a session holding that profile may see and call, and optional capability constraints. The shipped profiles (`developer`, `lead`, `reviewer`, `coordinator`, `operator`, `research`, `public`, `remote-assistant`, `remote-vault-curator`, `acp-session`) remain built-in defaults that a deployment can keep, narrow, customize, or supplement—not a hard-coded closed enum.

## 2. Hard architectural invariants

Every slice in this design obeys these non-negotiable rules:

1. **A profile is a capability ceiling, never authority.** Authority (hub owner, `org_owner`, approver, lifecycle operator, auditor) comes exclusively from verified identity, `org_memberships.role`, and explicit grants checked in `ua-org` (`ua_org::authz`; see [organization.md](organization.md#authority-checks) and [org-operator-authority.md](org-operator-authority.md#the-rule)). `crates/ua-core/tests/it/authz_guard.rs` pins `profile_authority_use = 0` across the workspace; no slice may add a profile-as-authority check.
2. **Subset containment replaces numeric rank.** Today `Profile::rank()` (`crates/ua-core/src/profiles.rs`) defines a 0..8 integer order used by `profile_activate` (`crates/ua-tools/src/sessions.rs`) and `policy::overlay_allowed` (`crates/ua-tools/src/policy.rs`). User-defined profiles form a partial order, not a total order. Every narrowing check—session self-switch (`profile_activate`), policy `profile_defaults` overlay, and session-credential grant intersection—must check **exact subset containment** over effective capabilities:
   $$\text{effective\_tools}(P_{\text{target}}) \subseteq \text{effective\_tools}(P_{\text{ceiling}})$$
   $$\forall t \in \text{effective\_tools}(P_{\text{target}}),\; \text{effective\_actions}(P_{\text{target}}, t) \subseteq \text{effective\_actions}(P_{\text{ceiling}}, t)$$
   $$\text{constraints}(P_{\text{target}}) \text{ are at least as restrictive as } \text{constraints}(P_{\text{ceiling}})$$
   A session can never widen its own profile or escape its assigned ceiling.
3. **Fail closed on unknown tools, unknown actions, and unknown profiles.**
   - Every tool name in an `allow_tools` or `deny_tools` list is validated against `builtin_registry() ∪ compiled_out_tools()` (the same feature-aware universe `profile_table_tests` already checks in `crates/ua-tools/src/lib.rs`). Unknown tool names are **refused at load/commit time**, never ignored.
   - Every manager action in `allow_actions.<tool>` is validated against that consolidated tool's accepted actions (matching `every_profile_action_is_accepted_by_a_tool_the_profile_sees`). Unknown action names are refused.
   - Assigning an unknown profile name in config or organization records is refused (today `Config::normalized` leaves unknown `[profiles]` names alone and lets resolution fall back to `developer`; custom-profile validation closes that gap for configured custom names and strict mode).
   - If a profile definition fails validation or cannot be resolved at call time, `Registry::admit` and `Registry::visible_to` fail closed (deny).
4. **Reserved system names and non-default organization upper bound.**
   - `acp-session` remains a reserved hub-internal profile (never assignable via `[profiles]`, `orgs.allowed_profiles`, offices, seats, or memberships; orphan `acp-session` sessions without a session-credential grant see and call nothing).
   - `operator` remains hub-owner-only in the default organization (`org_assignable` excludes `operator` and `acp-session`). Non-default organizations cannot define, assign, or override `operator` or `acp-session`.
   - **Non-default organization upper bound:** reserving the name `operator` is not enough by itself—a harmlessly named custom profile could otherwise reach the same ceiling. In a non-default organization, `mode = "allow_all"` is **refused**, and every custom definition or built-in override must resolve to a subset (effective tools, effective actions, and constraints) of what that organization can already be assigned from built-in org-assignable profiles (specifically, bounded by the organization's assignable built-in capability ceiling—never admitting `operator`-only tools or looser constraints). This upper bound is enforced **both when the definition is committed** and **again when it is resolved**, failing closed if a later built-in update narrows the assignable ceiling below an already-stored definition.
   - The legacy compatibility aliases accepted by `Profile::from_str` (documented in [policy.md](policy.md#profiles)) remain reserved and cannot be claimed as new user-defined profile names, so legacy config and historical audit records never collide with or shadow a custom profile.
5. **Organization membership ceilings still win.** `membership_gate` (`crates/ua-tools/src/registry.rs`) restricts `auditor` and suspended-org `org_owner` sessions to `ToolDef::read_only == true` (audited by `crates/ua-tools/tests/it/read_only_audit.rs`). No custom profile can grant a write tool to a read-only membership role.
6. **Governed writes and auditability.** Runtime profile mutations are tenant-scoped (`org_id`), require org-owner authority (`require_org_operator`), pass human approval with full diff + canonical SHA-256 + separation of duties, and append structured revision records and ledger events in the same `BEGIN IMMEDIATE` transaction.

## 3. Retiring hardcoded `Profile::` behavioral checks

An audit of `crates/ua-tools/src/` (`authz_guard.rs` `profile_check` baseline plus `.contains` checks) found **eight** behavioral sites that switch on built-in `Profile` enum variants instead of declarative profile capabilities. A custom profile derived from or replacing a built-in profile would behave inconsistently unless each site is explicitly accounted for:

| Site (`crates/ua-tools/src/...`) | Current hardcoded check | Disposition under user-defined profiles |
|---|---|---|
| `registry.rs` (`visible_to`, `admit`) | `caller.profile == Profile::AcpSession` (orphan grant guard) | Keep `acp-session` as a reserved system profile id (`is_acp_session()`), never user-definable. |
| `families/vault/mod.rs` | `caller.profile != Profile::RemoteVaultCurator` (confines writes to `Wiki/` and daily `Logs/YYYY-MM-DD.md`) | Promote to explicit declarative constraint `constraints.vault_write_scope: "curated_only" \| "unrestricted"` (seeded `curated_only` on `remote-vault-curator`). |
| `families/vault/ingest.rs` | `caller.profile == Profile::Research` (blocks `mark = true` on `vault_ingest_status`) | Promote to explicit declarative constraint `constraints.vault_ingest_mark: bool` (seeded `false` on `research`, `true` elsewhere). |
| `families/tasks/write.rs` | `caller.profile == Profile::Reviewer` (blocks updating another agent's live claim) | Promote to explicit declarative constraint `constraints.task_edit_other_claims: bool` (seeded `false` on `reviewer`, `true` elsewhere). |
| `families/sessions_lifecycle.rs` | `caller.profile == Profile::Reviewer` (blocks `crew_intervene`) | Move `crew_intervene` into `reviewer`'s `deny_tools` table (standard tool gating) and delete the ad-hoc branch. |
| `families/continuity/queue.rs` | `QUEUE_WRITER_PROFILES = [Coordinator, Lead, Developer]` checked via `.contains(...)` | Express via `coordination_manage` action gating (`queue_park`, `queue_fold`, `queue_unpark`) rather than a hardcoded profile name list. |
| `families/capability.rs` | `profile == Profile::Coordinator` (treats profile as unrestricted) | Check `profile_def.is_unrestricted()` (mode `allow_all` with empty `deny_tools` and no action restrictions) instead of matching a literal name. |
| `config_revisions.rs` | Refuses a `profile` overlay that demotes the last identity with `Profile::Coordinator` | Replace literal `Coordinator` check with a lockout check that at least one configured default-org identity still retains `config_revision_manage` (and `approval_resolve` if operator-configured). |

Retiring these ad-hoc checks shrinks `authz_guard.rs`'s `profile_check` baseline rather than growing it, and guarantees that two profiles with identical declarative definitions behave identically.

## 4. Storage options compared (and recommendation)

Task `#2743` asks for an explicit comparison of three homes for profile definitions: a hub config file, a SQLite store table, or a `harness_config` bundle.

| Criterion | A. Hub config file (`config.toml` / YAML file) | B. Tenant-scoped SQLite store (`org_profiles` + revisions) | C. `harness_config` bundle (`harness_config_bundles`) |
|---|---|---|---|
| **Multi-org scoping** | Hub-global (`Config` is a single struct in `HubInner`); per-org files require `org_policy_dir/<org_id>.yaml` with strict symlink/path confinement ([policy.md](policy.md#policy-presets-and-per-organization-layering-design--3073)). | Native `org_id NOT NULL REFERENCES orgs(id)` with generated tenant triggers (`ua_store::org::tenant_part`), isolation tests, backup/restore, and evidence export. | Org-scoped table, **but** `harness_config_publish` is default-org hub-owner (`Authority::Operator`) only ([org-operator-authority.md](org-operator-authority.md#classification-of-the-operator-checks)). |
| **Live reload** | `config.toml` requires hub restart (`HubInner.cfg` is immutable). A separate YAML file can mtime-reload per call like `policy_file`. | Immediate and transactional on the next governed call; zero restart. | Immediate on publish (single `active = 1` version per org). |
| **Approval & audit** | Direct disk edits bypass approval and ledger unless wrapped in `config_revision_manage`. | Every mutation goes through `Registry::call` → `require_org_operator` → approval gate (diff + SHA-256 + separation of duties) → atomic revision row + `agent.profile.definition_*` ledger event. | Always approval-gated, with immutable version rows and `agent.harness_config` events. |
| **Referential integrity** | None with SQLite tables (`orgs.allowed_profiles`, `offices.profiles`, `org_seats.profile`, `org_memberships.profile`, `session_profiles.profile`, `skill_assignments`). | Atomic in SQLite with every consumer table; prevents deleting a profile still referenced by an office, seat, active membership, or `orgs.allowed_profiles`. | Detached from org/seat/session profile tables. |
| **Architectural fit** | Good for single-org static bootstrap / declarative IaC, insufficient as the sole multi-org runtime authority. | **Exact fit**: profiles are hub-gateway authorization-ceiling data, co-located with `ua-org` and `session_profiles`. | **Wrong plane**: `harness_config` renders device-side prompt/client files (`AGENTS.md`, TOML, skills, MCP lists) for nodes; hub profiles govern MCP/HTTP sessions even on hubs with zero nodes. |

### Recommendation: SQLite as runtime authority, with a Slice 1 config-file loader for hub bootstrap

1. **Reject Option C (`harness_config` bundle).** Mixing hub-enforced session capability ceilings into device-side prompt/file distribution conflates two distinct security planes and blocks non-default `org_owner` self-service.
2. **Use Option A (config file) in Slice 1 as a safe, startup-validated single-org bootstrap path** (`[profile_definitions.<name>]` in `config.toml`, validated strictly against the compiled tool registry at hub startup before serving traffic). This satisfies `#2743`'s first-slice goal with **zero schema slots** and gives single-org self-hosted operators declarative Git-tracked custom profiles immediately.
3. **Promote Option B (SQLite tenant-scoped store) in Slice 2 as the multi-org runtime authority** (`org_profiles` + append-only `org_profile_revisions`, governed via approval-gated tools and ledger events). For the `default` organization, startup config-file definitions seed or overlay cleanly with explicit precedence rules (§6).

## 5. Data model and validation rules

### Profile name grammar

- Lowercase ASCII slug: `^[a-z][a-z0-9-]{1,47}$` (2–48 chars, no leading/trailing/consecutive hyphens).
- Must not collide with `acp-session`, any legacy compatibility alias ([policy.md](policy.md#profiles)), or (for non-default orgs) `operator`.

### Declarative profile definition

A profile definition is a closed, deny-unknown-fields structure (`ProfileDef`):

```toml
[profile_definitions.triage-readonly]
description = "Read-only queue and memory inspection for automated triage"
extends = "research"          # optional: built-in or same-org profile; acyclic (max depth 4)
mode = "allow_list"           # "allow_list" | "deny_list" | "allow_all" (only when extends is omitted)
allow_tools = [               # valid when mode = "allow_list", or additive with extends (default-org / org-owner approved)
  "task_list",
  "memory_search",
  "context_pack",
]
deny_tools = [                # subtracts from base or from full registry (when mode = "deny_list")
  "vault_read",
]

[profile_definitions.triage-readonly.allow_actions]
plan_manage = ["list", "get", "progress"]
coordination_manage = ["message_inbox", "agent_list"]

[profile_definitions.triage-readonly.constraints]
vault_write_scope = "curated_only"   # "curated_only" | "unrestricted"
vault_ingest_mark = false            # bool
task_edit_other_claims = false       # bool
read_only_only = true                # optional: hard-caps effective tools to ToolDef::read_only == true
```

### Resolution and effective-set compilation

At load time (Slice 1) and on commit/load (Slice 2), every `ProfileDef` compiles into a flat, immutable `ResolvedProfile`:

1. **Inheritance (`extends`):** Resolved over a DAG of built-in defaults + same-org definitions; cycles or depth `> 4` are refused.
2. **Base tool set:**
   - If `extends` is set, start from the parent's `ResolvedProfile` (`allow_tools` adds, `deny_tools` subtracts, `allow_actions` narrows or replaces per-tool action sets, `constraints` merge).
   - Otherwise, `mode = "allow_list"` starts from `allow_tools`; `mode = "deny_list"` starts from `all_registered_tools \ deny_tools`; `mode = "allow_all"` starts from `all_registered_tools` (refused in non-default organizations, and refused whenever `read_only_only = true` or any non-`read_only` constraint conflicts).
   - Applying `deny_tools` always wins over `allow_tools` (subtraction runs last).
   - If `constraints.read_only_only == true`, any effective tool with `ToolDef::read_only == false` causes validation to fail closed rather than silently stripping it (explicit errors prevent misconfiguration).
3. **Consolidated-tool action alignment:**
   - Every key in `allow_actions` must name a consolidated manager tool present in the profile's effective tool set (or admitted by the profile as a compiled-out feature tool in a lean build, in which case every listed action is still validated and then ignored without exposing the manager); every listed action must be valid for that tool.
   - `allows_routed(standalone)` checks whether `standalone` is in the profile's effective tool set **or** is the standalone target of an allowed `(manager_tool, action)` pair (generalizing `Profile::allows_routed` cleanly without hardcoded profile checks).
4. **Tool-universe validation:** Every tool name in `allow_tools` and `deny_tools` must exist in `builtin_registry() ∪ compiled_out_tools()`. Unknown names return a typed validation error naming the profile and unknown tool(s).
5. **Non-default organization upper bound (commit-time and resolution-time):**
   - In any non-default organization, `mode = "allow_all"` is unconditionally refused.
   - Every custom definition and built-in override in a non-default organization must resolve to a subset (effective tools, effective actions, and constraints—at least as restrictive) of what that organization can already be assigned from built-in org-assignable profiles (`orgs.allowed_profiles` / built-in assignable ceiling; never admitting `operator`-only tools or escaping `deny_list` into hub-owner tools).
   - Enforce this check **at commit time** (`profile_definition_put`, `profile_definition_rollback`, before parking approval and again inside the commit transaction) **and again at resolution time** (`ProfileCatalog` load/resolve), failing closed if a built-in profile later narrows so a previously committed org profile exceeds the current ceiling.
6. **Canonical digest (`definition_sha256`):** Computed over `ua_core::canonical::to_string(&canonical_profile_json)` (SHA-256), recorded on every revision row and ledger event.

### Closing the `visible_to` policy-overlay gap

Today, `Registry::admit` applies `policy::overlay_profile` (`crates/ua-tools/src/registry.rs`), while `Registry::visible_to` (`list_tools` / `GET /api/tools`) does not. As part of introducing `ProfileCatalog` resolution, both `visible_to` and `admit` should resolve the caller's effective `ResolvedProfile` through one shared helper so `list_tools` never advertises a tool that `call_tool` would deny under a narrowed overlay.

## 6. Seeding compiled defaults and versioning

1. **Compiled defaults stay the immutable seed (`crates/ua-core/src/profiles.json`).**
   - Every hub boots with all 11 built-in definitions loaded into the in-memory `ProfileCatalog` as `source = "builtin"`, `version = 0`.
   - Built-in definitions are never mutated in place in SQLite; an organization that customizes a built-in name (for example, narrowing `developer` in `org-acme`) writes an org-scoped override row in `org_profiles` (`org_id = 'org-acme'`, `name = 'developer'`), shadowing the built-in default **only for that organization**.
   - Deleting an org override cleanly reverts that organization to the compiled built-in default.
   - `acp-session` cannot be overridden in any org; `operator` cannot be overridden or assigned in non-default orgs.
2. **Versioning (Slice 2 — SQLite store):**
   - `org_profiles(org_id, name, version, definition_json, definition_sha256, updated_by, updated_at, PRIMARY KEY (org_id, name))` — current active org-scoped custom or overridden profile.
   - `org_profile_revisions(org_id, name, version, prev_sha256, definition_json, definition_sha256, action CHECK IN ('create','update','delete','rollback'), actor_kind, actor_id, approval_id, created_at, PRIMARY KEY (org_id, name, version))` — append-only (SQLite `BEFORE UPDATE` / `BEFORE DELETE` triggers abort, matching `config_revisions`).
   - Optimistic concurrency via `expected_sha256` (or `base_version`) on every update/delete/rollback so concurrent edits never silently overwrite each other.
   - **Precedence in `default` org:** active `org_profiles` row (governed runtime revision) > `[profile_definitions.<name>]` in `config.toml` (startup bootstrap) > compiled built-in `profiles.json`. Startup config refuses to shadow an active SQLite revision silently—it logs a clear `system_doctor` diagnostic (`profile_config_shadowed`) so operators know the DB revision is active.
3. **Referential safety on delete/update:**
   - Deleting a custom (non-built-in) profile fails with `conflict` while any `orgs.allowed_profiles`, `offices.profiles`, `org_seats.profile`, `org_memberships.profile`, `session_profiles.profile`, or `skill_assignments` row in that org still references it (or while another custom profile in that org `extends` it).
   - Updating an active profile takes effect immediately on the next `Registry::visible_to` / `Registry::admit` call for sessions holding that profile name (`Caller.profile_name: String` + resolved catalog entry).

## 7. Governance, approvals, and ledger events

- **Read tools** (Slice 2, `read_only = true`; owner/coordinator/operator-read only — denied for `developer`, `lead`, and `reviewer`, while agents keep `profile_status`):
  - `profile_definition_list`: lists effective profiles visible to the caller's organization (built-in + org overrides + custom profiles, with `source`, `version`, `definition_sha256`, tool count, and constraints).
  - `profile_definition_get`: returns one effective profile definition and optional revision history in the caller's organization.
- **Write tools** (Slice 2, `.always_gated()`, `require_org_operator` for `OrgRole::OrgOwner` re-checked inside the `BEGIN IMMEDIATE` write transaction):
  - `profile_definition_put`: create or update a custom profile or org override (`expected_sha256` optimistic lock, strict registry validation before parking approval, full diff + `definition_sha256` in approval payload, separation of duties).
  - `profile_definition_delete`: delete a custom profile or revert an org override to its built-in default (refused if referenced).
  - `profile_definition_rollback`: restore a prior version from `org_profile_revisions` as a new monotonically increasing version.
- **Governance (Slice 2 — shipped):**
  - Non-default organization upper bound = explicit capability union of the organization's allowed built-in profiles **excluding `coordinator`, `operator`, and `acp-session`** (never `allow_all`; never a subtract-list, so newly added hub-only tools fail closed automatically). Enforced both at commit time and at resolution time (failing closed per profile if a future hub upgrade narrows a built-in).
  - **Fail-closed on broken overrides and DB errors:** any profile name whose `org_profiles` row is corrupt, fails validation, or exceeds the ceiling is **absent** from the live catalog and denied — along with any profile that transitively `extends` it — even when it shadows a built-in or `config.toml` profile (never silently widening back to the base profile). A SQLite read error logs and fails closed. A session whose bound profile in `session_profiles` no longer resolves is denied instead of falling back to the agent's default profile.
  - **Reserved profiles and repair paths:** `acp-session` and `operator` are reserved against `org_profiles` in every organization, and `coordinator` is also reserved against `org_profiles` in non-default organizations. Fresh hubs initialized by `ua init` assign the hub owner `coordinator` (leaving `operator` as a narrow allow-list profile for approvals, tokens, secrets, and dispatch cancellation). In `default`, a hub owner can always repair a broken `coordinator` override from the hub host via the local CLI (`confirmed_hub_owner`, `enforce_profile = false`) — and any verified hub owner configured on `operator` (which keeps `profile_definition_{list,get,put,delete,rollback}`) can repair it over HTTP/MCP as well. In a non-default organization, an `org_owner` running under `coordinator` can always repair any broken org override or custom profile (and if every `org_owner` was pinned to a broken custom `org_memberships.profile`, a hub owner can repair via local hub CLI with `enforce_profile = false`).
  - All write tools (`profile_definition_put`, `profile_definition_delete`, `profile_definition_rollback`) require `org_owner` authority (checked pre-gate and again inside the commit transaction) and unconditional one-time human approval (`gates_in_handler` even when `approval_tools` is empty, `reusable_pass_allowed = false`, strict separation of duties refusing self-approval even for non-default `org_owner`), bound to `{org_id, name, op, prev_sha256, definition_sha256, definition}` (without `definition` on delete). `ApprovalRow::display` provides a human-readable text `diff` (with `lines_added` / `lines_removed`), `structured_diff` (`tools_added`, `tools_removed`, `actions_added`, `actions_removed`, `constraint_changes`), `affected_children` (every inheriting child/descendant profile whose effective capabilities change), and `note` whenever a diff cannot be computed (such as when `approvals::get` is called without hub config in `default` org) or when the profile changed after the request.
  - Mutations (`profile_definition_put`, `profile_definition_rollback`, override `profile_definition_delete`, and `org_settings_update` `allowed_profiles` narrowing) validate the target strictly and reject only if the change newly breaks a currently resolving profile — unrelated already-broken rows never block repairing or deleting broken profiles one by one.
  - Deleting an override of a built-in (or `config.toml` profile in `default`) skips reference checks because the fallback profile remains under that name; deleting a pure custom profile still refuses while referenced.
  - A profile referenced by an office (`offices.profiles`) cannot be removed from `orgs.allowed_profiles` or deleted yet, because offices cannot be edited or deleted yet.
  - Creating a profile does **not** auto-admit it to `orgs.allowed_profiles`; `org_owner` admits or removes profiles explicitly via always-gated `org_settings_update`, which refuses undefined custom slugs, refuses removal while referenced, and refuses narrowing below an active non-default custom profile's ceiling.
- **Ledger event (written to the affected `org_id`, `hash_v = 2`, never setting `"actor"`):**
  - `agent.profile.revision` (`org_id`, `profile`, `version`, `action` in `create|update|delete|rollback`, `prev_sha256`, `definition_sha256`, `approval_id`)
  - Registered with a strict clear-export allow-list in `crates/ua-store/src/evidence_bundle/export_schema.rs` (zero free text), `has_ownership_arm()` in `crates/ua-store/src/evidence_bundle/mod.rs`, and `AUTH_CHANNELS` in `crates/ua-server/src/events.rs`.

## 8. Slice plan and red-tier approval boundaries

All implementation slices touch authorization surfaces and require explicit owner scope approval before coding:

| Slice | Scope | Red-tier touchpoints | Schema slot? |
|---|---|---|---|
| **Slice 0 (this PR)** | Design note `docs/profiles.md` | None (green tier) | No |
| **Slice 1 — Config-defined profiles & subset containment** | Replace closed `Profile` dispatch in `ua-core` / `ua-tools` with `ProfileId` + `ProfileCatalog` (preserving all 10 built-in names & 5 legacy aliases); load `[profile_definitions.<name>]` from `config.toml`; strict validation against `builtin_registry() ∪ compiled_out_tools()`; replace `rank()` escalation checks with exact subset containment; retire the 8 hardcoded `Profile::` behavioral sites into declarative constraints; unify `visible_to` + `admit` overlay resolution. | `crates/ua-core/src/profiles.rs`, `crates/ua-core/src/config.rs`, `crates/ua-tools/src/registry.rs`, `crates/ua-tools/src/policy.rs`, `crates/ua-tools/src/sessions.rs` | **No** |
| **Slice 2 — Org-scoped SQLite profiles & governed CRUD** | `crates/ua-store/src/profiles.rs` (`profiles.v1` + `organization.v1.profiles`: `org_profiles` + append-only `org_profile_revisions`); `profile_definition_{list,get,put,delete,rollback}` tools; `orgs.allowed_profiles` / `offices` / `org_seats` / `org_memberships` / `skill_assignments` / `mcp_servers` validation against org catalog; `agent.profile.definition_*` ledger events + egress schema + `read_only_audit` / `profiles.json` entries. | Schema slot (`profiles.v1` + `organization.v1.profiles`), `crates/ua-core/src/profiles.json`, `export_schema.rs` | **Yes (1 slot)** |
| **Slice 3 — UI, `system_doctor` & per-org policy presets** | Control Center read/diff views for org profiles; `system_doctor` check for config-shadowed DB revisions and stale references; integration with per-org `policy.yaml` presets ([policy.md](policy.md#policy-presets-and-per-organization-layering-design--3073)). | None (green tier unless adding tools) | **No** |

## 9. Acceptance tests

### Slice 1
1. **Strict registry validation:** a `[profile_definitions.<name>]` naming an unknown tool, an unknown manager action, an invalid profile slug, a reserved legacy alias, `acp-session`, or a circular `extends` chain is **refused at hub startup** (never silently ignored).
2. **Narrowing and non-escalation:** a user-defined profile can only see and call tools/actions in its resolved set; `profile_activate` and `policy.profile_defaults` accept a switch only when `effective(target) ⊆ effective(ceiling)` (tools, actions, and constraints) and refuse any non-subset or incomparable profile (even if tool counts are smaller).
3. **Behavioral constraint parity:** a custom profile extending `reviewer` or `remote-vault-curator` inherits `task_edit_other_claims = false` or `vault_write_scope = "curated_only"` declaratively; `authz_guard.rs` stays at `profile_authority_use = 0` and lowers `profile_check`.
4. **Membership ceiling wins:** an `auditor` assigned a custom profile that includes write tools is still refused on every non-`read_only` tool by `membership_gate`.
5. **Listing/call parity:** `Registry::visible_to` (`list_tools`, `GET /api/tools`) and `Registry::admit` (`call_tool`) agree under both custom profiles and narrowed policy overlays.

### Slice 2
6. **Two-organization isolation:** a custom profile or built-in override created in `org-b` is invisible to `default` and `org-a`, cannot be assigned across orgs, and emits `agent.profile.definition_*` events strictly in `org-b`'s ledger.
7. **Governance & approval:** non-`org_owner` callers are refused; `org_owner` writes require human approval with separation of duties and exact `definition_sha256`; `org_profile_revisions` refuses `UPDATE`/`DELETE` at SQLite trigger level; rollback creates a new version and restores the prior effective tool set.
8. **Referential safety:** deleting a custom profile still referenced by an office, seat, membership, `orgs.allowed_profiles`, `skill_assignments`, or another profile's `extends` is refused with `conflict`; deleting an org override of a built-in profile reverts cleanly to the compiled default.
9. **Non-default organization upper bound and `operator` fence:** non-default organizations cannot create, override, or assign `operator` or `acp-session`, **and** cannot commit a harmlessly named custom profile (for example `helper`) with `mode = "allow_all"`, with `mode = "deny_list"` that leaves `operator`-only tools reachable, or with `allow_tools` naming `operator`-only tools or looser constraints than the organization's assignable built-in ceiling. Verify both commit-time refusal and resolution-time fail-closed refusal when a stored non-default definition exceeds the current ceiling after a built-in profile narrows.
