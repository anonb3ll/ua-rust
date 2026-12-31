# Identity and membership migration

Status: **design, nothing in this document is built yet.** This is the
implementation design for activation gate 1 of the organization standard:
`#2790` (immutable agent and node ids, org-local names) and `#2791` (people,
memberships, sessions bound to one organization). It implements the
[Contract](organization.md#contract) in `docs/organization.md` and does not
re-argue it; where this document and the contract disagree, the contract wins
and this document is the defect. Section numbers such as §2 refer to that
contract.

Measured against `origin/main` at `347f8e0`. Line numbers are that commit's.

## 1. What keys on a label today

"Keys on a label" means a name is used as a primary or unique key, as a lookup
key, or as a reference that carries a credential, ownership, work or authority.
Pure attribution (who wrote a row) is listed separately, because the design
treats it differently (§2 below, *Attribution*).

### 1.1 Keys

Fourteen tables use a name as their key or as their lookup index. None of them
is keyed by an immutable id. (As measured at `347f8e0`; I8a has since rebuilt the
first three, and I8b `nodes`, `node_claim_ops` and `node_acceptance`.)

| Table | Key | Where | Note |
|---|---|---|---|
| `agents` | `label` PK, case-sensitive | `ua-tools/src/families/core_schema.rs:57` | The `agents_label_nocase` index `organization.md` lists under `organization.v1` is not in the tree: two rows may spell one label in different letter cases (`agent_label_ambiguous`, `governance/lifecycle.rs:980`, `delegation.rs:548`). |
| `agent_lifecycle` | `agent` PK `NOCASE` | `governance/mod.rs:65` | Follows the label; outlives `agents` rows only until `agent_forget`. |
| `session_profiles` | `(identity, session_key)` | `ua-tools/src/sessions.rs:21` | A label, not an id. |
| `nodes` | `node` PK, case-sensitive | `families/nodes.rs:76` | One hub namespace: another organization's name is refused `node_owned_elsewhere` (`nodes.rs:991`, `dispatch/tools.rs:581`), which reveals that it exists. |
| `node_claim_ops` | `(node, op_id)` | `node_queue/mod.rs:115` | Led by a node name. |
| `node_acceptance` | `node` PK | `node_queue/acceptance.rs:59` | |
| `harness_config_report_window` | `node` PK | `harness_config/mod.rs:139` | `organization.md` plans `(org_id, node)`; still a name. |
| `org_role_grants` | `(org_id, label)` `NOCASE` | `ua-org/src/schema.rs:56` | A re-created label inherits the grant (`#2794`). |
| `org_seats` | `(org_id, label)` `NOCASE` | `ua-org/src/schema.rs:66` | Same. |
| `org_service_identities` | `(org_id, label)` `NOCASE` | `ua-org/src/schema.rs:77` | Same. |
| `zulip_fetch_cursors` | `(agent_label, channel, topic)`, **no `org_id`** | `families/zulip.rs:59` | Two organizations would share one cursor. |
| `ui_sessions` | indexed by `label` | `families/tokens.rs:106`, `:117` | A human's session is a label; no `org_id`, no `user_id`. |
| `passkeys`, `webauthn_states`, `login_links` | `label` | `families/tokens.rs:118`, `:126`, `:135` | A human's credentials are keyed by label. |

There is no `users`, `org_memberships` or `org_bootstrap` table, and no tool
creates an organization or changes `orgs.status`: no Rust source outside tests
writes either. Humans exist only as `human_identities` in configuration.

### 1.2 References that carry a credential, ownership, work or authority

Forty-five columns in thirty-six tables hold a label where the contract
requires an id.

| Subsystem | Columns | Where |
|---|---|---|
| Credentials and sessions | `agent_tokens.agent_label`; `agent_sessions.agent`; `session_credentials.agent_label`, `.node`; `session_handoff_notes.agent`; `session_wake.node`; `session_wake_offers.node`; `oauth_codes.subject`, `oauth_grants.subject`, `oauth_tokens.subject` | `sessions.rs:32`, `core_schema.rs:73`, `node_queue/credentials.rs:66`, `continuity/mod.rs:87`, `wake.rs:133`, `wake.rs:110`, `tokens.rs:59`, `:72`, `:86` |
| Nodes, leases and queues | `nodes.agent` (owner); `node_dispatch.node`, `.agent`; `node_claim_ops.identity`; `node_acceptance.agent`; `node_command.owner_agent`; `node_command_notice.owner_agent`; `dispatch_runs.agent_label`; `dispatch_receipts.agent_label`; `tasks.claimed_by`, `.current_run_agent`; `task_hold_members.cancelled_run_agent` | `nodes.rs:77`, `node_queue/mod.rs:77`, `:115`, `:140`, `:155`, `acceptance.rs:59`, `dispatch/mod.rs:46`, `:91`, `core_schema.rs:9`, `:34`, `governance/mod.rs:98` |
| Delegation and approvals | `delegations.from_agent`, `.to_agent`; `approvals.requested_by`, `.resolved_by`; `deliverable_releases.requester`, `.approver` | `delegation.rs:34`, `approvals.rs:29`, `ua-deliverables/src/schema.rs:122` |
| Messaging and ingress | `message_index.recipient`, `.sender`; `relay_messages.target`, `.requested_by`; `notify_outbox.agent`; `pending_notifications.agent`; `zulip_sends.agent_label`; `vault_ingest_ledger.agent` | `messaging.rs:45`, `relay/mod.rs:62`, `notify.rs:65`, `:82`, `zulip.rs:67`, `vault/mod.rs:53` |
| Ownership | `routines.owner`; `workflow_runs.owner`; `plan_steps.owner`; `memory.author` (decides private-note visibility); `skill_assignments.target` (when `target_type` is an agent); `orgs.memory_consolidator_label` | `routines.rs:48`, `workflows/mod.rs:59`, `plans.rs:62`, `ua-memory/src/schema.rs:18`, `skill_registry.rs:105`, `ua-store/src/org.rs:52` |
| Harness config | `harness_config_proposals.node`, `.agent`; `harness_config_drift.node` | `harness_config/mod.rs:106`, `:127` |

### 1.3 Attribution

Sixty-six columns record who did something, by label, and carry no authority:
`agent_lifecycle.actor`, `.imposed_by`, `.owner`; `agent_tokens.issued_by`;
`autonomous_cycles.created_by`; `autonomous_cycle_transitions.actor`;
`autonomous_cycle_usage.actor`; `config_revisions.actor`;
`deliverables.created_by`; `deliverable_releases.cancelled_by`;
`dispatch_runs.actor`, `.cancelled_by`; `dispatch_receipts.reported_by`;
`event_log.originator` (`ua-store/src/ledger.rs:116`); `goals.created_by`;
`graph_canvas_scenes.created_by`, `.updated_by`;
`graph_canvas_revisions.updated_by`, `.replaced_by`; `graph_nodes.asserted_by`;
`graph_edges.asserted_by`; `harness_config_bundles.published_by`;
`harness_config_proposals.resolved_by`; `login_links.created_by`;
`managed_secrets.created_by`, `.updated_by`; `mcp_servers.registered_by`,
`.reviewed_by`, `.revoked_by`; `memory.updated_by`; `memory_versions.actor`;
`node_acceptance.started_by`, `.attested_by`; `node_dispatch.created_by`;
`node_followups.created_by`; `nodes.retired_by`; `oauth_grants.approved_by`;
`org_role_grants.added_by`; `plans.author`;
`policy_authorizations.authorized_by`, `.consumed_by`, `.revoked_by`;
`project_repo_bindings.bound_by`; `provider_accounts.created_by`,
`.updated_by`; `session_credentials.issued_by`; `session_wake.granted_by`,
`.declined_by`; `skill_assignments.assigned_by`;
`skill_publish_staging.requested_by`; `skill_sources.added_by`, `.revoked_by`;
`skill_versions.published_by`; `skill_version_yanks.yanked_by`;
`task_checks.recorded_by`; `task_comments.author`;
`task_dependencies.created_by`; `task_goal_links.linked_by`;
`task_holds.created_by`, `.released_by`; `task_workflow.updated_by`;
`tasks.parked_by`; `tool_calls.caller`; `work_proposals.proposer`;
`work_proposal_items.decided_by`, `.approving_by`. The graph store already fences these for
non-default organizations: a non-`system` `asserted_by` there is refused
`principal_id_required` until `#2790` supplies ids (`ua-store/src/graph.rs:17`,
`ua-graph/src/write.rs:244`).

The inventory is reproducible: every `CREATE TABLE` in non-test source, every
`TEXT` column named `label`, `agent`, `node`, `owner`, `author`, `actor`,
`identity`, `subject`, `target`, `recipient`, `sender`, `requester`,
`approver`, `claimed_by`, `from_agent`, `to_agent`, or ending in `_by`,
`_agent`, `_label` or `_user`, then classified by hand. Hub tables
(`provider_accounts.label`, `mcp_servers.name`, `dispatch_meta.key`) are
hub-scoped by declaration (§3) and excluded.

### 1.4 Query and code sites

| Measure | Count | How |
|---|---|---|
| SQL predicates on a label-shaped column (`label`, `agent`, `agent_label`, `node`, `from_agent`, `to_agent`, `requested_by`, `resolved_by`, `claimed_by`, `owner`, `recipient`, `sender`, `identity`, `subject`, `target` compared with a bound value: `= ?`, `[NOT] IN (..)`, `= lower(..)`; an `UPDATE … SET` assignment is not a predicate) | **183** in 40 files | the label-key ratchet's `syn` scan of non-test `crates/*/src/**/*.rs` (slice I2, #180) |
| `caller.label` uses | **204** in 58 files (`ua-tools` 182, `ua-memory` 11, `ua-server` 6, `ua-org` 5) | same |
| `is_human(` calls | **45** | same; the authority guard (`ua-core/tests/authz_guard.rs`) already ratchets them |
| `claimed_by` mentions | **103** | same |
| Label-keyed configuration | **10**: `agent_tokens`, `human_identities`, `lifecycle_operators`, `revoked_agents`, `agent_scopes`, `profiles`, `agent_workspaces`, `oauth_identities`, `oauth_client_credentials`, `slack_identities` | `ua-core/src/config.rs:74`–`:320` |

The predicate count per file, highest first: `harness_config/mod.rs` 17,
`governance/lifecycle.rs` 15, `nodes.rs` 14, `agents.rs` 13, `wake.rs` 12,
`delegation.rs` 12, `messaging.rs` 11, `node_queue/claim.rs` 9,
`sessions_lifecycle.rs` 7, `provider_accounts.rs` 7 (hub table),
`approvals.rs` 7, `skill_registry.rs` 5, `node_queue/mod.rs` 5,
`node_queue/acceptance.rs` 5, `events.rs` 5, `capability.rs` 4, then 24 files
with 1–3 each.

**Correction (architecture read of this PR).** The first version of this
section reported 194 predicates from a `grep -E`. That grep counted 12
`UPDATE … SET <column> = ?` assignments, which write a label but filter on
none (5 in `harness_config/mod.rs`, 2 in `plans.rs`, 1 each in
`approvals.rs`, `dispatch/tools.rs`, `nodes.rs`, `relay/mod.rs` and
`tasks/write.rs`), and missed the tree's one `IN (..)` filter,
`node IN (SELECT …)` at `harness_config/mod.rs:1350`: 194 − 12 + 1 = 183. The
counting rule is the one in `crates/ua-store/tests/it/label_key_guard.rs` and
`docs/store.md` ("Label-key ratchet").

### 1.5 The callers, by subsystem

- **Auth, configuration, MCP, HTTP, CLI.** `Caller` carries `label` and
  `org_id` and nothing else that identifies a principal
  (`ua-core/src/identity.rs:44`, `:58`); `org_id` deserializes with
  `#[serde(default = "default_org")]` (`:57`). The HTTP resolver turns a static
  token, a managed token (`agent_tokens.agent_label`), a node session
  credential, an OAuth grant (`subject`) and a UI session (`ui_sessions.label`)
  into `AuthIdentity { label, org_id }` (`ua-server/src/auth.rs:46`, `:73`,
  `:134`, `:193`, `:418`) and refuses a label another organization holds
  (`held_outside_default`, `auth.rs:113`, `families/tokens.rs:204`). Humans are
  `Config::is_human(label)` (`config.rs:1256`) at `login.rs:223`, `:327`,
  `compat_api.rs:123`, `oauth/authorize.rs:195`, `:330`, `oauth/token.rs:186`,
  and the CLI (`ua-cli/src/main.rs:159`, `:209`). MCP stdio builds
  `Caller::local(label, Transport::Stdio)` (`ua-server/src/mcp.rs:41`) with no
  second-organization check. Slack maps a workspace user to a label
  (`config.rs:543`, `slack_api.rs:287`).
- **The label namespace.** `label_org` (`agents.rs:258`), `require_label_free`
  (`:308`), `touch_agent`'s auto-create (`:524`), the four label validators
  (`agents.rs:438`, `delegation.rs:108`, `ua-org/src/registry.rs:561`,
  `zulip.rs:241`), which disagree with each other and with §3 (below), and
  the `agent_label_taken` refusals (`agents.rs:287`, `ua-cli/src/main.rs:173`,
  `ua-server/src/slack_api.rs:287`).
- **Messaging.** Recipient and sender lookups by label
  (`messaging.rs:1103`, `:1264`), relay targets, notify outbox rows, Zulip
  sends and the org-less Zulip cursor.
- **Delegation.** The target is resolved by label, case-insensitively, inside
  the delegator's organization (`delegation.rs:559`); the run fence matches
  `tasks.claimed_by` by label (`delegation.rs:886`).
- **Leases and queues.** Task claims (`tasks.claimed_by`, `policy.rs:747`,
  `governance/claim_release.rs:155`), node claims (`node_queue/claim.rs`, 9
  predicates), claim operations led by a node name, dispatch runs and
  receipts by `agent_label`, the node owner check (`nodes.rs:198`), the
  per-agent node cap (`nodes.rs:997`).
- **Lifecycle.** Retire, unretire, forget and hub recovery act on a label
  (`governance/lifecycle.rs:910`, `:1053`; `nodes.rs:1505`). `agent_forget`
  deletes `agents`, `agent_lifecycle` and `session_profiles` and leaves grants,
  seats, service identities, tokens, delegations, approvals and cursors keyed
  by the freed label (§2, "Today"). There is no rename.
- **Import and backup.** `ua-import` copies `agents`, `agent_tokens`,
  `delegations`, `approvals` and `nodes` by label (`ua-import/src/map.rs:165`,
  `:167`, `:205`, `:237`, `:238`; the node special case at `lib.rs:1198`).
  `ua backup` and restore copy the file and carry no label logic
  (`ua-store/src/backup.rs:1007`, `:1437`).
- **Evidence.** Evidence queries match `tasks.claimed_by` by label
  (`families/evidence.rs:382`); the ledger's `originator` is a label; the
  evidence bundle in flight (#171) exports ledger rows with it.

### 1.6 Suspension today

`org_suspended` / `OrgSuspended` appears nowhere in Rust source. Suspension is
**partly built under another name**: `orgs.status` has
`CHECK (status IN ('active','suspended'))`, and a suspended organization's
caller is refused `organization_suspended` at the registry entry
(`require_caller_org`, `ua-tools/src/registry.rs:772`) and again at each tenant
family's write gate (`agents.rs:164`, `node_queue/mod.rs:392`,
`messaging.rs:175`, `relay/mod.rs:203`, `ua-memory/src/note.rs:603`). **Not
built:** any tool or command that suspends or reactivates (only tests write
`orgs.status`), the owner and auditor read-only exception (§4: today a
suspended organization refuses everything), a ledger event for a suspension,
and any effect on `'default'` (the registry check skips it,
`registry.rs:773`).

*Since then:* M2c built the owner and auditor read-only exception, and M7 the
`org_suspend` and `org_reactivate` tools with their ledger event;
`'default'` cannot be suspended (open question 12).

## 2. Target model

### Ids

| Kind | Column | Minted |
|---|---|---|
| Agent | `agents.agent_id` | by the hub, in the inserting transaction |
| Node | `nodes.node_id` | same |
| Person | `users.id` | same; global across organizations |

All three are lowercase hyphenated UUIDv7 text (36 characters), from the
workspace's `uuid` dependency (`Cargo.toml:34`, `v7` feature already on).
`ua-core` gains opaque newtypes `AgentId`, `NodeId`, `UserId` and an enum
`PrincipalKind { Agent, Node, User, System }`. A newtype validates only the
shape; nothing parses an id for an organization, a type or a time (§8). An id
column is `NOT NULL` once its family is contracted, unique hub-wide, and
guarded by an immutability trigger (`<table>_<col>_immutable`, the
`org_immutable` pattern). A deleted row's id is never reissued: UUIDv7 does not
repeat, and `principal_names` keeps it.

`Caller` gains `principal_id: Option<String>` (the agent's or node's id) and,
with `#2791`, `user_id: Option<String>`. The adapter sets both from the
verified credential, like `org_id`; a tool never reads either from arguments.

### Uniqueness

Every tenant-scoped name is unique on `(org_id, resource_type, lower(name))`.
SQLite has no cross-table key, so each resource type is its own table and its
own index:

| Resource | Unique index after contract |
|---|---|
| Agent | `agents (org_id, label COLLATE NOCASE)` |
| Node | `nodes (org_id, node COLLATE NOCASE)` |
| Person | `org_memberships (org_id, name COLLATE NOCASE)` |
| Team | `teams (org_id, slug)` |

`users` carries no name at all (open question 3). An agent label and a person
name never collide, because they are different resource types in different
tables (§3, §10 row 13).

**Charset.** A new agent label or person name is `[A-Za-z][A-Za-z0-9_-]{0,63}`
(§3), checked by one function, `ua_core::names::clean_name`, replacing the four
validators of §1.5. Today `agents.rs:438` and `delegation.rs:108` also accept
`.`, `:` and `@`, a leading digit and up to 128 characters, so legacy rows may
not conform (open question 1). Node names keep their own ASCII rule
(`nodes.rs:157`, `[A-Za-z0-9._-]{1,128}` starting alphanumeric), compared
case-insensitively (open question 2).

### The name timeline

```sql
CREATE TABLE principal_names (
    seq      INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id   TEXT NOT NULL,
    kind     TEXT NOT NULL CHECK (kind IN ('agent','node','user')),
    id       TEXT NOT NULL,
    label    TEXT NOT NULL COLLATE NOCASE,
    from_at  TEXT,            -- NULL: held before the migration, start unknown
    to_at    TEXT             -- NULL: still held
);
CREATE INDEX principal_names_by_id    ON principal_names (org_id, kind, id);
CREATE INDEX principal_names_by_label ON principal_names (org_id, kind, label, from_at);
-- at most one open interval per name and per principal
CREATE UNIQUE INDEX principal_names_open_label
    ON principal_names (org_id, kind, label) WHERE to_at IS NULL;
CREATE UNIQUE INDEX principal_names_open_id
    ON principal_names (org_id, kind, id) WHERE to_at IS NULL;
```

Rows are appended and closed, never rewritten (an update trigger refuses any
change but setting `to_at` once; a delete trigger refuses deletes). A create
opens an interval, a rename closes one and opens another, a forget closes one,
a retirement changes nothing (§2, §9). This is the projection §9 names; it is
how a pre-migration label in the ledger or in an attribution column resolves
to the principal that held it at that row's time, or to `unknown`.

### Resolution

One function, `ua_tools::identity::resolve(conn, org_id, kind, name)`, returns
`Option<Id>`: exact case-insensitive match on the org-local index, inside the
caller's verified organization only. There is no hub-wide lookup. Every tool
that takes a principal by name resolves it once, at the start, and from then
on works by id. A tool that already takes a name keeps taking it (§9 step 3,
"keep the name as an accepted lookup key"); a principal-targeting tool also
accepts `agent_id` or `node_id`, and its answer carries the id beside the
name.

### Bindings

| Thing | Binds to |
|---|---|
| Managed agent token | `agent_tokens.agent_id` |
| Node session credential | `session_credentials.agent_id`, `.node_id` |
| OAuth grant | `oauth_grants.subject_id` (an agent; OAuth never acts as a human) |
| UI session, login link, passkey | `user_id` + `org_id` (`#2791`) |
| Static configuration token | the `'default'` agent row its label names (hub configuration, §6) |
| Work (claims, node items, runs, delegations) | the claimant's or target's id |
| Ownership (nodes, routines, workflows, plan steps, private memory) | the owner's id |
| Approvals | `requested_by_kind` + `_id`, `resolved_by_kind` + `_id` |
| Grants, seats, service identities | `(org_id, principal_kind, principal_id)` |
| Ledger events | `actor: {org_id, kind, id}` in the payload (open question 5) |

**Attribution.** The sixty-six attribution columns of §1.3 are not given id
columns in gate 1. They stay the name recorded at the time, never a lookup
key, and resolve through `principal_names` at the row's own timestamp. A source
ratchet (slice I2) keeps any of them from becoming a key (open question 4).

### Refusals

| Situation | Answer |
|---|---|
| A name or id in another organization, or nowhere | `not_found`, same text, same fields (§7) |
| A create whose name the caller's own organization holds | `name_taken` (reveals only the caller's own organization) |
| A create whose name another organization holds | succeeds: there is no such state under org-local names (§3) |
| A configuration-reserved label in a non-default organization | `label_reserved` (reveals hub configuration, never another organization's rows) |
| A name outside the charset | `invalid_label` |
| A new agent label the hub sends its own messages under (`system`, `pr-watch`, `hub-…`) | `reserved_sender` |
| Hub recovery naming a label instead of `(org_id, id)` | `ambiguous_target` (§10 row 17) |
| A caller with no organization | `caller_without_org` (§7) |
| An unknown or suspended organization | `unknown_organization`, `organization_suspended` (open question 6) |
| A credential whose organization disagrees with its subject's | refused as unauthenticated, as today (`auth.rs`) |

No refusal carries another organization's id, name, slug, count or status.

### People and sessions (`#2791`)

- `users (id, status, bootstrap, created_at)`: global, no name (not even a
  display name).
- `org_memberships (org_id, user_id, name, role, profile, added_by, added_at)`,
  `PRIMARY KEY (org_id, user_id)`, `UNIQUE (org_id, name COLLATE NOCASE)`, the
  `role` `CHECK` holding the contract's five values (open question 7).
- `org_bootstrap (label, user_id, synced_at)`: the once-only tombstone.
- `ui_sessions`, `login_links`, `passkeys` gain `user_id`, and the session
  rows `org_id`. A login chooses one membership; every request re-validates
  that membership; switching organization issues a new session id and CSRF
  token; a removed membership's sessions stop resolving on the next request.
- A hub owner is a `users.id` with `bootstrap = 1` that configuration names; a
  legacy label in `human_identities` resolves to its bootstrap row once.
- `Config::is_human` is replaced by `ua-org::authz` reading memberships (*Who
  is a human*); authority never comes from a profile, a label or a request
  body.

**Enrolment stays closed.** No slice here opens `#2800`. `org_create` (when it
lands in M3) refuses `enrollment_closed` on any store without the rehearsal
marker; agent-token issue, node registration and connector enrolment for a
non-default organization refuse the same way. Every two-organization proof
runs on a test home or a rehearsal store (§5).

### Credential lifetimes

| Credential | Today | Gate 1 |
|---|---|---|
| Managed agent token | no expiry unless the issuer sets one (`sessions.rs:37`) | new tokens default to 90 days, at most 365; existing tokens untouched and counted by `system_doctor` (open question 8) |
| Static configuration token | no expiry; hub configuration | unchanged; `'default'` only |
| Node session credential | idle and absolute expiry (`credentials.rs:78`) | unchanged; bound to the item's organization and the node and agent ids |
| OAuth access / refresh | 3600 s / 30 days (`config.rs:817`) | unchanged; the grant carries `org_id` and `subject_id`, checked on every use |
| UI session | 12 h, clamped 1 h–30 days (`config.rs:821`, `login.rs:276`) | unchanged length; bound to `(user_id, org_id)`, re-validated each request |
| Login link / passkey ceremony | 600 s / 300 s (`config.rs:822`, `login.rs:56`) | unchanged; a link names `(user_id, org_id)` |

**Revocation.** Removing a membership revokes that organization's UI sessions
and login links for the user. Suspending a user (hub owner only) revokes all of
the user's sessions. Suspending an organization deletes nothing: its
credentials are refused on use, except owner and auditor reads (§4). Forgetting
an agent revokes its tokens, OAuth sign-ins and session credentials by id
(today's code does it by label). Each revocation is a ledger event naming ids.

### Platform recovery

The two hub-owner writes of §6 only: retire-and-forget by `(org_id, id)` with
`any_org`, and the owner grant to an existing membership by `(org_id,
user_id)`, with the cooling-off proposal or `ua org recover-owner` on the hub
host when the hub has a sole owner (§5). `ua org adopt-owner` resolves a
bootstrap conflict. Each records actor id, target id, safeguard, delay and
reason. None takes a label.

## 3. Slices

`I` slices implement `#2790`, `M` slices `#2791`. **[schema]** marks a slice
that adds a schema part or a standalone procedure.

**Serialization.** Two schema-adding branches are never open at once: each
appends to `crates/ua-tools/tests/fixtures/schema_part_names.txt`, and each
must be rehearsed on top of the one before it. #171's six schema parts
(`evidence_bundle_snapshot.v1`, `.v2.insert_guards`, `.v3.no_rowid_update`;
`evidence_key_store.v3.no_replace`, `.v4.no_rowid_replace`,
`.v5.no_rowid_update`) landed as #186 at `27bbd4cc`, and the non-schema
slices I1–I3 have landed. The rule now binds the identity chain
I4 → I5a → I5b → I5c → I5d → I6, each rehearsed on top of the one before it.
#187 (I4) is the open **[schema]** slice; #175 adds no part.

Every **[schema]** slice: is rehearsed on a populated legacy copy before it
lands (section 5); takes a pre-phase backup at deploy; has no down-migration
(rollback is a restore of that backup and the previous build, which the
unknown-part fence forces); and lands its writers' dual-write in the same PR as
its columns, so no build ever knows a part without writing it.

### Phase A: groundwork (no schema)

**I1. Names and ids.** `ua-core/src/names.rs`: `clean_name` (§3 charset),
`legacy_name_ok` (accepts a stored legacy label for lookup only), the id
newtypes and `PrincipalKind`. Replaces the validators at `agents.rs:438`,
`delegation.rs:108`, `ua-org/src/registry.rs:561`, `zulip.rs:241`. New names
outside the charset are refused `invalid_label`; stored ones still resolve.
Tests: `ua-core` unit tests (charset, case, non-ASCII refusal, 64-byte bound);
`agents_tenant.rs` and `delegation_tenant.rs` gain one refusal case each.
Rollback: revert.

**I2. Label-key ratchet** (built in #180). `crates/ua-store/tests/it/label_key_guard.rs`,
in `ua-store` and counted **per file**, a finer ratchet than per crate: three
categories, each of which may only go down, checked against
`label_key_guard/baseline.txt`. At `347f8e0` they are 183 label predicates in
40 files (§1.4), 19 attribution-column predicates in 15 files (§1.3: those
columns must never become lookup keys), and 18 `caller.label` values written
straight into a `params!` / `named_params!` list in 9 files. The counting rule,
with its predicate shapes and the exclusion of `SET` assignments, lives in the
guard's doc comment. Its known limits are stated there: a `caller.label`
hoisted through a `let` before the bind list, a column name supplied by a
`format!` argument, and SQL split across `concat!` pieces are not seen, so
the `let` dodge is a speed bump, not a guarantee; the raw-SQL ratchet bounds
where new SQL may appear at all. The architecture read sets three conditions
on the guard, reviewed on #180: the counting rule in the doc comment, a
vacuity check (non-empty file list, the known-hot files found, each with a
count of at least 1 where the baseline says so), and the `let` limit kept
documented. Tests: the guard itself. Rollback: revert.

**I3. Preflight and rehearsal tooling** (built in #181). Hub-host commands
in `ua-cli/src/ops/org.rs` (operations, like `ua backup`: they run no tool
code; `rehearsal-check` applies schema parts):

- `ua org identity-preflight --db <path> [--names]`: read-only. Reports
  case-collision groups in `agents.label` and `nodes.node`, non-conforming
  names, and, per table and column of §1.2, references split three ways:
  `no_membership_yet`, `dangling` (no principal) and `ambiguous` (several case
  variants). A reference with no agent row is `no_membership_yet` only when it
  resolves to a person, and the report records which branch forgave it:
  `person_identity` (a configured human identity) or `operator_seat` (a
  configured authority label the org registry grants a role in that
  organization). Every other configured label with no agent row, such as a
  lifecycle operator that is not a person, is `dangling`. Also pre-migration
  forget-and-reuse candidates (a `forgotten` lifecycle event followed by a
  later row under the same label). Prints counts only; `--names` adds the
  names, for the terminal only. **Budget at I4:** a collision, a
  non-conforming name, a `dangling` or an `ambiguous` reference stops the run.
  `no_membership_yet` and `forget_reuse` may remain, under these conditions:
  - each class keeps its own counter (`person_identity`, `operator_seat`,
    `forget_reuse`), never one summed number;
  - a `forget_reuse` row carries `from_at = NULL` (the `principal_names`
    column) with an explicit `unknown` marker, never a fabricated start;
  - a `forget_reuse` row names its ledger forget event, or it counts as
    `dangling`;
  - `no_membership_yet` reaches 0 once I5 and I7 land.

  I4 adds the per-class report shape (`blocking` and `allowed_remaining`) and
  a check a reviewer can point at.
- `ua org rehearsal-create --from <backup> --to <dir>`: restores a backup
  into a fresh private home with sessions and OAuth grants revoked and sets
  the marker (`ledger_meta` key `rehearsal = 1`, open question 13); refuses
  when the target is a store `ua serve` would serve (serve lock,
  `ua-store/src/lock.rs`, and the configured database path).
- `ua serve`, and every other command that opens the hub (`Hub::open_with`:
  `ua mcp`, `ua call`, `ua tools`, `ua token`, `ua login-link`, `ua init`,
  `ua evidence`, `ua import`), refuses a store carrying the marker. Only the
  `ua org` commands, `ua doctor` (which reports the marker) and `ua backup`
  read it. The copy is a backup, not a sandbox: same handling and lifetime,
  deleted after the rehearsal.
- `ua org rehearsal-check --db <dir> [--fence-only] [--matrix]`: the gate-4
  assertions of section 5, extended by each later slice. It reports the
  unknown-part fence from a non-serve open, so step 5 does not rest on the
  marker; `--fence-only` runs only that, for `B0`. `--matrix` arrives with
  the first slice that builds a §10 row.

Plus `crates/ua-tools/tests/common/legacy_identity.rs`, a populated legacy
store builder (every §1.1/§1.2 table, case variants, a dangling reference, a
pre-migration forget-and-reuse, a non-conforming label), built by applying the
parts registered before the slice under test, as `code_tenant.rs:159` does.
Tests: `crates/ua-cli/tests/it/org_rehearsal.rs` (marker refusals both ways,
preflight counts on the fixture). Rollback: revert.

### Phase B: expand and backfill

**I4. [schema] Principal ids** (built in the I4 PR). *Condition
(architecture read):* before I4 opens, it is rehearsed against I3's legacy
fixture, whose case-variant pair must make the collision refusal fire on that
data, not only on a hand-built row. Static part `identity.v1.store`:
`principal_names` and its append-only triggers, since the ledger readers in
`ua-store` resolve through it. Procedure part `identity.v1.principals`:
`agents.agent_id`, `nodes.node_id` (nullable), unique indexes on each, the
immutability triggers, and the org-local indexes
`agents (org_id, label COLLATE NOCASE)` and
`nodes (org_id, node COLLATE NOCASE)` beside the existing hub-wide keys. Both
parts live in `ua-store` (`crates/ua-store/src/principals.rs`), because the
raw-SQL ratchet keeps a pure-SQL procedure there (`docs/store.md`, "What stays
raw"), as `ua_store::org::tenant_part` does. `ua-tools` registers them last,
after the agent and node organization parts. The procedure refuses while a case
collision exists, naming each row pair by `org_id` and rowid (never by name),
and changes nothing: its parts share one transaction.

Dual-write: `touch_agent` (`agents.rs`) and node registration (`nodes.rs`) mint
the id (`ua_store::principals::mint_agent_id` / `mint_node_id`, UUIDv7) and
name it in their `INSERT`. The upsert's conflict branch never touches the id.
Triggers write the timeline in the same statement, so no writer can create a
principal without its interval, and the writers add no SQL:

- `*_name_open` opens an interval from the row's own `created_at` or
  `registered_at`;
- `*_name_close` closes it when the row is deleted (agent and node forget,
  hub recovery);
- `*_name_rename` closes the old name and opens the new one when the name
  column changes (a rename by SQL today, `I10` later);
- `*_<col>_spent` refuses a new row whose id the timeline already holds;
- `*_replace_refused` and `*_rename_replace_refused` refuse a write that
  leaves an open interval under the written name with no row (same
  organization, or the exact spelling in any organization, since the
  hub-wide primary key can collide across organizations);
- `*_no_rowid_update` refuses any change of a principal row's rowid, so
  `UPDATE OR REPLACE … SET rowid` cannot delete the row it collides with;
- `*_<col>_immutable` also refuses filling a `NULL` id with an id the
  timeline has spent or another row holds (schema review B1), so neither a
  backfill nor an `UPDATE OR REPLACE` can reissue or move an id.

`principal_names` also refuses an interval appended already closed, and a
`from_at` or `to_at` that is not a storage-form timestamp (`from_at` may be
`NULL`: held before the migration, I6). It has `(kind, id)` and
`(kind, label)` indexes for the per-insert checks above.

**Two clocks (architecture ruling d2a).** Interval stamps do not come from
`Config.clock`. `from_at` is the writer's `created_at` or `registered_at`; a
close or a rename stamps SQLite's `now`, in the same storage form. So **no
reader may assume `to_at >= from_at`**. `principal_names_close_before_start`
refuses a close stamped before its interval's start, so such a forget fails,
typed `clock_skew` and saying to correct the clock, instead of writing an
inverted interval.

**Replacing a principal row is not a supported write (ruling d2b).** `REPLACE`,
`INSERT OR REPLACE` and `UPDATE OR REPLACE` on `agents` or `nodes` delete the
conflicting row without firing its delete trigger (`recursive_triggers` is
off), which would leave its interval open with no row. The
`*_replace_refused` triggers refuse that write, whether or not the new row
carries an id. No writer in the tree replaces a principal row; forget, then
create. A registration over a name whose open interval has lost its row
(possible only through raw SQL) is refused `name_stranded`, saying to close
that interval.

A row inserted without an id (a legacy writer, the importer, a test) writes no
interval; I6 gives it one. A same-organization case variant is refused
`name_taken` instead of becoming a second row. For agents, `touch_agent`'s
own lookup of the row (now case-insensitive, still one query) decides it
before the insert (ruling d4), and the refusal names the stored spelling and
says to fix the configured label or token that sends the other one.
`ua import python-hub` refuses a source that spells one agent label or node
name two ways, also `name_taken`, naming the table and source rowid and
pointing at `ua org identity-preflight --db <source> --names` (operators can
also pass `--identity-map <json-path>` to fold non-conforming legacy labels and
pre-register retired or dormant default-organization agents; see
`docs/operations.md`). So an agent
heartbeat or session start, or a node daemon that registers under a name cased
differently from the stored one (a hostname, for example), now gets
`name_taken` where before it silently got a second row. That is intended. The mapping of the org-local key's constraint
error stays as the backstop, and is the only check for node names. Existing
rows keep a `NULL` id until I6. Nothing keys on `agent_id` or `node_id` before
I7: no lookup by id, and no id in a URL or a log field. The generic agent read
(`platform_object_get`) names its columns, so its payload does not widen
(ruling d9).

Preflight at I4: separate counters per class (`classes`, each with its
`reason`), `blocking` (the blocking classes by name) and `allowed_remaining`
(`person_identity` and `operator_seat`, the two `no_membership_yet`
branches, and `forget_reuse`), never one summed number. A
`forget_reuse` candidate is an `agents` row whose label an earlier holder had:
a `lifecycle.forgotten` event at or before its `created_at`, or an
`agent.agent.registered` event more than 60 s before it. "Latest" is in
**ledger order** (`event_log.seq`), not timestamp order (ruling d5i). The
candidate is **pointable** when the latest of those events is a forget, which
the report names by its ledger id (`event_log.ulid`, in
`forget_reuse.forget_events`). Otherwise an earlier holder was never
forgotten, and the candidate counts as `dangling` (`forget_reuse.dangling`),
which blocks. The events carry a folded label and no organization: the hub
writes them to the default organization, and outside it writes no label. So a
label-only event explains only a **default-organization** row. A candidate in
any other organization that such an event would explain counts as `dangling`
(ruling d5ii). Otherwise I6 would stamp an unknown start on a principal that
was never a reuse. `rehearsal-check` reports a refused migration as a failed
`migrate` check, with collision counts in the report and the refusal itself on
stderr.

Tests: `crates/ua-tools/tests/it/identity_principals.rs` (a fresh store and
idempotent re-open, the refusal on the legacy fixture's pairs, the resolved
fixture upgrading without backfill, new rows carrying ids with their creation
recorded, forget closing the interval, triggers refusing id updates and timeline
rewrites, the case-variant refusal, a replace refused with and without an id, a
close stamped before its start refused, the agent read's pinned payload); `crates/ua-cli/tests/it/org_rehearsal.rs`
(the budget fields on the fixture; `rehearsal-create` then `rehearsal-check`
showing the refusal, then passing once the pairs are resolved; a pre-I4 fence
refusing the migrated copy); `ua-store` unit tests (pointable and dangling
`forget_reuse`, a label-only event explaining only a default-organization
row, the budget, the timeline and replace triggers). Rollback: restore +
previous build.

**I5. [schema] Reference ids**, one part per family (`Parts per table
family`), one PR each, serialized: I5a `identity.v1.tools.credentials` (built
in the I5a PR, below)
(`agent_tokens.agent_id`, `agent_sessions.agent_id`,
`session_credentials.agent_id`/`node_id`, `session_handoff_notes.agent_id`,
`session_wake.node_id`, `session_wake_offers.node_id`,
`agent_lifecycle.agent_id`, `session_profiles.principal_kind`/`principal_id`,
`oauth_*.subject_id`, and `oauth_grants.org_id` with its tenant triggers,
since `oauth_grants` is on `GRANT_MISSING_ORG_ID` today,
`org_classification.rs:336`); I5b `identity.v1.tools.work` (`nodes.agent_id`,
`node_dispatch.node_id`/`agent_id`, `node_claim_ops.node_id`,
`node_acceptance.node_id`, `node_command` and `node_command_notice`
`owner_agent_id`, `dispatch_runs.agent_id`, `dispatch_receipts.agent_id`,
`tasks.claimed_by_id` and `.current_run_agent_id`,
`task_hold_members.cancelled_run_agent_id`,
`delegations.from_agent_id`/`to_agent_id`, approvals' kind and id pairs,
`harness_config_*` ids, the three owner columns, `memory.author_id`,
`skill_assignments.target_id`, `deliverable_releases` requester and approver
ids, `orgs.memory_consolidator_id`); I5c `identity.v1.tools.messaging`
(`message_index`, `relay_messages`,
`notify_outbox`, `pending_notifications`, `zulip_sends`,
`vault_ingest_ledger`, and `zulip_fetch_cursors.org_id` with its tenant
triggers); I5d `identity.v1.org.registry` (`org_role_grants`, `org_seats`,
`org_service_identities`: `principal_kind`, `principal_id`, and
`org_role_grants.added_by_kind` / `added_by_id`, all writer-passed; shared
with `#2794`, open question 11; see *As built for I5d*). Each adds nullable columns, same-organization
`*_id_org_parent` triggers against the principal tables, and dual-write in
every writer of its family. A column on a table another crate owns is that
crate's part, in the same PR (`memory.author_id` in `ua-memory`,
`deliverable_releases` in `ua-deliverables`, `orgs` in `ua-store`). Tests: one
upgrade-and-dual-write test per family in its existing `*_tenant.rs`.
Rollback: restore + previous build.

*As built for I5a.* One procedure, `ua_store::principal_refs::ref_part(name,
refs)`, builds every I5 part; I5b–I5d reuse it with their own reference
lists. It lives in `ua-store` beside I4's parts for the same reason (the
raw-SQL ratchet keeps a pure-SQL procedure there), and `ua-tools` registers
`identity.v1.tools.credentials` right after `identity.v1.principals`. A
reference is one argument, `<table>.<label>><id>@<resolver>`, so the part's
checksum covers its reference list and a released part never takes another
column. For each reference it adds the nullable id column, an index led by
`org_id`, and four triggers:

- `<table>_<id>_fill` (`AFTER INSERT`) and `<table>_<id>_follow`
  (`AFTER UPDATE OF <label>`, only when the writer left the id alone) are the
  dual-write: the id is resolved from the label in the writing statement, as
  I4's timeline triggers write `principal_names`. Resolution is §2's: exact
  and case-insensitive on I4's org-local name index, in **the row's own
  organization**, which every writer already sets from the caller's verified
  organization (the insert guard holds every tenant `INSERT` to naming it).
  OAuth codes and tokens carry no organization and resolve in their grant's.
  A label with no principal there, or whose principal has no id yet, writes
  `NULL`. Writers are unchanged, so every insert path (the tools, the CLI's
  `ua token`, the OAuth server, the importer) dual-writes without a new label
  predicate of its own; the label-key ratchet does not count a trigger's
  column-to-column comparison, and none of its counts rises.
- `<table>_<id>_org_parent` and `<table>_<id>_org_parent_update`
  (`BEFORE INSERT`, and `BEFORE UPDATE OF` the id and of the column that
  names the row's organization: `org_id`, or `family_id` for codes and
  tokens): a set id must be **the id its label resolves to** in the row's
  organization (for codes and tokens, the grant's). That refuses another
  organization's id, an id nothing holds, and a same-organization id that
  disagrees with the label (once I7a binds tokens by id, such a row would act
  as one agent while every label read names another). All three get one
  refusal, which names none of them. Every legitimate id writer agrees by
  construction: fill, follow, and I6 resolving by label. The follow trigger
  of a code or token also fires on `family_id`, so moving one to another
  grant resolves it there, and a move whose id would disagree is refused.
- On `oauth_grants`, `oauth_grants_<table>_<id>_rehome` (`BEFORE INSERT`)
  and `_rehome_update` (`BEFORE UPDATE OF family_id, org_id`) for each code
  and token reference. A grant written over an existing one (`INSERT OR
  REPLACE`, whose `BEFORE` trigger fires before conflict resolution, or a
  delete and a new insert of the same `family_id`; `oauth_codes` has no
  foreign key to cascade) must not leave its bound rows naming an agent
  outside its organization, and a grant's `family_id` does not change under
  bound rows.

`ref_part` trusts the column that carries the organization, so it checks it:
it refuses a table whose `org_id` has no `<table>_org_immutable` trigger (and
watches `org_id` in the id check as well), and a `WITHOUT ROWID` table, since
the fill and follow triggers address their row by rowid. I5b–I5d inherit
both refusals.

`session_profiles` takes the pair `principal_kind` (`CHECK` `agent`, `node`,
`user`) and `principal_id`: a binding whose identity has an `agents` row
names `('agent', id)`, and one whose identity has none stays `(NULL, NULL)`
until M1, which replaces the parent trigger so a `user` id can name a
membership (done: `identity.v1.people`, *As built for M1*; the fill still
writes only `('agent', id)`). The resolver goes by label alone: a verified person who
heartbeats gets an `agents` row, so that person's binding also records
`('agent', id)`. That is harmless for profile bindings (nothing reads the
pair before I7a), but it means **I5d must not reuse the `principal`
resolver for authority tables** (`org_role_grants`, `org_seats`,
`org_service_identities`) until a person-held label is told apart from an
agent's. SQL cannot see `human_identities`, so that needs a marker column on
`agents` or the writer passing the kind (open question 14). `oauth_grants` gets `org_id
NOT NULL DEFAULT 'default'` and the generated `oauth_grants_org_exists` /
`_org_immutable` triggers from the `tenant_part` code path, and leaves
`GRANT_MISSING_ORG_ID`; the classification test now also requires a
converted grant table's two triggers. The OAuth server names the
organization on insert (`'default'`: OAuth identities are hub configuration
and a subject held elsewhere is refused on use). Reads, including the grant
reads, are unchanged until I7a. Existing rows keep `NULL` ids (I6).

`ua org rehearsal-check` reads a table without `org_id` as holding every
row in `'default'` (`TableCensus::implied_distribution`), so `oauth_grants`
gaining the column with every grant in `'default'` passes
`org_distribution_unchanged`, and a row landing anywhere else still fails it.

The id indexes come with the columns because Phase C adds no schema: I7a
and I7b look tokens, credentials, grants and lifecycle rows up and revoke
them by id.

**A row written before its principal exists keeps a `NULL` id.** The
dual-write fires when the *referencing* row is written. The normal
provisioning order is to issue a token (or approve a grant) first and have
the agent connect later, and `agent_token_issue` needs no agent row. So those
rows stay `NULL` after the agent's row and id appear, and I6 runs once.
I7a cannot rely on `agent_tokens.agent_id` and I8's `NOT NULL` cannot hold
until this is closed. It was an owner decision recorded before I6 (open
question 15, ruled: option (a), built in I6). The options were:
- a propagation trigger on principal-id birth, scoped so that legacy `NULL`
  rows of a forgotten-and-reused label never bind to the new holder;
- a re-runnable backfill;
- a label fallback in I7a.

The recommendation is the first, scoped by a per-table rowid watermark that
I6 records: only rows written after I6 propagate, and every earlier row was
resolved, counted dangling or listed as a forget-and-reuse by I6 itself.

The evidence bundle's `auth_tokens` class now half-counts the OAuth family:
with `org_id` on `oauth_grants`, an organization checkpoint counts its grants
under `auth_tokens` in `withheld`, while `oauth_codes` and `oauth_tokens`,
which have no `org_id`, are still skipped. Only the counts change, and
exports still verify. I7a, which scopes the OAuth reads, also counts codes
and tokens through their grant.

A pre-existing gap, not I5a's: `tenant_part`'s `_org_immutable` is `BEFORE
UPDATE OF org_id`, so an `INSERT OR REPLACE` that rewrites a tenant row with
another `org_id` is not refused on any tenant table. For rows with a set
reference id, I5a's insert check refuses it (the id disagrees in the new
organization). The general case belongs to the organization work (hub task
#2849).

Tests: `agents_tenant.rs` (the legacy fixture through I4 and then I5a: the
columns, indexes and triggers exist, every legacy row stays `NULL` although
its principal now has an id, and a row written afterwards resolves; a
token, session, profile binding, handoff note, lifecycle row, session
credential, wake row and offer written through the tools carry their
agent's and node's ids, in both organizations; the two-organization
negatives; the grant's organization triggers), `ua-server/tests/oauth.rs`
(the grant, code and every token of a sign-in, refreshes included, carry
the subject's id once it has one, and an earlier sign-in is not
backfilled; moving a code or token to another organization's grant,
replacing or deleting and re-inserting its grant in another organization,
and re-keying its grant are all refused), `ua-cli/tests/org_rehearsal.rs`
(an I4-only build refuses the migrated store and names the unknown part),
and `ua-store` unit tests of the procedure (label agreement, the follow and
org moves, and the refusal of a table with a mutable `org_id` or no rowid).

*As built for I5b.* Four parts, registered after
`identity.v1.tools.credentials` in this order, each built by `ref_part`:
`identity.v1.tools.work` (`ua-store`, the work family's 26 references),
`identity.v1.memory` (`ua-memory`, `memory.author_id`),
`identity.v1.deliverables` (`ua-deliverables`, the `deliverable_releases`
requester and approver pairs) and `identity.v1.orgs` (`ua-store`,
`orgs.memory_consolidator_id`). They inherit I5a's agreement check, its
`org_id` watch, and its refusals of a mutable `org_id` and of a `WITHOUT
ROWID` table; no I5b table is `WITHOUT ROWID`.

The columns, where the list above and the schema differ:

- The node queue's keys and its references both carry ids:
  `node_claim_ops.node_id` and `.agent_id` (from `identity`), and
  `node_acceptance.node_id` and `.agent_id` (from `agent`). §1.2 lists
  `identity` and `agent`; the list above names the `node` keys (§1.1).
- The harness configuration ids are `harness_config_proposals.node_id` and
  `.agent_id`, `harness_config_drift.node_id` and
  `harness_config_report_window.node_id`.
- The three owner columns are `routines.owner_id`, `workflow_runs.owner_id`
  and `plan_steps.owner_id`.
- `skill_assignments.target_id` names an agent only when `target_type` is
  `agent`. `ref_part` gains a guard for it (`@agent?target_type=agent`): on any
  other row the id resolves to `NULL` and a set id is refused, and the follow
  trigger also watches `target_type`. The guard's value is written into the
  trigger as a SQL string literal, so guard columns and values are
  identifiers, never free text; the builder refuses anything else where it
  writes the literal, not only when it parses the argument.
- `orgs` has no `org_id`: the row is the organization. `ref_part` gains the
  `org_agent` resolver, which resolves in the row's own `id`. Nothing kept
  `orgs.id` fixed (only `orgs_no_delete`), and `orgs.id` is the tenant key
  that every `org_id` names, so the part makes it **immutable**:
  `orgs_id_immutable` refuses changing an organization's `id`. A REPLACE
  could still re-key one (an `INSERT OR REPLACE` with a new `id` and an
  existing `slug` deletes the holder without firing `orgs_no_delete`), so
  `orgs_no_rowid_update`, `orgs_replace_refused` and
  `orgs_replace_refused_update` refuse a rowid change, an insert colliding
  with an existing organization's `id`, `slug` or rowid, and a `slug` update
  colliding with another's. Each is a write an `INSERT OR REPLACE` or
  `UPDATE OR REPLACE` would resolve by deleting that organization's row,
  and `orgs_no_delete` does not fire on a REPLACE's delete while
  `recursive_triggers` is off. Immutability also closes the rename that
  stranded every tenant row of an organization with no consolidator id. The
  only `UPDATE` on `orgs` in the tree, `allow_remote_embedder`, is
  unaffected. An `INSERT OR IGNORE` of an organization that exists is now
  refused rather than ignored; no writer in the tree does that after
  `organization.registry.v1`'s seed. One known edge: in a `BEFORE INSERT`
  trigger SQLite gives `NEW.rowid` as -1 when the insert leaves the rowid to
  SQLite, so `orgs_replace_refused`'s rowid comparison would refuse every
  later insert if an organization row were ever written with an explicit
  rowid of -1. Nothing writes one; changing the released trigger needs its
  own part, which is left until a writer could.

**Writer-passed pairs (open question 14, as ruled).** An approval's
`requested_by` and `resolved_by` are `(kind, id)` pairs
(`requested_by_kind` / `requested_by_id`, `resolved_by_kind` /
`resolved_by_id`; `ref_part`'s `principal` resolver now takes any
`<x>_kind` / `<x>_id` pair). A release's requester and approver are pairs
of the same shape (`requester_kind` / `requester_id`, `approver_kind` /
`approver_id`, owner decision D2): one shape for "who approved", and the one
a verifier outside the hub needs to tell a person's release from an
agent's. A person can hold any of those labels, and a
person who heartbeats has an `agents` row, so resolving the label would
record a person's request or approval against an agent. The ruling is that
`principal_kind` comes from the authenticated credential, never from a
request argument; the trigger verifies that the pair **agrees with the
label** (it cannot see where the kind came from: `('node', id)` is accepted
on an approval whose `requested_by` names a node). No writer passes a
verified kind today, so these four references are **writer-passed**
(`@principal:passed`): the columns, indexes and the agreement check exist,
there is no fill or follow trigger, and the ids stay `NULL`. A writer that
later passes the credential's kind and id is checked against the label, and
because no follow trigger moves a passed id, the check also watches the
label: relabelling a row whose id is set is refused unless the id moves
with it. For the release pairs, because no fill runs and the pairs are
added by `ALTER TABLE`, `deliverable_releases_fixed` (which refuses every
update to a pending release) is unchanged; a test compares its text across
the upgrade.

Two more references are writer-passed for the same ruling (review S1):
`memory.author_id` and `delegations.from_agent_id`. Their writers take the
caller's *claimed* label for an anonymous caller, and a person who
heartbeats has an `agents` row, so resolving the label would take an id
from a request argument or record a person's note or delegation against an
agent. They stay `NULL` until a writer passes the credential's id.

*Condition D1 (for I7a and I7c).* The verified kind is built in I7a as
`Caller.principal_kind`, beside `principal_id`, and set only where a
credential becomes a `Caller`, from the credential row's own type
(`agent_tokens` gives `agent`; `session_credentials` gives `node`, or
`agent` when the row names one; `oauth_grants` gives its subject's kind,
`user` only after M1; the static configuration token gives the agent it
names), never from a tool argument. The approval and release writers pass
`caller.principal_kind` and `principal_id`. For `resolved_by` (and a
release's approver) that is the kind and id of the credential that
**resolved** it, not the requester's. Until I7a lands, I7c's by-id
"requester never approves" check reports **not recorded** for a `NULL`
pair and never passes it: a `NULL` pair read as "not the same principal" is
the one way this design could approve itself. A set pair is not sticky
either: the agreement check accepts `(NULL, NULL)`, so a raw `UPDATE` can
clear an approval's pair, and can clear a release's pair in the same
statement that advances the pending release to completed or cancelled (the
one update `deliverable_releases_fixed` lets through). I7c therefore reads a
`NULL` pair as **not recorded** whenever it meets one, not only before I7a.

*Condition D3 (for I7).* The other I5b references stay label-resolved as
I5a's are, and like `session_profiles`, a person who heartbeats resolves to
that agent row. They are attribution (§1.3), so **no authorization or
routing decision may read** `tasks.claimed_by_id`, the three `owner_id`s or
`delegations.to_agent_id` until a verified kind exists (`memory.author_id`
and `delegations.from_agent_id` are writer-passed and `NULL`). A slice that
needs one of them as an authority input converts those columns to
writer-passed first. If I7 reads delegation authority by id, that slice
converts `delegations.to_agent_id` too. I5c adds one label-resolved id under
the same condition: `message_index.recipient_id` (see *As built for I5c*).

**Reads stay the same width.** The new ids are left out of every
whole-row reply: `task_row`, the `task`, `delegation` and `plan` reads of
`platform_object_get`, delegation replies, plan steps, routines, and
dispatch runs and receipts (`drop_reference_ids`, from
`ua_store::principal_refs::reference_columns`). Named-column reads did not
change.

The resolvers read I4's org-local keys (`agents_org_label_nocase`,
`nodes_org_node_nocase`); `EXPLAIN QUERY PLAN` shows a `SEARCH` on them, so
I5b adds no index on `agents` or `nodes`. The propagation of an id to rows
written before their principal (open question 15) is I6's.

Tests: one upgrade test and one dual-write test per family, in
`nodes_tenant.rs`, `tasks_tenant.rs`, `delegation_tenant.rs`,
`approvals_tenant.rs` (approvals and releases), `harness_config_tenant.rs`,
`routines_tenant.rs` (routines and workflow runs), `plans_tenant.rs`,
`skill_tenant.rs` and `memory_tenant.rs` (notes and the consolidator),
through `tests/common/reference_ids.rs`: the legacy fixture through I4,
I5a and I5b keeps every row `NULL` with no table's rows or organizations
changed; rows written afterwards resolve in both organizations; another
organization's label resolves to nothing; another organization's id, an id
nothing holds and a same-organization id that disagrees are refused alike,
naming none of them; writer-passed ids are never filled and accept only an
agreeing id. `tasks_tenant.rs` also claims a task through the tools in both
organizations and checks the reply's shape. `org_classification.rs`
requires every I5 reference id's check triggers and a fixed organization
column; `org_rehearsal.rs` names the I5b parts in the fence; and the
`ua-store` unit tests cover named pairs, the guard (and its identifier
invariant where the literal is written), `org_agent` (the immutable `id`,
one test per REPLACE and rowid shape), writer-passed references (never
filled; a relabel without the id refused) and the query plan. `approvals_tenant.rs` also checks that
`deliverable_releases_fixed` is unchanged by the release pairs.

*As built for I5c.* One part, `identity.v1.tools.messaging` (`ua-store`),
registered after I5b's parts and built by `ref_part` with every rule of
I5a and I5b: label agreement, the organization column watched, a
writer-passed id watching its label, an immutable `org_id` required and
`WITHOUT ROWID` refused.

- `zulip_fetch_cursors` and `vault_ingest_ledger` had no `org_id` and were
  hub tables. Every Zulip and vault tool is refused outside the default
  organization, so each row is the default organization's; the part gives
  both `org_id NOT NULL DEFAULT 'default'` and the generated
  `_org_exists` / `_org_immutable` triggers through the `org:` argument, as
  I5a did for `oauth_grants`, and their writers name the organization
  (the keyed-tenant insert guard). `org_classification.rs` moves them from
  the hub class to the tenant class. `zulip_fetch_cursors` keeps its
  `(agent_label, channel, topic)` key until I8c rebuilds it.
  `vault_ingest_ledger` keeps `path` as its hub-wide `PRIMARY KEY`, so
  there `org_id` is a classification and guard column, not a partition
  key: two organizations cannot hold the same path. Its writer names
  `DEFAULT_ORG` and upserts `ON CONFLICT(path)`. That is a coupling to the
  default-only vault fence (`families/vault/mod.rs`), not a property of the
  table: a caller past the fence would overwrite another organization's row
  rather than fail. Whichever slice lets a second organization use the vault
  rebuilds the key around `(org_id, path)` first.
- `message_index.recipient_id` is label-resolved: the recipient is the
  destination the caller chose, and the agreement check holds the id to the
  address written. Condition D3 applies: no authorization or routing
  decision may read it until a verified kind exists.
- Every other column records who acted, and filling it from a
  caller-supplied label would forge the actor (open question 14, as ruled on
  #195). Each is a **writer-passed `(kind, id)` pair**, `NULL` until I7a's
  `Caller.principal_kind` reaches its writer: `message_index.sender_kind` /
  `sender_id`, `relay_messages.requested_by_kind` / `requested_by_id`, and
  `agent_kind` / `agent_id` on `notify_outbox` and `pending_notifications`
  (the label a notification is attributed to), `zulip_sends` and
  `zulip_fetch_cursors` (the agent a send or fetch is made as) and
  `vault_ingest_ledger` (the agent an ingest mark is attributed to). Pairs,
  not plain agent ids, for the reason of D2: a person can act through each
  of them. The two columns are written together or both left `NULL`: a
  `NULL` pair means **not recorded**, never "kind unknown with an id set".
  The writer-passed guard refuses a pair with one half set, and I7a fills
  both halves in the same write, never one half against the other.
- `zulip_fetch_cursors.agent_kind` / `agent_id` is **provenance only**. It
  is the agent a fetch is made as (`acting_agent`), which may differ from
  the caller who triggered it. It may be displayed and read for cache
  ownership ("this cursor belongs to the fetch this agent ran"). Like D3,
  no authorization, routing or delivery decision may read it until a
  verified kind exists.
- `relay_messages.target` (§1.2) is a GitHub issue (`owner/repo#123`), not a
  principal, so it has no id.

Readers are unchanged: every reader of these tables names its columns.
Tests: an upgrade test and a dual-write test in `messaging_tenant.rs`
(messages, relay drafts, the vault ledger) and `notify_tenant.rs`
(notifications, Zulip sends and cursors) through
`tests/common/reference_ids.rs`, whose upgrade check also accepts a table
gaining `org_id` with every row in the default organization;
`org_classification.rs` (the two tables as tenant, the insert guard on
their writers, and every reference id's check triggers); `org_rehearsal.rs`
(the fence for I4-only, I5a and I5b builds); and the `ua-store` unit tests
parse the part's arguments.

*As built for I5d.* One part, `identity.v1.org.registry` (`ua-store`,
`principal_refs::REGISTRY_PART`), registered after
`identity.v1.tools.messaging` and built by `ref_part` with every rule of
I5a-I5c: label agreement, the organization column watched, a writer-passed
id watching its label, an immutable `org_id` required and `WITHOUT ROWID`
refused. It lives in `ua-store` beside the other I5 parts rather than in
`ua-org`, because the registry's SQL (`OrgRead`, `OrgWrite`) is already
`ua-store`'s and its unit tests parse the arguments there.

- **Every reference is a writer-passed `(kind, id)` pair** (open question
  14, as ruled): `principal_kind` / `principal_id` on `org_role_grants`,
  `org_seats` and `org_service_identities` (the principal the row's `label`
  names), and `org_role_grants.added_by_kind` / `added_by_id` (the actor who
  added or last re-granted the role). A role, a seat or a service identity
  is an authority input, and a person who heartbeats has an `agents` row, so
  the label-resolving `principal` resolver would record a person's role
  against an agent; I5a's note forbids it here. There is no fill and no
  follow trigger, the agreement check is kept, and every pair stays `NULL`
  until I7a. `added_by` is the actor as I5c's actors are.
- **Agent references only until M1** (open question 14, the architecture
  ruling on the I5d review's S1). Each pair is `@principal_agent:passed`, a
  `principal` pair whose check accepts only `'agent'`: a `('node', id)` pair
  and a `('user', id)` pair are refused. One label can name an agent and a
  node of the same organization (`principal_names` is unique per kind), and
  the plain `principal` check accepts the node's pair there; once I8d keys
  grants by `(org_id, principal_kind, principal_id)`, that node would hold
  the agent's role. No registry row names a node (a seat is an agent's, a
  service identity must be an agent label, a role is a person's or an
  agent's). The pair keeps its shape, and its kind column still admits
  `node` and `user`, so I8d rekeys these tables as it rekeys every pair; M1
  replaces the check with one that also reads `org_memberships` (done for
  `org_role_grants`' `label` and `added_by`, *As built for M1*; seats and
  service identities stay agent-only). Every other
  `principal` reference keeps accepting `node`.
- **Where the kind comes from.** For `added_by` it is the caller's verified
  kind (D1: `Caller.principal_kind`). The `label` pairs name the **subject**
  of a grant, seat or service identity, who is not the caller and holds no
  credential in the write, so "from the authenticated credential" cannot be
  read literally for them. The source must still be verified, never a
  request argument: the configured human identities (`ua_org::authz`) give
  `user` once M1 exists, and otherwise the writer may pass `('agent', id)`
  only for a label it has verified as an agent's. That source is an open
  item for I7a (owner decision, recorded in open question 14).
- **The tenant triggers already existed.**
  `organization.v1.registry.tenant` (`ua-tools` `families::org::TENANT_PART`,
  through `ua_store::org::tenant_part` and so `tenant_sql`, the generator
  I5a and I5c reach through `org:`) gives all three tables
  `<table>_org_exists` and `<table>_org_immutable`, so the part takes no
  `org:` argument (an `org:` argument would fail on the existing trigger
  names). Whatever hub #2849 adds to `tenant_sql` and its enumeration test
  therefore reaches these three tables. None of the three is `WITHOUT ROWID`.
- **Keys stay.** The `(org_id, label)` keys are unchanged (open question 11);
  I8d rebuilds them around `(org_id, principal_kind, principal_id)`, and the
  new index `idx_<table>_org_principal_id` is led by that key's columns.
  `added_by` gets `idx_org_role_grants_org_added_by_id`.
- **Writers stay label-only.** The only writers are `ua_store::org`'s
  `insert_role`, `update_role`, `insert_seat`, `update_seat` and
  `insert_service`, reached only through `ua-org`'s `register_*` from the
  `org_*_register` tools. No CLI command, server route or importer map
  writes these tables (`git grep`). Each insert names `org_id`, so the
  keyed-tenant insert guard holds. Every reader (`roles_sql`, `seats_sql`,
  `services_sql`) names its columns and the replies (`RoleGrant`, `Seat`, the
  service label) are fixed structs, so no reply widens and no reader needs
  `drop_reference_ids`.
- **`update_role` rewrites `added_by`.** A re-grant relabels `added_by` to
  the new actor; once a pair is set, that update is refused unless the same
  statement writes the new actor's pair (or clears it). I7a's writer passes
  both in the same `UPDATE`.
- **A rename strands a set pair (owner: I7a/I7b).** The check watches a
  writer-passed pair's label, and renaming the principal itself
  (`UPDATE agents SET label = …`) is accepted. After that, any later update
  of a watched column on a row whose pair names the old label is refused,
  even a no-op `SET added_by = added_by`, because the pair no longer agrees
  with the label. `update_role` always names `added_by`, so a re-grant after
  the old actor is renamed fails unless the writer passes the new actor's
  pair. The same holds for every writer-passed reference (I5b, I5c), and
  for a forgotten label that is reused. I7a's writers, and the I7b rename
  path, must re-pass or clear the pairs a rename leaves stale.

Attacks (each pinned in `org_registry_tenant.rs`; after each, the
invariant query, every set or half-set pair that is not the agent its label
names in its row's organization, returns nothing):

| Write | Result |
|---|---|
| `UPDATE` / `UPDATE OR REPLACE` of `org_id`, alone or onto another organization's key | refused (`_org_immutable`, and the pair check when a pair is set) |
| `INSERT OR REPLACE` onto a default row's rowid in another organization, keeping its pair | refused (the pair names nobody there) |
| the same without a pair | refused by the tenant guard (`_org_no_move`); the default row survives |
| `INSERT OR REPLACE` / `REPLACE` of another organization's row keeping an id (default's, nobody's, a sibling's) | refused; the row survives |
| rowid change | accepted; the row keeps its organization and pair |
| `UPDATE` / `UPDATE OR REPLACE` of rowid onto another organization's row | refused by the tenant update guard (`_org_no_move_update`, hub #2871); both rows survive |
| relabel with the id set | refused unless the id moves with it or is cleared |
| half-set pair, another organization's id, an id nobody holds, `user` | refused, one message naming none of them |
| `('node', id)` or `('user', id)` on a label an agent and a node share, on every pair (an `org_admin` grant, a seat, a service identity, `added_by`), by `UPDATE`, `INSERT OR REPLACE` and `REPLACE` | refused; the agent's own pair is accepted |

No accepted write deletes a tenant row across organizations any more:
`org_registry_tenant.rs` pinned the `UPDATE OR REPLACE` deletion as observed
until hub #2871's update guard flipped that assertion to a refusal. A test
that drops `org_seats_principal_id_org_parent` shows the invariant query catching the
REPLACE that check refuses, and one that drops
`org_service_identities_principal_id_org_parent_update` shows it catching a
node pair.

Tests: `org_registry_tenant.rs` (new: the upgrade and dual-write checks
through `tests/common/reference_ids.rs`, the attack set above, and the
registry tools writing no pair for a label whose holder has an `agents`
row with an id, with unchanged replies); `org_classification.rs` (every
registry pair keeps its check triggers and a fixed organization column);
`org_rehearsal.rs` (the fence refuses the migrated store on an I5c build,
naming only `identity.v1.org.registry`); and the `ua-store` unit tests
(the part's arguments parse as writer-passed `principal_agent` pairs, no
fill or follow on the registry tables, a passed pair is checked, a
`principal_agent` pair refuses a node and a `user` pair that a `principal`
pair on the same label accepts; and hub #2850 item 1, a code's id following
a move to another grant). The I5 reference lists in `org_classification.rs`
and `tests/common/reference_ids.rs` are derived from the registered parts
(`principal_refs::reference_parts`), so a new reference part cannot be left
out of them.

Landed after I5d as its own additive part, `oauth.v2.codes_family_index`
(`families/tokens.rs`): hub #2850 item 2's `oauth_codes (family_id)` index for
the grant's rehome check, which scans `oauth_codes` once per grant insert.
`oauth_codes` has no organization of its own (its grant's, above), so no
organization part adds an organization column to it, no no-move guard covers
it, and the part therefore does not interact with the guard sweep registered
last. It is released: a later change is a new part.

**I6. [schema] Backfill** (built in the I6 PR, *As built for I6* below).
Standalone procedure `identity.v1.backfill`: mints
an id for every principal row without one; opens a `principal_names` interval
per principal (`from_at` = `agents.created_at` / `nodes.registered_at`, else
the migration instant; `from_at = NULL` plus an explicit unknown-start marker
where preflight found a forget-and-reuse, and only for the listed, pointable
candidates of I4's preflight);
fills every I5 column whose id is `NULL` by resolving its label in **the row's
own organization**; opens each interval itself, because filling a `NULL` id
by `UPDATE` opens none (`*_name_open` fires on insert only), and mints only
fresh ids (I4's `*_<col>_immutable` refuses a spent or held one); counts what it cannot resolve in
`identity_backfill_unresolved (table_name, column_name, count)`, which
`system_doctor` reports (a schema part cannot append to the ledger,
*Converting a table family* rule 11). No row's `org_id` changes. Only `NULL`
ids are written, so it is crash-safe and re-runnable. Tests:
`identity_principals.rs` (backfill of the legacy fixture: every principal has
an id, dangling references counted, the forget-and-reuse label reads
`unknown`, org columns unchanged per table). Rollback: restore + previous
build.

*As built for I6.* One standalone procedure part, `identity.v1.backfill`
(`ua_store::principal_backfill::BACKFILL_PART`), registered after
`identity.v1.org.registry`, the last reference part. It lives in `ua-store`
beside I4's and I5's parts, for the same reason (the raw-SQL ratchet keeps a
pure-SQL procedure there), and generates its SQL through `ref_part`'s own
pieces: the argument parser, and the resolver, whose trigger text (on the
`NEW` row) is unchanged and is re-targeted at the table's own row for the
backfill's statements (`principal_refs::on_row`), so the backfill resolves
exactly as the dual-write does. The comparisons stay written as
column-to-column (`NEW.<column>`), which the label-key ratchet does not
count, and no count rises. It runs in one `BEGIN IMMEDIATE` transaction
of its own; a re-run after that commit (a crash before the part is recorded)
finds its tables and changes nothing.

- **Ids.** Every `agents` and `nodes` row without an id gets a fresh UUIDv7.
  I4's `*_<col>_immutable` accepts only a fresh id into a `NULL`.
- **Intervals.** Every principal without an open interval gets one, opened
  by the procedure itself, since a fill by `UPDATE` opens none. `from_at` is
  `created_at` / `registered_at` in the storage form, else the migration
  instant. A pointable forget-and-reuse candidate of I4's preflight (one
  list, `ua_store::identity::forget_reuse_candidates`, which the preflight's
  budget also reads) gets `from_at = NULL` and a row in
  `principal_names_start_unknown (seq, org_id, forget_event, recorded_at)`
  that names the ledger forget event (`event_log.ulid`) and when the
  backfill saw the label held. That table is tenant-scoped through
  `tenant_sql` and fixed once written. After the backfill,
  `principal_names_start_known` refuses any interval appended without a
  start, so every unknown start on a migrated store has its marker.
  `ua_store::principal_backfill::label_at` reads such a label as `unknown`
  for any time before `recorded_at`, never as the current holder. An
  unpointable candidate keeps its real start and counts as dangling.
- **Fill.** Every label-resolved reference of I5a-I5c whose id is `NULL`
  (37 columns, `BACKFILL_REFS`) is resolved by label in the row's own
  organization (a code's or token's grant's; `orgs`' own `id`), exactly as
  its dual-write does, so I5's agreement check accepts every write. A row is
  left `NULL` when its label's holder is a forget-and-reuse candidate and
  the row may predate it (written before the holder's `created_at`, or at an
  unknown time), or when the label has a closed interval that began at or
  before the row's write time. No `org_id` changes.
- **Counters.** `identity_backfill_unresolved (table_name, column_name,
  class, count)`, one row per class, never summed: `no_principal` (nothing
  in the row's organization holds the label: a dangling reference, or a
  person with no `agents` row, which SQL cannot tell apart; the preflight's
  `person_identity` and `operator_seat` split those), `forget_reuse` (left
  unbound as above), and `forget_reuse_dangling` on `agents.label` (reuses no
  forget event explains, including reuses that happened after I4). It is a snapshot taken by the part; rows written
  later are not added. `system_doctor` reports each counter in its
  `database` check and in `database.identity_backfill_unresolved`, to the
  default organization's reader only. `ua org rehearsal-check` asserts gate
  4 step 4 (`identity_backfill`): every principal has an id and one open
  interval, each reference's `NULL` ids equal its counters, and every
  unknown start names a forget event.
- **Writer-passed pairs are never filled** (open question 14). The I5d
  registry pairs, approvals' and releases' pairs, the I5c actors,
  `memory.author_id` and `delegations.from_agent_id` are not in
  `BACKFILL_REFS`, and the builder refuses an argument marked `:passed`, so
  neither the backfill nor a propagation trigger can write one. Tests pin
  both.
- **Propagation (open question 15, as ruled).** The procedure records
  `identity_backfill_watermarks (table_name, max_rowid)`, the largest rowid
  of each referencing table at the backfill, fixed once written. (Rowids do
  not strictly grow: without `AUTOINCREMENT`, SQLite gives a new row the
  largest rowid plus one, so deleting the highest row lets the next insert
  reuse its rowid, even in a table with an `INTEGER PRIMARY KEY`; a table
  without one can also renumber on a `VACUUM`. A new row that takes a rowid
  at or below the watermark is simply never propagated and stays unbound,
  which fails safe; M1 added the audit test,
  `a_rowid_reused_after_a_delete_stays_at_the_watermark_and_unbound` in
  `principal_backfill.rs`.) It then
  adds one trigger per reference, `<table>_<id>_propagate`, `AFTER INSERT ON
  principal_names`, when the interval is a principal's first (an `agents` or
  `nodes` row inserted with its id; a rename opens a later interval and
  propagates nothing) and has a known start. The trigger fills rows of that
  table whose id is `NULL`, whose rowid is above the watermark, and whose
  label names that principal (through the open interval just written, and
  the principal row holding it) in the same organization. It skips any row
  whose label has a closed interval in that organization that began at or
  before the row's write time, or whose start or write time is unknown.
  Both scopes of the ruling hold: the watermark keeps every pre-backfill
  row the backfill's (resolved, counted or listed), and the interval scope
  keeps a forget-and-reuse after I6 from handing an old row to the new
  holder. A principal born with an id fires it, so a token issued before its
  agent connects binds at the first heartbeat (I7a can rely on
  `agent_tokens.agent_id` for rows written after I6). A row inserted later
  without an id (a legacy writer, an id filled by `UPDATE`) opens no
  interval and propagates nothing, as before.

Per-table write time. A table records a write time for the scope only where
the label is written on insert alone and the column is stamped then, so it
is an upper bound on the label's write time. Elsewhere the label can be
rewritten later (an upsert, a claim), and the time is unknown: any closed
interval of the label skips the row, which never binds more than the ruling
allows. For those tables, and for node names before I4 (whose reuse no
ledger event records), **the watermark is the whole guard for pre-I6 rows,
and I4's preflight listing (`forget_reuse`, which blocks when dangling) is
what makes it safe.**

| Table | References | Write time |
|---|---|---|
| `agent_tokens` | `agent_id` | `issued_at` |
| `session_credentials` | `agent_id`, `node_id` | `issued_at` |
| `oauth_grants`, `oauth_codes` | `subject_id` | `created_at` |
| `oauth_tokens` | `subject_id` | `issued_at` |
| `node_claim_ops` | `node_id`, `agent_id` | `created_at` |
| `node_command`, `node_command_notice` | `owner_agent_id` | `created_at` |
| `dispatch_runs`, `dispatch_receipts` | `agent_id` | `created_at` |
| `delegations` | `to_agent_id` | `created_at` |
| `routines`, `workflow_runs` | `owner_id` | `created_at` |
| `message_index` | `recipient_id` | `created_at` |
| `agent_sessions`, `session_handoff_notes`, `agent_lifecycle` | `agent_id` | none: the label is upserted |
| `session_wake`, `session_wake_offers` | `node_id` | none: no text write time for the label |
| `session_profiles` | `(principal_kind, principal_id)` | none (`updated_at` is not proven to move with the label); filled as `('agent', id)`, like its dual-write, until M1 |
| `nodes` | `agent_id` (owner) | none: the owner is updated |
| `node_dispatch`, `node_acceptance` | `node_id`, `agent_id` | none: the agent is updated or upserted |
| `tasks` | `claimed_by_id`, `current_run_agent_id` | none: claims update the label |
| `task_hold_members` | `cancelled_run_agent_id` | none: updated |
| `harness_config_proposals`, `harness_config_drift`, `harness_config_report_window` | `node_id`, `agent_id` | none |
| `plan_steps` | `owner_id` | none: updated |
| `skill_assignments` | `target_id` (only where `target_type = 'agent'`) | none |
| `orgs` | `memory_consolidator_id` | none: updated |

Later backfill families (`#2876`). A table family converted after I6 ships
its own backfill part, `backfill_part(<name>, <refs>, false)`, over tables
no earlier backfill part lists: each referencing table belongs to one
backfill part, and a part that lists a table another part already recorded
is refused with its name, instead of reading as committed (the same refusal
covers a propagation trigger dropped by hand after a part committed, and its
message names both causes). The objects every family shares are created
once, by the released part (`identity.v1.backfill`, built with `released:
true`), and a later part finds them and leaves them: the tenant scoping of
`principal_names_start_unknown`, its three guards and
`principal_names_start_known` (all four whole-table, so one set covers every
family), and the `forget_reuse_dangling` counter, which stays the released
part's snapshot. This is keyed on the flag, not on which part runs first
(`#2877`): a later part registered ahead of the released one is refused
before it writes anything, and the released part refuses to run where the
shared objects already exist, so its DDL cannot depend on registration
order. The watermark guards are per family: the released part keeps
`identity_backfill_watermarks_{fixed,no_delete,no_insert}`, scoped by
`WHEN table_name IN (<its tables>)`; a later part adds
`identity_backfill_watermarks_{fixed,no_delete,no_insert}_<table>` for each
of its tables, scoped to that table, so it can record its own watermarks and
none of them can then change. The propagation triggers are already one per
reference (`<table>_<id>_propagate`), so the per-table rule keeps them
apart. A procedure's checksum covers its name, version and arguments, not
the SQL it generates, so this did not change the released
`identity.v1.backfill`'s checksum, and its generated DDL is byte-identical
to its release (`identity_principals.rs` pins both).

Tests: `crates/ua-tools/tests/it/identity_principals.rs` (the legacy fixture
backfilled: every principal has an id and one open interval, the clean
references resolve, the once-ambiguous claim resolves to the surviving row,
dangling references and a token predating the reuse are counted in separate
classes, the forget-and-reuse label reads `unknown` and names its forget
event, every writer-passed pair stays `NULL`, every table's rows and
`org_id` distribution are unchanged, a re-open changes nothing, and a
pre-watermark `NULL` row never binds; `system_doctor` reporting the
counters; a token issued before its agent binds at its first heartbeat,
while the same label's token in another organization does not; a row of a
forgotten holder's era does not bind to the next holder);
`crates/ua-store/src/principal_backfill.rs` unit tests (the production
arguments cover every label-resolved I5 reference and no writer-passed one;
mint, open, fill and count with a second organization; the unknown start and
its marker; birth propagation in both organizations, for agent, node and
pair references; the watermark; a forget and reuse after the backfill; a
rename that propagates nothing; the re-run; the part refusing a store
without the I5 columns); `org_classification.rs` (the marker table as
tenant, the counters and watermarks as hub); `org_rehearsal.rs` (the
`identity_backfill` check, and the fence of each earlier build naming I6);
`ua-server/tests/oauth.rs` (an earlier sign-in binds when its subject is
born). The I5 upgrade tests now stop before I6 (`parts_before_i6`).

Mutation check (each scope broken in turn, then restored byte for byte):
dropping the watermark condition from the propagation trigger fails
`a_pre_watermark_null_row_never_binds` in the unit tests and
`the_backfill_resolves_the_legacy_fixture_and_counts_what_it_cannot`;
dropping the closed-interval condition fails both forget-and-reuse tests;
dropping the organization condition fails the two-organization assertions
of `a_token_issued_before_its_agent_binds_when_the_agent_is_born` (unit and
tool tests).

### Phase C: switch reads (no schema)

Each slice moves one subsystem's reads from label to id, keeps the name as a
lookup key, lowers the I2 ratchet and adds a **rename-by-SQL** test: rename the
principal's label directly in the database and prove the binding still holds.
(Same-label-in-two-organizations tests could not exist then, because
`agents.label` and `nodes.node` were hub-wide primary keys; I8a and I8b removed
them.) Rollback for each: revert;
the schema is unchanged and dual-write continues.

- **I7a. Credentials and sessions.** The resolver sets `Caller.principal_id`
  from `agent_tokens.agent_id`, `session_credentials`, `oauth_grants.subject_id`
  and, for a static token, the `'default'` row (`auth.rs:73`–`:190`, `:418`;
  `tokens.rs:204`, `:439`, `:486`; `sessions.rs:74`, `:147`). Tests:
  `org_tokens.rs`, `agents_tenant.rs`, `node_session.rs`.
  Writers of writer-passed pairs start passing them here (D1). Two need
  care: `vault_ingest_ledger`'s upsert (`ON CONFLICT(path) DO UPDATE`) sets
  `agent` but not `agent_kind` / `agent_id`, so once a pair is set a re-mark
  by another principal is refused; it must update the pair with the label,
  and write a `NULL` pair for an anonymous claim (hub #2856 N2). The
  registry's `update_role` rewrites `added_by`, so it passes the new actor's
  pair in the same statement (*As built for I5d*). OAuth codes and tokens
  whose grant is deleted keep their `family_id` and id (`oauth_codes` has no
  foreign key, and nothing refuses deleting a grant with bound rows); the
  grant revocation path this slice builds removes or revokes them with the
  grant (hub #2850 item 4).

  *As built for I7a.* No schema part; every column and index it reads came
  with I4–I6.

  - **The verified principal (D1).** `Caller` gains `principal_kind:
    Option<PrincipalKind>` and `principal_id: Option<String>`, read through
    `Caller::principal()` (both halves or neither). `Caller` is not
    `Deserialize`, so a serialized caller cannot carry one in, and
    a source guard (`ua-core/tests/principal_guard.rs`) holds every `Caller`
    literal to `None` except the resolver's two in `caller_for`, refuses any
    `.principal_kind =` / `.principal_id =` assignment, and keeps
    `AuthIdentity::principal` to `ua-server/src/auth.rs`. The resolver sets
    it from the credential row's own type: a managed token's `agent_id`; a
    static token's `'default'` agent row (`tokens::static_token_agent_id`,
    reusing `row_label_org`'s one agents query, so no label predicate is
    added); an OAuth grant's `subject_id`; a session credential's `agent_id`,
    else its `node_id`. **A person never gets one** (a human static or
    managed token, a Control Center session): a person who heartbeats has
    an `agents` row, and recording a person's act against it is what the
    writer-passed pairs exist to prevent. `user` arrives with M1. The CLI,
    MCP stdio and anonymous callers get none.
  - **The other fields** (added after I9). `kind`, `label`, `profile`,
    `enforce_profile` and `transport` decide what a caller may do, so
    `ua-core/tests/it/caller_guard.rs` pins where they are set outside test
    code. A `Caller` literal is `caller_for`'s alone and copies the
    credential's label and kind; every other caller comes from a named
    constructor (`local`, `system_job`, `unattended_run`, `attended_run`,
    `confirmed_hub_owner`, `with_profile`) whose call sites are counted by
    file; nothing assigns a field; and an `AuthIdentity` is built outside the
    resolver at four counted sites, each with its exact kind. `Caller` is not
    `Deserialize`, so no input becomes one. Making the
    fields private is left until test code uses the constructors too.
  - **Reads by id.** A credential row whose id is set resolves through it
    (`ua_store::principal_ids::agent_by_id`): to the agent row holding the
    id, which must be in the credential's organization, **under the label
    that row holds now**. A row whose agent is gone (forgotten) is refused
    (a managed token, an OAuth grant) or lapses (`agent_forgotten`, a
    session credential). A row whose id is still `NULL` (a legacy row I6
    could not resolve) authenticates by its label as before and carries no
    principal: there is no label fallback for the id (open question 15).
    Every label refusal applies to the current name and to the one the row
    recorded: retirement is checked by label on both and by id
    (`agent_lifecycle.agent_id`, `principal_ids::agent_retired_by_id`),
    since a lifecycle row keeps the label it was written under; the OAuth
    configuration checks (an explicit profile, not a person) apply to the
    current label. A session credential's item, node and task checks stay
    on the labels those rows recorded (I7c). Profile bindings are read by
    `(principal_kind, principal_id)` for a caller bound to an agent id
    (`sessions::resolve_profile_for`, and `profile_reset` deletes by it),
    and by label otherwise.
  - **Writers pass their pairs.** Each writer-passed reference is written
    with `Caller::actor_pair(label)`: the caller's `('agent', id)` only
    when the label written is exactly the caller's own, else a `NULL` pair.
    So a claimed label (an anonymous caller naming one, an acting agent
    that is not the caller) is never given an id, and a node principal is
    never written beside the agent label it acts as. Approvals
    (`requested_by` on park; `resolved_by` on every resolution, including
    the relay's withdrawal, from the **resolving** credential), releases
    (the requester's own; the approver's copied from the approval it
    resolved, `ApprovalRow::resolved_by_kind` / `_id`, not serialized),
    `memory.author_id` (written after the row by `ua_store::principal_ids::
    set_memory_author_id`, only when there is one, so `ua-memory`'s own
    stores never name the column), `delegations.from_agent_id`, message
    senders, relay requesters, notifications, Zulip sends and fetch cursors,
    the vault ingest ledger, and `org_role_grants.added_by`.
  - **The two that needed care.** The vault upsert's `DO UPDATE` now sets
    `agent_kind` and `agent_id` with `agent` (hub #2856 N2): another
    principal's re-mark records its own pair, an anonymous claim a `NULL`
    pair. `update_role` sets `added_by_kind` / `added_by_id` in the same
    `UPDATE` as `added_by`, `NULL` when not recorded, which also clears a
    pair a rename stranded. `OrgWrite::insert_role` / `update_role` take the
    pair; `ua_org::register_role_by` passes it (`register_role` passes
    none).
  - **Grant revocation (hub #2850 item 4).** `tokens::revoke_family` also
    removes the grant's authorization codes, used or not
    (`principal_ids::drop_grant_codes`), and the code exchange refuses a
    code whose grant is revoked or gone as unknown, before anything is
    written. A grant deleted by SQL leaves its codes, which nothing can
    exchange; its tokens cascade (`oauth_tokens.family_id`'s foreign key).
  - **The OAuth reads.** `oauth_device_manage` lists and revokes only the
    caller's organization's grants (`oauth_grants.org_id`), so another
    organization's caller no longer sees the default organization's
    sign-ins. An organization evidence bundle counts `oauth_codes` and
    `oauth_tokens` under `auth_tokens` through their grant's organization
    (`evidence_bundle::snapshot`); a hub bundle counts them all.

  *Still on labels (deferred), and why.* None of these grants an authority
  today, so leaving them label-keyed is a scope decision.

  - **The registry's subject pairs** (`principal_kind` / `principal_id` on
    `org_role_grants`, `org_seats`, `org_service_identities`) stay `NULL`.
    They name the subject of a grant, not the caller, and their verified
    source is an owner decision still open (*As built for I5d*, open
    question 14). Only `added_by` is written.
  - **The label-key ratchet is unchanged: 185 label predicates in 41 files,
    19 attribution predicates, 18 `caller.label` binds** (the header's 183
    is the count at `347f8e0`; #193's importer exception added 2). I7a adds
    no predicate, but removes none either: every read it moves to an id
    keeps a label branch for a principal-less caller (a person, an
    anonymous caller) or a legacy row whose id is `NULL`, in the same
    literal, and the ruling on open question 15 forbids reading an id from
    a label instead. Those branches, and their predicates, go when I8 makes
    the ids `NOT NULL`.
  - **An index for `oauth_codes (family_id)`** (hub #2850 item 2, #2864):
    the revocation's delete and the exchange's grant check key on it, and
    without an index each scans `oauth_codes`, which holds short-lived rows
    only. It is a schema part, so it waits for the next schema slot
    (`oauth.v2.codes_family_index`, above).
  - **The lifecycle's OAuth revocation** still selects grants by subject
    label in the default organization (`governance/lifecycle.rs`,
    `revoke_credentials`); by id and by `oauth_grants.org_id` is I7b's
    (built there, *As built for I7b*).
  - **A grant delete with bound rows** is still not refused (no schema);
    revocation is the supported path and removes the codes.

  Tests: `crates/ua-server/tests/it/org_tokens.rs` (each token's principal:
  a managed token's id, a static token's once its row exists, none for a
  person who heartbeated; a rename by SQL keeps the managed token on the
  same id under the new label, its writes resolve to that id, and a
  retirement recorded under the old label still stops it);
  `node_session.rs` (a credential naming only its node is the node; the
  agent's birth binds it; a rename by SQL keeps it, `whoami` names the new
  label; a deleted agent row lapses it, `agent_forgotten`); `oauth.rs` (a
  grant resolves by `subject_id` through a rename, under the new label's
  configuration; revocation removes the codes; a code of a revoked or
  deleted grant mints nothing); `crates/ua-tools/tests/it/agents_tenant.rs`
  (`resolve_managed_token` by id through a rename and refused once the agent
  is gone); `writer_pairs.rs` (new: each writer records the caller's pair and
  never a claimed one, a person's resolution records none, the vault re-mark
  by another principal and the anonymous claim, a re-grant clearing a pair
  a rename stranded, and `principal_kind` / `principal_id` / `author_id`
  refused as tool arguments); `tokens.rs` (the OAuth reads per
  organization, codes removed with the grant); the vault ingest and
  `principal_ids` unit tests; `ua-core/tests/principal_guard.rs` and the
  `Caller` unit tests (both halves or neither).
- **I7b. Lifecycle.** Retire, unretire and forget act on the id
  (`governance/lifecycle.rs`, `nodes.rs:1505`); forget closes the interval and
  revokes by id. Tests: `agents_tenant.rs`, `nodes_tenant.rs`; §10 row 8 in
  `identity_two_org.rs`.

  *As built for I7b.* No schema part; every column and index it reads came
  with I4–I6. New SQL is in `ua_store::principal_ids` (raw-SQL ratchet).

  - **One lookup, then the id.** An agent lifecycle action (pause, resume,
    terminate, retire, unretire, forget, and the `agent_state` /
    `agent_states` reads) names its agent by label, the lookup key, and
    resolves the id once through `agents::label_holder` (the agent row of the
    action's organization; no new label predicate). Every row it reads or
    writes after that is keyed `<id> = ? OR (<id> IS NULL AND <label> = ?)`
    in the same literal: a row bound to the id is the agent's whatever label
    it recorded, a row bound to another id is never touched even under the
    same label, and the label reaches only `NULL`-id rows (legacy rows, rows
    written before the label had an agent). No id is read from a label (open
    question 15). Sites: the lifecycle row (`load_in`, and the upsert's
    `DO UPDATE`, which no longer updates a row bound to another id); managed
    tokens (selected by id and revoked by row id, which removes the
    `UPDATE`'s label predicate); OAuth sign-ins, selected in the agent's
    organization by `oauth_grants.org_id` and `subject_id` for every
    organization (the default-only special case goes: hub recovery of
    another organization's agent never reaches a default grant with the same
    subject text, by `org_id` now instead of by skipping); session
    credentials (`node_queue::revoke_for_agent`); the stops (doing claims by
    `tasks.claimed_by_id`, the terminate release, node items by
    `node_dispatch.agent_id`, runs by `dispatch_runs.agent_id`); and in the
    forget, the owned-nodes refusal (`nodes.agent_id`), the agent row
    (deleted by `agent_id`, which closes its `principal_names` interval
    through I4's `agents_name_close`), the lifecycle row and the profile
    bindings (by `(principal_kind, principal_id)`).
  - **The rename path.** A rename (by SQL until I10) leaves the agent's
    lifecycle row under the old label, which is the table's key and what the
    claim gate and `is_retired` still read. Before it writes, a lifecycle
    action moves the agent's row to the label the agent holds now
    (`principal_ids::lifecycle_follow_rename`; the id is unchanged), and
    refuses `agent_lifecycle_conflict`, writing nothing, when another row
    already holds that name. A stale row under a label a new agent now holds
    is not that agent's: the new agent's lifecycle change is refused
    `agent_label_taken` until the renamed agent's next action moves the row
    away. The reads show an id-bound row under its agent's current label.
    A row of a label with no id that I6's birth propagation left unbound (it
    predates the backfill, or the label's earlier holder was forgotten before
    it was written) is bound to the agent's id by the upsert's `DO UPDATE`
    (`agent_id = COALESCE(agent_lifecycle.agent_id, ?id)`, the writer-passed
    id the insert would carry); no other trigger binds it (the fill is on
    insert, the follow on a rename). Until the agent's next lifecycle write,
    the row stays unbound: it reads under the label and does not follow a
    rename.
    The lifecycle path writes no writer-passed pair (`agent_lifecycle` is
    dual-write; `actor`, `imposed_by` and `owner` are attribution labels with
    no pair), so it strands none and has none to re-pass; the stale-pair
    rule above stays with I7a's writers and I10.
  - **Nodes.** `retire_row` reads the node's `node_id` beside its name (the
    lookup key). Retire, un-retire and forget update and delete the row by
    `node_id`; the open-work refusal (`node_queue::open_work`, every
    `RETIRE_BLOCKERS` probe) finds items by `node_dispatch.node_id`; the
    acceptance void (`acceptance::void_tx`, runs found by
    `principal_ids::node_acceptance_runs`) and the harness configuration
    close (`harness_config::close_for_node`) act on rows bound to the node's
    id, under whatever name each was recorded, and on a row with no id only
    under the node's current name, so a row another node's id holds is never
    voided or closed, even under a name this node once had. The same holds
    for the voids of `node_register`, `node_heartbeat` and `node_reassign`.
    The forget's delete closes the node's interval. `node_reassign` keeps its
    name-keyed update but its open-work probe is the same.

  *Deferred, and why.*

  - **Reads still by label, owned by I7c** (built there, *As built for
    I7c*): the claim gate (`governance::stopped`) and the HTTP adapter's
    `is_retired` read the lifecycle row by label (the I7a resolver also
    checks by id); delegation acceptance reads `delegations.to_agent`; the
    requester-never-approves check reads approvals by label;
    `node_register` / `node_heartbeat` check a node's owner by label. So
    after a forget, the label's next holder still claims a delegation made
    to the forgotten agent (pinned in `identity_two_org.rs` until I7c).
  - **Registry authority, owned by I7d:** role grants and seats are read by
    label (`ua_org::authz`) and their subject pairs are `NULL` (open question
    14), so a forget leaves them with the label (pinned in
    `identity_two_org.rs`). The forget does not delete them: that is an
    authority write, and the pairs it would need do not exist yet.
  - **The label-key ratchet: 185 → 184 label predicates** (`lifecycle.rs`
    15 → 14, the token `UPDATE`), attribution predicates 19 → 19,
    `caller.label` binds 18 → 18. Every other moved read keeps its label
    branch for `NULL`-id rows in the same literal, as I7a's did; those go
    when I8 makes the ids `NOT NULL`.

  Tests: `crates/ua-tools/tests/it/agents_tenant.rs` (rename by SQL: a read of
  the old label is the new holder's; retire, un-retire and forget by the new
  label reach the renamed agent's lifecycle row, tokens, sign-in, session
  credential and binding recorded under the old label, by id, and none of
  the new holder's; a stale row is never another agent's; a stop written
  while no agent held the label, after its earlier holder was forgotten, is
  bound by the next lifecycle write and then follows a rename, and stays
  under the label without one);
  `nodes_tenant.rs` (rename by SQL: work queued under the old name blocks the
  retire, the acceptance recorded under it is voided and then deleted with
  the row, and the old name registers afresh with a new id; a node now
  holding the renamed node's old name keeps its acceptance, items and
  pending harness proposal through the renamed node's retire and forget);
  `identity_two_org.rs` (new: §10 row 8 in A and in B); the
  `principal_ids` unit tests.
- **I7c. Work.** Claims, node queue and dispatch, delegation targets
  (`delegation.rs:559`), approvals (requester never approves, by id).
  `delegations.to_agent_id` stays label-resolved: a destination is chosen by
  the caller, and the agreement check holds the id to the label written. If
  delegation acceptance is ever authorized by id, this slice revisits it
  (D3).
  Tests: `tasks_tenant.rs`, `nodes_tenant.rs`, `delegation_tenant.rs`,
  `approvals_tenant.rs`.

  *As built for I7c.* No schema part; every column and index it reads came
  with I4–I6. The one new statement is in `ua_store::principal_ids`
  (`task_claimant_id`, raw-SQL ratchet).

  - **One lookup, then the id.** A work check names its agent by label, the
    lookup key, and resolves the id once (`agents::holder_id`, through
    `label_holder`: no new label predicate). It then compares the id the row
    records, and the label only when the row's id is `NULL`, in the same
    literal (`<id> = ? OR (<id> IS NULL AND <label> = ?)`, or
    `agents::names_agent` where the check is in Rust). No id is read from a
    label (open question 15). Sites: the task claim (`task_claim`'s
    held-by-another test and its `UPDATE` guard, `task_update`'s claimant
    checks, `claim_release`'s expected claimant, by `tasks.claimed_by_id`);
    node ownership (`nodes::check_owner` for `node_register`,
    `node_heartbeat` and every `owned_node` caller, by `nodes.agent_id`; the
    per-agent node count; the session credential's node check, against the
    credential's own agent id); `node_reassign`'s update, by `node_id`; and
    delegations (claim, release, retry, fail, complete and cancel, by
    `to_agent_id`, and `from_agent_id` where the sender may act). A
    transition binds the actor's id through a one-row `WITH actor(id)`
    prefix, resolved in its own transaction.
  - **The claim gate and `is_retired`.** Both read the lifecycle row bound
    to the agent's id: the id the caller read from the row naming the agent
    (a claim's `claimed_by_id`, a node's `agent_id`) or else the label's
    holder's. A stop written before a rename by SQL holds under the new name
    until the agent's next lifecycle write moves the row (the window I7b
    left), and a row a rename left under a name is never the state of that
    name's next holder. **Deviation, fail-closed:** when no agent row holds
    the label (or it has no id), every row under the label is read, not only
    `NULL`-id ones: a configuration token's label, or a row naming an agent
    by a name a rename left behind, still meets a stop recorded under it.
    No id is read from the label either way.
  - **Delegation targets (D3).** `delegations.to_agent_id` stays
    label-resolved: the caller chooses the destination by label, the fill
    resolves it, and the agreement check holds the id to the label written.
    Acceptance reads it as a narrowing input: a row whose id is set is the
    agent's that id names, whatever label either holds now.
  - **Approvals (D1).** Whether the resolver is the requester (the
    `self_approval` refusal, and the requester's own deny or revoke)
    compares `(requested_by_kind, requested_by_id)` with the caller's
    verified principal when both are set, and the labels otherwise. A
    `NULL` pair is *not recorded*, never "a different principal". People
    have no principal until M1, and only a person approves, so the approve
    path stays label-compared today. An agent's deny or revoke of its own
    request is matched by the pair alone when the request recorded one, so
    a renamed agent can withdraw it under its new name: since bundle format
    `v2` (#2889) the receipt carries both pairs and decides "the requester
    withdrew it" (`resolver_is_requester`) by pair too, so the withdrawal
    exports as the agent's. Between #224 and #2889 it also needed the
    recorded label and was refused, waiting for a human.
  - **Approval passes (ruling 2 of the I7c read).** The gate's match of a
    call to its requester's denial, pass or pending request (`gate_via`,
    `peek`, `stale_pass` and dispatch's stale-pass check) applies the same
    rule in SQL: `(requested_by_kind = 'agent' AND requested_by_id = ?)`
    when the row records a pair and the caller acts as a verified agent
    (`Caller::actor_agent_id`), else `requested_by = ?`. A pass follows its
    agent through a rename, and after a forget the label's next holder
    parks a request of its own instead of spending the forgotten agent's
    pass. A caller with no verified principal (the CLI, MCP stdio), a
    person, and a row written before I7a keep the label match; so does the
    harness-configuration grant listing, which only shows a pass the gate
    then matches by id.
  - **Case.** With no id to key on, the lifecycle read's label half (and
    `label_holder`'s lifecycle lookup) already matches without regard to
    case: `agent_lifecycle.agent` is declared `COLLATE NOCASE` as its key,
    and SQLite compares `agent = ?` under the column's collation. A case
    variant of a stopped label is refused, never read as `active`; a test
    pins it.
  - **Refuse-only label comparisons (ruling 3 of the I7c read).** The
    delegation run fence (`tasks.claimed_by`, `current_run_agent`) and the
    dispatch run checks (a run's owner for `dispatch_report_self` and
    `dispatch_resume`, a non-operator `dispatch_cancel`, and whether a task
    is free for a dispatch or resume) compare the labels the claim and the
    run recorded. Each is now refuse-only and says so where it is made: the
    fence is AND-ed onto the id match; a dispatch check also requires the
    recorded id (`dispatch_runs.agent_id`, `tasks.claimed_by_id`) to equal
    the caller's or target's when both are known (`dispatch::same_agent`).
    After a rename the renamed agent is refused under its new label and the
    label's next holder by its id; neither is admitted.

  *Deferred, and why.*

  - **Dispatch runs stay keyed by label** (`dispatch_runs.agent_label`):
    the id only narrows the match above. Keying a run by id, so a renamed
    agent keeps reporting on its run under its new name, waits for I8.
  - **The label-key ratchet is unchanged: 184 label predicates in 41 files,
    19 attribution predicates, 18 `caller.label` binds.** Every moved read
    keeps its label branch for `NULL`-id rows in the same literal, as I7a's
    and I7b's did; those go when I8 makes the ids `NOT NULL`.

  Tests: `crates/ua-tools/tests/it/tasks_tenant.rs` (rename by SQL: the renamed
  agent renews its claim and the label's next holder gets `safe_wait`; a
  pause or retirement written before the rename refuses the claim under the
  new name and `is_retired` reads it, and the old name's next holder is not
  stopped); `nodes_tenant.rs` (the renamed owner heartbeats, claims from
  and counts its node, `node_limit`; the label's next holder is refused
  `node_owned_elsewhere`); `delegation_tenant.rs` (the renamed target
  claims and completes; the label's next holder can neither claim, complete
  nor cancel); `approvals_tenant.rs` (the renamed requester denies its own
  request; the label's next holder is not the requester, `not_human`;
  after a forget and a new registration, the forgotten agent's approved
  pass is not the new holder's to spend); `identity_two_org.rs` (§10 row 8
  flipped for delegations, approvals and nodes). Each fails on the I7b
  head. Pinned without failing there (base read every row under the label,
  under the column's case-insensitive collation): `tasks_tenant.rs` (a stop
  bound to another id still refuses under a label no agent holds, and a
  case variant of a stopped label with no holder is refused); and, failing
  there, `delegation_tenant.rs` (a run fence refuses the renamed agent
  and the label's next holder) and `dispatch.rs` (the label's next holder
  can neither report on, cancel nor take over the renamed agent's run or
  claim).
- **I7d. Messaging, Zulip, registry.** The registry's authority reads
  (`ua_org::authz`, seats and roles) move to the `(principal_kind,
  principal_id)` pairs once I7a's writers fill them. Tests:
  `messaging_tenant.rs`, `notify_tenant.rs`, `org_registry_tenant.rs`, `ua-org`
  registry tests.

  *As built for I7d.* No schema part; every column and index it reads came
  with I4–I6 (the I5d and I5c pairs).

  - **What decides who holds a grant or a seat.** `ua_org::authz` reads no
    grant or seat: until memberships exist (M1) every authority it decides
    comes from configuration (`human_identities`, `lifecycle_operators`).
    The registry reads that decide who holds a role or a seat are
    `ua_org::offices_for_identity` / `office_for_identity`, the new
    `role_for_identity` (the read M1's `OrgRole` takes), and the findings
    (`validate`, reported by `org_registry_read` and `system_doctor`'s
    registry health: an active agent with no office). These moved.
  - **The subject source (open question 14, the item I7a left open).**
    `org_role_register` and `org_seat_register` bind the row to the agent
    that holds its label in the caller's organization when the row is
    written: one lookup (`agents::label_holder`, as a lifecycle action
    resolves its agent in I7b), recorded as the row's `('agent', id)`
    subject pair (`principal_agent`). Never from a request argument, and
    never for a configured person's label (`ua_org::authz::person_labels`,
    compared case-insensitively as registry labels are), even when the
    person has an `agents` row; `NULL` for a label no agent of the
    organization holds and for an agent row with no id. It is not the
    caller's `Caller::actor_pair`: the subject is not the caller, and the
    write tools require a person, who has no principal until M1. The D1
    principal is the other side of the comparison: the id a read is made
    for is a caller's verified `Caller::principal()`, or an agent row's id.
  - **Reads by id.** A bound row is held by its id only, whatever label
    either side holds now, and an unbound row (a person's, a label no agent
    held, a legacy row) by its label: `ua_org::holds`, the in-memory form of
    `<id> = ? OR (<id> IS NULL AND <label> = ?)` over the organization's
    whole-table read. An identity with no id holds no bound row. The
    findings read each agent row's `(label, agent_id)`. No id is read from
    a label (open question 15), so an unbound legacy grant or seat is
    label-matched and passes to the label's next holder after a forget,
    until it is granted again (which binds it) or I8d rekeys the tables.
  - **When `ua_org::authz` consults the registry.** `authz` decides from
    configuration only today, so the ids bound here change no authority
    decision yet. When it starts consulting grants or seats, it must call
    `ua_org::holds(label, id, …)` with the caller's verified id
    (`Caller::principal()`), never compare labels; a label comparison there
    would bring back the path this slice removes.
  - **Granting again rebinds.** Granting the same role, or seating with the
    same office, profile and kind, on a row bound to another id (a forgotten
    agent's) rewrites its subject pair to the label's holder now and is a
    change (`role.updated`, `seat.updated`, each naming the row's
    `previous_principal_id` and new `principal_id`, `null` for an unbound
    side and outside the default organization as `ledger_text` redacts a
    label, so a grant or seat moving between principals leaves its trace).
    `update_role` and `update_seat`
    write the pair in the same statement as the rest of the row, so a stale
    pair never survives a write. Replies keep their width (`principal_id`
    is not serialized).
  - **Relay drafts.** The requester checks of `relay_manage` (`status`,
    `list`, `cancel`, who sees the text) compare the draft's
    `(requested_by_kind, requested_by_id)` pair (writer-passed, written
    since I7a) with the caller's verified principal pair, kind and id
    together as `approvals::is_requester` does, and the label only for a
    draft that recorded none (the list in one literal, `(requested_by_kind
    = ? AND requested_by_id = ?) OR (requested_by_id IS NULL AND
    requested_by = ?)`). The label's next holder after a forget neither
    sees, lists nor cancels the forgotten requester's drafts, nor does a
    caller whose id matches under another kind.

  *Deferred, and why.*

  - **Mailbox reads** (`message_index.recipient`: the inbox, conversation
    membership, read and ack marks, unread counts) stay by label.
    `recipient_id` is label-resolved, and condition D3 forbids an
    authorization or routing read of it until the column is converted to
    writer-passed, which is a schema part. The sender branches of the same
    reads stay with them, so one rule decides a conversation's membership.
    After a forget, the label's next holder still reads mail sent to the
    label before.
  - **Zulip fetch cursors** stay keyed by `(agent_label, channel, topic)`
    until I8c. The key holds one cursor per label, and the upsert's
    conflict branch keeps the first writer's pair, so a read by id would
    leave the label's next holder with no cursor at all, not its own. Zulip
    sends have no label-keyed read.
  - **Service identities** stay unbound and read by label: a service
    identity holds no office, seat or role and decides nothing.
  - **Unbound rows.** A grant or seat with no pair (a legacy row, or one
    written while no agent held the label) stays matched by its label until
    it is granted again or I8d rekeys the tables; the forget leaves a bound
    row in place, held by its id only. Deleting a forgotten agent's rows is
    an authority write, left to I8d or a later lifecycle change.
  - **The approval binding of a relay send** compares the approval's
    `requested_by` label (approvals are I7c's).
  - **The label-key ratchet is unchanged: 184 label predicates in 41
    files, 19 attribution predicates, 18 `caller.label` binds.** The relay
    list keeps its label branch for `NULL`-id drafts in the same literal,
    the registry matches in Rust over a read keyed by organization, and
    `update_role` / `update_seat` still key on `(org_id, label)`, the
    tables' key until I8d.

  Tests: `crates/ua-tools/tests/it/identity_two_org.rs` (§10 row 8: an agent
  holding a role grant and one holding a seat are forgotten and their labels
  registered again; both rows still name the forgotten ids, the new seat
  holder is an active identity without an office, and granting and seating
  again rebinds both to the new ids as a change; a legacy grant with no pair
  stays matched by its label); `org_registry_tenant.rs` (the tools bind an
  agent's seat, and leave a person's grant, a label no agent holds and a
  service identity unbound; replies carry no id); `messaging_tenant.rs` (a
  relay draft bound to its requester's id is not the label's next holder's,
  nor a principal-less caller's, nor one whose id matches under another
  kind; a legacy draft stays matched by its label); the `ua-org` unit and
  registry tests (`holds`, `role_for_identity`, `offices_for_identity`, the
  findings by id, rebinding as a change, the event kinds, and the rebind
  events naming the previous and new principal ids).
- **I7e. Attribution and the ledger.** New events carry `actor: {org_id,
  kind, id}`; readers resolve legacy labels through `principal_names` at the
  event's `at`; the graph's `principal_id_required` fence takes ids. Tests:
  `crates/ua-store/tests/it/principal_names.rs`, `graph_tenant.rs`.

  *As built for I7e.* No schema part and no new hash form: the actor lives in
  the payload, which `entry_hash` already covers (open question 5), and every
  existing row is read as it was written.

  - **Who stamps it (D1).** `Registry::call` scopes the caller's
    `ua_store::ledger::LedgerActor` over the whole call
    (`ledger::scope_actor`, a task-local); `Db::write` and `Db::write_async`
    carry it into the write transaction (`write_async` captures it before
    moving to the blocking thread), and `ledger::append` stamps
    `actor: {org_id, kind, id}` on an event only when the event's
    `originator` is exactly the caller's label. The pair is
    `Caller::actor_pair`'s, so it exists only for a credential the resolver
    bound to an agent id: an anonymous caller naming a live label, an agent
    writing an event attributed to another label, a person, the CLI and a
    system job stamp nothing. Attribution covers the writes made **in the
    same task** as the call, not every write the call causes: a task
    spawned from inside it (`tokio::spawn`, a background job) does not
    inherit the task-local, and its events carry no actor. An event written to another organization's ledger
    than the caller's carries `actor: null` (key present, as the approval
    pairs are written by `put_pair`, `ORG-EVENT-DEFAULT`), so the default
    ledger never holds another organization's id. A surviving event
    (`append_surviving`) is stamped again with the same actor when it is
    re-appended after a rollback.
  - **What is never stamped.** Client channels (`sdk.*`, `agent.log`): their
    payload is the client's, and an `actor` there is never read as one. On a
    hub-written channel the ledger, not the writer, writes `actor`: `append`
    refuses a payload carrying `actor` in any form (`actor_reserved`,
    `#3008`), so no event can shadow or suppress the stamp and a stamped
    event's `actor` is always the verified principal. A human-readable label
    goes in `actor_label`, which the ledger leaves alone. The channels whose
    payload carried `actor` as a string label *before* `#2887` — historical
    rows, still exported in clear so mixed-history bundles verify — are:

    | Channel | Writer | Evidence export (`export_schema.rs`) |
    |---|---|---|
    | `agent.config.revision` | `ua-tools/src/config_revisions.rs` | in clear, `actor` declared `Label` |
    | `hub.session_credential.revoked` | `node_queue/credentials.rs` | in clear, `actor` declared `Label` |
    | `agent.memory.deleted`, `.restored`, `.superseded` | `ua-memory` `lifecycle.rs`, `save.rs` | stub (`agent.memory` family) |
    | `agent.node` (`cancel_requested`, `cancelled`, `command_adopted`), `agent.node.retire` / `.unretire` / `.reassign` / `.forget` | `node_queue/{claim,receipt,command}.rs`, `nodes.rs` | stub (`agent.node` family) |
    | `agent.queue.parked`, `.folded`, `.unparked` (continuity queue park, fold, unpark) | `continuity/queue.rs` | stub (`agent.queue` family) |
    | `agent.dispatch.transition` | `dispatch/mod.rs` | stub (`agent.dispatch` family) |
    | `claim.operator_released` (claims) | `governance/claim_release.rs` | not listed (withheld) |
    | `task.hold` | `governance/holds.rs` | not listed (withheld) |
    | `lifecycle.changed`, `lifecycle.stops_requested`, `lifecycle.forgotten` | `governance/lifecycle.rs` | not listed (withheld) |

    Moving each label to a key of its own (so the ledger can stamp the id)
    is a payload change for that channel's readers, filed as its own
    writer-migration task (`#2887`).
  - **Legacy versus stamped.** The first event a stamping build appends is
    followed, in the same transaction, by one boundary event on the default
    ledger: channel `identity.actor.stamped_from`, originator `system`,
    payload `{"from_seq": <seq>}`, never stamped, deduplicated so a ledger
    holds only one. It is in the hash chain, so deleting it breaks
    `ledger::verify`, and it travels in an evidence bundle. `ledger_meta`
    keeps a copy (`actor_from_seq`, a row, not a schema change) for
    operators; nothing reads it for attribution, so moving or deleting it
    changes nothing. `WriteTx` caches the boundary, so a transaction looks
    it up at most once. The boundary is hub-scoped, and an organization
    bundle does not establish it on its own. A default-organization bundle
    whose window spans the marker carries it in clear, but that export
    emits `org_seq`, not the global `seq` the marker's `from_seq` counts,
    so the bundle alone cannot apply it. Any other organization's bundle
    omits the marker, which lives on the default ledger. A bundle also
    carries no `principal_names` timeline, so it cannot resolve a legacy
    event's originator either. Without a usable boundary, an organization
    bundle's attribution is insufficient evidence; that does not mean every
    bundled event is legacy. Attribution is answered from the live store
    (`event_log` and `principal_names`); proving it from an organization
    bundle alone is deferred. The reader
    (`ua_store::attribution::attribute`) chooses by `seq`, never by what a
    payload claims. A stamped event is attributed to its `actor` id, whatever
    its label is now; with no `actor` object it is **not recorded** and
    never falls back to its originator's label; an unknown kind is
    `unknown` (the ruling's first condition); `null` reads `redacted`, and an
    actor naming another organization than the event's names nobody. A
    legacy event's originator resolves through `principal_names` at the
    event's own `created_at` in the event's organization (the ruling's
    second condition), whole seconds, both interval ends inclusive: an event
    in the second a name changed hands matching two principals is
    `ambiguous`, never guessed. The lookup is keyed by the event's `seq`; the
    name comparison is the event's `originator` column against the
    timeline's `label` column, so it adds no label predicate.
  - **Evidence export.** Every channel an evidence bundle exports in clear
    declares `actor` with a new field type (`FieldType::Actor`: exactly
    `{org_id, kind, id}` or `null`), except the two that already record a
    label `actor`; without it a stamped row would be withheld as
    `unlisted_payload`. The boundary event is allow-listed in clear
    (`from_seq`) with a hub-level ownership arm (the default
    organization's). Existing bundles verify unchanged.
  - **The graph fence takes ids.** Outside `'default'`, `graph_edge_assert`
    and `graph_edge_retract` record the caller's verified principal id
    (agent, or node for a session credential naming no agent), never its
    label; a caller without one is refused `principal_id_required` as before.
    `ua-graph` checks the id shape of the writer's kind, and `ua-store`
    accepts a non-system row only when an open `principal_names` interval of
    the row's organization holds the id (`docs/graph.md`, ruling 2).

  *Deferred, and why.*

  - **No tool shows the attribution yet.** `attribute` is the one reader;
    `event_log_query` and the activity view still show the originator.
    Adding a field to their output is a contract change for their own slice.
  - **Channels with a label `actor`** (the table above) carry no id until
    their writers move the label to a key of its own.
  - **Default-organization graph rows** keep the provisional label until the
    I8 backfill; `task_dependencies` and `task_goal_links` outside
    `'default'` stay on their tables until their own slice moves them.
  - **The ratchet is unchanged**: 184 label predicates in 41 files, 19
    attribution predicates, 18 `caller.label` binds.

  Tests: `crates/ua-store/tests/it/principal_names.rs` (new: a rename by SQL
  keeps legacy and stamped events on the same principal; a reused label does
  not take the old holder's events, and a time nobody held the name reads
  `no_principal_at`; the boundary second is `ambiguous`; a claimed label, an
  event attributed to another label and an unscoped write yield no id; a
  forged `actor` object is refused on a hub channel and ignored on a client
  one; another organization's caller writes `actor: null`; an unknown kind
  reads `unknown`; the chain verifies under `hash_v = 2`; moving or
  deleting the `ledger_meta` copy changes no attribution, and deleting the
  boundary event fails verification; a payload `actor` string never
  attributes a stamped event);
  `crates/ua-tools/tests/it/ledger_actor.rs` (new: the same through
  `Registry::call`); `crates/ua-store/tests/it/evidence_bundle.rs` (a stamped
  row and a redacted one export in clear and verify, and the other
  organization's id is absent; the boundary event exports in clear and
  verifies); `export_schema` unit tests (every exported
  channel declares `actor`); `crates/ua-tools/tests/it/graph_store.rs` (an
  org-b agent asserts and retracts by id; no principal and a person are
  refused; the store refuses an id that is no live principal of org-b and
  the agent's own id once its row is gone). The graph fence test is in
  `graph_store.rs`, where the fence's tests live: `graph_tenant.rs` covers
  the planning canvas, which has no such fence.

### Phase D: contract and the namespace switch

**I8. [schema] Key rebuilds**, standalone procedures on the harness-config
rebuild contract (row count, rowids, `foreign_key_check` per table, trigger and
view sets), one family per PR, serialized: I8a `identity.v2.agents.rebuild`
(`agents` keyed by `agent_id` with `UNIQUE (org_id, label COLLATE NOCASE)`;
`agent_lifecycle` by `(org_id, agent_id)`; `session_profiles` by `(org_id,
principal_id, session_key)`), I8b `identity.v2.nodes.rebuild` (`nodes` by `node_id` with
`UNIQUE (org_id, node COLLATE NOCASE)`; `node_claim_ops`, `node_acceptance`,
`harness_config_report_window` by `node_id`), I8c
`identity.v2.zulip.rebuild` (`zulip_fetch_cursors (org_id, agent_id, channel,
topic)`), I8d `identity.v2.org.registry.rebuild` (`(org_id, principal_kind,
principal_id)`). After a rebuild, a `BEFORE INSERT` trigger requires the id
on new rows of the family; a legacy row the backfill could not resolve keeps
`NULL`, is revoked if it is a credential, and stays counted. The label columns
stay as the recorded name. Tests: upgrade,
interrupted-rebuild and parity tests in each family's `*_tenant.rs`. Rollback:
restore + previous build; this phase is irreversible otherwise.

*As built for I8a.* One standalone procedure part, `identity.v2.agents.rebuild`
(`ua_store::principal_rebuild::AGENTS_REBUILD_PART`), registered last, so it
re-creates whatever the parts before it left on the three tables. One
transaction rebuilds all three. Every row keeps its rowid, organization and
values (compared before the old table is dropped), and every index and trigger
is re-created from its recorded SQL in its recorded order, except where it held
the old key. The rebuild refuses a table with a column it does not know. A
re-run after a crash between its commit and its record finds the new keys and
changes nothing. An older build refuses the store (the unknown-part fence).

It differs from the sketch above, or adds to it, in five places:

- **Ten label checks had to go.** `agents.v2.org_scope` refuses a session,
  token, lifecycle row, profile binding or session credential whose label names
  an agent of *another* organization, without asking whether the row's own
  organization has that agent too. With `agent-1` in A and in B, every such
  write failed in both. The label half of those ten triggers is removed: six
  tested nothing else and are dropped, and the sessions' and session
  credentials' four keep their task, node and item tests. I5a's
  `*_id_org_parent` triggers still refuse a row bound to an id its label does
  not name in its own organization. **I8b has twelve node equivalents** (six in
  `node_queue.v2.org_scope`, and the node halves of `agents.v2.org_scope`'s
  session credential, wake and wake offer triggers).
- **The dependent tables are keyed by name inside the organization**, not by
  id: `agent_lifecycle (org_id, agent)` and `session_profiles (org_id,
  identity, session_key)`. Their ids are `NULL` for a label paused before it
  registered and for a person's binding, and SQLite counts `NULL`s in a key as
  different, so a key led by the id would let such a row repeat and its upsert
  would miss it. The ids are not unique either: a renamed agent keeps a
  binding under each name it held, which `profile_reset` clears by id.
- **`agents.agent_id` is the key but not yet required.** `ua import` into a
  store that already ran the backfill inserts rows first and mints their ids
  after (`finalize_post_import`). Requiring the id on insert waits for a change
  to that path; no hub tool writes an agent without one.
- **The stranded-name checks** (`agents_replace_refused` and its rename twin)
  look in the row's own organization only. A `REPLACE` could reach another
  organization's row only through the hub-wide key.
- **The no-move guards** of the three tables are generated again from the new
  keys.

*Behaviour was unchanged until I9.* The storage can hold one label in two
organizations; until I9 no tool put it there. `require_label_free` was as before, and
the three upserts that relied on the hub-wide key (`touch_agent`, a lifecycle
change, a profile binding) said so themselves with a `NOT EXISTS` over the
other organizations' rows, answering `agent_label_blocked` and
`agent_label_taken` as before. One case reached the dropped triggers: a label
hub configuration reserves for `default` while a stale agent row in another
organization still holds it. Pausing it, issuing it a token or a credential, or
binding it a profile failed there with the trigger's text; those writers now ask
first (`agents::require_unblocked`) and answer `agent_label_blocked`. `ua import`
relied on the old key too: it now refuses, before any write, an agent, a token or
an identity-map registration whose label another organization's agent holds in the
target. I9 deleted all of these checks. A lifecycle stop was
still read by label across the hub where a credential has no id
(`governance/lifecycle.rs`, `load`); I9 scopes that read too.

Tests: `crates/ua-tools/tests/it/agents_rebuild.rs` (the upgrade of a populated
two-organization store, value for value, and the exact schema difference; an
interrupted, a failed and a refused rebuild; `agent-1` in two organizations by
SQL with a session, token, lifecycle row, profile binding and session credential
in each; since I9, the tools registering it twice), and `agents_tenant.rs`.

*As built for I8b.* One standalone procedure part, `identity.v2.nodes.rebuild`
(`ua_store::node_rebuild::NODES_REBUILD_PART`), registered after I8a's and
running the same steps (`ua_store::principal_rebuild::run_plan`): one
transaction, every row, rowid and value kept and compared, an unknown column
refused, a re-run that changes nothing, no down-migration. It differs from the
sketch above, or adds to it, in five places:

- **Three tables, not four.** `harness_config_report_window` was already keyed by
  `(org_id, node)` (`harness_config.v3.tenant_keys`), which is the key the other
  two dependent tables get here.
- **Twelve node-name checks had to go**, for the reason I8a gives. Six come from
  `node_queue.v2.org_scope` (`node_dispatch`, `node_acceptance`,
  `node_claim_ops`) and six from `agents.v2.org_scope` (`session_credentials`,
  `session_wake`, `session_wake_offers`). None tested a node name alone, so none
  is dropped: each keeps its task, run, item or session test. I5's
  `*_node_id_org_parent` triggers still refuse a row bound to an id its node name
  does not have in its own organization.
- **The dependent tables are keyed by name inside the organization**, not by id:
  `node_claim_ops (org_id, node, op_id)` and `node_acceptance (org_id, node)`. A
  row whose node was forgotten before the backfill has no id.
- **`nodes.node_id` is the key but not yet required**, for `ua import`, as with
  `agents.agent_id`.
- **`idx_nodes_node (node, org_id)`** leads with the name, so it serves the
  lookups by exact name both across the hub and inside one organization.

*Behaviour was unchanged until I9.* `node_register` still asked across the hub and
answered `node_owned_elsewhere`; no tool put one name in two organizations.
Its upsert conflicts on `(org_id, node COLLATE NOCASE)` and updates only the
same spelling, so another letter case of a held name writes nothing and answers
`name_taken`. `ua import` relied on the old key: until I9 it refused, before any
write, a node whose name another organization's node holds in the target. SQL can
write a queue item, claim operation or acceptance that names another
organization's node, but not bind it to that node's id.

These still found a node by its name across the hub, and I9 scopes them: `node_register`'s lookup of
the existing row, hub recovery's `action_org` (`nodes.rs`), and the sweeps of one
node's queue (`node_queue::sweep_tx`, its pending notices, and
`claim::cleanup_ops`), which would have taken in the other organization's rows of
that name too.

Tests: `crates/ua-tools/tests/it/nodes_rebuild.rs` (the upgrade, value for value,
and the exact schema difference; an interrupted, a failed and a refused rebuild;
`node-1` in two organizations by SQL with a queue item, claim operation,
acceptance, node credential, wake and wake offer in each; since I9,
`node_register` putting it there), `nodes_tenant.rs` and `ua-import`'s `python_hub.rs`.

**I9. Org-local names.** Remove the hub-wide refusals (`label_org` and
`require_label_free`'s cross-organization branch, `agents.rs:258`–`:330`;
`node_owned_elsewhere` across organizations, `nodes.rs:991`,
`dispatch/tools.rs:581`; `ua-cli/src/main.rs:173`; `slack_api.rs:287`).
Configuration-reserved labels stay `'default'`'s (`label_reserved`). Hub
recovery takes `(org_id, id)` and refuses a label (`ambiguous_target`). Invert
the compatibility tests `agents_tenant.rs:598` and `nodes_tenant.rs:1017`.
Tests: `crates/ua-tools/tests/it/identity_two_org.rs` (section 4).
Rollback: revert (the keys already permit both behaviours).

*As built for I9.* No schema part: the keys I8a and I8b made already hold both
rows. What changed:

- **One lookup.** `agents::label_holder` answers "who holds this label" inside
  one organization (its agent row, else a lifecycle row, else an active managed
  token), compared without regard to case. Every writer that asked across the
  hub asks it instead. `agent_label_taken` is left for a name another agent of
  the caller's **own** organization holds; nothing answers for another one's.
- **Reserved labels.** A label hub configuration names is refused outside
  `'default'` with `label_reserved`, for an agent, a token, a profile binding, a
  lifecycle change and `node_reassign`. That reveals hub configuration, never
  another organization's row. A row another organization keeps from before the
  reservation holds nothing up in `'default'` any more: `agent_label_blocked` and
  `recorded: false` are gone.
- **Nodes.** `node_register` looks for the row in the caller's organization,
  without regard to case, so an own case variant is `name_taken` and another
  organization's node is no answer at all. `node_reassign` moves a node to any
  label of its own organization, registered or not, as it did; a label only
  another organization holds is one nobody here holds yet.
- **Lifecycle.** Stops, retirements and `is_retired` are read by
  `(org_id, label)`, or by the agent's id. A credential, claim, wake or routine
  of B's `agent-1` never reads A's pause.
- **A node's background work is its organization's.** The sweep a claim runs,
  its pending notices, the clean-up of claim operations and the count of open
  wake polls take `(org_id, node)`.
- **Hub recovery by id.** `agent_retire`, `agent_forget`, `node_retire` and
  `node_forget` with `any_org=true` take `org_id` and `agent_id` or `node_id`; a
  name, alone or beside them, is refused `ambiguous_target`, and an id that is
  not in the named organization is `not_found`. The answer for another
  organization's row carries its id in place of its name, a refusal about
  it keeps its codes but names no label, node or work, and the
  `agent.governance.hub_recovery` event gains `target_id`. No tool lists another
  organization's ids: whoever runs the hub reads `agents` and `nodes` on the
  host.
- **`ua import`** copies an agent, token, registration or node beside another
  organization's of the same name.
- **Hub-wide readers.** `agent_activity` gives each event's `org_id` and filters
  by it, `metrics_snapshot` counts another organization's agent as
  `<org_id>/<label>`, and `check_anomalies` leaves out a deleted task's claims
  made in another organization.
- **The preflight's forget-reuse budget** leaves out a row outside `'default'`
  that has its id. The events it reads carry a label only, so after I9 a forget
  in `'default'` would have blocked the preflight for a same-named agent
  elsewhere. The released backfill (I6) reads the list as it did.

Not in this slice:

- **Who may use `any_org` is unchanged by this slice:** the default
  organization's lifecycle operators. `#3432` narrowed it later to hub owners
  (`organization.md` §2, §6, acceptance 10).
- **Events read as raw rows** (`event_log_query` and the event streams) do not
  give an event's `org_id`, so a hub-wide reader still sees two `agent-1`
  originators as one there.
- **Session and lifecycle events** of an agent outside `'default'` are still
  recorded in `'default'` as `system` (`ORG-EVENT-DEFAULT`), so the `org_id`
  filter and the per-organization counts leave them out of that agent's
  organization.
- **The evidence export's default-only `sdk.*` originators** are recognized by
  label. A label two organizations hold fails closed: such a row is left out.

Tests: `identity_two_org.rs` (`rows_1_3_15_and_17_*`), `agents_tenant.rs`,
`nodes_tenant.rs` (`same_named_nodes_of_two_organizations_share_nothing`),
`agents_rebuild.rs`, `nodes_rebuild.rs`, `ua-server`'s `org_tokens.rs` and
`two_org_matrix.rs`, and `ua-import`'s `python_hub.rs`.

**I10. Rename.** `coordination_manage` actions `agent_rename` and
`node_rename` (open question 10): update one name column, close and open
`principal_names` intervals in the same transaction, ledger event with ids.
`org_admin` of the row's organization (transitional `Operator` until M2).
Tests: `identity_two_org.rs` rows 11 and 18. Rollback: revert.

**I11. No organization-free caller.** The serde default is gone (`Caller` is
no longer `Deserialize`). Refuse `caller_without_org`, refuse MCP stdio and local
`ua` tool calls while a non-default organization is active unless they
authenticate (§7, §10 row 19). Hub-host recovery commands stay exempt. Tests:
`ua-core` unit tests, `crates/ua-server/tests/it/auth_multi_org.rs`. Rollback:
revert.

**I12. Gate 4.** The full rehearsal of section 5 on a populated copy of the
real store at the exact head, and the completion evidence. No code beyond
`rehearsal-check`. **Run by the architecture owner, not by this lane**, as is
gate 3 (`#2792`, whose acceptance holds the `factory_scenario`
parameterization); this lane delivers the tooling (I3) and the slices it
checks.

### Membership (`#2791`)

**M1. [schema] People.** `organization.v2.people` (`ua-org`): `users`,
`org_memberships`, `org_bootstrap`; `organization.v1.tools.ui_sessions` giving
`ui_sessions` its `org_id` (on `GRANT_MISSING_ORG_ID` today); `user_id` on `ui_sessions`, `login_links`,
`passkeys`, `webauthn_states`. After I6. Tests:
`crates/ua-org/tests/it/people.rs` (upgrade, keys, two names in two
organizations for one user). Rollback: restore + previous build.

*As built for M1.* Schema only: no path writes a user, membership or
tombstone yet, no `authz` site reads a membership, login chooses none, and
enrolment and token issuance stay closed (`#2800`). Five parts, registered
after the no-move guard sweep (`organization.v1.tenant.no_move*`), in this
order:

- `organization.v2.people` (`ua-org`, static SQL): `users (id, status,
  bootstrap, created_at)`, carrying no name (open question 3, as
  recommended), not even a display name: a person's name is org-local and
  lives on the membership, so nothing global carries it across an
  organization boundary. A
  user's id and rowid never change, a user is never deleted (suspended
  instead), and an insert colliding with an existing id is refused rather
  than replacing it. `org_memberships (org_id, user_id, name, role, profile,
  consolidate_private, added_by, added_at)`, `PRIMARY KEY (org_id,
  user_id)`, the name unique per organization case-insensitively; the role
  `CHECK` holds the contract's five values. Its user never changes, and an
  `INSERT OR REPLACE` or a rename onto another membership's name is refused
  (REPLACE would delete that row without its delete trigger). Every insert,
  rename and delete writes `principal_names` with kind `user` in the same
  statement, as I4's triggers do for agents and nodes; a close stamps
  SQLite's `now` clamped to the interval's `from_at` (never before it
  opened), and a rename's new interval opens at that close. An `UPDATE OR
  REPLACE` that changes `user_id` needs no guard of its own: the
  `_user_immutable` trigger aborts first. `org_bootstrap (label,
  user_id, synced_at)`: the M2 tombstone, written once, never changed or
  deleted. The tables are plain `CREATE TABLE` (a store from before M1 has
  none of them).
- `organization.v2.people.tenant` (`ua-org`, `tenant_part`):
  `org_memberships`' `_org_exists`, `_org_immutable` and no-move triggers.
  `users` and `org_bootstrap` are global identity (`org_classification.rs`).
- `organization.v1.tools.ui_sessions` (`ua-tools` tokens family,
  `tenant_part`): `ui_sessions` gains `org_id`, backfilled to `'default'`
  (every session so far is a default-organization Control Center login),
  with the tenant and no-move triggers. `GRANT_MISSING_ORG_ID` is now empty
  and the classification test refuses parking a table there again. The
  login insert names `org_id` explicitly.
- `organization.v2.tools.ui_auth` (`ua-tools`, static SQL): a nullable
  `user_id REFERENCES users(id)` on `ui_sessions`, `login_links`,
  `passkeys` and `webauthn_states`, an index on each, and an immutability
  trigger on each. A session's `user_id` must name a member of the
  session's organization (`ui_sessions_user_id_member`, on insert and
  update). Every existing row keeps `NULL`; nothing writes the column until
  M2. It is writer-passed with no fill trigger: login goes by credential,
  never by name. Invariant: no code path may read `ui_sessions.user_id`
  before M2's `user_id`-to-label check lands.
- `identity.v1.people` (`ua-store` `principal_refs::PEOPLE_PART`, a
  procedure): replaces the I5 parent triggers (`<t>_<id>_org_parent` and
  `_update`) of the 14 pairs a person can hold, so a `('user', id)` pair is
  accepted when `id` is the `user_id` of the membership whose name is the
  row's label in the row's organization. The pairs: `session_profiles`,
  `approvals` (`requested_by`, `resolved_by`), `message_index.sender`,
  `relay_messages.requested_by`, `notify_outbox.agent`,
  `pending_notifications.agent`, `zulip_sends.agent_label`,
  `zulip_fetch_cursors.agent_label`, `vault_ingest_ledger.agent`,
  `org_role_grants` (`label`, `added_by`; the registry's
  `principal_agent` check now also accepts a member, open question 14) and
  `deliverable_releases` (`requester`, `approver`). Seats and service
  identities stay agent-only (a seat is an agent's; a service identity must
  be an agent label). The part checks every table, column and trigger it
  replaces before dropping any, and refuses a store without
  `org_memberships`. Its name keeps the `identity.v1.` prefix so the
  old-store filters treat it as an identity part; its arguments carry a
  `user:` prefix, so the reference-part derivation does not take it for an
  I5 part. The trigger text for every other pair is unchanged (the I5
  builder emits the same text with `users` off).

The label-key ratchet is unchanged (the membership check compares column to
column). Tests: `crates/ua-org/tests/it/people.rs` (checksum pins, the upgrade
of a pre-M1 store and its reopen, user and membership keys, no replace, one
user with two names in two organizations through rename and delete, a name
interval that never closes before it opens, the tombstone written once);
`crates/ua-tools/tests/it/people_schema.rs` (order and checksums; the old-store
skip list equal to the registered parts after the guard sweep; the legacy fixture through I6 then M1: census and implied
distributions unchanged except `ui_sessions` gaining `org_id`, every
`user_id` `NULL`, a reopen applies nothing; a Control Center credential
names only a member; every person pair names a member of its row's
organization and refuses another organization's member, another name and
nobody alike); `principal_refs.rs` and `principal_backfill.rs` unit tests;
`org_classification.rs`, `identity_principals.rs` (the I6 tests scoped to
the parts before M1), `schema_part_names.txt` and `org_rehearsal.rs` (the
fences name the M1 parts). The tests' old-store part filters leave the M1
parts out with the identity parts (`common/old_store.rs`, `is_identity`):
a store holding `org_memberships`' timeline triggers without
`principal_names` fails the next table rebuild, as SQLite re-checks every
trigger then. Left for M2: the bootstrap, a session's
`user_id` agreeing with its label, and every reader (M2a built all but the
`is_human` sweep; see *As built for M2a*).

**M2. Bootstrap and verified humans** (no schema). The once-only bootstrap
with tombstone; hub owner by id; `authz` reads memberships instead of
`Config::is_human` (the 45 sites, ratcheted to zero outside `ua-org`); login
chooses a membership, every request re-validates it, switching rotates the
session id and CSRF token. Tests: `login.rs`, `ui.rs`,
`crates/ua-org/tests/it/humans.rs` (same-label negatives: a person `builder-1` in B never authenticates as A's
agent or person `builder-1`). Rollback: revert.

Delivered in two parts: **M2a** (this text) builds everything above except
the `is_human` sweep; **M2b** is the sweep to zero.

*As built for M2a.* No schema part; every table, trigger and column it uses
came with M1. The SQL is `ua_store::people`; the rules are
`ua_org::people`, which the adapters reach through `ua_tools::people` (the
boundary test keeps `ua-server` off `ua-org`).

- **The bootstrap** (`ua_org::people::bootstrap`) runs on the hub host from
  configuration, at `ua serve` start and before `ua login-link` mints a
  link; no tool runs it. For each `human_identities` label with no
  tombstone (compared case-insensitively) it writes, in one transaction, a
  `users` row with `bootstrap = 1`, an `org_owner` membership in the
  default organization under that name (`added_by = 'bootstrap'`), the
  `org_bootstrap` tombstone and one ledger event
  (`agent.org.bootstrap`, ids in the payload). A tombstoned label is never
  bootstrapped again, so a removed membership stays removed across
  restarts. A default-organization membership under that name that the
  bootstrap did not create is never adopted: it is reported
  (MISCONFIGURED in the log) and is not a hub owner. A configuration entry
  that parses as a user id creates nothing.
- **A hub owner is a `users.id`** (`is_hub_owner`): an active user the
  bootstrap created whose tombstone label, or whose id, the configuration
  lists. Renaming the membership does not move the authority; removing the
  label from the configuration removes the authority, not the membership.
- **Login chooses a membership, by credential.** A login link is minted
  only for a hub owner's default-organization membership and records its
  `user_id`; consuming it signs in that user's membership by id. A passkey
  sign-in starts in the default organization: the typed name only finds the
  passkeys to offer, the credential that verifies names the user, and the
  membership is chosen by that user's id. Passkeys, ceremonies and login
  links store the `user_id`; a legacy row without one is refused, never
  adopted by name (re-sign in with `ua login-link` and register a passkey
  again).
- **A session holds one membership, re-validated on every request**
  (`session_member`). The M1 invariant comes first: the session's
  `user_id` must be the member its organization and label name, under
  exactly that name. Then the user and the organization must be active,
  the role must be `org_owner` or `org_admin` (the roles that hold today's
  operator authority; `team_lead`, `member` and `auditor` sign in once M2b
  reads roles), and the membership must still be at the **generation** the
  session opened under: the `seq` of the membership's open
  `principal_names` interval (`AUTOINCREMENT`, so it only grows and is never
  reused), which the cookie's session id ends in and the stored digest
  covers. A removed or renamed membership, even one renamed back or removed
  and added again in the same second, ends the session, and the row is
  revoked then; so does a session opened before M2 (no `user_id`). No
  timestamp is compared, and no schema changed.
- **Hub authority is the user's, by id, on every request.** A session acts
  as `ActorKind::Human` (the transitional operator authority all 37
  remaining `is_human` sites read) only while `is_hub_owner(user_id)`;
  otherwise as `ActorKind::Member` (`session_actor_kind`): verified as its
  own name, never a human, an agent or a local-trust caller, under the
  `reviewer` profile. So a hub owner removed from `human_identities` keeps
  the membership and its tenant reads, and is refused every hub authority
  by id before M2b: human-only tools, lifecycle, the profile bypass and
  escalation, and OAuth consent (which also checks the session's hub
  ownership directly). A member's session under a name an agent holds does
  not resolve. M2b replaces `Member` with role reads.
- **Revocation on the hub host.** `ua login-revoke <name|user-id>
  [--passkeys]` revokes the person's sessions in every organization,
  unused login links and pending ceremonies (and passkeys) by user id, with
  one `agent.ui.credentials_revoked` event; the membership stays. The
  procedure, and recovery with `ua login-link`, is `docs/operations.md`
  section 8.
- **Switching organizations** (`POST /login/switch`, CSRF-checked) chooses
  the same user's membership in the target organization by id, revokes the
  old session and opens a new one: a new session id and a new CSRF token.
  A missing organization, one the person is not a member of, and one whose
  membership does not sign in all answer the same `404`.
  `GET /api/session` lists the person's own memberships that sign in.
- **The session's principal** is `('user', users.id)` in its membership's
  organization. A person session outside the default organization runs
  under the `reviewer` profile until M3 records a membership's profile; it
  never inherits a profile configured for the same name in the default
  organization. OAuth consent needs a default-organization session.
- **`is_human` ratchet.** `crates/ua-core/tests/it/authz_guard.rs` pins the
  `is_human` definitions and calls outside `ua-org`
  (`IS_HUMAN_OUTSIDE_ORG`): 42 before M2a, 37 after (the Control Center
  sign-in in `login.rs` no longer asks `Config::is_human`). M2b moves the
  rest onto memberships through `ua_org::authz` and sets it to 0. The
  `ActorKind::Member` uses outside `ua-org` are pinned the same way
  (`MEMBER_KIND_OUTSIDE_ORG`, 3: identity arms only), and `ua-tools`'
  `actor_kind_check` fell from 43 to 35 as its verified-label helpers moved
  onto `ua_org::authz::verified_label`.
- **Hub `#2888`** (folded in): the approval gate's match of a call to its
  denial, pass or pending request (`gate_via`, `peek`, `stale_pass`) and
  `is_requester` no longer let a caller without a pair match a row that
  records one. A row with a pair matches only the caller with that same
  pair; only a row with no pair is matched by label. A person, CLI or stdio
  caller that shares an agent's label cannot spend, be denied by, or join
  that agent's request, and a person never approves a request its own label
  recorded.

Tests: `crates/ua-org/tests/it/humans.rs` (bootstrap once with its tombstone; a
removed membership is not recreated; a membership the bootstrap did not
create is not adopted; hub owner by id; a session holds exactly the
membership its label names; a rename and back, or a removal and re-add, in
one transaction advances the generation and ends the session; the session
kind is decided by the user's id; a person `builder-1` in B never resolves
as A's); `crates/ua-org` `authz` unit tests (a member holds no authority
under any label or profile); `crates/ua-server/tests/it/login.rs` (a login link signs in by user id; a
removed or renamed membership ends the session; switching rotates the
session id and CSRF token; a refused switch never says whether the
organization exists; a person `builder-1` in B never authenticates as A's
agent or person; a removed hub owner keeps the membership and tenant reads
but is refused hub authority by id, with a listed owner as the control; a
rename and back, or a removal and re-add, in the same second ends the
session; a revoked session id never becomes valid again; `ua
login-revoke` by user id); `crates/ua-server/tests/it/ui.rs` (a switched session sees
only its organization's inbox, and is sent to sign in once its membership is
removed); `crates/ua-tools/tests/it/approvals_tenant.rs` (`#2888`: fails on the
old predicate).

*As built for M2b (the sweep).* No schema. M2b is delivered in two parts:
this one moves every `is_human` check onto `ua-org` (the ratchet is 0), and
**M2c** makes `authz` read a membership's role (`Member` replaced by role
reads, `team_lead`, `member` and `auditor` signing in, the
`MEMBER_KIND_OUTSIDE_ORG` pin to 0; as built below). Until M2c, `ActorKind::Human` stays the
hub-owner authority every human check reads, and a person who is not a hub
owner stays `Member`, holding none.

- **`Config::is_human` and `Caller::is_human` are gone.** The human rule is
  `ua_org::authz::human` (and `human_kind` for an adapter holding only a
  kind); the adapters reach both through `ua_tools::people`.
- **Who is human is decided from the user rows when a credential is
  resolved**, never from the configuration list alone. A bearer token
  (static or managed), a mapped Slack user and a local CLI `--label` act as a
  human only while `ua_org::people::hub_owner_label` holds: the label is a
  bootstrap tombstone's (case-insensitively) and that user is a hub owner
  (active, created by the bootstrap, still configured). So a suspended
  user's static token, Slack mapping and CLI label lose human authority, as
  its Control Center sessions already did. A renamed membership keeps
  authority under its bootstrap label, and the new name carries none until
  M2c reads memberships: the tombstone is the bootstrap's record, and a
  rename does not mint authority under a name the bootstrap never saw. The
  local CLI runs the once-only bootstrap before it
  asks (the hub host, from configuration). A Slack mapping whose person is
  not a hub owner maps to nobody (`unmapped_identity`).
- **A person's name is read from the membership rows**
  (`ua_org::people::is_person_label`): any membership of the organization
  asked about under that name, whatever its role or status, and in the
  default organization also a configured human identity and a bootstrap
  tombstone's label. A tombstone's label stays a person's for good, whatever
  its user's status: users are suspended, never deleted, and the check errs
  toward refusing a machine credential under a person's name (tightening it
  to a status check would reopen that gap). It is what keeps people and
  agents apart, wider than the
  configuration list: no OAuth grant subject, configured OAuth client or
  consent-page identity, no node or dispatch session credential, and no
  managed agent token (`human_label_refused`) is ever a person's; a node item
  a person queued holds its session for follow-ups; a person is a known
  identity to `capability`. Each read is for the one organization the row
  belongs to.
- **Authority that outlives the request is re-read.** A merge authorization
  covers a merge only while its authorizer is a hub owner (a suspended user
  or a label the configuration dropped is `authorizer_not_human`), and a
  routine's workflow fired in person runs as a human only while its owner
  is one.
- The ratchet (`crates/ua-core/tests/it/authz_guard.rs`): `IS_HUMAN_OUTSIDE_ORG`
  36 -> 0, no `is_human` row in `BASELINE`, and `ua-core`'s primitive files
  no longer allowlist an `is_human` definition. `ua-server`'s
  `actor_kind_check` fell from 4 to 3 (the compatibility API's approval rule
  now asks `human_kind`).

Tests: `crates/ua-org/tests/it/humans.rs` (a credential label is a hub owner's
only after the bootstrap, while its user is active and configured, under its
bootstrap label whatever its membership is renamed to, and the new name is
none; a person's name is answered for one
organization, any role or status, and a same-named membership elsewhere does
not count); the CLI's `local_caller` unit tests (a label that is no hub owner
is never human, confirmed or not). The server and tool test harnesses run
the bootstrap as `ua serve` does.

*As built for M2c (role reads).* No schema. What a person may do inside its
organization is its membership's role, read from the membership row on every
call; it is never carried on the caller and never hub authority.

- **`ActorKind::Member` is now `ActorKind::Person`**: a verified person who is
  not a hub owner (serialized `person`; the M2a name `member` still reads
  back). The kind decides nothing outside `ua-org`: an identity arm asks
  `ua_org::authz::person` or `verified_label` (the node and device-plane
  agent checks, `write_identity` in plans), and a role decision asks
  `ua_org::authz`. A hub owner's session stays `ActorKind::Human`; every
  human check stays hub authority, by id.
- **Why two kinds, not one.** Folding `Person` into `Human` and telling a
  hub owner apart by the principal alone would be a privilege escalation:
  the principal fields are set only where a credential becomes a caller, so
  a caller of a person who is not a hub owner, copied without them, would be
  a plain `Human`, a hub owner. The kinds also record facts with different
  lifetimes: `Human` is an **authentication** fact, fixed when the credential
  resolves; a person's role is an **authorization** fact, re-read on every
  call. Two kinds keep that difference in the type.
- **Every role signs in** (`SIGN_IN_ROLES`: `org_owner`, `org_admin`,
  `team_lead`, `member`, `auditor`). In a **suspended** organization only its
  `org_owner` and `auditor` members sign in (`SUSPENDED_SIGN_IN_ROLES`), to
  read only. A stored role this build does not know signs in nowhere.
- **The role is re-read on every call** through the caller's verified
  `('user', users.id)` principal (`ua_org::authz::caller_membership`): the
  membership of that user in the caller's organization, under the caller's
  own label, with an active user. A session with no such row, or a read that
  fails, is refused (`membership_required`, or the read error); a caller with
  no user principal (an agent, the hub, a hub owner signed in by bearer
  token, Slack or the CLI) is not gated and holds no role.
- **The membership gate** (`ua_org::authz::membership_gate`, run by the
  registry before anything else for a person's session): an `auditor` makes
  only `read_only` calls (`role_read_only`); in a suspended organization an
  `org_owner` or `auditor` makes only `read_only` calls and every other role
  nothing (`organization_suspended`). Agents of a suspended organization are
  refused every tool, as before.
- **`OrgRole { min }`** (`ua_org::authz::require_org_role`, and
  `holds_org_role` as a yes or no): a person session whose membership,
  re-read now, is in an active organization and holds at least `min`, over
  a row of the caller's organization. Owner, admin, team lead and member are
  ordered; an `auditor` is outside the order and satisfies only an auditor
  (read) requirement, which an owner and an admin also satisfy and a team
  lead or member does not.
- **Role authority is scoped to `caller.org_id` (`#3015`).**
  `require_org_role` checks `caller.org_id == target_org` first (refusing any
  cross-organization target with `org_mismatch`), then reads the caller's live
  membership in `caller.org_id` — default or non-default — refusing with
  `membership_required`, `organization_suspended` or `role_required`.
  `require_same_org` itself is organization equality too (`#3102`), while the
  four hub `Authority` variants keep their own `default`-only guard.
  `approval_resolve` in a non-default organization is decided by that
  organization's people through their membership role: a verified person
  session with a user principal, active membership, and a role in the
  organization's `approval_roles` setting (default `["org_owner"]`; writer
  roles only, `auditor` refused, changed only by an `org_owner` through
  `org_settings_update`). An `org_owner` may resolve its own request in its
  own organization (`self_approved: true` on the event). `default` keeps the
  verified-human rule and its `self_approval` refusal, apart from the opt-in
  `approval_owner_dispatch_self_approve_enabled` exception (`#3467`, default
  `false`) for a verified hub owner's live Control Center browser session
  (`UiSessionFence`) resolving its own one-shot `dispatch_task` request when
  no policy separation-of-duties rule names `dispatch_task` (also recorded
  as `self_approved: true`; decision-side browser proof only).
  `a_role_refusal_names_its_reason_and_scopes_role_authority_to_the_callers_organization`
  in `crates/ua-org/tests/it/humans.rs` pins this behavior.

Role to authority, as built:

| Role | Hub authority | Calls | `OrgRole { min }` it satisfies |
|---|---|---|---|
| `org_owner` | none (a hub owner's is by id) | read and write; in a suspended organization read only | every `min` |
| `org_admin` | none | read and write; nothing in a suspended organization | `org_admin`, `team_lead`, `member`, `auditor` |
| `team_lead` | none | read and write; nothing in a suspended organization | `team_lead`, `member` |
| `member` | none | read and write; nothing in a suspended organization | `member` |
| `auditor` | none | read only; read only in a suspended organization | `auditor` |

`team_lead` holds nothing a `member` does not: teams and approval routing
(`organization.v3`, `organization.v4`) do not exist yet, so no approval is
routed to a team and no site asks `team_lead`.

**Unchanged: hub owner.** No authority site moved to a role. Each site that
asks `ua_org::authz::human` (or `Authority::Operator` /
`TransitionalHuman`) still needs a hub owner; `docs/organization.md`'s tool
table names a tenant role for some, and each of those moves in its own
change with its own architecture read, because each grants a person who is
not a hub owner something new:

| Sites | Spec role | Why not here |
|---|---|---|
| `families/tokens.rs`, human credentials | `org_admin` | token issuance stays off (#2800) |
| `families/managed_secrets.rs` | `org_admin` | a new grant of secrets to a non-owner |
| `families/governance/*` (claim release, proposals, operator actions) | `org_admin` | a new grant |
| `families/node_queue/*`, `families/dispatch` | `org_admin` of the node's organization | a new grant |
| `families/memory/*` broadcast and salience above 0.8 | `org_admin` | a new grant |
| `families/routines.rs`, `families/wake.rs` | the owner, or `org_admin` | a new grant |
| `approvals.rs` | routed by team | no teams yet |
| team spec commit, `team_up`, proposal apply | `team_lead` / `org_admin` | no teams yet |
| `families/mcp/*`, `github/authz.rs`, `vault/*`, `zulip.rs`, `relay/*`, `config_revisions.rs` | hub owner | the spec keeps them hub-scoped |
| `capability.rs` hub boundaries | hub owner | the spec keeps them hub-scoped |

**Order of the grants.** One change per grant, each with its own
architecture read, in order of rising consequence: every grant widens a
site from hub-owner-only, so the mechanism is proven first where a wrong
answer costs least. The order is routines and wake, then memory broadcast,
then governance, then node queue and dispatch, and managed secrets last, so
that credentials are reached only after three landings have exercised the
mechanism. Tokens wait on #2800; approvals and team specs wait for teams.

**Every adapter passes the gate.** `Registry::call` is the one path a tool
runs by, and every route a Control Center session can use goes through it:
`/api/tools/{name}`, the compat task, approval and node routes, the inbox,
platform and proposal routes, and the `/ui` forms. The approval request
route writes its row itself, but only after `Registry::approval_request`
has passed the gate **as a write**, whatever the requested tool does: filing
a request is a row in the queue and a notice to whoever must act, so an
auditor files none, not even for a read (`role_read_only`), and the rule
does not depend on the requested tool's classification. `/mcp` refuses a cookie outright.

The ratchet: `PERSON_KIND_OUTSIDE_ORG` (formerly `MEMBER_KIND_OUTSIDE_ORG`)
3 -> 0, held as an equality; `ua-tools`'s `actor_kind_check` fell from 34 to
27.

Tests: `crates/ua-org/tests/it/humans.rs` (every role signs in; a suspended
organization admits only owners and auditors; a role is re-read from the
membership and is never hub authority, for every role; an auditor reads
only; a same-named membership in another organization grants nothing; a
renamed or removed membership refuses; a read failure refuses);
`crates/ua-org/src/authz.rs` unit tests (the role order; only a person with a
user principal is a person session); `crates/ua-tools/tests/it/role_gate.rs`
(the registry gate: auditor, suspended organization, a membership that no
longer holds the session, an auditor filing no approval request even for a
read); the reason test in `humans.rs`
(`a_role_refusal_names_its_reason_and_scopes_role_authority_to_the_callers_organization`:
an active admin of another organization satisfies `OrgAdmin` through `Auditor`
in its own organization, is refused `role_required` for `OrgOwner`, and is
refused `org_mismatch` cross-org; in the default organization the role decides
and cross-org is `org_mismatch`); and
`crates/ua-server/tests/it/login.rs` `an_auditor_session_writes_through_no_adapter`
(an auditor's cookie session is refused a write through the tool endpoint,
the compat create, update and approval request, and the `/ui` form, and
nothing is written).

**M3. Membership administration** (no schema). Add, remove, rename and
role-set a membership; two-person rules (*Credentials for people*); the last
owner; user suspension by a hub owner; removal revokes. `org_create` exists
and refuses `enrollment_closed` outside a rehearsal store. Tests:
`crates/ua-org/tests/memberships.rs` (switching, removal mid-session, last
owner, enrolment closed). Rollback: revert.

*As built for M3 (membership administration).* No schema. The rules are
`ua_org::members`, the SQL `ua_store::people`, and the tools (family `org`)
`org_member_list`, `org_member_add`, `org_member_remove`,
`org_member_rename`, `org_member_set_role`, `user_suspend`,
`user_reactivate` and `org_create`. A membership is named by its user id,
never by its name, and the organization is the caller's (the owner repair
below is the one exception). Each change
is one write transaction with one ledger event (`agent.org.membership`,
`agent.user.status`, `agent.org.created`) naming the ids, the old and new
values, the actor, and `exempt: "hub_owner"` whenever a hub owner made a
two-person change alone; both of the first two channels make an open event
stream re-check its caller at once.

- **Who administers (`#3015`).** A hub owner acting in the default
  organization (`DEFAULT_ORG`) makes every change and is exempt from
  two-person (*Credentials for people*); a hub owner acting inside another
  organization is judged by its membership there rather than by the hub-owner
  bypass. A person session in either the default or a non-default organization
  needs `org_admin` for a membership below owner and `org_owner` for an
  owner's (`require_org_role` scoped to `caller.org_id`; cross-organization
  targets are refused `org_mismatch`). An agent is refused `person_required`;
  an auditor never gets past the gate.
- **Two-person before M5.** Granting `team_lead`, `org_admin` or
  `org_owner`, and adding an existing user who holds another membership or is
  a hub owner, are refused `two_person_required` unless a hub owner makes
  them; the refusal names the operation and the required authority
  (`org_admin`, `org_owner` or `hub_owner`). So an `org_owner` person
  session cannot grant an elevated role even in its own organization; that is
  the rule until M5, not a defect (`organization.md`, *Credentials for
  people*). No request parks in the
  tool-fingerprint approval queue, which cannot record an authority. An
  `org_admin` alone adds a new user as `member` or `auditor`, and removes,
  renames or demotes memberships below owner.
- **The last owner** is an `org_owner` membership of an **active** user. A
  removal or demotion counts the owners **after its own write, in the same
  transaction**, and refuses `last_owner` (rolling back) when none is left,
  so two concurrent demotions cannot each see the other owner and both
  commit. Suspending a user is not refused for this; the event reports any
  organization it leaves without an active owner, because suspension is how
  a hub owner stops a compromised account.
- **The owner repair** makes that report actionable. Nobody inside such an
  organization can grant an owner (an `org_admin` cannot grant `org_owner`,
  and a hub owner's changes are pinned to the default organization), so
  `org_member_set_role` takes an optional `org_id` for one case only: a hub
  owner in the default organization grants `org_owner` in another
  organization to an active user who already holds a membership there. Any
  other caller is refused `hub_owner_required`, any other role
  `owner_repair_only`, a suspended user `user_suspended`, and a user with no
  membership there is not found. The event goes to that organization's ledger
  with `exempt: "hub_owner"` and `repair: true`.
- **The roster** (`org_member_list`) is read directly by a hub owner in
  `DEFAULT_ORG`; every other person caller (including a hub owner acting in
  another organization) must hold a live sign-in membership in `caller.org_id`
  (`membership_required`; in a suspended organization only `org_owner` and
  `auditor` may read, while other roles are refused `organization_suspended`).
  An agent is refused `person_required`.
- **A hub owner's membership** changes only by a hub owner
  (`hub_owner_required`), so a tenant `org_owner` of the default organization
  cannot strip a hub owner's sign-in to it.
- **Names** are valid person names, unique per organization case-insensitively
  (the schema's `org_memberships_org_name_nocase` index and triggers, checked
  first in the write path as `name_taken`), never a label an agent holds
  (`name_taken`), and never another user's bootstrap tombstone label
  (`name_reserved`, a hub owner's credential label), which is reserved in
  every organization, not only the default one. The hub owner may take its
  own back.
- **Removal revokes** the user's Control Center sessions in that organization
  only, in the same transaction; its other organizations, login links and
  passkeys are untouched (a login link signs in only where a membership
  remains). Approvals the person requested in that organization are left as
  they are: an approval belongs to its request, and the requester leaving
  does not undo a decision an approver made. Do not cascade them.
- **Suspension** (`user_suspend`, hub owner only, the row is global) ends
  every Control Center credential of the user
  (`revoke_user_credentials`, passkeys kept); `user_reactivate` restores the
  row and no credential. The last active hub owner cannot be suspended
  (`last_hub_owner`).
- **`org_create`** is hub owner only and refused `enrollment_closed` unless the
  store carries the rehearsal marker, the same `ledger_meta` marker `ua serve`
  refuses to serve, so one switch gates both. It inserts the organization and
  its first `org_owner`, an existing active user re-read in the same
  transaction, together; the creator gets no membership.
- **Not here:** `org_memberships.profile` resolution. A person session stays on
  `reviewer`, which sees the `org_*` tools.

`read_only` is security metadata since M2c (an auditor, and an owner of a
suspended organization, run only `read_only` tools), so
`crates/ua-tools/tests/it/read_only_audit.rs` pins the set of `read_only` tools
and refuses one named for a write or routing actions, apart from listed
exceptions with their reasons. It checks declarations, not handlers.

Tests: `crates/ua-tools/tests/it/memberships.rs`, through the registry on a real
store (a hub owner's changes and their recorded exemption; an `org_admin`
alone, and the two-person refusals naming their authority; agents, auditors,
members and another organization's admin refused; the last active owner,
including a suspended owner not counting; two concurrent demotions on a
file-backed store leaving exactly one owner; names; removal revoking only that
organization's session; suspension; the owner repair and each of its
refusals; `org_create` closed outside a rehearsal store);
`crates/ua-server/src/events.rs` (both channels re-check a stream).

**M4. [schema] Flat teams.** `organization.v3.teams`: `teams` and
`team_members (org_id, team_id, principal_kind, principal_id, role IN
('lead','member'))`; no reporting lines, no specs. Tests:
`crates/ua-org/tests/teams.rs`. Rollback: restore + previous build.

**M5. [schema] Approval grants.** `organization.v4.approvals`:
`required_authority`, `team_id`, `two_person` recorded at creation and never
lowered; eligibility computed by `authz`; a human holding memberships in A and
B cannot satisfy A's approval from B. Tests: `approvals_tenant.rs`, §10 row 7.
Rollback: restore + previous build.

**M6. [schema] Connector enrolment.** `org_connectors (org_id, kind,
external_id, enrolled_by, enrolled_at, revoked_at)`, unique on `(kind,
external_id)` because one Slack workspace, Zulip realm or GitHub installation
maps to one organization. Enrolment is hub-owner only while `#2800` is closed;
an unmapped workspace is refused (§7). Tests: `slack.rs`,
`github_webhook.rs`. Rollback: restore + previous build.

**M7. Suspension** (no schema). `org_suspend` and `org_reactivate`, hub
scope, hub owner; `'default'` cannot be suspended (open question 12); the
owner and auditor read-only exception in `require_caller_org`; scheduled jobs
skip a suspended organization; ledger events with ids. Tests:
`crates/ua-tools/tests/it/org_suspension.rs`, §10 row 10. Rollback: revert.

*As built for M7 (organization suspension).* No schema. `org_suspend` and
`org_reactivate` (family `org`; `ua_org::members::suspend_org` and
`reactivate_org`) are a hub owner's (`hub_owner_required` for anyone else,
including the organization's own owner) and name the organization by id;
`'default'` is refused `default_organization`, and an unknown id is
`not_found`. Each change sets `orgs.status` and appends one
`agent.org.status` event on the changed organization's own ledger (`org_id`,
`old_status`, `status`, an optional reason of at most 500 characters, `by`);
repeating a change writes nothing and answers `changed: false`.

- **Recovery runs from the default organization.** A hub owner lifts a
  suspension acting in `'default'`. A hub owner whose session is in the
  suspended organization is refused `organization_suspended` there like every
  other caller of it, not `hub_owner_required`: the registry refuses before
  the tool runs. Nobody inside the organization can reactivate it.
- **Which ledger records what.** The rule is written once here so later
  slices keep it: a change to **hub-scoped** state (a `users` row, which is
  global: `user_suspend`, `user_reactivate`) is recorded on the default
  organization's ledger; a change to **one organization's** state (its
  memberships, its `orgs.status`, its creation, the owner repair) is recorded
  on that organization's own ledger, where its owners and auditors read it.
  A hub owner reads both: as an unrestricted reader, `event_log_query` from
  the default organization returns another organization's `agent.org.status`
  events too (pinned in `org_suspension.rs`), and `orgs.status` is the
  current state.

- **What a suspension does.** Every caller of the organization is refused
  `organization_suspended` from its next call at the registry
  (`require_caller_org`), except that its owners and auditors make
  `read_only` calls (slice M2c, `ua_org::authz::role_permits_call`). Its open
  event streams re-check at once on the event and close, owners and auditors
  included: they read through tools. So a Control Center view that updates
  only from the stream looks frozen, not refused; it must re-read through a
  tool (and show the suspension) when its stream closes. The default
  organization, and an identically named agent in it, are unaffected.
- **Live runs end.** After the change commits, `org_suspend` cancels every
  live dispatch run of the organization (`claimed`, `launched` or `running`,
  no termination recorded) through the `dispatch_cancel` path, with failure
  reason `organization_suspended` (plus the suspension's reason). The run
  ends `cancelled` at once: terminal, never retried, its run credential
  revoked with the intent, instead of calling on and being refused until its
  lease runs out. The answer lists them as `runs_stopped`. Suspension refuses
  every other dispatch write in the organization (`node_queue::require_org`),
  so this one stop skips that check, and only while the organization is
  suspended (`dispatch::stop_runs_of_suspended_org`). A run the suspension
  cancelled stays cancelled after reactivation; resuming it is the agent's
  ordinary `dispatch_resume`. The stop runs on every `org_suspend` call, a
  repeat included: it selects live runs only, so a repeat that finds none
  answers `runs_stopped: []`, and a run that survived the first stop (a
  failed read, or a run that went live in the window) is ended by calling
  `org_suspend` again, since `dispatch_cancel` refuses inside a suspended
  organization. A failure in the stop never fails the call: the suspension
  has committed, so the answer carries `runs_stopped_error` beside it. The
  `agent.org.status` event is written before the stop and does not list the
  runs; each cancellation records its own dispatch event with the
  `organization_suspended` failure reason, which is what links it to the
  suspension. A reactivation racing the stop can at worst cancel a run in a
  just-reactivated organization, which fails safe.
- **What it does not do.** Nothing is revoked: the organization's sessions
  and agent tokens stay, refused, so reactivation restores them from their
  next call. The event reports how many live sessions (judged on the hub
  clock, `Config::clock`) and active agent tokens were kept.
- **Scheduled work** already skipped a suspended organization before M7, each
  where it lives: routines (`routines.rs`, the tick and the release of
  queued tasks), node commands (`node_queue/command.rs`), GitHub polling and
  webhook routes (`github/credentials.rs`), and memory backfill
  (`ua-memory/src/maintenance.rs`). Those tests set `orgs.status` directly;
  M7's tests drive it through the tools.

Tests: `crates/ua-tools/tests/it/org_suspension.rs` (a suspended organization's
agent, admin and member refused for reads and writes, owner and auditor
reads only, the default organization's same-named agent working on, both
changes repeated without effect, one event each on B's ledger; nobody but a
hub owner, never `'default'`, unknown ids and over-long reasons refused with
nothing written; sessions and tokens kept and working after reactivation, the
kept-session count on a fixed hub clock; a live run cancelled terminal with
`organization_suspended` and not retried, a finished run untouched, and the
hub owner reading B's event from the default organization);
`crates/ua-server/src/events.rs` (the channel re-checks a stream).

**M8. [schema] Platform recovery.** `org_recovery_proposals` for the
cooling-off grant; `ua org recover-owner` and `ua org adopt-owner` on the hub
host. Tests: `crates/ua-org/tests/recovery.rs` (sole owner cool-off and
cancel, host confirmation, no grant to a non-member, label refused). Rollback:
restore + previous build.

#### Design note: lifting the `require_same_org` ceiling (`#3102`) — awaiting operator go

> **Status: design note only.** No runtime authority code changes until the
> operator approves the red-tier slices below. Measured on `9eb8a253` with a
> provisioned `org-b` (the fixture `#410` uses). Role authority is already
> scoped to the caller's own organization: `require_org_role`
> (`crates/ua-org/src/authz.rs:339`) checks `caller.org_id == target_org`
> itself, and the organization tools use `require_org_operator`
> (`authz.rs:411`: a hub owner in `default`, or a person session's role in its
> own organization). What still refuses `org-b` is
> `ua_org::authz::require_same_org` (`authz.rs:468`), which demands both the
> row's organization and `caller.org_id` be `DEFAULT_ORG`; three sites use it
> for a non-default organization today: `deliverables::require_caller_org`
> (`crates/ua-tools/src/families/deliverables.rs:126`),
> `approvals::resolve` (`crates/ua-tools/src/approvals.rs:1157`) together with
> its `human(&caller)` approve rule, and `Authz::org_ok` (`authz.rs:520`).

**Rule after the change.**

1. `require_same_org(caller, target_org)` becomes organization equality:
   `caller.org_id == target_org`, else `denied org_mismatch` naming both
   organizations (reason code unchanged; the "only default exists" wording
   goes). It stops speaking for authority.
2. **Hub authorities stay `default`-only.** `Authz::holds` / `Authz::require`
   take hub-configuration authorities only (`Operator`, `LifecycleOperator`,
   `LocalTrustReader`, `TransitionalHuman`). `org_ok` gets its own check that
   keeps requiring `caller.org_id == DEFAULT_ORG && target_org == DEFAULT_ORG`
   instead of calling the lifted equality. Lifting the row check therefore
   grants no hub authority inside a non-default organization — not to a
   hub-owner-kind session in `org-b`, not to a label the configuration lists,
   not to a local reader. Those checks keep their current refusals.
3. Existing role authority is unchanged by the lift: `require_org_role`,
   `holds_org_role` and `require_org_operator` already judge a person session
   by its live membership role in its own organization.

**Call-site audit (every `require_same_org`, `require_org_role`,
`require_org_operator` and `Authz::holds`/`require` site on `9eb8a253`).**

| Site | After the lift |
|---|---|
| `require_org_role` (`authz.rs:339`) | already equality; unchanged. |
| `require_org_operator` (`authz.rs:411`) | already: hub owner in `default`, or person session role in its own organization; unchanged. |
| `Authz::org_ok` (`authz.rs:520`) | keeps its own `default`-only guard (rule 2) — no behavior change at any `holds`/`require` site. |
| `members::administrator`, `members::list` (`members.rs:116`, `:380`) | already role-based (hub owner in `default`, else `require_org_role`/membership); unchanged. |
| `members::require_hub_owner` (`members.rs:405`) | calls `require_same_org(caller, DEFAULT_ORG)`: still requires the caller in `default`; unchanged behavior. |
| `approvals::resolve` (`approvals.rs:1157`) and its `human(&caller)` approve rule | changes: see slice B. `default` unchanged (verified human, self-approval and independent-approver rules untouched). A non-default organization is decided by its own people through their membership role, because `human()` is false for a `Person`-kind Control Center session. |
| `deliverables::require_caller_org` (`deliverables.rs:126`) | equality after `require_org_exists`, but `ua-deliverables::row_org` (`ua-deliverables/src/lib.rs:104`) still refuses non-default and the six deliverable events write `default`: deliverables stay default-only until `#3107` (slice A does not lift them). |
| `families/org.rs` (`require_org_operator` at :168–239), `github/credentials.rs:541`, `governance/lifecycle.rs:1355` | already `require_org_operator` (role in own org, hub owner in `default`); unchanged. |
| all `Authz::holds(…, Operator/…)` sites (`dispatch/halt.rs:128`, `managed_secrets.rs:874`, `harness_config/mod.rs:1293`, `skill_registry.rs:1261`, `governance/proposals.rs:474`, `tasks/write.rs:556`, `runs.rs:124`, `wake.rs:1386`, `deliverables/files.rs:422`, …) | unchanged: the `org_ok` guard keeps hub authority `default`-only. A grep of `Authz::holds` / `Authz::require` / `require_same_org` is the ratchet for adding a site later. |

**Approval events and the ledger (deferred to `#3106`).** `approvals.rs`
writes `agent.approval.requested` / `.consumed` / `.resolved` / `.refused` to
`DEFAULT_ORG` and blanks another organization's labels (`ORG-EVENT-DEFAULT`,
the `org_guard` legacy cap of 4). Moving those four sites to the row's
organization is the right end state so a non-default organization audits its
own approvals, but the evidence-export code depends on the current layout:
`CLASS_APPROVALS_IN_DEFAULT_LEDGER`, `cross_org_events`, the receipt binding
and the redacted `resolved_by: null` rules in `evidence_bundle` and
`docs/evidence-export.md` all read `ORG-EVENT-DEFAULT` approval rows. That is
its own design and test change, filed as `#3106`; slice B below does **not**
move the events and leaves `ledger_label` / `ledger_originator` as they are.

**Operator decisions (2026-12-16).** A hub owner signed into another
organization holds no hub authority there (rule 2 stands). Slices A and B are
approved. Moving approval events to the row's organization is approved in
direction and deferred to `#3106` (finding above). Approval roles in a
non-default organization are **not** hard-coded: each organization's owner
configures which roles may approve in it (the operator's direction is that an
organization's permissions and configuration should be highly customizable
by that organization's owner).

**Owner self-approval decision (2026-12-16, given directly by the operator).** An
`org_owner` may resolve approvals in its own organization, including its own
requests; the resolved event records `self_approved: true` (together with
the existing `resolver_is_requester`). Other approver roles still cannot
approve their own requests, and whether they ever may is an owner-set
per-organization setting to come (`approval_roles` first; more knobs later,
default-safe). Rule 2 is unchanged: no hub authority follows, and a
`default` human still cannot decide another organization's approvals. `#414`
implements this in slice B (approver_refusal checks caller org = row org; the
`default` organization keeps its verified-human rule and self-approval
refusal).

**Slices (red tier; operator go before each lands).**

- **A — row equality (approved).** `require_same_org` becomes organization
  equality; `Authz::org_ok` keeps its own `default`-only guard. Deliverables
  are not lifted here: `ua-deliverables::row_org` and the deliverable ledger
  events still hold `org-b` out, filed as `#3107`. Tests: a unit test in
  `ua-org` (`require_same_org` equality for a non-default pair, `org_mismatch`
  across organizations either way, and none of the four `Authority` variants
  held by a non-default agent or human in its own or any organization or by
  a `default` caller over another organization).
- **B — non-default approval resolution (approved).** Approver predicate for
  a non-default organization: a verified person session with a user principal
  whose membership in the row's organization is active and whose role is in
  that organization's configured approver roles, not the requester; `default`
  keeps the verified-human rule. The org owner configures the approver roles
  through an org-scoped setting (`orgs.approval_roles` via new schema part
  `organization.v2.org_approval_roles` on the `org_settings_update` pattern
  and `agent.org.settings` event, old and new values; default `[org_owner]`;
  `org_settings_update` already requires `OrgRole::OrgOwner` through
  `require_org_operator` and stays always-gated, so a second authorized
  approver's one-time approval is needed; values are writer `OrgRole`s —
  `org_owner`, `org_admin`, `team_lead`, `member`; `auditor` refused; empty
  and duplicate lists refused; canonical order strongest first). Approval
  events are **not** moved here (`#3106`). Tests
  (`crates/ua-tools/tests/it/org_3102.rs`): `org-b`'s owner resolves `org-b`'s
  pending approval and consumes the pass; `default`'s human cannot (answers
  as missing); `org_admin`, `team_lead` and `member` are refused
  `role_required` by default; only an owner changes the setting and bad
  values refuse `invalid_argument`; after configuring roles the listed role
  decides the next approval; requester self-approval still refuses
  `self_approval`, requester withdrawal and owner deny work.

**Acceptance for `#3102`.** A + B with the tests above
(`crates/ua-tools/tests/it/org_3102.rs` and the `ua-org` unit test), the schema
part `organization.v2.org_approval_roles`, the `#410` blocker assertions kept
as they are (the `deliverable_create` blocker stays `org_mismatch` until
`#3107`), `crates/ua-tools/tests/it/memberships.rs`, `approvals_tenant.rs`,
`approvals` audit/contract tests and `org.rs` kept green, and docs
(`docs/identity-migration.md`, `docs/organization.md`,
`docs/operator-approvals.md`) updated to the lifted rule.

### Order

```
I1 ─ I2 ─ I3                         (now; no schema)
        └─ I4 ─ I5a ─ I5b ─ I5c ─ I5d ─ I6 ─ M1      (schema, serialized; #171 landed as #186)
                                         └─ I7a…I7e, M2, M3   (no schema)
                                               └─ I8a ─ I8b ─ I8c ─ I8d   (schema)
                                                     └─ I9 ─ I10 ─ I11
           M4 ─ M5 ─ M6 ─ M8 (schema, serialized, after I8d)   M7 (any time after M2)
                                                     └─ I12 (gate 4)
```

## 4. Two-organization negative matrix

A and B are organizations on a test home or a rehearsal store; never a serving
store. "Built" means a test in the tree asserts it today; "partial" names what
is missing; **not-built** rows do not pass and are not claimed to. The gate
test file is `crates/ua-tools/tests/it/identity_two_org.rs` unless named.

| §10 | Check | Today | Delivered by |
|---|---|---|---|
| 1 | `agent-1` in A, then in B | built: two principals, each with its own token, lifecycle and work (`identity_two_org.rs`, `rows_1_3_15_and_17_*`; `two_org_matrix.rs`) | I8a, I9 |
| 2 | `node-1` in A, then in B | built: two nodes, neither claiming, sweeping or retiring anything of the other's (`nodes_tenant.rs`, `same_named_nodes_of_two_organizations_share_nothing`; `two_org_matrix.rs`) | I8b, I9 |
| 3 | Heartbeat / `session_start` as `agent-1` from B | built for the same label (`identity_two_org.rs`, `rows_1_3_15_and_17_*`; `two_org_matrix.rs`) | I9 |
| 4 | List agents, nodes, tasks, memory as A | partial: built for distinct labels (`agents_tenant`, `nodes_tenant`, `tasks_tenant`, `memory_tenant`); a default-organization hub reader still sees `other_org_*` counts (`nodes.rs:815`), which §4 allows only at hub-owner scope. I9 has landed; **stays `partial` until M2b lands** and the test that closes this leak exists (architecture read). M2a decides a hub owner by user id (`ua_org::people::is_hub_owner`); the node counts still read `is_human` until M2b | I9, M2b |
| 5 | Read B's id as A | partial: `not_found` parity built for hub ids (`same_as_missing` in `agents_tenant.rs:165`, `nodes_tenant.rs:141`, `delegation_tenant.rs:238`); no `agent_id` / `node_id` exists | I4, I7a |
| 6 | Secret, skill, project, team, office with B's name in A | partial: secret, skill and project built (`managed_secrets_tenant`, `skill_tenant`, `project_bindings_tenant`); **team not-built**; **office not-built** (the registry admits only `'default'`) | M4, M3 |
| 7 | Approve A's request from B as one human with both memberships | **not-built**: no memberships | M5 |
| 8 | Forget `agent-1` in A, re-register | partial: built by I7b for what the forget owns (`identity_two_org.rs`, `row_8_*`): the forget acts on the id, revokes every token, OAuth sign-in (by `oauth_grants.org_id`, in B too) and session credential bound to it, including one issued under an earlier name, deletes the agent row (closing its interval), lifecycle row and profile bindings by id; the label registered again gets a new id that no credential, binding or lifecycle row names. Built by I7c in the same test: a delegation to the forgotten id is neither claimed nor completed by the new holder, an approval it requested with its pair is not the new holder's to deny, its approved pass is not the new holder's to spend (`approvals_tenant.rs`), and its retired node is refused to the new holder as `node_owned_elsewhere`. Built by I7d for the registry (`row_8_a_forgotten_agents_grant_and_seat_are_not_its_labels_next_holders`): a role grant and a seat the tools wrote are bound to the forgotten id, so the new holder holds neither until an operator grants them again, which rebinds them. **Not-built, pinned as carry-over:** a legacy grant with no pair stays matched by label until I8d (open question 15) | I8d |
| 9 | `enforce_auth` off while B active | built (`auth_multi_org.rs:99`, `:271`) | — |
| 10 | Suspend B, act as B and A | built: `org_suspend` / `org_reactivate` (M7), refusal `organization_suspended` with owner and auditor reads (M2c), A unaffected (`org_suspension.rs`; also `agents_tenant.rs:930`, `nodes_tenant.rs:772`) | M7 |
| 11 | Rename `agent-1` in A | **not-built**: no rename | I10 |
| 12 | Restore the pre-migration backup | partial: backup and restore exist (`backup.rs:1007`, `:1437`); the drill is **not-built** | I3, I12 |
| 13 | Person `builder-1` in B; agent and person `builder-1` in A | partial: schema built by M1 (`people.rs`, `people_schema.rs`); authentication built by M2a: the bootstrap creates users, login and switching choose a membership by user id, every request re-validates it, and a person `builder-1` in B never authenticates or resolves as A's agent or person `builder-1` (`humans.rs`, `login.rs`). Authority still reads `is_human` at 37 sites until M2b, and only a hub owner's session (by user id) acts as human there; any other person acts as `member`; membership administration is M3 | M2b, M3 |
| 14 | Delegate to `agent-1` registered only in B | built for distinct labels (`delegation_tenant.rs`, owner decision (c)) and with `agent-1` registered in both (`two_org_matrix.rs`) | I9 (re-run) |
| 15 | A's agent token acting as `agent-1` in B | built: a token acts in its own organization as its own agent, whoever holds the label elsewhere (`org_tokens.rs`; `identity_two_org.rs`, `rows_1_3_15_and_17_*`) | I7a, I9 |
| 16 | GitHub webhook to B's path with A's secret | built (`github_webhook.rs:107`, `github/org_automation_tests.rs:1055`) | — |
| 17 | Hub recovery by label, then by id | built: the label is refused `ambiguous_target`, and `(org_id, id)` succeeds with ids and changed flags only (`agents_tenant.rs`, `nodes_tenant.rs`, `two_org_matrix.rs`). Hub-owner-only authority is not built (I9, *Not in this slice*) | I9 |
| 18 | Rename then reuse; ledger attribution | partial: ledger attribution built (`principal_names.rs`: legacy events resolve by name at their time, stamped events by id, through a rename by SQL and a reuse of the label); the rename itself **not-built** | I7e, I10 |
| 19 | MCP stdio / local `ua` tool call while B active | **not-built**: `Caller::local` has no second-organization check (`mcp.rs:41`) | I11 |
| 20 | Unreadable policy, call in B and `'default'` | partial: `policy_unavailable` built and tested for `'default'` (`policy.rs` tests); no two-organization test | I11 (test only) |
| 21 | Missing policy file, call in B and `'default'` | **not-built**: no organization-aware missing-file refusal in the registry gate | I11 |
| 22 | Rename person `builder-1`, reuse the name | **not-built**: the ledger side is built for agents (I7e); a person has no id or timeline until M1, so a person's events read `not_recorded` | M3, I7e |
| 23 | Update `org_id` in SQL | built for `org_id` (`*_org_immutable` triggers; `code_tenant.rs`, `agents_tenant.rs`); id columns' triggers come with I4 and I5 | I4, I5 |

Beyond §10, each slice adds the same-label negatives its card names: a node
refusal never states that the name exists elsewhere (§10 rows 2 and 5 with the
same name in both organizations); a person name in B never resolves for A's
agent; a removed membership's session is refused on its next request with the
same answer as a missing session.

## 5. Gate 4: migration rehearsal and rollback fence

`#2790` is complete only when this has passed at the exact head that lands
(§9, "Rehearsal is the gate"). A lighter run (steps 2–6) precedes every
**[schema]** slice; the full run (all steps) is I12.

1. **Freeze.** On the hub host, `ua backup <path>` of the serving store. Record
   the build `B0` it runs, the migration-manifest fingerprint and the ledger
   head. This backup is the pre-phase backup for the deploy.
2. **Copy.** `ua org rehearsal-create --from <backup> --to <dir>`. The marker
   makes the copy unservable; the command refuses a served target.
3. **Preflight.** `ua org identity-preflight --db <dir>`. A collision, a
   non-conforming name, or a `dangling` or `ambiguous` reference is resolved by
   the operator on the source store and the run restarts at step 1. Nothing is
   auto-repaired. Only `no_membership_yet` references (counted apart as
   `person_identity` and `operator_seat`) and `forget_reuse` candidates may
   remain, and only under the I3 budget's conditions:
   - separate counters per class, never one summed number;
   - a `forget_reuse` row carries `from_at = NULL` (the `principal_names`
     column) with an explicit `unknown` marker (I6's backfill), never a
     fabricated start;
   - a `forget_reuse` row names its ledger forget event, or it counts as
     `dangling`;
   - `no_membership_yet` reaches 0 once I5 and I7 land.

   I4 reports each class as `blocking` or `allowed_remaining`, as a check a
   reviewer can point at.
4. **Migrate.** The candidate build at head `H` runs
   `ua org rehearsal-check --db <dir>`, which applies the pending parts and
   asserts: every principal has an id; an id column is `NULL` only where
   `identity_backfill_unresolved` counts it; every principal has one open
   `principal_names` interval; per-table row counts and per-table `org_id`
   distributions are unchanged; rebuilt tables keep their rowids and their
   trigger and view sets, and pass `PRAGMA foreign_key_check`; `quick_check`
   passes; the ledger verifies end to end. It records each part's duration.
5. **Fence.** `B0` runs `ua org rehearsal-check --fence-only` against the
   migrated copy and must report the fence refusing it (a non-serve open, so
   the rehearsal marker cannot be the reason):
   the unknown-part fence (`ua-store/src/schema.rs:208`) refuses a database
   recording parts `B0` does not know. (`ua serve` refuses the copy on its
   marker first, so a serve refusal proves nothing about the fence.) If a
   slice changes the ledger hash form, the
   `hash_v` fence (`ua-store/src/ledger.rs:43`–`:101`) must also refuse `B0`'s
   appends.
6. **Restore drill.** The step-1 backup is restored into a fresh home and `B0`
   starts on it: `ua doctor` passes and the ledger verifies (§10 row 12).
7. **Matrix.** `rehearsal-check --matrix` adds organization B (permitted only
   on a marked store) and runs, through `Registry::call`, every §10 row built
   at `H`, on top of the populated data. A row not built at `H` is reported
   `not-built`, never `pass`. It is the second use of the one audited bypass of
   the marker refusal, so the slice that builds it is reviewed against these
   bounds:
   - it runs with a configuration that carries no environment secrets: no
     `UA_MANAGED_SECRET_KEY`, and no provider, Zulip or GitHub credentials
     (§10 rows 6 and 16 reach the secret and webhook paths);
   - outbound network is denied;
   - the calls are a fixed list defined in code, never calls the operator
     supplies;
   - it never mints an agent token or a login link.

   The hub it calls through comes from a named, audited constructor added
   with it. `Hub::new(cfg, db)` is public and does not check the marker, so
   `Hub::new(cfg, open_db(..))` would bypass the refusal silently; the matrix
   must not be built that way.
8. **Evidence.** A counts-only report (no names, labels, paths or row
   contents) naming `H`, `B0`, every part's name and checksum, durations,
   counts and each check's result, attached to the hub card as evidence, so
   it can be read after the fact rather than only in a terminal transcript
   (architecture read, condition 2). It is not committed: it is derived from
   a real store. CI green on `H` plus a
   report naming `H` is the exact-head evidence; a new commit voids both.
9. **Deploy and rollback.** The deploy takes a fresh pre-phase backup. If the
   upgraded hub misbehaves: stop it, restore that backup, run `B0`, and
   forward-fix. There is no down-migration.

## 6. Open questions for the architecture owner

The architecture read of this PR (verdict: ready to build) ruled on questions
5, 6, 8 and 11; the rulings are recorded under each. The others stand as
recommended until ruled on. The read authorizes no schema slice: the
serialization rule behind #171 stands.

1. **Legacy labels outside §3.** `agents.rs:438` and `delegation.rs:108`
   accept `.`, `:`, `@`, a leading digit and 128 characters. *Recommended:*
   keep existing rows (they resolve and can be renamed), refuse new ones
   everywhere, report the count in preflight and `system_doctor`; never
   rewrite a stored label.
2. **Node-name charset.** §3 states the label charset; nodes use
   `[A-Za-z0-9._-]{1,128}` (`nodes.rs:157`). *Recommended:* keep the node rule
   (ASCII, so `NOCASE` is sound) and state it in §3.
3. **`users.label`.** *People* still shows a hub-wide `users.label` as
   compatibility, but no `users` table exists yet. *Recommended:* build
   `users` without a name, so the compatibility key is never created and never
   needs removing; acceptance 17's cross-type refusal is then never built.
4. **Attribution columns.** *Recommended:* no id columns in gate 1 for the 66
   columns of §1.3; they are the recorded name, resolved by time through
   `principal_names`, and the I2 ratchet forbids using them as keys. The
   alternative, an `_id` twin for each, roughly doubles slice I5.
5. **Ledger actor.** *Recommended:* `actor: {org_id, kind, id}` in the event
   payload, which `entry_hash` already covers, with no new `hash_v`. New
   columns and `hash_v = 3` would add a second fence, but change the hash form
   #171's verifier reads.
   **Ruling: agreed**, with two conditions. The reader fails closed on an
   unknown `kind`: it resolves to `unknown` and never falls back to a label.
   I7e resolves a legacy label through `principal_names` at the event's own
   `at`, so a rename after the event never changes who the event is
   attributed to, and `crates/ua-store/tests/it/principal_names.rs` tests exactly
   that.
6. **Reason code.** The code says `organization_suspended`, beside
   `unknown_organization`; the contract says `org_suspended`. *Recommended:*
   amend the contract text to `organization_suspended`, a documentation fix,
   rather than change a shipped, client-visible code.
   **Ruling: agreed.** `organization.md` §4, §7 and §10 row 10 are amended in
   the same PR as M7's code, and the matrix (section 4) uses the one spelling
   `organization_suspended`, so row 10 does not read as unbuilt once M7
   lands.
7. **Initial roles.** `#2791` names owner, admin, member and auditor; §5 also
   has `team_lead`. *Recommended:* the `role` `CHECK` holds all five (no
   rebuild later); `team_lead` is refused until M4's flat teams exist, and
   then means a `team_members` lead row.
8. **Managed-token lifetime.** None today. *Recommended:* 90 days by default,
   365 at most, for newly issued tokens; existing tokens untouched and counted.
   **Ruling: agreed, for newly issued tokens only.** Existing tokens are
   untouched; `system_doctor`'s count of non-expiring tokens is visible
   **before** the default flips; there is no bulk expiry (expiring the fleet's
   tokens is a separate card and decision). Static configuration tokens, OAuth
   and UI sessions stay as tabulated in section 2.
9. **CLI `--org`.** *Resolution* offers `--org <slug>` for local callers; §7
   says a local caller never names another organization. *Recommended:* §7
   holds; remove `--org` from the *Resolution* table.
10. **Rename surface.** *Recommended:* `coordination_manage` actions
    `agent_rename` and `node_rename`, not new top-level tools, keeping the
    tool surface the Python hub defines.
11. **Registry keying (`#2794`).** I5d and I8d are the schema half of
    `#2794`. *Recommended:* one PR serves both cards; whichever claim is
    active implements it, and the other card references it.
    **Ruling: agreed.** I5d added the pairs and kept the `(org_id, label)`
    keys; I8d rebuilds them.
12. **Suspending `'default'`.** `require_caller_org` skips `'default'`
    (`registry.rs:773`). *Recommended:* `'default'` cannot be suspended
    (`org_suspend` refuses it); recovery of the hub itself is a restore.
13. **Rehearsal marker.** §5 names `meta.rehearsal`; there is no `meta` table.
    *Recommended:* the `ledger_meta` key `rehearsal` (`ua-store/src/ledger.rs:142`),
    which needs no schema part.
14. **A person-held label in an authority table (I5d).** The `principal`
    resolver binds by label, and a verified person who heartbeats has an
    `agents` row, so a person's authority would be recorded against an agent
    principal. *Recommended:* the writer passes the kind (the caller's kind is
    already verified), and the trigger only checks that the pair agrees. A
    marker column on `agents` is the alternative. Decide before I5d.
    **Ruled (I5b, I5c), applied in I5d:** writer-passed pairs. Two notes for
    I7a. The registry's `label` pairs name a grant's subject, not the
    caller, so their kind comes from a verified source other than the
    caller's credential (*As built for I5d*). And the agreement check
    accepts `('node', id)` whenever the label names a node in the
    organization, even if the same string also names an agent (hub #2850
    item 3): a writer must pass the kind it verified, and the check cannot
    tell which one it meant.
    **Ruled for the registry (I5d review, S1):** until M1, I5d carries agent
    references only. Its pairs use `principal_agent`, which refuses
    `('node', id)` and `('user', id)`; the pair shape is kept for I8d's
    `(org_id, principal_kind, principal_id)` keys. Other `principal`
    references are unchanged. M1 (`identity.v1.people`) lets the role
    grants' pairs also name a member; seats and service identities stay
    agent-only.
15. **References written before their principal (I6, I7a, I8).** A token or
    grant issued before its agent's row exists keeps a `NULL` id (I5a, *As
    built*). *Recommended:* I6 adds a propagation trigger on principal-id
    birth, scoped by a per-table rowid watermark I6 records, so no legacy row
    of a forgotten-and-reused label binds to the new holder. The
    alternatives are a re-runnable backfill or a label fallback in I7a.
    Decide before I6.
    **Ruled (option (a)), built in I6:** a propagation trigger, not a
    re-runnable backfill as the only mechanism, and no label fallback in
    I7a. It fires when an `agents` or `nodes` row is given its id, and fills
    only referencing rows whose id is `NULL` and whose label resolves to that
    principal in the same organization. Both scopes are required: the
    per-table rowid watermark I6 records (only rows written after it
    propagate), and resolution through the open `principal_names` interval
    only, skipping a label whose history holds a closed interval at or
    before the row's own write time. Where a table records no write time,
    the watermark is the whole guard for earlier rows and I4's preflight
    listing makes it safe (*As built for I6*, per table). Writer-passed
    pairs are never filled by propagation or backfill.
