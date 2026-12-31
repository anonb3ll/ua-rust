//! Tools and the governed call path.
//!
//! [`Registry::call`] is the single chokepoint every adapter (MCP, HTTP, CLI,
//! UI) goes through. In order it:
//!
//! 1. finds the tool, refuses a caller whose organization `orgs` does not
//!    hold or holds as suspended (one primary-key read, skipped for the
//!    default organization; nothing runs and nothing is written, not even a
//!    `tool_calls` row or a decision event), refuses any call outside the
//!    narrow grant of a
//!    hub-internal identity that holds one (the GitHub connector's
//!    `hub-github`: see [`families::github`]), and holds a session-credential
//!    request to its grant ([`grant`]),
//!    Then, only where organization limits are on ([`org_limits`]), takes the
//!    call's slot or refuses it with nothing written,
//! 2. checks the caller's profile exposes it (and the `action`, for
//!    consolidated `*_manage` tools); a policy-file profile overlay may lower
//!    an agent's profile first. A call of a tool that dispatches on an
//!    `action` is resolved through [`routes`]: when the action runs a
//!    standalone tool's handler, steps 2 to 5 also apply under that tool's
//!    name (or under `tool:action` when it has none),
//! 3. evaluates the policy file ([`policy`]): deny, rate limit, or
//!    require_approval, failing closed when the file cannot be loaded,
//! 4. for always-gated (prod) tools, refuses anonymous network callers and
//!    revoked or unscoped agents before any approval pass is looked at,
//!    then runs the tool's own pre-gate, if it has one: a refusal decided on
//!    the caller alone (`crew_intervene` outside the default organization),
//!    which parks no approval and is recorded as the call's failure,
//! 5. evaluates the approval gate: a matching one-time approval is consumed,
//!    a denial is returned, otherwise a pending approval is parked,
//! 6. validates and deserializes the arguments (unknown fields are refused),
//! 7. runs the tool.
//!
//! Refusals are written to the ledger as `agent.gateway.decision` events,
//! except an unknown or suspended organization's (step 1), which writes
//! nothing.

pub(crate) mod admission;
pub mod approvals;
pub mod attempt_binding;
pub mod ci;
pub mod config_revisions;
pub mod connect_probe;
pub mod families;
pub mod grant;
pub mod harness_sandbox;
pub mod hub;
pub mod org_limits;
pub(crate) mod org_limits_file;
pub mod people;
pub mod policy;
pub mod policy_binding;
pub mod registry;
mod retired;
pub mod routes;
pub mod sessions;
pub mod telemetry;

pub use hub::Hub;
pub use registry::{ApprovalRequest, HandlerGate, Registry, Spend, ToolCtx, ToolDef, tool};

use ua_store::{Part, SchemaPart};

/// Every schema part, in application order. Retired parts are among them, in
/// their original position, and apply only to a database that already has them
/// ([`Part::retired_with`]).
pub fn schema_parts() -> Vec<Part> {
    let mut parts: Vec<SchemaPart> = vec![
        ua_store::ledger::SCHEMA,
        approvals::SCHEMA,
        approvals::SCHEMA_V2,
        sessions::SCHEMA,
        sessions::TOKENS_SCHEMA,
    ];
    parts.push(ua_store::ledger::META_SCHEMA);
    let mut parts = ua_store::schema::parts(&parts);
    // `orgs`, the default organization and the ledger's organization columns.
    parts.push(ua_store::org::STORE_PART.into());
    parts.extend(families::schema_parts().into_iter().map(Part::from));
    // Retired: only a database that already has it (`retired`).
    parts.push(retired::zulip_schema());
    // The generated triggers of the registry tables (their org_id already exists).
    parts.push(families::org::TENANT_PART.into());
    // The organization column and triggers of the code family's table.
    parts.push(families::code::TENANT_PART.into());
    parts.push(families::graph::TENANT_KEYS.into());
    parts.push(families::graph::TENANT_PART.into());
    // The organization key rebuild and triggers of the web search cache table.
    parts.push(families::web::TENANT_KEYS.into());
    parts.push(families::web::TENANT_PART.into());
    // The organization key rebuild and triggers of the skill registry tables.
    parts.push(families::skill_registry::TENANT_KEYS.into());
    parts.push(families::skill_registry::TENANT_PART.into());
    // The organization key rebuild and triggers of the project repository bindings table.
    parts.push(families::governance::PROJECT_BINDINGS_TENANT_KEYS.into());
    parts.push(families::governance::PROJECT_BINDINGS_TENANT_PART.into());
    // The organization column and triggers of the notification tables (no
    // key rebuild: no key beyond an AUTOINCREMENT id), then the retired Zulip
    // table's, on a database that has it.
    parts.push(families::notify::TENANT_PART.into());
    parts.push(families::notify::ORG_INDEXES.into());
    parts.push(retired::zulip_tenant_part());
    // The organization key rebuild and triggers of the harness config tables.
    parts.push(families::harness_config::TENANT_KEYS.into());
    parts.push(families::harness_config::TENANT_PART.into());
    // The organization column, triggers, indexes and same-organization rules
    // of the routine and workflow-run tables (no key rebuild: their keys are
    // AUTOINCREMENT ids and hub-generated run ids).
    parts.push(families::routines::TENANT_PART.into());
    parts.push(families::routines::ORG_SCHEMA.into());
    parts.push(families::workflows::TENANT_PART.into());
    parts.push(families::workflows::ORG_SCHEMA.into());
    // The organization column and triggers of the plans tables (no key
    // rebuild: a plan id is hub-generated, and the step and checkpoint keys
    // hang off it), then the organization-led index and same-organization
    // parent triggers.
    parts.push(families::plans::TENANT_PART.into());
    parts.push(families::plans::ORG_SCOPE.into());
    // The organization column and triggers of the autonomous-cycle tables
    // (no key rebuild: a cycle id is hub-generated, and the transition and
    // usage keys are led by it), then the organization-led index and
    // same-organization parent triggers.
    parts.push(families::cycles::TENANT_PART.into());
    parts.push(families::cycles::ORG_SCOPE.into());
    // The organization column and triggers of the approval queue (no key
    // rebuild: its only key is an AUTOINCREMENT id), then its
    // organization-led indexes.
    parts.push(approvals::TENANT_PART.into());
    parts.push(approvals::ORG_INDEXES.into());
    parts.push(config_revisions::SCHEMA.into());
    // The inbound-delivery table (`ua-ingress`), then the copy of the GitHub
    // family's delivery rows into it. Both need `organization.v1.store` and
    // the GitHub parts above.
    parts.extend(ua_ingress::inbound::schema_parts());
    parts.push(families::github::INBOUND_COPY.into());
    // The poller's per-organization state, its rows copied from the
    // hub-wide table, then its organization triggers.
    parts.push(families::github::POLL_REPOS_SCHEMA.into());
    parts.push(families::github::POLL_REPOS_TENANT_PART.into());
    // Then the Slack family's replay keys and delivery ids.
    parts.push(families::slack::INBOUND_COPY.into());
    // Deliverables and their revisions (`ua-deliverables`), born
    // tenant-scoped: they need `organization.v1.store`.
    parts.extend(families::deliverables::schema_parts());
    // The organization column and triggers of the core task tables (no key
    // rebuild: task ids stay hub-global AUTOINCREMENT ids and every child key
    // is led by one), the organization-led indexes and same-organization
    // reference triggers, then the rule, on each family already converted,
    // that its `task_id` points inside its own organization.
    parts.push(families::tasks::TENANT_PART.into());
    parts.push(families::tasks::ORG_SCOPE.into());
    parts.push(families::routines::TASK_ORG_SCHEMA.into());
    parts.push(families::workflows::TASK_ORG_SCHEMA.into());
    parts.push(families::cycles::TASK_ORG_SCHEMA.into());
    parts.push(families::deliverables::TASK_ORG_SCHEMA.into());
    // The task workflow record, its checks and review notices, then the task
    // holds and their members: `org_id` (no key rebuild: every key is led by
    // a hub-global task or hold id), each existing row moved to its task's
    // organization, organization-led indexes and same-organization triggers.
    parts.push(families::continuity::TENANT_PART.into());
    parts.push(families::continuity::ORG_SCOPE.into());
    parts.push(families::governance::HOLDS_TENANT_PART.into());
    parts.push(families::governance::HOLDS_ORG_SCOPE.into());
    // The organization column and triggers of `delegations` (no key rebuild:
    // its only key is an AUTOINCREMENT id), then each delegation moved to its
    // task's organization, the organization-led indexes and the rule that a
    // delegation's task is in its own organization.
    parts.push(families::delegation::TENANT_PART.into());
    parts.push(families::delegation::ORG_SCOPE.into());
    // The organization column and triggers of the goal and work-proposal
    // tables (no key rebuild: a goal id is an AUTOINCREMENT id, a proposal id
    // is hub-generated, and the link and item keys are led by a task or
    // proposal id), then each link moved to its task's organization and each
    // item to its proposal's, the organization-led indexes and the
    // same-organization triggers.
    parts.push(families::tasks::GOALS_TENANT_PART.into());
    parts.push(families::tasks::GOALS_ORG_SCOPE.into());
    parts.push(families::governance::PROPOSALS_TENANT_PART.into());
    parts.push(families::governance::PROPOSALS_ORG_SCOPE.into());
    // The organization key rebuild and triggers of the managed-secret store
    // (a secret is keyed by its organization and name), which holds another
    // organization's GitHub credentials.
    parts.push(families::managed_secrets::TENANT_KEYS.into());
    parts.push(families::managed_secrets::TENANT_PART.into());
    // The organization column and triggers of `policy_authorizations` (no
    // key rebuild: its only key is an AUTOINCREMENT id), then each
    // authorization moved to its task's organization, the organization-led
    // indexes and the rule that an authorization's task is in its own
    // organization.
    parts.push(families::github::POLICY_AUTH_TENANT_PART.into());
    parts.push(families::github::POLICY_AUTH_ORG_SCOPE.into());
    // The organization column and triggers of the per-call telemetry (no key
    // rebuild: its only key is an AUTOINCREMENT id; every existing row is the
    // default organization's), then its organization-led indexes.
    parts.push(families::core_schema::TOOL_CALLS_TENANT_PART.into());
    parts.push(families::core_schema::TOOL_CALLS_ORG_SCOPE.into());
    parts.push(registry::TOOL_CALLS_USER.into());
    // The organization column and triggers of the memory tables (no key
    // rebuild: a note id is hub-generated and the version and vector keys are
    // led by it), then the version-capture trigger that names its note's
    // organization, the same-organization triggers and the org-led indexes.
    parts.push(families::memory::TENANT_PART.into());
    parts.push(families::memory::ORG_SCOPE.into());
    // The organization column and triggers of the mailbox tables and the
    // relay's drafts (no key rebuild: message ids and event ulids are
    // hub-minted, receipts are keyed by them, and drafts by an
    // AUTOINCREMENT id; every existing row is the default organization's),
    // then the organization-led indexes, another organization's message
    // payload column, and the rules that a receipt, a reply and a draft's
    // approval stay in their own organization. After the approvals parts.
    parts.push(families::messaging::TENANT_PART.into());
    parts.push(families::messaging::ORG_SCOPE.into());
    parts.push(families::relay::TENANT_PART.into());
    parts.push(families::relay::ORG_SCOPE.into());
    // The organization column and triggers of the dispatch runs and their
    // receipts (no key rebuild: a run id is hub-generated, a receipt's key an
    // AUTOINCREMENT id), then the organization-led indexes and the rule that
    // a run's task, and a receipt's run, is in its own organization. Then the
    // node work queue's launch keys rebuilt per organization, the
    // organization column and triggers of the node tables, and their
    // organization-led indexes and same-organization reference triggers.
    // Every existing row lands in the default organization.
    parts.push(families::node_queue::DISPATCH_TENANT_PART.into());
    parts.push(families::node_queue::DISPATCH_ORG_SCOPE.into());
    parts.push(families::node_queue::TENANT_KEYS.into());
    parts.push(families::node_queue::TENANT_PART.into());
    parts.push(families::node_queue::ORG_SCOPE.into());
    // The idempotency receipts rebuilt with the organization in their key
    // (`(org_id, key)`), each existing row placed by its interim
    // organization prefix or else in the default organization, then their
    // organization triggers. Before the agents parts: the rebuild reads
    // `orgs`, and no other part reads this table.
    parts.push(families::idempotency::TENANT_KEYS.into());
    parts.push(families::idempotency::TENANT_PART.into());
    // The organization column and triggers of the nine agent and session
    // tables (no key rebuild here: `identity.v2.agents.rebuild` does that, and
    // every other key is hub-generated or led by a label or a session id),
    // then the organization-led indexes and the rules that a session, token,
    // lifecycle row, profile binding, session credential, handoff note and
    // wake row stay in their agent's, session's, node's and item's
    // organization. Every existing row lands in the default organization.
    // After the node parts: the triggers read `nodes` and `node_dispatch`.
    parts.push(families::agents::TENANT_PART.into());
    parts.push(families::agents::ORG_SCOPE.into());
    // The kind of a session credential (`node`, or `dispatch` for the run
    // credential a local dispatch launch mints) and a dispatch credential's
    // run fence, with the shape triggers that keep each kind to its own
    // binding. After the agents parts: its index leads with
    // `session_credentials.org_id`, and a trigger reads `dispatch_runs.org_id`.
    parts.push(families::node_queue::credentials::KIND_PART.into());
    // The evidence key store and checkpoint table. Public keys only; the hub
    // never holds a private key (docs/evidence-export.md, S2). Self-contained
    // beyond its own `evidence_key` foreign key.
    parts.push(ua_store::evidence::KEY_STORE_PART.into());
    // Org-scoped Git skill source allowlist (born tenant-scoped; D2a) and
    // staged import source_id binding (D2b).
    parts.push(families::skill_sources::SCHEMA.into());
    parts.push(families::skill_sources::TENANT_PART.into());
    parts.push(families::skill_registry::SOURCE_ID_SCHEMA.into());
    // Shared tenant-scoped graph store (`ua-graph`, born tenant-scoped; C1).
    parts.extend(families::graph_store::schema_parts());
    // Permanent per-org skill version yanks (`skill_version_yanks`, born
    // tenant-scoped; D2c).
    parts.push(families::skill_registry::YANKS_SCHEMA.into());
    parts.push(families::skill_registry::YANKS_TENANT_PART.into());
    // Per-class column invariants and org-existence trigger on
    // `evidence_checkpoint` (additive; `evidence_key_store.v1` is frozen).
    parts.push(ua_store::evidence::CHECKPOINT_CHECKS_PART.into());
    // C2a: migrate default-org `task_dependencies` into `graph_edges(kind='depends_on')`
    // and freeze `task_dependencies` read-only.
    parts.push(families::tasks::DEPENDS_ON_GRAPH_PART.into());
    // The default organization's task goal links copied onto `serves_goal`
    // graph edges, and the old table frozen for that organization (C2b).
    // After the goal parts and the graph parts.
    parts.push(families::tasks::SERVES_GOAL_GRAPH.into());
    // Overlapping chunk vectors for long memory notes (`memory_chunks`, born
    // tenant-scoped) plus parent-org fences and generated org triggers.
    parts.push(families::memory::CHUNKS_SCHEMA.into());
    parts.push(families::memory::CHUNKS_TENANT_PART.into());
    // The append-only export snapshot frozen per checkpoint (withheld counts
    // and org ordinals), so a re-export after deletes stays byte-identical
    // (docs/evidence-export.md, Determinism). After the checkpoint parts.
    parts.push(ua_store::evidence_bundle::EXPORT_SNAPSHOT_PART.into());
    // REPLACE-proof key store and checkpoint table (docs/evidence-export.md, S2).
    parts.push(ua_store::evidence::NO_REPLACE_PART.into());
    // Insert guards on the snapshot table (key, rowid, checkpoint exists) and
    // the rowid guard on the key store and checkpoint table.
    parts.push(ua_store::evidence_bundle::EXPORT_SNAPSHOT_GUARDS_PART.into());
    parts.push(ua_store::evidence::NO_ROWID_REPLACE_PART.into());
    // Rowid guards on UPDATE (`UPDATE OR REPLACE ... SET rowid`).
    parts.push(ua_store::evidence_bundle::EXPORT_SNAPSHOT_ROWID_UPDATE_PART.into());
    parts.push(ua_store::evidence::NO_ROWID_UPDATE_PART.into());
    // Principal ids and the name timeline (`docs/identity-migration.md`,
    // slice I4): `principal_names`, then `agents.agent_id`, `nodes.node_id`,
    // their immutability and timeline triggers and the org-local
    // case-insensitive name keys. After the agent and node organization
    // parts; the procedure refuses while a same-organization case collision
    // exists. Keep these after every part registered before them on main
    // (a schema slice is rehearsed on top of the one before it).
    parts.push(ua_store::principals::STORE_PART.into());
    parts.push(ua_store::principals::PRINCIPALS_PART.into());
    // Reference ids of the credentials and sessions family
    // (`docs/identity-migration.md`, slice I5a): the id beside each label a
    // token, session, credential, note, wake row, lifecycle row, profile
    // binding or OAuth row names, filled by trigger in the writing statement
    // from the label in the row's own organization, plus `oauth_grants.org_id`.
    // After the principal ids it resolves to.
    parts.push(ua_store::principal_refs::CREDENTIALS_PART.into());
    // Reference ids of the work family (slice I5b): node owners and the node
    // queue, dispatch runs and receipts, task claims and runs, hold members,
    // delegations, approvals (as `(kind, id)` pairs), harness configuration,
    // routine, workflow-run and plan-step owners and skill assignments. Then
    // the tables other crates own, each that crate's part: the note author,
    // a release's requester and approver (writer-passed, like an approval's
    // pairs), and the organization's memory consolidator. After the
    // credentials part, in this order.
    parts.push(ua_store::principal_refs::WORK_PART.into());
    parts.push(ua_memory::IDENTITY_PART.into());
    parts.push(ua_deliverables::IDENTITY_PART.into());
    parts.push(ua_store::principal_refs::ORGS_PART.into());
    // Reference ids of the messaging family (slice I5c): a message's
    // recipient (label-resolved: the caller chose it) and, as writer-passed
    // `(kind, id)` pairs, everyone who acts: senders, relay requesters,
    // notification agents and vault ingest marks. `vault_ingest_ledger` gains
    // `org_id` here, and so do the retired Zulip tables' references on a
    // database that has those tables.
    parts.push(ua_store::principal_refs::MESSAGING_PART.into());
    // Reference ids of the organization registry (slice I5d): the principal
    // a role grant, seat or service identity names and the actor who added
    // a role grant, each a writer-passed `(kind, id)` pair (an authority
    // input a person can hold). After the messaging part.
    parts.push(ua_store::principal_refs::REGISTRY_PART.into());
    // The identity backfill and principal-birth propagation (slice I6):
    // mints every missing principal id, opens each principal's name
    // interval, fills every label-resolved reference id in the row's own
    // organization (writer-passed pairs never), counts what it cannot
    // resolve, and adds the propagation triggers scoped by the per-table
    // watermark it records. Standalone (it commits its own transaction),
    // after every reference part.
    parts.push(ua_store::principal_backfill::BACKFILL_PART.into());
    // The `INSERT OR REPLACE` guard on every tenant table (`organization.v1`):
    // a replace resolves a key conflict by deleting and re-inserting, so the
    // generated `_org_immutable` trigger never runs and the row can move to
    // another organization. Installed here, after every tenant part released
    // before it, because it discovers the tenant tables from the triggers those
    // parts create; their checksums cover the table list, so they cannot be
    // edited. `tenant_sql` installs the guard on tables converted from now on,
    // and a part that writes `_org_immutable` by hand must write the guard too.
    parts.push(ua_store::org::NO_MOVE_PART.into());
    // The `UPDATE OR REPLACE` guard on every tenant table: an update that takes
    // another organization's key (primary key, rowid or a UNIQUE index value)
    // deletes that row by conflict resolution, which neither `_org_immutable`
    // nor the insert guard sees. A new part because `tenant_no_move` is
    // released; it finds the tenant tables the same way and runs last.
    // `tenant_sql` installs this guard on tables converted from now on too.
    parts.push(ua_store::org::NO_MOVE_UPDATE_PART.into());
    // People (`docs/identity-migration.md`, slice M1): `users`,
    // `org_memberships` (with its name timeline in `principal_names`) and
    // `org_bootstrap`, then the membership's generated tenant triggers (the
    // no-move guards from `tenant_sql`, since the sweep above has run);
    // `ui_sessions` gets its organization; the Control Center credential
    // tables get `user_id`; and the I5 pair checks a person can be named by
    // also accept a member of the row's organization. Schema only: nothing
    // writes a user or a membership until M2 and M3. After the backfill (I6)
    // and the guard sweep, in this order.
    parts.extend(families::org::people_parts());
    parts.push(families::tokens::UI_SESSIONS_TENANT_PART.into());
    parts.push(families::tokens::UI_AUTH_USERS_PART.into());
    parts.push(ua_store::principal_refs::PEOPLE_PART.into());
    parts.push(families::tokens::OAUTH_GRANT_APPROVER_PART.into());
    // Scoped recall (`docs/memory.md`, task #2847): a note's visibility and
    // owner columns, then the parity backfill, which resolves a note's
    // author against `org_memberships` and keys an agent owner by
    // `memory.author_id`. After the people parts and `identity.v1.memory`.
    parts.push(families::memory::SCOPE_PART.into());
    parts.push(families::memory::SCOPE_BACKFILL_PART.into());
    // Refresh the `BEFORE INSERT` no-move guards so partial UNIQUE indexes
    // require `NEW.*` to satisfy the index predicate as well as the existing
    // row (task #2949), preventing false `org_id cannot change` aborts on
    // cross-org inserts outside the partial index.
    parts.push(ua_store::org::NO_MOVE_PARTIAL_PREDICATE_PART.into());
    // Principal-id columns (`*_by_kind`, `*_by_id`) on `mcp_servers` (task
    // #2974): after `identity.v1.principals` and `organization.v2.people` so
    // the backfill and agreement triggers can resolve agents, nodes, and users.
    parts.push(families::mcp::SCHEMA_V2_PRINCIPAL_IDS.into());
    // Off-box ledger range anchor log (`ledger_anchors`) and health state
    // (`ledger_anchor_state`, task #2979 / #2899 item 1). Hub-scoped
    // bookkeeping tables alongside `ledger_meta`.
    parts.push(ua_store::ledger_anchor::SCHEMA.into());
    // Persistent per-org and hub-global dispatch kill switch (`dispatch_halts`,
    // task #2977). Hub-scoped control table with nullable `org_id` (`NULL` for
    // global `*`, verified `orgs(id)` for per-org).
    parts.push(ua_store::dispatch_halt::DISPATCH_HALT_PART.into());
    // The partial expression index in `task_list`'s default queue order
    // (`idx_tasks_org_queue`). Index only: it needs `tasks.org_id`
    // (`organization.v1.tools.tasks`) and `tasks.parked_at` (continuity).
    parts.push(families::tasks::QUEUE_ORDER.into());
    // One row per `memory_feedback` call (`memory_feedback_events`, born
    // tenant-scoped; `docs/memory.md` §6, task #3050), so `context_pack` can
    // tell a note a verified human confirmed. Then its generated organization
    // triggers and no-move guards (`tenant_sql`, since the guard sweep has
    // run). After the memory scope parts.
    parts.push(families::memory::FEEDBACK_SCHEMA.into());
    parts.push(families::memory::FEEDBACK_TENANT_PART.into());
    // Person/agent namespace separation (task #3016): quarantine ambiguous
    // legacy rows and record user ids on approvals, mailboxes, node items,
    // task holds, and work proposals. After `identity.v1.people`.
    parts.push(approvals::LEGACY_REQUESTER_SCHEMA.into());
    // `approvals.v5.notice_queued`: one mark per approval row, so a retried
    // parked call sends one notify-only notice and no more (task #2724).
    parts.push(approvals::NOTICE_SCHEMA.into());
    parts.push(families::messaging::MAILBOX_ADDRESS_SCHEMA.into());
    parts.push(families::node_queue::REQUESTER_SCHEMA.into());
    parts.push(families::governance::PRINCIPAL_IDS_SCHEMA.into());
    // Episodes (`memory.episodes.v1`, task #3054): the `episode_key` column
    // and its partial unique index, after the memory scope parts and the
    // #3016 tail parts.
    parts.push(families::memory::EPISODES_PART.into());
    // Links (`memory.links.v1`, task #3055): `memory_entities`,
    // `memory_links` with proposed contradictions, the accepted-relation
    // mirrors and backfill, and its tenant part.
    parts.push(families::memory::LINKS_PART.into());
    parts.push(families::memory::LINKS_TENANT_PART.into());
    // Output handles (`tool_outputs`, task #3071): `run_cmd` keeps a stream it
    // cut short for `tool_output_read`. Born tenant-scoped, then its generated
    // organization triggers and no-move guards.
    parts.push(families::workspace::outputs::SCHEMA.into());
    parts.push(families::workspace::outputs::TENANT_PART.into());
    // The cost ledger (`cost.v1`, `docs/cost-ledger.md` §4, task #3077):
    // `cost_events` and `budget_overrides`, born tenant-scoped, then their
    // generated organization triggers and no-move guards (`tenant_sql`, since
    // the guard sweep has run). After every part registered before them.
    parts.push(families::cost::SCHEMA.into());
    parts.push(families::cost::TENANT_PART.into());
    // Run-scoped dispatch halts (`dispatch.v6.run_halt`, `docs/cost-ledger.md`
    // §7.1, task #3079): tenant-scoped `dispatch_run_halts` table for stopping
    // one run without blocking sibling runs in the same organization, then its
    // generated organization triggers and no-move guards.
    parts.push(ua_store::dispatch_halt::DISPATCH_RUN_HALT_PART.into());
    parts.push(ua_store::dispatch_halt::DISPATCH_RUN_HALT_TENANT_PART.into());
    // Per-organization approver roles for approvals in a non-default
    // organization (`approval_roles`, task #3102). One additive column on
    // `orgs`, after every part that creates or alters the table.
    parts.push(ua_org::schema::ORG_APPROVAL_ROLES_PART.into());
    // Per-organization KG model extraction opt-in and confidence floor
    // (`kg_model_extraction`, `kg_accept_threshold`, task #3149, K7).
    parts.push(ua_org::schema::ORG_KG_EXTRACTION_PART.into());
    parts.push(families::memory::ENTITY_INDEX_PART.into());
    // Modeled vs learned knowledge tier (`memory.tier.v1`, task #3118).
    parts.push(families::memory::TIER_PART.into());
    // The knowledge layer (`docs/knowledge-graph.md`, K1): the one-time
    // rebuild of `graph_nodes` / `graph_edges` with the knowledge kinds and
    // columns (standalone, after every graph writer above), then the ontology
    // registry and its organization triggers.
    parts.extend(families::kg::schema_parts());
    // Qualified symbol index v2: additive post-M1 parts. Create the tenant
    // tables, add their triggers, then add/backfill the qualified-name column
    // on the existing symbol table.
    parts.push(families::code::V2_SCHEMA.into());
    parts.push(families::code::V2_TENANT_PART.into());
    parts.push(families::code::V2_QUALIFIED.into());
    // Mission Gist Board (`board.v1`, `docs/team-board-and-steering.md` §3,
    // task #3192): append-only tenant-scoped working-memory gists, then its
    // generated organization triggers and no-move guards.
    parts.push(families::board::SCHEMA.into());
    parts.push(families::board::TENANT_PART.into());
    // Atomic worker generation lineage (`sessions.v2.lineage`,
    // `docs/team-board-and-steering.md` §5, task #3194): additive
    // `parent_session_id` and `generation` columns plus org-parent triggers on
    // `agent_sessions`.
    parts.push(ua_store::sessions::LINEAGE_SCHEMA.into());
    // Release-to-handoff bindings and receipt grants (`handoff.bindings.v1`,
    // `docs/artifact-handoff.md`, task #3103), then their generated
    // organization triggers and no-move guards.
    parts.push(ua_store::handoff_bindings::SCHEMA.into());
    parts.push(ua_store::handoff_bindings::TENANT_PART.into());
    // How the merge that released a binding was observed (`git` or `forge`),
    // task #3221. Additive column.
    parts.push(ua_store::handoff_bindings::MERGE_EVIDENCE_SCHEMA.into());
    // Built-in nudge-only steering reactor (`organization.v2.steering`,
    // `steering.v1`, `organization.v1.steering`,
    // `docs/team-board-and-steering.md` §6, task #3195).
    parts.push(ua_org::schema::ORG_STEERING_PART.into());
    parts.push(ua_store::steering::SCHEMA.into());
    parts.push(ua_store::steering::TENANT_PART.into());
    // Workflow graph skips and state-changing step-attempt journal
    // (`workflows.v4.graph_and_attempts`, `organization.v1.workflows_v4`,
    // `docs/workflow-graph.md` §4 & §5c, C3c + G4 Slice 1, task #3224).
    parts.push(ua_store::workflows::V4_SCHEMA.into());
    parts.push(ua_store::workflows::V4_TENANT_PART.into());
    // Attested computations (`computation.v1`, `organization.v1.computation`,
    // `docs/attested-computations.md` §3, task #3158 Slice 1).
    parts.push(ua_store::computation::SCHEMA.into());
    parts.push(ua_store::computation::TENANT_PART.into());
    // Steering halt telemetry, org settings, and action audit log
    // (`organization.v3.steering_halt`, `dispatch.v7.output_activity`,
    // `steering.v2.actions`, `organization.v1.steering_actions`,
    // `docs/steering-halts.md` §5, task #3226 Slice 1).
    parts.push(ua_org::schema::ORG_STEERING_HALT_PART.into());
    parts.push(ua_store::steering::DISPATCH_OUTPUT_ACTIVITY_SCHEMA.into());
    parts.push(ua_store::steering::ACTIONS_SCHEMA.into());
    parts.push(ua_store::steering::ACTIONS_TENANT_PART.into());
    // Reusable approval passes (`organization.v4.approval_reusable_passes`,
    // `approvals.v6.reusable_passes`, `organization.v1.tools.approval_passes`,
    // `docs/approvals.md` §2.3, task #3185 Slice 1).
    parts.push(ua_org::schema::ORG_APPROVAL_REUSABLE_PASSES_PART.into());
    parts.push(ua_store::approvals::REUSABLE_PASSES_SCHEMA.into());
    parts.push(ua_store::approvals::REUSABLE_PASSES_TENANT_PART.into());
    // Org-governed declarative metric definitions (`metrics.v1`,
    // `organization.v1.metrics`, `docs/metrics.md` §8, task #3123 Slice 3).
    parts.push(ua_store::metrics_store::METRICS_SCHEMA.into());
    parts.push(ua_store::metrics_store::METRICS_TENANT_PART.into());
    // Client-asserted caller provenance on approvals
    // (`approvals.v7.caller_provenance`, `docs/approvals.md` §3, task #3186 Slice 1).
    parts.push(ua_store::approvals::CALLER_PROVENANCE_SCHEMA.into());
    // Org-scoped index on `handoff_bindings (org_id, message_id)`
    // (`handoff.bindings.v3.message_index`, task #3243).
    parts.push(ua_store::handoff_bindings::MESSAGE_INDEX_SCHEMA.into());
    // Tenant-scoped organization session profile definitions (`profiles.v1`,
    // `organization.v1.profiles`, `docs/profiles.md` §5, task #2743 Slice 2).
    parts.push(ua_store::profiles::SCHEMA.into());
    parts.push(ua_store::profiles::TENANT_PART.into());
    // All-organization C2a (`depends_on`) and C2b (`serves_goal`) graph cutover
    // (`tasks.v4.depends_on_graph_all_orgs`, `goals.v4.serves_goal_graph_all_orgs`,
    // `docs/graph.md`, task #2717 Slice S1).
    parts.push(families::tasks::DEPENDS_ON_GRAPH_ALL_ORGS_PART.into());
    parts.push(families::tasks::SERVES_GOAL_GRAPH_ALL_ORGS.into());
    // Call sites and import names of the code graph (`code.v3.calls`,
    // `docs/code-intelligence.md`), then their organization triggers.
    parts.push(families::code::V3_SCHEMA.into());
    parts.push(families::code::V3_TENANT_PART.into());
    // Org-scoped resolver index on `approvals(org_id, resolved_by, id)`
    // (`approvals.v8.resolver_index`, task #3297 item 2). Additive index only;
    // keeps `idx_approvals_org_status`.
    parts.push(ua_store::approvals::RESOLVER_INDEX_SCHEMA.into());
    // Code symbols and the tasks that changed them, in the graph store
    // (`graph.v5.code_symbols`, `docs/graph.md` "Code symbols", task #3286).
    parts.push(ua_store::kg::CODE_SYMBOLS.into());
    // Views and blobs of the code index (`code.v4.views`,
    // `docs/code-intelligence.md` "Freshness and worktrees", task #3285): the
    // new tables, the drop of the ones they replace, then their organization
    // triggers.
    parts.push(families::code::V4_SCHEMA.into());
    parts.push(families::code::V4_TENANT_PART.into());
    // Per-grant last-use timestamp on `oauth_grants` (`oauth.v4.grant_last_used_at`, task #3353).
    parts.push(families::tokens::OAUTH_GRANT_LAST_USED_PART.into());
    // Files of a view that could not be parsed (`code.v5.unparsed`,
    // `docs/code-intelligence.md`, task #3355), then their organization triggers.
    parts.push(families::code::V5_SCHEMA.into());
    parts.push(families::code::V5_TENANT_PART.into());
    // Org-scoped resolver + effective-time partial expression index on
    // `approvals(org_id, resolved_by, COALESCE(resolved_at, updated_at, created_at), id)`
    // (`approvals.v9.resolver_window_index`, task #3297 follow-up). Additive
    // index only; keeps `idx_approvals_org_status` and `idx_approvals_org_resolver`.
    parts.push(ua_store::approvals::RESOLVER_WINDOW_INDEX_SCHEMA.into());
    // Agents keyed by `agent_id`, and `agent_lifecycle` and
    // `session_profiles` keyed inside their organization
    // (`docs/identity-migration.md`, slice I8a). After every part that adds a
    // column, an index or a trigger to those tables, or an agent-label check
    // to another: the rebuild re-creates what it finds.
    parts.push(ua_store::principal_rebuild::AGENTS_REBUILD_PART.into());
    // Routes and environment names of the code index (`code.v6.contracts`,
    // `docs/code-intelligence.md`, task #3289), then their organization triggers.
    parts.push(families::code::V6_SCHEMA.into());
    parts.push(families::code::V6_TENANT_PART.into());
    // Sessionless MCP 2026-07-28 context handles (`mcp_handles.v1`,
    // `organization.v1.tools.mcp_handles`, `docs/mcp-2026-07-28-design.md` §4,
    // task #3368).
    parts.push(ua_store::mcp_handles::SCHEMA.into());
    parts.push(ua_store::mcp_handles::TENANT_PART.into());
    // Nodes keyed by `node_id`, and their claim operations and device
    // acceptance keyed inside their organization, as I8a did for agents (slice
    // I8b). After the agents' rebuild: both rewrite the session credentials'
    // parent triggers, and this one drops what that one kept.
    parts.push(ua_store::node_rebuild::NODES_REBUILD_PART.into());
    // What a session says it is doing (`sessions.v3.doing`,
    // `docs/attention.md` slice 1, task #3405). Two nullable columns.
    parts.push(ua_store::agent_sessions::DOING_SCHEMA.into());
    // Questions an agent asks a person (`questions.v1`,
    // `organization.v1.questions`, `docs/attention.md` slice 2, task #3406).
    parts.push(ua_store::questions::SCHEMA.into());
    parts.push(ua_store::questions::TENANT_PART.into());
    // MCP 2026-07-28 `io.modelcontextprotocol/tasks` extension index
    // (`mcp_tasks.v1`, `organization.v1.tools.mcp_tasks`,
    // `docs/mcp-2026-07-28-design.md` §6, task #3412).
    parts.push(ua_store::mcp_tasks::SCHEMA.into());
    parts.push(ua_store::mcp_tasks::TENANT_PART.into());
    // Gateway policy identity and approval/authorization policy binding
    // (`policy_binding.v1`, `docs/artifact-policy-attempt-binding.md`,
    // tasks `#3416` & `#3397` S1). Additive nullable columns only.
    parts.push(policy_binding::SCHEMA.into());
    // Exact run-attempt binding columns on deliverable revisions, handoff
    // bindings, and policy authorizations (`attempt_binding.v1`, task `#3397` S2).
    parts.push(ua_store::attempt_binding::SCHEMA.into());
    // The `approver` profile in organizations that never chose their own list
    // (`organization.v2.approver_profile`, docs/profiles.md, task #3448).
    parts.push(ua_store::org::APPROVER_PROFILE_PART.into());
    // Authoritative OAuth grant digest binding on one-shot approvals
    // (`approvals.v10.oauth_grant_binding`, `docs/approvals.md`, task `#3425`
    // Slice 2). Additive nullable columns only; no backfill of legacy rows.
    parts.push(ua_store::approvals::OAUTH_GRANT_BINDING_SCHEMA.into());
    // Files indexed without the parts that have a syntax error
    // (`code.v7.partial`, `docs/code-intelligence.md`, task #3459). One column.
    parts.push(families::code::V7_SCHEMA.into());
    // Per-run review-on-finish opt-in, explicit verified reviewer, and exact
    // pending-review run/generation binding (`dispatch.v8.review_on_finish`,
    // task #3468 A4). Additive nullable/defaulted columns only.
    parts.push(ua_store::task_review::TASK_REVIEW_PART.into());
    // Optional proposal goal and per-item planned run
    // (`governance.v6.proposal_planned_run`, task #3490 B1). Strictly additive
    // nullable columns; items without a planned run keep their contract digest
    // byte for byte.
    parts.push(families::governance::PROPOSAL_PLANNED_RUN_PART.into());
    // One approved start per item of an approved plan
    // (`governance.v7.plan_starts`, `docs/plan-starts.md`, task #3491). A new
    // table and one nullable column; nothing existing is rewritten.
    parts.push(ua_store::plan_starts::SCHEMA.into());
    parts.push(ua_store::plan_starts::TENANT_PART.into());
    parts
}

/// Optional schema parts recognized by this build (applied only by optional
/// commands such as `ua import`, not on every `Hub::open`).
///
/// A part that only some builds of this version apply (one gated by a Cargo
/// feature) must still be named by every build: when its feature is off, list
/// it here. Otherwise a lean build takes a database a full build of the same
/// version made for one from a newer build, and refuses it
/// ([`known_schema_part_names`]).
pub fn optional_schema_parts() -> Vec<Part> {
    vec![ua_store::schema::IMPORT_SCHEMA.into()]
}

/// The labels the configuration grants an authority to (the human
/// identities and the lifecycle operators), read through `ua_org::authz`,
/// the one path to identity configuration (`crates/ua-core/tests/it/authz_guard.rs`).
/// For hub-host operations that report on a store without opening a hub
/// (`ua org identity-preflight`), which ua-cli cannot reach `ua_org` for.
pub fn configured_authority_labels(cfg: &ua_core::Config) -> Vec<String> {
    ua_org::authz::authority_labels(cfg).map(str::to_string).collect()
}

/// The labels the configuration names as people (`ua_org::authz::person_labels`):
/// a subset of [`configured_authority_labels`] without the lifecycle operators
/// that are not people. For the same hub-host operations.
pub fn configured_person_labels(cfg: &ua_core::Config) -> Vec<String> {
    ua_org::authz::person_labels(cfg).map(str::to_string).collect()
}

/// Every part name this build knows: [`schema_parts`] and
/// [`optional_schema_parts`]. A database that records any other part was
/// written by a newer build, and opening it for serving or writing is refused
/// (`docs/operations.md`, "Older builds and a newer database").
pub fn known_schema_part_names() -> Vec<&'static str> {
    schema_parts().iter().chain(optional_schema_parts().iter()).map(|p| p.name).collect()
}

/// The full registry of built-in tools.
pub fn builtin_registry() -> Registry {
    let mut r = Registry::default();
    approvals::register(&mut r);
    config_revisions::register(&mut r);
    sessions::register(&mut r);
    families::register(&mut r);
    r
}

/// Build the compiled [`ua_core::ToolUniverse`] from `reg`, [`BUILD_FEATURES`],
/// and [`routes::MANAGERS`] for strict `[profile_definitions.<name>]`
/// validation and capability subset containment (`docs/profiles.md`, task `#2743`).
pub fn tool_universe(reg: &Registry) -> ua_core::ToolUniverse {
    use std::collections::{BTreeMap, BTreeSet};

    let mut registered_tools = BTreeSet::new();
    let mut read_only_tools = BTreeSet::new();
    let mut vault_tools = BTreeSet::new();
    for t in reg.all() {
        registered_tools.insert(t.name.to_string());
        if t.read_only {
            read_only_tools.insert(t.name.to_string());
        }
        if t.family == "vault" {
            vault_tools.insert(t.name.to_string());
        }
    }
    let compiled_out_tools: BTreeSet<String> = BUILD_FEATURES
        .iter()
        .filter(|f| !f.enabled)
        .flat_map(|f| f.tools.iter().map(|s| (*s).to_string()))
        .collect();

    let mut managers = BTreeMap::new();
    for m in routes::MANAGERS {
        let mut spec = ua_core::ManagerSpec::default();
        for &(act, target) in m.actions {
            if target == routes::Target::Refused {
                continue;
            }
            spec.canonical_actions.insert(act.to_string());
            spec.spelling_to_canonical.insert(act.to_string(), act.to_string());
            if let routes::Target::Standalone(st) = target {
                spec.canonical_to_standalone.insert(act.to_string(), st.to_string());
                spec.spelling_to_canonical.insert(st.to_string(), act.to_string());
            }
        }
        for &(alias, to) in m.aliases {
            if spec.canonical_actions.contains(to) {
                spec.spelling_to_canonical.insert(alias.to_string(), to.to_string());
            }
        }
        for (_, list) in ua_core::Profile::action_lists() {
            for spelling in list {
                if let Some((canon, target)) = m.resolve(spelling)
                    && target != routes::Target::Refused
                {
                    spec.spelling_to_canonical.insert(spelling.clone(), canon.to_string());
                }
            }
        }
        managers.insert(m.tool.to_string(), spec);
    }

    ua_core::ToolUniverse { registered_tools, compiled_out_tools, read_only_tools, vault_tools, managers }
}

/// One optional Cargo feature of this build, as callers see it.
#[derive(Debug, Clone, Copy)]
pub struct BuildFeature {
    /// The Cargo feature name (`code-intel`).
    pub feature: &'static str,
    /// The key in [`build_features`] (`code_intel`).
    pub key: &'static str,
    /// Whether this build has it.
    pub enabled: bool,
    /// Tools registered only with it.
    pub tools: &'static [&'static str],
    /// What a build without it lacks.
    pub without: &'static str,
}

/// The optional Cargo features, in report order. `code-intel`,
/// `readability`, `mcp-gateway` and `mcp-server` are default features;
/// `embeddings` is off by default.
pub const BUILD_FEATURES: &[BuildFeature] = &[
    BuildFeature {
        key: "otel",
        feature: "otel",
        enabled: cfg!(feature = "otel"),
        tools: &[],
        without: "no OpenTelemetry OTLP trace export",
    },
    BuildFeature {
        feature: "code-intel",
        key: "code_intel",
        enabled: cfg!(feature = "code-intel"),
        tools: &[
            "fs_index_symbols",
            "fs_list_symbols",
            "fs_search_symbols",
            "fs_repo_map",
            "fs_query_ast",
            "fs_index_status",
            "fs_reference_candidates",
            "fs_call_graph",
            "fs_change_impact",
            "fs_contracts",
        ],
        without: "no tree-sitter code tools (fs_index_symbols, fs_list_symbols, fs_search_symbols, \
                  fs_repo_map, fs_query_ast, fs_index_status, fs_reference_candidates, \
                  fs_call_graph, fs_change_impact, fs_contracts)",
    },
    BuildFeature {
        feature: "readability",
        key: "readability",
        enabled: cfg!(feature = "readability"),
        tools: &[],
        without: "web_fetch and dash_view convert the whole HTML page (extraction: \"full-page\")",
    },
    BuildFeature {
        feature: "mcp-gateway",
        key: "mcp_gateway",
        enabled: cfg!(feature = "mcp-gateway"),
        tools: &["mcp_gateway"],
        without: "no downstream MCP client: no mcp_gateway tool, and mcp_server_register refuses",
    },
    BuildFeature {
        feature: "mcp-server",
        key: "mcp_server",
        enabled: cfg!(feature = "mcp-server"),
        tools: &[],
        without: "the hub serves no MCP: no /mcp route and no `ua mcp`; the JSON API at /api remains",
    },
    BuildFeature {
        feature: "slack-socket",
        key: "slack_socket",
        enabled: cfg!(feature = "slack-socket"),
        tools: &[],
        without: "no Slack Socket Mode: Slack reaches the hub only through the signed HTTP routes, which need a public URL",
    },
    BuildFeature {
        feature: "embeddings",
        key: "embeddings",
        enabled: ua_memory::EMBEDDINGS_ENABLED,
        tools: &[],
        without: "memory search is lexical (FTS5) only",
    },
];

/// Which optional Cargo features this build has, keyed by
/// [`BuildFeature::key`]: `{code_intel, readability, mcp_gateway, mcp_server,
/// slack_socket, embeddings}`.
pub fn build_features() -> serde_json::Value {
    serde_json::Value::Object(BUILD_FEATURES.iter().map(|f| (f.key.to_string(), f.enabled.into())).collect())
}

/// Tools this build does not register because a feature is off, with the
/// Cargo feature that adds each.
pub fn compiled_out_tools() -> impl Iterator<Item = (&'static str, &'static str)> {
    BUILD_FEATURES.iter().filter(|f| !f.enabled).flat_map(|f| f.tools.iter().map(move |t| (*t, f.feature)))
}

/// The built-in registry, built once per process. For code that only reads
/// the tool table (catalogs, doctors, name lists); a server that serves
/// calls holds its own [`builtin_registry`].
pub fn builtin_registry_shared() -> &'static Registry {
    static REGISTRY: std::sync::OnceLock<Registry> = std::sync::OnceLock::new();
    REGISTRY.get_or_init(builtin_registry)
}

#[cfg(test)]
mod profile_table_tests {
    //! The profile table (`ua-core/src/profiles.json`) names tools and
    //! consolidated actions as plain strings. These checks keep it in step
    //! with what this hub registers, so a list never carries a dead name.

    use std::collections::BTreeSet;

    use ua_core::Profile;

    use crate::families::{delegation, messaging, observability, plans};

    /// Whether the consolidated tool `tool` accepts `action` (raw, as a
    /// caller sends it), for the tools whose actions a profile lists.
    fn accepts(tool: &str, action: &str) -> bool {
        match tool {
            "coordination_manage" => messaging::COORDINATION_ACTIONS.contains(&action),
            "plan_manage" => plans::canonical_action(action).is_ok(),
            "observability_manage" => observability::canonical_action(action).is_ok(),
            "delegation_manage" => delegation::canonical_action(action).is_ok(),
            _ => false,
        }
    }

    fn registered() -> BTreeSet<&'static str> {
        crate::builtin_registry_shared().all().map(|t| t.name).collect()
    }

    #[test]
    fn every_profile_tool_name_is_registered() {
        // profiles.json is one table for every build: a tool a disabled
        // feature leaves out still counts, as long as BUILD_FEATURES names it.
        let names = registered();
        let compiled_out: BTreeSet<&str> = crate::compiled_out_tools().map(|(t, _)| t).collect();
        let mut dead = Vec::new();
        for (key, list) in Profile::tool_lists() {
            dead.extend(
                list.iter()
                    .filter(|n| !names.contains(n.as_str()) && !compiled_out.contains(n.as_str()))
                    .map(|n| format!("{key}: {n}")),
            );
        }
        assert!(dead.is_empty(), "profiles.json names tools this hub does not register: {dead:#?}");
    }

    #[test]
    fn build_features_name_exactly_the_tools_they_gate() {
        // A feature's tools are registered when it is on and absent when it
        // is off, so compiled_out_tools() and the catalog stay truthful.
        let names = registered();
        for f in crate::BUILD_FEATURES {
            for t in f.tools {
                assert_eq!(
                    names.contains(t),
                    f.enabled,
                    "{t} (feature {}, enabled {})",
                    f.feature,
                    f.enabled
                );
            }
        }
        let report = crate::build_features();
        let keys: Vec<&str> = report.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys.len(), crate::BUILD_FEATURES.len());
        for k in ["code_intel", "readability", "mcp_gateway", "mcp_server", "embeddings"] {
            assert!(report[k].is_boolean(), "{k}: {report}");
        }
        assert_eq!(report["code_intel"], cfg!(feature = "code-intel"));
        assert_eq!(report["mcp_gateway"], cfg!(feature = "mcp-gateway"));
    }

    #[test]
    fn every_consolidated_legacy_name_is_a_tool_or_an_action() {
        // A legacy name is either still registered (hidden from filtered
        // listings) or now an action of `coordination_manage`.
        let names = registered();
        let dead: Vec<&String> = Profile::consolidated_legacy_tools()
            .iter()
            .filter(|n| !names.contains(n.as_str()) && !accepts("coordination_manage", n))
            .collect();
        assert!(dead.is_empty(), "CONSOLIDATED_LEGACY_TOOLS names nothing this hub serves: {dead:#?}");
    }

    #[test]
    fn every_profile_action_is_accepted_by_a_tool_the_profile_sees() {
        let names = registered();
        let lists = Profile::action_lists();
        for (key, profile) in [
            ("RESEARCH_ALLOWED_ACTIONS", Profile::Research),
            ("REMOTE_ASSISTANT_ALLOWED_ACTIONS", Profile::RemoteAssistant),
        ] {
            let (_, actions) = lists.iter().find(|(k, _)| *k == key).expect("action list exists");
            let tools: Vec<&str> = names.iter().copied().filter(|t| profile.allows_tool(t)).collect();
            let dead: Vec<&String> =
                actions.iter().filter(|a| !tools.iter().any(|t| accepts(t, a))).collect();
            assert!(dead.is_empty(), "{key} names actions no {profile} tool accepts: {dead:#?}");
        }
        assert_eq!(lists.len(), 2, "a new action list needs a profile in this test");
    }
}
