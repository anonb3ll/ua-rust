//! Every table in the schema is classified for organization scoping
//! (`docs/organization.md`, Scoping per subsystem).
//!
//! The test applies every schema part this build knows (required and
//! optional) and walks `sqlite_master`. It fails when:
//! - a table is in no class, or in two;
//! - a classified table does not exist (a stale entry);
//! - a tenant table lacks a `NOT NULL` `org_id` or either generated trigger
//!   (`<table>_org_exists`, `<table>_org_immutable`), unless it is listed in
//!   [`TENANT_MISSING_ORG_ID`]; and, when a replace could move one of its rows
//!   to another organization (a rowid table, or a `WITHOUT ROWID` table with a
//!   UNIQUE index that does not name `org_id`), it lacks the
//!   `<table>_org_no_move` or `<table>_org_no_move_update` guard, or either
//!   guard's SQL leaves out an identity the live schema has (see
//!   [`identity_terms`]);
//! - a table in [`TENANT_MISSING_ORG_ID`] is not a tenant table, or already
//!   has what the tenant check requires (remove it from the list);
//! - `event_log` (a global table with a tenant column) lacks a `NOT NULL`
//!   `org_id`;
//! - [`TENANT_MISSING_ORG_ID`] names a table outside its frozen baseline or
//!   grows past it;
//! - a grant table ([`GRANT_TENANT_COLUMN`]: `oauth_grants`, `ui_sessions`)
//!   lacks a `NOT NULL` `org_id` or either generated trigger, unless it is in
//!   [`GRANT_MISSING_ORG_ID`], or is still listed there once it has one;
//! - a reference id of an I5 part (`docs/identity-migration.md`) lacks its
//!   `<table>_<id>_org_parent` / `_org_parent_update` check, or sits on a
//!   table whose organization can move (no `<table>_org_immutable`; `orgs`
//!   is its own organization, and OAuth codes and tokens take their grant's).
//!
//! This file, not the table in the design, is the authority on which class a
//! table is in; the design's table is kept in step with it.
//!
//! `TENANT_MISSING_ORG_ID` is a temporary relaxation of the design, which
//! requires the tenant check for every tenant table: most tenant tables do not
//! carry `org_id` yet. Each family's part (`organization.v1.<crate>.<family>`;
//! one per family, because a generated part's checksum covers its table list,
//! so a released part can never take another family's tables) removes its
//! tables from the list, and the list may only shrink. A new tenant table gets its
//! `org_id` and triggers in the part that creates it, and is never added here.
//!
//! The lists hold only tables that exist today. A table the design names but
//! no part creates yet (`users`, `teams`, ...) is added with its part.
//!
//! The same lists drive the insert guard at the end of this file
//! (`docs/organization.md`, `organization.v1`, guard 2): every `INSERT` into a
//! tenant table that already carries its organization key (a [`TENANT`]
//! table not in [`TENANT_MISSING_ORG_ID`]) must name `org_id`, in the
//! non-test source of every workspace crate and in every trigger body in
//! `sqlite_master`. The column's default is the default organization, so an
//! insert that leaves it out would write there silently.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension};

// The source scanner shared with `ua-core`'s guard tests (`org_guard`,
// `authz_guard`): comment and string masking, `#[cfg(test)]` removal, and the
// workspace's non-test source files.
#[path = "../../../ua-core/tests/support/mod.rs"]
mod support;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    /// Tenant data: `org_id NOT NULL` plus the generated triggers (the guard
    /// when a replace could move one of its rows).
    Tenant,
    /// FTS5 indexes. No `org_id`; every read joins through the owner table.
    DerivedIndex,
    /// One hash chain for the hub, with an `org_id` per row.
    TenantColumnOnGlobal,
    /// Identity is global; the grant carries the organization.
    GlobalIdentity,
    /// Hub-scoped configuration and bookkeeping.
    Hub,
}

const TENANT: &[&str] = &[
    // tasks and planning
    "tasks",
    "task_dependencies",
    "task_comments",
    "task_comment_threads",
    "task_checks",
    "task_holds",
    "task_hold_members",
    "task_workflow",
    "task_goal_links",
    "goals",
    "work_proposals",
    "work_proposal_items",
    "review_ready_notices",
    "project_repo_bindings",
    "plans",
    "plan_steps",
    "plan_checkpoints",
    "routines",
    "routine_runs",
    "workflow_runs",
    "workflow_checkpoints",
    "delegations",
    "autonomous_cycles",
    "autonomous_cycle_transitions",
    "autonomous_cycle_usage",
    // agents and sessions
    "agents",
    "agent_sessions",
    "agent_tokens",
    "agent_lifecycle",
    "session_profiles",
    "session_credentials",
    "session_handoff_notes",
    "session_wake",
    "session_wake_offers",
    "dispatch_receipts",
    "dispatch_runs",
    // nodes
    "nodes",
    "node_acceptance",
    "node_claim_ops",
    "node_command",
    "node_command_notice",
    "node_dispatch",
    "node_followups",
    // memory
    "memory",
    "memory_versions",
    "memory_embeddings",
    "memory_chunks",
    "memory_feedback_events",
    "memory_entities",
    "memory_links",
    // approvals and policy
    "approvals",
    "policy_authorizations",
    // messages
    "message_index",
    "message_reads",
    "notify_outbox",
    "pending_notifications",
    "relay_messages",
    "zulip_sends",
    // Hub tables until slice I5c (`identity.v1.tools.messaging`): every Zulip
    // and vault tool is the default organization's, so each row is, and the
    // part gives both `org_id` and the tenant triggers.
    "zulip_fetch_cursors",
    "vault_ingest_ledger",
    // skills and config
    "skill_versions",
    "skill_assignments",
    "skill_publish_staging",
    "skill_sources",
    "skill_version_yanks",
    "harness_config_bundles",
    "harness_config_proposals",
    "harness_config_drift",
    "harness_config_report_window",
    // other
    "managed_secrets",
    "graph_canvas_scenes",
    "graph_canvas_revisions",
    "idempotency_keys",
    "tool_calls",
    "web_search_cache",
    "code_views",
    "code_blobs",
    "code_view_files",
    "code_view_unparsed",
    "code_blob_symbols",
    "code_blob_refs",
    "code_blob_calls",
    "code_blob_imports",
    "code_blob_contracts",
    // the GitHub poller's per-organization state: org_id and the triggers from birth
    "github_poll_repos",
    // inbound deliveries (`ua-ingress`): org_id and the triggers from birth
    "inbound_deliveries",
    // run_cmd output kept behind a handle (task #3071): org_id from birth
    "tool_outputs",
    // deliverables (`ua-deliverables`): org_id and the triggers from birth
    "deliverables",
    "deliverable_revisions",
    "deliverable_files",
    "deliverable_releases",
    // the organization registry (`ua-org`): org_id from birth, the generated
    // triggers from `organization.v1.registry.tenant`
    "offices",
    "org_role_grants",
    "org_seats",
    "org_service_identities",
    // shared graph store (`ua-graph`): org_id from birth, triggers from `organization.v1.graph`
    "graph_nodes",
    "graph_edges",
    "graph_org_counts",
    // the knowledge-graph ontology registry (`kg.v1.ontology`): org_id from
    // birth, triggers from `organization.v1.kg`
    "kg_classes",
    "kg_predicates",
    "graph_node_aliases",
    "graph_edge_sources",
    "kg_literals",
    "kg_merge_moves",
    "kg_ingest_log",
    // the principal name timeline (`identity.v1.store`): org_id and both
    // triggers from birth
    "principal_names",
    // the unknown-start marker of a forget-and-reuse interval
    // (`identity.v1.backfill`): org_id and both triggers from birth, through
    // `tenant_sql`
    "principal_names_start_unknown",
    // a person's membership of one organization (`organization.v2.people`,
    // slice M1): org_id from birth, the generated triggers from
    // `organization.v2.people.tenant`
    "org_memberships",
    // the cost ledger (`ua-cost`, `cost.v1`): org_id from birth, the
    // generated triggers from `organization.v1.cost`
    "cost_events",
    "budget_overrides",
    // run-scoped dispatch halts (`dispatch.v6.run_halt`, task #3079): org_id
    // from birth, the generated triggers from `organization.v1.dispatch_run_halt`
    "dispatch_run_halts",
    // Mission Gist Board (`board.v1`, task #3192): org_id from birth, the
    // generated triggers from `organization.v1.board`
    "board_entries",
    // release-to-handoff bindings and receipt grants (`handoff.bindings.v1`,
    // task #3103): org_id from birth, the generated triggers from
    // `organization.v1.handoff_bindings`
    "handoff_bindings",
    "handoff_receipt_grants",
    // Built-in nudge-only steering reactor (`steering.v1`, task #3195):
    // org_id from birth, the generated triggers from `organization.v1.steering`
    "steering_nudges",
    // Workflow graph skips and state-changing step-attempt journal
    // (`workflows.v4.graph_and_attempts`, task #3224): org_id from birth,
    // generated triggers from `organization.v1.workflows_v4`
    "workflow_node_skips",
    "workflow_step_attempts",
    // Attested computation receipts (`computation.v1`, task #3158 Slice 1):
    // org_id from birth, generated triggers from `organization.v1.computation`.
    "computation_receipts",
    // Steering halt/warn audit log (`steering.v2.actions`, task #3226 Slice 1):
    // org_id from birth, generated triggers from `organization.v1.steering_actions`.
    "steering_actions",
    // Scoped reusable approval passes (`approvals.v6.reusable_passes`, task #3185 Slice 1):
    // org_id from birth, generated triggers from `organization.v1.tools.approval_passes`.
    "approval_passes",
    // Org-governed declarative metric definitions (`metrics.v1`, task #3123 Slice 3):
    // org_id from birth, generated triggers from `organization.v1.metrics`.
    "metric_definitions",
    // Tenant-scoped organization session profiles (`profiles.v1`, task #2743 Slice 2):
    // org_id from birth, generated triggers from `organization.v1.profiles`.
    "org_profiles",
    "org_profile_revisions",
    // Sessionless MCP 2026-07-28 context handles (`mcp_handles.v1`, task #3368):
    // org_id from birth, generated triggers from `organization.v1.tools.mcp_handles`.
    "mcp_context_handles",
    // Questions an agent asks a person (`questions.v1`, task #3406): org_id
    // from birth, generated triggers from `organization.v1.questions`.
    "agent_questions",
    // MCP 2026-07-28 SEP-2663 tasks index (`mcp_tasks.v1`, task #3412):
    // org_id from birth, generated triggers from `organization.v1.tools.mcp_tasks`.
    "mcp_tasks",
    // Task starts approved with a plan (`governance.v7.plan_starts`, task #3491):
    // org_id from birth, generated triggers from `organization.v1.plan_starts`.
    "plan_starts",
];

/// Tenant tables that do not yet pass the tenant check. May only shrink.
/// Today that is every tenant table except `inbound_deliveries` (born with
/// its `org_id`), `deliverables` and `deliverable_revisions` (born with their
/// `org_id`), the code index's view and blob tables, the two graph canvas tables,
/// `web_search_cache` (`web.v2.tenant_keys`, `organization.v1.tools.web`),
/// the three skill registry tables (`skill_registry.v2.tenant_keys`,
/// `organization.v1.tools.skills`), `project_repo_bindings`
/// (`governance.v2.project_bindings_tenant_keys`,
/// `organization.v1.tools.project_bindings`), `notify_outbox` and
/// `pending_notifications` (`organization.v1.tools.notify`), `zulip_sends`
/// (`organization.v1.tools.zulip`), the four harness config tables
/// (`harness_config.v3.tenant_keys`, `organization.v1.tools.harness_config`),
/// `routines` and `routine_runs` (`organization.v1.tools.routines`),
/// `workflow_runs` and `workflow_checkpoints`
/// (`organization.v1.tools.workflows`), the three plans tables
/// (`organization.v1.tools.plans`), the three autonomous-cycle tables
/// (`organization.v1.tools.cycles`), `approvals`
/// (`organization.v1.tools.approvals`), `tasks`, `task_dependencies`,
/// `task_comments` and `task_comment_threads` (`organization.v1.tools.tasks`),
/// `managed_secrets` (`managed_secrets.v2.tenant_keys`,
/// `organization.v1.tools.managed_secrets`), `policy_authorizations`
/// (`organization.v1.tools.policy_authorizations`), `tool_calls`
/// (`organization.v1.tools.tool_calls`), `memory`, `memory_versions`
/// and `memory_embeddings` (`organization.v1.memory`, `memory.v2.org_scope`),
/// `message_index` and `message_reads` (`organization.v1.tools.messaging`),
/// `relay_messages` (`organization.v1.tools.relay`), the seven node tables
/// (`node_queue.v2.tenant_keys`, `organization.v1.tools.nodes`),
/// `dispatch_runs` and `dispatch_receipts` (`organization.v1.tools.dispatch`)
/// `idempotency_keys` (`idempotency.v2.tenant_keys`,
/// `organization.v1.tools.idempotency`) and the nine agent and session
/// tables (`organization.v1.tools.agents`): every tenant table, so the list
/// is empty and the guard now holds every tenant table to the full check.
const TENANT_MISSING_ORG_ID: &[&str] = &[];

const DERIVED_INDEX: &[&str] = &["task_fts", "memory_fts", "graph_node_aliases_fts"];

/// FTS5 shadow tables are `<index>_<suffix>`.
const FTS_SHADOW_SUFFIXES: &[&str] = &["data", "idx", "content", "docsize", "config"];

const TENANT_COLUMN_ON_GLOBAL: &[&str] = &["event_log"];

const GLOBAL_IDENTITY: &[&str] = &[
    "passkeys",
    "webauthn_states",
    "login_links",
    "oauth_clients",
    "oauth_codes",
    "oauth_grants",
    "oauth_requests",
    "oauth_tokens",
    "ui_keys",
    "ui_sessions",
    // people (`organization.v2.people`, slice M1): a user is global, one row
    // per human across organizations, and the bootstrap tombstone is hub
    // configuration; the membership carries the organization
    "users",
    "org_bootstrap",
];

const HUB: &[&str] = &[
    "orgs",
    "config_revisions",
    "mcp_servers",
    "provider_accounts",
    "dispatch_meta",
    // Persistent per-org and hub-global dispatch kill switch (`dispatch.v5.kill_switch`,
    // task #2977). Hub-scoped control table: `scope = '*'` has `org_id IS NULL`
    // (hub-wide stop) and per-org rows have `org_id = scope` checked against `orgs`
    // by FK and trigger, like `evidence_checkpoint`.
    "dispatch_halts",
    "github_deliveries",
    "github_delivery_bodies",
    "github_poll_state",
    "slack_seen_signatures",
    "slack_seen_deliveries",
    "import_runs",
    "schema_parts",
    // The audit record of applied procedure parts (not in the design's list,
    // which predates it).
    "schema_procedures",
    "ledger_meta",
    // Off-box ledger range anchors (`ledger.v2.anchors`, task #2979 / #2899):
    // hub-wide append-only log of hashes-only range anchors and single-row
    // operational health state for `system_doctor`. Mirrors the hub-wide
    // `event_log` chain and holds no tenant rows, labels, or payloads.
    "ledger_anchors",
    "ledger_anchor_state",
    // The evidence key store and checkpoint table (`evidence_key_store.v1` and
    // `evidence_key_store.v2.checkpoint_checks`, `docs/evidence-export.md` S2).
    // The key store is hub-wide and holds public keys only. A checkpoint row is
    // hub-scoped bookkeeping: its `org_id` is nullable and set only on an
    // `org`-class row (checked against `orgs` by trigger), so neither table is
    // a tenant table and neither takes the tenant triggers.
    "evidence_key",
    "evidence_checkpoint",
    // The append-only export snapshot (`evidence_bundle_snapshot.v1`): one row
    // per checkpoint, keyed by `checkpoint_id`, holding that checkpoint's
    // frozen withheld counts and org ordinals. Hub-scoped bookkeeping like the
    // checkpoint row it belongs to.
    "evidence_export_snapshot",
    // The identity backfill's bookkeeping (`identity.v1.backfill`,
    // `docs/identity-migration.md` slice I6): hub-wide counters of the
    // references it could not resolve, per table, column and class (counts
    // only, reported by `system_doctor` to the hub reader), and the per-table
    // rowid watermark that scopes principal-birth propagation. Neither holds
    // a label, a name or an organization's row.
    "identity_backfill_unresolved",
    "identity_backfill_watermarks",
    // Hub-wide HMAC signing key for MCP 2026-07-28 sessionless context handles
    // (`mcp_handles.v1`, task #3368). Holds no tenant rows, labels, or payloads.
    "mcp_handle_keys",
];

/// The frozen baseline the missing list started from when the classification
/// test landed: every tenant table that existed then. Never add to it. The
/// missing list must stay a subset of it, so a tenant table created later
/// cannot be parked on the missing list; it gets `org_id` and the triggers in
/// the part that creates it.
const TENANT_MISSING_BASELINE: &[&str] = &[
    "agent_lifecycle",
    "agent_sessions",
    "agent_tokens",
    "agents",
    "approvals",
    "autonomous_cycle_transitions",
    "autonomous_cycle_usage",
    "autonomous_cycles",
    "code_symbols",
    "delegations",
    "dispatch_receipts",
    "dispatch_runs",
    "goals",
    "graph_canvas_revisions",
    "graph_canvas_scenes",
    "harness_config_bundles",
    "harness_config_drift",
    "harness_config_proposals",
    "harness_config_report_window",
    "idempotency_keys",
    "managed_secrets",
    "memory",
    "memory_embeddings",
    "memory_versions",
    "message_index",
    "message_reads",
    "node_acceptance",
    "node_claim_ops",
    "node_command",
    "node_command_notice",
    "node_dispatch",
    "node_followups",
    "nodes",
    "notify_outbox",
    "pending_notifications",
    "plan_checkpoints",
    "plan_steps",
    "plans",
    "policy_authorizations",
    "project_repo_bindings",
    "relay_messages",
    "review_ready_notices",
    "routine_runs",
    "routines",
    "session_credentials",
    "session_handoff_notes",
    "session_profiles",
    "session_wake",
    "session_wake_offers",
    "skill_assignments",
    "skill_publish_staging",
    "skill_versions",
    "task_checks",
    "task_comment_threads",
    "task_comments",
    "task_dependencies",
    "task_goal_links",
    "task_hold_members",
    "task_holds",
    "task_workflow",
    "tasks",
    "tool_calls",
    "web_search_cache",
    "work_proposal_items",
    "work_proposals",
    "workflow_checkpoints",
    "workflow_runs",
    "zulip_sends",
];
const TENANT_MISSING_BASELINE_LEN: usize = 68;

/// Global identity tables whose rows are grants and so carry the
/// organization (`docs/organization.md`, Scoping per subsystem: "the grant
/// carries the organization"). Each needs a `NOT NULL` `org_id`, unless it is
/// listed in [`GRANT_MISSING_ORG_ID`]. (`agent_tokens` is a tenant table.)
const GRANT_TENANT_COLUMN: &[&str] = &["oauth_grants", "ui_sessions"];

/// Grant tables that do not have their `org_id` yet: the same temporary
/// relaxation as [`TENANT_MISSING_ORG_ID`]. May only shrink. `oauth_grants`
/// left it with `identity.v1.tools.credentials` (slice I5a of
/// `docs/identity-migration.md`) and `ui_sessions` with
/// `organization.v1.tools.ui_sessions` (slice M1), so it is empty.
const GRANT_MISSING_ORG_ID: &[&str] = &[];

/// SQLite's own tables.
const SQLITE_INTERNAL: &[&str] = &["sqlite_sequence", "sqlite_stat1", "sqlite_stat4"];

struct Lists<'a> {
    classes: Vec<(Class, &'a [&'a str])>,
    missing: &'a [&'a str],
    grants_missing: &'a [&'a str],
}

fn lists() -> Lists<'static> {
    Lists {
        classes: vec![
            (Class::Tenant, TENANT),
            (Class::DerivedIndex, DERIVED_INDEX),
            (Class::TenantColumnOnGlobal, TENANT_COLUMN_ON_GLOBAL),
            (Class::GlobalIdentity, GLOBAL_IDENTITY),
            (Class::Hub, HUB),
        ],
        missing: TENANT_MISSING_ORG_ID,
        grants_missing: GRANT_MISSING_ORG_ID,
    }
}

/// Every part, the retired ones included: a database an earlier build made
/// has their tables, and they stay classified and guarded.
fn released_parts() -> Vec<ua_store::Part> {
    ua_tools::schema_parts()
        .into_iter()
        .chain(ua_tools::optional_schema_parts())
        .map(ua_store::Part::as_released)
        .collect()
}

fn schema() -> Connection {
    let parts = released_parts();
    let mut conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    ua_store::schema::apply(&mut conn, &parts).unwrap();
    conn
}

fn tables(conn: &Connection) -> Vec<String> {
    conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

/// `Some(notnull)` when `table` has an `org_id` column.
fn org_id(conn: &Connection, table: &str) -> Option<bool> {
    conn.query_row("SELECT \"notnull\" FROM pragma_table_info(?1) WHERE name = 'org_id'", [table], |r| {
        r.get::<_, i64>(0).map(|n| n != 0)
    })
    .optional()
    .unwrap()
}

fn has_trigger(conn: &Connection, table: &str, name: &str) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND name = ?1 AND tbl_name = ?2",
        [name, table],
        |_| Ok(()),
    )
    .optional()
    .unwrap()
    .is_some()
}

/// Whether an `INSERT OR REPLACE` could move a row of `table` to another
/// organization. A rowid table always can, because a replace can name the
/// victim's rowid. A `WITHOUT ROWID` table can when a UNIQUE index does not
/// include `org_id`. Read from the table's own declaration and its indexes, not
/// from the guard's logic, so a mistake in that logic shows up here.
fn guard_required(conn: &Connection, table: &str) -> bool {
    let without_rowid: i64 = conn
        .query_row("SELECT wr FROM pragma_table_list WHERE schema = 'main' AND name = ?1", [table], |r| {
            r.get(0)
        })
        .unwrap_or(0);
    if without_rowid == 0 {
        return true;
    }
    let mut stmt = conn.prepare("SELECT name FROM pragma_index_list(?1) WHERE \"unique\" = 1").unwrap();
    let indexes: Vec<String> =
        stmt.query_map([table], |r| r.get(0)).unwrap().collect::<Result<_, _>>().unwrap();
    indexes.into_iter().any(|index| {
        let mut info =
            conn.prepare("SELECT count(*) FROM pragma_index_info(?1) WHERE name = 'org_id'").unwrap();
        info.query_row([index.as_str()], |r| r.get::<_, i64>(0)).unwrap() == 0
    })
}

/// The two no-move guards a movable table carries: `INSERT OR REPLACE`
/// (`BEFORE INSERT`) and `UPDATE OR REPLACE` (`BEFORE UPDATE`).
const NO_MOVE_GUARDS: [&str; 2] = ["org_no_move", "org_no_move_update"];

/// Lowercase, with every run of whitespace one space: the form both sides of
/// the coverage check are compared in, so a newline in an index's `WHERE`
/// matches the same text inside a trigger.
fn normalized(sql: &str) -> String {
    sql.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

/// The elements between the outermost parentheses of a `CREATE INDEX`, split on
/// top-level commas, and the `WHERE` predicate after them, if any. The test's
/// own reading, not the generator's.
fn index_parts(sql: &str) -> (Vec<String>, Option<String>) {
    let open = sql.find('(').expect("an index statement has an element list");
    let (mut depth, mut quoted, mut current, mut elements) = (0i32, false, String::new(), Vec::new());
    let mut close = None;
    for (i, c) in sql[open..].char_indices() {
        match c {
            '\'' => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted => {
                depth -= 1;
                if depth == 0 {
                    close = Some(open + i);
                    break;
                }
            }
            ',' if !quoted && depth == 1 => {
                elements.push(std::mem::take(&mut current));
                continue;
            }
            _ => {}
        }
        if i > 0 {
            current.push(c);
        }
    }
    elements.push(current);
    let rest = sql[close.expect("balanced") + 1..].trim();
    let predicate =
        (rest.len() > 5 && rest[..5].eq_ignore_ascii_case("where")).then(|| rest[5..].trim().to_string());
    (elements.into_iter().map(|e| e.trim().to_string()).collect(), predicate)
}

/// The identities a no-move guard on `table` must cover, read from the live
/// schema each time this runs: one entry per identity, each a list of text
/// fragments the guard's SQL must contain (compared [`normalized`]).
///
/// - the primary key, unless it names `org_id`: `(c) = (NEW.c)` for its
///   columns, joined as the guard joins them;
/// - the implicit rowid of a rowid table whose key is not the rowid alias:
///   `rowid = NEW.rowid`;
/// - every UNIQUE index whose columns do not include `org_id`: the comparison
///   of its columns (a column element in full, `(c) = (NEW.c)`; an expression
///   element by its left side, `(<expr>) = (`), and a partial index's `WHERE`.
///
/// The guards' identity terms are computed once, when each trigger is created,
/// so a part that later adds a UNIQUE index to a guarded table leaves the index
/// out of both guards. Reading the expected identities from the live schema
/// here, rather than trusting that the trigger exists, is what catches that.
fn identity_terms(conn: &Connection, table: &str) -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    let mut stmt = conn.prepare("SELECT name, type, pk FROM pragma_table_info(?1) ORDER BY cid").unwrap();
    let columns: Vec<(String, String, i64)> = stmt
        .query_map([table], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let key: Vec<&(String, String, i64)> = columns.iter().filter(|c| c.2 > 0).collect();
    if !key.is_empty() && !key.iter().any(|c| c.0 == "org_id") {
        let term = key.iter().map(|c| format!("({}) = (new.{})", c.0, c.0)).collect::<Vec<_>>().join(" and ");
        out.push(("primary key".to_string(), vec![term]));
    }
    let without_rowid: i64 = conn
        .query_row("SELECT wr FROM pragma_table_list WHERE schema = 'main' AND name = ?1", [table], |r| {
            r.get(0)
        })
        .unwrap_or(0);
    let rowid_alias = key.len() == 1 && key[0].1.eq_ignore_ascii_case("integer");
    if without_rowid == 0 && !rowid_alias {
        out.push(("rowid".to_string(), vec!["rowid = new.rowid".to_string()]));
    }
    let mut stmt = conn
        .prepare(
            "SELECT name FROM pragma_index_list(?1) WHERE \"unique\" = 1 AND origin <> 'pk' ORDER BY name",
        )
        .unwrap();
    let indexes: Vec<String> =
        stmt.query_map([table], |r| r.get(0)).unwrap().collect::<Result<_, _>>().unwrap();
    for index in indexes {
        let mut info = conn.prepare("SELECT name FROM pragma_index_info(?1) ORDER BY seqno").unwrap();
        let cols: Vec<Option<String>> =
            info.query_map([&index], |r| r.get(0)).unwrap().collect::<Result<_, _>>().unwrap();
        if cols.iter().flatten().any(|c| c == "org_id") {
            continue;
        }
        let sql: Option<String> = conn
            .query_row("SELECT sql FROM sqlite_master WHERE type = 'index' AND name = ?1", [&index], |r| {
                r.get(0)
            })
            .unwrap();
        let mut fragments = Vec::new();
        match sql {
            // A UNIQUE constraint's auto-index: plain columns.
            None => fragments.push(
                cols.iter().flatten().map(|c| format!("({c}) = (new.{c})")).collect::<Vec<_>>().join(" and "),
            ),
            Some(sql) => {
                let (elements, predicate) = index_parts(&sql);
                let mut plain = Vec::new();
                for element in elements {
                    // A sort order is not part of the compared value.
                    let mut words: Vec<&str> = element.split_whitespace().collect();
                    if words.len() > 1
                        && ["asc", "desc"].contains(&words[words.len() - 1].to_lowercase().as_str())
                    {
                        words.pop();
                    }
                    // A column, alone or with a `COLLATE`, is compared in
                    // full; an expression by its stored side.
                    let is_column = columns.iter().any(|c| c.0 == words[0])
                        && (words.len() == 1 || words[1].eq_ignore_ascii_case("collate"));
                    let element = words.join(" ");
                    if is_column {
                        let rest = &element[words[0].len()..];
                        plain.push(format!("({element}) = (new.{}{rest})", words[0]));
                    } else {
                        fragments.push(format!("({element}) = ("));
                    }
                }
                if !plain.is_empty() {
                    fragments.push(plain.join(" and "));
                }
                if let Some(p) = predicate {
                    fragments.push(p);
                }
            }
        }
        out.push((format!("unique index {index}"), fragments));
    }
    out.into_iter().map(|(what, f)| (what, f.iter().map(|x| normalized(x)).collect())).collect()
}

/// What is wrong with `table`'s two no-move guards: a guard that is missing,
/// or one whose SQL does not cover an identity the live schema has.
fn guard_gaps(conn: &Connection, table: &str) -> Vec<String> {
    if !guard_required(conn, table) {
        return Vec::new();
    }
    let terms = identity_terms(conn, table);
    let mut gaps = Vec::new();
    for suffix in NO_MOVE_GUARDS {
        let guard = format!("{table}_{suffix}");
        let Some(sql) = trigger_sql(conn, table, &guard) else {
            gaps.push(format!("no {guard} trigger"));
            continue;
        };
        let sql = normalized(&sql);
        for (what, fragments) in &terms {
            if let Some(missing) = fragments.iter().find(|f| !sql.contains(f.as_str())) {
                gaps.push(format!("{guard} does not cover its {what} (no `{missing}`)"));
            }
        }
    }
    gaps
}

/// `name`'s SQL when it is a trigger on `table`.
fn trigger_sql(conn: &Connection, table: &str, name: &str) -> Option<String> {
    conn.query_row(
        "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = ?1 AND tbl_name = ?2",
        [name, table],
        |r| r.get(0),
    )
    .optional()
    .unwrap()
}

/// What the tenant check finds wrong with `table`; empty when it passes.
fn tenant_gaps(conn: &Connection, table: &str) -> Vec<String> {
    let mut gaps = Vec::new();
    match org_id(conn, table) {
        None => gaps.push("no org_id".to_string()),
        Some(false) => gaps.push("nullable org_id".to_string()),
        Some(true) => {}
    }
    for suffix in ["org_exists", "org_immutable"] {
        let name = format!("{table}_{suffix}");
        if !has_trigger(conn, table, &name) {
            gaps.push(format!("no {name} trigger"));
        }
    }
    // The organization must not be movable by `INSERT OR REPLACE` or
    // `UPDATE OR REPLACE` either, through any identity the table has now.
    gaps.extend(guard_gaps(conn, table));
    gaps
}

/// Every classification problem in `conn`, one line each.
fn problems(conn: &Connection, l: &Lists<'_>) -> Vec<String> {
    let mut out = Vec::new();
    let mut class_of: BTreeMap<&str, Class> = BTreeMap::new();
    for (class, names) in &l.classes {
        for name in names.iter() {
            if let Some(prev) = class_of.insert(*name, *class) {
                out.push(format!("{name}: classified twice ({prev:?} and {class:?})"));
            }
        }
    }
    for name in SQLITE_INTERNAL {
        if class_of.contains_key(name) {
            out.push(format!("{name}: SQLite's own table is classified"));
        }
    }

    let present = tables(conn);
    let present_set: BTreeSet<&str> = present.iter().map(String::as_str).collect();
    for name in &present {
        if SQLITE_INTERNAL.contains(&name.as_str()) || class_of.contains_key(name.as_str()) {
            continue;
        }
        let shadow = DERIVED_INDEX.iter().any(|ix| {
            name.strip_prefix(ix)
                .and_then(|rest| rest.strip_prefix('_'))
                .is_some_and(|suffix| FTS_SHADOW_SUFFIXES.contains(&suffix))
        });
        if !shadow {
            out.push(format!(
                "{name}: unclassified table; add it to a class in tests/it/org_classification.rs"
            ));
        }
    }
    for name in class_of.keys() {
        if !present_set.contains(name) {
            out.push(format!("{name}: classified but no schema part creates it"));
        }
    }

    let missing: BTreeSet<&str> = l.missing.iter().copied().collect();
    if l.missing.len() > TENANT_MISSING_BASELINE_LEN {
        out.push(format!(
            "TENANT_MISSING_ORG_ID has {} entries, more than its baseline of {TENANT_MISSING_BASELINE_LEN}; it may only shrink",
            l.missing.len()
        ));
    }
    for name in &missing {
        if class_of.get(name) != Some(&Class::Tenant) {
            out.push(format!("{name}: listed as missing org_id but is not a tenant table"));
        } else if !TENANT_MISSING_BASELINE.contains(name) {
            out.push(format!(
                "{name}: listed as missing org_id but not in the frozen baseline; a new tenant table gets \
                 org_id and its triggers in the part that creates it"
            ));
        } else if present_set.contains(name) && tenant_gaps(conn, name).is_empty() {
            out.push(format!("{name}: now passes the tenant check; remove it from TENANT_MISSING_ORG_ID"));
        }
    }
    for (name, class) in &class_of {
        if !present_set.contains(name) {
            continue;
        }
        match class {
            Class::Tenant if !missing.contains(name) => {
                for gap in tenant_gaps(conn, name) {
                    out.push(format!("{name}: tenant table with {gap}"));
                }
            }
            Class::TenantColumnOnGlobal if org_id(conn, name) != Some(true) => {
                out.push(format!("{name}: needs a NOT NULL org_id"));
            }
            _ => {}
        }
    }

    for name in l.grants_missing {
        if !GRANT_TENANT_COLUMN.contains(name) {
            out.push(format!("{name}: listed as a grant missing org_id but is not a grant table"));
        }
    }
    for name in GRANT_TENANT_COLUMN {
        if class_of.get(name) != Some(&Class::GlobalIdentity) {
            out.push(format!("{name}: a grant table must be classified as global identity"));
            continue;
        }
        if !present_set.contains(name) {
            continue;
        }
        let has = org_id(conn, name) == Some(true);
        match (l.grants_missing.contains(name), has) {
            (true, true) => {
                out.push(format!("{name}: now has a NOT NULL org_id; remove it from GRANT_MISSING_ORG_ID"))
            }
            (false, false) => out.push(format!(
                "{name}: a grant table needs a NOT NULL org_id (the grant carries the organization)"
            )),
            // A grant's organization is as fixed as a tenant row's: the
            // generated triggers refuse an unknown organization and a move.
            (false, true) => {
                for suffix in ["org_exists", "org_immutable"] {
                    let trigger = format!("{name}_{suffix}");
                    if !has_trigger(conn, name, &trigger) {
                        out.push(format!("{name}: grant table with no {trigger} trigger"));
                    }
                }
                for gap in guard_gaps(conn, name) {
                    out.push(format!("{name}: grant table with {gap}"));
                }
            }
            (true, false) => {}
        }
    }
    out
}

#[test]
fn every_table_is_classified() {
    let conn = schema();
    let found = problems(&conn, &lists());
    assert!(found.is_empty(), "{}", found.join("\n"));
    // A visible count, so a change in the number of tables shows in review.
    eprintln!("{} tables in sqlite_master", tables(&conn).len());
}

#[test]
fn an_unclassified_table_fails() {
    let conn = schema();
    conn.execute_batch("CREATE TABLE rogue_things (id INTEGER PRIMARY KEY);").unwrap();
    let found = problems(&conn, &lists());
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].starts_with("rogue_things: unclassified"), "{found:?}");
}

#[test]
fn a_table_resembling_an_fts_shadow_is_not_excused() {
    let conn = schema();
    conn.execute_batch("CREATE TABLE task_fts_extra (id INTEGER PRIMARY KEY);").unwrap();
    let found = problems(&conn, &lists());
    assert!(found.iter().any(|p| p.starts_with("task_fts_extra: unclassified")), "{found:?}");
}

#[test]
fn a_stale_entry_fails() {
    let conn = schema();
    let hub: Vec<&str> = HUB.iter().copied().chain(["retired_table"]).collect();
    let mut l: Lists<'_> = lists();
    l.classes.retain(|(c, _)| *c != Class::Hub);
    l.classes.push((Class::Hub, hub.as_slice()));
    let found = problems(&conn, &l);
    assert_eq!(found, ["retired_table: classified but no schema part creates it"]);
}

#[test]
fn a_tenant_table_must_leave_the_missing_list_once_it_passes_and_fail_otherwise() {
    // The live list is empty, so park a converted baseline table on a list
    // built here: a table that passes may not stay listed.
    let conn = schema();
    let parked = ["agent_lifecycle"];
    let found = problems(&conn, &Lists { missing: &parked, ..lists() });
    assert_eq!(found, ["agent_lifecycle: now passes the tenant check; remove it from TENANT_MISSING_ORG_ID"]);

    // Strip a generated trigger: listed, it is a tolerated gap; off the
    // list, the same gap fails, as does a gap in any other converted table.
    conn.execute_batch("DROP TRIGGER agent_lifecycle_org_immutable; DROP TRIGGER agents_org_exists;")
        .unwrap();
    let found = problems(&conn, &Lists { missing: &parked, ..lists() });
    assert_eq!(found, ["agents: tenant table with no agents_org_exists trigger"]);
    let found = problems(&conn, &lists());
    assert_eq!(
        found,
        [
            "agent_lifecycle: tenant table with no agent_lifecycle_org_immutable trigger",
            "agents: tenant table with no agents_org_exists trigger",
        ]
    );

    // A synthetic tenant table with no org_id at all fails off the list too.
    conn.execute_batch("CREATE TABLE synthetic_widgets (id INTEGER PRIMARY KEY);").unwrap();
    let tenant: Vec<&str> = TENANT.iter().copied().chain(["synthetic_widgets"]).collect();
    let mut l: Lists<'_> = lists();
    l.classes.retain(|(c, _)| *c != Class::Tenant);
    l.classes.push((Class::Tenant, tenant.as_slice()));
    let found = problems(&conn, &l);
    assert!(found.contains(&"synthetic_widgets: tenant table with no org_id".to_string()), "{found:?}");
}

#[test]
fn only_tenant_tables_may_be_listed_as_missing() {
    let conn = schema();
    // A hub table on the list fails; a genuinely gapped tenant table beside
    // it does not, so the hub entry is the only finding.
    conn.execute_batch("DROP TRIGGER agent_lifecycle_org_immutable;").unwrap();
    let missing = ["agent_lifecycle", "orgs"];
    let found = problems(&conn, &Lists { missing: &missing, ..lists() });
    assert_eq!(found, ["orgs: listed as missing org_id but is not a tenant table"]);
}

#[test]
fn the_missing_baseline_is_frozen() {
    assert_eq!(TENANT_MISSING_BASELINE.len(), TENANT_MISSING_BASELINE_LEN, "the baseline never grows");
    assert!(TENANT_MISSING_ORG_ID.len() <= TENANT_MISSING_BASELINE_LEN);
    for name in TENANT_MISSING_ORG_ID {
        assert!(TENANT_MISSING_BASELINE.contains(name), "{name}");
    }
}

#[test]
fn a_new_tenant_table_cannot_be_parked_on_the_missing_list() {
    let conn = schema();
    conn.execute_batch("CREATE TABLE new_widgets (id INTEGER PRIMARY KEY);").unwrap();
    let tenant: Vec<&str> = TENANT.iter().copied().chain(["new_widgets"]).collect();
    let missing: Vec<&str> = TENANT_MISSING_ORG_ID.iter().copied().chain(["new_widgets"]).collect();
    let mut l: Lists<'_> = lists();
    l.classes.retain(|(c, _)| *c != Class::Tenant);
    l.classes.push((Class::Tenant, tenant.as_slice()));
    l.missing = &missing;
    let found = problems(&conn, &l);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].starts_with("new_widgets: listed as missing org_id but not in the frozen baseline"),
        "{found:?}"
    );

    // A list longer than the baseline fails on its length alone (the live
    // list is empty, so pad with one baseline table whose trigger is
    // stripped, which may legitimately stay listed).
    let conn = schema();
    conn.execute_batch("DROP TRIGGER agent_lifecycle_org_immutable;").unwrap();
    let padded: Vec<&str> = std::iter::repeat_n("agent_lifecycle", TENANT_MISSING_BASELINE_LEN + 1).collect();
    let found = problems(&conn, &Lists { missing: &padded, ..lists() });
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].starts_with("TENANT_MISSING_ORG_ID has 69 entries"), "{found:?}");
}

#[test]
fn grant_tables_are_tracked_until_they_carry_org_id() {
    // Both grant tables carry their organization now (I5a, M1).
    let conn = schema();
    assert_eq!(problems(&conn, &lists()), Vec::<String>::new());
    // A converted grant table may not be parked on the list again.
    for parked in [["oauth_grants"], ["ui_sessions"]] {
        assert_eq!(
            problems(&conn, &Lists { grants_missing: &parked, ..lists() }),
            [format!("{}: now has a NOT NULL org_id; remove it from GRANT_MISSING_ORG_ID", parked[0])]
        );
    }
    // A converted grant table keeps its generated triggers.
    conn.execute_batch("DROP TRIGGER oauth_grants_org_immutable; DROP TRIGGER ui_sessions_org_exists;")
        .unwrap();
    assert_eq!(
        problems(&conn, &lists()),
        [
            "oauth_grants: grant table with no oauth_grants_org_immutable trigger",
            "ui_sessions: grant table with no ui_sessions_org_exists trigger",
        ]
    );
    // A store from before M1: `ui_sessions` has no organization, so with the
    // relaxation removed it fails, and listed it passes.
    let before_m1: Vec<ua_store::Part> = ua_tools::schema_parts()
        .into_iter()
        .take_while(|p| p.name != ua_org::PEOPLE_PART_NAME)
        .chain(ua_tools::optional_schema_parts())
        .map(ua_store::Part::as_released)
        .collect();
    let mut conn = Connection::open_in_memory().unwrap();
    ua_store::schema::apply(&mut conn, &before_m1).unwrap();
    let pre: &[&str] = &[
        "users",
        "org_bootstrap",
        "org_memberships",
        "ledger_anchors",
        "ledger_anchor_state",
        "dispatch_halts",
        "memory_feedback_events",
        "memory_entities",
        "memory_links",
        "tool_outputs",
        "cost_events",
        "budget_overrides",
        "dispatch_run_halts",
        "kg_classes",
        "kg_predicates",
        "graph_node_aliases",
        "graph_edge_sources",
        "kg_literals",
        "kg_merge_moves",
        "kg_ingest_log",
        "graph_node_aliases_fts",
        // Dropped by `code.v4.views`, so no longer classified.
        "code_symbols",
        "code_views",
        "code_blobs",
        "code_view_files",
        "code_view_unparsed",
        "code_blob_symbols",
        "code_blob_refs",
        "code_blob_calls",
        "code_blob_imports",
        "code_blob_contracts",
        "board_entries",
        "handoff_bindings",
        "handoff_receipt_grants",
        "steering_nudges",
        "workflow_node_skips",
        "workflow_step_attempts",
        "computation_receipts",
        "steering_actions",
        "approval_passes",
        "metric_definitions",
        "org_profiles",
        "org_profile_revisions",
        "mcp_context_handles",
        "mcp_handle_keys",
        "agent_questions",
        "mcp_tasks",
        "plan_starts",
    ];
    let without_people = |l: Lists<'static>| -> Vec<String> {
        problems(&conn, &l)
            .into_iter()
            .filter(|p| !pre.iter().any(|t| p.starts_with(&format!("{t}: "))))
            .collect()
    };
    assert_eq!(
        without_people(lists()),
        ["ui_sessions: a grant table needs a NOT NULL org_id (the grant carries the organization)"]
    );
    assert_eq!(without_people(Lists { grants_missing: &["ui_sessions"], ..lists() }), Vec::<String>::new());
}

// ---------------------------------------------------------------------------
// Insert guard
// ---------------------------------------------------------------------------

/// Tenant tables that carry their organization key: [`TENANT`] minus
/// [`TENANT_MISSING_ORG_ID`]. `every_table_is_classified` proves each of them
/// has a `NOT NULL` `org_id` and both triggers.
fn keyed_tenant_tables() -> BTreeSet<&'static str> {
    TENANT.iter().copied().filter(|t| !TENANT_MISSING_ORG_ID.contains(t)).collect()
}

/// One `INSERT` (any `OR <conflict>` form, upserts included) or `REPLACE`
/// statement found in text: its table and its column list, if it has one.
struct Insert {
    at: usize,
    table: String,
    columns: Option<String>,
}

fn is_ident_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// Skip whitespace and the `\` of a Rust string's line continuation.
fn skip_space(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'\\') {
        i += 1;
    }
    i
}

/// The keyword `kw` (upper case, whole word) at `i`; the index after it.
fn keyword(b: &[u8], i: usize, kw: &str) -> Option<usize> {
    let end = i + kw.len();
    (b.get(i..end) == Some(kw.as_bytes()) && b.get(end).is_none_or(|c| !is_ident_byte(*c))).then_some(end)
}

/// Every insert statement in `text`. SQL in this tree is upper case; a table
/// name built at run time (`{table}`) is not a name and is skipped.
fn inserts(text: &str) -> Vec<Insert> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    for start in 0..b.len() {
        if start > 0 && is_ident_byte(b[start - 1]) {
            continue;
        }
        let mut i = if let Some(e) = keyword(b, start, "INSERT") {
            let j = skip_space(b, e);
            match keyword(b, j, "OR") {
                Some(e) => {
                    let k = skip_space(b, e);
                    let w = b[k..].iter().take_while(|c| c.is_ascii_alphabetic()).count();
                    k + w
                }
                None => j,
            }
        } else if let Some(e) = keyword(b, start, "REPLACE") {
            // `INSERT OR REPLACE` was taken at its `INSERT`.
            let before = text[..start].trim_end_matches(|c: char| c.is_whitespace() || c == '\\');
            if before.ends_with("OR") {
                continue;
            }
            e
        } else {
            continue;
        };
        i = skip_space(b, i);
        let Some(e) = keyword(b, i, "INTO") else { continue };
        i = skip_space(b, e);
        // An optional quote around the name (`"t"`, `\"t\"` in Rust source,
        // `` `t` ``, `[t]`) and an optional `main.` schema.
        while i < b.len() && matches!(b[i], b'"' | b'\\' | b'`' | b'[') {
            i += 1;
        }
        if let Some(e) = keyword(b, i, "main").filter(|e| b.get(*e) == Some(&b'.')) {
            i = e + 1;
        }
        let n = b[i..].iter().take_while(|c| is_ident_byte(**c)).count();
        if n == 0 {
            continue;
        }
        let table = text[i..i + n].to_string();
        i += n;
        while i < b.len() && matches!(b[i], b'"' | b'\\' | b'`' | b']') {
            i += 1;
        }
        i = skip_space(b, i);
        let columns = (b.get(i) == Some(&b'(')).then(|| {
            let mut depth = 0usize;
            let mut end = b.len();
            for (k, c) in b[i..].iter().enumerate() {
                match c {
                    b'(' => depth += 1,
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            end = i + k;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            text[i + 1..end].to_string()
        });
        out.push(Insert { at: start, table, columns });
    }
    out
}

/// Whether a column list names `org_id` as a whole word.
fn names_org_id(columns: &str) -> bool {
    columns.match_indices("org_id").any(|(at, _)| {
        let b = columns.as_bytes();
        (at == 0 || !is_ident_byte(b[at - 1])) && b.get(at + 6).is_none_or(|c| !is_ident_byte(*c))
    })
}

/// Findings for the inserts in `text` (named `origin`) into `keyed` tables,
/// and how many such inserts there were.
fn insert_findings(origin: &str, text: &str, keyed: &BTreeSet<&str>) -> (Vec<String>, usize) {
    let mut out = Vec::new();
    let mut seen = 0;
    for ins in inserts(text) {
        if !keyed.contains(ins.table.as_str()) {
            continue;
        }
        seen += 1;
        let line = support::line_of(text, ins.at);
        match &ins.columns {
            None => out.push(format!(
                "{origin}:{line}: INSERT INTO {} has no column list; name org_id explicitly",
                ins.table
            )),
            Some(cols) if !names_org_id(cols) => out.push(format!(
                "{origin}:{line}: INSERT INTO {} does not name org_id (its default is the default organization)",
                ins.table
            )),
            Some(_) => {}
        }
    }
    (out, seen)
}

/// Released, checksum-locked parts whose SQL creates a trigger that inserts
/// into a tenant table without naming `org_id`, and that a later part drops
/// and recreates naming it. The released text cannot change (`ua-store`
/// refuses an edited part), so it is excused here by its exact text, in its
/// own file only; the trigger scan below still checks the live trigger, which
/// is the one that runs. Each entry must still be found, so none goes stale.
///
/// - `memory_versions.v1`'s `memory_versions_capture`, recreated by
///   `memory.v2.org_scope` with `OLD.org_id`.
fn released_superseded() -> [(&'static str, &'static str); 1] {
    [("crates/ua-memory/src/schema.rs", ua_memory::VERSIONS_SCHEMA.sql)]
}

/// `src` with each excused released text in it blanked (newlines kept, so
/// line numbers hold), and how many were blanked.
fn without_released_superseded(path: &str, src: &str) -> (String, usize) {
    let mut out = src.to_string();
    let mut hits = 0;
    for (file, sql) in released_superseded() {
        if path.ends_with(file)
            && let Some(at) = out.find(sql)
        {
            let blank: String = sql.chars().map(|c| if c == '\n' { c } else { ' ' }).collect();
            out.replace_range(at..at + sql.len(), &blank);
            hits += 1;
        }
    }
    (out, hits)
}

#[test]
fn every_insert_into_a_keyed_tenant_table_names_org_id() {
    let keyed = keyed_tenant_tables();
    assert!(keyed.contains("code_blob_symbols") && keyed.contains("inbound_deliveries"), "{keyed:?}");
    let mut found = Vec::new();
    let mut seen = 0;
    let files = support::sources();
    assert!(files.len() > 100, "found only {} source files", files.len());
    let mut excused = 0;
    for (path, src) in &files {
        let path = path.display().to_string();
        let (text, hits) = without_released_superseded(&path, &support::without_tests_raw(src));
        excused += hits;
        let (f, n) = insert_findings(&path, &text, &keyed);
        found.extend(f);
        seen += n;
    }
    // Trigger bodies insert too, and no Rust string shows them.
    let conn = schema();
    let triggers: Vec<(String, String)> = conn
        .prepare("SELECT name, COALESCE(sql, '') FROM sqlite_master WHERE type = 'trigger' ORDER BY name")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(!triggers.is_empty());
    for (name, sql) in &triggers {
        let (f, n) = insert_findings(&format!("trigger {name}"), sql, &keyed);
        found.extend(f);
        seen += n;
    }
    assert!(found.is_empty(), "{}", found.join("\n"));
    assert_eq!(
        excused,
        released_superseded().len(),
        "an excused released part was not found; drop its entry"
    );
    // The scan sees the inserts it is meant to: the code family's, the
    // inbound table's and its two copies (GitHub, Slack).
    assert!(seen >= 5, "saw only {seen} inserts into keyed tenant tables");
}

#[test]
fn the_insert_guard_catches_a_missing_org_id_and_accepts_a_named_one() {
    let keyed: BTreeSet<&str> = ["code_symbols", "inbound_deliveries"].into();
    let bad = [
        "INSERT INTO code_symbols (workspace, file_path) VALUES (?1, ?2)",
        "INSERT OR REPLACE INTO code_symbols (workspace) VALUES (?1)",
        "INSERT OR IGNORE INTO code_symbols(workspace) VALUES (?1)",
        "REPLACE INTO code_symbols (workspace) VALUES (?1)",
        "INSERT INTO inbound_deliveries (source, kind) VALUES (?1, ?2) ON CONFLICT DO NOTHING",
        "INSERT INTO code_symbols VALUES (1, 'w')",
        "INSERT INTO \\\"code_symbols\\\" (workspace) VALUES (?1)",
        "INSERT INTO main.code_symbols (workspace) VALUES (?1)",
        "INSERT INTO code_symbols \\\n    (org_id_shadow, workspace) VALUES (?1, ?2)",
        "INSERT INTO code_symbols (workspace) SELECT workspace FROM other",
    ];
    for sql in bad {
        let (found, seen) = insert_findings("demo.rs", &format!("let q = \"{sql}\";"), &keyed);
        assert_eq!((found.len(), seen), (1, 1), "{sql}: {found:?}");
    }
    let good = [
        "INSERT INTO code_symbols (org_id, workspace) VALUES (?1, ?2)",
        "INSERT OR REPLACE INTO code_symbols \\\n    (workspace, org_id) VALUES (?1, ?2)",
        "INSERT INTO inbound_deliveries (org_id, source) SELECT 'default', source FROM old",
        // Not a keyed tenant table, a longer name, or a name built at run time.
        "INSERT INTO tasks (title) VALUES (?1)",
        "INSERT INTO code_symbols_extra (workspace) VALUES (?1)",
        "INSERT INTO {table} (workspace) VALUES (?1)",
        // Not a statement.
        "REINSERT INTO code_symbols (workspace)",
    ];
    for sql in good {
        let (found, _) = insert_findings("demo.rs", &format!("let q = \"{sql}\";"), &keyed);
        assert!(found.is_empty(), "{sql}: {found:?}");
    }
    // A trigger body is checked the same way.
    let body =
        "CREATE TRIGGER t AFTER UPDATE ON x BEGIN INSERT INTO code_symbols (workspace) VALUES (1); END";
    assert_eq!(insert_findings("trigger t", body, &keyed).0.len(), 1);
}

/// Every I5 reference argument, derived from the registered parts: the
/// credentials family (I5a), the work family and the parts of the crates
/// owning `memory`, `deliverable_releases` and `orgs` (I5b), the messaging
/// family (I5c), the organization registry (I5d), and any reference part
/// registered after them.
fn reference_args() -> Vec<&'static str> {
    ua_store::principal_refs::reference_parts(&ua_tools::schema_parts())
        .into_iter()
        .flat_map(|p| p.args.iter().copied())
        .collect()
}

/// Review S1 (#205): I6's backfill covers every label-resolved reference of
/// every registered reference part, derived from the registered parts rather
/// than a hand-picked list, so a reference part added in any crate cannot
/// escape it; and it backfills nothing no registered part resolves.
/// Writer-passed (`:passed`) references and `org:` arguments are never
/// backfilled.
#[test]
fn the_backfill_covers_every_registered_label_resolved_reference() {
    let backfilled: Vec<&str> = ua_store::principal_backfill::BACKFILL_REFS
        .iter()
        .map(|a| a.split_once('~').map_or(*a, |(r, _)| r))
        .collect();
    let resolved: Vec<&str> =
        reference_args().into_iter().filter(|a| !a.starts_with("org:") && !a.contains(":passed")).collect();
    for arg in &resolved {
        assert!(backfilled.contains(arg), "{arg} is label-resolved and must be backfilled");
    }
    for arg in &backfilled {
        assert!(resolved.contains(arg), "{arg} is backfilled but no registered part resolves it");
    }
    assert_eq!(resolved.len(), backfilled.len(), "each reference once");
}

/// The derivation finds every identity reference part: each registered
/// `identity.v1.*` part after I4's own two is one, except I6's backfill,
/// which reads the reference parts rather than being one, and M1's
/// `identity.v1.people`, which rewrites their pair checks and adds no
/// reference; and its arguments are in [`reference_args`].
#[test]
fn every_registered_identity_reference_part_is_derived() {
    let found: Vec<&str> =
        ua_store::principal_refs::reference_parts(&ua_tools::schema_parts()).iter().map(|p| p.name).collect();
    let identity: Vec<&str> = ua_tools::schema_parts()
        .iter()
        .map(|p| p.name)
        .filter(|n| n.starts_with("identity.v1."))
        .filter(|n| {
            ![
                ua_store::principals::STORE_PART_NAME,
                ua_store::principals::PRINCIPALS_PART_NAME,
                ua_store::principal_backfill::BACKFILL_PART_NAME,
                ua_store::principal_refs::PEOPLE_PART_NAME,
            ]
            .contains(n)
        })
        .collect();
    assert_eq!(found, identity);
    let args = reference_args();
    for arg in
        ua_store::principal_refs::REGISTRY_REFS.iter().chain(ua_store::principal_refs::CREDENTIALS_REFS)
    {
        assert!(args.contains(arg), "{arg}");
    }
}

/// What is wrong with the reference ids on this schema; empty when each
/// carries its agreement check on a table whose organization is fixed.
fn reference_gaps(conn: &Connection) -> Vec<String> {
    let mut out = Vec::new();
    for (table, column) in ua_store::principal_refs::reference_columns(&reference_args()) {
        if column.ends_with("_kind") {
            continue;
        }
        for suffix in ["org_parent", "org_parent_update"] {
            let trigger = format!("{table}_{column}_{suffix}");
            if !has_trigger(conn, &table, &trigger) {
                out.push(format!("{table}.{column}: no {trigger} trigger"));
            }
        }
        let own_org = table == "orgs" || table == "oauth_codes" || table == "oauth_tokens";
        if !own_org && !has_trigger(conn, &table, &format!("{table}_org_immutable")) {
            out.push(format!("{table}.{column}: its table's org_id can move"));
        }
    }
    out
}

#[test]
fn every_reference_id_keeps_its_agreement_check() {
    let conn = schema();
    assert!(reference_args().len() > 30, "the I5 parts' references are listed");
    assert_eq!(reference_gaps(&conn), Vec::<String>::new());
    conn.execute_batch("DROP TRIGGER approvals_resolved_by_id_org_parent_update;").unwrap();
    assert_eq!(
        reference_gaps(&conn),
        ["approvals.resolved_by_id: no approvals_resolved_by_id_org_parent_update trigger"]
    );
    conn.execute_batch("DROP TRIGGER tasks_org_immutable;").unwrap();
    assert_eq!(reference_gaps(&conn).len(), 3, "both task references and the dropped check");
    // The registry's pairs (I5d) lean on the tenant trigger
    // `organization.v1.registry.tenant` generates.
    conn.execute_batch("DROP TRIGGER org_role_grants_org_immutable;").unwrap();
    let gaps = reference_gaps(&conn);
    for want in [
        "org_role_grants.principal_id: its table's org_id can move",
        "org_role_grants.added_by_id: its table's org_id can move",
    ] {
        assert!(gaps.iter().any(|g| g == want), "{want}: {gaps:?}");
    }
}

/// Hub #2872: a guard's identity terms are fixed when the trigger is created.
/// A part that runs after the guard parts and adds a UNIQUE index to a guarded
/// table (here a hub-wide unique `offices.slug`, which a replace could then
/// collide on across organizations) leaves that index out of both guards. The
/// trigger still exists, so only the coverage check, which reads the identities
/// from the live schema, fails.
#[test]
fn a_unique_index_added_after_the_guards_fails_the_coverage_check() {
    const LATER: ua_store::SchemaPart = ua_store::SchemaPart {
        name: "synthetic.v1.offices_slug",
        sql: "CREATE UNIQUE INDEX offices_slug_global ON offices (slug);",
    };
    let mut parts = released_parts();
    parts.push(LATER.into());
    let mut conn = Connection::open_in_memory().unwrap();
    ua_store::schema::apply(&mut conn, &parts).unwrap();
    let found = problems(&conn, &lists());
    assert_eq!(
        found,
        [
            "offices: tenant table with offices_org_no_move does not cover its unique index offices_slug_global \
             (no `(slug) = (new.slug)`)",
            "offices: tenant table with offices_org_no_move_update does not cover its unique index \
             offices_slug_global (no `(slug) = (new.slug)`)",
        ]
    );
    // The remedy: a refresh part after the one that added the index.
    let refresh = ua_store::org::no_move_refresh_part("synthetic.v1.no_move_refresh");
    ua_store::schema::apply(&mut conn, &[refresh]).unwrap();
    assert_eq!(problems(&conn, &lists()), Vec::<String>::new());
}

/// A missing update guard is a gap of its own, like a missing insert guard.
#[test]
fn a_tenant_table_without_its_update_guard_fails() {
    let conn = schema();
    conn.execute_batch("DROP TRIGGER tasks_org_no_move_update;").unwrap();
    assert_eq!(problems(&conn, &lists()), ["tasks: tenant table with no tasks_org_no_move_update trigger"]);
}

/// A part that rebuilds a guarded table (drop and create) after the guard parts
/// drops every trigger on it. On a fresh schema this test sees the missing
/// guards; on an existing database nothing re-creates them, because the guard
/// parts are recorded and never run again: only re-running guard creation does.
/// No part in `schema_parts` runs after the guard parts today; this pins what
/// one that rebuilt a table would need.
#[test]
fn a_table_rebuilt_after_the_guard_parts_loses_its_guards_until_guard_creation_runs_again() {
    let conn = schema();
    let saved = |kind: &str| -> Vec<String> {
        conn.prepare(
            "SELECT sql FROM sqlite_master WHERE type = ?1 AND tbl_name = 'offices' AND sql IS NOT NULL",
        )
        .unwrap()
        .query_map([kind], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
    };
    let create: String = conn
        .query_row("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'offices'", [], |r| {
            r.get(0)
        })
        .unwrap();
    let (indexes, triggers) = (saved("index"), saved("trigger"));
    conn.execute_batch("PRAGMA foreign_keys = OFF; DROP TABLE offices;").unwrap();
    conn.execute_batch(&create).unwrap();
    for sql in indexes.iter().chain(triggers.iter().filter(|t| !t.contains("_org_no_move"))) {
        conn.execute_batch(sql).unwrap();
    }
    assert_eq!(
        problems(&conn, &lists()),
        [
            "offices: tenant table with no offices_org_no_move trigger",
            "offices: tenant table with no offices_org_no_move_update trigger",
        ]
    );
    for part in [ua_store::org::NO_MOVE_PART, ua_store::org::NO_MOVE_UPDATE_PART] {
        (part.run)(&conn, part.args).unwrap();
    }
    assert_eq!(problems(&conn, &lists()), Vec::<String>::new());
}

/// The coverage check reads every identity shape the guarded tables have: a
/// primary key, a rowid, a plain, `COLLATE`, partial and expression UNIQUE
/// index. Each check here must find its fragment in both guards; a shape the
/// reader got wrong would fail `every_table_is_classified` instead.
#[test]
fn the_coverage_check_reads_every_identity_shape_in_the_schema() {
    let conn = schema();
    let has = |table: &str, what: &str| identity_terms(&conn, table).iter().any(|(w, _)| w == what);
    assert!(has("tasks", "primary key"));
    assert!(has("offices", "rowid"));
    assert!(has("message_index", "unique index sqlite_autoindex_message_index_2"));
    assert!(has("task_holds", "unique index idx_task_holds_active_root"));
    assert!(has("graph_edges", "unique index idx_graph_edges_depends_on_dep_id"));
    let terms = identity_terms(&conn, "deliverable_releases");
    let collate =
        terms.iter().find(|(w, _)| w == "unique index idx_deliverable_releases_active_destination").unwrap();
    assert!(collate.1.iter().any(|f| f.contains("collate nocase")), "{collate:?}");
}

/// Scoped recall (task #2847, `docs/memory.md`): every production insert
/// into `memory` names its organization and its scope columns. The column
/// default is the narrowest tier and a `private` row needs an owner, so a
/// writer that forgot them would fail at run time; this fails it at review.
#[test]
fn every_insert_into_memory_names_its_scope_columns() {
    const NEED: [&str; 5] = ["org_id", "visibility", "owner_type", "owner_id", "owner_verified"];
    let mut found = Vec::new();
    let mut seen = 0;
    for (path, src) in &support::sources() {
        let path = path.display().to_string();
        let text = support::without_tests_raw(src);
        for (at, pat) in text.match_indices("INTO memory") {
            let rest = &text[at + pat.len()..];
            // `memory_fts`, `memory_versions`, ... are other tables.
            if rest.starts_with(|c: char| c == '_' || c.is_alphanumeric()) {
                continue;
            }
            seen += 1;
            let cols: String = rest.chars().take_while(|&c| c != ')').collect();
            for col in NEED {
                let named = cols.split(|c: char| !(c == '_' || c.is_alphanumeric())).any(|w| w == col);
                if !named {
                    found.push(format!(
                        "{path}:{}: INSERT INTO memory without {col}",
                        support::line_of(&text, at)
                    ));
                }
            }
        }
    }
    assert!(found.is_empty(), "{}", found.join("\n"));
    assert!(seen >= 1, "saw no insert into memory: the scan is broken");
}
