//! Node rows keyed by the node's id, inside its organization
//! (`docs/identity-migration.md`, slice I8b, the second contract step of
//! `#2790`).
//!
//! One standalone procedure part, [`NODES_REBUILD_PART`]
//! (`identity.v2.nodes.rebuild`), on the steps slice I8a wrote for agents
//! ([`crate::principal_rebuild`], which says what is kept and compared). In
//! one transaction it rebuilds three tables whose key was led by a hub-wide
//! node name:
//!
//! | Table | Key before | Key after |
//! |---|---|---|
//! | `nodes` | `node` | `node_id`, beside I4's unique `(org_id, node NOCASE)` |
//! | `node_claim_ops` | `(node, op_id)` | `(org_id, node, op_id)` |
//! | `node_acceptance` | `node` | `(org_id, node)` |
//!
//! `harness_config_report_window` needs nothing: `harness_config.v3.tenant_keys`
//! already keyed it by `(org_id, node)`.
//!
//! What held the old hub-wide key changes:
//!
//! - **The no-move guards** of the three tables are generated again.
//! - **`nodes_replace_refused` / `nodes_rename_replace_refused`** look for a
//!   stranded name in the row's own organization only.
//! - **The node half of twelve `*_org_parent` triggers** is gone
//!   ([`NODE_PARENTS`]): six of `node_queue.v2.org_scope` and six of
//!   `agents.v2.org_scope`. They refuse a row whose node name another
//!   organization's node holds, whether or not the row's own organization has
//!   that node too, so once two organizations held one name neither could
//!   queue, claim, accept, mint a node credential or wake a session through
//!   it. All twelve keep their task, run, item and session tests. I5's
//!   `*_node_id_org_parent` triggers check the id each row carries inside the
//!   row's organization.
//! - **`nodes_node_id`**, the unique index on what is now the primary key, is
//!   replaced by the key itself. `idx_nodes_node` leads with the name, so it
//!   serves the exact lookups the old key served, both inside an organization
//!   and across the hub.
//!
//! **The keys may repeat a name; the hub does not yet.** Node names stay one
//! hub-wide namespace until slice I9: `node_register` and `ua import` refuse a
//! name another organization's node holds.
//!
//! **Names lead the two dependent keys**, for the reasons I8a gives: a claim
//! or an acceptance row whose node was forgotten before the backfill has no
//! id, and SQLite counts `NULL`s in a key as different. **`nodes.node_id`
//! stays nullable** for `ua import`, which inserts first and mints after.
//!
//! The part has no down-migration. An older build refuses a database that
//! records it, so rollback is a restore of the backup taken before it.

use rusqlite::Connection;

use crate::principal_rebuild::{Plan, Rebuild, run_plan};
use crate::schema::Procedure;

/// The name of [`NODES_REBUILD_PART`].
pub const NODES_REBUILD_PART_NAME: &str = "identity.v2.nodes.rebuild";

/// `identity.v2.nodes.rebuild` (see the module comment). Standalone, like
/// [`crate::principal_rebuild::AGENTS_REBUILD_PART`]; a re-run after a crash
/// between its commit and the part's record finds the new keys and changes
/// nothing.
pub const NODES_REBUILD_PART: Procedure = Procedure {
    name: NODES_REBUILD_PART_NAME,
    version: 1,
    standalone: true,
    run: rebuild_nodes,
    args: &["nodes", "node_claim_ops", "node_acceptance"],
};

fn rebuild_nodes(conn: &Connection, _: &'static [&'static str]) -> anyhow::Result<String> {
    run_plan(conn, &NODES)
}

const NODES: Plan = Plan {
    part: NODES_REBUILD_PART_NAME,
    tables: &REBUILDS,
    name_parents: &NODE_PARENTS,
    stranded: &STRANDED,
};

const REBUILDS: [Rebuild; 3] = [
    Rebuild {
        table: "nodes",
        body: "(
    node TEXT NOT NULL,
    agent TEXT NOT NULL,
    facts_json TEXT NOT NULL DEFAULT '{}',
    version TEXT,
    registered_at TEXT NOT NULL,
    last_heartbeat TEXT,
    heartbeat_floor TEXT,
    retired_at TEXT,
    retired_by TEXT,
    retired_reason TEXT,
    updated_at TEXT NOT NULL,
    org_id TEXT NOT NULL DEFAULT 'default',
    node_id TEXT PRIMARY KEY,
    agent_id TEXT
)",
        columns: &[
            "node",
            "agent",
            "facts_json",
            "version",
            "registered_at",
            "last_heartbeat",
            "heartbeat_floor",
            "retired_at",
            "retired_by",
            "retired_reason",
            "updated_at",
            "org_id",
            "node_id",
            "agent_id",
        ],
        old_key: &["node"],
        new_key: &["node_id"],
        drop_indexes: &["nodes_node_id"],
        add_indexes: &[("idx_nodes_node", "CREATE INDEX idx_nodes_node ON nodes (node, org_id)")],
    },
    Rebuild {
        table: "node_claim_ops",
        body: "(
    node TEXT NOT NULL,
    op_id TEXT NOT NULL,
    identity TEXT NOT NULL,
    issued_at INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending','bound','no_claim')),
    reason TEXT,
    item_id TEXT,
    attempt INTEGER,
    snapshot_json TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    fence_expires_at INTEGER NOT NULL,
    org_id TEXT NOT NULL DEFAULT 'default',
    node_id TEXT,
    agent_id TEXT,
    PRIMARY KEY (org_id, node, op_id),
    CHECK ((state = 'bound') = (item_id IS NOT NULL AND attempt IS NOT NULL AND snapshot_json IS NOT NULL))
)",
        columns: &[
            "node",
            "op_id",
            "identity",
            "issued_at",
            "state",
            "reason",
            "item_id",
            "attempt",
            "snapshot_json",
            "created_at",
            "updated_at",
            "fence_expires_at",
            "org_id",
            "node_id",
            "agent_id",
        ],
        old_key: &["node", "op_id"],
        new_key: &["org_id", "node", "op_id"],
        drop_indexes: &[],
        add_indexes: &[],
    },
    Rebuild {
        table: "node_acceptance",
        body: "(
    node TEXT NOT NULL,
    run_id TEXT NOT NULL,
    agent TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending','accepted','failed')),
    complete_item_id TEXT,
    cancel_item_id TEXT,
    checks_json TEXT NOT NULL DEFAULT '{}',
    reason TEXT,
    code_sha TEXT,
    started_by TEXT NOT NULL,
    started_at TEXT NOT NULL,
    evaluated_at TEXT,
    accepted_at TEXT,
    attested_by TEXT,
    attestation_ref TEXT,
    updated_at TEXT NOT NULL,
    org_id TEXT NOT NULL DEFAULT 'default',
    node_id TEXT,
    agent_id TEXT,
    PRIMARY KEY (org_id, node)
)",
        columns: &[
            "node",
            "run_id",
            "agent",
            "state",
            "complete_item_id",
            "cancel_item_id",
            "checks_json",
            "reason",
            "code_sha",
            "started_by",
            "started_at",
            "evaluated_at",
            "accepted_at",
            "attested_by",
            "attestation_ref",
            "updated_at",
            "org_id",
            "node_id",
            "agent_id",
        ],
        old_key: &["node"],
        new_key: &["org_id", "node"],
        drop_indexes: &[],
        add_indexes: &[],
    },
];

/// The twelve triggers that test a node name against every other
/// organization, each without that test. `session_credentials`' two lost
/// their agent label test to slice I8a.
const NODE_PARENTS: [(&str, Option<&str>); 12] = [
    (
        "node_dispatch_org_parent",
        Some(
            "CREATE TRIGGER node_dispatch_org_parent BEFORE INSERT ON node_dispatch
WHEN EXISTS (SELECT 1 FROM tasks WHERE id = NEW.task_id AND org_id IS NOT NEW.org_id)
  OR EXISTS (SELECT 1 FROM dispatch_runs WHERE run_id = NEW.run_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'task or run belongs to another organization'); END",
        ),
    ),
    (
        "node_dispatch_org_parent_update",
        Some(
            "CREATE TRIGGER node_dispatch_org_parent_update BEFORE UPDATE OF task_id, run_id ON node_dispatch
WHEN EXISTS (SELECT 1 FROM tasks WHERE id = NEW.task_id AND org_id IS NOT NEW.org_id)
  OR EXISTS (SELECT 1 FROM dispatch_runs WHERE run_id = NEW.run_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'task or run belongs to another organization'); END",
        ),
    ),
    (
        "node_acceptance_org_parent",
        Some(
            "CREATE TRIGGER node_acceptance_org_parent BEFORE INSERT ON node_acceptance
WHEN EXISTS (SELECT 1 FROM node_dispatch WHERE id IN (NEW.complete_item_id, NEW.cancel_item_id)
             AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'item belongs to another organization'); END",
        ),
    ),
    (
        "node_acceptance_org_parent_update",
        Some(
            "CREATE TRIGGER node_acceptance_org_parent_update
BEFORE UPDATE OF complete_item_id, cancel_item_id ON node_acceptance
WHEN EXISTS (SELECT 1 FROM node_dispatch WHERE id IN (NEW.complete_item_id, NEW.cancel_item_id)
             AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'item belongs to another organization'); END",
        ),
    ),
    (
        "node_claim_ops_org_parent",
        Some(
            "CREATE TRIGGER node_claim_ops_org_parent BEFORE INSERT ON node_claim_ops
WHEN EXISTS (SELECT 1 FROM node_dispatch WHERE id = NEW.item_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'item belongs to another organization'); END",
        ),
    ),
    (
        "node_claim_ops_org_parent_update",
        Some(
            "CREATE TRIGGER node_claim_ops_org_parent_update BEFORE UPDATE OF item_id ON node_claim_ops
WHEN EXISTS (SELECT 1 FROM node_dispatch WHERE id = NEW.item_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'item belongs to another organization'); END",
        ),
    ),
    (
        "session_credentials_org_parent",
        Some(
            "CREATE TRIGGER session_credentials_org_parent BEFORE INSERT ON session_credentials
WHEN EXISTS (SELECT 1 FROM node_dispatch WHERE id = NEW.item_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'item belongs to another organization'); END",
        ),
    ),
    (
        "session_credentials_org_parent_update",
        Some(
            "CREATE TRIGGER session_credentials_org_parent_update BEFORE UPDATE OF item_id ON session_credentials
WHEN EXISTS (SELECT 1 FROM node_dispatch WHERE id = NEW.item_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'item belongs to another organization'); END",
        ),
    ),
    (
        "session_wake_org_parent",
        Some(
            "CREATE TRIGGER session_wake_org_parent BEFORE INSERT ON session_wake
WHEN EXISTS (SELECT 1 FROM agent_sessions WHERE id = NEW.session_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'session belongs to another organization'); END",
        ),
    ),
    (
        "session_wake_org_parent_update",
        Some(
            "CREATE TRIGGER session_wake_org_parent_update BEFORE UPDATE OF session_id ON session_wake
WHEN EXISTS (SELECT 1 FROM agent_sessions WHERE id = NEW.session_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'session belongs to another organization'); END",
        ),
    ),
    (
        "session_wake_offers_org_parent",
        Some(
            "CREATE TRIGGER session_wake_offers_org_parent BEFORE INSERT ON session_wake_offers
WHEN EXISTS (SELECT 1 FROM agent_sessions WHERE id = NEW.session_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'session belongs to another organization'); END",
        ),
    ),
    (
        "session_wake_offers_org_parent_update",
        Some(
            "CREATE TRIGGER session_wake_offers_org_parent_update BEFORE UPDATE OF session_id ON session_wake_offers
WHEN EXISTS (SELECT 1 FROM agent_sessions WHERE id = NEW.session_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'session belongs to another organization'); END",
        ),
    ),
];

/// I4's two stranded-name checks, scoped to the row's organization.
const STRANDED: [(&str, &str); 2] = [
    (
        "nodes_replace_refused",
        "CREATE TRIGGER nodes_replace_refused AFTER INSERT ON nodes
WHEN EXISTS (SELECT 1 FROM principal_names p
             WHERE p.org_id = NEW.org_id AND p.kind = 'node' AND p.to_at IS NULL AND p.label = NEW.node
               AND NOT EXISTS (SELECT 1 FROM nodes n WHERE n.node_id = p.id))
BEGIN SELECT RAISE(ABORT, 'stranded: the name has an open principal_names interval whose row is gone (a REPLACE in SQL removed it); replacing a node row is not supported'); END",
    ),
    (
        "nodes_rename_replace_refused",
        "CREATE TRIGGER nodes_rename_replace_refused AFTER UPDATE OF node ON nodes
WHEN EXISTS (SELECT 1 FROM principal_names p
             WHERE p.org_id = NEW.org_id AND p.kind = 'node' AND p.to_at IS NULL AND p.label = NEW.node
               AND NOT EXISTS (SELECT 1 FROM nodes n WHERE n.node_id = p.id))
BEGIN SELECT RAISE(ABORT, 'stranded: the name has an open principal_names interval whose row is gone (a REPLACE in SQL removed it); replacing a node row is not supported'); END",
    ),
];
