//! Principal ids and the name timeline (`docs/identity-migration.md`, slice
//! I4, the expand step of `#2790`).
//!
//! Two schema parts, registered by `ua-tools` after the agent and node
//! families' organization parts:
//!
//! - [`STORE_PART`] (`identity.v1.store`, static): `principal_names`, the
//!   append-only timeline of which name each principal held when, with its
//!   organization triggers and the triggers that make it append-and-close
//!   only. It lives here, beside the ledger whose legacy labels resolve
//!   through it (slice I7e).
//! - [`PRINCIPALS_PART`] (`identity.v1.principals`, a procedure):
//!   `agents.agent_id` and `nodes.node_id` (nullable: existing rows get
//!   theirs from the backfill, slice I6), a unique index on each, the
//!   immutability triggers, the org-local case-insensitive name indexes
//!   beside the still hub-wide primary keys, and the triggers that open and
//!   close a `principal_names` interval whenever a row carrying an id is
//!   inserted, renamed or deleted. It refuses, naming each row pair by
//!   organization and rowid, while two rows of one organization spell one
//!   name in two letter cases.
//!
//! The procedure is pure SQL over `ua-tools`' tables, so it lives in
//! `ua-store` as `ua_store::org::tenant_part` does (`docs/store.md`, "What
//! stays raw"). Writers mint an id with [`mint_agent_id`] / [`mint_node_id`]
//! and name it in their `INSERT`; the triggers write the timeline in the same
//! statement, so no writer can create a principal without its interval.
//! Reads do not switch to ids here (slice I7).

use std::fmt;

use anyhow::bail;
use rusqlite::{Connection, OptionalExtension};
use serde::Serialize;

use ua_core::names::{AgentId, NodeId};

use crate::schema::{Procedure, SchemaPart};

/// The name of [`STORE_PART`].
pub const STORE_PART_NAME: &str = "identity.v1.store";
/// The name of [`PRINCIPALS_PART`].
pub const PRINCIPALS_PART_NAME: &str = "identity.v1.principals";

/// `principal_names` and its triggers. Born tenant-scoped (`org_id NOT
/// NULL`, the generated-style `*_org_exists` / `*_org_immutable` triggers).
///
/// Rows are appended and closed, never rewritten: an update may only set a
/// `NULL` `to_at`, once; a delete is refused; an insert that would replace a
/// row (`INSERT OR REPLACE` on `seq` or on an open interval, which would
/// delete the old row without firing the delete trigger) is refused. At most
/// one open interval per name and per principal (the two partial unique
/// indexes). `from_at` `NULL` means held before the migration, start unknown
/// (slice I6); `to_at` `NULL` means still held.
pub const STORE_PART: SchemaPart = SchemaPart {
    name: STORE_PART_NAME,
    sql: "
CREATE TABLE principal_names (
    seq      INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id   TEXT NOT NULL,
    kind     TEXT NOT NULL CHECK (kind IN ('agent','node','user')),
    id       TEXT NOT NULL,
    label    TEXT NOT NULL COLLATE NOCASE,
    from_at  TEXT,
    to_at    TEXT
);
CREATE INDEX principal_names_by_id ON principal_names (org_id, kind, id);
CREATE INDEX principal_names_by_label ON principal_names (org_id, kind, label, from_at);
CREATE UNIQUE INDEX principal_names_open_label ON principal_names (org_id, kind, label) WHERE to_at IS NULL;
CREATE UNIQUE INDEX principal_names_open_id ON principal_names (org_id, kind, id) WHERE to_at IS NULL;
CREATE INDEX principal_names_by_kind_id ON principal_names (kind, id);
CREATE INDEX principal_names_by_kind_label ON principal_names (kind, label);
CREATE TRIGGER principal_names_org_exists BEFORE INSERT ON principal_names
WHEN NOT EXISTS (SELECT 1 FROM orgs WHERE id = NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'unknown organization'); END;
CREATE TRIGGER principal_names_org_immutable BEFORE UPDATE OF org_id ON principal_names
WHEN OLD.org_id IS NOT NULL AND NEW.org_id IS NOT OLD.org_id
BEGIN SELECT RAISE(ABORT, 'org_id cannot change'); END;
CREATE TRIGGER principal_names_no_replace BEFORE INSERT ON principal_names
WHEN EXISTS (SELECT 1 FROM principal_names WHERE seq = NEW.seq)
  OR (NEW.to_at IS NULL AND EXISTS (
        SELECT 1 FROM principal_names p
        WHERE p.org_id = NEW.org_id AND p.kind = NEW.kind AND p.to_at IS NULL
          AND (p.id = NEW.id OR p.label = NEW.label)))
BEGIN SELECT RAISE(ABORT, 'stranded: an open principal_names interval already holds this name or id; intervals are appended and closed, never replaced'); END;
CREATE TRIGGER principal_names_append_open BEFORE INSERT ON principal_names
WHEN NEW.to_at IS NOT NULL
  OR (NEW.from_at IS NOT NULL
      AND (typeof(NEW.from_at) IS NOT 'text'
           OR NEW.from_at NOT GLOB '[0-9][0-9][0-9][0-9]-[01][0-9]-[0-3][0-9]T[0-2][0-9]:[0-5][0-9]:[0-6][0-9]+00:00'))
BEGIN SELECT RAISE(ABORT, 'principal_names intervals are appended open (to_at NULL), with from_at NULL or a timestamp in the storage form YYYY-MM-DDTHH:MM:SS+00:00'); END;
CREATE TRIGGER principal_names_to_at_shape BEFORE UPDATE OF to_at ON principal_names
WHEN typeof(NEW.to_at) IS NOT 'text'
  OR NEW.to_at NOT GLOB '[0-9][0-9][0-9][0-9]-[01][0-9]-[0-3][0-9]T[0-2][0-9]:[0-5][0-9]:[0-6][0-9]+00:00'
BEGIN SELECT RAISE(ABORT, 'principal_names to_at must be a timestamp in the storage form YYYY-MM-DDTHH:MM:SS+00:00'); END;
CREATE TRIGGER principal_names_close_before_start BEFORE UPDATE OF to_at ON principal_names
WHEN OLD.from_at IS NOT NULL AND NEW.to_at < OLD.from_at
BEGIN SELECT RAISE(ABORT, 'clock skew: a principal_names interval cannot close before it opened (to_at < from_at); the hub clock is behind the row''s creation time'); END;
CREATE TRIGGER principal_names_append_only BEFORE UPDATE ON principal_names
WHEN NEW.seq IS NOT OLD.seq OR NEW.org_id IS NOT OLD.org_id OR NEW.kind IS NOT OLD.kind
  OR NEW.id IS NOT OLD.id OR NEW.label IS NOT OLD.label COLLATE BINARY
  OR NEW.from_at IS NOT OLD.from_at OR OLD.to_at IS NOT NULL OR NEW.to_at IS NULL
BEGIN SELECT RAISE(ABORT, 'principal_names is appended and closed, never rewritten'); END;
CREATE TRIGGER principal_names_no_delete BEFORE DELETE ON principal_names
BEGIN SELECT RAISE(ABORT, 'principal_names is appended and closed, never rewritten'); END;
",
};

/// The procedure part. Version 1, no arguments: the SQL it runs is fixed
/// except for the two `ADD COLUMN`s, which it skips where the column
/// already exists.
pub const PRINCIPALS_PART: Procedure =
    Procedure { name: PRINCIPALS_PART_NAME, version: 1, standalone: false, run: principals, args: &[] };

/// The time a trigger stamps, in the storage form of `ua_core::time::now`.
macro_rules! sql_now {
    () => {
        "strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now')"
    };
}

/// The fixed DDL of [`PRINCIPALS_PART`], after its columns exist.
///
/// - `<table>_<col>` unique: an id names one row hub-wide (`NULL`s allowed
///   until the contract step, I8; for `agents` it is the primary key since
///   I8a, `crate::principal_rebuild`).
/// - `<table>_org_<name>_nocase` unique: the org-local, case-insensitive name
///   key beside the hub-wide primary key, which stays until I8 (I8a for
///   `agents`).
/// - `<table>_<col>_immutable`: an id, once set, never changes (`NULL` may be
///   filled once, by the backfill).
/// - `<table>_<col>_spent`: an id already in the timeline is never issued to
///   a new row (§2: a deleted row's id stays spent).
/// - `<table>_name_open` / `_name_rename` / `_name_close`: the timeline, in
///   the writing statement. An insert carrying an id opens an interval from
///   the row's own creation time; a rename closes it and opens the new name;
///   a delete (forget) closes it. A row without an id writes nothing.
/// - `<table>_replace_refused` / `<table>_rename_replace_refused`: replacing a
///   principal row is not a supported write. `REPLACE` (or `INSERT OR
///   REPLACE`, `UPDATE OR REPLACE`) deletes the conflicting row without firing
///   its delete trigger, because `recursive_triggers` is off, which would
///   leave its interval open with no row. These refuse the write when, after
///   it, an open interval under the written name belongs to no row, whether
///   the new row carries an id or not.
///
/// Interval stamps do not come from `Config.clock`: `from_at` is the writer's
/// `created_at` / `registered_at`; a close or rename stamps SQLite's `now`.
/// No reader may assume `to_at >= from_at`; `principal_names_close_before_start`
/// refuses a close stamped before its interval's start (`clock skew`).
///
/// - `<table>_no_rowid_update`: a principal row's rowid never changes. An
///   `UPDATE OR REPLACE … SET rowid` would otherwise delete the row it
///   collides with without its delete trigger, stranding that interval.
/// - `<table>_<col>_immutable` also refuses filling a `NULL` id with an id the
///   timeline has spent or another row holds, so neither a backfill nor an
///   `UPDATE OR REPLACE` can reissue or move an id.
const PRINCIPALS_DDL: &str = concat!(
    "
CREATE UNIQUE INDEX agents_agent_id ON agents (agent_id);
CREATE UNIQUE INDEX nodes_node_id ON nodes (node_id);
CREATE UNIQUE INDEX agents_org_label_nocase ON agents (org_id, label COLLATE NOCASE);
CREATE UNIQUE INDEX nodes_org_node_nocase ON nodes (org_id, node COLLATE NOCASE);
CREATE TRIGGER agents_agent_id_immutable BEFORE UPDATE OF agent_id ON agents
WHEN NEW.agent_id IS NOT OLD.agent_id
  AND (OLD.agent_id IS NOT NULL
       OR EXISTS (SELECT 1 FROM principal_names WHERE kind = 'agent' AND id = NEW.agent_id)
       OR EXISTS (SELECT 1 FROM agents WHERE agent_id = NEW.agent_id))
BEGIN SELECT RAISE(ABORT, 'agent_id cannot change, and an issued id is never given to another row'); END;
CREATE TRIGGER agents_no_rowid_update BEFORE UPDATE ON agents
WHEN OLD.rowid IS NOT NEW.rowid
BEGIN SELECT RAISE(ABORT, 'an agent row''s rowid cannot change'); END;
CREATE TRIGGER nodes_node_id_immutable BEFORE UPDATE OF node_id ON nodes
WHEN NEW.node_id IS NOT OLD.node_id
  AND (OLD.node_id IS NOT NULL
       OR EXISTS (SELECT 1 FROM principal_names WHERE kind = 'node' AND id = NEW.node_id)
       OR EXISTS (SELECT 1 FROM nodes WHERE node_id = NEW.node_id))
BEGIN SELECT RAISE(ABORT, 'node_id cannot change, and an issued id is never given to another row'); END;
CREATE TRIGGER nodes_no_rowid_update BEFORE UPDATE ON nodes
WHEN OLD.rowid IS NOT NEW.rowid
BEGIN SELECT RAISE(ABORT, 'a node row''s rowid cannot change'); END;
CREATE TRIGGER agents_agent_id_spent BEFORE INSERT ON agents
WHEN NEW.agent_id IS NOT NULL
  AND EXISTS (SELECT 1 FROM principal_names WHERE kind = 'agent' AND id = NEW.agent_id)
BEGIN SELECT RAISE(ABORT, 'agent_id was issued before; ids are never reused'); END;
CREATE TRIGGER nodes_node_id_spent BEFORE INSERT ON nodes
WHEN NEW.node_id IS NOT NULL
  AND EXISTS (SELECT 1 FROM principal_names WHERE kind = 'node' AND id = NEW.node_id)
BEGIN SELECT RAISE(ABORT, 'node_id was issued before; ids are never reused'); END;
CREATE TRIGGER agents_replace_refused AFTER INSERT ON agents
WHEN EXISTS (SELECT 1 FROM principal_names p
             WHERE p.kind = 'agent' AND p.to_at IS NULL AND p.label = NEW.label
               AND (p.org_id = NEW.org_id OR p.label = NEW.label COLLATE BINARY)
               AND NOT EXISTS (SELECT 1 FROM agents a WHERE a.agent_id = p.id))
BEGIN SELECT RAISE(ABORT, 'stranded: the name has an open principal_names interval whose row is gone (a REPLACE in SQL removed it); replacing an agent row is not supported'); END;
CREATE TRIGGER agents_rename_replace_refused AFTER UPDATE OF label ON agents
WHEN EXISTS (SELECT 1 FROM principal_names p
             WHERE p.kind = 'agent' AND p.to_at IS NULL AND p.label = NEW.label
               AND (p.org_id = NEW.org_id OR p.label = NEW.label COLLATE BINARY)
               AND NOT EXISTS (SELECT 1 FROM agents a WHERE a.agent_id = p.id))
BEGIN SELECT RAISE(ABORT, 'stranded: the name has an open principal_names interval whose row is gone (a REPLACE in SQL removed it); replacing an agent row is not supported'); END;
CREATE TRIGGER nodes_replace_refused AFTER INSERT ON nodes
WHEN EXISTS (SELECT 1 FROM principal_names p
             WHERE p.kind = 'node' AND p.to_at IS NULL AND p.label = NEW.node
               AND (p.org_id = NEW.org_id OR p.label = NEW.node COLLATE BINARY)
               AND NOT EXISTS (SELECT 1 FROM nodes n WHERE n.node_id = p.id))
BEGIN SELECT RAISE(ABORT, 'stranded: the name has an open principal_names interval whose row is gone (a REPLACE in SQL removed it); replacing a node row is not supported'); END;
CREATE TRIGGER nodes_rename_replace_refused AFTER UPDATE OF node ON nodes
WHEN EXISTS (SELECT 1 FROM principal_names p
             WHERE p.kind = 'node' AND p.to_at IS NULL AND p.label = NEW.node
               AND (p.org_id = NEW.org_id OR p.label = NEW.node COLLATE BINARY)
               AND NOT EXISTS (SELECT 1 FROM nodes n WHERE n.node_id = p.id))
BEGIN SELECT RAISE(ABORT, 'stranded: the name has an open principal_names interval whose row is gone (a REPLACE in SQL removed it); replacing a node row is not supported'); END;
CREATE TRIGGER agents_name_open AFTER INSERT ON agents
WHEN NEW.agent_id IS NOT NULL
BEGIN
    INSERT INTO principal_names (org_id, kind, id, label, from_at)
    VALUES (NEW.org_id, 'agent', NEW.agent_id, NEW.label, NEW.created_at);
END;
CREATE TRIGGER nodes_name_open AFTER INSERT ON nodes
WHEN NEW.node_id IS NOT NULL
BEGIN
    INSERT INTO principal_names (org_id, kind, id, label, from_at)
    VALUES (NEW.org_id, 'node', NEW.node_id, NEW.node, NEW.registered_at);
END;
CREATE TRIGGER agents_name_rename AFTER UPDATE OF label ON agents
WHEN NEW.agent_id IS NOT NULL AND NEW.label IS NOT OLD.label COLLATE BINARY
BEGIN
    UPDATE principal_names SET to_at = ",
    sql_now!(),
    "
    WHERE org_id = OLD.org_id AND kind = 'agent' AND id = OLD.agent_id AND to_at IS NULL;
    INSERT INTO principal_names (org_id, kind, id, label, from_at)
    VALUES (NEW.org_id, 'agent', NEW.agent_id, NEW.label, ",
    sql_now!(),
    ");
END;
CREATE TRIGGER nodes_name_rename AFTER UPDATE OF node ON nodes
WHEN NEW.node_id IS NOT NULL AND NEW.node IS NOT OLD.node COLLATE BINARY
BEGIN
    UPDATE principal_names SET to_at = ",
    sql_now!(),
    "
    WHERE org_id = OLD.org_id AND kind = 'node' AND id = OLD.node_id AND to_at IS NULL;
    INSERT INTO principal_names (org_id, kind, id, label, from_at)
    VALUES (NEW.org_id, 'node', NEW.node_id, NEW.node, ",
    sql_now!(),
    ");
END;
CREATE TRIGGER agents_name_close AFTER DELETE ON agents
WHEN OLD.agent_id IS NOT NULL
BEGIN
    UPDATE principal_names SET to_at = ",
    sql_now!(),
    "
    WHERE org_id = OLD.org_id AND kind = 'agent' AND id = OLD.agent_id AND to_at IS NULL;
END;
CREATE TRIGGER nodes_name_close AFTER DELETE ON nodes
WHEN OLD.node_id IS NOT NULL
BEGIN
    UPDATE principal_names SET to_at = ",
    sql_now!(),
    "
    WHERE org_id = OLD.org_id AND kind = 'node' AND id = OLD.node_id AND to_at IS NULL;
END;
"
);

/// A fresh agent id: UUIDv7, minted by the hub for the row it is about to
/// insert (§2). Never derived from a name.
pub fn mint_agent_id() -> AgentId {
    uuid::Uuid::now_v7().to_string().parse().expect("a UUIDv7 has the AgentId shape")
}

/// A fresh node id, as [`mint_agent_id`].
pub fn mint_node_id() -> NodeId {
    uuid::Uuid::now_v7().to_string().parse().expect("a UUIDv7 has the NodeId shape")
}

/// Two rows of one principal table, in one organization, whose names differ
/// only in letter case. The org-local unique index cannot hold both. Named by
/// organization and rowid only, never by the name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CaseCollision {
    /// `agents` or `nodes`.
    pub table: &'static str,
    pub org_id: String,
    pub rowid: i64,
    pub other_rowid: i64,
}

impl fmt::Display for CaseCollision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} rowid {} and rowid {} (org_id {:?})",
            self.table, self.rowid, self.other_rowid, self.org_id
        )
    }
}

fn table_exists(conn: &Connection, table: &str) -> rusqlite::Result<bool> {
    conn.query_row("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1", [table], |_| Ok(true))
        .optional()
        .map(|o| o.unwrap_or(false))
}

fn has_column(conn: &Connection, table: &str, column: &str) -> rusqlite::Result<bool> {
    conn.query_row("SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2", [table, column], |_| Ok(true))
        .optional()
        .map(|o| o.unwrap_or(false))
}

/// Every case collision in `agents.label` and `nodes.node`, ordered by
/// table, organization and rowid. A table without `org_id` is read as one
/// organization, `default`; a missing table has none. Read-only.
pub fn case_collisions(conn: &Connection) -> anyhow::Result<Vec<CaseCollision>> {
    let mut out = Vec::new();
    for (table, column) in [("agents", "label"), ("nodes", "node")] {
        if !table_exists(conn, table)? {
            continue;
        }
        let org = if has_column(conn, table, "org_id")? { "a.org_id" } else { "'default'" };
        let same_org = if org == "a.org_id" { "b.org_id = a.org_id AND " } else { "" };
        let sql = format!(
            "SELECT CAST({org} AS TEXT), a.rowid, b.rowid FROM {table} a JOIN {table} b \
             ON {same_org}b.{column} = a.{column} COLLATE NOCASE AND b.rowid > a.rowid \
             ORDER BY 1, 2, 3"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], |r| {
            Ok(CaseCollision {
                table,
                org_id: r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                rowid: r.get(1)?,
                other_rowid: r.get(2)?,
            })
        })?;
        for row in rows {
            out.push(row?);
        }
    }
    Ok(out)
}

/// [`case_collisions`] on the database file at `path`, read-only.
pub fn case_collisions_at(path: &std::path::Path) -> anyhow::Result<Vec<CaseCollision>> {
    let conn = crate::backup::open_read_only(path)?;
    case_collisions(&conn)
}

/// The refusal [`PRINCIPALS_PART`] gives while `pairs` is not empty.
fn collision_refusal(pairs: &[CaseCollision]) -> String {
    const SHOWN: usize = 20;
    let agents = pairs.iter().filter(|p| p.table == "agents").count();
    let nodes = pairs.len() - agents;
    let listed: Vec<String> = pairs.iter().take(SHOWN).map(ToString::to_string).collect();
    let more = if pairs.len() > SHOWN { format!(" and {} more", pairs.len() - SHOWN) } else { String::new() };
    format!(
        "refusing to add the org-local name keys: {agents} agent-label pair(s) and {nodes} node-name pair(s) \
         differ only in letter case within one organization, and the unique index (org_id, name COLLATE \
         NOCASE) cannot hold both rows of a pair: {}{more}. Nothing was changed. To resolve: run \
         `ua org identity-preflight --db <store> --names` to see the names; on the source store, with the hub \
         stopped and backed up, rename or remove one row of each pair by its rowid (for example \
         `UPDATE agents SET label = '<new-label>' WHERE rowid = <rowid>;`), and repoint the references the \
         preflight reports as ambiguous; then take a fresh backup and restart the rehearsal from step 1 \
         (docs/identity-migration.md, section 5)",
        listed.join("; ")
    )
}

fn principals(conn: &Connection, _args: &'static [&'static str]) -> anyhow::Result<String> {
    for (table, after) in [
        ("orgs", "organization.v1.store"),
        ("agents", "the agent family's parts"),
        ("nodes", "the node family's parts"),
        ("principal_names", STORE_PART_NAME),
    ] {
        if !table_exists(conn, table)? {
            bail!("{table} does not exist; apply {after} first");
        }
    }
    for table in ["agents", "nodes"] {
        if !has_column(conn, table, "org_id")? {
            bail!("{table} has no org_id; apply its organization part first");
        }
    }
    let pairs = case_collisions(conn)?;
    if !pairs.is_empty() {
        bail!(collision_refusal(&pairs));
    }
    let mut sql = Vec::new();
    for (table, column) in [("agents", "agent_id"), ("nodes", "node_id")] {
        if !has_column(conn, table, column)? {
            sql.push(format!("ALTER TABLE {table} ADD COLUMN {column} TEXT;"));
        }
    }
    sql.push(PRINCIPALS_DDL.to_string());
    let sql = sql.join("\n");
    conn.execute_batch(&sql)?;
    Ok(sql)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE agents (label TEXT PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default',
                                  created_at TEXT NOT NULL);
             CREATE TABLE nodes (node TEXT PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default',
                                 registered_at TEXT NOT NULL);",
        )
        .unwrap();
        crate::schema::apply(
            &mut conn,
            &[
                crate::Part::from(crate::ledger::SCHEMA),
                crate::Part::from(crate::ledger::META_SCHEMA),
                crate::Part::from(crate::org::STORE_PART),
                crate::Part::from(STORE_PART),
            ],
        )
        .unwrap();
        conn
    }

    #[test]
    fn minted_ids_have_the_opaque_shape_and_differ() {
        let a = mint_agent_id();
        let b = mint_agent_id();
        assert_ne!(a, b);
        assert_eq!(a.as_str().len(), 36);
        assert!(a.as_str().parse::<AgentId>().is_ok());
        assert!(mint_node_id().as_str().parse::<NodeId>().is_ok());
    }

    #[test]
    fn the_procedure_refuses_a_case_collision_by_org_and_rowid_and_changes_nothing() {
        let mut conn = db();
        conn.execute_batch(
            "INSERT INTO agents (label, created_at) VALUES ('alpha-1', 't'), ('beta-1', 't'), ('Alpha-1', 't');
             INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at)
                 VALUES ('org-b', 'org-b', 'B', 'active', '[]', 't');
             INSERT INTO agents (label, org_id, created_at) VALUES ('ALPHA-1', 'org-b', 't');",
        )
        .unwrap();
        let pairs = case_collisions(&conn).unwrap();
        assert_eq!(
            pairs,
            [CaseCollision { table: "agents", org_id: "default".into(), rowid: 1, other_rowid: 3 }],
            "a case variant in another organization is not a collision"
        );
        let err = crate::schema::apply(&mut conn, &[PRINCIPALS_PART]).unwrap_err().to_string();
        assert!(err.contains("agents rowid 1 and rowid 3 (org_id \"default\")"), "{err}");
        assert!(!err.contains("alpha"), "the refusal names rows, never names: {err}");
        assert!(!has_column(&conn, "agents", "agent_id").unwrap(), "nothing was changed");
    }

    #[test]
    fn ids_and_the_timeline_follow_insert_rename_and_delete() {
        let mut conn = db();
        crate::schema::apply(&mut conn, &[PRINCIPALS_PART]).unwrap();
        let id = mint_agent_id();
        conn.execute(
            "INSERT INTO agents (label, created_at, agent_id) VALUES ('alpha-1', '2026-01-01T00:00:00+00:00', ?1)",
            [id.as_str()],
        )
        .unwrap();
        // A legacy-shaped row (no id) writes no interval.
        conn.execute(
            "INSERT INTO agents (label, created_at) VALUES ('beta-1', '2026-01-01T00:00:00+00:00')",
            [],
        )
        .unwrap();
        let open = |c: &Connection| -> Vec<(String, Option<String>)> {
            c.prepare("SELECT label, from_at FROM principal_names WHERE to_at IS NULL ORDER BY seq")
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        assert_eq!(open(&conn), [("alpha-1".to_string(), Some("2026-01-01T00:00:00+00:00".to_string()))]);
        let e = conn.execute("UPDATE agents SET agent_id = ?1 WHERE rowid = 1", [mint_agent_id().as_str()]);
        assert!(e.unwrap_err().to_string().contains("agent_id cannot change"));
        // A NULL id is filled once (the backfill's path).
        conn.execute("UPDATE agents SET agent_id = ?1 WHERE rowid = 2", [mint_agent_id().as_str()]).unwrap();
        // A rename by SQL closes the old name and opens the new one.
        conn.execute("UPDATE agents SET label = 'Alpha-2' WHERE rowid = 1", []).unwrap();
        assert_eq!(open(&conn).len(), 1);
        assert_eq!(open(&conn)[0].0, "Alpha-2");
        // A delete (forget) closes it; the id stays spent.
        conn.execute("DELETE FROM agents WHERE rowid = 1", []).unwrap();
        assert!(open(&conn).is_empty());
        let e = conn.execute(
            "INSERT INTO agents (label, created_at, agent_id) VALUES ('alpha-1', '2026-01-02T00:00:00+00:00', ?1)",
            [id.as_str()],
        );
        assert!(e.unwrap_err().to_string().contains("never reused"));
        let closed: i64 = conn
            .query_row("SELECT COUNT(*) FROM principal_names WHERE to_at IS NOT NULL", [], |r| r.get(0))
            .unwrap();
        assert_eq!(closed, 2);
        // A same-organization case variant is refused by the org-local key.
        conn.execute(
            "INSERT INTO agents (label, created_at) VALUES ('BETA-1', '2026-01-03T00:00:00+00:00')",
            [],
        )
        .unwrap_err();
    }

    /// `REPLACE` deletes the conflicting row without its delete trigger
    /// (`recursive_triggers` is off): refused, with or without an id on the
    /// new row, and through `UPDATE OR REPLACE` too.
    #[test]
    fn replacing_a_principal_row_is_refused() {
        let mut conn = db();
        crate::schema::apply(&mut conn, &[PRINCIPALS_PART]).unwrap();
        let id = mint_agent_id();
        conn.execute("INSERT INTO agents (label, created_at, agent_id) VALUES ('alpha-1', '2026-01-01T00:00:00+00:00', ?1)", [id.as_str()])
            .unwrap();
        conn.execute(
            "INSERT INTO agents (label, created_at) VALUES ('beta-1', '2026-01-01T00:00:00+00:00')",
            [],
        )
        .unwrap();
        for (sql, new_id) in [
            (
                "INSERT OR REPLACE INTO agents (label, created_at, agent_id) VALUES ('alpha-1', '2026-01-02T00:00:00+00:00', ?1)",
                true,
            ),
            (
                "REPLACE INTO agents (label, created_at) VALUES ('alpha-1', '2026-01-02T00:00:00+00:00')",
                false,
            ),
            (
                "INSERT OR REPLACE INTO agents (label, created_at) VALUES ('ALPHA-1', '2026-01-02T00:00:00+00:00')",
                false,
            ),
            ("UPDATE OR REPLACE agents SET label = 'alpha-1' WHERE label = 'beta-1'", false),
        ] {
            let r =
                if new_id { conn.execute(sql, [mint_agent_id().as_str()]) } else { conn.execute(sql, []) };
            assert!(r.is_err(), "{sql}");
        }
        let held: String =
            conn.query_row("SELECT agent_id FROM agents WHERE label = 'alpha-1'", [], |r| r.get(0)).unwrap();
        assert_eq!(held, id.as_str(), "the row and its id are untouched");
        let open: i64 = conn
            .query_row("SELECT COUNT(*) FROM principal_names WHERE to_at IS NULL", [], |r| r.get(0))
            .unwrap();
        assert_eq!(open, 1);
        // A replace of a legacy row (no id, no interval) strands nothing.
        conn.execute(
            "REPLACE INTO agents (label, created_at) VALUES ('beta-1', '2026-01-03T00:00:00+00:00')",
            [],
        )
        .unwrap();
        // Nodes: the same refusal.
        conn.execute(
            "INSERT INTO nodes (node, registered_at, node_id) VALUES ('node-1', '2026-01-01T00:00:00+00:00', ?1)",
            [mint_node_id().as_str()],
        )
        .unwrap();
        assert!(
            conn.execute(
                "REPLACE INTO nodes (node, registered_at) VALUES ('node-1', '2026-01-02T00:00:00+00:00')",
                []
            )
            .is_err()
        );
    }

    #[test]
    fn the_timeline_refuses_rewrites_deletes_and_replacements() {
        const T1: &str = "2026-01-01T00:00:00+00:00";
        let conn = db();
        conn.execute(
            "INSERT INTO principal_names (org_id, kind, id, label, from_at) VALUES ('default', 'agent', 'x', 'a', ?1)",
            [T1],
        )
        .unwrap();
        for sql in [
            "UPDATE principal_names SET label = 'A'",
            "UPDATE principal_names SET id = 'y'",
            "UPDATE principal_names SET from_at = NULL",
            "DELETE FROM principal_names",
            "INSERT OR REPLACE INTO principal_names (seq, org_id, kind, id, label) VALUES (1, 'default', 'agent', 'z', 'z')",
            "INSERT OR REPLACE INTO principal_names (org_id, kind, id, label) VALUES ('default', 'agent', 'w', 'A')",
            "INSERT INTO principal_names (org_id, kind, id, label) VALUES ('nowhere', 'agent', 'v', 'v')",
            // Appended closed, or with a malformed start (N1).
            "INSERT INTO principal_names (org_id, kind, id, label, to_at) VALUES ('default', 'agent', 'u', 'u', '2026-01-02T00:00:00+00:00')",
            "INSERT INTO principal_names (org_id, kind, id, label, from_at) VALUES ('default', 'agent', 't', 't', x'00')",
            "INSERT INTO principal_names (org_id, kind, id, label, from_at) VALUES ('default', 'agent', 's', 's', 't0')",
            "INSERT INTO principal_names (org_id, kind, id, label, from_at) VALUES ('default', 'agent', 'r', 'r', '2026-01-01')",
            // A close that is not a storage-form timestamp (N1).
            "UPDATE principal_names SET to_at = 0",
            "UPDATE principal_names SET to_at = 'zzz'",
        ] {
            assert!(conn.execute(sql, []).is_err(), "{sql}");
        }
        // A close stamped before the interval's start (two clocks) is refused
        // with its own message (S2).
        let e =
            conn.execute("UPDATE principal_names SET to_at = '2025-12-31T00:00:00+00:00'", []).unwrap_err();
        assert!(e.to_string().contains("clock skew"), "{e}");
        conn.execute("UPDATE principal_names SET to_at = '2026-01-02T00:00:00+00:00'", []).unwrap();
        assert!(
            conn.execute("UPDATE principal_names SET to_at = '2026-01-03T00:00:00+00:00'", []).is_err(),
            "closed once"
        );
    }

    /// `from_at` is NULL or a storage-form timestamp (N1); a well-formed start
    /// and a NULL one (held before the migration, I6) are accepted.
    #[test]
    fn an_interval_start_is_null_or_a_storage_form_timestamp() {
        let conn = db();
        let insert = |id: &str, from: Option<&str>| {
            conn.execute(
                "INSERT INTO principal_names (org_id, kind, id, label, from_at) VALUES ('default', 'agent', ?1, ?1, ?2)",
                (id, from),
            )
        };
        for (n, bad) in
            ["t0", "2026-01-01", "2026-01-01T00:00:00Z", "2026-1-01T00:00:00+00:00", ""].iter().enumerate()
        {
            let e = insert(&format!("bad-{n}"), Some(bad)).unwrap_err();
            assert!(e.to_string().contains("storage form"), "{bad:?}: {e}");
        }
        insert("good-1", Some("2026-01-01T00:00:00+00:00")).unwrap();
        insert("good-2", None).unwrap();
    }

    /// The three raw-SQL shapes of the schema review (B1), on agents and on
    /// nodes: a rowid replace, a REPLACE that moves an id onto a legacy row,
    /// and filling a NULL id with a spent id.
    #[test]
    fn rowid_replaces_id_moves_and_reissues_are_refused_on_both_tables() {
        const T1: &str = "2026-01-01T00:00:00+00:00";
        for (table, name, col, at, kind) in [
            ("agents", "label", "agent_id", "created_at", "agent"),
            ("nodes", "node", "node_id", "registered_at", "node"),
        ] {
            let mut conn = db();
            crate::schema::apply(&mut conn, &[PRINCIPALS_PART]).unwrap();
            let (a, b) = (mint_agent_id().to_string(), mint_agent_id().to_string());
            let insert = |n: &str, id: Option<&str>| {
                conn.execute(
                    &format!("INSERT INTO {table} ({name}, {at}, {col}) VALUES (?1, ?2, ?3)"),
                    (n, T1, id),
                )
            };
            insert("ra-1", Some(&a)).unwrap();
            insert("rb-1", Some(&b)).unwrap();
            insert("legacy-1", None).unwrap();
            let open = |c: &Connection| -> i64 {
                c.query_row(
                    "SELECT COUNT(*) FROM principal_names WHERE kind = ?1 AND to_at IS NULL",
                    [kind],
                    |r| r.get(0),
                )
                .unwrap()
            };
            // 1. A rowid replace.
            let e = conn
                .execute(
                    &format!(
                        "UPDATE OR REPLACE {table} SET rowid = (SELECT rowid FROM {table} WHERE {name} = 'ra-1') \
                         WHERE {name} = 'rb-1'"
                    ),
                    [],
                )
                .unwrap_err();
            assert!(e.to_string().contains("rowid cannot change"), "{table}: {e}");
            // 2. A REPLACE that moves id `a` onto the legacy row.
            let e = conn
                .execute(&format!("UPDATE OR REPLACE {table} SET {col} = ?1 WHERE {name} = 'legacy-1'"), [&a])
                .unwrap_err();
            assert!(e.to_string().contains("never given to another row"), "{table}: {e}");
            // 2b. A REPLACE that moves an id another row holds with no
            // interval yet (I6 fills a legacy id before it opens the row's
            // interval): only the "another row holds it" arm can refuse it.
            insert("legacy-2", None).unwrap();
            let c = mint_agent_id().to_string();
            conn.execute(&format!("UPDATE {table} SET {col} = ?1 WHERE {name} = 'legacy-2'"), [&c]).unwrap();
            let c_intervals: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM principal_names WHERE kind = ?1 AND id = ?2",
                    (kind, &c),
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(c_intervals, 0, "{table}: the fill opens no interval");
            let e = conn
                .execute(&format!("UPDATE OR REPLACE {table} SET {col} = ?1 WHERE {name} = 'legacy-1'"), [&c])
                .unwrap_err();
            assert!(e.to_string().contains("never given to another row"), "{table}: {e}");
            let kept: Option<String> = conn
                .query_row(&format!("SELECT {col} FROM {table} WHERE {name} = 'legacy-2'"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(kept.as_deref(), Some(c.as_str()), "{table}: the holder keeps its row and id");
            // 3. A spent id reissued by filling a NULL (the backfill's shape).
            conn.execute(&format!("DELETE FROM {table} WHERE {name} = 'ra-1'"), []).unwrap();
            let e = conn
                .execute(&format!("UPDATE {table} SET {col} = ?1 WHERE {name} = 'legacy-1'"), [&a])
                .unwrap_err();
            assert!(e.to_string().contains("never given to another row"), "{table}: {e}");
            // Nothing moved: `rb-1` keeps its id and interval, `legacy-1` has
            // none, and `ra-1`'s interval was closed by its delete.
            let held: Option<String> = conn
                .query_row(&format!("SELECT {col} FROM {table} WHERE {name} = 'legacy-1'"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(held, None, "{table}");
            assert_eq!(open(&conn), 1, "{table}");
            // A fresh id still fills a NULL (the backfill's legitimate write).
            conn.execute(
                &format!("UPDATE {table} SET {col} = ?1 WHERE {name} = 'legacy-1'"),
                [mint_agent_id().as_str()],
            )
            .unwrap();
        }
    }
}
