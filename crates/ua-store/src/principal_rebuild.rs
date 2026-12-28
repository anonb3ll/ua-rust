//! Agent rows keyed by the agent's id, inside its organization
//! (`docs/identity-migration.md`, slice I8a, the first contract step of
//! `#2790`).
//!
//! One standalone procedure part, [`AGENTS_REBUILD_PART`]
//! (`identity.v2.agents.rebuild`). In one transaction it rebuilds three
//! tables whose key was a hub-wide agent label:
//!
//! | Table | Key before | Key after |
//! |---|---|---|
//! | `agents` | `label` | `agent_id`, beside I4's unique `(org_id, label NOCASE)` |
//! | `agent_lifecycle` | `agent` | `(org_id, agent)`, still `NOCASE` |
//! | `session_profiles` | `(identity, session_key)` | `(org_id, identity, session_key)` |
//!
//! Every row keeps its rowid, its organization and every value. Every index
//! and trigger is re-created as it was recorded, in its recorded order
//! (SQLite fires same-event triggers by it), except the ones that held the old
//! hub-wide key:
//!
//! - **`<table>_org_no_move` and `_update`** of the three tables are generated
//!   again from the new keys: the recorded ones refuse a second
//!   organization's row under the same label.
//! - **`agents_replace_refused` / `agents_rename_replace_refused`** look for a
//!   stranded name in the row's own organization only. A `REPLACE` could
//!   remove another organization's row only through the old hub-wide key.
//! - **The label half of the ten `*_org_parent` triggers** of
//!   `agents.v2.org_scope` is gone (see [`LABEL_PARENTS`]). They refuse a row
//!   whose label names an agent of *another* organization, whether or not the
//!   row's own organization has that agent too, so once two organizations held
//!   one label neither could start a session, issue a token, change a
//!   lifecycle state or bind a profile for it. I5's `*_id_org_parent`
//!   triggers check the id each row carries inside the row's organization,
//!   which is what those tests were for.
//! - **`agents_agent_id`**, the unique index on what is now the primary key,
//!   is replaced by the key itself; `idx_agents_org_label` serves the exact
//!   label lookups the old key served.
//!
//! **The keys may repeat a name; the hub does not yet.** Agent labels stay
//! one hub-wide namespace until slice I9: the writers of these tables refuse a
//! label another organization holds, in the writing statement. This part only
//! makes the storage able to hold both.
//!
//! **Names, not ids, lead the two dependent keys.** `agent_lifecycle.agent_id`
//! and `session_profiles.principal_id` are `NULL` for a label no agent holds
//! yet (one paused before it registered, a person's binding). SQLite counts
//! `NULL`s in a key as different, so a key led by the id would let such a row
//! repeat and its upsert would never find it. Neither id is unique either: a
//! renamed agent keeps the bindings made under each name it held.
//!
//! **`agents.agent_id` stays nullable** (a `TEXT PRIMARY KEY` admits `NULL` in
//! SQLite). `ua import` into a store that already ran the backfill inserts
//! rows first and mints their ids after
//! ([`crate::principal_backfill::finalize_post_import`]); requiring the id on
//! insert goes with that path.
//!
//! The part has no down-migration. An older build refuses a database that
//! records it, so rollback is a restore of the backup taken before it.

use std::collections::BTreeSet;

use anyhow::{Context, bail, ensure};
use rusqlite::{Connection, OptionalExtension};

use crate::org::{tenant_no_move_sql, tenant_no_move_update_sql};
use crate::schema::Procedure;

/// The name of [`AGENTS_REBUILD_PART`].
pub const AGENTS_REBUILD_PART_NAME: &str = "identity.v2.agents.rebuild";

/// `identity.v2.agents.rebuild` (see the module comment). Standalone, so
/// `PRAGMA foreign_keys` and `legacy_alter_table` take effect around its one
/// transaction. A re-run after a crash between that commit and the part's
/// record finds the new keys and changes nothing.
pub const AGENTS_REBUILD_PART: Procedure = Procedure {
    name: AGENTS_REBUILD_PART_NAME,
    version: 1,
    standalone: true,
    run: rebuild_agents,
    args: &["agents", "agent_lifecycle", "session_profiles"],
};

/// What a rebuild part does. The nodes' part ([`crate::node_rebuild`]) runs
/// through the same steps with its own tables.
pub(crate) struct Plan {
    /// The part's name, for its refusals.
    pub part: &'static str,
    pub tables: &'static [Rebuild],
    /// Triggers that compare a name with every other organization's, and what
    /// each keeps: `None` drops it for good.
    pub name_parents: &'static [(&'static str, Option<&'static str>)],
    /// Stranded-name checks, scoped to the row's organization.
    pub stranded: &'static [(&'static str, &'static str)],
}

/// One table a part re-creates.
pub(crate) struct Rebuild {
    pub table: &'static str,
    /// The new table's body, its columns in their recorded order.
    pub body: &'static str,
    /// Every column, in that order.
    pub columns: &'static [&'static str],
    /// The primary key before, and after.
    pub old_key: &'static [&'static str],
    pub new_key: &'static [&'static str],
    /// Indexes of the old table the new key replaces.
    pub drop_indexes: &'static [&'static str],
    /// Indexes the new table adds.
    pub add_indexes: &'static [(&'static str, &'static str)],
}

const AGENTS: Plan = Plan {
    part: AGENTS_REBUILD_PART_NAME,
    tables: &REBUILDS,
    name_parents: &LABEL_PARENTS,
    stranded: &STRANDED,
};

const REBUILDS: [Rebuild; 3] = [
    Rebuild {
        table: "agents",
        body: "(
    label TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'unknown',
    host TEXT,
    known INTEGER NOT NULL DEFAULT 0,
    first_seen TEXT,
    last_seen TEXT,
    last_seen_via TEXT,
    pid INTEGER,
    version TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    meta TEXT NOT NULL DEFAULT '{}',
    org_id TEXT NOT NULL DEFAULT 'default',
    agent_id TEXT PRIMARY KEY
)",
        columns: &[
            "label",
            "kind",
            "host",
            "known",
            "first_seen",
            "last_seen",
            "last_seen_via",
            "pid",
            "version",
            "created_at",
            "updated_at",
            "meta",
            "org_id",
            "agent_id",
        ],
        old_key: &["label"],
        new_key: &["agent_id"],
        drop_indexes: &["agents_agent_id"],
        add_indexes: &[(
            "idx_agents_org_label",
            "CREATE INDEX idx_agents_org_label ON agents (org_id, label)",
        )],
    },
    Rebuild {
        table: "agent_lifecycle",
        body: "(
    agent TEXT COLLATE NOCASE,
    state TEXT NOT NULL CHECK (state IN ('active','paused','terminated','retired')),
    previous TEXT,
    action TEXT NOT NULL,
    reason TEXT,
    actor TEXT NOT NULL,
    imposed_by TEXT,
    owner TEXT,
    since TEXT NOT NULL,
    org_id TEXT NOT NULL DEFAULT 'default',
    agent_id TEXT,
    PRIMARY KEY (org_id, agent)
)",
        columns: &[
            "agent",
            "state",
            "previous",
            "action",
            "reason",
            "actor",
            "imposed_by",
            "owner",
            "since",
            "org_id",
            "agent_id",
        ],
        old_key: &["agent"],
        new_key: &["org_id", "agent"],
        drop_indexes: &[],
        add_indexes: &[],
    },
    Rebuild {
        table: "session_profiles",
        body: "(
    identity TEXT NOT NULL,
    session_key TEXT NOT NULL,
    profile TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    org_id TEXT NOT NULL DEFAULT 'default',
    principal_kind TEXT CHECK (principal_kind IN ('agent','node','user')),
    principal_id TEXT,
    PRIMARY KEY (org_id, identity, session_key)
)",
        columns: &[
            "identity",
            "session_key",
            "profile",
            "updated_at",
            "org_id",
            "principal_kind",
            "principal_id",
        ],
        old_key: &["identity", "session_key"],
        new_key: &["org_id", "identity", "session_key"],
        drop_indexes: &[],
        add_indexes: &[],
    },
];

/// The ten triggers of `agents.v2.org_scope` that test an agent's label
/// against every other organization, and what each keeps: `None` when the
/// label was its only test, else the trigger with its task, node and item
/// tests.
const LABEL_PARENTS: [(&str, Option<&str>); 10] = [
    (
        "agent_sessions_org_parent",
        Some(
            "CREATE TRIGGER agent_sessions_org_parent BEFORE INSERT ON agent_sessions
WHEN EXISTS (SELECT 1 FROM tasks WHERE id = NEW.task_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'task belongs to another organization'); END",
        ),
    ),
    (
        "agent_sessions_org_parent_update",
        Some(
            "CREATE TRIGGER agent_sessions_org_parent_update BEFORE UPDATE OF task_id ON agent_sessions
WHEN EXISTS (SELECT 1 FROM tasks WHERE id = NEW.task_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'task belongs to another organization'); END",
        ),
    ),
    ("agent_tokens_org_parent", None),
    ("agent_tokens_org_parent_update", None),
    ("agent_lifecycle_org_parent", None),
    ("agent_lifecycle_org_parent_update", None),
    ("session_profiles_org_parent", None),
    ("session_profiles_org_parent_update", None),
    (
        "session_credentials_org_parent",
        Some(
            "CREATE TRIGGER session_credentials_org_parent BEFORE INSERT ON session_credentials
WHEN EXISTS (SELECT 1 FROM nodes WHERE node = NEW.node AND org_id IS NOT NEW.org_id)
  OR EXISTS (SELECT 1 FROM node_dispatch WHERE id = NEW.item_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'node or item belongs to another organization'); END",
        ),
    ),
    (
        "session_credentials_org_parent_update",
        Some(
            "CREATE TRIGGER session_credentials_org_parent_update BEFORE UPDATE OF node, item_id ON session_credentials
WHEN EXISTS (SELECT 1 FROM nodes WHERE node = NEW.node AND org_id IS NOT NEW.org_id)
  OR EXISTS (SELECT 1 FROM node_dispatch WHERE id = NEW.item_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'node or item belongs to another organization'); END",
        ),
    ),
];

/// The names of the triggers this part drops for good: the label parents that
/// tested nothing but the label.
pub fn dropped_triggers() -> impl Iterator<Item = &'static str> {
    dropped(&LABEL_PARENTS)
}

fn dropped(parents: &'static [(&'static str, Option<&'static str>)]) -> impl Iterator<Item = &'static str> {
    parents.iter().filter(|(_, kept)| kept.is_none()).map(|(name, _)| *name)
}

/// I4's two stranded-name checks, scoped to the row's organization.
const STRANDED: [(&str, &str); 2] = [
    (
        "agents_replace_refused",
        "CREATE TRIGGER agents_replace_refused AFTER INSERT ON agents
WHEN EXISTS (SELECT 1 FROM principal_names p
             WHERE p.org_id = NEW.org_id AND p.kind = 'agent' AND p.to_at IS NULL AND p.label = NEW.label
               AND NOT EXISTS (SELECT 1 FROM agents a WHERE a.agent_id = p.id))
BEGIN SELECT RAISE(ABORT, 'stranded: the name has an open principal_names interval whose row is gone (a REPLACE in SQL removed it); replacing an agent row is not supported'); END",
    ),
    (
        "agents_rename_replace_refused",
        "CREATE TRIGGER agents_rename_replace_refused AFTER UPDATE OF label ON agents
WHEN EXISTS (SELECT 1 FROM principal_names p
             WHERE p.org_id = NEW.org_id AND p.kind = 'agent' AND p.to_at IS NULL AND p.label = NEW.label
               AND NOT EXISTS (SELECT 1 FROM agents a WHERE a.agent_id = p.id))
BEGIN SELECT RAISE(ABORT, 'stranded: the name has an open principal_names interval whose row is gone (a REPLACE in SQL removed it); replacing an agent row is not supported'); END",
    ),
];

/// Runs statements and keeps them for the part's record.
struct Script<'c> {
    conn: &'c Connection,
    ran: Vec<String>,
}

impl Script<'_> {
    fn run(&mut self, sql: &str) -> anyhow::Result<()> {
        let sql = format!("{};", sql.trim().trim_end_matches(';'));
        self.conn.execute_batch(&sql).with_context(|| sql.clone())?;
        self.ran.push(sql);
        Ok(())
    }
}

/// A recorded index or trigger.
struct Object {
    name: String,
    sql: String,
}

fn objects(conn: &Connection, kind: &str, table: &str) -> anyhow::Result<Vec<Object>> {
    Ok(conn
        .prepare(
            "SELECT name, sql FROM sqlite_master \
             WHERE type = ?1 AND tbl_name = ?2 AND sql IS NOT NULL ORDER BY rowid",
        )?
        .query_map([kind, table], |r| Ok(Object { name: r.get(0)?, sql: r.get(1)? }))?
        .collect::<Result<_, _>>()?)
}

fn trigger_names(conn: &Connection) -> anyhow::Result<BTreeSet<String>> {
    Ok(conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'trigger'")?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?)
}

/// The table's columns in order, and its primary key's in key order.
fn shape(conn: &Connection, table: &str) -> anyhow::Result<(Vec<String>, Vec<String>)> {
    let columns: Vec<(String, i64)> = conn
        .prepare("SELECT name, pk FROM pragma_table_info(?1) ORDER BY cid")?
        .query_map([table], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let mut key: Vec<&(String, i64)> = columns.iter().filter(|(_, pk)| *pk > 0).collect();
    key.sort_by_key(|(_, pk)| *pk);
    let key = key.into_iter().map(|(n, _)| n.clone()).collect();
    Ok((columns.into_iter().map(|(n, _)| n).collect(), key))
}

fn flag(conn: &Connection, pragma: &str) -> anyhow::Result<bool> {
    Ok(conn.query_row(&format!("PRAGMA {pragma}"), [], |r| r.get::<_, i64>(0))? != 0)
}

fn rebuild_agents(conn: &Connection, _: &'static [&'static str]) -> anyhow::Result<String> {
    run_plan(conn, &AGENTS)
}

/// Run `plan` in one transaction, with both pragmas restored whatever the
/// outcome. Returns the statements it ran, for the part's record.
pub(crate) fn run_plan(conn: &Connection, plan: &Plan) -> anyhow::Result<String> {
    ensure!(conn.is_autocommit(), "{} must run outside a transaction", plan.part);
    let foreign_keys = flag(conn, "foreign_keys")?;
    let legacy_alter = flag(conn, "legacy_alter_table")?;
    let mut script = Script { conn, ran: Vec::new() };
    // Foreign keys off: dropping a referenced table would otherwise delete
    // its rows one by one. Legacy ALTER TABLE: the modern RENAME parses every
    // trigger in the schema and fails on the first that names a table missing
    // at that moment, and more than a hundred name `agents` or `nodes`. The
    // legacy one rewrites none of them, which is right: they name the table by
    // the name it gets back.
    let result = script
        .run("PRAGMA foreign_keys = OFF")
        .and_then(|()| script.run("PRAGMA legacy_alter_table = ON"))
        .and_then(|()| script.run("BEGIN IMMEDIATE"))
        .and_then(|()| rebuild_body(&mut script, plan))
        .and_then(|()| script.run("COMMIT"));
    if result.is_err() && !conn.is_autocommit() {
        let _ = conn.execute_batch("ROLLBACK;");
    }
    // Restored whatever the outcome, and before it is reported.
    let restored = script
        .run(&format!("PRAGMA legacy_alter_table = {}", if legacy_alter { "ON" } else { "OFF" }))
        .and_then(|()| {
            script.run(&format!("PRAGMA foreign_keys = {}", if foreign_keys { "ON" } else { "OFF" }))
        });
    result?;
    restored?;
    Ok(script.ran.join("\n"))
}

fn rebuild_body(script: &mut Script<'_>, plan: &Plan) -> anyhow::Result<()> {
    let conn = script.conn;
    let mut rebuilt = 0;
    for rb in plan.tables {
        let (columns, key) = shape(conn, rb.table)?;
        if columns.is_empty() {
            bail!("{} does not exist; apply its family's parts first", rb.table);
        }
        if columns != rb.columns {
            bail!(
                "{} has columns {columns:?}, not the {:?} this rebuild copies; apply the identity parts \
                 (I4, I5a) first. Nothing was changed",
                rb.table,
                rb.columns
            );
        }
        if key == rb.new_key {
            rebuilt += 1;
        } else if key != rb.old_key {
            bail!("{} is keyed by {key:?}, not {:?}; nothing was changed", rb.table, rb.old_key);
        }
    }
    // Committed before (a crash between the commit and the part's record).
    // They move in one transaction, so finding some is a hand edit.
    if rebuilt == plan.tables.len() {
        script.ran.push("-- the tables already have their new keys; the re-run changed nothing".to_string());
        return Ok(());
    }
    ensure!(
        rebuilt == 0,
        "only {rebuilt} of the {} tables have their new key; nothing was changed",
        plan.tables.len()
    );

    let before = trigger_names(conn)?;
    for (name, _) in plan.name_parents {
        ensure!(before.contains(*name), "trigger {name} does not exist; apply its org_scope part first");
    }
    for rb in plan.tables {
        rebuild_table(script, plan, rb)?;
    }
    // The name parents on the rebuilt tables went with them; the rest are on
    // tables this part does not rebuild.
    for (name, kept) in plan.name_parents {
        script.run(&format!("DROP TRIGGER IF EXISTS {name}"))?;
        if let Some(sql) = kept {
            script.run(sql)?;
        }
    }

    let expected: BTreeSet<String> =
        before.into_iter().filter(|name| !dropped(plan.name_parents).any(|d| d == name)).collect();
    let after = trigger_names(conn)?;
    ensure!(
        after == expected,
        "the rebuild changed the trigger set (missing {:?}, unexpected {:?}); nothing was changed",
        expected.difference(&after).collect::<Vec<_>>(),
        after.difference(&expected).collect::<Vec<_>>()
    );
    Ok(())
}

fn rebuild_table(script: &mut Script<'_>, plan: &Plan, rb: &Rebuild) -> anyhow::Result<()> {
    let conn = script.conn;
    let t = rb.table;
    let indexes = objects(conn, "index", t)?;
    let triggers = objects(conn, "trigger", t)?;
    let columns = rb.columns.join(", ");

    script.run(&format!("CREATE TABLE {t}_new {}", rb.body))?;
    script.run(&format!("INSERT INTO {t}_new (rowid, {columns}) SELECT rowid, {columns} FROM {t}"))?;

    // Every row, at its rowid, value for value (`BINARY`: a column's own
    // collation would call two letter cases equal).
    let changed = rb.columns.iter().map(|c| format!("o.{c} IS NOT n.{c} COLLATE BINARY")).collect::<Vec<_>>();
    let (rows, copied, differ): (i64, i64, i64) = conn.query_row(
        &format!(
            "SELECT (SELECT COUNT(*) FROM {t}), (SELECT COUNT(*) FROM {t}_new), \
                    (SELECT COUNT(*) FROM {t} o LEFT JOIN {t}_new n ON n.rowid = o.rowid \
                     WHERE n.rowid IS NULL OR {})",
            changed.join(" OR ")
        ),
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    ensure!(
        rows == copied && differ == 0,
        "{t}: {copied} of {rows} rows copied, {differ} of them changed; nothing was changed"
    );

    script.run(&format!("DROP TABLE {t}"))?;
    script.run(&format!("ALTER TABLE {t}_new RENAME TO {t}"))?;
    for ix in indexes.iter().filter(|ix| !rb.drop_indexes.contains(&ix.name.as_str())) {
        script.run(&ix.sql)?;
    }
    for (name, sql) in rb.add_indexes {
        ensure!(
            !indexes.iter().any(|ix| ix.name == *name),
            "index {name} already exists; nothing was changed"
        );
        script.run(sql)?;
    }
    // The no-move guards read the new table's keys, so they are generated
    // once its indexes exist.
    let no_move = [
        (format!("{t}_org_no_move"), tenant_no_move_sql(conn, t)?),
        (format!("{t}_org_no_move_update"), tenant_no_move_update_sql(conn, t)?),
    ];
    for trigger in &triggers {
        if plan.name_parents.iter().any(|(name, _)| *name == trigger.name) {
            continue;
        }
        let guard = no_move.iter().find(|(name, _)| *name == trigger.name);
        let stranded = plan.stranded.iter().find(|(name, _)| *name == trigger.name);
        let sql = match (guard, stranded) {
            (Some((name, sql)), _) => sql.as_deref().with_context(|| format!("no {name} for {t}"))?,
            (None, Some((_, sql))) => sql,
            (None, None) => &trigger.sql,
        };
        script.run(sql)?;
    }

    let violation: Option<i64> = conn
        .query_row(&format!("SELECT COUNT(*) FROM pragma_foreign_key_check('{t}')"), [], |r| r.get(0))
        .optional()?;
    ensure!(violation.unwrap_or(0) == 0, "{t}: foreign_key_check reported {violation:?} violation(s)");
    Ok(())
}
