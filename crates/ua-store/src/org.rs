//! Organization storage: the `orgs` table and its tenancy helpers, and the
//! persistence surface of the organization registry.
//!
//! The schema half is `organization.v1.store`: the `orgs` table, its seed, the
//! ledger's organization columns, and the helper that makes a table
//! tenant-scoped. See `docs/organization.md` (Schema, `organization.v1`). This
//! module adds no tenant column to any table by itself; each crate that owns
//! tenant tables declares its own part with [`tenant_part`].
//!
//! The registry half is [`OrgRead`] and [`OrgWrite`], the database surface
//! `ua-org` uses. The methods take and return plain values; `rusqlite` stays
//! inside this module. A write runs on the caller's [`WriteTx`] so the row and
//! its ledger event commit in one transaction.

use std::collections::BTreeSet;

use anyhow::{Context, bail};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;
use ua_core::{DEFAULT_ORG, UaError, UaResult};

use crate::db::WriteTx;
use crate::ledger::{self, EventInput};
use crate::schema::Procedure;

/// `organization.v1.store`: the `orgs` table, the default organization (its
/// `created_at` bound from `ua_core::time::now()`), and the `event_log`
/// columns `org_id` and `hash_v`. Apply it after `ledger.v1`.
///
/// `event_log.hash_v` defaults to `1` so pre-migration rows keep the existing
/// nine-field hash form; new rows appended once this part applies are written
/// with `hash_v = 2`, which covers `org_id` in the entry hash
/// (`docs/organization.md`, The ledger).
pub const STORE_PART: Procedure =
    Procedure { name: "organization.v1.store", version: 1, standalone: false, run: store, args: &[] };

/// The `orgs` table. Deliberately not `IF NOT EXISTS`: a database that
/// already holds an `orgs` table of any shape refuses the part instead of
/// silently keeping the other shape.
const ORGS_SQL: &str = "
CREATE TABLE orgs (
    id                        TEXT PRIMARY KEY,
    slug                      TEXT NOT NULL UNIQUE,
    display_name              TEXT NOT NULL,
    status                    TEXT NOT NULL DEFAULT 'active'
                              CHECK (status IN ('active','suspended')),
    allowed_profiles          TEXT NOT NULL
        DEFAULT '[\"public\",\"remote-assistant\",\"research\",\"acp-session\",\"reviewer\",\"developer\",\"lead\"]'
        CHECK (json_valid(allowed_profiles) AND json_type(allowed_profiles) = 'array'),
    memory_default_visibility TEXT NOT NULL DEFAULT 'private'
                              CHECK (memory_default_visibility IN ('private','team','org')),
    self_organization         INTEGER NOT NULL DEFAULT 1 CHECK (self_organization IN (0,1)),
    proposal_daily_limit      INTEGER NOT NULL DEFAULT 10 CHECK (proposal_daily_limit > 0),
    memory_consolidator_label TEXT,
    allow_remote_embedder     INTEGER NOT NULL DEFAULT 0 CHECK (allow_remote_embedder IN (0,1)),
    created_at                TEXT NOT NULL
);
CREATE TRIGGER orgs_no_delete BEFORE DELETE ON orgs
BEGIN SELECT RAISE(ABORT, 'organizations are suspended, never deleted'); END;
";

/// Every profile, for the default organization (the table default is the
/// narrower set a new organization starts with).
const DEFAULT_ORG_PROFILES: &str = "[\"public\",\"remote-assistant\",\"remote-vault-curator\",\"research\",\
     \"acp-session\",\"operator\",\"reviewer\",\"developer\",\"lead\",\"coordinator\"]";

/// The `allowed_profiles` a new organization starts with (`org_create`).
pub const NEW_ORG_PROFILES: &[&str] = &[
    "public",
    "remote-assistant",
    "research",
    "acp-session",
    "reviewer",
    "developer",
    "lead",
    APPROVER_PROFILE,
];

/// The `allowed_profiles` column's own default (`ua-org`'s `orgs` table): the
/// list an organization was created with before [`APPROVER_PROFILE`]. It is
/// history, so it never follows a later change of [`NEW_ORG_PROFILES`].
const COLUMN_DEFAULT_PROFILES: &[&str] =
    &["public", "remote-assistant", "research", "acp-session", "reviewer", "developer", "lead"];

/// The lead surface plus `approval_resolve` (task #3448): what lets an
/// `org_owner` use the approvals the role already gives.
const APPROVER_PROFILE: &str = "approver";

/// `organization.v2.approver_profile`: allow [`APPROVER_PROFILE`] in every
/// organization whose `allowed_profiles` is still a list the hub wrote, in
/// any order: the column's default, or the default organization's every
/// profile. A list somebody chose stays as it is
/// (`docs/organization.md`, *Organization settings*).
pub const APPROVER_PROFILE_PART: Procedure = Procedure {
    name: "organization.v2.approver_profile",
    version: 1,
    standalone: false,
    run: allow_approver_profile,
    args: &[],
};

fn allow_approver_profile(conn: &Connection, _: &'static [&'static str]) -> anyhow::Result<String> {
    let seeded: BTreeSet<String> = serde_json::from_str(DEFAULT_ORG_PROFILES)?;
    let column_default: BTreeSet<String> = COLUMN_DEFAULT_PROFILES.iter().map(|p| p.to_string()).collect();
    let rows: Vec<(String, String)> = conn
        .prepare("SELECT id, allowed_profiles FROM orgs ORDER BY id")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let mut ran = Vec::new();
    for (id, raw) in rows {
        // A list that does not read as names is not one the hub wrote.
        let Ok(mut list) = serde_json::from_str::<Vec<String>>(&raw) else { continue };
        let set: BTreeSet<String> = list.iter().map(|p| p.trim().to_string()).collect();
        let untouched = if id == DEFAULT_ORG { set == seeded } else { set == column_default };
        if !untouched {
            continue;
        }
        list.push(APPROVER_PROFILE.to_string());
        let new = serde_json::to_string(&list)?;
        conn.execute("UPDATE orgs SET allowed_profiles = ?1 WHERE id = ?2", params![new, id])?;
        ran.push(format!(
            "UPDATE orgs SET allowed_profiles = {} WHERE id = {};",
            sql_literal(&new),
            sql_literal(&id)
        ));
    }
    if ran.is_empty() {
        ran.push("-- no organization still holds a list the hub wrote".to_string());
    }
    Ok(ran.join("\n"))
}

const SEED_SQL: &str = "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, \
     memory_default_visibility, created_at) VALUES (?1, ?1, 'Default organization', 'active', ?2, 'org', ?3)";

/// SQLite permits `ADD COLUMN ... NOT NULL` only with a constant default,
/// which backfills every existing row atomically.
const EVENT_LOG_SQL: &str = "
ALTER TABLE event_log ADD COLUMN org_id TEXT NOT NULL DEFAULT 'default';
ALTER TABLE event_log ADD COLUMN hash_v INTEGER NOT NULL DEFAULT 1;
";

fn table_exists(conn: &Connection, table: &str) -> rusqlite::Result<bool> {
    conn.query_row("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1", [table], |_| Ok(true))
        .optional()
        .map(|o| o.unwrap_or(false))
}

/// Whether `trigger` exists on this database.
pub(crate) fn trigger_exists(conn: &Connection, trigger: &str) -> rusqlite::Result<bool> {
    conn.query_row("SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND name = ?1", [trigger], |_| {
        Ok(true)
    })
    .optional()
    .map(|o| o.unwrap_or(false))
}

/// Whether a write failed on a table's `_org_no_move` guard: the statement's
/// unique key is held by another organization's row, so the guard aborted it
/// instead of letting the statement move that row. The guard runs BEFORE
/// INSERT, so it fires ahead of an upsert's conflict branch; a caller that
/// designed an answer for the org-scoped no-op translates the abort into that
/// answer rather than surfacing the trigger's text. The guard stays the
/// backstop; the translation only chooses the wording. It reads the trigger's
/// message because a trigger cannot tell `INSERT OR REPLACE` from
/// `ON CONFLICT DO UPDATE`, and the message is the only thing the abort
/// carries. The update guard (`<table>_org_no_move_update`) and
/// `<table>_org_immutable` abort with the same message, so an `UPDATE` refused
/// by either reads the same here.
pub fn is_org_no_move(e: &rusqlite::Error) -> bool {
    matches!(e, rusqlite::Error::SqliteFailure(_, Some(msg)) if msg.contains("org_id cannot change"))
}

/// Organization counts read directly from `orgs` (active and suspended alike).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrgCounts {
    /// Total rows in `orgs` (including `'default'`, active or suspended).
    pub total: i64,
    /// Rows in `orgs` other than `'default'` (active or suspended).
    pub non_default: i64,
}

impl OrgCounts {
    /// Whether `orgs` holds any organization other than `'default'` (active or
    /// suspended). Unauthenticated (`enforce_auth = false`) mode is strictly a
    /// single-organization mode and must fail closed whenever this is true.
    pub fn has_non_default(self) -> bool {
        self.non_default > 0
    }
}

/// Count organizations stored in `orgs` (active and suspended alike).
///
/// Returns `Ok(None)` only when the `orgs` table does not exist yet (for
/// example, a pre-tenancy database inspected read-only by `ua doctor`).
pub fn org_counts(conn: &Connection) -> UaResult<Option<OrgCounts>> {
    if !table_exists(conn, "orgs")? {
        return Ok(None);
    }
    let (total, non_default): (i64, i64) = conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(CASE WHEN id != ?1 THEN 1 ELSE 0 END), 0) FROM orgs",
        [DEFAULT_ORG],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok(Some(OrgCounts { total, non_default }))
}

/// Status of organization `org_id` in `orgs` (`Some("active")`,
/// `Some("suspended")`, or `None` when absent).
pub fn org_status(conn: &Connection, org_id: &str) -> UaResult<Option<String>> {
    Ok(conn.query_row("SELECT status FROM orgs WHERE id = ?1", [org_id], |r| r.get(0)).optional()?)
}

/// Refuse an organization that may not be written to now: one `orgs` does not
/// hold (`unknown_organization`) or holds as suspended
/// (`organization_suspended`). `unchanged` ends the message ("no plan was
/// changed"). The one check every tenant write makes, on the write's own
/// transaction: the registry's entry check read the status before the
/// handler ran, so only this read sees a suspension that committed since.
///
/// A read uses [`require_known_org`]: a suspended organization's owners and
/// auditors still read it (`docs/organization.md` §4).
pub fn require_active_org(conn: &Connection, org_id: &str, unchanged: &str) -> UaResult<()> {
    match org_status(conn, org_id)?.as_deref() {
        Some("active") => Ok(()),
        None => Err(unknown_org(org_id, unchanged)),
        Some(_) => Err(UaError::denied(
            "organization_suspended",
            format!("organization {org_id:?} is suspended; {unchanged}"),
        )),
    }
}

/// Refuse an organization `orgs` does not hold, active or suspended alike:
/// the check of a read that a suspended organization's owners and auditors
/// may still make.
pub fn require_known_org(conn: &Connection, org_id: &str, unchanged: &str) -> UaResult<()> {
    match org_status(conn, org_id)? {
        Some(_) => Ok(()),
        None => Err(unknown_org(org_id, unchanged)),
    }
}

fn unknown_org(org_id: &str, unchanged: &str) -> UaError {
    UaError::denied("unknown_organization", format!("unknown organization {org_id:?}; {unchanged}"))
}

/// The ids of organization `org_id`'s live dispatch runs (`claimed`,
/// `launched` or `running`, no termination recorded), oldest first: what an
/// organization suspension stops (slice M7 of `docs/identity-migration.md`).
pub fn live_dispatch_run_ids(conn: &Connection, org_id: &str) -> UaResult<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT run_id FROM dispatch_runs WHERE org_id = ?1 \
         AND state IN ('claimed','launched','running') AND termination_outcome IS NULL \
         ORDER BY created_at, run_id",
    )?;
    let ids = stmt.query_map([org_id], |r| r.get(0))?.collect::<Result<_, _>>()?;
    Ok(ids)
}

fn sql_literal(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn store(conn: &Connection, _: &'static [&'static str]) -> anyhow::Result<String> {
    if table_exists(conn, "orgs")? {
        bail!(
            "an `orgs` table already exists; this part creates it and will not adopt a table of another shape"
        );
    }
    if !table_exists(conn, "event_log")? {
        bail!("event_log does not exist; apply ledger.v1 first");
    }
    conn.execute_batch(ORGS_SQL).context("creating orgs")?;
    let created_at = ua_core::time::now();
    conn.execute(SEED_SQL, (DEFAULT_ORG, DEFAULT_ORG_PROFILES, &created_at))
        .context("seeding the default organization")?;
    conn.execute_batch(EVENT_LOG_SQL).context("adding the event_log organization columns")?;
    let seed = SEED_SQL
        .replacen("?1", &sql_literal(DEFAULT_ORG), 1)
        .replacen("?1", &sql_literal(DEFAULT_ORG), 1)
        .replacen("?2", &sql_literal(DEFAULT_ORG_PROFILES), 1)
        .replacen("?3", &sql_literal(&created_at), 1);
    Ok(format!("{}\n{seed};\n{}", ORGS_SQL.trim(), EVENT_LOG_SQL.trim()))
}

/// A tenant part for the tables of one table family, named
/// `organization.v1.<crate>.<family>` (`organization.v1.ingress` for a crate
/// that is one family). One part per family, not per crate: the checksum
/// covers the table list (below), so a released part can never take another
/// family's tables, and each family is converted in its own part.
///
/// For every listed table it adds `org_id TEXT NOT NULL DEFAULT 'default'`
/// (or, where a nullable `org_id` already exists, fills its `NULL`s with
/// `'default'`; making that column `NOT NULL` needs a table rebuild), then
/// creates the generated `<table>_org_exists` and `<table>_org_immutable`
/// triggers and, where a row can be replaced across organizations, the
/// `<table>_org_no_move` and `<table>_org_no_move_update` guards
/// ([`tenant_no_move_sql`], [`tenant_no_move_update_sql`]). It needs
/// `organization.v1.store` applied first.
///
/// The part is a [`Procedure`] whose checksum covers the table list, so
/// adding a table to a released part is refused on databases that already
/// ran it: covering another table takes a new part, never an edit of a
/// released one.
pub const fn tenant_part(name: &'static str, tables: &'static [&'static str]) -> Procedure {
    Procedure { name, version: 1, standalone: false, run: tenant_columns, args: tables }
}

/// `organization.v1.tenant_no_move`: the `INSERT OR REPLACE` guard
/// ([`tenant_no_move_sql`]) on every tenant table that existed when the part
/// ran.
///
/// [`tenant_sql`] installs the guard on the tables a tenant part converts from
/// now on, but the parts already released cannot be edited (their checksum
/// covers the table list), so the tables converted before this guard existed
/// take a new part. It discovers the tenant tables from their
/// `<table>_org_immutable` trigger, which every tenant part creates, and skips
/// a table that already carries the guard. It runs after every tenant part
/// released before it; a tenant part added later takes the guard from
/// [`tenant_sql`], and a part that writes `<table>_org_immutable` by hand must
/// write the guard too (the classification test holds it to that).
pub const NO_MOVE_PART: Procedure = Procedure {
    name: "organization.v1.tenant_no_move",
    version: 1,
    standalone: false,
    run: tenant_no_move,
    args: &[],
};

/// `organization.v1.tenant_no_move_update`: the `UPDATE OR REPLACE` guard
/// ([`tenant_no_move_update_sql`]) on every tenant table, and both no-move
/// guards brought up to the live schema ([`no_move_refresh_part`]).
///
/// The `BEFORE INSERT` guard of [`NO_MOVE_PART`] does not see an `UPDATE`:
/// `UPDATE OR REPLACE t SET id = <victim key> WHERE id = <own key>` resolves
/// the key conflict by deleting the victim row, whichever organization holds
/// it, and the updated row takes its key. [`NO_MOVE_PART`] is released, so the
/// update guard takes this part. It runs after [`NO_MOVE_PART`]; [`tenant_sql`]
/// installs the update guard on the tables a tenant part converts from now on.
///
/// It is a refresh rather than a create-if-absent sweep because the guards'
/// identities are fixed when each trigger is created: `agents_agent_id`,
/// `nodes_node_id` and `idx_graph_edges_depends_on_dep_id` were added after
/// their tables' guards, so those guards (and the update guards `tenant_sql`
/// created at conversion time) left the indexes out.
pub const NO_MOVE_UPDATE_PART: Procedure = no_move_refresh_part("organization.v1.tenant_no_move_update");

/// `organization.v1.tenant_no_move_partial_predicate`: refreshes both no-move
/// guards (`no_move_refresh_part`) after [`tenant_no_move_sql`] gained
/// `new_predicate` (`NEW.*`) filtering for partial unique indexes, so existing
/// databases replace older `<table>_org_no_move` triggers that falsely rejected
/// cross-org inserts of rows outside a partial unique index's predicate.
pub const NO_MOVE_PARTIAL_PREDICATE_PART: Procedure =
    no_move_refresh_part("organization.v1.tenant_no_move_partial_predicate");

/// A part that brings both no-move guards (`<table>_org_no_move` and
/// `<table>_org_no_move_update`) on every tenant table up to the live schema.
///
/// A guard's identity terms are read when the trigger is created, so a part
/// that later adds a UNIQUE index to a guarded table, or rebuilds the table
/// (which drops its triggers), leaves the guard behind; the classification test
/// (`org_classification.rs`) fails when that happens. The remedy is a new part
/// of this shape, registered after the part that changed the table, because a
/// released part never runs again. For each tenant table (found by its
/// `<table>_org_immutable` trigger) it creates a missing guard and replaces a
/// guard whose SQL differs from what the generator writes now; a guard that is
/// already current is left alone, so a re-run after a crash, or on a database
/// that is already current, changes nothing. A replaced trigger is the newest
/// on its table, and SQLite fires the newest trigger first, so on such a table
/// the guard's message wins over an older trigger's when both refuse a write.
pub const fn no_move_refresh_part(name: &'static str) -> Procedure {
    Procedure { name, version: 1, standalone: false, run: refresh_no_move_guards, args: &[] }
}

fn tenant_no_move(conn: &Connection, _: &'static [&'static str]) -> anyhow::Result<String> {
    let mut ran = Vec::new();
    for table in tenant_tables(conn)? {
        let guard = format!("{table}_org_no_move");
        if trigger_exists(conn, &guard)? {
            continue;
        }
        let Some(sql) = tenant_no_move_sql(conn, &table)? else { continue };
        conn.execute_batch(&sql).with_context(|| format!("{table}: {sql}"))?;
        ran.push(sql);
    }
    Ok(ran.join("\n"))
}

fn refresh_no_move_guards(conn: &Connection, _: &'static [&'static str]) -> anyhow::Result<String> {
    type Generate = fn(&Connection, &str) -> anyhow::Result<Option<String>>;
    let guards: [(&str, Generate); 2] =
        [("org_no_move", tenant_no_move_sql), ("org_no_move_update", tenant_no_move_update_sql)];
    let mut ran = Vec::new();
    for table in tenant_tables(conn)? {
        for (suffix, generate) in guards {
            let Some(sql) = generate(conn, &table)? else { continue };
            let name = format!("{table}_{suffix}");
            let stored: Option<String> = conn
                .query_row(
                    "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = ?1",
                    [&name],
                    |r| r.get(0),
                )
                .optional()?;
            // SQLite stores the statement without its closing semicolon.
            match stored {
                Some(s) if s.trim() == sql.trim().trim_end_matches(';') => continue,
                Some(_) => {
                    let drop = format!("DROP TRIGGER {name};");
                    conn.execute_batch(&drop).with_context(|| format!("{table}: {drop}"))?;
                    ran.push(drop);
                }
                None => {}
            }
            conn.execute_batch(&sql).with_context(|| format!("{table}: {sql}"))?;
            ran.push(sql);
        }
    }
    Ok(ran.join("\n"))
}

/// Every tenant table, found by the `<table>_org_immutable` trigger every
/// tenant part creates.
fn tenant_tables(conn: &Connection) -> anyhow::Result<Vec<String>> {
    if !table_exists(conn, "orgs")? {
        bail!("orgs does not exist; apply organization.v1.store first");
    }
    let mut stmt = conn.prepare(
        "SELECT name FROM sqlite_master WHERE type = 'trigger' AND name LIKE '%\\_org\\_immutable' ESCAPE '\\' \
         ORDER BY name",
    )?;
    let triggers: Vec<String> = stmt.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
    let mut out = Vec::new();
    for trigger in triggers {
        let Some(table) = trigger.strip_suffix("_org_immutable") else { continue };
        if table_exists(conn, table)? {
            out.push(table.to_string());
        }
    }
    Ok(out)
}

fn is_identifier(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && !s.as_bytes()[0].is_ascii_digit()
        && !s.starts_with("sqlite_")
}

/// The SQL that makes `table` tenant-scoped on this database.
pub(crate) fn tenant_sql(conn: &Connection, table: &str) -> anyhow::Result<Vec<String>> {
    if !is_identifier(table) {
        bail!("{table:?} is not a plain table name");
    }
    if !table_exists(conn, table)? {
        bail!("tenant table {table} does not exist");
    }
    let org_col: Option<bool> = conn
        .query_row("SELECT \"notnull\" FROM pragma_table_info(?1) WHERE name = 'org_id'", [table], |r| {
            r.get::<_, i64>(0).map(|n| n != 0)
        })
        .optional()?;
    let mut out = Vec::new();
    match org_col {
        None => out.push(format!("ALTER TABLE {table} ADD COLUMN org_id TEXT NOT NULL DEFAULT 'default';")),
        Some(_) => out.push(format!("UPDATE {table} SET org_id = 'default' WHERE org_id IS NULL;")),
    }
    out.push(format!(
        "CREATE TRIGGER {table}_org_exists BEFORE INSERT ON {table} \
         WHEN NOT EXISTS (SELECT 1 FROM orgs WHERE id = NEW.org_id) \
         BEGIN SELECT RAISE(ABORT, 'unknown organization'); END;"
    ));
    out.push(format!(
        "CREATE TRIGGER {table}_org_immutable BEFORE UPDATE OF org_id ON {table} \
         WHEN OLD.org_id IS NOT NULL AND NEW.org_id IS NOT OLD.org_id \
         BEGIN SELECT RAISE(ABORT, 'org_id cannot change'); END;"
    ));
    // The two no-move guards (insert and update) are created only when the
    // table does not carry them yet: a part re-run after a crash (the tenant
    // columns and triggers committed, the schema part did not) drops the two
    // triggers above and reinstalls them, but it does not drop the guards, so
    // creating them unconditionally would fail with "trigger ... already
    // exists".
    let guard = format!("{table}_org_no_move");
    if !trigger_exists(conn, &guard)?
        && let Some(guard) = tenant_no_move_sql(conn, table)?
    {
        out.push(guard);
    }
    let guard = format!("{table}_org_no_move_update");
    if !trigger_exists(conn, &guard)?
        && let Some(guard) = tenant_no_move_update_sql(conn, table)?
    {
        out.push(guard);
    }
    Ok(out)
}

/// One UNIQUE index on a tenant table: the identity a replace collides on.
struct UniqueKey {
    /// A comparison against the new row, e.g. `(a) = (NEW.a)`.
    term: String,
    /// For a partial index, the `WHERE` predicate evaluated on the stored row
    /// and on the new row (`NEW.<column>`). Both the insert and update guards
    /// require both rows to satisfy it; see [`tenant_no_move_sql`] and
    /// [`tenant_no_move_update_sql`].
    predicate: Option<(String, String)>,
}

impl UniqueKey {
    fn disjunct(&self) -> String {
        match &self.predicate {
            Some((p, np)) => format!("(({}) AND ({}) AND ({}))", self.term, p, np),
            None => format!("({})", self.term),
        }
    }
}

/// The UNIQUE indexes on `table` whose columns do not include `org_id`.
///
/// A key that names `org_id` cannot collide across organizations, so it is not
/// an identity a replace could use to move a row. Every other UNIQUE index is:
/// REPLACE resolves a conflict on any of them, not only on the primary key.
///
/// An index whose statement this cannot read (an element list or a partial
/// index's `WHERE` it does not find) is an error, not a skipped index: a
/// guard that silently left an identity out would let a replace through it.
fn unique_keys(conn: &Connection, table: &str) -> anyhow::Result<Vec<UniqueKey>> {
    let mut stmt = conn.prepare(
        "SELECT name, partial FROM pragma_index_list(?1) WHERE \"unique\" = 1 AND origin <> 'pk' ORDER BY seq",
    )?;
    let indexes: Vec<(String, i64)> =
        stmt.query_map([table], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
    let mut out = Vec::new();
    for (name, partial) in indexes {
        let mut cols = conn.prepare("SELECT name FROM pragma_index_info(?1) ORDER BY seqno")?;
        let columns: Vec<Option<String>> =
            cols.query_map([&name], |r| r.get(0))?.collect::<Result<_, _>>()?;
        if columns.iter().flatten().any(|c| c == "org_id") {
            continue;
        }
        // A UNIQUE constraint's auto-index has no SQL text: its columns come
        // from `pragma_index_info`, and a plain column comparison is the whole
        // key. A `CREATE INDEX` carries its expressions and any `COLLATE` or
        // `WHERE`, so the term is read from the statement when there is one.
        let sql: Option<String> = conn
            .query_row("SELECT sql FROM sqlite_master WHERE type = 'index' AND name = ?1", [&name], |r| {
                r.get::<_, Option<String>>(0)
            })
            .optional()?
            .flatten();
        let mut terms = Vec::new();
        let mut predicate = None;
        match sql.as_deref() {
            Some(sql) => {
                let Some(elements) = index_elements(sql) else {
                    bail!("{table}: cannot read the columns of unique index {name}: {sql}");
                };
                for element in elements {
                    let element = element.trim();
                    terms.push(format!("({element}) = ({})", new_form(element, table, conn)?));
                }
                if partial != 0 {
                    let Some(p) = index_where(sql) else {
                        bail!("{table}: cannot read the WHERE of partial unique index {name}: {sql}");
                    };
                    let np = new_form(&p, table, conn)?;
                    predicate = Some((p, np));
                }
            }
            None => {
                for column in &columns {
                    let Some(column) = column else {
                        bail!("{table}: unique index {name} has an expression column but no SQL text");
                    };
                    terms.push(format!("({column}) = (NEW.{column})"));
                }
            }
        }
        if terms.is_empty() {
            bail!("{table}: unique index {name} has no columns");
        }
        out.push(UniqueKey { term: terms.join(" AND "), predicate });
    }
    Ok(out)
}

/// The byte offsets of the outermost parentheses of a `CREATE INDEX`
/// statement's element list, or `None` when they do not balance.
fn element_list(sql: &str) -> Option<(usize, usize)> {
    let open = sql.find('(')?;
    let mut depth = 0i32;
    let mut quoted = false;
    for (i, c) in sql[open..].char_indices() {
        match c {
            '\'' => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted => {
                depth -= 1;
                if depth == 0 {
                    return Some((open, open + i));
                }
            }
            _ => {}
        }
    }
    None
}

/// The expressions between the outermost parentheses of a `CREATE INDEX`
/// statement, split on top-level commas, each without a trailing `ASC` or
/// `DESC` (a sort order is not part of the value and is not valid inside the
/// guard's comparison). `COLLATE` stays: it is part of what the index compares.
fn index_elements(sql: &str) -> Option<Vec<String>> {
    let (open, close) = element_list(sql)?;
    let body = &sql[open + 1..close];
    let mut out = Vec::new();
    let mut current = String::new();
    let mut depth = 0i32;
    let mut quoted = false;
    for c in body.chars() {
        match c {
            '\'' => {
                quoted = !quoted;
                current.push(c);
            }
            '(' if !quoted => {
                depth += 1;
                current.push(c);
            }
            ')' if !quoted => {
                depth -= 1;
                current.push(c);
            }
            ',' if !quoted && depth == 0 => out.push(std::mem::take(&mut current)),
            _ => current.push(c),
        }
    }
    if !current.trim().is_empty() {
        out.push(current);
    }
    Some(out.iter().map(|e| strip_sort_order(e.trim()).to_string()).collect())
}

/// `element` without a trailing `ASC` / `DESC` keyword.
fn strip_sort_order(element: &str) -> &str {
    for word in ["ASC", "DESC"] {
        let n = element.len();
        // `get` rather than slicing: an expression element may end in a
        // multibyte character, and `n - word.len()` need not be a boundary.
        if n > word.len()
            && element.get(n - word.len()..).is_some_and(|tail| tail.eq_ignore_ascii_case(word))
            && element.as_bytes()[n - word.len() - 1].is_ascii_whitespace()
        {
            return element[..n - word.len()].trim_end();
        }
    }
    element
}

/// A partial index's `WHERE` predicate, or `None` when there is none: the text
/// after a `WHERE` keyword that follows the element list, whatever whitespace
/// surrounds it.
fn index_where(sql: &str) -> Option<String> {
    let (_, close) = element_list(sql)?;
    let after = sql[close + 1..].trim_start();
    let keyword = after.get(..5)?;
    let tail = &after[5..];
    if !keyword.eq_ignore_ascii_case("WHERE")
        || !tail.starts_with(|c: char| c.is_ascii_whitespace() || c == '(')
    {
        return None;
    }
    let predicate = tail.trim();
    (!predicate.is_empty()).then(|| predicate.to_string())
}

/// The index expression rewritten against the new row: every column of the
/// table becomes `NEW.<column>`, so `lower(name)` reads `lower(NEW.name)`. A
/// single-quoted literal is copied through untouched.
fn new_form(expr: &str, table: &str, conn: &Connection) -> anyhow::Result<String> {
    let mut stmt = conn.prepare("SELECT name FROM pragma_table_info(?1)")?;
    let columns: Vec<String> = stmt.query_map([table], |r| r.get(0))?.collect::<Result<_, _>>()?;
    let mut out = String::with_capacity(expr.len() + 8);
    let mut chars = expr.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\'' {
            out.push(c);
            for c in chars.by_ref() {
                out.push(c);
                if c == '\'' {
                    break;
                }
            }
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' {
            let mut ident = String::from(c);
            while let Some(&n) = chars.peek() {
                if n.is_ascii_alphanumeric() || n == '_' {
                    ident.push(n);
                    chars.next();
                } else {
                    break;
                }
            }
            if columns.iter().any(|col| col == &ident) {
                out.push_str("NEW.");
            }
            out.push_str(&ident);
            continue;
        }
        out.push(c);
    }
    Ok(out)
}

/// What a row of a tenant table can be reached by: every identity a REPLACE
/// conflict can resolve on, read from the live schema. Both guards are
/// generated from it, so they cover the same identities.
struct Identity {
    /// The primary key's columns in table order; empty without a declared key.
    key: Vec<String>,
    /// Whether the primary key is an identity term: it does not name `org_id`.
    key_term: bool,
    /// Whether the table is `WITHOUT ROWID`.
    without_rowid: bool,
    /// Whether the implicit `rowid` is a term of its own: a rowid table whose
    /// key is not the `INTEGER PRIMARY KEY` alias of the rowid.
    rowid_term: bool,
    /// The UNIQUE indexes that do not name `org_id`.
    uniques: Vec<UniqueKey>,
}

impl Identity {
    fn read(conn: &Connection, table: &str) -> anyhow::Result<Identity> {
        if !is_identifier(table) {
            bail!("{table:?} is not a plain table name");
        }
        // (name, pk position) in table order; pk 0 is not in the key.
        let mut stmt = conn.prepare("SELECT name, pk FROM pragma_table_info(?1) ORDER BY cid")?;
        let columns: Vec<(String, i64)> =
            stmt.query_map([table], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
        if columns.is_empty() {
            bail!("tenant table {table} does not exist");
        }
        let key: Vec<String> = columns.iter().filter(|(_, pk)| *pk > 0).map(|(n, _)| n.clone()).collect();
        // A primary key that names the organization cannot be replaced across it.
        let key_term = !key.is_empty() && !key.iter().any(|c| c == "org_id");
        let without_rowid = is_without_rowid(conn, table)?;
        let key_is_rowid = key.len() == 1
            && conn
                .query_row(
                    "SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2 AND pk = 1 AND lower(\"type\") = 'integer'",
                    [table, key[0].as_str()],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
        // A rowid table can be replaced by naming the victim's rowid, whatever
        // its key.
        let rowid_term = !without_rowid && !key_is_rowid;
        Ok(Identity { key, key_term, without_rowid, rowid_term, uniques: unique_keys(conn, table)? })
    }

    fn is_empty(&self) -> bool {
        !self.key_term && !self.rowid_term && self.uniques.is_empty()
    }

    fn key_comparison(&self) -> String {
        self.key.iter().map(|c| format!("({c}) = (NEW.{c})")).collect::<Vec<_>>().join(" AND ")
    }
}

/// The `BEFORE INSERT` guard that closes the `INSERT OR REPLACE` path past
/// `<table>_org_immutable`, or `None` when no row of `table` can move.
///
/// SQLite resolves a key conflict in `INSERT OR REPLACE` by deleting the
/// conflicting row and inserting a new one, so the column-scoped `BEFORE
/// UPDATE OF org_id` trigger never runs and the org-exists trigger is
/// satisfied by whichever organization the statement names: a replace of an
/// existing key under another `org_id` moves the row across tenants.
///
/// A `BEFORE INSERT` trigger fires before that conflict resolution and can
/// read the table, so it sees the row about to be replaced. The guard refuses
/// the insert when a row with the same identity exists under a different
/// `org_id`. Its identity is the primary key, the implicit `rowid` of a rowid
/// table, and every UNIQUE index whose columns do not include `org_id`. A
/// same-organization replace still succeeds: upserts keyed by row id are how
/// the queue and the dispatch tables write.
///
/// A trigger cannot tell `INSERT OR REPLACE` from `INSERT ... ON CONFLICT DO
/// UPDATE`, so the guard also refuses an upsert whose conflict branch would
/// have been a no-op because another organization holds the key. A writer whose
/// upsert is meant to skip in that case must look for the foreign row in or
/// before the statement and report the block, as `touch_agent` does for the
/// reserved-label heartbeat; the guard stays the backstop for every writer that
/// does not.
///
/// `None` when no row can move: a `WITHOUT ROWID` table whose primary key
/// includes `org_id` and whose every UNIQUE index includes it too. A rowid
/// table is never exempt, because a replace can name another organization's
/// rowid even when the key names `org_id`.
pub(crate) fn tenant_no_move_sql(conn: &Connection, table: &str) -> anyhow::Result<Option<String>> {
    let id = Identity::read(conn, table)?;
    if id.is_empty() {
        return Ok(None);
    }
    let mut disjuncts = Vec::new();
    if id.key_term {
        disjuncts.push(format!("({})", id.key_comparison()));
    }
    // `NEW.rowid` is -1 in a `BEFORE INSERT` trigger when the statement leaves
    // the rowid to be assigned, so the term only applies to a named one.
    if id.rowid_term {
        disjuncts.push("((NEW.rowid >= 0 AND rowid = NEW.rowid))".to_string());
    }
    for k in &id.uniques {
        disjuncts.push(k.disjunct());
    }
    Ok(Some(format!(
        "CREATE TRIGGER {table}_org_no_move BEFORE INSERT ON {table} \
         WHEN EXISTS (SELECT 1 FROM {table} WHERE org_id IS NOT NEW.org_id AND ({})) \
         BEGIN SELECT RAISE(ABORT, 'org_id cannot change'); END;",
        disjuncts.join(" OR ")
    )))
}

/// The `BEFORE UPDATE` guard that closes the `UPDATE OR REPLACE` path, or
/// `None` when no row of `table` can move (the same tables
/// [`tenant_no_move_sql`] exempts).
///
/// `UPDATE OR REPLACE t SET id = <victim key> WHERE id = <own key>` resolves the
/// key conflict by deleting the victim row, whichever organization holds it,
/// and the updated row takes its key; the same works through any UNIQUE index
/// and, on a rowid table, through `SET rowid = <victim rowid>`. Neither
/// `<table>_org_immutable` (the row's own `org_id` does not change) nor the
/// insert guard (no `INSERT` runs) sees it, and the delete fires no trigger.
///
/// The guard has the insert guard's identity terms, compared against the new
/// values: it refuses the update when a row other than the one being updated,
/// under a different `org_id`, already holds the primary key, the rowid or a
/// UNIQUE index value the row is about to take. The updated row itself is left
/// out by `rowid IS NOT OLD.rowid` (by its old primary key on a `WITHOUT
/// ROWID` table), so an update that keeps its own key passes. The rowid term
/// is `rowid = NEW.rowid` with that row left out, which matches exactly when
/// the update moves the row onto another row's rowid. A partial index's
/// predicate is required of both rows, as the index requires it for a
/// conflict, so an update of a row outside the index never collides with one
/// inside it. A same-organization `UPDATE OR REPLACE` still replaces.
///
/// The trigger is a plain `BEFORE UPDATE`, not `BEFORE UPDATE OF <columns>`,
/// and must stay one: a rowid change cannot be named in an `UPDATE OF` column
/// list (`rowid` is not a declared column), so a column-scoped trigger would
/// not fire on `UPDATE OR REPLACE t SET rowid = <victim>`, and a partial
/// index's predicate columns can bring a row into an index without touching
/// its key. It costs one indexed lookup per identity on every update.
///
/// A plain `UPDATE` that collides across organizations now fails here with
/// the guard's message rather than with SQLite's `UNIQUE constraint failed`;
/// it failed before too, only the wording changed.
///
/// The guard is correct only beside `<table>_org_immutable`, and the two are
/// not independent: `org_id IS NOT NEW.org_id` finds a victim in another
/// organization, so it cannot see an update that also moves the row *into*
/// the victim's organization (`SET org_id = <victim org>, id = <victim
/// key>`), where the victim's `org_id` equals `NEW.org_id`. That path is
/// refused only because `_org_immutable` refuses every `org_id` change.
/// Dropping or relaxing `_org_immutable` reopens it; the classification
/// test (`org_classification.rs`) requires both triggers on every tenant
/// table.
pub(crate) fn tenant_no_move_update_sql(conn: &Connection, table: &str) -> anyhow::Result<Option<String>> {
    let id = Identity::read(conn, table)?;
    if id.is_empty() {
        return Ok(None);
    }
    let mut disjuncts = Vec::new();
    if id.key_term {
        disjuncts.push(format!("({})", id.key_comparison()));
    }
    if id.rowid_term {
        disjuncts.push("(rowid = NEW.rowid)".to_string());
    }
    for k in &id.uniques {
        disjuncts.push(k.disjunct());
    }
    let own_row = if id.without_rowid {
        // A `WITHOUT ROWID` table always declares a primary key.
        let key: Vec<String> = id.key.iter().map(|c| format!("{c} IS OLD.{c}")).collect();
        format!("NOT ({})", key.join(" AND "))
    } else {
        "rowid IS NOT OLD.rowid".to_string()
    };
    Ok(Some(format!(
        "CREATE TRIGGER {table}_org_no_move_update BEFORE UPDATE ON {table} \
         WHEN EXISTS (SELECT 1 FROM {table} WHERE org_id IS NOT NEW.org_id AND {own_row} AND ({})) \
         BEGIN SELECT RAISE(ABORT, 'org_id cannot change'); END;",
        disjuncts.join(" OR ")
    )))
}

fn is_without_rowid(conn: &Connection, table: &str) -> anyhow::Result<bool> {
    if let Ok(wr) =
        conn.query_row("SELECT wr FROM pragma_table_list WHERE schema = 'main' AND name = ?1", [table], |r| {
            r.get::<_, i64>(0)
        })
    {
        return Ok(wr != 0);
    }
    // An older SQLite without `pragma_table_list`: read the declaration.
    let sql: Option<String> = conn
        .query_row("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?1", [table], |r| r.get(0))
        .optional()?;
    Ok(sql.is_some_and(|s| s.to_ascii_uppercase().contains("WITHOUT ROWID")))
}

fn tenant_columns(conn: &Connection, tables: &'static [&'static str]) -> anyhow::Result<String> {
    if !table_exists(conn, "orgs")? {
        bail!("orgs does not exist; apply organization.v1.store first");
    }
    if tables.is_empty() {
        bail!("a tenant part must list at least one table");
    }
    let mut all = Vec::new();
    for table in tables {
        for stmt in tenant_sql(conn, table)? {
            conn.execute_batch(&stmt).with_context(|| format!("{table}: {stmt}"))?;
            all.push(stmt);
        }
    }
    Ok(all.join("\n"))
}

// ---------------------------------------------------------------------------
// Organization registry persistence (the registry slice)
// ---------------------------------------------------------------------------
/// One office row. `profiles` is the capability set, stored as a JSON array.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfficeRow {
    pub id: String,
    pub org_id: String,
    pub slug: String,
    pub name: String,
    pub profiles: Vec<String>,
    pub created_at: String,
}

/// A role grant keyed by identity label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleRow {
    pub org_id: String,
    pub label: String,
    pub role: String,
    pub added_by: String,
    pub added_at: String,
    /// The agent the grant is bound to (`principal_id`, its kind `'agent'`),
    /// or `None` when not recorded: a person's grant, a label no agent of the
    /// organization held when it was written, or a legacy row (slice I7d).
    pub principal_id: Option<String>,
}

/// An agent seat. `office_slug` is the office's addressable id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatRow {
    pub org_id: String,
    pub label: String,
    pub office_id: String,
    pub office_slug: String,
    pub profile: String,
    pub agent_kind: String,
    pub created_at: String,
    /// The agent the seat is bound to, as [`RoleRow::principal_id`].
    pub principal_id: Option<String>,
}

/// A seat to insert or move. The office slug is resolved by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSeat {
    pub org_id: String,
    pub label: String,
    pub office_id: String,
    pub profile: String,
    pub agent_kind: String,
    pub created_at: String,
    /// The agent the seat is bound to, as [`RoleRow::principal_id`].
    pub principal_id: Option<String>,
}

/// A writer-passed `(kind, id)` pair: both halves or neither (`NULL`, not
/// recorded). See `docs/identity-migration.md`, open question 14.
pub type ActorPair<'a> = (Option<&'a str>, Option<&'a str>);

/// Per-organization steering halt execution mode (`docs/steering-halts.md` §5,
/// task #3226). Slice 1 stays strictly `warn`-only even when set to `enforce`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SteeringHaltMode {
    #[default]
    Warn,
    Enforce,
}

impl SteeringHaltMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Warn => "warn",
            Self::Enforce => "enforce",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "warn" => Some(Self::Warn),
            "enforce" => Some(Self::Enforce),
            _ => None,
        }
    }
}

/// Per-organization steering reactor settings stored on `orgs`
/// (`organization.v2.steering` + `organization.v3.steering_halt`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SteeringOrgSettings {
    pub idle_watchdog: bool,
    pub idle_window_secs: i64,
    pub publish_nudge: bool,
    pub max_nudges_per_claim: i64,
    pub silence_watchdog: bool,
    pub silence_window_secs: i64,
    pub duplicate_claim_guard: bool,
    pub halt_mode: SteeringHaltMode,
    pub max_halts_per_hour: i64,
}

impl Default for SteeringOrgSettings {
    fn default() -> Self {
        Self {
            idle_watchdog: false,
            idle_window_secs: crate::steering::DEFAULT_IDLE_WINDOW_SECS,
            publish_nudge: false,
            max_nudges_per_claim: crate::steering::DEFAULT_MAX_NUDGES_PER_CLAIM,
            silence_watchdog: false,
            silence_window_secs: crate::steering::DEFAULT_SILENCE_WINDOW_SECS,
            duplicate_claim_guard: false,
            halt_mode: SteeringHaltMode::Warn,
            max_halts_per_hour: crate::steering::DEFAULT_MAX_HALTS_PER_HOUR,
        }
    }
}

/// Reads of the registry. Implemented for a borrowed connection and for a
/// write transaction.
pub trait OrgRead {
    fn allowed_profiles(&mut self, org_id: &str) -> UaResult<Vec<String>>;
    fn allow_remote_embedder(&mut self, org_id: &str) -> UaResult<bool>;
    /// The organization's configured approver roles (`approval_roles`).
    fn approval_roles(&mut self, org_id: &str) -> UaResult<Vec<String>>;
    /// Per-organization opt-in allow-list of tools eligible for reusable approval passes (`#3185`).
    fn approval_reusable_pass_tools(&mut self, org_id: &str) -> UaResult<Vec<String>>;
    /// Whether the organization opted into model-assisted KG extraction.
    fn kg_model_extraction(&mut self, org_id: &str) -> UaResult<bool>;
    /// Optional organization-specific KG auto-accept confidence floor.
    fn kg_accept_threshold(&mut self, org_id: &str) -> UaResult<Option<f64>>;
    /// Per-organization nudge-only steering reactor settings (`organization.v2.steering`).
    fn steering_settings(&mut self, org_id: &str) -> UaResult<SteeringOrgSettings>;
    fn offices(&mut self, org_id: &str) -> UaResult<Vec<OfficeRow>>;
    fn roles(&mut self, org_id: &str) -> UaResult<Vec<RoleRow>>;
    fn seats(&mut self, org_id: &str) -> UaResult<Vec<SeatRow>>;
    fn services(&mut self, org_id: &str) -> UaResult<Vec<String>>;
}

/// Writes of the registry, on the caller's transaction.
pub trait OrgWrite: OrgRead {
    fn insert_office(&mut self, row: &OfficeRow) -> UaResult<()>;
    /// Insert a role grant. `by` is the verified `(kind, id)` pair of
    /// `row.added_by` (`org_role_grants.added_by_kind` / `added_by_id`,
    /// writer-passed): both halves or neither. `row.principal_id` is written
    /// as the subject pair (`'agent'` and the id, or both `NULL`).
    fn insert_role(&mut self, row: &RoleRow, by: ActorPair<'_>) -> UaResult<()>;
    /// Re-grant a role. `added_by` is rewritten, so its pair is rewritten in
    /// the same statement: `by`, or `NULL` when not recorded, never the
    /// previous actor's pair beside the new label (slice I7a). The subject
    /// pair is rewritten from `row.principal_id` in the same statement, so a
    /// re-grant binds the row to the agent it names now (slice I7d).
    fn update_role(&mut self, row: &RoleRow, by: ActorPair<'_>) -> UaResult<()>;
    /// Insert a seat with its subject pair from `row.principal_id`.
    fn insert_seat(&mut self, row: &NewSeat) -> UaResult<()>;
    /// Move a seat, rewriting its subject pair from `row.principal_id`.
    fn update_seat(&mut self, row: &NewSeat) -> UaResult<()>;
    /// Remove the agent's ID-bound seats in this organization.
    fn delete_agent_seats(&mut self, org_id: &str, agent_id: &str) -> UaResult<usize>;
    fn insert_service(&mut self, org_id: &str, label: &str) -> UaResult<()>;
    fn set_allowed_profiles(&mut self, org_id: &str, profiles: &[String]) -> UaResult<()>;
    fn set_allow_remote_embedder(&mut self, org_id: &str, allow: bool) -> UaResult<()>;
    fn set_approval_roles(&mut self, org_id: &str, roles: &[String]) -> UaResult<()>;
    fn set_approval_reusable_pass_tools(&mut self, org_id: &str, tools: &[String]) -> UaResult<()>;
    fn set_kg_model_extraction(&mut self, org_id: &str, enabled: bool) -> UaResult<()>;
    fn set_kg_accept_threshold(&mut self, org_id: &str, threshold: Option<f64>) -> UaResult<()>;
    fn set_steering_settings(&mut self, org_id: &str, settings: SteeringOrgSettings) -> UaResult<()>;
    fn record(&mut self, org_id: &str, channel: &str, payload: Value, originator: &str) -> UaResult<()>;
}

/// A read of the sqlite store.
pub struct SqliteOrg<'a> {
    conn: &'a Connection,
}

impl<'a> SqliteOrg<'a> {
    pub fn new(conn: &'a Connection) -> Self {
        Self { conn }
    }
}

fn decode_profiles(raw: &str) -> UaResult<Vec<String>> {
    serde_json::from_str(raw)
        .map_err(|e| UaError::internal(format!("stored profiles are not a JSON array: {e}")))
}

fn allowed_profiles_sql(c: &Connection, org_id: &str) -> UaResult<Vec<String>> {
    let raw: Option<String> =
        c.query_row("SELECT allowed_profiles FROM orgs WHERE id = ?1", [org_id], |r| r.get(0)).optional()?;
    let Some(raw) = raw else {
        return Err(UaError::not_found(format!("unknown organization {org_id}")));
    };
    decode_profiles(&raw)
}

fn allow_remote_embedder_sql(c: &Connection, org_id: &str) -> UaResult<bool> {
    let raw: Option<i64> = c
        .query_row("SELECT allow_remote_embedder FROM orgs WHERE id = ?1", [org_id], |r| r.get(0))
        .optional()?;
    let Some(raw) = raw else {
        return Err(UaError::not_found(format!("unknown organization {org_id}")));
    };
    Ok(raw != 0)
}

fn approval_roles_sql(c: &Connection, org_id: &str) -> UaResult<Vec<String>> {
    let raw: Option<String> =
        c.query_row("SELECT approval_roles FROM orgs WHERE id = ?1", [org_id], |r| r.get(0)).optional()?;
    let Some(raw) = raw else {
        return Err(UaError::not_found(format!("unknown organization {org_id}")));
    };
    decode_profiles(&raw)
}

/// Read both `allowed_profiles` and `approval_roles` for `org_id` in one
/// primary-key lookup (task `#3457`: keeps per-request person resolution to a
/// single `orgs` row read).
pub fn approval_policy_lists(c: &Connection, org_id: &str) -> UaResult<(Vec<String>, Vec<String>)> {
    let raw: Option<(String, String)> = c
        .query_row("SELECT allowed_profiles, approval_roles FROM orgs WHERE id = ?1", [org_id], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    let Some((allowed_raw, roles_raw)) = raw else {
        return Err(UaError::not_found(format!("unknown organization {org_id}")));
    };
    Ok((decode_profiles(&allowed_raw)?, decode_profiles(&roles_raw)?))
}

fn approval_reusable_pass_tools_sql(c: &Connection, org_id: &str) -> UaResult<Vec<String>> {
    let raw: Option<String> = c
        .query_row("SELECT approval_reusable_pass_tools FROM orgs WHERE id = ?1", [org_id], |r| r.get(0))
        .optional()?;
    let Some(raw) = raw else {
        return Err(UaError::not_found(format!("unknown organization {org_id}")));
    };
    decode_profiles(&raw)
}

/// Whether organization `org_id` has opted into model-assisted KG extraction.
/// Fails closed (`false`) if the column or organization is absent.
pub fn kg_model_extraction_enabled(c: &Connection, org_id: &str) -> bool {
    c.query_row("SELECT kg_model_extraction FROM orgs WHERE id = ?1", [org_id], |r| r.get::<_, i64>(0))
        .map(|v| v != 0)
        .unwrap_or(false)
}

/// Optional per-organization KG auto-accept confidence threshold (`None` when
/// unset or unavailable).
pub fn kg_accept_threshold_for(c: &Connection, org_id: &str) -> Option<f64> {
    c.query_row("SELECT kg_accept_threshold FROM orgs WHERE id = ?1", [org_id], |r| {
        r.get::<_, Option<f64>>(0)
    })
    .ok()
    .flatten()
}

fn kg_model_extraction_sql(c: &Connection, org_id: &str) -> UaResult<bool> {
    let raw: Option<i64> = c
        .query_row("SELECT kg_model_extraction FROM orgs WHERE id = ?1", [org_id], |r| r.get(0))
        .optional()?;
    let Some(raw) = raw else {
        return Err(UaError::not_found(format!("unknown organization {org_id}")));
    };
    Ok(raw != 0)
}

fn kg_accept_threshold_sql(c: &Connection, org_id: &str) -> UaResult<Option<f64>> {
    let raw: Option<Option<f64>> = c
        .query_row("SELECT kg_accept_threshold FROM orgs WHERE id = ?1", [org_id], |r| r.get(0))
        .optional()?;
    let Some(raw) = raw else {
        return Err(UaError::not_found(format!("unknown organization {org_id}")));
    };
    Ok(raw)
}

fn steering_settings_sql(c: &Connection, org_id: &str) -> UaResult<SteeringOrgSettings> {
    let raw: Option<SteeringOrgSettings> = c
        .query_row(
            "SELECT steering_idle_watchdog, steering_idle_window_secs, \
                    steering_publish_nudge, steering_max_nudges_per_claim, \
                    steering_silence_watchdog, steering_silence_window_secs, \
                    steering_duplicate_claim_guard, steering_halt_mode, \
                    steering_max_halts_per_hour \
             FROM orgs WHERE id = ?1",
            [org_id],
            |r| {
                let mode_raw: String = r.get(7)?;
                let halt_mode = SteeringHaltMode::parse(&mode_raw).unwrap_or(SteeringHaltMode::Warn);
                Ok(SteeringOrgSettings {
                    idle_watchdog: r.get::<_, i64>(0)? != 0,
                    idle_window_secs: r.get(1)?,
                    publish_nudge: r.get::<_, i64>(2)? != 0,
                    max_nudges_per_claim: r.get(3)?,
                    silence_watchdog: r.get::<_, i64>(4)? != 0,
                    silence_window_secs: r.get(5)?,
                    duplicate_claim_guard: r.get::<_, i64>(6)? != 0,
                    halt_mode,
                    max_halts_per_hour: r.get(8)?,
                })
            },
        )
        .optional()?;
    let Some(raw) = raw else {
        return Err(UaError::not_found(format!("unknown organization {org_id}")));
    };
    Ok(raw)
}

fn offices_sql(c: &Connection, org_id: &str) -> UaResult<Vec<OfficeRow>> {
    let mut stmt = c.prepare(
        "SELECT id, org_id, slug, name, profiles, created_at FROM offices \
         WHERE org_id = ?1 ORDER BY created_at, id",
    )?;
    let rows = stmt.query_map([org_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (id, org_id, slug, name, profiles, created_at) = row?;
        out.push(OfficeRow { id, org_id, slug, name, profiles: decode_profiles(&profiles)?, created_at });
    }
    Ok(out)
}

fn roles_sql(c: &Connection, org_id: &str) -> UaResult<Vec<RoleRow>> {
    let mut stmt = c.prepare(
        "SELECT org_id, label, role, added_by, added_at, principal_id FROM org_role_grants \
         WHERE org_id = ?1 ORDER BY label COLLATE NOCASE",
    )?;
    let rows = stmt.query_map([org_id], |r| {
        Ok(RoleRow {
            org_id: r.get(0)?,
            label: r.get(1)?,
            role: r.get(2)?,
            added_by: r.get(3)?,
            added_at: r.get(4)?,
            principal_id: r.get(5)?,
        })
    })?;
    rows.collect::<Result<Vec<_>, _>>().map_err(UaError::from)
}

fn seats_sql(c: &Connection, org_id: &str) -> UaResult<Vec<SeatRow>> {
    let mut stmt = c.prepare(
        "SELECT s.org_id, s.label, s.office_id, o.slug, s.profile, s.agent_kind, s.created_at, \
         s.principal_id FROM org_seats s \
         JOIN offices o ON o.org_id = s.org_id AND o.id = s.office_id \
         WHERE s.org_id = ?1 \
         ORDER BY o.created_at, o.id, s.created_at, s.label COLLATE NOCASE",
    )?;
    let rows = stmt.query_map([org_id], |r| {
        Ok(SeatRow {
            org_id: r.get(0)?,
            label: r.get(1)?,
            office_id: r.get(2)?,
            office_slug: r.get(3)?,
            profile: r.get(4)?,
            agent_kind: r.get(5)?,
            created_at: r.get(6)?,
            principal_id: r.get(7)?,
        })
    })?;
    rows.collect::<Result<Vec<_>, _>>().map_err(UaError::from)
}

/// The kind half of a registry subject pair: `'agent'` beside an id, else
/// `NULL` (until M1 a registry pair names an agent only, `principal_agent`).
fn subject_kind(id: &Option<String>) -> Option<&'static str> {
    id.as_ref().map(|_| "agent")
}

fn services_sql(c: &Connection, org_id: &str) -> UaResult<Vec<String>> {
    let mut stmt = c.prepare(
        "SELECT label FROM org_service_identities WHERE org_id = ?1 ORDER BY label COLLATE NOCASE",
    )?;
    let rows = stmt.query_map([org_id], |r| r.get(0))?;
    rows.collect::<Result<Vec<_>, _>>().map_err(UaError::from)
}

impl OrgRead for SqliteOrg<'_> {
    fn allowed_profiles(&mut self, org_id: &str) -> UaResult<Vec<String>> {
        allowed_profiles_sql(self.conn, org_id)
    }
    fn allow_remote_embedder(&mut self, org_id: &str) -> UaResult<bool> {
        allow_remote_embedder_sql(self.conn, org_id)
    }
    fn approval_roles(&mut self, org_id: &str) -> UaResult<Vec<String>> {
        approval_roles_sql(self.conn, org_id)
    }
    fn approval_reusable_pass_tools(&mut self, org_id: &str) -> UaResult<Vec<String>> {
        approval_reusable_pass_tools_sql(self.conn, org_id)
    }
    fn kg_model_extraction(&mut self, org_id: &str) -> UaResult<bool> {
        kg_model_extraction_sql(self.conn, org_id)
    }
    fn kg_accept_threshold(&mut self, org_id: &str) -> UaResult<Option<f64>> {
        kg_accept_threshold_sql(self.conn, org_id)
    }
    fn steering_settings(&mut self, org_id: &str) -> UaResult<SteeringOrgSettings> {
        steering_settings_sql(self.conn, org_id)
    }
    fn offices(&mut self, org_id: &str) -> UaResult<Vec<OfficeRow>> {
        offices_sql(self.conn, org_id)
    }
    fn roles(&mut self, org_id: &str) -> UaResult<Vec<RoleRow>> {
        roles_sql(self.conn, org_id)
    }
    fn seats(&mut self, org_id: &str) -> UaResult<Vec<SeatRow>> {
        seats_sql(self.conn, org_id)
    }
    fn services(&mut self, org_id: &str) -> UaResult<Vec<String>> {
        services_sql(self.conn, org_id)
    }
}

impl OrgRead for WriteTx<'_> {
    fn allowed_profiles(&mut self, org_id: &str) -> UaResult<Vec<String>> {
        allowed_profiles_sql(self, org_id)
    }
    fn allow_remote_embedder(&mut self, org_id: &str) -> UaResult<bool> {
        allow_remote_embedder_sql(self, org_id)
    }
    fn approval_roles(&mut self, org_id: &str) -> UaResult<Vec<String>> {
        approval_roles_sql(self, org_id)
    }
    fn approval_reusable_pass_tools(&mut self, org_id: &str) -> UaResult<Vec<String>> {
        approval_reusable_pass_tools_sql(self, org_id)
    }
    fn kg_model_extraction(&mut self, org_id: &str) -> UaResult<bool> {
        kg_model_extraction_sql(self, org_id)
    }
    fn kg_accept_threshold(&mut self, org_id: &str) -> UaResult<Option<f64>> {
        kg_accept_threshold_sql(self, org_id)
    }
    fn steering_settings(&mut self, org_id: &str) -> UaResult<SteeringOrgSettings> {
        steering_settings_sql(self, org_id)
    }
    fn offices(&mut self, org_id: &str) -> UaResult<Vec<OfficeRow>> {
        offices_sql(self, org_id)
    }
    fn roles(&mut self, org_id: &str) -> UaResult<Vec<RoleRow>> {
        roles_sql(self, org_id)
    }
    fn seats(&mut self, org_id: &str) -> UaResult<Vec<SeatRow>> {
        seats_sql(self, org_id)
    }
    fn services(&mut self, org_id: &str) -> UaResult<Vec<String>> {
        services_sql(self, org_id)
    }
}

impl OrgWrite for WriteTx<'_> {
    fn insert_office(&mut self, row: &OfficeRow) -> UaResult<()> {
        let profiles = serde_json::to_string(&row.profiles)?;
        self.execute(
            "INSERT INTO offices (id, org_id, slug, name, profiles, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![row.id, row.org_id, row.slug, row.name, profiles, row.created_at],
        )?;
        Ok(())
    }

    fn insert_role(&mut self, row: &RoleRow, by: ActorPair<'_>) -> UaResult<()> {
        self.execute(
            "INSERT INTO org_role_grants (org_id, label, role, added_by, added_at, added_by_kind, added_by_id, \
             principal_kind, principal_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                row.org_id,
                row.label,
                row.role,
                row.added_by,
                row.added_at,
                by.0,
                by.1,
                subject_kind(&row.principal_id),
                row.principal_id
            ],
        )?;
        Ok(())
    }

    fn update_role(&mut self, row: &RoleRow, by: ActorPair<'_>) -> UaResult<()> {
        let n = self.execute(
            "UPDATE org_role_grants SET role = ?1, added_by = ?2, added_at = ?3, added_by_kind = ?6, \
             added_by_id = ?7, principal_kind = ?8, principal_id = ?9 \
             WHERE org_id = ?4 AND label = ?5 COLLATE NOCASE",
            params![
                row.role,
                row.added_by,
                row.added_at,
                row.org_id,
                row.label,
                by.0,
                by.1,
                subject_kind(&row.principal_id),
                row.principal_id
            ],
        )?;
        if n == 0 {
            return Err(UaError::not_found(format!("no role grant for {}", row.label)));
        }
        Ok(())
    }

    fn insert_seat(&mut self, row: &NewSeat) -> UaResult<()> {
        self.execute(
            "INSERT INTO org_seats (org_id, label, office_id, profile, agent_kind, created_at, principal_kind, \
             principal_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                row.org_id,
                row.label,
                row.office_id,
                row.profile,
                row.agent_kind,
                row.created_at,
                subject_kind(&row.principal_id),
                row.principal_id
            ],
        )?;
        Ok(())
    }

    fn update_seat(&mut self, row: &NewSeat) -> UaResult<()> {
        let n = self.execute(
            "UPDATE org_seats SET office_id = ?1, profile = ?2, agent_kind = ?3, principal_kind = ?6, \
             principal_id = ?7 WHERE org_id = ?4 AND label = ?5 COLLATE NOCASE",
            params![
                row.office_id,
                row.profile,
                row.agent_kind,
                row.org_id,
                row.label,
                subject_kind(&row.principal_id),
                row.principal_id
            ],
        )?;
        if n == 0 {
            return Err(UaError::not_found(format!("no seat for {}", row.label)));
        }
        Ok(())
    }

    fn delete_agent_seats(&mut self, org_id: &str, agent_id: &str) -> UaResult<usize> {
        Ok(self.execute(
            "DELETE FROM org_seats WHERE org_id = ?1 AND principal_kind = 'agent' AND principal_id = ?2",
            params![org_id, agent_id],
        )?)
    }

    fn insert_service(&mut self, org_id: &str, label: &str) -> UaResult<()> {
        self.execute(
            "INSERT INTO org_service_identities (org_id, label) VALUES (?1, ?2)",
            params![org_id, label],
        )?;
        Ok(())
    }

    fn set_allowed_profiles(&mut self, org_id: &str, profiles: &[String]) -> UaResult<()> {
        let raw = serde_json::to_string(profiles)?;
        let n = self.execute("UPDATE orgs SET allowed_profiles = ?1 WHERE id = ?2", params![raw, org_id])?;
        if n == 0 {
            return Err(UaError::not_found(format!("unknown organization {org_id}")));
        }
        Ok(())
    }

    fn set_allow_remote_embedder(&mut self, org_id: &str, allow: bool) -> UaResult<()> {
        let n = self.execute(
            "UPDATE orgs SET allow_remote_embedder = ?1 WHERE id = ?2",
            params![i64::from(allow), org_id],
        )?;
        if n == 0 {
            return Err(UaError::not_found(format!("unknown organization {org_id}")));
        }
        Ok(())
    }

    fn set_approval_roles(&mut self, org_id: &str, roles: &[String]) -> UaResult<()> {
        let raw = serde_json::to_string(roles)?;
        let n = self.execute("UPDATE orgs SET approval_roles = ?1 WHERE id = ?2", params![raw, org_id])?;
        if n == 0 {
            return Err(UaError::not_found(format!("unknown organization {org_id}")));
        }
        Ok(())
    }

    fn set_approval_reusable_pass_tools(&mut self, org_id: &str, tools: &[String]) -> UaResult<()> {
        let raw = serde_json::to_string(tools)?;
        let n = self.execute(
            "UPDATE orgs SET approval_reusable_pass_tools = ?1 WHERE id = ?2",
            params![raw, org_id],
        )?;
        if n == 0 {
            return Err(UaError::not_found(format!("unknown organization {org_id}")));
        }
        Ok(())
    }

    fn set_kg_model_extraction(&mut self, org_id: &str, enabled: bool) -> UaResult<()> {
        let n = self.execute(
            "UPDATE orgs SET kg_model_extraction = ?1 WHERE id = ?2",
            params![i64::from(enabled), org_id],
        )?;
        if n == 0 {
            return Err(UaError::not_found(format!("unknown organization {org_id}")));
        }
        Ok(())
    }

    fn set_kg_accept_threshold(&mut self, org_id: &str, threshold: Option<f64>) -> UaResult<()> {
        let n = self
            .execute("UPDATE orgs SET kg_accept_threshold = ?1 WHERE id = ?2", params![threshold, org_id])?;
        if n == 0 {
            return Err(UaError::not_found(format!("unknown organization {org_id}")));
        }
        Ok(())
    }

    fn set_steering_settings(&mut self, org_id: &str, settings: SteeringOrgSettings) -> UaResult<()> {
        let n = self.execute(
            "UPDATE orgs \
             SET steering_idle_watchdog = ?1, \
                 steering_idle_window_secs = ?2, \
                 steering_publish_nudge = ?3, \
                 steering_max_nudges_per_claim = ?4, \
                 steering_silence_watchdog = ?5, \
                 steering_silence_window_secs = ?6, \
                 steering_duplicate_claim_guard = ?7, \
                 steering_halt_mode = ?8, \
                 steering_max_halts_per_hour = ?9 \
             WHERE id = ?10",
            params![
                i64::from(settings.idle_watchdog),
                settings.idle_window_secs,
                i64::from(settings.publish_nudge),
                settings.max_nudges_per_claim,
                i64::from(settings.silence_watchdog),
                settings.silence_window_secs,
                i64::from(settings.duplicate_claim_guard),
                settings.halt_mode.as_str(),
                settings.max_halts_per_hour,
                org_id,
            ],
        )?;
        if n == 0 {
            return Err(UaError::not_found(format!("unknown organization {org_id}")));
        }
        Ok(())
    }

    fn record(&mut self, org_id: &str, channel: &str, payload: Value, originator: &str) -> UaResult<()> {
        ledger::append(self, EventInput::new(org_id, channel, payload).by(originator))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{self, EventInput};
    use crate::schema::{Part, SchemaPart, apply};
    use crate::{Db, schema};
    use serde_json::json;

    fn store_db() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        apply(
            &mut conn,
            &[Part::from(ledger::SCHEMA), Part::from(ledger::META_SCHEMA), Part::from(STORE_PART)],
        )
        .unwrap();
        conn
    }

    #[test]
    fn the_store_part_seeds_one_default_organization() {
        let conn = store_db();
        let rows: Vec<(String, String, String, String, String)> = conn
            .prepare("SELECT id, slug, status, memory_default_visibility, created_at FROM orgs")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(rows.len(), 1);
        let (id, slug, status, visibility, created_at) = &rows[0];
        assert_eq!(
            (id.as_str(), slug.as_str(), status.as_str(), visibility.as_str()),
            ("default", "default", "active", "org")
        );
        assert!(
            ua_core::time::parse_ts(created_at).is_some() && created_at.ends_with("+00:00"),
            "{created_at}"
        );
        let profiles: String = conn
            .query_row("SELECT allowed_profiles FROM orgs WHERE id = 'default'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(serde_json::from_str::<Vec<String>>(&profiles).unwrap().len(), 10);

        let err = conn.execute("DELETE FROM orgs WHERE id = 'default'", []).unwrap_err().to_string();
        assert!(err.contains("never deleted"), "{err}");

        // The audit record names the bound timestamp.
        let generated: String = conn
            .query_row(
                "SELECT generated_sql FROM schema_procedures WHERE name = 'organization.v1.store'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            generated.contains(created_at.as_str()) && generated.contains("CREATE TABLE orgs"),
            "{generated}"
        );
    }

    /// Task #3448: only a list the hub wrote gains the `approver` profile.
    #[test]
    fn the_approver_profile_reaches_organizations_that_never_chose_a_list() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(ORGS_SQL).unwrap();
        conn.execute(SEED_SQL, (DEFAULT_ORG, DEFAULT_ORG_PROFILES, "2026-01-01T00:00:00+00:00")).unwrap();
        conn.execute_batch(
            "INSERT INTO orgs (id, slug, display_name, created_at) VALUES ('untouched', 'u', 'U', 'x'); \
             INSERT INTO orgs (id, slug, display_name, created_at, allowed_profiles) VALUES \
             ('sorted', 's', 'S', 'x', '[\" acp-session\",\"developer\",\"lead\",\"public\",\"remote-assistant\",\"research\",\"reviewer\"]'), \
             ('chosen', 'c', 'C', 'x', '[\"developer\",\"lead\"]'), \
             ('widened', 'w', 'W', 'x', '[\"public\",\"remote-assistant\",\"research\",\"acp-session\",\"reviewer\",\"developer\",\"lead\",\"coordinator\"]'), \
             ('odd', 'o', 'O', 'x', '[1]');",
        )
        .unwrap();
        let list = |id: &str| -> String {
            conn.query_row("SELECT allowed_profiles FROM orgs WHERE id = ?1", [id], |r| r.get(0)).unwrap()
        };
        let record = allow_approver_profile(&conn, &[]).unwrap();
        for id in [DEFAULT_ORG, "untouched", "sorted"] {
            assert!(list(id).ends_with(",\"approver\"]"), "{id}: {}", list(id));
            assert!(record.contains(&format!("WHERE id = '{id}'")), "{record}");
        }
        assert_eq!(list("untouched"), serde_json::to_string(NEW_ORG_PROFILES).unwrap());
        assert_eq!(list("chosen"), "[\"developer\",\"lead\"]");
        assert!(list("widened").ends_with(",\"coordinator\"]"), "{}", list("widened"));
        assert_eq!(list("odd"), "[1]");

        let again = allow_approver_profile(&conn, &[]).unwrap();
        assert!(again.starts_with("--"), "a second run changes nothing: {again}");
    }

    #[test]
    fn events_carry_the_default_organization_and_hash_form_2() {
        let db = Db::open_in_memory(&[
            Part::from(ledger::SCHEMA),
            Part::from(ledger::META_SCHEMA),
            Part::from(STORE_PART),
        ])
        .unwrap();
        db.write(|tx| {
            ledger::append(tx, EventInput::new(ua_core::DEFAULT_ORG, "test.event", json!({ "i": 1 })))
        })
        .unwrap();
        let (org, hash_v): (String, i64) = db
            .read(|c| {
                Ok(c.query_row("SELECT org_id, hash_v FROM event_log", [], |r| Ok((r.get(0)?, r.get(1)?)))?)
            })
            .unwrap();
        assert_eq!((org.as_str(), hash_v), (DEFAULT_ORG, 2));
        assert!(db.read(ledger::verify).unwrap().ok);
    }

    #[test]
    fn rows_already_in_the_ledger_are_backfilled() {
        let mut conn = Connection::open_in_memory().unwrap();
        apply(&mut conn, &[ledger::SCHEMA]).unwrap();
        conn.execute(
            "INSERT INTO event_log (ulid, channel, payload, created_at) \
             VALUES ('01J0000000000000000000000A', 'legacy.event', '{}', '2026-01-01T00:00:00+00:00')",
            [],
        )
        .unwrap();
        apply(&mut conn, &[Part::from(ledger::SCHEMA), Part::from(STORE_PART)]).unwrap();
        let (org, hash_v): (String, i64) = conn
            .query_row("SELECT org_id, hash_v FROM event_log", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        assert_eq!((org.as_str(), hash_v), ("default", 1));
    }

    #[test]
    fn an_existing_orgs_table_of_another_shape_refuses_the_part() {
        let mut conn = Connection::open_in_memory().unwrap();
        apply(&mut conn, &[ledger::SCHEMA]).unwrap();
        conn.execute_batch("CREATE TABLE orgs (id TEXT PRIMARY KEY, name TEXT);").unwrap();
        let err =
            apply(&mut conn, &[Part::from(ledger::SCHEMA), Part::from(STORE_PART)]).unwrap_err().to_string();
        assert!(err.contains("organization.v1.store") && err.contains("orgs"), "{err}");
        let recorded: i64 = conn
            .query_row("SELECT COUNT(*) FROM schema_parts WHERE name = 'organization.v1.store'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(recorded, 0);
    }

    const DEMO: SchemaPart = SchemaPart {
        name: "org_demo.v1",
        sql: "CREATE TABLE widgets (id INTEGER PRIMARY KEY);
              CREATE TABLE legacy (id INTEGER PRIMARY KEY, org_id TEXT);
              INSERT INTO widgets (id) VALUES (1);
              INSERT INTO legacy (id, org_id) VALUES (1, NULL);",
    };
    const DEMO_TENANT: Procedure = tenant_part("organization.v1.demo", &["widgets", "legacy"]);

    fn tenant_db() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        apply(
            &mut conn,
            &[Part::from(ledger::SCHEMA), Part::from(STORE_PART), Part::from(DEMO), Part::from(DEMO_TENANT)],
        )
        .unwrap();
        conn
    }

    #[test]
    fn a_tenant_part_adds_or_backfills_org_id_and_generates_both_triggers() {
        let conn = tenant_db();
        let notnull: i64 = conn
            .query_row(
                "SELECT \"notnull\" FROM pragma_table_info('widgets') WHERE name = 'org_id'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(notnull, 1);
        for t in ["widgets", "legacy"] {
            let org: String =
                conn.query_row(&format!("SELECT org_id FROM {t} WHERE id = 1"), [], |r| r.get(0)).unwrap();
            assert_eq!(org, "default", "{t}");
            for suffix in ["org_exists", "org_immutable"] {
                let n: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND name = ?1 AND tbl_name = ?2",
                        [format!("{t}_{suffix}"), t.to_string()],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(n, 1, "{t}_{suffix}");
            }
        }
        let generated: String = conn
            .query_row(
                "SELECT generated_sql FROM schema_procedures WHERE name = 'organization.v1.demo'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(generated.contains("ALTER TABLE widgets ADD COLUMN org_id"), "{generated}");
        assert!(
            generated.contains("UPDATE legacy SET org_id = 'default' WHERE org_id IS NULL"),
            "{generated}"
        );
    }

    /// A table added to a released tenant part, without a new name or
    /// version, must be refused on a database that already ran the part,
    /// not silently skipped (fresh databases would get the table, existing
    /// ones would not).
    #[test]
    fn a_tenant_part_whose_table_list_changed_is_refused() {
        let mut conn = tenant_db();
        conn.execute_batch("CREATE TABLE gadgets (id INTEGER PRIMARY KEY);").unwrap();
        const GROWN: Procedure = tenant_part("organization.v1.demo", &["widgets", "legacy", "gadgets"]);
        let err = apply(&mut conn, &[GROWN]).unwrap_err().to_string();
        assert!(
            err.contains("organization.v1.demo") && err.contains("changed after it was applied"),
            "{err}"
        );
        assert!(err.contains(r#"args ["widgets","legacy"]"#), "{err}");
        assert!(err.contains(r#"args ["widgets","legacy","gadgets"]"#), "{err}");
        let gadgets_org: i64 = conn
            .query_row("SELECT COUNT(*) FROM pragma_table_info('gadgets') WHERE name = 'org_id'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(gadgets_org, 0, "nothing ran");
        // The same list again is a no-op.
        assert!(apply(&mut conn, &[DEMO_TENANT]).unwrap().is_empty());
    }

    #[test]
    fn generated_triggers_refuse_an_unknown_organization_and_a_changed_org_id() {
        let conn = tenant_db();
        let err =
            conn.execute("INSERT INTO widgets (id, org_id) VALUES (2, 'nope')", []).unwrap_err().to_string();
        assert!(err.contains("unknown organization"), "{err}");
        conn.execute("INSERT INTO widgets (id) VALUES (3)", []).unwrap();
        for t in ["widgets", "legacy"] {
            let err = conn
                .execute(&format!("UPDATE {t} SET org_id = 'other' WHERE id = 1"), [])
                .unwrap_err()
                .to_string();
            assert!(err.contains("org_id cannot change"), "{t}: {err}");
        }
    }

    fn tenant_db_with_org_b() -> Connection {
        let conn = tenant_db();
        conn.execute(
            "INSERT INTO orgs (id, slug, display_name, status, created_at) \
             VALUES ('org-b', 'org-b', 'Org B', 'active', '2026-01-01T00:00:00+00:00')",
            [],
        )
        .unwrap();
        conn
    }

    /// The hole this guard closes: `INSERT OR REPLACE` resolves the key
    /// conflict by deleting and re-inserting, so `_org_immutable` never runs.
    /// The row must stay in its own organization and the write must do
    /// nothing, while a replace within the organization still upserts.
    #[test]
    fn the_no_move_guard_refuses_a_replace_that_moves_a_row_to_another_organization() {
        let conn = tenant_db_with_org_b();
        for t in ["widgets", "legacy"] {
            let before: String =
                conn.query_row(&format!("SELECT org_id FROM {t} WHERE id = 1"), [], |r| r.get(0)).unwrap();
            assert_eq!(before, "default", "{t}");
            // Same organization: an ordinary upsert, still allowed.
            conn.execute(&format!("INSERT OR REPLACE INTO {t} (id, org_id) VALUES (1, 'default')"), [])
                .unwrap_or_else(|e| panic!("{t} same-org replace refused: {e}"));
            let err = conn
                .execute(&format!("INSERT OR REPLACE INTO {t} (id, org_id) VALUES (1, 'org-b')"), [])
                .unwrap_err()
                .to_string();
            assert!(err.contains("org_id cannot change"), "{t}: {err}");
            let after: String =
                conn.query_row(&format!("SELECT org_id FROM {t} WHERE id = 1"), [], |r| r.get(0)).unwrap();
            assert_eq!(after, "default", "{t} row stayed in its organization");
        }
    }

    /// A rowid table whose primary key is not the rowid can also be replaced
    /// by naming the victim's rowid, so the guard carries both identities.
    #[test]
    fn the_no_move_guard_covers_the_rowid_of_a_rowid_table_with_a_composite_key() {
        let conn = tenant_db_with_org_b();
        conn.execute_batch(
            "CREATE TABLE pairs (a TEXT NOT NULL, b TEXT NOT NULL, org_id TEXT NOT NULL DEFAULT 'default', \
             v TEXT, PRIMARY KEY (a, b));",
        )
        .unwrap();
        conn.execute("INSERT INTO pairs (a, b, v) VALUES ('x', 'y', 'one')", []).unwrap();
        conn.execute("INSERT INTO pairs (a, b, v) VALUES ('x', 'z', 'other')", []).unwrap();
        let sql = tenant_no_move_sql(&conn, "pairs").unwrap().expect("a composite key can move");
        assert!(sql.contains("(a) = (NEW.a) AND (b) = (NEW.b)"), "{sql}");
        assert!(sql.contains("rowid = NEW.rowid"), "{sql}");
        conn.execute_batch(&sql).unwrap();
        // By key.
        let err = conn
            .execute("INSERT OR REPLACE INTO pairs (a, b, org_id) VALUES ('x', 'y', 'org-b')", [])
            .unwrap_err()
            .to_string();
        assert!(err.contains("org_id cannot change"), "{err}");
        // By rowid, with a fresh key so the key conflict cannot be what refuses it.
        let rowid: i64 =
            conn.query_row("SELECT rowid FROM pairs WHERE a = 'x' AND b = 'z'", [], |r| r.get(0)).unwrap();
        let err = conn
            .execute(
                &format!(
                    "INSERT OR REPLACE INTO pairs (rowid, a, b, org_id) VALUES ({rowid}, 'n', 'n', 'org-b')"
                ),
                [],
            )
            .unwrap_err()
            .to_string();
        assert!(err.contains("org_id cannot change"), "{err}");
        // The victim is intact.
        let (a, org): (String, String) = conn
            .query_row(&format!("SELECT a, org_id FROM pairs WHERE rowid = {rowid}"), [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!((a.as_str(), org.as_str()), ("x", "default"));
    }

    /// A tenant table with no primary key can still be replaced by rowid.
    #[test]
    fn the_no_move_guard_covers_a_table_without_a_primary_key() {
        let conn = tenant_db_with_org_b();
        conn.execute_batch("CREATE TABLE tail (org_id TEXT NOT NULL DEFAULT 'default', body TEXT);").unwrap();
        conn.execute("INSERT INTO tail (body) VALUES ('keep')", []).unwrap();
        let sql = tenant_no_move_sql(&conn, "tail").unwrap().expect("a rowid table can move");
        assert!(sql.contains("rowid = NEW.rowid"), "{sql}");
        conn.execute_batch(&sql).unwrap();
        let err = conn
            .execute("INSERT OR REPLACE INTO tail (rowid, org_id, body) VALUES (1, 'org-b', 'taken')", [])
            .unwrap_err()
            .to_string();
        assert!(err.contains("org_id cannot change"), "{err}");
        let body: String = conn.query_row("SELECT body FROM tail WHERE rowid = 1", [], |r| r.get(0)).unwrap();
        assert_eq!(body, "keep");
    }

    /// When the organization is part of the key, another organization's row
    /// is a different row, not a move: no guard, and the same name may exist
    /// in two organizations.
    #[test]
    fn a_table_keyed_by_org_id_gets_no_no_move_guard() {
        let conn = tenant_db_with_org_b();
        conn.execute_batch(
            "CREATE TABLE per_org (org_id TEXT NOT NULL DEFAULT 'default', name TEXT NOT NULL, \
             PRIMARY KEY (org_id, name)) WITHOUT ROWID;",
        )
        .unwrap();
        assert!(tenant_no_move_sql(&conn, "per_org").unwrap().is_none());
        conn.execute("INSERT INTO per_org (org_id, name) VALUES ('default', 'a')", []).unwrap();
        conn.execute("INSERT INTO per_org (org_id, name) VALUES ('org-b', 'a')", [])
            .unwrap_or_else(|e| panic!("the same name in another organization must be allowed: {e}"));
        let n: i64 =
            conn.query_row("SELECT COUNT(*) FROM per_org WHERE name = 'a'", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 2);
    }

    /// The same key shape on a rowid table still needs the guard: a replace can
    /// name another organization's rowid and delete its row, even though the
    /// primary key names `org_id`.
    #[test]
    fn a_rowid_table_keyed_by_org_id_still_gets_a_no_move_guard() {
        let conn = tenant_db_with_org_b();
        conn.execute_batch(
            "CREATE TABLE per_org_rowid (org_id TEXT NOT NULL DEFAULT 'default', name TEXT NOT NULL, \
             PRIMARY KEY (org_id, name));",
        )
        .unwrap();
        let sql = tenant_no_move_sql(&conn, "per_org_rowid")
            .unwrap()
            .expect("a rowid table keyed by org_id can still be moved by rowid");
        assert!(sql.contains("rowid = NEW.rowid"), "{sql}");
        conn.execute_batch(&sql).unwrap();
        conn.execute("INSERT INTO per_org_rowid (org_id, name) VALUES ('default', 'alice')", []).unwrap();
        // Same name in another organization is a different row, not a move.
        conn.execute("INSERT INTO per_org_rowid (org_id, name) VALUES ('org-b', 'alice')", [])
            .unwrap_or_else(|e| panic!("the same name in another organization must be allowed: {e}"));
        // Naming the default organization's rowid and replacing it into org-b is a move.
        let rowid: i64 = conn
            .query_row(
                "SELECT rowid FROM per_org_rowid WHERE org_id = 'default' AND name = 'alice'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let err = conn
            .execute(
                &format!(
                    "INSERT OR REPLACE INTO per_org_rowid (rowid, org_id, name) VALUES ({rowid}, 'org-b', 'alice')"
                ),
                [],
            )
            .unwrap_err()
            .to_string();
        assert!(err.contains("org_id cannot change"), "{err}");
        let org: String = conn
            .query_row("SELECT org_id FROM per_org_rowid WHERE rowid = ?1", [rowid], |r| r.get(0))
            .unwrap();
        assert_eq!(org, "default");
    }

    /// Tables converted before this guard existed take the new part, which
    /// finds them by their `_org_immutable` trigger and adds the guard once.
    #[test]
    fn the_no_move_part_guards_tables_converted_before_it_existed() {
        let mut conn = Connection::open_in_memory().unwrap();
        apply(&mut conn, &[Part::from(ledger::SCHEMA), Part::from(STORE_PART)]).unwrap();
        // A released tenant part's shape: the two old triggers, no guard.
        conn.execute_batch(
            "CREATE TABLE old_widgets (id INTEGER PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default');
             CREATE TABLE old_log (org_id TEXT NOT NULL DEFAULT 'default', body TEXT);
             CREATE TRIGGER old_widgets_org_immutable BEFORE UPDATE OF org_id ON old_widgets \
             WHEN OLD.org_id IS NOT NULL AND NEW.org_id IS NOT OLD.org_id \
             BEGIN SELECT RAISE(ABORT, 'org_id cannot change'); END;
             CREATE TRIGGER old_log_org_immutable BEFORE UPDATE OF org_id ON old_log \
             WHEN OLD.org_id IS NOT NULL AND NEW.org_id IS NOT OLD.org_id \
             BEGIN SELECT RAISE(ABORT, 'org_id cannot change'); END;",
        )
        .unwrap();
        let applied = apply(&mut conn, &[Part::from(NO_MOVE_PART)]).unwrap();
        assert_eq!(applied, ["organization.v1.tenant_no_move"]);
        for t in ["old_widgets", "old_log"] {
            let n: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND name = ?1 AND tbl_name = ?2",
                    [format!("{t}_org_no_move"), t.to_string()],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(n, 1, "{t}");
        }
        // Already recorded, so a second apply is a no-op.
        assert!(apply(&mut conn, &[Part::from(NO_MOVE_PART)]).unwrap().is_empty());
    }

    fn org_of(conn: &Connection, sql: &str) -> String {
        conn.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    /// `UPDATE OR REPLACE` resolves a key conflict by deleting the row that
    /// holds the key, so an update that takes another organization's key
    /// deletes that organization's row. The update guard refuses it and the
    /// write changes nothing; inside one organization it still replaces.
    #[test]
    fn the_update_guard_refuses_an_update_or_replace_that_takes_another_organizations_key() {
        let conn = tenant_db_with_org_b();
        conn.execute("INSERT INTO widgets (id, org_id) VALUES (2, 'org-b')", []).unwrap();
        conn.execute("INSERT INTO widgets (id, org_id) VALUES (3, 'default')", []).unwrap();
        let err = conn.execute("UPDATE OR REPLACE widgets SET id = 1 WHERE id = 2", []).unwrap_err();
        assert!(is_org_no_move(&err), "{err}");
        assert_eq!(org_of(&conn, "SELECT org_id FROM widgets WHERE id = 1"), "default");
        assert_eq!(org_of(&conn, "SELECT org_id FROM widgets WHERE id = 2"), "org-b");
        // Same organization: an ordinary replace, still allowed.
        conn.execute("UPDATE OR REPLACE widgets SET id = 1 WHERE id = 3", []).unwrap();
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM widgets", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 2, "the same-organization replace deleted its own organization's row");
        // An update that keeps the row's own key is not a collision.
        conn.execute("UPDATE widgets SET id = id WHERE id = 2", []).unwrap();
        // A plain org_id change is still `_org_immutable`'s refusal.
        let err = conn.execute("UPDATE widgets SET org_id = 'default' WHERE id = 2", []).unwrap_err();
        assert!(err.to_string().contains("org_id cannot change"), "{err}");
    }

    /// A rowid table whose key is not the rowid: the update can take the
    /// victim's key or, through `SET rowid`, its rowid. Both are refused.
    #[test]
    fn the_update_guard_covers_the_key_and_the_rowid_of_a_composite_key_table() {
        let conn = tenant_db_with_org_b();
        conn.execute_batch(
            "CREATE TABLE pairs (a TEXT NOT NULL, b TEXT NOT NULL, org_id TEXT NOT NULL DEFAULT 'default', \
             PRIMARY KEY (a, b));",
        )
        .unwrap();
        conn.execute("INSERT INTO pairs (a, b) VALUES ('x', 'y')", []).unwrap();
        conn.execute("INSERT INTO pairs (a, b, org_id) VALUES ('p', 'q', 'org-b')", []).unwrap();
        let sql = tenant_no_move_update_sql(&conn, "pairs").unwrap().expect("a composite key can move");
        assert!(sql.contains("BEFORE UPDATE ON pairs"), "{sql}");
        assert!(sql.contains("(a) = (NEW.a) AND (b) = (NEW.b)"), "{sql}");
        assert!(sql.contains("(rowid = NEW.rowid)"), "{sql}");
        conn.execute_batch(&sql).unwrap();
        let victim: i64 = conn.query_row("SELECT rowid FROM pairs WHERE a = 'x'", [], |r| r.get(0)).unwrap();
        for update in [
            "UPDATE OR REPLACE pairs SET a = 'x', b = 'y' WHERE a = 'p'".to_string(),
            format!("UPDATE OR REPLACE pairs SET rowid = {victim} WHERE a = 'p'"),
        ] {
            let err = conn.execute(&update, []).unwrap_err();
            assert!(is_org_no_move(&err), "{update}: {err}");
        }
        assert_eq!(org_of(&conn, &format!("SELECT org_id FROM pairs WHERE rowid = {victim}")), "default");
        // A rowid change onto a free rowid moves nothing.
        conn.execute("UPDATE pairs SET rowid = 9000 WHERE a = 'p'", []).unwrap();
    }

    /// A `WITHOUT ROWID` table keyed by organization has no key to take, but a
    /// UNIQUE index that does not name `org_id` is still an identity. The
    /// updated row is left out by its old key.
    #[test]
    fn the_update_guard_covers_a_unique_index_on_a_without_rowid_table() {
        let conn = tenant_db_with_org_b();
        conn.execute_batch(
            "CREATE TABLE per_org (org_id TEXT NOT NULL DEFAULT 'default', name TEXT NOT NULL, \
             slug TEXT NOT NULL, PRIMARY KEY (org_id, name)) WITHOUT ROWID;
             CREATE UNIQUE INDEX per_org_slug ON per_org (slug);
             INSERT INTO per_org (org_id, name, slug) VALUES ('default', 'a', 'shared');
             INSERT INTO per_org (org_id, name, slug) VALUES ('org-b', 'b', 'mine');
             INSERT INTO per_org (org_id, name, slug) VALUES ('org-b', 'c', 'other');",
        )
        .unwrap();
        let sql = tenant_no_move_update_sql(&conn, "per_org").unwrap().expect("the slug can move");
        assert!(sql.contains("NOT (org_id IS OLD.org_id AND name IS OLD.name)"), "{sql}");
        assert!(!sql.contains("rowid"), "{sql}");
        conn.execute_batch(&sql).unwrap();
        let err =
            conn.execute("UPDATE OR REPLACE per_org SET slug = 'shared' WHERE name = 'b'", []).unwrap_err();
        assert!(is_org_no_move(&err), "{err}");
        assert_eq!(org_of(&conn, "SELECT org_id FROM per_org WHERE slug = 'shared'"), "default");
        // The row's own slug, and another slug of its own organization.
        conn.execute("UPDATE per_org SET slug = 'mine' WHERE name = 'b'", []).unwrap();
        conn.execute("UPDATE OR REPLACE per_org SET slug = 'other' WHERE name = 'b'", []).unwrap();
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM per_org", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 2, "the same-organization replace took its own organization's row");
    }

    /// A partial UNIQUE index collides only when both rows are inside it, so
    /// the update guard requires the predicate of both: a row outside the index
    /// may share the value (a backfill that moves such a row passes), a row
    /// brought into the index onto another organization's value may not.
    #[test]
    fn the_update_guard_reads_a_partial_index_on_both_rows() {
        let conn = tenant_db_with_org_b();
        conn.execute_batch(
            "CREATE TABLE holds (id INTEGER PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default', \
             task INTEGER NOT NULL, status TEXT NOT NULL);
             CREATE UNIQUE INDEX holds_active
             ON holds (task)
             WHERE status = 'active';
             INSERT INTO holds (id, task, status) VALUES (1, 7, 'active');
             INSERT INTO holds (id, org_id, task, status) VALUES (2, 'org-b', 7, 'done');",
        )
        .unwrap();
        let sql = tenant_no_move_update_sql(&conn, "holds").unwrap().unwrap();
        assert!(sql.contains("(status = 'active') AND (NEW.status = 'active')"), "{sql}");
        conn.execute_batch(&sql).unwrap();
        conn.execute("UPDATE holds SET status = 'cancelled' WHERE id = 2", []).unwrap();
        let err = conn.execute("UPDATE OR REPLACE holds SET status = 'active' WHERE id = 2", []).unwrap_err();
        assert!(is_org_no_move(&err), "{err}");
        assert_eq!(org_of(&conn, "SELECT org_id FROM holds WHERE status = 'active'"), "default");
    }

    /// A partial UNIQUE index applies to an INSERT only when both the existing
    /// row and the new row satisfy its predicate: inserting a non-matching row
    /// for another organization with the same key value passes, while inserting
    /// a matching row is refused with `org_id cannot change`.
    #[test]
    fn the_insert_guard_reads_a_partial_index_on_both_rows_and_refresh_upgrades_existing_dbs() {
        let mut conn = tenant_db_with_org_b();
        conn.execute_batch(
            "CREATE TABLE holds (id INTEGER PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default', \
             task INTEGER NOT NULL, status TEXT NOT NULL);
             CREATE UNIQUE INDEX holds_active
             ON holds (task)
             WHERE status = 'active';
             CREATE TRIGGER holds_org_immutable BEFORE UPDATE OF org_id ON holds \
             WHEN OLD.org_id IS NOT NULL AND NEW.org_id IS NOT OLD.org_id \
             BEGIN SELECT RAISE(ABORT, 'org_id cannot change'); END;
             INSERT INTO holds (id, task, status) VALUES (1, 7, 'active');",
        )
        .unwrap();
        let sql = tenant_no_move_sql(&conn, "holds").unwrap().unwrap();
        assert!(sql.contains("(status = 'active') AND (NEW.status = 'active')"), "{sql}");
        conn.execute_batch(&sql).unwrap();

        // Non-matching row for org-b with the same key value succeeds.
        conn.execute("INSERT INTO holds (id, org_id, task, status) VALUES (2, 'org-b', 7, 'released')", [])
            .unwrap();
        // Matching row for org-b with the same key value is still refused.
        let err = conn
            .execute(
                "INSERT OR REPLACE INTO holds (id, org_id, task, status) VALUES (3, 'org-b', 7, 'active')",
                [],
            )
            .unwrap_err();
        assert!(is_org_no_move(&err), "{err}");
        assert_eq!(org_of(&conn, "SELECT org_id FROM holds WHERE status = 'active'"), "default");

        // Simulate a legacy DB whose `holds_org_no_move` omitted `NEW.status = 'active'`,
        // then apply `NO_MOVE_PARTIAL_PREDICATE_PART` and verify it refreshes the trigger.
        conn.execute_batch(
            "DROP TRIGGER holds_org_no_move;
             CREATE TRIGGER holds_org_no_move BEFORE INSERT ON holds \
             WHEN EXISTS (SELECT 1 FROM holds WHERE org_id IS NOT NEW.org_id AND (((task = NEW.task) AND (status = 'active')))) \
             BEGIN SELECT RAISE(ABORT, 'org_id cannot change'); END;",
        )
        .unwrap();
        let stale_err = conn
            .execute("INSERT INTO holds (id, org_id, task, status) VALUES (4, 'org-b', 7, 'released')", [])
            .unwrap_err();
        assert!(is_org_no_move(&stale_err), "legacy trigger falsely blocks non-matching insert: {stale_err}");

        let applied = apply(&mut conn, &[Part::from(NO_MOVE_PARTIAL_PREDICATE_PART)]).unwrap();
        assert_eq!(applied, ["organization.v1.tenant_no_move_partial_predicate"]);
        conn.execute("INSERT INTO holds (id, org_id, task, status) VALUES (4, 'org-b', 7, 'released')", [])
            .unwrap();
        let active_err = conn
            .execute(
                "INSERT OR REPLACE INTO holds (id, org_id, task, status) VALUES (5, 'org-b', 7, 'active')",
                [],
            )
            .unwrap_err();
        assert!(is_org_no_move(&active_err), "{active_err}");
    }

    /// Tables converted before the update guard existed take its part, which
    /// finds them by `_org_immutable` and creates only the guards that are
    /// missing, so a re-run after a crash that left some guards in place
    /// succeeds.
    #[test]
    fn the_update_part_guards_existing_tables_and_creates_only_what_is_missing() {
        let mut conn = Connection::open_in_memory().unwrap();
        apply(&mut conn, &[Part::from(ledger::SCHEMA), Part::from(STORE_PART)]).unwrap();
        conn.execute_batch(
            "CREATE TABLE old_widgets (id INTEGER PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default');
             CREATE TABLE old_log (org_id TEXT NOT NULL DEFAULT 'default', body TEXT);
             CREATE TRIGGER old_widgets_org_immutable BEFORE UPDATE OF org_id ON old_widgets \
             WHEN OLD.org_id IS NOT NULL AND NEW.org_id IS NOT OLD.org_id \
             BEGIN SELECT RAISE(ABORT, 'org_id cannot change'); END;
             CREATE TRIGGER old_log_org_immutable BEFORE UPDATE OF org_id ON old_log \
             WHEN OLD.org_id IS NOT NULL AND NEW.org_id IS NOT OLD.org_id \
             BEGIN SELECT RAISE(ABORT, 'org_id cannot change'); END;",
        )
        .unwrap();
        // One table already carries the update guard, as after a crash.
        conn.execute_batch(&tenant_no_move_update_sql(&conn, "old_widgets").unwrap().unwrap()).unwrap();
        let applied = apply(&mut conn, &[Part::from(NO_MOVE_PART), Part::from(NO_MOVE_UPDATE_PART)]).unwrap();
        assert_eq!(applied, ["organization.v1.tenant_no_move", "organization.v1.tenant_no_move_update"]);
        for t in ["old_widgets", "old_log"] {
            for g in ["org_no_move", "org_no_move_update"] {
                assert!(trigger_exists(&conn, &format!("{t}_{g}")).unwrap(), "{t}_{g}");
            }
        }
        assert!(apply(&mut conn, &[Part::from(NO_MOVE_UPDATE_PART)]).unwrap().is_empty());
    }

    /// Hub #2872: a guard's identities are fixed when it is created, so a
    /// UNIQUE index added later is outside it. A refresh part replaces both
    /// stale guards with ones that cover the index, and a second refresh
    /// changes nothing.
    #[test]
    fn a_refresh_part_brings_stale_guards_up_to_the_live_schema() {
        let mut conn = tenant_db_with_org_b();
        conn.execute_batch(
            "ALTER TABLE widgets ADD COLUMN slug TEXT;
             CREATE UNIQUE INDEX widgets_slug ON widgets (slug);
             UPDATE widgets SET slug = 'held' WHERE id = 1;",
        )
        .unwrap();
        // Stale: org-b takes the slug, deleting the default organization's row.
        conn.execute("INSERT INTO widgets (id, org_id, slug) VALUES (2, 'org-b', 'mine')", []).unwrap();
        const REFRESH: Procedure = no_move_refresh_part("organization.v1.test_refresh");
        const AGAIN: Procedure = no_move_refresh_part("organization.v1.test_refresh_again");
        assert_eq!(apply(&mut conn, &[Part::from(REFRESH)]).unwrap(), ["organization.v1.test_refresh"]);
        let err = conn.execute("UPDATE OR REPLACE widgets SET slug = 'held' WHERE id = 2", []).unwrap_err();
        assert!(is_org_no_move(&err), "{err}");
        let err = conn
            .execute("INSERT OR REPLACE INTO widgets (id, org_id, slug) VALUES (3, 'org-b', 'held')", [])
            .unwrap_err();
        assert!(is_org_no_move(&err), "{err}");
        assert_eq!(org_of(&conn, "SELECT org_id FROM widgets WHERE slug = 'held'"), "default");
        apply(&mut conn, &[Part::from(AGAIN)]).unwrap();
        let generated: String = conn
            .query_row(
                "SELECT generated_sql FROM schema_procedures WHERE name = 'organization.v1.test_refresh_again'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(generated, "", "every guard was already current");
    }

    /// A tenant part converts a table with both guards from now on.
    #[test]
    fn a_tenant_part_installs_the_update_guard() {
        let conn = tenant_db();
        for t in ["widgets", "legacy"] {
            assert!(trigger_exists(&conn, &format!("{t}_org_no_move_update")).unwrap(), "{t}");
        }
    }

    /// The two parser nits: a sort order is not part of the compared value,
    /// and a partial index's `WHERE` may follow any whitespace. An index the
    /// parser cannot read is an error, not a skipped identity.
    #[test]
    fn index_parsing_strips_sort_order_and_finds_where_after_any_whitespace() {
        assert_eq!(
            index_elements("CREATE UNIQUE INDEX i ON t (a DESC, lower(b) asc, c COLLATE NOCASE)").unwrap(),
            ["a", "lower(b)", "c COLLATE NOCASE"]
        );
        // A multibyte character at the end of an element is not a panic.
        assert_eq!(
            index_elements("CREATE UNIQUE INDEX i ON t (lower(b) || 'éa', 'ñé' DESC)").unwrap(),
            ["lower(b) || 'éa'", "'ñé'"]
        );
        assert_eq!(index_where("CREATE UNIQUE INDEX i ON t (a)\nWHERE\tb = 1").as_deref(), Some("b = 1"));
        assert_eq!(index_where("CREATE UNIQUE INDEX i ON t (a) WHERE(b = 1)").as_deref(), Some("(b = 1)"));
        assert_eq!(index_where("CREATE UNIQUE INDEX i ON t (a)"), None);
        assert_eq!(index_where("CREATE UNIQUE INDEX i ON t (a, ' WHERE x')"), None);

        let conn = tenant_db_with_org_b();
        conn.execute_batch(
            "CREATE TABLE sorted (id INTEGER PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default', \
             slug TEXT NOT NULL, live INTEGER NOT NULL);
             CREATE UNIQUE INDEX sorted_slug ON sorted (slug DESC)
             WHERE live = 1;
             INSERT INTO sorted (id, slug, live) VALUES (1, 's', 1);",
        )
        .unwrap();
        for sql in [tenant_no_move_sql(&conn, "sorted"), tenant_no_move_update_sql(&conn, "sorted")] {
            let sql = sql.unwrap().unwrap();
            assert!(sql.contains("(slug) = (NEW.slug)") && sql.contains("(live = 1)"), "{sql}");
            conn.execute_batch(&sql).unwrap();
        }
        let err = conn
            .execute("INSERT OR REPLACE INTO sorted (id, org_id, slug, live) VALUES (2, 'org-b', 's', 1)", [])
            .unwrap_err();
        assert!(is_org_no_move(&err), "{err}");
    }

    #[test]
    fn a_tenant_part_needs_the_store_part_and_existing_plain_tables() {
        let mut conn = Connection::open_in_memory().unwrap();
        let err = apply(&mut conn, &[Part::from(DEMO), Part::from(DEMO_TENANT)]).unwrap_err().to_string();
        assert!(err.contains("organization.v1.demo") && err.contains("organization.v1.store"), "{err}");

        const MISSING: Procedure = tenant_part("organization.v1.missing", &["no_such_table"]);
        const ODD: Procedure = tenant_part("organization.v1.odd", &["widgets; DROP TABLE orgs"]);
        for bad in [MISSING, ODD] {
            let mut conn = store_db();
            schema::apply(&mut conn, &[DEMO]).unwrap();
            let err = apply(&mut conn, &[bad]).unwrap_err().to_string();
            assert!(err.contains(bad.name), "{err}");
            assert_eq!(conn.query_row("SELECT COUNT(*) FROM orgs", [], |r| r.get::<_, i64>(0)).unwrap(), 1);
        }
    }

    #[test]
    fn org_counts_reports_active_and_suspended_non_default_organizations() {
        let empty = Connection::open_in_memory().unwrap();
        assert_eq!(org_counts(&empty).unwrap(), None);

        let conn = store_db();
        assert_eq!(org_counts(&conn).unwrap(), Some(OrgCounts { total: 1, non_default: 0 }));
        assert!(!org_counts(&conn).unwrap().unwrap().has_non_default());

        conn.execute(
            "INSERT INTO orgs (id, slug, display_name, status, created_at) \
             VALUES ('org-b', 'org-b', 'Org B', 'active', '2026-01-01T00:00:00+00:00')",
            [],
        )
        .unwrap();
        let c = org_counts(&conn).unwrap().unwrap();
        assert_eq!(c, OrgCounts { total: 2, non_default: 1 });
        assert!(c.has_non_default());

        conn.execute(
            "INSERT INTO orgs (id, slug, display_name, status, created_at) \
             VALUES ('org-c', 'org-c', 'Org C', 'suspended', '2026-01-01T00:00:00+00:00')",
            [],
        )
        .unwrap();
        let c = org_counts(&conn).unwrap().unwrap();
        assert_eq!(c, OrgCounts { total: 3, non_default: 2 });
        assert!(c.has_non_default());
    }
}
