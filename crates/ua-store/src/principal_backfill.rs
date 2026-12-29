//! The identity backfill and principal-birth propagation
//! (`docs/identity-migration.md`, slice I6, the last expand step of `#2790`).
//!
//! One standalone procedure part, [`BACKFILL_PART`] (`identity.v1.backfill`),
//! registered by `ua-tools` after every I5 reference part. In one
//! transaction of its own it:
//!
//! 1. **mints an id** for every `agents` and `nodes` row without one (UUIDv7,
//!    [`crate::principals::mint_agent_id`]); I4's `*_<col>_immutable` lets a
//!    `NULL` id be filled once, with a fresh id only;
//! 2. **opens a `principal_names` interval** for every principal that has
//!    none open, because filling an id by `UPDATE` opens none
//!    (`*_name_open` fires on insert only). `from_at` is the row's
//!    `created_at` / `registered_at`, else the migration instant. A
//!    **pointable forget-and-reuse candidate** of I4's preflight
//!    ([`crate::identity::forget_reuse_candidates`]) gets `from_at = NULL`
//!    instead, plus a row in `principal_names_start_unknown` that names the
//!    ledger forget event that freed the label: the explicit unknown-start
//!    marker, never a fabricated start. An unpointable candidate keeps its
//!    real start and is counted as dangling (`forget_reuse_dangling`);
//! 3. **fills every label-resolved I5 reference** whose id is `NULL`, by
//!    resolving its label in the row's own organization exactly as the
//!    dual-write does ([`crate::principal_refs`]'s resolver), except where
//!    the row may predate a reuse of its label (below), and **counts** what
//!    stays `NULL` in `identity_backfill_unresolved (table_name,
//!    column_name, class, count)`, one counter per class, never summed:
//!    `no_principal` (nothing in the row's organization holds the label) and
//!    `forget_reuse` (its holder may not be the principal the row meant). A
//!    schema part cannot append to the ledger, so `system_doctor` reports the
//!    table (`docs/organization.md`, *Converting a table family*, rule 11);
//! 4. **records a rowid watermark** per referencing table
//!    (`identity_backfill_watermarks`), and
//! 5. **creates the propagation triggers** (open question 15, ruled option
//!    (a)): `<table>_<id>_propagate`, `AFTER INSERT ON principal_names`. When
//!    a principal is born (its first interval opens, carrying a known start:
//!    an `agents` or `nodes` row inserted with its id), each fills the rows
//!    of its table whose id is `NULL` and whose label names that principal in
//!    the same organization, under **both** scopes of the ruling:
//!    - only rows **after the watermark**: every earlier row was resolved,
//!      counted or listed as forget-and-reuse by this procedure itself;
//!    - only through the **open** interval (the one just opened), and never
//!      for a label whose history holds a **closed** interval that began at
//!      or before the row's own write time (or whose start is unknown). A
//!      table that records no write time for its label (`~<column>` absent
//!      in [`BACKFILL_REFS`]) is read as written at an unknown time: any
//!      closed interval of the label skips the row.
//!
//! **Writer-passed pairs are never filled** (open question 14, as ruled: the
//! kind comes only from an authenticated credential). [`BACKFILL_REFS`]
//! lists only label-resolved references, and the builder refuses an
//! argument marked `:passed`, so neither the backfill nor a propagation
//! trigger can ever write one.
//!
//! No row's `org_id` changes, and only `NULL` ids are written. The procedure
//! is standalone (`crate::schema`): it commits its own transaction, and a
//! re-run after that commit (a crash before the part is recorded) finds its
//! watermarks and propagation triggers and changes nothing.
//!
//! **Later table families** (#2876). A family converted after I6 ships its
//! own part, [`backfill_part`]`(<name>, <refs>)`, over tables no earlier
//! backfill part lists: each referencing table belongs to one part, and a
//! part that finds another part's watermark on one of its tables is refused
//! by name. What every part shares is created by the **released** part
//! ([`BACKFILL_PART`], built with `released: true`) and found by a later
//! one: the tenant scoping of `principal_names_start_unknown`,
//! [`GUARDS_DDL`] (whole-table guards, so one set covers every family) and
//! the `forget_reuse_dangling` snapshot. The released part's watermark
//! guards keep their unsuffixed names, scoped by
//! `WHEN table_name IN (<its tables>)`; a later part guards each of its own
//! tables with `identity_backfill_watermarks_{fixed,no_delete,no_insert}_<table>`.
//! Which part creates the shared objects is keyed on that flag, never on
//! which part happens to run first (#2877): a later part that runs before
//! the released one is refused (it needs the shared objects), and the
//! released part refuses to run where they already exist, so its DDL never
//! depends on the order the parts are registered in.
//! Propagation triggers are one per reference already. A procedure's
//! checksum covers its name, version and arguments, never its SQL, so this
//! changed no released checksum, and `identity.v1.backfill`'s own DDL stays
//! byte-identical (pinned in `ua-tools`' `identity_principals.rs`).
//!
//! An argument is an I5 reference as `ref_part` takes it, plus the column
//! that records when the row's label was written, if the table has one:
//! `"<table>.<label>><id>@<resolver>[?<column>=<value>][~<time column>]"`.
//! A time column is listed only where it is an upper bound on the label's
//! write time: the label is written only on insert and the column is stamped
//! then. The checksum covers every argument.

use anyhow::{Context, bail};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::Serialize;

use crate::principal_refs::{self, Ref, Resolver, Spec};
use crate::schema::Procedure;

/// The name of [`BACKFILL_PART`].
pub const BACKFILL_PART_NAME: &str = "identity.v1.backfill";

/// Every label-resolved reference of the I5 parts (I5a credentials, I5b work
/// and organizations, I5c messaging; I5d's registry pairs and every other
/// writer-passed pair are left out by rule), with its write-time column
/// where the table has a sound one.
pub const BACKFILL_REFS: &[&str] = &[
    // I5a: credentials and sessions.
    "agent_tokens.agent_label>agent_id@agent~issued_at",
    "agent_sessions.agent>agent_id@agent",
    "session_credentials.agent_label>agent_id@agent~issued_at",
    "session_credentials.node>node_id@node~issued_at",
    "session_handoff_notes.agent>agent_id@agent",
    "session_wake.node>node_id@node",
    "session_wake_offers.node>node_id@node",
    "agent_lifecycle.agent>agent_id@agent",
    "session_profiles.identity>principal_id@principal",
    "oauth_grants.subject>subject_id@agent~created_at",
    "oauth_codes.subject>subject_id@grant_agent~created_at",
    "oauth_tokens.subject>subject_id@grant_agent~issued_at",
    // I5b: work.
    "nodes.agent>agent_id@agent",
    "node_dispatch.node>node_id@node",
    "node_dispatch.agent>agent_id@agent",
    "node_claim_ops.node>node_id@node~created_at",
    "node_claim_ops.identity>agent_id@agent~created_at",
    "node_acceptance.node>node_id@node",
    "node_acceptance.agent>agent_id@agent",
    "node_command.owner_agent>owner_agent_id@agent~created_at",
    "node_command_notice.owner_agent>owner_agent_id@agent~created_at",
    "dispatch_runs.agent_label>agent_id@agent~created_at",
    "dispatch_receipts.agent_label>agent_id@agent~created_at",
    "tasks.claimed_by>claimed_by_id@agent",
    "tasks.current_run_agent>current_run_agent_id@agent",
    "task_hold_members.cancelled_run_agent>cancelled_run_agent_id@agent",
    "delegations.to_agent>to_agent_id@agent~created_at",
    "harness_config_proposals.node>node_id@node",
    "harness_config_proposals.agent>agent_id@agent",
    "harness_config_drift.node>node_id@node",
    "harness_config_report_window.node>node_id@node",
    "routines.owner>owner_id@agent~created_at",
    "workflow_runs.owner>owner_id@agent~created_at",
    "plan_steps.owner>owner_id@agent",
    "skill_assignments.target>target_id@agent?target_type=agent",
    // I5b: the organization's memory consolidator (`identity.v1.orgs`).
    "orgs.memory_consolidator_label>memory_consolidator_id@org_agent",
    // I5c: messaging.
    "message_index.recipient>recipient_id@agent~created_at",
];

/// `identity.v1.backfill`. Registered by `ua-tools` after
/// `identity.v1.org.registry` (I5d), the last reference part.
pub const BACKFILL_PART: Procedure = backfill_part(BACKFILL_PART_NAME, BACKFILL_REFS, true);

/// A backfill part named `name` over `refs` (see the module comment).
/// Version 1, standalone. `released` is `true` for [`BACKFILL_PART`] alone:
/// that part creates the objects every backfill part shares and takes the
/// unsuffixed watermark guard names; every later table family passes
/// `false` and applies after it. The flag selects the procedure, not its
/// checksum (which covers the name, version and arguments only).
pub const fn backfill_part(name: &'static str, refs: &'static [&'static str], released: bool) -> Procedure {
    let run: crate::schema::ProcedureFn = if released { released_run } else { later_run };
    Procedure { name, version: 1, standalone: true, run, args: refs }
}

/// Per-reference counters, one per class.
pub const CLASS_NO_PRINCIPAL: &str = "no_principal";
/// A row whose label's holder may not be the principal it meant: the holder
/// is a forget-and-reuse candidate and the row may predate it, or the label
/// has a closed interval that began at or before the row's write time.
pub const CLASS_FORGET_REUSE: &str = "forget_reuse";
/// Counted on `agents.label`: candidates no ledger forget event explains.
/// They keep their real start and an id, and count as dangling (I4 budget).
pub const CLASS_FORGET_REUSE_DANGLING: &str = "forget_reuse_dangling";

/// The storage form every interval stamp has (`ua_core::time::now`).
const STORAGE_FORM: &str = "%Y-%m-%dT%H:%M:%S+00:00";

/// The tables, fixed DDL: the counters, the watermarks, the unknown-start
/// marker (made tenant-scoped below by `tenant_sql`), and their guards.
const TABLES_DDL: &str = "
CREATE TABLE IF NOT EXISTS identity_backfill_unresolved (
    table_name  TEXT NOT NULL,
    column_name TEXT NOT NULL,
    class       TEXT NOT NULL,
    count       INTEGER NOT NULL CHECK (count > 0),
    PRIMARY KEY (table_name, column_name, class)
);
CREATE TABLE IF NOT EXISTS identity_backfill_watermarks (
    table_name TEXT PRIMARY KEY,
    max_rowid  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS principal_names_start_unknown (
    seq          INTEGER PRIMARY KEY,
    forget_event TEXT NOT NULL,
    recorded_at  TEXT NOT NULL
);";

/// Guards created after the procedure's own writes: the watermarks and the
/// markers are written once, by this procedure, and never changed; an
/// unknown start (`from_at NULL`) is never appended again.
const GUARDS_DDL: &str = "
CREATE TRIGGER principal_names_start_unknown_fixed BEFORE UPDATE ON principal_names_start_unknown
BEGIN SELECT RAISE(ABORT, 'an unknown-start marker is recorded once by identity.v1.backfill and never changed'); END;
CREATE TRIGGER principal_names_start_unknown_no_delete BEFORE DELETE ON principal_names_start_unknown
BEGIN SELECT RAISE(ABORT, 'an unknown-start marker is recorded once by identity.v1.backfill and never changed'); END;
CREATE TRIGGER principal_names_start_unknown_no_insert BEFORE INSERT ON principal_names_start_unknown
BEGIN SELECT RAISE(ABORT, 'an unknown-start marker is recorded once by identity.v1.backfill and never changed'); END;
CREATE TRIGGER principal_names_start_known BEFORE INSERT ON principal_names
WHEN NEW.from_at IS NULL
BEGIN SELECT RAISE(ABORT, 'a principal_names interval needs its start; only identity.v1.backfill recorded unknown starts, each with its forget event'); END;";

/// The triggers [`GUARDS_DDL`] creates. They guard whole tables, not one
/// family's rows, so the released backfill part creates them and a later
/// part finds them (#2876).
const GUARDS: [&str; 4] = [
    "principal_names_start_unknown_fixed",
    "principal_names_start_unknown_no_delete",
    "principal_names_start_unknown_no_insert",
    "principal_names_start_known",
];

/// The triggers `tenant_sql` creates on `principal_names_start_unknown`
/// (its `_org_no_move` guard, if any, `tenant_sql` already creates only when
/// absent).
const MARKER_TENANT: [&str; 2] =
    ["principal_names_start_unknown_org_exists", "principal_names_start_unknown_org_immutable"];

/// The watermark guards [`watermark_guards_sql`] creates for the released
/// backfill part.
const WATERMARK_GUARDS: [&str; 3] = [
    "identity_backfill_watermarks_fixed",
    "identity_backfill_watermarks_no_delete",
    "identity_backfill_watermarks_no_insert",
];

/// One backfill argument: an I5 reference and its write-time column.
#[derive(Debug, Clone)]
struct Entry {
    r: Ref,
    time: Option<String>,
}

fn parse(arg: &str) -> anyhow::Result<Entry> {
    let (reference, time) = match arg.split_once('~') {
        Some((reference, time)) => (reference, Some(time)),
        None => (arg, None),
    };
    let r = match principal_refs::parse(reference)? {
        Spec::Ref(r) => r,
        Spec::Org(_) => bail!("{arg:?}: a backfill argument names a reference, not a table"),
    };
    // Open question 14, as ruled: the kind of a writer-passed pair comes only
    // from an authenticated credential. Neither the backfill nor a
    // propagation trigger may ever write one.
    if r.passed {
        bail!("{arg:?}: a writer-passed reference is never filled by the backfill or by propagation");
    }
    if let Some(t) = time
        && !principal_refs::is_identifier(t)
    {
        bail!("{arg:?}: {t:?} is not a plain column name");
    }
    Ok(Entry { r, time: time.map(str::to_string) })
}

/// The value the reference column is set to, given the resolved value.
fn set(r: &Ref, value: &str) -> String {
    if r.resolver == Resolver::Principal {
        format!("({}, {}) = {value}", r.kind(), r.id)
    } else {
        format!("{} = {value}", r.id)
    }
}

/// The row `row`'s id is unset (both halves, for a pair).
fn unset(r: &Ref, row: &str) -> String {
    if r.resolver == Resolver::Principal {
        format!("{row}.{} IS NULL AND {row}.{} IS NULL", r.id, r.kind())
    } else {
        format!("{row}.{} IS NULL", r.id)
    }
}

/// The row is a reference at all: a label, and the guard holding.
fn applies(r: &Ref, row: &str) -> String {
    let mut s = format!("{row}.{} IS NOT NULL", r.label);
    if let Some((column, v)) = &r.guard {
        s.push_str(&format!(" AND {row}.{column} = '{v}'"));
    }
    s
}

/// The row's label write time in the storage form, or `NULL` (unknown).
fn written(e: &Entry, row: &str) -> String {
    match &e.time {
        Some(c) => format!("strftime('{STORAGE_FORM}', {row}.{c})"),
        None => "NULL".to_string(),
    }
}

/// The label has a closed interval in the organization that began at or
/// before the row's write time (or whose start, or the row's time, is
/// unknown): an earlier holder the row may have meant. `org` and `kind` are
/// SQL expressions; the name is the `NEW` row's column `label` (see
/// [`principal_refs::on_row`]); the write time is read from `row`.
fn closed_history(e: &Entry, row: &str, org: &str, kind: &str, label: &str) -> String {
    let w = written(e, row);
    format!(
        "EXISTS (SELECT 1 FROM principal_names h WHERE h.org_id = {org} AND h.kind = {kind} \
         AND h.label = NEW.{label} AND h.to_at IS NOT NULL \
         AND (h.from_at IS NULL OR {w} IS NULL OR h.from_at <= {w}))"
    )
}

/// The label's holder in the row's organization exists (with an id), for
/// the row `row`.
fn holder_exists(r: &Ref, row: &str) -> String {
    let (label, org) = (&r.label, r.org_of("NEW"));
    let sql = match r.resolver {
        Resolver::Node => format!(
            "EXISTS (SELECT 1 FROM nodes p WHERE p.org_id = {org} AND p.node = NEW.{label} COLLATE NOCASE \
             AND p.node_id IS NOT NULL)"
        ),
        _ => format!(
            "EXISTS (SELECT 1 FROM agents p WHERE p.org_id = {org} AND p.label = NEW.{label} COLLATE NOCASE \
             AND p.agent_id IS NOT NULL)"
        ),
    };
    principal_refs::on_row(&sql, row)
}

/// The label's holder is a forget-and-reuse candidate (listed in the
/// procedure's temporary table) and the row may predate it: written before
/// the holder's creation, or at an unknown time.
fn reused_holder(e: &Entry, row: &str) -> String {
    let r = &e.r;
    if r.resolver == Resolver::Node {
        // The preflight lists agents only: a node name reused before I4 left
        // no ledger trace (the doc's per-table statement).
        return "0".to_string();
    }
    let (label, org, w) = (&r.label, r.org_of("NEW"), written(e, "NEW"));
    let sql = format!(
        "EXISTS (SELECT 1 FROM temp.identity_backfill_reuse c JOIN agents p ON p.rowid = c.agent_rowid \
         WHERE p.org_id = {org} AND p.label = NEW.{label} COLLATE NOCASE \
         AND ({w} IS NULL OR strftime('{STORAGE_FORM}', p.created_at) IS NULL \
              OR {w} < strftime('{STORAGE_FORM}', p.created_at)))"
    );
    principal_refs::on_row(&sql, row)
}

/// The backfill's statement for one reference.
fn fill_sql(e: &Entry) -> String {
    let r = &e.r;
    let t = &r.table;
    let skip = format!(
        "{} OR {}",
        reused_holder(e, t),
        principal_refs::on_row(
            &closed_history(e, "NEW", &r.org_of("NEW"), &format!("'{}'", r.principal_kind()), &r.label),
            t
        )
    );
    format!(
        "UPDATE {t} SET {} WHERE {} AND {} AND {} AND NOT ({skip})",
        set(r, &principal_refs::resolve_on(r, t)),
        unset(r, t),
        applies(r, t),
        holder_exists(r, t),
    )
}

/// The name of one reference's propagation trigger: one per reference, so
/// two backfill parts over disjoint tables never share one.
fn propagate_name(r: &Ref) -> String {
    format!("{}_{}_propagate", r.table, r.id)
}

/// The tables `entries` reference, sorted, each once.
fn tables_of(entries: &[Entry]) -> Vec<&str> {
    let mut tables: Vec<&str> = entries.iter().map(|e| e.r.table.as_str()).collect();
    tables.sort_unstable();
    tables.dedup();
    tables
}

/// `true` when none of the triggers `names` exists, `false` when all do.
/// Each set is created in one batch inside the procedure's transaction, so
/// a partial set was made by hand and is refused.
fn absent(conn: &Connection, names: &[&str]) -> anyhow::Result<bool> {
    let mut found = Vec::new();
    for name in names {
        if crate::org::trigger_exists(conn, name)? {
            found.push(*name);
        }
    }
    match found.len() {
        0 => Ok(true),
        n if n == names.len() => Ok(false),
        _ => bail!("only some of the triggers {names:?} exist ({found:?}); restore or drop them all"),
    }
}

/// The propagation trigger for one reference (see the module comment).
fn propagate_sql(e: &Entry) -> String {
    let r = &e.r;
    let (t, label) = (&r.table, &r.label);
    let name = propagate_name(r);
    let kind = r.principal_kind();
    // The principal row the interval belongs to holds that name in that
    // organization now: the label resolves to it, not only to the interval.
    let holder = match r.resolver {
        Resolver::Node => "EXISTS (SELECT 1 FROM nodes p WHERE p.node_id = NEW.id AND p.org_id = NEW.org_id \
                           AND p.node = NEW.label)"
            .to_string(),
        _ => "EXISTS (SELECT 1 FROM agents p WHERE p.agent_id = NEW.id AND p.org_id = NEW.org_id \
              AND p.label = NEW.label)"
            .to_string(),
    };
    let value = if r.resolver == Resolver::Principal { "('agent', NEW.id)" } else { "NEW.id" };
    let guard = match &r.guard {
        Some((column, v)) => format!(" AND {t}.{column} = '{v}'"),
        None => String::new(),
    };
    format!(
        "CREATE TRIGGER {name} AFTER INSERT ON principal_names \
         WHEN NEW.kind = '{kind}' AND NEW.to_at IS NULL AND NEW.from_at IS NOT NULL \
           AND NOT EXISTS (SELECT 1 FROM principal_names b WHERE b.kind = NEW.kind AND b.id = NEW.id \
                           AND b.seq IS NOT NEW.seq) \
           AND {holder} \
         BEGIN UPDATE {t} SET {} \
           WHERE {t}.rowid > (SELECT w.max_rowid FROM identity_backfill_watermarks w WHERE w.table_name = '{t}') \
             AND {} AND {t}.{label} = NEW.label COLLATE NOCASE AND {} = NEW.org_id{guard} \
             AND NOT {}; END;",
        set(r, value),
        unset(r, t),
        r.org_of(t),
        closed_history(e, t, "NEW.org_id", "NEW.kind", "label"),
    )
}

/// Every check the arguments' tables must pass before anything is written.
fn check(conn: &Connection, e: &Entry) -> anyhow::Result<()> {
    let r = &e.r;
    let t = &r.table;
    if !principal_refs::table_exists(conn, t)? {
        bail!("{t} does not exist; apply its family's parts first");
    }
    for c in [Some(&r.label), Some(&r.id), e.time.as_ref()].into_iter().flatten() {
        if !principal_refs::has_column(conn, t, c)? {
            bail!("{t}.{c} does not exist; apply the reference-id parts (I5) first");
        }
    }
    for trigger in ["org_parent", "org_parent_update"] {
        let name = format!("{t}_{}_{trigger}", r.id);
        let found: Option<i64> = conn
            .query_row("SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND name = ?1", [&name], |r| {
                r.get(0)
            })
            .optional()?;
        if found.is_none() {
            bail!("{name} does not exist; apply the reference-id parts (I5) first");
        }
    }
    Ok(())
}

fn released_run(conn: &Connection, args: &'static [&'static str]) -> anyhow::Result<String> {
    backfill_run(conn, args, true)
}

fn later_run(conn: &Connection, args: &'static [&'static str]) -> anyhow::Result<String> {
    backfill_run(conn, args, false)
}

/// Whether `identity.v1.backfill` is already recorded in `path`'s
/// `schema_parts` table, checked read-only before opening or migrating the DB.
///
/// A missing file or a database without `schema_parts` (or without
/// [`BACKFILL_PART_NAME`] recorded — for example after a refused or interrupted
/// import) returns `Ok(false)`.
pub fn backfill_recorded_at(path: &std::path::Path) -> anyhow::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e).with_context(|| format!("inspecting {}", path.display())),
        Ok(_) => {}
    }
    let conn = crate::backup::open_read_only(path)?;
    if !principal_refs::table_exists(&conn, "schema_parts")? {
        return Ok(false);
    }
    crate::schema::recorded(&conn, BACKFILL_PART_NAME)
}

/// Outcome of post-import identity finalization ([`finalize_post_import`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PostImportBackfill {
    /// `true` when `identity.v1.backfill` ran natively as a schema part after
    /// the import (target DB opened with `pre_backfill_schema_parts`) and left
    /// nothing to heal.
    pub applied_backfill_part: bool,
    /// `agents` rows whose `agent_id` was minted post-import.
    pub agents_minted: u64,
    /// `nodes` rows whose `node_id` was minted post-import.
    pub nodes_minted: u64,
    /// `principal_names` intervals opened post-import.
    pub intervals_opened: u64,
}

/// Mint UUIDv7 principal IDs for every `agents` and `nodes` row with a `NULL`
/// id. Shared by [`run`] (step 1 of `identity.v1.backfill`) and
/// [`finalize_post_import`].
fn mint_missing_principal_ids(conn: &Connection) -> anyhow::Result<(u64, u64)> {
    let mut agents_minted = 0u64;
    let mut nodes_minted = 0u64;
    for (table, column, is_agent) in [("agents", "agent_id", true), ("nodes", "node_id", false)] {
        let rowids: Vec<i64> = conn
            .prepare(&format!("SELECT rowid FROM {table} WHERE {column} IS NULL ORDER BY rowid"))?
            .query_map([], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        let mut stmt = conn.prepare(&format!("UPDATE {table} SET {column} = ?1 WHERE rowid = ?2"))?;
        for rowid in rowids {
            let id = if is_agent {
                crate::principals::mint_agent_id().to_string()
            } else {
                crate::principals::mint_node_id().to_string()
            };
            stmt.execute((id, rowid)).with_context(|| format!("minting {table}.{column}"))?;
            if is_agent {
                agents_minted += 1;
            } else {
                nodes_minted += 1;
            }
        }
    }
    Ok((agents_minted, nodes_minted))
}

/// Open a `principal_names` interval for every `agents` and `nodes` row that
/// has a non-NULL id and no open interval yet. Shared by [`run`] (step 2 of
/// `identity.v1.backfill`, with `use_reuse_table = true`) and
/// [`finalize_post_import`] (`use_reuse_table = false`).
fn open_missing_intervals(conn: &Connection, now: &str, use_reuse_table: bool) -> anyhow::Result<u64> {
    let mut opened = 0u64;
    for (table, kind, id, name, at) in [
        ("agents", "agent", "agent_id", "label", "created_at"),
        ("nodes", "node", "node_id", "node", "registered_at"),
    ] {
        // The start: the row's own creation time in the storage form, else
        // the migration instant; for a pointable candidate during native
        // backfill, none.
        let pointable = if use_reuse_table && kind == "agent" {
            "(SELECT c.forget_event FROM temp.identity_backfill_reuse c WHERE c.agent_rowid = a.rowid)"
        } else {
            "NULL"
        };
        // (org_id, id, name, start, forget event of a pointable candidate)
        type Opening = (String, String, String, Option<String>, Option<String>);
        let rows: Vec<Opening> = conn
            .prepare(&format!(
                "SELECT a.org_id, a.{id}, a.{name}, \
                        COALESCE(strftime('{STORAGE_FORM}', a.{at}), ?1), {pointable} \
                 FROM {table} a \
                 WHERE a.{id} IS NOT NULL \
                   AND NOT EXISTS (SELECT 1 FROM principal_names p \
                       WHERE p.kind = '{kind}' AND p.id = a.{id} AND p.to_at IS NULL) \
                 ORDER BY a.rowid"
            ))?
            .query_map([now], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?
            .collect::<Result<_, _>>()?;
        for (org, pid, label, from, forget) in rows {
            let from_at = if forget.is_some() { None } else { from };
            conn.execute(
                "INSERT INTO principal_names (org_id, kind, id, label, from_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                (&org, kind, &pid, &label, &from_at),
            )
            .with_context(|| format!("opening the interval of {table} {kind} id {pid}"))?;
            opened += 1;
            if let Some(event) = forget {
                let seq = conn.last_insert_rowid();
                conn.execute(
                    "INSERT INTO principal_names_start_unknown (seq, org_id, forget_event, recorded_at) \
                     VALUES (?1, ?2, ?3, ?4)",
                    (seq, &org, &event, now),
                )?;
            }
        }
    }
    Ok(opened)
}

/// Finalize principal identities after importing legacy rows from a Python hub
/// database into `db` (#2941).
///
/// - When `identity.v1.backfill` has not been applied yet (a target DB opened
///   with `ua_import::pre_backfill_schema_parts()`), applies [`BACKFILL_PART`]
///   natively over the imported data so `agent_id`/`node_id` minting,
///   `forget_reuse_candidates`, `principal_names`, label-resolved I5
///   references, unresolved counts, watermarks, guards and propagation
///   triggers all run with the exact released DDL.
/// - When `identity.v1.backfill` was already applied (an existing target DB or
///   a caller that opened with `ua_import::schema_parts()`), this fallback
///   cannot record unknown starts or `identity_backfill_unresolved` counts
///   (the released guards are already installed): it refuses if any agent
///   needing an interval is a forget-and-reuse candidate (a fresh re-import
///   into a new database is required), and otherwise mints missing principal
///   IDs and opens their `principal_names` intervals in `STORAGE_FORM`, firing
///   the installed propagation triggers for rows above the watermark. The same
///   holds when it had committed and its record had not (an import that died
///   between the two).
pub fn finalize_post_import(db: &crate::Db) -> anyhow::Result<PostImportBackfill> {
    let applied = db.apply_parts(&[BACKFILL_PART])?;
    // Looked for after a backfill too. One that ran just now left nothing to
    // heal; one that had committed in an earlier run and was not recorded
    // changed nothing in its re-run, and never saw the rows copied since.
    let mut stats = PostImportBackfill::default();
    db.write(|tx| {
        let unopened_agents: std::collections::BTreeMap<i64, String> = tx
            .prepare(
                "SELECT a.rowid, a.label FROM agents a \
                 WHERE a.agent_id IS NULL \
                    OR NOT EXISTS (SELECT 1 FROM principal_names p \
                        WHERE p.kind = 'agent' AND p.id = a.agent_id AND p.to_at IS NULL) \
                 ORDER BY a.rowid",
            )?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?;
        if !unopened_agents.is_empty() {
            let candidates = crate::identity::forget_reuse_candidates(tx)?;
            let blocked: Vec<String> =
                candidates.iter().filter_map(|c| unopened_agents.get(&c.rowid).cloned()).collect();
            if !blocked.is_empty() {
                return Err(ua_core::UaError::InvalidArgument(format!(
                    "cannot heal post-import principal identities on an already-backfilled database: {} \
                     imported agent(s) ({}) are forget-and-reuse candidates that require \
                     identity.v1.backfill to run natively (unknown interval starts and unresolved counters \
                     cannot be written after backfill guards are installed); re-import into a fresh database \
                     instead",
                    blocked.len(),
                    blocked.join(", ")
                )));
            }
        }
        let (agents_minted, nodes_minted) = mint_missing_principal_ids(tx)?;
        let now = ua_core::time::now();
        let intervals_opened = open_missing_intervals(tx, &now, false)?;
        stats.agents_minted = agents_minted;
        stats.nodes_minted = nodes_minted;
        stats.intervals_opened = intervals_opened;
        Ok(())
    })?;
    stats.applied_backfill_part =
        !applied.is_empty() && stats.agents_minted + stats.nodes_minted + stats.intervals_opened == 0;
    Ok(stats)
}

fn backfill_run(conn: &Connection, args: &'static [&'static str], released: bool) -> anyhow::Result<String> {
    if args.is_empty() {
        bail!("a backfill part must list at least one reference");
    }
    let entries = args.iter().map(|a| parse(a)).collect::<anyhow::Result<Vec<_>>>()?;
    // Committed before (a crash between its commit and the part's record):
    // the procedure is one transaction and records a watermark for each of
    // its tables and a propagation trigger for each of its references, so
    // finding all of them means it finished (CTO read, should-fix B: the
    // rows, not the table's existence). Finding only some means another
    // backfill part recorded one of these tables (each referencing table
    // belongs to one backfill part, #2876), or that one of this part's
    // propagation triggers was dropped by hand after it committed. Either
    // way it is refused rather than read as committed or run over a
    // recorded watermark.
    if principal_refs::table_exists(conn, "identity_backfill_watermarks")? {
        let tables = tables_of(&entries);
        let list = tables.iter().map(|t| format!("'{t}'")).collect::<Vec<_>>().join(", ");
        let recorded: Vec<String> = conn
            .prepare(&format!(
                "SELECT table_name FROM identity_backfill_watermarks WHERE table_name IN ({list}) \
                 ORDER BY table_name"
            ))?
            .query_map([], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        if !recorded.is_empty() {
            let mut missing: Vec<String> =
                tables.iter().filter(|t| !recorded.iter().any(|r| r == *t)).map(|t| t.to_string()).collect();
            for e in &entries {
                if !crate::org::trigger_exists(conn, &propagate_name(&e.r))? {
                    missing.push(format!("{}.{}", e.r.table, e.r.id));
                }
            }
            if missing.is_empty() {
                return Ok("-- identity.v1.backfill had committed; the re-run changed nothing".to_string());
            }
            bail!(
                "the backfill watermark of {} is already recorded, but {} of this part have no watermark or \
                 no propagation trigger: either another backfill part recorded that watermark (each \
                 referencing table belongs to one backfill part), or a propagation trigger was dropped by \
                 hand after this part committed; nothing was changed",
                recorded.join(", "),
                missing.join(", ")
            );
        }
    }
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let sql = run(&tx, &entries, released)?;
    tx.commit()?;
    Ok(sql)
}

fn run(conn: &Connection, entries: &[Entry], released: bool) -> anyhow::Result<String> {
    for (table, column) in [("agents", "agent_id"), ("nodes", "node_id")] {
        if !principal_refs::has_column(conn, table, column)? {
            bail!("{table}.{column} does not exist; apply {} first", crate::principals::PRINCIPALS_PART_NAME);
        }
    }
    if !principal_refs::table_exists(conn, "principal_names")? {
        bail!("principal_names does not exist; apply {} first", crate::principals::STORE_PART_NAME);
    }
    for e in entries {
        check(conn, e)?;
    }
    // The objects every backfill part shares are the released part's to
    // create, whatever order the parts run in (#2877): a later part (another
    // table family) needs them and finds them, and the released part refuses
    // to run over them, so its DDL is the one it was released with.
    let shared = [&MARKER_TENANT[..], &GUARDS[..], &WATERMARK_GUARDS[..]]
        .into_iter()
        .map(|names| absent(conn, names))
        .collect::<anyhow::Result<Vec<bool>>>()?;
    match (released, shared.as_slice()) {
        (true, [true, true, true]) | (false, [false, false, false]) => {}
        (true, [false, false, false]) => bail!(
            "the objects every backfill part shares already exist; only {BACKFILL_PART_NAME} creates them, \
             and it has already run here"
        ),
        (false, [true, true, true]) => bail!(
            "a later backfill part applies after {BACKFILL_PART_NAME}, which creates the objects every \
             backfill part shares; register it after that part"
        ),
        _ => bail!(
            "only some of the objects every backfill part shares exist (absent: {shared:?}, for the marker's \
             tenant triggers, the guards and the watermark guards); restore or drop them all"
        ),
    }
    // The generated DDL, for the audit record; the data statements are not
    // recorded (they carry nothing a later start compares).
    let mut ddl: Vec<String> = Vec::new();
    let mut exec = |sql: String| -> anyhow::Result<()> {
        conn.execute_batch(&sql).with_context(|| sql.clone())?;
        ddl.push(sql);
        Ok(())
    };
    exec(TABLES_DDL.to_string())?;
    if released {
        for stmt in crate::org::tenant_sql(conn, "principal_names_start_unknown")? {
            exec(stmt)?;
        }
    }

    // 1. Mint an id for every principal row without one.
    mint_missing_principal_ids(conn)?;

    // 2. Open an interval for every principal without an open one.
    let now = ua_core::time::now();
    let candidates = crate::identity::forget_reuse_candidates(conn)?;
    conn.execute_batch(
        "CREATE TEMP TABLE identity_backfill_reuse (agent_rowid INTEGER PRIMARY KEY, forget_event TEXT)",
    )?;
    {
        let mut stmt = conn.prepare(
            "INSERT INTO temp.identity_backfill_reuse (agent_rowid, forget_event) VALUES (?1, ?2)",
        )?;
        for c in &candidates {
            stmt.execute((c.rowid, &c.forget_event))?;
        }
    }
    open_missing_intervals(conn, &now, true)?;

    // 3. Fill every label-resolved reference, then count what stays NULL.
    for e in entries {
        let sql = fill_sql(e);
        conn.execute(&sql, []).with_context(|| sql.clone())?;
    }
    for e in entries {
        let (r, t) = (&e.r, &e.r.table);
        let base = format!("FROM {t} WHERE {} AND {}", unset(r, t), applies(r, t));
        for (class, cond) in [
            (CLASS_NO_PRINCIPAL, format!("NOT {}", holder_exists(r, t))),
            (CLASS_FORGET_REUSE, holder_exists(r, t)),
        ] {
            let n: i64 = conn.query_row(&format!("SELECT COUNT(*) {base} AND {cond}"), [], |r| r.get(0))?;
            if n > 0 {
                conn.execute(
                    "INSERT INTO identity_backfill_unresolved (table_name, column_name, class, count) \
                     VALUES (?1, ?2, ?3, ?4) \
                     ON CONFLICT (table_name, column_name, class) DO UPDATE SET count = count + excluded.count",
                    (t, &r.id, class, n),
                )?;
            }
        }
    }
    // The dangling count is a snapshot of the whole `agents` table, not of
    // this part's references: the released backfill part takes it, and a
    // later one leaves it (recording it again would collide on its key).
    let dangling = candidates.iter().filter(|c| c.forget_event.is_none()).count() as i64;
    if released && dangling > 0 {
        conn.execute(
            "INSERT INTO identity_backfill_unresolved (table_name, column_name, class, count) \
             VALUES ('agents', 'label', ?1, ?2)",
            (CLASS_FORGET_REUSE_DANGLING, dangling),
        )?;
    }
    conn.execute_batch("DROP TABLE temp.identity_backfill_reuse")?;

    // 4. The watermarks: every row at or below one was handled above.
    let tables = tables_of(entries);
    for t in &tables {
        conn.execute(
            &format!(
                "INSERT INTO identity_backfill_watermarks (table_name, max_rowid) \
                 SELECT ?1, COALESCE(MAX(rowid), 0) FROM {t}"
            ),
            [t],
        )?;
    }

    // 5. Guards, then propagation. The released part creates the shared
    // guards and keeps the watermark guards' unsuffixed names (the DDL
    // `identity.v1.backfill` was released with); a later part adds a set per
    // table of its own.
    if released {
        exec(GUARDS_DDL.to_string())?;
        exec(watermark_guards_sql(&tables))?;
    } else {
        for t in &tables {
            exec(table_watermark_guards_sql(t))?;
        }
    }
    for e in entries {
        exec(propagate_sql(e))?;
    }
    Ok(ddl.join("\n"))
}

/// The watermark guards of the released backfill part, scoped to
/// the tables it recorded (CTO read, should-fix A): those rows can never be
/// changed, deleted or written again (an `INSERT OR REPLACE` of one is
/// refused before its delete), while another table's watermark is admitted.
/// The trigger names are fixed, so only that part creates these: a later
/// part (another table family, over tables no earlier part lists) records
/// its own watermarks and guards them with [`table_watermark_guards_sql`],
/// one set per table (#2876). This text is what `identity.v1.backfill` was
/// released with; `identity_principals.rs` pins its DDL byte for byte.
fn watermark_guards_sql(tables: &[&str]) -> String {
    let list = tables.iter().map(|t| format!("'{t}'")).collect::<Vec<_>>().join(", ");
    let msg = "the identity backfill watermark of this table is recorded once and never changed";
    format!(
        "CREATE TRIGGER identity_backfill_watermarks_fixed BEFORE UPDATE ON identity_backfill_watermarks
         WHEN OLD.table_name IN ({list}) OR NEW.table_name IN ({list})
         BEGIN SELECT RAISE(ABORT, '{msg}'); END;
         CREATE TRIGGER identity_backfill_watermarks_no_delete BEFORE DELETE ON identity_backfill_watermarks
         WHEN OLD.table_name IN ({list})
         BEGIN SELECT RAISE(ABORT, '{msg}'); END;
         CREATE TRIGGER identity_backfill_watermarks_no_insert BEFORE INSERT ON identity_backfill_watermarks
         WHEN NEW.table_name IN ({list})
         BEGIN SELECT RAISE(ABORT, '{msg}'); END;"
    )
}

/// The watermark guards of a later backfill part, for one of its tables:
/// named after the table, so they never collide with the released part's or
/// another family's, and scoped to that table's row alone.
fn table_watermark_guards_sql(t: &str) -> String {
    let msg = "the identity backfill watermark of this table is recorded once and never changed";
    format!(
        "CREATE TRIGGER identity_backfill_watermarks_fixed_{t} BEFORE UPDATE ON identity_backfill_watermarks
         WHEN OLD.table_name = '{t}' OR NEW.table_name = '{t}'
         BEGIN SELECT RAISE(ABORT, '{msg}'); END;
         CREATE TRIGGER identity_backfill_watermarks_no_delete_{t} BEFORE DELETE ON identity_backfill_watermarks
         WHEN OLD.table_name = '{t}'
         BEGIN SELECT RAISE(ABORT, '{msg}'); END;
         CREATE TRIGGER identity_backfill_watermarks_no_insert_{t} BEFORE INSERT ON identity_backfill_watermarks
         WHEN NEW.table_name = '{t}'
         BEGIN SELECT RAISE(ABORT, '{msg}'); END;"
    )
}

/// When a `principal_names` interval began.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "start")]
pub enum IntervalStart {
    /// A known start, in the storage form.
    At { from_at: String },
    /// Held before the migration, start unknown (a pointable forget-and-reuse
    /// candidate): the marker names the forget event that freed the label
    /// and when the backfill observed the label held.
    Unknown { forget_event: String, recorded_at: String },
}

/// Who held a name at a time ([`label_at`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "holder")]
pub enum LabelAt {
    /// The principal with this id held it.
    Held { id: String },
    /// It cannot be told: the only interval that could cover the time has an
    /// unknown start. Never resolved to the current holder.
    Unknown,
    /// No interval covers the time.
    Unheld,
}

/// The start of interval `seq`, or `None` when there is no such interval or
/// it has an unknown start without its marker (which only the backfill
/// writes, so that never happens on a migrated store).
pub fn interval_start(conn: &Connection, seq: i64) -> anyhow::Result<Option<IntervalStart>> {
    let row: Option<(Option<String>, Option<String>, Option<String>)> = conn
        .query_row(
            "SELECT p.from_at, u.forget_event, u.recorded_at FROM principal_names p \
             LEFT JOIN principal_names_start_unknown u ON u.seq = p.seq WHERE p.seq = ?1",
            [seq],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    Ok(match row {
        Some((Some(from_at), _, _)) => Some(IntervalStart::At { from_at }),
        Some((None, Some(forget_event), Some(recorded_at))) => {
            Some(IntervalStart::Unknown { forget_event, recorded_at })
        }
        _ => None,
    })
}

/// Who held `label` (case-insensitive) of `kind` in `org_id` at `at` (a
/// storage-form timestamp), read from `principal_names` alone. An interval
/// with an unknown start answers [`LabelAt::Unknown`] for any time before
/// the backfill observed it held, and [`LabelAt::Held`] from then on.
pub fn label_at(
    conn: &Connection,
    org_id: &str,
    kind: &str,
    label: &str,
    at: &str,
) -> anyhow::Result<LabelAt> {
    // The name is compared here, not in SQL: the label-key ratchet
    // (`tests/it/label_key_guard.rs`) counts every bound label predicate, and
    // this reader adds none. `principal_names.label` is `NOCASE`, which
    // folds ASCII only, as `eq_ignore_ascii_case` does.
    let mut stmt = conn.prepare(
        "SELECT p.label, p.id, p.from_at, p.to_at, u.recorded_at FROM principal_names p \
         LEFT JOIN principal_names_start_unknown u ON u.seq = p.seq \
         WHERE p.org_id = ?1 AND p.kind = ?2 ORDER BY p.seq",
    )?;
    type Row = (String, String, Option<String>, Option<String>, Option<String>);
    let rows: Vec<Row> = stmt
        .query_map((org_id, kind), |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?
        .collect::<Result<_, _>>()?;
    let mut unknown = false;
    for (_, id, from, to, recorded) in rows.into_iter().filter(|r| r.0.eq_ignore_ascii_case(label)) {
        if to.as_deref().is_some_and(|to| at >= to) {
            continue;
        }
        match from {
            Some(from) if at >= from.as_str() => return Ok(LabelAt::Held { id }),
            Some(_) => {}
            None => match recorded {
                Some(recorded) if at >= recorded.as_str() => return Ok(LabelAt::Held { id }),
                _ => unknown = true,
            },
        }
    }
    Ok(if unknown { LabelAt::Unknown } else { LabelAt::Unheld })
}

/// One counter of `identity_backfill_unresolved`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Unresolved {
    pub table: String,
    pub column: String,
    pub class: String,
    pub count: u64,
}

/// Every counter the backfill recorded, ordered; `None` before the backfill
/// ran (no table).
pub fn unresolved(conn: &Connection) -> anyhow::Result<Option<Vec<Unresolved>>> {
    if !principal_refs::table_exists(conn, "identity_backfill_unresolved")? {
        return Ok(None);
    }
    let mut stmt = conn.prepare(
        "SELECT table_name, column_name, class, count FROM identity_backfill_unresolved \
         ORDER BY table_name, column_name, class",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(Unresolved {
                table: r.get(0)?,
                column: r.get(1)?,
                class: r.get(2)?,
                count: r.get::<_, i64>(3)? as u64,
            })
        })?
        .collect::<Result<_, _>>()?;
    Ok(Some(rows))
}

/// What gate 4 step 4 asserts after the backfill (`ua org rehearsal-check`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct BackfillCheck {
    /// `agents` and `nodes` rows without an id.
    pub principals_without_id: u64,
    /// Principals without exactly one open interval.
    pub principals_without_one_open_interval: u64,
    /// `table.column` of every reference whose `NULL` ids (label set, guard
    /// holding) do not equal what `identity_backfill_unresolved` counts.
    pub uncounted_null_ids: Vec<String>,
    /// Intervals with an unknown start and no marker naming a forget event.
    pub unknown_starts_without_marker: u64,
}

impl BackfillCheck {
    pub fn pass(&self) -> bool {
        *self == Self::default()
    }
}

/// [`BackfillCheck`] on a migrated store, for the references of
/// [`BACKFILL_REFS`]. Read-only.
pub fn check_backfill(conn: &Connection) -> anyhow::Result<BackfillCheck> {
    let count =
        |sql: &str| -> anyhow::Result<u64> { Ok(conn.query_row(sql, [], |r| r.get::<_, i64>(0))? as u64) };
    let mut out = BackfillCheck {
        principals_without_id: count("SELECT COUNT(*) FROM agents WHERE agent_id IS NULL")?
            + count("SELECT COUNT(*) FROM nodes WHERE node_id IS NULL")?,
        principals_without_one_open_interval: count(
            "SELECT COUNT(*) FROM agents a WHERE (SELECT COUNT(*) FROM principal_names p \
             WHERE p.kind = 'agent' AND p.id = a.agent_id AND p.org_id = a.org_id AND p.to_at IS NULL) != 1",
        )? + count(
            "SELECT COUNT(*) FROM nodes a WHERE (SELECT COUNT(*) FROM principal_names p \
             WHERE p.kind = 'node' AND p.id = a.node_id AND p.org_id = a.org_id AND p.to_at IS NULL) != 1",
        )?,
        uncounted_null_ids: Vec::new(),
        unknown_starts_without_marker: count(
            "SELECT COUNT(*) FROM principal_names p WHERE p.from_at IS NULL AND NOT EXISTS \
             (SELECT 1 FROM principal_names_start_unknown u JOIN event_log e ON e.ulid = u.forget_event \
              WHERE u.seq = p.seq AND u.org_id = p.org_id AND e.channel = 'agent.lifecycle' \
                AND json_extract(e.payload, '$.kind') = 'lifecycle.forgotten')",
        )?,
    };
    for arg in BACKFILL_REFS {
        let e = parse(arg)?;
        let (r, t) = (&e.r, &e.r.table);
        let nulls = count(&format!("SELECT COUNT(*) FROM {t} WHERE {} AND {}", unset(r, t), applies(r, t)))?;
        let counted: i64 = conn.query_row(
            "SELECT COALESCE(SUM(count), 0) FROM identity_backfill_unresolved \
             WHERE table_name = ?1 AND column_name = ?2 AND class IN (?3, ?4)",
            (t, &r.id, CLASS_NO_PRINCIPAL, CLASS_FORGET_REUSE),
            |r| r.get(0),
        )?;
        if nulls != counted as u64 {
            out.uncounted_null_ids.push(format!("{t}.{}", r.id));
        }
    }
    Ok(out)
}

/// [`check_backfill`] on the database file at `path`, read-only.
pub fn check_backfill_at(path: &std::path::Path) -> anyhow::Result<BackfillCheck> {
    let conn = crate::backup::open_read_only(path)?;
    check_backfill(&conn)
}

#[cfg(test)]
mod tests {
    //! Unit tests of the backfill procedure and the propagation triggers on a
    //! small schema: every resolver shape the production list uses (agent with
    //! and without a write time, node, a label-resolved `principal` pair) plus a
    //! writer-passed pair the backfill must never touch.

    use super::*;
    use crate::principal_refs::ref_part;

    /// The I5-like part over the test tables.
    const REFS: &[&str] = &[
        "tokens.agent_label>agent_id@agent",
        "claims.agent>agent_id@agent",
        "wakes.node>node_id@node",
        "profiles.identity>principal_id@principal",
        "approvals.requested_by>requested_by_id@principal:passed",
    ];
    const REF_PART: Procedure = ref_part("test.refs", REFS);

    /// The backfill over them: tokens and wakes record a write time, claims and
    /// profiles do not; the writer-passed pair is not listed (and could not be).
    const BACKFILL: &[&str] = &[
        "tokens.agent_label>agent_id@agent~issued_at",
        "claims.agent>agent_id@agent",
        "wakes.node>node_id@node~at",
        "profiles.identity>principal_id@principal",
    ];
    const PART: Procedure = backfill_part("test.backfill", BACKFILL, true);

    const OLD: &str = "2025-01-01T00:00:00+00:00";
    const T1: &str = "2026-01-01T00:00:00+00:00";
    const T2: &str = "2026-02-01T00:00:00+00:00";
    const T3: &str = "2026-03-01T00:00:00+00:00";
    const ORG_B: &str = "org-b";

    fn base() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        // `agents` keyed by `(org_id, label)` here, so one label can exist in two
        // organizations, as in the real table since I8a.
        conn.execute_batch(
            "CREATE TABLE agents (label TEXT NOT NULL, org_id TEXT NOT NULL DEFAULT 'default',
                                  created_at TEXT NOT NULL, PRIMARY KEY (org_id, label));
             CREATE TABLE nodes (node TEXT PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default',
                                 registered_at TEXT NOT NULL);
             CREATE TABLE tokens (id INTEGER PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default',
                                  agent_label TEXT NOT NULL, issued_at TEXT);
             CREATE TABLE claims (id INTEGER PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default', agent TEXT);
             CREATE TABLE wakes (id INTEGER PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default', node TEXT, at TEXT);
             CREATE TABLE profiles (org_id TEXT NOT NULL DEFAULT 'default', identity TEXT NOT NULL,
                                    session_key TEXT NOT NULL, PRIMARY KEY (identity, session_key));
             CREATE TABLE approvals (id INTEGER PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default',
                                     requested_by TEXT);",
        )
        .unwrap();
        for t in ["tokens", "claims", "wakes", "profiles", "approvals"] {
            conn.execute_batch(&format!(
                "CREATE TRIGGER {t}_org_immutable BEFORE UPDATE OF org_id ON {t}
                 WHEN NEW.org_id IS NOT OLD.org_id BEGIN SELECT RAISE(ABORT, 'org_id cannot change'); END;"
            ))
            .unwrap();
        }
        crate::schema::apply(
            &mut conn,
            &[
                crate::Part::from(crate::ledger::SCHEMA),
                crate::Part::from(crate::ledger::META_SCHEMA),
                crate::Part::from(crate::org::STORE_PART),
                crate::Part::from(crate::principals::STORE_PART),
                crate::Part::from(crate::principals::PRINCIPALS_PART),
                crate::Part::from(REF_PART),
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at)
             VALUES (?1, ?1, 'B', 'active', '[]', ?2)",
            [ORG_B, T1],
        )
        .unwrap();
        conn
    }

    fn backfill(conn: &mut Connection) {
        crate::schema::apply(conn, &[PART]).unwrap();
    }

    fn forgotten(conn: &Connection, org: &str, at: &str, label: &str) -> String {
        conn.execute(
            "INSERT INTO event_log (ulid, org_id, channel, payload, created_at) \
             VALUES ('forget-' || (SELECT COUNT(*) FROM event_log), ?1, 'agent.lifecycle', ?2, ?3)",
            (org, serde_json::json!({ "kind": "lifecycle.forgotten", "agent": label }).to_string(), at),
        )
        .unwrap();
        conn.query_row("SELECT ulid FROM event_log WHERE seq = last_insert_rowid()", [], |r| r.get(0))
            .unwrap()
    }

    fn one<T: rusqlite::types::FromSql>(conn: &Connection, sql: &str) -> T {
        conn.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    fn agent_id(conn: &Connection, org: &str, label: &str) -> Option<String> {
        conn.query_row("SELECT agent_id FROM agents WHERE org_id = ?1 AND label = ?2", [org, label], |r| {
            r.get(0)
        })
        .optional()
        .unwrap()
        .flatten()
    }

    fn token_id(conn: &Connection, rowid: i64) -> Option<String> {
        one(conn, &format!("SELECT agent_id FROM tokens WHERE id = {rowid}"))
    }

    fn token(conn: &Connection, org: &str, label: &str, at: Option<&str>) -> i64 {
        conn.execute(
            "INSERT INTO tokens (org_id, agent_label, issued_at) VALUES (?1, ?2, ?3)",
            (org, label, at),
        )
        .unwrap();
        conn.last_insert_rowid()
    }

    /// A principal born after the backfill, as a writer creates one.
    fn born(conn: &Connection, org: &str, label: &str, at: &str) -> String {
        let id = crate::principals::mint_agent_id().to_string();
        conn.execute(
            "INSERT INTO agents (label, org_id, created_at, agent_id) VALUES (?1, ?2, ?3, ?4)",
            (label, org, at, &id),
        )
        .unwrap();
        id
    }

    fn counters(conn: &Connection) -> Vec<(String, String, String, i64)> {
        conn.prepare(
            "SELECT table_name, column_name, class, count FROM identity_backfill_unresolved ORDER BY 1, 2, 3",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
    }

    #[test]
    fn the_production_arguments_parse_and_cover_every_label_resolved_reference() {
        for arg in BACKFILL_REFS {
            parse(arg).unwrap();
        }
        let listed: Vec<&str> =
            BACKFILL_REFS.iter().map(|a| a.split_once('~').map_or(*a, |(r, _)| r)).collect();
        let mut covered = 0;
        for arg in principal_refs::CREDENTIALS_REFS
            .iter()
            .chain(principal_refs::WORK_REFS)
            .chain(principal_refs::ORGS_REFS)
            .chain(principal_refs::MESSAGING_REFS)
            .chain(principal_refs::REGISTRY_REFS)
        {
            let Ok(Spec::Ref(r)) = principal_refs::parse(arg) else { continue };
            if r.passed {
                assert!(!listed.contains(arg), "{arg}: a writer-passed reference is never backfilled");
                assert!(parse(arg).is_err(), "{arg}");
            } else {
                assert!(listed.contains(arg), "{arg} is label-resolved and must be backfilled");
                covered += 1;
            }
        }
        assert_eq!(covered, BACKFILL_REFS.len(), "every listed reference is an I5 reference, once");
        // I5d's registry pairs are all writer-passed: none is listed.
        assert!(principal_refs::REGISTRY_REFS.iter().all(|a| !listed.contains(a)));
        for bad in [
            "approvals.requested_by>requested_by_id@principal:passed",
            "memory.author>author_id@agent:passed",
            "org:tokens",
            "tokens.agent_label>agent_id@agent~issued at",
            "tokens.agent_label>agent_id@agent~x'",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    /// The backfill: ids minted, intervals opened from each row's own creation
    /// time (the migration instant when it has none), references filled in the
    /// row's own organization, what cannot be resolved counted per class, and no
    /// `org_id` changed.
    #[test]
    fn the_backfill_mints_opens_fills_and_counts() {
        let mut conn = base();
        conn.execute_batch(&format!(
            "INSERT INTO agents (label, created_at) VALUES ('alpha-1', '{OLD}'), ('beta-1', 'not a time');
             INSERT INTO agents (label, org_id, created_at) VALUES ('gamma-1', '{ORG_B}', '{OLD}');
             INSERT INTO nodes (node, registered_at) VALUES ('node-1', '{OLD}');
             INSERT INTO tokens (agent_label, issued_at) VALUES ('ALPHA-1', '{T1}'), ('ghost-1', '{T1}'),
                                                                ('gamma-1', '{T1}');
             INSERT INTO claims (agent) VALUES ('beta-1'), (NULL);
             INSERT INTO wakes (node, at) VALUES ('node-1', '{T1}'), ('node-gone', '{T1}');
             INSERT INTO profiles (identity, session_key) VALUES ('alpha-1', 's'), ('operator', 's');
             INSERT INTO approvals (requested_by) VALUES ('alpha-1');"
        ))
        .unwrap();
        let orgs_before: Vec<String> =
            ["tokens", "claims", "wakes", "profiles", "approvals", "agents", "nodes"]
                .iter()
                .map(|t| {
                    one(
                        &conn,
                        &format!(
                            "SELECT group_concat(org_id, ',') FROM (SELECT org_id FROM {t} ORDER BY rowid)"
                        ),
                    )
                })
                .collect();
        let before = ua_core::time::now();
        backfill(&mut conn);

        // Every principal has an id and one open interval.
        assert_eq!(one::<i64>(&conn, "SELECT COUNT(*) FROM agents WHERE agent_id IS NULL"), 0);
        assert_eq!(one::<i64>(&conn, "SELECT COUNT(*) FROM nodes WHERE node_id IS NULL"), 0);
        let start = |label: &str| -> Option<String> {
            one(
                &conn,
                &format!("SELECT from_at FROM principal_names WHERE label = '{label}' AND to_at IS NULL"),
            )
        };
        assert_eq!(start("alpha-1").as_deref(), Some(OLD), "the row's own creation time");
        assert!(start("beta-1").unwrap() >= before, "no usable creation time: the migration instant");
        assert_eq!(start("node-1").as_deref(), Some(OLD));
        assert_eq!(
            one::<String>(&conn, "SELECT org_id FROM principal_names WHERE label = 'gamma-1'"),
            ORG_B,
            "the interval is in the principal's organization"
        );

        let alpha = agent_id(&conn, "default", "alpha-1").unwrap();
        assert_eq!(token_id(&conn, 1).as_deref(), Some(alpha.as_str()), "resolved case-insensitively");
        assert_eq!(token_id(&conn, 2), None, "nothing holds the label");
        assert_eq!(token_id(&conn, 3), None, "gamma-1 is another organization's: never resolved here");
        let beta = agent_id(&conn, "default", "beta-1").unwrap();
        assert_eq!(one::<Option<String>>(&conn, "SELECT agent_id FROM claims WHERE id = 1"), Some(beta));
        assert_eq!(one::<Option<String>>(&conn, "SELECT agent_id FROM claims WHERE id = 2"), None);
        let node: String = one(&conn, "SELECT node_id FROM nodes");
        assert_eq!(one::<Option<String>>(&conn, "SELECT node_id FROM wakes WHERE id = 1"), Some(node));
        assert_eq!(
            one::<String>(
                &conn,
                "SELECT principal_kind || ',' || principal_id FROM profiles WHERE identity = 'alpha-1'"
            ),
            format!("agent,{alpha}"),
            "a label-resolved pair names an agent"
        );
        assert_eq!(
            one::<i64>(
                &conn,
                "SELECT COUNT(*) FROM approvals WHERE requested_by_id IS NOT NULL OR requested_by_kind IS NOT NULL"
            ),
            0,
            "a writer-passed pair is never filled"
        );

        assert_eq!(
            counters(&conn),
            [
                ("profiles".into(), "principal_id".into(), CLASS_NO_PRINCIPAL.into(), 1),
                ("tokens".into(), "agent_id".into(), CLASS_NO_PRINCIPAL.into(), 2),
                ("wakes".into(), "node_id".into(), CLASS_NO_PRINCIPAL.into(), 1),
            ],
            "one counter per table, column and class; a NULL label is no reference"
        );
        let orgs_after: Vec<String> =
            ["tokens", "claims", "wakes", "profiles", "approvals", "agents", "nodes"]
                .iter()
                .map(|t| {
                    one(
                        &conn,
                        &format!(
                            "SELECT group_concat(org_id, ',') FROM (SELECT org_id FROM {t} ORDER BY rowid)"
                        ),
                    )
                })
                .collect();
        assert_eq!(orgs_before, orgs_after, "no row's org_id changed");
        let watermark: i64 =
            one(&conn, "SELECT max_rowid FROM identity_backfill_watermarks WHERE table_name = 'tokens'");
        assert_eq!(watermark, 3);
    }

    /// The I4 budget: a pointable forget-and-reuse candidate gets `from_at
    /// NULL` and a marker naming its forget event, and its label reads
    /// `unknown` before the backfill saw it held; an unpointable one keeps its
    /// real start and counts as dangling; a row that may predate the reuse is
    /// not bound to the new holder.
    #[test]
    fn a_forget_and_reuse_label_reads_unknown_and_its_old_rows_stay_unbound() {
        let mut conn = base();
        let forget = forgotten(&conn, "default", T1, "reused-1");
        conn.execute_batch(&format!(
            "INSERT INTO agents (label, created_at) VALUES ('reused-1', '{T2}');
             INSERT INTO agents (label, org_id, created_at)
             VALUES ('reused-b', '{ORG_B}', '{T2}'), ('default-only-b', '{ORG_B}', '{T2}');
             INSERT INTO tokens (agent_label, issued_at) VALUES ('reused-1', '{OLD}'), ('reused-1', '{T3}'),
                                                                ('reused-1', NULL);
             INSERT INTO claims (agent) VALUES ('reused-1');"
        ))
        .unwrap();
        // The other organization's own forget event: non-default candidates
        // stay dangling, while a default-org forget never flags org B's agent.
        forgotten(&conn, ORG_B, T1, "reused-b");
        forgotten(&conn, "default", T1, "default-only-b");
        backfill(&mut conn);

        let seq: i64 = one(&conn, "SELECT seq FROM principal_names WHERE label = 'reused-1'");
        assert_eq!(
            one::<Option<String>>(&conn, &format!("SELECT from_at FROM principal_names WHERE seq = {seq}")),
            None
        );
        let Some(IntervalStart::Unknown { forget_event, recorded_at }) = interval_start(&conn, seq).unwrap()
        else {
            panic!("an unknown start with its marker")
        };
        assert_eq!(forget_event, forget, "the marker names the ledger forget event");
        assert_eq!(label_at(&conn, "default", "agent", "reused-1", OLD).unwrap(), LabelAt::Unknown);
        assert_eq!(label_at(&conn, "default", "agent", "reused-1", T3).unwrap(), LabelAt::Unknown);
        let id = agent_id(&conn, "default", "reused-1").unwrap();
        assert_eq!(
            label_at(&conn, "default", "agent", "reused-1", &recorded_at).unwrap(),
            LabelAt::Held { id: id.clone() }
        );
        assert_eq!(label_at(&conn, "default", "agent", "nobody-1", T3).unwrap(), LabelAt::Unheld);

        // Written before the reuse, at an unknown time, or in a table with no
        // write time: unbound and counted. Written after the reuse: bound.
        assert_eq!(token_id(&conn, 1), None);
        assert_eq!(token_id(&conn, 2).as_deref(), Some(id.as_str()));
        assert_eq!(token_id(&conn, 3), None);
        assert_eq!(one::<Option<String>>(&conn, "SELECT agent_id FROM claims"), None);
        assert_eq!(
            counters(&conn),
            [
                ("agents".into(), "label".into(), CLASS_FORGET_REUSE_DANGLING.into(), 1),
                ("claims".into(), "agent_id".into(), CLASS_FORGET_REUSE.into(), 1),
                ("tokens".into(), "agent_id".into(), CLASS_FORGET_REUSE.into(), 2),
            ]
        );
        // The unpointable candidate (another organization's) keeps its start,
        // and org B's agent whose name was forgotten only in default is untouched.
        assert_eq!(
            one::<Option<String>>(&conn, "SELECT from_at FROM principal_names WHERE label = 'reused-b'")
                .as_deref(),
            Some(T2)
        );
        assert_eq!(
            one::<Option<String>>(
                &conn,
                "SELECT from_at FROM principal_names WHERE label = 'default-only-b'"
            )
            .as_deref(),
            Some(T2)
        );
        // No interval is appended with an unknown start again, and the markers
        // and watermarks are fixed.
        for sql in [
            "INSERT INTO principal_names (org_id, kind, id, label) VALUES ('default', 'agent', 'x', 'x')",
            "UPDATE principal_names_start_unknown SET forget_event = 'other'",
            "DELETE FROM principal_names_start_unknown",
            "INSERT INTO principal_names_start_unknown (seq, org_id, forget_event, recorded_at) VALUES (99, 'default', 'f', 't')",
            "UPDATE identity_backfill_watermarks SET max_rowid = 0",
            "DELETE FROM identity_backfill_watermarks",
            "INSERT OR REPLACE INTO identity_backfill_watermarks (table_name, max_rowid) VALUES ('tokens', 0)",
        ] {
            assert!(conn.execute(sql, []).is_err(), "{sql}");
        }
        // CTO read, should-fix A: the guards cover this part's tables only, so
        // a later backfill part can record a watermark for another table.
        conn.execute(
            "INSERT INTO identity_backfill_watermarks (table_name, max_rowid) VALUES ('other_family', 0)",
            [],
        )
        .unwrap();
    }

    /// CTO read, should-fix B: an existing but empty watermarks table (made by
    /// some other part) does not read as this part having committed.
    #[test]
    fn an_empty_watermarks_table_is_not_a_commit() {
        let mut conn = base();
        conn.execute_batch(
            "CREATE TABLE identity_backfill_watermarks (table_name TEXT PRIMARY KEY, max_rowid INTEGER NOT NULL)",
        )
        .unwrap();
        token(&conn, "default", "ghost-9", Some(T1));
        backfill(&mut conn);
        assert_eq!(
            one::<i64>(
                &conn,
                "SELECT count(*) FROM identity_backfill_watermarks WHERE table_name = 'tokens'"
            ),
            1,
            "the backfill ran and recorded its watermark"
        );
    }

    /// Open question 15, option (a): a reference written before its principal
    /// exists binds when the principal is born, in its own organization only.
    #[test]
    fn a_token_issued_before_its_agent_binds_when_the_agent_is_born() {
        let mut conn = base();
        backfill(&mut conn);
        let early = token(&conn, "default", "late-1", Some(T1));
        let other_org = token(&conn, ORG_B, "late-1", Some(T1));
        conn.execute("INSERT INTO claims (agent) VALUES ('LATE-1')", []).unwrap();
        conn.execute("INSERT INTO profiles (identity, session_key) VALUES ('late-1', 's')", []).unwrap();
        conn.execute("INSERT INTO approvals (requested_by) VALUES ('late-1')", []).unwrap();
        let id = born(&conn, "default", "late-1", T2);
        assert_eq!(token_id(&conn, early).as_deref(), Some(id.as_str()));
        assert_eq!(one::<Option<String>>(&conn, "SELECT agent_id FROM claims").as_deref(), Some(id.as_str()));
        assert_eq!(
            one::<String>(&conn, "SELECT principal_kind || ',' || principal_id FROM profiles"),
            format!("agent,{id}")
        );
        // Two-organization negative: the same label in another organization is
        // another principal's (or nobody's) and never binds.
        assert_eq!(token_id(&conn, other_org), None);
        let id_b = born(&conn, ORG_B, "late-1", T2);
        assert_ne!(id, id_b);
        assert_eq!(token_id(&conn, other_org).as_deref(), Some(id_b.as_str()));
        assert_eq!(token_id(&conn, early).as_deref(), Some(id.as_str()), "untouched by B's birth");
        // Writer-passed: never filled by propagation either.
        assert_eq!(one::<i64>(&conn, "SELECT COUNT(*) FROM approvals WHERE requested_by_id IS NOT NULL"), 0);
        // A node reference follows a node's birth the same way.
        conn.execute("INSERT INTO wakes (node, at) VALUES ('node-9', ?1)", [T1]).unwrap();
        let node = crate::principals::mint_node_id().to_string();
        conn.execute(
            "INSERT INTO nodes (node, registered_at, node_id) VALUES ('node-9', ?1, ?2)",
            (T2, &node),
        )
        .unwrap();
        assert_eq!(one::<Option<String>>(&conn, "SELECT node_id FROM wakes"), Some(node));
    }

    /// Scope 1: a row the backfill left `NULL` (at or below the watermark) never
    /// binds by propagation, even when a principal of that name is born later.
    #[test]
    fn a_pre_watermark_null_row_never_binds() {
        let mut conn = base();
        let old = token(&conn, "default", "late-2", Some(T1));
        backfill(&mut conn);
        assert_eq!(counters(&conn), [("tokens".into(), "agent_id".into(), CLASS_NO_PRINCIPAL.into(), 1)]);
        let after = token(&conn, "default", "late-2", Some(T1));
        born(&conn, "default", "late-2", T2);
        assert_eq!(token_id(&conn, old), None, "below the watermark: the backfill's, never propagation's");
        assert!(token_id(&conn, after).is_some());
    }

    /// Scope 1 when a rowid is reused (gate 4 acceptance, audit finding):
    /// `tokens.id` is an `INTEGER PRIMARY KEY` without `AUTOINCREMENT`, so
    /// after an ordinary delete of the highest-rowid row SQLite gives that
    /// rowid to the next insert. A row written after the backfill can then
    /// sit at or below the watermark, and propagation never binds it: it
    /// stays `NULL`, which fails safe (it authenticates by label as before
    /// and carries no principal). A row above the watermark still binds.
    #[test]
    fn a_rowid_reused_after_a_delete_stays_at_the_watermark_and_unbound() {
        let mut conn = base();
        let kept = token(&conn, "default", "late-3", Some(T1));
        let top = token(&conn, "default", "late-3", Some(T1));
        backfill(&mut conn);
        let watermark: i64 =
            one(&conn, "SELECT max_rowid FROM identity_backfill_watermarks WHERE table_name = 'tokens'");
        assert_eq!(watermark, top, "the watermark is the highest rowid at the backfill");
        conn.execute("DELETE FROM tokens WHERE id = ?1", [top]).unwrap();
        let reused = token(&conn, "default", "late-3", Some(T2));
        assert_eq!(reused, top, "SQLite reissued the deleted highest rowid");
        let above = token(&conn, "default", "late-3", Some(T2));
        assert!(above > watermark);
        let id = born(&conn, "default", "late-3", T3);
        assert_eq!(
            token_id(&conn, reused),
            None,
            "written after the backfill, at the watermark: never propagated"
        );
        assert_eq!(token_id(&conn, kept), None, "below the watermark: the backfill's");
        assert_eq!(
            token_id(&conn, above).as_deref(),
            Some(id.as_str()),
            "above the watermark: bound at birth"
        );
    }

    /// Scope 2: after a forget and a reuse following the backfill, a row the old
    /// holder's era left `NULL` does not bind to the new holder.
    #[test]
    fn a_forget_and_reuse_after_the_backfill_does_not_bind_the_old_row() {
        let mut conn = base();
        backfill(&mut conn);
        let first = born(&conn, "default", "agent-r", T1);
        // Written while the first holder held the name, but left NULL (as a
        // legacy writer would): must not move to the next holder.
        conn.execute(
            "INSERT INTO tokens (agent_label, issued_at, agent_id) VALUES ('agent-r', ?1, NULL)",
            [T2],
        )
        .unwrap();
        let during = conn.last_insert_rowid();
        conn.execute("UPDATE tokens SET agent_id = NULL WHERE id = ?1", [during]).unwrap();
        let claim_during = {
            conn.execute("INSERT INTO claims (agent) VALUES ('agent-r')", []).unwrap();
            conn.last_insert_rowid()
        };
        conn.execute("UPDATE claims SET agent_id = NULL WHERE id = ?1", [claim_during]).unwrap();
        // The first holder is forgotten; a token is issued in the gap.
        conn.execute("DELETE FROM agents WHERE label = 'agent-r'", []).unwrap();
        let gap = token(&conn, "default", "agent-r", Some(&ua_core::time::now()));
        let second = born(&conn, "default", "agent-r", "2100-01-01T00:00:00+00:00");
        assert_ne!(first, second);
        assert_eq!(token_id(&conn, during), None, "written while the old holder held it");
        assert_eq!(
            token_id(&conn, gap),
            None,
            "written after the old holder's era began: ambiguous, not bound"
        );
        assert_eq!(
            one::<Option<String>>(&conn, &format!("SELECT agent_id FROM claims WHERE id = {claim_during}")),
            None,
            "no write time: any closed interval of the label skips the row"
        );
        // A token issued after the new holder exists is bound by the fill.
        let fresh = token(&conn, "default", "agent-r", Some("2100-01-02T00:00:00+00:00"));
        assert_eq!(token_id(&conn, fresh).as_deref(), Some(second.as_str()));
    }

    /// Scope 2 is per organization: another organization's closed interval for
    /// the same label never stops this organization's row from binding, with
    /// or without a write time (review S3: a mutant dropping the organization
    /// from the closed-interval check survived).
    #[test]
    fn another_organizations_closed_interval_does_not_block_propagation() {
        let mut conn = base();
        backfill(&mut conn);
        born(&conn, ORG_B, "shared-x", T1);
        conn.execute("DELETE FROM agents WHERE org_id = ?1 AND label = 'shared-x'", [ORG_B]).unwrap();
        let t = token(&conn, "default", "shared-x", Some(T2));
        conn.execute("INSERT INTO claims (agent) VALUES ('shared-x')", []).unwrap();
        let c = conn.last_insert_rowid();
        assert_eq!(token_id(&conn, t), None, "no holder in default yet");
        let id = born(&conn, "default", "shared-x", "2100-01-01T00:00:00+00:00");
        assert_eq!(token_id(&conn, t).as_deref(), Some(id.as_str()), "org-b's history is not default's");
        assert_eq!(
            one::<Option<String>>(&conn, &format!("SELECT agent_id FROM claims WHERE id = {c}")).as_deref(),
            Some(id.as_str()),
            "no write time: only this organization's closed intervals skip the row"
        );
    }

    /// A rename opens an interval but gives no principal its id: no propagation.
    #[test]
    fn a_rename_does_not_propagate() {
        let mut conn = base();
        backfill(&mut conn);
        let id = born(&conn, "default", "name-a", T1);
        let t = token(&conn, "default", "name-b", Some(T2));
        conn.execute("UPDATE agents SET label = 'name-b' WHERE agent_id = ?1", [&id]).unwrap();
        assert_eq!(token_id(&conn, t), None);
    }

    /// A standalone procedure's re-run after its commit (a crash before the part
    /// was recorded) changes nothing.
    #[test]
    fn a_rerun_after_the_commit_changes_nothing() {
        let mut conn = base();
        conn.execute("INSERT INTO agents (label, created_at) VALUES ('alpha-1', ?1)", [OLD]).unwrap();
        token(&conn, "default", "ghost-1", Some(T1));
        backfill(&mut conn);
        let snapshot = |c: &Connection| -> String {
            one(
                c,
                "SELECT (SELECT group_concat(agent_id) FROM agents) || '|' || \
                        (SELECT group_concat(seq || label || COALESCE(from_at, '-')) FROM principal_names) || '|' || \
                        (SELECT group_concat(table_name || count) FROM identity_backfill_unresolved) || '|' || \
                        (SELECT group_concat(table_name || max_rowid) FROM identity_backfill_watermarks)",
            )
        };
        let before = snapshot(&conn);
        let sql = (PART.run)(&conn, PART.args).unwrap();
        assert!(sql.contains("changed nothing"), "{sql}");
        assert_eq!(snapshot(&conn), before);
    }

    /// #2877 nit 2: a propagation trigger dropped by hand after the commit
    /// leaves the watermarks recorded and one trigger missing, which is what
    /// another part's watermark looks like too. A re-run is refused and its
    /// message names both causes, not only the other part.
    #[test]
    fn a_rerun_after_a_propagation_trigger_was_dropped_is_refused_naming_both_causes() {
        let mut conn = base();
        backfill(&mut conn);
        conn.execute_batch("DROP TRIGGER tokens_agent_id_propagate").unwrap();
        let err = (PART.run)(&conn, PART.args).unwrap_err().to_string();
        assert!(err.contains("tokens.agent_id"), "{err}");
        assert!(err.contains("dropped by hand"), "{err}");
        assert!(err.contains("another backfill part recorded that watermark"), "{err}");
        assert!(!crate::org::trigger_exists(&conn, "tokens_agent_id_propagate").unwrap());
    }

    /// A second table family, converted after the first backfill: its I5-like
    /// part and its own backfill part (#2876).
    const NOTES_REFS: &[&str] = &["notes.author>author_id@agent"];
    const NOTES_REF_PART: Procedure = ref_part("test.refs.notes", NOTES_REFS);
    const NOTES_BACKFILL: &[&str] = &["notes.author>author_id@agent~at"];
    const NOTES_PART: Procedure = backfill_part("test.backfill.notes", NOTES_BACKFILL, false);

    fn note(conn: &Connection, author: &str, at: &str) -> i64 {
        conn.execute("INSERT INTO notes (author, at) VALUES (?1, ?2)", [author, at]).unwrap();
        conn.last_insert_rowid()
    }

    fn note_id(conn: &Connection, rowid: i64) -> Option<String> {
        one(conn, &format!("SELECT author_id FROM notes WHERE id = {rowid}"))
    }

    /// The second family's table and its reference part.
    fn notes_family(conn: &mut Connection) {
        conn.execute_batch(
            "CREATE TABLE notes (id INTEGER PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default',
                                 author TEXT, at TEXT);
             CREATE TRIGGER notes_org_immutable BEFORE UPDATE OF org_id ON notes
             WHEN NEW.org_id IS NOT OLD.org_id BEGIN SELECT RAISE(ABORT, 'org_id cannot change'); END;",
        )
        .unwrap();
        crate::schema::apply(conn, &[NOTES_REF_PART]).unwrap();
    }

    /// The DDL a store recorded for procedure `name`.
    fn recorded_ddl(conn: &Connection, name: &str) -> String {
        conn.query_row("SELECT generated_sql FROM schema_procedures WHERE name = ?1", [name], |r| r.get(0))
            .unwrap()
    }

    /// #2877 nit 1 (CTO read of #205): which part creates the shared objects
    /// is keyed on `released`, not on which part runs first. Registered in a
    /// non-default order (the later family ahead of the released part), the
    /// later part is refused before it writes anything, so it cannot take the
    /// shared guards or the unsuffixed watermark guard names; the released
    /// part then records exactly the DDL it records in the default order. A
    /// second part marked released finds the shared objects and is refused.
    #[test]
    fn the_released_part_keeps_its_ddl_whatever_order_the_families_are_registered_in() {
        let mut default_order = base();
        notes_family(&mut default_order);
        crate::schema::apply(&mut default_order, &[PART, NOTES_PART]).unwrap();
        let expected = recorded_ddl(&default_order, PART.name);
        assert!(expected.contains("CREATE TRIGGER identity_backfill_watermarks_fixed BEFORE"), "{expected}");
        assert!(expected.contains("CREATE TRIGGER principal_names_start_known"), "{expected}");

        let mut reordered = base();
        notes_family(&mut reordered);
        let err = crate::schema::apply(&mut reordered, &[NOTES_PART, PART]).unwrap_err().to_string();
        assert!(err.contains(&format!("applies after {BACKFILL_PART_NAME}")), "{err}");
        for trigger in MARKER_TENANT.iter().chain(&GUARDS).chain(&WATERMARK_GUARDS) {
            assert!(!crate::org::trigger_exists(&reordered, trigger).unwrap(), "{trigger}");
        }
        assert!(!principal_refs::table_exists(&reordered, "identity_backfill_watermarks").unwrap());
        assert_eq!(note_id(&reordered, note(&reordered, "nobody-1", T1)), None);

        // Registered in the default order, the same store records the
        // released part's DDL byte for byte.
        crate::schema::apply(&mut reordered, &[PART]).unwrap();
        assert_eq!(recorded_ddl(&reordered, PART.name), expected);

        // Another part marked released finds the shared objects and is refused.
        let again = backfill_part("test.backfill.again", NOTES_BACKFILL, true);
        let err = (again.run)(&reordered, again.args).unwrap_err().to_string();
        assert!(err.contains("shares already exist"), "{err}");

        crate::schema::apply(&mut reordered, &[NOTES_PART]).unwrap();
        assert_eq!(recorded_ddl(&reordered, NOTES_PART.name), recorded_ddl(&default_order, NOTES_PART.name));
    }

    /// #2876 (CTO read of #205): a second backfill part, for another table
    /// family, applies after the first. Its watermarks and propagation are its
    /// own, the objects both share are not created twice, a crash-rerun of
    /// either part changes nothing, each part's watermark guard still refuses
    /// every write to its own rows, and a part that names a table another part
    /// already recorded is refused instead of read as committed.
    #[test]
    fn a_second_backfill_family_applies_beside_the_first() {
        let mut conn = base();
        // A pointable and an unpointable (dangling) forget-and-reuse candidate:
        // the first part records the marker and the dangling count, which a
        // second part must neither append to nor record again.
        forgotten(&conn, "default", T1, "reused-1");
        forgotten(&conn, ORG_B, T1, "reused-b");
        conn.execute_batch(&format!(
            "INSERT INTO agents (label, created_at) VALUES ('alpha-1', '{OLD}'), ('reused-1', '{T2}');
             INSERT INTO agents (label, org_id, created_at) VALUES ('reused-b', '{ORG_B}', '{T2}');"
        ))
        .unwrap();
        token(&conn, "default", "alpha-1", Some(T1));
        backfill(&mut conn);
        let alpha = agent_id(&conn, "default", "alpha-1").unwrap();
        let dangling =
            ("agents".to_string(), "label".to_string(), CLASS_FORGET_REUSE_DANGLING.to_string(), 1);
        assert!(counters(&conn).contains(&dangling), "{:?}", counters(&conn));

        // The second family: its table, rows written before its backfill, and
        // its reference part.
        notes_family(&mut conn);
        let by_alpha = note(&conn, "alpha-1", T1);
        conn.execute("UPDATE notes SET author_id = NULL WHERE id = ?1", [by_alpha]).unwrap();
        let early = note(&conn, "late-n", T1);

        // A part over one table the first part recorded and one it did not is
        // refused by name, and changes nothing.
        const OVERLAP: &[&str] = &["claims.agent>agent_id@agent", "notes.author>author_id@agent~at"];
        let err = crate::schema::apply(&mut conn, &[backfill_part("test.backfill.overlap", OVERLAP, false)])
            .unwrap_err()
            .to_string();
        assert!(err.contains("each referencing table belongs to one backfill part"), "{err}");
        assert!(err.contains("claims") && err.contains("notes"), "{err}");
        assert_eq!(
            one::<i64>(&conn, "SELECT COUNT(*) FROM identity_backfill_watermarks WHERE table_name = 'notes'"),
            0
        );
        assert_eq!(note_id(&conn, by_alpha), None);

        // The second part applies: steps 2 to 5 all pass beside the first.
        assert_eq!(crate::schema::apply(&mut conn, &[NOTES_PART]).unwrap(), [NOTES_PART.name]);
        assert_eq!(note_id(&conn, by_alpha).as_deref(), Some(alpha.as_str()), "its backfill filled the row");
        assert_eq!(note_id(&conn, early), None);
        let all = counters(&conn);
        assert!(all.contains(&("notes".into(), "author_id".into(), CLASS_NO_PRINCIPAL.into(), 1)), "{all:?}");
        assert_eq!(all.iter().filter(|c| c.2 == CLASS_FORGET_REUSE_DANGLING).count(), 1, "{all:?}");
        assert!(all.contains(&dangling), "the first part's snapshot stays: {all:?}");
        assert_eq!(
            one::<i64>(&conn, "SELECT COUNT(*) FROM principal_names_start_unknown"),
            1,
            "no second marker"
        );
        for trigger in WATERMARK_GUARDS
            .iter()
            .map(|t| t.to_string())
            .chain(WATERMARK_GUARDS.iter().map(|t| format!("{t}_notes")))
            .chain(GUARDS.iter().map(|t| t.to_string()))
            .chain(["tokens_agent_id_propagate".into(), "notes_author_id_propagate".into()])
        {
            assert!(crate::org::trigger_exists(&conn, &trigger).unwrap(), "{trigger}");
        }
        assert!(!crate::org::trigger_exists(&conn, "identity_backfill_watermarks_fixed_tokens").unwrap());

        // Both families propagate on a birth, each above its own watermark.
        let tok = token(&conn, "default", "late-n", Some(T2));
        let after = note(&conn, "late-n", T2);
        conn.execute("UPDATE notes SET author_id = NULL WHERE id = ?1", [after]).unwrap();
        let id = born(&conn, "default", "late-n", T3);
        assert_eq!(token_id(&conn, tok).as_deref(), Some(id.as_str()));
        assert_eq!(note_id(&conn, after).as_deref(), Some(id.as_str()));
        assert_eq!(note_id(&conn, early), None, "below the second part's watermark: never propagated");

        // Each part's watermark guard refuses every write to its own row; a
        // table neither part lists is still admitted.
        for t in ["tokens", "notes"] {
            for sql in [
                format!("UPDATE identity_backfill_watermarks SET max_rowid = 0 WHERE table_name = '{t}'"),
                format!(
                    "UPDATE identity_backfill_watermarks SET table_name = 'moved' WHERE table_name = '{t}'"
                ),
                format!("DELETE FROM identity_backfill_watermarks WHERE table_name = '{t}'"),
                format!(
                    "INSERT OR REPLACE INTO identity_backfill_watermarks (table_name, max_rowid) VALUES ('{t}', 0)"
                ),
            ] {
                let err = conn.execute(&sql, []).unwrap_err().to_string();
                assert!(err.contains("recorded once and never changed"), "{sql}: {err}");
            }
        }
        conn.execute(
            "INSERT INTO identity_backfill_watermarks (table_name, max_rowid) VALUES ('third', 0)",
            [],
        )
        .unwrap();
        conn.execute("DELETE FROM identity_backfill_watermarks WHERE table_name = 'third'", []).unwrap();

        // A crash-rerun of either part (committed, not recorded) is a no-op.
        let snapshot = |c: &Connection| -> String {
            one(
                c,
                "SELECT (SELECT group_concat(agent_id) FROM agents) || '|' || \
                        (SELECT group_concat(seq || label || COALESCE(from_at, '-')) FROM principal_names) || '|' || \
                        (SELECT group_concat(table_name || column_name || class || count) FROM identity_backfill_unresolved) || '|' || \
                        (SELECT group_concat(table_name || max_rowid) FROM identity_backfill_watermarks) || '|' || \
                        (SELECT group_concat(COALESCE(author_id, '-')) FROM notes) || '|' || \
                        (SELECT group_concat(name) FROM sqlite_master WHERE type = 'trigger')",
            )
        };
        let before = snapshot(&conn);
        for part in [PART, NOTES_PART] {
            let sql = (part.run)(&conn, part.args).unwrap();
            assert!(sql.contains("changed nothing"), "{}: {sql}", part.name);
            assert_eq!(snapshot(&conn), before, "{}", part.name);
        }
    }

    #[test]
    fn the_part_needs_the_reference_parts_first() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE agents (label TEXT PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default', created_at TEXT NOT NULL);
             CREATE TABLE nodes (node TEXT PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default', registered_at TEXT NOT NULL);
             CREATE TABLE tokens (id INTEGER PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default', agent_label TEXT NOT NULL, issued_at TEXT);",
        )
        .unwrap();
        crate::schema::apply(
            &mut conn,
            &[
                crate::Part::from(crate::ledger::SCHEMA),
                crate::Part::from(crate::ledger::META_SCHEMA),
                crate::Part::from(crate::org::STORE_PART),
                crate::Part::from(crate::principals::STORE_PART),
                crate::Part::from(crate::principals::PRINCIPALS_PART),
            ],
        )
        .unwrap();
        const ONE: &[&str] = &["tokens.agent_label>agent_id@agent~issued_at"];
        let err =
            crate::schema::apply(&mut conn, &[backfill_part("test.one", ONE, true)]).unwrap_err().to_string();
        assert!(err.contains("apply the reference-id parts (I5) first"), "{err}");
        assert!(!principal_refs::table_exists(&conn, "identity_backfill_watermarks").unwrap());
    }
}
