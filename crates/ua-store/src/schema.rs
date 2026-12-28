//! Named schema parts.
//!
//! A part is one idempotent unit of schema, applied once and recorded by name
//! in `schema_parts` with a checksum. A part never changes once released: a
//! changed part is a start-up error, and an altered table gets a new part with
//! a new name. There are two kinds:
//!
//! | Kind | Body | Checksum covers |
//! |---|---|---|
//! | [`SchemaPart`] (static) | a `&'static str` of SQL | that SQL |
//! | [`Procedure`] | a Rust function, an explicit `version` and static `args` | the part name, `version` and `args` |
//!
//! A procedure exists for schema whose SQL depends on the database it runs on
//! (a column that may already be there, a timestamp bound at run time). It is
//! checked by name, `version` and `args` only, never by the SQL it produces.
//! That SQL is stored in `schema_procedures` for audit and is never
//! regenerated or compared on later starts. Re-running a recorded procedure
//! with a different `version` or different `args` under the same name is
//! refused like a changed static part, so a procedure that changes ships under
//! a new name.
//!
//! A procedure flagged `standalone` runs alone, outside the shared
//! transaction: the pending parts before it are committed first, it runs with
//! no transaction open (so it can, for example, turn `PRAGMA foreign_keys`
//! off), and the parts after it resume in a new transaction. Because its work
//! and its record commit separately, it is recorded as **started** first: the
//! part's row with a checksum of `started:<checksum>`. An older build refuses
//! a database by the name alone (the unknown-part fence), so it never opens
//! one whose procedure committed and whose record did not; this build still
//! counts the part as not applied and runs it again.
//!
//! A part can be **retired** ([`Part::retired_with`]): the feature it served
//! is gone, so a new database never gets it, but a database that already
//! records its base part keeps it, still takes the retired parts that extend
//! it, and has it checked against the same released checksum. A retired part
//! stays registered in its original position: its name must stay known (the
//! unknown-part fence) and the schema check replays it.

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};
use sha2::{Digest, Sha256};

/// A static part: one fixed SQL batch. `name` must never change once
/// released; to alter a table, add a new part with a new name.
#[derive(Debug, Clone, Copy)]
pub struct SchemaPart {
    pub name: &'static str,
    pub sql: &'static str,
}

/// The body of a procedure part. It receives the procedure's `args` and
/// returns the SQL it ran, for the audit record.
pub type ProcedureFn = fn(&Connection, &'static [&'static str]) -> anyhow::Result<String>;

/// A procedure part. See the module documentation.
///
/// **Contract for `standalone` procedures: they must be safe to re-run.** A
/// standalone procedure commits its own work, and [`apply`] records the part
/// afterwards in a separate short transaction. If the process dies between
/// the two, the part is recorded as started only (see the module
/// documentation) and the procedure runs again on the next start, against the
/// database it already changed. It must then either finish without changing
/// anything further or fail without corrupting the database. **It must also
/// commit once**, so that one that fails has changed nothing: [`apply`] then
/// takes the started record back, and an older build can open the database.
#[derive(Debug, Clone, Copy)]
pub struct Procedure {
    pub name: &'static str,
    /// Bumped whenever `run` or `args` would behave differently. A recorded
    /// procedure whose version differs is refused; ship a new name instead.
    pub version: u32,
    /// Run alone, outside the shared transaction. Such a procedure must be
    /// safe to re-run (see above).
    pub standalone: bool,
    pub run: ProcedureFn,
    /// Static arguments passed to `run` (for example the tables a
    /// tenant part covers).
    pub args: &'static [&'static str],
}

/// What a part runs.
#[derive(Debug, Clone, Copy)]
pub enum PartKind {
    Static { sql: &'static str },
    Procedure(Procedure),
}

/// Any schema part, as [`apply`] and the backup compatibility check take it.
/// A [`SchemaPart`] or a [`Procedure`] converts into it.
#[derive(Debug, Clone, Copy)]
pub struct Part {
    pub name: &'static str,
    pub kind: PartKind,
    /// `Some(base)`: a retired part, applied only to a database that already
    /// records the part `base` (see [`Part::retired_with`]).
    pub only_with: Option<&'static str>,
}

impl From<SchemaPart> for Part {
    fn from(p: SchemaPart) -> Self {
        Part { name: p.name, kind: PartKind::Static { sql: p.sql }, only_with: None }
    }
}

impl From<Procedure> for Part {
    fn from(p: Procedure) -> Self {
        Part { name: p.name, kind: PartKind::Procedure(p), only_with: None }
    }
}

impl Procedure {
    /// `args` as a JSON array: the unambiguous form the checksum covers and
    /// `schema_procedures` records.
    fn args_json(&self) -> String {
        serde_json::to_string(self.args).unwrap_or_default()
    }
}

impl SchemaPart {
    /// The checksum recorded in `schema_parts`.
    pub fn checksum(&self) -> String {
        Part::from(*self).checksum()
    }
}

impl Part {
    /// This part, retired: [`apply`] runs it only on a database that already
    /// records `base`. A retired base part names itself, so it is never
    /// applied anew; a part that extends it names the base, so a database
    /// from before the extension still upgrades. The checksum is unchanged.
    pub fn retired_with(self, base: &'static str) -> Part {
        Part { only_with: Some(base), ..self }
    }

    /// This part as the builds that released it applied it: to every
    /// database. For replaying a recorded schema (the schema check) and for
    /// tests that build a database an earlier build made.
    pub fn as_released(self) -> Part {
        Part { only_with: None, ..self }
    }

    /// The checksum recorded in `schema_parts`: the SHA-256 of the SQL for a
    /// static part; for a procedure, of its name, `version` and `args`, so a
    /// procedure whose argument list changed (a table added to a tenant part)
    /// is refused like a changed static part instead of being skipped.
    pub fn checksum(&self) -> String {
        match self.kind {
            PartKind::Static { sql } => hex::encode(Sha256::digest(sql.as_bytes())),
            PartKind::Procedure(p) => hex::encode(Sha256::digest(
                format!("procedure\0{}\0{}\0{}", p.name, p.version, p.args_json()).as_bytes(),
            )),
        }
    }

    fn is_standalone(&self) -> bool {
        matches!(self.kind, PartKind::Procedure(Procedure { standalone: true, .. }))
    }
}

/// Convert a slice of any part type into [`Part`]s.
pub fn parts<P: Into<Part> + Copy>(ps: &[P]) -> Vec<Part> {
    ps.iter().map(|p| (*p).into()).collect()
}

const TRACKING: &str = "CREATE TABLE IF NOT EXISTS schema_parts (
    name TEXT PRIMARY KEY,
    checksum TEXT NOT NULL,
    applied_at TEXT NOT NULL
)";

/// The audit record of applied procedures. Created with the first procedure
/// that runs, so a database that never ran one keeps exactly the objects it
/// had (and an older backup still matches the reference schema).
const PROCEDURE_TRACKING: &str = "CREATE TABLE IF NOT EXISTS schema_procedures (
    name TEXT PRIMARY KEY,
    version INTEGER NOT NULL,
    args TEXT NOT NULL,
    generated_sql TEXT NOT NULL,
    applied_at TEXT NOT NULL
)";

/// Import progress, per source and table (optional; applied by `ua import`).
pub const IMPORT_SCHEMA: SchemaPart = SchemaPart {
    name: "import.v1",
    sql: "
CREATE TABLE IF NOT EXISTS import_runs (
    source_hash TEXT NOT NULL,
    table_name TEXT NOT NULL,
    copied INTEGER NOT NULL DEFAULT 0,
    skipped INTEGER NOT NULL DEFAULT 0,
    last_key INTEGER NOT NULL DEFAULT 0,
    started_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (source_hash, table_name)
);
",
};

/// The parts recorded in `schema_parts` whose names are not in `known`,
/// sorted. A database without the tracking table (a new file) has none.
pub fn unknown_parts(conn: &Connection, known: &[&str]) -> anyhow::Result<Vec<String>> {
    let has: bool = conn
        .query_row("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_parts'", [], |_| {
            Ok(true)
        })
        .optional()?
        .unwrap_or(false);
    if !has {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare("SELECT name FROM schema_parts ORDER BY name")?;
    let names = stmt.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
    Ok(names.into_iter().filter(|n| !known.contains(&n.as_str())).collect())
}

/// The names of the `parts` that `schema_parts` does not record yet, in
/// order: what an open would apply. A retired part whose base the database
/// does not record is left out, since an open never applies it. A database
/// without the tracking table records none.
pub fn unrecorded_parts<P: Into<Part> + Copy>(conn: &Connection, parts: &[P]) -> anyhow::Result<Vec<String>> {
    let has: bool = conn
        .query_row("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_parts'", [], |_| {
            Ok(true)
        })
        .optional()?
        .unwrap_or(false);
    let mut out = Vec::new();
    for part in self::parts(parts) {
        let applies = match part.only_with {
            Some(base) => has && recorded(conn, base)?,
            None => true,
        };
        if applies && !(has && recorded(conn, part.name)?) {
            out.push(part.name.to_string());
        }
    }
    Ok(out)
}

/// Whether `schema_parts` records `name` as applied; a part that only started
/// is not. The tracking table must exist.
pub(crate) fn recorded(conn: &Connection, name: &str) -> anyhow::Result<bool> {
    let checksum: Option<String> = conn
        .query_row("SELECT checksum FROM schema_parts WHERE name = ?1", [name], |r| r.get(0))
        .optional()?;
    Ok(checksum.is_some_and(|c| !is_started(&c)))
}

/// What the checksum of a standalone part's row starts with while the part is
/// started and not yet applied.
const STARTED: &str = "started:";

/// Whether a `schema_parts` checksum marks a part that started and was not
/// recorded as applied.
pub(crate) fn is_started(checksum: &str) -> bool {
    checksum.starts_with(STARTED)
}

fn started_checksum(part: &Part) -> String {
    format!("{STARTED}{}", part.checksum())
}

/// Record a standalone part as started, before it runs. `false` when it
/// already was: an earlier run may have committed its work.
fn start(conn: &mut Connection, part: &Part) -> anyhow::Result<bool> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let placed = tx.execute(
        "INSERT INTO schema_parts (name, checksum, applied_at) VALUES (?1, ?2, ?3) ON CONFLICT(name) DO NOTHING",
        (part.name, started_checksum(part), ua_core::time::now()),
    )?;
    tx.commit()?;
    Ok(placed > 0)
}

/// SQLite's schema cookie: a committed change to any table, index, trigger or
/// view moves it.
fn schema_cookie(conn: &Connection) -> anyhow::Result<i64> {
    Ok(conn.query_row("PRAGMA schema_version", [], |r| r.get(0))?)
}

/// The refusal when a database records parts this build does not know
/// (`docs/operations.md`, "Older builds and a newer database"). A caller can
/// tell it from other open errors with `downcast_ref`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewerSchema {
    /// The database, as the caller named it.
    pub db: String,
    /// The recorded parts this build does not know, sorted.
    pub unknown: Vec<String>,
}

impl std::fmt::Display for NewerSchema {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the database {} was written by a newer build: it records schema parts this build does not know \
             ([{}]). This build refuses to open it for serving or writing, because it would ignore what those \
             parts changed (for the inbound-delivery table: it would accept again deliveries the newer build \
             already handled). Run the newer build (or a later one), or restore a backup taken before the upgrade \
             with `ua restore`. `ua doctor` and `ua backup` still run. To open it anyway for recovery (not to \
             serve: `ua serve` refuses it even then), set UA_ALLOW_NEWER_SCHEMA=1 or pass --allow-newer-schema \
             (docs/operations.md)",
            self.db,
            self.unknown.join(", ")
        )
    }
}

impl std::error::Error for NewerSchema {}

/// Whether `part` still has to run: `false` when it is recorded with the same
/// checksum or is retired and its base is not recorded, an error when it is
/// recorded with a different checksum.
fn pending(conn: &Connection, part: &Part) -> anyhow::Result<bool> {
    let existing: Option<String> = conn
        .query_row("SELECT checksum FROM schema_parts WHERE name = ?1", [part.name], |r| r.get(0))
        .optional()?;
    match existing {
        None => match part.only_with {
            Some(base) => recorded(conn, base),
            None => Ok(true),
        },
        Some(prev) if prev == part.checksum() => Ok(false),
        Some(prev) if prev == started_checksum(part) => Ok(true),
        Some(prev) if is_started(&prev) => anyhow::bail!(
            "schema part {} was started by another build, which has a different version of it, and was not \
             finished; start that build (or a later one) to finish the upgrade, or restore a backup taken before it",
            part.name
        ),
        Some(_) => match part.kind {
            PartKind::Static { .. } => anyhow::bail!(
                "schema part {} changed after it was applied; released parts are immutable, add a new part instead",
                part.name
            ),
            PartKind::Procedure(p) => {
                let recorded = recorded_procedure(conn, p.name)?
                    .map(|(v, a)| format!("version {v}, args {a}"))
                    .unwrap_or_else(|| "unknown".into());
                anyhow::bail!(
                    "schema part {} changed after it was applied (recorded procedure {recorded}; this build has \
                     version {}, args {}); released parts are immutable, ship the changed procedure under a new \
                     name",
                    part.name,
                    p.version,
                    p.args_json()
                )
            }
        },
    }
}

/// The recorded `(version, args)` of a procedure part.
fn recorded_procedure(conn: &Connection, name: &str) -> anyhow::Result<Option<(i64, String)>> {
    let has: bool = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_procedures'",
            [],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    if !has {
        return Ok(None);
    }
    Ok(conn
        .query_row("SELECT version, args FROM schema_procedures WHERE name = ?1", [name], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?)
}

/// Run one part's body and record it, on a connection that is either inside
/// the shared transaction or (for a standalone part) inside the short
/// transaction that only records it.
fn record(conn: &Connection, part: &Part, generated_sql: Option<&str>) -> anyhow::Result<()> {
    let now = ua_core::time::now();
    // Only a part's own started row is replaced; any other row is an error, as
    // before parts were recorded as started.
    let written = conn.execute(
        "INSERT INTO schema_parts (name, checksum, applied_at) VALUES (?1, ?2, ?3) \
         ON CONFLICT(name) DO UPDATE SET checksum = excluded.checksum, applied_at = excluded.applied_at \
         WHERE schema_parts.checksum = ?4",
        (part.name, part.checksum(), &now, started_checksum(part)),
    )?;
    anyhow::ensure!(written == 1, "schema part {} is already recorded", part.name);
    if let (PartKind::Procedure(p), Some(sql)) = (part.kind, generated_sql) {
        conn.execute_batch(PROCEDURE_TRACKING)?;
        conn.execute(
            "INSERT INTO schema_procedures (name, version, args, generated_sql, applied_at) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            (p.name, p.version, p.args_json(), sql, &now),
        )?;
    }
    Ok(())
}

fn run_in(tx: &Transaction<'_>, part: &Part) -> anyhow::Result<()> {
    let generated = match part.kind {
        PartKind::Static { sql } => {
            tx.execute_batch(sql).map_err(|e| anyhow::anyhow!("schema part {}: {e}", part.name))?;
            None
        }
        PartKind::Procedure(p) => {
            Some((p.run)(tx, p.args).map_err(|e| anyhow::anyhow!("schema part {}: {e:#}", part.name))?)
        }
    };
    record(tx, part, generated.as_deref())
}

/// Apply every part not yet recorded, in order. Ordinary parts share one
/// `BEGIN IMMEDIATE` transaction; a `standalone` procedure splits it (see the
/// module documentation). Returns the names applied.
pub fn apply<P: Into<Part> + Copy>(conn: &mut Connection, parts: &[P]) -> anyhow::Result<Vec<&'static str>> {
    apply_checked(conn, parts, &mut |_| Ok(()))
}

/// [`apply`], running `check` first inside the first `BEGIN IMMEDIATE`
/// transaction, the one that creates the tracking table and applies the
/// first parts. No other connection can record a part between the check and
/// the apply; when `check` fails, nothing is written.
pub fn apply_checked<P: Into<Part> + Copy>(
    conn: &mut Connection,
    parts: &[P],
    check: &mut dyn FnMut(&Connection) -> anyhow::Result<()>,
) -> anyhow::Result<Vec<&'static str>> {
    let parts = self::parts(parts);
    let mut applied = Vec::new();
    let mut rest = parts.as_slice();
    let mut first = true;
    while first || !rest.is_empty() {
        let split = rest.iter().position(Part::is_standalone).unwrap_or(rest.len());
        let (shared, tail) = rest.split_at(split);
        if first || !shared.is_empty() {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if first {
                check(&tx)?;
                tx.execute_batch(TRACKING)?;
                first = false;
            }
            for part in shared {
                if pending(&tx, part)? {
                    run_in(&tx, part)?;
                    applied.push(part.name);
                }
            }
            tx.commit()?;
        }
        let Some((alone, after)) = tail.split_first() else { break };
        if pending(conn, alone)? {
            let PartKind::Procedure(p) = alone.kind else { unreachable!("only procedures are standalone") };
            let placed = start(conn, alone)?;
            let cookie = schema_cookie(conn)?;
            let generated = match (p.run)(conn, p.args) {
                Ok(sql) => sql,
                Err(e) => {
                    // It failed and changed nothing: this database is still the
                    // older build's. Not when an earlier run had started it, or
                    // when the schema moved, since then it may not be.
                    if placed && conn.is_autocommit() && schema_cookie(conn)? == cookie {
                        conn.execute(
                            "DELETE FROM schema_parts WHERE name = ?1 AND checksum = ?2",
                            (alone.name, started_checksum(alone)),
                        )?;
                    }
                    anyhow::bail!("schema part {}: {e:#}", alone.name);
                }
            };
            if !conn.is_autocommit() {
                anyhow::bail!("schema part {}: a standalone procedure left a transaction open", alone.name);
            }
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if pending(&tx, alone)? {
                record(&tx, alone, Some(&generated))?;
                applied.push(alone.name);
            }
            tx.commit()?;
        }
        rest = after;
    }
    Ok(applied)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_parts_are_the_recorded_names_outside_the_known_list() {
        let mut conn = Connection::open_in_memory().unwrap();
        assert!(unknown_parts(&conn, &[]).unwrap().is_empty(), "no tracking table yet");
        let a = SchemaPart { name: "a.v1", sql: "CREATE TABLE a (id INTEGER);" };
        let b = SchemaPart { name: "b.v1", sql: "CREATE TABLE b (id INTEGER);" };
        apply(&mut conn, &[a, b]).unwrap();
        assert!(unknown_parts(&conn, &["a.v1", "b.v1"]).unwrap().is_empty());
        assert!(unknown_parts(&conn, &["a.v1", "b.v1", "c.v1"]).unwrap().is_empty(), "known, not applied");
        assert_eq!(unknown_parts(&conn, &["a.v1"]).unwrap(), ["b.v1"]);
        assert_eq!(unknown_parts(&conn, &[]).unwrap(), ["a.v1", "b.v1"]);
    }

    #[test]
    fn the_check_runs_inside_the_migration_transaction_and_a_refusal_writes_nothing() {
        let (dir, mut conn) = file_db();
        let path = dir.path().join("t.db");
        let mut saw_lock = false;
        let err = apply_checked(&mut conn, &[BEFORE], &mut |_| {
            // Another connection cannot start a write while the check runs.
            let other = Connection::open(&path)?;
            other.busy_timeout(std::time::Duration::ZERO)?;
            saw_lock = other.execute_batch("BEGIN IMMEDIATE; COMMIT;").is_err();
            anyhow::bail!("refused on purpose")
        })
        .unwrap_err();
        assert!(err.to_string().contains("refused on purpose"));
        assert!(saw_lock, "the check ran under the write lock");
        let tables: i64 = conn
            .query_row("SELECT count(*) FROM sqlite_master WHERE type = 'table'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(tables, 0, "not even the tracking table was created");
    }

    #[test]
    fn a_retired_part_is_applied_only_where_its_base_is_recorded() {
        let base = Part::from(SchemaPart { name: "old.v1", sql: "CREATE TABLE old (id INTEGER);" });
        let ext = Part::from(SchemaPart { name: "old.v2", sql: "ALTER TABLE old ADD COLUMN x TEXT;" });
        let live = Part::from(SchemaPart { name: "live.v1", sql: "CREATE TABLE live (id INTEGER);" });
        let now = [base.retired_with("old.v1"), ext.retired_with("old.v1"), live];
        assert_eq!(now[0].checksum(), base.checksum(), "retiring a part keeps its checksum");

        // A new database gets neither, and never has them pending.
        let mut conn = Connection::open_in_memory().unwrap();
        assert_eq!(unrecorded_parts(&conn, &now).unwrap(), ["live.v1"]);
        assert_eq!(apply(&mut conn, &now).unwrap(), ["live.v1"]);
        assert!(unrecorded_parts(&conn, &now).unwrap().is_empty());
        assert!(apply(&mut conn, &now).unwrap().is_empty());

        // A database that has the base still takes the part that extends it.
        let mut conn = Connection::open_in_memory().unwrap();
        apply(&mut conn, &[base]).unwrap();
        conn.execute_batch("INSERT INTO old VALUES (7);").unwrap();
        assert_eq!(unrecorded_parts(&conn, &now).unwrap(), ["old.v2", "live.v1"]);
        assert_eq!(apply(&mut conn, &now).unwrap(), ["old.v2", "live.v1"]);
        let row: (i64, Option<String>) =
            conn.query_row("SELECT id, x FROM old", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert_eq!(row, (7, None));

        // A recorded retired part is still held to its released checksum.
        let edited = Part::from(SchemaPart { name: "old.v1", sql: "CREATE TABLE old (id TEXT);" });
        assert!(apply(&mut conn, &[edited.retired_with("old.v1")]).is_err());
    }

    #[test]
    fn a_changed_released_part_is_a_startup_error() {
        let mut conn = Connection::open_in_memory().unwrap();
        let v1 = SchemaPart { name: "demo.v1", sql: "CREATE TABLE IF NOT EXISTS demo (id INTEGER);" };
        assert_eq!(apply(&mut conn, &[v1]).unwrap(), ["demo.v1"]);
        assert!(apply(&mut conn, &[v1]).unwrap().is_empty(), "re-applying is a no-op");
        let edited =
            SchemaPart { name: "demo.v1", sql: "CREATE TABLE IF NOT EXISTS demo (id INTEGER, x TEXT);" };
        let err = apply(&mut conn, &[edited]).unwrap_err();
        assert!(err.to_string().contains("demo.v1"), "{err}");
    }

    /// Creates `counted` and returns SQL that names how many rows `base`
    /// holds, so its output depends on the database it runs on.
    fn counting(conn: &Connection, _: &'static [&'static str]) -> anyhow::Result<String> {
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM base", [], |r| r.get(0))?;
        let sql = format!("CREATE TABLE counted (n INTEGER); INSERT INTO counted VALUES ({n});");
        conn.execute_batch(&sql)?;
        Ok(sql)
    }

    const BASE: SchemaPart = SchemaPart { name: "base.v1", sql: "CREATE TABLE base (id INTEGER);" };

    fn counting_part(version: u32) -> Part {
        Procedure { name: "counted.v1", version, standalone: false, run: counting, args: &[] }.into()
    }

    #[test]
    fn a_procedure_runs_once_and_records_its_version_and_sql() {
        let mut conn = Connection::open_in_memory().unwrap();
        let parts = [Part::from(BASE), counting_part(1)];
        assert_eq!(apply(&mut conn, &parts).unwrap(), ["base.v1", "counted.v1"]);
        let (version, sql): (i64, String) = conn
            .query_row(
                "SELECT version, generated_sql FROM schema_procedures WHERE name = 'counted.v1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(version, 1);
        assert!(sql.contains("VALUES (0)"), "{sql}");

        // The procedure would now generate different SQL; it is not re-run,
        // compared or refused, because it is checked by name, version and args.
        conn.execute_batch("INSERT INTO base VALUES (1), (2);").unwrap();
        assert!(apply(&mut conn, &parts).unwrap().is_empty());
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM counted", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 1, "ran exactly once");
    }

    #[test]
    fn a_procedure_whose_version_changes_is_refused() {
        let mut conn = Connection::open_in_memory().unwrap();
        apply(&mut conn, &[Part::from(BASE), counting_part(1)]).unwrap();
        let err = apply(&mut conn, &[Part::from(BASE), counting_part(2)]).unwrap_err().to_string();
        assert!(err.contains("counted.v1"), "{err}");
        assert!(
            err.contains("recorded procedure version 1, args []") && err.contains("has version 2"),
            "{err}"
        );
        // Nothing ran: the table still has one row and the record is unchanged.
        let v: i64 = conn
            .query_row("SELECT version FROM schema_procedures WHERE name = 'counted.v1'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, 1);
    }

    #[test]
    fn a_database_without_procedures_gets_no_audit_table() {
        let mut conn = Connection::open_in_memory().unwrap();
        apply(&mut conn, &[BASE]).unwrap();
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM sqlite_master WHERE name = 'schema_procedures'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(n, 0);
    }

    /// A standalone body: proves no transaction is open and the part before
    /// it is already committed (a second connection sees it), then does its
    /// own transaction.
    fn alone(conn: &Connection, args: &'static [&'static str]) -> anyhow::Result<String> {
        anyhow::ensure!(conn.is_autocommit(), "a transaction is open");
        let path = conn.path().unwrap_or_default().to_string();
        let other = Connection::open(&path)?;
        let before: i64 =
            other
                .query_row("SELECT COUNT(*) FROM schema_parts WHERE name = 'before.v1'", [], |r| r.get(0))?;
        anyhow::ensure!(before == 1, "the part before was not committed");
        if args.first() == Some(&"fail") {
            anyhow::bail!("refused on purpose");
        }
        let sql = "PRAGMA foreign_keys = OFF; BEGIN IMMEDIATE; CREATE TABLE IF NOT EXISTS alone (id INTEGER); COMMIT; \
                   PRAGMA foreign_keys = ON;";
        conn.execute_batch(sql)?;
        Ok(sql.to_string())
    }

    const BEFORE: SchemaPart = SchemaPart { name: "before.v1", sql: "CREATE TABLE before (id INTEGER);" };
    const AFTER: SchemaPart = SchemaPart { name: "after.v1", sql: "CREATE TABLE after (id INTEGER);" };

    fn alone_part(args: &'static [&'static str]) -> Part {
        Procedure { name: "alone.v1", version: 1, standalone: true, run: alone, args }.into()
    }

    fn file_db() -> (tempfile::TempDir, Connection) {
        let dir = tempfile::tempdir().unwrap();
        let conn = Connection::open(dir.path().join("t.db")).unwrap();
        conn.execute_batch("PRAGMA journal_mode = WAL;").unwrap();
        (dir, conn)
    }

    #[test]
    fn a_standalone_part_runs_alone_between_committed_parts() {
        let (_dir, mut conn) = file_db();
        let applied = apply(&mut conn, &[Part::from(BEFORE), alone_part(&[]), Part::from(AFTER)]).unwrap();
        assert_eq!(applied, ["before.v1", "alone.v1", "after.v1"]);
        for t in ["before", "alone", "after"] {
            let n: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    [t],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(n, 1, "{t}");
        }
        assert!(
            apply(&mut conn, &[Part::from(BEFORE), alone_part(&[]), Part::from(AFTER)]).unwrap().is_empty()
        );
    }

    /// A crash after a standalone procedure committed its work but before the
    /// part was recorded: the next start runs it again, which a procedure
    /// honouring the re-run contract survives, and records it exactly once.
    #[test]
    fn a_standalone_part_rerun_after_a_crash_before_its_record_is_safe() {
        let (_dir, mut conn) = file_db();
        apply(&mut conn, &[BEFORE]).unwrap();
        // The simulated crash: the body ran and committed, the record did not.
        assert!(start(&mut conn, &alone_part(&[])).unwrap());
        alone(&conn, &[]).unwrap();
        conn.execute_batch("INSERT INTO alone (id) VALUES (7);").unwrap();
        let count = |c: &Connection, sql: &str| -> i64 { c.query_row(sql, [], |r| r.get(0)).unwrap() };
        // Not applied for this build, and unknown to the one before it.
        let all = [Part::from(BEFORE), alone_part(&[]), Part::from(AFTER)];
        assert_eq!(unrecorded_parts(&conn, &all).unwrap(), ["alone.v1", "after.v1"]);
        assert_eq!(unknown_parts(&conn, &["before.v1"]).unwrap(), ["alone.v1"]);

        let applied = apply(&mut conn, &[Part::from(BEFORE), alone_part(&[]), Part::from(AFTER)]).unwrap();
        assert_eq!(applied, ["alone.v1", "after.v1"]);
        assert_eq!(count(&conn, "SELECT COUNT(*) FROM schema_parts WHERE name = 'alone.v1'"), 1);
        assert_eq!(count(&conn, "SELECT COUNT(*) FROM schema_procedures WHERE name = 'alone.v1'"), 1);
        assert_eq!(
            count(&conn, "SELECT COUNT(*) FROM alone WHERE id = 7"),
            1,
            "the first run's data survives"
        );
        assert_eq!(count(&conn, "PRAGMA foreign_keys"), 1, "the procedure restored foreign keys");
        let check: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap();
        assert_eq!(check, "ok");
        assert!(
            apply(&mut conn, &[Part::from(BEFORE), alone_part(&[]), Part::from(AFTER)]).unwrap().is_empty()
        );
    }

    #[test]
    fn a_failed_standalone_part_keeps_the_parts_before_it_and_applies_none_after() {
        let (_dir, mut conn) = file_db();
        let err =
            apply(&mut conn, &[Part::from(BEFORE), alone_part(&["fail"]), Part::from(AFTER)]).unwrap_err();
        assert!(err.to_string().contains("alone.v1"), "{err}");
        let names: Vec<String> = conn
            .prepare("SELECT name FROM schema_parts ORDER BY name")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        // The started record went with the failure: it changed nothing, so the
        // build before may still open the database.
        assert_eq!(names, ["before.v1"]);
    }

    /// A failure keeps the started record when the procedure may have
    /// committed: an earlier run had started it, or this one changed the schema.
    #[test]
    fn a_failure_after_a_possible_commit_keeps_the_older_build_out() {
        fn commits_then_fails(conn: &Connection, _: &'static [&'static str]) -> anyhow::Result<String> {
            conn.execute_batch("CREATE TABLE half_done (id INTEGER);")?;
            anyhow::bail!("after its commit")
        }
        let (_dir, mut conn) = file_db();
        apply(&mut conn, &[BEFORE]).unwrap();
        start(&mut conn, &alone_part(&["fail"])).unwrap();
        apply(&mut conn, &[Part::from(BEFORE), alone_part(&["fail"])]).unwrap_err();
        assert_eq!(unknown_parts(&conn, &["before.v1"]).unwrap(), ["alone.v1"]);

        let (_dir, mut conn) = file_db();
        let part: Part =
            Procedure { name: "half.v1", version: 1, standalone: true, run: commits_then_fails, args: &[] }
                .into();
        apply(&mut conn, &[Part::from(BEFORE), part]).unwrap_err();
        assert_eq!(unknown_parts(&conn, &["before.v1"]).unwrap(), ["half.v1"]);
        assert_eq!(unrecorded_parts(&conn, &[Part::from(BEFORE), part]).unwrap(), ["half.v1"]);
    }

    /// A part's record replaces its own started row and nothing else, and a
    /// part another build started in a different version is named as that.
    #[test]
    fn a_record_replaces_only_its_own_started_row() {
        let (_dir, mut conn) = file_db();
        apply(&mut conn, &[BEFORE]).unwrap();
        let err = record(&conn, &Part::from(BEFORE), None).unwrap_err().to_string();
        assert!(err.contains("before.v1 is already recorded"), "{err}");

        start(&mut conn, &alone_part(&["other"])).unwrap();
        let err = apply(&mut conn, &[Part::from(BEFORE), alone_part(&[])]).unwrap_err().to_string();
        assert!(err.contains("alone.v1 was started by another build"), "{err}");
        assert!(record(&conn, &alone_part(&[]), None).is_err());
        record(&conn, &alone_part(&["other"]), None).unwrap();
        assert!(recorded(&conn, "alone.v1").unwrap());
    }

    #[test]
    fn a_standalone_part_recorded_concurrently_before_record_tx_succeeds() {
        fn self_recording_alone(conn: &Connection, args: &'static [&'static str]) -> anyhow::Result<String> {
            let generated = alone(conn, args)?;
            // Simulate a concurrent opener committing the `schema_parts` row
            // after `pending(conn, alone)` returned true and before this
            // connection starts its `Immediate` record transaction.
            let tx = conn.unchecked_transaction()?;
            let part = Part::from(Procedure {
                name: "alone.v1",
                version: 1,
                standalone: true,
                run: self_recording_alone,
                args: &[],
            });
            record(&tx, &part, Some(&generated))?;
            tx.commit()?;
            Ok(generated)
        }

        let (_dir, mut conn) = file_db();
        let racing = Part::from(Procedure {
            name: "alone.v1",
            version: 1,
            standalone: true,
            run: self_recording_alone,
            args: &[],
        });
        let applied = apply(&mut conn, &[Part::from(BEFORE), racing, Part::from(AFTER)]).unwrap();
        assert_eq!(applied, ["before.v1", "after.v1"]);
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM schema_parts WHERE name = 'alone.v1'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1);
    }
}
