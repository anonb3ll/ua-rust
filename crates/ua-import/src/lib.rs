//! Import a database from the original Python hub into a ua-rust database.
//!
//! The source is opened read-only (`SQLITE_OPEN_READ_ONLY`, `query_only`) and
//! read inside one read transaction, so the import sees one consistent
//! snapshot. Import a stopped hub or a backup copy: rows changed in the source
//! after they were copied are not copied again.
//!
//! What is copied (see [`map::MAPS`]): tasks with dependencies, comments,
//! goals, workflow records and checks, session handoff notes, plans,
//! delegations, work proposals and items, task holds and members, project repo
//! bindings, memory notes and their versions (ids kept, the full-text index
//! rebuilt), the message index, agents, agent token hashes, approval history,
//! remote nodes, skill versions and assignments, harness config bundles, and
//! the event ledger.
//!
//! Parking: the Python hub parked a task by archiving it and appending a
//! `[parked @ <ts> by <actor>] <reason>` (or `[folded-into: #<root> ...]`)
//! line to its notes. ua-rust keeps parking in its own columns, so an
//! unfinished archived task whose last closure line is a park or a fold is
//! moved to `parked_at`, `parked_by`, `parked_reason` and `folded_into`, and
//! un-archived. Notes are kept as they were.
//!
//! The ledger is copied byte-exactly, keeping `seq` (the Python `ROWID`),
//! ULIDs, `prev_hash` and `entry_hash`. The whole source chain is verified
//! before anything is written; a row that does not verify, or cannot be stored
//! byte-exactly (a non-text value in a hashed column), stops the import with an
//! error instead of rewriting history. The target chain is verified after;
//! because batches commit as they go, take a target snapshot first when
//! importing into a non-empty database (a failed post-import verification leaves
//! imported rows in place without rollback).
//!
//! Runs are idempotent and resumable: `import_runs` records, per source (a
//! SHA-256 of its canonical path) and table, the rows copied and skipped and
//! the last source `rowid` copied. Each batch and its progress row commit
//! together, so a re-run continues after the last committed batch.

mod map;

/// The database locks, which live in `ua_store::lock` (opening the database
/// needs the serve lock); re-exported so the names here keep working.
pub use ua_store::lock::{
    HubLock, ServeLock, canonical_db_path, lock_path, refuse_if_served, serve_lock_path,
};

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, anyhow, bail};
use rusqlite::types::{Value as SqlValue, ValueRef};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, params, params_from_iter};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use ua_core::names::{NameKind, clean_name};
use ua_core::{UaError, UaResult};
use ua_store::identity::{collect_agent_labels_folded, is_hub_reserved_sender, seed_import_agents};
use ua_store::ledger::{self, GENESIS_HASH, VerifyReport};
use ua_store::principal_ids::{agent_label_held_elsewhere, node_name_held_elsewhere};
use ua_store::{Db, Part, SchemaPart};
use ua_tools::families::governance::{check_default_branch, normalize_repo};
use ua_tools::families::tasks::check_slug;

use map::{Kind, LEDGER_COLUMNS, MAPS, Ref, TableMap};

/// Import progress, per source and table.
pub const SCHEMA: SchemaPart = ua_store::schema::IMPORT_SCHEMA;

/// Every ua-rust schema part plus the import bookkeeping table.
pub fn schema_parts() -> Vec<Part> {
    let mut parts = ua_tools::schema_parts();
    parts.push(SCHEMA.into());
    parts
}

/// [`schema_parts`] without `identity.v1.backfill`, for opening a brand-new
/// target database ahead of [`import`]. [`import`] applies
/// `identity.v1.backfill` once every legacy table and ledger row is copied,
/// so imported `agents`, `nodes`, `principal_names`, `forget_reuse_candidates`
/// and label-resolved reference IDs are populated natively (#2941).
pub fn pre_backfill_schema_parts() -> Vec<Part> {
    schema_parts()
        .into_iter()
        .filter(|p| p.name != ua_store::principal_backfill::BACKFILL_PART_NAME)
        .collect()
}

/// Choose the schema parts for opening `db_path` before [`import`].
///
/// Uses [`pre_backfill_schema_parts`] whenever `identity.v1.backfill` is not
/// yet recorded in `db_path`'s `schema_parts` table (a new database, a refused
/// import that left an empty schema behind, or an interrupted import), so
/// [`import`] runs `identity.v1.backfill` natively over the copied rows.
/// Uses [`schema_parts`] only when `identity.v1.backfill` is already recorded.
pub fn import_schema_parts(db_path: &Path) -> anyhow::Result<Vec<Part>> {
    if ua_store::principal_backfill::backfill_recorded_at(db_path)? {
        Ok(schema_parts())
    } else {
        Ok(pre_backfill_schema_parts())
    }
}

/// Operator-supplied identity normalization and pre-registration rules for
/// `ua import python-hub --identity-map <path>`.
///
/// Kept strictly outside the public repository so real deployment labels stay
/// private. Never modifies `event_log` (the hash chain stays byte-exact).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IdentityMap {
    /// Exact legacy stored agent label -> conforming target agent label.
    /// Folds legacy `agents` rows into existing canonical rows and rewrites
    /// matching non-ledger agent-reference columns during import.
    #[serde(default)]
    pub label_map: BTreeMap<String, String>,
    /// Conforming agent labels to pre-register as retired (`agents` +
    /// `agent_lifecycle(state='retired')`) before `identity.v1.backfill`.
    #[serde(default)]
    pub register_retired: Vec<String>,
    /// Conforming dormant roster agent labels to pre-register in `agents`
    /// (`known = 1`, active) before `identity.v1.backfill`.
    #[serde(default)]
    pub register_agents: Vec<String>,
}

fn check_valid_agent_target(field: &str, label: &str) -> anyhow::Result<()> {
    let clean = clean_name(NameKind::Agent, field, label)
        .map_err(|e| anyhow!("{field} target {label:?} is not a valid agent label: {e}"))?;
    if clean != label {
        bail!("{field} target {label:?} must not have surrounding whitespace");
    }
    if label.eq_ignore_ascii_case("system") || is_hub_reserved_sender(label) {
        bail!("{field} target {label:?} is a reserved hub sender and cannot be registered as an agent");
    }
    Ok(())
}

impl IdentityMap {
    /// Load and validate an [`IdentityMap`] from a JSON file on disk.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading identity map {}", path.display()))?;
        let map: Self = serde_json::from_str(&raw)
            .with_context(|| format!("parsing identity map JSON {}", path.display()))?;
        map.validate()?;
        Ok(map)
    }

    /// Validate every target label, forbid self-maps / multi-hop chains, and
    /// forbid case-variant collisions among targets and seeded agents.
    pub fn validate(&self) -> anyhow::Result<()> {
        let mut target_spellings: BTreeMap<String, String> = BTreeMap::new();
        for (src, dst) in &self.label_map {
            if src.is_empty() {
                bail!("label_map key must not be empty");
            }
            check_valid_agent_target("label_map", dst)?;
            if src == dst {
                bail!("label_map entry {src:?} maps to itself");
            }
            if self.label_map.contains_key(dst) {
                bail!("label_map target {dst:?} is also a source key; use single-hop canonical mappings");
            }
            let folded = dst.to_ascii_lowercase();
            if let Some(prev) = target_spellings.insert(folded, dst.clone())
                && prev != *dst
            {
                bail!("label_map targets {prev:?} and {dst:?} collide ignoring letter case");
            }
        }
        let mut retired_folded: BTreeMap<String, String> = BTreeMap::new();
        for label in &self.register_retired {
            check_valid_agent_target("register_retired", label)?;
            let folded = label.to_ascii_lowercase();
            if let Some(prev) = retired_folded.insert(folded.clone(), label.clone()) {
                bail!("duplicate register_retired entry {label:?} (conflicts with {prev:?})");
            }
            if let Some(prev) = target_spellings.get(&folded)
                && prev != label
            {
                bail!("register_retired {label:?} collides in letter case with label_map target {prev:?}");
            }
        }
        let mut roster_folded: BTreeMap<String, String> = BTreeMap::new();
        for label in &self.register_agents {
            check_valid_agent_target("register_agents", label)?;
            let folded = label.to_ascii_lowercase();
            if let Some(prev) = retired_folded.get(&folded) {
                bail!(
                    "label {label:?} cannot appear in both register_agents and register_retired ({prev:?})"
                );
            }
            if let Some(prev) = roster_folded.insert(folded.clone(), label.clone()) {
                bail!("duplicate register_agents entry {label:?} (conflicts with {prev:?})");
            }
            if let Some(prev) = target_spellings.get(&folded)
                && prev != label
            {
                bail!("register_agents {label:?} collides in letter case with label_map target {prev:?}");
            }
        }
        Ok(())
    }

    fn is_empty(&self) -> bool {
        self.label_map.is_empty() && self.register_retired.is_empty() && self.register_agents.is_empty()
    }
}

/// Tuning for a run.
#[derive(Debug, Clone)]
pub struct Options {
    /// Rows per write transaction.
    pub batch_size: usize,
    /// Import even though some source rows carry an `org_id`. ua-rust has no
    /// tenant scope, so those rows lose their boundary. Without this flag a
    /// real import refuses.
    pub drop_org_scope: bool,
    /// Optional operator-supplied legacy label normalization and agent seeding.
    pub identity_map: Option<IdentityMap>,
}

impl Default for Options {
    fn default() -> Self {
        Self { batch_size: 500, drop_org_scope: false, identity_map: None }
    }
}

/// Outcome for one mapped table.
#[derive(Debug, Clone, Default, Serialize)]
pub struct TableReport {
    pub table: String,
    /// The table exists in the source.
    pub present: bool,
    pub source_rows: u64,
    /// Rows copied by this run (in a dry run: rows a fresh import would copy,
    /// before reference checks).
    pub copied: u64,
    /// Rows skipped by this run, by reason.
    pub skipped: BTreeMap<String, u64>,
    /// Source rows at or below the resume key when this run started.
    pub already_imported: u64,
    /// Totals over every run for this source.
    pub total_copied: u64,
    pub total_skipped: u64,
    /// Last source `rowid` copied.
    pub last_key: i64,
    /// References to rows that exist nowhere, stored as NULL.
    pub dangling_refs_nulled: u64,
}

/// Verification of the source ledger, done before any write.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SourceLedgerReport {
    pub ok: bool,
    pub rows: u64,
    pub checked: u64,
    pub unhashed: u64,
    pub first_bad_seq: Option<i64>,
    pub reason: Option<String>,
}

/// Maximum task IDs listed in [`Report::task_runs_cleared_ids`].
pub const MAX_REPORTED_TASK_RUN_IDS: usize = 50;

/// What a run did, or (dry run) would do.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// SHA-256 of the source's canonical path; keys `import_runs`.
    pub source_hash: String,
    pub dry_run: bool,
    pub tables: Vec<TableReport>,
    /// Source tables with no ua-rust counterpart. Not copied.
    pub unmapped_tables: Vec<String>,
    /// Virtual tables (search and vector indexes) and their shadow tables.
    /// Not copied: ua-rust rebuilds full-text indexes from the imported rows.
    pub derived_tables: Vec<String>,
    /// Source columns of mapped tables that ua-rust does not store, with the
    /// number of non-NULL values in each.
    pub unmapped_columns: BTreeMap<String, BTreeMap<String, u64>>,
    pub source_ledger: SourceLedgerReport,
    /// Rows per table whose source `org_id` is non-NULL. ua-rust has no tenant
    /// scope: a real import refuses unless `drop_org_scope` is set.
    pub org_scoped_rows: BTreeMap<String, u64>,
    /// Tasks whose `current_run_id` or `current_run_agent` was cleared
    /// because `dispatch_runs` are not imported.
    pub task_runs_cleared: u64,
    /// Sample of task IDs (capped at [`MAX_REPORTED_TASK_RUN_IDS`]) whose run
    /// pointers were cleared.
    pub task_runs_cleared_ids: Vec<i64>,
    /// `project_repo_bindings` rows whose invalid `default_branch` was
    /// cleared to `NULL` rather than dropping the binding.
    pub binding_branches_cleared: u64,
    /// Verification of the target chain after the import (not in a dry run).
    pub target_ledger: Option<VerifyReport>,
    pub notes: Vec<String>,
}

/// Open the Python database strictly read-only.
pub fn open_source(path: &Path) -> anyhow::Result<Connection> {
    if !path.is_file() {
        bail!("source database {} does not exist or is not a file", path.display());
    }
    let conn =
        Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
            .with_context(|| format!("opening {} read-only", path.display()))?;
    conn.busy_timeout(std::time::Duration::from_secs(10))?;
    conn.execute_batch("PRAGMA query_only = ON;")?;
    Ok(conn)
}

/// SHA-256 (hex) of the canonical source path.
pub fn source_hash(path: &Path) -> anyhow::Result<String> {
    let canon = std::fs::canonicalize(path).with_context(|| format!("resolving {}", path.display()))?;
    Ok(hex::encode(Sha256::digest(canon.to_string_lossy().as_bytes())))
}

/// Report counts, unmapped tables and columns, source-only conflict checks
/// and the source chain's verification without writing anything anywhere.
pub fn dry_run(source: &Path) -> anyhow::Result<Report> {
    dry_run_with_options(source, &Options::default())
}

/// Like [`dry_run`], also validating any [`Options::identity_map`] and noting
/// that it is not applied during a dry run.
pub fn dry_run_with_options(source: &Path, opts: &Options) -> anyhow::Result<Report> {
    if let Some(ref imap) = opts.identity_map {
        imap.validate()?;
    }
    let src = open_source(source)?;
    src.execute_batch("BEGIN")?;
    // An empty in-memory ua-rust database describes the target columns.
    let shape = Db::open_in_memory(&schema_parts())?;
    let mut report = survey(&src, &shape, source_hash(source)?, true)?;
    for map in MAPS {
        if !report.tables.iter().any(|t| t.table == map.source && t.present) {
            continue;
        }
        match map.kind {
            Kind::TaskHolds => check_source_active_holds(&src, 0)?,
            Kind::ProjectRepoBindings => check_source_bindings_overlap(&src, &shape, map, 0)?,
            _ => {}
        }
    }
    for map in MAPS {
        if map.kind == Kind::Ledger {
            continue;
        }
        let Some(rep) = report.tables.iter_mut().find(|t| t.table == map.source) else { continue };
        if !rep.present {
            continue;
        }
        let plan = plan_table(&src, &shape, map)?;
        let sql = format!("SELECT {} FROM {}", select_list(&plan.cols), q(map.source));
        let mut stmt = src.prepare(&sql)?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let vals = row_values(r, 0, plan.cols.len())?;
            if let Some(reason) = filter(map.kind, &plan.cols, &vals) {
                *rep.skipped.entry(reason.into()).or_default() += 1;
                continue;
            }
            rep.copied += 1;
            match map.kind {
                Kind::Tasks => {
                    let has_run = col_value(&plan.cols, &vals, "current_run_id")
                        .is_some_and(|v| *v != SqlValue::Null)
                        || col_value(&plan.cols, &vals, "current_run_agent")
                            .is_some_and(|v| *v != SqlValue::Null);
                    if has_run {
                        record_cleared_task_run(
                            &mut report.task_runs_cleared,
                            &mut report.task_runs_cleared_ids,
                            col_value(&plan.cols, &vals, "id"),
                        );
                    }
                }
                Kind::ProjectRepoBindings => {
                    if let Some(v) = col_value(&plan.cols, &vals, "default_branch")
                        && matches!(normalize_binding_branch(v), BranchNorm::ClearedInvalid)
                    {
                        report.binding_branches_cleared += 1;
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(rep) = report.tables.iter_mut().find(|t| t.table == "event_log") {
        rep.copied = if report.source_ledger.ok { rep.source_rows } else { 0 };
    }
    append_clear_notes(&mut report);
    if let Some(ref imap) = opts.identity_map {
        report.notes.push(format!(
            "identity-map validated ({} label_map, {} register_retired, {} register_agents) \
             but not applied during dry run; agent folds, label remaps, and seeding apply on a real import",
            imap.label_map.len(),
            imap.register_retired.len(),
            imap.register_agents.len(),
        ));
    }
    report.notes.push("dry run: nothing was written; missing references are counted on a real run".into());
    src.execute_batch("COMMIT")?;
    Ok(report)
}

/// Import `source` into `db`.
///
/// Open `db` with [`import_schema_parts`] (which selects
/// [`pre_backfill_schema_parts`] whenever `identity.v1.backfill` is not yet
/// recorded, so the released backfill runs natively over the imported rows,
/// and [`schema_parts`] when it is already recorded). For a database
/// previously imported before `#2941`, the supported migration is a fresh
/// re-import into a new database rather than healing in place.
pub fn import(db: &Db, source: &Path, opts: &Options) -> anyhow::Result<Report> {
    if let Some(ref imap) = opts.identity_map {
        imap.validate()?;
    }
    let batch = opts.batch_size.max(1);
    let src = open_source(source)?;
    src.execute_batch("BEGIN")?;
    let hash = source_hash(source)?;
    let mut report = survey(&src, db, hash.clone(), false)?;
    if !report.source_ledger.ok {
        let l = &report.source_ledger;
        bail!(
            "source ledger does not verify at seq {}: {}; refusing to import (nothing was written)",
            l.first_bad_seq.map(|s| s.to_string()).unwrap_or_else(|| "?".into()),
            l.reason.as_deref().unwrap_or("unknown")
        );
    }
    let existing_source_agents = if opts.identity_map.as_ref().is_some_and(|m| !m.label_map.is_empty()) {
        collect_agent_labels_folded(&src)?
    } else {
        BTreeSet::new()
    };
    let imap_ctx = IdentityMapCtx {
        map: opts.identity_map.as_ref().filter(|m| !m.is_empty()),
        existing_source_agents: &existing_source_agents,
    };
    check_target(&src, db, &report, opts, &imap_ctx)?;
    if !report.org_scoped_rows.is_empty() {
        report.notes.push("org_id dropped (--drop-org-scope): tenant boundaries are not kept".into());
    }
    let mut copied_any = false;
    let mut cleared_runs = 0u64;
    let mut cleared_run_ids = Vec::new();
    let mut cleared_branches = 0u64;
    let mut labels_remapped = 0u64;
    let mut matched_label_keys: BTreeSet<String> = BTreeSet::new();
    let src_has_sqlite_sequence = has_sqlite_sequence(&src)?;
    for map in MAPS {
        let idx = report
            .tables
            .iter()
            .position(|t| t.table == map.source)
            .ok_or_else(|| anyhow!("no report row"))?;
        if !report.tables[idx].present {
            continue;
        }
        let rep = &mut report.tables[idx];
        if map.kind == Kind::Ledger {
            copy_ledger(&src, db, &hash, batch, rep)?;
        } else {
            let plan = plan_table(&src, db, map)?;
            let eff = copy_table(&src, db, &hash, &plan, batch, rep, &imap_ctx)?;
            cleared_runs += eff.task_runs_cleared;
            for id in eff.task_runs_cleared_ids {
                if cleared_run_ids.len() < MAX_REPORTED_TASK_RUN_IDS {
                    cleared_run_ids.push(id);
                }
            }
            cleared_branches += eff.binding_branches_cleared;
            labels_remapped += eff.labels_remapped;
            matched_label_keys.extend(eff.matched_label_keys);
            if let Some(sr) = map.self_ref
                && plan.cols.iter().any(|c| c == sr.col)
                && plan.cols.iter().any(|c| c == sr.key)
            {
                fix_self_ref(&src, db, map, sr)?;
            }
            if src_has_sqlite_sequence {
                carry_sqlite_sequence(&src, db, map)?;
            }
        }
        copied_any |= rep.copied > 0;
    }
    src.execute_batch("COMMIT")?;

    report.task_runs_cleared = cleared_runs;
    report.task_runs_cleared_ids = cleared_run_ids;
    report.binding_branches_cleared = cleared_branches;
    append_clear_notes(&mut report);
    if labels_remapped > 0 {
        report
            .notes
            .push(format!("identity-map remapped {labels_remapped} legacy non-ledger label value(s)"));
    }
    if let Some(imap) = imap_ctx.map
        && !imap.label_map.is_empty()
    {
        let unmatched: Vec<&str> = imap
            .label_map
            .keys()
            .filter(|k| !matched_label_keys.contains(k.as_str()))
            .map(String::as_str)
            .collect();
        if !unmatched.is_empty() {
            report.notes.push(format!(
                "identity-map: {} label_map key(s) matched no copied source rows: {}",
                unmatched.len(),
                unmatched.join(", "),
            ));
        }
    }

    let parked = translate_parked(db)?;
    if parked > 0 {
        report
            .notes
            .push(format!("{parked} parked task(s) moved from archived_at and notes to the parking columns"));
    }

    if copied_any {
        // Imported notes arrive org-visible with no owner: give each one by
        // the scope backfill's rule (task #2847). Never verified.
        db.write(|tx| {
            ua_tools::families::memory::scope::backfill_owners(tx)?;
            Ok(())
        })?;
        db.write(|tx| {
            tx.execute_batch(
                "INSERT INTO memory_fts(memory_fts) VALUES ('rebuild');
                 INSERT INTO task_fts(task_fts) VALUES ('rebuild');",
            )?;
            Ok(())
        })?;
        report.notes.push("full-text indexes rebuilt".into());
    }
    // Also heal an earlier import whose copy cursor is already at the end.
    let entities = ua_tools::families::memory::backfill_entities(db, ua_core::DEFAULT_ORG)?;
    if entities > 0 {
        report.notes.push(format!("derived {entities} memory_entities row(s) from note text and tags"));
    }
    let rebuilt_links = db.write(ua_store::memory_conflicts::rebuild_mirrored_links)?;
    if rebuilt_links.total() > 0 {
        report.notes.push(format!(
            "rebuilt {} memory_links row(s) from imported memory columns \
             (supersedes={}, contradicts={}, evidence={})",
            rebuilt_links.total(),
            rebuilt_links.supersedes,
            rebuilt_links.contradicts,
            rebuilt_links.evidence,
        ));
    }
    if let Some(imap) = imap_ctx.map
        && (!imap.register_retired.is_empty() || !imap.register_agents.is_empty())
    {
        let now = ua_core::time::now();
        let seeded = db.write(|tx| {
            Ok(seed_import_agents(
                tx,
                ua_core::DEFAULT_ORG,
                &imap.register_retired,
                &imap.register_agents,
                &now,
            )?)
        })?;
        if seeded.retired_agents_inserted > 0
            || seeded.retired_lifecycle_inserted > 0
            || seeded.roster_agents_inserted > 0
        {
            report.notes.push(format!(
                "identity-map seeded agents before backfill (retired_agents={}, retired_lifecycle={}, roster_agents={})",
                seeded.retired_agents_inserted,
                seeded.retired_lifecycle_inserted,
                seeded.roster_agents_inserted,
            ));
        }
    }
    let identity = ua_store::principal_backfill::finalize_post_import(db)?;
    if identity.applied_backfill_part {
        report.notes.push("identity.v1.backfill applied over imported rows".into());
    } else if identity.agents_minted > 0 || identity.nodes_minted > 0 || identity.intervals_opened > 0 {
        report.notes.push(format!(
            "post-import principal identities healed on an already-backfilled database \
             (agents_minted={}, nodes_minted={}, intervals_opened={}); watermarks and \
             identity_backfill_unresolved were not updated — re-import into a fresh database \
             for full backfill accounting",
            identity.agents_minted, identity.nodes_minted, identity.intervals_opened
        ));
    }
    let verified = db.read(ledger::verify)?;
    if !verified.ok {
        bail!(
            "target ledger does not verify after import at seq {:?}: {}",
            verified.first_bad_seq,
            verified.reason.as_deref().unwrap_or("unknown")
        );
    }
    report.target_ledger = Some(verified);
    Ok(report)
}

// ---------------------------------------------------------------------------
// Parking.

/// The last park, fold or unpark line in Python-hub task notes:
/// `(kind, root, at, by, reason)` with kind `parked`, `folded` or `unparked`.
fn closure_line(notes: &str) -> Option<(&'static str, Option<i64>, String, String, String)> {
    let mut last = None;
    for line in notes.lines() {
        let Some(rest) = line.strip_prefix('[') else { continue };
        let Some(close) = rest.find(']') else { continue };
        let (head, reason) = (&rest[..close], rest[close + 1..].trim());
        let Some((kind_part, tail)) = head.split_once(" @ ") else { continue };
        let Some((at, by)) = tail.split_once(" by ") else { continue };
        if at.is_empty() || at.contains(char::is_whitespace) {
            continue;
        }
        let (kind, root) = match kind_part {
            "parked" => ("parked", None),
            "unparked" => ("unparked", None),
            k => match k.strip_prefix("folded-into: #").and_then(|n| n.parse::<i64>().ok()) {
                Some(root) => ("folded", Some(root)),
                None => continue,
            },
        };
        last = Some((kind, root, at.to_string(), by.trim().to_string(), reason.to_string()));
    }
    last
}

/// Move Python-style parked rows to the parking columns. Idempotent: a row
/// already parked, finished or not archived is left alone. Imported tasks
/// are all the default organization's, so only its rows are read.
fn translate_parked(db: &Db) -> anyhow::Result<usize> {
    db.write(|tx| {
        let rows: Vec<(i64, String)> = {
            let mut stmt = tx.prepare(
                "SELECT id, notes FROM tasks WHERE org_id = ?1 AND archived_at IS NOT NULL AND parked_at IS NULL \
                 AND status NOT IN ('done','cancelled') AND notes IS NOT NULL",
            )?;
            stmt.query_map([ua_core::DEFAULT_ORG], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?
        };
        let mut moved = 0;
        for (id, notes) in rows {
            let Some((kind, root, at, by, reason)) = closure_line(&notes) else { continue };
            if kind == "unparked" {
                continue;
            }
            let root = root.filter(|r| {
                tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM tasks WHERE org_id = ?2 AND id = ?1)",
                    params![r, ua_core::DEFAULT_ORG],
                    |row| row.get::<_, bool>(0),
                )
                .unwrap_or(false)
            });
            moved += tx.execute(
                "UPDATE tasks SET parked_at = ?1, parked_by = ?2, parked_reason = ?3, folded_into = ?4, \
                 archived_at = NULL WHERE id = ?5 AND org_id = ?6",
                params![at, by, reason, root, id, ua_core::DEFAULT_ORG],
            )?;
        }
        Ok(moved)
    })
    .context("moving parked tasks to the parking columns")
}

// ---------------------------------------------------------------------------
// Inventory.

fn q(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

fn select_list(cols: &[String]) -> String {
    cols.iter().map(|c| q(c)).collect::<Vec<_>>().join(", ")
}

fn columns(conn: &Connection, table: &str) -> rusqlite::Result<Vec<String>> {
    let mut stmt = conn.prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid")?;
    let rows = stmt.query_map([table], |r| r.get::<_, String>(0))?;
    rows.collect()
}

fn count(conn: &Connection, sql: &str, p: impl rusqlite::Params) -> rusqlite::Result<u64> {
    conn.query_row(sql, p, |r| r.get::<_, i64>(0)).map(|n| n.max(0) as u64)
}

/// Tables, unmapped columns, row counts, resume state and the source chain.
fn survey(src: &Connection, target: &Db, source_hash: String, dry_run: bool) -> anyhow::Result<Report> {
    let mut stmt = src.prepare(
        "SELECT name, COALESCE(sql, '') FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY name",
    )?;
    let all: Vec<(String, String)> =
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
    let virtuals: Vec<&str> = all
        .iter()
        .filter(|(_, sql)| sql.trim_start().to_ascii_uppercase().starts_with("CREATE VIRTUAL TABLE"))
        .map(|(n, _)| n.as_str())
        .collect();
    let mapped: BTreeSet<&str> = MAPS.iter().map(|m| m.source).collect();
    let mut unmapped_tables = Vec::new();
    let mut derived_tables = Vec::new();
    for (name, _) in &all {
        let derived = virtuals.iter().any(|v| name == v || name.starts_with(&format!("{v}_")));
        if derived {
            derived_tables.push(name.clone());
        } else if !mapped.contains(name.as_str()) {
            unmapped_tables.push(name.clone());
        }
    }
    let present: BTreeSet<&str> = all.iter().map(|(n, _)| n.as_str()).collect();

    let mut tables = Vec::new();
    let mut unmapped_columns = BTreeMap::new();
    for map in MAPS {
        let mut rep = TableReport { table: map.source.into(), ..TableReport::default() };
        if present.contains(map.source) {
            rep.present = true;
            rep.source_rows = count(src, &format!("SELECT COUNT(*) FROM {}", q(map.source)), [])?;
            let plan = plan_table(src, target, map)?;
            let mut cols = BTreeMap::new();
            for c in &plan.unmapped {
                let n = count(src, &format!("SELECT COUNT({}) FROM {}", q(c), q(map.source)), [])?;
                cols.insert(c.clone(), n);
            }
            if !cols.is_empty() {
                unmapped_columns.insert(map.source.to_string(), cols);
            }
            if !dry_run {
                let st = load_state(target, &source_hash, map.source)?;
                rep.last_key = st.last_key;
                rep.total_copied = st.copied;
                rep.total_skipped = st.skipped;
                rep.already_imported = count(
                    src,
                    &format!("SELECT COUNT(*) FROM {} WHERE rowid <= ?1", q(map.source)),
                    [st.last_key],
                )?;
            }
        }
        tables.push(rep);
    }
    let source_ledger = verify_source_ledger(src, present.contains("event_log"))?;
    let org_scoped_rows: BTreeMap<String, u64> = unmapped_columns
        .iter()
        .filter_map(|(t, cols)| cols.get("org_id").filter(|n| **n > 0).map(|n| (t.clone(), *n)))
        .collect();
    Ok(Report {
        source_hash,
        dry_run,
        tables,
        unmapped_tables,
        derived_tables,
        unmapped_columns,
        source_ledger,
        org_scoped_rows,
        task_runs_cleared: 0,
        task_runs_cleared_ids: Vec::new(),
        binding_branches_cleared: 0,
        target_ledger: None,
        notes: Vec::new(),
    })
}

/// The columns copied for one table.
struct Plan<'m> {
    map: &'m TableMap,
    /// Source columns selected from the source table, in SELECT order.
    cols: Vec<String>,
    /// Source columns the target does not have.
    unmapped: Vec<String>,
    /// Target columns, in insert order: the 1-to-1 mapped columns for `cols`
    /// (with any column rename applied, e.g. `chunk_index` -> `idx`), then
    /// the extras below.
    insert_cols: Vec<String>,
    /// `message_index.event_seq` is absent in the source and filled per row.
    append_event_seq: bool,
    /// Target columns synthesized and appended for `memory_embeddings` and
    /// `memory_chunks` when absent from the source table.
    append_vector_cols: Vec<&'static str>,
    /// `memory.visibility`, appended as `org` (task #2847): a predecessor
    /// note was readable by everyone, so it stays so; the column default is
    /// `private`, which needs an owner. Owners are filled after the copy.
    append_memory_visibility: bool,
}

fn target_col_for_source(
    kind: Kind,
    src_col: &str,
    src_cols: &[String],
    dst_cols: &[String],
) -> Option<String> {
    if src_col == "org_id" {
        return None;
    }
    if kind == Kind::MemoryChunks
        && src_col == "chunk_index"
        && dst_cols.iter().any(|c| c == "idx")
        && !src_cols.iter().any(|c| c == "idx")
    {
        return Some("idx".to_string());
    }
    dst_cols.iter().any(|c| c == src_col).then(|| src_col.to_string())
}

fn plan_table<'m>(src: &Connection, target: &Db, map: &'m TableMap) -> anyhow::Result<Plan<'m>> {
    let src_cols = columns(src, map.source)?;
    let dst_cols = target.read(|c| Ok(columns(c, map.target)?))?;
    if dst_cols.is_empty() {
        bail!("target table {} does not exist; open the target with ua_import::schema_parts()", map.target);
    }
    let mut cols = Vec::new();
    let mut insert_cols = Vec::new();
    let mut unmapped = Vec::new();
    for c in &src_cols {
        if Some(c.as_str()) != map.rowid_to
            && let Some(dst_name) = target_col_for_source(map.kind, c, &src_cols, &dst_cols)
        {
            cols.push(c.clone());
            insert_cols.push(dst_name);
        } else {
            unmapped.push(c.clone());
        }
    }
    if let Some(r) = map.rowid_to {
        insert_cols.push(r.to_string());
    }
    let append_event_seq = map.kind == Kind::MessageIndex && !cols.iter().any(|c| c == "event_seq");
    if append_event_seq {
        insert_cols.push("event_seq".into());
    }
    let mut append_vector_cols = Vec::new();
    if matches!(map.kind, Kind::MemoryEmbeddings | Kind::MemoryChunks) {
        let required: &[&'static str] = if map.kind == Kind::MemoryEmbeddings {
            &["model", "dim", "content_sha", "updated_at"]
        } else {
            &["model", "dim", "content_sha"]
        };
        for &col in required {
            if !insert_cols.iter().any(|c| c == col) {
                insert_cols.push(col.to_string());
                append_vector_cols.push(col);
            }
        }
    }
    if map.kind.writes_default_org() {
        insert_cols.push("org_id".into());
    }
    let append_memory_visibility = map.kind == Kind::Memory
        && dst_cols.iter().any(|c| c == "visibility")
        && !insert_cols.iter().any(|c| c == "visibility");
    if append_memory_visibility {
        insert_cols.push("visibility".into());
    }
    if map.kind == Kind::MessageIndex && !cols.iter().any(|c| c == "event_ulid") {
        bail!("source message_index has no event_ulid column; cannot link messages to the ledger");
    }
    Ok(Plan {
        map,
        cols,
        unmapped,
        insert_cols,
        append_event_seq,
        append_vector_cols,
        append_memory_visibility,
    })
}

// ---------------------------------------------------------------------------
// Resume state.

struct State {
    last_key: i64,
    copied: u64,
    skipped: u64,
}

fn load_state(db: &Db, source_hash: &str, table: &str) -> UaResult<State> {
    db.read(|c| {
        let row = c
            .query_row(
                "SELECT last_key, copied, skipped FROM import_runs WHERE source_hash = ?1 AND table_name = ?2",
                params![source_hash, table],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)),
            )
            .optional()?;
        let (last_key, copied, skipped) = row.unwrap_or((0, 0, 0));
        Ok(State { last_key, copied: copied.max(0) as u64, skipped: skipped.max(0) as u64 })
    })
}

fn save_state(
    conn: &Connection,
    source_hash: &str,
    table: &str,
    last_key: i64,
    copied: u64,
    skipped: u64,
) -> rusqlite::Result<()> {
    let now = ua_core::time::now();
    conn.execute(
        "INSERT INTO import_runs (source_hash, table_name, copied, skipped, last_key, started_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6) \
         ON CONFLICT (source_hash, table_name) DO UPDATE SET copied = copied + excluded.copied, \
         skipped = skipped + excluded.skipped, last_key = excluded.last_key, updated_at = excluded.updated_at",
        params![source_hash, table, copied as i64, skipped as i64, last_key, now],
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Plain tables.

fn row_values(r: &Row<'_>, offset: usize, n: usize) -> rusqlite::Result<Vec<SqlValue>> {
    (0..n).map(|i| r.get::<_, SqlValue>(offset + i)).collect()
}

fn col_value<'v>(cols: &[String], vals: &'v [SqlValue], name: &str) -> Option<&'v SqlValue> {
    cols.iter().position(|c| c == name).and_then(|i| vals.get(i))
}

fn as_text(v: Option<&SqlValue>) -> Option<&str> {
    match v {
        Some(SqlValue::Text(s)) => Some(s.as_str()),
        _ => None,
    }
}

enum BranchNorm {
    Keep(SqlValue),
    ClearedInvalid,
}

fn normalize_binding_branch(v: &SqlValue) -> BranchNorm {
    match v {
        SqlValue::Null => BranchNorm::Keep(SqlValue::Null),
        SqlValue::Text(s) => match check_default_branch(Some(s)) {
            Ok(Some(b)) => BranchNorm::Keep(SqlValue::Text(b)),
            Ok(None) => BranchNorm::Keep(SqlValue::Null),
            Err(_) => BranchNorm::ClearedInvalid,
        },
        _ => BranchNorm::ClearedInvalid,
    }
}

fn record_cleared_task_run(count: &mut u64, ids: &mut Vec<i64>, id_val: Option<&SqlValue>) {
    *count += 1;
    if ids.len() < MAX_REPORTED_TASK_RUN_IDS
        && let Some(SqlValue::Integer(tid)) = id_val
    {
        ids.push(*tid);
    }
}

fn append_clear_notes(report: &mut Report) {
    if report.task_runs_cleared > 0 {
        let n = report.task_runs_cleared;
        let ids: Vec<String> = report.task_runs_cleared_ids.iter().map(|id| format!("#{id}")).collect();
        let note = if (n as usize) > ids.len() && !ids.is_empty() {
            format!(
                "{n} task(s) had current_run_id/current_run_agent cleared because dispatch_runs are not \
                 imported (first {} of {n} task ids: {})",
                ids.len(),
                ids.join(", ")
            )
        } else if !ids.is_empty() {
            format!(
                "{n} task(s) had current_run_id/current_run_agent cleared because dispatch_runs are not \
                 imported (task ids: {})",
                ids.join(", ")
            )
        } else {
            format!(
                "{n} task(s) had current_run_id/current_run_agent cleared because dispatch_runs are not \
                 imported"
            )
        };
        report.notes.push(note);
    }
    if report.binding_branches_cleared > 0 {
        report.notes.push(format!(
            "{} project_repo_bindings row(s) had an invalid default_branch cleared to NULL",
            report.binding_branches_cleared
        ));
    }
    if report.unmapped_tables.iter().any(|t| t == "memory_links") {
        report.notes.push(
            "Python memory_links is not copied directly; supersedes, contradicts, and memory:<id> \
             evidence links are rebuilt from imported memory columns after copy"
                .into(),
        );
    }
    if report.unmapped_tables.iter().any(|t| t == "memory_entities") {
        report.notes.push(
            "Python memory_entities is not copied directly; derived locally from imported notes".into(),
        );
    }
}

/// A reason to leave a row out, decided from the row alone.
fn filter(kind: Kind, cols: &[String], vals: &[SqlValue]) -> Option<&'static str> {
    match kind {
        Kind::Approvals => match as_text(col_value(cols, vals, "status")) {
            // A pending request or an approved pass not yet consumed is live
            // authority; only settled history moves across.
            Some("pending") | Some("approved") => Some("live_approval"),
            _ => None,
        },
        Kind::Tokens => {
            let algo = as_text(col_value(cols, vals, "hash_algo"));
            let hash = as_text(col_value(cols, vals, "token_hash")).unwrap_or("");
            let hex64 = hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
            if algo == Some("sha256") && hex64 { None } else { Some("unsupported_token_hash") }
        }
        Kind::TaskHolds => match as_text(col_value(cols, vals, "status")) {
            Some("active") | Some("released") => None,
            _ => Some("invalid_status"),
        },
        Kind::ProjectRepoBindings => {
            if as_text(col_value(cols, vals, "project")).and_then(|s| check_slug("project", s).ok()).is_none()
            {
                Some("invalid_project")
            } else if as_text(col_value(cols, vals, "repo")).and_then(|r| normalize_repo(r).ok()).is_none() {
                Some("invalid_repo")
            } else {
                None
            }
        }
        Kind::MemoryEmbeddings => match col_value(cols, vals, "embedding") {
            Some(SqlValue::Blob(b)) if !b.is_empty() && b.len().is_multiple_of(4) => None,
            _ => Some("invalid_embedding"),
        },
        Kind::MemoryChunks => {
            let blob_ok = matches!(
                col_value(cols, vals, "embedding"),
                Some(SqlValue::Blob(b)) if !b.is_empty() && b.len().is_multiple_of(4)
            );
            if !blob_ok {
                return Some("invalid_embedding");
            }
            let idx_val = col_value(cols, vals, "chunk_index").or_else(|| col_value(cols, vals, "idx"));
            match idx_val {
                Some(SqlValue::Integer(i)) if *i >= 0 => None,
                _ => Some("invalid_chunk_index"),
            }
        }
        _ => None,
    }
}

fn exists(conn: &Connection, table: &str, key: &str, v: &SqlValue) -> rusqlite::Result<bool> {
    conn.query_row(&format!("SELECT 1 FROM {} WHERE {} = ?1 LIMIT 1", q(table), q(key)), [v], |_| Ok(()))
        .optional()
        .map(|o| o.is_some())
}

fn bump(map: &mut BTreeMap<String, u64>, reason: impl Into<String>) {
    *map.entry(reason.into()).or_default() += 1;
}

struct IdentityMapCtx<'a> {
    map: Option<&'a IdentityMap>,
    existing_source_agents: &'a BTreeSet<String>,
}

/// Non-ledger columns that hold an agent label subject to `IdentityMap.label_map`.
/// `Kind::Ledger` (`event_log`) is intentionally absent: the hash chain is immutable.
fn agent_label_columns(kind: Kind, source_table: &str) -> &'static [&'static str] {
    match kind {
        Kind::Agents => &["label"],
        Kind::Tokens => &["agent_label"],
        Kind::Tasks => &["claimed_by"],
        Kind::TaskChildren if source_table == "task_hold_members" => &["cancelled_run_agent"],
        Kind::HandoffNotes => &["agent"],
        Kind::Plans if source_table == "plan_steps" => &["owner"],
        Kind::Delegations => &["from_agent", "to_agent"],
        Kind::Memory if source_table == "memory" => &["author"],
        Kind::Approvals => &["requested_by", "resolved_by"],
        Kind::Nodes => &["agent"],
        Kind::SkillRegistry if source_table == "skill_assignments" => &["target"],
        Kind::MessageIndex => &["recipient", "sender"],
        _ => &[],
    }
}

enum RowMapOutcome {
    Keep(u64),
    SkipMappedAgent,
}

fn apply_identity_map(
    imap_ctx: &IdentityMapCtx<'_>,
    kind: Kind,
    source_table: &str,
    cols: &[String],
    vals: &mut [SqlValue],
    seen_mapped_agents: &mut BTreeSet<String>,
    mut matched_keys: Option<&mut BTreeSet<String>>,
) -> RowMapOutcome {
    let Some(imap) = imap_ctx.map else {
        return RowMapOutcome::Keep(0);
    };
    if imap.label_map.is_empty() {
        return RowMapOutcome::Keep(0);
    }
    if kind == Kind::Agents {
        if let Some(i) = cols.iter().position(|c| c == "label")
            && let Some(raw) = as_text(vals.get(i))
            && let Some(target) = imap.label_map.get(raw)
        {
            if let Some(keys) = matched_keys.as_deref_mut() {
                keys.insert(raw.to_string());
            }
            let folded = target.to_ascii_lowercase();
            if imap_ctx.existing_source_agents.contains(&folded) || !seen_mapped_agents.insert(folded) {
                return RowMapOutcome::SkipMappedAgent;
            }
            vals[i] = SqlValue::Text(target.clone());
            return RowMapOutcome::Keep(1);
        }
        return RowMapOutcome::Keep(0);
    }
    if kind == Kind::SkillRegistry
        && source_table == "skill_assignments"
        && as_text(col_value(cols, vals, "target_type")) != Some("agent")
    {
        return RowMapOutcome::Keep(0);
    }
    let mut remapped = 0u64;
    for &col in agent_label_columns(kind, source_table) {
        if let Some(i) = cols.iter().position(|c| c == col)
            && let Some(raw) = as_text(vals.get(i))
            && let Some(target) = imap.label_map.get(raw)
        {
            if let Some(keys) = matched_keys.as_deref_mut() {
                keys.insert(raw.to_string());
            }
            vals[i] = SqlValue::Text(target.clone());
            remapped += 1;
        }
    }
    RowMapOutcome::Keep(remapped)
}

/// Every refusal that depends only on the source and the target as they are
/// now. It runs before the first write, so a refused import leaves the target
/// untouched.
fn check_target(
    src: &Connection,
    db: &Db,
    report: &Report,
    opts: &Options,
    imap_ctx: &IdentityMapCtx<'_>,
) -> anyhow::Result<()> {
    if !report.org_scoped_rows.is_empty() && !opts.drop_org_scope {
        let per_table: Vec<String> =
            report.org_scoped_rows.iter().map(|(t, n)| format!("{t}: {n}")).collect();
        bail!(
            "source rows carry an org_id ({}), and ua-rust has no tenant scope, so importing would silently \
             drop that boundary; refusing (nothing was written). Pass --drop-org-scope to import anyway",
            per_table.join(", ")
        );
    }
    check_registered_labels(db, imap_ctx)?;
    for map in MAPS {
        let Some(rep) = report.tables.iter().find(|t| t.table == map.source).filter(|t| t.present) else {
            continue;
        };
        match map.kind {
            Kind::Ledger => check_ledger_target(src, db, rep.last_key)?,
            Kind::TaskHolds => {
                check_source_active_holds(src, rep.last_key)?;
                check_key_overlap(src, db, map, rep.last_key, imap_ctx)?;
            }
            Kind::ProjectRepoBindings => {
                check_source_bindings_overlap(src, db, map, rep.last_key)?;
                check_key_overlap(src, db, map, rep.last_key, imap_ctx)?;
            }
            Kind::TaskDependencies => check_task_dependencies_overlap(src, db, map, rep.last_key)?,
            Kind::GoalLinks => check_goal_links_overlap(src, db, map, rep.last_key)?,
            _ => check_key_overlap(src, db, map, rep.last_key, imap_ctx)?,
        }
    }
    Ok(())
}

fn check_source_active_holds(src: &Connection, last: i64) -> anyhow::Result<()> {
    let cols = columns(src, "task_holds")?;
    if !cols.iter().any(|c| c == "root_task_id") || !cols.iter().any(|c| c == "status") {
        return Ok(());
    }
    let sql = "SELECT root_task_id, COUNT(*) FROM task_holds \
               WHERE rowid > ?1 AND root_task_id IS NOT NULL AND status = 'active' \
               GROUP BY root_task_id HAVING COUNT(*) > 1 LIMIT 1";
    if let Some((root_id, n)) =
        src.query_row(sql, [last], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))).optional()?
    {
        bail!(
            "source task_holds has {n} active holds for root_task_id {root_id}; ua-rust allows at most one active \
             hold per root (nothing was written)"
        );
    }
    Ok(())
}

fn check_source_bindings_overlap(src: &Connection, db: &Db, map: &TableMap, last: i64) -> anyhow::Result<()> {
    let plan = plan_table(src, db, map)?;
    if !plan.cols.iter().any(|c| c == "project") {
        return Ok(());
    }
    let sel =
        format!("SELECT {} FROM {} WHERE rowid > ?1 ORDER BY rowid", select_list(&plan.cols), q(map.source));
    let mut stmt = src.prepare(&sel)?;
    let mut rows = stmt.query([last])?;
    let mut seen = BTreeSet::new();
    while let Some(r) = rows.next()? {
        let vals = row_values(r, 0, plan.cols.len())?;
        if filter(map.kind, &plan.cols, &vals).is_some() {
            continue;
        }
        if let Some(slug) =
            as_text(col_value(&plan.cols, &vals, "project")).and_then(|s| check_slug("project", s).ok())
            && !seen.insert(slug.clone())
        {
            bail!(
                "source project_repo_bindings has duplicate project slug {slug:?} after trimming \
                 (nothing was written)"
            );
        }
    }
    Ok(())
}

/// The target ledger must hold exactly the rows this importer wrote so far,
/// and must not hold any `hash_v >= 2` rows (appending `hash_v = 1` imported
/// rows after `hash_v = 2` rows would downgrade the hash chain).
fn check_ledger_target(src: &Connection, db: &Db, last: i64) -> anyhow::Result<()> {
    let (target_max, has_v2): (Option<i64>, bool) = db.read(|c| {
        let max = c.query_row("SELECT MAX(seq) FROM event_log", [], |r| r.get(0))?;
        let v2 = ledger::has_hash_v_above(c, ledger::HASH_V1)?;
        Ok((max, v2))
    })?;
    if target_max.unwrap_or(0) > last {
        let extra =
            if has_v2 { " and downgrade the hash chain (target already holds hash_v >= 2 rows)" } else { "" };
        bail!(
            "target ledger already holds events this import did not write (max seq {} > imported {last}); \
             importing the Python ledger would interleave two histories{extra}. Import into a fresh database. \
             Catch-up imports only work before the Rust hub writes its own events (nothing was written)",
            target_max.unwrap_or(0)
        );
    }
    if has_v2 {
        bail!(
            "target ledger already holds hash_v >= 2 rows; importing hash_v = 1 rows would downgrade the \
             hash chain. Catch-up imports only work before the Rust hub writes its own events (nothing was written)"
        );
    }
    if last > 0 {
        let at_target: Option<(String, Option<String>)> = db.read(|c| {
            Ok(c.query_row("SELECT ulid, entry_hash FROM event_log WHERE seq = ?1", [last], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?)
        })?;
        let at_source: Option<(String, Option<String>)> = src
            .query_row("SELECT ulid, entry_hash FROM event_log WHERE rowid = ?1", [last], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        if at_target.is_none() || at_target != at_source {
            bail!(
                "the source ledger no longer matches the imported prefix at seq {last}; refusing to continue \
                 (nothing was written)"
            );
        }
    }
    Ok(())
}

fn check_task_dependencies_overlap(
    src: &Connection,
    db: &Db,
    map: &TableMap,
    last: i64,
) -> anyhow::Result<()> {
    let plan = plan_table(src, db, map)?;
    let sel = format!(
        "SELECT rowid, {} FROM {} WHERE rowid > ?1 ORDER BY rowid",
        select_list(&plan.cols),
        q(map.source)
    );
    let id_idx = plan.cols.iter().position(|c| c == "id");
    let mut stmt = src.prepare(&sel)?;
    let mut rows = stmt.query([last])?;
    let mut clash: Option<i64> = None;
    db.read(|c| {
        let mut probe = c.prepare(
            "SELECT 1 FROM graph_edges \
             WHERE kind = 'depends_on' AND json_extract(meta_json, '$.dependency_id') = ?1 LIMIT 1",
        )?;
        while let Some(r) = rows.next()? {
            let rowid: i64 = r.get(0)?;
            let vals = row_values(r, 1, plan.cols.len())?;
            let dep_id = id_idx
                .and_then(|i| match vals.get(i) {
                    Some(SqlValue::Integer(n)) => Some(*n),
                    _ => None,
                })
                .unwrap_or(rowid);
            if probe.exists([dep_id])? {
                clash = Some(dep_id);
                break;
            }
        }
        Ok(())
    })?;
    if let Some(dep_id) = clash {
        bail!(
            "graph_edges already holds a depends_on edge with dependency_id = {dep_id} that this import \
             would copy; the target must not hold rows with imported keys. Import into a fresh database \
             (nothing was written)"
        );
    }
    Ok(())
}

/// Refuse, before anything is written, when a source `task_goal_links` row
/// still to be copied names a task that already serves a goal in the target
/// (a live `serves_goal` edge from its task node).
fn check_goal_links_overlap(src: &Connection, db: &Db, map: &TableMap, last: i64) -> anyhow::Result<()> {
    let plan = plan_table(src, db, map)?;
    let sel = format!(
        "SELECT rowid, {} FROM {} WHERE rowid > ?1 ORDER BY rowid",
        select_list(&plan.cols),
        q(map.source)
    );
    let mut stmt = src.prepare(&sel)?;
    let mut rows = stmt.query([last])?;
    let mut clash: Option<i64> = None;
    db.read(|c| {
        let mut probe = c.prepare(
            "SELECT 1 FROM graph_edges e JOIN graph_nodes n ON n.org_id = e.org_id AND n.id = e.src_id \
             WHERE e.org_id = 'default' AND e.kind = 'serves_goal' AND e.valid_to IS NULL \
             AND n.kind = 'task' AND n.external_id = ?1 LIMIT 1",
        )?;
        while let Some(r) = rows.next()? {
            let vals = row_values(r, 1, plan.cols.len())?;
            if let Some(SqlValue::Integer(task_id)) = col_value(&plan.cols, &vals, "task_id")
                && probe.exists([task_id.to_string()])?
            {
                clash = Some(*task_id);
                break;
            }
        }
        Ok(())
    })?;
    if let Some(task_id) = clash {
        bail!(
            "graph_edges already holds a live serves_goal edge for task {task_id}, whose task_goal_links row this \
             import would copy; the target must not hold rows with imported keys. Import into a fresh database \
             (nothing was written)"
        );
    }
    Ok(())
}

/// The org-local name of a principal table (slice I4): agent labels and node
/// names are unique within an organization ignoring letter case (SQLite's
/// `NOCASE`, which folds ASCII only). The target probe is literal SQL per
/// table, never a `format!`ed column, so the label-key ratchet
/// (`ua-store/tests/label_key_guard.rs`) counts it: the importer must compare
/// names, because names are the data it imports.
struct PrincipalName {
    /// The name column, in the source and the target.
    col: &'static str,
    /// The default organization's target row holding the name in any case.
    target_variant: &'static str,
}

fn principal_name(kind: Kind) -> Option<PrincipalName> {
    match kind {
        Kind::Agents => Some(PrincipalName {
            col: "label",
            target_variant: "SELECT rowid, label FROM agents \
                             WHERE org_id = ?1 AND label = ?2 COLLATE NOCASE ORDER BY rowid LIMIT 1",
        }),
        Kind::Nodes => Some(PrincipalName {
            col: "node",
            target_variant: "SELECT rowid, node FROM nodes \
                             WHERE org_id = ?1 AND node = ?2 COLLATE NOCASE ORDER BY rowid LIMIT 1",
        }),
        _ => None,
    }
}

/// An agent or node name the import cannot store (slice I4), and which side
/// holds the clash.
enum NameClash {
    /// The target's default organization holds the name in some letter case.
    /// `copied_from` is the source row it was imported from, when this
    /// importer copied it (then the source holds both spellings).
    Target { s_rowid: i64, s_name: String, t_rowid: i64, t_name: SqlValue, copied_from: Option<i64> },
    /// Two source rows, neither in the target yet, spell one name two ways.
    Source { s_rowid: i64, s_name: String, e_rowid: i64, e_name: String },
}

impl NameClash {
    fn message(&self, table: &str) -> String {
        const FIX_SOURCE: &str = "Run `ua org identity-preflight --db <source> --names` to list the case-variant \
                                  pairs, rename or remove one row of each pair in the source hub, then import into \
                                  a fresh database (nothing was written)";
        match self {
            Self::Target { s_rowid, s_name, t_rowid, t_name, copied_from } => {
                let shown = as_text(Some(t_name)).map_or_else(|| format!("{t_name:?}"), |t| format!("{t:?}"));
                let how = if as_text(Some(t_name)) == Some(s_name.as_str()) {
                    "the same name"
                } else {
                    "a name that differs from it only in letter case"
                };
                match copied_from {
                    Some(e_rowid) => format!(
                        "{table} row with source rowid {s_rowid} ({s_name:?}) cannot be imported: target rowid \
                         {t_rowid} holds {shown}, which this importer copied from source rowid {e_rowid}, so the \
                         source holds both spellings and names are case-insensitive within an organization (the \
                         target is not the cause). {FIX_SOURCE}"
                    ),
                    None => format!(
                        "{table} row with source rowid {s_rowid} ({s_name:?}) cannot be imported: the target \
                         already holds {table} rowid {t_rowid} named {shown}, {how}, in the default organization, \
                         and names are case-insensitive within an organization (the target holds the clash, not \
                         the source). Import into a fresh database, or rename or remove target rowid {t_rowid} \
                         first (nothing was written)"
                    ),
                }
            }
            Self::Source { s_rowid, s_name, e_rowid, e_name } => format!(
                "{table} row with source rowid {s_rowid} ({s_name:?}) cannot be imported: the source holds source \
                 rowid {e_rowid} ({e_name:?}), whose name differs from it only in letter case, and names are \
                 case-insensitive within an organization (the target is not the cause). {FIX_SOURCE}"
            ),
        }
    }
}

/// Refuse when a source row still to be copied has the key of a row already in
/// the target. Rows at or below the resume key are this importer's own.
///
/// For agents and nodes the name is a key too, in any letter case (slice I4):
/// a clash with the target, or two spellings within the source, is refused
/// here, before anything is written, naming the side that holds it. Those
/// tables are scanned from the start so that a clash with a row this importer
/// already copied (a catch-up) is attributed to the source.
fn check_key_overlap(
    src: &Connection,
    db: &Db,
    map: &TableMap,
    last: i64,
    imap_ctx: &IdentityMapCtx<'_>,
) -> anyhow::Result<()> {
    let plan = plan_table(src, db, map)?;
    // Target primary key columns, and the source column that feeds each.
    let pk: Vec<String> = db.read(|c| {
        let mut stmt = c.prepare("SELECT name FROM pragma_table_info(?1) WHERE pk > 0 ORDER BY pk")?;
        let rows = stmt.query_map([map.target], |r| r.get::<_, String>(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    })?;
    // A key whose values come from copied columns, the default org, or the source rowid.
    let copied_targets = &plan.insert_cols[..plan.cols.len()];
    let mut keys: Vec<Vec<String>> = Vec::new();
    if !pk.is_empty()
        && pk.iter().all(|c| copied_targets.contains(c) || (map.kind.writes_default_org() && c == "org_id"))
    {
        keys.push(pk);
    }
    if let Some(r) = map.rowid_to {
        keys.push(vec![r.to_string()]);
    }
    let name = principal_name(map.kind);
    let name_idx = name.as_ref().map(|n| {
        keys.push(vec!["org_id".to_string(), n.col.to_string()]);
        keys.len() - 1
    });
    // Hub-wide on purpose: the one-active-hold index is keyed by the
    // hub-global root task id across every organization, so a clash in any
    // organization would fail the copy.
    let active_hold_probe_sql = (map.kind == Kind::TaskHolds)
        .then_some("SELECT 1 FROM task_holds WHERE root_task_id = ?1 AND status = 'active' LIMIT 1");
    // Hub-wide too, until slice I9: agent labels and node names are each one
    // hub-wide namespace, and since slices I8a and I8b no key says so.
    let held_col = match map.kind {
        Kind::Agents => Some(("label", HeldName::Agent)),
        Kind::Tokens => Some(("agent_label", HeldName::Agent)),
        Kind::Nodes => Some(("node", HeldName::Node)),
        _ => None,
    };
    if keys.is_empty() && active_hold_probe_sql.is_none() && held_col.is_none() {
        return Ok(());
    }
    let sel = format!(
        "SELECT rowid, {} FROM {} WHERE rowid > ?1 ORDER BY rowid",
        select_list(&plan.cols),
        q(map.source)
    );
    let probes: Vec<String> = keys
        .iter()
        .enumerate()
        .map(|(i, key)| {
            if let (Some(n), true) = (&name, Some(i) == name_idx) {
                return n.target_variant.to_string();
            }
            let cond = key
                .iter()
                .enumerate()
                .map(|(i, c)| format!("{} = ?{}", q(c), i + 1))
                .collect::<Vec<_>>()
                .join(" AND ");
            format!("SELECT 1 FROM {} WHERE {cond} LIMIT 1", q(map.target))
        })
        .collect();
    let mut stmt = src.prepare(&sel)?;
    let mut rows = stmt.query([if name.is_some() { 0 } else { last }])?;
    let mut clash: Option<(String, Vec<SqlValue>)> = None;
    let mut active_hold_clash: Option<SqlValue> = None;
    // Names of source rows this importer already copied (at or below the
    // resume key), exactly as written, and every source name seen so far,
    // folded as `NOCASE` folds: `(rowid, name)`.
    let mut copied_names: BTreeMap<String, i64> = BTreeMap::new();
    let mut seen_names: BTreeMap<String, (i64, String)> = BTreeMap::new();
    let mut seen_mapped_agents: BTreeSet<String> = BTreeSet::new();
    let mut name_clash: Option<NameClash> = None;
    let mut held_elsewhere: Option<(i64, String, HeldName)> = None;
    db.read(|c| {
        let mut prepared = probes.iter().map(|p| c.prepare(p)).collect::<Result<Vec<_>, _>>()?;
        let mut active_hold_probe = active_hold_probe_sql.map(|p| c.prepare(p)).transpose()?;
        'rows: while let Some(r) = rows.next()? {
            let rowid: i64 = r.get(0)?;
            let mut vals = row_values(r, 1, plan.cols.len())?;
            if filter(map.kind, &plan.cols, &vals).is_some() {
                continue;
            }
            if matches!(
                apply_identity_map(
                    imap_ctx,
                    map.kind,
                    map.source,
                    &plan.cols,
                    &mut vals,
                    &mut seen_mapped_agents,
                    None,
                ),
                RowMapOutcome::SkipMappedAgent
            ) {
                continue;
            }
            // A name that is not text is not compared here; the unique
            // index still refuses it at insert.
            let row_name = name.as_ref().and_then(|n| as_text(col_value(&plan.cols, &vals, n.col)));
            if rowid <= last {
                if let Some(n) = row_name {
                    copied_names.insert(n.to_string(), rowid);
                    seen_names.insert(n.to_ascii_lowercase(), (rowid, n.to_string()));
                }
                continue;
            }
            for (i, (key, probe)) in keys.iter().zip(prepared.iter_mut()).enumerate() {
                let kv: Vec<SqlValue> = if map.rowid_to == Some(key[0].as_str()) {
                    vec![SqlValue::Integer(rowid)]
                } else {
                    key.iter()
                        .map(|k| {
                            if map.kind.writes_default_org() && k == "org_id" {
                                return SqlValue::Text(ua_core::DEFAULT_ORG.into());
                            }
                            let raw = col_value(copied_targets, &vals, k).cloned().unwrap_or(SqlValue::Null);
                            if map.kind == Kind::ProjectRepoBindings
                                && k == "project"
                                && let Some(norm) =
                                    as_text(Some(&raw)).and_then(|s| check_slug("project", s).ok())
                            {
                                return SqlValue::Text(norm);
                            }
                            raw
                        })
                        .collect()
                };
                // A NULL key part never collides.
                if kv.contains(&SqlValue::Null) {
                    continue;
                }
                // The first column is the target rowid for the name probe; a
                // key probe selects a constant.
                let hit = probe
                    .query_row(params_from_iter(kv.iter()), |r| {
                        Ok((r.get::<_, SqlValue>(0)?, r.get::<_, SqlValue>(1).ok()))
                    })
                    .optional()?;
                if let Some((t_rowid, t_name)) = hit {
                    if Some(i) == name_idx
                        && let (Some(n), SqlValue::Integer(t_rowid)) = (row_name, t_rowid)
                    {
                        let t_name = t_name.unwrap_or(SqlValue::Null);
                        let copied_from = as_text(Some(&t_name)).and_then(|t| copied_names.get(t)).copied();
                        name_clash = Some(NameClash::Target {
                            s_rowid: rowid,
                            s_name: n.to_string(),
                            t_rowid,
                            t_name,
                            copied_from,
                        });
                    } else {
                        clash = Some((key.join(", "), kv));
                    }
                    break 'rows;
                }
            }
            if let Some(n) = row_name {
                let folded = n.to_ascii_lowercase();
                if let Some((e_rowid, e_name)) = seen_names.get(&folded) {
                    name_clash = Some(NameClash::Source {
                        s_rowid: rowid,
                        s_name: n.to_string(),
                        e_rowid: *e_rowid,
                        e_name: e_name.clone(),
                    });
                    break 'rows;
                }
                seen_names.insert(folded, (rowid, n.to_string()));
            }
            if let Some((col, what)) = held_col
                && let Some(name) = as_text(col_value(&plan.cols, &vals, col))
                && what.held_elsewhere(c, name)?
            {
                held_elsewhere = Some((rowid, name.to_string(), what));
                break 'rows;
            }
            if let Some(probe) = active_hold_probe.as_mut() {
                let eff_status = as_text(col_value(&plan.cols, &vals, "status"));
                if eff_status == Some("active")
                    && let Some(root_val) = col_value(&plan.cols, &vals, "root_task_id")
                    && *root_val != SqlValue::Null
                    && probe.exists([root_val])?
                {
                    active_hold_clash = Some(root_val.clone());
                    break 'rows;
                }
            }
        }
        Ok(())
    })?;
    if let Some((key, vals)) = clash {
        bail!(
            "{} already holds a row with key ({key}) = {vals:?} that this import would copy; the target must not \
             hold rows with imported keys. Import into a fresh database (nothing was written)",
            map.target
        );
    }
    if let Some(nc) = name_clash {
        // The same code as the copy's own refusal of an org-local name clash.
        return Err(UaError::conflict_code("name_taken", nc.message(map.target)).into());
    }
    if let Some((rowid, name, held)) = held_elsewhere {
        return Err(held_elsewhere_refusal(
            held,
            &format!("{} row with source rowid {rowid} ({name:?})", map.target),
            "Import into a fresh database",
        ));
    }
    if let Some(root) = active_hold_clash {
        bail!(
            "task_holds already holds an active hold for root_task_id = {root:?} that this import would copy; \
             the target must not hold rows with imported active holds. Import into a fresh database (nothing was written)"
        );
    }
    Ok(())
}

/// Refuse an identity map that would register, in the default organization, a
/// label an agent of another organization holds in the target.
fn check_registered_labels(db: &Db, imap_ctx: &IdentityMapCtx<'_>) -> anyhow::Result<()> {
    let Some(imap) = imap_ctx.map else { return Ok(()) };
    let held = db.read(|c| {
        for label in imap.register_retired.iter().chain(&imap.register_agents) {
            if agent_label_held_elsewhere(c, ua_core::DEFAULT_ORG, label)? {
                return Ok(Some(label.clone()));
            }
        }
        Ok(None)
    })?;
    match held {
        Some(label) => Err(held_elsewhere_refusal(
            HeldName::Agent,
            &format!("identity-map label {label:?}"),
            "Drop it from the identity map, or import into a fresh database",
        )),
        None => Ok(()),
    }
}

/// A name that is one hub-wide namespace until slice I9.
#[derive(Clone, Copy)]
enum HeldName {
    Agent,
    Node,
}

impl HeldName {
    /// Whether the target holds `name` outside the default organization.
    fn held_elsewhere(self, c: &Connection, name: &str) -> UaResult<bool> {
        match self {
            Self::Agent => agent_label_held_elsewhere(c, ua_core::DEFAULT_ORG, name),
            Self::Node => node_name_held_elsewhere(c, ua_core::DEFAULT_ORG, name),
        }
    }
}

/// The refusal of a name the target holds outside the default organization.
/// It does not name that organization.
fn held_elsewhere_refusal(held: HeldName, what: &str, fix: &str) -> anyhow::Error {
    let (holder, names) = match held {
        HeldName::Agent => {
            ("an agent of another organization in the target holds that label", "agent labels")
        }
        HeldName::Node => ("a node of another organization in the target holds that name", "node names"),
    };
    UaError::conflict_code(
        "name_taken",
        format!(
            "{what} cannot be imported: {holder}, and {names} are one hub-wide namespace. {fix} (nothing was \
             written)"
        ),
    )
    .into()
}

#[derive(Default)]
struct CopyEffects {
    task_runs_cleared: u64,
    task_runs_cleared_ids: Vec<i64>,
    binding_branches_cleared: u64,
    labels_remapped: u64,
    matched_label_keys: BTreeSet<String>,
}

fn copy_table(
    src: &Connection,
    db: &Db,
    source_hash: &str,
    plan: &Plan<'_>,
    batch: usize,
    rep: &mut TableReport,
    imap_ctx: &IdentityMapCtx<'_>,
) -> anyhow::Result<CopyEffects> {
    let map = plan.map;
    let select = format!(
        "SELECT rowid, {} FROM {} WHERE rowid > ?1 ORDER BY rowid LIMIT ?2",
        select_list(&plan.cols),
        q(map.source)
    );
    let marks = vec!["?"; plan.insert_cols.len()].join(", ");
    let insert =
        format!("INSERT INTO {} ({}) VALUES ({marks})", q(map.target), select_list(&plan.insert_cols));
    let seq_idx = plan.insert_cols.iter().position(|c| c == "event_seq");
    let ulid_idx = plan.insert_cols.iter().position(|c| c == "event_ulid");
    let id_idx = plan.cols.iter().position(|c| c == "id");
    let run_id_idx = plan.cols.iter().position(|c| c == "current_run_id");
    let run_agent_idx = plan.cols.iter().position(|c| c == "current_run_agent");
    let proj_idx = plan.cols.iter().position(|c| c == "project");
    let repo_idx = plan.cols.iter().position(|c| c == "repo");
    let branch_idx = plan.cols.iter().position(|c| c == "default_branch");
    let mut last_key = rep.last_key;
    let mut effects = CopyEffects::default();
    let mut seen_mapped_agents: BTreeSet<String> = BTreeSet::new();
    loop {
        let rows: Vec<(i64, Vec<SqlValue>)> = {
            let mut stmt = src.prepare_cached(&select)?;
            let rows = stmt.query_map(params![last_key, batch as i64], |r| {
                Ok((r.get::<_, i64>(0)?, row_values(r, 1, plan.cols.len())?))
            })?;
            rows.collect::<Result<_, _>>()?
        };
        let Some(&(batch_last, _)) = rows.last() else { break };
        let (
            copied,
            skipped,
            nulled,
            batch_runs_cleared,
            batch_run_ids,
            batch_branches_cleared,
            batch_labels_remapped,
            batch_matched_keys,
        ) = db
            .write(|tx| {
                tx.execute_batch("PRAGMA defer_foreign_keys = ON")?;
                let mut copied = 0u64;
                let mut skipped: BTreeMap<String, u64> = BTreeMap::new();
                let mut nulled = 0u64;
                let mut batch_runs_cleared = 0u64;
                let mut batch_run_ids = Vec::new();
                let mut batch_branches_cleared = 0u64;
                let mut batch_labels_remapped = 0u64;
                let mut batch_matched_keys: BTreeSet<String> = BTreeSet::new();
                'rows: for (rowid, mut vals) in rows {
                    if let Some(reason) = filter(map.kind, &plan.cols, &vals) {
                        bump(&mut skipped, reason);
                        continue;
                    }
                    match apply_identity_map(
                        imap_ctx,
                        map.kind,
                        map.source,
                        &plan.cols,
                        &mut vals,
                        &mut seen_mapped_agents,
                        Some(&mut batch_matched_keys),
                    ) {
                        RowMapOutcome::SkipMappedAgent => {
                            bump(&mut skipped, "mapped_to_existing_agent");
                            continue;
                        }
                        RowMapOutcome::Keep(n) => {
                            batch_labels_remapped += n;
                        }
                    }
                    for r in map.refs {
                        if let Some(v) = col_value(&plan.cols, &vals, r.col).filter(|v| **v != SqlValue::Null)
                            && !exists(tx, r.table, r.key, v)?
                        {
                            bump(&mut skipped, format!("missing_{}", r.col));
                            continue 'rows;
                        }
                    }
                    if let Some(sr) = map.self_ref
                        && let Some(i) = plan.cols.iter().position(|c| c == sr.col)
                        && vals[i] != SqlValue::Null
                        && !exists(tx, sr.table, sr.key, &vals[i])?
                    {
                        // A forward reference is restored by `fix_self_ref`.
                        if !exists(src, map.source, sr.key, &vals[i])? {
                            nulled += 1;
                        }
                        vals[i] = SqlValue::Null;
                    }
                    if map.kind == Kind::Tasks {
                        let has_run = run_id_idx.is_some_and(|ri| vals[ri] != SqlValue::Null)
                            || run_agent_idx.is_some_and(|ai| vals[ai] != SqlValue::Null);
                        if has_run {
                            if let Some(ri) = run_id_idx {
                                vals[ri] = SqlValue::Null;
                            }
                            if let Some(ai) = run_agent_idx {
                                vals[ai] = SqlValue::Null;
                            }
                            let id_val = id_idx.map(|ii| vals[ii].clone());
                            record_cleared_task_run(
                                &mut batch_runs_cleared,
                                &mut batch_run_ids,
                                id_val.as_ref(),
                            );
                        }
                    }
                    if map.kind == Kind::Nodes
                        && let Some(i) = plan.cols.iter().position(|c| c == "facts_json")
                    {
                        vals[i] = SqlValue::Text("{}".into());
                    }
                    if map.kind == Kind::ProjectRepoBindings {
                        if let Some(pi) = proj_idx
                            && let Some(slug) =
                                as_text(Some(&vals[pi])).and_then(|s| check_slug("project", s).ok())
                        {
                            vals[pi] = SqlValue::Text(slug);
                        }
                        if let Some(ri) = repo_idx
                            && let Some(repo) = as_text(Some(&vals[ri])).and_then(|r| normalize_repo(r).ok())
                        {
                            vals[ri] = SqlValue::Text(repo);
                        }
                        if let Some(bi) = branch_idx {
                            match normalize_binding_branch(&vals[bi]) {
                                BranchNorm::Keep(v) => vals[bi] = v,
                                BranchNorm::ClearedInvalid => {
                                    vals[bi] = SqlValue::Null;
                                    batch_branches_cleared += 1;
                                }
                            }
                        }
                    }
                    if map.kind == Kind::GoalLinks {
                        // The default organization's links are graph edges.
                        let int = |name: &str| match col_value(&plan.cols, &vals, name) {
                            Some(SqlValue::Integer(i)) => Some(*i),
                            _ => None,
                        };
                        let (Some(task_id), Some(goal_id)) = (int("task_id"), int("goal_id")) else {
                            bump(&mut skipped, "invalid_link");
                            continue;
                        };
                        match ua_tools::families::tasks::import_legacy_link(
                            tx,
                            task_id,
                            goal_id,
                            as_text(col_value(&plan.cols, &vals, "linked_by")),
                            as_text(col_value(&plan.cols, &vals, "linked_at")),
                            &format!("import:{source_hash}"),
                        )? {
                            None => copied += 1,
                            Some(reason) => bump(&mut skipped, reason),
                        }
                        continue;
                    }
                    if map.rowid_to.is_some() {
                        vals.push(SqlValue::Integer(rowid));
                    }
                    if plan.append_event_seq {
                        vals.push(SqlValue::Null);
                    }
                    if matches!(map.kind, Kind::MemoryEmbeddings | Kind::MemoryChunks) {
                        let copied_targets = &plan.insert_cols[..plan.cols.len()];
                        let dim = match col_value(copied_targets, &vals, "embedding") {
                            Some(SqlValue::Blob(b)) => (b.len() / 4) as i64,
                            _ => 0,
                        };
                        let raw_model = as_text(col_value(copied_targets, &vals, "model"))
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("unknown");
                        let stale_model = SqlValue::Text(format!("import:{raw_model}"));
                        let dim_val = SqlValue::Integer(dim);
                        let empty_sha = SqlValue::Text(String::new());
                        let updated_at = as_text(col_value(copied_targets, &vals, "updated_at"))
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(|s| SqlValue::Text(s.to_string()))
                            .unwrap_or_else(|| SqlValue::Text(ua_core::time::now()));

                        let value_for = |col: &str| match col {
                            "model" => stale_model.clone(),
                            "dim" => dim_val.clone(),
                            "content_sha" => empty_sha.clone(),
                            "updated_at" => updated_at.clone(),
                            _ => SqlValue::Null,
                        };
                        for col in ["model", "dim", "content_sha", "updated_at"] {
                            if let Some(pos) = copied_targets.iter().position(|c| c == col) {
                                vals[pos] = value_for(col);
                            }
                        }
                        for &col in &plan.append_vector_cols {
                            vals.push(value_for(col));
                        }
                    }
                    if map.kind.writes_default_org() {
                        vals.push(SqlValue::Text(ua_core::DEFAULT_ORG.into()));
                    }
                    if plan.append_memory_visibility {
                        vals.push(SqlValue::Text("org".into()));
                    }
                    if let (Some(si), Some(ui)) = (seq_idx, ulid_idx)
                        && map.kind == Kind::MessageIndex
                    {
                        let seq: Option<i64> = tx
                            .query_row("SELECT seq FROM event_log WHERE ulid = ?1", [&vals[ui]], |r| r.get(0))
                            .optional()?;
                        match seq {
                            Some(s) => vals[si] = SqlValue::Integer(s),
                            None => {
                                bump(&mut skipped, "missing_event");
                                continue;
                            }
                        }
                    }
                    if map.kind == Kind::TaskDependencies {
                        let dep_id = id_idx
                            .and_then(|i| match vals.get(i) {
                                Some(SqlValue::Integer(n)) => Some(*n),
                                _ => None,
                            })
                            .unwrap_or(rowid);
                        let Some(SqlValue::Integer(task_id)) = col_value(&plan.cols, &vals, "task_id") else {
                            bump(&mut skipped, "invalid_task_id");
                            continue;
                        };
                        let Some(SqlValue::Integer(depends_on_task_id)) =
                            col_value(&plan.cols, &vals, "depends_on_task_id")
                        else {
                            bump(&mut skipped, "invalid_depends_on_task_id");
                            continue;
                        };
                        let created_by = as_text(col_value(&plan.cols, &vals, "created_by")).unwrap_or("");
                        let created_at = as_text(col_value(&plan.cols, &vals, "created_at")).unwrap_or("");
                        match ua_tools::families::tasks::import_task_dependency(
                            tx,
                            dep_id,
                            *task_id,
                            *depends_on_task_id,
                            created_by,
                            created_at,
                        )? {
                            None => copied += 1,
                            Some(reason) => bump(&mut skipped, reason),
                        }
                        continue;
                    }
                    tx.execute(&insert, params_from_iter(vals.iter())).map_err(|e| {
                        // The org-local, case-insensitive name keys (slice I4
                        // of docs/identity-migration.md): the source spells
                        // one agent label or node name two ways. Say so; the
                        // generic cause below would blame the target.
                        let text = e.to_string();
                        if text.contains("agents.org_id, agents.label")
                            || text.contains("nodes.org_id, nodes.node")
                        {
                            return UaError::conflict_code(
                                "name_taken",
                                format!(
                                    "{} row with source rowid {rowid} could not be stored: the source holds \
                                     an earlier row whose name differs from it only in letter case, and \
                                     names are case-insensitive within an organization (the target is not \
                                     the cause). Run `ua org identity-preflight --db <source> --names` to \
                                     list the case-variant pairs, rename or remove one row of each pair in \
                                     the source hub, then import into a fresh database",
                                    map.target
                                ),
                            );
                        }
                        UaError::conflict(format!(
                            "{} row with source rowid {rowid} could not be stored: {e}; \
                             the target must not already hold rows with imported keys",
                            map.target
                        ))
                    })?;
                    copied += 1;
                }
                let n_skipped: u64 = skipped.values().sum();
                save_state(tx, source_hash, map.source, batch_last, copied, n_skipped)?;
                Ok((
                    copied,
                    skipped,
                    nulled,
                    batch_runs_cleared,
                    batch_run_ids,
                    batch_branches_cleared,
                    batch_labels_remapped,
                    batch_matched_keys,
                ))
            })
            .with_context(|| format!("importing {}", map.source))?;
        rep.copied += copied;
        rep.total_copied += copied;
        rep.total_skipped += skipped.values().sum::<u64>();
        rep.dangling_refs_nulled += nulled;
        effects.task_runs_cleared += batch_runs_cleared;
        for id in batch_run_ids {
            if effects.task_runs_cleared_ids.len() < MAX_REPORTED_TASK_RUN_IDS {
                effects.task_runs_cleared_ids.push(id);
            }
        }
        effects.binding_branches_cleared += batch_branches_cleared;
        effects.labels_remapped += batch_labels_remapped;
        effects.matched_label_keys.extend(batch_matched_keys);
        for (k, v) in skipped {
            *rep.skipped.entry(k).or_default() += v;
        }
        last_key = batch_last;
        rep.last_key = batch_last;
    }
    Ok(effects)
}

/// Restore self-references that pointed forward when their row was copied.
fn fix_self_ref(src: &Connection, db: &Db, map: &TableMap, sr: Ref) -> anyhow::Result<()> {
    let sql =
        format!("SELECT {}, {} FROM {} WHERE {} IS NOT NULL", q(sr.key), q(sr.col), q(map.source), q(sr.col));
    let pairs: Vec<(SqlValue, SqlValue)> = {
        let mut stmt = src.prepare(&sql)?;
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?
    };
    if pairs.is_empty() {
        return Ok(());
    }
    let update = format!(
        "UPDATE {t} SET {c} = ?2 WHERE {k} = ?1 AND {c} IS NULL AND EXISTS (SELECT 1 FROM {t} WHERE {k} = ?2)",
        t = q(map.target),
        c = q(sr.col),
        k = q(sr.key)
    );
    db.write(|tx| {
        for (key, val) in &pairs {
            tx.execute(&update, [key, val])?;
        }
        Ok(())
    })
    .with_context(|| format!("restoring {}.{}", map.target, sr.col))
}

fn has_sqlite_sequence(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_sequence')",
        [],
        |r| r.get(0),
    )
}

/// Raise a non-ledger target AUTOINCREMENT table's `sqlite_sequence` counter
/// to at least the source's counter so post-cutover inserts never reuse a
/// deleted or skipped id (for example, a deleted task id still referenced by
/// an active `task_holds.root_task_id`, or a skipped approval id).
///
/// Never touches `event_log`, never lowers an existing target sequence or
/// `MAX(rowid)`, never creates duplicate `sqlite_sequence` rows, and skips
/// target tables that do not use `AUTOINCREMENT`.
fn carry_sqlite_sequence(src: &Connection, db: &Db, map: &TableMap) -> anyhow::Result<()> {
    let source_seq: Option<i64> = src.query_row(
        "SELECT MAX(seq) FROM sqlite_sequence WHERE name = ?1 AND typeof(seq) = 'integer'",
        [map.source],
        |r| r.get(0),
    )?;
    let Some(source_seq) = source_seq.filter(|&s| s > 0) else {
        return Ok(());
    };
    db.write(|tx| {
        let target_is_autoinc: bool = tx
            .query_row(
                "SELECT COALESCE(upper(sql), '') FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [map.target],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .is_some_and(|sql| sql.contains("AUTOINCREMENT") && !sql.contains("WITHOUT ROWID"));
        if !target_is_autoinc {
            return Ok(());
        }
        let max_rowid: i64 =
            tx.query_row(&format!("SELECT COALESCE(MAX(rowid), 0) FROM {}", q(map.target)), [], |r| {
                r.get(0)
            })?;
        let (existing_seq, row_count): (Option<i64>, i64) = tx.query_row(
            "SELECT MAX(seq), COUNT(*) FROM sqlite_sequence WHERE name = ?1",
            [map.target],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let floor = existing_seq.unwrap_or(0).max(max_rowid);
        if source_seq > floor {
            if row_count == 0 {
                tx.execute(
                    "INSERT INTO sqlite_sequence (name, seq) VALUES (?1, ?2)",
                    params![map.target, source_seq],
                )?;
            } else {
                tx.execute(
                    "UPDATE sqlite_sequence SET seq = ?1 WHERE name = ?2",
                    params![source_seq, map.target],
                )?;
            }
        }
        Ok(())
    })
    .with_context(|| format!("carrying sqlite_sequence for {}", map.target))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// The ledger.

/// One source ledger row, with every hashed column as exact text.
struct SrcEvent {
    seq: i64,
    f: [Option<String>; 10],
}

impl SrcEvent {
    fn get(&self, name: &str) -> Option<&str> {
        LEDGER_COLUMNS.iter().position(|c| *c == name).and_then(|i| self.f[i].as_deref())
    }
}

const REQUIRED: [&str; 4] = ["ulid", "channel", "payload", "created_at"];

fn ledger_select(after: bool) -> String {
    let cols = LEDGER_COLUMNS.join(", ");
    if after {
        format!("SELECT rowid, {cols} FROM event_log WHERE rowid > ?1 ORDER BY rowid LIMIT ?2")
    } else {
        format!("SELECT rowid, {cols} FROM event_log ORDER BY rowid")
    }
}

/// Read a row, refusing any value that is not stored as exact text.
fn read_event(r: &Row<'_>) -> rusqlite::Result<Result<SrcEvent, (i64, String)>> {
    let seq: i64 = r.get(0)?;
    let mut f: [Option<String>; 10] = Default::default();
    for (i, name) in LEDGER_COLUMNS.iter().enumerate() {
        let v = match r.get_ref(i + 1)? {
            ValueRef::Null => None,
            ValueRef::Text(b) => match std::str::from_utf8(b) {
                Ok(s) => Some(s.to_string()),
                Err(_) => return Ok(Err((seq, format!("{name} is not valid UTF-8 text")))),
            },
            other => {
                return Ok(Err((
                    seq,
                    format!(
                        "{name} is stored as {:?}, not text; it cannot be copied byte-exactly",
                        other.data_type()
                    ),
                )));
            }
        };
        if v.is_none() && REQUIRED.contains(name) {
            return Ok(Err((seq, format!("{name} is NULL"))));
        }
        f[i] = v;
    }
    Ok(Ok(SrcEvent { seq, f }))
}

/// Walks the chain the way the Python verifier does: unhashed rows are
/// allowed only before the first hashed row.
struct Chain {
    head: Option<String>,
}

impl Chain {
    fn check(&mut self, ev: &SrcEvent) -> Result<bool, String> {
        let Some(entry) = ev.get("entry_hash") else {
            return if self.head.is_some() {
                Err("unhashed row after the hash chain started".into())
            } else {
                Ok(false)
            };
        };
        let want = self.head.as_deref().unwrap_or(GENESIS_HASH);
        let prev = ev.get("prev_hash");
        if prev != Some(want) {
            return Err("prev_hash does not link to the previous entry".into());
        }
        let recomputed = ledger::compute_entry_hash(
            prev,
            ev.get("ulid").unwrap_or_default(),
            ev.get("channel").unwrap_or_default(),
            ev.get("payload").unwrap_or_default(),
            ev.get("originator"),
            ev.get("episode_id"),
            ev.get("causal_parent_id"),
            ev.get("created_at").unwrap_or_default(),
            ev.get("dedupe_key"),
        );
        if recomputed != entry {
            return Err("entry_hash does not match the row contents".into());
        }
        self.head = Some(entry.to_string());
        Ok(true)
    }
}

fn verify_source_ledger(src: &Connection, present: bool) -> anyhow::Result<SourceLedgerReport> {
    let mut rep = SourceLedgerReport { ok: true, ..SourceLedgerReport::default() };
    if !present {
        return Ok(rep);
    }
    let mut stmt = src.prepare(&ledger_select(false))?;
    let mut rows = stmt.query([])?;
    let mut chain = Chain { head: None };
    while let Some(r) = rows.next()? {
        rep.rows += 1;
        let checked = read_event(r)?.and_then(|ev| chain.check(&ev).map_err(|e| (ev.seq, e)));
        match checked {
            Ok(true) => rep.checked += 1,
            Ok(false) => rep.unhashed += 1,
            Err((seq, reason)) => {
                rep.ok = false;
                rep.first_bad_seq = Some(seq);
                rep.reason = Some(reason);
                break;
            }
        }
    }
    Ok(rep)
}

fn copy_ledger(
    src: &Connection,
    db: &Db,
    source_hash: &str,
    batch: usize,
    rep: &mut TableReport,
) -> anyhow::Result<()> {
    let last = rep.last_key;
    let pending = count(src, "SELECT COUNT(*) FROM event_log WHERE rowid > ?1", [last])?;
    if pending == 0 {
        return Ok(());
    }
    // `check_target` already proved the target ledger is exactly the imported
    // prefix; only its chain head is needed to continue.
    let target_head: Option<String> = db.read(|c| {
        Ok(c.query_row(
            "SELECT entry_hash FROM event_log WHERE entry_hash IS NOT NULL ORDER BY seq DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?)
    })?;
    let mut chain = Chain { head: target_head };
    let select = ledger_select(true);
    let insert = format!(
        "INSERT INTO event_log (seq, {}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        LEDGER_COLUMNS.join(", ")
    );
    let mut cursor = last;
    loop {
        let rows: Vec<Result<SrcEvent, (i64, String)>> = {
            let mut stmt = src.prepare_cached(&select)?;
            let rows = stmt.query_map(params![cursor, batch as i64], read_event)?;
            rows.collect::<Result<_, _>>()?
        };
        let Some(batch_last) = rows.last().map(|r| match r {
            Ok(ev) => ev.seq,
            Err((seq, _)) => *seq,
        }) else {
            break;
        };
        let copied = db
            .write(|tx| {
                // Re-check inside the write transaction: the target ledger must
                // still hold no `hash_v >= 2` rows and end exactly where this
                // import left it. Another writer appending in between would
                // interleave two histories or downgrade the hash chain.
                if ledger::has_hash_v_above(tx, ledger::HASH_V1)? {
                    return Err(UaError::conflict(
                        "target ledger holds hash_v >= 2 rows; importing hash_v = 1 rows would downgrade \
                         the hash chain",
                    ));
                }
                let target_max: Option<i64> =
                    tx.query_row("SELECT MAX(seq) FROM event_log", [], |r| r.get(0))?;
                let expected = (cursor > 0).then_some(cursor);
                if target_max != expected {
                    return Err(UaError::conflict(format!(
                        "the target ledger changed during the import (last seq {target_max:?}, expected \
                         {expected:?}); stop every hub process and retry"
                    )));
                }
                let mut n = 0u64;
                let mut unhashed = 0u64;
                for row in &rows {
                    let ev = row.as_ref().map_err(|(seq, why)| {
                        UaError::conflict(format!(
                            "source event seq {seq}: {why}; refusing to rewrite history"
                        ))
                    })?;
                    let hashed = chain.check(ev).map_err(|why| {
                        UaError::conflict(format!(
                            "source event seq {}: {why}; refusing to rewrite history",
                            ev.seq
                        ))
                    })?;
                    unhashed += u64::from(!hashed);
                    let mut vals: Vec<SqlValue> = vec![SqlValue::Integer(ev.seq)];
                    vals.extend(ev.f.iter().map(|v| v.clone().map_or(SqlValue::Null, SqlValue::Text)));
                    tx.execute(&insert, params_from_iter(vals.iter())).map_err(|e| {
                        UaError::conflict(format!("source event seq {} could not be stored: {e}", ev.seq))
                    })?;
                    n += 1;
                }
                // The legacy prefix is part of the record verify checks it
                // against, written with the rows it counts.
                ledger::record_legacy_prefix(tx, unhashed)?;
                save_state(tx, source_hash, "event_log", batch_last, n, 0)?;
                Ok(n)
            })
            .context("importing event_log")?;
        rep.copied += copied;
        rep.total_copied += copied;
        rep.last_key = batch_last;
        cursor = batch_last;
    }
    Ok(())
}
