//! Checkpoint-time export snapshot (`docs/evidence-export.md`, Determinism).
//!
//! A bundle's `withheld.json` counts and an `org` bundle's dense ordinals come
//! from live tables that later deletes change (an expired-session purge, a
//! deleted task). So the exporter reads them from a snapshot frozen once per
//! checkpoint: re-exporting a checkpoint after deletes stays byte-identical.
//!
//! The snapshot records, for rows at or before the checkpoint's cutoff:
//! - the timestamps of rows in each withheld table (scoped to the
//!   organization for an `org` checkpoint), so any export window can be
//!   counted from it;
//! - the `message_index` rows (ulid, seq, timestamp);
//! - for an `org` checkpoint, the organization's task, approval and
//!   deliverable ids in ascending order, whose positions are the ordinals.
//!
//! `snapshot_checkpoint` writes it (append-only); `export_bundle` uses it when
//! present and otherwise captures the same data live.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use ua_core::{DEFAULT_ORG, UaError, UaResult};

use crate::SchemaPart;
use crate::evidence::{Checkpoint, CheckpointClass, checkpoint_get};
use crate::ledger::GENESIS_HASH;

use super::canonical::to_canonical_bytes;
use super::egress::{
    CLASS_APPROVALS_IN_DEFAULT_LEDGER, CLASS_AUTH_TOKENS, CLASS_DELIVERABLES_IN_DEFAULT_LEDGER,
    CLASS_MANAGED_SECRETS, CLASS_PASSKEYS, CLASS_PRIVATE_MESSAGES, CLASS_PROVIDER_CREDENTIALS,
    CLASS_SESSION_CREDENTIALS,
};
use super::{cmp_ts, normalize_ts_utc};

/// The snapshot table. Append-only: one row per checkpoint, never updated,
/// deleted or replaced (`INSERT OR REPLACE` and `REPLACE` are refused by the
/// `BEFORE INSERT` trigger, which fires before SQLite's conflict resolution),
/// and never written for a checkpoint that does not exist. The snapshot also
/// records its checkpoint's class, organization and digest, and the exporter
/// refuses a snapshot that does not match the checkpoint it exports.
pub const EXPORT_SNAPSHOT_PART: SchemaPart = SchemaPart {
    name: "evidence_bundle_snapshot.v1",
    sql: "
CREATE TABLE IF NOT EXISTS evidence_export_snapshot (
    checkpoint_id TEXT PRIMARY KEY,
    snapshot TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS evidence_export_snapshot_no_update BEFORE UPDATE ON evidence_export_snapshot
BEGIN SELECT RAISE(ABORT, 'evidence export snapshots are append-only'); END;
CREATE TRIGGER IF NOT EXISTS evidence_export_snapshot_no_delete BEFORE DELETE ON evidence_export_snapshot
BEGIN SELECT RAISE(ABORT, 'evidence export snapshots are append-only'); END;
",
};

/// Insert guards on the snapshot table, added after
/// `evidence_bundle_snapshot.v1` shipped on this branch (released parts are
/// immutable). `BEFORE INSERT` triggers fire before SQLite's conflict
/// resolution, so they refuse:
/// - an insert whose `checkpoint_id` already exists (`INSERT OR REPLACE` and
///   `REPLACE` on the primary key);
/// - an insert whose explicit `rowid` already exists (a `REPLACE` that
///   conflicts on the implicit rowid would delete the guarded row without
///   firing a `DELETE` trigger, because `recursive_triggers` is off);
/// - a snapshot for a checkpoint that does not exist.
pub const EXPORT_SNAPSHOT_GUARDS_PART: SchemaPart = SchemaPart {
    name: "evidence_bundle_snapshot.v2.insert_guards",
    sql: "
CREATE TRIGGER IF NOT EXISTS evidence_export_snapshot_no_replace BEFORE INSERT ON evidence_export_snapshot
WHEN EXISTS (SELECT 1 FROM evidence_export_snapshot WHERE checkpoint_id = NEW.checkpoint_id)
BEGIN SELECT RAISE(ABORT, 'evidence export snapshots are append-only'); END;
CREATE TRIGGER IF NOT EXISTS evidence_export_snapshot_no_rowid_replace BEFORE INSERT ON evidence_export_snapshot
WHEN EXISTS (SELECT 1 FROM evidence_export_snapshot WHERE rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'evidence export snapshots are append-only'); END;
CREATE TRIGGER IF NOT EXISTS evidence_export_snapshot_needs_checkpoint BEFORE INSERT ON evidence_export_snapshot
WHEN NOT EXISTS (SELECT 1 FROM evidence_checkpoint WHERE checkpoint_id = NEW.checkpoint_id)
BEGIN SELECT RAISE(ABORT, 'an evidence export snapshot needs its checkpoint'); END;
",
};

/// A rowid guard on UPDATE for the snapshot table, alongside
/// `evidence_key_store.v5.no_rowid_update` for the checkpoint and key tables.
/// The v1 `no_update` trigger already refuses every UPDATE; this one names the
/// `UPDATE OR REPLACE ... SET rowid` eviction explicitly, so the guard holds
/// on its own.
pub const EXPORT_SNAPSHOT_ROWID_UPDATE_PART: SchemaPart = SchemaPart {
    name: "evidence_bundle_snapshot.v3.no_rowid_update",
    sql: "
CREATE TRIGGER IF NOT EXISTS evidence_export_snapshot_no_rowid_update BEFORE UPDATE ON evidence_export_snapshot
WHEN OLD.rowid IS NOT NEW.rowid
BEGIN SELECT RAISE(ABORT, 'evidence export snapshots are append-only'); END;
",
};

/// Snapshot format tag.
pub const SNAPSHOT_FORMAT: &str = "ua.evidence.export_snapshot.v3";
/// The first snapshot format (no checkpoint binding). Refused at load: it
/// cannot be bound to its checkpoint, and the append-only table cannot be
/// re-captured in place.
pub const SNAPSHOT_FORMAT_V1: &str = "ua.evidence.export_snapshot.v1";
/// The second snapshot format (no frozen artifact run facts or checkpoint
/// owners). Refused at load for the same reason as v1.
pub const SNAPSHOT_FORMAT_V2: &str = "ua.evidence.export_snapshot.v2";

/// One `message_index` row as the snapshot keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotMessageRow {
    pub ulid: Option<String>,
    pub seq: Option<i64>,
    pub created_at: Option<String>,
}

/// One resolved approval withheld in the default ledger
/// (`approvals_in_default_ledger`), carrying the resolved event's ledger `seq`
/// when known (`None` for legacy rows without a resolved event) so incremental
/// bundles can bound it by `(start_seq, end_seq]` instead of timestamp alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotApprovalStamp {
    pub seq: Option<i64>,
    pub created_at: String,
}

/// The frozen export inputs for one checkpoint.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportSnapshot {
    pub format: String,
    /// The checkpoint this snapshot belongs to: its class, organization and
    /// digest. A snapshot whose binding disagrees is never used.
    pub class: String,
    pub org_id: Option<String>,
    pub checkpoint_digest: String,
    pub cutoff_ts: String,
    /// Withheld class -> normalized timestamps of its rows at or before
    /// `cutoff_ts`, ascending.
    pub withheld_rows: BTreeMap<String, Vec<String>>,
    /// Per-approval stamps for `approvals_in_default_ledger` with optional
    /// ledger `seq` (present on new `v3` snapshots when non-empty; older `v3`
    /// snapshots without this field fall back to `withheld_rows`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub withheld_approval_stamps: Vec<SnapshotApprovalStamp>,
    /// Per-revision stamps for `deliverables_in_default_ledger` with ledger
    /// `seq` (present on new `v3` snapshots when non-empty; older `v3`
    /// snapshots without this field default to empty).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub withheld_deliverable_stamps: Vec<SnapshotApprovalStamp>,
    pub message_rows: Vec<SnapshotMessageRow>,
    /// `org` checkpoints: the organization's ids, ascending. An id's ordinal
    /// is its 1-based position.
    pub task_ids: Vec<i64>,
    pub approval_ids: Vec<i64>,
    pub deliverable_ids: Vec<i64>,
    /// Deliverable revision ids with a live (not cancelled) release at
    /// capture, in scope; ascending. Tells "unreleased" from "a release this
    /// bundle cannot show" without reading live tables at export.
    pub release_revision_ids: Vec<i64>,
    /// Approval ids, in scope and resolved at or before the cutoff, whose
    /// resolver was their requester at capture; ascending. The ledger records
    /// `null` labels for other organizations, so a `hub` bundle's
    /// `resolver_is_requester` for them comes from here (hub-asserted).
    pub self_resolved_approval_ids: Vec<i64>,
    /// Approval ids, in scope and resolved at or before the cutoff, whose
    /// legacy redacted decision could not prove `resolver_is_requester`
    /// because the live `approvals` row no longer reflects that decision;
    /// ascending. Kept per-approval so fresh checkpoints and export windows
    /// that do not emit a receipt for these approvals still succeed, while any
    /// export that needs the fact fails closed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub indeterminate_self_resolved_approval_ids: Vec<i64>,
    /// Per approval resolved at or before the cutoff, in scope: the receipt
    /// fields the hub can rewrite after the resolution (`approvals.payload`
    /// loses relay text; `approvals.run_id` is linked by dispatch), frozen.
    pub approval_facts: BTreeMap<i64, SnapshotApprovalFacts>,
    /// `org` checkpoints: the organization's ids in tables whose ledger
    /// events carry no `org_id` (`agent_tokens`, `session_credentials`,
    /// `agent_sessions`, and `evidence_checkpoint`, where a `hub` checkpoint
    /// counts as the default organization's), ascending. A
    /// default-organization bundle stubs a row whose owner is not proven
    /// (`row_owner`).
    pub owned_ids: BTreeMap<String, Vec<String>>,
    /// Per deliverable revision recorded at or before the cutoff, in scope:
    /// the dispatch run its artifact entry cites. `dispatch_runs` rows
    /// cascade away when their task is deleted, so they are frozen here.
    pub artifact_runs: BTreeMap<i64, SnapshotRunFacts>,
}

/// Frozen run facts for one deliverable revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotRunFacts {
    pub run_id: Option<String>,
    pub attempt: Option<i64>,
}

/// Frozen receipt facts for one approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotApprovalFacts {
    pub request_digest: String,
    pub run_id: Option<String>,
    pub attempt: Option<i64>,
}

fn ordinal_of(ids: &[i64], raw: i64) -> Option<i64> {
    ids.binary_search(&raw).ok().map(|i| i as i64 + 1)
}

impl ExportSnapshot {
    /// Whether this snapshot was captured for `cp`.
    pub fn is_for(&self, cp: &Checkpoint) -> bool {
        self.class == cp.class.as_str() && self.org_id == cp.org_id && self.checkpoint_digest == cp.digest()
    }

    pub fn has_live_release(&self, revision_id: i64) -> bool {
        self.release_revision_ids.binary_search(&revision_id).is_ok()
    }

    /// Whether the organization owns `id` in `table` (see `owned_ids`).
    pub fn owns(&self, table: &str, id: &str) -> bool {
        self.owned_ids.get(table).is_some_and(|ids| ids.binary_search_by(|x| x.as_str().cmp(id)).is_ok())
    }

    pub fn self_resolved(&self, approval_id: i64) -> bool {
        self.self_resolved_approval_ids.binary_search(&approval_id).is_ok()
    }

    pub fn self_resolved_indeterminate(&self, approval_id: i64) -> bool {
        self.indeterminate_self_resolved_approval_ids.binary_search(&approval_id).is_ok()
    }

    pub fn task_ordinal(&self, raw: i64) -> Option<i64> {
        ordinal_of(&self.task_ids, raw)
    }
    pub fn approval_ordinal(&self, raw: i64) -> Option<i64> {
        ordinal_of(&self.approval_ids, raw)
    }
    pub fn deliverable_ordinal(&self, raw: i64) -> Option<i64> {
        ordinal_of(&self.deliverable_ids, raw)
    }

    /// The frozen run facts of revision `revision_id`, if captured.
    pub fn artifact_run(&self, revision_id: i64) -> Option<&SnapshotRunFacts> {
        self.artifact_runs.get(&revision_id)
    }

    /// Withheld counts strictly inside `(start_excl_ts, cutoff_ts]` (and
    /// `(start_seq_excl, end_seq]` for `message_index` rows and withheld
    /// default-ledger approval stamps that carry a ledger `seq`), skipping
    /// message rows whose ledger events this bundle already counts as redacted
    /// stubs.
    pub fn withheld_in_window(
        &self,
        start_excl_ts: Option<&str>,
        cutoff_ts: &str,
        seq_bounds: Option<(i64, i64)>,
        already_redacted_ulids: &BTreeSet<String>,
    ) -> Vec<(String, u64)> {
        let mut out = Vec::new();
        let has_seq_approval_stamps = !self.withheld_approval_stamps.is_empty();
        for (class, stamps) in &self.withheld_rows {
            if class == CLASS_APPROVALS_IN_DEFAULT_LEDGER && has_seq_approval_stamps {
                continue;
            }
            let n = stamps.iter().filter(|ts| in_time_window(ts, start_excl_ts, cutoff_ts)).count() as u64;
            out.push((class.clone(), n));
        }
        if has_seq_approval_stamps {
            let approvals = self
                .withheld_approval_stamps
                .iter()
                .filter(|row| {
                    if let (Some((min_excl, max_incl)), Some(s)) = (seq_bounds, row.seq) {
                        s > min_excl && s <= max_incl
                    } else {
                        in_time_window(&row.created_at, start_excl_ts, cutoff_ts)
                    }
                })
                .count() as u64;
            out.push((CLASS_APPROVALS_IN_DEFAULT_LEDGER.to_string(), approvals));
        }
        if !self.withheld_deliverable_stamps.is_empty() {
            let deliverables = self
                .withheld_deliverable_stamps
                .iter()
                .filter(|row| {
                    if let (Some((min_excl, max_incl)), Some(s)) = (seq_bounds, row.seq) {
                        s > min_excl && s <= max_incl
                    } else {
                        in_time_window(&row.created_at, start_excl_ts, cutoff_ts)
                    }
                })
                .count() as u64;
            out.push((CLASS_DELIVERABLES_IN_DEFAULT_LEDGER.to_string(), deliverables));
        }
        let mut msgs = 0u64;
        for row in &self.message_rows {
            if row.ulid.as_deref().is_some_and(|u| already_redacted_ulids.contains(u)) {
                continue;
            }
            let in_window = if let (Some((min_excl, max_incl)), Some(s)) = (seq_bounds, row.seq) {
                s > min_excl && s <= max_incl
            } else if let Some(ts) = row.created_at.as_deref() {
                in_time_window(ts, start_excl_ts, cutoff_ts)
            } else {
                false
            };
            if in_window {
                msgs += 1;
            }
        }
        out.push((CLASS_PRIVATE_MESSAGES.to_string(), msgs));
        out
    }
}

pub(crate) fn in_time_window(ts: &str, start_excl_ts: Option<&str>, cutoff_ts: &str) -> bool {
    if cmp_ts(ts, cutoff_ts) == Ordering::Greater {
        return false;
    }
    if let Some(start) = start_excl_ts
        && cmp_ts(ts, start) != Ordering::Greater
    {
        return false;
    }
    true
}

pub(crate) fn table_exists(conn: &Connection, table: &str) -> UaResult<bool> {
    Ok(conn
        .query_row("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1", [table], |_| Ok(true))
        .optional()?
        .unwrap_or(false))
}

pub(crate) fn column_exists(conn: &Connection, table: &str, col: &str) -> UaResult<bool> {
    Ok(conn
        .query_row(&format!("SELECT 1 FROM pragma_table_info('{table}') WHERE name = ?1"), [col], |_| {
            Ok(true)
        })
        .optional()?
        .unwrap_or(false))
}

/// The cutoff timestamp a checkpoint's export window closes at: the
/// timestamp of the hub checkpoint's row, or of an `org` checkpoint's
/// `global_head_hash` row (its window end when the head is genesis).
pub fn checkpoint_cutoff_ts(conn: &Connection, cp: &Checkpoint) -> UaResult<String> {
    match cp.class {
        CheckpointClass::Hub => {
            let seq = cp.seq.ok_or_else(|| UaError::invalid("hub checkpoint has no seq"))?;
            let ts: Option<String> = conn
                .query_row("SELECT created_at FROM event_log WHERE seq = ?1", [seq], |r| r.get(0))
                .optional()?;
            Ok(normalize_ts_utc(&ts.unwrap_or_else(|| cp.signed_at.clone())))
        }
        CheckpointClass::Org => {
            let head = cp
                .global_head_hash
                .as_deref()
                .ok_or_else(|| UaError::invalid("org checkpoint has no head"))?;
            let window_end =
                cp.window.as_ref().map(|w| normalize_ts_utc(&w.end)).unwrap_or_else(|| cp.signed_at.clone());
            if head == GENESIS_HASH {
                return Ok(window_end);
            }
            let ts: Option<String> = conn
                .query_row(
                    "SELECT created_at FROM event_log WHERE entry_hash = ?1 COLLATE NOCASE",
                    [head],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(ts.map(|t| normalize_ts_utc(&t)).unwrap_or(window_end))
        }
    }
}

/// The ledger `seq` a checkpoint's export window closes at: the hub
/// checkpoint's `seq`, or the `seq` of an `org` checkpoint's
/// `global_head_hash` row (`0` for genesis, `None` if the head row is absent).
fn checkpoint_cutoff_seq(conn: &Connection, cp: &Checkpoint) -> UaResult<Option<i64>> {
    match cp.class {
        CheckpointClass::Hub => {
            let seq = cp.seq.ok_or_else(|| UaError::invalid("hub checkpoint has no seq"))?;
            Ok(Some(seq))
        }
        CheckpointClass::Org => {
            let head = cp
                .global_head_hash
                .as_deref()
                .ok_or_else(|| UaError::invalid("org checkpoint has no head"))?;
            if head == GENESIS_HASH {
                return Ok(Some(0));
            }
            if !table_exists(conn, "event_log")? {
                return Ok(None);
            }
            let seq: Option<i64> = conn
                .query_row("SELECT seq FROM event_log WHERE entry_hash = ?1 COLLATE NOCASE", [head], |r| {
                    r.get(0)
                })
                .optional()?;
            Ok(seq)
        }
    }
}

/// Withheld tables: `(table, class, timestamp columns in preference order)`.
const WITHHELD_TABLES: &[(&str, &str, &[&str])] = &[
    ("managed_secrets", CLASS_MANAGED_SECRETS, &["created_at"]),
    ("provider_accounts", CLASS_PROVIDER_CREDENTIALS, &["created_at"]),
    ("agent_tokens", CLASS_AUTH_TOKENS, &["issued_at", "created_at"]),
    ("oauth_tokens", CLASS_AUTH_TOKENS, &["issued_at", "created_at"]),
    ("oauth_codes", CLASS_AUTH_TOKENS, &["created_at"]),
    ("oauth_grants", CLASS_AUTH_TOKENS, &["created_at"]),
    ("ui_sessions", CLASS_AUTH_TOKENS, &["created_at"]),
    ("passkeys", CLASS_PASSKEYS, &["created_at"]),
    ("session_credentials", CLASS_SESSION_CREDENTIALS, &["issued_at", "created_at"]),
    ("session_handoff_notes", CLASS_PRIVATE_MESSAGES, &["created_at"]),
];

/// Withheld tables whose rows belong to an organization through their OAuth
/// grant (`family_id`), not an `org_id` of their own.
const GRANT_SCOPED: &[&str] = &["oauth_codes", "oauth_tokens"];

fn table_timestamps(
    conn: &Connection,
    table: &str,
    org_id: Option<&str>,
    ts_cols: &[&str],
    cutoff_ts: &str,
) -> UaResult<Vec<String>> {
    if !table_exists(conn, table)? {
        return Ok(Vec::new());
    }
    let has_org = column_exists(conn, table, "org_id")?;
    // OAuth codes and tokens carry no organization of their own: they are
    // their grant's (`oauth_grants.org_id`, slice I5a), and an organization
    // bundle counts them through it (slice I7a of
    // `docs/identity-migration.md`). A row whose grant is gone is counted in
    // no organization.
    let via_grant = org_id.is_some()
        && !has_org
        && GRANT_SCOPED.contains(&table)
        && column_exists(conn, table, "family_id")?
        && column_exists(conn, "oauth_grants", "org_id")?;
    if org_id.is_some() && !has_org && !via_grant {
        // A hub-global table is never counted in an `org` bundle: its counts
        // would reveal hub-wide volume.
        return Ok(Vec::new());
    }
    let mut ts_col = None;
    for &c in ts_cols {
        if column_exists(conn, table, c)? {
            ts_col = Some(c);
            break;
        }
    }
    let Some(ts_col) = ts_col else { return Ok(Vec::new()) };
    let stamps: Vec<Option<String>> = match org_id {
        Some(org) => {
            let scope = if via_grant {
                "family_id IN (SELECT family_id FROM oauth_grants WHERE org_id = ?1)"
            } else {
                "org_id = ?1"
            };
            let mut stmt = conn.prepare(&format!("SELECT \"{ts_col}\" FROM \"{table}\" WHERE {scope}"))?;
            stmt.query_map([org], |r| r.get(0))?.collect::<Result<_, _>>()?
        }
        None => {
            let mut stmt = conn.prepare(&format!("SELECT \"{ts_col}\" FROM \"{table}\""))?;
            stmt.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?
        }
    };
    Ok(stamps
        .into_iter()
        .flatten()
        .filter(|ts| cmp_ts(ts, cutoff_ts) != Ordering::Greater)
        .map(|ts| normalize_ts_utc(&ts))
        .collect())
}

fn message_rows(
    conn: &Connection,
    org_id: Option<&str>,
    cutoff_ts: &str,
) -> UaResult<Vec<SnapshotMessageRow>> {
    if !table_exists(conn, "message_index")? {
        return Ok(Vec::new());
    }
    let has_org = column_exists(conn, "message_index", "org_id")?;
    if org_id.is_some() && !has_org {
        return Ok(Vec::new());
    }
    let has_ulid = column_exists(conn, "message_index", "event_ulid")?;
    let has_seq = column_exists(conn, "message_index", "event_seq")?;
    let has_created = column_exists(conn, "message_index", "created_at")?;
    if !has_seq && !has_created {
        return Ok(Vec::new());
    }
    let ulid_expr = if has_ulid { "event_ulid" } else { "NULL" };
    let seq_expr = if has_seq { "event_seq" } else { "NULL" };
    let ts_expr = if has_created { "created_at" } else { "NULL" };
    let map = |r: &rusqlite::Row<'_>| -> rusqlite::Result<SnapshotMessageRow> {
        Ok(SnapshotMessageRow { ulid: r.get(0)?, seq: r.get(1)?, created_at: r.get(2)? })
    };
    let rows: Vec<SnapshotMessageRow> = match org_id {
        Some(org) => {
            let mut stmt = conn.prepare(&format!(
                "SELECT {ulid_expr}, {seq_expr}, {ts_expr} FROM message_index WHERE org_id = ?1"
            ))?;
            stmt.query_map([org], map)?.collect::<Result<_, _>>()?
        }
        None => {
            let mut stmt =
                conn.prepare(&format!("SELECT {ulid_expr}, {seq_expr}, {ts_expr} FROM message_index"))?;
            stmt.query_map([], map)?.collect::<Result<_, _>>()?
        }
    };
    let mut out: Vec<SnapshotMessageRow> = rows
        .into_iter()
        .filter(|r| r.created_at.as_deref().is_none_or(|ts| cmp_ts(ts, cutoff_ts) != Ordering::Greater))
        .map(|r| SnapshotMessageRow { created_at: r.created_at.as_deref().map(normalize_ts_utc), ..r })
        .collect();
    out.sort_by(|a, b| a.seq.cmp(&b.seq).then(a.ulid.cmp(&b.ulid)));
    Ok(out)
}

fn org_ids(conn: &Connection, table: &str, org: &str) -> UaResult<Vec<i64>> {
    if !table_exists(conn, table)? || !column_exists(conn, table, "org_id")? {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(&format!("SELECT id FROM \"{table}\" WHERE org_id = ?1 ORDER BY id ASC"))?;
    let ids: Vec<i64> = stmt.query_map([org], |r| r.get(0))?.collect::<Result<_, _>>()?;
    Ok(ids)
}

fn resolved_approval_stamps(
    conn: &Connection,
    org: &str,
    cutoff_ts: &str,
    events: &ApprovalEventHistory,
) -> UaResult<Vec<SnapshotApprovalStamp>> {
    if !table_exists(conn, "approvals")?
        || !column_exists(conn, "approvals", "org_id")?
        || !column_exists(conn, "approvals", "resolved_at")?
    {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare("SELECT id, resolved_at FROM approvals WHERE org_id = ?1")?;
    let rows: Vec<(i64, Option<String>)> =
        stmt.query_map([org], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
    let mut stamps = Vec::new();
    for (id, resolved_at) in rows {
        if let Some(ev) = events.decided.get(&id) {
            // Count an approval in `approvals_in_default_ledger` whenever its
            // resolved event sits in `DEFAULT_ORG` (Case A) OR its requested
            // event sits in `DEFAULT_ORG` / is absent from `org`'s own ledger
            // (Case B). Fully migrated Case C approvals (both events in `org`)
            // are not withheld (`docs/org-approval-events.md` §2).
            let legacy_resolved = ev.org_id == DEFAULT_ORG;
            let legacy_requested = events.requested_org.get(&id).is_none_or(|ro| ro != org);
            if legacy_resolved || legacy_requested {
                stamps.push(SnapshotApprovalStamp { seq: Some(ev.seq), created_at: ev.created_at.clone() });
            }
        } else if !events.resolved_after_cutoff.contains(&id)
            && let Some(ts) = resolved_at
            && cmp_ts(&ts, cutoff_ts) != Ordering::Greater
        {
            stamps.push(SnapshotApprovalStamp { seq: None, created_at: normalize_ts_utc(&ts) });
        }
    }
    stamps.sort_by(|a, b| {
        a.seq
            .cmp(&b.seq)
            .then_with(|| cmp_ts(&a.created_at, &b.created_at))
            .then_with(|| a.created_at.cmp(&b.created_at))
    });
    Ok(stamps)
}

/// Pre-migration deliverable revisions of non-default `org` whose ledger rows
/// (`revised`, `release_authorized`, `released`, `release_cancelled`,
/// `tampered`) sit in `DEFAULT_ORG` (`ORG-EVENT-DEFAULT`). Records one stamp
/// (the latest in-cutoff `seq`) per distinct `revision_id` belonging to `org`.
fn default_ledger_deliverable_stamps(
    conn: &Connection,
    org: &str,
    events: &ApprovalEventHistory,
) -> UaResult<Vec<SnapshotApprovalStamp>> {
    if events.default_deliverable_stamps.is_empty()
        || !table_exists(conn, "deliverable_revisions")?
        || !column_exists(conn, "deliverable_revisions", "org_id")?
    {
        return Ok(Vec::new());
    }
    let mut rstmt = conn.prepare("SELECT id FROM deliverable_revisions WHERE org_id = ?1")?;
    let org_revs: BTreeSet<i64> = rstmt.query_map([org], |r| r.get(0))?.collect::<Result<_, _>>()?;
    if org_revs.is_empty() {
        return Ok(Vec::new());
    }
    let mut stamps: Vec<SnapshotApprovalStamp> = events
        .default_deliverable_stamps
        .iter()
        .filter(|(rid, _)| org_revs.contains(rid))
        .map(|(_, stamp)| stamp.clone())
        .collect();
    stamps.sort_by(|a, b| {
        a.seq
            .cmp(&b.seq)
            .then_with(|| cmp_ts(&a.created_at, &b.created_at))
            .then_with(|| a.created_at.cmp(&b.created_at))
    });
    Ok(stamps)
}

/// Capture a checkpoint's export inputs from the live tables.
pub fn snapshot_capture(conn: &Connection, cp: &Checkpoint) -> UaResult<ExportSnapshot> {
    let cutoff_ts = checkpoint_cutoff_ts(conn, cp)?;
    let cutoff_seq = checkpoint_cutoff_seq(conn, cp)?;
    let resolved_events = resolved_events_at_cutoff(conn, cutoff_seq, &cutoff_ts)?;
    let org = match cp.class {
        CheckpointClass::Org => cp.org_id.as_deref(),
        CheckpointClass::Hub => None,
    };
    let mut withheld_rows: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for &(table, class, ts_cols) in WITHHELD_TABLES {
        let stamps = table_timestamps(conn, table, org, ts_cols, &cutoff_ts)?;
        if !stamps.is_empty() {
            withheld_rows.entry(class.to_string()).or_default().extend(stamps);
        }
    }
    let mut withheld_approval_stamps = Vec::new();
    let mut withheld_deliverable_stamps = Vec::new();
    let (task_ids, approval_ids, deliverable_ids) = match org {
        Some(o) => {
            if o != DEFAULT_ORG {
                withheld_approval_stamps = resolved_approval_stamps(conn, o, &cutoff_ts, &resolved_events)?;
                withheld_deliverable_stamps = default_ledger_deliverable_stamps(conn, o, &resolved_events)?;
            }
            (org_ids(conn, "tasks", o)?, org_ids(conn, "approvals", o)?, org_ids(conn, "deliverables", o)?)
        }
        None => (Vec::new(), Vec::new(), Vec::new()),
    };
    let mut owned_ids = BTreeMap::new();
    if let Some(o) = org {
        for (table, col) in
            [("agent_tokens", "id"), ("session_credentials", "credential_id"), ("agent_sessions", "id")]
        {
            owned_ids.insert(table.to_string(), org_text_ids(conn, table, col, o)?);
        }
        owned_ids.insert("evidence_checkpoint".to_string(), owned_checkpoints(conn, o)?);
        if o == DEFAULT_ORG {
            owned_ids.insert("sdk_originators".to_string(), default_only_sdk_originators(conn)?);
        }
    }
    for stamps in withheld_rows.values_mut() {
        stamps.sort_by(|a, b| cmp_ts(a, b).then(a.cmp(b)));
    }
    let (self_resolved_approval_ids, indeterminate_self_resolved_approval_ids) =
        self_resolved_approvals(conn, org, &cutoff_ts, &resolved_events)?;
    Ok(ExportSnapshot {
        format: SNAPSHOT_FORMAT.to_string(),
        class: cp.class.as_str().to_string(),
        org_id: cp.org_id.clone(),
        checkpoint_digest: cp.digest(),
        message_rows: message_rows(conn, org, &cutoff_ts)?,
        release_revision_ids: live_release_revisions(conn, org)?,
        self_resolved_approval_ids,
        indeterminate_self_resolved_approval_ids,
        approval_facts: approval_facts(conn, cp.class, org, &cutoff_ts, &resolved_events)?,
        artifact_runs: artifact_runs(conn, org, &cutoff_ts, &resolved_events)?,
        owned_ids,
        cutoff_ts,
        withheld_rows,
        withheld_approval_stamps,
        withheld_deliverable_stamps,
        task_ids,
        approval_ids,
        deliverable_ids,
    })
}

/// Sorted list of principal labels that belong to `default` and are not
/// claimed by any non-default organization across `agents`, `org_memberships`,
/// `agent_tokens`, `agent_sessions`, and `principal_names` (compared
/// case-insensitively on ASCII against foreign claims so `COLLATE NOCASE`
/// principal names cannot collide across organizations). Used when exporting a
/// `default` organization bundle to decide whether a legacy pre-I7e `sdk.*`
/// row (written when `sdk.*` events landed in the `default` ledger partition)
/// provably belongs to `default` rather than a foreign organization.
fn default_only_sdk_originators(conn: &Connection) -> UaResult<Vec<String>> {
    let mut def = BTreeSet::new();
    let mut foreign = BTreeSet::new();
    let queries: &[(&str, &str, &str)] = &[
        ("agents", "label", "SELECT org_id, label FROM agents WHERE label IS NOT NULL"),
        ("org_memberships", "name", "SELECT org_id, name FROM org_memberships WHERE name IS NOT NULL"),
        (
            "agent_tokens",
            "agent_label",
            "SELECT org_id, agent_label FROM agent_tokens WHERE agent_label IS NOT NULL",
        ),
        ("agent_sessions", "agent", "SELECT org_id, agent FROM agent_sessions WHERE agent IS NOT NULL"),
        ("principal_names", "label", "SELECT org_id, label FROM principal_names WHERE label IS NOT NULL"),
    ];
    for &(table, col, sql) in queries {
        if !column_exists(conn, table, "org_id")? || !column_exists(conn, table, col)? {
            continue;
        }
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (org_id, label) = row?;
            if org_id == DEFAULT_ORG {
                def.insert(label);
            } else {
                foreign.insert(label.to_ascii_lowercase());
            }
        }
    }
    Ok(def.into_iter().filter(|label| !foreign.contains(&label.to_ascii_lowercase())).collect())
}

/// Checkpoint ids of `org`'s `org` checkpoints, plus every `hub` checkpoint
/// for the default organization. Checkpoint rows are never deleted, so an id
/// missing here is another organization's.
fn owned_checkpoints(conn: &Connection, org: &str) -> UaResult<Vec<String>> {
    if !table_exists(conn, "evidence_checkpoint")? {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT checkpoint_id FROM evidence_checkpoint WHERE org_id = ?1 OR (class = 'hub' AND ?1 = ?2)",
    )?;
    let mut ids: Vec<String> =
        stmt.query_map(rusqlite::params![org, DEFAULT_ORG], |r| r.get(0))?.collect::<Result<_, _>>()?;
    ids.sort();
    ids.dedup();
    Ok(ids)
}

/// Whether a hash-verified ledger event in `ev_org` can bind a row belonging to
/// `row_org` (matching org, or pre-migration `DEFAULT_ORG` for a non-default org).
pub(super) fn event_org_matches(ev_org: &str, row_org: &str) -> bool {
    ev_org == row_org || (row_org != DEFAULT_ORG && ev_org == DEFAULT_ORG)
}

/// Hash-verified `agent.deliverable.revised` run/attempt binding at or before a
/// cutoff (`#3475`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RevisedEventBinding {
    pub seq: i64,
    pub org_id: String,
    pub run_id: Option<String>,
    pub attempt: Option<i64>,
}

/// Hash-verified `agent.dispatch.transition` binding citing an `approval_id`
/// (`#3475`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ApprovalTransitionBinding {
    pub org_id: String,
    pub run_id: Option<String>,
    pub attempt: Option<i64>,
    pub run_id_contradicted: bool,
    pub attempt_contradicted: bool,
}

/// One hash-verified `agent.dispatch.transition` attempt point for a `run_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RunTransitionPoint {
    pub seq: i64,
    pub org_id: String,
    pub created_at: String,
    pub attempt: i64,
}

pub(super) fn record_approval_transition(
    map: &mut BTreeMap<i64, ApprovalTransitionBinding>,
    approval_id: i64,
    org_id: String,
    run_id: Option<String>,
    attempt: Option<i64>,
) {
    match map.get_mut(&approval_id) {
        None => {
            map.insert(
                approval_id,
                ApprovalTransitionBinding {
                    org_id,
                    run_id,
                    attempt,
                    run_id_contradicted: false,
                    attempt_contradicted: false,
                },
            );
        }
        Some(existing) => {
            if let Some(rid) = run_id {
                match existing.run_id.as_deref() {
                    Some(prev) if prev != rid => {
                        existing.run_id_contradicted = true;
                        existing.run_id = None;
                    }
                    None if !existing.run_id_contradicted => existing.run_id = Some(rid),
                    _ => {}
                }
            }
            if let Some(att) = attempt {
                match existing.attempt {
                    Some(prev) if prev != att => {
                        existing.attempt_contradicted = true;
                        existing.attempt = None;
                    }
                    None if !existing.attempt_contradicted => existing.attempt = Some(att),
                    _ => {}
                }
            }
        }
    }
}

/// Outcome of resolving a deliverable revision's recorded binding from its
/// hash-verified `agent.deliverable.revised` event and immutable stored
/// `deliverable_revisions` columns (`#3475`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ArtifactRecordedBinding {
    /// At least one of the revised event or stored revision columns recorded a
    /// run/attempt binding; never fall back to `dispatch_runs`. If the two
    /// sources disagree or only half a pair was recorded, both fields stay
    /// `None` so an exported `ArtifactIndexEntry` satisfies `ua-verify`'s
    /// `has_run == has_attempt` invariant (`extended.rs`, pinned by `ADV7-2`)
    /// and never claims a contradicted or half-bound attempt.
    Recorded { run_id: Option<String>, attempt: Option<i64> },
    /// Neither the revised event nor the stored revision columns recorded any
    /// run/attempt binding.
    Unrecorded,
}

pub(super) fn resolve_artifact_recorded_binding(
    rev_evs: &[&RevisedEventBinding],
    col_run_id: Option<&str>,
    col_attempt: Option<i64>,
) -> ArtifactRecordedBinding {
    let mut saw_any = false;
    let mut agreed_run: Option<String> = None;
    let mut run_contradicted = false;
    let mut agreed_att: Option<i64> = None;
    let mut att_contradicted = false;

    let mut observe = |r: Option<&str>, a: Option<i64>| {
        if let Some(rv) = r.map(str::trim).filter(|s| !s.is_empty()) {
            saw_any = true;
            match agreed_run.as_deref() {
                None if !run_contradicted => agreed_run = Some(rv.to_string()),
                Some(prev) if prev != rv => {
                    run_contradicted = true;
                    agreed_run = None;
                }
                _ => {}
            }
        }
        if let Some(av) = a.filter(|v| *v >= 1) {
            saw_any = true;
            match agreed_att {
                None if !att_contradicted => agreed_att = Some(av),
                Some(prev) if prev != av => {
                    att_contradicted = true;
                    agreed_att = None;
                }
                _ => {}
            }
        }
    };

    for ev in rev_evs {
        observe(ev.run_id.as_deref(), ev.attempt);
    }
    observe(col_run_id, col_attempt);

    if !saw_any {
        return ArtifactRecordedBinding::Unrecorded;
    }

    // Invariant (`ua-verify/src/extended.rs:2968-2978`, pinned by `ADV7-2`):
    // `ArtifactIndexEntry` `run_id`/`attempt` is always `(Some, Some(>=1))`
    // or `(None, None)`. A contradicted or half-recorded pair exports both null.
    match (agreed_run, agreed_att) {
        (Some(r), Some(a)) => ArtifactRecordedBinding::Recorded { run_id: Some(r), attempt: Some(a) },
        _ => ArtifactRecordedBinding::Recorded { run_id: None, attempt: None },
    }
}

/// True when hash-verified `agent.dispatch.transition` events for `run_id`
/// contradict `claimed_attempt` at the point `(ref_seq, ref_ts)` (for example
/// when a later `dispatch_resume` overwrote `dispatch_runs.attempt` after a
/// revision or approval decision).
pub(super) fn attempt_contradicted_by_transitions(
    run_transitions: &BTreeMap<String, Vec<RunTransitionPoint>>,
    run_id: &str,
    row_org: &str,
    ref_seq: Option<i64>,
    ref_ts: &str,
    claimed_attempt: i64,
) -> bool {
    let Some(points) = run_transitions.get(run_id) else {
        return false;
    };
    let scoped: Vec<&RunTransitionPoint> =
        points.iter().filter(|p| event_org_matches(&p.org_id, row_org)).collect();
    if scoped.is_empty() {
        return false;
    }
    let mut last_before: Option<&RunTransitionPoint> = None;
    let mut claimed_only_after = false;
    for p in scoped {
        let at_or_before = match ref_seq {
            Some(s) => p.seq <= s,
            None => cmp_ts(&p.created_at, ref_ts) != Ordering::Greater,
        };
        if at_or_before {
            last_before = Some(p);
        } else if p.attempt == claimed_attempt {
            claimed_only_after = true;
        }
    }
    match last_before {
        Some(prev) => prev.attempt != claimed_attempt,
        None => claimed_only_after,
    }
}

/// Reconcile a hash-verified `agent.dispatch.transition` approval binding with
/// the approval row's own `run_id` column, leaving contradicted fields `None`.
pub(super) fn resolve_approval_transition_binding(
    tr: &ApprovalTransitionBinding,
    row_run_id: Option<String>,
) -> (Option<String>, Option<i64>) {
    if tr.run_id_contradicted {
        return (None, None);
    }
    let tx_run = tr.run_id.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    let row_run = row_run_id.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    let final_run = match (tx_run, row_run) {
        (Some(a), Some(b)) if a != b => return (None, None),
        (Some(a), _) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    let final_attempt =
        if final_run.is_some() && !tr.attempt_contradicted { tr.attempt.filter(|a| *a >= 1) } else { None };
    (final_run, final_attempt)
}

/// The dispatch run each in-scope revision's artifact cites (`#3475`):
/// 1. The revision's own recorded binding from its hash-verified
///    `agent.deliverable.revised` event and/or stored `deliverable_revisions`
///    columns (which must agree when both exist); never reads `dispatch_runs`
///    when either recorded a binding.
/// 2. Only when neither recorded anything, fall back to the frozen
///    `dispatch_runs` lookup — and never export an attempt contradicted by
///    hash-verified `agent.dispatch.transition` events.
fn artifact_runs(
    conn: &Connection,
    org: Option<&str>,
    cutoff_ts: &str,
    events: &ApprovalEventHistory,
) -> UaResult<BTreeMap<i64, SnapshotRunFacts>> {
    let mut out = BTreeMap::new();
    if !table_exists(conn, "deliverables")? || !table_exists(conn, "deliverable_revisions")? {
        return Ok(out);
    }
    let run_col = if column_exists(conn, "deliverable_revisions", "run_id")? { "r.run_id" } else { "NULL" };
    let att_col = if column_exists(conn, "deliverable_revisions", "attempt")? { "r.attempt" } else { "NULL" };
    let sql = match org {
        Some(_) => format!(
            "SELECT r.id, d.task_id, r.recorded_at, d.org_id, {run_col}, {att_col} \
             FROM deliverable_revisions r \
             JOIN deliverables d ON d.id = r.deliverable_id AND d.org_id = r.org_id WHERE r.org_id = ?1"
        ),
        None => format!(
            "SELECT r.id, d.task_id, r.recorded_at, d.org_id, {run_col}, {att_col} \
             FROM deliverable_revisions r \
             JOIN deliverables d ON d.id = r.deliverable_id"
        ),
    };
    let mut stmt = conn.prepare(&sql)?;
    type RevRow = (i64, i64, String, String, Option<String>, Option<i64>);
    let map = |r: &rusqlite::Row<'_>| -> rusqlite::Result<RevRow> {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
    };
    let revs: Vec<RevRow> = match org {
        Some(o) => stmt.query_map([o], map)?.collect::<Result<_, _>>()?,
        None => stmt.query_map([], map)?.collect::<Result<_, _>>()?,
    };
    let has_runs = table_exists(conn, "dispatch_runs")?;
    let runs_org = has_runs && column_exists(conn, "dispatch_runs", "org_id")?;
    for (rev_id, task_id, recorded_at, row_org, col_run_id, col_attempt) in revs {
        if cmp_ts(&recorded_at, cutoff_ts) == Ordering::Greater {
            continue;
        }
        let rev_evs: Vec<&RevisedEventBinding> = events
            .revised_bindings
            .get(&rev_id)
            .map(|v| v.iter().filter(|e| event_org_matches(&e.org_id, &row_org)).collect())
            .unwrap_or_default();
        match resolve_artifact_recorded_binding(&rev_evs, col_run_id.as_deref(), col_attempt) {
            ArtifactRecordedBinding::Recorded { run_id, attempt } => {
                out.insert(rev_id, SnapshotRunFacts { run_id, attempt });
                continue;
            }
            ArtifactRecordedBinding::Unrecorded => {}
        }
        let runs: Vec<(String, i64, String)> = if !has_runs {
            Vec::new()
        } else if runs_org {
            let mut rstmt = conn.prepare(
                "SELECT run_id, attempt, created_at FROM dispatch_runs \
                 WHERE task_id = ?1 AND org_id = ?2 ORDER BY attempt DESC, created_at DESC",
            )?;
            rstmt
                .query_map(rusqlite::params![task_id, row_org], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<Result<_, _>>()?
        } else {
            let mut rstmt = conn.prepare(
                "SELECT run_id, attempt, created_at FROM dispatch_runs \
                 WHERE task_id = ?1 ORDER BY attempt DESC, created_at DESC",
            )?;
            rstmt
                .query_map([task_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<Result<_, _>>()?
        };
        let within: Vec<_> =
            runs.into_iter().filter(|(_, _, ts)| cmp_ts(ts, cutoff_ts) != Ordering::Greater).collect();
        let pick = within
            .iter()
            .find(|(_, _, ts)| cmp_ts(ts, &recorded_at) != Ordering::Greater)
            .or_else(|| within.first());
        let (run_id, attempt) = match pick {
            Some((rid, att, _)) => {
                if attempt_contradicted_by_transitions(
                    &events.run_transitions,
                    rid,
                    &row_org,
                    rev_evs.first().map(|e| e.seq),
                    &recorded_at,
                    *att,
                ) {
                    (None, None)
                } else {
                    (Some(rid.clone()), Some(*att))
                }
            }
            None => (None, None),
        };
        out.insert(rev_id, SnapshotRunFacts { run_id, attempt });
    }
    Ok(out)
}

impl super::OwnerFacts for ExportSnapshot {
    fn entity(&self, kind: super::OwnedEntity, id: &str) -> Option<bool> {
        use super::OwnedEntity as E;
        let int = || id.parse::<i64>().ok();
        let has = |ids: &[i64]| int().is_some_and(|x| ids.binary_search(&x).is_ok());
        let owned = match kind {
            E::Approval => has(&self.approval_ids),
            E::Deliverable => has(&self.deliverable_ids),
            E::Task => has(&self.task_ids),
            E::Token => self.owns("agent_tokens", id),
            E::Credential => self.owns("session_credentials", id),
            E::Session => self.owns("agent_sessions", id),
            // Checkpoint rows are never deleted: one missing from the frozen
            // set is another organization's.
            E::Checkpoint => return Some(self.owns("evidence_checkpoint", id)),
        };
        // A deletable entity missing from the frozen set may be another
        // organization's or one deleted before the checkpoint.
        owned.then_some(true)
    }
}

fn org_text_ids(conn: &Connection, table: &str, col: &str, org: &str) -> UaResult<Vec<String>> {
    if !table_exists(conn, table)?
        || !column_exists(conn, table, "org_id")?
        || !column_exists(conn, table, col)?
    {
        return Ok(Vec::new());
    }
    let mut stmt =
        conn.prepare(&format!("SELECT CAST(\"{col}\" AS TEXT) FROM \"{table}\" WHERE org_id = ?1"))?;
    let mut ids: Vec<String> = stmt.query_map([org], |r| r.get(0))?.collect::<Result<_, _>>()?;
    ids.sort();
    ids.dedup();
    Ok(ids)
}

/// The receipt's request digest: the request as the requester submitted it,
/// with a legacy pre-migration (`ORG-EVENT-DEFAULT`) non-default organization's
/// requester label redacted to the placeholder in a `hub` bundle.
pub(crate) fn request_digest(
    redact_for_hub: bool,
    tool: &str,
    payload: &str,
    requested_by: Option<&str>,
) -> UaResult<String> {
    let label = if redact_for_hub {
        super::LABEL_PLACEHOLDER.to_string()
    } else {
        requested_by.unwrap_or("unknown").to_string()
    };
    let v = serde_json::json!({ "payload": payload, "requested_by": label, "tool": tool });
    Ok(super::canonical::sha256_hex(super::canonical::to_canonical_string(&v)?.as_bytes()))
}

type ApprovalFactRow = (i64, String, String, String, Option<String>, Option<String>, Option<String>);

fn approval_facts(
    conn: &Connection,
    class: CheckpointClass,
    org: Option<&str>,
    cutoff_ts: &str,
    events: &ApprovalEventHistory,
) -> UaResult<BTreeMap<i64, SnapshotApprovalFacts>> {
    let mut out = BTreeMap::new();
    if !table_exists(conn, "approvals")? || !column_exists(conn, "approvals", "resolved_at")? {
        return Ok(out);
    }
    let org_col = if column_exists(conn, "approvals", "org_id")? { "org_id" } else { "'default'" };
    let run_col = if column_exists(conn, "approvals", "run_id")? { "run_id" } else { "NULL" };
    let sql =
        format!("SELECT id, {org_col}, tool, payload, requested_by, {run_col}, resolved_at FROM approvals");
    let mut stmt = conn.prepare(&sql)?;
    let rows: Vec<ApprovalFactRow> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)))?
        .collect::<Result<_, _>>()?;
    for (id, row_org, tool, payload, requested_by, run_id, resolved_at) in rows {
        if org.is_some_and(|o| o != row_org) {
            continue;
        }
        let resolved_by_cutoff = events.decided.contains_key(&id)
            || resolved_at.as_deref().is_some_and(|at| cmp_ts(at, cutoff_ts) != Ordering::Greater);
        if !resolved_by_cutoff {
            continue;
        }
        // `#3475`: never read live `dispatch_runs.attempt` (which a later
        // `dispatch_resume` overwrites). Take `(run_id, attempt)` from the
        // hash-verified `agent.dispatch.transition` citing this `approval_id`;
        // when none was recorded, keep `approvals.run_id` and leave `attempt`
        // `None`.
        let (run_id, attempt) =
            match events.approval_transitions.get(&id).filter(|tr| event_org_matches(&tr.org_id, &row_org)) {
                Some(tr) => resolve_approval_transition_binding(tr, run_id),
                None => (run_id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()), None),
            };
        let legacy_resolved =
            row_org != DEFAULT_ORG && events.decided.get(&id).is_none_or(|ev| ev.org_id == DEFAULT_ORG);
        let redact_for_hub = class == CheckpointClass::Hub && legacy_resolved;
        out.insert(
            id,
            SnapshotApprovalFacts {
                request_digest: request_digest(redact_for_hub, &tool, &payload, requested_by.as_deref())?,
                run_id,
                attempt,
            },
        );
    }
    Ok(out)
}

fn live_release_revisions(conn: &Connection, org: Option<&str>) -> UaResult<Vec<i64>> {
    if !table_exists(conn, "deliverable_releases")? {
        return Ok(Vec::new());
    }
    let cancelled = if column_exists(conn, "deliverable_releases", "cancelled_at")? {
        "cancelled_at IS NULL"
    } else {
        "1 = 1"
    };
    let has_org = column_exists(conn, "deliverable_releases", "org_id")?;
    let mut ids: Vec<i64> = match org {
        Some(o) if has_org => {
            let mut stmt = conn.prepare(&format!(
                "SELECT revision_id FROM deliverable_releases WHERE {cancelled} AND org_id = ?1"
            ))?;
            stmt.query_map([o], |r| r.get(0))?.collect::<Result<_, _>>()?
        }
        Some(_) => Vec::new(),
        None => {
            let mut stmt =
                conn.prepare(&format!("SELECT revision_id FROM deliverable_releases WHERE {cancelled}"))?;
            stmt.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?
        }
    };
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

/// The latest `agent.approval.resolved` event for one approval at or before
/// the checkpoint cutoff.
struct ResolvedDecisionAtCutoff {
    seq: i64,
    org_id: String,
    created_at: String,
    decision: Option<String>,
    resolved_by: Option<String>,
    resolver_is_requester: Option<bool>,
}

/// Ledger-derived approval decision history relative to a checkpoint cutoff.
#[derive(Default)]
struct ApprovalEventHistory {
    /// Latest `agent.approval.resolved` event at or before the cutoff, per
    /// `approval_id`.
    decided: BTreeMap<i64, ResolvedDecisionAtCutoff>,
    /// Latest `agent.approval.requested` event's `org_id` at or before the
    /// cutoff, per `approval_id` (used to distinguish Case B split-transition
    /// approvals from Case C fully migrated approvals).
    requested_org: BTreeMap<i64, String>,
    /// Approvals that received another `agent.approval.resolved` event
    /// strictly after the cutoff (which rewrote the live `approvals` row).
    resolved_after_cutoff: BTreeSet<i64>,
    /// Latest `seq` of any `relay.cancelled` event that modified an approval
    /// row (`approval_status` non-null or omitted).
    latest_relay_cancel_seq: BTreeMap<i64, i64>,
    /// Latest `DEFAULT_ORG` deliverable event stamp at or before the cutoff,
    /// per `revision_id` (used to count pre-migration `deliverables_in_default_ledger`
    /// without a separate `event_log` scan).
    default_deliverable_stamps: BTreeMap<i64, SnapshotApprovalStamp>,
    /// Hash-verified `agent.deliverable.revised` bindings at or before the
    /// cutoff, keyed by `revision_id` in ascending `seq` order (`#3475`).
    revised_bindings: BTreeMap<i64, Vec<RevisedEventBinding>>,
    /// Hash-verified `agent.dispatch.transition` bindings at or before the
    /// cutoff citing an `approval_id`, keyed by `approval_id` (`#3475`).
    approval_transitions: BTreeMap<i64, ApprovalTransitionBinding>,
    /// Hash-verified `agent.dispatch.transition` attempt points at or before
    /// the cutoff, keyed by `run_id`, ordered by `seq` ascending (`#3475`).
    run_transitions: BTreeMap<String, Vec<RunTransitionPoint>>,
}

/// Scan `agent.approval.requested`, `agent.approval.resolved`,
/// `relay.cancelled`, deliverable events, and `agent.dispatch.transition`
/// ordered by `seq`, cutting decisions by `seq` when the checkpoint names one
/// (falling back to `created_at <= cutoff_ts` otherwise).
///
/// Presence in `decided` also proves the approval was resolved by the
/// checkpoint even when a post-checkpoint `relay::cancel` overwrote
/// `approvals.resolved_at` to a time past `cutoff_ts` without writing a
/// resolved event.
fn resolved_events_at_cutoff(
    conn: &Connection,
    cutoff_seq: Option<i64>,
    cutoff_ts: &str,
) -> UaResult<ApprovalEventHistory> {
    let mut history = ApprovalEventHistory::default();
    if !table_exists(conn, "event_log")? {
        return Ok(history);
    }
    let org_col = if column_exists(conn, "event_log", "org_id")? { "org_id" } else { "'default'" };
    let hash_col = if column_exists(conn, "event_log", "entry_hash")? { "entry_hash" } else { "NULL" };
    let mut stmt = conn.prepare(&format!(
        "SELECT seq, {org_col}, channel, payload, created_at, {hash_col} FROM event_log \
         WHERE channel IN ( \
           'agent.approval.requested', 'agent.approval.resolved', 'relay.cancelled', \
           'agent.deliverable.revised', 'agent.deliverable.release_authorized', \
           'agent.deliverable.released', 'agent.deliverable.release_cancelled', \
           'agent.deliverable.tampered', 'agent.dispatch.transition' \
         ) ORDER BY seq"
    ))?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, Option<String>>(5)?,
        ))
    })?;
    for row in rows {
        let (seq, org_id, channel, payload_raw, created_at, entry_hash) = row?;
        let Ok(payload) = serde_json::from_str::<serde_json::Value>(&payload_raw) else { continue };
        let at_or_before = match cutoff_seq {
            Some(max_seq) => seq <= max_seq,
            None => cmp_ts(&created_at, cutoff_ts) != Ordering::Greater,
        };
        let hash_verified = entry_hash.is_some();
        match channel.as_str() {
            "agent.approval.requested" => {
                if at_or_before
                    && let Some((approval_id, _)) = super::requested_approval_id_and_source(&payload)
                {
                    history.requested_org.insert(approval_id, org_id);
                }
            }
            "agent.approval.resolved" => {
                let Some(approval_id) = payload.get("approval_id").and_then(serde_json::Value::as_i64) else {
                    continue;
                };
                if at_or_before {
                    let decision = payload
                        .get("decision")
                        .and_then(serde_json::Value::as_str)
                        .map(super::normalize_decision);
                    let resolved_by = payload
                        .get("resolved_by")
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let resolver_is_requester =
                        payload.get("resolver_is_requester").and_then(serde_json::Value::as_bool);
                    history.decided.insert(
                        approval_id,
                        ResolvedDecisionAtCutoff {
                            seq,
                            org_id,
                            created_at: normalize_ts_utc(&created_at),
                            decision,
                            resolved_by,
                            resolver_is_requester,
                        },
                    );
                } else {
                    history.resolved_after_cutoff.insert(approval_id);
                }
            }
            "relay.cancelled" if !matches!(payload.get("approval_status"), Some(serde_json::Value::Null)) => {
                if let Some(approval_id) = payload.get("approval_id").and_then(serde_json::Value::as_i64) {
                    history.latest_relay_cancel_seq.insert(approval_id, seq);
                }
            }
            "agent.dispatch.transition" if at_or_before && hash_verified => {
                let run_id = payload
                    .get("run_id")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let attempt = payload.get("attempt").and_then(serde_json::Value::as_i64).filter(|a| *a >= 1);
                if let (Some(rid), Some(att)) = (run_id.as_ref(), attempt) {
                    history.run_transitions.entry(rid.clone()).or_default().push(RunTransitionPoint {
                        seq,
                        org_id: org_id.clone(),
                        created_at: normalize_ts_utc(&created_at),
                        attempt: att,
                    });
                }
                if let Some(aid) = payload.get("approval_id").and_then(serde_json::Value::as_i64) {
                    record_approval_transition(
                        &mut history.approval_transitions,
                        aid,
                        org_id,
                        run_id,
                        attempt,
                    );
                }
            }
            "agent.deliverable.revised"
            | "agent.deliverable.release_authorized"
            | "agent.deliverable.released"
            | "agent.deliverable.release_cancelled"
            | "agent.deliverable.tampered" => {
                if at_or_before
                    && channel == "agent.deliverable.revised"
                    && hash_verified
                    && let Some(rid) = payload.get("revision_id").and_then(serde_json::Value::as_i64)
                {
                    let run_id = payload
                        .get("run_id")
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let attempt =
                        payload.get("attempt").and_then(serde_json::Value::as_i64).filter(|a| *a >= 1);
                    history.revised_bindings.entry(rid).or_default().push(RevisedEventBinding {
                        seq,
                        org_id: org_id.clone(),
                        run_id,
                        attempt,
                    });
                }
                if at_or_before
                    && org_id == DEFAULT_ORG
                    && let Some(rid) = payload.get("revision_id").and_then(serde_json::Value::as_i64)
                {
                    history.default_deliverable_stamps.insert(
                        rid,
                        SnapshotApprovalStamp { seq: Some(seq), created_at: normalize_ts_utc(&created_at) },
                    );
                }
            }
            _ => {}
        }
    }
    Ok(history)
}

fn legacy_decision_matches_status(decision: Option<&str>, status: Option<&str>) -> bool {
    matches!(
        (decision, status.map(str::trim)),
        (Some("approved"), Some("approved" | "consumed" | "expired"))
            | (Some("denied"), Some("denied"))
            | (Some("revoked"), Some("revoked"))
    )
}

type SelfResolvedRow = (i64, Option<String>, Option<String>, Option<String>, Option<String>);

fn self_resolved_approvals(
    conn: &Connection,
    org: Option<&str>,
    cutoff_ts: &str,
    events: &ApprovalEventHistory,
) -> UaResult<(Vec<i64>, Vec<i64>)> {
    if !table_exists(conn, "approvals")?
        || !column_exists(conn, "approvals", "resolved_by")?
        || !column_exists(conn, "approvals", "resolved_at")?
    {
        return Ok((Vec::new(), Vec::new()));
    }
    let has_org = column_exists(conn, "approvals", "org_id")?;
    let status_col = if column_exists(conn, "approvals", "status")? { "status" } else { "NULL" };
    let base = format!("SELECT id, {status_col}, requested_by, resolved_by, resolved_at FROM approvals");
    let map = |r: &rusqlite::Row<'_>| -> rusqlite::Result<SelfResolvedRow> {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
    };
    let rows: Vec<SelfResolvedRow> = match org {
        Some(o) if has_org => {
            let mut stmt = conn.prepare(&format!("{base} WHERE org_id = ?1"))?;
            stmt.query_map([o], map)?.collect::<Result<_, _>>()?
        }
        Some(_) => Vec::new(),
        None => {
            let mut stmt = conn.prepare(&base)?;
            stmt.query_map([], map)?.collect::<Result<_, _>>()?
        }
    };
    // Decision precedence for checkpoint-time `resolver_is_requester`:
    // 1. The ledger event's own `resolver_is_requester` fact (immutable,
    //    survives cross-org label redaction and any later row rewrite).
    // 2. The ledger event's clear `resolved_by` label against immutable
    //    `approvals.requested_by` (for legacy in-clear events).
    // 3. For a legacy redacted event (neither field in the ledger), fall back
    //    to `approvals.resolved_by` ONLY when the live row still reflects that
    //    checkpointed decision (matching status, `resolved_at <= cutoff_ts`,
    //    no post-decision `relay.cancelled`, no post-checkpoint resolution);
    //    otherwise record the approval as indeterminate so fresh checkpoints
    //    and unaffected windows still succeed while any export that emits a
    //    receipt needing this fact fails closed.
    let mut ids = Vec::new();
    let mut indeterminate = Vec::new();
    for (id, status, req, res, at) in rows {
        let ev = events.decided.get(&id);
        let resolved_by_cutoff =
            ev.is_some() || at.as_deref().is_some_and(|ts| cmp_ts(ts, cutoff_ts) != Ordering::Greater);
        if !resolved_by_cutoff {
            continue;
        }
        let is_self = if let Some(flag) = ev.and_then(|e| e.resolver_is_requester) {
            flag
        } else if let Some(ledger_resolver) = ev.and_then(|e| e.resolved_by.as_deref()) {
            req.as_deref().is_some_and(|a| super::labels_equal(a, ledger_resolver))
        } else if let Some(e) = ev {
            let unverifiable = events.resolved_after_cutoff.contains(&id)
                || events.latest_relay_cancel_seq.get(&id).is_some_and(|&cseq| cseq > e.seq)
                || !legacy_decision_matches_status(e.decision.as_deref(), status.as_deref())
                || at.as_deref().is_none_or(|ts| cmp_ts(ts, cutoff_ts) == Ordering::Greater)
                || (req.as_deref().is_some_and(|s| !s.trim().is_empty())
                    && res.as_deref().is_none_or(|s| s.trim().is_empty()));
            if unverifiable {
                indeterminate.push(id);
                continue;
            }
            matches!((req.as_deref(), res.as_deref()), (Some(a), Some(b)) if super::labels_equal(a, b))
        } else {
            matches!((req.as_deref(), res.as_deref()), (Some(a), Some(b)) if super::labels_equal(a, b))
        };
        if is_self {
            ids.push(id);
        }
    }
    ids.sort_unstable();
    indeterminate.sort_unstable();
    Ok((ids, indeterminate))
}

/// The stored snapshot for `checkpoint_id`, if the table and row exist.
pub fn snapshot_load(conn: &Connection, checkpoint_id: &str) -> UaResult<Option<ExportSnapshot>> {
    if !table_exists(conn, "evidence_export_snapshot")? {
        return Ok(None);
    }
    let raw: Option<String> = conn
        .query_row(
            "SELECT snapshot FROM evidence_export_snapshot WHERE checkpoint_id = ?1",
            [checkpoint_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(raw) = raw else { return Ok(None) };
    let format = serde_json::from_str::<serde_json::Value>(&raw)
        .ok()
        .and_then(|v| v.get("format").and_then(|f| f.as_str()).map(str::to_string));
    if let Some(old @ (SNAPSHOT_FORMAT_V1 | SNAPSHOT_FORMAT_V2)) = format.as_deref() {
        let missing = if old == SNAPSHOT_FORMAT_V1 {
            "the checkpoint binding, the frozen approval facts and the frozen artifact run facts"
        } else {
            "the frozen artifact run facts and checkpoint owners"
        };
        return Err(UaError::conflict(format!(
            "evidence export snapshot {checkpoint_id:?} uses format {old:?}, which predates {missing}; the \
             append-only table cannot re-capture it, so this checkpoint cannot be exported (write a new checkpoint)"
        )));
    }
    let snap: ExportSnapshot = serde_json::from_str(&raw).map_err(|e| {
        UaError::internal(format!("evidence export snapshot {checkpoint_id:?} is unreadable: {e}"))
    })?;
    if snap.format != SNAPSHOT_FORMAT {
        return Err(UaError::internal(format!(
            "evidence export snapshot {checkpoint_id:?} has unknown format {:?}",
            snap.format
        )));
    }
    Ok(Some(snap))
}

/// Freeze the export snapshot for `checkpoint_id` if none exists yet.
/// Returns `true` when this call wrote it. Called when the checkpoint is
/// written (`ua evidence checkpoint`) and, for a checkpoint written before
/// snapshots existed, on its first export.
pub fn snapshot_checkpoint(conn: &Connection, checkpoint_id: &str, now: &str) -> UaResult<bool> {
    if !table_exists(conn, "evidence_export_snapshot")? {
        return Err(UaError::internal("evidence_export_snapshot table is missing from this database"));
    }
    if snapshot_load(conn, checkpoint_id)?.is_some() {
        return Ok(false);
    }
    let cp = checkpoint_get(conn, checkpoint_id)?
        .ok_or_else(|| UaError::not_found(format!("no checkpoint {checkpoint_id:?}")))?;
    let snap = snapshot_capture(conn, &cp)?;
    conn.execute(
        "INSERT INTO evidence_export_snapshot (checkpoint_id, snapshot, created_at) VALUES (?1, ?2, ?3)",
        rusqlite::params![
            checkpoint_id,
            String::from_utf8(to_canonical_bytes(&snap)?)
                .map_err(|e| UaError::internal(format!("encoding snapshot: {e}")))?,
            now
        ],
    )?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Slice I7a: an organization bundle counts OAuth codes and tokens
    /// through their grant's organization, never another organization's,
    /// and never a row whose grant is gone; a hub bundle counts them all.
    #[test]
    fn oauth_codes_and_tokens_count_in_their_grants_organization() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE oauth_grants (family_id TEXT PRIMARY KEY, org_id TEXT NOT NULL, created_at TEXT);
             CREATE TABLE oauth_codes (code_hash TEXT PRIMARY KEY, family_id TEXT NOT NULL, created_at TEXT);
             CREATE TABLE oauth_tokens (token_hash TEXT PRIMARY KEY, family_id TEXT NOT NULL, issued_at TEXT);
             INSERT INTO oauth_grants VALUES ('ga', 'default', '2026-01-01T00:00:00+00:00'),
                                             ('gb', 'org-b', '2026-01-01T00:00:00+00:00');
             INSERT INTO oauth_codes VALUES ('c1', 'ga', '2026-01-01T00:00:00+00:00'),
                                            ('c2', 'gb', '2026-01-01T00:00:00+00:00'),
                                            ('c3', 'gone', '2026-01-01T00:00:00+00:00');
             INSERT INTO oauth_tokens VALUES ('t1', 'ga', '2026-01-01T00:00:00+00:00'),
                                             ('t2', 'ga', '2026-01-01T00:00:00+00:00'),
                                             ('t3', 'gb', '2026-01-01T00:00:00+00:00');",
        )
        .unwrap();
        let cutoff = "2026-02-01T00:00:00+00:00";
        let n = |table: &str, org: Option<&str>, ts: &str| {
            table_timestamps(&c, table, org, &[ts], cutoff).unwrap().len()
        };
        assert_eq!(n("oauth_codes", Some("default"), "created_at"), 1);
        assert_eq!(n("oauth_codes", Some("org-b"), "created_at"), 1);
        assert_eq!(n("oauth_codes", None, "created_at"), 3);
        assert_eq!(n("oauth_tokens", Some("default"), "issued_at"), 2);
        assert_eq!(n("oauth_tokens", Some("org-b"), "issued_at"), 1);
        assert_eq!(n("oauth_tokens", Some("org-c"), "issued_at"), 0);
    }

    #[test]
    fn revision_binding_precedence_and_contradiction_fail_closed() {
        let ev_att1 = RevisedEventBinding {
            seq: 10,
            org_id: "default".into(),
            run_id: Some("run-1".into()),
            attempt: Some(1),
        };
        // Agreeing ledger event and stored columns -> Recorded(Some, Some).
        assert_eq!(
            resolve_artifact_recorded_binding(&[&ev_att1], Some("run-1"), Some(1)),
            ArtifactRecordedBinding::Recorded { run_id: Some("run-1".into()), attempt: Some(1) }
        );
        // Contradicted attempt between ledger event and stored column -> both null (pair invariant).
        assert_eq!(
            resolve_artifact_recorded_binding(&[&ev_att1], Some("run-1"), Some(2)),
            ArtifactRecordedBinding::Recorded { run_id: None, attempt: None }
        );
        // Contradicted run_id -> both null.
        assert_eq!(
            resolve_artifact_recorded_binding(&[&ev_att1], Some("run-other"), Some(1)),
            ArtifactRecordedBinding::Recorded { run_id: None, attempt: None }
        );
        // Half-recorded pair (run_id without attempt) -> both null (pair invariant).
        assert_eq!(
            resolve_artifact_recorded_binding(&[], Some("run-1"), None),
            ArtifactRecordedBinding::Recorded { run_id: None, attempt: None }
        );
        // Disagreeing duplicate revised events -> both null (R4 parity with check 1b).
        let ev_att2 = RevisedEventBinding {
            seq: 11,
            org_id: "default".into(),
            run_id: Some("run-1".into()),
            attempt: Some(2),
        };
        assert_eq!(
            resolve_artifact_recorded_binding(&[&ev_att1, &ev_att2], None, None),
            ArtifactRecordedBinding::Recorded { run_id: None, attempt: None }
        );
        // Neither recorded anything -> Unrecorded (eligible for fallback).
        assert_eq!(resolve_artifact_recorded_binding(&[], None, None), ArtifactRecordedBinding::Unrecorded);

        // Transition contradiction check: run-1 was attempt 1 at seq 5, resumed to attempt 2 at seq 20.
        let mut transitions = BTreeMap::new();
        transitions.insert(
            "run-1".to_string(),
            vec![
                RunTransitionPoint {
                    seq: 5,
                    org_id: "default".into(),
                    created_at: "2026-11-20T00:01:00Z".into(),
                    attempt: 1,
                },
                RunTransitionPoint {
                    seq: 20,
                    org_id: "default".into(),
                    created_at: "2026-11-20T00:05:00Z".into(),
                    attempt: 2,
                },
            ],
        );
        // At seq 10 (before resume), claiming attempt 2 is contradicted; claiming attempt 1 is not.
        assert!(attempt_contradicted_by_transitions(
            &transitions,
            "run-1",
            "default",
            Some(10),
            "2026-11-20T00:02:00Z",
            2
        ));
        assert!(!attempt_contradicted_by_transitions(
            &transitions,
            "run-1",
            "default",
            Some(10),
            "2026-11-20T00:02:00Z",
            1
        ));
        // At seq 25 (after resume), claiming attempt 2 is not contradicted.
        assert!(!attempt_contradicted_by_transitions(
            &transitions,
            "run-1",
            "default",
            Some(25),
            "2026-11-20T00:06:00Z",
            2
        ));

        // Approval transition binding reconciliation.
        let mut approval_tx = BTreeMap::new();
        record_approval_transition(&mut approval_tx, 2, "default".into(), Some("run-1".into()), Some(1));
        assert_eq!(
            resolve_approval_transition_binding(&approval_tx[&2], Some("run-1".into())),
            (Some("run-1".into()), Some(1))
        );
        // Contradicted approval row run_id -> (None, None).
        assert_eq!(
            resolve_approval_transition_binding(&approval_tx[&2], Some("run-other".into())),
            (None, None)
        );
        // Second conflicting transition for same approval_id -> attempt becomes None.
        record_approval_transition(&mut approval_tx, 2, "default".into(), Some("run-1".into()), Some(2));
        assert_eq!(
            resolve_approval_transition_binding(&approval_tx[&2], Some("run-1".into())),
            (Some("run-1".into()), None)
        );
    }
}
