//! Exact run-attempt binding storage helpers (`#3397` S2,
//! `docs/artifact-policy-attempt-binding.md` §4).
//!
//! Adds nullable, CHECK-constrained `(run_id, attempt, fence, binding_origin)`
//! columns to `deliverable_revisions`, `handoff_bindings`, and
//! `policy_authorizations` via additive schema part `attempt_binding.v1`, and
//! keeps all direct SQL for those columns in `ua-store` (`tests/it/sql_guard.rs`,
//! `tests/it/label_key_guard.rs`).

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use ua_core::UaResult;

use crate::{SchemaPart, WriteTx};

/// Additive schema part (`attempt_binding.v1`, task `#3397` S2).
///
/// Adds nullable, CHECK-constrained run-attempt binding columns to
/// `deliverable_revisions`, `handoff_bindings`, and `policy_authorizations`
/// without altering existing rows or released schema parts.
pub const SCHEMA: SchemaPart = SchemaPart {
    name: "attempt_binding.v1",
    sql: "
ALTER TABLE deliverable_revisions ADD COLUMN run_id TEXT;
ALTER TABLE deliverable_revisions ADD COLUMN attempt INTEGER
    CHECK (attempt IS NULL OR attempt >= 1);
ALTER TABLE deliverable_revisions ADD COLUMN fence INTEGER
    CHECK (fence IS NULL OR fence >= 1);
ALTER TABLE deliverable_revisions ADD COLUMN binding_origin TEXT
    CHECK (binding_origin IS NULL OR binding_origin IN ('run_credential','live_run','carried_from_revision','operator_cited'));

ALTER TABLE handoff_bindings ADD COLUMN run_id TEXT;
ALTER TABLE handoff_bindings ADD COLUMN attempt INTEGER
    CHECK (attempt IS NULL OR attempt >= 1);
ALTER TABLE handoff_bindings ADD COLUMN fence INTEGER
    CHECK (fence IS NULL OR fence >= 1);
ALTER TABLE handoff_bindings ADD COLUMN binding_origin TEXT
    CHECK (binding_origin IS NULL OR binding_origin IN ('run_credential','live_run','carried_from_revision','operator_cited'));

ALTER TABLE policy_authorizations ADD COLUMN run_id TEXT;
ALTER TABLE policy_authorizations ADD COLUMN attempt INTEGER
    CHECK (attempt IS NULL OR attempt >= 1);
ALTER TABLE policy_authorizations ADD COLUMN fence INTEGER
    CHECK (fence IS NULL OR fence >= 1);
ALTER TABLE policy_authorizations ADD COLUMN binding_origin TEXT
    CHECK (binding_origin IS NULL OR binding_origin IN ('run_credential','live_run','carried_from_revision','operator_cited'));
",
};

/// Closed provenance vocabulary for an attempt binding (`docs/artifact-policy-attempt-binding.md` §2 R5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingOrigin {
    /// Bound directly from a verified run-scoped session credential (`uas_...`).
    RunCredential,
    /// Caller supplied a `run_id` verified to be live (`claimed`/`launched`/`running`) for this task.
    LiveRun,
    /// Carried forward verbatim from a previously verified deliverable revision or handoff binding.
    CarriedFromRevision,
    /// Verified operator explicitly cited an ended/historical run (`hub-assertion` offline).
    OperatorCited,
}

impl BindingOrigin {
    pub const ALL: &'static [&'static str] =
        &["run_credential", "live_run", "carried_from_revision", "operator_cited"];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::RunCredential => "run_credential",
            Self::LiveRun => "live_run",
            Self::CarriedFromRevision => "carried_from_revision",
            Self::OperatorCited => "operator_cited",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "run_credential" => Some(Self::RunCredential),
            "live_run" => Some(Self::LiveRun),
            "carried_from_revision" => Some(Self::CarriedFromRevision),
            "operator_cited" => Some(Self::OperatorCited),
            _ => None,
        }
    }
}

/// One verified `(run_id, attempt, fence, binding_origin)` tuple.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptBinding {
    pub run_id: String,
    pub attempt: i64,
    pub fence: i64,
    pub binding_origin: BindingOrigin,
}

impl AttemptBinding {
    /// True when `(run_id, attempt, fence)` match identically (ignoring `binding_origin`).
    pub fn same_attempt(&self, other: &Self) -> bool {
        self.run_id == other.run_id && self.attempt == other.attempt && self.fence == other.fence
    }
}

/// Dispatch run metadata read inside a transaction for R5 validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchRunFacts {
    pub run_id: String,
    pub task_id: i64,
    pub state: String,
    pub attempt: i64,
    pub fence: i64,
}

impl DispatchRunFacts {
    /// True when the run is currently in a live state (`claimed`, `launched`, `running`).
    pub fn is_live(&self) -> bool {
        matches!(self.state.as_str(), "claimed" | "launched" | "running")
    }
}

fn decode_row(
    run_id: Option<String>,
    attempt: Option<i64>,
    fence: Option<i64>,
    origin: Option<String>,
) -> Option<AttemptBinding> {
    let run_id = run_id.filter(|s| !s.trim().is_empty())?;
    let attempt = attempt.filter(|a| *a >= 1)?;
    let fence = fence.filter(|f| *f >= 1)?;
    let binding_origin = origin.as_deref().and_then(BindingOrigin::parse)?;
    Some(AttemptBinding { run_id, attempt, fence, binding_origin })
}

fn table_has_run_id_column(c: &Connection, table: &str) -> UaResult<bool> {
    let mut stmt = c.prepare(&format!("PRAGMA table_info({table})"))?;
    let cols: Vec<String> = stmt.query_map([], |r| r.get::<_, String>(1))?.collect::<Result<Vec<_>, _>>()?;
    Ok(cols.iter().any(|col| col == "run_id"))
}

/// Look up a `dispatch_runs` row scoped strictly to `org_id` and `run_id`.
pub fn dispatch_run_facts(c: &Connection, org_id: &str, run_id: &str) -> UaResult<Option<DispatchRunFacts>> {
    Ok(c.query_row(
        "SELECT run_id, task_id, state, attempt, fence FROM dispatch_runs \
         WHERE org_id = ?1 AND run_id = ?2",
        params![org_id, run_id],
        |r| {
            Ok(DispatchRunFacts {
                run_id: r.get(0)?,
                task_id: r.get(1)?,
                state: r.get(2)?,
                attempt: r.get(3)?,
                fence: r.get(4)?,
            })
        },
    )
    .optional()?)
}

type RawAttemptRow = (Option<String>, Option<i64>, Option<i64>, Option<String>);

/// Read the recorded attempt binding on `deliverable_revisions` by `revision_id` in `org_id`.
pub fn revision_attempt_by_id(
    c: &Connection,
    org_id: &str,
    revision_id: i64,
) -> UaResult<Option<AttemptBinding>> {
    if !table_has_run_id_column(c, "deliverable_revisions")? {
        return Ok(None);
    }
    let row: Option<RawAttemptRow> = c
        .query_row(
            "SELECT run_id, attempt, fence, binding_origin FROM deliverable_revisions \
             WHERE org_id = ?1 AND id = ?2",
            params![org_id, revision_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    Ok(row.and_then(|(r, a, f, o)| decode_row(r, a, f, o)))
}

/// Read the recorded attempt binding on the unique commit deliverable revision
/// for `(org_id, task_id, head_sha)`.
pub fn commit_revision_attempt(
    c: &Connection,
    org_id: &str,
    task_id: i64,
    head_sha: &str,
) -> UaResult<Option<AttemptBinding>> {
    if !table_has_run_id_column(c, "deliverable_revisions")? {
        return Ok(None);
    }
    let target_sha = head_sha.trim();
    let mut stmt = c.prepare(
        "SELECT r.identity, r.run_id, r.attempt, r.fence, r.binding_origin \
         FROM deliverable_revisions r \
         JOIN deliverables d ON d.id = r.deliverable_id AND d.org_id = r.org_id \
         WHERE d.org_id = ?1 AND d.task_id = ?2 AND d.kind = 'commit'",
    )?;
    let rows = stmt.query_map(params![org_id, task_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Option<String>>(1)?,
            r.get::<_, Option<i64>>(2)?,
            r.get::<_, Option<i64>>(3)?,
            r.get::<_, Option<String>>(4)?,
        ))
    })?;
    for row in rows {
        let (rev_sha, r, a, f, o) = row?;
        if rev_sha.eq_ignore_ascii_case(target_sha) {
            return Ok(decode_row(r, a, f, o));
        }
    }
    Ok(None)
}

/// Insert a `deliverable_revisions` row together with its verified run-attempt
/// provenance in a single `INSERT` (compatible with `deliverable_revisions_immutable`).
#[allow(clippy::too_many_arguments)]
pub fn insert_deliverable_revision_with_attempt(
    tx: &WriteTx<'_>,
    org_id: &str,
    deliverable_id: i64,
    rev_no: i64,
    identity: &str,
    repo: &str,
    summary: Option<&str>,
    producer: &str,
    recorded_at: &str,
    b: &AttemptBinding,
) -> UaResult<i64> {
    tx.execute(
        "INSERT INTO deliverable_revisions (org_id, deliverable_id, rev_no, identity, repo, summary, \
         producer, recorded_at, run_id, attempt, fence, binding_origin) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            org_id,
            deliverable_id,
            rev_no,
            identity,
            repo,
            summary,
            producer,
            recorded_at,
            b.run_id,
            b.attempt,
            b.fence,
            b.binding_origin.as_str(),
        ],
    )?;
    Ok(tx.last_insert_rowid())
}

/// Stamp the recorded attempt binding on an unreleased `handoff_bindings` row.
pub fn stamp_handoff_binding_attempt(
    tx: &WriteTx<'_>,
    org_id: &str,
    binding_id: &str,
    b: &AttemptBinding,
) -> UaResult<()> {
    tx.execute(
        "UPDATE handoff_bindings SET run_id = ?3, attempt = ?4, fence = ?5, binding_origin = ?6 \
         WHERE org_id = ?1 AND binding_id = ?2",
        params![org_id, binding_id, b.run_id, b.attempt, b.fence, b.binding_origin.as_str()],
    )?;
    Ok(())
}

/// Read the recorded attempt binding on the latest `handoff_bindings` row for
/// `(org_id, task_id, head_sha, repo)` that carries one.
pub fn handoff_binding_attempt(
    c: &Connection,
    org_id: &str,
    task_id: i64,
    head_sha: &str,
    repo: &str,
) -> UaResult<Option<AttemptBinding>> {
    if !table_has_run_id_column(c, "handoff_bindings")? {
        return Ok(None);
    }
    let head = head_sha.trim().to_ascii_lowercase();
    let row: Option<RawAttemptRow> = c
        .query_row(
            "SELECT run_id, attempt, fence, binding_origin FROM handoff_bindings \
             WHERE org_id = ?1 AND task_id = ?2 AND head_sha = ?3 AND lower(repo) = lower(?4) \
               AND run_id IS NOT NULL \
             ORDER BY released_at DESC, bound_at DESC, rowid DESC LIMIT 1",
            params![org_id, task_id, head, repo],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    Ok(row.and_then(|(r, a, f, o)| decode_row(r, a, f, o)))
}

/// Stamp the recorded attempt binding on a newly inserted `policy_authorizations` row.
pub fn stamp_policy_authorization_attempt(
    tx: &WriteTx<'_>,
    org_id: &str,
    auth_id: i64,
    b: &AttemptBinding,
) -> UaResult<()> {
    tx.execute(
        "UPDATE policy_authorizations SET run_id = ?3, attempt = ?4, fence = ?5, binding_origin = ?6 \
         WHERE org_id = ?1 AND id = ?2",
        params![org_id, auth_id, b.run_id, b.attempt, b.fence, b.binding_origin.as_str()],
    )?;
    Ok(())
}

/// Read the recorded attempt binding on a `policy_authorizations` row.
pub fn policy_authorization_attempt(
    c: &Connection,
    org_id: &str,
    auth_id: i64,
) -> UaResult<Option<AttemptBinding>> {
    if !table_has_run_id_column(c, "policy_authorizations")? {
        return Ok(None);
    }
    let row: Option<RawAttemptRow> = c
        .query_row(
            "SELECT run_id, attempt, fence, binding_origin FROM policy_authorizations \
             WHERE org_id = ?1 AND id = ?2",
            params![org_id, auth_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    Ok(row.and_then(|(r, a, f, o)| decode_row(r, a, f, o)))
}

/// Attach `(run_id, attempt, fence, binding_origin)` fields onto a ledger event JSON object.
pub fn put_event_fields(ev: &mut Value, b: &AttemptBinding) {
    if let Some(obj) = ev.as_object_mut() {
        obj.insert("run_id".into(), json!(b.run_id));
        obj.insert("attempt".into(), json!(b.attempt));
        obj.insert("fence".into(), json!(b.fence));
        obj.insert("binding_origin".into(), json!(b.binding_origin.as_str()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_origin_round_trips_closed_set() {
        for raw in BindingOrigin::ALL {
            let parsed = BindingOrigin::parse(raw).expect("known origin");
            assert_eq!(parsed.as_str(), *raw);
        }
        assert!(BindingOrigin::parse("guessed").is_none());
    }
}
