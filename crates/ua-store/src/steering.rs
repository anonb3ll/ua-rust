//! Storage for built-in nudge-only steering reactor state
//! (`docs/team-board-and-steering.md` §6, slice 4, task #3195).
//!
//! All SQL for steering nudges and candidate discovery lives here so
//! `ua-server` stays SQL-free (`sql_guard`) and every query filters strictly
//! on `org_id` and immutable ids (`label_key_guard`).
//!
//! v1 is strictly nudge-only (`idle_watchdog` and `publish_nudge`). No
//! cancellation, halt, or stop paths live here.

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use ua_core::{UaError, UaResult};

use crate::db::WriteTx;
use crate::ledger::{self, EventInput};
use crate::schema::{Procedure, SchemaPart};

/// Hub-internal system actor label for the steering reactor.
pub const STEERING_ACTOR: &str = "steering-reactor";

/// Ledger channel written atomically alongside every recorded steering nudge.
pub const STEERING_NUDGE_CHANNEL: &str = "agent.steering.nudge";

/// Self-trigger marker written on every steering row and ledger event.
pub const STEERING_REACTOR_MARKER: &str = "steering_reactor";

pub const DEFAULT_IDLE_WINDOW_SECS: i64 = 900;
pub const MIN_IDLE_WINDOW_SECS: i64 = 60;
pub const MAX_IDLE_WINDOW_SECS: i64 = 86_400;

pub const DEFAULT_MAX_NUDGES_PER_CLAIM: i64 = 3;
pub const MIN_MAX_NUDGES_PER_CLAIM: i64 = 1;
pub const MAX_MAX_NUDGES_PER_CLAIM: i64 = 20;

/// Maximum age (seconds) of an ended session eligible for `publish_nudge`.
/// Keeps `publish_candidates` bounded to recent sessions and prevents turning
/// the rule on from nudging about historical sessions.
pub const PUBLISH_LOOKBACK_SECS: i64 = 3_600;

/// `steering.v1`: durable deduplication and per-claim nudge cap table for
/// the nudge-only steering reactor (`docs/team-board-and-steering.md` §6).
pub const SCHEMA: SchemaPart = SchemaPart {
    name: "steering.v1",
    sql: "
CREATE TABLE IF NOT EXISTS steering_nudges (
    id             TEXT PRIMARY KEY,
    org_id         TEXT NOT NULL REFERENCES orgs(id),
    rule           TEXT NOT NULL CHECK (rule IN ('idle_watchdog', 'publish_nudge')),
    target_key     TEXT NOT NULL,
    window_start   INTEGER NOT NULL,
    worker_key     TEXT NOT NULL,
    claim_key      TEXT NOT NULL,
    task_id        INTEGER,
    session_id     TEXT,
    nudge_index    INTEGER NOT NULL CHECK (nudge_index >= 1),
    reactor_marker TEXT NOT NULL DEFAULT 'steering_reactor'
                   CHECK (reactor_marker = 'steering_reactor'),
    ledger_ulid    TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    UNIQUE (org_id, rule, target_key, window_start)
);
CREATE INDEX IF NOT EXISTS idx_steering_nudges_claim
    ON steering_nudges (org_id, rule, worker_key, claim_key);
",
};

/// `organization.v1.steering`: generated `_org_exists`, `_org_immutable`,
/// `_org_no_move`, and `_org_no_move_update` guards on `steering_nudges`.
pub const TENANT_PART: Procedure = crate::org::tenant_part("organization.v1.steering", &["steering_nudges"]);

/// Built-in v1 nudge-only steering rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SteeringRule {
    IdleWatchdog,
    PublishNudge,
}

impl SteeringRule {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IdleWatchdog => "idle_watchdog",
            Self::PublishNudge => "publish_nudge",
        }
    }
}

/// Active per-organization steering configuration loaded from `orgs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgSteeringConfig {
    pub org_id: String,
    pub idle_watchdog: bool,
    pub idle_window_secs: i64,
    pub publish_nudge: bool,
    pub max_nudges_per_claim: i64,
}

/// A claimed `doing` task in one organization being evaluated by `idle_watchdog`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdleCandidate {
    pub task_id: i64,
    pub worker_label: String,
    pub worker_key: String,
    pub session_id: Option<String>,
    pub claim_key: String,
    pub last_activity_at: String,
}

/// An ended session in one organization with no workflow or board update during
/// its run, evaluated by `publish_nudge`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishCandidate {
    pub session_id: String,
    pub task_id: i64,
    pub worker_label: String,
    pub worker_key: String,
    pub started_at: String,
    pub ended_at: String,
    pub claim_key: String,
}

/// Pre-dispatch eligibility check for one `(org, rule, subject, window_start)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NudgeEligibility {
    Eligible { next_index: i64 },
    DuplicateWindow,
    ClaimCapReached { count: i64 },
}

/// Delivery outcome recorded on the paired `agent.steering.nudge` ledger event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NudgeOutcome<'a> {
    Sent,
    Refused { error_code: &'a str },
}

/// Input to [`record_nudge`].
#[derive(Debug, Clone)]
pub struct NewSteeringNudge<'a> {
    pub rule: SteeringRule,
    pub subject: &'a str,
    pub window_start: i64,
    pub min_gap_secs: i64,
    pub worker_key: &'a str,
    pub claim_key: &'a str,
    pub task_id: Option<i64>,
    pub session_id: Option<&'a str>,
    pub max_nudges_per_claim: i64,
    pub outcome: NudgeOutcome<'a>,
}

/// Committed steering nudge row + paired ledger event ULID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedNudge {
    pub id: String,
    pub nudge_index: i64,
    pub ledger_ulid: String,
}

/// True when an event was emitted by the steering reactor itself and must be
/// ignored by subscribers so the reactor can never self-trigger.
pub fn is_reactor_event(channel: &str, payload: &Value, actor_label: Option<&str>) -> bool {
    if channel.starts_with("agent.steering.") {
        return true;
    }
    if payload.get("steering_reactor").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    if payload.get("reactor_marker").and_then(Value::as_str) == Some(STEERING_REACTOR_MARKER) {
        return true;
    }
    if payload
        .get("from_agent")
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case(STEERING_ACTOR))
    {
        return true;
    }
    actor_label.is_some_and(|s| s.eq_ignore_ascii_case(STEERING_ACTOR))
}

/// Active organizations that have opted into at least one v1 steering rule.
pub fn enabled_orgs(conn: &Connection) -> UaResult<Vec<OrgSteeringConfig>> {
    let mut stmt = conn.prepare(
        "SELECT id, steering_idle_watchdog, steering_idle_window_secs, \
                steering_publish_nudge, steering_max_nudges_per_claim \
         FROM orgs \
         WHERE status = 'active' \
           AND (steering_idle_watchdog = 1 OR steering_publish_nudge = 1) \
         ORDER BY id",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(OrgSteeringConfig {
                org_id: r.get(0)?,
                idle_watchdog: r.get::<_, i64>(1)? != 0,
                idle_window_secs: r.get(2)?,
                publish_nudge: r.get::<_, i64>(3)? != 0,
                max_nudges_per_claim: r.get(4)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Format a stable claim key that changes whenever a task's claim ownership
/// changes (`ownership_generation` or `claimed_at`).
pub fn format_claim_key(task_id: i64, ownership_generation: i64, claimed_at: Option<&str>) -> String {
    let claimed = claimed_at.unwrap_or("unclaimed");
    format!("task:{task_id}:gen:{ownership_generation}:claimed:{claimed}")
}

/// Claimed `doing` tasks in `org_id` for `idle_watchdog` evaluation.
///
/// Activity is the latest timestamp across `tasks.claimed_at`,
/// `tasks.updated_at`, `task_workflow.updated_at`, and non-system
/// `board_entries.created_at` on `task:<task_id>`. System/reactor entries are
/// explicitly excluded so a reactor nudge never resets idle detection.
pub fn idle_candidates(conn: &Connection, org_id: &str) -> UaResult<Vec<IdleCandidate>> {
    let mut stmt = conn.prepare(
        "SELECT t.id, t.claimed_by, t.claimed_by_id, t.claimed_at, t.updated_at, \
                t.ownership_generation, \
                (SELECT tw.updated_at FROM task_workflow tw \
                 WHERE tw.task_id = t.id AND tw.org_id = t.org_id), \
                (SELECT MAX(b.created_at) FROM board_entries b \
                 WHERE b.org_id = t.org_id \
                   AND b.board_id = ('task:' || t.id) \
                   AND b.principal_kind != 'system') \
         FROM tasks t \
         WHERE t.org_id = ?1 \
           AND t.status = 'doing' \
           AND t.claimed_by IS NOT NULL \
           AND t.archived_at IS NULL \
         ORDER BY t.id",
    )?;
    struct RawIdleRow {
        task_id: i64,
        worker_label: String,
        claimed_by_id: Option<String>,
        claimed_at: Option<String>,
        updated_at: String,
        ownership_gen: i64,
        wf_updated: Option<String>,
        board_updated: Option<String>,
    }

    let raw_rows: Vec<RawIdleRow> = stmt
        .query_map(params![org_id], |r| {
            Ok(RawIdleRow {
                task_id: r.get(0)?,
                worker_label: r.get(1)?,
                claimed_by_id: r.get(2)?,
                claimed_at: r.get(3)?,
                updated_at: r.get(4)?,
                ownership_gen: r.get(5)?,
                wf_updated: r.get(6)?,
                board_updated: r.get(7)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut out = Vec::with_capacity(raw_rows.len());
    for RawIdleRow {
        task_id,
        worker_label,
        claimed_by_id,
        claimed_at,
        updated_at,
        ownership_gen,
        wf_updated,
        board_updated,
    } in raw_rows
    {
        if worker_label.eq_ignore_ascii_case(STEERING_ACTOR) {
            continue;
        }
        let worker_key = claimed_by_id.clone().unwrap_or_else(|| format!("label:{worker_label}"));
        let session_id =
            active_session_for_worker(conn, org_id, task_id, claimed_by_id.as_deref(), &worker_label)?;
        let last_activity_at = [
            claimed_at.as_deref(),
            Some(updated_at.as_str()),
            wf_updated.as_deref(),
            board_updated.as_deref(),
        ]
        .into_iter()
        .flatten()
        .max()
        .unwrap_or(&updated_at)
        .to_string();
        let claim_key = format_claim_key(task_id, ownership_gen, claimed_at.as_deref());
        out.push(IdleCandidate {
            task_id,
            worker_label,
            worker_key,
            session_id,
            claim_key,
            last_activity_at,
        });
    }
    Ok(out)
}

fn active_session_for_worker(
    conn: &Connection,
    org_id: &str,
    task_id: i64,
    agent_id: Option<&str>,
    worker_label: &str,
) -> UaResult<Option<String>> {
    if let Some(aid) = agent_id {
        let found: Option<String> = conn
            .query_row(
                "SELECT id FROM agent_sessions \
                 WHERE org_id = ?1 \
                   AND agent_id = ?2 \
                   AND status IN ('starting', 'running', 'waiting') \
                 ORDER BY CASE WHEN task_id = ?3 THEN 0 ELSE 1 END, last_heartbeat_at DESC, id DESC \
                 LIMIT 1",
                params![org_id, aid, task_id],
                |r| r.get(0),
            )
            .optional()?;
        return Ok(found);
    }
    let mut stmt = conn.prepare(
        "SELECT id, agent FROM agent_sessions \
         WHERE org_id = ?1 \
           AND agent_id IS NULL \
           AND status IN ('starting', 'running', 'waiting') \
         ORDER BY CASE WHEN task_id = ?2 THEN 0 ELSE 1 END, last_heartbeat_at DESC, id DESC",
    )?;
    let rows = stmt
        .query_map(params![org_id, task_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows.into_iter().find(|(_, label)| label == worker_label).map(|(id, _)| id))
}

/// Recently ended task-bound sessions in `org_id` (`ended_at >= ended_after`)
/// on still-active tasks (`status NOT IN ('done', 'cancelled')`) that produced
/// neither a `task_workflow` update nor a non-system `board_entries` post
/// during their run.
///
/// Sessions closed via `session_rotate` (`exit_status = 'rotated'`) are
/// skipped because rotation already seals a handoff and posts a board `RETIRE`.
pub fn publish_candidates(
    conn: &Connection,
    org_id: &str,
    ended_after: &str,
) -> UaResult<Vec<PublishCandidate>> {
    let mut stmt = conn.prepare(
        "SELECT s.id, s.task_id, s.agent, s.agent_id, s.started_at, s.ended_at, \
                t.ownership_generation, t.claimed_at \
         FROM agent_sessions s \
         JOIN tasks t ON t.id = s.task_id AND t.org_id = s.org_id \
         WHERE s.org_id = ?1 \
           AND s.task_id IS NOT NULL \
           AND s.status IN ('completed', 'failed', 'abandoned') \
           AND s.ended_at IS NOT NULL \
           AND s.ended_at >= ?2 \
           AND COALESCE(s.exit_status, '') != 'rotated' \
           AND t.archived_at IS NULL \
           AND t.status NOT IN ('done', 'cancelled') \
           AND NOT EXISTS ( \
               SELECT 1 FROM task_workflow tw \
               WHERE tw.task_id = s.task_id AND tw.org_id = s.org_id \
                 AND tw.updated_at IS NOT NULL AND tw.updated_at >= s.started_at \
           ) \
           AND NOT EXISTS ( \
               SELECT 1 FROM board_entries b \
               WHERE b.org_id = s.org_id \
                 AND b.board_id = ('task:' || s.task_id) \
                 AND b.principal_kind != 'system' \
                 AND b.created_at >= s.started_at \
           ) \
         ORDER BY s.ended_at ASC, s.id ASC",
    )?;
    let rows = stmt
        .query_map(params![org_id, ended_after], |r| {
            let session_id: String = r.get(0)?;
            let task_id: i64 = r.get(1)?;
            let worker_label: String = r.get(2)?;
            let agent_id: Option<String> = r.get(3)?;
            let started_at: String = r.get(4)?;
            let ended_at: String = r.get(5)?;
            let ownership_gen: i64 = r.get(6)?;
            let claimed_at: Option<String> = r.get(7)?;
            let worker_key = agent_id.unwrap_or_else(|| format!("label:{worker_label}"));
            let claim_key = format_claim_key(task_id, ownership_gen, claimed_at.as_deref());
            Ok(PublishCandidate {
                session_id,
                task_id,
                worker_label,
                worker_key,
                started_at,
                ended_at,
                claim_key,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows.into_iter().filter(|c| !c.worker_label.eq_ignore_ascii_case(STEERING_ACTOR)).collect())
}

/// Check durable SQLite dedupe, minimum inter-nudge gap, and per-worker-per-claim
/// cap before dispatching a nudge through `Registry::call`.
#[allow(clippy::too_many_arguments)]
pub fn check_nudge_eligible(
    conn: &Connection,
    org_id: &str,
    rule: SteeringRule,
    subject: &str,
    window_start: i64,
    min_gap_secs: i64,
    worker_key: &str,
    claim_key: &str,
    max_nudges_per_claim: i64,
) -> UaResult<NudgeEligibility> {
    let dup: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM steering_nudges \
             WHERE org_id = ?1 AND rule = ?2 AND target_key = ?3 AND window_start = ?4",
            params![org_id, rule.as_str(), subject, window_start],
            |r| r.get(0),
        )
        .optional()?;
    if dup.is_some() {
        return Ok(NudgeEligibility::DuplicateWindow);
    }
    if min_gap_secs > 0 {
        let last_window: Option<i64> = conn
            .query_row(
                "SELECT MAX(window_start) FROM steering_nudges \
                 WHERE org_id = ?1 AND rule = ?2 AND target_key = ?3 AND claim_key = ?4",
                params![org_id, rule.as_str(), subject, claim_key],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        if let Some(last) = last_window
            && window_start.saturating_sub(last) < min_gap_secs
        {
            return Ok(NudgeEligibility::DuplicateWindow);
        }
    }
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM steering_nudges \
         WHERE org_id = ?1 AND rule = ?2 AND worker_key = ?3 AND claim_key = ?4",
        params![org_id, rule.as_str(), worker_key, claim_key],
        |r| r.get(0),
    )?;
    if count >= max_nudges_per_claim {
        return Ok(NudgeEligibility::ClaimCapReached { count });
    }
    Ok(NudgeEligibility::Eligible { next_index: count + 1 })
}

/// Record a steering nudge and append its paired `agent.steering.nudge` ledger
/// row in the same `BEGIN IMMEDIATE` write transaction. Returns `Ok(None)` if
/// the `(org_id, rule, subject, window_start)` dedupe key, minimum inter-nudge
/// gap, or per-claim cap was already reached.
pub fn record_nudge(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    input: &NewSteeringNudge<'_>,
) -> UaResult<Option<RecordedNudge>> {
    let next_index = match check_nudge_eligible(
        tx,
        org_id,
        input.rule,
        input.subject,
        input.window_start,
        input.min_gap_secs,
        input.worker_key,
        input.claim_key,
        input.max_nudges_per_claim,
    )? {
        NudgeEligibility::Eligible { next_index } => next_index,
        NudgeEligibility::DuplicateWindow | NudgeEligibility::ClaimCapReached { .. } => return Ok(None),
    };

    let id = ulid::Ulid::generate().to_string();
    let created_at = ua_core::time::now();
    let outcome_str = match input.outcome {
        NudgeOutcome::Sent => "sent",
        NudgeOutcome::Refused { .. } => "refused",
    };
    let mut payload = json!({
        "org_id": org_id,
        "rule": input.rule.as_str(),
        "subject": input.subject,
        "window_start": input.window_start,
        "claim_key": input.claim_key,
        "nudge_index": next_index,
        "outcome": outcome_str,
        "reactor_marker": STEERING_REACTOR_MARKER,
        "steering_reactor": true,
    });
    if let NudgeOutcome::Refused { error_code } = input.outcome {
        payload["error_code"] = json!(error_code);
    }
    if let Some(task_id) = input.task_id {
        payload["task_id"] = json!(task_id);
    }
    if let Some(session_id) = input.session_id {
        payload["session_id"] = json!(session_id);
    }
    let event =
        ledger::append(tx, EventInput::new(org_id, STEERING_NUDGE_CHANNEL, payload).by(STEERING_ACTOR))?
            .ok_or_else(|| UaError::internal("agent.steering.nudge was not appended"))?;
    tx.execute(
        "INSERT INTO steering_nudges ( \
             id, org_id, rule, target_key, window_start, worker_key, claim_key, \
             task_id, session_id, nudge_index, reactor_marker, ledger_ulid, created_at \
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            id,
            org_id,
            input.rule.as_str(),
            input.subject,
            input.window_start,
            input.worker_key,
            input.claim_key,
            input.task_id,
            input.session_id,
            next_index,
            STEERING_REACTOR_MARKER,
            event.ulid,
            created_at,
        ],
    )?;
    Ok(Some(RecordedNudge { id, nudge_index: next_index, ledger_ulid: event.ulid }))
}
