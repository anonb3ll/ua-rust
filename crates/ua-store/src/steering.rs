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

/// Ledger channel written atomically alongside every recorded steering halt or
/// pre-halt warning (`docs/steering-halts.md` §5, task #3226).
pub const STEERING_HALT_CHANNEL: &str = "agent.steering.halt";

/// Self-trigger marker written on every steering row and ledger event.
pub const STEERING_REACTOR_MARKER: &str = "steering_reactor";

pub const DEFAULT_IDLE_WINDOW_SECS: i64 = 900;
pub const MIN_IDLE_WINDOW_SECS: i64 = 60;
pub const MAX_IDLE_WINDOW_SECS: i64 = 86_400;

pub const DEFAULT_MAX_NUDGES_PER_CLAIM: i64 = 3;
pub const MIN_MAX_NUDGES_PER_CLAIM: i64 = 1;
pub const MAX_MAX_NUDGES_PER_CLAIM: i64 = 20;

pub const DEFAULT_SILENCE_WINDOW_SECS: i64 = 1_800;
pub const MIN_SILENCE_WINDOW_SECS: i64 = 300;
pub const MAX_SILENCE_WINDOW_SECS: i64 = 86_400;

pub const DEFAULT_MAX_HALTS_PER_HOUR: i64 = 3;
pub const MIN_MAX_HALTS_PER_HOUR: i64 = 1;
pub const MAX_MAX_HALTS_PER_HOUR: i64 = 20;

/// Minimum persistence window (seconds) before `duplicate_claim_guard` warns or
/// acts on an overlap so atomic handoffs and exiting processes settle first.
pub const DUPLICATE_CLAIM_STABILIZATION_SECS: i64 = 30;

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

/// `dispatch.v7.output_activity` (`docs/steering-halts.md` §5, task #3226
/// Slice 1): debounced timestamp stamped on `dispatch_runs` alongside lease
/// renewal whenever child stdout/stderr bytes advance.
pub const DISPATCH_OUTPUT_ACTIVITY_SCHEMA: SchemaPart = SchemaPart {
    name: "dispatch.v7.output_activity",
    sql: "ALTER TABLE dispatch_runs ADD COLUMN last_output_at TEXT;",
};

/// `steering.v2.actions` (`docs/steering-halts.md` §5, task #3226 Slice 1):
/// durable deduplication, audit state, and hourly circuit breaker table for
/// `silence_watchdog` and `duplicate_claim_guard`.
pub const ACTIONS_SCHEMA: SchemaPart = SchemaPart {
    name: "steering.v2.actions",
    sql: "
CREATE TABLE IF NOT EXISTS steering_actions (
    id               TEXT PRIMARY KEY,
    org_id           TEXT NOT NULL REFERENCES orgs(id),
    rule             TEXT NOT NULL CHECK (rule IN ('silence_watchdog', 'duplicate_claim_guard')),
    action           TEXT NOT NULL CHECK (action IN ('warn', 'halt_requested', 'cancelled', 'refused', 'breaker_tripped')),
    target_kind      TEXT NOT NULL CHECK (target_kind IN ('dispatch_run', 'node_item', 'board_claim', 'session')),
    target_id        TEXT NOT NULL,
    task_id          INTEGER,
    fence            INTEGER,
    winner_target_id TEXT,
    cessation        TEXT CHECK (cessation IS NULL OR cessation IN ('requested', 'confirmed', 'unknown')),
    error_code       TEXT,
    dedupe_key       TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    UNIQUE (org_id, rule, dedupe_key)
);
CREATE INDEX IF NOT EXISTS idx_steering_actions_org_hour
    ON steering_actions (org_id, action, created_at);
",
};

/// `organization.v1.steering_actions`: generated `_org_exists`,
/// `_org_immutable`, `_org_no_move`, and `_org_no_move_update` guards on
/// `steering_actions`.
pub const ACTIONS_TENANT_PART: Procedure =
    crate::org::tenant_part("organization.v1.steering_actions", &["steering_actions"]);

/// Built-in halt/warning steering rules (`docs/steering-halts.md`, task #3226).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SteeringHaltRule {
    SilenceWatchdog,
    DuplicateClaimGuard,
}

impl SteeringHaltRule {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SilenceWatchdog => "silence_watchdog",
            Self::DuplicateClaimGuard => "duplicate_claim_guard",
        }
    }
}

/// Recorded steering action kinds in `steering_actions` and `agent.steering.halt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SteeringActionKind {
    Warn,
    HaltRequested,
    Cancelled,
    Refused,
    BreakerTripped,
}

impl SteeringActionKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Warn => "warn",
            Self::HaltRequested => "halt_requested",
            Self::Cancelled => "cancelled",
            Self::Refused => "refused",
            Self::BreakerTripped => "breaker_tripped",
        }
    }
}

/// Subject kind recorded in `steering_actions` and `agent.steering.halt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SteeringTargetKind {
    DispatchRun,
    NodeItem,
    BoardClaim,
    Session,
}

impl SteeringTargetKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DispatchRun => "dispatch_run",
            Self::NodeItem => "node_item",
            Self::BoardClaim => "board_claim",
            Self::Session => "session",
        }
    }
}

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
    pub silence_watchdog: bool,
    pub silence_window_secs: i64,
    pub duplicate_claim_guard: bool,
    pub halt_mode: crate::org::SteeringHaltMode,
    pub max_halts_per_hour: i64,
}

/// A live `running` dispatch run evaluated by `silence_watchdog` across the
/// 5-signal composite liveness model (`docs/steering-halts.md` §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SilenceCandidate {
    pub run_id: String,
    pub task_id: i64,
    pub fence: i64,
    pub worker_label: String,
    pub worker_key: String,
    pub started_at: String,
    pub last_activity_at: String,
    pub is_remote_node: bool,
}

/// An overlapping work candidate detected by `duplicate_claim_guard`
/// (`docs/steering-halts.md` §4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateClaimCandidate {
    pub target_kind: SteeringTargetKind,
    pub target_id: String,
    pub task_id: i64,
    pub fence: Option<i64>,
    pub winner_target_id: String,
    pub loser_worker_label: String,
    pub overlap_started_at: String,
}

/// Input to [`record_action`].
#[derive(Debug, Clone)]
pub struct NewSteeringAction<'a> {
    pub rule: SteeringHaltRule,
    pub action: SteeringActionKind,
    pub target_kind: SteeringTargetKind,
    pub target_id: &'a str,
    pub task_id: Option<i64>,
    pub fence: Option<i64>,
    pub winner_target_id: Option<&'a str>,
    pub cessation: Option<&'a str>,
    pub error_code: Option<&'a str>,
    pub dedupe_key: &'a str,
}

/// Committed steering action row + paired `agent.steering.halt` ledger ULID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedAction {
    pub id: String,
    pub ledger_ulid: String,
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

/// Active organizations that have opted into at least one steering rule.
pub fn enabled_orgs(conn: &Connection) -> UaResult<Vec<OrgSteeringConfig>> {
    let mut stmt = conn.prepare(
        "SELECT id, steering_idle_watchdog, steering_idle_window_secs, \
                steering_publish_nudge, steering_max_nudges_per_claim, \
                steering_silence_watchdog, steering_silence_window_secs, \
                steering_duplicate_claim_guard, steering_halt_mode, \
                steering_max_halts_per_hour \
         FROM orgs \
         WHERE status = 'active' \
           AND (steering_idle_watchdog = 1 OR steering_publish_nudge = 1 \
                OR steering_silence_watchdog = 1 OR steering_duplicate_claim_guard = 1) \
         ORDER BY id",
    )?;
    let rows = stmt
        .query_map([], |r| {
            let mode_raw: String = r.get(8)?;
            let halt_mode =
                crate::org::SteeringHaltMode::parse(&mode_raw).unwrap_or(crate::org::SteeringHaltMode::Warn);
            Ok(OrgSteeringConfig {
                org_id: r.get(0)?,
                idle_watchdog: r.get::<_, i64>(1)? != 0,
                idle_window_secs: r.get(2)?,
                publish_nudge: r.get::<_, i64>(3)? != 0,
                max_nudges_per_claim: r.get(4)?,
                silence_watchdog: r.get::<_, i64>(5)? != 0,
                silence_window_secs: r.get(6)?,
                duplicate_claim_guard: r.get::<_, i64>(7)? != 0,
                halt_mode,
                max_halts_per_hour: r.get(9)?,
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

fn append_steering_event(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    channel: &str,
    payload: Value,
) -> UaResult<String> {
    let event = ledger::append(tx, EventInput::new(org_id, channel, payload).by(STEERING_ACTOR))?
        .ok_or_else(|| UaError::internal(format!("{channel} was not appended")))?;
    Ok(event.ulid)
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
    let ledger_ulid = append_steering_event(tx, org_id, STEERING_NUDGE_CHANNEL, payload)?;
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
            ledger_ulid,
            created_at,
        ],
    )?;
    Ok(Some(RecordedNudge { id, nudge_index: next_index, ledger_ulid }))
}

fn same_principal(a_id: Option<&str>, a_label: &str, b_id: Option<&str>, b_label: &str) -> bool {
    match (a_id, b_id) {
        (Some(x), Some(y)) => x == y,
        _ => a_label.eq_ignore_ascii_case(b_label),
    }
}

/// Live `running` dispatch runs in `org_id` eligible for `silence_watchdog`
/// evaluation (`docs/steering-halts.md` §3).
///
/// Computes the 5-signal composite liveness timestamp across:
/// 1. `dispatch_runs.last_output_at` (and `started_at`),
/// 2. `session_credentials.last_used_at` and `tool_calls.started_at`,
/// 3. `agent_sessions.last_heartbeat_at`,
/// 4. `task_workflow.updated_at` and non-system `board_entries.created_at`,
/// 5. remote `node_dispatch.updated_at` / `wait_last_heartbeat` / `nodes.last_heartbeat`.
///
/// Explicitly excludes tasks with a live `waiting_on`, runs with a `waiting`
/// session or an active future `node_dispatch.wait_expires_at`, runs with
/// `termination_outcome IS NOT NULL`, and runs with an active `dispatch_run_halts` row.
pub fn silence_candidates(conn: &Connection, org_id: &str, now_iso: &str) -> UaResult<Vec<SilenceCandidate>> {
    struct RawSilenceRow {
        run_id: String,
        task_id: i64,
        fence: i64,
        worker_label: String,
        agent_id: Option<String>,
        harness: Option<String>,
        started_at: String,
        last_output_at: Option<String>,
        cred_last_used: Option<String>,
        session_hb: Option<String>,
        wf_updated: Option<String>,
        board_updated: Option<String>,
        node_updated: Option<String>,
        node_wait_hb: Option<String>,
        node_wait_exp: Option<String>,
        node_hb: Option<String>,
    }

    let mut stmt = conn.prepare(
        "SELECT r.run_id, r.task_id, r.fence, r.agent_label, r.agent_id, r.harness, \
                r.started_at, r.last_output_at, \
                (SELECT MAX(sc.last_used_at) FROM session_credentials sc \
                 WHERE sc.org_id = r.org_id AND sc.run_id = r.run_id), \
                (SELECT MAX(s.last_heartbeat_at) FROM agent_sessions s \
                 WHERE s.org_id = r.org_id AND s.task_id = r.task_id \
                   AND s.status IN ('starting', 'running', 'waiting')), \
                (SELECT tw.updated_at FROM task_workflow tw \
                 WHERE tw.org_id = r.org_id AND tw.task_id = r.task_id), \
                (SELECT MAX(b.created_at) FROM board_entries b \
                 WHERE b.org_id = r.org_id AND b.board_id = ('task:' || r.task_id) \
                   AND b.principal_kind != 'system'), \
                (SELECT MAX(nd.updated_at) FROM node_dispatch nd \
                 WHERE nd.org_id = r.org_id AND nd.run_id = r.run_id), \
                (SELECT MAX(nd.wait_last_heartbeat) FROM node_dispatch nd \
                 WHERE nd.org_id = r.org_id AND nd.run_id = r.run_id), \
                (SELECT MAX(nd.wait_expires_at) FROM node_dispatch nd \
                 WHERE nd.org_id = r.org_id AND nd.run_id = r.run_id), \
                (SELECT MAX(n.last_heartbeat) FROM node_dispatch nd \
                 JOIN nodes n ON n.node = nd.node AND n.org_id = nd.org_id \
                 WHERE nd.org_id = r.org_id AND nd.run_id = r.run_id) \
         FROM dispatch_runs r \
         JOIN tasks t ON t.id = r.task_id AND t.org_id = r.org_id \
         WHERE r.org_id = ?1 \
           AND r.state = 'running' \
           AND r.termination_outcome IS NULL \
           AND r.started_at IS NOT NULL \
           AND t.archived_at IS NULL \
           AND COALESCE(TRIM(t.waiting_on), '') = '' \
           AND NOT EXISTS ( \
               SELECT 1 FROM dispatch_run_halts h \
               WHERE h.org_id = r.org_id AND h.run_id = r.run_id AND h.cleared_at IS NULL \
           ) \
           AND NOT EXISTS ( \
               SELECT 1 FROM agent_sessions s \
               WHERE s.org_id = r.org_id AND s.task_id = r.task_id AND s.status = 'waiting' \
           ) \
         ORDER BY r.started_at ASC, r.run_id ASC",
    )?;

    let raw_rows: Vec<RawSilenceRow> = stmt
        .query_map(params![org_id], |r| {
            Ok(RawSilenceRow {
                run_id: r.get(0)?,
                task_id: r.get(1)?,
                fence: r.get(2)?,
                worker_label: r.get(3)?,
                agent_id: r.get(4)?,
                harness: r.get(5)?,
                started_at: r.get(6)?,
                last_output_at: r.get(7)?,
                cred_last_used: r.get(8)?,
                session_hb: r.get(9)?,
                wf_updated: r.get(10)?,
                board_updated: r.get(11)?,
                node_updated: r.get(12)?,
                node_wait_hb: r.get(13)?,
                node_wait_exp: r.get(14)?,
                node_hb: r.get(15)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    if raw_rows.is_empty() {
        return Ok(Vec::new());
    }

    // Fetch latest `tool_calls.started_at` per caller in one org-scoped scan
    // bounded by the earliest live run start time, matching labels in Rust so
    // `label_key_guard` stays at zero label predicates.
    let min_started = raw_rows.iter().map(|r| r.started_at.as_str()).min().unwrap_or(now_iso);
    let mut tc_stmt = conn.prepare(
        "SELECT caller, MAX(started_at) FROM tool_calls \
         WHERE org_id = ?1 AND started_at >= ?2 \
         GROUP BY caller",
    )?;
    let tool_calls_by_caller: std::collections::HashMap<String, String> = tc_stmt
        .query_map(params![org_id, min_started], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<Result<_, _>>()?;

    let mut out = Vec::with_capacity(raw_rows.len());
    for row in raw_rows {
        if row.worker_label.eq_ignore_ascii_case(STEERING_ACTOR) {
            continue;
        }
        // Exclude runs with an active future declared wait on `node_dispatch`.
        if row.node_wait_exp.as_deref().is_some_and(|exp| exp > now_iso) {
            continue;
        }
        let tc_at = tool_calls_by_caller
            .get(&row.worker_label)
            .map(String::as_str)
            .filter(|ts| *ts >= row.started_at.as_str());
        let is_remote_node = row.harness.as_deref().is_some_and(|h| h.starts_with("node:"))
            || row.node_updated.is_some()
            || row.node_hb.is_some();
        let last_activity_at = [
            Some(row.started_at.as_str()),
            row.last_output_at.as_deref(),
            row.cred_last_used.as_deref(),
            tc_at,
            row.session_hb.as_deref(),
            row.wf_updated.as_deref(),
            row.board_updated.as_deref(),
            row.node_updated.as_deref(),
            row.node_wait_hb.as_deref(),
            row.node_hb.as_deref(),
        ]
        .into_iter()
        .flatten()
        .max()
        .unwrap_or(&row.started_at)
        .to_string();
        let worker_key = row.agent_id.unwrap_or_else(|| format!("label:{}", row.worker_label));
        out.push(SilenceCandidate {
            run_id: row.run_id,
            task_id: row.task_id,
            fence: row.fence,
            worker_label: row.worker_label,
            worker_key,
            started_at: row.started_at,
            last_activity_at,
            is_remote_node,
        });
    }
    Ok(out)
}

/// Overlapping live work candidates in `org_id` for `duplicate_claim_guard`
/// covering all four cases from `docs/steering-halts.md` §4 (stale live
/// `dispatch_runs` after takeover, multiple open `node_dispatch` items on one
/// task, overlapping `board_entries` `CLAIM` posts, and overlapping interactive
/// `agent_sessions`).
pub fn duplicate_claim_candidates(conn: &Connection, org_id: &str) -> UaResult<Vec<DuplicateClaimCandidate>> {
    let mut out = Vec::new();

    // Live dispatch_runs by task_id (used both in Case A and to detect
    // standalone `node_dispatch` items overlapping a live `dispatch_runs` row).
    let mut live_runs_by_task: std::collections::HashMap<i64, (String, String)> =
        std::collections::HashMap::new();

    // Case A: live dispatch_runs whose principal no longer matches active `tasks.claimed_by(_id)`.
    {
        let mut stmt = conn.prepare(
            "SELECT r.run_id, r.task_id, r.fence, r.agent_label, r.agent_id, \
                    COALESCE(r.started_at, r.created_at), \
                    t.status, t.claimed_by, t.claimed_by_id, t.claimed_at, t.ownership_generation \
             FROM dispatch_runs r \
             JOIN tasks t ON t.id = r.task_id AND t.org_id = r.org_id \
             WHERE r.org_id = ?1 \
               AND r.state IN ('claimed', 'launched', 'running') \
               AND r.termination_outcome IS NULL \
               AND t.archived_at IS NULL \
             ORDER BY r.task_id ASC, r.created_at ASC, r.run_id ASC",
        )?;
        let rows = stmt
            .query_map(params![org_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, Option<String>>(9)?,
                    r.get::<_, i64>(10)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        for (
            run_id,
            task_id,
            fence,
            run_label,
            run_aid,
            run_start,
            task_status,
            claim_label,
            claim_aid,
            claimed_at,
            gen_no,
        ) in rows
        {
            let is_stale_claim = task_status == "doing"
                && claim_label.as_deref().is_some_and(|cl| {
                    !same_principal(run_aid.as_deref(), &run_label, claim_aid.as_deref(), cl)
                });
            if !is_stale_claim {
                live_runs_by_task.entry(task_id).or_insert_with(|| (run_id.clone(), run_start.clone()));
            }
            if run_label.eq_ignore_ascii_case(STEERING_ACTOR) {
                continue;
            }
            if is_stale_claim && let Some(ref cl) = claim_label {
                let winner_key = claim_aid.unwrap_or_else(|| format!("label:{cl}"));
                let winner_target_id = format!("task:{task_id}:claim:{winner_key}:gen:{gen_no}");
                let overlap_started_at = match claimed_at.as_deref() {
                    Some(c) if c > run_start.as_str() => c.to_string(),
                    _ => run_start,
                };
                out.push(DuplicateClaimCandidate {
                    target_kind: SteeringTargetKind::DispatchRun,
                    target_id: run_id,
                    task_id,
                    fence: Some(fence),
                    winner_target_id,
                    loser_worker_label: run_label,
                    overlap_started_at,
                });
            }
        }
    }

    // Case B + Case A (standalone node_dispatch items): open non-command
    // `node_dispatch` items (`backend != 'command'`; supervised helper
    // commands via `node_command_start` are never duplicate workers).
    // Covers:
    // - multiple open non-command `node_dispatch` items on one task (Case B),
    // - a standalone (`run_id IS NULL`) item overlapping a live `dispatch_runs`
    //   row on the same task (Case B), and
    // - a standalone (`run_id IS NULL`) item whose agent no longer holds the
    //   active `tasks.claimed_by(_id)` claim (Case A).
    {
        struct NodeItemRow {
            id: String,
            task_id: i64,
            agent: String,
            agent_id: Option<String>,
            run_id: Option<String>,
            claimed_at: Option<String>,
            created_at: String,
            task_status: String,
            task_claimed_by: Option<String>,
            task_claimed_by_id: Option<String>,
            task_claimed_at: Option<String>,
            task_ownership_gen: i64,
        }
        let mut stmt = conn.prepare(
            "SELECT nd.id, nd.task_id, nd.agent, nd.agent_id, nd.run_id, \
                    nd.claimed_at, nd.created_at, \
                    t.status, t.claimed_by, t.claimed_by_id, t.claimed_at, t.ownership_generation \
             FROM node_dispatch nd \
             JOIN tasks t ON t.id = nd.task_id AND t.org_id = nd.org_id \
             WHERE nd.org_id = ?1 \
               AND nd.task_id IS NOT NULL \
               AND nd.status IN ('queued', 'claimed') \
               AND nd.cancel_requested = 0 \
               AND nd.backend != 'command' \
               AND t.archived_at IS NULL \
             ORDER BY nd.task_id ASC, nd.created_at ASC, nd.id ASC",
        )?;
        let rows: Vec<NodeItemRow> = stmt
            .query_map(params![org_id], |r| {
                Ok(NodeItemRow {
                    id: r.get(0)?,
                    task_id: r.get(1)?,
                    agent: r.get(2)?,
                    agent_id: r.get(3)?,
                    run_id: r.get(4)?,
                    claimed_at: r.get(5)?,
                    created_at: r.get(6)?,
                    task_status: r.get(7)?,
                    task_claimed_by: r.get(8)?,
                    task_claimed_by_id: r.get(9)?,
                    task_claimed_at: r.get(10)?,
                    task_ownership_gen: r.get(11)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut by_task: std::collections::BTreeMap<i64, Vec<NodeItemRow>> =
            std::collections::BTreeMap::new();
        for row in rows {
            by_task.entry(row.task_id).or_default().push(row);
        }
        let mut emitted_items: std::collections::HashSet<String> = std::collections::HashSet::new();
        for (task_id, mut items) in by_task {
            // 1. Multiple open non-command items on one task: pick deterministic winner, emit losers.
            if items.len() >= 2 {
                items.sort_by(|a, b| {
                    let a_owner = a.task_claimed_by.as_deref().is_some_and(|cl| {
                        same_principal(a.agent_id.as_deref(), &a.agent, a.task_claimed_by_id.as_deref(), cl)
                    });
                    let b_owner = b.task_claimed_by.as_deref().is_some_and(|cl| {
                        same_principal(b.agent_id.as_deref(), &b.agent, b.task_claimed_by_id.as_deref(), cl)
                    });
                    let a_rank = (
                        !a_owner,
                        a.run_id.is_none(),
                        a.claimed_at.is_none(),
                        a.claimed_at.as_deref().unwrap_or(""),
                        a.created_at.as_str(),
                        a.id.as_str(),
                    );
                    let b_rank = (
                        !b_owner,
                        b.run_id.is_none(),
                        b.claimed_at.is_none(),
                        b.claimed_at.as_deref().unwrap_or(""),
                        b.created_at.as_str(),
                        b.id.as_str(),
                    );
                    a_rank.cmp(&b_rank)
                });
                let winner = &items[0];
                let winner_ts = winner.claimed_at.as_deref().unwrap_or(&winner.created_at);
                for loser in &items[1..] {
                    if loser.agent.eq_ignore_ascii_case(STEERING_ACTOR) {
                        continue;
                    }
                    let loser_ts = loser.claimed_at.as_deref().unwrap_or(&loser.created_at);
                    let overlap_started_at = winner_ts.max(loser_ts).to_string();
                    if emitted_items.insert(loser.id.clone()) {
                        out.push(DuplicateClaimCandidate {
                            target_kind: SteeringTargetKind::NodeItem,
                            target_id: loser.id.clone(),
                            task_id,
                            fence: None,
                            winner_target_id: winner.id.clone(),
                            loser_worker_label: loser.agent.clone(),
                            overlap_started_at,
                        });
                    }
                }
            }

            // 2. Standalone (`run_id IS NULL`) items not already emitted as losers above:
            //    check against a live `dispatch_runs` row on the task (Case B) or
            //    stale ownership after a `task_claim` takeover (Case A).
            for item in &items {
                if item.run_id.is_some()
                    || item.agent.eq_ignore_ascii_case(STEERING_ACTOR)
                    || emitted_items.contains(&item.id)
                {
                    continue;
                }
                let item_ts = item.claimed_at.as_deref().unwrap_or(&item.created_at);
                if let Some((live_run_id, live_run_ts)) = live_runs_by_task.get(&task_id) {
                    let overlap_started_at = live_run_ts.as_str().max(item_ts).to_string();
                    if emitted_items.insert(item.id.clone()) {
                        out.push(DuplicateClaimCandidate {
                            target_kind: SteeringTargetKind::NodeItem,
                            target_id: item.id.clone(),
                            task_id,
                            fence: None,
                            winner_target_id: live_run_id.clone(),
                            loser_worker_label: item.agent.clone(),
                            overlap_started_at,
                        });
                    }
                } else if item.task_status == "doing"
                    && let Some(ref cl) = item.task_claimed_by
                    && !same_principal(
                        item.agent_id.as_deref(),
                        &item.agent,
                        item.task_claimed_by_id.as_deref(),
                        cl,
                    )
                {
                    let winner_key = item.task_claimed_by_id.clone().unwrap_or_else(|| format!("label:{cl}"));
                    let winner_target_id =
                        format!("task:{task_id}:claim:{winner_key}:gen:{}", item.task_ownership_gen);
                    let overlap_started_at = match item.task_claimed_at.as_deref() {
                        Some(c) if c > item_ts => c.to_string(),
                        _ => item_ts.to_string(),
                    };
                    if emitted_items.insert(item.id.clone()) {
                        out.push(DuplicateClaimCandidate {
                            target_kind: SteeringTargetKind::NodeItem,
                            target_id: item.id.clone(),
                            task_id,
                            fence: None,
                            winner_target_id,
                            loser_worker_label: item.agent.clone(),
                            overlap_started_at,
                        });
                    }
                }
            }
        }
    }

    // Case C: overlapping non-system `board_entries` `CLAIM` posts (always warn-only).
    {
        let mut stmt = conn.prepare(
            "SELECT b.id, b.task_id, b.principal_id, b.agent_label, b.created_at, \
                    t.claimed_by, t.claimed_by_id, t.claimed_at, t.ownership_generation \
             FROM board_entries b \
             JOIN tasks t ON t.id = b.task_id AND t.org_id = b.org_id \
             WHERE b.org_id = ?1 \
               AND b.entry_type = 'CLAIM' \
               AND b.principal_kind != 'system' \
               AND b.task_id IS NOT NULL \
               AND t.status = 'doing' \
               AND t.claimed_by IS NOT NULL \
               AND t.archived_at IS NULL \
               AND (t.claimed_at IS NULL OR b.created_at >= t.claimed_at) \
             ORDER BY b.created_at ASC, b.id ASC",
        )?;
        let rows = stmt
            .query_map(params![org_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, i64>(8)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        for (
            entry_id,
            task_id,
            poster_pid,
            poster_label,
            created_at,
            claim_label,
            claim_aid,
            claimed_at,
            gen_no,
        ) in rows
        {
            if poster_label.eq_ignore_ascii_case(STEERING_ACTOR) {
                continue;
            }
            let poster_aid = (!poster_pid.starts_with("label:")).then_some(poster_pid.as_str());
            if !same_principal(poster_aid, &poster_label, claim_aid.as_deref(), &claim_label) {
                let winner_key = claim_aid.unwrap_or_else(|| format!("label:{claim_label}"));
                let winner_target_id = format!("task:{task_id}:claim:{winner_key}:gen:{gen_no}");
                let overlap_started_at = match claimed_at.as_deref() {
                    Some(c) if c > created_at.as_str() => c.to_string(),
                    _ => created_at,
                };
                out.push(DuplicateClaimCandidate {
                    target_kind: SteeringTargetKind::BoardClaim,
                    target_id: entry_id,
                    task_id,
                    fence: None,
                    winner_target_id,
                    loser_worker_label: poster_label,
                    overlap_started_at,
                });
            }
        }
    }

    // Case D: overlapping interactive `agent_sessions` on a claimed task with
    // no live `dispatch_runs` row (always warn-only, skipping rotated sessions).
    {
        let mut stmt = conn.prepare(
            "SELECT s.id, s.task_id, s.agent, s.agent_id, s.started_at, \
                    t.claimed_by, t.claimed_by_id, t.claimed_at, t.ownership_generation \
             FROM agent_sessions s \
             JOIN tasks t ON t.id = s.task_id AND t.org_id = s.org_id \
             WHERE s.org_id = ?1 \
               AND s.task_id IS NOT NULL \
               AND s.status IN ('starting', 'running', 'waiting') \
               AND COALESCE(s.exit_status, '') != 'rotated' \
               AND t.status = 'doing' \
               AND t.claimed_by IS NOT NULL \
               AND t.archived_at IS NULL \
               AND NOT EXISTS ( \
                   SELECT 1 FROM dispatch_runs r \
                   WHERE r.org_id = s.org_id AND r.task_id = s.task_id \
                     AND r.state IN ('claimed', 'launched', 'running') \
                     AND r.termination_outcome IS NULL \
               ) \
             ORDER BY s.started_at ASC, s.id ASC",
        )?;
        let rows = stmt
            .query_map(params![org_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, i64>(8)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        for (
            session_id,
            task_id,
            sess_label,
            sess_aid,
            started_at,
            claim_label,
            claim_aid,
            claimed_at,
            gen_no,
        ) in rows
        {
            if sess_label.eq_ignore_ascii_case(STEERING_ACTOR) {
                continue;
            }
            if !same_principal(sess_aid.as_deref(), &sess_label, claim_aid.as_deref(), &claim_label) {
                let winner_key = claim_aid.unwrap_or_else(|| format!("label:{claim_label}"));
                let winner_target_id = format!("task:{task_id}:claim:{winner_key}:gen:{gen_no}");
                let overlap_started_at = match claimed_at.as_deref() {
                    Some(c) if c > started_at.as_str() => c.to_string(),
                    _ => started_at,
                };
                out.push(DuplicateClaimCandidate {
                    target_kind: SteeringTargetKind::Session,
                    target_id: session_id,
                    task_id,
                    fence: None,
                    winner_target_id,
                    loser_worker_label: sess_label,
                    overlap_started_at,
                });
            }
        }
    }

    Ok(out)
}

/// True when `(org_id, rule, dedupe_key)` has already been recorded in
/// `steering_actions`.
pub fn action_already_recorded(
    conn: &Connection,
    org_id: &str,
    rule: SteeringHaltRule,
    dedupe_key: &str,
) -> UaResult<bool> {
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM steering_actions WHERE org_id = ?1 AND rule = ?2 AND dedupe_key = ?3",
            params![org_id, rule.as_str(), dedupe_key],
            |r| r.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

/// Count non-warn halt attempts (`halt_requested`, `cancelled`) recorded for
/// `org_id` at or after `since_ts` (rolling 1-hour circuit breaker query).
pub fn hourly_halt_count(conn: &Connection, org_id: &str, since_ts: &str) -> UaResult<i64> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM steering_actions \
         WHERE org_id = ?1 AND action IN ('halt_requested', 'cancelled') AND created_at >= ?2",
        params![org_id, since_ts],
        |r| r.get(0),
    )?)
}

/// Record a steering action in `steering_actions` and append its paired
/// `agent.steering.halt` ledger row in the same `BEGIN IMMEDIATE` write
/// transaction. Returns `Ok(None)` when `(org_id, rule, dedupe_key)` already
/// exists.
pub fn record_action(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    input: &NewSteeringAction<'_>,
) -> UaResult<Option<RecordedAction>> {
    if action_already_recorded(tx, org_id, input.rule, input.dedupe_key)? {
        return Ok(None);
    }

    let id = ulid::Ulid::generate().to_string();
    let created_at = ua_core::time::now();
    let mut payload = json!({
        "org_id": org_id,
        "rule": input.rule.as_str(),
        "action": input.action.as_str(),
        "target_kind": input.target_kind.as_str(),
        "target_id": input.target_id,
        "reactor_marker": STEERING_REACTOR_MARKER,
        "steering_reactor": true,
    });
    if let Some(task_id) = input.task_id {
        payload["task_id"] = json!(task_id);
    }
    if let Some(fence) = input.fence {
        payload["fence"] = json!(fence);
    }
    if let Some(winner) = input.winner_target_id {
        payload["winner_target_id"] = json!(winner);
    }
    if let Some(cessation) = input.cessation {
        payload["cessation"] = json!(cessation);
    }
    if let Some(error_code) = input.error_code {
        payload["error_code"] = json!(error_code);
    }
    let ledger_ulid = append_steering_event(tx, org_id, STEERING_HALT_CHANNEL, payload)?;
    tx.execute(
        "INSERT INTO steering_actions ( \
             id, org_id, rule, action, target_kind, target_id, task_id, fence, \
             winner_target_id, cessation, error_code, dedupe_key, created_at \
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            id,
            org_id,
            input.rule.as_str(),
            input.action.as_str(),
            input.target_kind.as_str(),
            input.target_id,
            input.task_id,
            input.fence,
            input.winner_target_id,
            input.cessation,
            input.error_code,
            input.dedupe_key,
            created_at,
        ],
    )?;
    Ok(Some(RecordedAction { id, ledger_ulid }))
}
