//! Storage retention sweeps for `message_index`, closed `agent_questions`,
//! `tool_calls`, and ended `agent_sessions` (task #3074).
//!
//! Retention is opt-in (off by default) and evaluated per organization so
//! hosted tenants can pick independent windows (e.g. 30/90/365 days or
//! forever). `event_log` is append-only (trigger-enforced) and never deleted.

use rusqlite::params;
use ua_core::{DEFAULT_ORG, RetentionConfig, UaResult};

use crate::WriteTx;

/// Counts of rows deleted in one retention sweep.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RetentionSummary {
    pub messages: usize,
    pub questions: usize,
    pub tool_calls: usize,
    pub sessions: usize,
}

fn table_exists(tx: &WriteTx<'_>, name: &str) -> UaResult<bool> {
    let exists: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        [name],
        |r| r.get(0),
    )?;
    Ok(exists)
}

fn cutoff_iso(now: jiff::Timestamp, days: u32) -> String {
    let secs = i64::from(days) * 86_400;
    let ts = now.checked_sub(jiff::SignedDuration::from_secs(secs)).unwrap_or(jiff::Timestamp::UNIX_EPOCH);
    ts.strftime("%Y-%m-%dT%H:%M:%S+00:00").to_string()
}

/// Delete expired rows from `message_index`, `tool_calls`, and ended
/// `agent_sessions` according to each organization's effective retention
/// policy. Closed `agent_questions` follow the message window, because their
/// answers are mailed. Open questions, live sessions (`starting`, `running`,
/// `waiting`) and `event_log` are never deleted.
pub fn prune_retained(
    tx: &mut WriteTx<'_>,
    now: jiff::Timestamp,
    retention: &RetentionConfig,
) -> UaResult<RetentionSummary> {
    if !retention.any_enabled() {
        return Ok(RetentionSummary::default());
    }
    let orgs: Vec<String> = if table_exists(tx, "orgs")? {
        let mut stmt = tx.prepare("SELECT id FROM orgs ORDER BY id")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.collect::<Result<Vec<_>, _>>()?
    } else {
        vec![DEFAULT_ORG.to_string()]
    };

    let has_messages = table_exists(tx, "message_index")?;
    let has_questions = table_exists(tx, "agent_questions")?;
    let has_tool_calls = table_exists(tx, "tool_calls")?;
    let has_sessions = table_exists(tx, "agent_sessions")?;

    let mut summary = RetentionSummary::default();
    for org in &orgs {
        if has_messages && let Some(days) = retention.messages_days_for(org) {
            let cutoff = cutoff_iso(now, days);
            summary.messages += tx.execute(
                "DELETE FROM message_index WHERE org_id = ?1 AND created_at < ?2",
                params![org, cutoff],
            )?;
        }
        if has_questions && let Some(days) = retention.messages_days_for(org) {
            summary.questions += crate::questions::prune_closed(tx, org, &cutoff_iso(now, days))?;
        }
        if has_tool_calls && let Some(days) = retention.tool_calls_days_for(org) {
            let cutoff = cutoff_iso(now, days);
            summary.tool_calls += tx.execute(
                "DELETE FROM tool_calls WHERE org_id = ?1 AND started_at < ?2",
                params![org, cutoff],
            )?;
        }
        if has_sessions && let Some(days) = retention.sessions_days_for(org) {
            let cutoff = cutoff_iso(now, days);
            summary.sessions += tx.execute(
                "DELETE FROM agent_sessions \
                 WHERE org_id = ?1 \
                   AND status IN ('completed', 'failed', 'abandoned') \
                   AND COALESCE(ended_at, last_heartbeat_at) < ?2",
                params![org, cutoff],
            )?;
        }
    }
    Ok(summary)
}
