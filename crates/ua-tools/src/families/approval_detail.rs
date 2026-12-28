//! What a person sees beside a pending approval (`docs/attention.md`, slice 4,
//! task #3408): what the call would change now, and what the agent that asked
//! says it is doing.
//!
//! Display only. Nothing here is stored, compared or part of what the approval
//! binds, and nothing here can fail the read of the approval: a part that
//! cannot be read says so.

use rusqlite::Connection;
use serde_json::{Map, Value, json};
use ua_core::UaResult;

use super::injection::mark_untrusted;
use super::{agents, tasks};
use crate::approvals::ApprovalRow;

/// Most sessions of the requester shown; `live_sessions` counts all.
const SESSIONS_MAX: usize = 3;

/// `shown` (the tool's own detail) with `effect` and `requester` added.
pub(crate) fn add(c: &Connection, row: &ApprovalRow, shown: Option<Value>) -> Option<Value> {
    let mut out = match shown {
        Some(Value::Object(m)) => m,
        None => Map::new(),
        // No tool shows anything but an object; keep what it is.
        other => return other,
    };
    for (key, part) in [("effect", effect(c, row)), ("requester", requester(c, row))] {
        match part {
            Ok(Some(v)) => {
                out.insert(key.into(), v);
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(approval = row.id, part = key, error = %e, "approval detail could not be read");
                out.insert(key.into(), json!({ "error": "could not be read" }));
            }
        }
    }
    (!out.is_empty()).then_some(Value::Object(out))
}

/// What the call would change, for a tool whose arguments are only an id.
fn effect(c: &Connection, row: &ApprovalRow) -> UaResult<Option<Value>> {
    if row.tool != "task_delete" {
        return Ok(None);
    }
    let Some(id) = row.payload["id"].as_i64() else { return Ok(None) };
    // The same subtree the delete walks.
    let subtree = tasks::subtree_ids(c, &row.org_id, id)?;
    let task = ua_store::task_reads::task_summary_for_org(c, &row.org_id, id)?;
    let Some(task) = task else {
        return Ok(Some(json!({ "kind": "task_delete", "task_id": id, "found": false })));
    };
    let mut v = json!({
        "kind": "task_delete",
        "task_id": id,
        "found": true,
        "title": task.title,
        "status": task.status,
        "subtasks": subtree.len().saturating_sub(1),
    });
    mark_untrusted(&mut v, "task", None);
    Ok(Some(v))
}

/// The live sessions of the agent that asked, with the line each one wrote
/// about its work. Only for an approval that records its requester's agent id.
/// The approval does not record which session asked, so this names none.
fn requester(c: &Connection, row: &ApprovalRow) -> UaResult<Option<Value>> {
    let (Some("agent"), Some(id)) = (row.requested_by_kind.as_deref(), row.requested_by_id.as_deref()) else {
        return Ok(None);
    };
    let now = agents::now_s();
    let live: Vec<_> = ua_store::agent_sessions::open_of_agent(c, &row.org_id, id)?
        .into_iter()
        .filter(|s| agents::is_live(&s.status, Some(&s.last_heartbeat_at), now))
        .collect();
    let sessions: Vec<Value> = live
        .iter()
        .take(SESSIONS_MAX)
        .map(|s| {
            json!({
                "session_id": s.id,
                "last_seen_at": s.last_heartbeat_at,
                "task_id": s.task_id,
                "task_title": s.task_title,
                "doing": s.doing,
                "doing_at": s.doing_at,
            })
        })
        .collect();
    let mut v = json!({ "agent": row.requested_by, "live_sessions": live.len(), "sessions": sessions });
    mark_untrusted(&mut v, "agent_session", row.requested_by.as_deref());
    Ok(Some(v))
}
