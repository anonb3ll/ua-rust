//! Atomic verified-human review decisions for `#3468` (A4: Accept and Send back).
//!
//! Exposed via `coordination_manage(action="task_review_accept")` and
//! `coordination_manage(action="task_review_send_back")`. All SQL lives inside
//! [`ua_store::task_review`] and [`ua_store::task_comments`].
//!
//! Authorization (per CTO rulings `#1620` & `#1627`):
//! - Verified active human identity in the organization (`ua_org::authz::person`
//!   + active membership); never an agent or system caller.
//! - Normal `task_update` profile authorization (`hub.allows_tool(&caller, "task_update")`),
//!   NOT gated on `next_owner`.
//! - Direct top-level call only (`!crate::registry::is_nested_call()` — nested
//!   and spawned calls are refused).
//! - Bound strictly to `(task_id, run_id, review_generation)` so stale forms and
//!   concurrent losers are cleanly refused with zero row, message, or event side
//!   effects.

use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::redact::redact_secrets;
use ua_core::{Caller, UaError, UaResult};
use ua_store::task_comments::{NewTaskComment, TaskCommentsWrite};
use ua_store::task_review;

use super::{emit_for_org, next_revision, require_org};
use crate::families::messaging;
use crate::registry::ToolCtx;

const NOTE_MAX_BYTES: usize = 4000;

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AcceptArgs {
    /// Task id in `waiting_review`.
    pub task_id: i64,
    /// Pending finished run id (`tasks.waiting_review_run_id`) this decision applies to.
    pub run_id: String,
    /// Expected `tasks.review_generation` observed when rendering the review form.
    pub review_generation: i64,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SendBackArgs {
    /// Task id in `waiting_review`.
    pub task_id: i64,
    /// Pending finished run id (`tasks.waiting_review_run_id`) this decision applies to.
    pub run_id: String,
    /// Expected `tasks.review_generation` observed when rendering the review form.
    pub review_generation: i64,
    /// Required non-empty explanation delivered as a person-attributed comment
    /// and a person-sent `request` message to the agent that ran `run_id`.
    pub note: String,
}

/// Resolve and verify that `caller` is an active human member of `caller.org_id`
/// with `task_update` permission, and is not calling from a nested tool call.
fn require_review_decider(ctx: &ToolCtx) -> UaResult<()> {
    if crate::registry::is_nested_call() {
        return Err(UaError::denied(
            "nested_call_refused",
            "task review decisions cannot be invoked from a nested tool call",
        ));
    }
    if !ua_org::authz::person(&ctx.caller) {
        return Err(UaError::denied("human_required", "only a verified person may accept or send back a task"));
    }
    if !ctx.allows_tool("task_update")
        || !crate::grant::current().is_none_or(|g| g.allows_tool("task_update"))
    {
        return Err(UaError::denied(
            "forbidden",
            "caller profile is not permitted to update tasks (task_update required)",
        ));
    }
    Ok(())
}

/// Verify inside the write transaction that the verified human caller is an
/// active member of `org_id` permitted to mutate state.
fn verify_active_human_in_org(conn: &rusqlite::Connection, caller: &Caller) -> UaResult<()> {
    if ua_org::authz::person_user_id(caller).is_some() {
        let m = ua_org::authz::caller_membership(conn, caller)?.ok_or_else(|| {
            UaError::denied(
                "human_required",
                "caller holds no active human membership in this organization",
            )
        })?;
        ua_org::authz::role_permits_call(m, false)?;
        return Ok(());
    }
    let m = ua_store::people::membership_by_name(conn, &caller.org_id, &caller.label)?.ok_or_else(|| {
        UaError::denied(
            "human_required",
            "caller does not match an active human membership in this organization",
        )
    })?;
    if !m.user_active || !m.org_active {
        return Err(UaError::denied("human_required", "caller human membership or organization is inactive"));
    }
    let role = ua_org::authz::OrgRole::parse(&m.role).ok_or_else(|| {
        UaError::denied("human_required", "caller human membership has unknown role")
    })?;
    ua_org::authz::role_permits_call(
        ua_org::authz::CallerMembership { role, org_active: m.org_active },
        false,
    )?;
    Ok(())
}

/// `coordination_manage(action="task_review_accept")`: atomically transition a
/// `waiting_review` task bound to `(run_id, review_generation)` to `done`,
/// setting `completed_at` and emitting `agent.task.updated` + `agent.task.completed`.
pub(crate) async fn task_review_accept(ctx: ToolCtx, a: AcceptArgs) -> UaResult<Value> {
    require_review_decider(&ctx)?;
    let run_id = a.run_id.trim().to_string();
    if run_id.is_empty() {
        return Err(UaError::invalid("run_id must not be empty"));
    }
    if a.review_generation < 1 {
        return Err(UaError::invalid("review_generation must be >= 1"));
    }
    let (org, caller) = (ctx.caller.org_id.clone(), ctx.caller.clone());
    let clock = ctx.hub.cfg().clock;
    ctx.hub
        .db()
        .write_async(move |tx| {
            require_org(tx, &org)?;
            verify_active_human_in_org(tx, &caller)?;
            let (task, _run) =
                task_review::validate_pending_review(tx, &org, a.task_id, &run_id, a.review_generation)?;
            super::write::require_completion(tx, &org, a.task_id, &task.notes)?;
            let completed_at = clock.now();
            let updated_at = next_revision(task.updated_at.as_deref());
            let accepted = task_review::apply_review_accept(
                tx,
                &org,
                a.task_id,
                &run_id,
                a.review_generation,
                &completed_at,
                &updated_at,
            )?;
            emit_for_org(
                tx,
                &org,
                "agent.task.updated",
                json!({
                    "task_id": accepted.task_id,
                    "fields": ["status", "completed_at", "waiting_on", "waiting_review_run_id", "review_generation"],
                    "from_status": accepted.from_status,
                    "status": "done",
                    "run_id": accepted.run_id,
                    "review_generation": accepted.review_generation,
                }),
                &caller.label,
            )?;
            emit_for_org(tx, &org, "agent.task.completed", json!({ "task_id": accepted.task_id }), &caller.label)?;
            Ok(json!({
                "ok": true,
                "task_id": accepted.task_id,
                "run_id": accepted.run_id,
                "status": "done",
                "review_generation": accepted.review_generation,
                "completed_at": accepted.completed_at,
            }))
        })
        .await
}

/// `coordination_manage(action="task_review_send_back")`: atomically move a
/// `waiting_review` task bound to `(run_id, review_generation)` back to `open`,
/// assign `next_owner` to the agent that ran `run_id`, append the note as a
/// person-attributed `task_comment` (leaving `tasks.notes` untouched), deliver
/// a person-sent `request` message (`sender_kind = "person"`, `task_id` bound)
/// to that agent, and emit `agent.task.review_sent_back` (never `agent.task.completed`).
pub(crate) async fn task_review_send_back(ctx: ToolCtx, a: SendBackArgs) -> UaResult<Value> {
    require_review_decider(&ctx)?;
    let run_id = a.run_id.trim().to_string();
    if run_id.is_empty() {
        return Err(UaError::invalid("run_id must not be empty"));
    }
    if a.review_generation < 1 {
        return Err(UaError::invalid("review_generation must be >= 1"));
    }
    let raw_note = a.note.trim().to_string();
    if raw_note.is_empty() {
        return Err(UaError::invalid("note must not be empty when sending a task back"));
    }
    if raw_note.len() > NOTE_MAX_BYTES {
        return Err(UaError::invalid(format!("note exceeds {NOTE_MAX_BYTES} bytes")));
    }
    let (note, redacted) = redact_secrets(&raw_note);
    let viewer = messaging::viewer_for_verified_person(&ctx)?;
    let (org, caller) = (ctx.caller.org_id.clone(), ctx.caller.clone());
    let minimize_body = ctx.hub.cfg().retention.messages_days_for(&org).is_some();
    let clock = ctx.hub.cfg().clock;
    ctx.hub
        .db()
        .write_async(move |tx| {
            require_org(tx, &org)?;
            verify_active_human_in_org(tx, &caller)?;
            let (task, run) =
                task_review::validate_pending_review(tx, &org, a.task_id, &run_id, a.review_generation)?;
            let ts = clock.now();
            let updated_at = next_revision(task.updated_at.as_deref());
            let sent_back = task_review::apply_review_send_back(
                tx,
                &org,
                a.task_id,
                &run_id,
                a.review_generation,
                &run.agent_label,
                &updated_at,
            )?;

            // 1. Person-attributed task comment (never mutates frozen proposal contract in `tasks.notes`).
            let thread_rev = tx.bump_task_comment_thread(&org, a.task_id, &ts)?;
            let comment_body = format!("Sent back for changes (run {run_id}): {note}");
            let comment_id = tx.insert_task_comment(&NewTaskComment {
                org_id: org.clone(),
                task_id: a.task_id,
                parent_comment_id: None,
                author: caller.label.clone(),
                body: comment_body,
                mentions_json: json!([run.agent_label]).to_string(),
                refs_json: json!({ "run_id": run_id, "review_generation": sent_back.review_generation })
                    .to_string(),
                idempotency_key: None,
                thread_revision: thread_rev,
                created_at: ts.clone(),
            })?;
            emit_for_org(
                tx,
                &org,
                "agent.task.commented",
                json!({
                    "comment_id": comment_id,
                    "task_id": a.task_id,
                    "thread_revision": thread_rev,
                    "mentions": [&run.agent_label],
                }),
                &caller.label,
            )?;

            // 2. Person-sent `request` message (`sender_kind = "person"`, `task_id` bound).
            let msg_body = format!("Task #{} sent back after run {}: {}", a.task_id, run_id, note);
            let msg = messaging::send_with_viewer_in_tx(
                tx,
                &viewer,
                messaging::SendArgs {
                    act: "request".to_string(),
                    to_agent: Some(run.agent_label.clone()),
                    body: Some(msg_body),
                    from_agent: None,
                    conversation_id: None,
                    reply_to: None,
                    message_id: None,
                    hop: None,
                    task_id: Some(a.task_id),
                    delegation_id: None,
                    event_id: None,
                    expects_reply: true,
                    to_office: None,
                    to_role: None,
                    handoff: None,
                    to_session: None,
                    from_session: None,
                },
                minimize_body,
            )?;
            let message_id = msg["message_id"].as_str().unwrap_or_default().to_string();

            // 3. Distinct ledger event (`agent.task.review_sent_back`, never `agent.task.completed`).
            emit_for_org(
                tx,
                &org,
                "agent.task.review_sent_back",
                json!({
                    "task_id": sent_back.task_id,
                    "run_id": sent_back.run_id,
                    "review_generation": sent_back.review_generation,
                    "recipient": sent_back.agent_label,
                    "comment_id": comment_id,
                    "message_id": message_id,
                }),
                &caller.label,
            )?;

            let mut out = json!({
                "ok": true,
                "task_id": sent_back.task_id,
                "run_id": sent_back.run_id,
                "status": "open",
                "review_generation": sent_back.review_generation,
                "next_owner": sent_back.agent_label,
                "comment_id": comment_id,
                "message_id": message_id,
            });
            if redacted > 0 {
                out["redacted"] = json!(redacted);
            }
            Ok(out)
        })
        .await
}
