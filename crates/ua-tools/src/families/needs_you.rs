//! What waits on one person (`docs/attention.md`, slice 3, task #3407):
//! `coordination_manage(action="needs_you")`.
//!
//! A read-only view over pending approvals, open questions and tasks. It
//! stores nothing and decides nothing: an approval is still resolved by
//! `approval_resolve` alone, and a question by `question_answer`.

use rusqlite::Connection;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use ua_core::{Caller, Config, UaError, UaResult};
use ua_store::questions::{self as store, Filter};

use super::injection::mark_untrusted;
use super::questions;
use crate::approvals;
use crate::registry::ToolCtx;

const LIMIT_DEFAULT: i64 = 50;
const LIMIT_MAX: i64 = 200;

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NeedsYouArgs {
    /// Rows per source, 1-200 (default 50). Each source's total counts all.
    pub limit: Option<i64>,
}

/// One source's rows, each group's oldest first, and how many there are in all.
type Source = (Vec<Value>, i64);

/// `coordination_manage(action="needs_you")`.
pub(crate) async fn needs_you(ctx: ToolCtx, a: NeedsYouArgs) -> UaResult<Value> {
    if !ua_org::authz::person(&ctx.caller) {
        return Err(UaError::denied("human_required", "only a verified person has a needs-you queue"));
    }
    let limit = a.limit.unwrap_or(LIMIT_DEFAULT);
    if !(1..=LIMIT_MAX).contains(&limit) {
        return Err(UaError::invalid(format!("limit must be 1 to {LIMIT_MAX}")));
    }
    let resolves = ctx.allows_tool("approval_resolve");
    let (caller, cfg) = (ctx.caller.clone(), ctx.hub.cfg().clone());
    let ui_fence = crate::people::current_ui_session();
    ctx.hub
        .db()
        .read_async(move |c| {
            let read = [
                (
                    "approvals",
                    if resolves {
                        approval_rows(c, &cfg, &caller, ui_fence.as_ref(), limit)
                    } else {
                        Ok((Vec::new(), 0))
                    },
                ),
                ("questions", question_rows(c, &caller.org_id, limit)),
                ("tasks", task_rows(c, &caller, limit)),
            ];
            Ok(combine(read))
        })
        .await
}

/// The sources as one list. A source that could not be read is named and
/// leaves the total unknown, so a short list never looks like the whole one.
fn combine(read: [(&str, UaResult<Source>); 3]) -> Value {
    let (mut rows, mut sources) = (Vec::new(), Map::new());
    let mut total = Some(0);
    for (name, source) in read {
        match source {
            Ok((r, n)) => {
                sources.insert(name.into(), json!({ "total": n, "shown": r.len() }));
                total = total.map(|t| t + n);
                rows.extend(r);
            }
            Err(e) => {
                tracing::warn!(source = name, error = %e, "needs_you: a source could not be read");
                sources.insert(name.into(), json!({ "error": "could not be read" }));
                total = None;
            }
        }
    }
    rows.sort_by_cached_key(order);
    json!({ "rows": rows, "total": total, "complete": total.is_some(), "sources": sources })
}

/// What blocks all of an agent's work, then part of it, then the rest; inside
/// each group the oldest first, and a row without a readable time last.
fn order(row: &Value) -> (u8, i64) {
    let group = match row["blocks"].as_str() {
        Some("all") => 0,
        Some("part") => 1,
        _ => 2,
    };
    let at = row["created_at"].as_str().and_then(ua_core::time::parse_ts);
    (group, at.map_or(i64::MAX, |t| t.as_millisecond()))
}

fn approval_rows(
    c: &Connection,
    cfg: &Config,
    caller: &Caller,
    ui_fence: Option<&crate::people::UiSessionFence>,
    limit: i64,
) -> UaResult<Source> {
    let mine = approvals::resolvable_by(c, cfg, caller, ui_fence)?;
    let total = mine.len() as i64;
    let rows = mine
        .into_iter()
        .take(limit as usize)
        .map(|a| {
            let mut v = json!({
                "kind": "approval",
                "id": a.id,
                "title": a.tool,
                "from": a.requested_by,
                "why": null,
                "recommendation": null,
                "blocks": null,
                "minutes": null,
                "created_at": a.created_at,
                "link": format!("/ui/app/approvals/{}", a.id),
            });
            mark_untrusted(&mut v, "approval", a.requested_by.as_deref());
            v
        })
        .collect();
    Ok((rows, total))
}

fn question_rows(c: &Connection, org: &str, limit: i64) -> UaResult<Source> {
    let (open, total) = store::list(c, org, &Filter { state: Some("open"), ..Filter::default() }, limit)?;
    let rows = open
        .iter()
        .map(|q| {
            let mut v = json!({
                "kind": "question",
                "id": q.id,
                "title": q.question,
                "from": q.asker_label,
                "why": q.why,
                "recommendation": questions::recommended_label(q),
                "blocks": q.blocks,
                "minutes": q.minutes,
                "created_at": q.created_at,
                "link": format!("/ui/app/approvals#question-{}", q.id),
                "question": questions::view(q),
            });
            mark_untrusted(&mut v, "question", Some(&q.asker_label));
            v
        })
        .collect();
    Ok((rows, total))
}

fn task_rows(c: &Connection, caller: &Caller, limit: i64) -> UaResult<Source> {
    let mine: Vec<_> = ua_store::task_reads::unfinished_with_owner_or_operator_lane(c, &caller.org_id)?
        .into_iter()
        .filter(|t| t.operator_only || t.next_owner.as_deref() == Some(caller.label.as_str()))
        .collect();
    let total = mine.len() as i64;
    let rows = mine
        .into_iter()
        .take(limit as usize)
        .map(|t| {
            let mut v = json!({
                "kind": "task",
                "id": t.id,
                "title": t.title,
                "from": null,
                "why": t.waiting_on,
                "recommendation": null,
                "blocks": null,
                "minutes": null,
                "created_at": t.created_at,
                "link": format!("/ui/app/work?task={}", t.id),
                "status": t.status,
                "next_owner": t.next_owner,
                "operator_only": t.operator_only,
            });
            mark_untrusted(&mut v, "task", None);
            v
        })
        .collect();
    Ok((rows, total))
}
