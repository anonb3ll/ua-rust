//! Run receipts and routine fires: read-only views over `run_list`,
//! `run_get` and `routine_list`, so an operator can see what ran without
//! reading the database.

use askama::Template;
use askama_web::WebTemplate;
use axum::extract::{Path, Query};
use axum::http::StatusCode;
use axum::response::Response;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::UaError;

use super::work::MissingPage;
use super::{PageCtx, Ui, int, list, non_empty, render, text};

/// Runs one list page reads (the tool's page size, 1-500).
const RUN_PAGE: i64 = 200;
/// Fire receipts shown per routine.
const RECENT_FIRES: i64 = 5;
/// The run kinds the filter offers; empty means every kind.
const RUN_KINDS: [&str; 5] = ["", "dispatch", "session", "workflow", "node"];
/// `run_get` treats a longer id as unknown.
const MAX_RUN_ID: usize = 128;

/// Percent-encode one path segment (everything but RFC 3986 unreserved
/// characters), so an id never changes the shape of a link.
fn seg(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn truthy(v: &Value, k: &str) -> bool {
    match v.get(k) {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
        _ => false,
    }
}

/// A failed read as a page status: the refusal's own status, never a 500.
fn failed_status(e: &UaError) -> StatusCode {
    match crate::api::status_for(e) {
        StatusCode::INTERNAL_SERVER_ERROR => StatusCode::SERVICE_UNAVAILABLE,
        s => s,
    }
}

// ---------------------------------------------------------------------------
// Runs

#[derive(Debug, Clone)]
pub struct RunRow {
    pub run_id: String,
    pub href: String,
    pub kind: String,
    pub agent: String,
    pub status: String,
    pub outcome: String,
    pub task_id: String,
    pub started_at: String,
    pub ended_at: String,
    pub abandoned: bool,
    pub abandon_reason: String,
}

impl RunRow {
    fn from(r: &Value) -> Self {
        let run_id = text(r, "run_id");
        Self {
            href: format!("/ui/runs/{}", seg(&run_id)),
            run_id,
            kind: text(r, "kind"),
            agent: text(r, "agent"),
            status: text(r, "status"),
            outcome: text(r, "outcome"),
            task_id: text(r, "task_id"),
            started_at: text(r, "started_at"),
            ended_at: text(r, "ended_at"),
            abandoned: truthy(r, "abandoned"),
            abandon_reason: text(r, "abandon_reason"),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct RunsQuery {
    pub agent: Option<String>,
    pub kind: Option<String>,
    pub status: Option<String>,
}

#[derive(Template, WebTemplate)]
#[template(path = "ui/runs.html")]
pub struct RunsPage {
    pub page: PageCtx,
    pub runs: Result<Vec<RunRow>, String>,
    pub agent: String,
    pub kind: String,
    pub status: String,
    pub kinds: [&'static str; 5],
    pub truncated: bool,
    pub page_size: i64,
}

/// `GET /ui/runs`: `run_list`, newest first. `agent` and `kind` are the
/// tool's own filters; `run_list` has no status filter, so `status` keeps
/// the rows of the page read whose status matches exactly.
pub async fn runs(ui: Ui, Query(q): Query<RunsQuery>) -> RunsPage {
    let agent = non_empty(&q.agent);
    let kind = non_empty(&q.kind).filter(|k| RUN_KINDS.contains(&k.as_str()));
    let status = non_empty(&q.status);
    let mut args = json!({ "limit": RUN_PAGE });
    if let Some(a) = &agent {
        args["agent"] = json!(a);
    }
    if let Some(k) = &kind {
        args["kind"] = json!(k);
    }
    let mut truncated = false;
    let runs = ui.read("run_list", args).await.map(|v| {
        truncated = truthy(&v, "truncated");
        list(&v, "runs")
            .iter()
            .map(RunRow::from)
            .filter(|r| status.as_deref().is_none_or(|s| r.status == s))
            .collect()
    });
    RunsPage {
        page: ui.page("runs", "Runs", None),
        runs,
        agent: agent.unwrap_or_default(),
        kind: kind.unwrap_or_default(),
        status: status.unwrap_or_default(),
        kinds: RUN_KINDS,
        truncated,
        page_size: RUN_PAGE,
    }
}

#[derive(Template, WebTemplate)]
#[template(path = "ui/run.html")]
pub struct RunPage {
    pub page: PageCtx,
    pub run: RunRow,
    pub fields: Vec<(String, String)>,
    pub delegation_id: String,
    pub dispatch_run: Option<(String, String)>,
    pub evidence: usize,
}

/// `GET /ui/runs/{id}`: one run from `run_get`, every kind looked in.
pub async fn run(ui: Ui, Path(id): Path<String>) -> Response {
    let missing = |ui: &Ui, status: StatusCode, error: String| {
        let page = MissingPage {
            page: ui.page("runs", "Run unavailable", Some(error)),
            what: format!("run {id}"),
            back: "/ui/runs",
        };
        render(status, page)
    };
    let rid = id.trim();
    if rid.is_empty() || rid.len() > MAX_RUN_ID {
        return missing(&ui, StatusCode::NOT_FOUND, format!("unknown run {rid:?}"));
    }
    let v = match ui.call_read("run_get", json!({ "run_id": rid })).await {
        Ok(v) => v,
        Err(e) => return missing(&ui, failed_status(&e), super::describe("run_get", &e)),
    };
    let r = v.get("run").cloned().unwrap_or(Value::Null);
    let links = r.get("links").cloned().unwrap_or(Value::Null);
    let fields = r
        .as_object()
        .map(|m| {
            m.iter()
                .filter(|(k, _)| k.as_str() != "links")
                .map(|(k, val)| {
                    let shown = match val {
                        Value::String(s) => s.clone(),
                        Value::Null => String::new(),
                        Value::Object(_) | Value::Array(_) => super::pretty(val),
                        other => other.to_string(),
                    };
                    (k.clone(), shown)
                })
                .collect()
        })
        .unwrap_or_default();
    let dispatch_run = links
        .get("dispatch_run")
        .map(|d| text(d, "id"))
        .filter(|d| !d.is_empty())
        .map(|d| (format!("/ui/runs/{}", seg(&d)), d));
    let run = RunRow::from(&r);
    let page = RunPage {
        page: ui.page("runs", format!("Run {}", run.run_id), None),
        delegation_id: text(&r, "delegation_id"),
        dispatch_run,
        evidence: list(&links, "evidence").len(),
        fields,
        run,
    };
    render(StatusCode::OK, page)
}

// ---------------------------------------------------------------------------
// Routines

#[derive(Debug, Clone)]
pub struct FireRow {
    pub id: i64,
    pub scheduled_for: String,
    pub status: String,
    pub reason: String,
    pub task_id: String,
    pub workflow_run_id: String,
    pub workflow_href: String,
    pub workflow_status: String,
}

#[derive(Debug, Clone)]
pub struct RoutineRow {
    pub id: i64,
    pub title: String,
    pub trigger: String,
    pub schedule: String,
    pub paused: bool,
    pub owner: String,
    pub project: String,
    pub workflow: String,
    pub fires: Vec<FireRow>,
}

#[derive(Template, WebTemplate)]
#[template(path = "ui/routines.html")]
pub struct RoutinesPage {
    pub page: PageCtx,
    pub routines: Result<Vec<RoutineRow>, String>,
    pub recent: i64,
}

/// `GET /ui/routines`: every routine, paused ones included, with its newest
/// fire receipts.
pub async fn routines(ui: Ui) -> RoutinesPage {
    let routines = ui
        .read("routine_list", json!({ "include_paused": true, "recent_runs": RECENT_FIRES }))
        .await
        .map(|v| {
            list(&v, "routines")
                .iter()
                .map(|r| RoutineRow {
                    id: int(r, "id"),
                    title: text(r, "title"),
                    trigger: text(r, "trigger"),
                    schedule: text(r, "schedule"),
                    paused: truthy(r, "paused"),
                    owner: text(r, "owner"),
                    project: text(r, "project"),
                    workflow: text(r, "workflow"),
                    fires: list(r, "recent_runs")
                        .iter()
                        .map(|f| {
                            let workflow_run_id = text(f, "workflow_run_id");
                            FireRow {
                                id: int(f, "id"),
                                scheduled_for: text(f, "scheduled_for"),
                                status: text(f, "status"),
                                reason: text(f, "reason"),
                                task_id: text(f, "task_id"),
                                workflow_href: format!("/ui/runs/{}", seg(&workflow_run_id)),
                                workflow_run_id,
                                workflow_status: text(f, "workflow_status"),
                            }
                        })
                        .collect(),
                })
                .collect()
        });
    RoutinesPage { page: ui.page("routines", "Routines", None), routines, recent: RECENT_FIRES }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segments_keep_unreserved_characters_and_encode_the_rest() {
        assert_eq!(seg("run-1-ab_c.d~"), "run-1-ab_c.d~");
        assert_eq!(seg("a/b?c d"), "a%2Fb%3Fc%20d");
        assert_eq!(seg("é"), "%C3%A9");
    }
}
