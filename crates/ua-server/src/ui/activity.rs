//! Activity: the ledger as a live feed, with the hash-chain check on demand.
//!
//! The page backfills recent events through `event_log_query`, then the
//! htmx SSE extension appends rendered rows from `/ui/activity/stream`, which
//! uses the same scoped stream as `/api/events/stream` ([`crate::events`])
//! but sends HTML fragments (event name `ledger`) instead of JSON.
//!
//! `event_log_verify` recomputes the whole chain, O(ledger size), so the page
//! runs it only when asked (`?verify=1`, the "Verify the hash chain" button),
//! never on an ordinary render or reload.

use std::convert::Infallible;

use askama::Template;
use askama_web::WebTemplate;
use axum::extract::Query;
use axum::http::HeaderMap;
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures::StreamExt;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_store::ledger::Event;
use ua_tools::families::events::EventScope;

use super::{PageCtx, Ui, clip, int, list, non_empty, redact, text};
use crate::events::{self, StreamItem};

/// Backfill window and page size.
const BACKFILL_SCAN: i64 = 500;
const BACKFILL_SHOW: usize = 50;

#[derive(Debug, Clone)]
pub struct EventRow {
    pub seq: i64,
    pub channel: String,
    pub originator: String,
    pub created_at: String,
    pub payload: String,
}

fn display_originator(viewer_org: &str, event_org: &str, originator: &str) -> String {
    if !event_org.is_empty() && event_org != viewer_org {
        if originator.is_empty() { event_org.to_string() } else { format!("{event_org}/{originator}") }
    } else {
        originator.to_string()
    }
}

impl EventRow {
    fn from_value(v: &Value, viewer_org: &str) -> Self {
        let org_id = text(v, "org_id");
        let originator = display_originator(viewer_org, &org_id, &text(v, "originator"));
        Self {
            seq: int(v, "seq"),
            channel: text(v, "channel"),
            originator,
            created_at: text(v, "created_at"),
            payload: payload_text(v.get("payload").unwrap_or(&Value::Null)),
        }
    }

    fn from_event(ev: &Event, viewer_org: &str) -> Self {
        let raw_originator = ev.originator.as_deref().unwrap_or_default();
        Self {
            seq: ev.seq,
            channel: ev.channel.clone(),
            originator: display_originator(viewer_org, &ev.org_id, raw_originator),
            created_at: ev.created_at.clone(),
            payload: payload_text(&ev.payload),
        }
    }
}

fn payload_text(v: &Value) -> String {
    clip(&serde_json::to_string(&redact(v)).unwrap_or_default(), 400)
}

#[derive(Template)]
#[template(path = "ui/event_row.html")]
struct EventRowTpl<'a> {
    e: &'a EventRow,
}

#[derive(Debug, Default, Deserialize)]
pub struct ActivityQuery {
    pub channel_prefix: Option<String>,
    /// `1`: run `event_log_verify` for this render.
    pub verify: Option<String>,
}

pub struct ChainStatus {
    pub ok: bool,
    pub checked: String,
    pub first_bad_seq: String,
    pub reason: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "ui/activity.html")]
pub struct ActivityPage {
    pub page: PageCtx,
    pub prefix: String,
    pub stream_url: String,
    pub events: Result<Vec<EventRow>, String>,
    /// `None` until the operator asks for the check.
    pub chain: Option<Result<ChainStatus, String>>,
    pub presets: [&'static str; 7],
}

const PRESETS: [&str; 7] = [
    "agent.task.",
    "agent.approval.",
    "agent.message.",
    "agent.memory.",
    "agent.plan.",
    "agent.delegation.",
    "agent.gateway.",
];

fn clean_prefix(p: &Option<String>) -> String {
    non_empty(p).map(|s| s.chars().filter(|c| !c.is_control()).take(120).collect()).unwrap_or_default()
}

pub async fn page(ui: Ui, Query(q): Query<ActivityQuery>) -> ActivityPage {
    let prefix = clean_prefix(&q.channel_prefix);
    let events = backfill(&ui, &prefix).await;
    let chain = match q.verify.as_deref() {
        Some("1") => Some(ui.read("event_log_verify", json!({})).await.map(|v| ChainStatus {
            ok: v.get("ok").and_then(Value::as_bool).unwrap_or(false),
            checked: text(&v, "checked"),
            first_bad_seq: text(&v, "first_bad_seq"),
            reason: text(&v, "reason"),
        })),
        _ => None,
    };
    let stream_url = if prefix.is_empty() {
        "/ui/activity/stream".to_string()
    } else {
        format!("/ui/activity/stream?channel_prefix={}", urlencode(&prefix))
    };
    ActivityPage {
        page: ui.page("activity", "Activity", None),
        prefix,
        stream_url,
        events,
        chain,
        presets: PRESETS,
    }
}

fn urlencode(s: &str) -> String {
    serde_urlencoded::to_string([("", s)]).map(|e| e.trim_start_matches('=').to_string()).unwrap_or_default()
}

/// The newest events, newest first. The ledger's highest sequence number
/// has no tool, so it is a read-only query gated on `event_log_query`.
async fn backfill(ui: &Ui, prefix: &str) -> Result<Vec<EventRow>, String> {
    if !ui.may("event_log_query") {
        return Err(format!("event_log_query is not available to your profile ({})", ui.caller.profile));
    }
    let newest = |c: &rusqlite::Connection| {
        Ok(c.query_row("SELECT COALESCE(MAX(seq), 0) FROM event_log", [], |r| r.get(0))?)
    };
    let max: i64 = ui
        .held(ui.state.hub.db().read_async(newest))
        .await
        .map_err(|e| crate::ui::describe("event_log_query", &e))?;
    let mut args = json!({ "after_seq": (max - BACKFILL_SCAN).max(0), "limit": BACKFILL_SCAN });
    if !prefix.is_empty() {
        args["channel_prefix"] = json!(prefix);
    }
    let v = ui.read("event_log_query", args).await?;
    let viewer_org = ui.caller.org_id.as_str();
    let mut rows: Vec<EventRow> =
        list(&v, "events").iter().map(|ev| EventRow::from_value(ev, viewer_org)).collect();
    rows.reverse();
    rows.truncate(BACKFILL_SHOW);
    Ok(rows)
}

/// Rendered ledger rows as server-sent events named `ledger`, through the
/// same scoped, resumable stream as `/api/events/stream`
/// ([`crate::events`]). A gap renders as its own row. A final
/// `auth_revoked` event ends the stream when the caller is no longer let in.
pub async fn stream(ui: Ui, headers: HeaderMap, Query(q): Query<ActivityQuery>) -> Response {
    let prefix = clean_prefix(&q.channel_prefix);
    let scope =
        EventScope { channels: None, channel_prefix: (!prefix.is_empty()).then_some(prefix), org_id: None };
    let resume = events::resume_point(&headers, None);
    let auth = events::StreamAuth::from_request(&headers, &ui.caller, "/ui/activity/stream");
    let viewer_org = ui.caller.org_id.clone();
    match ui.held(events::open(&ui.state, &ui.caller, auth, scope, resume)).await {
        Ok(stream) => Sse::new(stream.map(move |item| sse_row(item, &viewer_org)))
            .keep_alive(KeepAlive::default())
            .into_response(),
        Err(e) => crate::limits::refused(&e).unwrap_or_else(|| {
            (crate::api::status_for(&e), super::describe("event_log_query", &e)).into_response()
        }),
    }
}

fn sse_row(item: StreamItem, viewer_org: &str) -> Result<SseEvent, Infallible> {
    Ok(match item {
        StreamItem::Event(ev) => {
            let row = EventRow::from_event(&ev, viewer_org);
            let html = EventRowTpl { e: &row }.render().unwrap_or_default().replace(['\n', '\r'], " ");
            SseEvent::default().event("ledger").id(ev.seq.to_string()).data(html)
        }
        StreamItem::Gap { after_seq, until_seq, .. } => {
            let range = match until_seq {
                Some(u) => format!("#{} to #{}", after_seq + 1, u - 1),
                None => format!("after #{after_seq}"),
            };
            let html = format!(
                "<li class=\"gap\"><span class=\"chip\">gap</span> Some events {range} could not be loaded; reload the page to see them.</li>"
            );
            SseEvent::default().event("ledger").data(html)
        }
        // The page closes its EventSource on this event (`sse-close`).
        StreamItem::Revoked { reason } => {
            SseEvent::default().event("auth_revoked").data(StreamItem::revoked_json(reason).to_string())
        }
    })
}
