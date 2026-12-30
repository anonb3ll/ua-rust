//! Agents with their sessions, and messages. All read-only views over
//! read-only tools.

use askama::Template;
use askama_web::WebTemplate;
use axum::extract::Query;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{PageCtx, Ui, clip, int, list, non_empty, text};

fn truthy(v: &Value, k: &str) -> bool {
    match v.get(k) {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Agents and sessions

#[derive(Debug, Clone)]
pub struct AgentRow {
    pub label: String,
    pub status: String,
    pub kind: String,
    pub host: String,
    pub last_seen: String,
    pub open_sessions: i64,
    pub active_tasks: i64,
}

#[derive(Debug, Clone)]
pub struct SessionRow {
    pub id: String,
    pub agent: String,
    pub kind: String,
    pub status: String,
    pub live: bool,
    pub task_id: String,
    pub task_title: String,
    pub branch: String,
    pub last_heartbeat_at: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "ui/agents.html")]
pub struct AgentsPage {
    pub page: PageCtx,
    pub agents: Result<Vec<AgentRow>, String>,
    pub sessions: Result<Vec<SessionRow>, String>,
}

pub async fn agents(ui: Ui) -> AgentsPage {
    let agents = ui.read("agent_list", json!({})).await.map(|v| {
        list(&v, "agents")
            .iter()
            .map(|a| AgentRow {
                label: text(a, "label"),
                status: text(a, "status"),
                kind: text(a, "kind"),
                host: text(a, "host"),
                last_seen: text(a, "last_seen"),
                open_sessions: int(a, "open_sessions"),
                active_tasks: int(a, "active_tasks"),
            })
            .collect()
    });
    let sessions = ui.read("session_list", json!({ "status": "open", "limit": 200 })).await.map(|v| {
        list(&v, "sessions")
            .iter()
            .map(|s| SessionRow {
                id: text(s, "id"),
                agent: text(s, "agent"),
                kind: text(s, "kind"),
                status: text(s, "status"),
                live: truthy(s, "live"),
                task_id: text(s, "task_id"),
                task_title: text(s, "task_title"),
                branch: text(s, "branch"),
                last_heartbeat_at: text(s, "last_heartbeat_at"),
            })
            .collect()
    });
    AgentsPage { page: ui.page("agents", "Agents and sessions", None), agents, sessions }
}

// ---------------------------------------------------------------------------
// Messages

#[derive(Debug, Clone)]
pub struct MessageRow {
    pub seq: i64,
    pub created_at: String,
    pub from_agent: String,
    pub sender_kind: String,
    pub to: String,
    pub act: String,
    pub preview: String,
    pub body: String,
    pub read: bool,
    pub task_id: String,
    pub trust: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct MessagesQuery {
    pub agent: Option<String>,
    pub unread: Option<String>,
}

#[derive(Template, WebTemplate)]
#[template(path = "ui/messages.html")]
pub struct MessagesPage {
    pub page: PageCtx,
    pub messages: Result<Vec<MessageRow>, String>,
    pub agent: String,
    pub unread: bool,
    pub unread_count: String,
}

pub async fn messages(ui: Ui, Query(q): Query<MessagesQuery>) -> MessagesPage {
    let agent = non_empty(&q.agent);
    let unread = q.unread.as_deref() == Some("1");
    let mut args = json!({ "limit": 200 });
    if let Some(a) = &agent {
        args["to_agent"] = json!(a);
    }
    if unread {
        args["unread_only"] = json!(true);
    }
    let mut unread_count = String::new();
    let messages = ui.read("message_list", args).await.map(|v| {
        unread_count = text(&v, "unread");
        let mut rows: Vec<MessageRow> = list(&v, "messages")
            .iter()
            .map(|m| {
                let body = text(m, "body");
                let to = match text(m, "to_session") {
                    s if s.is_empty() => text(m, "to_agent"),
                    s => format!("{} (session {})", text(m, "to_agent"), s),
                };
                MessageRow {
                    seq: int(m, "seq"),
                    created_at: text(m, "created_at"),
                    from_agent: text(m, "from_agent"),
                    sender_kind: text(m, "sender_kind"),
                    to,
                    act: text(m, "act"),
                    preview: clip(body.lines().next().unwrap_or(""), 100),
                    body,
                    read: !text(m, "read_at").is_empty(),
                    task_id: text(m, "task_id"),
                    trust: m.get("trust").map(|t| text(t, "level")).unwrap_or_default(),
                }
            })
            .collect();
        rows.reverse();
        rows
    });
    MessagesPage {
        page: ui.page("messages", "Messages", None),
        messages,
        agent: agent.unwrap_or_default(),
        unread,
        unread_count,
    }
}
