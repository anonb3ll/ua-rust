//! Inbox: pending approvals, live one-shot passes and expired passes.

use askama::Template;
use askama_web::WebTemplate;
use axum::Form;
use axum::extract::Path;
use axum::http::StatusCode;
use axum::response::Response;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::UaError;

use super::{Outcome, PageCtx, Ui, list, non_empty, outcome, pretty, redirect, render, text};

#[derive(Debug, Clone)]
pub struct ApprovalView {
    pub id: i64,
    pub status: String,
    pub tool: String,
    pub requested_by: String,
    pub created_at: String,
    pub resolved_by: String,
    pub resolved_at: String,
    /// The adapter the decision came through (`ui`, `slack`, ...); `unknown`
    /// for a row resolved before it was recorded.
    pub resolved_via: String,
    /// Formatted client-asserted caller provenance (`unknown` when absent).
    pub caller_provenance: String,
    pub expires_at: String,
    pub payload: String,
    /// The change the approval is for, as the approver reads it (a
    /// `harness_config_apply` diff), from the row's display-only `display`.
    /// Empty when the tool shows none.
    pub change: String,
    /// "+added −removed" for `change`.
    pub change_counts: String,
    /// Why no change is shown (the stored diff is from another base).
    pub change_note: String,
}

impl ApprovalView {
    fn from(v: &Value) -> Self {
        Self {
            id: super::int(v, "id"),
            status: text(v, "status"),
            tool: text(v, "tool"),
            requested_by: text(v, "requested_by"),
            created_at: text(v, "created_at"),
            resolved_by: text(v, "resolved_by"),
            resolved_at: text(v, "resolved_at"),
            resolved_via: match v.get("resolved_transport").and_then(Value::as_str) {
                Some(t) if !t.is_empty() => t.to_string(),
                _ => "unknown".into(),
            },
            caller_provenance: format_caller_provenance(v.get("caller_provenance")),
            expires_at: text(v, "expires_at"),
            payload: pretty(v.get("payload").unwrap_or(&Value::Null)),
            change: v.get("display").map(|d| text(d, "diff")).unwrap_or_default(),
            change_note: v.get("display").map(|d| text(d, "note")).unwrap_or_default(),
            change_counts: v
                .get("display")
                .filter(|d| d.get("diff").is_some_and(Value::is_string))
                .map(|d| format!("+{} \u{2212}{}", text(d, "lines_added"), text(d, "lines_removed")))
                .unwrap_or_default(),
        }
    }
}

fn format_caller_provenance(v: Option<&Value>) -> String {
    let Some(obj) = v.and_then(Value::as_object) else {
        return "unknown".into();
    };
    let Some(name) = obj.get("client_name").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
        return "unknown".into();
    };
    let mut out = name.to_string();
    if let Some(ver) = obj.get("client_version").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        out.push('/');
        out.push_str(ver);
    }
    if let Some(harness) = obj.get("harness").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        out.push_str(" (harness: ");
        out.push_str(harness);
        out.push(')');
    }
    if let Some(src) = obj.get("source").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        out.push_str(" via ");
        out.push_str(src);
    }
    out
}

#[derive(Debug, Clone)]
pub struct ReusablePassView {
    pub id: i64,
    pub source_approval_id: i64,
    pub tool: String,
    pub requester_label: String,
    pub scope_kind: String,
    pub use_count: i64,
    pub max_uses: i64,
    pub approved_by: String,
    pub approved_transport: String,
    pub expires_at: String,
}

impl ReusablePassView {
    fn from(v: &Value) -> Self {
        Self {
            id: super::int(v, "id"),
            source_approval_id: super::int(v, "source_approval_id"),
            tool: text(v, "tool"),
            requester_label: text(v, "requester_label"),
            scope_kind: text(v, "scope_kind"),
            use_count: super::int(v, "use_count"),
            max_uses: super::int(v, "max_uses"),
            approved_by: text(v, "approved_by"),
            approved_transport: text(v, "approved_transport"),
            expires_at: text(v, "expires_at"),
        }
    }
}

const INBOX_PENDING_LIMIT: usize = 100;

pub struct Queue {
    pub pending: Vec<ApprovalView>,
    /// Live queue count straight from `approval_pending` rows (`N+` when capped).
    pub pending_count: String,
    pub pending_attestation: Option<super::computations::InboxAttestation>,
    pub can_verify: bool,
    pub live: Vec<ApprovalView>,
    pub reusable_passes: Vec<ReusablePassView>,
    pub expired: Vec<ApprovalView>,
    pub gated_tools: Vec<String>,
    pub ttl_hours: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "ui/inbox.html")]
pub struct InboxPage {
    pub page: PageCtx,
    pub queue: Result<Queue, String>,
}

async fn build(ui: &Ui, error: Option<String>) -> InboxPage {
    let queue = match ui
        .read("approval_pending", json!({ "newest_expired": true, "limit": INBOX_PENDING_LIMIT }))
        .await
    {
        Ok(v) => {
            let rows = |k: &str| list(&v, k).iter().map(ApprovalView::from).collect::<Vec<_>>();
            let pending = rows("pending");
            let pending_count = if pending.len() >= INBOX_PENDING_LIMIT {
                format!("{}+", pending.len())
            } else {
                pending.len().to_string()
            };
            let mut expired = rows("expired_passes");
            expired.reverse();
            let pending_attestation =
                super::computations::latest_for_metric(ui, "approval_queue_pending").await;
            let can_verify = ui.may("computation_verify");
            let reusable_passes =
                list(&v, "reusable_passes").iter().map(ReusablePassView::from).collect::<Vec<_>>();
            Ok(Queue {
                pending,
                pending_count,
                pending_attestation,
                can_verify,
                live: rows("approved_unconsumed"),
                reusable_passes,
                expired,
                gated_tools: list(&v, "gated_tools")
                    .iter()
                    .filter_map(|t| t.as_str().map(str::to_string))
                    .collect(),
                ttl_hours: text(&v, "pass_ttl_hours"),
            })
        }
        Err(e) => Err(e),
    };
    InboxPage { page: ui.page("inbox", "Inbox", error), queue }
}

pub async fn page(ui: Ui) -> InboxPage {
    build(&ui, None).await
}

#[derive(Template, WebTemplate)]
#[template(path = "ui/approval.html")]
pub struct ApprovalPage {
    pub page: PageCtx,
    pub a: ApprovalView,
}

/// One approval, the page a chat notification links to. Read-only apart from
/// the same resolve form the inbox already posts. A row in another
/// organization answers as missing.
pub async fn detail(ui: Ui, Path(id): Path<i64>) -> Response {
    let hub = ui.state.hub.clone();
    let row = match ui
        .run_read("approval_pending", json!({}), move |caller, _args| async move {
            let org = caller.org_id;
            let cfg = hub.cfg().clone();
            hub.db()
                .read_async(move |c| {
                    ua_tools::approvals::get_with_cfg(c, &cfg, &org, id).map(Some).or_else(|e| match e {
                        UaError::NotFound(_) => Ok(None),
                        other => Err(other),
                    })
                })
                .await
        })
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => {
            let page = super::work::MissingPage {
                page: ui.page("inbox", "Not found", None),
                what: format!("approval {id}"),
                back: "/ui/inbox",
            };
            return render(StatusCode::NOT_FOUND, page);
        }
        Err(e) => {
            let page = super::work::MissingPage {
                page: ui.page("inbox", "Unavailable", Some(super::describe("approval_pending", &e))),
                what: format!("approval {id}"),
                back: "/ui/inbox",
            };
            return render(crate::api::status_for(&e), page);
        }
    };
    let cfg = ui.state.hub.cfg().clone();
    let mut row = row;
    let expired = ua_tools::approvals::stamp_pass_expiry(&cfg, &mut row);
    let mut value = serde_json::to_value(&row).unwrap_or(Value::Null);
    // The stored status stays `approved`. The page matches the inbox, which
    // lists a pass past its TTL as expired and offers no revoke.
    if expired && let Some(obj) = value.as_object_mut() {
        obj.insert("status".into(), json!("expired"));
    }
    let page = ApprovalPage {
        page: ui.page("inbox", format!("Approval #{id}"), None),
        a: ApprovalView::from(&value),
    };
    render(StatusCode::OK, page)
}

#[derive(Debug, Deserialize)]
pub struct ResolveForm {
    pub decision: String,
    pub reason: Option<String>,
}

pub async fn resolve(ui: Ui, Path(id): Path<i64>, Form(f): Form<ResolveForm>) -> Response {
    let flash = match f.decision.as_str() {
        "approve" => "approved",
        "deny" => "denied",
        "revoke" => "revoked",
        _ => {
            let page = build(&ui, Some("decision must be approve, deny or revoke".into())).await;
            return render(StatusCode::BAD_REQUEST, page);
        }
    };
    let mut args = json!({ "id": id, "decision": f.decision });
    if let Some(r) = non_empty(&f.reason) {
        args["reason"] = json!(r);
    }
    match outcome("approval_resolve", ui.call("approval_resolve", args).await) {
        Outcome::Done(_) => redirect("/ui/inbox", flash, None),
        Outcome::Parked(a) => redirect("/ui/inbox", "parked", Some(a)),
        Outcome::Failed(status, msg) => render(status, build(&ui, Some(msg)).await),
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct RevokePassForm {
    pub reason: Option<String>,
}

pub async fn revoke_pass(ui: Ui, Path(id): Path<i64>, Form(f): Form<RevokePassForm>) -> Response {
    let mut args = json!({ "pass_id": id });
    if let Some(r) = non_empty(&f.reason) {
        args["reason"] = json!(r);
    }
    match outcome("approval_pass_revoke", ui.call("approval_pass_revoke", args).await) {
        Outcome::Done(_) => redirect("/ui/inbox", "pass_revoked", None),
        Outcome::Parked(a) => redirect("/ui/inbox", "parked", Some(a)),
        Outcome::Failed(status, msg) => render(status, build(&ui, Some(msg)).await),
    }
}
