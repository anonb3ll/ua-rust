//! Attested computations: Control Center list, detail, and verify views
//! (`docs/attested-computations.md` §6, `#3158` Slice 2).
//!
//! Display gate:
//! - `verified` -> green `Attested` badge linking to `/ui/computations/{id}` + value.
//! - `stale`    -> amber `Stale definition` badge (`stale_after` + warning) + flagged value.
//! - `pending`  -> `Unattested` banner; value hidden behind "Not yet attested" + `Verify now`.
//! - `failed`   -> red `Attestation failed (<mismatch_code>)` refusal banner;
//!   never renders the failed computation's `rows` / numeric value.

use askama::Template;
use askama_web::WebTemplate;
use axum::Form;
use axum::extract::{Path, Query};
use axum::http::StatusCode;
use axum::response::Response;
use serde::Deserialize;
use serde_json::{Value, json};

use super::work::MissingPage;
use super::{Outcome, PageCtx, Ui, list, non_empty, outcome, pretty, redirect, render, text};

const MAX_LIST_CARDS: usize = 25;

#[derive(Debug, Clone)]
pub struct ComputationCard {
    pub id: String,
    pub receipt_ulid: String,
    pub metric: String,
    pub semantic_model: String,
    pub short_version: String,
    pub as_of: String,
    pub status: String,
    pub stale_after: String,
    pub warning: String,
    pub verdict_id: String,
    pub mismatch_code: String,
    /// Populated ONLY when `status` is `"verified"` or `"stale"`.
    pub headline_value: String,
    pub point_in_time: String,
    pub scope_mode: String,
}

#[derive(Debug, Clone)]
pub struct VerdictRow {
    pub verdict_id: String,
    pub status: String,
    pub mismatch_code: String,
    pub attested_at: String,
    pub attester_version: String,
}

#[derive(Debug, Clone)]
pub struct InboxAttestation {
    pub id: String,
    pub receipt_ulid: String,
    pub short_version: String,
    pub as_of: String,
    pub status: String,
    pub stale_after: String,
    pub warning: String,
    pub verdict_id: String,
    pub mismatch_code: String,
    /// Attested receipt headline value; populated ONLY when `status` is
    /// `"verified"` or `"stale"`. Never populated for `"pending"` or `"failed"`.
    pub headline_value: String,
}

fn short_hash(s: &str) -> String {
    s.chars().take(12).collect()
}

fn summarize_rows(rows: &Value) -> String {
    let Some(arr) = rows.as_array() else {
        return String::new();
    };
    if arr.is_empty() {
        return "0 rows".into();
    }
    if arr.len() == 1
        && let Some(obj) = arr[0].as_object()
        && obj.get("dimensions").and_then(Value::as_object).is_none_or(|d| d.is_empty())
        && let Some(val) = obj.get("value")
    {
        return match val {
            Value::Null => "null".into(),
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
    }
    format!("{} rows", arr.len())
}

fn safe_return_to(raw: Option<&str>, fallback: &str) -> String {
    match raw.map(str::trim) {
        Some(p)
            if p.starts_with("/ui/") && !p.starts_with("//") && !p.contains('\n') && !p.contains('\r') =>
        {
            p.to_string()
        }
        _ => fallback.to_string(),
    }
}

/// Latest attested computation status for a single metric, used by `/ui/inbox`.
/// Read-only (`ui.read`) so human browser sessions write zero `tool_calls` rows.
pub async fn latest_for_metric(ui: &Ui, metric: &str) -> Option<InboxAttestation> {
    if !ui.may("computation_list") {
        return None;
    }
    let v = ui.read("computation_list", json!({ "metric": metric, "limit": 1 })).await.ok()?;
    let item = list(&v, "computations").first()?;
    let id = text(item, "computation_id");
    let mut status = text(item, "attestation_status");
    let mut mismatch_code = text(item, "mismatch_code");
    let headline_value = if (status == "verified" || status == "stale") && ui.may("computation_get") {
        match ui.read("computation_get", json!({ "computation_id": id, "include_rows": true })).await.ok() {
            Some(detail) => {
                let detail_status = text(&detail, "attestation_status");
                if detail_status == "verified" || detail_status == "stale" {
                    detail.get("rows").map(summarize_rows).unwrap_or_default()
                } else {
                    status = detail_status;
                    let code = text(&detail, "mismatch_code");
                    if !code.is_empty() {
                        mismatch_code = code;
                    }
                    String::new()
                }
            }
            None => String::new(),
        }
    } else {
        String::new()
    };
    Some(InboxAttestation {
        id,
        receipt_ulid: text(item, "receipt_ulid"),
        short_version: short_hash(&text(item, "semantic_model_version")),
        as_of: text(item, "as_of"),
        status,
        stale_after: text(item, "stale_after"),
        warning: text(item, "warning"),
        verdict_id: text(item, "latest_verdict_id"),
        mismatch_code,
        headline_value,
    })
}

#[derive(Debug, Default, Deserialize)]
pub struct ListQuery {
    pub metric: Option<String>,
}

#[derive(Template, WebTemplate)]
#[template(path = "ui/computations.html")]
pub struct ComputationsPage {
    pub page: PageCtx,
    pub metric_filter: String,
    pub can_verify: bool,
    pub cards: Result<Vec<ComputationCard>, String>,
}

pub async fn index(ui: Ui, Query(q): Query<ListQuery>) -> ComputationsPage {
    let metric = non_empty(&q.metric);
    let mut args = json!({ "limit": MAX_LIST_CARDS });
    if let Some(m) = &metric {
        args["metric"] = json!(m);
    }
    let can_verify = ui.may("computation_verify");
    let cards = match ui.read("computation_list", args).await {
        Ok(v) => {
            let mut out = Vec::new();
            for item in list(&v, "computations") {
                let id = text(item, "computation_id");
                let status = text(item, "attestation_status");
                let headline_value =
                    if (status == "verified" || status == "stale") && ui.may("computation_get") {
                        ui.read("computation_get", json!({ "computation_id": id, "include_rows": true }))
                            .await
                            .ok()
                            .and_then(|d| d.get("rows").map(summarize_rows))
                            .unwrap_or_default()
                    } else {
                        // Pending and failed computations never display unverified figures.
                        String::new()
                    };
                out.push(ComputationCard {
                    id,
                    receipt_ulid: text(item, "receipt_ulid"),
                    metric: text(item, "metric"),
                    semantic_model: text(item, "semantic_model"),
                    short_version: short_hash(&text(item, "semantic_model_version")),
                    as_of: text(item, "as_of"),
                    status,
                    stale_after: text(item, "stale_after"),
                    warning: text(item, "warning"),
                    verdict_id: text(item, "latest_verdict_id"),
                    mismatch_code: text(item, "mismatch_code"),
                    headline_value,
                    point_in_time: text(item, "point_in_time"),
                    scope_mode: text(item, "scope_mode"),
                });
            }
            Ok(out)
        }
        Err(e) => Err(e),
    };
    ComputationsPage {
        page: ui.page("computations", "Computations", None),
        metric_filter: metric.unwrap_or_default(),
        can_verify,
        cards,
    }
}

#[derive(Template, WebTemplate)]
#[template(path = "ui/computation.html")]
pub struct ComputationDetailPage {
    pub page: PageCtx,
    pub card: ComputationCard,
    pub semantic_model_version: String,
    pub computation_sha256: String,
    pub compiled_sql_sha256: String,
    pub params_digest: String,
    pub result_commitment: String,
    pub watermark: String,
    pub created_at: String,
    /// Populated ONLY when `card.status` is `"verified"` or `"stale"`.
    pub rows_pretty: String,
    pub can_verify: bool,
    pub verdicts: Vec<VerdictRow>,
}

async fn render_detail(ui: &Ui, id: &str, status_code: StatusCode, error: Option<String>) -> Response {
    let v = match ui.call_read("computation_get", json!({ "computation_id": id, "include_rows": true })).await
    {
        Ok(v) => v,
        Err(e) => {
            let status = crate::api::status_for(&e);
            let page = MissingPage {
                page: ui.page(
                    "computations",
                    "Computation unavailable",
                    Some(super::describe("computation_get", &e)),
                ),
                what: format!("computation {id}"),
                back: "/ui/computations",
            };
            return render(status, page);
        }
    };
    let status = text(&v, "attestation_status");
    let latest = v.get("latest_verdict");
    let verdict_id = latest.map(|l| text(l, "verdict_id")).unwrap_or_default();
    let top_mismatch = text(&v, "mismatch_code");
    let mismatch_code = if !top_mismatch.is_empty() {
        top_mismatch
    } else {
        latest.map(|l| text(l, "mismatch_code")).unwrap_or_default()
    };
    let (headline_value, rows_pretty) = if status == "verified" || status == "stale" {
        let rows = v.get("rows").unwrap_or(&Value::Null);
        (summarize_rows(rows), pretty(rows))
    } else {
        (String::new(), String::new())
    };
    let version = text(&v, "semantic_model_version");
    let card = ComputationCard {
        id: text(&v, "computation_id"),
        receipt_ulid: text(&v, "receipt_ulid"),
        metric: text(&v, "metric"),
        semantic_model: text(&v, "semantic_model"),
        short_version: short_hash(&version),
        as_of: text(&v, "as_of"),
        status,
        stale_after: text(&v, "stale_after"),
        warning: text(&v, "warning"),
        verdict_id,
        mismatch_code,
        headline_value,
        point_in_time: text(&v, "point_in_time"),
        scope_mode: text(&v, "scope_mode"),
    };
    let verdicts = list(&v, "verdicts")
        .iter()
        .map(|ev| VerdictRow {
            verdict_id: text(ev, "verdict_id"),
            status: text(ev, "status"),
            mismatch_code: text(ev, "mismatch_code"),
            attested_at: text(ev, "attested_at"),
            attester_version: text(ev, "attester_version"),
        })
        .collect();
    let title = format!("Computation {}", card.metric);
    let page = ComputationDetailPage {
        page: ui.page("computations", title, error),
        card,
        semantic_model_version: version,
        computation_sha256: text(&v, "computation_sha256"),
        compiled_sql_sha256: text(&v, "compiled_sql_sha256"),
        params_digest: text(&v, "params_digest"),
        result_commitment: text(&v, "result_commitment"),
        watermark: pretty(v.get("watermark").unwrap_or(&Value::Null)),
        created_at: text(&v, "created_at"),
        rows_pretty,
        can_verify: ui.may("computation_verify"),
        verdicts,
    };
    render(status_code, page)
}

pub async fn detail(ui: Ui, Path(id): Path<String>) -> Response {
    render_detail(&ui, &id, StatusCode::OK, None).await
}

#[derive(Debug, Default, Deserialize)]
pub struct VerifyForm {
    pub return_to: Option<String>,
}

pub async fn verify(ui: Ui, Path(id): Path<String>, Form(form): Form<VerifyForm>) -> Response {
    let fallback = format!("/ui/computations/{id}");
    let dest = safe_return_to(form.return_to.as_deref(), &fallback);
    match outcome("computation_verify", ui.call("computation_verify", json!({ "computation_id": id })).await)
    {
        Outcome::Done(v) => {
            let code =
                if text(&v, "status") == "verified" { "computation_verified" } else { "computation_failed" };
            redirect(&dest, code, None)
        }
        Outcome::Parked(aid) => redirect(&dest, "parked", Some(aid)),
        Outcome::Failed(status, msg) => render_detail(&ui, &id, status, Some(msg)).await,
    }
}
