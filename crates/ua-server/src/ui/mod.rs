//! Control Center web UI at `/ui`.
//!
//! All screens are served by the React Control Center at `/ui/app` ([`spa`]),
//! whose static bundle under `static/app/` is embedded in release builds with
//! `memory-serve`. Legacy classic `/ui/*` routes redirect to their `/ui/app/*`
//! equivalents so existing bookmarks, notifications, and open tabs keep
//! working.
//!
//! The `/ui` router stays behind [`csrf::protect`] so security headers (CSP,
//! `nosniff`, `DENY`, `Referrer-Policy`) and CSRF checks remain active on `/ui`.

pub mod csrf;

mod spa;

use axum::Router;
use axum::extract::Path;
use axum::http::header::{HeaderMap, HeaderName};
use axum::http::{StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::{Map, Value, json};

use crate::AppState;

/// Every `/ui` route, with the CSRF/security-headers middleware and embedded assets.
pub fn routes(state: AppState) -> Router<AppState> {
    let assets = memory_serve::load!().index_file(None).into_router();
    Router::new()
        .route("/ui", get(redirect_root))
        .route("/ui/", get(redirect_root))
        .route("/ui/app", get(spa::page))
        .route("/ui/app/", get(spa::page))
        .route("/ui/app/{*path}", get(spa::page))
        .route("/ui/inbox", get(redirect_inbox))
        .route("/ui/approvals/{id}", get(redirect_approval_detail))
        .route("/ui/work", get(redirect_work))
        .route("/ui/tasks/{id}", get(redirect_task_detail))
        .route("/ui/plans", get(redirect_plans))
        .route("/ui/plans/{id}", get(redirect_plan_detail))
        .route("/ui/delegations/{id}", get(redirect_delegation_detail))
        .route("/ui/agents", get(redirect_agents))
        .route("/ui/messages", get(redirect_messages))
        .route("/ui/runs", get(redirect_runs))
        .route("/ui/runs/{id}", get(redirect_run_detail))
        .route("/ui/routines", get(redirect_routines))
        .route("/ui/costs", get(redirect_costs))
        .route("/ui/memory", get(redirect_memory))
        .route("/ui/memory/{id}", get(redirect_memory_note))
        .route("/ui/kg", get(redirect_kg))
        .route("/ui/kg/entities/{id}", get(redirect_kg_entity))
        .route("/ui/kg/review", get(redirect_kg_review))
        .route("/ui/kg/graph", get(redirect_kg_graph))
        .route("/ui/computations", get(redirect_computations))
        .route("/ui/computations/{id}", get(redirect_computation_detail))
        .route("/ui/activity", get(redirect_activity))
        .nest("/ui/static", assets)
        .layer(axum::middleware::from_fn_with_state(state, csrf::protect))
}

/// Redirect a retired classic `/ui` route to its React `/ui/app` view.
///
/// Kept for one release after classic pages retire so any classic tab still
/// open across a hub update (which enabled `hx-boost="true"` on `<body>` and
/// sends `HX-Request: true` over XHR) gets `200 OK` with an empty body and
/// `HX-Redirect` to perform a full page load of the React app instead of
/// swapping only `<body>` of `index.html`.
fn redirect_to_app_with_status(
    headers: &HeaderMap,
    status: StatusCode,
    location: impl Into<String>,
) -> Response {
    let loc = location.into();
    let is_htmx = headers
        .get("hx-request")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    if is_htmx {
        (
            StatusCode::OK,
            [(HeaderName::from_static("hx-redirect"), loc), (header::VARY, "HX-Request".to_string())],
            "",
        )
            .into_response()
    } else {
        (status, [(header::LOCATION, loc), (header::VARY, "HX-Request".to_string())]).into_response()
    }
}

fn redirect_to_app(headers: &HeaderMap, location: impl Into<String>) -> Response {
    redirect_to_app_with_status(headers, StatusCode::FOUND, location)
}

async fn redirect_root(headers: HeaderMap) -> Response {
    redirect_to_app_with_status(&headers, StatusCode::SEE_OTHER, "/ui/app/approvals")
}

async fn redirect_inbox(headers: HeaderMap) -> Response {
    redirect_to_app(&headers, "/ui/app/approvals")
}

async fn redirect_approval_detail(headers: HeaderMap, Path(id): Path<i64>, uri: Uri) -> Response {
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/approvals/{id}?{q}"),
        _ => format!("/ui/app/approvals/{id}"),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_work(headers: HeaderMap, uri: Uri) -> Response {
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/work?{q}"),
        _ => "/ui/app/work".to_string(),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_task_detail(headers: HeaderMap, Path(id): Path<i64>, uri: Uri) -> Response {
    let extra: Vec<&str> = uri
        .query()
        .unwrap_or_default()
        .split('&')
        .filter(|part| !part.is_empty() && !part.starts_with("task=") && *part != "task")
        .collect();
    let loc = if extra.is_empty() {
        format!("/ui/app/work?task={id}")
    } else {
        format!("/ui/app/work?task={id}&{}", extra.join("&"))
    };
    redirect_to_app(&headers, loc)
}

fn encode_path_segment(s: &str) -> String {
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

async fn redirect_plans(headers: HeaderMap, uri: Uri) -> Response {
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/plans?{q}"),
        _ => "/ui/app/plans".to_string(),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_plan_detail(headers: HeaderMap, Path(id): Path<String>, uri: Uri) -> Response {
    let seg = encode_path_segment(&id);
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/plans/{seg}?{q}"),
        _ => format!("/ui/app/plans/{seg}"),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_delegation_detail(headers: HeaderMap, Path(id): Path<i64>, uri: Uri) -> Response {
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/delegations/{id}?{q}"),
        _ => format!("/ui/app/delegations/{id}"),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_agents(headers: HeaderMap, uri: Uri) -> Response {
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/agents?{q}"),
        _ => "/ui/app/agents".to_string(),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_messages(headers: HeaderMap, uri: Uri) -> Response {
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/messages?{q}"),
        _ => "/ui/app/messages".to_string(),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_memory(headers: HeaderMap, uri: Uri) -> Response {
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/memory?{q}"),
        _ => "/ui/app/memory".to_string(),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_memory_note(headers: HeaderMap, Path(id): Path<String>, uri: Uri) -> Response {
    let seg = encode_path_segment(&id);
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/memory/{seg}?{q}"),
        _ => format!("/ui/app/memory/{seg}"),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_kg(headers: HeaderMap, uri: Uri) -> Response {
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/kg?{q}"),
        _ => "/ui/app/kg".to_string(),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_kg_entity(headers: HeaderMap, Path(id): Path<String>, uri: Uri) -> Response {
    let seg = encode_path_segment(&id);
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/kg/entities/{seg}?{q}"),
        _ => format!("/ui/app/kg/entities/{seg}"),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_kg_review(headers: HeaderMap, uri: Uri) -> Response {
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/kg/review?{q}"),
        _ => "/ui/app/kg/review".to_string(),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_kg_graph(headers: HeaderMap, uri: Uri) -> Response {
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/kg/graph?{q}"),
        _ => "/ui/app/kg/graph".to_string(),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_runs(headers: HeaderMap, uri: Uri) -> Response {
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/runs?{q}"),
        _ => "/ui/app/runs".to_string(),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_run_detail(headers: HeaderMap, Path(id): Path<String>, uri: Uri) -> Response {
    let seg = encode_path_segment(&id);
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/runs/{seg}?{q}"),
        _ => format!("/ui/app/runs/{seg}"),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_routines(headers: HeaderMap, uri: Uri) -> Response {
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/routines?{q}"),
        _ => "/ui/app/routines".to_string(),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_costs(headers: HeaderMap, uri: Uri) -> Response {
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/costs?{q}"),
        _ => "/ui/app/costs".to_string(),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_computations(headers: HeaderMap, uri: Uri) -> Response {
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/computations?{q}"),
        _ => "/ui/app/computations".to_string(),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_computation_detail(headers: HeaderMap, Path(id): Path<String>, uri: Uri) -> Response {
    let seg = encode_path_segment(&id);
    let loc = match uri.query() {
        Some(q) if !q.is_empty() => format!("/ui/app/computations/{seg}?{q}"),
        _ => format!("/ui/app/computations/{seg}"),
    };
    redirect_to_app(&headers, loc)
}

async fn redirect_activity(headers: HeaderMap, uri: Uri) -> Response {
    let kept: Vec<&str> = uri
        .query()
        .unwrap_or_default()
        .split('&')
        .filter(|part| !part.is_empty() && !part.starts_with("verify=") && *part != "verify")
        .collect();
    let loc = if kept.is_empty() {
        "/ui/app/activity".to_string()
    } else {
        format!("/ui/app/activity?{}", kept.join("&"))
    };
    redirect_to_app(&headers, loc)
}

const SECRET_HINTS: [&str; 8] =
    ["token", "secret", "password", "passwd", "api_key", "apikey", "authorization", "cookie"];

/// Replace values under secret-shaped keys with a marker, at any depth.
pub fn redact(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            let mut out = Map::new();
            for (k, val) in m {
                let lk = k.to_ascii_lowercase();
                if SECRET_HINTS.iter().any(|h| lk.contains(h)) {
                    out.insert(k.clone(), json!("[redacted]"));
                } else {
                    out.insert(k.clone(), redact(val));
                }
            }
            Value::Object(out)
        }
        Value::Array(a) => Value::Array(a.iter().map(redact).collect()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_hides_secret_keys_at_depth() {
        let v = json!({"a": 1, "nested": {"api_key": "x", "list": [{"Token": "y"}]}});
        let r = redact(&v);
        assert_eq!(r["nested"]["api_key"], "[redacted]");
        assert_eq!(r["nested"]["list"][0]["Token"], "[redacted]");
        assert_eq!(r["a"], 1);
    }

    #[test]
    fn segments_keep_unreserved_characters_and_encode_the_rest() {
        assert_eq!(encode_path_segment("run-1-ab_c.d~"), "run-1-ab_c.d~");
        assert_eq!(encode_path_segment("a/b?c d"), "a%2Fb%3Fc%20d");
        assert_eq!(encode_path_segment("é"), "%C3%A9");
    }
}
