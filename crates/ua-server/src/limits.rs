//! Organization limits at the transport edge (`docs/organization-limits.md`):
//! one permit for a request that is more than a single governed call, and
//! what each transport answers when the budget refuses it. The accounting and
//! the exemptions are `ua-tools`'; a route that makes one plain
//! [`ua_tools::Registry::call`] needs only the answer.

use std::future::Future;
use std::sync::Arc;

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use ua_core::{Caller, UaError};
use ua_tools::Spend;
use ua_tools::org_limits::{ORGANIZATION_LIMITED, ORGANIZATION_LIMITS_UNAVAILABLE, Permit};

use crate::AppState;

/// The fields of a refusal by the organization's budget, the same on every
/// transport, with the seconds to wait. `None` for any other error.
fn fields(e: &UaError) -> Option<(Value, Option<u64>)> {
    match e.reason_code()? {
        ORGANIZATION_LIMITED => {
            let (resource, wait) = (&e.details()?["resource"], e.details()?["retry_after_seconds"].as_u64()?);
            let body =
                json!({ "error": ORGANIZATION_LIMITED, "resource": resource, "retry_after_seconds": wait });
            Some((body, Some(wait)))
        }
        ORGANIZATION_LIMITS_UNAVAILABLE => Some((json!({ "error": ORGANIZATION_LIMITS_UNAVAILABLE }), None)),
        _ => None,
    }
}

/// Whether the organization's budget refused, before anything was done.
pub(crate) fn is_refusal(e: &UaError) -> bool {
    fields(e).is_some()
}

/// Marks the response [`refused`] built, for a handler that would rewrite it.
#[derive(Clone, Copy)]
struct Refused;

/// The HTTP answer to a refusal, which every error mapper tries first: 429
/// with `Retry-After`, or 503 while the limits cannot be enforced.
pub(crate) fn refused(e: &UaError) -> Option<Response> {
    let (body, wait) = fields(e)?;
    let mut resp = (status(e), Json(body)).into_response();
    if let Some(wait) = wait {
        resp.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(wait));
    }
    resp.extensions_mut().insert(Refused);
    Some(resp)
}

pub(crate) fn is_refused_response(resp: &Response) -> bool {
    resp.extensions().get::<Refused>().is_some()
}

/// The status of an error on a page that answers with its own body.
pub(crate) fn status(e: &UaError) -> StatusCode {
    match fields(e) {
        Some((_, Some(_))) => StatusCode::TOO_MANY_REQUESTS,
        Some((_, None)) => StatusCode::SERVICE_UNAVAILABLE,
        None => crate::api::status_for(e),
    }
}

/// [`UaError::to_json`], with the fields of a refusal at its top level.
#[cfg(feature = "mcp-server")]
pub(crate) fn error_json(e: &UaError) -> Value {
    let mut out = e.to_json();
    if let (Some((Value::Object(fields), _)), Some(out)) = (fields(e), out.as_object_mut()) {
        out.extend(fields);
    }
    out
}

/// The permit for the whole of a request: run all its work inside
/// [`holding`]. `Err` is always a refusal. An organization that may not call
/// at all gets no permit and no budget, and each call then says why.
pub(crate) async fn request(
    state: &AppState,
    caller: &Caller,
    spend: Spend<'_>,
) -> Result<Option<Arc<Permit>>, UaError> {
    match state.registry.org_permit(&state.hub, caller, spend).await {
        Err(e) if !is_refusal(&e) => Ok(None),
        taken => taken,
    }
}

/// Run `fut` with `permit` held until it ends. A governed call is a large
/// future: it is boxed here, once, rather than copied into each layer of the
/// handler around it.
pub(crate) fn holding<F: Future>(permit: Option<Arc<Permit>>, fut: F) -> impl Future<Output = F::Output> {
    let fut = Box::pin(fut);
    async move {
        match permit {
            Some(permit) => ua_store::hold::scope(permit, fut).await,
            None => fut.await,
        }
    }
}

/// `fut` for a task of its own, which keeps holding what the current one
/// holds. A spawned task would otherwise start with nothing and be charged
/// again.
#[cfg(feature = "mcp-server")]
pub(crate) fn carried<F: Future>(fut: F) -> impl Future<Output = F::Output> {
    let hold = ua_store::hold::current();
    async move {
        match hold {
            Some(hold) => ua_store::hold::scope(hold, fut).await,
            None => fut.await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn parts(e: &UaError) -> (StatusCode, Option<HeaderValue>, String) {
        let resp = refused(e).unwrap();
        assert!(is_refused_response(&resp));
        let (status, wait) = (resp.status(), resp.headers().get(header::RETRY_AFTER).cloned());
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        (status, wait, String::from_utf8(body.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn a_refusal_has_one_shape() {
        let details = json!({ "resource": "writes", "retry_after_seconds": 7 });
        let limited = UaError::denied_with_details(ORGANIZATION_LIMITED, "used up", details);
        let (status, wait, body) = parts(&limited).await;
        assert_eq!((status, wait), (StatusCode::TOO_MANY_REQUESTS, Some(HeaderValue::from_static("7"))));
        let flat = json!({ "error": ORGANIZATION_LIMITED, "resource": "writes", "retry_after_seconds": 7 });
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), flat);

        let unavailable = UaError::denied(ORGANIZATION_LIMITS_UNAVAILABLE, "broken");
        let (status, wait, body) = parts(&unavailable).await;
        assert_eq!((status, wait), (StatusCode::SERVICE_UNAVAILABLE, None));
        assert_eq!(body, r#"{"error":"organization_limits_unavailable"}"#);
    }

    #[test]
    fn any_other_error_is_left_alone() {
        for e in [
            UaError::denied("rate_limited", "slow down"),
            UaError::not_found("x"),
            UaError::internal("x"),
            UaError::ApprovalRequired { tool: "x".into(), approval_id: 1 },
        ] {
            assert!(refused(&e).is_none());
            assert_eq!(status(&e), crate::api::status_for(&e));
            #[cfg(feature = "mcp-server")]
            assert_eq!(error_json(&e), e.to_json());
        }
    }
}
