//! `/oauth/authorize`: the authorization code request and the consent page.
//!
//! `GET` validates the request (client, exact redirect URI, PKCE S256,
//! resource indicator), sends a visitor without a Control Center session to
//! `/login`, and renders a consent page for the signed-in human. `POST`
//! records the decision. Approval binds the grant to one of the configured
//! `oauth_identities` (never a human identity) and redirects with `code`,
//! `state` and `iss` (RFC 9207). Errors that cannot be trusted to a redirect
//! (unknown client, bad redirect URI) are shown as a page instead.

use axum::Form;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Redirect, Response};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use ua_core::UaResult;
use ua_store::{EventInput, WriteTx, ledger};
use ua_tools::families::tokens::digest;

use super::store::{ClientKind, ClientLookup, GrantInfo, insert_grant, load_client, new_family_id};
use super::{
    CODE_PREFIX, CODE_TTL_SECS, REQUEST_TTL_SECS, SCOPE, accepted_resource, html_escape, html_page, issuer,
    not_enabled, random_token, ts_in,
};
use crate::AppState;
use crate::login::{Fenced, UiSession, csrf_matches, session_from_headers, session_in_tx};

#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    scope: Option<String>,
    state: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    resource: Option<String>,
}

/// A validated request waiting for the human's decision.
#[derive(Debug, Serialize, Deserialize)]
struct Pending {
    client_id: String,
    client_name: String,
    redirect_uri: String,
    state: Option<String>,
    code_challenge: String,
    scope: String,
    resource: String,
}

fn error_page(status: StatusCode, msg: &str) -> Response {
    html_page(
        status,
        "Authorization error",
        &format!("<h1>Authorization request refused</h1><p>{}</p>", html_escape(msg)),
    )
}

/// Redirect back to the client with OAuth parameters plus `iss`.
fn redirect_with(redirect_uri: &str, iss: &str, pairs: &[(&str, &str)], state: Option<&str>) -> Response {
    let Ok(mut url) = url::Url::parse(redirect_uri) else {
        return error_page(StatusCode::BAD_REQUEST, "invalid redirect_uri");
    };
    {
        let mut q = url.query_pairs_mut();
        for (k, v) in pairs {
            q.append_pair(k, v);
        }
        if let Some(s) = state {
            q.append_pair("state", s);
        }
        q.append_pair("iss", iss);
    }
    Redirect::to(url.as_str()).into_response()
}

fn redirect_error(p: &Pending, iss: &str, error: &str, description: &str) -> Response {
    redirect_with(
        &p.redirect_uri,
        iss,
        &[("error", error), ("error_description", description)],
        p.state.as_deref(),
    )
}

/// PKCE values are 43-128 unreserved characters (RFC 7636 §4.1-4.2).
pub fn pkce_shaped(s: &str) -> bool {
    (43..=128).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}

/// Exact match, except that a loopback redirect may use any port
/// (OAuth 2.1 §8.4.2, native apps).
pub fn redirect_matches(registered: &str, presented: &str) -> bool {
    if registered == presented {
        return true;
    }
    let (Ok(mut a), Ok(mut b)) = (url::Url::parse(registered), url::Url::parse(presented)) else {
        return false;
    };
    if a.scheme() != "http"
        || !super::register::is_loopback_host(&a)
        || !super::register::is_loopback_host(&b)
    {
        return false;
    }
    let _ = a.set_port(None);
    let _ = b.set_port(None);
    a == b
}

pub async fn show(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    let cfg = state.hub.cfg();
    if !cfg.oauth_enabled {
        return not_enabled();
    }
    let iss = issuer(cfg);
    let Some(client_id) = q.client_id.as_deref().filter(|c| !c.is_empty()) else {
        return error_page(StatusCode::BAD_REQUEST, "client_id is missing");
    };
    let client = match load_client(&state, client_id).await {
        Ok(ClientLookup::Found(c)) => c,
        Ok(ClientLookup::Rejected(reason)) => {
            return error_page(
                StatusCode::BAD_REQUEST,
                &format!("client metadata document refused: {reason}"),
            );
        }
        Ok(ClientLookup::Unknown) => return error_page(StatusCode::BAD_REQUEST, "unknown client_id"),
        Err(e) => {
            tracing::warn!(error = %e, "client lookup failed");
            return error_page(StatusCode::INTERNAL_SERVER_ERROR, "the client registry is unavailable");
        }
    };
    if matches!(client.kind, ClientKind::Configured { .. }) {
        return error_page(StatusCode::BAD_REQUEST, "this client may only use the client_credentials grant");
    }
    let Some(redirect_uri) = q.redirect_uri.clone().filter(|r| !r.is_empty()) else {
        return error_page(StatusCode::BAD_REQUEST, "redirect_uri is required");
    };
    if !client.redirect_uris.iter().any(|r| redirect_matches(r, &redirect_uri)) {
        return error_page(StatusCode::BAD_REQUEST, "redirect_uri is not registered for this client");
    }
    if let Err(reason) = super::register::check_redirect_uri(&redirect_uri) {
        return error_page(StatusCode::BAD_REQUEST, &reason);
    }
    let Ok(redirect_url) = url::Url::parse(&redirect_uri) else {
        return error_page(StatusCode::BAD_REQUEST, "invalid redirect_uri");
    };
    let Some(redirect_host) = redirect_url.host_str().filter(|h| !h.is_empty()).map(str::to_string) else {
        return error_page(StatusCode::BAD_REQUEST, "redirect_uri must have a host");
    };

    let mut p = Pending {
        client_id: client.client_id.clone(),
        client_name: client.client_name.clone(),
        redirect_uri,
        state: q.state.clone(),
        code_challenge: String::new(),
        scope: SCOPE.into(),
        resource: String::new(),
    };
    let request_error: Option<(&'static str, &'static str)> = if q.response_type.as_deref() != Some("code") {
        Some(("unsupported_response_type", "only response_type=code is supported"))
    } else if !client.allows_grant("authorization_code") {
        Some(("unauthorized_client", "client is not registered for authorization_code"))
    } else {
        match (q.code_challenge.as_deref(), q.code_challenge_method.as_deref()) {
            (Some(c), Some("S256")) if pkce_shaped(c) => {
                p.code_challenge = c.to_string();
                match accepted_resource(cfg, q.resource.as_deref()) {
                    Some(r) => {
                        p.resource = r;
                        None
                    }
                    None => Some(("invalid_target", "resource is not served by this hub")),
                }
            }
            _ => Some(("invalid_request", "PKCE with code_challenge_method=S256 is required")),
        }
    };
    // Unknown scopes are dropped; the hub grants `mcp` (tools are filtered by profile).
    let _ = q.scope;

    // OAuth identities are hub configuration, the default organization's:
    // only a session of the default organization consents for one (slice
    // M2). A session switched to another organization signs in again.
    // Never redirect request errors back to a client before the caller has
    // signed in as a hub owner (#3424): doing so turns open registration or
    // CIMD into an unauthenticated open redirect.
    let Some(session) =
        session_from_headers(&state, &headers).await.filter(|s| s.org_id == ua_core::DEFAULT_ORG)
    else {
        if let Some((_, desc)) = request_error {
            return error_page(StatusCode::BAD_REQUEST, desc);
        }
        let next = uri.path_and_query().map(|pq| pq.as_str().to_string()).unwrap_or_default();
        let target = url::form_urlencoded::Serializer::new(String::new()).append_pair("next", &next).finish();
        return Redirect::to(&format!("/login?{target}")).into_response();
    };
    // Issuing a credential for a configured identity is hub authority: a
    // hub owner's, decided by the session's user id, never by its name.
    if !session.hub_owner {
        return error_page(StatusCode::FORBIDDEN, "only a hub owner may authorize an OAuth client");
    }
    if let Some((code, desc)) = request_error {
        return redirect_error(&p, &iss, code, desc);
    }
    let mut identities: Vec<&String> = Vec::new();
    for l in &cfg.oauth_identities {
        if !super::reserved_subject_async(&state, l).await {
            identities.push(l);
        }
    }
    if identities.is_empty() {
        return error_page(
            StatusCode::SERVICE_UNAVAILABLE,
            "no OAuth identities are configured (oauth_identities)",
        );
    }

    let request_id = random_token("uaq_");
    let row = (
        digest(&request_id),
        session.id_hash.clone(),
        p.client_id.clone(),
        serde_json::to_string(&p).unwrap_or_default(),
    );
    let saved = state
        .hub
        .db()
        .write_async(move |tx| {
            let now = ua_core::time::now();
            tx.execute("DELETE FROM oauth_requests WHERE expires_at <= ?1", [&now])?;
            tx.execute(
                "INSERT INTO oauth_requests (id_hash, session_hash, client_id, params, created_at, expires_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![row.0, row.1, row.2, row.3, now, ts_in(REQUEST_TTL_SECS)],
            )?;
            Ok(())
        })
        .await;
    if let Err(e) = saved {
        tracing::warn!(error = %e, "could not store consent request");
        return error_page(StatusCode::INTERNAL_SERVER_ERROR, "could not start the authorization");
    }

    let options: String = identities
        .iter()
        .map(|l| format!("<option value=\"{0}\">{0}</option>", html_escape(l)))
        .collect::<Vec<_>>()
        .join("");
    let source = match client.kind {
        ClientKind::MetadataDocument => {
            "identified by its metadata document URL; client name is self-reported and unverified"
        }
        _ => "dynamically registered; client name is self-reported and unverified",
    };
    let loopback_warning = if super::register::is_loopback_host(&redirect_url) {
        "<p class=\"hint\"><strong>Loopback redirect warning:</strong> this redirect URI points to a \
loopback address on your machine; another local process able to bind that port may receive the \
authorization code.</p>"
    } else {
        ""
    };
    // What the grant reaches: the MCP endpoint, or the whole hub (the JSON API
    // and tools; the only resource of a build without the mcp-server feature).
    let reach = if p.resource == super::mcp_resource(cfg) {
        "this hub's MCP tools"
    } else {
        "this hub's API and tools"
    };
    let body = format!(
        "<h1>Authorize {name}</h1>\
<p><strong>{name}</strong> ({source}) asks to use {reach}.</p>\
<p class=\"hint\">Client ID: <code>{client_id}</code></p>\
<p class=\"hint\">Resource: <code>{resource}</code></p>\
<p class=\"hint\">Redirect URI: <code>{redirect_uri}</code> (host <code>{host}</code>). Signed in as <strong>{human}</strong>.</p>\
{loopback_warning}\
<form method=\"post\" action=\"/oauth/authorize\">\
<input type=\"hidden\" name=\"request_id\" value=\"{rid}\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
<label for=\"identity\">Act as identity</label><select id=\"identity\" name=\"identity\">{options}</select>\
<p class=\"hint\">The client's calls are attributed to this identity and limited to its profile.</p>\
<button type=\"submit\" name=\"decision\" value=\"approve\">Approve</button>\
<button class=\"secondary\" type=\"submit\" name=\"decision\" value=\"deny\">Deny</button></form>",
        name = html_escape(&client.client_name),
        client_id = html_escape(&p.client_id),
        resource = html_escape(&p.resource),
        redirect_uri = html_escape(&p.redirect_uri),
        host = html_escape(&redirect_host),
        human = html_escape(&session.label),
        rid = html_escape(&request_id),
        csrf = html_escape(&session.csrf_token),
    );
    html_page(StatusCode::OK, "Authorize", &body)
}

#[derive(Debug, Deserialize)]
pub struct DecisionForm {
    request_id: String,
    csrf: String,
    decision: String,
    identity: Option<String>,
}

pub async fn decide(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<DecisionForm>,
) -> Response {
    let cfg = state.hub.cfg();
    if !cfg.oauth_enabled {
        return not_enabled();
    }
    let iss = issuer(cfg);
    let Some(session) =
        session_from_headers(&state, &headers).await.filter(|s| s.org_id == ua_core::DEFAULT_ORG)
    else {
        return error_page(StatusCode::UNAUTHORIZED, "your session has ended; sign in and start again");
    };
    if !session.hub_owner {
        return error_page(StatusCode::FORBIDDEN, "only a hub owner may authorize an OAuth client");
    }
    if !csrf_matches(&session, Some(&f.csrf)) {
        return error_page(StatusCode::FORBIDDEN, "the form is stale or was not sent by this hub");
    }
    let (rid_hash, sess_hash) = (digest(&f.request_id), session.id_hash.clone());
    let pending = state
        .hub
        .db()
        .write_async(move |tx| {
            let row: Option<(String, String)> = tx
                .query_row(
                    "SELECT params, expires_at FROM oauth_requests WHERE id_hash = ?1 AND session_hash = ?2",
                    params![rid_hash, sess_hash],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            tx.execute("DELETE FROM oauth_requests WHERE id_hash = ?1", [&rid_hash])?;
            Ok(row.filter(|(_, exp)| *exp > ua_core::time::now()).map(|(p, _)| p))
        })
        .await;
    let p: Pending = match pending {
        Ok(Some(raw)) => match serde_json::from_str(&raw) {
            Ok(p) => p,
            Err(_) => return error_page(StatusCode::BAD_REQUEST, "the authorization request is corrupt"),
        },
        Ok(None) => {
            return error_page(
                StatusCode::BAD_REQUEST,
                "this authorization request expired or was already used",
            );
        }
        Err(e) => {
            tracing::warn!(error = %e, "consent lookup failed");
            return error_page(StatusCode::INTERNAL_SERVER_ERROR, "could not complete the authorization");
        }
    };
    if f.decision != "approve" {
        return redirect_error(&p, &iss, "access_denied", "the operator denied the request");
    }
    let identity = f.identity.unwrap_or_default();
    if !cfg.oauth_identities.contains(&identity) || super::reserved_subject_async(&state, &identity).await {
        return error_page(StatusCode::BAD_REQUEST, "that identity may not be used for OAuth grants");
    }

    let code = random_token(CODE_PREFIX);
    let (family, code_hash, hub) = (new_family_id(), digest(&code), state.hub.clone());
    let p2 = (p.client_id.clone(), p.client_name.clone(), p.redirect_uri.clone(), p.code_challenge.clone());
    let (scope, resource) = (p.scope.clone(), p.resource.clone());
    let res = state
        .hub
        .db()
        .write_async(move |tx| {
            let consent = Consent {
                family_id: &family,
                code_hash: &code_hash,
                client_id: &p2.0,
                client_name: &p2.1,
                redirect_uri: &p2.2,
                code_challenge: &p2.3,
                scope: &scope,
                resource: &resource,
                identity: &identity,
            };
            record_consent(tx, hub.cfg(), &session, &consent)
        })
        .await;
    match res {
        Ok(Fenced::Issued(())) => {}
        Ok(Fenced::SourceGone) => {
            return error_page(StatusCode::UNAUTHORIZED, "your session has ended; sign in and start again");
        }
        Err(e) => {
            tracing::warn!(error = %e, "could not record consent");
            return redirect_error(&p, &iss, "server_error", "could not record the approval");
        }
    }
    redirect_with(&p.redirect_uri, &iss, &[("code", &code)], p.state.as_deref())
}

/// An approved authorization request, ready to become a grant and a code.
#[derive(Debug, Clone)]
pub struct Consent<'a> {
    pub family_id: &'a str,
    /// The digest of the authorization code.
    pub code_hash: &'a str,
    pub client_id: &'a str,
    pub client_name: &'a str,
    pub redirect_uri: &'a str,
    pub code_challenge: &'a str,
    pub scope: &'a str,
    pub resource: &'a str,
    /// The configured OAuth identity the grant acts as.
    pub identity: &'a str,
}

/// The consent's issuing transaction: the approving session `sess` is
/// re-read in `tx` (`crate::login::session_in_tx`) and must still be a live
/// default-organization session of a hub owner; only then are the grant,
/// its authorization code and the consent's ledger event written, all in
/// `tx`. A session revoked since it was validated is
/// [`Fenced::SourceGone`] and nothing is written.
#[doc(hidden)]
pub fn record_consent(
    tx: &mut WriteTx<'_>,
    cfg: &ua_core::Config,
    sess: &UiSession,
    c: &Consent<'_>,
) -> UaResult<Fenced<()>> {
    let approver = session_in_tx(tx, cfg, sess)?.filter(|s| s.org_id == ua_core::DEFAULT_ORG && s.hub_owner);
    let Some(approver) = approver else { return Ok(Fenced::SourceGone) };
    let human = approver.label;
    let approver_user_id = approver.user_id;
    let g = GrantInfo {
        family_id: c.family_id,
        client_id: c.client_id,
        subject: c.identity,
        scope: c.scope,
        resource: c.resource,
    };
    insert_grant(tx, &g, c.client_name, &human, Some(&approver_user_id), "authorization_code")?;
    tx.execute(
        "INSERT INTO oauth_codes (code_hash, family_id, client_id, redirect_uri, code_challenge, scope, \
         resource, subject, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            c.code_hash,
            c.family_id,
            c.client_id,
            c.redirect_uri,
            c.code_challenge,
            c.scope,
            c.resource,
            c.identity,
            ua_core::time::now(),
            ts_in(CODE_TTL_SECS)
        ],
    )?;
    ledger::append(
        tx,
        EventInput::new(
            ua_core::DEFAULT_ORG,
            "agent.oauth.consent",
            json!({ "client_id": c.client_id, "identity": c.identity, "approved_by": human, "session_id": c.family_id }),
        )
        .by(human.clone()),
    )?;
    Ok(Fenced::Issued(()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_ports_float() {
        assert!(redirect_matches("http://127.0.0.1/cb", "http://127.0.0.1:53111/cb"));
        assert!(redirect_matches("http://localhost:3000/cb", "http://localhost:4000/cb"));
        assert!(!redirect_matches("http://127.0.0.1/cb", "http://127.0.0.1:5/other"));
        assert!(!redirect_matches("https://app.example.com/cb", "https://app.example.com:444/cb"));
        assert!(!redirect_matches("https://app.example.com/cb", "https://app.example.com/cb?x=1"));
    }
}
