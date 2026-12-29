//! The OAuth 2.1 authorization server: discovery, the authorization code
//! flow with PKCE, refresh rotation, revocation and bearer validation.

use crate::common;

use axum::http::{StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use common::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const REDIRECT: &str = "https://client.example.com/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-test-verifier";

fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

async fn register(hub: &TestHub, body: Value) -> (StatusCode, Value) {
    let resp = hub.send(post_json("/oauth/register", &body, &[])).await;
    let status = resp.status();
    (status, json_body(resp).await)
}

async fn public_client(hub: &TestHub) -> String {
    let (status, v) =
        register(hub, json!({ "client_name": "Test client", "redirect_uris": [REDIRECT] })).await;
    assert_eq!(status, StatusCode::CREATED, "{v}");
    assert!(v.get("client_secret").is_none());
    v["client_id"].as_str().unwrap().to_string()
}

fn hidden(page: &str, name: &str) -> String {
    let marker = format!("name=\"{name}\" value=\"");
    let start = page.find(&marker).unwrap_or_else(|| panic!("no {name} field")) + marker.len();
    page[start..].split('"').next().unwrap().to_string()
}

fn authorize_url(client_id: &str, verifier: &str, resource: Option<&str>) -> String {
    let mut pairs = vec![
        ("response_type", "code".to_string()),
        ("client_id", client_id.to_string()),
        ("redirect_uri", REDIRECT.to_string()),
        ("scope", "mcp".to_string()),
        ("state", "xyz".to_string()),
        ("code_challenge", challenge(verifier)),
        ("code_challenge_method", "S256".to_string()),
    ];
    if let Some(r) = resource {
        pairs.push(("resource", r.to_string()));
    }
    let q = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs).finish();
    format!("/oauth/authorize?{q}")
}

/// Drive the consent page as a signed-in human; returns the code.
async fn authorize(
    hub: &TestHub,
    cookie: &str,
    client_id: &str,
    verifier: &str,
    resource: Option<&str>,
) -> String {
    let page = hub.send(get(&authorize_url(client_id, verifier, resource), Some(cookie), None)).await;
    assert_eq!(page.status(), 200);
    assert_eq!(page.headers().get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
    // The consent page runs under the strict page CSP: no inline style or
    // script (its style is the hub's stylesheet), and its form may still
    // redirect to the client.
    let csp = page.headers().get(header::CONTENT_SECURITY_POLICY).unwrap().to_str().unwrap().to_string();
    assert!(csp.contains("script-src 'self'") && csp.contains("style-src 'self'"), "{csp}");
    assert!(!csp.contains("unsafe-inline") && !csp.contains("form-action"), "{csp}");
    let html = text_body(page).await;
    assert!(html.contains("Test client"));
    assert!(html.contains(&format!("Client ID: <code>{client_id}</code>")), "{html}");
    assert!(html.contains(&format!("Redirect URI: <code>{REDIRECT}</code>")), "{html}");
    assert!(html.contains("self-reported and unverified"), "{html}");
    assert!(!html.contains("Loopback redirect warning:"), "{html}");
    // The page names the resource the grant reaches, and words it for MCP
    // only when that is /mcp (never in a build without mcp-server).
    let granted = match resource {
        Some(r) => r.trim_end_matches('/').to_string(),
        None if ua_server::MCP_SERVER => format!("{BASE}/mcp"),
        None => BASE.to_string(),
    };
    assert!(html.contains(&format!("Resource: <code>{granted}</code>")), "{html}");
    let wording = if granted.ends_with("/mcp") { "this hub's MCP tools" } else { "this hub's API and tools" };
    assert!(html.contains(wording), "{html}");
    assert!(!html.contains("<style") && !html.contains("<script"), "{html}");
    assert!(html.contains("href=\"/login/assets/page.css\""));
    let (rid, csrf) = (hidden(&html, "request_id"), hidden(&html, "csrf"));
    let resp = hub
        .send(form(
            "/oauth/authorize",
            &[("request_id", &rid), ("csrf", &csrf), ("decision", "approve"), ("identity", "remote-agent")],
            Some(cookie),
        ))
        .await;
    assert!(resp.status().is_redirection(), "{}", resp.status());
    let to = location(&resp);
    assert!(to.starts_with(REDIRECT));
    assert_eq!(query_param(&to, "state").as_deref(), Some("xyz"));
    assert_eq!(query_param(&to, "iss").as_deref(), Some(BASE));
    query_param(&to, "code").expect("redirect carries a code")
}

async fn token(hub: &TestHub, pairs: &[(&str, &str)]) -> (StatusCode, Value) {
    let resp = hub.send(form("/oauth/token", pairs, None)).await;
    let status = resp.status();
    assert_eq!(resp.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
    (status, json_body(resp).await)
}

async fn exchange(hub: &TestHub, client_id: &str, code: &str, verifier: &str) -> (StatusCode, Value) {
    token(
        hub,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("code", code),
            ("redirect_uri", REDIRECT),
            ("code_verifier", verifier),
        ],
    )
    .await
}

async fn refresh(hub: &TestHub, client_id: &str, rt: &str) -> (StatusCode, Value) {
    token(hub, &[("grant_type", "refresh_token"), ("client_id", client_id), ("refresh_token", rt)]).await
}

/// Status of a call made with `access`: an MCP initialize on `/mcp`. A build
/// without the `mcp-server` feature has no `/mcp` and issues hub-wide tokens
/// by default, so there it is `GET /api/whoami`.
async fn mcp_initialize_status(hub: &TestHub, access: &str) -> StatusCode {
    if !ua_server::MCP_SERVER {
        return hub.send(get("/api/whoami", None, Some(access))).await.status();
    }
    let init = json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "t", "version": "0" } }
    });
    let auth = format!("Bearer {access}");
    hub.send(post_json(
        "/mcp",
        &init,
        &[("authorization", &auth), ("accept", "application/json, text/event-stream"), ("host", "localhost")],
    ))
    .await
    .status()
}

#[tokio::test]
async fn metadata_documents() {
    let hub = TestHub::new(config());
    let resp = hub.send(get("/.well-known/oauth-authorization-server", None, None)).await;
    assert_eq!(resp.status(), 200);
    let m = json_body(resp).await;
    assert_eq!(m["issuer"], BASE);
    assert_eq!(m["authorization_endpoint"], "https://hub.example.com/oauth/authorize");
    assert_eq!(m["token_endpoint"], "https://hub.example.com/oauth/token");
    assert_eq!(m["revocation_endpoint"], "https://hub.example.com/oauth/revoke");
    assert_eq!(m["registration_endpoint"], "https://hub.example.com/oauth/register");
    assert_eq!(m["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(m["authorization_response_iss_parameter_supported"], true);
    assert_eq!(m["client_id_metadata_document_supported"], false);

    let pr = hub.send(get("/.well-known/oauth-protected-resource/mcp", None, None)).await;
    if ua_server::MCP_SERVER {
        let pr = json_body(pr).await;
        assert_eq!(pr["resource"], "https://hub.example.com/mcp");
        assert_eq!(pr["authorization_servers"], json!([BASE]));
    } else {
        // No /mcp in this build, so no resource document for it.
        assert_eq!(pr.status(), 404);
    }
    let root = json_body(hub.send(get("/.well-known/oauth-protected-resource", None, None)).await).await;
    assert_eq!(root["resource"], BASE);

    // With OAuth off the endpoints do not exist and the challenge is bare.
    let mut cfg = config();
    cfg.oauth_enabled = false;
    let off = TestHub::new(cfg);
    assert_eq!(off.send(get("/.well-known/oauth-authorization-server", None, None)).await.status(), 404);
    let r = off.send(get("/api/whoami", None, None)).await;
    assert_eq!(r.status(), 401);
    assert_eq!(r.headers().get(header::WWW_AUTHENTICATE).unwrap(), "Bearer realm=\"ua\"");
}

#[tokio::test]
async fn unauthenticated_requests_get_the_rfc9728_challenge() {
    let hub = TestHub::new(config());
    let mut paths = vec![("/api/whoami", None), ("/api/whoami", Some("uao_bogus"))];
    if ua_server::MCP_SERVER {
        paths.push(("/mcp", None));
    }
    // Without the mcp-server feature the challenge points at the root
    // document: there is no /mcp resource.
    let metadata = if ua_server::MCP_SERVER {
        "resource_metadata=\"https://hub.example.com/.well-known/oauth-protected-resource/mcp\""
    } else {
        "resource_metadata=\"https://hub.example.com/.well-known/oauth-protected-resource\""
    };
    for (path, bearer) in paths {
        let resp = hub.send(get(path, None, bearer)).await;
        assert_eq!(resp.status(), 401, "{path}");
        let h = resp.headers().get(header::WWW_AUTHENTICATE).unwrap().to_str().unwrap().to_string();
        assert!(h.starts_with("Bearer "));
        assert!(h.contains(metadata), "{h}");
        assert_eq!(h.contains("error=\"invalid_token\""), bearer.is_some(), "{h}");
    }
}

#[tokio::test]
async fn full_authorization_code_flow() {
    let hub = TestHub::new(config());
    let client_id = public_client(&hub).await;

    // Without a session the human is sent to sign in first.
    let resp = hub.send(get(&authorize_url(&client_id, VERIFIER, None), None, None)).await;
    assert!(resp.status().is_redirection());
    assert!(location(&resp).starts_with("/login?next=%2Foauth%2Fauthorize"));

    let cookie = hub.sign_in("operator").await;
    let code = authorize(&hub, &cookie, &client_id, VERIFIER, None).await;
    assert!(code.starts_with("uac_"));
    let (status, t) = exchange(&hub, &client_id, &code, VERIFIER).await;
    assert_eq!(status, 200, "{t}");
    assert_eq!(t["token_type"], "Bearer");
    assert_eq!(t["scope"], "mcp");
    let access = t["access_token"].as_str().unwrap();
    assert!(access.starts_with("uao_"));
    assert!(t["refresh_token"].as_str().unwrap().starts_with("uar_"));

    // The token is good on /mcp, as the bound agent identity...
    assert_eq!(mcp_initialize_status(&hub, access).await, StatusCode::OK);
    if ua_server::MCP_SERVER {
        // ...but its audience is /mcp, so /api refuses it.
        assert_eq!(hub.send(get("/api/whoami", None, Some(access))).await.status(), 401);
    } else {
        // Without the mcp-server feature the default audience is the hub.
        let row: String = hub
            .state
            .hub
            .db()
            .read(|c| Ok(c.query_row("SELECT resource FROM oauth_tokens LIMIT 1", [], |r| r.get(0))?))
            .unwrap();
        assert_eq!(row, BASE);
    }

    // Only digests are stored.
    let stored: i64 = hub
        .state
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row("SELECT COUNT(*) FROM oauth_tokens WHERE token_hash = ?1", [access], |r| {
                r.get(0)
            })?)
        })
        .unwrap();
    assert_eq!(stored, 0);

    // A replayed code is refused and revokes what the first exchange issued.
    let (status, e) = exchange(&hub, &client_id, &code, VERIFIER).await;
    assert_eq!(status, 400);
    assert_eq!(e["error"], "invalid_grant");
    assert_eq!(mcp_initialize_status(&hub, access).await, StatusCode::UNAUTHORIZED);
}

/// `(org_id, subject_id)` of every grant, and the `subject_id` of every code
/// and token of each, in creation order (slice I5a).
#[allow(clippy::type_complexity)]
fn subject_ids(hub: &TestHub) -> Vec<(String, Option<String>, Vec<Option<String>>, Vec<Option<String>>)> {
    hub.state
        .hub
        .db()
        .read(|c| {
            let mut grants =
                c.prepare("SELECT family_id, org_id, subject_id FROM oauth_grants ORDER BY rowid")?;
            let grants = grants
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get(2)?)))?
                .collect::<Result<Vec<(String, String, Option<String>)>, _>>()?;
            let mut out = Vec::new();
            for (family, org, subject_id) in grants {
                let ids = |table: &str| -> rusqlite::Result<Vec<Option<String>>> {
                    c.prepare(&format!("SELECT subject_id FROM {table} WHERE family_id = ?1 ORDER BY rowid"))?
                        .query_map([&family], |r| r.get(0))?
                        .collect()
                };
                out.push((org, subject_id, ids("oauth_codes")?, ids("oauth_tokens")?));
            }
            Ok(out)
        })
        .unwrap()
}

/// Slice I5a of `docs/identity-migration.md`: a grant carries its
/// organization, and the grant, its code and its tokens name the subject
/// agent's id once the agent has one. Before that they carry `NULL`; when the
/// subject agent is born, I6's propagation fills the earlier sign-in's rows
/// in the grant's organization (open question 15, option (a)).
#[tokio::test]
async fn oauth_rows_carry_the_subjects_agent_id_and_the_grant_its_organization() {
    let hub = TestHub::new(config());
    let client_id = public_client(&hub).await;
    let cookie = hub.sign_in("operator").await;
    let code = authorize(&hub, &cookie, &client_id, VERIFIER, None).await;
    let (status, t) = exchange(&hub, &client_id, &code, VERIFIER).await;
    assert_eq!(status, 200, "{t}");
    let before = subject_ids(&hub);
    assert_eq!(before, [("default".to_string(), None, vec![None], vec![None, None])], "no agent row yet");

    // The subject agent now exists with an id.
    const ID: &str = "0190a5b2-0000-7000-8000-00000000a5a5";
    hub.state
        .hub
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) \
                 VALUES ('default', 'remote-agent', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', ?1)",
                [ID],
            )?;
            Ok(())
        })
        .unwrap();
    let code = authorize(&hub, &cookie, &client_id, VERIFIER, None).await;
    let (status, t) = exchange(&hub, &client_id, &code, VERIFIER).await;
    assert_eq!(status, 200, "{t}");
    let (status, r) = refresh(&hub, &client_id, t["refresh_token"].as_str().unwrap()).await;
    assert_eq!(status, 200, "{r}");
    let id = Some(ID.to_string());
    let after = subject_ids(&hub);
    assert_eq!(
        after[0],
        (
            "default".to_string(),
            Some(ID.to_string()),
            vec![Some(ID.to_string())],
            vec![Some(ID.to_string()), Some(ID.to_string())]
        ),
        "the earlier sign-in binds when its subject agent is born (I6 propagation)"
    );
    assert_eq!(
        after[1],
        (
            "default".to_string(),
            id.clone(),
            vec![id.clone()],
            vec![id.clone(), id.clone(), id.clone(), id.clone()]
        ),
        "the grant, its code and every token, the refreshed pair included"
    );
}

/// Slice I5a, the grant side: a code or token keeps naming its subject's
/// agent in its grant's organization. Moving it to another organization's
/// grant, writing a grant over it in another organization (`INSERT OR
/// REPLACE`, or a delete and a new insert of its `family_id`) and re-keying
/// its grant are all refused.
#[tokio::test]
async fn a_code_or_token_never_names_an_agent_outside_its_grants_organization() {
    let hub = TestHub::new(config());
    const ID: &str = "0190a5b2-0000-7000-8000-00000000a5a5";
    let db = hub.state.hub.db();
    db.write(|tx| {
        tx.execute_batch(&format!(
            "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) VALUES \
                 ('default', 'remote-agent', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', '{ID}'); \
             INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) VALUES \
                 ('org-b', 'org-b', 'B', 'active', '[]', '2026-01-01T00:00:00+00:00'); \
             INSERT INTO oauth_grants (org_id, family_id, client_id, subject, approved_by, grant_type, scope, \
                 resource, created_at) VALUES ('org-b', 'fam-b', 'c', 'remote-agent', 'operator', \
                 'authorization_code', 'mcp', 'r', '2026-01-01T00:00:00+00:00');"
        ))?;
        Ok(())
    })
    .unwrap();
    let client_id = public_client(&hub).await;
    let cookie = hub.sign_in("operator").await;
    let code = authorize(&hub, &cookie, &client_id, VERIFIER, None).await;
    let (status, t) = exchange(&hub, &client_id, &code, VERIFIER).await;
    assert_eq!(status, 200, "{t}");
    let family: String = db
        .read(|c| {
            Ok(c.query_row("SELECT family_id FROM oauth_grants WHERE org_id = 'default'", [], |r| r.get(0))?)
        })
        .unwrap();
    let id = Some(ID.to_string());
    let rows = subject_ids(&hub);
    let ours = rows.iter().find(|r| r.0 == "default").unwrap();
    assert_eq!(
        (&ours.2, &ours.3),
        (&vec![id.clone()], &vec![id.clone(), id.clone()]),
        "bound before the probes"
    );

    let refused = |sql: &str| {
        let r = db.write(|tx| {
            tx.execute_batch(sql)?;
            Ok(())
        });
        assert!(r.is_err(), "{sql}");
    };
    refused("UPDATE oauth_tokens SET family_id = 'fam-b'");
    refused("UPDATE oauth_codes SET family_id = 'fam-b'");
    refused(&format!(
        "INSERT OR REPLACE INTO oauth_grants (org_id, family_id, client_id, subject, approved_by, grant_type, \
             scope, resource, created_at) VALUES ('org-b', '{family}', 'c', 'remote-agent', 'operator', \
             'authorization_code', 'mcp', 'r', '2026-01-01T00:00:00+00:00')"
    ));
    refused(&format!(
        "DELETE FROM oauth_grants WHERE family_id = '{family}'; \
         INSERT INTO oauth_grants (org_id, family_id, client_id, subject, approved_by, grant_type, scope, \
             resource, created_at) VALUES ('org-b', '{family}', 'c', 'remote-agent', 'operator', \
             'authorization_code', 'mcp', 'r', '2026-01-01T00:00:00+00:00')"
    ));
    refused(&format!("UPDATE oauth_grants SET family_id = 'fam-moved' WHERE family_id = '{family}'"));
    assert_eq!(subject_ids(&hub), rows, "every refusal left the rows as they were");

    // Revocation, which names none of those columns, still works.
    db.write(|tx| {
        tx.execute("UPDATE oauth_grants SET revoked_at = '2026-01-02T00:00:00+00:00', revoked_reason = 'test' WHERE family_id = ?1", [
            &family,
        ])?;
        Ok(())
    })
    .unwrap();
}

#[tokio::test]
async fn hub_wide_resource_reaches_the_api_with_the_oauth_profile() {
    let hub = TestHub::new(config());
    let client_id = public_client(&hub).await;
    let cookie = hub.sign_in("operator").await;
    let code = authorize(&hub, &cookie, &client_id, VERIFIER, Some("https://hub.example.com/")).await;
    let (status, t) = exchange(&hub, &client_id, &code, VERIFIER).await;
    assert_eq!(status, 200, "{t}");
    let resp = hub.send(get("/api/whoami", None, t["access_token"].as_str())).await;
    assert_eq!(resp.status(), 200);
    let v = json_body(resp).await;
    assert_eq!(v["identity"], "remote-agent");
    assert_eq!(v["kind"], "agent");
    assert_eq!(v["profile"], "public");
}

#[tokio::test]
async fn authorization_request_refusals() {
    let hub = TestHub::new(config());
    let client_id = public_client(&hub).await;
    let cookie = hub.sign_in("operator").await;

    // An unregistered redirect URI is never redirected to.
    let bad_redirect =
        authorize_url(&client_id, VERIFIER, None).replace("client.example.com", "evil.example.com");
    let resp = hub.send(get(&bad_redirect, Some(&cookie), None)).await;
    assert_eq!(resp.status(), 400);
    assert!(resp.headers().get(header::LOCATION).is_none());

    // Missing PKCE, or plain PKCE, is returned to the client as an error.
    for (from, to) in
        [("&code_challenge_method=S256", ""), ("code_challenge_method=S256", "code_challenge_method=plain")]
    {
        let url = authorize_url(&client_id, VERIFIER, None).replace(from, to);
        let resp = hub.send(get(&url, Some(&cookie), None)).await;
        assert!(resp.status().is_redirection());
        let to = location(&resp);
        assert_eq!(query_param(&to, "error").as_deref(), Some("invalid_request"));
        assert_eq!(query_param(&to, "iss").as_deref(), Some(BASE));
    }

    // A foreign resource indicator is refused.
    let url = authorize_url(&client_id, VERIFIER, Some("https://other.example.com/mcp"));
    let resp = hub.send(get(&url, Some(&cookie), None)).await;
    assert_eq!(query_param(&location(&resp), "error").as_deref(), Some("invalid_target"));

    // A consent form without the session's CSRF token is refused.
    let page =
        text_body(hub.send(get(&authorize_url(&client_id, VERIFIER, None), Some(&cookie), None)).await).await;
    let rid = hidden(&page, "request_id");
    let resp = hub
        .send(form(
            "/oauth/authorize",
            &[("request_id", &rid), ("csrf", "wrong"), ("decision", "approve"), ("identity", "remote-agent")],
            Some(&cookie),
        ))
        .await;
    assert_eq!(resp.status(), 403);

    // A human identity may not be granted, even with a valid form.
    let csrf = hidden(&page, "csrf");
    let resp = hub
        .send(form(
            "/oauth/authorize",
            &[("request_id", &rid), ("csrf", &csrf), ("decision", "approve"), ("identity", "operator")],
            Some(&cookie),
        ))
        .await;
    assert_eq!(resp.status(), 400);

    // Deny redirects with access_denied.
    let page =
        text_body(hub.send(get(&authorize_url(&client_id, VERIFIER, None), Some(&cookie), None)).await).await;
    let resp = hub
        .send(form(
            "/oauth/authorize",
            &[
                ("request_id", &hidden(&page, "request_id")),
                ("csrf", &hidden(&page, "csrf")),
                ("decision", "deny"),
            ],
            Some(&cookie),
        ))
        .await;
    assert_eq!(query_param(&location(&resp), "error").as_deref(), Some("access_denied"));
}

#[tokio::test]
async fn wrong_verifier_is_refused() {
    let hub = TestHub::new(config());
    let client_id = public_client(&hub).await;
    let cookie = hub.sign_in("operator").await;
    let code = authorize(&hub, &cookie, &client_id, VERIFIER, None).await;
    let other = "x".repeat(50);
    let (status, e) = exchange(&hub, &client_id, &code, &other).await;
    assert_eq!(status, 400);
    assert_eq!(e["error"], "invalid_grant");
    // The code is burned by the failed attempt.
    let (status, _) = exchange(&hub, &client_id, &code, VERIFIER).await;
    assert_eq!(status, 400);

    // Another client cannot redeem a code.
    let code = authorize(&hub, &cookie, &client_id, VERIFIER, None).await;
    let thief = public_client(&hub).await;
    let (status, e) = exchange(&hub, &thief, &code, VERIFIER).await;
    assert_eq!(status, 400);
    assert_eq!(e["error"], "invalid_grant");
}

#[tokio::test]
async fn refresh_rotation_and_reuse_detection() {
    let hub = TestHub::new(config());
    let client_id = public_client(&hub).await;
    let cookie = hub.sign_in("operator").await;
    let code = authorize(&hub, &cookie, &client_id, VERIFIER, None).await;
    let (_, first) = exchange(&hub, &client_id, &code, VERIFIER).await;
    let rt1 = first["refresh_token"].as_str().unwrap().to_string();

    let (status, second) = refresh(&hub, &client_id, &rt1).await;
    assert_eq!(status, 200, "{second}");
    let rt2 = second["refresh_token"].as_str().unwrap().to_string();
    let at2 = second["access_token"].as_str().unwrap().to_string();
    assert_ne!(rt1, rt2);
    assert_eq!(mcp_initialize_status(&hub, &at2).await, StatusCode::OK);

    // Presenting the rotated token again is theft: the whole sign-in ends.
    let (status, e) = refresh(&hub, &client_id, &rt1).await;
    assert_eq!(status, 400);
    assert_eq!(e["error"], "invalid_grant");
    assert_eq!(mcp_initialize_status(&hub, &at2).await, StatusCode::UNAUTHORIZED);
    let (status, _) = refresh(&hub, &client_id, &rt2).await;
    assert_eq!(status, 400);

    let sessions = hub
        .state
        .registry
        .call(&hub.state.hub, &ua_core::Caller::system(), "oauth_device_manage", json!({}))
        .await
        .unwrap();
    assert_eq!(sessions["session_count"], 0);
}

#[tokio::test]
async fn revocation() {
    let hub = TestHub::new(config());
    let client_id = public_client(&hub).await;
    let cookie = hub.sign_in("operator").await;
    let code = authorize(&hub, &cookie, &client_id, VERIFIER, None).await;
    let (_, t) = exchange(&hub, &client_id, &code, VERIFIER).await;
    let (at, rt) = (t["access_token"].as_str().unwrap(), t["refresh_token"].as_str().unwrap());

    // Unknown tokens answer 200 (RFC 7009 §2.2).
    let resp =
        hub.send(form("/oauth/revoke", &[("client_id", &client_id), ("token", "uao_unknown")], None)).await;
    assert_eq!(resp.status(), 200);

    // Another client cannot revoke this client's token.
    let other = public_client(&hub).await;
    hub.send(form("/oauth/revoke", &[("client_id", &other), ("token", at)], None)).await;
    assert_eq!(mcp_initialize_status(&hub, at).await, StatusCode::OK);

    let resp = hub.send(form("/oauth/revoke", &[("client_id", &client_id), ("token", at)], None)).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(mcp_initialize_status(&hub, at).await, StatusCode::UNAUTHORIZED);

    // Revoking the refresh token ends the grant.
    hub.send(form("/oauth/revoke", &[("client_id", &client_id), ("token", rt)], None)).await;
    let (status, _) = refresh(&hub, &client_id, rt).await;
    assert_eq!(status, 400);
}

#[tokio::test]
async fn client_credentials_for_configured_clients() {
    let mut cfg = config();
    cfg.oauth_client_credentials =
        Some("svc-1|test-client-secret-value|remote-agent,bad|x|operator".to_string().into());
    let hub = TestHub::new(cfg);

    let basic = |id: &str, secret: &str| format!("Basic {}", STANDARD.encode(format!("{id}:{secret}")));
    let send = |auth: String| {
        let body = "grant_type=client_credentials";
        axum::http::Request::post("/oauth/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::AUTHORIZATION, auth)
            .body(axum::body::Body::from(body))
            .unwrap()
    };
    let resp = hub.send(send(basic("svc-1", "wrong-secret"))).await;
    assert_eq!(resp.status(), 401);
    assert_eq!(json_body(resp).await["error"], "invalid_client");

    // A configured client bound to a human identity is refused.
    let resp = hub.send(send(basic("bad", "x"))).await;
    assert_eq!(resp.status(), 400);
    assert_eq!(json_body(resp).await["error"], "unauthorized_client");

    let resp = hub.send(send(basic("svc-1", "test-client-secret-value"))).await;
    assert_eq!(resp.status(), 200);
    let t = json_body(resp).await;
    assert!(t.get("refresh_token").is_none());
    assert_eq!(mcp_initialize_status(&hub, t["access_token"].as_str().unwrap()).await, StatusCode::OK);

    // Public clients may not use client_credentials.
    let client_id = public_client(&hub).await;
    let (status, e) = token(&hub, &[("grant_type", "client_credentials"), ("client_id", &client_id)]).await;
    assert_eq!(status, 400);
    assert_eq!(e["error"], "unauthorized_client");
}

#[tokio::test]
async fn dynamic_registration_rules() {
    let hub = TestHub::new(config());
    for bad in [
        json!({ "redirect_uris": [] }),
        json!({ "redirect_uris": ["http://evil.example.com/cb"] }),
        json!({ "redirect_uris": ["javascript:alert(1)"] }),
        json!({ "redirect_uris": ["https://a.example.com/cb#frag"] }),
        json!({ "redirect_uris": ["anything:/cb"] }),
        json!({ "redirect_uris": ["x:/cb"] }),
        json!({ "redirect_uris": ["myapp://callback"] }),
        json!({ "redirect_uris": ["https:/callback"] }),
        json!({ "redirect_uris": ["https:callback"] }),
        json!({ "redirect_uris": ["https:///callback"] }),
        json!({ "redirect_uris": [r"https:\\callback"] }),
        json!({ "redirect_uris": ["http:/127.0.0.1/cb"] }),
        json!({ "redirect_uris": ["https://a.example.com/\tcb"] }),
        json!({ "redirect_uris": [" https://a.example.com/cb"] }),
        json!({ "redirect_uris": ["https://a.example.com/cb\n"] }),
        json!({ "redirect_uris": ["https://a.example.com/cb\x1f"] }),
        json!({ "redirect_uris": [r"https://a.example.com/cb\x"] }),
        json!({ "redirect_uris": ["https://known.example@other.example/cb"] }),
        json!({ "redirect_uris": ["https://user:pass@other.example/cb"] }),
        json!({ "redirect_uris": ["https://@other.example/cb"] }),
        json!({ "redirect_uris": [REDIRECT], "grant_types": ["client_credentials"] }),
    ] {
        let (status, _) = register(&hub, bad.clone()).await;
        assert_eq!(status, 400, "{bad}");
    }
    let (status, v) = register(
        &hub,
        json!({ "redirect_uris": ["http://127.0.0.1/cb"], "token_endpoint_auth_method": "client_secret_basic" }),
    )
    .await;
    assert_eq!(status, 201);
    let secret = v["client_secret"].as_str().unwrap();
    let stored: String = hub
        .state
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT secret_hash FROM oauth_clients WHERE client_id = ?1",
                [&v["client_id"].as_str()],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_ne!(stored, secret);

    let mut cfg = config();
    cfg.oauth_dcr_enabled = false;
    let off = TestHub::new(cfg);
    let resp = off.send(post_json("/oauth/register", &json!({ "redirect_uris": [REDIRECT] }), &[])).await;
    assert_eq!(resp.status(), 404);
    let m = json_body(off.send(get("/.well-known/oauth-authorization-server", None, None)).await).await;
    assert!(m.get("registration_endpoint").is_none());
}

// --- client_credentials refusals -----------------------------------------------------

const CC_SECRET: &str = "test-client-secret-value";

/// A hub with three configured clients: `svc-1` acts as `svc-agent`, which
/// has a `profiles` entry; `svc-2` as `remote-agent`, an `oauth_identities`
/// label that gets `oauth_profile`; `svc-3` as `bare-agent`, which has no
/// profile configured at all.
fn cc_hub() -> TestHub {
    let mut cfg = config();
    cfg.oauth_client_credentials = Some(
        format!("svc-1|{CC_SECRET}|svc-agent,svc-2|{CC_SECRET}|remote-agent,svc-3|{CC_SECRET}|bare-agent")
            .into(),
    );
    cfg.profiles.insert("svc-agent".into(), "reviewer".into());
    TestHub::new(cfg)
}

/// A `client_credentials` request from `client_id` with extra parameters.
async fn cc_token(hub: &TestHub, client_id: &str, extra: &[(&str, &str)]) -> (StatusCode, Value) {
    let mut pairs =
        vec![("grant_type", "client_credentials"), ("client_id", client_id), ("client_secret", CC_SECRET)];
    pairs.extend_from_slice(extra);
    token(hub, &pairs).await
}

/// The scope recorded on the grant and on every token of `access`'s family.
fn recorded_scopes(hub: &TestHub, access: &str) -> (String, Vec<String>) {
    let hash = hex::encode(Sha256::digest(access.as_bytes()));
    hub.state
        .hub
        .db()
        .read(|c| {
            let (family, grant_scope): (String, String) = c.query_row(
                "SELECT g.family_id, g.scope FROM oauth_tokens t JOIN oauth_grants g ON g.family_id = t.family_id \
                 WHERE t.token_hash = ?1",
                [&hash],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let mut stmt = c.prepare("SELECT scope FROM oauth_tokens WHERE family_id = ?1")?;
            let scopes = stmt.query_map([&family], |r| r.get(0))?.collect::<Result<Vec<String>, _>>()?;
            Ok((grant_scope, scopes))
        })
        .unwrap()
}

#[tokio::test]
async fn client_credentials_issues_the_granted_scope_under_the_configured_profile() {
    let hub = cc_hub();
    let (status, t) = cc_token(&hub, "svc-1", &[("scope", "mcp"), ("resource", BASE)]).await;
    assert_eq!(status, 200, "{t}");
    assert_eq!(t["scope"], "mcp");
    assert!(t.get("refresh_token").is_none());
    let access = t["access_token"].as_str().unwrap();
    assert_eq!(recorded_scopes(&hub, access), ("mcp".to_string(), vec!["mcp".to_string()]));
    let v = json_body(hub.send(get("/api/whoami", None, Some(access))).await).await;
    assert_eq!(v["identity"], "svc-agent");
    assert_eq!(v["kind"], "agent");
    assert_eq!(v["profile"], "reviewer", "the identity's configured profile, not developer: {v}");

    // No scope requested: the client's allowed scope is granted.
    let (status, t) = cc_token(&hub, "svc-1", &[]).await;
    assert_eq!(status, 200, "{t}");
    assert_eq!(t["scope"], "mcp");

    // An `oauth_identities` label gets `oauth_profile`.
    let (status, t) = cc_token(&hub, "svc-2", &[("resource", BASE)]).await;
    assert_eq!(status, 200, "{t}");
    let v = json_body(hub.send(get("/api/whoami", None, t["access_token"].as_str())).await).await;
    assert_eq!(v["identity"], "remote-agent");
    assert_eq!(v["profile"], "public", "{v}");
}

#[tokio::test]
async fn client_credentials_refuses_a_scope_the_client_is_not_allowed() {
    let hub = cc_hub();
    for scope in ["admin", "mcp admin", "MCP", "mcp offline_access"] {
        let (status, e) = cc_token(&hub, "svc-1", &[("scope", scope)]).await;
        assert_eq!(status, 400, "{scope}: {e}");
        assert_eq!(e["error"], "invalid_scope", "{scope}: {e}");
    }
    let issued: i64 = hub
        .state
        .hub
        .db()
        .read(|c| Ok(c.query_row("SELECT COUNT(*) FROM oauth_tokens", [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(issued, 0, "a refused scope mints nothing");
}

#[tokio::test]
async fn client_credentials_refuses_an_identity_without_a_configured_profile() {
    let hub = cc_hub();
    let (status, e) = cc_token(&hub, "svc-3", &[]).await;
    assert_eq!(status, 400, "{e}");
    assert_eq!(e["error"], "unauthorized_client", "{e}");
    assert!(e["error_description"].as_str().unwrap().contains("profile"), "{e}");

    // A profile name the hub does not know never falls back to developer: the
    // hub refuses to start with it.
    let mut cfg = config();
    cfg.oauth_client_credentials = Some(format!("svc-3|{CC_SECRET}|bare-agent").into());
    cfg.profiles.insert("bare-agent".into(), "no-such-profile".into());
    let err = cfg.check_profiles().unwrap_err().to_string();
    assert!(err.contains("profiles.bare-agent") && err.contains("unknown profile"), "{err}");
    assert!(ua_tools::Hub::in_memory(cfg).is_err(), "a hub must not start with an unknown profile");

    // Opting in is explicit: a `profiles` entry, developer included.
    let mut cfg = config();
    cfg.oauth_client_credentials = Some(format!("svc-3|{CC_SECRET}|bare-agent").into());
    cfg.profiles.insert("bare-agent".into(), "developer".into());
    let hub = TestHub::new(cfg);
    let (status, t) = cc_token(&hub, "svc-3", &[("resource", BASE)]).await;
    assert_eq!(status, 200, "{t}");
    let v = json_body(hub.send(get("/api/whoami", None, t["access_token"].as_str())).await).await;
    assert_eq!(v["profile"], "developer", "{v}");
}

#[tokio::test]
async fn client_credentials_refuses_a_retired_identity() {
    let hub = cc_hub();
    let operator = ua_core::Caller {
        label: "operator".into(),
        kind: ua_core::ActorKind::Human,
        profile: ua_core::Profile::Developer,
        enforce_profile: true,
        session_key: None,
        transport: ua_core::identity::Transport::Http,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    let manage = |action: &'static str| json!({ "action": action, "params": { "agent": "svc-agent", "reason": "decommissioned" } });
    hub.state
        .registry
        .call(&hub.state.hub, &operator, "coordination_manage", manage("agent_retire"))
        .await
        .unwrap();

    // As for a human identity: the client may not act as this identity.
    let (status, e) = cc_token(&hub, "svc-1", &[]).await;
    assert_eq!(status, 400, "{e}");
    assert_eq!(e["error"], "unauthorized_client", "{e}");
    let grants: i64 = hub
        .state
        .hub
        .db()
        .read(|c| Ok(c.query_row("SELECT COUNT(*) FROM oauth_grants", [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(grants, 0, "a retired identity gets no grant");

    hub.state
        .registry
        .call(&hub.state.hub, &operator, "coordination_manage", manage("agent_unretire"))
        .await
        .unwrap();
    let (status, t) = cc_token(&hub, "svc-1", &[]).await;
    assert_eq!(status, 200, "{t}");
}

#[tokio::test]
async fn client_credentials_refuses_a_client_not_registered_for_the_grant() {
    let hub = cc_hub();
    // A registered confidential client: it holds a secret but was registered
    // for authorization_code only.
    let (status, v) = register(
        &hub,
        json!({ "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "client_secret_post" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{v}");
    let (id, secret) = (v["client_id"].as_str().unwrap(), v["client_secret"].as_str().unwrap());
    let (status, e) =
        token(&hub, &[("grant_type", "client_credentials"), ("client_id", id), ("client_secret", secret)])
            .await;
    assert_eq!(status, 400, "{e}");
    assert_eq!(e["error"], "unauthorized_client", "{e}");
}

#[tokio::test]
async fn a_code_for_an_identity_retired_after_consent_is_refused() {
    let hub = TestHub::new(config());
    let client_id = public_client(&hub).await;
    let cookie = hub.sign_in("operator").await;
    let code = authorize(&hub, &cookie, &client_id, VERIFIER, None).await;
    let operator = ua_core::Caller {
        label: "operator".into(),
        kind: ua_core::ActorKind::Human,
        profile: ua_core::Profile::Developer,
        enforce_profile: true,
        session_key: None,
        transport: ua_core::identity::Transport::Http,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    hub.state
        .registry
        .call(
            &hub.state.hub,
            &operator,
            "coordination_manage",
            json!({ "action": "agent_retire", "params": { "agent": "remote-agent", "reason": "decommissioned" } }),
        )
        .await
        .unwrap();
    let (status, e) = exchange(&hub, &client_id, &code, VERIFIER).await;
    assert_eq!(status, 400, "{e}");
    assert_eq!(e["error"], "invalid_grant", "{e}");
}

// --- profile and identity checks after the configuration changed --------------------

/// The same hub database served under a changed configuration, as after a
/// restart with an edited config file.
fn reconfigured(hub: &TestHub, tweak: impl FnOnce(&mut ua_core::Config)) -> TestHub {
    let mut cfg = hub.state.hub.cfg().clone();
    tweak(&mut cfg);
    let restarted = ua_tools::Hub::new(cfg, hub.state.hub.db().clone());
    // `ua serve` runs the hub-owner bootstrap before serving (slice M2).
    ua_tools::people::bootstrap(&restarted).unwrap();
    let state = ua_server::AppState::new(restarted, hub.state.registry.clone());
    let app = ua_server::router(state.clone(), tokio_util::sync::CancellationToken::new());
    TestHub { state, app }
}

/// A signed-in consent and code exchange for `remote-agent`: the tokens.
async fn remote_agent_tokens(hub: &TestHub) -> (String, Value) {
    let client_id = public_client(hub).await;
    let cookie = hub.sign_in("operator").await;
    let code = authorize(hub, &cookie, &client_id, VERIFIER, Some(BASE)).await;
    let (status, t) = exchange(hub, &client_id, &code, VERIFIER).await;
    assert_eq!(status, 200, "{t}");
    (client_id, t)
}

#[tokio::test]
async fn refresh_is_refused_once_the_identity_left_oauth_identities() {
    let hub = TestHub::new(config());
    let (client_id, t) = remote_agent_tokens(&hub).await;
    // The label keeps an explicit profile; only its OAuth eligibility ends.
    let later = reconfigured(&hub, |c| c.oauth_identities.clear());
    assert_eq!(later.state.hub.cfg().profiles.get("remote-agent").map(String::as_str), Some("public"));
    let (status, e) = refresh(&later, &client_id, t["refresh_token"].as_str().unwrap()).await;
    assert_eq!(status, 400, "{e}");
    assert_eq!(e["error"], "invalid_grant", "{e}");
    assert!(e["error_description"].as_str().unwrap().contains("OAuth identity"), "{e}");
}

#[tokio::test]
async fn refresh_is_refused_once_the_identity_lost_its_profile() {
    let hub = TestHub::new(config());
    let (client_id, t) = remote_agent_tokens(&hub).await;
    let later = reconfigured(&hub, |c| {
        c.profiles.remove("remote-agent");
    });
    let (status, e) = refresh(&later, &client_id, t["refresh_token"].as_str().unwrap()).await;
    assert_eq!(status, 400, "{e}");
    assert_eq!(e["error"], "invalid_grant", "{e}");
    assert!(e["error_description"].as_str().unwrap().contains("profile"), "{e}");
    // A code exchanged after the profile was removed is refused too.
    let client_id = public_client(&hub).await;
    let cookie = hub.sign_in("operator").await;
    let code = authorize(&hub, &cookie, &client_id, VERIFIER, None).await;
    let (status, e) = exchange(&later, &client_id, &code, VERIFIER).await;
    assert_eq!(status, 400, "{e}");
    assert_eq!(e["error"], "invalid_grant", "{e}");
}

#[tokio::test]
async fn a_live_bearer_whose_profile_was_removed_never_resolves_to_developer() {
    let hub = cc_hub();
    let (status, cc) = cc_token(&hub, "svc-1", &[("resource", BASE)]).await;
    assert_eq!(status, 200, "{cc}");
    let (_, code) = remote_agent_tokens(&hub).await;
    for access in [cc["access_token"].as_str().unwrap(), code["access_token"].as_str().unwrap()] {
        let before = json_body(hub.send(get("/api/whoami", None, Some(access))).await).await;
        assert_ne!(before["profile"], "developer", "{before}");

        let later = reconfigured(&hub, |c| c.profiles.clear());
        let resp = later.send(get("/api/whoami", None, Some(access))).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{access}");
        assert_eq!(mcp_initialize_status(&later, access).await, StatusCode::UNAUTHORIZED);
    }
    // An unknown profile name cannot resolve to developer either: the hub
    // refuses to restart with it.
    let mut cfg = hub.state.hub.cfg().clone();
    for p in cfg.profiles.values_mut() {
        *p = "no-such-profile".into();
    }
    let err = cfg.check_profiles().unwrap_err().to_string();
    assert!(err.contains("unknown profile"), "{err}");
}

#[tokio::test]
async fn an_unknown_client_and_a_wrong_secret_get_the_same_answer() {
    let hub = cc_hub();
    let pairs = |id: &'static str| {
        vec![
            ("grant_type", "client_credentials"),
            ("client_id", id),
            ("client_secret", "not-the-secret-value"),
        ]
    };
    let (s1, unknown) = token(&hub, &pairs("no-such-client")).await;
    let (s2, wrong) = token(&hub, &pairs("svc-1")).await;
    assert_eq!((s1, s2), (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED));
    assert_eq!(unknown, wrong);
    // A public client presenting a secret is answered the same way.
    let client_id = public_client(&hub).await;
    let (s3, public) =
        token(&hub, &[("grant_type", "refresh_token"), ("client_id", &client_id), ("client_secret", "x")])
            .await;
    assert_eq!(s3, StatusCode::UNAUTHORIZED);
    assert_eq!(public, wrong);
}

/// A build without the mcp-server feature has no /mcp resource: naming it
/// explicitly is refused at the authorization endpoint and for
/// client_credentials alike.
#[cfg(not(feature = "mcp-server"))]
#[tokio::test]
async fn without_an_mcp_server_the_mcp_resource_is_refused() {
    let mcp = format!("{BASE}/mcp");
    let hub = cc_hub();
    let client_id = public_client(&hub).await;
    let cookie = hub.sign_in("operator").await;
    let resp = hub.send(get(&authorize_url(&client_id, VERIFIER, Some(&mcp)), Some(&cookie), None)).await;
    assert!(resp.status().is_redirection());
    assert_eq!(query_param(&location(&resp), "error").as_deref(), Some("invalid_target"));

    let (status, e) = cc_token(&hub, "svc-1", &[("resource", &mcp)]).await;
    assert_eq!(status, 400, "{e}");
    assert_eq!(e["error"], "invalid_target", "{e}");
    // Without a resource the token is hub-wide and reaches /api.
    let (status, t) = cc_token(&hub, "svc-1", &[]).await;
    assert_eq!(status, 200, "{t}");
    assert_eq!(hub.send(get("/api/whoami", None, t["access_token"].as_str())).await.status(), 200);
}

/// The subject agent `remote-agent`, born with a known id (slice I7a tests).
const REMOTE_ID: &str = "0190a5b2-0000-7000-8000-0000000007a1";

fn birth_remote_agent(hub: &TestHub) {
    hub.state
        .hub
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) \
                 VALUES ('default', 'remote-agent', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', ?1)",
                [REMOTE_ID],
            )?;
            Ok(())
        })
        .unwrap();
}

/// Slice I7a, condition D1 and rename by SQL: an OAuth access token resolves
/// through its grant's `subject_id` to `('agent', id)`. After the subject's
/// label is changed directly in the database the sign-in keeps resolving to
/// the same agent, under the label it holds now, and every configuration
/// check (an explicit profile, not a person) applies to that label: a
/// renamed subject without a profile of its own is refused.
#[tokio::test]
async fn a_grant_resolves_by_its_subject_id_and_survives_a_rename() {
    use ua_core::PrincipalKind::Agent;
    let hub = TestHub::new(config());
    birth_remote_agent(&hub);
    let (_, t) = remote_agent_tokens(&hub).await;
    let access = t["access_token"].as_str().unwrap().to_string();
    let resolve = |hub: &TestHub| {
        ua_server::auth::resolve_bearer_blocking(&hub.state, &access, "/api/whoami")
            .map(|id| (id.label, id.principal))
    };
    assert_eq!(resolve(&hub), Some(("remote-agent".to_string(), Some((Agent, REMOTE_ID.to_string())))));

    hub.state
        .hub
        .db()
        .write(|tx| {
            tx.execute("UPDATE agents SET label = 'remote-agent-2' WHERE agent_id = ?1", [REMOTE_ID])?;
            Ok(())
        })
        .unwrap();
    assert_eq!(resolve(&hub), None, "the new label has no explicit profile: refused");
    let later = reconfigured(&hub, |c| {
        c.profiles.insert("remote-agent-2".into(), "public".into());
    });
    assert_eq!(resolve(&later), Some(("remote-agent-2".to_string(), Some((Agent, REMOTE_ID.to_string())))));
    let resp = later.send(get("/api/whoami", None, Some(&access))).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(json_body(resp).await["identity"], "remote-agent-2");
    // Configuration reserves the label, and the bootstrap tombstone
    // continues to reserve it after the configured owner is removed.
    let reserved = reconfigured(&later, |c| c.human_identities.push("remote-agent-2".into()));
    assert_eq!(resolve(&reserved), None);
    let retired_owner = reconfigured(&reserved, |c| c.human_identities.retain(|h| h != "remote-agent-2"));
    assert_eq!(resolve(&retired_owner), None);
}

#[tokio::test]
async fn a_same_named_member_does_not_block_oauth_issue_or_bearer_resolution() {
    let hub = TestHub::new(config());
    birth_remote_agent(&hub);
    let (_, before) = remote_agent_tokens(&hub).await;
    hub.state
        .hub
        .db()
        .write(|tx| {
            let user = ua_store::people::insert_user(tx)?;
            tx.execute(
                "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at)
             VALUES ('default', ?1, 'remote-agent', 'member', 'operator', ?2)",
                rusqlite::params![user, ua_core::time::now()],
            )?;
            Ok(())
        })
        .unwrap();
    let (_, after) = remote_agent_tokens(&hub).await;
    for tokens in [before, after] {
        let access = tokens["access_token"].as_str().unwrap();
        let identity = ua_server::auth::resolve_bearer_blocking(&hub.state, access, "/api/whoami").unwrap();
        assert_eq!(identity.label, "remote-agent");
        assert_eq!(identity.kind, ua_core::ActorKind::Agent);
    }
}

/// Hub #2850 item 4 (slice I7a): revoking a grant removes its authorization
/// codes with it, so an unexchanged code of a revoked grant mints nothing
/// and no code keeps the grant's family and subject id. A code whose grant
/// was revoked or deleted some other way (raw SQL; `oauth_codes` has no
/// foreign key) is refused as unknown, and nothing is issued.
#[tokio::test]
async fn revoking_a_grant_takes_its_codes_and_a_code_without_a_live_grant_is_refused() {
    let hub = TestHub::new(config());
    birth_remote_agent(&hub);
    let client_id = public_client(&hub).await;
    let cookie = hub.sign_in("operator").await;
    let count = |sql: &str| -> i64 {
        let sql = sql.to_string();
        hub.state.hub.db().read(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?)).unwrap()
    };
    let family = |code: &str| -> String {
        let hash = ua_tools::families::tokens::digest(code);
        hub.state
            .hub
            .db()
            .read(move |c| {
                Ok(c.query_row("SELECT family_id FROM oauth_codes WHERE code_hash = ?1", [hash], |r| {
                    r.get(0)
                })?)
            })
            .unwrap()
    };

    // The revocation path: the grant's codes go with it.
    let code = authorize(&hub, &cookie, &client_id, VERIFIER, None).await;
    let f = family(&code);
    assert_eq!(
        count(&format!(
            "SELECT COUNT(*) FROM oauth_codes WHERE family_id = '{f}' AND subject_id IS NOT NULL"
        )),
        1
    );
    let fam = f.clone();
    let revoked = hub
        .state
        .hub
        .db()
        .write(move |tx| ua_tools::families::tokens::revoke_family(tx, &fam, "operator_revoke"))
        .unwrap();
    assert_eq!(revoked, 0, "no token was issued yet");
    assert_eq!(count(&format!("SELECT COUNT(*) FROM oauth_codes WHERE family_id = '{f}'")), 0);
    let (status, e) = exchange(&hub, &client_id, &code, VERIFIER).await;
    assert_eq!(status, 400, "{e}");
    assert_eq!(e["error"], "invalid_grant");
    assert_eq!(count(&format!("SELECT COUNT(*) FROM oauth_tokens WHERE family_id = '{f}'")), 0);

    // A code whose grant was revoked by SQL, or deleted, mints nothing.
    for how in
        ["UPDATE oauth_grants SET revoked_at = 'now', revoked_reason = 'test'", "DELETE FROM oauth_grants"]
    {
        let code = authorize(&hub, &cookie, &client_id, VERIFIER, None).await;
        let f = family(&code);
        let sql = format!("{how} WHERE family_id = '{f}'");
        hub.state
            .hub
            .db()
            .write(move |tx| {
                tx.execute(&sql, [])?;
                Ok(())
            })
            .unwrap();
        let (status, e) = exchange(&hub, &client_id, &code, VERIFIER).await;
        assert_eq!(status, 400, "{how}: {e}");
        assert_eq!(e["error"], "invalid_grant", "{how}");
        assert_eq!(e["error_description"], "authorization code is not valid", "{how}");
        assert_eq!(count(&format!("SELECT COUNT(*) FROM oauth_tokens WHERE family_id = '{f}'")), 0, "{how}");
    }
}

/// Task #3353: the React Control Center lists active OAuth sign-ins with
/// client name, agent label, scope and last use (never token material) and
/// revokes one grant at a time through `oauth_device_manage`, writing
/// `agent.oauth.sessions_revoked` and causing the next call with that grant to
/// fail, while keeping CSRF and non-operator approval gating intact.
#[cfg(feature = "mcp-server")]
#[tokio::test]
async fn control_center_lists_and_revokes_single_oauth_grant_and_blocks_next_call() {
    let mut cfg = config();
    cfg.agent_tokens = Some("coord-agent:test-coord-agent-token-0123456789abcdef".to_string().into());
    cfg.profiles.insert("coord-agent".into(), "coordinator".into());
    let hub = TestHub::new(cfg);
    birth_remote_agent(&hub);

    let client_id = public_client(&hub).await;
    let cookie = hub.sign_in("operator").await;

    // Fetch CSRF token from `/api/session`, exactly as the React Control Center does.
    let sess_resp = hub
        .send(
            axum::http::Request::get("/api/session")
                .header(header::COOKIE, &cookie)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(sess_resp.status(), StatusCode::OK);
    let sess_body = json_body(sess_resp).await;
    let csrf = sess_body["csrf_token"].as_str().expect("cookie session has csrf_token").to_string();

    // Mint two separate OAuth sign-ins so we prove one-at-a-time revocation.
    let code1 = authorize(&hub, &cookie, &client_id, VERIFIER, None).await;
    let (_, t1) = exchange(&hub, &client_id, &code1, VERIFIER).await;
    let at1 = t1["access_token"].as_str().unwrap().to_string();
    let rt1 = t1["refresh_token"].as_str().unwrap().to_string();

    let code2 = authorize(&hub, &cookie, &client_id, VERIFIER, None).await;
    let (_, t2) = exchange(&hub, &client_id, &code2, VERIFIER).await;
    let at2 = t2["access_token"].as_str().unwrap().to_string();

    let call_cookie = |args: serde_json::Value, csrf_hdr: Option<&str>| {
        let mut req = axum::http::Request::post("/api/tools/oauth_device_manage")
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(tok) = csrf_hdr {
            req = req.header("x-csrf-token", tok);
        }
        req.body(axum::body::Body::from(args.to_string())).unwrap()
    };

    // 1. Initial list: both grants present, last_used_at is null, zero token material.
    let resp = hub.send(call_cookie(json!({ "action": "list" }), Some(&csrf))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let listed = json_body(resp).await;
    let listed_raw = listed.to_string();
    assert_eq!(listed["oauth_enabled"], true, "{listed}");
    assert_eq!(listed["session_count"], 2, "{listed}");
    for secret in [
        at1.as_str(),
        rt1.as_str(),
        at2.as_str(),
        &ua_tools::families::tokens::digest(&at1),
        &ua_tools::families::tokens::digest(&rt1),
    ] {
        assert!(!listed_raw.contains(secret), "token material leaked in list response");
    }
    let sessions = listed["sessions"].as_array().unwrap();
    for s in sessions {
        assert_eq!(s["identity"], "remote-agent");
        assert_eq!(s["scope"], "mcp");
        assert!(s["client_name"].as_str().is_some_and(|n| !n.is_empty()), "{s}");
        assert!(s["last_used_at"].is_null(), "unused grant must have null last_used_at: {s}");
    }

    // 1b. A refused call (an `/mcp`-scoped grant presented on `/api/whoami`)
    //     must be rejected and must NOT stamp `last_used_at`.
    let refused_api = hub
        .send(
            axum::http::Request::get("/api/whoami")
                .header(header::AUTHORIZATION, format!("Bearer {at1}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(refused_api.status(), StatusCode::UNAUTHORIZED);
    let resp = hub.send(call_cookie(json!({ "action": "list" }), Some(&csrf))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let listed_after_refusal = json_body(resp).await;
    for s in listed_after_refusal["sessions"].as_array().unwrap() {
        assert!(s["last_used_at"].is_null(), "refused wrong-audience call must not stamp last_used_at: {s}");
    }

    // 2. Use grant 1 on `/mcp` -> stamps `last_used_at` on grant 1 only.
    assert_eq!(mcp_initialize_status(&hub, &at1).await, StatusCode::OK);
    let resp = hub.send(call_cookie(json!({ "action": "list" }), Some(&csrf))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let listed_after_use = json_body(resp).await;
    let sessions = listed_after_use["sessions"].as_array().unwrap();
    let used_rows: Vec<&serde_json::Value> =
        sessions.iter().filter(|s| s["last_used_at"].as_str().is_some()).collect();
    let unused_rows: Vec<&serde_json::Value> =
        sessions.iter().filter(|s| s["last_used_at"].is_null()).collect();
    assert_eq!(used_rows.len(), 1, "expected exactly one used grant: {listed_after_use}");
    assert_eq!(unused_rows.len(), 1, "expected one untouched grant: {listed_after_use}");
    let fam1 = used_rows[0]["session_id"].as_str().unwrap().to_string();
    let fam2 = unused_rows[0]["session_id"].as_str().unwrap().to_string();

    // 3. Missing CSRF token on cookie session is refused.
    let resp = hub.send(call_cookie(json!({ "action": "revoke", "session_id": fam1 }), None)).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(mcp_initialize_status(&hub, &at1).await, StatusCode::OK);

    // 4. Non-operator agent still hits the one-time approval gate (202) and revokes nothing.
    let agent_req = axum::http::Request::post("/api/tools/oauth_device_manage")
        .header(header::AUTHORIZATION, "Bearer test-coord-agent-token-0123456789abcdef")
        .header(header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(json!({ "action": "revoke", "session_id": fam1 }).to_string()))
        .unwrap();
    let agent_resp = hub.send(agent_req).await;
    assert_eq!(agent_resp.status(), StatusCode::ACCEPTED);
    let agent_body = json_body(agent_resp).await;
    assert!(agent_body["approval_id"].as_i64().is_some(), "{agent_body}");
    assert_eq!(mcp_initialize_status(&hub, &at1).await, StatusCode::OK);

    // 5. Verified human operator revokes grant 1 via Control Center cookie + CSRF.
    let rev_resp =
        hub.send(call_cookie(json!({ "action": "revoke", "session_id": fam1 }), Some(&csrf))).await;
    assert_eq!(rev_resp.status(), StatusCode::OK);
    let rev_body = json_body(rev_resp).await;
    assert_eq!(rev_body["ok"], true, "{rev_body}");
    assert_eq!(rev_body["revoked_sessions"], 1, "{rev_body}");
    assert_eq!(rev_body["revoked_tokens"], 2, "{rev_body}");

    // 6. Existing ledger event `agent.oauth.sessions_revoked` was written.
    let (originator, payload_str): (String, String) = hub
        .state
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT originator, payload FROM event_log WHERE channel = 'agent.oauth.sessions_revoked' \
                 ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .unwrap();
    assert_eq!(originator, "operator");
    let payload: serde_json::Value = serde_json::from_str(&payload_str).unwrap();
    assert_eq!(payload["session_id"], fam1, "{payload}");
    assert_eq!(payload["sessions"], 1, "{payload}");

    // 7. Next call with revoked grant 1 fails (both access token and refresh token).
    assert_eq!(mcp_initialize_status(&hub, &at1).await, StatusCode::UNAUTHORIZED);
    let (refresh_status, refresh_err) = refresh(&hub, &client_id, &rt1).await;
    assert_eq!(refresh_status, 400, "{refresh_err}");
    assert_eq!(refresh_err["error"], "invalid_grant", "{refresh_err}");

    // 8. Grant 2 remains active and usable.
    assert_eq!(mcp_initialize_status(&hub, &at2).await, StatusCode::OK);
    let resp = hub.send(call_cookie(json!({ "action": "list" }), Some(&csrf))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let after = json_body(resp).await;
    assert_eq!(after["session_count"], 1, "{after}");
    assert_eq!(after["sessions"][0]["session_id"], fam2, "{after}");
}

/// Task #3353 (lean build without `mcp-server`): without `/mcp`, the default
/// OAuth resource is hub-wide (`oauth::default_resource` == `issuer(cfg)`), so
/// `/api/whoami` accepts the grant. Verify list, `last_used_at` stamping,
/// single-grant operator revoke, ledger event, and that the next `/api/whoami`
/// and refresh calls with the revoked grant fail while a second grant stays live.
#[cfg(not(feature = "mcp-server"))]
#[tokio::test]
async fn control_center_lists_and_revokes_single_oauth_grant_without_mcp_server() {
    let hub = TestHub::new(config());
    birth_remote_agent(&hub);

    let client_id = public_client(&hub).await;
    let cookie = hub.sign_in("operator").await;

    let sess_resp = hub
        .send(
            axum::http::Request::get("/api/session")
                .header(header::COOKIE, &cookie)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(sess_resp.status(), StatusCode::OK);
    let csrf = json_body(sess_resp).await["csrf_token"].as_str().unwrap().to_string();

    let code1 = authorize(&hub, &cookie, &client_id, VERIFIER, None).await;
    let (_, t1) = exchange(&hub, &client_id, &code1, VERIFIER).await;
    let at1 = t1["access_token"].as_str().unwrap().to_string();
    let rt1 = t1["refresh_token"].as_str().unwrap().to_string();

    let code2 = authorize(&hub, &cookie, &client_id, VERIFIER, None).await;
    let (_, t2) = exchange(&hub, &client_id, &code2, VERIFIER).await;
    let at2 = t2["access_token"].as_str().unwrap().to_string();

    let call_cookie = |args: serde_json::Value| {
        axum::http::Request::post("/api/tools/oauth_device_manage")
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-csrf-token", &csrf)
            .body(axum::body::Body::from(args.to_string()))
            .unwrap()
    };

    // 1. Both grants listed with null last_used_at and zero token material.
    let resp = hub.send(call_cookie(json!({ "action": "list" }))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let listed = json_body(resp).await;
    assert_eq!(listed["session_count"], 2, "{listed}");
    let listed_raw = listed.to_string();
    for secret in [at1.as_str(), rt1.as_str(), at2.as_str()] {
        assert!(!listed_raw.contains(secret), "token material leaked in list response");
    }

    // 2. Accepted hub-wide `/api/whoami` call stamps last_used_at on grant 1 only.
    assert_eq!(hub.send(get("/api/whoami", None, Some(&at1))).await.status(), StatusCode::OK);
    let resp = hub.send(call_cookie(json!({ "action": "list" }))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let listed_after_use = json_body(resp).await;
    let sessions = listed_after_use["sessions"].as_array().unwrap();
    let used: Vec<&serde_json::Value> =
        sessions.iter().filter(|s| s["last_used_at"].as_str().is_some()).collect();
    let unused: Vec<&serde_json::Value> = sessions.iter().filter(|s| s["last_used_at"].is_null()).collect();
    assert_eq!(used.len(), 1, "{listed_after_use}");
    assert_eq!(unused.len(), 1, "{listed_after_use}");
    let fam1 = used[0]["session_id"].as_str().unwrap().to_string();
    let fam2 = unused[0]["session_id"].as_str().unwrap().to_string();

    // 3. Revoke grant 1 only -> ledger event written, next call fails, grant 2 stays live.
    let rev = hub.send(call_cookie(json!({ "action": "revoke", "session_id": fam1 }))).await;
    assert_eq!(rev.status(), StatusCode::OK);
    assert_eq!(json_body(rev).await["revoked_sessions"], 1);

    let (originator, payload_str): (String, String) = hub
        .state
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT originator, payload FROM event_log WHERE channel = 'agent.oauth.sessions_revoked' \
                 ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .unwrap();
    assert_eq!(originator, "operator");
    let payload: serde_json::Value = serde_json::from_str(&payload_str).unwrap();
    assert_eq!(payload["session_id"], fam1, "{payload}");

    assert_eq!(hub.send(get("/api/whoami", None, Some(&at1))).await.status(), StatusCode::UNAUTHORIZED);
    let (refresh_status, refresh_err) = refresh(&hub, &client_id, &rt1).await;
    assert_eq!(refresh_status, 400, "{refresh_err}");
    assert_eq!(refresh_err["error"], "invalid_grant", "{refresh_err}");

    assert_eq!(hub.send(get("/api/whoami", None, Some(&at2))).await.status(), StatusCode::OK);
    let resp = hub.send(call_cookie(json!({ "action": "list" }))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let after = json_body(resp).await;
    assert_eq!(after["session_count"], 1, "{after}");
    assert_eq!(after["sessions"][0]["session_id"], fam2, "{after}");
}

/// Task #3403 (Slice S5): OAuth 2.1 CIMD + DCR dual-mode discovery, SSRF and
/// host-allowlist refusal at `/oauth/authorize`, PKCE `S256` -> `uao_` bearer
/// token working across BOTH MCP `2026-07-28` (`server/discover` + stateless
/// `tools/call`) and legacy `2025-06-18`, plus RFC 8707 audience enforcement
/// (`<issuer>/mcp` token refused on `/api`) in `2026-07-28` mode.
#[cfg(feature = "mcp-server")]
#[tokio::test]
async fn oauth_cimd_enabled_dual_mode_2026_07_28_and_audience_mismatch() {
    let mut cfg = config();
    cfg.oauth_cimd_enabled = true;
    cfg.oauth_dcr_enabled = true;
    cfg.oauth_cimd_allow = vec![".example.com".into()];
    cfg.mcp_protocol_2026_enabled = true;
    let hub = TestHub::new(cfg);

    // 1. Authorization server metadata advertises both CIMD and DCR during dual-mode transition.
    let meta = json_body(hub.send(get("/.well-known/oauth-authorization-server", None, None)).await).await;
    assert_eq!(meta["client_id_metadata_document_supported"], true, "{meta}");
    assert_eq!(meta["registration_endpoint"], "https://hub.example.com/oauth/register", "{meta}");
    assert_eq!(meta["code_challenge_methods_supported"], json!(["S256"]));

    // 2. SSRF / non-DNS / non-allowlisted CIMD URLs fail closed at `/oauth/authorize`.
    let cookie = hub.sign_in("operator").await;
    for bad_client_id in [
        "https://127.0.0.1/oauth/client.json",
        "https://localhost/oauth/client.json",
        "https://evil.test/oauth/client.json",
    ] {
        let resp = hub.send(get(&authorize_url(bad_client_id, VERIFIER, None), Some(&cookie), None)).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "expected 400 for {bad_client_id}");
    }

    // 3. PKCE S256 authorization code flow mints a `/mcp`-scoped `uao_` bearer token.
    let client_id = public_client(&hub).await;
    let code = authorize(&hub, &cookie, &client_id, VERIFIER, None).await;
    let (status, t) = exchange(&hub, &client_id, &code, VERIFIER).await;
    assert_eq!(status, StatusCode::OK, "{t}");
    let access = t["access_token"].as_str().unwrap();
    assert!(access.starts_with("uao_"));
    let auth = format!("Bearer {access}");

    // 4. `2026-07-28` `server/discover` succeeds statelessly without `Mcp-Session-Id`.
    let discover_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "server/discover",
        "params": {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": { "name": "oauth-2026-test", "version": "0.1" }
            }
        }
    });
    let resp = hub
        .send(post_json(
            "/mcp",
            &discover_req,
            &[
                ("authorization", &auth),
                ("accept", "application/json, text/event-stream"),
                ("mcp-protocol-version", "2026-07-28"),
                ("mcp-method", "server/discover"),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get("mcp-session-id").is_none());
    let disc_body = text_body(resp).await;
    let disc_json: Value = serde_json::from_str(disc_body.trim())
        .or_else(|_| {
            disc_body
                .lines()
                .find_map(|l| l.strip_prefix("data:").map(str::trim))
                .map(serde_json::from_str)
                .unwrap()
        })
        .unwrap();
    let versions: Vec<&str> = disc_json["result"]["supportedVersions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(versions.contains(&"2026-07-28"), "{disc_json}");

    // 5. `2026-07-28` stateless `tools/call` (`profile_status`) succeeds under OAuth identity/profile.
    let call_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "profile_status",
            "arguments": {},
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {}
            }
        }
    });
    let resp = hub
        .send(post_json(
            "/mcp",
            &call_req,
            &[
                ("authorization", &auth),
                ("accept", "application/json, text/event-stream"),
                ("mcp-protocol-version", "2026-07-28"),
                ("mcp-method", "tools/call"),
                ("mcp-name", "profile_status"),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get("mcp-session-id").is_none());
    let call_body = text_body(resp).await;
    let call_json: Value = serde_json::from_str(call_body.trim())
        .or_else(|_| {
            call_body
                .lines()
                .find_map(|l| l.strip_prefix("data:").map(str::trim))
                .map(serde_json::from_str)
                .unwrap()
        })
        .unwrap();
    let ps = ua_tools::connect_probe::parse_tool_call_result(&call_json, "profile_status").unwrap();
    assert_eq!(ps["identity"], "remote-agent");
    assert_eq!(ps["profile"], "public");

    // 6. Legacy `2025-06-18` still works concurrently with the same `uao_` token.
    assert_eq!(mcp_initialize_status(&hub, access).await, StatusCode::OK);

    // 7. RFC 8707 audience mismatch (`<issuer>/mcp` token refused on `/api`) holds in 2026-07-28 mode.
    assert_eq!(hub.send(get("/api/whoami", None, Some(access))).await.status(), StatusCode::UNAUTHORIZED);
}

/// Tasks #3422 (F1), #3423 (F2), #3424 (F3):
/// - F1: allow only `https` (non-empty host) and loopback `http` redirect URIs.
/// - F2: consent page shows full redirect URI, client_id, unverified self-reported
///   name notice, loopback warning for loopback redirects, and refuses blank-host
///   or custom-scheme redirects even if pre-existing in SQLite.
/// - F3: unauthenticated `/oauth/authorize` errors never redirect to the client.
#[tokio::test]
async fn oauth_f1_f2_f3_redirect_allowlist_consent_details_and_no_unauth_error_redirect() {
    let hub = TestHub::new(config());
    let cookie = hub.sign_in("operator").await;

    // F1: loopback http variants and https (case-insensitive scheme) are accepted;
    // custom schemes and malformed/userinfo redirect URIs are refused.
    for ok_uri in [
        "https://client.example.com/cb",
        "HTTPS://client.example.com/cb",
        "https://client.example.com/@me/cb",
        "http://localhost:8080/cb",
        "http://127.0.0.1:4321/cb",
        "HTTP://127.0.0.1:4321/cb",
        "http://[::1]:4321/cb",
    ] {
        let (status, v) =
            register(&hub, json!({ "client_name": "Allowed client", "redirect_uris": [ok_uri] })).await;
        assert_eq!(status, StatusCode::CREATED, "{ok_uri}: {v}");
    }
    for bad_uri in
        ["anything:/cb", "x:/cb", "com.example.app:/oauth", "custom://host/cb", "http://192.0.2.1/cb"]
    {
        let (status, v) =
            register(&hub, json!({ "client_name": "Bad scheme", "redirect_uris": [bad_uri] })).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_uri}: {v}");
        assert_eq!(v["error"], "invalid_redirect_uri", "{bad_uri}: {v}");
    }

    // F2: loopback consent page shows client_id, full redirect URI, unverified label,
    // and explicit loopback warning.
    let loopback_uri = "http://127.0.0.1:8765/callback?mode=dev";
    let (status, v) = register(
        &hub,
        json!({ "client_name": "Self-Claimed Name", "redirect_uris": ["http://127.0.0.1/callback?mode=dev"] }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{v}");
    let loopback_client = v["client_id"].as_str().unwrap().to_string();
    let loopback_auth_q = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("response_type", "code"),
            ("client_id", loopback_client.as_str()),
            ("redirect_uri", loopback_uri),
            ("scope", "mcp"),
            ("state", "loop1"),
            ("code_challenge", &challenge(VERIFIER)),
            ("code_challenge_method", "S256"),
        ])
        .finish();
    let resp = hub.send(get(&format!("/oauth/authorize?{loopback_auth_q}"), Some(&cookie), None)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let html = text_body(resp).await;
    assert!(html.contains(&format!("Client ID: <code>{loopback_client}</code>")), "{html}");
    assert!(html.contains("Redirect URI: <code>http://127.0.0.1:8765/callback?mode=dev</code>"), "{html}");
    assert!(html.contains("self-reported and unverified"), "{html}");
    assert!(html.contains("Loopback redirect warning:"), "{html}");

    // F2 defense-in-depth: pre-existing DB rows carrying a hostless custom scheme (`x:/cb`)
    // or a parser-repaired single-slash `https:/callback` are refused on `/oauth/authorize`
    // with 400 (no blank host rendered, no redirect).
    hub.state
        .hub
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO oauth_clients (client_id, client_name, redirect_uris, grant_types, created_at) \
                 VALUES ('legacy-custom', 'Legacy', '[\"x:/cb\"]', '[\"authorization_code\"]', '2026-01-01T00:00:00+00:00')",
                [],
            )?;
            tx.execute(
                "INSERT INTO oauth_clients (client_id, client_name, redirect_uris, grant_types, created_at) \
                 VALUES ('legacy-repaired', 'Legacy Repaired', '[\"https:/callback\"]', '[\"authorization_code\"]', '2026-01-01T00:00:00+00:00')",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    for (legacy_client, legacy_uri) in [("legacy-custom", "x:/cb"), ("legacy-repaired", "https:/callback")] {
        let legacy_q = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("response_type", "code"),
                ("client_id", legacy_client),
                ("redirect_uri", legacy_uri),
                ("code_challenge", &challenge(VERIFIER)),
                ("code_challenge_method", "S256"),
            ])
            .finish();
        let resp = hub.send(get(&format!("/oauth/authorize?{legacy_q}"), Some(&cookie), None)).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{legacy_client}: {legacy_uri}");
        assert!(resp.headers().get(header::LOCATION).is_none(), "{legacy_client}: {legacy_uri}");
    }

    // F3: unauthenticated `/oauth/authorize` with bad response_type, missing PKCE, or bad resource
    // MUST return 400 with NO Location header (never an open redirect to the registered URL).
    let client_id = public_client(&hub).await;
    let unauth_bad_urls = [
        authorize_url(&client_id, VERIFIER, None).replace("response_type=code", "response_type=token"),
        authorize_url(&client_id, VERIFIER, None).replace("&code_challenge_method=S256", ""),
        authorize_url(&client_id, VERIFIER, Some("https://other.example.com/mcp")),
    ];
    for url in unauth_bad_urls {
        let resp = hub.send(get(&url, None, None)).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "expected 400 without redirect for {url}");
        assert!(
            resp.headers().get(header::LOCATION).is_none(),
            "must not redirect unauthenticated error: {url}"
        );
    }

    // F3 parity: once signed in as a hub owner, the same bad response_type returns the OAuth error redirect.
    let bad_rt =
        authorize_url(&client_id, VERIFIER, None).replace("response_type=code", "response_type=token");
    let resp = hub.send(get(&bad_rt, Some(&cookie), None)).await;
    assert!(resp.status().is_redirection());
    assert_eq!(query_param(&location(&resp), "error").as_deref(), Some("unsupported_response_type"));
    assert_eq!(query_param(&location(&resp), "iss").as_deref(), Some(BASE));
}

#[tokio::test]
async fn oauth_f4_slice2_http_one_shot_approval_isolation_and_ledger_provenance() {
    let mut cfg = config();
    cfg.oauth_profile = "developer".into();
    cfg.profiles.insert("remote-agent".into(), "developer".into());
    cfg.profiles.insert("operator".into(), "coordinator".into());
    cfg.approval_tools = vec!["task_add".into()];
    let hub = TestHub::new(cfg);
    birth_remote_agent(&hub);
    let cookie = hub.sign_in("operator").await;

    // Issue two distinct OAuth grants for the SAME `remote-agent` identity:
    // Client A via DCR, Client B via a second DCR grant (and verify CIMD client_id stamping too).
    let client_a = public_client(&hub).await;
    let code_a = authorize(&hub, &cookie, &client_a, VERIFIER, Some(BASE)).await;
    let (st_a, tok_a) = exchange(&hub, &client_a, &code_a, VERIFIER).await;
    assert_eq!(st_a, StatusCode::OK, "{tok_a}");
    let bearer_a = tok_a["access_token"].as_str().unwrap().to_string();

    let client_b = public_client(&hub).await;
    let code_b = authorize(&hub, &cookie, &client_b, VERIFIER, Some(BASE)).await;
    let (st_b, tok_b) = exchange(&hub, &client_b, &code_b, VERIFIER).await;
    assert_eq!(st_b, StatusCode::OK, "{tok_b}");
    let bearer_b = tok_b["access_token"].as_str().unwrap().to_string();

    // Update Client B's grant row to a canonical CIMD URL so the HTTP pipeline proves
    // end-to-end CIMD client_id ledger stamping alongside Client A's DCR client_id.
    let cimd_id = "https://clients.example.com/oauth/client-b.json";
    hub.state
        .hub
        .db()
        .write(|tx| {
            tx.execute("UPDATE oauth_grants SET client_id = ?1 WHERE client_id = ?2", [cimd_id, &client_b])?;
            tx.execute("UPDATE oauth_tokens SET client_id = ?1 WHERE client_id = ?2", [cimd_id, &client_b])?;
            Ok(())
        })
        .unwrap();

    let payload = json!({ "tool": "task_add", "payload": { "title": "f4-slice2-http-task" } });
    let auth_a = format!("Bearer {bearer_a}");
    let auth_b = format!("Bearer {bearer_b}");

    // 1. Client A parks a one-shot approval via `/api/approvals/request`.
    let req_a = hub.send(post_json("/api/approvals/request", &payload, &[("authorization", &auth_a)])).await;
    assert_eq!(req_a.status(), StatusCode::ACCEPTED);
    let body_a = json_body(req_a).await;
    let id_a = body_a["approval_id"].as_i64().unwrap();

    // 2. Human approves Client A's request.
    let csrf = hub.csrf(&cookie).await;
    let approve = hub
        .send(post_json(
            "/api/action/approval",
            &json!({ "id": id_a, "decision": "approve" }),
            &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        ))
        .await;
    assert_eq!(approve.status(), StatusCode::OK);

    // 3. Client B calls `/api/approvals/request` with the EXACT same tool+args:
    //    must NOT see A's approved pass; must park its own pending row `id_b != id_a`.
    let req_b = hub.send(post_json("/api/approvals/request", &payload, &[("authorization", &auth_b)])).await;
    assert_eq!(req_b.status(), StatusCode::ACCEPTED);
    let body_b = json_body(req_b).await;
    let id_b = body_b["approval_id"].as_i64().unwrap();
    assert_ne!(id_b, id_a, "grant B must not see or reuse grant A's approval");

    // 4. Client B calls `/api/tools/task_add`: must return 202 ApprovalRequired referencing B's own pending row,
    //    NOT consume A's approved pass!
    let call_b = hub
        .send(post_json(
            "/api/tools/task_add",
            &json!({ "title": "f4-slice2-http-task" }),
            &[("authorization", &auth_b)],
        ))
        .await;
    assert_eq!(call_b.status(), StatusCode::ACCEPTED, "grant B must be parked (202 ApprovalRequired)");
    let call_b_body = json_body(call_b).await;
    assert_eq!(call_b_body["error"], "approval_required", "{call_b_body}");
    assert_eq!(call_b_body["approval_id"], id_b, "{call_b_body}");
    assert_eq!(
        hub.state.hub.db().read(|c| ua_tools::approvals::get(c, ua_core::DEFAULT_ORG, id_a)).unwrap().status,
        "approved",
        "grant A's pass must remain approved after grant B's call"
    );

    // 5. Client A calls `/api/tools/task_add`: succeeds and consumes `id_a`.
    let call_a = hub
        .send(post_json(
            "/api/tools/task_add",
            &json!({ "title": "f4-slice2-http-task" }),
            &[("authorization", &auth_a)],
        ))
        .await;
    assert_eq!(call_a.status(), StatusCode::OK);

    // 6. Verify ledger events carry both DCR (`client_a`) and CIMD (`cimd_id`) `oauth_client_id` + `oauth_grant_id`
    //    and pass `export_schema::schema_stub_class` in clear without stubbing.
    let events: Vec<(String, Value)> = hub
        .state
        .hub
        .db()
        .read(|c| {
            let mut stmt = c.prepare(
                "SELECT channel, payload FROM event_log \
                 WHERE channel IN ('agent.approval.requested', 'agent.approval.consumed') ORDER BY seq ASC",
            )?;
            Ok(stmt
                .query_map([], |r| {
                    let ch: String = r.get(0)?;
                    let p: String = r.get(1)?;
                    Ok((ch, serde_json::from_str::<Value>(&p).unwrap()))
                })?
                .collect::<Result<Vec<_>, _>>()?)
        })
        .unwrap();

    let mut saw_a_req = false;
    let mut saw_a_cons = false;
    let mut saw_b_req = false;
    for (ch, p) in &events {
        assert_eq!(
            ua_store::evidence_bundle::export_schema::schema_stub_class(
                ch,
                p,
                ua_store::evidence::CheckpointClass::Hub,
            ),
            None,
            "HTTP OAuth approval event must export in clear: {ch} {p}"
        );
        let gid = p.get("oauth_grant_id").and_then(Value::as_str);
        let cid = p.get("oauth_client_id").and_then(Value::as_str);
        if ch == "agent.approval.requested" && cid == Some(client_a.as_str()) && gid.is_some() {
            saw_a_req = true;
        }
        if ch == "agent.approval.consumed" && cid == Some(client_a.as_str()) && gid.is_some() {
            saw_a_cons = true;
        }
        if ch == "agent.approval.requested" && cid == Some(cimd_id) && gid.is_some() {
            saw_b_req = true;
        }
    }
    assert!(saw_a_req && saw_a_cons && saw_b_req, "missing HTTP OAuth ledger stamps: {events:?}");
}

#[cfg(feature = "mcp-server")]
#[tokio::test]
async fn oauth_f4_slice2_mcp_sessionful_stateless_and_task_approval_isolation() {
    let ws = tempfile::tempdir().unwrap();
    let mut cfg = config();
    cfg.workspace = Some(ws.path().to_path_buf());
    cfg.shell_allowlist = vec!["echo".into()];
    cfg.oauth_profile = "developer".into();
    cfg.profiles.insert("remote-agent".into(), "developer".into());
    cfg.profiles.insert("operator".into(), "coordinator".into());
    cfg.approval_tools = vec!["task_add".into(), "run_cmd".into()];
    cfg.mcp_protocol_2026_enabled = true;
    cfg.mcp_tasks_extension_enabled = true;
    let hub = TestHub::new(cfg);
    birth_remote_agent(&hub);
    let cookie = hub.sign_in("operator").await;
    let csrf = hub.csrf(&cookie).await;

    // Issue two distinct OAuth grants for the SAME `remote-agent` identity (Client A = DCR, Client B = CIMD).
    let client_a = public_client(&hub).await;
    let code_a = authorize(&hub, &cookie, &client_a, VERIFIER, None).await;
    let (st_a, tok_a) = exchange(&hub, &client_a, &code_a, VERIFIER).await;
    assert_eq!(st_a, StatusCode::OK);
    let bearer_a = tok_a["access_token"].as_str().unwrap().to_string();

    let client_b = public_client(&hub).await;
    let code_b = authorize(&hub, &cookie, &client_b, VERIFIER, None).await;
    let (st_b, tok_b) = exchange(&hub, &client_b, &code_b, VERIFIER).await;
    assert_eq!(st_b, StatusCode::OK);
    let bearer_b = tok_b["access_token"].as_str().unwrap().to_string();

    let cimd_id = "https://clients.example.com/oauth/mcp-client-b.json";
    hub.state
        .hub
        .db()
        .write(|tx| {
            tx.execute("UPDATE oauth_grants SET client_id = ?1 WHERE client_id = ?2", [cimd_id, &client_b])?;
            tx.execute("UPDATE oauth_tokens SET client_id = ?1 WHERE client_id = ?2", [cimd_id, &client_b])?;
            Ok(())
        })
        .unwrap();

    let parse_rpc = |raw: &str| -> Value {
        serde_json::from_str(raw.trim()).unwrap_or_else(|_| {
            raw.lines()
                .filter_map(|l| l.strip_prefix("data:").map(str::trim))
                .filter(|d| !d.is_empty())
                .find_map(|d| serde_json::from_str(d).ok())
                .unwrap_or_else(|| panic!("unparseable MCP body: {raw}"))
        })
    };
    let extract_approval_id = |rpc: &Value| -> i64 {
        let text =
            rpc["result"]["content"][0]["text"].as_str().expect("expected approval_required tool error text");
        let v: Value = serde_json::from_str(text).expect("expected JSON error text");
        assert_eq!(v["error"], "approval_required");
        v["approval_id"].as_i64().expect("approval_id")
    };
    let approve = |id: i64| {
        let hub_ref = &hub;
        let cookie_ref = &cookie;
        let csrf_ref = &csrf;
        async move {
            let r = hub_ref
                .send(post_json(
                    "/api/action/approval",
                    &json!({ "id": id, "decision": "approve" }),
                    &[("cookie", cookie_ref), ("x-csrf-token", csrf_ref)],
                ))
                .await;
            assert_eq!(r.status(), StatusCode::OK);
        }
    };

    // Seed a pre-upgrade / non-OAuth `NULL`-digest approved row for `remote-agent`.
    // Neither Grant A nor Grant B over `/mcp` may consume it.
    let null_args = json!({ "title": "legacy-null-mcp-pass" });
    let null_canon = ua_tools::approvals::canonical_payload(&null_args);
    let now = ua_core::time::now();
    let legacy_null_id: i64 = hub
        .state
        .hub
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO approvals (org_id, tool, payload, requested_by, requested_by_kind, requested_by_id, \
                 status, resolved_by, resolved_at, created_at, updated_at) \
                 VALUES ('default', 'task_add', ?1, 'remote-agent', 'agent', ?2, 'approved', 'operator', ?3, ?3, ?3)",
                rusqlite::params![null_canon, REMOTE_ID, now],
            )?;
            Ok(tx.last_insert_rowid())
        })
        .unwrap();

    // --- Path 1: Sessionful MCP (`2025-06-18`) ---
    let init_session = |bearer: &str| {
        let hub_ref = &hub;
        let auth = format!("Bearer {bearer}");
        async move {
            let init = json!({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "mcp-s2", "version": "1.0" } }
            });
            let resp = hub_ref
                .send(post_json(
                    "/mcp",
                    &init,
                    &[
                        ("authorization", &auth),
                        ("accept", "application/json, text/event-stream"),
                        ("host", "localhost"),
                    ],
                ))
                .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let sid = resp.headers().get("mcp-session-id").unwrap().to_str().unwrap().to_string();
            let notif = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
            let nresp = hub_ref
                .send(post_json(
                    "/mcp",
                    &notif,
                    &[
                        ("authorization", &auth),
                        ("accept", "application/json, text/event-stream"),
                        ("mcp-session-id", &sid),
                        ("host", "localhost"),
                    ],
                ))
                .await;
            assert!(nresp.status().is_success(), "initialized notification failed: {}", nresp.status());
            sid
        }
    };
    let sid_a = init_session(&bearer_a).await;
    let sid_b = init_session(&bearer_b).await;

    let sessionful_call = |bearer: &str, sid: &str, id: u64, tool: &str, args: Value| {
        let hub_ref = &hub;
        let auth = format!("Bearer {bearer}");
        let sid = sid.to_string();
        let req = json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": { "name": tool, "arguments": args }
        });
        async move {
            let resp = hub_ref
                .send(post_json(
                    "/mcp",
                    &req,
                    &[
                        ("authorization", &auth),
                        ("accept", "application/json, text/event-stream"),
                        ("mcp-session-id", &sid),
                        ("host", "localhost"),
                    ],
                ))
                .await;
            assert_eq!(resp.status(), StatusCode::OK);
            parse_rpc(&text_body(resp).await)
        }
    };

    // Neither Grant A nor Grant B may consume the `NULL`-digest pass over sessionful `/mcp`.
    let null_a = sessionful_call(&bearer_a, &sid_a, 2, "task_add", null_args.clone()).await;
    assert_eq!(null_a["result"]["isError"], true, "Grant A must NOT spend NULL pass over /mcp");
    let null_a_id = extract_approval_id(&null_a);
    assert_ne!(null_a_id, legacy_null_id);
    assert_eq!(
        hub.state
            .hub
            .db()
            .read(|c| ua_tools::approvals::get(c, ua_core::DEFAULT_ORG, legacy_null_id))
            .unwrap()
            .status,
        "approved"
    );

    // Grant A parks a sessionful approval -> human approves -> Grant B cannot spend it -> Grant A spends it.
    let s1_args = json!({ "title": "mcp-sessionful-isolated" });
    let s1_park_a = sessionful_call(&bearer_a, &sid_a, 3, "task_add", s1_args.clone()).await;
    assert_eq!(s1_park_a["result"]["isError"], true);
    let s1_id_a = extract_approval_id(&s1_park_a);
    approve(s1_id_a).await;

    let s1_try_b = sessionful_call(&bearer_b, &sid_b, 4, "task_add", s1_args.clone()).await;
    assert_eq!(s1_try_b["result"]["isError"], true, "Grant B must NOT spend Grant A's sessionful /mcp pass");
    let s1_id_b = extract_approval_id(&s1_try_b);
    assert_ne!(s1_id_b, s1_id_a);

    let s1_ok_a = sessionful_call(&bearer_a, &sid_a, 5, "task_add", s1_args.clone()).await;
    assert_ne!(s1_ok_a["result"]["isError"], true, "Grant A must spend its own sessionful /mcp pass");

    // --- Path 2: Stateless `2026-07-28` MCP ---
    let stateless_call = |bearer: &str, id: u64, tool: &str, args: Value, caps: Value| {
        let hub_ref = &hub;
        let auth = format!("Bearer {bearer}");
        let tool_owned = tool.to_string();
        let req = json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {
                "name": tool_owned,
                "arguments": args,
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": caps,
                    "io.modelcontextprotocol/clientInfo": { "name": "mcp-2026-s2", "version": "1.0" }
                }
            }
        });
        async move {
            let resp = hub_ref
                .send(post_json(
                    "/mcp",
                    &req,
                    &[
                        ("authorization", &auth),
                        ("accept", "application/json, text/event-stream"),
                        ("mcp-protocol-version", "2026-07-28"),
                        ("mcp-method", "tools/call"),
                        ("mcp-name", &tool_owned),
                        ("host", "localhost"),
                    ],
                ))
                .await;
            assert_eq!(resp.status(), StatusCode::OK);
            parse_rpc(&text_body(resp).await)
        }
    };

    let s2_args = json!({ "title": "mcp-stateless-isolated" });
    let s2_park_a = stateless_call(&bearer_a, 10, "task_add", s2_args.clone(), json!({})).await;
    assert_eq!(s2_park_a["result"]["isError"], true);
    let s2_id_a = extract_approval_id(&s2_park_a);
    approve(s2_id_a).await;

    let s2_try_b = stateless_call(&bearer_b, 11, "task_add", s2_args.clone(), json!({})).await;
    assert_eq!(s2_try_b["result"]["isError"], true, "Grant B must NOT spend Grant A's stateless /mcp pass");
    assert_ne!(extract_approval_id(&s2_try_b), s2_id_a);

    let s2_ok_a = stateless_call(&bearer_a, 12, "task_add", s2_args.clone(), json!({})).await;
    assert_ne!(s2_ok_a["result"]["isError"], true, "Grant A must spend its own stateless /mcp pass");

    // --- Path 3: MCP `tasks` (`io.modelcontextprotocol/tasks`) on a gated task-eligible tool (`run_cmd`) ---
    let task_caps = json!({ "extensions": { "io.modelcontextprotocol/tasks": {} } });
    let cmd_args = json!({ "command": "echo oauth-task-s2" });
    let t_park_a = stateless_call(&bearer_a, 20, "run_cmd", cmd_args.clone(), task_caps.clone()).await;
    assert_eq!(t_park_a["result"]["isError"], true, "MCP task gate must park approval for Grant A");
    let t_id_a = extract_approval_id(&t_park_a);
    assert!(
        hub.state
            .hub
            .db()
            .read(|c| ua_store::approvals::approval_oauth_grant_fields(c, ua_core::DEFAULT_ORG, t_id_a))
            .unwrap()
            .0
            .is_some(),
        "MCP task approval row must record Grant A digest (not NULL)"
    );
    approve(t_id_a).await;

    let t_try_b = stateless_call(&bearer_b, 21, "run_cmd", cmd_args.clone(), task_caps.clone()).await;
    assert_eq!(t_try_b["result"]["isError"], true, "Grant B must NOT spend Grant A's MCP task pass");
    assert_ne!(extract_approval_id(&t_try_b), t_id_a);

    let t_ok_a = stateless_call(&bearer_a, 22, "run_cmd", cmd_args.clone(), task_caps.clone()).await;
    assert_eq!(t_ok_a["result"]["resultType"], "task");
    let task_id_a = t_ok_a["result"]["taskId"]
        .as_str()
        .expect("Grant A must consume its own pass and spawn an MCP task")
        .to_string();

    // Exercise `tasks/get`, `tasks/update`, and `tasks/cancel` through `/mcp` across both grants:
    // Grant A owns `task_id_a`; Grant B sharing `remote-agent` must be refused on every method.
    let task_rpc = |bearer: &str, id: u64, method: &str, mut params: Value| {
        let hub_ref = &hub;
        let auth = format!("Bearer {bearer}");
        let method_owned = method.to_string();
        let tid_owned = params["taskId"].as_str().unwrap_or("").to_string();
        params.as_object_mut().unwrap().insert(
            "_meta".into(),
            json!({
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": task_caps,
                "io.modelcontextprotocol/clientInfo": { "name": "mcp-2026-s2", "version": "1.0" }
            }),
        );
        let req = json!({ "jsonrpc": "2.0", "id": id, "method": method_owned, "params": params });
        async move {
            let resp = hub_ref
                .send(post_json(
                    "/mcp",
                    &req,
                    &[
                        ("authorization", &auth),
                        ("accept", "application/json, text/event-stream"),
                        ("mcp-protocol-version", "2026-07-28"),
                        ("mcp-method", &method_owned),
                        ("mcp-name", &tid_owned),
                        ("host", "localhost"),
                    ],
                ))
                .await;
            assert_eq!(resp.status(), StatusCode::OK);
            parse_rpc(&text_body(resp).await)
        }
    };

    let get_a = task_rpc(&bearer_a, 23, "tasks/get", json!({ "taskId": task_id_a })).await;
    assert_eq!(get_a["result"]["taskId"], task_id_a, "Grant A must read its own MCP task");
    let get_b = task_rpc(&bearer_b, 24, "tasks/get", json!({ "taskId": task_id_a })).await;
    assert!(get_b.get("error").is_some(), "Grant B must be refused tasks/get on Grant A's task");

    let upd_b =
        task_rpc(&bearer_b, 25, "tasks/update", json!({ "taskId": task_id_a, "inputResponses": {} })).await;
    assert!(upd_b.get("error").is_some(), "Grant B must be refused tasks/update on Grant A's task");

    let can_b = task_rpc(&bearer_b, 26, "tasks/cancel", json!({ "taskId": task_id_a })).await;
    assert!(can_b.get("error").is_some(), "Grant B must be refused tasks/cancel on Grant A's task");

    // Grant A calling tasks/cancel on its own task reaches its own row (never "not found" as foreign).
    let can_a = task_rpc(&bearer_a, 27, "tasks/cancel", json!({ "taskId": task_id_a })).await;
    if let Some(err) = can_a.get("error") {
        let msg = err["message"].as_str().unwrap_or("");
        assert!(!msg.contains("unknown task"), "Grant A should reach its own task on cancel");
    }

    // Verify ledger rows written across `/mcp` carry both DCR (`client_a`) and CIMD (`cimd_id`)
    // ids + grant ids ONLY (never client_name or bearer tokens) and export in clear.
    let events: Vec<(String, Value)> = hub
        .state
        .hub
        .db()
        .read(|c| {
            let mut stmt = c.prepare(
                "SELECT channel, payload FROM event_log \
                 WHERE channel IN ('agent.approval.requested', 'agent.approval.consumed') ORDER BY seq ASC",
            )?;
            Ok(stmt
                .query_map([], |r| {
                    let ch: String = r.get(0)?;
                    let p: String = r.get(1)?;
                    Ok((ch, serde_json::from_str::<Value>(&p).unwrap()))
                })?
                .collect::<Result<Vec<_>, _>>()?)
        })
        .unwrap();
    let mut saw_dcr_req = 0usize;
    let mut saw_dcr_cons = 0usize;
    let mut saw_cimd_req = 0usize;
    for (ch, p) in &events {
        assert_eq!(
            ua_store::evidence_bundle::export_schema::schema_stub_class(
                ch,
                p,
                ua_store::evidence::CheckpointClass::Hub,
            ),
            None,
            "MCP OAuth approval event must export in clear"
        );
        let serialized = p.to_string();
        assert!(!serialized.contains(&bearer_a), "ledger payload must never contain bearer token");
        assert!(!serialized.contains(&bearer_b), "ledger payload must never contain bearer token");
        let gid = p.get("oauth_grant_id").and_then(Value::as_str);
        let cid = p.get("oauth_client_id").and_then(Value::as_str);
        assert_ne!(cid, Some("mcp-s2"));
        assert_ne!(cid, Some("mcp-2026-s2"));
        if ch == "agent.approval.requested" && cid == Some(client_a.as_str()) && gid.is_some() {
            saw_dcr_req += 1;
        }
        if ch == "agent.approval.consumed" && cid == Some(client_a.as_str()) && gid.is_some() {
            saw_dcr_cons += 1;
        }
        if ch == "agent.approval.requested" && cid == Some(cimd_id) && gid.is_some() {
            saw_cimd_req += 1;
        }
    }
    assert!(saw_dcr_req >= 4, "expected DCR requested rows across /mcp paths");
    assert!(saw_dcr_cons >= 3, "expected DCR consumed rows across /mcp paths");
    assert!(saw_cimd_req >= 3, "expected CIMD requested rows across /mcp paths");
}
