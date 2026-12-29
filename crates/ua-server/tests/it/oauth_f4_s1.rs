//! End-to-end tests for OAuth per-grant `CallerOwner` v2 isolation (task #3425,
//! Slice 1).
//!
//! Proves that two distinct OAuth grants bound to the same `oauth_identities`
//! agent label (`remote-agent`) cannot share or cross-access:
//! 1. stateful Streamable HTTP MCP sessions (`Mcp-Session-Id`),
//! 2. stateless `2026-07-28` context handles (`X-UA-Context-Handle`),
//! 3. MCP `2026-07-28` tasks (`tasks/get`, `tasks/cancel`, `tasks/update`), and
//! 4. `session`-scoped reusable approval passes (`mcp:` and `hdl:` anchors).
//!
//! Also proves fail-closed refusal when an OAuth grant row has a blank
//! `family_id` or `client_id`, and that non-OAuth `hub_bearer` callers keep
//! working unchanged.

#![cfg(feature = "mcp-server")]

use crate::common;

use axum::http::{StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{BASE, TestHub, form, get, json_body, location, post_json, query_param, text_body};
use rusqlite::params;
use secrecy::SecretString;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ua_core::identity::Transport;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile};
use ua_server::auth::resolve_bearer_blocking;
use ua_server::mcp_sessions::CallerOwner;
use ua_tools::builtin_registry;
use ua_tools::connect_probe::parse_tool_call_result;

const REDIRECT_A: &str = "https://client-a.example.com/callback";
const REDIRECT_B: &str = "https://client-b.example.com/callback";
const VERIFIER_A: &str = "oauth-f4-slice1-verifier-client-a-0123456789abcdef";
const VERIFIER_B: &str = "oauth-f4-slice1-verifier-client-b-0123456789abcdef";
const BEARER_TOKEN: &str = "oauth-f4-hub-bearer-token-not-real-0123456789";

fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn hidden(page: &str, name: &str) -> String {
    let marker = format!("name=\"{name}\" value=\"");
    let start = page.find(&marker).unwrap_or_else(|| panic!("no {name} field")) + marker.len();
    page[start..].split('"').next().unwrap().to_string()
}

fn parse_mcp_body(body: &str) -> Value {
    let trimmed = body.trim();
    if trimmed.starts_with('{') {
        return serde_json::from_str(trimmed).unwrap_or_else(|e| panic!("invalid JSON body ({e}): {body}"));
    }
    for line in trimmed.lines() {
        if let Some(data) = line.strip_prefix("data:").map(str::trim)
            && data.starts_with('{')
        {
            return serde_json::from_str(data).unwrap_or_else(|e| panic!("invalid SSE JSON ({e}): {body}"));
        }
    }
    panic!("no JSON-RPC payload found in /mcp response: {body:?}");
}

async fn mint_oauth_access_token(
    hub: &TestHub,
    cookie: &str,
    client_name: &str,
    redirect: &str,
    verifier: &str,
) -> (String, String) {
    let reg = hub
        .send(post_json(
            "/oauth/register",
            &json!({ "client_name": client_name, "redirect_uris": [redirect] }),
            &[],
        ))
        .await;
    assert_eq!(reg.status(), StatusCode::CREATED);
    let reg_v = json_body(reg).await;
    let client_id = reg_v["client_id"].as_str().unwrap().to_string();

    let q = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("response_type", "code"),
            ("client_id", client_id.as_str()),
            ("redirect_uri", redirect),
            ("scope", "mcp"),
            ("state", "st-1"),
            ("code_challenge", &challenge(verifier)),
            ("code_challenge_method", "S256"),
        ])
        .finish();
    let page = hub.send(get(&format!("/oauth/authorize?{q}"), Some(cookie), None)).await;
    assert_eq!(page.status(), StatusCode::OK);
    let html = text_body(page).await;
    let (rid, csrf) = (hidden(&html, "request_id"), hidden(&html, "csrf"));

    let decision = hub
        .send(form(
            "/oauth/authorize",
            &[
                ("request_id", rid.as_str()),
                ("csrf", csrf.as_str()),
                ("decision", "approve"),
                ("identity", "remote-agent"),
            ],
            Some(cookie),
        ))
        .await;
    assert!(decision.status().is_redirection(), "status={}", decision.status());
    let to = location(&decision);
    let code = query_param(&to, "code").expect("authorization code");

    let tok_resp = hub
        .send(form(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("client_id", client_id.as_str()),
                ("code", code.as_str()),
                ("redirect_uri", redirect),
                ("code_verifier", verifier),
            ],
            None,
        ))
        .await;
    assert_eq!(tok_resp.status(), StatusCode::OK);
    let tok_v = json_body(tok_resp).await;
    let access = tok_v["access_token"].as_str().unwrap().to_string();
    (client_id, access)
}

async fn mcp_open_session(hub: &TestHub, token: &str) -> String {
    let auth = format!("Bearer {token}");
    let init = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "oauth-f4-client", "version": "1.0" }
        }
    });
    let resp = hub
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
    assert_eq!(resp.status(), StatusCode::OK, "initialize failed");
    let sid =
        resp.headers().get("mcp-session-id").expect("Mcp-Session-Id header").to_str().unwrap().to_string();

    let initialized = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
    let ack = hub
        .send(post_json(
            "/mcp",
            &initialized,
            &[
                ("authorization", &auth),
                ("accept", "application/json, text/event-stream"),
                ("host", "localhost"),
                ("mcp-session-id", &sid),
            ],
        ))
        .await;
    assert!(ack.status().is_success(), "initialized notification failed: {}", ack.status());
    sid
}

async fn mcp_session_tool_call(
    hub: &TestHub,
    token: &str,
    sid: &str,
    id: u64,
    tool: &str,
    arguments: Value,
) -> (StatusCode, String) {
    let auth = format!("Bearer {token}");
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": { "name": tool, "arguments": arguments }
    });
    let resp = hub
        .send(post_json(
            "/mcp",
            &req,
            &[
                ("authorization", &auth),
                ("accept", "application/json, text/event-stream"),
                ("host", "localhost"),
                ("mcp-session-id", sid),
            ],
        ))
        .await;
    let status = resp.status();
    let body = text_body(resp).await;
    (status, body)
}

async fn mcp_2026_rpc(
    hub: &TestHub,
    token: &str,
    body: &Value,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, Option<String>, Value) {
    let mut body = body.clone();
    if let Some(params) = body.get_mut("params").and_then(Value::as_object_mut) {
        params.entry("_meta").or_insert_with(|| {
            json!({
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {
                    "extensions": { "io.modelcontextprotocol/tasks": {} }
                }
            })
        });
    }
    let method = body["method"].as_str().unwrap_or("tools/call");
    let mcp_name =
        body.get("params").and_then(|p| p.get("name").or_else(|| p.get("taskId"))).and_then(Value::as_str);
    let auth = format!("Bearer {token}");
    let mut hdrs = vec![
        ("authorization", auth.as_str()),
        ("accept", "application/json, text/event-stream"),
        ("host", "localhost"),
        ("mcp-protocol-version", "2026-07-28"),
        ("mcp-method", method),
    ];
    if let Some(name) = mcp_name {
        hdrs.push(("mcp-name", name));
    }
    hdrs.extend_from_slice(extra_headers);
    let resp = hub.send(post_json("/mcp", &body, &hdrs)).await;
    let status = resp.status();
    let handle = resp.headers().get("x-ua-context-handle").and_then(|v| v.to_str().ok()).map(str::to_string);
    let raw = text_body(resp).await;
    (status, handle, parse_mcp_body(&raw))
}

fn f4_config(home: &std::path::Path, approval_tools: Vec<String>) -> Config {
    let mut cfg = Config::for_home(home.to_path_buf());
    cfg.public_url = Some(BASE.into());
    cfg.enforce_auth = true;
    cfg.oauth_enabled = true;
    cfg.human_identities = vec!["operator".into()];
    cfg.oauth_identities = vec!["remote-agent".into()];
    cfg.profiles.insert("remote-agent".into(), "developer".into());
    cfg.profiles.insert("local-builder".into(), "developer".into());
    cfg.agent_tokens = Some(SecretString::from(format!("local-builder:{BEARER_TOKEN}")));
    cfg.approval_tools = approval_tools;
    cfg.approval_reusable_passes_enabled = true;
    cfg.mcp_session_idle_timeout_s = 1800;
    cfg.mcp_session_resume_ttl_s = 86_400;
    cfg.mcp_protocol_2026_enabled = true;
    cfg.mcp_stateless_handles_enabled = true;
    cfg.mcp_tasks_extension_enabled = true;
    cfg.apply_oauth_profiles();
    cfg
}

#[tokio::test]
async fn resolve_bearer_populates_oauth_grant_and_fails_closed_on_blank_family_or_client() {
    let dir = tempfile::tempdir().unwrap();
    let hub = TestHub::new(f4_config(dir.path(), Vec::new()));
    let cookie = hub.sign_in("operator").await;

    let (client_id, access) =
        mint_oauth_access_token(&hub, &cookie, "Client A", REDIRECT_A, VERIFIER_A).await;

    let resolved = resolve_bearer_blocking(&hub.state, &access, "/mcp").expect("valid oauth bearer");
    assert_eq!(resolved.label, "remote-agent");
    assert_eq!(resolved.oauth_client_id.as_deref(), Some(client_id.as_str()));
    let family_id = resolved.oauth_grant_id.as_deref().expect("oauth_grant_id populated");
    assert!(!family_id.trim().is_empty());

    // Malformed OAuth grant rows with blank family_id or blank client_id must fail closed
    // at bearer resolution (401 on /mcp) and never stamp last_used_at.
    let now = "2026-12-28T12:00:00+00:00";
    let exp = "2027-12-28T12:00:00+00:00";
    let blank_fid_tok = "uao_blank_family_id_token_0123456789abcdef";
    let blank_cid_tok = "uao_blank_client_id_token_0123456789abcdef";
    let blank_fid_hash = ua_tools::families::tokens::digest(blank_fid_tok);
    let blank_cid_hash = ua_tools::families::tokens::digest(blank_cid_tok);
    let resource = format!("{BASE}/mcp");

    hub.state
        .hub
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO oauth_grants (family_id, client_id, subject, resource, scope, grant_type, approved_by, created_at, org_id) \
                 VALUES ('   ', ?1, 'remote-agent', ?2, 'mcp', 'authorization_code', 'operator', ?3, ?4)",
                params![client_id, resource, now, DEFAULT_ORG],
            )?;
            tx.execute(
                "INSERT INTO oauth_tokens (token_hash, family_id, kind, client_id, subject, resource, scope, status, issued_at, expires_at) \
                 VALUES (?1, '   ', 'access', ?2, 'remote-agent', ?3, 'mcp', 'active', ?4, ?5)",
                params![blank_fid_hash, client_id, resource, now, exp],
            )?;

            tx.execute(
                "INSERT INTO oauth_grants (family_id, client_id, subject, resource, scope, grant_type, approved_by, created_at, org_id) \
                 VALUES ('fam-blank-client', '', 'remote-agent', ?1, 'mcp', 'authorization_code', 'operator', ?2, ?3)",
                params![resource, now, DEFAULT_ORG],
            )?;
            tx.execute(
                "INSERT INTO oauth_tokens (token_hash, family_id, kind, client_id, subject, resource, scope, status, issued_at, expires_at) \
                 VALUES (?1, 'fam-blank-client', 'access', '', 'remote-agent', ?2, 'mcp', 'active', ?3, ?4)",
                params![blank_cid_hash, resource, now, exp],
            )?;
            Ok(())
        })
        .unwrap();

    assert!(resolve_bearer_blocking(&hub.state, blank_fid_tok, "/mcp").is_none());
    assert!(resolve_bearer_blocking(&hub.state, blank_cid_tok, "/mcp").is_none());

    for bad_tok in [blank_fid_tok, blank_cid_tok] {
        let resp = hub
            .send(post_json(
                "/mcp",
                &json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }),
                &[
                    ("authorization", &format!("Bearer {bad_tok}")),
                    ("accept", "application/json, text/event-stream"),
                    ("host", "localhost"),
                    ("mcp-protocol-version", "2026-07-28"),
                ],
            ))
            .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(resp.headers().contains_key(header::WWW_AUTHENTICATE));
    }

    let untouched: i64 = hub
        .state
        .hub
        .db()
        .read(|c| {
            c.query_row(
                "SELECT COUNT(*) FROM oauth_grants WHERE family_id IN ('   ', 'fam-blank-client') AND last_used_at IS NULL",
                [],
                |r| r.get(0),
            )
            .map_err(Into::into)
        })
        .unwrap();
    assert_eq!(untouched, 2, "refused grants must never stamp last_used_at");
}

#[tokio::test]
async fn two_oauth_grants_on_same_identity_are_isolated_across_sessions_handles_tasks_and_session_passes() {
    let dir = tempfile::tempdir().unwrap();
    let hub = TestHub::new(f4_config(dir.path(), vec!["task_add".into()]));
    let remote_agent_id = ua_store::principals::mint_agent_id().as_str().to_string();
    let seed_now = ua_core::time::now();
    hub.state
        .hub
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO agents (org_id, label, agent_id, created_at, updated_at) \
                 VALUES (?1, 'remote-agent', ?2, ?3, ?3)",
                params![DEFAULT_ORG, remote_agent_id, seed_now],
            )?;
            tx.execute(
                "UPDATE orgs SET approval_reusable_pass_tools = '[\"task_add\"]' WHERE id = ?1",
                params![DEFAULT_ORG],
            )?;
            Ok(())
        })
        .unwrap();
    let cookie = hub.sign_in("operator").await;

    let (client_a, access_a) =
        mint_oauth_access_token(&hub, &cookie, "Client A", REDIRECT_A, VERIFIER_A).await;
    let (client_b, access_b) =
        mint_oauth_access_token(&hub, &cookie, "Client B", REDIRECT_B, VERIFIER_B).await;
    assert_ne!(client_a, client_b);

    let id_a = resolve_bearer_blocking(&hub.state, &access_a, "/mcp").unwrap();
    let id_b = resolve_bearer_blocking(&hub.state, &access_b, "/mcp").unwrap();
    assert_eq!(id_a.label, "remote-agent");
    assert_eq!(id_b.label, "remote-agent");
    assert_ne!(id_a.oauth_grant_id, id_b.oauth_grant_id);
    assert_ne!(
        CallerOwner::from_identity(&id_a).unwrap().owner_key,
        CallerOwner::from_identity(&id_b).unwrap().owner_key,
        "distinct OAuth grants on the same agent label must derive distinct CallerOwner keys"
    );

    // -----------------------------------------------------------------------
    // 1. Stateful Streamable HTTP MCP session isolation (`Mcp-Session-Id`)
    // -----------------------------------------------------------------------
    let sid_a = mcp_open_session(&hub, &access_a).await;
    let (st, body) = mcp_session_tool_call(&hub, &access_a, &sid_a, 10, "task_list", json!({})).await;
    assert_eq!(st, StatusCode::OK, "Client A own session call failed: {body}");

    // Client B presenting Client A's session id gets opaque 404 Session not found.
    let (st, _) = mcp_session_tool_call(&hub, &access_b, &sid_a, 11, "task_list", json!({})).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "Client B must not hijack Client A's MCP session");

    // Client B opens its own session and succeeds.
    let sid_b = mcp_open_session(&hub, &access_b).await;
    assert_ne!(sid_a, sid_b);
    let (st, body) = mcp_session_tool_call(&hub, &access_b, &sid_b, 12, "task_list", json!({})).await;
    assert_eq!(st, StatusCode::OK, "Client B own session call failed: {body}");

    // -----------------------------------------------------------------------
    // 2. Stateless 2026-07-28 context handle isolation (`X-UA-Context-Handle`)
    // -----------------------------------------------------------------------
    let task_list_req = json!({
        "jsonrpc": "2.0",
        "id": 20,
        "method": "tools/call",
        "params": { "name": "task_list", "arguments": {} }
    });
    let (st, hdl_a_opt, rpc) =
        mcp_2026_rpc(&hub, &access_a, &task_list_req, &[("x-ua-context-handle", "new")]).await;
    assert_eq!(st, StatusCode::OK, "Client A handle mint failed: {rpc}");
    let hdl_a = hdl_a_opt.expect("Client A context handle");

    // Client B presenting Client A's handle is refused with 400 / -32602.
    let (st, hdl_b_hijack, rpc) =
        mcp_2026_rpc(&hub, &access_b, &task_list_req, &[("x-ua-context-handle", hdl_a.as_str())]).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "Client B must not use Client A's handle: {rpc}");
    assert!(hdl_b_hijack.is_none());
    assert_eq!(rpc["error"]["code"], -32602);

    // Client B mints its own distinct handle and succeeds.
    let (st, hdl_b_opt, rpc) =
        mcp_2026_rpc(&hub, &access_b, &task_list_req, &[("x-ua-context-handle", "new")]).await;
    assert_eq!(st, StatusCode::OK, "Client B handle mint failed: {rpc}");
    let hdl_b = hdl_b_opt.expect("Client B context handle");
    assert_ne!(hdl_a, hdl_b);

    // -----------------------------------------------------------------------
    // 3. MCP 2026-07-28 tasks isolation (`tasks/get`, `tasks/cancel`, `tasks/update`)
    // -----------------------------------------------------------------------
    // Seed an active task owned by Client A's CallerOwner in SQLite, then drive real HTTP
    // `tasks/get`, `tasks/cancel`, and `tasks/update` as both Client B and Client A.
    let owner_a = CallerOwner::from_identity(&id_a).unwrap();
    let now = ua_core::time::now();
    let exp = ua_store::mcp_tasks::add_ms_to_ts(&now, 300_000);
    let task_id_a = "oauth-f4-client-a-task";
    hub.state
        .hub
        .db()
        .write(|tx| {
            ua_store::mcp_tasks::insert_checked(
                tx,
                &ua_store::mcp_tasks::NewMcpTask {
                    task_id: task_id_a,
                    org_id: DEFAULT_ORG,
                    owner_key: &owner_a.owner_key,
                    principal_digest: owner_a.principal_digest.as_deref(),
                    tool_name: "run_cmd",
                    backing_kind: ua_store::mcp_tasks::McpTaskBackingKind::InProcess,
                    backing_id: None,
                    status_message: Some("running for client A"),
                    now: &now,
                    ttl_ms: 300_000,
                    expires_at: &exp,
                },
                ua_store::mcp_tasks::TaskCapacityLimits::default(),
            )?;
            Ok(())
        })
        .unwrap();

    // Client B cannot get, update, or cancel Client A's task (opaque -32602 not_found).
    let get_task_req = json!({
        "jsonrpc": "2.0",
        "id": 31,
        "method": "tasks/get",
        "params": { "taskId": task_id_a }
    });
    let (st, _, rpc) = mcp_2026_rpc(&hub, &access_b, &get_task_req, &[]).await;
    assert_eq!(st, StatusCode::OK, "JSON-RPC error envelope expected: {rpc}");
    assert_eq!(rpc["error"]["code"], -32602, "Client B tasks/get must fail closed: {rpc}");
    assert_eq!(rpc["error"]["data"]["error"], "not_found", "{rpc}");

    let cancel_task_req = json!({
        "jsonrpc": "2.0",
        "id": 32,
        "method": "tasks/cancel",
        "params": { "taskId": task_id_a }
    });
    let (st, _, rpc) = mcp_2026_rpc(&hub, &access_b, &cancel_task_req, &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rpc["error"]["code"], -32602, "Client B tasks/cancel must fail closed: {rpc}");
    assert_eq!(rpc["error"]["data"]["error"], "not_found", "{rpc}");

    let update_task_req = json!({
        "jsonrpc": "2.0",
        "id": 33,
        "method": "tasks/update",
        "params": { "taskId": task_id_a, "inputResponses": {} }
    });
    let (st, _, rpc) = mcp_2026_rpc(&hub, &access_b, &update_task_req, &[]).await;
    assert_eq!(st, StatusCode::OK, "Client B tasks/update envelope: {rpc}");
    assert_eq!(rpc["error"]["code"], -32602, "Client B tasks/update must fail closed: {rpc}");
    assert_eq!(rpc["error"]["data"]["error"], "not_found", "{rpc}");

    // Client A can read its own task!
    let (st, _, rpc) = mcp_2026_rpc(&hub, &access_a, &get_task_req, &[]).await;
    assert_eq!(st, StatusCode::OK, "Client A tasks/get failed: {rpc}");
    assert_eq!(rpc["result"]["taskId"], task_id_a, "Client A must see its own task: {rpc}");

    // -----------------------------------------------------------------------
    // 4. Reusable `session`-scoped approval pass isolation across grants
    //    (both `hdl:` handle anchor and `mcp:` session anchor)
    // -----------------------------------------------------------------------
    let human = Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };

    // 4a. Stateless `hdl:` session pass: Client A requests & gets approved.
    let add_a1 = json!({
        "jsonrpc": "2.0",
        "id": 40,
        "method": "tools/call",
        "params": { "name": "task_add", "arguments": { "title": "Grant A hdl task 1" } }
    });
    let (st, _, rpc) =
        mcp_2026_rpc(&hub, &access_a, &add_a1, &[("x-ua-context-handle", hdl_a.as_str())]).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rpc["result"]["isError"], true, "{rpc}");
    let err_a = &rpc["result"]["structuredContent"];
    assert_eq!(err_a["error"], "approval_required", "{err_a}");
    let approval_hdl_id = err_a["approval_id"].as_i64().unwrap();

    let resolved = builtin_registry()
        .call(
            &hub.state.hub,
            &human,
            "approval_resolve",
            json!({
                "id": approval_hdl_id,
                "decision": "approve",
                "pass_scope": "session",
                "pass_max_uses": 5,
            }),
        )
        .await
        .unwrap();
    assert_eq!(resolved["reusable_pass"]["scope_kind"], "session");

    // Client A spends its own `hdl:` session pass on a new title.
    let add_a2 = json!({
        "jsonrpc": "2.0",
        "id": 41,
        "method": "tools/call",
        "params": { "name": "task_add", "arguments": { "title": "Grant A hdl task 2" } }
    });
    let (st, _, rpc) =
        mcp_2026_rpc(&hub, &access_a, &add_a2, &[("x-ua-context-handle", hdl_a.as_str())]).await;
    assert_eq!(st, StatusCode::OK);
    let added = parse_tool_call_result(&rpc, "task_add").expect("Client A must spend its own hdl pass");
    assert!(added["id"].as_i64().is_some());

    // Client B cannot spend Client A's `hdl:` pass using its own handle `hdl_b`.
    let add_b_hdl = json!({
        "jsonrpc": "2.0",
        "id": 42,
        "method": "tools/call",
        "params": { "name": "task_add", "arguments": { "title": "Grant B must not use A hdl pass" } }
    });
    let (st, _, rpc) =
        mcp_2026_rpc(&hub, &access_b, &add_b_hdl, &[("x-ua-context-handle", hdl_b.as_str())]).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        rpc["result"]["isError"], true,
        "Client B on hdl_b must NOT spend Client A's session pass: {rpc}"
    );
    assert_eq!(rpc["result"]["structuredContent"]["error"], "approval_required", "{rpc}");

    // 4b. Stateful `mcp:` session pass: Client A requests on `sid_a` & gets approved.
    let (st, body) = mcp_session_tool_call(
        &hub,
        &access_a,
        &sid_a,
        50,
        "task_add",
        json!({ "title": "Grant A mcp session task 1" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rpc_a_mcp = parse_mcp_body(&body);
    assert_eq!(rpc_a_mcp["result"]["isError"], true, "{rpc_a_mcp}");
    let err_a_mcp = &rpc_a_mcp["result"]["structuredContent"];
    assert_eq!(err_a_mcp["error"], "approval_required", "{err_a_mcp}");
    let approval_mcp_id = err_a_mcp["approval_id"].as_i64().unwrap();

    builtin_registry()
        .call(
            &hub.state.hub,
            &human,
            "approval_resolve",
            json!({
                "id": approval_mcp_id,
                "decision": "approve",
                "pass_scope": "session",
                "pass_max_uses": 5,
            }),
        )
        .await
        .unwrap();

    // Client A spends its `mcp:` session pass on `sid_a`.
    let (st, body) = mcp_session_tool_call(
        &hub,
        &access_a,
        &sid_a,
        51,
        "task_add",
        json!({ "title": "Grant A mcp session task 2" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let added = parse_tool_call_result(&parse_mcp_body(&body), "task_add")
        .expect("Client A must spend its own mcp session pass");
    assert!(added["id"].as_i64().is_some());

    // Client B on `sid_b` cannot spend Client A's `mcp:` session pass.
    let (st, body) = mcp_session_tool_call(
        &hub,
        &access_b,
        &sid_b,
        52,
        "task_add",
        json!({ "title": "Grant B must not use A mcp session pass" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rpc_b_mcp = parse_mcp_body(&body);
    assert_eq!(
        rpc_b_mcp["result"]["isError"], true,
        "Client B on sid_b must NOT spend Client A's mcp session pass: {rpc_b_mcp}"
    );
    assert_eq!(rpc_b_mcp["result"]["structuredContent"]["error"], "approval_required", "{rpc_b_mcp}");

    // Client B replaying `sid_a` is blocked at the MCP session guard (404).
    let (st, _) = mcp_session_tool_call(
        &hub,
        &access_b,
        &sid_a,
        53,
        "task_add",
        json!({ "title": "Grant B replaying sid_a" }),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn non_oauth_hub_bearer_sessions_and_handles_work_unchanged_under_owner_v2() {
    let dir = tempfile::tempdir().unwrap();
    let hub = TestHub::new(f4_config(dir.path(), Vec::new()));
    let id = resolve_bearer_blocking(&hub.state, BEARER_TOKEN, "/mcp").expect("hub_bearer resolves");
    assert!(id.hub_bearer);
    assert!(id.oauth_grant_id.is_none());
    assert!(id.oauth_client_id.is_none());
    assert!(CallerOwner::from_identity(&id).is_ok());

    let sid = mcp_open_session(&hub, BEARER_TOKEN).await;
    let (st, body) = mcp_session_tool_call(&hub, BEARER_TOKEN, &sid, 1, "task_list", json!({})).await;
    assert_eq!(st, StatusCode::OK, "hub_bearer session failed: {body}");

    let req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "task_list", "arguments": {} }
    });
    let (st, hdl_opt, rpc) = mcp_2026_rpc(&hub, BEARER_TOKEN, &req, &[("x-ua-context-handle", "new")]).await;
    assert_eq!(st, StatusCode::OK, "hub_bearer handle mint failed: {rpc}");
    let hdl = hdl_opt.expect("hub_bearer handle minted");
    let (st, echoed, _) =
        mcp_2026_rpc(&hub, BEARER_TOKEN, &req, &[("x-ua-context-handle", hdl.as_str())]).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(echoed.as_deref(), Some(hdl.as_str()));
}
