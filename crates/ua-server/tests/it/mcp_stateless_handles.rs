//! End-to-end tests for MCP `2026-07-28` sessionless context handles
//! (`McpHandleRegistry` + `hdl:` approval anchor, Slice S2, task #3368).

#![cfg(feature = "mcp-server")]

use crate::common;

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{TestHub, post_json, text_body};
use rusqlite::params;
use secrecy::SecretString;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use ua_core::identity::Transport;
use ua_core::time::Clock;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile};
use ua_server::{AppState, router};
use ua_tools::connect_probe::parse_tool_call_result;
use ua_tools::{Hub, builtin_registry};

const BUILDER1_TOKEN: &str = "mcp-hdl-builder1-token-not-real-0123456789";
const BUILDER2_TOKEN: &str = "mcp-hdl-builder2-token-not-real-0123456789";
const ORG_B_TOKEN: &str = "mcp-hdl-orgb-token-not-real-0123456789abcd";
const HUMAN_TOKEN: &str = "mcp-hdl-human-token-not-real-0123456789abc";
const ORG_B: &str = "org-b";

fn handle_config(home: &std::path::Path, handles_enabled: bool) -> Config {
    let mut cfg = Config::for_home(home.to_path_buf());
    cfg.oauth_enabled = false;
    cfg.enforce_auth = true;
    cfg.mcp_session_idle_timeout_s = 1800;
    cfg.mcp_session_resume_ttl_s = 86_400;
    cfg.mcp_protocol_2026_enabled = true;
    cfg.mcp_stateless_handles_enabled = handles_enabled;
    cfg.human_identities = vec!["operator".into()];
    cfg.profiles.insert("builder-1".into(), "coordinator".into());
    cfg.agent_tokens = Some(SecretString::from(format!(
        "builder-1:{BUILDER1_TOKEN},builder-2:{BUILDER2_TOKEN},operator:{HUMAN_TOKEN}"
    )));
    cfg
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

fn discover_2026_body(id: u64) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "server/discover",
        "params": {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": { "name": "hdl-test", "version": "0.1" }
            }
        }
    })
}

fn rpc_2026_body(id: u64, method: &str, mut params: Value) -> Value {
    if let Some(obj) = params.as_object_mut() {
        obj.insert(
            "_meta".into(),
            json!({
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": { "name": "hdl-test", "version": "0.1" }
            }),
        );
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    })
}

async fn send_router(app: &Router, req: Request<Body>) -> axum::http::Response<Body> {
    app.clone().oneshot(req).await.unwrap()
}

async fn mcp_2026_call(
    app: &Router,
    token: Option<&str>,
    id: u64,
    tool: &str,
    arguments: Value,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, Option<String>, Value) {
    let body = rpc_2026_body(id, "tools/call", json!({ "name": tool, "arguments": arguments }));
    let auth_val = token.map(|t| format!("Bearer {t}"));
    let mut headers: Vec<(&str, &str)> = vec![
        ("accept", "application/json, text/event-stream"),
        ("mcp-protocol-version", "2026-07-28"),
        ("mcp-method", "tools/call"),
        ("mcp-name", tool),
        ("host", "localhost"),
    ];
    if let Some(ref a) = auth_val {
        headers.push(("authorization", a.as_str()));
    }
    headers.extend_from_slice(extra_headers);
    let resp = send_router(app, post_json("/mcp", &body, &headers)).await;
    let status = resp.status();
    let handle_hdr =
        resp.headers().get("x-ua-context-handle").and_then(|v| v.to_str().ok()).map(str::to_string);
    let rpc = parse_mcp_body(&text_body(resp).await);
    (status, handle_hdr, rpc)
}

fn handle_row_count(hub: &Hub) -> i64 {
    hub.db().read(ua_store::mcp_handles::count_rows).unwrap()
}

fn open_app(cfg: Config) -> (Hub, Router) {
    let hub = Hub::open(cfg).unwrap();
    let state = AppState::new(hub.clone(), Arc::new(builtin_registry()));
    let app = router(state, CancellationToken::new());
    (hub, app)
}

#[tokio::test]
async fn flag_off_default_writes_zero_rows_and_fails_closed_on_handle_header() {
    assert!(!Config::default().mcp_stateless_handles_enabled);
    let dir = tempfile::tempdir().unwrap();
    let (hub, app) = open_app(handle_config(dir.path(), false));

    // 1. Stateless 2026-07-28 profile_status works with session_scoped=false and 0 handle rows.
    let (status, hdr, rpc) =
        mcp_2026_call(&app, Some(BUILDER1_TOKEN), 1, "profile_status", json!({}), &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(hdr.is_none());
    let ps = parse_tool_call_result(&rpc, "profile_status").unwrap();
    assert_eq!(ps["session_scoped"], false);
    assert_eq!(handle_row_count(&hub), 0);

    // 2. profile_activate without handle fails cleanly and writes 0 handle rows.
    let (status, hdr, rpc) = mcp_2026_call(
        &app,
        Some(BUILDER1_TOKEN),
        2,
        "profile_activate",
        json!({ "profile": "research" }),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(hdr.is_none());
    assert_eq!(rpc["result"]["isError"], true);
    assert_eq!(handle_row_count(&hub), 0);

    // 3. X-UA-Context-Handle: new and fake handles fail closed with 400 / -32602.
    for val in ["new", "uah_AAAAAAAAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"] {
        let (status, hdr, rpc) = mcp_2026_call(
            &app,
            Some(BUILDER1_TOKEN),
            3,
            "profile_status",
            json!({}),
            &[("x-ua-context-handle", val)],
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "flag-off must reject {val}");
        assert!(hdr.is_none());
        assert_eq!(rpc["error"]["code"], -32602);
        assert_eq!(handle_row_count(&hub), 0);
    }

    // 4. Legacy 2025-06-18 sessionful flow is unaffected.
    let auth = format!("Bearer {BUILDER1_TOKEN}");
    let init = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "legacy-ok", "version": "0.1" }
        }
    });
    let resp = send_router(
        &app,
        post_json(
            "/mcp",
            &init,
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("host", "localhost"),
            ],
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get("mcp-session-id").is_some());
    assert_eq!(handle_row_count(&hub), 0);
}

#[tokio::test]
async fn server_discover_and_non_opt_in_calls_never_auto_mint_handles() {
    let dir = tempfile::tempdir().unwrap();
    let (hub, app) = open_app(handle_config(dir.path(), true));
    let auth = format!("Bearer {BUILDER1_TOKEN}");

    // 1. server/discover without X-UA-Context-Handle writes 0 rows.
    let resp = send_router(
        &app,
        post_json(
            "/mcp",
            &discover_2026_body(10),
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("mcp-protocol-version", "2026-07-28"),
                ("mcp-method", "server/discover"),
                ("host", "localhost"),
            ],
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get("x-ua-context-handle").is_none());
    assert_eq!(handle_row_count(&hub), 0);

    // 2. tools/list without opt-in writes 0 rows.
    let resp = send_router(
        &app,
        post_json(
            "/mcp",
            &rpc_2026_body(11, "tools/list", json!({})),
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("mcp-protocol-version", "2026-07-28"),
                ("mcp-method", "tools/list"),
                ("host", "localhost"),
            ],
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get("x-ua-context-handle").is_none());
    assert_eq!(handle_row_count(&hub), 0);

    // 3. Regular tools/call (profile_status) without opt-in writes 0 rows.
    let (status, hdr, rpc) =
        mcp_2026_call(&app, Some(BUILDER1_TOKEN), 12, "profile_status", json!({}), &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(hdr.is_none());
    assert_eq!(parse_tool_call_result(&rpc, "profile_status").unwrap()["session_scoped"], false);
    assert_eq!(handle_row_count(&hub), 0);
}

#[tokio::test]
async fn opt_in_issuance_reuse_restart_conflict_and_profile_persistence() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = handle_config(dir.path(), true);
    let (hub, app) = open_app(cfg.clone());

    // 1. Explicit opt-in via X-UA-Context-Handle: new mints exactly 1 handle.
    let (status, hdr1, rpc) = mcp_2026_call(
        &app,
        Some(BUILDER1_TOKEN),
        20,
        "profile_status",
        json!({}),
        &[("x-ua-context-handle", "new")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let handle = hdr1.expect("X-UA-Context-Handle must be returned on new");
    assert!(handle.starts_with("uah_"), "unexpected wire format: {handle}");
    assert_eq!(parse_tool_call_result(&rpc, "profile_status").unwrap()["session_scoped"], true);
    assert_eq!(handle_row_count(&hub), 1);

    // 2. Repeating X-UA-Context-Handle: new in the same process returns the exact same live handle
    //    without inserting a second row.
    let (status, hdr2, _) = mcp_2026_call(
        &app,
        Some(BUILDER1_TOKEN),
        21,
        "profile_status",
        json!({}),
        &[("x-ua-context-handle", "new")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(hdr2.as_deref(), Some(handle.as_str()));
    assert_eq!(handle_row_count(&hub), 1);

    // 3. Activate `reviewer` profile using the handle, verify profile_status reflects it.
    let (status, hdr3, rpc) = mcp_2026_call(
        &app,
        Some(BUILDER1_TOKEN),
        22,
        "profile_activate",
        json!({ "profile": "reviewer" }),
        &[("x-ua-context-handle", handle.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(hdr3.as_deref(), Some(handle.as_str()));
    assert_eq!(parse_tool_call_result(&rpc, "profile_activate").unwrap()["profile"], "reviewer");

    let (status, hdr4, rpc) = mcp_2026_call(
        &app,
        Some(BUILDER1_TOKEN),
        23,
        "profile_status",
        json!({}),
        &[("x-ua-context-handle", handle.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(hdr4.as_deref(), Some(handle.as_str()));
    assert_eq!(parse_tool_call_result(&rpc, "profile_status").unwrap()["profile"], "reviewer");

    // 4. Simulate hub restart against the same SQLite database.
    drop(app);
    drop(hub);
    let (hub2, app2) = open_app(cfg);

    // 4a. Repeat X-UA-Context-Handle: new after restart fails closed with 409 / -32020 (row count stays 1).
    let (status, hdr_conflict, rpc) = mcp_2026_call(
        &app2,
        Some(BUILDER1_TOKEN),
        24,
        "profile_status",
        json!({}),
        &[("x-ua-context-handle", "new")],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "restart repeat mint must 409: {rpc}");
    assert!(hdr_conflict.is_none());
    assert_eq!(rpc["error"]["code"], -32020);
    assert_eq!(handle_row_count(&hub2), 1);

    // 4b. Opt-in tool call without header after restart also fails closed with 409 / -32020.
    let (status, hdr_conflict2, rpc) = mcp_2026_call(
        &app2,
        Some(BUILDER1_TOKEN),
        25,
        "profile_activate",
        json!({ "profile": "research" }),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "restart tool opt-in must 409: {rpc}");
    assert!(hdr_conflict2.is_none());
    assert_eq!(rpc["error"]["code"], -32020);
    assert_eq!(handle_row_count(&hub2), 1);

    // 4c. Presenting the existing handle after restart verifies via persisted signing key
    //     and preserves the activated `reviewer` profile!
    let (status, hdr5, rpc) = mcp_2026_call(
        &app2,
        Some(BUILDER1_TOKEN),
        26,
        "profile_status",
        json!({}),
        &[("x-ua-context-handle", handle.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(hdr5.as_deref(), Some(handle.as_str()));
    assert_eq!(parse_tool_call_result(&rpc, "profile_status").unwrap()["profile"], "reviewer");

    // 4d. profile_reset returns caller to default profile.
    let (status, hdr6, rpc) = mcp_2026_call(
        &app2,
        Some(BUILDER1_TOKEN),
        27,
        "profile_reset",
        json!({}),
        &[("x-ua-context-handle", handle.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(hdr6.as_deref(), Some(handle.as_str()));
    assert_eq!(parse_tool_call_result(&rpc, "profile_reset").unwrap()["profile"], "coordinator");

    let (status, _, rpc) = mcp_2026_call(
        &app2,
        Some(BUILDER1_TOKEN),
        28,
        "profile_status",
        json!({}),
        &[("x-ua-context-handle", handle.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(parse_tool_call_result(&rpc, "profile_status").unwrap()["profile"], "coordinator");

    // 5. Raw handle NEVER appears in SQLite tables.
    let raw_id_part = handle.strip_prefix("uah_").unwrap().split('.').next().unwrap().to_string();
    let leaks = hub2
        .db()
        .read(move |c| {
            let mut found = Vec::new();
            for (table, col) in [
                ("mcp_context_handles", "handle_hash"),
                ("session_profiles", "session_key"),
                ("tool_calls", "outcome"),
                ("tool_calls", "caller"),
                ("event_log", "payload"),
            ] {
                let sql = format!("SELECT COUNT(*) FROM {table} WHERE {col} LIKE ?1 OR {col} LIKE ?2");
                let n: i64 =
                    c.query_row(&sql, params![format!("%{handle}%"), format!("%{raw_id_part}%")], |r| {
                        r.get(0)
                    })?;
                if n > 0 {
                    found.push((table, col, n));
                }
            }
            Ok(found)
        })
        .unwrap();
    assert!(leaks.is_empty(), "raw handle leaked into SQLite: {leaks:?}");
}

#[tokio::test]
async fn tool_opt_in_via_profile_activate_and_unverified_or_uas_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = handle_config(dir.path(), true);
    cfg.enforce_auth = false; // allow testing anonymous refusal explicitly
    cfg.session_credentials_enabled = true;
    let (hub, app) = open_app(cfg);

    // 1. Anonymous caller requesting X-UA-Context-Handle: new is refused with 400 / -32602.
    let (status, hdr, rpc) =
        mcp_2026_call(&app, None, 30, "profile_status", json!({}), &[("x-ua-context-handle", "new")]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(hdr.is_none());
    assert_eq!(rpc["error"]["code"], -32602);
    assert_eq!(handle_row_count(&hub), 0);

    // 2. Anonymous caller calling profile_activate without header writes 0 handle rows.
    let (status, hdr, _) =
        mcp_2026_call(&app, None, 31, "profile_activate", json!({ "profile": "research" }), &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(hdr.is_none());
    assert_eq!(handle_row_count(&hub), 0);

    // 3. Verified caller calling profile_activate without header mints a handle and activates profile.
    let (status, hdr, rpc) = mcp_2026_call(
        &app,
        Some(BUILDER1_TOKEN),
        32,
        "profile_activate",
        json!({ "profile": "research" }),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let handle = hdr.expect("profile_activate opt-in must emit X-UA-Context-Handle");
    assert_eq!(parse_tool_call_result(&rpc, "profile_activate").unwrap()["profile"], "research");
    assert_eq!(handle_row_count(&hub), 1);

    // 4. uas_ session credential is refused X-UA-Context-Handle: new and gets 0 rows on session_start.
    let post_api = |path: &'static str, token: &'static str, body: Value| {
        let app_c = app.clone();
        async move {
            let auth = format!("Bearer {token}");
            let resp = send_router(&app_c, post_json(path, &body, &[("authorization", &auth)])).await;
            let status = resp.status();
            let v: Value = serde_json::from_str(&text_body(resp).await).unwrap();
            (status, v)
        }
    };
    let facts = json!({
        "backends": ["acp:claude"],
        "worktree_roots": [{ "path": "/srv/work", "realpath": "/srv/work" }],
        "node_features": ["acp_session_mcp", "session_settings"],
    });
    let (st, v) =
        post_api("/api/node/register", BUILDER1_TOKEN, json!({ "node": "node-a", "facts": facts })).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let ask =
        json!({ "node": "node-a", "backend": "acp:claude", "prompt": "check", "cwd": "/srv/work/repo" });
    let (st, v) = post_api("/api/node/dispatch", BUILDER2_TOKEN, ask.clone()).await;
    assert_eq!(st, StatusCode::ACCEPTED, "{v}");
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
    builtin_registry()
        .call(&hub, &human, "approval_resolve", json!({ "id": v["approval_id"], "decision": "approve" }))
        .await
        .unwrap();
    let (st, v) = post_api("/api/node/dispatch", BUILDER2_TOKEN, ask).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let item_id = v["item_id"].as_str().unwrap().to_string();
    let (st, v) = post_api("/api/node/claim", BUILDER1_TOKEN, json!({ "node": "node-a" })).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let (st, v) = post_api(
        "/api/node/session_credential",
        BUILDER1_TOKEN,
        json!({ "node": "node-a", "item_id": item_id, "attempt": 1 }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let uas_raw = v["credential"].as_str().unwrap().to_string();

    // Confirm uas_ authenticates cleanly on 2026-07-28 without a context handle.
    let (status_ok, hdr_none, rpc_ok) =
        mcp_2026_call(&app, Some(uas_raw.as_str()), 330, "profile_status", json!({}), &[]).await;
    assert_eq!(status_ok, StatusCode::OK, "uas_ must authenticate cleanly: {rpc_ok}");
    assert!(hdr_none.is_none());

    let (status, hdr_uas, rpc) = mcp_2026_call(
        &app,
        Some(uas_raw.as_str()),
        33,
        "profile_status",
        json!({}),
        &[("x-ua-context-handle", "new")],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "uas_ credential must be refused handle mint: {rpc}");
    assert!(hdr_uas.is_none());
    assert_eq!(rpc["error"]["code"], -32602);
    // Presenting builder-1's handle with uas_ credential also fails closed.
    let (status, _, rpc) = mcp_2026_call(
        &app,
        Some(uas_raw.as_str()),
        34,
        "profile_status",
        json!({}),
        &[("x-ua-context-handle", handle.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(rpc["error"]["code"], -32602);
    // Calling session_start with uas_ credential does NOT mint a handle row.
    let (status, hdr_uas2, _) =
        mcp_2026_call(&app, Some(uas_raw.as_str()), 35, "session_start", json!({ "kind": "worker" }), &[])
            .await;
    assert_eq!(status, StatusCode::OK);
    assert!(hdr_uas2.is_none());
    assert_eq!(handle_row_count(&hub), 1);
}

#[tokio::test]
async fn hdl_reusable_approval_pass_works_and_revokes_immediately_on_session_end() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = handle_config(dir.path(), true);
    cfg.approval_tools = vec!["task_add".into()];
    cfg.approval_reusable_passes_enabled = true;
    cfg.approval_reusable_pass_max_hours = 8.0;
    cfg.approval_reusable_pass_default_max_uses = 5;
    let (hub, app) = open_app(cfg);

    // Seed agent principal + org reusable allowlist for task_add.
    let now = ua_core::time::now();
    let agent_id = ua_store::principals::mint_agent_id().as_str().to_string();
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO agents (org_id, label, agent_id, created_at, updated_at) \
                 VALUES (?1, 'builder-1', ?2, ?3, ?3)",
                params![DEFAULT_ORG, agent_id, now],
            )?;
            tx.execute(
                "UPDATE orgs SET approval_reusable_pass_tools = '[\"task_add\"]' WHERE id = ?1",
                params![DEFAULT_ORG],
            )?;
            Ok(())
        })
        .unwrap();

    // 1. Opt in via session_start without header -> mints context handle + starts hub session.
    let (status, hdr, rpc) =
        mcp_2026_call(&app, Some(BUILDER1_TOKEN), 40, "session_start", json!({ "kind": "agent" }), &[]).await;
    assert_eq!(status, StatusCode::OK);
    let handle = hdr.expect("session_start opt-in must emit X-UA-Context-Handle");
    let start_res = parse_tool_call_result(&rpc, "session_start").unwrap();
    let session_id = start_res["session_id"].as_str().unwrap().to_string();
    assert_eq!(handle_row_count(&hub), 1);

    // 2. Call approval-gated task_add with the handle -> parks approval anchored to hdl:<hash>.
    let (status, hdr2, rpc) = mcp_2026_call(
        &app,
        Some(BUILDER1_TOKEN),
        41,
        "task_add",
        json!({ "title": "First task under hdl pass" }),
        &[("x-ua-context-handle", handle.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(hdr2.as_deref(), Some(handle.as_str()));
    assert_eq!(rpc["result"]["isError"], true);
    let err_json = &rpc["result"]["structuredContent"];
    assert_eq!(err_json["error"], "approval_required");
    let approval_id = err_json["approval_id"].as_i64().unwrap();

    let anchor = hub
        .db()
        .read(|c| ua_store::approvals::requested_session_anchor(c, DEFAULT_ORG, approval_id))
        .unwrap()
        .expect("approval row must record hdl: anchor");
    assert!(anchor.starts_with("hdl:"), "expected hdl: anchor, got {anchor}");
    assert!(!anchor.contains(&handle), "raw handle must never appear in anchor");
    assert!(
        hub.db()
            .read(|c| ua_store::approvals::session_anchor_is_live(
                c,
                DEFAULT_ORG,
                &anchor,
                &ua_core::time::now()
            ))
            .unwrap()
    );

    // 3. Human resolves approval into a session-scoped reusable pass.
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
    let resolved = builtin_registry()
        .call(
            &hub,
            &human,
            "approval_resolve",
            json!({
                "id": approval_id,
                "decision": "approve",
                "pass_scope": "session",
                "pass_max_uses": 5,
            }),
        )
        .await
        .unwrap();
    assert_eq!(resolved["reusable_pass"]["scope_kind"], "session", "{resolved}");
    assert!(resolved["reusable_pass"]["id"].as_i64().is_some(), "{resolved}");

    // 4. Subsequent task_add calls (even with different titles!) succeed via the hdl: reusable pass!
    for (id, title) in [(42, "First task under hdl pass"), (43, "Second task under same hdl pass")] {
        let (status, hdr_ok, rpc) = mcp_2026_call(
            &app,
            Some(BUILDER1_TOKEN),
            id,
            "task_add",
            json!({ "title": title }),
            &[("x-ua-context-handle", handle.as_str())],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(hdr_ok.as_deref(), Some(handle.as_str()));
        let added = parse_tool_call_result(&rpc, "task_add").unwrap();
        assert!(added["id"].as_i64().is_some(), "expected task_add success: {added}");
    }

    // 5. session_end revokes the active hdl: handle immediately.
    let (status, hdr_end, rpc) = mcp_2026_call(
        &app,
        Some(BUILDER1_TOKEN),
        44,
        "session_end",
        json!({ "session_id": session_id, "status": "completed" }),
        &[("x-ua-context-handle", handle.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(hdr_end.is_none(), "revoked handle must not be echoed after session_end");
    let end_res = parse_tool_call_result(&rpc, "session_end").unwrap();
    assert_eq!(end_res["closed"], true);
    assert_eq!(end_res["context_handle_revoked"], true);

    // 6. Immediately after session_end:
    // 6a. session_anchor_is_live returns false!
    assert!(
        !hub.db()
            .read(|c| ua_store::approvals::session_anchor_is_live(
                c,
                DEFAULT_ORG,
                &anchor,
                &ua_core::time::now()
            ))
            .unwrap()
    );
    // 6b. Presenting the revoked handle on /mcp fails closed with 400 / -32602.
    let (status, hdr_rev, rpc) = mcp_2026_call(
        &app,
        Some(BUILDER1_TOKEN),
        45,
        "task_add",
        json!({ "title": "Must not run after revoke" }),
        &[("x-ua-context-handle", handle.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(hdr_rev.is_none());
    assert_eq!(rpc["error"]["code"], -32602);
    // 6c. Even direct Registry::call carrying the revoked hdl: anchor CANNOT spend the reusable pass!
    let agent_caller = Caller {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some(anchor.clone()),
        transport: Transport::Mcp,
        org_id: DEFAULT_ORG.into(),
        principal_kind: Some(ua_core::PrincipalKind::Agent),
        principal_id: Some(agent_id),
        oauth: None,
    };
    let err = ua_tools::approvals::with_verified_session_anchor(
        Some(anchor.clone()),
        builtin_registry().call(
            &hub,
            &agent_caller,
            "task_add",
            json!({ "title": "Direct call with revoked hdl anchor" }),
        ),
    )
    .await
    .expect_err("revoked hdl: anchor must not spend reusable pass");
    assert_eq!(err.code(), "approval_required");

    // 7. Raw handle never appears in approvals or approval_passes either.
    let raw_id_part = handle.strip_prefix("uah_").unwrap().split('.').next().unwrap().to_string();
    let pass_leaks: i64 = hub
        .db()
        .read(move |c| {
            let n1: i64 = c.query_row(
                "SELECT COUNT(*) FROM approvals WHERE requested_session_anchor LIKE ?1 OR requested_session_anchor LIKE ?2",
                params![format!("%{handle}%"), format!("%{raw_id_part}%")],
                |r| r.get(0),
            )?;
            let n2: i64 = c.query_row(
                "SELECT COUNT(*) FROM approval_passes WHERE scope_session_key LIKE ?1 OR scope_session_key LIKE ?2",
                params![format!("%{handle}%"), format!("%{raw_id_part}%")],
                |r| r.get(0),
            )?;
            Ok(n1 + n2)
        })
        .unwrap();
    assert_eq!(pass_leaks, 0);
}

#[tokio::test]
async fn anti_hijack_and_anti_downgrade_fail_closed_across_all_boundaries() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = handle_config(dir.path(), true);
    cfg.clock = Clock::fixed("2026-12-26T12:00:00Z").unwrap();
    cfg.mcp_session_idle_timeout_s = 600;
    cfg.mcp_session_resume_ttl_s = 1200;
    let (hub, app) = open_app(cfg.clone());

    // Seed org-b with a managed token for builder-1 in org-b, plus an OAuth token for builder-1 in default.
    let now = "2026-12-26T12:00:00+00:00";
    let ag1_id = ua_store::principals::mint_agent_id().as_str().to_string();
    let oauth_token = "uao_test_handle_auth_class_token_0123456789";
    let oauth_hash = ua_tools::families::tokens::digest(oauth_token);
    let org_b_hash = ua_tools::families::tokens::digest(ORG_B_TOKEN);
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO agents (org_id, label, agent_id, created_at, updated_at) \
                 VALUES (?1, 'builder-1', ?2, ?3, ?3)",
                params![DEFAULT_ORG, ag1_id, now],
            )?;
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                 VALUES (?1, ?1, 'Org B', 'active', '[\"developer\",\"research\"]', ?2)",
                params![ORG_B, now],
            )?;
            tx.execute(
                "INSERT INTO agents (org_id, label, agent_id, created_at, updated_at) \
                 VALUES (?1, 'builder-b', ?2, ?3, ?3)",
                params![ORG_B, ua_store::principals::mint_agent_id().as_str(), now],
            )?;
            tx.execute(
                "INSERT INTO agent_tokens (org_id, agent_label, token_hash, status, issued_at) \
                 VALUES (?1, 'builder-b', ?2, 'active', ?3)",
                params![ORG_B, org_b_hash, now],
            )?;
            // OAuth access token for builder-1 in default (different auth_class: "oauth" vs "hub_bearer").
            tx.execute(
                "INSERT INTO oauth_clients (client_id, client_name, redirect_uris, created_at) \
                 VALUES ('cid-test', 'test-client', '[\"http://127.0.0.1/cb\"]', ?1)",
                params![now],
            )?;
            tx.execute(
                "INSERT INTO oauth_grants \
                 (family_id, client_id, client_name, subject, approved_by, grant_type, scope, resource, created_at, org_id) \
                 VALUES ('fam-1', 'cid-test', 'test-client', 'builder-1', 'operator', 'authorization_code', 'mcp', 'http://localhost/mcp', ?1, ?2)",
                params![now, DEFAULT_ORG],
            )?;
            tx.execute(
                "INSERT INTO oauth_tokens \
                 (token_hash, kind, family_id, client_id, subject, scope, resource, status, issued_at, expires_at) \
                 VALUES (?1, 'access', 'fam-1', 'cid-test', 'builder-1', 'mcp', 'http://localhost/mcp', 'active', ?2, '2099-01-01T00:00:00+00:00')",
                params![oauth_hash, now],
            )?;
            Ok(())
        })
        .unwrap();

    // Mint a handle for builder-1 (default, hub_bearer, ag1_id) and narrow its profile to `research`.
    let (status, hdr, _) = mcp_2026_call(
        &app,
        Some(BUILDER1_TOKEN),
        50,
        "profile_activate",
        json!({ "profile": "research" }),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let handle = hdr.expect("handle minted");

    // Open a legacy 2025-06-18 session to get a real legacy Mcp-Session-Id.
    let auth = format!("Bearer {BUILDER1_TOKEN}");
    let init = json!({
        "jsonrpc": "2.0",
        "id": 51,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "legacy-sid", "version": "0.1" }
        }
    });
    let init_resp = send_router(
        &app,
        post_json(
            "/mcp",
            &init,
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("host", "localhost"),
            ],
        ),
    )
    .await;
    let legacy_sid = init_resp.headers().get("mcp-session-id").unwrap().to_str().unwrap().to_string();

    // 1. Tampered HMAC fails closed (400 / -32602), never falling back to default profile.
    let mut tampered = handle.clone();
    let ch = tampered.pop().unwrap();
    tampered.push(if ch == 'A' { 'B' } else { 'A' });
    let (status, _, rpc) = mcp_2026_call(
        &app,
        Some(BUILDER1_TOKEN),
        52,
        "profile_status",
        json!({}),
        &[("x-ua-context-handle", tampered.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(rpc["error"]["code"], -32602);
    assert_eq!(rpc["error"]["message"], "invalid or expired context handle");

    // 2. Foreign agent (builder-2) presenting builder-1's handle fails closed.
    let (status, _, rpc) = mcp_2026_call(
        &app,
        Some(BUILDER2_TOKEN),
        53,
        "profile_status",
        json!({}),
        &[("x-ua-context-handle", handle.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(rpc["error"]["code"], -32602);

    // 3. Foreign org (org-b) presenting default org's handle fails closed.
    let (status, _, rpc) = mcp_2026_call(
        &app,
        Some(ORG_B_TOKEN),
        54,
        "profile_status",
        json!({}),
        &[("x-ua-context-handle", handle.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(rpc["error"]["code"], -32602);

    // 4. Foreign auth class (OAuth token for builder-1) presenting hub_bearer handle fails closed.
    let mut oauth_cfg = cfg.clone();
    oauth_cfg.oauth_enabled = true;
    oauth_cfg.public_url = Some("http://localhost".into());
    let (_, oauth_app) = open_app(oauth_cfg);
    // First confirm the OAuth token authenticates cleanly on its own (proving the 400 below is handle rejection, not 401).
    let (status_ok, _, rpc_ok) =
        mcp_2026_call(&oauth_app, Some(oauth_token), 550, "profile_status", json!({}), &[]).await;
    assert_eq!(status_ok, StatusCode::OK, "OAuth token must authenticate cleanly: {rpc_ok}");
    let (status, _, rpc) = mcp_2026_call(
        &oauth_app,
        Some(oauth_token),
        55,
        "profile_status",
        json!({}),
        &[("x-ua-context-handle", handle.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "foreign auth class must 400: {rpc}");
    assert_eq!(rpc["error"]["code"], -32602);

    // 5. Legacy Mcp-Session-Id presented in X-UA-Context-Handle fails closed.
    let (status, _, rpc) = mcp_2026_call(
        &app,
        Some(BUILDER1_TOKEN),
        56,
        "profile_status",
        json!({}),
        &[("x-ua-context-handle", legacy_sid.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(rpc["error"]["code"], -32602);

    // 6. X-UA-Session on 2026-07-28 fails closed with 400 / -32602.
    let (status, _, rpc) = mcp_2026_call(
        &app,
        Some(BUILDER1_TOKEN),
        57,
        "profile_status",
        json!({}),
        &[("x-ua-session", "spoofed-session")],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(rpc["error"]["code"], -32602);

    // 7. Expired handle fails closed (advance clock past idle_expires_at = 12:10:00Z).
    let mut expired_cfg = cfg.clone();
    expired_cfg.clock = Clock::fixed("2026-12-26T12:15:00Z").unwrap();
    let (_, expired_app) = open_app(expired_cfg);
    let (status, _, rpc) = mcp_2026_call(
        &expired_app,
        Some(BUILDER1_TOKEN),
        58,
        "profile_status",
        json!({}),
        &[("x-ua-context-handle", handle.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "expired handle must fail closed: {rpc}");
    assert_eq!(rpc["error"]["code"], -32602);

    // 8. Foreign principal (agent forgotten & re-registered with a new agent_id) fails closed!
    let new_ag_id = ua_store::principals::mint_agent_id().as_str().to_string();
    hub.db()
        .write(|tx| {
            tx.execute("DELETE FROM agents WHERE org_id = ?1 AND label = 'builder-1'", params![DEFAULT_ORG])?;
            tx.execute(
                "INSERT INTO agents (org_id, label, agent_id, created_at, updated_at) \
                 VALUES (?1, 'builder-1', ?2, ?3, ?3)",
                params![DEFAULT_ORG, new_ag_id, now],
            )?;
            Ok(())
        })
        .unwrap();
    let (status, _, rpc) = mcp_2026_call(
        &app,
        Some(BUILDER1_TOKEN),
        59,
        "profile_status",
        json!({}),
        &[("x-ua-context-handle", handle.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "foreign principal must fail closed: {rpc}");
    assert_eq!(rpc["error"]["code"], -32602);
}

#[tokio::test]
async fn in_memory_smoke_check_with_test_hub_helper() {
    let mut cfg = common::config();
    cfg.oauth_enabled = false;
    cfg.enforce_auth = true;
    cfg.mcp_protocol_2026_enabled = true;
    cfg.mcp_stateless_handles_enabled = true;
    cfg.agent_tokens = Some(SecretString::from(format!("builder-1:{BUILDER1_TOKEN}")));
    let hub = TestHub::new(cfg);
    let auth = format!("Bearer {BUILDER1_TOKEN}");
    let resp = hub
        .send(post_json(
            "/mcp",
            &rpc_2026_body(1, "tools/call", json!({ "name": "profile_status", "arguments": {} })),
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("mcp-protocol-version", "2026-07-28"),
                ("mcp-method", "tools/call"),
                ("mcp-name", "profile_status"),
                ("x-ua-context-handle", "new"),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let handle = resp.headers().get("x-ua-context-handle").unwrap().to_str().unwrap().to_string();
    assert!(handle.starts_with("uah_"));
}

#[tokio::test]
async fn plain_session_start_after_restart_succeeds_without_handle_while_explicit_opt_in_still_409s() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = handle_config(dir.path(), true);
    let (hub, app) = open_app(cfg.clone());

    // Register builder-1 with an immutable agent_id before session_start so
    // its principal_digest is stable across the restart.
    let now = ua_core::time::now();
    let agent_id = ua_store::principals::mint_agent_id().as_str().to_string();
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO agents (org_id, label, agent_id, created_at, updated_at) \
                 VALUES (?1, 'builder-1', ?2, ?3, ?3)",
                params![DEFAULT_ORG, agent_id, now],
            )?;
            Ok(())
        })
        .unwrap();

    // 1. Caller calls plain session_start (flag on) -> handle minted.
    let (status, hdr1, rpc1) =
        mcp_2026_call(&app, Some(BUILDER1_TOKEN), 70, "session_start", json!({ "kind": "agent" }), &[]).await;
    assert_eq!(status, StatusCode::OK);
    let handle = hdr1.expect("first plain session_start must mint a handle");
    assert!(handle.starts_with("uah_"));
    let start1 = parse_tool_call_result(&rpc1, "session_start").unwrap();
    assert!(start1["session_id"].is_string());
    assert!(start1.get("context_handle_note").is_none());
    assert_eq!(handle_row_count(&hub), 1);

    // 2. Simulate hub restart against the same SQLite database (fresh McpHandleRegistry, empty RAM cache).
    drop(app);
    drop(hub);
    let (hub2, app2) = open_app(cfg);

    // 3. Plain session_start (no handle header) succeeds with HTTP 200, no X-UA-Context-Handle header,
    //    and a note in the returned payload that an active context handle already exists.
    let (status, hdr2, rpc2) =
        mcp_2026_call(&app2, Some(BUILDER1_TOKEN), 71, "session_start", json!({ "kind": "agent" }), &[])
            .await;
    assert_eq!(status, StatusCode::OK, "plain session_start after restart must succeed: {rpc2}");
    assert!(hdr2.is_none(), "plain session_start after restart must not emit a context handle header");
    let start2 = parse_tool_call_result(&rpc2, "session_start").unwrap();
    assert!(start2["session_id"].is_string());
    assert!(
        start2["context_handle_note"]
            .as_str()
            .is_some_and(|n| n.contains("active context handle already exists")),
        "expected context_handle_note in session_start result: {start2}"
    );
    assert_eq!(handle_row_count(&hub2), 1);

    // 4. Explicit X-UA-Context-Handle: new (even on session_start) still returns 409 / -32020.
    let (status, hdr_new, rpc_new) = mcp_2026_call(
        &app2,
        Some(BUILDER1_TOKEN),
        72,
        "session_start",
        json!({ "kind": "agent" }),
        &[("x-ua-context-handle", "new")],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "explicit new must still 409: {rpc_new}");
    assert!(hdr_new.is_none());
    assert_eq!(rpc_new["error"]["code"], -32020);

    // 5. profile_activate without handle header still returns 409 / -32020.
    let (status, hdr_act, rpc_act) = mcp_2026_call(
        &app2,
        Some(BUILDER1_TOKEN),
        73,
        "profile_activate",
        json!({ "profile": "research" }),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "profile_activate opt-in must still 409: {rpc_act}");
    assert!(hdr_act.is_none());
    assert_eq!(rpc_act["error"]["code"], -32020);
    assert_eq!(handle_row_count(&hub2), 1);
}

#[tokio::test]
async fn verify_storage_error_returns_http_500_and_keeps_live_cache() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = handle_config(dir.path(), true);
    cfg.clock = Clock::fixed("2026-12-27T10:05:00Z").unwrap();
    let (hub, app) = open_app(cfg);

    let (status, hdr1, _) = mcp_2026_call(
        &app,
        Some(BUILDER1_TOKEN),
        80,
        "profile_status",
        json!({}),
        &[("x-ua-context-handle", "new")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let handle = hdr1.expect("handle minted");

    // Backdate last_used_at so verify invokes touch_if_live, then inject a DB UPDATE failure.
    hub.db()
        .write(|tx| {
            tx.execute("UPDATE mcp_context_handles SET last_used_at = '2026-12-27T10:00:00+00:00'", [])?;
            tx.execute_batch(
                "CREATE TRIGGER test_fail_handle_touch BEFORE UPDATE ON mcp_context_handles \
                 BEGIN SELECT RAISE(ABORT, 'injected storage error'); END;",
            )?;
            Ok(())
        })
        .unwrap();

    // Storage error fails closed with HTTP 500 / JSON-RPC -32603 (NOT 400 / -32602 or 401).
    let (status, hdr_err, rpc_err) = mcp_2026_call(
        &app,
        Some(BUILDER1_TOKEN),
        81,
        "profile_status",
        json!({}),
        &[("x-ua-context-handle", handle.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "storage error must return 500: {rpc_err}");
    assert!(hdr_err.is_none());
    assert_eq!(rpc_err["error"]["code"], -32603);

    // Live cache entry is preserved: X-UA-Context-Handle: new still returns the cached handle (no 409).
    let (status, hdr_reuse, rpc_reuse) = mcp_2026_call(
        &app,
        Some(BUILDER1_TOKEN),
        82,
        "profile_status",
        json!({}),
        &[("x-ua-context-handle", "new")],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "cache entry must survive storage error: {rpc_reuse}");
    assert_eq!(hdr_reuse.as_deref(), Some(handle.as_str()));

    // Once the DB error clears, presenting the handle succeeds again.
    hub.db().write(|tx| Ok(tx.execute_batch("DROP TRIGGER test_fail_handle_touch;")?)).unwrap();
    let (status, hdr_ok, rpc_ok) = mcp_2026_call(
        &app,
        Some(BUILDER1_TOKEN),
        83,
        "profile_status",
        json!({}),
        &[("x-ua-context-handle", handle.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "verify must succeed once storage clears: {rpc_ok}");
    assert_eq!(hdr_ok.as_deref(), Some(handle.as_str()));
}
