//! End-to-end Streamable HTTP `/mcp` session idle-timeout, caller-scoped
//! resumption across idle evictions and hub restarts, and cross-caller /
//! cross-org / cross-grant isolation tests (task #3169).

#![cfg(feature = "mcp-server")]

use crate::common;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{TestHub, json_body, post_json, text_body};
use secrecy::SecretString;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use ua_core::{ActorKind, Caller, Config, Profile, identity::Transport};
use ua_server::AppState;
use ua_server::mcp_sessions::SESSIONS_FILE_NAME;
use ua_tools::{Hub, builtin_registry};

const ORG_B: &str = "org-b";
const TOKEN_A1: &str = "mcp-resume-a1-token-not-real-0123456789ab";
const TOKEN_A2: &str = "mcp-resume-a2-token-not-real-0123456789ab";
const TOKEN_B1: &str = "mcp-resume-b1-token-not-real-0123456789ab";

fn digest(v: &str) -> String {
    ua_tools::families::tokens::digest(v)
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

async fn send_router(app: &Router, req: Request<Body>) -> axum::http::Response<Body> {
    app.clone().oneshot(req).await.unwrap()
}

async fn mcp_open_on(app: &Router, token: &str) -> String {
    let auth = format!("Bearer {token}");
    let init = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "mcp-resume-test", "version": "0.1" }
        }
    });
    let resp = send_router(
        app,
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
    let sid = resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .expect("mcp-session-id header")
        .to_string();
    let init_json = parse_mcp_body(&text_body(resp).await);
    assert!(init_json.get("error").is_none(), "initialize failed: {init_json}");

    let initialized = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
        "params": {}
    });
    let resp2 = send_router(
        app,
        post_json(
            "/mcp",
            &initialized,
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("mcp-session-id", sid.as_str()),
                ("host", "localhost"),
            ],
        ),
    )
    .await;
    assert!(
        resp2.status() == StatusCode::ACCEPTED || resp2.status() == StatusCode::OK,
        "notifications/initialized status: {}",
        resp2.status()
    );
    sid
}

async fn mcp_call_raw_on(
    app: &Router,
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
        "params": { "name": tool, "arguments": arguments },
    });
    let resp = send_router(
        app,
        post_json(
            "/mcp",
            &req,
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("mcp-session-id", sid),
                ("host", "localhost"),
            ],
        ),
    )
    .await;
    let status = resp.status();
    let body = text_body(resp).await;
    (status, body)
}

async fn mcp_get_raw_on(app: &Router, token: &str, sid: &str) -> (StatusCode, String) {
    let req = Request::get("/mcp")
        .header("authorization", format!("Bearer {token}"))
        .header("accept", "text/event-stream")
        .header("mcp-session-id", sid)
        .header("host", "localhost")
        .body(Body::empty())
        .unwrap();
    let resp = send_router(app, req).await;
    let status = resp.status();
    let body = text_body(resp).await;
    (status, body)
}

async fn mcp_delete_raw_on(app: &Router, token: &str, sid: &str) -> (StatusCode, String) {
    let req = Request::delete("/mcp")
        .header("authorization", format!("Bearer {token}"))
        .header("mcp-session-id", sid)
        .header("host", "localhost")
        .body(Body::empty())
        .unwrap();
    let resp = send_router(app, req).await;
    let status = resp.status();
    let body = text_body(resp).await;
    (status, body)
}

fn build_cfg(home: std::path::PathBuf, idle_s: u64, resume_ttl_s: u64) -> Config {
    let mut cfg = common::config();
    cfg.home = home;
    cfg.oauth_enabled = false;
    cfg.session_credentials_enabled = true;
    cfg.mcp_session_idle_timeout_s = idle_s;
    cfg.mcp_session_resume_ttl_s = resume_ttl_s;
    cfg.profiles.insert("builder-1".into(), "developer".into());
    cfg.profiles.insert("builder-2".into(), "developer".into());
    cfg.agent_tokens = Some(SecretString::from(format!("builder-1:{TOKEN_A1},builder-2:{TOKEN_A2}")));
    cfg
}

fn seed_org_b(hub: &Hub, agent_label: &str) {
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                 VALUES (?1, ?1, 'Org B', 'active', '[\"developer\"]', '2026-01-01T00:00:00+00:00')",
                rusqlite::params![ORG_B],
            )?;
            tx.execute(
                "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at) \
                 VALUES (?1, ?2, ?3, '2026-01-01T00:00:00+00:00')",
                rusqlite::params![ORG_B, agent_label, digest(TOKEN_B1)],
            )?;
            Ok(())
        })
        .unwrap();
}

fn human_caller() -> Caller {
    Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Http,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

async fn mint_session_credential(hub: &TestHub) -> String {
    let post = |path: &str, token: &str, body: Value| {
        let auth = format!("Bearer {token}");
        let req = post_json(path, &body, &[("authorization", &auth)]);
        async move {
            let resp = hub.send(req).await;
            let status = resp.status();
            (status, json_body(resp).await)
        }
    };

    let facts = json!({
        "backends": ["acp:claude"],
        "worktree_roots": [{ "path": "/srv/work", "realpath": "/srv/work" }],
        "node_features": ["acp_session_mcp", "session_settings"],
    });
    let (status, v) = post("/api/node/register", TOKEN_A1, json!({ "node": "node-a", "facts": facts })).await;
    assert_eq!(status, StatusCode::OK, "{v}");

    let ask =
        json!({ "node": "node-a", "backend": "acp:claude", "prompt": "check", "cwd": "/srv/work/repo" });
    let (status, v) = post("/api/node/dispatch", TOKEN_A2, ask.clone()).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{v}");
    hub.state
        .registry
        .call(
            &hub.state.hub,
            &human_caller(),
            "approval_resolve",
            json!({ "id": v["approval_id"], "decision": "approve" }),
        )
        .await
        .unwrap();
    let (status, v) = post("/api/node/dispatch", TOKEN_A2, ask).await;
    assert_eq!(status, StatusCode::CREATED, "{v}");
    let item_id = v["item_id"].as_str().unwrap().to_string();

    let (status, v) = post("/api/node/claim", TOKEN_A1, json!({ "node": "node-a" })).await;
    assert_eq!(status, StatusCode::OK, "{v}");

    let (status, v) = post(
        "/api/node/session_credential",
        TOKEN_A1,
        json!({ "node": "node-a", "item_id": item_id, "attempt": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{v}");
    v["credential"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn idle_eviction_resumes_transparently_for_same_caller_including_principal_upgrade() {
    let cfg = build_cfg(std::env::temp_dir(), 1, 3600);
    let hub = TestHub::new(cfg);

    let sid = mcp_open_on(&hub.app, TOKEN_A1).await;

    // Exercise mid-session creation of `agents` row (`principal: None -> Some(agent_id)`)
    // so ownership binding stays stable for the same verified caller.
    let (status, body) = mcp_call_raw_on(
        &hub.app,
        TOKEN_A1,
        &sid,
        2,
        "session_start",
        json!({ "agent": "builder-1", "kind": "interactive" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = mcp_call_raw_on(&hub.app, TOKEN_A1, &sid, 3, "profile_status", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let parsed = parse_mcp_body(&body);
    assert_eq!(parsed["result"]["structuredContent"]["identity"], "builder-1", "{parsed}");

    // Wait past the 1-second idle timeout so LocalSessionManager evicts the worker.
    tokio::time::sleep(Duration::from_millis(1400)).await;

    // The same caller transparently resumes the evicted session with no 404.
    let (status, body) = mcp_call_raw_on(&hub.app, TOKEN_A1, &sid, 4, "profile_status", json!({})).await;
    assert_eq!(status, StatusCode::OK, "expected transparent resume after idle eviction, got: {body}");
    let parsed = parse_mcp_body(&body);
    assert_eq!(parsed["result"]["structuredContent"]["identity"], "builder-1", "{parsed}");
}

#[tokio::test]
async fn hub_restart_resumes_persisted_session_and_explicit_delete_removes_it_permanently() {
    let home = tempfile::tempdir().unwrap();
    let cfg1 = build_cfg(home.path().to_path_buf(), 1800, 3600);
    let hub1 = Hub::open(cfg1).unwrap();
    ua_tools::people::bootstrap(&hub1).unwrap();
    seed_org_b(&hub1, "orgb-builder");

    let ct1 = CancellationToken::new();
    let app1 = ua_server::router(AppState::new(hub1, Arc::new(builtin_registry())), ct1.clone());

    let sid = mcp_open_on(&app1, TOKEN_A1).await;
    let (status, body) = mcp_call_raw_on(&app1, TOKEN_A1, &sid, 2, "profile_status", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Verify persisted file exists, has mode 0600, and contains no raw token or label.
    let sessions_file = home.path().join(SESSIONS_FILE_NAME);
    assert!(sessions_file.is_file(), "expected {}", sessions_file.display());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::symlink_metadata(&sessions_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let disk_raw = std::fs::read_to_string(&sessions_file).unwrap();
    assert!(!disk_raw.contains(TOKEN_A1), "bearer token leaked to disk");
    assert!(!disk_raw.contains("builder-1"), "cleartext agent label leaked to disk");

    // Shut down hub 1 and start a fresh hub 2 against the same $UA_HOME.
    ct1.cancel();
    drop(app1);

    let cfg2 = build_cfg(home.path().to_path_buf(), 1800, 3600);
    let hub2 = Hub::open(cfg2).unwrap();
    ua_tools::people::bootstrap(&hub2).unwrap();
    let ct2 = CancellationToken::new();
    let app2 = ua_server::router(AppState::new(hub2, Arc::new(builtin_registry())), ct2.clone());

    // Different callers cannot resume or delete hub 1's persisted session.
    for other_tok in [TOKEN_A2, TOKEN_B1] {
        let (st_post, body_post) =
            mcp_call_raw_on(&app2, other_tok, &sid, 3, "profile_status", json!({})).await;
        assert_eq!(st_post, StatusCode::NOT_FOUND, "{body_post}");
        assert_eq!(body_post, "Not Found: Session not found");

        let (st_del, body_del) = mcp_delete_raw_on(&app2, other_tok, &sid).await;
        assert_eq!(st_del, StatusCode::NOT_FOUND, "{body_del}");
        assert_eq!(body_del, "Not Found: Session not found");
    }

    // Original owner transparently resumes across the hub restart.
    let (status, body) = mcp_call_raw_on(&app2, TOKEN_A1, &sid, 4, "profile_status", json!({})).await;
    assert_eq!(status, StatusCode::OK, "expected resume across hub restart, got: {body}");
    let parsed = parse_mcp_body(&body);
    assert_eq!(parsed["result"]["structuredContent"]["identity"], "builder-1", "{parsed}");

    // Explicit DELETE by the rightful owner ends the session in memory and on disk.
    let (status, body) = mcp_delete_raw_on(&app2, TOKEN_A1, &sid).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");

    let (status, body) = mcp_call_raw_on(&app2, TOKEN_A1, &sid, 5, "profile_status", json!({})).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    // Restart hub 3: deleted session stays gone.
    ct2.cancel();
    drop(app2);
    let cfg3 = build_cfg(home.path().to_path_buf(), 1800, 3600);
    let hub3 = Hub::open(cfg3).unwrap();
    ua_tools::people::bootstrap(&hub3).unwrap();
    let app3 = ua_server::router(AppState::new(hub3, Arc::new(builtin_registry())), CancellationToken::new());
    let (status, body) = mcp_call_raw_on(&app3, TOKEN_A1, &sid, 6, "profile_status", json!({})).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
}

#[tokio::test]
async fn cross_caller_cross_org_and_cross_grant_isolation_on_post_get_and_delete() {
    let cfg = build_cfg(std::env::temp_dir(), 1800, 3600);
    let hub = TestHub::new(cfg);
    seed_org_b(&hub.state.hub, "orgb-builder");

    // 1. Same-org peer and cross-org caller cannot use, snoop (GET SSE), or
    //    delete builder-1's MCP session; all receive opaque 404.
    let sid_a1 = mcp_open_on(&hub.app, TOKEN_A1).await;
    for (label, tok) in [("same-org peer", TOKEN_A2), ("cross-org caller", TOKEN_B1)] {
        let (st, body) = mcp_call_raw_on(&hub.app, tok, &sid_a1, 2, "profile_status", json!({})).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{label} POST must 404: {body}");
        assert_eq!(body, "Not Found: Session not found");

        let (st, body) = mcp_get_raw_on(&hub.app, tok, &sid_a1).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{label} GET must 404: {body}");
        assert_eq!(body, "Not Found: Session not found");

        let (st, body) = mcp_delete_raw_on(&hub.app, tok, &sid_a1).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{label} DELETE must 404: {body}");
        assert_eq!(body, "Not Found: Session not found");
    }
    // Rightful owner's session survived every hostile probe.
    let (st, body) = mcp_call_raw_on(&hub.app, TOKEN_A1, &sid_a1, 3, "profile_status", json!({})).await;
    assert_eq!(st, StatusCode::OK, "owner session must remain intact: {body}");

    // 2. Conflicting duplicate `Mcp-Session-Id` headers fail closed with 400.
    let dup_req = Request::post("/mcp")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {TOKEN_A1}"))
        .header("accept", "application/json, text/event-stream")
        .header("mcp-session-id", "other-sid")
        .header("mcp-session-id", sid_a1.as_str())
        .header("host", "localhost")
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": { "name": "profile_status", "arguments": {} }
            })
            .to_string(),
        ))
        .unwrap();
    let dup_resp = send_router(&hub.app, dup_req).await;
    assert_eq!(dup_resp.status(), StatusCode::BAD_REQUEST);

    // 3. Same agent label, different credential class (`hub_bearer` vs `uas_` SessionGrant):
    //    neither may touch the other's MCP session.
    let sid_bearer = mcp_open_on(&hub.app, TOKEN_A1).await;
    let uas_token = mint_session_credential(&hub).await;
    let sid_grant = mcp_open_on(&hub.app, &uas_token).await;

    let (st, body) =
        mcp_call_raw_on(&hub.app, &uas_token, &sid_bearer, 10, "profile_status", json!({})).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "session grant must not hijack bearer session: {body}");
    let (st, body) = mcp_delete_raw_on(&hub.app, &uas_token, &sid_bearer).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "session grant must not delete bearer session: {body}");

    let (st, body) = mcp_call_raw_on(&hub.app, TOKEN_A1, &sid_grant, 11, "profile_status", json!({})).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "bearer token must not hijack grant session: {body}");
    let (st, body) = mcp_delete_raw_on(&hub.app, TOKEN_A1, &sid_grant).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "bearer token must not delete grant session: {body}");

    // Both owners still work cleanly on their own sessions.
    let (st, body) = mcp_call_raw_on(&hub.app, TOKEN_A1, &sid_bearer, 12, "profile_status", json!({})).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, body) = mcp_call_raw_on(&hub.app, &uas_token, &sid_grant, 13, "profile_status", json!({})).await;
    assert_eq!(st, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn resume_ttl_zero_disables_resumption_and_idle_timeout_zero_disables_eviction() {
    // A. `mcp_session_resume_ttl_s = 0`: live cross-caller isolation still holds,
    //    and once the 1s idle timeout evicts the session it returns 404.
    let hub_no_resume = TestHub::new(build_cfg(std::env::temp_dir(), 1, 0));
    let sid = mcp_open_on(&hub_no_resume.app, TOKEN_A1).await;

    let (st, body) =
        mcp_call_raw_on(&hub_no_resume.app, TOKEN_A2, &sid, 2, "profile_status", json!({})).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "live cross-caller isolation with resume=0: {body}");

    tokio::time::sleep(Duration::from_millis(1400)).await;
    let (st, body) =
        mcp_call_raw_on(&hub_no_resume.app, TOKEN_A1, &sid, 3, "profile_status", json!({})).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "expected 404 after idle eviction with resume_ttl=0: {body}");

    // B. `mcp_session_idle_timeout_s = 0` + `mcp_session_resume_ttl_s = 0`:
    //    idle eviction is disabled so the live session remains active.
    let hub_no_evict = TestHub::new(build_cfg(std::env::temp_dir(), 0, 0));
    let sid2 = mcp_open_on(&hub_no_evict.app, TOKEN_A1).await;
    tokio::time::sleep(Duration::from_millis(1400)).await;
    let (st, body) =
        mcp_call_raw_on(&hub_no_evict.app, TOKEN_A1, &sid2, 4, "profile_status", json!({})).await;
    assert_eq!(st, StatusCode::OK, "expected live session to survive with idle_timeout=0: {body}");
}

#[tokio::test]
async fn reusable_session_pass_works_end_to_end_over_http_mcp_and_isolates_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = build_cfg(dir.path().to_path_buf(), 60, 0);
    cfg.agent_tokens = None;
    cfg.human_identities = vec!["operator".into()];
    cfg.approval_tools = vec!["task_add".into()];
    cfg.approval_reusable_passes_enabled = true;
    let hub = TestHub::new(cfg);

    // Seed verified agent (`agents` + `agent_tokens`) so `/mcp` resolves a verified
    // `(Agent, agent_id)` principal, and opt `task_add` into the org's reusable-pass allow-list.
    let now = ua_core::time::now();
    let agent_id = ua_store::principals::mint_agent_id().as_str().to_string();
    hub.state
        .hub
        .db()
        .write(|tx| {
            tx.execute(
                "UPDATE orgs SET approval_reusable_pass_tools = '[\"task_add\"]' WHERE id = 'default'",
                [],
            )?;
            tx.execute(
                "INSERT INTO agents (org_id, label, agent_id, created_at, updated_at) \
                 VALUES ('default', 'builder-1', ?1, ?2, ?2)",
                rusqlite::params![agent_id.as_str(), now],
            )?;
            tx.execute(
                "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at) \
                 VALUES ('default', 'builder-1', ?1, ?2)",
                rusqlite::params![digest(TOKEN_A1), now],
            )?;
            Ok(())
        })
        .unwrap();

    // 1. Open HTTP `/mcp` session 1 and call gated `task_add` -> parks with `mcp:<sid1>`.
    let sid1 = mcp_open_on(&hub.app, TOKEN_A1).await;
    let (st1, body1) =
        mcp_call_raw_on(&hub.app, TOKEN_A1, &sid1, 10, "task_add", json!({ "title": "MCP First" })).await;
    assert_eq!(st1, StatusCode::OK, "{body1}");
    let rpc1 = parse_mcp_body(&body1);
    assert_eq!(rpc1["result"]["isError"], json!(true), "expected parked approval error: {rpc1}");
    let text1 = rpc1["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(text1.contains("approval_required"), "{rpc1}");

    let (aid, stored_anchor): (i64, Option<String>) = hub
        .state
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT id, requested_session_anchor FROM approvals WHERE tool = 'task_add' ORDER BY id DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .unwrap();
    let expected_anchor = ua_store::approvals::mcp_session_anchor(&sid1);
    assert_eq!(stored_anchor.as_deref(), Some(expected_anchor.as_str()));
    assert!(
        !stored_anchor.as_deref().unwrap_or("").contains(&sid1),
        "raw MCP session id must never be stored in clear"
    );

    // 2. Human resolves `aid` with `pass_scope = "session"`.
    let op = human_caller();
    let resolved = hub
        .state
        .registry
        .call(
            &hub.state.hub,
            &op,
            "approval_resolve",
            json!({ "id": aid, "decision": "approve", "pass_scope": "session", "pass_max_uses": 3 }),
        )
        .await
        .unwrap();
    assert!(resolved["reusable_pass"]["id"].as_i64().is_some(), "{resolved}");
    assert!(!resolved.to_string().contains("scope_session_key"), "{resolved}");
    assert!(!resolved.to_string().contains(&sid1), "{resolved}");
    assert!(!resolved.to_string().contains(&expected_anchor), "{resolved}");

    // 3. Session 1 calls `task_add` with DIFFERENT arguments over real HTTP `/mcp` -> PASSES!
    let (st2, body2) =
        mcp_call_raw_on(&hub.app, TOKEN_A1, &sid1, 11, "task_add", json!({ "title": "MCP Second Args" }))
            .await;
    assert_eq!(st2, StatusCode::OK, "{body2}");
    let rpc2 = parse_mcp_body(&body2);
    assert!(
        rpc2["result"]["isError"].as_bool() != Some(true),
        "second call on same /mcp session must spend reusable pass: {rpc2}"
    );
    let text2 = rpc2["result"]["content"][0]["text"].as_str().unwrap_or("");
    let task_res: Value = serde_json::from_str(text2).expect("task_add JSON output");
    assert!(task_res["id"].as_i64().is_some(), "{task_res}");

    // 4. Separate HTTP `/mcp` session 2 for the SAME agent MUST NOT spend session 1's pass -> PARKS!
    let sid2 = mcp_open_on(&hub.app, TOKEN_A1).await;
    assert_ne!(sid1, sid2);
    let (st3, body3) =
        mcp_call_raw_on(&hub.app, TOKEN_A1, &sid2, 12, "task_add", json!({ "title": "MCP Other Session" }))
            .await;
    assert_eq!(st3, StatusCode::OK, "{body3}");
    let rpc3 = parse_mcp_body(&body3);
    assert_eq!(
        rpc3["result"]["isError"],
        json!(true),
        "different /mcp session must park a new approval: {rpc3}"
    );
    let text3 = rpc3["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(text3.contains("approval_required"), "{rpc3}");
}

#[tokio::test]
async fn http_approvals_request_with_session_credential_keeps_policy_threshold_one_shot() {
    let dir = tempfile::tempdir().unwrap();
    let policy_path = dir.path().join("policy.yaml");
    std::fs::write(
        &policy_path,
        "rules:\n  - {name: high_task_comment, type: threshold, tool: task_comment, field: params.task_id, max: 1, action: require_approval}\n",
    )
    .unwrap();
    let mut cfg = build_cfg(dir.path().to_path_buf(), 60, 3600);
    cfg.approval_reusable_passes_enabled = true;
    cfg.approval_tools = vec!["task_comment".into(), "computation_execute".into()];
    cfg.policy_file = Some(policy_path);
    let hub = TestHub::new(cfg);

    let agent_id = ua_store::principals::mint_agent_id();
    let now = ua_core::time::now();
    hub.state
        .hub
        .db()
        .write(move |tx| {
            tx.execute(
                "UPDATE orgs SET approval_reusable_pass_tools = '[\"task_comment\",\"computation_execute\"]' \
                 WHERE id = 'default'",
                [],
            )?;
            tx.execute(
                "INSERT INTO agents (org_id, label, agent_id, created_at, updated_at) \
                 VALUES ('default', 'builder-1', ?1, ?2, ?2)",
                rusqlite::params![agent_id.as_str(), now],
            )?;
            tx.execute(
                "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at) \
                 VALUES ('default', 'builder-1', ?1, ?2)",
                rusqlite::params![digest(TOKEN_A1), now],
            )?;
            Ok(())
        })
        .unwrap();

    // Create task 1 (under threshold: id == 1 <= 1) and task 2 (over threshold: id == 2 > 1).
    let op = human_caller();
    let t1 = hub
        .state
        .registry
        .call(&hub.state.hub, &op, "task_add", json!({ "title": "Under Threshold Task" }))
        .await
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    let t2 = hub
        .state
        .registry
        .call(&hub.state.hub, &op, "task_add", json!({ "title": "Over Threshold Task" }))
        .await
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    assert_eq!(t1, 1);
    assert_eq!(t2, 2);

    // Register node once, then mint two real `uas_` session credentials bound to `t2` (over
    // threshold) and `t1` (under threshold).
    let post = |path: &str, token: &str, body: Value| {
        let auth = format!("Bearer {token}");
        let req = post_json(path, &body, &[("authorization", &auth)]);
        let hub_ref = &hub;
        async move {
            let resp = hub_ref.send(req).await;
            let status = resp.status();
            (status, json_body(resp).await)
        }
    };
    let facts = json!({
        "backends": ["acp:claude"],
        "worktree_roots": [{ "path": "/srv/work", "realpath": "/srv/work" }],
        "node_features": ["acp_session_mcp", "session_settings"],
    });
    let (st, v) = post("/api/node/register", TOKEN_A1, json!({ "node": "node-a", "facts": facts })).await;
    assert_eq!(st, StatusCode::OK, "{v}");

    let mut creds = Vec::new();
    for tid in [t2, t1] {
        let ask = json!({
            "node": "node-a",
            "backend": "acp:claude",
            "prompt": format!("work on {tid}"),
            "cwd": "/srv/work/repo",
            "task_id": tid,
        });
        let (st, v) = post("/api/node/dispatch", TOKEN_A2, ask.clone()).await;
        assert_eq!(st, StatusCode::ACCEPTED, "{v}");
        hub.state
            .registry
            .call(
                &hub.state.hub,
                &op,
                "approval_resolve",
                json!({ "id": v["approval_id"], "decision": "approve" }),
            )
            .await
            .unwrap();
        let (st, v) = post("/api/node/dispatch", TOKEN_A2, ask).await;
        assert_eq!(st, StatusCode::CREATED, "{v}");
        let item_id = v["item_id"].as_str().unwrap().to_string();
        let (st, v) = post("/api/node/claim", TOKEN_A1, json!({ "node": "node-a" })).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let (st, v) = post(
            "/api/node/session_credential",
            TOKEN_A1,
            json!({ "node": "node-a", "item_id": item_id, "attempt": 1 }),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{v}");
        creds.push(v["credential"].as_str().unwrap().to_string());
    }
    let cred_over = creds[0].clone();
    let cred_under = creds[1].clone();

    // 1. Session credentials cannot hit `/api/approvals/request` (`session_credential_path`).
    let cred_over_auth = format!("Bearer {cred_over}");
    let resp_cred_api = hub
        .send(post_json(
            "/api/approvals/request",
            &json!({
                "tool": "task_comment",
                "payload": { "action": "append", "params": { "task_id": t2, "body": "over threshold" } },
            }),
            &[("authorization", &cred_over_auth)],
        ))
        .await;
    assert_eq!(resp_cred_api.status(), StatusCode::FORBIDDEN);
    assert_eq!(json_body(resp_cred_api).await["reason_code"], "session_credential_path");

    // 2. Policy threshold enforcement on POST /api/approvals/request as verified agent
    //    `builder-1`, paired with a real HTTP `/mcp` session so the pending row's
    //    `requested_reusable_eligible` bit is exercised end-to-end (no fake anchor):
    //    - Over-threshold (`params.task_id = 2 > 1`) parks with `requested_reusable_eligible = 0`,
    //      never accepts a session anchor even when retried over `/mcp`, and refuses upgrade.
    //    - Under-threshold (`params.task_id = 1 <= 1`, `approval_tools`-only) parks with
    //      `requested_reusable_eligible = 1`, binds the real `/mcp` session anchor on retry,
    //      and upgrades cleanly to a reusable session pass.
    let agent_auth = format!("Bearer {TOKEN_A1}");
    let sid_agent = mcp_open_on(&hub.app, TOKEN_A1).await;

    let over_api_args = json!({ "action": "append", "params": { "task_id": t2, "body": "over via api" } });
    let resp_over_api = hub
        .send(post_json(
            "/api/approvals/request",
            &json!({ "tool": "task_comment", "payload": over_api_args }),
            &[("authorization", &agent_auth)],
        ))
        .await;
    assert_eq!(resp_over_api.status(), StatusCode::ACCEPTED);
    let aid_over_api = json_body(resp_over_api).await["approval_id"].as_i64().unwrap();
    let (over_elig, over_anchor): (i64, Option<String>) = hub
        .state
        .hub
        .db()
        .read(move |c| {
            Ok(c.query_row(
                "SELECT requested_reusable_eligible, requested_session_anchor FROM approvals WHERE id = ?1",
                [aid_over_api],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .unwrap();
    assert_eq!(over_elig, 0, "over-threshold POST /api/approvals/request must be one-shot");
    assert_eq!(over_anchor, None);

    // Retrying the same over-threshold call over a real `/mcp` session still cannot anchor it.
    let (st_over_retry, body_over_retry) =
        mcp_call_raw_on(&hub.app, TOKEN_A1, &sid_agent, 18, "task_comment", over_api_args).await;
    assert_eq!(st_over_retry, StatusCode::OK, "{body_over_retry}");
    let rpc_over_retry = parse_mcp_body(&body_over_retry);
    assert_eq!(rpc_over_retry["result"]["isError"], json!(true), "{rpc_over_retry}");
    let err_over_api = hub
        .state
        .registry
        .call(
            &hub.state.hub,
            &op,
            "approval_resolve",
            json!({ "id": aid_over_api, "decision": "approve", "pass_scope": "session", "pass_max_uses": 3 }),
        )
        .await
        .unwrap_err();
    assert_eq!(err_over_api.reason_code(), Some("reusable_pass_session_unbound"), "{err_over_api:?}");

    let under_api_args = json!({ "action": "append", "params": { "task_id": t1, "body": "under via api" } });
    let resp_under_api = hub
        .send(post_json(
            "/api/approvals/request",
            &json!({ "tool": "task_comment", "payload": under_api_args }),
            &[("authorization", &agent_auth)],
        ))
        .await;
    assert_eq!(resp_under_api.status(), StatusCode::ACCEPTED);
    let aid_under_api = json_body(resp_under_api).await["approval_id"].as_i64().unwrap();
    let (under_elig, under_anchor_before): (i64, Option<String>) = hub
        .state
        .hub
        .db()
        .read(move |c| {
            Ok(c.query_row(
                "SELECT requested_reusable_eligible, requested_session_anchor FROM approvals WHERE id = ?1",
                [aid_under_api],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .unwrap();
    assert_eq!(under_elig, 1, "under-threshold POST /api/approvals/request must be reusable-eligible");
    assert_eq!(under_anchor_before, None);

    // Calling the same under-threshold tool over the real `/mcp` session reuses `aid_under_api`
    // and binds its verified `mcp:` anchor so it upgrades cleanly to a reusable session pass.
    let (st_under_retry, body_under_retry) =
        mcp_call_raw_on(&hub.app, TOKEN_A1, &sid_agent, 19, "task_comment", under_api_args).await;
    assert_eq!(st_under_retry, StatusCode::OK, "{body_under_retry}");
    let rpc_under_retry = parse_mcp_body(&body_under_retry);
    assert_eq!(rpc_under_retry["result"]["isError"], json!(true), "{rpc_under_retry}");
    let ok_under_api = hub
        .state
        .registry
        .call(
            &hub.state.hub,
            &op,
            "approval_resolve",
            json!({ "id": aid_under_api, "decision": "approve", "pass_scope": "session", "pass_max_uses": 3 }),
        )
        .await
        .unwrap();
    assert!(ok_under_api["reusable_pass"]["id"].as_i64().is_some(), "{ok_under_api}");
    assert!(!ok_under_api.to_string().contains("scope_session_key"), "{ok_under_api}");

    // 3. Real `uas_` session credential over HTTP `/mcp`:
    //    - Over-threshold (`task_id = 2 > 1`, policy-gated) parks with NO anchor and refuses
    //      `pass_scope = "session"`.
    //    - Under-threshold (`task_id = 1 <= 1`, `approval_tools`-only) parks with `cred:<id>` and
    //      upgrades cleanly to a reusable session pass (omitting `scope_session_key` from response).
    let sid_over = mcp_open_on(&hub.app, &cred_over).await;
    let (st_over, body_over) = mcp_call_raw_on(
        &hub.app,
        &cred_over,
        &sid_over,
        20,
        "task_comment",
        json!({ "action": "append", "params": { "task_id": t2, "body": "over via mcp cred" } }),
    )
    .await;
    assert_eq!(st_over, StatusCode::OK, "{body_over}");
    let rpc_over = parse_mcp_body(&body_over);
    assert_eq!(rpc_over["result"]["isError"], json!(true), "{rpc_over}");
    let aid_over_mcp: i64 = hub
        .state
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT id FROM approvals WHERE tool = 'task_comment' AND status = 'pending' ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    let err_over_mcp = hub
        .state
        .registry
        .call(
            &hub.state.hub,
            &op,
            "approval_resolve",
            json!({ "id": aid_over_mcp, "decision": "approve", "pass_scope": "session", "pass_max_uses": 3 }),
        )
        .await
        .unwrap_err();
    assert_eq!(err_over_mcp.reason_code(), Some("reusable_pass_session_unbound"), "{err_over_mcp:?}");

    let sid_under = mcp_open_on(&hub.app, &cred_under).await;
    let (st_under, body_under) = mcp_call_raw_on(
        &hub.app,
        &cred_under,
        &sid_under,
        21,
        "task_comment",
        json!({ "action": "append", "params": { "task_id": t1, "body": "under via mcp cred" } }),
    )
    .await;
    assert_eq!(st_under, StatusCode::OK, "{body_under}");
    let rpc_under = parse_mcp_body(&body_under);
    assert_eq!(rpc_under["result"]["isError"], json!(true), "{rpc_under}");
    let aid_under_mcp: i64 = hub
        .state
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT id FROM approvals WHERE tool = 'task_comment' AND status = 'pending' ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    let ok_under = hub
        .state
        .registry
        .call(
            &hub.state.hub,
            &op,
            "approval_resolve",
            json!({ "id": aid_under_mcp, "decision": "approve", "pass_scope": "session", "pass_max_uses": 3 }),
        )
        .await
        .unwrap();
    assert!(ok_under["reusable_pass"]["id"].as_i64().is_some(), "{ok_under}");
    assert!(!ok_under.to_string().contains("scope_session_key"), "{ok_under}");
}
