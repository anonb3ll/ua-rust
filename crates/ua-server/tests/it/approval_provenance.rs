//! End-to-end transport, API, UI, and MCP (HTTP, resumed session, and stdio)
//! tests for `#3186` Slice 1: client-asserted caller provenance on approvals
//! (`docs/approvals.md` §3).

use crate::common;

use axum::http::StatusCode;
#[cfg(feature = "mcp-server")]
use common::text_body;
use common::{TestHub, get, json_body, post_json};
use secrecy::SecretString;
use serde_json::json;
use ua_core::Config;

const BUILDER_A: &str = "prov-builder-a-token-not-real-0123456789";
const BUILDER_B: &str = "prov-builder-b-token-not-real-0123456789";
const OPERATOR: &str = "prov-operator-token-not-real-0123456789";

fn test_config() -> Config {
    let mut cfg = common::config();
    cfg.oauth_enabled = false;
    cfg.approval_tools = vec!["task_add".into()];
    cfg.profiles.insert("builder-1".into(), "developer".into());
    cfg.profiles.insert("operator".into(), "coordinator".into());
    cfg.agent_tokens = Some(SecretString::from(format!("builder-1:{BUILDER_A},operator:{OPERATOR}")));
    cfg
}

fn seed_org_b(hub: &TestHub) {
    let hash = ua_tools::families::tokens::digest(BUILDER_B);
    hub.state
        .hub
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                 VALUES ('org-b', 'org-b', 'Org B', 'active', '[\"developer\"]', '2026-01-01T00:00:00+00:00')",
                [],
            )?;
            tx.execute(
                "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at) \
                 VALUES ('org-b', 'builder-b', ?1, '2026-01-01T00:00:00+00:00')",
                [hash],
            )?;
            Ok(())
        })
        .unwrap();
}

#[tokio::test]
async fn http_headers_user_agent_isolation_cross_org_and_ui_display() {
    let hub = TestHub::new(test_config());
    seed_org_b(&hub);
    let auth_a = format!("Bearer {BUILDER_A}");

    // 1. Explicit X-UA-* headers (plus X-UA-Process-Hint which MUST be ignored).
    let resp1 = hub
        .send(post_json(
            "/api/tools/task_add",
            &json!({ "title": "http header task" }),
            &[
                ("authorization", &auth_a),
                ("x-ua-client", "My IDE Client"),
                ("x-ua-client-version", "2.3.4"),
                ("x-ua-harness", "cursor"),
                ("x-ua-process-hint", "/srv/private-process/bin/should-never-appear"),
            ],
        ))
        .await;
    assert_eq!(resp1.status(), StatusCode::ACCEPTED);
    let body1 = json_body(resp1).await;
    let id1 = body1["approval_id"].as_i64().expect("approval_id");

    // Same-org GET /api/approvals/{id} returns caller_provenance without process_hint.
    let detail_ok = hub.send(get(&format!("/api/approvals/{id1}"), None, Some(OPERATOR))).await;
    assert_eq!(detail_ok.status(), StatusCode::OK);
    let d1 = json_body(detail_ok).await;
    assert_eq!(d1["caller_provenance"]["source"], "http_header");
    assert_eq!(d1["caller_provenance"]["client_name"], "My-IDE-Client");
    assert_eq!(d1["caller_provenance"]["client_version"], "2.3.4");
    assert_eq!(d1["caller_provenance"]["harness"], "cursor");
    assert!(!d1.to_string().contains("should-never-appear"), "X-UA-Process-Hint leaked: {d1}");

    // Cross-org caller receives 404 (never sees another org's approval or provenance).
    let detail_cross = hub.send(get(&format!("/api/approvals/{id1}"), None, Some(BUILDER_B))).await;
    assert_eq!(detail_cross.status(), StatusCode::NOT_FOUND);

    // 2. Next request on same router/token with User-Agent fallback and NO X-UA-* headers:
    // proves fallback AND zero carry-over of prior harness.
    let resp2 = hub
        .send(post_json(
            "/api/tools/task_add",
            &json!({ "title": "user-agent fallback task" }),
            &[("authorization", &auth_a), ("user-agent", "CustomAgent/3.2.1 (Linux x86_64)")],
        ))
        .await;
    assert_eq!(resp2.status(), StatusCode::ACCEPTED);
    let id2 = json_body(resp2).await["approval_id"].as_i64().unwrap();
    let d2 = json_body(hub.send(get(&format!("/api/approvals/{id2}"), None, Some(OPERATOR))).await).await;
    assert_eq!(d2["caller_provenance"]["source"], "http_user_agent");
    assert_eq!(d2["caller_provenance"]["client_name"], "CustomAgent");
    assert_eq!(d2["caller_provenance"]["client_version"], "3.2.1");
    assert!(d2["caller_provenance"].get("harness").is_none(), "harness carried over: {d2}");

    // 3. Third request with NO provenance headers and NO User-Agent: stored as null, never internal.
    let resp3 = hub
        .send(post_json(
            "/api/tools/task_add",
            &json!({ "title": "no provenance task" }),
            &[("authorization", &auth_a)],
        ))
        .await;
    assert_eq!(resp3.status(), StatusCode::ACCEPTED);
    let id3 = json_body(resp3).await["approval_id"].as_i64().unwrap();
    let d3 = json_body(hub.send(get(&format!("/api/approvals/{id3}"), None, Some(OPERATOR))).await).await;
    assert!(d3["caller_provenance"].is_null(), "expected null provenance: {d3}");

    // 4. Legacy Control Center UI paths (/ui/inbox and /ui/approvals/{id}) 302-redirect
    // to the React Approvals routes, and GET /api/approvals returns client-asserted
    // provenance without process_hint (and null, never internal, when absent).
    let cookie = hub.sign_in("operator").await;
    let inbox_resp = hub.send(get("/ui/inbox", Some(&cookie), None)).await;
    assert_eq!(inbox_resp.status(), StatusCode::FOUND);
    assert_eq!(inbox_resp.headers()[axum::http::header::LOCATION], "/ui/app/approvals");

    let detail_redir = hub.send(get(&format!("/ui/approvals/{id1}"), Some(&cookie), None)).await;
    assert_eq!(detail_redir.status(), StatusCode::FOUND);
    assert_eq!(detail_redir.headers()[axum::http::header::LOCATION], format!("/ui/app/approvals/{id1}"));

    let list = json_body(hub.send(get("/api/approvals", Some(&cookie), None)).await).await;
    let pending = list["pending"].as_array().expect("pending array");
    let row1 = pending.iter().find(|r| r["id"] == id1).expect("id1 in list");
    assert_eq!(row1["caller_provenance"]["source"], "http_header");
    assert_eq!(row1["caller_provenance"]["client_name"], "My-IDE-Client");
    assert_eq!(row1["caller_provenance"]["client_version"], "2.3.4");
    assert_eq!(row1["caller_provenance"]["harness"], "cursor");
    assert!(!list.to_string().contains("should-never-appear"), "process hint leaked into /api/approvals");
    let row3 = pending.iter().find(|r| r["id"] == id3).expect("id3 in list");
    assert!(row3["caller_provenance"].is_null(), "missing provenance must stay null, never internal: {row3}");
}

#[cfg(feature = "mcp-server")]
fn parse_mcp_body(body: &str) -> serde_json::Value {
    let trimmed = body.trim();
    if trimmed.starts_with('{') {
        return serde_json::from_str(trimmed).unwrap_or_else(|e| panic!("invalid JSON ({e}): {body}"));
    }
    for line in trimmed.lines() {
        if let Some(data) = line.strip_prefix("data:").map(str::trim)
            && data.starts_with('{')
        {
            return serde_json::from_str(data).unwrap_or_else(|e| panic!("invalid SSE JSON ({e}): {body}"));
        }
    }
    panic!("no JSON-RPC payload in /mcp response: {body:?}");
}

#[cfg(feature = "mcp-server")]
fn latest_approval_id_for_title(hub: &ua_tools::Hub, title: &str) -> i64 {
    let needle = format!("%{title}%");
    hub.db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT id FROM approvals WHERE org_id = ?1 AND payload LIKE ?2 ORDER BY id DESC LIMIT 1",
                rusqlite::params![ua_core::DEFAULT_ORG, needle],
                |r| r.get(0),
            )?)
        })
        .unwrap()
}

#[cfg(feature = "mcp-server")]
#[tokio::test]
async fn mcp_http_captures_client_info_survives_resumption_and_isolates_per_request_harness() {
    use std::time::Duration;

    use ua_core::{DEFAULT_ORG, ProvenanceSource};

    let mut cfg = test_config();
    cfg.mcp_session_idle_timeout_s = 1;
    cfg.mcp_session_resume_ttl_s = 3600;
    let hub = TestHub::new(cfg);
    let auth = format!("Bearer {BUILDER_A}");

    // 1. Initialize MCP session with clientInfo.
    let init = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "Claude Code", "version": "2.4.0" }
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
    assert_eq!(resp.status(), StatusCode::OK);
    let sid = resp.headers().get("mcp-session-id").unwrap().to_str().unwrap().to_string();
    let init_json = parse_mcp_body(&text_body(resp).await);
    assert!(init_json.get("error").is_none(), "{init_json}");

    let initialized = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
        "params": {}
    });
    let resp_init = hub
        .send(post_json(
            "/mcp",
            &initialized,
            &[
                ("authorization", &auth),
                ("accept", "application/json, text/event-stream"),
                ("mcp-session-id", &sid),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert!(resp_init.status() == StatusCode::ACCEPTED || resp_init.status() == StatusCode::OK);

    // 2. Call 1 WITH X-UA-Harness: antigravity -> parks approval with clientInfo + harness.
    let call1 = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "task_add", "arguments": { "title": "mcp-http-call-1" } }
    });
    let r1 = hub
        .send(post_json(
            "/mcp",
            &call1,
            &[
                ("authorization", &auth),
                ("accept", "application/json, text/event-stream"),
                ("mcp-session-id", &sid),
                ("x-ua-harness", "antigravity"),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert_eq!(r1.status(), StatusCode::OK);
    let rpc1 = parse_mcp_body(&text_body(r1).await);
    assert!(rpc1.get("error").is_none(), "call 1 JSON-RPC error: {rpc1}");
    assert_eq!(rpc1["result"]["isError"], json!(true), "call 1 expected tool error: {rpc1}");
    assert_eq!(
        rpc1["result"]["structuredContent"]["error"],
        json!("approval_required"),
        "call 1 expected approval_required: {rpc1}"
    );
    let id1 = rpc1["result"]["structuredContent"]["approval_id"].as_i64().expect("call 1 approval_id");
    assert_eq!(id1, latest_approval_id_for_title(&hub.state.hub, "mcp-http-call-1"));
    let row1 = hub.state.hub.db().read(|c| ua_tools::approvals::get(c, DEFAULT_ORG, id1)).unwrap();
    let p1 = row1.caller_provenance.expect("call 1 provenance");
    assert_eq!(p1.source, ProvenanceSource::McpClientInfo);
    assert_eq!(p1.client_name, "Claude-Code");
    assert_eq!(p1.client_version.as_deref(), Some("2.4.0"));
    assert_eq!(p1.harness.as_deref(), Some("antigravity"));

    // 3. Call 2 on the SAME MCP session WITHOUT X-UA-Harness -> keeps clientInfo, harness is None.
    let call2 = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "task_add", "arguments": { "title": "mcp-http-call-2" } }
    });
    let r2 = hub
        .send(post_json(
            "/mcp",
            &call2,
            &[
                ("authorization", &auth),
                ("accept", "application/json, text/event-stream"),
                ("mcp-session-id", &sid),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert_eq!(r2.status(), StatusCode::OK);
    let rpc2 = parse_mcp_body(&text_body(r2).await);
    assert!(rpc2.get("error").is_none(), "call 2 JSON-RPC error: {rpc2}");
    assert_eq!(rpc2["result"]["isError"], json!(true), "call 2 expected tool error: {rpc2}");
    assert_eq!(
        rpc2["result"]["structuredContent"]["error"],
        json!("approval_required"),
        "call 2 expected approval_required: {rpc2}"
    );
    let id2 = rpc2["result"]["structuredContent"]["approval_id"].as_i64().expect("call 2 approval_id");
    assert_eq!(id2, latest_approval_id_for_title(&hub.state.hub, "mcp-http-call-2"));
    let row2 = hub.state.hub.db().read(|c| ua_tools::approvals::get(c, DEFAULT_ORG, id2)).unwrap();
    let p2 = row2.caller_provenance.expect("call 2 provenance");
    assert_eq!(p2.source, ProvenanceSource::McpClientInfo);
    assert_eq!(p2.client_name, "Claude-Code");
    assert_eq!(p2.client_version.as_deref(), Some("2.4.0"));
    assert_eq!(p2.harness, None, "X-UA-Harness must not carry over to next request on same MCP session");

    // 4. Wait past the 1s idle timeout so LocalSessionManager evicts the worker, then send
    // Call 3 on the same session (transparent resume via McpSessionRegistry).
    tokio::time::sleep(Duration::from_millis(1400)).await;
    let call3 = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": { "name": "task_add", "arguments": { "title": "mcp-http-resumed-call-3" } }
    });
    let r3 = hub
        .send(post_json(
            "/mcp",
            &call3,
            &[
                ("authorization", &auth),
                ("accept", "application/json, text/event-stream"),
                ("mcp-session-id", &sid),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert_eq!(r3.status(), StatusCode::OK);
    let rpc3 = parse_mcp_body(&text_body(r3).await);
    assert!(rpc3.get("error").is_none(), "call 3 JSON-RPC error: {rpc3}");
    assert_eq!(rpc3["result"]["isError"], json!(true), "call 3 expected tool error: {rpc3}");
    assert_eq!(
        rpc3["result"]["structuredContent"]["error"],
        json!("approval_required"),
        "call 3 expected approval_required: {rpc3}"
    );
    let id3 = rpc3["result"]["structuredContent"]["approval_id"].as_i64().expect("call 3 approval_id");
    assert_eq!(id3, latest_approval_id_for_title(&hub.state.hub, "mcp-http-resumed-call-3"));
    let row3 = hub.state.hub.db().read(|c| ua_tools::approvals::get(c, DEFAULT_ORG, id3)).unwrap();
    let p3 = row3.caller_provenance.expect("resumed session must preserve clientInfo provenance");
    assert_eq!(p3.source, ProvenanceSource::McpClientInfo);
    assert_eq!(p3.client_name, "Claude-Code");
    assert_eq!(p3.client_version.as_deref(), Some("2.4.0"));
    assert_eq!(p3.harness, None);
}

#[cfg(feature = "mcp-server")]
#[tokio::test]
async fn mcp_stdio_captures_client_info_and_leaves_missing_peer_info_null() {
    use std::sync::Arc;

    use rmcp::ServerHandler;
    use rmcp::model::{
        CallToolRequestParams, CallToolResponse, ClientCapabilities, Implementation, InitializeRequestParams,
        NumberOrString,
    };
    use rmcp::service::{RequestContext, serve_directly};
    use ua_core::{DEFAULT_ORG, ProvenanceSource};
    use ua_server::AppState;
    use ua_server::mcp::UaMcp;
    use ua_tools::{Hub, builtin_registry};

    let mut cfg = test_config();
    cfg.enforce_auth = false;
    let hub = Hub::in_memory(cfg).unwrap();
    let state = AppState::new(hub.clone(), Arc::new(builtin_registry()));

    // 1. Stdio session with clientInfo records mcp_client_info provenance.
    let (transport, _client) = tokio::io::duplex(4096);
    let peer_info = InitializeRequestParams::new(
        ClientCapabilities::default(),
        Implementation::new("Codex CLI", "0.9.1"),
    );
    let service =
        serve_directly(UaMcp::stdio(state.clone(), Some("local-dev".into())), transport, Some(peer_info));
    let args = json!({ "title": "stdio-with-peer-info" }).as_object().unwrap().clone();
    let res1 = service
        .service()
        .call_tool(
            CallToolRequestParams::new("task_add").with_arguments(args),
            RequestContext::new(NumberOrString::Number(1), service.peer().clone()),
        )
        .await
        .expect("stdio call 1 returned Err");
    let CallToolResponse::Complete(r1) = res1 else {
        panic!("stdio call 1 expected Complete response, got {res1:?}");
    };
    assert_eq!(r1.is_error, Some(true), "stdio call 1 expected tool error: {r1:?}");
    let sc1 = r1.structured_content.as_ref().expect("stdio call 1 structured_content");
    assert_eq!(sc1["error"], json!("approval_required"), "stdio call 1 expected approval_required: {sc1}");
    let id1 = sc1["approval_id"].as_i64().expect("stdio call 1 approval_id");
    assert_eq!(id1, latest_approval_id_for_title(&hub, "stdio-with-peer-info"));
    let row1 = hub.db().read(|c| ua_tools::approvals::get(c, DEFAULT_ORG, id1)).unwrap();
    let p1 = row1.caller_provenance.expect("stdio clientInfo provenance");
    assert_eq!(p1.source, ProvenanceSource::McpClientInfo);
    assert_eq!(p1.client_name, "Codex-CLI");
    assert_eq!(p1.client_version.as_deref(), Some("0.9.1"));
    assert_eq!(p1.harness, None);
    service.cancel().await.unwrap();

    // 2. Stdio session without peerInfo stores NULL (never defaults to internal).
    let (transport2, _client2) = tokio::io::duplex(4096);
    let service2 = serve_directly(UaMcp::stdio(state, Some("local-dev".into())), transport2, None);
    let args2 = json!({ "title": "stdio-without-peer-info" }).as_object().unwrap().clone();
    let res2 = service2
        .service()
        .call_tool(
            CallToolRequestParams::new("task_add").with_arguments(args2),
            RequestContext::new(NumberOrString::Number(2), service2.peer().clone()),
        )
        .await
        .expect("stdio call 2 returned Err");
    let CallToolResponse::Complete(r2) = res2 else {
        panic!("stdio call 2 expected Complete response, got {res2:?}");
    };
    assert_eq!(r2.is_error, Some(true), "stdio call 2 expected tool error: {r2:?}");
    let sc2 = r2.structured_content.as_ref().expect("stdio call 2 structured_content");
    assert_eq!(sc2["error"], json!("approval_required"), "stdio call 2 expected approval_required: {sc2}");
    let id2 = sc2["approval_id"].as_i64().expect("stdio call 2 approval_id");
    assert_eq!(id2, latest_approval_id_for_title(&hub, "stdio-without-peer-info"));
    let row2 = hub.db().read(|c| ua_tools::approvals::get(c, DEFAULT_ORG, id2)).unwrap();
    assert_eq!(row2.caller_provenance, None, "missing stdio peerInfo must stay None, never internal");
    service2.cancel().await.unwrap();
}
