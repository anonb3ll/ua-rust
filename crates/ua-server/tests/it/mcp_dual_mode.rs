//! End-to-end dual-mode MCP `2025-06-18` + `2026-07-28` tests (task #3363,
//! child of #3317):
//!
//! - Explicit off-switch (`mcp_protocol_2026_enabled = false`) preserves
//!   legacy `2025-06-18` sessionful behavior (`initialize` + `Mcp-Session-Id`)
//!   and fails closed (`400`) on `2026-07-28` requests.
//! - Default dual mode (`mcp_protocol_2026_enabled = true`) serves both
//!   `2025-06-18` sessionful and `2026-07-28` sessionless (`server/discover`,
//!   stateless `tools/list` / `tools/call` with SEP-2243 headers + `_meta`)
//!   simultaneously while failing closed (`400`) on cross-mode header mixing
//!   (`2026-07-28` + `Mcp-Session-Id`), missing/mismatched SEP-2243 headers,
//!   or missing/mismatched `_meta`.
//! - `McpProbeClient::connect` negotiates `2026-07-28` against a default
//!   dual-mode hub and falls back cleanly to `2025-06-18` when the flag is off.

#![cfg(feature = "mcp-server")]

use crate::common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use common::{TestHub, post_json, text_body};
use rmcp::ServerHandler as _;
use rmcp::model::{CacheScope, NumberOrString, ProtocolVersion};
use rmcp::service::{RequestContext, serve_directly};
use secrecy::SecretString;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use ua_core::Config;
use ua_server::{AppState, mcp::UaMcp, router};
use ua_tools::connect_probe::{
    HttpStatusError, MCP_PROTOCOL_2026, MCP_PROTOCOL_LEGACY, McpProbeClient, McpProbeSession,
    parse_tool_call_result,
};
use ua_tools::{Hub, builtin_registry};

const BUILDER_TOKEN: &str = "mcp-dual-mode-builder-token-not-real-012345";

fn dual_mode_config(enable_2026: bool) -> Config {
    let mut cfg = common::config();
    cfg.oauth_enabled = false;
    cfg.enforce_auth = true;
    cfg.mcp_session_resume_ttl_s = 0;
    cfg.mcp_protocol_2026_enabled = enable_2026;
    cfg.agent_tokens = Some(SecretString::from(format!("builder-1:{BUILDER_TOKEN}")));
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

async fn open_legacy_session(hub: &TestHub, token: &str) -> (String, Value) {
    let auth = format!("Bearer {token}");
    let init = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "dual-mode-legacy-test", "version": "0.1" }
        }
    });
    let resp = hub
        .send(post_json(
            "/mcp",
            &init,
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let sid = resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .expect("mcp-session-id header")
        .to_string();
    let init_rpc = parse_mcp_body(&text_body(resp).await);
    assert!(init_rpc.get("error").is_none(), "initialize failed: {init_rpc}");

    let initialized = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
        "params": {}
    });
    let resp2 = hub
        .send(post_json(
            "/mcp",
            &initialized,
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("mcp-session-id", sid.as_str()),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert!(
        resp2.status() == StatusCode::ACCEPTED || resp2.status() == StatusCode::OK,
        "notifications/initialized returned {}",
        resp2.status()
    );
    (sid, init_rpc)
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
                "io.modelcontextprotocol/clientInfo": { "name": "dual-mode-2026-test", "version": "0.1" }
            }
        }
    })
}

fn call_2026_body(id: u64, method: &str, mut params: Value) -> Value {
    if let Some(obj) = params.as_object_mut() {
        obj.insert(
            "_meta".into(),
            json!({
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": { "name": "dual-mode-2026-test", "version": "0.1" }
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

#[tokio::test]
async fn flag_off_accepts_legacy_2025_06_18_and_refuses_2026_07_28() {
    let default_cfg = Config::default();
    assert!(default_cfg.mcp_protocol_2026_enabled, "mcp_protocol_2026_enabled must default to true");

    let hub = TestHub::new(dual_mode_config(false));
    let auth = format!("Bearer {BUILDER_TOKEN}");

    // 1. Legacy 2025-06-18 sessionful handshake + tools/call works unchanged.
    let (sid, init_rpc) = open_legacy_session(&hub, BUILDER_TOKEN).await;
    assert_eq!(init_rpc["result"]["protocolVersion"], "2025-06-18");

    let call = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "profile_status", "arguments": {} }
    });
    let resp = hub
        .send(post_json(
            "/mcp",
            &call,
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("mcp-session-id", sid.as_str()),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let rpc = parse_mcp_body(&text_body(resp).await);
    let ps = parse_tool_call_result(&rpc, "profile_status").unwrap();
    assert_eq!(ps["identity"], "builder-1");

    // 2. Legacy initialize requesting 2026-07-28 (without 2026 header) negotiates <= 2025-11-25.
    let init_high = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "initialize",
        "params": {
            "protocolVersion": "2026-07-28",
            "capabilities": {},
            "clientInfo": { "name": "downgrade-check", "version": "0.1" }
        }
    });
    let resp = hub
        .send(post_json(
            "/mcp",
            &init_high,
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let negotiated = parse_mcp_body(&text_body(resp).await);
    assert_eq!(negotiated["result"]["protocolVersion"], "2025-11-25");

    // 3. 2026-07-28 server/discover is refused with 400 (-32022 UNSUPPORTED_PROTOCOL_VERSION).
    let resp = hub
        .send(post_json(
            "/mcp",
            &discover_2026_body(4),
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("mcp-protocol-version", "2026-07-28"),
                ("mcp-method", "server/discover"),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let err_rpc = parse_mcp_body(&text_body(resp).await);
    assert_eq!(err_rpc["error"]["code"], -32022, "expected UNSUPPORTED_PROTOCOL_VERSION: {err_rpc}");
    let supported: Vec<&str> = err_rpc["error"]["data"]["supported"]
        .as_array()
        .expect("supported versions list")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(!supported.contains(&"2026-07-28"), "2026-07-28 must not be advertised: {supported:?}");
    assert!(supported.contains(&"2025-11-25"));

    // 4. 2026-07-28 direct tools/list and tools/call are refused with 400.
    let resp = hub
        .send(post_json(
            "/mcp",
            &call_2026_body(5, "tools/list", json!({})),
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("mcp-protocol-version", "2026-07-28"),
                ("mcp-method", "tools/list"),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 5. Cross-mode 2026-07-28 + Mcp-Session-Id is refused with 400 (-32020 HEADER_MISMATCH).
    let resp = hub
        .send(post_json(
            "/mcp",
            &call_2026_body(6, "tools/list", json!({})),
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("mcp-protocol-version", "2026-07-28"),
                ("mcp-method", "tools/list"),
                ("mcp-session-id", sid.as_str()),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let mix_err = parse_mcp_body(&text_body(resp).await);
    assert_eq!(mix_err["error"]["code"], -32020, "expected HEADER_MISMATCH: {mix_err}");
}

#[tokio::test]
async fn enabled_dual_mode_serves_legacy_and_2026_07_28_simultaneously() {
    let hub = TestHub::new(dual_mode_config(true));
    let auth = format!("Bearer {BUILDER_TOKEN}");

    // 1. Open a legacy 2025-06-18 session.
    let (sid, init_rpc) = open_legacy_session(&hub, BUILDER_TOKEN).await;
    assert_eq!(init_rpc["result"]["protocolVersion"], "2025-06-18");

    // 2. Run 2026-07-28 server/discover without any session ID.
    let resp = hub
        .send(post_json(
            "/mcp",
            &discover_2026_body(10),
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("mcp-protocol-version", "2026-07-28"),
                ("mcp-method", "server/discover"),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        resp.headers().get("mcp-session-id").is_none(),
        "2026-07-28 server/discover must not emit Mcp-Session-Id"
    );
    let disc_rpc = parse_mcp_body(&text_body(resp).await);
    assert!(disc_rpc.get("error").is_none(), "discover error: {disc_rpc}");
    let res = &disc_rpc["result"];
    assert_eq!(res["resultType"], "complete");
    assert_eq!(res["cacheScope"], "private");
    assert_eq!(res["ttlMs"], 300_000, "ttlMs must be numeric 300_000: {res}");
    assert!(res["ttlMs"].is_u64(), "ttlMs must be a JSON integer: {res}");
    let versions: Vec<&str> = res["supportedVersions"]
        .as_array()
        .expect("supportedVersions array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(versions.contains(&"2025-06-18"));
    assert!(versions.contains(&"2025-11-25"));
    assert!(versions.contains(&"2026-07-28"));
    assert!(res["capabilities"]["tools"].is_object());
    assert!(res["capabilities"]["resources"].is_object());
    assert!(res["capabilities"]["prompts"].is_object());
    assert!(res["instructions"].as_str().is_some_and(|s| !s.is_empty()));
    assert_eq!(res["_meta"]["io.modelcontextprotocol/serverInfo"]["name"], "ua-rust");
    assert_eq!(res["_meta"]["io.modelcontextprotocol/serverInfo"]["version"], env!("CARGO_PKG_VERSION"));

    // 3. Stateless 2026-07-28 tools/list without handshake.
    let resp = hub
        .send(post_json(
            "/mcp",
            &call_2026_body(11, "tools/list", json!({})),
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("mcp-protocol-version", "2026-07-28"),
                ("mcp-method", "tools/list"),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get("mcp-session-id").is_none());
    let list_rpc = parse_mcp_body(&text_body(resp).await);
    let tools = list_rpc["result"]["tools"].as_array().expect("tools list");
    assert!(tools.iter().any(|t| t["name"] == "profile_status"));

    // 4. Stateless 2026-07-28 tools/call with SEP-2243 Mcp-Method + Mcp-Name.
    let resp = hub
        .send(post_json(
            "/mcp",
            &call_2026_body(12, "tools/call", json!({ "name": "profile_status", "arguments": {} })),
            &[
                ("authorization", auth.as_str()),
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
    let call_rpc = parse_mcp_body(&text_body(resp).await);
    let ps = parse_tool_call_result(&call_rpc, "profile_status").unwrap();
    assert_eq!(ps["identity"], "builder-1");

    // 5. Legacy 2025-06-18 session still works concurrently on the same hub.
    let legacy_call = json!({
        "jsonrpc": "2.0",
        "id": 13,
        "method": "tools/call",
        "params": { "name": "profile_status", "arguments": {} }
    });
    let resp = hub
        .send(post_json(
            "/mcp",
            &legacy_call,
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("mcp-session-id", sid.as_str()),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let legacy_rpc = parse_mcp_body(&text_body(resp).await);
    let legacy_ps = parse_tool_call_result(&legacy_rpc, "profile_status").unwrap();
    assert_eq!(legacy_ps["identity"], "builder-1");
}

#[tokio::test]
async fn enabled_dual_mode_fails_closed_on_cross_mode_and_malformed_headers_or_meta() {
    let hub = TestHub::new(dual_mode_config(true));
    let auth = format!("Bearer {BUILDER_TOKEN}");
    let (sid, _) = open_legacy_session(&hub, BUILDER_TOKEN).await;

    // 1. Cross-mode 2026-07-28 + Mcp-Session-Id fails closed (400 / -32020) on POST, GET, DELETE.
    for (method, body) in [
        (Method::POST, Body::from(call_2026_body(20, "tools/list", json!({})).to_string())),
        (Method::GET, Body::empty()),
        (Method::DELETE, Body::empty()),
    ] {
        let mut req = Request::builder()
            .method(method.clone())
            .uri("/mcp")
            .header("authorization", auth.as_str())
            .header("mcp-protocol-version", "2026-07-28")
            .header("mcp-session-id", sid.as_str())
            .header("host", "localhost");
        if method == Method::POST {
            req = req
                .header("content-type", "application/json")
                .header("accept", "application/json, text/event-stream")
                .header("mcp-method", "tools/list");
        } else if method == Method::GET {
            req = req.header("accept", "text/event-stream");
        }
        let resp = hub.send(req.body(body).unwrap()).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{method} cross-mode must 400");
        let rpc = parse_mcp_body(&text_body(resp).await);
        assert_eq!(rpc["error"]["code"], -32020, "{method} cross-mode error: {rpc}");
    }

    // 2. Conflicting duplicate MCP-Protocol-Version headers -> 400 / -32020.
    let req = Request::post("/mcp")
        .header("content-type", "application/json")
        .header("authorization", auth.as_str())
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2025-06-18")
        .header("mcp-protocol-version", "2026-07-28")
        .header("mcp-method", "tools/list")
        .header("host", "localhost")
        .body(Body::from(call_2026_body(21, "tools/list", json!({})).to_string()))
        .unwrap();
    let resp = hub.send(req).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(parse_mcp_body(&text_body(resp).await)["error"]["code"], -32020);

    // 3. Missing Mcp-Method header on 2026-07-28 -> 400 / -32020.
    let resp = hub
        .send(post_json(
            "/mcp",
            &call_2026_body(22, "tools/list", json!({})),
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("mcp-protocol-version", "2026-07-28"),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(parse_mcp_body(&text_body(resp).await)["error"]["code"], -32020);

    // 4. Mismatched Mcp-Method header -> 400 / -32020.
    let resp = hub
        .send(post_json(
            "/mcp",
            &call_2026_body(23, "tools/list", json!({})),
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("mcp-protocol-version", "2026-07-28"),
                ("mcp-method", "tools/call"),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(parse_mcp_body(&text_body(resp).await)["error"]["code"], -32020);

    // 5. Missing Mcp-Name header on 2026-07-28 tools/call -> 400 / -32020.
    let resp = hub
        .send(post_json(
            "/mcp",
            &call_2026_body(24, "tools/call", json!({ "name": "profile_status", "arguments": {} })),
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("mcp-protocol-version", "2026-07-28"),
                ("mcp-method", "tools/call"),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(parse_mcp_body(&text_body(resp).await)["error"]["code"], -32020);

    // 6. Mismatched Mcp-Name header on 2026-07-28 tools/call -> 400 / -32020.
    let resp = hub
        .send(post_json(
            "/mcp",
            &call_2026_body(25, "tools/call", json!({ "name": "profile_status", "arguments": {} })),
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("mcp-protocol-version", "2026-07-28"),
                ("mcp-method", "tools/call"),
                ("mcp-name", "task_list"),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(parse_mcp_body(&text_body(resp).await)["error"]["code"], -32020);

    // 7. Missing _meta completely on 2026-07-28 tools/list -> 400 / -32602.
    let no_meta = json!({
        "jsonrpc": "2.0",
        "id": 26,
        "method": "tools/list",
        "params": {}
    });
    let resp = hub
        .send(post_json(
            "/mcp",
            &no_meta,
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("mcp-protocol-version", "2026-07-28"),
                ("mcp-method", "tools/list"),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(parse_mcp_body(&text_body(resp).await)["error"]["code"], -32602);

    // 8. Missing _meta.clientCapabilities on 2026-07-28 tools/list -> 400 / -32602.
    let partial_meta = json!({
        "jsonrpc": "2.0",
        "id": 27,
        "method": "tools/list",
        "params": {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28"
            }
        }
    });
    let resp = hub
        .send(post_json(
            "/mcp",
            &partial_meta,
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("mcp-protocol-version", "2026-07-28"),
                ("mcp-method", "tools/list"),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(parse_mcp_body(&text_body(resp).await)["error"]["code"], -32602);

    // 9. Header vs _meta protocolVersion mismatch -> 400 / -32020.
    let mismatched_meta = json!({
        "jsonrpc": "2.0",
        "id": 28,
        "method": "tools/list",
        "params": {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2025-06-18",
                "io.modelcontextprotocol/clientCapabilities": {}
            }
        }
    });
    let resp = hub
        .send(post_json(
            "/mcp",
            &mismatched_meta,
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("mcp-protocol-version", "2026-07-28"),
                ("mcp-method", "tools/list"),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(parse_mcp_body(&text_body(resp).await)["error"]["code"], -32020);

    // 10. DELETE /mcp on 2026-07-28 (without session ID) -> 405 Method Not Allowed.
    let del_req = Request::delete("/mcp")
        .header("authorization", auth.as_str())
        .header("mcp-protocol-version", "2026-07-28")
        .header("host", "localhost")
        .body(Body::empty())
        .unwrap();
    let resp = hub.send(del_req).await;
    assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
}

async fn spawn_http_hub(enable_2026: bool) -> (String, CancellationToken, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = dual_mode_config(enable_2026);
    let hub = Hub::in_memory(cfg).unwrap();
    let state = AppState::new(hub, Arc::new(builtin_registry()));
    let ct = CancellationToken::new();
    let app = router(state, ct.clone());
    let shutdown = ct.clone();
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move { shutdown.cancelled().await })
            .await;
    });
    (format!("http://{addr}/mcp"), ct, task)
}

#[tokio::test]
async fn mcp_probe_client_dual_mode_against_legacy_only_and_2026_enabled_hubs() {
    // Hub A: flag off (mcp_protocol_2026_enabled = false) -> McpProbeClient falls back to 2025-06-18.
    let (legacy_url, legacy_ct, legacy_task) = spawn_http_hub(false).await;
    let mut legacy_client =
        McpProbeClient::new(&legacy_url, Some(SecretString::from(BUILDER_TOKEN.to_string()))).unwrap();
    let legacy_session = legacy_client.connect("0.1.1-test").await.unwrap();
    match &legacy_session {
        McpProbeSession::Legacy { protocol_version, session_id } => {
            assert_eq!(protocol_version, MCP_PROTOCOL_LEGACY);
            assert!(!session_id.is_empty());
        }
        other => panic!("expected legacy fallback against flag-off hub, got {other:?}"),
    }
    let list_rpc = legacy_client.rpc("tools/list", json!({})).await.unwrap();
    assert!(list_rpc["result"]["tools"].as_array().is_some_and(|a| !a.is_empty()));
    let call_rpc =
        legacy_client.rpc("tools/call", json!({ "name": "profile_status", "arguments": {} })).await.unwrap();
    let ps = parse_tool_call_result(&call_rpc, "profile_status").unwrap();
    assert_eq!(ps["identity"], "builder-1");
    legacy_ct.cancel();
    let _ = legacy_task.await;

    // Hub B: default dual mode (mcp_protocol_2026_enabled = true) -> McpProbeClient uses stateless 2026-07-28.
    let (modern_url, modern_ct, modern_task) = spawn_http_hub(true).await;
    let mut modern_client =
        McpProbeClient::new(&modern_url, Some(SecretString::from(BUILDER_TOKEN.to_string()))).unwrap();
    let modern_session = modern_client.connect("0.1.1-test").await.unwrap();
    match &modern_session {
        McpProbeSession::Stateless2026 { supported_versions, ttl_ms, cache_scope } => {
            assert!(supported_versions.iter().any(|v| v == MCP_PROTOCOL_2026));
            assert_eq!(*ttl_ms, Some(300_000));
            assert_eq!(cache_scope.as_deref(), Some("private"));
        }
        other => panic!("expected Stateless2026 against dual-mode hub, got {other:?}"),
    }
    assert_eq!(modern_session.protocol_version(), MCP_PROTOCOL_2026);
    assert_eq!(modern_session.session_id(), None);
    let list_rpc = modern_client.rpc("tools/list", json!({})).await.unwrap();
    assert!(list_rpc["result"]["tools"].as_array().is_some_and(|a| !a.is_empty()));
    let call_rpc =
        modern_client.rpc("tools/call", json!({ "name": "profile_status", "arguments": {} })).await.unwrap();
    let ps = parse_tool_call_result(&call_rpc, "profile_status").unwrap();
    assert_eq!(ps["identity"], "builder-1");

    // Auth failure (401) must be surfaced directly, not masked by fallback.
    let mut bad_auth_client =
        McpProbeClient::new(&modern_url, Some(SecretString::from("wrong-token".to_string()))).unwrap();
    let err = bad_auth_client.connect("0.1.1-test").await.expect_err("bad bearer must fail");
    let http_err = err.downcast_ref::<HttpStatusError>().expect("HttpStatusError");
    assert_eq!(http_err.status, 401);

    modern_ct.cancel();
    let _ = modern_task.await;
}

#[tokio::test]
async fn stdio_discover_fails_closed_after_second_organization_is_created() {
    let hub = Hub::in_memory(dual_mode_config(true)).unwrap();
    let state = AppState::new(hub, Arc::new(builtin_registry()));

    let (transport, _client) = tokio::io::duplex(4096);
    let service = serve_directly(UaMcp::stdio(state.clone(), Some("local".into())), transport, None);

    let res1 = service
        .service()
        .discover(RequestContext::new(NumberOrString::Number(1), service.peer().clone()))
        .await
        .expect("single-org stdio discover must succeed");
    assert_eq!(res1.cache_scope, CacheScope::Private);
    assert_eq!(res1.ttl_ms, 300_000);
    assert!(res1.supported_versions.contains(&ProtocolVersion::V_2026_07_28));

    // Add a second organization while the stdio server is live: discover must now fail closed.
    state
        .hub
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                 VALUES ('org-second', 'org-second', 'Second Org', 'active', '[]', '2026-12-27T00:00:00Z')",
                [],
            )?;
            Ok(())
        })
        .unwrap();

    let err = service
        .service()
        .discover(RequestContext::new(NumberOrString::Number(2), service.peer().clone()))
        .await
        .expect_err("multi-org stdio discover must fail closed");
    assert!(
        err.message.contains("organization") || err.data.is_some(),
        "expected multi-org refusal error, got: {err:?}"
    );

    service.cancel().await.unwrap();
}
