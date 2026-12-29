//! End-to-end integration tests for MCP `2026-07-28` MRTR `input_required`
//! approval transport (SEP-2322, Slice S3, task #3381).

#![cfg(feature = "mcp-server")]

use crate::common;

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{post_json, text_body};
use rusqlite::params;
use secrecy::SecretString;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use ua_core::identity::Transport;
use ua_core::time::Clock;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile};
use ua_server::mcp_mrtr::{INVALID_REQUEST_STATE_MESSAGE, MAX_MRTR_APPROVAL_ROUNDS, McpMrtrState};
use ua_server::{AppState, router};
use ua_tools::connect_probe::parse_tool_call_result;
use ua_tools::{Hub, builtin_registry};

const BUILDER1_TOKEN: &str = "mcp-mrtr-builder1-token-not-real-012345678";
const BUILDER2_TOKEN: &str = "mcp-mrtr-builder2-token-not-real-012345678";
const ORG_B_TOKEN: &str = "mcp-mrtr-orgb-token-not-real-0123456789abc";
const HUMAN_TOKEN: &str = "mcp-mrtr-human-token-not-real-0123456789ab";
const ORG_B: &str = "org-b";
const PUBLIC_URL: &str = "https://hub.example.com";

fn mrtr_config(home: &std::path::Path, mrtr_enabled: bool, public_url: Option<&str>) -> Config {
    let mut cfg = Config::for_home(home.to_path_buf());
    cfg.oauth_enabled = false;
    cfg.enforce_auth = true;
    cfg.mcp_protocol_2026_enabled = true;
    cfg.mcp_mrtr_approvals_enabled = mrtr_enabled;
    cfg.public_url = public_url.map(str::to_string);
    cfg.approval_tools = vec!["task_add".into()];
    cfg.human_identities = vec!["operator".into()];
    cfg.profiles.insert("builder-1".into(), "developer".into());
    cfg.profiles.insert("builder-2".into(), "developer".into());
    cfg.agent_tokens = Some(SecretString::from(format!(
        "builder-1:{BUILDER1_TOKEN},builder-2:{BUILDER2_TOKEN},operator:{HUMAN_TOKEN}"
    )));
    cfg
}

fn open_app(cfg: Config) -> (Hub, AppState, Router) {
    let hub = Hub::open(cfg).unwrap();
    let state = AppState::new(hub.clone(), Arc::new(builtin_registry()));
    let app = router(state.clone(), CancellationToken::new());
    (hub, state, app)
}

fn human_caller() -> Caller {
    Caller {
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
    }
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

fn url_elicit_caps() -> Value {
    json!({ "elicitation": { "url": {} } })
}

#[allow(clippy::too_many_arguments)]
async fn mcp_2026_call_tool(
    app: &Router,
    token: &str,
    id: u64,
    tool: &str,
    arguments: Value,
    client_caps: Value,
    request_state: Option<&str>,
    input_responses: Option<Value>,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, Value) {
    let mut params_obj = json!({
        "name": tool,
        "arguments": arguments,
        "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": client_caps,
            "io.modelcontextprotocol/clientInfo": { "name": "mrtr-test", "version": "0.1" }
        }
    });
    if let Some(rs) = request_state {
        params_obj["requestState"] = json!(rs);
    }
    if let Some(ir) = input_responses {
        params_obj["inputResponses"] = ir;
    }
    let body = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": params_obj,
    });
    let auth = format!("Bearer {token}");
    let mut headers: Vec<(&str, &str)> = vec![
        ("authorization", auth.as_str()),
        ("accept", "application/json, text/event-stream"),
        ("mcp-protocol-version", "2026-07-28"),
        ("mcp-method", "tools/call"),
        ("mcp-name", tool),
        ("host", "localhost"),
    ];
    headers.extend_from_slice(extra_headers);
    let resp = send_router(app, post_json("/mcp", &body, &headers)).await;
    let status = resp.status();
    let rpc = parse_mcp_body(&text_body(resp).await);
    (status, rpc)
}

fn task_count(hub: &Hub) -> i64 {
    hub.db().read(|c| Ok(c.query_row("SELECT COUNT(*) FROM tasks", [], |r| r.get(0))?)).unwrap()
}

fn approval_count(hub: &Hub) -> i64 {
    hub.db().read(|c| Ok(c.query_row("SELECT COUNT(*) FROM approvals", [], |r| r.get(0))?)).unwrap()
}

fn approval_status(hub: &Hub, id: i64) -> String {
    hub.db()
        .read(|c| Ok(c.query_row("SELECT status FROM approvals WHERE id = ?1", [id], |r| r.get(0))?))
        .unwrap()
}

fn extract_approval_from_input_required(rpc: &Value) -> (i64, String, String, String) {
    assert!(rpc.get("error").is_none(), "unexpected JSON-RPC error: {rpc}");
    let result = &rpc["result"];
    assert_eq!(result["resultType"], "input_required", "expected input_required: {rpc}");
    let reqs = result["inputRequests"].as_object().expect("inputRequests object");
    assert_eq!(reqs.len(), 1, "expected exactly 1 inputRequest: {rpc}");
    let (key, req) = reqs.iter().next().unwrap();
    let id: i64 = key.strip_prefix("ua_approval_").expect("ua_approval_<id> key").parse().unwrap();
    assert_eq!(req["method"], "elicitation/create", "{req}");
    assert_eq!(req["params"]["mode"], "url", "{req}");
    let url = req["params"]["url"].as_str().expect("url string").to_string();
    let state = result["requestState"].as_str().expect("requestState string").to_string();
    (id, key.clone(), url, state)
}

#[tokio::test]
async fn mrtr_happy_path_url_from_public_url_only_and_consumes_one_shot_pass() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = mrtr_config(dir.path(), true, Some(PUBLIC_URL));
    // Even if a proxy is trusted and X-Forwarded-Host is spoofed, approval URL
    // must come exclusively from configured public_url.
    cfg.trusted_proxies = vec!["127.0.0.1".into()];
    let (hub, state, app) = open_app(cfg);

    let secret_sentinel = "confidential-task-title-sentinel-9876";
    let args = json!({ "title": secret_sentinel });

    // 1. Round 1: returns resultType: "input_required" with URL from public_url + sealed requestState.
    let (status, rpc1) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        1,
        "task_add",
        args.clone(),
        url_elicit_caps(),
        None,
        None,
        &[("x-forwarded-host", "evil.attacker.example"), ("x-forwarded-proto", "http")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (approval_id, key, url, req_state) = extract_approval_from_input_required(&rpc1);
    assert_eq!(url, format!("{PUBLIC_URL}/ui/approvals/{approval_id}"));
    assert!(!url.contains("evil.attacker.example"));
    assert!(!url.contains("localhost"));
    assert_eq!(state.mrtr_missing_public_url_fallbacks(), 0);
    assert_eq!(task_count(&hub), 0);
    assert_eq!(approval_status(&hub, approval_id), "pending");

    // Verify requestState body never leaks raw arguments (RequestStateCodec signs, does not encrypt).
    let parts: Vec<&str> = req_state.split('.').collect();
    assert_eq!(parts.len(), 3, "expected rs1.<body>.<tag>: {req_state}");
    let body_bytes = URL_SAFE_NO_PAD.decode(parts[1]).unwrap();
    let body_str = String::from_utf8_lossy(&body_bytes);
    assert!(!body_str.contains(secret_sentinel), "requestState leaked raw arguments: {body_str}");

    // 2. Human resolves approval via governed approval_resolve.
    builtin_registry()
        .call(&hub, &human_caller(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
        .await
        .unwrap();

    // 3. Client retries with sealed requestState + inputResponses -> succeeds & consumes one-shot pass.
    let (status, rpc2) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        2,
        "task_add",
        args.clone(),
        url_elicit_caps(),
        Some(&req_state),
        Some(json!({ key: { "action": "accept" } })),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(rpc2.get("error").is_none(), "{rpc2}");
    let added = parse_tool_call_result(&rpc2, "task_add").unwrap();
    assert!(added["id"].as_i64().is_some(), "expected created task id: {added}");
    assert_eq!(task_count(&hub), 1);
    assert_eq!(approval_status(&hub, approval_id), "consumed");

    // 4. Post-consumption replay of the SAME unexpired requestState does NOT re-execute on spent pass:
    //    approvals::gate parks a brand-new pending approval row and task count stays 1!
    let (status, rpc3) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        3,
        "task_add",
        args,
        url_elicit_caps(),
        Some(&req_state),
        Some(json!({ format!("ua_approval_{approval_id}"): { "action": "accept" } })),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (new_approval_id, _, new_url, _) = extract_approval_from_input_required(&rpc3);
    assert_ne!(new_approval_id, approval_id, "post-consumption replay must park a fresh approval");
    assert_eq!(new_url, format!("{PUBLIC_URL}/ui/approvals/{new_approval_id}"));
    assert_eq!(task_count(&hub), 1, "post-consumption replay must never re-execute the tool");
    assert_eq!(approval_status(&hub, new_approval_id), "pending");
}

#[tokio::test]
async fn unapproved_accept_never_executes_round_cap_falls_back_and_denial_stops_loop() {
    let dir = tempfile::tempdir().unwrap();
    let (hub, _state, app) = open_app(mrtr_config(dir.path(), true, Some(PUBLIC_URL)));
    let args = json!({ "title": "unapproved-accept-test" });

    // Round 1 (initial) -> input_required (round 1).
    let (status, rpc1) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        10,
        "task_add",
        args.clone(),
        url_elicit_caps(),
        None,
        None,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (approval_id, key, _, state1) = extract_approval_from_input_required(&rpc1);
    assert_eq!(task_count(&hub), 0);

    // Round 2: client lies with inputResponses action="accept" BEFORE human approves.
    // Must NEVER execute; stays pending on the same approval_id and returns round 2 input_required.
    let (status, rpc2) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        11,
        "task_add",
        args.clone(),
        url_elicit_caps(),
        Some(&state1),
        Some(json!({ key.clone(): { "action": "accept" } })),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (approval_id2, _, _, state2) = extract_approval_from_input_required(&rpc2);
    assert_eq!(approval_id2, approval_id, "must reuse existing pending approval row");
    assert_eq!(task_count(&hub), 0, "unapproved accept must never execute");

    // Round 3 (== MAX_MRTR_APPROVAL_ROUNDS = 3): still pending -> falls back cleanly to
    // Complete(structured_error(approval_required)) instead of looping infinitely.
    assert_eq!(MAX_MRTR_APPROVAL_ROUNDS, 3);
    let (status, rpc3) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        12,
        "task_add",
        args.clone(),
        url_elicit_caps(),
        Some(&state2),
        Some(json!({ key.clone(): { "action": "accept" } })),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(rpc3.get("error").is_none(), "{rpc3}");
    assert_ne!(
        rpc3["result"]["resultType"], "input_required",
        "round 3 must not emit input_required: {rpc3}"
    );
    assert_eq!(rpc3["result"]["isError"], true, "{rpc3}");
    assert_eq!(rpc3["result"]["structuredContent"]["error"], "approval_required");
    assert_eq!(rpc3["result"]["structuredContent"]["approval_id"], approval_id);
    assert_eq!(task_count(&hub), 0);

    // Human denies the approval -> retry with state1 returns denied structured_error, never loops.
    builtin_registry()
        .call(
            &hub,
            &human_caller(),
            "approval_resolve",
            json!({ "id": approval_id, "decision": "deny", "reason": "not now" }),
        )
        .await
        .unwrap();
    let (status, rpc_denied) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        13,
        "task_add",
        args,
        url_elicit_caps(),
        Some(&state1),
        Some(json!({ key: { "action": "accept" } })),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rpc_denied["result"]["isError"], true);
    assert_eq!(rpc_denied["result"]["structuredContent"]["error"], "denied");
    assert_eq!(task_count(&hub), 0);
}

#[tokio::test]
async fn decline_and_cancel_return_structured_error_without_executing_or_looping() {
    let dir = tempfile::tempdir().unwrap();
    let (hub, _state, app) = open_app(mrtr_config(dir.path(), true, Some(PUBLIC_URL)));

    for (idx, action) in ["decline", "cancel"].into_iter().enumerate() {
        let args = json!({ "title": format!("mrtr-{action}-case") });
        let (status, rpc1) = mcp_2026_call_tool(
            &app,
            BUILDER1_TOKEN,
            20 + idx as u64 * 2,
            "task_add",
            args.clone(),
            url_elicit_caps(),
            None,
            None,
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (approval_id, key, _, req_state) = extract_approval_from_input_required(&rpc1);

        // Even if the human approved in the background, client sending decline/cancel
        // must NOT execute the tool or emit another input_required.
        if action == "cancel" {
            builtin_registry()
                .call(
                    &hub,
                    &human_caller(),
                    "approval_resolve",
                    json!({ "id": approval_id, "decision": "approve" }),
                )
                .await
                .unwrap();
        }

        let (status, rpc2) = mcp_2026_call_tool(
            &app,
            BUILDER1_TOKEN,
            21 + idx as u64 * 2,
            "task_add",
            args,
            url_elicit_caps(),
            Some(&req_state),
            Some(json!({ key: { "action": action } })),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(rpc2.get("error").is_none(), "{rpc2}");
        assert_ne!(rpc2["result"]["resultType"], "input_required", "{action} must not loop: {rpc2}");
        assert_eq!(rpc2["result"]["isError"], true, "{rpc2}");
        assert_eq!(rpc2["result"]["structuredContent"]["error"], "approval_required");
        assert_eq!(rpc2["result"]["structuredContent"]["approval_id"], approval_id);
        assert_eq!(task_count(&hub), 0, "{action} must never execute tool");
    }
}

#[tokio::test]
async fn mutated_args_cross_caller_cross_org_tampered_expired_and_restart_fail_closed_32602() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = mrtr_config(dir.path(), true, Some(PUBLIC_URL));
    cfg.clock = Clock::fixed("2026-12-27T10:00:00Z").unwrap();
    let (hub, state, app) = open_app(cfg.clone());

    // Seed org-b with an active managed agent token (`builder-b`; hub auth enforces
    // globally unique agent labels across orgs until I8, while same-label cross-org
    // binding is asserted directly in `mcp_mrtr::tests::seal_open_binds_caller_org_tool_args_and_excludes_raw_args_from_payload`).
    let org_b_hash = ua_tools::families::tokens::digest(ORG_B_TOKEN);
    let org_b_agent_id = ua_store::principals::mint_agent_id();
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                 VALUES (?1, ?1, 'Org B', 'active', '[\"developer\"]', '2026-12-27T10:00:00+00:00')",
                [ORG_B],
            )?;
            tx.execute(
                "INSERT INTO agents (org_id, label, agent_id, created_at, updated_at) \
                 VALUES (?1, 'builder-b', ?2, '2026-12-27T10:00:00+00:00', '2026-12-27T10:00:00+00:00')",
                params![ORG_B, org_b_agent_id.as_str()],
            )?;
            tx.execute(
                "INSERT INTO agent_tokens (org_id, agent_label, agent_id, token_hash, status, issued_at) \
                 VALUES (?1, 'builder-b', ?2, ?3, 'active', '2026-12-27T10:00:00+00:00')",
                params![ORG_B, org_b_agent_id.as_str(), org_b_hash],
            )?;
            Ok(())
        })
        .unwrap();

    // Confirm ORG_B_TOKEN authenticates cleanly as org-b before testing cross-org replay.
    let (org_b_status, org_b_probe) = mcp_2026_call_tool(
        &app,
        ORG_B_TOKEN,
        29,
        "profile_status",
        json!({}),
        url_elicit_caps(),
        None,
        None,
        &[],
    )
    .await;
    assert_eq!(org_b_status, StatusCode::OK, "ORG_B_TOKEN must authenticate cleanly: {org_b_probe}");
    assert!(org_b_probe.get("error").is_none(), "{org_b_probe}");

    let orig_args = json!({ "title": "original-safe-task" });
    let (_, rpc1) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        30,
        "task_add",
        orig_args.clone(),
        url_elicit_caps(),
        None,
        None,
        &[],
    )
    .await;
    let (approval_id, key, _, req_state) = extract_approval_from_input_required(&rpc1);
    assert_eq!(approval_count(&hub), 1);

    // 1. Mutated arguments -> -32602, never executes, never parks a new approval row.
    let (_, rpc_mut) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        31,
        "task_add",
        json!({ "title": "mutated-evil-task" }),
        url_elicit_caps(),
        Some(&req_state),
        Some(json!({ key.clone(): { "action": "accept" } })),
        &[],
    )
    .await;
    assert_eq!(rpc_mut["error"]["code"], -32602, "mutated args must fail -32602: {rpc_mut}");
    assert_eq!(rpc_mut["error"]["message"], INVALID_REQUEST_STATE_MESSAGE);
    assert_eq!(approval_count(&hub), 1, "mutated args must not park a new row");

    // 2. Wrong tool name -> -32602.
    let (_, rpc_tool) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        32,
        "profile_status",
        orig_args.clone(),
        url_elicit_caps(),
        Some(&req_state),
        None,
        &[],
    )
    .await;
    assert_eq!(rpc_tool["error"]["code"], -32602, "wrong tool must fail -32602: {rpc_tool}");
    assert_eq!(rpc_tool["error"]["message"], INVALID_REQUEST_STATE_MESSAGE);

    // 3. Cross-caller replay (builder-2 in same org) -> -32602.
    let (_, rpc_caller) = mcp_2026_call_tool(
        &app,
        BUILDER2_TOKEN,
        33,
        "task_add",
        orig_args.clone(),
        url_elicit_caps(),
        Some(&req_state),
        None,
        &[],
    )
    .await;
    assert_eq!(rpc_caller["error"]["code"], -32602, "cross-caller replay must fail -32602: {rpc_caller}");
    assert_eq!(rpc_caller["error"]["message"], INVALID_REQUEST_STATE_MESSAGE);
    assert_eq!(approval_count(&hub), 1);

    // 4. Cross-org replay (org-b caller 'builder-b') -> -32602.
    let (_, rpc_org) = mcp_2026_call_tool(
        &app,
        ORG_B_TOKEN,
        34,
        "task_add",
        orig_args.clone(),
        url_elicit_caps(),
        Some(&req_state),
        None,
        &[],
    )
    .await;
    assert_eq!(rpc_org["error"]["code"], -32602, "cross-org replay must fail -32602: {rpc_org}");
    assert_eq!(rpc_org["error"]["message"], INVALID_REQUEST_STATE_MESSAGE);
    assert_eq!(approval_count(&hub), 1);

    // 5. Tampered tag and malformed requestState -> -32602.
    let mut tampered = req_state.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    for bad in [tampered.as_str(), "not-a-valid-state", ""] {
        let (_, rpc_bad) = mcp_2026_call_tool(
            &app,
            BUILDER1_TOKEN,
            35,
            "task_add",
            orig_args.clone(),
            url_elicit_caps(),
            Some(bad),
            None,
            &[],
        )
        .await;
        assert_eq!(rpc_bad["error"]["code"], -32602, "bad state {bad:?} must fail -32602: {rpc_bad}");
        assert_eq!(rpc_bad["error"]["message"], INVALID_REQUEST_STATE_MESSAGE);
    }
    assert_eq!(approval_count(&hub), 1);

    // 6. Expired requestState (clock advanced past 15m TTL with SAME signing key) -> -32602.
    let mut expired_cfg = cfg.clone();
    expired_cfg.clock = Clock::fixed("2026-12-27T10:15:01Z").unwrap();
    let hub_exp = Hub::open(expired_cfg).unwrap();
    let mut state_exp = AppState::new(hub_exp.clone(), Arc::new(builtin_registry()));
    state_exp.mrtr = state.mrtr.clone();
    let app_exp = router(state_exp, CancellationToken::new());
    let (_, rpc_exp) = mcp_2026_call_tool(
        &app_exp,
        BUILDER1_TOKEN,
        36,
        "task_add",
        orig_args.clone(),
        url_elicit_caps(),
        Some(&req_state),
        None,
        &[],
    )
    .await;
    assert_eq!(rpc_exp["error"]["code"], -32602, "expired requestState must fail -32602: {rpc_exp}");
    assert_eq!(rpc_exp["error"]["message"], INVALID_REQUEST_STATE_MESSAGE);
    assert_eq!(approval_count(&hub_exp), 1);
    assert_eq!(task_count(&hub_exp), 0);

    // 7. Hub restart (fresh process CSPRNG key): pre-restart requestState fails closed -32602,
    //    while direct non-MRTR retry without requestState succeeds after human approval!
    let mut state_restarted = AppState::new(hub.clone(), Arc::new(builtin_registry()));
    state_restarted.mrtr = Arc::new(McpMrtrState::new());
    let app_restarted = router(state_restarted, CancellationToken::new());
    let (_, rpc_restart) = mcp_2026_call_tool(
        &app_restarted,
        BUILDER1_TOKEN,
        37,
        "task_add",
        orig_args.clone(),
        url_elicit_caps(),
        Some(&req_state),
        None,
        &[],
    )
    .await;
    assert_eq!(rpc_restart["error"]["code"], -32602, "pre-restart requestState must fail -32602");

    builtin_registry()
        .call(&hub, &human_caller(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
        .await
        .unwrap();
    let (status, rpc_direct) = mcp_2026_call_tool(
        &app_restarted,
        BUILDER1_TOKEN,
        38,
        "task_add",
        orig_args,
        url_elicit_caps(),
        None,
        None,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(rpc_direct.get("error").is_none(), "{rpc_direct}");
    let added = parse_tool_call_result(&rpc_direct, "task_add").unwrap();
    assert!(added["id"].as_i64().is_some(), "direct non-MRTR retry must succeed: {added}");
    assert_eq!(task_count(&hub), 1);
}

#[tokio::test]
async fn fallbacks_missing_capability_missing_or_invalid_public_url_flag_off_and_legacy_2025() {
    // 1. Missing elicitation.url capability -> structured_error(approval_required), counter stays 0.
    let dir1 = tempfile::tempdir().unwrap();
    let (_hub1, state1, app1) = open_app(mrtr_config(dir1.path(), true, Some(PUBLIC_URL)));
    for (idx, caps) in [json!({}), json!({ "elicitation": {} }), json!({ "elicitation": { "form": {} } })]
        .into_iter()
        .enumerate()
    {
        let (status, rpc) = mcp_2026_call_tool(
            &app1,
            BUILDER1_TOKEN,
            40 + idx as u64,
            "task_add",
            json!({ "title": format!("no-url-cap-{idx}") }),
            caps,
            None,
            None,
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_ne!(rpc["result"]["resultType"], "input_required", "{rpc}");
        assert_eq!(rpc["result"]["isError"], true);
        assert_eq!(rpc["result"]["structuredContent"]["error"], "approval_required");
    }
    assert_eq!(
        state1.mrtr_missing_public_url_fallbacks(),
        0,
        "missing capability must not increment public_url fallback counter"
    );

    // 2. public_url unset -> structured_error(approval_required) AND fallback counter increments
    //    (ignoring spoofed Host / X-Forwarded-Host).
    let dir2 = tempfile::tempdir().unwrap();
    let mut cfg_no_url = mrtr_config(dir2.path(), true, None);
    cfg_no_url.trusted_proxies = vec!["127.0.0.1".into()];
    let (_hub2, state2, app2) = open_app(cfg_no_url);
    assert_eq!(state2.mrtr_missing_public_url_fallbacks(), 0);
    let (status, rpc_no_url) = mcp_2026_call_tool(
        &app2,
        BUILDER1_TOKEN,
        50,
        "task_add",
        json!({ "title": "missing-public-url" }),
        url_elicit_caps(),
        None,
        None,
        &[("x-forwarded-host", "spoofed.example.com"), ("x-forwarded-proto", "https")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_ne!(rpc_no_url["result"]["resultType"], "input_required", "{rpc_no_url}");
    assert_eq!(rpc_no_url["result"]["isError"], true);
    assert_eq!(rpc_no_url["result"]["structuredContent"]["error"], "approval_required");
    assert_eq!(
        state2.mrtr_missing_public_url_fallbacks(),
        1,
        "missing public_url must increment mrtr_missing_public_url_fallbacks"
    );

    // 2b. Invalid public_url (non-http scheme) also falls back and increments counter.
    let dir2b = tempfile::tempdir().unwrap();
    let (_hub2b, state2b, app2b) = open_app(mrtr_config(dir2b.path(), true, Some("ftp://bad.example.com")));
    let (status, rpc_bad_url) = mcp_2026_call_tool(
        &app2b,
        BUILDER1_TOKEN,
        51,
        "task_add",
        json!({ "title": "invalid-public-url" }),
        url_elicit_caps(),
        None,
        None,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rpc_bad_url["result"]["isError"], true);
    assert_eq!(rpc_bad_url["result"]["structuredContent"]["error"], "approval_required");
    assert_eq!(state2b.mrtr_missing_public_url_fallbacks(), 1);

    // 3. Flag off (default false): returns structured_error(approval_required) and rejects requestState -32602.
    assert!(!Config::default().mcp_mrtr_approvals_enabled);
    let dir3 = tempfile::tempdir().unwrap();
    let (hub3, state3, app3) = open_app(mrtr_config(dir3.path(), false, Some(PUBLIC_URL)));
    let (status, rpc_off) = mcp_2026_call_tool(
        &app3,
        BUILDER1_TOKEN,
        60,
        "task_add",
        json!({ "title": "flag-off-task" }),
        url_elicit_caps(),
        None,
        None,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_ne!(rpc_off["result"]["resultType"], "input_required", "{rpc_off}");
    assert_eq!(rpc_off["result"]["isError"], true);
    assert_eq!(rpc_off["result"]["structuredContent"]["error"], "approval_required");
    assert_eq!(state3.mrtr_missing_public_url_fallbacks(), 0);
    assert_eq!(approval_count(&hub3), 1);

    let (_, rpc_off_rs) = mcp_2026_call_tool(
        &app3,
        BUILDER1_TOKEN,
        61,
        "task_add",
        json!({ "title": "flag-off-with-state" }),
        url_elicit_caps(),
        Some("rs1.fake.state"),
        None,
        &[],
    )
    .await;
    assert_eq!(rpc_off_rs["error"]["code"], -32602, "flag off must reject requestState -32602: {rpc_off_rs}");
    assert_eq!(approval_count(&hub3), 1, "rejected requestState must not park a new row");

    // 4. Legacy 2025-06-18: unchanged structured_error(approval_required), rejects requestState -32602.
    let auth = format!("Bearer {BUILDER1_TOKEN}");
    let init = json!({
        "jsonrpc": "2.0",
        "id": 70,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": { "elicitation": { "url": {} } },
            "clientInfo": { "name": "legacy-client", "version": "0.1" }
        }
    });
    let init_resp = send_router(
        &app1,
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
    assert_eq!(init_resp.status(), StatusCode::OK);
    let sid = init_resp.headers().get("mcp-session-id").unwrap().to_str().unwrap().to_string();

    let notif = json!({ "jsonrpc": "2.0", "method": "notifications/initialized", "params": {} });
    let _ = send_router(
        &app1,
        post_json(
            "/mcp",
            &notif,
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("mcp-session-id", sid.as_str()),
                ("host", "localhost"),
            ],
        ),
    )
    .await;

    let legacy_call = json!({
        "jsonrpc": "2.0",
        "id": 71,
        "method": "tools/call",
        "params": { "name": "task_add", "arguments": { "title": "legacy-2025-task" } }
    });
    let r_leg = send_router(
        &app1,
        post_json(
            "/mcp",
            &legacy_call,
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("mcp-session-id", sid.as_str()),
                ("host", "localhost"),
            ],
        ),
    )
    .await;
    assert_eq!(r_leg.status(), StatusCode::OK);
    let rpc_leg = parse_mcp_body(&text_body(r_leg).await);
    assert_ne!(
        rpc_leg["result"]["resultType"], "input_required",
        "2025-06-18 must never emit input_required"
    );
    assert_eq!(rpc_leg["result"]["isError"], true);
    assert_eq!(rpc_leg["result"]["structuredContent"]["error"], "approval_required");

    // Legacy 2025-06-18 with requestState fails closed -32602.
    let legacy_rs = json!({
        "jsonrpc": "2.0",
        "id": 72,
        "method": "tools/call",
        "params": {
            "name": "task_add",
            "arguments": { "title": "legacy-2025-rs" },
            "requestState": "rs1.fake.state"
        }
    });
    let r_leg_rs = send_router(
        &app1,
        post_json(
            "/mcp",
            &legacy_rs,
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("mcp-session-id", sid.as_str()),
                ("host", "localhost"),
            ],
        ),
    )
    .await;
    assert_eq!(r_leg_rs.status(), StatusCode::OK);
    let rpc_leg_rs = parse_mcp_body(&text_body(r_leg_rs).await);
    assert_eq!(
        rpc_leg_rs["error"]["code"], -32602,
        "2025-06-18 must reject requestState -32602: {rpc_leg_rs}"
    );
}

#[tokio::test]
async fn direct_non_mrtr_retry_after_approval_and_stdio_never_emits_input_required() {
    use rmcp::ServerHandler;
    use rmcp::model::{
        CallToolRequestParams, CallToolResponse, ClientCapabilities, ElicitationCapability, Implementation,
        InitializeRequestParams, NumberOrString, UrlElicitationCapability,
    };
    use rmcp::service::{RequestContext, serve_directly};
    use ua_server::mcp::UaMcp;

    // 1. Direct non-MRTR retry without requestState after human approval succeeds.
    let dir = tempfile::tempdir().unwrap();
    let (hub, _state, app) = open_app(mrtr_config(dir.path(), true, Some(PUBLIC_URL)));
    let args = json!({ "title": "direct-retry-after-mrtr" });

    let (_, rpc1) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        80,
        "task_add",
        args.clone(),
        url_elicit_caps(),
        None,
        None,
        &[],
    )
    .await;
    let (approval_id, _, _, _) = extract_approval_from_input_required(&rpc1);

    builtin_registry()
        .call(&hub, &human_caller(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
        .await
        .unwrap();

    // Retry WITHOUT requestState or inputResponses.
    let (status, rpc2) =
        mcp_2026_call_tool(&app, BUILDER1_TOKEN, 81, "task_add", args, url_elicit_caps(), None, None, &[])
            .await;
    assert_eq!(status, StatusCode::OK);
    assert!(rpc2.get("error").is_none(), "{rpc2}");
    let added = parse_tool_call_result(&rpc2, "task_add").unwrap();
    assert!(added["id"].as_i64().is_some(), "direct non-MRTR retry must succeed: {added}");
    assert_eq!(task_count(&hub), 1);

    // 2. Stdio transport NEVER emits InputRequired even with flag on, public_url set,
    //    and elicitation.url advertised; and rejects requestState with -32602.
    let mut stdio_cfg = mrtr_config(dir.path(), true, Some(PUBLIC_URL));
    stdio_cfg.enforce_auth = false;
    let stdio_hub = Hub::in_memory(stdio_cfg).unwrap();
    let stdio_state = AppState::new(stdio_hub, Arc::new(builtin_registry()));
    let (transport, _client) = tokio::io::duplex(4096);
    let peer_info = InitializeRequestParams::new(
        ClientCapabilities::builder()
            .enable_elicitation_with(ElicitationCapability::new().with_url(UrlElicitationCapability::new()))
            .build(),
        Implementation::new("stdio-mrtr-test", "0.1.0"),
    );
    let service =
        serve_directly(UaMcp::stdio(stdio_state, Some("local-dev".into())), transport, Some(peer_info));
    let stdio_args = json!({ "title": "stdio-never-mrtr" }).as_object().unwrap().clone();
    let mut ctx = RequestContext::new(NumberOrString::Number(1), service.peer().clone());
    ctx.meta = serde_json::from_value(json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": { "elicitation": { "url": {} } }
    }))
    .unwrap();
    let res = service
        .service()
        .call_tool(CallToolRequestParams::new("task_add").with_arguments(stdio_args.clone()), ctx.clone())
        .await
        .expect("stdio call returned Err");
    let CallToolResponse::Complete(complete) = res else {
        panic!("stdio must NEVER emit InputRequired, got {res:?}");
    };
    assert_eq!(complete.is_error, Some(true));
    assert_eq!(complete.structured_content.as_ref().unwrap()["error"], "approval_required");

    let err = service
        .service()
        .call_tool(
            CallToolRequestParams::new("task_add")
                .with_arguments(stdio_args)
                .with_request_state("rs1.fake.state"),
            ctx,
        )
        .await
        .expect_err("stdio must reject requestState");
    assert_eq!(err.code.0, -32602);
    service.cancel().await.unwrap();
}

#[tokio::test]
async fn resources_read_and_prompts_get_refuse_request_state_with_32602() {
    let dir = tempfile::tempdir().unwrap();
    let (_hub, _state, app) = open_app(mrtr_config(dir.path(), true, Some(PUBLIC_URL)));
    let auth = format!("Bearer {BUILDER1_TOKEN}");

    let read_body = json!({
        "jsonrpc": "2.0",
        "id": 90,
        "method": "resources/read",
        "params": {
            "uri": "ua://org/chart",
            "requestState": "rs1.unexpected.state",
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": url_elicit_caps(),
            }
        }
    });
    let read_resp = send_router(
        &app,
        post_json(
            "/mcp",
            &read_body,
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("mcp-protocol-version", "2026-07-28"),
                ("mcp-method", "resources/read"),
                ("mcp-name", "ua://org/chart"),
                ("host", "localhost"),
            ],
        ),
    )
    .await;
    assert_eq!(read_resp.status(), StatusCode::OK);
    let read_rpc = parse_mcp_body(&text_body(read_resp).await);
    assert_eq!(read_rpc["error"]["code"], -32602, "resources/read must reject requestState: {read_rpc}");
    assert_eq!(read_rpc["error"]["message"], INVALID_REQUEST_STATE_MESSAGE);

    let prompt_body = json!({
        "jsonrpc": "2.0",
        "id": 91,
        "method": "prompts/get",
        "params": {
            "name": "skill:deploy@1",
            "requestState": "rs1.unexpected.state",
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": url_elicit_caps(),
            }
        }
    });
    let prompt_resp = send_router(
        &app,
        post_json(
            "/mcp",
            &prompt_body,
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("mcp-protocol-version", "2026-07-28"),
                ("mcp-method", "prompts/get"),
                ("mcp-name", "skill:deploy@1"),
                ("host", "localhost"),
            ],
        ),
    )
    .await;
    assert_eq!(prompt_resp.status(), StatusCode::OK);
    let prompt_rpc = parse_mcp_body(&text_body(prompt_resp).await);
    assert_eq!(prompt_rpc["error"]["code"], -32602, "prompts/get must reject requestState: {prompt_rpc}");
    assert_eq!(prompt_rpc["error"]["message"], INVALID_REQUEST_STATE_MESSAGE);
}
