//! End-to-end integration tests for the MCP `2026-07-28`
//! `io.modelcontextprotocol/tasks` extension bridge (SEP-2663, Slice S4,
//! task #3412).

#![cfg(feature = "mcp-server")]

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{post_json, text_body};
use rusqlite::params;
use secrecy::SecretString;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use ua_core::identity::Transport;
use ua_core::time::Clock;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile};
use ua_server::auth::AuthIdentity;
use ua_server::mcp_sessions::CallerOwner;
use ua_server::{AppState, router};
use ua_store::mcp_tasks::{
    self, DEFAULT_DURABLE_TTL_MS, DEFAULT_POLL_INTERVAL_MS, DEFAULT_TTL_MS, EXPIRED_TASK_MESSAGE,
    MAX_ACTIVE_PER_OWNER, MAX_TASK_PAYLOAD_BYTES, McpTaskBackingKind, NewMcpTask,
    RESTART_INTERRUPTED_MESSAGE, TaskCapacityLimits,
};
use ua_tools::{Hub, builtin_registry};

const BUILDER1_TOKEN: &str = "mcp-tasks-builder1-token-not-real-0123456";
const BUILDER2_TOKEN: &str = "mcp-tasks-builder2-token-not-real-0123456";
const ORG_B_TOKEN: &str = "mcp-tasks-orgb-token-not-real-0123456789a";
const HUMAN_TOKEN: &str = "mcp-tasks-human-token-not-real-0123456789";
const ORG_B: &str = "org-b";
const PUBLIC_URL: &str = "https://hub.example.com";

fn tasks_config(home: &std::path::Path, workspace: &std::path::Path, enabled: bool) -> Config {
    let mut cfg = Config::for_home(home.to_path_buf());
    cfg.workspace = Some(workspace.to_path_buf());
    cfg.oauth_enabled = false;
    cfg.enforce_auth = true;
    cfg.mcp_protocol_2026_enabled = true;
    cfg.mcp_tasks_extension_enabled = enabled;
    cfg.public_url = Some(PUBLIC_URL.into());
    cfg.shell_allowlist = vec!["echo".into(), "sleep".into()];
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
    ua_tools::people::bootstrap(&hub).unwrap();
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

fn tasks_caps() -> Value {
    json!({
        "extensions": {
            "io.modelcontextprotocol/tasks": {}
        },
        "elicitation": { "url": {} }
    })
}

async fn mcp_2026_post(
    app: &Router,
    token: &str,
    method: &str,
    mcp_name: Option<&str>,
    body: &Value,
) -> (StatusCode, Value) {
    let auth = format!("Bearer {token}");
    let mut headers: Vec<(&str, &str)> = vec![
        ("authorization", auth.as_str()),
        ("accept", "application/json, text/event-stream"),
        ("mcp-protocol-version", "2026-07-28"),
        ("mcp-method", method),
        ("host", "localhost"),
    ];
    if let Some(name) = mcp_name {
        headers.push(("mcp-name", name));
    }
    let resp = send_router(app, post_json("/mcp", body, &headers)).await;
    let status = resp.status();
    let rpc = parse_mcp_body(&text_body(resp).await);
    (status, rpc)
}

async fn mcp_2026_discover(app: &Router, token: &str, id: u64) -> (StatusCode, Value) {
    let body = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "server/discover",
        "params": {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": tasks_caps(),
                "io.modelcontextprotocol/clientInfo": { "name": "tasks-test", "version": "0.1" }
            }
        }
    });
    mcp_2026_post(app, token, "server/discover", None, &body).await
}

async fn mcp_2026_call_tool(
    app: &Router,
    token: &str,
    id: u64,
    tool: &str,
    arguments: Value,
    client_caps: Value,
) -> (StatusCode, Value) {
    let body = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": tool,
            "arguments": arguments,
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": client_caps,
                "io.modelcontextprotocol/clientInfo": { "name": "tasks-test", "version": "0.1" }
            }
        }
    });
    mcp_2026_post(app, token, "tools/call", Some(tool), &body).await
}

async fn mcp_2026_get_task(app: &Router, token: &str, id: u64, task_id: &str) -> (StatusCode, Value) {
    let body = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tasks/get",
        "params": {
            "taskId": task_id,
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": tasks_caps(),
                "io.modelcontextprotocol/clientInfo": { "name": "tasks-test", "version": "0.1" }
            }
        }
    });
    mcp_2026_post(app, token, "tasks/get", Some(task_id), &body).await
}

async fn mcp_2026_update_task(
    app: &Router,
    token: &str,
    id: u64,
    task_id: &str,
    input_responses: Value,
) -> (StatusCode, Value) {
    let body = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tasks/update",
        "params": {
            "taskId": task_id,
            "inputResponses": input_responses,
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": tasks_caps(),
                "io.modelcontextprotocol/clientInfo": { "name": "tasks-test", "version": "0.1" }
            }
        }
    });
    mcp_2026_post(app, token, "tasks/update", Some(task_id), &body).await
}

async fn mcp_2026_cancel_task(app: &Router, token: &str, id: u64, task_id: &str) -> (StatusCode, Value) {
    let body = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tasks/cancel",
        "params": {
            "taskId": task_id,
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": tasks_caps(),
                "io.modelcontextprotocol/clientInfo": { "name": "tasks-test", "version": "0.1" }
            }
        }
    });
    mcp_2026_post(app, token, "tasks/cancel", Some(task_id), &body).await
}

async fn poll_until_terminal(app: &Router, token: &str, task_id: &str) -> Value {
    for i in 0..100 {
        let (status, rpc) = mcp_2026_get_task(app, token, 1000 + i, task_id).await;
        assert_eq!(status, StatusCode::OK, "tasks/get HTTP failure: {rpc}");
        assert!(rpc.get("error").is_none(), "tasks/get RPC error: {rpc}");
        let st = rpc["result"]["status"].as_str().unwrap_or("");
        if matches!(st, "completed" | "failed" | "cancelled") {
            return rpc["result"].clone();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("task {task_id} did not reach terminal status in time");
}

#[test]
fn eligible_tool_set_is_strictly_curated_and_excludes_security_critical_tools() {
    let reg = builtin_registry();
    let mut eligible: Vec<&str> = reg.all().filter(|d| d.task_eligible).map(|d| d.name).collect();
    eligible.sort_unstable();
    assert_eq!(
        eligible,
        vec!["computation_execute", "dispatch_task", "langgraph_workflow_run", "run_cmd", "workflow_run",]
    );

    // Every security-critical and synchronous tool must remain task_eligible = false.
    for def in reg.all() {
        let forbidden = def.name == "approval_resolve"
            || def.name.starts_with("managed_secret_")
            || def.name.starts_with("agent_token_")
            || def.name.starts_with("org_")
            || def.name.starts_with("profile_")
            || def.always_gated
            || def.secret_args;
        if forbidden {
            assert!(!def.task_eligible, "tool {} must never be task_eligible", def.name);
        }
    }
}

#[tokio::test]
async fn disabled_by_default_omits_tasks_extension_and_rejects_task_methods() {
    assert!(!Config::default().mcp_tasks_extension_enabled);

    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("work");
    std::fs::create_dir_all(&ws).unwrap();
    let cfg = tasks_config(dir.path(), &ws, false);
    let (hub, _state, app) = open_app(cfg);

    // 1. discover omits `io.modelcontextprotocol/tasks`.
    let (st, disc) = mcp_2026_discover(&app, BUILDER1_TOKEN, 1).await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        disc["result"]["capabilities"]["extensions"].get("io.modelcontextprotocol/tasks").is_none(),
        "discover must omit tasks extension when disabled: {disc}"
    );

    // 2. tasks/get, tasks/update, tasks/cancel all return -32601 MethodNotFound.
    let (_, r_get) = mcp_2026_get_task(&app, BUILDER1_TOKEN, 2, "task-x").await;
    assert_eq!(r_get["error"]["code"], -32601, "expected MethodNotFound: {r_get}");
    let (_, r_upd) = mcp_2026_update_task(&app, BUILDER1_TOKEN, 3, "task-x", json!({})).await;
    assert_eq!(r_upd["error"]["code"], -32601, "expected MethodNotFound: {r_upd}");
    let (_, r_can) = mcp_2026_cancel_task(&app, BUILDER1_TOKEN, 4, "task-x").await;
    assert_eq!(r_can["error"]["code"], -32601, "expected MethodNotFound: {r_can}");

    // 3. Calling a task-eligible tool runs synchronously and inserts zero mcp_tasks rows.
    let (st, call) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        5,
        "run_cmd",
        json!({ "command": "echo sync-only" }),
        tasks_caps(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(call["result"]["resultType"], "complete", "{call}");
    assert_eq!(hub.db().read(mcp_tasks::count_rows).unwrap(), 0);
}

#[tokio::test]
async fn happy_path_materialize_poll_complete_non_eligible_sync_and_legacy_init_omits_tasks() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("work");
    std::fs::create_dir_all(&ws).unwrap();
    let cfg = tasks_config(dir.path(), &ws, true);
    let (hub, _state, app) = open_app(cfg);

    // 1. 2026-07-28 discover advertises tasks extension.
    let (st, disc) = mcp_2026_discover(&app, BUILDER1_TOKEN, 1).await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        disc["result"]["capabilities"]["extensions"]["io.modelcontextprotocol/tasks"].is_object(),
        "discover must advertise tasks extension when enabled: {disc}"
    );

    // 2. Legacy 2025-06-18 `initialize` NEVER advertises tasks extension.
    let auth = format!("Bearer {BUILDER1_TOKEN}");
    let init_resp = send_router(
        &app,
        post_json(
            "/mcp",
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": { "name": "legacy-client", "version": "0.1" }
                }
            }),
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("host", "localhost"),
            ],
        ),
    )
    .await;
    assert_eq!(init_resp.status(), StatusCode::OK);
    let init_rpc = parse_mcp_body(&text_body(init_resp).await);
    assert!(
        init_rpc["result"]["capabilities"]
            .get("extensions")
            .and_then(|e| e.get("io.modelcontextprotocol/tasks"))
            .is_none(),
        "legacy 2025-06-18 initialize must never advertise tasks extension: {init_rpc}"
    );

    // 3. Task-eligible `run_cmd` materializes a task (`resultType: "task"`) and completes cleanly.
    let (st, created) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        3,
        "run_cmd",
        json!({ "command": "echo hello-mcp-task" }),
        tasks_caps(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(created.get("error").is_none(), "unexpected error: {created}");
    assert_eq!(created["result"]["resultType"], "task", "{created}");
    assert_eq!(created["result"]["status"], "working", "{created}");
    assert_eq!(created["result"]["ttlMs"], DEFAULT_TTL_MS);
    assert_eq!(created["result"]["pollIntervalMs"], DEFAULT_POLL_INTERVAL_MS);
    let task_id = created["result"]["taskId"].as_str().expect("taskId").to_string();

    let final_res = poll_until_terminal(&app, BUILDER1_TOKEN, &task_id).await;
    assert_eq!(final_res["status"], "completed", "{final_res}");
    assert_eq!(final_res["result"]["isError"], false, "{final_res}");
    let stdout = final_res["result"]["structuredContent"]["stdout"].as_str().unwrap_or("");
    assert!(stdout.contains("hello-mcp-task"), "expected stdout in result: {final_res}");

    // 4. Non-eligible tools (`profile_status`, `approval_resolve`) NEVER materialize a task.
    let before_rows = hub.db().read(mcp_tasks::count_rows).unwrap();
    let (_, ps) =
        mcp_2026_call_tool(&app, BUILDER1_TOKEN, 4, "profile_status", json!({}), tasks_caps()).await;
    assert_eq!(ps["result"]["resultType"], "complete", "profile_status must run sync: {ps}");
    let (_, ar) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        5,
        "approval_resolve",
        json!({ "id": 999999, "decision": "approve" }),
        tasks_caps(),
    )
    .await;
    assert_eq!(ar["result"]["resultType"], "complete", "approval_resolve must run sync: {ar}");
    assert_eq!(hub.db().read(mcp_tasks::count_rows).unwrap(), before_rows);

    // 5. Client WITHOUT tasks extension gets synchronous completion on task-eligible tool.
    let (_, sync_res) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        6,
        "run_cmd",
        json!({ "command": "echo no-ext" }),
        json!({}),
    )
    .await;
    assert_eq!(sync_res["result"]["resultType"], "complete", "{sync_res}");
    assert_eq!(hub.db().read(mcp_tasks::count_rows).unwrap(), before_rows);
}

#[tokio::test]
async fn cross_org_and_foreign_caller_isolation_and_same_org_operator_cancel() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("work");
    std::fs::create_dir_all(&ws).unwrap();
    let cfg = tasks_config(dir.path(), &ws, true);
    let (hub, _state, app) = open_app(cfg);

    // Seed org-b with an active agent token.
    let org_b_hash = ua_tools::families::tokens::digest(ORG_B_TOKEN);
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
                params![ORG_B, ua_store::principals::mint_agent_id().as_str()],
            )?;
            tx.execute(
                "INSERT INTO agent_tokens (org_id, agent_label, token_hash, status, issued_at) \
                 VALUES (?1, 'builder-b', ?2, 'active', '2026-12-27T10:00:00+00:00')",
                params![ORG_B, org_b_hash],
            )?;
            Ok(())
        })
        .unwrap();

    // Confirm ORG_B_TOKEN authenticates cleanly in org-b before testing cross-org isolation.
    let (org_b_st, org_b_probe) =
        mcp_2026_call_tool(&app, ORG_B_TOKEN, 99, "profile_status", json!({}), tasks_caps()).await;
    assert_eq!(org_b_st, StatusCode::OK, "ORG_B_TOKEN must authenticate cleanly: {org_b_probe}");
    assert!(org_b_probe.get("error").is_none(), "{org_b_probe}");

    // Start a long-running task as builder-1 in default org.
    let (_, created) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        1,
        "run_cmd",
        json!({ "command": "sleep 10" }),
        tasks_caps(),
    )
    .await;
    assert_eq!(created["result"]["resultType"], "task", "{created}");
    let task_id = created["result"]["taskId"].as_str().expect("taskId").to_string();

    // Baseline error shape for a genuinely nonexistent task.
    let (_, missing_err) = mcp_2026_get_task(&app, BUILDER1_TOKEN, 2, "task_does_not_exist").await;
    assert_eq!(missing_err["error"]["data"]["error"], "not_found", "{missing_err}");

    // Foreign caller (builder-2 in default) gets identical opaque not_found on get/update/cancel.
    let (_, f_get) = mcp_2026_get_task(&app, BUILDER2_TOKEN, 3, &task_id).await;
    let (_, f_upd) = mcp_2026_update_task(&app, BUILDER2_TOKEN, 4, &task_id, json!({})).await;
    let (_, f_can) = mcp_2026_cancel_task(&app, BUILDER2_TOKEN, 5, &task_id).await;
    assert_eq!(f_get["error"], missing_err["error"]);
    assert_eq!(f_upd["error"], missing_err["error"]);
    assert_eq!(f_can["error"], missing_err["error"]);

    // Cross-org caller (same label `builder-1` in org-b) gets identical opaque not_found on get/update/cancel.
    let (_, o_get) = mcp_2026_get_task(&app, ORG_B_TOKEN, 6, &task_id).await;
    let (_, o_upd) = mcp_2026_update_task(&app, ORG_B_TOKEN, 7, &task_id, json!({})).await;
    let (_, o_can) = mcp_2026_cancel_task(&app, ORG_B_TOKEN, 8, &task_id).await;
    assert_eq!(o_get["error"], missing_err["error"]);
    assert_eq!(o_upd["error"], missing_err["error"]);
    assert_eq!(o_can["error"], missing_err["error"]);

    // Same-org operator cannot read via tasks/get (opaque not_found),
    // but MAY cancel via tasks/cancel!
    let (_, op_get) = mcp_2026_get_task(&app, HUMAN_TOKEN, 9, &task_id).await;
    assert_eq!(op_get["error"], missing_err["error"]);
    let (st, op_can) = mcp_2026_cancel_task(&app, HUMAN_TOKEN, 10, &task_id).await;
    assert_eq!(st, StatusCode::OK);
    assert!(op_can.get("error").is_none(), "same-org operator must be able to cancel: {op_can}");

    let final_res = poll_until_terminal(&app, BUILDER1_TOKEN, &task_id).await;
    assert_eq!(final_res["status"], "cancelled", "{final_res}");
}

#[tokio::test]
async fn active_task_cap_enforces_16_per_owner_with_resource_exhausted() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("work");
    std::fs::create_dir_all(&ws).unwrap();
    let mut cfg = tasks_config(dir.path(), &ws, true);
    cfg.clock = Clock::fixed("2026-12-27T10:00:00Z").unwrap();
    let (hub, _state, app) = open_app(cfg);

    // Compute exact CallerOwner for builder-1 (hub_bearer agent in default org).
    let b1_owner = CallerOwner::from_identity(&AuthIdentity {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        verified: true,
        grant: None,
        org_id: DEFAULT_ORG.into(),
        principal: None,
        hub_bearer: true,
        oauth_grant_id: None,
        oauth_client_id: None,
        transport: ua_server::uds::Transport::Tcp,
    })
    .unwrap();
    let now = "2026-12-27T10:00:00+00:00";
    let exp = mcp_tasks::add_ms_to_ts(now, DEFAULT_TTL_MS);

    hub.db()
        .write(|tx| {
            for i in 0..MAX_ACTIVE_PER_OWNER {
                let tid = format!("seed-task-{i}");
                mcp_tasks::insert_checked(
                    tx,
                    &NewMcpTask {
                        task_id: &tid,
                        org_id: DEFAULT_ORG,
                        owner_key: &b1_owner.owner_key,
                        principal_digest: None,
                        tool_name: "run_cmd",
                        backing_kind: McpTaskBackingKind::InProcess,
                        backing_id: None,
                        status_message: None,
                        now,
                        ttl_ms: DEFAULT_TTL_MS,
                        expires_at: &exp,
                    },
                    TaskCapacityLimits::default(),
                )?;
            }
            Ok(())
        })
        .unwrap();

    // 17th task for builder-1 fails closed with -32000 resource_exhausted before spawning.
    let (_, rpc) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        1,
        "run_cmd",
        json!({ "command": "echo over-cap" }),
        tasks_caps(),
    )
    .await;
    assert_eq!(rpc["error"]["code"], -32000, "expected -32000 resource_exhausted: {rpc}");
    assert_eq!(rpc["error"]["data"]["error"], "resource_exhausted", "{rpc}");
    assert_eq!(rpc["error"]["data"]["scope"], "owner", "{rpc}");
    assert_eq!(hub.db().read(mcp_tasks::count_rows).unwrap(), MAX_ACTIVE_PER_OWNER as i64);

    // Meanwhile builder-2 (different owner in same org) can still create a task!
    let (_, b2_rpc) = mcp_2026_call_tool(
        &app,
        BUILDER2_TOKEN,
        2,
        "run_cmd",
        json!({ "command": "echo other-owner-ok" }),
        tasks_caps(),
    )
    .await;
    assert_eq!(b2_rpc["result"]["resultType"], "task", "{b2_rpc}");
    let b2_tid = b2_rpc["result"]["taskId"].as_str().unwrap();
    let b2_done = poll_until_terminal(&app, BUILDER2_TOKEN, b2_tid).await;
    assert_eq!(b2_done["status"], "completed", "{b2_done}");
}

#[tokio::test]
async fn approval_gate_priority_and_tasks_update_never_bypasses_approvals() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("work");
    let wf_dir = dir.path().join("workflows");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&wf_dir).unwrap();

    // Write a 1-step workflow that runs a gated tool (`task_add`).
    std::fs::write(
        wf_dir.join("gated_demo.yaml"),
        r#"description: demo approval-gated workflow
steps:
  - name: create_item
    tool: task_add
    args:
      title: created-via-mcp-task
"#,
    )
    .unwrap();

    let mut cfg = tasks_config(dir.path(), &ws, true);
    cfg.workflow_dir = Some(wf_dir);
    cfg.mcp_mrtr_approvals_enabled = true;
    cfg.approval_tools = vec!["run_cmd".into(), "task_add".into()];
    let (hub, _state, app) = open_app(cfg);

    // Part A: Pre-execution approval gate priority!
    // `run_cmd` is in `approval_tools`, so `approvals::gate` MUST run BEFORE
    // allocating any `mcp_tasks` slot or spawning background work.
    let (_, gated_rpc) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        1,
        "run_cmd",
        json!({ "command": "echo gated-pre-exec" }),
        tasks_caps(),
    )
    .await;
    assert_eq!(
        gated_rpc["result"]["resultType"], "input_required",
        "pre-execution gated tool should surface MRTR input_required without allocating task: {gated_rpc}"
    );
    assert_eq!(
        hub.db().read(mcp_tasks::count_rows).unwrap(),
        0,
        "unapproved pre-execution gated call must allocate zero mcp_tasks rows"
    );

    // Part B: Workflow hits approval mid-task -> transitions to `input_required`,
    // and forged `tasks/update` `inputResponses: { action: "accept" }` NEVER bypasses SQLite!
    let (_, wf_created) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        2,
        "workflow_run",
        json!({ "name": "gated_demo" }),
        tasks_caps(),
    )
    .await;
    assert_eq!(wf_created["result"]["resultType"], "task", "{wf_created}");
    let wf_task_id = wf_created["result"]["taskId"].as_str().unwrap().to_string();

    // Poll until `input_required`.
    let input_req = {
        let mut found = None;
        let mut last = Value::Null;
        for i in 0..100 {
            let (_, r) = mcp_2026_get_task(&app, BUILDER1_TOKEN, 10 + i, &wf_task_id).await;
            let st = r["result"]["status"].as_str().unwrap_or("");
            if st == "input_required" {
                found = Some(r["result"].clone());
                break;
            }
            if matches!(st, "completed" | "failed" | "cancelled") {
                panic!("workflow task reached terminal {st:?} instead of input_required: {r}");
            }
            last = r;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        found.unwrap_or_else(|| panic!("workflow task should reach input_required; last={last}"))
    };
    let reqs = input_req["inputRequests"].as_object().expect("inputRequests");
    let (key, req) = reqs.iter().next().expect("one elicitation request");
    let approval_id: i64 = key.strip_prefix("ua_approval_").unwrap().parse().unwrap();
    assert_eq!(req["params"]["url"], format!("{PUBLIC_URL}/ui/approvals/{approval_id}"));
    let elicit_msg = req["params"]["message"].as_str().unwrap_or("");
    assert!(
        elicit_msg.contains("tasks/update") && !elicit_msg.contains("or poll tasks/get"),
        "approval elicitation message must name tasks/update only: {elicit_msg:?}"
    );

    // Agent sends forged `tasks/update` claiming `action: "accept"` without human approval!
    let (st, upd) =
        mcp_2026_update_task(&app, BUILDER1_TOKEN, 200, &wf_task_id, json!({ key: { "action": "accept" } }))
            .await;
    assert_eq!(st, StatusCode::OK);
    assert!(upd.get("error").is_none(), "{upd}");

    // Approval row MUST still be `pending`, and task MUST still be `input_required`!
    let status_in_db: String = hub
        .db()
        .read(|c| Ok(c.query_row("SELECT status FROM approvals WHERE id = ?1", [approval_id], |r| r.get(0))?))
        .unwrap();
    assert_eq!(status_in_db, "pending", "forged tasks/update must never approve");
    let (_, still_waiting) = mcp_2026_get_task(&app, BUILDER1_TOKEN, 201, &wf_task_id).await;
    assert_eq!(still_waiting["result"]["status"], "input_required", "{still_waiting}");

    // Now an independent human approves via `approval_resolve`, and `tasks/update` resumes!
    builtin_registry()
        .call(&hub, &human_caller(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
        .await
        .unwrap();
    let (st, upd2) = mcp_2026_update_task(&app, BUILDER1_TOKEN, 202, &wf_task_id, json!({})).await;
    assert_eq!(st, StatusCode::OK);
    assert!(upd2.get("error").is_none(), "{upd2}");

    let done = poll_until_terminal(&app, BUILDER1_TOKEN, &wf_task_id).await;
    assert_eq!(done["status"], "completed", "{done}");
    assert_eq!(done["result"]["structuredContent"]["status"], "done", "{done}");
}

#[tokio::test]
async fn cooperative_cancel_transitions_running_in_process_task_to_cancelled() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("work");
    std::fs::create_dir_all(&ws).unwrap();
    let cfg = tasks_config(dir.path(), &ws, true);
    let (_hub, _state, app) = open_app(cfg);

    let (_, created) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        1,
        "run_cmd",
        json!({ "command": "sleep 10" }),
        tasks_caps(),
    )
    .await;
    assert_eq!(created["result"]["resultType"], "task", "{created}");
    let task_id = created["result"]["taskId"].as_str().unwrap().to_string();

    let (st, ack) = mcp_2026_cancel_task(&app, BUILDER1_TOKEN, 2, &task_id).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ack["result"]["resultType"], "complete", "{ack}");

    let final_res = poll_until_terminal(&app, BUILDER1_TOKEN, &task_id).await;
    assert_eq!(final_res["status"], "cancelled", "{final_res}");
}

#[tokio::test]
async fn ttl_expiry_pruning_startup_sweep_and_256kib_payload_cap() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("work");
    std::fs::create_dir_all(&ws).unwrap();

    let b1_owner = CallerOwner::from_identity(&AuthIdentity {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        verified: true,
        grant: None,
        org_id: DEFAULT_ORG.into(),
        principal: None,
        hub_bearer: true,
        oauth_grant_id: None,
        oauth_client_id: None,
        transport: ua_server::uds::Transport::Tcp,
    })
    .unwrap();

    // 1. Seed tasks at T0 = 10:00:00Z with 60s TTL.
    let t0 = "2026-12-27T10:00:00+00:00";
    let exp = mcp_tasks::add_ms_to_ts(t0, 60_000);
    let mut cfg0 = tasks_config(dir.path(), &ws, true);
    cfg0.clock = Clock::fixed("2026-12-27T10:00:00Z").unwrap();
    let hub0 = Hub::open(cfg0.clone()).unwrap();
    hub0.db()
        .write(|tx| {
            for (tid, kind, backing_id) in [
                ("task-ttl", McpTaskBackingKind::WorkflowRun, Some("wf-missing-for-ttl")),
                ("task-restart", McpTaskBackingKind::InProcess, None),
                ("task-wf-unbacked", McpTaskBackingKind::WorkflowRun, None),
                ("task-big", McpTaskBackingKind::InProcess, None),
            ] {
                mcp_tasks::insert_checked(
                    tx,
                    &NewMcpTask {
                        task_id: tid,
                        org_id: DEFAULT_ORG,
                        owner_key: &b1_owner.owner_key,
                        principal_digest: None,
                        tool_name: "run_cmd",
                        backing_kind: kind,
                        backing_id,
                        status_message: None,
                        now: t0,
                        ttl_ms: 60_000,
                        expires_at: &exp,
                    },
                    TaskCapacityLimits::default(),
                )?;
            }
            // Complete `task-big` with an oversized > 256 KiB payload.
            let huge = json!({
                "content": [{ "type": "text", "text": "A".repeat(MAX_TASK_PAYLOAD_BYTES + 1024) }],
                "isError": false
            })
            .to_string();
            mcp_tasks::transition_completed(tx, DEFAULT_ORG, "task-big", &huge, None, t0)?;
            Ok(())
        })
        .unwrap();
    drop(hub0);

    // 2. Opening a second AppState at T0 + 10s (like `ua call` beside a live
    //    `ua serve`) MUST NOT sweep `task-restart`; it stays `working` until
    //    `run_startup_sweep()` is explicitly invoked by `ua serve` after the
    //    serve lock is held.
    let mut cfg1 = tasks_config(dir.path(), &ws, true);
    cfg1.clock = Clock::fixed("2026-12-27T10:00:10Z").unwrap();
    let (_hub1, state1, app1) = open_app(cfg1);

    let (_, still_working) = mcp_2026_get_task(&app1, BUILDER1_TOKEN, 1, "task-restart").await;
    assert_eq!(
        still_working["result"]["status"], "working",
        "AppState::new must not fail in-process tasks before serve lock: {still_working}"
    );

    // Sweeps both `task-restart` (`in_process`) and `task-wf-unbacked`
    // (`workflow_run` with `backing_id IS NULL`), while leaving `task-ttl`
    // (`workflow_run` with persisted `backing_id`) intact.
    assert_eq!(state1.tasks.run_startup_sweep(), 2);
    let (_, restarted) = mcp_2026_get_task(&app1, BUILDER1_TOKEN, 2, "task-restart").await;
    assert_eq!(restarted["result"]["status"], "failed", "{restarted}");
    let (_, unbacked) = mcp_2026_get_task(&app1, BUILDER1_TOKEN, 21, "task-wf-unbacked").await;
    assert_eq!(unbacked["result"]["status"], "failed", "{unbacked}");
    assert_eq!(unbacked["result"]["statusMessage"], RESTART_INTERRUPTED_MESSAGE);
    assert_eq!(restarted["result"]["statusMessage"], RESTART_INTERRUPTED_MESSAGE);

    let (_, big) = mcp_2026_get_task(&app1, BUILDER1_TOKEN, 3, "task-big").await;
    assert_eq!(big["result"]["status"], "completed", "{big}");
    assert_eq!(big["result"]["result"]["isError"], true, "{big}");
    assert_eq!(big["result"]["result"]["structuredContent"]["error"], "payload_too_large");

    // 3. Advance clock past TTL (T0 + 65s): `task-ttl` transitions to `failed` (expired).
    let mut cfg2 = tasks_config(dir.path(), &ws, true);
    cfg2.clock = Clock::fixed("2026-12-27T10:01:05Z").unwrap();
    let (_hub2, _state2, app2) = open_app(cfg2);
    let (_, expired) = mcp_2026_get_task(&app2, BUILDER1_TOKEN, 4, "task-ttl").await;
    assert_eq!(expired["result"]["status"], "failed", "{expired}");
    assert!(expired["result"]["statusMessage"].as_str().unwrap_or("").contains("expired"), "{expired}");

    // 4. Advance clock past retention window (T0 + 130s): `task-ttl` is pruned -> opaque not_found.
    let mut cfg3 = tasks_config(dir.path(), &ws, true);
    cfg3.clock = Clock::fixed("2026-12-27T10:02:10Z").unwrap();
    let (_hub3, _state3, app3) = open_app(cfg3);
    let (_, pruned) = mcp_2026_get_task(&app3, BUILDER1_TOKEN, 5, "task-ttl").await;
    assert_eq!(pruned["error"]["data"]["error"], "not_found", "{pruned}");
}

#[tokio::test]
async fn dispatch_cancel_approval_failure_keeps_task_active_and_allows_retry() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let ws = dir.path().join("work");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&ws).unwrap();

    let mut cfg = tasks_config(&home, &ws, true);
    cfg.approval_tools = vec!["dispatch_cancel".into()];
    cfg.harnesses.insert(
        "sleep".into(),
        ua_core::config::HarnessConfig {
            argv: vec!["/bin/sh".into(), "-c".into(), "exec sleep 30".into()],
            workdir: Some(ws.clone()),
            timeout_s: 60,
            ..ua_core::config::HarnessConfig::default()
        },
    );
    let (hub, _state, app) = open_app(cfg);

    // Create a hub task to dispatch.
    let b1_caller = Caller {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    let hub_task_id = builtin_registry()
        .call(&hub, &b1_caller, "task_add", json!({ "title": "dispatch cancel test" }))
        .await
        .unwrap()["id"]
        .as_i64()
        .unwrap();

    // First call to `dispatch_task` via MCP tasks hits in-handler approval and
    // settles cleanly as `completed` with structured `approval_required` (Item 5).
    let (_, first) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        1,
        "dispatch_task",
        json!({ "task_id": hub_task_id, "agent": "builder-1", "harness": "sleep" }),
        tasks_caps(),
    )
    .await;
    assert_eq!(first["result"]["resultType"], "task", "{first}");
    assert_eq!(first["result"]["ttlMs"], DEFAULT_DURABLE_TTL_MS, "dispatch_task must get 1h TTL: {first}");
    let first_tid = first["result"]["taskId"].as_str().unwrap().to_string();
    let first_done = poll_until_terminal(&app, BUILDER1_TOKEN, &first_tid).await;
    assert_eq!(first_done["status"], "completed", "in-handler approval_required must not hang: {first_done}");
    assert_eq!(first_done["result"]["isError"], true, "{first_done}");
    assert_eq!(first_done["result"]["structuredContent"]["error"], "approval_required", "{first_done}");
    let dispatch_approval_id = first_done["result"]["structuredContent"]["approval_id"].as_i64().unwrap();

    // Human approves `dispatch_task`; second call launches a live dispatch run.
    builtin_registry()
        .call(
            &hub,
            &human_caller(),
            "approval_resolve",
            json!({ "id": dispatch_approval_id, "decision": "approve" }),
        )
        .await
        .unwrap();
    let (_, launched) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        2,
        "dispatch_task",
        json!({ "task_id": hub_task_id, "agent": "builder-1", "harness": "sleep" }),
        tasks_caps(),
    )
    .await;
    assert_eq!(launched["result"]["resultType"], "task", "{launched}");
    let task_id = launched["result"]["taskId"].as_str().unwrap().to_string();

    // Wait until `backing_id` is stored on `mcp_tasks`.
    let run_id = {
        let mut found = None;
        for _ in 0..100 {
            let tid = task_id.clone();
            if let Some(row) = hub.db().read(move |c| mcp_tasks::get_by_id(c, DEFAULT_ORG, &tid)).unwrap()
                && let Some(rid) = row.backing_id
            {
                found = Some(rid);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        found.expect("dispatch_task should persist backing_id")
    };

    // First `tasks/cancel`: `dispatch_cancel` is gated in `approval_tools`, so
    // `tasks/cancel` MUST return an error and MUST NOT mark `mcp_tasks` cancelled.
    let (_, cancel_err) = mcp_2026_cancel_task(&app, BUILDER1_TOKEN, 3, &task_id).await;
    assert!(cancel_err.get("error").is_some(), "gated dispatch_cancel must return error: {cancel_err}");
    assert_eq!(cancel_err["error"]["data"]["error"], "approval_required", "{cancel_err}");
    let cancel_approval_id = cancel_err["error"]["data"]["approval_id"].as_i64().unwrap();

    let (_, still_working) = mcp_2026_get_task(&app, BUILDER1_TOKEN, 4, &task_id).await;
    assert_eq!(
        still_working["result"]["status"], "working",
        "failed dispatch_cancel must keep mcp_tasks active: {still_working}"
    );

    // Approve `dispatch_cancel` and retry `tasks/cancel`: now it succeeds!
    builtin_registry()
        .call(
            &hub,
            &human_caller(),
            "approval_resolve",
            json!({ "id": cancel_approval_id, "decision": "approve" }),
        )
        .await
        .unwrap();
    let (st, cancel_ok) = mcp_2026_cancel_task(&app, BUILDER1_TOKEN, 5, &task_id).await;
    assert_eq!(st, StatusCode::OK);
    assert!(cancel_ok.get("error").is_none(), "retry cancel after approval must succeed: {cancel_ok}");

    let final_res = poll_until_terminal(&app, BUILDER1_TOKEN, &task_id).await;
    assert_eq!(final_res["status"], "cancelled", "{final_res}");
    let run_state: String = hub
        .db()
        .read(move |c| {
            Ok(c.query_row("SELECT state FROM dispatch_runs WHERE run_id = ?1", [run_id], |r| r.get(0))?)
        })
        .unwrap();
    assert_eq!(run_state, "cancelled");
}

#[tokio::test]
async fn in_process_cancel_with_policy_reservation_stops_handler_and_records_tool_call() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("work");
    std::fs::create_dir_all(&ws).unwrap();
    let policy_path = dir.path().join("policy.yaml");
    std::fs::write(&policy_path, "rules:\n  - {name: allow_all, type: tool, tool: \"*\", action: allow}\n")
        .unwrap();

    let mut cfg = tasks_config(dir.path(), &ws, true);
    cfg.policy_file = Some(policy_path);
    let hub = Hub::open(cfg).unwrap();
    ua_tools::people::bootstrap(&hub).unwrap();

    let started = Arc::new(tokio::sync::Notify::new());
    let dropped = Arc::new(AtomicBool::new(false));
    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let started_tool = started.clone();
    let dropped_tool = dropped.clone();
    let mut reg = builtin_registry();
    reg.add(
        ua_tools::tool("slow_policy_probe", "blocks until cancelled", move |_ctx, _: Value| {
            let started_tool = started_tool.clone();
            let dropped_tool = dropped_tool.clone();
            async move {
                let _guard = DropFlag(dropped_tool);
                started_tool.notify_one();
                std::future::pending::<ua_core::UaResult<Value>>().await
            }
        })
        .task_eligible(),
    );

    // Override `builder-1` to operator/unrestricted? `slow_policy_probe` is not
    // in `developer` profile allowlist; use `run_cmd` with policy file AND also
    // test `slow_policy_probe` via `McpTaskBridge` directly with `enforce_profile = false`.
    let state = AppState::new(hub.clone(), Arc::new(reg));
    let app = router(state.clone(), CancellationToken::new());

    // Part A: Custom task-eligible handler with loaded policy reservation is
    // genuinely aborted & dropped when cancelled (not detached!).
    let id = AuthIdentity {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        verified: true,
        grant: None,
        org_id: DEFAULT_ORG.into(),
        principal: None,
        hub_bearer: true,
        oauth_grant_id: None,
        oauth_client_id: None,
        transport: ua_server::uds::Transport::Tcp,
    };
    let owner = CallerOwner::from_identity(&id).unwrap();
    let caller = Caller {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    let spawned = state
        .tasks
        .spawn_task(ua_server::mcp_tasks::TaskSpawnRequest {
            identity: id.clone(),
            owner: owner.clone(),
            caller: caller.clone(),
            grant: None,
            session_anchor: None,
            provenance: None,
            oauth_context: None,
            tool_name: "slow_policy_probe".into(),
            args: json!({}),
        })
        .await
        .unwrap();
    let ua_server::mcp_tasks::TaskSpawnOutcome::Task(created) = spawned else {
        panic!("expected Task outcome");
    };
    tokio::time::timeout(Duration::from_secs(5), started.notified()).await.expect("handler should start");

    state.tasks.cancel_task(&id, &owner, caller, None, None, None, &created.task.task_id).await.unwrap();

    assert!(
        dropped.load(Ordering::SeqCst),
        "policy-reserved in-process handler must be aborted and unwound before tasks/cancel returns"
    );
    let (cancelled_rows, running_rows): (i64, i64) = hub
        .db()
        .read(|c| {
            let c1: i64 = c.query_row(
                "SELECT COUNT(*) FROM tool_calls WHERE tool = 'slow_policy_probe' AND outcome = 'cancelled'",
                [],
                |r| r.get(0),
            )?;
            let c2: i64 = c.query_row(
                "SELECT COUNT(*) FROM tool_calls WHERE tool = 'slow_policy_probe' AND outcome = 'running'",
                [],
                |r| r.get(0),
            )?;
            Ok((c1, c2))
        })
        .unwrap();
    assert_eq!(cancelled_rows, 1, "cancelled policy-reserved call must record tool_calls row");
    assert_eq!(running_rows, 0, "policy reservation must not remain running after cancel");

    // Part B: Same-org operator cancels `builder-1`'s `run_cmd` task (with
    // policy file loaded) -> records `tool_calls` row AND attributed
    // `mcp.task.cancelled` ledger event!
    let (_, rc_created) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        10,
        "run_cmd",
        json!({ "command": "sleep 10" }),
        tasks_caps(),
    )
    .await;
    let rc_tid = rc_created["result"]["taskId"].as_str().unwrap().to_string();
    let (st, op_can) = mcp_2026_cancel_task(&app, HUMAN_TOKEN, 11, &rc_tid).await;
    assert_eq!(st, StatusCode::OK);
    assert!(op_can.get("error").is_none(), "{op_can}");

    let rc_outcome: String = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT outcome FROM tool_calls WHERE tool = 'run_cmd' ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(rc_outcome, "cancelled", "cancelled run_cmd must write tool_calls row");

    let (originator, payload_str): (Option<String>, String) = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT originator, payload FROM event_log WHERE channel = 'mcp.task.cancelled' ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .unwrap();
    let payload: Value = serde_json::from_str(&payload_str).unwrap();
    assert_eq!(originator.as_deref(), Some("operator"));
    assert_eq!(payload["task_id"], rc_tid);
    assert_eq!(payload["tool_name"], "run_cmd");
    assert_eq!(payload["backing_kind"], "in_process");
    assert_eq!(payload["operator_override"], true);
    assert_eq!(payload["actor_label"], "operator");
    assert!(hub.db().read(ua_store::ledger::verify).unwrap().ok);
}

#[tokio::test]
async fn cancel_racing_before_dispatch_backing_id_stored_cancels_backing_run() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("work");
    std::fs::create_dir_all(&ws).unwrap();
    let cfg = tasks_config(dir.path(), &ws, true);
    let hub = Hub::open(cfg).unwrap();
    ua_tools::people::bootstrap(&hub).unwrap();

    // Seed a real hub task + live dispatch_runs row inside a custom
    // `dispatch_task` handler that pauses BEFORE returning `{ run_id }`, so
    // `tasks/cancel` is guaranteed to arrive while `mcp_tasks.backing_id IS NULL`.
    let created_run = Arc::new(tokio::sync::Notify::new());
    let release_create = Arc::new(tokio::sync::Notify::new());
    let cancel_called_with = Arc::new(std::sync::Mutex::new(None::<String>));

    let created_run_h = created_run.clone();
    let release_create_h = release_create.clone();
    let cancel_called_h = cancel_called_with.clone();

    let mut reg = ua_tools::Registry::default();
    reg.add(
        ua_tools::tool("dispatch_task", "simulated slow dispatch_task", move |ctx, _: Value| {
            let created_run_h = created_run_h.clone();
            let release_create_h = release_create_h.clone();
            async move {
                let run_id = "run-race-before-backing-id".to_string();
                let rid = run_id.clone();
                ctx.hub
                    .db()
                    .write_async(move |tx| {
                        tx.execute(
                            "INSERT INTO tasks (org_id, title, status, priority, created_at, updated_at) \
                             VALUES ('default', 'race task', 'doing', 'med', '2026-12-27T10:00:00+00:00', '2026-12-27T10:00:00+00:00')",
                            [],
                        )?;
                        let task_id = tx.last_insert_rowid();
                        tx.execute(
                            "INSERT INTO dispatch_runs (run_id, task_id, agent_label, state, actor, attempt, fence, created_at, updated_at, org_id) \
                             VALUES (?1, ?2, 'builder-1', 'launched', 'builder-1', 1, 1, '2026-12-27T10:00:00+00:00', '2026-12-27T10:00:00+00:00', 'default')",
                            params![rid, task_id],
                        )?;
                        Ok(())
                    })
                    .await?;
                created_run_h.notify_one();
                release_create_h.notified().await;
                Ok(json!({ "ok": true, "run_id": run_id, "state": "launched" }))
            }
        })
        .task_eligible(),
    );
    reg.add(ua_tools::tool(
        "dispatch_cancel",
        "simulated dispatch_cancel",
        move |ctx, args: Value| {
            let cancel_called_h = cancel_called_h.clone();
            async move {
                let rid = args["run_id"].as_str().unwrap().to_string();
                *cancel_called_h.lock().unwrap() = Some(rid.clone());
                let rid_db = rid.clone();
                ctx.hub
                    .db()
                    .write_async(move |tx| {
                        tx.execute(
                            "UPDATE dispatch_runs SET state = 'cancelled', termination_outcome = 'confirmed' WHERE run_id = ?1",
                            [rid_db],
                        )?;
                        Ok(())
                    })
                    .await?;
                Ok(json!({ "ok": true, "run_id": rid, "state": "cancelled", "cessation": "confirmed" }))
            }
        },
    ));

    let state = AppState::new(hub.clone(), Arc::new(reg));
    let id = AuthIdentity {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        verified: true,
        grant: None,
        org_id: DEFAULT_ORG.into(),
        principal: None,
        hub_bearer: true,
        oauth_grant_id: None,
        oauth_client_id: None,
        transport: ua_server::uds::Transport::Tcp,
    };
    let owner = CallerOwner::from_identity(&id).unwrap();
    let caller = Caller {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };

    let spawned = state
        .tasks
        .spawn_task(ua_server::mcp_tasks::TaskSpawnRequest {
            identity: id.clone(),
            owner: owner.clone(),
            caller: caller.clone(),
            grant: None,
            session_anchor: None,
            provenance: None,
            oauth_context: None,
            tool_name: "dispatch_task".into(),
            args: json!({}),
        })
        .await
        .unwrap();
    let ua_server::mcp_tasks::TaskSpawnOutcome::Task(created) = spawned else {
        panic!("expected Task outcome");
    };
    let task_id = created.task.task_id.clone();

    // Wait until the backing `dispatch_runs` row exists while `mcp_tasks.backing_id` is STILL `None`.
    tokio::time::timeout(Duration::from_secs(5), created_run.notified())
        .await
        .expect("dispatch_task should reach barrier");
    let before = hub
        .db()
        .read({
            let tid = task_id.clone();
            move |c| mcp_tasks::get_by_id(c, DEFAULT_ORG, &tid)
        })
        .unwrap()
        .unwrap();
    assert!(before.backing_id.is_none(), "precondition: backing_id must still be None");

    // Start `tasks/cancel` concurrently with releasing `dispatch_task`.
    let cancel_fut = state.tasks.cancel_task(&id, &owner, caller, None, None, None, &task_id);
    let release_fut = async {
        tokio::time::sleep(Duration::from_millis(30)).await;
        release_create.notify_one();
    };
    let (cancel_res, ()) = tokio::join!(cancel_fut, release_fut);
    cancel_res.unwrap();

    assert_eq!(
        cancel_called_with.lock().unwrap().as_deref(),
        Some("run-race-before-backing-id"),
        "tasks/cancel racing before backing_id is stored must await creation and cancel the backing run"
    );
    let dispatch_state: String = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT state FROM dispatch_runs WHERE run_id = 'run-race-before-backing-id'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(dispatch_state, "cancelled");
}

#[tokio::test]
async fn cancelling_running_workflow_run_clears_workflow_runs_status_and_lease() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("work");
    let wf_dir = dir.path().join("workflows");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&wf_dir).unwrap();
    std::fs::write(
        wf_dir.join("slow_wf.yaml"),
        r#"description: slow workflow for cancel test
steps:
  - name: snooze
    tool: run_cmd
    args:
      command: sleep 10
"#,
    )
    .unwrap();

    let mut cfg = tasks_config(dir.path(), &ws, true);
    cfg.workflow_dir = Some(wf_dir);
    let (hub, _state, app) = open_app(cfg);

    let (_, created) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        1,
        "workflow_run",
        json!({ "name": "slow_wf" }),
        tasks_caps(),
    )
    .await;
    assert_eq!(created["result"]["resultType"], "task", "{created}");
    assert_eq!(created["result"]["ttlMs"], DEFAULT_DURABLE_TTL_MS, "workflow_run must get 1h TTL: {created}");
    let task_id = created["result"]["taskId"].as_str().unwrap().to_string();

    // Wait until `workflow_runs` has a live `running` row with an active lease.
    let run_id = {
        let mut found = None;
        for _ in 0..100 {
            let row: Option<(String, String, Option<String>)> = hub
                .db()
                .read(|c| {
                    let mut stmt = c.prepare(
                        "SELECT run_id, status, lease_token FROM workflow_runs WHERE name = 'slow_wf' LIMIT 1",
                    )?;
                    let mut rows = stmt.query([])?;
                    if let Some(r) = rows.next()? {
                        Ok(Some((r.get(0)?, r.get(1)?, r.get(2)?)))
                    } else {
                        Ok(None)
                    }
                })
                .unwrap();
            if let Some((rid, st, lease)) = row
                && st == "running"
                && lease.is_some()
            {
                found = Some(rid);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        found.expect("workflow_runs row should become running with live lease")
    };

    let (st, cancel_ack) = mcp_2026_cancel_task(&app, BUILDER1_TOKEN, 2, &task_id).await;
    assert_eq!(st, StatusCode::OK);
    assert!(cancel_ack.get("error").is_none(), "{cancel_ack}");

    let final_res = poll_until_terminal(&app, BUILDER1_TOKEN, &task_id).await;
    assert_eq!(final_res["status"], "cancelled", "{final_res}");

    let (wf_status, lease_token, lease_expires_at): (String, Option<String>, Option<String>) = hub
        .db()
        .read(move |c| {
            Ok(c.query_row(
                "SELECT status, lease_token, lease_expires_at FROM workflow_runs WHERE run_id = ?1",
                [run_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?)
        })
        .unwrap();
    assert_ne!(wf_status, "running", "cancelling workflow task must clear running state");
    assert!(lease_token.is_none(), "cancelling workflow task must clear lease_token");
    assert!(lease_expires_at.is_none(), "cancelling workflow task must clear lease_expires_at");
}

#[tokio::test]
async fn finished_dispatch_polled_after_ttl_returns_completed_and_expired_in_process_stops() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("work");
    std::fs::create_dir_all(&ws).unwrap();

    let b1_owner = CallerOwner::from_identity(&AuthIdentity {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        verified: true,
        grant: None,
        org_id: DEFAULT_ORG.into(),
        principal: None,
        hub_bearer: true,
        oauth_grant_id: None,
        oauth_client_id: None,
        transport: ua_server::uds::Transport::Tcp,
    })
    .unwrap();

    // Part A: A `dispatch_run` that finished before being polled past TTL must
    // return `completed`, NOT a false TTL expiry `failed`.
    let mut cfg = tasks_config(dir.path(), &ws, true);
    cfg.clock = Clock::fixed("2026-12-27T10:05:00Z").unwrap();
    let (hub, _state, app) = open_app(cfg);

    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO tasks (org_id, title, status, priority, created_at, updated_at) \
                 VALUES ('default', 'done dispatch', 'done', 'med', '2026-12-27T10:00:00+00:00', '2026-12-27T10:00:30+00:00')",
                [],
            )?;
            let task_id = tx.last_insert_rowid();
            tx.execute(
                "INSERT INTO dispatch_runs (run_id, task_id, agent_label, state, actor, attempt, fence, evidence_ref, exit_code, created_at, updated_at, org_id) \
                 VALUES ('run-done-late', ?1, 'builder-1', 'finished', 'builder-1', 1, 1, 'ev-123', 0, '2026-12-27T10:00:00+00:00', '2026-12-27T10:00:30+00:00', 'default')",
                [task_id],
            )?;
            mcp_tasks::insert_checked(
                tx,
                &NewMcpTask {
                    task_id: "task-dispatch-late-poll",
                    org_id: DEFAULT_ORG,
                    owner_key: &b1_owner.owner_key,
                    principal_digest: None,
                    tool_name: "dispatch_task",
                    backing_kind: McpTaskBackingKind::DispatchRun,
                    backing_id: Some("run-done-late"),
                    status_message: None,
                    now: "2026-12-27T10:00:00+00:00",
                    ttl_ms: 60_000,
                    expires_at: "2026-12-27T10:01:00+00:00",
                },
                TaskCapacityLimits::default(),
            )?;
            Ok(())
        })
        .unwrap();

    let (_, got) = mcp_2026_get_task(&app, BUILDER1_TOKEN, 1, "task-dispatch-late-poll").await;
    assert_eq!(
        got["result"]["status"], "completed",
        "finished dispatch polled past TTL must return completed, not expired failed: {got}"
    );
    assert_eq!(got["result"]["result"]["structuredContent"]["state"], "finished", "{got}");
    assert_eq!(got["result"]["result"]["structuredContent"]["evidence_ref"], "ev-123", "{got}");

    // Part B: An active `in_process` task whose TTL elapses fires its
    // cancellation token and stops the running handler immediately on `get_task`.
    let started = Arc::new(tokio::sync::Notify::new());
    let dropped = Arc::new(AtomicBool::new(false));
    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let started_h = started.clone();
    let dropped_h = dropped.clone();
    let mut reg = ua_tools::Registry::default();
    reg.add(
        ua_tools::tool("slow_ttl_probe", "blocks until expired", move |_ctx, _: Value| {
            let started_h = started_h.clone();
            let dropped_h = dropped_h.clone();
            async move {
                let _g = DropFlag(dropped_h);
                started_h.notify_one();
                std::future::pending::<ua_core::UaResult<Value>>().await
            }
        })
        .task_eligible(),
    );

    let dir2 = tempfile::tempdir().unwrap();
    let ws2 = dir2.path().join("work");
    std::fs::create_dir_all(&ws2).unwrap();
    let mut cfg2 = tasks_config(dir2.path(), &ws2, true);
    cfg2.clock = Clock::fixed("2026-12-27T10:00:00Z").unwrap();
    let hub2 = Hub::open(cfg2).unwrap();
    let bridge = ua_server::mcp_tasks::McpTaskBridge::with_limits(
        hub2.clone(),
        Arc::new(reg),
        tokio_util::task::TaskTracker::new(),
        TaskCapacityLimits::default(),
        60_000,
    );
    let id = AuthIdentity {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        verified: true,
        grant: None,
        org_id: DEFAULT_ORG.into(),
        principal: None,
        hub_bearer: true,
        oauth_grant_id: None,
        oauth_client_id: None,
        transport: ua_server::uds::Transport::Tcp,
    };
    let owner = CallerOwner::from_identity(&id).unwrap();
    let caller = Caller {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    let spawned = bridge
        .spawn_task(ua_server::mcp_tasks::TaskSpawnRequest {
            identity: id.clone(),
            owner: owner.clone(),
            caller,
            grant: None,
            session_anchor: None,
            provenance: None,
            oauth_context: None,
            tool_name: "slow_ttl_probe".into(),
            args: json!({}),
        })
        .await
        .unwrap();
    let ua_server::mcp_tasks::TaskSpawnOutcome::Task(created) = spawned else {
        panic!("expected Task");
    };
    tokio::time::timeout(Duration::from_secs(5), started.notified()).await.unwrap();

    // Force expires_at into the past relative to clock (10:00:00Z) so `get_task` expires it.
    let tid = created.task.task_id.clone();
    hub2.db()
        .write(move |tx| {
            tx.execute(
                "UPDATE mcp_tasks SET expires_at = '2026-12-27T09:59:00+00:00' WHERE task_id = ?1",
                [tid],
            )?;
            Ok(())
        })
        .unwrap();

    let expired_res = bridge.get_task(&id, &owner, &created.task.task_id).await.unwrap();
    assert_eq!(expired_res.task.status(), rmcp::model::TaskStatus::Failed);
    assert_eq!(expired_res.task.task.status_message.as_deref(), Some(EXPIRED_TASK_MESSAGE));
    // Give the aborted worker task a moment to drop its DropFlag.
    for _ in 0..50 {
        if dropped.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(dropped.load(Ordering::SeqCst), "expiring an in-process task must stop its running worker");
}

#[tokio::test]
async fn in_handler_approval_on_run_cmd_and_langgraph_settles_cleanly_and_retry_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("work");
    std::fs::create_dir_all(&ws).unwrap();
    let cfg = tasks_config(dir.path(), &ws, true);
    let (hub, _state, app) = open_app(cfg);

    // 1. `run_cmd` with `../outside` triggers in-handler `path-escape` approval
    //    (even though `run_cmd` is NOT in `approval_tools`). It MUST settle as
    //    `completed` with structured `approval_required` (NOT hang in `input_required`).
    let (_, created) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        1,
        "run_cmd",
        json!({ "command": "echo ../outside" }),
        tasks_caps(),
    )
    .await;
    assert_eq!(created["result"]["resultType"], "task", "{created}");
    let task_id = created["result"]["taskId"].as_str().unwrap().to_string();
    let settled = poll_until_terminal(&app, BUILDER1_TOKEN, &task_id).await;
    assert_eq!(settled["status"], "completed", "{settled}");
    assert_eq!(settled["result"]["isError"], true, "{settled}");
    assert_eq!(settled["result"]["structuredContent"]["error"], "approval_required", "{settled}");
    let approval_id = settled["result"]["structuredContent"]["approval_id"].as_i64().unwrap();

    // Human approves -> retry succeeds!
    builtin_registry()
        .call(&hub, &human_caller(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
        .await
        .unwrap();
    let (_, retry) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        2,
        "run_cmd",
        json!({ "command": "echo ../outside" }),
        tasks_caps(),
    )
    .await;
    let retry_tid = retry["result"]["taskId"].as_str().unwrap().to_string();
    let retry_done = poll_until_terminal(&app, BUILDER1_TOKEN, &retry_tid).await;
    assert_eq!(retry_done["status"], "completed", "{retry_done}");
    assert_eq!(retry_done["result"]["isError"], false, "{retry_done}");
    assert!(
        retry_done["result"]["structuredContent"]["stdout"].as_str().unwrap_or("").contains("../outside"),
        "{retry_done}"
    );

    // 2. `langgraph_workflow_run` hitting `langgraph_governed_call` approval
    //    MUST settle cleanly as `completed` with structured `approval_required`
    //    (NOT hang in `input_required`).
    let b1 = Caller {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    let lg_task_id = builtin_registry()
        .call(&hub, &b1, "task_add", json!({ "title": "langgraph task" }))
        .await
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    builtin_registry().call(&hub, &b1, "task_claim", json!({ "id": lg_task_id })).await.unwrap();
    let (_, lg_created) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        3,
        "langgraph_workflow_run",
        json!({ "task_id": lg_task_id, "query": "verify release" }),
        tasks_caps(),
    )
    .await;
    assert_eq!(lg_created["result"]["resultType"], "task", "{lg_created}");
    let lg_tid = lg_created["result"]["taskId"].as_str().unwrap().to_string();
    let lg_done = poll_until_terminal(&app, BUILDER1_TOKEN, &lg_tid).await;
    assert_eq!(
        lg_done["status"], "completed",
        "langgraph approval must not hang in input_required: {lg_done}"
    );
    assert_eq!(lg_done["result"]["isError"], true, "{lg_done}");
    assert_eq!(lg_done["result"]["structuredContent"]["error"], "approval_required", "{lg_done}");
    assert!(lg_done["result"]["structuredContent"]["approval_id"].as_i64().is_some(), "{lg_done}");
    assert!(lg_done["result"]["structuredContent"]["run_id"].as_str().is_some(), "{lg_done}");
}

#[tokio::test]
async fn concurrent_tasks_update_resumes_approved_workflow_exactly_once() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("work");
    let wf_dir = dir.path().join("workflows");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&wf_dir).unwrap();
    std::fs::write(
        wf_dir.join("cas_demo.yaml"),
        r#"description: CAS resume test
steps:
  - name: add_one
    tool: task_add
    args:
      title: cas-created-exactly-once
"#,
    )
    .unwrap();

    let mut cfg = tasks_config(dir.path(), &ws, true);
    cfg.workflow_dir = Some(wf_dir);
    cfg.approval_tools = vec!["task_add".into()];
    let (hub, _state, app) = open_app(cfg);

    let (_, wf_created) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        1,
        "workflow_run",
        json!({ "name": "cas_demo" }),
        tasks_caps(),
    )
    .await;
    let wf_task_id = wf_created["result"]["taskId"].as_str().unwrap().to_string();

    // Poll until `input_required`.
    let approval_id = {
        let mut aid = None;
        for i in 0..100 {
            let (_, r) = mcp_2026_get_task(&app, BUILDER1_TOKEN, 10 + i, &wf_task_id).await;
            if r["result"]["status"] == "input_required" {
                let key = r["result"]["inputRequests"].as_object().unwrap().keys().next().unwrap().clone();
                aid = Some(key.strip_prefix("ua_approval_").unwrap().parse::<i64>().unwrap());
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        aid.expect("workflow should reach input_required")
    };

    builtin_registry()
        .call(&hub, &human_caller(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
        .await
        .unwrap();

    // Race two concurrent `tasks/update` calls!
    let ((st1, r1), (st2, r2)) = tokio::join!(
        mcp_2026_update_task(&app, BUILDER1_TOKEN, 200, &wf_task_id, json!({})),
        mcp_2026_update_task(&app, BUILDER1_TOKEN, 201, &wf_task_id, json!({}))
    );
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(st2, StatusCode::OK);
    assert!(r1.get("error").is_none(), "{r1}");
    assert!(r2.get("error").is_none(), "{r2}");

    let done = poll_until_terminal(&app, BUILDER1_TOKEN, &wf_task_id).await;
    assert_eq!(done["status"], "completed", "CAS resume must complete without conflict: {done}");
    assert_eq!(done["result"]["structuredContent"]["status"], "done", "{done}");

    let created_count: i64 = hub
        .db()
        .read(|c| {
            Ok(c.query_row("SELECT COUNT(*) FROM tasks WHERE title = 'cas-created-exactly-once'", [], |r| {
                r.get(0)
            })?)
        })
        .unwrap();
    assert_eq!(created_count, 1, "workflow step must execute exactly once");
}

#[tokio::test]
async fn failed_workflow_direct_path_matches_polled_refresh_backing_state() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("work");
    let wf_dir = dir.path().join("workflows");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&wf_dir).unwrap();
    // Step fails because `does-not-exist.txt` does not exist (`fs_read` is read-only -> workflow status `failed`).
    std::fs::write(
        wf_dir.join("failing_wf.yaml"),
        r#"description: failing workflow
steps:
  - name: missing_file
    tool: fs_read
    args:
      path: does-not-exist.txt
"#,
    )
    .unwrap();

    let mut cfg = tasks_config(dir.path(), &ws, true);
    cfg.workflow_dir = Some(wf_dir);
    let (hub, _state, app) = open_app(cfg);

    // 1. Direct path (`persist_ok_outcome`): must record `status = "failed"`.
    let (_, created) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        1,
        "workflow_run",
        json!({ "name": "failing_wf" }),
        tasks_caps(),
    )
    .await;
    let direct_tid = created["result"]["taskId"].as_str().unwrap().to_string();
    let direct_done = poll_until_terminal(&app, BUILDER1_TOKEN, &direct_tid).await;
    assert_eq!(
        direct_done["status"], "failed",
        "direct path for failed workflow must record TaskStatus::Failed: {direct_done}"
    );
    assert_eq!(direct_done["error"]["code"], -32000, "{direct_done}");
    assert_eq!(direct_done["error"]["data"]["status"], "failed", "{direct_done}");

    let wf_run_id = hub
        .db()
        .read({
            let tid = direct_tid.clone();
            move |c| Ok(mcp_tasks::get_by_id(c, DEFAULT_ORG, &tid)?.and_then(|r| r.backing_id))
        })
        .unwrap()
        .expect("workflow backing_id must be stored");

    // 2. Polled path (`refresh_backing_state`): seed a second `working` task
    //    pointing at the same `workflow_runs` row and verify identical `failed` status.
    let b1_owner = CallerOwner::from_identity(&AuthIdentity {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        verified: true,
        grant: None,
        org_id: DEFAULT_ORG.into(),
        principal: None,
        hub_bearer: true,
        oauth_grant_id: None,
        oauth_client_id: None,
        transport: ua_server::uds::Transport::Tcp,
    })
    .unwrap();
    let now = ua_core::time::now();
    let exp = mcp_tasks::add_ms_to_ts(&now, DEFAULT_DURABLE_TTL_MS);
    hub.db()
        .write(|tx| {
            mcp_tasks::insert_checked(
                tx,
                &NewMcpTask {
                    task_id: "task-polled-failed-wf",
                    org_id: DEFAULT_ORG,
                    owner_key: &b1_owner.owner_key,
                    principal_digest: None,
                    tool_name: "workflow_run",
                    backing_kind: McpTaskBackingKind::WorkflowRun,
                    backing_id: Some(&wf_run_id),
                    status_message: None,
                    now: &now,
                    ttl_ms: DEFAULT_DURABLE_TTL_MS,
                    expires_at: &exp,
                },
                TaskCapacityLimits::default(),
            )?;
            Ok(())
        })
        .unwrap();

    let (_, polled) = mcp_2026_get_task(&app, BUILDER1_TOKEN, 2, "task-polled-failed-wf").await;
    assert_eq!(polled["result"]["status"], direct_done["status"], "{polled}");
    assert_eq!(polled["result"]["error"]["code"], direct_done["error"]["code"], "{polled}");
    assert_eq!(polled["result"]["error"]["data"]["status"], "failed", "{polled}");
}

#[tokio::test]
async fn capacity_exhausted_race_preserves_one_time_approval_pass() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("work");
    std::fs::create_dir_all(&ws).unwrap();
    let mut cfg = tasks_config(dir.path(), &ws, true);
    cfg.approval_tools = vec!["run_cmd".into()];
    let (hub, _state, app) = open_app(cfg);

    // Park and approve two distinct long-running `run_cmd` calls so whichever
    // wins slot 16 stays `working` while the other hits `insert_checked`.
    let mut approvals = Vec::new();
    for (idx, cmd) in ["sleep 5", "sleep 6"].iter().enumerate() {
        let (_, parked) = mcp_2026_call_tool(
            &app,
            BUILDER1_TOKEN,
            1 + idx as u64,
            "run_cmd",
            json!({ "command": cmd }),
            tasks_caps(),
        )
        .await;
        assert_eq!(parked["result"]["resultType"], "complete", "{parked}");
        let aid = parked["result"]["structuredContent"]["approval_id"].as_i64().unwrap();
        builtin_registry()
            .call(&hub, &human_caller(), "approval_resolve", json!({ "id": aid, "decision": "approve" }))
            .await
            .unwrap();
        approvals.push((cmd.to_string(), aid));
    }

    // Fill 15 of 16 active slots for `builder-1`.
    let b1_owner = CallerOwner::from_identity(&AuthIdentity {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        verified: true,
        grant: None,
        org_id: DEFAULT_ORG.into(),
        principal: None,
        hub_bearer: true,
        oauth_grant_id: None,
        oauth_client_id: None,
        transport: ua_server::uds::Transport::Tcp,
    })
    .unwrap();
    let now = ua_core::time::now();
    let exp = mcp_tasks::add_ms_to_ts(&now, DEFAULT_TTL_MS);
    hub.db()
        .write(|tx| {
            for i in 0..(MAX_ACTIVE_PER_OWNER - 1) {
                let tid = format!("cap-race-seed-{i}");
                mcp_tasks::insert_checked(
                    tx,
                    &NewMcpTask {
                        task_id: &tid,
                        org_id: DEFAULT_ORG,
                        owner_key: &b1_owner.owner_key,
                        principal_digest: None,
                        tool_name: "run_cmd",
                        backing_kind: McpTaskBackingKind::InProcess,
                        backing_id: None,
                        status_message: None,
                        now: &now,
                        ttl_ms: DEFAULT_TTL_MS,
                        expires_at: &exp,
                    },
                    TaskCapacityLimits::default(),
                )?;
            }
            Ok(())
        })
        .unwrap();

    // Race both approved calls for the 16th slot!
    let ((_, r1), (_, r2)) = tokio::join!(
        mcp_2026_call_tool(
            &app,
            BUILDER1_TOKEN,
            10,
            "run_cmd",
            json!({ "command": approvals[0].0 }),
            tasks_caps(),
        ),
        mcp_2026_call_tool(
            &app,
            BUILDER1_TOKEN,
            11,
            "run_cmd",
            json!({ "command": approvals[1].0 }),
            tasks_caps(),
        ),
    );

    let (_won_idx, won_rpc, lost_idx, lost_rpc) =
        if r1["result"]["resultType"] == "task" { (0, r1, 1, r2) } else { (1, r2, 0, r1) };
    assert_eq!(won_rpc["result"]["resultType"], "task", "one call must win slot 16: {won_rpc}");
    assert_eq!(lost_rpc["error"]["code"], -32000, "loser must fail resource_exhausted: {lost_rpc}");
    assert_eq!(lost_rpc["error"]["data"]["error"], "resource_exhausted", "{lost_rpc}");

    // The rejected call's one-time approval pass MUST still be `approved` (unconsumed!).
    let lost_aid = approvals[lost_idx].1;
    let lost_status: String = hub
        .db()
        .read(move |c| {
            Ok(c.query_row("SELECT status FROM approvals WHERE id = ?1", [lost_aid], |r| r.get(0))?)
        })
        .unwrap();
    assert_eq!(
        lost_status, "approved",
        "capacity-exhausted call must NOT consume its one-time approval pass"
    );

    // Cancel the winner to free slot 16, then retry the loser — it MUST succeed
    // using its preserved one-time approval pass!
    let won_tid = won_rpc["result"]["taskId"].as_str().unwrap();
    let (_, can_ack) = mcp_2026_cancel_task(&app, BUILDER1_TOKEN, 12, won_tid).await;
    assert!(can_ack.get("error").is_none(), "{can_ack}");
    let won_done = poll_until_terminal(&app, BUILDER1_TOKEN, won_tid).await;
    assert_eq!(won_done["status"], "cancelled", "{won_done}");

    let (_, retry_rpc) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        13,
        "run_cmd",
        json!({ "command": approvals[lost_idx].0 }),
        tasks_caps(),
    )
    .await;
    assert_eq!(
        retry_rpc["result"]["resultType"], "task",
        "retried call must succeed using its preserved one-time pass: {retry_rpc}"
    );
    let retry_tid = retry_rpc["result"]["taskId"].as_str().unwrap();
    let (_, can_retry) = mcp_2026_cancel_task(&app, BUILDER1_TOKEN, 14, retry_tid).await;
    assert!(can_retry.get("error").is_none(), "{can_retry}");
    let retry_done = poll_until_terminal(&app, BUILDER1_TOKEN, retry_tid).await;
    assert_eq!(retry_done["status"], "cancelled", "{retry_done}");
}

#[tokio::test]
async fn malformed_args_without_approval_return_invalid_argument_sync_with_zero_task_rows() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("work");
    std::fs::create_dir_all(&ws).unwrap();
    let cfg = tasks_config(dir.path(), &ws, true);
    let (hub, _state, app) = open_app(cfg);

    // `run_cmd` without `approval_tools`, missing required `command` field.
    let (st, rpc) = mcp_2026_call_tool(&app, BUILDER1_TOKEN, 1, "run_cmd", json!({}), tasks_caps()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        rpc["result"]["resultType"], "complete",
        "malformed args must fail synchronously without spawning a task: {rpc}"
    );
    assert_eq!(rpc["result"]["isError"], true, "{rpc}");
    assert_eq!(rpc["result"]["structuredContent"]["error"], "invalid_argument", "{rpc}");
    assert_eq!(
        hub.db().read(mcp_tasks::count_rows).unwrap(),
        0,
        "malformed args must create zero mcp_tasks rows"
    );
}

#[tokio::test]
async fn workflow_cancel_aborts_nested_rate_limited_run_cmd_kills_child_and_records_tool_call() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("work");
    let wf_dir = dir.path().join("workflows");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&wf_dir).unwrap();

    // Script run as a direct child of `run_cmd`: records its PID, then ticks
    // a marker file repeatedly until killed.
    let pid_file = ws.join("marker.pid");
    let log_file = ws.join("marker.log");
    std::fs::write(
        ws.join("tick.sh"),
        "echo $$ > marker.pid\nwhile :; do\n  echo tick >> marker.log\n  sleep 0.05\ndone\n",
    )
    .unwrap();

    std::fs::write(
        wf_dir.join("nested_slow_wf.yaml"),
        r#"description: workflow with nested rate-limited run_cmd step
steps:
  - name: tick_loop
    tool: run_cmd
    args:
      command: sh tick.sh
  - name: should_never_run
    tool: run_cmd
    args:
      command: echo should-never-run
"#,
    )
    .unwrap();

    let policy_path = dir.path().join("policy.yaml");
    std::fs::write(
        &policy_path,
        "rules:\n  - {name: run_cmd_rate, type: rate_limit, tool: run_cmd, max_calls: 60, window_seconds: 60}\n",
    )
    .unwrap();

    let mut cfg = tasks_config(dir.path(), &ws, true);
    cfg.workflow_dir = Some(wf_dir);
    cfg.policy_file = Some(policy_path);
    cfg.shell_allowlist.push("sh".into());
    let (hub, _state, app) = open_app(cfg);

    let (_, created) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        1,
        "workflow_run",
        json!({ "name": "nested_slow_wf" }),
        tasks_caps(),
    )
    .await;
    assert_eq!(created["result"]["resultType"], "task", "{created}");
    let task_id = created["result"]["taskId"].as_str().unwrap().to_string();

    // Wait until the nested `run_cmd` child process is running (marker.pid + at
    // least one tick written) AND `mcp_tasks.backing_id` has already been
    // eagerly persisted while the workflow is still running!
    let mut child_pid: Option<i32> = None;
    let mut persisted_backing: Option<String> = None;
    for _ in 0..200 {
        if child_pid.is_none()
            && let Ok(txt) = std::fs::read_to_string(&pid_file)
            && let Ok(pid) = txt.trim().parse::<i32>()
            && std::fs::read_to_string(&log_file).is_ok_and(|s| !s.is_empty())
        {
            child_pid = Some(pid);
        }
        if persisted_backing.is_none() {
            let tid = task_id.clone();
            persisted_backing = hub
                .db()
                .read(move |c| Ok(mcp_tasks::get_by_id(c, DEFAULT_ORG, &tid)?.and_then(|r| r.backing_id)))
                .unwrap();
        }
        if child_pid.is_some() && persisted_backing.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let child_pid = child_pid.expect("nested run_cmd child should have started and written marker.pid");
    let run_id =
        persisted_backing.expect("workflow backing_id should be eagerly persisted while step is running");

    // Cancel the workflow task!
    let (st, cancel_ack) = mcp_2026_cancel_task(&app, BUILDER1_TOKEN, 2, &task_id).await;
    assert_eq!(st, StatusCode::OK);
    assert!(cancel_ack.get("error").is_none(), "{cancel_ack}");

    let final_res = poll_until_terminal(&app, BUILDER1_TOKEN, &task_id).await;
    assert_eq!(final_res["status"], "cancelled", "{final_res}");

    // (a) Child process is actually gone and stops writing ticks.
    let size_after_cancel = std::fs::metadata(&log_file).map(|m| m.len()).unwrap_or(0);
    tokio::time::sleep(Duration::from_millis(250)).await;
    let size_later = std::fs::metadata(&log_file).map(|m| m.len()).unwrap_or(0);
    assert_eq!(
        size_after_cancel, size_later,
        "nested run_cmd child process must stop writing markers after workflow cancel"
    );
    #[cfg(unix)]
    {
        let alive = std::process::Command::new("kill")
            .args(["-0", &child_pid.to_string()])
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(!alive, "nested run_cmd child pid {child_pid} must be gone after workflow cancel");
    }

    // (b) `tool_calls` has a `'cancelled'` row for the nested `run_cmd` step
    //     itself and zero lingering `'running'` rows!
    let (run_cmd_cancelled, run_cmd_running): (i64, i64) = hub
        .db()
        .read(|c| {
            let c1: i64 = c.query_row(
                "SELECT COUNT(*) FROM tool_calls WHERE tool = 'run_cmd' AND outcome = 'cancelled'",
                [],
                |r| r.get(0),
            )?;
            let c2: i64 = c.query_row(
                "SELECT COUNT(*) FROM tool_calls WHERE tool = 'run_cmd' AND outcome = 'running'",
                [],
                |r| r.get(0),
            )?;
            Ok((c1, c2))
        })
        .unwrap();
    assert_eq!(
        run_cmd_cancelled, 1,
        "nested rate-limited run_cmd step must record a 'cancelled' tool_calls row"
    );
    assert_eq!(run_cmd_running, 0, "nested run_cmd reservation must not remain 'running'");

    // (c) Backing `workflow_runs` row is stopped with no lease, and step 2 never ran.
    let (wf_status, lease): (String, Option<String>) = hub
        .db()
        .read({
            let rid = run_id.clone();
            move |c| {
                Ok(c.query_row(
                    "SELECT status, lease_token FROM workflow_runs WHERE run_id = ?1",
                    [rid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            }
        })
        .unwrap();
    assert_ne!(wf_status, "running");
    assert!(lease.is_none());
}

#[tokio::test]
async fn live_durable_dispatch_past_ttl_stays_working_across_get_reap_and_insert_then_completes() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("work");
    std::fs::create_dir_all(&ws).unwrap();

    let b1_owner = CallerOwner::from_identity(&AuthIdentity {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        verified: true,
        grant: None,
        org_id: DEFAULT_ORG.into(),
        principal: None,
        hub_bearer: true,
        oauth_grant_id: None,
        oauth_client_id: None,
        transport: ua_server::uds::Transport::Tcp,
    })
    .unwrap();

    // Clock is at 10:05:00Z, strictly past the task's `expires_at` (10:01:00Z).
    let mut cfg = tasks_config(dir.path(), &ws, true);
    cfg.clock = Clock::fixed("2026-12-27T10:05:00Z").unwrap();
    let (hub, state, app) = open_app(cfg);

    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO tasks (org_id, title, status, priority, created_at, updated_at) \
                 VALUES ('default', 'long dispatch', 'doing', 'med', '2026-12-27T10:00:00+00:00', '2026-12-27T10:00:00+00:00')",
                [],
            )?;
            let task_id = tx.last_insert_rowid();
            tx.execute(
                "INSERT INTO dispatch_runs (run_id, task_id, agent_label, state, actor, attempt, fence, created_at, updated_at, org_id) \
                 VALUES ('run-still-live', ?1, 'builder-1', 'running', 'builder-1', 1, 1, '2026-12-27T10:00:00+00:00', '2026-12-27T10:00:00+00:00', 'default')",
                [task_id],
            )?;
            mcp_tasks::insert_checked(
                tx,
                &NewMcpTask {
                    task_id: "task-live-past-ttl",
                    org_id: DEFAULT_ORG,
                    owner_key: &b1_owner.owner_key,
                    principal_digest: None,
                    tool_name: "dispatch_task",
                    backing_kind: McpTaskBackingKind::DispatchRun,
                    backing_id: Some("run-still-live"),
                    status_message: None,
                    now: "2026-12-27T10:00:00+00:00",
                    ttl_ms: 60_000,
                    expires_at: "2026-12-27T10:01:00+00:00",
                },
                TaskCapacityLimits::default(),
            )?;
            Ok(())
        })
        .unwrap();

    // 1. `tasks/get` past TTL while backing dispatch is still `running` MUST stay `working`!
    let (_, got_live) = mcp_2026_get_task(&app, BUILDER1_TOKEN, 1, "task-live-past-ttl").await;
    assert_eq!(
        got_live["result"]["status"], "working",
        "live durable dispatch past expires_at must stay working on tasks/get: {got_live}"
    );

    // 2. Background `reap_expired` MUST NOT expire it either!
    let (expired, pruned) = state.tasks.reap_expired().await;
    assert_eq!((expired, pruned), (0, 0), "reap_expired must not expire a live durable dispatch");
    let (_, after_reap) = mcp_2026_get_task(&app, BUILDER1_TOKEN, 2, "task-live-past-ttl").await;
    assert_eq!(after_reap["result"]["status"], "working", "{after_reap}");

    // 3. Spawning a brand-new task (running `insert_checked_returning_expired`) MUST NOT expire it!
    let (_, spawned_new) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        3,
        "run_cmd",
        json!({ "command": "echo sibling-task" }),
        tasks_caps(),
    )
    .await;
    assert_eq!(spawned_new["result"]["resultType"], "task", "{spawned_new}");
    let new_tid = spawned_new["result"]["taskId"].as_str().unwrap();
    let _ = poll_until_terminal(&app, BUILDER1_TOKEN, new_tid).await;

    let (_, still_live) = mcp_2026_get_task(&app, BUILDER1_TOKEN, 4, "task-live-past-ttl").await;
    assert_eq!(
        still_live["result"]["status"], "working",
        "insert_checked must not expire a live durable dispatch: {still_live}"
    );

    // 4. Once the backing `dispatch_runs` row finishes, `tasks/get` reports `completed`!
    hub.db()
        .write(|tx| {
            tx.execute(
                "UPDATE dispatch_runs SET state = 'finished', evidence_ref = 'ev-live-done', exit_code = 0 \
                 WHERE run_id = 'run-still-live'",
                [],
            )?;
            Ok(())
        })
        .unwrap();

    let (_, completed) = mcp_2026_get_task(&app, BUILDER1_TOKEN, 5, "task-live-past-ttl").await;
    assert_eq!(
        completed["result"]["status"], "completed",
        "once live backing dispatch finishes, tasks/get must report completed: {completed}"
    );
    assert_eq!(completed["result"]["result"]["structuredContent"]["state"], "finished");
    assert_eq!(completed["result"]["result"]["structuredContent"]["evidence_ref"], "ev-live-done");
}

#[tokio::test]
async fn overdue_workflow_lapsed_lease_ends_and_frees_slot_while_live_lease_stays_working() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let mut cfg = tasks_config(dir.path(), &ws, true);
    cfg.clock = ua_core::time::Clock::fixed("2026-12-27T11:30:00Z").unwrap();
    let (hub, state, app) = open_app(cfg);

    let b1_id = AuthIdentity {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        verified: true,
        grant: None,
        org_id: DEFAULT_ORG.into(),
        principal: None,
        hub_bearer: true,
        oauth_grant_id: None,
        oauth_client_id: None,
        transport: ua_server::uds::Transport::Tcp,
    };
    let b1_owner = CallerOwner::from_identity(&b1_id).unwrap();
    let b2_id = AuthIdentity { label: "builder-2".into(), ..b1_id.clone() };
    let b2_owner = CallerOwner::from_identity(&b2_id).unwrap();

    // Fill builder-1's full 16-task per-owner cap with backed workflow tasks
    // whose TTL elapsed (`11:00 < 11:30`), whose workflow lease lapsed
    // (`10:10 < 11:30`), and which have NO active worker in this process
    // (simulating a hub restart mid-workflow). Also seed one backed workflow
    // task for builder-2 past TTL (`11:00 < 11:30`) with a LIVE lease
    // (`11:45 > 11:30`).
    hub.db()
        .write(|tx| {
            for i in 0..mcp_tasks::MAX_ACTIVE_PER_OWNER {
                let rid = format!("wf-abandoned-{i}");
                let tid = format!("task-wf-abandoned-{i}");
                ua_store::workflows::create_run(
                    tx,
                    &ua_store::workflows::NewRun {
                        org_id: DEFAULT_ORG,
                        run_id: &rid,
                        kind: "workflow",
                        name: "demo",
                        definition_digest: "d1",
                        definition: "{}",
                        inputs_text: "{}",
                        inputs_sha256: "i1",
                        task_id: None,
                        owner: "builder-1",
                        owner_profile: "developer",
                    },
                )?;
                ua_store::workflows::acquire_lease(
                    tx,
                    DEFAULT_ORG,
                    &rid,
                    &format!("lease-old-{i}"),
                    "2026-12-27T10:10:00+00:00",
                )?;
                mcp_tasks::insert_checked(
                    tx,
                    &NewMcpTask {
                        task_id: &tid,
                        org_id: DEFAULT_ORG,
                        owner_key: &b1_owner.owner_key,
                        principal_digest: None,
                        tool_name: "workflow_run",
                        backing_kind: McpTaskBackingKind::WorkflowRun,
                        backing_id: Some(&rid),
                        status_message: None,
                        now: "2026-12-27T10:00:00+00:00",
                        ttl_ms: mcp_tasks::DEFAULT_DURABLE_TTL_MS,
                        expires_at: "2026-12-27T11:00:00+00:00",
                    },
                    TaskCapacityLimits::default(),
                )?;
            }

            ua_store::workflows::create_run(
                tx,
                &ua_store::workflows::NewRun {
                    org_id: DEFAULT_ORG,
                    run_id: "wf-live-lease",
                    kind: "workflow",
                    name: "demo",
                    definition_digest: "d1",
                    definition: "{}",
                    inputs_text: "{}",
                    inputs_sha256: "i1",
                    task_id: None,
                    owner: "builder-2",
                    owner_profile: "developer",
                },
            )?;
            ua_store::workflows::acquire_lease(
                tx,
                DEFAULT_ORG,
                "wf-live-lease",
                "lease-live",
                "2026-12-27T11:45:00+00:00",
            )?;
            mcp_tasks::insert_checked(
                tx,
                &NewMcpTask {
                    task_id: "task-wf-live-lease",
                    org_id: DEFAULT_ORG,
                    owner_key: &b2_owner.owner_key,
                    principal_digest: None,
                    tool_name: "workflow_run",
                    backing_kind: McpTaskBackingKind::WorkflowRun,
                    backing_id: Some("wf-live-lease"),
                    status_message: None,
                    now: "2026-12-27T10:00:00+00:00",
                    ttl_ms: mcp_tasks::DEFAULT_DURABLE_TTL_MS,
                    expires_at: "2026-12-27T11:00:00+00:00",
                },
                TaskCapacityLimits::default(),
            )?;
            Ok(())
        })
        .unwrap();

    // 1. Live-lease workflow past TTL stays `working` on both `tasks/get` and `reap_expired`.
    let (_, got_live) = mcp_2026_get_task(&app, BUILDER2_TOKEN, 1, "task-wf-live-lease").await;
    assert_eq!(got_live["result"]["status"], "working", "{got_live}");

    // 2. Single `tasks/get` on one abandoned lapsed-lease workflow ends it as
    //    `failed` and includes `run_id` in the error so the run can still be resumed.
    let (_, got_one) = mcp_2026_get_task(&app, BUILDER1_TOKEN, 2, "task-wf-abandoned-0").await;
    assert_eq!(got_one["result"]["status"], "failed", "{got_one}");
    assert_eq!(got_one["result"]["error"]["data"]["run_id"], "wf-abandoned-0", "{got_one}");
    assert!(
        got_one["result"]["error"]["message"].as_str().unwrap_or_default().contains("wf-abandoned-0"),
        "error message must include run_id: {got_one}"
    );

    // 3. `reap_expired()` expires the remaining 15 abandoned lapsed-lease
    //    workflow tasks without touching builder-2's live-lease task!
    let (expired, pruned) = state.tasks.reap_expired().await;
    assert_eq!((expired, pruned), (15, 0), "all 15 remaining abandoned workflow tasks should expire");

    let (_, still_live) = mcp_2026_get_task(&app, BUILDER2_TOKEN, 3, "task-wf-live-lease").await;
    assert_eq!(still_live["result"]["status"], "working", "{still_live}");

    // 4. Capacity slots are genuinely freed: builder-1 can now spawn a new task!
    let (_, spawned) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        4,
        "run_cmd",
        json!({ "command": "echo slot-freed" }),
        tasks_caps(),
    )
    .await;
    assert_eq!(spawned["result"]["resultType"], "task", "slots must be freed after expiry: {spawned}");
    let new_tid = spawned["result"]["taskId"].as_str().unwrap();
    let done = poll_until_terminal(&app, BUILDER1_TOKEN, new_tid).await;
    assert_eq!(done["status"], "completed", "{done}");
}

#[tokio::test]
async fn workflow_approval_denied_revoked_pending_and_approved_unresumed_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let mut cfg = tasks_config(dir.path(), &ws, true);
    cfg.clock = ua_core::time::Clock::fixed("2026-12-27T11:30:00Z").unwrap();
    let (hub, state, app) = open_app(cfg);

    let b1_id = AuthIdentity {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        verified: true,
        grant: None,
        org_id: DEFAULT_ORG.into(),
        principal: None,
        hub_bearer: true,
        oauth_grant_id: None,
        oauth_client_id: None,
        transport: ua_server::uds::Transport::Tcp,
    };
    let b1_owner = CallerOwner::from_identity(&b1_id).unwrap();
    let now_seed = "2026-12-27T10:00:00+00:00";

    let seed_paused = |tx: &mut ua_store::WriteTx<'_>,
                       tid: &str,
                       rid: &str,
                       approval_status: Option<&str>,
                       expires_at: &str|
     -> ua_core::UaResult<i64> {
        let aid = if let Some(st) = approval_status {
            tx.execute(
                "INSERT INTO approvals (org_id, tool, payload, status, requested_by, created_at, updated_at) \
                 VALUES (?1, 'task_add', '{}', ?2, 'builder-1', ?3, ?3)",
                rusqlite::params![DEFAULT_ORG, st, now_seed],
            )?;
            tx.last_insert_rowid()
        } else {
            999_999
        };
        ua_store::workflows::create_run(
            tx,
            &ua_store::workflows::NewRun {
                org_id: DEFAULT_ORG,
                run_id: rid,
                kind: "workflow",
                name: "demo",
                definition_digest: "d1",
                definition: "{}",
                inputs_text: "{}",
                inputs_sha256: "i1",
                task_id: None,
                owner: "builder-1",
                owner_profile: "developer",
            },
        )?;
        tx.execute("UPDATE workflow_runs SET status = 'pending-approval' WHERE run_id = ?1", [rid])?;
        tx.execute(
            "INSERT INTO workflow_checkpoints \
                (org_id, run_id, seq, step_index, step_name, iteration, tool, status, attempts, approval_id, created_at) \
             VALUES (?1, ?2, 1, 0, 'step1', 0, 'task_add', 'pending-approval', 1, ?3, ?4)",
            rusqlite::params![DEFAULT_ORG, rid, aid, now_seed],
        )?;
        mcp_tasks::insert_checked(
            tx,
            &NewMcpTask {
                task_id: tid,
                org_id: DEFAULT_ORG,
                owner_key: &b1_owner.owner_key,
                principal_digest: None,
                tool_name: "workflow_run",
                backing_kind: McpTaskBackingKind::WorkflowRun,
                backing_id: Some(rid),
                status_message: None,
                now: now_seed,
                ttl_ms: mcp_tasks::DEFAULT_DURABLE_TTL_MS,
                expires_at,
            },
            TaskCapacityLimits::default(),
        )?;
        mcp_tasks::transition_input_required(tx, DEFAULT_ORG, tid, aid, Some("awaiting approval"), now_seed)?;
        Ok(aid)
    };

    hub.db()
        .write(|tx| {
            // 1. Pending approval past TTL (`11:00 < 11:30`) -> MUST stay `input_required`.
            seed_paused(
                tx,
                "task-pending-overdue",
                "wf-pending",
                Some("pending"),
                "2026-12-27T11:00:00+00:00",
            )?;
            // 2. Denied approval past TTL -> MUST settle as `failed` and free slot.
            seed_paused(tx, "task-denied-reap", "wf-denied", Some("denied"), "2026-12-27T11:00:00+00:00")?;
            // 3. Revoked approval (one checked via `tasks/update`, one via `reap_expired`).
            seed_paused(
                tx,
                "task-revoked-update",
                "wf-revoked-1",
                Some("revoked"),
                "2026-12-27T12:00:00+00:00",
            )?;
            seed_paused(
                tx,
                "task-revoked-reap",
                "wf-revoked-2",
                Some("revoked"),
                "2026-12-27T11:00:00+00:00",
            )?;
            // 4. Missing approval row checked via `tasks/update`.
            seed_paused(tx, "task-missing-approval", "wf-missing", None, "2026-12-27T12:00:00+00:00")?;
            // 5. Approved-but-never-resumed: one before TTL (stays `input_required`),
            //    one past TTL (expires to `failed` with `run_id` in error).
            seed_paused(
                tx,
                "task-approved-fresh",
                "wf-approved-fresh",
                Some("approved"),
                "2026-12-27T12:00:00+00:00",
            )?;
            seed_paused(
                tx,
                "task-approved-overdue",
                "wf-approved-overdue",
                Some("approved"),
                "2026-12-27T11:00:00+00:00",
            )?;
            Ok(())
        })
        .unwrap();

    // A. `tasks/update` on a revoked approval settles as `failed` naming `revoked`.
    let (st_rev, _) = mcp_2026_update_task(&app, BUILDER1_TOKEN, 1, "task-revoked-update", json!({})).await;
    assert_eq!(st_rev, StatusCode::OK);
    let (_, got_rev) = mcp_2026_get_task(&app, BUILDER1_TOKEN, 2, "task-revoked-update").await;
    assert_eq!(got_rev["result"]["status"], "failed", "{got_rev}");
    assert_eq!(got_rev["result"]["error"]["data"]["approval_state"], "revoked", "{got_rev}");
    assert!(
        got_rev["result"]["error"]["message"].as_str().unwrap_or_default().contains("revoked"),
        "revoked error must name state: {got_rev}"
    );

    // B. `tasks/update` on a missing approval row settles as `failed` naming `missing`.
    let (st_miss, _) =
        mcp_2026_update_task(&app, BUILDER1_TOKEN, 3, "task-missing-approval", json!({})).await;
    assert_eq!(st_miss, StatusCode::OK);
    let (_, got_miss) = mcp_2026_get_task(&app, BUILDER1_TOKEN, 4, "task-missing-approval").await;
    assert_eq!(got_miss["result"]["status"], "failed", "{got_miss}");
    assert_eq!(got_miss["result"]["error"]["data"]["approval_state"], "missing", "{got_miss}");

    // C. Background reaper settles `task-denied-reap` and `task-revoked-reap` as
    //    `failed`, expires `task-approved-overdue` with `run_id`, and keeps
    //    `task-pending-overdue` and `task-approved-fresh` in `input_required`!
    let (expired, pruned) = state.tasks.reap_expired().await;
    assert_eq!((expired, pruned), (1, 0), "only task-approved-overdue expires via TTL");

    let (_, got_pending) = mcp_2026_get_task(&app, BUILDER1_TOKEN, 5, "task-pending-overdue").await;
    assert_eq!(
        got_pending["result"]["status"], "input_required",
        "still-pending approval past TTL must stay input_required: {got_pending}"
    );

    let (_, got_denied) = mcp_2026_get_task(&app, BUILDER1_TOKEN, 6, "task-denied-reap").await;
    assert_eq!(got_denied["result"]["status"], "failed", "{got_denied}");
    assert_eq!(got_denied["result"]["error"]["data"]["approval_state"], "denied", "{got_denied}");

    let (_, got_rev_reap) = mcp_2026_get_task(&app, BUILDER1_TOKEN, 7, "task-revoked-reap").await;
    assert_eq!(got_rev_reap["result"]["status"], "failed", "{got_rev_reap}");
    assert_eq!(got_rev_reap["result"]["error"]["data"]["approval_state"], "revoked", "{got_rev_reap}");

    let (_, got_app_fresh) = mcp_2026_get_task(&app, BUILDER1_TOKEN, 8, "task-approved-fresh").await;
    assert_eq!(
        got_app_fresh["result"]["status"], "input_required",
        "approved approval before TTL stays input_required until resumed: {got_app_fresh}"
    );

    let (_, got_app_over) = mcp_2026_get_task(&app, BUILDER1_TOKEN, 9, "task-approved-overdue").await;
    assert_eq!(got_app_over["result"]["status"], "failed", "{got_app_over}");
    assert_eq!(got_app_over["result"]["error"]["data"]["run_id"], "wf-approved-overdue", "{got_app_over}");
    assert!(
        got_app_over["result"]["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("wf-approved-overdue"),
        "approved-but-unresumed expiry must include run_id: {got_app_over}"
    );

    // Verify only the 2 live `input_required` tasks still occupy active capacity slots.
    let active_count: i64 = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM mcp_tasks WHERE owner_key = ?1 AND status IN ('working', 'input_required')",
                [&b1_owner.owner_key],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(active_count, 2, "denied, revoked, missing, and overdue-approved tasks must free slots");
}

#[tokio::test]
async fn direct_workflow_resume_followed_by_tasks_update_never_fails_running_task() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let mut cfg = tasks_config(dir.path(), &ws, true);
    cfg.clock = ua_core::time::Clock::fixed("2026-12-27T10:05:00Z").unwrap();
    let (hub, _state, app) = open_app(cfg);

    let b1_id = AuthIdentity {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        verified: true,
        grant: None,
        org_id: DEFAULT_ORG.into(),
        principal: None,
        hub_bearer: true,
        oauth_grant_id: None,
        oauth_client_id: None,
        transport: ua_server::uds::Transport::Tcp,
    };
    let b1_owner = CallerOwner::from_identity(&b1_id).unwrap();
    let now_seed = "2026-12-27T10:00:00+00:00";

    // Simulate a workflow paused on approval that the client resumed directly
    // via `workflow_run(run_id, resume=true)`:
    // - `approvals.status = 'consumed'` (the direct resume used the pass),
    // - `workflow_runs.status = 'running'` with a live lease,
    // - `mcp_tasks.status` is still `'input_required'` on that approval_id.
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO approvals (org_id, tool, payload, status, requested_by, created_at, updated_at) \
                 VALUES (?1, 'task_add', '{}', 'consumed', 'builder-1', ?2, ?2)",
                rusqlite::params![DEFAULT_ORG, now_seed],
            )?;
            let aid = tx.last_insert_rowid();
            ua_store::workflows::create_run(
                tx,
                &ua_store::workflows::NewRun {
                    org_id: DEFAULT_ORG,
                    run_id: "wf-direct-resumed",
                    kind: "workflow",
                    name: "demo",
                    definition_digest: "d1",
                    definition: "{}",
                    inputs_text: "{}",
                    inputs_sha256: "i1",
                    task_id: None,
                    owner: "builder-1",
                    owner_profile: "developer",
                },
            )?;
            ua_store::workflows::acquire_lease(
                tx,
                DEFAULT_ORG,
                "wf-direct-resumed",
                "lease-direct",
                "2026-12-27T10:15:00+00:00",
            )?;
            tx.execute(
                "INSERT INTO workflow_checkpoints \
                    (org_id, run_id, seq, step_index, step_name, iteration, tool, status, attempts, approval_id, created_at) \
                 VALUES (?1, 'wf-direct-resumed', 1, 0, 'step1', 0, 'task_add', 'pending-approval', 1, ?2, ?3)",
                rusqlite::params![DEFAULT_ORG, aid, now_seed],
            )?;
            mcp_tasks::insert_checked(
                tx,
                &NewMcpTask {
                    task_id: "task-direct-resumed",
                    org_id: DEFAULT_ORG,
                    owner_key: &b1_owner.owner_key,
                    principal_digest: None,
                    tool_name: "workflow_run",
                    backing_kind: McpTaskBackingKind::WorkflowRun,
                    backing_id: Some("wf-direct-resumed"),
                    status_message: None,
                    now: now_seed,
                    ttl_ms: mcp_tasks::DEFAULT_DURABLE_TTL_MS,
                    expires_at: "2026-12-27T11:00:00+00:00",
                },
                TaskCapacityLimits::default(),
            )?;
            mcp_tasks::transition_input_required(
                tx,
                DEFAULT_ORG,
                "task-direct-resumed",
                aid,
                Some("awaiting approval"),
                now_seed,
            )?;
            Ok(())
        })
        .unwrap();

    // Calling `tasks/update` after the direct resume MUST acknowledge cleanly
    // and MUST NOT mark the running task as `failed` (`approval_consumed`)!
    let (st_upd, _) = mcp_2026_update_task(&app, BUILDER1_TOKEN, 1, "task-direct-resumed", json!({})).await;
    assert_eq!(st_upd, StatusCode::OK);

    let (_, got_running) = mcp_2026_get_task(&app, BUILDER1_TOKEN, 2, "task-direct-resumed").await;
    assert_eq!(
        got_running["result"]["status"], "working",
        "direct workflow resume followed by tasks/update must keep task working, not failed: {got_running}"
    );

    // Once the directly resumed workflow finishes, `tasks/get` reports `completed`.
    hub.db()
        .write(|tx| {
            tx.execute("UPDATE workflow_runs SET status = 'done' WHERE run_id = 'wf-direct-resumed'", [])?;
            Ok(())
        })
        .unwrap();
    let (_, got_done) = mcp_2026_get_task(&app, BUILDER1_TOKEN, 3, "task-direct-resumed").await;
    assert_eq!(got_done["result"]["status"], "completed", "{got_done}");
}

#[tokio::test]
async fn late_approval_after_ttl_resumes_and_completes_while_unresumed_expires_after_fresh_ttl() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let wf_dir = dir.path().join("workflows");
    std::fs::create_dir_all(&wf_dir).unwrap();
    std::fs::write(
        wf_dir.join("late-approval-wf.yaml"),
        r#"steps:
  - name: step_gated
    tool: task_add
    args:
      title: "created after late approval"
"#,
    )
    .unwrap();

    // Part A: Human approves AFTER the original 1-hour task TTL elapsed
    // (task created 10:00, expires_at 11:00, approved at 11:05). Both reaper
    // and reads keep it `input_required`, and `tasks/update` resumes with a
    // fresh deadline (`now + ttl_ms`) and completes!
    let mut cfg = tasks_config(dir.path(), &ws, true);
    cfg.workflow_dir = Some(wf_dir);
    cfg.approval_tools = vec!["task_add".into()];
    cfg.clock = ua_core::time::Clock::fixed("2026-12-27T11:05:00Z").unwrap();
    let (hub, state, app) = open_app(cfg);

    let (_, created) = mcp_2026_call_tool(
        &app,
        BUILDER1_TOKEN,
        1,
        "workflow_run",
        json!({ "name": "late-approval-wf" }),
        tasks_caps(),
    )
    .await;
    assert_eq!(created["result"]["resultType"], "task", "{created}");
    let tid = created["result"]["taskId"].as_str().unwrap().to_string();

    // Wait for workflow to park at `input_required`.
    let mut approval_id = None;
    for i in 0..100 {
        let (_, r) = mcp_2026_get_task(&app, BUILDER1_TOKEN, 10 + i, &tid).await;
        if r["result"]["status"] == "input_required" {
            let reqs = r["result"]["inputRequests"].as_object().unwrap();
            let first = reqs.values().next().unwrap();
            let url = first["params"]["url"].as_str().unwrap();
            approval_id = url.rsplit('/').next().and_then(|s| s.parse::<i64>().ok());
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let aid = approval_id.expect("workflow task should reach input_required");

    // Backdate the task so its original 1-hour TTL ALREADY elapsed at `11:00`
    // while clock is `11:05`.
    hub.db()
        .write({
            let tid_db = tid.clone();
            move |tx| {
                tx.execute(
                    "UPDATE mcp_tasks SET created_at = '2026-12-27T10:00:00+00:00', \
                        expires_at = '2026-12-27T11:00:00+00:00' WHERE task_id = ?1",
                    [tid_db],
                )?;
                Ok(())
            }
        })
        .unwrap();

    // Human approves late at `11:05` (resolved_at = `11:05`, so resume window runs until `12:05`).
    state
        .registry
        .call(&hub, &human_caller(), "approval_resolve", json!({ "id": aid, "decision": "approve" }))
        .await
        .unwrap();

    // Reaper AND `tasks/get` MUST keep the task alive in `input_required` (NOT expire it!).
    assert_eq!(state.tasks.reap_expired().await, (0, 0), "late approval must stay live for a full TTL");
    let (_, still_waiting) = mcp_2026_get_task(&app, BUILDER1_TOKEN, 200, &tid).await;
    assert_eq!(
        still_waiting["result"]["status"], "input_required",
        "late approval must remain resumable: {still_waiting}"
    );

    // `tasks/update` wins CAS (refreshing `expires_at = 11:05 + 1h = 12:05`),
    // resumes the workflow, and completes cleanly!
    let (upd_st, _) = mcp_2026_update_task(&app, BUILDER1_TOKEN, 201, &tid, json!({})).await;
    assert_eq!(upd_st, StatusCode::OK);
    let done = poll_until_terminal(&app, BUILDER1_TOKEN, &tid).await;
    assert_eq!(done["status"], "completed", "late-approved workflow must resume and complete: {done}");

    // Verify `expires_at` was refreshed forward beyond the old `11:00` deadline.
    let final_row = hub
        .db()
        .read({
            let tid_db = tid.clone();
            move |c| mcp_tasks::get_by_id(c, DEFAULT_ORG, &tid_db)
        })
        .unwrap()
        .unwrap();
    assert!(
        final_row.expires_at.as_str() > "2026-12-27T11:05:00+00:00",
        "resumed task must carry refreshed deadline, got {}",
        final_row.expires_at
    );

    // Part B: A second task approved late at `11:05` (original expires_at `11:00`)
    // and left unresumed past another full TTL (`12:06 > 12:05`) expires with `run_id`!
    let dir_b = tempfile::tempdir().unwrap();
    let ws_b = dir_b.path().join("ws");
    std::fs::create_dir_all(&ws_b).unwrap();
    let mut cfg_b = tasks_config(dir_b.path(), &ws_b, true);
    cfg_b.clock = ua_core::time::Clock::fixed("2026-12-27T12:06:00Z").unwrap();
    let (hub_b, state_b, app_b) = open_app(cfg_b);

    let b1_id = AuthIdentity {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        verified: true,
        grant: None,
        org_id: DEFAULT_ORG.into(),
        principal: None,
        hub_bearer: true,
        oauth_grant_id: None,
        oauth_client_id: None,
        transport: ua_server::uds::Transport::Tcp,
    };
    let b1_owner = CallerOwner::from_identity(&b1_id).unwrap();
    hub_b
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO approvals (org_id, tool, payload, status, requested_by, created_at, updated_at, resolved_at) \
                 VALUES (?1, 'task_add', '{}', 'approved', 'builder-1', '2026-12-27T10:00:00+00:00', \
                         '2026-12-27T11:05:00+00:00', '2026-12-27T11:05:00+00:00')",
                [DEFAULT_ORG],
            )?;
            let aid_b = tx.last_insert_rowid();
            ua_store::workflows::create_run(
                tx,
                &ua_store::workflows::NewRun {
                    org_id: DEFAULT_ORG,
                    run_id: "wf-late-abandoned",
                    kind: "workflow",
                    name: "demo",
                    definition_digest: "d1",
                    definition: "{}",
                    inputs_text: "{}",
                    inputs_sha256: "i1",
                    task_id: None,
                    owner: "builder-1",
                    owner_profile: "developer",
                },
            )?;
            tx.execute(
                "UPDATE workflow_runs SET status = 'pending-approval' WHERE run_id = 'wf-late-abandoned'",
                [],
            )?;
            tx.execute(
                "INSERT INTO workflow_checkpoints \
                    (org_id, run_id, seq, step_index, step_name, iteration, tool, status, attempts, approval_id, created_at) \
                 VALUES (?1, 'wf-late-abandoned', 1, 0, 'step1', 0, 'task_add', 'pending-approval', 1, ?2, '2026-12-27T10:00:00+00:00')",
                rusqlite::params![DEFAULT_ORG, aid_b],
            )?;
            mcp_tasks::insert_checked(
                tx,
                &NewMcpTask {
                    task_id: "task-late-abandoned",
                    org_id: DEFAULT_ORG,
                    owner_key: &b1_owner.owner_key,
                    principal_digest: None,
                    tool_name: "workflow_run",
                    backing_kind: McpTaskBackingKind::WorkflowRun,
                    backing_id: Some("wf-late-abandoned"),
                    status_message: None,
                    now: "2026-12-27T10:00:00+00:00",
                    ttl_ms: mcp_tasks::DEFAULT_DURABLE_TTL_MS,
                    expires_at: "2026-12-27T11:00:00+00:00",
                },
                TaskCapacityLimits::default(),
            )?;
            mcp_tasks::transition_input_required(
                tx,
                DEFAULT_ORG,
                "task-late-abandoned",
                aid_b,
                Some("awaiting approval"),
                "2026-12-27T10:00:00+00:00",
            )?;
            Ok(())
        })
        .unwrap();

    assert_eq!(state_b.tasks.reap_expired().await, (1, 0));
    let (_, got_exp) = mcp_2026_get_task(&app_b, BUILDER1_TOKEN, 1, "task-late-abandoned").await;
    assert_eq!(got_exp["result"]["status"], "failed", "{got_exp}");
    assert_eq!(got_exp["result"]["error"]["data"]["run_id"], "wf-late-abandoned", "{got_exp}");
    assert!(
        got_exp["result"]["error"]["message"].as_str().unwrap_or_default().contains("wf-late-abandoned"),
        "late-approved unresumed expiry must include run_id: {got_exp}"
    );
}

#[tokio::test]
async fn direct_resume_second_gate_denial_reaper_settlement_and_abandoned_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let mut cfg = tasks_config(dir.path(), &ws, true);
    cfg.clock = ua_core::time::Clock::fixed("2026-12-27T11:30:00Z").unwrap();
    let (hub, state, app) = open_app(cfg);

    let b1_id = AuthIdentity {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        verified: true,
        grant: None,
        org_id: DEFAULT_ORG.into(),
        principal: None,
        hub_bearer: true,
        oauth_grant_id: None,
        oauth_client_id: None,
        transport: ua_server::uds::Transport::Tcp,
    };
    let b1_owner = CallerOwner::from_identity(&b1_id).unwrap();
    let now_seed = "2026-12-27T10:00:00+00:00";

    // 1. Approve A (consumed via direct resume), workflow hits second gate B which
    //    is denied, while `mcp_tasks` still holds `input_required` on A.
    // 2. Direct resume finished (`done`) BEFORE the task's TTL (`12:00 > 11:30`):
    //    `reap_expired()` must settle it to `completed` and free its slot.
    // 3. Direct resume abandoned (`running` with lapsed lease `10:10 < 11:30`,
    //    no worker) on an overdue `input_required` task (`11:00 < 11:30`):
    //    `tasks/get` must expire it with `run_id` rather than resetting TTL to `working`.
    let approval_b: i64 = hub
        .db()
        .write(|tx| {
            // Case 1: A consumed, B denied.
            tx.execute(
                "INSERT INTO approvals (org_id, tool, payload, status, requested_by, created_at, updated_at) \
                 VALUES (?1, 'task_add', '{}', 'consumed', 'builder-1', ?2, ?2)",
                rusqlite::params![DEFAULT_ORG, now_seed],
            )?;
            let aid_a = tx.last_insert_rowid();
            tx.execute(
                "INSERT INTO approvals (org_id, tool, payload, status, requested_by, created_at, updated_at) \
                 VALUES (?1, 'task_add', '{}', 'denied', 'builder-1', ?2, ?2)",
                rusqlite::params![DEFAULT_ORG, now_seed],
            )?;
            let aid_b = tx.last_insert_rowid();
            ua_store::workflows::create_run(
                tx,
                &ua_store::workflows::NewRun {
                    org_id: DEFAULT_ORG,
                    run_id: "wf-two-gates",
                    kind: "workflow",
                    name: "demo",
                    definition_digest: "d1",
                    definition: "{}",
                    inputs_text: "{}",
                    inputs_sha256: "i1",
                    task_id: None,
                    owner: "builder-1",
                    owner_profile: "developer",
                },
            )?;
            tx.execute(
                "UPDATE workflow_runs SET status = 'pending-approval' WHERE run_id = 'wf-two-gates'",
                [],
            )?;
            tx.execute(
                "INSERT INTO workflow_checkpoints \
                    (org_id, run_id, seq, step_index, step_name, iteration, tool, status, attempts, approval_id, created_at) \
                 VALUES (?1, 'wf-two-gates', 1, 0, 'step_a', 0, 'task_add', 'done', 1, ?2, ?3), \
                        (?1, 'wf-two-gates', 2, 1, 'step_b', 0, 'task_add', 'pending-approval', 1, ?4, ?3)",
                rusqlite::params![DEFAULT_ORG, aid_a, now_seed, aid_b],
            )?;
            mcp_tasks::insert_checked(
                tx,
                &NewMcpTask {
                    task_id: "task-two-gates",
                    org_id: DEFAULT_ORG,
                    owner_key: &b1_owner.owner_key,
                    principal_digest: None,
                    tool_name: "workflow_run",
                    backing_kind: McpTaskBackingKind::WorkflowRun,
                    backing_id: Some("wf-two-gates"),
                    status_message: None,
                    now: now_seed,
                    ttl_ms: mcp_tasks::DEFAULT_DURABLE_TTL_MS,
                    expires_at: "2026-12-27T12:00:00+00:00",
                },
                TaskCapacityLimits::default(),
            )?;
            mcp_tasks::transition_input_required(
                tx,
                DEFAULT_ORG,
                "task-two-gates",
                aid_a,
                Some("awaiting A"),
                now_seed,
            )?;

            // Case 2: finished direct resume before TTL (`12:00 > 11:30`).
            ua_store::workflows::create_run(
                tx,
                &ua_store::workflows::NewRun {
                    org_id: DEFAULT_ORG,
                    run_id: "wf-finished-unpolled",
                    kind: "workflow",
                    name: "demo",
                    definition_digest: "d1",
                    definition: "{}",
                    inputs_text: "{}",
                    inputs_sha256: "i1",
                    task_id: None,
                    owner: "builder-1",
                    owner_profile: "developer",
                },
            )?;
            tx.execute("UPDATE workflow_runs SET status = 'done' WHERE run_id = 'wf-finished-unpolled'", [])?;
            mcp_tasks::insert_checked(
                tx,
                &NewMcpTask {
                    task_id: "task-finished-unpolled",
                    org_id: DEFAULT_ORG,
                    owner_key: &b1_owner.owner_key,
                    principal_digest: None,
                    tool_name: "workflow_run",
                    backing_kind: McpTaskBackingKind::WorkflowRun,
                    backing_id: Some("wf-finished-unpolled"),
                    status_message: None,
                    now: now_seed,
                    ttl_ms: mcp_tasks::DEFAULT_DURABLE_TTL_MS,
                    expires_at: "2026-12-27T12:00:00+00:00",
                },
                TaskCapacityLimits::default(),
            )?;

            // Case 3: overdue `input_required` whose direct resume was abandoned (lapsed lease `10:10`).
            ua_store::workflows::create_run(
                tx,
                &ua_store::workflows::NewRun {
                    org_id: DEFAULT_ORG,
                    run_id: "wf-abandoned-direct",
                    kind: "workflow",
                    name: "demo",
                    definition_digest: "d1",
                    definition: "{}",
                    inputs_text: "{}",
                    inputs_sha256: "i1",
                    task_id: None,
                    owner: "builder-1",
                    owner_profile: "developer",
                },
            )?;
            ua_store::workflows::acquire_lease(
                tx,
                DEFAULT_ORG,
                "wf-abandoned-direct",
                "lease-lapsed",
                "2026-12-27T10:10:00+00:00",
            )?;
            mcp_tasks::insert_checked(
                tx,
                &NewMcpTask {
                    task_id: "task-abandoned-direct",
                    org_id: DEFAULT_ORG,
                    owner_key: &b1_owner.owner_key,
                    principal_digest: None,
                    tool_name: "workflow_run",
                    backing_kind: McpTaskBackingKind::WorkflowRun,
                    backing_id: Some("wf-abandoned-direct"),
                    status_message: None,
                    now: now_seed,
                    ttl_ms: mcp_tasks::DEFAULT_DURABLE_TTL_MS,
                    expires_at: "2026-12-27T11:00:00+00:00",
                },
                TaskCapacityLimits::default(),
            )?;
            mcp_tasks::transition_input_required(
                tx,
                DEFAULT_ORG,
                "task-abandoned-direct",
                aid_a,
                Some("awaiting A"),
                now_seed,
            )?;

            Ok(aid_b)
        })
        .unwrap();

    // 1. `tasks/get` must report `failed` with `denied` for approval B (not stale prompt for A).
    let (_, got_two) = mcp_2026_get_task(&app, BUILDER1_TOKEN, 1, "task-two-gates").await;
    assert_eq!(got_two["result"]["status"], "failed", "{got_two}");
    assert_eq!(got_two["result"]["error"]["data"]["approval_state"], "denied", "{got_two}");
    assert_eq!(got_two["result"]["error"]["data"]["approval_id"], approval_b, "{got_two}");

    // 3. `tasks/get` on overdue abandoned direct resume expires with `run_id` instead of refreshing TTL.
    let (_, got_abandoned) = mcp_2026_get_task(&app, BUILDER1_TOKEN, 2, "task-abandoned-direct").await;
    assert_eq!(got_abandoned["result"]["status"], "failed", "{got_abandoned}");
    assert_eq!(got_abandoned["result"]["error"]["data"]["run_id"], "wf-abandoned-direct", "{got_abandoned}");

    // 2. `reap_expired()` settles finished unpolled workflow BEFORE TTL and frees all slots!
    let _ = state.tasks.reap_expired().await;
    let settled =
        hub.db().read(|c| mcp_tasks::get_by_id(c, DEFAULT_ORG, "task-finished-unpolled")).unwrap().unwrap();
    assert_eq!(
        settled.status,
        mcp_tasks::McpTaskStatus::Completed,
        "reaper must settle finished unpolled workflow"
    );

    let active_left: i64 = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM mcp_tasks WHERE owner_key = ?1 AND status IN ('working', 'input_required')",
                [&b1_owner.owner_key],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(active_left, 0, "all three tasks must have freed their slots");
}
