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
    self, DEFAULT_POLL_INTERVAL_MS, DEFAULT_TTL_MS, MAX_ACTIVE_PER_OWNER, MAX_TASK_PAYLOAD_BYTES,
    McpTaskBackingKind, NewMcpTask, RESTART_INTERRUPTED_MESSAGE, TaskCapacityLimits,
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
        transport: ua_server::uds::Transport::Tcp,
    });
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
        transport: ua_server::uds::Transport::Tcp,
    });

    // 1. Seed tasks at T0 = 10:00:00Z with 60s TTL.
    let t0 = "2026-12-27T10:00:00+00:00";
    let exp = mcp_tasks::add_ms_to_ts(t0, 60_000);
    let mut cfg0 = tasks_config(dir.path(), &ws, true);
    cfg0.clock = Clock::fixed("2026-12-27T10:00:00Z").unwrap();
    let hub0 = Hub::open(cfg0.clone()).unwrap();
    hub0.db()
        .write(|tx| {
            for (tid, kind) in [
                ("task-ttl", McpTaskBackingKind::WorkflowRun),
                ("task-restart", McpTaskBackingKind::InProcess),
                ("task-big", McpTaskBackingKind::InProcess),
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
                        backing_id: None,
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

    // 2. Restart hub at T0 + 10s: startup sweep fails `task-restart` (`in_process`)
    //    while leaving `task-ttl` (`workflow_run`) working and `task-big` completed & capped.
    let mut cfg1 = tasks_config(dir.path(), &ws, true);
    cfg1.clock = Clock::fixed("2026-12-27T10:00:10Z").unwrap();
    let (_hub1, _state1, app1) = open_app(cfg1);

    let (_, restarted) = mcp_2026_get_task(&app1, BUILDER1_TOKEN, 1, "task-restart").await;
    assert_eq!(restarted["result"]["status"], "failed", "{restarted}");
    assert_eq!(restarted["result"]["statusMessage"], RESTART_INTERRUPTED_MESSAGE);

    let (_, big) = mcp_2026_get_task(&app1, BUILDER1_TOKEN, 2, "task-big").await;
    assert_eq!(big["result"]["status"], "completed", "{big}");
    assert_eq!(big["result"]["result"]["isError"], true, "{big}");
    assert_eq!(big["result"]["result"]["structuredContent"]["error"], "payload_too_large");

    // 3. Advance clock past TTL (T0 + 65s): `task-ttl` transitions to `failed` (expired).
    let mut cfg2 = tasks_config(dir.path(), &ws, true);
    cfg2.clock = Clock::fixed("2026-12-27T10:01:05Z").unwrap();
    let (_hub2, _state2, app2) = open_app(cfg2);
    let (_, expired) = mcp_2026_get_task(&app2, BUILDER1_TOKEN, 3, "task-ttl").await;
    assert_eq!(expired["result"]["status"], "failed", "{expired}");
    assert!(expired["result"]["statusMessage"].as_str().unwrap_or("").contains("expired"), "{expired}");

    // 4. Advance clock past retention window (T0 + 130s): `task-ttl` is pruned -> opaque not_found.
    let mut cfg3 = tasks_config(dir.path(), &ws, true);
    cfg3.clock = Clock::fixed("2026-12-27T10:02:10Z").unwrap();
    let (_hub3, _state3, app3) = open_app(cfg3);
    let (_, pruned) = mcp_2026_get_task(&app3, BUILDER1_TOKEN, 4, "task-ttl").await;
    assert_eq!(pruned["error"]["data"]["error"], "not_found", "{pruned}");
}
