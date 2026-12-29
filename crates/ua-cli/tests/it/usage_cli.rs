//! CLI tests for `ua usage measure` and `ua usage hook`
//! (`docs/cost-ledger.md` §10, slice S4, task #3080).

use std::fs;
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

fn ua_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ua")
}

#[test]
fn ua_usage_measure_reads_claude_transcript_and_subagents_once_per_message_id() {
    let dir = TempDir::new().unwrap();
    let proj = dir.path().join("proj-demo");
    let sub = proj.join("sess-demo-1").join("subagents");
    fs::create_dir_all(&sub).unwrap();

    fs::write(
        proj.join("sess-demo-1.jsonl"),
        concat!(
            r#"{"type":"assistant","timestamp":"2026-12-15T12:00:01Z","message":{"id":"m1","model":"claude-sonnet-4-5","usage":{"input_tokens":100,"output_tokens":10}}}"#, "\n",
            r#"{"type":"assistant","timestamp":"2026-12-15T12:00:02Z","message":{"id":"m1","model":"claude-sonnet-4-5","usage":{"input_tokens":100,"output_tokens":60}}}"#, "\n",
            r#"{"type":"assistant","timestamp":"2026-12-15T12:00:03Z","message":{"id":"m_syn","model":"<synthetic>","usage":{"input_tokens":999,"output_tokens":999}}}"#, "\n",
        ),
    )
    .unwrap();
    fs::write(
        sub.join("sub-a.jsonl"),
        concat!(
            r#"{"type":"assistant","timestamp":"2026-12-15T12:00:05Z","message":{"id":"m1","model":"claude-haiku-4-5","usage":{"input_tokens":50,"cache_read_input_tokens":150,"output_tokens":20}}}"#, "\n",
        ),
    )
    .unwrap();

    let out = Command::new(ua_bin())
        .args([
            "usage",
            "measure",
            "--harness",
            "claude",
            "--session",
            "sess-demo-1",
            "--since",
            "2026-12-15T12:00:00Z",
            "--until",
            "2026-12-15T12:01:00Z",
            "--claude-dir",
            dir.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["provider"], "anthropic");
    assert_eq!(v["model"], "claude-sonnet-4-5");
    assert_eq!(v["input_tokens"], 300); // 100 + (50 + 150)
    assert_eq!(v["output_tokens"], 80); // 60 + 20
    assert_eq!(v["cache_read_tokens"], 150);
    assert_eq!(v["billing"], "unknown");
    assert_eq!(v["cost_complete"], false);
}

#[cfg(feature = "mcp-server")]
#[tokio::test]
async fn ua_usage_hook_posts_harness_reported_usage_without_double_counting_stop_and_session_end() {
    use std::io::Write;
    use std::net::TcpListener;
    use std::process::Stdio;
    use std::sync::Arc;
    use std::time::Duration;

    use secrecy::SecretString;
    use serde_json::json;
    use tokio_util::sync::CancellationToken;
    use ua_core::identity::Transport;
    use ua_core::{ActorKind, Caller, Config, Profile};
    use ua_server::AppState;
    use ua_tools::{Hub, builtin_registry};

    const AGENT_TOKEN: &str = "builder-usage-hook-token-0001";

    let dir = TempDir::new().unwrap();
    let claude_dir = dir.path().join("claude-projects");
    let state_dir = dir.path().join("hook-state");
    let proj = claude_dir.join("proj-1");
    fs::create_dir_all(&proj).unwrap();

    // Pick a free loopback port, then let ua_server::serve_http bind it.
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);

    // Start an ephemeral real HTTP/MCP hub on loopback.
    let mut cfg = Config::for_home(dir.path().join("hub"));
    cfg.bind = addr;
    cfg.enforce_auth = true;
    cfg.agent_tokens = Some(SecretString::from(format!("builder-1:{AGENT_TOKEN}")));
    cfg.human_identities = vec!["operator".into()];
    cfg.profiles.insert("builder-1".into(), "developer".into());
    let hub = Hub::open(cfg).unwrap();
    ua_tools::people::bootstrap(&hub).unwrap();
    let state = AppState::new(hub.clone(), Arc::new(builtin_registry()));

    // Create a real task for the PostToolUse(task_claim) hook payload.
    let op = Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    let task_id = state
        .registry
        .call(&hub, &op, "task_add", json!({ "title": "interactive work" }))
        .await
        .unwrap()["id"]
        .as_i64()
        .unwrap();

    let ct = CancellationToken::new();
    let server_ct = ct.clone();
    let server_state = state.clone();
    let server = tokio::spawn(async move {
        let _ = ua_server::serve_http(server_state, server_ct).await;
    });
    for _ in 0..80 {
        if ua_server::listen::probe_loopback(addr, Duration::from_millis(50)).is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let hub_url = format!("http://{addr}/mcp");

    let transcript = proj.join("sess-hook-9.jsonl");
    let t0 = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let t1 = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(20);
    fs::write(
        &transcript,
        format!(
            concat!(
                r#"{{"type":"assistant","timestamp":"{}","message":{{"id":"msg-a","model":"claude-sonnet-4-5","usage":{{"input_tokens":200,"output_tokens":40}}}}}}"#, "\n",
                r#"{{"type":"assistant","timestamp":"{}","message":{{"id":"msg-a","model":"claude-sonnet-4-5","usage":{{"input_tokens":200,"output_tokens":90}}}}}}"#, "\n",
            ),
            t1, t1
        ),
    )
    .unwrap();

    let run_hook = |payload: Value| {
        let hub_url = hub_url.clone();
        let state_dir = state_dir.clone();
        let claude_dir = claude_dir.clone();
        tokio::task::spawn_blocking(move || {
            let mut child = Command::new(ua_bin())
                .args([
                    "usage",
                    "hook",
                    "--force",
                    "--strict",
                    "--hub-url",
                    &hub_url,
                    "--state-dir",
                    state_dir.to_str().unwrap(),
                    "--claude-dir",
                    claude_dir.to_str().unwrap(),
                ])
                .env("UA_AGENT_BEARER_TOKEN", AGENT_TOKEN)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.as_mut().unwrap().write_all(payload.to_string().as_bytes()).unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success(), "hook failed: {}", String::from_utf8_lossy(&out.stderr));
        })
    };

    // 1. PostToolUse on task_claim records active run for session.
    run_hook(json!({
        "hook_event_name": "PostToolUse",
        "session_id": "sess-hook-9",
        "tool_name": "mcp__unified-agent__task_claim",
        "tool_input": { "id": task_id, "agent": "builder-1" },
        "tool_response": {
            "id": task_id,
            "current_run_id": "sp-run9",
            "current_run_agent": "builder-1",
            "claimed_at": t0.to_string(),
            "verified_caller": "builder-1"
        }
    }))
    .await
    .unwrap();

    // 2. Stop hook reports msg-a (counted once: 200 in, 90 out).
    run_hook(json!({ "hook_event_name": "Stop", "session_id": "sess-hook-9" })).await.unwrap();

    // 3. Immediate SessionEnd with no new messages must not double-count.
    run_hook(json!({ "hook_event_name": "SessionEnd", "session_id": "sess-hook-9" })).await.unwrap();

    let rollup =
        state.registry.call(&hub, &op, "cost_rollup", json!({ "group_by": "session" })).await.unwrap();
    let grp = rollup["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["key"] == "sess-hook-9")
        .expect("sess-hook-9 group");
    assert_eq!(grp["events"], 1, "{rollup}");
    assert_eq!(grp["input_tokens"], 200, "{rollup}");
    assert_eq!(grp["output_tokens"], 90, "{rollup}");
    assert_eq!(grp["unknown_cost_runs"], 1, "{rollup}");

    ct.cancel();
    server.abort();
}

/// Task #3094: `ua usage hook` keeps windows pending across transient network
/// failures (retrying cleanly on the next call without double-counting) and
/// settles non-retryable 4xx / MCP client refusals (such as
/// `idempotency_conflict`) out of `pending` so they do not re-post forever.
#[cfg(feature = "mcp-server")]
#[tokio::test]
async fn ua_usage_hook_retries_network_errors_and_settles_non_retryable_refusals() {
    use std::io::Write;
    use std::net::TcpListener;
    use std::process::Stdio;
    use std::sync::Arc;
    use std::time::Duration;

    use secrecy::SecretString;
    use serde_json::json;
    use tokio_util::sync::CancellationToken;
    use ua_core::identity::Transport;
    use ua_core::{ActorKind, Caller, Config, Profile};
    use ua_server::AppState;
    use ua_tools::{Hub, builtin_registry};

    const AGENT_TOKEN: &str = "builder-usage-hook-token-3094";

    let dir = TempDir::new().unwrap();
    let claude_dir = dir.path().join("claude-projects");
    let state_dir = dir.path().join("hook-state");
    let proj = claude_dir.join("proj-3094");
    fs::create_dir_all(&proj).unwrap();

    // Closed port for simulating a transient hub outage.
    let closed_probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_addr = closed_probe.local_addr().unwrap();
    drop(closed_probe);
    let dead_url = format!("http://{closed_addr}/mcp");

    // Live ephemeral hub on a second free loopback port.
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);

    let mut cfg = Config::for_home(dir.path().join("hub"));
    cfg.bind = addr;
    cfg.enforce_auth = true;
    cfg.agent_tokens = Some(SecretString::from(format!("builder-1:{AGENT_TOKEN}")));
    cfg.human_identities = vec!["operator".into()];
    cfg.profiles.insert("builder-1".into(), "developer".into());
    let hub = Hub::open(cfg).unwrap();
    ua_tools::people::bootstrap(&hub).unwrap();
    let state = AppState::new(hub.clone(), Arc::new(builtin_registry()));

    let ct = CancellationToken::new();
    let server_ct = ct.clone();
    let server_state = state.clone();
    let server = tokio::spawn(async move {
        let _ = ua_server::serve_http(server_state, server_ct).await;
    });
    for _ in 0..80 {
        if ua_server::listen::probe_loopback(addr, Duration::from_millis(50)).is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let live_url = format!("http://{addr}/mcp");

    let t_msg = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(15);
    let transcript = proj.join("sess-retry-3094.jsonl");
    fs::write(
        &transcript,
        format!(
            r#"{{"type":"assistant","timestamp":"{t_msg}","message":{{"id":"msg-r1","model":"claude-sonnet-4-5","usage":{{"input_tokens":150,"output_tokens":35}}}}}}"#,
        ),
    )
    .unwrap();

    let run_hook = |url: String, payload: Value| {
        let state_dir = state_dir.clone();
        let claude_dir = claude_dir.clone();
        tokio::task::spawn_blocking(move || {
            let mut child = Command::new(ua_bin())
                .args([
                    "usage",
                    "hook",
                    "--force",
                    "--hub-url",
                    &url,
                    "--state-dir",
                    state_dir.to_str().unwrap(),
                    "--claude-dir",
                    claude_dir.to_str().unwrap(),
                ])
                .env("UA_AGENT_BEARER_TOKEN", AGENT_TOKEN)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.as_mut().unwrap().write_all(payload.to_string().as_bytes()).unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success(), "hook failed: {}", String::from_utf8_lossy(&out.stderr));
        })
    };

    let state_file = state_dir.join("sess-retry-3094.json");
    let read_pending = || -> Vec<Value> {
        let v: Value = serde_json::from_str(&fs::read_to_string(&state_file).unwrap()).unwrap();
        v["pending"].as_array().cloned().unwrap_or_default()
    };

    // 1. Stop against unreachable hub keeps the window in `pending`.
    run_hook(dead_url, json!({ "hook_event_name": "Stop", "session_id": "sess-retry-3094" })).await.unwrap();
    let pending = read_pending();
    assert_eq!(pending.len(), 1, "network failure must keep window pending: {pending:?}");

    // 2. Retry against the live hub delivers the queued window and drains `pending`.
    run_hook(live_url.clone(), json!({ "hook_event_name": "Stop", "session_id": "sess-retry-3094" }))
        .await
        .unwrap();
    assert!(read_pending().is_empty(), "delivered window must be settled out of pending");

    // 3. Re-queue the exact same window AFTER mutating the transcript so the
    //    re-measured payload differs under the same idempotency_key -> hub
    //    refuses with `idempotency_conflict`, which must settle out of `pending`
    //    instead of retrying forever.
    fs::write(
        &transcript,
        format!(
            r#"{{"type":"assistant","timestamp":"{t_msg}","message":{{"id":"msg-r1","model":"claude-sonnet-4-5","usage":{{"input_tokens":999,"output_tokens":77}}}}}}"#,
        ),
    )
    .unwrap();
    let mut saved: Value = serde_json::from_str(&fs::read_to_string(&state_file).unwrap()).unwrap();
    saved["pending"] = Value::Array(pending);
    fs::write(&state_file, serde_json::to_vec(&saved).unwrap()).unwrap();

    run_hook(live_url, json!({ "hook_event_name": "Stop", "session_id": "sess-retry-3094" })).await.unwrap();
    assert!(read_pending().is_empty(), "non-retryable idempotency_conflict must be settled out of pending");
    let report_log = fs::read_to_string(state_dir.join("report.log")).unwrap();
    assert!(report_log.contains("settled_refusal:"), "expected settled_refusal in report.log: {report_log}");

    let op = Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    let rollup =
        state.registry.call(&hub, &op, "cost_rollup", json!({ "group_by": "session" })).await.unwrap();
    let grp = rollup["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["key"] == "sess-retry-3094")
        .expect("sess-retry-3094 group");
    assert_eq!(grp["events"], 1, "{rollup}");
    assert_eq!(grp["input_tokens"], 150, "{rollup}");

    ct.cancel();
    server.abort();
}
