//! Cost ledger S4 integration tests (`docs/cost-ledger.md` §10, task #3080):
//! supervised dispatch executor usage parsers (Claude Code, Codex, Antigravity),
//! billing detection, sticky `cost_complete`, and node-queue `node_receipt`
//! usage recording + per-session rollups.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tempfile::TempDir;
use ua_core::config::HarnessConfig;
use ua_core::identity::Transport;
use ua_core::{ActorKind, Caller, Config, Profile};
use ua_tools::{Hub, builtin_registry};

fn operator() -> Caller {
    Caller {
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
    }
}

fn builder(label: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn harness(
    script: &str,
    provider_account: Option<&str>,
    env: &[(&str, &str)],
    denylist: &[&str],
) -> HarnessConfig {
    let mut env_map = BTreeMap::new();
    for (k, v) in env {
        env_map.insert((*k).to_string(), (*v).to_string());
    }
    HarnessConfig {
        argv: vec!["/bin/sh".into(), "-c".into(), script.into()],
        timeout_s: 20,
        output_cap_bytes: 256 * 1024,
        workdir: Some(std::env::temp_dir()),
        provider_account: provider_account.map(str::to_string),
        env: env_map,
        env_denylist: denylist.iter().map(|s| (*s).to_string()).collect(),
        ..HarnessConfig::default()
    }
}

fn setup(harnesses: Vec<(&str, HarnessConfig)>) -> (TempDir, Hub, ua_tools::Registry) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(dir.path().to_path_buf());
    cfg.human_identities = vec!["operator".into()];
    cfg.dispatch_lease_seconds = 60;
    for (name, h) in harnesses {
        cfg.harnesses.insert(name.into(), h);
    }
    let hub = Hub::open(cfg).unwrap();
    ua_tools::people::bootstrap(&hub).unwrap();
    let reg = builtin_registry();
    (dir, hub, reg)
}

async fn approve_and_dispatch(
    hub: &Hub,
    reg: &ua_tools::Registry,
    op: &Caller,
    task_id: i64,
    agent: &str,
    harness_name: &str,
) -> String {
    let req_by = builder(agent);
    let args = json!({
        "task_id": task_id,
        "agent": agent,
        "harness": harness_name,
        "prompt": "run test",
    });
    let err = reg.call(hub, &req_by, "dispatch_task", args.clone()).await.unwrap_err();
    let approval_id = match err {
        ua_core::UaError::ApprovalRequired { approval_id, .. } => approval_id,
        other => panic!("expected approval required, got {other:?}"),
    };
    reg.call(hub, op, "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await.unwrap();
    let res = reg.call(hub, &req_by, "dispatch_task", args).await.unwrap();
    assert_eq!(res["ok"], true, "{res}");
    res["run_id"].as_str().unwrap().to_string()
}

async fn wait_terminal(hub: &Hub, reg: &ua_tools::Registry, op: &Caller, run_id: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let r = reg.call(hub, op, "run_get", json!({ "run_id": run_id })).await.unwrap();
        let st = r["run"]["status"].as_str().unwrap_or("");
        if matches!(st, "finished" | "failed" | "killed" | "cancelled") {
            return r;
        }
        assert!(Instant::now() < deadline, "run {run_id} did not finish: {r}");
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

#[tokio::test]
async fn executor_parses_claude_codex_and_agy_with_billing_and_sticky_incomplete() {
    let claude_ok = r#"
printf '%s\n' '{"type":"system","subtype":"init","apiKeySource":"env","session_id":"cl-sess-1","model":"claude-sonnet-4-5"}'
printf '%s\n' '{"type":"result","is_error":false,"total_cost_usd":0.0125,"usage":{"input_tokens":100,"cache_read_input_tokens":400,"cache_creation_input_tokens":50,"output_tokens":200}}'
"#;
    let claude_cut_short = r#"
printf '%s\n' '{"type":"system","subtype":"init","model":"claude-opus-4-5"}'
printf '%s\n' '{"type":"assistant","message":{"id":"m1","usage":{"input_tokens":10,"output_tokens":5}}}'
printf '%s\n' '{"type":"assistant","message":{"id":"m1","usage":{"input_tokens":10,"output_tokens":30}}}'
exit 1
"#;
    let codex_ok = r#"
printf '%s\n' '{"type":"thread.started","thread_id":"cx-th-1"}'
printf '%s\n' '{"type":"turn.completed","usage":{"input_tokens":500,"cached_input_tokens":150,"output_tokens":75,"reasoning_output_tokens":25}}'
"#;
    let agy_ok = r#"
printf '%s\n' '{"event":"init","model":"gemini-3-pro","session_id":"ag-sess-1"}'
printf '%s\n' '{"event":"result","result":{"status":"SUCCESS","response":"done","usage":{"input_tokens":800,"output_tokens":160,"thinking_tokens":40}}}'
"#;

    let (_dir, hub, reg) = setup(vec![
        ("claude-api", harness(claude_ok, Some("anthropic-api"), &[], &[])),
        ("claude-cut", harness(claude_cut_short, Some("anthropic-api"), &[], &[])),
        (
            "codex-sub",
            harness(
                codex_ok,
                Some("openai-sub"),
                &[],
                &["OPENAI_API_KEY", "CODEX_API_KEY", "OPENROUTER_API_KEY"],
            ),
        ),
        ("agy", harness(agy_ok, None, &[], &[])),
    ]);
    let op = operator();

    // Register provider accounts: one API, one subscription.
    reg.call(
        &hub,
        &op,
        "provider_account_register",
        json!({ "label": "anthropic-api", "provider": "anthropic", "billing": "api" }),
    )
    .await
    .unwrap();
    reg.call(
        &hub,
        &op,
        "provider_account_register",
        json!({ "label": "openai-sub", "provider": "openai", "billing": "subscription" }),
    )
    .await
    .unwrap();

    // 1. Priced Claude Code API run.
    let t1 = reg.call(&hub, &op, "task_add", json!({ "title": "claude api" })).await.unwrap()["id"]
        .as_i64()
        .unwrap();
    let r1 = approve_and_dispatch(&hub, &reg, &op, t1, "builder-1", "claude-api").await;
    let out1 = wait_terminal(&hub, &reg, &op, &r1).await;
    assert_eq!(out1["run"]["status"], "finished");

    // 2. Cut-short Claude Code run (non-zero exit, streamed chunks only).
    let t2 = reg.call(&hub, &op, "task_add", json!({ "title": "claude cut" })).await.unwrap()["id"]
        .as_i64()
        .unwrap();
    let r2 = approve_and_dispatch(&hub, &reg, &op, t2, "builder-2", "claude-cut").await;
    let out2 = wait_terminal(&hub, &reg, &op, &r2).await;
    assert_eq!(out2["run"]["status"], "failed");

    // 3. Subscription Codex run.
    let t3 = reg.call(&hub, &op, "task_add", json!({ "title": "codex sub" })).await.unwrap()["id"]
        .as_i64()
        .unwrap();
    let r3 = approve_and_dispatch(&hub, &reg, &op, t3, "builder-3", "codex-sub").await;
    let out3 = wait_terminal(&hub, &reg, &op, &r3).await;
    assert_eq!(out3["run"]["status"], "finished");

    // 4. Antigravity tokens-only run (unknown billing, incomplete).
    let t4 =
        reg.call(&hub, &op, "task_add", json!({ "title": "agy" })).await.unwrap()["id"].as_i64().unwrap();
    let r4 = approve_and_dispatch(&hub, &reg, &op, t4, "builder-4", "agy").await;
    let out4 = wait_terminal(&hub, &reg, &op, &r4).await;
    assert_eq!(out4["run"]["status"], "finished");

    let rollup = reg.call(&hub, &op, "cost_rollup", json!({ "group_by": "run" })).await.unwrap();
    assert_eq!(rollup["totals"]["runs"], 4, "{rollup}");
    assert_eq!(rollup["totals"]["priced_microusd"], 12_500, "{rollup}");
    assert_eq!(rollup["totals"]["classes"]["priced"], 1, "{rollup}");
    assert_eq!(rollup["totals"]["classes"]["subscription"], 1, "{rollup}");
    assert_eq!(rollup["totals"]["classes"]["unknown_cost"], 2, "{rollup}");
    assert_eq!(rollup["totals"]["unknown_cost_runs"], 2, "{rollup}");
    assert_eq!(rollup["totals"]["cost_complete"], false, "{rollup}");

    let by_run = |rid: &str| {
        rollup["groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["key"] == rid)
            .cloned()
            .unwrap_or_else(|| panic!("missing run {rid} in {rollup}"))
    };
    let g1 = by_run(&r1);
    assert_eq!(g1["priced_microusd"], 12_500);
    assert_eq!(g1["input_tokens"], 550); // 100 + 400 + 50
    assert_eq!(g1["output_tokens"], 200);
    assert_eq!(g1["cache_read_tokens"], 400);
    assert_eq!(g1["cache_write_tokens"], 50);
    assert_eq!(g1["cost_complete"], true);

    let g2 = by_run(&r2);
    assert_eq!(g2["input_tokens"], 10);
    assert_eq!(g2["output_tokens"], 30); // deduplicated m1 (30, not 5+30)
    assert_eq!(g2["cost_complete"], false);

    let g3 = by_run(&r3);
    assert_eq!(g3["priced_microusd"], 0);
    assert_eq!(g3["classes"]["subscription"], 1);
    assert_eq!(g3["input_tokens"], 500);
    assert_eq!(g3["cache_read_tokens"], 150);
    assert_eq!(g3["reasoning_tokens"], 25);
    assert_eq!(g3["cost_complete"], true);

    let g4 = by_run(&r4);
    assert_eq!(g4["input_tokens"], 800);
    assert_eq!(g4["output_tokens"], 160);
    assert_eq!(g4["reasoning_tokens"], 40);
    assert_eq!(g4["cost_complete"], false);
}

#[tokio::test]
async fn node_receipt_records_structured_and_stream_usage_and_rolls_up_by_session() {
    let (_dir, hub, reg) = setup(vec![]);
    let op = operator();
    let node_agent = builder("node-worker");

    // Register node.
    reg.call(
        &hub,
        &node_agent,
        "node_register",
        json!({ "node": "n1", "facts": { "backends": ["claude", "codex"] } }),
    )
    .await
    .unwrap();

    let req_by = builder("dispatcher");
    // Queue + approve two items under the same session.
    let mut item_ids = Vec::new();
    for (backend, prompt) in [("claude", "step 1"), ("codex", "step 2")] {
        let args = json!({
            "node": "n1",
            "backend": backend,
            "prompt": prompt,
            "cwd": "/tmp",
            "timeout_s": 120,
        });
        let approval_id = match reg.call(&hub, &req_by, "node_dispatch", args.clone()).await.unwrap_err() {
            ua_core::UaError::ApprovalRequired { approval_id, .. } => approval_id,
            other => panic!("expected approval, got {other:?}"),
        };
        reg.call(&hub, &op, "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
            .await
            .unwrap();
        let queued = reg.call(&hub, &req_by, "node_dispatch", args).await.unwrap();
        item_ids.push(queued["item_id"].as_str().unwrap().to_string());
    }

    // Claim and post item 1 with structured usage.
    let c1 = reg.call(&hub, &node_agent, "node_claim", json!({ "node": "n1" })).await.unwrap();
    let id1 = c1["item"]["item_id"].as_str().unwrap().to_string();
    let r1 = reg
        .call(
            &hub,
            &node_agent,
            "node_receipt",
            json!({
                "node": "n1",
                "item_id": id1,
                "receipt": {
                    "status": "finished",
                    "attempt": 1,
                    "session_id": "interactive-sess-42",
                    "usage": {
                        "provider": "anthropic",
                        "model": "claude-sonnet-4-5",
                        "billing": "api",
                        "input_tokens": 1200,
                        "output_tokens": 300,
                        "cost_usd": "0.025",
                        "cost_complete": true
                    }
                }
            }),
        )
        .await
        .unwrap();
    assert!(r1["cost_event_id"].as_str().is_some(), "{r1}");
    assert_eq!(r1["receipt"]["usage"]["cost_microusd"], 25_000);

    // Claim and post item 2 with raw Codex JSONL in usage_output and status=failed (sticky incomplete).
    let c2 = reg.call(&hub, &node_agent, "node_claim", json!({ "node": "n1" })).await.unwrap();
    let id2 = c2["item"]["item_id"].as_str().unwrap().to_string();
    let codex_out = r#"{"type":"turn.completed","usage":{"input_tokens":400,"cached_input_tokens":100,"output_tokens":50}}"#;
    let r2 = reg
        .call(
            &hub,
            &node_agent,
            "node_receipt",
            json!({
                "node": "n1",
                "item_id": id2,
                "receipt": {
                    "status": "failed",
                    "attempt": 1,
                    "session_id": "interactive-sess-42",
                    "usage_output": codex_out
                }
            }),
        )
        .await
        .unwrap();
    assert!(r2["cost_event_id"].as_str().is_some(), "{r2}");
    assert_eq!(r2["receipt"]["usage"]["cost_complete"], false);

    // Roll up by session (#3070).
    let by_session = reg.call(&hub, &op, "cost_rollup", json!({ "group_by": "session" })).await.unwrap();
    let grp = by_session["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["key"] == "interactive-sess-42")
        .expect("session group");
    assert_eq!(grp["events"], 2);
    assert_eq!(grp["input_tokens"], 1600);
    assert_eq!(grp["output_tokens"], 350);
    assert_eq!(grp["cache_read_tokens"], 100);
    assert_eq!(grp["priced_microusd"], 25_000);
    assert_eq!(grp["unknown_cost_runs"], 1);
    assert_eq!(grp["cost_complete"], false);
}

#[tokio::test]
async fn node_receipt_commits_even_when_cost_record_is_run_fenced_and_stores_normalized_cost_complete() {
    let (_dir, hub, reg) = setup(vec![]);
    let op = operator();
    let node_agent = builder("node-worker");
    let other_agent = builder("other-agent");

    reg.call(
        &hub,
        &node_agent,
        "node_register",
        json!({
            "node": "n-fence",
            "facts": {
                "backends": ["claude"],
                "worktree_roots": [{ "path": "/tmp", "exists": true }]
            }
        }),
    )
    .await
    .unwrap();

    // 1. Pre-existing cost row for `run-fenced-1` under a different principal (`other-agent`).
    reg.call(
        &hub,
        &other_agent,
        "cost_record",
        json!({
            "idempotency_key": "other:run-fenced-1:1",
            "source": "harness_reported",
            "billing": "api",
            "run_id": "run-fenced-1",
            "cost_usd": "0.01"
        }),
    )
    .await
    .unwrap();

    // 2. Seed a live run + claimed node item linked to `run-fenced-1` for `node-worker`.
    let tid =
        reg.call(&hub, &node_agent, "task_add", json!({ "title": "fenced node run" })).await.unwrap()["id"]
            .as_i64()
            .unwrap();
    let ts = "2026-12-15T00:00:00+00:00";
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO dispatch_runs (run_id, task_id, agent_label, state, actor, evidence_ref, created_at, updated_at, org_id) \
                 VALUES ('run-fenced-1', ?1, 'node-worker', 'running', 'node-worker', 'node:n-fence:nd-1111111111111111', ?2, ?2, 'default')",
                rusqlite::params![tid, ts],
            )?;
            tx.execute(
                "INSERT INTO node_dispatch (id, node, agent, backend, prompt, cwd, settings_source, timeout_s, run_id, task_id, status, attempts, claimed_at, lease_expires_at, created_by, created_at, updated_at, org_id) \
                 VALUES ('nd-1111111111111111', 'n-fence', 'node-worker', 'claude', 'go', '/tmp', 'supervised_default', 60, 'run-fenced-1', ?1, 'claimed', 1, ?2, '2099-01-01T00:00:00+00:00', 'node-worker', ?2, ?2, 'default')",
                rusqlite::params![tid, ts],
            )?;
            Ok(())
        })
        .unwrap();

    // 3. Submitting a receipt whose usage hits `run_fenced` must STILL commit the receipt,
    //    close the linked run, omit `cost_event_id`, and store normalized `cost_complete: false`
    //    for a failed receipt even if caller sent `cost_complete: true`.
    let reply = reg
        .call(
            &hub,
            &node_agent,
            "node_receipt",
            json!({
                "node": "n-fence",
                "item_id": "nd-1111111111111111",
                "receipt": {
                    "status": "failed",
                    "attempt": 1,
                    "reason": "process exited 1",
                    "usage": {
                        "provider": "anthropic",
                        "model": "claude-sonnet-4-5",
                        "billing": "api",
                        "input_tokens": 200,
                        "output_tokens": 50,
                        "cost_usd": "0.005",
                        "cost_complete": true
                    }
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(reply["status"], "failed", "{reply}");
    assert!(
        reply.get("cost_event_id").is_none(),
        "fenced cost_record must omit cost_event_id while committing receipt: {reply}"
    );
    assert_eq!(
        reply["receipt"]["usage"]["cost_complete"], false,
        "stored receipt.usage must reflect forced cost_complete=false on failed receipt: {reply}"
    );
    // Verify the item status and linked dispatch run actually committed.
    hub.db()
        .read(|c| {
            let item_st: String =
                c.query_row("SELECT status FROM node_dispatch WHERE id = 'nd-1111111111111111'", [], |r| {
                    r.get(0)
                })?;
            let run_st: String =
                c.query_row("SELECT state FROM dispatch_runs WHERE run_id = 'run-fenced-1'", [], |r| {
                    r.get(0)
                })?;
            assert_eq!(item_st, "failed");
            assert_eq!(run_st, "failed");
            Ok(())
        })
        .unwrap();
    let _ = op;
}

/// Task #3094: `record_executor_usage` runs inside a SQLite savepoint, so if
/// `cost_events::insert` fails *after* `ledger::append` writes
/// `agent.cost.recorded`, the savepoint rolls back the ledger event cleanly
/// while the enclosing node receipt transaction still commits best-effort.
#[tokio::test]
async fn node_receipt_savepoint_rolls_back_cost_ledger_event_when_cost_insert_fails() {
    let (_dir, hub, reg) = setup(vec![]);
    let node_agent = builder("node-worker");

    reg.call(
        &hub,
        &node_agent,
        "node_register",
        json!({
            "node": "n-sp",
            "facts": {
                "backends": ["claude"],
                "worktree_roots": [{ "path": "/tmp", "exists": true }]
            }
        }),
    )
    .await
    .unwrap();

    let tid =
        reg.call(&hub, &node_agent, "task_add", json!({ "title": "savepoint test" })).await.unwrap()["id"]
            .as_i64()
            .unwrap();
    let ts = "2026-12-15T00:00:00+00:00";
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO dispatch_runs (run_id, task_id, agent_label, state, actor, evidence_ref, created_at, updated_at, org_id) \
                 VALUES ('run-sp-1', ?1, 'node-worker', 'running', 'node-worker', 'node:n-sp:nd-2222222222222222', ?2, ?2, 'default')",
                rusqlite::params![tid, ts],
            )?;
            tx.execute(
                "INSERT INTO node_dispatch (id, node, agent, backend, prompt, cwd, settings_source, timeout_s, run_id, task_id, status, attempts, claimed_at, lease_expires_at, created_by, created_at, updated_at, org_id) \
                 VALUES ('nd-2222222222222222', 'n-sp', 'node-worker', 'claude', 'go', '/tmp', 'supervised_default', 60, 'run-sp-1', ?1, 'claimed', 1, ?2, '2099-01-01T00:00:00+00:00', 'node-worker', ?2, ?2, 'default')",
                rusqlite::params![tid, ts],
            )?;
            // Force `cost_events::insert` to fail AFTER `ua_cost::record` has
            // already appended `agent.cost.recorded` to `events`.
            tx.execute_batch(
                "CREATE TRIGGER test_fail_cost_insert BEFORE INSERT ON cost_events \
                 BEGIN SELECT RAISE(ABORT, 'simulated cost_events insert failure'); END;",
            )?;
            Ok(())
        })
        .unwrap();

    let reply = reg
        .call(
            &hub,
            &node_agent,
            "node_receipt",
            json!({
                "node": "n-sp",
                "item_id": "nd-2222222222222222",
                "receipt": {
                    "status": "finished",
                    "attempt": 1,
                    "usage": {
                        "provider": "anthropic",
                        "model": "claude-sonnet-4-5",
                        "billing": "api",
                        "input_tokens": 120,
                        "output_tokens": 30,
                        "cost_usd": "0.002",
                        "cost_complete": true
                    }
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(reply["status"], "finished", "{reply}");
    assert!(reply.get("cost_event_id").is_none(), "failed insert must omit cost_event_id: {reply}");

    hub.db()
        .read(|c| {
            let item_st: String =
                c.query_row("SELECT status FROM node_dispatch WHERE id = 'nd-2222222222222222'", [], |r| {
                    r.get(0)
                })?;
            let cost_rows: i64 = c.query_row("SELECT COUNT(*) FROM cost_events", [], |r| r.get(0))?;
            let cost_ledger_events: i64 = c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.cost.recorded'",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(item_st, "finished");
            assert_eq!(cost_rows, 0);
            assert_eq!(
                cost_ledger_events, 0,
                "savepoint must roll back agent.cost.recorded when cost_events::insert fails"
            );
            Ok(())
        })
        .unwrap();
}

/// Slice 2 (#3193): Supervised dispatch executor and node_receipt parse Pi
/// (`--mode json`) and ACP (JSON-RPC 2.0 `usage_update` + `session/prompt`
/// `result`) usage streams into `cost_events` without double-counting.
#[tokio::test]
async fn executor_and_node_receipt_parse_pi_and_acp_usage_streams() {
    let pi_sub_script = r#"
printf '%s\n' '{"type":"session","id":"pi-sess-9","cwd":"/tmp"}'
printf '%s\n' '{"type":"message_end","message":{"role":"assistant","provider":"anthropic","model":"claude-sonnet-4-5","stopReason":"stop","usage":{"input":700,"output":150,"cacheRead":200,"cacheWrite":50,"totalTokens":1100}}}'
printf '%s\n' '{"type":"turn_end","message":{"role":"assistant","provider":"anthropic","model":"claude-sonnet-4-5","stopReason":"stop","usage":{"input":700,"output":150,"cacheRead":200,"cacheWrite":50,"totalTokens":1100}}}'
printf '%s\n' '{"type":"agent_end","messages":[{"role":"assistant","usage":{"input":700,"output":150,"cacheRead":200,"cacheWrite":50}}]}'
"#;
    let acp_api_script = r#"
printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"acp-sess-9","update":{"sessionUpdate":"usage_update","cost":{"amount":0.01,"currency":"USD"},"usage":{"inputTokens":400,"outputTokens":100}}}}'
printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"stopReason":"end_turn","usage":{"inputTokens":600,"outputTokens":140,"cachedReadTokens":120,"thoughtTokens":60},"cost":{"amount":0.015,"currency":"USD"}}}'
"#;

    let (_dir, hub, reg) = setup(vec![
        (
            "pi-sub",
            harness(
                pi_sub_script,
                Some("pi-seat"),
                &[],
                &["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "CODEX_API_KEY", "OPENROUTER_API_KEY"],
            ),
        ),
        ("acp-worker", harness(acp_api_script, Some("acp-api"), &[], &[])),
    ]);
    let op = operator();

    reg.call(
        &hub,
        &op,
        "provider_account_register",
        json!({ "label": "pi-seat", "provider": "anthropic", "billing": "subscription" }),
    )
    .await
    .unwrap();
    reg.call(
        &hub,
        &op,
        "provider_account_register",
        json!({ "label": "acp-api", "provider": "anthropic", "billing": "api" }),
    )
    .await
    .unwrap();

    // 1. Supervised Pi subscription run.
    let t_pi =
        reg.call(&hub, &op, "task_add", json!({ "title": "pi sub" })).await.unwrap()["id"].as_i64().unwrap();
    let r_pi = approve_and_dispatch(&hub, &reg, &op, t_pi, "builder-pi", "pi-sub").await;
    assert_eq!(wait_terminal(&hub, &reg, &op, &r_pi).await["run"]["status"], "finished");

    // 2. Supervised ACP API run.
    let t_acp =
        reg.call(&hub, &op, "task_add", json!({ "title": "acp api" })).await.unwrap()["id"].as_i64().unwrap();
    let r_acp = approve_and_dispatch(&hub, &reg, &op, t_acp, "builder-acp", "acp-worker").await;
    assert_eq!(wait_terminal(&hub, &reg, &op, &r_acp).await["run"]["status"], "finished");

    // 3. Node receipts for `acp:claude` (both native Claude stream-json with
    //    large cache tokens AND ACP JSON-RPC in `usage_output`) plus `acp:gemini`
    //    with structured ACP camelCase `receipt.usage`.
    let node_agent = builder("node-acp");
    reg.call(
        &hub,
        &node_agent,
        "node_register",
        json!({ "node": "n-acp", "facts": { "backends": ["acp:claude", "acp:gemini"] } }),
    )
    .await
    .unwrap();
    let req_by = builder("dispatcher");
    for (backend, prompt) in [("acp:claude", "step 1"), ("acp:gemini", "step 2"), ("acp:claude", "step 3")] {
        let args = json!({
            "node": "n-acp",
            "backend": backend,
            "prompt": prompt,
            "cwd": "/tmp",
            "timeout_s": 120,
        });
        let approval_id = match reg.call(&hub, &req_by, "node_dispatch", args.clone()).await.unwrap_err() {
            ua_core::UaError::ApprovalRequired { approval_id, .. } => approval_id,
            other => panic!("expected approval, got {other:?}"),
        };
        reg.call(&hub, &op, "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
            .await
            .unwrap();
        reg.call(&hub, &req_by, "node_dispatch", args).await.unwrap();
    }

    let c1 = reg.call(&hub, &node_agent, "node_claim", json!({ "node": "n-acp" })).await.unwrap();
    let id1 = c1["item"]["item_id"].as_str().unwrap().to_string();
    let rec1 = reg
        .call(
            &hub,
            &node_agent,
            "node_receipt",
            json!({
                "node": "n-acp",
                "item_id": id1,
                "receipt": {
                    "status": "finished",
                    "attempt": 1,
                    "session_id": "acp-node-sess",
                    "usage_output": r#"{"jsonrpc":"2.0","id":1,"result":{"stopReason":"end_turn","usage":{"inputTokens":300,"outputTokens":75,"thoughtTokens":25},"cost":{"amount":0.004,"currency":"USD"}}}"#
                }
            }),
        )
        .await
        .unwrap();
    assert!(rec1["cost_event_id"].as_str().is_some(), "{rec1}");
    assert_eq!(rec1["receipt"]["usage"]["cost_microusd"], 4_000);

    let c2 = reg.call(&hub, &node_agent, "node_claim", json!({ "node": "n-acp" })).await.unwrap();
    let id2 = c2["item"]["item_id"].as_str().unwrap().to_string();
    let rec2 = reg
        .call(
            &hub,
            &node_agent,
            "node_receipt",
            json!({
                "node": "n-acp",
                "item_id": id2,
                "receipt": {
                    "status": "finished",
                    "attempt": 1,
                    "session_id": "acp-node-sess",
                    "usage": {
                        "billing": "subscription",
                        "inputTokens": 200,
                        "outputTokens": 50,
                        "thoughtTokens": 10
                    }
                }
            }),
        )
        .await
        .unwrap();
    assert!(rec2["cost_event_id"].as_str().is_some(), "{rec2}");

    // Regression (#482 review item 1): `acp:claude` carrying native Claude
    // `stream-json` must route to the Claude parser (preserving cache tokens,
    // provider, and apiKeySource) rather than being swallowed by ACP.
    let c3 = reg.call(&hub, &node_agent, "node_claim", json!({ "node": "n-acp" })).await.unwrap();
    let id3 = c3["item"]["item_id"].as_str().unwrap().to_string();
    let claude_stream = concat!(
        r#"{"type":"system","subtype":"init","apiKeySource":"env","session_id":"acp-claude-native","model":"claude-sonnet-4-5"}"#,
        "\n",
        r#"{"type":"result","is_error":false,"total_cost_usd":0.05,"usage":{"input_tokens":10,"cache_read_input_tokens":90000,"cache_creation_input_tokens":5000,"output_tokens":300}}"#,
        "\n"
    );
    let rec3 = reg
        .call(
            &hub,
            &node_agent,
            "node_receipt",
            json!({
                "node": "n-acp",
                "item_id": id3,
                "receipt": {
                    "status": "finished",
                    "attempt": 1,
                    "session_id": "acp-claude-native",
                    "usage_output": claude_stream
                }
            }),
        )
        .await
        .unwrap();
    assert!(rec3["cost_event_id"].as_str().is_some(), "{rec3}");
    assert_eq!(rec3["receipt"]["usage"]["provider"], "anthropic", "{rec3}");
    assert_eq!(rec3["receipt"]["usage"]["input_tokens"], 95_010, "{rec3}");
    assert_eq!(rec3["receipt"]["usage"]["output_tokens"], 300, "{rec3}");
    assert_eq!(rec3["receipt"]["usage"]["cache_read_tokens"], 90_000, "{rec3}");
    assert_eq!(rec3["receipt"]["usage"]["cache_write_tokens"], 5_000, "{rec3}");

    let rollup = reg.call(&hub, &op, "cost_rollup", json!({ "group_by": "run" })).await.unwrap();
    let by_run = |rid: &str| {
        rollup["groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["key"] == rid)
            .cloned()
            .unwrap_or_else(|| panic!("missing run {rid} in {rollup}"))
    };
    let g_pi = by_run(&r_pi);
    assert_eq!(g_pi["input_tokens"], 950); // 700 + 200 + 50
    assert_eq!(g_pi["output_tokens"], 150);
    assert_eq!(g_pi["total_tokens"], 1100);
    assert_eq!(g_pi["classes"]["subscription"], 1);
    assert_eq!(g_pi["cost_complete"], true);

    let g_acp = by_run(&r_acp);
    assert_eq!(g_acp["input_tokens"], 600);
    assert_eq!(g_acp["output_tokens"], 140);
    assert_eq!(g_acp["cache_read_tokens"], 120);
    assert_eq!(g_acp["reasoning_tokens"], 60);
    // thoughtTokens is already part of outputTokens in ACP -> 600 + 140 = 740 (not 800).
    assert_eq!(g_acp["total_tokens"], 740);
    assert_eq!(g_acp["priced_microusd"], 15_000);
    assert_eq!(g_acp["cost_complete"], true);

    let by_sess = reg.call(&hub, &op, "cost_rollup", json!({ "group_by": "session" })).await.unwrap();
    let gs = by_sess["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["key"] == "acp-node-sess")
        .expect("acp-node-sess group");
    assert_eq!(gs["events"], 2);
    assert_eq!(gs["input_tokens"], 500);
    assert_eq!(gs["output_tokens"], 125);
    assert_eq!(gs["reasoning_tokens"], 35);
    assert_eq!(gs["total_tokens"], 625); // 500 + 125 (thoughtTokens not double-counted)

    let gc = by_sess["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["key"] == "acp-claude-native")
        .expect("acp-claude-native group");
    assert_eq!(gc["input_tokens"], 95_010);
    assert_eq!(gc["output_tokens"], 300);
    assert_eq!(gc["total_tokens"], 95_310);
}
