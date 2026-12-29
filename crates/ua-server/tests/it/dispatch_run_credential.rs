//! A dispatch run credential end to end, through the HTTP adapters: the
//! `uas_` value a real launch hands its child lists `dispatch_report_self`
//! on `/api/tools`, is refused a report on another run or fence
//! (`session_run_scope`), reports its own run over `/mcp` (or `/api/tools`
//! in a build without the MCP server), and stops working once the run is
//! terminal.
//!
//! Spawns a real harness, so unix only. Every value here is fake.
#![cfg(unix)]

use crate::common;

use std::path::PathBuf;
use std::time::Duration;

use axum::http::StatusCode;
use common::{TestHub, get, json_body, post_json, text_body};
use secrecy::SecretString;
use serde_json::{Value, json};
use ua_core::config::HarnessConfig;
use ua_core::{ActorKind, Caller, Profile, UaError, identity::Transport};

const AGENT_BEARER: &str = "agent-1:static-test-bearer-0001";

/// Writes the bearer it was given, then runs until a `go` file appears.
const SCRIPT: &str = "printf %s \"$UA_AGENT_BEARER_TOKEN\" > cred.txt; \
                      while [ ! -f go ]; do sleep 0.1; done; exit 0";

fn scratch() -> PathBuf {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("ua-run-cred-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn caller(label: &str, kind: ActorKind, profile: Profile) -> Caller {
    Caller {
        label: label.into(),
        kind,
        profile,
        enforce_profile: kind != ActorKind::Human,
        session_key: Some("s1".into()),
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

async fn api(hub: &TestHub, tool: &str, cred: &str, args: Value) -> (StatusCode, Value) {
    let auth = format!("Bearer {cred}");
    let resp = hub.send(post_json(&format!("/api/tools/{tool}"), &args, &[("authorization", &auth)])).await;
    let status = resp.status();
    (status, json_body(resp).await)
}

#[tokio::test]
async fn a_run_credential_reports_its_own_run_through_the_adapters() {
    let root = scratch();
    let mut cfg = common::config();
    cfg.home = root.join("home");
    cfg.oauth_enabled = false;
    cfg.session_credentials_enabled = true;
    cfg.lifecycle_operators = Some(vec!["operator".into()]);
    cfg.agent_tokens = Some(SecretString::from(AGENT_BEARER.to_string()));
    cfg.harnesses.insert(
        "cred".into(),
        HarnessConfig {
            argv: vec!["/bin/sh".into(), "-c".into(), SCRIPT.into()],
            timeout_s: 60,
            pass_agent_token: true,
            ..HarnessConfig::default()
        },
    );
    let hub = TestHub::new(cfg);
    let (s, reg) = (&hub.state.hub, &hub.state.registry);
    let agent = caller("agent-1", ActorKind::Agent, Profile::Developer);
    let human = caller("operator", ActorKind::Human, Profile::Operator);

    // A real launch, approved by the operator.
    reg.call(s, &agent, "agent_heartbeat", json!({})).await.unwrap();
    let task = reg.call(s, &agent, "task_add", json!({ "title": "Port the widget" })).await.unwrap();
    let task_id = task["id"].as_i64().unwrap();
    let wt = root.join("wt");
    std::fs::create_dir_all(&wt).unwrap();
    let path = wt.display().to_string();
    s.db()
        .write(move |tx| {
            tx.execute(
                "UPDATE tasks SET worktree_path = ?1 WHERE id = ?2",
                rusqlite::params![path, task_id],
            )?;
            Ok(())
        })
        .unwrap();
    let args = json!({ "task_id": task_id, "agent": "agent-1", "harness": "cred" });
    let parked = reg.call(s, &agent, "dispatch_task", args.clone()).await.unwrap_err();
    let UaError::ApprovalRequired { approval_id, .. } = parked else { panic!("{parked}") };
    reg.call(s, &human, "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
        .await
        .unwrap();
    let out = reg.call(s, &agent, "dispatch_task", args).await.unwrap();
    assert_eq!(out["state"], "running", "{out}");
    let run_id = out["run_id"].as_str().unwrap().to_string();
    let file = wt.join("cred.txt");
    for _ in 0..200 {
        if std::fs::metadata(&file).is_ok_and(|m| m.len() > 0) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let cred = std::fs::read_to_string(&file).unwrap();
    assert!(cred.starts_with("uas_"), "the child got a run credential");

    // It runs as the agent under acp-session, bound to the run.
    let me = json_body(hub.send(get("/api/whoami", None, Some(&cred))).await).await;
    assert_eq!(me["identity"], "agent-1");
    assert_eq!(me["profile"], "acp-session");
    assert_eq!(me["session_credential"]["kind"], "dispatch");
    assert_eq!(me["session_credential"]["run_id"], run_id.as_str());
    let listed = json_body(hub.send(get("/api/tools", None, Some(&cred))).await).await;
    let names: Vec<&str> =
        listed["tools"].as_array().unwrap().iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"dispatch_report_self") && names.contains(&"task_comment"), "{names:?}");
    assert!(!names.contains(&"dispatch_cancel") && !names.contains(&"task_add"), "{names:?}");

    // Another run, or another fence: refused before the run is read.
    let report = |run: &str, fence: Option<i64>| {
        let mut a = json!({ "state": "blocked", "run_id": run, "failure_reason": "needs a decision" });
        if let Some(f) = fence {
            a["fence"] = json!(f);
        }
        a
    };
    for (run, fence) in [("run-1-0000000000000000", None), (run_id.as_str(), Some(2))] {
        let (status, v) = api(&hub, "dispatch_report_self", &cred, report(run, fence)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
        assert_eq!(v["reason_code"], "session_run_scope", "{v}");
    }
    let state = || {
        let rid = run_id.clone();
        s.db()
            .read(move |c| {
                Ok(c.query_row("SELECT state FROM dispatch_runs WHERE run_id = ?1", [rid], |r| {
                    r.get::<_, String>(0)
                })?)
            })
            .unwrap()
    };
    assert_eq!(state(), "running");

    // Its own run, at its own fence (filled in): over /mcp when the build
    // has it, else over /api/tools.
    if ua_server::MCP_SERVER {
        let call = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "name": "dispatch_report_self", "arguments": report(&run_id, None),
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        });
        let auth = format!("Bearer {cred}");
        let resp = hub
            .send(post_json(
                "/mcp",
                &call,
                &[
                    ("authorization", &auth),
                    ("accept", "application/json, text/event-stream"),
                    ("mcp-protocol-version", "2026-07-28"),
                    ("mcp-method", "tools/call"),
                    ("mcp-name", "dispatch_report_self"),
                    ("host", "localhost"),
                ],
            ))
            .await;
        let status = resp.status();
        let body = text_body(resp).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    } else {
        let (status, v) = api(&hub, "dispatch_report_self", &cred, report(&run_id, None)).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(v["ok"], true, "{v}");
    }
    assert_eq!(state(), "blocked");

    // The outcome revoked it: nothing answers it any more.
    let resp = hub.send(get("/api/whoami", None, Some(&cred))).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let (status, _) = api(&hub, "dispatch_report_self", &cred, report(&run_id, None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    std::fs::write(wt.join("go"), "").unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = std::fs::remove_dir_all(&root);
}
