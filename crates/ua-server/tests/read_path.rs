//! Read-path write amplification: pages the hub composes from several
//! read-only tool calls write no `tool_calls` rows for a verified human's
//! browser session only; any other caller is recorded (one summary row per
//! `/api/board` view, every call on `/ui`). The activity page verifies the
//! ledger only on demand, and MCP and HTTP tool calls still record one row
//! each.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::{TestHub, get, text_body};
use secrecy::SecretString;
use serde_json::{Value, json};
use ua_core::{Caller, Config, identity::Transport};

const BUILDER: &str = "builder-test-token-0001";

fn config() -> Config {
    let mut cfg = common::config();
    cfg.agent_tokens = Some(SecretString::from(format!("builder-1:{BUILDER}")));
    cfg
}

/// `(tool, page, count)` of every `tool_calls` row.
fn rows(hub: &TestHub) -> Vec<(String, bool, i64)> {
    hub.state
        .hub
        .db()
        .read(|c| {
            let mut stmt = c.prepare(
                "SELECT tool, page, COUNT(*) FROM tool_calls GROUP BY tool, page ORDER BY tool, page",
            )?;
            Ok(stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<_, _>>()?)
        })
        .unwrap()
}

fn total(hub: &TestHub) -> i64 {
    rows(hub).iter().map(|(_, _, n)| n).sum()
}

async fn seed(hub: &TestHub) {
    let local = Caller::local("local", Transport::Cli);
    let s = &hub.state;
    for title in ["Wire the board", "Review the board"] {
        s.registry.call(&s.hub, &local, "task_add", json!({ "title": title })).await.unwrap();
    }
}

const PAGES: [&str; 6] =
    ["/ui/work", "/ui/work?q=board", "/ui/inbox", "/ui/plans", "/ui/memory", "/ui/activity"];

#[tokio::test]
async fn a_human_browser_session_composes_pages_without_tool_calls_rows() {
    let hub = TestHub::new(config());
    seed(&hub).await;
    let cookie = hub.sign_in("operator").await;
    let before = total(&hub);
    // (Not /ui/agents: `session_list` reaps stale sessions, a write, so it is
    // not read-only and its row is kept.)
    for uri in PAGES {
        let resp = hub.send(get(uri, Some(&cookie), None)).await;
        assert_eq!(resp.status(), StatusCode::OK, "{uri}");
    }
    let board = hub.send(get("/api/board?include_cancelled=1", Some(&cookie), None)).await;
    assert_eq!(board.status(), StatusCode::OK);
    assert!(text_body(board).await.contains("Wire the board"));
    assert_eq!(total(&hub), before, "a page view wrote tool_calls rows: {:?}", rows(&hub));

    // /ui/tasks/{id} also runs `task_comment` (a mixed read/write tool whose
    // row is kept), so assert specifically that its `dependency_list` read
    // runs inside `page_reads` and leaves no `tool_calls` row for a human
    // browser session, while an agent caller still records `dependency_list`.
    let detail = hub.send(get("/ui/tasks/1", Some(&cookie), None)).await;
    assert_eq!(detail.status(), StatusCode::OK);
    assert!(text_body(detail).await.contains("Wire the board"));
    assert!(
        !rows(&hub).iter().any(|(tool, _, _)| tool == "dependency_list" || tool == "task_list"),
        "human /ui/tasks/1 view wrote dependency_list or task_list row: {:?}",
        rows(&hub)
    );
    let agent_detail = hub.send(get("/ui/tasks/1", None, Some(BUILDER))).await;
    assert_eq!(agent_detail.status(), StatusCode::OK);
    assert!(
        rows(&hub).iter().any(|(tool, page, count)| tool == "dependency_list" && !page && *count == 1),
        "agent /ui/tasks/1 view should record dependency_list: {:?}",
        rows(&hub)
    );
    assert!(
        rows(&hub).iter().any(|(tool, page, count)| tool == "task_list" && !page && *count == 1),
        "agent /ui/tasks/1 view should record task_list: {:?}",
        rows(&hub)
    );
}

/// An agent bearer token reading the board is recorded: one summary row per
/// view (not the six or eight inner reads), visible to the activity, perf
/// and evidence reports.
#[tokio::test]
async fn an_agent_reading_the_board_leaves_one_summary_row_per_view() {
    let hub = TestHub::new(config());
    seed(&hub).await;
    let before = total(&hub);
    for _ in 0..2 {
        let resp = hub.send(get("/api/board", None, Some(BUILDER))).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }
    let after = rows(&hub);
    assert_eq!(total(&hub), before + 2, "{after:?}");
    assert!(after.contains(&("api_board".to_string(), false, 2)), "{after:?}");
    let builder: i64 = hub
        .state
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM tool_calls WHERE caller = 'builder-1' AND tool = 'api_board' AND outcome = 'ok'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(builder, 2);

    // The same agent on a /ui page is recorded call by call (6 `task_list`
    // column reads + 1 `metric_query` summary count).
    let before = total(&hub);
    assert_eq!(hub.send(get("/ui/work", None, Some(BUILDER))).await.status(), StatusCode::OK);
    assert_eq!(total(&hub), before + 7, "{:?}", rows(&hub));
}

/// With a policy file loaded every call reserves its row up front (rate
/// limits must count it), so a page view records its reads even for a
/// human's browser session.
#[tokio::test]
async fn with_a_policy_file_every_page_read_keeps_its_row() {
    let policy = std::env::temp_dir().join(format!("ua-read-path-policy-{}.yaml", std::process::id()));
    std::fs::write(
        &policy,
        "version: 1\nrules:\n  - {name: allow_all, type: tool, tool: \"*\", action: allow}\n",
    )
    .unwrap();
    let mut cfg = config();
    cfg.policy_file = Some(policy);
    let hub = TestHub::new(cfg);
    seed(&hub).await;
    let cookie = hub.sign_in("operator").await;
    let before = total(&hub);
    assert_eq!(hub.send(get("/ui/work", Some(&cookie), None)).await.status(), StatusCode::OK);
    let after = rows(&hub);
    assert_eq!(total(&hub), before + 7, "{after:?}");
    assert!(after.iter().all(|(_, page, _)| !page), "reserved rows are ordinary rows: {after:?}");
}

#[tokio::test]
async fn the_activity_page_verifies_the_chain_only_on_request() {
    let hub = TestHub::new(config());
    seed(&hub).await;
    let cookie = hub.sign_in("operator").await;
    let page = |uri: &'static str| {
        let (hub, cookie) = (&hub, cookie.clone());
        async move { text_body(hub.send(get(uri, Some(&cookie), None)).await).await }
    };
    let html = page("/ui/activity").await;
    assert!(html.contains("Verify the hash chain"), "{html}");
    assert!(!html.contains("Ledger hash chain verified"), "{html}");
    assert!(page("/ui/activity?verify=1").await.contains("Ledger hash chain verified"));
    assert!(
        page("/ui/activity?channel_prefix=agent.task.&verify=1").await.contains("Ledger hash chain verified")
    );
    let html = page("/ui/activity?channel_prefix=agent.task.").await;
    assert!(
        html.contains("name=\"channel_prefix\" value=\"agent.task.\""),
        "the verify form keeps the filter"
    );
}

#[tokio::test]
async fn tool_calls_from_clients_still_record_one_row_each() {
    let hub = TestHub::new(config());
    seed(&hub).await;
    let before = total(&hub);
    let req = Request::post("/api/tools/task_list")
        .header(header::AUTHORIZATION, format!("Bearer {BUILDER}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "status": "open" }).to_string()))
        .unwrap();
    let resp = hub.send(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let _: Value = serde_json::from_str(&text_body(resp).await).unwrap();
    assert_eq!(total(&hub), before + 1);
    let local = Caller::local("local", Transport::Mcp);
    let s = &hub.state;
    s.registry.call(&s.hub, &local, "dependency_list", json!({})).await.unwrap();
    assert_eq!(total(&hub), before + 2);
}

/// An MCP `tools/call` runs as its own tracked task (so a shutdown can wait
/// for it) and records one row, as before.
#[cfg(feature = "mcp-server")]
#[tokio::test]
async fn an_mcp_tool_call_is_tracked_and_recorded() {
    let hub = TestHub::new(config());
    seed(&hub).await;
    let before = total(&hub);
    let call = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "name": "task_list", "arguments": { "status": "open" },
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {}
            }
        }
    });
    let auth = format!("Bearer {BUILDER}");
    let resp = hub
        .send(common::post_json(
            "/mcp",
            &call,
            &[
                ("authorization", &auth),
                ("accept", "application/json, text/event-stream"),
                ("mcp-protocol-version", "2026-07-28"),
                ("mcp-method", "tools/call"),
                ("mcp-name", "task_list"),
                ("host", "localhost"),
            ],
        ))
        .await;
    let status = resp.status();
    let body = text_body(resp).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("Wire the board"), "{body}");
    assert_eq!(total(&hub), before + 1, "{:?}", rows(&hub));
    assert!(hub.state.calls.is_empty(), "the tracked call finished");
}

/// `GET /api/approvals/{id}` and `GET /ui/tasks/{id}` run through
/// `Registry::run_read`, so policy rules and suspended organizations refuse
/// them just like the list endpoints (#2939).
#[tokio::test]
async fn approval_detail_and_task_detail_enforce_policy_and_org_suspension() {
    // 1. Policy deny blocks both detail routes.
    let policy = std::env::temp_dir().join(format!("ua-read-path-deny-{}.yaml", std::process::id()));
    std::fs::write(
        &policy,
        "version: 1\nrules:\n  - tool: approval_pending\n    action: deny\n  - tool: task_list\n    action: deny\n",
    )
    .unwrap();
    let mut cfg = config();
    cfg.policy_file = Some(policy.clone());
    let hub = TestHub::new(cfg);
    seed(&hub).await;
    let approval_id: i64 = hub
        .state
        .hub
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO approvals (org_id, tool, payload, requested_by, status, created_at, updated_at) \
                 VALUES ('default', 'task_add', '{\"title\":\"secret-approval\"}', 'builder-1', 'pending', \
                 '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')",
                [],
            )?;
            Ok(tx.last_insert_rowid())
        })
        .unwrap();

    let resp = hub.send(get(&format!("/api/approvals/{approval_id}"), None, Some(BUILDER))).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(!text_body(resp).await.contains("secret-approval"));

    let resp = hub.send(get("/ui/tasks/1", None, Some(BUILDER))).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(!text_body(resp).await.contains("Wire the board"));
    let _ = std::fs::remove_file(&policy);

    // 2. Suspending a non-default org blocks both detail routes for its token.
    let hub = TestHub::new(config());
    hub.state
        .hub
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                 VALUES ('org-b', 'org-b', 'Org B', 'active', '[\"developer\"]', '2026-01-01T00:00:00+00:00')",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let org_human = Caller {
        label: "owner-b".into(),
        kind: ua_core::ActorKind::Human,
        profile: ua_core::Profile::Developer,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Http,
        org_id: "org-b".into(),
        principal_kind: None,
        principal_id: None,
    };
    let org_token = "org-b-managed-token-value-0123456789";
    hub.state
        .registry
        .call(
            &hub.state.hub,
            &org_human,
            "agent_token_issue",
            json!({ "agent_label": "worker-b", "value": org_token }),
        )
        .await
        .unwrap();
    let task_id = hub
        .state
        .registry
        .call(&hub.state.hub, &org_human, "task_add", json!({ "title": "Org B secret task" }))
        .await
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    let org_approval_id: i64 = hub
        .state
        .hub
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO approvals (org_id, tool, payload, requested_by, status, created_at, updated_at) \
                 VALUES ('org-b', 'task_add', '{\"title\":\"org-b-secret-approval\"}', 'worker-b', 'pending', \
                 '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')",
                [],
            )?;
            Ok(tx.last_insert_rowid())
        })
        .unwrap();

    // Active org succeeds on both routes.
    let resp = hub.send(get(&format!("/api/approvals/{org_approval_id}"), None, Some(org_token))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(text_body(resp).await.contains("org-b-secret-approval"));
    let resp = hub.send(get(&format!("/ui/tasks/{task_id}"), None, Some(org_token))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(text_body(resp).await.contains("Org B secret task"));

    // Suspend the org: both detail routes refuse with 403 and leak nothing.
    hub.state
        .hub
        .db()
        .write(|tx| {
            tx.execute("UPDATE orgs SET status = 'suspended' WHERE id = 'org-b'", [])?;
            Ok(())
        })
        .unwrap();
    let resp = hub.send(get(&format!("/api/approvals/{org_approval_id}"), None, Some(org_token))).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(!text_body(resp).await.contains("org-b-secret-approval"));
    let resp = hub.send(get(&format!("/ui/tasks/{task_id}"), None, Some(org_token))).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(!text_body(resp).await.contains("Org B secret task"));
}
