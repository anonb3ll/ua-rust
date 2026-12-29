//! The TypeScript SDK's platform routes over HTTP: `/api/runs`,
//! `/api/platform/*` and `/api/evidence`, called the way
//! `ControlCenterClient` calls them (bearer header, JSON bodies), with the
//! response keys its Zod schemas require.

use crate::common;

use axum::http::{StatusCode, header};
use common::{TestHub, get, json_body, post_json};
use secrecy::SecretString;
use serde_json::{Value, json};
use ua_core::Config;
use ua_store::{EventInput, ledger};

const BUILDER: &str = "builder-1-test-token-0001";
const OTHER: &str = "builder-2-test-token-0002";
const OPERATOR: &str = "operator-test-token-0003";
const PUBLIC: &str = "public-test-token-0004";

fn config() -> Config {
    let mut cfg = common::config();
    cfg.oauth_enabled = false;
    cfg.agent_tokens = Some(SecretString::from(format!(
        "builder-1:{BUILDER},builder-2:{OTHER},operator:{OPERATOR},viewer-1:{PUBLIC}"
    )));
    cfg.profiles.insert("viewer-1".into(), "public".into());
    // The human operator runs the operator allow-list profile.
    cfg.profiles.insert("operator".into(), "operator".into());
    cfg
}

async fn read(hub: &TestHub, path: &str, token: &str) -> (StatusCode, Value) {
    let resp = hub.send(get(path, None, Some(token))).await;
    let status = resp.status();
    (status, json_body(resp).await)
}

async fn post(hub: &TestHub, path: &str, token: Option<&str>, body: Value) -> (StatusCode, Value) {
    let auth = token.map(|t| format!("Bearer {t}"));
    let headers: Vec<(&str, &str)> = auth.as_deref().map(|a| vec![("authorization", a)]).unwrap_or_default();
    let resp = hub.send(post_json(path, &body, &headers)).await;
    let status = resp.status();
    (status, json_body(resp).await)
}

/// The keys the SDK's `Run` schema requires, with their types.
fn assert_sdk_run(run: &Value) {
    assert!(run["run_id"].as_str().is_some_and(|s| !s.is_empty()), "{run}");
    assert!(["dispatch", "selfpickup", "session"].contains(&run["kind"].as_str().unwrap()), "{run}");
    assert!(run["task_id"].is_i64() || run["task_id"].is_null(), "{run}");
    assert!(run["agent"].is_string() || run["agent"].is_null(), "{run}");
    assert!(run["status"].as_str().is_some_and(|s| !s.is_empty()), "{run}");
    for k in ["outcome", "started_at", "ended_at", "lease_expires_at", "abandon_reason"] {
        assert!(run[k].is_string() || run[k].is_null(), "{k}: {run}");
    }
    assert!(run["abandoned"].is_boolean(), "{run}");
    let links = &run["links"];
    for k in ["self", "task"] {
        assert!(links.get(k).is_some(), "links.{k}: {run}");
        if !links[k].is_null() {
            for f in ["kind", "id", "uri"] {
                assert!(links[k][f].as_str().is_some_and(|s| !s.is_empty()), "links.{k}.{f}: {run}");
            }
        }
    }
    assert!(links["evidence"].is_array(), "{run}");
}

/// One task plus a run in every store, with ledger events that name them.
async fn seed(hub: &TestHub) -> i64 {
    let (status, task) = post(hub, "/api/tasks", Some(BUILDER), json!({ "title": "seeded" })).await;
    assert_eq!(status, StatusCode::CREATED, "{task}");
    let tid = task["id"].as_i64().unwrap();
    hub.state
        .hub
        .db()
        .write(move |tx| {
            for (run, state, lease, created) in [
                ("run-1-aa", "running", Some("2026-01-01T00:00:00+00:00"), "2026-11-01T10:00:00+00:00"),
                ("run-1-bb", "finished", None, "2026-11-01T08:00:00+00:00"),
            ] {
                tx.execute(
                    "INSERT INTO dispatch_runs (run_id, task_id, agent_label, state, actor, lease_expires_at, \
                     created_at, updated_at) VALUES (?1, ?2, 'builder-1', ?3, 'builder-1', ?4, ?5, ?5)",
                    rusqlite::params![run, tid, state, lease, created],
                )?;
            }
            tx.execute(
                "INSERT INTO agent_sessions (id, agent, kind, status, started_at, last_heartbeat_at, task_id, \
                 external_session_id) VALUES ('01SESSION', 'builder-2', 'node', 'running', \
                 '2026-11-01T11:00:00+00:00', '2026-11-01T11:00:00+00:00', ?1, 'acp-1')",
                [tid],
            )?;
            tx.execute(
                "INSERT INTO workflow_runs (run_id, kind, name, definition_digest, definition, task_id, owner, \
                 owner_profile, status, created_at, updated_at, completed_at) VALUES ('wf-1', 'workflow', \
                 'smoke', 'd', '{}', ?1, 'builder-1', 'developer', 'done', '2026-11-01T09:00:00+00:00', \
                 '2026-11-01T09:05:00+00:00', '2026-11-01T09:05:00+00:00')",
                [tid],
            )?;
            tx.execute(
                "INSERT INTO node_dispatch (id, node, agent, backend, prompt, cwd, timeout_s, run_id, task_id, \
                 status, created_by, created_at, updated_at, session_id) VALUES ('nd-0123456789abcdef', \
                 'node-a', 'builder-2', 'codex', 'do it', '/srv', 600, 'run-1-aa', ?1, 'queued', 'builder-2', \
                 '2026-11-01T12:00:00+00:00', '2026-11-01T12:00:00+00:00', 'acp-1')",
                [tid],
            )?;
            ledger::append(
                tx,
                EventInput::new(ua_core::DEFAULT_ORG, "agent.dispatch.transition", json!({ "run_id": "run-1-aa", "state": "running" }))
                    .by("builder-1"),
            )?;
            ledger::append(
                tx,
                EventInput::new(ua_core::DEFAULT_ORG, "agent.node", json!({ "kind": "enqueue", "item_id": "nd-0123456789abcdef" }))
                    .by("builder-2"),
            )?;
            Ok(())
        })
        .unwrap();
    tid
}

#[tokio::test]
async fn runs_list_the_sdk_kinds_by_default_and_page_with_a_cursor() {
    let hub = TestHub::new(config());
    let tid = seed(&hub).await;

    let (status, v) = read(&hub, "/api/runs", BUILDER).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let runs = v["runs"].as_array().unwrap();
    let ids: Vec<&str> = runs.iter().map(|r| r["run_id"].as_str().unwrap()).collect();
    // Newest first; workflow and node rows are opt-in, the SDK rejects their kinds.
    assert_eq!(ids, ["01SESSION", "run-1-aa", "run-1-bb"]);
    runs.iter().for_each(assert_sdk_run);
    assert_eq!(v["count"], 3);
    assert_eq!(v["truncated"], false);
    assert_eq!(v["next_cursor"], Value::Null);
    assert_eq!(v["limit"], 100);

    let live = &runs[1];
    assert_eq!(live["kind"], "dispatch");
    assert_eq!(live["task_id"], tid);
    assert_eq!(live["agent"], "builder-1");
    assert_eq!(live["abandoned"], true, "a lapsed lease reads as abandoned");
    assert_eq!(live["abandon_reason"], "lease_expired");
    assert_eq!(live["outcome"], Value::Null);
    assert_eq!(live["links"]["self"]["uri"], "unified-agent://runs/run-1-aa");
    assert_eq!(live["links"]["task"]["uri"], format!("unified-agent://tasks/{tid}"));
    assert_eq!(live["links"]["evidence"].as_array().unwrap().len(), 1);
    assert_eq!(runs[2]["outcome"], "finished");
    assert!(runs[2]["ended_at"].is_string());

    let session = &runs[0];
    assert_eq!(session["status"], "abandoned", "a stale heartbeat reads as abandoned");
    assert_eq!(session["abandon_reason"], "stale_heartbeat");
    assert_eq!(session["links"]["self"]["kind"], "session");
    assert_eq!(session["links"]["dispatch_run"]["id"], "run-1-aa", "bound through the node item");
    assert_eq!(session["links"]["evidence"].as_array().unwrap().len(), 1);

    // A page of one, then the rest from the cursor.
    let (_, p1) = read(&hub, "/api/runs?limit=1", BUILDER).await;
    assert_eq!(p1["runs"][0]["run_id"], "01SESSION");
    assert_eq!(p1["truncated"], true);
    let cursor = p1["next_cursor"].as_str().unwrap().to_string();
    let q = url::form_urlencoded::Serializer::new(String::new()).append_pair("cursor", &cursor).finish();
    let (_, p2) = read(&hub, &format!("/api/runs?limit=5&{q}"), BUILDER).await;
    let ids: Vec<&str> =
        p2["runs"].as_array().unwrap().iter().map(|r| r["run_id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["run-1-aa", "run-1-bb"]);

    // Filters.
    let (_, v) = read(&hub, "/api/runs?kind=session", BUILDER).await;
    assert_eq!(v["count"], 1);
    let (_, v) = read(&hub, "/api/runs?agent=builder-1", BUILDER).await;
    assert_eq!(v["count"], 2);
    let (_, v) = read(&hub, &format!("/api/runs?task_id={tid}&kind=dispatch"), BUILDER).await;
    assert_eq!(v["count"], 2);
    let (_, v) = read(&hub, "/api/runs?kind=selfpickup", BUILDER).await;
    assert_eq!(v["count"], 0, "the SDK's selfpickup kind is an empty store here");
    for bad in ["/api/runs?kind=bogus", "/api/runs?task_id=abc", "/api/runs?limit=0", "/api/runs?cursor=nope"]
    {
        let (status, v) = read(&hub, bad, BUILDER).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }
}

#[tokio::test]
async fn workflow_and_node_runs_are_opt_in_and_node_items_stay_private() {
    let hub = TestHub::new(config());
    seed(&hub).await;

    let (_, v) = read(&hub, "/api/runs?kind=workflow", BUILDER).await;
    let wf = &v["runs"][0];
    assert_eq!(wf["kind"], "workflow");
    assert_eq!(wf["status"], "done");
    assert_eq!(wf["outcome"], "done");
    assert_eq!(wf["agent"], "builder-1");

    // builder-1 neither queued the item nor owns the node: not visible.
    let (_, v) = read(&hub, "/api/runs?kind=node", BUILDER).await;
    assert_eq!(v["count"], 0, "{v}");
    let (status, _) = read(&hub, "/api/runs/nd-0123456789abcdef?kind=node", BUILDER).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // The requester and the operator see it.
    for token in [OTHER, OPERATOR] {
        let (_, v) = read(&hub, "/api/runs?kind=node", token).await;
        assert_eq!(v["count"], 1, "{v}");
        let item = &v["runs"][0];
        assert_eq!(item["status"], "queued");
        assert_eq!(item["links"]["dispatch_run"]["id"], "run-1-aa");
        assert_eq!(item["evidence_ref"], "node:node-a:nd-0123456789abcdef");
    }
    let (_, v) = read(&hub, "/api/runs?kind=all", OPERATOR).await;
    assert_eq!(v["count"], 5);
    assert_eq!(v["runs"][0]["run_id"], "nd-0123456789abcdef");
}

#[tokio::test]
async fn one_run_reads_by_id_and_unknown_ids_are_404() {
    let hub = TestHub::new(config());
    seed(&hub).await;
    for id in ["run-1-aa", "01SESSION"] {
        let (status, v) = read(&hub, &format!("/api/runs/{id}"), BUILDER).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(v["run"]["run_id"], id);
        assert_sdk_run(&v["run"]);
    }
    // getRun only ever receives a kind its schema accepts: a workflow run or
    // node item is 404 unless the caller names its kind.
    let (status, v) = read(&hub, "/api/runs/wf-1", BUILDER).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{v}");
    let (status, _) = read(&hub, "/api/runs/nd-0123456789abcdef", OTHER).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    for q in ["kind=workflow", "kind=all"] {
        let (status, v) = read(&hub, &format!("/api/runs/wf-1?{q}"), BUILDER).await;
        assert_eq!(status, StatusCode::OK, "{q}: {v}");
        assert_eq!(v["run"]["kind"], "workflow");
    }
    let (status, v) = read(&hub, "/api/runs/nd-0123456789abcdef?kind=node", OTHER).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["run"]["kind"], "node");
    // A kind filter that excludes the run's store is 404 too.
    let (status, _) = read(&hub, "/api/runs/run-1-aa?kind=session", BUILDER).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = read(&hub, "/api/runs/run-1-aa?kind=bogus", BUILDER).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // The platform run object still resolves every kind.
    let (status, v) = read(&hub, "/api/platform/objects/run/wf-1", BUILDER).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["run"]["kind"], "workflow");
    let (status, v) = read(&hub, "/api/runs/run-404", BUILDER).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(v["error"], "unknown run");
    // The public profile has no run_get.
    let (status, _) = read(&hub, "/api/runs", PUBLIC).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn the_platform_manifest_and_objects_follow_the_object_model() {
    let hub = TestHub::new(config());
    let tid = seed(&hub).await;

    let (status, m) = read(&hub, "/api/platform/manifest", BUILDER).await;
    assert_eq!(status, StatusCode::OK, "{m}");
    assert_eq!(m["schema_version"], "1.0");
    assert!(m["product"].is_string());
    let types = m["object_types"].as_array().unwrap();
    for t in types {
        for k in ["kind", "uri", "name", "title", "mime_type", "table", "profile_tool"] {
            assert!(t[k].as_str().is_some_and(|s| !s.is_empty()), "{k}: {t}");
        }
        assert!(t["description"].is_string() && t["collection"].is_boolean() && t["served"].is_boolean());
        assert!(t["id_param"].is_string() || t["id_param"].is_null());
        assert!(t["id_pattern"].is_string() || t["id_pattern"].is_null());
        for k in ["lifecycle", "terminal_states", "event_kinds"] {
            assert!(t[k].is_array(), "{k}: {t}");
        }
    }
    let wp = types.iter().find(|t| t["kind"] == "work_product").unwrap();
    assert_eq!(wp["served"], false);

    let (status, v) = read(&hub, &format!("/api/platform/objects/task/{tid}"), BUILDER).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["uri"], format!("unified-agent://tasks/{tid}"));
    assert_eq!(v["task"]["id"], tid);
    assert_eq!(v["task"]["title"], "seeded");

    let (status, v) = read(&hub, "/api/platform/objects/board", BUILDER).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["uri"], "unified-agent://board");
    assert_eq!(v["tasks"][0]["platform"]["uri"], format!("unified-agent://tasks/{tid}"));

    let (_, v) = read(&hub, "/api/platform/objects/run/run-1-aa", BUILDER).await;
    assert_eq!(v["run"]["run_id"], "run-1-aa");
    let (_, v) = read(&hub, "/api/platform/objects/session/01SESSION", BUILDER).await;
    assert_eq!(v["session"]["agent"], "builder-2");

    // An encoded id with a slash is one path segment and simply not found.
    for (path, want) in [
        ("/api/platform/objects/task/999", StatusCode::NOT_FOUND),
        ("/api/platform/objects/task/a%2Fb", StatusCode::NOT_FOUND),
        ("/api/platform/objects/nope/1", StatusCode::NOT_FOUND),
        ("/api/platform/objects/work_product/1", StatusCode::NOT_FOUND),
        ("/api/platform/objects/task", StatusCode::BAD_REQUEST),
        ("/api/platform/objects/board/1", StatusCode::BAD_REQUEST),
    ] {
        let (status, v) = read(&hub, path, BUILDER).await;
        assert_eq!(status, want, "{path}: {v}");
    }

    // The public profile cannot call platform_object_get at all.
    let (status, _) = read(&hub, &format!("/api/platform/objects/task/{tid}"), PUBLIC).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "public has no platform_object_get");
    // Each kind is gated by its own profile tool: the operator profile reads
    // tasks (task_list) but not delegations (delegate_list).
    let (status, _) = read(&hub, &format!("/api/platform/objects/task/{tid}"), OPERATOR).await;
    assert_eq!(status, StatusCode::OK);
    let (status, v) = read(&hub, "/api/platform/objects/delegation/1", OPERATOR).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["reason_code"], "profile_denied");
}

#[tokio::test]
async fn evidence_appends_attributed_and_deduplicated_per_caller() {
    let hub = TestHub::new(config());
    let body = json!({ "channel": "sdk.conformance", "payload": { "fixture": true }, "dedupe_key": "k-1" });

    let (status, first) = post(&hub, "/api/evidence", Some(BUILDER), body.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    assert_eq!(first["inserted"], true);
    let ulid = first["event_ulid"].as_str().unwrap().to_string();

    let (status, again) = post(&hub, "/api/evidence", Some(BUILDER), body.clone()).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["inserted"], false);
    assert_eq!(again["event_ulid"], ulid.as_str());

    // Another identity's identical key is its own event.
    let (status, other) = post(&hub, "/api/evidence", Some(OTHER), body.clone()).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_ne!(other["event_ulid"], ulid.as_str());

    // The event is attributed to the verified caller and readable as an object.
    let (status, v) = read(&hub, &format!("/api/platform/objects/evidence_event/{ulid}"), BUILDER).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["evidence_event"]["originator"], "builder-1");
    assert_eq!(v["evidence_event"]["channel"], "sdk.conformance");
    assert_eq!(v["evidence_event"]["payload_parsed"]["fixture"], true);
    assert_eq!(v["evidence_event"]["trust"]["level"], "untrusted", "a client payload is labelled");
    assert!(v["evidence_event"]["entry_hash"].is_string());

    for (bad, why) in [
        (json!({ "channel": "agent.task.created", "payload": {} }), "hub channel"),
        (json!({ "channel": "sdk.x", "payload": [] }), "array payload"),
        (json!({ "channel": "sdk.x", "payload": {}, "originator": "someone" }), "unknown field"),
        (json!({ "channel": "sdk.x", "payload": {}, "dedupe_key": "" }), "empty key"),
        (json!({ "channel": "sdk.", "payload": {} }), "bare prefix"),
    ] {
        let (status, v) = post(&hub, "/api/evidence", Some(BUILDER), bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{why}: {v}");
    }
    let (status, _) = post(&hub, "/api/evidence", None, body.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = post(&hub, "/api/evidence", Some(PUBLIC), body).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "public has no evidence_append");

    // The report reads the ledger as JSON only.
    let (status, v) = read(&hub, "/api/evidence?limit=5", BUILDER).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert!(v["chain_integrity"].is_object(), "{v}");
    for bad in ["/api/evidence?format=csv", "/api/evidence?task_id=x", "/api/evidence?cursor=2"] {
        let (status, _) = read(&hub, bad, BUILDER).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }
}

#[tokio::test]
async fn a_gated_evidence_write_parks_until_a_human_approves() {
    let mut cfg = config();
    cfg.approval_tools = vec!["evidence_append".into()];
    let hub = TestHub::new(cfg);
    let body = json!({ "channel": "sdk.gated", "payload": { "n": 1 } });

    let (status, v) = post(&hub, "/api/evidence", Some(BUILDER), body.clone()).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{v}");
    assert_eq!(v["status"], "pending");
    assert_eq!(v["tool"], "evidence_append");
    assert_eq!(v["payload"]["channel"], "sdk.gated");
    let approval = v["approval_id"].as_i64().unwrap();

    let (status, r) = post(
        &hub,
        "/api/action/approval",
        Some(OPERATOR),
        json!({ "id": approval, "decision": "approve", "reason": "ok" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    let (status, v) = post(&hub, "/api/evidence", Some(BUILDER), body).await;
    assert_eq!(status, StatusCode::CREATED, "{v}");
    assert_eq!(v["inserted"], true);
}

#[tokio::test]
async fn cookie_writes_need_csrf_and_unported_routes_say_so() {
    let hub = TestHub::new(config());
    let cookie = hub.sign_in("operator").await;
    let body = json!({ "channel": "sdk.ui", "payload": {} });
    let resp = hub.send(post_json("/api/evidence", &body, &[("cookie", cookie.as_str())])).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN, "no CSRF token");
    let csrf = hub.csrf(&cookie).await;
    let resp = hub
        .send(post_json(
            "/api/evidence",
            &body,
            &[("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())],
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // Cross-site writes are refused before any handler runs.
    let resp = hub
        .send(post_json(
            "/api/evidence",
            &body,
            &[("authorization", &format!("Bearer {BUILDER}")), ("sec-fetch-site", "cross-site")],
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Reads need a credential.
    let resp = hub.send(get("/api/runs", None, None)).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(resp.headers().get(header::WWW_AUTHENTICATE).is_some());

    let (status, v) = post(&hub, "/api/work-products", Some(BUILDER), json!({ "source_path": "/x" })).await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    assert_eq!(v["capability"], "work_products");
    assert!(v["message"].as_str().unwrap().contains("not ported"), "{v}");
    let (status, _) = post(&hub, "/api/work-products/3/release", Some(BUILDER), json!({})).await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    for path in ["/api/platform/other-view", "/api/evidence/export"] {
        let (status, v) = read(&hub, path, BUILDER).await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{path}: {v}");
        assert_eq!(v["error"], "not_implemented");
    }
}

#[tokio::test]
async fn the_evidence_budget_refuses_appends_past_it() {
    let mut cfg = config();
    cfg.evidence_append_max_per_hour = 2;
    let hub = TestHub::new(cfg);
    let body = json!({ "channel": "sdk.burst", "payload": { "n": 1 } });
    for _ in 0..2 {
        let (status, v) = post(&hub, "/api/evidence", Some(BUILDER), body.clone()).await;
        assert_eq!(status, StatusCode::CREATED, "{v}");
    }
    let (status, v) = post(&hub, "/api/evidence", Some(BUILDER), body.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["reason_code"], "rate_limited");
    let (status, _) = post(&hub, "/api/evidence", Some(OTHER), body).await;
    assert_eq!(status, StatusCode::CREATED, "another identity has its own budget");
}

#[tokio::test]
async fn queue_health_serves_counts_validates_query_and_gates_by_profile() {
    let hub = TestHub::new(config());

    // Unauthenticated request is rejected with 401.
    let resp = hub.send(get("/api/queue-health", None, None)).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Profile gating flows through Registry::call: the narrow public profile
    // cannot invoke coordination_manage.
    let (status, v) = read(&hub, "/api/queue-health", PUBLIC).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");

    // Unknown, duplicate, non-integer, and out-of-range query params fail closed.
    for bad in [
        "/api/queue-health?foo=1",
        "/api/queue-health?stale_days=abc",
        "/api/queue-health?stale_days=7&stale_days=14",
        "/api/queue-health?stale_days=0",
        "/api/queue-health?stale_days=-5",
        "/api/queue-health?stale_days=36501",
        "/api/queue-health?stale_days=9223372036854775807",
    ] {
        let (status, v) = read(&hub, bad, BUILDER).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }

    // Empty queue returns neutral zeroed counts.
    let (status, empty) = read(&hub, "/api/queue-health", BUILDER).await;
    assert_eq!(status, StatusCode::OK, "{empty}");
    assert_eq!(empty["stale_days"], 30);
    assert_eq!(empty["open"], 0);
    assert_eq!(empty["active"], 0);
    assert_eq!(empty["parked"], 0);
    assert_eq!(empty["parked_folded"], 0);
    assert_eq!(empty["stale"], 0);
    assert_eq!(empty["stale_actionable"], 0);
    assert_eq!(empty["milestones_review_ready_unjudged"], 0);
    assert_eq!(empty["ready_unowned"], 0);
    assert!(empty["as_of"].as_str().is_some_and(|s| !s.is_empty()), "{empty}");

    // Seed two active tasks (one stale) and one parked task.
    let (s1, t1) = post(&hub, "/api/tasks", Some(BUILDER), json!({ "title": "fresh task" })).await;
    assert_eq!(s1, StatusCode::CREATED, "{t1}");
    let (s2, t2) = post(&hub, "/api/tasks", Some(BUILDER), json!({ "title": "old task" })).await;
    assert_eq!(s2, StatusCode::CREATED, "{t2}");
    let (s3, t3) = post(&hub, "/api/tasks", Some(BUILDER), json!({ "title": "parked task" })).await;
    assert_eq!(s3, StatusCode::CREATED, "{t3}");
    let old_id = t2["id"].as_i64().unwrap();
    let parked_id = t3["id"].as_i64().unwrap();
    hub.state
        .hub
        .db()
        .write(move |tx| {
            tx.execute(
                "UPDATE tasks SET created_at = '2020-01-01T00:00:00+00:00', \
                 updated_at = '2020-01-01T00:00:00+00:00' WHERE id = ?1",
                [old_id],
            )?;
            tx.execute(
                "UPDATE tasks SET parked_at = '2026-11-01T00:00:00+00:00', \
                 parked_by = 'operator', parked_reason = 'test' WHERE id = ?1",
                [parked_id],
            )?;
            Ok(())
        })
        .unwrap();

    let (status, health) = read(&hub, "/api/queue-health", BUILDER).await;
    assert_eq!(status, StatusCode::OK, "{health}");
    assert_eq!(health["stale_days"], 30);
    assert_eq!(health["open"], 2);
    assert_eq!(health["active"], 2);
    assert_eq!(health["by_status"]["open"], 2);
    assert_eq!(health["parked"], 1);
    assert_eq!(health["stale"], 1);
    assert_eq!(health["stale_actionable"], 1);

    let (status, wide) = read(&hub, "/api/queue-health?stale_days=3650", BUILDER).await;
    assert_eq!(status, StatusCode::OK, "{wide}");
    assert_eq!(wide["stale_days"], 3650);
    assert_eq!(wide["stale"], 0);
}

#[tokio::test]
async fn queue_health_is_scoped_to_caller_organization() {
    const ORG_B: &str = "org-b";
    const B_TOKEN: &str = "org-b-queue-health-token-0123456789abcdef";

    let hub = TestHub::new(config());
    let b_hash = ua_tools::families::tokens::digest(B_TOKEN);
    hub.state
        .hub
        .db()
        .write(move |tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                 VALUES (?1, ?1, 'Org B', 'active', '[\"developer\"]', '2026-01-01T00:00:00+00:00')",
                [ORG_B],
            )?;
            tx.execute(
                "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at) \
                 VALUES (?1, 'org-b-builder', ?2, '2026-01-01T00:00:00+00:00')",
                rusqlite::params![ORG_B, b_hash],
            )?;
            Ok(())
        })
        .unwrap();

    for title in ["default-1", "default-2"] {
        let (st, v) = post(&hub, "/api/tasks", Some(BUILDER), json!({ "title": title })).await;
        assert_eq!(st, StatusCode::CREATED, "{v}");
    }
    let (st, v) = post(&hub, "/api/tasks", Some(B_TOKEN), json!({ "title": "org-b-1" })).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");

    let (st_def, def_health) = read(&hub, "/api/queue-health", BUILDER).await;
    assert_eq!(st_def, StatusCode::OK, "{def_health}");
    assert_eq!(def_health["open"], 2, "{def_health}");
    assert_eq!(def_health["active"], 2, "{def_health}");

    let (st_b, b_health) = read(&hub, "/api/queue-health", B_TOKEN).await;
    assert_eq!(st_b, StatusCode::OK, "{b_health}");
    assert_eq!(b_health["open"], 1, "{b_health}");
    assert_eq!(b_health["active"], 1, "{b_health}");
}

#[tokio::test]
async fn api_tasks_batches_tool_calls_telemetry_like_api_board() {
    let hub = TestHub::new(config());
    let (status, _) = post(&hub, "/api/tasks", Some(BUILDER), json!({ "title": "telemetry task" })).await;
    assert_eq!(status, StatusCode::CREATED);

    let count_calls = |hub: &TestHub| -> Vec<(String, i64)> {
        hub.state
            .hub
            .db()
            .read(|c| {
                let mut stmt =
                    c.prepare("SELECT tool, COUNT(*) FROM tool_calls GROUP BY tool ORDER BY tool")?;
                Ok(stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?)
            })
            .unwrap()
    };
    let total_calls = |hub: &TestHub| -> i64 { count_calls(hub).iter().map(|(_, n)| n).sum() };

    // A verified human browser session writes 0 tool_calls rows.
    let cookie = hub.sign_in("operator").await;
    let before_human = total_calls(&hub);
    let resp = hub.send(get("/api/tasks?completed_after=2000-01-01", Some(&cookie), None)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(total_calls(&hub), before_human, "human browser session wrote rows: {:?}", count_calls(&hub));

    // An agent bearer token writes 1 summary row (`api_tasks`), not 4-5 `task_list` rows.
    let before_agent = total_calls(&hub);
    let (status, v) = read(&hub, "/api/tasks?completed_after=2000-01-01", BUILDER).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["total"], 1);
    let after = count_calls(&hub);
    assert_eq!(total_calls(&hub), before_agent + 1, "{after:?}");
    assert!(after.contains(&("api_tasks".to_string(), 1)), "{after:?}");
    assert!(
        !after.iter().any(|(tool, _)| tool == "task_list"),
        "inner task_list pages should not write individual rows: {after:?}"
    );
}

#[tokio::test]
async fn api_board_dep_counts_are_exact_past_2000_edges_and_report_truncation() {
    let hub = TestHub::new(config());

    // Seed >2,000 unrelated dependency edges in graph_edges first.
    hub.state
        .hub
        .db()
        .write(|tx| {
            let now = ua_core::time::now();
            tx.execute(
                "INSERT INTO graph_nodes (id, org_id, kind, external_id, display_label, visibility, \
                 asserted_by, asserted_by_kind, source_kind, source_ref, meta_json, created_at, updated_at) \
                 VALUES ('bn-bulk-root', 'default', 'task', '200000', 'bulk root', 'org', \
                 'system', 'system', 'import', 'test:bulk', '{}', ?1, ?1)",
                [&now],
            )?;
            let mut node_stmt = tx.prepare(
                "INSERT INTO graph_nodes (id, org_id, kind, external_id, display_label, visibility, \
                 asserted_by, asserted_by_kind, source_kind, source_ref, meta_json, created_at, updated_at) \
                 VALUES (?1, 'default', 'task', ?2, 'bulk', 'org', \
                 'system', 'system', 'import', 'test:bulk', '{}', ?3, ?3)",
            )?;
            let mut edge_stmt = tx.prepare(
                "INSERT INTO graph_edges (id, org_id, src_id, dst_id, kind, assertion_scope, state, \
                 weight, asserted_by, asserted_by_kind, asserted_at, source_kind, source_ref, \
                 valid_from, meta_json) \
                 VALUES (?1, 'default', ?2, 'bn-bulk-root', 'depends_on', '', 'active', 1.0, \
                 'system', 'system', ?3, 'import', 'test:bulk', ?3, ?4)",
            )?;
            for i in 1..=2005_i64 {
                let node_id = format!("bn-bulk-{i}");
                let ext_id = (200_000 + i).to_string();
                let edge_id = format!("be-bulk-{i}");
                let meta = format!("{{\"dependency_id\":{i}}}");
                node_stmt.execute(rusqlite::params![node_id, ext_id, now])?;
                edge_stmt.execute(rusqlite::params![edge_id, node_id, now, meta])?;
            }
            Ok(())
        })
        .unwrap();

    let (s1, p1) = post(&hub, "/api/tasks", Some(BUILDER), json!({ "title": "prereq 1" })).await;
    assert_eq!(s1, StatusCode::CREATED, "{p1}");
    let (s2, p2) = post(&hub, "/api/tasks", Some(BUILDER), json!({ "title": "prereq 2" })).await;
    assert_eq!(s2, StatusCode::CREATED, "{p2}");
    let (s3, main) = post(&hub, "/api/tasks", Some(BUILDER), json!({ "title": "main task" })).await;
    assert_eq!(s3, StatusCode::CREATED, "{main}");

    let p1_id = p1["id"].as_i64().unwrap();
    let p2_id = p2["id"].as_i64().unwrap();
    let main_id = main["id"].as_i64().unwrap();

    let local = ua_core::Caller::local("local", ua_core::identity::Transport::Cli);
    for dep in [p1_id, p2_id] {
        hub.state
            .registry
            .call(
                &hub.state.hub,
                &local,
                "dependency_add",
                json!({ "task_id": main_id, "depends_on_task_id": dep }),
            )
            .await
            .unwrap();
    }

    let (status, board) = read(&hub, "/api/board", BUILDER).await;
    assert_eq!(status, StatusCode::OK, "{board}");
    assert!(board.get("truncated").is_none(), "non-truncated board should omit truncated: {board}");
    let open_cards =
        board["columns"].as_array().unwrap().iter().find(|c| c["status"] == "open").unwrap()["cards"]
            .as_array()
            .unwrap();
    let main_card = open_cards.iter().find(|c| c["id"] == main_id).unwrap();
    assert_eq!(main_card["dep_count"], 2, "dep_count should not drop past 2,000 org-wide edges: {main_card}");
    let p1_card = open_cards.iter().find(|c| c["id"] == p1_id).unwrap();
    assert_eq!(p1_card["dep_count"], 0, "prereq has no outgoing dependencies: {p1_card}");

    // Non-default org reads exact dep_count from graph_edges(kind='depends_on').
    const ORG_B: &str = "org-b";
    const B_TOKEN: &str = "org-b-board-token-0123456789abcdef";
    let b_hash = ua_tools::families::tokens::digest(B_TOKEN);
    let b_agent_id = ua_store::principals::mint_agent_id().to_string();
    let b_agent_id_for_db = b_agent_id.clone();
    hub.state
        .hub
        .db()
        .write(move |tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                 VALUES (?1, ?1, 'Org B', 'active', '[\"developer\"]', '2026-01-01T00:00:00+00:00')",
                [ORG_B],
            )?;
            tx.execute(
                "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) \
                 VALUES (?1, 'org-b-builder', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', ?2)",
                rusqlite::params![ORG_B, b_agent_id_for_db],
            )?;
            tx.execute(
                "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at) \
                 VALUES (?1, 'org-b-builder', ?2, '2026-01-01T00:00:00+00:00')",
                rusqlite::params![ORG_B, b_hash],
            )?;
            Ok(())
        })
        .unwrap();
    let (_, b_pre) = post(&hub, "/api/tasks", Some(B_TOKEN), json!({ "title": "org-b prereq" })).await;
    let (_, b_main) = post(&hub, "/api/tasks", Some(B_TOKEN), json!({ "title": "org-b main" })).await;
    let b_pre_id = b_pre["id"].as_i64().unwrap();
    let b_main_id = b_main["id"].as_i64().unwrap();
    let org_b_caller = ua_core::Caller {
        kind: ua_core::ActorKind::Agent,
        org_id: ORG_B.into(),
        principal_kind: Some(ua_core::PrincipalKind::Agent),
        principal_id: Some(b_agent_id),
        ..ua_core::Caller::local("org-b-builder", ua_core::identity::Transport::Cli)
    };
    hub.state
        .registry
        .call(
            &hub.state.hub,
            &org_b_caller,
            "dependency_add",
            json!({ "task_id": b_main_id, "depends_on_task_id": b_pre_id }),
        )
        .await
        .unwrap();
    let (status, b_board) = read(&hub, "/api/board", B_TOKEN).await;
    assert_eq!(status, StatusCode::OK, "{b_board}");
    let b_open =
        b_board["columns"].as_array().unwrap().iter().find(|c| c["status"] == "open").unwrap()["cards"]
            .as_array()
            .unwrap();
    let b_card = b_open.iter().find(|c| c["id"] == b_main_id).unwrap();
    assert_eq!(
        b_card["dep_count"], 1,
        "non-default org dep_count should come from graph_edges(depends_on): {b_card}"
    );

    // Profile without dependency_list gets profile-denied error and 0 dep_counts,
    // without falsely marking task pages as truncated when task_list succeeded.
    let (status, pub_board) = read(&hub, "/api/board", PUBLIC).await;
    assert_eq!(status, StatusCode::OK, "{pub_board}");
    assert!(
        pub_board["error"].as_str().is_some_and(|e| e.contains("dependency_list")),
        "public profile should be denied dependency_list: {pub_board}"
    );
    assert!(
        pub_board.get("truncated").is_none(),
        "non-truncated task_list pages should omit truncated: {pub_board}"
    );

    // When task_list fails/truncates (e.g. denied by policy), board surfaces truncated: true.
    let policy_path = std::env::temp_dir().join(format!(
        "ua-board-policy-{}-{}.yaml",
        std::process::id(),
        ua_core::time::now_ms()
    ));
    std::fs::write(
        &policy_path,
        "rules:\n  - name: deny_task_list\n    type: tool\n    tool: task_list\n    action: deny\n",
    )
    .unwrap();
    let mut denied_cfg = config();
    denied_cfg.policy_file = Some(policy_path.clone());
    let denied_hub = TestHub::new(denied_cfg);
    let (status, trunc_board) = read(&denied_hub, "/api/board", BUILDER).await;
    let _ = std::fs::remove_file(&policy_path);
    assert_eq!(status, StatusCode::OK, "{trunc_board}");
    assert_eq!(
        trunc_board["truncated"], true,
        "truncated status pages should surface truncated: true: {trunc_board}"
    );
    assert!(
        trunc_board["error"].as_str().is_some_and(|e| e.contains("deny_task_list")),
        "denied task_list should report the policy error: {trunc_board}"
    );
}

#[tokio::test]
async fn board_and_task_detail_enforce_registry_admission_for_dependency_list() {
    let policy_path = std::env::temp_dir().join(format!(
        "ua-deps-admit-policy-{}-{}.yaml",
        std::process::id(),
        ua_core::time::now_ms()
    ));
    std::fs::write(
        &policy_path,
        "rules:\n  - name: deny_deps\n    type: tool\n    tool: dependency_list\n    action: deny\n",
    )
    .unwrap();
    let mut cfg = config();
    cfg.policy_file = Some(policy_path.clone());
    let hub = TestHub::new(cfg);

    let (_, p) = post(&hub, "/api/tasks", Some(BUILDER), json!({ "title": "prereq" })).await;
    let (_, m) = post(&hub, "/api/tasks", Some(BUILDER), json!({ "title": "main" })).await;
    let p_id = p["id"].as_i64().unwrap();
    let m_id = m["id"].as_i64().unwrap();
    let local = ua_core::Caller::local("local", ua_core::identity::Transport::Cli);
    hub.state
        .registry
        .call(
            &hub.state.hub,
            &local,
            "dependency_add",
            json!({ "task_id": m_id, "depends_on_task_id": p_id }),
        )
        .await
        .unwrap();

    // BUILDER has developer profile (passes `may("dependency_list")`), but policy denies it.
    let (status, board) = read(&hub, "/api/board", BUILDER).await;
    assert_eq!(status, StatusCode::OK, "{board}");
    assert!(
        board["error"].as_str().is_some_and(|e| e.contains("deny_deps")),
        "policy denial on dependency_list must be enforced on /api/board: {board}"
    );
    let open_cards =
        board["columns"].as_array().unwrap().iter().find(|c| c["status"] == "open").unwrap()["cards"]
            .as_array()
            .unwrap();
    let main_card = open_cards.iter().find(|c| c["id"] == m_id).unwrap();
    assert_eq!(main_card["dep_count"], 0, "denied dependency_list must not leak dep_count: {main_card}");

    // Legacy /ui/tasks/:id redirects to the React Work drawer, and the React
    // drawer's governed `POST /api/tools/dependency_list` enforces the same policy denial.
    let resp = hub.send(get(&format!("/ui/tasks/{m_id}"), None, Some(BUILDER))).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.headers()[axum::http::header::LOCATION], format!("/ui/app/work?task={m_id}"));
    let (dep_status, dep_body) =
        post(&hub, "/api/tools/dependency_list", Some(BUILDER), json!({ "task_id": m_id })).await;
    assert_eq!(dep_status, StatusCode::FORBIDDEN, "{dep_body}");
    assert!(
        dep_body.to_string().contains("deny_deps"),
        "denied dependency_list must refuse React drawer call: {dep_body}"
    );

    // Policy require_approval on dependency_list must also refuse instead of bypassing approval.
    let approval_policy = std::env::temp_dir().join(format!(
        "ua-deps-approve-policy-{}-{}.yaml",
        std::process::id(),
        ua_core::time::now_ms()
    ));
    std::fs::write(
        &approval_policy,
        "rules:\n  - name: gate_deps\n    type: tool\n    tool: dependency_list\n    action: require_approval\n",
    )
    .unwrap();
    let mut cfg2 = config();
    cfg2.policy_file = Some(approval_policy.clone());
    let hub2 = TestHub::new(cfg2);
    let (_, p2) = post(&hub2, "/api/tasks", Some(BUILDER), json!({ "title": "prereq2" })).await;
    let (_, m2) = post(&hub2, "/api/tasks", Some(BUILDER), json!({ "title": "main2" })).await;
    let p2_id = p2["id"].as_i64().unwrap();
    let m2_id = m2["id"].as_i64().unwrap();
    hub2.state
        .registry
        .call(
            &hub2.state.hub,
            &local,
            "dependency_add",
            json!({ "task_id": m2_id, "depends_on_task_id": p2_id }),
        )
        .await
        .unwrap();
    let (status, board2) = read(&hub2, "/api/board", BUILDER).await;
    let _ = std::fs::remove_file(&policy_path);
    let _ = std::fs::remove_file(&approval_policy);
    assert_eq!(status, StatusCode::OK, "{board2}");
    assert!(
        board2["error"].as_str().is_some_and(|e| e.contains("approval")),
        "require_approval on dependency_list must refuse on /api/board: {board2}"
    );
    let open_cards2 =
        board2["columns"].as_array().unwrap().iter().find(|c| c["status"] == "open").unwrap()["cards"]
            .as_array()
            .unwrap();
    let main_card2 = open_cards2.iter().find(|c| c["id"] == m2_id).unwrap();
    assert_eq!(
        main_card2["dep_count"], 0,
        "approval-gated dependency_list must not leak dep_count: {main_card2}"
    );
}

#[tokio::test]
async fn board_and_task_detail_pass_truthful_limit_to_threshold_policy_rules() {
    async fn seed_pair(hub: &TestHub) -> (i64, i64) {
        let (_, p) = post(hub, "/api/tasks", Some(BUILDER), json!({ "title": "prereq" })).await;
        let (_, m) = post(hub, "/api/tasks", Some(BUILDER), json!({ "title": "main" })).await;
        let p_id = p["id"].as_i64().unwrap();
        let m_id = m["id"].as_i64().unwrap();
        let local = ua_core::Caller::local("local", ua_core::identity::Transport::Cli);
        hub.state
            .registry
            .call(
                &hub.state.hub,
                &local,
                "dependency_add",
                json!({ "task_id": m_id, "depends_on_task_id": p_id }),
            )
            .await
            .unwrap();
        (p_id, m_id)
    }

    let make_hub = |tag: &str, yaml: &str| {
        let path = std::env::temp_dir().join(format!(
            "ua-deps-threshold-{tag}-{}-{}.yaml",
            std::process::id(),
            ua_core::time::now_ms()
        ));
        std::fs::write(&path, yaml).unwrap();
        let mut cfg = config();
        cfg.policy_file = Some(path.clone());
        (TestHub::new(cfg), path)
    };

    // 1. Threshold allowing limit <= 2000 must allow both /api/board and /ui/tasks/:id
    // (rather than failing closed as threshold_invalid for missing `limit`).
    let (allow_hub, allow_path) = make_hub(
        "allow",
        "rules:\n  - name: allow_deps_2000\n    type: threshold\n    tool: dependency_list\n    field: limit\n    max: 2000\n",
    );
    let (p1, m1) = seed_pair(&allow_hub).await;
    let (status, board_ok) = read(&allow_hub, "/api/board", BUILDER).await;
    assert_eq!(status, StatusCode::OK, "{board_ok}");
    assert!(board_ok.get("error").is_none(), "threshold max: 2000 should allow /api/board: {board_ok}");
    let open1 =
        board_ok["columns"].as_array().unwrap().iter().find(|c| c["status"] == "open").unwrap()["cards"]
            .as_array()
            .unwrap();
    let card1 = open1.iter().find(|c| c["id"] == m1).unwrap();
    assert_eq!(card1["dep_count"], 1, "allowed threshold must return exact dep_count: {card1}");

    let (dep_ok_status, dep_ok) = post(
        &allow_hub,
        "/api/tools/dependency_list",
        Some(BUILDER),
        json!({ "task_id": m1, "limit": 2000 }),
    )
    .await;
    assert_eq!(dep_ok_status, StatusCode::OK, "{dep_ok}");
    assert!(
        dep_ok["dependencies"].as_array().unwrap().iter().any(|d| d["depends_on_task_id"] == p1),
        "threshold max: 2000 should allow React drawer dependency_list: {dep_ok}"
    );
    let _ = std::fs::remove_file(&allow_path);

    // 2. Tighter threshold (max: 500 < 2000) must refuse both adapters as threshold_breached.
    let (tight_hub, tight_path) = make_hub(
        "tight",
        "rules:\n  - name: cap_deps_500\n    type: threshold\n    tool: dependency_list\n    field: limit\n    max: 500\n",
    );
    let (_p2, m2) = seed_pair(&tight_hub).await;
    let (status, board_tight) = read(&tight_hub, "/api/board", BUILDER).await;
    assert_eq!(status, StatusCode::OK, "{board_tight}");
    assert!(
        board_tight["error"].as_str().is_some_and(|e| e.contains("cap_deps_500")),
        "threshold max: 500 must refuse /api/board dependency read: {board_tight}"
    );
    let open2 =
        board_tight["columns"].as_array().unwrap().iter().find(|c| c["status"] == "open").unwrap()["cards"]
            .as_array()
            .unwrap();
    let card2 = open2.iter().find(|c| c["id"] == m2).unwrap();
    assert_eq!(card2["dep_count"], 0, "breached threshold must not leak dep_count: {card2}");

    let (dep_tight_status, dep_tight) = post(
        &tight_hub,
        "/api/tools/dependency_list",
        Some(BUILDER),
        json!({ "task_id": m2, "limit": 2000 }),
    )
    .await;
    assert_eq!(dep_tight_status, StatusCode::FORBIDDEN, "{dep_tight}");
    assert!(
        dep_tight.to_string().contains("cap_deps_500"),
        "breached threshold must refuse React drawer dependency_list: {dep_tight}"
    );
    let _ = std::fs::remove_file(&tight_path);

    // 3. Threshold on an unprovided field must still fail closed (threshold_invalid).
    let (missing_hub, missing_path) = make_hub(
        "missing",
        "rules:\n  - name: require_custom_metric\n    type: threshold\n    tool: dependency_list\n    field: unknown_metric\n    max: 10\n",
    );
    let (_p3, m3) = seed_pair(&missing_hub).await;
    let (status, board_missing) = read(&missing_hub, "/api/board", BUILDER).await;
    assert_eq!(status, StatusCode::OK, "{board_missing}");
    assert!(
        board_missing["error"].as_str().is_some_and(|e| e.contains("require_custom_metric")),
        "missing threshold field must fail closed on /api/board: {board_missing}"
    );
    let open3 = board_missing["columns"].as_array().unwrap().iter().find(|c| c["status"] == "open").unwrap()
        ["cards"]
        .as_array()
        .unwrap();
    let card3 = open3.iter().find(|c| c["id"] == m3).unwrap();
    assert_eq!(card3["dep_count"], 0, "missing threshold field must not leak dep_count: {card3}");

    let (dep_missing_status, dep_missing) = post(
        &missing_hub,
        "/api/tools/dependency_list",
        Some(BUILDER),
        json!({ "task_id": m3, "limit": 2000 }),
    )
    .await;
    assert_eq!(dep_missing_status, StatusCode::FORBIDDEN, "{dep_missing}");
    assert!(
        dep_missing.to_string().contains("require_custom_metric"),
        "missing threshold field must refuse React drawer dependency_list: {dep_missing}"
    );
    let _ = std::fs::remove_file(&missing_path);
}

#[tokio::test]
async fn approval_gated_control_center_routes_return_pending_envelope() {
    let mut cfg = config();
    cfg.approval_tools = vec![
        "session_list".into(),
        "node_list".into(),
        "run_get".into(),
        "coordination_manage:queue_health".into(),
        "coordination_manage:node_item_cancel".into(),
        "approval_resolve".into(),
    ];
    let hub = TestHub::new(cfg);

    for (path, expected_tool) in [
        ("/api/sessions?status=open", "session_list"),
        ("/api/nodes", "node_list"),
        ("/api/runs/run-1", "run_get"),
        ("/api/queue-health?stale_days=7", "coordination_manage:queue_health"),
    ] {
        let (status, body) = read(&hub, path, BUILDER).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{path}: {body}");
        assert!(body["approval_id"].as_i64().is_some_and(|id| id > 0), "{path}: {body}");
        assert_eq!(body["code"], "approval_required", "{path}: {body}");
        assert_eq!(body["status"], "pending", "{path}: {body}");
        assert_eq!(body["tool"], expected_tool, "{path}: {body}");
        assert!(body["payload"].is_object(), "{path}: {body}");
    }

    let (status, cancel_body) = post(
        &hub,
        "/api/action/node-session",
        Some(BUILDER),
        json!({ "action": "cancel", "item_id": "nd-abc12345" }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{cancel_body}");
    assert!(cancel_body["approval_id"].as_i64().is_some_and(|id| id > 0), "{cancel_body}");
    assert_eq!(cancel_body["code"], "approval_required", "{cancel_body}");
    assert_eq!(cancel_body["status"], "pending", "{cancel_body}");
    assert_eq!(cancel_body["tool"], "coordination_manage:node_item_cancel", "{cancel_body}");

    let (status, resolve_body) = post(
        &hub,
        "/api/action/approval",
        Some(OPERATOR),
        json!({ "id": 1, "decision": "approve", "reason": "check" }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{resolve_body}");
    assert!(resolve_body["approval_id"].as_i64().is_some_and(|id| id > 0), "{resolve_body}");
    assert_eq!(resolve_body["code"], "approval_required", "{resolve_body}");
    assert_eq!(resolve_body["status"], "pending", "{resolve_body}");
    assert_eq!(resolve_body["tool"], "approval_resolve", "{resolve_body}");
    assert!(resolve_body["payload"].is_object(), "{resolve_body}");
}

/// `#3257` S2: `GET /api/platform/provenance-graph` requires authentication
/// (`401`) and enforces the `event_log_query` profile gate across all allowed
/// profiles (`developer`, `lead`, `reviewer`, `coordinator`, `operator`,
/// `research`) and all four denied profiles (`public`, `remote-assistant`,
/// `remote-vault-curator`, `acp-session`).
#[tokio::test]
async fn provenance_graph_enforces_auth_and_profile_matrix() {
    const LEAD_TOK: &str = "lead-pg-token-0001";
    const REV_TOK: &str = "rev-pg-token-0002";
    const COORD_TOK: &str = "coord-pg-token-0003";
    const RES_TOK: &str = "res-pg-token-0004";
    const RA_TOK: &str = "ra-pg-token-0005";
    const RVC_TOK: &str = "rvc-pg-token-0006";

    let mut cfg = config();
    cfg.agent_tokens = Some(SecretString::from(format!(
        "builder-1:{BUILDER},operator:{OPERATOR},viewer-1:{PUBLIC},\
         lead-1:{LEAD_TOK},rev-1:{REV_TOK},coord-1:{COORD_TOK},res-1:{RES_TOK},\
         ra-1:{RA_TOK},rvc-1:{RVC_TOK}"
    )));
    cfg.profiles.insert("lead-1".into(), "lead".into());
    cfg.profiles.insert("rev-1".into(), "reviewer".into());
    cfg.profiles.insert("coord-1".into(), "coordinator".into());
    cfg.profiles.insert("res-1".into(), "research".into());
    cfg.profiles.insert("ra-1".into(), "remote-assistant".into());
    cfg.profiles.insert("rvc-1".into(), "remote-vault-curator".into());
    let hub = TestHub::new(cfg);

    // Seed a task (`source_host` -> `device`) and an approved approval (`reason`)
    // so we pin the documented fields intentionally visible to `research` and
    // `operator` under `event_log_query` (`#3297` item 1).
    let (_, seeded_task) =
        post(&hub, "/api/tasks", Some(BUILDER), json!({ "title": "Exposed parity task" })).await;
    let tid = seeded_task["id"].as_i64().unwrap();
    hub.state
        .hub
        .db()
        .write(move |tx| {
            let now = ua_core::time::now();
            tx.execute("UPDATE tasks SET source_host = 'worker-host' WHERE id = ?1", [tid])?;
            let payload = format!(r#"{{"task_id":{tid}}}"#);
            tx.execute(
                "INSERT INTO approvals (org_id, tool, payload, status, requested_by, resolved_by, \
                 reason, created_at, updated_at, resolved_at) \
                 VALUES ('default', 'task_update', ?1, 'approved', 'builder-1', 'operator', \
                         'reviewed for parity', ?2, ?2, ?2)",
                rusqlite::params![payload, now],
            )?;
            Ok(())
        })
        .unwrap();

    // Unauthenticated -> 401.
    let unauth = hub.send(get("/api/platform/provenance-graph", None, None)).await;
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // All allowed profiles -> 200 with schema_version 1.0, and `research` /
    // `operator` receive the documented evidence-derived fields.
    let task_url = format!("/api/platform/provenance-graph?task_id={tid}");
    for (name, tok) in [
        ("developer", BUILDER),
        ("lead", LEAD_TOK),
        ("reviewer", REV_TOK),
        ("coordinator", COORD_TOK),
        ("operator", OPERATOR),
        ("research", RES_TOK),
    ] {
        let (status, v) = read(&hub, &task_url, tok).await;
        assert_eq!(status, StatusCode::OK, "{name}: {v}");
        assert_eq!(v["schema_version"], "1.0", "{name}: {v}");
        if matches!(name, "research" | "operator") {
            let nodes = v["nodes"].as_array().unwrap();
            assert!(
                nodes.iter().any(|n| n["kind"] == "task" && n["attrs"]["title"] == "Exposed parity task"),
                "{name} missing task title: {v}"
            );
            assert!(
                nodes.iter().any(|n| n["kind"] == "device" && n["id"] == "device:worker-host"),
                "{name} missing device from source_host: {v}"
            );
            assert!(
                nodes
                    .iter()
                    .any(|n| n["kind"] == "approval" && n["attrs"]["reason"] == "reviewed for parity"),
                "{name} missing approval reason: {v}"
            );
        }
    }

    // All denied bearer profiles -> 403.
    for (name, tok) in [("public", PUBLIC), ("remote-assistant", RA_TOK), ("remote-vault-curator", RVC_TOK)] {
        let (status, v) = read(&hub, &task_url, tok).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{name}: {v}");
    }

    // `acp-session` profile cannot call `event_log_query`: without a verified
    // session credential it is refused `session_grant_required`, and its
    // capability allow-list excludes `event_log_query`.
    assert!(!ua_core::Profile::AcpSession.allows_tool("event_log_query"));
    let acp_caller = ua_core::Caller {
        label: "acp-worker".into(),
        kind: ua_core::ActorKind::Agent,
        profile: ua_core::Profile::AcpSession,
        enforce_profile: true,
        session_key: None,
        transport: ua_core::identity::Transport::Http,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    let acp_err = hub
        .state
        .registry
        .run_read(&hub.state.hub, &acp_caller, "event_log_query", json!({}), |_, _| async {
            Ok::<Value, ua_core::UaError>(json!({}))
        })
        .await
        .unwrap_err();
    assert_eq!(acp_err.reason_code(), Some("session_grant_required"), "{acp_err:?}");
}

/// `#3257` S2: parameter validation (`400`), limit clamping, `by_release`
/// dedupe/sort/gap honesty, no reserved `model`/`release` nodes, and `501`
/// preserved on other `/api/platform/*` paths.
#[tokio::test]
async fn provenance_graph_validates_params_clamps_limits_and_reports_release_gap() {
    let hub = TestHub::new(config());
    let (_, t1) = post(&hub, "/api/tasks", Some(BUILDER), json!({ "title": "Release part 1" })).await;
    let (_, t2) = post(&hub, "/api/tasks", Some(BUILDER), json!({ "title": "Release part 2" })).await;
    let id1 = t1["id"].as_i64().unwrap();
    let id2 = t2["id"].as_i64().unwrap();

    let too_many: String = (1..=101).map(|n| n.to_string()).collect::<Vec<_>>().join(",");
    for bad in [
        "/api/platform/provenance-graph?query=",
        "/api/platform/provenance-graph?query=nonsense",
        "/api/platform/provenance-graph?bogus=1",
        "/api/platform/provenance-graph?human=operator",
        "/api/platform/provenance-graph?task_ids=1,2",
        "/api/platform/provenance-graph?query=by_human",
        "/api/platform/provenance-graph?query=by_human&human=",
        "/api/platform/provenance-graph?query=by_human&human=operator&task_id=1",
        "/api/platform/provenance-graph?query=by_human&human=operator&agent=builder-1",
        "/api/platform/provenance-graph?task_id=not-a-number",
        "/api/platform/provenance-graph?task_id=0",
        "/api/platform/provenance-graph?query=by_release",
        "/api/platform/provenance-graph?query=by_release&task_ids=1&limit=10",
        "/api/platform/provenance-graph?query=by_release&task_ids=1&human=operator",
        "/api/platform/provenance-graph?query=by_release&task_ids=1,bad",
        &format!("/api/platform/provenance-graph?query=by_release&task_ids={too_many}"),
    ] {
        let (status, v) = read(&hub, bad, BUILDER).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }

    // `task_scope` includes the applied `limit` (clamped to 500) in `scope`.
    let (status, ts) = read(&hub, "/api/platform/provenance-graph?limit=9999", BUILDER).await;
    assert_eq!(status, StatusCode::OK, "{ts}");
    assert_eq!(ts["scope"]["kind"], "task_scope");
    assert_eq!(ts["scope"]["limit"], 500, "{ts}");

    // `limit` clamps cleanly to 500 on `by_human`.
    let (status, v) =
        read(&hub, "/api/platform/provenance-graph?query=by_human&human=operator&limit=9999", BUILDER).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["scope"]["limit"], 500, "{v}");

    // `by_release` deduplicates and sorts task_ids, reports `omitted_task_count`
    // without naming which ids were omitted, and reports the honest gap.
    let (status, rel) = read(
        &hub,
        &format!("/api/platform/provenance-graph?query=by_release&task_ids={id2},{id1},{id2},999999"),
        BUILDER,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rel}");
    assert_eq!(rel["scope"]["kind"], "by_release");
    assert_eq!(rel["scope"]["task_ids"], json!([id1, id2, 999_999]));
    assert_eq!(rel["scope"]["omitted_task_count"], 1, "{rel}");
    assert_eq!(rel["scope"]["gap"], "no release record in ledger");
    let nodes = rel["nodes"].as_array().unwrap();
    assert!(!nodes.iter().any(|n| matches!(n["kind"].as_str(), Some("model" | "release"))));
    assert!(
        !nodes.iter().any(|n| matches!(n["label"].as_str(), Some("unattributed" | "unknown" | "conflict")))
    );

    // Other `/api/platform/*` paths still answer 501.
    let (status, other) = read(&hub, "/api/platform/other-future-view", BUILDER).await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{other}");
}

/// `#3257` S2: tamper sensitivity, `EventReader` visibility of restricted
/// events, cross-org isolation, and `by_human` approval/classification rules.
#[tokio::test]
async fn provenance_graph_tamper_visibility_cross_org_and_by_human_rules() {
    let mut cfg = config();
    cfg.human_identities = vec!["operator".into()];
    let hub = TestHub::new(cfg);

    let (_, t_def) = post(&hub, "/api/tasks", Some(BUILDER), json!({ "title": "Default work" })).await;
    let tid_def = t_def["id"].as_i64().unwrap();

    // Seed: (a) accepted approval by verified human `operator`,
    //       (b) accepted approval by unverified label-only `legacy-human`,
    //       (c) accepted approval by registered agent `builder-1` (must NOT become human node),
    //       (d) denied approval by `operator` (must be ignored by `by_human`),
    //       (e) malformed JSON and non-positive task_id approval payloads (ignored, never fail),
    //       (f) private message event mentioning tid_def between `other-a` and `other-b` (hidden from builder-1).
    let b_agent_id = ua_store::principals::mint_agent_id().to_string();
    const ORG_B: &str = "org-b";
    const B_TOKEN: &str = "org-b-pg-token-0123456789abcdef";
    let b_hash = ua_tools::families::tokens::digest(B_TOKEN);
    let orgb_agent_id = ua_store::principals::mint_agent_id().to_string();
    hub.state
        .hub
        .db()
        .write(move |tx| {
            let now = ua_core::time::now();
            tx.execute(
                "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) \
                 VALUES ('default', 'builder-1', ?1, ?1, ?2)",
                rusqlite::params![now, b_agent_id],
            )?;
            // Accepted approvals for tid_def + malformed/non-positive rows for `operator`.
            let payload_ok = format!(r#"{{"task_id":{tid_def}}}"#);
            for (who, st, pl) in [
                ("operator", "approved", payload_ok.as_str()),
                ("legacy-human", "consumed", payload_ok.as_str()),
                ("builder-1", "approved", payload_ok.as_str()),
                ("operator", "denied", r#"{"task_id":99999}"#),
                ("operator", "approved", "not-valid-json"),
                ("operator", "approved", r#"{"task_id":-5}"#),
                ("operator", "approved", r#"{"task_id":"not-a-number"}"#),
            ] {
                tx.execute(
                    "INSERT INTO approvals (org_id, tool, payload, status, requested_by, resolved_by, \
                     created_at, updated_at, resolved_at) \
                     VALUES ('default', 'task_update', ?1, ?2, 'builder-1', ?3, ?4, ?4, ?4)",
                    rusqlite::params![pl, st, who, now],
                )?;
            }
            // Non-default org-b with its own agent token.
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                 VALUES (?1, ?1, 'Org B', 'active', '[\"developer\"]', ?2)",
                rusqlite::params![ORG_B, now],
            )?;
            tx.execute(
                "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) \
                 VALUES (?1, 'org-b-builder', ?2, ?2, ?3)",
                rusqlite::params![ORG_B, now, orgb_agent_id],
            )?;
            tx.execute(
                "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at) \
                 VALUES (?1, 'org-b-builder', ?2, ?3)",
                rusqlite::params![ORG_B, b_hash, now],
            )?;
            Ok(())
        })
        .unwrap();

    // Baseline graph for builder-1 before adding a restricted private event.
    let (st, g_before) =
        read(&hub, &format!("/api/platform/provenance-graph?task_id={tid_def}"), BUILDER).await;
    assert_eq!(st, StatusCode::OK, "{g_before}");
    let hash_before = g_before["canonical_hash"].as_str().unwrap().to_string();

    // Verify human node classification: `operator` verified=true, `legacy-human` verified=false,
    // `builder-1` (registered agent) NEVER emitted as a `human` node.
    let nodes = g_before["nodes"].as_array().unwrap();
    let op_node = nodes.iter().find(|n| n["id"] == "human:operator").expect("operator human node");
    assert_eq!(op_node["attrs"]["verified"], true, "{op_node}");
    let legacy_node = nodes.iter().find(|n| n["id"] == "human:legacy-human").expect("legacy-human node");
    assert_eq!(legacy_node["attrs"]["verified"], false, "{legacy_node}");
    assert!(!nodes.iter().any(|n| n["id"] == "human:builder-1"), "agent must not become human: {nodes:?}");

    // Add a restricted private message event mentioning tid_def between two other agents.
    // `EventReader` hides it from `builder-1`, so `canonical_hash` must stay unchanged!
    hub.state
        .hub
        .db()
        .write(move |tx| {
            ledger::append(
                tx,
                EventInput::new(
                    ua_core::DEFAULT_ORG,
                    "agent.message.sent",
                    json!({ "task_id": tid_def, "from_agent": "alice-priv", "to_agent": "bob-priv" }),
                )
                .by("alice-priv"),
            )?;
            Ok(())
        })
        .unwrap();
    let (st, g_after_priv) =
        read(&hub, &format!("/api/platform/provenance-graph?task_id={tid_def}"), BUILDER).await;
    assert_eq!(st, StatusCode::OK, "{g_after_priv}");
    assert_eq!(
        g_after_priv["canonical_hash"].as_str().unwrap(),
        hash_before,
        "restricted event hidden by EventReader must not affect canonical_hash"
    );

    // Tamper with a visible ledger event's entry_hash -> canonical_hash MUST change.
    hub.state
        .hub
        .db()
        .write(|tx| {
            tx.execute_batch(
                "DROP TRIGGER IF EXISTS event_log_no_update; \
                 DROP TRIGGER IF EXISTS event_log_append_only_update;",
            )?;
            let updated = tx.execute(
                "UPDATE event_log SET entry_hash = 'tampered-hash-0001' \
                 WHERE channel = 'agent.task.created' AND org_id = 'default'",
                [],
            )?;
            assert!(updated >= 1, "expected at least one visible task.created event");
            Ok(())
        })
        .unwrap();
    let (st, g_tampered) =
        read(&hub, &format!("/api/platform/provenance-graph?task_id={tid_def}"), BUILDER).await;
    assert_eq!(st, StatusCode::OK, "{g_tampered}");
    assert_ne!(
        g_tampered["canonical_hash"].as_str().unwrap(),
        hash_before,
        "tampering with a visible ledger event hash must change canonical_hash"
    );

    // `by_human` for `operator` succeeds despite malformed/non-positive approval rows
    // and excludes the denied approval and other resolvers' approvals.
    let (st, by_h) =
        read(&hub, "/api/platform/provenance-graph?query=by_human&human=operator", BUILDER).await;
    assert_eq!(st, StatusCode::OK, "{by_h}");
    assert_eq!(by_h["scope"]["kind"], "by_human");
    assert_eq!(by_h["scope"]["truncated"], false);
    let h_nodes = by_h["nodes"].as_array().unwrap();
    assert!(h_nodes.iter().any(|n| n["id"] == format!("task:{tid_def}")), "{h_nodes:?}");
    assert!(!h_nodes.iter().any(|n| n["id"] == "human:legacy-human"), "{h_nodes:?}");
    assert!(!h_nodes.iter().any(|n| n["id"] == "task:99999"), "{h_nodes:?}");

    // Cross-org isolation: org-b creates its own task and sees zero default-org tasks/approvals.
    let (_, t_orgb) = post(&hub, "/api/tasks", Some(B_TOKEN), json!({ "title": "Org B only" })).await;
    let tid_orgb = t_orgb["id"].as_i64().unwrap();
    for path in [
        format!("/api/platform/provenance-graph?task_id={tid_def}"),
        "/api/platform/provenance-graph?query=by_human&human=operator".to_string(),
        format!("/api/platform/provenance-graph?query=by_release&task_ids={tid_def}"),
    ] {
        let (st, x) = read(&hub, &path, B_TOKEN).await;
        assert_eq!(st, StatusCode::OK, "{path}: {x}");
        assert_eq!(x["node_count"], 0, "org-b must never see default data on {path}: {x}");
    }
    let (st, own_b) =
        read(&hub, &format!("/api/platform/provenance-graph?task_id={tid_orgb}"), B_TOKEN).await;
    assert_eq!(st, StatusCode::OK, "{own_b}");
    assert!(own_b["nodes"].as_array().unwrap().iter().any(|n| n["id"] == format!("task:{tid_orgb}")));

    // Cross-org `by_release` counts another org's task id in `omitted_task_count` without naming it.
    let (st, rel_b) = read(
        &hub,
        &format!("/api/platform/provenance-graph?query=by_release&task_ids={tid_orgb},{tid_def}"),
        B_TOKEN,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rel_b}");
    assert_eq!(rel_b["scope"]["omitted_task_count"], 1, "{rel_b}");
    assert!(rel_b["scope"].get("omitted_task_ids").is_none(), "{rel_b}");
}

/// `#3257` S2: `by_human` (including `limit=1`) and `by_release` perform
/// exactly ONE ledger chain verification per request, a label colliding with
/// both a human and an agent fails safe as `AgentOrNode`, and a DB failure in
/// `classify_human_resolver` propagates fail-closed.
#[tokio::test]
async fn provenance_graph_single_pass_verify_collision_and_db_error_fail_closed() {
    let mut cfg = config();
    cfg.human_identities = vec!["operator".into(), "shadow-label".into()];
    let hub = TestHub::new(cfg);

    let mut tids = Vec::new();
    for i in 1..=4 {
        let (_, t) = post(&hub, "/api/tasks", Some(BUILDER), json!({ "title": format!("Batch {i}") })).await;
        tids.push(t["id"].as_i64().unwrap());
    }
    let tids_seed = tids.clone();
    let shadow_agent_id = ua_store::principals::mint_agent_id().to_string();
    hub.state
        .hub
        .db()
        .write(move |tx| {
            let now = ua_core::time::now();
            // Register `shadow-label` as an agent even though it is also in `human_identities`.
            tx.execute(
                "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) \
                 VALUES ('default', 'shadow-label', ?1, ?1, ?2)",
                rusqlite::params![now, shadow_agent_id],
            )?;
            for &tid in &tids_seed {
                let pl = format!(r#"{{"task_id":{tid}}}"#);
                tx.execute(
                    "INSERT INTO approvals (org_id, tool, payload, status, requested_by, resolved_by, \
                     created_at, updated_at, resolved_at) \
                     VALUES ('default', 'task_update', ?1, 'approved', 'builder-1', 'operator', ?2, ?2, ?2)",
                    rusqlite::params![pl, now],
                )?;
            }
            let pl0 = format!(r#"{{"task_id":{}}}"#, tids_seed[0]);
            tx.execute(
                "INSERT INTO approvals (org_id, tool, payload, status, requested_by, resolved_by, \
                 created_at, updated_at, resolved_at) \
                 VALUES ('default', 'task_update', ?1, 'approved', 'builder-1', 'shadow-label', ?2, ?2, ?2)",
                rusqlite::params![pl0, now],
            )?;
            Ok(())
        })
        .unwrap();

    let caller = ua_core::Caller::local("builder-1", ua_core::identity::Transport::Http);

    // 1. `by_human` with 4 matching tasks and `limit=1` verifies chain ONCE and returns 1 task.
    let (g_h1, v_h1) = ua_tools::families::provenance_graph::query_provenance_graph_with_verify_count(
        &hub.state.hub,
        &caller,
        ua_tools::families::provenance_graph::ProvenanceQuery::ByHuman {
            human: "operator".into(),
            since: None,
            until: None,
            limit: Some(1),
        },
    )
    .await
    .unwrap();
    assert_eq!(v_h1, 1, "by_human(limit=1) must verify ledger chain exactly once");
    assert_eq!(g_h1["scope"]["truncated"], true, "{g_h1}");
    assert_eq!(g_h1["node_counts_by_kind"]["task"], 1, "{g_h1}");

    // 2. `by_human` with 4 matching tasks and default limit verifies chain ONCE and returns all 4.
    let (g_hall, v_hall) = ua_tools::families::provenance_graph::query_provenance_graph_with_verify_count(
        &hub.state.hub,
        &caller,
        ua_tools::families::provenance_graph::ProvenanceQuery::ByHuman {
            human: "operator".into(),
            since: None,
            until: None,
            limit: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(v_hall, 1, "by_human(all) must verify ledger chain exactly once");
    assert_eq!(g_hall["node_counts_by_kind"]["task"], 4, "{g_hall}");

    // 3. `by_release` with 4 valid tasks + 1 unknown task verifies chain ONCE and reports omitted_task_count=1.
    let mut rel_ids = tids.clone();
    rel_ids.push(888_888);
    let (g_rel, v_rel) = ua_tools::families::provenance_graph::query_provenance_graph_with_verify_count(
        &hub.state.hub,
        &caller,
        ua_tools::families::provenance_graph::ProvenanceQuery::ByRelease { task_ids: rel_ids },
    )
    .await
    .unwrap();
    assert_eq!(v_rel, 1, "by_release must verify ledger chain exactly once");
    assert_eq!(g_rel["node_counts_by_kind"]["task"], 4, "{g_rel}");
    assert_eq!(g_rel["scope"]["omitted_task_count"], 1, "{g_rel}");

    // 4. Collision precedence: `shadow-label` is both in `human_identities` and in `agents` ->
    //    fails safe as `AgentOrNode` (never emitted as a `human` node).
    let (st, g_col) =
        read(&hub, &format!("/api/platform/provenance-graph?task_id={}", tids[0]), BUILDER).await;
    assert_eq!(st, StatusCode::OK, "{g_col}");
    let col_nodes = g_col["nodes"].as_array().unwrap();
    assert!(
        !col_nodes.iter().any(|n| n["id"] == "human:shadow-label"),
        "label colliding with registered agent must never be emitted as human: {col_nodes:?}"
    );

    // 5. DB failure during `classify_human_resolver` fails closed instead of downgrading to UnverifiedLabel.
    hub.state
        .hub
        .db()
        .write(|tx| {
            tx.execute_batch("DROP TABLE agents; CREATE TABLE agents (org_id TEXT);")?;
            Ok(())
        })
        .unwrap();
    let err = ua_tools::families::provenance_graph::query_provenance_graph(
        &hub.state.hub,
        &caller,
        ua_tools::families::provenance_graph::ProvenanceQuery::TaskScope {
            task_id: Some(tids[0]),
            project_id: None,
            since: None,
            until: None,
            agent: None,
            pr: None,
            limit: None,
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("no such column") || err.to_string().contains("label"), "{err}");
}

/// `#3257` follow-ups: `by_human` applies `since`/`until` to approval
/// `COALESCE(resolved_at, updated_at, created_at)` (not task timestamps),
/// rejects invalid dates with `400`, and accepts numeric string `task_id`
/// payloads to match `evidence_report`.
#[tokio::test]
async fn provenance_graph_by_human_window_and_string_task_id() {
    let mut cfg = config();
    cfg.human_identities = vec!["operator".into()];
    let hub = TestHub::new(cfg);

    let (_, t_nov) = post(&hub, "/api/tasks", Some(BUILDER), json!({ "title": "Approved in Nov" })).await;
    let (_, t_oct) = post(&hub, "/api/tasks", Some(BUILDER), json!({ "title": "Approved in Oct" })).await;
    let (_, t_str) = post(&hub, "/api/tasks", Some(BUILDER), json!({ "title": "String task id" })).await;
    let tid_nov = t_nov["id"].as_i64().unwrap();
    let tid_oct = t_oct["id"].as_i64().unwrap();
    let tid_str = t_str["id"].as_i64().unwrap();

    hub.state
        .hub
        .db()
        .write(move |tx| {
            // Task `tid_nov` has old task timestamps (October), but its approval resolved in November.
            tx.execute(
                "UPDATE tasks SET created_at = '2026-10-01T00:00:00+00:00', \
                 updated_at = '2026-10-01T00:00:00+00:00' WHERE id = ?1",
                rusqlite::params![tid_nov],
            )?;
            // Task `tid_oct` was updated in November, but its approval resolved in October.
            tx.execute(
                "UPDATE tasks SET created_at = '2026-10-01T00:00:00+00:00', \
                 updated_at = '2026-11-15T12:00:00+00:00' WHERE id = ?1",
                rusqlite::params![tid_oct],
            )?;
            let pl_nov = format!(r#"{{"task_id":{tid_nov}}}"#);
            let pl_oct = format!(r#"{{"task_id":{tid_oct}}}"#);
            // String `task_id` payload must be matched identically by `by_human` and `evidence_report`.
            let pl_str = format!(r#"{{"task_id":"{tid_str}"}}"#);
            for (pl, created, updated, resolved) in [
                (
                    pl_nov.as_str(),
                    "2026-10-01T00:00:00+00:00",
                    "2026-11-15T12:00:00+00:00",
                    Some("2026-11-15T12:00:00+00:00"),
                ),
                (
                    pl_oct.as_str(),
                    "2026-10-01T00:00:00+00:00",
                    "2026-10-15T12:00:00+00:00",
                    Some("2026-10-15T12:00:00+00:00"),
                ),
                (
                    pl_str.as_str(),
                    "2026-11-20T00:00:00+00:00",
                    "2026-11-20T00:00:00+00:00",
                    None, // falls back to `updated_at`
                ),
                (
                    r#"{"task_id":"42abc"}"#,
                    "2026-11-21T00:00:00+00:00",
                    "2026-11-21T00:00:00+00:00",
                    Some("2026-11-21T00:00:00+00:00"),
                ),
            ] {
                tx.execute(
                    "INSERT INTO approvals (org_id, tool, payload, status, requested_by, resolved_by, \
                     created_at, updated_at, resolved_at) \
                     VALUES ('default', 'task_update', ?1, 'approved', 'builder-1', 'operator', ?2, ?3, ?4)",
                    rusqlite::params![pl, created, updated, resolved],
                )?;
            }
            Ok(())
        })
        .unwrap();

    // Invalid `since` fails closed with 400.
    let (st, bad) =
        read(&hub, "/api/platform/provenance-graph?query=by_human&human=operator&since=not-a-date", BUILDER)
            .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}");

    // November window includes `tid_nov` (old task, Nov `resolved_at`) and `tid_str`
    // (string `task_id`, NULL `resolved_at` falling back to Nov `updated_at`),
    // and excludes `tid_oct` (Nov task `updated_at`, Oct `resolved_at`).
    let (st, nov) = read(
        &hub,
        "/api/platform/provenance-graph?query=by_human&human=operator&since=2026-11-01&until=2026-11-30",
        BUILDER,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{nov}");
    let node_ids: Vec<&str> =
        nov["nodes"].as_array().unwrap().iter().filter_map(|n| n["id"].as_str()).collect();
    assert!(node_ids.contains(&format!("task:{tid_nov}").as_str()), "{node_ids:?}");
    assert!(node_ids.contains(&format!("task:{tid_str}").as_str()), "{node_ids:?}");
    assert!(!node_ids.contains(&format!("task:{tid_oct}").as_str()), "{node_ids:?}");
    assert!(node_ids.contains(&"human:operator"), "{node_ids:?}");
}
