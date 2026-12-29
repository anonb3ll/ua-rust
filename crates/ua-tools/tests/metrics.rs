//! Integration tests for `#3123` Slice 1: declarative metric definitions,
//! deterministic SQLite compilation, `metric_list`, and `metric_query`.

use std::collections::BTreeSet;

use rusqlite::params;
use serde_json::{Value, json};
use ua_core::identity::Transport;
use ua_core::time::Clock;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile};
use ua_tools::{Hub, Registry, builtin_registry};

const NOW: &str = "2026-12-22T18:00:00+00:00";

fn make_hub(enforce_auth: bool) -> (Hub, Registry, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(dir.path().to_path_buf());
    cfg.clock = Clock::fixed(NOW).unwrap();
    cfg.enforce_auth = enforce_auth;
    cfg.human_identities = vec!["operator".into()];
    let hub = Hub::in_memory(cfg).unwrap();
    (hub, builtin_registry(), dir)
}

fn caller(label: &str, kind: ActorKind, profile: Profile, org_id: &str) -> Caller {
    Caller {
        label: label.into(),
        kind,
        profile,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Mcp,
        org_id: org_id.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn operator(org_id: &str) -> Caller {
    caller("operator", ActorKind::Human, Profile::Operator, org_id)
}

fn agent(label: &str, profile: Profile, org_id: &str) -> Caller {
    caller(label, ActorKind::Agent, profile, org_id)
}

async fn seed_org(hub: &Hub, org_id: &str) {
    let id = org_id.to_string();
    hub.db()
        .write_async(move |tx| {
            tx.execute(
                "INSERT OR IGNORE INTO orgs (id, slug, display_name, created_at) \
                 VALUES (?1, ?1, ?1, ?2)",
                params![id, NOW],
            )?;
            Ok(())
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn metric_list_summary_and_ossie_yaml_round_trip() {
    let (hub, reg, _dir) = make_hub(true);
    let op = operator(DEFAULT_ORG);

    let summary = reg.call(&hub, &op, "metric_list", json!({})).await.unwrap();
    assert_eq!(summary["semantic_model"], json!("ua_hub_operations"));
    let version = summary["semantic_model_version"].as_str().unwrap().to_string();
    assert!(version.starts_with("sha256:") && version.len() == 71, "{version}");

    let names: BTreeSet<String> = summary["metrics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap().to_string())
        .collect();
    let expected: BTreeSet<String> = [
        "approval_queue_pending",
        "cost_spend_microusd",
        "delegation_completion_rate",
        "done_task_cycle_days",
        "tasks_by_status",
        "tool_call_count",
        "tool_call_error_rate",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    assert_eq!(names, expected, "Slice 3 ships the 6 operational metrics + cost_spend_microusd");
    assert_eq!(summary["cost_semantic_model"], json!("ua_hub_cost"));
    let cost_version = summary["cost_semantic_model_version"].as_str().unwrap().to_string();
    assert!(cost_version.starts_with("sha256:") && cost_version.len() == 71, "{cost_version}");
    assert_ne!(version, cost_version, "ua_hub_cost has its own version hash");

    // Dataset filter works for operational and cost datasets; unknown dataset is refused.
    let tc = reg.call(&hub, &op, "metric_list", json!({ "dataset": "tool_calls" })).await.unwrap();
    let tc_names: Vec<&str> =
        tc["metrics"].as_array().unwrap().iter().map(|m| m["name"].as_str().unwrap()).collect();
    assert_eq!(tc_names, vec!["tool_call_count", "tool_call_error_rate"]);
    assert_eq!(tc["metrics"][0]["point_in_time"], json!("append_only"));

    let ce = reg.call(&hub, &op, "metric_list", json!({ "dataset": "cost_events" })).await.unwrap();
    let ce_names: Vec<&str> =
        ce["metrics"].as_array().unwrap().iter().map(|m| m["name"].as_str().unwrap()).collect();
    assert_eq!(ce_names, vec!["cost_spend_microusd"]);
    assert_eq!(ce["metrics"][0]["point_in_time"], json!("created_at_snapshot"));
    assert_eq!(ce["metrics"][0]["semantic_model"], json!("ua_hub_cost"));

    let bad_ds = reg.call(&hub, &op, "metric_list", json!({ "dataset": "nonexistent" })).await.unwrap_err();
    assert_eq!(bad_ds.code(), "invalid_argument");

    // Ossie JSON and Ossie YAML round-trip losslessly.
    let oj = reg.call(&hub, &op, "metric_list", json!({ "format": "ossie_json" })).await.unwrap();
    let oy = reg.call(&hub, &op, "metric_list", json!({ "format": "ossie_yaml" })).await.unwrap();
    assert_eq!(oj["semantic_model_version"], json!(version));
    assert_eq!(oy["semantic_model_version"], json!(version));
    let yaml_text = oy["yaml"].as_str().unwrap();
    let parsed: Value = serde_saphyr::from_str(yaml_text).unwrap();
    assert_eq!(parsed, oj["document"], "ossie_yaml must round-trip identically to ossie_json");
    assert_eq!(parsed["version"], json!("0.1.1"));
    assert_eq!(parsed["adapter"], json!("ossie/0.1.1"));
}

#[tokio::test]
async fn deterministic_compilation_explain_and_okf_guards() {
    let (hub, reg, _dir) = make_hub(true);
    let op = operator(DEFAULT_ORG);

    let list = reg.call(&hub, &op, "metric_list", json!({})).await.unwrap();
    let version = list["semantic_model_version"].as_str().unwrap().to_string();

    let args = json!({
        "metric": "tasks_by_status",
        "semantic_model_version": version,
        "dimensions": ["status"],
        "as_of": "2026-12-22T12:00:00Z",
        "explain": true
    });
    let e1 = reg.call(&hub, &op, "metric_query", args.clone()).await.unwrap();
    let e2 = reg.call(&hub, &op, "metric_query", args).await.unwrap();
    assert_eq!(e1, e2, "identical explain inputs yield byte-identical output");
    assert_eq!(e1["as_of"], json!("2026-12-22T12:00:00+00:00"));
    assert!(e1.get("rows").is_none(), "explain must not return rows");
    assert!(e1["bound_param_count"].as_u64().unwrap() >= 3);
    assert!(e1["compiled_sql"].as_str().unwrap().contains("ORDER BY status ASC"));

    // OKF stage-1 guard: version mismatch refused.
    let mismatch = reg
        .call(
            &hub,
            &op,
            "metric_query",
            json!({
                "metric": "tasks_by_status",
                "semantic_model_version": "sha256:0000000000000000000000000000000000000000000000000000000000000000"
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(mismatch.reason_code(), Some("metric_version_mismatch"));

    // OKF stage-2 guard: unlisted dimension in dimensions or filters refused.
    let bad_dim = reg
        .call(&hub, &op, "metric_query", json!({ "metric": "tasks_by_status", "dimensions": ["notes"] }))
        .await
        .unwrap_err();
    assert_eq!(bad_dim.reason_code(), Some("dimension_not_allowed"));

    let bad_filter_dim = reg
        .call(
            &hub,
            &op,
            "metric_query",
            json!({
                "metric": "tasks_by_status",
                "filters": [{ "dimension": "notes", "op": "eq", "operand": "secret" }]
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_filter_dim.reason_code(), Some("dimension_not_allowed"));

    // Unknown metric, naive timestamp, and unknown filter key ("value") are refused.
    let unknown =
        reg.call(&hub, &op, "metric_query", json!({ "metric": "no_such_metric" })).await.unwrap_err();
    assert_eq!(unknown.code(), "not_found");

    let naive_ts = reg
        .call(
            &hub,
            &op,
            "metric_query",
            json!({ "metric": "tasks_by_status", "as_of": "2026-12-22 12:00:00" }),
        )
        .await
        .unwrap_err();
    assert_eq!(naive_ts.code(), "invalid_argument");

    let bad_key = reg
        .call(
            &hub,
            &op,
            "metric_query",
            json!({
                "metric": "tasks_by_status",
                "filters": [{ "dimension": "status", "op": "eq", "value": "open" }]
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_key.code(), "invalid_argument");
}

#[tokio::test]
async fn six_metrics_exact_numbers_as_of_and_page_exclusion() {
    let (hub, reg, _dir) = make_hub(true);
    let op = operator(DEFAULT_ORG);

    hub.db()
        .write_async(|tx| {
            // Tasks: 2 done (2 days and negative-skew clamped to 0 days), 1 open, 1 future (after as_of).
            tx.execute(
                "INSERT INTO tasks (org_id, title, status, priority, project, created_at, updated_at, completed_at) \
                 VALUES ('default', 't1', 'done', 'high', 'alpha', '2026-12-10T00:00:00+00:00', '2026-12-12T00:00:00+00:00', '2026-12-12T00:00:00+00:00')",
                [],
            )?;
            tx.execute(
                "INSERT INTO tasks (org_id, title, status, priority, project, created_at, updated_at, completed_at) \
                 VALUES ('default', 't2', 'done', 'med', 'alpha', '2026-12-15T12:00:00+00:00', '2026-12-15T10:00:00+00:00', '2026-12-15T10:00:00+00:00')",
                [],
            )?;
            tx.execute(
                "INSERT INTO tasks (org_id, title, status, priority, project, created_at, updated_at) \
                 VALUES ('default', 't3', 'open', 'low', 'beta', '2026-12-18T00:00:00+00:00', '2026-12-18T00:00:00+00:00')",
                [],
            )?;
            tx.execute(
                "INSERT INTO tasks (org_id, title, status, priority, project, created_at, updated_at) \
                 VALUES ('default', 't4-future', 'open', 'high', 'beta', '2026-12-23T00:00:00+00:00', '2026-12-23T00:00:00+00:00')",
                [],
            )?;

            // Tool calls: 3 ok + 1 error (page = 0), 1 page = 1 error (MUST be excluded), 1 before `since`, 1 after `as_of`.
            let calls = [
                ("task_list", "agent-a", "developer", "mcp", "2026-12-10T00:00:00+00:00", "ok", 0),
                ("task_list", "agent-a", "developer", "mcp", "2026-12-20T10:00:00+00:00", "ok", 0),
                ("task_add", "agent-a", "developer", "mcp", "2026-12-20T11:00:00+00:00", "error", 0),
                ("task_list", "agent-b", "developer", "mcp", "2026-12-20T12:00:00+00:00", "ok", 0),
                ("task_list", "agent-b", "developer", "mcp", "2026-12-20T13:00:00+00:00", "error", 1),
                ("task_list", "agent-a", "developer", "mcp", "2026-12-25T00:00:00+00:00", "error", 0),
            ];
            for (tool, c, prof, tr, ts, outcome, page) in calls {
                tx.execute(
                    "INSERT INTO tool_calls (org_id, tool, caller, profile, transport, started_at, duration_ms, outcome, page) \
                     VALUES ('default', ?1, ?2, ?3, ?4, ?5, 10, ?6, ?7)",
                    params![tool, c, prof, tr, ts, outcome, page],
                )?;
            }

            // Delegations: 2 completed, 1 failed, 1 cancelled, 1 in_flight (non-terminal), 1 future.
            let delgs = [
                ("agent-a", "agent-b", "completed", "2026-12-20T00:00:00+00:00"),
                ("agent-a", "agent-b", "completed", "2026-12-20T01:00:00+00:00"),
                ("agent-a", "agent-b", "failed", "2026-12-20T02:00:00+00:00"),
                ("agent-a", "agent-b", "cancelled", "2026-12-20T03:00:00+00:00"),
                ("agent-a", "agent-b", "in_flight", "2026-12-20T04:00:00+00:00"),
                ("agent-a", "agent-b", "completed", "2026-12-25T00:00:00+00:00"),
            ];
            for (from, to, st, ts) in delgs {
                tx.execute(
                    "INSERT INTO delegations (org_id, task_id, from_agent, to_agent, task_spec, status, created_at, updated_at) \
                     VALUES ('default', 1, ?1, ?2, 'spec', ?3, ?4, ?4)",
                    params![from, to, st, ts],
                )?;
            }

            // Approvals: 2 pending <= as_of, 1 approved, 1 pending > as_of.
            let apps = [
                ("task_delete", "agent-a", "pending", "2026-12-20T00:00:00+00:00"),
                ("task_delete", "agent-b", "pending", "2026-12-20T05:00:00+00:00"),
                ("task_delete", "agent-a", "approved", "2026-12-20T06:00:00+00:00"),
                ("task_delete", "agent-a", "pending", "2026-12-25T00:00:00+00:00"),
            ];
            for (tool, req_by, st, ts) in apps {
                tx.execute(
                    "INSERT INTO approvals (org_id, tool, payload, requested_by, status, created_at, updated_at) \
                     VALUES ('default', ?1, '{}', ?2, ?3, ?4, ?4)",
                    params![tool, req_by, st, ts],
                )?;
            }
            Ok(())
        })
        .await
        .unwrap();

    // 1. tasks_by_status
    let tbs = reg
        .call(&hub, &op, "metric_query", json!({ "metric": "tasks_by_status", "dimensions": ["status"] }))
        .await
        .unwrap();
    assert_eq!(
        tbs["rows"],
        json!([
            { "dimensions": { "status": "done" }, "value": 2 },
            { "dimensions": { "status": "open" }, "value": 1 }
        ])
    );

    // 2. done_task_cycle_days: mean of (2.0, 0.0) = 1.0
    let cycle =
        reg.call(&hub, &op, "metric_query", json!({ "metric": "done_task_cycle_days" })).await.unwrap();
    assert_eq!(cycle["rows"].as_array().unwrap().len(), 1);
    assert!((cycle["rows"][0]["value"].as_f64().unwrap() - 1.0).abs() < 1e-9, "{cycle}");

    // 3. tool_call_count with non-Z offset since (2026-12-20T11:00:00+02:00 == 09:00:00+00:00) excludes page=1, 12-10, and 12-25
    let tcc = reg
        .call(
            &hub,
            &op,
            "metric_query",
            json!({
                "metric": "tool_call_count",
                "since": "2026-12-20T11:00:00+02:00",
                "as_of": "2026-12-22T18:00:00Z"
            }),
        )
        .await
        .unwrap();
    assert_eq!(tcc["rows"], json!([{ "dimensions": {}, "value": 3 }]));
    assert_eq!(tcc["scope_mode"], json!("all"));

    // 4. tool_call_error_rate: 1 error / 3 calls (page=1 excluded)
    let err_rate = reg
        .call(
            &hub,
            &op,
            "metric_query",
            json!({
                "metric": "tool_call_error_rate",
                "since": "2026-12-20T00:00:00Z"
            }),
        )
        .await
        .unwrap();
    assert_eq!(err_rate["rows"][0]["numerator"], json!(1));
    assert_eq!(err_rate["rows"][0]["denominator"], json!(3));
    assert!((err_rate["rows"][0]["value"].as_f64().unwrap() - (1.0 / 3.0)).abs() < 1e-9);

    // Zero-denominator ratio returns value = null (never divide-by-zero).
    let empty_rate = reg
        .call(
            &hub,
            &op,
            "metric_query",
            json!({
                "metric": "tool_call_error_rate",
                "as_of": "2026-12-01T00:00:00Z"
            }),
        )
        .await
        .unwrap();
    assert_eq!(
        empty_rate["rows"],
        json!([{ "dimensions": {}, "numerator": 0, "denominator": 0, "value": null }])
    );

    // 5. delegation_completion_rate: 2 completed / 4 terminal = 0.5 (in_flight & future excluded)
    let delg =
        reg.call(&hub, &op, "metric_query", json!({ "metric": "delegation_completion_rate" })).await.unwrap();
    assert_eq!(delg["rows"][0]["numerator"], json!(2));
    assert_eq!(delg["rows"][0]["denominator"], json!(4));
    assert!((delg["rows"][0]["value"].as_f64().unwrap() - 0.5).abs() < 1e-9);

    // 6. approval_queue_pending: 2 pending <= as_of
    let app =
        reg.call(&hub, &op, "metric_query", json!({ "metric": "approval_queue_pending" })).await.unwrap();
    assert_eq!(app["rows"], json!([{ "dimensions": {}, "value": 2 }]));
}

#[tokio::test]
async fn two_org_and_restricted_reader_isolation_including_ratios() {
    let (hub, reg, _dir) = make_hub(true);
    seed_org(&hub, "org-b").await;

    hub.db()
        .write_async(|tx| {
            // Tasks in default (1) vs org-b (2).
            tx.execute(
                "INSERT INTO tasks (org_id, title, status, created_at, updated_at) \
                 VALUES ('default', 'def-1', 'open', '2026-12-20T00:00:00+00:00', '2026-12-20T00:00:00+00:00')",
                [],
            )?;
            for t in ["orgb-1", "orgb-2"] {
                tx.execute(
                    "INSERT INTO tasks (org_id, title, status, created_at, updated_at) \
                     VALUES ('org-b', ?1, 'open', '2026-12-20T00:00:00+00:00', '2026-12-20T00:00:00+00:00')",
                    params![t],
                )?;
            }

            // Tool calls:
            // - default / agent-a: 2 ok, 0 errors
            // - default / agent-b: 0 ok, 3 errors (hidden from restricted agent-a!)
            // - org-b / agent-a: 0 ok, 4 errors (hidden from default!)
            let calls = [
                ("default", "agent-a", "ok"),
                ("default", "agent-a", "ok"),
                ("default", "agent-b", "error"),
                ("default", "agent-b", "error"),
                ("default", "agent-b", "error"),
                ("org-b", "agent-a", "error"),
                ("org-b", "agent-a", "error"),
                ("org-b", "agent-a", "error"),
                ("org-b", "agent-a", "error"),
            ];
            for (org, c, outcome) in calls {
                tx.execute(
                    "INSERT INTO tool_calls (org_id, tool, caller, profile, transport, started_at, duration_ms, outcome, page) \
                     VALUES (?1, 'task_list', ?2, 'developer', 'mcp', '2026-12-20T12:00:00+00:00', 5, ?3, 0)",
                    params![org, c, outcome],
                )?;
            }
            Ok(())
        })
        .await
        .unwrap();

    // Cross-org isolation on tasks_by_status.
    let def_tasks = reg
        .call(&hub, &operator(DEFAULT_ORG), "metric_query", json!({ "metric": "tasks_by_status" }))
        .await
        .unwrap();
    assert_eq!(def_tasks["rows"], json!([{ "dimensions": {}, "value": 1 }]));

    let orgb_dev = agent("agent-a", Profile::Developer, "org-b");
    let orgb_tasks =
        reg.call(&hub, &orgb_dev, "metric_query", json!({ "metric": "tasks_by_status" })).await.unwrap();
    assert_eq!(orgb_tasks["rows"], json!([{ "dimensions": {}, "value": 2 }]));

    // Restricted reader agent-a in default sees ONLY its own 2 ok calls (0/2 = 0.0) on BOTH sides of the ratio!
    let def_agent_a = agent("agent-a", Profile::Developer, DEFAULT_ORG);
    let restricted_rate = reg
        .call(&hub, &def_agent_a, "metric_query", json!({ "metric": "tool_call_error_rate" }))
        .await
        .unwrap();
    assert_eq!(restricted_rate["scope_mode"], json!("own_calls"));
    assert_eq!(restricted_rate["rows"][0]["numerator"], json!(0));
    assert_eq!(restricted_rate["rows"][0]["denominator"], json!(2));
    assert!((restricted_rate["rows"][0]["value"].as_f64().unwrap() - 0.0).abs() < 1e-9);

    // Operator in default sees all 5 default calls (3/5 = 0.6), still zero leakage from org-b's 4 errors!
    let op_rate = reg
        .call(&hub, &operator(DEFAULT_ORG), "metric_query", json!({ "metric": "tool_call_error_rate" }))
        .await
        .unwrap();
    assert_eq!(op_rate["scope_mode"], json!("all"));
    assert_eq!(op_rate["rows"][0]["numerator"], json!(3));
    assert_eq!(op_rate["rows"][0]["denominator"], json!(5));
    assert!((op_rate["rows"][0]["value"].as_f64().unwrap() - 0.6).abs() < 1e-9);

    // agent-a in org-b sees ONLY org-b's 4 errors (4/4 = 1.0), zero leakage from default's agent-a!
    let orgb_rate =
        reg.call(&hub, &orgb_dev, "metric_query", json!({ "metric": "tool_call_error_rate" })).await.unwrap();
    assert_eq!(orgb_rate["scope_mode"], json!("own_calls"));
    assert_eq!(orgb_rate["rows"][0]["numerator"], json!(4));
    assert_eq!(orgb_rate["rows"][0]["denominator"], json!(4));
    assert!((orgb_rate["rows"][0]["value"].as_f64().unwrap() - 1.0).abs() < 1e-9);
}

#[tokio::test]
async fn deterministic_ordering_limit_truncation_and_scalar_untouched() {
    let (hub, reg, _dir) = make_hub(true);
    let op = operator(DEFAULT_ORG);

    hub.db()
        .write_async(|tx| {
            for proj in ["zeta", "alpha", "delta", "beta", "gamma"] {
                tx.execute(
                    "INSERT INTO tasks (org_id, title, status, project, created_at, updated_at) \
                     VALUES ('default', ?1, 'open', ?1, '2026-12-20T00:00:00+00:00', '2026-12-20T00:00:00+00:00')",
                    params![proj],
                )?;
            }
            Ok(())
        })
        .await
        .unwrap();

    // Grouped with limit=2: deterministic ascending ORDER BY + truncated=true.
    let partial = reg
        .call(
            &hub,
            &op,
            "metric_query",
            json!({ "metric": "tasks_by_status", "dimensions": ["project"], "limit": 2 }),
        )
        .await
        .unwrap();
    assert_eq!(partial["truncated"], json!(true));
    assert_eq!(
        partial["rows"],
        json!([
            { "dimensions": { "project": "alpha" }, "value": 1 },
            { "dimensions": { "project": "beta" }, "value": 1 }
        ])
    );

    // Grouped with limit=10: all 5 projects in ascending order + truncated=false.
    let full = reg
        .call(
            &hub,
            &op,
            "metric_query",
            json!({ "metric": "tasks_by_status", "dimensions": ["project"], "limit": 10 }),
        )
        .await
        .unwrap();
    assert_eq!(full["truncated"], json!(false));
    let projs: Vec<&str> = full["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["dimensions"]["project"].as_str().unwrap())
        .collect();
    assert_eq!(projs, vec!["alpha", "beta", "delta", "gamma", "zeta"]);

    // Scalar (no dimensions, no time_grain) ignores limit and always returns 1 row with truncated=false.
    let scalar = reg
        .call(&hub, &op, "metric_query", json!({ "metric": "tasks_by_status", "limit": 1 }))
        .await
        .unwrap();
    assert_eq!(scalar["truncated"], json!(false));
    assert_eq!(scalar["rows"], json!([{ "dimensions": {}, "value": 5 }]));
    assert!(!scalar["compiled_sql"].as_str().unwrap().contains("LIMIT"));
}

#[tokio::test]
async fn time_grain_utc_monday_weeks_and_structured_filters() {
    let (hub, reg, _dir) = make_hub(true);
    let op = operator(DEFAULT_ORG);

    hub.db()
        .write_async(|tx| {
            // Sunday 2026-12-20 belongs to ISO week starting Monday 2026-12-14.
            // Monday 2026-12-21 and Tuesday 2026-12-22 belong to ISO week starting Monday 2026-12-21.
            let rows = [
                ("sun", "open", "p1", "2026-12-20T23:30:00+00:00"),
                ("mon", "open", "p1", "2026-12-21T00:30:00+00:00"),
                ("tue", "done", "p2", "2026-12-22T12:15:00+00:00"),
                ("tue-late", "open", "p3", "2026-12-22T13:00:00+00:00"),
            ];
            for (title, status, proj, ts) in rows {
                tx.execute(
                    "INSERT INTO tasks (org_id, title, status, project, created_at, updated_at) \
                     VALUES ('default', ?1, ?2, ?3, ?4, ?4)",
                    params![title, status, proj, ts],
                )?;
            }
            Ok(())
        })
        .await
        .unwrap();

    // Weekly UTC Monday buckets.
    let weekly = reg
        .call(&hub, &op, "metric_query", json!({ "metric": "tasks_by_status", "time_grain": "week" }))
        .await
        .unwrap();
    assert_eq!(
        weekly["rows"],
        json!([
            { "dimensions": { "time_bucket": "2026-12-14" }, "value": 1 },
            { "dimensions": { "time_bucket": "2026-12-21" }, "value": 3 }
        ])
    );

    // Hourly UTC bucket + `in`, `eq`, and `is_null: false` filters using `operand`.
    let filtered = reg
        .call(
            &hub,
            &op,
            "metric_query",
            json!({
                "metric": "tasks_by_status",
                "time_grain": "hour",
                "filters": [
                    { "dimension": "status", "op": "in", "operand": ["open", "done"] },
                    { "dimension": "project", "op": "eq", "operand": "p3" },
                    { "dimension": "project", "op": "is_null", "operand": false }
                ]
            }),
        )
        .await
        .unwrap();
    assert_eq!(
        filtered["rows"],
        json!([{ "dimensions": { "time_bucket": "2026-12-22T13:00:00Z" }, "value": 1 }])
    );

    // `is_null: true` executes cleanly and matches zero non-null projects.
    let null_proj = reg
        .call(
            &hub,
            &op,
            "metric_query",
            json!({
                "metric": "tasks_by_status",
                "filters": [{ "dimension": "project", "op": "is_null", "operand": true }]
            }),
        )
        .await
        .unwrap();
    assert_eq!(null_proj["rows"], json!([{ "dimensions": {}, "value": 0 }]));

    // `gte` / `lt` on time dimension canonicalized to UTC storage form.
    let ranged = reg
        .call(
            &hub,
            &op,
            "metric_query",
            json!({
                "metric": "tasks_by_status",
                "filters": [
                    { "dimension": "created_at", "op": "gte", "operand": "2026-12-21T00:00:00Z" },
                    { "dimension": "created_at", "op": "lt", "operand": "2026-12-22T12:30:00Z" }
                ]
            }),
        )
        .await
        .unwrap();
    assert_eq!(ranged["rows"], json!([{ "dimensions": {}, "value": 2 }]));
}

#[tokio::test]
async fn profile_access_matrix_matches_cost_rollup_and_kg_export() {
    let (hub, reg, _dir) = make_hub(true);
    let allowed = [
        Profile::Research,
        Profile::Operator,
        Profile::Developer,
        Profile::Reviewer,
        Profile::Lead,
        Profile::Coordinator,
    ];
    let denied =
        [Profile::Public, Profile::RemoteAssistant, Profile::RemoteVaultCurator, Profile::AcpSession];

    for p in allowed {
        let c = if p == Profile::Operator {
            operator(DEFAULT_ORG)
        } else {
            agent("probe", p.clone(), DEFAULT_ORG)
        };
        assert!(p.allows_tool("metric_list"), "{p:?} should allow metric_list");
        assert!(p.allows_tool("metric_query"), "{p:?} should allow metric_query");
        reg.call(&hub, &c, "metric_list", json!({})).await.unwrap();
        reg.call(&hub, &c, "metric_query", json!({ "metric": "tasks_by_status", "explain": true }))
            .await
            .unwrap();
    }

    for p in denied {
        let c = agent("probe", p.clone(), DEFAULT_ORG);
        assert!(!p.allows_tool("metric_list"), "{p:?} must deny metric_list");
        assert!(!p.allows_tool("metric_query"), "{p:?} must deny metric_query");
        let e1 = reg.call(&hub, &c, "metric_list", json!({})).await.unwrap_err();
        let e2 = reg
            .call(&hub, &c, "metric_query", json!({ "metric": "tasks_by_status", "explain": true }))
            .await
            .unwrap_err();
        assert_eq!(e1.code(), "denied", "{p:?} metric_list: {e1:?}");
        assert_eq!(e2.code(), "denied", "{p:?} metric_query: {e2:?}");
    }
}

#[tokio::test]
async fn slice2_observability_consumers_match_metric_registry() {
    let (hub, reg, _dir) = make_hub(true);
    let op = caller("operator", ActorKind::Human, Profile::Coordinator, DEFAULT_ORG);
    let dev = agent("builder-1", Profile::Developer, DEFAULT_ORG);

    // Empty hub: error_rate must stay 0.0 (not null) and done_task_cycle_days.avg must be null.
    let empty_snap = reg.call(&hub, &op, "metrics_snapshot", json!({})).await.unwrap();
    assert_eq!(empty_snap["done_task_cycle_days"]["avg"], Value::Null);
    assert_eq!(empty_snap["tool_calls_last_7_days"]["error_rate"], json!(0.0));
    let empty_perf = reg.call(&hub, &op, "perf_summary", json!({ "since_hours": 24.0 })).await.unwrap();
    assert_eq!(empty_perf["total"]["error_rate"], json!(0.0));

    // Seed tasks (open + done + negative-skew done), tool_calls (multi-caller + page=1),
    // and delegations (completed/failed/in_flight + sender-only agent).
    hub.db()
        .write_async(|tx| {
            tx.execute(
                "INSERT INTO tasks (title, status, priority, project, created_at, updated_at, completed_at, org_id) \
                 VALUES ('t1', 'open', 'high', 'alpha', '2026-12-20T00:00:00+00:00', '2026-12-20T00:00:00+00:00', NULL, ?1)",
                params![DEFAULT_ORG],
            )?;
            tx.execute(
                "INSERT INTO tasks (title, status, priority, project, created_at, updated_at, completed_at, org_id) \
                 VALUES ('t2', 'done', 'med', 'alpha', '2026-12-20T00:00:00+00:00', '2026-12-22T00:00:00+00:00', '2026-12-22T00:00:00+00:00', ?1)",
                params![DEFAULT_ORG],
            )?;
            // Negative clock skew (completed_at < created_at) clamps to 0.0 days in both registry and snapshot.
            tx.execute(
                "INSERT INTO tasks (title, status, priority, project, created_at, updated_at, completed_at, org_id) \
                 VALUES ('t3', 'done', 'low', 'alpha', '2026-12-22T00:00:00+00:00', '2026-12-22T00:00:00+00:00', '2026-12-21T00:00:00+00:00', ?1)",
                params![DEFAULT_ORG],
            )?;

            // Tool calls inside 24h window: builder-1 has 2 ok + 1 error (plus 1 ignored page=1 row);
            // builder-2 has 1 error.
            for (c, tool, outcome, page) in [
                ("builder-1", "task_list", "ok", 0),
                ("builder-1", "task_list", "ok", 0),
                ("builder-1", "task_update", "error", 0),
                ("builder-1", "task_list", "error", 1),
                ("builder-2", "task_update", "error", 0),
            ] {
                tx.execute(
                    "INSERT INTO tool_calls (tool, caller, profile, transport, outcome, duration_ms, started_at, page, org_id) \
                     VALUES (?1, ?2, 'developer', 'mcp', ?3, 15, '2026-12-22T17:00:00+00:00', ?4, ?5)",
                    params![tool, c, outcome, page, DEFAULT_ORG],
                )?;
            }

            // Delegations: lead-1 sends to builder-1 (1 completed, 1 failed, 1 in_flight)
            // and builder-2 (1 in_flight only -> null completion_rate).
            for (to, status, completed) in [
                ("builder-1", "completed", Some("2026-12-22T17:30:00+00:00")),
                ("builder-1", "failed", Some("2026-12-22T17:40:00+00:00")),
                ("builder-1", "in_flight", None),
                ("builder-2", "in_flight", None),
            ] {
                tx.execute(
                    "INSERT INTO delegations (org_id, task_id, from_agent, to_agent, task_spec, status, created_at, updated_at, completed_at, attempts) \
                     VALUES (?1, 1, 'lead-1', ?2, 'work', ?3, '2026-12-22T17:00:00+00:00', '2026-12-22T17:00:00+00:00', ?4, 1)",
                    params![DEFAULT_ORG, to, status, completed],
                )?;
            }
            Ok(())
        })
        .await
        .unwrap();

    // 1. metrics_snapshot parity (unrestricted operator).
    let snap = reg.call(&hub, &op, "metrics_snapshot", json!({})).await.unwrap();
    assert_eq!(snap["tasks_by_status"], json!({ "done": 2, "open": 1 }));
    assert_eq!(snap["done_task_cycle_days"]["count"], json!(2));
    assert_eq!(snap["done_task_cycle_days"]["avg"], json!(1.0));
    assert_eq!(snap["tool_calls_last_7_days"]["scope"], json!("all"));

    // 2. metrics_snapshot + perf_summary parity for restricted developer (`own_calls` excludes builder-2 & page=1).
    let dev_snap = reg.call(&hub, &dev, "metrics_snapshot", json!({})).await.unwrap();
    let dev_perf = reg.call(&hub, &dev, "perf_summary", json!({ "since_hours": 24.0 })).await.unwrap();
    assert_eq!(dev_snap["tool_calls_last_7_days"]["scope"], json!("own_calls"));
    assert_eq!(dev_perf["scope"], json!("own_calls"));
    // builder-1 seeded 3 page=0 calls (2 ok, 1 error) <= fixed NOW (`as_of`),
    // so both `metrics_snapshot` and `perf_summary` return identical numbers.
    assert_eq!(dev_snap["tool_calls_last_7_days"]["calls"], json!(3));
    assert_eq!(dev_snap["tool_calls_last_7_days"]["errors"], json!(1));
    assert_eq!(dev_perf["total"]["calls"], json!(3));
    assert_eq!(dev_perf["total"]["errors"], json!(1));
    assert_eq!(dev_perf["total"]["error_rate"], dev_snap["tool_calls_last_7_days"]["error_rate"]);
    assert_eq!(dev_perf["total"]["error_rate"], json!(0.3333));

    // 3. delegation_stats completion_rate matches `delegation_completion_rate` registry metric.
    let dstats = reg
        .call(
            &hub,
            &op,
            "observability_manage",
            json!({ "action": "delegation_stats", "params": { "window_days": 7.0 } }),
        )
        .await
        .unwrap();
    let dmetric = reg
        .call(
            &hub,
            &op,
            "metric_query",
            json!({
                "metric": "delegation_completion_rate",
                "dimensions": ["to_agent"],
                "since": "2026-12-15T18:00:00+00:00",
            }),
        )
        .await
        .unwrap();
    let agents = dstats["agents"].as_array().unwrap();
    let b1 = agents.iter().find(|a| a["agent"] == "builder-1").unwrap();
    let b2 = agents.iter().find(|a| a["agent"] == "builder-2").unwrap();
    let l1 = agents.iter().find(|a| a["agent"] == "lead-1").unwrap();
    let m_b1 = dmetric["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["dimensions"]["to_agent"] == "builder-1")
        .unwrap();
    assert_eq!(b1["completion_rate"], m_b1["value"]);
    assert_eq!(b1["completion_rate"], json!(0.5));
    assert_eq!(b2["completion_rate"], Value::Null);
    assert_eq!(l1["completion_rate"], Value::Null);
}

// ── #3123 Slice 3 tests ─────────────────────────────────────────────────────

#[tokio::test]
async fn cost_spend_microusd_matches_cost_rollup_parity_and_scope() {
    let (hub, reg, _dir) = make_hub(true);
    seed_org(&hub, "org-b").await;
    let op = operator(DEFAULT_ORG);
    let b1 = agent("builder-1", Profile::Developer, DEFAULT_ORG);
    let b2 = agent("builder-2", Profile::Developer, DEFAULT_ORG);
    let op_b = operator("org-b");

    // Seed cost_events across api, subscription, local, mixed-billing sticky-API,
    // standalone (run_id IS NULL), two principals, and a second org.
    hub.db()
        .write_async(|tx| {
            let rows = [
                // Pure api run for builder-1: 1200 + 800 = 2000
                (
                    "ce-1",
                    DEFAULT_ORG,
                    "agent",
                    "builder-1",
                    "builder-1",
                    Some("run-api"),
                    "anthropic",
                    "claude",
                    "api",
                    1200i64,
                    "2026-12-22T10:00:00+00:00",
                ),
                (
                    "ce-2",
                    DEFAULT_ORG,
                    "agent",
                    "builder-1",
                    "builder-1",
                    Some("run-api"),
                    "anthropic",
                    "claude",
                    "api",
                    800,
                    "2026-12-22T10:05:00+00:00",
                ),
                // Pure subscription run for builder-1: 5000 (excluded from priced API spend)
                (
                    "ce-3",
                    DEFAULT_ORG,
                    "agent",
                    "builder-1",
                    "builder-1",
                    Some("run-sub"),
                    "anthropic",
                    "claude",
                    "subscription",
                    5000,
                    "2026-12-22T11:00:00+00:00",
                ),
                // Pure local run for builder-1: 300 (excluded)
                (
                    "ce-4",
                    DEFAULT_ORG,
                    "agent",
                    "builder-1",
                    "builder-1",
                    Some("run-local"),
                    "ollama",
                    "llama",
                    "local",
                    300,
                    "2026-12-22T11:30:00+00:00",
                ),
                // Mixed sticky-API run for builder-1: subscription event @ 12:00 (1000) + api event @ 13:00 (2500).
                // At as_of = 12:30 -> 0 (future api event not visible). At as_of >= 13:00 -> 3500 (sticky-API!).
                (
                    "ce-5",
                    DEFAULT_ORG,
                    "agent",
                    "builder-1",
                    "builder-1",
                    Some("run-mixed"),
                    "openai",
                    "gpt",
                    "subscription",
                    1000,
                    "2026-12-22T12:00:00+00:00",
                ),
                (
                    "ce-6",
                    DEFAULT_ORG,
                    "agent",
                    "builder-1",
                    "builder-1",
                    Some("run-mixed"),
                    "openai",
                    "gpt",
                    "api",
                    2500,
                    "2026-12-22T13:00:00+00:00",
                ),
                // Standalone rows (run_id IS NULL) for builder-1: api (700) counts, subscription (900) excluded.
                (
                    "ce-7",
                    DEFAULT_ORG,
                    "agent",
                    "builder-1",
                    "builder-1",
                    None,
                    "google",
                    "gemini",
                    "api",
                    700,
                    "2026-12-22T14:00:00+00:00",
                ),
                (
                    "ce-8",
                    DEFAULT_ORG,
                    "agent",
                    "builder-1",
                    "builder-1",
                    None,
                    "google",
                    "gemini",
                    "subscription",
                    900,
                    "2026-12-22T14:05:00+00:00",
                ),
                // Peer principal builder-2 pure api run: 4000 (visible to operator, hidden from builder-1).
                (
                    "ce-9",
                    DEFAULT_ORG,
                    "agent",
                    "builder-2",
                    "builder-2",
                    Some("run-b2"),
                    "openai",
                    "gpt",
                    "api",
                    4000,
                    "2026-12-22T15:00:00+00:00",
                ),
                // Separate org-b api run: 99999 (never visible to DEFAULT_ORG).
                (
                    "ce-10",
                    "org-b",
                    "agent",
                    "b-agent",
                    "b-agent",
                    Some("run-ob"),
                    "openai",
                    "gpt",
                    "api",
                    99999,
                    "2026-12-22T15:00:00+00:00",
                ),
            ];
            for (id, org, pk, pid, al, rid, prov, model, bill, cost, ts) in rows {
                tx.execute(
                    "INSERT INTO cost_events ( \
                        id, org_id, idempotency_key, ledger_ulid, \
                        principal_kind, principal_id, agent_label, run_id, \
                        provider, model, billing, source, cost_microusd, recorded_at \
                    ) VALUES (?1, ?2, ?1, ?1, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'executor_parsed', ?10, ?11)",
                    params![id, org, pk, pid, al, rid, prov, model, bill, cost, ts],
                )?;
            }
            Ok(())
        })
        .await
        .unwrap();

    // 1. Operator parity with cost_rollup (DEFAULT_ORG): 2000 + 3500 + 700 + 4000 = 10200.
    let op_rollup = reg
        .call(
            &hub,
            &op,
            "cost_rollup",
            json!({ "since": "2026-12-22T00:00:00Z", "until": "2026-12-22T18:00:01Z" }),
        )
        .await
        .unwrap();
    let op_metric = reg
        .call(
            &hub,
            &op,
            "metric_query",
            json!({
                "metric": "cost_spend_microusd",
                "since": "2026-12-22T00:00:00Z",
                "as_of": "2026-12-22T18:00:00Z",
            }),
        )
        .await
        .unwrap();
    assert_eq!(op_metric["semantic_model"], json!("ua_hub_cost"));
    assert_eq!(op_metric["scope_mode"], json!("all"));
    assert_eq!(op_metric["rows"][0]["value"], json!(10200));
    assert_eq!(
        op_metric["rows"][0]["value"], op_rollup["totals"]["priced_microusd"],
        "cost_spend_microusd must match cost_rollup priced_microusd identically for operator"
    );

    // 2. Non-operator parity (builder-1): sees only own principal (2000 + 3500 + 700 = 6200).
    let b1_rollup = reg
        .call(
            &hub,
            &b1,
            "cost_rollup",
            json!({ "since": "2026-12-22T00:00:00Z", "until": "2026-12-22T18:00:01Z" }),
        )
        .await
        .unwrap();
    let b1_metric = reg
        .call(
            &hub,
            &b1,
            "metric_query",
            json!({
                "metric": "cost_spend_microusd",
                "since": "2026-12-22T00:00:00Z",
                "as_of": "2026-12-22T18:00:00Z",
            }),
        )
        .await
        .unwrap();
    assert_eq!(b1_metric["scope_mode"], json!("own_principal"));
    assert_eq!(b1_metric["rows"][0]["value"], json!(6200));
    assert_eq!(b1_metric["rows"][0]["value"], b1_rollup["totals"]["priced_microusd"]);

    // builder-2 sees only its own 4000.
    let b2_metric =
        reg.call(&hub, &b2, "metric_query", json!({ "metric": "cost_spend_microusd" })).await.unwrap();
    assert_eq!(b2_metric["rows"][0]["value"], json!(4000));

    // 3. as_of point-in-time determinism: at 12:30Z, ce-6 (13:00Z api event on run-mixed)
    // is in the future so run-mixed is NOT yet sticky-API -> only run-api (2000) counts!
    let early = reg
        .call(
            &hub,
            &b1,
            "metric_query",
            json!({
                "metric": "cost_spend_microusd",
                "since": "2026-12-22T00:00:00Z",
                "as_of": "2026-12-22T12:30:00Z",
            }),
        )
        .await
        .unwrap();
    assert_eq!(early["rows"][0]["value"], json!(2000));

    // 4. Grouped by provider for operator: anthropic=2000, google=700, ollama=0, openai=7500.
    let by_prov = reg
        .call(
            &hub,
            &op,
            "metric_query",
            json!({
                "metric": "cost_spend_microusd",
                "dimensions": ["provider"],
            }),
        )
        .await
        .unwrap();
    let mut prov_map = std::collections::BTreeMap::new();
    for r in by_prov["rows"].as_array().unwrap() {
        prov_map
            .insert(r["dimensions"]["provider"].as_str().unwrap().to_string(), r["value"].as_i64().unwrap());
    }
    assert_eq!(prov_map.get("anthropic"), Some(&2000));
    assert_eq!(prov_map.get("google"), Some(&700));
    assert_eq!(prov_map.get("ollama"), Some(&0));
    assert_eq!(prov_map.get("openai"), Some(&7500));

    // 5. Cross-org isolation: org-b operator sees 0 because op_b is not org_owner of org-b (non-default org),
    // and cannot see DEFAULT_ORG rows.
    let ob_m =
        reg.call(&hub, &op_b, "metric_query", json!({ "metric": "cost_spend_microusd" })).await.unwrap();
    assert_eq!(ob_m["rows"][0]["value"], json!(0));
}

#[tokio::test]
async fn org_metric_lifecycle_propose_publish_supersede_retire_and_immutability() {
    let (hub, reg, _dir) = make_hub(true);
    seed_org(&hub, "org-b").await;
    let op = operator(DEFAULT_ORG);
    let dev = agent("builder-1", Profile::Developer, DEFAULT_ORG);
    let reviewer = agent("rev-1", Profile::Reviewer, DEFAULT_ORG);
    let research = agent("res-1", Profile::Research, DEFAULT_ORG);
    let unverified = Caller::local("anon-local", Transport::Stdio);
    let dev_b = agent("builder-b", Profile::Developer, "org-b");

    // Seed tasks for querying custom metrics.
    hub.db()
        .write_async(|tx| {
            for (title, status, prio, proj, org) in [
                ("t1", "open", "high", "alpha", DEFAULT_ORG),
                ("t2", "open", "high", "beta", DEFAULT_ORG),
                ("t3", "open", "low", "alpha", DEFAULT_ORG),
                ("t4", "done", "high", "alpha", DEFAULT_ORG),
                ("t5", "open", "high", "alpha", "org-b"),
            ] {
                tx.execute(
                    "INSERT INTO tasks (title, status, priority, project, created_at, updated_at, org_id) \
                     VALUES (?1, ?2, ?3, ?4, '2026-12-22T10:00:00+00:00', '2026-12-22T10:00:00+00:00', ?5)",
                    params![title, status, prio, proj, org],
                )?;
            }
            Ok(())
        })
        .await
        .unwrap();

    // Profile placement checks: reviewer and research cannot call write lifecycle tools.
    for tool in ["metric_propose", "metric_import", "metric_publish", "metric_retire"] {
        assert_eq!(reg.call(&hub, &reviewer, tool, json!({})).await.unwrap_err().code(), "denied");
        assert_eq!(reg.call(&hub, &research, tool, json!({})).await.unwrap_err().code(), "denied");
    }

    // Shadowing built-in name or reserved semantic_model is refused.
    let shadow = reg
        .call(
            &hub,
            &dev,
            "metric_propose",
            json!({
                "name": "tasks_by_status",
                "dataset": "tasks",
                "measure": { "agg": "count" },
                "dimensions": ["status", "created_at"],
                "default_time_dimension": "created_at",
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(shadow.reason_code(), Some("builtin_metric_shadowed"));

    let reserved = reg
        .call(
            &hub,
            &dev,
            "metric_propose",
            json!({
                "name": "high_prio_open",
                "semantic_model": "ua_hub_operations",
                "dataset": "tasks",
                "measure": { "agg": "count" },
                "dimensions": ["status", "created_at"],
                "default_time_dimension": "created_at",
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(reserved.code(), "invalid_argument");

    // 1. Developer proposes v1 draft: count of high-priority open tasks.
    let v1 = reg
        .call(
            &hub,
            &dev,
            "metric_propose",
            json!({
                "name": "high_prio_open_tasks",
                "semantic_model": "team_kpis",
                "description": "Count of open high-priority tasks.",
                "owner": "platform",
                "dataset": "tasks",
                "measure": { "agg": "count" },
                "dimensions": ["project", "priority", "status", "created_at"],
                "default_time_dimension": "created_at",
                "base_filters": [
                    { "column": "status", "op": "eq", "operand": "open" },
                    { "column": "priority", "op": "eq", "operand": "high" }
                ],
                "stale_after_days": 30
            }),
        )
        .await
        .unwrap();
    let v1_id = v1["definition"]["id"].as_str().unwrap().to_string();
    let v1_ver = v1["definition"]["semantic_model_version"].as_str().unwrap().to_string();
    assert_eq!(v1["definition"]["lifecycle"], json!("draft"));
    assert_eq!(v1["definition"]["version_num"], json!(1));

    // Draft is hidden from default metric_list, visible with include_drafts=true, and refused by metric_query.
    let list_pub = reg.call(&hub, &dev, "metric_list", json!({})).await.unwrap();
    assert!(!list_pub["metrics"].as_array().unwrap().iter().any(|m| m["name"] == "high_prio_open_tasks"));
    let list_drafts = reg.call(&hub, &dev, "metric_list", json!({ "include_drafts": true })).await.unwrap();
    assert!(
        list_drafts["metrics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["name"] == "high_prio_open_tasks" && m["lifecycle"] == "draft")
    );
    assert!(reg.call(&hub, &dev, "metric_query", json!({ "metric": "high_prio_open_tasks" })).await.is_err());
    let draft_pin_err = reg
        .call(
            &hub,
            &dev,
            "metric_query",
            json!({ "metric": "high_prio_open_tasks", "semantic_model_version": v1_ver }),
        )
        .await
        .unwrap_err();
    assert_eq!(draft_pin_err.reason_code(), Some("metric_version_not_found"));

    // 2. Non-human agent and unverified caller cannot publish.
    assert_eq!(
        reg.call(&hub, &dev, "metric_publish", json!({ "id": v1_id })).await.unwrap_err().reason_code(),
        Some("authority_required")
    );
    assert_eq!(
        reg.call(&hub, &unverified, "metric_publish", json!({ "id": v1_id }))
            .await
            .unwrap_err()
            .reason_code(),
        Some("auth_required_multi_org")
    );

    // Verified human operator publishes v1.
    let pub1 = reg.call(&hub, &op, "metric_publish", json!({ "id": v1_id })).await.unwrap();
    assert_eq!(pub1["definition"]["lifecycle"], json!("published"));
    assert_eq!(pub1["definition"]["published_by"], json!("operator"));
    assert!(
        pub1["definition"]["stale_after"].as_str().is_some(),
        "publish computes stale_after from stale_after_days"
    );

    // Verify agent.computation.definition_published event was appended in DEFAULT_ORG.
    let ev_count: i64 = hub
        .db()
        .read_async(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE org_id = ?1 AND channel = 'agent.computation.definition_published'",
                params![DEFAULT_ORG],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(ev_count, 1);

    // Execute v1 -> counts 2 (t1, t2; excludes t3 low, t4 done, t5 org-b).
    let q1 = reg.call(&hub, &dev, "metric_query", json!({ "metric": "high_prio_open_tasks" })).await.unwrap();
    assert_eq!(q1["semantic_model"], json!("team_kpis"));
    assert_eq!(q1["semantic_model_version"], json!(v1_ver));
    assert_eq!(q1["rows"][0]["value"], json!(2));
    assert_eq!(q1["stale"], json!(false));

    // Cross-org isolation: org-b cannot see or query DEFAULT_ORG's custom metric.
    assert!(
        reg.call(&hub, &dev_b, "metric_query", json!({ "metric": "high_prio_open_tasks" })).await.is_err()
    );

    // 3. Propose v2 (all open tasks, any priority) with past stale_after -> publish supersedes v1.
    let v2 = reg
        .call(
            &hub,
            &dev,
            "metric_propose",
            json!({
                "name": "high_prio_open_tasks",
                "semantic_model": "team_kpis",
                "description": "v2: all open tasks.",
                "owner": "platform",
                "dataset": "tasks",
                "measure": { "agg": "count" },
                "dimensions": ["project", "priority", "status", "created_at"],
                "default_time_dimension": "created_at",
                "base_filters": [{ "column": "status", "op": "eq", "operand": "open" }],
            }),
        )
        .await
        .unwrap();
    let v2_id = v2["definition"]["id"].as_str().unwrap().to_string();
    let v2_ver = v2["definition"]["semantic_model_version"].as_str().unwrap().to_string();
    assert_eq!(v2["definition"]["version_num"], json!(2));
    assert_eq!(v2["definition"]["previous_version_id"], json!(v1_id));
    assert_ne!(v1_ver, v2_ver);

    reg.call(&hub, &op, "metric_publish", json!({ "id": v2_id, "stale_after": "2026-12-20T00:00:00Z" }))
        .await
        .unwrap();

    // Unpinned query now runs v2 (3 open tasks, stale=true because stale_after < NOW).
    let q2 = reg.call(&hub, &dev, "metric_query", json!({ "metric": "high_prio_open_tasks" })).await.unwrap();
    assert_eq!(q2["semantic_model_version"], json!(v2_ver));
    assert_eq!(q2["rows"][0]["value"], json!(3));
    assert_eq!(q2["stale"], json!(true));

    // Pinned query on superseded v1 still executes & explains cleanly!
    let q1_pinned = reg
        .call(
            &hub,
            &dev,
            "metric_query",
            json!({ "metric": "high_prio_open_tasks", "semantic_model_version": v1_ver }),
        )
        .await
        .unwrap();
    assert_eq!(q1_pinned["lifecycle"], json!("superseded"));
    assert_eq!(q1_pinned["rows"][0]["value"], json!(2));

    let q1_explain = reg
        .call(
            &hub,
            &dev,
            "metric_query",
            json!({ "metric": "high_prio_open_tasks", "semantic_model_version": v1_ver, "explain": true }),
        )
        .await
        .unwrap();
    assert_eq!(q1_explain["semantic_model_version"], json!(v1_ver));
    assert_eq!(q1_explain["lifecycle"], json!("superseded"));

    // Unknown pinned version returns metric_version_not_found.
    let bad_ver = reg
        .call(
            &hub,
            &dev,
            "metric_query",
            json!({
                "metric": "high_prio_open_tasks",
                "semantic_model_version": "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_ver.reason_code(), Some("metric_version_not_found"));

    // 4. Retire v2 (agent refused, operator succeeds); unpinned fails, pinned v2 still works.
    assert_eq!(
        reg.call(&hub, &dev, "metric_retire", json!({ "id": v2_id })).await.unwrap_err().reason_code(),
        Some("authority_required")
    );
    let ret = reg.call(&hub, &op, "metric_retire", json!({ "id": v2_id })).await.unwrap();
    assert_eq!(ret["definition"]["lifecycle"], json!("retired"));
    assert!(reg.call(&hub, &dev, "metric_query", json!({ "metric": "high_prio_open_tasks" })).await.is_err());
    let q2_pinned = reg
        .call(
            &hub,
            &dev,
            "metric_query",
            json!({ "metric": "high_prio_open_tasks", "semantic_model_version": v2_ver }),
        )
        .await
        .unwrap();
    assert_eq!(q2_pinned["lifecycle"], json!("retired"));
    assert_eq!(q2_pinned["rows"][0]["value"], json!(3));

    // 5. SQLite immutability triggers block DELETE and UPDATE of definition_json on non-draft rows.
    let v1_id_c = v1_id.clone();
    let del_err = hub
        .db()
        .write_async(move |tx| {
            tx.execute("DELETE FROM metric_definitions WHERE id = ?1", params![v1_id_c])?;
            Ok(())
        })
        .await
        .unwrap_err();
    assert!(del_err.to_string().contains("cannot be deleted"), "{del_err}");

    let v2_id_c = v2_id.clone();
    let upd_err = hub
        .db()
        .write_async(move |tx| {
            tx.execute(
                "UPDATE metric_definitions SET description = 'tampered' WHERE id = ?1",
                params![v2_id_c],
            )?;
            Ok(())
        })
        .await
        .unwrap_err();
    assert!(upd_err.to_string().contains("immutable"), "{upd_err}");
}

#[tokio::test]
async fn metric_import_ossie_yaml_json_and_okf_markdown_always_draft_and_fail_closed() {
    let (hub, reg, _dir) = make_hub(true);
    let op = operator(DEFAULT_ORG);
    let dev = agent("builder-1", Profile::Developer, DEFAULT_ORG);

    hub.db()
        .write_async(|tx| {
            tx.execute(
                "INSERT INTO tasks (title, status, priority, project, created_at, updated_at, org_id) \
                 VALUES ('a', 'done', 'high', 'p1', '2026-12-22T10:00:00+00:00', '2026-12-22T10:00:00+00:00', ?1)",
                params![DEFAULT_ORG],
            )?;
            tx.execute(
                "INSERT INTO tasks (title, status, priority, project, created_at, updated_at, org_id) \
                 VALUES ('b', 'open', 'high', 'p1', '2026-12-22T10:00:00+00:00', '2026-12-22T10:00:00+00:00', ?1)",
                params![DEFAULT_ORG],
            )?;
            Ok(())
        })
        .await
        .unwrap();

    // 1. OKF stage-2 Markdown with untrusted status: stable + verified: [...] -> MUST import as draft!
    let okf_md = r#"---
metric: okf_done_ratio
semantic_model: okf_kpis
description: Fraction of tasks marked done.
runtime: sqlite
status: stable
verified:
  - by: "human:spoofed"
    at: "2026-12-20T00:00:00Z"
dataset: tasks
dimensions:
  - project
  - status
  - created_at
default_time_dimension: created_at
measure:
  numerator:
    agg: count
    filter:
      column: status
      op: eq
      operand: done
  denominator:
    agg: count
stale_after_days: 60
---
# OKF Done Ratio
"#;
    let imp_okf = reg
        .call(&hub, &dev, "metric_import", json!({ "format": "okf_markdown", "content": okf_md }))
        .await
        .unwrap();
    assert_eq!(imp_okf["lifecycle"], json!("draft"));
    assert_eq!(imp_okf["ignored_untrusted_trust_claims"], json!(true));
    let okf_id = imp_okf["definitions"][0]["id"].as_str().unwrap().to_string();
    assert_eq!(imp_okf["definitions"][0]["lifecycle"], json!("draft"));
    assert_eq!(imp_okf["definitions"][0]["metric_type"], json!("ratio"));
    // Draft cannot be queried until published.
    assert!(reg.call(&hub, &dev, "metric_query", json!({ "metric": "okf_done_ratio" })).await.is_err());

    // Publish and query -> 1/2 = 0.5.
    reg.call(&hub, &op, "metric_publish", json!({ "id": okf_id })).await.unwrap();
    let q_okf = reg.call(&hub, &dev, "metric_query", json!({ "metric": "okf_done_ratio" })).await.unwrap();
    assert_eq!(q_okf["rows"][0]["numerator"], json!(1));
    assert_eq!(q_okf["rows"][0]["denominator"], json!(2));
    assert_eq!(q_okf["rows"][0]["value"], json!(0.5));

    // 2. Ossie YAML import (with structured UA_METRICS AST; ignores expression.dialects SQL).
    let ossie_yaml = r#"version: "0.1.1"
adapter: "ossie/0.1.1"
semantic_model:
  - name: "ossie_team_model"
    metrics:
      - name: "ossie_open_tasks"
        description: "Open tasks from Ossie YAML."
        expression:
          dialects:
            - dialect: "SQLITE"
              expression: "SELECT 999999"
        custom_extensions:
          - vendor_name: "UA_METRICS"
            data: '{"dataset":"tasks","measure":{"agg":"count"},"dimensions":["status","created_at"],"default_time_dimension":"created_at","base_filters":[{"column":"status","op":"eq","operand":"open"}]}'
"#;
    let imp_yaml = reg
        .call(&hub, &dev, "metric_import", json!({ "format": "ossie_yaml", "content": ossie_yaml }))
        .await
        .unwrap();
    let yaml_id = imp_yaml["definitions"][0]["id"].as_str().unwrap().to_string();
    assert_eq!(imp_yaml["definitions"][0]["lifecycle"], json!("draft"));
    reg.call(&hub, &op, "metric_publish", json!({ "id": yaml_id })).await.unwrap();
    let q_yaml = reg.call(&hub, &dev, "metric_query", json!({ "metric": "ossie_open_tasks" })).await.unwrap();
    // Compiled from structured AST (1 open task), NEVER from expression.dialects "SELECT 999999".
    assert_eq!(q_yaml["rows"][0]["value"], json!(1));

    // 3. Ossie JSON import -> draft.
    let ossie_json = json!({
        "version": "0.1.1",
        "adapter": "ossie/0.1.1",
        "semantic_model": [{
            "name": "ossie_json_model",
            "metrics": [{
                "name": "ossie_all_tasks",
                "description": "All tasks from Ossie JSON.",
                "custom_extensions": [{
                    "vendor_name": "UA_METRICS",
                    "data": {
                        "dataset": "tasks",
                        "measure": { "agg": "count" },
                        "dimensions": ["created_at"],
                        "default_time_dimension": "created_at"
                    }
                }]
            }]
        }]
    })
    .to_string();
    let imp_json = reg
        .call(&hub, &dev, "metric_import", json!({ "format": "ossie_json", "content": ossie_json }))
        .await
        .unwrap();
    assert_eq!(imp_json["imported_count"], json!(1));
    assert_eq!(imp_json["definitions"][0]["lifecycle"], json!("draft"));

    // 4. External runtime refused (unsupported_runtime).
    let ext_rt = r#"---
metric: ext_bq_metric
runtime: bigquery
dataset: tasks
dimensions: [created_at]
default_time_dimension: created_at
measure:
  agg: count
---
"#;
    let rt_err = reg
        .call(&hub, &dev, "metric_import", json!({ "format": "okf_markdown", "content": ext_rt }))
        .await
        .unwrap_err();
    assert_eq!(rt_err.reason_code(), Some("unsupported_runtime"));

    // 5. Raw-SQL-only Ossie definition (missing UA_METRICS structured AST) refused (raw_sql_not_allowed).
    let raw_sql_ossie = r#"version: "0.1.1"
semantic_model:
  - name: "bad_model"
    metrics:
      - name: "raw_sql_metric"
        expression:
          dialects:
            - dialect: "SQLITE"
              expression: "COUNT(*)"
"#;
    let raw_err = reg
        .call(&hub, &dev, "metric_import", json!({ "format": "ossie_yaml", "content": raw_sql_ossie }))
        .await
        .unwrap_err();
    assert_eq!(raw_err.reason_code(), Some("raw_sql_not_allowed"));

    // 6. Malformed present fields in metric_import (base_filters, stale_after_days, stale_after, column)
    //    must error rather than being silently dropped.
    for (label, expected_field, bad_md) in [
        (
            "non-array base_filters",
            "base_filters",
            "---\nmetric: bad_bf\ndataset: tasks\ndimensions: [created_at]\ndefault_time_dimension: created_at\nmeasure:\n  agg: count\nbase_filters: not_an_array\n---\n",
        ),
        (
            "non-int stale_after_days",
            "stale_after_days",
            "---\nmetric: bad_sad\ndataset: tasks\ndimensions: [created_at]\ndefault_time_dimension: created_at\nmeasure:\n  agg: count\nstale_after_days: soon\n---\n",
        ),
        (
            "zero stale_after_days",
            "stale_after_days",
            "---\nmetric: bad_sad_zero\ndataset: tasks\ndimensions: [created_at]\ndefault_time_dimension: created_at\nmeasure:\n  agg: count\nstale_after_days: 0\n---\n",
        ),
        (
            "out-of-range stale_after_days",
            "stale_after_days",
            "---\nmetric: bad_sad_max\ndataset: tasks\ndimensions: [created_at]\ndefault_time_dimension: created_at\nmeasure:\n  agg: count\nstale_after_days: 3651\n---\n",
        ),
        (
            "non-string stale_after",
            "stale_after",
            "---\nmetric: bad_sa\ndataset: tasks\ndimensions: [created_at]\ndefault_time_dimension: created_at\nmeasure:\n  agg: count\nstale_after: 12345\n---\n",
        ),
        (
            "non-string measure column",
            "column",
            "---\nmetric: bad_col\ndataset: tasks\ndimensions: [created_at]\ndefault_time_dimension: created_at\nmeasure:\n  agg: count\n  column: 42\n---\n",
        ),
    ] {
        let err = reg
            .call(&hub, &dev, "metric_import", json!({ "format": "okf_markdown", "content": bad_md }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "invalid_argument", "expected invalid_argument for {label}, got {err:?}");
        let msg = err.to_string();
        assert!(
            msg.contains(expected_field),
            "expected error for {label} to name '{expected_field}', got: {msg}"
        );
    }
}

#[tokio::test]
async fn cost_events_attestation_and_compiler_scope_and_retire_event() {
    let (hub, reg, _dir) = make_hub(true);
    let op = operator(DEFAULT_ORG);
    let dev = agent("builder-1", Profile::Developer, DEFAULT_ORG);

    // 1. computation_execute succeeds for cost_spend_microusd with full operator scope (#3158 Slice 3a).
    let cost_exec =
        reg.call(&hub, &op, "computation_execute", json!({ "metric": "cost_spend_microusd" })).await.unwrap();
    assert_eq!(cost_exec["attestation_status"], json!("verified"), "{cost_exec}");
    assert_eq!(cost_exec["scope_mode"], json!("all"), "{cost_exec}");

    // 2. Compiler refuses a cost_events scope that has neither cost_operator nor own_principal.
    let empty_scope = ua_store::metrics::MetricScope {
        org_id: DEFAULT_ORG.into(),
        unrestricted: false,
        own_caller: Some("builder-1".into()),
        cost_operator: false,
        own_principal: None,
    };
    let req = ua_store::metrics::MetricQueryRequest {
        metric: "cost_spend_microusd".into(),
        semantic_model_version: None,
        dimensions: vec![],
        time_grain: None,
        filters: vec![],
        since: None,
        as_of: None,
        limit: None,
        watermark: None,
    };
    let compile_err = match ua_store::metrics::compile_metric(&req, &empty_scope, hub.cfg().clock.timestamp())
    {
        Ok(_) => panic!("cost_events metric must refuse scope without cost_operator or own_principal"),
        Err(e) => e,
    };
    assert_eq!(compile_err.reason_code(), Some("cost_scope_required"));

    // 3. metric_retire emits agent.computation.definition_retired naming the actor;
    //    publishing an older draft while a newer version is published is refused;
    //    is_stale_at uses `>=` matching the attester.
    let d1 = reg
        .call(
            &hub,
            &dev,
            "metric_propose",
            json!({
                "name": "retire_test_metric",
                "dataset": "tasks",
                "measure": { "agg": "count" },
                "dimensions": ["created_at"],
                "default_time_dimension": "created_at",
                "stale_after": "2026-12-24T00:00:00Z"
            }),
        )
        .await
        .unwrap();
    let d1_id = d1["definition"]["id"].as_str().unwrap().to_string();
    let d2 = reg
        .call(
            &hub,
            &dev,
            "metric_propose",
            json!({
                "name": "retire_test_metric",
                "dataset": "tasks",
                "measure": { "agg": "count" },
                "dimensions": ["status", "created_at"],
                "default_time_dimension": "created_at",
                "stale_after": "2026-12-24T00:00:00Z"
            }),
        )
        .await
        .unwrap();
    let d2_id = d2["definition"]["id"].as_str().unwrap().to_string();

    // Publish v2 first, then trying to publish older draft v1 must fail with older_draft_version.
    reg.call(&hub, &op, "metric_publish", json!({ "id": d2_id })).await.unwrap();
    let older_err = reg.call(&hub, &op, "metric_publish", json!({ "id": d1_id })).await.unwrap_err();
    assert_eq!(older_err.reason_code(), Some("older_draft_version"));

    // Exact boundary instant: is_stale_at(stale_after) == true (`>=`).
    let row = hub
        .db()
        .read_async({
            let id = d2_id.clone();
            move |c| ua_store::metrics_store::get_definition_by_id(c, DEFAULT_ORG, &id)
        })
        .await
        .unwrap()
        .unwrap();
    let exact_ts = ua_core::time::parse_ts("2026-12-24T00:00:00+00:00").unwrap();
    assert!(row.is_stale_at(exact_ts));

    // Retire v2 and assert agent.computation.definition_retired was appended to the ledger.
    reg.call(&hub, &op, "metric_retire", json!({ "id": d2_id })).await.unwrap();
    let op_label = op.label.clone();
    let retired_events: i64 = hub
        .db()
        .read_async(move |c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.computation.definition_retired' AND originator = ?1",
                params![op_label],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(retired_events, 1);

    // Even after retiring v2, publishing older draft v1 must still fail with older_draft_version.
    let older_after_retire = reg.call(&hub, &op, "metric_publish", json!({ "id": d1_id })).await.unwrap_err();
    assert_eq!(older_after_retire.reason_code(), Some("older_draft_version"));
}
