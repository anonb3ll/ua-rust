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
        "delegation_completion_rate",
        "done_task_cycle_days",
        "tasks_by_status",
        "tool_call_count",
        "tool_call_error_rate",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    assert_eq!(
        names, expected,
        "Slice 1 ships exactly the 6 confirmed metrics (cost_spend_microusd deferred)"
    );

    // Dataset filter works and unknown dataset is refused.
    let tc = reg.call(&hub, &op, "metric_list", json!({ "dataset": "tool_calls" })).await.unwrap();
    let tc_names: Vec<&str> =
        tc["metrics"].as_array().unwrap().iter().map(|m| m["name"].as_str().unwrap()).collect();
    assert_eq!(tc_names, vec!["tool_call_count", "tool_call_error_rate"]);
    assert_eq!(tc["metrics"][0]["point_in_time"], json!("append_only"));

    let bad_ds = reg.call(&hub, &op, "metric_list", json!({ "dataset": "cost_events" })).await.unwrap_err();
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
