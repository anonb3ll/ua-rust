//! Unit and loopback-socket tests for `examples/bench_mixed.rs` (#3401 S1).
//!
//! Exercises CLI parsing, multi-org identity generation, paced schedule math,
//! completion-time bucketing, noisy-neighbor role aggregation, comparison key
//! matching, early SSE disconnect accounting, a tiny 3-org in-process paced +
//! burst run, multi-client unpaced runs, and self-contained `seed-db` +
//! `--target-url` external HTTP+SSE execution over a real TCP loopback socket —
//! with zero benchmark load runs.

#[path = "../../examples/bench_mixed.rs"]
#[allow(dead_code)]
pub(crate) mod bench_mixed;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::response::sse::{Event as SseEvent, Sse};
use axum::routing::get;
use bench_mixed::{
    BucketRec, CredentialsManifest, Identity, Op, OrgRole, OrgSummaryRec, Outcome, PhaseMetricsInput,
    Recorder, RunArgs, SeedDbArgs, StreamRec, assemble_phase_json, assign_org_roles, build_buckets_json,
    build_identities, compare_markdown, completion_bucket, compute_scheduled_latency, in_measure_window,
    org_name, paced_org_interval, paced_phase_offset, parse_run, parse_seed_db, run, run_external,
    scheduled_ticks_until, seed_db_command, subscriber_external, summarize_org_group, summary_markdown,
    unpaced_sse_count, write_file_0600,
};
use serde_json::json;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use ua_core::{Config, DEFAULT_ORG};
use ua_server::AppState;
use ua_tools::{Hub, builtin_registry};

fn s(items: &[&str]) -> impl Iterator<Item = String> {
    items.iter().map(|v| (*v).to_string()).collect::<Vec<_>>().into_iter()
}

#[test]
fn parse_run_and_seed_db_validate_flags() {
    let parsed = parse_run(s(&[
        "--orgs",
        "2,5,10,15,20,30",
        "--tasks-per-org",
        "1000",
        "--notes-per-org",
        "1000",
        "--rate-per-org",
        "120",
        "--burst-orgs",
        "1",
        "--burst-clients",
        "8",
        "--burst-sse",
        "8",
        "--bucket-s",
        "30",
        "--duration",
        "300",
        "--warmup",
        "180",
    ]))
    .expect("valid paced multi-org flags");
    assert_eq!(parsed.orgs, vec![2, 5, 10, 15, 20, 30]);
    assert!(parsed.orgs_explicit);
    assert_eq!(parsed.tasks_per_org, Some(1000));
    assert_eq!(parsed.notes_per_org, Some(1000));
    assert_eq!(parsed.rate_per_org_rpm, Some(120.0));
    assert_eq!(parsed.burst_orgs, 1);
    assert_eq!(parsed.burst_clients, 8);
    assert_eq!(parsed.burst_sse, 8);
    assert_eq!(parsed.bucket_s, 30);

    // Enabling --burst-orgs defaults victim pacing to 120 calls/min.
    let burst_default = parse_run(s(&["--orgs", "10", "--burst-orgs", "1"])).expect("burst default");
    assert_eq!(burst_default.rate_per_org_rpm, Some(120.0));

    let on = parse_run(s(&["--org-limits", "limits.yaml"])).unwrap();
    assert_eq!(on.org_limits.unwrap(), std::path::Path::new("limits.yaml"));
    assert!(
        parse_run(s(&[
            "--target-url",
            "http://127.0.0.1:8765",
            "--credentials-file",
            "creds.json",
            "--org-limits",
            "limits.yaml"
        ]))
        .is_err()
    );

    // Reject mismatched external flags and invalid rates.
    assert!(parse_run(s(&["--target-url", "http://127.0.0.1:8765"])).is_err());
    assert!(parse_run(s(&["--credentials-file", "creds.json"])).is_err());
    assert!(parse_run(s(&["--rate-per-org", "0"])).is_err());
    assert!(parse_run(s(&["--rate-per-org", "-10"])).is_err());
    assert!(parse_run(s(&["--orgs", "0"])).is_err());

    // Finding #4: external mode rejects multiple --orgs tiers at parse time.
    let multi_ext = parse_run(s(&[
        "--target-url",
        "http://127.0.0.1:8765",
        "--credentials-file",
        "creds.json",
        "--orgs",
        "1,5,10",
    ]));
    assert!(multi_ext.is_err(), "external mode must reject multiple --orgs counts");

    // Finding #10: --burst-orgs must be strictly less than every requested --orgs tier.
    assert!(
        parse_run(s(&["--orgs", "1,5", "--burst-orgs", "1"])).is_err(),
        "must reject tier with zero victim orgs"
    );
    assert!(
        parse_run(s(&["--orgs", "2", "--burst-orgs", "2"])).is_err(),
        "must reject burst_orgs == org_count"
    );

    // External mode without --orgs defers the burst-orgs check to run_external (which reads the manifest).
    let ext_burst_manifest = parse_run(s(&[
        "--target-url",
        "http://127.0.0.1:8765",
        "--credentials-file",
        "creds.json",
        "--burst-orgs",
        "2",
    ]))
    .expect("external mode without --orgs must allow --burst-orgs >= default 2");
    assert_eq!(ext_burst_manifest.burst_orgs, 2);
    assert!(!ext_burst_manifest.orgs_explicit);
    assert_eq!(ext_burst_manifest.rate_per_org_rpm, Some(120.0));
    // Explicit --orgs in external mode is still validated at parse time.
    assert!(
        parse_run(s(&[
            "--target-url",
            "http://127.0.0.1:8765",
            "--credentials-file",
            "creds.json",
            "--orgs",
            "2",
            "--burst-orgs",
            "2",
        ]))
        .is_err(),
        "external mode with explicit --orgs 2 must still reject --burst-orgs 2"
    );

    // Unpaced SSE count precedence: --sse > explicit --sse-per-org * orgs > default clients.
    let unpaced_default = parse_run(s(&["--orgs", "5", "--clients", "8"])).expect("unpaced default");
    assert!(!unpaced_default.sse_per_org_explicit);
    assert_eq!(unpaced_sse_count(&unpaced_default, 5, 8), 8);

    let unpaced_per_org =
        parse_run(s(&["--orgs", "5", "--clients", "8", "--sse-per-org", "2"])).expect("explicit sse-per-org");
    assert!(unpaced_per_org.sse_per_org_explicit);
    assert_eq!(unpaced_sse_count(&unpaced_per_org, 5, 8), 10);

    let unpaced_explicit_total =
        parse_run(s(&["--orgs", "5", "--clients", "8", "--sse-per-org", "2", "--sse", "3"]))
            .expect("explicit sse overrides sse-per-org");
    assert_eq!(unpaced_sse_count(&unpaced_explicit_total, 5, 8), 3);

    // Manifest missing dataset size fields must fail deserialization instead of defaulting to 0.
    let incomplete_manifest = json!({
        "schema": "ua-bench-mixed-credentials/1",
        "seed": "0x2a",
        "orgs": ["default"],
        "identities": []
    });
    let err = serde_json::from_value::<CredentialsManifest>(incomplete_manifest)
        .expect_err("manifest without tasks/notes sizes must fail");
    assert!(err.to_string().contains("tasks"), "unexpected error: {err}");

    let seed = parse_seed_db(s(&[
        "--db",
        "/tmp/bench.db",
        "--policy-out",
        "/tmp/policy.yaml",
        "--credentials-out",
        "/tmp/creds.json",
        "--orgs",
        "25",
        "--tasks-per-org",
        "100",
        "--notes-per-org",
        "50",
    ]))
    .expect("valid seed-db flags");
    assert_eq!(seed.orgs, 25);
    assert_eq!(seed.tasks_per_org, 100);
    assert_eq!(seed.notes_per_org, 50);
    assert!(parse_seed_db(s(&["--db", "/tmp/x.db"])).is_err());
}

#[test]
fn identities_preserve_legacy_two_org_names_and_scale_past_twenty() {
    let two = build_identities(2);
    assert_eq!(two.len(), 4);
    assert_eq!(two[0].org, DEFAULT_ORG);
    assert_eq!(two[0].label, "bench-agent-a");
    assert_eq!(two[0].peer_label, "bench-reader-a");
    assert_eq!(two[2].org, "org-b");
    assert_eq!(two[2].label, "bench-agent-b");
    assert_eq!(two[3].label, "bench-reader-b");

    let twenty_five = build_identities(25);
    assert_eq!(twenty_five.len(), 50);
    let orgs: BTreeSet<&str> = twenty_five.iter().map(|i| i.org.as_str()).collect();
    let labels: BTreeSet<&str> = twenty_five.iter().map(|i| i.label.as_str()).collect();
    let tokens: BTreeSet<&str> = twenty_five.iter().map(|i| i.token.as_str()).collect();
    assert_eq!(orgs.len(), 25);
    assert_eq!(labels.len(), 50);
    assert_eq!(tokens.len(), 50);
    assert!(orgs.contains("org-25"));
}

#[test]
fn paced_schedule_window_and_completion_bucketing() {
    let interval = paced_org_interval(120.0);
    assert_eq!(interval, Duration::from_millis(500));

    let offsets: Vec<u128> = (0..10).map(|i| paced_phase_offset(i, 10, interval).as_millis()).collect();
    assert_eq!(offsets, vec![0, 50, 100, 150, 200, 250, 300, 350, 400, 450]);

    let origin = Instant::now();
    let measure_from = origin + Duration::from_secs(5);
    let measure_until = measure_from + Duration::from_secs(10);

    // Finding #5: half-open window excludes exact measure_until boundary and counts exact 20 ticks.
    assert!(in_measure_window(measure_from, measure_from, measure_until));
    assert!(!in_measure_window(measure_until, measure_from, measure_until));
    let measured_ticks = scheduled_ticks_until(origin, interval, measure_until)
        .filter(|&t| in_measure_window(t, measure_from, measure_until))
        .count();
    assert_eq!(measured_ticks, 20);
    assert!(parse_run(s(&["--rate-per-org", "1e20"])).is_err());
    for offset in [0, 50, 450, 5001, 15000] {
        let first = origin + Duration::from_millis(offset);
        let ticks = scheduled_ticks_until(first, interval, measure_until)
            .filter(|t| *t >= measure_from)
            .count() as u64;
        assert_eq!(bench_mixed::planned_offers(first, interval, measure_from, measure_until), ticks);
    }

    // Scheduled latency includes queue wait; completion_bucket buckets by completion time.
    let scheduled = measure_from;
    let completed_late = measure_from + Duration::from_secs(65);
    assert_eq!(compute_scheduled_latency(scheduled, completed_late), Duration::from_secs(65));
    assert_eq!(
        completion_bucket(measure_from + Duration::from_secs(7), measure_from, measure_until, 3),
        Some(2)
    );
    assert_eq!(completion_bucket(measure_until, measure_from, measure_until, 3), None);

    // Finding #2: zero-completion late buckets must appear explicitly and trigger 100% degradation.
    let mut stalled: BTreeMap<u64, BucketRec> = BTreeMap::new();
    stalled.insert(0, BucketRec { lat_us: vec![10_000; 40], errors: 0 });
    stalled.insert(1, BucketRec { lat_us: vec![10_000; 40], errors: 0 });
    let (rows, deg) = build_buckets_json(&stalled, 30, 240.0);
    assert_eq!(rows.len(), 8, "all 8 buckets (including 6 zero-completion buckets) must be emitted");
    assert_eq!(rows[7]["calls"], 0);
    assert_eq!(rows[7]["calls_per_s"], 0.0);
    assert_eq!(deg, Some(100.0));

    // Short final bucket must be weighted by its actual span (sum(calls)/sum(span_s)),
    // not averaged equally with full buckets: 61 s window, 30 s buckets, 15/15/0 calls
    // => early 15/30 = 0.5/s, late 15/31 = 0.48387/s => ~3.226% (not 50%).
    let mut partial_end: BTreeMap<u64, BucketRec> = BTreeMap::new();
    partial_end.insert(0, BucketRec { lat_us: vec![10_000; 15], errors: 0 });
    partial_end.insert(1, BucketRec { lat_us: vec![10_000; 15], errors: 0 });
    let (partial_rows, partial_deg) = build_buckets_json(&partial_end, 30, 61.0);
    assert_eq!(partial_rows.len(), 3);
    assert_eq!(partial_rows[2]["calls"], 0);
    let partial_deg = partial_deg.expect("plateau degradation");
    assert!((partial_deg - 3.226).abs() < 0.05, "expected ~3.226% time-weighted drop, got {partial_deg}%");
}

#[test]
fn compare_markdown_distinguishes_org_tiers_flags_mismatches_and_accepts_legacy() {
    let phase = |orgs: i64, mode: &str, clients: i64, p95: f64, cps: f64| {
        json!({
            "orgs": orgs,
            "mode": mode,
            "clients": clients,
            "sse_subscribers": clients,
            "rate_per_org_rpm": serde_json::Value::Null,
            "burst_orgs": 0,
            "burst_clients": 0,
            "burst_sse": 0,
            "totals": { "p95_ms": p95, "completed_in_window": 100, "calls_per_s": cps },
            "ops": {},
            "sse": { "delay_p95_ms": 5.0 },
            "rss": { "peak_kb": 1024 },
        })
    };
    let report = |phases: serde_json::Value, transport: &str, rate: serde_json::Value| {
        json!({
            "meta": { "revision": "aaa", "build_profile": "release", "host": { "os": "linux" } },
            "workload": {
                "seed": "0x1",
                "tasks": 100,
                "notes": 100,
                "tasks_per_org": serde_json::Value::Null,
                "notes_per_org": serde_json::Value::Null,
                "orgs": [1, 5],
                "rate_per_org_rpm": rate,
                "burst_orgs": 0,
                "burst_clients": 0,
                "burst_sse": 0,
                "sse_subscribers": "same as clients",
                "duration_s": 60,
                "warmup_s": 10,
                "transport": transport,
            },
            "phases": phases,
        })
    };

    // Finding #1: --orgs 1,5 --clients 8 must compare BOTH org=1 and org=5 phases without overwriting.
    let base = report(
        json!([phase(1, "unpaced", 8, 10.0, 100.0), phase(5, "unpaced", 8, 20.0, 80.0)]),
        "in-process tower oneshot through ua_server::router (no socket)",
        serde_json::Value::Null,
    );
    let cand = report(
        json!([phase(1, "unpaced", 8, 12.0, 110.0), phase(5, "unpaced", 8, 25.0, 70.0)]),
        "in-process tower oneshot through ua_server::router (no socket)",
        serde_json::Value::Null,
    );
    let md = compare_markdown(&base, &cand);
    assert!(!md.contains("Not comparable"), "identical workloads must be comparable:\n{md}");
    assert!(md.contains("orgs=1 unpaced c=8"), "missing org=1 phase:\n{md}");
    assert!(md.contains("orgs=5 unpaced c=8"), "missing org=5 phase:\n{md}");

    // Mismatched transport or pacing must be flagged Not comparable.
    let diff_transport = report(
        json!([phase(1, "unpaced", 8, 12.0, 110.0)]),
        "external HTTP+SSE over network sockets (generator on separate host)",
        serde_json::Value::Null,
    );
    assert!(compare_markdown(&base, &diff_transport).contains("**Not comparable:**"));

    // Legacy two-org unpaced JSON (missing orgs/mode/burst/tasks_per_org) compares cleanly with new two-org unpaced JSON.
    let legacy = json!({
        "meta": { "revision": "old", "build_profile": "release", "host": { "os": "linux" } },
        "workload": {
            "seed": "0x1",
            "tasks": 100,
            "notes": 100,
            "sse_subscribers": "same as clients",
            "duration_s": 60,
            "warmup_s": 10,
            "transport": "in-process tower oneshot through ua_server::router (no socket)",
        },
        "phases": [{
            "clients": 8,
            "sse_subscribers": 8,
            "totals": { "p95_ms": 10.0, "calls_per_s": 100.0 },
            "ops": {},
            "sse": { "delay_p95_ms": 4.0 },
            "rss": { "peak_kb": 1000 },
        }],
    });
    let new_two_org = json!({
        "meta": { "revision": "new", "build_profile": "release", "host": { "os": "linux" } },
        "workload": {
            "seed": "0x1",
            "tasks": 100,
            "notes": 100,
            "tasks_per_org": serde_json::Value::Null,
            "notes_per_org": serde_json::Value::Null,
            "orgs": [2],
            "rate_per_org_rpm": serde_json::Value::Null,
            "burst_orgs": 0,
            "burst_clients": 0,
            "burst_sse": 0,
            "sse_subscribers": "same as clients",
            "duration_s": 60,
            "warmup_s": 10,
            "transport": "in-process tower oneshot through ua_server::router (no socket)",
        },
        "phases": [phase(2, "unpaced", 8, 9.0, 110.0)],
    });
    let legacy_md = compare_markdown(&legacy, &new_two_org);
    assert!(!legacy_md.contains("Not comparable"), "legacy 2-org report must compare:\n{legacy_md}");
    assert!(legacy_md.contains("| 8 | (all) |"), "legacy 2-org phase should match:\n{legacy_md}");
    // Old (no completed_in_window) vs new (with completed_in_window) prints n/a for calls/s delta
    // and appends the counting-rule note, while keeping the numeric latency delta.
    assert!(
        legacy_md.contains("| 8 | (all) | 10 | 9 | -10.0% | 100 | 110 | n/a |"),
        "expected n/a throughput delta and numeric latency delta:\n{legacy_md}"
    );
    assert!(
        legacy_md.contains("count throughput differently"),
        "expected throughput counting note under table:\n{legacy_md}"
    );
    // New vs new (both have completed_in_window) prints a numeric calls/s delta and no note.
    let new_vs_new_md = compare_markdown(&base, &cand);
    assert!(
        new_vs_new_md.contains("| orgs=1 unpaced c=8 | (all) | 10 | 12 | +20.0% | 100 | 110 | +10.0% |"),
        "expected numeric throughput delta for new vs new:\n{new_vs_new_md}"
    );
    assert!(
        !new_vs_new_md.contains("count throughput differently"),
        "unexpected throughput counting note for new vs new:\n{new_vs_new_md}"
    );

    // Reports with identical DB seed but different generator_seed must be flagged Not comparable,
    // while a report missing generator_seed falls back to seed and still matches generator_seed == seed.
    let mut ext_a = report(
        json!([phase(2, "paced", 4, 10.0, 4.0)]),
        "external HTTP+SSE over network sockets (generator on separate host)",
        json!(120.0),
    );
    ext_a["workload"]["generator_seed"] = json!("0x1");
    let mut ext_b = ext_a.clone();
    ext_b["workload"]["generator_seed"] = json!("0x2");
    assert!(
        compare_markdown(&ext_a, &ext_b).contains("**Not comparable:**"),
        "different generator_seed must be flagged Not comparable"
    );
    let mut ext_no_gen_seed = ext_a.clone();
    ext_no_gen_seed["workload"].as_object_mut().unwrap().remove("generator_seed");
    assert!(
        !compare_markdown(&ext_a, &ext_no_gen_seed).contains("Not comparable"),
        "missing generator_seed must fall back to seed"
    );
}

#[test]
fn role_assignment_noisy_neighbor_breakdown_and_plateau_buckets() {
    let orgs: Vec<String> = (0..4).map(org_name).collect();
    let roles = assign_org_roles(&orgs, 1);
    assert_eq!(roles["default"], OrgRole::Victim);
    assert_eq!(roles["org-b"], OrgRole::Victim);
    assert_eq!(roles["org-3"], OrgRole::Victim);
    assert_eq!(roles["org-4"], OrgRole::Burster);

    let mut rec = Recorder::default();
    rec.add_offered("default", 20, 0);
    rec.add_offered("org-b", 20, 1);
    rec.record_full(
        "default",
        Op::RegTaskList,
        Duration::from_millis(40),
        Duration::from_millis(12),
        Some(0),
        Outcome::Ok,
    );
    rec.record_full(
        "org-b",
        Op::RegTaskAdd,
        Duration::from_millis(90),
        Duration::from_millis(25),
        Some(0),
        Outcome::Ok,
    );
    rec.record_full(
        "org-4",
        Op::RegTaskAdd,
        Duration::from_millis(300),
        Duration::from_millis(300),
        Some(0),
        Outcome::Error("busy".into()),
    );

    let s_victim =
        StreamRec { org: "default".into(), events: 5, delays_ms: vec![10, 20], ..Default::default() };
    let s_burst = StreamRec {
        org: "org-4".into(),
        events: 50,
        gaps: 1,
        disconnects: 2,
        delays_ms: vec![200],
        ..Default::default()
    };
    let victims = vec!["default".to_string(), "org-b".to_string(), "org-3".to_string()];
    let bursters = vec!["org-4".to_string()];

    let v_json = summarize_org_group(&victims, &rec.by_org, &[&s_victim], 10.0, Some(OrgRole::Victim));
    let b_json = summarize_org_group(&bursters, &rec.by_org, &[&s_burst], 10.0, Some(OrgRole::Burster));
    assert_eq!(v_json["role"], "victim");
    assert_eq!(v_json["org_count"], 3);
    assert_eq!(v_json["offered_calls"], 40);
    assert_eq!(v_json["dropped_schedule_ticks"], 1);
    assert_eq!(v_json["calls"], 2);
    assert_eq!(v_json["errors"], 0);
    assert_eq!(v_json["p95_ms"], 90.0);
    assert_eq!(v_json["service_p95_ms"], 25.0);
    assert_eq!(v_json["sse"]["gaps"], 0);
    assert_eq!(v_json["sse"]["disconnects"], 0);

    assert_eq!(b_json["role"], "burster");
    assert_eq!(b_json["org_count"], 1);
    assert_eq!(b_json["calls"], 1);
    assert_eq!(b_json["errors"], 1);
    assert_eq!(b_json["sse"]["gaps"], 1);
    assert_eq!(b_json["sse"]["disconnects"], 2);

    // Plateau degradation check: early 60s = 40 calls / 30s bucket, late 180s = 30 calls / 30s bucket => +25% drop.
    let mut buckets: BTreeMap<u64, BucketRec> = BTreeMap::new();
    for idx in 0..8u64 {
        let count = if idx < 2 { 40 } else { 30 };
        buckets.insert(idx, BucketRec { lat_us: vec![10_000; count], errors: 0 });
    }
    let (rows, deg) = build_buckets_json(&buckets, 30, 240.0);
    assert_eq!(rows.len(), 8);
    assert_eq!(deg, Some(25.0));

    let empty: BTreeMap<String, OrgSummaryRec> = BTreeMap::new();
    let e_json = summarize_org_group(&bursters, &empty, &[], 10.0, Some(OrgRole::Burster));
    assert_eq!(e_json["calls"], 0);
    assert_eq!(e_json["completed_in_window"], 0);
    assert_eq!(e_json["calls_per_s"], 0.0);
}

#[test]
fn achieved_calls_per_s_counts_only_in_window_completions_at_all_levels() {
    // 10 offered in a 10 s window (1.0/s offered): 5 complete inside the window
    // and 5 complete during the drain. Achieved throughput must report 0.5/s
    // (half the offered rate) across totals, ops, by_org, and roles, while
    // `calls` and latency percentiles still include all 10 scheduled calls.
    let orgs = vec!["default".to_string(), "org-b".to_string()];
    let roles = assign_org_roles(&orgs, 1); // default = victim, org-b = burster

    let mut rec = Recorder::default();
    rec.add_offered("default", 10, 0);
    for _ in 0..5 {
        rec.record_full(
            "default",
            Op::RegTaskList,
            Duration::from_millis(20),
            Duration::from_millis(10),
            Some(0),
            Outcome::Ok,
        );
    }
    for _ in 0..5 {
        rec.record_full(
            "default",
            Op::RegTaskList,
            Duration::from_millis(500),
            Duration::from_millis(200),
            None, // finished during drain, outside [measure_from, measure_until)
            Outcome::Ok,
        );
    }

    let phase = assemble_phase_json(PhaseMetricsInput {
        orgs: &orgs,
        roles: &roles,
        clients: 2,
        restricted_clients: 0,
        sse: 0,
        warmup_s: 0,
        duration_s: 10.0,
        drain_s: 1.0,
        bucket_s: 10,
        rate_per_org_rpm: Some(60.0),
        burst_orgs: 1,
        burst_clients: 1,
        burst_sse: 0,
        external: false,
        rec,
        streams: Vec::new(),
        handler: BTreeMap::new(),
        ru_before: None,
        ru_after: None,
        steal_pct: None,
        peak_kb: None,
        wal: None,
        wal_restart: None,
        db: None,
        events_appended: None,
    });

    for (label, section) in [
        ("totals", &phase["totals"]),
        ("by_org.default", &phase["by_org"]["default"]),
        ("roles.victim", &phase["roles"]["victim"]),
    ] {
        assert_eq!(section["offered_calls"], 10, "{label} offered_calls");
        assert_eq!(section["offered_calls_per_s"], 1.0, "{label} offered_calls_per_s");
        assert_eq!(section["calls"], 10, "{label} calls must include drain completions");
        assert_eq!(section["completed_in_window"], 5, "{label} completed_in_window");
        assert_eq!(section["useful_in_window"], 5, "{label} drain must not improve useful rate");
        assert_eq!(
            section["calls_per_s"], 0.5,
            "{label} calls_per_s must report half the offered rate when half finish in drain"
        );
        assert_eq!(section["p95_ms"], 500.0, "{label} latency percentiles must cover all scheduled calls");
    }

    let op = &phase["ops"]["registry.task_list"];
    assert_eq!(op["calls"], 10);
    assert_eq!(op["completed_in_window"], 5);
    assert_eq!(op["calls_per_s"], 0.5);
    assert_eq!(op["p95_ms"], 500.0);
}

#[tokio::test]
async fn unpaced_multi_org_runs_every_client_tier_on_fresh_db() {
    // Finding #6: --orgs 2 --clients 1,2 without pacing must run BOTH client tiers.
    let args = RunArgs {
        tasks: 2,
        notes: 2,
        tasks_per_org: Some(1),
        notes_per_org: Some(1),
        orgs: vec![2],
        orgs_explicit: true,
        clients: vec![1, 2],
        rate_per_org_rpm: None,
        duration_s: 1,
        warmup_s: 0,
        bucket_s: 1,
        ..RunArgs::default()
    };
    let res = run(&args).await.expect("unpaced multi-client run");
    let phases = res["phases"].as_array().expect("phases array");
    assert_eq!(phases.len(), 2, "must execute every requested client count");
    assert_eq!(phases[0]["clients"], 1);
    assert_eq!(phases[1]["clients"], 2);
    assert_eq!(phases[0]["totals"]["errors"], 0);
    assert_eq!(phases[1]["totals"]["errors"], 0);
    assert!(phases[0]["drain_s"].is_number());
}

#[tokio::test]
async fn paced_multi_org_and_s3_burst_run_end_to_end_in_process() {
    let args = RunArgs {
        tasks: 6,
        notes: 6,
        tasks_per_org: Some(2),
        notes_per_org: Some(2),
        orgs: vec![3],
        orgs_explicit: true,
        clients: vec![2],
        clients_per_org: 2,
        rate_per_org_rpm: Some(240.0),
        burst_orgs: 1,
        burst_clients: 1,
        burst_sse: 1,
        sse: None,
        sse_per_org: 1,
        duration_s: 1,
        warmup_s: 0,
        bucket_s: 1,
        ..RunArgs::default()
    };
    let res = run(&args).await.expect("tiny 3-org paced + burst run");
    let phase = &res["phases"][0];
    assert_eq!(phase["orgs"], 3);
    assert_eq!(phase["mode"], "paced");
    assert_eq!(phase["org_limits"]["effective"], "off");
    assert_eq!(phase["pre_warmup_idle_s"], 2);
    if !phase["cpu"].is_null() {
        assert_eq!(phase["cpu"]["scope"], "hub plus generator (in-process)");
    }
    assert_eq!(phase["burst_orgs"], 1);
    assert_eq!(phase["duration_s"], 1.0);
    assert!(phase["drain_s"].is_number());
    assert_eq!(phase["totals"]["errors"], 0, "unexpected errors: {}", phase["totals"]);
    assert!(phase["totals"]["calls"].as_u64().unwrap_or(0) > 0);
    assert_eq!(phase["roles"]["victim"]["org_count"], 2);
    assert_eq!(phase["roles"]["burster"]["org_count"], 1);
    assert!(phase["roles"]["victim"]["offered_calls"].as_u64().unwrap_or(0) > 0);
    assert!(phase["roles"]["burster"]["calls"].as_u64().unwrap_or(0) > 0);
    assert_eq!(phase["by_org"].as_object().unwrap().len(), 3);
    for row in phase["by_org"].as_object().unwrap().values() {
        assert_eq!(
            row["offered_calls"].as_u64().unwrap(),
            row["calls"].as_u64().unwrap() + row["dropped_schedule_ticks"].as_u64().unwrap()
        );
        assert_eq!(row["capacity_refused"], 0);
        assert_eq!(row["denied"], row["expected_denials"]);
    }
    assert_eq!(phase["sse"]["open_errors"].as_array().unwrap().len(), 0);
    assert_eq!(phase["sse"]["disconnects"], 0);

    let md = summary_markdown(&res);
    assert!(md.contains("Organization limits `off`"), "{md}");
    assert!(md.contains("hub plus generator (in-process)"), "{md}");
    assert!(md.contains("role breakdown (noisy-neighbor)"), "{md}");
    assert!(md.contains("| victim |"), "{md}");
    assert!(md.contains("| burster |"), "{md}");
}

#[tokio::test]
async fn seed_db_is_self_contained_with_random_0600_tokens_and_external_driver_separates_metrics() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("cell.db");
    let policy_path = dir.path().join("policy.yaml");
    let creds_path = dir.path().join("creds.json");

    let seed_args = SeedDbArgs {
        db: db_path.clone(),
        policy_out: policy_path.clone(),
        credentials_out: creds_path.clone(),
        orgs: 2,
        tasks_per_org: 2,
        notes_per_org: 2,
        seed: 42,
    };
    let seeded = seed_db_command(&seed_args).await.expect("seed-db");
    assert_eq!(seeded["orgs"], 2);

    // Finding #8: credentials file is mode 0600 on Unix and uses fresh random tokens.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&creds_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "credentials file must be mode 0600, got {mode:o}");
    }
    let manifest: CredentialsManifest = serde_json::from_slice(&std::fs::read(&creds_path).unwrap()).unwrap();
    let fixed_tokens: BTreeSet<String> = build_identities(2).into_iter().map(|i| i.token).collect();
    for id in &manifest.identities {
        assert!(id.token.starts_with("ua_bench_"), "expected random ua_bench_ token, got {}", id.token);
        assert!(!fixed_tokens.contains(&id.token), "seed-db must not emit public fixed fixture tokens");
    }

    // Finding #7: start the TCP server ONLY from what seed-db wrote (NO bench_config,
    // NO static agent_tokens, NO cfg.profiles overrides).
    let mut cfg = Config::for_home(dir.path());
    cfg.db_path = Some(db_path.clone());
    cfg.policy_file = Some(policy_path.clone());
    cfg.public_url = Some("https://hub.example.com".into());
    cfg.enforce_auth = true;
    cfg.oauth_enabled = false;
    assert!(cfg.agent_tokens.is_none());
    assert!(cfg.profiles.is_empty());

    let hub = Hub::open(cfg).expect("open seeded hub without bench_config");
    let registry = Arc::new(builtin_registry());
    let ct = CancellationToken::new();
    let app = ua_server::router(AppState::new(hub, registry), ct.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback");
    let addr = listener.local_addr().unwrap();
    let server_ct = ct.clone();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).with_graceful_shutdown(async move { server_ct.cancelled().await }).await
    });

    let target_url = format!("http://{addr}");
    // Verify default-org restricted identity is denied by policy without cfg.profiles.
    let raw_client = reqwest::Client::builder().no_proxy().build().unwrap();
    let default_restricted = manifest
        .identities
        .iter()
        .find(|i| i.org == DEFAULT_ORG && i.restricted)
        .expect("default restricted");
    let deny_resp = raw_client
        .post(format!("{target_url}/api/tools/task_add"))
        .header("authorization", format!("Bearer {}", default_restricted.token))
        .header("x-ua-session", default_restricted.session_key())
        .json(&json!({ "title": "should deny" }))
        .send()
        .await
        .expect("restricted call");
    assert_eq!(
        deny_resp.status().as_u16(),
        403,
        "default-org restricted caller must be denied without cfg.profiles"
    );

    // Run external driver with default rate_per_org_rpm (None -> effective 120.0)
    // and an explicit generator seed different from the manifest DB seed (42).
    let run_args = RunArgs {
        orgs: vec![2],
        orgs_explicit: true,
        clients_per_org: 2,
        rate_per_org_rpm: None,
        sse_per_org: 1,
        duration_s: 1,
        warmup_s: 0,
        bucket_s: 1,
        seed: 0xbeef,
        target_url: Some(target_url.clone()),
        credentials_file: Some(creds_path.clone()),
        ..RunArgs::default()
    };
    let res = run_external(&run_args, &target_url, &creds_path).await.expect("external run");
    ct.cancel();
    let _ = server.await;

    let phase = &res["phases"][0];
    assert_eq!(phase["orgs"], 2);
    assert_eq!(phase["mode"], "paced");
    assert!(phase.get("org_limits").is_none());
    assert!(phase.get("pre_warmup_idle_s").is_none());
    assert_eq!(phase["duration_s"], 1.0);
    assert!(phase["drain_s"].is_number());
    assert_eq!(phase["totals"]["errors"], 0, "external errors: {}", phase["totals"]);
    assert!(phase["by_org"]["default"]["ok"].as_u64().unwrap_or(0) > 0, "default org calls must succeed");
    assert!(phase["by_org"]["org-b"]["ok"].as_u64().unwrap_or(0) > 0, "org-b calls must succeed");

    // Finding #3: external SSE delay is null and documented in not_captured.
    assert_eq!(phase["sse"]["subscribers"], 2);
    assert_eq!(phase["sse"]["open_errors"].as_array().unwrap().len(), 0);
    assert!(phase["sse"]["delay_p50_ms"].is_null());
    assert!(phase["sse"]["delay_p95_ms"].is_null());
    assert!(phase["sse"]["delay_p99_ms"].is_null());
    assert!(phase["sse"]["delay_max_ms"].is_null());
    assert!(res["not_captured"]["external_stream_delay"].is_string());

    // Finding #9: hub cpu/rss are null, generator resources sit under generator,
    // workload reflects manifest sizes/seed/effective rpm, and revision_source is generator.
    assert!(phase["cpu"].is_null());
    assert!(phase["rss"].is_null());
    assert!(phase["generator"]["cpu"].is_object() || phase["generator"]["cpu"].is_null());
    assert!(phase["generator"]["rss"].is_object());
    assert!(phase["wal"].is_null());
    assert!(phase["db"].is_null());
    assert_eq!(res["workload"]["tasks"], 4);
    assert_eq!(res["workload"]["notes"], 4);
    assert_eq!(res["workload"]["tasks_per_org"], 2);
    assert_eq!(res["workload"]["notes_per_org"], 2);
    assert_eq!(res["workload"]["seed"], "0x2a");
    assert_eq!(res["workload"]["generator_seed"], "0xbeef");
    assert_eq!(res["workload"]["rate_per_org_rpm"], 120.0);
    assert_eq!(res["meta"]["revision_source"], "generator");
}

#[test]
fn write_file_0600_atomically_replaces_readable_target_with_0600_mode() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("creds.json");
    std::fs::write(&target, b"old-readable-content").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(std::fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o644);
    }

    write_file_0600(&target, b"new-secret-tokens").expect("atomic 0600 overwrite");
    assert_eq!(std::fs::read(&target).unwrap(), b"new-secret-tokens");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "overwritten file must be mode 0600, got {mode:o}");
    }
    let entries: Vec<_> = std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(entries.len(), 1, "no leftover temporary files expected: {entries:?}");
}

#[tokio::test]
async fn early_server_sse_close_increments_disconnects() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    // Finding #11: server closing an SSE stream before stop.cancel() counts as a disconnect.
    let app = Router::new().route(
        "/api/events/stream",
        get(|| async {
            let stream = futures::stream::iter(vec![Ok::<_, std::convert::Infallible>(
                SseEvent::default().event("agent.task.created").data(r#"{"seq":1}"#),
            )]);
            Sse::new(stream)
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    let ct = CancellationToken::new();
    let server_ct = ct.clone();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).with_graceful_shutdown(async move { server_ct.cancelled().await }).await
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let who = Identity {
        label: "a".into(),
        org: DEFAULT_ORG.into(),
        restricted: false,
        token: "tok".into(),
        peer_label: "b".into(),
    };
    let now = Instant::now();
    let stop = CancellationToken::new();
    let rec =
        subscriber_external(client, format!("http://{addr}"), who, now, now + Duration::from_secs(5), stop)
            .await;
    ct.cancel();
    let _ = server.await;

    assert!(rec.open_error.is_none());
    assert_eq!(rec.events, 1);
    assert_eq!(rec.disconnects, 1, "early server EOF must count as a disconnect");
}

#[test]
fn fast_refusals_preserve_response_counts_without_fulfilling_work() {
    use axum::http::StatusCode;
    use bench_mixed::{classify_http_response, registry_outcome};
    let refused =
        classify_http_response(StatusCode::TOO_MANY_REQUESTS, br#"{"error":"organization_limited"}"#);
    assert_eq!(refused, Outcome::Capacity("organization_limited".into()));
    assert_eq!(registry_outcome(&Err(ua_core::UaError::denied("organization_limited", "full"))), refused);
    assert!(matches!(classify_http_response(StatusCode::BAD_GATEWAY, b""), Outcome::Error(_)));
    let mut rec = Recorder::default();
    for (org, outcome) in [("peer", Outcome::Ok), ("starved", refused)] {
        rec.add_offered(org, 100, 0);
        for _ in 0..95 {
            rec.record_full(
                org,
                Op::HttpApiBoard,
                Duration::from_millis(2),
                Duration::ZERO,
                Some(0),
                outcome.clone(),
            );
        }
        for _ in 0..5 {
            rec.record_full(
                org,
                Op::RegTaskAddRestricted,
                Duration::ZERO,
                Duration::ZERO,
                Some(0),
                Outcome::Denied("policy_deny".into()),
            );
        }
        let row = summarize_org_group(&[org.into()], &rec.by_org, &[], 10.0, Some(OrgRole::Victim));
        let useful = if org == "peer" { 95 } else { 0 };
        assert_eq!(row["calls_per_s"], 10.0);
        assert_eq!(row["useful_in_window"], useful);
        assert_eq!(row["fulfilled_in_window"], useful + 5);
        assert_eq!(row["outcomes_by_op"]["http.api.board"]["fulfilled_in_window"], useful);
        assert_eq!(row["capacity_refused"], 95 - useful);
        assert_eq!(row["outcomes_by_op"]["http.api.board"]["capacity_refused"], 95 - useful);
        assert_eq!(row["expected_denials"], 5);
        assert_eq!(row["errors"], 0);
    }
    let role = summarize_org_group(
        &["peer".into(), "starved".into()],
        &rec.by_org,
        &[],
        10.0,
        Some(OrgRole::Victim),
    );
    assert_eq!(role["offered_calls"], 200);
    assert_eq!(role["useful_per_s"], 9.5);
    assert_eq!(role["capacity_refused"], 95);
    assert_eq!(role["fulfilled_in_window"], 105);
}

#[test]
fn writes_require_success_in_the_bucket_and_stream_refusals_stay_visible() {
    let mut rec = Recorder::default();
    rec.add_offered("busy", 8, 1);
    for (idx, op, outcome) in [
        (Some(0), Op::RegTaskAdd, Outcome::Ok),
        (Some(0), Op::HttpTaskCreate, Outcome::Ok),
        (Some(1), Op::RegMemorySave, Outcome::Capacity("writes".into())),
        (Some(1), Op::HttpTaskCreate, Outcome::Error("transport".into())),
        (Some(1), Op::RegTaskAddRestricted, Outcome::Ok),
        (Some(1), Op::RegMemorySaveRestricted, Outcome::Denied("policy_unavailable".into())),
        (None, Op::RegTaskAdd, Outcome::Ok),
    ] {
        let mut worker = Recorder::default();
        worker.record_full("busy", op, Duration::ZERO, Duration::ZERO, idx, outcome);
        rec.merge(worker);
    }
    let streams = [None, Some("429"), Some("403"), Some("transport")]
        .map(|err| StreamRec { open_error: err.map(str::to_owned), ..Default::default() });
    let row = summarize_org_group(
        &["busy".into()],
        &rec.by_org,
        &streams.iter().collect::<Vec<_>>(),
        60.0,
        Some(OrgRole::Burster),
    );
    assert_eq!(row["writes_in_window_by_bucket"], json!({"0":2}));
    assert_eq!(row["offered_calls"], 8);
    assert_eq!(row["dropped_schedule_ticks"], 1);
    assert_eq!(row["calls"], 7);
    assert_eq!(row["completed_in_window"], 6);
    assert_eq!(row["useful_in_window"], 2);
    assert_eq!(row["fulfilled_in_window"], 2);
    assert_eq!(row["unexpected_successes"], 1);
    assert_eq!(row["expected_denials"], 0);
    assert_eq!(row["errors"], 1);
    for key in ["opened", "capacity_refused", "denied", "failed"] {
        assert_eq!(row["sse"][key], 1);
    }
}

#[tokio::test]
async fn capacity_on_board_and_stream_setup_is_counted_once_without_retry() {
    use axum::http::{StatusCode, header::RETRY_AFTER};
    use bench_mixed::{OpCtx, Rng, registry_outcome, run_op, subscriber_local};
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Synthetic transport contract. The registry currently supports a structured
    // denial, so exercise that path too without enabling an admission controller.
    let refusal = Outcome::Capacity("organization_limited".into());
    let details = json!({"resource":"requests", "retry_after_seconds":2});
    let error = ua_core::UaError::denied_with_details("organization_limited", "busy", details);
    assert_eq!(registry_outcome(&Err(error)), refusal);
    let _ = rustls::crypto::ring::default_provider().install_default();
    let requests = Arc::new(AtomicUsize::new(0));
    let seen = requests.clone();
    let app = Router::new().fallback(move || async move {
        seen.fetch_add(1, Ordering::Relaxed);
        (
            StatusCode::TOO_MANY_REQUESTS,
            [(RETRY_AFTER, "2")],
            axum::Json(json!({"error":"organization_limited","resource":"requests","retry_after_seconds":2})),
        )
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let local = app.clone();
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let ctx = OpCtx::External { client: client.clone(), base_url: base_url.clone() };
    let who = build_identities(2).remove(0);
    let result = run_op(&ctx, &who, Op::HttpApiBoard, 0, 0, &mut Rng::new(1)).await;
    let now = Instant::now();
    let external = subscriber_external(
        client,
        base_url,
        who.clone(),
        now,
        now + Duration::from_secs(2),
        CancellationToken::new(),
    )
    .await;
    let internal = subscriber_local(local, who, 0, 1, CancellationToken::new()).await;
    server.abort();
    assert_eq!(result, refusal);
    assert_eq!(requests.load(Ordering::Relaxed), 3);
    let group =
        summarize_org_group(&[DEFAULT_ORG.into()], &BTreeMap::new(), &[&internal, &external], 1.0, None);
    assert_eq!(group["sse"]["capacity_refused"], 2);
    assert_eq!(group["sse"]["opened"], 0);
    assert_eq!(group["sse"]["failed"], 0);
    assert_eq!(group["calls"], 0);
}

#[cfg(unix)]
#[tokio::test]
async fn measured_copy_enforces_only_the_requested_limits() {
    use sha2::{Digest, Sha256};
    use ua_tools::Spend;
    use ua_tools::org_limits::{ORGANIZATION_LIMITED, Work};

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("input.yaml");
    let document = include_str!("../../../../docs/evals/mixed-org-limits.yaml");
    let caller = build_identities(1)[0].caller();
    let reg = builtin_registry();
    for mode in ["off", "on"] {
        std::fs::write(&file, document).unwrap();
        let limits =
            bench_mixed::BenchLimits::snapshot(dir.path(), (mode == "on").then_some(file.as_path())).unwrap();
        // A subsequent edit of the source cannot change the measured settings.
        std::fs::write(&file, "enabled: false\n").unwrap();
        let cfg = Config::for_home(dir.path().join(mode));
        let (hub, lock, evidence) = limits.open(cfg, &caller).unwrap();
        assert!(ua_store::lock::is_served(lock.database()).unwrap());
        let expected = if mode == "on" { document } else { "enabled: false\n" };
        assert_eq!(evidence["intended"], mode);
        assert_eq!(evidence["effective"], mode);
        assert_eq!(evidence["document"], expected);
        assert_eq!(evidence["sha256"], hex::encode(Sha256::digest(expected.as_bytes())));

        // Let the request budget fill, then hold every slot to make the
        // refusal deterministic even on a slow test runner.
        if mode == "on" {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        let mut held = Vec::new();
        for _ in 0..4 {
            let spend = Spend::Work { operation: "held", work: Work::Read };
            held.push(reg.org_permit(&hub, &caller, spend).await.unwrap());
        }
        let result = reg.call(&hub, &caller, "profile_status", json!({})).await;
        if mode == "on" {
            assert_eq!(result.unwrap_err().reason_code(), Some(ORGANIZATION_LIMITED));
        } else {
            result.unwrap();
        }
    }
}

#[tokio::test]
async fn missing_invalid_or_disabled_limits_cannot_make_an_enabled_report() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("input.yaml");
    let snapshot = || bench_mixed::BenchLimits::snapshot(dir.path(), Some(&file));
    assert!(snapshot().is_err());
    let caller = build_identities(1)[0].caller();
    for text in ["enabled: true\n", "enabled: false\n"] {
        std::fs::write(&file, text).unwrap();
        let cfg = Config::for_home(dir.path().join("home"));
        assert!(snapshot().unwrap().open(cfg, &caller).is_err());
    }
}

#[test]
fn checkout_metadata_uses_the_built_tree() {
    let dir = tempfile::tempdir().unwrap();
    let args = parse_run(s(&["--checkout", dir.path().to_str().unwrap(), "--org-limits", "off"])).unwrap();
    assert!(args.org_limits.is_none());
    assert!(bench_mixed::meta(&args, false).is_err());
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git").current_dir(dir.path()).args(args).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    git(&["init", "-q"]);
    let path = dir.path().join("tracked");
    std::fs::write(&path, "one").unwrap();
    git(&["add", "tracked"]);
    git(&[
        "-c",
        "user.name=builder",
        "-c",
        "user.email=builder",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-qm",
        "fixture",
    ]);
    let clean = bench_mixed::meta(&args, false).unwrap();
    assert_eq!(clean["revision"], git(&["rev-parse", "HEAD"]));
    assert_eq!(clean["worktree_dirty"], false);
    std::fs::write(path, "two").unwrap();
    assert_eq!(bench_mixed::meta(&args, false).unwrap()["worktree_dirty"], true);
    let wrong = RunArgs { revision: Some("wrong".into()), ..args };
    assert!(bench_mixed::meta(&wrong, false).is_err());
}
