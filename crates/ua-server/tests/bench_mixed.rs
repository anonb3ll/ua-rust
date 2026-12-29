//! Unit and loopback-socket tests for `examples/bench_mixed.rs` (#3401 S1).
//!
//! Exercises CLI parsing, multi-org identity generation, paced schedule math,
//! noisy-neighbor role aggregation, 30 s plateau bucket calculation, a tiny
//! 3-org in-process paced + burst run, and `seed-db` + `--target-url` external
//! HTTP+SSE execution over a real TCP loopback socket — with zero benchmark
//! load runs.

#[path = "../examples/bench_mixed.rs"]
#[allow(dead_code)]
mod bench_mixed;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bench_mixed::{
    BucketRec, Op, OrgRole, OrgSummaryRec, Outcome, Recorder, RunArgs, SeedDbArgs, StreamRec,
    assign_org_roles, bench_config, build_buckets_json, build_identities, compute_scheduled_latency,
    org_name, paced_org_interval, paced_phase_offset, parse_run, parse_seed_db, run, run_external,
    seed_db_command, summarize_org_group, summary_markdown,
};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use ua_core::DEFAULT_ORG;
use ua_server::AppState;
use ua_tools::{Hub, builtin_registry};

fn s(items: &[&str]) -> impl Iterator<Item = String> {
    items.iter().map(|v| (*v).to_string()).collect::<Vec<_>>().into_iter()
}

#[test]
fn parse_run_and_seed_db_validate_flags() {
    let parsed = parse_run(s(&[
        "--orgs",
        "1,5,10,15,20,30",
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
    assert_eq!(parsed.orgs, vec![1, 5, 10, 15, 20, 30]);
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

    // Reject mismatched external flags and invalid rates.
    assert!(parse_run(s(&["--target-url", "http://127.0.0.1:8765"])).is_err());
    assert!(parse_run(s(&["--credentials-file", "creds.json"])).is_err());
    assert!(parse_run(s(&["--rate-per-org", "0"])).is_err());
    assert!(parse_run(s(&["--rate-per-org", "-10"])).is_err());
    assert!(parse_run(s(&["--orgs", "0"])).is_err());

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
fn paced_schedule_staggers_orgs_and_measures_scheduled_latency() {
    let interval = paced_org_interval(120.0);
    assert_eq!(interval, Duration::from_millis(500));

    let offsets: Vec<u128> = (0..10).map(|i| paced_phase_offset(i, 10, interval).as_millis()).collect();
    assert_eq!(offsets, vec![0, 50, 100, 150, 200, 250, 300, 350, 400, 450]);

    let scheduled = Instant::now();
    let completed = scheduled + Duration::from_millis(85);
    assert_eq!(compute_scheduled_latency(scheduled, completed), Duration::from_millis(85));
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
    let s_burst =
        StreamRec { org: "org-4".into(), events: 50, gaps: 1, delays_ms: vec![200], ..Default::default() };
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

    assert_eq!(b_json["role"], "burster");
    assert_eq!(b_json["org_count"], 1);
    assert_eq!(b_json["calls"], 1);
    assert_eq!(b_json["errors"], 1);
    assert_eq!(b_json["sse"]["gaps"], 1);

    // Plateau degradation check: early 60s = 40 calls / 30s bucket, late 180s = 30 calls / 30s bucket => +25% drop.
    let mut buckets: BTreeMap<u64, BucketRec> = BTreeMap::new();
    for idx in 0..8u64 {
        let count = if idx < 2 { 40 } else { 30 };
        buckets.insert(idx, BucketRec { lat_us: vec![10_000; count], errors: 0 });
    }
    let (rows, deg) = build_buckets_json(&buckets, 30, 240.0);
    assert_eq!(rows.len(), 8);
    assert_eq!(deg, Some(25.0));

    // Empty org summary stays well-formed.
    let empty: BTreeMap<String, OrgSummaryRec> = BTreeMap::new();
    let e_json = summarize_org_group(&bursters, &empty, &[], 10.0, Some(OrgRole::Burster));
    assert_eq!(e_json["calls"], 0);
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
    assert_eq!(phase["burst_orgs"], 1);
    assert_eq!(phase["totals"]["errors"], 0, "unexpected errors: {}", phase["totals"]);
    assert!(phase["totals"]["calls"].as_u64().unwrap_or(0) > 0);
    assert_eq!(phase["roles"]["victim"]["org_count"], 2);
    assert_eq!(phase["roles"]["burster"]["org_count"], 1);
    assert!(phase["roles"]["victim"]["offered_calls"].as_u64().unwrap_or(0) > 0);
    assert!(phase["roles"]["burster"]["calls"].as_u64().unwrap_or(0) > 0);
    assert_eq!(phase["by_org"].as_object().unwrap().len(), 3);
    assert_eq!(phase["sse"]["open_errors"].as_array().unwrap().len(), 0);

    let md = summary_markdown(&res);
    assert!(md.contains("role breakdown (noisy-neighbor)"), "{md}");
    assert!(md.contains("| victim |"), "{md}");
    assert!(md.contains("| burster |"), "{md}");
}

#[tokio::test]
async fn seed_db_and_external_http_sse_driver_work_over_real_tcp_socket() {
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
    assert!(db_path.exists());
    assert!(policy_path.exists());
    assert!(creds_path.exists());

    // Start a real TCP HTTP+SSE server using the seeded DB and policy.
    let ids = build_identities(2);
    let cfg = bench_config(dir.path(), &db_path, &policy_path, &ids);
    let hub = Hub::open(cfg).expect("open seeded hub");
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
    let run_args = RunArgs {
        orgs: vec![2],
        orgs_explicit: true,
        clients_per_org: 2,
        rate_per_org_rpm: Some(240.0),
        sse_per_org: 1,
        duration_s: 1,
        warmup_s: 0,
        bucket_s: 1,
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
    assert_eq!(phase["totals"]["errors"], 0, "external errors: {}", phase["totals"]);
    assert!(phase["totals"]["calls"].as_u64().unwrap_or(0) > 0);
    assert_eq!(phase["sse"]["subscribers"], 2);
    assert_eq!(phase["sse"]["open_errors"].as_array().unwrap().len(), 0);
    assert!(phase["wal"].is_null());
    assert!(phase["db"].is_null());
    assert!(
        res["workload"]["transport"].as_str().unwrap_or_default().contains("external HTTP+SSE"),
        "{}",
        res["workload"]["transport"]
    );
    assert!(res["not_captured"]["server_host_metrics"].is_string());
}
