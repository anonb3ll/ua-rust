//! Off-box ledger range anchors: hashes-only wire format, contiguous range
//! verification, tamper/rewrite detection, non-blocking degradation,
//! `system_doctor` staleness health, and `ua-ingress` policy enforcement
//! (task #2979 / #2899 item 1).

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering},
};
use std::time::Duration;

use secrecy::SecretString;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use ua_core::{ActorKind, Caller, Config, Profile, identity::Transport, time::Clock};
use ua_store::{EventInput, ledger};
use ua_tools::families::ledger_anchor::{
    AnchorPublishOutcome, publish_next, publish_next_with_timeout, verify_from_sink,
};
use ua_tools::{Hub, builtin_registry};

const ANCHOR_SECRET: &str = "Bearer test-anchor-secret-token";
const ANCHOR_PATH_SECRET: &str = "anchor-path-secret-99";

#[derive(Debug, Clone)]
struct CapturedRequest {
    method: String,
    head: String,
    raw_body: String,
}

type PostGate = Arc<Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>>;

struct MockAnchorSink {
    url: String,
    post_status: Arc<AtomicU16>,
    store_on_error: Arc<AtomicBool>,
    store_then_delay_ms: Arc<AtomicUsize>,
    redirect_to: Arc<Mutex<Option<String>>>,
    post_gate: PostGate,
    reverse_get: Arc<AtomicBool>,
    page_size: Arc<AtomicUsize>,
    stuck_cursor: Arc<AtomicBool>,
    stored: Arc<Mutex<Vec<Value>>>,
    requests: Arc<Mutex<Vec<CapturedRequest>>>,
    hit_count: Arc<AtomicUsize>,
}

impl MockAnchorSink {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let post_status = Arc::new(AtomicU16::new(201));
        let store_on_error = Arc::new(AtomicBool::new(false));
        let store_then_delay_ms = Arc::new(AtomicUsize::new(0));
        let redirect_to: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let post_gate: PostGate = Arc::new(Mutex::new(None));
        let reverse_get = Arc::new(AtomicBool::new(false));
        let page_size = Arc::new(AtomicUsize::new(0));
        let stuck_cursor = Arc::new(AtomicBool::new(false));
        let stored: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let requests: Arc<Mutex<Vec<CapturedRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let hit_count = Arc::new(AtomicUsize::new(0));

        let ps = post_status.clone();
        let soe = store_on_error.clone();
        let delay = store_then_delay_ms.clone();
        let redir = redirect_to.clone();
        let gate = post_gate.clone();
        let rev = reverse_get.clone();
        let psz = page_size.clone();
        let stuck = stuck_cursor.clone();
        let st = stored.clone();
        let reqs = requests.clone();
        let hits = hit_count.clone();

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { return };
                let ps = ps.clone();
                let soe = soe.clone();
                let delay = delay.clone();
                let redir = redir.clone();
                let gate = gate.clone();
                let rev = rev.clone();
                let psz = psz.clone();
                let stuck = stuck.clone();
                let st = st.clone();
                let reqs = reqs.clone();
                let hits = hits.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let (head, body) = loop {
                        let Ok(k) = sock.read(&mut chunk).await else { return };
                        if k == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..k]);
                        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf[..end]).into_owned();
                            let lower = head.to_ascii_lowercase();
                            let len = lower
                                .lines()
                                .find_map(|l| l.strip_prefix("content-length:"))
                                .and_then(|v| v.trim().parse::<usize>().ok())
                                .unwrap_or(0);
                            let mut body = buf[end + 4..].to_vec();
                            while body.len() < len {
                                let Ok(k) = sock.read(&mut chunk).await else { break };
                                if k == 0 {
                                    break;
                                }
                                body.extend_from_slice(&chunk[..k]);
                            }
                            break (head, body);
                        }
                    };
                    if head.is_empty() {
                        return;
                    }
                    let first_line = head.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let target = parts.next().unwrap_or("");
                    let (path, query) = target.split_once('?').unwrap_or((target, ""));
                    // Drop stray connections (e.g. local port probes) unanswered,
                    // just like `tests/it/notify.rs`.
                    if path != format!("/anchors/{ANCHOR_PATH_SECRET}") {
                        return;
                    }
                    hits.fetch_add(1, Ordering::SeqCst);
                    let raw_body = String::from_utf8_lossy(&body).into_owned();
                    reqs.lock().unwrap().push(CapturedRequest {
                        method: method.clone(),
                        head: head.clone(),
                        raw_body: raw_body.clone(),
                    });

                    let redirect_loc = redir.lock().unwrap().clone();
                    if let Some(loc) = redirect_loc {
                        let reply = format!(
                            "HTTP/1.1 302 Found\r\nlocation: {loc}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                        );
                        let _ = sock.write_all(reply.as_bytes()).await;
                        let _ = sock.shutdown().await;
                        return;
                    }

                    let (status, resp_body) = if method == "POST" {
                        let maybe_gate = gate.lock().unwrap().take();
                        if let Some((entered, release)) = maybe_gate {
                            entered.notify_one();
                            release.notified().await;
                        }
                        let code = ps.load(Ordering::SeqCst);
                        let d_ms = delay.load(Ordering::SeqCst);
                        if (200..300).contains(&code) {
                            let v: Value = serde_json::from_str(&raw_body).unwrap_or(Value::Null);
                            let rcpt = {
                                let mut guard = st.lock().unwrap();
                                guard.push(v);
                                format!("sink-rcpt-{}", guard.len())
                            };
                            if d_ms > 0 {
                                tokio::time::sleep(Duration::from_millis(d_ms as u64)).await;
                            }
                            (code, json!({ "receipt": rcpt }).to_string())
                        } else {
                            if soe.load(Ordering::SeqCst) {
                                let v: Value = serde_json::from_str(&raw_body).unwrap_or(Value::Null);
                                st.lock().unwrap().push(v);
                            }
                            if d_ms > 0 {
                                tokio::time::sleep(Duration::from_millis(d_ms as u64)).await;
                            }
                            (code, json!({ "error": "sink down" }).to_string())
                        }
                    } else if method == "GET" {
                        let mut anchors = st.lock().unwrap().clone();
                        let after_seq: Option<i64> = query.split('&').find_map(|pair| {
                            pair.strip_prefix("after_seq=").and_then(|v| v.parse::<i64>().ok())
                        });
                        if let Some(after) = after_seq {
                            anchors.retain(|a| a["to_seq"].as_i64().is_some_and(|s| s > after));
                        }
                        if rev.load(Ordering::SeqCst) {
                            anchors.reverse();
                        }
                        let limit = psz.load(Ordering::SeqCst);
                        if limit > 0 {
                            let has_more = anchors.len() > limit;
                            let page: Vec<Value> = anchors.into_iter().take(limit).collect();
                            let next_after_seq = if stuck.load(Ordering::SeqCst) {
                                Some(after_seq.unwrap_or(0))
                            } else if has_more {
                                page.iter().filter_map(|a| a["to_seq"].as_i64()).max()
                            } else {
                                None
                            };
                            (
                                200,
                                json!({
                                    "anchors": page,
                                    "next_after_seq": next_after_seq,
                                    "has_more": has_more || stuck.load(Ordering::SeqCst),
                                })
                                .to_string(),
                            )
                        } else {
                            (200, json!({ "anchors": anchors }).to_string())
                        }
                    } else {
                        (405, String::new())
                    };
                    let reply = format!(
                        "HTTP/1.1 {status} OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = sock.write_all(reply.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        Self {
            url: format!("http://{addr}/anchors/{ANCHOR_PATH_SECRET}"),
            post_status,
            store_on_error,
            store_then_delay_ms,
            redirect_to,
            post_gate,
            reverse_get,
            page_size,
            stuck_cursor,
            stored,
            requests,
            hit_count,
        }
    }
}

fn lead_caller(org_id: &str) -> Caller {
    Caller {
        label: "reviewer-1".into(),
        kind: ActorKind::Agent,
        profile: Profile::Lead,
        enforce_profile: true,
        session_key: Some("rev-key".into()),
        transport: Transport::Mcp,
        org_id: org_id.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn append_sensitive_event(hub: &Hub, tag: &str) {
    let tag = tag.to_string();
    hub.db()
        .write(move |tx| {
            ledger::append(
                tx,
                EventInput::new(
                    ua_core::DEFAULT_ORG,
                    format!("agent.sensitive.channel.{tag}"),
                    json!({ "secret_payload": format!("SENSITIVE_BODY_{tag}"), "note": "never leave box" }),
                )
                .by(format!("sensitive-actor-{tag}")),
            )?;
            Ok(())
        })
        .unwrap();
}

async fn doctor_row(hub: &Hub, who: &Caller) -> Value {
    let reg = builtin_registry();
    let report = reg.call(hub, who, "system_doctor", json!({})).await.unwrap();
    report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["capability"] == "ledger_anchor")
        .cloned()
        .expect("ledger_anchor check present")
}

#[tokio::test]
async fn publish_and_verify_contiguous_ranges_hashes_only_over_wire() {
    let sink = MockAnchorSink::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(dir.path());
    cfg.ledger_anchor_url = Some(sink.url.clone());
    cfg.ledger_anchor_secret = Some(SecretString::from(ANCHOR_SECRET));
    cfg.ledger_anchor_max_attempts = 2;
    cfg.ledger_anchor_max_stale_s = 600;
    let hub = Hub::in_memory(cfg).unwrap();

    // Batch 1.
    append_sensitive_event(&hub, "alpha");
    append_sensitive_event(&hub, "beta");

    let out1 = publish_next(&hub).await.unwrap();
    let rec1 = match out1 {
        AnchorPublishOutcome::Published { record, http_status, sink_receipt, .. } => {
            assert_eq!(http_status, 201);
            assert_eq!(sink_receipt.as_deref(), Some("sink-rcpt-1"));
            record
        }
        other => panic!("expected Published, got {other:?}"),
    };
    assert_eq!(rec1.from_seq, 1);
    assert_eq!(rec1.count, 3); // 2 events + 1 identity.actor.stamped_from marker
    assert_eq!(rec1.first_prev_hash, ledger::GENESIS_HASH);

    // Up to date when no new events arrive.
    assert!(matches!(publish_next(&hub).await.unwrap(), AnchorPublishOutcome::UpToDate { .. }));

    // Batch 2 chains to rec1.head_hash.
    append_sensitive_event(&hub, "gamma");
    let out2 = publish_next(&hub).await.unwrap();
    let rec2 = match out2 {
        AnchorPublishOutcome::Published { record, .. } => record,
        other => panic!("expected Published, got {other:?}"),
    };
    assert_eq!(rec2.from_seq, rec1.to_seq + 1);
    assert_eq!(rec2.count, 1);
    assert_eq!(rec2.first_prev_hash, rec1.head_hash);

    // Inspect raw wire POSTs: ONLY hashes/bounds/count/timestamp left the box; secret header sent.
    let posts: Vec<CapturedRequest> =
        sink.requests.lock().unwrap().iter().filter(|r| r.method == "POST").cloned().collect();
    assert_eq!(posts.len(), 2);
    for req in &posts {
        assert!(
            req.head
                .to_ascii_lowercase()
                .contains(&format!("authorization: {}", ANCHOR_SECRET.to_ascii_lowercase())),
            "missing auth header: {}",
            req.head
        );
        for forbidden in [
            "SENSITIVE_BODY",
            "never leave box",
            "sensitive-actor",
            "agent.sensitive.channel",
            "default",
            "org_id",
            "payload",
            "originator",
            "channel",
        ] {
            assert!(!req.raw_body.contains(forbidden), "wire body leaked {forbidden:?}: {}", req.raw_body);
        }
        let parsed: Value = serde_json::from_str(&req.raw_body).unwrap();
        let mut keys: Vec<&str> = parsed.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "anchored_at",
                "count",
                "first_hash",
                "first_prev_hash",
                "from_seq",
                "head_hash",
                "to_seq",
                "version",
            ]
        );
    }

    // Remote verification through ua-ingress matches both ranges.
    let report = verify_from_sink(&hub).await.unwrap();
    assert!(report.ok, "{report:?}");
    assert_eq!(report.status, "match");
    assert_eq!(report.anchors_checked, 2);
    assert_eq!(report.ranges_matched, 2);
    assert_eq!(report.verified_from_seq, Some(rec1.from_seq));
    assert_eq!(report.verified_to_seq, Some(rec2.to_seq));
    assert_eq!(report.unanchored_tail_events, 0);

    // system_doctor reports LIVE with ZERO network calls and zero secret/path leaks.
    let hits_before_doctor = sink.hit_count.load(Ordering::SeqCst);
    let doc = doctor_row(&hub, &lead_caller(ua_core::DEFAULT_ORG)).await;
    assert_eq!(
        sink.hit_count.load(Ordering::SeqCst),
        hits_before_doctor,
        "system_doctor made a network call!"
    );
    assert_eq!(doc["status"], "LIVE", "{doc}");
    let doc_text = doc.to_string();
    assert!(!doc_text.contains(ANCHOR_SECRET), "doctor leaked secret: {doc}");
    assert!(!doc_text.contains(ANCHOR_PATH_SECRET), "doctor leaked URL path: {doc}");

    // Another organization receives a neutral DORMANT line (no URL/state leak).
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (memory_default_visibility, id, slug, display_name, allowed_profiles, created_at) \
                 VALUES ('org', 'org-b', 'org-b', 'Org B', '[\"lead\"]', '2026-12-12T00:00:00+00:00')",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let other_doc = doctor_row(&hub, &lead_caller("org-b")).await;
    assert_eq!(other_doc["status"], "DORMANT", "{other_doc}");
    assert_eq!(other_doc["detail"], "not available to this organization", "{other_doc}");
}

#[tokio::test]
async fn verify_detects_in_place_tamper_and_full_chain_rewrite() {
    let sink = MockAnchorSink::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(dir.path());
    cfg.ledger_anchor_url = Some(sink.url.clone());
    let hub = Hub::in_memory(cfg.clone()).unwrap();

    append_sensitive_event(&hub, "one");
    let rec1 = match publish_next(&hub).await.unwrap() {
        AnchorPublishOutcome::Published { record, .. } => record,
        other => panic!("expected Published, got {other:?}"),
    };
    append_sensitive_event(&hub, "two");
    let _rec2 = match publish_next(&hub).await.unwrap() {
        AnchorPublishOutcome::Published { record, .. } => record,
        other => panic!("expected Published, got {other:?}"),
    };

    // 1. In-place row tamper in range 1 -> verify_from_sink reports exact (from_seq, to_seq).
    hub.db()
        .write(|tx| {
            tx.execute_batch(
                "DROP TRIGGER event_log_no_update; \
                 UPDATE event_log SET payload = '{\"forged\":true}' WHERE seq = 1;",
            )?;
            Ok(())
        })
        .unwrap();
    let report = verify_from_sink(&hub).await.unwrap();
    assert!(!report.ok);
    assert_eq!(report.status, "diverged");
    assert!(
        report
            .divergences
            .iter()
            .any(|d| d.from_seq == rec1.from_seq && d.to_seq == rec1.to_seq && d.code == "chain_broken"),
        "{report:?}"
    );

    // 2. Full rewrite on a separate DB (locally valid hash chain from genesis, different content)
    //    verified against the same off-box sink -> diverges on range 1 & range 2!
    let dir2 = tempfile::tempdir().unwrap();
    let mut cfg2 = Config::for_home(dir2.path());
    cfg2.ledger_anchor_url = Some(sink.url.clone());
    let rewritten_hub = Hub::in_memory(cfg2).unwrap();
    append_sensitive_event(&rewritten_hub, "rewritten-one");
    append_sensitive_event(&rewritten_hub, "rewritten-two");
    // Local ledger::verify passes on the rewritten hub, yet off-box anchor verification catches it!
    assert!(rewritten_hub.db().read(ledger::verify).unwrap().ok);
    let report2 = verify_from_sink(&rewritten_hub).await.unwrap();
    assert!(!report2.ok);
    assert_eq!(report2.status, "diverged");
    assert!(
        report2.divergences.iter().any(|d| d.from_seq == rec1.from_seq && d.to_seq == rec1.to_seq),
        "{report2:?}"
    );
}

#[tokio::test]
async fn failed_anchor_never_blocks_ledger_writes_and_degrades_doctor() {
    let sink = MockAnchorSink::start().await;
    sink.post_status.store(500, Ordering::SeqCst);

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(dir.path());
    cfg.ledger_anchor_url = Some(sink.url.clone());
    cfg.ledger_anchor_max_attempts = 1;
    let hub = Hub::in_memory(cfg).unwrap();

    append_sensitive_event(&hub, "before-outage");
    let failed = publish_next(&hub).await.unwrap();
    match failed {
        AnchorPublishOutcome::Failed { http_status, attempts, error, .. } => {
            assert_eq!(http_status, Some(500));
            assert_eq!(attempts, 1);
            assert!(error.contains("500"), "{error}");
            assert!(!error.contains(ANCHOR_PATH_SECRET), "error leaked URL path: {error}");
        }
        other => panic!("expected Failed, got {other:?}"),
    }

    // Ledger writes continue completely unblocked!
    append_sensitive_event(&hub, "during-outage");

    // system_doctor immediately reports DEGRADED without touching the network.
    let hits_before = sink.hit_count.load(Ordering::SeqCst);
    let doc = doctor_row(&hub, &lead_caller(ua_core::DEFAULT_ORG)).await;
    assert_eq!(sink.hit_count.load(Ordering::SeqCst), hits_before);
    assert_eq!(doc["status"], "DEGRADED", "{doc}");
    assert!(doc["detail"].as_str().unwrap().contains("1 consecutive failure"), "{doc}");

    // Sink recovers -> publish succeeds and doctor returns to LIVE.
    sink.post_status.store(200, Ordering::SeqCst);
    assert!(matches!(publish_next(&hub).await.unwrap(), AnchorPublishOutcome::Published { .. }));
    let doc_ok = doctor_row(&hub, &lead_caller(ua_core::DEFAULT_ORG)).await;
    assert_eq!(doc_ok["status"], "LIVE", "{doc_ok}");
}

#[tokio::test]
async fn doctor_degrades_on_staleness_bound_and_never_anchored() {
    let sink = MockAnchorSink::start().await;
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("ua.db");

    // 1. Fresh hub with events and NO successful anchor yet -> DEGRADED.
    let mut cfg = Config::for_home(dir.path());
    cfg.ledger_anchor_url = Some(sink.url.clone());
    cfg.ledger_anchor_max_stale_s = 300;
    cfg.clock = Clock::fixed("2026-12-12T10:00:00Z").unwrap();
    let hub = Hub::open(cfg.clone()).unwrap();
    append_sensitive_event(&hub, "initial");
    let doc_never = doctor_row(&hub, &lead_caller(ua_core::DEFAULT_ORG)).await;
    assert_eq!(doc_never["status"], "DEGRADED", "{doc_never}");
    assert!(doc_never["detail"].as_str().unwrap().contains("no successful off-box anchor"), "{doc_never}");

    // Anchor succeeds at T=10:00:00 -> LIVE.
    assert!(matches!(publish_next(&hub).await.unwrap(), AnchorPublishOutcome::Published { .. }));
    let doc_live = doctor_row(&hub, &lead_caller(ua_core::DEFAULT_ORG)).await;
    assert_eq!(doc_live["status"], "LIVE", "{doc_live}");

    // Append an unanchored event and backdate its created_at by 120s (within 300s bound) -> LIVE.
    append_sensitive_event(&hub, "unanchored");
    let unanchored_seq: i64 =
        hub.db().read(|c| Ok(c.query_row("SELECT MAX(seq) FROM event_log", [], |r| r.get(0))?)).unwrap();
    hub.db()
        .write(move |tx| {
            tx.execute_batch("DROP TRIGGER event_log_no_update;")?;
            tx.execute(
                "UPDATE event_log SET created_at = '2026-12-12T09:58:00+00:00' WHERE seq = ?1",
                [unanchored_seq],
            )?;
            Ok(())
        })
        .unwrap();
    let doc_within = doctor_row(&hub, &lead_caller(ua_core::DEFAULT_ORG)).await;
    assert_eq!(doc_within["status"], "LIVE", "{doc_within}");
    assert!(doc_within["detail"].as_str().unwrap().contains("within 300s staleness bound"), "{doc_within}");
    drop(hub);

    // Advance clock to T=10:10:00 (oldest unanchored is 720s old > 300s bound) -> DEGRADED.
    let mut cfg_late = Config::for_home(dir.path());
    cfg_late.db_path = Some(db_path);
    cfg_late.ledger_anchor_url = Some(sink.url.clone());
    cfg_late.ledger_anchor_max_stale_s = 300;
    cfg_late.clock = Clock::fixed("2026-12-12T10:10:00Z").unwrap();
    let hub_late = Hub::open(cfg_late).unwrap();
    let doc_stale = doctor_row(&hub_late, &lead_caller(ua_core::DEFAULT_ORG)).await;
    assert_eq!(doc_stale["status"], "DEGRADED", "{doc_stale}");
    assert!(doc_stale["detail"].as_str().unwrap().contains("stale:"), "{doc_stale}");
    assert!(doc_stale["detail"].as_str().unwrap().contains("exceeds 300s bound"), "{doc_stale}");
}

#[tokio::test]
async fn ingress_policy_refuses_cloud_metadata_cleartext_secret_and_redirects() {
    // 1. Cloud metadata IP refused by ua-ingress OperatorConfigured policy.
    let dir1 = tempfile::tempdir().unwrap();
    let mut cfg1 = Config::for_home(dir1.path());
    cfg1.ledger_anchor_url = Some("http://169.254.169.254/anchors".into());
    cfg1.ledger_anchor_max_attempts = 1;
    let hub1 = Hub::in_memory(cfg1).unwrap();
    append_sensitive_event(&hub1, "meta");
    match publish_next(&hub1).await.unwrap() {
        AnchorPublishOutcome::Failed { error, .. } => {
            assert!(error.contains("address refused"), "{error}");
        }
        other => panic!("expected Failed on cloud metadata IP, got {other:?}"),
    }

    // 2. Plain http to non-loopback host with secret is refused early and degrades doctor.
    let dir2 = tempfile::tempdir().unwrap();
    let mut cfg2 = Config::for_home(dir2.path());
    cfg2.ledger_anchor_url = Some("http://anchor.example.com/anchors".into());
    cfg2.ledger_anchor_secret = Some(SecretString::from(ANCHOR_SECRET));
    let hub2 = Hub::in_memory(cfg2).unwrap();
    append_sensitive_event(&hub2, "cleartext");
    let err = publish_next(&hub2).await.unwrap_err();
    assert!(err.to_string().contains("plain http"), "{err}");
    let doc2 = doctor_row(&hub2, &lead_caller(ua_core::DEFAULT_ORG)).await;
    assert_eq!(doc2["status"], "DEGRADED", "{doc2}");

    // 3. Redirects are NOT followed (max_redirects = 0), so secrets never leak to a redirect target.
    let sink = MockAnchorSink::start().await;
    let other_sink = MockAnchorSink::start().await;
    *sink.redirect_to.lock().unwrap() = Some(other_sink.url.clone());

    let dir3 = tempfile::tempdir().unwrap();
    let mut cfg3 = Config::for_home(dir3.path());
    cfg3.ledger_anchor_url = Some(sink.url.clone());
    cfg3.ledger_anchor_secret = Some(SecretString::from(ANCHOR_SECRET));
    cfg3.ledger_anchor_max_attempts = 1;
    let hub3 = Hub::in_memory(cfg3).unwrap();
    append_sensitive_event(&hub3, "redir");
    match publish_next(&hub3).await.unwrap() {
        AnchorPublishOutcome::Failed { http_status, .. } => {
            assert_eq!(http_status, Some(302));
        }
        other => panic!("expected Failed(302), got {other:?}"),
    }
    assert_eq!(
        other_sink.hit_count.load(Ordering::SeqCst),
        0,
        "redirect target must never receive anchor request or secret header"
    );
}

#[tokio::test]
async fn lost_reply_after_sink_store_resends_exact_range_and_verifies_match() {
    let sink = MockAnchorSink::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(dir.path());
    cfg.ledger_anchor_url = Some(sink.url.clone());
    cfg.ledger_anchor_max_attempts = 1;
    let hub = Hub::in_memory(cfg).unwrap();

    // Batch 1 arrives. Sink stores the record, then returns 500 (lost/failed reply after store).
    append_sensitive_event(&hub, "b1-a");
    append_sensitive_event(&hub, "b1-b");
    sink.post_status.store(500, Ordering::SeqCst);
    sink.store_on_error.store(true, Ordering::SeqCst);
    let first_record = match publish_next(&hub).await.unwrap() {
        AnchorPublishOutcome::Failed { record, http_status, .. } => {
            assert_eq!(http_status, Some(500));
            record
        }
        other => panic!("expected Failed on 500-after-store, got {other:?}"),
    };
    assert_eq!(sink.stored.lock().unwrap().len(), 1, "sink persisted the first record");

    // More events arrive before the next publish attempt.
    append_sensitive_event(&hub, "b2-a");
    append_sensitive_event(&hub, "b2-b");

    // Sink recovers. Next publish MUST resend the exact in-flight range (k, n), not (k, n+m).
    sink.post_status.store(201, Ordering::SeqCst);
    sink.store_on_error.store(false, Ordering::SeqCst);
    let resent = match publish_next(&hub).await.unwrap() {
        AnchorPublishOutcome::Published { record, .. } => record,
        other => panic!("expected Published on retry, got {other:?}"),
    };
    assert_eq!(resent.from_seq, first_record.from_seq);
    assert_eq!(resent.to_seq, first_record.to_seq);
    assert!(resent.same_range_hashes(&first_record), "retry must resend exact range");

    // Verifying immediately after the resend must report match (duplicate deduped, tail unanchored).
    let mid_verify = verify_from_sink(&hub).await.unwrap();
    assert!(mid_verify.ok, "verify after resend must match, got {mid_verify:?}");
    assert_eq!(mid_verify.status, "match");
    assert_eq!(mid_verify.unanchored_tail_events, 2);

    // Next publish advances cleanly to cover the newly arrived events (n+1, n+m).
    let next_rec = match publish_next(&hub).await.unwrap() {
        AnchorPublishOutcome::Published { record, .. } => record,
        other => panic!("expected Published for batch 2, got {other:?}"),
    };
    assert_eq!(next_rec.from_seq, first_record.to_seq + 1);
    assert_eq!(next_rec.first_prev_hash, first_record.head_hash);

    let final_verify = verify_from_sink(&hub).await.unwrap();
    assert!(final_verify.ok, "final verify must match, got {final_verify:?}");
    assert_eq!(final_verify.status, "match");
    assert_eq!(final_verify.unanchored_tail_events, 0);
}

#[tokio::test]
async fn timeout_after_sink_store_resends_exact_range_and_verifies_match() {
    let sink = MockAnchorSink::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(dir.path());
    cfg.ledger_anchor_url = Some(sink.url.clone());
    cfg.ledger_anchor_max_attempts = 1;
    let hub = Hub::in_memory(cfg).unwrap();

    // Batch 1 arrives. Sink persists the record, then stalls longer than the HTTP timeout.
    append_sensitive_event(&hub, "t1-a");
    append_sensitive_event(&hub, "t1-b");
    sink.post_status.store(201, Ordering::SeqCst);
    sink.store_then_delay_ms.store(600, Ordering::SeqCst);
    let timed_out_rec = match publish_next_with_timeout(&hub, Duration::from_millis(150)).await.unwrap() {
        AnchorPublishOutcome::Failed { record, http_status, error, .. } => {
            assert_eq!(http_status, None);
            assert!(error.contains("timed out"), "{error}");
            record
        }
        other => panic!("expected Failed on timeout-after-store, got {other:?}"),
    };
    assert_eq!(sink.stored.lock().unwrap().len(), 1, "sink persisted the timed-out record");

    // More events arrive before the retry tick.
    append_sensitive_event(&hub, "t2-a");
    append_sensitive_event(&hub, "t2-b");

    // Sink responds normally again. Next publish MUST resend the exact timed-out range.
    sink.store_then_delay_ms.store(0, Ordering::SeqCst);
    let resent = match publish_next(&hub).await.unwrap() {
        AnchorPublishOutcome::Published { record, .. } => record,
        other => panic!("expected Published on post-timeout retry, got {other:?}"),
    };
    assert!(resent.same_range_hashes(&timed_out_rec), "expected {timed_out_rec:?}, got {resent:?}");

    let mid_verify = verify_from_sink(&hub).await.unwrap();
    assert!(mid_verify.ok, "verify after post-timeout resend must match: {mid_verify:?}");
    assert_eq!(mid_verify.status, "match");
    assert_eq!(mid_verify.unanchored_tail_events, 2);

    // Subsequent publish covers the newly arrived events contiguously.
    let batch2 = match publish_next(&hub).await.unwrap() {
        AnchorPublishOutcome::Published { record, .. } => record,
        other => panic!("expected Published for batch 2, got {other:?}"),
    };
    assert_eq!(batch2.from_seq, timed_out_rec.to_seq + 1);
    assert_eq!(batch2.first_prev_hash, timed_out_rec.head_hash);

    let final_verify = verify_from_sink(&hub).await.unwrap();
    assert!(final_verify.ok, "final verify must match: {final_verify:?}");
    assert_eq!(final_verify.status, "match");
    assert_eq!(final_verify.unanchored_tail_events, 0);
}

#[tokio::test]
async fn concurrent_publishers_serialize_via_claim_and_recover_after_lease_expiry() {
    let sink = MockAnchorSink::start().await;
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("shared-anchor.db");

    let mut cfg_serve = Config::for_home(dir.path());
    cfg_serve.db_path = Some(db_path.clone());
    cfg_serve.ledger_anchor_url = Some(sink.url.clone());
    cfg_serve.ledger_anchor_max_attempts = 1;
    let hub_serve = Arc::new(Hub::open(cfg_serve).unwrap());

    let mut cfg_cli = Config::for_home(dir.path());
    cfg_cli.db_path = Some(db_path.clone());
    cfg_cli.ledger_anchor_url = Some(sink.url.clone());
    cfg_cli.ledger_anchor_max_attempts = 1;
    let hub_cli = Hub::open(cfg_cli).unwrap();

    append_sensitive_event(&hub_serve, "c1-a");
    append_sensitive_event(&hub_serve, "c1-b");

    // Gate the first POST inside the mock sink so `hub_cli` races against an in-flight `hub_serve`.
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    *sink.post_gate.lock().unwrap() = Some((entered.clone(), release.clone()));

    let serve_ref = hub_serve.clone();
    let serve_task = tokio::spawn(async move { publish_next(&serve_ref).await.unwrap() });
    entered.notified().await;

    // While `hub_serve` is mid-POST, more events arrive and `hub_cli` tries to publish.
    append_sensitive_event(&hub_cli, "c2-a");
    append_sensitive_event(&hub_cli, "c2-b");
    match publish_next(&hub_cli).await.unwrap() {
        AnchorPublishOutcome::InProgress { claim_expires_at } => {
            assert!(!claim_expires_at.is_empty());
        }
        other => panic!("expected InProgress while serve holds claim, got {other:?}"),
    }
    assert_eq!(sink.hit_count.load(Ordering::SeqCst), 1, "CLI must not POST while serve holds claim");

    // Release `hub_serve`; it records batch 1 cleanly.
    release.notify_one();
    let rec1 = match serve_task.await.unwrap() {
        AnchorPublishOutcome::Published { record, .. } => record,
        other => panic!("expected Published from serve_task, got {other:?}"),
    };

    // Now `hub_cli` publishes batch 2 cleanly after batch 1.
    let rec2 = match publish_next(&hub_cli).await.unwrap() {
        AnchorPublishOutcome::Published { record, .. } => record,
        other => panic!("expected Published from CLI after serve released, got {other:?}"),
    };
    assert_eq!(rec2.from_seq, rec1.to_seq + 1);
    assert_eq!(rec2.first_prev_hash, rec1.head_hash);

    // Simulate a crashed publisher leaving an expired claim + pending record (rec3) after sink stored it.
    append_sensitive_event(&hub_cli, "c3-a");
    let crashed_rec = match hub_cli
        .db()
        .write(|tx| {
            ua_store::ledger_anchor::claim_next_anchor(
                tx,
                "crashed-owner",
                "2020-01-01T00:00:00+00:00",
                "2020-01-01T00:05:00+00:00",
            )
        })
        .unwrap()
    {
        ua_store::ledger_anchor::AnchorClaim::Claimed(r) => r,
        other => panic!("expected Claimed for crashed_rec, got {other:?}"),
    };
    // Sink already received crashed_rec before the crash, and another event arrives after.
    sink.stored.lock().unwrap().push(serde_json::to_value(&crashed_rec).unwrap());
    append_sensitive_event(&hub_cli, "c4-a");

    // Recovery publisher sees the expired claim, takes over, and resends `crashed_rec` verbatim.
    let recovered = match publish_next(&hub_cli).await.unwrap() {
        AnchorPublishOutcome::Published { record, .. } => record,
        other => panic!("expected Published after expired lease takeover, got {other:?}"),
    };
    assert!(recovered.same_range_hashes(&crashed_rec));

    // Final publish anchors c4-a and verification passes across the entire history.
    assert!(matches!(publish_next(&hub_cli).await.unwrap(), AnchorPublishOutcome::Published { .. }));
    let report = verify_from_sink(&hub_cli).await.unwrap();
    assert!(report.ok, "verify across concurrent + crash-recovered anchors must match: {report:?}");
    assert_eq!(report.status, "match");
    assert_eq!(report.unanchored_tail_events, 0);
}

#[tokio::test]
async fn verify_from_sink_paginates_with_after_seq_and_accepts_newest_first_order() {
    let sink = MockAnchorSink::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(dir.path());
    cfg.ledger_anchor_url = Some(sink.url.clone());
    cfg.ledger_anchor_max_attempts = 1;
    let hub = Hub::in_memory(cfg).unwrap();

    // Publish 3 distinct contiguous anchor ranges.
    for batch in ["p1", "p2", "p3"] {
        append_sensitive_event(&hub, batch);
        assert!(matches!(publish_next(&hub).await.unwrap(), AnchorPublishOutcome::Published { .. }));
    }
    assert_eq!(sink.stored.lock().unwrap().len(), 3);

    // 1. Paginated sink (1 anchor per GET with `next_after_seq` / `after_seq` query).
    sink.page_size.store(1, Ordering::SeqCst);
    let hits_before = sink.hit_count.load(Ordering::SeqCst);
    let paginated = verify_from_sink(&hub).await.unwrap();
    let gets_used = sink.hit_count.load(Ordering::SeqCst) - hits_before;
    assert_eq!(gets_used, 3, "paginated fetch should issue 3 GET requests across 3 single-record pages");
    assert!(paginated.ok, "paginated verify must match: {paginated:?}");
    assert_eq!(paginated.status, "match");
    assert_eq!(paginated.anchors_checked, 3);
    assert_eq!(paginated.unanchored_tail_events, 0);

    // 2. Non-advancing cursor must fail closed (never loop forever).
    sink.stuck_cursor.store(true, Ordering::SeqCst);
    let stuck_err = verify_from_sink(&hub).await.unwrap_err();
    assert!(
        stuck_err.to_string().contains("advance") || stuck_err.to_string().contains("pagination"),
        "expected fail-closed pagination error, got: {stuck_err}"
    );
    sink.stuck_cursor.store(false, Ordering::SeqCst);

    // 3. Newest-first sink response verifies cleanly without false `anchor_order_mismatch`.
    sink.page_size.store(0, Ordering::SeqCst);
    sink.reverse_get.store(true, Ordering::SeqCst);
    let newest_first = verify_from_sink(&hub).await.unwrap();
    assert!(newest_first.ok, "newest-first sink order must verify cleanly: {newest_first:?}");
    assert_eq!(newest_first.status, "match");
    assert_eq!(newest_first.anchors_checked, 3);
    assert!(newest_first.divergences.is_empty(), "{newest_first:?}");
}

#[tokio::test]
async fn doctor_reports_degraded_on_db_read_error_and_clears_error_on_up_to_date() {
    let sink = MockAnchorSink::start().await;
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("ua.db");

    // 1. Anchor all existing events -> LIVE.
    let mut cfg = Config::for_home(dir.path());
    cfg.db_path = Some(db_path.clone());
    cfg.ledger_anchor_url = Some(sink.url.clone());
    cfg.ledger_anchor_max_attempts = 1;
    let hub = Hub::open(cfg).unwrap();
    append_sensitive_event(&hub, "initial");
    assert!(matches!(publish_next(&hub).await.unwrap(), AnchorPublishOutcome::Published { .. }));
    assert_eq!(doctor_row(&hub, &lead_caller(ua_core::DEFAULT_ORG)).await["status"], "LIVE");
    drop(hub);

    // 2. Break config temporarily (plain http remote + secret) and run publish_next -> records failure (DEGRADED).
    let mut bad_cfg = Config::for_home(dir.path());
    bad_cfg.db_path = Some(db_path.clone());
    bad_cfg.ledger_anchor_url = Some("http://anchor.example.com/anchors".into());
    bad_cfg.ledger_anchor_secret = Some(SecretString::from(ANCHOR_SECRET));
    let bad_hub = Hub::open(bad_cfg).unwrap();
    assert!(publish_next(&bad_hub).await.is_err());
    drop(bad_hub);

    // 3. Fix config while 0 new events exist. `publish_next` returns UpToDate AND clears the stale error -> LIVE.
    let mut fixed_cfg = Config::for_home(dir.path());
    fixed_cfg.db_path = Some(db_path.clone());
    fixed_cfg.ledger_anchor_url = Some(sink.url.clone());
    fixed_cfg.ledger_anchor_max_attempts = 1;
    let fixed_hub = Hub::open(fixed_cfg).unwrap();
    assert_eq!(
        doctor_row(&fixed_hub, &lead_caller(ua_core::DEFAULT_ORG)).await["status"],
        "DEGRADED",
        "stale error is still visible before next publish_next"
    );
    assert!(matches!(publish_next(&fixed_hub).await.unwrap(), AnchorPublishOutcome::UpToDate { .. }));
    let doc_recovered = doctor_row(&fixed_hub, &lead_caller(ua_core::DEFAULT_ORG)).await;
    assert_eq!(
        doc_recovered["status"], "LIVE",
        "UpToDate after fixing config must clear stale last_error: {doc_recovered}"
    );

    // 4. Corrupt `ledger_anchor_state` schema so `doctor_facts(c)` returns Err -> doctor MUST report DEGRADED, never LIVE.
    fixed_hub
        .db()
        .write(|tx| {
            tx.execute_batch(
                "DROP TABLE ledger_anchor_state; CREATE TABLE ledger_anchor_state (broken INTEGER);",
            )?;
            Ok(())
        })
        .unwrap();
    let doc_db_err = doctor_row(&fixed_hub, &lead_caller(ua_core::DEFAULT_ORG)).await;
    assert_eq!(
        doc_db_err["status"], "DEGRADED",
        "database error reading ledger_anchor_state must report DEGRADED, never LIVE: {doc_db_err}"
    );
}
