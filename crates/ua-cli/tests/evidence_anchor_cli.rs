//! End-to-end CLI tests for `ua evidence anchor` and
//! `ua evidence verify-anchor` (`--from-sink`, `--anchor-file`, `--local`).

use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use rusqlite::Connection;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn start_anchor_sink() -> (String, Arc<Mutex<Vec<Value>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let stored: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let st = stored.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            let st = st.clone();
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
                let method = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("");
                if target != "/anchors" {
                    return;
                }
                let (status, resp_body) = if method == "POST" {
                    let rec: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let mut g = st.lock().unwrap();
                    g.push(rec);
                    (201, json!({ "receipt": format!("cli-rcpt-{}", g.len()) }).to_string())
                } else if method == "GET" {
                    let all = st.lock().unwrap().clone();
                    (200, serde_json::to_string(&all).unwrap())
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
    (format!("http://{addr}/anchors"), stored)
}

fn ua_cmd(home: &Path, sink_url: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ua"))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("UA_HOME", home)
        .env("UA_ENFORCE_AUTH", "false")
        .env("UA_LEDGER_ANCHOR_URL", sink_url)
        .env("UA_LOG", "warn")
        .env("NO_COLOR", "1")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_anchor_and_verify_anchor_detect_match_and_divergence() {
    let (sink_url, stored) = start_anchor_sink().await;
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("hub");
    std::fs::create_dir_all(&home).unwrap();

    // Write a ledger event via `ua call task_add`.
    let add = ua_cmd(&home, &sink_url, &["call", "task_add", r#"{"title":"anchor cli test"}"#]);
    assert!(add.status.success(), "stderr: {}", String::from_utf8_lossy(&add.stderr));

    // Publish anchor via `ua evidence anchor`.
    let pub_out = ua_cmd(&home, &sink_url, &["evidence", "anchor"]);
    assert!(
        pub_out.status.success(),
        "anchor failed: stdout={} stderr={}",
        String::from_utf8_lossy(&pub_out.stdout),
        String::from_utf8_lossy(&pub_out.stderr)
    );
    let pub_json: Value = serde_json::from_slice(&pub_out.stdout).unwrap();
    assert_eq!(pub_json["status"], "published", "{pub_json}");
    let from_seq = pub_json["record"]["from_seq"].as_i64().unwrap();
    let to_seq = pub_json["record"]["to_seq"].as_i64().unwrap();

    // Verify from sink -> exit 0, status = match.
    let v_sink = ua_cmd(&home, &sink_url, &["evidence", "verify-anchor", "--from-sink"]);
    assert_eq!(v_sink.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&v_sink.stderr));
    let v_sink_json: Value = serde_json::from_slice(&v_sink.stdout).unwrap();
    assert_eq!(v_sink_json["source"], "sink");
    assert_eq!(v_sink_json["status"], "match");
    assert_eq!(v_sink_json["ok"], true);
    assert_eq!(v_sink_json["verified_from_seq"], from_seq);
    assert_eq!(v_sink_json["verified_to_seq"], to_seq);

    // Verify from out-of-band file -> exit 0, status = match.
    let anchor_file = dir.path().join("anchors.json");
    let raw_anchors = serde_json::to_string_pretty(&*stored.lock().unwrap()).unwrap();
    std::fs::write(&anchor_file, raw_anchors).unwrap();
    let v_file = ua_cmd(
        &home,
        &sink_url,
        &["evidence", "verify-anchor", "--anchor-file", anchor_file.to_str().unwrap()],
    );
    assert_eq!(v_file.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&v_file.stderr));
    let v_file_json: Value = serde_json::from_slice(&v_file.stdout).unwrap();
    assert_eq!(v_file_json["source"], "file");
    assert_eq!(v_file_json["status"], "match");

    // Verify local -> exit 0.
    let v_local = ua_cmd(&home, &sink_url, &["evidence", "verify-anchor", "--local"]);
    assert_eq!(v_local.status.code(), Some(0));

    // Tamper local event_log -> verify-anchor exits 1 with exact (from_seq, to_seq) divergence!
    let conn = Connection::open(home.join("ua.db")).unwrap();
    conn.execute_batch(
        "DROP TRIGGER event_log_no_update; \
         UPDATE event_log SET payload = '{\"tampered\":1}' WHERE seq = 1;",
    )
    .unwrap();
    drop(conn);

    let v_tampered = ua_cmd(&home, &sink_url, &["evidence", "verify-anchor", "--from-sink"]);
    assert_eq!(
        v_tampered.status.code(),
        Some(1),
        "expected exit 1 on divergence: stdout={} stderr={}",
        String::from_utf8_lossy(&v_tampered.stdout),
        String::from_utf8_lossy(&v_tampered.stderr)
    );
    let v_tampered_json: Value = serde_json::from_slice(&v_tampered.stdout).unwrap();
    assert_eq!(v_tampered_json["status"], "diverged");
    assert_eq!(v_tampered_json["ok"], false);
    let divs = v_tampered_json["divergences"].as_array().unwrap();
    assert!(
        divs.iter().any(|d| d["from_seq"] == from_seq && d["to_seq"] == to_seq),
        "expected divergence naming ({from_seq}, {to_seq}), got {v_tampered_json}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_anchor_discard_pending_unsticks_rejected_record_and_ledgers_event() {
    let (sink_url, stored) = start_anchor_sink().await;
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("hub");
    std::fs::create_dir_all(&home).unwrap();

    // Seed an event and publish anchor 1 cleanly.
    let add1 = ua_cmd(&home, &sink_url, &["call", "task_add", r#"{"title":"range 1"}"#]);
    assert!(add1.status.success(), "stderr: {}", String::from_utf8_lossy(&add1.stderr));
    let pub1 = ua_cmd(&home, &sink_url, &["evidence", "anchor"]);
    assert!(pub1.status.success(), "stderr: {}", String::from_utf8_lossy(&pub1.stderr));
    let pub1_json: Value = serde_json::from_slice(&pub1.stdout).unwrap();
    let first_to_seq = pub1_json["record"]["to_seq"].as_i64().unwrap();

    // Seed a second event and attempt to anchor against an unreachable sink so
    // `ledger_anchor_state.pending_record_json` is stuck with a pending record.
    let add2 = ua_cmd(&home, &sink_url, &["call", "task_add", r#"{"title":"stuck pending"}"#]);
    assert!(add2.status.success(), "stderr: {}", String::from_utf8_lossy(&add2.stderr));
    let dead_sink = "http://127.0.0.1:1/anchors";
    let fail_out = ua_cmd(&home, dead_sink, &["evidence", "anchor"]);
    assert_eq!(fail_out.status.code(), Some(1), "expected delivery failure");
    let fail_json: Value = serde_json::from_slice(&fail_out.stdout).unwrap();
    assert_eq!(fail_json["status"], "failed", "{fail_json}");
    let stuck_to_seq = fail_json["record"]["to_seq"].as_i64().unwrap();

    // Seed another event while the old pending record is stuck.
    let add3 = ua_cmd(&home, &sink_url, &["call", "task_add", r#"{"title":"after stuck"}"#]);
    assert!(add3.status.success(), "stderr: {}", String::from_utf8_lossy(&add3.stderr));

    // Discard the stuck pending record explicitly with a reason.
    let discard = ua_cmd(
        &home,
        &sink_url,
        &["evidence", "anchor", "--discard-pending", "--reason", "sink permanently rejected old batch"],
    );
    assert_eq!(
        discard.status.code(),
        Some(0),
        "discard-pending failed: stdout={} stderr={}",
        String::from_utf8_lossy(&discard.stdout),
        String::from_utf8_lossy(&discard.stderr)
    );
    let discard_json: Value = serde_json::from_slice(&discard.stdout).unwrap();
    assert_eq!(discard_json["status"], "discarded", "{discard_json}");
    assert_eq!(discard_json["record"]["to_seq"], stuck_to_seq, "{discard_json}");
    assert_eq!(discard_json["reason"], "sink permanently rejected old batch", "{discard_json}");
    let discard_seq = discard_json["event_seq"].as_i64().unwrap();
    assert!(discard_seq > stuck_to_seq, "{discard_json}");

    // Verify `evidence.anchor.pending_discarded` was appended to `event_log`.
    let conn = Connection::open(home.join("ua.db")).unwrap();
    let payload_str: String = conn
        .query_row(
            "SELECT payload FROM event_log WHERE seq = ?1 AND channel = 'evidence.anchor.pending_discarded'",
            [discard_seq],
            |r| r.get(0),
        )
        .unwrap();
    let payload: Value = serde_json::from_str(&payload_str).unwrap();
    assert_eq!(payload["to_seq"], stuck_to_seq, "{payload}");
    assert_eq!(payload["reason"], "sink permanently rejected old batch", "{payload}");
    drop(conn);

    // Next `ua evidence anchor` rebuilds a single contiguous range from `first_to_seq + 1`
    // through at least `discard_seq` (including the discard event itself) and verifies cleanly!
    let pub2 = ua_cmd(&home, &sink_url, &["evidence", "anchor"]);
    assert_eq!(
        pub2.status.code(),
        Some(0),
        "rebuild anchor failed: stdout={} stderr={}",
        String::from_utf8_lossy(&pub2.stdout),
        String::from_utf8_lossy(&pub2.stderr)
    );
    let pub2_json: Value = serde_json::from_slice(&pub2.stdout).unwrap();
    assert_eq!(pub2_json["status"], "published", "{pub2_json}");
    assert_eq!(pub2_json["record"]["from_seq"], first_to_seq + 1, "{pub2_json}");
    assert!(pub2_json["record"]["to_seq"].as_i64().unwrap() >= discard_seq, "{pub2_json}");
    assert_eq!(stored.lock().unwrap().len(), 2);

    let verify = ua_cmd(&home, &sink_url, &["evidence", "verify-anchor", "--from-sink"]);
    assert_eq!(verify.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&verify.stderr));
    let verify_json: Value = serde_json::from_slice(&verify.stdout).unwrap();
    assert_eq!(verify_json["status"], "match", "{verify_json}");
}
