//! `UA_LOG_FORMAT=text|json` CLI startup & formatting integration tests
//! (task #3022, slice S1).

use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[test]
fn invalid_ua_log_format_fails_closed() {
    for bad in ["xml", "pretty", "yaml"] {
        let home = tempfile::tempdir().unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_ua"))
            .arg("tools")
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", home.path())
            .env("UA_HOME", home.path())
            .env("UA_LOG_FORMAT", bad)
            .output()
            .unwrap();
        assert!(!out.status.success(), "UA_LOG_FORMAT={bad:?} should fail closed");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("UA_LOG_FORMAT") && stderr.contains("text") && stderr.contains("json"),
            "UA_LOG_FORMAT={bad:?} stderr={stderr:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn ua_log_format_json_emits_valid_json_lines_on_stderr() {
    let home = tempfile::tempdir().unwrap();
    let mut started_child = None;
    for attempt in 1..=5 {
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let mut child = Command::new(env!("CARGO_BIN_EXE_ua"))
            .arg("serve")
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", home.path())
            .env("UA_HOME", home.path())
            .env("UA_BIND", format!("127.0.0.1:{port}"))
            .env("UA_ENFORCE_AUTH", "false")
            .env("UA_LOG", "info")
            .env("UA_LOG_FORMAT", "json")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (tx, rx) = mpsc::channel::<()>();
        let stderr = child.stderr.take().unwrap();
        let reader = std::thread::spawn(move || {
            let mut lines = Vec::new();
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if line.contains("hub listening") {
                    let _ = tx.send(());
                }
                lines.push(line);
            }
            lines
        });
        match rx.recv_timeout(Duration::from_secs(30)) {
            Ok(()) => {
                started_child = Some((child, reader));
                break;
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let lines = reader.join().unwrap();
                let joined = lines.join("\n");
                if attempt < 5 && joined.contains("Address already in use") {
                    continue;
                }
                panic!("hub failed to start with UA_LOG_FORMAT=json:\n{joined}");
            }
        }
    }
    let (mut child, reader) = started_child.unwrap();

    let status = Command::new("kill").args(["-TERM", &child.id().to_string()]).status().unwrap();
    assert!(status.success());
    let deadline = Instant::now() + Duration::from_secs(20);
    let exit = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("hub did not exit after SIGTERM");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let lines = reader.join().unwrap();
    assert!(exit.success(), "exit={exit:?}\n{}", lines.join("\n"));
    let non_empty: Vec<&String> = lines.iter().filter(|l| !l.trim().is_empty()).collect();
    assert!(!non_empty.is_empty(), "expected JSON log lines on stderr");

    let mut saw_listening = false;
    let mut saw_shutdown = false;
    for line in &non_empty {
        let v: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("stderr line is not valid JSON ({e}): {line:?}"));
        assert!(v.is_object(), "expected JSON object: {line:?}");
        assert!(v.get("level").is_some(), "missing level field: {line:?}");
        assert!(v.get("fields").is_some(), "missing fields object: {line:?}");
        if v["fields"]["message"].as_str() == Some("hub listening") {
            saw_listening = true;
        }
        if v["fields"]["message"].as_str() == Some("shutting down: draining connections and background tasks")
        {
            saw_shutdown = true;
        }
    }
    assert!(saw_listening, "expected a JSON log line with message 'hub listening': {non_empty:?}");
    assert!(saw_shutdown, "expected a JSON log line for graceful shutdown after SIGTERM: {non_empty:?}");
}
