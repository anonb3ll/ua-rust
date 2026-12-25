//! What a first run sees on the terminal and on disk (tasks #3313, #3315):
//! a closed stdout pipe ends a command quietly, logs to a pipe carry no ANSI
//! colour, and a home `ua serve` creates is owner-only.

#![cfg(unix)]

use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

fn ua(home: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_ua"));
    c.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home.parent().unwrap())
        .env("UA_HOME", home);
    c
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

/// `ua tools --names | head`: the reader is gone before the first line.
#[test]
fn a_closed_stdout_pipe_ends_the_command_quietly() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("hub-home");
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let out = ua(&home).args(["tools", "--names"]).stdout(writer).stderr(Stdio::piped()).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    // 141 = 128 + SIGPIPE, as a shell reports it: quiet, but not success,
    // so a failing command under `set -o pipefail` is still seen.
    assert_eq!(out.status.code(), Some(141), "status={:?} stderr={stderr}", out.status);
    assert!(!stderr.contains("panicked") && !stderr.contains("Broken pipe"), "{stderr}");
}

/// A fresh `ua serve` with stderr on a pipe: plain log lines, an owner-only
/// home and database, and a token warning that needs no restart.
#[test]
fn serve_on_a_fresh_home_logs_plain_text_and_keeps_its_files_owner_only() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("hub-home");
    let mut started = None;
    for attempt in 1..=5 {
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let mut child = ua(&home)
            .arg("serve")
            .env("UA_BIND", format!("127.0.0.1:{port}"))
            .env("UA_LOG", "info")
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
        let ready = rx.recv_timeout(Duration::from_secs(30)).is_ok();
        if ready {
            started = Some((child, reader));
            break;
        }
        let _ = child.kill();
        let _ = child.wait();
        let lines = reader.join().unwrap().join("\n");
        if attempt < 5 && lines.contains("Address already in use") {
            continue;
        }
        panic!("hub failed to start:\n{lines}");
    }
    let (mut child, reader) = started.unwrap();

    assert_eq!(mode(&home), 0o700, "home");
    for f in ["ua.db", "ua.db-wal", "ua.db-shm"] {
        let p = home.join(f);
        if f == "ua.db" || p.exists() {
            assert_eq!(mode(&p), 0o600, "{f}");
        }
    }

    let _ = Command::new("kill").args(["-TERM", &child.id().to_string()]).status();
    let _ = child.wait();
    let lines = reader.join().unwrap();
    let joined = lines.join("\n");
    assert!(!joined.contains('\u{1b}'), "ANSI escapes in piped logs:\n{joined}");
    assert!(
        joined.contains("no tokens are configured") && joined.contains("without a restart"),
        "token warning:\n{joined}"
    );
}
