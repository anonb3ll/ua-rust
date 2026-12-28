//! Only the test process owns this worker. No live supervisor or PID lookup.
#[path = "../../examples/factory_effect_sink/sink.rs"]
mod sink;

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Re-enter this test executable as a disposable worker. The pipe holds back
/// the receipt until the parent allows delivery. Losing the parent closes it.
#[test]
#[ignore = "child process for the interruption drill"]
fn release_worker() {
    let Ok(head) = std::env::var("FIXTURE_HEAD") else { return };
    let run = std::env::var("FIXTURE_RUN").unwrap();
    let attempt = std::env::var("FIXTURE_ATTEMPT").unwrap();
    let fence = std::env::var("FIXTURE_FENCE").unwrap();
    let receipt = sink::execute(&["apply", "target", "release", &head, &run, &attempt, &fence]).unwrap();
    let mut permit = [0];
    std::io::stdin().read_exact(&mut permit).unwrap();
    assert_eq!(permit, [1]);
    std::fs::write("receipt", receipt).unwrap();
}

fn worker(dir: &Path, head: &str, run: &str, attempt: u64, fence: u64) -> std::process::Child {
    Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "interrupt::release_worker"])
        .current_dir(dir)
        .env_clear()
        .env("FIXTURE_HEAD", head)
        .env("FIXTURE_RUN", run)
        .env("FIXTURE_ATTEMPT", attempt.to_string())
        .env("FIXTURE_FENCE", fence.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap()
}

fn report(dir: &Path) -> String {
    sink::execute(&["report", dir.join("target").to_str().unwrap()]).unwrap()
}

pub(super) fn stop_before_reply(dir: &Path, head: &str, run: &str, attempt: u64, fence: u64) {
    let target = dir.join("target");
    sink::execute(&["init", target.to_str().unwrap()]).unwrap();
    let mut child = worker(dir, head, run, attempt, fence);
    // The atomic link is the commit. A delay alone cannot establish this boundary.
    let deadline = Instant::now() + Duration::from_secs(15);
    let effect = target.join("effects/key-release");
    while !effect.exists() && Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("worker exited before committing the effect: {status}");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let committed = effect.exists();
    child.kill().unwrap();
    let status = child.wait().unwrap();
    assert!(!status.success());
    assert!(committed, "timed out waiting for the committed effect");
    assert!(!dir.join("receipt").exists());
    let first = format!("1 release {head} {run} {attempt} {fence}\n");
    assert_eq!(report(dir), format!("calls=1 effects=1\ncall {first}effect {first}"));
}

pub(super) fn replay(dir: &Path, head: &str, run: &str, attempt: u64, fence: u64) -> String {
    let mut child = worker(dir, head, run, attempt, fence);
    let permit = child.stdin.take().unwrap().write_all(&[1]);
    let status = child.wait().unwrap();
    assert!(status.success(), "resumed worker exited with {status}");
    permit.unwrap();
    let receipt = std::fs::read_to_string(dir.join("receipt")).unwrap();
    let first = format!("1 release {head} {run} 1 1\n");
    assert_eq!(receipt, first);
    let observed = report(dir);
    assert_eq!(
        observed,
        format!(
            "calls=2 effects=1\ncall {first}call 2 release {head} {run} {attempt} {fence}\neffect {first}"
        )
    );
    print!("{observed}");
    receipt.trim_end().to_owned()
}
