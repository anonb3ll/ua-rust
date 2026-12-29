//! Test the disposable target independently of hub dispatch and approvals.
#[path = "../../examples/factory_effect_sink/sink.rs"]
mod sink;

use sink::execute;
use std::io::ErrorKind;
use std::sync::Barrier;
use std::{fs, thread};

const HEAD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn with_target(test: impl FnOnce(&str)) {
    let dir = std::env::temp_dir().join(format!(
        "factory-target-{}-{}",
        std::process::id(),
        thread::current().name().unwrap()
    ));
    let path = dir.to_str().unwrap();
    execute(&["init", path]).unwrap();
    test(path);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn lost_reply_then_resume_returns_the_original_receipt() {
    with_target(|dir| {
        assert_eq!(execute(&["report", dir]).unwrap(), "calls=0 effects=0\n");
        drop(execute(&["apply", dir, "release", HEAD, "run-a", "1", "1"]).unwrap());
        let retry = execute(&["apply", dir, "release", HEAD, "run-a", "2", "2"]).unwrap();
        assert_eq!(retry, format!("1 release {HEAD} run-a 1 1\n"));
        assert_eq!(
            execute(&["report", dir]).unwrap(),
            format!("calls=2 effects=1\ncall {retry}call 2 release {HEAD} run-a 2 2\neffect {retry}")
        );
    });
}

#[test]
fn changing_revision_refuses_but_changing_key_exposes_a_second_effect() {
    with_target(|dir| {
        let first = execute(&["apply", dir, "release", HEAD, "r", "1", "1"]).unwrap();
        let error = execute(&["apply", dir, "release", OTHER, "r", "2", "2"]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        let report = execute(&["report", dir]).unwrap();
        assert!(report.starts_with("calls=2 effects=1\n"));
        assert!(report.contains(&format!("call 2 release {OTHER} r 2 2\n")));
        assert!(report.ends_with(&format!("effect {first}")));

        execute(&["apply", dir, "new-key", HEAD, "r", "2", "2"]).unwrap();
        assert!(execute(&["report", dir]).unwrap().starts_with("calls=3 effects=2\n"));
    });
}

#[test]
fn concurrent_calls_share_one_winner() {
    with_target(|dir| {
        let start = Barrier::new(4);
        thread::scope(|scope| {
            let callers: Vec<_> = ["1", "2", "3", "4"]
                .into_iter()
                .map(|attempt| {
                    let start = &start;
                    scope.spawn(move || {
                        start.wait();
                        execute(&["apply", dir, "release", HEAD, "r", attempt, attempt]).unwrap()
                    })
                })
                .collect();
            let receipts: Vec<_> = callers.into_iter().map(|c| c.join().unwrap()).collect();
            assert!(receipts.iter().all(|r| r == &receipts[0]));
            let report = execute(&["report", dir]).unwrap();
            assert!(report.starts_with("calls=4 effects=1\n"));
            assert!(report.ends_with(&format!("effect {}", receipts[0])));
        });
    });
}

#[test]
fn refuses_reinitialization_bad_inputs_and_incomplete_evidence() {
    with_target(|dir| {
        assert_eq!(execute(&["init", dir]).unwrap_err().kind(), ErrorKind::AlreadyExists);
        for (key, head, run, attempt, fence) in [
            ("../other", HEAD, "r", "1", "1"),
            ("release", "short", "r", "1", "1"),
            ("release", HEAD, "r\nextra", "1", "1"),
            ("release", HEAD, "r", "0", "1"),
            ("release", HEAD, "r", "1", "-1"),
        ] {
            assert_eq!(
                execute(&["apply", dir, key, head, run, attempt, fence]).unwrap_err().kind(),
                ErrorKind::InvalidInput
            );
        }
        assert_eq!(execute(&["report", dir]).unwrap(), "calls=0 effects=0\n");
        fs::write(format!("{dir}/calls/1"), "partial").unwrap();
        assert_eq!(execute(&["report", dir]).unwrap_err().kind(), ErrorKind::InvalidData);
    });
}

#[test]
fn missing_winning_call_invalidates_the_report() {
    with_target(|dir| {
        execute(&["apply", dir, "release", HEAD, "r", "1", "1"]).unwrap();
        fs::remove_file(format!("{dir}/calls/1")).unwrap();
        assert_eq!(execute(&["report", dir]).unwrap_err().kind(), ErrorKind::InvalidData);
    });
}
