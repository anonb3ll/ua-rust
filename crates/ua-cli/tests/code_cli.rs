//! `ua code bench` (`docs/evals/code-bench.md`).
#![cfg(feature = "code-intel")]

use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;

fn bench(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ua"))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("UA_HOME", home)
        .args(["code", "bench"])
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn code_bench_measures_a_workspace_offline_without_touching_ua_home() {
    let (home, dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let path = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
    let (ws, labels, floor, report) =
        (path("ws"), path("labels.json"), path("floor.json"), path("report.json"));
    std::fs::create_dir(&ws).unwrap();
    std::fs::write(Path::new(&ws).join("a.py"), "def used():\n    pass\n\n\ndef caller():\n    used()\n")
        .unwrap();
    std::fs::write(
        &labels,
        r#"{"queries": [{"language": "python", "symbol": "used", "path": "a.py",
            "callers": [{"file": "a.py", "name": "caller"}, {"file": "a.py", "name": "absent"}]}]}"#,
    )
    .unwrap();
    let args = ["--workspace", &ws, "--labels", &labels];
    let out = bench(home.path(), &[&args[..], &["--out", &report]].concat());
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let r: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!((&r["callers"]["recall"], &r["callers"]["precision"]), (&0.5.into(), &1.0.into()), "{r}");
    assert_eq!(r["differences"][0]["kind"], "missed", "{r}");
    assert_eq!(std::fs::read(&report).unwrap(), out.stdout);
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0, "UA_HOME stays empty");
    assert_eq!(std::fs::read_dir(&ws).unwrap().count(), 1, "the workspace is only read");

    // A missed floor is 1; a held one 0; a bad file or a missing option 2.
    let code = |extra: &[&str]| bench(home.path(), &[&args[..], extra].concat()).status.code();
    std::fs::write(&floor, r#"{"recall": 0.6}"#).unwrap();
    assert_eq!(code(&["--floor", &floor]), Some(1));
    std::fs::write(&floor, r#"{"recall": 0.5}"#).unwrap();
    assert_eq!(code(&["--floor", &floor]), Some(0));
    assert_eq!(bench(home.path(), &args[..2]).status.code(), Some(2));
    std::fs::write(&labels, "{").unwrap();
    assert_eq!(code(&[]), Some(2));
}
