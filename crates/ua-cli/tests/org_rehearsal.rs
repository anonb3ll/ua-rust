//! `ua org identity-preflight`, `ua org rehearsal-create`, `ua org
//! rehearsal-check` and `ua serve`'s refusal of a rehearsal store
//! (`docs/identity-migration.md`, slice I3), on the populated legacy fixture.

#![cfg(unix)]

#[path = "../../ua-tools/tests/common/legacy_identity.rs"]
mod legacy_identity;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use legacy_identity as fx;
use serde_json::Value;
use sha2::{Digest, Sha256};

fn ua(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ua"));
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("UA_HOME", home)
        .env("UA_ENFORCE_AUTH", "false")
        .env("UA_LOG", "warn")
        .env("NO_COLOR", "1");
    cmd
}

fn run(cmd: &mut Command) -> Output {
    cmd.stdin(Stdio::null()).output().unwrap()
}

fn ok_json(out: Output) -> Value {
    assert!(
        out.status.success(),
        "exit {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// A hub home holding the populated legacy store, built with every part
/// this build registers.
fn legacy_home(root: &Path) -> PathBuf {
    let home = root.join("hub");
    std::fs::create_dir_all(&home).unwrap();
    let built = fx::build(&home.join("ua.db"), &ua_tools::schema_parts()).unwrap();
    assert!(built.skipped.is_empty(), "fixture tables missing from the schema: {:?}", built.skipped);
    home
}

/// The store's state on disk: the SHA-256 of `ua.db` and the bytes of its
/// write-ahead log. A read-only SQLite connection may create an empty `-wal`
/// and a `-shm` index beside a WAL database; it never writes a frame, so the
/// log stays empty and the database file keeps its digest.
fn digests(dir: &Path) -> (String, u64) {
    let db = hex::encode(Sha256::digest(std::fs::read(dir.join("ua.db")).unwrap()));
    let wal = std::fs::metadata(dir.join("ua.db-wal")).map(|m| m.len()).unwrap_or(0);
    (db, wal)
}

fn marker(db: &Path) -> bool {
    ua_store::identity::rehearsal_marker_at(db).unwrap()
}

fn resource<'a>(report: &'a Value, name: &str) -> &'a Value {
    report["resources"].as_array().unwrap().iter().find(|r| r["resource"] == name).unwrap()
}

fn reference<'a>(report: &'a Value, table: &str, column: &str) -> &'a Value {
    report["references"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["table"] == table && r["column"] == column)
        .unwrap_or_else(|| panic!("no reference {table}.{column} in the report"))
}

fn preflight(home: &Path, names: bool) -> Value {
    let mut cmd = ua(home);
    cmd.args(["org", "identity-preflight", "--db"]).arg(home);
    if names {
        cmd.arg("--names");
    }
    ok_json(run(&mut cmd))
}

/// Back up `home` and turn the backup into a rehearsal home at `to`.
fn rehearsal(home: &Path, root: &Path, to: &Path) -> Output {
    let backup = root.join("hub.backup.db");
    if !backup.exists() {
        ok_json(run(ua(home).args(["backup", "--to"]).arg(&backup)));
    }
    run(ua(home).args(["org", "rehearsal-create", "--from"]).arg(&backup).arg("--to").arg(to))
}

#[test]
fn preflight_counts_the_legacy_fixture_without_names() {
    let root = tempfile::tempdir().unwrap();
    let home = legacy_home(root.path());
    let report = preflight(&home, false);

    assert_eq!(report["ready"], false, "{report:#}");
    assert!(report["absent_tables"].as_array().unwrap().is_empty(), "{report:#}");
    assert!(report["absent_columns"].as_array().unwrap().is_empty(), "{report:#}");

    let agents = resource(&report, "agent");
    assert_eq!(agents["rows"], fx::AGENT_ROWS);
    // The case-variant label collision I4 must refuse: one group, two rows.
    assert_eq!(agents["case_collisions"]["count"], 1, "{agents:#}");
    assert_eq!(agents["case_collisions"]["rows"], 2, "{agents:#}");
    assert_eq!(agents["nonconforming"]["count"], 1, "{agents:#}");
    let nodes = resource(&report, "node");
    assert_eq!(nodes["rows"], fx::NODE_ROWS);
    assert_eq!(nodes["case_collisions"]["count"], 1, "{nodes:#}");
    assert_eq!(nodes["case_collisions"]["rows"], 2, "{nodes:#}");
    assert_eq!(nodes["nonconforming"]["count"], 1, "{nodes:#}");

    let (t, c, _) = fx::AMBIGUOUS_REF;
    assert_eq!(reference(&report, t, c)["ambiguous"]["count"], 1);
    assert_eq!(reference(&report, t, c)["unresolved"]["count"], 0);
    for (t, c, _) in [fx::DANGLING_AGENT_REF, fx::DANGLING_NODE_REF] {
        assert_eq!(reference(&report, t, c)["unresolved"]["count"], 1, "{t}.{c}");
        assert_eq!(reference(&report, t, c)["ambiguous"]["count"], 0, "{t}.{c}");
    }
    assert_eq!(report["forget_reuse"]["count"], 1);

    // Every other reference resolves: the fixture names the clean principals.
    let mut flagged: Vec<String> = Vec::new();
    for r in report["references"].as_array().unwrap() {
        assert!(r["rows"].as_u64().unwrap() >= 1, "{r:#}");
        if r["unresolved"]["count"] != 0 || r["ambiguous"]["count"] != 0 {
            flagged.push(format!("{}.{}", r["table"].as_str().unwrap(), r["column"].as_str().unwrap()));
        }
    }
    flagged.sort();
    let mut expected: Vec<String> = [fx::AMBIGUOUS_REF, fx::DANGLING_AGENT_REF, fx::DANGLING_NODE_REF]
        .iter()
        .map(|(t, c, _)| format!("{t}.{c}"))
        .collect();
    // Grants, seats and service identities here name the clean agent; the
    // human-keyed tables are not principal references and are not reported.
    expected.sort();
    assert_eq!(flagged, expected);

    // Counts only: no name the fixture holds appears in the report.
    let text = report.to_string();
    for name in
        [fx::AGENT, fx::AGENT_A, fx::AGENT_B, fx::NODE_A, fx::ODD_AGENT, fx::ODD_NODE, fx::REUSED, "ghost-1"]
    {
        assert!(!text.contains(name), "{name} leaked into the counts-only report");
    }
    assert!(!text.contains("\"names\""), "{text}");

    // With --names the same counts list who they are.
    let named = preflight(&home, true);
    let groups = resource(&named, "agent")["case_collisions"]["names"].to_string();
    assert!(groups.contains(fx::AGENT_A) && groups.contains(fx::AGENT_B), "{groups}");
    assert!(named["forget_reuse"]["names"].to_string().contains(fx::REUSED));
}

#[test]
fn preflight_never_mutates_the_store() {
    let root = tempfile::tempdir().unwrap();
    let home = legacy_home(root.path());
    let before = digests(&home);
    preflight(&home, false);
    preflight(&home, true);
    ok_json(run(ua(&home).args(["org", "identity-preflight", "--db"]).arg(home.join("ua.db"))));
    assert_eq!(before.1, 0, "the fixture leaves no write-ahead log");
    assert_eq!(digests(&home), before, "identity-preflight changed the store");
}

#[test]
fn the_rehearsal_copy_is_marked_and_its_source_is_not() {
    let root = tempfile::tempdir().unwrap();
    let home = legacy_home(root.path());
    let rdir = root.path().join("rehearsal");
    let report = ok_json(rehearsal(&home, root.path(), &rdir));
    assert_eq!(report["rehearsal_marker"], true);
    assert_eq!(report["ledger"]["ok"], true);

    assert!(marker(&rdir.join("ua.db")));
    assert!(!marker(&home.join("ua.db")), "the source must not carry the marker");
    assert!(!marker(&root.path().join("hub.backup.db")), "the backup must not carry the marker");
    assert!(!rdir.join(".rehearsal-staging.db").exists());

    // The copy keeps the legacy data: the preflight reads the same counts.
    let source = preflight(&home, false);
    let copy = preflight(&rdir, false);
    assert_eq!(source["resources"], copy["resources"]);
    assert_eq!(source["references"], copy["references"]);
}

#[test]
fn rehearsal_create_refuses_the_served_store_and_an_existing_target() {
    let root = tempfile::tempdir().unwrap();
    let home = legacy_home(root.path());
    let before = digests(&home);

    // The configured hub home and database.
    let out = rehearsal(&home, root.path(), &home);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("configured hub"), "{}", stderr(&out));
    assert_eq!(digests(&home), before);
    assert!(!marker(&home.join("ua.db")));

    // A home that already holds a database.
    let rdir = root.path().join("rehearsal");
    ok_json(rehearsal(&home, root.path(), &rdir));
    let out = rehearsal(&home, root.path(), &rdir);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("already exists"), "{}", stderr(&out));
}

/// Run `ua serve` and wait for it to exit by itself.
fn serve_to_exit(home: &Path) -> Output {
    let mut child = ua(home)
        .arg("serve")
        .env("UA_BIND", "127.0.0.1:0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if child.try_wait().unwrap().is_some() {
            return child.wait_with_output().unwrap();
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let out = child.wait_with_output().unwrap();
            panic!("ua serve did not exit on a rehearsal store:\n{}", String::from_utf8_lossy(&out.stderr));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn serve_refuses_a_rehearsal_store_and_writes_nothing() {
    let root = tempfile::tempdir().unwrap();
    let home = legacy_home(root.path());
    let rdir = root.path().join("rehearsal");
    ok_json(rehearsal(&home, root.path(), &rdir));
    let before = digests(&rdir);

    let out = serve_to_exit(&rdir);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains("rehearsal copy") && err.contains("never served"), "{err}");
    assert!(!err.contains("hub listening"), "{err}");
    assert_eq!(digests(&rdir), before, "a refused serve wrote to the rehearsal store");

    // The override for newer schemas does not lift it.
    let out = run(ua(&rdir).args(["--allow-newer-schema", "serve"]).env("UA_BIND", "127.0.0.1:0"));
    assert!(!out.status.success());
    assert!(stderr(&out).contains("rehearsal copy"), "{}", stderr(&out));
}

#[test]
fn rehearsal_check_refuses_an_unmarked_store_and_passes_on_the_copy() {
    let root = tempfile::tempdir().unwrap();
    let home = legacy_home(root.path());
    let before = digests(&home);
    let out = run(ua(&home).args(["org", "rehearsal-check", "--db"]).arg(&home));
    assert!(!out.status.success());
    assert!(stderr(&out).contains("no rehearsal marker"), "{}", stderr(&out));
    assert_eq!(digests(&home), before);

    let rdir = root.path().join("rehearsal");
    ok_json(rehearsal(&home, root.path(), &rdir));
    let report = ok_json(run(ua(&rdir).args(["org", "rehearsal-check", "--db"]).arg(&rdir)));
    assert_eq!(report["pass"], true, "{report:#}");
    // This build registers every part the copy records: nothing is pending.
    assert!(report["applied_parts"].as_array().unwrap().is_empty(), "{report:#}");
    let text = report.to_string();
    for name in [fx::AGENT, fx::AGENT_A, fx::NODE_A, "default"] {
        assert!(!text.contains(name), "{name} leaked into the counts-only check report");
    }
}
