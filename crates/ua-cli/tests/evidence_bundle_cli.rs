//! End-to-end CLI tests for `ua evidence export`, offline `ua evidence sign --bundle`,
//! and offline `ua evidence verify --bundle` (`docs/evidence-export.md`, S3 + S4).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;
use tempfile::tempdir;

fn ua_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ua")
}

fn fixtures_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join("ua-store/tests/fixtures/evidence_bundles")
}

fn run_ua(home: &Path, args: &[&str]) -> Output {
    Command::new(ua_bin())
        .env("UA_HOME", home)
        .env_remove("UA_CONFIG")
        .env_remove("UA_AGENT_LABEL")
        .args(args)
        .output()
        .expect("spawn ua")
}

fn json_stdout(out: &Output) -> Value {
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&text).unwrap_or_else(|e| {
        panic!("stdout not JSON ({e}):\nstdout:\n{text}\nstderr:\n{}", String::from_utf8_lossy(&out.stderr))
    })
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        let target = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// Proves that `ua evidence verify --bundle` and `ua evidence sign --bundle`
/// never open or create a hub database or write anything into `$UA_HOME`.
#[test]
fn offline_verify_and_sign_bundle_never_open_or_create_hub_db() {
    let empty_home = tempdir().unwrap();
    let root = fixtures_root();
    let trust = root.join("trust.json");

    // 1. Verify good_hub completely offline against an empty UA_HOME.
    let out = run_ua(
        empty_home.path(),
        &[
            "evidence",
            "verify",
            "--bundle",
            root.join("good_hub").to_str().unwrap(),
            "--trust-file",
            trust.to_str().unwrap(),
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "expected exit 0:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let v = json_stdout(&out);
    assert_eq!(v["ok"], true);
    assert_eq!(v["integrity"]["status"], "verified");
    assert_eq!(v["authorship"]["status"], "verified");
    assert_eq!(v["completeness"]["status"], "verified");
    assert!(
        std::fs::read_dir(empty_home.path()).unwrap().next().is_none(),
        "UA_HOME must remain completely empty after `ua evidence verify --bundle`"
    );

    // 2. Verify exit code 1 (refused) on flipped_byte, UA_HOME still empty.
    let out = run_ua(
        empty_home.path(),
        &[
            "evidence",
            "verify",
            "--bundle",
            root.join("flipped_byte").to_str().unwrap(),
            "--trust-file",
            trust.to_str().unwrap(),
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(json_stdout(&out)["reason"], "file_digest_mismatch");

    // 3. Verify exit code 2 (cannot verify) on unknown_key, unanchored, and revoked key.
    let out = run_ua(
        empty_home.path(),
        &[
            "evidence",
            "verify",
            "--bundle",
            root.join("unknown_key").to_str().unwrap(),
            "--trust-file",
            trust.to_str().unwrap(),
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(json_stdout(&out)["reason"], "unknown_key");

    let out = run_ua(
        empty_home.path(),
        &["evidence", "verify", "--bundle", root.join("good_hub").to_str().unwrap()],
    );
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(json_stdout(&out)["reason"], "unanchored");

    let out = run_ua(
        empty_home.path(),
        &[
            "evidence",
            "verify",
            "--bundle",
            root.join("good_hub").to_str().unwrap(),
            "--trust-file",
            trust.to_str().unwrap(),
            "--revoked-key-id",
            "k-fixture-1",
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(json_stdout(&out)["reason"], "key_revoked");

    // 4. Offline sign --bundle with an empty UA_HOME must also leave UA_HOME empty.
    let work = tempdir().unwrap();
    let key_path = work.path().join("op.key");
    let gen_out =
        run_ua(empty_home.path(), &["evidence", "key-generate", "--out", key_path.to_str().unwrap()]);
    assert_eq!(gen_out.status.code(), Some(0));

    let copied_bundle = work.path().join("bundle");
    copy_dir_recursive(&root.join("good_hub"), &copied_bundle);
    std::fs::remove_file(copied_bundle.join("manifest.sig")).unwrap();

    let signed = run_ua(
        empty_home.path(),
        &[
            "evidence",
            "sign",
            "--key-file",
            key_path.to_str().unwrap(),
            "--bundle",
            copied_bundle.to_str().unwrap(),
        ],
    );
    assert_eq!(
        signed.status.code(),
        Some(0),
        "offline sign --bundle failed:\nstderr:\n{}",
        String::from_utf8_lossy(&signed.stderr)
    );
    assert!(copied_bundle.join("manifest.sig").exists());
    assert!(
        std::fs::read_dir(empty_home.path()).unwrap().next().is_none(),
        "UA_HOME must remain completely empty after offline key-generate, sign --bundle, and verify --bundle"
    );
}

/// Full end-to-end hub + org export -> offline sign -> offline verify workflow
/// across the real `ua` binary.
#[test]
fn end_to_end_export_offline_sign_and_verify_hub_and_org_bundles() {
    let hub_home = tempdir().unwrap();
    let offline_home = tempdir().unwrap();
    let work = tempdir().unwrap();

    // 1. Operator generates key offline.
    let key_file = work.path().join("operator.key");
    let gen_out =
        run_ua(offline_home.path(), &["evidence", "key-generate", "--out", key_file.to_str().unwrap()]);
    assert_eq!(gen_out.status.code(), Some(0));
    let pub_key = json_stdout(&gen_out)["public_key"].as_str().unwrap().to_string();

    // 2. Hub registers public key (this creates the hub DB and writes an event_log row).
    let add =
        run_ua(hub_home.path(), &["evidence", "key-add", "--key-id", "k-e2e-1", "--public-key", &pub_key]);
    assert_eq!(add.status.code(), Some(0));

    // Read latest ledger seq/hash from the hub DB via sqlite to create a hub checkpoint.
    let db_path = hub_home.path().join("ua.db");
    let (head_seq, head_hash): (i64, String) = {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.query_row("SELECT seq, entry_hash FROM event_log ORDER BY seq DESC LIMIT 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap()
    };

    // 3. Create + sign + attach `org` checkpoint using `--derive` (default org).
    let org_cp_file = work.path().join("org-cp.json");
    let org_cp_out = run_ua(
        hub_home.path(),
        &[
            "evidence",
            "checkpoint",
            "--id",
            "cp-e2e-org",
            "--class",
            "org",
            "--org",
            "default",
            "--key-id",
            "k-e2e-1",
            "--window-from",
            "2020-01-01T00:00:00Z",
            "--window-to",
            "2099-12-31T23:59:59Z",
            "--derive",
            "--out",
            org_cp_file.to_str().unwrap(),
        ],
    );
    assert_eq!(
        org_cp_out.status.code(),
        Some(0),
        "org checkpoint failed:\nstderr:\n{}",
        String::from_utf8_lossy(&org_cp_out.stderr)
    );
    // `ua evidence checkpoint` freezes the export snapshot in the same
    // transaction (review M04).
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM evidence_export_snapshot WHERE checkpoint_id = 'cp-e2e-org'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 1, "the checkpoint command must freeze its export snapshot");
    }
    let org_sig_out = run_ua(
        offline_home.path(),
        &[
            "evidence",
            "sign",
            "--key-file",
            key_file.to_str().unwrap(),
            "--checkpoint-file",
            org_cp_file.to_str().unwrap(),
        ],
    );
    assert_eq!(org_sig_out.status.code(), Some(0));
    let org_sig = String::from_utf8_lossy(&org_sig_out.stdout).trim().to_string();
    let att_org = run_ua(
        hub_home.path(),
        &["evidence", "attach", "--checkpoint", "cp-e2e-org", "--signature", &org_sig],
    );
    assert_eq!(att_org.status.code(), Some(0));

    // 4. Create + sign + attach `hub` checkpoint covering the latest seq (after org checkpoint events).
    let (latest_seq, latest_hash): (i64, String) = {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.query_row("SELECT seq, entry_hash FROM event_log ORDER BY seq DESC LIMIT 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap()
    };
    assert!(latest_seq >= head_seq);
    let _ = head_hash;

    let hub_cp_file = work.path().join("hub-cp.json");
    let hub_cp_out = run_ua(
        hub_home.path(),
        &[
            "evidence",
            "checkpoint",
            "--id",
            "cp-e2e-hub",
            "--class",
            "hub",
            "--key-id",
            "k-e2e-1",
            "--seq",
            &latest_seq.to_string(),
            "--hash",
            &latest_hash,
            "--out",
            hub_cp_file.to_str().unwrap(),
        ],
    );
    assert_eq!(hub_cp_out.status.code(), Some(0));
    let hub_sig_out = run_ua(
        offline_home.path(),
        &[
            "evidence",
            "sign",
            "--key-file",
            key_file.to_str().unwrap(),
            "--checkpoint-file",
            hub_cp_file.to_str().unwrap(),
        ],
    );
    assert_eq!(hub_sig_out.status.code(), Some(0));
    let hub_sig = String::from_utf8_lossy(&hub_sig_out.stdout).trim().to_string();
    let att_hub = run_ua(
        hub_home.path(),
        &["evidence", "attach", "--checkpoint", "cp-e2e-hub", "--signature", &hub_sig],
    );
    assert_eq!(att_hub.status.code(), Some(0));

    // 5. Export both bundles on the hub (must NOT write manifest.sig!).
    let hub_bundle = work.path().join("bundle-hub");
    let org_bundle = work.path().join("bundle-org");
    let exp_hub = run_ua(
        hub_home.path(),
        &["evidence", "export", "--checkpoint", "cp-e2e-hub", "--out", hub_bundle.to_str().unwrap()],
    );
    assert_eq!(
        exp_hub.status.code(),
        Some(0),
        "hub export failed:\nstderr:\n{}",
        String::from_utf8_lossy(&exp_hub.stderr)
    );
    assert!(!hub_bundle.join("manifest.sig").exists(), "hub export must never write manifest.sig");

    let exp_org = run_ua(
        hub_home.path(),
        &["evidence", "export", "--checkpoint", "cp-e2e-org", "--out", org_bundle.to_str().unwrap()],
    );
    assert_eq!(
        exp_org.status.code(),
        Some(0),
        "org export failed:\nstderr:\n{}",
        String::from_utf8_lossy(&exp_org.stderr)
    );
    assert!(!org_bundle.join("manifest.sig").exists(), "hub export must never write manifest.sig");

    // 6. Sign both bundles offline.
    for dir in [&hub_bundle, &org_bundle] {
        let s = run_ua(
            offline_home.path(),
            &[
                "evidence",
                "sign",
                "--key-file",
                key_file.to_str().unwrap(),
                "--bundle",
                dir.to_str().unwrap(),
            ],
        );
        assert_eq!(s.status.code(), Some(0), "sign failed: {}", String::from_utf8_lossy(&s.stderr));
    }

    // 7. Verify hub bundle offline against pinned anchor key -> exit 0!
    let v_hub = run_ua(
        offline_home.path(),
        &[
            "evidence",
            "verify",
            "--bundle",
            hub_bundle.to_str().unwrap(),
            "--anchor-key",
            &pub_key,
            "--anchor-key-id",
            "k-e2e-1",
        ],
    );
    assert_eq!(
        v_hub.status.code(),
        Some(0),
        "hub verify failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&v_hub.stdout),
        String::from_utf8_lossy(&v_hub.stderr)
    );
    assert_eq!(json_stdout(&v_hub)["completeness"]["status"], "verified");

    // 8. Verify org bundle alone -> exit 0, completeness = unverified.
    let v_org = run_ua(
        offline_home.path(),
        &[
            "evidence",
            "verify",
            "--bundle",
            org_bundle.to_str().unwrap(),
            "--anchor-key",
            &pub_key,
            "--anchor-key-id",
            "k-e2e-1",
        ],
    );
    assert_eq!(v_org.status.code(), Some(0));
    assert_eq!(json_stdout(&v_org)["completeness"]["status"], "unverified");

    // 9. Verify org bundle WITH --hub-bundle -> exit 0, completeness = verified!
    let v_org_cc = run_ua(
        offline_home.path(),
        &[
            "evidence",
            "verify",
            "--bundle",
            org_bundle.to_str().unwrap(),
            "--anchor-key",
            &pub_key,
            "--anchor-key-id",
            "k-e2e-1",
            "--hub-bundle",
            hub_bundle.to_str().unwrap(),
        ],
    );
    assert_eq!(
        v_org_cc.status.code(),
        Some(0),
        "org verify with --hub-bundle failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&v_org_cc.stdout),
        String::from_utf8_lossy(&v_org_cc.stderr)
    );
    assert_eq!(json_stdout(&v_org_cc)["completeness"]["status"], "verified");

    // Offline UA_HOME stayed 100% empty through all offline steps!
    assert!(std::fs::read_dir(offline_home.path()).unwrap().next().is_none());
}

/// `sign --bundle` runs the verifier's non-authorship checks first and refuses
/// to sign a bundle the verifier would refuse (review B-B3): a private record,
/// or an extra file listed in the manifest. A refused sign leaves the old
/// `manifest.sig` untouched.
#[test]
fn sign_bundle_refuses_a_bundle_the_verifier_refuses() {
    let empty_home = tempdir().unwrap();
    let work = tempdir().unwrap();
    let root = fixtures_root();
    let key_path = work.path().join("op.key");
    let keygen =
        run_ua(empty_home.path(), &["evidence", "key-generate", "--out", key_path.to_str().unwrap()]);
    assert_eq!(keygen.status.code(), Some(0));

    // The checked-in private_record fixture has valid hashes but a private label.
    let private = work.path().join("private");
    copy_dir_recursive(&root.join("private_record"), &private);
    let sig_before = std::fs::read(private.join("manifest.sig")).unwrap();
    let out = run_ua(
        empty_home.path(),
        &[
            "evidence",
            "sign",
            "--key-file",
            key_path.to_str().unwrap(),
            "--bundle",
            private.to_str().unwrap(),
        ],
    );
    assert_ne!(out.status.code(), Some(0), "signing a refused bundle must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("forbidden_private_content"), "stderr: {stderr}");
    assert_eq!(std::fs::read(private.join("manifest.sig")).unwrap(), sig_before);

    // An extra file listed in the manifest with a correct hash.
    let extra = work.path().join("extra");
    copy_dir_recursive(&root.join("good_hub"), &extra);
    std::fs::create_dir_all(extra.join("notes")).unwrap();
    std::fs::write(extra.join("notes/ops.txt"), b"operator notes").unwrap();
    let mp = extra.join("manifest.json");
    let mut manifest: Value = serde_json::from_slice(&std::fs::read(&mp).unwrap()).unwrap();
    let sha = ua_store::evidence_bundle::sha256_hex(b"operator notes");
    manifest["files"]["notes/ops.txt"] = Value::String(sha);
    let m: ua_store::evidence_bundle::BundleManifest = serde_json::from_value(manifest).unwrap();
    let mut m = m;
    m.digest = m.recompute_digest().unwrap();
    std::fs::write(&mp, ua_store::evidence_bundle::to_canonical_bytes(&m).unwrap()).unwrap();
    let out = run_ua(
        empty_home.path(),
        &["evidence", "sign", "--key-file", key_path.to_str().unwrap(), "--bundle", extra.to_str().unwrap()],
    );
    assert_ne!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unexpected_bundle_file"));
}

fn ok(out: &Output, what: &str) {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{what} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Write a checkpoint on the hub, sign it offline and attach it.
fn checkpoint_signed(hub: &Path, offline: &Path, key_file: &Path, out: &Path, args: &[&str]) {
    let mut full = vec!["evidence", "checkpoint"];
    full.extend_from_slice(args);
    full.extend_from_slice(&["--out", out.to_str().unwrap()]);
    ok(&run_ua(hub, &full), "checkpoint");
    let sig = run_ua(
        offline,
        &[
            "evidence",
            "sign",
            "--key-file",
            key_file.to_str().unwrap(),
            "--checkpoint-file",
            out.to_str().unwrap(),
        ],
    );
    ok(&sig, "checkpoint sign");
    let sig = String::from_utf8_lossy(&sig.stdout).trim().to_string();
    let id = args[args.iter().position(|a| *a == "--id").unwrap() + 1];
    ok(&run_ua(hub, &["evidence", "attach", "--checkpoint", id, "--signature", &sig]), "attach");
}

/// r171j-1 on a real hub: `ua init` and `ua token issue|revoke` write token
/// rows with no token id, and a task completed then deleted leaves a
/// completion row whose task is gone. The default-organization bundle carries
/// them in clear, and `verify --hub-bundle` accepts it.
#[test]
fn a_real_init_hub_with_a_deleted_task_verifies_under_hub_bundle() {
    let hub_home = tempdir().unwrap();
    let offline_home = tempdir().unwrap();
    let work = tempdir().unwrap();
    let hub = hub_home.path();
    let offline = offline_home.path();
    ok(&run_ua(hub, &["init", "--home", hub.to_str().unwrap(), "--agent", "builder-1", "--json"]), "init");
    ok(&run_ua(hub, &["token", "issue", "builder-2"]), "token issue");
    ok(&run_ua(hub, &["token", "revoke", "builder-2"]), "token revoke");
    let add = run_ua(hub, &["call", "task_add", r#"{"title":"short-lived"}"#]);
    ok(&add, "task_add");
    let id = json_stdout(&add)["id"].as_i64().unwrap();
    ok(&run_ua(hub, &["call", "task_update", &format!(r#"{{"id":{id},"status":"done"}}"#)]), "task_update");
    ok(&run_ua(hub, &["call", "task_delete", &format!(r#"{{"id":{id}}}"#)]), "task_delete");

    let key_file = work.path().join("operator.key");
    let gen_out = run_ua(offline, &["evidence", "key-generate", "--out", key_file.to_str().unwrap()]);
    ok(&gen_out, "key-generate");
    let pub_key = json_stdout(&gen_out)["public_key"].as_str().unwrap().to_string();
    ok(&run_ua(hub, &["evidence", "key-add", "--key-id", "k-init-1", "--public-key", &pub_key]), "key-add");
    checkpoint_signed(
        hub,
        offline,
        &key_file,
        &work.path().join("org-cp.json"),
        &[
            "--id",
            "cp-init-org",
            "--class",
            "org",
            "--org",
            "default",
            "--key-id",
            "k-init-1",
            "--window-from",
            "2020-01-01T00:00:00Z",
            "--window-to",
            "2099-12-31T23:59:59Z",
            "--derive",
        ],
    );
    let (seq, hash): (i64, String) = rusqlite::Connection::open(hub.join("ua.db"))
        .unwrap()
        .query_row("SELECT seq, entry_hash FROM event_log ORDER BY seq DESC LIMIT 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    checkpoint_signed(
        hub,
        offline,
        &key_file,
        &work.path().join("hub-cp.json"),
        &[
            "--id",
            "cp-init-hub",
            "--class",
            "hub",
            "--key-id",
            "k-init-1",
            "--seq",
            &seq.to_string(),
            "--hash",
            &hash,
        ],
    );
    let hub_bundle = work.path().join("bundle-hub");
    let org_bundle = work.path().join("bundle-org");
    for (cp, dir) in [("cp-init-hub", &hub_bundle), ("cp-init-org", &org_bundle)] {
        ok(
            &run_ua(hub, &["evidence", "export", "--checkpoint", cp, "--out", dir.to_str().unwrap()]),
            "export",
        );
        ok(
            &run_ua(
                offline,
                &[
                    "evidence",
                    "sign",
                    "--key-file",
                    key_file.to_str().unwrap(),
                    "--bundle",
                    dir.to_str().unwrap(),
                ],
            ),
            "bundle sign",
        );
    }
    let events = std::fs::read_to_string(org_bundle.join("ledger/events.jsonl")).unwrap();
    for ch in ["agent.token.issued", "agent.token.revoked", "agent.task.completed"] {
        assert!(
            events.lines().any(|l| l.contains(&format!("\"channel\":\"{ch}\""))),
            "the default-org bundle stubs the default organization's own {ch} row"
        );
    }
    assert!(
        !events.contains("cross_org_events"),
        "a single-organization hub has no cross-org row:\n{events}"
    );
    let v = run_ua(
        offline,
        &[
            "evidence",
            "verify",
            "--bundle",
            org_bundle.to_str().unwrap(),
            "--anchor-key",
            &pub_key,
            "--anchor-key-id",
            "k-init-1",
            "--hub-bundle",
            hub_bundle.to_str().unwrap(),
        ],
    );
    ok(&v, "verify --hub-bundle");
    assert!(std::fs::read_dir(offline).unwrap().next().is_none(), "offline steps wrote to UA_HOME");
}

fn tool_available(cmd: &str, arg: &str) -> bool {
    Command::new(cmd).arg(arg).output().map(|o| o.status.success() || !o.stderr.is_empty()).unwrap_or(false)
}

/// Run git in `repo` with no user or system configuration.
fn git(repo: &Path, home: &Path, args: &[&str]) -> Output {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .env("HOME", home)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_COMMITTER_DATE", "2026-11-30T12:00:00Z")
        .env("GIT_AUTHOR_DATE", "2026-11-30T12:00:00Z")
        .output()
        .expect("spawn git");
    assert!(out.status.success(), "git {args:?} failed:\n{}", String::from_utf8_lossy(&out.stderr));
    out
}

/// S6 end to end with real tools: `ssh-keygen` makes the anchor key, git
/// signs the anchor commit with `gpg.format = ssh`, `ua evidence export
/// --git-anchor-repo` records it, and `verify --git-anchor-key` checks git's
/// own signature. Skipped (with a note) where git or ssh-keygen is missing;
/// the store tests cover the format either way.
#[test]
fn a_real_ssh_signed_git_commit_anchors_an_exported_bundle() {
    if !tool_available("git", "--version") || !tool_available("ssh-keygen", "-?") {
        eprintln!("skipping: git or ssh-keygen is not installed");
        return;
    }
    let hub_home = tempdir().unwrap();
    let offline_home = tempdir().unwrap();
    let work = tempdir().unwrap();
    let hub = hub_home.path();
    let offline = offline_home.path();
    ok(&run_ua(hub, &["init", "--home", hub.to_str().unwrap(), "--agent", "builder-1", "--json"]), "init");

    let key_file = work.path().join("operator.key");
    let gen_out = run_ua(offline, &["evidence", "key-generate", "--out", key_file.to_str().unwrap()]);
    ok(&gen_out, "key-generate");
    let pub_key = json_stdout(&gen_out)["public_key"].as_str().unwrap().to_string();
    ok(&run_ua(hub, &["evidence", "key-add", "--key-id", "k-anchor-1", "--public-key", &pub_key]), "key-add");
    let (seq, hash): (i64, String) = rusqlite::Connection::open(hub.join("ua.db"))
        .unwrap()
        .query_row("SELECT seq, entry_hash FROM event_log ORDER BY seq DESC LIMIT 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    let cp_file = work.path().join("hub-cp.json");
    checkpoint_signed(
        hub,
        offline,
        &key_file,
        &cp_file,
        &[
            "--id",
            "cp-anchor-hub",
            "--class",
            "hub",
            "--key-id",
            "k-anchor-1",
            "--seq",
            &seq.to_string(),
            "--hash",
            &hash,
        ],
    );
    let cp: Value = serde_json::from_slice(&std::fs::read(&cp_file).unwrap()).unwrap();
    let digest = cp["digest"].as_str().expect("checkpoint file carries its digest").to_string();

    // The anchor key and a signed commit naming the checkpoint, made by git.
    let ssh_key = work.path().join("anchor_ed25519");
    let keygen = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "evidence-anchor", "-f"])
        .arg(&ssh_key)
        .output()
        .unwrap();
    assert!(keygen.status.success(), "{}", String::from_utf8_lossy(&keygen.stderr));
    let ssh_pub_path = work.path().join("anchor_ed25519.pub");
    let ssh_pub = std::fs::read_to_string(&ssh_pub_path).unwrap().trim().to_string();
    let repo = work.path().join("anchor-repo");
    std::fs::create_dir_all(&repo).unwrap();
    let ghome = work.path();
    git(&repo, ghome, &["init", "-q", "--object-format=sha1", "-b", "evidence"]);
    git(&repo, ghome, &["config", "user.name", "Evidence Anchor"]);
    git(&repo, ghome, &["config", "user.email", "anchor@example.invalid"]);
    git(&repo, ghome, &["config", "gpg.format", "ssh"]);
    git(&repo, ghome, &["config", "user.signingkey", ssh_pub_path.to_str().unwrap()]);
    let trailer = format!("UA-Evidence-Checkpoint: {digest}");
    git(&repo, ghome, &["commit", "-q", "--allow-empty", "-S", "-m", "Evidence anchor", "-m", &trailer]);

    let bundle = work.path().join("bundle");
    let exp = run_ua(
        hub,
        &[
            "evidence",
            "export",
            "--checkpoint",
            "cp-anchor-hub",
            "--out",
            bundle.to_str().unwrap(),
            "--git-anchor-repo",
            repo.to_str().unwrap(),
            "--git-anchor-ref",
            "refs/heads/evidence",
        ],
    );
    ok(&exp, "anchored export");
    let head =
        String::from_utf8(git(&repo, ghome, &["rev-parse", "HEAD"]).stdout).unwrap().trim().to_string();
    let summary = json_stdout(&exp);
    assert_eq!(summary["anchor"]["commit"], head.as_str());
    assert_eq!(summary["anchor"]["ref"], "refs/heads/evidence");
    // The offline signer accepts an anchored bundle before any git key is pinned.
    ok(
        &run_ua(
            offline,
            &[
                "evidence",
                "sign",
                "--key-file",
                key_file.to_str().unwrap(),
                "--bundle",
                bundle.to_str().unwrap(),
            ],
        ),
        "bundle sign",
    );

    let verify = |extra: &[&str]| {
        let mut args = vec![
            "evidence",
            "verify",
            "--bundle",
            bundle.to_str().unwrap(),
            "--anchor-key",
            &pub_key,
            "--anchor-key-id",
            "k-anchor-1",
        ];
        args.extend_from_slice(extra);
        run_ua(offline, &args)
    };

    // Pinned: verified, signer fingerprint as ssh-keygen prints it.
    let out = verify(&["--git-anchor-key", &ssh_pub]);
    ok(&out, "verify with the git anchor key");
    let v = json_stdout(&out);
    assert_eq!(v["anchor"]["status"], "verified");
    let fp = Command::new("ssh-keygen").arg("-lf").arg(&ssh_pub_path).output().unwrap();
    let fp = String::from_utf8_lossy(&fp.stdout).split_whitespace().nth(1).unwrap().to_string();
    assert_eq!(v["anchor_detail"]["signer_key"], fp.as_str());
    assert_eq!(v["anchor_detail"]["anchored_at"], "2026-11-30T12:00:00+00:00");
    assert_eq!(v["anchor_detail"]["same_key_as_checkpoint"], false);

    // Not pinned: cannot verify. Another key pinned: refused.
    let out = verify(&[]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(json_stdout(&out)["reason"], "anchor_key_not_pinned");
    let other = work.path().join("other_ed25519");
    let keygen = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&other)
        .output()
        .unwrap();
    assert!(keygen.status.success());
    let other_pub = std::fs::read_to_string(work.path().join("other_ed25519.pub")).unwrap();
    let out = verify(&["--git-anchor-key", other_pub.trim()]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(json_stdout(&out)["reason"], "anchor_key_mismatch");

    // A signed commit that names no checkpoint is refused at export.
    git(&repo, ghome, &["commit", "-q", "--allow-empty", "-S", "-m", "unrelated"]);
    let exp = run_ua(
        hub,
        &[
            "evidence",
            "export",
            "--checkpoint",
            "cp-anchor-hub",
            "--out",
            work.path().join("bundle2").to_str().unwrap(),
            "--git-anchor-repo",
            repo.to_str().unwrap(),
            "--git-anchor-ref",
            "HEAD",
        ],
    );
    assert!(!exp.status.success());
    assert!(
        String::from_utf8_lossy(&exp.stderr).contains("anchor_not_bound"),
        "{}",
        String::from_utf8_lossy(&exp.stderr)
    );
    assert!(std::fs::read_dir(offline).unwrap().next().is_none(), "offline steps wrote to UA_HOME");
}

#[test]
fn verify_prev_checkpoint_refuses_conflicts_and_advances_zero_row_org_continuations() {
    let hub_home = tempdir().unwrap();
    let offline_home = tempdir().unwrap();
    let work = tempdir().unwrap();
    let hub = hub_home.path();
    let offline = offline_home.path();

    ok(&run_ua(hub, &["init", "--home", hub.to_str().unwrap(), "--agent", "builder-1", "--json"]), "init");
    let key_file = work.path().join("operator.key");
    let gen_out = run_ua(offline, &["evidence", "key-generate", "--out", key_file.to_str().unwrap()]);
    ok(&gen_out, "key-generate");
    let pub_key = json_stdout(&gen_out)["public_key"].as_str().unwrap().to_string();
    ok(&run_ua(hub, &["evidence", "key-add", "--key-id", "k-pin-1", "--public-key", &pub_key]), "key-add");

    let (seq, hash): (i64, String) = rusqlite::Connection::open(hub.join("ua.db"))
        .unwrap()
        .query_row("SELECT seq, entry_hash FROM event_log ORDER BY seq DESC LIMIT 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    let hub_cp_a = work.path().join("hub-cp-a.json");
    checkpoint_signed(
        hub,
        offline,
        &key_file,
        &hub_cp_a,
        &[
            "--id",
            "cp-hub-pin-a",
            "--class",
            "hub",
            "--key-id",
            "k-pin-1",
            "--seq",
            &seq.to_string(),
            "--hash",
            &hash,
        ],
    );
    let hub_bundle = work.path().join("bundle-hub");
    ok(
        &run_ua(
            hub,
            &["evidence", "export", "--checkpoint", "cp-hub-pin-a", "--out", hub_bundle.to_str().unwrap()],
        ),
        "export hub bundle",
    );
    ok(
        &run_ua(
            offline,
            &[
                "evidence",
                "sign",
                "--key-file",
                key_file.to_str().unwrap(),
                "--bundle",
                hub_bundle.to_str().unwrap(),
            ],
        ),
        "sign hub bundle",
    );

    // 1. Conflicting hub checkpoint hash at equal seq must fail closed with exit 2.
    let hub_cp_conflict = work.path().join("hub-cp-conflict.json");
    let conflict_hash = "f".repeat(64);
    let mut conflict_val: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&hub_cp_a).unwrap()).unwrap();
    conflict_val["checkpoint"]["hash"] = serde_json::Value::String(conflict_hash);
    let conflict_cp: ua_store::evidence::Checkpoint =
        serde_json::from_value(conflict_val["checkpoint"].clone()).unwrap();
    conflict_val["digest"] = serde_json::Value::String(conflict_cp.digest());
    std::fs::write(&hub_cp_conflict, serde_json::to_vec_pretty(&conflict_val).unwrap()).unwrap();

    let conflict_out = run_ua(
        offline,
        &[
            "evidence",
            "verify",
            "--bundle",
            hub_bundle.to_str().unwrap(),
            "--anchor-key",
            &pub_key,
            "--anchor-key-id",
            "k-pin-1",
            "--prev-checkpoint",
            hub_cp_a.to_str().unwrap(),
            "--prev-checkpoint",
            hub_cp_conflict.to_str().unwrap(),
        ],
    );
    assert_eq!(
        conflict_out.status.code(),
        Some(2),
        "stderr={}",
        String::from_utf8_lossy(&conflict_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&conflict_out.stderr).contains("conflicting"),
        "{}",
        String::from_utf8_lossy(&conflict_out.stderr)
    );

    // 2. Conflicting org_id across org --prev-checkpoint files must fail closed with exit 2.
    let make_org_cp =
        |path: &Path, id: &str, org: &str, from: Option<&str>, head: &str, count: i64, chain: &str| {
            let cp = ua_store::evidence::Checkpoint {
                checkpoint_id: id.into(),
                class: ua_store::evidence::CheckpointClass::Org,
                org_id: Some(org.into()),
                seq: None,
                hash: None,
                window: Some(ua_store::evidence::Window {
                    start: "2026-01-01T00:00:00Z".into(),
                    end: "2026-01-02T00:00:00Z".into(),
                }),
                global_from_hash: from.map(str::to_string),
                global_head_hash: Some(head.into()),
                org_row_count: Some(count),
                org_chain_hash: Some(chain.into()),
                key_id: "k-pin-1".into(),
                signed_at: "2026-01-02T00:00:00Z".into(),
            };
            let doc = serde_json::json!({
                "format": conflict_val["format"],
                "checkpoint": cp,
                "digest": cp.digest(),
            });
            std::fs::write(path, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();
        };
    let h0 = "0".repeat(64);
    let h1 = "1".repeat(64);
    let h2 = "2".repeat(64);
    let c1 = "a".repeat(64);
    let org_a = work.path().join("org-a.json");
    let org_b = work.path().join("org-b.json");
    make_org_cp(&org_a, "cp-org-a", "org-a", Some(&h0), &h1, 5, &c1);
    make_org_cp(&org_b, "cp-org-b", "org-b", Some(&h0), &h1, 5, &c1);

    let org_conflict = run_ua(
        offline,
        &[
            "evidence",
            "verify",
            "--bundle",
            hub_bundle.to_str().unwrap(),
            "--anchor-key",
            &pub_key,
            "--anchor-key-id",
            "k-pin-1",
            "--prev-checkpoint",
            org_a.to_str().unwrap(),
            "--prev-checkpoint",
            org_b.to_str().unwrap(),
        ],
    );
    assert_eq!(
        org_conflict.status.code(),
        Some(2),
        "stderr={}",
        String::from_utf8_lossy(&org_conflict.stderr)
    );
    assert!(
        String::from_utf8_lossy(&org_conflict.stderr).contains("conflicting org_id"),
        "{}",
        String::from_utf8_lossy(&org_conflict.stderr)
    );

    // 3. Zero-row org continuation (equal org_row_count, cp2.global_from_hash == cp1.global_head_hash)
    //    is accepted cleanly in either CLI order without conflicting.
    let org_a2 = work.path().join("org-a2.json");
    make_org_cp(&org_a2, "cp-org-a2", "org-a", Some(&h1), &h2, 5, &c1);
    let cont_out = run_ua(
        offline,
        &[
            "evidence",
            "verify",
            "--bundle",
            hub_bundle.to_str().unwrap(),
            "--anchor-key",
            &pub_key,
            "--anchor-key-id",
            "k-pin-1",
            "--prev-checkpoint",
            org_a2.to_str().unwrap(),
            "--prev-checkpoint",
            org_a.to_str().unwrap(),
        ],
    );
    ok(&cont_out, "zero-row org continuation in reverse CLI order");

    // 3b. A full export (genesis -> H2) plus an incremental export (H1 -> H2) at
    //     the same org_row_count and org_chain_hash agree on global_head_hash
    //     and must merge cleanly in any order (including alongside A: h0 -> h1).
    let org_full_h2 = work.path().join("org-a-full-h2.json");
    make_org_cp(&org_full_h2, "cp-org-a-full-h2", "org-a", Some(&h0), &h2, 5, &c1);
    for (label, cps) in [
        ("full + incremental", vec![&org_full_h2, &org_a2]),
        ("incremental + full", vec![&org_a2, &org_full_h2]),
        ("full + A + incremental", vec![&org_full_h2, &org_a, &org_a2]),
    ] {
        let mut args = vec![
            "evidence",
            "verify",
            "--bundle",
            hub_bundle.to_str().unwrap(),
            "--anchor-key",
            &pub_key,
            "--anchor-key-id",
            "k-pin-1",
        ];
        for cp in cps {
            args.push("--prev-checkpoint");
            args.push(cp.to_str().unwrap());
        }
        let out = run_ua(offline, &args);
        ok(&out, label);
    }

    // 4. Disconnected/forked org checkpoints at equal org_row_count must fail closed with exit 2.
    let h3 = "3".repeat(64);
    let org_fork = work.path().join("org-a-fork.json");
    make_org_cp(&org_fork, "cp-org-a-fork", "org-a", Some(&h0), &h3, 5, &c1);
    let fork_out = run_ua(
        offline,
        &[
            "evidence",
            "verify",
            "--bundle",
            hub_bundle.to_str().unwrap(),
            "--anchor-key",
            &pub_key,
            "--anchor-key-id",
            "k-pin-1",
            "--prev-checkpoint",
            org_a.to_str().unwrap(),
            "--prev-checkpoint",
            org_fork.to_str().unwrap(),
        ],
    );
    assert_eq!(fork_out.status.code(), Some(2), "stderr={}", String::from_utf8_lossy(&fork_out.stderr));
    assert!(
        String::from_utf8_lossy(&fork_out.stderr).contains("conflicting"),
        "{}",
        String::from_utf8_lossy(&fork_out.stderr)
    );
}

/// Task #3323: `ua evidence export` (and offline `sign --bundle` / `checkpoint --out`)
/// writes 0700 directories and 0600 files even when the destination is outside the
/// 0700 hub home and the process runs with a permissive umask (000).
#[cfg(unix)]
#[test]
fn cli_evidence_export_sets_owner_only_modes_under_permissive_umask() {
    use std::os::unix::fs::PermissionsExt;

    fn mode(p: &Path) -> u32 {
        std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777
    }

    fn run_ua_umask_000(home: &Path, args: &[&str]) -> Output {
        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg("umask 000 && exec \"$@\"")
            .arg("--")
            .arg(ua_bin())
            .args(args)
            .env("UA_HOME", home)
            .env_remove("UA_CONFIG")
            .env_remove("UA_AGENT_LABEL");
        cmd.output().expect("spawn ua under umask 000")
    }

    fn assert_tree_private(root: &Path) -> (usize, usize) {
        assert_eq!(mode(root), 0o700, "dir {} must be 0700", root.display());
        let mut dirs = 1usize;
        let mut files = 0usize;
        for entry in std::fs::read_dir(root).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let ft = entry.file_type().unwrap();
            assert!(!ft.is_symlink(), "unexpected symlink {}", path.display());
            if ft.is_dir() {
                let (d, f) = assert_tree_private(&path);
                dirs += d;
                files += f;
            } else {
                assert_eq!(mode(&path), 0o600, "file {} must be 0600", path.display());
                files += 1;
            }
        }
        (dirs, files)
    }

    let hub_home = tempdir().unwrap();
    let offline_home = tempdir().unwrap();
    let work = tempdir().unwrap();
    let hub = hub_home.path();
    let offline = offline_home.path();

    ok(&run_ua(hub, &["init", "--home", hub.to_str().unwrap(), "--agent", "builder-1", "--json"]), "init");
    ok(&run_ua(hub, &["call", "task_add", r#"{"title":"private task title"}"#]), "task_add");

    let key_file = work.path().join("keys/operator.key");
    let gen_out =
        run_ua_umask_000(offline, &["evidence", "key-generate", "--out", key_file.to_str().unwrap()]);
    ok(&gen_out, "key-generate");
    assert_eq!(mode(&work.path().join("keys")), 0o700);
    assert_eq!(mode(&key_file), 0o600);
    let pub_key = json_stdout(&gen_out)["public_key"].as_str().unwrap().to_string();

    ok(&run_ua(hub, &["evidence", "key-add", "--key-id", "k-mode-cli", "--public-key", &pub_key]), "key-add");
    let (seq, hash): (i64, String) = rusqlite::Connection::open(hub.join("ua.db"))
        .unwrap()
        .query_row("SELECT seq, entry_hash FROM event_log ORDER BY seq DESC LIMIT 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();

    // Checkpoint written into a new parent directory outside UA_HOME under umask 000.
    let cp_dir = work.path().join("checkpoints");
    let cp_file = cp_dir.join("hub-cp.json");
    ok(
        &run_ua_umask_000(
            hub,
            &[
                "evidence",
                "checkpoint",
                "--id",
                "cp-mode-cli",
                "--class",
                "hub",
                "--key-id",
                "k-mode-cli",
                "--seq",
                &seq.to_string(),
                "--hash",
                &hash,
                "--out",
                cp_file.to_str().unwrap(),
            ],
        ),
        "checkpoint",
    );
    assert_eq!(mode(&cp_dir), 0o700);
    assert_eq!(mode(&cp_file), 0o600);

    let sig_out = run_ua_umask_000(
        offline,
        &[
            "evidence",
            "sign",
            "--key-file",
            key_file.to_str().unwrap(),
            "--checkpoint-file",
            cp_file.to_str().unwrap(),
        ],
    );
    ok(&sig_out, "checkpoint sign");
    let sig = String::from_utf8_lossy(&sig_out.stdout).trim().to_string();
    ok(&run_ua(hub, &["evidence", "attach", "--checkpoint", "cp-mode-cli", "--signature", &sig]), "attach");

    // 1. Export into a brand-new nested directory outside UA_HOME under umask 000.
    let fresh_bundle = work.path().join("outside/sub/bundle-fresh");
    ok(
        &run_ua_umask_000(
            hub,
            &["evidence", "export", "--checkpoint", "cp-mode-cli", "--out", fresh_bundle.to_str().unwrap()],
        ),
        "export fresh bundle under umask 000",
    );
    assert_eq!(mode(&work.path().join("outside")), 0o700);
    assert_eq!(mode(&work.path().join("outside/sub")), 0o700);
    let (dirs, files) = assert_tree_private(&fresh_bundle);
    assert!(dirs >= 2 && files >= 5, "expected full bundle layout, got dirs={dirs} files={files}");

    // Offline sign --bundle under umask 000 writes manifest.sig with mode 0600.
    ok(
        &run_ua_umask_000(
            offline,
            &[
                "evidence",
                "sign",
                "--key-file",
                key_file.to_str().unwrap(),
                "--bundle",
                fresh_bundle.to_str().unwrap(),
            ],
        ),
        "sign bundle under umask 000",
    );
    assert_eq!(mode(&fresh_bundle.join("manifest.sig")), 0o600);
    let (dirs_signed, files_signed) = assert_tree_private(&fresh_bundle);
    assert_eq!(dirs_signed, dirs);
    assert_eq!(files_signed, files + 1);

    // Verify the exported & signed bundle still verifies cleanly offline.
    ok(
        &run_ua(
            offline,
            &[
                "evidence",
                "verify",
                "--bundle",
                fresh_bundle.to_str().unwrap(),
                "--anchor-key",
                &pub_key,
                "--anchor-key-id",
                "k-mode-cli",
            ],
        ),
        "verify exported private bundle",
    );

    // 2. Export into a pre-existing world-readable/writable empty directory under umask 000.
    let pre_existing = work.path().join("preexisting-empty");
    std::fs::create_dir(&pre_existing).unwrap();
    std::fs::set_permissions(&pre_existing, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(mode(&pre_existing), 0o777);
    ok(
        &run_ua_umask_000(
            hub,
            &["evidence", "export", "--checkpoint", "cp-mode-cli", "--out", pre_existing.to_str().unwrap()],
        ),
        "export into pre-existing empty 0777 dir under umask 000",
    );
    assert_tree_private(&pre_existing);
}

#[test]
fn evidence_help_describes_opt_in_policy_export_and_offline_signing() {
    let home = tempdir().unwrap();
    for (command, expected) in [("export", "--format v5"), ("sign", "attestation.dsse.json")] {
        let help = run_ua(home.path(), &["evidence", command, "--help"]);
        assert!(help.status.success());
        let text = String::from_utf8_lossy(&help.stdout);
        assert!(text.contains(expected), "{text}");
    }
}

/// CLI v4 and v5 export, offline `sign --bundle` writing
/// `attestation.dsse.json`, offline `verify --bundle`, and offline
/// `key-export-pem` (verifying `$UA_HOME` stays completely untouched).
#[test]
fn cli_v4_v5_export_dsse_sign_verify_and_offline_key_export_pem() {
    let hub_home = tempdir().unwrap();
    let offline_home = tempdir().unwrap();
    let work = tempdir().unwrap();
    let key_file = work.path().join("operator.key");
    let cp_file = work.path().join("cp.json");

    // 1. Offline key-generate and offline key-export-pem (from --key-file and --public-key).
    let keygen =
        run_ua(offline_home.path(), &["evidence", "key-generate", "--out", key_file.to_str().unwrap()]);
    assert_eq!(keygen.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&keygen.stderr));
    let pub_key = json_stdout(&keygen)["public_key"].as_str().unwrap().to_string();

    let pem_from_file = run_ua(
        offline_home.path(),
        &["evidence", "key-export-pem", "--key-file", key_file.to_str().unwrap()],
    );
    assert_eq!(
        pem_from_file.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&pem_from_file.stderr)
    );
    let pem_str = String::from_utf8_lossy(&pem_from_file.stdout).into_owned();
    assert!(pem_str.starts_with("-----BEGIN PUBLIC KEY-----\n"), "unexpected PEM: {pem_str}");
    assert!(pem_str.ends_with("\n-----END PUBLIC KEY-----\n"), "unexpected PEM: {pem_str}");

    let pem_out_path = work.path().join("operator.pub.pem");
    let pem_from_hex = run_ua(
        offline_home.path(),
        &["evidence", "key-export-pem", "--public-key", &pub_key, "--out", pem_out_path.to_str().unwrap()],
    );
    assert_eq!(
        pem_from_hex.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&pem_from_hex.stderr)
    );
    assert_eq!(std::fs::read_to_string(&pem_out_path).unwrap(), pem_str);
    assert_eq!(ua_store::evidence_bundle::ed25519_spki_pem_to_public_key_hex(&pem_str).unwrap(), pub_key);
    assert!(
        std::fs::read_dir(offline_home.path()).unwrap().next().is_none(),
        "UA_HOME must remain empty after offline key-generate and key-export-pem"
    );

    // 2. Seed hub, add key, create & sign checkpoint.
    let add =
        run_ua(hub_home.path(), &["evidence", "key-add", "--key-id", "k-v4-cli", "--public-key", &pub_key]);
    assert_eq!(add.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&add.stderr));

    let db_path = hub_home.path().join("ua.db");
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let (seq, hash): (i64, String) = conn
        .query_row(
            "SELECT seq, entry_hash FROM event_log WHERE entry_hash IS NOT NULL ORDER BY seq DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    drop(conn);

    let cp_out = run_ua(
        hub_home.path(),
        &[
            "evidence",
            "checkpoint",
            "--id",
            "cp-v4-cli",
            "--class",
            "hub",
            "--key-id",
            "k-v4-cli",
            "--seq",
            &seq.to_string(),
            "--hash",
            &hash,
            "--out",
            cp_file.to_str().unwrap(),
        ],
    );
    assert_eq!(cp_out.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&cp_out.stderr));

    let cp_sig_out = run_ua(
        offline_home.path(),
        &[
            "evidence",
            "sign",
            "--key-file",
            key_file.to_str().unwrap(),
            "--checkpoint-file",
            cp_file.to_str().unwrap(),
        ],
    );
    assert_eq!(cp_sig_out.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&cp_sig_out.stderr));
    let cp_sig = String::from_utf8_lossy(&cp_sig_out.stdout).trim().to_string();
    let attach =
        run_ua(hub_home.path(), &["evidence", "attach", "--checkpoint", "cp-v4-cli", "--signature", &cp_sig]);
    assert_eq!(attach.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&attach.stderr));

    // 3. Default export (no --format) still writes v3.
    let v3_dir = work.path().join("bundle-v3-default");
    let exp_v3 = run_ua(
        hub_home.path(),
        &["evidence", "export", "--checkpoint", "cp-v4-cli", "--out", v3_dir.to_str().unwrap()],
    );
    assert_eq!(exp_v3.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&exp_v3.stderr));
    assert_eq!(json_stdout(&exp_v3)["format"].as_str(), Some("ua.evidence.bundle.v3"));

    // 4–6. Use the same signed checkpoint for both opt-in formats.
    // The expected predicate must match the selected format, even though
    // both use the same envelope filename and offline signing command.
    for version in ["v4", "v5"] {
        let dir = work.path().join(format!("bundle-{version}"));
        let path = dir.to_str().unwrap();
        let format = format!("ua.evidence.bundle.{version}");
        let export = run_ua(
            hub_home.path(),
            &["evidence", "export", "--checkpoint", "cp-v4-cli", "--out", path, "--format", version],
        );
        assert!(export.status.success(), "{}", String::from_utf8_lossy(&export.stderr));
        assert_eq!(json_stdout(&export)["format"], format);
        assert!(!dir.join("attestation.dsse.json").exists());
        assert!(!dir.join("manifest.sig").exists());

        let sign = run_ua(
            offline_home.path(),
            &["evidence", "sign", "--key-file", key_file.to_str().unwrap(), "--bundle", path],
        );
        assert!(sign.status.success(), "{}", String::from_utf8_lossy(&sign.stderr));
        let signed = json_stdout(&sign);
        assert_eq!(signed["format"], format);
        assert_eq!(signed["predicate_type"], format!("https://anonb3ll.dev/evidence/bundle/{version}"));
        assert!(dir.join("attestation.dsse.json").is_file());
        assert!(!dir.join("manifest.sig").exists());

        let verify = run_ua(
            offline_home.path(),
            &[
                "evidence",
                "verify",
                "--bundle",
                path,
                "--anchor-key",
                &pub_key,
                "--anchor-key-id",
                "k-v4-cli",
            ],
        );
        assert!(verify.status.success(), "{version}: {verify:?}");
        let verified = json_stdout(&verify);
        assert_eq!(verified["ok"], true);
        assert_eq!(verified["authorship"]["status"], "verified");
        // This checkpoint has a registered key but no release. A valid
        // signature alone cannot prove the policy behind a release.
        if version == "v5" {
            let trace = &verified["policy_trace"];
            assert_eq!(trace["result"], "missing-legacy");
            assert_eq!(trace["reason"], "no_released_artifact");
            assert_eq!(trace["independently_verified"], false);
        } else {
            assert!(verified.get("policy_trace").is_none());
        }
        let nc: Vec<&str> =
            verified["not_checked"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
        for check in ["merkle_consistency", "external_transparency_log", "rfc3161_timestamp"] {
            assert!(nc.contains(&check), "{version}: not_checked={nc:?}");
        }
        assert!(
            std::fs::read_dir(offline_home.path()).unwrap().next().is_none(),
            "UA_HOME must remain completely empty after all offline {version} CLI commands"
        );
    }

    let v4_dir = work.path().join("bundle-v4");
    // 7. Offline `sign --bundle` refuses v4 bundles with missing canonicalization,
    //    pretty-printed manifest.json, non-canonical file, or out-of-range integer.
    {
        use ua_store::evidence_bundle::{BundleManifest, sha256_hex, to_jcs_bytes};

        let make_unsigned_copy = |name: &str| {
            let dst = work.path().join(name);
            copy_dir_recursive(&v4_dir, &dst);
            let _ = std::fs::remove_file(dst.join("attestation.dsse.json"));
            dst
        };

        // 7a. Missing canonicalization.
        let missing_canon = make_unsigned_copy("sign-refuse-missing-canon");
        let mut m: BundleManifest =
            serde_json::from_slice(&std::fs::read(missing_canon.join("manifest.json")).unwrap()).unwrap();
        m.canonicalization = None;
        m.digest = m.recompute_digest().unwrap();
        std::fs::write(missing_canon.join("manifest.json"), to_jcs_bytes(&m).unwrap()).unwrap();
        let out = run_ua(
            offline_home.path(),
            &[
                "evidence",
                "sign",
                "--key-file",
                key_file.to_str().unwrap(),
                "--bundle",
                missing_canon.to_str().unwrap(),
            ],
        );
        assert_ne!(out.status.code(), Some(0), "missing canonicalization must refuse to sign");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("canonicalization"),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!missing_canon.join("attestation.dsse.json").exists());

        // 7b. Pretty-printed manifest.json.
        let pretty_manifest = make_unsigned_copy("sign-refuse-pretty-manifest");
        let m: BundleManifest =
            serde_json::from_slice(&std::fs::read(pretty_manifest.join("manifest.json")).unwrap()).unwrap();
        std::fs::write(pretty_manifest.join("manifest.json"), serde_json::to_vec_pretty(&m).unwrap())
            .unwrap();
        let out = run_ua(
            offline_home.path(),
            &[
                "evidence",
                "sign",
                "--key-file",
                key_file.to_str().unwrap(),
                "--bundle",
                pretty_manifest.to_str().unwrap(),
            ],
        );
        assert_ne!(out.status.code(), Some(0), "pretty-printed manifest.json must refuse to sign");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("bundle_not_canonical_jcs"),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!pretty_manifest.join("attestation.dsse.json").exists());

        // 7c. Non-canonical listed file (escaped ASCII key in withheld.json, manifest resealed).
        let non_canon_file = make_unsigned_copy("sign-refuse-non-canon-file");
        let withheld_str = std::fs::read_to_string(non_canon_file.join("withheld.json")).unwrap();
        let mutated = withheld_str.replace("\"total\"", "\"\\u0074otal\"");
        std::fs::write(non_canon_file.join("withheld.json"), &mutated).unwrap();
        let mut m: BundleManifest =
            serde_json::from_slice(&std::fs::read(non_canon_file.join("manifest.json")).unwrap()).unwrap();
        m.files.insert("withheld.json".into(), sha256_hex(mutated.as_bytes()));
        m.digest = m.recompute_digest().unwrap();
        std::fs::write(non_canon_file.join("manifest.json"), to_jcs_bytes(&m).unwrap()).unwrap();
        let out = run_ua(
            offline_home.path(),
            &[
                "evidence",
                "sign",
                "--key-file",
                key_file.to_str().unwrap(),
                "--bundle",
                non_canon_file.to_str().unwrap(),
            ],
        );
        assert_ne!(out.status.code(), Some(0), "non-canonical listed file must refuse to sign");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("bundle_not_canonical_jcs"),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!non_canon_file.join("attestation.dsse.json").exists());

        // 7d. Out-of-range integer in listed file (withheld.json total = 2^53 + 1, manifest resealed).
        let unsafe_int_file = make_unsigned_copy("sign-refuse-unsafe-int");
        let bad_withheld = br#"{"classes":{"private_records":9007199254740993},"total":9007199254740993}"#;
        std::fs::write(unsafe_int_file.join("withheld.json"), bad_withheld).unwrap();
        let mut m: BundleManifest =
            serde_json::from_slice(&std::fs::read(unsafe_int_file.join("manifest.json")).unwrap()).unwrap();
        m.files.insert("withheld.json".into(), sha256_hex(bad_withheld));
        m.digest = m.recompute_digest().unwrap();
        std::fs::write(unsafe_int_file.join("manifest.json"), to_jcs_bytes(&m).unwrap()).unwrap();
        let out = run_ua(
            offline_home.path(),
            &[
                "evidence",
                "sign",
                "--key-file",
                key_file.to_str().unwrap(),
                "--bundle",
                unsafe_int_file.to_str().unwrap(),
            ],
        );
        assert_ne!(out.status.code(), Some(0), "out-of-range integer must refuse to sign");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("integer_out_of_safe_range"),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!unsafe_int_file.join("attestation.dsse.json").exists());
    }
}

/// Slice S4b (#3390) + #3384 Part 2: CLI `--merkle` export (refused on v3,
/// emitted on v4), offline DSSE signing, offline `verify --bundle` with
/// `--pinned-merkle-size/--pinned-merkle-root` and `--trust-file`
/// `pinned_merkle_heads`, and `sign --bundle` refusing padded/uppercase
/// `manifest.files` digests in `v4`.
#[test]
fn cli_v4_merkle_export_sign_verify_and_strict_digest_sign_refusals() {
    use ua_store::evidence_bundle::{BundleManifest, MERKLE_FILE, UaV4MerkleFile, to_jcs_bytes};

    let hub_home = tempdir().unwrap();
    let offline_home = tempdir().unwrap();
    let work = tempdir().unwrap();
    let key_file = work.path().join("operator.key");
    let cp_file = work.path().join("cp.json");

    let keygen =
        run_ua(offline_home.path(), &["evidence", "key-generate", "--out", key_file.to_str().unwrap()]);
    assert_eq!(keygen.status.code(), Some(0));
    let pub_key = json_stdout(&keygen)["public_key"].as_str().unwrap().to_string();

    let add =
        run_ua(hub_home.path(), &["evidence", "key-add", "--key-id", "k-s4b-cli", "--public-key", &pub_key]);
    assert_eq!(add.status.code(), Some(0));

    let conn = rusqlite::Connection::open(hub_home.path().join("ua.db")).unwrap();
    let (seq, hash): (i64, String) = conn
        .query_row(
            "SELECT seq, entry_hash FROM event_log WHERE entry_hash IS NOT NULL ORDER BY seq DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    drop(conn);

    assert_eq!(
        run_ua(
            hub_home.path(),
            &[
                "evidence",
                "checkpoint",
                "--id",
                "cp-s4b-cli",
                "--class",
                "hub",
                "--key-id",
                "k-s4b-cli",
                "--seq",
                &seq.to_string(),
                "--hash",
                &hash,
                "--out",
                cp_file.to_str().unwrap(),
            ],
        )
        .status
        .code(),
        Some(0)
    );
    let cp_sig_out = run_ua(
        offline_home.path(),
        &[
            "evidence",
            "sign",
            "--key-file",
            key_file.to_str().unwrap(),
            "--checkpoint-file",
            cp_file.to_str().unwrap(),
        ],
    );
    assert_eq!(cp_sig_out.status.code(), Some(0));
    let cp_sig = String::from_utf8_lossy(&cp_sig_out.stdout).trim().to_string();
    assert_eq!(
        run_ua(
            hub_home.path(),
            &["evidence", "attach", "--checkpoint", "cp-s4b-cli", "--signature", &cp_sig]
        )
        .status
        .code(),
        Some(0)
    );

    // 1. `--merkle` refused on default `v3` export.
    let bad_v3_dir = work.path().join("bad-v3-merkle");
    let bad_v3 = run_ua(
        hub_home.path(),
        &[
            "evidence",
            "export",
            "--checkpoint",
            "cp-s4b-cli",
            "--out",
            bad_v3_dir.to_str().unwrap(),
            "--merkle",
        ],
    );
    assert_ne!(bad_v3.status.code(), Some(0), "--merkle on v3 must fail");
    assert!(
        String::from_utf8_lossy(&bad_v3.stderr).contains("v4"),
        "stderr: {}",
        String::from_utf8_lossy(&bad_v3.stderr)
    );
    assert!(!bad_v3_dir.exists());

    // 2. `--format v4 --merkle` exports `ledger/merkle.json` + `manifest.merkle`.
    let v4_merkle_dir = work.path().join("v4-merkle");
    let exp = run_ua(
        hub_home.path(),
        &[
            "evidence",
            "export",
            "--checkpoint",
            "cp-s4b-cli",
            "--out",
            v4_merkle_dir.to_str().unwrap(),
            "--format",
            "v4",
            "--merkle",
        ],
    );
    assert_eq!(exp.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&exp.stderr));
    let exp_json = json_stdout(&exp);
    assert_eq!(exp_json["format"].as_str(), Some("ua.evidence.bundle.v4"));
    assert_eq!(exp_json["merkle"]["file"].as_str(), Some(MERKLE_FILE));
    let merkle_file: UaV4MerkleFile =
        serde_json::from_slice(&std::fs::read(v4_merkle_dir.join(MERKLE_FILE)).unwrap()).unwrap();

    // 3. Offline `sign --bundle` signs the `--merkle` v4 bundle cleanly.
    let sign_out = run_ua(
        offline_home.path(),
        &[
            "evidence",
            "sign",
            "--key-file",
            key_file.to_str().unwrap(),
            "--bundle",
            v4_merkle_dir.to_str().unwrap(),
        ],
    );
    assert_eq!(sign_out.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&sign_out.stderr));
    assert!(v4_merkle_dir.join("attestation.dsse.json").exists());

    // 4. Verify without Merkle pin -> exit 0, `merkle_consistency` stays in `not_checked`.
    let ver_no_pin = run_ua(
        offline_home.path(),
        &[
            "evidence",
            "verify",
            "--bundle",
            v4_merkle_dir.to_str().unwrap(),
            "--anchor-key",
            &pub_key,
            "--anchor-key-id",
            "k-s4b-cli",
        ],
    );
    assert_eq!(ver_no_pin.status.code(), Some(0));
    let nc_no_pin: Vec<String> = json_stdout(&ver_no_pin)["not_checked"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    assert!(nc_no_pin.iter().any(|s| s == "merkle_consistency"), "{nc_no_pin:?}");

    // 5. Verify with CLI `--pinned-merkle-size` + `--pinned-merkle-root` -> exit 0, `merkle_consistency` dropped.
    let size_s = merkle_file.tree_size.to_string();
    let ver_cli_pin = run_ua(
        offline_home.path(),
        &[
            "evidence",
            "verify",
            "--bundle",
            v4_merkle_dir.to_str().unwrap(),
            "--anchor-key",
            &pub_key,
            "--anchor-key-id",
            "k-s4b-cli",
            "--pinned-merkle-size",
            &size_s,
            "--pinned-merkle-root",
            &merkle_file.root_hash,
        ],
    );
    assert_eq!(
        ver_cli_pin.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&ver_cli_pin.stderr)
    );
    let nc_cli_pin: Vec<String> = json_stdout(&ver_cli_pin)["not_checked"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    assert!(!nc_cli_pin.iter().any(|s| s == "merkle_consistency"), "{nc_cli_pin:?}");
    assert!(nc_cli_pin.iter().any(|s| s == "external_transparency_log"));
    assert!(nc_cli_pin.iter().any(|s| s == "rfc3161_timestamp"));

    // 6. Verify with `--trust-file` containing `pinned_merkle_heads` -> exit 0, `merkle_consistency` dropped.
    let trust_path = work.path().join("trust-merkle.json");
    std::fs::write(
        &trust_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "keys": [{ "key_id": "k-s4b-cli", "public_key": pub_key }],
            "pinned_merkle_heads": [{ "tree_size": merkle_file.tree_size, "root_hash": merkle_file.root_hash }]
        }))
        .unwrap(),
    )
    .unwrap();
    let ver_tf_pin = run_ua(
        offline_home.path(),
        &[
            "evidence",
            "verify",
            "--bundle",
            v4_merkle_dir.to_str().unwrap(),
            "--trust-file",
            trust_path.to_str().unwrap(),
        ],
    );
    assert_eq!(ver_tf_pin.status.code(), Some(0));
    let nc_tf_pin: Vec<String> = json_stdout(&ver_tf_pin)["not_checked"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    assert!(!nc_tf_pin.iter().any(|s| s == "merkle_consistency"), "{nc_tf_pin:?}");

    // 7. Wrong pinned root -> exit 1 `pinned_merkle_mismatch`; oversized pin -> exit 1 `shortened_merkle_tree`.
    let bad_root = "00".repeat(32);
    let ver_bad_pin = run_ua(
        offline_home.path(),
        &[
            "evidence",
            "verify",
            "--bundle",
            v4_merkle_dir.to_str().unwrap(),
            "--anchor-key",
            &pub_key,
            "--anchor-key-id",
            "k-s4b-cli",
            "--pinned-merkle-size",
            &size_s,
            "--pinned-merkle-root",
            &bad_root,
        ],
    );
    assert_eq!(ver_bad_pin.status.code(), Some(1));
    assert_eq!(json_stdout(&ver_bad_pin)["reason"].as_str(), Some("pinned_merkle_mismatch"));

    let bigger_s = (merkle_file.tree_size + 1).to_string();
    let ver_short = run_ua(
        offline_home.path(),
        &[
            "evidence",
            "verify",
            "--bundle",
            v4_merkle_dir.to_str().unwrap(),
            "--anchor-key",
            &pub_key,
            "--anchor-key-id",
            "k-s4b-cli",
            "--pinned-merkle-size",
            &bigger_s,
            "--pinned-merkle-root",
            &merkle_file.root_hash,
        ],
    );
    assert_eq!(ver_short.status.code(), Some(1));
    assert_eq!(json_stdout(&ver_short)["reason"].as_str(), Some("shortened_merkle_tree"));

    // 8. Offline `sign --bundle` refuses padded and uppercase `manifest.files` digests in `v4` (#3384 Part 2).
    for (label, mutate) in [
        ("padded", Box::new(|d: &str| format!("  {d}  ")) as Box<dyn Fn(&str) -> String>),
        ("uppercase", Box::new(|d: &str| d.to_ascii_uppercase())),
    ] {
        let dst = work.path().join(format!("sign-refuse-{label}-digest"));
        copy_dir_recursive(&v4_merkle_dir, &dst);
        std::fs::remove_file(dst.join("attestation.dsse.json")).unwrap();
        let mut m: BundleManifest =
            serde_json::from_slice(&std::fs::read(dst.join("manifest.json")).unwrap()).unwrap();
        let orig = m.files["withheld.json"].clone();
        m.files.insert("withheld.json".into(), mutate(&orig));
        m.digest = m.recompute_digest().unwrap();
        std::fs::write(dst.join("manifest.json"), to_jcs_bytes(&m).unwrap()).unwrap();

        let out = run_ua(
            offline_home.path(),
            &[
                "evidence",
                "sign",
                "--key-file",
                key_file.to_str().unwrap(),
                "--bundle",
                dst.to_str().unwrap(),
            ],
        );
        assert_ne!(out.status.code(), Some(0), "v4 sign must refuse {label} digest");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("invalid_file_digest"),
            "{label} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!dst.join("attestation.dsse.json").exists());
    }

    assert!(
        std::fs::read_dir(offline_home.path()).unwrap().next().is_none(),
        "UA_HOME must remain empty after offline v4 Merkle CLI commands"
    );
}
