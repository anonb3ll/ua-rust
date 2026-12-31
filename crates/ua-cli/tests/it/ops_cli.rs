//! Integration tests for `ua init`, `ua doctor`, `ua backup`, and `ua restore`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{Value, json};

/// `PATH` with a stand-in `tailscale` first, one that reports the daemon as
/// not running: `ua doctor`'s `tailscale_exposure` check then never reads the
/// host's Tailscale state, which would make `--strict` depend on the machine
/// (it warns when the test user is the Tailscale operator). The stand-in
/// lives next to the test's home, in its temporary directory.
fn test_path(home: &Path) -> std::ffi::OsString {
    let inherited = std::env::var_os("PATH").unwrap_or_default();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let bin = home.parent().expect("test homes live in a temporary directory").join("stub-bin");
        let stub = bin.join("tailscale");
        if !stub.exists() {
            fs::create_dir_all(&bin).unwrap();
            fs::write(
                &stub,
                "#!/bin/sh\necho \"failed to connect to local tailscaled; it doesn't appear to be running\" >&2\nexit 1\n",
            )
            .unwrap();
            fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let dirs: Vec<PathBuf> = std::iter::once(bin).chain(std::env::split_paths(&inherited)).collect();
        std::env::join_paths(dirs).unwrap()
    }
    #[cfg(not(unix))]
    {
        let _ = home;
        inherited
    }
}

fn ua_cmd(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ua"));
    cmd.env_clear().env("PATH", test_path(home)).env("HOME", home).env("UA_HOME", home).env("NO_COLOR", "1");
    cmd
}

fn parse_stdout_json(out: &Output) -> Value {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("invalid JSON on stdout ({e}):\nstdout:\n{stdout}\nstderr:\n{stderr}"))
}

#[test]
fn init_creates_valid_config_policy_and_initial_token_and_force_backs_up() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("hub-home");
    let workspace = root.path().join("work");

    // Non-interactive `ua init --agent operator` (human identity) must fail BEFORE
    // leaving `config.toml` behind on disk.
    let human_fail = ua_cmd(root.path())
        .args([
            "init",
            "--home",
            home.to_str().unwrap(),
            "--workspace",
            workspace.to_str().unwrap(),
            "--with-policy",
            "--agent",
            "operator",
        ])
        .output()
        .unwrap();
    assert!(!human_fail.status.success());
    assert!(!home.join("config.toml").exists(), "config.toml must not be left half-written");
    assert!(!home.join("policy.yaml").exists(), "policy.yaml must not be left half-written");

    let out = ua_cmd(root.path())
        .args([
            "init",
            "--home",
            home.to_str().unwrap(),
            "--workspace",
            workspace.to_str().unwrap(),
            "--with-policy",
            "--agent",
            "builder-1",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "ua init failed: stderr={}", String::from_utf8_lossy(&out.stderr));

    let rep = parse_stdout_json(&out);
    assert_eq!(rep["operator"], "operator");
    let tok = rep["issued_token"]["token"].as_str().expect("token returned");
    assert!(tok.starts_with("ua_"), "{tok}");

    let cfg_path = home.join("config.toml");
    let policy_path = home.join("policy.yaml");
    let db_path = home.join("ua.db");
    assert!(cfg_path.is_file());
    assert!(policy_path.is_file());
    assert!(db_path.is_file());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&home).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&policy_path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&db_path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    let cfg = ua_core::Config::load_from(&cfg_path).unwrap();
    assert_eq!(cfg.workspace_root(), workspace);
    assert_eq!(cfg.policy_file.as_deref(), Some(policy_path.as_path()));
    let loaded_policy = ua_tools::policy::load(&policy_path).unwrap();
    assert_eq!(loaded_policy.rules.len(), 1);

    // Re-running without --force refuses and keeps config unchanged.
    let before = fs::read_to_string(&cfg_path).unwrap();
    let rerun =
        ua_cmd(root.path()).args(["init", "--home", home.to_str().unwrap(), "--json"]).output().unwrap();
    assert!(!rerun.status.success());
    let stderr = String::from_utf8_lossy(&rerun.stderr);
    assert!(stderr.contains("already exists"), "{stderr}");
    assert_eq!(fs::read_to_string(&cfg_path).unwrap(), before);

    // Re-running with --force backs up existing config.toml and policy.yaml.
    let forced = ua_cmd(root.path())
        .args(["init", "--home", home.to_str().unwrap(), "--with-policy", "--force", "--json"])
        .output()
        .unwrap();
    assert!(forced.status.success(), "stderr={}", String::from_utf8_lossy(&forced.stderr));
    let forced_rep = parse_stdout_json(&forced);
    let baks = forced_rep["backed_up_files"].as_array().unwrap();
    assert_eq!(baks.len(), 2, "{forced_rep}");
    for b in baks {
        let p = Path::new(b.as_str().unwrap());
        assert!(p.is_file());
    }
}

#[test]
fn doctor_checks_permissions_schema_drift_pre_restore_and_non_loopback_flag() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("hub-home");

    // On an uninitialized home, doctor warns (does not create home or ua.db)
    // and fails under --strict.
    let pre = ua_cmd(&home).args(["doctor", "--json"]).output().unwrap();
    assert!(pre.status.success(), "stdout={}", String::from_utf8_lossy(&pre.stdout));
    assert!(!home.exists(), "ua doctor must never create a missing home or DB");

    let pre_strict = ua_cmd(&home).args(["doctor", "--json", "--strict"]).output().unwrap();
    assert!(!pre_strict.status.success());

    let init = ua_cmd(&home)
        .args(["init", "--home", home.to_str().unwrap(), "--with-policy", "--agent", "builder-1", "--json"])
        .output()
        .unwrap();
    assert!(init.status.success(), "stderr={}", String::from_utf8_lossy(&init.stderr));

    let ok_out = ua_cmd(&home).args(["doctor", "--json", "--strict"]).output().unwrap();
    assert!(ok_out.status.success(), "doctor --strict failed:\n{}", String::from_utf8_lossy(&ok_out.stdout));
    let ok_rep = parse_stdout_json(&ok_out);
    assert_eq!(ok_rep["ok"], true);
    assert!(
        ok_rep["checks"].as_array().unwrap().iter().any(|c| c["name"] == "schema" && c["status"] == "pass")
    );

    // Container bind (0.0.0.0:8765 with public_url and enforce_auth=true) warns by
    // default under --strict, and passes with --allow-non-loopback.
    let nl_warn = ua_cmd(&home)
        .env("UA_BIND", "0.0.0.0:8765")
        .env("UA_PUBLIC_URL", "https://hub.example.com")
        .args(["doctor", "--json", "--strict"])
        .output()
        .unwrap();
    assert!(!nl_warn.status.success());
    let nl_ok = ua_cmd(&home)
        .env("UA_BIND", "0.0.0.0:8765")
        .env("UA_PUBLIC_URL", "https://hub.example.com")
        .args(["doctor", "--json", "--strict", "--allow-non-loopback"])
        .output()
        .unwrap();
    assert!(nl_ok.status.success(), "stdout={}", String::from_utf8_lossy(&nl_ok.stdout));

    // Loose DB mode (0644) triggers permissions warning.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let db = home.join("ua.db");
        fs::set_permissions(&db, fs::Permissions::from_mode(0o644)).unwrap();
        let loose = ua_cmd(&home).args(["doctor", "--json", "--strict"]).output().unwrap();
        assert!(!loose.status.success());
        let rep = parse_stdout_json(&loose);
        assert!(
            rep["checks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["name"] == "permissions" && c["status"] == "warn")
        );
        fs::set_permissions(&db, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // Broken policy_file fails fail-closed check (exit 1).
    let policy_path = home.join("policy.yaml");
    let orig_policy = fs::read_to_string(&policy_path).unwrap();
    fs::write(&policy_path, "not: [valid: yaml").unwrap();
    let bad_pol = ua_cmd(&home).args(["doctor", "--json"]).output().unwrap();
    assert!(!bad_pol.status.success());
    let bad_pol_rep = parse_stdout_json(&bad_pol);
    assert!(
        bad_pol_rep["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "policy_file" && c["status"] == "fail")
    );

    // Empty configured policy_file (0 rules while enabled) fails as MISCONFIGURED (exit 1).
    fs::write(&policy_path, "rules: []\n").unwrap();
    let empty_pol = ua_cmd(&home).args(["doctor", "--json"]).output().unwrap();
    assert!(!empty_pol.status.success());
    let empty_pol_rep = parse_stdout_json(&empty_pol);
    assert!(empty_pol_rep["checks"].as_array().unwrap().iter().any(|c| c["name"] == "policy_file"
        && c["status"] == "fail"
        && c["detail"].as_str().is_some_and(|d| d.contains("MISCONFIGURED"))));

    // Missing configured policy_file fails closed (exit 1, never Warn).
    fs::remove_file(&policy_path).unwrap();
    let missing_pol = ua_cmd(&home).args(["doctor", "--json"]).output().unwrap();
    assert!(!missing_pol.status.success());
    let missing_pol_rep = parse_stdout_json(&missing_pol);
    assert!(
        missing_pol_rep["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "policy_file" && c["status"] == "fail")
    );
    fs::write(&policy_path, orig_policy).unwrap();

    // Rogue unexpected table fails `schema` check (matching `system_doctor`).
    let conn = rusqlite::Connection::open(home.join("ua.db")).unwrap();
    conn.execute("CREATE TABLE rogue_tbl (x INT)", []).unwrap();
    drop(conn);
    let rogue = ua_cmd(&home).args(["doctor", "--json"]).output().unwrap();
    assert!(!rogue.status.success());
    let rogue_rep = parse_stdout_json(&rogue);
    assert!(
        rogue_rep["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "schema" && c["status"] == "fail")
    );
    let conn = rusqlite::Connection::open(home.join("ua.db")).unwrap();
    conn.execute("DROP TABLE rogue_tbl", []).unwrap();
    drop(conn);

    // Dropped expected trigger (`event_log_no_delete`) fails `schema` check.
    let conn = rusqlite::Connection::open(home.join("ua.db")).unwrap();
    conn.execute("DROP TRIGGER event_log_no_delete", []).unwrap();
    let dropped_trig = ua_cmd(&home).args(["doctor", "--json"]).output().unwrap();
    assert!(!dropped_trig.status.success());
    let dropped_rep = parse_stdout_json(&dropped_trig);
    assert!(
        dropped_rep["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "schema" && c["status"] == "fail")
    );
    conn.execute_batch(
        "CREATE TRIGGER IF NOT EXISTS event_log_no_delete BEFORE DELETE ON event_log \
         BEGIN SELECT RAISE(ABORT, 'event_log is append-only'); END;",
    )
    .unwrap();
    drop(conn);

    // Schema drift fails `schema` check.
    let conn = rusqlite::Connection::open(home.join("ua.db")).unwrap();
    let orig_sum: String = conn
        .query_row("SELECT checksum FROM schema_parts WHERE name = 'ledger.v1'", [], |r| r.get(0))
        .unwrap();
    conn.execute("UPDATE schema_parts SET checksum = 'bad' WHERE name = 'ledger.v1'", []).unwrap();
    drop(conn);
    let drifted = ua_cmd(&home).args(["doctor", "--json"]).output().unwrap();
    assert!(!drifted.status.success());
    let drift_rep = parse_stdout_json(&drifted);
    assert!(
        drift_rep["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "schema" && c["status"] == "fail")
    );
    let conn = rusqlite::Connection::open(home.join("ua.db")).unwrap();
    conn.execute("UPDATE schema_parts SET checksum = ?1 WHERE name = 'ledger.v1'", [&orig_sum]).unwrap();

    // Tampered ledger fails ledger check (exit 1).
    conn.execute_batch(
        "DROP TRIGGER event_log_no_update; \
         UPDATE event_log SET payload = '{\"tampered\":true}' WHERE seq = 1;",
    )
    .unwrap();
    drop(conn);

    let tampered = ua_cmd(&home).args(["doctor", "--json"]).output().unwrap();
    assert!(!tampered.status.success());
    let tamp_rep = parse_stdout_json(&tampered);
    assert_eq!(tamp_rep["ok"], false);
    assert!(
        tamp_rep["checks"].as_array().unwrap().iter().any(|c| c["name"] == "ledger" && c["status"] == "fail")
    );
}

#[test]
fn backup_manifest_and_lock_protected_restore_roundtrip() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("hub-home");
    let db_path = home.join("ua.db");

    let init = ua_cmd(&home)
        .args(["init", "--home", home.to_str().unwrap(), "--agent", "builder-1", "--json"])
        .output()
        .unwrap();
    assert!(init.status.success(), "stderr={}", String::from_utf8_lossy(&init.stderr));

    // Insert an active UI session so we can test `--revoke-sessions` on restore.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "INSERT INTO ui_sessions (id_hash, label, csrf, method, created_at, expires_at) \
             VALUES ('sess1', 'operator', 'csrf1', 'passkey', '2026-11-20T00:00:00+00:00', '2026-11-21T00:00:00+00:00')",
            [],
        )
        .unwrap();
    }

    // Online backup works even while a shared HubLock (like `ua serve`) is held.
    let shared_lock = ua_import::HubLock::acquire_shared(&db_path, "serve").unwrap();
    let bak_path = root.path().join("backups/ua-snap.db");
    let bak_out =
        ua_cmd(&home).args(["backup", "--to", bak_path.to_str().unwrap(), "--manifest"]).output().unwrap();
    assert!(bak_out.status.success(), "backup failed: stderr={}", String::from_utf8_lossy(&bak_out.stderr));
    let bak_rep = parse_stdout_json(&bak_out);
    let sha = bak_rep["sha256"].as_str().unwrap().to_string();
    assert_eq!(sha.len(), 64);

    let manifest_path = root.path().join("backups/ua-snap.db.sha256.json");
    assert!(manifest_path.is_file());
    let manifest: Value = serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    assert_eq!(manifest["sha256"].as_str().unwrap(), sha);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&bak_path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&manifest_path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    // Non-dry-run restore must refuse while the shared HubLock is held.
    let blocked = ua_cmd(&home)
        .args(["restore", "--from", bak_path.to_str().unwrap(), "--force", "--expected-sha256", &sha])
        .output()
        .unwrap();
    assert!(!blocked.status.success());
    let blocked_err = String::from_utf8_lossy(&blocked.stderr);
    assert!(blocked_err.contains("Stop them first"), "{blocked_err}");

    // Dry-run succeeds even before stopping (does not touch ua.db).
    let dry = ua_cmd(&home)
        .args(["restore", "--from", bak_path.to_str().unwrap(), "--dry-run", "--expected-sha256", &sha])
        .output()
        .unwrap();
    assert!(dry.status.success(), "stderr={}", String::from_utf8_lossy(&dry.stderr));
    let dry_rep = parse_stdout_json(&dry);
    assert_eq!(dry_rep["dry_run"], true);
    assert_eq!(dry_rep["credential_counts"]["ui_sessions"], 1);
    assert_eq!(dry_rep["credential_counts"]["agent_tokens"], 1);

    drop(shared_lock);

    // Non-dry-run restore must refuse without `--expected-sha256` (unless `--allow-unpinned`).
    let unpinned =
        ua_cmd(&home).args(["restore", "--from", bak_path.to_str().unwrap(), "--force"]).output().unwrap();
    assert!(!unpinned.status.success());
    assert!(String::from_utf8_lossy(&unpinned.stderr).contains("--expected-sha256"));

    // Issue a second token so live DB diverges (one more ledger row than the backup).
    let tok2 = ua_cmd(&home).args(["token", "issue", "builder-2"]).output().unwrap();
    assert!(tok2.status.success(), "stderr={}", String::from_utf8_lossy(&tok2.stderr));

    // Wrong SHA-256 fails cleanly without replacing live DB.
    let bad_sha = "f".repeat(64);
    let mismatch = ua_cmd(&home)
        .args(["restore", "--from", bak_path.to_str().unwrap(), "--force", "--expected-sha256", &bad_sha])
        .output()
        .unwrap();
    assert!(!mismatch.status.success());
    assert!(String::from_utf8_lossy(&mismatch.stderr).contains("SHA-256 mismatch"));

    // Real restore succeeds with `--revoke-sessions`, writes `ops.restored` (ledger
    // count = 1 + the stamping-boundary marker + 1 = 3), creates 0600 safety
    // backup, and revokes `sess1`.
    let restored = ua_cmd(&home)
        .args([
            "restore",
            "--from",
            bak_path.to_str().unwrap(),
            "--force",
            "--expected-sha256",
            &sha,
            "--revoke-sessions",
        ])
        .output()
        .unwrap();
    assert!(
        restored.status.success(),
        "restore failed: stderr={}",
        String::from_utf8_lossy(&restored.stderr)
    );
    let rest_rep = parse_stdout_json(&restored);
    assert_eq!(rest_rep["dry_run"], false);
    assert_eq!(rest_rep["restored_event_seq"], 3);
    assert_eq!(rest_rep["credential_counts"]["ui_sessions"], 1);
    assert_eq!(rest_rep["credential_counts"]["agent_tokens"], 1);
    assert_eq!(rest_rep["revoked_sessions"]["ui_sessions"], 1);
    assert_eq!(rest_rep["revoked_sessions"]["agent_tokens"], 1);
    let safety = Path::new(rest_rep["safety_backup"].as_str().unwrap());
    assert!(safety.is_file());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&db_path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(safety).unwrap().permissions().mode() & 0o777, 0o600);
    }

    // Verify `ua doctor --json` sees both leftover `.pre-restore-*.bak` and
    // `auth_lockout` (since `--revoke-sessions` revoked the active agent token),
    // and passes once the safety backup is pruned and a fresh token is issued.
    let doc_warn = ua_cmd(&home).args(["doctor", "--json", "--strict"]).output().unwrap();
    assert!(!doc_warn.status.success());
    let doc_warn_rep = parse_stdout_json(&doc_warn);
    assert!(
        doc_warn_rep["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "pre_restore_backups" && c["status"] == "warn")
    );
    assert!(
        doc_warn_rep["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "auth_lockout" && c["status"] == "warn")
    );
    fs::remove_file(safety).unwrap();

    let reissue = ua_cmd(&home).args(["token", "issue", "builder-1"]).output().unwrap();
    assert!(reissue.status.success(), "stderr={}", String::from_utf8_lossy(&reissue.stderr));

    let doc_clean = ua_cmd(&home).args(["doctor", "--json", "--strict"]).output().unwrap();
    assert!(doc_clean.status.success(), "stdout={}", String::from_utf8_lossy(&doc_clean.stdout));

    // Leftover `.ua.db.restore.*.d` directory is flagged by `restore_staging`.
    let fake_staging = home.join(".ua.db.restore.1.2.d/rollback");
    fs::create_dir_all(&fake_staging).unwrap();
    let doc_staging = ua_cmd(&home).args(["doctor", "--json", "--strict"]).output().unwrap();
    assert!(!doc_staging.status.success());
    let doc_staging_rep = parse_stdout_json(&doc_staging);
    assert!(
        doc_staging_rep["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "restore_staging" && c["status"] == "warn")
    );
    fs::remove_dir_all(home.join(".ua.db.restore.1.2.d")).unwrap();

    // Also confirm `--allow-unpinned` opts out when desired.
    let unpinned_ok = ua_cmd(&home)
        .args([
            "restore",
            "--from",
            bak_path.to_str().unwrap(),
            "--force",
            "--allow-unpinned",
            "--no-safety-backup",
        ])
        .output()
        .unwrap();
    assert!(unpinned_ok.status.success(), "stderr={}", String::from_utf8_lossy(&unpinned_ok.stderr));
}

#[test]
fn auth_off_refuses_serve_and_fails_doctor_when_second_org_exists_and_keeps_single_org_parity() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("hub-home");

    let init = ua_cmd(&home)
        .args(["init", "--home", home.to_str().unwrap(), "--agent", "builder-1", "--json"])
        .output()
        .unwrap();
    assert!(init.status.success(), "init: {}", String::from_utf8_lossy(&init.stderr));

    // 1. Single-organization parity: with only `default`, `enforce_auth = false` on loopback
    //    warns in `ua doctor` (passes origin_security) and `ua serve` still starts cleanly.
    let single_doc = ua_cmd(&home)
        .env("UA_ENFORCE_AUTH", "false")
        .env("UA_BIND", "127.0.0.1:0")
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert!(
        single_doc.status.success(),
        "single-org doctor: {}",
        String::from_utf8_lossy(&single_doc.stdout)
    );
    let single_rep = parse_stdout_json(&single_doc);
    assert_eq!(single_rep["ok"], true);
    let find_check = |rep: &Value, name: &str| -> Value {
        rep["checks"].as_array().unwrap().iter().find(|c| c["name"] == name).cloned().unwrap()
    };
    assert_eq!(find_check(&single_rep, "auth_lockout")["status"], "warn");
    assert_eq!(find_check(&single_rep, "origin_security")["status"], "pass");

    // Verify `ua serve` starts and listens on loopback with 1 org + auth off.
    let mut child = ua_cmd(&home)
        .env("UA_ENFORCE_AUTH", "false")
        .env("UA_BIND", "127.0.0.1:0")
        .env("UA_LOG", "info")
        .arg("serve")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut reader = BufReader::new(child.stderr.take().unwrap());
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut started = false;
    let mut line = String::new();
    while Instant::now() < deadline {
        line.clear();
        let n = reader.read_line(&mut line).unwrap();
        if n == 0 {
            break;
        }
        if line.contains("hub listening") {
            started = true;
            break;
        }
    }
    #[cfg(unix)]
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    #[cfg(not(unix))]
    let _ = child.kill();
    let _ = child.wait();
    assert!(started, "single-org loopback `ua serve` with enforce_auth=false must still start");

    // 2. Add a second organization (`active`, then `suspended`): both `ua doctor` and
    //    `ua serve` must fail closed and name the organization count from the store.
    {
        let conn = rusqlite::Connection::open(home.join("ua.db")).unwrap();
        conn.execute(
            "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
             VALUES ('org-b', 'org-b', 'Org B', 'active', '[\"developer\"]', '2026-01-01T00:00:00+00:00')",
            [],
        )
        .unwrap();
    }

    for status in ["active", "suspended"] {
        if status == "suspended" {
            let conn = rusqlite::Connection::open(home.join("ua.db")).unwrap();
            conn.execute("UPDATE orgs SET status = 'suspended' WHERE id = 'org-b'", []).unwrap();
        }

        let doc = ua_cmd(&home)
            .env("UA_ENFORCE_AUTH", "false")
            .env("UA_BIND", "127.0.0.1:0")
            .args(["doctor", "--json"])
            .output()
            .unwrap();
        assert!(!doc.status.success(), "doctor must fail for {status} second org");
        let rep = parse_stdout_json(&doc);
        assert_eq!(rep["ok"], false, "status={status}: {rep}");
        for name in ["auth_lockout", "origin_security"] {
            let c = find_check(&rep, name);
            assert_eq!(c["status"], "fail", "status={status} {name}: {c}");
            let detail = c["detail"].as_str().unwrap();
            assert!(detail.contains("2 organizations"), "status={status} {name}: {detail}");
        }

        let serve = ua_cmd(&home)
            .env("UA_ENFORCE_AUTH", "false")
            .env("UA_BIND", "127.0.0.1:0")
            .env("UA_LOG", "info")
            .arg("serve")
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&serve.stderr);
        assert!(!serve.status.success(), "ua serve must refuse for {status} second org: {err}");
        assert!(err.contains("2 organizations"), "status={status}: {err}");
        assert!(err.contains("enforce_auth = false"), "status={status}: {err}");
        assert!(!err.contains("hub listening"), "status={status}: must refuse before binding: {err}");
    }

    // 3. With `enforce_auth = true` and 2 organizations, `ua doctor` passes auth/origin checks.
    let doc_enforced = ua_cmd(&home)
        .env("UA_ENFORCE_AUTH", "true")
        .env("UA_BIND", "127.0.0.1:0")
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert!(
        doc_enforced.status.success(),
        "doctor with enforce_auth=true failed: {}",
        String::from_utf8_lossy(&doc_enforced.stdout)
    );
    let rep_enforced = parse_stdout_json(&doc_enforced);
    assert_eq!(find_check(&rep_enforced, "auth_lockout")["status"], "pass");
    assert_eq!(find_check(&rep_enforced, "origin_security")["status"], "pass");
}

/// Stray `UA_MEMORY_*` environment variables (e.g. Python hub vars such as
/// `UA_MEMORY_PROVIDER` or `UA_MEMORY_RRF_K`) must NOT break config loading,
/// while the five supported `UA_MEMORY_*` overrides still apply.
#[test]
fn stray_ua_memory_env_vars_do_not_break_config_load() {
    let dir = tempfile::tempdir().unwrap();
    let out = ua_cmd(dir.path())
        .env("UA_MEMORY_PROVIDER", "fastembed")
        .env("UA_MEMORY_RRF_K", "60")
        .env("UA_MEMORY_EMBEDDER", "off")
        .env("UA_MEMORY_OLLAMA_MODEL", "custom-ollama-model")
        .arg("config")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "ua config failed with stray UA_MEMORY_* vars:\n{stderr}\n{stdout}");
    let cfg: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid JSON ({e}): {stdout}"));
    assert_eq!(cfg["memory"]["embedder"], "off");
    assert_eq!(cfg["memory"]["ollama_model"], "custom-ollama-model");
}

/// Regression for #2901: with `enforce_auth = true`, no static tokens, and
/// only an expired active managed token in `agent_tokens`, `ua doctor` must
/// warn on `auth_lockout` (and fail `--strict`) rather than report PASS.
#[test]
fn doctor_auth_lockout_warns_when_only_active_token_is_expired() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("hub");
    let find_check = |rep: &Value, name: &str| -> Value {
        rep["checks"].as_array().unwrap().iter().find(|c| c["name"] == name).cloned().unwrap()
    };

    let init = ua_cmd(&home).args(["init", "--agent", "builder-1"]).output().unwrap();
    assert!(init.status.success(), "ua init failed: {}", String::from_utf8_lossy(&init.stderr));

    // Before expiry: active managed token makes `auth_lockout` pass.
    let before = ua_cmd(&home).args(["doctor", "--json"]).output().unwrap();
    assert!(before.status.success(), "doctor before expiry failed");
    let before_rep = parse_stdout_json(&before);
    assert_eq!(find_check(&before_rep, "auth_lockout")["status"], "pass");

    // Expire the only active token while leaving `status = 'active'`.
    {
        let conn = rusqlite::Connection::open(home.join("ua.db")).unwrap();
        let n = conn
            .execute(
                "UPDATE agent_tokens SET expires_at = '2020-01-01T00:00:00+00:00' WHERE status = 'active'",
                [],
            )
            .unwrap();
        assert_eq!(n, 1, "expected exactly one active managed token from ua init");
    }

    let after = ua_cmd(&home).args(["doctor", "--json"]).output().unwrap();
    let after_rep = parse_stdout_json(&after);
    assert_eq!(
        find_check(&after_rep, "auth_lockout")["status"],
        "warn",
        "expired-only active token must warn on auth_lockout: {after_rep}"
    );
    let strict = ua_cmd(&home).args(["doctor", "--json", "--strict"]).output().unwrap();
    assert!(!strict.status.success(), "doctor --strict must fail when every managed token is expired");
}

/// A `ua` command for `ua backup --dir` tests: `PATH` is `stubs` (stand-ins
/// for gsutil and gcloud) and the system directories, so no real Cloud SDK on
/// the machine is ever reached.
#[cfg(unix)]
fn ua_backup_cmd(home: &Path, stubs: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ua"));
    let path = std::env::join_paths([stubs, Path::new("/usr/bin"), Path::new("/bin")]).unwrap();
    cmd.env_clear().env("PATH", path).env("HOME", home).env("UA_HOME", home).env("NO_COLOR", "1");
    cmd
}

/// Write executable `gcloud` and `gsutil` stand-ins into `dir`. `works`
/// names the one that copies (`$GS_ROOT/<object name>`, logging its
/// arguments to `$GS_ROOT/log`); the other, or both with `"none"`, fails as
/// a denied upload would.
#[cfg(unix)]
fn write_gcs_stubs(dir: &Path, works: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir_all(dir).unwrap();
    let gcloud = if works == "gcloud" {
        "#!/bin/sh\necho \"gcloud $*\" >> \"$GS_ROOT/log\"\ncp \"$3\" \"$GS_ROOT/${4##*/}\"\n"
    } else {
        "#!/bin/sh\necho 'ERROR: (gcloud.storage.cp) 403 denied' >&2\nexit 1\n"
    };
    let gsutil = if works == "gsutil" {
        "#!/bin/sh\necho \"gsutil $*\" >> \"$GS_ROOT/log\"\ncp \"$2\" \"$GS_ROOT/${3##*/}\"\n"
    } else {
        "#!/bin/sh\necho 'AccessDeniedException: 403 gsutil denied' >&2\nexit 1\n"
    };
    for (name, body) in [("gcloud", gcloud), ("gsutil", gsutil)] {
        let p = dir.join(name);
        fs::write(&p, body).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

/// An `age` stand-in for `age -r R -o OUT IN`: OUT is `AGE:R` then IN's bytes.
/// With `ok = false` it fails.
#[cfg(unix)]
fn write_age_stub(dir: &Path, ok: bool) {
    use std::os::unix::fs::PermissionsExt;
    let body = if ok {
        "#!/bin/sh\n{ echo \"AGE:$2\"; cat \"$5\"; } > \"$4\"\n"
    } else {
        "#!/bin/sh\necho 'age: error: bad recipient' >&2\nexit 1\n"
    };
    let p = dir.join("age");
    fs::write(&p, body).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(unix)]
fn private_dir(p: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir_all(p).unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap();
}

#[cfg(unix)]
fn init_hub(home: &Path) {
    let init = ua_cmd(home)
        .args(["init", "--home", home.to_str().unwrap(), "--agent", "builder-1", "--json"])
        .output()
        .unwrap();
    assert!(init.status.success(), "stderr={}", String::from_utf8_lossy(&init.stderr));
}

#[cfg(unix)]
#[test]
fn scheduled_backup_verifies_prunes_and_copies_offsite() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("hub-home");
    init_hub(&home);
    let dir = root.path().join("backups");
    private_dir(&dir);
    let gs_root = root.path().join("gcs");
    fs::create_dir_all(&gs_root).unwrap();
    let stubs = root.path().join("gcs-stubs");
    write_gcs_stubs(&stubs, "gcloud");

    // A manifest recording `recorded` (its size and SHA-256).
    let manifest_of = |recorded: &[u8]| {
        use sha2::{Digest, Sha256};
        json!({ "sha256": hex::encode(Sha256::digest(recorded)), "bytes": recorded.len() }).to_string()
    };
    // Older completed generations (a snapshot plus a manifest that matches
    // it), what interrupted runs leave behind, and a file retention must
    // never touch.
    for name in [
        "ua-20200108T031500Z.db",
        "ua-20200107T031500Z.db",
        "ua-20200101T031500Z.db",
        "ua-20191225T031500Z.db",
    ] {
        fs::write(dir.join(name), b"old").unwrap();
        fs::write(dir.join(format!("{name}.sha256.json")), manifest_of(b"old")).unwrap();
    }
    // Later on Jan 8, same size, but its manifest's digest is another file's:
    // it must not take Jan 8's slot either, and is left for an operator.
    fs::write(dir.join("ua-20200108T221500Z.db"), b"bad").unwrap();
    fs::write(dir.join("ua-20200108T221500Z.db.sha256.json"), manifest_of(b"old")).unwrap();
    // Later on Jan 8 than the verified pair, but never verified: it must not
    // take Jan 8's slot.
    fs::write(dir.join("ua-20200108T231500Z.db"), b"orphan").unwrap();
    fs::write(dir.join(".ua-20200108T231600Z.db.partial"), b"partial").unwrap();
    fs::write(dir.join("ua-20200102T031500Z.db.sha256.json"), b"{}").unwrap();
    fs::write(dir.join("ua-20200101T031500Z.db-wal"), b"").unwrap();
    fs::write(dir.join("notes.txt"), b"keep me").unwrap();

    let out = ua_backup_cmd(&home, &stubs)
        .env("GS_ROOT", &gs_root)
        .args([
            "backup",
            "--dir",
            dir.to_str().unwrap(),
            "--keep-daily",
            "2",
            "--keep-weekly",
            "1",
            "--gcs-uri",
            "gs://bucket/ua-rust/",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr={}", String::from_utf8_lossy(&out.stderr));
    let rep = parse_stdout_json(&out);

    let snap = PathBuf::from(rep["path"].as_str().unwrap());
    let name = snap.file_name().unwrap().to_str().unwrap().to_string();
    assert!(
        name.starts_with("ua-") && name.ends_with("Z.db") && name.len() == "ua-20261209T031500Z.db".len()
    );
    assert_eq!(snap.parent().unwrap(), dir);
    let sha = rep["backup"]["sha256"].as_str().unwrap();
    assert_eq!(rep["verified"]["sha256"].as_str().unwrap(), sha);
    assert_eq!(rep["verified"]["quick_check"], "ok");
    assert_eq!(rep["verified"]["ledger_ok"], true);
    let manifest: Value =
        serde_json::from_str(&fs::read_to_string(dir.join(format!("{name}.sha256.json"))).unwrap()).unwrap();
    assert_eq!(manifest["sha256"].as_str().unwrap(), sha);
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&snap).unwrap().permissions().mode() & 0o777, 0o600);
    }

    // 2 days (today, Jan 8), then 1 older ISO week (Jan 7, 2020-W02).
    let mut left: Vec<String> =
        fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    left.sort();
    let mut want = vec![
        ".ua-backup.lock".to_string(),
        "notes.txt".to_string(),
        "ua-20200107T031500Z.db".to_string(),
        "ua-20200107T031500Z.db.sha256.json".to_string(),
        "ua-20200108T031500Z.db".to_string(),
        "ua-20200108T031500Z.db.sha256.json".to_string(),
        "ua-20200108T221500Z.db".to_string(),
        "ua-20200108T221500Z.db.sha256.json".to_string(),
        name.clone(),
        format!("{name}.sha256.json"),
    ];
    want.sort();
    assert_eq!(left, want);
    assert_eq!(rep["retention"]["kept"], 3);
    // Two old pairs, the orphan, the partial, the lone manifest, the sidecar.
    assert_eq!(rep["retention"]["removed"].as_array().unwrap().len(), 8, "{}", rep["retention"]);
    assert_eq!(
        rep["retention"]["mismatched"],
        json!([dir.join("ua-20200108T221500Z.db").display().to_string()]),
        "{}",
        rep["retention"]
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("does not match its manifest"));

    // Offsite: the snapshot, then its manifest, byte for byte.
    assert_eq!(rep["offsite"]["status"], "ok");
    assert_eq!(rep["offsite"]["tool"], "gcloud", "gcloud storage is preferred over gsutil");
    assert_eq!(rep["offsite"]["encrypted"], false);
    assert_eq!(rep["offsite"]["objects"][0], format!("gs://bucket/ua-rust/{name}"));
    let log = fs::read_to_string(gs_root.join("log")).unwrap();
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(lines.len(), 2, "{log}");
    assert!(lines[0].starts_with("gcloud storage cp "), "{log}");
    assert!(lines[0].ends_with(&format!("gs://bucket/ua-rust/{name}")), "{log}");
    assert!(lines[1].ends_with(&format!("gs://bucket/ua-rust/{name}.sha256.json")), "{log}");
    assert_eq!(fs::read(gs_root.join(&name)).unwrap(), fs::read(&snap).unwrap());

    // The snapshot restores: a pinned dry run against it passes.
    let dry = ua_cmd(&home)
        .args(["restore", "--from", snap.to_str().unwrap(), "--dry-run", "--expected-sha256", sha])
        .output()
        .unwrap();
    assert!(dry.status.success(), "stderr={}", String::from_utf8_lossy(&dry.stderr));
}

#[cfg(unix)]
#[test]
fn scheduled_backup_encrypts_the_offsite_snapshot_with_age() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("hub-home");
    init_hub(&home);
    let dir = root.path().join("backups");
    private_dir(&dir);
    let gs_root = root.path().join("gcs");
    fs::create_dir_all(&gs_root).unwrap();
    let stubs = root.path().join("gcs-stubs");
    // gcloud is refused here, so this also covers the gsutil fallback.
    write_gcs_stubs(&stubs, "gsutil");
    write_age_stub(&stubs, true);

    let out = ua_backup_cmd(&home, &stubs)
        .env("GS_ROOT", &gs_root)
        .env("UA_BACKUP_AGE_RECIPIENT", "age1testrecipient")
        .args(["backup", "--dir", dir.to_str().unwrap(), "--gcs-uri", "gs://bucket/ua-rust"])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr={}", String::from_utf8_lossy(&out.stderr));
    let rep = parse_stdout_json(&out);
    let snap = PathBuf::from(rep["path"].as_str().unwrap());
    let name = snap.file_name().unwrap().to_str().unwrap().to_string();
    assert_eq!(rep["offsite"]["status"], "ok", "{}", rep["offsite"]);
    assert_eq!(rep["offsite"]["tool"], "gsutil");
    assert_eq!(rep["offsite"]["encrypted"], true);
    assert_eq!(rep["offsite"]["objects"][0], format!("gs://bucket/ua-rust/{name}.age"));
    assert_eq!(rep["offsite"]["objects"][1], format!("gs://bucket/ua-rust/{name}.sha256.json"));

    // Only ciphertext leaves the host; the plaintext manifest rides beside it.
    assert!(!gs_root.join(&name).exists(), "the plaintext snapshot is never uploaded");
    let uploaded = fs::read(gs_root.join(format!("{name}.age"))).unwrap();
    let mut want = b"AGE:age1testrecipient\n".to_vec();
    want.extend(fs::read(&snap).unwrap());
    assert_eq!(uploaded, want);
    assert!(gs_root.join(format!("{name}.sha256.json")).is_file());
    // The temporary encrypted copy is removed from the backup directory.
    assert!(!dir.join(format!("{name}.age")).exists());

    // An age failure fails the run, keeps the snapshot, uploads nothing.
    write_age_stub(&stubs, false);
    fs::remove_file(gs_root.join("log")).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let out = ua_backup_cmd(&home, &stubs)
        .env("GS_ROOT", &gs_root)
        .args(["backup", "--dir", dir.to_str().unwrap(), "--gcs-uri", "gs://b/p", "--age-recipient", "age1x"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let rep = parse_stdout_json(&out);
    assert_eq!(rep["offsite"]["status"], "failed");
    assert!(rep["offsite"]["error"].as_str().unwrap().starts_with("age:"), "{}", rep["offsite"]);
    assert!(PathBuf::from(rep["path"].as_str().unwrap()).is_file());
    assert!(!gs_root.join("log").exists(), "nothing was uploaded");
    let leftovers = fs::read_dir(&dir)
        .unwrap()
        .filter(|e| e.as_ref().unwrap().path().extension().is_some_and(|x| x == "age"))
        .count();
    assert_eq!(leftovers, 0);
}

#[cfg(unix)]
#[test]
fn scheduled_backup_offsite_failure_fails_the_run_and_keeps_the_snapshot() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("hub-home");
    init_hub(&home);
    let dir = root.path().join("backups");
    private_dir(&dir);
    let stubs = root.path().join("gcs-stubs");
    write_gcs_stubs(&stubs, "none");

    // The bucket comes from the environment this time.
    let out = ua_backup_cmd(&home, &stubs)
        .env("UA_BACKUP_GCS_URI", "gs://bucket/ua-rust")
        .args(["backup", "--dir", dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("offsite copy failed"), "{stderr}");
    let rep = parse_stdout_json(&out);
    assert_eq!(rep["offsite"]["status"], "failed");
    let err = rep["offsite"]["error"].as_str().unwrap();
    assert!(err.contains("gsutil") && err.contains("gcloud") && err.contains("403"), "{err}");
    let snap = PathBuf::from(rep["path"].as_str().unwrap());
    assert!(snap.is_file(), "the local snapshot is kept");

    // No bucket configured: the copy is skipped and the run succeeds.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let out = ua_backup_cmd(&home, &stubs).args(["backup", "--dir", dir.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "stderr={}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(parse_stdout_json(&out)["offsite"]["status"], "skipped");
}

#[cfg(unix)]
#[test]
fn scheduled_backup_refuses_to_overlap_another_run() {
    use std::os::fd::AsRawFd;
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("hub-home");
    init_hub(&home);
    let dir = root.path().join("backups");
    private_dir(&dir);
    let stubs = root.path().join("gcs-stubs");
    write_gcs_stubs(&stubs, "none");

    // Stand in for a run that is still going: hold the directory lock.
    let held = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(".ua-backup.lock"))
        .unwrap();
    // SAFETY: flock on a descriptor this test owns.
    assert_eq!(unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
    let out = ua_backup_cmd(&home, &stubs).args(["backup", "--dir", dir.to_str().unwrap()]).output().unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("in progress"), "{stderr}");
    let names: Vec<String> =
        fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    assert_eq!(names, [".ua-backup.lock"], "the refused run wrote nothing");

    drop(held);
    let out = ua_backup_cmd(&home, &stubs).args(["backup", "--dir", dir.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "stderr={}", String::from_utf8_lossy(&out.stderr));
}

#[cfg(unix)]
#[test]
fn scheduled_backup_refuses_unsafe_dirs_and_mixed_modes() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("hub-home");
    init_hub(&home);
    let stubs = root.path().join("gcs-stubs");
    write_gcs_stubs(&stubs, "gcloud");

    let shared = root.path().join("shared");
    fs::create_dir_all(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o770)).unwrap();
    let out =
        ua_backup_cmd(&home, &stubs).args(["backup", "--dir", shared.to_str().unwrap()]).output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("writable by group or others"));
    assert_eq!(fs::read_dir(&shared).unwrap().count(), 0, "nothing written to a refused directory");

    let real = root.path().join("real");
    private_dir(&real);
    let link = root.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let out =
        ua_backup_cmd(&home, &stubs).args(["backup", "--dir", link.to_str().unwrap()]).output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("symbolic link"));

    let bad_uri = ua_backup_cmd(&home, &stubs)
        .args(["backup", "--dir", real.to_str().unwrap(), "--gcs-uri", "s3://bucket"])
        .output()
        .unwrap();
    assert!(!bad_uri.status.success());
    assert_eq!(fs::read_dir(&real).unwrap().count(), 0, "a bad URI is refused before any snapshot");

    for args in [
        vec!["backup", "--to", "x.db", "--dir", "y"],
        vec!["backup", "--to", "x.db", "--keep-daily", "3"],
        vec!["backup", "--to", "x.db", "--gcs-uri", "gs://b"],
        vec!["backup", "--to", "x.db", "--age-recipient", "age1x"],
        vec!["backup", "--dir", "y", "--force"],
        vec!["backup"],
    ] {
        let out = ua_backup_cmd(&home, &stubs).args(&args).output().unwrap();
        assert!(!out.status.success(), "{args:?} should be refused");
    }
    let out = ua_backup_cmd(&home, &stubs)
        .args(["backup", "--dir", real.to_str().unwrap(), "--keep-daily", "0"])
        .output()
        .unwrap();
    assert!(!out.status.success());
}

#[test]
fn token_issue_refuses_case_variant_human_and_revoke_handles_case_and_renamed_agent() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("hub-home");
    let workspace = root.path().join("work");

    let init = ua_cmd(root.path())
        .args([
            "init",
            "--home",
            home.to_str().unwrap(),
            "--workspace",
            workspace.to_str().unwrap(),
            "--operator",
            "alice",
            "--agent",
            "builder-1",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(init.status.success(), "init stderr={}", String::from_utf8_lossy(&init.stderr));

    // Case-variant human label ("ALICE" when configured operator is "alice") must
    // still require an interactive operator terminal.
    let human_upper =
        ua_cmd(&home).env("UA_AGENT_LABEL", "builder-1").args(["token", "issue", "ALICE"]).output().unwrap();
    assert!(!human_upper.status.success(), "uppercase human label must be refused without operator TTY");
    let stderr = String::from_utf8_lossy(&human_upper.stderr);
    assert!(stderr.contains("interactive terminal"), "unexpected stderr: {stderr}");

    // Whitespace-only label must be refused cleanly.
    let empty_issue = ua_cmd(&home).args(["token", "issue", "   "]).output().unwrap();
    assert!(!empty_issue.status.success());

    // A name the hub sends its own messages under gets no agent token.
    let hub_like = ua_cmd(&home).args(["token", "issue", "Hub-node"]).output().unwrap();
    assert!(!hub_like.status.success());
    let stderr = String::from_utf8_lossy(&hub_like.stderr);
    assert!(stderr.contains("reserved for the hub's own messages"), "unexpected stderr: {stderr}");

    // Issue a token for `builder-2` and revoke it using uppercase `BUILDER-2` (unbound row).
    let issue_b2 = ua_cmd(&home).args(["token", "issue", "builder-2"]).output().unwrap();
    assert!(issue_b2.status.success(), "stderr={}", String::from_utf8_lossy(&issue_b2.stderr));
    let revoke_b2 = ua_cmd(&home).args(["token", "revoke", "BUILDER-2"]).output().unwrap();
    assert!(revoke_b2.status.success(), "stderr={}", String::from_utf8_lossy(&revoke_b2.stderr));
    let revoke_b2_out = String::from_utf8_lossy(&revoke_b2.stdout);
    assert!(revoke_b2_out.contains("revoked 1 token(s)"), "stdout={revoke_b2_out}");

    // Simulate a renamed agent: create `old-worker` with `agent_id = 'aid-rename-1'`,
    // bind its token, then rename the `agents` row to `new-worker`.
    let conn = rusqlite::Connection::open(home.join("ua.db")).unwrap();
    conn.execute(
        "INSERT INTO agents (label, org_id, agent_id, created_at, updated_at) \
         VALUES ('old-worker', 'default', 'aid-rename-1', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO agent_tokens (org_id, agent_label, agent_id, token_hash, status, issued_at, issued_by) \
         VALUES ('default', 'old-worker', 'aid-rename-1', 'hash_renamed_worker_1', 'active', '2026-01-01T00:00:00+00:00', 'cli')",
        [],
    )
    .unwrap();
    conn.execute("UPDATE agents SET label = 'new-worker' WHERE agent_id = 'aid-rename-1'", []).unwrap();
    drop(conn);

    // Revoking by the old label leaves the bound token active (safer when a label
    // is reused) and prints a hint naming the current label on stderr.
    let revoke_old = ua_cmd(&home).args(["token", "revoke", "old-worker"]).output().unwrap();
    assert!(revoke_old.status.success(), "stderr={}", String::from_utf8_lossy(&revoke_old.stderr));
    let old_stdout = String::from_utf8_lossy(&revoke_old.stdout);
    let old_stderr = String::from_utf8_lossy(&revoke_old.stderr);
    assert!(old_stdout.contains("revoked 0 token(s)"), "stdout={old_stdout}");
    assert!(
        old_stderr.contains("new-worker") && old_stderr.contains("aid-rename-1"),
        "expected hint naming current label and agent_id on stderr, got: {old_stderr}"
    );

    // Revoking by the new label (even different case) revokes the bound token
    // and records agent_id + count in the ledger event.
    let revoke_renamed = ua_cmd(&home).args(["token", "revoke", "New-Worker"]).output().unwrap();
    assert!(revoke_renamed.status.success(), "stderr={}", String::from_utf8_lossy(&revoke_renamed.stderr));
    let out_str = String::from_utf8_lossy(&revoke_renamed.stdout);
    assert!(out_str.contains("revoked 1 token(s)"), "stdout={out_str}");

    let conn = rusqlite::Connection::open(home.join("ua.db")).unwrap();
    let last_payload: String = conn
        .query_row(
            "SELECT payload FROM event_log WHERE channel = 'agent.token.revoked' ORDER BY seq DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let ev: Value = serde_json::from_str(&last_payload).unwrap();
    assert_eq!(ev["agent"], "New-Worker");
    assert_eq!(ev["agent_id"], "aid-rename-1");
    assert_eq!(ev["count"], 1);
}

/// `ua token revoke-id` ends one token of an agent that holds two; the
/// label-wide `ua token revoke` still ends the rest.
#[test]
fn token_revoke_id_ends_one_token_and_revoke_still_ends_the_rest() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("hub-home");
    let workspace = root.path().join("work");
    let run = |args: &[&str]| {
        let out = ua_cmd(&home).args(args).output().unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let init = ua_cmd(root.path())
        .args([
            "init",
            "--home",
            home.to_str().unwrap(),
            "--workspace",
            workspace.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(init.status.success(), "init stderr={}", String::from_utf8_lossy(&init.stderr));
    for _ in 0..2 {
        let (ok, _, err) = run(&["token", "issue", "builder-1"]);
        assert!(ok, "stderr={err}");
    }
    let rows = || -> Vec<(i64, String)> {
        let conn = rusqlite::Connection::open(home.join("ua.db")).unwrap();
        let mut stmt = conn.prepare("SELECT id, status FROM agent_tokens ORDER BY id").unwrap();
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().collect::<Result<_, _>>().unwrap()
    };
    let events = || -> Vec<(String, Value)> {
        let conn = rusqlite::Connection::open(home.join("ua.db")).unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT originator, payload FROM event_log WHERE channel = 'agent.token.revoked' ORDER BY seq",
            )
            .unwrap();
        stmt.query_map([], |r| Ok((r.get(0)?, r.get::<_, String>(1)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .map(|(by, payload)| (by, serde_json::from_str(&payload).unwrap()))
            .collect()
    };
    let (first, second) = (rows()[0].0, rows()[1].0);

    let (ok, out, err) = run(&["token", "revoke-id", &first.to_string()]);
    assert!(ok && out.contains(&format!("revoked token {first}")), "stdout={out} stderr={err}");
    assert_eq!(rows(), [(first, "revoked".to_string()), (second, "active".to_string())]);
    let recorded = events();
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    let (by, event) = &recorded[0];
    assert_eq!(by, "cli");
    assert_eq!(event["token_ids"], serde_json::json!([first]));
    assert_eq!(event["agent"], "builder-1");

    // Again, and for an id no token has: nothing changes, nothing is recorded.
    for id in [first, 9_999] {
        let (ok, out, err) = run(&["token", "revoke-id", &id.to_string()]);
        assert!(ok && out.contains("nothing changed"), "stdout={out} stderr={err}");
    }
    for bad in ["0", "builder-1"] {
        assert!(!run(&["token", "revoke-id", bad]).0, "{bad} is not a token id");
    }
    assert_eq!(events().len(), 1);

    let (ok, out, err) = run(&["token", "revoke", "builder-1"]);
    assert!(ok && out.contains("revoked 1 token(s)"), "stdout={out} stderr={err}");
    assert!(rows().iter().all(|(_, s)| s == "revoked"), "{:?}", rows());
}

/// `ua token issue --ttl-days` stores one expiry, prints it with the id on
/// stderr and stops authenticating once it has passed. Without the option the
/// command does what it did before.
#[test]
fn token_issue_with_ttl_days_expires_and_reports_the_stored_id_and_expiry() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("hub-home");
    let workspace = root.path().join("work");
    let run = |args: &[&str]| {
        let out = ua_cmd(&home).args(args).output().unwrap();
        (out.status.success(), String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap())
    };
    let init = ua_cmd(root.path())
        .args(["init", "--home", home.to_str().unwrap(), "--workspace", workspace.to_str().unwrap()])
        .args(["--operator", "alice", "--agent", "builder-1", "--json"])
        .output()
        .unwrap();
    assert!(init.status.success(), "init stderr={}", String::from_utf8_lossy(&init.stderr));

    let db = || rusqlite::Connection::open(home.join("ua.db")).unwrap();
    type Row = (i64, String, String, String, Option<String>, Option<String>);
    let rows = || -> Vec<Row> {
        db().prepare(
            "SELECT id, agent_label, token_hash, issued_at, expires_at, note FROM agent_tokens ORDER BY id",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
    };
    let events = || -> Vec<String> {
        db().prepare("SELECT payload FROM event_log WHERE channel = 'agent.token.issued' ORDER BY seq")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    let reserved = ua_tools::families::agents::Reserved::of(&ua_core::Config::for_home(&home));
    let signs_in = |token: &str| {
        ua_tools::families::tokens::resolve_managed_token(&db(), &reserved, token).unwrap().map(|s| s.label)
    };
    // The token `ua init` issues has no expiry and its event names no id.
    assert_eq!((rows().len(), rows()[0].4.clone()), (1, None));
    assert_eq!(events(), [r#"{"agent":"builder-1"}"#]);

    // Without the option: the same text, row and event as before it existed.
    let (ok, plain, err) = run(&["token", "issue", "builder-2", "--note", "laptop"]);
    assert!(ok, "stderr={err}");
    assert_eq!(err, "Token for builder-2 (shown once; store it in the agent's secret store):\n");
    let plain = plain.strip_suffix('\n').unwrap();
    assert!(plain.starts_with("ua_") && plain.len() == 67 && !plain.contains(char::is_whitespace));
    let row = rows().pop().unwrap();
    assert_eq!((row.1.as_str(), row.4, row.5.as_deref()), ("builder-2", None, Some("laptop")));
    assert_eq!(events().last().unwrap(), r#"{"agent":"builder-2"}"#);

    // With it: only the token on stdout, one line with the stored id and expiry on stderr.
    let (ok, token, err) = run(&["token", "issue", "builder-2", "--ttl-days", "2"]);
    assert!(ok, "stderr={err}");
    let token = token.strip_suffix('\n').unwrap();
    assert!(token.starts_with("ua_") && token.len() == 67 && !token.contains(char::is_whitespace));
    let (id, label, hash, issued, expires, _) = rows().pop().unwrap();
    let expires = expires.expect("the expiry is stored");
    assert_eq!(label, "builder-2");
    assert_eq!(err, format!("token_id={id} expires_at={expires}\n"));
    let at = |s: &str| s.parse::<jiff::Timestamp>().unwrap().as_second();
    let lifetime = at(&expires) - at(&issued);
    assert!((2 * 86_400 - 60..=2 * 86_400).contains(&lifetime), "{issued} to {expires}");
    let event: Value = serde_json::from_str(events().last().unwrap()).unwrap();
    assert_eq!(event, json!({ "agent": "builder-2", "token_id": id }));
    let all_events: Vec<String> = db()
        .prepare("SELECT payload FROM event_log")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(all_events.iter().all(|e| !e.contains(token) && !e.contains(&hash)));

    // It works until its expiry passes; the token without one keeps working.
    assert_eq!(signs_in(token).as_deref(), Some("builder-2"));
    db().execute("UPDATE agent_tokens SET expires_at = '2020-01-01T00:00:00+00:00' WHERE id = ?1", [id])
        .unwrap();
    assert_eq!(signs_in(token), None);
    assert_eq!(signs_in(plain).as_deref(), Some("builder-2"));

    // Refused: no days, a date past the calendar, a value that is no count,
    // and a person's label without a terminal. No row and no event is written.
    let before = (rows(), events());
    for (label, days, why) in [
        ("builder-2", "0", "ttl_days must be positive"),
        ("builder-2", "4294967295", "not in the required range"),
        ("builder-2", "4294967296", "--ttl-days"),
        ("builder-2", "soon", "--ttl-days"),
        ("alice", "1", "interactive terminal"),
        ("ALICE", "1", "interactive terminal"),
    ] {
        let (ok, out, err) = run(&["token", "issue", label, "--ttl-days", days]);
        assert!(!ok && out.is_empty(), "{label} {days}: stdout={out}");
        assert!(err.contains(why), "{label} {days}: stderr={err}");
    }
    assert_eq!((rows(), events()), before);
}

/// §10 row 12: Backup and restore of a two-organization store preserves both
/// organizations, verifies the hash-chained ledger, and passes `ua doctor`.
#[test]
fn row_12_two_org_backup_and_restore_preserves_both_orgs_and_verifies_ledger() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("hub-home");
    let workspace = root.path().join("work");

    let init = ua_cmd(root.path())
        .args([
            "init",
            "--home",
            home.to_str().unwrap(),
            "--workspace",
            workspace.to_str().unwrap(),
            "--with-policy",
            "--agent",
            "builder-a",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(init.status.success(), "init stderr={}", String::from_utf8_lossy(&init.stderr));

    // Populate a second organization (org-b) alongside default with distinct
    // agents and tasks in both organizations.
    let db_path = home.join("ua.db");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at)
             VALUES ('org-b', 'org-b', 'Org B', 'active', '[\"developer\",\"coordinator\"]',
                     '2026-01-01T00:00:00+00:00');
             INSERT INTO agents (label, org_id, agent_id, created_at, updated_at)
             VALUES ('agent-a-1', 'default', 'aid-r12-a1', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00'),
                    ('agent-b-1', 'org-b', 'aid-r12-b1', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00');
             INSERT INTO tasks (org_id, title, status, priority, created_at, updated_at)
             VALUES ('default', 'Org A task', 'open', 'med', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00'),
                    ('org-b', 'Org B task', 'open', 'med', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00');",
        )
        .unwrap();
    }

    // Online snapshot with manifest.
    let bak_path = root.path().join("backups/two-org.db");
    let bak =
        ua_cmd(&home).args(["backup", "--to", bak_path.to_str().unwrap(), "--manifest"]).output().unwrap();
    assert!(bak.status.success(), "backup stderr={}", String::from_utf8_lossy(&bak.stderr));
    let bak_rep = parse_stdout_json(&bak);
    let sha = bak_rep["sha256"].as_str().unwrap().to_string();
    assert_eq!(bak_rep["ledger"]["ok"], true, "{bak_rep}");

    // Mutate the live DB after the snapshot (drop Org B's task).
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let deleted = conn.execute("DELETE FROM tasks WHERE org_id = 'org-b'", []).unwrap();
        assert_eq!(deleted, 1);
    }

    // Restore pinned to the snapshot digest.
    let restored = ua_cmd(&home)
        .args([
            "restore",
            "--from",
            bak_path.to_str().unwrap(),
            "--force",
            "--expected-sha256",
            &sha,
            "--no-safety-backup",
        ])
        .output()
        .unwrap();
    assert!(restored.status.success(), "restore stderr={}", String::from_utf8_lossy(&restored.stderr));
    let rest_rep = parse_stdout_json(&restored);
    assert_eq!(rest_rep["quick_check"], "ok", "{rest_rep}");
    assert_eq!(rest_rep["ledger"]["ok"], true, "{rest_rep}");
    assert_eq!(rest_rep["schema"]["ok"], true, "{rest_rep}");

    // Verify both organizations, their principals and tasks, and ledger integrity.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let verify = ua_store::ledger::verify(&conn).unwrap();
        assert!(verify.ok, "ledger verify failed after restore: {verify:?}");

        let orgs: i64 = conn
            .query_row("SELECT COUNT(*) FROM orgs WHERE id IN ('default', 'org-b')", [], |r| r.get(0))
            .unwrap();
        assert_eq!(orgs, 2);
        let a_task: String =
            conn.query_row("SELECT title FROM tasks WHERE org_id = 'default'", [], |r| r.get(0)).unwrap();
        let b_task: String =
            conn.query_row("SELECT title FROM tasks WHERE org_id = 'org-b'", [], |r| r.get(0)).unwrap();
        assert_eq!(a_task, "Org A task");
        assert_eq!(b_task, "Org B task");
        let b_agent: String = conn
            .query_row(
                "SELECT agent_id FROM agents WHERE org_id = 'org-b' AND label = 'agent-b-1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(b_agent, "aid-r12-b1");
    }

    // `ua doctor --json` passes on the restored two-org hub.
    let doc = ua_cmd(&home).args(["doctor", "--json"]).output().unwrap();
    assert!(doc.status.success(), "doctor failed: stdout={}", String::from_utf8_lossy(&doc.stdout));
    let doc_rep = parse_stdout_json(&doc);
    assert_eq!(doc_rep["ok"], true, "{doc_rep}");
}

#[test]
fn write_atomic_file_accepts_bare_filename_in_current_directory() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let work = root.path().join("cwd");
    fs::create_dir_all(&work).unwrap();

    // `ua evidence key-generate --out <bare-file>` writes through `write_atomic_file`
    // strictly offline; passing a bare filename must resolve its parent to `.`.
    let out = ua_cmd(&home)
        .current_dir(&work)
        .args(["evidence", "key-generate", "--out", "operator.key"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bare --out filename failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let key_path = work.join("operator.key");
    assert!(key_path.is_file(), "expected {} to exist", key_path.display());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&key_path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    // Without overwrite, a second run on the same bare filename must still refuse.
    let second = ua_cmd(&home)
        .current_dir(&work)
        .args(["evidence", "key-generate", "--out", "operator.key"])
        .output()
        .unwrap();
    assert!(!second.status.success(), "second write to existing bare file should refuse");
    assert!(
        String::from_utf8_lossy(&second.stderr).contains("already exists"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&second.stderr)
    );
}
