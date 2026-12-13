//! Integration tests for §10 row 19 (`#3013`): unauthenticated `ua call` and
//! `ua mcp` (stdio) callers are single-organization only and must refuse fail
//! closed whenever a second organization exists (active or suspended), while
//! single-organization parity and hub-host recovery commands (`ua doctor`,
//! `ua backup`) remain intact.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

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

fn insert_org_b(db_path: &Path, status: &str) {
    let conn = rusqlite::Connection::open(db_path).unwrap();
    conn.execute(
        "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
         VALUES ('org-b', 'org-b', 'Org B', ?1, '[\"developer\"]', '2026-01-01T00:00:00+00:00')",
        [status],
    )
    .unwrap();
}

#[test]
fn cli_call_and_stdio_mcp_refuse_when_second_org_exists() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("hub-home");
    let workspace = root.path().join("work");

    // Initialize a normal single-organization hub (`default` only).
    let init = ua_cmd(root.path())
        .args([
            "init",
            "--home",
            home.to_str().unwrap(),
            "--workspace",
            workspace.to_str().unwrap(),
            "--agent",
            "builder-1",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(init.status.success(), "ua init failed: stderr={}", String::from_utf8_lossy(&init.stderr));

    // 1. Single-organization parity: `ua call task_list` succeeds.
    let single_read = ua_cmd(&home).args(["call", "task_list"]).output().unwrap();
    assert!(
        single_read.status.success(),
        "single-org `ua call task_list` must succeed; stderr={}",
        String::from_utf8_lossy(&single_read.stderr)
    );

    // 2. Insert a second active organization `org-b`.
    let db_path = home.join("ua.db");
    insert_org_b(&db_path, "active");

    for args in [vec!["call", "task_list"], vec!["call", "task_add", r#"{"title":"blocked probe"}"#]] {
        let out = ua_cmd(&home).args(&args).output().unwrap();
        assert!(
            !out.status.success(),
            "expected non-zero exit for `ua {}` with org-b active; stdout={}",
            args.join(" "),
            String::from_utf8_lossy(&out.stdout)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        let err_json: Value = serde_json::from_str(&stderr)
            .unwrap_or_else(|e| panic!("expected JSON error on stderr ({e}): {stderr}"));
        assert_eq!(err_json["error"], "denied", "{err_json}");
        assert_eq!(err_json["reason_code"], "auth_required_multi_org", "{err_json}");
    }

    // Confirm no task was written by the refused `task_add`.
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM tasks", [], |r| r.get(0)).unwrap();
    assert_eq!(count, 0, "refused task_add must not write any task");
    drop(conn);

    // `ua mcp` (stdio) must refuse immediately at startup when org-b is active.
    #[cfg(feature = "mcp-server")]
    {
        let mcp_out = ua_cmd(&home).args(["mcp"]).stdin(std::process::Stdio::null()).output().unwrap();
        assert!(
            !mcp_out.status.success(),
            "expected non-zero exit for `ua mcp` with org-b active; stdout={} stderr={}",
            String::from_utf8_lossy(&mcp_out.stdout),
            String::from_utf8_lossy(&mcp_out.stderr)
        );
        let stderr = String::from_utf8_lossy(&mcp_out.stderr);
        assert!(
            stderr.contains("single-organization only"),
            "expected clear multi-org refusal from `ua mcp`: {stderr}"
        );
    }

    // Hub-host recovery commands (§7 / §10 row 19) remain available.
    let backup_path = root.path().join("recovery.db");
    let backup = ua_cmd(&home).args(["backup", "--to", backup_path.to_str().unwrap()]).output().unwrap();
    assert!(
        backup.status.success(),
        "hub-host recovery `ua backup` must stay available with org-b active; stderr={}",
        String::from_utf8_lossy(&backup.stderr)
    );

    // 3. Suspending `org-b` still refuses `ua call` and `ua mcp`.
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute("UPDATE orgs SET status = 'suspended' WHERE id = 'org-b'", []).unwrap();
    drop(conn);

    let suspended_call = ua_cmd(&home).args(["call", "task_list"]).output().unwrap();
    assert!(
        !suspended_call.status.success(),
        "expected non-zero exit for `ua call task_list` with org-b suspended"
    );
    let err_json: Value = serde_json::from_slice(&suspended_call.stderr).unwrap();
    assert_eq!(err_json["reason_code"], "auth_required_multi_org", "{err_json}");

    #[cfg(feature = "mcp-server")]
    {
        let suspended_mcp = ua_cmd(&home).args(["mcp"]).stdin(std::process::Stdio::null()).output().unwrap();
        assert!(!suspended_mcp.status.success(), "expected non-zero exit for `ua mcp` with org-b suspended");
    }
}
