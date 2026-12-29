//! Integration tests for per-organization workspace roots (`[org_workspaces]`,
//! `docs/org-workspaces.md`, task #3101).

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};
use ua_core::names::PrincipalKind;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, UaError, identity::Transport};
use ua_tools::{Hub, Registry, builtin_registry};

const ORG_B: &str = "org-b";
const ORG_C: &str = "org-c";

struct H {
    hub: Hub,
    reg: Registry,
    _dir: tempfile::TempDir,
    default_ws: PathBuf,
    org_b_ws: PathBuf,
    org_c_ws: PathBuf,
    release_dir: PathBuf,
}

impl H {
    fn new() -> Self {
        Self::with(|_, _, _, _| {})
    }

    fn with(f: impl FnOnce(&mut Config, &Path, &Path, &Path)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let default_ws = dir.path().join("ws-default");
        let org_b_ws = dir.path().join("ws-org-b");
        let org_c_ws = dir.path().join("ws-org-c");
        let release_dir = dir.path().join("releases");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&default_ws).unwrap();
        std::fs::create_dir_all(&org_b_ws).unwrap();
        std::fs::create_dir_all(&org_c_ws).unwrap();
        std::fs::create_dir_all(&release_dir).unwrap();
        std::fs::set_permissions(&release_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let mut cfg = Config::for_home(&home);
        cfg.workspace = Some(default_ws.clone());
        cfg.org_workspaces.insert(ORG_B.into(), org_b_ws.clone());
        cfg.human_identities = vec!["operator".into()];
        cfg.lifecycle_operators = Some(vec!["fleet-bot".into()]);
        f(&mut cfg, &default_ws, &org_b_ws, &release_dir);
        let hub = Hub::in_memory(cfg).unwrap();
        hub.db()
            .write(|tx| {
                for (id, name) in [(ORG_B, "Org B"), (ORG_C, "Org C")] {
                    tx.execute(
                        "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                         VALUES (?1, ?1, ?2, 'active', '[\"developer\",\"operator\",\"coordinator\"]', \
                                 '2026-01-01T00:00:00+00:00')",
                        [id, name],
                    )?;
                }
                Ok(())
            })
            .unwrap();
        Self { hub, reg: builtin_registry(), _dir: dir, default_ws, org_b_ws, org_c_ws, release_dir }
    }

    async fn call(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, who, tool, args).await
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Value {
        match self.call(who, tool, args.clone()).await {
            Ok(v) => v,
            Err(e) => panic!("{tool}({args}) failed: {e}"),
        }
    }

    async fn err(&self, who: &Caller, tool: &str, args: Value) -> UaError {
        match self.call(who, tool, args.clone()).await {
            Ok(v) => panic!("{tool}({args}) should fail, got {v}"),
            Err(e) => e,
        }
    }

    fn count(&self, query: &str) -> i64 {
        self.hub.db().read(|c| Ok(c.query_row(query, [], |r| r.get(0))?)).unwrap()
    }
}

fn agent_in(org: &str, label: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: org.into(),
        principal_kind: Some(PrincipalKind::Agent),
        principal_id: Some(format!("ag-{org}-{label}")),
        oauth: None,
    }
}

fn human_default() -> Caller {
    Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn reason(e: &UaError) -> String {
    match e {
        UaError::Denied { reason_code, .. } => reason_code.clone(),
        other => other.code().to_string(),
    }
}

fn init_git_repo(dir: &Path) {
    let run = |args: &[&str]| {
        let out = Command::new("git").args(args).current_dir(dir).output().expect("git");
        assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.email", "test@example.com"]);
    run(&["config", "user.name", "Test"]);
    std::fs::write(dir.join("README.md"), "hello\n").unwrap();
    run(&["add", "README.md"]);
    run(&["commit", "-m", "init"]);
}

#[tokio::test]
async fn an_org_with_a_root_writes_and_reads_only_inside_it() {
    let h = H::new();
    std::fs::write(h.default_ws.join("secret.txt"), "default-only").unwrap();
    let b = agent_in(ORG_B, "builder-1");

    h.ok(&b, "fs_write", json!({ "path": "notes/hello.txt", "content": "org-b data" })).await;
    let read = h.ok(&b, "fs_read", json!({ "path": "notes/hello.txt" })).await;
    assert_eq!(read["content"], "org-b data", "{read}");
    assert!(h.org_b_ws.join("notes/hello.txt").is_file());
    assert!(!h.default_ws.join("notes/hello.txt").exists());

    // Traversal with `..` is refused.
    let e = h.err(&b, "fs_read", json!({ "path": "../ws-default/secret.txt" })).await;
    assert_ne!(e.code(), "not_found", "traversal must be refused: {e}");

    // Absolute path into the default root is refused.
    let abs = h.default_ws.join("secret.txt");
    let e = h.err(&b, "fs_read", json!({ "path": abs.to_string_lossy() })).await;
    assert_ne!(e.code(), "not_found", "default root absolute path must be refused: {e}");
}

#[tokio::test]
async fn each_org_sees_only_its_own_root() {
    let h = H::new();
    let a = agent_in(DEFAULT_ORG, "builder-1");
    let b = agent_in(ORG_B, "builder-1");

    h.ok(&a, "fs_write", json!({ "path": "shared.txt", "content": "from-default" })).await;
    h.ok(&b, "fs_write", json!({ "path": "shared.txt", "content": "from-org-b" })).await;

    assert_eq!(h.ok(&a, "fs_read", json!({ "path": "shared.txt" })).await["content"], "from-default");
    assert_eq!(h.ok(&b, "fs_read", json!({ "path": "shared.txt" })).await["content"], "from-org-b");
}

#[tokio::test]
async fn an_org_without_an_entry_keeps_the_refusal() {
    let h = H::new();
    let c = agent_in(ORG_C, "builder-1");

    let e = h.err(&c, "fs_read", json!({ "path": "any.txt" })).await;
    assert_eq!(reason(&e), "org_unsupported", "{e}");
    assert!(
        e.to_string().contains("the hub workspace belongs to the default organization, and this organization has no workspace configured"),
        "must preserve refusal text verbatim: {e}"
    );
}

#[tokio::test]
async fn run_cmd_and_code_tools_stay_default_only() {
    let h = H::new();
    std::fs::write(h.org_b_ws.join("sample.py"), "x = 1\n").unwrap();
    let b = agent_in(ORG_B, "builder-1");

    let e = h.err(&b, "run_cmd", json!({ "command": "echo hi" })).await;
    assert_eq!(reason(&e), "org_unsupported", "run_cmd must stay default-only: {e}");

    let e = h.err(&b, "python_lint_and_format", json!({ "path": "sample.py" })).await;
    assert_eq!(reason(&e), "org_unsupported", "python_lint_and_format must stay default-only: {e}");

    let e = h.err(&b, "cleanup_stale_worktrees", json!({ "dry_run": true })).await;
    assert_eq!(reason(&e), "org_unsupported", "cleanup_stale_worktrees must stay default-only: {e}");
}

#[tokio::test]
async fn a_symlinked_root_into_the_default_workspace_is_refused() {
    let h = H::new();
    let b = agent_in(ORG_B, "builder-1");

    // Swap org-b's directory after hub construction for a symlink to default_ws.
    std::fs::remove_dir_all(&h.org_b_ws).unwrap();
    std::os::unix::fs::symlink(&h.default_ws, &h.org_b_ws).unwrap();

    let e = h.err(&b, "fs_list", json!({ "path": "." })).await;
    assert_eq!(reason(&e), "org_workspace_overlap", "{e}");
    assert!(
        !e.to_string().contains(&h.default_ws.to_string_lossy().to_string()),
        "overlap error must not leak another path: {e}"
    );
}

#[tokio::test]
async fn a_root_over_the_release_directory_is_refused() {
    // 1. Load-time refusal when org root overlaps deliverable_release_root.
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(dir.path().join("home"));
    cfg.workspace = Some(dir.path().join("ws-default"));
    cfg.deliverable_release_root = Some(dir.path().join("releases"));
    cfg.org_workspaces.insert(ORG_B.into(), dir.path().join("releases").join("org-b"));
    assert!(cfg.check_org_workspaces().is_err(), "load check must refuse org root inside release root");

    // 2. Call-time refusal after swapping org-b root for a symlink to release_dir.
    let h = H::with(|cfg, _, _, release_dir| {
        cfg.deliverable_release_root = Some(release_dir.to_path_buf());
    });
    let b = agent_in(ORG_B, "builder-1");
    std::fs::remove_dir_all(&h.org_b_ws).unwrap();
    std::os::unix::fs::symlink(&h.release_dir, &h.org_b_ws).unwrap();
    let e = h.err(&b, "fs_list", json!({ "path": "." })).await;
    assert_eq!(reason(&e), "org_workspace_overlap", "{e}");

    // 3. Destination::configured() refuses a deliverable_release_root inside an org root.
    let h2 = H::with(|cfg, _, org_b_ws, _| {
        let nested_rel = org_b_ws.join("rel");
        std::fs::create_dir_all(&nested_rel).unwrap();
        std::fs::set_permissions(&nested_rel, std::fs::Permissions::from_mode(0o700)).unwrap();
        cfg.deliverable_release_root = Some(nested_rel);
    });
    // Create a file deliverable in default org and attempt release -> unsafe_release_root.
    let a = agent_in(DEFAULT_ORG, "builder-1");
    let wt = h2.default_ws.join("wt-1");
    std::fs::create_dir_all(&wt).unwrap();
    std::fs::write(wt.join("report.txt"), "ok").unwrap();
    let tid = h2.ok(&a, "task_add", json!({ "title": "Release test" })).await["id"].as_i64().unwrap();
    h2.ok(&a, "task_claim", json!({ "id": tid })).await;
    h2.hub
        .db()
        .write(|tx| {
            tx.execute("UPDATE tasks SET worktree_path = 'wt-1' WHERE id = ?1", [tid])?;
            Ok(())
        })
        .unwrap();
    let sub = h2
        .ok(&a, "deliverable_submit", json!({ "task_id": tid, "title": "Report", "path": "report.txt" }))
        .await;
    let rev = sub["revision"]["id"].as_i64().unwrap();
    h2.ok(
        &a,
        "coordination_manage",
        json!({ "action": "task_workflow_set", "params": { "task_id": tid, "stage": "review" } }),
    )
    .await;
    let e =
        h2.err(&a, "deliverable_release", json!({ "revision_id": rev, "destination": "report.txt" })).await;
    assert_eq!(reason(&e), "unsafe_release_root", "{e}");
}

#[tokio::test]
async fn a_missing_other_org_root_does_not_block_the_caller() {
    let h = H::with(|cfg, _, _, _| {
        // org-c points at a path that does not exist on disk.
        cfg.org_workspaces.insert(ORG_C.into(), PathBuf::from("/nonexistent/ua-org-c-missing-root"));
    });
    let b = agent_in(ORG_B, "builder-1");
    h.ok(&b, "fs_write", json!({ "path": "ok.txt", "content": "still works" })).await;
    let read = h.ok(&b, "fs_read", json!({ "path": "ok.txt" })).await;
    assert_eq!(read["content"], "still works");
    let _ = &h.org_c_ws;
}

#[tokio::test]
async fn git_into_dot_git_is_refused_for_an_org() {
    let h = H::new();
    init_git_repo(&h.org_b_ws);
    let b = agent_in(ORG_B, "builder-1");

    let e = h.err(&b, "fs_write", json!({ "path": ".git/hooks/x", "content": "#!/bin/sh\n" })).await;
    assert_eq!(e.code(), "denied", "writing .git/hooks/x must be refused: {e}");

    let e = h.err(&b, "fs_write", json!({ "path": ".git/config", "content": "[core]\n" })).await;
    assert_eq!(e.code(), "denied", "writing .git/config must be refused: {e}");
}

#[tokio::test]
async fn workspace_events_land_on_the_callers_ledger() {
    let h = H::new();
    let b = agent_in(ORG_B, "builder-1");

    h.ok(&b, "fs_write", json!({ "path": "audit.txt", "content": "logged" })).await;
    assert_eq!(
        h.count("SELECT COUNT(*) FROM event_log WHERE channel = 'agent.fs.written' AND org_id = 'org-b'"),
        1
    );
    assert_eq!(
        h.count("SELECT COUNT(*) FROM event_log WHERE channel = 'agent.fs.written' AND org_id = 'default'"),
        0
    );

    // File exports also write only under org-b's root and land their ledger
    // event on org-b's ledger (never `default`).
    h.ok(&b, "task_add", json!({ "title": "Org B export task" })).await;
    let exported = h.ok(&b, "export_tasks", json!({ "format": "json", "write_to_vault": true })).await;
    let rel = exported["path"].as_str().expect("export file path");
    assert!(h.org_b_ws.join(rel).is_file(), "export must land under org-b root: {exported}");
    assert!(!h.default_ws.join(rel).exists(), "export must not touch default root: {exported}");
    assert_eq!(
        h.count("SELECT COUNT(*) FROM event_log WHERE channel = 'agent.export.written' AND org_id = 'org-b'"),
        1
    );
    assert_eq!(
        h.count(
            "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.export.written' AND org_id = 'default'"
        ),
        0
    );
}

#[tokio::test]
async fn doctor_org_workspaces_row_reports_dormant_live_and_overlaps() {
    // 1. Empty org_workspaces -> DORMANT.
    let h_empty = H::with(|cfg, _, _, _| {
        cfg.org_workspaces.clear();
    });
    let doc = h_empty.ok(&human_default(), "system_doctor", json!({})).await;
    let row = doc["checks"].as_array().unwrap().iter().find(|c| c["capability"] == "org_workspaces").unwrap();
    assert_eq!(row["status"], "DORMANT", "{row}");

    // 2. Configured and disjoint -> LIVE, with org-b reported.
    let h = H::new();
    let doc = h.ok(&human_default(), "system_doctor", json!({})).await;
    let row = doc["checks"].as_array().unwrap().iter().find(|c| c["capability"] == "org_workspaces").unwrap();
    assert_eq!(row["status"], "LIVE", "{row}");
    assert_eq!(row["orgs"][0]["org_id"], ORG_B, "{row}");
    assert_eq!(row["orgs"][0]["exists"], true, "{row}");
    assert_eq!(row["orgs"][0]["overlap_ok"], true, "{row}");

    // 3. Non-default caller sees only whether its own org has a workspace, never any path.
    let b_doc = h.ok(&agent_in(ORG_B, "builder-1"), "system_doctor", json!({})).await;
    let b_row =
        b_doc["checks"].as_array().unwrap().iter().find(|c| c["capability"] == "org_workspaces").unwrap();
    assert_eq!(b_row["status"], "LIVE", "{b_row}");
    assert!(!b_row.to_string().contains(&h.org_b_ws.to_string_lossy().to_string()), "{b_row}");

    let c_doc = h.ok(&agent_in(ORG_C, "builder-1"), "system_doctor", json!({})).await;
    let c_row =
        c_doc["checks"].as_array().unwrap().iter().find(|c| c["capability"] == "org_workspaces").unwrap();
    assert_eq!(c_row["status"], "DORMANT", "{c_row}");

    // 4. Symlink swap into default workspace -> MISCONFIGURED (overlap_ok: false),
    // and non-default caller still sees no host path.
    std::fs::remove_dir_all(&h.org_b_ws).unwrap();
    std::os::unix::fs::symlink(&h.default_ws, &h.org_b_ws).unwrap();
    let doc = h.ok(&human_default(), "system_doctor", json!({})).await;
    let row = doc["checks"].as_array().unwrap().iter().find(|c| c["capability"] == "org_workspaces").unwrap();
    assert_eq!(row["status"], "MISCONFIGURED", "{row}");
    assert_eq!(row["orgs"][0]["overlap_ok"], false, "{row}");

    let b_doc = h.ok(&agent_in(ORG_B, "builder-1"), "system_doctor", json!({})).await;
    let b_row =
        b_doc["checks"].as_array().unwrap().iter().find(|c| c["capability"] == "org_workspaces").unwrap();
    assert_eq!(b_row["status"], "MISCONFIGURED", "{b_row}");
    assert!(!b_row.to_string().contains(&h.default_ws.to_string_lossy().to_string()), "{b_row}");
}
