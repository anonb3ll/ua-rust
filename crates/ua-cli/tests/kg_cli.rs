//! End-to-end integration tests for `ua kg ingest|search|export|import|bench`
//! (`docs/knowledge-graph.md`, K10 Slice 1, task #3152).

use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::Value;

fn ua_cmd(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ua"));
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("UA_HOME", home)
        .env("NO_COLOR", "1");
    cmd
}

fn init_single_org_hub(root: &Path) -> (std::path::PathBuf, String) {
    let home = root.join("hub-home");
    let workspace = root.join("work");
    let init = ua_cmd(root)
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
    let tok = ua_cmd(&home).args(["token", "issue", "builder-1"]).output().unwrap();
    assert!(tok.status.success(), "ua token issue failed: stderr={}", String::from_utf8_lossy(&tok.stderr));
    let token = String::from_utf8(tok.stdout).unwrap().trim().to_string();
    assert!(token.starts_with("ua_"), "unexpected token format");
    (home, token)
}

#[test]
fn kg_help_lists_all_five_subcommands() {
    let out = Command::new(env!("CARGO_BIN_EXE_ua")).args(["kg", "--help"]).output().unwrap();
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "stderr={}", String::from_utf8_lossy(&out.stderr));
    for sub in ["ingest", "search", "export", "import", "bench"] {
        assert!(help.lines().any(|l| l.trim_start().starts_with(sub)), "missing {sub} in:\n{help}");
    }
}

#[test]
fn kg_ingest_search_export_import_roundtrip_and_okf_dir() {
    let root = tempfile::tempdir().unwrap();
    let (home, token) = init_single_org_hub(root.path());

    // Save a memory note containing wikilinks so structural ingestion extracts entities & facts.
    let save = ua_cmd(&home)
        .args([
            "call",
            "memory_save",
            "--label",
            "builder-1",
            r#"{"title":"Billing Architecture","content":"[[Billing Service]] uses [[Ledger DB]] for invoice records."}"#,
        ])
        .output()
        .unwrap();
    assert!(save.status.success(), "memory_save failed: {}", String::from_utf8_lossy(&save.stderr));

    // Unauthenticated write fails closed with unverified_identity.
    let anon_ingest = ua_cmd(&home).args(["kg", "ingest", "--source", "memory"]).output().unwrap();
    assert!(!anon_ingest.status.success(), "anonymous ua kg ingest must fail closed");
    let anon_err: Value = serde_json::from_slice(&anon_ingest.stderr).unwrap();
    assert_eq!(anon_err["reason_code"], "unverified_identity", "{anon_err}");

    // Invalid bearer token fails closed with invalid_token (never falls back to anonymous).
    let bad_tok = ua_cmd(&home)
        .env("UA_TOKEN", "ua_invalid_fixture_token")
        .args(["kg", "search", "Billing"])
        .output()
        .unwrap();
    assert!(!bad_tok.status.success(), "invalid token must fail closed");
    let bad_err: Value = serde_json::from_slice(&bad_tok.stderr).unwrap();
    assert_eq!(bad_err["reason_code"], "invalid_token", "{bad_err}");

    // 1. `ua kg ingest --source memory` runs through Registry::call with verified bearer auth.
    let ingest = ua_cmd(&home)
        .env("UA_TOKEN", &token)
        .args(["kg", "ingest", "--source", "memory", "--limit", "4"])
        .output()
        .unwrap();
    assert!(ingest.status.success(), "ua kg ingest failed: {}", String::from_utf8_lossy(&ingest.stderr));
    let ingest_json: Value = serde_json::from_slice(&ingest.stdout).unwrap();
    assert_eq!(ingest_json["episodes_processed"], 1, "{ingest_json}");
    assert!(ingest_json["entities_created"].as_u64().unwrap() >= 1, "{ingest_json}");

    // 2. `ua kg search Billing --explain` finds the ingested entity (also works unauthenticated on single-org).
    let search =
        ua_cmd(&home).args(["kg", "search", "Billing", "--max-results", "5", "--explain"]).output().unwrap();
    assert!(search.status.success(), "ua kg search failed: {}", String::from_utf8_lossy(&search.stderr));
    let search_json: Value = serde_json::from_slice(&search.stdout).unwrap();
    assert!(
        search_json["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["entity"]["label"].as_str().unwrap_or("").contains("Billing")),
        "expected Billing hit: {search_json}"
    );

    // 3. `ua kg export --format jsonld --out ...` writes the JSON-LD document atomically.
    let jsonld_out = root.path().join("graph.jsonld");
    let export_ld = ua_cmd(&home)
        .env("UA_TOKEN", &token)
        .args(["kg", "export", "--format", "jsonld", "--out", jsonld_out.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        export_ld.status.success(),
        "ua kg export jsonld failed: {}",
        String::from_utf8_lossy(&export_ld.stderr)
    );
    let export_ld_summary: Value = serde_json::from_slice(&export_ld.stdout).unwrap();
    assert_eq!(export_ld_summary["format"], "jsonld");
    assert!(jsonld_out.is_file());

    // Without --force, overwriting an existing --out file is refused.
    let export_clobber = ua_cmd(&home)
        .env("UA_TOKEN", &token)
        .args(["kg", "export", "--format", "jsonld", "--out", jsonld_out.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!export_clobber.status.success(), "expected overwrite refusal without --force");

    // 4. `ua kg export --format okf --out-dir ...` materializes the OKF bundle on disk.
    let okf_dir = root.path().join("okf-bundle");
    let export_okf = ua_cmd(&home)
        .env("UA_TOKEN", &token)
        .args(["kg", "export", "--format", "okf", "--out-dir", okf_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        export_okf.status.success(),
        "ua kg export okf failed: {}",
        String::from_utf8_lossy(&export_okf.stderr)
    );
    let okf_summary: Value = serde_json::from_slice(&export_okf.stdout).unwrap();
    assert_eq!(okf_summary["format"], "okf");
    assert!(okf_summary["written_files"].as_u64().unwrap() >= 2, "{okf_summary}");
    assert!(okf_dir.join("index.md").is_file());

    // 5. `ua kg import` into a fresh hub using --token-file: default is dry-run, `--apply` commits.
    let target_root = tempfile::tempdir().unwrap();
    let (target_home, target_token) = init_single_org_hub(target_root.path());
    let tok_file = target_root.path().join("agent.tok");
    fs::write(&tok_file, format!("{target_token}\n")).unwrap();

    let dry = ua_cmd(&target_home)
        .args([
            "kg",
            "--token-file",
            tok_file.to_str().unwrap(),
            "import",
            "--format",
            "okf",
            "--from",
            okf_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(dry.status.success(), "ua kg import dry-run failed: {}", String::from_utf8_lossy(&dry.stderr));
    let dry_json: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_json["dry_run"], true, "{dry_json}");
    assert!(dry_json["created"]["entities"].as_u64().unwrap() >= 1, "{dry_json}");

    // Confirm dry-run wrote nothing.
    let before = ua_cmd(&target_home).args(["kg", "search", "Billing"]).output().unwrap();
    assert!(before.status.success());
    let before_json: Value = serde_json::from_slice(&before.stdout).unwrap();
    assert!(before_json["results"].as_array().unwrap().is_empty(), "{before_json}");

    // Apply the OKF directory import.
    let applied = ua_cmd(&target_home)
        .args([
            "kg",
            "--token-file",
            tok_file.to_str().unwrap(),
            "import",
            "--format",
            "okf",
            "--from",
            okf_dir.to_str().unwrap(),
            "--apply",
        ])
        .output()
        .unwrap();
    assert!(
        applied.status.success(),
        "ua kg import --apply failed: {}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let applied_json: Value = serde_json::from_slice(&applied.stdout).unwrap();
    assert_eq!(applied_json["dry_run"], false, "{applied_json}");
    assert!(applied_json["created"]["entities"].as_u64().unwrap() >= 1, "{applied_json}");

    // Re-importing the JSON-LD file into the same hub merges with zero duplicates.
    let reimport = ua_cmd(&target_home)
        .env("UA_TOKEN", &target_token)
        .args(["kg", "import", "--format", "jsonld", "--from", jsonld_out.to_str().unwrap(), "--apply"])
        .output()
        .unwrap();
    assert!(
        reimport.status.success(),
        "ua kg import jsonld failed: {}",
        String::from_utf8_lossy(&reimport.stderr)
    );
    let reimport_json: Value = serde_json::from_slice(&reimport.stdout).unwrap();
    assert_eq!(reimport_json["created"]["entities"], 0, "{reimport_json}");

    // 6. JSONL import via stdin (`--from -`).
    let mut jsonl_child = ua_cmd(&target_home)
        .env("UA_TOKEN", &target_token)
        .args(["kg", "import", "--format", "jsonl", "--from", "-", "--apply"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    jsonl_child
        .stdin
        .take()
        .unwrap()
        .write_all(
            br#"{"type":"entity","class":"Service","label":"Payments Gateway","keys":["svc:payments"]}"#,
        )
        .unwrap();
    let jsonl_out = jsonl_child.wait_with_output().unwrap();
    assert!(
        jsonl_out.status.success(),
        "ua kg import jsonl stdin failed: {}",
        String::from_utf8_lossy(&jsonl_out.stderr)
    );
    let jsonl_json: Value = serde_json::from_slice(&jsonl_out.stdout).unwrap();
    assert_eq!(jsonl_json["created"]["entities"], 1, "{jsonl_json}");
}

#[test]
fn kg_hub_commands_refuse_fail_closed_in_multi_org_mode() {
    let root = tempfile::tempdir().unwrap();
    let (home, token) = init_single_org_hub(root.path());

    let conn = rusqlite::Connection::open(home.join("ua.db")).unwrap();
    conn.execute(
        "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
         VALUES ('org-b', 'org-b', 'Org B', 'active', '[\"developer\"]', '2026-01-01T00:00:00+00:00')",
        [],
    )
    .unwrap();
    drop(conn);

    // Unauthenticated fails closed with auth_required_multi_org.
    let out = ua_cmd(&home).args(["kg", "search", "Billing"]).output().unwrap();
    assert!(!out.status.success(), "expected multi-org refusal on ua kg search");
    let err_json: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err_json["reason_code"], "auth_required_multi_org", "{err_json}");

    // Authenticated with a verified token succeeds in its own org.
    let authed = ua_cmd(&home).env("UA_TOKEN", &token).args(["kg", "search", "Billing"]).output().unwrap();
    assert!(
        authed.status.success(),
        "authenticated ua kg search should succeed: {}",
        String::from_utf8_lossy(&authed.stderr)
    );
}

#[test]
fn kg_bench_runs_offline_without_touching_ua_home() {
    let empty_home = tempfile::tempdir().unwrap();
    let report_path = tempfile::tempdir().unwrap().path().join("bench-report.json");
    let out = ua_cmd(empty_home.path())
        .args(["kg", "bench", "--out", report_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ua kg bench failed (code {:?}): stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["floor"]["ok"], true, "{report}");
    assert_eq!(report["sections"]["leaks"]["failures"], 0, "{report}");
    assert!(report_path.is_file(), "expected --out report file");
    // `ua kg bench` never creates or opens a database in UA_HOME.
    let entries: Vec<_> = fs::read_dir(empty_home.path()).unwrap().collect();
    assert!(entries.is_empty(), "ua kg bench should not touch UA_HOME, found {entries:?}");
}
