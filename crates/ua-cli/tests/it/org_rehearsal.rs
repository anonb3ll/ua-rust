//! `ua org identity-preflight`, `ua org rehearsal-create`, `ua org
//! rehearsal-check`, and the refusal of a rehearsal store by `ua serve` and
//! every other hub opener (`docs/identity-migration.md`, slice I3), on the
//! populated legacy fixture.

#![cfg(unix)]

#[path = "../../../ua-tools/tests/common/legacy_identity.rs"]
mod legacy_identity;

/// The I5b parts of the crates only `ua-tools` depends on (`ua-memory`,
/// `ua-deliverables`); `schema_part_names.rs` pins the names.
const MEMORY_IDS: &str = "identity.v1.memory";
const DELIVERABLE_IDS: &str = "identity.v1.deliverables";
const I6: &str = ua_store::principal_backfill::BACKFILL_PART_NAME;
/// The parts of slice M1 (people), in registration order: no build before
/// M1 knows them (`ua-tools` `schema_part_names.txt` pins the names).
const M1: [&str; 5] = [
    "organization.v2.people",
    "organization.v2.people.tenant",
    "organization.v1.tools.ui_sessions",
    "organization.v2.tools.ui_auth",
    "identity.v1.people",
];
/// Post-M1 additive parts, in registration order
/// (`oauth.v3.grant_approver_user_id`, the two `memory.scope.v1` parts,
/// `organization.v1.tenant_no_move_partial_predicate`,
/// `mcp_servers.v2.principal_ids`, `ledger.v2.anchors`,
/// `dispatch.v5.kill_switch`, `tasks.v4.queue_order`, `memory.feedback.v1`,
/// `organization.v1.memory_feedback_events`, `approvals.v4.legacy_requester`,
/// `approvals.v5.notice_queued`,
/// `messaging.v4.mailbox_address`, `node_queue.v4.requester`,
/// `governance.v5.principal_ids`, `memory.episodes.v1`, `memory.links.v1`,
/// `organization.v1.memory_links`, `tool_outputs.v1`,
/// `organization.v1.tools.tool_outputs`, `cost.v1`, `organization.v1.cost`,
/// `dispatch.v6.run_halt`, `organization.v1.dispatch_run_halt`,
/// `organization.v2.kg_extraction`, the KG through
/// `kg.v4.ingest`/`organization.v1.kg_ingest`, then the code-intel v2 parts
/// `code.v2.index`, `organization.v1.tools.code_v2` and
/// `code.v2.qualified_names`, then `board.v1` and `organization.v1.board`).
const POST_M1: [&str; 100] = [
    "oauth.v3.grant_approver_user_id",
    "memory.scope.v1",
    "memory.scope.v1.backfill",
    "organization.v1.tenant_no_move_partial_predicate",
    "mcp_servers.v2.principal_ids",
    "ledger.v2.anchors",
    ua_store::dispatch_halt::DISPATCH_HALT_PART.name,
    "tasks.v4.queue_order",
    "memory.feedback.v1",
    "organization.v1.memory_feedback_events",
    "approvals.v4.legacy_requester",
    "approvals.v5.notice_queued",
    "messaging.v4.mailbox_address",
    "node_queue.v4.requester",
    "governance.v5.principal_ids",
    "memory.episodes.v1",
    "memory.links.v1",
    "organization.v1.memory_links",
    "tool_outputs.v1",
    "organization.v1.tools.tool_outputs",
    "cost.v1",
    "organization.v1.cost",
    ua_store::dispatch_halt::DISPATCH_RUN_HALT_PART.name,
    ua_store::dispatch_halt::DISPATCH_RUN_HALT_TENANT_PART.name,
    "organization.v2.org_approval_roles",
    "organization.v2.kg_extraction",
    "memory.entities.v1.lookup",
    "memory.tier.v1",
    "graph.v4.knowledge_columns",
    "kg.v1.ontology",
    "organization.v1.kg",
    "kg.v2.aliases",
    "organization.v1.kg_aliases",
    "kg.v3.facts",
    "organization.v1.kg_facts",
    "kg.v4.merges",
    "organization.v1.kg_merges",
    "kg.v4.ingest",
    "organization.v1.kg_ingest",
    "code.v2.index",
    "organization.v1.tools.code_v2",
    "code.v2.qualified_names",
    "board.v1",
    "organization.v1.board",
    "sessions.v2.lineage",
    "handoff.bindings.v1",
    "organization.v1.handoff_bindings",
    "handoff.bindings.v2",
    "organization.v2.steering",
    "steering.v1",
    "organization.v1.steering",
    "workflows.v4.graph_and_attempts",
    "organization.v1.workflows_v4",
    "computation.v1",
    "organization.v1.computation",
    "organization.v3.steering_halt",
    "dispatch.v7.output_activity",
    "steering.v2.actions",
    "organization.v1.steering_actions",
    "organization.v4.approval_reusable_passes",
    "approvals.v6.reusable_passes",
    "organization.v1.tools.approval_passes",
    "metrics.v1",
    "organization.v1.metrics",
    "approvals.v7.caller_provenance",
    "handoff.bindings.v3.message_index",
    "profiles.v1",
    "organization.v1.profiles",
    "tasks.v4.depends_on_graph_all_orgs",
    "goals.v4.serves_goal_graph_all_orgs",
    "code.v3.calls",
    "organization.v1.tools.code_v3",
    "approvals.v8.resolver_index",
    "graph.v5.code_symbols",
    "code.v4.views",
    "organization.v1.tools.code_v4",
    "oauth.v4.grant_last_used_at",
    "code.v5.unparsed",
    "organization.v1.tools.code_v5",
    "approvals.v9.resolver_window_index",
    "identity.v2.agents.rebuild",
    "code.v6.contracts",
    "organization.v1.tools.code_v6",
    "mcp_handles.v1",
    "organization.v1.tools.mcp_handles",
    "identity.v2.nodes.rebuild",
    "sessions.v3.doing",
    "questions.v1",
    "organization.v1.questions",
    "mcp_tasks.v1",
    "organization.v1.tools.mcp_tasks",
    "policy_binding.v1",
    "attempt_binding.v1",
    "organization.v2.approver_profile",
    "approvals.v10.oauth_grant_binding",
    "code.v7.partial",
    "dispatch.v8.review_on_finish",
    "governance.v6.proposal_planned_run",
    "governance.v7.plan_starts",
    "organization.v1.plan_starts",
];

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use legacy_identity as fx;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The human label the fixture's human credentials carry, configured as a
/// human identity in the fixture home.
const HUMAN: &str = "operator";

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
/// this build registers before slice I4 (the store I4 upgrades), and a
/// config naming [`HUMAN`] a human identity.
fn legacy_home(root: &Path) -> PathBuf {
    let home = root.join("hub");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(home.join("config.toml"), format!("human_identities = [\"{HUMAN}\"]\n")).unwrap();
    let built = fx::build(&home.join("ua.db"), &fx::parts_before_i4(ua_tools::schema_parts())).unwrap();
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

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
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

/// Reference columns with a non-zero count in `field`, as `table.column`.
/// `field` may be a path such as `no_membership_yet/person_identity`.
fn flagged(report: &Value, field: &str) -> Vec<String> {
    let pointer = format!("/{field}/count");
    let mut out: Vec<String> = report["references"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r.pointer(&pointer).is_some_and(|c| *c != 0))
        .map(|r| format!("{}.{}", r["table"].as_str().unwrap(), r["column"].as_str().unwrap()))
        .collect();
    out.sort();
    out
}

/// The preflight of the store in `db`, with the fixture home's config.
fn preflight(db: &Path, config_home: &Path, names: bool) -> Value {
    let mut cmd = ua(db);
    cmd.arg("--config").arg(config_home.join("config.toml"));
    cmd.args(["org", "identity-preflight", "--db"]).arg(db);
    if names {
        cmd.arg("--names");
    }
    ok_json(run(&mut cmd))
}

/// Back up `home` (once per `root`) and turn the backup into a rehearsal home
/// at `to`.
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
    let report = preflight(&home, &home, false);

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

    // The three-way split: ambiguous and dangling are exactly what the
    // fixture plants; no_membership_yet is the human credentials.
    let (t, c, _) = fx::AMBIGUOUS_REF;
    assert_eq!(flagged(&report, "ambiguous"), [format!("{t}.{c}")]);
    let mut dangling: Vec<String> =
        [fx::DANGLING_AGENT_REF, fx::DANGLING_NODE_REF].iter().map(|(t, c, _)| format!("{t}.{c}")).collect();
    dangling.sort();
    assert_eq!(flagged(&report, "dangling"), dangling);
    for (t, c, _) in [fx::DANGLING_AGENT_REF, fx::DANGLING_NODE_REF] {
        assert_eq!(reference(&report, t, c)["dangling"]["count"], 1, "{t}.{c}");
    }
    let humans = ["login_links.label", "passkeys.label", "ui_sessions.label", "webauthn_states.label"];
    assert_eq!(flagged(&report, "no_membership_yet/person_identity"), humans);
    assert!(flagged(&report, "no_membership_yet/operator_seat").is_empty());
    // Per class, never one summed number.
    assert!(reference(&report, "ui_sessions", "label")["no_membership_yet"].get("count").is_none());
    assert_eq!(report["forget_reuse"]["count"], 1);
    // The I4 budget: each blocking class by name, the allowed remainder per
    // class, and the one reuse candidate pointing at its forget event.
    assert_eq!(
        report["blocking"],
        serde_json::json!(["case_collisions", "nonconforming", "dangling", "ambiguous"]),
        "{report:#}"
    );
    assert_eq!(report["allowed_remaining"]["forget_reuse"], 1, "{report:#}");
    assert_eq!(report["allowed_remaining"]["person_identity"], humans.len(), "{report:#}");
    assert_eq!(report["allowed_remaining"]["operator_seat"], 0, "{report:#}");
    assert_eq!(report["forget_reuse"]["forget_events"].as_array().unwrap().len(), 1, "{report:#}");
    assert_eq!(report["forget_reuse"]["dangling"]["count"], 0, "{report:#}");
    assert_eq!(report["classes"]["dangling"]["count"], 2, "{report:#}");
    for r in report["references"].as_array().unwrap() {
        assert!(r["rows"].as_u64().unwrap() >= 1, "the fixture fills every reference: {r:#}");
    }

    // Counts only: no name the fixture holds appears in the report.
    let text = report.to_string();
    for name in [
        fx::AGENT,
        fx::LEAD,
        fx::AGENT_A,
        fx::AGENT_B,
        fx::NODE_A,
        fx::ODD_AGENT,
        fx::ODD_NODE,
        fx::REUSED,
        HUMAN,
    ] {
        // As a JSON string value: a field name such as `operator_seat` is not
        // a leak of the label `operator`.
        assert!(!text.contains(&format!("\"{name}\"")), "{name} leaked into the counts-only report");
    }
    assert!(!text.contains("ghost-1") && !text.contains("\"names\""), "{text}");

    // With --names the same counts list who they are.
    let named = preflight(&home, &home, true);
    let groups = resource(&named, "agent")["case_collisions"]["names"].to_string();
    assert!(groups.contains(fx::AGENT_A) && groups.contains(fx::AGENT_B), "{groups}");
    let reuse = named["forget_reuse"]["names"].to_string();
    // Each candidate names its ledger forget event.
    assert!(reuse.contains(fx::REUSED) && reuse.contains("forget event "), "{reuse}");
    assert!(
        reference(&named, "ui_sessions", "label")["no_membership_yet"]["person_identity"]["names"]
            .to_string()
            .contains(HUMAN)
    );

    // Without the human configured, the same rows are dangling.
    std::fs::write(home.join("config.toml"), "").unwrap();
    let unconfigured = preflight(&home, &home, false);
    assert!(flagged(&unconfigured, "no_membership_yet/person_identity").is_empty());
    assert_eq!(flagged(&unconfigured, "dangling").len(), dangling.len() + humans.len());
}

#[test]
fn a_lifecycle_operator_that_is_not_a_person_is_dangling() {
    let root = tempfile::tempdir().unwrap();
    let home = legacy_home(root.path());
    // A lifecycle operator that is not a human identity, named by an approval
    // and by a second one that the org registry grants a role.
    std::fs::write(
        home.join("config.toml"),
        format!("human_identities = [\"{HUMAN}\"]\nlifecycle_operators = [\"{HUMAN}\", \"lifecycle-1\", \"seated-1\"]\n"),
    )
    .unwrap();
    {
        let conn = rusqlite::Connection::open(home.join("ua.db")).unwrap();
        conn.execute_batch(
            "INSERT INTO approvals (tool, requested_by, created_at, updated_at)
                 VALUES ('fs_write', 'lifecycle-1', 't', 't'), ('fs_write', 'seated-1', 't', 't');
             INSERT INTO org_role_grants (org_id, label, role, added_by, added_at)
                 VALUES ('default', 'seated-1', 'member', 'operator', 't');",
        )
        .unwrap();
    }
    let named = preflight(&home, &home, true);
    let approvals = reference(&named, "approvals", "requested_by");
    assert_eq!(approvals["dangling"]["names"], serde_json::json!(["lifecycle-1"]), "{approvals:#}");
    assert_eq!(approvals["no_membership_yet"]["operator_seat"]["names"], serde_json::json!(["seated-1"]));
    assert_eq!(approvals["no_membership_yet"]["person_identity"]["count"], 0);
    // A human label stays a person.
    let ui = reference(&named, "ui_sessions", "label");
    assert_eq!(ui["no_membership_yet"]["person_identity"]["names"], serde_json::json!([HUMAN]), "{ui:#}");
    assert_eq!(ui["dangling"]["count"], 0);
}

#[test]
fn preflight_never_mutates_the_store() {
    let root = tempfile::tempdir().unwrap();
    let home = legacy_home(root.path());
    let before = digests(&home);
    preflight(&home, &home, false);
    preflight(&home, &home, true);
    ok_json(run(ua(&home).args(["org", "identity-preflight", "--db"]).arg(home.join("ua.db"))));
    assert_eq!(before.1, 0, "the fixture leaves no write-ahead log");
    assert_eq!(digests(&home), before, "identity-preflight changed the store");
}

#[test]
fn the_rehearsal_copy_is_marked_private_revoked_and_its_source_is_not() {
    let root = tempfile::tempdir().unwrap();
    let home = legacy_home(root.path());
    let rdir = root.path().join("rehearsal");
    let out = rehearsal(&home, root.path(), &rdir);
    let warning = stderr(&out);
    let report = ok_json(out);
    assert_eq!(report["rehearsal_marker"], true);
    assert_eq!(report["ledger"]["ok"], true);
    // The report names the copy by its canonical absolute path.
    let canonical = ua_store::lock::canonical_db_path(&rdir.join("ua.db")).unwrap();
    assert_eq!(report["database"], canonical.display().to_string());
    assert!(Path::new(report["home"].as_str().unwrap()).is_absolute());
    // Sessions and OAuth grants are revoked; agent tokens are called live.
    let revoked = [
        "ui_sessions",
        "login_links",
        "oauth_grants",
        "oauth_tokens",
        "oauth_codes",
        "oauth_requests",
        "session_credentials",
    ];
    for table in revoked {
        assert_eq!(report["revoked_sessions"][table], 1, "{table}: {report:#}");
    }
    // And in the copy itself: no live row is left in any of them.
    {
        let conn = rusqlite::Connection::open_with_flags(
            rdir.join("ua.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let live = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap() };
        assert_eq!(live("SELECT COUNT(*) FROM ui_sessions WHERE revoked_at IS NULL"), 0);
        assert_eq!(live("SELECT COUNT(*) FROM login_links WHERE used_at IS NULL"), 0);
        assert_eq!(live("SELECT COUNT(*) FROM oauth_grants WHERE revoked_at IS NULL"), 0);
        assert_eq!(live("SELECT COUNT(*) FROM oauth_tokens WHERE status != 'revoked'"), 0);
        assert_eq!(live("SELECT COUNT(*) FROM oauth_codes WHERE used_at IS NULL"), 0);
        assert_eq!(live("SELECT COUNT(*) FROM oauth_requests"), 0);
        assert_eq!(live("SELECT COUNT(*) FROM session_credentials WHERE revoked_at IS NULL"), 0);
        // Agent tokens are kept, and the report calls them live.
        assert_eq!(live("SELECT COUNT(*) FROM agent_tokens WHERE status = 'active'"), 1);
    }
    assert!(report["warning"].as_str().unwrap().contains("LIVE"), "{report:#}");
    assert!(warning.contains("LIVE"), "{warning}");

    assert!(marker(&rdir.join("ua.db")));
    assert!(!marker(&home.join("ua.db")), "the source must not carry the marker");
    assert!(!marker(&root.path().join("hub.backup.db")), "the backup must not carry the marker");
    assert!(!rdir.join(".rehearsal-staging.db").exists());
    assert_eq!(mode(&rdir), 0o700);
    assert_eq!(mode(&rdir.join("ua.db")), 0o600);

    // The copy keeps the legacy data: the preflight reads the same counts.
    let source = preflight(&home, &home, false);
    let copy = preflight(&rdir, &home, false);
    assert_eq!(source["resources"], copy["resources"]);
    assert_eq!(source["references"], copy["references"]);
}

#[test]
fn a_file_copy_of_the_rehearsal_store_keeps_the_marker() {
    let root = tempfile::tempdir().unwrap();
    let home = legacy_home(root.path());
    let rdir = root.path().join("rehearsal");
    ok_json(rehearsal(&home, root.path(), &rdir));
    let copied = root.path().join("copied");
    std::fs::create_dir(&copied).unwrap();
    std::fs::copy(rdir.join("ua.db"), copied.join("ua.db")).unwrap();
    assert!(marker(&copied.join("ua.db")));
    let out = serve_to_exit(&copied);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("rehearsal copy"), "{}", stderr(&out));
}

#[test]
fn rehearsal_create_refuses_the_served_store_an_existing_target_and_an_open_directory() {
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

    // An existing directory others can read.
    let open = root.path().join("open");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = rehearsal(&home, root.path(), &open);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("chmod 700"), "{}", stderr(&out));
    assert!(!open.join("ua.db").exists());
    assert_eq!(mode(&open), 0o755, "the directory's mode is not changed behind the operator's back");

    // A relative --to is reported as an absolute path.
    let backup = root.path().join("hub.backup.db");
    let report = ok_json(run(ua(&home)
        .current_dir(root.path())
        .args(["org", "rehearsal-create", "--from"])
        .arg(&backup)
        .args(["--to", "relative"])));
    let db = report["database"].as_str().unwrap();
    assert!(Path::new(db).is_absolute() && db.ends_with("relative/ua.db"), "{db}");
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

// --- every other hub opener refuses a marked copy -------------------------

/// One shared rehearsal copy for the opener tests (none of them may write
/// to it; each checks that it did not).
fn shared_copy() -> &'static (tempfile::TempDir, PathBuf) {
    static COPY: OnceLock<(tempfile::TempDir, PathBuf)> = OnceLock::new();
    COPY.get_or_init(|| {
        let root = tempfile::tempdir().unwrap();
        let home = legacy_home(root.path());
        let rdir = root.path().join("rehearsal");
        ok_json(rehearsal(&home, root.path(), &rdir));
        (root, rdir)
    })
}

/// Run `ua <args>` against the shared copy and assert the hub-open refusal,
/// with the store unchanged.
fn assert_opener_refuses(args: &[&str]) {
    let (_, rdir) = shared_copy();
    let before = digests(rdir);
    let out = run(ua(rdir).args(args));
    let err = stderr(&out);
    assert!(!out.status.success(), "ua {args:?} ran on a rehearsal copy:\n{err}");
    assert!(err.contains("rehearsal copy") && err.contains("as a hub"), "ua {args:?}: {err}");
    assert_eq!(digests(rdir), before, "ua {args:?} wrote to the rehearsal copy");
}

/// With the `mcp-server` feature, `ua mcp` refuses the copy at its hub open.
#[cfg(feature = "mcp-server")]
#[test]
fn mcp_refuses_a_rehearsal_store() {
    assert_opener_refuses(&["mcp", "--label", fx::AGENT]);
}

/// Without it, `ua mcp` refuses before it opens anything, with the copy
/// unchanged.
#[cfg(not(feature = "mcp-server"))]
#[test]
fn mcp_refuses_a_rehearsal_store() {
    let (_, rdir) = shared_copy();
    let before = digests(rdir);
    let out = run(ua(rdir).args(["mcp", "--label", fx::AGENT]));
    let err = stderr(&out);
    assert!(!out.status.success(), "{err}");
    assert!(err.contains("built without the mcp-server feature"), "{err}");
    assert_eq!(digests(rdir), before, "ua mcp wrote to the rehearsal copy");
}

#[test]
fn call_refuses_a_rehearsal_store() {
    assert_opener_refuses(&["call", "system_doctor", "{}", "--label", fx::AGENT]);
}

#[test]
fn tools_refuses_a_rehearsal_store() {
    assert_opener_refuses(&["tools", "--names"]);
}

#[test]
fn token_issue_refuses_a_rehearsal_store() {
    assert_opener_refuses(&["token", "issue", "probe-1"]);
}

#[test]
fn token_revoke_refuses_a_rehearsal_store() {
    assert_opener_refuses(&["token", "revoke", fx::AGENT]);
}

#[test]
fn login_link_refuses_a_rehearsal_store() {
    assert_opener_refuses(&["login-link", HUMAN]);
}

#[test]
fn evidence_refuses_a_rehearsal_store() {
    assert_opener_refuses(&["evidence", "key-list"]);
}

#[test]
fn import_refuses_a_rehearsal_store() {
    let (root, _) = shared_copy();
    let source = root.path().join("hub.backup.db");
    assert_opener_refuses(&["import", "python-hub", "--from", source.to_str().unwrap()]);
}

#[test]
fn init_without_an_agent_refuses_a_rehearsal_store() {
    let (_, rdir) = shared_copy();
    assert_opener_refuses(&["init", "--home", rdir.to_str().unwrap(), "--no-fetch-model"]);
    assert!(!rdir.join("config.toml").exists(), "init wrote a config into the rehearsal home");
}

#[test]
fn init_with_an_agent_refuses_a_rehearsal_store() {
    let (_, rdir) = shared_copy();
    assert_opener_refuses(&[
        "init",
        "--home",
        rdir.to_str().unwrap(),
        "--agent",
        "probe-2",
        "--no-fetch-model",
    ]);
}

// --- doctor, restore and rehearsal-check -----------------------------------

#[test]
fn doctor_reports_the_marker_and_restore_warns_about_a_rehearsal_backup() {
    let root = tempfile::tempdir().unwrap();
    let home = legacy_home(root.path());
    let rdir = root.path().join("rehearsal");
    ok_json(rehearsal(&home, root.path(), &rdir));

    let check = |home: &Path| -> Value {
        let out = run(ua(home).args(["doctor", "--json"]));
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        report["checks"].as_array().unwrap().iter().find(|c| c["name"] == "rehearsal_marker").unwrap().clone()
    };
    let marked = check(&rdir);
    assert_eq!(marked["status"], "warn", "{marked:#}");
    assert!(marked["detail"].as_str().unwrap().contains("rehearsal copy"), "{marked:#}");
    assert_eq!(check(&home)["status"], "pass");

    // A backup of the copy, restored (dry run) into a fresh home, warns.
    let copy_backup = root.path().join("rehearsal.backup.db");
    ok_json(run(ua(&rdir).args(["backup", "--to"]).arg(&copy_backup)));
    let fresh = root.path().join("fresh");
    std::fs::create_dir(&fresh).unwrap();
    std::fs::set_permissions(&fresh, std::fs::Permissions::from_mode(0o700)).unwrap();
    let out = run(ua(&fresh).args(["restore", "--dry-run", "--from"]).arg(&copy_backup));
    let err = stderr(&out);
    let report = ok_json(out);
    assert!(err.contains("rehearsal copy"), "{err}");
    assert!(report["warnings"].to_string().contains("rehearsal"), "{report:#}");
    // A backup of the serving store does not.
    let out = run(ua(&fresh).args(["restore", "--dry-run", "--from"]).arg(root.path().join("hub.backup.db")));
    assert!(!stderr(&out).contains("rehearsal copy"), "{}", stderr(&out));

    // An unreadable marker warns too (fail closed).
    let odd = root.path().join("odd-marker.backup.db");
    std::fs::copy(root.path().join("hub.backup.db"), &odd).unwrap();
    {
        let conn = rusqlite::Connection::open(&odd).unwrap();
        conn.execute("INSERT INTO ledger_meta (key, value) VALUES ('rehearsal', 'yes')", []).unwrap();
    }
    let out = run(ua(&fresh).args(["restore", "--dry-run", "--from"]).arg(&odd));
    let err = stderr(&out);
    assert!(err.contains("could not read this backup's rehearsal marker"), "{err}");
}

/// The I4 rehearsal on the legacy fixture (architecture read, condition 1):
/// the copy's case-variant pairs make the org-local name keys refuse, on
/// that data, and nothing is applied. Once the operator resolves the pairs
/// on the source store, a fresh copy migrates and passes, and a build that
/// predates I4 would refuse the migrated copy at its fence.
#[test]
fn rehearsal_check_refuses_an_unmarked_store_and_shows_the_i4_refusal_on_the_copy() {
    let root = tempfile::tempdir().unwrap();
    let home = legacy_home(root.path());
    let before = digests(&home);
    let elsewhere = root.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    for extra in [&[][..], &["--fence-only"][..]] {
        // The configured hub database is refused outright.
        let out = run(ua(&home).args(["org", "rehearsal-check", "--db"]).arg(&home).args(extra));
        assert!(!out.status.success());
        assert!(stderr(&out).contains("configured hub database"), "{}", stderr(&out));
        // Any other unmarked store is refused for its missing marker.
        let out = run(ua(&elsewhere).args(["org", "rehearsal-check", "--db"]).arg(&home).args(extra));
        assert!(!out.status.success());
        assert!(stderr(&out).contains("no rehearsal marker"), "{}", stderr(&out));
    }
    assert_eq!(digests(&home), before);

    // The legacy copy: the I4 procedure refuses its case collisions.
    let rdir = root.path().join("rehearsal");
    ok_json(rehearsal(&home, root.path(), &rdir));
    let out = run(ua(&home).args(["org", "rehearsal-check", "--db"]).arg(&rdir));
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["pass"], false, "{report:#}");
    assert_eq!(report["opened_marked_store"], true, "{report:#}");
    let migrate = report["checks"].as_array().unwrap().iter().find(|c| c["name"] == "migrate").unwrap();
    assert_eq!(migrate["pass"], false, "{report:#}");
    assert_eq!(migrate["detail"]["case_collisions"], serde_json::json!({ "agents": 1, "nodes": 1 }));
    assert!(report["applied_parts"].as_array().unwrap().is_empty(), "{report:#}");
    let err = stderr(&out);
    assert!(
        err.contains(ua_store::principals::PRINCIPALS_PART_NAME)
            && err.contains("differ only in letter case")
            && err.contains("agents rowid")
            && err.contains("nodes rowid"),
        "{err}"
    );
    assert!(
        !err.contains(fx::AGENT_A) && !err.contains(fx::NODE_A),
        "the refusal names rows, not names: {err}"
    );
    let conn = rusqlite::Connection::open(rdir.join("ua.db")).unwrap();
    let recorded: i64 = conn
        .query_row("SELECT COUNT(*) FROM schema_parts WHERE name LIKE 'identity.%'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(recorded, 0, "a refused migration records no identity part");
    drop(conn);
    let text = report.to_string();
    for name in [fx::AGENT, fx::AGENT_A, fx::NODE_A, "default"] {
        assert!(!text.contains(name), "{name} leaked into the counts-only check report");
    }

    // The operator resolves each pair on the source store (here: removes
    // the variant row), takes a fresh backup and restarts from step 1.
    {
        let conn = rusqlite::Connection::open(home.join("ua.db")).unwrap();
        conn.execute("DELETE FROM agents WHERE label = ?1", [fx::AGENT_B]).unwrap();
        conn.execute("DELETE FROM nodes WHERE node = ?1", [fx::NODE_B]).unwrap();
    }
    let root2 = root.path().join("second");
    std::fs::create_dir(&root2).unwrap();
    let rdir2 = root2.join("rehearsal");
    ok_json(rehearsal(&home, &root2, &rdir2));
    let report = ok_json(run(ua(&home).args(["org", "rehearsal-check", "--db"]).arg(&rdir2)));
    assert_eq!(report["pass"], true, "{report:#}");
    assert_eq!(report["fence"]["refuses"], false, "{report:#}");
    let expected_applied: Vec<&str> = [
        ua_store::principals::STORE_PART_NAME,
        ua_store::principals::PRINCIPALS_PART_NAME,
        ua_store::principal_refs::CREDENTIALS_PART_NAME,
        ua_store::principal_refs::WORK_PART_NAME,
        MEMORY_IDS,
        DELIVERABLE_IDS,
        ua_store::principal_refs::ORGS_PART_NAME,
        ua_store::principal_refs::MESSAGING_PART_NAME,
        ua_store::principal_refs::REGISTRY_PART_NAME,
        I6,
        ua_store::org::NO_MOVE_PART.name,
        ua_store::org::NO_MOVE_UPDATE_PART.name,
    ]
    .into_iter()
    .chain(M1.iter().copied())
    .chain(POST_M1.iter().copied())
    .collect();
    assert_eq!(report["applied_parts"], serde_json::json!(expected_applied), "{report:#}");
    // The later code index tables are newer than this store.
    assert_eq!(report["replaced_derived_tables"], serde_json::json!(["code_symbols"]), "{report:#}");
    // Gate 4 step 4 for I6: the backfill check ran and passed (every
    // principal has an id and one open interval; every NULL reference id is
    // counted; the forget-and-reuse interval names its forget event).
    let backfill = report["checks"].as_array().unwrap().iter().find(|c| c["name"] == "identity_backfill");
    assert_eq!(backfill.map(|c| c["pass"].clone()), Some(Value::Bool(true)), "{report:#}");
    // Gate 4 step 5, for B0 = a build without the identity parts (and so
    // without M1's and post-M1's): its fence refuses the migrated copy, naming
    // exactly the I4, I5, I6, M1 and post-M1 parts.
    fn sorted<'a>(parts: &[&'a str]) -> Vec<&'a str> {
        let mut v: Vec<&'a str> = parts.to_vec();
        v.sort_unstable();
        v
    }
    let b0: Vec<&str> = ua_tools::known_schema_part_names()
        .into_iter()
        .filter(|n| !n.starts_with("identity.v1.") && !M1.contains(n) && !POST_M1.contains(n))
        .collect();
    let fence = ua_store::identity::fence_at(&rdir2.join("ua.db"), &b0).unwrap();
    assert!(fence.refuses);
    let mut b0_expected: Vec<&str> = vec![
        I6,
        DELIVERABLE_IDS,
        MEMORY_IDS,
        ua_store::principal_refs::REGISTRY_PART_NAME,
        ua_store::principal_refs::ORGS_PART_NAME,
        ua_store::principals::PRINCIPALS_PART_NAME,
        ua_store::principals::STORE_PART_NAME,
        ua_store::principal_refs::CREDENTIALS_PART_NAME,
        ua_store::principal_refs::MESSAGING_PART_NAME,
        ua_store::principal_refs::WORK_PART_NAME,
    ];
    b0_expected.extend(M1.iter().copied());
    b0_expected.extend(POST_M1.iter().copied());
    assert_eq!(fence.unknown_parts, sorted(&b0_expected));

    // An I4-only build (I4's parts, no I5 part) also refuses it, naming
    // only the I5, I6, M1 and post-M1 parts; an I5a build, only I5b's, I5c's,
    // I5d's, I6's, M1's and post-M1's; an I5b build, only I5c's, I5d's, I6's,
    // M1's and post-M1's; an I5c build, only I5d's, I6's, M1's and post-M1's;
    // an I5d build, only I6's, M1's and post-M1's; an I6 build, only M1's and
    // post-M1's. (The fence lists unknown parts by name.)
    let i5c = ua_store::principal_refs::MESSAGING_PART_NAME;
    let i5d = ua_store::principal_refs::REGISTRY_PART_NAME;
    let i5b = [
        DELIVERABLE_IDS,
        MEMORY_IDS,
        ua_store::principal_refs::ORGS_PART_NAME,
        ua_store::principal_refs::WORK_PART_NAME,
    ];
    let later = |n: &&str| {
        i5b.contains(n) || *n == i5c || *n == i5d || *n == I6 || M1.contains(n) || POST_M1.contains(n)
    };
    let tail_with = |prefix: &[&'static str]| -> Vec<&'static str> {
        let mut v: Vec<&'static str> = prefix.to_vec();
        v.extend(M1.iter().copied());
        v.extend(POST_M1.iter().copied());
        sorted(&v)
    };
    let i4_only: Vec<&str> = ua_tools::known_schema_part_names()
        .into_iter()
        .filter(|n| *n != ua_store::principal_refs::CREDENTIALS_PART_NAME && !later(n))
        .collect();
    let fence = ua_store::identity::fence_at(&rdir2.join("ua.db"), &i4_only).unwrap();
    assert!(fence.refuses);
    assert_eq!(
        fence.unknown_parts,
        tail_with(&[
            I6,
            i5b[0],
            i5b[1],
            i5d,
            i5b[2],
            ua_store::principal_refs::CREDENTIALS_PART_NAME,
            i5c,
            i5b[3],
        ])
    );
    let i5a_only: Vec<&str> = ua_tools::known_schema_part_names().into_iter().filter(|n| !later(n)).collect();
    let fence = ua_store::identity::fence_at(&rdir2.join("ua.db"), &i5a_only).unwrap();
    assert!(fence.refuses);
    assert_eq!(fence.unknown_parts, tail_with(&[I6, i5b[0], i5b[1], i5d, i5b[2], i5c, i5b[3]]));
    let i5b_only: Vec<&str> = ua_tools::known_schema_part_names()
        .into_iter()
        .filter(|n| *n != i5c && *n != i5d && *n != I6 && !M1.contains(n) && !POST_M1.contains(n))
        .collect();
    let fence = ua_store::identity::fence_at(&rdir2.join("ua.db"), &i5b_only).unwrap();
    assert!(fence.refuses);
    assert_eq!(fence.unknown_parts, tail_with(&[I6, i5d, i5c]));
    let i5c_only: Vec<&str> = ua_tools::known_schema_part_names()
        .into_iter()
        .filter(|n| *n != i5d && *n != I6 && !M1.contains(n) && !POST_M1.contains(n))
        .collect();
    let fence = ua_store::identity::fence_at(&rdir2.join("ua.db"), &i5c_only).unwrap();
    assert!(fence.refuses);
    assert_eq!(fence.unknown_parts, tail_with(&[I6, i5d]));
    let i5d_only: Vec<&str> = ua_tools::known_schema_part_names()
        .into_iter()
        .filter(|n| *n != I6 && !M1.contains(n) && !POST_M1.contains(n))
        .collect();
    let fence = ua_store::identity::fence_at(&rdir2.join("ua.db"), &i5d_only).unwrap();
    assert!(fence.refuses);
    assert_eq!(fence.unknown_parts, tail_with(&[I6]));
    // An I6 build (every part before M1) refuses it naming the M1 and post-M1 parts only.
    let i6_only: Vec<&str> = ua_tools::known_schema_part_names()
        .into_iter()
        .filter(|n| !M1.contains(n) && !POST_M1.contains(n))
        .collect();
    let fence = ua_store::identity::fence_at(&rdir2.join("ua.db"), &i6_only).unwrap();
    assert!(fence.refuses);
    assert_eq!(fence.unknown_parts, tail_with(&[]));

    // --fence-only with this build: the fence accepts the copy, so the
    // step-5 check (which needs a refusal) fails, and nothing is written.
    let before = digests(&rdir2);
    let out = run(ua(&home).args(["org", "rehearsal-check", "--fence-only", "--db"]).arg(&rdir2));
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let fence: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(fence["fence"]["refuses"], false);
    assert_eq!(fence["opened_marked_store"], true);
    assert_eq!(digests(&rdir2), before);
}

#[test]
fn the_fence_check_reports_an_unknown_part_that_the_marker_would_mask() {
    let root = tempfile::tempdir().unwrap();
    let home = legacy_home(root.path());
    let rdir = root.path().join("rehearsal");
    ok_json(rehearsal(&home, root.path(), &rdir));
    // A copy migrated by a newer build: it records a part this build lacks.
    {
        let conn = rusqlite::Connection::open(rdir.join("ua.db")).unwrap();
        conn.execute(
            "INSERT INTO schema_parts (name, checksum, applied_at) VALUES ('future.v9', 'x', '2100-01-01')",
            [],
        )
        .unwrap();
    }
    // `ua serve` refuses on the marker, saying nothing about the fence...
    let out = serve_to_exit(&rdir);
    assert!(
        stderr(&out).contains("rehearsal copy") && !stderr(&out).contains("future.v9"),
        "{}",
        stderr(&out)
    );
    // ...so the step-5 check reports the fence itself, from a non-serve open.
    let report = ok_json(run(ua(&home).args(["org", "rehearsal-check", "--fence-only", "--db"]).arg(&rdir)));
    assert_eq!(report["pass"], true, "{report:#}");
    assert_eq!(report["fence"]["unknown_parts"], serde_json::json!(["future.v9"]));
}

/// Writes the populated legacy fixture home (built on the pre-I4 parts, with
/// a config naming the fixture's human) under `$UA_LEGACY_FIXTURE_OUT/hub`,
/// for a rehearsal run by hand with the `ua org` commands
/// (`docs/identity-migration.md`, I4). Ignored; run it with `--ignored`.
#[test]
#[ignore = "writes a fixture home for a rehearsal run by hand"]
fn write_the_legacy_fixture_home() {
    let Some(out) = std::env::var_os("UA_LEGACY_FIXTURE_OUT") else {
        return;
    };
    legacy_home(Path::new(&out));
}
