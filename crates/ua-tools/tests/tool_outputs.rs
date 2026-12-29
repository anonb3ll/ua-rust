//! Output handles (task #3071): `run_cmd` keeps a stream it cut short and
//! `tool_output_read` pages through it, through the governed registry path.
//!
//! A second organization is created at the storage level, as no tool creates
//! one yet; expiry is simulated by moving `expires_at` into the past.

use std::path::PathBuf;

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, UaError, identity::Transport};
use ua_tools::{Hub, Registry, builtin_registry};

struct Env {
    _home: tempfile::TempDir,
    _ws: tempfile::TempDir,
    ws: PathBuf,
    hub: Hub,
    reg: Registry,
}

fn setup_with(tweak: impl FnOnce(&mut Config)) -> Env {
    let home = tempfile::tempdir().unwrap();
    let ws_dir = tempfile::tempdir().unwrap();
    let ws = ws_dir.path().canonicalize().unwrap();
    let mut cfg = Config::for_home(home.path());
    cfg.workspace = Some(ws.clone());
    tweak(&mut cfg);
    let hub = Hub::in_memory(cfg).unwrap();
    Env { _home: home, _ws: ws_dir, ws, hub, reg: builtin_registry() }
}

fn setup() -> Env {
    setup_with(|_| {})
}

fn agent(label: &str, org: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some(format!("{label}-s")),
        transport: Transport::Mcp,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn builder() -> Caller {
    agent("builder-1", DEFAULT_ORG)
}

impl Env {
    async fn call_as(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, who, tool, args).await
    }

    async fn ok(&self, tool: &str, args: Value) -> Value {
        self.call_as(&builder(), tool, args.clone()).await.unwrap_or_else(|e| panic!("{tool} {args}: {e}"))
    }

    /// `run_cmd cat <name>` over a file holding `body`.
    async fn cat(&self, name: &str, body: &str) -> Value {
        std::fs::write(self.ws.join(name), body).unwrap();
        self.ok("run_cmd", json!({ "command": format!("cat {name}") })).await
    }

    fn stored_content(&self) -> Vec<String> {
        self.hub
            .db()
            .read(|conn| {
                let mut st = conn.prepare("SELECT content FROM tool_outputs")?;
                let rows = st.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .unwrap()
    }
}

/// 5000 numbered lines, about 55 KB: over `run_cmd`'s 50 KB reply cap.
fn numbered(n: usize) -> String {
    (0..n).map(|i| format!("line-{i:05}\n")).collect()
}

#[tokio::test]
async fn a_truncated_run_returns_a_handle_that_reads_back_the_dropped_part() {
    let env = setup();
    let r = env.cat("big.txt", &numbered(5000)).await;
    assert_eq!(r["truncated"], true);
    assert_eq!(r["stdout"].as_str().unwrap().len(), 25 * 1024, "the reply cap is unchanged");
    let handle = r["output_handle"].as_str().expect("a handle for cut output").to_string();
    assert!(handle.starts_with("out_"));
    assert_eq!(r["output_streams"]["stdout"]["total_lines"], 5000);
    assert_eq!(r["output_streams"]["stdout"]["stored_truncated"], false);
    assert!(r["output_streams"].get("stderr").is_none(), "an empty stream is not stored");
    assert!(r["output_expires_at"].is_string());

    // A window from the part the reply dropped.
    let w = env.ok("tool_output_read", json!({ "handle": handle, "offset": 4000, "limit": 3 })).await;
    assert_eq!(w["total_lines"], 5000);
    assert_eq!(w["tool"], "run_cmd");
    assert_eq!(
        w["lines"],
        json!([
            { "n": 4000, "text": "line-04000" },
            { "n": 4001, "text": "line-04001" },
            { "n": 4002, "text": "line-04002" },
        ])
    );
    assert_eq!(w["next_offset"], 4003);

    // The end of the stream has no next window.
    let end = env.ok("tool_output_read", json!({ "handle": handle, "offset": 4998 })).await;
    assert_eq!(end["lines"].as_array().unwrap().len(), 2);
    assert_eq!(end["next_offset"], Value::Null);

    // Substring filter: matching lines only, with their numbers.
    let f =
        env.ok("tool_output_read", json!({ "handle": handle, "contains": "line-0499", "limit": 4 })).await;
    let ns: Vec<i64> = f["lines"].as_array().unwrap().iter().map(|l| l["n"].as_i64().unwrap()).collect();
    assert_eq!(ns, [4990, 4991, 4992, 4993]);
    assert_eq!(f["next_offset"], 4994, "more matches remain");
}

#[tokio::test]
async fn short_output_is_not_stored() {
    let env = setup();
    let r = env.cat("small.txt", "hello\n").await;
    assert_eq!(r["truncated"], false);
    assert!(r.get("output_handle").is_none());
    assert!(env.stored_content().is_empty());
}

#[tokio::test]
async fn retention_zero_stores_nothing() {
    let env = setup_with(|c| c.tool_output_retention_hours = 0);
    let r = env.cat("big.txt", &numbered(5000)).await;
    assert_eq!(r["truncated"], true);
    assert!(r.get("output_handle").is_none());
    assert!(env.stored_content().is_empty());
}

#[tokio::test]
async fn secrets_are_redacted_before_storage() {
    let env = setup();
    // An AWS-key-id-shaped value, built at runtime so no scanner sees one in
    // the source. Not an `...EXAMPLE` key: the redactor leaves placeholders.
    let key = format!("AKIA{}", "Q7RZ3MN8VB2KX5TD");
    let body = format!("{}aws_key={key}\n{}", numbered(3000), numbered(3000));
    let r = env.cat("leak.txt", &body).await;
    let handle = r["output_handle"].as_str().unwrap();
    assert!(r["output_streams"]["stdout"]["redactions"].as_i64().unwrap() >= 1);
    let f = env.ok("tool_output_read", json!({ "handle": handle, "contains": "aws_key=" })).await;
    let line = f["lines"][0]["text"].as_str().unwrap();
    assert!(!line.contains(&key), "{line}");
    assert!(f["redactions"].as_i64().unwrap() >= 1);
    for content in env.stored_content() {
        assert!(!content.contains(&key), "the key reached the database");
    }
}

#[tokio::test]
async fn only_the_owner_in_its_organization_can_read_a_handle() {
    let env = setup();
    env.hub
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at)
                 VALUES ('org-b', 'org-b', 'Org B', '[\"developer\"]', '2026-01-01T00:00:00+00:00')",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let r = env.cat("big.txt", &numbered(5000)).await;
    let handle = r["output_handle"].as_str().unwrap();
    let args = json!({ "handle": handle });

    let other_agent = agent("builder-2", DEFAULT_ORG);
    let same_label_other_org = agent("builder-1", "org-b");
    let other_principal =
        Caller { principal_kind: None, principal_id: Some("agent-other".into()), ..builder() };
    for who in [&other_agent, &same_label_other_org, &other_principal] {
        let e = env.call_as(who, "tool_output_read", args.clone()).await.unwrap_err();
        assert_eq!(e.code(), "not_found", "{} in {}: {e}", who.label, who.org_id);
    }
    // The owner still reads it.
    env.ok("tool_output_read", args).await;
}

#[tokio::test]
async fn expired_and_malformed_handles_are_not_found() {
    let env = setup();
    let r = env.cat("big.txt", &numbered(5000)).await;
    let handle = r["output_handle"].as_str().unwrap().to_string();
    env.hub
        .db()
        .write(|tx| {
            tx.execute("UPDATE tool_outputs SET expires_at = '2000-01-01T00:00:00+00:00'", [])?;
            Ok(())
        })
        .unwrap();
    let e = env.call_as(&builder(), "tool_output_read", json!({ "handle": handle })).await.unwrap_err();
    assert_eq!(e.code(), "not_found");

    // The next stored output purges the expired rows.
    env.cat("big2.txt", &numbered(5000)).await;
    assert_eq!(env.stored_content().len(), 1, "the expired row was purged on insert");

    for bad in ["", "out_", "out_ZZ", "../etc/passwd"] {
        let e = env.call_as(&builder(), "tool_output_read", json!({ "handle": bad })).await.unwrap_err();
        assert_eq!(e.code(), "not_found", "{bad:?}");
    }
}

#[tokio::test]
async fn bad_arguments_are_refused() {
    let env = setup();
    let r = env.cat("big.txt", &numbered(5000)).await;
    let handle = r["output_handle"].as_str().unwrap();
    for args in [
        json!({ "handle": handle, "limit": 0 }),
        json!({ "handle": handle, "limit": 2001 }),
        json!({ "handle": handle, "stream": "both" }),
        json!({ "handle": handle, "contains": "" }),
    ] {
        let e = env.call_as(&builder(), "tool_output_read", args.clone()).await.unwrap_err();
        assert_eq!(e.code(), "invalid_argument", "{args}: {e}");
    }
    // stderr exists only when the program wrote to it.
    let e = env
        .call_as(&builder(), "tool_output_read", json!({ "handle": handle, "stream": "stderr" }))
        .await
        .unwrap_err();
    assert_eq!(e.code(), "not_found");
}

// --- C2 (#3072): generic oversized-result handle at Registry::call ---------------------

/// Write a workspace file whose `fs_read` result exceeds a small configured
/// result cap, returning the filename.
fn write_large_file(env: &Env, name: &str, body: &str) {
    std::fs::write(env.ws.join(name), body).unwrap();
}

#[tokio::test]
async fn c2_oversized_mcp_result_returns_envelope_readable_via_tool_output_read() {
    let env = setup_with(|c| c.tool_result_cap_bytes = 512);
    let body = (0..120).map(|i| format!("record-{i:04}: payload-value-{i:04}\n")).collect::<String>();
    write_large_file(&env, "large.txt", &body);

    let r = env.ok("fs_read", json!({ "path": "large.txt" })).await;
    assert_eq!(r["oversized"], true);
    assert_eq!(r["tool"], "fs_read");
    let handle = r["output_handle"].as_str().expect("oversized envelope carries output_handle").to_string();
    assert!(handle.starts_with("out_"));
    let bytes = r["bytes"].as_u64().expect("envelope carries byte count");
    assert!(bytes > 512, "bytes={bytes}");
    let preview = r["preview"].as_str().expect("envelope carries bounded preview");
    assert!(!preview.is_empty() && preview.len() <= 512);
    assert!(r["output_expires_at"].is_string());
    assert_eq!(r["stored_truncated"], false);

    // Paging and substring search work on the stored pretty-printed JSON.
    let page = env.ok("tool_output_read", json!({ "handle": handle, "offset": 0, "limit": 20 })).await;
    assert_eq!(page["tool"], "fs_read");
    assert_eq!(page["stream"], "stdout");
    assert!(!page["lines"].as_array().unwrap().is_empty());

    let found = env.ok("tool_output_read", json!({ "handle": handle, "contains": "record-0115" })).await;
    let lines = found["lines"].as_array().unwrap();
    assert_eq!(lines.len(), 1);
    assert!(lines[0]["text"].as_str().unwrap().contains("payload-value-0115"));
}

#[tokio::test]
async fn c2_full_output_opts_out_per_call_and_rejects_non_boolean() {
    let env = setup_with(|c| c.tool_result_cap_bytes = 512);
    let body = "alpha-beta-gamma\n".repeat(80);
    write_large_file(&env, "optout.txt", &body);

    let inline = env.ok("fs_read", json!({ "path": "optout.txt", "full_output": true })).await;
    assert!(inline.get("oversized").is_none(), "full_output=true skips envelope: {inline}");
    assert_eq!(inline["content"].as_str().unwrap(), body.trim_end_matches('\n'));
    assert!(env.stored_content().is_empty(), "opt-out writes nothing to tool_outputs");

    let bad = env
        .call_as(&builder(), "fs_read", json!({ "path": "optout.txt", "full_output": "yes" }))
        .await
        .unwrap_err();
    assert_eq!(bad.code(), "invalid_argument");
}

#[tokio::test]
async fn c2_programmatic_adapters_and_disabled_caps_return_inline() {
    let env = setup_with(|c| c.tool_result_cap_bytes = 512);
    let body = "row-data-value\n".repeat(80);
    write_large_file(&env, "adapter.txt", &body);

    let expected = body.trim_end_matches('\n');
    for transport in [Transport::Http, Transport::Cli, Transport::Ui, Transport::Internal, Transport::Slack] {
        let who = Caller { transport, ..builder() };
        let r = env.call_as(&who, "fs_read", json!({ "path": "adapter.txt" })).await.unwrap();
        assert!(r.get("oversized").is_none(), "{transport:?} must stay inline");
        assert_eq!(r["content"].as_str().unwrap(), expected);
    }
    assert!(env.stored_content().is_empty());

    // Stdio IS an interactive agent transport, so it spills just like MCP.
    let stdio = Caller { transport: Transport::Stdio, ..builder() };
    let r = env.call_as(&stdio, "fs_read", json!({ "path": "adapter.txt" })).await.unwrap();
    assert_eq!(r["oversized"], true);

    // tool_result_cap_bytes = 0 disables generic spilling everywhere.
    let off = setup_with(|c| c.tool_result_cap_bytes = 0);
    write_large_file(&off, "off.txt", &body);
    let r = off.ok("fs_read", json!({ "path": "off.txt" })).await;
    assert!(r.get("oversized").is_none());
    assert_eq!(r["content"].as_str().unwrap(), expected);

    // tool_output_retention_hours = 0 fails open inline instead of dropping the result.
    let no_ret = setup_with(|c| {
        c.tool_result_cap_bytes = 512;
        c.tool_output_retention_hours = 0;
    });
    write_large_file(&no_ret, "noret.txt", &body);
    let r = no_ret.ok("fs_read", json!({ "path": "noret.txt" })).await;
    assert!(r.get("oversized").is_none());
    assert_eq!(r["content"].as_str().unwrap(), expected);
}

#[tokio::test]
async fn c2_excluded_cursor_paged_tools_never_spill() {
    let env = setup_with(|c| c.tool_result_cap_bytes = 64);
    for i in 0..5 {
        env.ok("task_add", json!({ "title": format!("Cursor paged task {i} with padding text") })).await;
    }
    let listed = env.ok("task_list", json!({ "status": "open" })).await;
    assert!(listed.get("oversized").is_none(), "task_list keeps cursor paging: {listed}");
    assert_eq!(listed["tasks"].as_array().unwrap().len(), 5);

    let events = env.ok("event_log_query", json!({ "limit": 20 })).await;
    assert!(events.get("oversized").is_none(), "event_log_query keeps cursor paging: {events}");
    assert!(events["events"].is_array());
}

#[tokio::test]
async fn c2_owner_and_org_isolation_and_secret_redaction_hold() {
    let env = setup_with(|c| c.tool_result_cap_bytes = 512);
    env.hub
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at)
                 VALUES ('org-b', 'org-b', 'Org B', '[\"developer\"]', '2026-01-01T00:00:00+00:00')",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let key = format!("AKIA{}", "Q7RZ3MN8VB2KX5TD");
    let body = format!("token={key}\n{}", "padding-line-data\n".repeat(80));
    write_large_file(&env, "secret.txt", &body);

    let r = env.ok("fs_read", json!({ "path": "secret.txt" })).await;
    assert_eq!(r["oversized"], true);
    assert!(r["redactions"].as_u64().unwrap() >= 1);
    assert!(!r["preview"].as_str().unwrap().contains(&key), "secret leaked into preview");
    for stored in env.stored_content() {
        assert!(!stored.contains(&key), "secret leaked into tool_outputs");
    }

    let handle = r["output_handle"].as_str().unwrap();
    let other_agent = agent("builder-2", DEFAULT_ORG);
    let same_label_other_org = agent("builder-1", "org-b");
    let other_principal =
        Caller { principal_kind: None, principal_id: Some("agent-other".into()), ..builder() };
    for who in [&other_agent, &same_label_other_org, &other_principal] {
        let e = env.call_as(who, "tool_output_read", json!({ "handle": handle })).await.unwrap_err();
        assert_eq!(e.code(), "not_found", "{} in {}: {e}", who.label, who.org_id);
    }
    // Owner reads cleanly.
    let own = env.ok("tool_output_read", json!({ "handle": handle, "contains": "token=" })).await;
    assert_eq!(own["lines"].as_array().unwrap().len(), 1);
    assert!(!own["lines"][0]["text"].as_str().unwrap().contains(&key));
}

#[test]
fn c2_no_builtin_tool_declares_full_output_argument() {
    let reg = builtin_registry();
    let key = ua_tools::families::workspace::outputs::RESULT_CAP_OPT_OUT_ARG;
    for def in reg.all() {
        let declared = def
            .input_schema
            .get("properties")
            .and_then(Value::as_object)
            .is_some_and(|p| p.contains_key(key));
        assert!(!declared, "tool {} declares reserved opt-out arg {key}", def.name);
    }
}

#[test]
fn c2_eligible_allowlist_is_pinned_and_registered() {
    use std::collections::{BTreeMap, BTreeSet};
    use ua_tools::families::workspace::outputs::{
        RESULT_CAP_ELIGIBLE, result_cap_eligible, tool_result_cap_eligible,
    };

    // Keep sorted + unique so binary_search works and diffs stay readable.
    for w in RESULT_CAP_ELIGIBLE.windows(2) {
        assert!(
            w[0] < w[1],
            "RESULT_CAP_ELIGIBLE must be strictly sorted and unique: {:?} >= {:?}",
            w[0],
            w[1]
        );
    }

    // Optional Cargo features (e.g. `code-intel` under `--no-default-features`)
    // omit their tools from the registry; derive that set directly from
    // `BUILD_FEATURES` so the allowlist stays pinned across every feature matrix.
    let disabled_optional_tools: BTreeSet<&str> = ua_tools::BUILD_FEATURES
        .iter()
        .filter(|f| !f.enabled)
        .flat_map(|f| f.tools.iter().copied())
        .collect();

    let reg = builtin_registry();
    let registered: BTreeMap<&str, &ua_tools::ToolDef> = reg.all().map(|d| (d.name, d)).collect();
    for &name in RESULT_CAP_ELIGIBLE {
        assert!(result_cap_eligible(name), "result_cap_eligible({name:?}) must be true");
        if disabled_optional_tools.contains(name) {
            assert!(
                !registered.contains_key(name),
                "RESULT_CAP_ELIGIBLE tool {name:?} belongs to a disabled feature but was registered"
            );
            continue;
        }
        let def =
            registered.get(name).unwrap_or_else(|| panic!("RESULT_CAP_ELIGIBLE names unknown tool {name:?}"));
        assert!(def.read_only, "RESULT_CAP_ELIGIBLE tool {name:?} must be declared read_only");
        assert!(tool_result_cap_eligible(def), "tool_result_cap_eligible({name:?}) must be true");
    }
    // No non-read-only tool may ever be eligible to spill.
    for def in reg.all() {
        if !def.read_only {
            assert!(!tool_result_cap_eligible(def), "non-read-only tool {:?} must never spill", def.name);
        }
    }

    // Machine payloads, self-capping proxies, cursor-paged lists, budgeted
    // context builders, exports, write tools, and C1 handle tools stay off.
    for excluded in [
        "node_config",
        "mcp_gateway",
        "run_cmd",
        "tool_output_read",
        "task_list",
        "event_log_query",
        "context_pack",
        "session_packet",
        "export_data",
        "export_migration_manifest",
        "session_list",
        "task_update",
        "task_claim",
    ] {
        assert!(!result_cap_eligible(excluded), "{excluded:?} must not be on RESULT_CAP_ELIGIBLE");
    }

    // Pinned set: adding or removing a tool requires a deliberate, reviewed
    // update here (matching read_only_audit.rs). Every entry is read_only.
    const EXPECTED: &[&str] = &[
        "agent_activity",
        "agent_list",
        "check_anomalies",
        "dash_list",
        "dash_search",
        "dash_view",
        "delegate_list",
        "deliverable_list",
        "fs_list",
        "fs_list_symbols",
        "fs_query_ast",
        "fs_read",
        "fs_search",
        "fs_search_symbols",
        "git_diff_staged",
        "git_worktree_list",
        "graph_canvas_history",
        "graph_canvas_read",
        "graph_expand",
        "graph_neighbors",
        "graph_shortest_path",
        "graph_traverse",
        "handoff_list",
        "memory_get",
        "memory_list",
        "memory_search",
        "message_list",
        "obsidian_active_note",
        "obsidian_search",
        "perf_summary",
        "plan_list",
        "run_list",
        "vault_briefing_digest",
        "vault_links",
        "vault_list",
        "vault_query",
        "vault_read",
        "vault_search",
        "web_fetch",
        "web_search",
    ];
    assert_eq!(RESULT_CAP_ELIGIBLE, EXPECTED);
}

#[tokio::test]
async fn c2_full_output_is_stripped_before_approval_binding() {
    let env = setup_with(|c| {
        c.tool_result_cap_bytes = 256;
        c.approval_tools = vec!["fs_read".into()];
        c.human_identities = vec!["operator".into()];
    });
    let body = "approval-binding-line\n".repeat(40);
    write_large_file(&env, "gated.txt", &body);

    // Park approval with full_output: false (presentation flag must not enter
    // the approval payload).
    let approval_id = match env
        .call_as(&builder(), "fs_read", json!({ "path": "gated.txt", "full_output": false }))
        .await
    {
        Err(UaError::ApprovalRequired { approval_id, .. }) => approval_id,
        other => panic!("expected ApprovalRequired, got {other:?}"),
    };

    // Confirm the parked payload omits `full_output`.
    let human = Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: Some("op-s".into()),
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    let pending = env.call_as(&human, "approval_pending", json!({})).await.unwrap();
    let row = pending["pending"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == approval_id)
        .expect("parked approval row");
    assert!(
        row["payload"].get("full_output").is_none(),
        "approval payload must not carry full_output: {row}"
    );

    // Approve once and retry with `full_output: true` — matches the same pass
    // and returns the raw inline result.
    env.call_as(&human, "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
        .await
        .unwrap();
    let inline = env.ok("fs_read", json!({ "path": "gated.txt", "full_output": true })).await;
    assert!(inline.get("oversized").is_none(), "full_output=true returned envelope: {inline}");
    assert_eq!(inline["content"].as_str().unwrap(), body.trim_end_matches('\n'));
}
