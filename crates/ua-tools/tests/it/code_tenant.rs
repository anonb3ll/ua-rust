//! The code index is tenant data (`docs/organization.md`, Scoping per
//! subsystem): `code.v4.views` creates its tables with `org_id`,
//! `organization.v1.tools.code_v4` adds the generated organization triggers,
//! and every query of the symbol tools takes the caller's organization.
//!
//! A second organization is created at the storage level, as no tool creates
//! one yet, and a caller in it is built by hand. The tool tests need the
//! `code-intel` feature; the schema tests run without it.

// Without `code-intel` only the schema tests run, and the tool helpers idle.
#![cfg_attr(not(feature = "code-intel"), allow(dead_code, unused_imports))]

use std::path::Path;

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, Profile, UaError, identity::Transport};
use ua_tools::{Hub, Registry, builtin_registry};

const OTHER: &str = "acme";

fn write(root: &Path, rel: &str, content: &str) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, content).unwrap();
}

fn caller(org: &str) -> Caller {
    Caller {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        profile: PROFILE,
        enforce_profile: true,
        session_key: Some("s1".into()),
        transport: Transport::Mcp,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

/// The profile every test caller uses.
const PROFILE: Profile = Profile::Developer;

/// A second organization that allows the test callers' profile, so the tests
/// do not depend on `allowed_profiles` being unchecked.
fn add_org(hub: &Hub, id: &str) {
    let profiles = serde_json::to_string(&[PROFILE.as_str()]).unwrap();
    hub.db()
        .write(move |tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) \
                 VALUES (?1, ?1, ?1, ?2, '2026-01-01T00:00:00+00:00')",
                [id, profiles.as_str()],
            )?;
            Ok(())
        })
        .unwrap();
}

/// `(org_id, symbol_name)` of every stored symbol, sorted.
fn stored(hub: &Hub) -> Vec<(String, String)> {
    hub.db()
        .read(|c| {
            let mut stmt =
                c.prepare("SELECT org_id, symbol_name FROM code_blob_symbols ORDER BY org_id, symbol_name")?;
            Ok(stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?)
        })
        .unwrap()
}

const TABLES: [&str; 9] = [
    "code_views",
    "code_blobs",
    "code_view_files",
    "code_view_unparsed",
    "code_blob_symbols",
    "code_blob_refs",
    "code_blob_calls",
    "code_blob_imports",
    "code_blob_contracts",
];

/// Views 9000 and blob 9000 of `org`, holding `src/other.rs` of `workspace`.
fn plant(hub: &Hub, org: &'static str, workspace: &str) {
    let ws = workspace.to_string();
    hub.db()
        .write(move |tx| {
            tx.execute(
                "INSERT INTO code_views (id, org_id, workspace, root, refreshed_at, refresh_result) \
                 VALUES (9000, ?1, ?2, '', '2026-01-01T00:00:00+00:00', 'complete')",
                [org, ws.as_str()],
            )?;
            for sql in [
                "INSERT INTO code_blobs (id, org_id, repo, repo_path, language, content_sha256, \
                 extractor_version, symbols_count, refs_count, calls_count) \
                 VALUES (9000, ?1, 'dir:/x', 'src/other.rs', 'rust', 'x', 2, 2, 0, 1)",
                "INSERT INTO code_view_files (org_id, view_id, path, blob_id, size, mtime_ns, ctime_ns, \
                 indexed_at) VALUES (?1, 9000, 'src/other.rs', 9000, 1, 1, 1, '2026-01-01T00:00:00+00:00')",
                "INSERT INTO code_view_unparsed (org_id, view_id, path, content_sha256, extractor_version, \
                 size, mtime_ns, ctime_ns) VALUES (?1, 9000, 'src/broken.rs', 'x', 2, 1, 1, 1)",
                "INSERT INTO code_blob_symbols (org_id, blob_id, symbol_name, qualified_name, symbol_type, \
                 symbol_kind, line_no) VALUES (?1, 9000, 'other_only', 'other_only', 'function', 'fn', 1)",
                "INSERT INTO code_blob_symbols (org_id, blob_id, symbol_name, qualified_name, symbol_type, \
                 symbol_kind, line_no) VALUES (?1, 9000, 'shared_fn', 'shared_fn', 'function', 'fn', 2)",
                "INSERT INTO code_blob_calls (org_id, blob_id, callee_name, form, style, caller_name, \
                 caller_line, line_no) VALUES (?1, 9000, 'shared_fn', 'call', 'bare', 'secret_caller', 1, 1)",
                "INSERT INTO code_blob_imports (org_id, blob_id, local_name, module, name) \
                 VALUES (?1, 9000, 'alias', 'crate', 'shared_fn')",
                "INSERT INTO code_blob_contracts (org_id, blob_id, kind, role, key, line_no) \
                 VALUES (?1, 9000, 'route', 'provides', '/api/other_only', 1)",
            ] {
                tx.execute(sql, [org])?;
            }
            Ok(())
        })
        .unwrap();
}

struct Env {
    _home: tempfile::TempDir,
    _ws: tempfile::TempDir,
    ws: std::path::PathBuf,
    hub: Hub,
    reg: Registry,
}

fn setup() -> Env {
    let home = tempfile::tempdir().unwrap();
    let ws_dir = tempfile::tempdir().unwrap();
    let ws = ws_dir.path().canonicalize().unwrap();
    write(&ws, "src/lib.rs", "pub fn shared_fn() {}\n");
    let mut cfg = Config::for_home(home.path());
    cfg.workspace = Some(ws.clone());
    let hub = Hub::in_memory(cfg).unwrap();
    add_org(&hub, OTHER);
    Env { _home: home, _ws: ws_dir, ws, hub, reg: builtin_registry() }
}

impl Env {
    async fn call(&self, org: &str, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, &caller(org), tool, args).await
    }

    async fn ok(&self, org: &str, tool: &str, args: Value) -> Value {
        self.call(org, tool, args.clone()).await.unwrap_or_else(|e| panic!("{org} {tool} {args}: {e}"))
    }
}

#[test]
fn the_tables_refuse_an_unknown_organization_a_move_and_a_foreign_blob() {
    let env = setup();
    plant(&env.hub, OTHER, "/ws");
    let refused =
        |sql: String| env.hub.db().write(move |tx| Ok(tx.execute(&sql, [])?)).unwrap_err().to_string();
    for table in TABLES {
        let triggers: i64 = env
            .hub
            .db()
            .read(|c| {
                Ok(c.query_row(
                    "SELECT count(*) FROM sqlite_master WHERE type = 'trigger' AND tbl_name = ?1 \
                     AND name IN (?1 || '_org_exists', ?1 || '_org_immutable')",
                    [table],
                    |r| r.get(0),
                )?)
            })
            .unwrap();
        assert_eq!(triggers, 2, "{table}");
    }
    let view = |org: &str| {
        format!(
            "INSERT INTO code_views (org_id, workspace, root, refreshed_at, refresh_result) \
             VALUES ('{org}', '/ws', 'x', 't', 'complete')"
        )
    };
    let err = refused(view("nowhere"));
    assert!(err.contains("unknown organization"), "{err}");
    let err = refused("UPDATE code_blob_symbols SET org_id = 'default'".into());
    assert!(err.contains("org_id cannot change"), "{err}");

    // The schema itself keeps one organization's view off another's blob, and
    // rows off another's blob.
    env.hub.db().write(move |tx| Ok(tx.execute(&view("default"), [])?)).unwrap();
    let err = refused(
        "INSERT INTO code_view_files (org_id, view_id, path, blob_id, size, mtime_ns, ctime_ns, indexed_at) \
         SELECT 'default', id, 'a.rs', 9000, 1, 1, 1, 't' FROM code_views WHERE org_id = 'default'"
            .into(),
    );
    assert!(err.contains("FOREIGN KEY"), "{err}");
    let err = refused(
        "INSERT INTO code_blob_symbols (org_id, blob_id, symbol_name, qualified_name, symbol_type, \
         symbol_kind, line_no) VALUES ('default', 9000, 'f', 'f', 'function', 'fn', 1)"
            .into(),
    );
    assert!(err.contains("FOREIGN KEY"), "{err}");
}

/// A hub from before `code.v4.views`, with an index: the old rows and tables
/// go, answers say that nothing is indexed, and one index run fills it.
#[cfg(feature = "code-intel")]
#[tokio::test]
async fn an_upgrade_drops_the_old_index_and_says_so() {
    use ua_store::Part;
    let dir = tempfile::tempdir().unwrap();
    let ws_dir = tempfile::tempdir().unwrap();
    let ws = ws_dir.path().canonicalize().unwrap();
    write(&ws, "src/lib.rs", "pub fn shared_fn() {}\n");
    let mut cfg = Config::for_home(dir.path().join("home"));
    cfg.workspace = Some(ws.clone());
    use ua_tools::families::code::{
        V4_SCHEMA, V4_TENANT_PART, V5_SCHEMA, V5_TENANT_PART, V6_SCHEMA, V6_TENANT_PART, V7_SCHEMA,
    };
    let new = [
        V4_SCHEMA.name,
        V4_TENANT_PART.name,
        V5_SCHEMA.name,
        V5_TENANT_PART.name,
        V6_SCHEMA.name,
        V6_TENANT_PART.name,
        V7_SCHEMA.name,
    ];
    let old: Vec<Part> = ua_tools::schema_parts().into_iter().filter(|p| !new.contains(&p.name)).collect();
    assert_eq!(old.len() + new.len(), ua_tools::schema_parts().len());
    let key = ws.to_string_lossy().into_owned();
    {
        let db = ua_store::Db::open(&cfg.db_path(), &old).unwrap();
        db.write(|tx| {
            tx.execute(
                "INSERT INTO code_symbols (org_id, workspace, file_path, language, symbol_name, symbol_type, \
                 symbol_kind, line_no) VALUES ('default', ?1, 'src/lib.rs', 'rust', 'shared_fn', 'function', \
                 'fn', 1)",
                [key.as_str()],
            )?;
            Ok(())
        })
        .unwrap();
    }
    for _ in 0..2 {
        let hub = Hub::open(cfg.clone()).unwrap();
        let left: i64 = hub
            .db()
            .read(|c| {
                Ok(c.query_row(
                    "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ('code_symbols', \
                     'code_symbol_files', 'code_symbol_refs', 'code_call_files', 'code_call_sites', \
                     'code_import_names')",
                    [],
                    |r| r.get(0),
                )?)
            })
            .unwrap();
        assert_eq!(left, 0);
        assert_eq!(stored(&hub), []);
    }
    let hub = Hub::open(cfg).unwrap();
    let reg = builtin_registry();
    let me = caller(ua_core::DEFAULT_ORG);
    let status = reg.call(&hub, &me, "fs_index_status", json!({})).await.unwrap();
    assert_eq!(status["degraded_reasons"], json!(["nothing_indexed"]), "{status}");
    assert!(status["note"].as_str().unwrap().contains("fs_index_symbols"), "{status}");
    reg.call(&hub, &me, "fs_index_symbols", json!({})).await.unwrap();
    assert_eq!(stored(&hub), [("default".to_string(), "shared_fn".to_string())]);
}

/// The hub workspace is the default organization's (`workspace::sandbox`):
/// another organization's code tools are refused before any filesystem
/// access and store nothing. Its rows (made in SQL, as no tool can make
/// them until per-organization workspaces exist) never reach the default
/// organization's reads or re-indexing.
#[cfg(feature = "code-intel")]
#[tokio::test]
async fn another_organization_has_no_code_index_of_the_hub_workspace() {
    let env = setup();
    let default = ua_core::DEFAULT_ORG;
    let idx = env.ok(default, "fs_index_symbols", json!({})).await;
    assert_eq!(idx["symbols_indexed"], 1, "{idx}");

    let before = stored(&env.hub);
    for (tool, args) in [
        ("fs_index_symbols", json!({})),
        ("fs_search_symbols", json!({ "query": "shared_fn" })),
        ("fs_list_symbols", json!({ "file_path": "src/lib.rs" })),
        ("fs_repo_map", json!({})),
        ("fs_call_graph", json!({ "symbol": "shared_fn" })),
        ("fs_change_impact", json!({ "files": ["src/lib.rs"] })),
        ("fs_contracts", json!({})),
    ] {
        let err = env.call(OTHER, tool, args.clone()).await.unwrap_err();
        assert_eq!(err.reason_code(), Some("org_unsupported"), "{tool}({args}): {err}");
        assert!(!err.to_string().contains("shared_fn"), "{err}");
    }
    assert_eq!(stored(&env.hub), before, "nothing stored for the other organization");

    // Another organization's view of the same workspace.
    plant(&env.hub, OTHER, &env.ws.to_string_lossy());
    // The default organization's reads stay its own.
    let res = env.ok(default, "fs_search_symbols", json!({ "query": "other_only" })).await;
    assert_eq!(res["results"], json!([]), "{res}");
    let res = env.ok(default, "fs_search_symbols", json!({ "query": "other only" })).await;
    assert_eq!((&res["results"], &res["words"]["results"]), (&json!([]), &json!(0)), "{res}");
    let map = env.ok(default, "fs_repo_map", json!({})).await;
    let text = map["repo_map"].as_str().unwrap();
    assert!(text.contains("src/lib.rs") && !text.contains("src/other.rs"), "{text}");
    let served = env.ok(default, "fs_contracts", json!({ "orphans": true })).await;
    assert_eq!((&served["results"], &served["summary"]["routes"]), (&json!([]), &json!(0)), "{served}");
    // Re-indexing replaces only the default organization's rows, for the
    // whole workspace and for a subtree.
    std::fs::remove_file(env.ws.join("src/lib.rs")).unwrap();
    write(&env.ws, "src/next.rs", "pub fn next_fn() {}\n");
    env.ok(default, "fs_index_symbols", json!({})).await;
    env.ok(default, "fs_index_symbols", json!({ "path": "src" })).await;
    assert_eq!(
        stored(&env.hub),
        [(OTHER, "other_only"), (OTHER, "shared_fn"), (default, "next_fn")]
            .map(|(o, n)| (o.to_string(), n.to_string()))
    );
}

#[cfg(feature = "code-intel")]
#[tokio::test]
async fn an_unknown_organization_is_refused_and_writes_nothing() {
    let env = setup();
    let before = stored(&env.hub);
    let calls = || {
        env.hub
            .db()
            .read(|c| Ok(c.query_row("SELECT count(*) FROM tool_calls", [], |r| r.get::<_, i64>(0))?))
            .unwrap()
    };
    let rows = calls();
    // The registry refuses an organization `orgs` does not hold before the
    // tool runs, so before the workspace is read.
    std::fs::create_dir_all(env.ws.join("empty")).unwrap();
    for (tool, args) in [
        ("fs_index_symbols", json!({})),
        ("fs_index_symbols", json!({ "path": "empty" })),
        ("fs_repo_map", json!({})),
    ] {
        let err = env.call("nowhere", tool, args.clone()).await.unwrap_err();
        assert_eq!(err.reason_code(), Some("unknown_organization"), "{tool}({args}): {err}");
    }
    assert_eq!(stored(&env.hub), before);
    assert_eq!(calls(), rows, "a refused call records no tool_calls row");
    let events: i64 = env
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row("SELECT count(*) FROM event_log WHERE channel = 'agent.code.indexed'", [], |r| {
                r.get(0)
            })?)
        })
        .unwrap();
    assert_eq!(events, 0, "no index event for a refused call");
}

#[cfg(feature = "code-intel")]
#[tokio::test]
async fn the_index_event_is_unchanged_for_the_default_organization() {
    let env = setup();
    env.ok(ua_core::DEFAULT_ORG, "fs_index_symbols", json!({})).await;
    let (org, payload): (String, String) = env
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT org_id, payload FROM event_log WHERE channel = 'agent.code.indexed'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .unwrap();
    assert_eq!(org, ua_core::DEFAULT_ORG);
    let payload: Value = serde_json::from_str(&payload).unwrap();
    assert_eq!(payload, json!({ "path": ".", "files_indexed": 1, "symbols_indexed": 1 }));
}

/// The docset directories are the hub's filesystem: another organization's
/// caller is refused (`org_unsupported`) before `dash_docsets` is read, with
/// the same answer whether docsets are configured or not, while the default
/// organization reads them.
#[tokio::test]
async fn dash_tools_refuse_another_organization_before_reading_the_docsets() {
    let home = tempfile::tempdir().unwrap();
    let docsets = tempfile::tempdir().unwrap();
    let docs = docsets.path().join("Fake.docset/Contents/Resources/Documents");
    std::fs::create_dir_all(&docs).unwrap();
    // A docset needs an index file to be listed; an empty one is enough.
    std::fs::write(docsets.path().join("Fake.docset/Contents/Resources/docSet.dsidx"), b"").unwrap();
    std::fs::write(docs.join("index.html"), "<html><body><p>fake docset page not real</p></body></html>")
        .unwrap();
    let mut seen: Vec<Vec<String>> = Vec::new();
    for configured in [false, true] {
        let mut cfg = Config::for_home(home.path());
        if configured {
            cfg.dash_docsets = vec![docsets.path().to_path_buf()];
        }
        let hub = Hub::in_memory(cfg).unwrap();
        add_org(&hub, OTHER);
        let reg = builtin_registry();
        let mut answers = Vec::new();
        for (tool, args) in [
            ("dash_list", json!({})),
            ("dash_search", json!({ "query": "fake" })),
            ("dash_view", json!({ "docset_id": "Fake", "path": "index.html" })),
        ] {
            let err = reg.call(&hub, &caller(OTHER), tool, args.clone()).await.unwrap_err();
            assert_eq!(err.reason_code(), Some("org_unsupported"), "{configured} {tool}: {err}");
            answers.push(err.to_string());
        }
        assert!(answers.iter().all(|a| !a.contains("Fake")), "{answers:?}");
        seen.push(answers);
        // The default organization reaches the docsets (or their absence).
        let own = reg.call(&hub, &caller(ua_core::DEFAULT_ORG), "dash_list", json!({})).await;
        match configured {
            false => assert_eq!(own.unwrap_err().reason_code(), Some("not_configured")),
            true => assert!(own.unwrap().to_string().contains("Fake"), "the default organization lists it"),
        }
    }
    assert_eq!(seen[0], seen[1], "the same answer whether docsets are configured or not");
}

/// Another organization's calls and declarations under the same workspace key
/// and file never reach an answer, its counts or a re-index.
#[cfg(feature = "code-intel")]
#[tokio::test]
async fn call_graph_reads_only_the_callers_organization() {
    let env = setup();
    let default = ua_core::DEFAULT_ORG;
    write(&env.ws, "src/lib.rs", "pub fn shared_fn() {}\npub fn ours() { shared_fn(); }\n");
    env.ok(default, "fs_index_symbols", json!({})).await;
    let ask = || env.ok(default, "fs_call_graph", json!({ "symbol": "shared_fn" }));
    let before = ask().await;
    assert_eq!(before["total"], 1, "{before}");

    plant(&env.hub, OTHER, &env.ws.to_string_lossy());
    assert_eq!(ask().await, before);
    std::fs::remove_file(env.ws.join("src/lib.rs")).unwrap();
    write(&env.ws, "src/next.rs", "pub fn next_fn() {}\n");
    env.ok(default, "fs_index_symbols", json!({})).await;
    let kept: i64 = env
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row("SELECT COUNT(*) FROM code_blob_calls WHERE org_id = ?1", [OTHER], |r| r.get(0))?)
        })
        .unwrap();
    assert_eq!(kept, 1);
}
