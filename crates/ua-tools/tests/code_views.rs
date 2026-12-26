//! Views and shared contents of the code index (`docs/code-intelligence.md`,
//! "Freshness and worktrees"): what a worktree stores, which checkout answers,
//! and what a refresh changes. Real `git` makes the worktrees.
#![cfg(feature = "code-intel")]

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, Profile, UaError, identity::Transport};
use ua_tools::{Hub, Registry, builtin_registry};

fn write(root: &Path, rel: &str, content: &str) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, content).unwrap();
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["-c", "user.name=builder-1", "-c", "user.email=builder-1@example.com"])
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

struct Env {
    _home: tempfile::TempDir,
    _ws: tempfile::TempDir,
    ws: PathBuf,
    hub: Hub,
    reg: Registry,
    me: Caller,
}

impl Env {
    fn new() -> Env {
        let home = tempfile::tempdir().unwrap();
        let ws_dir = tempfile::tempdir().unwrap();
        let ws = ws_dir.path().canonicalize().unwrap();
        let mut cfg = Config::for_home(home.path());
        cfg.workspace = Some(ws.clone());
        let me = Caller {
            label: "builder-1".into(),
            kind: ActorKind::Agent,
            profile: Profile::Developer,
            enforce_profile: true,
            session_key: Some("s1".into()),
            transport: Transport::Mcp,
            org_id: ua_core::DEFAULT_ORG.into(),
            principal_kind: None,
            principal_id: None,
        };
        Env { _home: home, _ws: ws_dir, ws, hub: Hub::in_memory(cfg).unwrap(), reg: builtin_registry(), me }
    }

    /// The workspace is a repository; `.worktrees/fix` is its worktree.
    fn with_worktree() -> Env {
        let env = Env::new();
        write(&env.ws, ".gitignore", ".worktrees/\n");
        write(&env.ws, "app/stock.py", "def count():\n    pass\n\n\ndef report():\n    count()\n");
        write(&env.ws, "app/other.py", "def untouched():\n    pass\n");
        git(&env.ws, &["init", "-q"]);
        git(&env.ws, &["add", "."]);
        git(&env.ws, &["commit", "-q", "-m", "one"]);
        git(&env.ws, &["worktree", "add", "-q", ".worktrees/fix"]);
        env
    }

    async fn call(&self, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, &self.me, tool, args).await
    }

    async fn ok(&self, tool: &str, args: Value) -> Value {
        self.call(tool, args.clone()).await.unwrap_or_else(|e| panic!("{tool} {args}: {e}"))
    }

    async fn index(&self, path: &str) -> Value {
        self.ok("fs_index_symbols", json!({ "path": path })).await
    }

    fn count(&self, table: &str) -> i64 {
        let sql = format!("SELECT COUNT(*) FROM {table}");
        self.hub.db().read(|c| Ok(c.query_row(&sql, [], |r| r.get(0))?)).unwrap()
    }

    fn events(&self) -> i64 {
        self.count("event_log WHERE channel = 'agent.code.indexed'")
    }

    /// Qualified names `query` finds under `path`.
    async fn names(&self, query: &str, path: &str) -> Vec<String> {
        let v = self.ok("fs_search_symbols", json!({ "query": query, "path": path })).await;
        v["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["qualified_name"].as_str().unwrap().to_string())
            .collect()
    }
}

const FIX: &str = ".worktrees/fix";

#[tokio::test]
async fn a_worktree_shares_what_it_has_in_common_and_answers_for_itself() {
    let env = Env::with_worktree();
    let main = env.index(".").await;
    assert_eq!((&main["files_indexed"], &main["view"]["root"]), (&json!(2), &json!(".")), "{main}");
    let rows = (env.count("code_blobs"), env.count("code_blob_symbols"), env.count("code_blob_calls"));

    // Before it is indexed, a worktree has no answers, and says why.
    let early = env.ok("fs_call_graph", json!({ "symbol": "count", "path": FIX })).await;
    assert_eq!((&early["absence"], &early["degraded"]), (&json!("nothing_indexed"), &json!(true)), "{early}");

    // The same contents add map rows only.
    let fix = env.index(FIX).await;
    assert_eq!((&fix["files_indexed"], &fix["files_shared"]), (&json!(2), &json!(2)), "{fix}");
    assert_eq!(fix["view"]["root"], FIX, "{fix}");
    assert_eq!(fix["symbols_indexed"], main["symbols_indexed"], "{fix}");
    assert_eq!(fix["functions"], main["functions"], "{fix}");
    assert_eq!(rows, (env.count("code_blobs"), env.count("code_blob_symbols"), env.count("code_blob_calls")));
    assert_eq!(env.count("code_view_files"), 4);

    // An edit in the worktree is stored once and seen only there.
    write(&env.ws, ".worktrees/fix/app/stock.py", "def count():\n    pass\n\n\ndef audit():\n    count()\n");
    let edited = env.index(FIX).await;
    assert_eq!((&edited["files_indexed"], &edited["files_shared"]), (&json!(1), &json!(0)), "{edited}");
    assert_eq!(env.count("code_blobs"), 3);
    // Names are the repository's, not the worktree directory's.
    assert_eq!(env.names("audit", FIX).await, ["app.stock.audit"]);
    assert_eq!(env.names("audit", ".").await, [""; 0]);
    assert_eq!(env.names("report", FIX).await, [""; 0]);
    let calls = |path: &'static str| env.ok("fs_call_graph", json!({ "symbol": "count", "path": path }));
    let (here, there) = (calls(".").await, calls(FIX).await);
    assert_eq!(
        (&here["total"], &here["results"][0]["name"]),
        (&json!(1), &json!("app.stock.report")),
        "{here}"
    );
    assert_eq!(
        (&there["total"], &there["results"][0]["name"]),
        (&json!(1), &json!("app.stock.audit")),
        "{there}"
    );
    assert_eq!(there["results"][0]["file_path"], ".worktrees/fix/app/stock.py", "{there}");
    assert_eq!(there["index"]["view"]["root"], FIX, "{there}");
    assert_eq!(there["changed_files"], json!([]), "{there}");
    let map = env.ok("fs_repo_map", json!({ "path": FIX })).await;
    assert!(map["repo_map"].as_str().unwrap().contains(".worktrees/fix/app/stock.py"), "{map}");
    let listed = env.ok("fs_list_symbols", json!({ "file_path": ".worktrees/fix/app/stock.py" })).await;
    assert_eq!((&listed["source"], listed["symbols"].as_array().unwrap().len()), (&json!("index"), 2));

    // Moving the main checkout changes nothing the worktree answers.
    write(&env.ws, "app/stock.py", "def moved():\n    pass\n");
    std::fs::remove_file(env.ws.join("app/other.py")).unwrap();
    env.index(".").await;
    assert_eq!(calls(FIX).await, there);
    assert_eq!(env.names("untouched", FIX).await, ["app.other.untouched"]);
    assert_eq!(env.names("untouched", ".").await, [""; 0]);

    // A subtree of the worktree refreshes its view, not the workspace's.
    write(&env.ws, ".worktrees/fix/app/late.py", "def late():\n    pass\n");
    assert_eq!(env.index(".worktrees/fix/app").await["view"]["root"], FIX);
    assert_eq!(env.count("code_views"), 2);
    assert_eq!(env.names("late", FIX).await, ["app.late.late"]);
}

#[tokio::test]
async fn a_removed_worktree_takes_only_its_own_rows() {
    let env = Env::with_worktree();
    env.index(".").await;
    write(&env.ws, ".worktrees/fix/app/only.py", "def only_here():\n    pass\n");
    env.index(FIX).await;
    assert_eq!((env.count("code_views"), env.count("code_blobs")), (2, 3));

    git(&env.ws, &["worktree", "remove", "--force", FIX]);
    let next = env.index(".").await;
    assert_eq!((&next["views_dropped"], &next["files_removed"]), (&json!(1), &json!(0)), "{next}");
    assert_eq!((env.count("code_views"), env.count("code_view_files"), env.count("code_blobs")), (1, 2, 2));
    assert_eq!(env.count("code_blob_symbols WHERE symbol_name = 'only_here'"), 0);
    assert_eq!(env.names("count", ".").await, ["app.stock.count"]);
}

#[tokio::test]
async fn the_revision_moves_only_when_answers_can_change() {
    let env = Env::with_worktree();
    let revision = |v: &Value| v["view"]["revision"].as_i64().unwrap();
    let first = env.index(".").await;
    assert_eq!((revision(&first), env.events()), (1, 1));
    // Unchanged, and unchanged under a new modification time: the stat is
    // stored, nothing else is.
    let again = env.index(".").await;
    let f = std::fs::File::options().write(true).open(env.ws.join("app/stock.py")).unwrap();
    f.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000)).unwrap();
    drop(f);
    let touched = env.index(".").await;
    assert_eq!((revision(&again), revision(&touched), env.events()), (1, 1, 1), "{touched}");
    assert_eq!((&touched["files_indexed"], &touched["files_unchanged"]), (&json!(0), &json!(2)), "{touched}");
    assert_eq!(env.count("code_view_files WHERE mtime_ns = 1000000000000000000"), 1);

    // Pages: a refresh of the view that answers is noticed, one of another
    // view is not, and a deeper view that starts to answer is.
    for i in 0..20 {
        write(&env.ws, &format!("many/m{i}.py"), "def spread_out_name():\n    pass\n");
    }
    git(&env.ws, &["worktree", "add", "-q", "--detach", ".worktrees/two"]);
    assert_eq!(revision(&env.index(".").await), 2);
    let page = |cursor: Value| {
        env.call("fs_search_symbols", json!({ "query": "spread_out", "max_tokens": 400, "cursor": cursor }))
    };
    let cursor = page(Value::Null).await.unwrap()["next_cursor"].clone();
    assert!(cursor.is_string(), "{cursor}");
    env.index(FIX).await;
    page(cursor.clone()).await.unwrap();
    write(&env.ws, "many/m0.py", "def gone_now():\n    pass\n");
    env.index("many").await;
    let stale = page(cursor).await.unwrap_err().to_string();
    assert!(stale.contains("stale cursor"), "{stale}");
}

#[tokio::test]
async fn repositories_in_one_workspace_keep_their_own_names_and_contents() {
    let env = Env::new();
    for repo in ["one", "two"] {
        write(
            &env.ws,
            &format!("{repo}/app/stock.py"),
            "def count():\n    pass\n\n\ndef ask():\n    count()\n",
        );
        git(&env.ws.join(repo), &["init", "-q"]);
    }
    env.index(".").await;
    // Equal files of two repositories are two contents: a blob names one.
    assert_eq!((env.count("code_views"), env.count("code_blobs")), (1, 2));
    assert_eq!(env.names("count", ".").await, ["app.stock.count", "app.stock.count"]);
    assert_eq!(env.names("count", "two").await, ["app.stock.count"]);
    let parsed = env.ok("fs_list_symbols", json!({ "file_path": "one/app/stock.py" })).await;
    assert_eq!(parsed["symbols"][0]["qualified_name"], "app.stock.count", "{parsed}");
}

/// A worktree the workspace walk reaches is in the workspace's view, so two
/// paths of one view hold one blob. Each keeps its own rows in an answer.
#[tokio::test]
async fn one_view_may_hold_the_same_contents_twice() {
    let env = Env::with_worktree();
    git(&env.ws, &["worktree", "add", "-q", "--detach", "copy"]);
    let idx = env.index(".").await;
    assert_eq!((&idx["files_indexed"], env.count("code_blobs")), (&json!(4), 2), "{idx}");
    assert_eq!(env.count("code_views"), 1);
    for path in ["app", "copy/app"] {
        let r = env.ok("fs_call_graph", json!({ "symbol": "count", "path": path, "depth": 2 })).await;
        assert_eq!((&r["total"], &r["results"][0]["evidence"]), (&json!(1), &json!("scoped")), "{r}");
        assert_eq!(r["results"][0]["file_path"], format!("{path}/stock.py"), "{r}");
    }
    std::fs::remove_dir_all(env.ws.join("copy")).unwrap();
    let rest = env.ok("fs_index_symbols", json!({ "path": ".", "force": true })).await;
    assert_eq!((&rest["files_removed"], env.count("code_blobs")), (&json!(2), 2), "{rest}");
    assert_eq!(env.names("count", ".").await, ["app.stock.count"]);
}

/// The guard counts what leaves the view, though the contents stay stored for
/// another one, and a refusal leaves everything as it was.
#[tokio::test]
async fn the_sync_guard_counts_what_leaves_the_view() {
    let env = Env::with_worktree();
    let many: String = (0..30).map(|i| format!("def many_{i}():\n    pass\n")).collect();
    for root in [".", FIX] {
        write(&env.ws.join(root), "app/many.py", &many);
        env.index(root).await;
    }
    std::fs::remove_file(env.ws.join(".worktrees/fix/app/many.py")).unwrap();
    let before = (env.count("code_view_files"), env.count("code_blobs"), env.events());
    let err = env.call("fs_index_symbols", json!({ "path": FIX })).await.unwrap_err();
    assert_eq!(err.reason_code(), Some("sync_failsafe_refused"), "{err}");
    assert_eq!((env.count("code_view_files"), env.count("code_blobs"), env.events()), before);
    let forced = env.ok("fs_index_symbols", json!({ "path": FIX, "force": true })).await;
    assert_eq!(forced["failsafe_overridden"], true, "{forced}");
    assert_eq!(env.count("code_blob_symbols WHERE symbol_name = 'many_0'"), 1, "the main checkout keeps it");
}

/// Five worktrees that each differ in some files cost those files, not the
/// repository again.
#[tokio::test]
async fn worktrees_grow_the_index_by_their_differences() {
    let env = Env::new();
    write(&env.ws, ".gitignore", ".worktrees/\n");
    let body = |tag: &str, i: usize| -> String {
        (0..12)
            .map(|n| {
                format!("def {tag}_{i}_{n}(value):\n    return helper_{n}(value, other_{i}(value))\n\n\n")
            })
            .collect()
    };
    for i in 0..200 {
        write(&env.ws, &format!("app/m{i}.py"), &body("base", i));
    }
    git(&env.ws, &["init", "-q"]);
    git(&env.ws, &["add", "."]);
    git(&env.ws, &["commit", "-q", "-m", "one"]);
    let bytes = || -> i64 {
        let sql = "SELECT (SELECT page_count FROM pragma_page_count()) - \
                   (SELECT freelist_count FROM pragma_freelist_count())";
        env.hub.db().read(|c| Ok(c.query_row(sql, [], |r| r.get::<_, i64>(0))?)).unwrap() * 4096
    };
    let empty = bytes();
    env.index(".").await;
    let per_file = (bytes() - empty) / 200;
    let before = bytes();
    for w in 0..5 {
        let root = format!(".worktrees/w{w}");
        git(&env.ws, &["worktree", "add", "-q", "--detach", &root]);
        for i in 0..10 {
            write(&env.ws.join(&root), &format!("app/m{i}.py"), &body(&format!("w{w}"), i));
        }
        let idx = env.index(&root).await;
        assert_eq!((&idx["files_indexed"], &idx["files_shared"]), (&json!(200), &json!(190)), "{idx}");
    }
    let grown = bytes() - before;
    assert!(grown < 50 * per_file + 1024 * 1024, "grew {grown} bytes; {per_file} bytes a file");
    // The bound means something: whole copies would cost far more.
    assert!(grown < 5 * 200 * per_file / 4, "grew {grown} bytes; {per_file} bytes a file");
}
