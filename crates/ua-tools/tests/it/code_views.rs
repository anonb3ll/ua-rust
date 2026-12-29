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
            oauth: None,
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

/// Store every file's real change time, as a refresh does once the file is no
/// longer fresh, so the check goes by times without the test waiting.
fn settle(t: &Env) {
    use std::os::unix::fs::MetadataExt;
    let files: Vec<String> = t
        .hub
        .db()
        .read(|c| {
            let mut stmt = c.prepare("SELECT path FROM code_view_files")?;
            Ok(stmt.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?)
        })
        .unwrap();
    t.hub
        .db()
        .write(|tx| {
            for f in &files {
                let m = std::fs::metadata(t.ws.join(f)).unwrap();
                tx.execute(
                    "UPDATE code_view_files SET ctime_ns = ?2 WHERE path = ?1",
                    rusqlite::params![f, m.ctime() * 1_000_000_000 + m.ctime_nsec()],
                )?;
            }
            Ok(())
        })
        .unwrap();
}

/// Every row of the code tables, as text.
fn index_rows(t: &Env) -> String {
    let tables = [
        "code_views",
        "code_view_files",
        "code_view_unparsed",
        "code_blobs",
        "code_blob_symbols",
        "code_blob_refs",
        "code_blob_calls",
        "code_blob_imports",
        "code_blob_contracts",
    ];
    t.hub
        .db()
        .read(|c| {
            let mut out = String::new();
            for table in tables {
                let mut stmt = c.prepare(&format!("SELECT * FROM {table} ORDER BY 1, 2, 3"))?;
                let n = stmt.column_count();
                let mut rows = stmt.query([])?;
                while let Some(r) = rows.next()? {
                    for i in 0..n {
                        out.push_str(&format!("{:?}|", r.get_ref(i)?));
                    }
                    out.push('\n');
                }
            }
            Ok(out)
        })
        .unwrap()
}

impl Env {
    /// The `freshness` of every tool that answers from the index. They agree
    /// when `path` is a view's root, except that the call graph reads a few
    /// edited files and is current then.
    async fn freshness(&self, path: &str) -> Value {
        let status = self.ok("fs_index_status", json!({ "path": path })).await["freshness"].clone();
        for (tool, args) in [
            ("fs_search_symbols", json!({ "query": "count", "path": path })),
            ("fs_reference_candidates", json!({ "symbol": "count", "path": path })),
            ("fs_repo_map", json!({ "path": path })),
        ] {
            assert_eq!(self.ok(tool, args).await["freshness"], status, "{tool} {path}");
        }
        let graph = self.ok("fs_call_graph", json!({ "symbol": "count", "path": path })).await;
        let graph = &graph["freshness"];
        let Some(read) = graph.get("read_now") else {
            assert_eq!(*graph, status, "fs_call_graph {path}");
            return status;
        };
        let behind: i64 = ["changed", "added", "removed"].iter().map(|k| status[*k].as_i64().unwrap()).sum();
        assert_eq!(
            (counts(graph), read),
            (("current", [0, 0, 0], vec![]), &json!(behind)),
            "{graph} {status}"
        );
        status
    }

    async fn pass(&self) -> ua_tools::families::code::PassSummary {
        let ct = tokio_util::sync::CancellationToken::new();
        ua_tools::families::code::refresh_pass(&self.hub, &ct).await.unwrap()
    }
}

/// State, `[changed, added, removed]` and paths.
fn counts(f: &Value) -> (&str, [i64; 3], Vec<&str>) {
    (
        f["state"].as_str().unwrap(),
        ["changed", "added", "removed"].map(|k| f[k].as_i64().unwrap()),
        f["paths"].as_array().unwrap().iter().map(|p| p.as_str().unwrap()).collect(),
    )
}

fn set_modified(p: &Path, to: std::time::SystemTime) {
    std::fs::File::options().write(true).open(p).unwrap().set_modified(to).unwrap();
}

type Step<'a> = (&'a str, &'a dyn Fn(), [i64; 3], &'a [&'a str], (&'a str, usize));

#[tokio::test]
async fn an_answer_says_when_the_files_moved_on() {
    let t = Env::with_worktree();
    let none = t.freshness(".").await;
    assert_eq!((&none["state"], &none["reason"]), (&json!("unknown"), &json!("nothing_indexed")), "{none}");
    t.index(".").await;
    settle(&t);
    assert_eq!(counts(&t.freshness(".").await), ("current", [0, 0, 0], vec![]));

    let stock = t.ws.join("app/stock.py");
    let text = std::fs::read_to_string(&stock).unwrap();
    let edit = || write(&t.ws, "app/stock.py", &format!("{text}\n\ndef more():\n    count()\n"));
    // Same size, and the modification time put back.
    let sly = || {
        let old = std::fs::metadata(&stock).unwrap().modified().unwrap();
        let now = std::fs::read_to_string(&stock).unwrap();
        write(&t.ws, "app/stock.py", &now.replace("more", "less"));
        set_modified(&stock, old);
    };
    let add = || write(&t.ws, "app/new.py", "def fresh():\n    pass\n");
    let rename = || std::fs::rename(t.ws.join("app/new.py"), t.ws.join("app/named.py")).unwrap();
    let delete = || std::fs::remove_file(t.ws.join("app/named.py")).unwrap();
    let reset = || git(&t.ws, &["checkout", "-q", "-f", "."]);
    let branch = || {
        git(&t.ws, &["checkout", "-q", "-b", "two"]);
        write(&t.ws, "app/two.py", "def second():\n    pass\n");
        git(&t.ws, &["rm", "-q", "app/other.py"]);
        git(&t.ws, &["add", "."]);
        git(&t.ws, &["commit", "-q", "-m", "two"]);
    };
    let back = || git(&t.ws, &["checkout", "-q", "-"]);
    let steps: [Step<'_>; 8] = [
        ("edit", &edit, [1, 0, 0], &["app/stock.py"], ("more", 1)),
        ("same size and time", &sly, [1, 0, 0], &["app/stock.py"], ("less", 1)),
        ("add", &add, [0, 1, 0], &["app/new.py"], ("fresh", 1)),
        ("rename", &rename, [0, 1, 1], &["app/named.py", "app/new.py"], ("named.fresh", 1)),
        ("delete", &delete, [0, 0, 1], &["app/named.py"], ("fresh", 0)),
        ("reset", &reset, [1, 0, 0], &["app/stock.py"], ("less", 0)),
        ("new branch", &branch, [0, 1, 1], &["app/two.py", "app/other.py"], ("second", 1)),
        ("branch switch", &back, [0, 1, 1], &["app/other.py", "app/two.py"], ("untouched", 1)),
    ];
    for (what, change, n, paths, (name, found)) in steps {
        change();
        assert_eq!(counts(&t.freshness(".").await), ("stale", n, paths.to_vec()), "{what}");
        t.index(".").await;
        settle(&t);
        assert_eq!(counts(&t.freshness(".").await), ("current", [0, 0, 0], vec![]), "{what}");
        assert_eq!(t.names(name, ".").await.len(), found, "{what}");
    }

    // A new time over the same contents is no change.
    set_modified(&stock, std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000));
    assert_eq!(t.freshness(".").await["state"], "current");
}

#[tokio::test]
async fn a_check_covers_what_the_question_covers() {
    let t = Env::with_worktree();
    write(&t.ws, "lib/far.py", "def far():\n    count()\n");
    t.index(".").await;
    settle(&t);
    // A worktree that was never indexed is compared itself, not the workspace.
    let new = t.ok("fs_call_graph", json!({ "symbol": "count", "path": FIX })).await;
    assert_eq!((counts(&new["freshness"]).0, counts(&new["freshness"]).1), ("stale", [0, 2, 0]), "{new}");
    t.index(FIX).await;

    write(&t.ws, "lib/far.py", "def far():\n    count()\n    count()\n");
    let search = |p: &'static str| t.ok("fs_search_symbols", json!({ "query": "count", "path": p }));
    assert_eq!(search("app").await["freshness"]["state"], "current");
    assert_eq!(search("lib").await["freshness"]["state"], "stale");
    assert_eq!(search(FIX).await["freshness"]["state"], "current");
    // A caller can be anywhere in the view.
    let graph = t.ok("fs_call_graph", json!({ "symbol": "count", "path": "app" })).await;
    assert_eq!(counts(&graph["freshness"]), ("current", [0, 0, 0], vec![]), "{graph}");
    assert_eq!(graph["freshness"]["read_now_paths"], json!(["lib/far.py"]), "{graph}");
    assert_eq!(graph["changed_files"], json!([]), "{graph}");
    // One file: from the index, or parsed now when that holds nothing.
    let list = |f: &'static str| t.ok("fs_list_symbols", json!({ "file_path": f }));
    assert_eq!(counts(&list("app/stock.py").await["freshness"]).0, "current");
    assert_eq!(counts(&list("lib/far.py").await["freshness"]), ("stale", [1, 0, 0], vec!["lib/far.py"]));
    write(&t.ws, "lib/late.py", "def late():\n    pass\n");
    let late = list("lib/late.py").await;
    assert_eq!(
        (&late["source"], &late["freshness"]["state"]),
        (&json!("parse"), &json!("current")),
        "{late}"
    );
    // Under a token budget the counts stay and the paths go.
    let tight = t.ok("fs_search_symbols", json!({ "query": "count", "max_tokens": 900 })).await;
    assert_eq!(
        (&tight["freshness"]["changed"], tight["freshness"].get("paths")),
        (&json!(1), None),
        "{tight}"
    );
}

#[tokio::test]
async fn a_read_leaves_the_index_as_it_was() {
    let t = Env::with_worktree();
    t.index(".").await;
    write(&t.ws, "app/stock.py", "def count():\n    return 1\n");
    write(&t.ws, "app/new.py", "def fresh():\n    pass\n");
    let (rows, events) = (index_rows(&t), t.events());
    assert!(rows.lines().count() > 8, "{rows}");
    assert_eq!(t.freshness(".").await["state"], "stale");
    t.ok("fs_list_symbols", json!({ "file_path": "app/new.py" })).await;
    assert_eq!((index_rows(&t), t.events()), (rows, events));
}

/// `(name, line)` of the rows of a call graph answer.
fn callers(v: &Value) -> Vec<(&str, i64)> {
    let rows = v["results"].as_array().unwrap();
    rows.iter().map(|r| (r["name"].as_str().unwrap(), r["line_no"].as_i64().unwrap())).collect()
}

#[tokio::test]
async fn a_few_edited_files_are_read_for_the_answer() {
    let t = Env::with_worktree();
    write(&t.ws, "app/gone.py", "from app.stock import count\n\n\ndef old():\n    count()\n");
    t.index(".").await;
    settle(&t);
    let ask = |args: Value| {
        let mut all = json!({ "symbol": "count" });
        all.as_object_mut().unwrap().extend(args.as_object().unwrap().clone());
        t.ok("fs_call_graph", all)
    };
    let first = ask(json!({})).await;
    assert_eq!(callers(&first), [("app.gone.old", 4), ("app.stock.report", 5)], "{first}");

    // A caller added to a file, one in a new file under another name, a file
    // gone, and lines that moved.
    let stock = "import os\n\n\ndef count():\n    pass\n\n\ndef report():\n    count()\n";
    write(&t.ws, "app/stock.py", stock);
    write(&t.ws, "app/other.py", "from app.stock import count\n\n\ndef untouched():\n    count()\n");
    write(&t.ws, "app/new.py", "from app.stock import count as tally\n\n\ndef fresh():\n    tally()\n");
    std::fs::remove_file(t.ws.join("app/gone.py")).unwrap();
    let (rows, events) = (index_rows(&t), t.events());
    let asks = [
        json!({}),
        json!({ "depth": 3 }),
        json!({ "symbol": "fresh", "direction": "callees" }),
        json!({ "symbol": "untouched", "direction": "callees", "to": "count" }),
        json!({ "symbol": "old" }),
    ];
    let mut before = Vec::new();
    for a in &asks {
        before.push(ask(a.clone()).await);
    }
    let v = &before[0];
    assert_eq!(
        callers(v),
        [("app.new.fresh", 4), ("app.other.untouched", 4), ("app.stock.report", 8)],
        "{v}"
    );
    assert!(v["results"].as_array().unwrap().iter().all(|r| r["evidence"] == "scoped"), "{v}");
    assert_eq!(counts(&v["freshness"]), ("current", [0, 0, 0], vec![]), "{v}");
    let read = json!(["app/gone.py", "app/new.py", "app/other.py", "app/stock.py"]);
    assert_eq!((&v["freshness"]["read_now"], &v["freshness"]["read_now_paths"]), (&json!(4), &read), "{v}");
    assert_eq!((&v["changed_files"], &v["degraded"]), (&json!([]), &json!(false)), "{v}");
    assert_eq!(before[4]["absence"], "name_not_indexed", "{}", before[4]);
    // The other tools still say what the index holds, and nothing was written.
    assert_eq!(counts(&t.freshness(".").await).1, [2, 1, 1]);
    assert_eq!((index_rows(&t), t.events()), (rows, events));

    // A page rests on the files it was read from.
    let mut budget = 700;
    let page = loop {
        match t.call("fs_call_graph", json!({ "symbol": "count", "max_tokens": budget })).await {
            Ok(v) if v["next_cursor"].is_string() => break v,
            Ok(_) => budget -= 20,
            Err(_) => budget += 5,
        }
    };
    let next = json!({ "symbol": "count", "max_tokens": budget, "cursor": page["next_cursor"] });
    t.ok("fs_call_graph", next.clone()).await;
    write(&t.ws, "app/new.py", "from app.stock import count as tally\n\n\n\ndef fresh():\n    tally()\n");
    let e = t.call("fs_call_graph", next).await.unwrap_err().to_string();
    assert!(e.contains("stale cursor"), "{e}");
    write(&t.ws, "app/new.py", "from app.stock import count as tally\n\n\ndef fresh():\n    tally()\n");

    // A refresh gives the same answers.
    t.index(".").await;
    for (a, was) in asks.iter().zip(before) {
        let mut pair = [was, ask(a.clone()).await];
        for v in &mut pair {
            v.as_object_mut().unwrap().retain(|k, _| k != "freshness" && k != "index");
        }
        assert_eq!(pair[0], pair[1], "{a}");
    }
}

#[tokio::test]
async fn too_many_edits_and_files_that_do_not_parse_stay_stale() {
    let t = Env::with_worktree();
    t.index(".").await;
    settle(&t);
    let ask = || t.ok("fs_call_graph", json!({ "symbol": "count" }));
    // The old rows of a file that does not parse now still answer.
    write(&t.ws, "app/stock.py", "def count(:\n");
    write(&t.ws, "app/other.py", "from app.stock import count\n\n\ndef untouched():\n    count()\n");
    let v = ask().await;
    assert_eq!(callers(&v), [("app.other.untouched", 4), ("app.stock.report", 5)], "{v}");
    assert_eq!(counts(&v["freshness"]), ("stale", [1, 0, 0], vec!["app/stock.py"]), "{v}");
    assert_eq!(
        (&v["freshness"]["read_now"], &v["changed_files"]),
        (&json!(1), &json!(["app/stock.py"])),
        "{v}"
    );
    git(&t.ws, &["checkout", "-q", "-f", "."]);

    for i in 0..50 {
        write(&t.ws, &format!("many/m{i}.py"), "from app.stock import count\n\n\ndef f():\n    count()\n");
    }
    let v = ask().await;
    assert_eq!(
        (&v["freshness"]["state"], &v["total"]),
        (&json!("current"), &json!(51)),
        "{}",
        v["freshness"]
    );
    write(&t.ws, "many/last.py", "def f():\n    pass\n");
    let v = ask().await;
    assert_eq!((&v["freshness"]["state"], &v["freshness"]["added"]), (&json!("stale"), &json!(51)), "{v}");
    assert_eq!((callers(&v), v["freshness"].get("read_now")), (vec![("app.stock.report", 5)], None), "{v}");
}

#[tokio::test]
async fn the_background_pass_refreshes_what_is_indexed_and_nothing_else() {
    let t = Env::with_worktree();
    // Nothing is indexed: nothing to do, and no view appears.
    assert_eq!((t.pass().await.views, t.count("code_views")), (0, 0));
    t.index(".").await;
    settle(&t);
    let before = index_rows(&t);
    let idle = t.pass().await;
    assert_eq!((idle.views, idle.refreshed, idle.parsed), (1, 0, 0));
    assert_eq!((index_rows(&t), t.events()), (before, 1));

    // Two checkouts, one edited.
    t.index(FIX).await;
    settle(&t);
    write(&t.ws, ".worktrees/fix/app/stock.py", "def count():\n    return 2\n");
    let one = t.pass().await;
    assert_eq!((one.views, one.refreshed, one.parsed), (2, 1, 1));
    assert_eq!(t.freshness(FIX).await["state"], "current");
    let (by, event): (String, String) = t
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT originator, payload FROM event_log WHERE channel = 'agent.code.indexed' \
                 ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .unwrap();
    let event: Value = serde_json::from_str(&event).unwrap();
    assert_eq!(
        (by.as_str(), &event["trigger"], &event["path"]),
        ("system", &json!("background"), &json!(FIX))
    );

    // A removed worktree goes with the next pass.
    git(&t.ws, &["worktree", "remove", "--force", FIX]);
    t.pass().await;
    assert_eq!(t.count("code_views"), 1);
}

/// A workspace that is no longer configured keeps its rows until an operator
/// names it, and never while a configured root cannot be resolved.
#[tokio::test]
async fn an_unconfigured_workspace_is_dropped_only_by_name() {
    let mut t = Env::with_worktree();
    t.index(".").await;
    t.index(FIX).await;
    let (old, rows) = (t.ws.to_string_lossy().into_owned(), index_rows(&t));
    let operator = Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: false,
        ..t.me.clone()
    };
    let forget = async |t: &Env, who: &Caller, params: Value| {
        let args = json!({ "action": "code_index_forget", "params": params });
        t.reg.call(&t.hub, who, "coordination_manage", args).await
    };
    let by_name = json!({ "workspace": old, "dry_run": false });

    // Configured: refused, whoever asks.
    assert!(forget(&t, &t.me, by_name.clone()).await.is_err());
    let e = forget(&t, &operator, by_name.clone()).await.unwrap_err();
    assert!(e.to_string().contains("is configured"), "{e}");

    // The same database under another configuration.
    let reconfigure = |t: &mut Env, workspace: &Path, agent_root: Option<&Path>| {
        let mut cfg = t.hub.cfg().clone();
        cfg.workspace = Some(workspace.to_path_buf());
        cfg.agent_workspaces = agent_root
            .map(|p| ("builder-2".to_string(), p.to_string_lossy().into_owned()))
            .into_iter()
            .collect();
        t.hub = Hub::new(cfg, t.hub.db().clone());
    };
    let other = tempfile::tempdir().unwrap();
    let missing = other.path().join("not-mounted");
    reconfigure(&mut t, other.path(), Some(&missing));

    t.pass().await;
    let listed = forget(&t, &operator, json!({})).await.unwrap();
    assert_eq!(listed["not_configured"], json!([{ "workspace": old, "views": 2 }]), "{listed}");
    assert_eq!(listed["unresolved_roots"], 1);
    // The missing root may be this workspace.
    let e = forget(&t, &operator, by_name.clone()).await.unwrap_err();
    assert!(e.to_string().contains("cannot be resolved"), "{e}");

    reconfigure(&mut t, other.path(), None);
    t.pass().await;
    let dry = forget(&t, &operator, json!({ "workspace": old })).await.unwrap();
    assert_eq!((&dry["views"], &dry["dropped"]), (&json!(2), &json!(false)), "{dry}");
    assert_eq!(index_rows(&t), rows, "nothing was dropped so far");
    assert!(forget(&t, &t.me, by_name.clone()).await.is_err(), "not an operator");

    let out = forget(&t, &operator, by_name.clone()).await.unwrap();
    assert_eq!(
        (&out["views"], &out["files"], &out["views_kept"]),
        (&json!(2), &json!(4), &json!(0)),
        "{out}"
    );
    for table in ["code_views", "code_view_files", "code_blobs", "code_blob_symbols", "code_blob_calls"] {
        assert_eq!(t.count(table), 0, "{table}");
    }
    assert_eq!(t.count("event_log WHERE channel = 'agent.code.view_dropped'"), 2);
    assert!(forget(&t, &operator, by_name).await.is_err(), "nothing is left to name");
}

#[tokio::test]
async fn a_background_pass_is_bounded_and_the_rest_stays_stale() {
    let t = Env::new();
    write(&t.ws, "a.py", "def count():\n    pass\n");
    t.index(".").await;
    for i in 0..510 {
        write(&t.ws, &format!("many/m{i:03}.py"), &format!("def f{i}():\n    pass\n"));
    }
    let first = t.pass().await;
    assert_eq!((first.parsed, first.refreshed), (500, 1));
    let f = t.freshness(".").await;
    assert_eq!((&f["state"], &f["added"]), (&json!("stale"), &json!(10)), "{f}");
    assert_eq!(t.pass().await.parsed, 10);
    assert_eq!(t.freshness(".").await["state"], "current");
}

#[tokio::test]
async fn a_refused_background_refresh_keeps_the_rows_and_says_so() {
    let t = Env::new();
    for i in 0..20 {
        write(&t.ws, &format!("app/m{i}.py"), "def count():\n    pass\n");
    }
    t.index(".").await;
    // The walk skips the new name, so every file looks deleted.
    std::fs::rename(t.ws.join("app"), t.ws.join("node_modules")).unwrap();
    for _ in 0..2 {
        let pass = t.pass().await;
        assert_eq!((pass.refused, pass.refreshed), (1, 0));
    }
    let refusals = "event_log WHERE channel = 'agent.code.refresh_refused'";
    assert_eq!((t.count("code_view_files"), t.count(refusals)), (20, 1));
    let f = t.freshness(".").await;
    assert_eq!((&f["state"], &f["removed"], &f["refresh"]), (&json!("stale"), &json!(20), &json!("refused")));
    // The files are back: the refusal is over.
    std::fs::rename(t.ws.join("node_modules"), t.ws.join("app")).unwrap();
    t.pass().await;
    let f = t.freshness(".").await;
    assert_eq!((&f["state"], f.get("refresh")), (&json!("current"), None), "{f}");
}

/// A file that cannot be parsed is named, and does not make the rest stale for
/// good: running the index again would not change anything.
#[tokio::test]
async fn a_file_that_does_not_parse_is_named_and_not_stale() {
    let t = Env::new();
    write(&t.ws, "a.py", "def count():\n    pass\n");
    write(&t.ws, "bad.py", "def (:\n");
    let unparsed = |f: &Value| (f["unparsed"].clone(), f["unparsed_paths"].clone());
    let none = (Value::Null, Value::Null);
    let bad = (json!(1), json!(["bad.py"]));

    let first = t.index(".").await;
    assert_eq!((&first["degraded"], &first["degraded_detail"]["files_affected"]), (&json!(true), &json!(1)));
    let f = t.freshness(".").await;
    assert_eq!((counts(&f), unparsed(&f)), (("current", [0, 0, 0], vec![]), bad.clone()), "{f}");
    // Only the path asked about counts.
    assert_eq!(unparsed(&t.ok("fs_index_status", json!({ "path": "a.py" })).await["freshness"]), none);
    let tight = t.ok("fs_search_symbols", json!({ "query": "count", "max_tokens": 400 })).await;
    assert_eq!(unparsed(&tight["freshness"]), (json!(1), Value::Null), "{tight}");

    // It still counts as failed, and a pass neither parses nor writes it again.
    let (again, events) = (t.index(".").await, t.events());
    assert_eq!((&again["degraded"], &again["files_unchanged"]), (&json!(true), &json!(1)), "{again}");
    let rows = index_rows(&t);
    assert_eq!((t.pass().await.parsed, t.events()), (0, events));
    assert_eq!(index_rows(&t), rows);

    // Other contents are news, whether they parse or not.
    write(&t.ws, "bad.py", "def ((:\n");
    let f = t.freshness(".").await;
    assert_eq!((counts(&f), unparsed(&f)), (("stale", [0, 1, 0], vec!["bad.py"]), none.clone()), "{f}");
    assert_eq!(t.pass().await.parsed, 1);
    let f = t.freshness(".").await;
    assert_eq!((counts(&f).0, unparsed(&f)), ("current", bad.clone()), "{f}");
    write(&t.ws, "bad.py", "def good():\n    count()\n");
    t.index(".").await;
    let f = t.freshness(".").await;
    assert_eq!((counts(&f).0, unparsed(&f)), ("current", none.clone()), "{f}");
    assert_eq!((t.names("good", ".").await.len(), t.count("code_view_unparsed")), (1, 0));

    // With older rows in the index the answer is behind, and says why.
    write(&t.ws, "bad.py", "def good(:\n");
    t.index(".").await;
    let f = t.freshness(".").await;
    assert_eq!((counts(&f), unparsed(&f)), (("stale", [1, 0, 0], vec!["bad.py"]), bad), "{f}");
    assert_eq!(t.names("good", ".").await.len(), 1);
    // The contents that were indexed are back.
    write(&t.ws, "bad.py", "def good():\n    count()\n");
    let f = t.freshness(".").await;
    assert_eq!((counts(&f).0, unparsed(&f)), ("current", none.clone()), "{f}");
    t.pass().await;
    assert_eq!(t.count("code_view_unparsed"), 0);

    // A deleted file leaves no record, and neither does a removed view.
    write(&t.ws, "new.py", "def (:\n");
    t.index(".").await;
    std::fs::remove_file(t.ws.join("new.py")).unwrap();
    assert_eq!(counts(&t.freshness(".").await).0, "current");
    t.index(".").await;
    assert_eq!(t.count("code_view_unparsed"), 0);
}

/// A file with one small syntax error is read around it, and no answer that
/// reads its rows looks complete: not in the checkout that parsed it, nor in a
/// worktree that shares the stored rows.
#[tokio::test]
async fn a_file_that_parses_in_part_is_indexed_and_never_looks_complete() {
    let t = Env::with_worktree();
    // Valid TypeScript that the grammar rejects: `unique` is a keyword too.
    let odd = "export function odd(unique: string[]) {\n  for (let i = 0; i < unique.length; i += 1) {\n    f1();\n  }\n}\n";
    let rest: String =
        (0..40).map(|i| format!("export function f{i}(): number {{\n  return g{i}();\n}}\n")).collect();
    let src = format!("{odd}{rest}");
    write(&t.ws, "web/kg.ts", &src);
    write(&t.ws, "web/use.ts", "import { f7 } from \"./kg\";\nexport function use() {\n  f7();\n}\n");
    write(&t.ws, &format!("{FIX}/web/kg.ts"), &src);
    let named = |f: &Value| {
        assert_eq!((&f["state"], &f["partial"]), (&json!("current"), &json!(1)), "{f}");
        assert_eq!(f.get("unparsed"), None, "{f}");
    };

    // Before it is indexed, the file parsed on the spot says so too.
    let now = t.ok("fs_list_symbols", json!({ "file_path": "web/kg.ts" })).await;
    assert_eq!((&now["source"], &now["degraded"]), (&json!("parse"), &json!(true)), "{now}");
    assert_eq!(now["symbols"].as_array().unwrap().len(), 41, "{now}");

    for _ in 0..2 {
        // The second call parses nothing and still reports it.
        let v = t.index(".").await;
        assert_eq!((&v["degraded"], &v["partial_files"]), (&json!(true), &json!(["web/kg.ts"])), "{v}");
        assert!(v["warning"].as_str().unwrap().contains("syntax error"), "{v}");
    }
    let shared = t.index(FIX).await;
    assert_eq!((&shared["files_partial"], &shared["files_shared"]), (&json!(1), &json!(3)), "{shared}");

    // Building the rows again gives the same rows and flag.
    let rows = |t: &Env| {
        let sql = "SELECT group_concat(line, char(10)) FROM (SELECT b.repo_path || b.partial || s.qualified_name \
                   || s.line_no AS line FROM code_blobs b JOIN code_blob_symbols s ON s.blob_id = b.id ORDER BY line)";
        t.hub.db().read(|c| Ok(c.query_row(sql, [], |r| r.get::<_, String>(0))?)).unwrap()
    };
    let first = rows(&t);
    t.ok("fs_index_symbols", json!({ "path": ".", "force": true })).await;
    assert_eq!(rows(&t), first);

    let diff = "--- a/web/use.ts\n+++ b/web/use.ts\n@@ -3 +3 @@\n-  f8();\n+  f7();\n";
    for (tool, args) in [
        ("fs_index_status", json!({})),
        ("fs_index_status", json!({ "path": FIX })),
        ("fs_list_symbols", json!({ "file_path": "web/kg.ts" })),
        ("fs_search_symbols", json!({ "query": "f7" })),
        ("fs_search_symbols", json!({ "query": "f7", "max_tokens": 400 })),
        ("fs_reference_candidates", json!({ "symbol": "f7" })),
        ("fs_repo_map", json!({})),
        ("fs_call_graph", json!({ "symbol": "f7" })),
        ("fs_call_graph", json!({ "symbol": "f7", "path": "web/use.ts" })),
        ("fs_change_impact", json!({ "diff": diff })),
        ("fs_contracts", json!({})),
    ] {
        let v = t.ok(tool, args).await;
        named(&v["freshness"]);
    }
    let callers = t.ok("fs_call_graph", json!({ "symbol": "f7" })).await.to_string();
    assert!(callers.contains("web/use.ts"), "{callers}");
    // Only the path asked about counts.
    let other = t.ok("fs_index_status", json!({ "path": "app" })).await;
    assert_eq!(other["freshness"].get("partial"), None, "{other}");

    // Rows from before the column existed say nothing about errors, but an older
    // extractor wrote them: they are never current, and a refresh reads them again.
    let before = "UPDATE code_blobs SET partial = 0, extractor_version = extractor_version - 1";
    t.hub.db().write(|tx| Ok(tx.execute(before, [])?)).unwrap();
    for path in [".", FIX] {
        let f = t.freshness(path).await;
        assert_eq!((&f["state"], &f["reason"]), (&json!("stale"), &json!("older_extractor")), "{f}");
    }
    t.pass().await;
    for path in [".", FIX] {
        named(&t.freshness(path).await);
    }

    // An edit that still has the error is behind until the next refresh.
    write(&t.ws, "web/kg.ts", &format!("{src}export function late() {{}}\n"));
    let v = t.ok("fs_call_graph", json!({ "symbol": "f7" })).await;
    assert_eq!(v["freshness"]["state"], "stale", "{v}");
    t.pass().await;
    named(&t.freshness(".").await);
    assert_eq!(t.names("late", ".").await.len(), 1);

    // Without the error nothing is left out.
    write(&t.ws, "web/kg.ts", &src.replace("unique", "ids"));
    t.pass().await;
    let f = t.freshness(".").await;
    assert_eq!((&f["state"], f.get("partial")), (&json!("current"), None), "{f}");
}

/// A record made by an older extractor proves nothing about this one.
#[tokio::test]
async fn an_older_extractors_failure_is_tried_again() {
    let t = Env::with_worktree();
    write(&t.ws, ".worktrees/fix/bad.py", "def (:\n");
    t.index(".").await;
    t.index(FIX).await;
    assert_eq!(counts(&t.freshness(FIX).await).0, "current");
    let older = "UPDATE code_view_unparsed SET extractor_version = extractor_version - 1";
    t.hub.db().write(|tx| Ok(tx.execute(older, [])?)).unwrap();
    assert_eq!(counts(&t.freshness(FIX).await).1, [0, 1, 0]);
    assert_eq!(t.pass().await.parsed, 1);
    assert_eq!(counts(&t.freshness(FIX).await).0, "current");

    git(&t.ws, &["worktree", "remove", "--force", FIX]);
    t.pass().await;
    assert_eq!((t.count("code_views"), t.count("code_view_unparsed")), (1, 0));
}

/// A worktree seen as gone may be back, and indexed, before the refresh that
/// would drop its view commits.
#[tokio::test]
async fn a_view_refreshed_since_it_looked_gone_is_kept() {
    use ua_store::code_views::{Refresh, refresh, views};
    let t = Env::with_worktree();
    t.index(".").await;
    t.index(FIX).await;
    let workspace = t.ws.to_string_lossy().into_owned();
    let load = || t.hub.db().read(|c| views(c, ua_core::DEFAULT_ORG, &workspace)).unwrap();
    let drop_seen = |seen: &[ua_store::code_views::View]| {
        let (fix, main) = (&seen[..1], &load()[1]);
        t.hub
            .db()
            .write(|tx| {
                refresh(
                    tx,
                    &Refresh {
                        org_id: ua_core::DEFAULT_ORG,
                        workspace: &workspace,
                        root: "",
                        expected: Some((main.id, main.revision)),
                        prefix: "",
                        shown_path: ".",
                        extractor_version: 1,
                        files: &[],
                        parsed: &[],
                        removed: &[],
                        unparsed: &[],
                        no_longer_unparsed: &[],
                        gone_views: fix,
                        refresh_result: "complete",
                        force: false,
                        actor: "builder-1",
                        recorded_at: "2026-01-01T00:00:00Z",
                        thresholds: ua_core::SyncGuardConfig::default(),
                    },
                )
            })
            .unwrap()
            .views_dropped
    };
    let seen = load();
    assert_eq!(seen[0].root, FIX);
    write(&t.ws, ".worktrees/fix/app/stock.py", "def back():\n    pass\n");
    t.index(FIX).await;
    assert_eq!((drop_seen(&seen), t.count("code_views")), (0, 2));
    assert_eq!(t.names("back", FIX).await, ["app.stock.back"]);
    assert_eq!((drop_seen(&load()), t.count("code_views")), (1, 1));
}
