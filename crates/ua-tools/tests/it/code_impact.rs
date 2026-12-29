//! `fs_change_impact` (`docs/code-intelligence.md`, "Change impact") on real
//! `git diff` output over a copy of the bench fixture, one shop written in
//! Rust, Python, TypeScript with JavaScript, and Go.
#![cfg(feature = "code-intel")]

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, Profile, UaError, identity::Transport};
use ua_tools::{Hub, Registry, builtin_registry};

const TOOL: &str = "fs_change_impact";

struct Env {
    _home: tempfile::TempDir,
    _ws: tempfile::TempDir,
    ws: PathBuf,
    hub: Hub,
    reg: Registry,
}

fn write(root: &Path, rel: &str, content: &str) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, content).unwrap();
}

fn copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let to = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() { copy(&e.path(), &to) } else { drop(std::fs::copy(e.path(), to)) }
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["-c", "user.name=builder-1", "-c", "user.email=builder-1@example.com"])
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

impl Env {
    /// The fixture, committed and indexed.
    async fn shop() -> Env {
        let (home, ws_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let ws = ws_dir.path().canonicalize().unwrap();
        copy(&Path::new(env!("CARGO_MANIFEST_DIR")).join("bench/code/fixture"), &ws);
        write(&ws, ".gitignore", ".worktrees/\n");
        git(&ws, &["init", "-q"]);
        git(&ws, &["add", "."]);
        git(&ws, &["commit", "-q", "-m", "one"]);
        let mut cfg = Config::for_home(home.path());
        cfg.workspace = Some(ws.clone());
        let hub = Hub::in_memory(cfg).unwrap();
        let env = Env { _home: home, _ws: ws_dir, ws, hub, reg: builtin_registry() };
        env.index(".").await;
        env
    }

    async fn call(&self, tool: &str, args: Value) -> Result<Value, UaError> {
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
        self.reg.call(&self.hub, &me, tool, args).await
    }

    async fn ok(&self, args: Value) -> Value {
        self.call(TOOL, args.clone()).await.unwrap_or_else(|e| panic!("{args}: {e}"))
    }

    async fn index(&self, path: &str) {
        self.call("fs_index_symbols", json!({ "path": path })).await.unwrap();
    }

    fn edit(&self, rel: &str, from: &str, to: &str) {
        let text = std::fs::read_to_string(self.ws.join(rel)).unwrap();
        assert!(text.contains(from), "{rel} has no {from:?}");
        write(&self.ws, rel, &text.replacen(from, to, 1));
    }

    /// What `git diff` says about the working tree, renames included.
    fn diff(&self) -> String {
        git(&self.ws, &["add", "-A"]);
        git(&self.ws, &["diff", "--cached", "-M"])
    }

    fn undo(&self) {
        git(&self.ws, &["reset", "-q", "--hard"]);
    }
}

/// `(name, change)` of the changed declarations.
fn changed(v: &Value) -> Vec<(&str, &str)> {
    let rows = v["changed"].as_array().unwrap();
    rows.iter().map(|c| (c["name"].as_str().unwrap(), c["change"].as_str().unwrap())).collect()
}

/// `(last part of the name, distance, evidence)` of the callers.
fn rows(v: &Value) -> Vec<(&str, u64, &str)> {
    let short =
        |r: &'_ Value| -> Option<usize> { r["name"].as_str().map(|n| n.rfind('.').map_or(0, |i| i + 1)) };
    let mut out: Vec<_> = v["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            let name = r["name"].as_str().map_or("-", |n| &n[short(r).unwrap()..]);
            (name, r["depth"].as_u64().unwrap(), r["evidence"].as_str().unwrap())
        })
        .collect();
    out.sort();
    out
}

/// An answer without what tells an index apart from files read now.
fn rows_only(v: &Value) -> Value {
    let mut v = v.clone();
    for key in ["freshness", "index"] {
        v.as_object_mut().unwrap().remove(key);
    }
    v
}

fn reasons(v: &Value) -> Vec<&str> {
    v["degraded_reasons"].as_array().unwrap().iter().map(|r| r.as_str().unwrap()).collect()
}

#[tokio::test]
async fn a_modified_body_reaches_its_callers_in_every_language() {
    let env = Env::shop().await;
    for (file, from, to, name, want) in [
        (
            "rust/shop-core/src/till.rs",
            "self.coins",
            "self.coins + 1",
            "till.Till.count",
            vec![("close_day", 1), ("is_full", 1), ("report", 1), ("a_day_ends", 2), ("main", 2)],
        ),
        (
            "python/shop/stock.py",
            "    return 3",
            "    return 4",
            "python.shop.stock.limit",
            vec![("is_low", 1), ("report", 1), ("restock", 2), ("test_new_stock_is_low", 2)],
        ),
        (
            "web/src/cart.ts",
            "(a, b) => a + b, 0",
            "(a, b) => a + b, 1",
            "web.src.cart.Cart.sum",
            vec![("total", 1), ("pay", 2)],
        ),
        ("web/src/legacy.js", "cart.lines.length", "1", "web.src.legacy.checkout", vec![]),
        (
            "go/store/store.go",
            "return 3",
            "return 4",
            "store.Limit",
            vec![("Low", 1), ("TestRefill", 1), ("main", 1), ("Refill", 2)],
        ),
    ] {
        env.edit(file, from, to);
        let diff = env.diff();
        // The files already hold the change, and the index does not know.
        let applied = env.ok(json!({ "diff": diff })).await;
        env.undo();
        let ahead = env.ok(json!({ "diff": diff })).await;
        for (v, state) in [(&applied, true), (&ahead, false)] {
            assert_eq!(changed(v), [(name, "modified")], "{v}");
            assert_eq!(
                (&v["files"][0]["mapping"], &v["files"][0]["applied"]),
                (&json!("symbols"), &json!(state))
            );
            let found = rows(v);
            for (caller, depth) in &want {
                assert!(found.iter().any(|(n, d, _)| n == caller && d == depth), "{file} {caller}: {v}");
            }
            assert_eq!(v["absence"] == "no_calls_found", want.is_empty(), "{v}");
            assert!(v["note"].as_str().unwrap().contains("do not mean the change is safe"), "{v}");
        }
        assert_eq!(rows(&applied), rows(&ahead), "{file}");
        // `cart.total()` on receivers of unknown type: past the first step
        // they are counted, not listed.
        if file.ends_with("cart.ts") {
            assert!(ahead["omitted"]["name_only_past_first_step"].as_u64().unwrap() > 0, "{ahead}");
        }
        let fresh = &applied["freshness"];
        assert_eq!(
            (&fresh["state"], &fresh["read_now_paths"]),
            (&json!("current"), &json!([file])),
            "{applied}"
        );
        assert_eq!(reasons(&applied), [""; 0], "{applied}");
        assert_eq!(
            (&ahead["freshness"]["state"], &ahead["degraded"]),
            (&json!("current"), &json!(false)),
            "{ahead}"
        );
    }
}

#[tokio::test]
async fn a_removed_or_renamed_declaration_still_shows_who_called_it() {
    let env = Env::shop().await;
    for (file, from, to, gone, callers) in [
        ("rust/shop-core/src/till.rs", "fn count", "fn coins", "till.Till.count", ["close_day", "is_full"]),
        ("python/shop/stock.py", "def limit", "def most", "python.shop.stock.limit", ["is_low", "report"]),
        ("web/src/money.ts", "function round", "function near", "web.src.money.round", ["checkout", "total"]),
        ("go/store/store.go", "func Limit", "func Most", "store.Limit", ["Low", "main"]),
    ] {
        env.edit(file, from, to);
        let diff = env.diff();
        let before = env.ok(json!({ "diff": diff, "depth": 1 })).await;
        env.index(".").await;
        let after = env.ok(json!({ "diff": diff, "depth": 1 })).await;
        // Edited files are read for the answer, so a refresh changes nothing.
        assert_eq!(rows_only(&before), rows_only(&after), "{file}");
        for v in [&before, &after] {
            let list = v["changed"].as_array().unwrap();
            assert_eq!(list.len(), 2, "{v}");
            let old = list.iter().find(|c| c["change"] == "removed").unwrap();
            let new = list.iter().find(|c| c["change"] == "added").unwrap();
            assert_eq!((&old["name"], &old["in_index"]), (&json!(gone), &json!(false)), "{v}");
            assert_eq!(new["in_index"], true, "{v}");
            for c in callers {
                let found = v["results"].as_array().unwrap().iter().any(|r| {
                    r["name"].as_str().is_some_and(|n| n.ends_with(c))
                        && r["evidence"] == "scoped"
                        && r["calls_symbol"] == json!([gone])
                });
                assert!(found, "{file} {c}: {v}");
            }
        }
        env.undo();
        env.index(".").await;
    }
}

#[tokio::test]
async fn renamed_files_and_moved_declarations_keep_their_callers() {
    let env = Env::shop().await;
    // Names follow the path in Python: everything is removed and added.
    git(&env.ws, &["mv", "python/shop/rates.py", "python/shop/tariffs.py"]);
    let diff = env.diff();
    assert!(diff.contains("rename from"), "{diff}");
    for fresh in [false, true] {
        if fresh {
            env.index(".").await;
        }
        let v = env.ok(json!({ "diff": diff, "depth": 1 })).await;
        assert_eq!((&v["files"][0]["change"], &v["changed_total"]), (&json!("renamed"), &json!(10)), "{v}");
        let hit = v["results"].as_array().unwrap().iter().any(|r| {
            r["file_path"] == "python/shop/app.py"
                && r["evidence"] == "scoped"
                && r["calls_symbol"].as_array().unwrap().contains(&json!("python.shop.rates.limit"))
        });
        assert!(hit, "{v}");
    }
    env.undo();
    env.index(".").await;

    // In Go they follow the package: a move to another of its files leaves
    // one declaration, not two that compete for the calls.
    env.edit("go/store/store.go", "func Limit() int { return 3 }\n", "");
    env.edit("go/store/refill.go", "func Refill", "func Limit() int { return 3 }\n\nfunc Refill");
    let diff = env.diff();
    for fresh in [false, true] {
        if fresh {
            env.index(".").await;
        }
        let v = env.ok(json!({ "diff": diff, "depth": 1 })).await;
        assert_eq!(changed(&v), [("store.Limit", "modified")], "{v}");
        assert_eq!(v["changed"][0]["moved_from"], "go/store/store.go", "{v}");
        assert!(rows(&v).iter().all(|r| r.2 == "scoped") && rows(&v).len() == 3, "{v}");
    }
}

#[tokio::test]
async fn a_file_that_cannot_be_compared_counts_whole() {
    let env = Env::shop().await;
    env.edit("go/store/store.go", "return 3", "return 4");
    let diff = env.diff();
    // The file moved on in another place than the diff says.
    env.edit("go/store/store.go", "import", "// more\n\nimport");
    let v = env.ok(json!({ "diff": diff })).await;
    assert_eq!(
        (&v["files"][0]["mapping"], &v["files"][0]["reason"]),
        (&json!("whole_file"), &json!("diff_does_not_fit")),
        "{v}"
    );
    assert!(reasons(&v).contains(&"whole_file_mapping"), "{v}");
    assert!(changed(&v).len() > 5 && changed(&v).iter().all(|c| c.1 == "unknown"), "{v}");
    assert!(rows(&v).iter().any(|r| r.0 == "Low"), "{v}");
    // A type is used in ways that are not calls, which only a count shows.
    let ty = v["changed"].as_array().unwrap().iter().find(|c| c["name"] == "store.Store").unwrap();
    assert!(ty["referenced_in_files"].as_i64().unwrap() > 0, "{v}");
    env.undo();

    env.edit("go/store/store.go", "func Limit() int {", "func Limit( int {");
    let v = env.ok(json!({ "diff": env.diff() })).await;
    assert_eq!(v["files"][0]["reason"], "parse_failed", "{v}");
    env.undo();

    let list = json!(["go/store/store.go", "./go/store/store.go", "go/go.mod", "go/none.go"]);
    let v = env.ok(json!({ "files": list })).await;
    assert_eq!((&v["files_total"], &v["files"][0]["reason"]), (&json!(3), &json!("no_diff")), "{v}");
    assert_eq!(v["files"][1]["mapping"], "not_code", "{v}");
    assert!(changed(&v).contains(&("store.Limit", "unknown")), "{v}");

    // Only text outside every declaration: nothing to follow, and it is said.
    env.edit("go/store/store.go", "package store", "// Package store.\npackage store");
    let v = env.ok(json!({ "diff": env.diff() })).await;
    assert_eq!(
        (&v["absence"], &v["files"][0]["outside_declarations"]),
        (&json!("no_declaration_changed"), &json!(true)),
        "{v}"
    );
}

#[tokio::test]
async fn tests_that_reach_a_change_can_be_asked_for_alone() {
    let env = Env::shop().await;
    env.edit("go/store/store.go", "return 3", "return 4");
    let diff = env.diff();
    env.undo();
    let all = env.ok(json!({ "diff": diff })).await;
    assert_eq!(all["test_files"], json!(["go/store/store_test.go"]), "{all}");
    assert_eq!(
        all["by_distance"],
        json!([
            { "depth": 1, "scoped": 3, "syntactic": 0, "in_test": 1 },
            { "depth": 2, "scoped": 1, "syntactic": 0, "in_test": 0 },
        ]),
        "{all}"
    );
    let v = env.ok(json!({ "diff": diff, "only_tests": true })).await;
    assert_eq!(
        (rows(&v), &v["omitted"]["not_in_test"]),
        (vec![("TestRefill", 1, "scoped")], &json!(3)),
        "{v}"
    );
    assert_eq!(v["by_distance"], all["by_distance"], "{v}");
    let v = env.ok(json!({ "diff": diff, "include_tests": false })).await;
    assert!(rows(&v).iter().all(|r| r.0 != "TestRefill"), "{v}");
    assert!(v["omitted"]["in_test"].as_u64().unwrap() > 0, "{v}");

    // A caller that is part of the change itself.
    env.edit("go/store/store.go", "return 3", "return 4");
    env.edit("go/store/store.go", "s.Count() < Limit()", "s.Count() <= Limit()");
    let v = env.ok(json!({ "diff": env.diff() })).await;
    let low = v["results"].as_array().unwrap().iter().find(|r| r["name"] == "store.Store.Low").unwrap();
    assert_eq!(low["also_changed"], true, "{v}");
    // One row for each caller, at its smallest distance.
    let refill: Vec<_> = rows(&v).into_iter().filter(|r| r.0 == "Refill").collect();
    assert_eq!(refill, [("Refill", 1, "scoped")], "{v}");
}

#[tokio::test]
async fn a_worktree_answers_for_its_own_diff() {
    let env = Env::shop().await;
    let fix = ".worktrees/fix";
    git(&env.ws, &["worktree", "add", "-q", fix]);
    write(
        &env.ws,
        &format!("{fix}/go/store/extra.go"),
        "package store\n\nfunc Extra() int { return Limit() }\n",
    );
    env.edit(&format!("{fix}/go/store/store.go"), "return 3", "return 4");
    let diff = git(&env.ws.join(fix), &["diff"]);

    // Not indexed yet: the main checkout must not answer for it.
    let v = env.ok(json!({ "diff": diff, "path": fix })).await;
    assert_eq!((&v["absence"], &v["results"]), (&json!("nothing_indexed"), &json!([])), "{v}");
    assert!(reasons(&v).contains(&"nothing_indexed"), "{v}");

    env.index(fix).await;
    let v = env.ok(json!({ "diff": diff, "path": fix })).await;
    assert!(rows(&v).contains(&("Extra", 1, "scoped")), "{v}");
    let inside = |r: &Value| r["file_path"].as_str().unwrap().starts_with(fix);
    assert!(v["results"].as_array().unwrap().iter().all(inside), "{v}");
    let main = env.ok(json!({ "diff": diff })).await;
    assert!(rows(&main).iter().all(|r| r.0 != "Extra") && main["files"][0]["applied"] == false, "{main}");
}

#[tokio::test]
async fn an_edited_tree_answers_as_it_will_once_indexed() {
    let env = Env::shop().await;
    env.edit("go/store/store.go", "return 3", "return 4");
    env.edit("rust/shop-core/src/till.rs", "self.coins", "self.coins + 1");
    env.edit("python/shop/stock.py", "def limit", "def most");
    git(&env.ws, &["mv", "web/src/money.ts", "web/src/cash.ts"]);
    write(&env.ws, "go/store/extra.go", "package store\n\nfunc Extra() int { return Limit() }\n");
    let (diff, files) = (env.diff(), json!(["go/store/store.go", "web/src/cash.ts", "python/shop/stock.py"]));
    let asks = [
        json!({ "diff": diff, "depth": 3 }),
        json!({ "diff": diff, "only_tests": true }),
        json!({ "files": files, "depth": 2, "limit": 500 }),
    ];
    let mut before = Vec::new();
    for a in &asks {
        let v = env.ok(a.clone()).await;
        assert_eq!(
            (&v["freshness"]["state"], &v["freshness"]["read_now"]),
            (&json!("current"), &json!(6)),
            "{v}"
        );
        before.push(v);
    }
    assert!(rows(&before[0]).contains(&("Extra", 1, "scoped")), "{}", before[0]);
    env.index(".").await;
    for (a, was) in asks.iter().zip(&before) {
        let v = env.ok(a.clone()).await;
        assert!(v["freshness"].get("read_now").is_none(), "{v}");
        assert_eq!(rows_only(was), rows_only(&v), "{a}");
    }
}

#[tokio::test]
async fn what_is_left_out_is_said() {
    let env = Env::shop().await;
    let many: Vec<String> = (0..201).map(|i| format!("docs/n{i}.md")).collect();
    let v = env.ok(json!({ "files": many })).await;
    assert_eq!((&v["files_total"], &v["files_considered"]), (&json!(201), &json!(200)), "{v}");
    assert_eq!(reasons(&v), ["changed_files_truncated"], "{v}");

    let body: String = (0..520).map(|i| format!("def f{i}():\n    return {i}\n\n\n")).collect();
    write(&env.ws, "python/shop/many.py", &body);
    let v = env.ok(json!({ "diff": env.diff() })).await;
    assert_eq!((&v["changed_total"], v["changed"].as_array().unwrap().len()), (&json!(520), 100), "{v}");
    assert!(reasons(&v).contains(&"changed_symbols_cut"), "{v}");
    // The new file was read for the answer.
    assert_eq!((&v["changed"][0]["in_index"], &v["freshness"]["read_now"]), (&json!(true), &json!(1)), "{v}");
}

#[tokio::test]
async fn pages_and_compact_rows_hold_the_same_answer() {
    let env = Env::shop().await;
    env.edit("go/store/store.go", "return 3", "return 4");
    env.edit("go/store/store.go", "s.Count() < Limit()", "s.Count() <= Limit()");
    env.edit("rust/shop-core/src/till.rs", "self.coins", "self.coins + 1");
    let diff = env.diff();
    let all = env.ok(json!({ "diff": diff })).await;
    let full = env.ok(json!({ "diff": diff, "max_tokens": 100_000 })).await;
    let budget = full.to_string().chars().count().div_ceil(4) as i64 - 60;
    let (mut got, mut cursor) = (Vec::new(), Value::Null);
    let mut pages = 0;
    loop {
        let mut args = json!({ "diff": diff, "max_tokens": budget });
        if !cursor.is_null() {
            args["cursor"] = cursor.clone();
        }
        let v = env.ok(args).await;
        got.extend(v["results"].as_array().unwrap().iter().cloned());
        pages += 1;
        cursor = v["next_cursor"].clone();
        if cursor.is_null() {
            break;
        }
    }
    assert!(pages > 1);
    assert_eq!(json!(got), all["results"]);

    let v = env.ok(json!({ "diff": diff, "format": "compact" })).await;
    let back = ua_tools::families::code::compact::parse_compact_rows(
        v["compact"].as_str().unwrap(),
        ua_tools::families::code::compact::RowSchema::CallGraph,
    )
    .unwrap();
    assert_eq!(json!(back), all["results"]);

    // The next page rests on the same files, or is refused.
    let first = env.ok(json!({ "diff": diff, "max_tokens": budget })).await;
    env.undo();
    let next = json!({ "diff": diff, "max_tokens": budget, "cursor": first["next_cursor"] });
    let e = env.call(TOOL, next).await.unwrap_err().to_string();
    assert!(e.contains("stale cursor"), "{e}");
}

#[tokio::test]
async fn bad_requests_are_refused() {
    let env = Env::shop().await;
    let hunk = "@@ -1 +1 @@\n-a\n+b\n";
    for (args, why) in [
        (json!({}), "either diff or files"),
        (json!({ "diff": "x", "files": ["a.py"] }), "either diff or files"),
        (json!({ "files": [] }), "must not be empty"),
        (json!({ "files": ["../a.py"] }), "relative"),
        (json!({ "files": ["/etc/a.py"] }), "relative"),
        (json!({ "diff": "" }), "no file"),
        (json!({ "diff": format!("--- a/../../x.py\n+++ b/../../x.py\n{hunk}") }), "relative"),
        (json!({ "diff": "diff --cc go/store/store.go\n@@@ -1,1 -1,1 +1,1 @@@\n" }), "combined"),
        (json!({ "diff": "x".repeat(1024 * 1024 + 1) }), "larger"),
        (json!({ "files": ["a.py"], "depth": 0 }), "depth"),
        (json!({ "files": ["a.py"], "depth": 6 }), "depth"),
        (json!({ "files": ["a.py"], "path": "go/store/store.go" }), "directory"),
        (json!({ "files": ["a.py"], "path": "../" }), ""),
        (json!({ "files": ["a.py"], "only_tests": true, "include_tests": false }), "only_tests"),
        (json!({ "files": ["a.py"], "extra": 1 }), "extra"),
    ] {
        let e = env.call(TOOL, args.clone()).await.expect_err("refused").to_string();
        assert!(e.contains(why), "{why}: {e}");
    }
    // A link on the way is not followed out of the workspace.
    let outside = tempfile::tempdir().unwrap();
    write(outside.path(), "x.py", "def secret():\n    return 1\n");
    std::os::unix::fs::symlink(outside.path(), env.ws.join("out")).unwrap();
    let diff =
        "--- a/out/x.py\n+++ b/out/x.py\n@@ -1,2 +1,2 @@\n def secret():\n-    return 1\n+    return 2\n";
    let v = env.ok(json!({ "diff": diff })).await;
    assert_eq!((&v["files"][0]["reason"], &v["changed"]), (&json!("file_not_found"), &json!([])), "{v}");
}
