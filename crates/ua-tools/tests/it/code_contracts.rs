//! `fs_contracts` (`docs/code-intelligence.md`, "Contracts between
//! repositories"): routes and environment names over two repositories in two
//! workspaces, one of them a read root of the caller.
#![cfg(feature = "code-intel")]

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, Profile, UaError, identity::Transport};
use ua_store::code_contracts::{contracts_in, repositories_in};
use ua_tools::families::code::compact::{RowSchema, parse_compact_rows};
use ua_tools::{Hub, Registry, builtin_registry};

const TOOL: &str = "fs_contracts";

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

fn caller(label: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some("s1".into()),
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

/// `web` is the workspace of `builder-1`, `api` that of `builder-2` and a read
/// root of everyone, `hidden` that of `builder-3` alone.
struct Env {
    _tmp: tempfile::TempDir,
    base: PathBuf,
    hub: Hub,
    reg: Registry,
}

const SERVER: &str = r#"use axum::{Router, routing::get};

pub fn app() -> Router {
    Router::new()
        .route("/api/tasks", get(list).post(add))
        .route("/api/tasks/{id}", get(one))
        .route("/api/unused", get(unused))
        .route(other::PATH, get(list))
}

pub fn port() -> String {
    std::env::var("APP_PORT").unwrap_or("https://h.example/vault/DEFAULT_MARKER".into())
}
"#;

const CLIENT: &str = r#"export async function load(id: string) {
  await fetch("/api/tasks", { method: "POST" });
  await fetch(`https://api.example.com/api/tasks/${id}?token=QUERY_MARKER`);
  await fetch("/api/tasks", { method: "DELETE" });
  await fetch("/api/gone");
  return process.env.APP_PORT ?? "https://h.example/vault/DEFAULT_MARKER";
}
"#;

impl Env {
    fn new() -> Env {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        for dir in ["web", "api", "hidden", "home"] {
            std::fs::create_dir_all(base.join(dir)).unwrap();
        }
        let mut cfg = Config::for_home(base.join("home"));
        cfg.workspace = Some(base.join("web"));
        cfg.read_roots = vec![base.join("api")];
        for (label, dir) in [("builder-2", "api"), ("builder-3", "hidden")] {
            cfg.agent_workspaces.insert(label.into(), base.join(dir).to_string_lossy().into_owned());
        }
        Env { _tmp: tmp, hub: Hub::open(cfg).unwrap(), base, reg: builtin_registry() }
    }

    /// Two repositories, indexed.
    async fn two() -> Env {
        let env = Env::new();
        write(&env.base, "api/src/server.rs", SERVER);
        write(&env.base, "web/src/client.ts", CLIENT);
        for dir in ["api", "web"] {
            git(&env.base.join(dir), &["init", "-q"]);
        }
        env.index("builder-2", ".").await;
        env.index("builder-1", ".").await;
        env
    }

    async fn call(&self, who: &str, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, &caller(who), tool, args).await
    }

    async fn ask(&self, args: Value) -> Value {
        self.call("builder-1", TOOL, args.clone()).await.unwrap_or_else(|e| panic!("{args}: {e}"))
    }

    async fn index(&self, who: &str, path: &str) {
        self.call(who, "fs_index_symbols", json!({ "path": path })).await.unwrap();
    }

    fn api(&self, rel: &str) -> String {
        self.base.join("api").join(rel).to_string_lossy().into_owned()
    }

    /// Every byte the hub stored, its write-ahead log included.
    fn stored(&self) -> Vec<u8> {
        let mut all = Vec::new();
        let mut dirs = vec![self.base.join("home")];
        while let Some(d) = dirs.pop() {
            for e in std::fs::read_dir(d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    dirs.push(p);
                } else if p.file_name().unwrap().to_string_lossy().contains(".db") {
                    all.extend(std::fs::read(p).unwrap());
                }
            }
        }
        all
    }
}

fn holds(bytes: &[u8], text: &str) -> bool {
    bytes.windows(text.len()).any(|w| w == text.as_bytes())
}

/// `method key provider_line>user_line` of each row.
fn rows(v: &Value) -> Vec<String> {
    let line = |r: &Value, f: &str| r[f].as_i64().map_or("-".into(), |n| n.to_string());
    let results = v["results"].as_array().unwrap_or_else(|| panic!("{v}"));
    let one = |r: &Value| {
        let method = r["method"].as_str().unwrap_or("-");
        let key = r["key"].as_str().unwrap();
        format!("{method} {key} {}>{}", line(r, "provider_line"), line(r, "user_line"))
    };
    results.iter().map(one).collect()
}

#[tokio::test]
async fn a_call_in_one_repository_finds_its_route_in_another() {
    let env = Env::two().await;
    let v = env.ask(json!({})).await;
    assert_eq!(rows(&v), ["POST /api/tasks 5>2", "GET /api/tasks/{} 6>3"], "{v}");
    let r = &v["results"][1];
    assert_eq!(r["provider_file"], json!(env.api("src/server.rs")), "{r}");
    assert_eq!(r["provider_repo"], json!(env.base.join("api").to_string_lossy()), "{r}");
    assert_eq!((&r["user_file"], &r["user_repo"]), (&json!("src/client.ts"), &json!(".")), "{r}");
    assert_eq!((&r["provider_symbol"], &r["user_symbol"]), (&json!("server.app"), &json!("client.load")));
    assert_eq!((&r["match"], &r["cross_repository"]), (&json!("exact"), &json!(true)), "{r}");
    assert_eq!((&r["other_host"], &v["results"][0]["other_host"]), (&json!(true), &Value::Null), "{r}");
    assert_eq!(v["summary"]["links_between_repositories"], 2, "{v}");
    assert_eq!(v["repositories_total"], 2, "{v}");
    assert_eq!(v["freshness"]["state"], "current", "{v}");
    // The route whose path is a constant of another file is not passed over.
    assert_eq!(v["omitted"]["route_paths_not_read"], 1, "{v}");
    assert_eq!(v["degraded_reasons"], json!(["route_paths_not_read"]), "{v}");

    let v = env.ask(json!({ "orphans": true })).await;
    let mut got: Vec<(String, &str)> = rows(&v)
        .into_iter()
        .zip(v["results"].as_array().unwrap().iter().map(|r| r["reason"].as_str().unwrap()))
        .collect();
    got.sort();
    assert_eq!(
        got,
        [
            ("DELETE /api/tasks ->4".to_string(), "other_method"),
            ("GET /api/gone ->5".to_string(), "no_route_found"),
            ("GET /api/unused 7>-".to_string(), "no_use_found"),
        ],
        "{v}"
    );

    // One route, however it is written, with everything known about it.
    for key in ["/api/tasks/{id}", "/api/tasks/:id", "https://api.example.com/api/tasks/{x}"] {
        let v = env.ask(json!({ "key": key })).await;
        assert_eq!(rows(&v), ["GET /api/tasks/{} 6>3"], "{key}: {v}");
    }
    let v = env.ask(json!({ "key": "/api/tasks" })).await;
    assert_eq!(rows(&v), ["POST /api/tasks 5>2", "DELETE /api/tasks ->4"], "{v}");
    assert_eq!(env.ask(json!({ "key": "/api/*" })).await["total"], 5);
    let none = env.ask(json!({ "key": "/nowhere" })).await;
    assert_eq!(none["absence"], "none_found_in_the_indexed_repositories", "{none}");

    // Either side, or the side asked for, in the path.
    let api = env.base.join("api").to_string_lossy().into_owned();
    for (args, total) in [
        (json!({ "path": api }), 2),
        (json!({ "path": api, "role": "provides" }), 2),
        (json!({ "path": api, "role": "uses" }), 0),
        (json!({ "path": "src/client.ts", "role": "uses" }), 2),
        (json!({ "path": "src", "role": "provides" }), 0),
    ] {
        assert_eq!(env.ask(args.clone()).await["total"], total, "{args}");
    }
}

#[tokio::test]
async fn environment_names_are_listed_by_site() {
    let env = Env::two().await;
    write(
        &env.base,
        "web/run.py",
        "import os\nos.environ['APP_PORT'] = 'SET_MARKER'\nos.getenv('WEB_ONLY')\n",
    );
    env.index("builder-1", ".").await;
    let v = env.ask(json!({ "kind": "env" })).await;
    assert_eq!(rows(&v), ["- APP_PORT ->12", "- APP_PORT ->6", "- APP_PORT 2>-", "- WEB_ONLY ->3"], "{v}");
    let cross: Vec<&Value> =
        v["results"].as_array().unwrap().iter().map(|r| &r["cross_repository"]).collect();
    assert_eq!(cross, [true, true, true, false], "{v}");
    assert_eq!(v["summary"]["names_in_several_repositories"], 1, "{v}");
    assert_eq!(env.ask(json!({ "kind": "env", "key": "WEB_ONLY" })).await["total"], 1);
    assert_eq!(env.ask(json!({ "kind": "env", "key": "APP_PORT", "role": "provides" })).await["total"], 1);
    let err = env.call("builder-1", TOOL, json!({ "kind": "env", "orphans": true })).await.unwrap_err();
    assert!(err.to_string().contains("kind=route"), "{err}");
}

/// Neither a value, a host, a query nor a secret in a path reaches the
/// database file.
#[tokio::test]
async fn nothing_secret_is_stored() {
    let env = Env::two().await;
    let hook = "T00MARKERkeyB00abcdef0123456789";
    write(
        &env.base,
        "web/src/hook.ts",
        &format!(
            "fetch(\"https://user:PASSWORDMARK@hooks.example.org/services/{hook}/send?sig=SIGMARK\");\n"
        ),
    );
    write(&env.base, "web/src/hook.py", &format!("@app.post(\"/hooks/{hook}\")\ndef hook():\n    pass\n"));
    write(&env.base, "web/run.py", "import os\nos.environ['APP_PORT'] = '/vault/SET_MARKER'\n");
    write(
        &env.base,
        "web/run.go",
        "package web\n\nfunc run() {\n\tos.Setenv(\"APP_PORT\", \"/vault/SET_MARKER\")\n}\n",
    );
    // A chain long enough to end a stack, through the whole index.
    let chain = format!("fn f() {{ Router::new().route(\"/x\", get(a){}) }}\n", ".b()".repeat(30_000));
    write(&env.base, "web/src/chain.rs", &chain);
    env.index("builder-1", ".").await;
    let v = env.ask(json!({ "orphans": true, "path": "src/hook.py" })).await;
    assert_eq!(rows(&v), ["POST /hooks/{} 1>-"], "{v}");
    let bytes = env.stored();
    // The rows are in what was read, so a search that finds nothing means it.
    for there in ["/services/{}/send", "/hooks/{}", "APP_PORT"] {
        assert!(holds(&bytes, there), "{there}");
    }
    for marker in [
        hook,
        "PASSWORDMARK",
        "SIGMARK",
        "hooks.example.org",
        "api.example.com",
        "QUERY_MARKER",
        "DEFAULT_MARKER",
        "SET_MARKER",
    ] {
        assert!(!holds(&bytes, marker), "{marker} is in the database");
    }
}

#[tokio::test]
async fn a_view_outside_the_roots_is_counted_and_not_read() {
    let env = Env::two().await;
    write(
        &env.base,
        "hidden/src/secret.py",
        "requests.get(BASE + '/api/unused')\nos.getenv('HIDDEN_NAME')\n",
    );
    env.index("builder-3", ".").await;
    for args in [json!({}), json!({ "orphans": true }), json!({ "kind": "env" })] {
        let v = env.ask(args).await;
        assert_eq!(v["omitted"]["views_outside_roots"], 1, "{v}");
        assert!(v["degraded_reasons"].as_array().unwrap().contains(&json!("views_outside_roots")), "{v}");
        let text = v.to_string();
        assert!(!text.contains("hidden") && !text.contains("HIDDEN_NAME"), "{v}");
    }
    let err = env.call("builder-1", TOOL, json!({ "path": env.base.join("hidden") })).await.unwrap_err();
    assert_eq!(err.reason_code(), Some("outside_sandbox"), "{err}");
    // Its owner sees it and the read root, and not the other workspace.
    let v = env.call("builder-3", TOOL, json!({})).await.unwrap();
    assert_eq!(rows(&v), ["GET /api/unused 7>1"], "{v}");
    assert_eq!(v["omitted"]["views_outside_roots"], 1, "{v}");
}

#[tokio::test]
async fn one_checkout_answers_for_each_repository() {
    let env = Env::two().await;
    let web = env.base.join("web");
    write(&web, ".gitignore", ".worktrees/\n");
    git(&web, &["add", "."]);
    git(&web, &["commit", "-q", "-m", "one"]);
    git(&web, &["worktree", "add", "-q", ".worktrees/fix"]);
    write(&web, ".worktrees/fix/src/client.ts", "fetch(\"/api/unused\");\n");
    env.index("builder-1", ".").await;
    env.index("builder-1", ".worktrees/fix").await;

    let main = env.ask(json!({})).await;
    assert_eq!(rows(&main), ["POST /api/tasks 5>2", "GET /api/tasks/{} 6>3"], "{main}");
    assert_eq!(main["omitted"]["other_checkouts"], 1, "{main}");
    let fix = env.ask(json!({ "path": ".worktrees/fix" })).await;
    assert_eq!(rows(&fix), ["GET /api/unused 7>1"], "{fix}");
    assert_eq!(fix["results"][0]["user_file"], ".worktrees/fix/src/client.ts", "{fix}");
    // A path the index holds nothing of.
    std::fs::create_dir_all(web.join("empty")).unwrap();
    let empty = env.ask(json!({ "path": "empty" })).await;
    assert_eq!(empty["absence"], "nothing_indexed", "{empty}");
}

#[tokio::test]
async fn the_nearest_route_wins_and_two_that_fit_are_both_shown() {
    let env = Env::two().await;
    // Another repository of the same workspace serves one of the routes too.
    write(&env.base, "web/mock/mock.py", "@app.post('/api/tasks')\ndef add():\n    pass\n");
    git(&env.base.join("web/mock"), &["init", "-q"]);
    env.index("builder-1", ".").await;
    let v = env.ask(json!({ "key": "/api/tasks", "role": "uses" })).await;
    let shown: Vec<_> = v["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["method"] == "POST")
        .map(|r| (r["provider_file"].as_str().unwrap().to_string(), r["ambiguous"] == true))
        .collect();
    assert_eq!(shown, [(env.api("src/server.rs"), true), ("mock/mock.py".to_string(), true)], "{v}");
    // In the caller's own repository, it is the one.
    write(&env.base, "web/src/local.py", "@app.post('/api/tasks')\ndef add():\n    pass\n");
    env.index("builder-1", ".").await;
    let v = env.ask(json!({ "key": "/api/tasks", "role": "uses" })).await;
    let post: Vec<_> = v["results"].as_array().unwrap().iter().filter(|r| r["method"] == "POST").collect();
    assert_eq!(post.len(), 1, "{v}");
    assert_eq!((&post[0]["provider_file"], &post[0]["ambiguous"]), (&json!("src/local.py"), &Value::Null));
}

#[tokio::test]
async fn tests_edits_and_cuts_are_said() {
    let env = Env::two().await;
    write(&env.base, "web/tests/test_x.py", "client.get('/api/unused')\n");
    env.index("builder-1", ".").await;
    let v = env.ask(json!({})).await;
    assert_eq!((&v["total"], &v["omitted"]["in_test"]), (&json!(2), &json!(1)), "{v}");
    let v = env.ask(json!({ "include_tests": true, "key": "/api/unused" })).await;
    assert_eq!((rows(&v), &v["results"][0]["in_test"]), (vec!["GET /api/unused 7>1".into()], &json!(true)));

    // An edit in either repository makes the answer stale, and says where.
    write(&env.base, "api/src/server.rs", &SERVER.replace("/api/unused", "/api/other"));
    let v = env.ask(json!({})).await;
    assert_eq!(v["freshness"]["state"], "stale", "{v}");
    assert_eq!(v["freshness"]["views_not_current"], json!([env.base.join("api").to_string_lossy()]), "{v}");
    assert!(v["degraded_reasons"].as_array().unwrap().contains(&json!("files_changed")), "{v}");
    env.index("builder-2", ".").await;
    assert_eq!(env.ask(json!({})).await["freshness"]["state"], "current");

    // A file with more rows than are kept says so.
    let many: String = (0..1100).map(|i| format!("a = '/api/n{i}'\n")).collect();
    write(&env.base, "web/src/many.py", &many);
    env.index("builder-1", ".").await;
    let v = env.ask(json!({ "limit": 3 })).await;
    assert!(v["degraded_reasons"].as_array().unwrap().contains(&json!("contracts_truncated")), "{v}");
}

#[tokio::test]
async fn pages_join_up_and_compact_rows_read_back() {
    let env = Env::two().await;
    let whole = env.ask(json!({ "key": "/api/*" })).await;
    let want = whole["results"].as_array().unwrap().clone();
    let compact = env.ask(json!({ "key": "/api/*", "format": "compact" })).await;
    let text = compact["compact"].as_str().unwrap();
    assert_eq!(parse_compact_rows(text, RowSchema::Contracts).unwrap(), want, "{text}");

    // Too small for every row, large enough for some.
    let budget = whole.to_string().len() / 4 - 60;
    let (mut got, mut cursor, mut pages) = (Vec::new(), Value::Null, 0);
    loop {
        let mut args = json!({ "key": "/api/*", "max_tokens": budget });
        if cursor.is_string() {
            args["cursor"] = cursor.clone();
        }
        let v = env.ask(args).await;
        got.extend(v["results"].as_array().unwrap().iter().cloned());
        pages += 1;
        cursor = v["next_cursor"].clone();
        if cursor.is_null() {
            break;
        }
    }
    assert!(pages > 1, "{pages}");
    assert_eq!(got, want);

    // A change in the other repository ends a cursor.
    let first = env.ask(json!({ "key": "/api/*", "max_tokens": budget })).await;
    write(&env.base, "api/src/more.rs", "pub fn more() {}\n");
    env.index("builder-2", ".").await;
    let args = json!({ "key": "/api/*", "max_tokens": budget, "cursor": first["next_cursor"] });
    let err = env.call("builder-1", TOOL, args).await.unwrap_err();
    assert!(err.to_string().contains("stale cursor"), "{err}");
}

#[tokio::test]
async fn rows_go_with_their_contents_and_stay_in_their_organization() {
    let env = Env::two().await;
    let count = || {
        let sql = "SELECT COUNT(*) FROM code_blob_contracts";
        env.hub.db().read(|c| Ok(c.query_row(sql, [], |r| r.get::<_, i64>(0))?)).unwrap()
    };
    let read = |org: &'static str| {
        env.hub
            .db()
            .read(|c| {
                let mut n = (0, 0);
                let ids: Vec<i64> = c
                    .prepare("SELECT id FROM code_views")?
                    .query_map([], |r| r.get(0))?
                    .collect::<Result<_, _>>()?;
                for id in ids {
                    n.0 += contracts_in(c, org, id, "", "route", 100)?.len();
                    n.1 += repositories_in(c, org, id, "", 1)?.len();
                }
                Ok(n)
            })
            .unwrap()
    };
    let (all, own) = (count(), read(ua_core::DEFAULT_ORG));
    assert!(own.0 > 0 && own.1 == 2, "{own:?}");
    assert_eq!(read("other-org"), (0, 0));
    std::fs::remove_file(env.base.join("web/src/client.ts")).unwrap();
    env.index("builder-1", ".").await;
    let left = count();
    assert!(left > 0 && left < all, "{left} of {all}");
}
