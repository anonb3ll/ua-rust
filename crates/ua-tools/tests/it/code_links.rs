//! Links between code and the tasks whose merges changed it
//! (`docs/graph.md`, "Code symbols"): recording from a real local repository
//! and from a mock forge, each bound, withdrawal, tenancy, and the
//! `fs_symbol_history` answer. Nothing here reaches the real GitHub.
//! Without the parser every file is linked whole, so these need `code-intel`.
#![cfg(feature = "code-intel")]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, UaError, identity::Transport};
use ua_graph::code_links::MAX_FILES_PER_MERGE;
use ua_store::code_links::{MergeState, merge_records};
use ua_tools::families::code_links::{Retry, record_pending};
use ua_tools::{Hub, Registry, builtin_registry};

const REPO: &str = "example/repo";
const ORG_B: &str = "org-b";
const BEFORE: &str = "pub fn keep() -> u32 {\n    1\n}\n\npub fn change() -> u32 {\n    1\n}\n";
const AFTER: &str = "pub fn keep() -> u32 {\n    1\n}\n\npub fn change() -> u32 {\n    2\n}\n";

// --- a repository ---------------------------------------------------------------

struct Repo(PathBuf);

impl Repo {
    fn new(dir: &Path) -> Self {
        std::fs::create_dir_all(dir).unwrap();
        let r = Self(dir.to_path_buf());
        r.git(&["init", "-q", "-b", "main"]);
        r.commit(&[("README.md", Some("start\n"))]);
        r
    }

    fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git")
            .args(["-c", "user.name=builder-1", "-c", "user.email=builder-1@example.com"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .current_dir(&self.0)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }

    /// Write or delete `files`, commit them, and return the commit.
    fn commit(&self, files: &[(&str, Option<&str>)]) -> String {
        for (path, text) in files {
            let at = self.0.join(path);
            match text {
                Some(t) => {
                    std::fs::create_dir_all(at.parent().unwrap()).unwrap();
                    std::fs::write(at, t).unwrap();
                }
                None => std::fs::remove_file(at).unwrap(),
            }
        }
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", "change"]);
        self.git(&["rev-parse", "HEAD"])
    }
}

// --- the forge ------------------------------------------------------------------

#[derive(Default)]
struct Mock {
    /// Answers by path and query below `/repos/example/repo/`.
    answers: BTreeMap<String, Value>,
    /// Requests received below `/repos/example/repo/`, in arrival order.
    seen: Vec<String>,
    broken: bool,
}

type Shared = Arc<Mutex<Mock>>;

async fn serve_mock(State(m): State<Shared>, req: Request) -> Response {
    let pq = req.uri().path_and_query().map(|p| p.as_str().to_string()).unwrap_or_default();
    let mut m = m.lock().unwrap();
    if let Some(k) = pq.strip_prefix("/repos/example/repo/") {
        m.seen.push(k.to_string());
    }
    if m.broken {
        return StatusCode::BAD_GATEWAY.into_response();
    }
    match pq.strip_prefix("/repos/example/repo/").and_then(|k| m.answers.get(k)) {
        Some(v) => axum::Json(v.clone()).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

fn merged_pull(number: u64, merge: &str) -> Value {
    let now = jiff::Timestamp::now().to_string();
    json!({
        "number": number, "state": "closed", "merged": true, "merged_at": now, "updated_at": now,
        "merge_commit_sha": merge,
        "head": { "ref": "feature", "sha": "abcdef1234567abcdef1234567abcdef12345678" },
        "base": { "ref": "main", "repo": { "full_name": REPO, "default_branch": "main" } },
        "html_url": format!("https://github.com/{REPO}/pull/{number}"),
    })
}

// --- the hub --------------------------------------------------------------------

fn caller(label: &str, kind: ActorKind, profile: Profile, org: &str) -> Caller {
    Caller {
        label: label.into(),
        kind,
        profile,
        enforce_profile: kind == ActorKind::Agent,
        session_key: Some(format!("{label}-s")),
        transport: Transport::Mcp,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn agent(org: &str) -> Caller {
    caller("builder-1", ActorKind::Agent, Profile::Developer, org)
}

fn human() -> Caller {
    caller("operator", ActorKind::Human, Profile::Operator, DEFAULT_ORG)
}

struct H {
    hub: Hub,
    reg: Registry,
    mock: Shared,
    repo: Repo,
    dir: tempfile::TempDir,
}

impl H {
    async fn new() -> Self {
        Self::with(|_| {}).await
    }

    async fn with(tweak: impl FnOnce(&mut Config)) -> Self {
        let mock: Shared = Arc::default();
        let app = Router::new().fallback(serve_mock).with_state(mock.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let dir = tempfile::tempdir().unwrap();
        let (ws, ws_b) = (dir.path().join("ws"), dir.path().join("ws-b"));
        std::fs::create_dir_all(&ws_b).unwrap();
        let repo = Repo::new(&ws.join("repo"));
        let mut cfg = Config::for_home(dir.path().join("home"));
        cfg.human_identities = vec!["operator".into()];
        cfg.workspace = Some(ws);
        cfg.org_workspaces.insert(ORG_B.into(), ws_b);
        cfg.fetch_allow_loopback = true;
        cfg.github_api_url = format!("http://{addr}");
        cfg.github_token_value = Some("test-token".to_string().into());
        cfg.github_web_host = Some("github.com".into());
        tweak(&mut cfg);
        let hub = Hub::in_memory(cfg).unwrap();
        ua_tools::people::bootstrap(&hub).unwrap();
        hub.db()
            .write(|tx| {
                tx.execute(
                    "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at)
                     VALUES (?1, ?1, 'Org B', '[\"developer\",\"operator\"]', '2026-01-01T00:00:00+00:00')",
                    [ORG_B],
                )?;
                for org in [DEFAULT_ORG, ORG_B] {
                    tx.execute(
                        "INSERT INTO project_repo_bindings (org_id, project, repo, default_branch, bound_by, bound_at)
                         VALUES (?1, 'default', ?2, 'main', 'operator', '2026-01-02T00:00:00+00:00')",
                        [org, REPO],
                    )?;
                }
                Ok(())
            })
            .unwrap();
        Self { hub, reg: builtin_registry(), mock, repo, dir }
    }

    async fn call(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, who, tool, args).await
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Value {
        match self.call(who, tool, args.clone()).await {
            Ok(v) => v,
            Err(e) => panic!("{tool}({args}) failed: {e:?}"),
        }
    }

    async fn act(&self, who: &Caller, action: &str, params: Value) -> Result<Value, UaError> {
        self.call(who, "coordination_manage", json!({ "action": action, "params": params })).await
    }

    async fn task(&self, org: &str, title: &str) -> i64 {
        self.ok(&agent(org), "task_add", json!({ "title": title })).await["id"].as_i64().unwrap()
    }

    fn queue(&self, org: &str, task: i64, commit: &str) {
        self.hub
            .db()
            .write(|tx| ua_graph::code_links::queue_merge(tx, org, task, commit, 1).map(|_| ()))
            .unwrap();
    }

    /// Queue one merge and record it; what became of it.
    async fn record(&self, org: &str, task: i64, commit: &str) -> Value {
        self.queue(org, task, commit);
        let out = record_pending(&self.hub, org, None).await.unwrap();
        out["merges"].as_array().unwrap().iter().find(|m| m["commit"] == commit).cloned().unwrap_or(out)
    }

    async fn history(&self, who: &Caller, args: Value) -> Value {
        self.ok(who, "fs_symbol_history", args).await
    }

    fn count(&self, sql: &str) -> i64 {
        self.hub.db().read(|c| Ok(c.query_row(sql, [], |r| r.get(0))?)).unwrap()
    }

    fn links(&self, org: &str) -> i64 {
        self.count(&format!(
            "SELECT count(*) FROM graph_edges WHERE kind = 'changes' AND valid_to IS NULL AND org_id = '{org}'"
        ))
    }
}

/// Each change's task, and its code as `name:change:certainty`.
fn told(v: &Value) -> Vec<(i64, Vec<String>)> {
    v["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            let code = c["code"].as_array().unwrap().iter().map(|l| {
                format!(
                    "{}:{}:{}",
                    l["symbol"].as_str().unwrap_or("-"),
                    l["change"].as_str().unwrap(),
                    l["certainty"].as_str().unwrap()
                )
            });
            (c["task"]["id"].as_i64().unwrap(), code.collect())
        })
        .collect()
}

// --- recording --------------------------------------------------------------------

#[tokio::test]
async fn a_merge_links_the_changed_symbol_to_its_task_and_a_replay_writes_nothing() {
    let h = H::new().await;
    h.repo.commit(&[("src/lib.rs", Some(BEFORE))]);
    let merge = h.repo.commit(&[("src/lib.rs", Some(AFTER))]);
    let (t, also) = (h.task(DEFAULT_ORG, "why it is two").await, h.task(DEFAULT_ORG, "done already").await);
    for id in [t, also] {
        h.ok(&agent(DEFAULT_ORG), "task_update", json!({ "id": id, "evidence_ref": format!("{REPO}#7") }))
            .await;
    }
    h.hub
        .db()
        .write(|tx| {
            tx.execute("UPDATE tasks SET status = 'done' WHERE id = ?1", [also])?;
            Ok(())
        })
        .unwrap();
    h.mock.lock().unwrap().answers.insert("pulls/7".into(), merged_pull(7, &merge));

    // A dry run queues nothing.
    h.act(&human(), "queue_close_merged", json!({})).await.unwrap();
    assert_eq!(h.count("SELECT count(*) FROM event_log WHERE channel LIKE 'agent.code.changes_%'"), 0);
    h.act(&human(), "queue_close_merged", json!({ "dry_run": false })).await.unwrap();
    record_pending(&h.hub, DEFAULT_ORG, None).await.unwrap();

    let got = h.history(&agent(DEFAULT_ORG), json!({ "symbol": "change" })).await;
    let mut tasks: Vec<i64> = told(&got).iter().map(|(t, _)| *t).collect();
    tasks.sort_unstable();
    assert_eq!(tasks, [t, also], "the closed task and the one that was done already: {got}");
    assert!(told(&got)[0].1[0].ends_with("change:modified:symbol"), "{got}");
    assert_eq!(got["changes"][0]["commit"], merge.as_str());
    assert_eq!(got["changes"][0]["evidence"], "git");
    assert!(got["recording_since"].is_string());

    // The function beside it did not change, and the answer says only that.
    let none = h.history(&agent(DEFAULT_ORG), json!({ "symbol": "keep" })).await;
    assert_eq!(none["total"], 0);
    assert!(none["note"].as_str().unwrap().starts_with("No recorded change. Recording began at"), "{none}");

    let size = "SELECT (SELECT count(*) FROM graph_nodes) + (SELECT count(*) FROM graph_edges)
                     + (SELECT count(*) FROM event_log WHERE channel LIKE 'agent.code.changes_%')";
    let before = h.count(size);
    h.queue(DEFAULT_ORG, t, &merge);
    record_pending(&h.hub, DEFAULT_ORG, None).await.unwrap();
    record_pending(&h.hub, DEFAULT_ORG, Some(Retry { task_id: None })).await.unwrap();
    assert_eq!(h.count(size), before);
}

#[tokio::test]
async fn a_moved_function_keeps_both_histories_and_names_the_possible_move() {
    let h = H::new().await;
    h.repo.commit(&[("src/old.rs", Some(BEFORE))]);
    let edit = h.repo.commit(&[("src/old.rs", Some(AFTER))]);
    let moved = h.repo.commit(&[("src/old.rs", None), ("src/new.rs", Some(AFTER))]);
    let (first, second) = (h.task(DEFAULT_ORG, "edit").await, h.task(DEFAULT_ORG, "move").await);
    h.record(DEFAULT_ORG, first, &edit).await;
    h.record(DEFAULT_ORG, second, &moved).await;

    let who = agent(DEFAULT_ORG);
    let new = h.history(&who, json!({ "symbol": "change", "path": "src/new.rs" })).await;
    assert_eq!(told(&new).iter().map(|(t, _)| *t).collect::<Vec<_>>(), [second], "{new}");
    assert_eq!(new["possible_moves"][0]["from"]["path"], "src/old.rs", "{new}");
    assert_eq!(new["possible_moves"][0]["to"]["path"], "src/new.rs");
    let old = h.history(&who, json!({ "symbol": "change", "path": "src/old.rs" })).await;
    let mut tasks: Vec<i64> = told(&old).iter().map(|(t, _)| *t).collect();
    tasks.sort_unstable();
    assert_eq!(tasks, [first, second], "{old}");
}

#[tokio::test]
async fn each_bound_takes_its_path() {
    let h = H::new().await;
    let who = agent(DEFAULT_ORG);
    let t = h.task(DEFAULT_ORG, "bounds").await;

    // Over 250 symbols: one whole-file link per file.
    let many: String = (0..300).map(|i| format!("pub fn f{i}() {{}}\n")).collect();
    let commit = h.repo.commit(&[("src/many.rs", Some(&many))]);
    assert_eq!(h.record(DEFAULT_ORG, t, &commit).await["links"], 1);
    let got = h.history(&who, json!({ "path": "src/many.rs" })).await;
    assert_eq!(told(&got)[0].1, ["-:added:file"], "{got}");

    // Over 1 MiB: the file is linked whole, the one beside it by symbol.
    let big = format!("pub fn big() {{}}\n// {}\n", "x".repeat(1024 * 1024));
    let commit = h.repo.commit(&[("src/big.rs", Some(&big)), ("src/small.rs", Some("pub fn small() {}\n"))]);
    h.record(DEFAULT_ORG, t, &commit).await;
    let got = h.history(&who, json!({ "path": "src/big.rs" })).await;
    assert_eq!(told(&got)[0].1, ["-:added:file"], "{got}");
    let got = h.history(&who, json!({ "symbol": "small" })).await;
    assert!(told(&got)[0].1[0].ends_with("small:added:symbol"), "{got}");

    // Over 500 files: skipped, named, and not tried again on its own.
    let names: Vec<String> = (0..501).map(|i| format!("data/{i}.txt")).collect();
    let files: Vec<(&str, Option<&str>)> = names.iter().map(|n| (n.as_str(), Some("x\n"))).collect();
    let commit = h.repo.commit(&files);
    assert_eq!(h.record(DEFAULT_ORG, t, &commit).await["reason"], "merge_too_large");
    let again = record_pending(&h.hub, DEFAULT_ORG, None).await.unwrap();
    assert_eq!(again["merges"], json!([]));

    let doctor = h.ok(&human(), "system_doctor", json!({})).await.to_string();
    assert!(doctor.contains("code_links") && doctor.contains("merge_too_large 1"), "{doctor}");

    // More than 20 tasks: the total is told and the rest cut.
    h.repo.commit(&[("src/hot.rs", Some("pub fn hot() -> u32 {\n    0\n}\n"))]);
    for i in 1..=22 {
        let commit =
            h.repo.commit(&[("src/hot.rs", Some(&format!("pub fn hot() -> u32 {{\n    {i}\n}}\n")))]);
        let t = h.task(DEFAULT_ORG, &format!("hot {i}")).await;
        h.record(DEFAULT_ORG, t, &commit).await;
    }
    let got = h.history(&who, json!({ "symbol": "hot", "limit": 99 })).await;
    assert_eq!(got["changes"].as_array().unwrap().len(), 20);
    assert_eq!((&got["total"], &got["truncated"]), (&json!(22), &json!(true)));
}

#[tokio::test]
async fn a_full_graph_skips_the_whole_merge() {
    let h = H::with(|c| c.graph_max_live_edges_per_node = 2).await;
    let t = h.task(DEFAULT_ORG, "no room").await;
    let commit = h.repo.commit(&[("src/lib.rs", Some("pub fn a() {}\npub fn b() {}\npub fn c() {}\n"))]);
    let got = h.record(DEFAULT_ORG, t, &commit).await;
    assert_eq!((&got["outcome"], &got["reason"]), (&json!("skipped"), &json!("graph_quota")), "{got}");
    assert_eq!(h.links(DEFAULT_ORG), 0);
}

#[tokio::test]
async fn full_code_links_leave_room_for_a_dependency() {
    let h = H::with(|c| c.graph_max_live_edges_per_node = 4).await;
    let (t, other) = (h.task(DEFAULT_ORG, "umbrella").await, h.task(DEFAULT_ORG, "blocker").await);
    let first = h.repo.commit(&[("src/a.rs", Some("pub fn a() {}\npub fn b() {}\n"))]);
    let second = h.repo.commit(&[("src/b.rs", Some("pub fn c() {}\npub fn d() {}\n"))]);
    assert_eq!(h.record(DEFAULT_ORG, t, &first).await["links"], 2);
    // Code links stop at half the allowance; the merge past it is skipped whole.
    assert_eq!(h.record(DEFAULT_ORG, t, &second).await["reason"], "graph_quota");
    assert_eq!(h.links(DEFAULT_ORG), 2);
    let depends = json!({ "task_id": t, "depends_on_task_id": other });
    h.ok(&agent(DEFAULT_ORG), "dependency_add", depends).await;
}

#[tokio::test]
async fn a_merge_the_database_refuses_does_not_hold_up_the_next() {
    let h = H::new().await;
    let t = h.task(DEFAULT_ORG, "refused").await;
    let bad = h.repo.commit(&[("src/a.rs", Some("pub fn a() {}\n"))]);
    let good = h.repo.commit(&[("src/b.rs", Some("pub fn b() {}\n"))]);
    let run = |sql: String| h.hub.db().write(move |tx| Ok(tx.execute_batch(&sql)?)).unwrap();
    run(format!(
        "CREATE TRIGGER refuse BEFORE INSERT ON graph_edges WHEN NEW.assertion_scope = 'commit:{bad}'
         BEGIN SELECT RAISE(ABORT, 'refused'); END;"
    ));
    h.queue(DEFAULT_ORG, t, &bad);
    h.queue(DEFAULT_ORG, t, &good);
    let out = record_pending(&h.hub, DEFAULT_ORG, None).await.unwrap();
    let said: Vec<_> =
        out["merges"].as_array().unwrap().iter().map(|m| (&m["outcome"], &m["reason"])).collect();
    assert_eq!(said, [(&json!("skipped"), &json!("write_failed")), (&json!("recorded"), &Value::Null)]);

    run("DROP TRIGGER refuse;".into());
    let out = record_pending(&h.hub, DEFAULT_ORG, None).await.unwrap();
    assert_eq!(
        (&out["merges"][0]["commit"], &out["merges"][0]["outcome"]),
        (&json!(bad), &json!("recorded"))
    );
}

#[tokio::test]
async fn a_withdrawn_match_stays_withdrawn() {
    let h = H::new().await;
    h.repo.commit(&[("src/lib.rs", Some(BEFORE))]);
    let merge = h.repo.commit(&[("src/lib.rs", Some(AFTER))]);
    let t = h.task(DEFAULT_ORG, "wrong match").await;
    h.record(DEFAULT_ORG, t, &merge).await;
    assert_eq!(h.links(DEFAULT_ORG), 1);

    let params = json!({ "task_id": t, "commit": merge, "reason": "another task did this" });
    let e = h.act(&agent(DEFAULT_ORG), "code_links_withdraw", params.clone()).await.unwrap_err();
    assert_eq!(h.links(DEFAULT_ORG), 1, "{e:?}");
    let out = h.act(&human(), "code_links_withdraw", params.clone()).await.unwrap();
    assert_eq!((&out["links_closed"], &out["already_withdrawn"]), (&json!(1), &json!(false)));

    // Neither the same merge arriving again nor an operator's retry restores it.
    h.queue(DEFAULT_ORG, t, &merge);
    record_pending(&h.hub, DEFAULT_ORG, None).await.unwrap();
    let out = h.act(&human(), "code_links_retry", json!({ "task_id": t })).await.unwrap();
    assert_eq!(out["merges"], json!([]));
    assert_eq!(h.links(DEFAULT_ORG), 0);
    let got = h.history(&agent(DEFAULT_ORG), json!({ "symbol": "change" })).await;
    assert_eq!(got["total"], 0, "{got}");
    let out = h.act(&human(), "code_links_withdraw", params).await.unwrap();
    assert_eq!(out["already_withdrawn"], true);
}

// --- the forge -----------------------------------------------------------------------

#[tokio::test]
async fn a_merge_no_local_repository_holds_is_read_from_the_forge() {
    let h = H::new().await;
    let t = h.task(DEFAULT_ORG, "remote").await;
    let (merge, parent) = ("a".repeat(40), "b".repeat(40));
    let file = |text: &str| {
        json!({ "type": "file", "encoding": "base64", "size": text.len(),
                "content": base64::engine::general_purpose::STANDARD.encode(text) })
    };
    h.mock.lock().unwrap().broken = true;
    assert_eq!(h.record(DEFAULT_ORG, t, &merge).await["reason"], "forge_error");
    {
        let mut m = h.mock.lock().unwrap();
        m.broken = false;
        m.answers.insert(
            format!("commits/{merge}?per_page=100&page=1"),
            json!({ "sha": merge, "parents": [{ "sha": parent }],
                    "commit": { "committer": { "date": "2026-02-01T00:00:00Z" } },
                    "files": [{ "filename": "src/lib.rs", "status": "modified" }] }),
        );
        m.answers.insert(format!("contents/src/lib.rs?ref={parent}"), file(BEFORE));
        m.answers.insert(format!("contents/src/lib.rs?ref={merge}"), file(AFTER));
    }
    // A failure that may pass is tried again without an operator.
    let again = record_pending(&h.hub, DEFAULT_ORG, None).await.unwrap();
    assert_eq!(again["merges"][0]["outcome"], "recorded", "{again}");
    let got = h.history(&agent(DEFAULT_ORG), json!({ "symbol": "change" })).await;
    assert_eq!(got["changes"][0]["evidence"], "forge", "{got}");
    assert!(told(&got)[0].1[0].ends_with("change:modified:symbol"), "{got}");
}

/// The forge's record of `sha`, a commit of `repo`.
fn forge_commit(repo: &Repo, sha: &str) -> Value {
    let of = |f: &str| repo.git(&["show", "-s", &format!("--format={f}"), sha]);
    let parents: Vec<Value> = of("%P").split_whitespace().map(|p| json!({ "sha": p })).collect();
    json!({ "sha": sha, "parents": parents, "commit": {
        "author": { "name": of("%an"), "email": of("%ae"), "date": of("%aI") },
        "committer": { "date": of("%cI") },
        "message": of("%B"),
    } })
}

/// A pull request of two commits landed by rebase: both are its change,
/// whether the files come from a local repository or the forge.
#[tokio::test]
async fn a_rebased_pull_request_is_linked_from_its_first_commit() {
    for local in [true, false] {
        let h = H::new().await;
        let base = h.repo.commit(&[("src/a.rs", Some("pub fn a() -> u32 {\n    1\n}\n"))]);
        h.repo.git(&["checkout", "-q", "-b", "feature"]);
        let (a2, b1) = ("pub fn a() -> u32 {\n    2\n}\n", "pub fn b() {}\n");
        let own = [h.repo.commit(&[("src/a.rs", Some(a2))]), h.repo.commit(&[("src/b.rs", Some(b1))])];
        h.repo.git(&["checkout", "-q", "main"]);
        let onto = h.repo.commit(&[("src/other.rs", Some("pub fn other() {}\n"))]);
        h.repo.git(&["cherry-pick", &own[0], &own[1]]);
        let (last, first) = (h.repo.git(&["rev-parse", "HEAD"]), h.repo.git(&["rev-parse", "HEAD~1"]));
        {
            let mut m = h.mock.lock().unwrap();
            let commits = |all: &[&String]| all.iter().map(|s| forge_commit(&h.repo, s)).collect::<Value>();
            m.answers.insert("pulls/1/commits?per_page=100&page=1".into(), commits(&[&own[0], &own[1]]));
            m.answers.insert(
                format!("commits?sha={last}&per_page=100&page=1"),
                commits(&[&last, &first, &onto, &base]),
            );
            if !local {
                let mut head = forge_commit(&h.repo, &last);
                head["files"] = json!([{ "filename": "src/b.rs", "status": "added" }]);
                m.answers.insert(format!("commits/{last}?per_page=100&page=1"), head);
                m.answers.insert(
                    format!("compare/{onto}...{last}?per_page=1"),
                    json!({ "files": [{ "filename": "src/a.rs", "status": "modified" },
                                      { "filename": "src/b.rs", "status": "added" }] }),
                );
                for (path, at) in [("src/a.rs", &onto), ("src/a.rs", &last), ("src/b.rs", &last)] {
                    let text = h.repo.git(&["show", &format!("{at}:{path}")]);
                    m.answers.insert(
                        format!("contents/{path}?ref={at}"),
                        json!({ "type": "file", "encoding": "base64", "size": text.len(),
                                "content": base64::engine::general_purpose::STANDARD.encode(text) }),
                    );
                }
            }
        }
        if !local {
            std::fs::rename(&h.repo.0, h.dir.path().join("elsewhere")).unwrap();
        }
        let t = h.task(DEFAULT_ORG, "rebased").await;
        let got = h.record(DEFAULT_ORG, t, &last).await;
        assert_eq!(got["outcome"], "recorded", "local {local}: {got}");
        for (symbol, change) in [("a", "modified"), ("b", "added")] {
            let got = h.history(&agent(DEFAULT_ORG), json!({ "symbol": symbol })).await;
            assert_eq!(got["total"], 1, "local {local}: {got}");
            assert_eq!(got["changes"][0]["code"][0]["change"], change, "local {local}: {got}");
            assert_eq!(got["changes"][0]["commit"], json!(last));
        }
        // What was on the branch before is not the pull request's.
        assert_eq!(h.history(&agent(DEFAULT_ORG), json!({ "symbol": "other" })).await["total"], 0);
    }
}

/// While the forge fails, a merge waits to learn whether it was rebased; the
/// last attempt reads the last commit alone.
#[tokio::test]
async fn a_failing_forge_delays_a_local_merge_but_never_loses_it() {
    let h = H::new().await;
    h.repo.commit(&[("src/lib.rs", Some(BEFORE))]);
    let merge = h.repo.commit(&[("src/lib.rs", Some(AFTER))]);
    let t = h.task(DEFAULT_ORG, "waits").await;
    h.mock.lock().unwrap().broken = true;
    assert_eq!(h.record(DEFAULT_ORG, t, &merge).await["reason"], "forge_error");
    for want in ["skipped", "recorded"] {
        let out = record_pending(&h.hub, DEFAULT_ORG, None).await.unwrap();
        assert_eq!(out["merges"][0]["outcome"], want, "{out}");
    }
}

fn forge_file_blob(text: &str) -> Value {
    json!({
        "type": "file",
        "encoding": "base64",
        "size": text.len(),
        "content": base64::engine::general_purpose::STANDARD.encode(text),
    })
}

fn forge_commit_page(merge: &str, parent: &str, files: Vec<Value>) -> Value {
    json!({
        "sha": merge,
        "parents": [{ "sha": parent }],
        "commit": { "committer": { "date": "2026-02-02T00:00:00Z" } },
        "files": files,
    })
}

#[tokio::test]
async fn a_two_page_forge_commit_records_every_file_once() {
    let h = H::new().await;
    let t = h.task(DEFAULT_ORG, "two-page forge merge").await;
    let (merge, parent) = ("1".repeat(40), "2".repeat(40));

    let mut expected_paths = BTreeSet::new();
    let mut page1_files = Vec::with_capacity(100);
    page1_files.push(json!({ "filename": "src/page1.rs", "status": "modified" }));
    expected_paths.insert("src/page1.rs".to_string());
    for i in 1..100 {
        let path = format!("docs/p1_{i:03}.txt");
        page1_files.push(json!({ "filename": path, "status": "added" }));
        expected_paths.insert(path);
    }
    assert_eq!(page1_files.len(), 100);

    let mut page2_files = Vec::with_capacity(25);
    page2_files.push(json!({ "filename": "src/page2.rs", "status": "added" }));
    expected_paths.insert("src/page2.rs".to_string());
    for i in 1..25 {
        let path = format!("docs/p2_{i:03}.txt");
        page2_files.push(json!({ "filename": path, "status": "added" }));
        expected_paths.insert(path);
    }
    assert_eq!(page2_files.len(), 25);
    assert_eq!(expected_paths.len(), 125);

    let page2_rs = "pub fn from_page_two() -> u32 {\n    2\n}\n";
    {
        let mut m = h.mock.lock().unwrap();
        m.answers.insert(
            format!("commits/{merge}?per_page=100&page=1"),
            forge_commit_page(&merge, &parent, page1_files),
        );
        m.answers.insert(
            format!("commits/{merge}?per_page=100&page=2"),
            forge_commit_page(&merge, &parent, page2_files),
        );
        m.answers.insert(format!("contents/src/page1.rs?ref={parent}"), forge_file_blob(BEFORE));
        m.answers.insert(format!("contents/src/page1.rs?ref={merge}"), forge_file_blob(AFTER));
        m.answers.insert(format!("contents/src/page2.rs?ref={merge}"), forge_file_blob(page2_rs));
    }

    let recorded = h.record(DEFAULT_ORG, t, &merge).await;
    assert_eq!((&recorded["outcome"], &recorded["links"]), (&json!("recorded"), &json!(125)), "{recorded}");
    assert_eq!(h.links(DEFAULT_ORG), 125);

    // Page 1 and page 2 were both fetched once; page 3 was never requested;
    // added page-2 code fetched only the merge ref (never parent).
    let seen = h.mock.lock().unwrap().seen.clone();
    let p1_req = format!("commits/{merge}?per_page=100&page=1");
    let p2_req = format!("commits/{merge}?per_page=100&page=2");
    assert_eq!(seen.iter().filter(|r| r.as_str() == p1_req).count(), 1, "{seen:?}");
    assert_eq!(seen.iter().filter(|r| r.as_str() == p2_req).count(), 1, "{seen:?}");
    assert!(!seen.iter().any(|r| r.contains("page=3")), "unexpected page 3 request: {seen:?}");
    assert!(seen.contains(&format!("contents/src/page1.rs?ref={parent}")), "{seen:?}");
    assert!(seen.contains(&format!("contents/src/page1.rs?ref={merge}")), "{seen:?}");
    assert!(seen.contains(&format!("contents/src/page2.rs?ref={merge}")), "{seen:?}");
    assert!(!seen.contains(&format!("contents/src/page2.rs?ref={parent}")), "{seen:?}");

    // Every file across both pages was recorded exactly once: zero duplicates, zero drops.
    let scope = format!("commit:{merge}");
    let recorded_paths: Vec<String> = h
        .hub
        .db()
        .read(move |c| {
            let mut stmt = c.prepare(
                "SELECT json_extract(n.meta_json, '$.path')
                 FROM graph_edges e
                 JOIN graph_nodes n ON n.id = e.dst_id
                 WHERE e.org_id = 'default'
                   AND e.kind = 'changes'
                   AND e.assertion_scope = ?1
                   AND e.valid_to IS NULL",
            )?;
            let rows = stmt.query_map([scope], |r| r.get::<_, String>(0))?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        })
        .unwrap();
    assert_eq!(recorded_paths.len(), 125);
    let unique_paths: BTreeSet<String> = recorded_paths.into_iter().collect();
    assert_eq!(unique_paths.len(), 125);
    assert_eq!(unique_paths, expected_paths);

    // Ledger fold and recorded event metadata match the two-page merge.
    let recs = h.hub.db().read(|c| merge_records(c, DEFAULT_ORG, Some(t))).unwrap();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].state, MergeState::Recorded);
    assert_eq!((recs[0].symbols, recs[0].whole_file), (125, 123));

    // Symbol and file history work for files from both page 1 and page 2.
    let who = agent(DEFAULT_ORG);
    let p1_sym = h.history(&who, json!({ "symbol": "change", "path": "src/page1.rs" })).await;
    assert_eq!(p1_sym["changes"][0]["evidence"], "forge", "{p1_sym}");
    assert!(told(&p1_sym)[0].1[0].ends_with("change:modified:symbol"), "{p1_sym}");

    let p2_sym = h.history(&who, json!({ "symbol": "from_page_two", "path": "src/page2.rs" })).await;
    assert_eq!(p2_sym["changes"][0]["evidence"], "forge", "{p2_sym}");
    assert!(told(&p2_sym)[0].1[0].ends_with("from_page_two:added:symbol"), "{p2_sym}");

    let p1_tail = h.history(&who, json!({ "path": "docs/p1_099.txt" })).await;
    assert_eq!(p1_tail["changes"][0]["evidence"], "forge", "{p1_tail}");
    assert_eq!(told(&p1_tail)[0].1, ["-:added:file"], "{p1_tail}");

    let p2_tail = h.history(&who, json!({ "path": "docs/p2_024.txt" })).await;
    assert_eq!(p2_tail["changes"][0]["evidence"], "forge", "{p2_tail}");
    assert_eq!(told(&p2_tail)[0].1, ["-:added:file"], "{p2_tail}");

    // Re-queueing the recorded merge writes nothing new.
    h.queue(DEFAULT_ORG, t, &merge);
    record_pending(&h.hub, DEFAULT_ORG, None).await.unwrap();
    assert_eq!(h.links(DEFAULT_ORG), 125);
}

#[tokio::test]
async fn a_forge_commit_over_the_file_limit_is_skipped_as_merge_too_large() {
    let h = H::new().await;
    let t = h.task(DEFAULT_ORG, "oversized forge merge").await;
    let (merge_501, parent) = ("3".repeat(40), "4".repeat(40));

    // Exact overflow: 5 full pages (500 files) + 1 file on page 6 = MAX_FILES_PER_MERGE + 1.
    let full_pages = MAX_FILES_PER_MERGE / 100;
    assert_eq!(full_pages * 100, MAX_FILES_PER_MERGE);
    {
        let mut m = h.mock.lock().unwrap();
        for page in 1..=full_pages {
            let files: Vec<Value> = (0..100)
                .map(|i| {
                    let filename = if page == 1 && i == 0 {
                        "src/first.rs".to_string()
                    } else {
                        format!("docs/p{page}_{i:03}.txt")
                    };
                    json!({ "filename": filename, "status": "added" })
                })
                .collect();
            m.answers.insert(
                format!("commits/{merge_501}?per_page=100&page={page}"),
                forge_commit_page(&merge_501, &parent, files),
            );
        }
        m.answers.insert(
            format!("commits/{merge_501}?per_page=100&page={}", full_pages + 1),
            forge_commit_page(
                &merge_501,
                &parent,
                vec![json!({ "filename": "docs/overflow.txt", "status": "added" })],
            ),
        );
        m.answers
            .insert(format!("contents/src/first.rs?ref={merge_501}"), forge_file_blob("pub fn first() {}\n"));
    }

    let skipped = h.record(DEFAULT_ORG, t, &merge_501).await;
    assert_eq!(
        (&skipped["outcome"], &skipped["reason"]),
        (&json!("skipped"), &json!("merge_too_large")),
        "{skipped}"
    );

    // The pull request's commits were asked for once (was it rebased?), pages
    // 1..=6 were read, and no file contents were fetched.
    const PULL_COMMITS: &str = "pulls/1/commits?per_page=100&page=1";
    let seen = h.mock.lock().unwrap().seen.clone();
    let expected_pages: Vec<String> = std::iter::once(PULL_COMMITS.to_string())
        .chain((1..=full_pages + 1).map(|p| format!("commits/{merge_501}?per_page=100&page={p}")))
        .collect();
    assert_eq!(seen, expected_pages, "expected only commit listings: {seen:?}");

    // Zero partial links, zero code_symbol nodes, zero changes_recorded events.
    assert_eq!(h.links(DEFAULT_ORG), 0);
    assert_eq!(h.count("SELECT count(*) FROM graph_nodes WHERE kind = 'code_symbol'"), 0);
    assert_eq!(h.count("SELECT count(*) FROM event_log WHERE channel = 'agent.code.changes_recorded'"), 0);
    assert_eq!(h.count("SELECT count(*) FROM event_log WHERE channel = 'agent.code.changes_skipped'"), 1);

    let recs = h.hub.db().read(|c| merge_records(c, DEFAULT_ORG, Some(t))).unwrap();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].state, MergeState::Skipped);
    assert_eq!(recs[0].reason.as_deref(), Some("merge_too_large"));
    assert_eq!((recs[0].attempts, recs[0].symbols), (1, 0));

    // A permanent skip is not retried automatically.
    let again = record_pending(&h.hub, DEFAULT_ORG, None).await.unwrap();
    assert_eq!(again["merges"], json!([]));

    // Early stop: when page 6 is also a full 100-file page and page 7 exists,
    // pagination stops at page 6 without requesting page 7 or any file contents.
    let merge_700 = "5".repeat(40);
    {
        let mut m = h.mock.lock().unwrap();
        m.seen.clear();
        for page in 1..=(full_pages + 2) {
            let files: Vec<Value> = (0..100)
                .map(|i| json!({ "filename": format!("docs/big_p{page}_{i:03}.txt"), "status": "added" }))
                .collect();
            m.answers.insert(
                format!("commits/{merge_700}?per_page=100&page={page}"),
                forge_commit_page(&merge_700, &parent, files),
            );
        }
    }

    let skipped_big = h.record(DEFAULT_ORG, t, &merge_700).await;
    assert_eq!(
        (&skipped_big["outcome"], &skipped_big["reason"]),
        (&json!("skipped"), &json!("merge_too_large")),
        "{skipped_big}"
    );
    let seen_big = h.mock.lock().unwrap().seen.clone();
    let expected_big: Vec<String> = std::iter::once(PULL_COMMITS.to_string())
        .chain((1..=full_pages + 1).map(|p| format!("commits/{merge_700}?per_page=100&page={p}")))
        .collect();
    assert_eq!(seen_big, expected_big, "should stop at page 6 and never fetch page 7: {seen_big:?}");
    assert_eq!(h.links(DEFAULT_ORG), 0);
    assert_eq!(h.count("SELECT count(*) FROM graph_nodes WHERE kind = 'code_symbol'"), 0);
    assert_eq!(h.count("SELECT count(*) FROM event_log WHERE channel = 'agent.code.changes_recorded'"), 0);

    let doctor = h.ok(&human(), "system_doctor", json!({})).await.to_string();
    assert!(doctor.contains("merge_too_large 2"), "{doctor}");
}

// --- reading ---------------------------------------------------------------------------

#[tokio::test]
async fn vault_notes_that_name_the_code_are_listed_for_those_who_may_read_them() {
    let h = H::with(|cfg| cfg.vault_path = Some(cfg.workspace.clone().unwrap().join("../vault"))).await;
    let vault = h.dir.path().join("vault");
    for (path, text) in [
        ("Wiki/Design.md", "# Design\n\n`Change()` in src/lib.rs counts.\n"),
        ("Wiki/Loose.md", "Call `change()` less.\n"),
        ("Wiki/Prose.md", "A change of plan, and `change` alone is a word.\n"),
        ("Inbox/Captured.md", "Do `change()` now.\n"),
        (".hidden/Secret.md", "`change()`\n"),
    ] {
        let at = vault.join(path);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, text).unwrap();
    }
    h.repo.commit(&[("src/lib.rs", Some(BEFORE))]);
    let merge = h.repo.commit(&[("src/lib.rs", Some(AFTER))]);
    let t = h.task(DEFAULT_ORG, "noted").await;
    h.record(DEFAULT_ORG, t, &merge).await;

    let ask = json!({ "symbol": "change" });
    let got = h.history(&human(), ask.clone()).await;
    let notes = &got["vault_notes"];
    let found: Vec<(&str, &str, i64)> = notes["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| (n["path"].as_str().unwrap(), n["match"].as_str().unwrap(), n["line_no"].as_i64().unwrap()))
        .collect();
    assert_eq!(
        found,
        [
            ("Wiki/Design.md", "named", 3),
            ("Inbox/Captured.md", "candidate", 1),
            ("Wiki/Loose.md", "candidate", 1)
        ],
        "{got}"
    );
    assert_eq!((&notes["total"], &notes["truncated"]), (&json!(3), &json!(false)));
    assert_eq!(notes["items"][1]["trust"]["level"], "untrusted");

    let one = h.history(&human(), json!({ "symbol": "change", "limit": 1 })).await;
    assert_eq!((&one["vault_notes"]["total"], &one["vault_notes"]["truncated"]), (&json!(3), &json!(true)));
    // A page is found by the path it names, too.
    std::fs::write(vault.join("Wiki/File.md"), "See `src/lib.rs`.\n").unwrap();
    let file = h.history(&human(), json!({ "path": "src/lib.rs" })).await;
    assert_eq!(file["vault_notes"]["items"][0]["path"], "Wiki/File.md", "{file}");

    // The vault is the default organization's.
    let theirs = h.history(&agent(ORG_B), ask.clone()).await;
    assert!(theirs.get("vault_notes").is_none(), "{theirs}");
    // A vault that is gone does not take the history with it.
    std::fs::remove_dir_all(&vault).unwrap();
    let gone = h.history(&human(), ask).await;
    assert_eq!(gone["total"], 1);
    assert!(gone["vault_notes"]["unavailable"].is_string(), "{gone}");
}

#[tokio::test]
async fn two_organizations_on_one_repository_see_only_their_own_links() {
    let h = H::new().await;
    h.repo.commit(&[("src/lib.rs", Some(BEFORE))]);
    let merge = h.repo.commit(&[("src/lib.rs", Some(AFTER))]);
    let (a, b) = (h.task(DEFAULT_ORG, "ours").await, h.task(ORG_B, "theirs").await);
    h.record(DEFAULT_ORG, a, &merge).await;

    // The other organization has no repository and no token of its own, so
    // nothing is read for it from this one's.
    assert_eq!(h.record(ORG_B, b, &merge).await["reason"], "commit_unavailable");
    let got = h.history(&agent(ORG_B), json!({ "symbol": "change" })).await;
    assert_eq!((&got["total"], &got["matched_total"]), (&json!(0), &json!(0)), "{got}");
    assert!(got["recording_since"].is_null());

    // A link to the first organization's repository gives nothing either.
    let theirs = h.dir.path().join("ws-b/repo");
    std::os::unix::fs::symlink(&h.repo.0, &theirs).unwrap();
    record_pending(&h.hub, ORG_B, None).await.unwrap();
    assert_eq!(h.links(ORG_B), 0);
    std::fs::remove_file(&theirs).unwrap();

    h.repo.git(&["clone", "-q", "--no-hardlinks", ".", theirs.to_str().unwrap()]);
    record_pending(&h.hub, ORG_B, Some(Retry { task_id: None })).await.unwrap();
    for (org, task) in [(DEFAULT_ORG, a), (ORG_B, b)] {
        let got = h.history(&agent(org), json!({ "symbol": "change" })).await;
        assert_eq!(told(&got).iter().map(|(t, _)| *t).collect::<Vec<_>>(), [task], "{org}: {got}");
    }
    // Outside the default organization the ledger carries ids and counts only.
    let leaked = h.count(
        "SELECT count(*) FROM event_log WHERE org_id = 'org-b' AND channel LIKE 'agent.code.changes_%'
           AND (payload LIKE '%lib.rs%' OR payload LIKE '%example/repo%')",
    );
    assert_eq!(leaked, 0);
}

#[tokio::test]
async fn notes_are_found_by_name_and_a_private_one_changes_nothing_for_others() {
    let h = H::new().await;
    h.repo.commit(&[("src/lib.rs", Some(BEFORE))]);
    let merge = h.repo.commit(&[("src/lib.rs", Some(AFTER))]);
    let t = h.task(DEFAULT_ORG, "noted").await;
    h.record(DEFAULT_ORG, t, &merge).await;
    let (me, other) =
        (agent(DEFAULT_ORG), caller("builder-2", ActorKind::Agent, Profile::Developer, DEFAULT_ORG));
    for (title, content) in [
        ("sure", "The answer in src/lib.rs comes from `change()`."),
        ("unsure", "Call `change()` less often."),
        ("prose", "Please `change` the wording."),
    ] {
        h.ok(&me, "memory_save", json!({ "title": title, "content": content })).await;
    }
    let ask = json!({ "symbol": "change" });
    let before = h.history(&other, ask.clone()).await;
    let mut found: Vec<(&str, &str)> = before["notes"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| (n["title"].as_str().unwrap(), n["match"].as_str().unwrap()))
        .collect();
    found.sort_unstable();
    assert_eq!(found, [("sure", "named"), ("unsure", "candidate")], "{before}");
    assert_eq!(before["notes"]["total"], 2);

    let private = json!({ "title": "mine", "content": "`change()` hides a secret", "visibility": "private" });
    h.ok(&human(), "memory_save", private).await;
    assert_eq!(h.history(&other, ask.clone()).await, before);
    assert_eq!(h.history(&human(), ask).await["notes"]["total"], 3);
}

#[tokio::test]
async fn facts_the_caller_cannot_see_take_no_place_from_those_they_can() {
    let h = H::new().await;
    h.repo.commit(&[("src/lib.rs", Some(BEFORE))]);
    let merge = h.repo.commit(&[("src/lib.rs", Some(AFTER))]);
    let t = h.task(DEFAULT_ORG, "stated").await;
    h.record(DEFAULT_ORG, t, &merge).await;
    let content = "---\nclass: Service\ntitle: Gateway\ndepends_on_service:\n  - Postgres\n  - Redis\n---\n\n\
                   `change()` decides the backend.\n";
    let note = h.ok(&human(), "memory_save", json!({ "title": "Gateway", "content": content })).await;
    let ingest = json!({ "source": "memory", "source_ids": [note["id"]] });
    let episode = h.ok(&human(), "kg_ingest", ingest).await["results"][0]["episode_id"].clone();
    let episode = episode.as_str().unwrap().to_string();

    let who = agent(DEFAULT_ORG);
    let ask = json!({ "symbol": "change" });
    let before = h.history(&who, ask.clone()).await["facts"].clone();
    assert_eq!((&before["total"], &before["truncated"]), (&json!(2), &json!(false)), "{before}");

    // Facts about another person's private entity, all read before the two above.
    let hide = |from: i64, to: i64| {
        let episode = episode.clone();
        h.hub
            .db()
            .write(move |tx| {
                let at = "2026-01-01T00:00:00+00:00";
                tx.execute(
                    "INSERT INTO graph_nodes (id, org_id, kind, external_id, visibility, owner_type, owner_id,
                         asserted_by, asserted_by_kind, source_kind, source_ref, created_at, updated_at, class_id)
                     VALUES ('hidden', 'default', 'entity', 'Service:hidden', 'private', 'agent', 'builder-9',
                         'builder-9', 'agent', 'tool', 'test', ?1, ?1, 'Service') ON CONFLICT (id) DO NOTHING",
                    [at],
                )?;
                for i in from..to {
                    let id = format!("0-{i:05}");
                    tx.execute(
                        "INSERT INTO kg_literals (id, org_id, node_id, predicate_id, value_json, valid_from, confidence,
                             state, asserted_by, asserted_by_kind, source_kind, source_ref, created_at, updated_at)
                         VALUES (?1, 'default', 'hidden', 'diagram_url', '\"x\"', ?2, 1.0,
                             'active', 'builder-9', 'agent', 'tool', 'test', ?2, ?2)",
                        [id.as_str(), at],
                    )?;
                    tx.execute(
                        "INSERT INTO graph_edge_sources (id, org_id, literal_id, episode_id, extractor,
                             extractor_version, confidence, created_at)
                         VALUES (?1, 'default', ?1, ?2, 'structural', '1', 1.0, ?3)",
                        [id.as_str(), &episode, at],
                    )?;
                }
                Ok(())
            })
            .unwrap();
    };
    hide(0, 600);
    assert_eq!(h.history(&who, ask.clone()).await["facts"], before);

    // Past the row bound the answer says it is incomplete.
    hide(600, 5000);
    let got = h.history(&who, ask).await["facts"].clone();
    assert_eq!((&got["total"], &got["truncated"]), (&json!(0), &json!(true)), "{got}");
}

#[tokio::test]
async fn the_context_pack_adds_the_history_of_code_the_task_names() {
    let h = H::new().await;
    h.repo.commit(&[("src/lib.rs", Some(BEFORE))]);
    let merge = h.repo.commit(&[("src/lib.rs", Some(AFTER))]);
    let t = h.task(DEFAULT_ORG, "made it two").await;
    h.record(DEFAULT_ORG, t, &merge).await;
    let who = agent(DEFAULT_ORG);
    let next = h.task(DEFAULT_ORG, "Speed up `change()`").await;
    let pack = h.ok(&who, "context_pack", json!({ "task_id": next, "budget": 2000 })).await;
    assert_eq!(pack["code_history"][0]["changes"][0]["task"]["id"], t, "{pack}");
    assert!(pack["tokens_used"].as_i64().unwrap() <= 2000);
    let small = h.ok(&who, "context_pack", json!({ "task_id": next, "budget": 20 })).await;
    assert!(small["code_history"].is_null(), "{small}");
    assert!(small["tokens_used"].as_i64().unwrap() <= 20);
}

#[tokio::test]
async fn traversals_answer_the_same_before_and_after_links_exist() {
    let h = H::new().await;
    let who = agent(DEFAULT_ORG);
    let (a, b) = (h.task(DEFAULT_ORG, "first").await, h.task(DEFAULT_ORG, "second").await);
    h.ok(&who, "dependency_add", json!({ "task_id": b, "depends_on_task_id": a })).await;
    let node = |id: i64| {
        h.hub
            .db()
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT id FROM graph_nodes WHERE kind = 'task' AND external_id = ?1",
                    [id.to_string()],
                    |r| r.get::<_, String>(0),
                )?)
            })
            .unwrap()
    };
    let (na, nb) = (node(a), node(b));
    let asks = [
        ("graph_neighbors", json!({ "node_id": nb })),
        ("graph_neighbors", json!({ "node_id": na, "limit": 1 })),
        ("graph_traverse", json!({ "seed_ids": [nb], "max_hops": 3 })),
        ("graph_shortest_path", json!({ "from_id": nb, "to_id": na })),
        ("graph_expand", json!({ "seeds": [{ "node_id": nb, "weight": 1.0 }] })),
    ];
    let mut before = Vec::new();
    for (tool, args) in &asks {
        before.push(h.ok(&who, tool, args.clone()).await);
    }
    h.repo.commit(&[("src/lib.rs", Some(BEFORE))]);
    let merge = h.repo.commit(&[("src/lib.rs", Some(AFTER))]);
    h.record(DEFAULT_ORG, a, &merge).await;
    h.record(DEFAULT_ORG, b, &merge).await;
    assert_eq!(h.links(DEFAULT_ORG), 2);
    for ((tool, args), was) in asks.iter().zip(before) {
        assert_eq!(h.ok(&who, tool, args.clone()).await, was, "{tool}");
    }
    let named = h.ok(&who, "graph_neighbors", json!({ "node_id": nb, "edge_kinds": ["changes"] })).await;
    assert!(named.to_string().contains("code_symbol"), "{named}");
}
