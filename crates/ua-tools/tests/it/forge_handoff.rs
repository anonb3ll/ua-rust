//! Pull requests merged on the forge link to a sealed, cited handoff
//! (`docs/artifact-handoff.md`, task #3221): the hub resolves the task from
//! the pull-request link, writes one `agent.github.pr_merged` row for every
//! resolved merge, freezes the cited binding with `forge` evidence, and
//! issues a `ua.handoff.v2` receipt. Governed calls only.

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, PrincipalKind, Profile, UaError, identity::Transport};
use ua_tools::families::github::{WebhookDelivery, signature_for};
use ua_tools::{Hub, Registry, builtin_registry};

const REPO: &str = "example/widgets";
const SECRET: &str = "webhook-test-secret";
const KEY_ID: &str = "release-key-1";
const AUDITOR_1: &str = "0190a5b2-0000-7000-8000-00000000a001";
const HEAD: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const MERGE_SHA: &str = "cccccccccccccccccccccccccccccccccccccccc";
const OTHER_HEAD: &str = "dddddddddddddddddddddddddddddddddddddddd";

fn key() -> SigningKey {
    SigningKey::from_bytes(&[0x31; 32])
}

fn sign(digest: &Value) -> String {
    let raw = hex::decode(digest.as_str().unwrap()).unwrap();
    hex::encode(key().sign(&raw).to_bytes())
}

fn git(dir: &Path, args: &[&str]) -> String {
    let mut cmd = Command::new("git");
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(&k);
        }
    }
    let out = cmd
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .expect("git is required by these tests");
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[derive(Default)]
struct Mock {
    pulls: HashMap<u64, Value>,
    open: Vec<Value>,
}

async fn start_mock(mock: Arc<Mutex<Mock>>) -> String {
    async fn serve(State(m): State<Arc<Mutex<Mock>>>, req: Request) -> Response {
        let path = req.uri().path().to_string();
        let _ = req.headers().get(header::AUTHORIZATION);
        if path == "/repos/example/widgets" {
            return (StatusCode::OK, axum::Json(json!({ "full_name": REPO, "default_branch": "main" })))
                .into_response();
        }
        if path == "/repos/example/widgets/pulls" {
            let open = m.lock().unwrap().open.clone();
            return (StatusCode::OK, axum::Json(json!(open))).into_response();
        }
        if let Some(rest) = path.strip_prefix("/repos/example/widgets/pulls/") {
            let n = rest.parse::<u64>().unwrap_or(0);
            let found = m.lock().unwrap().pulls.get(&n).cloned();
            return match found {
                Some(v) => (StatusCode::OK, axum::Json(v)).into_response(),
                None => {
                    (StatusCode::NOT_FOUND, axum::Json(json!({ "message": "Not Found" }))).into_response()
                }
            };
        }
        StatusCode::BAD_REQUEST.into_response()
    }
    let app = Router::new().fallback(serve).with_state(mock);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

/// A list entry for a pull request that is still open.
fn open_pull(number: u64, head: &str) -> Value {
    json!({
        "number": number,
        "state": "open",
        "merged": false,
        "head": { "ref": format!("feature-{number}"), "sha": head },
        "base": { "ref": "main", "repo": { "full_name": REPO, "default_branch": "main" } },
    })
}

fn pull(number: u64, head: &str, base: &str) -> Value {
    // Recent, or the webhook age limit (`github_webhook_max_age_hours`) refuses
    // the delivery; an hour old, so the merge still predates the test's tasks.
    let merged_at = (jiff::Timestamp::now() - jiff::SignedDuration::from_hours(1)).to_string();
    json!({
        "number": number,
        "state": "closed",
        "merged": true,
        "merged_at": merged_at,
        "updated_at": merged_at,
        "merge_commit_sha": MERGE_SHA,
        "head": { "ref": format!("feature-{number}"), "sha": head },
        "base": { "ref": base, "repo": { "full_name": REPO, "default_branch": "main" } },
        "html_url": format!("https://github.com/example/widgets/pull/{number}"),
    })
}

fn agent(label: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some(format!("s-{label}")),
        transport: Transport::Mcp,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn builder() -> Caller {
    agent("builder-1")
}
fn reviewer() -> Caller {
    agent("builder-2")
}
fn human() -> Caller {
    Caller {
        kind: ActorKind::Human,
        profile: Profile::Coordinator,
        enforce_profile: false,
        ..agent("operator")
    }
}
fn auditor_1() -> Caller {
    Caller {
        kind: ActorKind::Person,
        profile: Profile::Reviewer,
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: Some(PrincipalKind::User),
        principal_id: Some(AUDITOR_1.into()),
        ..agent("auditor-1")
    }
}

struct Env {
    _dirs: [tempfile::TempDir; 2],
    hub: Hub,
    reg: Registry,
    mock: Arc<Mutex<Mock>>,
}

#[allow(dead_code)]
struct Work {
    task: i64,
    deliverable: i64,
    rev: i64,
    session: String,
}

impl Env {
    async fn new() -> Self {
        let mock: Arc<Mutex<Mock>> = Arc::default();
        let base = start_mock(mock.clone()).await;
        let (home, ws_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let ws = ws_dir.path().canonicalize().unwrap();
        git(&ws, &["init", "-q", "-b", "main"]);
        for (k, v) in [
            ("user.name", "builder-1"),
            ("user.email", "builder-1@example.com"),
            ("commit.gpgsign", "false"),
            ("core.hooksPath", "/dev/null"),
        ] {
            git(&ws, &["config", k, v]);
        }
        std::fs::write(ws.join("README.md"), "fixture\n").unwrap();
        git(&ws, &["add", "README.md"]);
        git(&ws, &["commit", "-q", "-m", "chore: initial commit"]);
        let mut cfg = Config::for_home(home.path());
        cfg.workspace = Some(ws.clone());
        cfg.human_identities = vec!["operator".into()];
        cfg.fetch_allow_loopback = true;
        cfg.github_api_url = base;
        cfg.github_token_value = Some("test-token".to_string().into());
        cfg.github_webhook_secret_value = Some(SECRET.to_string().into());
        cfg.github_web_host = Some("github.com".into());
        let hub = Hub::in_memory(cfg).unwrap();
        ua_tools::people::bootstrap(&hub).unwrap();
        let at = "2026-01-01T00:00:00+00:00";
        let auditor = AUDITOR_1.to_string();
        hub.db()
            .write(move |tx| {
                tx.execute("INSERT INTO users (id, created_at) VALUES (?1, ?2)", [&auditor, at])?;
                tx.execute(
                    "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
                     VALUES (?1, ?2, 'auditor-1', 'auditor', 'operator', ?3)",
                    [DEFAULT_ORG, &auditor, at],
                )?;
                ua_store::evidence::key_add(
                    tx,
                    KEY_ID,
                    &hex::encode(key().verifying_key().to_bytes()),
                    at,
                    None,
                )
            })
            .unwrap();
        let env = Self { _dirs: [home, ws_dir], hub, reg: builtin_registry(), mock };
        env.act(&human(), "project_repo_bind", json!({ "project": "default", "repo": REPO })).await;
        env
    }

    async fn call(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, who, tool, args).await
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Value {
        self.call(who, tool, args.clone()).await.unwrap_or_else(|e| panic!("{tool} {args}: {e:?}"))
    }

    async fn try_act(&self, who: &Caller, action: &str, params: Value) -> Result<Value, UaError> {
        self.call(who, "coordination_manage", json!({ "action": action, "params": params })).await
    }

    async fn act(&self, who: &Caller, action: &str, params: Value) -> Value {
        self.try_act(who, action, params.clone()).await.unwrap_or_else(|e| panic!("{action}: {e:?}"))
    }

    fn sql(&self, sql: &str) -> Result<usize, UaError> {
        let sql = sql.to_string();
        self.hub.db().write(move |tx| Ok(tx.execute(&sql, [])?))
    }

    /// A task that links pull request `number` by its URL, with a commit head.
    async fn work(&self, number: u64) -> Work {
        let evidence = format!("https://github.com/example/widgets/pull/{number}");
        let task = self
            .ok(
                &builder(),
                "task_add",
                json!({ "title": format!("ship {number}"), "evidence_ref": evidence }),
            )
            .await["id"]
            .as_i64()
            .unwrap();
        self.ok(&builder(), "task_claim", json!({ "id": task })).await;
        let made =
            self.ok(&builder(), "deliverable_create", json!({ "task_id": task, "title": "widgets" })).await;
        let deliverable = made["deliverable"]["id"].as_i64().unwrap();
        let session = self
            .ok(&builder(), "session_start", json!({ "kind": "interactive", "task_id": task }))
            .await["session_id"]
            .as_str()
            .unwrap()
            .to_string();
        let rev = self
            .ok(&builder(), "deliverable_revise", json!({ "deliverable_id": deliverable, "commit": HEAD }))
            .await["revision"]["id"]
            .as_i64()
            .unwrap();
        self.act(&builder(), "task_workflow_set", json!({ "task_id": task, "head_sha": HEAD })).await;
        self.ok(&builder(), "task_update", json!({ "id": task, "next_owner": "builder-2" })).await;
        Work { task, deliverable, rev, session }
    }

    /// Seal and cite a handoff for `w` at `HEAD`; returns the binding id.
    async fn sealed_and_cited(&self, w: &Work) -> String {
        let message = self
            .ok(
                &builder(),
                "message_send",
                json!({ "act": "handoff", "to_agent": "builder-2", "task_id": w.task, "body": "handed over",
                    "handoff": { "done": ["impl"], "next_action": "review", "reviewed_head_sha": HEAD, "repo": REPO } }),
            )
            .await["message_id"]
            .as_str()
            .unwrap()
            .to_string();
        self.sql("UPDATE session_handoff_notes SET created_at = '2026-01-01T00:00:00+00:00'").unwrap();
        let note = self
            .act(
                &builder(),
                "session_handoff_propose",
                json!({ "session_id": w.session, "done": ["impl"], "next_steps": ["review"], "supersede": true }),
            )
            .await["id"]
            .as_i64()
            .unwrap();
        let binding = self
            .act(
                &builder(),
                "session_handoff_seal",
                json!({ "note_id": note, "message_id": message, "revision_id": w.rev }),
            )
            .await["handoff_binding"]
            .as_str()
            .unwrap()
            .to_string();
        self.act(
            &reviewer(),
            "task_check_record",
            json!({ "task_id": w.task, "name": "review", "outcome": "pass", "head_sha": HEAD,
                    "handoff_binding": binding }),
        )
        .await;
        binding
    }

    async fn queue_pass(&self, dry_run: bool) -> Value {
        self.act(&human(), "queue_close_merged", json!({ "dry_run": dry_run })).await
    }

    async fn deliver(&self, id: &str, payload: &Value) -> Value {
        let body = serde_json::to_vec(payload).unwrap();
        let sig = signature_for(SECRET.as_bytes(), &body);
        ua_tools::families::github::receive(
            &self.hub,
            WebhookDelivery { event: "pull_request", delivery_id: id, signature: Some(&sig), body: &body },
        )
        .await
        .unwrap()
    }

    async fn rows(&self, channel: &str) -> Vec<Value> {
        let out = self.ok(&human(), "event_log_query", json!({ "channels": [channel] })).await;
        out["events"].as_array().cloned().unwrap_or_default()
    }

    async fn grant_and_receipt(&self, w: &Work) -> Value {
        let g = self
            .ok(
                &human(),
                "coordination_manage",
                json!({ "action": "handoff_receipt_grant", "params": { "task_id": w.task, "merge_commit": MERGE_SHA,
                    "auditor": "auditor-1", "manifest_digest": "e".repeat(64), "key_id": KEY_ID } }),
            )
            .await;
        assert_eq!(g["statement"]["format"], "ua.handoff.v2", "{g}");
        assert_eq!(g["statement"]["merge_evidence"], "forge", "{g}");
        self.act(
            &human(),
            "handoff_receipt_sign",
            json!({ "grant_id": g["grant_id"], "signature": sign(&g["digest"]) }),
        )
        .await;
        self.ok(
            &auditor_1(),
            "handoff_receipt",
            json!({ "merge_commit": MERGE_SHA, "manifest_digest": "e".repeat(64) }),
        )
        .await
    }
}

fn merged_payload(number: u64, head: &str, base: &str) -> Value {
    json!({
        "action": "closed",
        "number": number,
        "pull_request": pull(number, head, base),
        "repository": { "full_name": REPO, "default_branch": "main" },
    })
}

#[tokio::test]
async fn a_merged_pr_links_its_sealed_handoff_through_the_queue() {
    let env = Env::new().await;
    let w = env.work(7).await;
    let _binding = env.sealed_and_cited(&w).await;
    env.mock.lock().unwrap().pulls.insert(7, pull(7, HEAD, "main"));

    // Dry run reports the link and writes nothing.
    let dry = env.queue_pass(true).await;
    assert_eq!(dry["forge_merges"][0]["handoff_linked"], true, "{dry}");
    assert_eq!(dry["forge_merges"][0]["dry_run"], true, "{dry}");
    assert!(env.rows("agent.github.pr_merged").await.is_empty());

    let real = env.queue_pass(false).await;
    assert_eq!(real["forge_merges"][0]["handoff_linked"], true, "{real}");
    assert_eq!(real["forge_merges"][0]["recorded"], true, "{real}");
    let rows = env.rows("agent.github.pr_merged").await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let p = &rows[0]["payload"];
    assert_eq!(p["task_id"], w.task);
    assert_eq!(p["repo"], REPO);
    assert_eq!(p["pr"], 7);
    assert_eq!(p["head"], HEAD);
    assert_eq!(p["merge_commit"], MERGE_SHA);
    assert_eq!(p["base_ref"], "main");
    assert_eq!(p["merge_source"], "queue");

    // Its receipt is v2 with forge evidence and the forge trust limit.
    let r = env.grant_and_receipt(&w).await;
    assert_eq!(r["merge_evidence"], "forge", "{r}");
    assert_eq!(r["receipt"]["statement"]["format"], "ua.handoff.v2", "{r}");
    assert!(r["trust_limit"].as_str().unwrap().contains("GitHub's report"), "{r}");

    // Redelivery/re-run writes no second row and keeps the link.
    let again = env.queue_pass(false).await;
    assert_eq!(again["forge_merges"][0]["handoff_linked"], true, "{again}");
    assert_eq!(again["forge_merges"][0]["recorded"], false, "{again}");
    assert_eq!(env.rows("agent.github.pr_merged").await.len(), 1);
}

#[tokio::test]
async fn an_unlinked_merge_writes_the_same_row_and_warns_the_holders() {
    let env = Env::new().await;
    let linked = env.work(7).await;
    let _b = env.sealed_and_cited(&linked).await;
    // A second task linking another PR, sealed but never cited: unlinked.
    let uncited = env.work(8).await;
    let msg = env
        .ok(
            &builder(),
            "message_send",
            json!({ "act": "handoff", "to_agent": "builder-2", "task_id": uncited.task, "body": "handed over",
                "handoff": { "done": ["impl"], "next_action": "review", "reviewed_head_sha": HEAD, "repo": REPO } }),
        )
        .await["message_id"]
        .as_str()
        .unwrap()
        .to_string();
    env.sql("UPDATE session_handoff_notes SET created_at = '2026-01-01T00:00:00+00:00'").unwrap();
    let note = env
        .act(
            &builder(),
            "session_handoff_propose",
            json!({ "session_id": uncited.session, "done": ["impl"], "next_steps": ["review"], "supersede": true }),
        )
        .await["id"]
        .as_i64()
        .unwrap();
    env.act(
        &builder(),
        "session_handoff_seal",
        json!({ "note_id": note, "message_id": msg, "revision_id": uncited.rev }),
    )
    .await;
    env.ok(&builder(), "task_claim", json!({ "id": uncited.task })).await;
    env.ok(&builder(), "task_update", json!({ "id": uncited.task, "next_owner": "builder-2" })).await;

    // A PR merged into another branch resolves to no task: no row.
    env.mock.lock().unwrap().pulls.insert(9, pull(9, HEAD, "feature-x"));
    let off = env.work(9).await;
    let _ = off;

    {
        let mut m = env.mock.lock().unwrap();
        m.pulls.insert(7, pull(7, HEAD, "main"));
        m.pulls.insert(8, pull(8, HEAD, "main"));
    }
    let out = env.queue_pass(false).await;
    let merges = out["forge_merges"].as_array().unwrap();
    // PR 9 merged into a non-merge branch: not resolved.
    assert!(merges.iter().all(|m| m["pr"] != 9), "{out}");
    let m7 = merges.iter().find(|m| m["pr"] == 7).unwrap();
    let m8 = merges.iter().find(|m| m["pr"] == 8).unwrap();
    assert_eq!(m7["handoff_linked"], true, "{out}");
    assert!(m7.get("handoff_warning").is_none(), "{out}");
    assert_eq!(m8["handoff_linked"], false, "{out}");
    assert!(m8["handoff_warning"].as_str().is_some_and(|w| !w.is_empty()), "{out}");
    assert_eq!(m8["task_id"], uncited.task);
    // Same row shape for linked and unlinked merges.
    let rows = env.rows("agent.github.pr_merged").await;
    let keys = |v: &Value| -> Vec<String> {
        let mut k: Vec<String> = v["payload"].as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    };
    let r7 = rows.iter().find(|r| r["payload"]["pr"] == 7).unwrap();
    let r8 = rows.iter().find(|r| r["payload"]["pr"] == 8).unwrap();
    assert_eq!(keys(r7), keys(r8));
    // The held task was still linked (not closed) and its holders got the constant warning.
    let t = env
        .hub
        .db()
        .read(move |c| {
            Ok(c.query_row("SELECT status FROM tasks WHERE id = ?1", [uncited.task], |r| {
                r.get::<_, String>(0)
            })?)
        })
        .unwrap();
    assert_eq!(t, "doing");
    let inbox = env.ok(&builder(), "message_list", json!({ "to_agent": "builder-1" })).await;
    let bodies: Vec<&str> =
        inbox["messages"].as_array().unwrap().iter().filter_map(|m| m["body"].as_str()).collect();
    assert!(bodies.iter().any(|b| b.contains("pull/8") && b.contains("no sealed handoff")), "{bodies:?}");
    assert!(bodies.iter().any(|b| b.contains("pull/7") && !b.contains("no sealed handoff")), "{bodies:?}");
}

#[tokio::test]
async fn two_merged_pulls_on_one_task_warn_only_the_unlinked_one() {
    let env = Env::new().await;
    let w = env.work(7).await;
    let _b = env.sealed_and_cited(&w).await;
    env.ok(
        &builder(),
        "task_update",
        json!({
            "id": w.task,
            "evidence_ref": "https://github.com/example/widgets/pull/7 https://github.com/example/widgets/pull/8"
        }),
    )
    .await;
    let other = "d".repeat(40);
    {
        let mut m = env.mock.lock().unwrap();
        m.pulls.insert(7, pull(7, HEAD, "main"));
        m.pulls.insert(8, pull(8, &other, "main"));
    }
    env.queue_pass(false).await;
    let inbox = env.ok(&builder(), "message_list", json!({ "to_agent": "builder-1" })).await;
    let bodies: Vec<&str> =
        inbox["messages"].as_array().unwrap().iter().filter_map(|m| m["body"].as_str()).collect();
    let linked = bodies.iter().find(|b| b.contains("pull/7")).unwrap_or_else(|| panic!("{bodies:?}"));
    let unlinked = bodies.iter().find(|b| b.contains("pull/8")).unwrap_or_else(|| panic!("{bodies:?}"));
    assert!(!linked.contains("no sealed handoff"), "{linked}");
    assert!(unlinked.contains("no sealed handoff"), "{unlinked}");
}

#[tokio::test]
async fn a_webhook_merged_pr_links_and_wrong_head_does_not() {
    let env = Env::new().await;
    // PR 11 has a sealed, cited handoff at HEAD; PR 12 has one too.
    let w = env.work(11).await;
    let _b11 = env.sealed_and_cited(&w).await;
    let w12 = env.work(12).await;
    let _b12 = env.sealed_and_cited(&w12).await;

    // A PR whose reported head is another commit does not link, but keeps its row.
    let wrong = env.deliver("d-1", &merged_payload(12, OTHER_HEAD, "main")).await;
    let m = &wrong["result"]["forge_merges"][0];
    assert_eq!(m["handoff_linked"], false, "{wrong}");
    assert!(m["handoff_warning"].as_str().is_some(), "{wrong}");
    let rows = env.rows("agent.github.pr_merged").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["payload"]["merge_source"], "webhook");
    assert_eq!(rows[0]["payload"]["pr"], 12);
    let released = |task: i64| -> i64 {
        env.hub
            .db()
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT COUNT(*) FROM handoff_bindings WHERE task_id = ?1 AND released_at IS NOT NULL",
                    [task],
                    |r| r.get(0),
                )?)
            })
            .unwrap()
    };
    assert_eq!(released(w12.task), 0, "wrong head must not freeze");

    // The merge at the reviewed head links and freezes with forge evidence.
    let ok = env.deliver("d-2", &merged_payload(11, HEAD, "main")).await;
    let m = &ok["result"]["forge_merges"][0];
    assert_eq!(m["handoff_linked"], true, "{ok}");
    assert_eq!(m["recorded"], true, "{ok}");
    assert_eq!(released(w.task), 1);
    let evidence: Option<String> = env
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT merge_evidence FROM handoff_bindings WHERE released_at IS NOT NULL",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(evidence.as_deref(), Some("forge"));
    assert_eq!(env.rows("agent.github.pr_merged").await.len(), 2);
}

#[tokio::test]
async fn an_unclaimed_open_task_closes_and_links_in_the_same_pass() {
    let env = Env::new().await;
    let w = env.work(13).await;
    let _b = env.sealed_and_cited(&w).await;
    // Release the claim and reopen: the task is now closeable, and close_one
    // will replace its evidence_ref with the merge commit before returning.
    env.ok(&builder(), "task_update", json!({ "id": w.task, "status": "open", "release_claim": true })).await;
    // The task predates the PR's merge (the mock merged an hour ago).
    let task = w.task;
    env.hub
        .db()
        .write(move |tx| {
            tx.execute(
                "UPDATE tasks SET created_at = '2026-01-02T00:00:00+00:00', \
                 updated_at = '2026-01-02T00:00:00+00:00' WHERE id = ?1",
                [task],
            )?;
            Ok(())
        })
        .unwrap();
    env.mock.lock().unwrap().pulls.insert(13, pull(13, HEAD, "main"));
    let out = env.queue_pass(false).await;
    assert_eq!(out["closed"][0]["task_id"], w.task, "{out}");
    let m = out["forge_merges"].as_array().unwrap().iter().find(|m| m["pr"] == 13).unwrap();
    assert_eq!(m["handoff_linked"], true, "{out}");
    assert_eq!(m["recorded"], true, "{out}");
    let rows = env.rows("agent.github.pr_merged").await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["payload"]["task_id"], w.task);
}

#[tokio::test]
async fn a_binding_already_released_by_a_local_merge_answers_linked_on_the_first_forge_row() {
    let env = Env::new().await;
    let w = env.work(14).await;
    let _b = env.sealed_and_cited(&w).await;
    // Stands in for git_merge_task's own freeze: the release exists first and
    // no forge row does (task #3221 D8).
    let (org, task) = (DEFAULT_ORG, w.task);
    let frozen = env
        .hub
        .db()
        .write(move |tx| {
            ua_store::handoff_bindings::freeze_release(
                tx,
                org,
                task,
                HEAD,
                REPO,
                MERGE_SHA,
                "2026-12-22T12:00:00+00:00",
                "git",
            )
        })
        .unwrap();
    assert!(frozen.is_some(), "the sealed, cited binding must be releasable");
    let out = env.deliver("d-local", &merged_payload(14, HEAD, "main")).await;
    let m = &out["result"]["forge_merges"][0];
    assert_eq!(m["handoff_linked"], true, "{out}");
    assert_eq!(m["recorded"], true, "{out}");
    assert!(m.get("handoff_warning").is_none(), "{out}");
    let unlinked_rows: i64 = env
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.lifecycle.handoff' \
                 AND json_extract(payload, '$.state') = 'unlinked'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(unlinked_rows, 0, "a linked release writes no unlinked admin row");
    let evidence: Option<String> = env
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT merge_evidence FROM handoff_bindings WHERE released_at IS NOT NULL",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(evidence.as_deref(), Some("git"), "the local merge keeps its evidence class");
}

#[tokio::test]
async fn the_poller_links_a_sealed_handoff() {
    let env = Env::new().await;
    let w = env.work(15).await;
    let _b = env.sealed_and_cited(&w).await;
    env.mock.lock().unwrap().open = vec![open_pull(15, HEAD)];
    let first = ua_tools::families::github::poll_once(&env.hub).await.unwrap();
    assert_eq!(first["repos"][0]["open"], 1, "{first}");
    assert!(env.rows("agent.github.pr_merged").await.is_empty());
    // The PR merges: it leaves the open list and the lookup says merged.
    {
        let mut m = env.mock.lock().unwrap();
        m.open.clear();
        m.pulls.insert(15, pull(15, HEAD, "main"));
    }
    let second = ua_tools::families::github::poll_once(&env.hub).await.unwrap();
    assert_eq!(second["repos"][0]["merged"], json!([15]), "{second}");
    let rows = env.rows("agent.github.pr_merged").await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["payload"]["merge_source"], "poll");
    assert_eq!(rows[0]["payload"]["task_id"], w.task);
    let evidence: Option<String> = env
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT merge_evidence FROM handoff_bindings WHERE released_at IS NOT NULL",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(evidence.as_deref(), Some("forge"));
}

#[tokio::test]
async fn two_organizations_bound_to_one_repo_stay_separate() {
    let env = Env::new().await;
    env.hub
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) \
                 VALUES ('org-b', 'org-b', 'Org B', '[\"developer\",\"coordinator\"]', '2026-01-01T00:00:00+00:00')",
                [],
            )?;
            tx.execute(
                "INSERT INTO project_repo_bindings (project, repo, default_branch, bound_by, bound_at, org_id) \
                 VALUES ('default', ?1, 'main', 'operator', '2026-01-01T00:00:00+00:00', 'org-b')",
                [REPO],
            )?;
            Ok(())
        })
        .unwrap();
    let agent_b = Caller { org_id: "org-b".into(), ..agent("builder-b") };
    let task_b = env
        .ok(
            &agent_b,
            "task_add",
            json!({ "title": "org b ship", "evidence_ref": "https://github.com/example/widgets/pull/16" }),
        )
        .await["id"]
        .as_i64()
        .unwrap();
    let task_a = env
        .ok(
            &builder(),
            "task_add",
            json!({ "title": "org a ship", "evidence_ref": "https://github.com/example/widgets/pull/17" }),
        )
        .await["id"]
        .as_i64()
        .unwrap();
    // org-b records its own forge row in its own ledger.
    let (org_b, repo) = ("org-b".to_string(), REPO.to_string());
    let row_b = env
        .hub
        .db()
        .write_async(move |tx| {
            ua_store::handoff_bindings::record_forge_merge(
                tx,
                task_b,
                &ua_store::handoff_bindings::ForgeMerge {
                    org: &org_b,
                    repo: &repo,
                    pr: 16,
                    head: HEAD,
                    merge_commit: MERGE_SHA,
                    base_ref: "main",
                    merge_source: "queue",
                    by: "pr-watch",
                    now: "2026-12-22T12:00:00+00:00",
                },
            )
        })
        .await
        .unwrap();
    assert_eq!((row_b.recorded, row_b.linked), (true, false));
    {
        let mut m = env.mock.lock().unwrap();
        m.pulls.insert(16, pull(16, HEAD, "main"));
        m.pulls.insert(17, pull(17, HEAD, "main"));
    }
    // The default organization's pass resolves only its own task.
    let out_a = env.queue_pass(false).await;
    let merges = out_a["forge_merges"].as_array().unwrap();
    assert_eq!(merges.len(), 1, "{out_a}");
    assert_eq!(merges[0]["task_id"], task_a, "{out_a}");
    let b_rows: i64 = env
        .hub
        .db()
        .read(move |c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE org_id = 'org-b' \
                 AND channel = 'agent.github.pr_merged' AND json_extract(payload, '$.task_id') = ?1",
                [task_b],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(b_rows, 1);
    let a_sees_b: i64 = env
        .hub
        .db()
        .read(move |c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE org_id = 'default' \
                 AND channel = 'agent.github.pr_merged' AND json_extract(payload, '$.task_id') = ?1",
                [task_b],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(a_sees_b, 0);
}
