//! Release-to-handoff bindings and their receipts, through governed calls
//! only (`docs/artifact-handoff.md`, task #3103): the builder binds at seal,
//! the message's recipient cites at review, the merge freezes, and an owner
//! grants one auditor the detached receipt. The offline half is tested in
//! `crates/ua-verify/tests/it/handoff.rs` and end to end in
//! `crates/ua-server/tests/factory_scenario.rs`.

use std::path::{Path, PathBuf};
use std::process::Command;

use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, PrincipalKind, Profile, UaError, identity::Transport};
use ua_tools::{Hub, Registry, builtin_registry};

const REPO: &str = "example/widgets";
const OTHER_ORG: &str = "org-b";
const KEY_ID: &str = "release-key-1";
const OTHER_HEAD: &str = "0123456789abcdef0123456789abcdef01234567";
/// Text in the private message and note that no auditor may ever see.
const MARKER: &str = "private-handoff-marker";
const AUDITOR_1: &str = "0190a5b2-0000-7000-8000-00000000a001";
const AUDITOR_2: &str = "0190a5b2-0000-7000-8000-00000000a002";
const AUDITOR_B: &str = "0190a5b2-0000-7000-8000-00000000b001";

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

fn commit_file(dir: &Path, name: &str) -> String {
    std::fs::write(dir.join(name), format!("{name}\n")).unwrap();
    git(dir, &["add", name]);
    git(dir, &["commit", "-q", "-m", &format!("feat: {name}")]);
    git(dir, &["rev-parse", "HEAD"])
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

fn lead() -> Caller {
    Caller { profile: Profile::Coordinator, ..agent("lead-1") }
}

fn human() -> Caller {
    Caller { kind: ActorKind::Human, profile: Profile::Coordinator, ..agent("operator") }
}

fn auditor(label: &str, org: &str, user: &str) -> Caller {
    Caller {
        kind: ActorKind::Person,
        profile: Profile::Reviewer,
        transport: Transport::Http,
        org_id: org.into(),
        principal_kind: Some(PrincipalKind::User),
        principal_id: Some(user.into()),
        ..agent(label)
    }
}

fn auditor_1() -> Caller {
    auditor("auditor-1", DEFAULT_ORG, AUDITOR_1)
}

fn reason(e: &UaError) -> String {
    e.reason_code().map(str::to_string).unwrap_or_else(|| e.code().to_string())
}

fn key() -> SigningKey {
    SigningKey::from_bytes(&[0x31; 32])
}

fn sign(digest: &Value) -> String {
    let raw = hex::decode(digest.as_str().unwrap()).unwrap();
    hex::encode(key().sign(&raw).to_bytes())
}

struct Env {
    _dirs: [tempfile::TempDir; 2],
    ws: PathBuf,
    hub: Hub,
    reg: Registry,
}

/// A claimed task with one commit, recorded as revision `rev`.
struct Work {
    task: i64,
    deliverable: i64,
    rev: i64,
    head: String,
    worktree: PathBuf,
    session: String,
}

impl Env {
    async fn new() -> Self {
        Self::build(true).await
    }

    async fn new_single_org() -> Self {
        Self::build(false).await
    }

    async fn build(with_other_org: bool) -> Self {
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
        std::fs::write(ws.join(".gitignore"), ".worktrees/\n").unwrap();
        git(&ws, &["add", ".gitignore"]);
        git(&ws, &["commit", "-q", "-m", "chore: initial commit"]);
        let mut cfg = Config::for_home(home.path());
        cfg.workspace = Some(ws.clone());
        cfg.human_identities = vec!["operator".into()];
        let hub = Hub::in_memory(cfg).unwrap();
        ua_tools::people::bootstrap(&hub).unwrap();
        let at = "2026-01-01T00:00:00+00:00";
        hub.db()
            .write(move |tx| {
                if with_other_org {
                    tx.execute(
                        "INSERT INTO orgs (id, slug, display_name, status, created_at) \
                         VALUES (?1, ?1, 'Org B', 'active', ?2)",
                        [OTHER_ORG, at],
                    )?;
                }
                for (org, user, name) in
                    [(DEFAULT_ORG, AUDITOR_1, "auditor-1"), (DEFAULT_ORG, AUDITOR_2, "auditor-2")]
                {
                    tx.execute("INSERT INTO users (id, created_at) VALUES (?1, ?2)", [user, at])?;
                    tx.execute(
                        "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
                         VALUES (?1, ?2, ?3, 'auditor', 'operator', ?4)",
                        [org, user, name, at],
                    )?;
                }
                if with_other_org {
                    tx.execute("INSERT INTO users (id, created_at) VALUES (?1, ?2)", [AUDITOR_B, at])?;
                    tx.execute(
                        "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
                         VALUES (?1, ?2, ?3, 'auditor', 'operator', ?4)",
                        [OTHER_ORG, AUDITOR_B, "auditor-1", at],
                    )?;
                }
                ua_store::evidence::key_add(
                    tx,
                    KEY_ID,
                    &hex::encode(key().verifying_key().to_bytes()),
                    at,
                    None,
                )
            })
            .unwrap();
        let env = Self { _dirs: [home, ws_dir], ws, hub, reg: builtin_registry() };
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
        self.try_act(who, action, params.clone()).await.unwrap_or_else(|e| panic!("{action} {params}: {e:?}"))
    }

    fn sql(&self, sql: &str) -> Result<usize, UaError> {
        let sql = sql.to_string();
        self.hub.db().write(move |tx| Ok(tx.execute(&sql, [])?))
    }

    async fn work(&self, file: &str) -> Work {
        let task = self.ok(&lead(), "task_add", json!({ "title": file })).await["id"].as_i64().unwrap();
        let (branch, rel) = (format!("task-{task}"), format!(".worktrees/task-{task}"));
        self.ok(&builder(), "git_worktree_add", json!({ "path": rel, "branch": branch })).await;
        let worktree = self.ws.join(&rel);
        let head = commit_file(&worktree, file);
        self.ok(&builder(), "task_claim", json!({ "id": task, "worktree_path": rel, "branch": branch }))
            .await;
        let made = self.ok(&builder(), "deliverable_create", json!({ "task_id": task, "title": file })).await;
        let deliverable = made["deliverable"]["id"].as_i64().unwrap();
        let session = self
            .ok(&builder(), "session_start", json!({ "kind": "interactive", "task_id": task }))
            .await["session_id"]
            .as_str()
            .unwrap()
            .to_string();
        let mut w = Work { task, deliverable, rev: 0, head: head.clone(), worktree, session };
        self.revise(&mut w, head).await;
        self.ok(&builder(), "task_update", json!({ "id": task, "next_owner": "builder-2" })).await;
        w
    }

    /// Record `head` as the next revision and the workflow head.
    async fn revise(&self, w: &mut Work, head: String) {
        let rev = self
            .ok(&builder(), "deliverable_revise", json!({ "deliverable_id": w.deliverable, "commit": head }))
            .await;
        w.rev = rev["revision"]["id"].as_i64().unwrap();
        self.act(&builder(), "task_workflow_set", json!({ "task_id": w.task, "head_sha": head })).await;
        w.head = head;
    }

    async fn message(&self, task: i64, head: &str, repo: &str) -> String {
        let args = json!({ "act": "handoff", "to_agent": "builder-2", "task_id": task, "body": MARKER,
            "handoff": { "done": [MARKER], "next_action": "review", "reviewed_head_sha": head, "repo": repo } });
        self.ok(&builder(), "message_send", args).await["message_id"].as_str().unwrap().to_string()
    }

    async fn draft(&self, session: &str) -> i64 {
        // Past the proposal cooldown.
        self.sql("UPDATE session_handoff_notes SET created_at = '2026-01-01T00:00:00+00:00'").unwrap();
        let args =
            json!({ "session_id": session, "done": [MARKER], "next_steps": ["review"], "supersede": true });
        self.act(&builder(), "session_handoff_propose", args).await["id"].as_i64().unwrap()
    }

    async fn seal(&self, note: i64, message: &str, rev: i64) -> Result<Value, UaError> {
        self.try_act(
            &builder(),
            "session_handoff_seal",
            json!({ "note_id": note, "message_id": message, "revision_id": rev }),
        )
        .await
    }

    /// A bound seal of `w`'s current revision.
    async fn bound(&self, w: &Work, session: &str) -> String {
        let message = self.message(w.task, &w.head, REPO).await;
        let note = self.draft(session).await;
        let sealed = self.seal(note, &message, w.rev).await.unwrap();
        sealed["handoff_binding"].as_str().unwrap().to_string()
    }

    async fn review(&self, who: &Caller, w: &Work, binding: Option<&str>) -> Result<Value, UaError> {
        let args = json!({ "task_id": w.task, "name": "review", "outcome": "pass", "head_sha": w.head,
                           "handoff_binding": binding });
        self.try_act(who, "task_check_record", args).await
    }

    /// Merge `w` under a policy authorization; the merge commit.
    async fn merge(&self, w: &Work) -> String {
        self.merge_warnings(w).await.0
    }

    /// [`Self::merge`] after a dry run: the merge commit and the
    /// `handoff_warning` of the dry run and of the merge.
    async fn merge_warnings(&self, w: &Work) -> (String, Value, Value) {
        let auth = self
            .ok(
                &human(),
                "policy_authorization_record",
                json!({ "repo": REPO, "head_sha": w.head, "task_id": w.task, "policy_ref": "policy-1" }),
            )
            .await["authorization"]["id"]
            .clone();
        self.ok(&reviewer(), "task_update", json!({ "id": w.task, "status": "done" })).await;
        let args = json!({ "task_id": w.task, "policy_authorization_id": auth });
        let mut dry = args.clone();
        dry["dry_run"] = json!(true);
        let dry = self.ok(&lead(), "git_merge_task", dry).await;
        let merged = self.ok(&lead(), "git_merge_task", args).await;
        (
            git(&self.ws, &["rev-parse", "main"]),
            dry["handoff_warning"].clone(),
            merged["handoff_warning"].clone(),
        )
    }

    async fn grant(&self, who: &Caller, w: &Work, merge: &str) -> Result<Value, UaError> {
        let args = json!({ "task_id": w.task, "merge_commit": merge, "auditor": "auditor-1",
                           "manifest_digest": manifest(), "key_id": KEY_ID });
        self.try_act(who, "handoff_receipt_grant", args).await
    }

    async fn signed_grant(&self, w: &Work, merge: &str) -> Value {
        let g = self.grant(&human(), w, merge).await.unwrap();
        let args = json!({ "grant_id": g["grant_id"], "signature": sign(&g["digest"]) });
        self.act(&human(), "handoff_receipt_sign", args).await;
        g
    }

    async fn receipt(&self, who: &Caller, merge: &str) -> Result<Value, UaError> {
        self.call(who, "handoff_receipt", json!({ "merge_commit": merge, "manifest_digest": manifest() }))
            .await
    }

    /// `who` is told exactly what a caller asking about no release is told.
    async fn assert_unavailable(&self, who: &Caller, merge: &str, why: &str) {
        let absent = self.receipt(&auditor_1(), OTHER_HEAD).await.unwrap_err();
        let got = self.receipt(who, merge).await.unwrap_err();
        assert_eq!(format!("{got:?}"), format!("{absent:?}"), "{why}");
    }
}

fn manifest() -> String {
    "e".repeat(64)
}

#[tokio::test]
async fn a_release_receipt_carries_the_claim_and_nothing_private() {
    let env = Env::new().await;
    let _other = env.work("first.txt").await;
    let w = env.work("second.txt").await;
    let message = env.message(w.task, &w.head, REPO).await;
    let note = env.draft(&w.session).await;
    let sealed = env.seal(note, &message, w.rev).await.unwrap();
    let binding = sealed["handoff_binding"].as_str().unwrap().to_string();
    assert_eq!((sealed["state"].as_str(), binding.len()), (Some("sealed"), 32));

    // A retry returns the same binding; another message does not rebind.
    assert_eq!(env.seal(note, &message, w.rev).await.unwrap()["handoff_binding"], binding.as_str());
    let second = env.message(w.task, &w.head, REPO).await;
    assert_eq!(reason(&env.seal(note, &second, w.rev).await.unwrap_err()), "handoff_binding_conflict");

    env.review(&reviewer(), &w, Some(&binding)).await.unwrap();
    let merge = env.merge(&w).await;

    assert!(env.grant(&lead(), &w, &merge).await.is_err(), "an agent issues no grant");
    let g = env.grant(&human(), &w, &merge).await.unwrap();
    assert_eq!(g["target"]["binding_id"], binding.as_str());
    assert_eq!(g["target"]["reviewed_head"], w.head.as_str());
    assert_eq!(g["target"]["revision_id"], w.rev);
    env.assert_unavailable(&auditor_1(), &merge, "an unsigned grant").await;

    // Only a signature over this grant's own claim is stored.
    let wrong = sign(&json!("ab".repeat(32)));
    let args = |sig: String| json!({ "grant_id": g["grant_id"], "signature": sig });
    let e = env.try_act(&human(), "handoff_receipt_sign", args(wrong)).await.unwrap_err();
    assert_eq!(reason(&e), "signature_invalid");
    env.act(&human(), "handoff_receipt_sign", args(sign(&g["digest"]))).await;

    let got = env.receipt(&auditor_1(), &merge).await.unwrap();
    assert_eq!(got["receipt"]["statement"], g["statement"]);
    assert_eq!(got["independently_verified"], false);
    assert!(got["hub_attestation"].as_str().unwrap().starts_with("the hub asserts"));
    let text = got.to_string();
    for private in [MARKER, "builder-1", "builder-2", &binding, &message, &w.session, &w.head] {
        assert!(!text.contains(private), "{private} in {text}");
    }

    // The frozen release outlives a later seal in the same session.
    env.bound(&w, &w.session).await;
    env.receipt(&auditor_1(), &merge).await.unwrap();

    // The binding's own events name neither the note nor the message.
    let events: Vec<String> = env
        .hub
        .db()
        .read(|c| {
            let mut stmt = c.prepare(
                "SELECT payload FROM event_log WHERE channel = 'agent.lifecycle.handoff' \
                 AND payload LIKE '%handoff_binding%'",
            )?;
            Ok(stmt.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?)
        })
        .unwrap();
    assert_eq!(events.len(), 4, "bound, cited, released, then the later seal: {events:?}");
    assert!(events.iter().all(|e| !e.contains("note_id") && !e.contains(&message)), "{events:?}");
}

#[tokio::test]
async fn only_the_exact_revision_binds() {
    let env = Env::new().await;
    let other = env.work("first.txt").await;
    let mut w = env.work("second.txt").await;
    let (rev1, head1) = (w.rev, w.head.clone());
    let head2 = commit_file(&w.worktree, "third.txt");
    env.revise(&mut w, head2).await;
    let good = env.message(w.task, &w.head, REPO).await;
    let note = env.draft(&w.session).await;

    let old = env.message(w.task, &head1, REPO).await;
    let short = env.message(w.task, &w.head[..12], REPO).await;
    let elsewhere = env.message(w.task, &w.head, "example/other").await;
    let other_task = env.message(other.task, &w.head, REPO).await;
    for (message, rev, why) in [
        (&good, rev1, "an earlier revision of the same deliverable"),
        (&good, other.rev, "another task's revision"),
        (&old, w.rev, "a message about the earlier commit"),
        (&old, rev1, "a message and revision that agree but are not the workflow head"),
        (&short, w.rev, "an abbreviated commit"),
        (&elsewhere, w.rev, "another repository"),
        (&other_task, w.rev, "a message about another task"),
    ] {
        let e = env.seal(note, message, rev).await.unwrap_err();
        assert_eq!(reason(&e), "handoff_binding_mismatch", "{why}: {e:?}");
    }
    for (message, rev) in [("no-such-message", w.rev), (good.as_str(), 9999)] {
        assert_eq!(env.seal(note, message, rev).await.unwrap_err().code(), "not_found");
    }
    let one = json!({ "note_id": note, "message_id": good });
    assert!(env.try_act(&builder(), "session_handoff_seal", one).await.is_err(), "one id alone");

    // Every refusal left the note a draft, so the right pair still binds.
    let sealed = env.seal(note, &good, w.rev).await.unwrap();
    let binding = sealed["handoff_binding"].as_str().unwrap();

    // The review must be at the bound commit too, and records nothing if not.
    let at_old = json!({ "task_id": w.task, "name": "review", "outcome": "pass", "head_sha": head1,
                         "handoff_binding": binding });
    let e = env.try_act(&reviewer(), "task_check_record", at_old).await.unwrap_err();
    assert_eq!(reason(&e), "handoff_binding_mismatch");
    let view =
        env.act(&reviewer(), "task_workflow_get", json!({ "task_id": w.task, "head_sha": head1 })).await;
    assert!(!view.to_string().contains("\"outcome\":\"pass\""), "{view}");
}

#[tokio::test]
async fn only_the_recipient_cites_and_only_the_granted_auditor_reads() {
    let env = Env::new().await;
    let w = env.work("first.txt").await;
    let binding = env.bound(&w, &w.session).await;

    // The builder may record checks on its own task, but a binding it did not
    // receive reads as one that does not exist.
    let own = env.review(&builder(), &w, Some(&binding)).await.unwrap_err();
    let none = env.review(&builder(), &w, Some(&"4".repeat(32))).await.unwrap_err();
    assert_eq!(format!("{own:?}"), format!("{none:?}"));
    // So does another organization's.
    let foreign = ua_store::handoff_bindings::binding;
    let id = binding.clone();
    assert!(env.hub.db().read(move |c| foreign(c, OTHER_ORG, &id)).unwrap().is_none());

    env.review(&reviewer(), &w, Some(&binding)).await.unwrap();
    let merge = env.merge(&w).await;
    env.assert_unavailable(&auditor_1(), &merge, "no grant yet").await;
    let g = env.signed_grant(&w, &merge).await;
    env.receipt(&auditor_1(), &merge).await.unwrap();

    for (who, why) in [
        (auditor("auditor-2", DEFAULT_ORG, AUDITOR_2), "another auditor of the organization"),
        (auditor("auditor-1", OTHER_ORG, AUDITOR_B), "another organization's auditor of the same name"),
        (builder(), "the builder"),
        (reviewer(), "the reviewer"),
        (lead(), "a coordinator agent"),
        (human(), "the grant's own issuer"),
    ] {
        env.assert_unavailable(&who, &merge, why).await;
    }

    // The auditor cannot issue, sign or revoke.
    assert!(env.grant(&auditor_1(), &w, &merge).await.is_err());

    // The window and the auditor role are checked on every read.
    env.sql(&format!("UPDATE org_memberships SET role = 'member' WHERE user_id = '{AUDITOR_1}'")).unwrap();
    env.assert_unavailable(&auditor_1(), &merge, "no longer an auditor").await;
    env.sql(&format!("UPDATE org_memberships SET role = 'auditor' WHERE user_id = '{AUDITOR_1}'")).unwrap();
    env.receipt(&auditor_1(), &merge).await.unwrap();

    env.act(&human(), "handoff_receipt_revoke", json!({ "grant_id": g["grant_id"] })).await;
    env.assert_unavailable(&auditor_1(), &merge, "revoked").await;

    // A second grant expires. The row is fixed, so the test lifts its trigger.
    let g = env.signed_grant(&w, &merge).await;
    env.receipt(&auditor_1(), &merge).await.unwrap();
    let expire = format!(
        "UPDATE handoff_receipt_grants SET expires_at = '2026-01-02T00:00:00+00:00' WHERE grant_id = {}",
        g["grant_id"].to_string().replace('"', "'")
    );
    assert!(env.sql(&expire).is_err(), "a grant's window never moves");
    env.sql("DROP TRIGGER handoff_receipt_grants_fixed").unwrap();
    env.sql(&expire).unwrap();
    env.assert_unavailable(&auditor_1(), &merge, "expired").await;

    // So does every receipt of a revoked key.
    env.signed_grant(&w, &merge).await;
    env.receipt(&auditor_1(), &merge).await.unwrap();
    env.hub.db().write(|tx| ua_store::evidence::key_revoke(tx, KEY_ID, &ua_core::time::now())).unwrap();
    env.assert_unavailable(&auditor_1(), &merge, "revoked key").await;
}

#[tokio::test]
async fn a_superseded_seal_is_not_reviewed_or_released() {
    let env = Env::new().await;
    let w = env.work("first.txt").await;
    let first = env.bound(&w, &w.session).await;
    let second = env.bound(&w, &w.session).await;
    assert_ne!(first, second, "each seal has its own binding, even at the same commit");
    let e = env.review(&reviewer(), &w, Some(&first)).await.unwrap_err();
    assert_eq!(reason(&e), "handoff_seal_superseded");

    // Superseded after the review: the merge goes through, unlinked.
    env.review(&reviewer(), &w, Some(&second)).await.unwrap();
    env.bound(&w, &w.session).await;
    let merge = env.merge(&w).await;
    assert_eq!(env.grant(&human(), &w, &merge).await.unwrap_err().code(), "not_found");
}

#[tokio::test]
async fn a_review_recorded_again_without_the_binding_drops_it() {
    let env = Env::new().await;
    let w = env.work("first.txt").await;
    let binding = env.bound(&w, &w.session).await;
    env.review(&reviewer(), &w, Some(&binding)).await.unwrap();
    env.review(&reviewer(), &w, None).await.unwrap();
    let merge = env.merge(&w).await;
    assert_eq!(env.grant(&human(), &w, &merge).await.unwrap_err().code(), "not_found");
}

#[tokio::test]
async fn a_rotated_session_needs_a_new_binding_from_its_successor() {
    let env = Env::new().await;
    let w = env.work("first.txt").await;
    let message = env.message(w.task, &w.head, REPO).await;
    let note = env.draft(&w.session).await;
    let before = env.seal(note, &message, w.rev).await.unwrap()["handoff_binding"].clone();
    env.review(&reviewer(), &w, before.as_str()).await.unwrap();

    // Rotation supersedes the bound seal with an unbound one of its own.
    let rotated = env.act(&builder(), "session_rotate", json!({ "session_id": w.session })).await;
    let e = env.review(&reviewer(), &w, before.as_str()).await.unwrap_err();
    assert_eq!(reason(&e), "handoff_seal_superseded");

    // The successor seals the same message and revision under a new id.
    let note = env.draft(rotated["new_session_id"].as_str().unwrap()).await;
    let after = env.seal(note, &message, w.rev).await.unwrap()["handoff_binding"].clone();
    assert_ne!(before, after);
    env.review(&reviewer(), &w, after.as_str()).await.unwrap();
    let merge = env.merge(&w).await;
    let g = env.signed_grant(&w, &merge).await;
    assert_eq!(g["target"]["binding_id"], after, "the release names the seal its review cited");
    env.receipt(&auditor_1(), &merge).await.unwrap();
}

#[tokio::test]
async fn a_released_binding_cannot_be_altered_in_place() {
    let env = Env::new().await;
    let w = env.work("first.txt").await;
    let binding = env.bound(&w, &w.session).await;
    assert!(env.sql(&format!("UPDATE handoff_bindings SET head_sha = '{OTHER_HEAD}'")).is_err());
    env.review(&reviewer(), &w, Some(&binding)).await.unwrap();
    env.merge(&w).await;
    for sql in [
        format!("UPDATE handoff_bindings SET merge_commit = '{OTHER_HEAD}'"),
        "UPDATE handoff_bindings SET review_recorded_at = 'later'".to_string(),
        format!("UPDATE handoff_bindings SET binding_id = '{}'", "4".repeat(32)),
        format!("UPDATE handoff_bindings SET org_id = '{OTHER_ORG}'"),
        "DELETE FROM handoff_bindings".to_string(),
    ] {
        assert!(env.sql(&sql).is_err(), "{sql}");
    }
}

#[tokio::test]
async fn an_unlinked_merge_warns_the_same_way_whatever_the_cause() {
    let env = Env::new().await;
    let linked = env.work("linked.txt").await;
    let binding = env.bound(&linked, &linked.session).await;
    env.review(&reviewer(), &linked, Some(&binding)).await.unwrap();
    let (_, dry, merged) = env.merge_warnings(&linked).await;
    assert!(dry.is_null() && merged.is_null(), "a linked release has no warning: {dry} {merged}");

    let none = env.work("none.txt").await;
    let (_, dry, merged) = env.merge_warnings(&none).await;
    assert!(dry.as_str().is_some_and(|s| s.contains("no sealed handoff")), "{dry}");
    assert_eq!(dry, merged);

    // A handoff that exists but no longer counts reads like none at all.
    let stale = env.work("stale.txt").await;
    let binding = env.bound(&stale, &stale.session).await;
    env.review(&reviewer(), &stale, Some(&binding)).await.unwrap();
    env.bound(&stale, &stale.session).await;
    let (_, stale_dry, stale_merged) = env.merge_warnings(&stale).await;
    assert_eq!((&stale_dry, &stale_merged), (&dry, &merged));
}

#[tokio::test]
async fn a_failed_freeze_keeps_the_merge_event() {
    let env = Env::new().await;
    let w = env.work("first.txt").await;
    let binding = env.bound(&w, &w.session).await;
    env.review(&reviewer(), &w, Some(&binding)).await.unwrap();
    env.sql(
        "CREATE TRIGGER fail_freeze AFTER UPDATE OF merge_commit ON handoff_bindings \
         BEGIN SELECT RAISE(ABORT, 'forced'); END",
    )
    .unwrap();
    let (merge, dry, merged) = env.merge_warnings(&w).await;
    assert!(dry.is_null(), "the citation is valid: {dry}");
    assert!(merged.is_string(), "the failed link is reported: {merged}");
    let (events, released): (i64, i64) = env
        .hub
        .db()
        .read(move |c| {
            Ok(c.query_row(
                "SELECT (SELECT COUNT(*) FROM event_log WHERE channel = 'agent.git.merged' \
                          AND json_extract(payload, '$.commit_hash') = ?1), \
                        (SELECT COUNT(*) FROM handoff_bindings WHERE released_at IS NOT NULL)",
                [&merge],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .unwrap();
    assert_eq!((events, released), (1, 0));
}

#[tokio::test]
async fn older_task_deletion_shifts_grant_ordinal_and_warns_without_blocking_reexport() {
    let env = Env::new().await;
    let first = env.ok(&lead(), "task_add", json!({ "title": "older-task" })).await["id"].as_i64().unwrap();
    let w = env.work("second.txt").await;
    assert!(first < w.task);
    let binding = env.bound(&w, &w.session).await;
    env.review(&reviewer(), &w, Some(&binding)).await.unwrap();
    let merge = env.merge(&w).await;

    // 1. Export org bundle BEFORE deleting the older task: artifact index records task_id == 2.
    let before = env.ok(&auditor_1(), "evidence_bundle_export", json!({ "key_id": KEY_ID })).await;
    let before_digest = before["manifest_digest"].as_str().unwrap().to_string();
    let before_artifacts: Value =
        serde_json::from_str(before["files"]["artifacts/index.json"].as_str().unwrap()).unwrap();
    let before_entry = before_artifacts
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["revision_id"] == w.rev)
        .expect("exported bundle must carry the released revision");
    assert_eq!(before_entry["task_id"], 2);

    // Grant BEFORE any deletion: ordinal matches (2) and no ordinal_warning is emitted.
    let clean = env
        .try_act(
            &human(),
            "handoff_receipt_grant",
            json!({
                "task_id": w.task,
                "merge_commit": merge,
                "auditor": "auditor-1",
                "manifest_digest": before_digest,
                "key_id": KEY_ID,
            }),
        )
        .await
        .unwrap();
    assert_eq!(clean["target"]["task_id"], 2);
    assert!(clean.get("ordinal_warning").is_none(), "clean grant must not warn: {clean}");

    // 2. Delete the older task AFTER the export: live ordinal shifts 2 -> 1!
    env.ok(&lead(), "task_delete", json!({ "id": first })).await;

    let shifted = env
        .try_act(
            &human(),
            "handoff_receipt_grant",
            json!({
                "task_id": w.task,
                "merge_commit": merge,
                "auditor": "auditor-1",
                "manifest_digest": before_digest,
                "key_id": KEY_ID,
            }),
        )
        .await
        .unwrap();
    assert_eq!(shifted["target"]["task_id"], 1, "deleting older task shifts live ordinal 2 -> 1");
    let warning = shifted["ordinal_warning"]
        .as_str()
        .expect("grant after post-release older-task deletion must warn via ordinal_warning");
    assert!(warning.contains("older task"), "{warning}");
    assert!(!warning.contains("older-task"), "warning must not leak deleted task title");

    // 3. Recovery: exporting a fresh post-delete bundle matches the live ordinal (1),
    //    and granting against it is NOT blocked.
    let after = env.ok(&auditor_1(), "evidence_bundle_export", json!({ "key_id": KEY_ID })).await;
    let after_digest = after["manifest_digest"].as_str().unwrap().to_string();
    let after_artifacts: Value =
        serde_json::from_str(after["files"]["artifacts/index.json"].as_str().unwrap()).unwrap();
    let after_entry = after_artifacts
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["revision_id"] == w.rev)
        .expect("re-exported bundle must carry the released revision");
    assert_eq!(after_entry["task_id"], 1);
    let recovered = env
        .try_act(
            &human(),
            "handoff_receipt_grant",
            json!({
                "task_id": w.task,
                "merge_commit": merge,
                "auditor": "auditor-1",
                "manifest_digest": after_digest,
                "key_id": KEY_ID,
            }),
        )
        .await
        .unwrap();
    assert_eq!(recovered["target"]["task_id"], after_entry["task_id"]);
}

#[tokio::test]
async fn handoff_receipt_grant_refuses_when_released_task_was_deleted() {
    let env = Env::new().await;
    let _first = env.ok(&lead(), "task_add", json!({ "title": "first" })).await["id"].as_i64().unwrap();
    let w = env.work("self-deleted.txt").await;
    let binding = env.bound(&w, &w.session).await;
    env.review(&reviewer(), &w, Some(&binding)).await.unwrap();
    let merge = env.merge(&w).await;

    env.ok(&lead(), "task_delete", json!({ "id": w.task })).await;
    let err = env.grant(&human(), &w, &merge).await.unwrap_err();
    assert_eq!(reason(&err), "handoff_task_deleted", "{err:?}");
}

#[tokio::test]
async fn handoff_receipt_grant_warns_on_checkpoint_snapshot_drift_and_cascaded_subtree_delete() {
    // 1. Direct row deletion (without `agent.task.deleted`) is still caught via a post-release
    //    `org` checkpoint snapshot whose frozen `task_ids` disagree with the live ordinal.
    let env = Env::new().await;
    let first = env.ok(&lead(), "task_add", json!({ "title": "snap-first" })).await["id"].as_i64().unwrap();
    let w = env.work("snap-second.txt").await;
    let binding = env.bound(&w, &w.session).await;
    env.review(&reviewer(), &w, Some(&binding)).await.unwrap();
    let merge = env.merge(&w).await;

    // Record a post-release org checkpoint + export snapshot capturing task_ids = [first, w.task].
    env.hub
        .db()
        .write(|tx| {
            let now = ua_core::time::now();
            let sum = ua_store::evidence_bundle::compute_org_window_checkpoint(
                tx,
                DEFAULT_ORG,
                "2020-01-01T00:00:00Z",
                &now,
                Some(ua_store::ledger::GENESIS_HASH),
            )?;
            let cp = ua_store::evidence::Checkpoint {
                checkpoint_id: "cp-snap-drift-1".into(),
                class: ua_store::evidence::CheckpointClass::Org,
                org_id: Some(DEFAULT_ORG.into()),
                seq: None,
                hash: None,
                window: Some(sum.window),
                global_from_hash: Some(sum.global_from_hash),
                global_head_hash: Some(sum.global_head_hash),
                org_row_count: Some(sum.org_row_count),
                org_chain_hash: Some(sum.org_chain_hash),
                key_id: KEY_ID.into(),
                signed_at: now.clone(),
            };
            ua_store::evidence::checkpoint_write(tx, &cp, "operator")?;
            ua_store::evidence_bundle::snapshot_checkpoint(tx, &cp.checkpoint_id, &now)?;
            Ok(())
        })
        .unwrap();

    // Remove the older task row directly without emitting `agent.task.deleted`.
    env.sql(&format!("DELETE FROM tasks WHERE org_id = '{DEFAULT_ORG}' AND id = {first}")).unwrap();
    let g = env.grant(&human(), &w, &merge).await.unwrap();
    assert_eq!(g["target"]["task_id"], 1);
    assert!(g["ordinal_warning"].as_str().is_some(), "snapshot drift must emit ordinal_warning: {g}");

    // 2. Cascaded subtree delete: reparent older task (`id < w2.task`) under a newer parent
    //    (`id > w2.task`), then delete the newer parent; `$.subtree` contains the older task.
    let env2 = Env::new().await;
    let old_child =
        env2.ok(&lead(), "task_add", json!({ "title": "old-child" })).await["id"].as_i64().unwrap();
    let w2 = env2.work("mid-release.txt").await;
    let newer_parent =
        env2.ok(&lead(), "task_add", json!({ "title": "newer-parent" })).await["id"].as_i64().unwrap();
    assert!(old_child < w2.task && w2.task < newer_parent);
    env2.sql(&format!("UPDATE tasks SET parent_id = {newer_parent} WHERE id = {old_child}")).unwrap();
    let binding2 = env2.bound(&w2, &w2.session).await;
    env2.review(&reviewer(), &w2, Some(&binding2)).await.unwrap();
    let merge2 = env2.merge(&w2).await;

    env2.ok(&lead(), "task_delete", json!({ "id": newer_parent })).await;
    let g2 = env2.grant(&human(), &w2, &merge2).await.unwrap();
    assert_eq!(g2["target"]["task_id"], 1);
    assert!(
        g2["ordinal_warning"].as_str().is_some(),
        "cascaded deletion of older reparented child must emit ordinal_warning: {g2}"
    );
}

#[tokio::test]
async fn handoff_receipt_grant_does_not_warn_for_prerelease_newer_or_other_org_deletes() {
    let env = Env::new().await;
    // Older task deleted BEFORE the release cannot shift any post-release bundle.
    let pre_deleted =
        env.ok(&lead(), "task_add", json!({ "title": "pre-release" })).await["id"].as_i64().unwrap();
    env.ok(&lead(), "task_delete", json!({ "id": pre_deleted })).await;

    // Seed an older task in OTHER_ORG (id < w.task) to verify cross-org isolation.
    let other_org_task: i64 = env
        .hub
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO tasks (title, status, priority, org_id, created_at, updated_at) \
                 VALUES ('other-org-older', 'open', 'med', ?1, '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')",
                [OTHER_ORG],
            )?;
            Ok(tx.last_insert_rowid())
        })
        .unwrap();

    let w = env.work("released.txt").await;
    assert!(other_org_task < w.task);
    let newer = env.ok(&lead(), "task_add", json!({ "title": "newer-task" })).await["id"].as_i64().unwrap();
    assert!(newer > w.task);

    let binding = env.bound(&w, &w.session).await;
    env.review(&reviewer(), &w, Some(&binding)).await.unwrap();
    let merge = env.merge(&w).await;

    // Delete a newer task in DEFAULT_ORG after release: does not shift `w.task`'s ordinal.
    env.ok(&lead(), "task_delete", json!({ "id": newer })).await;

    // Delete the older task in OTHER_ORG after release (with ledger event in OTHER_ORG):
    // must not affect DEFAULT_ORG.
    let other_lead = Caller { org_id: OTHER_ORG.into(), ..lead() };
    env.ok(&other_lead, "task_delete", json!({ "id": other_org_task })).await;

    let g = env.grant(&human(), &w, &merge).await.unwrap();
    assert_eq!(g["target"]["task_id"], 1);
    assert!(
        g.get("ordinal_warning").is_none(),
        "pre-release, newer-task, and other-org deletes must not warn: {g}"
    );
}

#[tokio::test]
async fn recipient_reads_binding_on_message_cites_and_merges_without_manual_id() {
    let env = Env::new().await;
    let w = env.work("auto-binding.txt").await;
    let message = env.message(w.task, &w.head, REPO).await;

    // Before sealing, the recipient's message_list view carries no handoff_binding key.
    let before = env.ok(&reviewer(), "message_list", json!({ "message_id": message })).await;
    let before_row = &before["messages"][0];
    assert!(before_row.get("handoff_binding").is_none(), "unbound message has no binding: {before_row}");

    // Builder seals the draft bound to the handoff message and does NOT send the binding id
    // to the reviewer out of band.
    let note = env.draft(&w.session).await;
    let sealed = env.seal(note, &message, w.rev).await.unwrap();
    let expected = sealed["handoff_binding"].as_str().unwrap().to_string();

    // Reviewer discovers the binding directly from its inbox (and message_list), cites it
    // on the review check, and the release links and verifies cleanly.
    let inbox = env.act(&reviewer(), "message_inbox", json!({ "act": "handoff" })).await;
    let inbox_row = inbox["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["message_id"] == message)
        .expect("bound handoff message in reviewer inbox");
    let discovered = inbox_row["handoff_binding"]
        .as_str()
        .expect("verified recipient sees handoff_binding on inbox read")
        .to_string();
    assert_eq!(discovered, expected);

    let listed = env.ok(&reviewer(), "message_list", json!({ "message_id": message })).await;
    assert_eq!(listed["messages"][0]["handoff_binding"].as_str(), Some(discovered.as_str()));

    env.review(&reviewer(), &w, Some(&discovered)).await.unwrap();
    let merge = env.merge(&w).await;
    let g = env.signed_grant(&w, &merge).await;
    assert_eq!(g["target"]["binding_id"], discovered.as_str());
    env.receipt(&auditor_1(), &merge).await.unwrap();

    // Once released, the binding is no longer an active citable binding on message reads.
    let after_release = env.ok(&reviewer(), "message_list", json!({ "message_id": message })).await;
    assert!(
        after_release["messages"][0].get("handoff_binding").is_none(),
        "released binding must not be surfaced as active: {after_release}"
    );
}

#[tokio::test]
async fn non_recipients_other_sessions_and_superseded_seals_never_see_handoff_binding() {
    let env = Env::new().await;
    let w = env.work("disclosure-boundary.txt").await;

    // 1. Label-addressed handoff message: compare every non-recipient's view before vs after seal.
    let message = env.message(w.task, &w.head, REPO).await;

    let other_agent = agent("builder-3");
    let other_org_recipient = Caller { org_id: OTHER_ORG.into(), ..reviewer() };
    let unverified_reader = Caller::local("builder-2", Transport::Stdio);

    let sender_before = env.ok(&builder(), "message_list", json!({ "message_id": message })).await;
    let other_before = env.ok(&other_agent, "message_list", json!({ "message_id": message })).await;
    let lead_before = env.ok(&lead(), "message_list", json!({ "message_id": message })).await;
    let human_before =
        env.ok(&human(), "message_list", json!({ "to_agent": "builder-2", "message_id": message })).await;
    // In a multi-org hub an unverified local caller is refused identically before and after seal.
    let unverified_before = env
        .call(&unverified_reader, "message_list", json!({ "to_agent": "builder-2", "message_id": message }))
        .await
        .unwrap_err();
    let other_org_before =
        env.ok(&other_org_recipient, "message_list", json!({ "message_id": message })).await;

    let note = env.draft(&w.session).await;
    let sealed = env.seal(note, &message, w.rev).await.unwrap();
    let binding_v1 = sealed["handoff_binding"].as_str().unwrap().to_string();

    // Every non-recipient view is byte-for-byte identical before and after the seal.
    assert_eq!(
        env.ok(&builder(), "message_list", json!({ "message_id": message })).await,
        sender_before,
        "sender view must not change after seal"
    );
    assert_eq!(
        env.ok(&other_agent, "message_list", json!({ "message_id": message })).await,
        other_before,
        "other agent view must not change after seal"
    );
    assert_eq!(
        env.ok(&lead(), "message_list", json!({ "message_id": message })).await,
        lead_before,
        "coordinator view must not change after seal"
    );
    assert_eq!(
        env.ok(&human(), "message_list", json!({ "to_agent": "builder-2", "message_id": message })).await,
        human_before,
        "human operator / unrestricted view must not change after seal"
    );
    assert_eq!(
        format!(
            "{:?}",
            env.call(
                &unverified_reader,
                "message_list",
                json!({ "to_agent": "builder-2", "message_id": message })
            )
            .await
            .unwrap_err()
        ),
        format!("{unverified_before:?}"),
        "unverified caller must see no difference after seal"
    );
    assert_eq!(
        env.ok(&other_org_recipient, "message_list", json!({ "message_id": message })).await,
        other_org_before,
        "other organization with same agent label must not see handoff_binding"
    );

    // Verified recipient sees binding_v1.
    let rec_v1 = env.ok(&reviewer(), "message_list", json!({ "message_id": message })).await;
    assert_eq!(rec_v1["messages"][0]["handoff_binding"].as_str(), Some(binding_v1.as_str()));

    // 2. Superseded seal (via session_rotate): binding_v1 disappears completely; successor's
    //    new seal on the same message surfaces ONLY the new binding id.
    let rotated = env.act(&builder(), "session_rotate", json!({ "session_id": w.session })).await;
    let after_supersede = env.ok(&reviewer(), "message_list", json!({ "message_id": message })).await;
    assert!(
        after_supersede["messages"][0].get("handoff_binding").is_none(),
        "superseded seal's binding must not be shown: {after_supersede}"
    );
    let note2 = env.draft(rotated["new_session_id"].as_str().unwrap()).await;
    let binding_v2 =
        env.seal(note2, &message, w.rev).await.unwrap()["handoff_binding"].as_str().unwrap().to_string();
    assert_ne!(binding_v1, binding_v2);
    let rec_v2 = env.ok(&reviewer(), "message_list", json!({ "message_id": message })).await;
    assert_eq!(rec_v2["messages"][0]["handoff_binding"].as_str(), Some(binding_v2.as_str()));

    // 3. Session-targeted handoff message: only the named session sees handoff_binding;
    //    another session of the same recipient (and label-level reads) see no difference.
    let sess_r1 = env
        .ok(&reviewer(), "session_start", json!({ "kind": "interactive", "task_id": w.task }))
        .await["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let sess_r2 = env
        .ok(&reviewer(), "session_start", json!({ "kind": "interactive", "task_id": w.task }))
        .await["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let sess_msg = env
        .ok(
            &builder(),
            "message_send",
            json!({
                "act": "handoff",
                "to_session": sess_r1,
                "task_id": w.task,
                "body": MARKER,
                "handoff": { "done": [MARKER], "next_action": "review", "reviewed_head_sha": w.head, "repo": REPO },
            }),
        )
        .await["message_id"]
        .as_str()
        .unwrap()
        .to_string();

    let other_sess_before =
        env.ok(&reviewer(), "message_list", json!({ "session_id": sess_r2, "message_id": sess_msg })).await;
    let label_read_before = env.ok(&reviewer(), "message_list", json!({ "message_id": sess_msg })).await;
    let human_sess_before =
        env.ok(&human(), "message_list", json!({ "to_agent": "builder-2", "message_id": sess_msg })).await;

    let note3 = env.draft(rotated["new_session_id"].as_str().unwrap()).await;
    let sess_binding =
        env.seal(note3, &sess_msg, w.rev).await.unwrap()["handoff_binding"].as_str().unwrap().to_string();

    assert_eq!(
        env.ok(&reviewer(), "message_list", json!({ "session_id": sess_r2, "message_id": sess_msg })).await,
        other_sess_before,
        "another session of the recipient must see no difference after seal"
    );
    assert_eq!(
        env.ok(&reviewer(), "message_list", json!({ "message_id": sess_msg })).await,
        label_read_before,
        "label read without target session_id must see no difference after seal"
    );
    assert_eq!(
        env.ok(&human(), "message_list", json!({ "to_agent": "builder-2", "message_id": sess_msg })).await,
        human_sess_before,
        "unrestricted operator reading session-targeted message must see no difference after seal"
    );

    let target_sess_list =
        env.ok(&reviewer(), "message_list", json!({ "session_id": sess_r1, "message_id": sess_msg })).await;
    assert_eq!(
        target_sess_list["messages"][0]["handoff_binding"].as_str(),
        Some(sess_binding.as_str()),
        "target session sees handoff_binding via message_list"
    );
    let target_sess_inbox =
        env.act(&reviewer(), "message_inbox", json!({ "session_id": sess_r1, "act": "handoff" })).await;
    let inbox_match = target_sess_inbox["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["message_id"] == sess_msg)
        .expect("session-targeted handoff in target session inbox");
    assert_eq!(
        inbox_match["handoff_binding"].as_str(),
        Some(sess_binding.as_str()),
        "target session sees handoff_binding via message_inbox"
    );

    // 4. `session_packet` (`prior_handoff`): verified recipient with matching session sees
    //    `handoff_binding`; sender, human operator, and recipient reading another session do not.
    let pkt_target =
        env.ok(&reviewer(), "session_packet", json!({ "task_id": w.task, "session_id": sess_r1 })).await;
    assert_eq!(
        pkt_target["prior_handoff"]["handoff_binding"].as_str(),
        Some(sess_binding.as_str()),
        "target session sees handoff_binding on session_packet prior_handoff: {pkt_target}"
    );
    let pkt_other_sess =
        env.ok(&reviewer(), "session_packet", json!({ "task_id": w.task, "session_id": sess_r2 })).await;
    assert!(
        pkt_other_sess["prior_handoff"].get("handoff_binding").is_none(),
        "other session must not see handoff_binding on session_packet: {pkt_other_sess}"
    );
    let pkt_sender = env.ok(&builder(), "session_packet", json!({ "task_id": w.task })).await;
    assert!(
        pkt_sender["prior_handoff"].get("handoff_binding").is_none(),
        "sender must not see handoff_binding on session_packet: {pkt_sender}"
    );
    let pkt_human = env.ok(&human(), "session_packet", json!({ "task_id": w.task })).await;
    assert!(
        pkt_human["prior_handoff"].get("handoff_binding").is_none(),
        "human operator must not see handoff_binding on session_packet: {pkt_human}"
    );

    // 5. Principal-id mismatch: when `message_index.recipient_id` pins an agent_id, a caller
    //    with the same label but a different `PrincipalKind::Agent` id does not see the binding,
    //    while the matching agent_id does.
    let imposter_agent_id = "0190a5b2-0000-7000-8000-00000000bb99";
    let sess_msg_for_sql = sess_msg.clone();
    let real_agent_id: String = env
        .hub
        .db()
        .write(move |tx| {
            let aid: String = tx.query_row(
                "SELECT agent_id FROM agents WHERE org_id = ?1 AND label = 'builder-2'",
                [DEFAULT_ORG],
                |r| r.get(0),
            )?;
            tx.execute(
                "UPDATE message_index SET recipient_id = ?1 WHERE org_id = ?2 AND message_id = ?3",
                rusqlite::params![&aid, DEFAULT_ORG, &sess_msg_for_sql],
            )?;
            Ok(aid)
        })
        .unwrap();
    let imposter = Caller {
        principal_kind: Some(PrincipalKind::Agent),
        principal_id: Some(imposter_agent_id.into()),
        ..reviewer()
    };
    let imposter_view =
        env.ok(&imposter, "message_list", json!({ "session_id": sess_r1, "message_id": sess_msg })).await;
    assert!(
        imposter_view["messages"][0].get("handoff_binding").is_none(),
        "different agent principal_id must not see handoff_binding: {imposter_view}"
    );
    let real_principal = Caller {
        principal_kind: Some(PrincipalKind::Agent),
        principal_id: Some(real_agent_id),
        ..reviewer()
    };
    let real_view = env
        .ok(&real_principal, "message_list", json!({ "session_id": sess_r1, "message_id": sess_msg }))
        .await;
    assert_eq!(real_view["messages"][0]["handoff_binding"].as_str(), Some(sess_binding.as_str()));

    // 6. Single-org unverified local caller (no OTHER_ORG row): can read the message row,
    //    and its view is byte-for-byte identical before and after sealing (no `handoff_binding`).
    let single_env = Env::new_single_org().await;
    let sw = single_env.work("single-org.txt").await;
    let smsg = single_env.message(sw.task, &sw.head, REPO).await;
    let local_before = single_env
        .ok(&unverified_reader, "message_list", json!({ "to_agent": "builder-2", "message_id": smsg }))
        .await;
    assert_eq!(local_before["messages"].as_array().unwrap().len(), 1);
    assert!(local_before["messages"][0].get("handoff_binding").is_none());
    let snote = single_env.draft(&sw.session).await;
    let ssealed = single_env.seal(snote, &smsg, sw.rev).await.unwrap();
    assert!(ssealed["handoff_binding"].as_str().is_some());
    let local_after = single_env
        .ok(&unverified_reader, "message_list", json!({ "to_agent": "builder-2", "message_id": smsg }))
        .await;
    assert_eq!(local_after, local_before, "unverified single-org reader must never see handoff_binding");
}
