//! Plan starts (`#3491`, `docs/plan-starts.md`): a hub owner approves a plan
//! and one start of each item with it; the plan's lead then starts exactly
//! those tasks, once each. Every hub here runs with a policy file, enforced
//! profiles and a live browser session, as the owner's own does.

use std::path::PathBuf;
use std::sync::Arc;

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, PrincipalKind, Profile, UaError, identity::Transport};
use ua_tools::people::{UiSessionFence, scope_ui_session};
use ua_tools::{Hub, Registry, builtin_registry, grant};

const NODE: &str = "node-a";
const NODE_2: &str = "node-b";
const POLICY: &str = "\
version: 1
enabled: true
default_action: allow
rules:
  - name: dispatch-rate
    type: rate_limit
    tool: dispatch_task
    max_calls: 100
    window_seconds: 600
";

struct H {
    _dir: tempfile::TempDir,
    policy: PathBuf,
    hub: Hub,
    reg: Registry,
}

fn reason(e: &UaError) -> String {
    e.reason_code().map(str::to_string).unwrap_or_else(|| e.code().to_string())
}

fn facts() -> Value {
    json!({
        "backends": ["codex", "agy"],
        "code_sha": "a".repeat(40),
        "worktree_roots": [{ "path": "/srv/work", "realpath": "/srv/work", "exists": true }],
    })
}

impl H {
    async fn new() -> Self {
        Self::with(|_| {}).await
    }

    async fn with(tune: impl FnOnce(&mut Config)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let policy = dir.path().join("policy.yaml");
        std::fs::write(&policy, POLICY).unwrap();
        let mut cfg = Config::for_home(dir.path().join("home"));
        cfg.policy_file = Some(policy.clone());
        cfg.human_identities = vec!["operator".into(), "owner-2".into()];
        cfg.lifecycle_operators = Some(vec!["operator".into()]);
        cfg.profiles.insert("operator".into(), "coordinator".into());
        cfg.profiles.insert("owner-2".into(), "coordinator".into());
        cfg.approval_owner_dispatch_self_approve_enabled = true;
        cfg.plan_start_approval_enabled = true;
        tune(&mut cfg);
        let hub = Hub::in_memory(cfg).unwrap();
        ua_tools::people::bootstrap(&hub).unwrap();
        hub.db()
            .write(|tx| {
                for label in ["lead-1", "lead-2", "builder-1", "builder-2"] {
                    tx.execute(
                        "INSERT INTO agents (org_id, label, agent_id, created_at, updated_at) \
                         VALUES ('default', ?1, 'id-' || ?1, '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')",
                        [label],
                    )?;
                }
                for label in ["operator", "owner-2"] {
                    tx.execute(
                        "INSERT INTO ui_sessions (org_id, id_hash, label, csrf, method, created_at, expires_at, \
                         user_id) SELECT 'default', 'live-' || ?1, ?1, 'c', 'login_link', \
                         '2026-01-01T00:00:00+00:00', '2099-01-01T00:00:00+00:00', user_id \
                         FROM org_memberships WHERE org_id = 'default' AND name = ?1",
                        [label],
                    )?;
                }
                Ok(())
            })
            .unwrap();
        let h = Self { _dir: dir, policy, hub, reg: builtin_registry() };
        h.ok(&agent("builder-1"), "node_register", json!({ "node": NODE, "facts": facts() })).await;
        h.ok(&agent("builder-2"), "node_register", json!({ "node": NODE_2, "facts": facts() })).await;
        h
    }

    fn uid(&self, label: &str) -> String {
        self.text(&format!("SELECT user_id FROM org_memberships WHERE name = '{label}'"))
    }

    fn person(&self, label: &str) -> Caller {
        Caller {
            kind: ActorKind::Human,
            profile: Profile::Coordinator,
            principal_kind: Some(PrincipalKind::User),
            principal_id: Some(self.uid(label)),
            ..agent(label)
        }
    }

    /// The fence the cookie boundary builds for `label`'s browser session.
    fn fence(&self, label: &str) -> UiSessionFence {
        let uid = self.uid(label);
        let generation = self
            .hub
            .db()
            .read(|c| ua_tools::people::membership_generation(c, DEFAULT_ORG, &uid))
            .unwrap()
            .unwrap();
        UiSessionFence {
            id_hash: format!("live-{label}"),
            generation,
            user_id: uid,
            org_id: DEFAULT_ORG.into(),
            narrow_approval_resolve: false,
            direct_owner_dispatch_self_approve: true,
        }
    }

    async fn call(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, who, tool, args).await
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Value {
        self.call(who, tool, args.clone()).await.unwrap_or_else(|e| panic!("{tool}({args}) failed: {e:?}"))
    }

    async fn act(&self, who: &Caller, action: &str, params: Value) -> Result<Value, UaError> {
        self.call(who, "coordination_manage", json!({ "action": action, "params": params })).await
    }

    async fn act_ok(&self, who: &Caller, action: &str, params: Value) -> Value {
        self.act(who, action, params.clone())
            .await
            .unwrap_or_else(|e| panic!("{action}({params}) failed: {e:?}"))
    }

    /// `label`, a hub owner, acting from their signed-in browser.
    async fn browser(&self, label: &str, action: &str, params: Value) -> Result<Value, UaError> {
        let who = self.person(label);
        scope_ui_session(Some(self.fence(label)), self.act(&who, action, params)).await
    }

    async fn owner(&self, action: &str, params: Value) -> Value {
        self.browser("operator", action, params.clone())
            .await
            .unwrap_or_else(|e| panic!("{action}({params}) failed: {e:?}"))
    }

    /// `lead` files a plan with one item per `(worker, node, folder)`.
    async fn file(&self, lead: &str, items: &[(&str, &str, &str)]) -> String {
        let items: Vec<Value> = items
            .iter()
            .map(|(worker, node, cwd)| {
                json!({ "title": format!("Work in {cwd}"), "notes": "Do the work.", "planned_run": {
                    "agent": worker, "node": node, "backend": "agy", "cwd": cwd, "timeout_s": 600 } })
            })
            .collect();
        let v =
            self.act_ok(&agent(lead), "work_proposal_file", json!({ "title": "Plan", "items": items })).await;
        v["proposal"]["id"].as_str().unwrap().to_string()
    }

    /// The owner reads the preview and approves every item with its start.
    async fn approve(&self, pid: &str, n: usize) -> Value {
        let decisions = approve_all(n);
        let shown = self
            .owner("work_proposal_start_preview", json!({ "proposal_id": pid, "decisions": decisions }))
            .await["preview"]
            .clone();
        let starts = json!({ "expected_preview_sha256": shown["preview_sha256"] });
        self.owner(
            "work_proposal_decide",
            json!({ "proposal_id": pid, "decisions": decisions, "starts": starts }),
        )
        .await["proposal"]
            .clone()
    }

    /// One approved start by lead-1 for builder-1: `(proposal id, start)`.
    async fn one(&self) -> (String, Value) {
        let pid = self.file("lead-1", &[("builder-1", NODE, "/srv/work/a")]).await;
        let p = self.approve(&pid, 1).await;
        (pid, p["starts"][0].clone())
    }

    /// One approved start, spent: its node item is queued.
    async fn queued(&self) -> (String, Value) {
        let (pid, s) = self.one().await;
        self.ok(&agent("lead-1"), "dispatch_task", s["start_args"].clone()).await;
        (pid, s)
    }

    async fn claim(&self) -> Value {
        self.ok(&agent("builder-1"), "node_claim", json!({ "node": NODE })).await
    }

    fn sql(&self, sql: &str) {
        let sql = sql.to_string();
        self.hub.db().write(move |tx| Ok(tx.execute_batch(&sql)?)).unwrap();
    }

    fn text(&self, sql: &str) -> String {
        let sql = sql.to_string();
        self.hub
            .db()
            .read(move |c| Ok(c.query_row(&sql, [], |r| r.get::<_, Option<String>>(0))?))
            .unwrap()
            .unwrap_or_default()
    }

    fn num(&self, sql: &str) -> i64 {
        let sql = sql.to_string();
        self.hub.db().read(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?)).unwrap()
    }

    fn start_state(&self) -> (String, String) {
        (
            self.text("SELECT state FROM plan_starts ORDER BY id LIMIT 1"),
            self.text("SELECT state_reason FROM plan_starts ORDER BY id LIMIT 1"),
        )
    }

    fn approval(&self, s: &Value) -> String {
        self.text(&format!("SELECT status FROM approvals WHERE id = {}", s["approval_id"]))
    }

    fn runs(&self) -> i64 {
        self.num("SELECT COUNT(*) FROM dispatch_runs")
    }

    fn pending(&self) -> i64 {
        self.num("SELECT COUNT(*) FROM approvals WHERE status = 'pending'")
    }
}

/// A verified agent, as its own token makes it.
fn agent(label: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: Some(PrincipalKind::Agent),
        principal_id: Some(format!("id-{label}")),
        oauth: None,
    }
}

fn approve_all(n: usize) -> Value {
    json!((0..n).map(|i| json!({ "index": i, "approve": true })).collect::<Vec<_>>())
}

#[tokio::test]
async fn an_approved_plan_lets_its_lead_start_exactly_the_shown_work_once() {
    let h = H::new().await;
    let pid = h.file("lead-1", &[("builder-1", NODE, "/srv/work/a")]).await;
    let ask = json!({ "proposal_id": pid, "decisions": approve_all(1), "valid_hours": 4 });
    let events = h.num("SELECT COUNT(*) FROM event_log WHERE channel LIKE 'agent.%'");
    let shown = h.owner("work_proposal_start_preview", ask).await["preview"].clone();
    assert_eq!(h.num("SELECT COUNT(*) FROM event_log WHERE channel LIKE 'agent.%'"), events, "a read");
    assert_eq!(h.num("SELECT COUNT(*) FROM approvals"), 0);
    assert_eq!(shown["lead"], "lead-1");
    assert_eq!(shown["valid_hours"], 4);
    assert_eq!(shown["starts"][0]["agent"], "builder-1");
    assert_eq!(shown["starts"][0]["cwd"], "/srv/work/a");

    let p = h
        .owner(
            "work_proposal_decide",
            json!({ "proposal_id": pid, "decisions": approve_all(1),
                    "starts": { "expected_preview_sha256": shown["preview_sha256"], "valid_hours": 4 } }),
        )
        .await["proposal"]
        .clone();
    let s = p["starts"][0].clone();
    let tid = s["task_id"].as_i64().unwrap();
    assert_eq!((s["state"].as_str(), s["lead"].as_str()), (Some("active"), Some("lead-1")));
    // An ordinary one-shot approval: asked for by the lead, given by the owner.
    let row = h.text(&format!(
        "SELECT tool || '|' || status || '|' || requested_by || '|' || requested_by_kind || '|' || requested_by_id \
         || '|' || resolved_by || '|' || resolved_by_kind || '|' || (resolved_by_id = '{}') FROM approvals",
        h.uid("operator")
    ));
    assert_eq!(row, "dispatch_task|approved|lead-1|agent|id-lead-1|operator|user|1");
    assert_eq!(h.runs(), 0, "approving starts nothing by itself");
    // The lead, and only the lead, is told what it may start.
    let mail = h.act_ok(&agent("lead-1"), "message_inbox", json!({})).await;
    assert_eq!(mail["messages"].as_array().map(Vec::len), Some(1), "{mail}");
    let m = &mail["messages"][0];
    assert_eq!((&m["from_agent"], &m["sender_kind"]), (&json!("hub-plans"), &json!("hub")));
    for part in [pid.as_str(), &format!("#{tid}"), "4 h", "approves nothing"] {
        assert!(m["body"].as_str().unwrap().contains(part), "{part:?} is missing from {m}");
    }
    let other = h.act_ok(&agent("builder-1"), "message_inbox", json!({})).await;
    assert_eq!(other["messages"], json!([]), "{other}");

    // The lead starts it; the prompt is the shown one with its two ids filled.
    let out = h.ok(&agent("lead-1"), "dispatch_task", s["start_args"].clone()).await;
    let run_id = out["run_id"].as_str().unwrap().to_string();
    let prompt = shown["starts"][0]["prompt"].as_str().unwrap();
    let prompt = prompt.replace("{task_id}", &tid.to_string()).replace("{run_id}", &run_id);
    assert!(prompt.contains("at most 7000 characters"), "the node keeps 8000 and drops the rest: {prompt}");
    assert!(prompt.contains("plain path:line, not as a link"), "links use up the limit: {prompt}");
    assert_eq!(h.text("SELECT prompt FROM node_dispatch"), prompt);
    assert_eq!(h.start_state().0, "spent");
    assert_eq!(h.approval(&s), "consumed");
    assert_eq!(h.text("SELECT agent_label FROM dispatch_runs"), "builder-1");

    // The node's second check passes, and the work reaches it.
    let got = h.claim().await;
    assert_eq!(got["item"]["run_id"], json!(run_id), "{got}");

    // Once: the same call again starts nothing and asks for nothing.
    let e = h.call(&agent("lead-1"), "dispatch_task", s["start_args"].clone()).await.unwrap_err();
    assert_eq!(reason(&e), "plan_start_ended", "{e}");
    assert_eq!((h.runs(), h.pending()), (1, 0));
    let kinds = "SELECT group_concat(json_extract(payload, '$.state'), ',') FROM (SELECT payload FROM event_log \
                 WHERE channel LIKE 'agent.work_proposal%' AND json_extract(payload, '$.state') IS NOT NULL ORDER BY seq)";
    assert_eq!(h.text(kinds), "active,spent");
}

#[tokio::test]
async fn approving_without_starts_creates_none_and_the_lead_gains_nothing() {
    let h = H::new().await;
    let pid = h.file("lead-1", &[("builder-1", NODE, "/srv/work/a")]).await;
    let p = h.owner("work_proposal_decide", json!({ "proposal_id": pid, "decisions": approve_all(1) })).await
        ["proposal"]
        .clone();
    assert!(p["starts"].is_null(), "{p}");
    let mail = h.act_ok(&agent("lead-1"), "message_inbox", json!({})).await;
    assert_eq!(mail["messages"], json!([]), "no start, no message: {mail}");
    let e = h
        .call(
            &agent("lead-1"),
            "dispatch_task",
            json!({ "task_id": p["items"][0]["task_id"], "agent": "builder-1", "node": NODE }),
        )
        .await
        .unwrap_err();
    assert!(matches!(e, UaError::Denied { .. }), "{e:?}");
    assert_eq!((h.num("SELECT COUNT(*) FROM plan_starts"), h.num("SELECT COUNT(*) FROM approvals")), (0, 0));
}

#[tokio::test]
async fn only_a_hub_owner_in_their_browser_may_approve_starts() {
    let h = H::new().await;
    let pid = h.file("lead-1", &[("builder-1", NODE, "/srv/work/a")]).await;
    let ask = json!({ "proposal_id": pid, "decisions": approve_all(1) });
    let shown = h.owner("work_proposal_start_preview", ask.clone()).await["preview"].clone();
    let mut decide = ask.clone();
    decide["starts"] = json!({ "expected_preview_sha256": shown["preview_sha256"] });

    let owner = h.person("operator");
    for (action, params) in [("work_proposal_start_preview", &ask), ("work_proposal_decide", &decide)] {
        // The same person without the browser session.
        let e = h.act(&owner, action, params.clone()).await.unwrap_err();
        assert_eq!(reason(&e), "plan_start_owner_session_required", "{action}: {e}");
        // A session without the direct capability, as a nested call has.
        let nested = UiSessionFence { direct_owner_dispatch_self_approve: false, ..h.fence("operator") };
        let e = scope_ui_session(Some(nested), h.act(&owner, action, params.clone())).await.unwrap_err();
        assert_eq!(reason(&e), "plan_start_owner_session_required", "{action}: {e}");
        // Another person's session.
        let e = scope_ui_session(Some(h.fence("owner-2")), h.act(&owner, action, params.clone()))
            .await
            .unwrap_err();
        assert_eq!(reason(&e), "plan_start_owner_session_required", "{action}: {e}");
        // A profile that may not resolve approvals.
        let narrow = Caller { profile: Profile::Developer, ..owner.clone() };
        let e = scope_ui_session(Some(h.fence("operator")), h.act(&narrow, action, params.clone()))
            .await
            .unwrap_err();
        assert_eq!(reason(&e), "plan_start_profile_denied", "{action}: {e}");
        // An agent, even inside a borrowed session.
        let e = scope_ui_session(Some(h.fence("operator")), h.act(&agent("lead-1"), action, params.clone()))
            .await
            .unwrap_err();
        assert!(matches!(e, UaError::Denied { .. }), "{action}: {e:?}");
    }
    // A preview shown to one owner is not another owner's.
    let e = h.browser("owner-2", "work_proposal_decide", decide.clone()).await.unwrap_err();
    assert_eq!(reason(&e), "plan_start_preview_changed", "{e}");
    // A revoked session.
    h.sql("UPDATE ui_sessions SET revoked_at = '2026-01-02T00:00:00+00:00' WHERE label = 'operator'");
    let e = h.browser("operator", "work_proposal_decide", decide.clone()).await.unwrap_err();
    assert!(matches!(e, UaError::Unauthenticated(_)), "{e:?}");
    assert_eq!(h.text("SELECT status FROM work_proposal_items"), "pending", "nothing was decided");
    assert_eq!(h.num("SELECT COUNT(*) FROM tasks") + h.num("SELECT COUNT(*) FROM approvals"), 0);
}

#[tokio::test]
async fn a_switched_off_hub_approves_no_starts() {
    let h = H::with(|c| c.plan_start_approval_enabled = false).await;
    let pid = h.file("lead-1", &[("builder-1", NODE, "/srv/work/a")]).await;
    let ask = json!({ "proposal_id": pid, "decisions": approve_all(1) });
    let e = h.browser("operator", "work_proposal_start_preview", ask.clone()).await.unwrap_err();
    assert_eq!(reason(&e), "plan_starts_disabled");
    let mut decide = ask;
    decide["starts"] = json!({ "expected_preview_sha256": "0".repeat(64) });
    let e = h.browser("operator", "work_proposal_decide", decide).await.unwrap_err();
    assert_eq!(reason(&e), "plan_starts_disabled");
}

#[tokio::test]
async fn a_preview_that_moved_or_a_plan_that_cannot_start_decides_nothing() {
    let h = H::new().await;
    let pid = h.file("lead-1", &[("builder-1", NODE, "/srv/work/a")]).await;
    let ask = json!({ "proposal_id": pid, "decisions": approve_all(1) });
    let shown = h.owner("work_proposal_start_preview", ask.clone()).await["preview"].clone();
    // The node reports other code between the preview and the click.
    let mut changed = facts();
    changed["code_sha"] = json!("b".repeat(40));
    h.ok(&agent("builder-1"), "node_register", json!({ "node": NODE, "facts": changed })).await;
    let mut decide = ask;
    decide["starts"] = json!({ "expected_preview_sha256": shown["preview_sha256"] });
    let e = h.browser("operator", "work_proposal_decide", decide).await.unwrap_err();
    assert_eq!(reason(&e), "plan_start_preview_changed", "{e}");
    assert_eq!(h.text("SELECT status FROM work_proposal_items"), "pending");

    // Nobody may be approved to start themselves.
    let own = h.file("builder-1", &[("builder-1", NODE, "/srv/work/a")]).await;
    let e = h
        .browser(
            "operator",
            "work_proposal_start_preview",
            json!({ "proposal_id": own, "decisions": approve_all(1) }),
        )
        .await
        .unwrap_err();
    assert_eq!(reason(&e), "plan_lead_is_worker", "{e}");
    // A plan a person filed has no lead.
    let v = h
        .act_ok(
            &h.person("operator"),
            "work_proposal_file",
            json!({ "title": "Mine", "items": [{ "title": "One" }] }),
        )
        .await;
    let e = h
        .browser(
            "operator",
            "work_proposal_start_preview",
            json!({ "proposal_id": v["proposal"]["id"], "decisions": approve_all(1) }),
        )
        .await
        .unwrap_err();
    assert_eq!(reason(&e), "plan_needs_agent_lead", "{e}");
    // An item without a planned run cannot start.
    let v = h
        .act_ok(
            &agent("lead-1"),
            "work_proposal_file",
            json!({ "title": "Loose", "items": [{ "title": "One" }] }),
        )
        .await;
    let ask = json!({ "proposal_id": v["proposal"]["id"], "decisions": approve_all(1) });
    let e = h.browser("operator", "work_proposal_start_preview", ask).await.unwrap_err();
    assert!(e.to_string().contains("no planned run"), "{e}");
}

#[tokio::test]
async fn nobody_but_the_lead_with_the_exact_call_can_spend_a_start() {
    let h = H::new().await;
    let pid =
        h.file("lead-1", &[("builder-1", NODE, "/srv/work/a"), ("builder-2", NODE_2, "/srv/work/b")]).await;
    let p = h.approve(&pid, 2).await;
    let args = p["starts"][0]["start_args"].clone();
    let lead = agent("lead-1");

    // Every argument is bound, and none may be left out.
    let changes: [(&str, Value); 12] = [
        ("prompt", json!("something else")),
        ("harness", json!("echo")),
        ("agent", json!("builder-2")),
        ("node", json!(NODE_2)),
        ("backend", json!("codex")),
        ("node_cwd", json!("/srv/work/b")),
        ("node_timeout_s", json!(601)),
        ("lease_seconds", json!(60)),
        ("review_on_finish", json!(false)),
        ("reviewer_user_id", json!(h.uid("owner-2"))),
        ("node_cwd", Value::Null),
        ("reviewer_user_id", Value::Null),
    ];
    for (key, value) in changes {
        let mut a = args.clone();
        a[key] = value.clone();
        let e = h.call(&lead, "dispatch_task", a).await.unwrap_err();
        assert!(!matches!(e, UaError::ApprovalRequired { .. }), "{key}={value}: {e:?}");
        assert_eq!((h.runs(), h.pending()), (0, 0), "{key}={value}: {e}");
    }
    let mut other_task = args.clone();
    other_task["task_id"] = p["starts"][1]["task_id"].clone();
    let e = h.call(&lead, "dispatch_task", other_task).await.unwrap_err();
    assert_eq!(reason(&e), "plan_start_binding_changed", "{e}");

    // Another agent, the lead's label without its id, and a run or OAuth credential.
    for who in [agent("lead-2"), Caller { principal_kind: None, principal_id: None, ..lead.clone() }] {
        let e = h.call(&who, "dispatch_task", args.clone()).await.unwrap_err();
        assert!(matches!(e, UaError::Denied { .. }), "{e:?}");
    }
    let g = grant::SessionGrant {
        tools: ["dispatch_task".to_string()].into(),
        credential_id: "0".repeat(16),
        binding: grant::GrantBinding::DispatchRun { run_id: "r".into(), fence: 1 },
        task_id: None,
    };
    let e = grant::scope(Some(Arc::new(g)), h.call(&lead, "dispatch_task", args.clone())).await.unwrap_err();
    assert!(matches!(e, UaError::Denied { .. }), "{e:?}");

    // The approval cannot be resolved into anything else.
    let id = p["starts"][0]["approval_id"].clone();
    for who in ["operator", "owner-2"] {
        let call = json!({ "id": id, "decision": "approve" });
        let person = h.person(who);
        let e = scope_ui_session(Some(h.fence(who)), h.call(&person, "approval_resolve", call))
            .await
            .unwrap_err();
        assert!(
            matches!(e, UaError::Conflict(_) | UaError::Denied { .. } | UaError::InvalidArgument(_)),
            "{e:?}"
        );
    }
    assert_eq!((h.runs(), h.pending()), (0, 0));
    assert_eq!(h.start_state(), ("active".into(), String::new()), "wrong calls cost the lead nothing");

    // The worker itself asks for its own approval; the lead's stays unspent
    // until that start really happens.
    let e = h.call(&agent("builder-1"), "dispatch_task", args.clone()).await.unwrap_err();
    let UaError::ApprovalRequired { approval_id, .. } = e else { panic!("{e:?}") };
    assert_ne!(json!(approval_id), id);
    assert_eq!(h.approval(&p["starts"][0]), "approved");
    let mut plain = args.clone();
    plain.as_object_mut().unwrap().retain(|_, v| !v.is_null());
    h.ok(&lead, "dispatch_task", plain).await;
    assert_eq!(h.start_state().0, "spent");
}

/// One change per case; each must end the start for good.
fn drifts(tid: i64) -> Vec<(&'static str, String, &'static str)> {
    let t = |set: &str| format!("UPDATE tasks SET {set} WHERE id = {tid}");
    vec![
        ("title", t("title = 'Other'"), "contract_changed"),
        ("notes", t("notes = replace(notes, 'Do the work.', 'Do more.')"), "contract_changed"),
        ("folder", t("worktree_path = '/srv/work/z'"), "task_folder_changed"),
        ("owner", t("next_owner = 'builder-2'"), "task_owner_changed"),
        ("cancelled", t("status = 'cancelled'"), "task_closed"),
        (
            "cancelled and reopened",
            format!("{}; {}", t("status = 'cancelled'"), t("status = 'open'")),
            "task_closed",
        ),
        (
            "worker renamed",
            "UPDATE agents SET label = 'builder-9' WHERE label = 'builder-1'".into(),
            "worker_changed",
        ),
        (
            "node folders",
            format!(
                "UPDATE nodes SET facts_json = json_set(facts_json, '$.worktree_roots[0].realpath', '/srv/else') WHERE node = '{NODE}'"
            ),
            "node_changed",
        ),
        ("expired", String::new(), "expired"),
    ]
}

/// Move the clock past the starts' end: the rows are immutable, so the test
/// drops the guard for its own write.
const EXPIRE: &str = "DROP TRIGGER plan_starts_forward_only; \
                      UPDATE plan_starts SET expires_at = '2026-01-01T00:00:00+00:00'";

#[tokio::test]
async fn a_changed_fact_ends_an_unspent_start_for_good() {
    for (name, sql, why) in drifts(1) {
        let h = H::new().await;
        let (_, s) = h.one().await;
        assert_eq!(s["task_id"], 1);
        h.sql(if why == "expired" { EXPIRE } else { &sql });
        let e = h.call(&agent("lead-1"), "dispatch_task", s["start_args"].clone()).await.unwrap_err();
        assert_eq!(reason(&e), "plan_start_ended", "{name}: {e}");
        assert!(e.to_string().contains(why), "{name}: {e}");
        assert_eq!(h.approval(&s), "expired", "{name}: the approval leaves the list with it");
        assert_ne!(h.start_state().0, "active", "{name}");
        assert_eq!((h.runs(), h.pending()), (0, 0), "{name}");
        // The sweep finds the same thing with nobody calling.
        let h = H::new().await;
        let (_, s) = h.one().await;
        h.sql(if why == "expired" { EXPIRE } else { &sql });
        ua_tools::families::node_queue::sweep(&h.hub, None).unwrap();
        assert_eq!(h.approval(&s), "expired", "{name}");
        assert_eq!(h.start_state().1, why, "{name}");
    }
}

#[tokio::test]
async fn real_changes_end_a_start_even_when_they_are_undone() {
    // The policy file.
    let h = H::new().await;
    let (_, s) = h.one().await;
    std::fs::write(&h.policy, POLICY.replace("100", "99")).unwrap();
    let e = h.call(&agent("lead-1"), "dispatch_task", s["start_args"].clone()).await.unwrap_err();
    assert_eq!(reason(&e), "plan_start_ended", "{e}");
    std::fs::write(&h.policy, POLICY).unwrap();
    let e = h.call(&agent("lead-1"), "dispatch_task", s["start_args"].clone()).await.unwrap_err();
    assert_eq!(reason(&e), "plan_start_ended", "{e}");

    // The node, there and back again; an identical registration is not a change.
    let h = H::new().await;
    let (_, s) = h.one().await;
    let reg = |f: Value| json!({ "node": NODE, "facts": f });
    h.ok(&agent("builder-1"), "node_register", reg(facts())).await;
    ua_tools::families::node_queue::sweep(&h.hub, None).unwrap();
    assert_eq!(h.start_state().0, "active");
    let mut other = facts();
    other["code_sha"] = json!("b".repeat(40));
    h.ok(&agent("builder-1"), "node_register", reg(other)).await;
    h.ok(&agent("builder-1"), "node_register", reg(facts())).await;
    let e = h.call(&agent("lead-1"), "dispatch_task", s["start_args"].clone()).await.unwrap_err();
    assert!(e.to_string().contains("node_changed"), "{e}");

    // The lead, the worker and the owner.
    for (who, why) in [("lead-1", "lead_changed"), ("builder-1", "worker_changed")] {
        let h = H::new().await;
        let (_, s) = h.one().await;
        h.act_ok(&h.person("operator"), "agent_terminate", json!({ "agent": who, "reason": "test" })).await;
        ua_tools::families::node_queue::sweep(&h.hub, None).unwrap();
        assert_eq!(h.start_state().1, why, "{who}");
        assert_eq!(h.approval(&s), "expired");
    }
    let h = H::new().await;
    h.one().await;
    h.sql(&format!("UPDATE users SET status = 'suspended' WHERE id = '{}'", h.uid("operator")));
    ua_tools::families::node_queue::sweep(&h.hub, None).unwrap();
    assert_eq!(h.start_state().1, "approver_not_owner");

    // The approval, revoked on the Approvals page.
    let h = H::new().await;
    let (_, s) = h.one().await;
    h.ok(&h.person("operator"), "approval_resolve", json!({ "id": s["approval_id"], "decision": "revoke" }))
        .await;
    assert_eq!(h.start_state(), ("stopped".into(), "approval_revoked".into()));
    let e = h.call(&agent("lead-1"), "dispatch_task", s["start_args"].clone()).await.unwrap_err();
    assert_eq!(reason(&e), "plan_start_ended", "{e}");
}

const ENDED: &str = "SELECT payload FROM event_log WHERE channel = 'agent.work_proposal.start_ended'";
const ENDED_COUNT: &str = "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.work_proposal.start_ended'";

#[tokio::test]
async fn the_node_checks_again_before_the_work_begins() {
    // A renamed worker no longer reaches its node at all.
    for (name, sql, why) in drifts(1).into_iter().filter(|d| d.2 != "worker_changed") {
        let h = H::new().await;
        h.queued().await;
        h.sql(if why == "expired" { EXPIRE } else { &sql });
        let got = h.claim().await;
        assert!(got["item"].is_null(), "{name}: {got}");
        assert_eq!(h.text("SELECT status FROM node_dispatch"), "cancelled", "{name}");
        assert_eq!(h.start_state().0, "stopped", "{name}");
        assert!(h.start_state().1.contains(why), "{name}: {:?}", h.start_state());
        // The end is recorded once, with its reason and the run it was for.
        let ended = h.text(ENDED);
        assert!(ended.contains(why) && ended.contains("\"state\":\"stopped\""), "{name}: {ended}");
        assert!(ended.contains(&h.text("SELECT run_id FROM plan_starts")), "{name}: {ended}");
        h.claim().await;
        assert_eq!(h.num(ENDED_COUNT), 1, "{name}");
    }
    let h = H::new().await;
    h.queued().await;
    std::fs::write(&h.policy, POLICY.replace("100", "99")).unwrap();
    assert!(h.claim().await["item"].is_null());
    assert_eq!(h.start_state().1, "policy_changed");
}

#[tokio::test]
async fn a_stop_ends_what_has_not_begun_and_lists_what_has() {
    let h = H::new().await;
    let pid =
        h.file("lead-1", &[("builder-1", NODE, "/srv/work/a"), ("builder-2", NODE_2, "/srv/work/b")]).await;
    let p = h.approve(&pid, 2).await;
    let lead = agent("lead-1");
    h.ok(&lead, "dispatch_task", p["starts"][0]["start_args"].clone()).await;
    let e = h.act(&lead, "work_proposal_starts_stop", json!({ "proposal_id": pid })).await.unwrap_err();
    assert!(matches!(e, UaError::Denied { .. }), "{e:?}");
    let v = h.owner("work_proposal_starts_stop", json!({ "proposal_id": pid, "reason": "not now" })).await;
    assert_eq!(v["stopped_tasks"], json!([p["starts"][1]["task_id"]]), "{v}");
    assert_eq!(v["cancelled"][0]["task_id"], p["starts"][0]["task_id"], "{v}");
    assert!(h.claim().await["item"].is_null());
    assert_eq!(h.num(ENDED_COUNT), 2, "the unused start and the queued one");
    assert_eq!(h.approval(&p["starts"][1]), "revoked");
    let e = h.call(&lead, "dispatch_task", p["starts"][1]["start_args"].clone()).await.unwrap_err();
    assert_eq!(reason(&e), "plan_start_ended", "{e}");
    let again = h.owner("work_proposal_starts_stop", json!({ "proposal_id": pid })).await;
    assert_eq!((&again["stopped_tasks"], &again["cancelled"]), (&json!([]), &json!([])));

    // Work a node already has is named, not killed.
    let h = H::new().await;
    let (pid, _) = h.queued().await;
    assert!(!h.claim().await["item"].is_null());
    let v = h.owner("work_proposal_starts_stop", json!({ "proposal_id": pid })).await;
    assert_eq!(v["running"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(h.text("SELECT status FROM node_dispatch"), "claimed");
}

/// Each way to end a run nobody claimed ends its start with it, once.
#[tokio::test]
async fn a_run_cancelled_before_it_begins_ends_its_start() {
    for how in ["dispatch_cancel", "node_item_cancel", "agent_pause", "session_rotate", "wait_expired"] {
        let h = H::new().await;
        let (pid, s) = h.queued().await;
        let run = h.text("SELECT run_id FROM plan_starts");
        let item = h.text("SELECT id FROM node_dispatch");
        let (worker, operator) = (agent("builder-1"), h.person("operator"));
        match how {
            "dispatch_cancel" => {
                let v = h.ok(&operator, how, json!({ "run_id": run, "reason": "not now" })).await;
                assert_eq!(v["state"], "cancelled", "{v}");
            }
            "node_item_cancel" => {
                h.act_ok(&worker, how, json!({ "item_id": item, "reason": "not now" })).await;
            }
            "agent_pause" => {
                h.act_ok(&operator, how, json!({ "agent": "builder-1", "reason": "not now" })).await;
            }
            "session_rotate" => {
                let v = h.ok(&worker, "session_start", json!({ "agent": "builder-1", "kind": "test" })).await;
                let args = json!({ "session_id": v["session_id"], "item_id": item, "run_id": run });
                h.act_ok(&worker, how, args).await;
            }
            _ => {
                h.sql(
                    "UPDATE node_dispatch SET wait_reason = 'node_offline', \
                     wait_expires_at = '2020-01-01T00:00:00+00:00'",
                );
                assert!(h.claim().await["item"].is_null());
            }
        }
        let why = if how == "wait_expired" { how } else { "run_cancelled" };
        assert_eq!(h.start_state(), ("stopped".into(), why.into()), "{how}");
        assert_eq!(h.num(ENDED_COUNT), 1, "{how}");
        let ended = h.text(ENDED);
        assert!(ended.contains(why) && ended.contains(&run), "{how}: {ended}");
        assert_eq!(h.approval(&s), "consumed", "{how}: the approval was used and stays used");
        // The plan says so, and that the task can still be worked on.
        let p = h.act_ok(&agent("lead-1"), "work_proposal_get", json!({ "proposal_id": pid })).await;
        assert_eq!(p["proposal"]["starts"][0]["state"], "stopped", "{how}: {p}");
        assert_eq!(p["proposal"]["items"][0]["task_status"], "doing", "{how}: {p}");
        // Stopping the plan afterwards records nothing twice.
        h.owner("work_proposal_starts_stop", json!({ "proposal_id": pid })).await;
        assert_eq!(h.num(ENDED_COUNT), 1, "{how}");
    }

    // Work a node already has keeps its start: it began.
    let h = H::new().await;
    h.queued().await;
    assert!(!h.claim().await["item"].is_null());
    let run = h.text("SELECT run_id FROM plan_starts");
    h.ok(&h.person("operator"), "dispatch_cancel", json!({ "run_id": run, "reason": "stop" })).await;
    assert_eq!((h.start_state().0.as_str(), h.num(ENDED_COUNT)), ("spent", 0));
}

#[tokio::test]
async fn two_calls_at_once_spend_one_start_and_a_busy_worker_waits() {
    let h = H::new().await;
    let pid =
        h.file("lead-1", &[("builder-1", NODE, "/srv/work/a"), ("builder-1", NODE, "/srv/work/b")]).await;
    let p = h.approve(&pid, 2).await;
    let lead = agent("lead-1");
    let args = &p["starts"][0]["start_args"];
    let (a, b) = tokio::join!(
        h.call(&lead, "dispatch_task", args.clone()),
        h.call(&lead, "dispatch_task", args.clone())
    );
    assert_eq!(a.is_ok() as u8 + b.is_ok() as u8, 1, "{a:?} {b:?}");
    assert_eq!((h.runs(), h.pending()), (1, 0));

    // The second item waits for the worker and stays approved.
    let e = h.call(&lead, "dispatch_task", p["starts"][1]["start_args"].clone()).await.unwrap_err();
    assert_eq!(reason(&e), "plan_start_worker_busy", "{e}");
    assert_eq!(h.approval(&p["starts"][1]), "approved");

    // A second plan by the same lead has its own starts.
    let pid2 = h.file("lead-1", &[("builder-2", NODE_2, "/srv/work/c")]).await;
    let p2 = h.approve(&pid2, 1).await;
    h.ok(&lead, "dispatch_task", p2["starts"][0]["start_args"].clone()).await;
    assert_eq!(h.num("SELECT COUNT(*) FROM plan_starts WHERE state = 'spent'"), 2);
}

#[tokio::test]
async fn a_start_by_anyone_else_ends_the_leads() {
    let h = H::new().await;
    let (_, s) = h.one().await;
    let mut args = s["start_args"].clone();
    args.as_object_mut().unwrap().remove("reviewer_user_id");
    let owner = h.person("operator");
    let e = scope_ui_session(Some(h.fence("operator")), h.call(&owner, "dispatch_task", args.clone()))
        .await
        .unwrap_err();
    let UaError::ApprovalRequired { approval_id, .. } = e else { panic!("{e:?}") };
    let resolve = json!({ "id": approval_id, "decision": "approve" });
    scope_ui_session(Some(h.fence("operator")), h.call(&owner, "approval_resolve", resolve)).await.unwrap();
    scope_ui_session(Some(h.fence("operator")), h.call(&owner, "dispatch_task", args)).await.unwrap();
    assert_eq!(h.start_state(), ("void".into(), "task_already_started".into()));
    assert_eq!(h.approval(&s), "expired");
}
