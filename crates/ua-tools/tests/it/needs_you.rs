//! What waits on one person (`docs/attention.md`, slice 3), through the
//! governed registry path.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use ua_core::profiles::{ProfileDef, ProfileMode};
use ua_core::{ActorKind, Caller, Config, Profile, UaError, identity::Transport};
use ua_tools::{Hub, Registry, builtin_registry};

const ORG_B: &str = "org-b";

struct Env {
    hub: Hub,
    reg: Registry,
    _home: tempfile::TempDir,
}

fn agent(label: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some(format!("{label}-key")),
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn human() -> Caller {
    Caller { kind: ActorKind::Human, profile: Profile::Operator, enforce_profile: false, ..agent("operator") }
}

impl Env {
    fn new() -> Self {
        let home = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(home.path());
        cfg.human_identities = vec!["operator".into()];
        cfg.approval_tools = ["task_delete".to_string()].into_iter().collect();
        cfg.profile_definitions.insert(
            "queue-only".into(),
            ProfileDef {
                mode: Some(ProfileMode::AllowList),
                allow_tools: vec!["coordination_manage".into()],
                allow_actions: BTreeMap::from([("coordination_manage".into(), vec!["needs_you".into()])]),
                ..Default::default()
            },
        );
        Self { hub: Hub::in_memory(cfg).unwrap(), reg: builtin_registry(), _home: home }
    }

    async fn call(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, who, tool, args).await
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Value {
        self.call(who, tool, args.clone()).await.unwrap_or_else(|e| panic!("{tool}({args}) failed: {e}"))
    }

    async fn manage(&self, who: &Caller, action: &str, params: Value) -> Result<Value, UaError> {
        self.call(who, "coordination_manage", json!({ "action": action, "params": params })).await
    }

    async fn queue(&self, who: &Caller, params: Value) -> Value {
        self.manage(who, "needs_you", params).await.unwrap()
    }

    async fn task(&self, who: &Caller, title: &str, fields: Value) -> i64 {
        let id = self.ok(who, "task_add", json!({ "title": title })).await["id"].as_i64().unwrap();
        if fields != json!({}) {
            let mut args = fields;
            args["id"] = json!(id);
            self.ok(who, "task_update", args).await;
        }
        id
    }

    async fn ask(&self, who: &Caller, question: &str, blocks: &str) -> String {
        let q = json!({
            "question": question,
            "why": "Two formats depend on it.",
            "options": [{ "key": "keep", "label": "Keep both" }, { "key": "drop", "label": "Drop one" }],
            "recommended": "drop",
            "blocks": blocks,
            "minutes": 5,
        });
        self.manage(who, "question_ask", q).await.unwrap()["question_id"].as_str().unwrap().to_string()
    }

    /// Park a `task_delete` by `who`; the id of its approval.
    async fn park(&self, who: &Caller, task: i64) -> i64 {
        match self.call(who, "task_delete", json!({ "id": task })).await {
            Err(UaError::ApprovalRequired { approval_id, .. }) => approval_id,
            other => panic!("expected a parked call, got {other:?}"),
        }
    }

    fn sql(&self, sql: &str) {
        let sql = sql.to_string();
        self.hub.db().write(move |tx| Ok(tx.execute_batch(&sql)?)).unwrap();
    }
}

fn titles(v: &Value) -> Vec<&str> {
    v["rows"].as_array().unwrap().iter().map(|r| r["title"].as_str().unwrap()).collect()
}

#[tokio::test]
async fn it_lists_what_waits_on_the_person_with_the_most_blocking_first() {
    let e = Env::new();
    let (a, me) = (agent("builder-1"), human());
    let doomed = e.task(&a, "Old task", json!({})).await;
    let parked = e.park(&a, doomed).await;
    e.task(&a, "Sign the form", json!({ "next_owner": "operator", "waiting_on": "a signature" })).await;
    e.task(&a, "Press the button", json!({ "lane": "operator-only" })).await;
    e.ask(&a, "Nothing waits?", "nothing").await;
    e.ask(&a, "Part waits?", "part").await;
    e.ask(&a, "All waits?", "all").await;
    // None of these waits on this person.
    e.task(&a, "Someone else's", json!({ "next_owner": "builder-2" })).await;
    // A closing call may not name a next owner, so these states are set on the row.
    for (title, state) in
        [("Finished", "status = 'done'"), ("Filed away", "archived_at = 't'"), ("Parked", "parked_at = 't'")]
    {
        let id = e.task(&a, title, json!({ "next_owner": "operator" })).await;
        e.sql(&format!("UPDATE tasks SET {state} WHERE id = {id};"));
    }
    // Equal times would leave the order inside a group open.
    e.sql(
        "UPDATE tasks SET created_at = '2026-01-02T00:00:00Z' WHERE title = 'Sign the form';
         UPDATE tasks SET created_at = '2026-01-03T00:00:00Z' WHERE title = 'Press the button';
         UPDATE approvals SET created_at = '2026-01-01T00:00:00Z';",
    );

    let v = e.queue(&me, json!({})).await;
    assert_eq!(
        titles(&v),
        ["All waits?", "Part waits?", "task_delete", "Sign the form", "Press the button", "Nothing waits?"]
    );
    assert_eq!((&v["total"], &v["complete"]), (&json!(6), &json!(true)));
    for (source, n) in [("approvals", 1), ("questions", 3), ("tasks", 2), ("plans", 0)] {
        assert_eq!(v["sources"][source], json!({ "total": n, "shown": n }), "{source}");
    }
    let rows = v["rows"].as_array().unwrap();
    assert_eq!(
        (&rows[0]["why"], &rows[0]["recommendation"]),
        (&json!("Two formats depend on it."), &json!("Drop one"))
    );
    assert_eq!(rows[0]["question"]["options"].as_array().unwrap().len(), 2);
    // What nobody said is missing, not made up.
    assert_eq!((&rows[2]["id"], &rows[2]["from"]), (&json!(parked), &json!("builder-1")));
    assert_eq!(rows[2]["link"], json!(format!("/ui/app/approvals/{parked}")));
    for field in ["why", "recommendation", "blocks", "minutes"] {
        assert!(rows[2][field].is_null() && rows[2].get(field).is_some(), "{field}: {}", rows[2]);
    }
    assert_eq!((&rows[3]["why"], &rows[4]["why"]), (&json!("a signature"), &Value::Null));
    assert!(rows.iter().all(|r| r["trust"]["level"] == json!("untrusted")), "{v}");

    // A limit cuts the rows of a source, never its total.
    let v = e.queue(&me, json!({ "limit": 1 })).await;
    assert_eq!(v["sources"]["questions"], json!({ "total": 3, "shown": 1 }));
    assert_eq!((v["rows"].as_array().unwrap().len(), &v["total"]), (3, &json!(6)));
    assert!(e.manage(&me, "needs_you", json!({ "limit": 0 })).await.is_err());

    // Only a person has a queue.
    let err = e.manage(&a, "needs_you", json!({})).await.unwrap_err();
    assert_eq!(err.reason_code(), Some("human_required"));
}

#[tokio::test]
async fn it_lists_exactly_the_approvals_the_person_may_approve() {
    let e = Env::new();
    let (a, me) = (agent("builder-1"), human());
    let (t1, t2) = (e.task(&a, "One", json!({})).await, e.task(&a, "Two", json!({})).await);
    let theirs = e.park(&a, t1).await;
    let mine = e.park(&me, t2).await;

    let v = e.queue(&me, json!({})).await;
    assert_eq!(v["sources"]["approvals"], json!({ "total": 1, "shown": 1 }));
    assert_eq!(v["rows"][0]["id"], json!(theirs));

    // The list agrees with the decision itself.
    let own =
        e.call(&me, "approval_resolve", json!({ "id": mine, "decision": "approve" })).await.unwrap_err();
    assert_eq!(own.reason_code(), Some("self_approval"));
    e.ok(&me, "approval_resolve", json!({ "id": theirs, "decision": "approve" })).await;
    assert_eq!(e.queue(&me, json!({})).await["total"], json!(0));

    // A person whose profile cannot resolve approvals is offered none.
    let t3 = e.task(&a, "Three", json!({})).await;
    e.park(&a, t3).await;
    let reader = Caller { enforce_profile: true, profile: Profile::Developer, ..human() };
    assert_eq!(e.queue(&reader, json!({})).await["sources"]["approvals"], json!({ "total": 0, "shown": 0 }));
}

#[tokio::test]
async fn a_source_that_fails_is_named_and_the_others_still_answer() {
    let e = Env::new();
    let a = agent("builder-1");
    e.task(&a, "Press the button", json!({ "lane": "operator-only" })).await;
    e.sql("DROP TABLE agent_questions;");
    let v = e.queue(&human(), json!({})).await;
    assert_eq!(titles(&v), ["Press the button"]);
    assert_eq!(v["sources"]["questions"], json!({ "error": "could not be read" }));
    assert_eq!((&v["total"], &v["complete"]), (&Value::Null, &json!(false)));
}

#[tokio::test]
async fn another_organizations_work_is_never_listed() {
    let e = Env::new();
    e.sql(&format!(
        "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at)
         VALUES ('{ORG_B}', 'b', 'B', 'active', '[\"developer\",\"operator\"]', 't0');"
    ));
    let a = agent("builder-1");
    let b = Caller { org_id: ORG_B.into(), ..agent("b-builder") };
    for (who, name) in [(&a, "A"), (&b, "B")] {
        let doomed = e.task(who, &format!("{name} doomed"), json!({})).await;
        e.park(who, doomed).await;
        e.task(who, &format!("{name} task"), json!({ "next_owner": "operator" })).await;
        e.ask(who, &format!("{name} question?"), "all").await;
    }
    let v = e.queue(&human(), json!({})).await;
    assert_eq!(v["total"], json!(3));
    assert!(!v.to_string().contains("B question") && !v.to_string().contains("B task"), "{v}");
    assert!(!v.to_string().contains("b-builder"), "{v}");

    // A person of B sees B's; without a membership there, no approval or plans.
    let person = Caller { kind: ActorKind::Person, org_id: ORG_B.into(), ..human() };
    let v = e.queue(&person, json!({})).await;
    assert_eq!(titles(&v), ["B question?", "B task"]);
    assert_eq!(v["sources"]["approvals"], json!({ "total": 0, "shown": 0 }));
    assert_eq!(v["sources"]["plans"], json!({ "total": 0, "shown": 0 }));
}

#[tokio::test]
async fn pending_plans_appear_in_needs_you_only_for_callers_who_may_decide_them() {
    let e = Env::new();
    e.sql(&format!(
        "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at)
         VALUES ('{ORG_B}', 'b', 'B', 'active', '[\"developer\",\"coordinator\"]', 't0');"
    ));
    let (a, me) = (agent("builder-1"), human());
    let b = Caller { org_id: ORG_B.into(), ..agent("b-builder") };

    let p1 = e
        .manage(
            &a,
            "work_proposal_file",
            json!({
                "title": "Plan alpha",
                "goal": "Ship part B step 1",
                "items": [{ "title": "Step 1" }, { "title": "Step 2" }]
            }),
        )
        .await
        .unwrap()["proposal"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let p2 = e
        .manage(&a, "work_proposal_file", json!({ "title": "Plan beta", "items": [{ "title": "Only" }] }))
        .await
        .unwrap()["proposal"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    // Withdrawn and fully decided proposals must not appear.
    let pw = e
        .manage(&a, "work_proposal_file", json!({ "title": "Withdrawn plan", "items": [{ "title": "No" }] }))
        .await
        .unwrap()["proposal"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    e.manage(&a, "work_proposal_withdraw", json!({ "proposal_id": pw })).await.unwrap();
    let pd = e
        .manage(&a, "work_proposal_file", json!({ "title": "Done plan", "items": [{ "title": "Yes" }] }))
        .await
        .unwrap()["proposal"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    e.manage(
        &me,
        "work_proposal_decide",
        json!({ "proposal_id": pd, "decisions": [{ "index": 0, "approve": true }] }),
    )
    .await
    .unwrap();
    // Another org's proposal must never appear in default's queue.
    e.manage(&b, "work_proposal_file", json!({ "title": "Org B plan", "items": [{ "title": "B" }] }))
        .await
        .unwrap();

    e.sql(&format!(
        "UPDATE work_proposals SET created_at = '2026-01-01T00:00:00Z' WHERE id = '{p1}';
         UPDATE work_proposals SET created_at = '2026-01-02T00:00:00Z' WHERE id = '{p2}';"
    ));

    let v = e.queue(&me, json!({})).await;
    assert_eq!(v["sources"]["plans"], json!({ "total": 2, "shown": 2 }));
    assert_eq!(titles(&v), ["Plan alpha", "Plan beta"]);
    let rows = v["rows"].as_array().unwrap();
    assert_eq!(rows[0]["kind"], "plan");
    assert_eq!(rows[0]["id"], p1);
    assert_eq!(rows[0]["from"], "builder-1");
    assert_eq!(rows[0]["why"], "Ship part B step 1");
    assert_eq!(rows[0]["link"], format!("/ui/app/plans/{p1}"));
    assert_eq!(rows[0]["pending_items"], 2);
    assert_eq!(rows[0]["total_items"], 2);
    assert_eq!(rows[0]["trust"]["level"], "untrusted");
    assert_eq!(rows[1]["why"], Value::Null);

    // Limit cuts shown rows while keeping the source total exact.
    let limited = e.queue(&me, json!({ "limit": 1 })).await;
    assert_eq!(limited["sources"]["plans"], json!({ "total": 2, "shown": 1 }));
    assert_eq!(titles(&limited), ["Plan alpha"]);

    // Callers who cannot decide plans see 0 plans:
    // 1) A non-owner person in default (ActorKind::Person)
    let non_owner = Caller { kind: ActorKind::Person, ..me.clone() };
    assert_eq!(e.queue(&non_owner, json!({})).await["sources"]["plans"], json!({ "total": 0, "shown": 0 }));
    // 2) A human whose profile allows `needs_you` but lacks `work_proposal_decide`
    let queue_only =
        Caller { enforce_profile: true, profile: Profile::Custom("queue-only".into()), ..me.clone() };
    assert_eq!(e.queue(&queue_only, json!({})).await["sources"]["plans"], json!({ "total": 0, "shown": 0 }));
    let denied = e
        .manage(
            &queue_only,
            "work_proposal_decide",
            json!({ "proposal_id": p1, "decisions": [{ "index": 0, "approve": true }] }),
        )
        .await
        .unwrap_err();
    assert_eq!(denied.reason_code(), Some("action_denied"));
    // 3) A person in org-b
    let org_b_person = Caller { kind: ActorKind::Person, org_id: ORG_B.into(), ..me.clone() };
    assert_eq!(
        e.queue(&org_b_person, json!({})).await["sources"]["plans"],
        json!({ "total": 0, "shown": 0 })
    );

    // A plans source failure is named while the other sources still answer.
    e.task(&a, "Follow up", json!({ "lane": "operator-only" })).await;
    e.sql("DROP TABLE work_proposal_items; DROP TABLE work_proposals;");
    let broken = e.queue(&me, json!({})).await;
    assert_eq!(titles(&broken), ["Follow up"]);
    assert_eq!(broken["sources"]["plans"], json!({ "error": "could not be read" }));
    assert_eq!((&broken["total"], &broken["complete"]), (&Value::Null, &json!(false)));
}
