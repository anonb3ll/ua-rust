//! What an approver sees beside a pending approval (`docs/attention.md`,
//! slice 4): display only, never part of the binding.

use serde_json::{Value, json};
use ua_core::identity::Transport;
use ua_core::names::PrincipalKind;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, UaError};
use ua_tools::{Hub, Registry, approvals, builtin_registry};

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
        org_id: DEFAULT_ORG.into(),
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
        cfg.approval_tools = ["task_delete".to_string(), "task_update".to_string()].into_iter().collect();
        Self { hub: Hub::in_memory(cfg).unwrap(), reg: builtin_registry(), _home: home }
    }

    async fn call(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, who, tool, args).await
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Value {
        self.call(who, tool, args.clone()).await.unwrap_or_else(|e| panic!("{tool}({args}) failed: {e}"))
    }

    async fn task(&self, title: &str, parent: Option<i64>) -> i64 {
        let mut args = json!({ "title": title });
        if let Some(p) = parent {
            args["parent_id"] = json!(p);
        }
        self.ok(&human(), "task_add", args).await["id"].as_i64().unwrap()
    }

    /// `label` as an agent with a recorded id, and an open session of it.
    async fn verified(&self, label: &str, task: i64, doing: &str) -> (Caller, String) {
        let bare = agent(label);
        let s = self.ok(&bare, "session_start", json!({ "kind": "interactive", "task_id": task })).await;
        let session = s["session_id"].as_str().unwrap().to_string();
        let set = json!({ "session_id": session, "doing": doing });
        self.ok(&bare, "coordination_manage", json!({ "action": "session_status_set", "params": set })).await;
        let id: String = self
            .hub
            .db()
            .read(|c| Ok(c.query_row("SELECT agent_id FROM agents WHERE label = ?1", [label], |r| r.get(0))?))
            .unwrap();
        (Caller { principal_kind: Some(PrincipalKind::Agent), principal_id: Some(id), ..bare }, session)
    }

    async fn park(&self, who: &Caller, tool: &str, args: Value) -> i64 {
        match self.call(who, tool, args).await {
            Err(UaError::ApprovalRequired { approval_id, .. }) => approval_id,
            other => panic!("expected a parked call, got {other:?}"),
        }
    }

    /// The row as `approval_pending` lists it.
    async fn listed(&self, id: i64) -> Value {
        let v = self.ok(&human(), "approval_pending", json!({})).await;
        let row = v["pending"].as_array().unwrap().iter().find(|r| r["id"] == json!(id));
        row.unwrap_or_else(|| panic!("approval {id} is not pending: {v}")).clone()
    }

    fn sql(&self, sql: &str) {
        let sql = sql.to_string();
        self.hub.db().write(move |tx| Ok(tx.execute_batch(&sql)?)).unwrap();
    }
}

#[tokio::test]
async fn a_delete_shows_the_task_its_subtasks_and_who_asks() {
    let e = Env::new();
    let (root, work) = (e.task("Old epic", None).await, e.task("Tidy the queue", None).await);
    let child = e.task("Child", Some(root)).await;
    e.task("Grandchild", Some(child)).await;
    let (who, session) = e.verified("builder-1", work, "Removing finished epics").await;
    let id = e.park(&who, "task_delete", json!({ "id": root })).await;

    let row = e.listed(id).await;
    let effect = &row["display"]["effect"];
    assert_eq!(
        (&effect["title"], &effect["status"], &effect["subtasks"], &effect["found"]),
        (&json!("Old epic"), &json!("open"), &json!(2), &json!(true)),
        "{row}"
    );
    let asks = &row["display"]["requester"];
    assert_eq!((&asks["agent"], &asks["live_sessions"]), (&json!("builder-1"), &json!(1)));
    let s = &asks["sessions"][0];
    assert_eq!(
        (&s["session_id"], &s["task_id"], &s["task_title"], &s["doing"]),
        (&json!(session), &json!(work), &json!("Tidy the queue"), &json!("Removing finished epics"))
    );
    for part in [effect, asks] {
        assert_eq!(part["trust"]["level"], json!("untrusted"), "{part}");
    }

    // The approval still binds the arguments alone: the detail may change
    // between the request and the decision, and the same call goes through.
    assert_eq!(row["payload"], json!({ "id": root }));
    e.sql(&format!("UPDATE tasks SET title = 'Renamed' WHERE id = {root};"));
    assert_eq!(e.listed(id).await["display"]["effect"]["title"], json!("Renamed"));
    e.ok(&human(), "approval_resolve", json!({ "id": id, "decision": "approve" })).await;
    let gone = e.ok(&who, "task_delete", json!({ "id": root })).await;
    assert_eq!((&gone["deleted"], &gone["children_deleted"]), (&json!(true), &effect["subtasks"]));
}

#[tokio::test]
async fn what_is_missing_or_unreadable_is_said_and_the_approval_still_works() {
    let e = Env::new();
    let work = e.task("Work", None).await;
    let (who, _) = e.verified("builder-1", work, "Cleaning").await;
    let id = e.park(&who, "task_delete", json!({ "id": 9999 })).await;
    let effect = e.listed(id).await["display"]["effect"].clone();
    assert_eq!(effect, json!({ "kind": "task_delete", "task_id": 9999, "found": false }));

    // Another tool shows who asks and no effect.
    let other = e.park(&who, "task_update", json!({ "id": work, "priority": "low" })).await;
    let display = e.listed(other).await["display"].clone();
    assert!(
        display.get("effect").is_none() && display["requester"]["live_sessions"] == json!(1),
        "{display}"
    );

    // A caller with no recorded agent id is not matched by its label.
    let bare = e.park(&agent("builder-1"), "task_update", json!({ "id": work, "priority": "high" })).await;
    assert!(e.listed(bare).await.get("display").is_none());

    // A decision never reads this detail, and a reader is told it is missing.
    let read = |id| e.hub.db().read(move |c| approvals::get(c, DEFAULT_ORG, id)).unwrap();
    assert!(read(id).display.is_none());
    e.sql("ALTER TABLE agent_sessions RENAME COLUMN doing_at TO doing_was;");
    let display = e.listed(id).await["display"].clone();
    assert_eq!(display["requester"], json!({ "error": "could not be read" }));
    assert_eq!(display["effect"]["found"], json!(false));
    e.ok(&human(), "approval_resolve", json!({ "id": id, "decision": "deny" })).await;
}

#[tokio::test]
async fn another_organizations_task_and_sessions_are_not_shown() {
    let e = Env::new();
    let work = e.task("Work", None).await;
    let (who, _) = e.verified("builder-1", work, "Cleaning").await;
    e.sql(
        "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at)
         VALUES ('org-b', 'b', 'B', 'active', '[\"developer\",\"operator\"]', 't0');",
    );
    let b = Caller { org_id: "org-b".into(), ..agent("b-builder") };
    let theirs = e.ok(&b, "task_add", json!({ "title": "B secret" })).await["id"].as_i64().unwrap();
    e.ok(&b, "session_start", json!({ "kind": "interactive" })).await;
    let id = e.park(&who, "task_delete", json!({ "id": theirs })).await;
    let row = e.listed(id).await;
    assert_eq!(row["display"]["effect"]["found"], json!(false), "{row}");
    assert!(!row.to_string().contains("B secret") && !row.to_string().contains("b-builder"), "{row}");
}
