//! Slice I7e of `docs/identity-migration.md`, through the governed call path:
//! the registry scopes the caller's verified principal over each call, so the
//! events a call writes under the caller's own label carry `actor`, and a
//! reader attributes them by id through a rename done in SQL. A claimed label
//! (an anonymous caller naming a live agent) yields no id.
//!
//! The callers are built by hand with the principal the resolver would give
//! them (the resolver is tested in `ua-server`). Every value is fake.

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, PrincipalKind, Profile, identity::Transport};
use ua_store::attribution::{Attribution, Via, attribute};
use ua_tools::{Hub, Registry, builtin_registry};

const AGENT: &str = "builder-1";

fn bare(label: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Coordinator,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Http,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
    }
}

fn bound(label: &str, id: &str) -> Caller {
    Caller { principal_kind: Some(PrincipalKind::Agent), principal_id: Some(id.into()), ..bare(label) }
}

struct T {
    hub: Hub,
    reg: Registry,
    _dir: tempfile::TempDir,
}

impl T {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config::for_home(dir.path().join("home"));
        Self { hub: Hub::in_memory(cfg).unwrap(), reg: builtin_registry(), _dir: dir }
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Value {
        match self.reg.call(&self.hub, who, tool, args.clone()).await {
            Ok(v) => v,
            Err(e) => panic!("{}: {tool}({args}) failed: {e:?}", who.label),
        }
    }

    /// The newest event on `channel`: its seq and payload.
    fn last(&self, channel: &str) -> (i64, Value) {
        let channel = channel.to_string();
        self.hub
            .db()
            .read(move |c| {
                let (seq, p): (i64, String) = c.query_row(
                    "SELECT seq, payload FROM event_log WHERE channel = ?1 ORDER BY seq DESC LIMIT 1",
                    [&channel],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                Ok((seq, serde_json::from_str(&p).unwrap()))
            })
            .unwrap()
    }

    fn who(&self, seq: i64) -> Attribution {
        self.hub.db().read(move |c| attribute(c, seq)).unwrap().unwrap()
    }

    fn sql(&self, sql: &str) {
        let sql = sql.to_string();
        self.hub
            .db()
            .write(move |tx| {
                tx.execute_batch(&sql)?;
                Ok(())
            })
            .unwrap()
    }

    fn text(&self, sql: &str) -> String {
        let sql = sql.to_string();
        self.hub.db().read(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?)).unwrap()
    }
}

#[tokio::test]
async fn a_governed_call_stamps_its_verified_actor_and_a_rename_keeps_it() {
    let t = T::new();
    t.ok(&bare(AGENT), "agent_heartbeat", json!({})).await;
    let id = t.text(&format!("SELECT agent_id FROM agents WHERE label = '{AGENT}'"));
    let me = bound(AGENT, &id);

    t.ok(&me, "task_add", json!({ "title": "verified task" })).await;
    let (verified, p) = t.last("agent.task.created");
    assert_eq!(p["actor"], json!({ "org_id": "default", "kind": "agent", "id": id }));

    // An anonymous caller claiming the same live label: no id, and the
    // reader does not resolve the label for it.
    t.ok(&bare(AGENT), "task_add", json!({ "title": "claimed task" })).await;
    let (claimed, p) = t.last("agent.task.created");
    assert!(p.get("actor").is_none(), "{p}");
    assert_eq!(t.who(claimed), Attribution::Unknown { reason: "not_recorded" });

    // Rename the agent directly in SQL: the stamped event keeps its principal.
    t.sql(&format!("UPDATE agents SET label = 'builder-9' WHERE agent_id = '{id}'"));
    assert_eq!(
        t.who(verified),
        Attribution::Principal {
            org_id: "default".into(),
            kind: "agent".into(),
            id: id.clone(),
            via: Via::Actor
        }
    );
    // The ledger still verifies.
    let report = t.hub.db().read(ua_store::ledger::verify).unwrap();
    assert!(report.ok, "{report:?}");
}
