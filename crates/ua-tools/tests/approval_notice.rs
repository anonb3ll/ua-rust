//! A parked approval can enqueue a notify-only notice. The notice names the
//! tool and links to its page. It never carries the payload, and a failure
//! to queue it does not change the approval.

use serde_json::json;
use ua_core::{ActorKind, Caller, Config, Profile, identity::Transport};
use ua_tools::approvals::{self, GateOutcome};
use ua_tools::{Hub, builtin_registry};

fn hub(notify: bool, public_url: Option<&str>) -> Hub {
    let mut cfg = Config::for_home(std::env::temp_dir());
    cfg.approval_notify = notify;
    cfg.public_url = public_url.map(str::to_string);
    Hub::in_memory(cfg).unwrap()
}

fn who(profile: Profile) -> Caller {
    Caller {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        profile,
        enforce_profile: true,
        session_key: Some("builder-1-key".into()),
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
    }
}

fn park(hub: &Hub) -> i64 {
    let caller = who(Profile::Developer);
    let cfg = hub.cfg().clone();
    let outcome = hub
        .db()
        .write(move |tx| approvals::gate(tx, &cfg, &caller, "task_add", &json!({"title": "secret payload"})))
        .unwrap();
    match outcome {
        GateOutcome::Pending { approval_id } => approval_id,
        other => panic!("expected a new pending approval, got {other:?}"),
    }
}

fn outbox(hub: &Hub) -> Vec<(String, Option<String>)> {
    hub.db()
        .read(|c| {
            let mut stmt = c.prepare("SELECT status, message FROM notify_outbox ORDER BY id")?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .unwrap()
}

fn approval_status(hub: &Hub, id: i64) -> String {
    hub.db()
        .read(move |c| {
            c.query_row("SELECT status FROM approvals WHERE id = ?1", [id], |r| r.get(0)).map_err(Into::into)
        })
        .unwrap()
}

#[test]
fn the_notice_is_the_tool_and_the_link() {
    assert_eq!(
        approvals::notice_text("task_add", 7, Some("https://hub.example.com/")),
        Some("task_add\nhttps://hub.example.com/ui/approvals/7".into())
    );
    assert_eq!(approvals::notice_text("task_add", 7, None), None);
    assert_eq!(approvals::notice_text("task add", 7, Some("https://hub.example.com")), None);
}

#[tokio::test]
async fn a_parked_approval_enqueues_the_notice_and_stays_pending() {
    let hub = hub(true, Some("https://hub.example.com"));
    let id = park(&hub);
    approvals::notify_pending(&hub, ua_core::DEFAULT_ORG, "task_add", id).await;
    assert_eq!(approval_status(&hub, id), "pending");
    assert_eq!(
        outbox(&hub),
        vec![("pending".into(), Some(format!("task_add\nhttps://hub.example.com/ui/approvals/{id}")))]
    );
    let rows = outbox(&hub);
    let message = rows[0].1.as_deref().unwrap();
    assert!(!message.contains("secret payload"));
}

#[tokio::test]
async fn the_notice_stays_off_until_it_is_turned_on() {
    let hub = hub(false, Some("https://hub.example.com"));
    let id = park(&hub);
    approvals::notify_pending(&hub, ua_core::DEFAULT_ORG, "task_add", id).await;
    assert!(outbox(&hub).is_empty());
    assert_eq!(approval_status(&hub, id), "pending");
}

#[tokio::test]
async fn no_public_url_records_the_attempt_without_a_link() {
    let hub = hub(true, None);
    let id = park(&hub);
    approvals::notify_pending(&hub, ua_core::DEFAULT_ORG, "task_add", id).await;
    assert_eq!(outbox(&hub), vec![("not_configured".into(), Some("task_add".into()))]);
    assert_eq!(approval_status(&hub, id), "pending");
}

#[tokio::test]
async fn a_profile_that_cannot_resolve_is_refused() {
    let hub = hub(false, None);
    let id = park(&hub);
    let err = builtin_registry()
        .call(&hub, &who(Profile::Research), "approval_resolve", json!({"id": id, "decision": "approve"}))
        .await
        .unwrap_err();
    assert_eq!(approval_status(&hub, id), "pending");
    let text = err.to_string();
    assert!(
        text.contains("approval_resolve") || text.contains("not allowed") || text.contains("denied"),
        "{text}"
    );
}
