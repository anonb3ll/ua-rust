//! A parked approval sends one notify-only chat notice through the
//! notification webhook: the tool name and a link to its page, nothing else.
//! It never carries the payload, a retried call sends no second notice, and a
//! failing or unconfigured webhook leaves the approval pending.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, Profile, UaError, identity::Transport};
use ua_tools::approvals;
use ua_tools::{Hub, builtin_registry};

type Seen = Arc<Mutex<Vec<Value>>>;

#[derive(Clone)]
struct HookState {
    seen: Seen,
    status: StatusCode,
}

async fn on_hook(State(s): State<HookState>, Json(body): Json<Value>) -> StatusCode {
    s.seen.lock().unwrap().push(body);
    s.status
}

/// A loopback webhook answering `status` that records each POST body.
async fn hook(status: u16) -> (String, Seen) {
    let seen: Seen = Arc::default();
    let state = HookState { seen: seen.clone(), status: StatusCode::from_u16(status).unwrap() };
    let app = Router::new().route("/hook", post(on_hook)).with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("{base}/hook"), seen)
}

fn hub(notify: bool, public_url: Option<&str>, webhook: Option<&str>) -> Hub {
    let mut cfg = Config::for_home(std::env::temp_dir());
    cfg.approval_notify = notify;
    cfg.public_url = public_url.map(str::to_string);
    cfg.notify_webhook_url = webhook.map(str::to_string);
    cfg.notify_max_attempts = 1;
    cfg.fetch_allow_loopback = true;
    cfg.approval_tools = vec!["task_add".into()];
    Hub::in_memory(cfg).unwrap()
}

fn who(profile: Profile, org: &str) -> Caller {
    Caller {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        profile,
        enforce_profile: true,
        session_key: Some("builder-1-key".into()),
        transport: Transport::Mcp,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

async fn wait_until(f: impl Fn() -> bool) -> bool {
    for _ in 0..200 {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    f()
}

fn approval_status(hub: &Hub, id: i64) -> String {
    hub.db()
        .read(move |c| {
            c.query_row("SELECT status FROM approvals WHERE id = ?1", [id], |r| r.get(0)).map_err(Into::into)
        })
        .unwrap()
}

/// `(org_id, status, category, message)` of every outbox row, oldest first.
fn outbox(hub: &Hub) -> Vec<(String, String, Option<String>, Option<String>)> {
    hub.db()
        .read(|c| {
            let mut stmt =
                c.prepare("SELECT org_id, status, category, message FROM notify_outbox ORDER BY id")?;
            let rows = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .unwrap()
}

fn add_org(hub: &Hub, id: &str) {
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) \
                 VALUES (?1, ?1, 'Org B', '[\"developer\",\"coordinator\",\"operator\"]', \
                 '2026-01-01T00:00:00+00:00')",
                [id],
            )?;
            Ok(())
        })
        .unwrap();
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
async fn a_parked_call_sends_one_notice_with_only_the_tool_and_link() {
    let (url, seen) = hook(200).await;
    let hub = hub(true, Some("https://hub.example.com"), Some(&url));
    let reg = builtin_registry();
    let caller = who(Profile::Developer, ua_core::DEFAULT_ORG);
    let args = json!({ "title": "secret payload" });
    let first = match reg.call(&hub, &caller, "task_add", args.clone()).await {
        Err(UaError::ApprovalRequired { tool, approval_id }) => (tool, approval_id),
        other => panic!("expected approval_required, got {other:?}"),
    };
    assert_eq!(first.0, "task_add");
    let id = first.1;
    assert!(
        wait_until(|| !seen.lock().unwrap().is_empty()
            && outbox(&hub).first().is_some_and(|row| row.1 == "delivered"))
        .await,
        "the notice was not delivered: {:?}",
        outbox(&hub)
    );
    let bodies = seen.lock().unwrap().clone();
    assert_eq!(bodies.len(), 1);
    let expected = format!("task_add\nhttps://hub.example.com/ui/approvals/{id}");
    assert_eq!(bodies[0]["text"], expected);
    assert_eq!(bodies[0]["category"], "approval");
    assert!(!bodies[0]["text"].as_str().unwrap().contains("secret payload"));
    assert_eq!(approval_status(&hub, id), "pending");

    // An identical retry reuses the pending row and sends nothing more.
    let retry = match reg.call(&hub, &caller, "task_add", args).await {
        Err(UaError::ApprovalRequired { approval_id, .. }) => approval_id,
        other => panic!("expected approval_required, got {other:?}"),
    };
    assert_eq!(retry, id);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(seen.lock().unwrap().len(), 1, "a retried parked call sent a second notice");
    assert_eq!(outbox(&hub).len(), 1);
}

#[tokio::test]
async fn a_failing_webhook_still_parks_the_approval() {
    let (url, seen) = hook(500).await;
    let hub = hub(true, Some("https://hub.example.com"), Some(&url));
    let reg = builtin_registry();
    let caller = who(Profile::Developer, ua_core::DEFAULT_ORG);
    let id = match reg.call(&hub, &caller, "task_add", json!({ "title": "x" })).await {
        Err(UaError::ApprovalRequired { approval_id, .. }) => approval_id,
        other => panic!("expected approval_required, got {other:?}"),
    };
    assert!(wait_until(|| outbox(&hub).first().is_some_and(|row| row.1 == "failed")).await);
    assert_eq!(approval_status(&hub, id), "pending");
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn no_public_url_sends_nothing() {
    let (url, seen) = hook(200).await;
    let hub = hub(true, None, Some(&url));
    let reg = builtin_registry();
    let caller = who(Profile::Developer, ua_core::DEFAULT_ORG);
    let id = match reg.call(&hub, &caller, "task_add", json!({ "title": "x" })).await {
        Err(UaError::ApprovalRequired { approval_id, .. }) => approval_id,
        other => panic!("expected approval_required, got {other:?}"),
    };
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(seen.lock().unwrap().is_empty());
    assert!(outbox(&hub).is_empty());
    assert_eq!(approval_status(&hub, id), "pending");
}

#[tokio::test]
async fn the_notice_stays_off_until_it_is_turned_on() {
    let (url, seen) = hook(200).await;
    let hub = hub(false, Some("https://hub.example.com"), Some(&url));
    let reg = builtin_registry();
    let caller = who(Profile::Developer, ua_core::DEFAULT_ORG);
    let id = match reg.call(&hub, &caller, "task_add", json!({ "title": "x" })).await {
        Err(UaError::ApprovalRequired { approval_id, .. }) => approval_id,
        other => panic!("expected approval_required, got {other:?}"),
    };
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(seen.lock().unwrap().is_empty());
    assert!(outbox(&hub).is_empty());
    assert_eq!(approval_status(&hub, id), "pending");
}

#[tokio::test]
async fn another_organization_sends_nothing_and_stores_no_text() {
    let (url, seen) = hook(200).await;
    let hub = hub(true, Some("https://hub.example.com"), Some(&url));
    add_org(&hub, "org-b");
    let reg = builtin_registry();
    let caller = who(Profile::Developer, "org-b");
    let id = match reg.call(&hub, &caller, "task_add", json!({ "title": "x" })).await {
        Err(UaError::ApprovalRequired { approval_id, .. }) => approval_id,
        other => panic!("expected approval_required, got {other:?}"),
    };
    assert!(
        wait_until(|| outbox(&hub).iter().any(|row| row.0 == "org-b")).await,
        "no outbox row for org-b: {:?}",
        outbox(&hub)
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    let rows = outbox(&hub);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0, "org-b");
    assert_eq!(rows[0].1, "not_configured");
    assert_eq!(rows[0].3, None, "another organization's notice text must not be stored");
    assert!(seen.lock().unwrap().is_empty());
    assert_eq!(approval_status(&hub, id), "pending");
}

#[tokio::test]
async fn a_profile_that_cannot_resolve_is_refused() {
    let hub = hub(false, None, None);
    let reg = builtin_registry();
    let caller = who(Profile::Developer, ua_core::DEFAULT_ORG);
    let id = match reg.call(&hub, &caller, "task_add", json!({ "title": "x" })).await {
        Err(UaError::ApprovalRequired { approval_id, .. }) => approval_id,
        other => panic!("expected approval_required, got {other:?}"),
    };
    let err = reg
        .call(
            &hub,
            &who(Profile::Research, ua_core::DEFAULT_ORG),
            "approval_resolve",
            json!({ "id": id, "decision": "approve" }),
        )
        .await
        .unwrap_err();
    assert_eq!(approval_status(&hub, id), "pending");
    let text = err.to_string();
    assert!(
        text.contains("approval_resolve") || text.contains("not allowed") || text.contains("denied"),
        "{text}"
    );
}
