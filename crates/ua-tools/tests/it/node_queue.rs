//! The remote-node work queue through the governed registry: approval-bound
//! enqueue, claims under an attempt fence and lease, durable claim
//! operations, receipts, cancellation, waits, supervised commands,
//! follow-ups, permission prompts, and dispatch runs routed to a node.

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, Profile, UaError, identity::Transport};
use ua_tools::{Hub, Registry, builtin_registry};

struct H {
    hub: Hub,
    reg: Registry,
}

fn caller(label: &str, kind: ActorKind) -> Caller {
    Caller {
        label: label.into(),
        kind,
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

/// The node's own agent.
fn device() -> Caller {
    caller("builder-1", ActorKind::Agent)
}

/// An agent asking for work on the node.
fn lead() -> Caller {
    caller("lead-1", ActorKind::Agent)
}

fn human() -> Caller {
    Caller { profile: Profile::Operator, enforce_profile: false, ..caller("operator", ActorKind::Human) }
}

fn reason(e: &UaError) -> String {
    e.reason_code().map(str::to_string).unwrap_or_else(|| e.to_string())
}

const NODE: &str = "node-a";

impl H {
    fn new() -> Self {
        Self::with(|_| {})
    }

    fn with(f: impl FnOnce(&mut Config)) -> Self {
        let mut cfg = Config::for_home(std::env::temp_dir());
        cfg.human_identities = vec!["operator".into()];
        f(&mut cfg);
        Self { hub: Hub::in_memory(cfg).unwrap(), reg: builtin_registry() }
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

    async fn err(&self, who: &Caller, tool: &str, args: Value) -> UaError {
        match self.call(who, tool, args.clone()).await {
            Ok(v) => panic!("{tool}({args}) should fail, got {v}"),
            Err(e) => e,
        }
    }

    async fn manage(&self, who: &Caller, action: &str, params: Value) -> Result<Value, UaError> {
        self.call(who, "coordination_manage", json!({ "action": action, "params": params })).await
    }

    async fn park(&self, who: &Caller, tool: &str, args: &Value) -> i64 {
        let parked = self.err(who, tool, args.clone()).await;
        let UaError::ApprovalRequired { approval_id, .. } = parked else {
            panic!("expected an approval: {parked:?}")
        };
        approval_id
    }

    /// Park the call, approve it as the operator, and retry it.
    async fn gated(&self, who: &Caller, tool: &str, args: Value) -> Value {
        let approval_id = self.park(who, tool, &args).await;
        self.ok(&human(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;
        self.ok(who, tool, args).await
    }

    async fn register(&self, facts: Value) {
        self.ok(&device(), "node_register", json!({ "node": NODE, "facts": facts })).await;
    }

    async fn register_default(&self) {
        self.register(json!({
            "backends": ["codex", "acp:claude", "command"],
            "worktree_roots": [{ "path": "/srv/work", "realpath": "/srv/work", "exists": true }],
            "node_features": ["acp_followups", "session_settings"],
        }))
        .await;
    }

    async fn queue(&self, extra: Value) -> String {
        let mut args =
            json!({ "node": NODE, "backend": "codex", "prompt": "fix the build", "cwd": "/srv/work/repo" });
        for (k, v) in extra.as_object().unwrap() {
            args[k] = v.clone();
        }
        let out = self.gated(&lead(), "node_dispatch", args).await;
        out["item_id"].as_str().unwrap().to_string()
    }

    async fn claim(&self) -> Value {
        self.ok(&device(), "node_claim", json!({ "node": NODE })).await
    }

    fn sql(&self, sql: &str) {
        let sql = sql.to_string();
        self.hub.db().write(move |tx| Ok(tx.execute_batch(&sql)?)).unwrap();
    }

    fn scalar(&self, sql: &str) -> Value {
        let sql = sql.to_string();
        self.hub
            .db()
            .read(move |c| {
                Ok(c.query_row(&sql, [], |r| {
                    Ok(match r.get::<_, rusqlite::types::Value>(0)? {
                        rusqlite::types::Value::Null => Value::Null,
                        rusqlite::types::Value::Integer(i) => json!(i),
                        rusqlite::types::Value::Real(f) => json!(f),
                        rusqlite::types::Value::Text(t) => json!(t),
                        rusqlite::types::Value::Blob(_) => json!("<blob>"),
                    })
                })?)
            })
            .unwrap()
    }

    fn approval_payload(&self, id: i64) -> Value {
        let payload = self.scalar(&format!("SELECT payload FROM approvals WHERE id = {id}"));
        serde_json::from_str(payload.as_str().unwrap()).unwrap()
    }

    fn events(&self, kind: &str) -> i64 {
        self.scalar(&format!(
            "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.node' AND json_extract(payload, '$.kind') = '{kind}'"
        ))
        .as_i64()
        .unwrap()
    }
}

#[tokio::test]
async fn work_is_approved_claimed_and_settled_by_its_receipt() {
    let h = H::new();
    h.register_default().await;

    // The approval binds what will run.
    let args =
        json!({ "node": NODE, "backend": "codex", "prompt": "fix the build", "cwd": "/srv/work/repo" });
    let e = h.err(&lead(), "node_dispatch", args.clone()).await;
    let UaError::ApprovalRequired { approval_id, tool } = e else { panic!("expected an approval") };
    assert_eq!(tool, "node_dispatch");
    let payload = h.approval_payload(approval_id);
    assert_eq!(payload["prompt"], "fix the build");
    assert_eq!(payload["cwd"], "/srv/work/repo");
    assert_eq!(payload["timeout_s"], 3600);
    h.ok(&human(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;
    let queued = h.ok(&lead(), "node_dispatch", args.clone()).await;
    assert_eq!(queued["status"], "queued");
    assert!(queued.get("waiting").is_none(), "the node is live: {queued}");
    let id = queued["item_id"].as_str().unwrap().to_string();
    // The pass is used once.
    let again = h.err(&lead(), "node_dispatch", args).await;
    assert!(matches!(again, UaError::ApprovalRequired { .. }));

    // Only the node's own agent claims.
    let e = h.err(&lead(), "node_claim", json!({ "node": NODE })).await;
    assert_eq!(reason(&e), "node_owned_elsewhere");
    let claimed = h.claim().await;
    let item = &claimed["item"];
    assert_eq!(item["item_id"], id);
    assert_eq!(item["attempt"], 1);
    assert_eq!(item["prompt"], "fix the build");
    assert!(item["lease_expires_at"].is_string());
    assert_eq!(h.claim().await["item"], Value::Null, "nothing else queued");

    // A heartbeat renews the lease and records progress.
    h.sql(&format!(
        "UPDATE node_dispatch SET lease_expires_at = '2099-01-01T00:00:00+00:00' WHERE id = '{id}'"
    ));
    let beat = h
        .ok(&device(), "node_heartbeat", json!({ "node": NODE, "running": id, "progress": "compiling" }))
        .await;
    assert_eq!(beat["cancel"], json!([]));
    assert_ne!(
        h.scalar(&format!("SELECT lease_expires_at FROM node_dispatch WHERE id = '{id}'")),
        "2099-01-01T00:00:00+00:00"
    );
    assert_eq!(h.events("progress"), 1);

    // Events are recorded and redacted.
    let ev = h
        .ok(
            &device(),
            "node_events",
            json!({ "node": NODE, "item_id": id, "events": [
                { "kind": "agent_message", "text": "key ghp_0123456789abcdefghijklmnopqrstuvwxyz0123" },
                "not an object",
            ]}),
        )
        .await;
    assert_eq!(ev, json!({ "recorded": 1, "dropped": 1 }));
    let stored = h.scalar(
        "SELECT payload FROM event_log WHERE json_extract(payload, '$.kind') = 'acp_event' ORDER BY seq DESC LIMIT 1",
    );
    assert!(!stored.as_str().unwrap().contains("ghp_0123456789"), "{stored}");

    // A receipt for another attempt is refused; the right one settles it.
    let e = h
        .err(
            &device(),
            "node_receipt",
            json!({ "node": NODE, "item_id": id, "receipt": { "status": "finished", "attempt": 7 } }),
        )
        .await;
    assert_eq!(reason(&e), "stale_attempt");
    // A receipt must name its attempt.
    for attempt in [Value::Null, json!("1"), json!(1.5)] {
        let mut r = json!({ "status": "finished" });
        if !attempt.is_null() {
            r["attempt"] = attempt;
        }
        let e = h.err(&device(), "node_receipt", json!({ "node": NODE, "item_id": id, "receipt": r })).await;
        assert!(matches!(e, UaError::InvalidArgument(_)), "{e:?}");
        assert!(e.to_string().contains("receipt.attempt is required"), "{e}");
    }
    let receipt = json!({
        "status": "finished", "attempt": 1, "exit_code": 0, "secret": "x",
        "text": "done; pushed with ghp_0123456789abcdefghijklmnopqrstuvwxyz0123",
    });
    let out =
        h.ok(&device(), "node_receipt", json!({ "node": NODE, "item_id": id, "receipt": receipt })).await;
    assert_eq!(out["duplicate"], false);
    assert_eq!(out["status"], "finished");
    assert_eq!(out["evidence_ref"], format!("node:{NODE}:{id}"));
    assert!(out["receipt"].get("secret").is_none());
    // Free text is redacted before it is stored.
    assert!(out["receipt"]["text"].as_str().unwrap().starts_with("done; pushed with "));
    let stored = h.scalar(&format!("SELECT receipt_json FROM node_dispatch WHERE id = '{id}'"));
    assert!(!stored.as_str().unwrap().contains("ghp_0123456789"), "{stored}");
    let dup = h
        .ok(
            &device(),
            "node_receipt",
            json!({ "node": NODE, "item_id": id, "receipt": { "status": "failed", "attempt": 1 } }),
        )
        .await;
    assert_eq!(dup["duplicate"], true);
    assert_eq!(dup["receipt"]["status"], "finished", "the first receipt stands");

    // Listings: the requester and the node's agent see it, others do not.
    let mine = h.ok(&lead(), "node_items", json!({})).await;
    assert_eq!(mine["items"][0]["item_id"], id);
    assert_eq!(mine["items"][0]["outcome"]["status"], "finished");
    assert!(mine["items"][0].get("prompt").is_none());
    let one = h.ok(&device(), "node_items", json!({ "item_id": id })).await;
    assert_eq!(one["item"]["prompt"], "fix the build");
    let stranger = h.ok(&caller("stranger", ActorKind::Agent), "node_items", json!({})).await;
    assert_eq!(stranger["items"], json!([]));
    assert_eq!(h.events("enqueue"), 1);
    assert_eq!(h.events("claim"), 1);
    assert_eq!(h.events("receipt"), 1);
}

#[tokio::test]
async fn requests_are_validated_before_an_approval_is_asked() {
    let h = H::new();
    h.register_default().await;
    let base = json!({ "node": NODE, "backend": "codex", "prompt": "p", "cwd": "/srv/work" });
    let with = |k: &str, v: Value| {
        let mut a = base.clone();
        a[k] = v;
        a
    };
    let e = h.err(&lead(), "node_dispatch", with("backend", json!("nope"))).await;
    assert!(matches!(e, UaError::InvalidArgument(_)), "{e:?}");
    let e = h.err(&lead(), "node_dispatch", with("timeout_s", json!(0))).await;
    assert!(matches!(e, UaError::InvalidArgument(_)));
    let e = h.err(&lead(), "node_dispatch", with("permission_mode", json!("full-access"))).await;
    assert!(e.to_string().contains("acp"), "{e}");
    let e = h.err(&lead(), "node_dispatch", with("node", json!("ghost"))).await;
    assert!(matches!(e, UaError::NotFound(_)));
    let e = h.err(&lead(), "node_dispatch", with("backend", json!("claude"))).await;
    assert_eq!(reason(&e), "backend_unavailable");
    let e = h.err(&lead(), "node_dispatch", with("backend", json!("command"))).await;
    assert!(e.to_string().contains("node_command_start"));
    assert_eq!(h.scalar("SELECT COUNT(*) FROM approvals"), json!(0), "no approval was asked for");

    // A retired node takes no work.
    h.ok(
        &human(),
        "coordination_manage",
        json!({ "action": "node_retire", "params": { "node": NODE, "reason": "gone" } }),
    )
    .await;
    let e = h.err(&lead(), "node_dispatch", base).await;
    assert_eq!(reason(&e), "node_retired");
}

#[tokio::test]
async fn a_launch_key_returns_the_item_it_queued() {
    let h = H::new();
    h.register_default().await;
    let id = h.queue(json!({ "launch_key": "launch-0001" })).await;
    let args = json!({ "node": NODE, "backend": "codex", "prompt": "fix the build", "cwd": "/srv/work/repo", "launch_key": "launch-0001" });
    let again = h.ok(&lead(), "node_dispatch", args).await;
    assert_eq!(again["item_id"], id);
    assert_eq!(again["replayed"], true);
}

#[tokio::test]
async fn a_lapsed_lease_fails_the_item_and_its_outcome_needs_reconciling() {
    let h = H::new();
    h.register_default().await;
    let id = h.queue(json!({})).await;
    h.claim().await;
    h.sql(&format!(
        "UPDATE node_dispatch SET lease_expires_at = '2000-01-01T00:00:00+00:00' WHERE id = '{id}'"
    ));
    // The next claim sweeps it.
    assert_eq!(h.claim().await["item"], Value::Null);
    assert_eq!(h.scalar(&format!("SELECT status FROM node_dispatch WHERE id = '{id}'")), "failed");
    let e = h
        .err(
            &device(),
            "node_receipt",
            json!({ "node": NODE, "item_id": id, "receipt": { "status": "finished", "attempt": 1 } }),
        )
        .await;
    assert_eq!(reason(&e), "outcome_unknown");
    let listed = h.ok(&lead(), "node_items", json!({ "item_id": id })).await;
    assert_eq!(listed["item"]["outcome_unknown"], true);
    assert_eq!(listed["item"]["restartable"], false);
    let e = h.manage(&lead(), "node_item_restart", json!({ "item_id": id })).await.unwrap_err();
    assert!(e.to_string().contains("reconcile"), "{e}");
}

#[tokio::test]
async fn a_claim_operation_returns_the_same_item_when_asked_again() {
    let h = H::new();
    h.register_default().await;
    let id = h.queue(json!({})).await;
    let now = jiff::Timestamp::now().as_second();
    let op = json!({ "id": "0123456789abcdef0123456789abcdef", "mode": "claim", "issued_at": now });
    let first = h.ok(&device(), "node_claim", json!({ "node": NODE, "claim_op": op })).await;
    assert_eq!(first["item"]["item_id"], id);
    assert_eq!(first["claim_op"]["state"], "bound");
    let again = h.ok(&device(), "node_claim", json!({ "node": NODE, "claim_op": op })).await;
    assert_eq!(again["item"]["item_id"], id, "the lost answer is returned again");
    assert_eq!(again["item"]["attempt"], 1, "without a second claim");
    assert_eq!(h.scalar(&format!("SELECT attempts FROM node_dispatch WHERE id = '{id}'")), json!(1));

    // The same id with a different issue time is another request.
    let other = json!({ "id": "0123456789abcdef0123456789abcdef", "mode": "claim", "issued_at": now - 5 });
    let e = h.err(&device(), "node_claim", json!({ "node": NODE, "claim_op": other })).await;
    assert!(e.to_string().contains("conflicts"), "{e}");

    // A reconcile of an unknown operation settles it as no claim.
    let rec = json!({ "id": "ffffffffffffffffffffffffffffffff", "mode": "reconcile", "issued_at": now });
    let out = h.ok(&device(), "node_claim", json!({ "node": NODE, "claim_op": rec })).await;
    assert_eq!(out["item"], Value::Null);
    assert_eq!(out["claim_op"]["state"], "no_claim");
    assert_eq!(out["claim_op"]["reason"], "reconciled_unknown");

    // Once the item has a receipt the bound operation no longer executes.
    h.ok(
        &device(),
        "node_receipt",
        json!({ "node": NODE, "item_id": id, "receipt": { "status": "finished", "attempt": 1 } }),
    )
    .await;
    let after = h.ok(&device(), "node_claim", json!({ "node": NODE, "claim_op": op })).await;
    assert_eq!(after["item"], Value::Null);
    assert_eq!(after["claim_op"]["executable"], false);
    assert_eq!(after["claim_op"]["reason"], "receipt_stored");

    let bad = json!({ "id": "0123", "mode": "claim", "issued_at": now });
    assert!(matches!(
        h.err(&device(), "node_claim", json!({ "node": NODE, "claim_op": bad })).await,
        UaError::InvalidArgument(_)
    ));
}

#[tokio::test]
async fn cancels_end_queued_work_and_reach_claimed_work_by_heartbeat() {
    let h = H::new();
    h.register_default().await;
    let a = h.queue(json!({ "prompt": "first" })).await;
    let b = h.queue(json!({ "prompt": "second" })).await;
    // A stranger may not cancel.
    let e = h
        .manage(&caller("stranger", ActorKind::Agent), "node_item_cancel", json!({ "item_id": b }))
        .await
        .unwrap_err();
    assert_eq!(reason(&e), "not_item_owner");
    let out = h.manage(&lead(), "node_item_cancel", json!({ "item_id": b })).await.unwrap();
    assert_eq!(out["status"], "cancelled");

    assert_eq!(h.claim().await["item"]["item_id"], a);
    let out =
        h.manage(&lead(), "node_item_cancel", json!({ "item_id": a, "reason": "not needed" })).await.unwrap();
    assert_eq!(out["status"], "claimed");
    assert_eq!(out["cancel_requested"], true);
    let beat = h.ok(&device(), "node_heartbeat", json!({ "node": NODE, "running": a })).await;
    assert_eq!(beat["cancel"], json!([a]));
    let r = h
        .ok(&device(), "node_receipt", json!({ "node": NODE, "item_id": a, "receipt": { "status": "killed", "attempt": 1, "reason": "cancelled_by_hub" } }))
        .await;
    assert_eq!(r["status"], "killed");
    assert_eq!(h.claim().await["item"], Value::Null, "the cancelled item is never claimed");
}

#[tokio::test]
async fn work_for_an_offline_node_waits_then_fails() {
    let h = H::new();
    h.register_default().await;
    h.sql("UPDATE nodes SET last_heartbeat = '2000-01-01T00:00:00+00:00'");
    let out = h
        .gated(
            &lead(),
            "node_dispatch",
            json!({ "node": NODE, "backend": "codex", "prompt": "p", "cwd": "/srv/work" }),
        )
        .await;
    assert_eq!(out["waiting"]["reason"], "node_offline");
    assert_eq!(out["waiting"]["active"], true);
    let id = out["item_id"].as_str().unwrap().to_string();
    h.sql(&format!(
        "UPDATE node_dispatch SET wait_expires_at = '2000-01-01T00:00:00+00:00' WHERE id = '{id}'"
    ));
    let swept = ua_tools::families::node_queue::sweep(&h.hub, None).unwrap();
    assert_eq!(swept["waits_expired"], json!([id]));
    let item = h.ok(&lead(), "node_items", json!({ "item_id": id })).await;
    assert_eq!(item["item"]["status"], "failed");
    assert_eq!(item["item"]["receipt"]["reason"], "waiting_expired_node_offline");
    assert_eq!(item["item"]["restartable"], true);
}

#[tokio::test]
async fn a_node_with_open_work_cannot_be_retired() {
    let h = H::new();
    h.register_default().await;
    let id = h.queue(json!({})).await;
    let retire = json!({ "action": "node_retire", "params": { "node": NODE, "reason": "moving" } });
    let e = h.err(&human(), "coordination_manage", retire.clone()).await;
    assert!(matches!(e, UaError::Conflict(_)), "{e:?}");
    assert!(e.to_string().contains(&id), "{e}");
    let e = h
        .err(&human(), "coordination_manage", json!({ "action": "node_reassign", "params": { "node": NODE, "to_agent": "builder-2", "reason": "moving" } }))
        .await;
    assert!(e.to_string().contains(&id), "{e}");
    h.manage(&lead(), "node_item_cancel", json!({ "item_id": id })).await.unwrap();
    let out = h.ok(&human(), "coordination_manage", retire).await;
    assert_eq!(out["retired"], true);
}

#[tokio::test]
async fn a_supervised_command_needs_its_fence_and_notifies_its_owner() {
    let h = H::new();
    h.register_default().await;
    let params = json!({ "node": NODE, "argv": ["cargo", "test", "--all"], "cwd": "/srv/work/repo", "timeout_s": 600 });
    let parked = h.manage(&lead(), "node_command_start", params.clone()).await.unwrap_err();
    let UaError::ApprovalRequired { approval_id, .. } = parked else { panic!("expected an approval") };
    let payload = h.scalar(&format!("SELECT payload FROM approvals WHERE id = {approval_id}"));
    assert!(payload.as_str().unwrap().contains("\"command\":[\"cargo\",\"test\",\"--all\"]"), "{payload}");
    h.ok(&human(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;
    let out = h.manage(&lead(), "node_command_start", params).await.unwrap();
    assert_eq!(out["owner_agent"], "lead-1");
    let id = out["item_id"].as_str().unwrap().to_string();

    let claimed = h.claim().await;
    let token = claimed["item"]["command"]["fence_token"].as_str().unwrap().to_string();
    assert_eq!(claimed["item"]["command"]["argv"], json!(["cargo", "test", "--all"]));
    let status = h.manage(&lead(), "node_command_status", json!({ "item_id": id })).await.unwrap();
    assert_eq!(status["status"], "claimed");
    assert!(!status.to_string().contains(&token), "status never shows the fence token");
    let e = h
        .manage(&caller("stranger", ActorKind::Agent), "node_command_status", json!({ "item_id": id }))
        .await
        .unwrap_err();
    assert!(matches!(e, UaError::NotFound(_)));

    let bad = json!({ "status": "finished", "attempt": 1, "exit_code": 0, "fence_token": "0".repeat(32) });
    let e = h.err(&device(), "node_receipt", json!({ "node": NODE, "item_id": id, "receipt": bad })).await;
    assert_eq!(reason(&e), "stale_fence");
    assert_eq!(h.events("stale_fence"), 1);
    let good = json!({ "status": "finished", "attempt": 1, "exit_code": 0, "fence_token": token, "log_path": "/srv/logs/command.log" });
    h.ok(&device(), "node_receipt", json!({ "node": NODE, "item_id": id, "receipt": good })).await;

    let status = h.manage(&lead(), "node_command_status", json!({ "item_id": id })).await.unwrap();
    assert_eq!(status["exit_code"], 0);
    assert_eq!(status["log_path"], "/srv/logs/command.log");
    let inbox = h.ok(&lead(), "message_list", json!({ "to_agent": "lead-1" })).await;
    let notice = &inbox["messages"][0];
    assert_eq!(notice["from_agent"], "hub-node");
    assert_eq!(notice["client_message_id"], format!("node-command-{id}-1-finished"));
    assert_eq!(h.scalar("SELECT message_id FROM node_command_notice"), notice["message_id"]);
    assert!(notice["body"].as_str().unwrap().contains("cargo test --all"), "{notice}");
    assert_eq!(h.scalar("SELECT COUNT(*) FROM node_command_notice WHERE sent_at IS NOT NULL"), json!(1));
}

#[tokio::test]
async fn an_idle_claim_retries_only_its_own_nodes_notices() {
    let h = H::new();
    h.register_default().await;
    // Two finished commands, one on another node, each with a notice owed.
    let ts = "2026-01-01T00:00:00+00:00";
    for (item, node) in [("nd-00000000000000aa", NODE), ("nd-00000000000000bb", "node-b")] {
        h.sql(&format!(
            "INSERT INTO node_dispatch (id, node, agent, backend, prompt, cwd, timeout_s, status, attempts, \
             created_by, created_at, updated_at) VALUES ('{item}', '{node}', 'builder-1', 'command', 'p', '/srv', \
             60, 'finished', 1, 'lead-1', '{ts}', '{ts}'); \
             INSERT INTO node_command_notice (item_id, attempt, terminal, owner_agent, body, created_at) \
             VALUES ('{item}', 1, 'finished', 'lead-1', 'done', '{ts}');"
        ));
    }
    let sent = |item: &str| {
        h.scalar(&format!("SELECT sent_at IS NOT NULL FROM node_command_notice WHERE item_id = '{item}'"))
    };
    assert_eq!(h.claim().await["item"], Value::Null);
    assert_eq!(sent("nd-00000000000000aa"), json!(1), "this node's notice is retried");
    assert_eq!(sent("nd-00000000000000bb"), json!(0), "another node's is left to the sweep");
    ua_tools::families::node_queue::sweep(&h.hub, None).unwrap();
    assert_eq!(sent("nd-00000000000000bb"), json!(1));
}

#[tokio::test]
async fn sweep_delivers_command_notice_on_expired_lease() {
    let h = H::new();
    h.register_default().await;
    let params =
        json!({ "node": NODE, "argv": ["cargo", "check"], "cwd": "/srv/work/repo", "timeout_s": 60 });
    let parked = h.manage(&lead(), "node_command_start", params.clone()).await.unwrap_err();
    let UaError::ApprovalRequired { approval_id, .. } = parked else { panic!("expected an approval") };
    h.ok(&human(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;
    let id = h.manage(&lead(), "node_command_start", params).await.unwrap()["item_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Claim the supervised command, then expire its lease so sweep_tx fails it.
    h.claim().await;
    h.sql(&format!(
        "UPDATE node_dispatch SET lease_expires_at = '2000-01-01T00:00:00+00:00' WHERE id = '{id}'"
    ));
    let swept = ua_tools::families::node_queue::sweep(&h.hub, None).unwrap();
    assert_eq!(swept["leases_failed"], json!([id]));
    assert_eq!(swept["notices_delivered"], json!(1));

    let inbox = h.ok(&lead(), "message_list", json!({ "to_agent": "lead-1" })).await;
    let msgs = inbox["messages"].as_array().unwrap();
    assert_eq!(
        msgs.len(),
        1,
        "owner must receive a notice when a supervised command's lease expires: {inbox}"
    );
    assert_eq!(msgs[0]["from_agent"], "hub-node");
    assert!(msgs[0]["body"].as_str().unwrap().contains("lease_expired"), "{}", msgs[0]);
}

#[tokio::test]
async fn sweep_delivers_command_notice_on_expired_wait() {
    let h = H::new();
    h.register_default().await;
    // Mark the node offline so wait_expires_at is enforced by sweep_tx.
    h.sql("UPDATE nodes SET last_heartbeat = '2000-01-01T00:00:00+00:00'");
    let params =
        json!({ "node": NODE, "argv": ["cargo", "check"], "cwd": "/srv/work/repo", "timeout_s": 60 });
    let parked = h.manage(&lead(), "node_command_start", params.clone()).await.unwrap_err();
    let UaError::ApprovalRequired { approval_id, .. } = parked else { panic!("expected an approval") };
    h.ok(&human(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;
    let id = h.manage(&lead(), "node_command_start", params).await.unwrap()["item_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Leave the supervised command queued and expire its wait window.
    h.sql(&format!(
        "UPDATE node_dispatch SET wait_expires_at = '2000-01-01T00:00:00+00:00' WHERE id = '{id}'"
    ));
    let swept = ua_tools::families::node_queue::sweep(&h.hub, None).unwrap();
    assert_eq!(swept["waits_expired"], json!([id]));
    assert_eq!(swept["notices_delivered"], json!(1));

    let inbox = h.ok(&lead(), "message_list", json!({ "to_agent": "lead-1" })).await;
    let msgs = inbox["messages"].as_array().unwrap();
    assert_eq!(
        msgs.len(),
        1,
        "owner must receive a notice when a supervised command's wait expires: {inbox}"
    );
    assert_eq!(msgs[0]["from_agent"], "hub-node");
    assert!(msgs[0]["body"].as_str().unwrap().contains("waiting_expired_node_offline"), "{}", msgs[0]);
}

#[tokio::test]
async fn follow_ups_reach_a_running_acp_session() {
    let h = H::new();
    h.register_default().await;
    let id = h.queue(json!({ "backend": "acp:claude" })).await;
    let item = h.claim().await;
    assert_eq!(item["item"]["permission_mode"], "supervised");

    // A human's follow-up needs no approval.
    let f = h
        .ok(&human(), "node_followup", json!({ "item_id": id, "mode": "steer", "body": "also run clippy", "idempotency_key": "steer-0001" }))
        .await;
    assert_eq!(f["approval"], "not_required_operator");
    let dup = h
        .ok(&human(), "node_followup", json!({ "item_id": id, "mode": "steer", "body": "also run clippy", "idempotency_key": "steer-0001" }))
        .await;
    assert_eq!(dup["duplicate"], true);
    let e = h
        .err(
            &human(),
            "node_followup",
            json!({ "item_id": id, "mode": "queue", "body": "other", "idempotency_key": "steer-0001" }),
        )
        .await;
    assert!(matches!(e, UaError::Conflict(_)));
    // The requester's follow-up needs a one-time approval; a stranger's is refused.
    let e = h
        .err(
            &caller("stranger", ActorKind::Agent),
            "node_followup",
            json!({ "item_id": id, "mode": "queue", "body": "x", "idempotency_key": "queue-0001" }),
        )
        .await;
    assert_eq!(reason(&e), "not_item_owner");
    // The approval is its own tool, bound to the session and the exact text.
    let ask =
        json!({ "item_id": id, "mode": "queue", "body": "then open a PR", "idempotency_key": "queue-0002" });
    let parked = h.err(&lead(), "node_followup", ask.clone()).await;
    let UaError::ApprovalRequired { approval_id, tool } = parked else {
        panic!("expected an approval: {parked:?}")
    };
    assert_eq!(tool, "node_followup");
    let payload = h.approval_payload(approval_id);
    assert_eq!(payload["summary"], format!("follow-up (queue) into {id} on {NODE}"));
    assert_eq!(payload["prompt"], "then open a PR");
    assert_eq!(payload["backend"], "acp:claude");
    assert_eq!(payload["cwd"], "/srv/work/repo");
    assert_eq!(
        payload["followup"],
        json!({ "item_id": id, "mode": "queue", "idempotency_key": "queue-0002" })
    );
    assert_eq!(
        h.scalar("SELECT COUNT(*) FROM approvals WHERE tool = 'node_dispatch' AND status = 'pending'"),
        json!(0)
    );
    h.ok(&human(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;
    let g = h.ok(&lead(), "node_followup", ask).await;
    assert_eq!(g["approval"], "gate_passed");

    // The node polls, acknowledges, and reports delivery.
    let poll = h.ok(&device(), "node_followups", json!({ "node": NODE, "item_id": id })).await;
    let ids: Vec<String> =
        poll["followups"].as_array().unwrap().iter().map(|f| f["id"].as_str().unwrap().to_string()).collect();
    assert_eq!(ids.len(), 2);
    let poll = h.ok(&device(), "node_followups", json!({ "node": NODE, "item_id": id, "ack": ids })).await;
    assert_eq!(poll["followups"], json!([]));
    h.ok(
        &device(),
        "node_events",
        json!({ "node": NODE, "item_id": id, "events": [{ "kind": "followup_delivered", "data": { "followup_id": ids[0], "turn_id": "t1" } }] }),
    )
    .await;
    // The receipt drops the one never confirmed.
    h.ok(
        &device(),
        "node_receipt",
        json!({ "node": NODE, "item_id": id, "receipt": { "status": "finished", "attempt": 1 } }),
    )
    .await;
    let one = h.ok(&lead(), "node_items", json!({ "item_id": id })).await;
    let statuses: Vec<&str> =
        one["item"]["followups"].as_array().unwrap().iter().map(|f| f["status"].as_str().unwrap()).collect();
    assert_eq!(statuses, ["delivered", "dropped"]);

    // Not for a non-ACP item.
    let other = h.queue(json!({})).await;
    let e = h
        .err(
            &human(),
            "node_followup",
            json!({ "item_id": other, "mode": "queue", "body": "x", "idempotency_key": "queue-0003" }),
        )
        .await;
    assert!(e.to_string().contains("acp"), "{e}");
}

/// A follow-up checks the item's task holder in the task row's own
/// organization, not the requester's: an item whose task belongs to another
/// organization and is claimed there is refused, without naming the holder.
#[tokio::test]
async fn a_follow_up_checks_the_task_holder_in_the_task_s_organization() {
    let h = H::new();
    h.register_default().await;
    let id = h.queue(json!({ "backend": "acp:claude" })).await;
    h.claim().await;
    let ts = ua_core::time::now();
    h.sql(&format!(
        "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at)
             VALUES ('org-b', 'org-b', 'Org B', '[\"developer\"]', '{ts}');
         INSERT INTO tasks (id, org_id, title, created_at, updated_at, claimed_by)
             VALUES (7001, 'org-b', 'B task', '{ts}', '{ts}', 'osprey-holder'),
                    (7002, 'default', 'A task', '{ts}', '{ts}', 'other-holder');"
    ));
    // An item's task is always in the item's organization: pointing it at
    // another organization's task is refused (`node_dispatch_org_parent_update`).
    let move_sql = format!("UPDATE node_dispatch SET task_id = 7001 WHERE id = '{id}'");
    let moved = h.hub.db().write(move |tx| {
        tx.execute_batch(&move_sql)?;
        Ok(())
    });
    assert!(moved.unwrap_err().to_string().contains("another organization"));
    h.sql(&format!("UPDATE node_dispatch SET task_id = 7002 WHERE id = '{id}'"));
    let ask =
        json!({ "item_id": id, "mode": "queue", "body": "keep going", "idempotency_key": "queue-org-1" });
    let e = h.err(&lead(), "node_followup", ask).await;
    assert_eq!(reason(&e), "task_claimed_elsewhere", "{e}");
    assert_eq!(h.scalar("SELECT COUNT(*) FROM approvals WHERE tool = 'node_followup'"), json!(0));
    assert!(!e.to_string().contains("osprey-holder"), "{e}");
    assert_eq!(h.scalar("SELECT COUNT(*) FROM node_followups"), json!(0));
}

#[tokio::test]
async fn a_permission_prompt_waits_for_a_human_and_is_used_once() {
    let h = H::new();
    h.register_default().await;
    let id = h.queue(json!({ "backend": "acp:claude" })).await;
    h.claim().await;
    let ask = json!({
        "node": NODE, "item_id": id, "session_id": "sess-1",
        "tool_call": { "title": "rm -rf target", "kind": "execute" },
        "options": [{ "optionId": "yes", "name": "Allow", "kind": "allow_once" }, { "optionId": "no", "name": "Reject", "kind": "reject_once" }],
    });
    let first = h.ok(&device(), "node_permission", ask.clone()).await;
    assert_eq!(first["status"], "pending");
    let approval_id = first["approval_id"].as_i64().unwrap();
    assert_eq!(
        h.ok(&device(), "node_permission", ask.clone()).await["approval_id"],
        approval_id,
        "the same row"
    );
    // The node's agent cannot decide for itself.
    let e = h.err(&device(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;
    assert!(!matches!(e, UaError::ApprovalRequired { .. }), "{e:?}");
    h.ok(&human(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;
    let decided = h.ok(&device(), "node_permission", ask.clone()).await;
    assert_eq!(decided["status"], "approved");
    assert_eq!(decided["option_id"], "yes");
    let next = h.ok(&device(), "node_permission", ask.clone()).await;
    assert_eq!(next["status"], "pending", "an approval answers one prompt");

    // A prompt the node could not apply an approval to is denied without asking.
    let mut reject_only = ask.clone();
    reject_only["options"] = json!([{ "optionId": "no", "name": "Reject", "kind": "reject_once" }]);
    let before = h.scalar("SELECT COUNT(*) FROM approvals WHERE tool = 'acp_permission'");
    let refused = h.ok(&device(), "node_permission", reject_only).await;
    assert_eq!(refused, json!({ "status": "denied", "reason": "no_allow_option" }));
    let mut no_options = ask.clone();
    no_options["options"] = json!([]);
    assert_eq!(h.ok(&device(), "node_permission", no_options).await["reason"], "no_allow_option");
    assert_eq!(h.scalar("SELECT COUNT(*) FROM approvals WHERE tool = 'acp_permission'"), before);

    // A cancelled item's prompts are denied without asking anyone.
    h.manage(&lead(), "node_item_cancel", json!({ "item_id": id })).await.unwrap();
    let denied = h.ok(&device(), "node_permission", ask).await;
    assert_eq!(denied["status"], "denied");
    assert_eq!(denied["reason"], "cancel_requested");
}

async fn routed_task(h: &H) -> i64 {
    let id = h.ok(&lead(), "task_add", json!({ "title": "Port the widget" })).await["id"].as_i64().unwrap();
    h.sql(&format!("UPDATE tasks SET worktree_path = '/srv/work/widget' WHERE id = {id}"));
    id
}

/// Check the parked preview against the actual claim, including the node's
/// execution timeout (which is separate from the dispatch lease).
#[tokio::test]
async fn routed_start_delivers_the_preview_once_on_concurrent_retries() {
    use sha2::{Digest, Sha256};

    let h = H::new();
    h.register_default().await;
    let tid = routed_task(&h).await;
    h.sql(&format!("UPDATE tasks SET notes = 'Preserve π and 🦀' WHERE id = {tid}"));
    let builder = device();
    let args = json!({
        "task_id": tid, "agent": builder.label, "node": NODE, "backend": "acp:claude",
        "node_timeout_s": 90, "lease_seconds": 1800,
    });
    let approval_id = h.park(&builder, "dispatch_task", &args).await;
    let preview = h.approval_payload(approval_id);
    assert_eq!(preview["task_id"], tid);
    assert_eq!(preview["agent"], builder.label);
    assert_eq!(preview["node"], NODE);
    assert_eq!(preview["backend"], "acp:claude", "explicit backend overrides first advertised");
    assert_eq!(preview["node_cwd"], "/srv/work/widget");
    assert_eq!(preview["node_timeout_s"], 90);
    assert_eq!(preview["prompt_source"], "task");
    let prompt = preview["prompt_text"].as_str().unwrap();
    assert!(prompt.contains("Port the widget"));
    assert!(prompt.contains("Preserve π and 🦀"));
    assert!(prompt.contains(preview["run_id"].as_str().unwrap()));
    assert_eq!(preview["prompt_bytes"], prompt.len());
    assert_eq!(preview["prompt_sha256"], hex::encode(Sha256::digest(prompt.as_bytes())));
    assert_eq!(h.scalar("SELECT COUNT(*) FROM node_dispatch"), 0);
    h.ok(&human(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;

    let retries = tokio::join!(
        h.call(&builder, "dispatch_task", args.clone()),
        h.call(&builder, "dispatch_task", args),
    );
    let launched = match retries {
        (Ok(run), Err(UaError::Conflict(why))) | (Err(UaError::Conflict(why)), Ok(run)) => {
            assert!(why.contains("already_claimed"), "{why}");
            run
        }
        other => panic!("expected one launch and one busy task: {other:?}"),
    };
    assert_eq!(h.scalar("SELECT COUNT(*) FROM dispatch_runs"), 1);
    assert_eq!(h.scalar("SELECT COUNT(*) FROM node_dispatch"), 1);
    assert_eq!(h.scalar(&format!("SELECT status FROM approvals WHERE id = {approval_id}")), "consumed");
    assert_eq!(h.scalar("SELECT COUNT(*) FROM approvals WHERE tool = 'dispatch_task'"), 1);
    let claim = h.claim().await;
    let item = &claim["item"];
    assert_eq!(item["item_id"], launched["item_id"]);
    for key in ["task_id", "run_id", "agent", "node", "backend"] {
        assert_eq!(item[key], preview[key], "{key}");
    }
    assert_eq!(item["cwd"], preview["node_cwd"]);
    assert_eq!(item["timeout_s"], preview["node_timeout_s"]);
    assert_eq!(item["prompt"], prompt);
    assert!(h.claim().await["item"].is_null());
}

#[tokio::test]
async fn routed_start_requires_a_fresh_preview_when_the_worktree_moves() {
    let h = H::new();
    h.register_default().await;
    let tid = routed_task(&h).await;
    let builder = device();
    let args = json!({
        "task_id": tid, "agent": builder.label, "node": NODE, "prompt": "Check π\nKeep this line.",
    });
    let approval_id = h.park(&builder, "dispatch_task", &args).await;
    let original = h.approval_payload(approval_id);
    assert_eq!(original["node_cwd"], "/srv/work/widget");
    h.ok(&human(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;

    // A sibling with a shared prefix is outside the advertised root.
    h.sql(&format!("UPDATE tasks SET worktree_path = '/srv/work-other/widget' WHERE id = {tid}"));
    let err = h.err(&builder, "dispatch_task", args.clone()).await;
    assert_eq!(reason(&err), "approval_binding_changed");
    assert!(err.to_string().contains("node_cwd"), "{err}");
    assert_eq!(h.scalar("SELECT COUNT(*) FROM dispatch_runs"), 0);
    assert_eq!(h.scalar("SELECT COUNT(*) FROM node_dispatch"), 0);
    assert_eq!(h.scalar(&format!("SELECT status FROM approvals WHERE id = {approval_id}")), "approved");

    let fresh_id = h
        .scalar("SELECT id FROM approvals WHERE tool = 'dispatch_task' AND status = 'pending'")
        .as_i64()
        .unwrap();
    let fresh = h.approval_payload(fresh_id);
    assert_eq!(fresh["node_cwd"], "/srv/work");
    assert_eq!(fresh["prompt_source"], "args");
    assert_eq!(fresh["prompt"], args["prompt"]);
    assert_eq!(fresh["prompt_sha256"], original["prompt_sha256"]);
    assert_eq!(fresh["run_id"], original["run_id"]);
    h.ok(&human(), "approval_resolve", json!({ "id": fresh_id, "decision": "approve" })).await;
    let launched = h.ok(&builder, "dispatch_task", args).await;
    let claim = h.claim().await;
    let item = &claim["item"];
    assert_eq!(item["item_id"], launched["item_id"]);
    assert_eq!(item["cwd"], fresh["node_cwd"]);
    assert_eq!(item["prompt"], fresh["prompt"]);
}

#[tokio::test]
async fn a_dispatch_run_routed_to_a_node_follows_its_item() {
    let h = H::new();
    h.register_default().await;
    let tid = routed_task(&h).await;
    let builder = device();
    let out = h
        .gated(
            &builder,
            "dispatch_task",
            json!({ "task_id": tid, "agent": "builder-1", "node": NODE, "prompt": "port it" }),
        )
        .await;
    assert_eq!(out["routed"], "node");
    assert_eq!(out["state"], "launched");
    assert_eq!(out["backend"], "codex", "the node's first backend");
    assert_eq!(out["cwd"], "/srv/work/widget", "the task worktree under a node root");
    let run_id = out["run_id"].as_str().unwrap().to_string();
    let item_id = out["item_id"].as_str().unwrap().to_string();
    let payload =
        h.scalar("SELECT payload FROM approvals WHERE tool = 'dispatch_task' ORDER BY id DESC LIMIT 1");
    assert!(payload.as_str().unwrap().contains("\"node\":\"node-a\""), "{payload}");

    // The node claims it: the run is running.
    let claimed = h.claim().await;
    assert_eq!(claimed["item"]["run_id"], run_id);
    assert_eq!(h.scalar(&format!("SELECT state FROM dispatch_runs WHERE run_id = '{run_id}'")), "running");
    // The dispatch reaper leaves it to the queue even past its lease.
    h.sql(&format!(
        "UPDATE dispatch_runs SET lease_expires_at = '2000-01-01T00:00:00+00:00' WHERE run_id = '{run_id}'"
    ));
    ua_tools::families::dispatch::reap_expired_leases(&h.hub).unwrap();
    assert_eq!(h.scalar(&format!("SELECT state FROM dispatch_runs WHERE run_id = '{run_id}'")), "running");

    // The receipt finishes the run with the item as evidence.
    let r = h
        .ok(
            &device(),
            "node_receipt",
            json!({ "node": NODE, "item_id": item_id, "receipt": { "status": "finished", "attempt": 1 } }),
        )
        .await;
    assert_eq!(r["run_outcome"]["ok"], true, "{r}");
    assert_eq!(h.scalar(&format!("SELECT state FROM dispatch_runs WHERE run_id = '{run_id}'")), "finished");
    assert_eq!(
        h.scalar(&format!("SELECT evidence_ref FROM dispatch_runs WHERE run_id = '{run_id}'")),
        format!("node:{NODE}:{item_id}")
    );
    let e = h.err(&builder, "dispatch_resume", json!({ "run_id": run_id })).await;
    assert!(matches!(e, UaError::Conflict(_)), "{e:?}");
}

#[tokio::test]
async fn cancelling_a_routed_run_waits_for_the_node_to_confirm() {
    let h = H::new();
    h.register_default().await;
    let tid = routed_task(&h).await;
    let out = h
        .gated(
            &device(),
            "dispatch_task",
            json!({ "task_id": tid, "agent": "builder-1", "node": NODE, "prompt": "port it" }),
        )
        .await;
    let run_id = out["run_id"].as_str().unwrap().to_string();
    let item_id = out["item_id"].as_str().unwrap().to_string();
    h.claim().await;
    let c = h.ok(&device(), "dispatch_cancel", json!({ "run_id": run_id })).await;
    assert_eq!(c["termination"], "node_cancel_requested");
    assert_eq!(c["cessation"], "unknown");
    let beat = h.ok(&device(), "node_heartbeat", json!({ "node": NODE, "running": item_id })).await;
    assert_eq!(beat["cancel"], json!([item_id]));
    h.ok(
        &device(),
        "node_receipt",
        json!({ "node": NODE, "item_id": item_id, "receipt": { "status": "killed", "attempt": 1 } }),
    )
    .await;
    assert_eq!(
        h.scalar(&format!("SELECT termination_outcome FROM dispatch_runs WHERE run_id = '{run_id}'")),
        "confirmed"
    );
}

#[tokio::test]
async fn a_routed_run_needs_a_node_of_its_agent() {
    let h = H::new();
    h.register_default().await;
    let tid = routed_task(&h).await;
    let e = h.err(&lead(), "dispatch_task", json!({ "task_id": tid, "agent": "lead-1", "node": NODE })).await;
    assert_eq!(reason(&e), "node_owned_elsewhere");
    let e = h
        .err(&lead(), "dispatch_task", json!({ "task_id": tid, "agent": "lead-1", "backend": "codex" }))
        .await;
    assert!(matches!(e, UaError::InvalidArgument(_)));
}

#[tokio::test]
async fn a_waiting_claim_picks_up_work_queued_while_it_waits() {
    let h = std::sync::Arc::new(H::new());
    h.register_default().await;
    let h2 = h.clone();
    let waiter =
        tokio::spawn(
            async move { h2.ok(&device(), "node_claim", json!({ "node": NODE, "wait_s": 5 })).await },
        );
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    let id = h.queue(json!({})).await;
    let got = waiter.await.unwrap();
    assert_eq!(got["item"]["item_id"], id);
}

// --- review regressions ---------------------------------------------------------

async fn routed(h: &H) -> (String, String) {
    let tid = routed_task(h).await;
    let out = h
        .gated(&device(), "dispatch_task", json!({ "task_id": tid, "agent": "builder-1", "node": NODE }))
        .await;
    (out["run_id"].as_str().unwrap().to_string(), out["item_id"].as_str().unwrap().to_string())
}

/// The Runs list and detail must agree on whether work can still be running.
/// A dispatch and its node item have separate rows, even for the same task.
async fn dispatch_view(h: &H, run: &str) -> Value {
    let detail = h.ok(&human(), "run_get", json!({ "run_id": run })).await;
    let row = &detail["run"];
    assert_eq!(row["kind"], "dispatch");
    assert_eq!(row["run_id"], run);
    let list = h.ok(&human(), "run_list", json!({})).await;
    let listed = list["runs"].as_array().unwrap().iter().find(|r| r["run_id"] == run).unwrap();
    for key in ["kind", "task_id", "status", "outcome", "termination_outcome", "ended_at", "failure_reason"] {
        assert!(row.get(key).is_some(), "missing {key} for {run}");
        assert_eq!(listed.get(key), row.get(key), "{key} for {run}");
    }
    row.clone()
}

#[tokio::test]
async fn operator_stop_waits_for_the_node_and_a_stale_stop_spares_the_replacement() {
    let h = H::new();
    h.register_default().await;
    let (run, item) = routed(&h).await;
    assert_eq!(h.claim().await["item"]["item_id"], item);
    let stop = json!({ "run_id": run });
    let cancelled = h.ok(&human(), "dispatch_cancel", stop.clone()).await;
    assert_eq!(cancelled["termination"], "node_cancel_requested");
    let pending = dispatch_view(&h, &run).await;
    assert_eq!(pending["status"], "cancelled");
    assert_eq!(pending["termination_outcome"], "unknown");
    assert!(pending["ended_at"].is_string(), "the hub has recorded cancellation");
    let again = json!({ "task_id": pending["task_id"], "agent": "builder-1", "node": NODE });
    let err = h.err(&device(), "dispatch_task", again.clone()).await;
    assert!(err.to_string().contains("already_claimed"), "{err}");

    h.ok(
        &device(),
        "node_receipt",
        json!({ "node": NODE, "item_id": item, "receipt": { "status": "killed", "attempt": 1 } }),
    )
    .await;
    let confirmed = dispatch_view(&h, &run).await;
    assert_eq!(confirmed["status"], "cancelled");
    assert_eq!(confirmed["termination_outcome"], "confirmed");

    let next = h.gated(&device(), "dispatch_task", again).await;
    assert_ne!(next["run_id"], run);
    assert_eq!(h.claim().await["item"]["item_id"], next["item_id"]);
    let stale = h.ok(&human(), "dispatch_cancel", stop).await;
    assert_eq!(stale["ok"], false);
    assert_eq!(stale["reason"], "already_terminal");
    let beat = h.ok(&device(), "node_heartbeat", json!({ "node": NODE, "running": next["item_id"] })).await;
    assert_eq!(beat["cancel"], json!([]));
    let active = dispatch_view(&h, next["run_id"].as_str().unwrap()).await;
    assert_eq!(active["status"], "running");
    assert!(active["termination_outcome"].is_null());
}

/// A routed run whose node went silent blocks a new dispatch of its task
/// until the item is reconciled, or an operator confirms the run itself
/// (the way out for an item reconciled before the run followed it).
#[tokio::test]
async fn a_lapsed_routed_run_blocks_its_task_until_it_is_resolved() {
    for by_item in [true, false] {
        let h = H::new();
        h.register_default().await;
        let (run, item) = routed(&h).await;
        h.claim().await;
        h.sql(&format!(
            "UPDATE node_dispatch SET lease_expires_at = '2000-01-01T00:00:00+00:00' WHERE id = '{item}'"
        ));
        ua_tools::families::node_queue::sweep(&h.hub, None).unwrap();
        let lost = dispatch_view(&h, &run).await;
        assert_eq!(lost["status"], "failed");
        assert_eq!(lost["failure_reason"], "lease_expired_outcome_unknown");
        assert_ne!(lost["termination_outcome"], "confirmed");
        let again = json!({ "task_id": lost["task_id"], "agent": "builder-1", "node": NODE });
        let e = h.err(&device(), "dispatch_task", again.clone()).await;
        for part in ["outcome_unknown", "node_item_reconcile", item.as_str()] {
            assert!(e.to_string().contains(part), "the refusal names {part}: {e}");
        }
        // The hub has no process to stop, so it cannot prove anything.
        let e = h.err(&human(), "dispatch_retry_cancellation", json!({ "run_id": run })).await;
        assert!(e.to_string().contains("node_item_reconcile"), "{e}");

        if by_item {
            let params = json!({ "item_id": item, "status": "killed", "note": "the node was rebuilt" });
            let out = h.manage(&device(), "node_item_reconcile", params).await.unwrap();
            assert_eq!(out["run"]["cessation"], "confirmed", "{out}");
        } else {
            let args = json!({ "run_id": run, "note": "the node was rebuilt" });
            h.ok(&human(), "dispatch_confirm_cancellation", args).await;
        }
        let settled = dispatch_view(&h, &run).await;
        assert_eq!(settled["status"], "failed", "the run keeps its outcome");
        assert_eq!(settled["failure_reason"], lost["failure_reason"]);
        assert_eq!(settled["termination_outcome"], "confirmed");
        let next = h.gated(&device(), "dispatch_task", again).await;
        assert_ne!(next["run_id"], json!(run), "{next}");
    }
}

/// `dispatch_retry_cancellation` on a node-routed run must consult its node
/// queue item rather than treating `pid == None` as a local `already_gone`
/// process: still-claimed items keep cessation unknown, lapsed-lease items
/// refuse with `outcome_unknown` until reconciled, and interrupted cancels of
/// still-queued items cancel the item before confirming cessation.
#[tokio::test]
async fn retrying_cancellation_of_a_routed_run_consults_its_node_item() {
    // Case A & B: claimed routed run cancelled -> still claimed on node, then
    // lease lapses into `outcome_unknown`, then reconciled.
    let h = H::new();
    h.register_default().await;
    let (run, item) = routed(&h).await;
    let tid = h.scalar(&format!("SELECT task_id FROM dispatch_runs WHERE run_id = '{run}'"));
    h.claim().await;

    let c = h.ok(&device(), "dispatch_cancel", json!({ "run_id": run })).await;
    assert_eq!(c["state"], "cancelled");
    assert_eq!(c["termination"], "node_cancel_requested");
    assert_eq!(c["cessation"], "unknown");

    // Case A: still claimed on node -> retry must NOT falsely confirm cessation.
    let retry = h.ok(&human(), "dispatch_retry_cancellation", json!({ "run_id": run })).await;
    assert_eq!(retry["termination"], "node_cancel_requested", "{retry}");
    assert_eq!(retry["cessation"], "unknown", "{retry}");
    assert_eq!(
        h.scalar(&format!("SELECT termination_outcome FROM dispatch_runs WHERE run_id = '{run}'")),
        "unknown"
    );
    let again = json!({ "task_id": tid, "agent": "builder-1", "node": NODE });
    let e = h.err(&device(), "dispatch_task", again.clone()).await;
    assert!(matches!(e, UaError::Conflict(_)) && e.to_string().contains("already_claimed"), "{e:?}");

    // Case B: node lease lapses while cancelled -> item is `outcome_unknown`.
    h.sql(&format!(
        "UPDATE node_dispatch SET lease_expires_at = '2000-01-01T00:00:00+00:00' WHERE id = '{item}'"
    ));
    ua_tools::families::node_queue::sweep(&h.hub, None).unwrap();
    let e = h.err(&human(), "dispatch_retry_cancellation", json!({ "run_id": run })).await;
    assert!(matches!(e, UaError::Conflict(_)), "{e:?}");
    for part in ["outcome_unknown", "node_item_reconcile", item.as_str()] {
        assert!(e.to_string().contains(part), "refusal must mention {part}: {e}");
    }
    assert_eq!(
        h.scalar(&format!("SELECT termination_outcome FROM dispatch_runs WHERE run_id = '{run}'")),
        "unknown"
    );
    let e = h.err(&device(), "dispatch_task", again.clone()).await;
    assert!(matches!(e, UaError::Conflict(_)) && e.to_string().contains("already_claimed"), "{e:?}");

    // Reconcile the node item -> retry confirms cessation and frees the task.
    h.manage(
        &device(),
        "node_item_reconcile",
        json!({ "item_id": item, "status": "killed", "note": "node spool shows it stopped" }),
    )
    .await
    .unwrap();
    let confirmed = h.ok(&human(), "dispatch_retry_cancellation", json!({ "run_id": run })).await;
    assert_eq!(confirmed["termination"], "already_gone", "{confirmed}");
    assert_eq!(confirmed["cessation"], "confirmed", "{confirmed}");
    assert_eq!(
        h.scalar(&format!("SELECT termination_outcome FROM dispatch_runs WHERE run_id = '{run}'")),
        "confirmed"
    );
    let next = h.gated(&device(), "dispatch_task", again).await;
    assert_ne!(next["run_id"], json!(run), "{next}");

    // Case C: interrupted cancel of a still-queued routed item cancels the
    // node_dispatch row and confirms cessation.
    let h = H::new();
    h.register_default().await;
    let (run, item) = routed(&h).await;
    h.sql(&format!(
        "UPDATE dispatch_runs SET state = 'cancelled', termination_outcome = 'unknown' WHERE run_id = '{run}'"
    ));
    let retry = h.ok(&human(), "dispatch_retry_cancellation", json!({ "run_id": run })).await;
    assert_eq!(retry["termination"], "already_gone", "{retry}");
    assert_eq!(retry["cessation"], "confirmed", "{retry}");
    assert_eq!(h.scalar(&format!("SELECT status FROM node_dispatch WHERE id = '{item}'")), "cancelled");
    assert_eq!(
        h.scalar(&format!("SELECT termination_outcome FROM dispatch_runs WHERE run_id = '{run}'")),
        "confirmed"
    );
}

/// `node_dispatch` bound to a `task_id` must refuse before parking an approval
/// when that task already has a live run, an unconfirmed cancelled run, an
/// unresolved `lease_expired_outcome_unknown` run, or an ended run whose
/// recorded process still runs.
#[tokio::test]
async fn node_dispatch_refuses_a_task_with_a_live_or_unresolved_run() {
    let nd_args = |tid: Option<i64>| {
        let mut v = json!({
            "node": NODE,
            "backend": "codex",
            "prompt": "fix the build",
            "cwd": "/srv/work/repo",
        });
        if let Some(t) = tid {
            v["task_id"] = json!(t);
        }
        v
    };

    // 1a. Live stub/local run blocks node_dispatch(task_id) before approval;
    // task_id: None still parks approval normally.
    let h = H::new();
    h.register_default().await;
    let tid = routed_task(&h).await;
    let stub = h.gated(&device(), "dispatch_task", json!({ "task_id": tid, "agent": "builder-1" })).await;
    let rid = stub["run_id"].as_str().unwrap().to_string();
    let e = h.err(&lead(), "node_dispatch", nd_args(Some(tid))).await;
    assert!(matches!(e, UaError::Conflict(_)), "{e:?}");
    for part in ["already_claimed", rid.as_str()] {
        assert!(e.to_string().contains(part), "refusal must mention {part}: {e}");
    }
    assert_eq!(h.scalar("SELECT COUNT(*) FROM approvals WHERE tool = 'node_dispatch'"), json!(0));
    let parked = h.err(&lead(), "node_dispatch", nd_args(None)).await;
    assert!(
        matches!(&parked, UaError::ApprovalRequired { tool, .. } if tool == "node_dispatch"),
        "{parked:?}"
    );

    // 1b & 2. Live routed run, then unconfirmed cancelled routed run.
    let h = H::new();
    h.register_default().await;
    let (run, _item) = routed(&h).await;
    let tid =
        h.scalar(&format!("SELECT task_id FROM dispatch_runs WHERE run_id = '{run}'")).as_i64().unwrap();
    let e = h.err(&lead(), "node_dispatch", nd_args(Some(tid))).await;
    assert!(matches!(e, UaError::Conflict(_)), "{e:?}");
    for part in ["already_claimed", run.as_str()] {
        assert!(e.to_string().contains(part), "refusal must mention {part}: {e}");
    }
    assert_eq!(h.scalar("SELECT COUNT(*) FROM approvals WHERE tool = 'node_dispatch'"), json!(0));

    h.claim().await;
    let c = h.ok(&device(), "dispatch_cancel", json!({ "run_id": run })).await;
    assert_eq!(c["state"], "cancelled");
    assert_eq!(c["cessation"], "unknown");
    let e = h.err(&lead(), "node_dispatch", nd_args(Some(tid))).await;
    assert!(matches!(e, UaError::Conflict(_)), "{e:?}");
    for part in ["already_claimed", run.as_str()] {
        assert!(e.to_string().contains(part), "refusal must mention {part}: {e}");
    }
    assert_eq!(h.scalar("SELECT COUNT(*) FROM approvals WHERE tool = 'node_dispatch'"), json!(0));

    // 3. Unresolved lease_expired_outcome_unknown routed run blocks until reconciled.
    let h = H::new();
    h.register_default().await;
    let (run, item) = routed(&h).await;
    let tid =
        h.scalar(&format!("SELECT task_id FROM dispatch_runs WHERE run_id = '{run}'")).as_i64().unwrap();
    h.claim().await;
    h.sql(&format!(
        "UPDATE node_dispatch SET lease_expires_at = '2000-01-01T00:00:00+00:00' WHERE id = '{item}'"
    ));
    ua_tools::families::node_queue::sweep(&h.hub, None).unwrap();
    let e = h.err(&lead(), "node_dispatch", nd_args(Some(tid))).await;
    assert!(matches!(e, UaError::Conflict(_)), "{e:?}");
    for part in ["outcome_unknown", "node_item_reconcile", item.as_str()] {
        assert!(e.to_string().contains(part), "refusal must mention {part}: {e}");
    }
    assert_eq!(h.scalar("SELECT COUNT(*) FROM approvals WHERE tool = 'node_dispatch'"), json!(0));

    h.manage(
        &device(),
        "node_item_reconcile",
        json!({ "item_id": item, "status": "killed", "note": "node was rebuilt" }),
    )
    .await
    .unwrap();
    let parked = h.err(&lead(), "node_dispatch", nd_args(Some(tid))).await;
    assert!(
        matches!(&parked, UaError::ApprovalRequired { tool, .. } if tool == "node_dispatch"),
        "{parked:?}"
    );

    // 4. Ended run whose recorded process still runs (`process_alive`).
    let h = H::new();
    h.register_default().await;
    let tid = routed_task(&h).await;
    let stub = h.gated(&device(), "dispatch_task", json!({ "task_id": tid, "agent": "builder-1" })).await;
    let rid = stub["run_id"].as_str().unwrap().to_string();
    h.ok(&device(), "dispatch_report_self", json!({ "run_id": rid, "state": "failed" })).await;
    if let Some((pid, start)) = ua_tools::families::dispatch::executor::own_identity() {
        h.sql(&format!(
            "UPDATE dispatch_runs SET pid = {pid}, pid_start_time = {start} WHERE run_id = '{rid}'"
        ));
        let e = h.err(&lead(), "node_dispatch", nd_args(Some(tid))).await;
        assert!(matches!(e, UaError::Conflict(_)), "{e:?}");
        for part in ["process_alive", rid.as_str()] {
            assert!(e.to_string().contains(part), "refusal must mention {part}: {e}");
        }
        assert_eq!(h.scalar("SELECT COUNT(*) FROM approvals WHERE tool = 'node_dispatch'"), json!(0));
    }
}

/// Supervised commands (`backend == "command"`) are helper work for a task,
/// not a second worker on it: while a live run holds `task_id`, `node_dispatch`
/// is refused, whereas `node_command_start` and `node_item_restart` of a
/// finished command still park approval and queue.
#[tokio::test]
async fn supervised_commands_still_queue_and_restart_while_a_live_run_holds_the_task() {
    let h = H::new();
    h.register_default().await;
    let tid = routed_task(&h).await;
    let stub = h.gated(&device(), "dispatch_task", json!({ "task_id": tid, "agent": "builder-1" })).await;
    let rid = stub["run_id"].as_str().unwrap().to_string();

    // Agent backend (`node_dispatch`) is still refused before approval.
    let e = h
        .err(
            &lead(),
            "node_dispatch",
            json!({
                "node": NODE,
                "backend": "codex",
                "prompt": "second worker",
                "cwd": "/srv/work/repo",
                "task_id": tid,
            }),
        )
        .await;
    assert!(matches!(e, UaError::Conflict(_)), "{e:?}");
    for part in ["already_claimed", rid.as_str()] {
        assert!(e.to_string().contains(part), "refusal must mention {part}: {e}");
    }
    assert_eq!(h.scalar("SELECT COUNT(*) FROM approvals WHERE tool = 'node_dispatch'"), json!(0));

    // Supervised command (`node_command_start`) for the same task parks approval and queues.
    let cmd_params = json!({
        "node": NODE,
        "argv": ["cargo", "test"],
        "cwd": "/srv/work/repo",
        "task_id": tid,
    });
    let parked = h.manage(&lead(), "node_command_start", cmd_params.clone()).await.unwrap_err();
    let UaError::ApprovalRequired { approval_id, .. } = parked else {
        panic!("expected ApprovalRequired for node_command_start, got {parked:?}");
    };
    h.ok(&human(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;
    let queued = h.manage(&lead(), "node_command_start", cmd_params).await.unwrap();
    assert_eq!(queued["status"], "queued");
    let item_id = queued["item_id"].as_str().unwrap().to_string();

    // Finish the command and restart it while the live run still holds `tid`.
    let token = h.claim().await["item"]["command"]["fence_token"].as_str().unwrap().to_string();
    h.ok(
        &device(),
        "node_receipt",
        json!({
            "node": NODE,
            "item_id": item_id,
            "receipt": { "status": "finished", "attempt": 1, "exit_code": 0, "fence_token": token },
        }),
    )
    .await;
    let restart_args = json!({ "item_id": item_id });
    let parked = h.manage(&lead(), "node_item_restart", restart_args.clone()).await.unwrap_err();
    let UaError::ApprovalRequired { approval_id, .. } = parked else {
        panic!("expected ApprovalRequired for node_item_restart of command, got {parked:?}");
    };
    h.ok(&human(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;
    let restarted = h.manage(&lead(), "node_item_restart", restart_args).await.unwrap();
    assert_eq!(restarted["status"], "queued");
    assert_ne!(restarted["item_id"], json!(item_id));
}

#[tokio::test]
async fn an_interrupted_cancel_of_a_routed_run_is_finished_by_the_queue() {
    // The cancel recorded its intent and was cut off; the item's wait then ran out.
    let h = H::new();
    h.register_default().await;
    h.sql("UPDATE nodes SET last_heartbeat = '2000-01-01T00:00:00+00:00'");
    let (run, item) = routed(&h).await;
    h.sql(&format!("UPDATE dispatch_runs SET termination_outcome = 'requested' WHERE run_id = '{run}'"));
    h.sql(&format!(
        "UPDATE node_dispatch SET wait_expires_at = '2000-01-01T00:00:00+00:00' WHERE id = '{item}'"
    ));
    ua_tools::families::node_queue::sweep(&h.hub, None).unwrap();
    assert_eq!(h.scalar(&format!("SELECT state FROM dispatch_runs WHERE run_id = '{run}'")), "cancelled");
    assert_eq!(
        h.scalar(&format!("SELECT termination_outcome FROM dispatch_runs WHERE run_id = '{run}'")),
        "confirmed"
    );

    // A claimed item whose lease lapsed: cancelled, cessation unknown.
    let h = H::new();
    h.register_default().await;
    let (run, item) = routed(&h).await;
    h.claim().await;
    h.sql(&format!("UPDATE dispatch_runs SET termination_outcome = 'requested' WHERE run_id = '{run}'"));
    let requested = dispatch_view(&h, &run).await;
    assert_eq!(requested["status"], "running");
    assert_eq!(requested["termination_outcome"], "requested");
    assert!(requested["ended_at"].is_null());
    h.sql(&format!(
        "UPDATE node_dispatch SET lease_expires_at = '2000-01-01T00:00:00+00:00' WHERE id = '{item}'"
    ));
    ua_tools::families::node_queue::sweep(&h.hub, None).unwrap();
    let expired = dispatch_view(&h, &run).await;
    assert_eq!(expired["status"], "cancelled");
    assert_eq!(expired["termination_outcome"], "unknown");

    // The reaper finishes an interrupted cancel of a queued item.
    let h = H::new();
    h.register_default().await;
    let (run, item) = routed(&h).await;
    h.sql(&format!("UPDATE dispatch_runs SET termination_outcome = 'requested' WHERE run_id = '{run}'"));
    ua_tools::families::dispatch::reap_expired_leases(&h.hub).unwrap();
    assert_eq!(h.scalar(&format!("SELECT status FROM node_dispatch WHERE id = '{item}'")), "cancelled");
    assert_eq!(
        h.scalar(&format!("SELECT termination_outcome FROM dispatch_runs WHERE run_id = '{run}'")),
        "confirmed"
    );
}

#[tokio::test]
async fn a_routed_run_is_reported_by_its_node_not_by_the_session() {
    let h = H::new();
    h.register_default().await;
    let (run, item) = routed(&h).await;
    let prompt = h.scalar(&format!("SELECT prompt FROM node_dispatch WHERE id = '{item}'"));
    assert!(!prompt.as_str().unwrap().contains("dispatch_report_self"), "{prompt}");
    h.claim().await;
    let e = h
        .err(
            &device(),
            "dispatch_report_self",
            json!({ "run_id": run, "state": "finished", "evidence": "abc123" }),
        )
        .await;
    assert!(matches!(e, UaError::Conflict(_)), "{e:?}");
    let beat = h.ok(&device(), "node_heartbeat", json!({ "node": NODE, "running": item })).await;
    assert_eq!(beat["cancel"], json!([]));
}

#[tokio::test]
async fn an_unscoped_agent_gets_no_permission_or_follow_up() {
    let h = H::with(|cfg| {
        cfg.agent_scopes.insert("builder-1".into(), "none".into());
        cfg.agent_scopes.insert("lead-1".into(), "dispatch".into());
    });
    h.register_default().await;
    let id = h.queue(json!({ "backend": "acp:claude" })).await;
    h.claim().await;
    let ask = json!({ "node": NODE, "item_id": id, "session_id": "s", "tool_call": { "title": "x" } });
    let e = h.err(&device(), "node_permission", ask).await;
    assert!(!matches!(e, UaError::ApprovalRequired { .. }), "{e:?}");
    // The node's agent may otherwise send follow-ups; not while unscoped.
    let e = h
        .err(
            &device(),
            "node_followup",
            json!({ "item_id": id, "mode": "queue", "body": "x", "idempotency_key": "queue-0009" }),
        )
        .await;
    assert!(!matches!(e, UaError::ApprovalRequired { .. }), "{e:?}");
    assert_eq!(h.scalar("SELECT COUNT(*) FROM approvals WHERE tool = 'acp_permission'"), json!(0));
    assert_eq!(h.scalar("SELECT COUNT(*) FROM approvals WHERE tool = 'node_followup'"), json!(0));
}

/// A routine that runs unattended under a human's label is an agent. Its
/// follow-up gets no human shortcut: into a session it did not request it is
/// refused, and into one requested under that label it waits for the same
/// one-time approval as any agent's.
#[tokio::test]
async fn an_unattended_routine_gets_no_human_shortcut_on_follow_ups() {
    let h = H::new();
    h.register_default().await;
    let routine = caller("operator", ActorKind::Agent);
    let id = h.queue(json!({ "backend": "acp:claude" })).await;
    h.claim().await;
    let ask =
        json!({ "item_id": id, "mode": "queue", "body": "also push", "idempotency_key": "routine-0001" });
    let e = h.err(&routine, "node_followup", ask.clone()).await;
    assert_eq!(reason(&e), "not_item_owner");
    assert_eq!(h.scalar("SELECT COUNT(*) FROM node_followups"), json!(0));
    assert_eq!(h.scalar("SELECT COUNT(*) FROM approvals WHERE tool = 'node_followup'"), json!(0));

    // Requested under the human's label: allowed, behind the approval.
    h.sql(&format!("UPDATE node_dispatch SET created_by = 'operator' WHERE id = '{id}'"));
    let parked = h.err(&routine, "node_followup", ask.clone()).await;
    let UaError::ApprovalRequired { tool, .. } = parked else { panic!("expected an approval: {parked:?}") };
    assert_eq!(tool, "node_followup");
    assert_eq!(h.scalar("SELECT COUNT(*) FROM node_followups"), json!(0));

    // The human, as themselves, still needs none.
    let f = h
        .ok(
            &human(),
            "node_followup",
            json!({ "item_id": id, "mode": "queue", "body": "also push", "idempotency_key": "human-0001" }),
        )
        .await;
    assert_eq!(f["approval"], "not_required_operator");
    assert_eq!(f["operator_authored"], true);
}

#[tokio::test]
async fn a_launch_key_belongs_to_its_caller_and_request() {
    let h = H::new();
    h.register_default().await;
    h.queue(json!({ "launch_key": "launch-0002" })).await;
    let mut args = json!({ "node": NODE, "backend": "codex", "prompt": "something else", "cwd": "/srv/work/repo", "launch_key": "launch-0002" });
    let e = h.err(&lead(), "node_dispatch", args.clone()).await;
    assert_eq!(reason(&e), "launch_key_reused");
    args["prompt"] = json!("fix the build");
    let e = h.err(&caller("snoop-1", ActorKind::Agent), "node_dispatch", args).await;
    assert_eq!(reason(&e), "launch_key_reused");
    assert!(!e.to_string().contains("nd-"), "nothing about the item leaks: {e}");
}

#[tokio::test]
async fn the_listing_limit_counts_only_visible_items() {
    let h = H::new();
    h.register_default().await;
    let mine = h.queue(json!({})).await;
    let other = caller("other-1", ActorKind::Agent);
    for i in 0..3 {
        let args = json!({ "node": NODE, "backend": "codex", "prompt": format!("p{i}"), "cwd": "/srv/work" });
        h.gated(&other, "node_dispatch", args).await;
    }
    let v = h.ok(&lead(), "node_items", json!({ "limit": 1 })).await;
    assert_eq!(v["items"][0]["item_id"], mine);
}

#[tokio::test]
async fn a_lapsed_item_is_reconciled_then_restartable() {
    let h = H::new();
    h.register_default().await;
    let id = h.queue(json!({})).await;
    h.claim().await;
    // Cancel is relayed once on the ledger however many beats it takes.
    h.manage(&lead(), "node_item_cancel", json!({ "item_id": id })).await.unwrap();
    for _ in 0..3 {
        h.ok(&device(), "node_heartbeat", json!({ "node": NODE, "running": id })).await;
    }
    assert_eq!(h.events("cancel_relayed"), 1);
    h.sql(&format!(
        "UPDATE node_dispatch SET lease_expires_at = '2000-01-01T00:00:00+00:00' WHERE id = '{id}'"
    ));
    h.claim().await;
    let e = h
        .manage(
            &lead(),
            "node_item_reconcile",
            json!({ "item_id": id, "status": "killed", "note": "log shows it stopped" }),
        )
        .await
        .unwrap_err();
    assert_eq!(reason(&e), "not_item_owner");
    let r = h
        .manage(
            &device(),
            "node_item_reconcile",
            json!({ "item_id": id, "status": "killed", "note": "node spool shows it stopped" }),
        )
        .await
        .unwrap();
    assert_eq!(r["restartable"], true);
    let item = h.ok(&lead(), "node_items", json!({ "item_id": id })).await;
    assert_eq!(item["item"]["status"], "killed");
    assert_eq!(item["item"]["receipt"]["prior"]["reason"], "lease_expired_outcome_unknown");
    let parked = h.manage(&lead(), "node_item_restart", json!({ "item_id": id })).await.unwrap_err();
    assert!(matches!(parked, UaError::ApprovalRequired { .. }), "{parked:?}");
}

#[tokio::test]
async fn an_adopted_command_notifies_the_chosen_session() {
    let h = H::new();
    h.register_default().await;
    let session = h
        .ok(&lead(), "session_start", json!({ "kind": "interactive", "external_session_id": "ext-1" }))
        .await["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let params = json!({ "node": NODE, "argv": ["make"], "cwd": "/srv/work" });
    let parked = h.manage(&lead(), "node_command_start", params.clone()).await.unwrap_err();
    let UaError::ApprovalRequired { approval_id, .. } = parked else { panic!() };
    h.ok(&human(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;
    let id = h.manage(&lead(), "node_command_start", params).await.unwrap()["item_id"]
        .as_str()
        .unwrap()
        .to_string();
    h.manage(&lead(), "node_command_adopt", json!({ "item_id": id, "session_id": session })).await.unwrap();
    let token = h.claim().await["item"]["command"]["fence_token"].as_str().unwrap().to_string();
    h.ok(&device(), "node_receipt", json!({ "node": NODE, "item_id": id, "receipt": { "status": "failed", "attempt": 1, "exit_code": 2, "fence_token": token } }))
        .await;
    assert_eq!(h.scalar("SELECT target_session FROM message_index WHERE sender = 'hub-node'"), session);
}

/// Node command adoption is human-only: neither a lifecycle-operator agent
/// nor an unattended routine under a human's label may adopt another agent's
/// command; a human may.
#[tokio::test]
async fn command_adoption_is_for_a_verified_human_only() {
    let h = H::with(|c| c.lifecycle_operators = Some(vec!["operator".into(), "fleet-bot".into()]));
    h.register_default().await;
    let params = json!({ "node": NODE, "argv": ["make"], "cwd": "/srv/work" });
    let parked = h.manage(&lead(), "node_command_start", params.clone()).await.unwrap_err();
    let UaError::ApprovalRequired { approval_id, .. } = parked else { panic!() };
    h.ok(&human(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;
    let id = h.manage(&lead(), "node_command_start", params).await.unwrap()["item_id"]
        .as_str()
        .unwrap()
        .to_string();
    let fleet = Caller { label: "fleet-bot".into(), ..lead() };
    let routine = Caller { kind: ActorKind::Agent, ..human() };
    for who in [fleet, routine] {
        let e = h.manage(&who, "node_command_adopt", json!({ "item_id": id })).await.unwrap_err();
        assert!(e.to_string().contains("may adopt"), "{}: {e}", who.label);
    }
    h.manage(&human(), "node_command_adopt", json!({ "item_id": id })).await.unwrap();
}

// --- held work does not starve the queue ----------------------------------------

/// Hold `root`'s subtree as the requesting agent.
async fn hold(h: &H, root: i64) {
    let held =
        h.manage(&lead(), "task_hold", json!({ "root_task_id": root, "reason": "re-plan" })).await.unwrap();
    assert_eq!(held["changed"], true);
}

async fn release(h: &H, root: i64) {
    let out =
        h.manage(&lead(), "task_hold", json!({ "root_task_id": root, "mode": "resume" })).await.unwrap();
    assert_eq!(out["released"], true);
}

/// A claim looks past a full page of held items: fifty items of a held
/// subtree queued ahead of one free item do not hide it, and once the hold
/// is released the oldest held item is next, in queue order.
#[tokio::test]
async fn a_claim_reaches_runnable_work_queued_behind_fifty_held_items() {
    let h = H::new();
    h.register_default().await;
    let root = h.ok(&lead(), "task_add", json!({ "title": "Epic" })).await["id"].as_i64().unwrap();
    let child = h.ok(&lead(), "task_add", json!({ "title": "Child", "parent_id": root })).await["id"]
        .as_i64()
        .unwrap();
    let mut held = Vec::new();
    for i in 0..50 {
        let task = if i % 2 == 0 { root } else { child };
        held.push(h.queue(json!({ "task_id": task })).await);
    }
    let free = h.queue(json!({})).await;
    hold(&h, root).await;

    let got = h.claim().await;
    assert_eq!(got["item"]["item_id"], free, "the free item behind fifty held ones is claimed");
    assert_eq!(h.claim().await["item"], Value::Null, "nothing else is runnable while the hold stands");
    for id in &held {
        assert_eq!(h.scalar(&format!("SELECT status FROM node_dispatch WHERE id = '{id}'")), "queued");
    }

    // Release control: the held items come back in queue order.
    release(&h, root).await;
    assert_eq!(h.claim().await["item"]["item_id"], held[0]);
    assert_eq!(h.claim().await["item"]["item_id"], held[1]);
}

/// A parked task's items are skipped in the same way.
#[tokio::test]
async fn a_claim_reaches_runnable_work_queued_behind_a_parked_task() {
    let h = H::new();
    h.register_default().await;
    let task = h.ok(&lead(), "task_add", json!({ "title": "Later" })).await["id"].as_i64().unwrap();
    for _ in 0..51 {
        h.queue(json!({ "task_id": task })).await;
    }
    let free = h.queue(json!({})).await;
    h.sql(&format!("UPDATE tasks SET parked_at = '{}' WHERE id = {task}", ua_core::time::now()));
    assert_eq!(h.claim().await["item"]["item_id"], free);
}

/// A waiting claim does not take the writer once a poll for work that is
/// only held: the lapsed lease below is swept only by a claim attempt, so it
/// stays unswept until the wait's last attempt. A release during the wait is
/// still picked up before the deadline.
#[tokio::test]
async fn a_waiting_claim_does_not_poll_the_writer_for_held_work() {
    let h = std::sync::Arc::new(H::new());
    h.register_default().await;
    let root = h.ok(&lead(), "task_add", json!({ "title": "Epic" })).await["id"].as_i64().unwrap();
    let probe = h.queue(json!({})).await;
    let held = h.queue(json!({ "task_id": root })).await;
    assert_eq!(h.claim().await["item"]["item_id"], probe);
    hold(&h, root).await;

    let h2 = h.clone();
    let waiter =
        tokio::spawn(
            async move { h2.ok(&device(), "node_claim", json!({ "node": NODE, "wait_s": 4 })).await },
        );
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    h.sql(&format!(
        "UPDATE node_dispatch SET lease_expires_at = '2000-01-01T00:00:00+00:00' WHERE id = '{probe}'"
    ));
    tokio::time::sleep(std::time::Duration::from_millis(2700)).await;
    let status = |id: &str| h.scalar(&format!("SELECT status FROM node_dispatch WHERE id = '{id}'"));
    assert_eq!(status(&probe), "claimed", "no claim attempt ran during the wait");
    let got = waiter.await.unwrap();
    assert_eq!(got["item"], Value::Null);
    assert_eq!(status(&probe), "failed", "the last attempt ran and swept the lapsed lease");
    assert_eq!(status(&held), "queued");

    // Release control: a release during a wait is claimed before its deadline.
    let h2 = h.clone();
    let started = std::time::Instant::now();
    let waiter =
        tokio::spawn(
            async move { h2.ok(&device(), "node_claim", json!({ "node": NODE, "wait_s": 10 })).await },
        );
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    release(&h, root).await;
    let got = waiter.await.unwrap();
    assert_eq!(got["item"]["item_id"], held);
    assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
}

/// Contract test for the Python 0.3.2 node client: `node_register` advertises
/// `node_claim_op_v1` in `hub_features` (without it the node refuses to claim)
/// and `node_claim` with `claim_op` returns the exact disposition keys the
/// node parses (`id`, `state`, `reason`, `item_id`, `attempt`, `executable`).
#[tokio::test]
async fn register_advertises_claim_op_feature_and_disposition_fields() {
    let h = H::new();
    let reg = h
        .ok(
            &device(),
            "node_register",
            json!({
                "node": NODE,
                "facts": {
                    "backends": ["codex", "agy"],
                    "worktree_roots": [{ "path": "/srv/work", "realpath": "/srv/work", "exists": true }],
                },
            }),
        )
        .await;
    let features: Vec<&str> = reg["hub_features"]
        .as_array()
        .expect("hub_features array")
        .iter()
        .map(|v| v.as_str().expect("feature string"))
        .collect();
    assert_eq!(
        features,
        vec![
            "node_code_sha",
            "node_claim_op_v1",
            "acp_session_mcp",
            "node_wake_v3",
            "node_wake_live_sessions",
        ]
    );

    let assert_disposition_keys = |disp: &Value| {
        let obj = disp.as_object().expect("claim_op disposition object");
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, vec!["attempt", "executable", "id", "item_id", "reason", "state"]);
    };

    let now_s = jiff::Timestamp::now().as_second();

    // 1. Empty queue: claim closes with no_claim / no_item.
    let op_empty = "11111111111111111111111111111111";
    let empty = h
        .ok(
            &device(),
            "node_claim",
            json!({
                "node": NODE,
                "wait_s": 0,
                "claim_op": { "id": op_empty, "mode": "claim", "issued_at": now_s },
            }),
        )
        .await;
    assert_eq!(empty["item"], Value::Null);
    assert_disposition_keys(&empty["claim_op"]);
    assert_eq!(empty["claim_op"]["id"], op_empty);
    assert_eq!(empty["claim_op"]["state"], "no_claim");
    assert_eq!(empty["claim_op"]["reason"], "no_item");
    assert_eq!(empty["claim_op"]["item_id"], Value::Null);
    assert_eq!(empty["claim_op"]["attempt"], Value::Null);
    assert_eq!(empty["claim_op"]["executable"], false);

    // 2. Reconcile an unknown pending journal op (e.g. after node restart).
    let op_unknown = "22222222222222222222222222222222";
    let rec_unknown = h
        .ok(
            &device(),
            "node_claim",
            json!({
                "node": NODE,
                "wait_s": 0,
                "claim_op": { "id": op_unknown, "mode": "reconcile", "issued_at": now_s - 6000 },
            }),
        )
        .await;
    assert_eq!(rec_unknown["item"], Value::Null);
    assert_disposition_keys(&rec_unknown["claim_op"]);
    assert_eq!(rec_unknown["claim_op"]["id"], op_unknown);
    assert_eq!(rec_unknown["claim_op"]["state"], "no_claim");
    assert_eq!(rec_unknown["claim_op"]["reason"], "reconciled_unknown");
    assert_eq!(rec_unknown["claim_op"]["item_id"], Value::Null);
    assert_eq!(rec_unknown["claim_op"]["attempt"], Value::Null);
    assert_eq!(rec_unknown["claim_op"]["executable"], false);

    // 3. Bound claim returns executable=true and matching item_id + attempt.
    let item_id = h.queue(json!({ "backend": "agy" })).await;
    let op_bound = "33333333333333333333333333333333";
    let bound = h
        .ok(
            &device(),
            "node_claim",
            json!({
                "node": NODE,
                "wait_s": 0,
                "claim_op": { "id": op_bound, "mode": "claim", "issued_at": now_s },
            }),
        )
        .await;
    assert_disposition_keys(&bound["claim_op"]);
    assert_eq!(bound["claim_op"]["id"], op_bound);
    assert_eq!(bound["claim_op"]["state"], "bound");
    assert_eq!(bound["claim_op"]["reason"], Value::Null);
    assert_eq!(bound["claim_op"]["item_id"], item_id);
    assert_eq!(bound["claim_op"]["attempt"], 1);
    assert_eq!(bound["claim_op"]["executable"], true);
    assert_eq!(bound["item"]["item_id"], item_id);
    assert_eq!(bound["item"]["attempt"], 1);

    // 4. Reconcile while still claimed returns the same executable binding.
    let rec_live = h
        .ok(
            &device(),
            "node_claim",
            json!({
                "node": NODE,
                "wait_s": 0,
                "claim_op": { "id": op_bound, "mode": "reconcile", "issued_at": now_s },
            }),
        )
        .await;
    assert_disposition_keys(&rec_live["claim_op"]);
    assert_eq!(rec_live["claim_op"]["state"], "bound");
    assert_eq!(rec_live["claim_op"]["reason"], Value::Null);
    assert_eq!(rec_live["claim_op"]["item_id"], item_id);
    assert_eq!(rec_live["claim_op"]["attempt"], 1);
    assert_eq!(rec_live["claim_op"]["executable"], true);
    assert_eq!(rec_live["item"]["item_id"], item_id);

    // 5. After receipt is posted, reconcile reports executable=false + receipt_stored.
    h.ok(
        &device(),
        "node_receipt",
        json!({
            "node": NODE,
            "item_id": item_id,
            "receipt": { "status": "finished", "attempt": 1, "text": "done" },
        }),
    )
    .await;
    let rec_done = h
        .ok(
            &device(),
            "node_claim",
            json!({
                "node": NODE,
                "wait_s": 0,
                "claim_op": { "id": op_bound, "mode": "reconcile", "issued_at": now_s },
            }),
        )
        .await;
    assert_disposition_keys(&rec_done["claim_op"]);
    assert_eq!(rec_done["claim_op"]["state"], "bound");
    assert_eq!(rec_done["claim_op"]["reason"], "receipt_stored");
    assert_eq!(rec_done["claim_op"]["item_id"], item_id);
    assert_eq!(rec_done["claim_op"]["attempt"], 1);
    assert_eq!(rec_done["claim_op"]["executable"], false);
    assert_eq!(rec_done["item"], Value::Null);
}

#[tokio::test]
async fn node_cwd_validation_refuses_without_node_with_harness_outside_roots_traversal_and_symlink_escape() {
    let h = H::new();
    h.ok(
        &device(),
        "node_register",
        json!({
            "node": NODE,
            "facts": {
                "backends": ["codex"],
                "node_features": ["cwd_realpath"],
                "worktree_roots": [{ "path": "/srv/work", "realpath": "/srv/work", "exists": true }],
                "repos": [
                    {
                        "name": "good-repo",
                        "path": "/srv/work/good-repo",
                        "realpath": "/srv/work/good-repo",
                        "root": "/srv/work",
                        "root_realpath": "/srv/work"
                    },
                    {
                        "name": "escaped-symlink",
                        "path": "/srv/work/escaped-symlink",
                        "realpath": "/etc/secret",
                        "root": "/srv/work",
                        "root_realpath": "/srv/work"
                    }
                ]
            }
        }),
    )
    .await;
    let tid = h.ok(&device(), "task_add", json!({ "title": "Folder picker validation" })).await["id"]
        .as_i64()
        .unwrap();
    let builder = device();

    // 1. node_cwd without node is refused.
    let e = h
        .err(
            &builder,
            "dispatch_task",
            json!({ "task_id": tid, "agent": builder.label, "node_cwd": "/srv/work/good-repo" }),
        )
        .await;
    assert!(matches!(e, UaError::InvalidArgument(_)), "without node: {e:?}");

    // 2. node_cwd with harness is refused (both without node and with node).
    let e = h
        .err(
            &builder,
            "dispatch_task",
            json!({
                "task_id": tid, "agent": builder.label, "harness": "missing",
                "node_cwd": "/srv/work/good-repo"
            }),
        )
        .await;
    assert!(matches!(e, UaError::InvalidArgument(_)), "with harness: {e:?}");

    // 3. Invalid paths, traversals, NUL, and outside-root paths (including sibling prefix) fail closed.
    for bad in [
        "",
        "   ",
        " /srv/work/good-repo",
        "relative/path",
        "/srv/work/../etc",
        "/srv/work/./good-repo",
        "/srv/work/bad\0path",
        "/etc/passwd",
        "/srv/work-other/good-repo",
    ] {
        let e = h
            .err(
                &builder,
                "dispatch_task",
                json!({
                    "task_id": tid, "agent": builder.label, "node": NODE, "node_cwd": bad
                }),
            )
            .await;
        assert!(matches!(e, UaError::InvalidArgument(_)), "bad={bad:?}: {e:?}");
    }

    // 4. Reported repo whose realpath escapes root_realpath is refused by the hub.
    let e = h
        .err(
            &builder,
            "dispatch_task",
            json!({
                "task_id": tid, "agent": builder.label, "node": NODE, "node_cwd": "/srv/work/escaped-symlink"
            }),
        )
        .await;
    assert!(matches!(e, UaError::InvalidArgument(_)), "symlink escape repo: {e:?}");
    assert!(e.to_string().contains("escapes"), "{e}");

    // 5. Denied approval leaves tasks.worktree_path completely untouched (NULL).
    let deny_args = json!({
        "task_id": tid, "agent": builder.label, "node": NODE, "node_cwd": "/srv/work/good-repo"
    });
    let aid = h.park(&builder, "dispatch_task", &deny_args).await;
    assert!(h.scalar(&format!("SELECT worktree_path FROM tasks WHERE id = {tid}")).is_null());
    h.ok(&human(), "approval_resolve", json!({ "id": aid, "decision": "deny", "reason": "no" })).await;
    let e_denied = h.err(&builder, "dispatch_task", deny_args).await;
    assert_eq!(reason(&e_denied), "approval_denied");
    assert!(h.scalar(&format!("SELECT worktree_path FROM tasks WHERE id = {tid}")).is_null());
}

#[tokio::test]
async fn node_cwd_repo_binds_cwd_realpath_persists_only_on_approval_consume_and_rejects_folder_change() {
    let h = H::new();
    h.ok(
        &device(),
        "node_register",
        json!({
            "node": NODE,
            "facts": {
                "backends": ["codex"],
                "node_features": ["cwd_realpath"],
                "worktree_roots": [{ "path": "/srv/work", "realpath": "/srv/work", "exists": true }],
                "repos": [
                    {
                        "name": "ua-rust",
                        "path": "/srv/work/ua-rust",
                        "realpath": "/srv/work/ua-rust",
                        "root": "/srv/work",
                        "root_realpath": "/srv/work"
                    },
                    {
                        "name": "ua-cloud",
                        "path": "/srv/work/ua-cloud",
                        "realpath": "/srv/work/ua-cloud",
                        "root": "/srv/work",
                        "root_realpath": "/srv/work"
                    }
                ]
            }
        }),
    )
    .await;
    let tid = h.ok(&device(), "task_add", json!({ "title": "Start without prior worktree" })).await["id"]
        .as_i64()
        .unwrap();
    assert!(h.scalar(&format!("SELECT worktree_path FROM tasks WHERE id = {tid}")).is_null());

    let builder = device();
    let args_a = json!({
        "task_id": tid,
        "agent": builder.label,
        "node": NODE,
        "backend": "codex",
        "node_cwd": "/srv/work/ua-rust",
        "prompt": "inspect repo",
    });

    // Park approval for ua-rust -> binds node_cwd + cwd_realpath, does NOT write tasks.worktree_path.
    let aid_a = h.park(&builder, "dispatch_task", &args_a).await;
    let p_a = h.approval_payload(aid_a);
    assert_eq!(p_a["node_cwd"], "/srv/work/ua-rust");
    assert_eq!(p_a["cwd_realpath"], "/srv/work/ua-rust");
    assert!(
        h.scalar(&format!("SELECT worktree_path FROM tasks WHERE id = {tid}")).is_null(),
        "parking a pending approval must not persist worktree_path"
    );

    // Approve aid_a, then attempt to dispatch with a DIFFERENT node_cwd -> approval_binding_changed!
    h.ok(&human(), "approval_resolve", json!({ "id": aid_a, "decision": "approve" })).await;
    let args_b = json!({
        "task_id": tid,
        "agent": builder.label,
        "node": NODE,
        "backend": "codex",
        "node_cwd": "/srv/work/ua-cloud",
        "prompt": "inspect repo",
    });
    let err_changed = h.err(&builder, "dispatch_task", args_b.clone()).await;
    assert_eq!(reason(&err_changed), "approval_binding_changed", "{err_changed:?}");
    assert!(err_changed.to_string().contains("node_cwd"), "{err_changed}");
    assert_eq!(h.scalar("SELECT COUNT(*) FROM dispatch_runs"), 0);
    assert!(
        h.scalar(&format!("SELECT worktree_path FROM tasks WHERE id = {tid}")).is_null(),
        "refused folder-change dispatch must not persist worktree_path"
    );

    // Approve the freshly parked approval for ua-cloud and execute -> persists worktree_path & queues cwd_realpath.
    let aid_b = h
        .scalar("SELECT id FROM approvals WHERE tool = 'dispatch_task' AND status = 'pending' ORDER BY id DESC LIMIT 1")
        .as_i64()
        .unwrap();
    let p_b = h.approval_payload(aid_b);
    assert_eq!(p_b["node_cwd"], "/srv/work/ua-cloud");
    assert_eq!(p_b["cwd_realpath"], "/srv/work/ua-cloud");
    h.ok(&human(), "approval_resolve", json!({ "id": aid_b, "decision": "approve" })).await;
    let launched = h.ok(&builder, "dispatch_task", args_b).await;
    assert_eq!(launched["cwd"], "/srv/work/ua-cloud");
    assert_eq!(h.scalar(&format!("SELECT worktree_path FROM tasks WHERE id = {tid}")), "/srv/work/ua-cloud");

    let claim = h.claim().await;
    assert_eq!(claim["item"]["cwd"], "/srv/work/ua-cloud");
    assert_eq!(claim["item"]["cwd_realpath"], "/srv/work/ua-cloud");
}

#[tokio::test]
async fn node_cwd_in_root_non_repo_path_has_no_cwd_realpath_and_resume_preserves_worktree_path() {
    let h = H::new();
    h.ok(
        &device(),
        "node_register",
        json!({
            "node": NODE,
            "facts": {
                "backends": ["codex"],
                "node_features": ["cwd_realpath"],
                "worktree_roots": [{ "path": "/srv/work", "realpath": "/srv/work", "exists": true }],
                "repos": [
                    {
                        "name": "ua-rust",
                        "path": "/srv/work/ua-rust",
                        "realpath": "/srv/work/ua-rust",
                        "root": "/srv/work",
                        "root_realpath": "/srv/work"
                    }
                ]
            }
        }),
    )
    .await;
    let tid =
        h.ok(&device(), "task_add", json!({ "title": "Worktree subpath run" })).await["id"].as_i64().unwrap();
    let builder = device();

    // 1. In-root non-repo path (e.g. .worktrees/<task>) is accepted, bound as node_cwd,
    //    and NOT given cwd_realpath (the node's own root check guards it).
    let wt_path = "/srv/work/ua-rust/.worktrees/task-99";
    let args = json!({
        "task_id": tid,
        "agent": builder.label,
        "node": NODE,
        "backend": "codex",
        "node_cwd": wt_path,
        "prompt": "work in worktree",
    });
    let aid = h.park(&builder, "dispatch_task", &args).await;
    let payload = h.approval_payload(aid);
    assert_eq!(payload["node_cwd"], wt_path);
    assert!(
        payload.get("cwd_realpath").is_none(),
        "non-repo in-root path must not bind cwd_realpath: {payload}"
    );
    h.ok(&human(), "approval_resolve", json!({ "id": aid, "decision": "approve" })).await;
    let launched = h.ok(&builder, "dispatch_task", args).await;
    assert_eq!(launched["cwd"], wt_path);
    assert_eq!(h.scalar(&format!("SELECT worktree_path FROM tasks WHERE id = {tid}")), wt_path);
    let claim = h.claim().await;
    assert_eq!(claim["item"]["cwd"], wt_path);
    assert!(claim["item"]["cwd_realpath"].is_null());

    // 2. dispatch_resume (stub run) must NEVER overwrite tasks.worktree_path.
    let tid2 = h.ok(&device(), "task_add", json!({ "title": "Resume folder preservation" })).await["id"]
        .as_i64()
        .unwrap();
    let kept_folder = "/srv/work/kept-folder";
    h.sql(&format!("UPDATE tasks SET worktree_path = '{kept_folder}' WHERE id = {tid2}"));
    let stub_launch =
        h.gated(&builder, "dispatch_task", json!({ "task_id": tid2, "agent": builder.label })).await;
    let stub_run_id = stub_launch["run_id"].as_str().unwrap().to_string();
    h.ok(
        &builder,
        "dispatch_report_self",
        json!({ "state": "failed", "run_id": stub_run_id, "failure_reason": "transient" }),
    )
    .await;
    h.gated(&builder, "dispatch_resume", json!({ "run_id": stub_run_id })).await;
    assert_eq!(
        h.scalar(&format!("SELECT worktree_path FROM tasks WHERE id = {tid2}")),
        kept_folder,
        "dispatch_resume must not rewrite tasks.worktree_path"
    );
}
