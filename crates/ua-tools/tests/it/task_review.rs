//! Control Center review-on-finish (`#3468`, A4: Accept or Send back) under
//! CTO rulings `#1620` & `#1627` and design v3 (`#1628`), through the governed
//! registry on a real store.

use std::sync::Arc;

use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ua_core::names::PrincipalKind;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, UaError, identity::Transport};
use ua_store::evidence::{
    Checkpoint, CheckpointClass, TrustAnchor, checkpoint_attach, checkpoint_write, key_add,
};
use ua_store::evidence_bundle::{
    ATTESTATION_DSSE_FILE, BundleCheckpointFile, BundleExportFormat, BundleManifest, BundleVerifyTrust,
    DSSE_PAYLOAD_TYPE_IN_TOTO, ExportBundleOptions, build_v4_attestation_statement,
    default_predicate_type_for_format, export_bundle, is_jcs_bundle_format, serialize_bundle_json,
    sha256_hex, sign_dsse_ed25519, snapshot_checkpoint, to_jcs_bytes, verify_bundle_dir,
};
use ua_tools::{Hub, Registry, ToolCtx, builtin_registry, tool};

const NODE: &str = "node-review";
const ORG_B: &str = "org-review-b";

struct H {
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
        session_key: Some(format!("{label}-sess")),
        transport: Transport::Mcp,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn owner_token() -> Caller {
    Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Coordinator,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn person_session(label: &str, user_id: &str, profile: Profile, enforce_profile: bool) -> Caller {
    person_session_in_org(DEFAULT_ORG, label, user_id, profile, enforce_profile)
}

fn person_session_in_org(
    org: &str,
    label: &str,
    user_id: &str,
    profile: Profile,
    enforce_profile: bool,
) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Person,
        profile,
        enforce_profile,
        session_key: Some(format!("ui-{org}-{label}")),
        transport: Transport::Ui,
        org_id: org.into(),
        principal_kind: Some(PrincipalKind::User),
        principal_id: Some(user_id.into()),
        oauth: None,
    }
}

fn system_caller() -> Caller {
    Caller::system_job("hub-system", DEFAULT_ORG)
}

fn reason(e: &UaError) -> String {
    e.reason_code().map(str::to_string).unwrap_or_else(|| e.to_string())
}

impl H {
    fn new() -> Self {
        Self::with_cfg(|_| {})
    }

    fn with_cfg(f: impl FnOnce(&mut Config)) -> Self {
        let home = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(home.path());
        cfg.human_identities = vec!["operator".into()];
        f(&mut cfg);
        let hub = Hub::in_memory(cfg).unwrap();
        ua_tools::people::bootstrap(&hub).unwrap();
        let mut reg = builtin_registry();
        reg.add(tool(
            "nested_review_wrapper",
            "Test-only outer tool that invokes coordination_manage nested inside a handler.",
            |ctx: ToolCtx, a: Value| async move {
                builtin_registry().call(&ctx.hub, &ctx.caller, "coordination_manage", a).await
            },
        ));
        Self { hub, reg, _home: home }
    }

    async fn call(&self, who: &Caller, tool_name: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, who, tool_name, args).await
    }

    async fn ok(&self, who: &Caller, tool_name: &str, args: Value) -> Value {
        self.call(who, tool_name, args.clone())
            .await
            .unwrap_or_else(|e| panic!("{tool_name}({args}) failed: {e:?}"))
    }

    async fn err(&self, who: &Caller, tool_name: &str, args: Value) -> UaError {
        self.call(who, tool_name, args.clone())
            .await
            .expect_err(&format!("{tool_name}({args}) unexpectedly succeeded"))
    }

    async fn manage(&self, who: &Caller, action: &str, params: Value) -> Result<Value, UaError> {
        self.call(who, "coordination_manage", json!({ "action": action, "params": params })).await
    }

    async fn add_member(&self, name: &str, role: &str) -> String {
        self.ok(&owner_token(), "org_member_add", json!({ "name": name, "role": role }))
            .await["user_id"]
            .as_str()
            .unwrap()
            .to_string()
    }

    fn operator_uid(&self) -> String {
        self.scalar_str("SELECT user_id FROM org_bootstrap WHERE label = 'operator'")
    }

    fn operator_person(&self) -> Caller {
        person_session("operator", &self.operator_uid(), Profile::Coordinator, false)
    }

    async fn register_node(&self) {
        self.ok(
            &agent("builder-1"),
            "node_register",
            json!({
                "node": NODE,
                "facts": {
                    "backends": ["codex"],
                    "worktree_roots": [{ "path": "/srv/work", "realpath": "/srv/work", "exists": true }],
                }
            }),
        )
        .await;
    }

    async fn routed_task(&self, title: &str, notes: Option<&str>, extra_update: Value) -> i64 {
        let mut add_args = json!({ "title": title });
        if let Some(n) = notes {
            add_args["notes"] = json!(n);
        }
        let tid = self.ok(&agent("builder-1"), "task_add", add_args).await["id"].as_i64().unwrap();
        let mut upd = extra_update;
        upd["id"] = json!(tid);
        upd["worktree_path"] = json!("/srv/work/widget");
        self.ok(&agent("builder-1"), "task_update", upd).await;
        tid
    }

    /// Park `dispatch_task` as `requester`, approve as `approver`, retry, claim on the node,
    /// and report the requested receipt status (`finished`, `failed`, etc.).
    async fn run_to_receipt(
        &self,
        requester: &Caller,
        approver: &Caller,
        args: Value,
        receipt_status: &str,
    ) -> (String, String, i64) {
        let approval_id = match self.err(requester, "dispatch_task", args.clone()).await {
            UaError::ApprovalRequired { approval_id, .. } => approval_id,
            other => panic!("expected ApprovalRequired for dispatch_task, got {other:?}"),
        };
        self.ok(approver, "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;
        let launched = self.ok(requester, "dispatch_task", args).await;
        let run_id = launched["run_id"].as_str().unwrap().to_string();
        let item_id = launched["item_id"].as_str().unwrap().to_string();

        let claimed = self.ok(&agent("builder-1"), "node_claim", json!({ "node": NODE })).await;
        assert_eq!(claimed["item"]["item_id"], item_id);

        let mut receipt_body = json!({ "status": receipt_status, "attempt": 1 });
        if receipt_status == "failed" {
            receipt_body["exit_code"] = json!(2);
        }
        let receipt = self
            .ok(
                &agent("builder-1"),
                "node_receipt",
                json!({ "node": NODE, "item_id": item_id, "receipt": receipt_body }),
            )
            .await;
        assert_eq!(receipt["run_outcome"]["ok"], true, "{receipt}");
        (run_id, item_id, approval_id)
    }

    async fn run_to_finished(
        &self,
        requester: &Caller,
        approver: &Caller,
        args: Value,
    ) -> (String, String, i64) {
        self.run_to_receipt(requester, approver, args, "finished").await
    }

    fn sql(&self, batch: &str) {
        let batch = batch.to_string();
        self.hub.db().write(move |tx| Ok(tx.execute_batch(&batch)?)).unwrap();
    }

    fn scalar_str(&self, q: &str) -> String {
        let q = q.to_string();
        self.hub.db().read(move |c| Ok(c.query_row(&q, [], |r| r.get(0))?)).unwrap()
    }

    fn scalar_opt_str(&self, q: &str) -> Option<String> {
        let q = q.to_string();
        self.hub.db().read(move |c| Ok(c.query_row(&q, [], |r| r.get(0))?)).unwrap()
    }

    fn scalar_i64(&self, q: &str) -> i64 {
        let q = q.to_string();
        self.hub.db().read(move |c| Ok(c.query_row(&q, [], |r| r.get(0))?)).unwrap()
    }
}

#[tokio::test]
async fn default_dispatch_without_review_on_finish_marks_task_done() {
    let h = H::new();
    h.register_node().await;
    let tid = h.routed_task("Default finish behavior", None, json!({})).await;

    let (run_id, _, _) = h
        .run_to_finished(
            &agent("builder-1"),
            &owner_token(),
            json!({ "task_id": tid, "agent": "builder-1", "node": NODE, "prompt": "do it" }),
        )
        .await;

    assert_eq!(h.scalar_str(&format!("SELECT status FROM tasks WHERE id = {tid}")), "done");
    assert!(h.scalar_opt_str(&format!("SELECT completed_at FROM tasks WHERE id = {tid}")).is_some());
    assert!(h.scalar_opt_str(&format!("SELECT waiting_review_run_id FROM tasks WHERE id = {tid}")).is_none());
    assert_eq!(
        h.scalar_i64(&format!("SELECT review_on_finish FROM dispatch_runs WHERE run_id = '{run_id}'")),
        0
    );
}

#[tokio::test]
async fn review_on_finish_binds_reviewer_into_approval_and_refuses_invalid_reviewers() {
    let h = H::new();
    h.register_node().await;
    let tid = h.routed_task("Approval binding check", None, json!({})).await;
    let op_uid = h.operator_uid();
    let auditor_uid = h.add_member("auditor-1", "auditor").await;
    let inactive_uid = h.add_member("suspended-1", "member").await;
    h.sql(&format!("UPDATE users SET status = 'suspended' WHERE id = '{inactive_uid}';"));

    // 1. Agent without reviewer_user_id -> refused reviewer_required.
    let e = h
        .err(
            &agent("builder-1"),
            "dispatch_task",
            json!({ "task_id": tid, "agent": "builder-1", "node": NODE, "review_on_finish": true }),
        )
        .await;
    assert_eq!(reason(&e), "reviewer_required", "{e:?}");

    // 2. reviewer_user_id without review_on_finish=true (including whitespace-only) -> invalid.
    for bad in [op_uid.as_str(), "   "] {
        let e = h
            .err(
                &agent("builder-1"),
                "dispatch_task",
                json!({ "task_id": tid, "agent": "builder-1", "node": NODE, "reviewer_user_id": bad }),
            )
            .await;
        assert!(matches!(e, UaError::InvalidArgument(_)), "bad={bad:?}: {e:?}");
    }

    // 2b. Whitespace-only reviewer_user_id with review_on_finish=true -> invalid.
    let e = h
        .err(
            &h.operator_person(),
            "dispatch_task",
            json!({
                "task_id": tid, "agent": "builder-1", "node": NODE,
                "review_on_finish": true, "reviewer_user_id": "   "
            }),
        )
        .await;
    assert!(matches!(e, UaError::InvalidArgument(_)), "{e:?}");

    // 3. Unknown reviewer_user_id -> invalid_reviewer.
    let e = h
        .err(
            &agent("builder-1"),
            "dispatch_task",
            json!({
                "task_id": tid, "agent": "builder-1", "node": NODE,
                "review_on_finish": true, "reviewer_user_id": "0190a5b2-0000-7000-8000-ffffffffffff"
            }),
        )
        .await;
    assert_eq!(reason(&e), "invalid_reviewer", "{e:?}");

    // 4. Suspended reviewer_user_id -> invalid_reviewer.
    let e = h
        .err(
            &agent("builder-1"),
            "dispatch_task",
            json!({
                "task_id": tid, "agent": "builder-1", "node": NODE,
                "review_on_finish": true, "reviewer_user_id": inactive_uid
            }),
        )
        .await;
    assert_eq!(reason(&e), "invalid_reviewer", "{e:?}");

    // 5. Read-only auditor reviewer_user_id -> role_read_only.
    let e = h
        .err(
            &agent("builder-1"),
            "dispatch_task",
            json!({
                "task_id": tid, "agent": "builder-1", "node": NODE,
                "review_on_finish": true, "reviewer_user_id": auditor_uid
            }),
        )
        .await;
    assert_eq!(reason(&e), "role_read_only", "{e:?}");

    // 6. Agent with explicit active reviewer_user_id parks approval bound to reviewer fields.
    let aid_agent = match h
        .err(
            &agent("builder-1"),
            "dispatch_task",
            json!({
                "task_id": tid, "agent": "builder-1", "node": NODE,
                "review_on_finish": true, "reviewer_user_id": op_uid
            }),
        )
        .await
    {
        UaError::ApprovalRequired { approval_id, .. } => approval_id,
        other => panic!("expected ApprovalRequired, got {other:?}"),
    };
    let payload: Value = serde_json::from_str(
        &h.scalar_str(&format!("SELECT payload FROM approvals WHERE id = {aid_agent}")),
    )
    .unwrap();
    assert_eq!(payload["review_on_finish"], true);
    assert_eq!(payload["reviewer_user_id"], op_uid);
    assert_eq!(payload["reviewer_label"], "operator");

    // 7. Verified human Control Center session without explicit reviewer_user_id auto-binds self.
    let op = h.operator_person();
    let aid_human = match h
        .err(
            &op,
            "dispatch_task",
            json!({ "task_id": tid, "agent": "builder-1", "node": NODE, "review_on_finish": true }),
        )
        .await
    {
        UaError::ApprovalRequired { approval_id, .. } => approval_id,
        other => panic!("expected ApprovalRequired, got {other:?}"),
    };
    let payload_h: Value = serde_json::from_str(
        &h.scalar_str(&format!("SELECT payload FROM approvals WHERE id = {aid_human}")),
    )
    .unwrap();
    assert_eq!(payload_h["review_on_finish"], true);
    assert_eq!(payload_h["reviewer_user_id"], op_uid);
    assert_eq!(payload_h["reviewer_label"], "operator");
}

#[tokio::test]
async fn a2_assigned_worker_task_enters_waiting_review_visible_only_to_reviewer_in_needs_you() {
    let h = H::new();
    h.register_node().await;
    let bob_uid = h.add_member("bob", "org_admin").await;
    let bob = person_session("bob", &bob_uid, Profile::Coordinator, false);
    let op = h.operator_person();
    let op_uid = h.operator_uid();

    // Assign task to builder-1 first (A2 flow), then owner starts with review_on_finish=true.
    let tid = h
        .routed_task("A2 worker task", None, json!({ "next_owner": "builder-1" }))
        .await;

    let (run_id, item_id, _) = h
        .run_to_finished(
            &op,
            &bob,
            json!({ "task_id": tid, "agent": "builder-1", "node": NODE, "review_on_finish": true }),
        )
        .await;

    // Task moved to waiting_review, completed_at NULL, no agent.task.completed, next_owner = operator.
    assert_eq!(h.scalar_str(&format!("SELECT status FROM tasks WHERE id = {tid}")), "waiting_review");
    assert!(h.scalar_opt_str(&format!("SELECT completed_at FROM tasks WHERE id = {tid}")).is_none());
    assert_eq!(
        h.scalar_opt_str(&format!("SELECT waiting_review_run_id FROM tasks WHERE id = {tid}")).as_deref(),
        Some(run_id.as_str())
    );
    assert_eq!(h.scalar_i64(&format!("SELECT review_generation FROM tasks WHERE id = {tid}")), 1);
    assert_eq!(
        h.scalar_opt_str(&format!("SELECT next_owner FROM tasks WHERE id = {tid}")).as_deref(),
        Some("operator")
    );
    assert_eq!(
        h.scalar_i64(&format!(
            "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.task.completed' AND payload LIKE '%\"task_id\":{tid}%'"
        )),
        0
    );
    assert_eq!(
        h.scalar_opt_str(&format!("SELECT reviewer_user_id FROM dispatch_runs WHERE run_id = '{run_id}'"))
            .as_deref(),
        Some(op_uid.as_str())
    );

    // needs_you visibility: ONLY operator sees it; worker is refused human_required; bob does NOT see it.
    let op_queue = h.manage(&op, "needs_you", json!({})).await.unwrap();
    let op_rows = op_queue["rows"].as_array().unwrap();
    let row = op_rows
        .iter()
        .find(|r| r["kind"] == "task" && r["id"] == tid)
        .expect("reviewer must see pending review task in needs_you");
    assert_eq!(row["waiting_review_run_id"], run_id);
    assert_eq!(row["review_generation"], 1);
    assert_eq!(row["reviewer_label"], "operator");
    assert_eq!(row["task_run_index"], 1);
    assert_eq!(row["task_run_count"], 1);
    assert_eq!(row["evidence_ref"], format!("node:{NODE}:{item_id}"));

    let worker_err = h.manage(&agent("builder-1"), "needs_you", json!({})).await.unwrap_err();
    assert_eq!(reason(&worker_err), "human_required");

    let bob_queue = h.manage(&bob, "needs_you", json!({})).await.unwrap();
    assert!(
        !bob_queue["rows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["kind"] == "task" && r["id"] == tid),
        "another human must not see operator's pending review in needs_you"
    );

    // Authz is verified active human + task_update (NOT next_owner): bob CAN still accept.
    let accepted = h
        .manage(
            &bob,
            "task_review_accept",
            json!({ "task_id": tid, "run_id": run_id, "review_generation": 1 }),
        )
        .await
        .unwrap();
    assert_eq!(accepted["status"], "done");
    assert_eq!(accepted["review_generation"], 2);
    assert!(h.scalar_opt_str(&format!("SELECT next_owner FROM tasks WHERE id = {tid}")).is_none());
}

#[tokio::test]
async fn bearer_token_human_flow_and_mutated_next_owner_isolation() {
    let h = H::with_cfg(|cfg| {
        cfg.human_identities = vec!["operator".into(), "co-owner".into()];
    });
    h.register_node().await;
    let bob_uid = h.add_member("bob", "org_admin").await;
    let bob = person_session("bob", &bob_uid, Profile::Coordinator, false);
    let co_owner_bearer = Caller { label: "co-owner".into(), ..owner_token() };

    let tid = h.routed_task("Bearer human task", None, json!({})).await;
    let (r1, _, _) = h
        .run_to_finished(
            &owner_token(),
            &bob,
            json!({ "task_id": tid, "agent": "builder-1", "node": NODE, "review_on_finish": true }),
        )
        .await;

    // Even if `tasks.next_owner` is mutated to `co-owner`, `needs_you` matches by
    // immutable `reviewer_user_id` -> `operator` (bearer) still sees it, `co-owner` does NOT.
    h.sql(&format!("UPDATE tasks SET next_owner = 'co-owner' WHERE id = {tid};"));

    let op_q = h.manage(&owner_token(), "needs_you", json!({})).await.unwrap();
    assert!(
        op_q["rows"].as_array().unwrap().iter().any(|r| r["kind"] == "task" && r["id"] == tid),
        "bearer-token reviewer must still see pending review by reviewer_user_id"
    );

    let co_q = h.manage(&co_owner_bearer, "needs_you", json!({})).await.unwrap();
    assert!(
        !co_q["rows"].as_array().unwrap().iter().any(|r| r["kind"] == "task" && r["id"] == tid),
        "another bearer-token human must not see another reviewer's pending review even if next_owner matches"
    );

    // Bearer-token human can send back cleanly (person-sent request message + comment).
    let sb = h
        .manage(
            &owner_token(),
            "task_review_send_back",
            json!({ "task_id": tid, "run_id": r1, "review_generation": 1, "note": "Bearer feedback" }),
        )
        .await
        .unwrap();
    assert_eq!(sb["status"], "open");
}

#[tokio::test]
async fn send_back_rework_r2_evidence_stale_r1_refusals_and_accept() {
    let h = H::new();
    h.register_node().await;
    let bob_uid = h.add_member("bob", "org_admin").await;
    let bob = person_session("bob", &bob_uid, Profile::Coordinator, false);
    let op = h.operator_person();

    let frozen_notes = "FROZEN-PROPOSAL-CONTRACT-BLOCK\n[end contract]\nDo not mutate this text.";
    let tid = h.routed_task("Rework loop task", Some(frozen_notes), json!({})).await;

    // R1 finishes with review_on_finish=true.
    let (r1, _, _) = h
        .run_to_finished(
            &op,
            &bob,
            json!({ "task_id": tid, "agent": "builder-1", "node": NODE, "review_on_finish": true }),
        )
        .await;
    assert_eq!(h.scalar_i64(&format!("SELECT review_generation FROM tasks WHERE id = {tid}")), 1);

    // Empty note refused with zero side effects.
    let e = h
        .manage(
            &op,
            "task_review_send_back",
            json!({ "task_id": tid, "run_id": r1, "review_generation": 1, "note": "   " }),
        )
        .await
        .unwrap_err();
    assert!(matches!(e, UaError::InvalidArgument(_)), "{e:?}");
    assert_eq!(h.scalar_str(&format!("SELECT status FROM tasks WHERE id = {tid}")), "waiting_review");

    // Atomic Send back by Control Center person session (`ActorKind::Person`).
    let sb = h
        .manage(
            &op,
            "task_review_send_back",
            json!({
                "task_id": tid,
                "run_id": r1,
                "review_generation": 1,
                "note": "Please add edge-case coverage."
            }),
        )
        .await
        .unwrap();
    assert_eq!(sb["status"], "open");
    assert_eq!(sb["next_owner"], "builder-1");
    assert_eq!(sb["review_generation"], 2);
    assert_eq!(h.scalar_str(&format!("SELECT status FROM tasks WHERE id = {tid}")), "open");
    assert!(h.scalar_opt_str(&format!("SELECT claimed_by FROM tasks WHERE id = {tid}")).is_none());
    assert!(h.scalar_opt_str(&format!("SELECT waiting_on FROM tasks WHERE id = {tid}")).is_none());
    assert!(h.scalar_opt_str(&format!("SELECT waiting_review_run_id FROM tasks WHERE id = {tid}")).is_none());
    assert!(h.scalar_opt_str(&format!("SELECT completed_at FROM tasks WHERE id = {tid}")).is_none());
    assert_eq!(
        h.scalar_opt_str(&format!("SELECT next_owner FROM tasks WHERE id = {tid}")).as_deref(),
        Some("builder-1")
    );
    // tasks.notes MUST remain byte-identically untouched!
    assert_eq!(h.scalar_str(&format!("SELECT notes FROM tasks WHERE id = {tid}")), frozen_notes);

    // Person-attributed task_comment exists.
    assert_eq!(
        h.scalar_i64(&format!(
            "SELECT COUNT(*) FROM task_comments WHERE task_id = {tid} AND author = 'operator' AND body LIKE '%Please add edge-case coverage.%'"
        )),
        1
    );
    // Person-sent task-bound request message to builder-1 exists in message_index + event_log (`sender_kind = "person"`).
    assert_eq!(
        h.scalar_i64(&format!(
            "SELECT COUNT(*) FROM message_index WHERE task_id = {tid} AND recipient = 'builder-1' AND act = 'request' AND sender = 'operator'"
        )),
        1,
        "expected task-bound request message row in message_index"
    );
    assert_eq!(
        h.scalar_i64(&format!(
            "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.message.request' \
             AND json_extract(payload, '$.sender_kind') = 'person' \
             AND json_extract(payload, '$.task_id') = {tid} \
             AND payload LIKE '%Please add edge-case coverage.%'"
        )),
        1,
        "expected person-attributed agent.message.request event"
    );
    // Event `agent.task.review_sent_back` emitted; NO `agent.task.completed`.
    assert_eq!(
        h.scalar_i64(&format!(
            "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.task.review_sent_back' AND payload LIKE '%\"task_id\":{tid}%'"
        )),
        1
    );
    assert_eq!(
        h.scalar_i64(&format!(
            "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.task.completed' AND payload LIKE '%\"task_id\":{tid}%'"
        )),
        0
    );

    // Seed stale R1 evidence on tasks.evidence_ref, then finish R2.
    h.sql(&format!("UPDATE tasks SET evidence_ref = 'stale-r1-evidence' WHERE id = {tid};"));
    let (r2, item2, _) = h
        .run_to_finished(
            &op,
            &bob,
            json!({
                "task_id": tid, "agent": "builder-1", "node": NODE,
                "prompt": "address review", "review_on_finish": true
            }),
        )
        .await;
    assert_ne!(r1, r2);
    assert_eq!(h.scalar_i64(&format!("SELECT review_generation FROM tasks WHERE id = {tid}")), 3);

    // platform_object_get(kind="task") and needs_you surface R2's own evidence (not stale R1).
    let expected_r2_ev = format!("node:{NODE}:{item2}");
    let obj = h.ok(&op, "platform_object_get", json!({ "kind": "task", "id": tid.to_string() })).await;
    let pr = &obj["task"]["pending_review_run"];
    assert_eq!(pr["run_id"], r2);
    assert_eq!(pr["evidence_ref"], expected_r2_ev);
    assert_eq!(pr["task_run_index"], 2);
    assert_eq!(pr["task_run_count"], 2);

    let q = h.manage(&op, "needs_you", json!({})).await.unwrap();
    let qrow = q["rows"].as_array().unwrap().iter().find(|r| r["kind"] == "task" && r["id"] == tid).unwrap();
    assert_eq!(qrow["evidence_ref"], expected_r2_ev);
    assert_eq!(qrow["task_run_index"], 2);
    assert_eq!(qrow["task_run_count"], 2);

    // run_get exposes per-task run count distinctly from per-run attempt=1.
    let r1_get = h.ok(&op, "run_get", json!({ "run_id": r1 })).await;
    assert_eq!(r1_get["run"]["task_run_index"], 1);
    assert_eq!(r1_get["run"]["task_run_count"], 2);
    assert_eq!(r1_get["run"]["attempt"], 1);
    let r2_get = h.ok(&op, "run_get", json!({ "run_id": r2 })).await;
    assert_eq!(r2_get["run"]["task_run_index"], 2);
    assert_eq!(r2_get["run"]["task_run_count"], 2);
    assert_eq!(r2_get["run"]["attempt"], 1);

    // Stale R1 Accept & stale R1 Send back & wrong-generation R2 Accept ALL refused with zero side effects.
    let events_before = h.scalar_i64("SELECT COUNT(*) FROM event_log");
    let comments_before = h.scalar_i64("SELECT COUNT(*) FROM task_comments");
    let msgs_before = h.scalar_i64("SELECT COUNT(*) FROM message_index");

    for (action, params) in [
        ("task_review_accept", json!({ "task_id": tid, "run_id": r1, "review_generation": 1 })),
        ("task_review_send_back", json!({ "task_id": tid, "run_id": r1, "review_generation": 1, "note": "late" })),
        ("task_review_accept", json!({ "task_id": tid, "run_id": r2, "review_generation": 2 })),
    ] {
        let e = h.manage(&op, action, params).await.unwrap_err();
        assert!(matches!(e, UaError::Conflict(_) | UaError::ConflictCode { .. }), "{action}: {e:?}");
    }
    assert_eq!(h.scalar_i64("SELECT COUNT(*) FROM event_log"), events_before);
    assert_eq!(h.scalar_i64("SELECT COUNT(*) FROM task_comments"), comments_before);
    assert_eq!(h.scalar_i64("SELECT COUNT(*) FROM message_index"), msgs_before);
    assert_eq!(h.scalar_str(&format!("SELECT status FROM tasks WHERE id = {tid}")), "waiting_review");

    // Exact R2 Accept succeeds -> done + completed_at + agent.task.completed.
    let acc = h
        .manage(
            &op,
            "task_review_accept",
            json!({ "task_id": tid, "run_id": r2, "review_generation": 3 }),
        )
        .await
        .unwrap();
    assert_eq!(acc["status"], "done");
    assert_eq!(acc["review_generation"], 4);
    assert_eq!(h.scalar_str(&format!("SELECT status FROM tasks WHERE id = {tid}")), "done");
    assert!(h.scalar_opt_str(&format!("SELECT completed_at FROM tasks WHERE id = {tid}")).is_some());
    assert!(h.scalar_opt_str(&format!("SELECT waiting_review_run_id FROM tasks WHERE id = {tid}")).is_none());
    assert!(h.scalar_opt_str(&format!("SELECT next_owner FROM tasks WHERE id = {tid}")).is_none());
    assert_eq!(
        h.scalar_i64(&format!(
            "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.task.completed' AND payload LIKE '%\"task_id\":{tid}%'"
        )),
        1
    );
}

#[tokio::test]
async fn non_finished_outcomes_with_review_on_finish_do_not_enter_waiting_review() {
    let h = H::new();
    h.register_node().await;
    let bob_uid = h.add_member("bob", "org_admin").await;
    let bob = person_session("bob", &bob_uid, Profile::Coordinator, false);
    let op = h.operator_person();

    let tid = h.routed_task("Failed run task", None, json!({})).await;
    let (_r1, _, _) = h
        .run_to_receipt(
            &op,
            &bob,
            json!({ "task_id": tid, "agent": "builder-1", "node": NODE, "review_on_finish": true }),
            "failed",
        )
        .await;

    assert_ne!(h.scalar_str(&format!("SELECT status FROM tasks WHERE id = {tid}")), "waiting_review");
    assert!(h.scalar_opt_str(&format!("SELECT waiting_review_run_id FROM tasks WHERE id = {tid}")).is_none());
    assert_eq!(h.scalar_i64(&format!("SELECT review_generation FROM tasks WHERE id = {tid}")), 0);
}

#[tokio::test]
async fn project_spec_incomplete_children_block_accept_with_zero_side_effects() {
    let h = H::new();
    h.register_node().await;
    let bob_uid = h.add_member("bob", "org_admin").await;
    let bob = person_session("bob", &bob_uid, Profile::Coordinator, false);
    let op = h.operator_person();

    let parent = h.routed_task("Epic spec", Some("[project-spec]"), json!({})).await;
    let child = h
        .ok(&agent("builder-1"), "task_add", json!({ "title": "Open child", "parent_id": parent }))
        .await["id"]
        .as_i64()
        .unwrap();

    let (r1, _, _) = h
        .run_to_finished(
            &op,
            &bob,
            json!({ "task_id": parent, "agent": "builder-1", "node": NODE, "review_on_finish": true }),
        )
        .await;

    let events_before = h.scalar_i64("SELECT COUNT(*) FROM event_log");
    let e = h
        .manage(
            &op,
            "task_review_accept",
            json!({ "task_id": parent, "run_id": r1, "review_generation": 1 }),
        )
        .await
        .unwrap_err();
    assert!(matches!(e, UaError::InvalidArgument(_)), "{e:?}");
    assert_eq!(h.scalar_str(&format!("SELECT status FROM tasks WHERE id = {parent}")), "waiting_review");
    assert_eq!(h.scalar_i64("SELECT COUNT(*) FROM event_log"), events_before);

    // Close the child, then accept succeeds cleanly.
    h.ok(&op, "task_update", json!({ "id": child, "status": "done" })).await;
    let acc = h
        .manage(
            &op,
            "task_review_accept",
            json!({ "task_id": parent, "run_id": r1, "review_generation": 1 }),
        )
        .await
        .unwrap();
    assert_eq!(acc["status"], "done");
}

#[tokio::test]
async fn legacy_manual_waiting_review_and_manual_status_exit_and_redispatch_hygiene() {
    let h = H::new();
    h.register_node().await;
    let bob_uid = h.add_member("bob", "org_admin").await;
    let bob = person_session("bob", &bob_uid, Profile::Coordinator, false);
    let op = h.operator_person();

    // 1. Manual waiting_review (no waiting_review_run_id) preserves existing needs_you behavior.
    let manual = h
        .routed_task(
            "Manual waiting review",
            None,
            json!({ "status": "waiting_review", "next_owner": "operator" }),
        )
        .await;
    let q = h.manage(&op, "needs_you", json!({})).await.unwrap();
    let mrow = q["rows"].as_array().unwrap().iter().find(|r| r["kind"] == "task" && r["id"] == manual).unwrap();
    assert!(mrow["waiting_review_run_id"].is_null());

    // 2. Manual task_update leaving waiting_review hides pending_review_run on reads,
    //    and re-dispatching clears stale waiting_review_run_id while keeping review_generation monotonic.
    let tid = h.routed_task("Manual exit + redispatch", None, json!({})).await;
    let (_r1, _, _) = h
        .run_to_finished(
            &op,
            &bob,
            json!({ "task_id": tid, "agent": "builder-1", "node": NODE, "review_on_finish": true }),
        )
        .await;
    assert_eq!(h.scalar_i64(&format!("SELECT review_generation FROM tasks WHERE id = {tid}")), 1);

    h.ok(&op, "task_update", json!({ "id": tid, "status": "open", "next_owner": "operator" })).await;
    let obj = h.ok(&op, "platform_object_get", json!({ "kind": "task", "id": tid.to_string() })).await;
    assert!(
        obj["task"].get("pending_review_run").is_none(),
        "non-waiting_review task must not attach pending_review_run"
    );
    let q2 = h.manage(&op, "needs_you", json!({})).await.unwrap();
    let row2 = q2["rows"].as_array().unwrap().iter().find(|r| r["kind"] == "task" && r["id"] == tid).unwrap();
    assert!(row2["waiting_review_run_id"].is_null());

    // Re-dispatch clears waiting_review_run_id and next finish bumps review_generation monotonically (1 -> 2).
    let (r2, _, _) = h
        .run_to_finished(
            &op,
            &bob,
            json!({ "task_id": tid, "agent": "builder-1", "node": NODE, "prompt": "r2", "review_on_finish": true }),
        )
        .await;
    assert_eq!(
        h.scalar_opt_str(&format!("SELECT waiting_review_run_id FROM tasks WHERE id = {tid}")).as_deref(),
        Some(r2.as_str())
    );
    assert_eq!(h.scalar_i64(&format!("SELECT review_generation FROM tasks WHERE id = {tid}")), 2);
}

#[tokio::test]
async fn authz_refusals_nested_call_and_cross_org_isolation() {
    let h = H::new();
    h.register_node().await;
    let bob_uid = h.add_member("bob", "org_admin").await;
    let bob = person_session("bob", &bob_uid, Profile::Coordinator, false);
    let auditor_uid = h.add_member("auditor-2", "auditor").await;
    let auditor = person_session("auditor-2", &auditor_uid, Profile::Coordinator, false);
    let observer_uid = h.add_member("observer-1", "member").await;
    let observer = person_session("observer-1", &observer_uid, Profile::Public, true);
    let op = h.operator_person();

    // Seed an active org_admin in a second organization (`ORG_B`).
    let outsider_uid = "0190a5b2-0000-7000-8000-0000000e0001";
    h.sql(&format!(
        "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) \
         VALUES ('{ORG_B}', '{ORG_B}', 'Org B', '[\"coordinator\"]', '2026-01-01T00:00:00+00:00'); \
         INSERT INTO users (id, created_at) VALUES ('{outsider_uid}', '2026-01-01T00:00:00+00:00'); \
         INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
         VALUES ('{ORG_B}', '{outsider_uid}', 'operator', 'org_admin', 'operator', '2026-01-01T00:00:00+00:00');"
    ));
    let outsider = person_session_in_org(ORG_B, "operator", outsider_uid, Profile::Coordinator, false);

    let tid = h.routed_task("Authz matrix task", None, json!({})).await;
    let (r1, _, _) = h
        .run_to_finished(
            &op,
            &bob,
            json!({ "task_id": tid, "agent": "builder-1", "node": NODE, "review_on_finish": true }),
        )
        .await;

    let accept_params = json!({ "task_id": tid, "run_id": r1, "review_generation": 1 });
    let sb_params = json!({ "task_id": tid, "run_id": r1, "review_generation": 1, "note": "fix" });

    // Agent caller refused.
    assert_eq!(reason(&h.manage(&agent("builder-1"), "task_review_accept", accept_params.clone()).await.unwrap_err()), "human_required");
    assert_eq!(reason(&h.manage(&agent("builder-1"), "task_review_send_back", sb_params.clone()).await.unwrap_err()), "human_required");

    // System caller refused.
    assert_eq!(reason(&h.manage(&system_caller(), "task_review_accept", accept_params.clone()).await.unwrap_err()), "human_required");

    // Auditor role refused.
    assert_eq!(reason(&h.manage(&auditor, "task_review_accept", accept_params.clone()).await.unwrap_err()), "role_read_only");

    // Verified human lacking task_update profile permission refused.
    let e = h.manage(&observer, "task_review_accept", accept_params.clone()).await.unwrap_err();
    assert!(matches!(e, UaError::Denied { .. }), "{e:?}");

    // Cross-org admin (even sharing the display name "operator") sees nothing and cannot accept/send back.
    let out_q = h.manage(&outsider, "needs_you", json!({})).await.unwrap();
    assert!(!out_q["rows"].as_array().unwrap().iter().any(|r| r["kind"] == "task" && r["id"] == tid));
    assert!(matches!(
        h.manage(&outsider, "task_review_accept", accept_params.clone()).await.unwrap_err(),
        UaError::NotFound(_)
    ));
    assert!(matches!(
        h.manage(&outsider, "task_review_send_back", sb_params.clone()).await.unwrap_err(),
        UaError::NotFound(_)
    ));

    // Nested tool call (CALL_DEPTH > 1) refused even for verified active hub owner.
    let e = h
        .err(
            &op,
            "nested_review_wrapper",
            json!({ "action": "task_review_accept", "params": accept_params }),
        )
        .await;
    assert_eq!(reason(&e), "nested_call_refused", "{e:?}");
    let e = h
        .err(
            &op,
            "nested_review_wrapper",
            json!({ "action": "task_review_send_back", "params": sb_params }),
        )
        .await;
    assert_eq!(reason(&e), "nested_call_refused", "{e:?}");

    // Task still untouched in waiting_review.
    assert_eq!(h.scalar_str(&format!("SELECT status FROM tasks WHERE id = {tid}")), "waiting_review");
}

#[tokio::test]
async fn concurrent_accept_and_send_back_races_allow_exactly_one_winner() {
    let h = Arc::new(H::new());
    h.register_node().await;
    let bob_uid = h.add_member("bob", "org_admin").await;
    let bob = person_session("bob", &bob_uid, Profile::Coordinator, false);
    let op = h.operator_person();

    // Case 1: Accept vs Accept.
    let t1 = h.routed_task("Race accept-accept", None, json!({})).await;
    let (r1, _, _) = h
        .run_to_finished(
            &op,
            &bob,
            json!({ "task_id": t1, "agent": "builder-1", "node": NODE, "review_on_finish": true }),
        )
        .await;
    let (a1, a2) = tokio::join!(
        h.manage(&op, "task_review_accept", json!({ "task_id": t1, "run_id": r1, "review_generation": 1 })),
        h.manage(&bob, "task_review_accept", json!({ "task_id": t1, "run_id": r1, "review_generation": 1 })),
    );
    assert_eq!([a1.is_ok(), a2.is_ok()].into_iter().filter(|b| *b).count(), 1, "a1={a1:?} a2={a2:?}");
    assert_eq!(
        h.scalar_i64(&format!(
            "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.task.completed' AND payload LIKE '%\"task_id\":{t1}%'"
        )),
        1
    );

    // Case 2: Send back vs Send back.
    let t2 = h.routed_task("Race sendback-sendback", None, json!({})).await;
    let (r2, _, _) = h
        .run_to_finished(
            &op,
            &bob,
            json!({ "task_id": t2, "agent": "builder-1", "node": NODE, "review_on_finish": true }),
        )
        .await;
    let (s1, s2) = tokio::join!(
        h.manage(&op, "task_review_send_back", json!({ "task_id": t2, "run_id": r2, "review_generation": 1, "note": "n1" })),
        h.manage(&bob, "task_review_send_back", json!({ "task_id": t2, "run_id": r2, "review_generation": 1, "note": "n2" })),
    );
    assert_eq!([s1.is_ok(), s2.is_ok()].into_iter().filter(|b| *b).count(), 1, "s1={s1:?} s2={s2:?}");
    assert_eq!(h.scalar_i64(&format!("SELECT COUNT(*) FROM task_comments WHERE task_id = {t2}")), 1);
    assert_eq!(h.scalar_i64(&format!("SELECT COUNT(*) FROM message_index WHERE task_id = {t2}")), 1);

    // Case 3: Accept vs Send back.
    let t3 = h.routed_task("Race accept-sendback", None, json!({})).await;
    let (r3, _, _) = h
        .run_to_finished(
            &op,
            &bob,
            json!({ "task_id": t3, "agent": "builder-1", "node": NODE, "review_on_finish": true }),
        )
        .await;
    let (c1, c2) = tokio::join!(
        h.manage(&op, "task_review_accept", json!({ "task_id": t3, "run_id": r3, "review_generation": 1 })),
        h.manage(&bob, "task_review_send_back", json!({ "task_id": t3, "run_id": r3, "review_generation": 1, "note": "n3" })),
    );
    assert_eq!([c1.is_ok(), c2.is_ok()].into_iter().filter(|b| *b).count(), 1, "c1={c1:?} c2={c2:?}");
    if c1.is_ok() {
        assert_eq!(h.scalar_str(&format!("SELECT status FROM tasks WHERE id = {t3}")), "done");
        assert_eq!(h.scalar_i64(&format!("SELECT COUNT(*) FROM task_comments WHERE task_id = {t3}")), 0);
        assert_eq!(h.scalar_i64(&format!("SELECT COUNT(*) FROM message_index WHERE task_id = {t3}")), 0);
    } else {
        assert_eq!(h.scalar_str(&format!("SELECT status FROM tasks WHERE id = {t3}")), "open");
        assert_eq!(
            h.scalar_i64(&format!(
                "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.task.completed' AND payload LIKE '%\"task_id\":{t3}%'"
            )),
            0
        );
    }
}

#[tokio::test]
async fn waiting_review_keeps_dependents_off_frontier_and_routine_active_until_accept() {
    let h = H::with_cfg(|cfg| cfg.routines_enabled = true);
    h.register_node().await;
    let bob_uid = h.add_member("bob", "org_admin").await;
    let bob = person_session("bob", &bob_uid, Profile::Coordinator, false);
    let op = h.operator_person();

    // Create a real API routine with `concurrency = "skip"` and fire it to produce `parent`.
    let routine_id = h
        .ok(
            &op,
            "routine_add",
            json!({ "title": "Routine reviewed task", "trigger": "api", "concurrency": "skip" }),
        )
        .await["id"]
        .as_i64()
        .unwrap();
    let fire1 = h
        .ok(&op, "routine_fire", json!({ "routine_id": routine_id, "idempotency_key": "fire-1" }))
        .await;
    assert_eq!(fire1["status"], "created");
    let parent = fire1["task_id"].as_i64().unwrap();
    h.ok(&op, "task_update", json!({ "id": parent, "worktree_path": "/srv/work/widget" })).await;

    let child = h.ok(&agent("builder-1"), "task_add", json!({ "title": "Downstream dependent" })).await["id"]
        .as_i64()
        .unwrap();
    h.manage(&op, "dependency_add", json!({ "task_id": child, "depends_on_id": parent })).await.unwrap();

    let (r1, _, _) = h
        .run_to_finished(
            &op,
            &bob,
            json!({ "task_id": parent, "agent": "builder-1", "node": NODE, "review_on_finish": true }),
        )
        .await;
    assert_eq!(h.scalar_str(&format!("SELECT status FROM tasks WHERE id = {parent}")), "waiting_review");

    // Dependent `child` stays OFF frontier while `parent` is waiting_review.
    let frontier = h.ok(&op, "task_list", json!({ "frontier": true })).await;
    let frontier_ids: Vec<i64> = frontier["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["id"].as_i64().unwrap())
        .collect();
    assert!(
        !frontier_ids.contains(&child),
        "child must stay off frontier while parent is waiting_review: {frontier_ids:?}"
    );

    // Firing the routine again while `parent` is in `waiting_review` MUST skip (active task still open).
    let fire2 = h
        .ok(&op, "routine_fire", json!({ "routine_id": routine_id, "idempotency_key": "fire-2" }))
        .await;
    assert_eq!(fire2["status"], "skipped", "routine must skip while active task is waiting_review: {fire2}");

    // Once accepted -> `parent` is done -> `child` enters frontier and routine fires a new task.
    h.manage(&op, "task_review_accept", json!({ "task_id": parent, "run_id": r1, "review_generation": 1 }))
        .await
        .unwrap();

    let frontier_after = h.ok(&op, "task_list", json!({ "frontier": true })).await;
    let after_ids: Vec<i64> = frontier_after["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["id"].as_i64().unwrap())
        .collect();
    assert!(after_ids.contains(&child), "child must enter frontier after accept: {after_ids:?}");

    let fire3 = h
        .ok(&op, "routine_fire", json!({ "routine_id": routine_id, "idempotency_key": "fire-3" }))
        .await;
    assert_eq!(fire3["status"], "created", "routine must fire after accept marks task done: {fire3}");
    assert_ne!(fire3["task_id"].as_i64().unwrap(), parent);
}

#[tokio::test]
async fn dispatch_receipt_hash_and_attempt_trace_v5_survive_rework() {
    let h = H::new();
    h.register_node().await;
    let bob_uid = h.add_member("bob", "org_admin").await;
    let bob = person_session("bob", &bob_uid, Profile::Coordinator, false);
    let op = h.operator_person();

    let tid = h.routed_task("Evidence lineage task", None, json!({})).await;

    // R1 finishes -> record its receipt_hash and check canonical recomputation.
    let (r1, _, _) = h
        .run_to_finished(
            &op,
            &bob,
            json!({ "task_id": tid, "agent": "builder-1", "node": NODE, "review_on_finish": true }),
        )
        .await;
    let r1_hash_before = h.scalar_str(&format!(
        "SELECT receipt_hash FROM dispatch_receipts WHERE run_id = '{r1}' ORDER BY id DESC LIMIT 1"
    ));

    // Recompute canonical receipt hash over the 9 dispatch_runs fields + 4 receipt fields
    // (must remain invariant to review_on_finish / reviewer_user_id / reviewer_label columns).
    let r1_for_read = r1.clone();
    let recomputed: String = h
        .hub
        .db()
        .read(move |c| {
            let (run_id, fence, task_id, agent_label, state, evidence_ref, failure_reason, exit_code, term, source, reported_by, event_ulid, created_at): (
                String, i64, i64, String, String, Option<String>, Option<String>, Option<i64>, Option<String>, String, String, Option<String>, String
            ) = c.query_row(
                "SELECT run_id, fence, task_id, agent_label, state, evidence_ref, failure_reason, exit_code, \
                 termination_outcome, source, reported_by, event_ulid, created_at \
                 FROM dispatch_receipts WHERE run_id = ?1 ORDER BY id DESC LIMIT 1",
                [&r1_for_read],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?, r.get(12)?)),
            )?;
            let body = json!({
                "run_id": run_id, "fence": fence, "task_id": task_id, "agent_label": agent_label,
                "state": state, "evidence_ref": evidence_ref, "failure_reason": failure_reason,
                "exit_code": exit_code, "termination_outcome": term, "source": source,
                "reported_by": reported_by, "event_ulid": event_ulid, "created_at": created_at,
            });
            Ok(hex::encode(Sha256::digest(ua_core::canonical::to_string(&body).as_bytes())))
        })
        .unwrap();
    assert_eq!(r1_hash_before, recomputed, "dispatch_receipts hash must stay independent of new review columns");

    // Send back -> R2 finishes -> Accept.
    h.manage(
        &op,
        "task_review_send_back",
        json!({ "task_id": tid, "run_id": r1, "review_generation": 1, "note": "retry cleanly" }),
    )
    .await
    .unwrap();
    let (r2, _, _) = h
        .run_to_finished(
            &op,
            &bob,
            json!({ "task_id": tid, "agent": "builder-1", "node": NODE, "prompt": "v2", "review_on_finish": true }),
        )
        .await;
    h.manage(&op, "task_review_accept", json!({ "task_id": tid, "run_id": r2, "review_generation": 3 }))
        .await
        .unwrap();

    // R1 row and receipt hash stay completely immutable after rework + R2 + accept.
    let r1_hash_after = h.scalar_str(&format!(
        "SELECT receipt_hash FROM dispatch_receipts WHERE run_id = '{r1}' ORDER BY id DESC LIMIT 1"
    ));
    assert_eq!(r1_hash_before, r1_hash_after);

    // Export a signed v5 evidence bundle and verify cleanly (including egress schema for agent.task.review_sent_back).
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let key_id = "test-review-key";
    let pk = hex::encode(sk.verifying_key().to_bytes());
    let now = ua_core::time::now();
    let cp_id = "cp-task-review-v5";
    h.hub
        .db()
        .write(|tx| {
            key_add(tx, key_id, &pk, "operator", None)?;
            let (seq, hash): (i64, String) = tx.query_row(
                "SELECT seq, entry_hash FROM event_log ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let cp = Checkpoint {
                checkpoint_id: cp_id.into(),
                class: CheckpointClass::Hub,
                org_id: None,
                seq: Some(seq),
                hash: Some(hash),
                window: None,
                global_from_hash: None,
                global_head_hash: None,
                org_row_count: None,
                org_chain_hash: None,
                key_id: key_id.into(),
                signed_at: now.clone(),
            };
            let digest = checkpoint_write(tx, &cp, &now)?;
            let bytes: [u8; 32] = hex::decode(&digest).unwrap().try_into().unwrap();
            let sig = hex::encode(sk.sign(&bytes).to_bytes());
            checkpoint_attach(tx, &cp.checkpoint_id, &sig)?;
            snapshot_checkpoint(tx, &cp.checkpoint_id, &now)?;
            Ok(())
        })
        .unwrap();

    let out_dir = tempfile::tempdir().unwrap();
    let bundle_dir = out_dir.path().join("bundle-v5");
    h.hub
        .db()
        .read(|c| {
            export_bundle(
                c,
                cp_id,
                &bundle_dir,
                &ExportBundleOptions {
                    format: BundleExportFormat::V5,
                    ..ExportBundleOptions::default()
                },
            )?;
            Ok(())
        })
        .unwrap();

    // Sign bundle offline and verify with verify_bundle_dir.
    let cp_path = bundle_dir.join("ledger/checkpoint.json");
    let mut cp_file: BundleCheckpointFile = serde_json::from_slice(&std::fs::read(&cp_path).unwrap()).unwrap();
    let manifest_path = bundle_dir.join("manifest.json");
    let mut manifest: BundleManifest = serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    let cp_digest = cp_file.checkpoint.digest();
    cp_file.digest = cp_digest.clone();
    let cp_bytes_raw: [u8; 32] = hex::decode(&cp_digest).unwrap().try_into().unwrap();
    cp_file.signature = Some(hex::encode(sk.sign(&cp_bytes_raw).to_bytes()));
    let cp_bytes = serialize_bundle_json(&cp_file, &manifest.format).unwrap();
    std::fs::write(&cp_path, &cp_bytes).unwrap();
    manifest.files.insert("ledger/checkpoint.json".into(), sha256_hex(&cp_bytes));
    manifest.digest = manifest.recompute_digest().unwrap();
    let manifest_bytes = serialize_bundle_json(&manifest, &manifest.format).unwrap();
    std::fs::write(&manifest_path, &manifest_bytes).unwrap();
    if is_jcs_bundle_format(&manifest.format) {
        let pred = default_predicate_type_for_format(&manifest.format);
        let stmt = build_v4_attestation_statement(&manifest, &manifest_bytes, &cp_file, pred).unwrap();
        let env = sign_dsse_ed25519(&sk, key_id, DSSE_PAYLOAD_TYPE_IN_TOTO, &to_jcs_bytes(&stmt).unwrap());
        std::fs::write(bundle_dir.join(ATTESTATION_DSSE_FILE), to_jcs_bytes(&env).unwrap()).unwrap();
    }

    let trust = BundleVerifyTrust {
        anchors: vec![TrustAnchor {
            key_id: key_id.into(),
            public_key_hex: pk,
            valid_from: None,
            valid_until: None,
        }],
    };
    let report = verify_bundle_dir(&bundle_dir, &trust).unwrap();
    assert!(report.ok, "v5 bundle with rework must verify cleanly: {report:?}");
}
