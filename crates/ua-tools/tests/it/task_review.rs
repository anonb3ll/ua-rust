//! Control Center review-on-finish (`#3468`, A4: Accept or Send back) under
//! CTO rulings `#1620` & `#1627` and design v3 (`#1628`), through the governed
//! registry on a real store.

use std::path::Path;
use std::process::Command;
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
    DSSE_PAYLOAD_TYPE_IN_TOTO, ExportBundleOptions, MAX_BUNDLE_FILE_BYTES, MAX_BUNDLE_TOTAL_BYTES,
    TraceResult, build_v4_attestation_statement, default_predicate_type_for_format, export_bundle,
    is_jcs_bundle_format, serialize_bundle_json, sha256_hex, sign_dsse_ed25519, snapshot_checkpoint,
    to_jcs_bytes, verify_bundle_dir_with_options,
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
        cfg.human_identities = vec!["operator".into(), "co-owner".into()];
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
        self.ok(&owner_token(), "org_member_add", json!({ "name": name, "role": role })).await["user_id"]
            .as_str()
            .unwrap()
            .to_string()
    }

    fn operator_uid(&self) -> String {
        self.scalar_str("SELECT user_id FROM org_bootstrap WHERE label = 'operator'")
    }

    fn operator_person(&self) -> Caller {
        Caller {
            kind: ActorKind::Human,
            ..person_session("operator", &self.operator_uid(), Profile::Coordinator, false)
        }
    }

    fn co_owner(&self) -> Caller {
        Caller { label: "co-owner".into(), ..owner_token() }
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
        self.sql(&format!("UPDATE tasks SET worktree_path = '/srv/work/widget' WHERE id = {tid};"));
        if extra_update != json!({}) {
            let mut upd = extra_update;
            upd["id"] = json!(tid);
            self.ok(&agent("builder-1"), "task_update", upd).await;
        }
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
    let payload: Value =
        serde_json::from_str(&h.scalar_str(&format!("SELECT payload FROM approvals WHERE id = {aid_agent}")))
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
    let payload_h: Value =
        serde_json::from_str(&h.scalar_str(&format!("SELECT payload FROM approvals WHERE id = {aid_human}")))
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
    let tid = h.routed_task("A2 worker task", None, json!({ "next_owner": "builder-1" })).await;

    let (run_id, item_id, _) = h
        .run_to_finished(
            &op,
            &h.co_owner(),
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
        !bob_queue["rows"].as_array().unwrap().iter().any(|r| r["kind"] == "task" && r["id"] == tid),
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
    let co_owner_bearer = Caller { label: "co-owner".into(), ..owner_token() };

    let tid = h.routed_task("Bearer human task", None, json!({})).await;
    let (r1, _, _) = h
        .run_to_finished(
            &owner_token(),
            &h.co_owner(),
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
            &h.co_owner(),
            json!({ "task_id": tid, "agent": "builder-1", "node": NODE, "review_on_finish": true }),
        )
        .await;
    assert_eq!(h.scalar_i64(&format!("SELECT review_generation FROM tasks WHERE id = {tid}")), 1);
    // Defect #2: settle_task appends the awaiting-review note line to tasks.notes
    // (preserving the frozen prefix verbatim), matching the non-review finish path.
    let notes_after_r1 = h.scalar_str(&format!("SELECT notes FROM tasks WHERE id = {tid}"));
    assert!(notes_after_r1.starts_with(frozen_notes), "frozen prefix must remain intact: {notes_after_r1:?}");
    assert!(
        notes_after_r1.contains(&format!("[dispatch] run {r1} finished (fence 1, awaiting review):")),
        "expected awaiting-review note line appended by settle_task: {notes_after_r1:?}"
    );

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

    // Atomic Send back by ordinary Control Center person session (`ActorKind::Person` bob).
    let sb = h
        .manage(
            &bob,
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
    // task_review_send_back MUST leave tasks.notes byte-identically untouched!
    assert_eq!(h.scalar_str(&format!("SELECT notes FROM tasks WHERE id = {tid}")), notes_after_r1);

    // Person-attributed task_comment exists.
    assert_eq!(
        h.scalar_i64(&format!(
            "SELECT COUNT(*) FROM task_comments WHERE task_id = {tid} AND author = 'bob' AND body LIKE '%Please add edge-case coverage.%'"
        )),
        1
    );
    // Person-sent task-bound request message to builder-1 exists in message_index + event_log (`sender_kind = "person"`).
    assert_eq!(
        h.scalar_i64(&format!(
            "SELECT COUNT(*) FROM message_index WHERE task_id = {tid} AND recipient = 'builder-1' AND act = 'request' AND sender = 'bob'"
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
            &h.co_owner(),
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
        (
            "task_review_send_back",
            json!({ "task_id": tid, "run_id": r1, "review_generation": 1, "note": "late" }),
        ),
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
        .manage(&op, "task_review_accept", json!({ "task_id": tid, "run_id": r2, "review_generation": 3 }))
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
    let op = h.operator_person();

    let tid = h.routed_task("Failed run task", None, json!({})).await;
    let (_r1, _, _) = h
        .run_to_receipt(
            &op,
            &h.co_owner(),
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
            &h.co_owner(),
            json!({ "task_id": parent, "agent": "builder-1", "node": NODE, "review_on_finish": true }),
        )
        .await;

    let events_before = h.scalar_i64("SELECT COUNT(*) FROM event_log");
    let e = h
        .manage(&op, "task_review_accept", json!({ "task_id": parent, "run_id": r1, "review_generation": 1 }))
        .await
        .unwrap_err();
    assert!(matches!(e, UaError::InvalidArgument(_)), "{e:?}");
    assert_eq!(h.scalar_str(&format!("SELECT status FROM tasks WHERE id = {parent}")), "waiting_review");
    assert_eq!(h.scalar_i64("SELECT COUNT(*) FROM event_log"), events_before);

    // Close the child, then accept succeeds cleanly.
    h.ok(&op, "task_update", json!({ "id": child, "status": "done" })).await;
    let acc = h
        .manage(&op, "task_review_accept", json!({ "task_id": parent, "run_id": r1, "review_generation": 1 }))
        .await
        .unwrap();
    assert_eq!(acc["status"], "done");
}

#[tokio::test]
async fn legacy_manual_waiting_review_and_manual_status_exit_and_redispatch_hygiene() {
    let h = H::new();
    h.register_node().await;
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
    let mrow =
        q["rows"].as_array().unwrap().iter().find(|r| r["kind"] == "task" && r["id"] == manual).unwrap();
    assert!(mrow["waiting_review_run_id"].is_null());

    // 2. Manual task_update leaving waiting_review clears waiting_review_run_id
    //    AND bumps review_generation (1 -> 2), so a later manual return to
    //    waiting_review (2 -> 3) never revives the old review or reuses gen 1.
    let tid = h.routed_task("Manual exit + redispatch", None, json!({})).await;
    let (r1, _, _) = h
        .run_to_finished(
            &op,
            &h.co_owner(),
            json!({ "task_id": tid, "agent": "builder-1", "node": NODE, "review_on_finish": true }),
        )
        .await;
    assert_eq!(h.scalar_i64(&format!("SELECT review_generation FROM tasks WHERE id = {tid}")), 1);

    h.ok(&op, "task_update", json!({ "id": tid, "status": "open", "next_owner": "operator" })).await;
    assert!(
        h.scalar_opt_str(&format!("SELECT waiting_review_run_id FROM tasks WHERE id = {tid}")).is_none(),
        "manual status exit from waiting_review must clear waiting_review_run_id"
    );
    assert_eq!(h.scalar_i64(&format!("SELECT review_generation FROM tasks WHERE id = {tid}")), 2);
    let obj = h.ok(&op, "platform_object_get", json!({ "kind": "task", "id": tid.to_string() })).await;
    assert!(
        obj["task"].get("pending_review_run").is_none(),
        "non-waiting_review task must not attach pending_review_run"
    );
    let q2 = h.manage(&op, "needs_you", json!({})).await.unwrap();
    let row2 = q2["rows"].as_array().unwrap().iter().find(|r| r["kind"] == "task" && r["id"] == tid).unwrap();
    assert!(row2["waiting_review_run_id"].is_null());

    // Manually returning to waiting_review bumps review_generation (2 -> 3) and
    // leaves waiting_review_run_id NULL; stale R1 Accept & Send back both refuse
    // with zero row, comment, message, or event side effects.
    h.ok(&op, "task_update", json!({ "id": tid, "status": "waiting_review", "next_owner": "operator" }))
        .await;
    assert!(
        h.scalar_opt_str(&format!("SELECT waiting_review_run_id FROM tasks WHERE id = {tid}")).is_none(),
        "manual return to waiting_review must not revive an old waiting_review_run_id"
    );
    assert_eq!(h.scalar_i64(&format!("SELECT review_generation FROM tasks WHERE id = {tid}")), 3);

    let events_before = h.scalar_i64("SELECT COUNT(*) FROM event_log");
    let comments_before = h.scalar_i64("SELECT COUNT(*) FROM task_comments");
    let msgs_before = h.scalar_i64("SELECT COUNT(*) FROM message_index");
    let e_revive_acc = h
        .manage(&op, "task_review_accept", json!({ "task_id": tid, "run_id": r1, "review_generation": 1 }))
        .await
        .unwrap_err();
    assert_eq!(reason(&e_revive_acc), "review_run_mismatch", "{e_revive_acc:?}");
    let e_revive_sb = h
        .manage(
            &op,
            "task_review_send_back",
            json!({ "task_id": tid, "run_id": r1, "review_generation": 1, "note": "stale revive" }),
        )
        .await
        .unwrap_err();
    assert_eq!(reason(&e_revive_sb), "review_run_mismatch", "{e_revive_sb:?}");
    assert_eq!(h.scalar_i64("SELECT COUNT(*) FROM event_log"), events_before);
    assert_eq!(h.scalar_i64("SELECT COUNT(*) FROM task_comments"), comments_before);
    assert_eq!(h.scalar_i64("SELECT COUNT(*) FROM message_index"), msgs_before);
    assert_eq!(h.scalar_str(&format!("SELECT status FROM tasks WHERE id = {tid}")), "waiting_review");
    assert_eq!(h.scalar_i64(&format!("SELECT review_generation FROM tasks WHERE id = {tid}")), 3);

    // Exiting waiting_review again bumps generation (3 -> 4).
    h.ok(&op, "task_update", json!({ "id": tid, "status": "open" })).await;
    assert_eq!(h.scalar_i64(&format!("SELECT review_generation FROM tasks WHERE id = {tid}")), 4);

    // Re-dispatch keeps review_generation strictly monotonic on next finish (4 -> 5).
    let (r2, _, _) = h
        .run_to_finished(
            &op,
            &h.co_owner(),
            json!({ "task_id": tid, "agent": "builder-1", "node": NODE, "prompt": "r2", "review_on_finish": true }),
        )
        .await;
    assert_eq!(
        h.scalar_opt_str(&format!("SELECT waiting_review_run_id FROM tasks WHERE id = {tid}")).as_deref(),
        Some(r2.as_str())
    );
    assert_eq!(h.scalar_i64(&format!("SELECT review_generation FROM tasks WHERE id = {tid}")), 5);
}

#[tokio::test]
async fn r2_without_evidence_does_not_inherit_r1_evidence_in_needs_you_or_drawer() {
    let h = H::new();
    h.register_node().await;
    let op = h.operator_person();
    let tid = h.routed_task("R2 null evidence isolation", None, json!({})).await;

    // R1 finishes with evidence E1 (stored on both R1 and tasks.evidence_ref).
    let (r1, item1, _) = h
        .run_to_finished(
            &op,
            &h.co_owner(),
            json!({ "task_id": tid, "agent": "builder-1", "node": NODE, "review_on_finish": true }),
        )
        .await;
    let e1 = format!("node:{NODE}:{item1}");
    assert_eq!(
        h.scalar_opt_str(&format!("SELECT evidence_ref FROM tasks WHERE id = {tid}")).as_deref(),
        Some(e1.as_str())
    );

    // Send back -> R2 runs and finishes, then simulate a run whose own
    // dispatch_runs.evidence_ref is NULL while tasks.evidence_ref still holds E1
    // (the exact condition where pending-review reads must NOT fall back to R1).
    h.manage(
        &op,
        "task_review_send_back",
        json!({ "task_id": tid, "run_id": r1, "review_generation": 1, "note": "rework without evidence" }),
    )
    .await
    .unwrap();
    let (r2, _, _) = h
        .run_to_finished(
            &op,
            &h.co_owner(),
            json!({ "task_id": tid, "agent": "builder-1", "node": NODE, "prompt": "v2", "review_on_finish": true }),
        )
        .await;
    h.sql(&format!(
        "UPDATE dispatch_runs SET evidence_ref = NULL WHERE run_id = '{r2}'; \
         UPDATE tasks SET evidence_ref = '{e1}' WHERE id = {tid};"
    ));

    // Task still carries R1's old evidence_ref, while R2's own evidence_ref is NULL.
    assert_eq!(
        h.scalar_opt_str(&format!("SELECT evidence_ref FROM tasks WHERE id = {tid}")).as_deref(),
        Some(e1.as_str())
    );
    assert!(
        h.scalar_opt_str(&format!("SELECT evidence_ref FROM dispatch_runs WHERE run_id = '{r2}'")).is_none()
    );

    // Defect #3: neither needs_you nor platform_object_get(kind="task").pending_review_run
    // may fall back to R1's stale tasks.evidence_ref when R2 has no evidence.
    let q = h.manage(&op, "needs_you", json!({})).await.unwrap();
    let qrow = q["rows"].as_array().unwrap().iter().find(|r| r["kind"] == "task" && r["id"] == tid).unwrap();
    assert_eq!(qrow["waiting_review_run_id"], r2);
    assert!(qrow["evidence_ref"].is_null(), "needs_you must not show R1 evidence when R2 has none: {qrow}");

    let obj = h.ok(&op, "platform_object_get", json!({ "kind": "task", "id": tid.to_string() })).await;
    let pr = &obj["task"]["pending_review_run"];
    assert_eq!(pr["run_id"], r2);
    assert!(
        pr["evidence_ref"].is_null(),
        "pending_review_run.evidence_ref must be null when R2 has none: {pr}"
    );
}

#[tokio::test]
async fn authz_refusals_nested_call_and_cross_org_isolation() {
    let h = H::new();
    h.register_node().await;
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
            &h.co_owner(),
            json!({ "task_id": tid, "agent": "builder-1", "node": NODE, "review_on_finish": true }),
        )
        .await;

    let accept_params = json!({ "task_id": tid, "run_id": r1, "review_generation": 1 });
    let sb_params = json!({ "task_id": tid, "run_id": r1, "review_generation": 1, "note": "fix" });

    // Agent caller refused.
    assert_eq!(
        reason(
            &h.manage(&agent("builder-1"), "task_review_accept", accept_params.clone()).await.unwrap_err()
        ),
        "human_required"
    );
    assert_eq!(
        reason(&h.manage(&agent("builder-1"), "task_review_send_back", sb_params.clone()).await.unwrap_err()),
        "human_required"
    );

    // System caller refused.
    assert_eq!(
        reason(&h.manage(&system_caller(), "task_review_accept", accept_params.clone()).await.unwrap_err()),
        "human_required"
    );

    // Auditor role refused.
    assert_eq!(
        reason(&h.manage(&auditor, "task_review_accept", accept_params.clone()).await.unwrap_err()),
        "role_read_only"
    );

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
        .err(&op, "nested_review_wrapper", json!({ "action": "task_review_accept", "params": accept_params }))
        .await;
    assert_eq!(reason(&e), "nested_call_refused", "{e:?}");
    let e = h
        .err(&op, "nested_review_wrapper", json!({ "action": "task_review_send_back", "params": sb_params }))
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
            &h.co_owner(),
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
            &h.co_owner(),
            json!({ "task_id": t2, "agent": "builder-1", "node": NODE, "review_on_finish": true }),
        )
        .await;
    let (s1, s2) = tokio::join!(
        h.manage(
            &op,
            "task_review_send_back",
            json!({ "task_id": t2, "run_id": r2, "review_generation": 1, "note": "n1" })
        ),
        h.manage(
            &bob,
            "task_review_send_back",
            json!({ "task_id": t2, "run_id": r2, "review_generation": 1, "note": "n2" })
        ),
    );
    assert_eq!([s1.is_ok(), s2.is_ok()].into_iter().filter(|b| *b).count(), 1, "s1={s1:?} s2={s2:?}");
    assert_eq!(h.scalar_i64(&format!("SELECT COUNT(*) FROM task_comments WHERE task_id = {t2}")), 1);
    assert_eq!(h.scalar_i64(&format!("SELECT COUNT(*) FROM message_index WHERE task_id = {t2}")), 1);

    // Case 3: Accept vs Send back.
    let t3 = h.routed_task("Race accept-sendback", None, json!({})).await;
    let (r3, _, _) = h
        .run_to_finished(
            &op,
            &h.co_owner(),
            json!({ "task_id": t3, "agent": "builder-1", "node": NODE, "review_on_finish": true }),
        )
        .await;
    let (c1, c2) = tokio::join!(
        h.manage(&op, "task_review_accept", json!({ "task_id": t3, "run_id": r3, "review_generation": 1 })),
        h.manage(
            &bob,
            "task_review_send_back",
            json!({ "task_id": t3, "run_id": r3, "review_generation": 1, "note": "n3" })
        ),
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
    let fire1 =
        h.ok(&op, "routine_fire", json!({ "routine_id": routine_id, "idempotency_key": "fire-1" })).await;
    assert_eq!(fire1["status"], "created");
    let parent = fire1["task_id"].as_i64().unwrap();
    h.sql(&format!("UPDATE tasks SET worktree_path = '/srv/work/widget' WHERE id = {parent};"));

    let child = h.ok(&agent("builder-1"), "task_add", json!({ "title": "Downstream dependent" })).await["id"]
        .as_i64()
        .unwrap();
    h.manage(&op, "dependency_add", json!({ "task_id": child, "depends_on_task_id": parent })).await.unwrap();

    let (r1, _, _) = h
        .run_to_finished(
            &op,
            &h.co_owner(),
            json!({ "task_id": parent, "agent": "builder-1", "node": NODE, "review_on_finish": true }),
        )
        .await;
    assert_eq!(h.scalar_str(&format!("SELECT status FROM tasks WHERE id = {parent}")), "waiting_review");

    // Dependent `child` stays OFF frontier while `parent` is waiting_review.
    let frontier = h.ok(&op, "task_list", json!({ "frontier": true })).await;
    let frontier_ids: Vec<i64> =
        frontier["tasks"].as_array().unwrap().iter().map(|t| t["id"].as_i64().unwrap()).collect();
    assert!(
        !frontier_ids.contains(&child),
        "child must stay off frontier while parent is waiting_review: {frontier_ids:?}"
    );

    // Firing the routine again while `parent` is in `waiting_review` MUST skip (active task still open).
    let fire2 =
        h.ok(&op, "routine_fire", json!({ "routine_id": routine_id, "idempotency_key": "fire-2" })).await;
    assert_eq!(fire2["status"], "skipped", "routine must skip while active task is waiting_review: {fire2}");

    // Once accepted -> `parent` is done -> `child` enters frontier and routine fires a new task.
    h.manage(&op, "task_review_accept", json!({ "task_id": parent, "run_id": r1, "review_generation": 1 }))
        .await
        .unwrap();

    let frontier_after = h.ok(&op, "task_list", json!({ "frontier": true })).await;
    let after_ids: Vec<i64> =
        frontier_after["tasks"].as_array().unwrap().iter().map(|t| t["id"].as_i64().unwrap()).collect();
    assert!(after_ids.contains(&child), "child must enter frontier after accept: {after_ids:?}");

    let fire3 =
        h.ok(&op, "routine_fire", json!({ "routine_id": routine_id, "idempotency_key": "fire-3" })).await;
    assert_eq!(fire3["status"], "created", "routine must fire after accept marks task done: {fire3}");
    assert_ne!(fire3["task_id"].as_i64().unwrap(), parent);
}

fn git_cmd(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .output()
        .expect("git must run");
    assert!(out.status.success(), "git {:?} failed: {}", args, String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_test_repo(dir: &Path) {
    git_cmd(dir, &["init", "-b", "main"]);
    std::fs::write(dir.join("README.md"), "hello\n").unwrap();
    git_cmd(dir, &["add", "README.md"]);
    git_cmd(dir, &["commit", "-m", "chore: init"]);
}

fn assert_owner_review_required(e: &UaError, expected_run_id: &str, ctx: &str) {
    match e {
        UaError::ConflictCode { reason_code, reason } => {
            assert_eq!(
                reason_code, "owner_review_required",
                "{ctx}: unexpected code {reason_code:?} ({reason})"
            );
            assert!(
                reason.contains(expected_run_id),
                "{ctx}: expected run id {expected_run_id:?} in message {reason:?}"
            );
        }
        other => panic!("{ctx}: expected ConflictCode(owner_review_required), got {other:?}"),
    }
}

#[tokio::test]
async fn dispatch_receipt_hash_and_attempt_trace_v5_survive_rework() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(&ws).unwrap();
    init_test_repo(&ws);
    let policy_path = tmp.path().join("policy.yaml");
    std::fs::write(
        &policy_path,
        "version: 1\nenabled: true\nrules:\n  - name: allow_all\n    type: tool\n    tool: \"*\"\n    action: allow\n",
    )
    .unwrap();

    let mut cfg = Config::for_home(tmp.path());
    cfg.workspace = Some(ws.clone());
    cfg.policy_file = Some(policy_path);
    cfg.human_identities = vec!["operator".into(), "co-owner".into()];
    cfg.profiles.insert("operator".into(), "coordinator".into());
    cfg.profiles.insert("co-owner".into(), "coordinator".into());
    cfg.profiles.insert("builder-1".into(), "developer".into());
    cfg.profiles.insert("lead-1".into(), "coordinator".into());
    let hub = Hub::in_memory(cfg).unwrap();
    ua_tools::people::bootstrap(&hub).unwrap();
    let reg = builtin_registry();

    let op_uid: String = hub
        .db()
        .read(|c| {
            Ok(c.query_row("SELECT user_id FROM org_bootstrap WHERE label = 'operator'", [], |r| r.get(0))?)
        })
        .unwrap();
    let op =
        Caller { kind: ActorKind::Human, ..person_session("operator", &op_uid, Profile::Coordinator, false) };
    let co_owner = Caller { label: "co-owner".into(), ..owner_token() };
    let dev = agent("builder-1");
    let lead = Caller { profile: Profile::Coordinator, ..agent("lead-1") };

    reg.call(&hub, &op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" }))
        .await
        .unwrap();
    reg.call(
        &hub,
        &op,
        "coordination_manage",
        json!({ "action": "project_repo_bind", "params": { "project": "default", "repo": "acme/rework" } }),
    )
    .await
    .unwrap();

    let tid = reg
        .call(&hub, &op, "task_add", json!({ "title": "Evidence lineage rework task" }))
        .await
        .unwrap()["id"]
        .as_i64()
        .unwrap();

    let wt_rel = format!(".worktrees/task-{tid}");
    let branch = format!("task-{tid}");
    reg.call(&hub, &dev, "git_worktree_add", json!({ "path": wt_rel, "branch": branch })).await.unwrap();
    let wt = ws.join(&wt_rel);
    let wt_rel_db = wt_rel.clone();
    let branch_db = branch.clone();
    hub.db()
        .write(move |tx| {
            tx.execute(
                "UPDATE tasks SET branch = ?1, worktree_path = ?2 WHERE id = ?3",
                (&branch_db, &wt_rel_db, tid),
            )?;
            Ok(())
        })
        .unwrap();

    // Helper for gated dispatch_task under policy.
    let dispatch_reviewed = |prompt: &str| {
        let reg = &reg;
        let hub = &hub;
        let op = &op;
        let co_owner = &co_owner;
        let args = json!({
            "task_id": tid, "agent": "builder-1", "prompt": prompt, "review_on_finish": true
        });
        async move {
            let out = match reg.call(hub, op, "dispatch_task", args.clone()).await {
                Ok(v) => v,
                Err(UaError::ApprovalRequired { approval_id, .. }) => {
                    reg.call(
                        hub,
                        co_owner,
                        "approval_resolve",
                        json!({ "id": approval_id, "decision": "approve" }),
                    )
                    .await
                    .unwrap();
                    reg.call(hub, op, "dispatch_task", args).await.unwrap()
                }
                Err(e) => panic!("dispatch_task failed unexpectedly: {e:?}"),
            };
            out["run_id"].as_str().unwrap().to_string()
        }
    };

    // R1: commit c1, record deliverable revision 1 bound to live R1, finish R1 -> waiting_review.
    let r1 = dispatch_reviewed("attempt v1").await;
    std::fs::write(wt.join("widget.txt"), "v1\n").unwrap();
    git_cmd(&wt, &["add", "widget.txt"]);
    git_cmd(&wt, &["commit", "-m", "feat: widget v1"]);
    let c1 = git_cmd(&wt, &["rev-parse", "HEAD"]);
    let deliv = reg
        .call(&hub, &dev, "deliverable_create", json!({ "task_id": tid, "title": "widget" }))
        .await
        .unwrap();
    let deliv_id = deliv["deliverable"]["id"].as_i64().unwrap();
    reg.call(
        &hub,
        &dev,
        "deliverable_revise",
        json!({ "deliverable_id": deliv_id, "commit": c1, "summary": "r1 draft", "run_id": r1 }),
    )
    .await
    .unwrap();
    reg.call(
        &hub,
        &dev,
        "dispatch_report_self",
        json!({ "state": "finished", "run_id": r1, "fence": 1, "evidence": c1 }),
    )
    .await
    .unwrap();

    let r1_read = r1.clone();
    let (r1_hash_before, r1_recomputed): (String, String) = hub
        .db()
        .read(move |c| {
            let (stored, body): (String, Value) = c.query_row(
                "SELECT receipt_hash, json_object( \
                   'run_id', run_id, 'fence', fence, 'task_id', task_id, 'agent_label', agent_label, \
                   'state', state, 'evidence_ref', evidence_ref, 'failure_reason', failure_reason, \
                   'exit_code', exit_code, 'termination_outcome', termination_outcome, 'source', source, \
                   'reported_by', reported_by, 'event_ulid', event_ulid, 'created_at', created_at \
                 ) FROM dispatch_receipts WHERE run_id = ?1 ORDER BY id DESC LIMIT 1",
                [&r1_read],
                |r| {
                    let stored: String = r.get(0)?;
                    let raw: String = r.get(1)?;
                    Ok((stored, serde_json::from_str(&raw).unwrap()))
                },
            )?;
            Ok((stored, hex::encode(Sha256::digest(ua_core::canonical::to_string(&body).as_bytes()))))
        })
        .unwrap();
    assert_eq!(
        r1_hash_before, r1_recomputed,
        "dispatch_receipts hash must stay independent of new review columns"
    );

    // Send back R1 -> run R2 -> commit c2 + revision 2 + policy authorization -> finish R2 -> Accept -> Merge!
    reg.call(
        &hub,
        &op,
        "coordination_manage",
        json!({
            "action": "task_review_send_back",
            "params": { "task_id": tid, "run_id": r1, "review_generation": 1, "note": "retry cleanly" }
        }),
    )
    .await
    .unwrap();

    let r2 = dispatch_reviewed("attempt v2").await;
    assert_ne!(r1, r2);
    std::fs::write(wt.join("widget.txt"), "v2\n").unwrap();
    git_cmd(&wt, &["add", "widget.txt"]);
    git_cmd(&wt, &["commit", "-m", "feat: widget v2"]);
    let c2 = git_cmd(&wt, &["rev-parse", "HEAD"]);
    reg.call(
        &hub,
        &dev,
        "deliverable_revise",
        json!({ "deliverable_id": deliv_id, "commit": c2, "summary": "r2 fixed", "run_id": r2 }),
    )
    .await
    .unwrap();
    let authz = reg
        .call(
            &hub,
            &op,
            "policy_authorization_record",
            json!({ "repo": "acme/rework", "head_sha": c2, "task_id": tid, "policy_ref": "release-v1" }),
        )
        .await
        .unwrap();
    let authz_id = authz["authorization"]["id"].as_i64().unwrap();
    assert_eq!(authz["authorization"]["run_id"], r2);
    assert_eq!(authz["authorization"]["attempt"], 1);
    assert_eq!(authz["authorization"]["fence"], 1);

    reg.call(
        &hub,
        &dev,
        "dispatch_report_self",
        json!({ "state": "finished", "run_id": r2, "fence": 1, "evidence": c2 }),
    )
    .await
    .unwrap();
    reg.call(
        &hub,
        &op,
        "coordination_manage",
        json!({
            "action": "task_review_accept",
            "params": { "task_id": tid, "run_id": r2, "review_generation": 3 }
        }),
    )
    .await
    .unwrap();
    let merged = reg
        .call(&hub, &lead, "git_merge_task", json!({ "task_id": tid, "policy_authorization_id": authz_id }))
        .await
        .unwrap();
    assert_eq!(merged["success"], true);

    // R1 row and receipt hash stay completely immutable after rework + R2 + accept + merge.
    let r1_read_after = r1.clone();
    let r1_hash_after: String = hub
        .db()
        .read(move |c| {
            Ok(c.query_row(
                "SELECT receipt_hash FROM dispatch_receipts WHERE run_id = ?1 ORDER BY id DESC LIMIT 1",
                [&r1_read_after],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(r1_hash_before, r1_hash_after);

    // Export a signed v5 hub bundle and verify STRICT (`require_proven_match = true`).
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let key_id = "test-review-key";
    let pk = hex::encode(sk.verifying_key().to_bytes());
    let now = ua_core::time::now();
    let cp_id = "cp-task-review-v5";
    hub.db()
        .write(|tx| {
            key_add(tx, key_id, &pk, "operator", None)?;
            let (seq, hash): (i64, String) =
                tx.query_row("SELECT seq, entry_hash FROM event_log ORDER BY seq DESC LIMIT 1", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?;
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
    hub.db()
        .read(|c| {
            export_bundle(
                c,
                &bundle_dir,
                &ExportBundleOptions {
                    checkpoint_id: cp_id.into(),
                    format: BundleExportFormat::V5,
                    exported_at: now.clone(),
                    host: "test-host".into(),
                    tool_version: "0.2.0".into(),
                    ..ExportBundleOptions::default()
                },
            )?;
            Ok(())
        })
        .unwrap();

    let cp_path = bundle_dir.join("ledger/checkpoint.json");
    let mut cp_file: BundleCheckpointFile =
        serde_json::from_slice(&std::fs::read(&cp_path).unwrap()).unwrap();
    let manifest_path = bundle_dir.join("manifest.json");
    let mut manifest: BundleManifest =
        serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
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

    let trust = BundleVerifyTrust::from_anchor(TrustAnchor { key_id: key_id.into(), public_key: pk });
    let report = verify_bundle_dir_with_options(
        &bundle_dir,
        &trust,
        MAX_BUNDLE_FILE_BYTES,
        MAX_BUNDLE_TOTAL_BYTES,
        true,
    )
    .unwrap();
    assert!(report.ok && report.exit_code == 0, "v5 strict bundle verify after rework failed: {report:?}");
    let pt = report.policy_trace.expect("policy_trace");
    let at = report.attempt_trace.expect("attempt_trace");
    assert_eq!(pt.result, TraceResult::ProvenMatch);
    assert_eq!(at.result, TraceResult::ProvenMatch);
    assert!(at.independently_verified);
    assert_eq!(at.run_id.as_deref(), Some(r2.as_str()));
    assert_eq!(at.attempt, Some(1));
    assert_eq!(at.fence, Some(1));

    // Verify artifacts/index.json preserves BOTH R1's revision binding and R2's released binding.
    let artifacts_index: Value =
        serde_json::from_slice(&std::fs::read(bundle_dir.join("artifacts/index.json")).unwrap()).unwrap();
    let entries = artifacts_index.as_array().expect("artifacts/index.json top-level array");
    let rev1 = entries.iter().find(|e| e["revision"] == 1).expect("rev1 in artifacts/index.json");
    assert_eq!(rev1["run_id"], r1);
    assert_eq!(rev1["attempt"], 1);
    assert_eq!(rev1["release_status"], "unreleased");
    let rev2 = entries.iter().find(|e| e["revision"] == 2).expect("rev2 in artifacts/index.json");
    assert_eq!(rev2["run_id"], r2);
    assert_eq!(rev2["attempt"], 1);
    assert_eq!(rev2["recorded_run_id"], r2);
    assert_eq!(rev2["recorded_attempt"], 1);
    assert_eq!(rev2["recorded_fence"], 1);
}

#[tokio::test]
async fn agent_cannot_close_or_claim_during_review_on_finish_or_pending_review() {
    let h = H::new();
    h.register_node().await;
    let op = h.operator_person();

    // (a) InFlight: worker cannot close/cancel a review_on_finish task, but CAN append notes & evidence.
    let tid = h.routed_task("Mid-run agent guard", None, json!({})).await;
    let args = json!({ "task_id": tid, "agent": "builder-1", "node": NODE, "review_on_finish": true });
    let aid = match h.err(&op, "dispatch_task", args.clone()).await {
        UaError::ApprovalRequired { approval_id, .. } => approval_id,
        other => panic!("expected ApprovalRequired, got {other:?}"),
    };
    h.ok(&h.co_owner(), "approval_resolve", json!({ "id": aid, "decision": "approve" })).await;
    let launched = h.ok(&op, "dispatch_task", args).await;
    let r1 = launched["run_id"].as_str().unwrap().to_string();
    let item_id = launched["item_id"].as_str().unwrap().to_string();
    let claimed = h.ok(&agent("builder-1"), "node_claim", json!({ "node": NODE })).await;
    assert_eq!(claimed["item"]["item_id"], item_id);

    let events_in_flight = h.scalar_i64("SELECT COUNT(*) FROM event_log");
    for bad_status in ["done", "cancelled"] {
        let e = h.err(&agent("builder-1"), "task_update", json!({ "id": tid, "status": bad_status })).await;
        assert_owner_review_required(&e, &r1, &format!("in-flight status={bad_status}"));
    }
    assert_eq!(h.scalar_i64("SELECT COUNT(*) FROM event_log"), events_in_flight);
    assert_eq!(h.scalar_str(&format!("SELECT status FROM tasks WHERE id = {tid}")), "doing");

    // Non-person task_delete on an InFlight task is also refused.
    let e_del_inflight = h.err(&agent("builder-1"), "task_delete", json!({ "id": tid })).await;
    assert_owner_review_required(&e_del_inflight, &r1, "in-flight task_delete");
    assert_eq!(h.scalar_i64(&format!("SELECT COUNT(*) FROM tasks WHERE id = {tid}")), 1);

    // Worker can still report progress (notes + evidence_ref) without changing status to terminal.
    h.ok(
        &agent("builder-1"),
        "task_update",
        json!({ "id": tid, "append_note": "progress note", "evidence_ref": "pr#999" }),
    )
    .await;

    // Run finishes cleanly -> enters waiting_review with r1 bound as promised.
    h.ok(
        &agent("builder-1"),
        "node_receipt",
        json!({ "node": NODE, "item_id": item_id, "receipt": { "status": "finished", "attempt": 1 } }),
    )
    .await;
    assert_eq!(h.scalar_str(&format!("SELECT status FROM tasks WHERE id = {tid}")), "waiting_review");
    assert_eq!(
        h.scalar_opt_str(&format!("SELECT waiting_review_run_id FROM tasks WHERE id = {tid}")).as_deref(),
        Some(r1.as_str())
    );

    // (b) Pending: agent status changes, next_owner, waiting_on, archived=true, task_claim
    // (both with live claim lease and after lease expiry), and task_delete ALL refuse with zero mutation.
    let gen_before = h.scalar_i64(&format!("SELECT review_generation FROM tasks WHERE id = {tid}"));
    let events_pending = h.scalar_i64("SELECT COUNT(*) FROM event_log");
    for st in ["done", "cancelled", "open", "doing", "blocked", "waiting_review"] {
        let e = h.err(&agent("builder-1"), "task_update", json!({ "id": tid, "status": st })).await;
        assert_owner_review_required(&e, &r1, &format!("pending status={st}"));
    }
    for (label, payload) in [
        ("next_owner=builder-2", json!({ "id": tid, "next_owner": "builder-2" })),
        ("next_owner=clear", json!({ "id": tid, "next_owner": "" })),
        ("waiting_on=other", json!({ "id": tid, "waiting_on": "other" })),
        ("waiting_on=clear", json!({ "id": tid, "waiting_on": "" })),
        ("archived=true", json!({ "id": tid, "archived": true })),
    ] {
        let e = h.err(&agent("builder-1"), "task_update", payload).await;
        assert_owner_review_required(&e, &r1, &format!("pending {label}"));
    }
    // task_claim refused while worker lease is live AND after worker lease expires.
    let e_claim_live = h.err(&agent("builder-2"), "task_claim", json!({ "id": tid })).await;
    assert_owner_review_required(&e_claim_live, &r1, "pending task_claim (live lease)");
    h.sql(&format!("UPDATE tasks SET lock_expires_at = '2000-01-01T00:00:00+00:00' WHERE id = {tid};"));
    let e_claim_expired = h.err(&agent("builder-2"), "task_claim", json!({ "id": tid })).await;
    assert_owner_review_required(&e_claim_expired, &r1, "pending task_claim (expired lease)");

    // (g) Non-person task_delete on pending-review task refused.
    let e_del_pending = h.err(&agent("builder-1"), "task_delete", json!({ "id": tid })).await;
    assert_owner_review_required(&e_del_pending, &r1, "pending task_delete");

    assert_eq!(h.scalar_i64("SELECT COUNT(*) FROM event_log"), events_pending);
    assert_eq!(h.scalar_str(&format!("SELECT status FROM tasks WHERE id = {tid}")), "waiting_review");
    assert_eq!(
        h.scalar_opt_str(&format!("SELECT next_owner FROM tasks WHERE id = {tid}")).as_deref(),
        Some("operator")
    );
    assert!(h.scalar_opt_str(&format!("SELECT archived_at FROM tasks WHERE id = {tid}")).is_none());
    assert_eq!(h.scalar_i64(&format!("SELECT review_generation FROM tasks WHERE id = {tid}")), gen_before);

    // (c) Worker can still append a note and update evidence_ref on a pending-review task;
    // status, review_generation, next_owner, and waiting_review_run_id stay untouched.
    h.ok(
        &agent("builder-1"),
        "task_update",
        json!({ "id": tid, "append_note": "follow-up detail", "evidence_ref": "pr#1000" }),
    )
    .await;
    assert_eq!(h.scalar_str(&format!("SELECT status FROM tasks WHERE id = {tid}")), "waiting_review");
    assert_eq!(h.scalar_i64(&format!("SELECT review_generation FROM tasks WHERE id = {tid}")), gen_before);
    assert_eq!(
        h.scalar_opt_str(&format!("SELECT waiting_review_run_id FROM tasks WHERE id = {tid}")).as_deref(),
        Some(r1.as_str())
    );
    assert_eq!(
        h.scalar_opt_str(&format!("SELECT next_owner FROM tasks WHERE id = {tid}")).as_deref(),
        Some("operator")
    );

    // (g) Subtree guard: non-person task_delete on a parent whose child is InFlight or Pending refuses.
    let parent = h.ok(&agent("builder-1"), "task_add", json!({ "title": "Parent of reviewed child" })).await
        ["id"]
        .as_i64()
        .unwrap();
    let child = h
        .ok(&agent("builder-1"), "task_add", json!({ "title": "Reviewed child", "parent_id": parent }))
        .await["id"]
        .as_i64()
        .unwrap();
    h.sql(&format!("UPDATE tasks SET worktree_path = '/srv/work/widget' WHERE id = {child};"));
    let child_args =
        json!({ "task_id": child, "agent": "builder-1", "node": NODE, "review_on_finish": true });
    let child_aid = match h.err(&op, "dispatch_task", child_args.clone()).await {
        UaError::ApprovalRequired { approval_id, .. } => approval_id,
        other => panic!("expected ApprovalRequired, got {other:?}"),
    };
    h.ok(&h.co_owner(), "approval_resolve", json!({ "id": child_aid, "decision": "approve" })).await;
    let child_launch = h.ok(&op, "dispatch_task", child_args).await;
    let child_run = child_launch["run_id"].as_str().unwrap().to_string();
    let child_item = child_launch["item_id"].as_str().unwrap().to_string();
    h.ok(&agent("builder-1"), "node_claim", json!({ "node": NODE })).await;

    // Parent delete refused while child is InFlight.
    let e_parent_inflight = h.err(&agent("builder-1"), "task_delete", json!({ "id": parent })).await;
    assert_owner_review_required(&e_parent_inflight, &child_run, "parent task_delete (child in-flight)");
    assert_eq!(h.scalar_i64(&format!("SELECT COUNT(*) FROM tasks WHERE id IN ({parent}, {child})")), 2);

    // Finish child -> child enters Pending; parent delete still refused for non-person.
    h.ok(
        &agent("builder-1"),
        "node_receipt",
        json!({ "node": NODE, "item_id": child_item, "receipt": { "status": "finished", "attempt": 1 } }),
    )
    .await;
    let e_parent_pending = h.err(&agent("builder-1"), "task_delete", json!({ "id": parent })).await;
    assert_owner_review_required(&e_parent_pending, &child_run, "parent task_delete (child pending)");
    assert_eq!(h.scalar_i64(&format!("SELECT COUNT(*) FROM tasks WHERE id IN ({parent}, {child})")), 2);

    // Verified person keeps task_delete escape hatch on the subtree.
    let del_ok = h.ok(&op, "task_delete", json!({ "id": parent })).await;
    assert_eq!(del_ok["deleted"], true);
    assert_eq!(del_ok["children_deleted"], 1);

    // (d) Verified person keeps manual task_update escape hatch (clears waiting_review_run_id & bumps gen).
    h.ok(&op, "task_update", json!({ "id": tid, "status": "done" })).await;
    assert_eq!(h.scalar_str(&format!("SELECT status FROM tasks WHERE id = {tid}")), "done");
    assert!(h.scalar_opt_str(&format!("SELECT waiting_review_run_id FROM tasks WHERE id = {tid}")).is_none());
    assert_eq!(
        h.scalar_i64(&format!("SELECT review_generation FROM tasks WHERE id = {tid}")),
        gen_before + 1
    );

    // (f) Tasks WITHOUT review_on_finish remain unchanged: agent can close mid-run.
    let plain_tid = h.routed_task("Plain non-review task", None, json!({})).await;
    let plain_args = json!({ "task_id": plain_tid, "agent": "builder-1", "node": NODE });
    let plain_aid = match h.err(&agent("builder-1"), "dispatch_task", plain_args.clone()).await {
        UaError::ApprovalRequired { approval_id, .. } => approval_id,
        other => panic!("expected ApprovalRequired, got {other:?}"),
    };
    h.ok(&owner_token(), "approval_resolve", json!({ "id": plain_aid, "decision": "approve" })).await;
    let plain_launch = h.ok(&agent("builder-1"), "dispatch_task", plain_args).await;
    let plain_item = plain_launch["item_id"].as_str().unwrap().to_string();
    h.ok(&agent("builder-1"), "node_claim", json!({ "node": NODE })).await;
    h.ok(&agent("builder-1"), "task_update", json!({ "id": plain_tid, "status": "done" })).await;
    assert_eq!(h.scalar_str(&format!("SELECT status FROM tasks WHERE id = {plain_tid}")), "done");
    h.ok(
        &agent("builder-1"),
        "node_receipt",
        json!({ "node": NODE, "item_id": plain_item, "receipt": { "status": "finished", "attempt": 1 } }),
    )
    .await;

    // (e) Manual waiting_review with no bound run stays claimable by an agent.
    let manual_wr = h
        .routed_task(
            "Manual waiting_review without review_on_finish",
            None,
            json!({ "status": "waiting_review" }),
        )
        .await;
    let claimed_wr = h.ok(&agent("builder-2"), "task_claim", json!({ "id": manual_wr })).await;
    assert_eq!(claimed_wr["claimed"], true);
}

#[tokio::test]
async fn pre_migration_dispatch_receipt_hash_survives_v8_schema_part() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("pre_v8.db");

    // 1. Open a real SQLite DB with every schema part BEFORE `dispatch.v8.review_on_finish`.
    let pre_parts: Vec<ua_store::Part> = ua_tools::schema_parts()
        .into_iter()
        .take_while(|p| p.name != ua_store::task_review::TASK_REVIEW_PART.name)
        .collect();
    let pre_db = ua_store::Db::open(&db_path, &pre_parts).unwrap();

    // Confirm none of the v8 columns exist in the pre-migration schema.
    let (has_rof_pre, has_wrr_pre): (bool, bool) = pre_db
        .read(|c| {
            let mut s1 = c.prepare("PRAGMA table_info(dispatch_runs)")?;
            let rof = s1
                .query_map([], |r| r.get::<_, String>(1))?
                .any(|col| col.as_deref() == Ok("review_on_finish"));
            let mut s2 = c.prepare("PRAGMA table_info(tasks)")?;
            let wrr = s2
                .query_map([], |r| r.get::<_, String>(1))?
                .any(|col| col.as_deref() == Ok("waiting_review_run_id"));
            Ok((rof, wrr))
        })
        .unwrap();
    assert!(!has_rof_pre, "pre-v8 dispatch_runs must not have review_on_finish");
    assert!(!has_wrr_pre, "pre-v8 tasks must not have waiting_review_run_id");

    // Record a settled pre-v8 task, dispatch_runs row, and dispatch_receipts row
    // using the exact pre-v8 columns and canonical receipt_hash projection.
    let pre_run_id = "run-pre-v8-0001";
    let ts = "2026-12-01T12:00:00+00:00";
    let pre_body = json!({
        "run_id": pre_run_id,
        "fence": 1,
        "task_id": 1,
        "agent_label": "builder-1",
        "state": "finished",
        "evidence_ref": "pr#pre-v8",
        "failure_reason": Value::Null,
        "exit_code": 0,
        "termination_outcome": Value::Null,
        "source": "self_report",
        "reported_by": "builder-1",
        "event_ulid": "01JPRE80000000000000000001",
        "created_at": ts,
    });
    let pre_hash = hex::encode(Sha256::digest(ua_core::canonical::to_string(&pre_body).as_bytes()));
    let pre_hash_ins = pre_hash.clone();
    pre_db
        .write(move |tx| {
            tx.execute(
                "INSERT INTO tasks (id, org_id, title, status, priority, project, domain, lane, \
                 created_at, updated_at, completed_at, evidence_ref) \
                 VALUES (1, 'default', 'Pre-v8 receipt task', 'done', 'med', 'default', 'general', 'default', \
                 ?1, ?1, ?1, 'pr#pre-v8')",
                [ts],
            )?;
            tx.execute(
                "INSERT INTO dispatch_runs (run_id, org_id, task_id, agent_label, state, actor, \
                 attempt, fence, evidence_ref, exit_code, created_at, updated_at, ended_at) \
                 VALUES (?1, 'default', 1, 'builder-1', 'finished', 'operator', 1, 1, 'pr#pre-v8', 0, ?2, ?2, ?2)",
                [pre_run_id, ts],
            )?;
            tx.execute(
                "INSERT INTO dispatch_receipts (run_id, org_id, fence, task_id, agent_label, state, \
                 source, reported_by, evidence_ref, exit_code, event_ulid, receipt_hash, created_at) \
                 VALUES (?1, 'default', 1, 1, 'builder-1', 'finished', 'self_report', 'builder-1', \
                 'pr#pre-v8', 0, '01JPRE80000000000000000001', ?2, ?3)",
                [pre_run_id, pre_hash_ins.as_str(), ts],
            )?;
            Ok(())
        })
        .unwrap();
    drop(pre_db);

    // 2. Upgrade the exact same SQLite file with all current parts (applying `dispatch.v8.review_on_finish`).
    let post_db = ua_store::Db::open(&db_path, &ua_tools::schema_parts()).unwrap();
    let (stored_after, recomputed_after, rof_default, rev_uid, wrr, rev_gen): (
        String,
        String,
        i64,
        Option<String>,
        Option<String>,
        i64,
    ) = post_db
        .read(move |c| {
            let (rof, ruid): (i64, Option<String>) = c.query_row(
                "SELECT review_on_finish, reviewer_user_id FROM dispatch_runs WHERE run_id = ?1",
                [pre_run_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let (wrr, rg): (Option<String>, i64) = c.query_row(
                "SELECT waiting_review_run_id, review_generation FROM tasks WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let (stored, body): (String, Value) = c.query_row(
                "SELECT receipt_hash, json_object( \
                   'run_id', run_id, 'fence', fence, 'task_id', task_id, 'agent_label', agent_label, \
                   'state', state, 'evidence_ref', evidence_ref, 'failure_reason', failure_reason, \
                   'exit_code', exit_code, 'termination_outcome', termination_outcome, 'source', source, \
                   'reported_by', reported_by, 'event_ulid', event_ulid, 'created_at', created_at \
                 ) FROM dispatch_receipts WHERE run_id = ?1 ORDER BY id DESC LIMIT 1",
                [pre_run_id],
                |r| {
                    let stored: String = r.get(0)?;
                    let raw: String = r.get(1)?;
                    Ok((stored, serde_json::from_str(&raw).unwrap()))
                },
            )?;
            let recomputed = hex::encode(Sha256::digest(ua_core::canonical::to_string(&body).as_bytes()));
            Ok((stored, recomputed, rof, ruid, wrr, rg))
        })
        .unwrap();
    assert_eq!(rof_default, 0);
    assert!(rev_uid.is_none());
    assert!(wrr.is_none());
    assert_eq!(rev_gen, 0);
    assert_eq!(stored_after, pre_hash);
    assert_eq!(
        recomputed_after, pre_hash,
        "pre-v8 dispatch_receipts row must verify identically after upgrade"
    );

    // Upgraded Hub reads the pre-v8 run cleanly via run_get.
    let mut cfg = Config::for_home(dir.path());
    cfg.human_identities = vec!["operator".into()];
    let post_hub = Hub::new(cfg, post_db);
    let reg = builtin_registry();
    let got = reg.call(&post_hub, &owner_token(), "run_get", json!({ "run_id": pre_run_id })).await.unwrap();
    assert_eq!(got["run"]["review_on_finish"], false);
    assert_eq!(got["run"]["task_run_index"], 1);
    assert_eq!(got["run"]["task_run_count"], 1);
}

#[tokio::test]
async fn archived_in_flight_task_unarchives_on_enter_waiting_review_and_reaches_needs_you() {
    let h = H::new();
    h.register_node().await;
    let op = h.operator_person();

    let tid = h.routed_task("Archived while in flight", None, json!({})).await;
    let args = json!({ "task_id": tid, "agent": "builder-1", "node": NODE, "review_on_finish": true });
    let aid = match h.err(&op, "dispatch_task", args.clone()).await {
        UaError::ApprovalRequired { approval_id, .. } => approval_id,
        other => panic!("expected ApprovalRequired, got {other:?}"),
    };
    h.ok(&h.co_owner(), "approval_resolve", json!({ "id": aid, "decision": "approve" })).await;
    let launched = h.ok(&op, "dispatch_task", args).await;
    let run_id = launched["run_id"].as_str().unwrap().to_string();
    let item_id = launched["item_id"].as_str().unwrap().to_string();
    h.ok(&agent("builder-1"), "node_claim", json!({ "node": NODE })).await;

    // Agent archives the task while the review_on_finish run is still InFlight.
    h.ok(&agent("builder-1"), "task_update", json!({ "id": tid, "archived": true })).await;
    assert!(h.scalar_opt_str(&format!("SELECT archived_at FROM tasks WHERE id = {tid}")).is_some());

    // When the run finishes, enter_waiting_review clears archived_at so the review reaches needs_you.
    h.ok(
        &agent("builder-1"),
        "node_receipt",
        json!({ "node": NODE, "item_id": item_id, "receipt": { "status": "finished", "attempt": 1 } }),
    )
    .await;
    assert_eq!(h.scalar_str(&format!("SELECT status FROM tasks WHERE id = {tid}")), "waiting_review");
    assert!(
        h.scalar_opt_str(&format!("SELECT archived_at FROM tasks WHERE id = {tid}")).is_none(),
        "enter_waiting_review must clear archived_at so the review is not hidden from needs_you"
    );

    let q = h.manage(&op, "needs_you", json!({})).await.unwrap();
    let row = q["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["kind"] == "task" && r["id"] == tid)
        .expect("unarchived pending review must appear in needs_you");
    assert_eq!(row["waiting_review_run_id"], run_id);
}
