//! Acceptance tests for `#3425` Slice 2: per-grant OAuth one-shot approval
//! binding (`approvals.v10.oauth_grant_binding`), old-store upgrade semantics
//! for legacy `NULL`-digest rows, and `WriteTx` ledger provenance with clear
//! evidence export for both DCR and CIMD `oauth_client_id` values.

use std::path::Path;

use ed25519_dalek::{Signer, SigningKey};
use rusqlite::params;
use serde_json::{Value, json};
use ua_core::{
    ActorKind, Caller, CallerOAuth, CallerProvenance, Config, DEFAULT_ORG, PrincipalKind, Profile,
    ProvenanceSource, identity::Transport,
};
use ua_store::evidence::{Checkpoint, CheckpointClass, checkpoint_attach, checkpoint_write, key_add};
use ua_store::evidence_bundle::{
    BundleExportFormat, ExportBundleOptions, OrgBundleExportOptions, export_bundle,
    export_org_bundle_in_memory, snapshot_checkpoint,
};
use ua_store::ledger::{
    self, EventInput, LedgerActor, OAuthCallContext, scope_actor, scope_grant_attribution,
};
use ua_store::{Db, mcp_handles::oauth_grant_digest};
use ua_tools::approvals::{self, GateOutcome, RequestState, peek, peek_for_grant, stale_pass_for_grant};
use ua_tools::{Hub, builtin_registry};

const AGENT: &str = "remote-agent";
const TOOL: &str = "task_add";
const CIMD_CLIENT_ID: &str = "https://clients.example.com/oauth/client-b.json";
const DCR_CLIENT_ID: &str = "dcr-client-alpha";

fn operator_caller() -> Caller {
    let mut c = Caller::local("operator", Transport::Http);
    c.kind = ActorKind::Human;
    c.profile = Profile::Coordinator;
    c
}

fn agent_caller(agent_id: &str) -> Caller {
    let mut c = Caller::local(AGENT, Transport::Mcp);
    c.kind = ActorKind::Agent;
    c.profile = Profile::Developer;
    c.enforce_profile = true;
    c.principal_kind = Some(PrincipalKind::Agent);
    c.principal_id = Some(agent_id.to_string());
    c
}

fn oauth_agent_caller(agent_id: &str, grant_id: &str, client_id: &str) -> Caller {
    let mut c = agent_caller(agent_id);
    c.oauth = Some(Box::new(CallerOAuth {
        grant_id: grant_id.to_string(),
        grant_digest: oauth_grant_digest(DEFAULT_ORG, grant_id),
        client_id: client_id.to_string(),
    }));
    c
}

fn register_agent(hub: &Hub) -> String {
    let agent_id = "0190a5b2-0000-7000-8000-0000000009a1".to_string();
    let now = ua_core::time::now();
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) \
                 VALUES (?1, ?2, ?3, ?3, ?4)",
                params![DEFAULT_ORG, AGENT, now, agent_id],
            )?;
            Ok(())
        })
        .unwrap();
    agent_id
}

async fn approve_row(hub: &Hub, id: i64) {
    let reg = builtin_registry();
    let op = operator_caller();
    let res = reg
        .call(hub, &op, "approval_resolve", json!({ "id": id, "decision": "approve" }))
        .await
        .expect("approve must succeed");
    assert_eq!(res["approval"]["status"], "approved");
}

async fn deny_row(hub: &Hub, id: i64) {
    let reg = builtin_registry();
    let op = operator_caller();
    let res = reg
        .call(
            hub,
            &op,
            "approval_resolve",
            json!({ "id": id, "decision": "deny", "reason": "denied_in_test" }),
        )
        .await
        .expect("deny must succeed");
    assert_eq!(res["approval"]["status"], "denied");
}

fn write_policy_file(dir: &Path, body: &str) -> std::path::PathBuf {
    let p = dir.join("policy.yaml");
    std::fs::write(&p, body).unwrap();
    p
}

fn sign_hex_digest(sk: &SigningKey, digest_hex: &str) -> String {
    let bytes: [u8; 32] = hex::decode(digest_hex).unwrap().try_into().unwrap();
    hex::encode(sk.sign(&bytes).to_bytes())
}

fn write_hub_checkpoint(hub: &Hub, sk: &SigningKey, key_id: &str, cp_id: &str) -> String {
    let pk = hex::encode(sk.verifying_key().to_bytes());
    let now = ua_core::time::now();
    hub.db()
        .write(|tx| {
            let _ = key_add(tx, key_id, &pk, "operator", None);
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
            checkpoint_attach(tx, &cp.checkpoint_id, &sign_hex_digest(sk, &digest))?;
            snapshot_checkpoint(tx, &cp.checkpoint_id, &now)?;
            Ok(cp.checkpoint_id)
        })
        .unwrap()
}

#[tokio::test]
async fn two_oauth_grants_sharing_agent_label_are_isolated_across_policy_and_approval_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    let policy_v1 =
        "rules:\n  - {name: gate_task_add, type: tool, tool: \"task_add\", action: require_approval}\n";
    let policy_v2 =
        "rules:\n  - {name: gate_task_add_v2, type: tool, tool: \"task_add\", action: require_approval}\n";
    let policy_path = write_policy_file(dir.path(), policy_v1);
    let mut cfg = Config::for_home(dir.path());
    cfg.human_identities = vec!["operator".into()];
    cfg.policy_file = Some(policy_path.clone());
    let hub = Hub::open(cfg).unwrap();
    let reg = builtin_registry();
    let op = operator_caller();

    // Capture policy rev 1 so `#650`'s policy-digest predicate is composed alongside OAuth grant binding.
    reg.call(&hub, &op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" }))
        .await
        .unwrap();

    let agent_id = register_agent(&hub);
    let caller = agent_caller(&agent_id);
    let caller_a = oauth_agent_caller(&agent_id, "fam-a", DCR_CLIENT_ID);
    let caller_b = oauth_agent_caller(&agent_id, "fam-b", CIMD_CLIENT_ID);
    let args = json!({ "title": "shared remote payload", "task_id": 42 });
    let mutated_args = json!({ "title": "mutated remote payload", "task_id": 42 });

    let dig_a = oauth_grant_digest(DEFAULT_ORG, "fam-a");
    let dig_b = oauth_grant_digest(DEFAULT_ORG, "fam-b");
    assert_ne!(dig_a, dig_b);

    // 1. Grant A parks a pending one-shot request (carried directly on `Caller`, no task-local required).
    let state_a = {
        let h = hub.clone();
        let c = caller_a.clone();
        let a = args.clone();
        hub.db()
            .write_async(move |tx| approvals::request_with_options(tx, h.cfg(), &c, TOOL, &a, false))
            .await
            .unwrap()
    };
    let RequestState::Pending { approval_id: id_a } = state_a else {
        panic!("expected pending for grant A");
    };
    assert_eq!(
        hub.db().read(|c| ua_store::approvals::approval_oauth_grant_fields(c, DEFAULT_ORG, id_a)).unwrap(),
        (Some(dig_a.clone()), None)
    );

    // 2. Grant B cannot see A's pending row via `peek` and parks its OWN distinct pending row.
    let peek_b = hub
        .db()
        .read(|c| {
            peek_for_grant(
                c,
                hub.cfg(),
                DEFAULT_ORG,
                (AGENT, Some("agent"), Some(agent_id.as_str())),
                Some(&dig_b),
                TOOL,
                &args,
            )
        })
        .unwrap();
    assert_eq!(peek_b, None, "grant B must not see grant A's pending row");

    let state_b = {
        let h = hub.clone();
        let c = caller_b.clone();
        let a = args.clone();
        hub.db()
            .write_async(move |tx| approvals::request_with_options(tx, h.cfg(), &c, TOOL, &a, false))
            .await
            .unwrap()
    };
    let RequestState::Pending { approval_id: id_b_v1 } = state_b else {
        panic!("expected pending for grant B");
    };
    assert_ne!(id_b_v1, id_a, "grant B must park its own pending row, never reuse A's");

    // 3. Policy changes to rev 2: Grant B calling `request_with_options` retires ONLY B's stale pending row;
    //    Grant A's pending row stays untouched (`pending`).
    std::fs::write(&policy_path, policy_v2).unwrap();
    reg.call(&hub, &op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" }))
        .await
        .unwrap();

    let state_b_v2 = {
        let h = hub.clone();
        let c = caller_b.clone();
        let a = args.clone();
        hub.db()
            .write_async(move |tx| approvals::request_with_options(tx, h.cfg(), &c, TOOL, &a, false))
            .await
            .unwrap()
    };
    let RequestState::Pending { approval_id: id_b_v2 } = state_b_v2 else {
        panic!("expected fresh pending under policy v2 for grant B");
    };
    assert_ne!(id_b_v2, id_b_v1);
    assert_eq!(
        hub.db().read(|c| approvals::get(c, DEFAULT_ORG, id_b_v1)).unwrap().status,
        "expired",
        "grant B's own stale pending row should retire on policy change"
    );
    assert_eq!(
        hub.db().read(|c| approvals::get(c, DEFAULT_ORG, id_a)).unwrap().status,
        "pending",
        "grant B must NEVER retire grant A's pending row"
    );

    // 4. Restore policy v1 and approve Grant A's row (`id_a`).
    std::fs::write(&policy_path, policy_v1).unwrap();
    reg.call(&hub, &op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" }))
        .await
        .unwrap();
    approve_row(&hub, id_a).await;

    // Grant B cannot see A's approved pass (`peek` or `stale_pass`) and cannot consume it via `gate`.
    let peek_b_after_approve = hub
        .db()
        .read(|c| {
            peek_for_grant(
                c,
                hub.cfg(),
                DEFAULT_ORG,
                (AGENT, Some("agent"), Some(agent_id.as_str())),
                Some(&dig_b),
                TOOL,
                &args,
            )
        })
        .unwrap();
    assert_eq!(peek_b_after_approve, None);
    let stale_b = hub
        .db()
        .read(|c| {
            stale_pass_for_grant(
                c,
                hub.cfg(),
                DEFAULT_ORG,
                (AGENT, Some("agent"), Some(agent_id.as_str())),
                Some(&dig_b),
                TOOL,
                &mutated_args,
                &["task_id"],
            )
        })
        .unwrap();
    assert!(stale_b.is_none(), "grant B must not observe grant A's approved pass via stale_pass");

    let gate_b = {
        let h = hub.clone();
        let c = caller_b.clone();
        let a = args.clone();
        hub.db().write_async(move |tx| approvals::gate(tx, h.cfg(), &c, TOOL, &a)).await.unwrap()
    };
    let GateOutcome::Pending { approval_id: id_b_fresh } = gate_b else {
        panic!("grant B must not consume grant A's pass");
    };
    assert_ne!(id_b_fresh, id_a);
    assert_eq!(
        hub.db().read(|c| approvals::get(c, DEFAULT_ORG, id_a)).unwrap().status,
        "approved",
        "grant A's pass must stay approved after grant B's attempt"
    );

    // Non-OAuth caller with the same agent identity also cannot see or consume Grant A's OAuth pass.
    let peek_non_oauth = hub
        .db()
        .read(|c| {
            peek(c, hub.cfg(), DEFAULT_ORG, (AGENT, Some("agent"), Some(agent_id.as_str())), TOOL, &args)
        })
        .unwrap();
    assert_eq!(peek_non_oauth, None, "non-OAuth caller must not see OAuth-bound pass");
    let gate_non_oauth = {
        let h = hub.clone();
        let c = caller.clone();
        let a = args.clone();
        hub.db().write_async(move |tx| approvals::gate(tx, h.cfg(), &c, TOOL, &a)).await.unwrap()
    };
    assert!(matches!(gate_non_oauth, GateOutcome::Pending { approval_id } if approval_id != id_a));
    assert_eq!(hub.db().read(|c| approvals::get(c, DEFAULT_ORG, id_a)).unwrap().status, "approved");

    // 5. Grant A sees stale_pass on mutated args and consumes its own pass cleanly.
    let stale_a = hub
        .db()
        .read(|c| {
            stale_pass_for_grant(
                c,
                hub.cfg(),
                DEFAULT_ORG,
                (AGENT, Some("agent"), Some(agent_id.as_str())),
                Some(&dig_a),
                TOOL,
                &mutated_args,
                &["task_id"],
            )
        })
        .unwrap();
    assert_eq!(stale_a.map(|s| s.approval_id), Some(id_a));

    let gate_a = {
        let h = hub.clone();
        let c = caller_a.clone();
        let a = args.clone();
        hub.db().write_async(move |tx| approvals::gate(tx, h.cfg(), &c, TOOL, &a)).await.unwrap()
    };
    assert_eq!(gate_a, GateOutcome::Pass { approval_id: id_a });
    assert_eq!(
        hub.db().read(|c| ua_store::approvals::approval_oauth_grant_fields(c, DEFAULT_ORG, id_a)).unwrap(),
        (Some(dig_a.clone()), Some(dig_a.clone()))
    );

    // 6. Grant B's own approval works independently.
    approve_row(&hub, id_b_fresh).await;
    let gate_b_ok = {
        let h = hub.clone();
        let c = caller_b.clone();
        let a = args.clone();
        hub.db().write_async(move |tx| approvals::gate(tx, h.cfg(), &c, TOOL, &a)).await.unwrap()
    };
    assert_eq!(gate_b_ok, GateOutcome::Pass { approval_id: id_b_fresh });
    assert_eq!(
        hub.db()
            .read(|c| ua_store::approvals::approval_oauth_grant_fields(c, DEFAULT_ORG, id_b_fresh))
            .unwrap(),
        (Some(dig_b.clone()), Some(dig_b.clone()))
    );

    // 7. Denial isolation: denying Grant A does not block Grant B on the same payload.
    let deny_args = json!({ "title": "grant-specific denial" });
    let pending_a_deny = {
        let h = hub.clone();
        let c = caller_a.clone();
        let a = deny_args.clone();
        hub.db().write_async(move |tx| approvals::request(tx, h.cfg(), &c, TOOL, &a)).await.unwrap()
    };
    let RequestState::Pending { approval_id: deny_id_a } = pending_a_deny else {
        panic!("expected pending");
    };
    deny_row(&hub, deny_id_a).await;

    let gate_a_denied = {
        let h = hub.clone();
        let c = caller_a.clone();
        let a = deny_args.clone();
        hub.db().write_async(move |tx| approvals::gate(tx, h.cfg(), &c, TOOL, &a)).await.unwrap()
    };
    assert!(matches!(gate_a_denied, GateOutcome::Denied { approval_id, .. } if approval_id == deny_id_a));

    let gate_b_unaffected = {
        let h = hub.clone();
        let c = caller_b.clone();
        let a = deny_args.clone();
        hub.db().write_async(move |tx| approvals::gate(tx, h.cfg(), &c, TOOL, &a)).await.unwrap()
    };
    assert!(
        matches!(gate_b_unaffected, GateOutcome::Pending { approval_id } if approval_id != deny_id_a),
        "denying grant A must not deny grant B"
    );
}

#[tokio::test]
async fn legacy_old_store_null_grant_rows_fail_closed_for_oauth_and_stay_usable_for_non_oauth() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("ua.db");

    // 1. Open an old store containing the exact registration prefix right before `approvals.v10.oauth_grant_binding`.
    let old_parts: Vec<_> = ua_tools::schema_parts()
        .into_iter()
        .take_while(|p| p.name != ua_store::approvals::OAUTH_GRANT_BINDING_SCHEMA.name)
        .collect();
    let old_db = Db::open(&db_path, &old_parts).unwrap();
    let now = ua_core::time::now();
    let agent_id = "0190a5b2-0000-7000-8000-0000000009b2".to_string();
    old_db
        .write(|tx| {
            tx.execute(
                "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) \
                 VALUES (?1, ?2, ?3, ?3, ?4)",
                params![DEFAULT_ORG, AGENT, now, agent_id],
            )?;
            Ok(())
        })
        .unwrap();

    let approved_args = json!({ "title": "legacy approved one-shot" });
    let pending_args = json!({ "title": "legacy pending one-shot" });
    let approved_canon = approvals::canonical_payload(&approved_args);
    let pending_canon = approvals::canonical_payload(&pending_args);

    let (legacy_approved_id, legacy_pending_id, legacy_pass_id): (i64, i64, i64) = old_db
        .write(|tx| {
            tx.execute(
                "INSERT INTO approvals (org_id, tool, payload, requested_by, requested_by_kind, requested_by_id, \
                 status, resolved_by, resolved_at, created_at, updated_at) \
                 VALUES (?1, ?2, ?3, ?4, 'agent', ?5, 'approved', 'operator', ?6, ?6, ?6)",
                params![DEFAULT_ORG, TOOL, approved_canon, AGENT, agent_id, now],
            )?;
            let app_id = tx.last_insert_rowid();
            tx.execute(
                "INSERT INTO approvals (org_id, tool, payload, requested_by, requested_by_kind, requested_by_id, \
                 status, created_at, updated_at) \
                 VALUES (?1, ?2, ?3, ?4, 'agent', ?5, 'pending', ?6, ?6)",
                params![DEFAULT_ORG, TOOL, pending_canon, AGENT, agent_id, now],
            )?;
            let pend_id = tx.last_insert_rowid();
            // Also seed a legacy reusable session pass with no OAuth grant recorded.
            tx.execute(
                "INSERT INTO approvals (org_id, tool, payload, requested_by, requested_by_kind, requested_by_id, \
                 status, resolved_by, resolved_at, created_at, updated_at) \
                 VALUES (?1, 'task_claim', '{}', ?2, 'agent', ?3, 'approved', 'operator', ?4, ?4, ?4)",
                params![DEFAULT_ORG, AGENT, agent_id, now],
            )?;
            let pass_src_id = tx.last_insert_rowid();
            ua_store::approvals::mark_requested_reusable(tx, DEFAULT_ORG, pass_src_id, Some("mcp:legacy-sess-1"))?;
            let future = ua_core::time::format_ts(jiff::Timestamp::now() + jiff::SignedDuration::from_hours(4));
            let pass = ua_store::approvals::insert_pass(
                tx,
                &ua_store::approvals::NewApprovalPass {
                    org_id: DEFAULT_ORG,
                    source_approval_id: pass_src_id,
                    tool: "task_claim",
                    requester_kind: "agent",
                    requester_id: &agent_id,
                    requester_label: AGENT,
                    scope_kind: "session",
                    scope_session_key: Some("mcp:legacy-sess-1"),
                    scope_repo: None,
                    max_uses: 5,
                    created_at: &now,
                    expires_at: &future,
                    approved_by: "operator",
                    approved_by_kind: None,
                    approved_by_id: None,
                    approved_transport: "ui",
                    reason: None,
                },
            )?;
            Ok((app_id, pend_id, pass.id))
        })
        .unwrap();

    // 2. Apply full schema parts to the existing old store: `approvals.v10.oauth_grant_binding` is the
    //    first newly applied part, and legacy rows remain NULL (no backfill).
    let applied = old_db.apply_parts(&ua_tools::schema_parts()).unwrap();
    drop(old_db);
    assert_eq!(applied.first(), Some(&ua_store::approvals::OAUTH_GRANT_BINDING_SCHEMA.name));

    let mut cfg = Config::for_home(dir.path());
    cfg.db_path = Some(db_path.clone());
    cfg.human_identities = vec!["operator".into()];
    let hub = Hub::open(cfg).unwrap();
    assert!(
        hub.db().read(|c| ua_store::approvals::get_pass(c, DEFAULT_ORG, legacy_pass_id)).unwrap().is_some(),
        "existing legacy reusable pass row survives upgrade intact"
    );

    assert_eq!(
        hub.db()
            .read(|c| ua_store::approvals::approval_oauth_grant_fields(c, DEFAULT_ORG, legacy_approved_id))
            .unwrap(),
        (None, None)
    );
    assert_eq!(
        hub.db()
            .read(|c| ua_store::approvals::approval_oauth_grant_fields(c, DEFAULT_ORG, legacy_pending_id))
            .unwrap(),
        (None, None)
    );

    // CHECK constraint rejects malformed digest values.
    let bad_check = hub.db().write(|tx| {
        tx.execute(
            "UPDATE approvals SET requested_by_oauth_grant_digest = 'not-64-hex' WHERE org_id = ?1 AND id = ?2",
            params![DEFAULT_ORG, legacy_pending_id],
        )?;
        Ok(())
    });
    assert!(bad_check.is_err(), "CHECK constraint must reject non-64-hex digest");

    // 3. OAuth caller FAILS CLOSED on legacy NULL approved and pending rows (carried directly on `Caller`).
    let caller = agent_caller(&agent_id);
    let caller_a = oauth_agent_caller(&agent_id, "fam-legacy-check", DCR_CLIENT_ID);
    let dig_a = oauth_grant_digest(DEFAULT_ORG, "fam-legacy-check");

    let oauth_peek_approved = hub
        .db()
        .read(|c| {
            peek_for_grant(
                c,
                hub.cfg(),
                DEFAULT_ORG,
                (AGENT, Some("agent"), Some(agent_id.as_str())),
                Some(&dig_a),
                TOOL,
                &approved_args,
            )
        })
        .unwrap();
    assert_eq!(oauth_peek_approved, None, "OAuth caller must not see legacy NULL approved row");

    let gate_res_approved = {
        let h = hub.clone();
        let c = caller_a.clone();
        let a = approved_args.clone();
        hub.db().write_async(move |tx| approvals::gate(tx, h.cfg(), &c, TOOL, &a)).await.unwrap()
    };
    let GateOutcome::Pending { approval_id: fresh_id } = gate_res_approved else {
        panic!("OAuth caller must fail closed on legacy NULL approved row");
    };
    assert_ne!(fresh_id, legacy_approved_id);
    assert_eq!(
        hub.db().read(|c| approvals::get(c, DEFAULT_ORG, legacy_approved_id)).unwrap().status,
        "approved",
        "legacy NULL approved row must stay untouched for non-OAuth callers"
    );

    let oauth_gate_pending = {
        let h = hub.clone();
        let c = caller_a.clone();
        let a = pending_args.clone();
        hub.db().write_async(move |tx| approvals::gate(tx, h.cfg(), &c, TOOL, &a)).await.unwrap()
    };
    assert!(
        matches!(oauth_gate_pending, GateOutcome::Pending { approval_id } if approval_id != legacy_pending_id),
        "OAuth caller must not reuse legacy NULL pending row"
    );

    // 4. Non-OAuth caller still sees and consumes the legacy NULL approved row and reuses the legacy NULL pending row.
    let non_oauth_peek = hub
        .db()
        .read(|c| {
            peek(
                c,
                hub.cfg(),
                DEFAULT_ORG,
                (AGENT, Some("agent"), Some(agent_id.as_str())),
                TOOL,
                &approved_args,
            )
        })
        .unwrap();
    assert_eq!(non_oauth_peek, Some(RequestState::Approved { approval_id: legacy_approved_id }));

    let non_oauth_gate = {
        let h = hub.clone();
        let c = caller.clone();
        let a = approved_args.clone();
        hub.db().write_async(move |tx| approvals::gate(tx, h.cfg(), &c, TOOL, &a)).await.unwrap()
    };
    assert_eq!(non_oauth_gate, GateOutcome::Pass { approval_id: legacy_approved_id });
    assert_eq!(
        hub.db()
            .read(|c| ua_store::approvals::approval_oauth_grant_fields(c, DEFAULT_ORG, legacy_approved_id))
            .unwrap(),
        (None, None)
    );

    let non_oauth_pending = {
        let h = hub.clone();
        let c = caller.clone();
        let a = pending_args.clone();
        hub.db().write_async(move |tx| approvals::gate(tx, h.cfg(), &c, TOOL, &a)).await.unwrap()
    };
    assert_eq!(non_oauth_pending, GateOutcome::Pending { approval_id: legacy_pending_id });
}

#[tokio::test]
async fn ledger_provenance_stamps_dcr_and_cimd_ids_in_clear_and_preserves_actor_and_export() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(dir.path());
    cfg.human_identities = vec!["operator".into()];
    let hub = Hub::open(cfg).unwrap();
    let agent_id = register_agent(&hub);
    let caller = agent_caller(&agent_id);
    let actor = LedgerActor::of(&caller);

    let dcr_ctx = OAuthCallContext::new(DEFAULT_ORG, AGENT, "fam-dcr-1", DCR_CLIENT_ID).unwrap();
    let cimd_ctx = OAuthCallContext::new(DEFAULT_ORG, AGENT, "fam-cimd-2", CIMD_CLIENT_ID).unwrap();
    let bad_client_ctx =
        OAuthCallContext::new(DEFAULT_ORG, AGENT, "fam-bad-3", "Invalid Client Name").unwrap();
    let prov = CallerProvenance::new(ProvenanceSource::McpClientInfo, "my-client", Some("1.0"), None);

    // Park -> approve -> consume for BOTH DCR and CIMD clients via Registry::call
    // WITHOUT manually calling `scope_grant_attribution` — proving `Registry` seeds
    // `WriteTx` ledger provenance directly from `Caller.oauth`.
    let reg = builtin_registry();
    let mut cfg_reg = Config::for_home(dir.path());
    cfg_reg.db_path = Some(dir.path().join("ua-reg.db"));
    cfg_reg.human_identities = vec!["operator".into()];
    cfg_reg.approval_tools = vec![TOOL.into()];
    let hub_reg = Hub::open(cfg_reg).unwrap();
    let reg_agent_id = register_agent(&hub_reg);
    for (grant_id, client_id, title) in
        [("fam-dcr-1", DCR_CLIENT_ID, "dcr-op"), ("fam-cimd-2", CIMD_CLIENT_ID, "cimd-op")]
    {
        let args = json!({ "title": title });
        let oa_caller = oauth_agent_caller(&reg_agent_id, grant_id, client_id);
        let err = reg.call(&hub_reg, &oa_caller, TOOL, args.clone()).await.unwrap_err();
        let ua_core::UaError::ApprovalRequired { approval_id, .. } = err else {
            panic!("expected ApprovalRequired from Registry::call");
        };
        approve_row(&hub_reg, approval_id).await;
        let ok = reg.call(&hub_reg, &oa_caller, TOOL, args).await.unwrap();
        assert!(ok.get("id").is_some(), "expected task creation result");
    }
    let reg_rows: Vec<(String, Value)> = hub_reg
        .db()
        .read(|c| {
            let mut stmt = c.prepare(
                "SELECT channel, payload FROM event_log \
                 WHERE channel IN ('agent.approval.requested', 'agent.approval.consumed') ORDER BY seq ASC",
            )?;
            Ok(stmt
                .query_map([], |r| {
                    let ch: String = r.get(0)?;
                    let p: String = r.get(1)?;
                    Ok((ch, serde_json::from_str::<Value>(&p).unwrap()))
                })?
                .collect::<Result<Vec<_>, _>>()?)
        })
        .unwrap();
    assert_eq!(reg_rows.len(), 4);
    assert!(
        reg_rows.iter().all(|(_, p)| p.get("oauth_grant_id").is_some() && p.get("oauth_client_id").is_some())
    );

    // Park -> approve -> consume for BOTH DCR and CIMD clients on the bundle-export hub.
    for (ctx, grant_id, client_id, title) in [
        (&dcr_ctx, "fam-dcr-1", DCR_CLIENT_ID, "dcr-op"),
        (&cimd_ctx, "fam-cimd-2", CIMD_CLIENT_ID, "cimd-op"),
    ] {
        let args = json!({ "title": title });
        let oa_caller = oauth_agent_caller(&agent_id, grant_id, client_id);
        let parked = scope_actor(
            actor.clone(),
            scope_grant_attribution(
                Some(ctx.clone()),
                approvals::with_caller_provenance(prov.clone(), async {
                    let h = hub.clone();
                    let c = oa_caller.clone();
                    let a = args.clone();
                    hub.db().write_async(move |tx| approvals::gate(tx, h.cfg(), &c, TOOL, &a)).await
                }),
            ),
        )
        .await
        .unwrap();
        let GateOutcome::Pending { approval_id } = parked else { panic!("expected pending") };
        approve_row(&hub, approval_id).await;
        let consumed = scope_actor(
            actor.clone(),
            scope_grant_attribution(
                Some(ctx.clone()),
                approvals::with_caller_provenance(prov.clone(), async {
                    let h = hub.clone();
                    let c = oa_caller.clone();
                    let a = args.clone();
                    hub.db().write_async(move |tx| approvals::gate(tx, h.cfg(), &c, TOOL, &a)).await
                }),
            ),
        )
        .await
        .unwrap();
        assert_eq!(consumed, GateOutcome::Pass { approval_id });
    }

    // Invalid client_id (free text with spaces) is NOT stamped onto the ledger event (only valid grant_id is).
    let bad_caller = oauth_agent_caller(&agent_id, "fam-bad-3", "Invalid Client Name");
    let _ = scope_actor(
        actor.clone(),
        scope_grant_attribution(Some(bad_client_ctx), async {
            let h = hub.clone();
            let c = bad_caller.clone();
            hub.db()
                .write_async(move |tx| approvals::gate(tx, h.cfg(), &c, TOOL, &json!({ "title": "bad-cid" })))
                .await
        }),
    )
    .await
    .unwrap();

    // Writer attempting to pre-supply `oauth_grant_id` or `oauth_client_id` on a hub channel is refused.
    let spoof_err = hub
        .db()
        .write(|tx| {
            ledger::append(
                tx,
                EventInput::new(
                    DEFAULT_ORG,
                    "agent.approval.requested",
                    json!({ "oauth_client_id": "spoofed" }),
                )
                .by(AGENT),
            )
        })
        .unwrap_err();
    assert_eq!(spoof_err.reason_code(), Some("oauth_provenance_reserved"));

    // Verify stamped rows in event_log: actor object shape unchanged (3 keys) + exact oauth ids.
    let rows: Vec<(String, Value)> = hub
        .db()
        .read(|c| {
            let mut stmt = c.prepare(
                "SELECT channel, payload FROM event_log \
                 WHERE channel IN ('agent.approval.requested', 'agent.approval.consumed') ORDER BY seq ASC",
            )?;
            Ok(stmt
                .query_map([], |r| {
                    let ch: String = r.get(0)?;
                    let p: String = r.get(1)?;
                    Ok((ch, serde_json::from_str::<Value>(&p).unwrap()))
                })?
                .collect::<Result<Vec<_>, _>>()?)
        })
        .unwrap();

    let mut saw_dcr_req = false;
    let mut saw_dcr_cons = false;
    let mut saw_cimd_req = false;
    let mut saw_cimd_cons = false;
    let mut saw_bad_client_omitted = false;
    for (ch, p) in &rows {
        let act = p["actor"].as_object().expect("actor must remain a 3-key object");
        assert_eq!(act.len(), 3, "actor shape must be unchanged: {p}");
        assert_eq!(act["org_id"], DEFAULT_ORG);
        assert_eq!(act["kind"], "agent");
        assert_eq!(act["id"], agent_id);
        match (ch.as_str(), p.get("oauth_grant_id").and_then(Value::as_str)) {
            ("agent.approval.requested", Some("fam-dcr-1")) => {
                assert_eq!(p["oauth_client_id"], DCR_CLIENT_ID);
                saw_dcr_req = true;
            }
            ("agent.approval.consumed", Some("fam-dcr-1")) => {
                assert_eq!(p["oauth_client_id"], DCR_CLIENT_ID);
                saw_dcr_cons = true;
            }
            ("agent.approval.requested", Some("fam-cimd-2")) => {
                assert_eq!(p["oauth_client_id"], CIMD_CLIENT_ID);
                saw_cimd_req = true;
            }
            ("agent.approval.consumed", Some("fam-cimd-2")) => {
                assert_eq!(p["oauth_client_id"], CIMD_CLIENT_ID);
                saw_cimd_cons = true;
            }
            ("agent.approval.requested", Some("fam-bad-3")) => {
                assert!(
                    p.get("oauth_client_id").is_none(),
                    "invalid free-text client_id must never be stamped: {p}"
                );
                saw_bad_client_omitted = true;
            }
            _ => {}
        }
    }
    assert!(
        saw_dcr_req && saw_dcr_cons && saw_cimd_req && saw_cimd_cons && saw_bad_client_omitted,
        "missing expected stamped rows: {rows:?}"
    );

    // Export BOTH Hub (v4 & v5) and Org (v5) bundles and prove DCR + CIMD rows stay in clear (zero unlisted_payload stubs).
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let cp_id = write_hub_checkpoint(&hub, &sk, "k-oauth-s2", "cp-oauth-s2");

    for fmt in [BundleExportFormat::V4, BundleExportFormat::V5] {
        let out_dir = dir.path().join(format!("bundle-{fmt:?}"));
        let export = hub
            .db()
            .read(|c| {
                export_bundle(
                    c,
                    &out_dir,
                    &ExportBundleOptions {
                        checkpoint_id: cp_id.clone(),
                        format: fmt,
                        ..ExportBundleOptions::default()
                    },
                )
            })
            .unwrap();
        assert!(export.manifest.counts.events >= 5);
        let events_jsonl = std::fs::read_to_string(out_dir.join("ledger/events.jsonl")).unwrap();
        let exported: Vec<Value> = events_jsonl
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let mut clear_dcr = 0usize;
        let mut clear_cimd = 0usize;
        for ev in &exported {
            let ch = ev["channel"].as_str().unwrap_or("");
            if ch == "agent.approval.requested" || ch == "agent.approval.consumed" {
                assert!(
                    !ev.get("redacted").and_then(Value::as_bool).unwrap_or(false),
                    "approval row must export in clear ({fmt:?}): {ev}"
                );
                let payload_val: Value =
                    serde_json::from_str(ev["payload"].as_str().expect("clear payload string")).unwrap();
                let cid = payload_val.get("oauth_client_id").and_then(Value::as_str);
                if cid == Some(DCR_CLIENT_ID) {
                    clear_dcr += 1;
                } else if cid == Some(CIMD_CLIENT_ID) {
                    clear_cimd += 1;
                }
            }
        }
        assert_eq!(clear_dcr, 2, "expected DCR requested+consumed in clear ({fmt:?})");
        assert_eq!(clear_cimd, 2, "expected CIMD requested+consumed in clear ({fmt:?})");
    }

    // Org-class bundle export also keeps both DCR and CIMD approval rows in clear.
    let org_bundle = hub
        .db()
        .read(|c| {
            export_org_bundle_in_memory(
                c,
                &OrgBundleExportOptions {
                    org_id: DEFAULT_ORG.into(),
                    exported_at: ua_core::time::now(),
                    format: BundleExportFormat::V5,
                    ..OrgBundleExportOptions::default()
                },
            )
        })
        .unwrap();
    let org_jsonl = org_bundle.files.get("ledger/events.jsonl").expect("org events.jsonl");
    let mut org_clear_dcr = 0usize;
    let mut org_clear_cimd = 0usize;
    for line in org_jsonl.lines().filter(|l| !l.trim().is_empty()) {
        let ev: Value = serde_json::from_str(line).unwrap();
        let ch = ev["channel"].as_str().unwrap_or("");
        if ch == "agent.approval.requested" || ch == "agent.approval.consumed" {
            assert!(
                !ev.get("redacted").and_then(Value::as_bool).unwrap_or(false),
                "org bundle approval row must export in clear: {ev}"
            );
            let payload_val: Value =
                serde_json::from_str(ev["payload"].as_str().expect("clear org payload string")).unwrap();
            match payload_val.get("oauth_client_id").and_then(Value::as_str) {
                Some(DCR_CLIENT_ID) => org_clear_dcr += 1,
                Some(CIMD_CLIENT_ID) => org_clear_cimd += 1,
                _ => {}
            }
        }
    }
    assert_eq!(org_clear_dcr, 2);
    assert_eq!(org_clear_cimd, 2);
}

#[tokio::test]
async fn oauth_caller_without_valid_grant_digest_fails_closed_at_gate_and_registry() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(dir.path());
    cfg.human_identities = vec!["operator".into()];
    cfg.approval_tools = vec![TOOL.into()];
    let hub = Hub::open(cfg).unwrap();
    let agent_id = register_agent(&hub);

    // Seed a legacy NULL-digest approved pass for the agent.
    let args = json!({ "title": "must-never-bypass-on-missing-digest" });
    let canon = approvals::canonical_payload(&args);
    let now = ua_core::time::now();
    let legacy_id: i64 = hub
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO approvals (org_id, tool, payload, requested_by, requested_by_kind, requested_by_id, \
                 status, resolved_by, resolved_at, created_at, updated_at) \
                 VALUES (?1, ?2, ?3, ?4, 'agent', ?5, 'approved', 'operator', ?6, ?6, ?6)",
                params![DEFAULT_ORG, TOOL, canon, AGENT, agent_id, now],
            )?;
            Ok(tx.last_insert_rowid())
        })
        .unwrap();

    let reg = builtin_registry();
    let invalid_cases = [
        CallerOAuth {
            grant_id: "fam-missing".into(),
            grant_digest: "".into(),
            client_id: DCR_CLIENT_ID.into(),
        },
        CallerOAuth {
            grant_id: "fam-short".into(),
            grant_digest: "deadbeef".into(),
            client_id: DCR_CLIENT_ID.into(),
        },
        CallerOAuth { grant_id: "   ".into(), grant_digest: "a".repeat(64), client_id: DCR_CLIENT_ID.into() },
    ];

    for bad in invalid_cases {
        let mut caller_under_test = agent_caller(&agent_id);
        caller_under_test.oauth = Some(Box::new(bad));

        // 1. Direct approval gate refuses fail-closed (`oauth_grant_missing`), never matching NULL.
        let h = hub.clone();
        let c = caller_under_test.clone();
        let a = args.clone();
        let gate_err =
            hub.db().write_async(move |tx| approvals::gate(tx, h.cfg(), &c, TOOL, &a)).await.unwrap_err();
        assert_eq!(gate_err.reason_code(), Some("oauth_grant_missing"));

        // 2. Approval request refuses fail-closed.
        let h = hub.clone();
        let c = caller_under_test.clone();
        let a = args.clone();
        let req_err = hub
            .db()
            .write_async(move |tx| approvals::request_with_options(tx, h.cfg(), &c, TOOL, &a, false))
            .await
            .unwrap_err();
        assert_eq!(req_err.reason_code(), Some("oauth_grant_missing"));

        // 3. Registry::call and Registry::approval_request refuse before policy/approval.
        let reg_err = reg.call(&hub, &caller_under_test, TOOL, args.clone()).await.unwrap_err();
        assert_eq!(reg_err.reason_code(), Some("oauth_grant_missing"));

        let pre_err = reg.approval_request(&hub, &caller_under_test, TOOL, args.clone()).await.unwrap_err();
        assert_eq!(pre_err.reason_code(), Some("oauth_grant_missing"));
    }

    // Mismatched digest vs grant_id also fails closed at Registry::call.
    let mut mismatch_caller = agent_caller(&agent_id);
    mismatch_caller.oauth = Some(Box::new(CallerOAuth {
        grant_id: "fam-real".into(),
        grant_digest: oauth_grant_digest(DEFAULT_ORG, "fam-other"),
        client_id: DCR_CLIENT_ID.into(),
    }));
    let mis_err = reg.call(&hub, &mismatch_caller, TOOL, args.clone()).await.unwrap_err();
    assert_eq!(mis_err.reason_code(), Some("oauth_grant_missing"));

    // Legacy NULL pass remains completely untouched (`approved`).
    assert_eq!(hub.db().read(|c| approvals::get(c, DEFAULT_ORG, legacy_id)).unwrap().status, "approved");
}

/// A call by a caller without OAuth, made inside another caller's OAuth scope,
/// writes its events without that grant.
#[tokio::test]
async fn a_non_oauth_call_nested_in_an_oauth_scope_gets_no_grant_attribution() {
    let dir = tempfile::tempdir().unwrap();
    let hub = Hub::open(Config::for_home(dir.path())).unwrap();
    let agent_id = register_agent(&hub);
    let reg = builtin_registry();
    let grant = OAuthCallContext::new(DEFAULT_ORG, AGENT, "fam-dcr-1", DCR_CLIENT_ID).unwrap();
    let events_of = |title: &str| -> Vec<Value> {
        let like = format!("%{title}%");
        hub.db()
            .read(|c| {
                let mut stmt = c.prepare("SELECT payload FROM event_log WHERE payload LIKE ?1")?;
                Ok(stmt.query_map([like], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?)
            })
            .unwrap()
            .iter()
            .map(|p| serde_json::from_str(p).unwrap())
            .collect()
    };

    for (caller, title, stamped) in [
        (agent_caller(&agent_id), "nested-without-grant", false),
        (oauth_agent_caller(&agent_id, "fam-cimd-2", CIMD_CLIENT_ID), "nested-own-grant", true),
    ] {
        scope_grant_attribution(
            Some(grant.clone()),
            reg.call(&hub, &caller, TOOL, json!({ "title": title })),
        )
        .await
        .unwrap();
        let events = events_of(title);
        assert!(!events.is_empty(), "{title}: the call must write an event");
        for e in events {
            if stamped {
                assert_eq!(e["oauth_grant_id"], "fam-cimd-2", "{e}");
                assert_eq!(e["oauth_client_id"], CIMD_CLIENT_ID, "{e}");
            } else {
                assert!(e.get("oauth_grant_id").is_none() && e.get("oauth_client_id").is_none(), "{e}");
            }
        }
    }
}
