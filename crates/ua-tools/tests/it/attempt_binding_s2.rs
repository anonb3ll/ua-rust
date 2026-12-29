//! End-to-end run-attempt provenance binding (`#3397` S2, R5/R6/R7,
//! `docs/artifact-policy-attempt-binding.md` T1, T7(a), T8, T9, T11, T12),
//! admission-vs-gate policy snapshot race closure, and `#3433` Q2
//! `git_merge_task` `notify_pending` on `policy_changed`.

use std::path::Path;
use std::process::Command;

use ed25519_dalek::{Signer, SigningKey};
use rusqlite::OptionalExtension;
use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, Profile, identity::Transport};
use ua_store::evidence::{
    Checkpoint, CheckpointClass, TrustAnchor, checkpoint_attach, checkpoint_write, key_add,
};
use ua_store::evidence_bundle::{
    ATTESTATION_DSSE_FILE, BundleCheckpointFile, BundleExportFormat, BundleManifest, BundleVerifyTrust,
    DSSE_PAYLOAD_TYPE_IN_TOTO, ExportBundleOptions, MAX_BUNDLE_FILE_BYTES, MAX_BUNDLE_TOTAL_BYTES,
    OrgBundleExportOptions, TraceResult, build_v4_attestation_statement, default_predicate_type_for_format,
    export_bundle, export_org_bundle_in_memory, is_jcs_bundle_format, serialize_bundle_json, sha256_hex,
    sign_dsse_ed25519, snapshot_checkpoint, to_jcs_bytes, verify_bundle_dir, verify_bundle_dir_with_options,
};
use ua_tools::families::dispatch::reap_expired_leases;
use ua_tools::{Hub, builtin_registry};

fn git(dir: &Path, args: &[&str]) -> String {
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

fn init_repo(dir: &Path) {
    git(dir, &["init", "-b", "main"]);
    std::fs::write(dir.join("README.md"), "hello\n").unwrap();
    git(dir, &["add", "README.md"]);
    git(dir, &["commit", "-m", "chore: init"]);
}

fn operator_caller() -> Caller {
    let mut c = Caller::local("operator", Transport::Http);
    c.kind = ActorKind::Human;
    c.profile = Profile::Coordinator;
    c
}

fn agent_caller(label: &str) -> Caller {
    let mut c = Caller::local(label, Transport::Mcp);
    c.kind = ActorKind::Agent;
    c.profile = Profile::Developer;
    c
}

fn sign_hex_digest(sk: &SigningKey, digest_hex: &str) -> String {
    let bytes: [u8; 32] = hex::decode(digest_hex).unwrap().try_into().unwrap();
    hex::encode(sk.sign(&bytes).to_bytes())
}

fn write_signed_hub_checkpoint(hub: &Hub, sk: &SigningKey, key_id: &str, cp_id: &str) -> String {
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

fn sign_bundle_offline(dir: &Path, sk: &SigningKey, key_id: &str) {
    let cp_path = dir.join("ledger/checkpoint.json");
    let mut cp_file: BundleCheckpointFile =
        serde_json::from_slice(&std::fs::read(&cp_path).unwrap()).unwrap();
    let manifest_path = dir.join("manifest.json");
    let mut manifest: BundleManifest =
        serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();

    let cp_digest = cp_file.checkpoint.digest();
    cp_file.digest = cp_digest.clone();
    cp_file.signature = Some(sign_hex_digest(sk, &cp_digest));
    let cp_bytes = serialize_bundle_json(&cp_file, &manifest.format).unwrap();
    std::fs::write(&cp_path, &cp_bytes).unwrap();
    manifest.files.insert("ledger/checkpoint.json".into(), sha256_hex(&cp_bytes));
    manifest.digest = manifest.recompute_digest().unwrap();
    let manifest_bytes = serialize_bundle_json(&manifest, &manifest.format).unwrap();
    std::fs::write(&manifest_path, &manifest_bytes).unwrap();

    if is_jcs_bundle_format(&manifest.format) {
        let pred = default_predicate_type_for_format(&manifest.format);
        let stmt = build_v4_attestation_statement(&manifest, &manifest_bytes, &cp_file, pred).unwrap();
        let env = sign_dsse_ed25519(sk, key_id, DSSE_PAYLOAD_TYPE_IN_TOTO, &to_jcs_bytes(&stmt).unwrap());
        std::fs::write(dir.join(ATTESTATION_DSSE_FILE), to_jcs_bytes(&env).unwrap()).unwrap();
    }
}

fn materialize_inline(dir: &Path, files: &std::collections::BTreeMap<String, String>) {
    for (rel, body) in files {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body.as_bytes()).unwrap();
    }
}

fn trust_for(key_id: &str, sk: &SigningKey) -> BundleVerifyTrust {
    BundleVerifyTrust::from_anchor(TrustAnchor {
        key_id: key_id.into(),
        public_key: hex::encode(sk.verifying_key().to_bytes()),
    })
}

async fn gated_call(
    reg: &ua_tools::Registry,
    hub: &Hub,
    who: &Caller,
    op: &Caller,
    tool: &str,
    args: Value,
) -> Value {
    match reg.call(hub, who, tool, args.clone()).await {
        Ok(v) => v,
        Err(ua_core::UaError::ApprovalRequired { approval_id, .. }) => {
            reg.call(hub, op, "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
                .await
                .unwrap();
            reg.call(hub, who, tool, args).await.unwrap()
        }
        Err(e) => panic!("{tool} failed unexpectedly: {e}"),
    }
}

fn setup_hub(tmp: &Path, policy_body: &str) -> (Hub, ua_tools::Registry, std::path::PathBuf) {
    let ws = tmp.join("repo");
    std::fs::create_dir_all(&ws).unwrap();
    init_repo(&ws);
    let policy_path = tmp.join("policy.yaml");
    std::fs::write(&policy_path, policy_body).unwrap();
    let mut cfg = Config::for_home(tmp);
    cfg.workspace = Some(ws);
    cfg.policy_file = Some(policy_path.clone());
    cfg.human_identities = vec!["operator".into()];
    cfg.profiles.insert("operator".into(), "coordinator".into());
    cfg.profiles.insert("builder-1".into(), "developer".into());
    cfg.profiles.insert("lead-1".into(), "coordinator".into());
    let hub = Hub::in_memory(cfg).unwrap();
    ua_tools::people::bootstrap(&hub).unwrap();
    let reg = builtin_registry();
    (hub, reg, policy_path)
}

/// T1 + T8 + T9 end-to-end:
/// - Policy captured at rev 1, task dispatched (attempt 1 -> expired -> resumed attempt 2 / fence 2).
/// - `deliverable_revise` binds `live_run` (attempt 2, fence 2).
/// - Policy later edited and captured as rev 2 (after merge).
/// - `policy_authorization_record` + `git_merge_task` carry `(run_id, attempt=2, fence=2, carried_from_revision)`.
/// - Exported hub `v5` bundle passes `--require-proven-match` (exit `0`, BOTH `policy_trace` and `attempt_trace` = `proven-match`).
/// - Exported org `v5` bundle passes `attempt_trace == proven-match` offline while capping `policy_trace` at `hub-assertion`.
#[tokio::test]
async fn t1_t8_t9_two_attempt_resumed_run_proves_hub_and_org_v5_offline() {
    let tmp = tempfile::tempdir().unwrap();
    let policy_v1 = "version: 1\nenabled: true\nrules:\n  - name: allow_all\n    type: tool\n    tool: \"*\"\n    action: allow\n";
    let (hub, reg, policy_path) = setup_hub(tmp.path(), policy_v1);
    let op = operator_caller();
    let dev = agent_caller("builder-1");
    let lead = agent_caller("lead-1");

    reg.call(&hub, &op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" }))
        .await
        .unwrap();
    reg.call(
        &hub,
        &op,
        "coordination_manage",
        json!({ "action": "project_repo_bind", "params": { "project": "default", "repo": "acme/widget" } }),
    )
    .await
    .unwrap();

    // Create task and dispatch attempt 1, expire lease, reap, resume attempt 2 (fence 2).
    let t = reg.call(&hub, &op, "task_add", json!({ "title": "build widget" })).await.unwrap();
    let task_id = t["id"].as_i64().unwrap();
    let d1 = gated_call(
        &reg,
        &hub,
        &dev,
        &op,
        "dispatch_task",
        json!({ "task_id": task_id, "agent": "builder-1" }),
    )
    .await;
    let run_id = d1["run_id"].as_str().unwrap().to_string();
    assert_eq!(d1["fence"], 1);

    let rid_sql = run_id.clone();
    hub.db()
        .write(move |tx| {
            tx.execute(
                "UPDATE dispatch_runs SET lease_expires_at = '2000-01-01T00:00:00+00:00' WHERE run_id = ?1",
                [rid_sql],
            )?;
            Ok(())
        })
        .unwrap();
    reap_expired_leases(&hub).unwrap();
    let d2 = gated_call(&reg, &hub, &dev, &op, "dispatch_resume", json!({ "run_id": run_id })).await;
    assert_eq!(d2["fence"], 2);

    // Create worktree commit and revise deliverable against live attempt 2 / fence 2.
    let wt_rel = format!(".worktrees/task-{task_id}");
    let branch = format!("task-{task_id}");
    reg.call(&hub, &dev, "git_worktree_add", json!({ "path": wt_rel, "branch": branch })).await.unwrap();
    let wt = tmp.path().join("repo").join(&wt_rel);
    std::fs::write(wt.join("widget.txt"), "v1\n").unwrap();
    git(&wt, &["add", "widget.txt"]);
    git(&wt, &["commit", "-m", "feat: widget"]);
    let head = git(&wt, &["rev-parse", "HEAD"]);
    hub.db()
        .write(move |tx| {
            tx.execute(
                "UPDATE tasks SET branch = ?1, worktree_path = ?2 WHERE id = ?3",
                (&branch, &wt_rel, task_id),
            )?;
            Ok(())
        })
        .unwrap();

    let deliv = reg
        .call(&hub, &dev, "deliverable_create", json!({ "task_id": task_id, "title": "widget" }))
        .await
        .unwrap();
    let deliv_id = deliv["deliverable"]["id"].as_i64().unwrap();
    let rev = reg
        .call(
            &hub,
            &dev,
            "deliverable_revise",
            json!({ "deliverable_id": deliv_id, "commit": head, "summary": "attempt 2", "run_id": run_id }),
        )
        .await
        .unwrap();
    let rev_id = rev["revision"]["id"].as_i64().unwrap();

    // Record authorization while the task is open (automatically carries attempt 2 / fence 2 from revision).
    let authz = reg
        .call(
            &hub,
            &op,
            "policy_authorization_record",
            json!({ "repo": "acme/widget", "head_sha": head, "task_id": task_id, "policy_ref": "release-v1" }),
        )
        .await
        .unwrap();
    let authz_id = authz["authorization"]["id"].as_i64().unwrap();
    assert_eq!(authz["authorization"]["run_id"], run_id);
    assert_eq!(authz["authorization"]["attempt"], 2);
    assert_eq!(authz["authorization"]["fence"], 2);
    assert_eq!(authz["authorization"]["binding_origin"], "carried_from_revision");

    // Finish run cleanly (which also marks the task done) and merge.
    reg.call(
        &hub,
        &dev,
        "dispatch_report_self",
        json!({ "state": "finished", "run_id": run_id, "fence": 2, "evidence": head }),
    )
    .await
    .unwrap();
    let merged = reg
        .call(
            &hub,
            &lead,
            "git_merge_task",
            json!({ "task_id": task_id, "policy_authorization_id": authz_id }),
        )
        .await
        .unwrap();
    assert_eq!(merged["success"], true);

    // Edit policy to rev 2 AFTER merge (T1: historical provenance must stay rev 1 + attempt 2).
    std::fs::write(
        &policy_path,
        format!("{policy_v1}  - name: later_rule\n    type: tool\n    tool: noop\n    action: allow\n"),
    )
    .unwrap();
    reg.call(&hub, &op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" }))
        .await
        .unwrap();

    // Verify stored deliverable_revisions columns.
    let stored = hub
        .db()
        .read(move |c| ua_store::attempt_binding::revision_attempt_by_id(c, "default", rev_id))
        .unwrap()
        .expect("revision attempt binding stored");
    assert_eq!(stored.run_id, run_id);
    assert_eq!(stored.attempt, 2);
    assert_eq!(stored.fence, 2);
    assert_eq!(stored.binding_origin.as_str(), "live_run");

    // Export hub v5 + org v5, sign offline, verify independently.
    let sk = SigningKey::from_bytes(&[0x41; 32]);
    let key_id = "k-s2-e2e";
    let trust = trust_for(key_id, &sk);
    let cp_id = write_signed_hub_checkpoint(&hub, &sk, key_id, "cp-s2-e2e");

    let hub_dir = tempfile::tempdir().unwrap();
    hub.db()
        .read(|c| {
            export_bundle(
                c,
                hub_dir.path(),
                &ExportBundleOptions {
                    checkpoint_id: cp_id,
                    exported_at: ua_core::time::now(),
                    host: "test-hub".into(),
                    tool_version: "0.1.1".into(),
                    format: BundleExportFormat::V5,
                    ..ExportBundleOptions::default()
                },
            )?;
            Ok(())
        })
        .unwrap();
    sign_bundle_offline(hub_dir.path(), &sk, key_id);

    let hub_strict = verify_bundle_dir_with_options(
        hub_dir.path(),
        &trust,
        MAX_BUNDLE_FILE_BYTES,
        MAX_BUNDLE_TOTAL_BYTES,
        true,
    )
    .unwrap();
    assert!(hub_strict.ok && hub_strict.exit_code == 0, "hub v5 strict failed: {hub_strict:?}");
    let hub_pt = hub_strict.policy_trace.expect("policy_trace");
    let hub_at = hub_strict.attempt_trace.expect("attempt_trace");
    assert_eq!(hub_pt.result, TraceResult::ProvenMatch);
    assert_eq!(hub_pt.policy_revision, Some(1));
    assert_eq!(hub_at.result, TraceResult::ProvenMatch);
    assert!(hub_at.independently_verified);
    assert_eq!(hub_at.run_id.as_deref(), Some(run_id.as_str()));
    assert_eq!(hub_at.attempt, Some(2));
    assert_eq!(hub_at.fence, Some(2));

    // Org v5: proves attempt_trace offline while withholding policy document!
    let org_inline = hub
        .db()
        .read(|c| {
            export_org_bundle_in_memory(
                c,
                &OrgBundleExportOptions {
                    org_id: ua_core::DEFAULT_ORG.into(),
                    key_id: Some(key_id.into()),
                    exported_at: ua_core::time::now(),
                    host: "test-hub".into(),
                    tool_version: "0.1.1".into(),
                    format: BundleExportFormat::V5,
                    ..OrgBundleExportOptions::default()
                },
            )
        })
        .unwrap();
    let org_dir = tempfile::tempdir().unwrap();
    materialize_inline(org_dir.path(), &org_inline.files);
    sign_bundle_offline(org_dir.path(), &sk, key_id);
    let org_v = verify_bundle_dir(org_dir.path(), &trust).unwrap();
    assert!(org_v.ok && org_v.exit_code == 0, "org v5 verify failed: {org_v:?}");
    assert_eq!(org_v.policy_trace.as_ref().map(|p| p.result), Some(TraceResult::HubAssertion));
    let org_at = org_v.attempt_trace.expect("org attempt_trace");
    assert_eq!(org_at.result, TraceResult::ProvenMatch);
    assert!(org_at.independently_verified);
    assert_eq!(org_at.run_id.as_deref(), Some(run_id.as_str()));
    assert_eq!(org_at.attempt, Some(2));
    assert_eq!(org_at.fence, Some(2));
}

/// R5 provenance rules (T11, T12, wrong-task, and conflicting-attempt refusal):
/// - T11: non-operator citing an ended run on `deliverable_revise` is refused (`run_attempt_not_live`).
/// - Wrong-task `run_id` is refused (`run_attempt_mismatch`).
/// - T12: verified operator citing an ended run records `operator_cited`, which is NEVER
///   promoted to `carried_from_revision` across `policy_authorization_record` -> `git_merge_task`,
///   and verifies offline as `hub-assertion` (`operator_cited_attempt`, exit 2 strict).
/// - Conflicting explicit `run_id` on `git_merge_task` refuses before touching git (`run_attempt_mismatch`).
#[tokio::test]
async fn r5_provenance_t11_refuses_non_operator_ended_run_and_t12_never_promotes_operator_cited() {
    let tmp = tempfile::tempdir().unwrap();
    let policy_v1 = "version: 1\nenabled: true\nrules:\n  - name: allow_all\n    type: tool\n    tool: \"*\"\n    action: allow\n";
    let (hub, reg, _) = setup_hub(tmp.path(), policy_v1);
    let op = operator_caller();
    let dev = agent_caller("builder-1");
    let lead = agent_caller("lead-1");

    reg.call(&hub, &op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" }))
        .await
        .unwrap();
    reg.call(
        &hub,
        &op,
        "coordination_manage",
        json!({ "action": "project_repo_bind", "params": { "project": "default", "repo": "acme/widget" } }),
    )
    .await
    .unwrap();

    let t1 = reg.call(&hub, &op, "task_add", json!({ "title": "task one" })).await.unwrap()["id"]
        .as_i64()
        .unwrap();
    let t2 = reg.call(&hub, &op, "task_add", json!({ "title": "task two" })).await.unwrap()["id"]
        .as_i64()
        .unwrap();

    // Dispatch & finish run on t1 (reopen t1 to waiting_review so pre-merge authorization can be recorded),
    // and a live run on t2.
    let r1 =
        gated_call(&reg, &hub, &dev, &op, "dispatch_task", json!({ "task_id": t1, "agent": "builder-1" }))
            .await;
    let run1 = r1["run_id"].as_str().unwrap().to_string();
    reg.call(
        &hub,
        &dev,
        "dispatch_report_self",
        json!({ "state": "finished", "run_id": run1, "fence": 1, "evidence": "done" }),
    )
    .await
    .unwrap();
    reg.call(&hub, &op, "task_update", json!({ "id": t1, "status": "waiting_review" })).await.unwrap();
    reg.call(&hub, &dev, "task_claim", json!({ "id": t1 })).await.unwrap();

    let r2 =
        gated_call(&reg, &hub, &dev, &op, "dispatch_task", json!({ "task_id": t2, "agent": "builder-1" }))
            .await;
    let run2 = r2["run_id"].as_str().unwrap().to_string();

    let wt_rel = format!(".worktrees/task-{t1}");
    let branch = format!("task-{t1}");
    reg.call(&hub, &dev, "git_worktree_add", json!({ "path": wt_rel, "branch": branch })).await.unwrap();
    let wt = tmp.path().join("repo").join(&wt_rel);
    std::fs::write(wt.join("f.txt"), "hi\n").unwrap();
    git(&wt, &["add", "f.txt"]);
    git(&wt, &["commit", "-m", "feat: f"]);
    let head = git(&wt, &["rev-parse", "HEAD"]);
    hub.db()
        .write(move |tx| {
            tx.execute(
                "UPDATE tasks SET branch = ?1, worktree_path = ?2 WHERE id = ?3",
                (&branch, &wt_rel, t1),
            )?;
            Ok(())
        })
        .unwrap();

    let deliv_id = reg
        .call(&hub, &dev, "deliverable_create", json!({ "task_id": t1, "title": "f" }))
        .await
        .unwrap()["deliverable"]["id"]
        .as_i64()
        .unwrap();

    // T11: non-operator agent citing ended run1 -> refused (`run_attempt_not_live`).
    let err_t11 = reg
        .call(
            &hub,
            &dev,
            "deliverable_revise",
            json!({ "deliverable_id": deliv_id, "commit": head, "summary": "late", "run_id": run1 }),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&err_t11, ua_core::UaError::Denied { reason_code, .. } if reason_code == "run_attempt_not_live")
            || err_t11.to_string().contains("run_attempt_not_live"),
        "T11 expected run_attempt_not_live, got: {err_t11:?}"
    );

    // Wrong-task run2 cited on t1 -> refused (`run_attempt_mismatch`).
    let err_wrong = reg
        .call(
            &hub,
            &dev,
            "deliverable_revise",
            json!({ "deliverable_id": deliv_id, "commit": head, "summary": "wrong", "run_id": run2 }),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&err_wrong, ua_core::UaError::Denied { reason_code, .. } if reason_code == "run_attempt_mismatch")
            || err_wrong.to_string().contains("run_attempt_mismatch"),
        "expected run_attempt_mismatch for wrong-task run, got: {err_wrong:?}"
    );

    // T12: verified operator citing ended run1 succeeds with `operator_cited`.
    let rev = reg
        .call(
            &hub,
            &op,
            "deliverable_revise",
            json!({ "deliverable_id": deliv_id, "commit": head, "summary": "op backlink", "run_id": run1 }),
        )
        .await
        .unwrap();
    let rev_id = rev["revision"]["id"].as_i64().unwrap();
    let stored = hub
        .db()
        .read(move |c| ua_store::attempt_binding::revision_attempt_by_id(c, "default", rev_id))
        .unwrap()
        .unwrap();
    assert_eq!(stored.binding_origin.as_str(), "operator_cited");

    // Carry-forward through policy_authorization_record MUST preserve `operator_cited`.
    let authz = reg
        .call(
            &hub,
            &op,
            "policy_authorization_record",
            json!({ "repo": "acme/widget", "head_sha": head, "task_id": t1, "policy_ref": "rel" }),
        )
        .await
        .unwrap();
    let authz_id = authz["authorization"]["id"].as_i64().unwrap();
    assert_eq!(authz["authorization"]["binding_origin"], "operator_cited");

    // Conflicting explicit run_id on git_merge_task refuses BEFORE merging.
    reg.call(&hub, &op, "task_update", json!({ "id": t1, "status": "done" })).await.unwrap();
    let main_before = git(&tmp.path().join("repo"), &["rev-parse", "main"]);
    let err_conflict = reg
        .call(
            &hub,
            &lead,
            "git_merge_task",
            json!({ "task_id": t1, "policy_authorization_id": authz_id, "run_id": run2 }),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&err_conflict, ua_core::UaError::Denied { reason_code, .. } if reason_code == "run_attempt_mismatch")
            || err_conflict.to_string().contains("run_attempt_mismatch"),
        "expected run_attempt_mismatch on conflicting merge run_id, got: {err_conflict:?}"
    );
    assert_eq!(git(&tmp.path().join("repo"), &["rev-parse", "main"]), main_before);

    // Clean merge preserves `operator_cited` and verifies offline as `hub-assertion` (`operator_cited_attempt`).
    let merged = reg
        .call(&hub, &lead, "git_merge_task", json!({ "task_id": t1, "policy_authorization_id": authz_id }))
        .await
        .unwrap();
    assert_eq!(merged["success"], true);

    let sk = SigningKey::from_bytes(&[0x42; 32]);
    let key_id = "k-s2-t12";
    let trust = trust_for(key_id, &sk);
    let cp_id = write_signed_hub_checkpoint(&hub, &sk, key_id, "cp-s2-t12");
    let dir = tempfile::tempdir().unwrap();
    hub.db()
        .read(|c| {
            export_bundle(
                c,
                dir.path(),
                &ExportBundleOptions {
                    checkpoint_id: cp_id,
                    exported_at: ua_core::time::now(),
                    host: "test-hub".into(),
                    tool_version: "0.1.1".into(),
                    format: BundleExportFormat::V5,
                    ..ExportBundleOptions::default()
                },
            )?;
            Ok(())
        })
        .unwrap();
    sign_bundle_offline(dir.path(), &sk, key_id);

    let v = verify_bundle_dir(dir.path(), &trust).unwrap();
    assert!(v.ok && v.exit_code == 0, "{v:?}");
    let at = v.attempt_trace.expect("attempt_trace");
    assert_eq!(at.result, TraceResult::HubAssertion);
    assert_eq!(at.reason, "operator_cited_attempt");
    assert!(!at.independently_verified);

    let strict = verify_bundle_dir_with_options(
        dir.path(),
        &trust,
        MAX_BUNDLE_FILE_BYTES,
        MAX_BUNDLE_TOTAL_BYTES,
        true,
    )
    .unwrap();
    assert!(!strict.ok && strict.exit_code == 2);
}

/// `#3433` Q2: when `git_merge_task` retires a mismatched one-time approval and
/// parks a replacement request under the new policy, it still calls
/// `approvals::notify_pending` immediately (the replacement row is pending and
/// discoverable, and a fresh pending approval row is created with a new id).
#[tokio::test]
async fn git_merge_task_policy_change_parks_replacement_and_notifies_pending() {
    let tmp = tempfile::tempdir().unwrap();
    let policy_v1 = "version: 1\nenabled: true\nrules:\n  - name: allow_all\n    type: tool\n    tool: \"*\"\n    action: allow\n";
    let (hub, reg, policy_path) = setup_hub(tmp.path(), policy_v1);
    let op = operator_caller();
    let dev = agent_caller("builder-1");
    let lead = agent_caller("lead-1");

    reg.call(&hub, &op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" }))
        .await
        .unwrap();
    let task_id =
        reg.call(&hub, &op, "task_add", json!({ "title": "merge notify test" })).await.unwrap()["id"]
            .as_i64()
            .unwrap();
    let wt_rel = format!(".worktrees/task-{task_id}");
    let branch = format!("task-{task_id}");
    reg.call(&hub, &dev, "git_worktree_add", json!({ "path": wt_rel, "branch": branch })).await.unwrap();
    let wt = tmp.path().join("repo").join(&wt_rel);
    std::fs::write(wt.join("n.txt"), "hi\n").unwrap();
    git(&wt, &["add", "n.txt"]);
    git(&wt, &["commit", "-m", "feat: n"]);
    hub.db()
        .write(move |tx| {
            tx.execute(
                "UPDATE tasks SET branch = ?1, worktree_path = ?2 WHERE id = ?3",
                (&branch, &wt_rel, task_id),
            )?;
            Ok(())
        })
        .unwrap();
    reg.call(&hub, &op, "task_update", json!({ "id": task_id, "status": "done" })).await.unwrap();

    // Park and approve one-time git_merge_task under policy v1.
    let first_id = match reg.call(&hub, &lead, "git_merge_task", json!({ "task_id": task_id })).await {
        Err(ua_core::UaError::ApprovalRequired { approval_id, .. }) => approval_id,
        other => panic!("expected approval required, got {other:?}"),
    };
    reg.call(&hub, &op, "approval_resolve", json!({ "id": first_id, "decision": "approve" })).await.unwrap();

    // Change policy before spending -> git_merge_task retires first_id and parks a replacement.
    std::fs::write(
        &policy_path,
        format!("{policy_v1}  - name: extra\n    type: tool\n    tool: noop\n    action: allow\n"),
    )
    .unwrap();
    let err = reg.call(&hub, &lead, "git_merge_task", json!({ "task_id": task_id })).await.unwrap_err();
    assert!(
        matches!(&err, ua_core::UaError::Denied { reason_code, .. } if reason_code == "binding_changed")
            || err.to_string().contains("binding_changed"),
        "expected binding_changed, got: {err:?}"
    );

    let pending_id: Option<i64> = hub
        .db()
        .read(move |c| {
            Ok(c.query_row(
                "SELECT id FROM approvals WHERE tool = 'git_merge_task' AND status = 'pending' AND id > ?1",
                [first_id],
                |r| r.get(0),
            )
            .optional()?)
        })
        .unwrap();
    assert!(pending_id.is_some(), "replacement pending approval must be parked after policy change");
}

/// Review regression (atomic live-fence spend, no-revision merge, unbound revision error):
/// - Resuming a run to fence 2 BEFORE `git_merge_task` spends a one-time approval
///   records fence 2 (never stale fence 1) atomically inside the spending write tx,
///   and exporting a hub `v5` bundle for a merge with NO prior deliverable revision
///   verifies cleanly as `hub-assertion` (`uncorroborated_revision_attempt`, exit 0
///   normal / exit 2 strict) instead of `mismatch`.
/// - Re-recording an existing unbound deliverable revision with a `run_id` reports
///   `"with no attempt binding"` (not `"with a different attempt binding"`).
#[tokio::test]
async fn atomic_spend_records_live_fence_without_revision_and_unbound_revision_error_is_exact() {
    let tmp = tempfile::tempdir().unwrap();
    let policy_v1 = "version: 1\nenabled: true\nrules:\n  - name: allow_all\n    type: tool\n    tool: \"*\"\n    action: allow\n";
    let (hub, reg, _) = setup_hub(tmp.path(), policy_v1);
    let op = operator_caller();
    let dev = agent_caller("builder-1");
    let lead = agent_caller("lead-1");

    reg.call(&hub, &op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" }))
        .await
        .unwrap();
    reg.call(
        &hub,
        &op,
        "coordination_manage",
        json!({ "action": "project_repo_bind", "params": { "project": "default", "repo": "acme/widget" } }),
    )
    .await
    .unwrap();

    // Part A: unbound deliverable revision re-cited with a run_id -> exact "with no attempt binding" message.
    let t_rev = reg.call(&hub, &op, "task_add", json!({ "title": "unbound rev msg" })).await.unwrap()["id"]
        .as_i64()
        .unwrap();
    let wt_r = format!(".worktrees/task-{t_rev}");
    let br_r = format!("task-{t_rev}");
    reg.call(&hub, &dev, "git_worktree_add", json!({ "path": wt_r, "branch": br_r })).await.unwrap();
    let wt_r_path = tmp.path().join("repo").join(&wt_r);
    std::fs::write(wt_r_path.join("r.txt"), "rev\n").unwrap();
    git(&wt_r_path, &["add", "r.txt"]);
    git(&wt_r_path, &["commit", "-m", "feat: r"]);
    let head_r = git(&wt_r_path, &["rev-parse", "HEAD"]);
    let r_run =
        gated_call(&reg, &hub, &dev, &op, "dispatch_task", json!({ "task_id": t_rev, "agent": "builder-1" }))
            .await["run_id"]
            .as_str()
            .unwrap()
            .to_string();
    let deliv_r =
        reg.call(&hub, &dev, "deliverable_create", json!({ "task_id": t_rev, "title": "r" })).await.unwrap()
            ["deliverable"]["id"]
            .as_i64()
            .unwrap();
    // Record without run_id first, then retry with run_id.
    reg.call(
        &hub,
        &dev,
        "deliverable_revise",
        json!({ "deliverable_id": deliv_r, "commit": head_r, "summary": "s1" }),
    )
    .await
    .unwrap();
    let err_unbound = reg
        .call(
            &hub,
            &dev,
            "deliverable_revise",
            json!({ "deliverable_id": deliv_r, "commit": head_r, "summary": "s1", "run_id": r_run }),
        )
        .await
        .unwrap_err();
    assert!(
        err_unbound.to_string().contains("with no attempt binding"),
        "expected 'with no attempt binding' message, got: {err_unbound}"
    );

    // Part B: merge with NO deliverable revision; park one-time approval while run is at fence 1,
    // resume run to fence 2 before spending, then merge citing live run_id -> records fence 2 atomically
    // and exports a hub v5 bundle that verifies as hub-assertion (`uncorroborated_revision_attempt`).
    let t_m = reg.call(&hub, &op, "task_add", json!({ "title": "atomic fence merge" })).await.unwrap()["id"]
        .as_i64()
        .unwrap();
    let d1 =
        gated_call(&reg, &hub, &dev, &op, "dispatch_task", json!({ "task_id": t_m, "agent": "builder-1" }))
            .await;
    let run_m = d1["run_id"].as_str().unwrap().to_string();
    let wt_m = format!(".worktrees/task-{t_m}");
    let br_m = format!("task-{t_m}");
    reg.call(&hub, &dev, "git_worktree_add", json!({ "path": wt_m, "branch": br_m })).await.unwrap();
    let wt_m_path = tmp.path().join("repo").join(&wt_m);
    std::fs::write(wt_m_path.join("m.txt"), "merge\n").unwrap();
    git(&wt_m_path, &["add", "m.txt"]);
    git(&wt_m_path, &["commit", "-m", "feat: m"]);
    hub.db()
        .write(move |tx| {
            tx.execute(
                "UPDATE tasks SET branch = ?1, worktree_path = ?2, status = 'done' WHERE id = ?3",
                (&br_m, &wt_m, t_m),
            )?;
            Ok(())
        })
        .unwrap();

    // Park one-time merge approval while run_m is at attempt 1 / fence 1.
    let aid = match reg.call(&hub, &lead, "git_merge_task", json!({ "task_id": t_m, "run_id": run_m })).await
    {
        Err(ua_core::UaError::ApprovalRequired { approval_id, .. }) => approval_id,
        other => panic!("expected approval required, got {other:?}"),
    };
    reg.call(&hub, &op, "approval_resolve", json!({ "id": aid, "decision": "approve" })).await.unwrap();

    // Supersede attempt 1 -> resume attempt 2 / fence 2 BEFORE spending the merge approval!
    let rid_sql = run_m.clone();
    hub.db()
        .write(move |tx| {
            tx.execute(
                "UPDATE dispatch_runs SET lease_expires_at = '2000-01-01T00:00:00+00:00' WHERE run_id = ?1",
                [rid_sql],
            )?;
            tx.execute("UPDATE tasks SET status = 'doing' WHERE id = ?1", [t_m])?;
            Ok(())
        })
        .unwrap();
    reap_expired_leases(&hub).unwrap();
    let d2 = gated_call(&reg, &hub, &dev, &op, "dispatch_resume", json!({ "run_id": run_m })).await;
    assert_eq!(d2["fence"], 2);
    hub.db()
        .write(move |tx| {
            tx.execute("UPDATE tasks SET status = 'done' WHERE id = ?1", [t_m])?;
            Ok(())
        })
        .unwrap();

    let merged =
        reg.call(&hub, &lead, "git_merge_task", json!({ "task_id": t_m, "run_id": run_m })).await.unwrap();
    assert_eq!(merged["success"], true);

    // Export hub v5 bundle and verify offline: records fence 2, caps at hub-assertion
    // (`uncorroborated_revision_attempt`, NOT mismatch), and strict exits 2.
    let sk = SigningKey::from_bytes(&[0x43; 32]);
    let key_id = "k-s2-atomic";
    let trust = trust_for(key_id, &sk);
    let cp_id = write_signed_hub_checkpoint(&hub, &sk, key_id, "cp-s2-atomic");
    let dir = tempfile::tempdir().unwrap();
    hub.db()
        .read(|c| {
            export_bundle(
                c,
                dir.path(),
                &ExportBundleOptions {
                    checkpoint_id: cp_id,
                    exported_at: ua_core::time::now(),
                    host: "test-hub".into(),
                    tool_version: "0.1.1".into(),
                    format: BundleExportFormat::V5,
                    ..ExportBundleOptions::default()
                },
            )?;
            Ok(())
        })
        .unwrap();
    sign_bundle_offline(dir.path(), &sk, key_id);

    let v = verify_bundle_dir(dir.path(), &trust).unwrap();
    assert!(v.ok && v.exit_code == 0, "no-revision live_run merge must verify cleanly: {v:?}");
    let at = v.attempt_trace.expect("attempt_trace");
    assert_eq!(at.result, TraceResult::HubAssertion);
    assert_eq!(at.reason, "uncorroborated_revision_attempt");
    assert_eq!(at.run_id.as_deref(), Some(run_m.as_str()));
    assert_eq!(at.attempt, Some(2));
    assert_eq!(at.fence, Some(2));

    let strict = verify_bundle_dir_with_options(
        dir.path(),
        &trust,
        MAX_BUNDLE_FILE_BYTES,
        MAX_BUNDLE_TOTAL_BYTES,
        true,
    )
    .unwrap();
    assert!(!strict.ok && strict.exit_code == 2);
}

/// Review finding A: `policy_authorization_record(run_id=<live>)` on a task with
/// no deliverable revision (or an unbound revision) followed by `git_merge_task`
/// without `run_id` MUST preserve `live_run` (never falsely stamp
/// `carried_from_revision`), so the exported `v5` bundle verifies cleanly as
/// `hub-assertion` (`uncorroborated_revision_attempt`), NOT `mismatch`.
#[tokio::test]
async fn authz_only_live_run_preserves_live_origin_on_merge_without_revision() {
    let tmp = tempfile::tempdir().unwrap();
    let policy_v1 = "version: 1\nenabled: true\nrules:\n  - name: allow_all\n    type: tool\n    tool: \"*\"\n    action: allow\n";
    let (hub, reg, _) = setup_hub(tmp.path(), policy_v1);
    let op = operator_caller();
    let dev = agent_caller("builder-1");
    let lead = agent_caller("lead-1");

    reg.call(&hub, &op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" }))
        .await
        .unwrap();
    reg.call(
        &hub,
        &op,
        "coordination_manage",
        json!({ "action": "project_repo_bind", "params": { "project": "default", "repo": "acme/widget" } }),
    )
    .await
    .unwrap();

    let task_id =
        reg.call(&hub, &op, "task_add", json!({ "title": "authz-only live run" })).await.unwrap()["id"]
            .as_i64()
            .unwrap();
    let d1 = gated_call(
        &reg,
        &hub,
        &dev,
        &op,
        "dispatch_task",
        json!({ "task_id": task_id, "agent": "builder-1" }),
    )
    .await;
    let run_id = d1["run_id"].as_str().unwrap().to_string();

    let wt_rel = format!(".worktrees/task-{task_id}");
    let branch = format!("task-{task_id}");
    reg.call(&hub, &dev, "git_worktree_add", json!({ "path": wt_rel, "branch": branch })).await.unwrap();
    let wt = tmp.path().join("repo").join(&wt_rel);
    std::fs::write(wt.join("a.txt"), "authz\n").unwrap();
    git(&wt, &["add", "a.txt"]);
    git(&wt, &["commit", "-m", "feat: a"]);
    let head = git(&wt, &["rev-parse", "HEAD"]);
    hub.db()
        .write(move |tx| {
            tx.execute(
                "UPDATE tasks SET branch = ?1, worktree_path = ?2 WHERE id = ?3",
                (&branch, &wt_rel, task_id),
            )?;
            Ok(())
        })
        .unwrap();

    // No deliverable revision recorded. Operator authorizes citing the live run.
    let authz = reg
        .call(
            &hub,
            &op,
            "policy_authorization_record",
            json!({
                "repo": "acme/widget",
                "head_sha": head,
                "task_id": task_id,
                "policy_ref": "rel",
                "run_id": run_id,
            }),
        )
        .await
        .unwrap();
    let authz_id = authz["authorization"]["id"].as_i64().unwrap();
    assert_eq!(authz["authorization"]["binding_origin"], "live_run");

    // Mark task done and merge WITHOUT passing `run_id` on git_merge_task.
    reg.call(&hub, &op, "task_update", json!({ "id": task_id, "status": "done" })).await.unwrap();
    let merged = reg
        .call(
            &hub,
            &lead,
            "git_merge_task",
            json!({ "task_id": task_id, "policy_authorization_id": authz_id }),
        )
        .await
        .unwrap();
    assert_eq!(merged["success"], true);

    let sk = SigningKey::from_bytes(&[0x44; 32]);
    let key_id = "k-s2-authz-only";
    let trust = trust_for(key_id, &sk);
    let cp_id = write_signed_hub_checkpoint(&hub, &sk, key_id, "cp-s2-authz-only");
    let dir = tempfile::tempdir().unwrap();
    hub.db()
        .read(|c| {
            export_bundle(
                c,
                dir.path(),
                &ExportBundleOptions {
                    checkpoint_id: cp_id,
                    exported_at: ua_core::time::now(),
                    host: "test-hub".into(),
                    tool_version: "0.1.1".into(),
                    format: BundleExportFormat::V5,
                    ..ExportBundleOptions::default()
                },
            )?;
            Ok(())
        })
        .unwrap();
    sign_bundle_offline(dir.path(), &sk, key_id);

    let v = verify_bundle_dir(dir.path(), &trust).unwrap();
    assert!(v.ok && v.exit_code == 0, "authz-only live_run merge must not mismatch: {v:?}");
    let at = v.attempt_trace.expect("attempt_trace");
    assert_eq!(at.result, TraceResult::HubAssertion);
    assert_eq!(at.reason, "uncorroborated_revision_attempt");
    assert_eq!(at.binding_origin.as_deref(), Some("live_run"));
}
