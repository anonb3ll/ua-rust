//! End-to-end gateway policy identity (`#3416`) and `v5` policy provenance
//! trace (`#3397` S1, `docs/artifact-policy-attempt-binding.md`) tests.
//!
//! Covers:
//! - Builtin default, uncaptured drift, captured `config_revisions`, and opt-in
//!   `require_captured_policy = true` at gateway admission (`tool_calls` +
//!   deduplicated `agent.policy.observed`).
//! - R4 request-vs-consume policy-change refusal (`binding_changed` /
//!   `detail: "policy_changed"`) on BOTH one-shot approvals and standing
//!   `policy_authorizations` for BOTH uncaptured file edits and captured rev 2.
//! - End-to-end `v5` hub & org export from the same checkpoint + `v4` export,
//!   offline DSSE signing into a clean isolated directory, and standalone
//!   `ua-verify` / `verify_bundle_dir_with_options` (T1, T3(b), T6, T7(a), T8(b), T9).

use std::path::{Path, PathBuf};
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
use ua_tools::policy_binding::builtin_default_sha256;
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

fn sign_hex_digest(sk: &SigningKey, digest_hex: &str) -> String {
    let bytes: [u8; 32] = hex::decode(digest_hex).unwrap().try_into().unwrap();
    hex::encode(sk.sign(&bytes).to_bytes())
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
    } else {
        std::fs::write(dir.join("manifest.sig"), sign_hex_digest(sk, &manifest.digest)).unwrap();
    }
}

fn materialize_inline(dir: &Path, files: &std::collections::BTreeMap<String, String>) {
    for (rel, content) in files {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, content.as_bytes()).unwrap();
    }
}

fn make_hub(home: &Path, ws: &Path, policy_file: Option<PathBuf>, require_captured: bool) -> Hub {
    let mut cfg = Config::for_home(home);
    cfg.workspace = Some(ws.to_path_buf());
    cfg.policy_file = policy_file;
    cfg.require_captured_policy = require_captured;
    cfg.human_identities = vec!["operator".into()];
    cfg.profiles.insert("operator".into(), "coordinator".into());
    cfg.profiles.insert("builder-1".into(), "developer".into());
    cfg.profiles.insert("reviewer-1".into(), "developer".into());
    let hub = Hub::in_memory(cfg).unwrap();
    ua_tools::people::bootstrap(&hub).unwrap();
    hub
}

#[tokio::test]
async fn gateway_policy_identity_records_builtin_drift_captured_and_enforces_opt_in_flag() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let reg = builtin_registry();
    let op = operator_caller();
    let dev = agent_caller("builder-1");

    // 1. Builtin default (no policy_file): records unregistered_builtin + 1 observed event.
    let hub_builtin = make_hub(&tmp.path().join("h1"), &ws, None, false);
    reg.call(&hub_builtin, &dev, "task_list", json!({})).await.unwrap();
    reg.call(&hub_builtin, &dev, "task_list", json!({})).await.unwrap();
    let (dig, rev, mode, obs_count): (Option<String>, Option<i64>, Option<String>, i64) = hub_builtin
        .db()
        .read(|c| {
            let row: (Option<String>, Option<i64>, Option<String>) = c.query_row(
                "SELECT policy_digest, policy_revision, policy_binding_mode FROM tool_calls \
                 WHERE tool = 'task_list' ORDER BY id DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            let obs: i64 = c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.policy.observed'",
                [],
                |r| r.get(0),
            )?;
            Ok((row.0, row.1, row.2, obs))
        })
        .unwrap();
    assert_eq!(dig.as_deref(), Some(builtin_default_sha256().as_str()));
    assert_eq!(rev, None);
    assert_eq!(mode.as_deref(), Some("unregistered_builtin"));
    assert_eq!(obs_count, 1, "one deduped agent.policy.observed per distinct digest");

    // 2. Opt-in require_captured_policy = true refuses builtin default.
    let hub_strict_builtin = make_hub(&tmp.path().join("h2"), &ws, None, true);
    let err = reg.call(&hub_strict_builtin, &dev, "task_list", json!({})).await.unwrap_err();
    assert_eq!(err.reason_code(), Some("uncaptured_policy_drift"), "{err}");

    // 3. Configured policy_file before capture: records unregistered_drift + matched rule.
    let policy_path = tmp.path().join("policy.yaml");
    let v1_text = "rules:\n  - {name: allow_tasks, type: tool, tool: \"task_*\", action: allow}\n";
    std::fs::write(&policy_path, v1_text).unwrap();
    let v1_sha = ua_tools::policy_binding::policy_text_sha256(v1_text).unwrap();

    let hub_drift = make_hub(&tmp.path().join("h3"), &ws, Some(policy_path.clone()), false);
    reg.call(&hub_drift, &dev, "task_list", json!({})).await.unwrap();
    let (dig, rev, mode, obs_count): (Option<String>, Option<i64>, Option<String>, i64) = hub_drift
        .db()
        .read(|c| {
            let row: (Option<String>, Option<i64>, Option<String>) = c.query_row(
                "SELECT policy_digest, policy_revision, policy_binding_mode FROM tool_calls \
                 WHERE tool = 'task_list' ORDER BY id DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            let obs: i64 = c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.policy.observed'",
                [],
                |r| r.get(0),
            )?;
            Ok((row.0, row.1, row.2, obs))
        })
        .unwrap();
    assert_eq!(dig.as_deref(), Some(v1_sha.as_str()));
    assert_eq!(rev, None);
    assert_eq!(mode.as_deref(), Some("unregistered_drift"));
    assert_eq!(obs_count, 1);

    // 4. Capture policy revision 1 -> subsequent calls record config_revision + revision = 1.
    reg.call(&hub_drift, &op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" }))
        .await
        .unwrap();
    reg.call(&hub_drift, &dev, "task_list", json!({})).await.unwrap();
    let (dig, rev, mode): (Option<String>, Option<i64>, Option<String>) = hub_drift
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT policy_digest, policy_revision, policy_binding_mode FROM tool_calls \
                 WHERE tool = 'task_list' ORDER BY id DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?)
        })
        .unwrap();
    assert_eq!(dig.as_deref(), Some(v1_sha.as_str()));
    assert_eq!(rev, Some(1));
    assert_eq!(mode.as_deref(), Some("config_revision"));
}

#[tokio::test]
async fn approval_consume_refuses_policy_edit_between_request_and_consume_uncaptured_and_captured() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let policy_path = tmp.path().join("policy.yaml");
    let v1_text =
        "rules:\n  - {name: approve_delete, type: tool, tool: \"task_delete\", action: require_approval}\n";
    std::fs::write(&policy_path, v1_text).unwrap();
    let v1_sha = ua_tools::policy_binding::policy_text_sha256(v1_text).unwrap();

    let hub = make_hub(&tmp.path().join("h"), &ws, Some(policy_path.clone()), false);
    let reg = builtin_registry();
    let op = operator_caller();
    let dev = agent_caller("builder-1");

    reg.call(&hub, &op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" }))
        .await
        .unwrap();
    let created = reg.call(&hub, &dev, "task_add", json!({ "title": "keep me" })).await.unwrap();
    let tid = created["id"].as_i64().unwrap();

    // Park approval under rev 1.
    let err = reg.call(&hub, &dev, "task_delete", json!({ "id": tid })).await.unwrap_err();
    let approval_id = match err {
        ua_core::UaError::ApprovalRequired { approval_id, .. } => approval_id,
        other => panic!("expected ApprovalRequired, got {other:?}"),
    };
    let (a_dig, a_rev, a_mode, a_rule): (Option<String>, Option<i64>, Option<String>, Option<String>) = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT policy_digest, policy_revision, policy_binding_mode, policy_rule \
                 FROM approvals WHERE id = ?1",
                [approval_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?)
        })
        .unwrap();
    assert_eq!(a_dig.as_deref(), Some(v1_sha.as_str()));
    assert_eq!(a_rev, Some(1));
    assert_eq!(a_mode.as_deref(), Some("config_revision"));
    assert_eq!(a_rule.as_deref(), Some("approve_delete"));

    // Operator approves under rev 1.
    reg.call(&hub, &op, "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
        .await
        .unwrap();

    // T3(b): edit policy.yaml on disk WITHOUT capturing a new revision row.
    let v2_text = "rules:\n  - {name: approve_delete_v2, type: tool, tool: \"task_delete\", action: require_approval}\n";
    std::fs::write(&policy_path, v2_text).unwrap();
    ua_tools::policy::invalidate(&policy_path);
    let v2_sha = ua_tools::policy_binding::policy_text_sha256(v2_text).unwrap();
    assert_ne!(v1_sha, v2_sha);

    // Retry must refuse with binding_changed (detail: policy_changed) and record BOTH digests.
    let refused = reg.call(&hub, &dev, "task_delete", json!({ "id": tid })).await.unwrap_err();
    assert_eq!(refused.reason_code(), Some("binding_changed"), "{refused}");
    assert!(refused.to_string().contains("policy_changed"), "{refused}");

    // Task must NOT have been deleted (zero side effects).
    let still_there: Option<i64> = hub
        .db()
        .read(|c| Ok(c.query_row("SELECT id FROM tasks WHERE id = ?1", [tid], |r| r.get(0)).optional()?))
        .unwrap();
    assert_eq!(still_there, Some(tid), "refused call must leave zero side effects");

    // Refusal event carries both request-time and live policy digests.
    let refusal_payload: String = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT payload FROM event_log WHERE channel = 'agent.approval.refused' ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    let rp: Value = serde_json::from_str(&refusal_payload).unwrap();
    assert_eq!(rp["reason"], "binding_changed");
    assert_eq!(rp["detail"], "policy_changed");
    assert_eq!(rp["approved_policy_sha256"], v1_sha);
    assert_eq!(rp["presented_policy_sha256"], v2_sha);

    // Capturing rev 2 still refuses the rev 1 approval.
    reg.call(&hub, &op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" }))
        .await
        .unwrap();
    let refused2 = reg.call(&hub, &dev, "task_delete", json!({ "id": tid })).await.unwrap_err();
    assert_eq!(refused2.reason_code(), Some("binding_changed"), "{refused2}");

    // Revoke stale rev 1 pass, request + approve fresh pass under rev 2 -> succeeds!
    reg.call(&hub, &op, "approval_resolve", json!({ "id": approval_id, "decision": "revoke" }))
        .await
        .unwrap();
    let err2 = reg.call(&hub, &dev, "task_delete", json!({ "id": tid })).await.unwrap_err();
    let approval_id_2 = match err2 {
        ua_core::UaError::ApprovalRequired { approval_id, .. } => approval_id,
        other => panic!("expected fresh ApprovalRequired under rev 2, got {other:?}"),
    };
    reg.call(&hub, &op, "approval_resolve", json!({ "id": approval_id_2, "decision": "approve" }))
        .await
        .unwrap();
    reg.call(&hub, &dev, "task_delete", json!({ "id": tid })).await.unwrap();
    let consumed_dig: Option<String> = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT consumed_policy_digest FROM approvals WHERE id = ?1",
                [approval_id_2],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(consumed_dig.as_deref(), Some(v2_sha.as_str()));
}

#[tokio::test]
async fn v5_end_to_end_policy_trace_matrix_t1_t3b_t6_t7a_t8_t9() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(&ws).unwrap();
    init_repo(&ws);
    let policy_path = tmp.path().join("policy.yaml");
    let v1_text = "rules:\n  - {name: allow_all, type: tool, tool: \"*\", action: allow}\n";
    std::fs::write(&policy_path, v1_text).unwrap();
    let v1_sha = ua_tools::policy_binding::policy_text_sha256(v1_text).unwrap();

    let hub = make_hub(&tmp.path().join("h"), &ws, Some(policy_path.clone()), false);
    let reg = builtin_registry();
    let op = operator_caller();
    let dev = agent_caller("builder-1");
    let rev = agent_caller("reviewer-1");

    // Capture policy rev 1 and bind repo.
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

    // Helper: create task + branch + commit + mark done.
    let make_branch_task = |title: &str, branch: &str, file: &str| {
        git(&ws, &["checkout", "-b", branch]);
        std::fs::write(ws.join(file), format!("{title}\n")).unwrap();
        git(&ws, &["add", file]);
        git(&ws, &["commit", "-m", &format!("feat: {title}")]);
        let head = git(&ws, &["rev-parse", "HEAD"]);
        git(&ws, &["checkout", "main"]);
        head
    };

    // --- T1 + T3(b) on policy_authorization_record + post-merge policy edit to rev 2 ---
    let head1 = make_branch_task("release-1", "feat/release-1", "r1.txt");
    let t1 = reg
        .call(&hub, &dev, "task_add", json!({ "title": "release-1", "project": "default" }))
        .await
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    reg.call(&hub, &dev, "task_claim", json!({ "id": t1, "branch": "feat/release-1" })).await.unwrap();
    let auth1 = reg
        .call(
            &hub,
            &op,
            "policy_authorization_record",
            json!({ "repo": "acme/widget", "head_sha": head1, "task_id": t1, "policy_ref": "release-policy-1" }),
        )
        .await
        .unwrap()["authorization"]["id"]
        .as_i64()
        .unwrap();
    reg.call(&hub, &dev, "task_update", json!({ "id": t1, "status": "done" })).await.unwrap();

    // T3(b) on standing policy_authorization: uncaptured edit refuses binding_changed/policy_changed with 0 merge!
    let drift_text = "rules:\n  - {name: drifted_rule, type: tool, tool: \"*\", action: allow}\n";
    std::fs::write(&policy_path, drift_text).unwrap();
    ua_tools::policy::invalidate(&policy_path);
    let err_drift = reg
        .call(&hub, &rev, "git_merge_task", json!({ "task_id": t1, "policy_authorization_id": auth1 }))
        .await
        .unwrap_err();
    assert_eq!(err_drift.reason_code(), Some("binding_changed"), "{err_drift}");
    assert!(err_drift.to_string().contains("policy_changed"), "{err_drift}");
    assert!(!ws.join("r1.txt").exists(), "refused merge must not modify main");

    // Restore rev 1 policy -> merge succeeds!
    std::fs::write(&policy_path, v1_text).unwrap();
    ua_tools::policy::invalidate(&policy_path);
    reg.call(&hub, &rev, "git_merge_task", json!({ "task_id": t1, "policy_authorization_id": auth1 }))
        .await
        .unwrap();

    // T1: commit policy rev 2 AFTER the merge -> must leave rev 1 proof intact!
    let v2_text = "rules:\n  - {name: allow_all_v2, type: tool, tool: \"*\", action: allow}\n";
    std::fs::write(&policy_path, v2_text).unwrap();
    ua_tools::policy::invalidate(&policy_path);
    reg.call(&hub, &op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" }))
        .await
        .unwrap();

    // Export hub v5, org v5, and hub v4 from the SAME checkpoint into isolated offline directories.
    let sk = SigningKey::from_bytes(&[0x33; 32]);
    let key_id = "k-s1-test";
    let trust = BundleVerifyTrust::from_anchor(TrustAnchor {
        key_id: key_id.into(),
        public_key: hex::encode(sk.verifying_key().to_bytes()),
    });
    let cp_id = write_signed_hub_checkpoint(&hub, &sk, key_id, "cp-s1-t1");

    // 1. Hub v5 (T1 + T9 separate-directory offline verification).
    let hub_v5_dir = tempfile::tempdir().unwrap();
    hub.db()
        .read(|c| {
            export_bundle(
                c,
                hub_v5_dir.path(),
                &ExportBundleOptions {
                    checkpoint_id: cp_id.clone(),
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
    sign_bundle_offline(hub_v5_dir.path(), &sk, key_id);
    let hub_v5_strict = verify_bundle_dir_with_options(
        hub_v5_dir.path(),
        &trust,
        MAX_BUNDLE_FILE_BYTES,
        MAX_BUNDLE_TOTAL_BYTES,
        true,
    )
    .unwrap();
    assert!(
        hub_v5_strict.ok && hub_v5_strict.exit_code == 0,
        "T1/T9 hub v5 strict failed: {hub_v5_strict:?}"
    );
    let pt = hub_v5_strict.policy_trace.expect("v5 emits policy_trace");
    assert_eq!(pt.result, TraceResult::ProvenMatch);
    assert_eq!(pt.reason, "verified");
    assert_eq!(pt.policy_revision, Some(1));
    assert_eq!(pt.policy_document_sha256.as_deref(), Some(v1_sha.as_str()));
    assert!(pt.independently_verified);

    // 2. Org v5 (T8(b) / R2: policy document withheld -> hub-assertion, exit 2 strict).
    let org_v5_inline = hub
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
    let org_v5_dir = tempfile::tempdir().unwrap();
    materialize_inline(org_v5_dir.path(), &org_v5_inline.files);
    sign_bundle_offline(org_v5_dir.path(), &sk, key_id);
    let org_v5_normal = verify_bundle_dir(org_v5_dir.path(), &trust).unwrap();
    assert!(org_v5_normal.ok && org_v5_normal.exit_code == 0, "{org_v5_normal:?}");
    let org_pt = org_v5_normal.policy_trace.expect("org v5 emits policy_trace");
    assert_eq!(org_pt.result, TraceResult::HubAssertion);
    assert_eq!(org_pt.reason, "org_bundle_policy_withheld");
    assert!(!org_pt.independently_verified);
    let org_v5_strict = verify_bundle_dir_with_options(
        org_v5_dir.path(),
        &trust,
        MAX_BUNDLE_FILE_BYTES,
        MAX_BUNDLE_TOTAL_BYTES,
        true,
    )
    .unwrap();
    assert!(!org_v5_strict.ok && org_v5_strict.exit_code == 2, "{org_v5_strict:?}");
    assert_eq!(org_v5_strict.reason.as_deref(), Some("proven_match_required"));

    // 3. Hub v4 from the same checkpoint (T6 / T10: unchanged default, missing-legacy strict).
    let hub_v4_dir = tempfile::tempdir().unwrap();
    hub.db()
        .read(|c| {
            export_bundle(
                c,
                hub_v4_dir.path(),
                &ExportBundleOptions {
                    checkpoint_id: cp_id.clone(),
                    exported_at: ua_core::time::now(),
                    host: "test-hub".into(),
                    tool_version: "0.1.1".into(),
                    format: BundleExportFormat::V4,
                    ..ExportBundleOptions::default()
                },
            )?;
            Ok(())
        })
        .unwrap();
    sign_bundle_offline(hub_v4_dir.path(), &sk, key_id);
    let hub_v4_normal = verify_bundle_dir(hub_v4_dir.path(), &trust).unwrap();
    assert!(hub_v4_normal.ok && hub_v4_normal.policy_trace.is_none(), "{hub_v4_normal:?}");
    let hub_v4_strict = verify_bundle_dir_with_options(
        hub_v4_dir.path(),
        &trust,
        MAX_BUNDLE_FILE_BYTES,
        MAX_BUNDLE_TOTAL_BYTES,
        true,
    )
    .unwrap();
    assert!(!hub_v4_strict.ok && hub_v4_strict.exit_code == 2);
    assert_eq!(hub_v4_strict.policy_trace.as_ref().map(|p| p.result), Some(TraceResult::MissingLegacy));
    assert_eq!(
        hub_v4_strict.policy_trace.as_ref().map(|p| p.reason.as_str()),
        Some("inferred_pre_v5_bundle")
    );

    // --- T7(a) Split: Hub-observed merge under uncaptured policy drift -> hub-assertion ---
    let hub_t7 = make_hub(&tmp.path().join("h-t7"), &ws, Some(policy_path.clone()), false);
    reg.call(
        &hub_t7,
        &op,
        "coordination_manage",
        json!({ "action": "project_repo_bind", "params": { "project": "default", "repo": "acme/widget" } }),
    )
    .await
    .unwrap();
    let head2 = make_branch_task("release-drift", "feat/release-drift", "r2.txt");
    let t2 = reg
        .call(&hub_t7, &dev, "task_add", json!({ "title": "release-drift", "project": "default" }))
        .await
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    reg.call(&hub_t7, &dev, "task_claim", json!({ "id": t2, "branch": "feat/release-drift" })).await.unwrap();
    let auth2 = reg
        .call(
            &hub_t7,
            &op,
            "policy_authorization_record",
            json!({ "repo": "acme/widget", "head_sha": head2, "task_id": t2, "policy_ref": "release-policy-drift" }),
        )
        .await
        .unwrap()["authorization"]["id"]
        .as_i64()
        .unwrap();
    reg.call(&hub_t7, &dev, "task_update", json!({ "id": t2, "status": "done" })).await.unwrap();
    reg.call(&hub_t7, &rev, "git_merge_task", json!({ "task_id": t2, "policy_authorization_id": auth2 }))
        .await
        .unwrap();
    let cp_t7 = write_signed_hub_checkpoint(&hub_t7, &sk, key_id, "cp-s1-t7a");
    let t7_dir = tempfile::tempdir().unwrap();
    hub_t7
        .db()
        .read(|c| {
            export_bundle(
                c,
                t7_dir.path(),
                &ExportBundleOptions {
                    checkpoint_id: cp_t7,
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
    sign_bundle_offline(t7_dir.path(), &sk, key_id);
    let t7_normal = verify_bundle_dir(t7_dir.path(), &trust).unwrap();
    assert!(t7_normal.ok, "{t7_normal:?}");
    let t7_pt = t7_normal.policy_trace.expect("v5 policy_trace");
    assert_eq!(t7_pt.result, TraceResult::HubAssertion);
    assert_eq!(t7_pt.reason, "unregistered_drift");
    assert!(!t7_pt.independently_verified);
    let t7_strict = verify_bundle_dir_with_options(
        t7_dir.path(),
        &trust,
        MAX_BUNDLE_FILE_BYTES,
        MAX_BUNDLE_TOTAL_BYTES,
        true,
    )
    .unwrap();
    assert!(!t7_strict.ok && t7_strict.exit_code == 2);

    // --- T6 Legacy policy_ref-only row -> missing-legacy (`legacy_label_only`) ---
    let hub_leg = make_hub(&tmp.path().join("h-leg"), &ws, Some(policy_path.clone()), false);
    reg.call(
        &hub_leg,
        &op,
        "coordination_manage",
        json!({ "action": "project_repo_bind", "params": { "project": "default", "repo": "acme/widget" } }),
    )
    .await
    .unwrap();
    let head3 = make_branch_task("release-legacy", "feat/release-legacy", "r3.txt");
    let t3 = reg
        .call(&hub_leg, &dev, "task_add", json!({ "title": "release-legacy", "project": "default" }))
        .await
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    reg.call(&hub_leg, &dev, "task_claim", json!({ "id": t3, "branch": "feat/release-legacy" }))
        .await
        .unwrap();
    reg.call(&hub_leg, &dev, "task_update", json!({ "id": t3, "status": "done" })).await.unwrap();
    let auth3: i64 = hub_leg
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO policy_authorizations (org_id, repo, head_sha, task_id, policy_ref, authorized_by, \
                 status, created_at, expires_at, allow_in_flight) \
                 VALUES ('default', 'acme/widget', ?1, ?2, 'release-policy-legacy', 'operator', 'active', \
                 '2026-12-28T00:00:00+00:00', '2099-01-01T00:00:00+00:00', 0)",
                rusqlite::params![head3, t3],
            )?;
            Ok(tx.last_insert_rowid())
        })
        .unwrap();
    reg.call(&hub_leg, &rev, "git_merge_task", json!({ "task_id": t3, "policy_authorization_id": auth3 }))
        .await
        .unwrap();
    let cp_leg = write_signed_hub_checkpoint(&hub_leg, &sk, key_id, "cp-s1-leg");
    let leg_dir = tempfile::tempdir().unwrap();
    hub_leg
        .db()
        .read(|c| {
            export_bundle(
                c,
                leg_dir.path(),
                &ExportBundleOptions {
                    checkpoint_id: cp_leg,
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
    sign_bundle_offline(leg_dir.path(), &sk, key_id);
    let leg_normal = verify_bundle_dir(leg_dir.path(), &trust).unwrap();
    assert!(leg_normal.ok, "{leg_normal:?}");
    let leg_pt = leg_normal.policy_trace.expect("v5 policy_trace");
    assert_eq!(leg_pt.result, TraceResult::MissingLegacy);
    assert_eq!(leg_pt.reason, "legacy_label_only");
    assert!(!leg_pt.independently_verified);
    let leg_strict = verify_bundle_dir_with_options(
        leg_dir.path(),
        &trust,
        MAX_BUNDLE_FILE_BYTES,
        MAX_BUNDLE_TOTAL_BYTES,
        true,
    )
    .unwrap();
    assert!(!leg_strict.ok && leg_strict.exit_code == 2);
}
