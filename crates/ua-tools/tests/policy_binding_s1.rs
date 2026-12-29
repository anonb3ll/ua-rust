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

    // 1. Builtin default (no policy_file): records unregistered_builtin on tool_calls
    //    and appends ZERO agent.policy.observed ledger events (preserving read-only /
    //    catch-up import purity).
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
    assert_eq!(obs_count, 0, "unregistered_builtin must not append agent.policy.observed");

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

    // Capturing rev 2 keeps the retired rev 1 pass expired and reuses the freshly parked v2 card
    // (no manual revoke required).
    reg.call(&hub, &op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" }))
        .await
        .unwrap();
    let err2 = reg.call(&hub, &dev, "task_delete", json!({ "id": tid })).await.unwrap_err();
    let approval_id_2 = match err2 {
        ua_core::UaError::ApprovalRequired { approval_id, .. } => approval_id,
        other => panic!("expected fresh ApprovalRequired under rev 2, got {other:?}"),
    };
    assert_ne!(approval_id_2, approval_id);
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
    // Normal verification: policy_trace is proven-match; non-dispatch merge has attempt_trace = missing-legacy.
    let hub_v5_normal = verify_bundle_dir(hub_v5_dir.path(), &trust).unwrap();
    assert!(hub_v5_normal.ok && hub_v5_normal.exit_code == 0, "hub v5 normal failed: {hub_v5_normal:?}");
    let pt = hub_v5_normal.policy_trace.expect("v5 emits policy_trace");
    assert_eq!(pt.result, TraceResult::ProvenMatch);
    assert_eq!(pt.reason, "verified");
    assert_eq!(pt.policy_revision, Some(1));
    assert_eq!(pt.policy_document_sha256.as_deref(), Some(v1_sha.as_str()));
    assert!(pt.independently_verified);
    let at = hub_v5_normal.attempt_trace.expect("v5 emits attempt_trace");
    assert_eq!(at.result, TraceResult::MissingLegacy);
    // Strict `--require-proven-match` requires BOTH policy_trace and attempt_trace proven-match.
    let hub_v5_strict = verify_bundle_dir_with_options(
        hub_v5_dir.path(),
        &trust,
        MAX_BUNDLE_FILE_BYTES,
        MAX_BUNDLE_TOTAL_BYTES,
        true,
    )
    .unwrap();
    assert!(
        !hub_v5_strict.ok && hub_v5_strict.exit_code == 2,
        "unbound merge must exit 2 under --require-proven-match: {hub_v5_strict:?}"
    );
    assert_eq!(hub_v5_strict.reason.as_deref(), Some("proven_match_required"));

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

/// Finding #1 + reusable-pass gap:
/// - Policy edit after one-shot approval retires the stale pass, ledgers the refusal ONCE
///   per (pass, live_digest), parks a fresh approval request under the live policy, and lets
///   the agent proceed after approving the new card with NO manual revoke.
/// - Policy edit while a request is still `pending` retires the stale pending card when a
///   fresh pending card is parked under the live policy.
/// - Policy edit after a reusable session pass retires the stale reusable pass, ledgers the
///   refusal once, parks a new request under the live policy, and never blocks a valid live pass.
#[tokio::test]
async fn policy_change_retires_old_pass_parks_new_request_and_handles_reusable_passes() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let policy_path = tmp.path().join("policy.yaml");
    let v1_text = "rules:\n  - {name: gate_delete, type: tool, tool: task_delete, action: require_approval}\n  - {name: allow_rest, type: tool, tool: \"*\", action: allow}\n";
    std::fs::write(&policy_path, v1_text).unwrap();

    let mut cfg = Config::for_home(tmp.path().join("h-f1"));
    cfg.workspace = Some(ws.clone());
    cfg.enforce_auth = true;
    cfg.human_identities = vec!["operator".into()];
    cfg.policy_file = Some(policy_path.clone());
    cfg.approval_tools = vec!["task_add".into()];
    cfg.approval_reusable_passes_enabled = true;
    cfg.approval_reusable_pass_max_hours = 8.0;
    cfg.approval_reusable_pass_default_max_uses = 10;
    let hub = Hub::in_memory(cfg).unwrap();
    let reg = builtin_registry();
    let op = operator_caller();
    let dev = agent_caller("builder-1");

    // 1. One-shot approval under v1 -> edit to v2 -> retry retires old pass, parks new pending card,
    //    ledgers refusal once, and succeeds after approving new card WITHOUT manual revoke.
    let tid = hub
        .db()
        .write(|tx| {
            let now = ua_core::time::now();
            tx.execute(
                "INSERT INTO tasks (org_id, title, status, priority, project, created_at, updated_at) \
                 VALUES ('default', 'f1-task', 'open', 'med', 'default', ?1, ?1)",
                rusqlite::params![now],
            )?;
            Ok(tx.last_insert_rowid())
        })
        .unwrap();
    let err1 = reg.call(&hub, &dev, "task_delete", json!({ "id": tid })).await.unwrap_err();
    let ua_core::UaError::ApprovalRequired { approval_id: a1, .. } = err1 else {
        panic!("expected pending approval, got {err1:?}");
    };
    reg.call(&hub, &op, "approval_resolve", json!({ "id": a1, "decision": "approve" })).await.unwrap();

    // Edit policy.yaml to v2 (different document digest).
    let v2_text = "rules:\n  - {name: gate_delete_v2, type: tool, tool: task_delete, action: require_approval}\n  - {name: allow_rest, type: tool, tool: \"*\", action: allow}\n";
    std::fs::write(&policy_path, v2_text).unwrap();
    ua_tools::policy::invalidate(&policy_path);

    let err_chg = reg.call(&hub, &dev, "task_delete", json!({ "id": tid })).await.unwrap_err();
    assert_eq!(err_chg.reason_code(), Some("binding_changed"), "expected binding_changed: {err_chg:?}");
    assert!(err_chg.to_string().contains("policy_changed"), "{err_chg}");

    // Old pass a1 must be retired (`expired`), and a fresh pending row a2 must already exist.
    let (a1_status, a2_id): (String, i64) = hub
        .db()
        .read(|c| {
            let s: String = c.query_row("SELECT status FROM approvals WHERE id = ?1", [a1], |r| r.get(0))?;
            let new_id: i64 = c.query_row(
                "SELECT id FROM approvals WHERE tool = 'task_delete' AND status = 'pending' ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?;
            Ok((s, new_id))
        })
        .unwrap();
    assert_eq!(a1_status, "expired", "stale pass must be retired so agent is never stuck");
    assert_ne!(a2_id, a1);
    assert!(
        err_chg.to_string().contains(&a2_id.to_string()),
        "error must name new approval id {a2_id}: {err_chg}"
    );

    // Second retry before approving a2 reuses a2 and does NOT duplicate the binding_changed refusal event.
    let err_retry = reg.call(&hub, &dev, "task_delete", json!({ "id": tid })).await.unwrap_err();
    let ua_core::UaError::ApprovalRequired { approval_id: a2_again, .. } = err_retry else {
        panic!("expected pending reuse of a2, got {err_retry:?}");
    };
    assert_eq!(a2_again, a2_id);
    let refusal_count: i64 = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.approval.refused' \
                 AND payload LIKE '%\"policy_changed\"%'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(refusal_count, 1, "policy_changed refusal must be ledgered once per pass+digest");

    // Approve a2 with NO manual revoke of a1 -> retry succeeds!
    reg.call(&hub, &op, "approval_resolve", json!({ "id": a2_id, "decision": "approve" })).await.unwrap();
    reg.call(&hub, &dev, "task_delete", json!({ "id": tid })).await.unwrap();

    // 2. Stale pending card under v2 -> edit policy to v3 -> retry retires stale pending card and parks v3 card.
    let tid2 = hub
        .db()
        .write(|tx| {
            let now = ua_core::time::now();
            tx.execute(
                "INSERT INTO tasks (org_id, title, status, priority, project, created_at, updated_at) \
                 VALUES ('default', 'f1-pending', 'open', 'med', 'default', ?1, ?1)",
                rusqlite::params![now],
            )?;
            Ok(tx.last_insert_rowid())
        })
        .unwrap();
    let err_p1 = reg.call(&hub, &dev, "task_delete", json!({ "id": tid2 })).await.unwrap_err();
    let ua_core::UaError::ApprovalRequired { approval_id: p1, .. } = err_p1 else {
        panic!("expected pending p1: {err_p1:?}");
    };
    let v3_text = "rules:\n  - {name: gate_delete_v3, type: tool, tool: task_delete, action: require_approval}\n  - {name: allow_rest, type: tool, tool: \"*\", action: allow}\n";
    std::fs::write(&policy_path, v3_text).unwrap();
    ua_tools::policy::invalidate(&policy_path);
    let err_p2 = reg.call(&hub, &dev, "task_delete", json!({ "id": tid2 })).await.unwrap_err();
    let ua_core::UaError::ApprovalRequired { approval_id: p2, .. } = err_p2 else {
        panic!("expected pending p2: {err_p2:?}");
    };
    assert_ne!(p2, p1);
    let p1_status: String = hub
        .db()
        .read(|c| Ok(c.query_row("SELECT status FROM approvals WHERE id = ?1", [p1], |r| r.get(0))?))
        .unwrap();
    assert_eq!(p1_status, "expired", "stale pending card under old digest must be retired");

    // 3. Reusable session pass with changed policy: retired on mismatch, parks new request, recovers cleanly.
    let now = ua_core::time::now();
    let agent_id = "agent-f1-reusable";
    let anchor = "cred:cred-f1-1";
    hub.db()
        .write(|tx| {
            tx.execute(
                "UPDATE orgs SET approval_reusable_pass_tools = '[\"task_add\"]' WHERE id = 'default'",
                [],
            )?;
            tx.execute(
                "INSERT OR IGNORE INTO agents (org_id, label, agent_id, created_at, updated_at) \
                 VALUES ('default', 'builder-r', ?1, ?2, ?2)",
                rusqlite::params![agent_id, now],
            )?;
            tx.execute(
                "INSERT INTO session_credentials \
                 (org_id, credential_id, token_sha256, agent_label, node, item_id, attempt, \
                  tools_json, issued_by, issued_at, idle_expires_at, expires_at, kind) \
                 VALUES ('default', 'cred-f1-1', 'hash-f1-1', 'builder-r', 'node-1', 'item-1', 1, \
                         '[\"task_add\"]', 'operator', ?1, '2099-01-01T00:00:00+00:00', \
                         '2099-01-01T00:00:00+00:00', 'node')",
                rusqlite::params![now],
            )?;
            Ok(())
        })
        .unwrap();
    let mut rdev = agent_caller("builder-r");
    rdev.principal_kind = Some(ua_core::PrincipalKind::Agent);
    rdev.principal_id = Some(agent_id.into());

    let err_r1 = ua_tools::approvals::with_verified_session_anchor(
        Some(anchor.to_string()),
        reg.call(&hub, &rdev, "task_add", json!({ "title": "reusable-1" })),
    )
    .await
    .unwrap_err();
    let ua_core::UaError::ApprovalRequired { approval_id: ra1, .. } = err_r1 else {
        panic!("expected pending ra1: {err_r1:?}");
    };
    reg.call(
        &hub,
        &op,
        "approval_resolve",
        json!({ "id": ra1, "decision": "approve", "pass_scope": "session" }),
    )
    .await
    .unwrap();
    // Works under v3, and records consume-time policy on both the source
    // approval row and the `agent.approval.consumed` ledger event (Devin #5).
    ua_tools::approvals::with_verified_session_anchor(
        Some(anchor.to_string()),
        reg.call(&hub, &rdev, "task_add", json!({ "title": "reusable-1" })),
    )
    .await
    .unwrap();
    let v3_sha = ua_tools::policy_binding::policy_text_sha256(v3_text).unwrap();
    let (reusable_consumed_dig, reusable_consumed_mode): (Option<String>, Option<String>) = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT consumed_policy_digest, consumed_policy_binding_mode FROM approvals WHERE id = ?1",
                [ra1],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .unwrap();
    assert_eq!(reusable_consumed_dig.as_deref(), Some(v3_sha.as_str()));
    assert_eq!(reusable_consumed_mode.as_deref(), Some("unregistered_drift"));
    let reusable_consumed_ev: String = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT payload FROM event_log WHERE channel = 'agent.approval.consumed' \
                 ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    let reusable_ev_json: Value = serde_json::from_str(&reusable_consumed_ev).unwrap();
    assert_eq!(reusable_ev_json["approval_id"].as_i64(), Some(ra1));
    assert_eq!(reusable_ev_json["policy_document_sha256"].as_str(), Some(v3_sha.as_str()));
    assert_eq!(reusable_ev_json["policy_binding_mode"].as_str(), Some("unregistered_drift"));

    // Change policy to v4 -> reusable pass is retired, binding_changed returned naming new approval id,
    // and approving the new session pass lets subsequent calls succeed.
    let v4_text = "rules:\n  - {name: gate_delete_v4, type: tool, tool: task_delete, action: require_approval}\n  - {name: allow_rest, type: tool, tool: \"*\", action: allow}\n";
    std::fs::write(&policy_path, v4_text).unwrap();
    ua_tools::policy::invalidate(&policy_path);
    let err_r_chg = ua_tools::approvals::with_verified_session_anchor(
        Some(anchor.to_string()),
        reg.call(&hub, &rdev, "task_add", json!({ "title": "reusable-2" })),
    )
    .await
    .unwrap_err();
    assert_eq!(err_r_chg.reason_code(), Some("binding_changed"), "{err_r_chg:?}");
    let ra2: i64 = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT id FROM approvals WHERE tool = 'task_add' AND status = 'pending' ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    reg.call(
        &hub,
        &op,
        "approval_resolve",
        json!({ "id": ra2, "decision": "approve", "pass_scope": "session" }),
    )
    .await
    .unwrap();
    ua_tools::approvals::with_verified_session_anchor(
        Some(anchor.to_string()),
        reg.call(&hub, &rdev, "task_add", json!({ "title": "reusable-2" })),
    )
    .await
    .unwrap();
}

/// Finding #2: `require_captured_policy = true` must exempt `config_revision_manage(action="capture")`
/// so an operator can recover from drift (drift -> refused -> capture -> works).
#[tokio::test]
async fn require_captured_policy_exempts_capture_and_recovers_from_drift() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let policy_path = tmp.path().join("policy.yaml");
    std::fs::write(&policy_path, "rules:\n  - {name: allow_all, type: tool, tool: \"*\", action: allow}\n")
        .unwrap();

    let hub = make_hub(&tmp.path().join("h-f2"), &ws, Some(policy_path.clone()), true);
    let reg = builtin_registry();
    let op = operator_caller();
    let dev = agent_caller("builder-1");

    // 1. Uncaptured drift refuses ordinary tool calls, while `system_doctor`
    //    stays accessible so operators can see the MISCONFIGURED status.
    let err = reg.call(&hub, &dev, "task_add", json!({ "title": "blocked-by-drift" })).await.unwrap_err();
    assert_eq!(err.reason_code(), Some("uncaptured_policy_drift"), "{err:?}");
    let doc = reg.call(&hub, &op, "system_doctor", json!({})).await.unwrap();
    let doc_policy = doc["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["capability"] == "policy_file")
        .cloned()
        .expect("policy_file check");
    assert_eq!(doc_policy["status"], "MISCONFIGURED", "{doc_policy}");

    // 2. Capture action is exempted from the drift block so operator can capture rev 1.
    reg.call(&hub, &op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" }))
        .await
        .unwrap();

    // 3. After capture, normal tool calls succeed.
    reg.call(&hub, &dev, "task_add", json!({ "title": "works-after-capture" })).await.unwrap();

    // 4. Subsequent edit re-triggers drift -> capture recovers again.
    std::fs::write(&policy_path, "rules:\n  - {name: allow_v2, type: tool, tool: \"*\", action: allow}\n")
        .unwrap();
    ua_tools::policy::invalidate(&policy_path);
    let err2 = reg.call(&hub, &dev, "task_add", json!({ "title": "blocked-again" })).await.unwrap_err();
    assert_eq!(err2.reason_code(), Some("uncaptured_policy_drift"), "{err2:?}");
    reg.call(&hub, &op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" }))
        .await
        .unwrap();
    reg.call(&hub, &dev, "task_add", json!({ "title": "works-after-capture-2" })).await.unwrap();

    // 5. Capture itself gated by a policy rule under `require_captured_policy = true`
    //    (Devin #2 & #4):
    //    - `approval_pending`, `approval_resolve`, and `system_doctor` remain usable during drift;
    //    - an approved non-capture call is STILL refused with `uncaptured_policy_drift`;
    //    - approving the capture card lets `config_revision_manage(action="capture")` succeed.
    let gated_policy = tmp.path().join("policy-gated-capture.yaml");
    std::fs::write(
        &gated_policy,
        "rules:\n  - {name: gate_capture, type: tool, tool: \"config_revision_manage:capture\", action: require_approval}\n  - {name: gate_delete, type: tool, tool: task_delete, action: require_approval}\n  - {name: allow_all, type: tool, tool: \"*\", action: allow}\n",
    )
    .unwrap();
    let mut cfg2 = Config::for_home(tmp.path().join("h-f2-gated"));
    cfg2.workspace = Some(ws.clone());
    cfg2.enforce_auth = true;
    cfg2.human_identities = vec!["operator".into(), "operator-2".into()];
    cfg2.policy_file = Some(gated_policy.clone());
    cfg2.require_captured_policy = true;
    let hub2 = Hub::in_memory(cfg2).unwrap();
    let mut op2 = operator_caller();
    op2.label = "operator-2".into();

    // Seed a task and a pre-approved non-capture approval under the current (drifted) policy
    // to prove that even an approved non-capture call is still refused during strict drift.
    let tid_nc: i64 = hub2
        .db()
        .write(|tx| {
            let now = ua_core::time::now();
            tx.execute(
                "INSERT INTO tasks (org_id, title, status, priority, project, created_at, updated_at) \
                 VALUES ('default', 'non-capture', 'open', 'med', 'default', ?1, ?1)",
                rusqlite::params![now],
            )?;
            let tid = tx.last_insert_rowid();
            let payload = serde_json::to_string(&json!({ "id": tid })).unwrap();
            let live_sha = ua_tools::policy_binding::policy_text_sha256(
                &std::fs::read_to_string(&gated_policy).unwrap(),
            )
            .unwrap();
            tx.execute(
                "INSERT INTO approvals (org_id, tool, payload, requested_by, status, resolved_by, \
                 resolved_at, created_at, updated_at, policy_digest, policy_binding_mode) \
                 VALUES ('default', 'task_delete', ?1, 'builder-1', 'approved', 'operator', ?2, ?2, ?2, ?3, 'unregistered_drift')",
                rusqlite::params![payload, now, live_sha],
            )?;
            Ok(tid)
        })
        .unwrap();

    // Approved non-capture call MUST still be refused during strict drift (both at admission and in gate).
    let nc_err = reg.call(&hub2, &dev, "task_delete", json!({ "id": tid_nc })).await.unwrap_err();
    assert_eq!(nc_err.reason_code(), Some("uncaptured_policy_drift"), "{nc_err:?}");
    let nc_gate_err = hub2
        .db()
        .write(|tx| ua_tools::approvals::gate(tx, hub2.cfg(), &dev, "task_delete", &json!({ "id": tid_nc })))
        .unwrap_err();
    assert_eq!(nc_gate_err.reason_code(), Some("uncaptured_policy_drift"), "{nc_gate_err:?}");

    // `system_doctor` is still readable and reports MISCONFIGURED.
    let doc2 = reg.call(&hub2, &op, "system_doctor", json!({})).await.unwrap();
    let doc2_policy = doc2["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["capability"] == "policy_file")
        .cloned()
        .expect("policy_file check");
    assert_eq!(doc2_policy["status"], "MISCONFIGURED", "{doc2_policy}");

    // Capture parks an approval card because of `gate_capture`.
    let cap_err = reg
        .call(&hub2, &op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" }))
        .await
        .unwrap_err();
    let ua_core::UaError::ApprovalRequired { approval_id: cap_aid, .. } = cap_err else {
        panic!("expected ApprovalRequired for gated capture, got {cap_err:?}");
    };
    // `approval_pending` and `approval_resolve` work during strict drift.
    let pending = reg.call(&hub2, &op2, "approval_pending", json!({})).await.unwrap();
    assert!(
        pending["pending"].as_array().unwrap().iter().any(|r| r["id"].as_i64() == Some(cap_aid)),
        "capture approval {cap_aid} must appear in approval_pending during drift: {pending}"
    );
    reg.call(&hub2, &op2, "approval_resolve", json!({ "id": cap_aid, "decision": "approve" })).await.unwrap();
    // Retry capture -> consumes approval via `config_revision_manage:capture` and captures rev 1.
    reg.call(&hub2, &op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" }))
        .await
        .unwrap();
    // Normal calls now work!
    reg.call(&hub2, &dev, "task_add", json!({ "title": "works-after-gated-capture" })).await.unwrap();
}

/// Finding #3 (3a, 3b) + one-time approval E2E v5 trace (hub & org).
#[tokio::test]
async fn v5_end_to_end_one_time_approval_and_same_digest_revisions_3a_3b() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(&ws).unwrap();
    init_repo(&ws);
    let policy_path = tmp.path().join("policy.yaml");
    let v1_text = "rules:\n  - {name: allow_all, type: tool, tool: \"*\", action: allow}\n";
    std::fs::write(&policy_path, v1_text).unwrap();
    let v1_sha = ua_tools::policy_binding::policy_text_sha256(v1_text).unwrap();

    let reg = builtin_registry();
    let op = operator_caller();
    let dev = agent_caller("builder-1");
    let rev = agent_caller("reviewer-1");
    let sk = SigningKey::from_bytes(&[0x44; 32]);
    let key_id = "k-s1-3ab";
    let trust = BundleVerifyTrust::from_anchor(TrustAnchor {
        key_id: key_id.into(),
        public_key: hex::encode(sk.verifying_key().to_bytes()),
    });

    let make_branch = |branch: &str, file: &str| {
        git(&ws, &["checkout", "-b", branch]);
        std::fs::write(ws.join(file), format!("{branch}\n")).unwrap();
        git(&ws, &["add", file]);
        git(&ws, &["commit", "-m", &format!("feat: {branch}")]);
        let head = git(&ws, &["rev-parse", "HEAD"]);
        git(&ws, &["checkout", "main"]);
        head
    };

    // --- 1. Clean one-time approval (`approval_id`) under captured rev 1 -> hub proven-match + org hub-assertion ---
    let hub1 = make_hub(&tmp.path().join("h-appr"), &ws, Some(policy_path.clone()), false);
    reg.call(&hub1, &op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" }))
        .await
        .unwrap();
    reg.call(
        &hub1,
        &op,
        "coordination_manage",
        json!({ "action": "project_repo_bind", "params": { "project": "default", "repo": "acme/widget" } }),
    )
    .await
    .unwrap();
    let _h1 = make_branch("feat/appr-1", "a1.txt");
    let t1 =
        reg.call(&hub1, &dev, "task_add", json!({ "title": "appr-1", "project": "default" })).await.unwrap()
            ["id"]
            .as_i64()
            .unwrap();
    reg.call(&hub1, &dev, "task_claim", json!({ "id": t1, "branch": "feat/appr-1" })).await.unwrap();
    reg.call(&hub1, &dev, "task_update", json!({ "id": t1, "status": "done" })).await.unwrap();
    let err = reg.call(&hub1, &rev, "git_merge_task", json!({ "task_id": t1 })).await.unwrap_err();
    let ua_core::UaError::ApprovalRequired { approval_id: aid1, .. } = err else {
        panic!("expected pending merge approval: {err:?}");
    };
    reg.call(&hub1, &op, "approval_resolve", json!({ "id": aid1, "decision": "approve" })).await.unwrap();
    reg.call(&hub1, &rev, "git_merge_task", json!({ "task_id": t1 })).await.unwrap();

    let cp1 = write_signed_hub_checkpoint(&hub1, &sk, key_id, "cp-appr-1");
    let hub1_dir = tempfile::tempdir().unwrap();
    hub1.db()
        .read(|c| {
            export_bundle(
                c,
                hub1_dir.path(),
                &ExportBundleOptions {
                    checkpoint_id: cp1,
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
    sign_bundle_offline(hub1_dir.path(), &sk, key_id);
    let hub1_normal = verify_bundle_dir(hub1_dir.path(), &trust).unwrap();
    assert!(hub1_normal.ok && hub1_normal.exit_code == 0, "approval hub v5 failed: {hub1_normal:?}");
    assert_eq!(hub1_normal.policy_trace.as_ref().map(|p| p.result), Some(TraceResult::ProvenMatch));
    assert_eq!(hub1_normal.attempt_trace.as_ref().map(|a| a.result), Some(TraceResult::MissingLegacy));
    let hub1_strict = verify_bundle_dir_with_options(
        hub1_dir.path(),
        &trust,
        MAX_BUNDLE_FILE_BYTES,
        MAX_BUNDLE_TOTAL_BYTES,
        true,
    )
    .unwrap();
    assert!(
        !hub1_strict.ok && hub1_strict.exit_code == 2,
        "unbound approval merge must exit 2 under strict: {hub1_strict:?}"
    );

    let org1_inline = hub1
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
    let org1_dir = tempfile::tempdir().unwrap();
    materialize_inline(org1_dir.path(), &org1_inline.files);
    sign_bundle_offline(org1_dir.path(), &sk, key_id);
    let org1_v = verify_bundle_dir(org1_dir.path(), &trust).unwrap();
    assert!(org1_v.ok);
    assert_eq!(org1_v.policy_trace.as_ref().map(|p| p.result), Some(TraceResult::HubAssertion));
    assert_eq!(org1_v.policy_trace.as_ref().map(|p| p.reason.as_str()), Some("org_bundle_policy_withheld"));

    // --- 2. Case 3(a) E2E: request/approve under uncaptured file, capture same file as rev 1, merge ---
    let hub3a = make_hub(&tmp.path().join("h-3a"), &ws, Some(policy_path.clone()), false);
    reg.call(
        &hub3a,
        &op,
        "coordination_manage",
        json!({ "action": "project_repo_bind", "params": { "project": "default", "repo": "acme/widget" } }),
    )
    .await
    .unwrap();
    let _h3a = make_branch("feat/3a", "a3a.txt");
    let t3a = reg
        .call(&hub3a, &dev, "task_add", json!({ "title": "t-3a", "project": "default" }))
        .await
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    reg.call(&hub3a, &dev, "task_claim", json!({ "id": t3a, "branch": "feat/3a" })).await.unwrap();
    reg.call(&hub3a, &dev, "task_update", json!({ "id": t3a, "status": "done" })).await.unwrap();
    let err3a = reg.call(&hub3a, &rev, "git_merge_task", json!({ "task_id": t3a })).await.unwrap_err();
    let ua_core::UaError::ApprovalRequired { approval_id: aid3a, .. } = err3a else {
        panic!("expected pending 3a: {err3a:?}");
    };
    reg.call(&hub3a, &op, "approval_resolve", json!({ "id": aid3a, "decision": "approve" })).await.unwrap();
    // Now capture the exact same policy file as rev 1 before consuming!
    reg.call(&hub3a, &op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" }))
        .await
        .unwrap();
    reg.call(&hub3a, &rev, "git_merge_task", json!({ "task_id": t3a })).await.unwrap();
    let cp3a = write_signed_hub_checkpoint(&hub3a, &sk, key_id, "cp-3a");
    let dir3a = tempfile::tempdir().unwrap();
    hub3a
        .db()
        .read(|c| {
            export_bundle(
                c,
                dir3a.path(),
                &ExportBundleOptions {
                    checkpoint_id: cp3a,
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
    sign_bundle_offline(dir3a.path(), &sk, key_id);
    let v3a = verify_bundle_dir(dir3a.path(), &trust).unwrap();
    assert!(v3a.ok && v3a.exit_code == 0, "Case 3(a) E2E must not mismatch: {v3a:?}");
    assert_eq!(v3a.policy_trace.as_ref().map(|p| p.result), Some(TraceResult::HubAssertion));

    // --- 3. Case 3(b) E2E: record at rev 1, comment-only edit + capture rev 2 (same digest), merge ---
    let hub3b = make_hub(&tmp.path().join("h-3b"), &ws, Some(policy_path.clone()), false);
    reg.call(&hub3b, &op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" }))
        .await
        .unwrap();
    reg.call(
        &hub3b,
        &op,
        "coordination_manage",
        json!({ "action": "project_repo_bind", "params": { "project": "default", "repo": "acme/widget" } }),
    )
    .await
    .unwrap();
    let h3b = make_branch("feat/3b", "a3b.txt");
    let t3b = reg
        .call(&hub3b, &dev, "task_add", json!({ "title": "t-3b", "project": "default" }))
        .await
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    reg.call(&hub3b, &dev, "task_claim", json!({ "id": t3b, "branch": "feat/3b" })).await.unwrap();
    let auth3b = reg
        .call(
            &hub3b,
            &op,
            "policy_authorization_record",
            json!({ "repo": "acme/widget", "head_sha": h3b, "task_id": t3b, "policy_ref": "release-policy-1" }),
        )
        .await
        .unwrap()["authorization"]["id"]
        .as_i64()
        .unwrap();
    reg.call(&hub3b, &dev, "task_update", json!({ "id": t3b, "status": "done" })).await.unwrap();
    // Comment-only edit + capture -> rev 2 with identical canonical document_sha256.
    std::fs::write(&policy_path, format!("# comment-only edit\n{v1_text}")).unwrap();
    ua_tools::policy::invalidate(&policy_path);
    reg.call(&hub3b, &op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" }))
        .await
        .unwrap();
    reg.call(&hub3b, &rev, "git_merge_task", json!({ "task_id": t3b, "policy_authorization_id": auth3b }))
        .await
        .unwrap();
    let cp3b = write_signed_hub_checkpoint(&hub3b, &sk, key_id, "cp-3b");
    let dir3b = tempfile::tempdir().unwrap();
    hub3b
        .db()
        .read(|c| {
            export_bundle(
                c,
                dir3b.path(),
                &ExportBundleOptions {
                    checkpoint_id: cp3b,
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
    sign_bundle_offline(dir3b.path(), &sk, key_id);
    let v3b_normal = verify_bundle_dir(dir3b.path(), &trust).unwrap();
    assert!(v3b_normal.ok && v3b_normal.exit_code == 0, "Case 3(b) E2E failed: {v3b_normal:?}");
    let pt3b = v3b_normal.policy_trace.expect("policy_trace");
    assert_eq!(pt3b.result, TraceResult::ProvenMatch);
    assert_eq!(pt3b.policy_document_sha256.as_deref(), Some(v1_sha.as_str()));
    let v3b_strict = verify_bundle_dir_with_options(
        dir3b.path(),
        &trust,
        MAX_BUNDLE_FILE_BYTES,
        MAX_BUNDLE_TOTAL_BYTES,
        true,
    )
    .unwrap();
    assert!(
        !v3b_strict.ok && v3b_strict.exit_code == 2,
        "unbound Case 3(b) merge must exit 2 under strict: {v3b_strict:?}"
    );
}

/// Devin findings #1 & #7 (red-before-green):
/// - Finding #1: record/approve under captured A (rev 1), capture B (rev 2), restore A on disk
///   WITHOUT capturing, then merge -> live spend is `unregistered_drift`, so exported hub v5
///   bundle MUST verify as `hub-assertion` (`unregistered_drift`, exit 0 normal / exit 2 strict),
///   NEVER `mismatch` (exit 1) — for BOTH standing policy authorizations and one-time approvals.
/// - Finding #7: a rule name containing spaces (`"Release review"`) is kept on the `approvals`
///   row, omitted from the `agent.approval.requested` ledger payload, and exports in clear
///   (NOT redacted as `unlisted_payload`).
#[tokio::test]
async fn restore_policy_a_without_capture_verifies_as_drift_and_spaced_rule_exports_in_clear() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(&ws).unwrap();
    init_repo(&ws);
    let policy_path = tmp.path().join("policy.yaml");
    let policy_a = "rules:\n  - {name: \"Release review\", type: tool, tool: task_delete, action: require_approval}\n  - {name: allow_rest, type: tool, tool: \"*\", action: allow}\n";
    let policy_b = "rules:\n  - {name: \"Release review v2\", type: tool, tool: task_delete, action: require_approval}\n  - {name: allow_rest, type: tool, tool: \"*\", action: allow}\n";

    let reg = builtin_registry();
    let op = operator_caller();
    let dev = agent_caller("builder-1");
    let rev = agent_caller("reviewer-1");
    let sk = SigningKey::from_bytes(&[0x56; 32]);
    let key_id = "k-s1-devin17";
    let trust = BundleVerifyTrust::from_anchor(TrustAnchor {
        key_id: key_id.into(),
        public_key: hex::encode(sk.verifying_key().to_bytes()),
    });

    let make_branch = |branch: &str, file: &str| {
        git(&ws, &["checkout", "-b", branch]);
        std::fs::write(ws.join(file), format!("{branch}\n")).unwrap();
        git(&ws, &["add", file]);
        git(&ws, &["commit", "-m", &format!("feat: {branch}")]);
        let head = git(&ws, &["rev-parse", "HEAD"]);
        git(&ws, &["checkout", "main"]);
        head
    };

    // --- 1a. Standing policy_authorization: capture A -> record -> capture B -> restore A (uncaptured) -> merge ---
    std::fs::write(&policy_path, policy_a).unwrap();
    ua_tools::policy::invalidate(&policy_path);
    let hub_auth = make_hub(&tmp.path().join("h-d1a"), &ws, Some(policy_path.clone()), false);
    reg.call(&hub_auth, &op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" }))
        .await
        .unwrap();
    reg.call(
        &hub_auth,
        &op,
        "coordination_manage",
        json!({ "action": "project_repo_bind", "params": { "project": "default", "repo": "acme/widget" } }),
    )
    .await
    .unwrap();
    let ha = make_branch("feat/d1-auth", "d1a.txt");
    let ta = reg
        .call(&hub_auth, &dev, "task_add", json!({ "title": "d1-auth", "project": "default" }))
        .await
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    reg.call(&hub_auth, &dev, "task_claim", json!({ "id": ta, "branch": "feat/d1-auth" })).await.unwrap();
    let auth_id = reg
        .call(
            &hub_auth,
            &op,
            "policy_authorization_record",
            json!({ "repo": "acme/widget", "head_sha": ha, "task_id": ta, "policy_ref": "release-policy-a" }),
        )
        .await
        .unwrap()["authorization"]["id"]
        .as_i64()
        .unwrap();
    reg.call(&hub_auth, &dev, "task_update", json!({ "id": ta, "status": "done" })).await.unwrap();
    // Capture B (rev 2), then restore A on disk without capturing.
    std::fs::write(&policy_path, policy_b).unwrap();
    ua_tools::policy::invalidate(&policy_path);
    reg.call(&hub_auth, &op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" }))
        .await
        .unwrap();
    std::fs::write(&policy_path, policy_a).unwrap();
    ua_tools::policy::invalidate(&policy_path);
    reg.call(&hub_auth, &rev, "git_merge_task", json!({ "task_id": ta, "policy_authorization_id": auth_id }))
        .await
        .unwrap();

    let cp_a = write_signed_hub_checkpoint(&hub_auth, &sk, key_id, "cp-d1a");
    let dir_a = tempfile::tempdir().unwrap();
    hub_auth
        .db()
        .read(|c| {
            export_bundle(
                c,
                dir_a.path(),
                &ExportBundleOptions {
                    checkpoint_id: cp_a,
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
    sign_bundle_offline(dir_a.path(), &sk, key_id);
    let va = verify_bundle_dir(dir_a.path(), &trust).unwrap();
    assert!(va.ok && va.exit_code == 0, "restored-A authz merge must verify as drift, not mismatch: {va:?}");
    let pta = va.policy_trace.expect("policy_trace");
    assert_eq!(pta.result, TraceResult::HubAssertion);
    assert_eq!(pta.reason, "unregistered_drift");

    // --- 1b. One-time approval: capture A -> request+approve -> capture B -> restore A -> merge ---
    std::fs::write(&policy_path, policy_a).unwrap();
    ua_tools::policy::invalidate(&policy_path);
    let hub_appr = make_hub(&tmp.path().join("h-d1b"), &ws, Some(policy_path.clone()), false);
    reg.call(&hub_appr, &op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" }))
        .await
        .unwrap();
    reg.call(
        &hub_appr,
        &op,
        "coordination_manage",
        json!({ "action": "project_repo_bind", "params": { "project": "default", "repo": "acme/widget" } }),
    )
    .await
    .unwrap();
    let _hb = make_branch("feat/d1-appr", "d1b.txt");
    let tb = reg
        .call(&hub_appr, &dev, "task_add", json!({ "title": "d1-appr", "project": "default" }))
        .await
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    reg.call(&hub_appr, &dev, "task_claim", json!({ "id": tb, "branch": "feat/d1-appr" })).await.unwrap();
    reg.call(&hub_appr, &dev, "task_update", json!({ "id": tb, "status": "done" })).await.unwrap();
    let err_b = reg.call(&hub_appr, &rev, "git_merge_task", json!({ "task_id": tb })).await.unwrap_err();
    let ua_core::UaError::ApprovalRequired { approval_id: aid_b, .. } = err_b else {
        panic!("expected pending merge approval: {err_b:?}");
    };
    reg.call(&hub_appr, &op, "approval_resolve", json!({ "id": aid_b, "decision": "approve" }))
        .await
        .unwrap();
    std::fs::write(&policy_path, policy_b).unwrap();
    ua_tools::policy::invalidate(&policy_path);
    reg.call(&hub_appr, &op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" }))
        .await
        .unwrap();
    std::fs::write(&policy_path, policy_a).unwrap();
    ua_tools::policy::invalidate(&policy_path);
    reg.call(&hub_appr, &rev, "git_merge_task", json!({ "task_id": tb })).await.unwrap();

    // Also exercise Finding #7 on the same hub: spaced policy rule `"Release review"` on `task_delete`.
    let td = reg
        .call(&hub_appr, &dev, "task_add", json!({ "title": "spaced-rule", "project": "default" }))
        .await
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    let err_d = reg.call(&hub_appr, &dev, "task_delete", json!({ "id": td })).await.unwrap_err();
    let ua_core::UaError::ApprovalRequired { approval_id: aid_d, .. } = err_d else {
        panic!("expected pending spaced-rule approval: {err_d:?}");
    };
    let stored_rule: Option<String> = hub_appr
        .db()
        .read(|c| Ok(c.query_row("SELECT policy_rule FROM approvals WHERE id = ?1", [aid_d], |r| r.get(0))?))
        .unwrap();
    assert_eq!(stored_rule.as_deref(), Some("Release review"), "full rule name kept on approvals row");

    let cp_b = write_signed_hub_checkpoint(&hub_appr, &sk, key_id, "cp-d1b");
    let dir_b = tempfile::tempdir().unwrap();
    hub_appr
        .db()
        .read(|c| {
            export_bundle(
                c,
                dir_b.path(),
                &ExportBundleOptions {
                    checkpoint_id: cp_b,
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
    sign_bundle_offline(dir_b.path(), &sk, key_id);
    let vb = verify_bundle_dir(dir_b.path(), &trust).unwrap();
    assert!(vb.ok && vb.exit_code == 0, "restored-A approval merge must verify as drift: {vb:?}");
    let ptb = vb.policy_trace.expect("policy_trace");
    assert_eq!(ptb.result, TraceResult::HubAssertion);
    assert_eq!(ptb.reason, "unregistered_drift");
}

/// Devin finding #7 (red-before-green): a policy rule named `"Release review"` (with space)
/// is kept on the `approvals` row while omitted from `agent.approval.requested` ledger payload
/// so the row exports IN CLEAR rather than being redacted as `unlisted_payload`.
#[tokio::test]
async fn spaced_policy_rule_name_exports_approval_requested_in_clear() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let policy_path = tmp.path().join("policy.yaml");
    std::fs::write(
        &policy_path,
        "rules:\n  - {name: \"Release review\", type: tool, tool: task_delete, action: require_approval}\n  - {name: allow_rest, type: tool, tool: \"*\", action: allow}\n",
    )
    .unwrap();

    let hub = make_hub(&tmp.path().join("h-d7"), &ws, Some(policy_path), false);
    let reg = builtin_registry();
    let dev = agent_caller("builder-1");
    let sk = SigningKey::from_bytes(&[0x57; 32]);
    let key_id = "k-s1-d7";

    let td = reg
        .call(&hub, &dev, "task_add", json!({ "title": "spaced-rule", "project": "default" }))
        .await
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    let err_d = reg.call(&hub, &dev, "task_delete", json!({ "id": td })).await.unwrap_err();
    let ua_core::UaError::ApprovalRequired { approval_id: aid_d, .. } = err_d else {
        panic!("expected pending spaced-rule approval: {err_d:?}");
    };
    let stored_rule: Option<String> = hub
        .db()
        .read(|c| Ok(c.query_row("SELECT policy_rule FROM approvals WHERE id = ?1", [aid_d], |r| r.get(0))?))
        .unwrap();
    assert_eq!(stored_rule.as_deref(), Some("Release review"), "full rule name kept on approvals row");

    let cp = write_signed_hub_checkpoint(&hub, &sk, key_id, "cp-d7");
    let dir = tempfile::tempdir().unwrap();
    hub.db()
        .read(|c| {
            export_bundle(
                c,
                dir.path(),
                &ExportBundleOptions {
                    checkpoint_id: cp,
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
    let events_jsonl = std::fs::read_to_string(dir.path().join("ledger/events.jsonl")).unwrap();
    let has_clear_spaced_req = events_jsonl.lines().any(|line| {
        let Ok(ev) = serde_json::from_str::<Value>(line) else { return false };
        ev["channel"] == "agent.approval.requested"
            && !ev["redacted"].as_bool().unwrap_or(false)
            && ev["payload"].as_str().is_some_and(|p| p.contains(&format!("\"approval_id\":{aid_d}")))
    });
    assert!(
        has_clear_spaced_req,
        "agent.approval.requested for spaced rule 'Release review' must export in clear"
    );
}

/// Item 21: a drifted policy file that only refuses calls (both without and with
/// a reservation-needing rule) MUST still record exactly one `agent.policy.observed`
/// event with that digest on the first denied call, and still one after a second.
#[tokio::test]
async fn denied_calls_under_drifted_policy_record_observed_digest_once() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let reg = builtin_registry();
    let dev = agent_caller("builder-1");

    for (tag, policy_yaml) in [
        ("deny-no-reserve", "rules:\n  - {name: deny_tasks, type: tool, tool: \"task_*\", action: deny}\n"),
        (
            "deny-with-reserve",
            "rules:\n  - {name: deny_tasks, type: tool, tool: \"task_*\", action: deny}\n  - {name: cap_other, type: rate_limit, tool: \"memory_save\", max_calls: 5, window_seconds: 60, action: deny}\n",
        ),
    ] {
        let policy_path = tmp.path().join(format!("policy-{tag}.yaml"));
        std::fs::write(&policy_path, policy_yaml).unwrap();
        let expected_sha = ua_tools::policy_binding::policy_text_sha256(policy_yaml).unwrap();

        let hub = make_hub(&tmp.path().join(format!("h-{tag}")), &ws, Some(policy_path), false);
        let err1 = reg.call(&hub, &dev, "task_add", json!({ "title": "denied-1" })).await.unwrap_err();
        assert_eq!(err1.reason_code(), Some("policy_deny"), "{tag} first call: {err1:?}");

        let obs_after_1: Vec<String> = hub
            .db()
            .read(|c| {
                let mut stmt = c.prepare(
                    "SELECT payload FROM event_log WHERE channel = 'agent.policy.observed' ORDER BY seq",
                )?;
                let rows = stmt.query_map([], |r| r.get(0))?.collect::<Result<Vec<String>, _>>()?;
                Ok(rows)
            })
            .unwrap();
        assert_eq!(obs_after_1.len(), 1, "{tag}: expected 1 observed event after 1st deny: {obs_after_1:?}");
        let p: Value = serde_json::from_str(&obs_after_1[0]).unwrap();
        assert_eq!(p["policy_digest"].as_str(), Some(expected_sha.as_str()), "{tag}: {p}");
        assert_eq!(p["policy_binding_mode"].as_str(), Some("unregistered_drift"), "{tag}: {p}");

        let err2 = reg.call(&hub, &dev, "task_add", json!({ "title": "denied-2" })).await.unwrap_err();
        assert_eq!(err2.reason_code(), Some("policy_deny"), "{tag} second call: {err2:?}");

        let count_after_2: i64 = hub
            .db()
            .read(|c| {
                Ok(c.query_row(
                    "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.policy.observed'",
                    [],
                    |r| r.get(0),
                )?)
            })
            .unwrap();
        assert_eq!(count_after_2, 1, "{tag}: expected still 1 observed event after 2nd deny");
    }
}
