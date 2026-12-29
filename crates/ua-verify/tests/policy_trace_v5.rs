//! Offline `policy_trace` and `v5` bundle verification tests (`#3397` S1,
//! `docs/artifact-policy-attempt-binding.md` T3(a), T5, T6, T7(b), T10).
//!
//! Pure offline verification using only bundle directories and independently
//! pinned Ed25519 trust material (zero hub DB or network access).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use ua_verify::canonical::{entry_hash, sha256_hex, to_hub_canonical_string};
use ua_verify::dsse::{
    ATTESTATION_DSSE_FILE, BUNDLE_FORMAT_V4, BUNDLE_FORMAT_V5, CANONICALIZATION_RFC8785_JCS,
    DEFAULT_UA_V5_PREDICATE_TYPE, DSSE_PAYLOAD_TYPE_IN_TOTO, build_v4_statement, sign_dsse_ed25519,
};
use ua_verify::jcs::to_jcs_bytes;
use ua_verify::model::{
    ArtifactEntry, CHECKPOINT_FORMAT, Checkpoint, CheckpointFile, Class, Counts, Event, Manifest,
    PolicyRevision, Receipt, ReceiptActor, ReceiptLedgerRef, ReceiptResolver, Window, Withheld,
};
use ua_verify::{TraceResult, Trust, TrustKey, VerifyOptions, verify_bundle, verify_bundle_with_options};

fn v4_vector_bundle_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/evidence/vectors/v4/bundles/v4-valid-hub")
}

fn fixture_trust(key_id: &str, sk: &SigningKey) -> Trust {
    Trust {
        anchor: Some(TrustKey {
            key_id: key_id.into(),
            public_key: hex::encode(sk.verifying_key().to_bytes()),
        }),
        ..Trust::default()
    }
}

fn sign_checkpoint_digest(cp: &Checkpoint) -> String {
    sha256_hex(cp.digest_input().as_bytes())
}

fn make_event(seq: i64, channel: &str, payload: Value, originator: &str, prev_hash: &str) -> Event {
    let ulid = format!("01M0000000000000000000{:04}", seq);
    let created_at = format!("2026-12-28T00:00:{:02}Z", seq.min(59));
    let payload_str = to_hub_canonical_string(&payload);
    let hash = entry_hash(
        2,
        &ua_verify::canonical::RowFields {
            ulid: &ulid,
            channel,
            payload: &payload_str,
            originator: Some(originator),
            episode_id: None,
            causal_parent_id: None,
            created_at: &created_at,
            dedupe_key: None,
            prev_hash: Some(prev_hash),
            org_id: "default",
        },
    )
    .expect("valid hash_v=2 row");
    Event {
        seq: Some(seq),
        org_seq: None,
        ulid,
        channel: channel.into(),
        payload: payload_str,
        originator: Some(originator.into()),
        episode_id: None,
        causal_parent_id: None,
        created_at,
        dedupe_key: None,
        prev_hash: Some(prev_hash.into()),
        entry_hash: Some(hash),
        org_id: "default".into(),
        hash_v: 2,
        redacted: false,
        redacted_class: None,
    }
}

fn write_signed_v5_bundle(
    dir: &Path,
    sk: &SigningKey,
    key_id: &str,
    class: Class,
    events: &[Event],
    revisions: &[PolicyRevision],
    artifacts: &[ArtifactEntry],
) {
    let org_id = (class == Class::Org).then(|| "default".to_string());
    let mut events_bytes = Vec::new();
    for ev in events {
        events_bytes.extend_from_slice(&to_jcs_bytes(ev).unwrap());
        events_bytes.push(b'\n');
    }
    let last_ev = events.last().expect("at least one event");
    let window =
        Window { start: events.first().unwrap().created_at.clone(), end: last_ev.created_at.clone() };
    let org_chain = (class == Class::Org).then(|| {
        let mut acc = String::new();
        for ev in events {
            acc = ua_verify::canonical::org_chain_fold(&acc, ev.entry_hash.as_deref().unwrap());
        }
        acc
    });
    let cp = Checkpoint {
        checkpoint_id: "cp-v5-test-1".into(),
        class,
        org_id: org_id.clone(),
        seq: (class == Class::Hub).then(|| last_ev.seq.unwrap()),
        hash: (class == Class::Hub).then(|| last_ev.entry_hash.clone().unwrap()),
        window: (class == Class::Org).then(|| window.clone()),
        global_from_hash: (class == Class::Org).then(|| ua_verify::canonical::GENESIS.to_string()),
        global_head_hash: (class == Class::Org).then(|| last_ev.entry_hash.clone().unwrap()),
        org_row_count: (class == Class::Org).then_some(events.len() as i64),
        org_chain_hash: org_chain,
        key_id: key_id.into(),
        signed_at: "2026-12-28T00:01:00Z".into(),
    };
    let cp_digest = sign_checkpoint_digest(&cp);
    let cp_digest_bytes: [u8; 32] = hex::decode(&cp_digest).unwrap().try_into().unwrap();
    let cp_sig = hex::encode(sk.sign(&cp_digest_bytes).to_bytes());
    let cp_file = CheckpointFile {
        format: CHECKPOINT_FORMAT.into(),
        checkpoint: cp,
        digest: cp_digest,
        signature: Some(cp_sig),
    };

    let mut files_map: BTreeMap<String, Vec<u8>> = BTreeMap::from([
        ("artifacts/index.json".into(), to_jcs_bytes(&artifacts).unwrap()),
        ("computations/definitions.json".into(), to_jcs_bytes(&Vec::<Value>::new()).unwrap()),
        ("evidence/rows.jsonl".into(), Vec::new()),
        ("ledger/checkpoint.json".into(), to_jcs_bytes(&cp_file).unwrap()),
        ("ledger/events.jsonl".into(), events_bytes),
        ("policy/revisions.json".into(), to_jcs_bytes(&revisions).unwrap()),
        ("withheld.json".into(), to_jcs_bytes(&Withheld::default()).unwrap()),
    ]);
    // Synthesize matching `approvals/<id>.json` receipts for any clear
    // `agent.approval.resolved` events so core receipt cross-links verify.
    let mut approval_count = 0u64;
    for ev in events {
        if ev.redacted || ev.channel != "agent.approval.resolved" {
            continue;
        }
        let p: Value = serde_json::from_str(&ev.payload).unwrap();
        let aid = p["approval_id"].as_i64().unwrap();
        let req_ev = events.iter().find(|e| {
            !e.redacted
                && e.channel == "agent.approval.requested"
                && serde_json::from_str::<Value>(&e.payload).ok().and_then(|v| v["approval_id"].as_i64())
                    == Some(aid)
        });
        let req_p: Value =
            req_ev.and_then(|e| serde_json::from_str(&e.payload).ok()).unwrap_or_else(|| json!({}));
        let action_digest = req_p["payload_sha256"].as_str().unwrap_or(&"0".repeat(64)).to_string();
        let mut rec = Receipt {
            receipt_id: String::new(),
            approval_id: aid,
            org_id: ev.org_id.clone(),
            tool: req_p["tool"].as_str().unwrap_or("git_merge_task").to_string(),
            action_digest: action_digest.clone(),
            request_digest: action_digest,
            policy_revision: p["policy_revision"].as_i64(),
            policy_digest: p["policy_document_sha256"].as_str().map(str::to_string),
            requester: ReceiptActor {
                label: req_p["requested_by"].as_str().unwrap_or("builder-1").to_string(),
                kind: "agent".into(),
            },
            resolver: ReceiptResolver {
                label: p["resolved_by"].as_str().unwrap_or("operator").to_string(),
                kind: "human".into(),
                transport: Some("http".into()),
            },
            requester_pair: None,
            resolver_pair: None,
            requester_pair_source: Some("bundle".into()),
            requested_id_source: Some("approval_id".into()),
            requester_pair_ref: None,
            resolver_is_requester: false,
            resolver_is_requester_source: Some("label".into()),
            decision: match p["decision"].as_str().unwrap_or("approve") {
                "approve" => "approved",
                "deny" => "denied",
                other => other,
            }
            .to_string(),
            decided_at: ev.created_at.clone(),
            expires_at: None,
            ledger: ReceiptLedgerRef {
                seq: ev.seq,
                org_seq: ev.org_seq,
                hash: ev.entry_hash.clone().unwrap(),
            },
            run_id: None,
            attempt: None,
            covers: Vec::new(),
        };
        rec.receipt_id = rec.compute_receipt_id_for_format(BUNDLE_FORMAT_V5).unwrap();
        files_map.insert(format!("approvals/{aid}.json"), to_jcs_bytes(&rec).unwrap());
        approval_count += 1;
    }
    let mut file_hashes = BTreeMap::new();
    for (rel, bytes) in &files_map {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, bytes).unwrap();
        file_hashes.insert(rel.clone(), sha256_hex(bytes));
    }

    let mut manifest = Manifest {
        format: BUNDLE_FORMAT_V5.into(),
        canonicalization: Some(CANONICALIZATION_RFC8785_JCS.into()),
        class,
        org_id,
        artifact_content: "hash_only".into(),
        window,
        counts: Counts {
            events: events.len() as u64,
            redacted_events: 0,
            unhashed_legacy_prefix: 0,
            approvals: approval_count,
            evidence_rows: 0,
            policy_revisions: revisions.len() as u64,
            artifacts: artifacts.len() as u64,
            withheld_total: 0,
            computation_definitions: Some(0),
        },
        files: file_hashes,
        digest: String::new(),
        anchor: None,
        merkle: None,
    };
    manifest.digest = manifest.compute_digest().unwrap();
    let manifest_bytes = to_jcs_bytes(&manifest).unwrap();
    std::fs::write(dir.join("manifest.json"), &manifest_bytes).unwrap();

    let stmt =
        build_v4_statement(&manifest, &manifest_bytes, &cp_file, DEFAULT_UA_V5_PREDICATE_TYPE).unwrap();
    let payload_bytes = to_jcs_bytes(&stmt).unwrap();
    let env = sign_dsse_ed25519(sk, key_id, DSSE_PAYLOAD_TYPE_IN_TOTO, &payload_bytes);
    std::fs::write(dir.join(ATTESTATION_DSSE_FILE), to_jcs_bytes(&env).unwrap()).unwrap();
}

/// Pinned v4 vector test (T6 + T10 + maintainer note #1):
/// - Without `--require-proven-match`: v4 verifies cleanly with `policy_trace == None` (byte-identical behavior).
/// - With `--require-proven-match`: v4 returns the single pinned answer `missing-legacy`
///   (`inferred_pre_v5_bundle`, `independently_verified: false`, exit `2`).
#[test]
fn pinned_v4_vector_keeps_default_output_and_reports_missing_legacy_under_strict() {
    let dir = v4_vector_bundle_dir();
    if !dir.is_dir() {
        panic!("expected pinned v4 vector bundle at {}", dir.display());
    }
    let sk = SigningKey::from_bytes(&[0x42; 32]);
    let trust = fixture_trust("k-fixture-1", &sk);

    // Default verification: v4 unchanged (`policy_trace` omitted).
    let normal = verify_bundle(&dir, &trust);
    assert!(normal.ok, "pinned v4 vector must verify: {normal:?}");
    assert_eq!(normal.exit_code, 0);
    assert_eq!(normal.policy_trace, None, "v1-v4 default output must stay unchanged");

    // Strict provenance check: single pinned answer `missing-legacy`.
    let strict =
        verify_bundle_with_options(&dir, &trust, &VerifyOptions::core().with_require_proven_match(true));
    assert!(!strict.ok);
    assert_eq!(strict.exit_code, 2, "strict pre-v5 must exit 2: {strict:?}");
    assert_eq!(strict.reason.as_deref(), Some("proven_match_required"));
    let pt = strict.policy_trace.expect("strict check populates policy_trace");
    assert_eq!(pt.result, TraceResult::MissingLegacy);
    assert_eq!(pt.reason, "inferred_pre_v5_bundle");
    assert!(!pt.independently_verified);
}

/// T7(b) split: forge-reported merge (`agent.github.pr_merged`) with no hub-observed
/// `agent.git.merged` resolves to `hub-assertion` (`forge_merge_assertion`) and exits `2`
/// under `--require-proven-match`.
#[test]
fn v5_forge_only_merge_reports_hub_assertion_and_exits_2_under_strict() {
    let dir = tempfile::tempdir().unwrap();
    let sk = SigningKey::from_bytes(&[0x55; 32]);
    let key_id = "k-v5-forge";
    let head = "a".repeat(40);
    let merge_commit = "b".repeat(40);
    let ev1 = make_event(
        1,
        "agent.github.pr_merged",
        json!({
            "task_id": 7,
            "repo": "acme/widget",
            "pr": 42,
            "head": head,
            "merge_commit": merge_commit,
            "base_ref": "main",
            "merge_source": "webhook",
        }),
        "github",
        ua_verify::canonical::GENESIS,
    );
    write_signed_v5_bundle(dir.path(), &sk, key_id, Class::Hub, &[ev1], &[], &[]);
    let trust = fixture_trust(key_id, &sk);

    let normal = verify_bundle(dir.path(), &trust);
    assert!(normal.ok, "forge merge is a valid hub assertion: {normal:?}");
    let pt = normal.policy_trace.expect("v5 emits policy_trace by default");
    assert_eq!(pt.result, TraceResult::HubAssertion);
    assert_eq!(pt.reason, "forge_merge_assertion");
    assert!(!pt.independently_verified);

    let strict = verify_bundle_with_options(
        dir.path(),
        &trust,
        &VerifyOptions::core().with_require_proven_match(true),
    );
    assert!(!strict.ok);
    assert_eq!(strict.exit_code, 2);
    assert_eq!(strict.reason.as_deref(), Some("proven_match_required"));
}

/// T3(a) + T5 offline tampering checks on v5 hub bundle:
/// 1. Clean v5 hub bundle with matching rev 1 doc + config event + authz + merge -> `proven-match` (exit 0 strict).
/// 2. Tampering `policy/revisions.json` `document` (even after re-signing) -> `mismatch` (exit 1).
/// 3. Dropping `agent.config.revision` or `agent.github.policy_authorization.consumed` -> `mismatch` (exit 1).
#[test]
fn v5_hub_proven_match_refuses_tampered_policy_doc_and_dropped_events() {
    let sk = SigningKey::from_bytes(&[0x66; 32]);
    let key_id = "k-v5-tamper";
    let trust = fixture_trust(key_id, &sk);

    let doc_v1 = json!({
        "version": 1,
        "enabled": true,
        "rules": [{ "name": "allow_all", "type": "tool", "tool": "*", "action": "allow" }]
    });
    let doc_v1_str = to_hub_canonical_string(&doc_v1);
    let doc_v1_sha = sha256_hex(doc_v1_str.as_bytes());
    let head = "c".repeat(40);
    let commit = "d".repeat(40);
    let payload_sha = "e".repeat(64);

    let ev1 = make_event(
        1,
        "agent.config.revision",
        json!({
            "schema": 1,
            "kind": "policy",
            "revision": 1,
            "action": "capture",
            "actor": "operator",
            "document_sha256": doc_v1_sha,
            "raw_sha256": doc_v1_sha,
        }),
        "operator",
        ua_verify::canonical::GENESIS,
    );
    let ev_run = make_event(
        2,
        "agent.dispatch.transition",
        json!({
            "run_id": "run-pt-1",
            "task_id": 1,
            "attempt": 1,
            "fence": 1,
            "state": "launched",
            "run_state": "launched",
        }),
        "builder-1",
        ev1.entry_hash.as_deref().unwrap(),
    );
    let ev_rev = make_event(
        3,
        "agent.deliverable.revised",
        json!({
            "deliverable_id": 1,
            "task_id": 1,
            "rev_no": 1,
            "revision_id": 1,
            "identity": head,
            "run_id": "run-pt-1",
            "attempt": 1,
            "fence": 1,
            "binding_origin": "live_run",
        }),
        "builder-1",
        ev_run.entry_hash.as_deref().unwrap(),
    );
    let ev2 = make_event(
        4,
        "agent.github.policy_authorization.recorded",
        json!({
            "authorization_id": 10,
            "repo": "acme/widget",
            "head_sha": head,
            "task_id": 1,
            "policy_ref": "release-policy-1",
            "expires_at": "2026-12-29T00:00:00Z",
            "allow_in_flight": false,
            "payload_sha256": payload_sha,
            "policy_revision": 1,
            "policy_document_sha256": doc_v1_sha,
            "policy_binding_mode": "config_revision",
            "run_id": "run-pt-1",
            "attempt": 1,
            "fence": 1,
            "binding_origin": "carried_from_revision",
        }),
        "operator",
        ev_rev.entry_hash.as_deref().unwrap(),
    );
    let ev3 = make_event(
        5,
        "agent.github.policy_authorization.consumed",
        json!({
            "authorization_id": 10,
            "task_id": 1,
            "head_sha": head,
            "tool": "git_merge_task",
            "payload_sha256": payload_sha,
            "policy_revision": 1,
            "policy_document_sha256": doc_v1_sha,
            "policy_binding_mode": "config_revision",
            "run_id": "run-pt-1",
            "attempt": 1,
            "fence": 1,
            "binding_origin": "carried_from_revision",
        }),
        "builder-1",
        ev2.entry_hash.as_deref().unwrap(),
    );
    let ev4 = make_event(
        6,
        "agent.git.merged",
        json!({
            "task_id": 1,
            "branch": "feat/x",
            "head": head,
            "target": "main",
            "commit_hash": commit,
            "policy_authorization_id": 10,
            "policy_revision": 1,
            "policy_document_sha256": doc_v1_sha,
            "policy_binding_mode": "config_revision",
            "run_id": "run-pt-1",
            "attempt": 1,
            "fence": 1,
            "binding_origin": "carried_from_revision",
        }),
        "builder-1",
        ev3.entry_hash.as_deref().unwrap(),
    );

    let rev1 = PolicyRevision {
        id: Some(1),
        kind: "policy".into(),
        revision: 1,
        action: "capture".into(),
        actor: "operator".into(),
        document: Some(doc_v1_str.clone()),
        document_sha256: doc_v1_sha.clone(),
        raw_sha256: doc_v1_sha.clone(),
        sod_tools: Vec::new(),
        approval_id: None,
        event_ulid: Some(ev1.ulid.clone()),
        created_at: ev1.created_at.clone(),
    };

    // 1. Clean hub v5 -> proven-match (exit 0 under --require-proven-match).
    let clean_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(
        clean_dir.path(),
        &sk,
        key_id,
        Class::Hub,
        &[ev1.clone(), ev_run.clone(), ev_rev.clone(), ev2.clone(), ev3.clone(), ev4.clone()],
        std::slice::from_ref(&rev1),
        &[],
    );
    let strict = verify_bundle_with_options(
        clean_dir.path(),
        &trust,
        &VerifyOptions::core().with_require_proven_match(true),
    );
    assert!(strict.ok && strict.exit_code == 0, "clean v5 must pass strict: {strict:?}");
    let pt = strict.policy_trace.expect("v5 policy_trace");
    assert_eq!(pt.result, TraceResult::ProvenMatch);
    assert_eq!(pt.reason, "verified");
    assert_eq!(pt.policy_revision, Some(1));
    assert_eq!(pt.policy_document_sha256.as_deref(), Some(doc_v1_sha.as_str()));
    assert!(pt.independently_verified);

    // 2. T3(a): tamper policy/revisions.json document rule even with freshly signed bundle -> exit 1 mismatch.
    let tampered_dir = tempfile::tempdir().unwrap();
    let mut bad_rev = rev1.clone();
    bad_rev.document = Some(to_hub_canonical_string(&json!({
        "version": 1,
        "enabled": true,
        "rules": [{ "name": "tampered_rule", "type": "tool", "tool": "*", "action": "allow" }]
    })));
    write_signed_v5_bundle(
        tampered_dir.path(),
        &sk,
        key_id,
        Class::Hub,
        &[ev1.clone(), ev_run.clone(), ev_rev.clone(), ev2.clone(), ev3.clone(), ev4.clone()],
        &[bad_rev],
        &[],
    );
    let bad = verify_bundle(tampered_dir.path(), &trust);
    assert!(!bad.ok && bad.exit_code == 1, "tampered policy doc must refuse (exit 1): {bad:?}");
    assert_eq!(bad.policy_trace.as_ref().map(|p| p.result), Some(TraceResult::Mismatch));

    // 3. T5: drop `agent.github.policy_authorization.consumed` -> exit 1 mismatch.
    let dropped_dir = tempfile::tempdir().unwrap();
    let ev4_no_con = make_event(
        5,
        "agent.git.merged",
        serde_json::from_str(&ev4.payload).unwrap(),
        "builder-1",
        ev2.entry_hash.as_deref().unwrap(),
    );
    write_signed_v5_bundle(
        dropped_dir.path(),
        &sk,
        key_id,
        Class::Hub,
        &[ev1.clone(), ev_run.clone(), ev_rev.clone(), ev2.clone(), ev4_no_con],
        std::slice::from_ref(&rev1),
        &[],
    );
    let dropped = verify_bundle(dropped_dir.path(), &trust);
    assert!(!dropped.ok && dropped.exit_code == 1, "dropped consumed event must refuse: {dropped:?}");
    assert_eq!(dropped.policy_trace.as_ref().map(|p| p.result), Some(TraceResult::Mismatch));

    // 4. T5: drop `agent.config.revision` -> exit 1 mismatch.
    let no_cfg_dir = tempfile::tempdir().unwrap();
    let ev_run_first = make_event(
        1,
        "agent.dispatch.transition",
        serde_json::from_str(&ev_run.payload).unwrap(),
        "builder-1",
        ua_verify::canonical::GENESIS,
    );
    let ev_rev_second = make_event(
        2,
        "agent.deliverable.revised",
        serde_json::from_str(&ev_rev.payload).unwrap(),
        "builder-1",
        ev_run_first.entry_hash.as_deref().unwrap(),
    );
    let ev2_first = make_event(
        3,
        "agent.github.policy_authorization.recorded",
        serde_json::from_str(&ev2.payload).unwrap(),
        "operator",
        ev_rev_second.entry_hash.as_deref().unwrap(),
    );
    let ev3_second = make_event(
        4,
        "agent.github.policy_authorization.consumed",
        serde_json::from_str(&ev3.payload).unwrap(),
        "builder-1",
        ev2_first.entry_hash.as_deref().unwrap(),
    );
    let ev4_third = make_event(
        5,
        "agent.git.merged",
        serde_json::from_str(&ev4.payload).unwrap(),
        "builder-1",
        ev3_second.entry_hash.as_deref().unwrap(),
    );
    write_signed_v5_bundle(
        no_cfg_dir.path(),
        &sk,
        key_id,
        Class::Hub,
        &[ev_run_first, ev_rev_second, ev2_first, ev3_second, ev4_third],
        std::slice::from_ref(&rev1),
        &[],
    );
    let no_cfg = verify_bundle(no_cfg_dir.path(), &trust);
    assert!(!no_cfg.ok && no_cfg.exit_code == 1, "dropped config revision event must refuse: {no_cfg:?}");
    assert_eq!(no_cfg.policy_trace.as_ref().map(|p| p.result), Some(TraceResult::Mismatch));
}

/// R1 freeze check: a v4 bundle carrying v5-only recorded_policy_* fields on
/// `artifacts/index.json` must be refused with `invalid_artifacts_index`.
#[test]
fn v4_bundle_rejects_v5_recorded_artifact_fields() {
    let dir = tempfile::tempdir().unwrap();
    let sk = SigningKey::from_bytes(&[0x77; 32]);
    let key_id = "k-v4-freeze";
    let trust = fixture_trust(key_id, &sk);
    let ev1 = make_event(
        1,
        "agent.config.revision",
        json!({"schema":1,"kind":"policy","revision":1,"action":"capture","actor":"operator","document_sha256":"0".repeat(64),"raw_sha256":"0".repeat(64)}),
        "operator",
        ua_verify::canonical::GENESIS,
    );
    let art = ArtifactEntry {
        id: "deliverable:1".into(),
        revision: 1,
        revision_id: 1,
        sha256: "a".repeat(40),
        size: 10,
        media_type: "application/vnd.ua.git-commit".into(),
        task_id: 1,
        run_id: None,
        attempt: None,
        policy_revision: Some(1),
        approval_id: None,
        release_status: "unreleased".into(),
        recorded_at: ev1.created_at.clone(),
        recorded_policy_revision: Some(1),
        recorded_policy_document_sha256: Some("0".repeat(64)),
        recorded_policy_binding_mode: Some("config_revision".into()),
        recorded_policy_authorization_id: None,
        recorded_approval_id: None,
        recorded_run_id: None,
        recorded_attempt: None,
        recorded_fence: None,
        recorded_binding_origin: None,
    };
    write_signed_v5_bundle(dir.path(), &sk, key_id, Class::Hub, &[ev1], &[], &[art]);
    // Rewrite manifest format to v4 and re-sign with v4 predicate to prove v4 refuses v5 artifact fields.
    let mut manifest: Manifest =
        serde_json::from_slice(&std::fs::read(dir.path().join("manifest.json")).unwrap()).unwrap();
    manifest.format = BUNDLE_FORMAT_V4.into();
    manifest.digest = manifest.compute_digest().unwrap();
    let manifest_bytes = to_jcs_bytes(&manifest).unwrap();
    std::fs::write(dir.path().join("manifest.json"), &manifest_bytes).unwrap();
    let cp_file: CheckpointFile =
        serde_json::from_slice(&std::fs::read(dir.path().join("ledger/checkpoint.json")).unwrap()).unwrap();
    let stmt = build_v4_statement(
        &manifest,
        &manifest_bytes,
        &cp_file,
        ua_verify::dsse::DEFAULT_UA_V4_PREDICATE_TYPE,
    )
    .unwrap();
    let env = sign_dsse_ed25519(&sk, key_id, DSSE_PAYLOAD_TYPE_IN_TOTO, &to_jcs_bytes(&stmt).unwrap());
    std::fs::write(dir.path().join(ATTESTATION_DSSE_FILE), to_jcs_bytes(&env).unwrap()).unwrap();

    let v = verify_bundle(dir.path(), &trust);
    assert!(!v.ok && v.exit_code == 1, "v4 must reject v5 recorded fields: {v:?}");
    assert_eq!(v.reason.as_deref(), Some("invalid_artifacts_index"));
}

/// T8(a) cross-org splice rejection: splicing organization B's policy authorization
/// events into organization A's `agent.git.merged` event must refuse with exit `1`
/// and `policy_trace.result == mismatch` (`policy_authorization_binding_mismatch`).
#[test]
fn v5_cross_org_authorization_splice_refuses_with_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let sk = SigningKey::from_bytes(&[0x88; 32]);
    let key_id = "k-v5-cross-org";
    let trust = fixture_trust(key_id, &sk);

    let make_org_event =
        |seq: i64, org_id: &str, channel: &str, payload: Value, originator: &str, prev_hash: &str| {
            let ulid = format!("01M1000000000000000000{:04}", seq);
            let created_at = format!("2026-12-28T00:00:{:02}Z", seq.min(59));
            let payload_str = to_hub_canonical_string(&payload);
            let hash = entry_hash(
                2,
                &ua_verify::canonical::RowFields {
                    ulid: &ulid,
                    channel,
                    payload: &payload_str,
                    originator: Some(originator),
                    episode_id: None,
                    causal_parent_id: None,
                    created_at: &created_at,
                    dedupe_key: None,
                    prev_hash: Some(prev_hash),
                    org_id,
                },
            )
            .expect("valid hash_v=2 row");
            Event {
                seq: Some(seq),
                org_seq: None,
                ulid,
                channel: channel.into(),
                payload: payload_str,
                originator: Some(originator.into()),
                episode_id: None,
                causal_parent_id: None,
                created_at,
                dedupe_key: None,
                prev_hash: Some(prev_hash.into()),
                entry_hash: Some(hash),
                org_id: org_id.into(),
                hash_v: 2,
                redacted: false,
                redacted_class: None,
            }
        };

    let doc_v1 = json!({
        "version": 1,
        "enabled": true,
        "rules": [{ "name": "allow_all", "type": "tool", "tool": "*", "action": "allow" }]
    });
    let doc_v1_str = to_hub_canonical_string(&doc_v1);
    let doc_v1_sha = sha256_hex(doc_v1_str.as_bytes());
    let head = "f".repeat(40);
    let commit = "9".repeat(40);
    let payload_sha = "1".repeat(64);

    let ev1 = make_org_event(
        1,
        "default",
        "agent.config.revision",
        json!({
            "schema": 1,
            "kind": "policy",
            "revision": 1,
            "action": "capture",
            "actor": "operator",
            "document_sha256": doc_v1_sha,
            "raw_sha256": doc_v1_sha,
        }),
        "operator",
        ua_verify::canonical::GENESIS,
    );
    // Authorization recorded & consumed in org-b, but merge happens in org-a.
    let ev2 = make_org_event(
        2,
        "org-b",
        "agent.github.policy_authorization.recorded",
        json!({
            "authorization_id": 99,
            "repo": "acme/widget",
            "head_sha": head,
            "task_id": 1,
            "policy_ref": "release-policy-1",
            "expires_at": "2026-12-29T00:00:00Z",
            "allow_in_flight": false,
            "payload_sha256": payload_sha,
            "policy_revision": 1,
            "policy_document_sha256": doc_v1_sha,
            "policy_binding_mode": "config_revision",
        }),
        "operator",
        ev1.entry_hash.as_deref().unwrap(),
    );
    let ev3 = make_org_event(
        3,
        "org-b",
        "agent.github.policy_authorization.consumed",
        json!({
            "authorization_id": 99,
            "task_id": 1,
            "head_sha": head,
            "tool": "git_merge_task",
            "payload_sha256": payload_sha,
            "policy_revision": 1,
            "policy_document_sha256": doc_v1_sha,
            "policy_binding_mode": "config_revision",
        }),
        "builder-b",
        ev2.entry_hash.as_deref().unwrap(),
    );
    let ev4 = make_org_event(
        4,
        "org-a",
        "agent.git.merged",
        json!({
            "task_id": 1,
            "branch": "feat/x",
            "head": head,
            "target": "main",
            "commit_hash": commit,
            "policy_authorization_id": 99,
            "policy_revision": 1,
            "policy_document_sha256": doc_v1_sha,
            "policy_binding_mode": "config_revision",
        }),
        "builder-a",
        ev3.entry_hash.as_deref().unwrap(),
    );
    let rev1 = PolicyRevision {
        id: Some(1),
        kind: "policy".into(),
        revision: 1,
        action: "capture".into(),
        actor: "operator".into(),
        document: Some(doc_v1_str),
        document_sha256: doc_v1_sha,
        raw_sha256: sha256_hex(b""),
        sod_tools: Vec::new(),
        approval_id: None,
        event_ulid: Some(ev1.ulid.clone()),
        created_at: ev1.created_at.clone(),
    };
    write_signed_v5_bundle(dir.path(), &sk, key_id, Class::Hub, &[ev1, ev2, ev3, ev4], &[rev1], &[]);

    let v = verify_bundle(dir.path(), &trust);
    assert!(!v.ok && v.exit_code == 1, "cross-org splice must refuse (exit 1): {v:?}");
    let pt = v.policy_trace.expect("policy_trace populated");
    assert_eq!(pt.result, TraceResult::Mismatch);
    assert_eq!(pt.reason, "policy_authorization_binding_mismatch");
}

/// One-time approval (`approval_id`) v5 trace: hub bundle proves `proven-match`
/// (exit 0 strict), org bundle caps at `hub-assertion` (`org_bundle_policy_withheld`).
#[test]
fn v5_one_time_approval_trace_hub_proven_match_and_org_hub_assertion() {
    let sk = SigningKey::from_bytes(&[0x91; 32]);
    let key_id = "k-v5-approval";
    let trust = fixture_trust(key_id, &sk);

    let doc_v1 = json!({
        "version": 1,
        "enabled": true,
        "rules": [{ "name": "gate_merge", "type": "tool", "tool": "git_merge_task", "action": "require_approval" }]
    });
    let doc_v1_str = to_hub_canonical_string(&doc_v1);
    let doc_v1_sha = sha256_hex(doc_v1_str.as_bytes());
    let head = "1".repeat(40);
    let commit = "2".repeat(40);
    let payload_sha = "3".repeat(64);

    let ev1 = make_event(
        1,
        "agent.config.revision",
        json!({
            "schema": 1, "kind": "policy", "revision": 1, "action": "capture", "actor": "operator",
            "document_sha256": doc_v1_sha, "raw_sha256": doc_v1_sha,
        }),
        "operator",
        ua_verify::canonical::GENESIS,
    );
    let ev_run = make_event(
        2,
        "agent.dispatch.transition",
        json!({
            "run_id": "run-ap-1", "task_id": 1, "attempt": 1, "fence": 1,
            "state": "launched", "run_state": "launched",
        }),
        "builder-1",
        ev1.entry_hash.as_deref().unwrap(),
    );
    let ev_rev = make_event(
        3,
        "agent.deliverable.revised",
        json!({
            "deliverable_id": 1, "task_id": 1, "rev_no": 1, "revision_id": 1, "identity": head,
            "run_id": "run-ap-1", "attempt": 1, "fence": 1, "binding_origin": "live_run",
        }),
        "builder-1",
        ev_run.entry_hash.as_deref().unwrap(),
    );
    let ev2 = make_event(
        4,
        "agent.approval.requested",
        json!({
            "approval_id": 7, "tool": "git_merge_task", "requested_by": "builder-1",
            "payload_sha256": payload_sha, "policy_revision": 1,
            "policy_document_sha256": doc_v1_sha, "policy_binding_mode": "config_revision",
        }),
        "builder-1",
        ev_rev.entry_hash.as_deref().unwrap(),
    );
    let ev3 = make_event(
        5,
        "agent.approval.resolved",
        json!({
            "approval_id": 7, "tool": "git_merge_task", "payload_sha256": payload_sha,
            "decision": "approve", "resolved_by": "operator", "transport": "http",
            "policy_revision": 1, "policy_document_sha256": doc_v1_sha,
            "policy_binding_mode": "config_revision",
        }),
        "operator",
        ev2.entry_hash.as_deref().unwrap(),
    );
    let ev4 = make_event(
        6,
        "agent.approval.consumed",
        json!({
            "approval_id": 7, "tool": "git_merge_task", "payload_sha256": payload_sha,
            "policy_revision": 1, "policy_document_sha256": doc_v1_sha,
            "policy_binding_mode": "config_revision",
        }),
        "builder-1",
        ev3.entry_hash.as_deref().unwrap(),
    );
    let ev5 = make_event(
        7,
        "agent.git.merged",
        json!({
            "task_id": 1, "branch": "feat/a", "head": head, "target": "main", "commit_hash": commit,
            "approval_id": 7, "policy_revision": 1,
            "policy_document_sha256": doc_v1_sha, "policy_binding_mode": "config_revision",
            "run_id": "run-ap-1", "attempt": 1, "fence": 1, "binding_origin": "carried_from_revision",
        }),
        "builder-1",
        ev4.entry_hash.as_deref().unwrap(),
    );
    let rev1 = PolicyRevision {
        id: Some(1),
        kind: "policy".into(),
        revision: 1,
        action: "capture".into(),
        actor: "operator".into(),
        document: Some(doc_v1_str),
        document_sha256: doc_v1_sha.clone(),
        raw_sha256: doc_v1_sha.clone(),
        sod_tools: Vec::new(),
        approval_id: None,
        event_ulid: Some(ev1.ulid.clone()),
        created_at: ev1.created_at.clone(),
    };

    // Hub v5 -> proven-match under strict.
    let hub_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(
        hub_dir.path(),
        &sk,
        key_id,
        Class::Hub,
        &[ev1.clone(), ev_run.clone(), ev_rev.clone(), ev2.clone(), ev3.clone(), ev4.clone(), ev5.clone()],
        std::slice::from_ref(&rev1),
        &[],
    );
    let hub_strict = verify_bundle_with_options(
        hub_dir.path(),
        &trust,
        &VerifyOptions::core().with_require_proven_match(true),
    );
    assert!(hub_strict.ok && hub_strict.exit_code == 0, "hub approval v5 strict failed: {hub_strict:?}");
    let pt = hub_strict.policy_trace.expect("policy_trace");
    assert_eq!(pt.result, TraceResult::ProvenMatch);
    assert_eq!(pt.policy_revision, Some(1));
    assert_eq!(pt.policy_document_sha256.as_deref(), Some(doc_v1_sha.as_str()));

    // Org v5 (document withheld) -> hub-assertion, exit 2 under strict.
    let org_dir = tempfile::tempdir().unwrap();
    let mut org_rev = rev1;
    org_rev.document = None;
    let org_events: Vec<Event> = [ev1, ev_run, ev_rev, ev2, ev3, ev4, ev5]
        .into_iter()
        .enumerate()
        .map(|(i, mut e)| {
            e.seq = None;
            e.org_seq = Some((i + 1) as i64);
            e
        })
        .collect();
    write_signed_v5_bundle(org_dir.path(), &sk, key_id, Class::Org, &org_events, &[org_rev], &[]);
    let org_normal = verify_bundle(org_dir.path(), &trust);
    assert!(org_normal.ok, "org approval v5 failed: {org_normal:?}");
    let org_pt = org_normal.policy_trace.expect("org policy_trace");
    assert_eq!(org_pt.result, TraceResult::HubAssertion);
    assert_eq!(org_pt.reason, "org_bundle_policy_withheld");
    let org_strict = verify_bundle_with_options(
        org_dir.path(),
        &trust,
        &VerifyOptions::core().with_require_proven_match(true),
    );
    assert!(!org_strict.ok && org_strict.exit_code == 2);
}

/// Finding #3: digest is the identity across same-digest revisions:
/// - 3(a): requested under uncaptured drift (no rev), same file captured as rev 1,
///   then consumed with rev 1 -> NOT `mismatch` (exit 1); resolves to `hub-assertion` (exit 0 / exit 2 strict).
/// - 3(b): recorded at rev 1, comment-only edit captured as rev 2 (identical document_sha256),
///   spent under rev 2 -> `proven-match` (exit 0 strict).
#[test]
fn v5_same_digest_different_revisions_cases_3a_and_3b() {
    let sk = SigningKey::from_bytes(&[0x92; 32]);
    let key_id = "k-v5-revs";
    let trust = fixture_trust(key_id, &sk);

    let doc_v1 = json!({
        "version": 1,
        "enabled": true,
        "rules": [{ "name": "allow_all", "type": "tool", "tool": "*", "action": "allow" }]
    });
    let doc_v1_str = to_hub_canonical_string(&doc_v1);
    let doc_v1_sha = sha256_hex(doc_v1_str.as_bytes());
    let head = "4".repeat(40);
    let commit = "5".repeat(40);
    let payload_sha = "6".repeat(64);

    // --- Case 3(a): requested under uncaptured drift (rev=None), captured as rev 1, consumed under rev 1 ---
    let a1 = make_event(
        1,
        "agent.approval.requested",
        json!({
            "approval_id": 11, "tool": "git_merge_task", "requested_by": "builder-1",
            "payload_sha256": payload_sha,
            "policy_document_sha256": doc_v1_sha, "policy_binding_mode": "unregistered_drift",
        }),
        "builder-1",
        ua_verify::canonical::GENESIS,
    );
    let a2 = make_event(
        2,
        "agent.approval.resolved",
        json!({
            "approval_id": 11, "tool": "git_merge_task", "payload_sha256": payload_sha,
            "decision": "approve", "resolved_by": "operator", "transport": "http",
            "policy_document_sha256": doc_v1_sha, "policy_binding_mode": "unregistered_drift",
        }),
        "operator",
        a1.entry_hash.as_deref().unwrap(),
    );
    let a3 = make_event(
        3,
        "agent.config.revision",
        json!({
            "schema": 1, "kind": "policy", "revision": 1, "action": "capture", "actor": "operator",
            "document_sha256": doc_v1_sha, "raw_sha256": doc_v1_sha,
        }),
        "operator",
        a2.entry_hash.as_deref().unwrap(),
    );
    let a4 = make_event(
        4,
        "agent.approval.consumed",
        json!({
            "approval_id": 11, "tool": "git_merge_task", "payload_sha256": payload_sha,
            "policy_revision": 1, "policy_document_sha256": doc_v1_sha, "policy_binding_mode": "config_revision",
        }),
        "builder-1",
        a3.entry_hash.as_deref().unwrap(),
    );
    let a5 = make_event(
        5,
        "agent.git.merged",
        json!({
            "task_id": 1, "branch": "feat/3a", "head": head, "target": "main", "commit_hash": commit,
            "approval_id": 11,
            "policy_document_sha256": doc_v1_sha, "policy_binding_mode": "unregistered_drift",
        }),
        "builder-1",
        a4.entry_hash.as_deref().unwrap(),
    );
    let rev_a1 = PolicyRevision {
        id: Some(1),
        kind: "policy".into(),
        revision: 1,
        action: "capture".into(),
        actor: "operator".into(),
        document: Some(doc_v1_str.clone()),
        document_sha256: doc_v1_sha.clone(),
        raw_sha256: doc_v1_sha.clone(),
        sod_tools: Vec::new(),
        approval_id: None,
        event_ulid: Some(a3.ulid.clone()),
        created_at: a3.created_at.clone(),
    };
    let dir_3a = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(dir_3a.path(), &sk, key_id, Class::Hub, &[a1, a2, a3, a4, a5], &[rev_a1], &[]);
    let v_3a = verify_bundle(dir_3a.path(), &trust);
    assert!(v_3a.ok && v_3a.exit_code == 0, "Case 3(a) must not fail as mismatch: {v_3a:?}");
    let pt_3a = v_3a.policy_trace.expect("policy_trace");
    assert_eq!(pt_3a.result, TraceResult::HubAssertion, "Case 3(a) predated capture: {pt_3a:?}");
    let v_3a_strict = verify_bundle_with_options(
        dir_3a.path(),
        &trust,
        &VerifyOptions::core().with_require_proven_match(true),
    );
    assert!(!v_3a_strict.ok && v_3a_strict.exit_code == 2);

    // --- Case 3(b): recorded at rev 1, comment-only capture rev 2 (same document_sha256), spent under rev 2 ---
    let b1 = make_event(
        1,
        "agent.config.revision",
        json!({
            "schema": 1, "kind": "policy", "revision": 1, "action": "capture", "actor": "operator",
            "document_sha256": doc_v1_sha, "raw_sha256": sha256_hex(b"raw-1"),
        }),
        "operator",
        ua_verify::canonical::GENESIS,
    );
    let b_run = make_event(
        2,
        "agent.dispatch.transition",
        json!({
            "run_id": "run-3b-1", "task_id": 2, "attempt": 1, "fence": 1,
            "state": "launched", "run_state": "launched",
        }),
        "builder-1",
        b1.entry_hash.as_deref().unwrap(),
    );
    let b_rev = make_event(
        3,
        "agent.deliverable.revised",
        json!({
            "deliverable_id": 2, "task_id": 2, "rev_no": 1, "revision_id": 2, "identity": head,
            "run_id": "run-3b-1", "attempt": 1, "fence": 1, "binding_origin": "live_run",
        }),
        "builder-1",
        b_run.entry_hash.as_deref().unwrap(),
    );
    let b2 = make_event(
        4,
        "agent.github.policy_authorization.recorded",
        json!({
            "authorization_id": 22, "repo": "acme/widget", "head_sha": head, "task_id": 2,
            "policy_ref": "release-policy-1", "expires_at": "2026-12-29T00:00:00Z",
            "allow_in_flight": false, "payload_sha256": payload_sha,
            "policy_revision": 1, "policy_document_sha256": doc_v1_sha, "policy_binding_mode": "config_revision",
            "run_id": "run-3b-1", "attempt": 1, "fence": 1, "binding_origin": "carried_from_revision",
        }),
        "operator",
        b_rev.entry_hash.as_deref().unwrap(),
    );
    let b3 = make_event(
        5,
        "agent.config.revision",
        json!({
            "schema": 1, "kind": "policy", "revision": 2, "action": "capture", "actor": "operator",
            "document_sha256": doc_v1_sha, "raw_sha256": sha256_hex(b"raw-2-with-comment"),
        }),
        "operator",
        b2.entry_hash.as_deref().unwrap(),
    );
    let b4 = make_event(
        6,
        "agent.github.policy_authorization.consumed",
        json!({
            "authorization_id": 22, "task_id": 2, "head_sha": head, "tool": "git_merge_task",
            "payload_sha256": payload_sha,
            "policy_revision": 2, "policy_document_sha256": doc_v1_sha, "policy_binding_mode": "config_revision",
            "run_id": "run-3b-1", "attempt": 1, "fence": 1, "binding_origin": "carried_from_revision",
        }),
        "builder-1",
        b3.entry_hash.as_deref().unwrap(),
    );
    let b5 = make_event(
        7,
        "agent.git.merged",
        json!({
            "task_id": 2, "branch": "feat/3b", "head": head, "target": "main", "commit_hash": commit,
            "policy_authorization_id": 22,
            "policy_revision": 1, "policy_document_sha256": doc_v1_sha, "policy_binding_mode": "config_revision",
            "run_id": "run-3b-1", "attempt": 1, "fence": 1, "binding_origin": "carried_from_revision",
        }),
        "builder-1",
        b4.entry_hash.as_deref().unwrap(),
    );
    let rev_b1 = PolicyRevision {
        id: Some(1),
        kind: "policy".into(),
        revision: 1,
        action: "capture".into(),
        actor: "operator".into(),
        document: Some(doc_v1_str.clone()),
        document_sha256: doc_v1_sha.clone(),
        raw_sha256: sha256_hex(b"raw-1"),
        sod_tools: Vec::new(),
        approval_id: None,
        event_ulid: Some(b1.ulid.clone()),
        created_at: b1.created_at.clone(),
    };
    let rev_b2 = PolicyRevision {
        id: Some(2),
        kind: "policy".into(),
        revision: 2,
        action: "capture".into(),
        actor: "operator".into(),
        document: Some(doc_v1_str),
        document_sha256: doc_v1_sha.clone(),
        raw_sha256: sha256_hex(b"raw-2-with-comment"),
        sod_tools: Vec::new(),
        approval_id: None,
        event_ulid: Some(b3.ulid.clone()),
        created_at: b3.created_at.clone(),
    };
    let dir_3b = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(
        dir_3b.path(),
        &sk,
        key_id,
        Class::Hub,
        &[b1, b_run, b_rev, b2, b3, b4, b5],
        &[rev_b1, rev_b2],
        &[],
    );
    let v_3b_strict = verify_bundle_with_options(
        dir_3b.path(),
        &trust,
        &VerifyOptions::core().with_require_proven_match(true),
    );
    assert!(
        v_3b_strict.ok && v_3b_strict.exit_code == 0,
        "Case 3(b) comment-only capture with identical digest must prove match: {v_3b_strict:?}"
    );
    let pt_3b = v_3b_strict.policy_trace.expect("policy_trace");
    assert_eq!(pt_3b.result, TraceResult::ProvenMatch);
    assert_eq!(pt_3b.policy_document_sha256.as_deref(), Some(doc_v1_sha.as_str()));
}

/// Finding #4: windowed exports (events before `from_seq`) and redacted rows
/// (`redacted: true` stubs) must report "cannot prove" (`hub-assertion`, exit 0
/// normal / exit 2 under `--require-proven-match`), NEVER `mismatch` (exit 1).
#[test]
fn v5_windowed_and_redacted_bundles_report_cannot_prove_not_mismatch() {
    let sk = SigningKey::from_bytes(&[0x93; 32]);
    let key_id = "k-v5-win";
    let trust = fixture_trust(key_id, &sk);

    let doc_v1 = json!({
        "version": 1,
        "enabled": true,
        "rules": [{ "name": "allow_all", "type": "tool", "tool": "*", "action": "allow" }]
    });
    let doc_v1_str = to_hub_canonical_string(&doc_v1);
    let doc_v1_sha = sha256_hex(doc_v1_str.as_bytes());
    let head = "7".repeat(40);
    let commit = "8".repeat(40);
    let payload_sha = "a".repeat(64);

    let ev1 = make_event(
        1,
        "agent.config.revision",
        json!({
            "schema": 1, "kind": "policy", "revision": 1, "action": "capture", "actor": "operator",
            "document_sha256": doc_v1_sha, "raw_sha256": doc_v1_sha,
        }),
        "operator",
        ua_verify::canonical::GENESIS,
    );
    let ev2 = make_event(
        2,
        "agent.github.policy_authorization.recorded",
        json!({
            "authorization_id": 33, "repo": "acme/widget", "head_sha": head, "task_id": 3,
            "policy_ref": "release-policy-1", "expires_at": "2026-12-29T00:00:00Z",
            "allow_in_flight": false, "payload_sha256": payload_sha,
            "policy_revision": 1, "policy_document_sha256": doc_v1_sha, "policy_binding_mode": "config_revision",
        }),
        "operator",
        ev1.entry_hash.as_deref().unwrap(),
    );
    let ev3 = make_event(
        3,
        "agent.github.policy_authorization.consumed",
        json!({
            "authorization_id": 33, "task_id": 3, "head_sha": head, "tool": "git_merge_task",
            "payload_sha256": payload_sha,
            "policy_revision": 1, "policy_document_sha256": doc_v1_sha, "policy_binding_mode": "config_revision",
        }),
        "builder-1",
        ev2.entry_hash.as_deref().unwrap(),
    );
    let ev4 = make_event(
        4,
        "agent.git.merged",
        json!({
            "task_id": 3, "branch": "feat/win", "head": head, "target": "main", "commit_hash": commit,
            "policy_authorization_id": 33,
            "policy_revision": 1, "policy_document_sha256": doc_v1_sha, "policy_binding_mode": "config_revision",
        }),
        "builder-1",
        ev3.entry_hash.as_deref().unwrap(),
    );
    let rev1 = PolicyRevision {
        id: Some(1),
        kind: "policy".into(),
        revision: 1,
        action: "capture".into(),
        actor: "operator".into(),
        document: Some(doc_v1_str),
        document_sha256: doc_v1_sha,
        raw_sha256: sha256_hex(b""),
        sod_tools: Vec::new(),
        approval_id: None,
        event_ulid: Some(ev1.ulid.clone()),
        created_at: ev1.created_at.clone(),
    };

    // 1. Windowed bundle starting at seq 3 (ev1 & ev2 sit before the window).
    let win_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(
        win_dir.path(),
        &sk,
        key_id,
        Class::Hub,
        &[ev3.clone(), ev4.clone()],
        std::slice::from_ref(&rev1),
        &[],
    );
    let mut win_trust = trust.clone();
    win_trust.pinned_hub = Some(ua_verify::PinnedHub { seq: 2, hash: ev2.entry_hash.clone().unwrap() });
    let win_normal = verify_bundle(win_dir.path(), &win_trust);
    assert!(win_normal.ok && win_normal.exit_code == 0, "windowed bundle must not mismatch: {win_normal:?}");
    let win_pt = win_normal.policy_trace.expect("policy_trace");
    assert_eq!(win_pt.result, TraceResult::HubAssertion);
    assert_eq!(win_pt.reason, "outside_bundle_window");
    let win_strict = verify_bundle_with_options(
        win_dir.path(),
        &win_trust,
        &VerifyOptions::core().with_require_proven_match(true),
    );
    assert!(!win_strict.ok && win_strict.exit_code == 2);

    // 2. Redacted bundle (seq 2 is a redacted hash-only stub).
    let mut ev2_stub = ev2.clone();
    ev2_stub.channel = ua_verify::model::REDACTED_CHANNEL.into();
    ev2_stub.payload = String::new();
    ev2_stub.originator = None;
    ev2_stub.redacted = true;
    ev2_stub.redacted_class = Some("unlisted_payload".into());
    let red_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(red_dir.path(), &sk, key_id, Class::Hub, &[ev1, ev2_stub, ev3, ev4], &[rev1], &[]);
    // Update withheld.json and manifest.counts.redacted_events = 1 and re-sign so core verification passes cleanly.
    let mut withheld = Withheld::default();
    withheld.classes.insert("unlisted_payload".into(), 1);
    withheld.total = 1;
    let withheld_bytes = to_jcs_bytes(&withheld).unwrap();
    std::fs::write(red_dir.path().join("withheld.json"), &withheld_bytes).unwrap();
    let mut m: Manifest =
        serde_json::from_slice(&std::fs::read(red_dir.path().join("manifest.json")).unwrap()).unwrap();
    m.counts.redacted_events = 1;
    m.counts.withheld_total = 1;
    m.files.insert("withheld.json".into(), sha256_hex(&withheld_bytes));
    m.digest = m.compute_digest().unwrap();
    let m_bytes = to_jcs_bytes(&m).unwrap();
    std::fs::write(red_dir.path().join("manifest.json"), &m_bytes).unwrap();
    let cp_file: CheckpointFile =
        serde_json::from_slice(&std::fs::read(red_dir.path().join("ledger/checkpoint.json")).unwrap())
            .unwrap();
    let stmt = build_v4_statement(&m, &m_bytes, &cp_file, DEFAULT_UA_V5_PREDICATE_TYPE).unwrap();
    let env = sign_dsse_ed25519(&sk, key_id, DSSE_PAYLOAD_TYPE_IN_TOTO, &to_jcs_bytes(&stmt).unwrap());
    std::fs::write(red_dir.path().join(ATTESTATION_DSSE_FILE), to_jcs_bytes(&env).unwrap()).unwrap();

    let red_normal = verify_bundle(red_dir.path(), &trust);
    assert!(red_normal.ok && red_normal.exit_code == 0, "redacted bundle must not mismatch: {red_normal:?}");
    let red_pt = red_normal.policy_trace.expect("policy_trace");
    assert_eq!(red_pt.result, TraceResult::HubAssertion);
    assert_eq!(red_pt.reason, "redacted_corroborating_event");
    let red_strict = verify_bundle_with_options(
        red_dir.path(),
        &trust,
        &VerifyOptions::core().with_require_proven_match(true),
    );
    assert!(!red_strict.ok && red_strict.exit_code == 2);
}

/// Unmatched `recorded_policy_*` artifact in a windowed or redacted bundle must
/// ALWAYS refuse with `mismatch` (exit `1`) and must NEVER mask a genuine
/// `policy_digest_mismatch` on another merge in the same bundle.
#[test]
fn v5_unmatched_artifact_in_windowed_and_redacted_bundles_refuses_and_cannot_mask_mismatch() {
    let sk = SigningKey::from_bytes(&[0x94; 32]);
    let key_id = "k-v5-unmatched-art";
    let trust = fixture_trust(key_id, &sk);

    let doc_v1 = json!({
        "version": 1,
        "enabled": true,
        "rules": [{ "name": "allow_all", "type": "tool", "tool": "*", "action": "allow" }]
    });
    let doc_v1_str = to_hub_canonical_string(&doc_v1);
    let doc_v1_sha = sha256_hex(doc_v1_str.as_bytes());
    let wrong_sha = "f".repeat(64);
    let head = "5".repeat(40);
    let commit = "6".repeat(40);
    let payload_sha = "b".repeat(64);

    let ev1 = make_event(
        1,
        "agent.config.revision",
        json!({
            "schema": 1, "kind": "policy", "revision": 1, "action": "capture", "actor": "operator",
            "document_sha256": doc_v1_sha, "raw_sha256": doc_v1_sha,
        }),
        "operator",
        ua_verify::canonical::GENESIS,
    );
    let ev2 = make_event(
        2,
        "agent.github.policy_authorization.recorded",
        json!({
            "authorization_id": 44, "repo": "acme/widget", "head_sha": head, "task_id": 4,
            "policy_ref": "release-policy-1", "expires_at": "2026-12-29T00:00:00Z",
            "allow_in_flight": false, "payload_sha256": payload_sha,
            "policy_revision": 1, "policy_document_sha256": doc_v1_sha, "policy_binding_mode": "config_revision",
        }),
        "operator",
        ev1.entry_hash.as_deref().unwrap(),
    );
    // Consumed with `doc_v1_sha`, but merge claims `wrong_sha` (a real policy_digest_mismatch!).
    let ev3 = make_event(
        3,
        "agent.github.policy_authorization.consumed",
        json!({
            "authorization_id": 44, "task_id": 4, "head_sha": head, "tool": "git_merge_task",
            "payload_sha256": payload_sha,
            "policy_revision": 1, "policy_document_sha256": doc_v1_sha, "policy_binding_mode": "config_revision",
        }),
        "builder-1",
        ev2.entry_hash.as_deref().unwrap(),
    );
    let ev4 = make_event(
        4,
        "agent.git.merged",
        json!({
            "task_id": 4, "branch": "feat/bad", "head": head, "target": "main", "commit_hash": commit,
            "policy_authorization_id": 44,
            "policy_revision": 1, "policy_document_sha256": wrong_sha, "policy_binding_mode": "config_revision",
        }),
        "builder-1",
        ev3.entry_hash.as_deref().unwrap(),
    );
    let rev1 = PolicyRevision {
        id: Some(1),
        kind: "policy".into(),
        revision: 1,
        action: "capture".into(),
        actor: "operator".into(),
        document: Some(doc_v1_str),
        document_sha256: doc_v1_sha.clone(),
        raw_sha256: sha256_hex(b""),
        sod_tools: Vec::new(),
        approval_id: None,
        event_ulid: Some(ev1.ulid.clone()),
        created_at: ev1.created_at.clone(),
    };
    let unmatched_art = ArtifactEntry {
        id: "deliverable:999".into(),
        revision: 1,
        revision_id: 999,
        sha256: "0".repeat(40),
        size: 12,
        media_type: "application/vnd.ua.git-commit".into(),
        task_id: 999,
        run_id: None,
        attempt: None,
        policy_revision: Some(1),
        approval_id: None,
        release_status: "unreleased".into(),
        recorded_at: ev4.created_at.clone(),
        recorded_policy_revision: Some(1),
        recorded_policy_document_sha256: Some(doc_v1_sha),
        recorded_policy_binding_mode: Some("config_revision".into()),
        recorded_policy_authorization_id: Some(44),
        recorded_approval_id: None,
        recorded_run_id: None,
        recorded_attempt: None,
        recorded_fence: None,
        recorded_binding_origin: None,
    };

    // 1. Windowed bundle (seq 3..=4) with unmatched artifact + mismatched merge -> MUST exit 1 (`mismatch`).
    let win_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(
        win_dir.path(),
        &sk,
        key_id,
        Class::Hub,
        &[ev3.clone(), ev4.clone()],
        std::slice::from_ref(&rev1),
        std::slice::from_ref(&unmatched_art),
    );
    let mut win_trust = trust.clone();
    win_trust.pinned_hub = Some(ua_verify::PinnedHub { seq: 2, hash: ev2.entry_hash.clone().unwrap() });
    let win_v = verify_bundle(win_dir.path(), &win_trust);
    assert!(
        !win_v.ok && win_v.exit_code == 1,
        "windowed bundle with unmatched artifact + mismatched merge must exit 1: {win_v:?}"
    );
    assert_eq!(win_v.policy_trace.as_ref().map(|p| p.result), Some(TraceResult::Mismatch));

    // 2. Redacted bundle (seq 2 redacted stub) with unmatched artifact + mismatched merge -> MUST exit 1 (`mismatch`).
    let mut ev2_stub = ev2;
    ev2_stub.channel = ua_verify::model::REDACTED_CHANNEL.into();
    ev2_stub.payload = String::new();
    ev2_stub.originator = None;
    ev2_stub.redacted = true;
    ev2_stub.redacted_class = Some("unlisted_payload".into());
    let red_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(
        red_dir.path(),
        &sk,
        key_id,
        Class::Hub,
        &[ev1, ev2_stub, ev3, ev4],
        &[rev1],
        &[unmatched_art],
    );
    let mut withheld = Withheld::default();
    withheld.classes.insert("unlisted_payload".into(), 1);
    withheld.total = 1;
    let withheld_bytes = to_jcs_bytes(&withheld).unwrap();
    std::fs::write(red_dir.path().join("withheld.json"), &withheld_bytes).unwrap();
    let mut m: Manifest =
        serde_json::from_slice(&std::fs::read(red_dir.path().join("manifest.json")).unwrap()).unwrap();
    m.counts.redacted_events = 1;
    m.counts.withheld_total = 1;
    m.files.insert("withheld.json".into(), sha256_hex(&withheld_bytes));
    m.digest = m.compute_digest().unwrap();
    let m_bytes = to_jcs_bytes(&m).unwrap();
    std::fs::write(red_dir.path().join("manifest.json"), &m_bytes).unwrap();
    let cp_file: CheckpointFile =
        serde_json::from_slice(&std::fs::read(red_dir.path().join("ledger/checkpoint.json")).unwrap())
            .unwrap();
    let stmt = build_v4_statement(&m, &m_bytes, &cp_file, DEFAULT_UA_V5_PREDICATE_TYPE).unwrap();
    let env = sign_dsse_ed25519(&sk, key_id, DSSE_PAYLOAD_TYPE_IN_TOTO, &to_jcs_bytes(&stmt).unwrap());
    std::fs::write(red_dir.path().join(ATTESTATION_DSSE_FILE), to_jcs_bytes(&env).unwrap()).unwrap();

    let red_v = verify_bundle(red_dir.path(), &trust);
    assert!(
        !red_v.ok && red_v.exit_code == 1,
        "redacted bundle with unmatched artifact + mismatched merge must exit 1: {red_v:?}"
    );
    assert_eq!(red_v.policy_trace.as_ref().map(|p| p.result), Some(TraceResult::Mismatch));
}

/// Finding #6: when bundle authorship is not verified (missing DSSE attestation or
/// untrusted/unpinned key), `policy_trace` MUST NOT claim `proven-match` or
/// `independently_verified: true`; it caps at `hub-assertion`
/// (`bundle_authorship_unverified`, `independently_verified: false`), while a real
/// `mismatch` remains `mismatch` (exit `1`).
#[test]
fn v5_unverified_authorship_caps_policy_trace_at_hub_assertion_but_keeps_mismatch() {
    let sk = SigningKey::from_bytes(&[0x95; 32]);
    let key_id = "k-v5-auth";
    let doc_v1 = json!({
        "version": 1,
        "enabled": true,
        "rules": [{ "name": "allow_all", "type": "tool", "tool": "*", "action": "allow" }]
    });
    let doc_v1_str = to_hub_canonical_string(&doc_v1);
    let doc_v1_sha = sha256_hex(doc_v1_str.as_bytes());
    let head = "a".repeat(40);
    let commit = "b".repeat(40);
    let payload_sha = "c".repeat(64);

    let ev1 = make_event(
        1,
        "agent.config.revision",
        json!({
            "schema": 1, "kind": "policy", "revision": 1, "action": "capture", "actor": "operator",
            "document_sha256": doc_v1_sha, "raw_sha256": doc_v1_sha,
        }),
        "operator",
        ua_verify::canonical::GENESIS,
    );
    let ev2 = make_event(
        2,
        "agent.github.policy_authorization.recorded",
        json!({
            "authorization_id": 55, "repo": "acme/widget", "head_sha": head, "task_id": 5,
            "policy_ref": "release-policy-1", "expires_at": "2026-12-29T00:00:00Z",
            "allow_in_flight": false, "payload_sha256": payload_sha,
            "policy_revision": 1, "policy_document_sha256": doc_v1_sha, "policy_binding_mode": "config_revision",
        }),
        "operator",
        ev1.entry_hash.as_deref().unwrap(),
    );
    let ev3 = make_event(
        3,
        "agent.github.policy_authorization.consumed",
        json!({
            "authorization_id": 55, "task_id": 5, "head_sha": head, "tool": "git_merge_task",
            "payload_sha256": payload_sha,
            "policy_revision": 1, "policy_document_sha256": doc_v1_sha, "policy_binding_mode": "config_revision",
        }),
        "builder-1",
        ev2.entry_hash.as_deref().unwrap(),
    );
    let ev4 = make_event(
        4,
        "agent.git.merged",
        json!({
            "task_id": 5, "branch": "feat/auth", "head": head, "target": "main", "commit_hash": commit,
            "policy_authorization_id": 55,
            "policy_revision": 1, "policy_document_sha256": doc_v1_sha, "policy_binding_mode": "config_revision",
        }),
        "builder-1",
        ev3.entry_hash.as_deref().unwrap(),
    );
    let rev1 = PolicyRevision {
        id: Some(1),
        kind: "policy".into(),
        revision: 1,
        action: "capture".into(),
        actor: "operator".into(),
        document: Some(doc_v1_str),
        document_sha256: doc_v1_sha,
        raw_sha256: sha256_hex(b""),
        sod_tools: Vec::new(),
        approval_id: None,
        event_ulid: Some(ev1.ulid.clone()),
        created_at: ev1.created_at.clone(),
    };

    // 1. Valid bundle verified with NO trust key -> exit 2, policy_trace capped at hub-assertion.
    let dir_untrusted = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(
        dir_untrusted.path(),
        &sk,
        key_id,
        Class::Hub,
        &[ev1.clone(), ev2.clone(), ev3.clone(), ev4.clone()],
        std::slice::from_ref(&rev1),
        &[],
    );
    let v_untrusted = verify_bundle(dir_untrusted.path(), &Trust::default());
    assert!(!v_untrusted.ok && v_untrusted.exit_code == 2, "{v_untrusted:?}");
    let pt_untrusted = v_untrusted.policy_trace.expect("policy_trace populated");
    assert_eq!(
        pt_untrusted.result,
        TraceResult::HubAssertion,
        "untrusted bundle must not claim proven-match: {pt_untrusted:?}"
    );
    assert_eq!(pt_untrusted.reason, "bundle_authorship_unverified");
    assert!(!pt_untrusted.independently_verified);

    // 2. Missing attestation.dsse.json (even with a trust key) -> exit 2, capped at hub-assertion.
    let dir_unsigned = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(
        dir_unsigned.path(),
        &sk,
        key_id,
        Class::Hub,
        &[ev1.clone(), ev2.clone(), ev3.clone(), ev4.clone()],
        std::slice::from_ref(&rev1),
        &[],
    );
    std::fs::remove_file(dir_unsigned.path().join(ATTESTATION_DSSE_FILE)).unwrap();
    let v_unsigned = verify_bundle(dir_unsigned.path(), &fixture_trust(key_id, &sk));
    assert!(!v_unsigned.ok && v_unsigned.exit_code == 2, "{v_unsigned:?}");
    let pt_unsigned = v_unsigned.policy_trace.expect("policy_trace populated");
    assert_eq!(
        pt_unsigned.result,
        TraceResult::HubAssertion,
        "unsigned bundle must not claim proven-match: {pt_unsigned:?}"
    );
    assert_eq!(pt_unsigned.reason, "bundle_authorship_unverified");
    assert!(!pt_unsigned.independently_verified);

    // 3. Real mismatch with no trust key STILL exits 1 (`mismatch`).
    let dir_bad = tempfile::tempdir().unwrap();
    let mut bad_rev = rev1;
    bad_rev.document = Some(to_hub_canonical_string(&json!({ "version": 1, "rules": [] })));
    write_signed_v5_bundle(dir_bad.path(), &sk, key_id, Class::Hub, &[ev1, ev2, ev3, ev4], &[bad_rev], &[]);
    let v_bad = verify_bundle(dir_bad.path(), &Trust::default());
    assert!(!v_bad.ok && v_bad.exit_code == 1, "real mismatch must still exit 1: {v_bad:?}");
    assert_eq!(v_bad.policy_trace.as_ref().map(|p| p.result), Some(TraceResult::Mismatch));
}
