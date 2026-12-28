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
    PolicyRevision, Window, Withheld,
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
    let cp = Checkpoint {
        checkpoint_id: "cp-v5-test-1".into(),
        class,
        org_id: org_id.clone(),
        seq: (class == Class::Hub).then(|| last_ev.seq.unwrap()),
        hash: (class == Class::Hub).then(|| last_ev.entry_hash.clone().unwrap()),
        window: (class == Class::Org).then(|| window.clone()),
        global_from_hash: None,
        global_head_hash: None,
        org_row_count: None,
        org_chain_hash: None,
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

    let files_map: BTreeMap<String, Vec<u8>> = BTreeMap::from([
        ("artifacts/index.json".into(), to_jcs_bytes(&artifacts).unwrap()),
        ("computations/definitions.json".into(), to_jcs_bytes(&Vec::<Value>::new()).unwrap()),
        ("evidence/rows.jsonl".into(), Vec::new()),
        ("ledger/checkpoint.json".into(), to_jcs_bytes(&cp_file).unwrap()),
        ("ledger/events.jsonl".into(), events_bytes),
        ("policy/revisions.json".into(), to_jcs_bytes(&revisions).unwrap()),
        ("withheld.json".into(), to_jcs_bytes(&Withheld::default()).unwrap()),
    ]);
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
            approvals: 0,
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
    let ev2 = make_event(
        2,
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
        }),
        "operator",
        ev1.entry_hash.as_deref().unwrap(),
    );
    let ev3 = make_event(
        3,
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
        }),
        "builder-1",
        ev2.entry_hash.as_deref().unwrap(),
    );
    let ev4 = make_event(
        4,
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
        &[ev1.clone(), ev2.clone(), ev3.clone(), ev4.clone()],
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
        &[ev1.clone(), ev2.clone(), ev3.clone(), ev4.clone()],
        &[bad_rev],
        &[],
    );
    let bad = verify_bundle(tampered_dir.path(), &trust);
    assert!(!bad.ok && bad.exit_code == 1, "tampered policy doc must refuse (exit 1): {bad:?}");
    assert_eq!(bad.policy_trace.as_ref().map(|p| p.result), Some(TraceResult::Mismatch));

    // 3. T5: drop `agent.github.policy_authorization.consumed` -> exit 1 mismatch.
    let dropped_dir = tempfile::tempdir().unwrap();
    let ev4_no_con = make_event(
        3,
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
        &[ev1.clone(), ev2.clone(), ev4_no_con],
        std::slice::from_ref(&rev1),
        &[],
    );
    let dropped = verify_bundle(dropped_dir.path(), &trust);
    assert!(!dropped.ok && dropped.exit_code == 1, "dropped consumed event must refuse: {dropped:?}");
    assert_eq!(dropped.policy_trace.as_ref().map(|p| p.result), Some(TraceResult::Mismatch));

    // 4. T5: drop `agent.config.revision` -> exit 1 mismatch.
    let no_cfg_dir = tempfile::tempdir().unwrap();
    let ev2_first = make_event(
        1,
        "agent.github.policy_authorization.recorded",
        serde_json::from_str(&ev2.payload).unwrap(),
        "operator",
        ua_verify::canonical::GENESIS,
    );
    let ev3_second = make_event(
        2,
        "agent.github.policy_authorization.consumed",
        serde_json::from_str(&ev3.payload).unwrap(),
        "builder-1",
        ev2_first.entry_hash.as_deref().unwrap(),
    );
    let ev4_third = make_event(
        3,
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
        &[ev2_first, ev3_second, ev4_third],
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
