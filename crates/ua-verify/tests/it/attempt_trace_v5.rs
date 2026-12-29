//! Offline `attempt_trace` and `v5` run-attempt provenance verification tests
//! (`#3397` S2, `docs/artifact-policy-attempt-binding.md` T1, T2, T4, T5, T6,
//! T7(a)/T7(b), T8, T9, T12).
//!
//! Pure offline verification using only bundle directories and independently
//! pinned Ed25519 trust material (zero hub DB or network access).

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use ua_verify::canonical::{entry_hash, sha256_hex, to_hub_canonical_string};
use ua_verify::dsse::{
    ATTESTATION_DSSE_FILE, BUNDLE_FORMAT_V4, BUNDLE_FORMAT_V5, CANONICALIZATION_RFC8785_JCS,
    DEFAULT_UA_V4_PREDICATE_TYPE, DEFAULT_UA_V5_PREDICATE_TYPE, DSSE_PAYLOAD_TYPE_IN_TOTO,
    build_v4_statement, sign_dsse_ed25519,
};
use ua_verify::jcs::to_jcs_bytes;
use ua_verify::model::{
    ArtifactEntry, CHECKPOINT_FORMAT, Checkpoint, CheckpointFile, Class, Counts, Event, Manifest,
    PolicyRevision, Window, Withheld,
};
use ua_verify::{
    ATTEMPT_TRACE_MISMATCH_REASONS, TraceResult, Trust, TrustKey, VerifyOptions, verify_bundle,
    verify_bundle_with_options,
};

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

fn make_org_event(
    seq: i64,
    org_id: &str,
    channel: &str,
    payload: Value,
    originator: &str,
    prev_hash: &str,
) -> Event {
    let ulid = format!("01M2000000000000000000{:04}", seq);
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
}

fn make_event(seq: i64, channel: &str, payload: Value, originator: &str, prev_hash: &str) -> Event {
    make_org_event(seq, "default", channel, payload, originator, prev_hash)
}

#[allow(clippy::too_many_arguments)]
fn write_signed_v5_bundle(
    dir: &Path,
    sk: &SigningKey,
    key_id: &str,
    class: Class,
    org_id_opt: Option<&str>,
    events: &[Event],
    revisions: &[PolicyRevision],
    artifacts: &[ArtifactEntry],
) {
    let org_id = (class == Class::Org).then(|| org_id_opt.unwrap_or("default").to_string());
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
        checkpoint_id: "cp-v5-att-1".into(),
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

fn clean_two_attempt_events(
    doc_v1_sha: &str,
    head: &str,
    commit: &str,
    payload_sha: &str,
    org_id: &str,
) -> Vec<Event> {
    let ev1 = make_org_event(
        1,
        "default",
        "agent.config.revision",
        json!({
            "schema": 1, "kind": "policy", "revision": 1, "action": "capture", "actor": "operator",
            "document_sha256": doc_v1_sha, "raw_sha256": doc_v1_sha,
        }),
        "operator",
        ua_verify::canonical::GENESIS,
    );
    // Attempt 1 (fence 1) launched and interrupted; attempt 2 (fence 2) resumed.
    let ev2 = make_org_event(
        2,
        org_id,
        "agent.dispatch.transition",
        json!({
            "run_id": "run-att-42", "task_id": 7, "attempt": 1, "fence": 1,
            "state": "launched", "run_state": "launched",
        }),
        "builder-1",
        ev1.entry_hash.as_deref().unwrap(),
    );
    let ev3 = make_org_event(
        3,
        org_id,
        "agent.dispatch.transition",
        json!({
            "run_id": "run-att-42", "task_id": 7, "attempt": 2, "fence": 2,
            "state": "launched", "run_state": "launched",
        }),
        "builder-1",
        ev2.entry_hash.as_deref().unwrap(),
    );
    let ev4 = make_org_event(
        4,
        org_id,
        "agent.deliverable.revised",
        json!({
            "deliverable_id": 1, "task_id": 7, "rev_no": 1, "revision_id": 1, "identity": head,
            "run_id": "run-att-42", "attempt": 2, "fence": 2, "binding_origin": "live_run",
        }),
        "builder-1",
        ev3.entry_hash.as_deref().unwrap(),
    );
    let ev5 = make_org_event(
        5,
        org_id,
        "agent.github.policy_authorization.recorded",
        json!({
            "authorization_id": 10, "repo": "acme/widget", "head_sha": head, "task_id": 7,
            "policy_ref": "release-policy-1", "expires_at": "2026-12-29T00:00:00Z",
            "allow_in_flight": false, "payload_sha256": payload_sha,
            "policy_revision": 1, "policy_document_sha256": doc_v1_sha, "policy_binding_mode": "config_revision",
            "run_id": "run-att-42", "attempt": 2, "fence": 2, "binding_origin": "carried_from_revision",
        }),
        "operator",
        ev4.entry_hash.as_deref().unwrap(),
    );
    let ev6 = make_org_event(
        6,
        org_id,
        "agent.github.policy_authorization.consumed",
        json!({
            "authorization_id": 10, "task_id": 7, "head_sha": head, "tool": "git_merge_task",
            "payload_sha256": payload_sha,
            "policy_revision": 1, "policy_document_sha256": doc_v1_sha, "policy_binding_mode": "config_revision",
            "run_id": "run-att-42", "attempt": 2, "fence": 2, "binding_origin": "carried_from_revision",
        }),
        "builder-1",
        ev5.entry_hash.as_deref().unwrap(),
    );
    let ev7 = make_org_event(
        7,
        org_id,
        "agent.git.merged",
        json!({
            "task_id": 7, "branch": "feat/x", "head": head, "target": "main", "commit_hash": commit,
            "policy_authorization_id": 10,
            "policy_revision": 1, "policy_document_sha256": doc_v1_sha, "policy_binding_mode": "config_revision",
            "run_id": "run-att-42", "attempt": 2, "fence": 2, "binding_origin": "carried_from_revision",
        }),
        "builder-1",
        ev6.entry_hash.as_deref().unwrap(),
    );
    vec![ev1, ev2, ev3, ev4, ev5, ev6, ev7]
}

fn sample_policy_doc() -> (String, String) {
    let doc = json!({
        "version": 1,
        "enabled": true,
        "rules": [{ "name": "allow_all", "type": "tool", "tool": "*", "action": "allow" }]
    });
    let s = to_hub_canonical_string(&doc);
    let sha = sha256_hex(s.as_bytes());
    (s, sha)
}

#[test]
fn attempt_trace_mismatch_reasons_list_is_pinned_and_sorted() {
    let mut sorted = ATTEMPT_TRACE_MISMATCH_REASONS.to_vec();
    sorted.sort_unstable();
    assert_eq!(ATTEMPT_TRACE_MISMATCH_REASONS, sorted.as_slice());
    assert_eq!(ATTEMPT_TRACE_MISMATCH_REASONS.len(), 8);
}

/// T1 + T9: Clean two-attempt hub v5 bundle proves BOTH `policy_trace` and `attempt_trace`
/// offline, including via the standalone `ua-verify --require-proven-match` binary in an
/// isolated directory with zero hub DB.
#[test]
fn t1_t9_two_attempt_hub_v5_proves_attempt_and_policy_offline_and_via_cli() {
    let sk = SigningKey::from_bytes(&[0x31; 32]);
    let key_id = "k-s2-t1";
    let trust = fixture_trust(key_id, &sk);
    let (doc_str, doc_sha) = sample_policy_doc();
    let head = "a".repeat(40);
    let commit = "b".repeat(40);
    let payload_sha = "c".repeat(64);
    let events = clean_two_attempt_events(&doc_sha, &head, &commit, &payload_sha, "default");
    let rev1 = PolicyRevision {
        id: Some(1),
        kind: "policy".into(),
        revision: 1,
        action: "capture".into(),
        actor: "operator".into(),
        document: Some(doc_str),
        document_sha256: doc_sha.clone(),
        raw_sha256: doc_sha.clone(),
        sod_tools: Vec::new(),
        approval_id: None,
        event_ulid: Some(events[0].ulid.clone()),
        created_at: events[0].created_at.clone(),
    };
    let art = ArtifactEntry {
        id: "deliverable:1".into(),
        revision: 1,
        revision_id: 1,
        sha256: head.clone(),
        size: 40,
        media_type: "application/vnd.ua.git-commit".into(),
        task_id: 7,
        run_id: Some("run-att-42".into()),
        attempt: Some(2),
        policy_revision: Some(1),
        approval_id: None,
        release_status: "released".into(),
        recorded_at: events[3].created_at.clone(),
        recorded_policy_revision: Some(1),
        recorded_policy_document_sha256: Some(doc_sha),
        recorded_policy_binding_mode: Some("config_revision".into()),
        recorded_policy_authorization_id: Some(10),
        recorded_approval_id: None,
        recorded_run_id: Some("run-att-42".into()),
        recorded_attempt: Some(2),
        recorded_fence: Some(2),
        recorded_binding_origin: Some("carried_from_revision".into()),
    };

    let dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(dir.path(), &sk, key_id, Class::Hub, None, &events, &[rev1], &[art]);

    let strict = verify_bundle_with_options(
        dir.path(),
        &trust,
        &VerifyOptions::core().with_require_proven_match(true),
    );
    assert!(strict.ok && strict.exit_code == 0, "T1 strict must pass: {strict:?}");
    let at = strict.attempt_trace.expect("attempt_trace");
    assert_eq!(at.result, TraceResult::ProvenMatch);
    assert_eq!(at.reason, "verified");
    assert_eq!(at.run_id.as_deref(), Some("run-att-42"));
    assert_eq!(at.attempt, Some(2));
    assert_eq!(at.fence, Some(2));
    assert!(at.independently_verified);

    // T9: invoke standalone ua-verify binary from a separate clean working directory.
    let work_dir = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ua-verify"))
        .current_dir(work_dir.path())
        .arg(dir.path())
        .arg("--require-proven-match")
        .arg("--anchor-key-id")
        .arg(key_id)
        .arg("--anchor-key")
        .arg(hex::encode(sk.verifying_key().to_bytes()))
        .arg("--json")
        .output()
        .expect("run ua-verify");
    assert!(
        out.status.success(),
        "T9 CLI strict verify must exit 0: status={:?} stdout={} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["policy_trace"]["result"], "proven-match");
    assert_eq!(parsed["attempt_trace"]["result"], "proven-match");
    assert_eq!(parsed["attempt_trace"]["attempt"], 2);
    assert_eq!(parsed["attempt_trace"]["fence"], 2);
}

/// T2, T4, T5, and fenced-out attempt: tampering attempt/fence/head or dropping
/// corroborating rows refuses with exit `1` (`mismatch`).
#[test]
fn t2_t4_t5_and_fenced_out_attempt_refuse_with_exit_1_mismatch() {
    let sk = SigningKey::from_bytes(&[0x32; 32]);
    let key_id = "k-s2-tamper";
    let trust = fixture_trust(key_id, &sk);
    let (doc_str, doc_sha) = sample_policy_doc();
    let head = "1".repeat(40);
    let wrong_head = "9".repeat(40);
    let commit = "2".repeat(40);
    let payload_sha = "3".repeat(64);
    let base = clean_two_attempt_events(&doc_sha, &head, &commit, &payload_sha, "default");
    let rev1 = PolicyRevision {
        id: Some(1),
        kind: "policy".into(),
        revision: 1,
        action: "capture".into(),
        actor: "operator".into(),
        document: Some(doc_str),
        document_sha256: doc_sha.clone(),
        raw_sha256: doc_sha.clone(),
        sod_tools: Vec::new(),
        approval_id: None,
        event_ulid: Some(base[0].ulid.clone()),
        created_at: base[0].created_at.clone(),
    };

    // Helper to re-chain modified event payloads.
    let rechain = |specs: Vec<(&str, Value, &str)>| -> Vec<Event> {
        let mut out = Vec::new();
        let mut prev = ua_verify::canonical::GENESIS.to_string();
        for (i, (ch, p, orig)) in specs.into_iter().enumerate() {
            let ev = make_event((i + 1) as i64, ch, p, orig, &prev);
            prev = ev.entry_hash.clone().unwrap();
            out.push(ev);
        }
        out
    };
    let as_specs = |evs: &[Event]| -> Vec<(&'static str, Value, &'static str)> {
        evs.iter()
            .map(|e| {
                let ch: &'static str = Box::leak(e.channel.clone().into_boxed_str());
                let orig: &'static str = Box::leak(e.originator.clone().unwrap_or_default().into_boxed_str());
                (ch, serde_json::from_str(&e.payload).unwrap(), orig)
            })
            .collect()
    };

    // 1. T2: substitute attempt 1 on merge while revision recorded attempt 2 -> `run_attempt_mismatch` (exit 1).
    let mut t2_specs = as_specs(&base);
    t2_specs[6].1["attempt"] = json!(1);
    t2_specs[6].1["fence"] = json!(1);
    let t2_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(
        t2_dir.path(),
        &sk,
        key_id,
        Class::Hub,
        None,
        &rechain(t2_specs),
        std::slice::from_ref(&rev1),
        &[],
    );
    let t2 = verify_bundle(t2_dir.path(), &trust);
    assert!(!t2.ok && t2.exit_code == 1, "T2 must refuse exit 1: {t2:?}");
    let t2_at = t2.attempt_trace.expect("attempt_trace");
    assert_eq!(t2_at.result, TraceResult::Mismatch);
    assert_eq!(t2_at.reason, "run_attempt_mismatch");

    // 2. Fenced-out attempt: revision cites attempt 1 / fence 1 AFTER attempt 2 / fence 2 already launched
    //    -> `attempt_fence_mismatch` (exit 1).
    let mut fence_specs = as_specs(&base);
    for idx in [3, 4, 5, 6] {
        fence_specs[idx].1["attempt"] = json!(1);
        fence_specs[idx].1["fence"] = json!(1);
    }
    let fence_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(
        fence_dir.path(),
        &sk,
        key_id,
        Class::Hub,
        None,
        &rechain(fence_specs),
        std::slice::from_ref(&rev1),
        &[],
    );
    let fv = verify_bundle(fence_dir.path(), &trust);
    assert!(!fv.ok && fv.exit_code == 1, "fenced-out attempt must refuse exit 1: {fv:?}");
    let f_at = fv.attempt_trace.expect("attempt_trace");
    assert_eq!(f_at.result, TraceResult::Mismatch);
    assert_eq!(f_at.reason, "attempt_fence_mismatch");

    // 3. T4: revision recorded a different commit SHA than merge head -> `artifact_mismatch` (exit 1).
    let mut t4_specs = as_specs(&base);
    t4_specs[3].1["identity"] = json!(wrong_head);
    let t4_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(
        t4_dir.path(),
        &sk,
        key_id,
        Class::Hub,
        None,
        &rechain(t4_specs),
        std::slice::from_ref(&rev1),
        &[],
    );
    let t4 = verify_bundle(t4_dir.path(), &trust);
    assert!(!t4.ok && t4.exit_code == 1, "T4 wrong commit must refuse exit 1: {t4:?}");
    assert_eq!(t4.attempt_trace.as_ref().map(|a| a.reason.as_str()), Some("artifact_mismatch"));

    // 4. T5(a): drop `agent.deliverable.revised` in full-range unredacted bundle -> `missing_revision_event` (exit 1).
    let mut t5a_specs = as_specs(&base);
    t5a_specs.remove(3);
    let t5a_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(
        t5a_dir.path(),
        &sk,
        key_id,
        Class::Hub,
        None,
        &rechain(t5a_specs),
        std::slice::from_ref(&rev1),
        &[],
    );
    let t5a = verify_bundle(t5a_dir.path(), &trust);
    assert!(!t5a.ok && t5a.exit_code == 1, "T5 dropped revision must refuse exit 1: {t5a:?}");
    assert_eq!(t5a.attempt_trace.as_ref().map(|a| a.reason.as_str()), Some("missing_revision_event"));

    // 5. T5(b): drop `agent.dispatch.transition` for attempt 2 (leaving only attempt 1) -> `attempt_fence_mismatch` (exit 1).
    let mut t5b_specs = as_specs(&base);
    t5b_specs.remove(2);
    let t5b_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(
        t5b_dir.path(),
        &sk,
        key_id,
        Class::Hub,
        None,
        &rechain(t5b_specs),
        std::slice::from_ref(&rev1),
        &[],
    );
    let t5b = verify_bundle(t5b_dir.path(), &trust);
    assert!(!t5b.ok && t5b.exit_code == 1, "T5 dropped attempt-2 transition must refuse exit 1: {t5b:?}");
    assert_eq!(t5b.attempt_trace.as_ref().map(|a| a.reason.as_str()), Some("attempt_fence_mismatch"));

    // 6. T5(c): drop ALL `agent.dispatch.transition` rows for the run -> `missing_dispatch_transition` (exit 1).
    let mut t5c_specs = as_specs(&base);
    t5c_specs.remove(2);
    t5c_specs.remove(1);
    let t5c_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(
        t5c_dir.path(),
        &sk,
        key_id,
        Class::Hub,
        None,
        &rechain(t5c_specs),
        std::slice::from_ref(&rev1),
        &[],
    );
    let t5c = verify_bundle(t5c_dir.path(), &trust);
    assert!(!t5c.ok && t5c.exit_code == 1, "T5 dropped all dispatch transitions must refuse exit 1: {t5c:?}");
    assert_eq!(t5c.attempt_trace.as_ref().map(|a| a.reason.as_str()), Some("missing_dispatch_transition"));
}

/// T8: Org v5 bundle achieves `attempt_trace == proven-match` even while withholding
/// `policy/revisions.json` document (`policy_trace == hub-assertion`), and cross-org
/// run/revision splicing refuses with `attempt_org_mismatch` (exit 1).
#[test]
fn t8_org_v5_proves_attempt_trace_and_refuses_cross_org_splice() {
    let sk = SigningKey::from_bytes(&[0x33; 32]);
    let key_id = "k-s2-org";
    let trust = fixture_trust(key_id, &sk);
    let (doc_str, doc_sha) = sample_policy_doc();
    let head = "4".repeat(40);
    let commit = "5".repeat(40);
    let payload_sha = "6".repeat(64);

    // 1. Clean Org A v5 bundle: org events only (no default-org config.revision doc).
    let full = clean_two_attempt_events(&doc_sha, &head, &commit, &payload_sha, "org-a");
    let mut org_events: Vec<Event> = Vec::new();
    let mut prev = ua_verify::canonical::GENESIS.to_string();
    for (idx, ev) in full.iter().skip(1).enumerate() {
        let mut e = make_org_event(
            (idx + 1) as i64,
            "org-a",
            &ev.channel,
            serde_json::from_str(&ev.payload).unwrap(),
            ev.originator.as_deref().unwrap_or("builder-1"),
            &prev,
        );
        prev = e.entry_hash.clone().unwrap();
        e.seq = None;
        e.org_seq = Some((idx + 1) as i64);
        org_events.push(e);
    }
    let org_rev = PolicyRevision {
        id: Some(1),
        kind: "policy".into(),
        revision: 1,
        action: "capture".into(),
        actor: "operator".into(),
        document: None, // withheld on org bundle
        document_sha256: doc_sha.clone(),
        raw_sha256: doc_sha.clone(),
        sod_tools: Vec::new(),
        approval_id: None,
        event_ulid: None,
        created_at: full[0].created_at.clone(),
    };
    let org_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(
        org_dir.path(),
        &sk,
        key_id,
        Class::Org,
        Some("org-a"),
        &org_events,
        &[org_rev],
        &[],
    );
    let org_v = verify_bundle(org_dir.path(), &trust);
    assert!(org_v.ok && org_v.exit_code == 0, "org v5 normal verify failed: {org_v:?}");
    let pt = org_v.policy_trace.expect("policy_trace");
    let at = org_v.attempt_trace.expect("attempt_trace");
    assert_eq!(pt.result, TraceResult::HubAssertion);
    assert_eq!(pt.reason, "org_bundle_policy_withheld");
    assert_eq!(at.result, TraceResult::ProvenMatch, "org v5 must prove attempt_trace: {at:?}");
    assert!(at.independently_verified);
    assert_eq!(at.run_id.as_deref(), Some("run-att-42"));
    assert_eq!(at.attempt, Some(2));
    assert_eq!(at.fence, Some(2));

    // Strict mode on org v5 still exits 2 because policy_trace is hub-assertion.
    let org_strict = verify_bundle_with_options(
        org_dir.path(),
        &trust,
        &VerifyOptions::core().with_require_proven_match(true),
    );
    assert!(!org_strict.ok && org_strict.exit_code == 2);

    // 2. Cross-org splice on hub v5: dispatch + revision in org-b, merge in org-a -> `attempt_org_mismatch` (exit 1).
    let mut spliced: Vec<Event> = Vec::new();
    let mut prev2 = ua_verify::canonical::GENESIS.to_string();
    let rev_hub = PolicyRevision {
        id: Some(1),
        kind: "policy".into(),
        revision: 1,
        action: "capture".into(),
        actor: "operator".into(),
        document: Some(doc_str),
        document_sha256: doc_sha.clone(),
        raw_sha256: doc_sha,
        sod_tools: Vec::new(),
        approval_id: None,
        event_ulid: Some(full[0].ulid.clone()),
        created_at: full[0].created_at.clone(),
    };
    for (idx, ev) in full.iter().enumerate() {
        let org = match idx {
            0 => "default",
            1..=3 => "org-b", // dispatch + revision belong to org-b!
            _ => "org-a",     // authz + merge belong to org-a!
        };
        let e = make_org_event(
            (idx + 1) as i64,
            org,
            &ev.channel,
            serde_json::from_str(&ev.payload).unwrap(),
            ev.originator.as_deref().unwrap_or("builder-1"),
            &prev2,
        );
        prev2 = e.entry_hash.clone().unwrap();
        spliced.push(e);
    }
    let splice_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(splice_dir.path(), &sk, key_id, Class::Hub, None, &spliced, &[rev_hub], &[]);
    let sv = verify_bundle(splice_dir.path(), &trust);
    assert!(!sv.ok && sv.exit_code == 1, "cross-org attempt splice must refuse exit 1: {sv:?}");
    let s_at = sv.attempt_trace.expect("attempt_trace");
    assert_eq!(s_at.result, TraceResult::Mismatch);
    assert_eq!(s_at.reason, "attempt_org_mismatch");
}

/// T12 + unsigned authorship cap + T7(a) drift + T6 legacy + v4 freeze on `recorded_run_*`
/// + unmatched `recorded_run_*` artifact refusal (never softened in windowed bundles).
#[test]
fn t12_operator_cited_authorship_cap_v4_freeze_and_artifact_mismatch() {
    let sk = SigningKey::from_bytes(&[0x34; 32]);
    let key_id = "k-s2-edge";
    let trust = fixture_trust(key_id, &sk);
    let (doc_str, doc_sha) = sample_policy_doc();
    let head = "7".repeat(40);
    let commit = "8".repeat(40);
    let payload_sha = "d".repeat(64);
    let base = clean_two_attempt_events(&doc_sha, &head, &commit, &payload_sha, "default");
    let rev1 = PolicyRevision {
        id: Some(1),
        kind: "policy".into(),
        revision: 1,
        action: "capture".into(),
        actor: "operator".into(),
        document: Some(doc_str),
        document_sha256: doc_sha.clone(),
        raw_sha256: doc_sha.clone(),
        sod_tools: Vec::new(),
        approval_id: None,
        event_ulid: Some(base[0].ulid.clone()),
        created_at: base[0].created_at.clone(),
    };

    // 1. T12: `operator_cited` anywhere in the chain caps `attempt_trace` at `hub-assertion` (`operator_cited_attempt`).
    let mut op_events = Vec::new();
    let mut prev = ua_verify::canonical::GENESIS.to_string();
    for (idx, ev) in base.iter().enumerate() {
        let mut p: Value = serde_json::from_str(&ev.payload).unwrap();
        if idx == 3 {
            // Revision was operator-cited; even if merge claims carried_from_revision, verifier must never upgrade!
            p["binding_origin"] = json!("operator_cited");
        }
        let e = make_event((idx + 1) as i64, &ev.channel, p, ev.originator.as_deref().unwrap_or("op"), &prev);
        prev = e.entry_hash.clone().unwrap();
        op_events.push(e);
    }
    let op_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(
        op_dir.path(),
        &sk,
        key_id,
        Class::Hub,
        None,
        &op_events,
        std::slice::from_ref(&rev1),
        &[],
    );
    let op_v = verify_bundle(op_dir.path(), &trust);
    assert!(op_v.ok && op_v.exit_code == 0, "{op_v:?}");
    let op_at = op_v.attempt_trace.expect("attempt_trace");
    assert_eq!(op_at.result, TraceResult::HubAssertion);
    assert_eq!(op_at.reason, "operator_cited_attempt");
    assert!(!op_at.independently_verified);
    let op_strict = verify_bundle_with_options(
        op_dir.path(),
        &trust,
        &VerifyOptions::core().with_require_proven_match(true),
    );
    assert!(!op_strict.ok && op_strict.exit_code == 2);

    // 2. Unverified authorship caps `attempt_trace` at `hub-assertion` (`bundle_authorship_unverified`).
    let untrusted_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(
        untrusted_dir.path(),
        &sk,
        key_id,
        Class::Hub,
        None,
        &base,
        std::slice::from_ref(&rev1),
        &[],
    );
    let unv = verify_bundle(untrusted_dir.path(), &Trust::default());
    assert!(!unv.ok && unv.exit_code == 2, "{unv:?}");
    let unv_at = unv.attempt_trace.expect("attempt_trace");
    assert_eq!(unv_at.result, TraceResult::HubAssertion);
    assert_eq!(unv_at.reason, "bundle_authorship_unverified");
    assert!(!unv_at.independently_verified);

    // 3. Unmatched `recorded_run_*` artifact entry in a windowed bundle MUST exit 1 (`artifact_attempt_binding_mismatch`).
    let bad_art = ArtifactEntry {
        id: "deliverable:99".into(),
        revision: 1,
        revision_id: 99,
        sha256: "0".repeat(40),
        size: 12,
        media_type: "application/vnd.ua.git-commit".into(),
        task_id: 99,
        run_id: Some("run-ghost".into()),
        attempt: Some(1),
        policy_revision: None,
        approval_id: None,
        release_status: "unreleased".into(),
        recorded_at: base[6].created_at.clone(),
        recorded_policy_revision: None,
        recorded_policy_document_sha256: None,
        recorded_policy_binding_mode: None,
        recorded_policy_authorization_id: None,
        recorded_approval_id: None,
        recorded_run_id: Some("run-ghost".into()),
        recorded_attempt: Some(1),
        recorded_fence: Some(1),
        recorded_binding_origin: Some("live_run".into()),
    };
    let win_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(
        win_dir.path(),
        &sk,
        key_id,
        Class::Hub,
        None,
        &base[5..],
        std::slice::from_ref(&rev1),
        std::slice::from_ref(&bad_art),
    );
    let mut win_trust = trust.clone();
    win_trust.pinned_hub = Some(ua_verify::PinnedHub { seq: 5, hash: base[4].entry_hash.clone().unwrap() });
    let win_v = verify_bundle(win_dir.path(), &win_trust);
    assert!(!win_v.ok && win_v.exit_code == 1, "unmatched recorded_run_* must exit 1: {win_v:?}");
    assert_eq!(
        win_v.attempt_trace.as_ref().map(|a| a.reason.as_str()),
        Some("artifact_attempt_binding_mismatch")
    );

    // 4. R1/R7 freeze: v4 bundle carrying `recorded_run_*` fields on `artifacts/index.json` refuses with `invalid_artifacts_index`.
    let v4_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(v4_dir.path(), &sk, key_id, Class::Hub, None, &base[..1], &[], &[bad_art]);
    let mut m: Manifest =
        serde_json::from_slice(&std::fs::read(v4_dir.path().join("manifest.json")).unwrap()).unwrap();
    m.format = BUNDLE_FORMAT_V4.into();
    m.digest = m.compute_digest().unwrap();
    let m_bytes = to_jcs_bytes(&m).unwrap();
    std::fs::write(v4_dir.path().join("manifest.json"), &m_bytes).unwrap();
    let cp_file: CheckpointFile =
        serde_json::from_slice(&std::fs::read(v4_dir.path().join("ledger/checkpoint.json")).unwrap())
            .unwrap();
    let stmt = build_v4_statement(&m, &m_bytes, &cp_file, DEFAULT_UA_V4_PREDICATE_TYPE).unwrap();
    let env = sign_dsse_ed25519(&sk, key_id, DSSE_PAYLOAD_TYPE_IN_TOTO, &to_jcs_bytes(&stmt).unwrap());
    std::fs::write(v4_dir.path().join(ATTESTATION_DSSE_FILE), to_jcs_bytes(&env).unwrap()).unwrap();
    let v4 = verify_bundle(v4_dir.path(), &trust);
    assert!(!v4.ok && v4.exit_code == 1, "v4 must reject recorded_run_*: {v4:?}");
    assert_eq!(v4.reason.as_deref(), Some("invalid_artifacts_index"));
}

/// Review regression matrix (forge, uncorroborated, shared-commit, windowed, ordering):
/// - Forge-only merge with attempt-only `artifacts/index.json` passes normal verify
///   (`forge_merge_assertion`, NOT `artifact_policy_binding_mismatch`).
/// - Direct `live_run` / `operator_cited` merge on an unbound or absent revision
///   resolves to `hub-assertion` (`uncorroborated_revision_attempt` / `operator_cited_attempt`),
///   while a contradictory revision binding or `carried_from_revision` stays `mismatch`.
/// - Two org tasks sharing one commit SHA with distinct runs and policy bindings
///   both verify cleanly in one `org` `v5` bundle.
/// - Windowed bundle starting after attempt 1's launch that contains revision(1,1)
///   followed by a later resume(2,2) and merge(1,1) caps at `hub-assertion`
///   (`outside_bundle_window`), while resume(2,2) BEFORE revision(1,1) still refuses exit 1.
/// - Later run-bound revision recorded AFTER an earlier unbound merge never
///   invalidates the earlier merge.
/// - Matching dispatch transition appearing ONLY AFTER the revision refuses exit 1.
#[test]
fn review_findings_forge_uncorroborated_shared_commit_windowed_and_ordering() {
    let sk = SigningKey::from_bytes(&[0x35; 32]);
    let key_id = "k-s2-review";
    let trust = fixture_trust(key_id, &sk);
    let (doc_str, doc_sha) = sample_policy_doc();
    let head = "e".repeat(40);
    let commit = "f".repeat(40);
    let payload_sha = "a".repeat(64);

    let chain = |specs: Vec<(&str, &str, Value, &str)>| -> Vec<Event> {
        let mut out = Vec::new();
        let mut prev = ua_verify::canonical::GENESIS.to_string();
        for (i, (org, ch, p, orig)) in specs.into_iter().enumerate() {
            let e = make_org_event((i + 1) as i64, org, ch, p, orig, &prev);
            prev = e.entry_hash.clone().unwrap();
            out.push(e);
        }
        out
    };

    // 1. Forge-only merge with attempt-only `artifacts/index.json` (no recorded_policy_*).
    let forge_evs = chain(vec![
        (
            "default",
            "agent.dispatch.transition",
            json!({"run_id":"run-f1","task_id":1,"attempt":1,"fence":1,"state":"launched","run_state":"launched"}),
            "builder-1",
        ),
        (
            "default",
            "agent.deliverable.revised",
            json!({"deliverable_id":1,"task_id":1,"rev_no":1,"revision_id":1,"identity":head,"run_id":"run-f1","attempt":1,"fence":1,"binding_origin":"live_run"}),
            "builder-1",
        ),
        (
            "default",
            "agent.github.pr_merged",
            json!({"task_id":1,"repo":"acme/widget","pr":9,"head":head,"merge_commit":commit,"base_ref":"main","merge_source":"webhook","run_id":"run-f1","attempt":1,"fence":1,"binding_origin":"carried_from_revision"}),
            "github",
        ),
    ]);
    let forge_art = ArtifactEntry {
        id: "deliverable:1".into(),
        revision: 1,
        revision_id: 1,
        sha256: head.clone(),
        size: 40,
        media_type: "application/vnd.ua.git-commit".into(),
        task_id: 1,
        run_id: Some("run-f1".into()),
        attempt: Some(1),
        policy_revision: None,
        approval_id: None,
        release_status: "released".into(),
        recorded_at: forge_evs[1].created_at.clone(),
        recorded_policy_revision: None,
        recorded_policy_document_sha256: None,
        recorded_policy_binding_mode: None,
        recorded_policy_authorization_id: None,
        recorded_approval_id: None,
        recorded_run_id: Some("run-f1".into()),
        recorded_attempt: Some(1),
        recorded_fence: Some(1),
        recorded_binding_origin: Some("carried_from_revision".into()),
    };
    let forge_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(forge_dir.path(), &sk, key_id, Class::Hub, None, &forge_evs, &[], &[forge_art]);
    let fv = verify_bundle(forge_dir.path(), &trust);
    assert!(fv.ok && fv.exit_code == 0, "forge bundle with attempt-only artifact must verify: {fv:?}");
    assert_eq!(fv.policy_trace.as_ref().map(|p| p.reason.as_str()), Some("forge_merge_assertion"));
    assert_eq!(fv.attempt_trace.as_ref().map(|a| a.reason.as_str()), Some("forge_merge_assertion"));

    // 2(a). Unbound revision + direct `live_run` merge -> hub-assertion (`uncorroborated_revision_attempt`).
    let uncorrob_rev_evs = chain(vec![
        (
            "default",
            "agent.config.revision",
            json!({"schema":1,"kind":"policy","revision":1,"action":"capture","actor":"operator","document_sha256":doc_sha,"raw_sha256":doc_sha}),
            "operator",
        ),
        (
            "default",
            "agent.dispatch.transition",
            json!({"run_id":"run-u1","task_id":2,"attempt":1,"fence":1,"state":"launched","run_state":"launched"}),
            "builder-1",
        ),
        (
            "default",
            "agent.deliverable.revised",
            json!({"deliverable_id":2,"task_id":2,"rev_no":1,"revision_id":2,"identity":head}),
            "builder-1",
        ),
        (
            "default",
            "agent.git.merged",
            json!({"task_id":2,"branch":"feat/u","head":head,"target":"main","commit_hash":commit,"run_id":"run-u1","attempt":1,"fence":1,"binding_origin":"live_run"}),
            "builder-1",
        ),
    ]);
    let rev1 = PolicyRevision {
        id: Some(1),
        kind: "policy".into(),
        revision: 1,
        action: "capture".into(),
        actor: "operator".into(),
        document: Some(doc_str.clone()),
        document_sha256: doc_sha.clone(),
        raw_sha256: doc_sha.clone(),
        sod_tools: Vec::new(),
        approval_id: None,
        event_ulid: Some(uncorrob_rev_evs[0].ulid.clone()),
        created_at: uncorrob_rev_evs[0].created_at.clone(),
    };
    let u_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(
        u_dir.path(),
        &sk,
        key_id,
        Class::Hub,
        None,
        &uncorrob_rev_evs,
        std::slice::from_ref(&rev1),
        &[],
    );
    let uv = verify_bundle(u_dir.path(), &trust);
    assert!(uv.ok && uv.exit_code == 0, "live_run on unbound revision must not mismatch: {uv:?}");
    assert_eq!(uv.attempt_trace.as_ref().map(|a| a.result), Some(TraceResult::HubAssertion));
    assert_eq!(uv.attempt_trace.as_ref().map(|a| a.reason.as_str()), Some("uncorroborated_revision_attempt"));
    let uv_strict = verify_bundle_with_options(
        u_dir.path(),
        &trust,
        &VerifyOptions::core().with_require_proven_match(true),
    );
    assert!(!uv_strict.ok && uv_strict.exit_code == 2);

    // 2(b). No revision at all + `live_run` and + `operator_cited` -> hub-assertion (NOT missing_revision_event).
    for (origin, want_reason) in
        [("live_run", "uncorroborated_revision_attempt"), ("operator_cited", "operator_cited_attempt")]
    {
        let evs = chain(vec![
            (
                "default",
                "agent.dispatch.transition",
                json!({"run_id":"run-nr","task_id":3,"attempt":1,"fence":1,"state":"launched","run_state":"launched"}),
                "builder-1",
            ),
            (
                "default",
                "agent.git.merged",
                json!({"task_id":3,"branch":"feat/nr","head":head,"target":"main","commit_hash":commit,"run_id":"run-nr","attempt":1,"fence":1,"binding_origin":origin}),
                "operator",
            ),
        ]);
        let d = tempfile::tempdir().unwrap();
        write_signed_v5_bundle(d.path(), &sk, key_id, Class::Hub, None, &evs, &[], &[]);
        let v = verify_bundle(d.path(), &trust);
        assert!(v.ok && v.exit_code == 0, "no-revision {origin} must cap at hub-assertion: {v:?}");
        assert_eq!(v.attempt_trace.as_ref().map(|a| a.result), Some(TraceResult::HubAssertion));
        assert_eq!(v.attempt_trace.as_ref().map(|a| a.reason.as_str()), Some(want_reason));
    }

    // 2(c). Contradiction guard: `carried_from_revision` against an unbound revision STILL refuses exit 1.
    let bad_carried = chain(vec![
        (
            "default",
            "agent.dispatch.transition",
            json!({"run_id":"run-u2","task_id":2,"attempt":1,"fence":1,"state":"launched","run_state":"launched"}),
            "builder-1",
        ),
        (
            "default",
            "agent.deliverable.revised",
            json!({"deliverable_id":2,"task_id":2,"rev_no":1,"revision_id":2,"identity":head}),
            "builder-1",
        ),
        (
            "default",
            "agent.git.merged",
            json!({"task_id":2,"branch":"feat/u","head":head,"target":"main","commit_hash":commit,"run_id":"run-u2","attempt":1,"fence":1,"binding_origin":"carried_from_revision"}),
            "builder-1",
        ),
    ]);
    let bc_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(bc_dir.path(), &sk, key_id, Class::Hub, None, &bad_carried, &[], &[]);
    let bcv = verify_bundle(bc_dir.path(), &trust);
    assert!(!bcv.ok && bcv.exit_code == 1, "carried_from_revision on unbound rev must refuse: {bcv:?}");
    assert_eq!(bcv.attempt_trace.as_ref().map(|a| a.reason.as_str()), Some("run_attempt_mismatch"));

    // 3. Shared commit across two tasks in one `org` `v5` bundle (both attempt & policy match).
    let shared_raw = chain(vec![
        (
            "org-a",
            "agent.dispatch.transition",
            json!({"run_id":"run-s1","task_id":101,"attempt":1,"fence":1,"state":"launched","run_state":"launched"}),
            "builder-1",
        ),
        (
            "org-a",
            "agent.deliverable.revised",
            json!({"deliverable_id":1,"task_id":101,"rev_no":1,"revision_id":1,"identity":head,"run_id":"run-s1","attempt":1,"fence":1,"binding_origin":"live_run"}),
            "builder-1",
        ),
        (
            "org-a",
            "agent.github.policy_authorization.recorded",
            json!({"authorization_id":10,"repo":"acme/widget","head_sha":head,"task_id":101,"policy_ref":"rel","expires_at":"2026-12-29T00:00:00Z","allow_in_flight":false,"payload_sha256":payload_sha,"policy_revision":1,"policy_document_sha256":doc_sha,"policy_binding_mode":"config_revision","run_id":"run-s1","attempt":1,"fence":1,"binding_origin":"carried_from_revision"}),
            "operator",
        ),
        (
            "org-a",
            "agent.github.policy_authorization.consumed",
            json!({"authorization_id":10,"task_id":101,"head_sha":head,"tool":"git_merge_task","payload_sha256":payload_sha,"policy_revision":1,"policy_document_sha256":doc_sha,"policy_binding_mode":"config_revision","run_id":"run-s1","attempt":1,"fence":1,"binding_origin":"carried_from_revision"}),
            "builder-1",
        ),
        (
            "org-a",
            "agent.git.merged",
            json!({"task_id":101,"branch":"feat/1","head":head,"target":"main","commit_hash":commit,"policy_authorization_id":10,"policy_revision":1,"policy_document_sha256":doc_sha,"policy_binding_mode":"config_revision","run_id":"run-s1","attempt":1,"fence":1,"binding_origin":"carried_from_revision"}),
            "builder-1",
        ),
        (
            "org-a",
            "agent.dispatch.transition",
            json!({"run_id":"run-s2","task_id":202,"attempt":1,"fence":1,"state":"launched","run_state":"launched"}),
            "builder-2",
        ),
        (
            "org-a",
            "agent.deliverable.revised",
            json!({"deliverable_id":2,"task_id":202,"rev_no":1,"revision_id":2,"identity":head,"run_id":"run-s2","attempt":1,"fence":1,"binding_origin":"live_run"}),
            "builder-2",
        ),
        (
            "org-a",
            "agent.github.policy_authorization.recorded",
            json!({"authorization_id":20,"repo":"acme/widget","head_sha":head,"task_id":202,"policy_ref":"rel","expires_at":"2026-12-29T00:00:00Z","allow_in_flight":false,"payload_sha256":payload_sha,"policy_revision":1,"policy_document_sha256":doc_sha,"policy_binding_mode":"config_revision","run_id":"run-s2","attempt":1,"fence":1,"binding_origin":"carried_from_revision"}),
            "operator",
        ),
        (
            "org-a",
            "agent.github.policy_authorization.consumed",
            json!({"authorization_id":20,"task_id":202,"head_sha":head,"tool":"git_merge_task","payload_sha256":payload_sha,"policy_revision":1,"policy_document_sha256":doc_sha,"policy_binding_mode":"config_revision","run_id":"run-s2","attempt":1,"fence":1,"binding_origin":"carried_from_revision"}),
            "builder-2",
        ),
        (
            "org-a",
            "agent.git.merged",
            json!({"task_id":202,"branch":"feat/2","head":head,"target":"main","commit_hash":commit,"policy_authorization_id":20,"policy_revision":1,"policy_document_sha256":doc_sha,"policy_binding_mode":"config_revision","run_id":"run-s2","attempt":1,"fence":1,"binding_origin":"carried_from_revision"}),
            "builder-2",
        ),
    ]);
    let shared_org_evs: Vec<Event> = shared_raw
        .into_iter()
        .enumerate()
        .map(|(i, mut e)| {
            e.seq = None;
            e.org_seq = Some((i + 1) as i64);
            e
        })
        .collect();
    let mut org_rev = rev1.clone();
    org_rev.document = None;
    org_rev.event_ulid = None;
    let shared_arts = vec![
        ArtifactEntry {
            id: "deliverable:1".into(),
            revision: 1,
            revision_id: 1,
            sha256: head.clone(),
            size: 40,
            media_type: "application/vnd.ua.git-commit".into(),
            task_id: 1, // org ordinal (not raw 101!)
            run_id: Some("run-s1".into()),
            attempt: Some(1),
            policy_revision: Some(1),
            approval_id: None,
            release_status: "released".into(),
            recorded_at: shared_org_evs[1].created_at.clone(),
            recorded_policy_revision: Some(1),
            recorded_policy_document_sha256: Some(doc_sha.clone()),
            recorded_policy_binding_mode: Some("config_revision".into()),
            recorded_policy_authorization_id: None,
            recorded_approval_id: None,
            recorded_run_id: Some("run-s1".into()),
            recorded_attempt: Some(1),
            recorded_fence: Some(1),
            recorded_binding_origin: Some("carried_from_revision".into()),
        },
        ArtifactEntry {
            id: "deliverable:2".into(),
            revision: 1,
            revision_id: 2,
            sha256: head.clone(),
            size: 40,
            media_type: "application/vnd.ua.git-commit".into(),
            task_id: 2, // org ordinal (not raw 202!)
            run_id: Some("run-s2".into()),
            attempt: Some(1),
            policy_revision: Some(1),
            approval_id: None,
            release_status: "released".into(),
            recorded_at: shared_org_evs[6].created_at.clone(),
            recorded_policy_revision: Some(1),
            recorded_policy_document_sha256: Some(doc_sha.clone()),
            recorded_policy_binding_mode: Some("config_revision".into()),
            recorded_policy_authorization_id: None,
            recorded_approval_id: None,
            recorded_run_id: Some("run-s2".into()),
            recorded_attempt: Some(1),
            recorded_fence: Some(1),
            recorded_binding_origin: Some("carried_from_revision".into()),
        },
    ];
    let shared_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(
        shared_dir.path(),
        &sk,
        key_id,
        Class::Org,
        Some("org-a"),
        &shared_org_evs,
        &[org_rev],
        &shared_arts,
    );
    let sv = verify_bundle(shared_dir.path(), &trust);
    assert!(sv.ok && sv.exit_code == 0, "shared-commit org v5 bundle must verify: {sv:?}");
    assert_eq!(sv.attempt_trace.as_ref().map(|a| a.result), Some(TraceResult::ProvenMatch));

    // 4. Windowed bundle: attempt 1 launched BEFORE window; inside window: rev(1,1) -> resume(2,2) -> merge(1,1).
    let full_win = chain(vec![
        (
            "default",
            "agent.dispatch.transition",
            json!({"run_id":"run-w1","task_id":5,"attempt":1,"fence":1,"state":"launched","run_state":"launched"}),
            "builder-1",
        ),
        (
            "default",
            "agent.deliverable.revised",
            json!({"deliverable_id":5,"task_id":5,"rev_no":1,"revision_id":5,"identity":head,"run_id":"run-w1","attempt":1,"fence":1,"binding_origin":"live_run"}),
            "builder-1",
        ),
        (
            "default",
            "agent.dispatch.transition",
            json!({"run_id":"run-w1","task_id":5,"attempt":2,"fence":2,"state":"launched","run_state":"launched"}),
            "builder-1",
        ),
        (
            "default",
            "agent.git.merged",
            json!({"task_id":5,"branch":"feat/w","head":head,"target":"main","commit_hash":commit,"run_id":"run-w1","attempt":1,"fence":1,"binding_origin":"carried_from_revision"}),
            "builder-1",
        ),
    ]);
    let w_ok_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(w_ok_dir.path(), &sk, key_id, Class::Hub, None, &full_win[1..], &[], &[]);
    let mut w_trust = trust.clone();
    w_trust.pinned_hub = Some(ua_verify::PinnedHub { seq: 1, hash: full_win[0].entry_hash.clone().unwrap() });
    let wv = verify_bundle(w_ok_dir.path(), &w_trust);
    assert!(wv.ok && wv.exit_code == 0, "windowed bundle with later resume must not mismatch: {wv:?}");
    assert_eq!(wv.attempt_trace.as_ref().map(|a| a.result), Some(TraceResult::HubAssertion));
    assert_eq!(wv.attempt_trace.as_ref().map(|a| a.reason.as_str()), Some("outside_bundle_window"));

    // Contradiction guard in windowed bundle: resume(2,2) BEFORE rev(1,1) STILL refuses exit 1.
    let bad_win = chain(vec![
        (
            "default",
            "agent.dispatch.transition",
            json!({"run_id":"run-w2","task_id":5,"attempt":1,"fence":1,"state":"launched","run_state":"launched"}),
            "builder-1",
        ),
        (
            "default",
            "agent.dispatch.transition",
            json!({"run_id":"run-w2","task_id":5,"attempt":2,"fence":2,"state":"launched","run_state":"launched"}),
            "builder-1",
        ),
        (
            "default",
            "agent.deliverable.revised",
            json!({"deliverable_id":5,"task_id":5,"rev_no":1,"revision_id":5,"identity":head,"run_id":"run-w2","attempt":1,"fence":1,"binding_origin":"live_run"}),
            "builder-1",
        ),
        (
            "default",
            "agent.git.merged",
            json!({"task_id":5,"branch":"feat/w","head":head,"target":"main","commit_hash":commit,"run_id":"run-w2","attempt":1,"fence":1,"binding_origin":"carried_from_revision"}),
            "builder-1",
        ),
    ]);
    let w_bad_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(w_bad_dir.path(), &sk, key_id, Class::Hub, None, &bad_win[1..], &[], &[]);
    let mut w_bad_trust = trust.clone();
    w_bad_trust.pinned_hub =
        Some(ua_verify::PinnedHub { seq: 1, hash: bad_win[0].entry_hash.clone().unwrap() });
    let wbv = verify_bundle(w_bad_dir.path(), &w_bad_trust);
    assert!(!wbv.ok && wbv.exit_code == 1, "windowed bundle with fence>1 BEFORE rev must refuse: {wbv:?}");
    assert_eq!(wbv.attempt_trace.as_ref().map(|a| a.reason.as_str()), Some("attempt_fence_mismatch"));

    // 5. Later run-bound revision recorded AFTER an earlier unbound merge must NOT invalidate the merge.
    let later_rev_evs = chain(vec![
        (
            "default",
            "agent.dispatch.transition",
            json!({"run_id":"run-lr","task_id":6,"attempt":1,"fence":1,"state":"launched","run_state":"launched"}),
            "builder-1",
        ),
        (
            "default",
            "agent.git.merged",
            json!({"task_id":6,"branch":"feat/lr","head":head,"target":"main","commit_hash":commit}),
            "builder-1",
        ),
        (
            "default",
            "agent.deliverable.revised",
            json!({"deliverable_id":6,"task_id":6,"rev_no":1,"revision_id":6,"identity":head,"run_id":"run-lr","attempt":1,"fence":1,"binding_origin":"operator_cited"}),
            "operator",
        ),
    ]);
    let lr_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(lr_dir.path(), &sk, key_id, Class::Hub, None, &later_rev_evs, &[], &[]);
    let lrv = verify_bundle(lr_dir.path(), &trust);
    assert!(
        lrv.ok && lrv.exit_code == 0,
        "later revision must not invalidate earlier unbound merge: {lrv:?}"
    );
    assert_eq!(lrv.attempt_trace.as_ref().map(|a| a.result), Some(TraceResult::MissingLegacy));

    // 6. Matching dispatch transition appearing ONLY AFTER the revision refuses exit 1 in full-range bundle.
    let late_tr_evs = chain(vec![
        (
            "default",
            "agent.deliverable.revised",
            json!({"deliverable_id":7,"task_id":7,"rev_no":1,"revision_id":7,"identity":head,"run_id":"run-lt","attempt":1,"fence":1,"binding_origin":"live_run"}),
            "builder-1",
        ),
        (
            "default",
            "agent.dispatch.transition",
            json!({"run_id":"run-lt","task_id":7,"attempt":1,"fence":1,"state":"launched","run_state":"launched"}),
            "builder-1",
        ),
        (
            "default",
            "agent.git.merged",
            json!({"task_id":7,"branch":"feat/lt","head":head,"target":"main","commit_hash":commit,"run_id":"run-lt","attempt":1,"fence":1,"binding_origin":"carried_from_revision"}),
            "builder-1",
        ),
    ]);
    let lt_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(lt_dir.path(), &sk, key_id, Class::Hub, None, &late_tr_evs, &[], &[]);
    let ltv = verify_bundle(lt_dir.path(), &trust);
    assert!(!ltv.ok && ltv.exit_code == 1, "transition after revision must refuse: {ltv:?}");
    assert_eq!(ltv.attempt_trace.as_ref().map(|a| a.reason.as_str()), Some("attempt_fence_mismatch"));
}

/// Ordering against an unbound or absent revision:
/// - (B1) Unbound revision at seq 2, then resume to (2,2) at seq 3, then live_run merge (2,2) at seq 4:
///   must NOT fail `attempt_fence_mismatch`; caps at `hub-assertion` (`uncorroborated_revision_attempt`).
/// - (B2) No revision, dispatch (1,1) -> authz (1,1, live_run) -> resume (2,2) -> merge (1,1, live_run):
///   must NOT fail `attempt_fence_mismatch`; caps at `hub-assertion` (`uncorroborated_revision_attempt`).
#[test]
fn unbound_or_absent_revision_ordering_does_not_misreport_fence_mismatch() {
    let sk = SigningKey::from_bytes(&[0x36; 32]);
    let key_id = "k-s2-ord-b";
    let trust = fixture_trust(key_id, &sk);
    let head = "1".repeat(40);
    let commit = "2".repeat(40);
    let payload_sha = "3".repeat(64);
    let (_, doc_sha) = sample_policy_doc();

    let chain = |specs: Vec<(&str, Value, &str)>| -> Vec<Event> {
        let mut out = Vec::new();
        let mut prev = ua_verify::canonical::GENESIS.to_string();
        for (i, (ch, p, orig)) in specs.into_iter().enumerate() {
            let e = make_event((i + 1) as i64, ch, p, orig, &prev);
            prev = e.entry_hash.clone().unwrap();
            out.push(e);
        }
        out
    };

    // B1: unbound revision -> resume to (2,2) -> merge citing live_run (2,2).
    let b1_evs = chain(vec![
        (
            "agent.dispatch.transition",
            json!({"run_id":"run-b1","task_id":10,"attempt":1,"fence":1,"state":"launched","run_state":"launched"}),
            "builder-1",
        ),
        (
            "agent.deliverable.revised",
            json!({"deliverable_id":10,"task_id":10,"rev_no":1,"revision_id":10,"identity":head}),
            "builder-1",
        ),
        (
            "agent.dispatch.transition",
            json!({"run_id":"run-b1","task_id":10,"attempt":2,"fence":2,"state":"launched","run_state":"launched"}),
            "builder-1",
        ),
        (
            "agent.git.merged",
            json!({"task_id":10,"branch":"feat/b1","head":head,"target":"main","commit_hash":commit,"run_id":"run-b1","attempt":2,"fence":2,"binding_origin":"live_run"}),
            "builder-1",
        ),
    ]);
    let b1_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(b1_dir.path(), &sk, key_id, Class::Hub, None, &b1_evs, &[], &[]);
    let b1 = verify_bundle(b1_dir.path(), &trust);
    assert!(b1.ok && b1.exit_code == 0, "B1 must not mismatch: {b1:?}");
    let b1_at = b1.attempt_trace.expect("attempt_trace");
    assert_eq!(b1_at.result, TraceResult::HubAssertion);
    assert_eq!(b1_at.reason, "uncorroborated_revision_attempt");

    // B2: no revision -> dispatch (1,1) -> authz (1,1, live_run) -> resume (2,2) -> merge (1,1, live_run).
    let b2_evs = chain(vec![
        (
            "agent.dispatch.transition",
            json!({"run_id":"run-b2","task_id":11,"attempt":1,"fence":1,"state":"launched","run_state":"launched"}),
            "builder-1",
        ),
        (
            "agent.github.policy_authorization.recorded",
            json!({"authorization_id":30,"repo":"acme/widget","head_sha":head,"task_id":11,"policy_ref":"rel","expires_at":"2026-12-29T00:00:00Z","allow_in_flight":false,"payload_sha256":payload_sha,"policy_revision":1,"policy_document_sha256":doc_sha,"policy_binding_mode":"unregistered_drift","run_id":"run-b2","attempt":1,"fence":1,"binding_origin":"live_run"}),
            "operator",
        ),
        (
            "agent.dispatch.transition",
            json!({"run_id":"run-b2","task_id":11,"attempt":2,"fence":2,"state":"launched","run_state":"launched"}),
            "builder-1",
        ),
        (
            "agent.github.policy_authorization.consumed",
            json!({"authorization_id":30,"task_id":11,"head_sha":head,"tool":"git_merge_task","payload_sha256":payload_sha,"policy_revision":1,"policy_document_sha256":doc_sha,"policy_binding_mode":"unregistered_drift","run_id":"run-b2","attempt":1,"fence":1,"binding_origin":"live_run"}),
            "builder-1",
        ),
        (
            "agent.git.merged",
            json!({"task_id":11,"branch":"feat/b2","head":head,"target":"main","commit_hash":commit,"policy_authorization_id":30,"policy_revision":1,"policy_document_sha256":doc_sha,"policy_binding_mode":"unregistered_drift","run_id":"run-b2","attempt":1,"fence":1,"binding_origin":"live_run"}),
            "builder-1",
        ),
    ]);
    let b2_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(b2_dir.path(), &sk, key_id, Class::Hub, None, &b2_evs, &[], &[]);
    let b2 = verify_bundle(b2_dir.path(), &trust);
    assert!(b2.ok && b2.exit_code == 0, "B2 must not mismatch: {b2:?}");
    let b2_at = b2.attempt_trace.expect("attempt_trace");
    assert_eq!(b2_at.result, TraceResult::HubAssertion);
    assert_eq!(b2_at.reason, "uncorroborated_revision_attempt");

    // B3: no revision -> dispatch (1,1) -> authz consumed at fence 1 -> resume (2,2) while git runs
    // -> merge logged at (1,1, live_run): must NOT fail `attempt_fence_mismatch`; caps at `hub-assertion`.
    let b3_evs = chain(vec![
        (
            "agent.dispatch.transition",
            json!({"run_id":"run-b3","task_id":12,"attempt":1,"fence":1,"state":"launched","run_state":"launched"}),
            "builder-1",
        ),
        (
            "agent.github.policy_authorization.recorded",
            json!({"authorization_id":31,"repo":"acme/widget","head_sha":head,"task_id":12,"policy_ref":"rel","expires_at":"2026-12-29T00:00:00Z","allow_in_flight":false,"payload_sha256":payload_sha,"policy_revision":1,"policy_document_sha256":doc_sha,"policy_binding_mode":"unregistered_drift","run_id":"run-b3","attempt":1,"fence":1,"binding_origin":"live_run"}),
            "operator",
        ),
        (
            "agent.github.policy_authorization.consumed",
            json!({"authorization_id":31,"task_id":12,"head_sha":head,"tool":"git_merge_task","payload_sha256":payload_sha,"policy_revision":1,"policy_document_sha256":doc_sha,"policy_binding_mode":"unregistered_drift","run_id":"run-b3","attempt":1,"fence":1,"binding_origin":"live_run"}),
            "builder-1",
        ),
        (
            "agent.dispatch.transition",
            json!({"run_id":"run-b3","task_id":12,"attempt":2,"fence":2,"state":"launched","run_state":"launched"}),
            "builder-1",
        ),
        (
            "agent.git.merged",
            json!({"task_id":12,"branch":"feat/b3","head":head,"target":"main","commit_hash":commit,"policy_authorization_id":31,"policy_revision":1,"policy_document_sha256":doc_sha,"policy_binding_mode":"unregistered_drift","run_id":"run-b3","attempt":1,"fence":1,"binding_origin":"live_run"}),
            "builder-1",
        ),
    ]);
    let b3_dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(b3_dir.path(), &sk, key_id, Class::Hub, None, &b3_evs, &[], &[]);
    let b3 = verify_bundle(b3_dir.path(), &trust);
    assert!(b3.ok && b3.exit_code == 0, "B3 spend->resume->merge must not mismatch: {b3:?}");
    let b3_at = b3.attempt_trace.expect("attempt_trace");
    assert_eq!(b3_at.result, TraceResult::HubAssertion);
    assert_eq!(b3_at.reason, "uncorroborated_revision_attempt");
}

#[test]
fn unbound_head_revision_still_refuses_cross_head_bound_revision_as_artifact_mismatch() {
    let sk = SigningKey::from_bytes(&[0x59; 32]);
    let key_id = "k-cross-head-unbound";
    let trust = fixture_trust(key_id, &sk);
    let doc_sha = "a".repeat(64);
    let head_other = "1111111111111111111111111111111111111111";
    let head_merged = "2222222222222222222222222222222222222222";
    let commit = "3333333333333333333333333333333333333333";

    let chain = |specs: Vec<(&str, Value, &str)>| -> Vec<Event> {
        let mut out = Vec::new();
        let mut prev = ua_verify::canonical::GENESIS.to_string();
        for (i, (ch, p, orig)) in specs.into_iter().enumerate() {
            let e = make_event((i + 1) as i64, ch, p, orig, &prev);
            prev = e.entry_hash.clone().unwrap();
            out.push(e);
        }
        out
    };

    // Another head of the same task already carries a pre-merge revision bound to (run-x, 1, 1),
    // while `head_merged` has an *unbound* pre-merge revision and then merges citing (run-x, 1, 1, live_run).
    // Even though `head_merged` has an unbound revision row, the cross-head contradiction MUST fail closed
    // with `artifact_mismatch` (exit 1).
    let evs = chain(vec![
        (
            "agent.dispatch.transition",
            json!({"run_id":"run-x","task_id":77,"attempt":1,"fence":1,"state":"launched","run_state":"launched"}),
            "builder-1",
        ),
        (
            "agent.deliverable.revised",
            json!({"task_id":77,"deliverable_id":1,"revision_id":1,"kind":"git_commit","identity":head_other,"run_id":"run-x","attempt":1,"fence":1,"binding_origin":"live_run"}),
            "builder-1",
        ),
        (
            "agent.deliverable.revised",
            json!({"task_id":77,"deliverable_id":1,"revision_id":2,"kind":"git_commit","identity":head_merged}),
            "builder-1",
        ),
        (
            "agent.git.merged",
            json!({"task_id":77,"branch":"feat/x","head":head_merged,"target":"main","commit_hash":commit,"policy_authorization_id":99,"policy_revision":1,"policy_document_sha256":doc_sha,"policy_binding_mode":"unregistered_drift","run_id":"run-x","attempt":1,"fence":1,"binding_origin":"live_run"}),
            "builder-1",
        ),
    ]);
    let dir = tempfile::tempdir().unwrap();
    write_signed_v5_bundle(dir.path(), &sk, key_id, Class::Hub, None, &evs, &[], &[]);
    let out = verify_bundle(dir.path(), &trust);
    assert!(!out.ok && out.exit_code == 1, "cross-head contradiction must exit 1: {out:?}");
    let at = out.attempt_trace.expect("attempt_trace");
    assert_eq!(at.result, TraceResult::Mismatch);
    assert_eq!(at.reason, "artifact_mismatch");
}
