//! All signatures are produced locally over disposable public test data.
use std::{fs, path::Path, process::Command};

use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use ua_verify::canonical::{
    RowFields, entry_hash, org_chain_fold, parse_jsonl_strict, sha256_hex, to_canonical_bytes,
};
use ua_verify::handoff::{MAX_BYTES, verify_handoff};
use ua_verify::model::{CheckpointFile, Event, Manifest};
use ua_verify::{Status, Trust, TrustKey, verify_bundle};

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[42; 32])
}

fn trust() -> Trust {
    Trust {
        keys: vec![TrustKey {
            key_id: "k-fixture-1".into(),
            public_key: hex::encode(signing_key().verifying_key().to_bytes()),
        }],
        ..Trust::default()
    }
}

fn sign(digest: &str) -> String {
    hex::encode(signing_key().sign(&hex::decode(digest).unwrap()).to_bytes())
}

fn bytes(v: &Value) -> Vec<u8> {
    to_canonical_bytes(v).unwrap()
}

fn target() -> Value {
    json!({
        "org_id": "acme", "repository":"sample/widget", "key_id":"k-fixture-1",
        "task_id":101, "deliverable_id":7, "revision":2, "revision_id":9,
        "reviewed_head":"b".repeat(40),
        "merge_commit":"c".repeat(40), "binding_id":"d".repeat(32), "manifest_digest":"e".repeat(64)
    })
}

fn receipt(t: &Value) -> Vec<u8> {
    let statement = json!({"format":"ua.handoff.v1","target_sha256":sha256_hex(&bytes(t)), "sealed":true,"reviewed":true});
    bytes(&json!({"signature":sign(&sha256_hex(&bytes(&statement))), "statement":statement}))
}

fn receipt_v2(t: &Value, evidence: &str) -> Vec<u8> {
    let statement = json!({"format":"ua.handoff.v2","target_sha256":sha256_hex(&bytes(t)),
        "sealed":true,"reviewed":true,"merge_evidence":evidence});
    bytes(&json!({"signature":sign(&sha256_hex(&bytes(&statement))), "statement":statement}))
}

/// A bundle whose last event is a pull request merged on the forge.
fn bundle_forge(merge: Option<i64>) -> (tempfile::TempDir, Value) {
    bundle_kind(merge, None, true)
}

// Use the spec's org vector, replacing one event and the empty artifact
// index. Recompute every hash and signature so negative cases also pass core.
fn bundle(merge: Option<i64>) -> (tempfile::TempDir, Value) {
    bundle_with(merge, None)
}

/// [`bundle`], with `revised` as the task an earlier
/// `agent.deliverable.revised` event names for the target's revision.
fn bundle_with(merge: Option<i64>, revised: Option<i64>) -> (tempfile::TempDir, Value) {
    bundle_kind(merge, revised, false)
}

/// [`bundle_with`], optionally making the merge row a forge row
/// (`agent.github.pr_merged`) instead of `agent.git.merged`.
fn bundle_kind(merge: Option<i64>, revised: Option<i64>, forge: bool) -> (tempfile::TempDir, Value) {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/evidence/vectors/bundles/valid-org");
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path();
    let mut t = target();
    let mut m: Manifest = serde_json::from_slice(&fs::read(src.join("manifest.json")).unwrap()).unwrap();
    let mut cp: CheckpointFile =
        serde_json::from_slice(&fs::read(src.join("ledger/checkpoint.json")).unwrap()).unwrap();
    let mut events: Vec<Event> =
        parse_jsonl_strict(&fs::read(src.join("ledger/events.jsonl")).unwrap()).unwrap();
    let n = events.len();
    let mut rewritten = Vec::new();
    if let Some(task_id) = revised {
        let p = json!({"task_id":task_id, "deliverable_id":70, "revision_id":t["revision_id"], "rev_no":t["revision"],
            "kind":"commit", "identity":t["reviewed_head"], "org_id":"acme"});
        rewritten.push((n - 2, "agent.deliverable.revised", p));
    }
    if let Some(task_id) = merge {
        let (channel, p) = if forge {
            (
                "agent.github.pr_merged",
                json!({"task_id":task_id, "repo":"sample/widget", "pr":7, "head":t["reviewed_head"],
                    "merge_commit":t["merge_commit"], "base_ref":"main", "merge_source":"webhook"}),
            )
        } else {
            (
                "agent.git.merged",
                json!({"task_id":task_id, "head":t["reviewed_head"], "commit_hash":t["merge_commit"]}),
            )
        };
        rewritten.push((n - 1, channel, p));
    }
    for (i, channel, payload) in rewritten {
        let e = &mut events[i];
        e.channel = channel.into();
        e.payload = payload.to_string();
        e.entry_hash = entry_hash(
            2,
            &RowFields {
                prev_hash: e.prev_hash.as_deref(),
                ulid: &e.ulid,
                channel: &e.channel,
                payload: &e.payload,
                originator: e.originator.as_deref(),
                episode_id: None,
                causal_parent_id: None,
                created_at: &e.created_at,
                dedupe_key: None,
                org_id: &e.org_id,
            },
        );
        cp.checkpoint.global_head_hash = e.entry_hash.clone();
        cp.checkpoint.org_chain_hash = Some(
            events.iter().fold(String::new(), |h, e| org_chain_fold(&h, e.entry_hash.as_ref().unwrap())),
        );
    }
    cp.digest = cp.checkpoint.digest();
    cp.signature = Some(sign(&cp.digest));
    m.counts.artifacts = 1;
    for (name, digest) in &mut m.files {
        let data = match name.as_str() {
            "ledger/events.jsonl" => events
                .iter()
                .map(|e| serde_json::to_string(e).unwrap())
                .collect::<Vec<_>>()
                .join("\n")
                .into_bytes(),
            "ledger/checkpoint.json" => to_canonical_bytes(&cp).unwrap(),
            "artifacts/index.json" => bytes(&json!([{
                "id":"deliverable:7","revision":2,"revision_id":9,"sha256":t["reviewed_head"],"task_id":101,
                "size":0,"media_type":"application/vnd.ua.git-commit","release_status":"unreleased","recorded_at":"2026-11-29T12:29:04Z"
            }])),
            _ => fs::read(src.join(name)).unwrap(),
        };
        *digest = sha256_hex(&data);
        fs::create_dir_all(dest.join(name).parent().unwrap()).unwrap();
        fs::write(dest.join(name), data).unwrap();
    }
    m.digest = m.compute_digest().unwrap();
    t["manifest_digest"] = json!(m.digest);
    fs::write(dest.join("manifest.json"), to_canonical_bytes(&m).unwrap()).unwrap();
    fs::write(dest.join("manifest.sig"), sign(&m.digest)).unwrap();
    let core = verify_bundle(dest, &trust());
    assert!(core.ok, "{core:?}");
    (tmp, t)
}

#[test]
fn a_hub_signature_alone_never_verifies_the_trace() {
    let t = target();
    let v = verify_handoff(&bytes(&t), &receipt(&t), None, &trust());
    assert_eq!((v.exit_code, v.reason, v.hub_attestation), (2, "missing_bundle", Status::Verified));
    assert!(!v.independently_verified);
    let (tmp, t) = bundle(None);
    let v = verify_handoff(&bytes(&t), &receipt(&t), Some(tmp.path()), &trust());
    assert_eq!((v.exit_code, v.reason), (2, "missing_merge"));
}

#[test]
fn replacing_even_one_pin_invalidates_an_otherwise_valid_receipt() {
    let t = target();
    for (field, value) in [
        ("org_id", json!("other")),
        ("repository", json!("elsewhere/widget")),
        ("task_id", json!(102)),
        ("deliverable_id", json!(8)),
        ("revision", json!(3)),
        ("revision_id", json!(10)),
        ("reviewed_head", json!("2".repeat(40))),
        ("merge_commit", json!("3".repeat(40))),
        ("binding_id", json!("4".repeat(32))),
        ("manifest_digest", json!("5".repeat(64))),
        ("key_id", json!("different")),
    ] {
        let mut other = t.clone();
        other[field] = value;
        let v = verify_handoff(&bytes(&t), &receipt(&other), None, &trust());
        assert_eq!((v.exit_code, v.reason), (1, "handoff_mismatch"), "{field}");
    }
}

#[test]
fn a_merge_for_another_task_cannot_complete_the_trace() {
    let (tmp, t) = bundle(Some(102));
    let v = verify_handoff(&bytes(&t), &receipt(&t), Some(tmp.path()), &trust());
    assert_eq!((v.exit_code, v.reason), (1, "merge_mismatch"));
    assert_eq!(v.merge_record, Status::Refused);
}

/// The index's task is an ordinal and the merge event's the hub's own id. The
/// revision's event ties the two together, and a merge of any other task is
/// still refused.
#[test]
fn a_raw_task_id_is_resolved_through_the_revision_event() {
    let (tmp, t) = bundle_with(Some(4242), Some(4242));
    let v = verify_handoff(&bytes(&t), &receipt(&t), Some(tmp.path()), &trust());
    assert_eq!((v.exit_code, v.reason, v.independently_verified), (0, "hub_attested", false));
    // Even the pinned ordinal does not stand in for the raw id once it is known.
    let (tmp, t) = bundle_with(Some(101), Some(4242));
    let v = verify_handoff(&bytes(&t), &receipt(&t), Some(tmp.path()), &trust());
    assert_eq!((v.exit_code, v.reason), (1, "merge_mismatch"));
}

#[test]
fn signed_scope_still_has_to_match_the_authenticated_records() {
    let (tmp, t) = bundle(Some(101));
    for (field, value, reason) in [
        ("manifest_digest", json!("1".repeat(64)), "bundle_mismatch"),
        ("org_id", json!("foreign"), "bundle_mismatch"),
        ("revision_id", json!(10), "artifact_mismatch"),
        ("reviewed_head", json!("3".repeat(40)), "artifact_mismatch"),
        ("merge_commit", json!("4".repeat(40)), "missing_merge"),
    ] {
        let mut other = t.clone();
        other[field] = value;
        let v = verify_handoff(&bytes(&other), &receipt(&other), Some(tmp.path()), &trust());
        assert_eq!(v.reason, reason, "{field}");
        assert_ne!(v.exit_code, 0);
    }
    fs::write(tmp.path().join("artifacts/index.json"), "[]").unwrap();
    let v = verify_handoff(&bytes(&t), &receipt(&t), Some(tmp.path()), &trust());
    assert_eq!((v.exit_code, v.reason), (1, "bundle_refused"));
}

#[test]
fn missing_malformed_unsigned_or_untrusted_inputs_fail_closed() {
    let mut t = target();
    let r = receipt(&t);
    let check = |raw: &[u8], pins: &Trust| verify_handoff(&bytes(&t), raw, None, pins).reason;
    assert_eq!(check(&[], &trust()), "missing_receipt");
    assert_eq!(check(&vec![0; MAX_BYTES + 1], &trust()), "input_too_large");
    assert_eq!(check(&r, &Trust::default()), "unknown_key");
    let mut pins = trust();
    pins.revoked_key_ids.push("k-fixture-1".into());
    assert_eq!(check(&r, &pins), "revoked_key");
    let mut pins = trust();
    pins.keys.push(pins.keys[0].clone());
    assert_eq!(check(&r, &pins), "ambiguous_key");
    let mut v: Value = serde_json::from_slice(&r).unwrap();
    v["signature"] = json!("1".repeat(128));
    assert_eq!(check(&bytes(&v), &trust()), "invalid_signature");
    for field in ["reviewed", "sealed"] {
        let mut bad: Value = serde_json::from_slice(&r).unwrap();
        bad["statement"][field] = json!(false);
        assert_eq!(check(&bytes(&bad), &trust()), "handoff_mismatch");
    }
    let duplicate =
        String::from_utf8(r.clone()).unwrap().replace("\"sealed\":true", "\"sealed\":false,\"sealed\":true");
    assert_eq!(check(duplicate.as_bytes(), &trust()), "invalid_receipt");
    t["reviewed_head"] = json!("abc123");
    assert_eq!(verify_handoff(&bytes(&t), &receipt(&t), None, &trust()).reason, "invalid_target");
}

#[test]
fn cli_exposes_only_the_verdict_even_on_malicious_input() {
    let (tmp, t) = bundle(Some(101));
    let extra = tempfile::tempdir().unwrap();
    let target = extra.path().join("target.json");
    let proof = extra.path().join("receipt.json");
    fs::write(&target, bytes(&t)).unwrap();
    fs::write(&proof, receipt(&t)).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ua-verify"));
    cmd.arg(tmp.path()).arg("--handoff-target").arg(&target).args([
        "--anchor-key-id",
        "k-fixture-1",
        "--anchor-key",
        &trust().keys[0].public_key,
        "--json",
    ]);
    assert_eq!(cmd.output().unwrap().status.code(), Some(2));
    cmd.arg("--handoff-receipt").arg(&proof);
    let ok = cmd.output().unwrap();
    assert!(ok.status.success(), "{ok:?}");
    let v: Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(v["hub_attestation"], "verified");
    assert_eq!(v["independently_verified"], false);
    assert_eq!(v["merge_record"], "verified");
    assert_eq!(v["artifact_index"], "verified");
    assert!(!String::from_utf8_lossy(&ok.stdout).contains("acme"));
    let mut bad: Value = serde_json::from_slice(&receipt(&t)).unwrap();
    bad["private-marker"] = json!("private-marker");
    fs::write(&proof, bytes(&bad)).unwrap();
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    for stream in [out.stdout, out.stderr] {
        assert!(!String::from_utf8_lossy(&stream).contains("private-marker"));
    }
}

#[test]
fn a_forge_receipt_verifies_only_against_a_forge_merge_row() {
    let (tmp, t) = bundle_forge(Some(101));
    let v = verify_handoff(&bytes(&t), &receipt_v2(&t, "forge"), Some(tmp.path()), &trust());
    assert_eq!((v.exit_code, v.reason), (0, "hub_attested"), "{v:?}");
    assert_eq!(v.merge_evidence, "forge");
    assert!(v.trust_limit.contains("GitHub's report"), "{}", v.trust_limit);

    // The same forge receipt cannot complete against a locally observed merge.
    let (tmp, t) = bundle(Some(101));
    let v = verify_handoff(&bytes(&t), &receipt_v2(&t, "forge"), Some(tmp.path()), &trust());
    assert_eq!((v.exit_code, v.reason), (2, "missing_merge"), "{v:?}");
    assert_eq!(v.merge_evidence, "forge");

    // A v1 receipt (a locally observed merge) cannot complete against a forge row.
    let (tmp, t) = bundle_forge(Some(101));
    let v = verify_handoff(&bytes(&t), &receipt(&t), Some(tmp.path()), &trust());
    assert_eq!((v.exit_code, v.reason), (2, "missing_merge"), "{v:?}");
    assert_eq!(v.merge_evidence, "git");

    // A v2 "git" receipt still needs the locally observed merge row.
    let (tmp, t) = bundle(Some(101));
    let v = verify_handoff(&bytes(&t), &receipt_v2(&t, "git"), Some(tmp.path()), &trust());
    assert_eq!((v.exit_code, v.reason), (0, "hub_attested"), "{v:?}");
    assert_eq!(v.merge_evidence, "git");
}

#[test]
fn malformed_evidence_statements_fail_closed() {
    let t = target();
    // A v1 statement carrying merge_evidence is refused before any signature check.
    let statement = json!({"format":"ua.handoff.v1","target_sha256":sha256_hex(&bytes(&t)),
        "sealed":true,"reviewed":true,"merge_evidence":"forge"});
    let r = bytes(&json!({"signature":sign(&sha256_hex(&bytes(&statement))), "statement":statement}));
    assert_eq!(verify_handoff(&bytes(&t), &r, None, &trust()).reason, "invalid_receipt");
    // A v2 statement without an evidence value, or with an unknown one.
    let statement = json!({"format":"ua.handoff.v2","target_sha256":sha256_hex(&bytes(&t)),
        "sealed":true,"reviewed":true});
    let r = bytes(&json!({"signature":sign(&sha256_hex(&bytes(&statement))), "statement":statement}));
    assert_eq!(verify_handoff(&bytes(&t), &r, None, &trust()).reason, "invalid_receipt");
    let r = receipt_v2(&t, "signed-by-judge");
    assert_eq!(verify_handoff(&bytes(&t), &r, None, &trust()).reason, "invalid_receipt");
    // An unknown format is unsupported.
    let statement = json!({"format":"ua.handoff.v3","target_sha256":sha256_hex(&bytes(&t)),
        "sealed":true,"reviewed":true,"merge_evidence":"forge"});
    let r = bytes(&json!({"signature":sign(&sha256_hex(&bytes(&statement))), "statement":statement}));
    assert_eq!(verify_handoff(&bytes(&t), &r, None, &trust()).reason, "unsupported_receipt");
}

#[test]
fn shifted_task_ordinal_fails_closed_as_artifact_mismatch() {
    // Task #3223: bundle was exported when the released task was ordinal 101;
    // deleting an older task before grant shifted the target's task_id to 100.
    // Offline verification must remain fail-closed (`artifact_mismatch`).
    let (tmp, mut t) = bundle(Some(101));
    t["task_id"] = json!(100);
    let v = verify_handoff(&bytes(&t), &receipt(&t), Some(tmp.path()), &trust());
    assert_eq!((v.exit_code, v.reason), (1, "artifact_mismatch"), "{v:?}");
    assert_eq!(v.artifact_index, Status::Refused);
}

#[test]
fn v3_bundle_verifies_core_and_handoff_corroboration_and_enforces_format_rules() {
    use ua_verify::model::{BUNDLE_FORMAT_V2, BUNDLE_FORMAT_V3, COMPUTATION_DEFINITIONS_FILE};

    let (tmp, mut t) = bundle(Some(101));
    let dir = tmp.path();

    // Upgrade the org bundle to v3 with empty computations/definitions.json.
    let defs_bytes = b"[]";
    fs::create_dir_all(dir.join("computations")).unwrap();
    fs::write(dir.join(COMPUTATION_DEFINITIONS_FILE), defs_bytes).unwrap();
    let mp = dir.join("manifest.json");
    let mut m: Manifest = serde_json::from_slice(&fs::read(&mp).unwrap()).unwrap();
    m.format = BUNDLE_FORMAT_V3.into();
    m.counts.computation_definitions = Some(0);
    m.files.insert(COMPUTATION_DEFINITIONS_FILE.into(), sha256_hex(defs_bytes));
    m.digest = m.compute_digest().unwrap();
    fs::write(&mp, to_canonical_bytes(&m).unwrap()).unwrap();
    fs::write(dir.join("manifest.sig"), sign(&m.digest)).unwrap();
    t["manifest_digest"] = json!(m.digest);

    // Core verifier accepts v3 and lists "computations" in not_checked.
    let core = verify_bundle(dir, &trust());
    assert_eq!((core.exit_code, core.reason.as_deref()), (0, None), "{core:?}");
    assert!(core.not_checked.iter().any(|c| c == "computations"), "{:?}", core.not_checked);

    // Handoff corroboration accepts v3 alongside v2 (never returns legacy_bundle).
    let hv = verify_handoff(&bytes(&t), &receipt(&t), Some(dir), &trust());
    assert_eq!((hv.exit_code, hv.reason), (0, "hub_attested"), "{hv:?}");

    // v3 missing counts.computation_definitions is refused (count_mismatch).
    let mut m_no_count = m.clone();
    m_no_count.counts.computation_definitions = None;
    m_no_count.digest = m_no_count.compute_digest().unwrap();
    fs::write(&mp, to_canonical_bytes(&m_no_count).unwrap()).unwrap();
    fs::write(dir.join("manifest.sig"), sign(&m_no_count.digest)).unwrap();
    let v_no_count = verify_bundle(dir, &trust());
    assert_eq!((v_no_count.exit_code, v_no_count.reason.as_deref()), (1, Some("count_mismatch")));

    // v3 missing computations/definitions.json is refused (missing_required_file).
    let mut m_no_file = m.clone();
    m_no_file.files.remove(COMPUTATION_DEFINITIONS_FILE);
    m_no_file.digest = m_no_file.compute_digest().unwrap();
    fs::write(&mp, to_canonical_bytes(&m_no_file).unwrap()).unwrap();
    fs::write(dir.join("manifest.sig"), sign(&m_no_file.digest)).unwrap();
    let v_no_file = verify_bundle(dir, &trust());
    assert_eq!((v_no_file.exit_code, v_no_file.reason.as_deref()), (1, Some("missing_required_file")));

    // v2 carrying computations/definitions.json is refused (unexpected_bundle_file).
    let mut m_v2 = m.clone();
    m_v2.format = BUNDLE_FORMAT_V2.into();
    m_v2.counts.computation_definitions = None;
    m_v2.digest = m_v2.compute_digest().unwrap();
    fs::write(&mp, to_canonical_bytes(&m_v2).unwrap()).unwrap();
    fs::write(dir.join("manifest.sig"), sign(&m_v2.digest)).unwrap();
    let v_v2 = verify_bundle(dir, &trust());
    assert_eq!((v_v2.exit_code, v_v2.reason.as_deref()), (1, Some("unexpected_bundle_file")));

    // Unavailable definition entry omitting published_by_pair verifies (exit 0),
    // while any unavailable entry carrying published_by_pair is refused
    // (`invalid_computation_definitions`, exit 1).
    for reason in ["withheld_by_egress", "version_not_in_catalog", "other_organization"] {
        let ok_defs = bytes(&json!([{
            "semantic_model": "ops",
            "semantic_model_version": "sha256:0000000000000000000000000000000000000000000000000000000000000001",
            "metric": "tasks_by_status",
            "computation_sha256": "0000000000000000000000000000000000000000000000000000000000000002",
            "unavailable_reason": reason
        }]));
        fs::write(dir.join(COMPUTATION_DEFINITIONS_FILE), &ok_defs).unwrap();
        let mut m_ok = m.clone();
        m_ok.counts.computation_definitions = Some(1);
        m_ok.files.insert(COMPUTATION_DEFINITIONS_FILE.into(), sha256_hex(&ok_defs));
        m_ok.digest = m_ok.compute_digest().unwrap();
        fs::write(&mp, to_canonical_bytes(&m_ok).unwrap()).unwrap();
        fs::write(dir.join("manifest.sig"), sign(&m_ok.digest)).unwrap();
        let v_ok = verify_bundle(dir, &trust());
        assert_eq!((v_ok.exit_code, v_ok.reason.as_deref()), (0, None), "reason={reason}: {v_ok:?}");

        let bad_defs = bytes(&json!([{
            "semantic_model": "ops",
            "semantic_model_version": "sha256:0000000000000000000000000000000000000000000000000000000000000001",
            "metric": "tasks_by_status",
            "computation_sha256": "0000000000000000000000000000000000000000000000000000000000000002",
            "published_by_pair": { "kind": "user", "id": "usr-1" },
            "unavailable_reason": reason
        }]));
        fs::write(dir.join(COMPUTATION_DEFINITIONS_FILE), &bad_defs).unwrap();
        let mut m_bad = m.clone();
        m_bad.counts.computation_definitions = Some(1);
        m_bad.files.insert(COMPUTATION_DEFINITIONS_FILE.into(), sha256_hex(&bad_defs));
        m_bad.digest = m_bad.compute_digest().unwrap();
        fs::write(&mp, to_canonical_bytes(&m_bad).unwrap()).unwrap();
        fs::write(dir.join("manifest.sig"), sign(&m_bad.digest)).unwrap();
        let v_bad = verify_bundle(dir, &trust());
        assert_eq!(
            (v_bad.exit_code, v_bad.reason.as_deref()),
            (1, Some("invalid_computation_definitions")),
            "reason={reason} with published_by_pair must be refused: {v_bad:?}"
        );
    }
}

#[test]
fn v4_bundle_verifies_core_and_handoff_corroboration() {
    use ua_verify::dsse::{
        ATTESTATION_DSSE_FILE, BUNDLE_FORMAT_V4, CANONICALIZATION_RFC8785_JCS, DEFAULT_UA_V4_PREDICATE_TYPE,
        DSSE_PAYLOAD_TYPE_IN_TOTO, build_v4_statement, sign_dsse_ed25519,
    };
    use ua_verify::jcs::to_jcs_bytes;
    use ua_verify::model::{COMPUTATION_DEFINITIONS_FILE, CheckpointFile};

    let (tmp, mut t) = bundle(Some(101));
    let dir = tmp.path();

    // Upgrade the org bundle to v4 (re-canonicalize all structured files with
    // RFC 8785 JCS + DSSE attestation, removing manifest.sig).
    let defs_bytes = b"[]";
    fs::create_dir_all(dir.join("computations")).unwrap();
    fs::write(dir.join(COMPUTATION_DEFINITIONS_FILE), defs_bytes).unwrap();
    let mp = dir.join("manifest.json");
    let mut m: Manifest = serde_json::from_slice(&fs::read(&mp).unwrap()).unwrap();
    let mut new_files = std::collections::BTreeMap::new();
    for rel in m.files.keys() {
        let raw = fs::read(dir.join(rel)).unwrap();
        let recanon = if rel.ends_with(".jsonl") {
            let text = std::str::from_utf8(&raw).unwrap();
            let mut out = Vec::new();
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                let v: Value = ua_verify::canonical::parse_strict(line.as_bytes()).unwrap();
                out.extend_from_slice(&to_jcs_bytes(&v).unwrap());
                out.push(b'\n');
            }
            out
        } else {
            let v: Value = ua_verify::canonical::parse_strict(&raw).unwrap();
            to_jcs_bytes(&v).unwrap()
        };
        fs::write(dir.join(rel), &recanon).unwrap();
        new_files.insert(rel.clone(), sha256_hex(&recanon));
    }
    new_files.insert(COMPUTATION_DEFINITIONS_FILE.into(), sha256_hex(defs_bytes));
    m.format = BUNDLE_FORMAT_V4.into();
    m.canonicalization = Some(CANONICALIZATION_RFC8785_JCS.into());
    m.counts.computation_definitions = Some(0);
    m.files = new_files;
    m.digest = m.compute_digest().unwrap();
    let manifest_bytes = to_jcs_bytes(&m).unwrap();
    fs::write(&mp, &manifest_bytes).unwrap();
    let _ = fs::remove_file(dir.join("manifest.sig"));

    let cp_file: CheckpointFile =
        serde_json::from_slice(&fs::read(dir.join("ledger/checkpoint.json")).unwrap()).unwrap();
    let stmt = build_v4_statement(&m, &manifest_bytes, &cp_file, DEFAULT_UA_V4_PREDICATE_TYPE).unwrap();
    let payload_bytes = to_jcs_bytes(&stmt).unwrap();
    let sk = signing_key();
    let env = sign_dsse_ed25519(&sk, &cp_file.checkpoint.key_id, DSSE_PAYLOAD_TYPE_IN_TOTO, &payload_bytes);
    fs::write(dir.join(ATTESTATION_DSSE_FILE), to_jcs_bytes(&env).unwrap()).unwrap();
    t["manifest_digest"] = json!(m.digest);

    let core = verify_bundle(dir, &trust());
    assert_eq!((core.exit_code, core.reason.as_deref()), (0, None), "{core:?}");
    assert!(
        core.not_checked.iter().any(|c| c == "merkle_consistency"),
        "v4 verdict must list merkle_consistency in not_checked: {:?}",
        core.not_checked
    );

    let hv = verify_handoff(&bytes(&t), &receipt(&t), Some(dir), &trust());
    assert_eq!((hv.exit_code, hv.reason), (0, "hub_attested"), "{hv:?}");
}
