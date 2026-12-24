//! End-to-end integration tests for `#3158` Slice 3b:
//! `ua.evidence.bundle.v3` (`computations/definitions.json`, `is_evidence_channel`,
//! offline `verify_computations` Check 10b, tamper refusals, authentic failed /
//! unattested exit-0 semantics, and `Partial` downgrade on redacted stubs).

use std::collections::BTreeMap;
use std::path::Path;

use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use ua_core::identity::Transport;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, PrincipalKind, Profile};
use ua_store::evidence::TrustAnchor;
use ua_store::evidence_bundle::{
    BUNDLE_FORMAT_V2, BUNDLE_FORMAT_V3, BundleCheckpointFile, BundleLedgerEvent, BundleManifest,
    BundleVerifyTrust, COMPUTATION_DEFINITIONS_FILE, ClaimStatus, ComputationDefinitionRecord, EvidenceRow,
    REDACTED_CHANNEL, WithheldReport, empty_org_chain_hash, org_chain_fold, sha256_hex, to_canonical_bytes,
    verify_bundle_dir,
};
use ua_store::ledger::compute_entry_hash_for_version;
use ua_tools::{Hub, Registry, builtin_registry};

const TEST_KEY_ID: &str = "comp-v3-test-key";

fn test_hub() -> (Hub, Registry) {
    let mut cfg = Config::for_home(std::env::temp_dir());
    cfg.enforce_auth = true;
    cfg.human_identities = vec!["operator".into()];
    let hub = Hub::in_memory(cfg).unwrap();
    ua_tools::people::bootstrap(&hub).unwrap();
    (hub, builtin_registry())
}

fn operator_caller(hub: &Hub) -> Caller {
    let user_id: String = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT user_id FROM org_memberships WHERE org_id = ?1 AND name = 'operator' LIMIT 1",
                [DEFAULT_ORG],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: Some(PrincipalKind::User),
        principal_id: Some(user_id),
    }
}

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x5A; 32])
}

fn trust_for(sk: &SigningKey) -> BundleVerifyTrust {
    BundleVerifyTrust::from_anchor(TrustAnchor {
        key_id: TEST_KEY_ID.into(),
        public_key: hex::encode(sk.verifying_key().to_bytes()),
    })
}

fn sign_hex(sk: &SigningKey, hex_digest: &str) -> String {
    let raw = hex::decode(hex_digest).unwrap();
    hex::encode(sk.sign(&raw).to_bytes())
}

fn materialize_and_sign(dir: &Path, files: &serde_json::Map<String, Value>, sk: &SigningKey) {
    for (rel, content) in files {
        let p = dir.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&p, content.as_str().unwrap().as_bytes()).unwrap();
    }
    resign_bundle(dir, sk, true);
}

fn resign_bundle(dir: &Path, sk: &SigningKey, resign_checkpoint: bool) {
    if resign_checkpoint {
        let cp_path = dir.join("ledger/checkpoint.json");
        let mut cp: BundleCheckpointFile = serde_json::from_slice(&std::fs::read(&cp_path).unwrap()).unwrap();
        let d = cp.checkpoint.digest();
        cp.digest = d.clone();
        cp.signature = Some(sign_hex(sk, &d));
        std::fs::write(&cp_path, to_canonical_bytes(&cp).unwrap()).unwrap();
    }

    let mp = dir.join("manifest.json");
    let mut m: BundleManifest = serde_json::from_slice(&std::fs::read(&mp).unwrap()).unwrap();

    let ev_text = std::fs::read_to_string(dir.join("ledger/events.jsonl")).unwrap();
    let events: Vec<BundleLedgerEvent> =
        ev_text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect();
    m.counts.events = events.len() as u64;
    m.counts.redacted_events = events.iter().filter(|e| e.redacted).count() as u64;

    let rows_text = std::fs::read_to_string(dir.join("evidence/rows.jsonl")).unwrap();
    m.counts.evidence_rows = rows_text.lines().filter(|l| !l.trim().is_empty()).count() as u64;

    let withheld: WithheldReport =
        serde_json::from_slice(&std::fs::read(dir.join("withheld.json")).unwrap()).unwrap();
    m.counts.withheld_total = withheld.total;

    if m.format == BUNDLE_FORMAT_V3 {
        let defs_path = dir.join(COMPUTATION_DEFINITIONS_FILE);
        if defs_path.exists() {
            let defs: Vec<ComputationDefinitionRecord> =
                serde_json::from_slice(&std::fs::read(&defs_path).unwrap()).unwrap();
            m.counts.computation_definitions = Some(defs.len() as u64);
        }
    }

    let mut new_files = BTreeMap::new();
    for rel in m.files.keys() {
        let p = dir.join(rel);
        if p.exists() {
            new_files.insert(rel.clone(), sha256_hex(&std::fs::read(&p).unwrap()));
        }
    }
    m.files = new_files;
    m.digest = m.recompute_digest().unwrap();
    std::fs::write(&mp, to_canonical_bytes(&m).unwrap()).unwrap();
    std::fs::write(dir.join("manifest.sig"), sign_hex(sk, &m.digest)).unwrap();
}

/// Recompute `entry_hash`, `org_seq`, and org checkpoint `org_chain_hash` /
/// `global_head_hash` after mutating `ledger/events.jsonl` in place so tamper
/// tests pass Check 5/6 and hit Check 10b directly.
fn rechain_org_events(dir: &Path, events: &mut [BundleLedgerEvent]) {
    let mut prev: Option<String> = events.first().and_then(|e| e.prev_hash.clone());
    let mut chain = empty_org_chain_hash(DEFAULT_ORG);
    let mut last_hash = String::new();
    for (idx, ev) in events.iter_mut().enumerate() {
        let org_seq = (idx + 1) as i64;
        ev.org_seq = Some(org_seq);
        if !ev.redacted {
            ev.prev_hash = prev.clone();
            let h = compute_entry_hash_for_version(
                ev.hash_v,
                ev.prev_hash.as_deref(),
                &ev.ulid,
                &ev.channel,
                &ev.payload,
                ev.originator.as_deref(),
                ev.episode_id.as_deref(),
                ev.causal_parent_id.as_deref(),
                &ev.created_at,
                ev.dedupe_key.as_deref(),
                Some(&ev.org_id),
            )
            .expect("entry hash");
            ev.entry_hash = Some(h.clone());
            prev = Some(h.clone());
            chain = org_chain_fold(&chain, org_seq, &h);
            last_hash = h;
        } else {
            let h = ev.entry_hash.clone().expect("redacted stub keeps entry_hash");
            prev = Some(h.clone());
            chain = org_chain_fold(&chain, org_seq, &h);
            last_hash = h;
        }
    }
    let mut bytes = Vec::new();
    for ev in events.iter() {
        bytes.extend_from_slice(&to_canonical_bytes(ev).unwrap());
        bytes.push(b'\n');
    }
    std::fs::write(dir.join("ledger/events.jsonl"), bytes).unwrap();

    let cp_path = dir.join("ledger/checkpoint.json");
    let mut cp: BundleCheckpointFile = serde_json::from_slice(&std::fs::read(&cp_path).unwrap()).unwrap();
    cp.checkpoint.org_row_count = Some(events.len() as i64);
    cp.checkpoint.org_chain_hash = Some(chain);
    if !last_hash.is_empty() {
        cp.checkpoint.global_head_hash = Some(last_hash);
    }
    std::fs::write(&cp_path, to_canonical_bytes(&cp).unwrap()).unwrap();
}

fn copy_dir(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap().flatten() {
        let p = entry.path();
        let target = dst.join(entry.file_name());
        if p.is_dir() {
            copy_dir(&p, &target);
        } else {
            std::fs::copy(&p, &target).unwrap();
        }
    }
}

#[tokio::test]
async fn v3_bundle_verifies_builtin_and_retired_custom_computations_and_refuses_tampering() {
    let (hub, reg) = test_hub();
    let op = operator_caller(&hub);

    // Seed a task so metrics return a real row.
    reg.call(&hub, &op, "task_add", json!({ "title": "bundle v3 task" })).await.unwrap();

    // Propose and publish a custom metric, execute BOTH built-in and custom metrics,
    // then retire the custom metric BEFORE export (proving deterministic lifecycle-free snapshot).
    let draft = reg
        .call(
            &hub,
            &op,
            "metric_propose",
            json!({
                "name": "custom_tasks_v3",
                "dataset": "tasks",
                "measure": { "agg": "count" },
                "dimensions": ["status", "created_at"],
                "default_time_dimension": "created_at",
                "stale_after": "2028-01-01T00:00:00Z"
            }),
        )
        .await
        .unwrap();
    let def_id = draft["definition"]["id"].as_str().unwrap().to_string();
    reg.call(&hub, &op, "metric_publish", json!({ "id": def_id })).await.unwrap();

    let c_builtin =
        reg.call(&hub, &op, "computation_execute", json!({ "metric": "tasks_by_status" })).await.unwrap();
    assert_eq!(c_builtin["attestation_status"], "verified");
    let c_custom =
        reg.call(&hub, &op, "computation_execute", json!({ "metric": "custom_tasks_v3" })).await.unwrap();
    assert_eq!(c_custom["attestation_status"], "verified");

    reg.call(&hub, &op, "metric_retire", json!({ "id": def_id })).await.unwrap();

    // Export v3 bundle, materialize, sign offline, and verify.
    let exported =
        reg.call(&hub, &op, "evidence_bundle_export", json!({ "key_id": TEST_KEY_ID })).await.unwrap();
    assert_eq!(exported["format"], BUNDLE_FORMAT_V3);

    let sk = signing_key();
    let trust = trust_for(&sk);
    let clean_dir = tempfile::tempdir().unwrap();
    materialize_and_sign(clean_dir.path(), exported["files"].as_object().unwrap(), &sk);

    let verdict = verify_bundle_dir(clean_dir.path(), &trust).unwrap();
    assert!(verdict.ok, "clean v3 bundle must verify: {verdict:?}");
    assert_eq!(verdict.exit_code, 0);
    assert_eq!(verdict.computations.status, ClaimStatus::Verified, "{verdict:?}");
    let detail = verdict.computations_detail.as_ref().expect("computations_detail");
    assert_eq!(
        (detail.receipt_count, detail.verified_count, detail.failed_count, detail.unattested_count),
        (2, 2, 0, 0)
    );
    assert!(detail.mismatch_codes.is_empty());

    // Confirm computations/definitions.json carries both built-in (org_id=None) and custom (org_id=Some),
    // omits mutable lifecycle, and hashes byte-identically to computation_sha256.
    let defs_raw = std::fs::read_to_string(clean_dir.path().join(COMPUTATION_DEFINITIONS_FILE)).unwrap();
    assert!(!defs_raw.contains("\"lifecycle\""), "mutable lifecycle must be omitted: {defs_raw}");
    let defs: Vec<ComputationDefinitionRecord> = serde_json::from_str(&defs_raw).unwrap();
    assert_eq!(defs.len(), 2, "{defs:?}");
    assert!(defs.iter().any(|d| d.metric == "tasks_by_status" && d.org_id.is_none()));
    assert!(defs.iter().any(|d| d.metric == "custom_tasks_v3"
        && d.org_id.as_deref() == Some(DEFAULT_ORG)
        && d.published_by_pair.is_some()));

    // Confirm evidence/rows.jsonl includes agent.computation.* channels.
    let rows: Vec<EvidenceRow> = std::fs::read_to_string(clean_dir.path().join("evidence/rows.jsonl"))
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(rows.iter().any(|r| r.kind == "agent.computation.executed"));
    assert!(rows.iter().any(|r| r.kind == "agent.computation.verified"));
    assert!(rows.iter().any(|r| r.kind == "agent.computation.definition_published"));
    assert!(rows.iter().any(|r| r.kind == "agent.computation.definition_retired"));

    // --- Tamper 1: altered definition_canonical_json -> computation_definition_mismatch ---
    {
        let tmp = tempfile::tempdir().unwrap();
        copy_dir(clean_dir.path(), tmp.path());
        let p = tmp.path().join(COMPUTATION_DEFINITIONS_FILE);
        let mut tampered: Vec<ComputationDefinitionRecord> =
            serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        tampered[0].definition_canonical_json = Some("{\"tampered\":true}".into());
        std::fs::write(&p, to_canonical_bytes(&tampered).unwrap()).unwrap();
        resign_bundle(tmp.path(), &sk, false);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_eq!((v.exit_code, v.reason.as_deref()), (1, Some("computation_definition_mismatch")), "{v:?}");
    }

    // --- Tamper 2: missing definition for a receipt -> computation_definition_missing ---
    {
        let tmp = tempfile::tempdir().unwrap();
        copy_dir(clean_dir.path(), tmp.path());
        let p = tmp.path().join(COMPUTATION_DEFINITIONS_FILE);
        let mut tampered: Vec<ComputationDefinitionRecord> =
            serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        tampered.pop();
        std::fs::write(&p, to_canonical_bytes(&tampered).unwrap()).unwrap();
        resign_bundle(tmp.path(), &sk, false);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_eq!((v.exit_code, v.reason.as_deref()), (1, Some("computation_definition_missing")), "{v:?}");
    }

    // --- Tamper 3: verdict receipt_entry_hash mismatch -> computation_verdict_mismatch ---
    {
        let tmp = tempfile::tempdir().unwrap();
        copy_dir(clean_dir.path(), tmp.path());
        let mut evs: Vec<BundleLedgerEvent> = std::fs::read_to_string(tmp.path().join("ledger/events.jsonl"))
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let v_ev = evs.iter_mut().find(|e| e.channel == "agent.computation.verified").unwrap();
        let mut p: Value = serde_json::from_str(&v_ev.payload).unwrap();
        p["receipt_entry_hash"] = json!("0".repeat(64));
        v_ev.payload = ua_core::canonical::to_string(&p);
        rechain_org_events(tmp.path(), &mut evs);
        resign_bundle(tmp.path(), &sk, true);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_eq!((v.exit_code, v.reason.as_deref()), (1, Some("computation_verdict_mismatch")), "{v:?}");
    }

    // --- Tamper 4: verdict reordered BEFORE receipt -> computation_verdict_precedes_receipt ---
    {
        let tmp = tempfile::tempdir().unwrap();
        copy_dir(clean_dir.path(), tmp.path());
        let mut evs: Vec<BundleLedgerEvent> = std::fs::read_to_string(tmp.path().join("ledger/events.jsonl"))
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let exec_idx = evs.iter().position(|e| e.channel == "agent.computation.executed").unwrap();
        let exec_ulid = evs[exec_idx].ulid.clone();
        let ver_idx = evs
            .iter()
            .position(|e| {
                e.channel == "agent.computation.verified" && e.causal_parent_id.as_deref() == Some(&exec_ulid)
            })
            .unwrap();
        evs.swap(exec_idx, ver_idx);
        rechain_org_events(tmp.path(), &mut evs);
        // Mirror the swap in evidence/rows.jsonl so Check 10 passes and Check 10b catches order.
        let mut erows: Vec<EvidenceRow> = std::fs::read_to_string(tmp.path().join("evidence/rows.jsonl"))
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let r_exec = erows.iter().position(|r| r.id == exec_ulid).unwrap();
        let ver_ulid = evs[exec_idx].ulid.clone();
        let r_ver = erows.iter().position(|r| r.id == ver_ulid).unwrap();
        erows.swap(r_exec, r_ver);
        let mut rbytes = Vec::new();
        for r in &erows {
            rbytes.extend_from_slice(&to_canonical_bytes(r).unwrap());
            rbytes.push(b'\n');
        }
        std::fs::write(tmp.path().join("evidence/rows.jsonl"), rbytes).unwrap();
        resign_bundle(tmp.path(), &sk, true);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_eq!(
            (v.exit_code, v.reason.as_deref()),
            (1, Some("computation_verdict_precedes_receipt")),
            "{v:?}"
        );
    }

    // --- Tamper 5: redacted in-window receipt stub -> computation_receipt_redacted ---
    {
        let tmp = tempfile::tempdir().unwrap();
        copy_dir(clean_dir.path(), tmp.path());
        let mut evs: Vec<BundleLedgerEvent> = std::fs::read_to_string(tmp.path().join("ledger/events.jsonl"))
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let exec_ev = evs.iter_mut().find(|e| e.channel == "agent.computation.executed").unwrap();
        let exec_ulid = exec_ev.ulid.clone();
        exec_ev.channel = REDACTED_CHANNEL.into();
        exec_ev.payload = "{}".into();
        exec_ev.originator = None;
        exec_ev.episode_id = None;
        exec_ev.causal_parent_id = None;
        exec_ev.dedupe_key = None;
        exec_ev.redacted = true;
        exec_ev.redacted_class = Some("scanner_withheld".into());
        rechain_org_events(tmp.path(), &mut evs);
        let erows: Vec<EvidenceRow> = std::fs::read_to_string(tmp.path().join("evidence/rows.jsonl"))
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .filter(|r: &EvidenceRow| r.id != exec_ulid)
            .collect();
        let mut rbytes = Vec::new();
        for r in &erows {
            rbytes.extend_from_slice(&to_canonical_bytes(r).unwrap());
            rbytes.push(b'\n');
        }
        std::fs::write(tmp.path().join("evidence/rows.jsonl"), rbytes).unwrap();
        let wp = tmp.path().join("withheld.json");
        let mut w: WithheldReport = serde_json::from_slice(&std::fs::read(&wp).unwrap()).unwrap();
        *w.classes.entry("scanner_withheld".into()).or_insert(0) += 1;
        w.total += 1;
        std::fs::write(&wp, to_canonical_bytes(&w).unwrap()).unwrap();
        resign_bundle(tmp.path(), &sk, true);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_eq!((v.exit_code, v.reason.as_deref()), (1, Some("computation_receipt_redacted")), "{v:?}");
    }

    // --- Tamper 6: v2 format carrying computations/definitions.json -> unexpected_bundle_file ---
    {
        let tmp = tempfile::tempdir().unwrap();
        copy_dir(clean_dir.path(), tmp.path());
        let mp = tmp.path().join("manifest.json");
        let mut m: BundleManifest = serde_json::from_slice(&std::fs::read(&mp).unwrap()).unwrap();
        m.format = BUNDLE_FORMAT_V2.into();
        m.counts.computation_definitions = None;
        std::fs::write(&mp, to_canonical_bytes(&m).unwrap()).unwrap();
        resign_bundle(tmp.path(), &sk, false);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_eq!((v.exit_code, v.reason.as_deref()), (1, Some("unexpected_bundle_file")), "{v:?}");
    }
}

#[tokio::test]
async fn authentic_failed_and_unattested_computations_keep_exit_zero_and_redacted_stubs_downgrade_partial() {
    let (hub, reg) = test_hub();
    let op = operator_caller(&hub);

    // 1. Authentic failed verdict (result_mismatch after mutating a task) + authentic unattested receipt (`verify: false`).
    let t = reg.call(&hub, &op, "task_add", json!({ "title": "will-mutate" })).await.unwrap();
    let tid = t["id"].as_i64().unwrap();
    let c_fail = reg
        .call(&hub, &op, "computation_execute", json!({ "metric": "tasks_by_status", "verify": true }))
        .await
        .unwrap();
    let cid_fail = c_fail["computation_id"].as_str().unwrap().to_string();
    reg.call(&hub, &op, "task_update", json!({ "id": tid, "status": "done" })).await.unwrap();
    let v_fail =
        reg.call(&hub, &op, "computation_verify", json!({ "computation_id": cid_fail })).await.unwrap();
    assert_eq!(v_fail["status"], "failed");
    assert_eq!(v_fail["mismatch_code"], "result_mismatch");

    let c_unattested = reg
        .call(&hub, &op, "computation_execute", json!({ "metric": "tasks_by_status", "verify": false }))
        .await
        .unwrap();
    let cid_unattested = c_unattested["computation_id"].as_str().unwrap().to_string();

    let exported =
        reg.call(&hub, &op, "evidence_bundle_export", json!({ "key_id": TEST_KEY_ID })).await.unwrap();
    let sk = signing_key();
    let trust = trust_for(&sk);
    let dir = tempfile::tempdir().unwrap();
    materialize_and_sign(dir.path(), exported["files"].as_object().unwrap(), &sk);

    let verdict = verify_bundle_dir(dir.path(), &trust).unwrap();
    assert!(verdict.ok, "authentic failed/unattested computations must stay exit 0: {verdict:?}");
    assert_eq!(verdict.exit_code, 0);
    assert_eq!(verdict.computations.status, ClaimStatus::Unverified, "{verdict:?}");
    let detail = verdict.computations_detail.as_ref().expect("computations_detail");
    assert_eq!(detail.receipt_count, 2);
    assert_eq!(detail.verified_count, 0);
    assert_eq!(detail.failed_count, 1);
    assert_eq!(detail.unattested_count, 1);
    assert_eq!(detail.mismatch_codes.get("result_mismatch"), Some(&1));
    assert!(verdict.warnings.iter().any(|w| w.contains(&cid_fail)), "{:?}", verdict.warnings);
    assert!(verdict.warnings.iter().any(|w| w.contains(&cid_unattested)), "{:?}", verdict.warnings);

    // 2. Passing computation in a bundle containing a redacted stub downgrades `computations` to `Partial`.
    let (hub2, reg2) = test_hub();
    let op2 = operator_caller(&hub2);
    reg2.call(&hub2, &op2, "task_add", json!({ "title": "partial-check" })).await.unwrap();
    reg2.call(
        &hub2,
        &op2,
        "evidence_append",
        json!({ "channel": "sdk.note", "payload": { "note": "private free text stubbed" } }),
    )
    .await
    .unwrap();
    reg2.call(&hub2, &op2, "computation_execute", json!({ "metric": "tasks_by_status" })).await.unwrap();

    let exp2 =
        reg2.call(&hub2, &op2, "evidence_bundle_export", json!({ "key_id": TEST_KEY_ID })).await.unwrap();
    let dir2 = tempfile::tempdir().unwrap();
    materialize_and_sign(dir2.path(), exp2["files"].as_object().unwrap(), &sk);

    let v2 = verify_bundle_dir(dir2.path(), &trust).unwrap();
    assert!(v2.ok, "{v2:?}");
    assert_eq!(v2.exit_code, 0);
    assert!(v2.redacted_events.count >= 1);
    assert_eq!(
        v2.computations.status,
        ClaimStatus::Partial,
        "redacted stubs must downgrade computations to Partial: {v2:?}"
    );
}
