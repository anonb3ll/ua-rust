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
use ua_store::evidence::{
    Checkpoint, CheckpointClass, TrustAnchor, checkpoint_attach, checkpoint_write, key_add,
};
use ua_store::evidence_bundle::{
    BUNDLE_FORMAT_V2, BUNDLE_FORMAT_V3, BundleCheckpointFile, BundleLedgerEvent, BundleManifest,
    BundleVerifyTrust, COMPUTATION_DEFINITIONS_FILE, ClaimStatus, ComputationDefinitionRecord,
    DEF_UNAVAILABLE_OTHER_ORGANIZATION, DEF_UNAVAILABLE_VERSION_NOT_IN_CATALOG,
    DEF_UNAVAILABLE_WITHHELD_BY_EGRESS, EvidenceRow, ExportBundleOptions, REDACTED_CHANNEL, WithheldReport,
    empty_org_chain_hash, export_bundle, org_chain_fold, sha256_hex, to_canonical_bytes, verify_bundle_dir,
};
use ua_store::ledger::{self, EventInput, compute_entry_hash_for_version};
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

/// Hub initialized with an active `operator` membership in `DEFAULT_ORG` via SQL
/// (no `agent.org.bootstrap` redacted stub), so clean v3 export tests start with
/// `redacted_events.count == 0`.
fn clean_default_hub() -> (Hub, Registry) {
    let mut cfg = Config::for_home(std::env::temp_dir());
    cfg.enforce_auth = true;
    cfg.human_identities = vec!["operator".into()];
    let hub = Hub::in_memory(cfg).unwrap();
    let now = ua_core::time::now();
    let user_id = "usr_clean_operator";
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO users (id, status, created_at) VALUES (?1, 'active', ?2)",
                rusqlite::params![user_id, now],
            )?;
            tx.execute(
                "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
                 VALUES (?1, ?2, 'operator', 'org_owner', 'system', ?3)",
                rusqlite::params![DEFAULT_ORG, user_id, now],
            )?;
            Ok(())
        })
        .unwrap();
    (hub, builtin_registry())
}

/// Insert a task directly via SQL without emitting a redacted `agent.task.created`
/// free-text ledger stub.
fn seed_task_sql(hub: &Hub, org_id: &str, title: &str) {
    let now = ua_core::time::now();
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO tasks (title, status, priority, project, domain, lane, org_id, created_at, updated_at) \
                 VALUES (?1, 'open', 'med', 'default', 'general', 'default', ?2, ?3, ?3)",
                rusqlite::params![title, org_id, now],
            )?;
            Ok(())
        })
        .unwrap();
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
        oauth: None,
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
    let mut chain = String::new();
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
            chain = org_chain_fold(&chain, &h);
            last_hash = h;
        } else {
            let h = ev.entry_hash.clone().expect("redacted stub keeps entry_hash");
            prev = Some(h.clone());
            chain = org_chain_fold(&chain, &h);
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
    cp.checkpoint.org_chain_hash = Some(if events.is_empty() { empty_org_chain_hash() } else { chain });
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
    let (hub, reg) = clean_default_hub();
    let op = operator_caller(&hub);

    // Seed a task directly via SQL so metrics return a real row without emitting a
    // redacted `agent.task.created` stub (keeping `redacted_events.count == 0`).
    seed_task_sql(&hub, DEFAULT_ORG, "bundle v3 task");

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
        exec_ev.payload = String::new();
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
        .call(
            &hub,
            &op,
            "computation_execute",
            json!({ "metric": "tasks_by_status", "dimensions": ["status"], "verify": true }),
        )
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
    let (hub2, reg2) = clean_default_hub();
    let op2 = operator_caller(&hub2);
    seed_task_sql(&hub2, DEFAULT_ORG, "partial-check");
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
    assert_eq!(v2.redacted_events.count, 1);
    assert_eq!(
        v2.computations.status,
        ClaimStatus::Partial,
        "redacted stubs must downgrade computations to Partial: {v2:?}"
    );
}

#[tokio::test]
async fn old_builtin_version_exports_with_version_not_in_catalog_and_verifies_partial() {
    let (hub, reg) = test_hub();
    let op = operator_caller(&hub);

    // Append an authentic hash-chained receipt + passing verdict pinned to an older
    // built-in catalog version that is no longer compiled into this build.
    let old_ver = format!("sha256:{}", "1".repeat(64));
    let old_sha = "2".repeat(64);
    let comp_id = ulid::Ulid::generate().to_string();
    let verdict_id = ulid::Ulid::generate().to_string();
    let sql_sha = "3".repeat(64);
    let params_digest = format!("sha256:{}", "4".repeat(64));
    let result_commit = format!("sha256:{}", "5".repeat(64));
    let as_of = "2026-11-01T12:00:00+00:00";

    hub.db()
        .write(|tx| {
            let exec_ev = ledger::append(
                tx,
                EventInput::new(
                    DEFAULT_ORG,
                    "agent.computation.executed",
                    json!({
                        "computation_id": comp_id,
                        "computation_sha256": old_sha,
                        "semantic_model": "ua_hub_operations",
                        "semantic_model_version": old_ver,
                        "runtime": "sqlite",
                        "metric": "tasks_by_status",
                        "params_digest": params_digest,
                        "compiled_sql_sha256": sql_sha,
                        "result_commitment": result_commit,
                        "as_of": as_of,
                        "source_query_id": format!("q-{comp_id}"),
                        "scope_mode": "all",
                        "org_id": DEFAULT_ORG,
                    }),
                )
                .by("operator"),
            )?
            .expect("executed inserted");
            let receipt_ulid = exec_ev.ulid.clone();
            let receipt_hash = exec_ev.entry_hash.expect("hashed");
            let mut verified_ev = EventInput::new(
                DEFAULT_ORG,
                "agent.computation.verified",
                json!({
                    "verdict_id": verdict_id,
                    "computation_id": comp_id,
                    "receipt_ulid": receipt_ulid,
                    "receipt_entry_hash": receipt_hash,
                    "computation_sha256": old_sha,
                    "semantic_model": "ua_hub_operations",
                    "semantic_model_version": old_ver,
                    "runtime": "sqlite",
                    "attester_version": "ua-sqlite-attester/1",
                    "params_digest": params_digest,
                    "compiled_sql_sha256": sql_sha,
                    "recompiled_sql_sha256": sql_sha,
                    "result_commitment": result_commit,
                    "recomputed_result_commitment": result_commit,
                    "as_of": as_of,
                    "attested_at": as_of,
                    "org_id": DEFAULT_ORG,
                }),
            )
            .by("system");
            verified_ev.causal_parent_id = Some(receipt_ulid);
            ledger::append(tx, verified_ev)?;
            Ok(())
        })
        .unwrap();

    let exported =
        reg.call(&hub, &op, "evidence_bundle_export", json!({ "key_id": TEST_KEY_ID })).await.unwrap();
    let sk = signing_key();
    let trust = trust_for(&sk);
    let dir = tempfile::tempdir().unwrap();
    materialize_and_sign(dir.path(), exported["files"].as_object().unwrap(), &sk);

    let verdict = verify_bundle_dir(dir.path(), &trust).unwrap();
    assert!(verdict.ok, "older catalog version must export and verify as Partial: {verdict:?}");
    assert_eq!(verdict.exit_code, 0);
    assert_eq!(verdict.computations.status, ClaimStatus::Partial, "{verdict:?}");
    assert!(
        verdict
            .warnings
            .iter()
            .any(|w| w.contains("tasks_by_status") && w.contains(DEF_UNAVAILABLE_VERSION_NOT_IN_CATALOG)),
        "expected warning naming metric and reason: {:?}",
        verdict.warnings
    );

    let defs_path = dir.path().join(COMPUTATION_DEFINITIONS_FILE);
    let defs: Vec<ComputationDefinitionRecord> =
        serde_json::from_slice(&std::fs::read(&defs_path).unwrap()).unwrap();
    assert_eq!(defs.len(), 1);
    assert_eq!(defs[0].metric, "tasks_by_status");
    assert_eq!(defs[0].definition_canonical_json, None);
    assert_eq!(defs[0].unavailable_reason.as_deref(), Some(DEF_UNAVAILABLE_VERSION_NOT_IN_CATALOG));

    // Omitting JSON with NO unavailable_reason must still be refused as computation_definition_mismatch.
    let mut bad_defs = defs;
    bad_defs[0].unavailable_reason = None;
    std::fs::write(&defs_path, to_canonical_bytes(&bad_defs).unwrap()).unwrap();
    resign_bundle(dir.path(), &sk, false);
    let refused = verify_bundle_dir(dir.path(), &trust).unwrap();
    assert_eq!(
        (refused.exit_code, refused.reason.as_deref()),
        (1, Some("computation_definition_mismatch")),
        "{refused:?}"
    );
}

#[tokio::test]
async fn egress_flagged_definition_filter_does_not_block_export_and_verifies_partial() {
    let (hub, reg) = test_hub();
    let op = operator_caller(&hub);

    // Filter literal matches egress scanner (`pat_` + 12+ chars), while metric name is clean.
    let draft = reg
        .call(
            &hub,
            &op,
            "metric_propose",
            json!({
                "name": "filtered_tasks_egress",
                "dataset": "tasks",
                "measure": { "agg": "count" },
                "dimensions": ["status", "created_at"],
                "default_time_dimension": "created_at",
                "base_filters": [{ "column": "project", "op": "eq", "operand": "pat_secret_project_01" }],
                "stale_after": "2028-01-01T00:00:00Z"
            }),
        )
        .await
        .unwrap();
    let def_id = draft["definition"]["id"].as_str().unwrap().to_string();
    reg.call(&hub, &op, "metric_publish", json!({ "id": def_id })).await.unwrap();
    let exec = reg
        .call(&hub, &op, "computation_execute", json!({ "metric": "filtered_tasks_egress" }))
        .await
        .unwrap();
    assert_eq!(exec["attestation_status"], "verified");

    // Export MUST succeed rather than aborting on the filter literal.
    let exported =
        reg.call(&hub, &op, "evidence_bundle_export", json!({ "key_id": TEST_KEY_ID })).await.unwrap();
    let sk = signing_key();
    let trust = trust_for(&sk);
    let dir = tempfile::tempdir().unwrap();
    materialize_and_sign(dir.path(), exported["files"].as_object().unwrap(), &sk);

    let verdict = verify_bundle_dir(dir.path(), &trust).unwrap();
    assert!(verdict.ok, "egress-withheld definition must verify as Partial: {verdict:?}");
    assert_eq!(verdict.exit_code, 0);
    assert_eq!(verdict.computations.status, ClaimStatus::Partial, "{verdict:?}");
    assert!(
        verdict
            .warnings
            .iter()
            .any(|w| w.contains("filtered_tasks_egress") && w.contains(DEF_UNAVAILABLE_WITHHELD_BY_EGRESS)),
        "{:?}",
        verdict.warnings
    );

    let defs_raw = std::fs::read_to_string(dir.path().join(COMPUTATION_DEFINITIONS_FILE)).unwrap();
    assert!(!defs_raw.contains("pat_secret_project_01"), "flagged filter literal leaked: {defs_raw}");
    let defs: Vec<ComputationDefinitionRecord> = serde_json::from_str(&defs_raw).unwrap();
    assert_eq!(defs.len(), 1);
    assert_eq!(defs[0].definition_canonical_json, None);
    assert_eq!(defs[0].published_by_pair, None);
    assert_eq!(defs[0].unavailable_reason.as_deref(), Some(DEF_UNAVAILABLE_WITHHELD_BY_EGRESS));
}

#[tokio::test]
async fn hub_bundle_withholds_non_default_org_custom_definition_while_org_bundle_keeps_it() {
    let (hub, reg) = test_hub();
    let now = ua_core::time::now();
    let org_b = "org-b";
    let user_b = "usr_orgb_owner";
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                 VALUES (?1, ?1, 'Org B', 'active', '[\"coordinator\",\"developer\"]', ?2)",
                rusqlite::params![org_b, now],
            )?;
            tx.execute(
                "INSERT INTO users (id, status, created_at) VALUES (?1, 'active', ?2)",
                rusqlite::params![user_b, now],
            )?;
            tx.execute(
                "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
                 VALUES (?1, ?2, 'alice-b', 'org_owner', 'operator', ?3)",
                rusqlite::params![org_b, user_b, now],
            )?;
            Ok(())
        })
        .unwrap();
    let owner_b = Caller {
        label: "alice-b".into(),
        kind: ActorKind::Person,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Ui,
        org_id: org_b.into(),
        principal_kind: Some(PrincipalKind::User),
        principal_id: Some(user_b.into()),
        oauth: None,
    };

    let draft = reg
        .call(
            &hub,
            &owner_b,
            "metric_propose",
            json!({
                "name": "orgb_custom_count",
                "dataset": "tasks",
                "measure": { "agg": "count" },
                "dimensions": ["status", "created_at"],
                "default_time_dimension": "created_at",
                "base_filters": [{ "column": "project", "op": "eq", "operand": "org-b-private-filter" }],
                "stale_after": "2028-01-01T00:00:00Z"
            }),
        )
        .await
        .unwrap();
    let def_id = draft["definition"]["id"].as_str().unwrap().to_string();
    reg.call(&hub, &owner_b, "metric_publish", json!({ "id": def_id })).await.unwrap();
    let exec = reg
        .call(&hub, &owner_b, "computation_execute", json!({ "metric": "orgb_custom_count" }))
        .await
        .unwrap();
    assert_eq!(exec["attestation_status"], "verified");

    // 1. Export a HUB bundle: org-b's custom definition must omit JSON and published_by_pair
    //    with unavailable_reason = "other_organization" and verify as Partial (exit 0).
    let sk = signing_key();
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let trust = trust_for(&sk);
    let (head_seq, head_hash): (i64, String) = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT seq, entry_hash FROM event_log WHERE entry_hash IS NOT NULL ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .unwrap();
    let cp = Checkpoint {
        checkpoint_id: "cp-hub-v3-orgb".into(),
        class: CheckpointClass::Hub,
        org_id: None,
        seq: Some(head_seq),
        hash: Some(head_hash),
        window: None,
        global_from_hash: None,
        global_head_hash: None,
        org_row_count: None,
        org_chain_hash: None,
        key_id: TEST_KEY_ID.into(),
        signed_at: "2026-12-24T00:00:00Z".into(),
    };
    let cp_digest = cp.digest();
    let cp_sig = sign_hex(&sk, &cp_digest);
    hub.db()
        .write(|tx| {
            key_add(tx, TEST_KEY_ID, &pk_hex, "2026-12-24T00:00:00Z", Some("test"))?;
            checkpoint_write(tx, &cp, "2026-12-24T00:00:00Z")?;
            checkpoint_attach(tx, &cp.checkpoint_id, &cp_sig)?;
            Ok(())
        })
        .unwrap();

    let hub_dir = tempfile::tempdir().unwrap();
    hub.db()
        .read(|c| {
            export_bundle(
                c,
                hub_dir.path(),
                &ExportBundleOptions {
                    checkpoint_id: cp.checkpoint_id.clone(),
                    from_seq: None,
                    from_org_seq: None,
                    exported_at: "2026-12-24T00:00:01Z".into(),
                    host: "test-host".into(),
                    tool_version: "0.1.1-test".into(),
                    ..Default::default()
                },
            )
        })
        .unwrap();
    let hub_manifest: BundleManifest =
        serde_json::from_slice(&std::fs::read(hub_dir.path().join("manifest.json")).unwrap()).unwrap();
    std::fs::write(hub_dir.path().join("manifest.sig"), sign_hex(&sk, &hub_manifest.digest)).unwrap();

    let hub_verdict = verify_bundle_dir(hub_dir.path(), &trust).unwrap();
    assert!(hub_verdict.ok, "hub bundle with other_organization def must verify: {hub_verdict:?}");
    assert_eq!(hub_verdict.exit_code, 0);
    assert_eq!(hub_verdict.computations.status, ClaimStatus::Partial, "{hub_verdict:?}");
    assert!(
        hub_verdict
            .warnings
            .iter()
            .any(|w| w.contains("orgb_custom_count") && w.contains(DEF_UNAVAILABLE_OTHER_ORGANIZATION)),
        "{:?}",
        hub_verdict.warnings
    );

    let hub_defs_raw = std::fs::read_to_string(hub_dir.path().join(COMPUTATION_DEFINITIONS_FILE)).unwrap();
    assert!(
        !hub_defs_raw.contains("org-b-private-filter"),
        "org-b filter leaked into hub bundle: {hub_defs_raw}"
    );
    assert!(!hub_defs_raw.contains(user_b), "org-b published_by_pair leaked into hub bundle: {hub_defs_raw}");
    let hub_defs: Vec<ComputationDefinitionRecord> = serde_json::from_str(&hub_defs_raw).unwrap();
    assert_eq!(hub_defs.len(), 1);
    assert_eq!(hub_defs[0].org_id.as_deref(), Some(org_b));
    assert_eq!(hub_defs[0].definition_canonical_json, None);
    assert_eq!(hub_defs[0].published_by_pair, None);
    assert_eq!(hub_defs[0].unavailable_reason.as_deref(), Some(DEF_UNAVAILABLE_OTHER_ORGANIZATION));

    // 2. Org-b's own ORG bundle keeps full definition JSON and published_by_pair, verifying Verified!
    let org_exported =
        reg.call(&hub, &owner_b, "evidence_bundle_export", json!({ "key_id": TEST_KEY_ID })).await.unwrap();
    let org_dir = tempfile::tempdir().unwrap();
    materialize_and_sign(org_dir.path(), org_exported["files"].as_object().unwrap(), &sk);
    let org_verdict = verify_bundle_dir(org_dir.path(), &trust).unwrap();
    assert!(org_verdict.ok, "{org_verdict:?}");
    assert_eq!(org_verdict.exit_code, 0);
    assert_eq!(org_verdict.computations.status, ClaimStatus::Verified, "{org_verdict:?}");
    let org_defs_raw = std::fs::read_to_string(org_dir.path().join(COMPUTATION_DEFINITIONS_FILE)).unwrap();
    assert!(
        org_defs_raw.contains("org-b-private-filter"),
        "org bundle should keep own filter: {org_defs_raw}"
    );
    let org_defs: Vec<ComputationDefinitionRecord> = serde_json::from_str(&org_defs_raw).unwrap();
    assert_eq!(org_defs[0].unavailable_reason, None);
    assert!(org_defs[0].definition_canonical_json.is_some());
    assert!(org_defs[0].published_by_pair.is_some());
}

#[tokio::test]
async fn metric_propose_and_import_refuse_egress_token_shaped_identifiers() {
    let (hub, reg) = test_hub();
    let op = operator_caller(&hub);

    for bad in ["pat_approval_volume", "npm_package_install_count"] {
        let err = reg
            .call(
                &hub,
                &op,
                "metric_propose",
                json!({
                    "name": bad,
                    "dataset": "tasks",
                    "measure": { "agg": "count" },
                    "dimensions": ["status", "created_at"],
                    "default_time_dimension": "created_at"
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(err.reason_code(), Some("invalid_identifier"), "propose name={bad}: {err:?}");

        let err = reg
            .call(
                &hub,
                &op,
                "metric_propose",
                json!({
                    "name": "safe_metric_name",
                    "semantic_model": bad,
                    "dataset": "tasks",
                    "measure": { "agg": "count" },
                    "dimensions": ["status", "created_at"],
                    "default_time_dimension": "created_at"
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(err.reason_code(), Some("invalid_identifier"), "propose model={bad}: {err:?}");

        let doc_bad_name = json!({
            "version": "0.1.1",
            "adapter": "ossie/0.1.1",
            "semantic_model": [{
                "name": "safe_model",
                "metrics": [{
                    "name": bad,
                    "custom_extensions": [{
                        "vendor_name": "UA_METRICS",
                        "data": {
                            "dataset": "tasks",
                            "measure": { "agg": "count" },
                            "dimensions": ["status", "created_at"],
                            "default_time_dimension": "created_at"
                        }
                    }]
                }]
            }]
        });
        let err_name = reg
            .call(
                &hub,
                &op,
                "metric_import",
                json!({ "format": "ossie_json", "content": doc_bad_name.to_string() }),
            )
            .await
            .unwrap_err();
        assert_eq!(err_name.reason_code(), Some("invalid_identifier"), "import name={bad}: {err_name:?}");

        let doc_bad_model = json!({
            "version": "0.1.1",
            "adapter": "ossie/0.1.1",
            "semantic_model": [{
                "name": bad,
                "metrics": [{
                    "name": "safe_metric_name",
                    "custom_extensions": [{
                        "vendor_name": "UA_METRICS",
                        "data": {
                            "dataset": "tasks",
                            "measure": { "agg": "count" },
                            "dimensions": ["status", "created_at"],
                            "default_time_dimension": "created_at"
                        }
                    }]
                }]
            }]
        });
        let err_model = reg
            .call(
                &hub,
                &op,
                "metric_import",
                json!({ "format": "ossie_json", "content": doc_bad_model.to_string() }),
            )
            .await
            .unwrap_err();
        assert_eq!(err_model.reason_code(), Some("invalid_identifier"), "import model={bad}: {err_model:?}");

        let doc_ok = json!({
            "version": "0.1.1",
            "adapter": "ossie/0.1.1",
            "semantic_model": [{
                "name": "safe_model",
                "metrics": [{
                    "name": "safe_metric_name",
                    "custom_extensions": [{
                        "vendor_name": "UA_METRICS",
                        "data": {
                            "dataset": "tasks",
                            "measure": { "agg": "count" },
                            "dimensions": ["status", "created_at"],
                            "default_time_dimension": "created_at"
                        }
                    }]
                }]
            }]
        });
        let err_override = reg
            .call(
                &hub,
                &op,
                "metric_import",
                json!({ "format": "ossie_json", "content": doc_ok.to_string(), "semantic_model": bad }),
            )
            .await
            .unwrap_err();
        assert_eq!(
            err_override.reason_code(),
            Some("invalid_identifier"),
            "import override semantic_model={bad}: {err_override:?}"
        );
    }
}

#[tokio::test]
async fn malformed_definitions_json_reports_invalid_computation_definitions_and_unavailable_published_by_pair_is_refused()
 {
    let (hub, reg) = test_hub();
    let op = operator_caller(&hub);

    reg.call(&hub, &op, "task_add", json!({ "title": "Seed task", "project": "pat_secret_project_01" }))
        .await
        .unwrap();

    // Publish a custom metric whose filter literal triggers egress withholding.
    let prop = reg
        .call(
            &hub,
            &op,
            "metric_propose",
            json!({
                "semantic_model": "ops_egress_3259",
                "name": "filtered_tasks_egress_3259",
                "description": "Count tasks filtered on a literal that triggers egress withholding",
                "dataset": "tasks",
                "measure": { "agg": "count" },
                "base_filters": [{ "column": "project", "op": "eq", "operand": "pat_secret_project_01" }],
                "dimensions": ["status", "created_at"],
                "default_time_dimension": "created_at"
            }),
        )
        .await
        .unwrap();
    let def_id = prop["definition"]["id"].as_str().unwrap().to_string();
    reg.call(&hub, &op, "metric_publish", json!({ "id": def_id })).await.unwrap();
    reg.call(&hub, &op, "computation_execute", json!({ "metric": "filtered_tasks_egress_3259" }))
        .await
        .unwrap();

    let exported =
        reg.call(&hub, &op, "evidence_bundle_export", json!({ "key_id": TEST_KEY_ID })).await.unwrap();
    let sk = signing_key();
    let trust = trust_for(&sk);

    // 1. Malformed JSON in computations/definitions.json must report
    //    `invalid_computation_definitions` (matching SPEC.md and ua-verify),
    //    not generic `invalid_bundle_json`.
    {
        let dir = tempfile::tempdir().unwrap();
        materialize_and_sign(dir.path(), exported["files"].as_object().unwrap(), &sk);
        let defs_path = dir.path().join(COMPUTATION_DEFINITIONS_FILE);
        std::fs::write(&defs_path, b"{not-valid-json").unwrap();
        let mp = dir.path().join("manifest.json");
        let mut m: BundleManifest = serde_json::from_slice(&std::fs::read(&mp).unwrap()).unwrap();
        m.files.insert(COMPUTATION_DEFINITIONS_FILE.into(), sha256_hex(b"{not-valid-json"));
        m.digest = m.recompute_digest().unwrap();
        std::fs::write(&mp, to_canonical_bytes(&m).unwrap()).unwrap();
        std::fs::write(dir.path().join("manifest.sig"), sign_hex(&sk, &m.digest)).unwrap();

        let v = verify_bundle_dir(dir.path(), &trust).unwrap();
        assert_eq!(
            (v.exit_code, v.reason.as_deref()),
            (1, Some("invalid_computation_definitions")),
            "malformed definitions JSON must report invalid_computation_definitions: {v:?}"
        );
    }

    // 2. Non-null `published_by_pair` on `withheld_by_egress` or
    //    `version_not_in_catalog` entries must be refused.
    for unavailable_reason in [DEF_UNAVAILABLE_WITHHELD_BY_EGRESS, DEF_UNAVAILABLE_VERSION_NOT_IN_CATALOG] {
        let dir = tempfile::tempdir().unwrap();
        materialize_and_sign(dir.path(), exported["files"].as_object().unwrap(), &sk);
        let defs_path = dir.path().join(COMPUTATION_DEFINITIONS_FILE);
        let mut defs: Vec<ComputationDefinitionRecord> =
            serde_json::from_slice(&std::fs::read(&defs_path).unwrap()).unwrap();
        defs[0].definition_canonical_json = None;
        defs[0].unavailable_reason = Some(unavailable_reason.to_string());
        defs[0].published_by_pair =
            Some(ua_store::evidence_bundle::ReceiptPair { kind: "user".into(), id: "usr-injected".into() });
        std::fs::write(&defs_path, to_canonical_bytes(&defs).unwrap()).unwrap();
        resign_bundle(dir.path(), &sk, false);

        let v = verify_bundle_dir(dir.path(), &trust).unwrap();
        assert_eq!(
            (v.exit_code, v.reason.as_deref()),
            (1, Some("computation_definition_mismatch")),
            "unavailable_reason={unavailable_reason} with published_by_pair must be refused: {v:?}"
        );
    }
}

/// Slice S3 (#3376): opt-in `ua.evidence.bundle.v4` export via
/// `evidence_bundle_export` (`format: "v4"`), offline DSSE signing, full
/// Check 10b attested computation verification (`receipt -> verdict` +
/// definition hash binding), and tamper refusal.
#[tokio::test]
async fn v4_attested_computation_export_dsse_sign_verify_and_tamper() {
    use ua_store::evidence_bundle::{
        ATTESTATION_DSSE_FILE, BUNDLE_FORMAT_V4, CANONICALIZATION_RFC8785_JCS, DEFAULT_UA_V4_PREDICATE_TYPE,
        DSSE_PAYLOAD_TYPE_IN_TOTO, build_v4_attestation_statement, sign_dsse_ed25519, to_jcs_bytes,
    };

    let (hub, reg) = clean_default_hub();
    let op = operator_caller(&hub);
    seed_task_sql(&hub, DEFAULT_ORG, "v4 computation task");

    reg.call(&hub, &op, "computation_execute", json!({ "metric": "tasks_by_status" })).await.unwrap();

    let exported = reg
        .call(&hub, &op, "evidence_bundle_export", json!({ "key_id": TEST_KEY_ID, "format": "v4" }))
        .await
        .unwrap();
    assert_eq!(exported["format"].as_str(), Some(BUNDLE_FORMAT_V4));

    let sk = signing_key();
    let trust = trust_for(&sk);

    let sign_v4_dir = |dir: &Path, resign_cp: bool| {
        if resign_cp {
            let cp_path = dir.join("ledger/checkpoint.json");
            let mut cp: BundleCheckpointFile =
                serde_json::from_slice(&std::fs::read(&cp_path).unwrap()).unwrap();
            let d = cp.checkpoint.digest();
            cp.digest = d.clone();
            cp.signature = Some(sign_hex(&sk, &d));
            std::fs::write(&cp_path, to_jcs_bytes(&cp).unwrap()).unwrap();
        }
        let mp = dir.join("manifest.json");
        let mut m: BundleManifest = serde_json::from_slice(&std::fs::read(&mp).unwrap()).unwrap();
        let mut new_files = BTreeMap::new();
        for rel in m.files.keys() {
            new_files.insert(rel.clone(), sha256_hex(&std::fs::read(dir.join(rel)).unwrap()));
        }
        m.files = new_files;
        m.digest = m.recompute_digest().unwrap();
        let manifest_bytes = to_jcs_bytes(&m).unwrap();
        std::fs::write(&mp, &manifest_bytes).unwrap();

        let cp_file: BundleCheckpointFile =
            serde_json::from_slice(&std::fs::read(dir.join("ledger/checkpoint.json")).unwrap()).unwrap();
        let stmt =
            build_v4_attestation_statement(&m, &manifest_bytes, &cp_file, DEFAULT_UA_V4_PREDICATE_TYPE)
                .unwrap();
        let payload = to_jcs_bytes(&stmt).unwrap();
        let env = sign_dsse_ed25519(&sk, &cp_file.checkpoint.key_id, DSSE_PAYLOAD_TYPE_IN_TOTO, &payload);
        std::fs::write(dir.join(ATTESTATION_DSSE_FILE), to_jcs_bytes(&env).unwrap()).unwrap();
    };

    let dir = tempfile::tempdir().unwrap();
    for (rel, content) in exported["files"].as_object().unwrap() {
        let p = dir.path().join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&p, content.as_str().unwrap().as_bytes()).unwrap();
    }
    let m: BundleManifest =
        serde_json::from_slice(&std::fs::read(dir.path().join("manifest.json")).unwrap()).unwrap();
    assert_eq!(m.format, BUNDLE_FORMAT_V4);
    assert_eq!(m.canonicalization.as_deref(), Some(CANONICALIZATION_RFC8785_JCS));

    sign_v4_dir(dir.path(), true);
    let v = verify_bundle_dir(dir.path(), &trust).unwrap();
    assert!(v.ok, "signed v4 computation bundle must verify: {v:?}");
    assert_eq!(v.computations.status, ClaimStatus::Verified);
    assert_eq!(v.computations_detail.as_ref().map(|d| d.verified_count), Some(1));

    // Tamper computations/definitions.json and re-seal v4 DSSE -> Check 10b refuses.
    let defs_path = dir.path().join(COMPUTATION_DEFINITIONS_FILE);
    let mut defs: Vec<ComputationDefinitionRecord> =
        serde_json::from_slice(&std::fs::read(&defs_path).unwrap()).unwrap();
    assert_eq!(defs.len(), 1);
    defs[0].definition_canonical_json = Some(r#"{"tampered":true}"#.into());
    std::fs::write(&defs_path, to_jcs_bytes(&defs).unwrap()).unwrap();
    sign_v4_dir(dir.path(), false);

    let v_bad = verify_bundle_dir(dir.path(), &trust).unwrap();
    assert_eq!(
        (v_bad.exit_code, v_bad.reason.as_deref()),
        (1, Some("computation_definition_mismatch")),
        "tampered v4 computation definition must be refused: {v_bad:?}"
    );
}
