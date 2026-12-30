//! Integration, fixture, mutation, and property tests for signed evidence
//! bundles and the standalone offline verifier (`docs/evidence-export.md`, S3+S4).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signer, SigningKey};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use tempfile::tempdir;
use ua_store::db::Db;
use ua_store::evidence::{
    CHECKPOINT_CHECKS_PART, Checkpoint, CheckpointClass, KEY_STORE_PART, TrustAnchor, TrustFile, Window,
    checkpoint_attach, checkpoint_write, key_add,
};
use ua_store::evidence_bundle::{
    ApprovalReceipt, ArtifactIndexEntry, BundleCheckpointFile, BundleLedgerEvent, BundleManifest,
    BundleVerifyTrust, CLASS_APPROVALS_IN_DEFAULT_LEDGER, CLASS_CROSS_ORG_EVENTS,
    CLASS_DELIVERABLES_IN_DEFAULT_LEDGER, CLASS_FREE_TEXT_PAYLOAD, CLASS_PRIVATE_MESSAGES,
    CLASS_PRIVATE_RECORDS, CLASS_SCANNER_WITHHELD, CLASS_UNLISTED_PAYLOAD, CLASS_UNPARSEABLE_PAYLOAD,
    ClaimStatus, EXPORT_SNAPSHOT_PART, EvidenceRow, ExportAnchor, ExportBundleOptions, LABEL_PLACEHOLDER,
    OrgBundleExportOptions, PinnedHubHead, PinnedOrgHead, PolicyRevisionRecord, ProducerInfo,
    REDACTED_CHANNEL, WithheldReport, compute_org_window_checkpoint, export_bundle, export_bundle_anchored,
    export_org_bundle_in_memory, load_verified_hub_cross_check, org_chain_fold, sha256_hex,
    snapshot_checkpoint, to_canonical_bytes, verify_bundle_dir, verify_bundle_dir_with_limits,
};
use ua_store::ledger::{
    self, EventInput, GENESIS_HASH, HASH_V1, HASH_V2, compute_entry_hash, compute_entry_hash_v2,
};

const FIXTURE_KEY_ID: &str = "k-fixture-1";
const FIXTURE_KEY_SEED: [u8; 32] = [0x42; 32];
const UNKNOWN_KEY_ID: &str = "k-unknown-99";
const UNKNOWN_KEY_SEED: [u8; 32] = [0x99; 32];

/// Append a row the way a pre-#2887 hub wrote it: the same hash chain
/// `ledger::append` builds, but with the string `actor` key those builds put in
/// the payload. Such rows are history, and history is imported, never appended
/// by a writer — the stamping writer now refuses a writer-supplied `actor` — so
/// this writes the chain directly.
fn append_legacy_actor_row(
    tx: &mut ua_store::WriteTx<'_>,
    org: &str,
    channel: &str,
    payload: &Value,
    originator: &str,
) -> String {
    use std::sync::atomic::{AtomicI64, Ordering};
    static NEXT: AtomicI64 = AtomicI64::new(1);
    let payload_str = ua_core::canonical::to_string(payload);
    let prev: Option<String> = tx
        .query_row(
            "SELECT entry_hash FROM event_log WHERE entry_hash IS NOT NULL ORDER BY seq DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .unwrap();
    let prev_hash = prev.unwrap_or_else(|| GENESIS_HASH.to_string());
    let created_at = ua_core::time::now();
    let ulid = format!("01LEG{:021}", NEXT.fetch_add(1, Ordering::Relaxed));
    let hash = compute_entry_hash_v2(
        Some(&prev_hash),
        &ulid,
        channel,
        &payload_str,
        Some(originator),
        None,
        None,
        &created_at,
        None,
        org,
    );
    tx.execute(
        "INSERT INTO event_log (ulid, channel, payload, originator, created_at, prev_hash, entry_hash, org_id, hash_v) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 2)",
        params![ulid, channel, payload_str, originator, created_at, prev_hash, hash, org],
    )
    .unwrap();
    hash
}

fn fixtures_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/evidence_bundles")
}

fn signing_key(seed: [u8; 32]) -> (SigningKey, String) {
    let sk = SigningKey::from_bytes(&seed);
    let pk = hex::encode(sk.verifying_key().to_bytes());
    (sk, pk)
}

fn sign_hex_digest(sk: &SigningKey, digest_hex: &str) -> String {
    let bytes: [u8; 32] = hex::decode(digest_hex).unwrap().try_into().unwrap();
    hex::encode(sk.sign(&bytes).to_bytes())
}

fn sign_bundle_offline(bundle_dir: &Path, sk: &SigningKey) {
    let manifest_bytes = std::fs::read(bundle_dir.join("manifest.json")).unwrap();
    let manifest: BundleManifest = serde_json::from_slice(&manifest_bytes).unwrap();
    let digest = manifest.recompute_digest().unwrap();
    assert_eq!(digest, manifest.digest);
    let sig = sign_hex_digest(sk, &digest);
    std::fs::write(bundle_dir.join("manifest.sig"), sig.as_bytes()).unwrap();
}

/// Recompute manifest file hashes, counts, manifest digest, and re-sign
/// `manifest.sig` (and `ledger/checkpoint.json` if requested) after mutating a
/// bundle in place. Used by mutation tests to bypass check 2 so deeper checks
/// (5, 6, 7, 8, 9, 10) are proven directly.
fn remanifest_and_resign(bundle_dir: &Path, sk: &SigningKey, resign_checkpoint: bool) {
    if resign_checkpoint {
        let cp_path = bundle_dir.join("ledger/checkpoint.json");
        let mut cp_file: BundleCheckpointFile =
            serde_json::from_slice(&std::fs::read(&cp_path).unwrap()).unwrap();
        let d = cp_file.checkpoint.digest();
        cp_file.digest = d.clone();
        cp_file.signature = Some(sign_hex_digest(sk, &d));
        std::fs::write(&cp_path, to_canonical_bytes(&cp_file).unwrap()).unwrap();
    }

    let manifest_path = bundle_dir.join("manifest.json");
    let mut manifest: BundleManifest =
        serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();

    // Refresh counts from disk files.
    let ev_text = std::fs::read_to_string(bundle_dir.join("ledger/events.jsonl")).unwrap();
    let ev_lines: Vec<BundleLedgerEvent> =
        ev_text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect();
    manifest.counts.events = ev_lines.len() as u64;
    manifest.counts.redacted_events = ev_lines.iter().filter(|e| e.redacted).count() as u64;
    let mut legacy = 0u64;
    for ev in &ev_lines {
        if ev.entry_hash.is_none() {
            legacy += 1;
        } else {
            break;
        }
    }
    manifest.counts.unhashed_legacy_prefix = legacy;

    let pol: Vec<PolicyRevisionRecord> =
        serde_json::from_slice(&std::fs::read(bundle_dir.join("policy/revisions.json")).unwrap()).unwrap();
    manifest.counts.policy_revisions = pol.len() as u64;
    let arts: Vec<ArtifactIndexEntry> =
        serde_json::from_slice(&std::fs::read(bundle_dir.join("artifacts/index.json")).unwrap()).unwrap();
    manifest.counts.artifacts = arts.len() as u64;
    let rows_text = std::fs::read_to_string(bundle_dir.join("evidence/rows.jsonl")).unwrap();
    manifest.counts.evidence_rows = rows_text.lines().filter(|l| !l.trim().is_empty()).count() as u64;
    if manifest.format == ua_store::evidence_bundle::BUNDLE_FORMAT_V3 {
        let defs_path = bundle_dir.join(ua_store::evidence_bundle::COMPUTATION_DEFINITIONS_FILE);
        if defs_path.exists() {
            let defs: Vec<ua_store::evidence_bundle::ComputationDefinitionRecord> =
                serde_json::from_slice(&std::fs::read(&defs_path).unwrap()).unwrap();
            manifest.counts.computation_definitions = Some(defs.len() as u64);
        }
    }

    // Refresh files map (keeping all existing listed files plus any approvals/*.json on disk).
    let mut new_files = BTreeMap::new();
    for rel in manifest.files.keys() {
        let p = bundle_dir.join(rel);
        if p.exists() {
            let bytes = std::fs::read(&p).unwrap();
            new_files.insert(rel.clone(), sha256_hex(&bytes));
        }
    }
    if let Ok(entries) = std::fs::read_dir(bundle_dir.join("approvals")) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".json") {
                let rel = format!("approvals/{name}");
                let bytes = std::fs::read(entry.path()).unwrap();
                new_files.insert(rel, sha256_hex(&bytes));
            }
        }
    }
    manifest.counts.approvals = new_files.keys().filter(|k| k.starts_with("approvals/")).count() as u64;
    manifest.files = new_files;
    manifest.digest = manifest.recompute_digest().unwrap();
    std::fs::write(&manifest_path, to_canonical_bytes(&manifest).unwrap()).unwrap();
    sign_bundle_offline(bundle_dir, sk);
}

/// Rewrite every line of a JSONL bundle file through `f`.
fn rewrite_jsonl<T: serde::de::DeserializeOwned + serde::Serialize>(path: &Path, mut f: impl FnMut(&mut T)) {
    let mut out = Vec::new();
    for line in std::fs::read_to_string(path).unwrap().lines().filter(|l| !l.trim().is_empty()) {
        let mut item: T = serde_json::from_str(line).unwrap();
        f(&mut item);
        out.extend_from_slice(&to_canonical_bytes(&item).unwrap());
        out.push(b'\n');
    }
    std::fs::write(path, out).unwrap();
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        let target = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// Minimal test schema matching the hub's real tables used by the bundle exporter.
fn open_test_db() -> (tempfile::TempDir, Db) {
    let dir = tempdir().unwrap();
    let extra = ua_store::SchemaPart {
        name: "evidence_bundle_test_tables.v1",
        sql: "
CREATE TABLE IF NOT EXISTS config_revisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    revision INTEGER NOT NULL,
    action TEXT NOT NULL,
    actor TEXT NOT NULL,
    document TEXT NOT NULL DEFAULT '{}',
    document_sha256 TEXT NOT NULL,
    raw_sha256 TEXT NOT NULL,
    approval_id INTEGER,
    event_ulid TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL DEFAULT 'default',
    title TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL DEFAULT 'default',
    tool TEXT NOT NULL,
    payload TEXT NOT NULL DEFAULT '{}',
    requested_by TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    reason TEXT,
    resolved_by TEXT,
    resolved_transport TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    resolved_at TEXT,
    consumed_at TEXT,
    run_id TEXT
);
CREATE TABLE IF NOT EXISTS dispatch_runs (
    run_id TEXT PRIMARY KEY,
    task_id INTEGER NOT NULL,
    attempt INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS deliverables (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL,
    task_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    repo TEXT,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS deliverable_revisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL,
    deliverable_id INTEGER NOT NULL,
    rev_no INTEGER NOT NULL,
    identity TEXT NOT NULL,
    repo TEXT,
    summary TEXT,
    producer TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS deliverable_files (
    revision_id INTEGER PRIMARY KEY,
    org_id TEXT NOT NULL,
    source_path TEXT NOT NULL,
    size_bytes INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS deliverable_releases (
    approval_id INTEGER PRIMARY KEY,
    revision_id INTEGER NOT NULL,
    org_id TEXT NOT NULL,
    requester TEXT NOT NULL,
    approver TEXT NOT NULL,
    destination TEXT NOT NULL,
    root_identity TEXT NOT NULL,
    staging_id TEXT NOT NULL,
    workflow_revision INTEGER NOT NULL,
    ownership_generation INTEGER NOT NULL,
    payload BLOB,
    released_at TEXT,
    cancelled_at TEXT,
    cancelled_by TEXT
);
CREATE TABLE IF NOT EXISTS managed_secrets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL,
    name TEXT NOT NULL,
    ciphertext TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT '2026-11-20T00:00:00Z'
);
CREATE TABLE IF NOT EXISTS agent_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL,
    agent_label TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    issued_at TEXT NOT NULL DEFAULT '2026-11-20T00:00:00Z'
);
CREATE TABLE IF NOT EXISTS session_credentials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    issued_at TEXT NOT NULL DEFAULT '2026-11-20T00:00:00Z'
);
CREATE TABLE IF NOT EXISTS message_index (
    message_id TEXT PRIMARY KEY,
    recipient TEXT NOT NULL,
    sender TEXT NOT NULL,
    act TEXT NOT NULL,
    conversation_id TEXT NOT NULL,
    event_ulid TEXT NOT NULL UNIQUE,
    event_seq INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
",
    };
    let parts: Vec<ua_store::Part> = vec![
        ledger::SCHEMA.into(),
        ua_store::org::STORE_PART.into(),
        KEY_STORE_PART.into(),
        CHECKPOINT_CHECKS_PART.into(),
        ua_store::evidence::NO_REPLACE_PART.into(),
        EXPORT_SNAPSHOT_PART.into(),
        ua_store::evidence_bundle::EXPORT_SNAPSHOT_GUARDS_PART.into(),
        ua_store::evidence::NO_ROWID_REPLACE_PART.into(),
        ua_store::evidence_bundle::EXPORT_SNAPSHOT_ROWID_UPDATE_PART.into(),
        ua_store::evidence::NO_ROWID_UPDATE_PART.into(),
        extra.into(),
        ua_store::SchemaPart {
            name: "evidence_bundle_test_tables.v2",
            sql: "
CREATE TABLE IF NOT EXISTS agent_sessions (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    agent TEXT NOT NULL DEFAULT 'builder-1',
    started_at TEXT NOT NULL DEFAULT '2026-11-20T00:00:00Z'
);
",
        }
        .into(),
    ];
    let db = Db::open(&dir.path().join("hub.db"), &parts).unwrap();
    (dir, db)
}

/// Populate a deterministic DB with two orgs (`default`, `acme`), a policy
/// revision, a dispatch run, a deliverable artifact, an approved release with
/// matching `agent.approval.resolved` event, withheld table rows, and signed
/// `hub` and `org` checkpoints.
fn populate_sample_db(db: &Db, sk: &SigningKey, key_id: &str) -> (String, String) {
    let pk = hex::encode(sk.verifying_key().to_bytes());
    let payload_obj = json!({
        "deliverable_id": 1,
        "revision": 1,
        "destination": "release/report.md"
    });
    let canon_payload = ua_core::canonical::to_string(&payload_obj);
    let action_digest = sha256_hex(canon_payload.as_bytes());
    let artifact_sha = "a".repeat(64);

    let (hub_cp_id, org_cp_id) = db
        .write(|tx| {
            tx.execute(
                "INSERT OR IGNORE INTO orgs (id, slug, display_name, created_at) VALUES ('acme', 'acme', 'Acme Org', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, key_id, &pk, "2026-11-20T00:00:00Z", Some("fixture key"))?;

            // Withheld records (must be counted in withheld.json, never leaked).
            tx.execute(
                "INSERT INTO managed_secrets (org_id, name, ciphertext) VALUES ('default', 'deploy_key', 'enc:topsecret')",
                [],
            )?;
            tx.execute(
                "INSERT INTO agent_tokens (org_id, agent_label, token_hash) VALUES ('default', 'builder-1', 'hash1'), ('acme', 'acme-bot', 'hash2')",
                [],
            )?;
            tx.execute(
                "INSERT INTO session_credentials (org_id, token_hash) VALUES ('default', 'sesshash1')",
                [],
            )?;
            tx.execute(
                "INSERT INTO message_index (message_id, recipient, sender, act, conversation_id, event_ulid, event_seq, created_at) \
                 VALUES ('m-1', 'builder-2', 'builder-1', 'inform', 'c-1', '01MSG00000000000000000000A', 1, '2026-11-20T00:00:00Z')",
                [],
            )?;

            // Policy revision 1 with real policy document carrying an explicit SoD rule.
            let policy_doc = json!({
                "version": 1,
                "enabled": true,
                "default_action": "allow",
                "rules": [
                    {
                        "name": "release_sod",
                        "type": "tool",
                        "tool": "deliverable_release",
                        "action": "require_approval",
                        "separation_of_duties": true
                    }
                ]
            });
            let policy_doc_canon = ua_core::canonical::to_string(&policy_doc);
            let policy_doc_sha = sha256_hex(policy_doc_canon.as_bytes());
            tx.execute(
                "INSERT INTO config_revisions (kind, revision, action, actor, document, document_sha256, raw_sha256, created_at) \
                 VALUES ('policy', 1, 'commit', 'operator', ?1, ?2, ?2, '2026-11-20T00:01:00Z')",
                params![policy_doc_canon, policy_doc_sha],
            )?;
            let profile_doc = json!({ "code_defaults": {}, "overlay": {} });
            let profile_doc_canon = ua_core::canonical::to_string(&profile_doc);
            let profile_doc_sha = sha256_hex(profile_doc_canon.as_bytes());
            tx.execute(
                "INSERT INTO config_revisions (kind, revision, action, actor, document, document_sha256, raw_sha256, created_at) \
                 VALUES ('profile', 1, 'capture', 'operator', ?1, ?2, ?2, '2026-11-20T00:01:00Z')",
                params![profile_doc_canon, profile_doc_sha],
            )?;

            // Tasks (42 in default, 101 in acme), dispatch run, deliverable + file + release.
            tx.execute(
                "INSERT INTO tasks (id, org_id, title, created_at) VALUES \
                 (42, 'default', 'Audit report', '2026-11-20T00:02:00Z'), \
                 (101, 'acme', 'Acme review', '2026-11-20T00:02:00Z')",
                [],
            )?;
            tx.execute(
                "INSERT INTO dispatch_runs (run_id, task_id, attempt, created_at) \
                 VALUES ('run-001', 42, 1, '2026-11-20T00:02:00Z')",
                [],
            )?;
            tx.execute(
                "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
                 VALUES (1, 'default', 42, 'file', 'Audit report', 'builder-1', '2026-11-20T00:03:00Z')",
                [],
            )?;
            tx.execute(
                "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
                 VALUES (1, 'default', 1, 1, ?1, 'builder-1', '2026-11-20T00:03:00Z')",
                [&artifact_sha],
            )?;
            tx.execute(
                "INSERT INTO deliverable_files (revision_id, org_id, source_path, size_bytes) \
                 VALUES (1, 'default', 'reports/audit.md', 4096)",
                [],
            )?;
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, reason, resolved_by, resolved_transport, created_at, updated_at, resolved_at, run_id) \
                 VALUES (10, 'default', 'deliverable_release', ?1, 'builder-1', 'approved', 'verified report', 'operator', 'ui', '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z', 'run-001')",
                [&canon_payload],
            )?;
            tx.execute(
                "INSERT INTO deliverable_releases (approval_id, revision_id, org_id, requester, approver, destination, root_identity, staging_id, workflow_revision, ownership_generation, released_at) \
                 VALUES (10, 1, 'default', 'builder-1', 'operator', 'release/report.md', 'root-1', 'stage-1', 1, 1, '2026-11-20T00:06:00Z')",
                [],
            )?;

            // Ledger events across both default and acme orgs (all hash_v = 2).
            // The config revision is a pre-#2887 row: its payload carries the
            // string `actor` those builds wrote, so it is chained in directly.
            append_legacy_actor_row(
                tx,
                "default",
                "agent.config.revision",
                &json!({
                    "schema": 1, "kind": "policy", "revision": 1, "action": "commit", "actor": "operator",
                    "parent_revision": null, "restores_revision": null, "document_sha256": policy_doc_sha,
                    "raw_sha256": policy_doc_sha, "approval_id": null, "diff": ""
                }),
                "operator",
            );
            ledger::append(
                tx,
                EventInput::new("default", "agent.task.created", json!({ "task_id": 42, "title": null }))
                    .by("builder-1"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.deliverable.revised",
                    json!({
                        "org_id": "default", "task_id": 42, "deliverable_id": 1, "kind": "file", "revision_id": 1,
                        "rev_no": 1, "identity": artifact_sha, "size_bytes": 4096
                    }),
                )
                .by("builder-1"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.approval.requested",
                    json!({
                        "approval_id": 10, "tool": "deliverable_release", "requested_by": "builder-1",
                        "payload_sha256": action_digest
                    }),
                )
                .by("builder-1"),
            )?;
            ledger::append(
                tx,
                EventInput::new("acme", "agent.task.created", json!({ "task_id": 101, "title": null }))
                    .by("acme-bot"),
            )?;
            // The hub writes another organization's events to the default
            // ledger (ORG-EVENT-DEFAULT): tasks through `ledger_text` with the
            // neutral originator, deliverables with nothing stripped.
            ledger::append(
                tx,
                EventInput::new("default", "agent.task.created", json!({ "task_id": 101, "title": null }))
                    .by("system"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.deliverable.created",
                    json!({ "org_id": "acme", "deliverable_id": 77, "task_id": 101, "kind": "commit",
                            "repo": "acme-corp/acme-repo" }),
                )
                .by("acme-bot"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.approval.resolved",
                    json!({
                        "approval_id": 10,
                        "tool": "deliverable_release",
                        "decision": "approve",
                        "resolved_by": "operator",
                        "transport": "ui",
                        "payload_sha256": action_digest,
                        "expires_at": "2026-11-21T00:05:00Z"
                    }),
                )
                .by("operator"),
            )?;
            ledger::append(
                tx,
                EventInput::new("acme", "agent.task.completed", json!({ "task_id": 101 }))
                    .by("acme-bot"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.deliverable.released",
                    json!({
                        "task_id": 42, "deliverable_id": 1, "revision_id": 1, "sha256": artifact_sha,
                        "size_bytes": 4096, "approval_id": 10, "approver": "operator",
                        "destination": "release/report.md", "root_identity": "root-1"
                    }),
                )
                .by("builder-1"),
            )?;
            let last_ev = ledger::append(
                tx,
                EventInput::new(
                    "acme",
                    "agent.deliverable.created",
                    json!({ "org_id": "acme", "deliverable_id": 7, "task_id": 101, "kind": "file" }),
                )
                .by("acme-bot"),
            )?
            .unwrap();

            // Write and sign org checkpoint for acme.
            let org_sum = compute_org_window_checkpoint(
                tx,
                "acme",
                "2026-11-01T00:00:00Z",
                "2099-12-31T23:59:59Z",
                None,
            )?;
            let org_cp = Checkpoint {
                checkpoint_id: "cp-org-acme-1".into(),
                class: CheckpointClass::Org,
                org_id: Some("acme".into()),
                seq: None,
                hash: None,
                window: Some(Window {
                    start: "2026-11-01T00:00:00Z".into(),
                    end: "2099-12-31T23:59:59Z".into(),
                }),
                global_from_hash: Some(org_sum.global_from_hash),
                global_head_hash: Some(org_sum.global_head_hash),
                org_row_count: Some(org_sum.org_row_count),
                org_chain_hash: Some(org_sum.org_chain_hash),
                key_id: key_id.into(),
                signed_at: "2026-11-25T12:00:00Z".into(),
            };
            let org_digest = checkpoint_write(tx, &org_cp, "2026-11-25T12:00:00Z")?;
            let org_sig = sign_hex_digest(sk, &org_digest);
            checkpoint_attach(tx, &org_cp.checkpoint_id, &org_sig)?;

            // Write and sign hub checkpoint covering all events through the latest seq.
            let head_seq: i64 =
                tx.query_row("SELECT MAX(seq) FROM event_log", [], |r| r.get(0))?;
            let head_hash: String = tx.query_row(
                "SELECT entry_hash FROM event_log WHERE seq = ?1",
                [head_seq],
                |r| r.get(0),
            )?;
            assert!(head_seq >= last_ev.seq);
            let hub_cp = Checkpoint {
                checkpoint_id: "cp-hub-1".into(),
                class: CheckpointClass::Hub,
                org_id: None,
                seq: Some(head_seq),
                hash: Some(head_hash),
                window: None,
                global_from_hash: None,
                global_head_hash: None,
                org_row_count: None,
                org_chain_hash: None,
                key_id: key_id.into(),
                signed_at: "2026-11-25T12:05:00Z".into(),
            };
            let hub_digest = checkpoint_write(tx, &hub_cp, "2026-11-25T12:05:00Z")?;
            let hub_sig = sign_hex_digest(sk, &hub_digest);
            checkpoint_attach(tx, &hub_cp.checkpoint_id, &hub_sig)?;

            Ok((hub_cp.checkpoint_id, org_cp.checkpoint_id))
        })
        .unwrap();

    (hub_cp_id, org_cp_id)
}

fn export_opts(cp_id: &str) -> ExportBundleOptions {
    ExportBundleOptions {
        checkpoint_id: cp_id.into(),
        from_seq: None,
        from_org_seq: None,
        exported_at: "2026-11-25T12:10:00Z".into(),
        host: "fixture-host.example.com".into(),
        tool_version: "0.1.0-fixture".into(),
        ..Default::default()
    }
}

/// Regenerate all checked-in fixtures under
/// `crates/ua-store/tests/fixtures/evidence_bundles/`. Run manually with
/// `cargo test -p ua-store --test it evidence_bundle::regenerate_checked_in_fixtures -- --ignored`.
#[test]
#[ignore]
fn regenerate_checked_in_fixtures() {
    let root = fixtures_root();
    if root.exists() {
        std::fs::remove_dir_all(&root).unwrap();
    }
    std::fs::create_dir_all(&root).unwrap();

    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let (unk_sk, _unk_pk) = signing_key(UNKNOWN_KEY_SEED);

    // 0. Verifier trust file (knows FIXTURE_KEY_ID, does NOT know UNKNOWN_KEY_ID).
    let trust_file = TrustFile {
        keys: vec![TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk }],
        revoked_key_ids: Vec::new(),
        signed_checkpoints: Vec::new(),
        git_anchor_keys: Vec::new(),
        pinned_merkle_heads: Vec::new(),
    };
    std::fs::write(root.join("trust.json"), serde_json::to_vec_pretty(&trust_file).unwrap()).unwrap();

    // Build source DB and export good_hub + good_org.
    let (_tmp, db) = open_test_db();
    let (hub_cp_id, org_cp_id) = populate_sample_db(&db, &sk, FIXTURE_KEY_ID);

    let good_hub = root.join("good_hub");
    db.read(|c| export_bundle(c, &good_hub, &export_opts(&hub_cp_id))).unwrap();
    sign_bundle_offline(&good_hub, &sk);

    let good_org = root.join("good_org");
    db.read(|c| export_bundle(c, &good_org, &export_opts(&org_cp_id))).unwrap();
    sign_bundle_offline(&good_org, &sk);

    // 3. flipped_byte: flip one byte in ledger/events.jsonl without updating manifest.
    let flipped = root.join("flipped_byte");
    copy_dir_recursive(&good_hub, &flipped);
    let ev_path = flipped.join("ledger/events.jsonl");
    let mut bytes = std::fs::read(&ev_path).unwrap();
    bytes[10] ^= 0x01;
    std::fs::write(&ev_path, bytes).unwrap();

    // 4. dropped_event: remove the third event (a task row, so no evidence
    // row or policy citation changes), re-manifest & re-sign so check 5
    // catches sequence_gap. Dropping the config event would refuse earlier,
    // as evidence_row_mismatch: the rows before it cite no policy.
    let dropped = root.join("dropped_event");
    copy_dir_recursive(&good_hub, &dropped);
    let ev_path = dropped.join("ledger/events.jsonl");
    let mut lines: Vec<String> =
        std::fs::read_to_string(&ev_path).unwrap().lines().map(String::from).collect();
    assert!(lines[2].contains("\"channel\":\"agent.task.created\""));
    lines.remove(2);
    std::fs::write(&ev_path, format!("{}\n", lines.join("\n"))).unwrap();
    remanifest_and_resign(&dropped, &sk, false);

    // 5. reordered_pair: swap events 1 and 2, re-manifest & re-sign so check 5 catches sequence_out_of_order.
    let reordered = root.join("reordered_pair");
    copy_dir_recursive(&good_hub, &reordered);
    let ev_path = reordered.join("ledger/events.jsonl");
    let mut lines: Vec<String> =
        std::fs::read_to_string(&ev_path).unwrap().lines().map(String::from).collect();
    lines.swap(1, 2);
    std::fs::write(&ev_path, format!("{}\n", lines.join("\n"))).unwrap();
    remanifest_and_resign(&reordered, &sk, false);

    // 6. org_missing_row: remove middle row from good_org, re-manifest & re-sign.
    let org_missing = root.join("org_missing_row");
    copy_dir_recursive(&good_org, &org_missing);
    let ev_path = org_missing.join("ledger/events.jsonl");
    let mut lines: Vec<String> =
        std::fs::read_to_string(&ev_path).unwrap().lines().map(String::from).collect();
    assert!(lines.len() >= 3);
    lines.remove(1);
    std::fs::write(&ev_path, format!("{}\n", lines.join("\n"))).unwrap();
    remanifest_and_resign(&org_missing, &sk, false);

    // 7. unknown_key: valid hub bundle signed by UNKNOWN_KEY_ID.
    let (_tmp2, db2) = open_test_db();
    let (unk_hub_cp, _) = populate_sample_db(&db2, &unk_sk, UNKNOWN_KEY_ID);
    let unknown_dir = root.join("unknown_key");
    db2.read(|c| export_bundle(c, &unknown_dir, &export_opts(&unk_hub_cp))).unwrap();
    sign_bundle_offline(&unknown_dir, &unk_sk);

    // 8. receipt_wrong_payload: modify receipt action_digest + recompute receipt_id, re-manifest & re-sign.
    let wrong_payload = root.join("receipt_wrong_payload");
    copy_dir_recursive(&good_hub, &wrong_payload);
    let rec_path = wrong_payload.join("approvals/10.json");
    let mut rec: ApprovalReceipt = serde_json::from_slice(&std::fs::read(&rec_path).unwrap()).unwrap();
    rec.action_digest = "f".repeat(64);
    rec.receipt_id = rec.compute_receipt_id().unwrap();
    std::fs::write(&rec_path, to_canonical_bytes(&rec).unwrap()).unwrap();
    remanifest_and_resign(&wrong_payload, &sk, false);

    // 9. private_record: inject a private label on an evidence row, re-manifest & re-sign.
    let private_dir = root.join("private_record");
    copy_dir_recursive(&good_hub, &private_dir);
    let rows_path = private_dir.join("evidence/rows.jsonl");
    let mut row_lines: Vec<Value> = std::fs::read_to_string(&rows_path)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    row_lines[0]["labels"] = json!(["audit", "private"]);
    let mut new_rows = Vec::new();
    for v in &row_lines {
        new_rows.extend_from_slice(&to_canonical_bytes(v).unwrap());
        new_rows.push(b'\n');
    }
    std::fs::write(&rows_path, new_rows).unwrap();
    remanifest_and_resign(&private_dir, &sk, false);

    // 10-12. The S6 anchor fixtures, derived from good_hub.
    build_anchor_fixtures(&root, &sk);
}

fn fixture_trust() -> BundleVerifyTrust {
    let tf: TrustFile =
        serde_json::from_slice(&std::fs::read(fixtures_root().join("trust.json")).unwrap()).unwrap();
    BundleVerifyTrust { trust_keys: tf.keys, ..BundleVerifyTrust::default() }
}

#[test]
fn checked_in_fixtures_match_expected_verdicts() {
    let root = fixtures_root();
    let trust = fixture_trust();

    // 1. good_hub -> exit 0, all claims verified, withheld reported, producer reported.
    let v = verify_bundle_dir(&root.join("good_hub"), &trust).unwrap();
    assert!(v.ok, "good_hub failed: {v:?}");
    assert_eq!(v.exit_code, 0);
    assert_eq!(v.class, Some(CheckpointClass::Hub));
    assert_eq!(v.integrity.status, ClaimStatus::Verified);
    assert_eq!(v.authorship.status, ClaimStatus::Verified);
    assert_eq!(v.completeness.status, ClaimStatus::Verified);
    // The fixture predates the verified pair: its approval events carry none,
    // so check 7 can compare only the labels and reports hub-asserted, naming
    // the sides that are not recorded. A bundle whose events carry both pairs
    // is `verified` - `check_seven_decides_by_the_verified_pair` is that case.
    assert_eq!(v.separation_of_duties.status, ClaimStatus::HubAsserted);
    assert!(v.withheld.as_ref().unwrap().total >= 5);
    assert!(v.producer.is_some());

    // 2a. good_org alone -> exit 0, integrity + authorship verified, completeness explicitly unverified.
    let v = verify_bundle_dir(&root.join("good_org"), &trust).unwrap();
    assert!(v.ok, "good_org failed: {v:?}");
    assert_eq!(v.exit_code, 0);
    assert_eq!(v.class, Some(CheckpointClass::Org));
    assert_eq!(v.org_id.as_deref(), Some("acme"));
    assert_eq!(v.integrity.status, ClaimStatus::Verified);
    assert_eq!(v.authorship.status, ClaimStatus::Verified);
    assert_eq!(v.completeness.status, ClaimStatus::Unverified);
    assert_eq!(v.separation_of_duties.status, ClaimStatus::NotApplicable);

    // 2b. good_org with verified hub cross-check -> completeness upgrades to verified!
    let hub_cc = load_verified_hub_cross_check(&root.join("good_hub"), &trust).unwrap().unwrap();
    let mut org_cc_trust = trust.clone();
    org_cc_trust.hub_cross_check = Some(hub_cc);
    let v = verify_bundle_dir(&root.join("good_org"), &org_cc_trust).unwrap();
    assert!(v.ok, "good_org with hub cross-check failed: {v:?}");
    assert_eq!(v.completeness.status, ClaimStatus::Verified);

    // 3. flipped_byte -> exit 1 (file_digest_mismatch).
    let v = verify_bundle_dir(&root.join("flipped_byte"), &trust).unwrap();
    assert_eq!(v.exit_code, 1);
    assert_eq!(v.reason.as_deref(), Some("file_digest_mismatch"));

    // 4. dropped_event -> exit 1 (sequence_gap).
    let v = verify_bundle_dir(&root.join("dropped_event"), &trust).unwrap();
    assert_eq!(v.exit_code, 1);
    assert_eq!(v.reason.as_deref(), Some("sequence_gap"));

    // 5. reordered_pair -> exit 1 (sequence_out_of_order).
    let v = verify_bundle_dir(&root.join("reordered_pair"), &trust).unwrap();
    assert_eq!(v.exit_code, 1);
    assert_eq!(v.reason.as_deref(), Some("sequence_out_of_order"));

    // 6. org_missing_row -> exit 1 (sequence_gap).
    let v = verify_bundle_dir(&root.join("org_missing_row"), &trust).unwrap();
    assert_eq!(v.exit_code, 1);
    assert_eq!(v.reason.as_deref(), Some("sequence_gap"));

    // 7. unknown_key -> exit 2 (unknown_key), integrity verified, authorship unverified.
    let v = verify_bundle_dir(&root.join("unknown_key"), &trust).unwrap();
    assert_eq!(v.exit_code, 2);
    assert_eq!(v.reason.as_deref(), Some("unknown_key"));
    assert_eq!(v.integrity.status, ClaimStatus::Verified);
    assert_eq!(v.authorship.status, ClaimStatus::Unverified);

    // 8. receipt_wrong_payload -> exit 1 (receipt_action_digest_mismatch).
    let v = verify_bundle_dir(&root.join("receipt_wrong_payload"), &trust).unwrap();
    assert_eq!(v.exit_code, 1);
    assert_eq!(v.reason.as_deref(), Some("receipt_action_digest_mismatch"));

    // 9. private_record -> exit 1 (forbidden_private_content).
    let v = verify_bundle_dir(&root.join("private_record"), &trust).unwrap();
    assert_eq!(v.exit_code, 1);
    assert_eq!(v.reason.as_deref(), Some("forbidden_private_content"));
}

#[test]
fn property_flipping_any_byte_in_any_hashed_file_refuses_while_producer_json_is_unhashed() {
    let trust = fixture_trust();
    for fixture in ["good_hub", "good_org"] {
        let src = fixtures_root().join(fixture);
        let manifest: BundleManifest =
            serde_json::from_slice(&std::fs::read(src.join("manifest.json")).unwrap()).unwrap();

        for rel in manifest.files.keys() {
            let tmp = tempdir().unwrap();
            copy_dir_recursive(&src, tmp.path());
            let target = tmp.path().join(rel);
            let mut bytes = std::fs::read(&target).unwrap();
            if bytes.is_empty() {
                bytes.push(b' ');
            } else {
                let mid = bytes.len() / 2;
                bytes[mid] ^= 0x01;
            }
            std::fs::write(&target, bytes).unwrap();
            let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
            assert_eq!(v.exit_code, 1, "flipping byte in {fixture}/{rel} must refuse with exit 1, got {v:?}");
            assert_eq!(v.reason.as_deref(), Some("file_digest_mismatch"));
        }

        // Mutating producer.json and adding an unmanifested verify.json must STILL pass (exit 0),
        // with producer reported and unmanifested file warned/ignored as evidence.
        let tmp = tempdir().unwrap();
        copy_dir_recursive(&src, tmp.path());
        let new_prod = ProducerInfo {
            exported_at: "2027-01-01T00:00:00Z".into(),
            host: "other-host.example.com".into(),
            tool_version: "9.9.9".into(),
        };
        std::fs::write(tmp.path().join("producer.json"), serde_json::to_vec(&new_prod).unwrap()).unwrap();
        std::fs::write(tmp.path().join("verify.json"), br#"{"ok":true,"forged":true}"#).unwrap();
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert!(v.ok, "{fixture} with edited producer.json should still verify: {v:?}");
        assert_eq!(v.producer, Some(new_prod));
        assert!(v.warnings.iter().any(|w| w.contains("verify.json")));
    }
}

#[test]
fn property_duplicate_sequence_and_wrong_key_resign_refuse() {
    let trust = fixture_trust();
    let (sk, _) = signing_key(FIXTURE_KEY_SEED);
    let (other_sk, _) = signing_key([0x55; 32]);

    // Duplicate global seq (hub).
    {
        let tmp = tempdir().unwrap();
        copy_dir_recursive(&fixtures_root().join("good_hub"), tmp.path());
        let ev_path = tmp.path().join("ledger/events.jsonl");
        let mut lines: Vec<String> =
            std::fs::read_to_string(&ev_path).unwrap().lines().map(String::from).collect();
        let dup = lines[1].clone();
        lines.insert(2, dup);
        std::fs::write(&ev_path, format!("{}\n", lines.join("\n"))).unwrap();
        remanifest_and_resign(tmp.path(), &sk, false);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_eq!(v.exit_code, 1);
        assert_eq!(v.reason.as_deref(), Some("sequence_duplicate"));
    }

    // Duplicate org_seq (org).
    {
        let tmp = tempdir().unwrap();
        copy_dir_recursive(&fixtures_root().join("good_org"), tmp.path());
        let ev_path = tmp.path().join("ledger/events.jsonl");
        let mut lines: Vec<String> =
            std::fs::read_to_string(&ev_path).unwrap().lines().map(String::from).collect();
        let dup = lines[0].clone();
        lines.insert(1, dup);
        std::fs::write(&ev_path, format!("{}\n", lines.join("\n"))).unwrap();
        remanifest_and_resign(tmp.path(), &sk, false);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_eq!(v.exit_code, 1);
        assert_eq!(v.reason.as_deref(), Some("sequence_duplicate"));
    }

    // Re-signing manifest.sig with a different key refuses (exit 1).
    {
        let tmp = tempdir().unwrap();
        copy_dir_recursive(&fixtures_root().join("good_hub"), tmp.path());
        sign_bundle_offline(tmp.path(), &other_sk);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_eq!(v.exit_code, 1);
        assert_eq!(v.reason.as_deref(), Some("invalid_manifest_signature"));
    }

    // Re-signing checkpoint with a different key refuses (exit 1).
    {
        let tmp = tempdir().unwrap();
        copy_dir_recursive(&fixtures_root().join("good_hub"), tmp.path());
        remanifest_and_resign(tmp.path(), &other_sk, true);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_eq!(v.exit_code, 1);
        assert_eq!(v.reason.as_deref(), Some("invalid_checkpoint_signature"));
    }
}

#[test]
fn trust_states_unanchored_revoked_unsigned_and_key_mismatch() {
    let hub = fixtures_root().join("good_hub");
    let trust = fixture_trust();

    // Unanchored -> exit 2, integrity verified, authorship unverified.
    let v = verify_bundle_dir(&hub, &BundleVerifyTrust::default()).unwrap();
    assert_eq!(v.exit_code, 2);
    assert_eq!(v.reason.as_deref(), Some("unanchored"));
    assert_eq!(v.integrity.status, ClaimStatus::Verified);
    assert_eq!(v.authorship.status, ClaimStatus::Unverified);

    // Revoked key -> exit 2.
    let mut rev_trust = trust.clone();
    rev_trust.revoked_key_ids.push(FIXTURE_KEY_ID.into());
    let v = verify_bundle_dir(&hub, &rev_trust).unwrap();
    assert_eq!(v.exit_code, 2);
    assert_eq!(v.reason.as_deref(), Some("key_revoked"));

    // Anchor key_id mismatch -> exit 1.
    let mismatch_trust = BundleVerifyTrust::from_anchor(TrustAnchor {
        key_id: "k-other".into(),
        public_key: trust.trust_keys[0].public_key.clone(),
    });
    let v = verify_bundle_dir(&hub, &mismatch_trust).unwrap();
    assert_eq!(v.exit_code, 1);
    assert_eq!(v.reason.as_deref(), Some("key_mismatch"));

    // Missing manifest.sig -> exit 2 (unsigned_bundle), integrity still verified!
    let tmp = tempdir().unwrap();
    copy_dir_recursive(&hub, tmp.path());
    std::fs::remove_file(tmp.path().join("manifest.sig")).unwrap();
    let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
    assert_eq!(v.exit_code, 2);
    assert_eq!(v.reason.as_deref(), Some("unsigned_bundle"));
    assert_eq!(v.integrity.status, ClaimStatus::Verified);
    assert_eq!(v.authorship.status, ClaimStatus::Unverified);
}

#[test]
fn receipts_sod_cross_links_and_artifact_trace_mutations() {
    let trust = fixture_trust();
    let (sk, _) = signing_key(FIXTURE_KEY_SEED);

    // 1. Resolver not human -> exit 1.
    {
        let tmp = tempdir().unwrap();
        copy_dir_recursive(&fixtures_root().join("good_hub"), tmp.path());
        let p = tmp.path().join("approvals/10.json");
        let mut r: ApprovalReceipt = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        r.resolver.kind = "agent".into();
        r.receipt_id = r.compute_receipt_id().unwrap();
        std::fs::write(&p, to_canonical_bytes(&r).unwrap()).unwrap();
        remanifest_and_resign(tmp.path(), &sk, false);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_eq!(v.exit_code, 1);
        assert_eq!(v.reason.as_deref(), Some("receipt_resolver_not_human"));
    }

    // 2. A receipt whose resolver label is rewritten to the requester's is
    //    refused against the hash-verified event's `resolved_by` (B-B1).
    {
        let tmp = tempdir().unwrap();
        copy_dir_recursive(&fixtures_root().join("good_hub"), tmp.path());
        let p = tmp.path().join("approvals/10.json");
        let mut r: ApprovalReceipt = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        r.resolver.label = r.requester.label.clone();
        r.resolver_is_requester = true;
        r.receipt_id = r.compute_receipt_id().unwrap();
        std::fs::write(&p, to_canonical_bytes(&r).unwrap()).unwrap();
        remanifest_and_resign(tmp.path(), &sk, false);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_eq!(v.exit_code, 1);
        assert_eq!(v.reason.as_deref(), Some("receipt_event_mismatch"));
    }

    // 3. Rewriting the policy document (and its digest) to drop the SoD rule
    //    is refused against the hash-verified agent.config.revision event
    //    (review B-S2).
    {
        let tmp = tempdir().unwrap();
        copy_dir_recursive(&fixtures_root().join("good_hub"), tmp.path());
        let p = tmp.path().join("policy/revisions.json");
        let mut revs: Vec<PolicyRevisionRecord> =
            serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        let no_sod_doc = json!({
            "version": 1,
            "enabled": true,
            "default_action": "allow",
            "rules": [
                {
                    "name": "config_sod",
                    "type": "tool",
                    "tool": "config_revision_manage",
                    "action": "require_approval",
                    "separation_of_duties": true
                }
            ]
        });
        let doc_canon = ua_core::canonical::to_string(&no_sod_doc);
        let doc_sha = sha256_hex(doc_canon.as_bytes());
        let pol = revs.iter_mut().find(|r| r.kind == "policy" && r.revision == 1).unwrap();
        pol.document = Some(doc_canon);
        pol.document_sha256 = doc_sha.clone();
        pol.sod_tools = vec!["config_revision_manage".into()];
        std::fs::write(&p, to_canonical_bytes(&revs).unwrap()).unwrap();

        let rp = tmp.path().join("approvals/10.json");
        let mut rec: ApprovalReceipt = serde_json::from_slice(&std::fs::read(&rp).unwrap()).unwrap();
        rec.policy_digest = Some(doc_sha);
        rec.receipt_id = rec.compute_receipt_id().unwrap();
        std::fs::write(&rp, to_canonical_bytes(&rec).unwrap()).unwrap();

        remanifest_and_resign(tmp.path(), &sk, false);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_eq!(v.exit_code, 1, "{v:?}");
        assert_eq!(v.reason.as_deref(), Some("policy_ledger_mismatch"));
    }

    // 4. Missing receipt for approval event -> exit 1 (cross_link_missing_receipt).
    {
        let tmp = tempdir().unwrap();
        copy_dir_recursive(&fixtures_root().join("good_hub"), tmp.path());
        std::fs::remove_file(tmp.path().join("approvals/10.json")).unwrap();
        remanifest_and_resign(tmp.path(), &sk, false);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_eq!(v.exit_code, 1);
        assert_eq!(v.reason.as_deref(), Some("cross_link_missing_receipt"));
    }

    // 5. Extra orphan receipt without ledger event -> exit 1 (cross_link_missing_event).
    {
        let tmp = tempdir().unwrap();
        copy_dir_recursive(&fixtures_root().join("good_hub"), tmp.path());
        let mut r: ApprovalReceipt =
            serde_json::from_slice(&std::fs::read(tmp.path().join("approvals/10.json")).unwrap()).unwrap();
        r.approval_id = 999;
        r.receipt_id = r.compute_receipt_id().unwrap();
        std::fs::write(tmp.path().join("approvals/999.json"), to_canonical_bytes(&r).unwrap()).unwrap();
        remanifest_and_resign(tmp.path(), &sk, false);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_eq!(v.exit_code, 1);
        assert_eq!(v.reason.as_deref(), Some("cross_link_missing_event"));
    }

    // 6. Broken artifact trace (missing run_id) -> exit 1 (broken_artifact_trace).
    {
        let tmp = tempdir().unwrap();
        copy_dir_recursive(&fixtures_root().join("good_hub"), tmp.path());
        let p = tmp.path().join("artifacts/index.json");
        let mut arts: Vec<ArtifactIndexEntry> = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        arts[0].run_id = None;
        std::fs::write(&p, to_canonical_bytes(&arts).unwrap()).unwrap();
        remanifest_and_resign(tmp.path(), &sk, false);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_eq!(v.exit_code, 1);
        assert_eq!(v.reason.as_deref(), Some("broken_artifact_trace"));
    }

    // 7. Artifact revision mismatch against receipt.covers -> exit 1 (receipt_covers_mismatch).
    {
        let tmp = tempdir().unwrap();
        copy_dir_recursive(&fixtures_root().join("good_hub"), tmp.path());
        let p = tmp.path().join("artifacts/index.json");
        let mut arts: Vec<ArtifactIndexEntry> = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        arts[0].sha256 = "b".repeat(64);
        std::fs::write(&p, to_canonical_bytes(&arts).unwrap()).unwrap();
        remanifest_and_resign(tmp.path(), &sk, false);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_eq!(v.exit_code, 1);
        assert_eq!(v.reason.as_deref(), Some("receipt_covers_mismatch"));
    }
}

#[test]
fn hash_v_downgrade_tampered_org_id_and_legacy_unhashed_prefix() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });

    // 1. Tampered org_id on hash_v = 2 row -> exit 1 (row_hash_mismatch).
    {
        let tmp = tempdir().unwrap();
        copy_dir_recursive(&fixtures_root().join("good_hub"), tmp.path());
        let ev_path = tmp.path().join("ledger/events.jsonl");
        let mut evs: Vec<BundleLedgerEvent> = std::fs::read_to_string(&ev_path)
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        evs[0].org_id = "tampered-org".into();
        let mut out = Vec::new();
        for ev in &evs {
            out.extend_from_slice(&to_canonical_bytes(ev).unwrap());
            out.push(b'\n');
        }
        std::fs::write(&ev_path, out).unwrap();
        remanifest_and_resign(tmp.path(), &sk, false);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_eq!(v.exit_code, 1);
        assert_eq!(v.reason.as_deref(), Some("row_hash_mismatch"));
    }

    // 2. hash_v = 2 -> 1 downgrade inside events.jsonl -> exit 1 (hash_v_downgrade).
    {
        let tmp = tempdir().unwrap();
        copy_dir_recursive(&fixtures_root().join("good_hub"), tmp.path());
        let ev_path = tmp.path().join("ledger/events.jsonl");
        let mut evs: Vec<BundleLedgerEvent> = std::fs::read_to_string(&ev_path)
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let last = evs.last_mut().unwrap();
        assert_eq!(last.hash_v, HASH_V2);
        last.hash_v = HASH_V1;
        last.entry_hash = Some(compute_entry_hash(
            last.prev_hash.as_deref(),
            &last.ulid,
            &last.channel,
            &last.payload,
            last.originator.as_deref(),
            last.episode_id.as_deref(),
            last.causal_parent_id.as_deref(),
            &last.created_at,
            last.dedupe_key.as_deref(),
        ));
        let new_head = last.entry_hash.clone().unwrap();
        let mut out = Vec::new();
        for ev in &evs {
            out.extend_from_slice(&to_canonical_bytes(ev).unwrap());
            out.push(b'\n');
        }
        std::fs::write(&ev_path, out).unwrap();
        let cp_path = tmp.path().join("ledger/checkpoint.json");
        let mut cp_file: BundleCheckpointFile =
            serde_json::from_slice(&std::fs::read(&cp_path).unwrap()).unwrap();
        cp_file.checkpoint.hash = Some(new_head);
        std::fs::write(&cp_path, to_canonical_bytes(&cp_file).unwrap()).unwrap();
        remanifest_and_resign(tmp.path(), &sk, true);

        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_eq!(v.exit_code, 1);
        assert_eq!(v.reason.as_deref(), Some("hash_v_downgrade"));
    }

    // 3. Unhashed legacy prefix (seq 1..=2) + v1 row (seq 3) + v2 row (seq 4) -> exit 0 with explicit report!
    {
        let (_dir, db) = open_test_db();
        let cp_id = db
            .write(|tx| {
                // Insert two unhashed legacy rows FIRST (seq 1..=2, entry_hash NULL).
                tx.execute(
                    "INSERT INTO event_log (ulid, channel, payload, originator, created_at, org_id, hash_v) \
                     VALUES ('01LEG000000000000000000001', 'legacy.event', '{\"n\":1}', 'sys', '2026-10-01T00:00:00Z', 'default', 1), \
                            ('01LEG000000000000000000002', 'legacy.event', '{\"n\":2}', 'sys', '2026-10-01T00:01:00Z', 'default', 1)",
                    [],
                )?;
                // Insert one hash_v = 1 row anchored to genesis (seq 3).
                let v1_hash = compute_entry_hash(
                    Some(GENESIS_HASH),
                    "01V10000000000000000000003",
                    "legacy.v1",
                    r#"{"n":3}"#,
                    Some("sys"),
                    None,
                    None,
                    "2026-10-02T00:00:00Z",
                    None,
                );
                tx.execute(
                    "INSERT INTO event_log (ulid, channel, payload, originator, created_at, prev_hash, entry_hash, org_id, hash_v) \
                     VALUES ('01V10000000000000000000003', 'legacy.v1', '{\"n\":3}', 'sys', '2026-10-02T00:00:00Z', ?1, ?2, 'default', 1)",
                    params![GENESIS_HASH, v1_hash],
                )?;
                // Add key (appends a hash_v = 2 row chaining off seq 3) and one more hash_v = 2 row.
                key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
                // Append a normal hash_v = 2 row chaining off the v1 row.
                let ev4 = ledger::append(
                    tx,
                    EventInput::new("default", "modern.v2", json!({ "n": 4 })).by("builder-1"),
                )?
                .unwrap();
                let cp = Checkpoint {
                    checkpoint_id: "cp-legacy-prefix".into(),
                    class: CheckpointClass::Hub,
                    org_id: None,
                    seq: Some(ev4.seq),
                    hash: ev4.entry_hash.clone(),
                    window: None,
                    global_from_hash: None,
                    global_head_hash: None,
                    org_row_count: None,
                    org_chain_hash: None,
                    key_id: FIXTURE_KEY_ID.into(),
                    signed_at: "2026-11-25T12:00:00Z".into(),
                };
                let d = checkpoint_write(tx, &cp, "2026-11-25T12:00:00Z")?;
                checkpoint_attach(tx, &cp.checkpoint_id, &sign_hex_digest(&sk, &d))?;
                Ok(cp.checkpoint_id)
            })
            .unwrap();

        let out_dir = tempdir().unwrap();
        let bundle_dir = out_dir.path().join("bundle");
        db.read(|c| export_bundle(c, &bundle_dir, &export_opts(&cp_id))).unwrap();
        // Exporter must never write manifest.sig.
        assert!(!bundle_dir.join("manifest.sig").exists());
        sign_bundle_offline(&bundle_dir, &sk);

        let v = verify_bundle_dir(&bundle_dir, &trust).unwrap();
        assert!(v.ok, "mixed legacy + v1 + v2 bundle should verify: {v:?}");
        assert_eq!(v.unhashed_legacy_prefix.count, 2);
        assert_eq!(v.unhashed_legacy_prefix.first_seq, Some(1));
        assert_eq!(v.unhashed_legacy_prefix.last_seq, Some(2));
    }
}

#[test]
fn exporter_refuses_forbidden_egress_and_non_empty_dir() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let (_dir, db) = open_test_db();
    let cp_id = db
        .write(|tx| {
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            let ev = ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.log",
                    json!({ "msg": "oops leaked uas_0123456789abcdef9999 here" }),
                ),
            )?
            .unwrap();
            let cp = Checkpoint {
                checkpoint_id: "cp-leak".into(),
                class: CheckpointClass::Hub,
                org_id: None,
                seq: Some(ev.seq),
                hash: ev.entry_hash.clone(),
                window: None,
                global_from_hash: None,
                global_head_hash: None,
                org_row_count: None,
                org_chain_hash: None,
                key_id: FIXTURE_KEY_ID.into(),
                signed_at: "2026-11-25T12:00:00Z".into(),
            };
            let d = checkpoint_write(tx, &cp, "2026-11-25T12:00:00Z")?;
            checkpoint_attach(tx, &cp.checkpoint_id, &sign_hex_digest(&sk, &d))?;
            Ok(cp.checkpoint_id)
        })
        .unwrap();

    // A secret in a row never blocks the export: the row is a hash-only stub.
    let out = tempdir().unwrap();
    let bundle_dir = out.path().join("leaked");
    db.read(|c| export_bundle(c, &bundle_dir, &export_opts(&cp_id))).unwrap();
    let text = std::fs::read_to_string(bundle_dir.join("ledger/events.jsonl")).unwrap();
    assert!(!text.contains("uas_0123456789abcdef9999"));

    // Non-empty output directory is refused.
    let non_empty = tempdir().unwrap();
    std::fs::write(non_empty.path().join("existing.txt"), b"keep").unwrap();
    let err = db.read(|c| export_bundle(c, non_empty.path(), &export_opts(&cp_id))).unwrap_err();
    assert!(err.to_string().contains("non-empty"), "got: {err}");
}

#[test]
fn incremental_org_windows_and_hub_cross_check_catches_mid_window_omission() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_dir, db) = open_test_db();

    let (cp_w1, cp_w2, cp_hub, w1_pin) = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, created_at) VALUES ('acme', 'acme', 'Acme', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            ledger::append(tx, EventInput::new("acme", "agent.task.completed", json!({ "task_id": 1 })))?;
            ledger::append(tx, EventInput::new("default", "agent.task.completed", json!({ "task_id": 1 })))?;
            ledger::append(tx, EventInput::new("acme", "agent.task.completed", json!({ "task_id": 2 })))?;

            let s1 = compute_org_window_checkpoint(
                tx,
                "acme",
                "2026-11-01T00:00:00Z",
                "2099-12-31T00:00:00Z",
                None,
            )?;
            let c1 = Checkpoint {
                checkpoint_id: "cp-acme-w1".into(),
                class: CheckpointClass::Org,
                org_id: Some("acme".into()),
                seq: None,
                hash: None,
                window: Some(s1.window.clone()),
                global_from_hash: Some(s1.global_from_hash.clone()),
                global_head_hash: Some(s1.global_head_hash.clone()),
                org_row_count: Some(s1.org_row_count),
                org_chain_hash: Some(s1.org_chain_hash.clone()),
                key_id: FIXTURE_KEY_ID.into(),
                signed_at: "2026-11-25T12:00:00Z".into(),
            };
            let d1 = checkpoint_write(tx, &c1, "2026-11-25T12:00:00Z")?;
            checkpoint_attach(tx, &c1.checkpoint_id, &sign_hex_digest(&sk, &d1))?;

            // Window 2 events.
            ledger::append(tx, EventInput::new("acme", "agent.task.completed", json!({ "task_id": 3 })))?;
            ledger::append(tx, EventInput::new("acme", "agent.task.completed", json!({ "task_id": 4 })))?;
            let s2 = compute_org_window_checkpoint(
                tx,
                "acme",
                "2026-11-25T12:00:00Z",
                "2099-12-31T23:59:59Z",
                Some(&s1.global_head_hash),
            )?;
            let c2 = Checkpoint {
                checkpoint_id: "cp-acme-w2".into(),
                class: CheckpointClass::Org,
                org_id: Some("acme".into()),
                seq: None,
                hash: None,
                window: Some(s2.window.clone()),
                global_from_hash: Some(s2.global_from_hash),
                global_head_hash: Some(s2.global_head_hash),
                org_row_count: Some(s2.org_row_count),
                org_chain_hash: Some(s2.org_chain_hash),
                key_id: FIXTURE_KEY_ID.into(),
                signed_at: "2026-11-25T13:00:00Z".into(),
            };
            let d2 = checkpoint_write(tx, &c2, "2026-11-25T13:00:00Z")?;
            checkpoint_attach(tx, &c2.checkpoint_id, &sign_hex_digest(&sk, &d2))?;

            // Full hub checkpoint for cross-checking.
            let head_seq: i64 = tx.query_row("SELECT MAX(seq) FROM event_log", [], |r| r.get(0))?;
            let head_hash: String =
                tx.query_row("SELECT entry_hash FROM event_log WHERE seq = ?1", [head_seq], |r| r.get(0))?;
            let ch = Checkpoint {
                checkpoint_id: "cp-hub-full".into(),
                class: CheckpointClass::Hub,
                org_id: None,
                seq: Some(head_seq),
                hash: Some(head_hash),
                window: None,
                global_from_hash: None,
                global_head_hash: None,
                org_row_count: None,
                org_chain_hash: None,
                key_id: FIXTURE_KEY_ID.into(),
                signed_at: "2026-11-25T13:05:00Z".into(),
            };
            let dh = checkpoint_write(tx, &ch, "2026-11-25T13:05:00Z")?;
            checkpoint_attach(tx, &ch.checkpoint_id, &sign_hex_digest(&sk, &dh))?;

            let pin = PinnedOrgHead {
                org_id: "acme".into(),
                global_head_hash: s1.global_head_hash,
                org_row_count: s1.org_row_count,
                org_chain_hash: s1.org_chain_hash,
            };
            Ok((c1.checkpoint_id, c2.checkpoint_id, ch.checkpoint_id, pin))
        })
        .unwrap();

    let out = tempdir().unwrap();
    let w1_dir = out.path().join("w1");
    let w2_dir = out.path().join("w2");
    let hub_dir = out.path().join("hub");

    db.read(|c| export_bundle(c, &w1_dir, &export_opts(&cp_w1))).unwrap();
    sign_bundle_offline(&w1_dir, &sk);

    let mut w2_opts = export_opts(&cp_w2);
    w2_opts.from_org_seq = Some(w1_pin.org_row_count);
    db.read(|c| export_bundle(c, &w2_dir, &w2_opts)).unwrap();
    sign_bundle_offline(&w2_dir, &sk);

    db.read(|c| export_bundle(c, &hub_dir, &export_opts(&cp_hub))).unwrap();
    sign_bundle_offline(&hub_dir, &sk);

    // Window 2 without pinned_org -> exit 2 (cannot refold org_chain_hash).
    let v = verify_bundle_dir(&w2_dir, &trust).unwrap();
    assert_eq!(v.exit_code, 2);
    assert_eq!(v.reason.as_deref(), Some("missing_pinned_checkpoint"));

    // Window 2 with pinned_org -> exit 0!
    let mut w2_trust = trust.clone();
    w2_trust.pinned_org = Some(w1_pin);
    let v = verify_bundle_dir(&w2_dir, &w2_trust).unwrap();
    assert!(v.ok, "w2 with pinned_org failed: {v:?}");
    assert_eq!(v.completeness.status, ClaimStatus::Verified);

    // Simulate a dishonest hub omitting acme row 2 from window 1 and signing a self-consistent org bundle:
    // alone it passes internal checks, but with hub_cross_check it is caught and refused (exit 1)!
    let omitted_dir = out.path().join("w1_omitted");
    copy_dir_recursive(&w1_dir, &omitted_dir);
    let ev_path = omitted_dir.join("ledger/events.jsonl");
    let mut evs: Vec<BundleLedgerEvent> = std::fs::read_to_string(&ev_path)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(evs.len(), 2);
    evs.pop(); // Omit acme row 2 while keeping global_head_hash at the window end!
    let mut folded = String::new();
    for ev in &evs {
        folded = ua_store::evidence_bundle::org_chain_fold(&folded, ev.entry_hash.as_deref().unwrap());
    }
    let mut buf = Vec::new();
    for ev in &evs {
        buf.extend_from_slice(&to_canonical_bytes(ev).unwrap());
        buf.push(b'\n');
    }
    std::fs::write(&ev_path, buf).unwrap();
    let cp_path = omitted_dir.join("ledger/checkpoint.json");
    let mut cp_file: BundleCheckpointFile =
        serde_json::from_slice(&std::fs::read(&cp_path).unwrap()).unwrap();
    cp_file.checkpoint.org_row_count = Some(1);
    cp_file.checkpoint.org_chain_hash = Some(folded);
    std::fs::write(&cp_path, to_canonical_bytes(&cp_file).unwrap()).unwrap();
    remanifest_and_resign(&omitted_dir, &sk, true);

    // Without hub cross-check: internally consistent (completeness is explicitly Unverified).
    let v_alone = verify_bundle_dir(&omitted_dir, &trust).unwrap();
    assert!(v_alone.ok);
    assert_eq!(v_alone.completeness.status, ClaimStatus::Unverified);

    // With hub cross-check: omission is detected and REFUSED (exit 1)!
    let hub_cc = load_verified_hub_cross_check(&hub_dir, &trust).unwrap().unwrap();
    let mut cc_trust = trust.clone();
    cc_trust.hub_cross_check = Some(hub_cc);
    let v_cc = verify_bundle_dir(&omitted_dir, &cc_trust).unwrap();
    assert_eq!(v_cc.exit_code, 1);
    assert_eq!(v_cc.reason.as_deref(), Some("hub_cross_check_mismatch"));

    // Incremental hub bundle with pinned_hub head.
    let inc_hub_dir = out.path().join("hub_inc");
    let mut inc_opts = export_opts(&cp_hub);
    inc_opts.from_seq = Some(2);
    db.read(|c| export_bundle(c, &inc_hub_dir, &inc_opts)).unwrap();
    sign_bundle_offline(&inc_hub_dir, &sk);

    let seq2_hash: String = db
        .read(|c| Ok(c.query_row("SELECT entry_hash FROM event_log WHERE seq = 2", [], |r| r.get(0))?))
        .unwrap();
    let v_unpinned = verify_bundle_dir(&inc_hub_dir, &trust).unwrap();
    assert_eq!(v_unpinned.exit_code, 2);
    assert_eq!(v_unpinned.reason.as_deref(), Some("missing_pinned_checkpoint"));

    let mut pinned_hub_trust = trust;
    pinned_hub_trust.pinned_hub = Some(PinnedHubHead { seq: 2, hash: seq2_hash });
    let v_pinned = verify_bundle_dir(&inc_hub_dir, &pinned_hub_trust).unwrap();
    assert!(v_pinned.ok, "incremental hub bundle with pin failed: {v_pinned:?}");
    assert_eq!(v_pinned.completeness.status, ClaimStatus::Verified);
}

fn write_hub_cp_at_head(
    tx: &mut ua_store::WriteTx<'_>,
    cp_id: &str,
    sk: &SigningKey,
    key_id: &str,
) -> ua_core::UaResult<String> {
    let (seq, hash): (i64, String) = tx.query_row(
        "SELECT seq, entry_hash FROM event_log WHERE entry_hash IS NOT NULL ORDER BY seq DESC LIMIT 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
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
        signed_at: "2026-11-25T12:05:00Z".into(),
    };
    let d = checkpoint_write(tx, &cp, "2026-11-25T12:05:00Z")?;
    checkpoint_attach(tx, &cp.checkpoint_id, &sign_hex_digest(sk, &d))?;
    Ok(cp.checkpoint_id)
}

/// Pins all 12 red-tier review egress probes end-to-end:
/// - The 8 secret/token/PEM/nested-JSON probes refuse export outright and fail
///   verify (exit 1, `forbidden_private_content`) if injected into a bundle.
/// - The 4 restricted-channel probes (`agent.lifecycle.handoff_hook`,
///   `agent.mailbox.read`, `agent.message.inform` with `text`,
///   `agent.conversation.handoff`) plus `agent.message.request` with `body` are
///   exported ONLY as hash-only stubs (`redacted: true`, zero content leaked),
///   verify cleanly (exit 0) with explicit per-row `integrity.basis` and
///   `redacted_events`, and refuse verify (exit 1) if present unredacted.
#[test]
fn all_twelve_review_egress_probes_are_blocked_or_hash_only_redacted() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });

    let secret_probes: &[(&str, &str, Value)] = &[
        ("gh_token_key", "agent.log", json!({ "token": "ghp_0123456789abcdef0123456789abcdef0123" })),
        (
            "gh_pat_free_text",
            "agent.log",
            json!({ "notes": "pushed with github_pat_11ABCDEF0123456789_xyz9876543210abcdef" }),
        ),
        (
            "nested_bearer_header",
            "sdk.http",
            json!({ "headers": { "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.sig1234567890" } }),
        ),
        ("password_object", "sdk.auth", json!({ "password": { "raw": "hunter2" } })),
        ("api_key_array", "sdk.auth", json!({ "api_key": ["k1", "k2"] })),
        ("camel_access_token", "sdk.auth", json!({ "accessToken": "opaque-token-12345" })),
        ("json_in_string_secret", "sdk.raw", json!({ "blob": r#"{"clientSecret":"embedded-secret-xyz"}"# })),
        (
            "pem_private_key",
            "sdk.key",
            json!({ "pem": "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQ==\n-----END PRIVATE KEY-----" }),
        ),
    ];

    for (label, channel, payload) in secret_probes {
        let (_dir, db) = open_test_db();
        let cp_id = db
            .write(|tx| {
                key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
                ledger::append(tx, EventInput::new("default", *channel, payload.clone()).by("builder-1"))?;
                write_hub_cp_at_head(tx, "cp-secret-probe", &sk, FIXTURE_KEY_ID)
            })
            .unwrap();
        // Client payloads are never exported in clear: the row is a counted
        // hash-only stub, and its content never blocks the export.
        let out = tempdir().unwrap();
        let bundle_dir = out.path().join("bundle");
        db.read(|c| export_bundle(c, &bundle_dir, &export_opts(&cp_id)))
            .unwrap_or_else(|e| panic!("probe {label} must export (stubbed), got: {e}"));
        sign_bundle_offline(&bundle_dir, &sk);
        let evs = read_events(&bundle_dir);
        assert!(evs.iter().all(|e| e.channel != *channel), "probe {label} channel left in clear");
        assert!(
            evs.iter().any(|e| e.redacted_class.as_deref() == Some(CLASS_UNLISTED_PAYLOAD)),
            "probe {label}"
        );
        let v = verify_bundle_dir(&bundle_dir, &trust).unwrap();
        assert!(v.ok, "probe {label} bundle must verify: {v:?}");

        // Also prove verifier refuses if the same secret is injected into an existing bundle.
        let vtmp = tempdir().unwrap();
        copy_dir_recursive(&fixtures_root().join("good_hub"), vtmp.path());
        let ev_path = vtmp.path().join("ledger/events.jsonl");
        let mut evs: Vec<BundleLedgerEvent> = std::fs::read_to_string(&ev_path)
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        evs[0].channel = (*channel).to_string();
        evs[0].payload = payload.to_string();
        let mut buf = Vec::new();
        for ev in &evs {
            buf.extend_from_slice(&to_canonical_bytes(ev).unwrap());
            buf.push(b'\n');
        }
        std::fs::write(&ev_path, buf).unwrap();
        remanifest_and_resign(vtmp.path(), &sk, false);
        let v = verify_bundle_dir(vtmp.path(), &trust).unwrap();
        assert_eq!(v.exit_code, 1, "verifier must refuse probe {label}: {v:?}");
        assert!(
            matches!(v.reason.as_deref(), Some("forbidden_private_content" | "unlisted_payload_in_clear")),
            "probe {label}: {v:?}"
        );
    }

    // The 4 restricted-channel probes + a default message event with a body:
    // export MUST succeed by emitting hash-only stubs (zero content leaked) and
    // verify MUST pass (exit 0) while reporting redacted_events & per-row integrity.
    let restricted_probes: &[(&str, Value, &str)] = &[
        (
            "agent.lifecycle.handoff_hook",
            json!({ "session_id": "s1", "secret_note": "private-hook-content" }),
            CLASS_PRIVATE_RECORDS,
        ),
        ("agent.mailbox.read", json!({ "message_id": "m-1", "reader": "builder-1" }), CLASS_PRIVATE_MESSAGES),
        (
            "agent.message.inform",
            json!({ "text": "private-inform-text", "to": "builder-2" }),
            CLASS_PRIVATE_MESSAGES,
        ),
        (
            "agent.conversation.handoff",
            json!({ "conversation_id": "conv-1", "summary": "private-handoff-summary" }),
            CLASS_PRIVATE_RECORDS,
        ),
        (
            "agent.message.request",
            json!({ "body": "private-dm-body", "to": "builder-2" }),
            CLASS_PRIVATE_MESSAGES,
        ),
    ];

    let (_dir, db) = open_test_db();
    let cp_id = db
        .write(|tx| {
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            ledger::append(tx, EventInput::new("default", "agent.task.created", json!({ "task_id": 1 })))?;
            for (ch, pl, _) in restricted_probes {
                ledger::append(tx, EventInput::new("default", *ch, pl.clone()).by("builder-1"))?;
            }
            ledger::append(tx, EventInput::new("default", "agent.task.completed", json!({ "task_id": 1 })))?;
            write_hub_cp_at_head(tx, "cp-restricted", &sk, FIXTURE_KEY_ID)
        })
        .unwrap();

    let out = tempdir().unwrap();
    let bundle_dir = out.path().join("restricted_hub");
    db.read(|c| export_bundle(c, &bundle_dir, &export_opts(&cp_id))).unwrap();
    sign_bundle_offline(&bundle_dir, &sk);

    // Zero private text/channel leaked anywhere in the exported ledger file.
    let raw_events = std::fs::read_to_string(bundle_dir.join("ledger/events.jsonl")).unwrap();
    for needle in [
        "private-hook-content",
        "private-inform-text",
        "private-handoff-summary",
        "private-dm-body",
        "agent.lifecycle.handoff_hook",
        "agent.mailbox.read",
        "agent.message.inform",
        "agent.conversation.handoff",
        "agent.message.request",
    ] {
        assert!(!raw_events.contains(needle), "exported bundle leaked {needle:?}:\n{raw_events}");
    }

    let evs: Vec<BundleLedgerEvent> = raw_events
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let redacted_evs: Vec<&BundleLedgerEvent> = evs.iter().filter(|e| e.redacted).collect();
    assert_eq!(redacted_evs.len(), restricted_probes.len());
    for (ev, (_, _, expected_class)) in redacted_evs.iter().zip(restricted_probes.iter()) {
        assert_eq!(ev.channel, REDACTED_CHANNEL);
        assert!(ev.payload.is_empty());
        assert!(ev.originator.is_none());
        assert_eq!(ev.redacted_class.as_deref(), Some(*expected_class));
        assert!(ev.entry_hash.is_some());
    }

    let v = verify_bundle_dir(&bundle_dir, &trust).unwrap();
    assert!(v.ok, "bundle with hash-only redacted restricted channels must verify: {v:?}");
    assert_eq!(v.redacted_events.count, restricted_probes.len() as u64);
    assert!(
        v.integrity.basis.contains("redacted hash-only")
            && v.integrity.basis.contains("payload-hash-verified"),
        "integrity basis must report per-row coverage explicitly: {}",
        v.integrity.basis
    );

    // If any of the 4 restricted channels appears UNREDACTED in a bundle, verifier MUST refuse (exit 1).
    for (ch, pl, _) in restricted_probes {
        let vtmp = tempdir().unwrap();
        copy_dir_recursive(&fixtures_root().join("good_hub"), vtmp.path());
        let ev_path = vtmp.path().join("ledger/events.jsonl");
        let mut lines: Vec<BundleLedgerEvent> = std::fs::read_to_string(&ev_path)
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        lines[0].channel = (*ch).to_string();
        lines[0].payload = pl.to_string();
        lines[0].redacted = false;
        lines[0].redacted_class = None;
        let mut buf = Vec::new();
        for ev in &lines {
            buf.extend_from_slice(&to_canonical_bytes(ev).unwrap());
            buf.push(b'\n');
        }
        std::fs::write(&ev_path, buf).unwrap();
        remanifest_and_resign(vtmp.path(), &sk, false);
        let v = verify_bundle_dir(vtmp.path(), &trust).unwrap();
        assert_eq!(v.exit_code, 1, "unredacted {ch} must be refused: {v:?}");
        assert_eq!(v.reason.as_deref(), Some("forbidden_private_content"), "{v:?}");
    }
}

/// A requester who cancels their own relay draft after somebody else approved
/// it must not turn that approve into a self-approval in the evidence.
/// `relay::cancel` rewrites `approvals.resolved_by` and appends no
/// `agent.approval.resolved` event, so what the export records about who
/// resolved the approval has to come from the ledger event, not from the row
/// (hub #2880).
#[test]
fn a_relay_cancel_does_not_turn_a_legitimate_approve_into_a_violation() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let policy =
        json!({ "version": 1, "rules": [{ "tool": "deliverable_release", "action": "require_approval" }] });
    seed_release_hub(
        &db,
        &sk,
        &pk,
        &ReleaseSeed {
            policy: Some(policy),
            config_event: true,
            requester: "builder-1",
            resolver: "operator",
            second_policy: false,
            resolutions: &[],
        },
    );

    // Exactly what `relay::cancel` does to an approved draft: the requester's
    // own label lands in `resolved_by`, and no new resolved event is written.
    db.write(|tx| {
        tx.execute("UPDATE approvals SET resolved_by = 'builder-1' WHERE id = 1", [])?;
        Ok(())
    })
    .unwrap();
    let cp = db.write(|tx| write_hub_cp_at_head(tx, "cp-cancelled", &sk, FIXTURE_KEY_ID)).unwrap();

    let out = tempdir().unwrap();
    let dir = out.path().join("cancelled");
    export_signed(&db, &cp, &dir, &sk);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "a cancel is not a resolution: {v:?}");
    assert_ne!(
        v.separation_of_duties.status,
        ClaimStatus::Refused,
        "the approve was made by operator, not by the requester: {v:?}"
    );
}

/// Real-hub compatibility tests:
/// 1. ORG-EVENT-DEFAULT: another org's (`acme`) `agent.approval.resolved` sits
///    in the `default` ledger -> `default`'s `org` bundle redacts it to a
///    hash-only stub (`cross_org_events`) and exits 0 (no
///    `cross_link_missing_receipt`); `hub` bundle exports its receipt with
///    pseudonymized labels and `reason: None` (respecting `ledger_label`) and
///    exits 0 with SoD verified.
/// 2. `org` bundle over a DB containing unhashed legacy rows (`entry_hash NULL`)
///    reports `unhashed_legacy_prefix = 0` and verifies cleanly.
/// 3. Unreleased deliverables (no release row, no dispatch run) verify cleanly,
///    while deliverables recorded after the checkpoint are excluded.
#[test]
fn real_hub_org_event_default_unhashed_org_and_unreleased_deliverables() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_dir, db) = open_test_db();

    let acme_payload = json!({ "action": "acme-deploy" });
    let acme_canon = ua_core::canonical::to_string(&acme_payload);
    let acme_digest = sha256_hex(acme_canon.as_bytes());
    let policy_doc = json!({
        "version": 1,
        "rules": [{
            "name": "deploy_sod",
            "type": "tool",
            "tool": "deploy_prod",
            "action": "require_approval",
            "separation_of_duties": true
        }]
    });
    let policy_canon = ua_core::canonical::to_string(&policy_doc);
    let policy_sha = sha256_hex(policy_canon.as_bytes());

    let (default_org_cp, hub_cp) = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, created_at) VALUES ('acme', 'acme', 'Acme', '2026-11-20T00:00:00Z')",
                [],
            )?;
            // Insert an unhashed legacy row FIRST on default org.
            tx.execute(
                "INSERT INTO event_log (ulid, channel, payload, originator, created_at, org_id, hash_v) \
                 VALUES ('01LEG000000000000000000001', 'legacy.init', '{}', 'sys', '2026-10-01T00:00:00Z', 'default', 1)",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            tx.execute(
                "INSERT INTO config_revisions (kind, revision, action, actor, document, document_sha256, raw_sha256, created_at) \
                 VALUES ('policy', 1, 'commit', 'operator', ?1, ?2, ?2, '2026-11-20T00:01:00Z')",
                params![policy_canon, policy_sha],
            )?;
            tx.execute(
                "INSERT INTO tasks (id, org_id, title, created_at) VALUES (7, 'default', 'Draft doc', '2026-11-20T00:02:00Z')",
                [],
            )?;
            // Unreleased deliverable (no dispatch_runs, no deliverable_releases).
            tx.execute(
                "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
                 VALUES (1, 'default', 7, 'commit', 'Draft PR', 'builder-1', '2026-11-20T00:03:00Z')",
                [],
            )?;
            tx.execute(
                "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
                 VALUES (1, 'default', 1, 1, ?1, 'builder-1', '2026-11-20T00:03:00Z')",
                ["c".repeat(40)],
            )?;
            // Acme's approval row + ORG-EVENT-DEFAULT event written to default's ledger!
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, reason, resolved_by, resolved_transport, created_at, updated_at, resolved_at) \
                 VALUES (55, 'acme', 'deploy_prod', ?1, 'acme-secret-bot', 'approved', 'acme-confidential-reason', 'acme-secret-human', 'ui', '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
                [&acme_canon],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.approval.resolved",
                    json!({
                        "approval_id": 55,
                        "tool": "deploy_prod",
                        "decision": "approve",
                        "resolved_by": Value::Null,
                        "transport": "ui",
                        "payload_sha256": acme_digest
                    }),
                )
                .by("system"),
            )?;

            let def_sum = compute_org_window_checkpoint(
                tx,
                "default",
                "2026-11-01T00:00:00Z",
                "2099-12-31T23:59:59Z",
                None,
            )?;
            let def_cp = Checkpoint {
                checkpoint_id: "cp-default-org".into(),
                class: CheckpointClass::Org,
                org_id: Some("default".into()),
                seq: None,
                hash: None,
                window: Some(def_sum.window),
                global_from_hash: Some(def_sum.global_from_hash),
                global_head_hash: Some(def_sum.global_head_hash),
                org_row_count: Some(def_sum.org_row_count),
                org_chain_hash: Some(def_sum.org_chain_hash),
                key_id: FIXTURE_KEY_ID.into(),
                signed_at: "2026-11-25T12:00:00Z".into(),
            };
            let d = checkpoint_write(tx, &def_cp, "2026-11-25T12:00:00Z")?;
            checkpoint_attach(tx, &def_cp.checkpoint_id, &sign_hex_digest(&sk, &d))?;

            let hub_cp_id = write_hub_cp_at_head(tx, "cp-hub-real", &sk, FIXTURE_KEY_ID)?;
            Ok((def_cp.checkpoint_id, hub_cp_id))
        })
        .unwrap();

    // 1. Default-org bundle verifies cleanly: ORG-EVENT-DEFAULT row is hash-only stub,
    //    unhashed legacy prefix is 0, unreleased deliverable is allowed!
    let out = tempdir().unwrap();
    let def_dir = out.path().join("default_org");
    db.read(|c| export_bundle(c, &def_dir, &export_opts(&default_org_cp))).unwrap();
    sign_bundle_offline(&def_dir, &sk);

    let v_def = verify_bundle_dir(&def_dir, &trust).unwrap();
    assert!(v_def.ok, "default org bundle with ORG-EVENT-DEFAULT + unhashed + unreleased failed: {v_def:?}");
    assert_eq!(v_def.unhashed_legacy_prefix.count, 0);
    assert_eq!(v_def.redacted_events.count, 1);
    let def_events = std::fs::read_to_string(def_dir.join("ledger/events.jsonl")).unwrap();
    assert!(def_events.contains(CLASS_CROSS_ORG_EVENTS));
    assert!(!def_events.contains("acme-secret"));
    assert!(!def_events.contains("acme-confidential-reason"));

    // 2. Hub bundle verifies cleanly and pseudonymizes acme's labels & drops acme's free-text reason.
    let hub_dir = out.path().join("hub");
    db.read(|c| export_bundle(c, &hub_dir, &export_opts(&hub_cp))).unwrap();
    sign_bundle_offline(&hub_dir, &sk);

    let v_hub = verify_bundle_dir(&hub_dir, &trust).unwrap();
    assert!(v_hub.ok, "hub bundle with acme approval + unreleased deliverable failed: {v_hub:?}");
    // Acme's resolver is `null` in the ledger (ORG-EVENT-DEFAULT): the resolver
    // and separation of duties are the hub's word, never "verified".
    assert_eq!(v_hub.separation_of_duties.status, ClaimStatus::HubAsserted);
    assert_eq!(v_hub.approvals.status, ClaimStatus::HubAsserted);
    let receipt_raw = std::fs::read_to_string(hub_dir.join("approvals/55.json")).unwrap();
    assert!(!receipt_raw.contains("acme-secret-bot"), "requester label bypassed ledger_label redaction");
    assert!(!receipt_raw.contains("acme-secret-human"), "resolver label bypassed ledger_label redaction");
    assert!(!receipt_raw.contains("acme-confidential-reason"), "tenant reason leaked");
    let rec: ApprovalReceipt = serde_json::from_str(&receipt_raw).unwrap();
    // A fixed placeholder, not a guessable hash of the label (A-S-NEW-6).
    assert_eq!(rec.requester.label, LABEL_PLACEHOLDER);
    assert_eq!(rec.resolver.label, LABEL_PLACEHOLDER);
    assert!(!rec.resolver_is_requester);
    assert!(!receipt_raw.contains("\"reason\""), "receipts carry no free-text reason");
}

/// Proves policy revisions match strictly on `(kind, revision)`, `sod_tools` is
/// derived from the hashed policy `document`, and tampering either is refused.
#[test]
fn policy_kind_revision_collision_and_document_derived_sod_verification() {
    let trust = fixture_trust();
    let (sk, _) = signing_key(FIXTURE_KEY_SEED);

    // 1. Replace kind="policy" with kind="profile" for revision 1 -> MUST REFUSE (no collision!).
    {
        let tmp = tempdir().unwrap();
        copy_dir_recursive(&fixtures_root().join("good_hub"), tmp.path());
        let p = tmp.path().join("policy/revisions.json");
        let mut revs: Vec<PolicyRevisionRecord> =
            serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        revs.retain(|r| r.kind != "policy");
        assert!(revs.iter().any(|r| r.kind == "profile" && r.revision == 1));
        std::fs::write(&p, to_canonical_bytes(&revs).unwrap()).unwrap();
        // Rev 1's agent.config.revision event is still in the bundle: the
        // list is incomplete (review NS2).
        remanifest_and_resign(tmp.path(), &sk, false);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_eq!(v.exit_code, 1);
        assert_eq!(v.reason.as_deref(), Some("policy_revision_missing"));
    }

    // 2. Claiming extra `sod_tools` not backed by `document` -> MUST REFUSE (`policy_sod_mismatch`).
    {
        let tmp = tempdir().unwrap();
        copy_dir_recursive(&fixtures_root().join("good_hub"), tmp.path());
        let p = tmp.path().join("policy/revisions.json");
        let mut revs: Vec<PolicyRevisionRecord> =
            serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        let pol = revs.iter_mut().find(|r| r.kind == "policy" && r.revision == 1).unwrap();
        pol.sod_tools.push("fabricated_tool".into());
        std::fs::write(&p, to_canonical_bytes(&revs).unwrap()).unwrap();
        remanifest_and_resign(tmp.path(), &sk, false);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_eq!(v.exit_code, 1);
        assert_eq!(v.reason.as_deref(), Some("policy_sod_mismatch"));
    }

    // 3. Tampering `document` without matching `document_sha256` -> MUST REFUSE (`policy_document_digest_mismatch`).
    {
        let tmp = tempdir().unwrap();
        copy_dir_recursive(&fixtures_root().join("good_hub"), tmp.path());
        let p = tmp.path().join("policy/revisions.json");
        let mut revs: Vec<PolicyRevisionRecord> =
            serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        let pol = revs.iter_mut().find(|r| r.kind == "policy" && r.revision == 1).unwrap();
        pol.document = Some(r#"{"rules":[],"version":1}"#.into());
        std::fs::write(&p, to_canonical_bytes(&revs).unwrap()).unwrap();
        remanifest_and_resign(tmp.path(), &sk, false);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_eq!(v.exit_code, 1);
        assert_eq!(v.reason.as_deref(), Some("policy_document_digest_mismatch"));
    }
}

/// Proves:
/// 1. Re-exporting the same checkpoint AFTER later writes (new policy revisions,
///    new secrets, new tokens, new messages, new deliverable revisions, new
///    ledger events) yields the EXACT same bundle digest and file hashes.
/// 2. RFC 3339 timestamp normalization (`Z` vs `+00:00` at the exact same
///    instant) does not suffer off-by-one boundary exclusion.
#[test]
fn reexport_determinism_after_later_writes_and_timestamp_normalization() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let (_dir, db) = open_test_db();
    let (hub_cp, org_cp) = populate_sample_db(&db, &sk, FIXTURE_KEY_ID);

    let out = tempdir().unwrap();
    let hub_before = out.path().join("hub_before");
    let org_before = out.path().join("org_before");
    let res_hub_1 = db.read(|c| export_bundle(c, &hub_before, &export_opts(&hub_cp))).unwrap();
    let res_org_1 = db.read(|c| export_bundle(c, &org_before, &export_opts(&org_cp))).unwrap();

    // Perform later writes across EVERY table with timestamps AFTER the checkpoint.
    let later = "2099-01-01T00:00:00+00:00";
    db.write(|tx| {
        tx.execute(
            "INSERT INTO config_revisions (kind, revision, action, actor, document, document_sha256, raw_sha256, created_at) \
             VALUES ('policy', 2, 'commit', 'operator', '{}', ?1, ?1, ?2)",
            params![sha256_hex(b"{}"), later],
        )?;
        tx.execute(
            "INSERT INTO managed_secrets (org_id, name, ciphertext, created_at) VALUES ('default', 'later_sec', 'enc', ?1)",
            [later],
        )?;
        tx.execute(
            "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at) VALUES ('acme', 'late-bot', 'h99', ?1)",
            [later],
        )?;
        tx.execute(
            "INSERT INTO message_index (message_id, recipient, sender, act, conversation_id, event_ulid, event_seq, created_at) \
             VALUES ('m-late', 'builder-2', 'builder-1', 'inform', 'c-1', '01MSGLATE0000000000000000A', 9999, ?1)",
            [later],
        )?;
        tx.execute(
            "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
             VALUES (99, 'default', 1, 2, ?1, 'builder-1', ?2)",
            params!["d".repeat(64), later],
        )?;
        ledger::append(tx, EventInput::new("default", "agent.task.updated", json!({ "late": true })))?;
        ledger::append(tx, EventInput::new("acme", "agent.task.updated", json!({ "late": true })))?;
        Ok(())
    })
    .unwrap();

    let hub_after = out.path().join("hub_after");
    let org_after = out.path().join("org_after");
    let res_hub_2 = db.read(|c| export_bundle(c, &hub_after, &export_opts(&hub_cp))).unwrap();
    let res_org_2 = db.read(|c| export_bundle(c, &org_after, &export_opts(&org_cp))).unwrap();

    assert_eq!(res_hub_1.manifest, res_hub_2.manifest, "hub bundle manifest drifted after later writes");
    assert_eq!(res_hub_1.withheld, res_hub_2.withheld, "hub withheld.json drifted after later writes");
    assert_eq!(res_org_1.manifest, res_org_2.manifest, "org bundle manifest drifted after later writes");
    assert_eq!(res_org_1.withheld, res_org_2.withheld, "org withheld.json drifted after later writes");

    // Timestamp boundary check: event with `+00:00` at the exact same instant as `Z` window_start
    // MUST be included (not skipped due to `'+' < 'Z'` lexical ordering).
    let (_dir2, db2) = open_test_db();
    let exact_sum = db2
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, created_at) VALUES ('acme', 'acme', 'Acme', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00+00:00", None)?;
            let prev: String = tx.query_row(
                "SELECT entry_hash FROM event_log ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?;
            let ts_plus = "2026-11-25T12:00:00+00:00";
            let ulid = "01EXACT0000000000000000001";
            let eh = compute_entry_hash_v2(
                Some(&prev),
                ulid,
                "acme.boundary",
                r#"{"n":1}"#,
                None,
                None,
                None,
                ts_plus,
                None,
                "acme",
            );
            tx.execute(
                "INSERT INTO event_log (ulid, channel, payload, created_at, prev_hash, entry_hash, org_id, hash_v) \
                 VALUES (?1, 'acme.boundary', '{\"n\":1}', ?2, ?3, ?4, 'acme', 2)",
                params![ulid, ts_plus, prev, eh],
            )?;
            compute_org_window_checkpoint(tx, "acme", "2026-11-25T12:00:00Z", "2026-11-25T12:00:00Z", None)
        })
        .unwrap();
    assert_eq!(exact_sum.window_org_rows, 1, "event at +00:00 matching Z boundary must be included");
    assert_eq!(exact_sum.org_row_count, 1);
}

/// Proves that `org`-class bundles map task, deliverable, and approval IDs to
/// dense per-organization ordinals (`1, 2, ...`) and omit global
/// `config_revisions.id`, so gaps created by other orgs never reveal volume.
#[test]
fn org_bundle_uses_dense_local_ids_without_hub_volume_gaps() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_dir, db) = open_test_db();

    let cp_id = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, created_at) VALUES ('acme', 'acme', 'Acme', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            // Insert 50 default tasks & deliverables to create huge autoincrement gaps before acme's rows.
            for i in 1..=50i64 {
                tx.execute(
                    "INSERT INTO tasks (id, org_id, title, created_at) VALUES (?1, 'default', 'def', '2026-11-20T00:01:00Z')",
                    [i],
                )?;
                tx.execute(
                    "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
                     VALUES (?1, 'default', ?1, 'commit', 'd', 'builder-1', '2026-11-20T00:01:00Z')",
                    [i],
                )?;
            }
            // Acme gets hub task_id=51 and task_id=80 (with more default rows in between),
            // and deliverable_id=51 and deliverable_id=80.
            tx.execute(
                "INSERT INTO tasks (id, org_id, title, created_at) VALUES \
                 (51, 'acme', 'a1', '2026-11-20T00:02:00Z'), \
                 (80, 'acme', 'a2', '2026-11-20T00:03:00Z')",
                [],
            )?;
            tx.execute(
                "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) VALUES \
                 (51, 'acme', 51, 'commit', 'd1', 'acme-bot', '2026-11-20T00:02:00Z'), \
                 (80, 'acme', 80, 'commit', 'd2', 'acme-bot', '2026-11-20T00:03:00Z')",
                [],
            )?;
            tx.execute(
                "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) VALUES \
                 (51, 'acme', 51, 1, ?1, 'acme-bot', '2026-11-20T00:02:00Z'), \
                 (80, 'acme', 80, 1, ?2, 'acme-bot', '2026-11-20T00:03:00Z')",
                params!["a".repeat(40), "b".repeat(40)],
            )?;
            // The hub records each revision's event in the default ledger
            // (ORG-EVENT-DEFAULT), so acme's bundle does not carry it.
            for (id, identity) in [(51, "a".repeat(40)), (80, "b".repeat(40))] {
                ledger::append(
                    tx,
                    EventInput::new(
                        "default",
                        "agent.deliverable.revised",
                        json!({ "org_id": "acme", "deliverable_id": id, "task_id": id, "revision_id": id,
                                "rev_no": 1, "kind": "commit", "identity": identity }),
                    )
                    .by("system"),
                )?;
            }
            ledger::append(tx, EventInput::new("acme", "evidence.attestation", json!({ "task_id": 51 })))?;
            ledger::append(tx, EventInput::new("acme", "evidence.attestation", json!({ "task_id": 80 })))?;

            let s = compute_org_window_checkpoint(
                tx,
                "acme",
                "2026-11-01T00:00:00Z",
                "2099-12-31T23:59:59Z",
                None,
            )?;
            let cp = Checkpoint {
                checkpoint_id: "cp-acme-dense".into(),
                class: CheckpointClass::Org,
                org_id: Some("acme".into()),
                seq: None,
                hash: None,
                window: Some(s.window),
                global_from_hash: Some(s.global_from_hash),
                global_head_hash: Some(s.global_head_hash),
                org_row_count: Some(s.org_row_count),
                org_chain_hash: Some(s.org_chain_hash),
                key_id: FIXTURE_KEY_ID.into(),
                signed_at: "2026-11-25T12:00:00Z".into(),
            };
            let d = checkpoint_write(tx, &cp, "2026-11-25T12:00:00Z")?;
            checkpoint_attach(tx, &cp.checkpoint_id, &sign_hex_digest(&sk, &d))?;
            Ok(cp.checkpoint_id)
        })
        .unwrap();

    let out = tempdir().unwrap();
    let dir = out.path().join("acme_dense");
    db.read(|c| export_bundle(c, &dir, &export_opts(&cp_id))).unwrap();
    sign_bundle_offline(&dir, &sk);

    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "dense org bundle failed verify: {v:?}");

    let arts: Vec<ArtifactIndexEntry> =
        serde_json::from_slice(&std::fs::read(dir.join("artifacts/index.json")).unwrap()).unwrap();
    assert_eq!(arts.len(), 2);
    assert_eq!(arts[0].id, "deliverable:1");
    assert_eq!(arts[0].task_id, 1);
    assert_eq!(arts[1].id, "deliverable:2");
    assert_eq!(arts[1].task_id, 2);
    // ADV-4: acme's bundle carries none of the default ledger's deliverable
    // rows, so its revision ids are acme's own ordinals, not hub-wide ids.
    assert_eq!(arts.iter().map(|a| a.revision_id).collect::<Vec<_>>(), vec![1, 2]);

    let pol: Vec<PolicyRevisionRecord> =
        serde_json::from_slice(&std::fs::read(dir.join("policy/revisions.json")).unwrap()).unwrap();
    assert!(pol.is_empty(), "uncited hub policy revisions must not appear in org bundle");
}

/// Hardening tests: symlinks (hashed file symlinked outside bundle, self-pointing
/// directory symlink loop) and oversized files are refused immediately (exit 1).
#[test]
fn verifier_refuses_symlinks_loops_and_oversized_files() {
    let trust = fixture_trust();

    // 1. Oversized file refused by byte cap (exit 1, `file_too_large`).
    let v_big = verify_bundle_dir_with_limits(&fixtures_root().join("good_hub"), &trust, 64, 1024).unwrap();
    assert_eq!(v_big.exit_code, 1);
    assert_eq!(v_big.reason.as_deref(), Some("file_too_large"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // 2. Hashed file symlinked outside the bundle -> REFUSED (`symlink_not_allowed`).
        let tmp = tempdir().unwrap();
        let outside = tmp.path().join("outside_withheld.json");
        let bundle = tmp.path().join("bundle");
        copy_dir_recursive(&fixtures_root().join("good_hub"), &bundle);
        std::fs::copy(bundle.join("withheld.json"), &outside).unwrap();
        std::fs::remove_file(bundle.join("withheld.json")).unwrap();
        symlink(&outside, bundle.join("withheld.json")).unwrap();

        let v = verify_bundle_dir(&bundle, &trust).unwrap();
        assert_eq!(v.exit_code, 1, "symlinked hashed file must refuse: {v:?}");
        assert_eq!(v.reason.as_deref(), Some("symlink_not_allowed"));

        // 3. Self-pointing directory symlink (`loop -> .`) -> terminates immediately and REFUSES.
        let tmp_loop = tempdir().unwrap();
        let bundle_loop = tmp_loop.path().join("bundle");
        copy_dir_recursive(&fixtures_root().join("good_hub"), &bundle_loop);
        symlink(".", bundle_loop.join("loop")).unwrap();

        let v_loop = verify_bundle_dir(&bundle_loop, &trust).unwrap();
        assert_eq!(v_loop.exit_code, 1, "self-pointing dir symlink must refuse: {v_loop:?}");
        assert_eq!(v_loop.reason.as_deref(), Some("symlink_not_allowed"));
    }
}

/// Kills the four mutations reported surviving in review:
/// - V11: foreign `org_id` in an `org` bundle
/// - V12: global `seq` leaked into an `org` bundle
/// - V16: tampered `org_chain_hash` in a signed `org` checkpoint
/// - V18: path traversal (`../`) in `manifest.files`
#[test]
fn mutations_v11_v12_v16_v18_are_all_refused() {
    let trust = fixture_trust();
    let (sk, _) = signing_key(FIXTURE_KEY_SEED);

    // V11: foreign `org_id` in an `org` bundle (even with valid recomputed hash and re-signed checkpoint).
    {
        let tmp = tempdir().unwrap();
        copy_dir_recursive(&fixtures_root().join("good_org"), tmp.path());
        let ev_path = tmp.path().join("ledger/events.jsonl");
        let mut evs: Vec<BundleLedgerEvent> = std::fs::read_to_string(&ev_path)
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        evs[0].org_id = "foreign-org".into();
        evs[0].entry_hash = Some(compute_entry_hash_v2(
            evs[0].prev_hash.as_deref(),
            &evs[0].ulid,
            &evs[0].channel,
            &evs[0].payload,
            evs[0].originator.as_deref(),
            evs[0].episode_id.as_deref(),
            evs[0].causal_parent_id.as_deref(),
            &evs[0].created_at,
            evs[0].dedupe_key.as_deref(),
            &evs[0].org_id,
        ));
        let mut folded = String::new();
        let mut buf = Vec::new();
        for ev in &evs {
            folded = org_chain_fold(&folded, ev.entry_hash.as_deref().unwrap());
            buf.extend_from_slice(&to_canonical_bytes(ev).unwrap());
            buf.push(b'\n');
        }
        std::fs::write(&ev_path, buf).unwrap();
        let cp_path = tmp.path().join("ledger/checkpoint.json");
        let mut cp_file: BundleCheckpointFile =
            serde_json::from_slice(&std::fs::read(&cp_path).unwrap()).unwrap();
        cp_file.checkpoint.org_chain_hash = Some(folded);
        std::fs::write(&cp_path, to_canonical_bytes(&cp_file).unwrap()).unwrap();
        remanifest_and_resign(tmp.path(), &sk, true);

        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_eq!(v.exit_code, 1, "V11 foreign org_id must refuse: {v:?}");
        assert_eq!(v.reason.as_deref(), Some("org_scope_violation"));
    }

    // V12: global `seq` leaked into an `org` bundle.
    {
        let tmp = tempdir().unwrap();
        copy_dir_recursive(&fixtures_root().join("good_org"), tmp.path());
        let ev_path = tmp.path().join("ledger/events.jsonl");
        let mut evs: Vec<BundleLedgerEvent> = std::fs::read_to_string(&ev_path)
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        evs[0].seq = Some(42);
        let mut buf = Vec::new();
        for ev in &evs {
            buf.extend_from_slice(&to_canonical_bytes(ev).unwrap());
            buf.push(b'\n');
        }
        std::fs::write(&ev_path, buf).unwrap();
        remanifest_and_resign(tmp.path(), &sk, false);

        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_eq!(v.exit_code, 1, "V12 global seq in org bundle must refuse: {v:?}");
        assert_eq!(v.reason.as_deref(), Some("org_scope_violation"));
    }

    // V16: tampered `org_chain_hash` in a signed `org` checkpoint (all rows valid, count matches).
    {
        let tmp = tempdir().unwrap();
        copy_dir_recursive(&fixtures_root().join("good_org"), tmp.path());
        let cp_path = tmp.path().join("ledger/checkpoint.json");
        let mut cp_file: BundleCheckpointFile =
            serde_json::from_slice(&std::fs::read(&cp_path).unwrap()).unwrap();
        cp_file.checkpoint.org_chain_hash = Some("0".repeat(64));
        std::fs::write(&cp_path, to_canonical_bytes(&cp_file).unwrap()).unwrap();
        remanifest_and_resign(tmp.path(), &sk, true);

        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_eq!(v.exit_code, 1, "V16 tampered org_chain_hash must refuse: {v:?}");
        assert_eq!(v.reason.as_deref(), Some("org_chain_hash_mismatch"));
    }

    // V18: path traversal (`../escape.txt`) listed in `manifest.files`.
    {
        let tmp = tempdir().unwrap();
        let bundle = tmp.path().join("bundle");
        copy_dir_recursive(&fixtures_root().join("good_hub"), &bundle);
        let escape = tmp.path().join("escape.txt");
        std::fs::write(&escape, b"outside").unwrap();
        let manifest_path = bundle.join("manifest.json");
        let mut manifest: BundleManifest =
            serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
        manifest.files.insert("../escape.txt".into(), sha256_hex(b"outside"));
        manifest.digest = manifest.recompute_digest().unwrap();
        std::fs::write(&manifest_path, to_canonical_bytes(&manifest).unwrap()).unwrap();
        sign_bundle_offline(&bundle, &sk);

        let v = verify_bundle_dir(&bundle, &trust).unwrap();
        assert_eq!(v.exit_code, 1, "V18 path traversal must refuse: {v:?}");
        assert_eq!(v.reason.as_deref(), Some("invalid_manifest_path"));
    }
}

// ---------------------------------------------------------------------------
// Fix round on #2716 S3b+S3c (reviews A and B at 1177b19d)
// ---------------------------------------------------------------------------

fn read_events(dir: &Path) -> Vec<BundleLedgerEvent> {
    std::fs::read_to_string(dir.join("ledger/events.jsonl"))
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn write_events(dir: &Path, evs: &[BundleLedgerEvent]) {
    let mut out = Vec::new();
    for ev in evs {
        out.extend_from_slice(&to_canonical_bytes(ev).unwrap());
        out.push(b'\n');
    }
    std::fs::write(dir.join("ledger/events.jsonl"), out).unwrap();
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> T {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn write_json<T: serde::Serialize>(path: &Path, v: &T) {
    std::fs::write(path, to_canonical_bytes(v).unwrap()).unwrap();
}

fn make_stub(ev: &mut BundleLedgerEvent, class: &str) {
    ev.channel = REDACTED_CHANNEL.into();
    ev.payload = String::new();
    ev.originator = None;
    ev.episode_id = None;
    ev.causal_parent_id = None;
    ev.dedupe_key = None;
    ev.redacted = true;
    ev.redacted_class = Some(class.into());
}

/// Add `n` to `withheld.json` class `class` and the manifest's
/// `withheld_total` (the caller re-manifests afterwards).
fn bump_withheld(dir: &Path, class: &str, n: u64) {
    let wp = dir.join("withheld.json");
    let mut w: WithheldReport = read_json(&wp);
    w.record(class, n);
    write_json(&wp, &w);
    let mp = dir.join("manifest.json");
    let mut m: BundleManifest = read_json(&mp);
    m.counts.withheld_total = w.total;
    write_json(&mp, &m);
}

/// Edit `manifest.json` in place, recompute its digest and re-sign.
fn edit_manifest(dir: &Path, sk: &SigningKey, f: impl FnOnce(&mut BundleManifest)) {
    let mp = dir.join("manifest.json");
    let mut m: BundleManifest = read_json(&mp);
    f(&mut m);
    m.digest = m.recompute_digest().unwrap();
    write_json(&mp, &m);
    sign_bundle_offline(dir, sk);
}

fn edit_receipt(dir: &Path, id: i64, f: impl FnOnce(&mut ApprovalReceipt)) {
    let p = dir.join(format!("approvals/{id}.json"));
    let mut r: ApprovalReceipt = read_json(&p);
    f(&mut r);
    r.receipt_id = r.compute_receipt_id().unwrap();
    write_json(&p, &r);
}

fn good_copy(name: &str) -> tempfile::TempDir {
    let tmp = tempdir().unwrap();
    copy_dir_recursive(&fixtures_root().join(name), tmp.path());
    tmp
}

fn export_signed(db: &Db, cp: &str, dir: &Path, sk: &SigningKey) {
    db.read(|c| export_bundle(c, dir, &export_opts(cp))).unwrap();
    sign_bundle_offline(dir, sk);
}

fn assert_refused(v: &ua_store::evidence_bundle::BundleVerdict, reason: &str) {
    assert_eq!(v.exit_code, 1, "expected refusal {reason}, got {v:?}");
    assert_eq!(v.reason.as_deref(), Some(reason), "{v:?}");
}

/// Blocker 2 (A-B2, B-S1): a redaction stub is the exporter's assertion.
/// It must be counted in withheld.json under its class, `cross_org_events`
/// exists only in default-organization org bundles, a stub of a row the hub
/// bundle shows in clear is refused, and the verdict says receipts,
/// cross-links and SoD cover unredacted rows only. Pins mutations N09-N13.
#[test]
fn redaction_stubs_are_counted_scoped_cross_checked_and_reported() {
    let trust = fixture_trust();
    let (sk, _) = signing_key(FIXTURE_KEY_SEED);
    let note = "covers unredacted ledger rows only";
    let idx_of = |evs: &[BundleLedgerEvent], ch: &str| evs.iter().position(|e| e.channel == ch).unwrap();

    // S1: an ordinary row stubbed as private_records without a withheld count refuses.
    let tmp = good_copy("good_hub");
    let mut evs = read_events(tmp.path());
    let i = idx_of(&evs, "agent.task.created");
    make_stub(&mut evs[i], CLASS_PRIVATE_RECORDS);
    write_events(tmp.path(), &evs);
    remanifest_and_resign(tmp.path(), &sk, false);
    assert_refused(&verify_bundle_dir(tmp.path(), &trust).unwrap(), "withheld_count_mismatch");
    // Counted, it verifies, but the verdict says what a stub cannot prove.
    bump_withheld(tmp.path(), CLASS_PRIVATE_RECORDS, 1);
    remanifest_and_resign(tmp.path(), &sk, false);
    let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
    assert!(v.ok, "{v:?}");
    assert!(v.warnings.iter().any(|w| w.contains(note)), "{:?}", v.warnings);
    assert!(v.completeness.basis.contains(note));
    assert!(v.separation_of_duties.basis.contains(note));
    assert!(v.approvals.basis.contains(note));

    // S2: cross_org_events in a hub bundle refuses, even when counted.
    let tmp = good_copy("good_hub");
    let mut evs = read_events(tmp.path());
    let i = idx_of(&evs, "agent.task.created");
    make_stub(&mut evs[i], CLASS_CROSS_ORG_EVENTS);
    write_events(tmp.path(), &evs);
    bump_withheld(tmp.path(), CLASS_CROSS_ORG_EVENTS, 1);
    remanifest_and_resign(tmp.path(), &sk, false);
    assert_refused(&verify_bundle_dir(tmp.path(), &trust).unwrap(), "invalid_redacted_event");

    // S3: an evidence row whose event is stubbed no longer matches the rebuilt rows.
    let tmp = good_copy("good_hub");
    let mut evs = read_events(tmp.path());
    let i = idx_of(&evs, "agent.deliverable.revised");
    make_stub(&mut evs[i], CLASS_PRIVATE_MESSAGES);
    write_events(tmp.path(), &evs);
    bump_withheld(tmp.path(), CLASS_PRIVATE_MESSAGES, 1);
    remanifest_and_resign(tmp.path(), &sk, false);
    assert_refused(&verify_bundle_dir(tmp.path(), &trust).unwrap(), "evidence_row_mismatch");

    // S4: stubbing the approval and dropping its receipt is the documented
    // limit of the stub form: it verifies, and the verdict says the approval
    // claims cover unredacted rows only (follow-up: commit H(payload)).
    let tmp = good_copy("good_hub");
    let mut evs = read_events(tmp.path());
    let i = idx_of(&evs, "agent.approval.resolved");
    let ulid = evs[i].ulid.clone();
    make_stub(&mut evs[i], CLASS_PRIVATE_RECORDS);
    write_events(tmp.path(), &evs);
    std::fs::remove_file(tmp.path().join("approvals/10.json")).unwrap();
    let ap = tmp.path().join("artifacts/index.json");
    let mut arts: Vec<ArtifactIndexEntry> = read_json(&ap);
    // The release event stays in clear: its approval is now not in the bundle.
    arts[0].release_status = "release_not_in_bundle".into();
    arts[0].approval_id = None;
    write_json(&ap, &arts);
    let rows_path = tmp.path().join("evidence/rows.jsonl");
    let kept: Vec<String> = std::fs::read_to_string(&rows_path)
        .unwrap()
        .lines()
        .filter(|l| !l.contains(&ulid))
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(&rows_path, kept.concat()).unwrap();
    {
        let mut m: BundleManifest = read_json(&tmp.path().join("manifest.json"));
        m.files.remove("approvals/10.json");
        write_json(&tmp.path().join("manifest.json"), &m);
    }
    bump_withheld(tmp.path(), CLASS_PRIVATE_RECORDS, 1);
    remanifest_and_resign(tmp.path(), &sk, false);
    let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
    assert!(v.ok, "{v:?}");
    assert_eq!(v.redacted_events.count, 1);
    assert!(v.approvals.basis.contains(note), "{:?}", v.approvals);
    assert!(v.warnings.iter().any(|w| w.contains(note)));

    // N09: a stub that keeps its payload refuses.
    let tmp = good_copy("good_hub");
    let mut evs = read_events(tmp.path());
    let i = idx_of(&evs, "agent.task.created");
    make_stub(&mut evs[i], CLASS_PRIVATE_RECORDS);
    evs[i].payload = "{\"kept\":true}".into();
    write_events(tmp.path(), &evs);
    bump_withheld(tmp.path(), CLASS_PRIVATE_RECORDS, 1);
    remanifest_and_resign(tmp.path(), &sk, false);
    assert_refused(&verify_bundle_dir(tmp.path(), &trust).unwrap(), "invalid_redacted_event");

    // N10: an unknown redacted_class refuses.
    let tmp = good_copy("good_hub");
    let mut evs = read_events(tmp.path());
    let i = idx_of(&evs, "agent.task.created");
    make_stub(&mut evs[i], "bogus_class");
    write_events(tmp.path(), &evs);
    bump_withheld(tmp.path(), "bogus_class", 1);
    remanifest_and_resign(tmp.path(), &sk, false);
    assert_refused(&verify_bundle_dir(tmp.path(), &trust).unwrap(), "invalid_redacted_event");

    // N11: manifest counts.redacted_events must equal the stubs.
    let tmp = good_copy("good_org");
    edit_manifest(tmp.path(), &sk, |m| m.counts.redacted_events += 1);
    assert_refused(&verify_bundle_dir(tmp.path(), &trust).unwrap(), "count_mismatch");

    // N12: an unredacted row must not carry redacted_class.
    let tmp = good_copy("good_hub");
    let mut evs = read_events(tmp.path());
    evs[0].redacted_class = Some(CLASS_PRIVATE_RECORDS.into());
    write_events(tmp.path(), &evs);
    remanifest_and_resign(tmp.path(), &sk, false);
    assert_refused(&verify_bundle_dir(tmp.path(), &trust).unwrap(), "invalid_redacted_event");

    // N13: a stub's entry_hash must be 64 hex characters.
    let tmp = good_copy("good_org");
    let mut evs = read_events(tmp.path());
    make_stub(&mut evs[0], CLASS_PRIVATE_RECORDS);
    evs[0].entry_hash = Some("zz".into());
    write_events(tmp.path(), &evs);
    bump_withheld(tmp.path(), CLASS_PRIVATE_RECORDS, 1);
    remanifest_and_resign(tmp.path(), &sk, false);
    assert_refused(&verify_bundle_dir(tmp.path(), &trust).unwrap(), "invalid_redacted_event");

    // B-S1: an org bundle stub of a row the verified hub bundle shows in clear
    // on a non-restricted channel is refused under --hub-bundle.
    let tmp = good_copy("good_org");
    let mut evs = read_events(tmp.path());
    let i = idx_of(&evs, "agent.task.completed");
    make_stub(&mut evs[i], CLASS_PRIVATE_RECORDS);
    write_events(tmp.path(), &evs);
    bump_withheld(tmp.path(), CLASS_PRIVATE_RECORDS, 1);
    remanifest_and_resign(tmp.path(), &sk, false);
    let alone = verify_bundle_dir(tmp.path(), &trust).unwrap();
    assert!(alone.ok, "{alone:?}");
    assert!(alone.warnings.iter().any(|w| w.contains(note)));
    let hub_cc = load_verified_hub_cross_check(&fixtures_root().join("good_hub"), &trust).unwrap().unwrap();
    let mut cc_trust = trust.clone();
    cc_trust.hub_cross_check = Some(hub_cc);
    assert_refused(&verify_bundle_dir(tmp.path(), &cc_trust).unwrap(), "unjustified_redaction");
}

/// Blocker 3 (B-B1): every field the hash-verified `agent.approval.resolved`
/// event records binds the receipt, and the verifier picks the policy in force.
#[test]
fn receipts_bind_every_field_to_the_hash_verified_approval_event() {
    let trust = fixture_trust();
    let (sk, _) = signing_key(FIXTURE_KEY_SEED);
    let base = verify_bundle_dir(&fixtures_root().join("good_hub"), &trust).unwrap();
    assert!(base.ok);
    assert_eq!(base.approvals.status, ClaimStatus::Verified);
    // Same fixture, same reason as above: no recorded pair, so check 7 reports
    // the comparison as not made rather than verified.
    assert_eq!(base.separation_of_duties.status, ClaimStatus::HubAsserted);

    type Mutation = (&'static str, Box<dyn Fn(&mut ApprovalReceipt)>);
    let cases: Vec<(Mutation, &str)> = vec![
        (("tool", Box::new(|r| r.tool = "harmless_tool".into())), "receipt_event_mismatch"),
        (("decision", Box::new(|r| r.decision = "denied".into())), "receipt_event_mismatch"),
        (
            ("resolver label", Box::new(|r| r.resolver.label = "forged-resolver".into())),
            "receipt_event_mismatch",
        ),
        (("transport", Box::new(|r| r.resolver.transport = Some("slack".into()))), "receipt_event_mismatch"),
        (
            ("expires_at", Box::new(|r| r.expires_at = Some("2030-01-01T00:00:00Z".into()))),
            "receipt_event_mismatch",
        ),
        (
            ("requester label", Box::new(|r| r.requester.label = "someone-else".into())),
            "receipt_event_mismatch",
        ),
        (("resolver_is_requester", Box::new(|r| r.resolver_is_requester = true)), "receipt_event_mismatch"),
        (
            ("decided_at after", Box::new(|r| r.decided_at = "2099-01-01T00:00:00Z".into())),
            "receipt_decided_at_out_of_range",
        ),
        (
            ("decided_at before request", Box::new(|r| r.decided_at = "2001-01-01T00:00:00Z".into())),
            "receipt_decided_at_out_of_range",
        ),
        (
            ("decided_at not RFC 3339", Box::new(|r| r.decided_at = "!".into())),
            "receipt_decided_at_out_of_range",
        ),
        (
            (
                "no policy cited",
                Box::new(|r| {
                    r.policy_revision = None;
                    r.policy_digest = None;
                }),
            ),
            "receipt_policy_mismatch",
        ),
        (("other policy cited", Box::new(|r| r.policy_revision = Some(2))), "receipt_policy_mismatch"),
    ];
    for ((name, f), reason) in cases {
        let tmp = good_copy("good_hub");
        edit_receipt(tmp.path(), 10, |r| f(r));
        remanifest_and_resign(tmp.path(), &sk, false);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_eq!(v.exit_code, 1, "{name}: {v:?}");
        assert_eq!(v.reason.as_deref(), Some(reason), "{name}: {v:?}");
    }
}

/// A minimal default-organization release: task 42, deliverable 1 rev 1,
/// approval 10 (requested by `requester`, resolved by `resolver`), its
/// requested/resolved events, and a signed hub checkpoint at the head.
struct ReleaseSeed {
    policy: Option<Value>,
    config_event: bool,
    requester: &'static str,
    resolver: &'static str,
    /// A second policy revision (with its config event) created after the
    /// first and before the approval.
    second_policy: bool,
    /// `(decision, resolver)` resolutions after the request; empty means one
    /// approve by `resolver`. The release event follows the first approve.
    resolutions: &'static [(&'static str, &'static str)],
}

fn seed_release_hub(db: &Db, sk: &SigningKey, pk: &str, seed: &ReleaseSeed) -> String {
    let payload_obj = json!({ "deliverable_id": 1, "revision": 1, "destination": "release/report.md" });
    let canon = ua_core::canonical::to_string(&payload_obj);
    let digest = sha256_hex(canon.as_bytes());
    let artifact_sha = "e".repeat(64);
    db.write(|tx| {
        key_add(tx, FIXTURE_KEY_ID, pk, "2026-11-20T00:00:00Z", None)?;
        if let Some(doc) = &seed.policy {
            let doc_canon = ua_core::canonical::to_string(doc);
            let doc_sha = sha256_hex(doc_canon.as_bytes());
            tx.execute(
                "INSERT INTO config_revisions (kind, revision, action, actor, document, document_sha256, raw_sha256, created_at) \
                 VALUES ('policy', 1, 'commit', 'operator', ?1, ?2, ?2, '2026-11-20T00:01:00Z')",
                params![doc_canon, doc_sha],
            )?;
            if seed.config_event {
                append_legacy_actor_row(
                    tx,
                    "default",
                    "agent.config.revision",
                    &json!({ "schema": 1, "kind": "policy", "revision": 1, "action": "commit",
                             "actor": "operator", "document_sha256": doc_sha, "raw_sha256": doc_sha,
                             "approval_id": null, "diff": "" }),
                    "operator",
                );
            }
        }
        if seed.second_policy {
            let doc = json!({ "version": 2, "rules": [{ "tool": "deliverable_release", "action": "require_approval" }] });
            let doc_canon = ua_core::canonical::to_string(&doc);
            let doc_sha = sha256_hex(doc_canon.as_bytes());
            tx.execute(
                "INSERT INTO config_revisions (kind, revision, action, actor, document, document_sha256, raw_sha256, created_at) \
                 VALUES ('policy', 2, 'commit', 'operator', ?1, ?2, ?2, '2026-11-20T00:04:30Z')",
                params![doc_canon, doc_sha],
            )?;
            append_legacy_actor_row(
                tx,
                "default",
                "agent.config.revision",
                &json!({ "schema": 1, "kind": "policy", "revision": 2, "action": "commit",
                         "actor": "operator", "document_sha256": doc_sha, "raw_sha256": doc_sha,
                         "approval_id": null, "diff": "" }),
                "operator",
            );
        }
        tx.execute(
            "INSERT INTO tasks (id, org_id, title, created_at) VALUES (42, 'default', 'Report', '2026-11-20T00:02:00Z')",
            [],
        )?;
        tx.execute(
            "INSERT INTO dispatch_runs (run_id, task_id, attempt, created_at) VALUES ('run-9', 42, 1, '2026-11-20T00:02:00Z')",
            [],
        )?;
        tx.execute(
            "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
             VALUES (1, 'default', 42, 'file', 'Report', 'builder-1', '2026-11-20T00:03:00Z')",
            [],
        )?;
        tx.execute(
            "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
             VALUES (1, 'default', 1, 1, ?1, 'builder-1', '2026-11-20T00:03:00Z')",
            [&artifact_sha],
        )?;
        // `run_id` on a release approval matches no hub writer (the hub links
        // `approvals.run_id` only for a consumed dispatch approval); it is
        // here to exercise the receipt-run cross-check, a defence in depth.
        tx.execute(
            "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, resolved_transport, created_at, updated_at, resolved_at, run_id) \
             VALUES (10, 'default', 'deliverable_release', ?1, ?2, 'approved', ?3, 'ui', '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z', 'run-9')",
            params![canon, seed.requester, seed.resolver],
        )?;
        tx.execute(
            "INSERT INTO deliverable_releases (approval_id, revision_id, org_id, requester, approver, destination, root_identity, staging_id, workflow_revision, ownership_generation) \
             VALUES (10, 1, 'default', ?1, ?2, 'release/report.md', 'root', 'stage', 1, 1)",
            params![seed.requester, seed.resolver],
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.deliverable.revised",
                json!({ "org_id": "default", "task_id": 42, "deliverable_id": 1, "kind": "file",
                        "revision_id": 1, "rev_no": 1, "identity": artifact_sha }),
            )
            .by(seed.requester),
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.approval.requested",
                json!({ "approval_id": 10, "tool": "deliverable_release", "requested_by": seed.requester,
                        "payload_sha256": digest }),
            )
            .by(seed.requester),
        )?;
        let default_res = [("approve", seed.resolver)];
        let resolutions: &[(&str, &str)] = if seed.resolutions.is_empty() { &default_res } else { seed.resolutions };
        let mut released = false;
        for (decision, by) in resolutions {
            let mut ev = json!({ "approval_id": 10, "tool": "deliverable_release", "decision": decision,
                                 "resolved_by": by, "transport": "ui", "payload_sha256": digest });
            if *decision == "approve" {
                ev["expires_at"] = json!("2026-11-21T00:05:00Z");
            }
            ledger::append(tx, EventInput::new("default", "agent.approval.resolved", ev).by(*by))?;
            if *decision == "approve" && !released {
                released = true;
                ledger::append(
                    tx,
                    EventInput::new(
                        "default",
                        "agent.deliverable.released",
                        json!({ "task_id": 42, "deliverable_id": 1, "revision_id": 1, "sha256": artifact_sha,
                                "approval_id": 10, "approver": by, "destination": "release/report.md",
                                "root_identity": "root" }),
                    )
                    .by(seed.requester),
                )?;
            }
        }
        write_hub_cp_at_head(tx, "cp-release", sk, FIXTURE_KEY_ID)
    })
    .unwrap()
}

/// S-NEW-1 and B-S8: self-approval is refused whatever the policy says (a
/// real-format policy has no SoD key); SoD is hub-asserted when the policy is
/// not bound to its ledger event; a hub with no policy revision exports and
/// verifies with the link reported as absent; N16 is pinned.
#[test]
fn self_approval_is_refused_whatever_the_policy_says() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let real_policy =
        json!({ "version": 1, "rules": [{ "tool": "deliverable_release", "action": "require_approval" }] });

    // Self-approval under the hub's own policy format -> refused.
    let (_d, db) = open_test_db();
    let cp = seed_release_hub(
        &db,
        &sk,
        &pk,
        &ReleaseSeed {
            policy: Some(real_policy.clone()),
            config_event: true,
            requester: "operator",
            resolver: "operator",
            second_policy: false,
            resolutions: &[],
        },
    );
    let out = tempdir().unwrap();
    export_signed(&db, &cp, &out.path().join("b"), &sk);
    let v = verify_bundle_dir(&out.path().join("b"), &trust).unwrap();
    assert_refused(&v, "receipt_sod_violation");
    assert_eq!(v.separation_of_duties.status, ClaimStatus::Refused);

    // Honest approval, policy bound -> SoD verified; artifact bound -> verified.
    let (_d, db) = open_test_db();
    let cp = seed_release_hub(
        &db,
        &sk,
        &pk,
        &ReleaseSeed {
            policy: Some(real_policy.clone()),
            config_event: true,
            requester: "builder-1",
            resolver: "operator",
            second_policy: false,
            resolutions: &[],
        },
    );
    export_signed(&db, &cp, &out.path().join("c"), &sk);
    let v = verify_bundle_dir(&out.path().join("c"), &trust).unwrap();
    assert!(v.ok, "{v:?}");
    // The seeded resolution records labels only, so the pair comparison cannot
    // be made and the claim is hub-asserted; the self-approval refusal below is
    // driven by the labels and is unaffected.
    assert_eq!(v.separation_of_duties.status, ClaimStatus::HubAsserted, "{v:?}");

    // Honest approval, policy not bound to an agent.config.revision event ->
    // SoD hub-asserted, never verified. Only a pre-ledger revision has no
    // config event, so the ledger starts with an unhashed legacy prefix; a
    // bundle complete from genesis listing such a revision is refused (R8-2).
    let unbound_policy_hub = |legacy: bool| {
        let (d, db) = open_test_db();
        if legacy {
            db.write(|tx| {
                tx.execute(
                    "INSERT INTO event_log (ulid, channel, payload, originator, created_at, org_id, hash_v) \
                     VALUES ('01LEGPOL00000000000000001', 'agent.task.created', '{\"task_id\":1}', 'operator', \
                     '2026-10-01T00:00:00Z', 'default', 1)",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        }
        let cp = seed_release_hub(
            &db,
            &sk,
            &pk,
            &ReleaseSeed {
                policy: Some(real_policy.clone()),
                config_event: false,
                requester: "builder-1",
                resolver: "operator",
                second_policy: false,
                resolutions: &[],
            },
        );
        (d, db, cp)
    };
    let (_d, db, cp) = unbound_policy_hub(true);
    export_signed(&db, &cp, &out.path().join("d"), &sk);
    let v = verify_bundle_dir(&out.path().join("d"), &trust).unwrap();
    assert!(v.ok, "{v:?}");
    assert_eq!(v.separation_of_duties.status, ClaimStatus::HubAsserted, "{v:?}");
    assert!(v.separation_of_duties.basis.contains("agent.config.revision"));
    let (_d, db, cp) = unbound_policy_hub(false);
    export_signed(&db, &cp, &out.path().join("d2"), &sk);
    assert_refused(&verify_bundle_dir(&out.path().join("d2"), &trust).unwrap(), "policy_revision_unbound");

    // B-S8: no policy revision at all -> exports and verifies; the receipt and
    // artifact carry no policy link, which the verifier accepts because none
    // was in force.
    let (_d, db) = open_test_db();
    let cp = seed_release_hub(
        &db,
        &sk,
        &pk,
        &ReleaseSeed {
            policy: None,
            config_event: false,
            requester: "builder-1",
            resolver: "operator",
            second_policy: false,
            resolutions: &[],
        },
    );
    let dir = out.path().join("e");
    export_signed(&db, &cp, &dir, &sk);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    let arts: Vec<ArtifactIndexEntry> = read_json(&dir.join("artifacts/index.json"));
    assert_eq!(arts[0].release_status, "released");
    assert_eq!(arts[0].policy_revision, None);
    let rec: ApprovalReceipt = read_json(&dir.join("approvals/10.json"));
    assert_eq!(rec.policy_revision, None);

    // N16: sod_tools claimed without its document refuses.
    let tmp = good_copy("good_hub");
    let pp = tmp.path().join("policy/revisions.json");
    let mut revs: Vec<PolicyRevisionRecord> = read_json(&pp);
    let pol = revs.iter_mut().find(|r| r.kind == "policy").unwrap();
    assert!(!pol.sod_tools.is_empty());
    pol.document = None;
    write_json(&pp, &revs);
    remanifest_and_resign(tmp.path(), &sk, false);
    assert_refused(&verify_bundle_dir(tmp.path(), &fixture_trust()).unwrap(), "policy_sod_unverifiable");
}

/// The verified `(kind, id)` pair written on an approval event. `Absent`
/// leaves the keys out (a caller whose credential names no principal), `Null`
/// writes both keys as JSON `null` (another organization's pair in a `hub`
/// ledger), and `Of` writes a pair. A bundle's own rows always carry one.
#[derive(Clone, Copy)]
enum PairSeed {
    Absent,
    Null,
    Of(&'static str, &'static str),
}

impl PairSeed {
    fn write(self, payload: &mut Value, side: &str) {
        let obj = payload.as_object_mut().unwrap();
        let (kind, id) = match self {
            Self::Absent => return,
            Self::Null => (Value::Null, Value::Null),
            Self::Of(kind, id) => (Value::String(kind.into()), Value::String(id.into())),
        };
        obj.insert(format!("{side}_kind"), kind);
        obj.insert(format!("{side}_id"), id);
    }
}

/// A hub bundle with one approve whose `agent.approval.requested` and
/// `.resolved` events carry the given verified pairs, mirrored by an
/// `approvals` row so check 8a (every resolution has a receipt) passes.
/// `bound_policy` writes the policy's `agent.config.revision` event; without
/// it the revision is unbound, which a bundle complete from genesis accepts
/// only behind an unhashed legacy prefix (the shape
/// `self_approval_is_refused_whatever_the_policy_says` uses).
#[allow(clippy::too_many_arguments)]
fn seed_pair_hub(
    db: &Db,
    sk: &SigningKey,
    pk: &str,
    requester: Option<&'static str>,
    resolver: Option<&'static str>,
    requested_pair: PairSeed,
    resolved_pair: PairSeed,
    bound_policy: bool,
) -> String {
    seed_pair_hub_in_org(
        db,
        sk,
        pk,
        "default",
        requester,
        resolver,
        requested_pair,
        resolved_pair,
        bound_policy,
    )
}

/// [`seed_pair_hub`] in organization `org`. Another organization's approval is
/// written with `null` labels, `null` pairs and the neutral originator, which is
/// exactly what `approvals::ledger_label` / `ledger_originator` do, and is the
/// shape a `hub` bundle exports with a `[redacted-label]` placeholder receipt.
#[allow(clippy::too_many_arguments)]
fn seed_pair_hub_in_org(
    db: &Db,
    sk: &SigningKey,
    pk: &str,
    org: &'static str,
    requester: Option<&'static str>,
    resolver: Option<&'static str>,
    requested_pair: PairSeed,
    resolved_pair: PairSeed,
    bound_policy: bool,
) -> String {
    let payload_obj = json!({ "deliverable_id": 1, "revision": 1, "destination": "release/report.md" });
    let canon = ua_core::canonical::to_string(&payload_obj);
    let digest = sha256_hex(canon.as_bytes());
    let doc =
        json!({ "version": 1, "rules": [{ "tool": "deliverable_release", "action": "require_approval" }] });
    let doc_canon = ua_core::canonical::to_string(&doc);
    let doc_sha = sha256_hex(doc_canon.as_bytes());
    db.write(|tx| {
        if !bound_policy {
            tx.execute(
                "INSERT INTO event_log (ulid, channel, payload, originator, created_at, org_id, hash_v) \
                 VALUES ('01LEGPAIR0000000000000001', 'legacy.init', '{}', 'sys', \
                 '2026-10-01T00:00:00Z', 'default', 1)",
                [],
            )?;
        }
        key_add(tx, FIXTURE_KEY_ID, pk, "2026-11-20T00:00:00Z", None)?;
        tx.execute(
            "INSERT INTO config_revisions (kind, revision, action, actor, document, document_sha256, raw_sha256, created_at) \
             VALUES ('policy', 1, 'commit', 'operator', ?1, ?2, ?2, '2026-11-20T00:01:00Z')",
            params![doc_canon, doc_sha],
        )?;
        if bound_policy {
            append_legacy_actor_row(
                tx,
                "default",
                "agent.config.revision",
                &json!({ "schema": 1, "kind": "policy", "revision": 1, "action": "commit",
                         "actor": "operator", "document_sha256": doc_sha, "raw_sha256": doc_sha,
                         "approval_id": null, "diff": "" }),
                "operator",
            );
        }
        if org != "default" {
            tx.execute(
                "INSERT OR IGNORE INTO orgs (id, slug, display_name, created_at) \
                 VALUES (?1, ?1, ?1, '2026-11-20T00:00:00Z')",
                [org],
            )?;
        }
        tx.execute(
            "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, resolved_transport, created_at, updated_at, resolved_at) \
             VALUES (10, ?4, 'deliverable_release', ?1, ?2, 'approved', ?3, 'ui', \
             '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
            params![canon, requester, resolver, org],
        )?;
        let mut requested = json!({ "approval_id": 10, "tool": "deliverable_release",
                                    "requested_by": requester, "payload_sha256": digest });
        requested_pair.write(&mut requested, "requested_by");
        // Pre-migration ORG-EVENT-DEFAULT shape when `org != "default"`: the
        // approval row belongs to `org`, while its nulled ledger events sit in
        // `"default"` (`docs/org-approval-events.md` Case A).
        let event_org = if org != "default" && requester.is_none() && resolver.is_none() {
            "default"
        } else {
            org
        };
        ledger::append(
            tx,
            EventInput::new(event_org, "agent.approval.requested", requested)
                .by(requester.unwrap_or("system")),
        )?;
        let mut resolved = json!({ "approval_id": 10, "tool": "deliverable_release", "decision": "approve",
                                   "resolved_by": resolver, "transport": "ui",
                                   "payload_sha256": digest, "expires_at": "2026-11-21T00:05:00Z" });
        resolved_pair.write(&mut resolved, "resolved_by");
        ledger::append(
            tx,
            EventInput::new(event_org, "agent.approval.resolved", resolved)
                .by(resolver.unwrap_or("system")),
        )?;
        write_hub_cp_at_head(tx, "cp-pair", sk, FIXTURE_KEY_ID)
    })
    .unwrap()
}

/// One hub bundle with a single approve, verify it, and hand back the verdict.
fn pair_bundle(
    out: &std::path::Path,
    name: &str,
    requester: Option<&'static str>,
    resolver: Option<&'static str>,
    requested_pair: PairSeed,
    resolved_pair: PairSeed,
    bound_policy: bool,
) -> ua_store::evidence_bundle::BundleVerdict {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let cp = seed_pair_hub(&db, &sk, &pk, requester, resolver, requested_pair, resolved_pair, bound_policy);
    let dir = out.join(name);
    export_signed(&db, &cp, &dir, &sk);
    verify_bundle_dir(&dir, &trust).unwrap()
}

/// [`pair_bundle`] with the approval in another organization, which is the
/// shape that exports `null` labels, `null` pairs and a placeholder receipt.
#[allow(clippy::too_many_arguments)]
fn pair_bundle_in_org(
    out: &std::path::Path,
    name: &str,
    org: &'static str,
    requester: Option<&'static str>,
    resolver: Option<&'static str>,
    requested_pair: PairSeed,
    resolved_pair: PairSeed,
    bound_policy: bool,
) -> ua_store::evidence_bundle::BundleVerdict {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let cp = seed_pair_hub_in_org(
        &db,
        &sk,
        &pk,
        org,
        requester,
        resolver,
        requested_pair,
        resolved_pair,
        bound_policy,
    );
    let dir = out.join(name);
    export_signed(&db, &cp, &dir, &sk);
    verify_bundle_dir(&dir, &trust).unwrap()
}

/// Row 1: both pairs recorded and equal -> refused, whatever the labels say
/// (here the labels differ, so only the pair can decide).
#[test]
fn check_seven_refuses_equal_pairs_whatever_the_labels_say() {
    let out = tempdir().unwrap();
    let v = pair_bundle(
        out.path(),
        "equal-pair",
        Some("builder-1"),
        Some("operator"),
        PairSeed::Of("user", "principal-7"),
        PairSeed::Of("user", "principal-7"),
        true,
    );
    assert_refused(&v, "receipt_sod_violation");
    assert_eq!(v.separation_of_duties.status, ClaimStatus::Refused, "{v:?}");
    assert!(v.separation_of_duties.basis.contains("resolved by its requester"), "{v:?}");
}

/// Row 2: different pairs, both labels bound and the policy in force bound ->
/// verified, and the basis says the pair is what decided.
#[test]
fn check_seven_verifies_different_pairs_when_labels_and_policy_bind() {
    let out = tempdir().unwrap();
    let v = pair_bundle(
        out.path(),
        "differing-pair",
        Some("builder-1"),
        Some("operator"),
        PairSeed::Of("user", "principal-7"),
        PairSeed::Of("user", "principal-9"),
        true,
    );
    assert!(v.ok, "{v:?}");
    assert_eq!(v.separation_of_duties.status, ClaimStatus::Verified, "{v:?}");
    assert!(v.separation_of_duties.basis.contains("pairs differ"), "{v:?}");
}

/// Row 3a: different pairs but the policy in force is not bound -> the pair
/// comparison alone does not verify; the basis names the unbound policy.
#[test]
fn check_seven_reports_an_unbound_policy_as_hub_asserted() {
    let out = tempdir().unwrap();
    let v = pair_bundle(
        out.path(),
        "unbound-policy",
        Some("builder-1"),
        Some("operator"),
        PairSeed::Of("user", "principal-7"),
        PairSeed::Of("user", "principal-9"),
        false,
    );
    assert!(v.ok, "{v:?}");
    assert_eq!(v.separation_of_duties.status, ClaimStatus::HubAsserted, "{v:?}");
    assert!(v.separation_of_duties.basis.contains("policy in force not bound"), "{v:?}");
    assert!(v.separation_of_duties.basis.contains("agent.config.revision"), "{v:?}");
}

/// Row 3b: a LABEL unbound instead of the policy. A default-organization
/// bundle cannot carry one: the receipt's label becomes a placeholder, and the
/// exporter refuses that outside another organization's receipt. So this row
/// pins the refusal that makes the case unreachable here, and the reachable
/// version is the other-organization bundle (row 7), where the writer itself
/// nulls the labels.
#[test]
fn check_seven_needs_a_bound_label_and_a_default_org_bundle_cannot_supply_an_unbound_one() {
    let out = tempdir().unwrap();
    let v = pair_bundle(
        out.path(),
        "null-label-default-org",
        None,
        None,
        PairSeed::Of("user", "principal-7"),
        PairSeed::Of("user", "principal-9"),
        true,
    );
    assert_refused(&v, "receipt_label_placeholder");
}

/// Row 4: the pair is compared WHOLE. The same id under two kinds is two
/// principals, so this must not refuse - an id-only comparison would.
#[test]
fn check_seven_does_not_compare_an_id_without_its_kind() {
    let out = tempdir().unwrap();
    let v = pair_bundle(
        out.path(),
        "same-id-two-kinds",
        Some("builder-1"),
        Some("operator"),
        PairSeed::Of("agent", "01930000-0000-7000-8000-000000000001"),
        PairSeed::Of("node", "01930000-0000-7000-8000-000000000001"),
        true,
    );
    assert!(v.ok, "{v:?}");
    assert_eq!(
        v.separation_of_duties.status,
        ClaimStatus::Verified,
        "an agent id and a node id are different principals: {v:?}"
    );
}

/// Row 5: the pairs say two principals and the labels say one. The pair
/// decides, so it is not a violation - but equal labels on an approve point at
/// a hub defect (the self-approval guard compares labels), so the claim cannot
/// be verified and the disagreement is named.
#[test]
fn check_seven_reports_agreeing_labels_with_differing_pairs_as_hub_asserted() {
    let out = tempdir().unwrap();
    let v = pair_bundle(
        out.path(),
        "labels-agree-pairs-differ",
        Some("operator"),
        Some("operator"),
        PairSeed::Of("user", "principal-7"),
        PairSeed::Of("user", "principal-9"),
        true,
    );
    assert!(v.ok, "{v:?}");
    assert_eq!(v.separation_of_duties.status, ClaimStatus::HubAsserted, "{v:?}");
    assert!(v.separation_of_duties.basis.contains("the labels agree but the pairs"), "{v:?}");
}

/// Row 6: one side not recorded - an absent key, then JSON `null` - falls back
/// to the labels, never verifies, and names the side that is missing.
#[test]
fn check_seven_reports_a_missing_pair_as_not_recorded() {
    let out = tempdir().unwrap();
    let requester_pair = PairSeed::Of("user", "principal-7");
    let resolver_pair = PairSeed::Of("user", "principal-9");
    for (name, requested_pair, resolved_pair, side) in [
        ("resolver-absent", requester_pair, PairSeed::Absent, "resolver"),
        ("resolver-null", requester_pair, PairSeed::Null, "resolver"),
        ("requester-absent", PairSeed::Absent, resolver_pair, "requester"),
        ("requester-null", PairSeed::Null, resolver_pair, "requester"),
    ] {
        let v = pair_bundle(
            out.path(),
            name,
            Some("builder-1"),
            Some("operator"),
            requested_pair,
            resolved_pair,
            true,
        );
        assert!(v.ok, "{name}: {v:?}");
        assert_eq!(v.separation_of_duties.status, ClaimStatus::HubAsserted, "{name}: {v:?}");
        let phrase = format!("without a recorded {side} pair");
        assert!(v.separation_of_duties.basis.contains(&phrase), "{name}: {v:?}");
    }
}

/// Row 7: another organization's approval in a `hub` ledger carries BOTH pairs
/// as `null` and both labels as `null`. That is "this ledger does not carry it",
/// so check 7 reports both sides as not recorded rather than a comparison it
/// did not make.
#[test]
fn check_seven_reports_another_organizations_nulled_pairs_as_not_recorded() {
    let out = tempdir().unwrap();
    let v = pair_bundle_in_org(
        out.path(),
        "other-org-nulled",
        "acme",
        None,
        None,
        PairSeed::Null,
        PairSeed::Null,
        true,
    );
    assert!(v.ok, "{v:?}");
    assert_eq!(v.separation_of_duties.status, ClaimStatus::HubAsserted, "{v:?}");
    assert!(v.separation_of_duties.basis.contains("without a recorded resolver pair"), "{v:?}");
    assert!(v.separation_of_duties.basis.contains("without a recorded requester pair"), "{v:?}");
}

/// Row 8: no approve resolution in this bundle -> not applicable. The only row
/// is one that exports in clear, so no stub turns the claim partial.
#[test]
fn check_seven_is_not_applicable_without_an_approve() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust = BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk });
    let (_d, db, cp) =
        seed_hub_rows(&[("agent.token.issued", json!({ "agent": "builder-1", "token_id": 7 }))]);
    let out = tempdir().unwrap();
    let dir = out.path().join("no-approve");
    export_signed(&db, &cp, &dir, &sk);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    assert_eq!(v.redacted_events.count, 0, "{v:?}");
    assert_eq!(v.separation_of_duties.status, ClaimStatus::NotApplicable, "{v:?}");
    assert!(v.separation_of_duties.basis.contains("no approve resolution"), "{v:?}");
}

// --- #2889: receipts carry the principal pairs ----------------------------------------------------

use ua_store::evidence_bundle::{
    BUNDLE_FORMAT, BUNDLE_FORMAT_V1, BUNDLE_FORMAT_V3, COMPUTATION_DEFINITIONS_FILE,
    REQUESTED_ID_BY_APPROVAL_ID, REQUESTED_ID_BY_REF_ID, REQUESTER_PAIR_SOURCE_BUNDLE,
    REQUESTER_PAIR_SOURCE_LEDGER, REQUESTER_PAIR_UNAVAILABLE, RESOLVER_IS_REQUESTER_BY_LABEL,
    RESOLVER_IS_REQUESTER_BY_PAIR, RESOLVER_IS_REQUESTER_BY_SNAPSHOT, ReceiptPair, ReceiptPairRef,
};

/// #2889: a hub bundle with one withdrawal (`deny`) of approval 10, written as
/// `approval_resolve` writes it: the requested event with the requester's label
/// and pair, the resolved event with the resolver's label and pair and the
/// decision's own `resolver_is_requester` fact. Returns the checkpoint id and
/// the requested event's `seq` (an incremental export starts after it).
#[allow(clippy::too_many_arguments)]
fn seed_withdrawal_hub(
    db: &Db,
    sk: &SigningKey,
    pk: &str,
    requester: &'static str,
    resolver: &'static str,
    requested_pair: PairSeed,
    resolved_pair: PairSeed,
    fact: bool,
) -> (String, i64) {
    let payload = json!({ "title": "withdrawn request" });
    let canon = ua_core::canonical::to_string(&payload);
    let digest = sha256_hex(canon.as_bytes());
    db.write(|tx| {
        key_add(tx, FIXTURE_KEY_ID, pk, "2026-11-20T00:00:00Z", None)?;
        ledger::append(
            tx,
            EventInput::new("default", "agent.task.created", json!({ "task_id": 42, "title": null }))
                .by("builder-1"),
        )?;
        tx.execute(
            "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, resolved_transport, \
             created_at, updated_at, resolved_at) VALUES (10, 'default', 'task_add', ?1, ?2, 'denied', ?3, 'mcp', \
             '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
            params![canon, requester, resolver],
        )?;
        let mut requested = json!({ "approval_id": 10, "tool": "task_add", "requested_by": requester,
                                    "payload_sha256": digest });
        requested_pair.write(&mut requested, "requested_by");
        let requested_seq =
            ledger::append(tx, EventInput::new("default", "agent.approval.requested", requested).by(requester))?
                .unwrap()
                .seq;
        let mut resolved = json!({ "approval_id": 10, "tool": "task_add", "decision": "deny",
                                   "resolved_by": resolver, "transport": "mcp", "payload_sha256": digest,
                                   "resolver_is_requester": fact });
        resolved_pair.write(&mut resolved, "resolved_by");
        ledger::append(tx, EventInput::new("default", "agent.approval.resolved", resolved).by(resolver))?;
        let cp = write_hub_cp_at_head(tx, "cp-withdrawal", sk, FIXTURE_KEY_ID)?;
        Ok((cp, requested_seq))
    })
    .unwrap()
}

fn fixture_anchor_trust(pk: &str) -> BundleVerifyTrust {
    BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.into() })
}

/// One full hub bundle of a seeded withdrawal, exported, signed and verified.
#[allow(clippy::too_many_arguments)]
fn withdrawal_bundle(
    out: &Path,
    name: &str,
    requester: &'static str,
    resolver: &'static str,
    requested_pair: PairSeed,
    resolved_pair: PairSeed,
    fact: bool,
) -> (PathBuf, ApprovalReceipt, ua_store::evidence_bundle::BundleVerdict) {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let (_d, db) = open_test_db();
    let (cp, _) =
        seed_withdrawal_hub(&db, &sk, &pk, requester, resolver, requested_pair, resolved_pair, fact);
    let dir = out.join(name);
    export_signed(&db, &cp, &dir, &sk);
    let receipt: ApprovalReceipt = read_json(&dir.join("approvals/10.json"));
    let v = verify_bundle_dir(&dir, &fixture_anchor_trust(&pk)).unwrap();
    (dir, receipt, v)
}

const AGENT_X: &str = "01930000-0000-7000-8000-00000000000a";
const AGENT_Y: &str = "01930000-0000-7000-8000-00000000000b";

fn pair(kind: &str, id: &str) -> Option<ReceiptPair> {
    Some(ReceiptPair { kind: kind.into(), id: id.into() })
}

/// (a) A renamed agent withdraws its own request under its new label. The
/// labels differ, the pairs are one principal: the receipt carries both pairs,
/// decides `resolver_is_requester` by them, reports the resolver as the agent,
/// and verifies.
#[test]
fn a_renamed_agents_withdrawal_is_exported_as_the_agents_and_verifies() {
    let out = tempdir().unwrap();
    let (dir, r, v) = withdrawal_bundle(
        out.path(),
        "renamed",
        "builder-1",
        "builder-9",
        PairSeed::Of("agent", AGENT_X),
        PairSeed::Of("agent", AGENT_X),
        true,
    );
    assert!(v.ok, "{v:?}");
    let manifest: BundleManifest = read_json(&dir.join("manifest.json"));
    assert_eq!(manifest.format, BUNDLE_FORMAT_V3);
    assert_eq!(BUNDLE_FORMAT, BUNDLE_FORMAT_V3);
    assert_eq!(r.requester.label, "builder-1");
    assert_eq!(r.resolver.label, "builder-9");
    assert_eq!(r.requester_pair, pair("agent", AGENT_X));
    assert_eq!(r.resolver_pair, pair("agent", AGENT_X));
    assert!(r.resolver_is_requester, "{r:?}");
    assert_eq!(r.resolver.kind, "agent", "{r:?}");
    assert_eq!(r.decision, "denied");
}

/// (b) Two principals that share a label are not one resolver: by pair the
/// resolver is not the requester, so the deny is a human's decision, however
/// the labels compare. The kinds are compared with the ids: the same id under
/// another kind is another principal.
#[test]
fn two_principals_sharing_a_label_are_not_self_resolution() {
    let out = tempdir().unwrap();
    for (name, resolver_pair) in [
        ("shared-label", PairSeed::Of("agent", AGENT_Y)),
        ("same-id-other-kind", PairSeed::Of("user", AGENT_X)),
    ] {
        let (_dir, r, v) = withdrawal_bundle(
            out.path(),
            name,
            "builder-1",
            "builder-1",
            PairSeed::Of("agent", AGENT_X),
            resolver_pair,
            false,
        );
        assert!(v.ok, "{name}: {v:?}");
        assert!(!r.resolver_is_requester, "{name}: {r:?}");
        assert_eq!(r.resolver.kind, "human", "{name}: {r:?}");
        assert!(r.requester_pair.is_some() && r.resolver_pair.is_some(), "{name}: {r:?}");
    }
}

/// (e) Only one side records a pair: the labels decide, as for every receipt
/// before pairs existed. An absent pair is "not recorded", never "a different
/// principal".
#[test]
fn with_one_pair_missing_the_labels_decide() {
    let out = tempdir().unwrap();
    for (name, req, res, requested_pair, resolved_pair, same) in [
        (
            "requester-pair-only-same-label",
            "builder-1",
            "builder-1",
            PairSeed::Of("agent", AGENT_X),
            PairSeed::Absent,
            true,
        ),
        (
            "resolver-pair-only-same-label",
            "builder-1",
            "builder-1",
            PairSeed::Absent,
            PairSeed::Of("agent", AGENT_X),
            true,
        ),
        (
            "resolver-pair-only-other-label",
            "builder-1",
            "operator",
            PairSeed::Absent,
            PairSeed::Of("agent", AGENT_X),
            false,
        ),
        (
            "null-requester-pair-same-label",
            "builder-1",
            "builder-1",
            PairSeed::Null,
            PairSeed::Of("agent", AGENT_X),
            true,
        ),
    ] {
        let (_dir, r, v) = withdrawal_bundle(out.path(), name, req, res, requested_pair, resolved_pair, same);
        assert!(v.ok, "{name}: {v:?}");
        assert_eq!(r.resolver_is_requester, same, "{name}: {r:?}");
        assert_eq!(r.resolver.kind, if same { "agent" } else { "human" }, "{name}: {r:?}");
        assert!(r.requester_pair.is_none() || r.resolver_pair.is_none(), "{name}: {r:?}");
    }
}

/// (c) A pre-upgrade bundle still verifies exactly as before: the checked-in
/// `good_hub` and `good_org` fixtures are format v1 and carry no pairs. A v1
/// bundle exported after the events began to carry pairs (#2852) but before
/// receipts did also verifies by its labels, and a v1 receipt that carries a
/// pair is refused: v1 does not define one.
#[test]
fn a_pre_upgrade_v1_bundle_verifies_by_its_labels() {
    let trust = fixture_trust();
    for fixture in ["good_hub", "good_org"] {
        let dir = fixtures_root().join(fixture);
        let manifest: BundleManifest = read_json(&dir.join("manifest.json"));
        assert_eq!(manifest.format, BUNDLE_FORMAT_V1, "{fixture}");
        let v = verify_bundle_dir(&dir, &trust).unwrap();
        assert!(v.ok, "{fixture}: {v:?}");
    }
    let r: ApprovalReceipt = read_json(&fixtures_root().join("good_hub/approvals/10.json"));
    assert!(r.requester_pair.is_none() && r.resolver_pair.is_none());
    // The receipt id of a pair-less receipt is the one v1 computed.
    assert_eq!(r.compute_receipt_id().unwrap(), r.receipt_id);

    // A v1 bundle whose events carry pairs: the labels decide (they differ,
    // and v1 never compared pairs), and it verifies.
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let out = tempdir().unwrap();
    let (dir, _, v) = withdrawal_bundle(
        out.path(),
        "v1-with-event-pairs",
        "builder-1",
        "operator",
        PairSeed::Of("agent", AGENT_X),
        PairSeed::Of("agent", AGENT_Y),
        false,
    );
    assert!(v.ok, "{v:?}");
    let as_v1 = |dir: &Path| {
        edit_receipt(dir, 10, |r| {
            r.requester_pair = None;
            r.resolver_pair = None;
            r.requester_pair_source = None;
            r.requester_pair_ref = None;
            r.requested_id_source = None;
            r.resolver_is_requester_source = None;
        });
        let mp = dir.join("manifest.json");
        let mut m: BundleManifest = read_json(&mp);
        m.format = BUNDLE_FORMAT_V1.into();
        m.counts.computation_definitions = None;
        m.files.remove(COMPUTATION_DEFINITIONS_FILE);
        let _ = std::fs::remove_file(dir.join(COMPUTATION_DEFINITIONS_FILE));
        write_json(&mp, &m);
        remanifest_and_resign(dir, &sk, false);
    };
    as_v1(&dir);
    let v = verify_bundle_dir(&dir, &fixture_anchor_trust(&pk)).unwrap();
    assert!(v.ok, "a v1 bundle with pair-carrying events verifies by its labels: {v:?}");

    // A v1 receipt carrying a pair, or any of the pair provenance fields, is
    // refused.
    for field in [
        "requester_pair",
        "resolver_pair",
        "requester_pair_source",
        "requester_pair_ref",
        "requested_id_source",
        "resolver_is_requester_source",
    ] {
        let tmp = tempdir().unwrap();
        copy_dir_recursive(&dir, tmp.path());
        edit_receipt(tmp.path(), 10, |r| match field {
            "requester_pair" => r.requester_pair = pair("agent", AGENT_X),
            "requester_pair_source" => r.requester_pair_source = Some(REQUESTER_PAIR_SOURCE_BUNDLE.into()),
            "requester_pair_ref" => {
                r.requester_pair_ref =
                    Some(ReceiptPairRef { seq: Some(1), org_seq: None, head_hash: "ab".into() })
            }
            "resolver_is_requester_source" => {
                r.resolver_is_requester_source = Some(RESOLVER_IS_REQUESTER_BY_LABEL.into())
            }
            "requested_id_source" => r.requested_id_source = Some(REQUESTED_ID_BY_APPROVAL_ID.into()),
            _ => r.resolver_pair = pair("agent", AGENT_Y),
        });
        remanifest_and_resign(tmp.path(), &sk, false);
        let v = verify_bundle_dir(tmp.path(), &fixture_anchor_trust(&pk)).unwrap();
        assert_refused(&v, "receipt_format_mismatch");
        assert!(v.detail.as_deref().unwrap_or_default().contains(field), "{field}: {v:?}");
    }

    // The renamed agent's withdrawal is the case v1 cannot express: as v1,
    // its labels differ, so a receipt that says the agent withdrew it is
    // refused there, and verifies only as v2.
    let (dir, r, v) = withdrawal_bundle(
        out.path(),
        "renamed-as-v1",
        "builder-1",
        "builder-9",
        PairSeed::Of("agent", AGENT_X),
        PairSeed::Of("agent", AGENT_X),
        true,
    );
    assert!(v.ok && r.resolver_is_requester, "{v:?}");
    as_v1(&dir);
    let v = verify_bundle_dir(&dir, &fixture_anchor_trust(&pk)).unwrap();
    assert_refused(&v, "receipt_event_mismatch");
}

/// (d) The new receipt fields are bound: a pair edited, swapped, dropped or
/// added, and a `resolver_is_requester` that disagrees with the pairs, are all
/// refused, with the receipt id recomputed and the bundle re-signed so only
/// the binding can catch it. Without the re-sign the receipt id catches it.
#[test]
fn tampering_with_a_receipts_pairs_is_refused() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust = fixture_anchor_trust(&pk);
    let out = tempdir().unwrap();
    let (good, _, v) = withdrawal_bundle(
        out.path(),
        "good",
        "builder-1",
        "builder-9",
        PairSeed::Of("agent", AGENT_X),
        PairSeed::Of("agent", AGENT_X),
        true,
    );
    assert!(v.ok, "{v:?}");
    type Edit = Box<dyn Fn(&mut ApprovalReceipt)>;
    let cases: Vec<(&str, Edit, &str, &str)> = vec![
        (
            "resolver id",
            Box::new(|r| r.resolver_pair = pair("agent", AGENT_Y)),
            "receipt_event_mismatch",
            "resolver_pair",
        ),
        (
            "resolver kind",
            Box::new(|r| r.resolver_pair = pair("node", AGENT_X)),
            "receipt_event_mismatch",
            "resolver_pair",
        ),
        ("resolver dropped", Box::new(|r| r.resolver_pair = None), "receipt_event_mismatch", "resolver_pair"),
        (
            "requester id",
            Box::new(|r| r.requester_pair = pair("agent", AGENT_Y)),
            "receipt_event_mismatch",
            "requester_pair",
        ),
        (
            "requester dropped",
            Box::new(|r| r.requester_pair = None),
            "receipt_event_mismatch",
            "requester_pair",
        ),
        (
            "both pairs moved to another principal",
            Box::new(|r| {
                r.requester_pair = pair("agent", AGENT_Y);
                r.resolver_pair = pair("agent", AGENT_Y);
            }),
            "receipt_event_mismatch",
            "resolver_pair",
        ),
        (
            "flag flipped against the pairs",
            Box::new(|r| {
                r.resolver_is_requester = false;
                r.resolver.kind = "human".into();
            }),
            "receipt_event_mismatch",
            "disagrees with the pairs",
        ),
    ];
    for (name, edit, reason, needle) in &cases {
        let tmp = tempdir().unwrap();
        copy_dir_recursive(&good, tmp.path());
        edit_receipt(tmp.path(), 10, edit);
        remanifest_and_resign(tmp.path(), &sk, false);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_refused(&v, reason);
        assert!(v.detail.as_deref().unwrap_or_default().contains(needle), "{name}: {v:?}");
    }

    // A pair added where the events record none.
    let (none, _, v) = withdrawal_bundle(
        out.path(),
        "no-pairs",
        "builder-1",
        "operator",
        PairSeed::Absent,
        PairSeed::Absent,
        false,
    );
    assert!(v.ok, "{v:?}");
    for field in ["requester_pair", "resolver_pair"] {
        let tmp = tempdir().unwrap();
        copy_dir_recursive(&none, tmp.path());
        edit_receipt(tmp.path(), 10, |r| {
            if field == "requester_pair" {
                r.requester_pair = pair("agent", AGENT_X);
            } else {
                r.resolver_pair = pair("agent", AGENT_X);
            }
        });
        remanifest_and_resign(tmp.path(), &sk, false);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_refused(&v, "receipt_event_mismatch");
        assert!(v.detail.as_deref().unwrap_or_default().contains(field), "{field}: {v:?}");
    }

    // Edited without recomputing the receipt id: the id refuses it.
    let tmp = tempdir().unwrap();
    copy_dir_recursive(&good, tmp.path());
    let p = tmp.path().join("approvals/10.json");
    let mut r: ApprovalReceipt = read_json(&p);
    r.resolver_pair = pair("agent", AGENT_Y);
    write_json(&p, &r);
    remanifest_and_resign(tmp.path(), &sk, false);
    let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
    assert_refused(&v, "receipt_id_mismatch");
}

/// An incremental bundle that starts after the request still carries the
/// requester pair, read from the ledger's requested event (never the
/// approvals row), so the renamed agent's withdrawal is the agent's there
/// too. The bundle cannot bind that pair, and the approvals claim says so.
#[test]
fn an_incremental_bundle_reads_the_requester_pair_from_the_ledger() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let (_d, db) = open_test_db();
    let (cp, requested_seq) = seed_withdrawal_hub(
        &db,
        &sk,
        &pk,
        "builder-1",
        "builder-9",
        PairSeed::Of("agent", AGENT_X),
        PairSeed::Of("agent", AGENT_X),
        true,
    );
    // The approvals row's own pair columns are not consulted (the test
    // schema has none); the ledger is the only source.
    let from_hash: String = db
        .read(|c| {
            Ok(c.query_row("SELECT entry_hash FROM event_log WHERE seq = ?1", [requested_seq], |r| r.get(0))?)
        })
        .unwrap();
    let out = tempdir().unwrap();
    let dir = out.path().join("inc");
    let mut opts = export_opts(&cp);
    opts.from_seq = Some(requested_seq);
    db.read(|c| export_bundle(c, &dir, &opts)).unwrap();
    sign_bundle_offline(&dir, &sk);
    let r: ApprovalReceipt = read_json(&dir.join("approvals/10.json"));
    assert_eq!(r.requester_pair, pair("agent", AGENT_X));
    assert_eq!(r.resolver_pair, pair("agent", AGENT_X));
    assert!(r.resolver_is_requester, "{r:?}");
    assert_eq!(r.resolver.kind, "agent");
    // The receipt names the ledger row the pair came from.
    assert_eq!(r.requester_pair_source.as_deref(), Some(REQUESTER_PAIR_SOURCE_LEDGER));
    assert_eq!(
        r.requester_pair_ref,
        Some(ReceiptPairRef { seq: Some(requested_seq), org_seq: None, head_hash: from_hash.clone() })
    );
    assert_eq!(r.resolver_is_requester_source.as_deref(), Some(RESOLVER_IS_REQUESTER_BY_PAIR));
    assert_eq!(r.requested_id_source.as_deref(), Some(REQUESTED_ID_BY_APPROVAL_ID));
    let mut trust = fixture_anchor_trust(&pk);
    trust.pinned_hub = Some(PinnedHubHead { seq: requested_seq, hash: from_hash });
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    assert!(v.approvals.basis.contains("requester pair of 1 receipt(s)"), "{v:?}");
    assert!(v.approvals.basis.contains("requester_pair_source \"ledger\""), "{v:?}");

    // The source and its ref are bound: each edit below is re-signed with a
    // recomputed receipt id, so only the binding can catch it.
    let resolved_seq = read_events(&dir)
        .iter()
        .find(|e| e.channel == "agent.approval.resolved")
        .and_then(|e| e.seq)
        .unwrap();
    type Edit = Box<dyn Fn(&mut ApprovalReceipt)>;
    let cases: Vec<(&str, Edit, &str)> = vec![
        ("ledger source without a ref", Box::new(|r| r.requester_pair_ref = None), "requester_pair_ref"),
        (
            "bundle source for a request outside the bundle",
            Box::new(|r| {
                r.requester_pair_source = Some(REQUESTER_PAIR_SOURCE_BUNDLE.into());
                r.requester_pair_ref = None;
            }),
            "requester_pair_source",
        ),
        ("no source", Box::new(|r| r.requester_pair_source = None), "requester_pair_source"),
        (
            "an unknown source",
            Box::new(|r| r.requester_pair_source = Some("hub".into())),
            "requester_pair_source",
        ),
        (
            "a ref inside the bundle's window",
            Box::new(move |r| r.requester_pair_ref.as_mut().unwrap().seq = Some(resolved_seq)),
            "requester_pair_ref",
        ),
        (
            "a ref after the bundle's head",
            Box::new(move |r| r.requester_pair_ref.as_mut().unwrap().seq = Some(resolved_seq + 5)),
            "requester_pair_ref",
        ),
        (
            "a ref in another sequence",
            Box::new(|r| {
                let rf = r.requester_pair_ref.as_mut().unwrap();
                rf.org_seq = rf.seq.take();
            }),
            "requester_pair_ref",
        ),
        ("no requested_id_source", Box::new(|r| r.requested_id_source = None), "requested_id_source"),
        (
            "an unknown requested_id_source",
            Box::new(|r| r.requested_id_source = Some("summary".into())),
            "requested_id_source",
        ),
    ];
    for (name, edit, field) in cases {
        let tmp = tempdir().unwrap();
        copy_dir_recursive(&dir, tmp.path());
        edit_receipt(tmp.path(), 10, |r| edit(r));
        remanifest_and_resign(tmp.path(), &sk, false);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_refused(&v, "receipt_event_mismatch");
        assert!(v.detail.as_deref().unwrap_or_default().contains(field), "{name}: {v:?}");
    }
}

/// Q3: a full bundle carries the requested event, so its receipt's source is
/// `bundle` with no ref; claiming `ledger` for it (with or without a ref) is
/// refused.
#[test]
fn a_full_bundle_sources_the_requester_pair_from_the_bundle() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust = fixture_anchor_trust(&pk);
    let out = tempdir().unwrap();
    let (dir, r, v) = withdrawal_bundle(
        out.path(),
        "full",
        "builder-1",
        "builder-9",
        PairSeed::Of("agent", AGENT_X),
        PairSeed::Of("agent", AGENT_X),
        true,
    );
    assert!(v.ok, "{v:?}");
    assert_eq!(r.requester_pair_source.as_deref(), Some(REQUESTER_PAIR_SOURCE_BUNDLE));
    assert!(r.requester_pair_ref.is_none(), "{r:?}");
    assert_eq!(r.requested_id_source.as_deref(), Some(REQUESTED_ID_BY_APPROVAL_ID));
    assert!(!v.approvals.basis.contains("requester_pair_source \"ledger\""), "{v:?}");
    // The key the requested event named the approval by is recomputed from
    // that event: claiming the imported `ref_id` (or none) is refused.
    for claimed in [Some(REQUESTED_ID_BY_REF_ID), None] {
        let tmp = tempdir().unwrap();
        copy_dir_recursive(&dir, tmp.path());
        edit_receipt(tmp.path(), 10, |r| r.requested_id_source = claimed.map(Into::into));
        remanifest_and_resign(tmp.path(), &sk, false);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_refused(&v, "receipt_event_mismatch");
        assert!(
            v.detail.as_deref().unwrap_or_default().contains("requested_id_source"),
            "{claimed:?}: {v:?}"
        );
    }
    let requested = read_events(&dir).into_iter().find(|e| e.channel == "agent.approval.requested").unwrap();
    let real_ref = ReceiptPairRef {
        seq: requested.seq,
        org_seq: None,
        head_hash: requested.entry_hash.clone().unwrap(),
    };
    for with_ref in [false, true] {
        let tmp = tempdir().unwrap();
        copy_dir_recursive(&dir, tmp.path());
        edit_receipt(tmp.path(), 10, |r| {
            r.requester_pair_source = Some(REQUESTER_PAIR_SOURCE_LEDGER.into());
            r.requester_pair_ref = with_ref.then(|| real_ref.clone());
        });
        remanifest_and_resign(tmp.path(), &sk, false);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_refused(&v, "receipt_event_mismatch");
        assert!(
            v.detail.as_deref().unwrap_or_default().contains("requester_pair_source"),
            "{with_ref}: {v:?}"
        );
    }
    // A bundle source carrying a ref is refused too.
    let tmp = tempdir().unwrap();
    copy_dir_recursive(&dir, tmp.path());
    edit_receipt(tmp.path(), 10, |r| r.requester_pair_ref = Some(real_ref.clone()));
    remanifest_and_resign(tmp.path(), &sk, false);
    let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
    assert_refused(&v, "receipt_event_mismatch");
    assert!(v.detail.as_deref().unwrap_or_default().contains("requester_pair_ref"), "{v:?}");
}

/// Q3: an incremental default-organization `org` bundle names the ledger
/// row in its own sequence: `org_seq`, never the global `seq`.
#[test]
fn an_incremental_org_bundle_names_the_requested_row_by_org_seq() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let (_d, db) = open_test_db();
    let (s1, requested_hash) = db
        .write(|tx| {
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            ledger::append(
                tx,
                EventInput::new("default", "agent.task.created", json!({ "task_id": 42, "title": null }))
                    .by("builder-1"),
            )?;
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, \
                 resolved_transport, created_at, updated_at, resolved_at) VALUES (10, 'default', 'task_add', \
                 '{}', 'builder-1', 'denied', 'builder-9', 'mcp', '2026-11-20T00:04:00Z', \
                 '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
                [],
            )?;
            let mut requested = json!({ "approval_id": 10, "tool": "task_add", "requested_by": "builder-1",
                                        "payload_sha256": "ab" });
            PairSeed::Of("agent", AGENT_X).write(&mut requested, "requested_by");
            let row = ledger::append(
                tx,
                EventInput::new("default", "agent.approval.requested", requested).by("builder-1"),
            )?
            .unwrap();
            let (_, s1) = r7_org_cp(tx, &sk, "default", "cp-def-w1", None)?;
            Ok((s1, row.entry_hash.unwrap()))
        })
        .unwrap();
    let c2 = db
        .write(|tx| {
            let mut resolved = json!({ "approval_id": 10, "tool": "task_add", "decision": "deny",
                                       "resolved_by": "builder-9", "transport": "mcp", "payload_sha256": "ab",
                                       "resolver_is_requester": true });
            PairSeed::Of("agent", AGENT_X).write(&mut resolved, "resolved_by");
            ledger::append(
                tx,
                EventInput::new("default", "agent.approval.resolved", resolved).by("builder-9"),
            )?;
            let (c2, _) = r7_org_cp(tx, &sk, "default", "cp-def-w2", Some(&s1.global_head_hash))?;
            Ok(c2)
        })
        .unwrap();
    let out = tempdir().unwrap();
    let dir = out.path().join("w2");
    let mut opts = export_opts(&c2);
    opts.from_org_seq = Some(s1.org_row_count);
    db.read(|c| export_bundle(c, &dir, &opts)).unwrap();
    sign_bundle_offline(&dir, &sk);
    let r: ApprovalReceipt = read_json(&dir.join("approvals/1.json"));
    assert_eq!(r.requester_pair, pair("agent", AGENT_X));
    assert_eq!(r.requester_pair_source.as_deref(), Some(REQUESTER_PAIR_SOURCE_LEDGER));
    assert_eq!(
        r.requester_pair_ref,
        Some(ReceiptPairRef { seq: None, org_seq: Some(s1.org_row_count), head_hash: requested_hash })
    );
    let mut trust = fixture_anchor_trust(&pk);
    trust.pinned_org = Some(PinnedOrgHead {
        org_id: "default".into(),
        global_head_hash: s1.global_head_hash.clone(),
        org_row_count: s1.org_row_count,
        org_chain_hash: s1.org_chain_hash.clone(),
    });
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    assert!(v.approvals.basis.contains("requester pair of 1 receipt(s)"), "{v:?}");
}

/// Q3 (b): an approval whose requested event is in neither the bundle nor
/// the ledger before the checkpoint fails the export closed
/// (`requester_pair_unavailable`) instead of deciding by labels.
#[test]
fn an_approval_without_any_requested_event_fails_the_export_closed() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let (_d, db) = open_test_db();
    let cp = db
        .write(|tx| {
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, \
                 resolved_transport, created_at, updated_at, resolved_at) VALUES (10, 'default', 'task_add', \
                 '{}', 'builder-1', 'denied', 'builder-1', 'mcp', '2026-11-20T00:04:00Z', \
                 '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
                [],
            )?;
            let mut resolved = json!({ "approval_id": 10, "tool": "task_add", "decision": "deny",
                                       "resolved_by": "builder-1", "transport": "mcp",
                                       "payload_sha256": "ab", "resolver_is_requester": true });
            PairSeed::Of("agent", AGENT_X).write(&mut resolved, "resolved_by");
            ledger::append(
                tx,
                EventInput::new("default", "agent.approval.resolved", resolved).by("builder-1"),
            )?;
            write_hub_cp_at_head(tx, "cp-no-request", &sk, FIXTURE_KEY_ID)
        })
        .unwrap();
    let out = tempdir().unwrap();
    let err = db.read(|c| export_bundle(c, &out.path().join("hub"), &export_opts(&cp))).unwrap_err();
    assert_eq!(err.reason_code(), Some(REQUESTER_PAIR_UNAVAILABLE), "{err:?}");
}

/// An `agent.approval.requested` event imported from the previous hub names
/// its approval as `{"kind": "approval", "ref_id": "<id>"}` with no
/// `approval_id` and no pair. It is still that approval's request: both a full
/// and an incremental bundle name it from the ledger (egress redacts that
/// shape, so even a full bundle holds only its stub), the labels decide, and
/// neither export fails as `requester_pair_unavailable`.
#[test]
fn an_imported_requested_event_keyed_by_ref_id_is_the_approvals_request() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let (_d, db) = open_test_db();
    let (cp, requested_seq) = db
        .write(|tx| {
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, \
                 resolved_transport, created_at, updated_at, resolved_at) VALUES (10, 'default', 'task_add', \
                 '{}', 'builder-1', 'denied', 'builder-1', 'mcp', '2026-11-20T00:04:00Z', \
                 '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
                [],
            )?;
            let requested = json!({ "kind": "approval", "ref_id": "10", "summary": "requested: task_add" });
            let requested_seq = ledger::append(
                tx,
                EventInput::new("default", "agent.approval.requested", requested).by("builder-1"),
            )?
            .unwrap()
            .seq;
            let mut resolved = json!({ "approval_id": 10, "tool": "task_add", "decision": "deny",
                                       "resolved_by": "builder-1", "transport": "mcp",
                                       "payload_sha256": "ab", "resolver_is_requester": true });
            PairSeed::Of("agent", AGENT_X).write(&mut resolved, "resolved_by");
            ledger::append(
                tx,
                EventInput::new("default", "agent.approval.resolved", resolved).by("builder-1"),
            )?;
            Ok((write_hub_cp_at_head(tx, "cp-imported-request", &sk, FIXTURE_KEY_ID)?, requested_seq))
        })
        .unwrap();
    let out = tempdir().unwrap();

    let full = out.path().join("full");
    db.read(|c| export_bundle(c, &full, &export_opts(&cp))).unwrap();
    sign_bundle_offline(&full, &sk);
    let r: ApprovalReceipt = read_json(&full.join("approvals/10.json"));
    assert!(r.requester_pair.is_none(), "{r:?}");
    // Egress keeps the imported shape out of the bundle, so the request is a
    // hash-only stub there: the receipt names it from the ledger, by the
    // stub's own position and hash.
    let stub = read_events(&full).into_iter().find(|e| e.seq == Some(requested_seq)).unwrap();
    assert!(stub.redacted, "{stub:?}");
    assert_eq!(r.requester_pair_source.as_deref(), Some(REQUESTER_PAIR_SOURCE_LEDGER));
    assert_eq!(
        r.requester_pair_ref,
        Some(ReceiptPairRef {
            seq: Some(requested_seq),
            org_seq: None,
            head_hash: stub.entry_hash.clone().unwrap()
        })
    );
    assert_eq!(r.resolver_is_requester_source.as_deref(), Some(RESOLVER_IS_REQUESTER_BY_LABEL));
    assert_eq!(r.requested_id_source.as_deref(), Some(REQUESTED_ID_BY_REF_ID));
    assert!(r.resolver_is_requester, "{r:?}");
    let trust = fixture_anchor_trust(&pk);
    let v = verify_bundle_dir(&full, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    // The stub's hash is not taken on trust: a ref whose hash differs from
    // the stub the bundle holds at that position is refused.
    let tmp = tempdir().unwrap();
    copy_dir_recursive(&full, tmp.path());
    edit_receipt(tmp.path(), 10, |r| r.requester_pair_ref.as_mut().unwrap().head_hash = "00".repeat(32));
    remanifest_and_resign(tmp.path(), &sk, false);
    let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
    assert_refused(&v, "receipt_event_mismatch");
    assert!(v.detail.as_deref().unwrap_or_default().contains("hash-only stub"), "{v:?}");

    let from_hash: String = db
        .read(|c| {
            Ok(c.query_row("SELECT entry_hash FROM event_log WHERE seq = ?1", [requested_seq], |r| r.get(0))?)
        })
        .unwrap();
    let inc = out.path().join("inc");
    let mut opts = export_opts(&cp);
    opts.from_seq = Some(requested_seq);
    db.read(|c| export_bundle(c, &inc, &opts)).unwrap();
    sign_bundle_offline(&inc, &sk);
    let r: ApprovalReceipt = read_json(&inc.join("approvals/10.json"));
    assert_eq!(r.requested_id_source.as_deref(), Some(REQUESTED_ID_BY_REF_ID));
    assert_eq!(r.requester_pair_source.as_deref(), Some(REQUESTER_PAIR_SOURCE_LEDGER));
    assert_eq!(
        r.requester_pair_ref,
        Some(ReceiptPairRef { seq: Some(requested_seq), org_seq: None, head_hash: from_hash.clone() })
    );
    assert_eq!(r.resolver_is_requester_source.as_deref(), Some(RESOLVER_IS_REQUESTER_BY_LABEL));
    let mut trust = fixture_anchor_trust(&pk);
    trust.pinned_hub = Some(PinnedHubHead { seq: requested_seq, hash: from_hash });
    let v = verify_bundle_dir(&inc, &trust).unwrap();
    assert!(v.ok, "{v:?}");
}

/// Q3 (b): a requested event found in the ledger that records no pair (a
/// pre-upgrade request) is not "unavailable": the incremental export names
/// its row and the labels decide.
#[test]
fn a_ledger_requested_event_without_a_pair_falls_back_to_labels() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let (_d, db) = open_test_db();
    let (cp, requested_seq) = seed_withdrawal_hub(
        &db,
        &sk,
        &pk,
        "builder-1",
        "builder-1",
        PairSeed::Absent,
        PairSeed::Of("agent", AGENT_X),
        true,
    );
    let from_hash: String = db
        .read(|c| {
            Ok(c.query_row("SELECT entry_hash FROM event_log WHERE seq = ?1", [requested_seq], |r| r.get(0))?)
        })
        .unwrap();
    let out = tempdir().unwrap();
    let dir = out.path().join("inc");
    let mut opts = export_opts(&cp);
    opts.from_seq = Some(requested_seq);
    db.read(|c| export_bundle(c, &dir, &opts)).unwrap();
    sign_bundle_offline(&dir, &sk);
    let r: ApprovalReceipt = read_json(&dir.join("approvals/10.json"));
    assert!(r.requester_pair.is_none(), "{r:?}");
    assert_eq!(r.requester_pair_source.as_deref(), Some(REQUESTER_PAIR_SOURCE_LEDGER));
    assert_eq!(r.requester_pair_ref.as_ref().and_then(|x| x.seq), Some(requested_seq));
    assert_eq!(r.resolver_is_requester_source.as_deref(), Some(RESOLVER_IS_REQUESTER_BY_LABEL));
    let mut trust = fixture_anchor_trust(&pk);
    trust.pinned_hub = Some(PinnedHubHead { seq: requested_seq, hash: from_hash });
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
}

/// Q4: with both pairs absent, a human whose label equals the requesting
/// agent's label denies. The labels decide, so the receipt reports the
/// resolver as the `agent`; `resolver_is_requester_source: "label"` makes
/// that visible, and the verdict counts the label-decided receipt. The source
/// is recomputed: `pair` with a pair missing, or `snapshot` with both labels
/// in clear, is refused.
#[test]
fn a_label_decided_receipt_says_so_and_the_verdict_counts_it() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust = fixture_anchor_trust(&pk);
    let out = tempdir().unwrap();
    let (dir, r, v) = withdrawal_bundle(
        out.path(),
        "same-label-human",
        "builder-1",
        "builder-1",
        PairSeed::Absent,
        PairSeed::Absent,
        false,
    );
    assert!(v.ok, "{v:?}");
    assert!(r.requester_pair.is_none() && r.resolver_pair.is_none(), "{r:?}");
    assert_eq!(r.resolver_is_requester_source.as_deref(), Some(RESOLVER_IS_REQUESTER_BY_LABEL));
    assert!(r.resolver_is_requester, "{r:?}");
    assert_eq!(r.resolver.kind, "agent", "{r:?}");
    assert!(v.approvals.basis.contains("resolver_is_requester decided by label for 1 receipt(s)"), "{v:?}");

    for forged in [RESOLVER_IS_REQUESTER_BY_PAIR, RESOLVER_IS_REQUESTER_BY_SNAPSHOT] {
        let tmp = tempdir().unwrap();
        copy_dir_recursive(&dir, tmp.path());
        edit_receipt(tmp.path(), 10, |r| r.resolver_is_requester_source = Some(forged.into()));
        remanifest_and_resign(tmp.path(), &sk, false);
        let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
        assert_refused(&v, "receipt_event_mismatch");
        assert!(
            v.detail.as_deref().unwrap_or_default().contains("resolver_is_requester_source"),
            "{forged}: {v:?}"
        );
    }
    // A v2 receipt without the source is refused.
    let tmp = tempdir().unwrap();
    copy_dir_recursive(&dir, tmp.path());
    edit_receipt(tmp.path(), 10, |r| r.resolver_is_requester_source = None);
    remanifest_and_resign(tmp.path(), &sk, false);
    assert_refused(&verify_bundle_dir(tmp.path(), &trust).unwrap(), "receipt_event_mismatch");
}

/// Insert a raw `event_log` row (hash_v 2) chained to the current head.
fn insert_raw_event(tx: &mut ua_store::WriteTx<'_>, ulid: &str, channel: &str, payload: &str) {
    let prev: String =
        tx.query_row("SELECT entry_hash FROM event_log ORDER BY seq DESC LIMIT 1", [], |r| r.get(0)).unwrap();
    let ts = "2026-11-21T00:00:00Z";
    let eh = compute_entry_hash_v2(
        Some(&prev),
        ulid,
        channel,
        payload,
        Some("sys"),
        None,
        None,
        ts,
        None,
        "default",
    );
    tx.execute(
        "INSERT INTO event_log (ulid, channel, payload, originator, created_at, prev_hash, entry_hash, org_id, hash_v) \
         VALUES (?1, ?2, ?3, 'sys', ?4, ?5, ?6, 'default', 2)",
        params![ulid, channel, payload, ts, prev, eh],
    )
    .unwrap();
}

/// Blocker 4 (B-B2): payloads that are not strict JSON are exported only as
/// `unparseable_payload` stubs, and the verifier refuses one in clear.
#[test]
fn non_strict_json_payloads_are_stubbed_at_export_and_refused_at_verify() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let mut deep = json!({ "password": "PLANT14-deep" });
    for _ in 0..130 {
        deep = json!([deep]);
    }
    let (_d, db) = open_test_db();
    let cp = db
        .write(|tx| {
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            insert_raw_event(
                tx,
                "01NAN0000000000000000000001",
                "agent.log",
                r#"{"password":"PLANT24-nan","score":NaN}"#,
            );
            insert_raw_event(
                tx,
                "01TRL0000000000000000000002",
                "agent.log",
                r#"{"password":"PLANT25-trail"} trailing"#,
            );
            insert_raw_event(
                tx,
                "01DUP0000000000000000000003",
                "agent.log",
                r#"{"password":"PLANT26-dup","password":null}"#,
            );
            ledger::append(tx, EventInput::new("default", "agent.log", json!({ "d": deep })))?;
            ledger::append(tx, EventInput::new("default", "agent.task.created", json!({ "task_id": 1 })))?;
            write_hub_cp_at_head(tx, "cp-nonstrict", &sk, FIXTURE_KEY_ID)
        })
        .unwrap();
    let out = tempdir().unwrap();
    let dir = out.path().join("b");
    export_signed(&db, &cp, &dir, &sk);
    let text = std::fs::read_to_string(dir.join("ledger/events.jsonl")).unwrap();
    for plant in ["PLANT24", "PLANT25", "PLANT26", "PLANT14"] {
        assert!(!text.contains(plant), "{plant} leaked into the bundle");
    }
    let withheld: WithheldReport = read_json(&dir.join("withheld.json"));
    assert_eq!(withheld.classes.get(CLASS_UNPARSEABLE_PAYLOAD), Some(&4));
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    assert_eq!(v.redacted_events.count, 4);

    // Put one payload back in clear (its row hash still verifies): refused.
    let raw: (String, String, Option<String>) = db
        .read(|c| {
            Ok(c.query_row(
                "SELECT channel, payload, originator FROM event_log WHERE ulid = '01DUP0000000000000000000003'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?)
        })
        .unwrap();
    let mut evs = read_events(&dir);
    let ev = evs.iter_mut().find(|e| e.ulid == "01DUP0000000000000000000003").unwrap();
    ev.channel = raw.0;
    ev.payload = raw.1;
    ev.originator = raw.2;
    ev.redacted = false;
    ev.redacted_class = None;
    write_events(&dir, &evs);
    remanifest_and_resign(&dir, &sk, false);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert_refused(&v, "forbidden_private_content");
    assert_eq!(v.offending.as_ref().unwrap()["class"], CLASS_UNPARSEABLE_PAYLOAD);
}

/// Blocker 5 (B-B3): manifest.files holds exactly the required files plus
/// `approvals/<id>.json` with a canonical decimal id, and every file parses
/// strictly to its schema.
#[test]
fn manifest_lists_exactly_the_bundle_files() {
    let trust = fixture_trust();
    let (sk, _) = signing_key(FIXTURE_KEY_SEED);

    for extra in [
        "notes/ops.txt",
        "notes/deep.json",
        "approvals/010.json",
        "approvals/+10.json",
        "Approvals/10.json",
        "approvals/0.json",
    ] {
        let tmp = good_copy("good_hub");
        let target = tmp.path().join(extra);
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::copy(tmp.path().join("approvals/10.json"), &target).unwrap();
        let sha = sha256_hex(&std::fs::read(&target).unwrap());
        edit_manifest(tmp.path(), &sk, |m| {
            m.files.insert(extra.to_string(), sha);
        });
        assert_refused(&verify_bundle_dir(tmp.path(), &trust).unwrap(), "unexpected_bundle_file");
    }

    // A listed file with a duplicate key refuses (strict parse).
    let tmp = good_copy("good_hub");
    std::fs::write(tmp.path().join("withheld.json"), br#"{"classes":{},"total":0,"total":5}"#).unwrap();
    remanifest_and_resign(tmp.path(), &sk, false);
    assert_refused(&verify_bundle_dir(tmp.path(), &trust).unwrap(), "invalid_withheld");
}

/// Blocker 6 (B-B4): a non-default organization's approvals sit in the
/// default ledger, so its org bundle reports the release as not provable,
/// counts the omitted approvals, and says approvals are not covered.
#[test]
fn org_bundle_reports_releases_and_approvals_as_not_covered() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let canon = ua_core::canonical::to_string(&json!({ "deliverable_id": 3 }));
    let digest = sha256_hex(canon.as_bytes());
    let (org_cp, hub_cp) = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, created_at) VALUES ('acme', 'acme', 'Acme', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            tx.execute(
                "INSERT INTO tasks (id, org_id, title, created_at) VALUES (101, 'acme', 't', '2026-11-20T00:02:00Z')",
                [],
            )?;
            tx.execute(
                "INSERT INTO dispatch_runs (run_id, task_id, attempt, created_at) VALUES ('run-a', 101, 1, '2026-11-20T00:02:00Z')",
                [],
            )?;
            tx.execute(
                "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
                 VALUES (3, 'acme', 101, 'file', 'd', 'acme-bot', '2026-11-20T00:03:00Z')",
                [],
            )?;
            tx.execute(
                "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
                 VALUES (3, 'acme', 3, 1, ?1, 'acme-bot', '2026-11-20T00:03:00Z')",
                ["f".repeat(64)],
            )?;
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, resolved_transport, created_at, updated_at, resolved_at) \
                 VALUES (20, 'acme', 'deliverable_release', ?1, 'acme-bot', 'approved', 'acme-human', 'ui', '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
                [&canon],
            )?;
            tx.execute(
                "INSERT INTO deliverable_releases (approval_id, revision_id, org_id, requester, approver, destination, root_identity, staging_id, workflow_revision, ownership_generation) \
                 VALUES (20, 3, 'acme', 'acme-bot', 'acme-human', 'out', 'root', 'stage', 1, 1)",
                [],
            )?;
            ledger::append(
                tx,
                EventInput::new("acme", "agent.task.completed", json!({ "task_id": 101 })).by("acme-bot"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.approval.resolved",
                    json!({ "approval_id": 20, "tool": "deliverable_release", "decision": "approve",
                            "resolved_by": null, "transport": "ui", "payload_sha256": digest }),
                )
                .by("system"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.deliverable.released",
                    json!({ "task_id": 101, "deliverable_id": 3, "revision_id": 3, "sha256": "f".repeat(64),
                            "approval_id": 20, "approver": null, "destination": "out", "root_identity": "root" }),
                )
                .by("system"),
            )?;
            let sum = compute_org_window_checkpoint(tx, "acme", "2026-11-01T00:00:00Z", "2099-12-31T23:59:59Z", None)?;
            let cp = Checkpoint {
                checkpoint_id: "cp-acme".into(),
                class: CheckpointClass::Org,
                org_id: Some("acme".into()),
                seq: None,
                hash: None,
                window: Some(sum.window),
                global_from_hash: Some(sum.global_from_hash),
                global_head_hash: Some(sum.global_head_hash),
                org_row_count: Some(sum.org_row_count),
                org_chain_hash: Some(sum.org_chain_hash),
                key_id: FIXTURE_KEY_ID.into(),
                signed_at: "2026-11-25T12:00:00Z".into(),
            };
            let d = checkpoint_write(tx, &cp, "2026-11-25T12:00:00Z")?;
            checkpoint_attach(tx, &cp.checkpoint_id, &sign_hex_digest(&sk, &d))?;
            let hub = write_hub_cp_at_head(tx, "cp-acme-hub", &sk, FIXTURE_KEY_ID)?;
            Ok((cp.checkpoint_id, hub))
        })
        .unwrap();
    let out = tempdir().unwrap();
    let dir = out.path().join("org");
    export_signed(&db, &org_cp, &dir, &sk);
    let arts: Vec<ArtifactIndexEntry> = read_json(&dir.join("artifacts/index.json"));
    assert_eq!(arts.len(), 1);
    assert_eq!(arts[0].release_status, "not_provable_in_org_bundle");
    assert_eq!(arts[0].approval_id, None);
    let withheld: WithheldReport = read_json(&dir.join("withheld.json"));
    assert_eq!(withheld.classes.get(CLASS_APPROVALS_IN_DEFAULT_LEDGER), Some(&1));
    assert_eq!(withheld.classes.get(CLASS_DELIVERABLES_IN_DEFAULT_LEDGER), Some(&1));
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    assert_eq!(v.approvals.status, ClaimStatus::Unverified);
    assert!(v.approvals.basis.contains("not covered"), "{:?}", v.approvals);
    assert_eq!(v.artifacts.status, ClaimStatus::Unverified);
    assert!(v.artifacts.basis.contains(CLASS_DELIVERABLES_IN_DEFAULT_LEDGER), "{:?}", v.artifacts);

    // The claim cannot be forged as `released: false`-style "unreleased" plus
    // an approval id, nor as not_provable in a hub bundle.
    let hub_dir = out.path().join("hub");
    export_signed(&db, &hub_cp, &hub_dir, &sk);
    let arts: Vec<ArtifactIndexEntry> = read_json(&hub_dir.join("artifacts/index.json"));
    assert_eq!(arts[0].release_status, "released");
    let ap = hub_dir.join("artifacts/index.json");
    let mut forged = arts.clone();
    forged[0].release_status = "not_provable_in_org_bundle".into();
    forged[0].approval_id = None;
    write_json(&ap, &forged);
    edit_receipt(&hub_dir, 20, |r| r.covers.clear());
    remanifest_and_resign(&hub_dir, &sk, false);
    assert_refused(&verify_bundle_dir(&hub_dir, &trust).unwrap(), "release_hidden");
}

/// S-NEW-2 and N28: an org bundle carries only the policy revisions it cites,
/// with the digest and without the document.
#[test]
fn org_bundles_omit_policy_documents_and_uncited_revisions() {
    let (sk, _) = signing_key(FIXTURE_KEY_SEED);
    let (_d, db) = open_test_db();
    let (hub_cp, org_cp) = populate_sample_db(&db, &sk, FIXTURE_KEY_ID);
    let out = tempdir().unwrap();
    db.read(|c| export_bundle(c, &out.path().join("org"), &export_opts(&org_cp))).unwrap();
    db.read(|c| export_bundle(c, &out.path().join("hub"), &export_opts(&hub_cp))).unwrap();
    let revs: Vec<PolicyRevisionRecord> = read_json(&out.path().join("org/policy/revisions.json"));
    assert!(!revs.is_empty());
    for r in &revs {
        assert_eq!(r.kind, "policy", "org bundle carries an uncited {:?} revision", r.kind);
        assert!(r.document.is_none(), "org bundle carries a policy document");
        assert!(r.sod_tools.is_empty());
        assert!(r.id.is_none());
    }
    let org_text = std::fs::read_to_string(out.path().join("org/policy/revisions.json")).unwrap();
    assert!(!org_text.contains("separation_of_duties"));
    let hub: Vec<PolicyRevisionRecord> = read_json(&out.path().join("hub/policy/revisions.json"));
    assert!(hub.iter().any(|r| r.kind == "profile"), "hub bundle keeps the window's revisions");
    assert!(hub.iter().all(|r| r.document.is_some()));
}

/// S-NEW-3: org evidence rows map task ids through the same dense ordinals as
/// the artifacts, never a constant.
#[test]
fn org_evidence_rows_use_task_ordinals() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let cp = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, created_at) VALUES ('acme', 'acme', 'Acme', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            for (id, org) in [(5, "acme"), (6, "default"), (7, "default"), (8, "default"), (9, "acme")] {
                tx.execute(
                    "INSERT INTO tasks (id, org_id, title, created_at) VALUES (?1, ?2, 't', '2026-11-20T00:02:00Z')",
                    params![id, org],
                )?;
            }
            tx.execute(
                "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
                 VALUES (4, 'acme', 9, 'file', 'd', 'acme-bot', '2026-11-20T00:03:00Z')",
                [],
            )?;
            tx.execute(
                "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
                 VALUES (4, 'acme', 4, 1, ?1, 'acme-bot', '2026-11-20T00:03:00Z')",
                ["a".repeat(64)],
            )?;
            for tid in [5, 9] {
                ledger::append(
                    tx,
                    EventInput::new(
                        "acme",
                        "agent.deliverable.created",
                        json!({ "org_id": "acme", "deliverable_id": 4, "task_id": tid, "kind": "file" }),
                    )
                    .by("acme-bot"),
                )?;
            }
            ledger::append(
                tx,
                EventInput::new(
                    "acme",
                    "agent.deliverable.revised",
                    json!({ "org_id": "acme", "deliverable_id": 4, "task_id": 9, "revision_id": 4, "rev_no": 1,
                            "kind": "file", "identity": "a".repeat(64) }),
                )
                .by("acme-bot"),
            )?;
            let sum = compute_org_window_checkpoint(tx, "acme", "2026-11-01T00:00:00Z", "2099-12-31T23:59:59Z", None)?;
            let cp = Checkpoint {
                checkpoint_id: "cp-acme-ord".into(),
                class: CheckpointClass::Org,
                org_id: Some("acme".into()),
                seq: None,
                hash: None,
                window: Some(sum.window),
                global_from_hash: Some(sum.global_from_hash),
                global_head_hash: Some(sum.global_head_hash),
                org_row_count: Some(sum.org_row_count),
                org_chain_hash: Some(sum.org_chain_hash),
                key_id: FIXTURE_KEY_ID.into(),
                signed_at: "2026-11-25T12:00:00Z".into(),
            };
            let d = checkpoint_write(tx, &cp, "2026-11-25T12:00:00Z")?;
            checkpoint_attach(tx, &cp.checkpoint_id, &sign_hex_digest(&sk, &d))?;
            Ok(cp.checkpoint_id)
        })
        .unwrap();
    let out = tempdir().unwrap();
    let dir = out.path().join("b");
    export_signed(&db, &cp, &dir, &sk);
    let rows: Vec<EvidenceRow> = std::fs::read_to_string(dir.join("evidence/rows.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    // Two created rows (tasks 5 and 9) and the revised row (task 9).
    assert_eq!(rows.iter().map(|r| r.task_id).collect::<Vec<_>>(), vec![Some(1), Some(2), Some(2)]);
    let arts: Vec<ArtifactIndexEntry> = read_json(&dir.join("artifacts/index.json"));
    assert_eq!(arts[0].task_id, 2, "the artifact for task 9 uses the same ordinal as its evidence row");
    assert_eq!(arts[0].id, "deliverable:1");
    assert!(verify_bundle_dir(&dir, &trust).unwrap().ok);
}

/// B-S3: evidence rows are rebuilt from the ledger, the manifest window is
/// checked, and artifacts not bound to agent.deliverable.* events are
/// reported as hub-asserted.
#[test]
fn evidence_rows_window_and_artifact_bindings_are_checked() {
    let trust = fixture_trust();
    let (sk, _) = signing_key(FIXTURE_KEY_SEED);
    let base = verify_bundle_dir(&fixtures_root().join("good_hub"), &trust).unwrap();
    assert_eq!(base.artifacts.status, ClaimStatus::Verified, "{:?}", base.artifacts);

    // A fabricated evidence row refuses.
    let tmp = good_copy("good_hub");
    let rows_path = tmp.path().join("evidence/rows.jsonl");
    let mut text = std::fs::read_to_string(&rows_path).unwrap();
    let mut fake: EvidenceRow = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    fake.id = "01FAKE00000000000000000000".into();
    fake.kind = "evidence.attestation".into();
    fake.labels = vec!["tests_passed".into()];
    text.push_str(&String::from_utf8(to_canonical_bytes(&fake).unwrap()).unwrap());
    text.push('\n');
    std::fs::write(&rows_path, text).unwrap();
    remanifest_and_resign(tmp.path(), &sk, false);
    assert_refused(&verify_bundle_dir(tmp.path(), &trust).unwrap(), "evidence_row_mismatch");

    // An altered row (labels) refuses.
    let tmp = good_copy("good_hub");
    rewrite_jsonl::<EvidenceRow>(&tmp.path().join("evidence/rows.jsonl"), |r| {
        r.labels.push("tests_passed".into())
    });
    remanifest_and_resign(tmp.path(), &sk, false);
    assert_refused(&verify_bundle_dir(tmp.path(), &trust).unwrap(), "evidence_row_mismatch");

    // A widened manifest window refuses, for both classes.
    for fixture in ["good_hub", "good_org"] {
        let tmp = good_copy(fixture);
        edit_manifest(tmp.path(), &sk, |m| {
            m.window = Window { start: "2001-01-01T00:00:00Z".into(), end: "2099-01-01T00:00:00Z".into() };
        });
        assert_refused(&verify_bundle_dir(tmp.path(), &trust).unwrap(), "manifest_window_mismatch");
    }

    // A fabricated unreleased artifact is not bound to a deliverable event:
    // the index is reported hub-asserted.
    let tmp = good_copy("good_hub");
    let ap = tmp.path().join("artifacts/index.json");
    let mut arts: Vec<ArtifactIndexEntry> = read_json(&ap);
    let mut fake = arts[0].clone();
    fake.id = "deliverable:999".into();
    fake.revision_id = 999;
    fake.release_status = "unreleased".into();
    fake.approval_id = None;
    arts.push(fake);
    write_json(&ap, &arts);
    remanifest_and_resign(tmp.path(), &sk, false);
    let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
    assert!(v.ok, "{v:?}");
    assert_eq!(v.artifacts.status, ClaimStatus::HubAsserted);
}

/// B-S6: withheld counts and org ordinals come from the checkpoint's frozen
/// snapshot, so a re-export after deletes is byte-identical.
#[test]
fn reexport_is_byte_identical_after_deletes() {
    let (sk, _) = signing_key(FIXTURE_KEY_SEED);
    let (_d, db) = open_test_db();
    // An earlier acme task (100) makes task 101's ordinal 2.
    db.write(|tx| {
        tx.execute(
            "INSERT INTO orgs (id, slug, display_name, created_at) VALUES ('acme', 'acme', 'Acme Org', '2026-11-20T00:00:00Z')",
            [],
        )?;
        tx.execute(
            "INSERT INTO tasks (id, org_id, title, created_at) VALUES (100, 'acme', 'earlier', '2026-11-19T00:00:00Z')",
            [],
        )?;
        Ok(())
    })
    .unwrap();
    let (hub_cp, org_cp) = populate_sample_db(&db, &sk, FIXTURE_KEY_ID);
    for cp in [&hub_cp, &org_cp] {
        let wrote = db.write(|tx| snapshot_checkpoint(tx, cp, "2026-11-25T12:06:00Z")).unwrap();
        assert!(wrote);
        let again = db.write(|tx| snapshot_checkpoint(tx, cp, "2026-11-25T12:07:00Z")).unwrap();
        assert!(!again, "a snapshot is written once");
    }
    let out = tempdir().unwrap();
    let r1h = db.read(|c| export_bundle(c, &out.path().join("h1"), &export_opts(&hub_cp))).unwrap();
    let r1o = db.read(|c| export_bundle(c, &out.path().join("o1"), &export_opts(&org_cp))).unwrap();
    assert!(r1h.withheld.classes.contains_key("session_credentials"));
    let rows: Vec<EvidenceRow> = std::fs::read_to_string(out.path().join("o1/evidence/rows.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(rows.iter().any(|r| r.task_id == Some(2)), "task 101 is acme's second task: {rows:?}");

    db.write(|tx| {
        tx.execute("DELETE FROM session_credentials", [])?;
        tx.execute("DELETE FROM tasks WHERE id = 100", [])?;
        tx.execute("DELETE FROM agent_tokens", [])?;
        Ok(())
    })
    .unwrap();
    let r2h = db.read(|c| export_bundle(c, &out.path().join("h2"), &export_opts(&hub_cp))).unwrap();
    let r2o = db.read(|c| export_bundle(c, &out.path().join("o2"), &export_opts(&org_cp))).unwrap();
    assert_eq!(r1h.manifest, r2h.manifest, "hub bundle drifted after deletes");
    assert_eq!(r1o.manifest, r2o.manifest, "org bundle drifted after deletes");
    // The snapshot cannot be rewritten or removed.
    assert!(db.write(|tx| Ok(tx.execute("DELETE FROM evidence_export_snapshot", [])?)).is_err());
    assert!(
        db.write(|tx| Ok(tx.execute("UPDATE evidence_export_snapshot SET snapshot = '{}'", [])?)).is_err()
    );
}

// ---------------------------------------------------------------------------
// Fix round 3 (#2716 S3b+S3c, reviews at d2d6763b): allow-list egress
// ---------------------------------------------------------------------------

/// Literals that look like channels but are not ledger channels (schema part
/// names, hostnames, test placeholders).
const NOT_CHANNELS: &[&str] =
    &["hub.db", "hub.db.away", "hub.example.com", "agent.x", "agent.y", "agent.future.channel"];

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let p = entry.path();
        if p.is_dir() {
            rust_sources(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

/// Every hub channel literal in the workspace's sources is classified for
/// egress on purpose: an exact export rule, a stub family, or a restricted
/// channel. A new channel that matches nothing fails here (it would be
/// stubbed as `unlisted_payload` at export, which is safe, but the table
/// must say so).
#[test]
fn every_hub_channel_is_classified_for_egress() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut files = Vec::new();
    for c in std::fs::read_dir(crates).unwrap().flatten() {
        let src = c.path().join("src");
        if src.is_dir() {
            rust_sources(&src, &mut files);
        }
    }
    let mut unclassified = std::collections::BTreeSet::new();
    let mut seen = 0usize;
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap();
        for (i, _) in text.match_indices('"') {
            let rest = &text[i + 1..];
            let Some(end) = rest.find('"') else { continue };
            let lit = &rest[..end];
            let is_channel_shape =
                ["agent.", "hub.", "evidence.", "github.credential."].iter().any(|p| lit.starts_with(p))
                    && lit.len() < 80
                    && lit
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_'))
                    && !lit.ends_with('.');
            if !is_channel_shape || NOT_CHANNELS.contains(&lit) {
                continue;
            }
            // Schema part names (`github.v1`, `evidence_key_store.v1`) are not channels.
            if lit.split('.').any(|seg| {
                seg.len() > 1 && seg.starts_with('v') && seg[1..].bytes().all(|b| b.is_ascii_digit())
            }) {
                continue;
            }
            seen += 1;
            if ua_store::evidence_bundle::rule_for(lit).is_none()
                && !ua_store::evidence_bundle::is_restricted_channel(lit)
            {
                unclassified.insert(format!("{lit} ({})", f.display()));
            }
        }
    }
    // Templated channels (`format!("agent.work_proposal.{kind}")`): the
    // literal prefix up to the first `{` must have a rule of its own.
    let mut files = Vec::new();
    for c in std::fs::read_dir(crates).unwrap().flatten() {
        let src = c.path().join("src");
        if src.is_dir() {
            rust_sources(&src, &mut files);
        }
    }
    let mut templated = 0usize;
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap();
        for (i, _) in text.match_indices("format!(\"") {
            let rest = &text[i + "format!(\"".len()..];
            let Some(end) = rest.find('{') else { continue };
            let lit = &rest[..end];
            if lit.contains('"')
                || !["agent.", "hub.", "evidence."].iter().any(|p| lit.starts_with(p))
                || !lit.ends_with('.')
            {
                continue;
            }
            let prefix = lit.trim_end_matches('.');
            if prefix.split('.').count() < 2 {
                continue;
            }
            templated += 1;
            let covered = ua_store::evidence_bundle::rule_for(&format!("{prefix}.x")).is_some()
                || ua_store::evidence_bundle::is_restricted_channel(&format!("{prefix}.x"));
            if !covered {
                unclassified.insert(format!("{lit}{{..}} ({})", f.display()));
            }
        }
    }
    assert!(templated >= 4, "the scan found only {templated} templated channels");
    assert!(seen > 100, "the scan found only {seen} channel literals");
    assert!(
        unclassified.is_empty(),
        "classify these channels in export_schema::CHANNEL_RULES: {unclassified:#?}"
    );
}

fn seed_hub_rows(rows: &[(&str, Value)]) -> (tempfile::TempDir, Db, String) {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let (dir, db) = open_test_db();
    let cp = db
        .write(|tx| {
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            for (ch, payload) in rows {
                ledger::append(tx, EventInput::new("default", *ch, payload.clone()).by("builder-1"))?;
            }
            write_hub_cp_at_head(tx, "cp-rows", &sk, FIXTURE_KEY_ID)
        })
        .unwrap();
    (dir, db, cp)
}

/// Owner decision (allow-list): client `sdk.*` payloads never leave in clear,
/// whatever their keys (review B-B1 matrix); hub rows with free text or a
/// scanner hit are stubbed and never block the export (A-NB1, B-S3); the
/// hub's own typed rows export in clear (session credentials, MCP revokes).
#[test]
fn egress_is_an_allow_list_and_row_contents_never_block_export() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust = BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk });
    let plants = [
        json!({ "signing_key": "FAKE-PLANTED-SIGNING-0001" }),
        json!({ "access_key": "FAKE-PLANTED-ACCESS-0002" }),
        json!({ "passcode": "FAKE-PLANTED-PASSCODE-0003" }),
        json!({ "secrets": [70, 65, 75, 69, 45, 80, 76, 65, 78, 84] }),
        json!({ "cmd": "psql 'password=FAKE-PLANTED-DSN-0005'" }),
        json!({ "note": "{'password': 'FAKE-PLANTED-REPR-0006'}" }),
        json!({ "passw\u{0585}rd": "FAKE-PLANTED-ARMENIAN-0007" }),
        json!({ "headers": "Cookie: session=FAKE-PLANTED-COOKIE-0008" }),
        json!({ "note": "see ghp_0123456789abcdefFAKEFAKEFAKEFAKE0123" }),
        json!({ "token_count": "12" }),
    ];
    let mut rows: Vec<(&str, Value)> = plants.iter().map(|p| ("sdk.note", p.clone())).collect();
    rows.push((
        "agent.task.created",
        json!({ "task_id": 1, "title": "Rotate Bearer tokens on the gateway" }),
    ));
    rows.push(("agent.token.issued", json!({ "agent": "ghp_0123456789abcdefFAKEFAKEFAKE", "token_id": 9 })));
    rows.push((
        "hub.session_credential.minted",
        json!({ "credential_id": "a1b2c3d4e5f60718", "item_id": 1, "attempt": 1, "task_id": 42,
                "run_id": "run-001", "tools": ["fs_read"], "superseded": [] }),
    ));
    rows.push((
        "agent.mcp_server",
        json!({ "op": "revoked", "name": "srv", "spec_sha256": "abc", "approval_id": 3,
                "orphaned_secrets": ["GITHUB_DEPLOY_NAME"] }),
    ));
    let (_d, db, cp) = seed_hub_rows(&rows);
    let out = tempdir().unwrap();
    let dir = out.path().join("b");
    export_signed(&db, &cp, &dir, &sk);
    let text = std::fs::read_to_string(dir.join("ledger/events.jsonl")).unwrap();
    for needle in ["FAKE-PLANTED", "70,65,75,69", "Rotate Bearer", "ghp_0123", "\"12\""] {
        assert!(!text.contains(needle), "{needle} left the hub in clear");
    }
    let evs = read_events(&dir);
    let class_of = |ch: &str| -> Vec<Option<String>> {
        evs.iter()
            .filter(|e| e.channel == ch || (e.redacted && ch.is_empty()))
            .map(|e| e.redacted_class.clone())
            .collect()
    };
    let stubs: Vec<String> = evs.iter().filter_map(|e| e.redacted_class.clone()).collect();
    assert_eq!(stubs.iter().filter(|c| *c == CLASS_UNLISTED_PAYLOAD).count(), plants.len());
    assert!(stubs.iter().any(|c| c == CLASS_FREE_TEXT_PAYLOAD), "{stubs:?}");
    assert!(stubs.iter().any(|c| c == CLASS_SCANNER_WITHHELD), "{stubs:?}");
    assert_eq!(class_of("hub.session_credential.minted"), vec![None], "typed hub row exports in clear");
    assert_eq!(class_of("agent.mcp_server"), vec![None]);
    let withheld: WithheldReport = read_json(&dir.join("withheld.json"));
    assert_eq!(withheld.classes.get(CLASS_UNLISTED_PAYLOAD), Some(&(plants.len() as u64)));
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    assert_eq!(v.completeness.status, ClaimStatus::Partial, "stubs drop completeness to partial");

    // A client row put back in clear (hash still valid) is refused.
    let raw: (String, String) = db
        .read(|c| {
            Ok(c.query_row(
                "SELECT channel, payload FROM event_log WHERE channel = 'sdk.note' LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .unwrap();
    let mut evs = read_events(&dir);
    let ev = evs
        .iter_mut()
        .find(|e| e.redacted && e.redacted_class.as_deref() == Some(CLASS_UNLISTED_PAYLOAD))
        .unwrap();
    ev.channel = raw.0;
    ev.payload = raw.1;
    ev.originator = Some("builder-1".into());
    ev.redacted = false;
    ev.redacted_class = None;
    write_events(&dir, &evs);
    bump_withheld(&dir, CLASS_UNLISTED_PAYLOAD, 0);
    remanifest_and_resign(&dir, &sk, false);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert_eq!(v.exit_code, 1, "{v:?}");
    assert!(
        matches!(v.reason.as_deref(), Some("unlisted_payload_in_clear" | "withheld_count_mismatch")),
        "{v:?}"
    );
}

fn release_seed(resolutions: &'static [(&'static str, &'static str)], second_policy: bool) -> ReleaseSeed {
    ReleaseSeed {
        policy: Some(
            json!({ "version": 1, "rules": [{ "tool": "deliverable_release", "action": "require_approval" }] }),
        ),
        config_event: true,
        requester: "builder-1",
        resolver: "operator",
        second_policy,
        resolutions,
    }
}

/// NB2: the snapshot table refuses `INSERT OR REPLACE`, `REPLACE` and rows
/// for a checkpoint that does not exist; a snapshot bound to another
/// checkpoint is refused at export. `evidence_checkpoint` and `evidence_key`
/// refuse REPLACE too (`evidence_key_store.v3.no_replace`).
#[test]
fn snapshot_and_checkpoint_rows_cannot_be_replaced_or_planted() {
    let (sk, _) = signing_key(FIXTURE_KEY_SEED);
    let (_d, db) = open_test_db();
    let (hub_cp, org_cp) = populate_sample_db(&db, &sk, FIXTURE_KEY_ID);
    db.write(|tx| snapshot_checkpoint(tx, &hub_cp, "2026-11-25T12:06:00Z")).unwrap();
    for sql in [
        "INSERT OR REPLACE INTO evidence_export_snapshot (checkpoint_id, snapshot, created_at) VALUES ('cp-hub-1', '{}', 'x')",
        "REPLACE INTO evidence_export_snapshot (checkpoint_id, snapshot, created_at) VALUES ('cp-hub-1', '{}', 'x')",
        "INSERT INTO evidence_export_snapshot (checkpoint_id, snapshot, created_at) VALUES ('cp-future', '{}', 'x')",
        "INSERT OR REPLACE INTO evidence_checkpoint SELECT checkpoint_id, class, org_id, seq, hash, window_start, \
         window_end, global_from_hash, global_head_hash, org_row_count, org_chain_hash, key_id, signed_at, digest, \
         NULL, created_at FROM evidence_checkpoint WHERE checkpoint_id = 'cp-hub-1'",
        "INSERT OR REPLACE INTO evidence_key SELECT key_id, algorithm, '00', created_at, retired_at, revoked_at, note \
         FROM evidence_key",
    ] {
        let r = db.write(|tx| Ok(tx.execute(sql, [])?));
        assert!(r.is_err(), "{sql} must be refused");
    }
    // A snapshot captured for one checkpoint and stored under another's id
    // is refused at export.
    let foreign = db
        .read(|c| {
            let cp = ua_store::evidence::checkpoint_get(c, &hub_cp)?.unwrap();
            ua_store::evidence_bundle::snapshot::snapshot_capture(c, &cp)
        })
        .unwrap();
    db.write(|tx| {
        tx.execute(
            "INSERT INTO evidence_export_snapshot (checkpoint_id, snapshot, created_at) VALUES (?1, ?2, 'x')",
            params![org_cp, String::from_utf8(to_canonical_bytes(&foreign).unwrap()).unwrap()],
        )?;
        Ok(())
    })
    .unwrap();
    let out = tempdir().unwrap();
    let err = db.read(|c| export_bundle(c, &out.path().join("o"), &export_opts(&org_cp))).unwrap_err();
    assert!(err.to_string().contains("different checkpoint"), "{err}");
}

/// B2/NS1/NS2: the policy in force is the verifier's choice from the
/// hash-verified `agent.config.revision` events and the resolved event's
/// time; neither a backdated `decided_at` nor an edited or shortened
/// `policy/revisions.json` moves it.
#[test]
fn policy_in_force_comes_from_config_events_not_receipt_inputs() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let cp = seed_release_hub(&db, &sk, &pk, &release_seed(&[], true));
    let out = tempdir().unwrap();
    let base = out.path().join("base");
    export_signed(&db, &cp, &base, &sk);
    let v = verify_bundle_dir(&base, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    let rec: ApprovalReceipt = read_json(&base.join("approvals/10.json"));
    assert_eq!(rec.policy_revision, Some(2), "the honest receipt cites the revision in force");

    // A: decided_at moved before the request, citing rev 1.
    let t = tempdir().unwrap();
    copy_dir_recursive(&base, t.path());
    edit_receipt(t.path(), 10, |r| {
        r.decided_at = "2026-11-20T00:02:00Z".into();
        r.policy_revision = Some(1);
    });
    remanifest_and_resign(t.path(), &sk, false);
    assert_refused(&verify_bundle_dir(t.path(), &trust).unwrap(), "receipt_decided_at_out_of_range");
    // B: a decided_at that is not RFC 3339.
    let t = tempdir().unwrap();
    copy_dir_recursive(&base, t.path());
    edit_receipt(t.path(), 10, |r| {
        r.decided_at = "!".into();
        r.policy_revision = None;
        r.policy_digest = None;
    });
    remanifest_and_resign(t.path(), &sk, false);
    assert_refused(&verify_bundle_dir(t.path(), &trust).unwrap(), "receipt_decided_at_out_of_range");
    // B2: with the request event stubbed (no lower bound), a decided_at that
    // is not RFC 3339 is still refused, not compared lexically.
    let t = tempdir().unwrap();
    copy_dir_recursive(&base, t.path());
    let mut evs = read_events(t.path());
    let i = evs.iter().position(|e| e.channel == "agent.approval.requested").unwrap();
    let ulid = evs[i].ulid.clone();
    make_stub(&mut evs[i], CLASS_FREE_TEXT_PAYLOAD);
    write_events(t.path(), &evs);
    let rows_path = t.path().join("evidence/rows.jsonl");
    let kept: String = std::fs::read_to_string(&rows_path)
        .unwrap()
        .lines()
        .filter(|l| !l.contains(ulid.as_str()))
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(&rows_path, kept).unwrap();
    bump_withheld(t.path(), CLASS_FREE_TEXT_PAYLOAD, 1);
    // An honest exporter reads a stubbed request's pair from the ledger and
    // names the stub's row.
    let stub_ref =
        ReceiptPairRef { seq: evs[i].seq, org_seq: None, head_hash: evs[i].entry_hash.clone().unwrap() };
    edit_receipt(t.path(), 10, |r| {
        r.requester_pair_source = Some(REQUESTER_PAIR_SOURCE_LEDGER.into());
        r.requester_pair_ref = Some(stub_ref);
    });
    remanifest_and_resign(t.path(), &sk, false);
    let v = verify_bundle_dir(t.path(), &trust).unwrap();
    assert!(v.ok, "control without the request event verifies: {v:?}");
    edit_receipt(t.path(), 10, |r| r.decided_at = "!".into());
    remanifest_and_resign(t.path(), &sk, false);
    assert_refused(&verify_bundle_dir(t.path(), &trust).unwrap(), "receipt_decided_at_out_of_range");
    // C: rev 2 deleted from the list while its config event stays.
    let t = tempdir().unwrap();
    copy_dir_recursive(&base, t.path());
    let pp = t.path().join("policy/revisions.json");
    let mut revs: Vec<PolicyRevisionRecord> = read_json(&pp);
    revs.retain(|r| r.revision != 2);
    write_json(&pp, &revs);
    remanifest_and_resign(t.path(), &sk, false);
    assert_refused(&verify_bundle_dir(t.path(), &trust).unwrap(), "policy_revision_missing");
    // D: rev 2's listed created_at pushed into the future does not move the
    // revision in force (the config event's time governs): the receipt
    // citing rev 2 still verifies, and one citing rev 1 is refused.
    let t = tempdir().unwrap();
    copy_dir_recursive(&base, t.path());
    let pp = t.path().join("policy/revisions.json");
    let mut revs: Vec<PolicyRevisionRecord> = read_json(&pp);
    revs.iter_mut().find(|r| r.revision == 2).unwrap().created_at = "2099-01-01T00:00:00Z".into();
    write_json(&pp, &revs);
    remanifest_and_resign(t.path(), &sk, false);
    assert!(verify_bundle_dir(t.path(), &trust).unwrap().ok);
    let p1 = revs.iter().find(|r| r.revision == 1).unwrap().document_sha256.clone();
    edit_receipt(t.path(), 10, |r| {
        r.policy_revision = Some(1);
        r.policy_digest = Some(p1);
    });
    remanifest_and_resign(t.path(), &sk, false);
    assert_refused(&verify_bundle_dir(t.path(), &trust).unwrap(), "receipt_policy_mismatch");
}

/// B3: release state comes from the full approval history. Approve then
/// revoke is `release_revoked`, a forged `released` is refused, and SoD runs
/// on every approve, not only the latest resolution.
#[test]
fn releases_follow_the_full_approval_history() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let out = tempdir().unwrap();

    // Approve, release, then revoke.
    let (_d, db) = open_test_db();
    let cp = seed_release_hub(
        &db,
        &sk,
        &pk,
        &release_seed(&[("approve", "operator"), ("revoke", "operator")], false),
    );
    let dir = out.path().join("revoked");
    export_signed(&db, &cp, &dir, &sk);
    let arts: Vec<ArtifactIndexEntry> = read_json(&dir.join("artifacts/index.json"));
    assert_eq!(arts[0].release_status, "release_revoked");
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    // Forging it back to released (with a receipt that covers it) is refused.
    let ap = dir.join("artifacts/index.json");
    let mut forged = arts.clone();
    forged[0].release_status = "released".into();
    forged[0].approval_id = Some(10);
    write_json(&ap, &forged);
    let cov = ua_store::evidence_bundle::CoveredArtifact {
        id: forged[0].id.clone(),
        revision: forged[0].revision,
        sha256: forged[0].sha256.clone(),
    };
    edit_receipt(&dir, 10, |r| r.covers = vec![cov]);
    remanifest_and_resign(&dir, &sk, false);
    assert_refused(&verify_bundle_dir(&dir, &trust).unwrap(), "release_not_bound");

    // A self-approval later revoked by someone else is still a violation.
    let (_d, db) = open_test_db();
    let cp = seed_release_hub(
        &db,
        &sk,
        &pk,
        &release_seed(&[("approve", "builder-1"), ("revoke", "operator")], false),
    );
    let dir = out.path().join("selfapprove");
    export_signed(&db, &cp, &dir, &sk);
    assert_refused(&verify_bundle_dir(&dir, &trust).unwrap(), "receipt_sod_violation");

    // Deny only: never released.
    let (_d, db) = open_test_db();
    let cp = seed_release_hub(&db, &sk, &pk, &release_seed(&[("deny", "operator")], false));
    let dir = out.path().join("denied");
    export_signed(&db, &cp, &dir, &sk);
    let arts: Vec<ArtifactIndexEntry> = read_json(&dir.join("artifacts/index.json"));
    assert_ne!(arts[0].release_status, "released");
    assert!(verify_bundle_dir(&dir, &trust).unwrap().ok);
}

/// B4: receipts and release state come from immutable ledger rows and the
/// snapshot, so a revoke, cancel or label change after the checkpoint
/// leaves the re-export byte-identical and verifiable.
#[test]
fn reexport_is_byte_identical_after_later_revoke_and_cancel() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let cp = seed_release_hub(&db, &sk, &pk, &release_seed(&[], false));
    db.write(|tx| snapshot_checkpoint(tx, &cp, "2026-11-25T12:06:00Z")).unwrap();
    let out = tempdir().unwrap();
    let r1 = db.read(|c| export_bundle(c, &out.path().join("a"), &export_opts(&cp))).unwrap();
    db.write(|tx| {
        tx.execute(
            "UPDATE approvals SET status = 'revoked', reason = 'later', resolved_by = 'someone', \
             resolved_transport = 'slack', resolved_at = '2030-01-01T00:00:00Z' WHERE id = 10",
            [],
        )?;
        tx.execute("UPDATE deliverable_releases SET cancelled_at = '2030-01-01T00:00:00Z'", [])?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.approval.resolved",
                json!({ "approval_id": 10, "decision": "revoke" }),
            ),
        )?;
        Ok(())
    })
    .unwrap();
    let r2 = db.read(|c| export_bundle(c, &out.path().join("b"), &export_opts(&cp))).unwrap();
    assert_eq!(r1.manifest, r2.manifest, "re-export drifted after a later revoke and cancel");
    for f in ["approvals/10.json", "artifacts/index.json"] {
        assert_eq!(
            std::fs::read(out.path().join("a").join(f)).unwrap(),
            std::fs::read(out.path().join("b").join(f)).unwrap(),
            "{f}"
        );
    }
    sign_bundle_offline(&out.path().join("b"), &sk);
    assert!(verify_bundle_dir(&out.path().join("b"), &trust).unwrap().ok);
}

/// NB3: exit-0 verdicts may not state something false. Stubs drop the
/// statuses to `partial`; a default-org bundle cannot hide its own approval as
/// `cross_org_events` under `--hub-bundle`; a hidden release is refused; and
/// forged artifact task/size fields are hub-asserted.
#[test]
fn exit_zero_statuses_never_overstate_what_is_bound() {
    let trust = fixture_trust();
    let (sk, _) = signing_key(FIXTURE_KEY_SEED);
    let base = verify_bundle_dir(&fixtures_root().join("good_hub"), &trust).unwrap();
    assert_eq!(base.approvals.status, ClaimStatus::Verified);
    assert_eq!(base.artifacts.status, ClaimStatus::Verified);

    // Stubbed approval with its receipt dropped: statuses are partial.
    let tmp = good_copy("good_hub");
    let mut evs = read_events(tmp.path());
    let i = evs.iter().position(|e| e.channel == "agent.approval.resolved").unwrap();
    let j = evs.iter().position(|e| e.channel == "agent.deliverable.released").unwrap();
    let ulids = [evs[i].ulid.clone(), evs[j].ulid.clone()];
    make_stub(&mut evs[i], CLASS_UNPARSEABLE_PAYLOAD);
    make_stub(&mut evs[j], CLASS_UNPARSEABLE_PAYLOAD);
    write_events(tmp.path(), &evs);
    std::fs::remove_file(tmp.path().join("approvals/10.json")).unwrap();
    let ap = tmp.path().join("artifacts/index.json");
    let mut arts: Vec<ArtifactIndexEntry> = read_json(&ap);
    arts[0].release_status = "unreleased".into();
    arts[0].approval_id = None;
    write_json(&ap, &arts);
    let rows_path = tmp.path().join("evidence/rows.jsonl");
    let kept: String = std::fs::read_to_string(&rows_path)
        .unwrap()
        .lines()
        .filter(|l| !ulids.iter().any(|u| l.contains(u.as_str())))
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(&rows_path, kept).unwrap();
    edit_manifest(tmp.path(), &sk, |m| {
        m.files.remove("approvals/10.json");
    });
    bump_withheld(tmp.path(), CLASS_UNPARSEABLE_PAYLOAD, 2);
    remanifest_and_resign(tmp.path(), &sk, false);
    let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
    assert!(v.ok, "{v:?}");
    for c in [&v.completeness, &v.approvals, &v.separation_of_duties, &v.artifacts] {
        assert_eq!(c.status, ClaimStatus::Partial, "{c:?}");
        assert!(!c.basis.starts_with("no approval resolved in this bundle's window"), "{c:?}");
    }

    // A hidden release (released event in clear, artifact says unreleased).
    let tmp = good_copy("good_hub");
    let ap = tmp.path().join("artifacts/index.json");
    let mut arts: Vec<ArtifactIndexEntry> = read_json(&ap);
    arts[0].release_status = "unreleased".into();
    arts[0].approval_id = None;
    write_json(&ap, &arts);
    edit_receipt(tmp.path(), 10, |r| r.covers.clear());
    remanifest_and_resign(tmp.path(), &sk, false);
    assert_refused(&verify_bundle_dir(tmp.path(), &trust).unwrap(), "release_hidden");

    // Forged task_id and size: the artifact is no longer bound.
    let tmp = good_copy("good_hub");
    let ap = tmp.path().join("artifacts/index.json");
    let mut arts: Vec<ArtifactIndexEntry> = read_json(&ap);
    arts[0].size = 1;
    write_json(&ap, &arts);
    remanifest_and_resign(tmp.path(), &sk, false);
    let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
    assert!(v.ok, "{v:?}");
    assert_eq!(v.artifacts.status, ClaimStatus::HubAsserted);

    // A default-org org bundle stubs its own approval as cross_org_events:
    // refused under --hub-bundle.
    let (_d, db) = open_test_db();
    populate_sample_db(&db, &sk, FIXTURE_KEY_ID);
    let (def_cp, hub_cp) = db
        .write(|tx| {
            let sum = compute_org_window_checkpoint(
                tx,
                "default",
                "2026-11-01T00:00:00Z",
                "2099-12-31T23:59:59Z",
                None,
            )?;
            let cp = Checkpoint {
                checkpoint_id: "cp-def".into(),
                class: CheckpointClass::Org,
                org_id: Some("default".into()),
                seq: None,
                hash: None,
                window: Some(sum.window),
                global_from_hash: Some(sum.global_from_hash),
                global_head_hash: Some(sum.global_head_hash),
                org_row_count: Some(sum.org_row_count),
                org_chain_hash: Some(sum.org_chain_hash),
                key_id: FIXTURE_KEY_ID.into(),
                signed_at: "2026-11-25T12:00:00Z".into(),
            };
            let d = checkpoint_write(tx, &cp, "2026-11-25T12:00:00Z")?;
            checkpoint_attach(tx, &cp.checkpoint_id, &sign_hex_digest(&sk, &d))?;
            let hub = write_hub_cp_at_head(tx, "cp-hub-late", &sk, FIXTURE_KEY_ID)?;
            Ok((cp.checkpoint_id, hub))
        })
        .unwrap();
    let out = tempdir().unwrap();
    let def_dir = out.path().join("def");
    let hub_dir = out.path().join("hub");
    export_signed(&db, &def_cp, &def_dir, &sk);
    export_signed(&db, &hub_cp, &hub_dir, &sk);
    let mut evs = read_events(&def_dir);
    let i = evs.iter().position(|e| e.channel == "agent.approval.resolved").unwrap();
    let ulid = evs[i].ulid.clone();
    make_stub(&mut evs[i], CLASS_CROSS_ORG_EVENTS);
    write_events(&def_dir, &evs);
    std::fs::remove_file(def_dir.join("approvals/1.json")).unwrap();
    let ap = def_dir.join("artifacts/index.json");
    let mut arts: Vec<ArtifactIndexEntry> = read_json(&ap);
    for a in &mut arts {
        a.release_status = "release_not_in_bundle".into();
        a.approval_id = None;
    }
    write_json(&ap, &arts);
    let rows_path = def_dir.join("evidence/rows.jsonl");
    let kept: String = std::fs::read_to_string(&rows_path)
        .unwrap()
        .lines()
        .filter(|l| !l.contains(ulid.as_str()))
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(&rows_path, kept).unwrap();
    edit_manifest(&def_dir, &sk, |m| {
        m.files.remove("approvals/1.json");
    });
    bump_withheld(&def_dir, CLASS_CROSS_ORG_EVENTS, 1);
    remanifest_and_resign(&def_dir, &sk, false);
    let hub_cc = load_verified_hub_cross_check(&hub_dir, &trust).unwrap().unwrap();
    let mut cc = trust.clone();
    cc.hub_cross_check = Some(hub_cc);
    assert_refused(&verify_bundle_dir(&def_dir, &cc).unwrap(), "unjustified_redaction");
}

/// Pins V11 (org approval event without a receipt), V12 (artifact-side
/// covers), M17 (placeholder labels outside a hub bundle's non-default
/// receipts), N25 (withheld counts follow the bundle window) and the
/// duplicate-receipt nit.
#[test]
fn pins_for_surviving_round_three_mutations() {
    let trust = fixture_trust();
    let (sk, _) = signing_key(FIXTURE_KEY_SEED);

    // V11: a default-org org bundle that drops a receipt.
    let (_d, db) = open_test_db();
    let (hub_cp, _) = populate_sample_db(&db, &sk, FIXTURE_KEY_ID);
    let def_cp = db
        .write(|tx| {
            let sum = compute_org_window_checkpoint(
                tx,
                "default",
                "2026-11-01T00:00:00Z",
                "2099-12-31T23:59:59Z",
                None,
            )?;
            let cp = Checkpoint {
                checkpoint_id: "cp-def-v11".into(),
                class: CheckpointClass::Org,
                org_id: Some("default".into()),
                seq: None,
                hash: None,
                window: Some(sum.window),
                global_from_hash: Some(sum.global_from_hash),
                global_head_hash: Some(sum.global_head_hash),
                org_row_count: Some(sum.org_row_count),
                org_chain_hash: Some(sum.org_chain_hash),
                key_id: FIXTURE_KEY_ID.into(),
                signed_at: "2026-11-25T12:00:00Z".into(),
            };
            let d = checkpoint_write(tx, &cp, "2026-11-25T12:00:00Z")?;
            checkpoint_attach(tx, &cp.checkpoint_id, &sign_hex_digest(&sk, &d))?;
            Ok(cp.checkpoint_id)
        })
        .unwrap();
    let out = tempdir().unwrap();
    let def_dir = out.path().join("def");
    export_signed(&db, &def_cp, &def_dir, &sk);
    assert!(verify_bundle_dir(&def_dir, &trust).unwrap().ok);
    let t = tempdir().unwrap();
    copy_dir_recursive(&def_dir, t.path());
    std::fs::remove_file(t.path().join("approvals/1.json")).unwrap();
    edit_manifest(t.path(), &sk, |m| {
        m.files.remove("approvals/1.json");
    });
    remanifest_and_resign(t.path(), &sk, false);
    let v = verify_bundle_dir(t.path(), &trust).unwrap();
    assert_eq!(v.exit_code, 1, "{v:?}");

    // Nit: a second org receipt bound to the same event.
    let t = tempdir().unwrap();
    copy_dir_recursive(&def_dir, t.path());
    let mut r: ApprovalReceipt = read_json(&t.path().join("approvals/1.json"));
    r.approval_id = 2;
    r.covers.clear();
    r.receipt_id = r.compute_receipt_id().unwrap();
    write_json(&t.path().join("approvals/2.json"), &r);
    remanifest_and_resign(t.path(), &sk, false);
    assert_refused(&verify_bundle_dir(t.path(), &trust).unwrap(), "cross_link_duplicate_receipt");

    // M17: a placeholder label in a default-organization receipt.
    let t = good_copy("good_hub");
    edit_receipt(t.path(), 10, |r| r.requester.label = LABEL_PLACEHOLDER.into());
    remanifest_and_resign(t.path(), &sk, false);
    assert_refused(&verify_bundle_dir(t.path(), &trust).unwrap(), "receipt_label_placeholder");

    // V12: a released artifact whose receipt covers nothing.
    let t = good_copy("good_hub");
    edit_receipt(t.path(), 10, |r| r.covers.clear());
    remanifest_and_resign(t.path(), &sk, false);
    assert_refused(&verify_bundle_dir(t.path(), &trust).unwrap(), "broken_artifact_trace");

    // N25: an incremental hub bundle counts only its own window's withheld rows.
    let full = db.read(|c| export_bundle(c, &out.path().join("full"), &export_opts(&hub_cp))).unwrap();
    let cp_seq: i64 = db
        .read(|c| {
            Ok(c.query_row("SELECT seq FROM evidence_checkpoint WHERE checkpoint_id = ?1", [&hub_cp], |r| {
                r.get(0)
            })?)
        })
        .unwrap();
    let mut inc = export_opts(&hub_cp);
    inc.from_seq = Some(cp_seq - 1);
    let part = db.read(|c| export_bundle(c, &out.path().join("inc"), &inc)).unwrap();
    assert!(full.withheld.classes.contains_key("session_credentials"), "{:?}", full.withheld);
    assert!(!part.withheld.classes.contains_key("session_credentials"), "{:?}", part.withheld);
    assert!(
        full.withheld.total > part.withheld.total,
        "full {:?} vs incremental {:?}",
        full.withheld,
        part.withheld
    );
}

/// M24/S2: verification is linear. The scanner and the artifact/release
/// bindings finish well inside a deadline on inputs that took minutes when
/// quadratic; the deadline fails the test instead of hanging it.
#[test]
fn verification_is_linear_on_large_unsigned_bundles() {
    let n = 6000usize;
    let mut events = Vec::new();
    let mut prev = GENESIS_HASH.to_string();
    let mut artifacts = Vec::new();
    for i in 0..n {
        let identity = format!("{:064x}", i + 1);
        let payload = json!({ "org_id": "default", "deliverable_id": i as i64 + 1, "task_id": 1,
                              "revision_id": i as i64 + 1, "rev_no": 1, "kind": "file", "identity": identity });
        let payload = ua_core::canonical::to_string(&payload);
        let ulid = format!("01SYN{i:021}");
        let ts = "2026-11-20T00:00:00Z";
        let eh = compute_entry_hash_v2(
            Some(&prev),
            &ulid,
            "agent.deliverable.revised",
            &payload,
            None,
            None,
            None,
            ts,
            None,
            "default",
        );
        events.push(BundleLedgerEvent {
            seq: Some(i as i64 + 1),
            org_seq: None,
            ulid,
            channel: "agent.deliverable.revised".into(),
            payload,
            originator: None,
            episode_id: None,
            causal_parent_id: None,
            created_at: ts.into(),
            dedupe_key: None,
            prev_hash: Some(prev.clone()),
            entry_hash: Some(eh.clone()),
            org_id: "default".into(),
            hash_v: HASH_V2,
            redacted: false,
            redacted_class: None,
        });
        prev = eh;
        artifacts.push(ArtifactIndexEntry {
            id: format!("deliverable:{}", i + 1),
            revision: 1,
            revision_id: i as i64 + 1,
            sha256: format!("{:064x}", n * 2 + i),
            size: 0,
            media_type: "application/octet-stream".into(),
            task_id: 1,
            run_id: None,
            attempt: None,
            policy_revision: None,
            approval_id: None,
            release_status: "unreleased".into(),
            recorded_at: "2026-11-20T00:00:00Z".into(),
            recorded_policy_revision: None,
            recorded_policy_document_sha256: None,
            recorded_policy_binding_mode: None,
            recorded_policy_authorization_id: None,
            recorded_approval_id: None,
            recorded_run_id: None,
            recorded_attempt: None,
            recorded_fence: None,
            recorded_binding_origin: None,
        });
    }
    let dir = tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("ledger")).unwrap();
    std::fs::create_dir_all(dir.path().join("evidence")).unwrap();
    std::fs::create_dir_all(dir.path().join("policy")).unwrap();
    std::fs::create_dir_all(dir.path().join("artifacts")).unwrap();
    write_events(dir.path(), &events);
    let timeline = ua_store::evidence_bundle::PolicyTimeline::default();
    let mut rows = String::new();
    for (pos, ev) in events.iter().enumerate() {
        let p: Value = serde_json::from_str(&ev.payload).unwrap();
        let row = ua_store::evidence_bundle::derive_evidence_row(pos, ev, &p, &timeline);
        rows.push_str(&String::from_utf8(to_canonical_bytes(&row).unwrap()).unwrap());
        rows.push('\n');
    }
    std::fs::write(dir.path().join("evidence/rows.jsonl"), rows).unwrap();
    write_json(&dir.path().join("artifacts/index.json"), &artifacts);
    write_json(&dir.path().join("policy/revisions.json"), &Vec::<PolicyRevisionRecord>::new());
    write_json(&dir.path().join("withheld.json"), &WithheldReport::default());
    let cp = Checkpoint {
        checkpoint_id: "cp-syn".into(),
        class: CheckpointClass::Hub,
        org_id: None,
        seq: Some(n as i64),
        hash: Some(prev),
        window: None,
        global_from_hash: None,
        global_head_hash: None,
        org_row_count: None,
        org_chain_hash: None,
        key_id: "k-syn".into(),
        signed_at: "2026-11-25T12:00:00Z".into(),
    };
    let cpf = BundleCheckpointFile {
        format: ua_store::evidence::CHECKPOINT_FORMAT.into(),
        digest: cp.digest(),
        checkpoint: cp,
        signature: None,
    };
    write_json(&dir.path().join("ledger/checkpoint.json"), &cpf);
    let mut files = BTreeMap::new();
    for rel in [
        "artifacts/index.json",
        "evidence/rows.jsonl",
        "ledger/checkpoint.json",
        "ledger/events.jsonl",
        "policy/revisions.json",
        "withheld.json",
    ] {
        files.insert(rel.to_string(), sha256_hex(&std::fs::read(dir.path().join(rel)).unwrap()));
    }
    let mut m = BundleManifest {
        anchor: None,
        canonicalization: None,
        merkle: None,
        format: "ua.evidence.bundle.v1".into(),
        class: CheckpointClass::Hub,
        org_id: None,
        artifact_content: "hash_only".into(),
        window: Window { start: "2026-11-20T00:00:00Z".into(), end: "2026-11-20T00:00:00Z".into() },
        counts: ua_store::evidence_bundle::ManifestCounts {
            events: n as u64,
            redacted_events: 0,
            unhashed_legacy_prefix: 0,
            approvals: 0,
            evidence_rows: n as u64,
            policy_revisions: 0,
            artifacts: n as u64,
            withheld_total: 0,
            computation_definitions: None,
        },
        files,
        digest: String::new(),
    };
    m.digest = m.recompute_digest().unwrap();
    write_json(&dir.path().join("manifest.json"), &m);

    let path = dir.path().to_path_buf();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let v = verify_bundle_dir(&path, &BundleVerifyTrust::default()).unwrap();
        let _ = tx.send(v);
    });
    let v =
        rx.recv_timeout(std::time::Duration::from_secs(60)).expect("verification did not finish within 60 s");
    assert_eq!(v.reason.as_deref(), Some("unsigned_checkpoint"), "{v:?}");
    assert_eq!(v.artifacts.status, ClaimStatus::HubAsserted);
}

// ---------------------------------------------------------------------------
// Fix round 4 (#2716 S3b+S3c, reviews at 3afef4dc)
// ---------------------------------------------------------------------------

/// The text of `evidence_bundle_snapshot.v1` as applied at d2d6763b. A part is
/// immutable once applied; later guards live in new parts.
const SNAPSHOT_V1_SQL_AT_D2D6763B: &str = "
CREATE TABLE IF NOT EXISTS evidence_export_snapshot (
    checkpoint_id TEXT PRIMARY KEY,
    snapshot TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS evidence_export_snapshot_no_update BEFORE UPDATE ON evidence_export_snapshot
BEGIN SELECT RAISE(ABORT, 'evidence export snapshots are append-only'); END;
CREATE TRIGGER IF NOT EXISTS evidence_export_snapshot_no_delete BEFORE DELETE ON evidence_export_snapshot
BEGIN SELECT RAISE(ABORT, 'evidence export snapshots are append-only'); END;
";

#[test]
fn snapshot_v1_part_is_byte_for_byte_the_applied_text() {
    assert_eq!(EXPORT_SNAPSHOT_PART.name, "evidence_bundle_snapshot.v1");
    assert_eq!(EXPORT_SNAPSHOT_PART.sql, SNAPSHOT_V1_SQL_AT_D2D6763B);
}

fn default_org_checkpoint(
    tx: &mut ua_store::WriteTx<'_>,
    sk: &SigningKey,
    id: &str,
) -> ua_core::UaResult<String> {
    let sum =
        compute_org_window_checkpoint(tx, "default", "2026-11-01T00:00:00Z", "2099-12-31T23:59:59Z", None)?;
    let cp = Checkpoint {
        checkpoint_id: id.into(),
        class: CheckpointClass::Org,
        org_id: Some("default".into()),
        seq: None,
        hash: None,
        window: Some(sum.window),
        global_from_hash: Some(sum.global_from_hash),
        global_head_hash: Some(sum.global_head_hash),
        org_row_count: Some(sum.org_row_count),
        org_chain_hash: Some(sum.org_chain_hash),
        key_id: FIXTURE_KEY_ID.into(),
        signed_at: "2026-11-25T12:00:00Z".into(),
    };
    let d = checkpoint_write(tx, &cp, "2026-11-25T12:00:00Z")?;
    checkpoint_attach(tx, &cp.checkpoint_id, &sign_hex_digest(sk, &d))?;
    Ok(cp.checkpoint_id)
}

/// r171h-1: a default-organization bundle stubs, as `cross_org_events`, every
/// allow-listed default-ledger row another organization owns (by payload
/// `org_id` or the snapshot's ids), and any row whose owner it cannot tell.
/// The hub-bundle cross-check accepts those stubs.
#[test]
fn default_org_bundles_stub_other_organizations_rows() {
    let (sk, _) = signing_key(FIXTURE_KEY_SEED);
    let trust = fixture_trust();
    let (_d, db) = open_test_db();
    populate_sample_db(&db, &sk, FIXTURE_KEY_ID);
    let (def_cp, hub_cp) = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
                 VALUES (77, 'acme', 101, 'commit', 'x', 'acme-builder-7', '2026-11-20T00:03:00Z')",
                [],
            )?;
            // Its revision row, as the hub writes it with the revised event.
            // The default-org bundle must neither carry nor require it.
            tx.execute(
                "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
                 VALUES (70, 'acme', 77, 1, ?1, 'acme-builder-7', '2026-11-20T00:03:00Z')",
                ["b".repeat(40)],
            )?;
            tx.execute(
                "INSERT INTO agent_tokens (id, org_id, agent_label, token_hash) VALUES (900, 'acme', 'acme-bot', 'h900')",
                [],
            )?;
            tx.execute("INSERT INTO agent_sessions (id, org_id) VALUES ('s-acme-1', 'acme')", [])?;
            for (ch, payload, by) in [
                (
                    "agent.deliverable.revised",
                    json!({ "org_id": "acme", "deliverable_id": 77, "task_id": 101, "revision_id": 70, "rev_no": 1,
                            "kind": "commit", "identity": "b".repeat(40), "repo": "acme-corp/project-nightingale" }),
                    "acme-builder-7",
                ),
                (
                    "agent.deliverable.release_authorized",
                    json!({ "task_id": 101, "deliverable_id": 77, "revision_id": 70, "sha256": "b".repeat(40),
                            "approval_id": 55, "approver": "cfo@acme.example",
                            "destination": "acme-layoff-plan-q3.pdf", "root_identity": "root" }),
                    "acme-builder-7",
                ),
                ("agent.token.issued", json!({ "agent": null, "token_id": 900 }), "system"),
                // The payload's org_id names the owner even when an id would
                // match one of the default organization's.
                (
                    "agent.deliverable.created",
                    json!({ "org_id": "acme", "deliverable_id": 1, "task_id": 42, "kind": "file",
                            "repo": "acme-corp/misfiled" }),
                    "acme-builder-7",
                ),
                ("hub.session_credential.refused", json!({ "check": "expired" }), "system"),
                ("agent.session.reaped", json!({ "session_ids": ["s-acme-1"], "count": 1 }), "system"),
            ] {
                ledger::append(tx, EventInput::new("default", ch, payload).by(by))?;
            }
            let def = default_org_checkpoint(tx, &sk, "cp-def-r4")?;
            let hub = write_hub_cp_at_head(tx, "cp-hub-r4", &sk, FIXTURE_KEY_ID)?;
            Ok((def, hub))
        })
        .unwrap();
    let out = tempdir().unwrap();
    let def_dir = out.path().join("def");
    let hub_dir = out.path().join("hub");
    export_signed(&db, &def_cp, &def_dir, &sk);
    export_signed(&db, &hub_cp, &hub_dir, &sk);
    let text = std::fs::read_to_string(def_dir.join("ledger/events.jsonl")).unwrap();
    for needle in [
        "acme-builder-7",
        "project-nightingale",
        "acme-layoff-plan-q3.pdf",
        "cfo@acme.example",
        "\"org_id\":\"acme\"",
        "acme-corp",
        "misfiled",
        "s-acme-1",
        "cp-org-acme-1",
    ] {
        assert!(!text.contains(needle), "default-org bundle carries {needle:?}");
    }
    // The hub checkpoint's rows are the default organization's.
    assert!(text.contains("cp-hub-1"), "the hub checkpoint's rows are stubbed");
    let evs = read_events(&def_dir);
    // Exactly these rows are `cross_org_events` stubs (by ulid): acme's task
    // and deliverable created (fixture), acme's org checkpoint written and
    // signed, the revised and release rows of acme's deliverable 77, acme's
    // token 900, the misfiled deliverable row, the ownerless credential
    // refusal, and acme's session reap.
    let expected: BTreeMap<String, String> = db
        .read(|c| {
            let mut stmt = c.prepare(
                "SELECT ulid, channel FROM event_log WHERE org_id = 'default' AND (\
                   (channel = 'agent.task.created' AND originator = 'system') \
                   OR (channel = 'agent.deliverable.created' AND payload LIKE '%\"org_id\":\"acme\"%') \
                   OR (channel LIKE 'evidence.checkpoint.%' AND payload LIKE '%cp-org-acme-1%') \
                   OR (channel LIKE 'agent.deliverable.%' AND payload LIKE '%\"deliverable_id\":77%') \
                   OR (channel = 'agent.token.issued' AND payload LIKE '%900%') \
                   OR channel IN ('hub.session_credential.refused', 'agent.session.reaped'))",
            )?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok(rows.collect::<Result<BTreeMap<String, String>, _>>()?)
        })
        .unwrap();
    assert_eq!(expected.len(), 10, "{expected:?}");
    let stubbed: BTreeMap<String, String> = evs
        .iter()
        .filter(|e| e.redacted_class.as_deref() == Some(CLASS_CROSS_ORG_EVENTS))
        .map(|e| (e.ulid.clone(), expected.get(&e.ulid).cloned().unwrap_or_else(|| "unexpected".into())))
        .collect();
    assert_eq!(stubbed, expected, "the cross-org stubs are exactly the other organizations' rows");
    let v = verify_bundle_dir(&def_dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    let hub_cc = load_verified_hub_cross_check(&hub_dir, &trust).unwrap().unwrap();
    let mut cc = trust.clone();
    cc.hub_cross_check = Some(hub_cc);
    let v = verify_bundle_dir(&def_dir, &cc).unwrap();
    assert!(v.ok, "honest cross-org stubs pass the hub cross-check: {v:?}");
}

/// G09: a default-organization approval row written with the neutral
/// originator but with its labels set is the default organization's own; a
/// `cross_org_events` stub of it is refused under `--hub-bundle`.
#[test]
fn cross_org_stub_of_a_labelled_system_approval_row_is_refused() {
    let (sk, _) = signing_key(FIXTURE_KEY_SEED);
    let trust = fixture_trust();
    let (_d, db) = open_test_db();
    populate_sample_db(&db, &sk, FIXTURE_KEY_ID);
    let (def_cp, hub_cp) = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, created_at, updated_at, resolved_at) \
                 VALUES (12, 'default', 'x', '{}', 'builder-1', 'denied', 'operator', '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
                [],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.approval.requested",
                    json!({ "approval_id": 12, "tool": "x", "requested_by": "builder-1", "payload_sha256": "ab" }),
                )
                .by("builder-1"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.approval.resolved",
                    json!({ "approval_id": 12, "tool": "x", "decision": "deny", "resolved_by": "operator",
                            "transport": "ui", "payload_sha256": "ab" }),
                )
                .by("system"),
            )?;
            let def = default_org_checkpoint(tx, &sk, "cp-def-g09")?;
            let hub = write_hub_cp_at_head(tx, "cp-hub-g09", &sk, FIXTURE_KEY_ID)?;
            Ok((def, hub))
        })
        .unwrap();
    let out = tempdir().unwrap();
    let def_dir = out.path().join("def");
    let hub_dir = out.path().join("hub");
    export_signed(&db, &def_cp, &def_dir, &sk);
    export_signed(&db, &hub_cp, &hub_dir, &sk);
    let mut evs = read_events(&def_dir);
    let i = evs
        .iter()
        .position(|e| e.channel == "agent.approval.resolved" && e.payload.contains("\"approval_id\":12"))
        .unwrap();
    let ulid = evs[i].ulid.clone();
    make_stub(&mut evs[i], CLASS_CROSS_ORG_EVENTS);
    write_events(&def_dir, &evs);
    let receipt = std::fs::read_dir(def_dir.join("approvals"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| std::fs::read_to_string(p).unwrap().contains(&evs[i].entry_hash.clone().unwrap()))
        .unwrap();
    let rel = format!("approvals/{}", receipt.file_name().unwrap().to_string_lossy());
    std::fs::remove_file(&receipt).unwrap();
    let rows_path = def_dir.join("evidence/rows.jsonl");
    let kept: String = std::fs::read_to_string(&rows_path)
        .unwrap()
        .lines()
        .filter(|l| !l.contains(ulid.as_str()))
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(&rows_path, kept).unwrap();
    edit_manifest(&def_dir, &sk, |m| {
        m.files.remove(&rel);
    });
    bump_withheld(&def_dir, CLASS_CROSS_ORG_EVENTS, 1);
    remanifest_and_resign(&def_dir, &sk, false);
    let hub_cc = load_verified_hub_cross_check(&hub_dir, &trust).unwrap().unwrap();
    let mut cc = trust.clone();
    cc.hub_cross_check = Some(hub_cc);
    assert_refused(&verify_bundle_dir(&def_dir, &cc).unwrap(), "unjustified_redaction");
}

/// R4-B1: the reported release status must equal the one the hash-verified
/// rows give, in both directions: a revoked release cannot be relabelled as
/// never released, nor an unreleased revision as revoked.
#[test]
fn release_status_must_equal_the_derived_state_in_both_directions() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let cp = seed_release_hub(
        &db,
        &sk,
        &pk,
        &release_seed(&[("approve", "operator"), ("revoke", "operator")], false),
    );
    let out = tempdir().unwrap();
    let dir = out.path().join("b");
    export_signed(&db, &cp, &dir, &sk);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    assert_eq!(v.artifacts.status, ClaimStatus::Verified);
    for forged in ["unreleased", "release_not_in_bundle", "not_provable_in_org_bundle"] {
        let t = tempdir().unwrap();
        copy_dir_recursive(&dir, t.path());
        let ap = t.path().join("artifacts/index.json");
        let mut arts: Vec<ArtifactIndexEntry> = read_json(&ap);
        arts[0].release_status = forged.into();
        write_json(&ap, &arts);
        remanifest_and_resign(t.path(), &sk, false);
        let v = verify_bundle_dir(t.path(), &trust).unwrap();
        assert_eq!(v.exit_code, 1, "{forged}: {v:?}");
        assert!(
            matches!(v.reason.as_deref(), Some("release_status_mismatch" | "broken_artifact_trace")),
            "{forged}: {v:?}"
        );
    }
    // The other direction: a never-released revision reported as revoked.
    let (_d, db) = open_test_db();
    let cp = seed_release_hub(&db, &sk, &pk, &release_seed(&[("deny", "operator")], false));
    let dir = out.path().join("denied");
    export_signed(&db, &cp, &dir, &sk);
    let ap = dir.join("artifacts/index.json");
    let mut arts: Vec<ArtifactIndexEntry> = read_json(&ap);
    assert_ne!(arts[0].release_status, "release_revoked");
    arts[0].release_status = "release_revoked".into();
    write_json(&ap, &arts);
    remanifest_and_resign(&dir, &sk, false);
    assert_refused(&verify_bundle_dir(&dir, &trust).unwrap(), "release_status_mismatch");
}

/// r171h-4: an `INSERT OR REPLACE` that names an existing `rowid` with a new
/// key is refused on the snapshot table, `evidence_checkpoint` and
/// `evidence_key`, so no guarded row can be evicted and re-planted.
#[test]
fn rowid_replace_cannot_evict_guarded_rows() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let (_d, db) = open_test_db();
    let (hub_cp, _) = populate_sample_db(&db, &sk, FIXTURE_KEY_ID);
    db.write(|tx| {
        snapshot_checkpoint(tx, &hub_cp, "2026-11-25T12:06:00Z")?;
        key_add(tx, "k-next", &pk, "2026-11-25T00:00:00Z", None)?;
        Ok(())
    })
    .unwrap();
    for sql in [
        "INSERT OR REPLACE INTO evidence_export_snapshot (rowid, checkpoint_id, snapshot, created_at) \
         SELECT rowid, 'cp-org-acme-1', '{}', 'x' FROM evidence_export_snapshot WHERE checkpoint_id = 'cp-hub-1'",
        "INSERT OR REPLACE INTO evidence_checkpoint (rowid, checkpoint_id, class, org_id, seq, hash, window_start, \
         window_end, global_from_hash, global_head_hash, org_row_count, org_chain_hash, key_id, signed_at, digest, \
         signature, created_at) SELECT rowid, 'cp-evict', class, org_id, seq, hash, window_start, window_end, \
         global_from_hash, global_head_hash, org_row_count, org_chain_hash, key_id, signed_at, digest, NULL, \
         created_at FROM evidence_checkpoint WHERE checkpoint_id = 'cp-hub-1'",
        "INSERT OR REPLACE INTO evidence_key (rowid, key_id, algorithm, public_key, created_at) \
         SELECT rowid, 'k-evict', algorithm, public_key, created_at FROM evidence_key WHERE key_id = 'k-next'",
    ] {
        let r = db.write(|tx| Ok(tx.execute(sql, [])?));
        assert!(r.is_err(), "{sql} must be refused");
    }
    let sig: Option<String> = db
        .read(|c| {
            Ok(c.query_row(
                "SELECT signature FROM evidence_checkpoint WHERE checkpoint_id = 'cp-hub-1'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert!(sig.is_some(), "the signed checkpoint keeps its signature");
    let keys: i64 = db
        .read(|c| {
            Ok(c.query_row("SELECT COUNT(*) FROM evidence_key WHERE key_id = 'k-next'", [], |r| r.get(0))?)
        })
        .unwrap();
    assert_eq!(keys, 1);
}

/// A snapshot stored in the first format (before checkpoint binding) is
/// refused with a clear error rather than misread.
#[test]
fn a_v1_snapshot_is_refused_clearly() {
    let (sk, _) = signing_key(FIXTURE_KEY_SEED);
    let (_d, db) = open_test_db();
    let (hub_cp, _) = populate_sample_db(&db, &sk, FIXTURE_KEY_ID);
    db.write(|tx| {
        tx.execute(
            "INSERT INTO evidence_export_snapshot (checkpoint_id, snapshot, created_at) VALUES (?1, ?2, 'x')",
            params![hub_cp, r#"{"format":"ua.evidence.export_snapshot.v1","cutoff_ts":"x"}"#],
        )?;
        Ok(())
    })
    .unwrap();
    let out = tempdir().unwrap();
    let err = db.read(|c| export_bundle(c, &out.path().join("b"), &export_opts(&hub_cp))).unwrap_err();
    assert!(err.to_string().contains("ua.evidence.export_snapshot.v1"), "{err}");
}

/// r171h-2: "no policy in force" is proven only by a bundle that starts at
/// genesis. In an incremental bundle whose policy was committed before the
/// window, SoD and approvals stay hub-asserted, and dropping the pre-window
/// revision to claim "none in force" does not upgrade them.
#[test]
fn no_policy_in_force_is_proven_only_from_genesis() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let (_d, db) = open_test_db();
    let cp = seed_release_hub(&db, &sk, &pk, &release_seed(&[], false));
    let (from_seq, from_hash): (i64, String) = db
        .read(|c| {
            Ok(c.query_row(
                "SELECT seq, entry_hash FROM event_log WHERE channel = 'agent.config.revision' ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .unwrap();
    let out = tempdir().unwrap();
    let dir = out.path().join("inc");
    let mut opts = export_opts(&cp);
    opts.from_seq = Some(from_seq);
    db.read(|c| export_bundle(c, &dir, &opts)).unwrap();
    sign_bundle_offline(&dir, &sk);
    let mut trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    trust.pinned_hub = Some(PinnedHubHead { seq: from_seq, hash: from_hash });
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    assert_eq!(v.separation_of_duties.status, ClaimStatus::HubAsserted, "{v:?}");
    // Tamper: drop the pre-window revision and cite none.
    write_json(&dir.join("policy/revisions.json"), &Vec::<PolicyRevisionRecord>::new());
    edit_receipt(&dir, 10, |r| {
        r.policy_revision = None;
        r.policy_digest = None;
    });
    rewrite_jsonl::<EvidenceRow>(&dir.join("evidence/rows.jsonl"), |r| r.policy_revision = None);
    let ap = dir.join("artifacts/index.json");
    let mut arts: Vec<ArtifactIndexEntry> = read_json(&ap);
    for a in &mut arts {
        a.policy_revision = None;
    }
    write_json(&ap, &arts);
    remanifest_and_resign(&dir, &sk, false);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    assert_eq!(v.separation_of_duties.status, ClaimStatus::HubAsserted, "{v:?}");
    assert_eq!(v.approvals.status, ClaimStatus::HubAsserted, "{v:?}");
}

/// r171h-3: an unhashed legacy row never makes a claim verified: a legacy
/// `agent.config.revision` does not bind its policy.
#[test]
fn unhashed_legacy_rows_never_bind_a_claim() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let doc = json!({ "version": 1, "rules": [] });
    let doc_canon = ua_core::canonical::to_string(&doc);
    let doc_sha = sha256_hex(doc_canon.as_bytes());
    let (_d, db) = open_test_db();
    db.write(|tx| {
        let payload = json!({ "schema": 1, "kind": "policy", "revision": 1, "action": "commit", "actor": "operator",
                              "document_sha256": doc_sha, "raw_sha256": doc_sha, "approval_id": null, "diff": "" });
        tx.execute(
            "INSERT INTO event_log (ulid, channel, payload, originator, created_at, org_id, hash_v) \
             VALUES ('01LEGCFG00000000000000001', 'agent.config.revision', ?1, 'operator', '2026-10-01T00:00:00Z', 'default', 1)",
            [ua_core::canonical::to_string(&payload)],
        )?;
        tx.execute(
            "INSERT INTO config_revisions (kind, revision, action, actor, document, document_sha256, raw_sha256, created_at) \
             VALUES ('policy', 1, 'commit', 'operator', ?1, ?2, ?2, '2026-10-01T00:00:00Z')",
            params![doc_canon, doc_sha],
        )?;
        Ok(())
    })
    .unwrap();
    let cp = seed_release_hub(&db, &sk, &pk, &ReleaseSeed { policy: None, ..release_seed(&[], false) });
    let out = tempdir().unwrap();
    let dir = out.path().join("b");
    export_signed(&db, &cp, &dir, &sk);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    assert_eq!(v.unhashed_legacy_prefix.count, 1);
    assert_eq!(v.separation_of_duties.status, ClaimStatus::HubAsserted, "{v:?}");
}

/// R4-S2: `approvals.run_id` (dispatch) and `approvals.payload` (relay strip)
/// change after the resolution; the receipt takes them from the frozen
/// snapshot, so the re-export is byte-identical.
#[test]
fn reexport_is_byte_identical_after_run_link_and_payload_strip() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let (_d, db) = open_test_db();
    let cp = seed_release_hub(&db, &sk, &pk, &release_seed(&[], false));
    db.write(|tx| {
        tx.execute("UPDATE approvals SET run_id = NULL WHERE id = 10", [])?;
        Ok(())
    })
    .unwrap();
    db.write(|tx| snapshot_checkpoint(tx, &cp, "2026-11-25T12:06:00Z")).unwrap();
    let out = tempdir().unwrap();
    let r1 = db.read(|c| export_bundle(c, &out.path().join("a"), &export_opts(&cp))).unwrap();
    db.write(|tx| {
        tx.execute("UPDATE approvals SET run_id = 'run-9' WHERE id = 10", [])?;
        tx.execute("UPDATE approvals SET payload = '{\"stripped\":true}' WHERE id = 10", [])?;
        Ok(())
    })
    .unwrap();
    let r2 = db.read(|c| export_bundle(c, &out.path().join("b"), &export_opts(&cp))).unwrap();
    assert_eq!(r1.manifest, r2.manifest);
    assert_eq!(
        std::fs::read(out.path().join("a/approvals/10.json")).unwrap(),
        std::fs::read(out.path().join("b/approvals/10.json")).unwrap()
    );
}

fn synthetic_hub_bundle(
    dir: &Path,
    events: Vec<BundleLedgerEvent>,
    artifacts: Vec<ArtifactIndexEntry>,
    policies: Vec<PolicyRevisionRecord>,
) {
    std::fs::create_dir_all(dir.join("ledger")).unwrap();
    std::fs::create_dir_all(dir.join("evidence")).unwrap();
    std::fs::create_dir_all(dir.join("policy")).unwrap();
    std::fs::create_dir_all(dir.join("artifacts")).unwrap();
    write_events(dir, &events);
    let timeline = ua_store::evidence_bundle::PolicyTimeline::build(&events, &policies);
    let mut rows = String::new();
    for (pos, ev) in
        events.iter().enumerate().filter(|(_, e)| ua_store::evidence_bundle::is_evidence_channel(&e.channel))
    {
        let p: Value = serde_json::from_str(&ev.payload).unwrap();
        let row = ua_store::evidence_bundle::derive_evidence_row(pos, ev, &p, &timeline);
        rows.push_str(&String::from_utf8(to_canonical_bytes(&row).unwrap()).unwrap());
        rows.push('\n');
    }
    std::fs::write(dir.join("evidence/rows.jsonl"), &rows).unwrap();
    write_json(&dir.join("artifacts/index.json"), &artifacts);
    write_json(&dir.join("policy/revisions.json"), &policies);
    write_json(&dir.join("withheld.json"), &WithheldReport::default());
    let last = events.last().unwrap();
    let cp = Checkpoint {
        checkpoint_id: "cp-syn".into(),
        class: CheckpointClass::Hub,
        org_id: None,
        seq: last.seq,
        hash: last.entry_hash.clone(),
        window: None,
        global_from_hash: None,
        global_head_hash: None,
        org_row_count: None,
        org_chain_hash: None,
        key_id: "k-syn".into(),
        signed_at: "2026-11-25T12:00:00Z".into(),
    };
    let cpf = BundleCheckpointFile {
        format: ua_store::evidence::CHECKPOINT_FORMAT.into(),
        digest: cp.digest(),
        checkpoint: cp,
        signature: None,
    };
    write_json(&dir.join("ledger/checkpoint.json"), &cpf);
    let mut files = BTreeMap::new();
    for rel in [
        "artifacts/index.json",
        "evidence/rows.jsonl",
        "ledger/checkpoint.json",
        "ledger/events.jsonl",
        "policy/revisions.json",
        "withheld.json",
    ] {
        files.insert(rel.to_string(), sha256_hex(&std::fs::read(dir.join(rel)).unwrap()));
    }
    let mut m = BundleManifest {
        anchor: None,
        canonicalization: None,
        merkle: None,
        format: "ua.evidence.bundle.v1".into(),
        class: CheckpointClass::Hub,
        org_id: None,
        artifact_content: "hash_only".into(),
        window: Window { start: events[0].created_at.clone(), end: last.created_at.clone() },
        counts: ua_store::evidence_bundle::ManifestCounts {
            events: events.len() as u64,
            redacted_events: 0,
            unhashed_legacy_prefix: 0,
            approvals: 0,
            evidence_rows: rows.lines().count() as u64,
            policy_revisions: policies.len() as u64,
            artifacts: artifacts.len() as u64,
            withheld_total: 0,
            computation_definitions: None,
        },
        files,
        digest: String::new(),
    };
    m.digest = m.recompute_digest().unwrap();
    write_json(&dir.join("manifest.json"), &m);
}

fn chained_events(rows: Vec<(String, String, String)>) -> Vec<BundleLedgerEvent> {
    let mut prev = GENESIS_HASH.to_string();
    let mut out = Vec::new();
    for (i, (channel, payload, ts)) in rows.into_iter().enumerate() {
        let ulid = format!("01SYN{i:021}");
        let eh = compute_entry_hash_v2(
            Some(&prev),
            &ulid,
            &channel,
            &payload,
            None,
            None,
            None,
            &ts,
            None,
            "default",
        );
        out.push(BundleLedgerEvent {
            seq: Some(i as i64 + 1),
            org_seq: None,
            ulid,
            channel,
            payload,
            originator: None,
            episode_id: None,
            causal_parent_id: None,
            created_at: ts,
            dedupe_key: None,
            prev_hash: Some(prev.clone()),
            entry_hash: Some(eh.clone()),
            org_id: "default".into(),
            hash_v: HASH_V2,
            redacted: false,
            redacted_class: None,
        });
        prev = eh;
    }
    out
}

fn verify_within(dir: &Path, secs: u64) -> ua_store::evidence_bundle::BundleVerdict {
    let path = dir.to_path_buf();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(verify_bundle_dir(&path, &BundleVerifyTrust::default()).unwrap());
    });
    rx.recv_timeout(std::time::Duration::from_secs(secs))
        .unwrap_or_else(|_| panic!("verification did not finish within {secs} s"))
}

/// R4-S1 (c): n policy config events and n evidence rows. The timeline is
/// parsed once and binary-searched; the quadratic scan took tens of seconds at
/// this size.
#[test]
fn policy_timeline_lookups_are_logarithmic() {
    let n = 3000usize;
    let mut rows = Vec::new();
    let mut policies = Vec::new();
    for i in 0..n {
        let ts = format!("2026-11-20T{:02}:{:02}:{:02}Z", i / 3600, (i / 60) % 60, i % 60);
        let sha = format!("{:064x}", i + 1);
        let p = json!({ "schema": 1, "kind": "policy", "revision": i as i64 + 1, "action": "commit", "actor": "operator",
                        "document_sha256": sha, "raw_sha256": sha, "approval_id": null, "diff": "" });
        rows.push(("agent.config.revision".to_string(), ua_core::canonical::to_string(&p), ts.clone()));
        policies.push(PolicyRevisionRecord {
            id: Some(i as i64 + 1),
            kind: "policy".into(),
            revision: i as i64 + 1,
            action: "commit".into(),
            actor: "operator".into(),
            document: None,
            document_sha256: sha.clone(),
            raw_sha256: sha,
            sod_tools: Vec::new(),
            approval_id: None,
            event_ulid: None,
            created_at: ts.clone(),
        });
        let d = json!({ "org_id": "default", "deliverable_id": i as i64 + 1, "task_id": 1, "kind": "file" });
        rows.push(("agent.deliverable.created".to_string(), ua_core::canonical::to_string(&d), ts));
    }
    let dir = tempdir().unwrap();
    synthetic_hub_bundle(dir.path(), chained_events(rows), Vec::new(), policies);
    let v = verify_within(dir.path(), 45);
    assert_eq!(v.reason.as_deref(), Some("unsigned_checkpoint"), "{v:?}");
}

/// R4-S1 (b): n revised rows sharing one identity (n deliverables with the
/// same bytes) and n artifacts with that sha. Bindings are keyed by the
/// revision id, so each artifact is one lookup and each binds its own row.
#[test]
fn shared_identity_artifact_bindings_are_constant_time() {
    let n = 12_000usize;
    let identity = "c".repeat(64);
    let mut rows = Vec::new();
    for i in 0..n {
        let id = i as i64 + 1;
        let p = json!({ "org_id": "default", "deliverable_id": id, "task_id": 1, "revision_id": id, "rev_no": 1,
                        "kind": "file", "identity": identity, "size_bytes": 5 });
        rows.push((
            "agent.deliverable.revised".to_string(),
            ua_core::canonical::to_string(&p),
            "2026-11-20T00:00:00Z".to_string(),
        ));
    }
    let artifacts: Vec<ArtifactIndexEntry> = (0..n)
        .map(|i| ArtifactIndexEntry {
            id: format!("deliverable:{}", i + 1),
            revision: 1,
            revision_id: i as i64 + 1,
            sha256: identity.clone(),
            size: 5,
            media_type: "application/octet-stream".into(),
            task_id: 1,
            run_id: None,
            attempt: None,
            policy_revision: None,
            approval_id: None,
            release_status: "unreleased".into(),
            recorded_at: "2026-11-20T00:00:00Z".into(),
            recorded_policy_revision: None,
            recorded_policy_document_sha256: None,
            recorded_policy_binding_mode: None,
            recorded_policy_authorization_id: None,
            recorded_approval_id: None,
            recorded_run_id: None,
            recorded_attempt: None,
            recorded_fence: None,
            recorded_binding_origin: None,
        })
        .collect();
    let dir = tempdir().unwrap();
    synthetic_hub_bundle(dir.path(), chained_events(rows), artifacts, Vec::new());
    let v = verify_within(dir.path(), 45);
    assert_eq!(v.reason.as_deref(), Some("unsigned_checkpoint"), "{v:?}");
    assert_eq!(v.artifacts.status, ClaimStatus::Verified, "{v:?}");
}

/// R4-B1 / R16: a released artifact must cite the receipt bound to the
/// approval its hash-verified release event names, not another receipt that
/// was edited to cover it.
#[test]
fn a_release_must_cite_the_approval_that_released_it() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    seed_release_hub(&db, &sk, &pk, &release_seed(&[], false));
    let cp = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, created_at, updated_at, resolved_at) \
                 VALUES (11, 'default', 'other_tool', '{}', 'builder-1', 'approved', 'operator', '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
                [],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.approval.requested",
                    json!({ "approval_id": 11, "tool": "other_tool", "requested_by": "builder-1", "payload_sha256": "ab" }),
                )
                .by("builder-1"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.approval.resolved",
                    json!({ "approval_id": 11, "tool": "other_tool", "decision": "approve", "resolved_by": "operator",
                            "transport": "ui", "payload_sha256": "ab", "expires_at": "2026-11-21T00:05:00Z" }),
                )
                .by("operator"),
            )?;
            write_hub_cp_at_head(tx, "cp-two", &sk, FIXTURE_KEY_ID)
        })
        .unwrap();
    let out = tempdir().unwrap();
    let dir = out.path().join("b");
    export_signed(&db, &cp, &dir, &sk);
    assert!(verify_bundle_dir(&dir, &trust).unwrap().ok);
    let ap = dir.join("artifacts/index.json");
    let mut arts: Vec<ArtifactIndexEntry> = read_json(&ap);
    let cov = ua_store::evidence_bundle::CoveredArtifact {
        id: arts[0].id.clone(),
        revision: arts[0].revision,
        sha256: arts[0].sha256.clone(),
    };
    arts[0].approval_id = Some(11);
    write_json(&ap, &arts);
    edit_receipt(&dir, 10, |r| r.covers.clear());
    edit_receipt(&dir, 11, |r| r.covers = vec![cov]);
    remanifest_and_resign(&dir, &sk, false);
    assert_refused(&verify_bundle_dir(&dir, &trust).unwrap(), "release_not_bound");
}

// ---------------------------------------------------------------------------
// Fix round 5 (#2716 S3b+S3c, reviews at e3210c05)
// ---------------------------------------------------------------------------

/// Append a hashed (`hash_v` 2) default-ledger row at an exact time, for the
/// one-second ties `ledger::append` cannot pin.
fn append_at(
    tx: &mut ua_store::WriteTx<'_>,
    channel: &str,
    payload: Value,
    by: Option<&str>,
    ts: &str,
) -> String {
    let (n, prev): (i64, Option<String>) = tx
        .query_row(
            "SELECT COUNT(*), (SELECT entry_hash FROM event_log ORDER BY seq DESC LIMIT 1) FROM event_log",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let ulid = format!("01RFIVE{n:019}");
    let payload = ua_core::canonical::to_string(&payload);
    let eh =
        compute_entry_hash_v2(prev.as_deref(), &ulid, channel, &payload, by, None, None, ts, None, "default");
    tx.execute(
        "INSERT INTO event_log (ulid, channel, payload, originator, created_at, prev_hash, entry_hash, org_id, hash_v) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'default', 2)",
        params![ulid, channel, payload, by, ts, prev, eh],
    )
    .unwrap();
    ulid
}

fn policy_doc(version: i64) -> (String, String) {
    let doc = json!({ "version": version, "rules": [] });
    let canon = ua_core::canonical::to_string(&doc);
    let sha = sha256_hex(canon.as_bytes());
    (canon, sha)
}

fn hub_cc_trust(trust: &BundleVerifyTrust, hub_dir: &Path) -> BundleVerifyTrust {
    let hub_cc = load_verified_hub_cross_check(hub_dir, trust).unwrap().unwrap();
    let mut cc = trust.clone();
    cc.hub_cross_check = Some(hub_cc);
    cc
}

/// r171k-1: ledger time has one-second resolution. The gated policy commit
/// (request, approve, consume, then the commit's config event) puts the new
/// revision in the same second as the approval that authorized it; the
/// approval was decided under the earlier revision. The policy in force is
/// ordered by ledger position (`seq` in `hub`, `org_seq` in `org`), never by
/// time, in the exporter and the verifier.
#[test]
fn same_second_policy_commit_is_not_in_force_for_its_own_approval() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let t = "2026-11-20T00:05:00Z";
    let (d1, s1) = policy_doc(1);
    let (d2, s2) = policy_doc(2);
    let payload = ua_core::canonical::to_string(&json!({ "kind": "policy", "revision": 2 }));
    let digest = sha256_hex(payload.as_bytes());
    let (hub_cp, def_cp) = db
        .write(|tx| {
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            for (rev, doc, sha) in [(1, &d1, &s1), (2, &d2, &s2)] {
                tx.execute(
                    "INSERT INTO config_revisions (kind, revision, action, actor, document, document_sha256, raw_sha256, created_at) \
                     VALUES ('policy', ?1, 'commit', 'operator', ?2, ?3, ?3, ?4)",
                    params![rev, doc, sha, t],
                )?;
            }
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, resolved_transport, created_at, updated_at, resolved_at) \
                 VALUES (1, 'default', 'config_revision_commit', ?1, 'builder-1', 'approved', 'operator', 'ui', ?2, ?2, ?2)",
                params![payload, t],
            )?;
            let config = |rev: i64, sha: &str, aid: Option<i64>| {
                json!({ "schema": 1, "kind": "policy", "revision": rev, "action": "commit", "actor": "operator",
                        "document_sha256": sha, "raw_sha256": sha, "approval_id": aid, "diff": "" })
            };
            append_at(tx, "agent.config.revision", config(1, &s1, None), Some("operator"), t);
            append_at(
                tx,
                "agent.approval.requested",
                json!({ "approval_id": 1, "tool": "config_revision_commit", "requested_by": "builder-1",
                        "payload_sha256": digest }),
                Some("builder-1"),
                t,
            );
            append_at(
                tx,
                "agent.approval.resolved",
                json!({ "approval_id": 1, "tool": "config_revision_commit", "decision": "approve",
                        "resolved_by": "operator", "transport": "ui", "payload_sha256": digest,
                        "expires_at": "2026-11-21T00:05:00Z" }),
                Some("operator"),
                t,
            );
            append_at(
                tx,
                "agent.approval.consumed",
                json!({ "approval_id": 1, "tool": "config_revision_commit", "payload_sha256": digest }),
                Some("builder-1"),
                t,
            );
            append_at(tx, "agent.config.revision", config(2, &s2, Some(1)), Some("operator"), t);
            let def = default_org_checkpoint(tx, &sk, "cp-def-tie")?;
            let hub = write_hub_cp_at_head(tx, "cp-hub-tie", &sk, FIXTURE_KEY_ID)?;
            Ok((hub, def))
        })
        .unwrap();
    let out = tempdir().unwrap();
    for (name, cp) in [("hub", &hub_cp), ("def", &def_cp)] {
        let dir = out.path().join(name);
        export_signed(&db, cp, &dir, &sk);
        let r: ApprovalReceipt = read_json(&dir.join("approvals/1.json"));
        assert_eq!(r.policy_revision, Some(1), "{name}: approval 1 was decided under revision 1");
        assert_eq!(r.policy_digest.as_deref(), Some(s1.as_str()), "{name}");
        let v = verify_bundle_dir(&dir, &trust).unwrap();
        assert!(v.ok, "{name}: {v:?}");
        // A receipt citing the revision it authorized is refused.
        edit_receipt(&dir, 1, |r| {
            r.policy_revision = Some(2);
            r.policy_digest = Some(s2.clone());
        });
        remanifest_and_resign(&dir, &sk, false);
        assert_refused(&verify_bundle_dir(&dir, &trust).unwrap(), "receipt_policy_mismatch");
    }
}

/// Seed a second default-org deliverable whose only revision has the same
/// bytes as the released deliverable 1 of `seed_release_hub`, and sign a
/// default-organization and a hub checkpoint after it.
fn seed_identical_bytes_deliverable(db: &Db, sk: &SigningKey) -> (String, String) {
    db.write(|tx| {
        tx.execute(
            "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
             VALUES (2, 'default', 42, 'file', 'Copy', 'builder-1', '2026-11-20T00:03:00Z')",
            [],
        )?;
        tx.execute(
            "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
             VALUES (2, 'default', 2, 1, ?1, 'builder-1', '2026-11-20T00:03:00Z')",
            ["e".repeat(64)],
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.deliverable.revised",
                json!({ "org_id": "default", "task_id": 42, "deliverable_id": 2, "kind": "file",
                        "revision_id": 2, "rev_no": 1, "identity": "e".repeat(64) }),
            )
            .by("builder-1"),
        )?;
                // A third deliverable with different bytes, never released.
        tx.execute(
            "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
             VALUES (3, 'default', 42, 'file', 'Other', 'builder-1', '2026-11-20T00:03:00Z')",
            [],
        )?;
        tx.execute(
            "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
             VALUES (3, 'default', 3, 1, ?1, 'builder-1', '2026-11-20T00:03:00Z')",
            ["f".repeat(64)],
        )?;
        // Pinned to a second of its own: revision 1's revised event is
        // stamped `now()`, so the two never share a second (the forged
        // entries below must not depend on a clock race).
        append_at(
            tx,
            "agent.deliverable.revised",
            json!({ "org_id": "default", "task_id": 42, "deliverable_id": 3, "kind": "file",
                    "revision_id": 3, "rev_no": 1, "identity": "f".repeat(64) }),
            Some("builder-1"),
            "2026-11-20T00:03:07Z",
        );
        let def = default_org_checkpoint(tx, sk, "cp-def-sha")?;
        let hub = write_hub_cp_at_head(tx, "cp-hub-sha", sk, FIXTURE_KEY_ID)?;
        Ok((def, hub))
    })
    .unwrap()
}

/// r171k-2 / r171j-6: two deliverables hold identical bytes and only one is
/// released. Releases are matched by revision id in both classes: the honest
/// bundles verify, and a forged second release is refused.
#[test]
fn identical_bytes_in_two_deliverables_bind_only_the_released_revision() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    seed_release_hub(&db, &sk, &pk, &release_seed(&[], false));
    let (def_cp, hub_cp) = seed_identical_bytes_deliverable(&db, &sk);
    let out = tempdir().unwrap();
    for (name, cp) in [("def", &def_cp), ("hub", &hub_cp)] {
        let dir = out.path().join(name);
        export_signed(&db, cp, &dir, &sk);
        let arts: Vec<ArtifactIndexEntry> = read_json(&dir.join("artifacts/index.json"));
        let statuses: Vec<(i64, &str)> =
            arts.iter().map(|a| (a.revision_id, a.release_status.as_str())).collect();
        assert_eq!(statuses, vec![(1, "released"), (2, "unreleased"), (3, "unreleased")], "{name}");
        let v = verify_bundle_dir(&dir, &trust).unwrap();
        assert!(v.ok, "{name}: honest bundle with identical bytes refused: {v:?}");

        // Forge: release the second deliverable under the first's approval.
        let forged = out.path().join(format!("{name}-forged"));
        copy_dir_recursive(&dir, &forged);
        let ap = forged.join("artifacts/index.json");
        let mut arts: Vec<ArtifactIndexEntry> = read_json(&ap);
        let (aid, run, att) = (arts[0].approval_id, arts[0].run_id.clone(), arts[0].attempt);
        arts[1].release_status = "released".into();
        arts[1].approval_id = aid;
        arts[1].run_id = run;
        arts[1].attempt = att;
        let cov = ua_store::evidence_bundle::CoveredArtifact {
            id: arts[1].id.clone(),
            revision: arts[1].revision,
            sha256: arts[1].sha256.clone(),
        };
        write_json(&ap, &arts);
        edit_receipt(&forged, aid.unwrap(), |r| r.covers.push(cov));
        remanifest_and_resign(&forged, &sk, false);
        let v = verify_bundle_dir(&forged, &trust).unwrap();
        assert_refused(&v, "release_not_bound");

        // Forge: point the second entry at the released revision.
        let forged2 = out.path().join(format!("{name}-forged2"));
        copy_dir_recursive(&dir, &forged2);
        let ap = forged2.join("artifacts/index.json");
        let mut arts: Vec<ArtifactIndexEntry> = read_json(&ap);
        arts[1].revision_id = arts[0].revision_id;
        write_json(&ap, &arts);
        remanifest_and_resign(&forged2, &sk, false);
        assert_refused(&verify_bundle_dir(&forged2, &trust).unwrap(), "broken_artifact_trace");

        // Forge: drop the released entry and let the different-bytes
        // deliverable claim its revision and release.
        let forged3 = out.path().join(format!("{name}-forged3"));
        copy_dir_recursive(&dir, &forged3);
        let ap = forged3.join("artifacts/index.json");
        let mut arts: Vec<ArtifactIndexEntry> = read_json(&ap);
        let released = arts.remove(0);
        arts[1].revision_id = released.revision_id;
        // The claimed revision's time of record goes with it, or the forgery
        // is refused earlier, on `recorded_at`.
        arts[1].recorded_at = released.recorded_at.clone();
        arts[1].policy_revision = released.policy_revision;
        arts[1].release_status = "released".into();
        arts[1].approval_id = released.approval_id;
        arts[1].run_id = released.run_id.clone();
        arts[1].attempt = released.attempt;
        let cov = ua_store::evidence_bundle::CoveredArtifact {
            id: arts[1].id.clone(),
            revision: arts[1].revision,
            sha256: arts[1].sha256.clone(),
        };
        write_json(&ap, &arts);
        edit_receipt(&forged3, released.approval_id.unwrap(), |r| r.covers = vec![cov]);
        remanifest_and_resign(&forged3, &sk, false);
        assert_refused(&verify_bundle_dir(&forged3, &trust).unwrap(), "release_not_bound");

        // Forge: a second entry under the released deliverable's id for the
        // other deliverable's revision (one local id, two hub deliverables).
        let forged4 = out.path().join(format!("{name}-forged4"));
        copy_dir_recursive(&dir, &forged4);
        let ap = forged4.join("artifacts/index.json");
        let mut arts: Vec<ArtifactIndexEntry> = read_json(&ap);
        let mut dup = arts[1].clone();
        dup.id = arts[0].id.clone();
        dup.revision = 2;
        arts.remove(1);
        arts.push(dup);
        write_json(&ap, &arts);
        remanifest_and_resign(&forged4, &sk, false);
        let v = verify_bundle_dir(&forged4, &trust).unwrap();
        if name == "def" {
            assert_refused(&v, "broken_artifact_trace");
        } else {
            // A hub bundle binds the deliverable id directly: hub-asserted.
            assert_eq!(v.artifacts.status, ClaimStatus::HubAsserted, "{v:?}");
        }
    }
}

/// r171k-3: an artifact's run and attempt are frozen in the checkpoint's
/// snapshot. Deleting its task (whose `dispatch_runs` rows cascade away)
/// leaves the re-export byte-identical and verifiable.
#[test]
fn reexport_is_byte_identical_after_task_delete() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let cp = seed_release_hub(&db, &sk, &pk, &release_seed(&[], false));
    db.write(|tx| snapshot_checkpoint(tx, &cp, "2026-11-25T12:06:00Z")).unwrap();
    let out = tempdir().unwrap();
    let r1 = db.read(|c| export_bundle(c, &out.path().join("b1"), &export_opts(&cp))).unwrap();
    let arts: Vec<ArtifactIndexEntry> = read_json(&out.path().join("b1/artifacts/index.json"));
    assert_eq!(arts[0].run_id.as_deref(), Some("run-9"));
    db.write(|tx| {
        // What `task_delete` does: the task row goes, and its dispatch runs
        // cascade (`dispatch.v1`, ON DELETE CASCADE).
        tx.execute("DELETE FROM dispatch_runs WHERE task_id = 42", [])?;
        tx.execute("DELETE FROM tasks WHERE id = 42", [])?;
        Ok(())
    })
    .unwrap();
    let dir = out.path().join("b2");
    let r2 = db.read(|c| export_bundle(c, &dir, &export_opts(&cp))).unwrap();
    assert_eq!(r1.manifest, r2.manifest, "re-export drifted after a task delete");
    sign_bundle_offline(&dir, &sk);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
}

/// r171j-1: the CLI's token rows (`ua init`, `ua token issue|revoke`, a
/// failed init) and a deleted task's completion carry no owner id, but their
/// labels and originator are the default organization's. A default-org
/// bundle carries them in clear, and `--hub-bundle` accepts it.
#[test]
fn cli_token_rows_and_a_deleted_tasks_completion_are_the_default_orgs_own() {
    let (sk, _) = signing_key(FIXTURE_KEY_SEED);
    let trust = fixture_trust();
    let (_d, db) = open_test_db();
    populate_sample_db(&db, &sk, FIXTURE_KEY_ID);
    let mut own = Vec::new();
    let (def_cp, hub_cp) = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO tasks (id, org_id, title, created_at) VALUES (5, 'default', 'Gone', '2026-11-20T00:00:00Z')",
                [],
            )?;
            for (ch, payload, by) in [
                ("agent.token.issued", json!({ "agent": "operator" }), "cli"),
                ("agent.token.revoked", json!({ "agent": "operator" }), "cli"),
                (
                    "agent.token.revoked",
                    json!({ "agent": "builder-1", "reason": "ua_init_failed", "revoked_at": "2026-11-20T00:00:00Z" }),
                    "cli",
                ),
                ("agent.task.completed", json!({ "task_id": 5 }), "builder-1"),
            ] {
                own.push(ledger::append(tx, EventInput::new("default", ch, payload).by(by))?.unwrap().ulid);
            }
            tx.execute("DELETE FROM tasks WHERE id = 5", [])?;
            let def = default_org_checkpoint(tx, &sk, "cp-def-cli")?;
            let hub = write_hub_cp_at_head(tx, "cp-hub-cli", &sk, FIXTURE_KEY_ID)?;
            Ok((def, hub))
        })
        .unwrap();
    let out = tempdir().unwrap();
    let def_dir = out.path().join("def");
    let hub_dir = out.path().join("hub");
    export_signed(&db, &def_cp, &def_dir, &sk);
    export_signed(&db, &hub_cp, &hub_dir, &sk);
    let evs = read_events(&def_dir);
    for u in &own {
        let ev = evs.iter().find(|e| &e.ulid == u).unwrap();
        assert!(!ev.redacted, "the default organization's own row {u} is stubbed as {:?}", ev.redacted_class);
    }
    assert!(verify_bundle_dir(&def_dir, &trust).unwrap().ok);
    let v = verify_bundle_dir(&def_dir, &hub_cc_trust(&trust, &hub_dir)).unwrap();
    assert!(v.ok, "honest default-org bundle with CLI rows refused under --hub-bundle: {v:?}");
}

/// r171j-3 (J05, J16): `--hub-bundle` judges a `cross_org_events` stub by the
/// exporter's ownership rule. A hidden default-org row that its labels,
/// originator or the hub bundle's deliverable rows prove the default
/// organization's is refused; a hidden row whose owner the hub bundle cannot
/// prove (a `system` session reap) is accepted on the hub's word, and
/// completeness says so.
#[test]
fn hub_bundle_judges_cross_org_stubs_by_the_exporters_ownership_rule() {
    let (sk, _) = signing_key(FIXTURE_KEY_SEED);
    let trust = fixture_trust();
    let (_d, db) = open_test_db();
    populate_sample_db(&db, &sk, FIXTURE_KEY_ID);
    let (def_cp, hub_cp, token_ulid, reap_ulid) = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO agent_tokens (id, org_id, agent_label, token_hash) VALUES (501, 'default', 'builder-1', 'h501')",
                [],
            )?;
            tx.execute("INSERT INTO agent_sessions (id, org_id) VALUES ('s-def-1', 'default')", [])?;
            let token = ledger::append(
                tx,
                EventInput::new("default", "agent.token.issued", json!({ "agent": "builder-1", "token_id": 501 }))
                    .by("system"),
            )?
            .unwrap()
            .ulid;
            let reap = ledger::append(
                tx,
                EventInput::new("default", "agent.session.reaped", json!({ "session_ids": ["s-def-1"], "count": 1 }))
                    .by("system"),
            )?
            .unwrap()
            .ulid;
            let def = default_org_checkpoint(tx, &sk, "cp-def-cc")?;
            let hub = write_hub_cp_at_head(tx, "cp-hub-cc", &sk, FIXTURE_KEY_ID)?;
            Ok((def, hub, token, reap))
        })
        .unwrap();
    let out = tempdir().unwrap();
    let def_dir = out.path().join("def");
    let hub_dir = out.path().join("hub");
    export_signed(&db, &def_cp, &def_dir, &sk);
    export_signed(&db, &hub_cp, &hub_dir, &sk);
    let cc = hub_cc_trust(&trust, &hub_dir);
    let honest = verify_bundle_dir(&def_dir, &cc).unwrap();
    assert!(honest.ok, "{honest:?}");
    let evs = read_events(&def_dir);
    let released_ulid = evs.iter().find(|e| e.channel == "agent.deliverable.released").unwrap().ulid.clone();
    let task_ulid = evs
        .iter()
        .find(|e| e.channel == "agent.task.created" && e.originator.as_deref() == Some("builder-1"))
        .unwrap()
        .ulid
        .clone();
    let hide = |name: &str, ulid: &str| {
        let dir = out.path().join(name);
        copy_dir_recursive(&def_dir, &dir);
        let mut evs = read_events(&dir);
        let ev = evs.iter_mut().find(|e| e.ulid == ulid).unwrap();
        assert!(!ev.redacted, "{name}: the honest exporter carries the row in clear");
        make_stub(ev, CLASS_CROSS_ORG_EVENTS);
        write_events(&dir, &evs);
        // A stubbed evidence-channel row drops its evidence row too.
        let rp = dir.join("evidence/rows.jsonl");
        let kept: String = std::fs::read_to_string(&rp)
            .unwrap()
            .lines()
            .filter(|l| serde_json::from_str::<EvidenceRow>(l).unwrap().id != ulid)
            .map(|l| format!("{l}\n"))
            .collect();
        std::fs::write(&rp, kept).unwrap();
        bump_withheld(&dir, CLASS_CROSS_ORG_EVENTS, 1);
        remanifest_and_resign(&dir, &sk, false);
        verify_bundle_dir(&dir, &cc).unwrap()
    };
    // A labelled token row written with the neutral originator.
    assert_refused(&hide("token", &token_ulid), "unjustified_redaction");
    // A task row by its agent.
    assert_refused(&hide("task", &task_ulid), "unjustified_redaction");
    // A default deliverable's release (the hub bundle shows the deliverable's org).
    assert_refused(&hide("release", &released_ulid), "unjustified_redaction");
    // A `system` session reap: the hub bundle cannot tell its owner.
    let v = hide("reap", &reap_ulid);
    assert!(v.ok, "{v:?}");
    assert_eq!(v.completeness.status, ClaimStatus::HubAsserted, "{v:?}");
    assert!(v.completeness.basis.contains("cannot attribute"), "{v:?}");
}

/// r171j-4 (J12): in a default-org `org` bundle from genesis whose policy
/// config event is a stub (its diff is free text), "no policy in force" is
/// not proven: a bundle with its policy dropped stays hub-asserted.
#[test]
fn org_bundle_no_policy_proof_needs_every_row_in_clear() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let doc = json!({ "version": 1, "rules": [] });
    let (_, doc_sha) =
        (ua_core::canonical::to_string(&doc), sha256_hex(ua_core::canonical::to_string(&doc).as_bytes()));
    db.write(|tx| {
        append_legacy_actor_row(
            tx,
            "default",
            "agent.config.revision",
            &json!({ "schema": 1, "kind": "policy", "revision": 1, "action": "commit", "actor": "operator",
                    "document_sha256": doc_sha, "raw_sha256": doc_sha, "approval_id": null,
                    "diff": "+ version: 1\n+ rules: []\n" }),
            "operator",
        );
        Ok(())
    })
    .unwrap();
    seed_release_hub(&db, &sk, &pk, &ReleaseSeed { config_event: false, ..release_seed(&[], false) });
    let cp = db.write(|tx| default_org_checkpoint(tx, &sk, "cp-def-nopol")).unwrap();
    let out = tempdir().unwrap();
    let dir = out.path().join("org");
    export_signed(&db, &cp, &dir, &sk);
    let evs = read_events(&dir);
    assert_eq!(evs[0].redacted_class.as_deref(), Some(CLASS_FREE_TEXT_PAYLOAD), "the config event is a stub");
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    // Tamper: drop the policy and cite none.
    write_json(&dir.join("policy/revisions.json"), &Vec::<PolicyRevisionRecord>::new());
    for p in std::fs::read_dir(dir.join("approvals")).unwrap().flatten() {
        let id: i64 = p.path().file_stem().unwrap().to_str().unwrap().parse().unwrap();
        edit_receipt(&dir, id, |r| {
            r.policy_revision = None;
            r.policy_digest = None;
        });
    }
    rewrite_jsonl::<EvidenceRow>(&dir.join("evidence/rows.jsonl"), |r| r.policy_revision = None);
    let ap = dir.join("artifacts/index.json");
    let mut arts: Vec<ArtifactIndexEntry> = read_json(&ap);
    for a in &mut arts {
        a.policy_revision = None;
    }
    write_json(&ap, &arts);
    remanifest_and_resign(&dir, &sk, false);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    assert_eq!(v.approvals.status, ClaimStatus::HubAsserted, "{v:?}");
    assert!(v.separation_of_duties.basis.contains("policy in force not bound"), "{v:?}");
}

/// J08: an unhashed legacy `agent.deliverable.revised` row never binds an
/// artifact.
#[test]
fn an_unhashed_revised_row_never_binds_an_artifact() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let identity = "d".repeat(64);
    db.write(|tx| {
        let payload = json!({ "org_id": "default", "task_id": 42, "deliverable_id": 1, "kind": "file",
                              "revision_id": 2, "rev_no": 2, "identity": identity });
        tx.execute(
            "INSERT INTO event_log (ulid, channel, payload, originator, created_at, org_id, hash_v) \
             VALUES ('01LEGREV00000000000000001', 'agent.deliverable.revised', ?1, 'builder-1', '2026-10-01T00:00:00Z', 'default', 1)",
            [ua_core::canonical::to_string(&payload)],
        )?;
        Ok(())
    })
    .unwrap();
    let cp = seed_release_hub(&db, &sk, &pk, &release_seed(&[], false));
    db.write(|tx| {
        tx.execute(
            "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
             VALUES (2, 'default', 1, 2, ?1, 'builder-1', '2026-11-20T00:03:30Z')",
            [&identity],
        )?;
        Ok(())
    })
    .unwrap();
    let out = tempdir().unwrap();
    let dir = out.path().join("b");
    export_signed(&db, &cp, &dir, &sk);
    let arts: Vec<ArtifactIndexEntry> = read_json(&dir.join("artifacts/index.json"));
    assert_eq!(arts.len(), 2, "{arts:?}");
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    assert_eq!(v.unhashed_legacy_prefix.count, 1);
    assert_eq!(v.artifacts.status, ClaimStatus::HubAsserted, "the legacy row bound an artifact: {v:?}");
    assert!(
        v.artifacts.basis.starts_with("1 of 2 artifact revision(s) are not bound"),
        "the legacy row bound an artifact: {}",
        v.artifacts.basis
    );
}

/// Nit (r171k-7): `decided_at` is the decision event's time exactly, so an
/// incremental bundle without the request cannot carry an earlier one.
#[test]
fn decided_at_is_the_decision_events_time_exactly() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let (_d, db) = open_test_db();
    let cp = seed_release_hub(&db, &sk, &pk, &release_seed(&[], false));
    let (from_seq, from_hash): (i64, String) = db
        .read(|c| {
            Ok(c.query_row(
                "SELECT seq, entry_hash FROM event_log WHERE channel = 'agent.approval.requested'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .unwrap();
    let out = tempdir().unwrap();
    let dir = out.path().join("inc");
    let mut opts = export_opts(&cp);
    opts.from_seq = Some(from_seq);
    db.read(|c| export_bundle(c, &dir, &opts)).unwrap();
    sign_bundle_offline(&dir, &sk);
    let mut trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk });
    trust.pinned_hub = Some(PinnedHubHead { seq: from_seq, hash: from_hash });
    assert!(verify_bundle_dir(&dir, &trust).unwrap().ok);
    // The same instant with an RFC 9557 annotation compares equal, so only
    // the strict RFC 3339 check refuses it (R11).
    let annotated = dir.parent().unwrap().join("annotated");
    copy_dir_recursive(&dir, &annotated);
    edit_receipt(&annotated, 10, |r| r.decided_at = format!("{}[u-ca=iso8601]", r.decided_at));
    remanifest_and_resign(&annotated, &sk, false);
    assert_refused(&verify_bundle_dir(&annotated, &trust).unwrap(), "receipt_decided_at_out_of_range");
    edit_receipt(&dir, 10, |r| r.decided_at = "1999-01-01T00:00:00Z".into());
    remanifest_and_resign(&dir, &sk, false);
    assert_refused(&verify_bundle_dir(&dir, &trust).unwrap(), "receipt_decided_at_out_of_range");
}

/// Nit (r171j-7): a bundle complete from genesis holds every release event,
/// so a revision with none is `unreleased` and nothing else, even when a live
/// release row exists (a deny with a staged release).
#[test]
fn a_never_released_revision_is_unreleased_in_a_complete_bundle() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let cp = seed_release_hub(&db, &sk, &pk, &release_seed(&[("deny", "operator")], false));
    let out = tempdir().unwrap();
    let dir = out.path().join("b");
    export_signed(&db, &cp, &dir, &sk);
    let ap = dir.join("artifacts/index.json");
    let mut arts: Vec<ArtifactIndexEntry> = read_json(&ap);
    assert_eq!(arts[0].release_status, "unreleased");
    assert!(verify_bundle_dir(&dir, &trust).unwrap().ok);
    arts[0].release_status = "release_not_in_bundle".into();
    write_json(&ap, &arts);
    remanifest_and_resign(&dir, &sk, false);
    assert_refused(&verify_bundle_dir(&dir, &trust).unwrap(), "release_status_mismatch");
}

/// Should-fix (r171j-2 / r171k-5): `UPDATE OR REPLACE ... SET rowid =
/// <victim>` cannot evict a guarded row, and each new part refuses it on its
/// own (the bundled SQLite, `recursive_triggers` off).
#[test]
fn update_or_replace_of_rowid_cannot_evict_guarded_rows() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let (_d, db) = open_test_db();
    let (hub_cp, org_cp) = populate_sample_db(&db, &sk, FIXTURE_KEY_ID);
    db.write(|tx| {
        snapshot_checkpoint(tx, &hub_cp, "2026-11-25T12:06:00Z")?;
        snapshot_checkpoint(tx, &org_cp, "2026-11-25T12:06:00Z")?;
        key_add(tx, "k-next", &pk, "2026-11-25T00:00:00Z", None)?;
        key_add(tx, "k-other", &pk, "2026-11-25T00:00:00Z", None)?;
        Ok(())
    })
    .unwrap();
    for sql in [
        "UPDATE OR REPLACE evidence_checkpoint SET rowid = (SELECT rowid FROM evidence_checkpoint WHERE checkpoint_id = 'cp-hub-1') \
         WHERE checkpoint_id = 'cp-org-acme-1'",
        "UPDATE OR REPLACE evidence_key SET rowid = (SELECT rowid FROM evidence_key WHERE key_id = 'k-next') \
         WHERE key_id = 'k-other'",
        "UPDATE OR REPLACE evidence_export_snapshot SET rowid = (SELECT rowid FROM evidence_export_snapshot WHERE checkpoint_id = 'cp-hub-1') \
         WHERE checkpoint_id = 'cp-org-acme-1'",
    ] {
        let r = db.write(|tx| Ok(tx.execute(sql, [])?));
        assert!(r.is_err(), "{sql} must be refused");
    }
    let rows: (i64, i64, i64) = db
        .read(|c| {
            Ok(c.query_row(
                "SELECT (SELECT COUNT(*) FROM evidence_checkpoint WHERE checkpoint_id IN ('cp-hub-1', 'cp-org-acme-1') AND signature IS NOT NULL), \
                        (SELECT COUNT(*) FROM evidence_key WHERE key_id IN ('k-next', 'k-other')), \
                        (SELECT COUNT(*) FROM evidence_export_snapshot)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?)
        })
        .unwrap();
    assert_eq!(rows, (2, 2, 2));

    // Each part alone, on a table with no other guard.
    for (part, table, cols, values) in [
        (ua_store::evidence::NO_ROWID_UPDATE_PART, "evidence_checkpoint", "checkpoint_id", "('a'), ('b')"),
        (ua_store::evidence::NO_ROWID_UPDATE_PART, "evidence_key", "key_id", "('a'), ('b')"),
        (
            ua_store::evidence_bundle::EXPORT_SNAPSHOT_ROWID_UPDATE_PART,
            "evidence_export_snapshot",
            "checkpoint_id",
            "('a'), ('b')",
        ),
    ] {
        let c = rusqlite::Connection::open_in_memory().unwrap();
        for t in ["evidence_checkpoint", "evidence_key", "evidence_export_snapshot"] {
            let col = if t == "evidence_key" { "key_id" } else { "checkpoint_id" };
            c.execute_batch(&format!("CREATE TABLE {t} ({col} TEXT PRIMARY KEY);")).unwrap();
        }
        c.execute_batch(part.sql).unwrap();
        c.execute_batch(&format!("INSERT INTO {table} ({cols}) VALUES {values};")).unwrap();
        let r = c.execute(
            &format!(
                "UPDATE OR REPLACE {table} SET rowid = (SELECT MIN(rowid) FROM {table}) WHERE {cols} = 'b'"
            ),
            [],
        );
        assert!(r.is_err(), "{} alone must refuse a rowid move on {table}", part.name);
        let n: i64 = c.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0)).unwrap();
        assert_eq!(n, 2, "{table}");
        // A non-rowid update is still the other triggers' business.
        assert!(c.execute(&format!("UPDATE {table} SET {cols} = 'c' WHERE {cols} = 'b'"), []).is_ok());
    }
}

/// A v2 snapshot (before frozen artifact runs and checkpoint owners) is
/// refused with a clear error, like v1.
#[test]
fn a_v2_snapshot_is_refused_clearly() {
    let (sk, _) = signing_key(FIXTURE_KEY_SEED);
    let (_d, db) = open_test_db();
    let (hub_cp, _) = populate_sample_db(&db, &sk, FIXTURE_KEY_ID);
    db.write(|tx| {
        tx.execute(
            "INSERT INTO evidence_export_snapshot (checkpoint_id, snapshot, created_at) VALUES (?1, ?2, 'x')",
            params![hub_cp, r#"{"format":"ua.evidence.export_snapshot.v2","cutoff_ts":"x"}"#],
        )?;
        Ok(())
    })
    .unwrap();
    let out = tempdir().unwrap();
    let err = db.read(|c| export_bundle(c, &out.path().join("b"), &export_opts(&hub_cp))).unwrap_err();
    assert!(err.to_string().contains("ua.evidence.export_snapshot.v2"), "{err}");
    assert!(err.to_string().contains("artifact run facts"), "{err}");
}

// ---- round-6 probe (from the 2026-11-28T22:50Z review), kept as a regression ----

#[test]
fn adv3_released_artifact_can_be_dropped_from_the_index() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let cp = seed_release_hub(&db, &sk, &pk, &release_seed(&[], false));
    let out = tempdir().unwrap();
    let dir = out.path().join("hub");
    export_signed(&db, &cp, &dir, &sk);
    assert!(verify_bundle_dir(&dir, &trust).unwrap().ok);
    write_json(&dir.join("artifacts/index.json"), &Vec::<ArtifactIndexEntry>::new());
    edit_receipt(&dir, 10, |r| r.covers.clear());
    remanifest_and_resign(&dir, &sk, false);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert_ne!(v.exit_code, 0, "ADV3: a bundle that dropped its released artifact verified");
    assert_eq!(v.reason.as_deref(), Some("artifact_index_incomplete"), "{v:?}");
}

// ---------------------------------------------------------------------------
// Fix round 6 (#2716 S3b+S3c, adversarial review at b27ae26)
// ---------------------------------------------------------------------------

/// The gated policy commit of `same_second_policy_commit_is_not_in_force_for_its_own_approval`,
/// with the text `diff` a real commit records (`config_revisions.rs`
/// `record`). Returns `(hub checkpoint, default-org checkpoint, rev-1 sha,
/// rev-2 sha)`.
fn seed_same_second_commit_with_real_diff(
    db: &Db,
    sk: &SigningKey,
    pk: &str,
) -> (String, String, String, String) {
    let t = "2026-11-20T00:05:00Z";
    let (d1, s1) = policy_doc(1);
    let (d2, s2) = policy_doc(2);
    let payload = ua_core::canonical::to_string(&json!({ "kind": "policy", "revision": 2 }));
    let digest = sha256_hex(payload.as_bytes());
    let (hub, def) = db
        .write(|tx| {
            key_add(tx, FIXTURE_KEY_ID, pk, "2026-11-20T00:00:00Z", None)?;
            for (rev, doc, sha) in [(1, &d1, &s1), (2, &d2, &s2)] {
                tx.execute(
                    "INSERT INTO config_revisions (kind, revision, action, actor, document, document_sha256, raw_sha256, created_at) \
                     VALUES ('policy', ?1, 'commit', 'operator', ?2, ?3, ?3, ?4)",
                    params![rev, doc, sha, t],
                )?;
            }
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, resolved_transport, created_at, updated_at, resolved_at) \
                 VALUES (1, 'default', 'config_revision_commit', ?1, 'builder-1', 'approved', 'operator', 'ui', ?2, ?2, ?2)",
                params![payload, t],
            )?;
            let config = |rev: i64, sha: &str, aid: Option<i64>| {
                json!({ "schema": 1, "kind": "policy", "revision": rev, "action": "commit", "actor": "operator",
                        "document_sha256": sha, "raw_sha256": sha, "approval_id": aid,
                        "diff": format!("--- current\n+++ next\n-version = {}\n+version = {rev}\n", rev - 1) })
            };
            append_at(tx, "agent.config.revision", config(1, &s1, None), Some("operator"), t);
            append_at(
                tx,
                "agent.approval.requested",
                json!({ "approval_id": 1, "tool": "config_revision_commit", "requested_by": "builder-1",
                        "payload_sha256": digest }),
                Some("builder-1"),
                t,
            );
            append_at(
                tx,
                "agent.approval.resolved",
                json!({ "approval_id": 1, "tool": "config_revision_commit", "decision": "approve",
                        "resolved_by": "operator", "transport": "ui", "payload_sha256": digest,
                        "expires_at": "2026-11-21T00:05:00Z" }),
                Some("operator"),
                t,
            );
            append_at(
                tx,
                "agent.approval.consumed",
                json!({ "approval_id": 1, "tool": "config_revision_commit", "payload_sha256": digest }),
                Some("builder-1"),
                t,
            );
            // An artifact revised in the same second, before revision 2's
            // commit: it too was recorded under revision 1.
            tx.execute(
                "INSERT INTO tasks (id, org_id, title, created_at) VALUES (42, 'default', 'Report', ?1)",
                [t],
            )?;
            tx.execute(
                "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
                 VALUES (1, 'default', 42, 'file', 'Report', 'builder-1', ?1)",
                [t],
            )?;
            tx.execute(
                "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
                 VALUES (1, 'default', 1, 1, ?1, 'builder-1', ?2)",
                params!["e".repeat(64), t],
            )?;
            append_at(
                tx,
                "agent.deliverable.revised",
                json!({ "org_id": "default", "task_id": 42, "deliverable_id": 1, "kind": "file", "revision_id": 1,
                        "rev_no": 1, "identity": "e".repeat(64) }),
                Some("builder-1"),
                t,
            );
            append_at(tx, "agent.config.revision", config(2, &s2, Some(1)), Some("operator"), t);
            let def = default_org_checkpoint(tx, sk, "cp-def-diff")?;
            let hub = write_hub_cp_at_head(tx, "cp-hub-diff", sk, FIXTURE_KEY_ID)?;
            Ok((hub, def))
        })
        .unwrap();
    (hub, def, s1, s2)
}

/// ADV-1: an `org` bundle stubs every real config event (the commit's text
/// `diff` is hub-only), so no revision is bound there. A listed revision is
/// still ordered by its stubbed event's position (`event_ulid`), so the
/// approval that authorized revision 2 cites revision 1 in both classes.
#[test]
fn org_bundle_orders_stubbed_policy_commits_by_position() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let (hub_cp, def_cp, s1, s2) = seed_same_second_commit_with_real_diff(&db, &sk, &pk);
    let out = tempdir().unwrap();
    for (name, cp) in [("hub", &hub_cp), ("def", &def_cp)] {
        let dir = out.path().join(name);
        export_signed(&db, cp, &dir, &sk);
        if name == "def" {
            let stubs = read_events(&dir)
                .iter()
                .filter(|e| e.redacted_class.as_deref() == Some(CLASS_FREE_TEXT_PAYLOAD))
                .count();
            assert_eq!(stubs, 2, "both config events are free-text stubs in the org bundle");
        }
        let r: ApprovalReceipt = read_json(&dir.join("approvals/1.json"));
        assert_eq!(r.policy_revision, Some(1), "{name}: approval 1 was decided under revision 1");
        assert_eq!(r.policy_digest.as_deref(), Some(s1.as_str()), "{name}");
        let arts: Vec<ArtifactIndexEntry> = read_json(&dir.join("artifacts/index.json"));
        assert_eq!(arts.iter().map(|a| a.policy_revision).collect::<Vec<_>>(), vec![Some(1)], "{name}");
        let v = verify_bundle_dir(&dir, &trust).unwrap();
        assert!(v.ok, "{name}: {v:?}");
        edit_receipt(&dir, 1, |r| {
            r.policy_revision = Some(2);
            r.policy_digest = Some(s2.clone());
        });
        remanifest_and_resign(&dir, &sk, false);
        let v = verify_bundle_dir(&dir, &trust).unwrap();
        assert_ne!(v.exit_code, 0, "{name}: a receipt citing the revision it authorized verified: {v:?}");
    }
}

/// ADV-2 and ADV-6: a fixed checkpoint's re-export is byte-identical after a
/// policy revision is committed past its head and after a later artifact is
/// recorded, both in the head's second. Policy and artifact revisions are
/// scoped by their ledger events' positions, never by one-second times.
#[test]
fn reexport_ignores_same_second_writes_after_the_head() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let t0 = "2026-11-20T00:04:00Z";
    let t = "2026-11-20T00:05:00Z";
    let (d1, s1) = policy_doc(1);
    let (d2, s2) = policy_doc(2);
    let payload = ua_core::canonical::to_string(&json!({ "x": 1 }));
    let digest = sha256_hex(payload.as_bytes());
    let cp = db
        .write(|tx| {
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            tx.execute(
                "INSERT INTO config_revisions (kind, revision, action, actor, document, document_sha256, raw_sha256, created_at) \
                 VALUES ('policy', 1, 'commit', 'operator', ?1, ?2, ?2, ?3)",
                params![d1, s1, t0],
            )?;
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, resolved_transport, created_at, updated_at, resolved_at) \
                 VALUES (1, 'default', 'some_tool', ?1, 'builder-1', 'approved', 'operator', 'ui', ?2, ?2, ?2)",
                params![payload, t],
            )?;
            tx.execute(
                "INSERT INTO tasks (id, org_id, title, created_at) VALUES (42, 'default', 'Report', ?1)",
                [t0],
            )?;
            tx.execute(
                "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
                 VALUES (1, 'default', 42, 'file', 'Report', 'builder-1', ?1)",
                [t0],
            )?;
            tx.execute(
                "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
                 VALUES (1, 'default', 1, 1, ?1, 'builder-1', ?2)",
                params!["e".repeat(64), t],
            )?;
            append_at(
                tx,
                "agent.config.revision",
                json!({ "schema": 1, "kind": "policy", "revision": 1, "action": "commit", "actor": "operator",
                        "document_sha256": s1, "raw_sha256": s1, "approval_id": null, "diff": "" }),
                Some("operator"),
                t0,
            );
            append_at(
                tx,
                "agent.deliverable.revised",
                json!({ "org_id": "default", "task_id": 42, "deliverable_id": 1, "kind": "file", "revision_id": 1,
                        "rev_no": 1, "identity": "e".repeat(64) }),
                Some("builder-1"),
                t,
            );
            append_at(
                tx,
                "agent.approval.requested",
                json!({ "approval_id": 1, "tool": "some_tool", "requested_by": "builder-1", "payload_sha256": digest }),
                Some("builder-1"),
                t,
            );
            append_at(
                tx,
                "agent.approval.resolved",
                json!({ "approval_id": 1, "tool": "some_tool", "decision": "approve", "resolved_by": "operator",
                        "transport": "ui", "payload_sha256": digest, "expires_at": "2026-11-21T00:05:00Z" }),
                Some("operator"),
                t,
            );
            write_hub_cp_at_head(tx, "cp-hub-head", &sk, FIXTURE_KEY_ID)
        })
        .unwrap();
    let out = tempdir().unwrap();
    let a = out.path().join("before");
    let ra = db.read(|c| export_bundle(c, &a, &export_opts(&cp))).unwrap();
    // After the checkpoint, in the head's second: revision 2 is committed
    // and a second artifact revision is recorded, each with its event, plus
    // a revision row the hub wrote no event for.
    db.write(|tx| {
        tx.execute(
            "INSERT INTO config_revisions (kind, revision, action, actor, document, document_sha256, raw_sha256, created_at) \
             VALUES ('policy', 2, 'commit', 'operator', ?1, ?2, ?2, ?3)",
            params![d2, s2, t],
        )?;
        append_at(
            tx,
            "agent.config.revision",
            json!({ "schema": 1, "kind": "policy", "revision": 2, "action": "commit", "actor": "operator",
                    "document_sha256": s2, "raw_sha256": s2, "approval_id": null, "diff": "" }),
            Some("operator"),
            t,
        );
        tx.execute(
            "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
             VALUES (2, 'default', 1, 2, ?1, 'builder-1', ?2), (3, 'default', 1, 3, ?3, 'builder-1', ?2)",
            params!["f".repeat(64), t, "d".repeat(64)],
        )?;
        append_at(
            tx,
            "agent.deliverable.revised",
            json!({ "org_id": "default", "task_id": 42, "deliverable_id": 1, "kind": "file", "revision_id": 2,
                    "rev_no": 2, "identity": "f".repeat(64) }),
            Some("builder-1"),
            t,
        );
        Ok(())
    })
    .unwrap();
    let b = out.path().join("after");
    let rb = db.read(|c| export_bundle(c, &b, &export_opts(&cp))).unwrap();
    assert_eq!(ra.manifest, rb.manifest, "the re-export of a fixed checkpoint changed");
    let r: ApprovalReceipt = read_json(&b.join("approvals/1.json"));
    assert_eq!(r.policy_revision, Some(1));
    let arts: Vec<ArtifactIndexEntry> = read_json(&b.join("artifacts/index.json"));
    assert_eq!(arts.iter().map(|a| a.revision_id).collect::<Vec<_>>(), vec![1]);
    sign_bundle_offline(&b, &sk);
    let v = verify_bundle_dir(&b, &trust).unwrap();
    assert!(v.ok, "{v:?}");
}

/// ADV-3, the revised-row half: every hash-verified revised row in clear has
/// an index entry, released or not, so dropping an unreleased artifact (no
/// receipt covers it) is refused too.
#[test]
fn dropping_an_unreleased_artifact_with_its_revised_row_in_clear_is_refused() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    seed_release_hub(&db, &sk, &pk, &release_seed(&[], false));
    let (def_cp, hub_cp) = seed_identical_bytes_deliverable(&db, &sk);
    let out = tempdir().unwrap();
    for (name, cp) in [("def", &def_cp), ("hub", &hub_cp)] {
        let dir = out.path().join(name);
        export_signed(&db, cp, &dir, &sk);
        assert!(verify_bundle_dir(&dir, &trust).unwrap().ok);
        let ap = dir.join("artifacts/index.json");
        let mut arts: Vec<ArtifactIndexEntry> = read_json(&ap);
        let dropped = arts.remove(2);
        assert_eq!(dropped.release_status, "unreleased");
        write_json(&ap, &arts);
        remanifest_and_resign(&dir, &sk, false);
        assert_refused(&verify_bundle_dir(&dir, &trust).unwrap(), "artifact_index_incomplete");
    }
}

/// ADV-5 (nit): an artifact's `recorded_at` is its revised event's time.
#[test]
fn artifact_recorded_at_is_its_revised_events_time() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let cp = seed_release_hub(&db, &sk, &pk, &release_seed(&[], false));
    let out = tempdir().unwrap();
    let dir = out.path().join("hub");
    export_signed(&db, &cp, &dir, &sk);
    let revised = read_events(&dir).into_iter().find(|e| e.channel == "agent.deliverable.revised").unwrap();
    let p = dir.join("artifacts/index.json");
    let mut arts: Vec<ArtifactIndexEntry> = read_json(&p);
    assert_eq!(arts[0].recorded_at, ua_store::evidence_bundle::normalize_ts_utc(&revised.created_at));
    assert!(verify_bundle_dir(&dir, &trust).unwrap().ok);
    arts[0].recorded_at = "2099-01-01T00:00:00Z".into();
    write_json(&p, &arts);
    remanifest_and_resign(&dir, &sk, false);
    assert_refused(&verify_bundle_dir(&dir, &trust).unwrap(), "broken_artifact_trace");
}

/// A release cancelled in a later window: the incremental bundle carries the
/// cancel row (its revision and approval sit in the earlier window), so the
/// exporter includes the artifact and the verifier requires it.
#[test]
fn a_cancel_in_a_later_window_keeps_its_artifact() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let (_d, db) = open_test_db();
    seed_release_hub(&db, &sk, &pk, &release_seed(&[], false));
    let (from_seq, from_hash): (i64, String) = db
        .read(|c| {
            Ok(c.query_row("SELECT seq, entry_hash FROM event_log ORDER BY seq DESC LIMIT 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?)
        })
        .unwrap();
    let cp = db
        .write(|tx| {
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.deliverable.release_cancelled",
                    json!({ "task_id": 42, "deliverable_id": 1, "revision_id": 1, "sha256": "e".repeat(64),
                            "approval_id": 10 }),
                )
                .by("operator"),
            )?;
            write_hub_cp_at_head(tx, "cp-later", &sk, FIXTURE_KEY_ID)
        })
        .unwrap();
    let out = tempdir().unwrap();
    let dir = out.path().join("inc");
    let mut opts = export_opts(&cp);
    opts.from_seq = Some(from_seq);
    db.read(|c| export_bundle(c, &dir, &opts)).unwrap();
    sign_bundle_offline(&dir, &sk);
    let arts: Vec<ArtifactIndexEntry> = read_json(&dir.join("artifacts/index.json"));
    assert_eq!(
        arts.iter().map(|a| (a.revision_id, a.release_status.as_str())).collect::<Vec<_>>(),
        vec![(1, "release_revoked")]
    );
    let mut trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk });
    trust.pinned_hub = Some(PinnedHubHead { seq: from_seq, hash: from_hash });
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
}

// ---------------------------------------------------------------------------
// Fix round 7 (#2716 S3b+S3c, adversarial review at 89052a5): its probes,
// tightened so each fails before its fix
// ---------------------------------------------------------------------------

fn adv7_append_org(
    tx: &mut ua_store::WriteTx<'_>,
    org: &str,
    channel: &str,
    payload: Value,
    by: Option<&str>,
    ts: &str,
) -> String {
    let (n, prev): (i64, Option<String>) = tx
        .query_row(
            "SELECT COUNT(*), (SELECT entry_hash FROM event_log ORDER BY seq DESC LIMIT 1) FROM event_log",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let ulid = format!("01ADVSV{n:019}");
    let payload = ua_core::canonical::to_string(&payload);
    let eh = compute_entry_hash_v2(prev.as_deref(), &ulid, channel, &payload, by, None, None, ts, None, org);
    tx.execute(
        "INSERT INTO event_log (ulid, channel, payload, originator, created_at, prev_hash, entry_hash, org_id, hash_v) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 2)",
        params![ulid, channel, payload, by, ts, prev, eh, org],
    )
    .unwrap();
    ulid
}

fn adv7_report(tag: &str, v: &ua_store::evidence_bundle::BundleVerdict) {
    eprintln!(
        "{tag}: exit={} reason={:?} approvals={:?} sod={:?} artifacts={:?} ({}) detail={:?}",
        v.exit_code,
        v.reason,
        v.approvals.status,
        v.separation_of_duties.status,
        v.artifacts.status,
        v.artifacts.basis,
        v.detail
    );
}

/// ADV7-1: in a `hub` bundle, a policy revision whose config event is a stub
/// (here the backstop withholds a diff that carries a webhook URL) is only
/// positioned by the listing's word. A key holder drops it from
/// policy/revisions.json and points the receipt back at the earlier, bound
/// revision: the receipt is then `verified`, although the stub that sits
/// between that revision and the decision could be (and is) a later commit.
#[test]
fn adv7_1_stubbed_later_policy_revision_can_be_hidden_behind_a_bound_one() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let (t0, t1, t2) = ("2026-11-20T00:04:00Z", "2026-11-20T00:05:00Z", "2026-11-20T00:06:00Z");
    let (d1, s1) = policy_doc(1);
    let (d2, s2) = policy_doc(2);
    let payload = ua_core::canonical::to_string(&json!({ "x": 1 }));
    let digest = sha256_hex(payload.as_bytes());
    let cp = db
        .write(|tx| {
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            for (rev, doc, sha, ts) in [(1, &d1, &s1, t0), (2, &d2, &s2, t1)] {
                tx.execute(
                    "INSERT INTO config_revisions (kind, revision, action, actor, document, document_sha256, raw_sha256, created_at) \
                     VALUES ('policy', ?1, 'commit', 'operator', ?2, ?3, ?3, ?4)",
                    params![rev, doc, sha, ts],
                )?;
            }
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, resolved_transport, created_at, updated_at, resolved_at) \
                 VALUES (1, 'default', 'some_tool', ?1, 'builder-1', 'approved', 'operator', 'ui', ?2, ?2, ?2)",
                params![payload, t2],
            )?;
            append_at(
                tx,
                "agent.config.revision",
                json!({ "schema": 1, "kind": "policy", "revision": 1, "action": "commit", "actor": "operator",
                        "document_sha256": s1, "raw_sha256": s1, "approval_id": null, "diff": "" }),
                Some("operator"),
                t0,
            );
            append_at(
                tx,
                "agent.config.revision",
                json!({ "schema": 1, "kind": "policy", "revision": 2, "action": "commit", "actor": "operator",
                        "document_sha256": s2, "raw_sha256": s2, "approval_id": null,
                        "diff": "+notify = \"https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX\"\n" }),
                Some("operator"),
                t1,
            );
            append_at(
                tx,
                "agent.approval.requested",
                json!({ "approval_id": 1, "tool": "some_tool", "requested_by": "builder-1", "payload_sha256": digest }),
                Some("builder-1"),
                t2,
            );
            append_at(
                tx,
                "agent.approval.resolved",
                json!({ "approval_id": 1, "tool": "some_tool", "decision": "approve", "resolved_by": "operator",
                        "transport": "ui", "payload_sha256": digest, "expires_at": "2026-11-21T00:05:00Z" }),
                Some("operator"),
                t2,
            );
            write_hub_cp_at_head(tx, "cp-adv7-1", &sk, FIXTURE_KEY_ID)
        })
        .unwrap();
    let out = tempdir().unwrap();
    let dir = out.path().join("hub");
    export_signed(&db, &cp, &dir, &sk);
    let stubs: Vec<_> =
        read_events(&dir).iter().filter(|e| e.redacted).map(|e| e.redacted_class.clone()).collect();
    let r: ApprovalReceipt = read_json(&dir.join("approvals/1.json"));
    let v0 = verify_bundle_dir(&dir, &trust).unwrap();
    eprintln!("ADV7-1 honest: stubs={stubs:?} receipt policy_revision={:?}", r.policy_revision);
    adv7_report("ADV7-1 honest", &v0);
    assert_eq!(r.policy_revision, Some(2), "honest exporter cites the stubbed, positioned revision 2");
    // The stub keeps the bundle from counting as complete from genesis, so
    // listing revision 2 with only a stubbed config event is not refused.
    assert!(v0.ok, "the honest bundle with a stubbed policy commit is refused: {v0:?}");

    // Forge: hide revision 2 and cite the bound revision 1.
    let pp = dir.join("policy/revisions.json");
    let mut pol: Vec<PolicyRevisionRecord> = read_json(&pp);
    pol.retain(|p| p.revision != 2);
    write_json(&pp, &pol);
    edit_receipt(&dir, 1, |r| {
        r.policy_revision = Some(1);
        r.policy_digest = Some(s1.clone());
    });
    if dir.join("evidence/rows.jsonl").exists() {
        rewrite_jsonl::<EvidenceRow>(&dir.join("evidence/rows.jsonl"), |e| {
            if e.policy_revision == Some(2) {
                e.policy_revision = Some(1);
            }
        });
    }
    remanifest_and_resign(&dir, &sk, false);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    adv7_report("ADV7-1 forged", &v);
    eprintln!("ADV7-1 forged approvals basis: {}", v.approvals.basis);
    eprintln!("ADV7-1 honest approvals basis: {}", v0.approvals.basis);
    assert!(
        !(v.exit_code == 0 && v.approvals.status == ClaimStatus::Verified),
        "ADV7-1: a receipt citing a superseded revision verified as bound"
    );
    // The stub between revision 1's config event and the decision keeps the
    // citation hub-asserted, whatever the coarse `partial` says.
    assert!(
        v.approvals.basis.contains("policy citation(s) the bundle cannot prove"),
        "ADV7-1: the forged receipt's citation reads as bound: {}",
        v.approvals.basis
    );
    assert!(
        v.separation_of_duties.basis.contains("policy in force not bound"),
        "ADV7-1: SoD reads the citation as bound: {}",
        v.separation_of_duties.basis
    );
}

/// ADV7-2: a released artifact of a task that was never dispatched (the
/// release flow needs a claim and a review, not a dispatch run) has no
/// run_id. The honest export of that hub is refused.
#[test]
fn adv7_2_released_artifact_without_a_dispatch_run_is_refused() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let cp = seed_release_hub(&db, &sk, &pk, &release_seed(&[], false));
    // The state of a hub where task 42 was claimed and worked by a session,
    // never dispatched: no dispatch_runs row and no approval run link. No
    // export snapshot exists yet, so this is the checkpoint-time state.
    db.write(|tx| {
        tx.execute("DELETE FROM dispatch_runs", [])?;
        tx.execute("UPDATE approvals SET run_id = NULL WHERE id = 10", [])?;
        Ok(())
    })
    .unwrap();
    let out = tempdir().unwrap();
    let dir = out.path().join("hub");
    export_signed(&db, &cp, &dir, &sk);
    let arts: Vec<ArtifactIndexEntry> = read_json(&dir.join("artifacts/index.json"));
    eprintln!(
        "ADV7-2: artifacts={:?}",
        arts.iter().map(|a| (a.revision_id, a.release_status.clone(), a.run_id.clone())).collect::<Vec<_>>()
    );
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    adv7_report("ADV7-2 honest", &v);
    assert!(v.ok, "ADV7-2: the honest bundle of a never-dispatched release is refused: {v:?}");
    assert_eq!(arts[0].release_status, "released");
    assert_eq!(arts[0].run_id, None);
    assert!(v.artifacts.basis.contains("carry no run link"), "{}", v.artifacts.basis);
    // The pairing still holds: a run id without an attempt is refused.
    let ap = dir.join("artifacts/index.json");
    let mut forged: Vec<ArtifactIndexEntry> = read_json(&ap);
    forged[0].run_id = Some("run-1".into());
    write_json(&ap, &forged);
    remanifest_and_resign(&dir, &sk, false);
    assert_refused(&verify_bundle_dir(&dir, &trust).unwrap(), "broken_artifact_trace");
}

/// ADV7-3: a non-default organization's evidence row cites a policy revision
/// committed after it in the same second (the round-5 blocker shape, left for
/// non-default orgs: listed revisions carry no event_ulid there, so the
/// exporter orders them by one-second time even though it knows positions).
#[test]
fn adv7_3_non_default_org_row_cites_a_later_same_second_revision() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let (t0, t) = ("2026-11-20T00:04:00Z", "2026-11-20T00:05:00Z");
    let (d1, s1) = policy_doc(1);
    let (d2, s2) = policy_doc(2);
    let cp = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, created_at) VALUES ('acme', 'acme', 'Acme', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            tx.execute(
                "INSERT INTO tasks (id, org_id, title, created_at) VALUES (5, 'acme', 't', ?1)",
                [t0],
            )?;
            for (rev, doc, sha, ts) in [(1, &d1, &s1, t0), (2, &d2, &s2, t)] {
                tx.execute(
                    "INSERT INTO config_revisions (kind, revision, action, actor, document, document_sha256, raw_sha256, created_at) \
                     VALUES ('policy', ?1, 'commit', 'operator', ?2, ?3, ?3, ?4)",
                    params![rev, doc, sha, ts],
                )?;
            }
            let config = |rev: i64, sha: &str| {
                json!({ "schema": 1, "kind": "policy", "revision": rev, "action": "commit", "actor": "operator",
                        "document_sha256": sha, "raw_sha256": sha, "approval_id": null,
                        "diff": format!("-version = {}\n+version = {rev}\n", rev - 1) })
            };
            adv7_append_org(tx, "default", "agent.config.revision", config(1, &s1), Some("operator"), t0);
            tx.execute(
                "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
                 VALUES (4, 'acme', 5, 'file', 'd', 'acme-bot', ?1)",
                [t0],
            )?;
            tx.execute(
                "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
                 VALUES (4, 'acme', 4, 1, ?1, 'acme-bot', ?2)",
                params!["a".repeat(64), t],
            )?;
            // acme's revision (its revised event in the default ledger), then,
            // later in the ledger but in the same second, policy revision 2.
            adv7_append_org(
                tx,
                "default",
                "agent.deliverable.revised",
                json!({ "org_id": "acme", "deliverable_id": 4, "task_id": 5, "revision_id": 4, "rev_no": 1,
                        "kind": "file", "identity": "a".repeat(64) }),
                Some("acme-bot"),
                t,
            );
            adv7_append_org(tx, "default", "agent.config.revision", config(2, &s2), Some("operator"), t);
            adv7_append_org(tx, "acme", "agent.task.completed", json!({ "task_id": 5 }), Some("acme-bot"), "2026-11-20T00:06:00Z");
            // A later acme row cites revision 2, so the bundle lists it and the
            // verifier sees revision 2 tied with the artifact's second.
            adv7_append_org(
                tx,
                "acme",
                "agent.deliverable.created",
                json!({ "org_id": "acme", "deliverable_id": 4, "task_id": 5, "kind": "file" }),
                Some("acme-bot"),
                "2026-11-20T00:07:00Z",
            );
            let sum = compute_org_window_checkpoint(tx, "acme", "2026-11-01T00:00:00Z", "2099-12-31T23:59:59Z", None)?;
            let cp = Checkpoint {
                checkpoint_id: "cp-acme-adv7-3".into(),
                class: CheckpointClass::Org,
                org_id: Some("acme".into()),
                seq: None,
                hash: None,
                window: Some(sum.window),
                global_from_hash: Some(sum.global_from_hash),
                global_head_hash: Some(sum.global_head_hash),
                org_row_count: Some(sum.org_row_count),
                org_chain_hash: Some(sum.org_chain_hash),
                key_id: FIXTURE_KEY_ID.into(),
                signed_at: "2026-11-25T12:00:00Z".into(),
            };
            let d = checkpoint_write(tx, &cp, "2026-11-25T12:00:00Z")?;
            checkpoint_attach(tx, &cp.checkpoint_id, &sign_hex_digest(&sk, &d))?;
            Ok(cp.checkpoint_id)
        })
        .unwrap();
    let out = tempdir().unwrap();
    let dir = out.path().join("acme");
    export_signed(&db, &cp, &dir, &sk);
    let arts: Vec<ArtifactIndexEntry> = read_json(&dir.join("artifacts/index.json"));
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    eprintln!(
        "ADV7-3: artifact citations = {:?}",
        arts.iter().map(|a| a.policy_revision).collect::<Vec<_>>()
    );
    adv7_report("ADV7-3", &v);
    assert_eq!(
        arts[0].policy_revision,
        Some(1),
        "ADV7-3: acme's revision was recorded under policy revision 1"
    );
    let listed: Vec<PolicyRevisionRecord> = read_json(&dir.join("policy/revisions.json"));
    assert_eq!(
        listed.iter().map(|p| p.revision).collect::<Vec<_>>(),
        vec![1, 2],
        "both revisions are listed"
    );
    assert_eq!(v.artifacts.status, ClaimStatus::Unverified);
    assert!(v.ok, "{v:?}");
}

/// ADV7-4: a non-default organization's bundle never carries the deliverable
/// rows (ORG-EVENT-DEFAULT), so completeness cannot be checked there. A key
/// holder empties its index and the artifacts claim reads "not applicable:
/// no artifact in this bundle", unlike the approvals claim, which says such
/// a bundle does not cover approvals.
#[test]
fn adv7_4_non_default_org_index_can_be_emptied_to_not_applicable() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let cp = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, created_at) VALUES ('acme', 'acme', 'Acme', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            tx.execute("INSERT INTO tasks (id, org_id, title, created_at) VALUES (9, 'acme', 't', '2026-11-20T00:02:00Z')", [])?;
            tx.execute(
                "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
                 VALUES (4, 'acme', 9, 'file', 'd', 'acme-bot', '2026-11-20T00:03:00Z')",
                [],
            )?;
            tx.execute(
                "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
                 VALUES (4, 'acme', 4, 1, ?1, 'acme-bot', '2026-11-20T00:03:00Z')",
                ["a".repeat(64)],
            )?;
            // As the hub writes it: in the default ledger.
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.deliverable.revised",
                    json!({ "org_id": "acme", "deliverable_id": 4, "task_id": 9, "revision_id": 4, "rev_no": 1,
                            "kind": "file", "identity": "a".repeat(64) }),
                )
                .by("acme-bot"),
            )?;
            ledger::append(tx, EventInput::new("acme", "agent.task.completed", json!({ "task_id": 9 })))?;
            let sum = compute_org_window_checkpoint(tx, "acme", "2026-11-01T00:00:00Z", "2099-12-31T23:59:59Z", None)?;
            let cp = Checkpoint {
                checkpoint_id: "cp-acme-adv7-4".into(),
                class: CheckpointClass::Org,
                org_id: Some("acme".into()),
                seq: None,
                hash: None,
                window: Some(sum.window),
                global_from_hash: Some(sum.global_from_hash),
                global_head_hash: Some(sum.global_head_hash),
                org_row_count: Some(sum.org_row_count),
                org_chain_hash: Some(sum.org_chain_hash),
                key_id: FIXTURE_KEY_ID.into(),
                signed_at: "2026-11-25T12:00:00Z".into(),
            };
            let d = checkpoint_write(tx, &cp, "2026-11-25T12:00:00Z")?;
            checkpoint_attach(tx, &cp.checkpoint_id, &sign_hex_digest(&sk, &d))?;
            Ok(cp.checkpoint_id)
        })
        .unwrap();
    let out = tempdir().unwrap();
    let dir = out.path().join("acme");
    export_signed(&db, &cp, &dir, &sk);
    let arts: Vec<ArtifactIndexEntry> = read_json(&dir.join("artifacts/index.json"));
    let v0 = verify_bundle_dir(&dir, &trust).unwrap();
    eprintln!("ADV7-4 honest entries={}", arts.len());
    adv7_report("ADV7-4 honest", &v0);
    assert!(v0.ok, "{v0:?}");
    assert_eq!(v0.artifacts.status, ClaimStatus::Unverified, "{v0:?}");
    write_json(&dir.join("artifacts/index.json"), &Vec::<ArtifactIndexEntry>::new());
    remanifest_and_resign(&dir, &sk, false);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    adv7_report("ADV7-4 emptied", &v);
    assert_ne!(
        v.artifacts.status,
        ClaimStatus::NotApplicable,
        "ADV7-4: an org bundle that cannot see deliverable rows reports 'no artifact' after its index was emptied"
    );
    assert_eq!(v.artifacts.status, ClaimStatus::Unverified);
    assert!(v.artifacts.basis.starts_with("not covered"), "{}", v.artifacts.basis);
}

/// Lead (b): `evidence_rows_window_and_artifact_bindings_are_checked` now
/// clones arts[0]'s citation for its fake entry. Check the no-position
/// citation path still refuses a wrong citation (recorded_at moved before
/// the policy commit, citation kept).
#[test]
fn adv7_5_unpositioned_artifact_citation_is_still_checked() {
    let trust = fixture_trust();
    let (sk, _) = signing_key(FIXTURE_KEY_SEED);
    let tmp = good_copy("good_hub");
    let ap = tmp.path().join("artifacts/index.json");
    let mut arts: Vec<ArtifactIndexEntry> = read_json(&ap);
    let pol: Vec<PolicyRevisionRecord> = read_json(&tmp.path().join("policy/revisions.json"));
    eprintln!(
        "ADV7-5: arts[0] recorded_at={} policy={:?}; policy created_at={:?}",
        arts[0].recorded_at,
        arts[0].policy_revision,
        pol.iter().map(|p| (p.revision, p.created_at.clone())).collect::<Vec<_>>()
    );
    let mut fake = arts[0].clone();
    fake.id = "deliverable:999".into();
    fake.revision_id = 999;
    fake.release_status = "unreleased".into();
    fake.approval_id = None;
    fake.recorded_at = "2001-01-01T00:00:00Z".into();
    arts.push(fake);
    write_json(&ap, &arts);
    remanifest_and_resign(tmp.path(), &sk, false);
    let v = verify_bundle_dir(tmp.path(), &trust).unwrap();
    adv7_report("ADV7-5", &v);
    assert_ne!(v.exit_code, 0, "a fake entry citing a policy not yet in force verified");
}

/// ADV7-6: the approval resolves in one hub window and the release event
/// lands in the next. Both consecutive bundles must export and verify, with
/// the artifact in each.
#[test]
fn adv7_6_release_event_in_the_window_after_its_approval() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let (_d, db) = open_test_db();
    let cp2 = seed_release_hub(&db, &sk, &pk, &release_seed(&[], false));
    let (res_seq, res_hash): (i64, String) = db
        .read(|c| {
            Ok(c.query_row(
                "SELECT seq, entry_hash FROM event_log WHERE channel = 'agent.approval.resolved' ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .unwrap();
    let cp1 = db
        .write(|tx| {
            let cp = Checkpoint {
                checkpoint_id: "cp-adv7-6-a".into(),
                class: CheckpointClass::Hub,
                org_id: None,
                seq: Some(res_seq),
                hash: Some(res_hash.clone()),
                window: None,
                global_from_hash: None,
                global_head_hash: None,
                org_row_count: None,
                org_chain_hash: None,
                key_id: FIXTURE_KEY_ID.into(),
                signed_at: "2026-11-25T12:05:00Z".into(),
            };
            let d = checkpoint_write(tx, &cp, "2026-11-25T12:05:00Z")?;
            checkpoint_attach(tx, &cp.checkpoint_id, &sign_hex_digest(&sk, &d))?;
            Ok(cp.checkpoint_id)
        })
        .unwrap();
    let out = tempdir().unwrap();
    let a = out.path().join("a");
    export_signed(&db, &cp1, &a, &sk);
    let b = out.path().join("b");
    let mut opts = export_opts(&cp2);
    opts.from_seq = Some(res_seq);
    db.read(|c| export_bundle(c, &b, &opts)).unwrap();
    sign_bundle_offline(&b, &sk);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let mut trust_b = trust.clone();
    trust_b.pinned_hub = Some(PinnedHubHead { seq: res_seq, hash: res_hash });
    let recorded: Vec<String> = [&a, &b]
        .iter()
        .map(|d| read_json::<Vec<ArtifactIndexEntry>>(&d.join("artifacts/index.json"))[0].recorded_at.clone())
        .collect();
    assert_eq!(
        recorded[0], recorded[1],
        "ADV7-6: consecutive bundles disagree on the revision's recorded_at"
    );
    for (name, dir, t) in [("a", &a, &trust), ("b", &b, &trust_b)] {
        let arts: Vec<ArtifactIndexEntry> = read_json(&dir.join("artifacts/index.json"));
        let v = verify_bundle_dir(dir, t).unwrap();
        eprintln!(
            "ADV7-6 {name}: arts={:?}",
            arts.iter()
                .map(|x| (
                    x.revision_id,
                    x.release_status.clone(),
                    x.approval_id,
                    x.recorded_at.clone(),
                    x.policy_revision
                ))
                .collect::<Vec<_>>()
        );
        adv7_report(&format!("ADV7-6 {name}"), &v);
        assert!(v.ok, "ADV7-6 {name}");
        assert_eq!(arts.len(), 1, "ADV7-6 {name}");
    }
}

// ---------------------------------------------------------------------------
// Fix round 7, fix-verification review at 89052a5: its probes as tests
// ---------------------------------------------------------------------------

fn r7_org_cp(
    tx: &mut ua_store::WriteTx<'_>,
    sk: &SigningKey,
    org: &str,
    id: &str,
    prev: Option<&str>,
) -> ua_core::UaResult<(String, ua_store::evidence_bundle::OrgWindowSummary)> {
    let s = compute_org_window_checkpoint(tx, org, "2026-11-01T00:00:00Z", "2099-12-31T23:59:59Z", prev)?;
    let cp = Checkpoint {
        checkpoint_id: id.into(),
        class: CheckpointClass::Org,
        org_id: Some(org.into()),
        seq: None,
        hash: None,
        window: Some(s.window.clone()),
        global_from_hash: Some(s.global_from_hash.clone()),
        global_head_hash: Some(s.global_head_hash.clone()),
        org_row_count: Some(s.org_row_count),
        org_chain_hash: Some(s.org_chain_hash.clone()),
        key_id: FIXTURE_KEY_ID.into(),
        signed_at: "2026-11-25T12:00:00Z".into(),
    };
    let d = checkpoint_write(tx, &cp, "2026-11-25T12:00:00Z")?;
    checkpoint_attach(tx, &cp.checkpoint_id, &sign_hex_digest(sk, &d))?;
    Ok((cp.checkpoint_id, s))
}

/// Trap (a): a non-default org's artifacts survive an honest single bundle
/// AND consecutive incremental bundles, with ordinals that agree.
#[test]
fn r7_acme_incremental_bundles_keep_their_artifacts() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_dir, db) = open_test_db();
    let acme_rev = |tx: &mut ua_store::WriteTx<'_>, id: i64, ident: String| -> ua_core::UaResult<()> {
        tx.execute(
            "INSERT INTO tasks (id, org_id, title, created_at) VALUES (?1, 'acme', 'a', '2026-11-20T00:02:00Z')",
            [id],
        )?;
        tx.execute(
            "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
             VALUES (?1, 'acme', ?1, 'commit', 'd', 'acme-bot', '2026-11-20T00:02:00Z')",
            [id],
        )?;
        tx.execute(
            "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
             VALUES (?1, 'acme', ?1, 1, ?2, 'acme-bot', '2026-11-20T00:02:00Z')",
            params![id, ident],
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.deliverable.revised",
                json!({ "org_id": "acme", "deliverable_id": id, "task_id": id, "revision_id": id,
                        "rev_no": 1, "kind": "commit", "identity": ident }),
            )
            .by("system"),
        )?;
        ledger::append(tx, EventInput::new("acme", "evidence.attestation", json!({ "task_id": id })))?;
        Ok(())
    };
    let gap = |tx: &mut ua_store::WriteTx<'_>, from: i64, to: i64| -> ua_core::UaResult<()> {
        for i in from..=to {
            tx.execute(
                "INSERT INTO tasks (id, org_id, title, created_at) VALUES (?1, 'default', 'def', '2026-11-20T00:01:00Z')",
                [i],
            )?;
            tx.execute(
                "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
                 VALUES (?1, 'default', ?1, 'commit', 'd', 'builder-1', '2026-11-20T00:01:00Z')",
                [i],
            )?;
            tx.execute(
                "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
                 VALUES (?1, 'default', ?1, 1, ?2, 'builder-1', '2026-11-20T00:01:00Z')",
                params![i, format!("{:040x}", i)],
            )?;
        }
        Ok(())
    };
    let (c1, s1) = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, created_at) VALUES ('acme', 'acme', 'Acme', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            gap(tx, 1, 10)?;
            acme_rev(tx, 51, "a".repeat(40))?;
            r7_org_cp(tx, &sk, "acme", "cp-acme-w1", None)
        })
        .unwrap();
    let out = tempdir().unwrap();
    let w1 = out.path().join("w1");
    let r1 = db.read(|c| export_bundle(c, &w1, &export_opts(&c1))).unwrap();
    sign_bundle_offline(&w1, &sk);
    let (c2, _s2, c_all) = db
        .write(|tx| {
            gap(tx, 52, 70)?;
            acme_rev(tx, 80, "b".repeat(40))?;
            let (c2, s2) = r7_org_cp(tx, &sk, "acme", "cp-acme-w2", Some(&s1.global_head_hash))?;
            let (c_all, _) = r7_org_cp(tx, &sk, "acme", "cp-acme-all", None)?;
            Ok((c2, s2, c_all))
        })
        .unwrap();
    let w2 = out.path().join("w2");
    let mut o2 = export_opts(&c2);
    o2.from_org_seq = Some(s1.org_row_count);
    db.read(|c| export_bundle(c, &w2, &o2)).unwrap();
    sign_bundle_offline(&w2, &sk);
    let all = out.path().join("all");
    export_signed(&db, &c_all, &all, &sk);
    let w1b = out.path().join("w1b");
    let r1b = db.read(|c| export_bundle(c, &w1b, &export_opts(&c1))).unwrap();

    let v1 = verify_bundle_dir(&w1, &trust).unwrap();
    let mut t2 = trust.clone();
    t2.pinned_org = Some(PinnedOrgHead {
        org_id: "acme".into(),
        global_head_hash: s1.global_head_hash.clone(),
        org_row_count: s1.org_row_count,
        org_chain_hash: s1.org_chain_hash.clone(),
    });
    let v2 = verify_bundle_dir(&w2, &t2).unwrap();
    let va = verify_bundle_dir(&all, &trust).unwrap();
    let ids = |d: &Path| {
        read_json::<Vec<ArtifactIndexEntry>>(&d.join("artifacts/index.json"))
            .iter()
            .map(|a| (a.id.clone(), a.revision_id, a.task_id))
            .collect::<Vec<_>>()
    };
    eprintln!(
        "R7-TRAPA: w1={:?} ok={} | w2={:?} ok={} | all={:?} ok={} | w1 reexport identical={}",
        ids(&w1),
        v1.ok,
        ids(&w2),
        v2.ok,
        ids(&all),
        va.ok,
        r1.manifest == r1b.manifest
    );
    assert!(v1.ok && v2.ok && va.ok, "{v1:?}\n{v2:?}\n{va:?}");
    assert_eq!(ids(&w1), vec![("deliverable:1".to_string(), 1, 1)]);
    assert_eq!(ids(&w2), vec![("deliverable:2".to_string(), 2, 2)]);
    assert_eq!(ids(&all), vec![("deliverable:1".to_string(), 1, 1), ("deliverable:2".to_string(), 2, 2)]);
    assert_eq!(r1.manifest, r1b.manifest);
}

/// ADV-6 variant: the post-head revision comes WITH its revised event in the
/// head's second (the real hub shape), and a re-export must not change.
#[test]
fn r7_adv6_with_revised_event_after_head() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let (_d, db) = open_test_db();
    let cp = seed_release_hub(&db, &sk, &pk, &release_seed(&[], false));
    db.write(|tx| snapshot_checkpoint(tx, &cp, "2026-11-25T12:06:00Z")).unwrap();
    let out = tempdir().unwrap();
    let a = out.path().join("a");
    let ra = db.read(|c| export_bundle(c, &a, &export_opts(&cp))).unwrap();
    let head_ts: String = db
        .read(|c| {
            Ok(c.query_row("SELECT created_at FROM event_log ORDER BY seq DESC LIMIT 1", [], |r| r.get(0))?)
        })
        .unwrap();
    db.write(|tx| {
        tx.execute(
            "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
             VALUES (2, 'default', 1, 2, ?1, 'builder-1', ?2)",
            params!["f".repeat(64), head_ts],
        )?;
        append_at(
            tx,
            "agent.deliverable.revised",
            json!({ "org_id": "default", "task_id": 42, "deliverable_id": 1, "kind": "file", "revision_id": 2,
                    "rev_no": 2, "identity": "f".repeat(64) }),
            Some("builder-1"),
            &head_ts,
        );
        Ok(())
    })
    .unwrap();
    let b = out.path().join("b");
    let rb = db.read(|c| export_bundle(c, &b, &export_opts(&cp))).unwrap();
    let ib: Vec<ArtifactIndexEntry> = read_json(&b.join("artifacts/index.json"));
    eprintln!(
        "R7-ADV6B: head_ts={head_ts} after entries={} identical={}",
        ib.len(),
        ra.manifest == rb.manifest
    );
    assert_eq!(ra.manifest, rb.manifest);
}

/// ADV-3 release half: an incremental bundle whose only row for revision 1 is
/// a hash-verified release_cancelled (its revised row sits in the earlier
/// window). Dropping the entry and re-signing must refuse.
#[test]
fn r7_dropping_a_later_window_cancel_entry_is_refused() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let (_d, db) = open_test_db();
    seed_release_hub(&db, &sk, &pk, &release_seed(&[], false));
    let (from_seq, from_hash): (i64, String) = db
        .read(|c| {
            Ok(c.query_row("SELECT seq, entry_hash FROM event_log ORDER BY seq DESC LIMIT 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?)
        })
        .unwrap();
    let cp = db
        .write(|tx| {
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.deliverable.release_cancelled",
                    json!({ "task_id": 42, "deliverable_id": 1, "revision_id": 1, "sha256": "e".repeat(64),
                            "approval_id": 10 }),
                )
                .by("operator"),
            )?;
            write_hub_cp_at_head(tx, "cp-later", &sk, FIXTURE_KEY_ID)
        })
        .unwrap();
    let out = tempdir().unwrap();
    let dir = out.path().join("inc");
    let mut opts = export_opts(&cp);
    opts.from_seq = Some(from_seq);
    db.read(|c| export_bundle(c, &dir, &opts)).unwrap();
    sign_bundle_offline(&dir, &sk);
    let mut trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk });
    trust.pinned_hub = Some(PinnedHubHead { seq: from_seq, hash: from_hash });
    assert!(verify_bundle_dir(&dir, &trust).unwrap().ok);
    let revised_in_bundle = read_events(&dir).iter().any(|e| e.channel == "agent.deliverable.revised");
    write_json(&dir.join("artifacts/index.json"), &Vec::<ArtifactIndexEntry>::new());
    remanifest_and_resign(&dir, &sk, false);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    eprintln!(
        "R7-CANCELDROP: revised row in bundle={revised_in_bundle} exit={} reason={:?} artifacts={:?}",
        v.exit_code, v.reason, v.artifacts.status
    );
    assert_refused(&v, "artifact_index_incomplete");
}

/// S-2: a window whose only row naming a revision is a hash-verified
/// `release_authorized` (a checkpoint between `files::authorize` and
/// `files::complete`, two transactions) or `tampered` row: the exporter
/// includes the artifact, and dropping it is refused.
#[test]
fn a_window_with_only_an_authorize_or_tamper_row_keeps_its_artifact() {
    for (channel, payload) in [
        (
            "agent.deliverable.release_authorized",
            json!({ "task_id": 42, "deliverable_id": 1, "revision_id": 1, "sha256": "e".repeat(64),
                    "size_bytes": 10, "approval_id": 10, "approver": "operator",
                    "destination": "report2", "root_identity": "root" }),
        ),
        (
            "agent.deliverable.tampered",
            json!({ "task_id": 42, "deliverable_id": 1, "revision_id": 1, "sha256": "e".repeat(64) }),
        ),
    ] {
        let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
        let (_d, db) = open_test_db();
        seed_release_hub(&db, &sk, &pk, &release_seed(&[], false));
        let (from_seq, from_hash): (i64, String) = db
            .read(|c| {
                Ok(c.query_row("SELECT seq, entry_hash FROM event_log ORDER BY seq DESC LIMIT 1", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?)
            })
            .unwrap();
        let cp = db
            .write(|tx| {
                ledger::append(tx, EventInput::new("default", channel, payload.clone()).by("builder-1"))?;
                write_hub_cp_at_head(tx, "cp-auth", &sk, FIXTURE_KEY_ID)
            })
            .unwrap();
        let out = tempdir().unwrap();
        let dir = out.path().join("inc");
        let mut opts = export_opts(&cp);
        opts.from_seq = Some(from_seq);
        db.read(|c| export_bundle(c, &dir, &opts)).unwrap();
        sign_bundle_offline(&dir, &sk);
        let mut trust =
            BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk });
        trust.pinned_hub = Some(PinnedHubHead { seq: from_seq, hash: from_hash });
        assert!(
            read_events(&dir).iter().any(|e| !e.redacted && e.channel == channel),
            "{channel}: the row is in clear"
        );
        let arts: Vec<ArtifactIndexEntry> = read_json(&dir.join("artifacts/index.json"));
        assert_eq!(arts.iter().map(|a| a.revision_id).collect::<Vec<_>>(), vec![1], "{channel}");
        let v = verify_bundle_dir(&dir, &trust).unwrap();
        assert!(v.ok, "{channel}: {v:?}");
        // The row names the artifact's content: an entry with other bytes is
        // refused, not merely unbound.
        let shifted = out.path().join("shifted");
        copy_dir_recursive(&dir, &shifted);
        let sp = shifted.join("artifacts/index.json");
        let mut forged: Vec<ArtifactIndexEntry> = read_json(&sp);
        forged[0].sha256 = "d".repeat(64);
        write_json(&sp, &forged);
        remanifest_and_resign(&shifted, &sk, false);
        assert_refused(&verify_bundle_dir(&shifted, &trust).unwrap(), "release_not_bound");
        write_json(&dir.join("artifacts/index.json"), &Vec::<ArtifactIndexEntry>::new());
        remanifest_and_resign(&dir, &sk, false);
        assert_refused(&verify_bundle_dir(&dir, &trust).unwrap(), "artifact_index_incomplete");
    }
}

/// An honest export whose revised event and revision row fall in different
/// seconds (two `now()` calls on the hub can straddle a second): the entry
/// carries the event's time and verifies, in both classes.
#[test]
fn an_honest_export_across_a_second_boundary_uses_the_revised_events_time() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    seed_release_hub(&db, &sk, &pk, &release_seed(&[], false));
    let (def_cp, hub_cp) = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
                 VALUES (5, 'default', 42, 'file', 'Late', 'builder-1', '2026-11-20T00:09:59Z')",
                [],
            )?;
            tx.execute(
                "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
                 VALUES (5, 'default', 5, 1, ?1, 'builder-1', '2026-11-20T00:09:59Z')",
                ["c".repeat(64)],
            )?;
            append_at(
                tx,
                "agent.deliverable.revised",
                json!({ "org_id": "default", "task_id": 42, "deliverable_id": 5, "kind": "file",
                        "revision_id": 5, "rev_no": 1, "identity": "c".repeat(64) }),
                Some("builder-1"),
                "2026-11-20T00:10:00Z",
            );
            Ok((default_org_checkpoint(tx, &sk, "cp-def-sec")?, write_hub_cp_at_head(tx, "cp-hub-sec", &sk, FIXTURE_KEY_ID)?))
        })
        .unwrap();
    let out = tempdir().unwrap();
    for (name, cp) in [("def", &def_cp), ("hub", &hub_cp)] {
        let dir = out.path().join(name);
        export_signed(&db, cp, &dir, &sk);
        let arts: Vec<ArtifactIndexEntry> = read_json(&dir.join("artifacts/index.json"));
        let late = arts.iter().find(|a| a.revision_id == 5).expect("the late revision is exported");
        assert_eq!(
            late.recorded_at, "2026-11-20T00:10:00Z",
            "{name}: the entry does not carry its revised event's time"
        );
        let v = verify_bundle_dir(&dir, &trust).unwrap();
        assert!(v.ok, "{name}: an honest export across a second boundary is refused: {v:?}");
    }
}

// ---------------------------------------------------------------------------
// Round 7, adversarial review at dc4719c: its probes as tests
// ---------------------------------------------------------------------------

/// R8-1: a missing run link is the hub's word, never "not dispatched"; a
/// released entry stripped of its run while its receipt names one is
/// refused.
#[test]
fn stripping_a_dispatched_artifacts_run_link_is_refused() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let cp = seed_release_hub(&db, &sk, &pk, &release_seed(&[], false));
    let out = tempdir().unwrap();
    let dir = out.path().join("hub");
    export_signed(&db, &cp, &dir, &sk);
    let ap = dir.join("artifacts/index.json");
    let mut arts: Vec<ArtifactIndexEntry> = read_json(&ap);
    let r: ApprovalReceipt = read_json(&dir.join("approvals/10.json"));
    assert_eq!((arts[0].run_id.as_deref(), r.run_id.as_deref()), (Some("run-9"), Some("run-9")));
    assert_eq!(verify_bundle_dir(&dir, &trust).unwrap().artifacts.status, ClaimStatus::Verified);
    arts[0].run_id = None;
    arts[0].attempt = None;
    write_json(&ap, &arts);
    remanifest_and_resign(&dir, &sk, false);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert_refused(&v, "broken_artifact_trace");
    assert!(!v.artifacts.basis.contains("not dispatched"), "{}", v.artifacts.basis);
}

/// R8-1, the honest side: a release whose task was never dispatched verifies,
/// and the missing run link is reported as the hub's word.
#[test]
fn an_undispatched_release_reports_its_missing_run_as_hub_asserted() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let cp = seed_release_hub(&db, &sk, &pk, &release_seed(&[], false));
    db.write(|tx| {
        tx.execute("DELETE FROM dispatch_runs", [])?;
        tx.execute("UPDATE approvals SET run_id = NULL WHERE id = 10", [])?;
        Ok(())
    })
    .unwrap();
    let out = tempdir().unwrap();
    let dir = out.path().join("hub");
    export_signed(&db, &cp, &dir, &sk);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    assert_eq!(v.artifacts.status, ClaimStatus::HubAsserted, "{v:?}");
    assert!(
        v.artifacts.basis.contains("hub-asserted: 1 released artifact(s) carry no run link"),
        "{}",
        v.artifacts.basis
    );
}

/// A hub with one policy revision and one unreleased artifact revision; with
/// `stub_between`, a stub-family row sits between the config event and the
/// revised event.
fn seed_policy_and_artifact(db: &Db, sk: &SigningKey, pk: &str, stub_between: bool) -> String {
    let (d1, s1) = policy_doc(1);
    let sha = "c".repeat(64);
    db.write(|tx| {
        key_add(tx, FIXTURE_KEY_ID, pk, "2026-11-20T00:00:00Z", None)?;
        tx.execute(
            "INSERT INTO config_revisions (kind, revision, action, actor, document, document_sha256, raw_sha256, created_at) \
             VALUES ('policy', 1, 'commit', 'operator', ?1, ?2, ?2, '2026-11-20T00:01:00Z')",
            params![d1, s1],
        )?;
        append_legacy_actor_row(
            tx,
            "default",
            "agent.config.revision",
            &json!({ "schema": 1, "kind": "policy", "revision": 1, "action": "commit", "actor": "operator",
                    "document_sha256": s1, "raw_sha256": s1, "approval_id": null, "diff": "" }),
            "operator",
        );
        if stub_between {
            ledger::append(
                tx,
                EventInput::new("default", "agent.memory.saved", json!({ "id": 1, "title": "note" })).by("builder-1"),
            )?;
        }
        tx.execute("INSERT INTO tasks (id, org_id, title, created_at) VALUES (7, 'default', 't', '2026-11-20T00:02:00Z')", [])?;
        tx.execute(
            "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
             VALUES (3, 'default', 7, 'file', 'd', 'builder-1', '2026-11-20T00:03:00Z')",
            [],
        )?;
        tx.execute(
            "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
             VALUES (3, 'default', 3, 1, ?1, 'builder-1', '2026-11-20T00:03:00Z')",
            [&sha],
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.deliverable.revised",
                json!({ "org_id": "default", "task_id": 7, "deliverable_id": 3, "kind": "file",
                        "revision_id": 3, "rev_no": 1, "identity": sha }),
            )
            .by("builder-1"),
        )?;
        write_hub_cp_at_head(tx, "cp-pol-art", sk, FIXTURE_KEY_ID)
    })
    .unwrap()
}

/// R8-2: an artifact's citation is proven only when bound to its config
/// event with no stub in between; in a bundle complete from genesis a listed
/// revision with no config event is refused.
#[test]
fn artifact_policy_citations_are_bound_like_receipts() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let out = tempdir().unwrap();

    // Bound and unbroken: verified.
    let (_d, db) = open_test_db();
    let cp = seed_policy_and_artifact(&db, &sk, &pk, false);
    let dir = out.path().join("plain");
    export_signed(&db, &cp, &dir, &sk);
    let arts: Vec<ArtifactIndexEntry> = read_json(&dir.join("artifacts/index.json"));
    assert_eq!(arts[0].policy_revision, Some(1));
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok && v.artifacts.status == ClaimStatus::Verified, "{v:?}");

    // The probe: a listed revision 2 with no config event, cited on the
    // artifact, in a bundle complete from genesis.
    let pp = dir.join("policy/revisions.json");
    let mut pol: Vec<PolicyRevisionRecord> = read_json(&pp);
    let (d2, s2) = policy_doc(2);
    let mut fake = pol[0].clone();
    fake.id = Some(999);
    fake.revision = 2;
    fake.document = Some(d2);
    fake.document_sha256 = s2.clone();
    fake.raw_sha256 = s2;
    fake.event_ulid = None;
    fake.created_at = arts[0].recorded_at.clone();
    let fake_ts = fake.created_at.clone();
    pol.push(fake);
    write_json(&pp, &pol);
    let ap = dir.join("artifacts/index.json");
    let mut forged = arts.clone();
    forged[0].policy_revision = Some(2);
    write_json(&ap, &forged);
    rewrite_jsonl::<EvidenceRow>(&dir.join("evidence/rows.jsonl"), |e| {
        if e.created_at >= fake_ts {
            e.policy_revision = Some(2);
        }
    });
    remanifest_and_resign(&dir, &sk, false);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(!(v.ok && v.artifacts.status == ClaimStatus::Verified), "{v:?}");
    assert_refused(&v, "policy_revision_unbound");

    // A stub between the config event and the revised event: the citation
    // is the hub's word.
    let (_d, db) = open_test_db();
    let cp = seed_policy_and_artifact(&db, &sk, &pk, true);
    let dir = out.path().join("stub");
    export_signed(&db, &cp, &dir, &sk);
    assert!(read_events(&dir).iter().any(|e| e.redacted), "the memory row is a stub");
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    assert_eq!(v.artifacts.status, ClaimStatus::HubAsserted, "{v:?}");
    assert!(
        v.artifacts.basis.contains("policy citation(s) the bundle cannot prove"),
        "{}",
        v.artifacts.basis
    );
}

/// S-a (the dc4719c CI flake): the forged3 step of
/// `identical_bytes_in_two_deliverables_bind_only_the_released_revision`,
/// with revision 3's revised event always in another second than revision
/// 1's. The honest bundles verify with each entry at its own event's time;
/// the forgery carries the claimed revision's time and citation and is
/// refused at the release check, every run.
#[test]
fn the_forged3_shape_is_refused_at_the_release_check_across_a_second_boundary() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    seed_release_hub(&db, &sk, &pk, &release_seed(&[], false));
    let (_def_cp, hub_cp) = seed_identical_bytes_deliverable(&db, &sk);
    let out = tempdir().unwrap();
    let dir = out.path().join("hub");
    export_signed(&db, &hub_cp, &dir, &sk);
    let arts: Vec<ArtifactIndexEntry> = read_json(&dir.join("artifacts/index.json"));
    let t = |rid: i64| arts.iter().find(|a| a.revision_id == rid).unwrap().recorded_at.clone();
    assert_eq!(t(3), "2026-11-20T00:03:07Z");
    assert_ne!(t(1)[..19], t(3)[..19], "the two revised events are in different seconds");
    assert!(verify_bundle_dir(&dir, &trust).unwrap().ok);
    let ap = dir.join("artifacts/index.json");
    let mut forged = arts.clone();
    let released = forged.remove(0);
    forged[1].revision_id = released.revision_id;
    forged[1].recorded_at = released.recorded_at.clone();
    forged[1].policy_revision = released.policy_revision;
    forged[1].release_status = "released".into();
    forged[1].approval_id = released.approval_id;
    forged[1].run_id = released.run_id.clone();
    forged[1].attempt = released.attempt;
    let cov = ua_store::evidence_bundle::CoveredArtifact {
        id: forged[1].id.clone(),
        revision: forged[1].revision,
        sha256: forged[1].sha256.clone(),
    };
    write_json(&ap, &forged);
    edit_receipt(&dir, released.approval_id.unwrap(), |r| r.covers = vec![cov]);
    remanifest_and_resign(&dir, &sk, false);
    assert_refused(&verify_bundle_dir(&dir, &trust).unwrap(), "release_not_bound");
}

// ---------------------------------------------------------------------------
// Round 9, adversarial review at 9fc4b00: its probes as tests (R9-1, R9-1b
// and R9-5 failed before the fix; R9-2, R9-3 and R9-4 are kept as
// regressions)
// ---------------------------------------------------------------------------

fn r9_trust(pk: &str) -> BundleVerifyTrust {
    BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.to_string() })
}

/// R9-1: a migrated hub (an unhashed legacy prefix, and a policy revision
/// committed before the config ledger channel, so it has no config event).
/// The hub bundle is not complete from genesis (legacy prefix), but a
/// default-organization `org` bundle skips unhashed rows and so IS. The new
/// `policy_revision_unbound` rule then refuses the honest default-org bundle.
#[test]
fn r9_1_default_org_bundle_of_a_migrated_hub_is_refused() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust = r9_trust(&pk);
    let (_d, db) = open_test_db();
    db.write(|tx| {
        tx.execute(
            "INSERT INTO event_log (ulid, channel, payload, originator, created_at, org_id, hash_v) \
             VALUES ('01LEGR9000000000000000001', 'agent.task.created', '{\"task_id\":1}', 'operator', \
             '2026-10-01T00:00:00Z', 'default', 1)",
            [],
        )?;
        Ok(())
    })
    .unwrap();
    let mut seed = release_seed(&[], false);
    seed.config_event = false; // pre-ledger policy revision
    let hub_cp = seed_release_hub(&db, &sk, &pk, &seed);
    let org_cp = db.write(|tx| default_org_checkpoint(tx, &sk, "cp-r9-1-default")).unwrap();
    let out = tempdir().unwrap();
    let hub = out.path().join("hub");
    export_signed(&db, &hub_cp, &hub, &sk);
    let vh = verify_bundle_dir(&hub, &trust).unwrap();
    adv7_report("R9-1 hub (honest)", &vh);
    let def = out.path().join("default");
    export_signed(&db, &org_cp, &def, &sk);
    let stubs = read_events(&def).iter().filter(|e| e.redacted).count();
    let pol: Vec<PolicyRevisionRecord> = read_json(&def.join("policy/revisions.json"));
    eprintln!(
        "R9-1 default bundle: events={} stubs={stubs} listed={:?}",
        read_events(&def).len(),
        pol.iter().map(|p| (p.revision, p.event_ulid.clone())).collect::<Vec<_>>()
    );
    let v = verify_bundle_dir(&def, &trust).unwrap();
    adv7_report("R9-1 default-org (honest)", &v);
    assert!(vh.ok, "hub bundle of the same hub verifies");
    assert!(v.ok, "R9-1: the honest default-org bundle of a migrated hub is refused: {:?}", v.reason);
}

/// R9-2: strip the run link from BOTH the released artifact and its receipt,
/// so the new cross-check has nothing to compare. Must not read verified.
#[test]
fn r9_2_stripping_both_run_links() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust = r9_trust(&pk);
    let (_d, db) = open_test_db();
    let cp = seed_release_hub(&db, &sk, &pk, &release_seed(&[], false));
    let out = tempdir().unwrap();
    let dir = out.path().join("hub");
    export_signed(&db, &cp, &dir, &sk);
    let v0 = verify_bundle_dir(&dir, &trust).unwrap();
    adv7_report("R9-2 honest", &v0);
    let ap = dir.join("artifacts/index.json");
    let mut arts: Vec<ArtifactIndexEntry> = read_json(&ap);
    arts[0].run_id = None;
    arts[0].attempt = None;
    write_json(&ap, &arts);
    // Artifact only first: refused by the new rule.
    remanifest_and_resign(&dir, &sk, false);
    let v1 = verify_bundle_dir(&dir, &trust).unwrap();
    adv7_report("R9-2 artifact only", &v1);
    edit_receipt(&dir, 10, |r| {
        r.run_id = None;
        r.attempt = None;
    });
    remanifest_and_resign(&dir, &sk, false);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    adv7_report("R9-2 both stripped", &v);
    eprintln!("R9-2 approvals basis: {}", v.approvals.basis);
    assert!(!(v.ok && v.artifacts.status == ClaimStatus::Verified));
}

/// R9-3: honest authorize and tamper rows, written exactly as
/// `ua-deliverables` `release_event` / `record_tamper` write them (sha256 =
/// the revision's identity), must not trip the new content check.
#[test]
fn r9_3_honest_authorize_and_tamper_rows_verify() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust = r9_trust(&pk);
    let (_d, db) = open_test_db();
    seed_release_hub(&db, &sk, &pk, &release_seed(&[], false));
    let sha = "e".repeat(64);
    let cp = db
        .write(|tx| {
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.deliverable.release_authorized",
                    json!({ "task_id": 42, "deliverable_id": 1, "revision_id": 1, "sha256": sha, "size_bytes": 0,
                            "approval_id": 10, "approver": "operator", "destination": "release/report.md",
                            "root_identity": "root" }),
                )
                .by("builder-1"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.deliverable.tampered",
                    json!({ "task_id": 42, "deliverable_id": 1, "revision_id": 1, "sha256": sha }),
                )
                .by("builder-1"),
            )?;
            write_hub_cp_at_head(tx, "cp-r9-3", &sk, FIXTURE_KEY_ID)
        })
        .unwrap();
    let out = tempdir().unwrap();
    let dir = out.path().join("hub");
    export_signed(&db, &cp, &dir, &sk);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    adv7_report("R9-3 honest tamper+authorize", &v);
    assert!(v.ok, "{:?} {:?}", v.reason, v.detail);
    // Forged: a tamper row naming other bytes is a hashed event; a key holder
    // cannot change it, only drop the entry (refused as incomplete).
}

/// R9-4: the round-8 genesis rule, hub class: a genesis-complete hub bundle
/// whose (honest) policy revision was recorded through the real writer
/// verifies; and dropping the listed revision while its config event is in
/// clear is refused (policy_revision_missing), so the forger cannot unlist a
/// revision to make an artifact's "no policy" citation verified.
#[test]
fn r9_4_genesis_hub_unlisting_a_bound_revision_is_refused() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust = r9_trust(&pk);
    let (_d, db) = open_test_db();
    let cp = seed_release_hub(&db, &sk, &pk, &release_seed(&[], false));
    let out = tempdir().unwrap();
    let dir = out.path().join("hub");
    export_signed(&db, &cp, &dir, &sk);
    let v0 = verify_bundle_dir(&dir, &trust).unwrap();
    adv7_report("R9-4 honest", &v0);
    let pp = dir.join("policy/revisions.json");
    write_json(&pp, &Vec::<PolicyRevisionRecord>::new());
    let ap = dir.join("artifacts/index.json");
    let mut arts: Vec<ArtifactIndexEntry> = read_json(&ap);
    arts[0].policy_revision = None;
    write_json(&ap, &arts);
    edit_receipt(&dir, 10, |r| {
        r.policy_revision = None;
        r.policy_digest = None;
    });
    if dir.join("evidence/rows.jsonl").exists() {
        rewrite_jsonl::<EvidenceRow>(&dir.join("evidence/rows.jsonl"), |e| e.policy_revision = None);
    }
    remanifest_and_resign(&dir, &sk, false);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    adv7_report("R9-4 unlisted", &v);
    assert!(!v.ok);
}

/// Shared R9 fixture: a migrated hub. Its ledger starts with unhashed legacy
/// rows; policy revision 1 predates hashing. `legacy_config_event`: its
/// agent.config.revision event is one of the unhashed rows (the channel
/// predates the hash chain); otherwise it has no event at all.
fn r9_migrated_hub(legacy_config_event: bool) -> (tempfile::TempDir, Db, SigningKey, String, String, String) {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let (d, db) = open_test_db();
    let seed = ReleaseSeed { config_event: false, ..release_seed(&[], false) };
    let doc = seed.policy.clone().unwrap();
    let doc_sha = sha256_hex(ua_core::canonical::to_string(&doc).as_bytes());
    db.write(|tx| {
        tx.execute(
            "INSERT INTO event_log (ulid, channel, payload, originator, created_at, org_id, hash_v) \
             VALUES ('01LEGR9000000000000000001', 'agent.task.created', '{\"task_id\":1}', 'operator', \
             '2026-10-01T00:00:00Z', 'default', 1)",
            [],
        )?;
        if legacy_config_event {
            let p = ua_core::canonical::to_string(&json!({ "schema": 1, "kind": "policy", "revision": 1,
                "action": "commit", "actor": "operator", "document_sha256": doc_sha, "raw_sha256": doc_sha,
                "approval_id": null, "diff": "" }));
            tx.execute(
                "INSERT INTO event_log (ulid, channel, payload, originator, created_at, org_id, hash_v) \
                 VALUES ('01LEGR9000000000000000002', 'agent.config.revision', ?1, 'operator', \
                 '2026-10-01T00:00:01Z', 'default', 1)",
                [&p],
            )?;
        }
        Ok(())
    })
    .unwrap();
    let hub_cp = seed_release_hub(&db, &sk, &pk, &seed);
    let org_cp = db.write(|tx| default_org_checkpoint(tx, &sk, "cp-r9-default")).unwrap();
    (d, db, sk, pk, hub_cp, org_cp)
}

/// R9-1b: as R9-1, but revision 1's config event exists, as an unhashed
/// legacy row. Same refusal: the default-org bundle drops unhashed rows.
#[test]
fn r9_1b_default_org_bundle_with_legacy_config_event_is_refused() {
    let (_d, db, sk, pk, hub_cp, org_cp) = r9_migrated_hub(true);
    let trust = r9_trust(&pk);
    let out = tempdir().unwrap();
    let hub = out.path().join("hub");
    export_signed(&db, &hub_cp, &hub, &sk);
    let vh = verify_bundle_dir(&hub, &trust).unwrap();
    adv7_report("R9-1b hub (honest)", &vh);
    eprintln!("R9-1b hub unhashed_legacy_prefix={}", vh.unhashed_legacy_prefix.count);
    let def = out.path().join("default");
    export_signed(&db, &org_cp, &def, &sk);
    let v = verify_bundle_dir(&def, &trust).unwrap();
    adv7_report("R9-1b default-org (honest)", &v);
    eprintln!("R9-1b default unhashed_legacy_prefix={}", v.unhashed_legacy_prefix.count);
    assert!(v.ok, "R9-1b: honest default-org bundle refused: {:?}", v.reason);
}

/// R9-5: the same root cause, as a false accept. In the default-org bundle of
/// a migrated hub, a key holder unlists the pre-hash policy revision and
/// strips every citation of it. The bundle reads as complete from genesis, so
/// "no policy was in force" is the verifier's own finding: approvals and
/// artifacts read `verified` (the honest bundle reads approvals/SoD
/// hub-asserted). The hub bundle of the same hub shows its legacy prefix.
#[test]
fn r9_5_default_org_bundle_unlists_a_pre_hash_policy_and_verifies() {
    let (_d, db, sk, pk, _hub_cp, org_cp) = r9_migrated_hub(false);
    let trust = r9_trust(&pk);
    let out = tempdir().unwrap();
    let def = out.path().join("default");
    export_signed(&db, &org_cp, &def, &sk);
    let pp = def.join("policy/revisions.json");
    let pol: Vec<PolicyRevisionRecord> = read_json(&pp);
    let rid = std::fs::read_dir(def.join("approvals")).unwrap().next().unwrap().unwrap().path();
    let r: ApprovalReceipt = read_json(&rid);
    let aid = r.approval_id;
    eprintln!(
        "R9-5 honest: listed={:?} receipt cites {:?}",
        pol.iter().map(|p| p.revision).collect::<Vec<_>>(),
        r.policy_revision
    );
    write_json(&pp, &Vec::<PolicyRevisionRecord>::new());
    let ap = def.join("artifacts/index.json");
    let mut arts: Vec<ArtifactIndexEntry> = read_json(&ap);
    for a in &mut arts {
        a.policy_revision = None;
    }
    write_json(&ap, &arts);
    edit_receipt(&def, aid, |r| {
        r.policy_revision = None;
        r.policy_digest = None;
    });
    if def.join("evidence/rows.jsonl").exists() {
        rewrite_jsonl::<EvidenceRow>(&def.join("evidence/rows.jsonl"), |e| e.policy_revision = None);
    }
    remanifest_and_resign(&def, &sk, false);
    let v = verify_bundle_dir(&def, &trust).unwrap();
    adv7_report("R9-5 forged default-org", &v);
    eprintln!("R9-5 forged approvals basis: {}", v.approvals.basis);
    eprintln!("R9-5 forged sod basis: {}", v.separation_of_duties.basis);
    assert!(
        !(v.ok
            && (v.approvals.status == ClaimStatus::Verified || v.artifacts.status == ClaimStatus::Verified)),
        "R9-5: policy revision 1 was in force, yet 'none in force' verifies"
    );
    // An org bundle cannot prove "none in force": the citation is the hub's
    // word, whatever the listing says.
    assert_eq!(v.approvals.status, ClaimStatus::HubAsserted, "{v:?}");
    assert!(
        v.separation_of_duties.basis.contains("policy in force not bound"),
        "{}",
        v.separation_of_duties.basis
    );
}

/// N-1 (fix-verification at 9fc4b00): an artifact citing no policy is proven
/// only in a bundle complete from genesis. A hub whose ledger starts with an
/// unhashed legacy row, holding one revised artifact and no policy: the
/// artifacts claim is hub-asserted, never verified.
#[test]
fn an_artifact_citing_no_policy_is_hub_asserted_after_a_legacy_prefix() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let sha = "c".repeat(64);
    let cp = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO event_log (ulid, channel, payload, originator, created_at, org_id, hash_v) \
                 VALUES ('01LEGN1000000000000000001', 'agent.task.created', '{\"task_id\":1}', 'operator', \
                 '2026-10-01T00:00:00Z', 'default', 1)",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            tx.execute("INSERT INTO tasks (id, org_id, title, created_at) VALUES (7, 'default', 't', '2026-11-20T00:02:00Z')", [])?;
            tx.execute(
                "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
                 VALUES (3, 'default', 7, 'file', 'd', 'builder-1', '2026-11-20T00:03:00Z')",
                [],
            )?;
            tx.execute(
                "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
                 VALUES (3, 'default', 3, 1, ?1, 'builder-1', '2026-11-20T00:03:00Z')",
                [&sha],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.deliverable.revised",
                    json!({ "org_id": "default", "task_id": 7, "deliverable_id": 3, "kind": "file",
                            "revision_id": 3, "rev_no": 1, "identity": sha }),
                )
                .by("builder-1"),
            )?;
            write_hub_cp_at_head(tx, "cp-n1", &sk, FIXTURE_KEY_ID)
        })
        .unwrap();
    let out = tempdir().unwrap();
    let dir = out.path().join("hub");
    export_signed(&db, &cp, &dir, &sk);
    let arts: Vec<ArtifactIndexEntry> = read_json(&dir.join("artifacts/index.json"));
    assert_eq!(arts.iter().map(|a| a.policy_revision).collect::<Vec<_>>(), vec![None]);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    assert_eq!(v.unhashed_legacy_prefix.count, 1);
    assert_eq!(v.artifacts.status, ClaimStatus::HubAsserted, "{v:?}");
    assert!(
        v.artifacts.basis.contains("policy citation(s) the bundle cannot prove"),
        "{}",
        v.artifacts.basis
    );
}

/// #2842: in a bundle that is not complete from genesis, `unreleased` (no
/// release event for the revision) is never left verified unless it is
/// proven. A release after the bundle's window is after the checkpoint head
/// (a `hub` bundle ends at `checkpoint.seq`; an `org` bundle must reach the
/// checkpoint's `org_row_count` and `org_chain_hash`), so the only way to hide
/// one is a stub, and a stub drops the artifacts claim to partial. A hub whose
/// release row for revision 5 is exported as a hash-only stub (its payload is
/// not strict JSON) exports the revision as `unreleased`; the artifacts claim
/// must not read verified. The same hub without that row stays verified
/// (complete from genesis, so the absence is proven).
#[test]
fn a_release_hidden_in_a_stub_never_leaves_unreleased_verified() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let sha = "d".repeat(64);
    let seed = |hidden_release: bool| {
        let (d, db) = open_test_db();
        let cp = db
            .write(|tx| {
                key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
                let doc = json!({ "version": 1, "rules": [] });
                let doc_canon = ua_core::canonical::to_string(&doc);
                let doc_sha = sha256_hex(doc_canon.as_bytes());
                tx.execute(
                    "INSERT INTO config_revisions (kind, revision, action, actor, document, document_sha256, raw_sha256, created_at) \
                     VALUES ('policy', 1, 'commit', 'operator', ?1, ?2, ?2, '2026-11-20T00:01:00Z')",
                    params![doc_canon, doc_sha],
                )?;
                append_legacy_actor_row(
                    tx,
                    "default",
                    "agent.config.revision",
                    &json!({ "schema": 1, "kind": "policy", "revision": 1, "action": "commit",
                            "actor": "operator", "document_sha256": doc_sha, "raw_sha256": doc_sha,
                            "approval_id": null, "diff": "" }),
                    "operator",
                );
                tx.execute(
                    "INSERT INTO tasks (id, org_id, title, created_at) VALUES (8, 'default', 't', '2026-11-20T00:02:00Z')",
                    [],
                )?;
                tx.execute(
                    "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
                     VALUES (5, 'default', 8, 'file', 'd', 'builder-1', '2026-11-20T00:03:00Z')",
                    [],
                )?;
                tx.execute(
                    "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
                     VALUES (5, 'default', 5, 1, ?1, 'builder-1', '2026-11-20T00:03:00Z')",
                    [&sha],
                )?;
                ledger::append(
                    tx,
                    EventInput::new(
                        "default",
                        "agent.deliverable.revised",
                        json!({ "org_id": "default", "task_id": 8, "deliverable_id": 5, "kind": "file",
                                "revision_id": 5, "rev_no": 1, "identity": sha }),
                    )
                    .by("builder-1"),
                )?;
                if hidden_release {
                    // A release row the egress filter stubs: the duplicate
                    // key makes the payload unparseable as strict JSON.
                    insert_raw_event(
                        tx,
                        "01REL0000000000000000000005",
                        "agent.deliverable.released",
                        &format!(
                            r#"{{"task_id":8,"deliverable_id":5,"revision_id":5,"sha256":"{sha}","approval_id":11,"approval_id":11}}"#
                        ),
                    );
                }
                write_hub_cp_at_head(tx, "cp-2842", &sk, FIXTURE_KEY_ID)
            })
            .unwrap();
        (d, db, cp)
    };

    // Control: no stub, complete from genesis, `unreleased` is proven.
    let (_d, db, cp) = seed(false);
    let out = tempdir().unwrap();
    let dir = out.path().join("clean");
    export_signed(&db, &cp, &dir, &sk);
    let arts: Vec<ArtifactIndexEntry> = read_json(&dir.join("artifacts/index.json"));
    assert_eq!(arts.iter().map(|a| a.release_status.as_str()).collect::<Vec<_>>(), vec!["unreleased"]);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    assert_eq!(v.artifacts.status, ClaimStatus::Verified, "{v:?}");

    // The release row is a stub after the revised event: the bundle cannot
    // tell it from any other withheld row, so `unreleased` is the hub's word.
    let (_d2, db2, cp2) = seed(true);
    let dir = out.path().join("stubbed");
    export_signed(&db2, &cp2, &dir, &sk);
    let evs = read_events(&dir);
    assert_eq!(evs.iter().filter(|e| e.redacted).count(), 1, "the release row must be a stub");
    let arts: Vec<ArtifactIndexEntry> = read_json(&dir.join("artifacts/index.json"));
    assert_eq!(arts.iter().map(|a| a.release_status.as_str()).collect::<Vec<_>>(), vec!["unreleased"]);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    assert_eq!(v.artifacts.status, ClaimStatus::Partial, "{v:?}");
    assert!(v.artifacts.basis.contains("1 stub(s) in the bundle"), "{}", v.artifacts.basis);
}

// ---------------------------------------------------------------------------
// S6: the git anchor (`docs/evidence-export.md`, "S6: the git anchor").
// ---------------------------------------------------------------------------

/// The fixture git anchor key: a different key from the checkpoint key.
const GIT_ANCHOR_SEED: [u8; 32] = [0x5a; 32];

mod git_anchor {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha512};

    fn ssh_string(out: &mut Vec<u8>, data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(data);
    }

    fn public_blob(sk: &SigningKey) -> Vec<u8> {
        let mut out = Vec::new();
        ssh_string(&mut out, b"ssh-ed25519");
        ssh_string(&mut out, &sk.verifying_key().to_bytes());
        out
    }

    /// The OpenSSH public key line a verifier pins.
    pub fn public_line(sk: &SigningKey) -> String {
        format!("ssh-ed25519 {} evidence-anchor", STANDARD.encode(public_blob(sk)))
    }

    /// An armored SSHSIG over `msg`, as `ssh-keygen -Y sign -n <namespace>` writes it.
    pub fn sshsig(sk: &SigningKey, namespace: &str, msg: &[u8]) -> String {
        let mut data = b"SSHSIG".to_vec();
        ssh_string(&mut data, namespace.as_bytes());
        ssh_string(&mut data, b"");
        ssh_string(&mut data, b"sha512");
        ssh_string(&mut data, &Sha512::digest(msg));
        let sig = sk.sign(&data).to_bytes();
        let mut sig_blob = Vec::new();
        ssh_string(&mut sig_blob, b"ssh-ed25519");
        ssh_string(&mut sig_blob, &sig);
        let mut blob = b"SSHSIG".to_vec();
        blob.extend_from_slice(&1u32.to_be_bytes());
        ssh_string(&mut blob, &public_blob(sk));
        ssh_string(&mut blob, namespace.as_bytes());
        ssh_string(&mut blob, b"");
        ssh_string(&mut blob, b"sha512");
        ssh_string(&mut blob, &sig_blob);
        let b64 = STANDARD.encode(blob);
        let mut out = String::from("-----BEGIN SSH SIGNATURE-----");
        for chunk in b64.as_bytes().chunks(70) {
            out.push('\n');
            out.push_str(std::str::from_utf8(chunk).unwrap());
        }
        out.push_str("\n-----END SSH SIGNATURE-----");
        out
    }

    /// A commit object signed the way git signs with `gpg.format = ssh`:
    /// the signature covers the commit without its `gpgsig` header.
    pub fn signed_commit(sk: &SigningKey, message: &str) -> Vec<u8> {
        let payload = format!(
            "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
             author Evidence Anchor <anchor@example.invalid> 1764504000 +0000\n\
             committer Evidence Anchor <anchor@example.invalid> 1764504000 +0000\n\n{message}"
        );
        let sig = sshsig(sk, "git", payload.as_bytes());
        let (head, msg) = payload.split_once("\n\n").unwrap();
        format!("{head}\ngpgsig {}\n\n{msg}", sig.replace('\n', "\n ")).into_bytes()
    }

    pub fn anchor_message(digest: &str) -> String {
        format!("Evidence anchor\n\nUA-Evidence-Checkpoint: {digest}\n")
    }
}

fn git_anchor_value(commit: &[u8], ref_name: &str) -> Value {
    json!({
        "class": "git_commit_ssh",
        "commit": ua_store::evidence_bundle::git_commit_id_sha1(commit),
        "object_format": "sha1",
        "ref": ref_name,
    })
}

/// Add `anchor/commit` and `manifest.anchor` to an exported bundle, then
/// recompute the manifest digest and re-sign `manifest.sig`.
fn attach_anchor(bundle_dir: &Path, commit: &[u8], anchor: Value, sk: &SigningKey) {
    std::fs::create_dir_all(bundle_dir.join("anchor")).unwrap();
    std::fs::write(bundle_dir.join("anchor/commit"), commit).unwrap();
    let manifest_path = bundle_dir.join("manifest.json");
    let mut manifest: BundleManifest =
        serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    manifest.files.insert("anchor/commit".into(), sha256_hex(commit));
    manifest.anchor = Some(anchor);
    manifest.digest = manifest.recompute_digest().unwrap();
    std::fs::write(&manifest_path, to_canonical_bytes(&manifest).unwrap()).unwrap();
    sign_bundle_offline(bundle_dir, sk);
}

fn bundle_checkpoint_digest(bundle_dir: &Path) -> String {
    let cp: BundleCheckpointFile =
        serde_json::from_slice(&std::fs::read(bundle_dir.join("ledger/checkpoint.json")).unwrap()).unwrap();
    cp.digest
}

/// The S6 fixtures, derived from the checked-in `good_hub`:
/// - `anchored_hub`: a signed anchor commit that binds the checkpoint;
/// - `anchor_bad_signature`: its message edited after signing (exit 1);
/// - `anchor_unknown_class`: an anchor class no verifier knows (exit 2);
/// - `git_anchor_key.pub`: the pinned git anchor key.
fn build_anchor_fixtures(root: &Path, sk: &SigningKey) {
    let git_sk = SigningKey::from_bytes(&GIT_ANCHOR_SEED);
    std::fs::write(root.join("git_anchor_key.pub"), format!("{}\n", git_anchor::public_line(&git_sk)))
        .unwrap();
    let digest = bundle_checkpoint_digest(&root.join("good_hub"));

    let anchored = root.join("anchored_hub");
    let _ = std::fs::remove_dir_all(&anchored);
    copy_dir_recursive(&root.join("good_hub"), &anchored);
    let commit = git_anchor::signed_commit(&git_sk, &git_anchor::anchor_message(&digest));
    attach_anchor(&anchored, &commit, git_anchor_value(&commit, "refs/heads/evidence"), sk);

    // The message changes after signing; the commit id is recomputed so the
    // id check passes and the signature is what refuses.
    let bad = root.join("anchor_bad_signature");
    let _ = std::fs::remove_dir_all(&bad);
    copy_dir_recursive(&root.join("good_hub"), &bad);
    let tampered = String::from_utf8(commit.clone())
        .unwrap()
        .replace("Evidence anchor\n", "Evidence anchor (edited)\n")
        .into_bytes();
    attach_anchor(&bad, &tampered, git_anchor_value(&tampered, "refs/heads/evidence"), sk);

    let unknown = root.join("anchor_unknown_class");
    let _ = std::fs::remove_dir_all(&unknown);
    copy_dir_recursive(&root.join("good_hub"), &unknown);
    let manifest_path = unknown.join("manifest.json");
    let mut manifest: BundleManifest =
        serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    manifest.anchor = Some(json!({ "class": "rfc3161_token", "token_sha256": "0".repeat(64) }));
    manifest.digest = manifest.recompute_digest().unwrap();
    std::fs::write(&manifest_path, to_canonical_bytes(&manifest).unwrap()).unwrap();
    sign_bundle_offline(&unknown, sk);
}

/// Regenerate only the S6 anchor fixtures. Run manually with
/// `cargo test -p ua-store --test it evidence_bundle::regenerate_anchor_fixtures -- --ignored`.
#[test]
#[ignore]
fn regenerate_anchor_fixtures() {
    let (sk, _) = signing_key(FIXTURE_KEY_SEED);
    build_anchor_fixtures(&fixtures_root(), &sk);
}

fn anchor_trust() -> BundleVerifyTrust {
    let key = std::fs::read_to_string(fixtures_root().join("git_anchor_key.pub")).unwrap();
    BundleVerifyTrust { git_anchor_keys: vec![key.trim().to_string()], ..fixture_trust() }
}

#[test]
fn anchor_fixtures_match_expected_verdicts() {
    let root = fixtures_root();

    // anchored_hub with the pinned git key: exit 0, anchor verified, its time
    // reported as the signer's assertion, a different key from the checkpoint's.
    let v = verify_bundle_dir(&root.join("anchored_hub"), &anchor_trust()).unwrap();
    assert!(v.ok, "{v:?}");
    assert_eq!(v.anchor.status, ClaimStatus::Verified, "{v:?}");
    assert!(v.anchor.basis.contains("the time the anchor signer asserted"), "{}", v.anchor.basis);
    assert!(v.anchor.basis.contains("not independent evidence"), "{}", v.anchor.basis);
    let d = v.anchor_detail.as_ref().unwrap();
    assert_eq!(d.anchored_at, "2025-11-30T12:00:00+00:00");
    assert_eq!(d.ref_name, "refs/heads/evidence");
    assert!(d.key_pinned);
    assert_eq!(d.same_key_as_checkpoint, Some(false));
    assert_eq!(v.integrity.status, ClaimStatus::Verified);
    assert_eq!(v.authorship.status, ClaimStatus::Verified);

    // The same bundle with no git key pinned: exit 2, never a pass.
    let v = verify_bundle_dir(&root.join("anchored_hub"), &fixture_trust()).unwrap();
    assert_eq!(v.exit_code, 2, "{v:?}");
    assert_eq!(v.reason.as_deref(), Some("anchor_key_not_pinned"));
    assert_eq!(v.anchor.status, ClaimStatus::Unverified);

    // Another git key pinned: refused.
    let other = SigningKey::from_bytes(&[0x33; 32]);
    let trust =
        BundleVerifyTrust { git_anchor_keys: vec![git_anchor::public_line(&other)], ..fixture_trust() };
    let v = verify_bundle_dir(&root.join("anchored_hub"), &trust).unwrap();
    assert_eq!(v.exit_code, 1, "{v:?}");
    assert_eq!(v.reason.as_deref(), Some("anchor_key_mismatch"));

    // A bad signature is refused even with the right key pinned.
    let v = verify_bundle_dir(&root.join("anchor_bad_signature"), &anchor_trust()).unwrap();
    assert_eq!(v.exit_code, 1, "{v:?}");
    assert_eq!(v.reason.as_deref(), Some("anchor_signature_invalid"));
    assert_eq!(v.anchor.status, ClaimStatus::Refused);

    // An unknown anchor class cannot be verified: exit 2, never a pass.
    let v = verify_bundle_dir(&root.join("anchor_unknown_class"), &anchor_trust()).unwrap();
    assert_eq!(v.exit_code, 2, "{v:?}");
    assert_eq!(v.reason.as_deref(), Some("unknown_anchor_class"));
    assert!(!v.ok);

    // A bundle with no anchor verifies as its class, and says it is not anchored.
    let v = verify_bundle_dir(&root.join("good_hub"), &anchor_trust()).unwrap();
    assert!(v.ok, "{v:?}");
    assert_eq!(v.anchor.status, ClaimStatus::NotApplicable);
    assert!(v.anchor.basis.starts_with("no external anchor"), "{}", v.anchor.basis);
    assert!(v.anchor_detail.is_none());
}

/// Adding `manifest.anchor` changed no unanchored bundle's digest: the field
/// is left out of the digest body when absent.
#[test]
fn unanchored_fixture_digests_did_not_change() {
    for (name, digest) in [
        ("good_hub", "a0259e22984e86a0ea94d454af6b8a86d6e19b6503249a8e58592e98c1af06b8"),
        ("good_org", "13dca071d7d5d7a8f7446fa23d10bfd629d58194ce611cc518bc0c947301bed9"),
    ] {
        let m: BundleManifest =
            serde_json::from_slice(&std::fs::read(fixtures_root().join(name).join("manifest.json")).unwrap())
                .unwrap();
        assert!(m.anchor.is_none());
        assert_eq!(m.digest, digest, "{name}");
        assert_eq!(m.recompute_digest().unwrap(), digest, "{name}");
    }
}

/// The manifest is `deny_unknown_fields`, so a verifier built before S6
/// refuses an anchored bundle on parse instead of verifying it as if it were
/// unanchored. That is the fail-closed rule: this test pins it, so nobody
/// loosens the field rule to "accept" anchored bundles in an old shape.
#[test]
fn a_verifier_that_does_not_know_a_manifest_field_refuses_the_bundle() {
    /// `BundleManifest` as it was before S6.
    #[allow(dead_code)]
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PreAnchorManifest {
        format: String,
        class: CheckpointClass,
        org_id: Option<String>,
        artifact_content: String,
        window: Window,
        counts: Value,
        files: BTreeMap<String, String>,
        digest: String,
    }
    let anchored = std::fs::read(fixtures_root().join("anchored_hub/manifest.json")).unwrap();
    let err = serde_json::from_slice::<PreAnchorManifest>(&anchored).err().expect("a pre-S6 parser refuses");
    assert!(err.to_string().contains("unknown field `anchor`"), "{err}");
    let plain = std::fs::read(fixtures_root().join("good_hub/manifest.json")).unwrap();
    assert!(
        serde_json::from_slice::<PreAnchorManifest>(&plain).is_ok(),
        "an unanchored manifest still parses"
    );

    // Today's verifier does the same for a field it does not know.
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("b");
    copy_dir_recursive(&fixtures_root().join("anchored_hub"), &dir);
    let path = dir.join("manifest.json");
    let mut m: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    m["anchor_v2"] = json!({ "class": "git_commit_ssh" });
    std::fs::write(&path, serde_json::to_vec(&m).unwrap()).unwrap();
    let v = verify_bundle_dir(&dir, &anchor_trust()).unwrap();
    assert_eq!(v.exit_code, 1, "{v:?}");
    assert_eq!(v.reason.as_deref(), Some("invalid_manifest"));
}

#[test]
fn the_anchor_file_and_field_travel_together() {
    let (sk, _) = signing_key(FIXTURE_KEY_SEED);
    let tmp = tempdir().unwrap();

    // anchor/commit listed without manifest.anchor: not a bundle file.
    let dir = tmp.path().join("file_only");
    copy_dir_recursive(&fixtures_root().join("good_hub"), &dir);
    let commit = std::fs::read(fixtures_root().join("anchored_hub/anchor/commit")).unwrap();
    std::fs::create_dir_all(dir.join("anchor")).unwrap();
    std::fs::write(dir.join("anchor/commit"), &commit).unwrap();
    let mp = dir.join("manifest.json");
    let mut m: BundleManifest = serde_json::from_slice(&std::fs::read(&mp).unwrap()).unwrap();
    m.files.insert("anchor/commit".into(), sha256_hex(&commit));
    m.digest = m.recompute_digest().unwrap();
    std::fs::write(&mp, to_canonical_bytes(&m).unwrap()).unwrap();
    sign_bundle_offline(&dir, &sk);
    let v = verify_bundle_dir(&dir, &anchor_trust()).unwrap();
    assert_eq!(v.exit_code, 1, "{v:?}");
    assert_eq!(v.reason.as_deref(), Some("unexpected_bundle_file"));

    // manifest.anchor without anchor/commit: refused.
    let dir = tmp.path().join("field_only");
    copy_dir_recursive(&fixtures_root().join("anchored_hub"), &dir);
    let mp = dir.join("manifest.json");
    let mut m: BundleManifest = serde_json::from_slice(&std::fs::read(&mp).unwrap()).unwrap();
    m.files.remove("anchor/commit");
    m.digest = m.recompute_digest().unwrap();
    std::fs::write(&mp, to_canonical_bytes(&m).unwrap()).unwrap();
    std::fs::remove_file(dir.join("anchor/commit")).unwrap();
    sign_bundle_offline(&dir, &sk);
    let v = verify_bundle_dir(&dir, &anchor_trust()).unwrap();
    assert_eq!(v.exit_code, 1, "{v:?}");
    assert_eq!(v.reason.as_deref(), Some("missing_required_file"));

    // A commit for another checkpoint: refused as not bound.
    let dir = tmp.path().join("other_checkpoint");
    copy_dir_recursive(&fixtures_root().join("good_hub"), &dir);
    let git_sk = SigningKey::from_bytes(&GIT_ANCHOR_SEED);
    let other = git_anchor::signed_commit(&git_sk, &git_anchor::anchor_message(&"c".repeat(64)));
    attach_anchor(&dir, &other, git_anchor_value(&other, "refs/heads/evidence"), &sk);
    let v = verify_bundle_dir(&dir, &anchor_trust()).unwrap();
    assert_eq!(v.exit_code, 1, "{v:?}");
    assert_eq!(v.reason.as_deref(), Some("anchor_not_bound"));

    // A recorded commit id the bytes do not hash to: refused.
    let dir = tmp.path().join("wrong_id");
    copy_dir_recursive(&fixtures_root().join("good_hub"), &dir);
    let commit = git_anchor::signed_commit(
        &git_sk,
        &git_anchor::anchor_message(&bundle_checkpoint_digest(&fixtures_root().join("good_hub"))),
    );
    let mut anchor = git_anchor_value(&commit, "refs/heads/evidence");
    anchor["commit"] = json!("1".repeat(40));
    attach_anchor(&dir, &commit, anchor, &sk);
    let v = verify_bundle_dir(&dir, &anchor_trust()).unwrap();
    assert_eq!(v.exit_code, 1, "{v:?}");
    assert_eq!(v.reason.as_deref(), Some("anchor_commit_mismatch"));

    // A SHA-256 object format: cannot verify.
    let dir = tmp.path().join("sha256");
    copy_dir_recursive(&fixtures_root().join("good_hub"), &dir);
    let mut anchor = git_anchor_value(&commit, "refs/heads/evidence");
    anchor["object_format"] = json!("sha256");
    attach_anchor(&dir, &commit, anchor, &sk);
    let v = verify_bundle_dir(&dir, &anchor_trust()).unwrap();
    assert_eq!(v.exit_code, 2, "{v:?}");
    assert_eq!(v.reason.as_deref(), Some("unsupported_anchor_object_format"));
}

/// When the pinned git anchor key is the checkpoint key, the anchor verifies
/// but the verdict says it adds nothing beyond authorship.
#[test]
fn an_anchor_signed_by_the_checkpoint_key_says_it_adds_nothing_beyond_authorship() {
    let (sk, _) = signing_key(FIXTURE_KEY_SEED);
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("same_key");
    copy_dir_recursive(&fixtures_root().join("good_hub"), &dir);
    let digest = bundle_checkpoint_digest(&dir);
    let commit = git_anchor::signed_commit(&sk, &git_anchor::anchor_message(&digest));
    attach_anchor(&dir, &commit, git_anchor_value(&commit, "refs/heads/evidence"), &sk);
    let trust = BundleVerifyTrust { git_anchor_keys: vec![git_anchor::public_line(&sk)], ..fixture_trust() };
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    assert_eq!(v.anchor.status, ClaimStatus::Verified);
    assert_eq!(v.anchor_detail.as_ref().unwrap().same_key_as_checkpoint, Some(true));
    assert!(v.anchor.basis.contains("adds nothing beyond authorship"), "{}", v.anchor.basis);
    assert!(v.warnings.iter().any(|w| w.contains("use a distinct anchor key")), "{:?}", v.warnings);
}

/// `export_bundle_anchored` writes the anchor only after it passes every
/// key-independent check, and refuses one that does not bind the checkpoint.
#[test]
fn an_anchored_export_records_the_commit_and_its_ref_and_verifies() {
    let (sk, _) = signing_key(FIXTURE_KEY_SEED);
    let git_sk = SigningKey::from_bytes(&GIT_ANCHOR_SEED);
    let (_tmp, db) = open_test_db();
    let (hub_cp, _) = populate_sample_db(&db, &sk, FIXTURE_KEY_ID);
    let digest = db.read(|c| Ok(ua_store::evidence::checkpoint_get(c, &hub_cp)?.unwrap().digest())).unwrap();
    let out = tempdir().unwrap();

    // A commit naming another checkpoint is refused before anything is written.
    let wrong = git_anchor::signed_commit(&git_sk, &git_anchor::anchor_message(&"d".repeat(64)));
    let anchor = ExportAnchor { commit: wrong, ref_name: "refs/heads/evidence".into() };
    let dir = out.path().join("refused");
    let err = db.read(|c| export_bundle_anchored(c, &dir, &export_opts(&hub_cp), Some(&anchor))).unwrap_err();
    assert!(err.to_string().contains("anchor_not_bound"), "{err}");
    assert!(!dir.exists(), "nothing is written for a refused anchor");

    // An unsigned commit is refused too.
    let unsigned = format!(
        "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor A <a@example.invalid> 1764504000 +0000\n\
         committer A <a@example.invalid> 1764504000 +0000\n\n{}",
        git_anchor::anchor_message(&digest)
    );
    let anchor = ExportAnchor { commit: unsigned.into_bytes(), ref_name: "refs/heads/evidence".into() };
    let err = db
        .read(|c| {
            export_bundle_anchored(c, &out.path().join("unsigned"), &export_opts(&hub_cp), Some(&anchor))
        })
        .unwrap_err();
    assert!(err.to_string().contains("anchor_unsigned"), "{err}");

    // The bound, signed commit is recorded with its ref and verifies.
    let commit = git_anchor::signed_commit(&git_sk, &git_anchor::anchor_message(&digest));
    let anchor = ExportAnchor { commit: commit.clone(), ref_name: "refs/heads/evidence".into() };
    let dir = out.path().join("anchored");
    let result = db.read(|c| export_bundle_anchored(c, &dir, &export_opts(&hub_cp), Some(&anchor))).unwrap();
    let recorded = result.manifest.anchor.clone().unwrap();
    assert_eq!(recorded, git_anchor_value(&commit, "refs/heads/evidence"));
    assert_eq!(std::fs::read(dir.join("anchor/commit")).unwrap(), commit);
    sign_bundle_offline(&dir, &sk);
    let trust =
        BundleVerifyTrust { git_anchor_keys: vec![git_anchor::public_line(&git_sk)], ..fixture_trust() };
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    assert_eq!(v.anchor.status, ClaimStatus::Verified);

    // The same checkpoint exported without an anchor is byte-identical to
    // what it was before S6 in every file but the anchor and the manifest.
    let plain = out.path().join("plain");
    let r = db.read(|c| export_bundle(c, &plain, &export_opts(&hub_cp))).unwrap();
    assert!(r.manifest.anchor.is_none());
    let mut anchored_files = result.manifest.files.clone();
    assert!(anchored_files.remove("anchor/commit").is_some());
    assert_eq!(anchored_files, r.manifest.files);
}

/// A copy of fixture `base` that an attacker without the signing key has
/// edited (#2866): `edit` changes files and the manifest, the manifest
/// digests of the files in `refresh` are recomputed (`"*"`: every listed
/// file), and the manifest digest is recomputed unless `edit` set it to
/// [`STALE_DIGEST`]. manifest.sig stays as it was unless `edit` removes it.
fn forged(
    root: &Path,
    name: &str,
    base: &str,
    edit: impl FnOnce(&Path, &mut Value),
    refresh: &[&str],
) -> PathBuf {
    let dir = root.join(name);
    copy_dir_recursive(&fixtures_root().join(base), &dir);
    let mp = dir.join("manifest.json");
    let mut m: Value = serde_json::from_slice(&std::fs::read(&mp).unwrap()).unwrap();
    edit(&dir, &mut m);
    let listed: Vec<String> = m["files"].as_object().unwrap().keys().cloned().collect();
    for rel in listed.iter().filter(|r| refresh.contains(&"*") || refresh.contains(&r.as_str())) {
        if let Ok(bytes) = std::fs::read(dir.join(rel)) {
            m["files"][rel] = json!(sha256_hex(&bytes));
        }
    }
    if m["digest"] != json!(STALE_DIGEST) {
        let parsed: BundleManifest = serde_json::from_value(m.clone()).unwrap();
        m["digest"] = json!(parsed.recompute_digest().unwrap());
    }
    std::fs::write(&mp, to_canonical_bytes(&m).unwrap()).unwrap();
    dir
}

/// A manifest digest [`forged`] leaves stale.
const STALE_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Flip one byte of `ledger/events.jsonl`.
fn flip_event_byte(dir: &Path) {
    let ev = dir.join("ledger/events.jsonl");
    let mut bytes = std::fs::read(&ev).unwrap();
    bytes[10] ^= 0x01;
    std::fs::write(&ev, bytes).unwrap();
}

fn remove_manifest_sig(dir: &Path) {
    std::fs::remove_file(dir.join("manifest.sig")).unwrap();
}

/// Rewrite `ledger/checkpoint.json` as JSON through `f`.
fn edit_checkpoint_json(dir: &Path, f: impl FnOnce(&mut Value)) {
    let p = dir.join("ledger/checkpoint.json");
    let mut cp: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    f(&mut cp);
    std::fs::write(&p, to_canonical_bytes(&cp).unwrap()).unwrap();
}

/// The manifest fields an attacker can set to a value this verifier does
/// not know.
fn unknown_fields() -> [(&'static str, Value); 3] {
    [
        ("anchor", json!({ "class": "zzz" })),
        ("format", json!("ua.evidence.bundle.v9")),
        ("artifact_content", json!("with_bytes")),
    ]
}

/// S-new1 (#2866): the tamper (one flipped byte in ledger/events.jsonl, the
/// manifest digest recomputed) after `variant`, which stops the verifier
/// checking manifest.sig, is refused as `file_digest_mismatch` on
/// ledger/events.jsonl, with or without an injected unknown field.
fn assert_s_new1_variant(trust: &BundleVerifyTrust, variant: impl Fn(&Path) + Copy, refresh: &[&str]) {
    let tmp = tempdir().unwrap();
    let edit = |d: &Path| {
        flip_event_byte(d);
        variant(d);
    };
    let control = forged(tmp.path(), "control", "good_hub", |d, _| edit(d), refresh);
    let base = verify_bundle_dir(&control, trust).unwrap();
    assert_refused(&base, "file_digest_mismatch");
    assert_eq!(base.offending, Some(json!({ "file": "ledger/events.jsonl" })));
    for (field, value) in unknown_fields() {
        let dir = forged(
            tmp.path(),
            field,
            "good_hub",
            |d, m| {
                edit(d);
                m[field] = value;
            },
            refresh,
        );
        let v = verify_bundle_dir(&dir, trust).unwrap();
        assert_refused(&v, "file_digest_mismatch");
        assert_eq!(v.offending, base.offending, "{field}");
    }
}

#[test]
fn s_new1_an_unknown_field_with_manifest_sig_deleted_stays_a_refusal() {
    assert_s_new1_variant(&anchor_trust(), remove_manifest_sig, &[]);
}

#[test]
fn s_new1_an_unknown_field_with_the_key_id_moved_to_an_unpinned_key_stays_a_refusal() {
    let move_key =
        |d: &Path| edit_checkpoint_json(d, |cp| cp["checkpoint"]["key_id"] = json!(UNKNOWN_KEY_ID));
    // With a trust file the key is unknown; with --anchor-key it is not the
    // pinned one. The attacker refreshes checkpoint.json's own digest.
    assert_s_new1_variant(&anchor_trust(), move_key, &["ledger/checkpoint.json"]);
    let (_, pk) = signing_key(FIXTURE_KEY_SEED);
    let pinned =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk });
    assert_s_new1_variant(&pinned, move_key, &["ledger/checkpoint.json"]);
}

#[test]
fn s_new1_an_unknown_field_with_the_key_revoked_stays_a_refusal() {
    let trust = BundleVerifyTrust { revoked_key_ids: vec![FIXTURE_KEY_ID.into()], ..anchor_trust() };
    assert_s_new1_variant(&trust, |_| {}, &[]);
}

/// S2 (review of #203) and #2866: with manifest.sig present and the key
/// pinned, a tamper with every file digest refreshed is still refused at the
/// signature; a correctly signed bundle with an unknown field is "cannot
/// verify" (exit 2); without a pinned key a self-consistent bundle is exit 2.
#[test]
fn an_injected_unknown_field_does_not_turn_a_tamper_into_cannot_verify() {
    let tmp = tempdir().unwrap();
    let trust = anchor_trust();
    let (sk, _) = signing_key(FIXTURE_KEY_SEED);
    let cannot_verify_reason = |field: &str| match field {
        "anchor" => "unknown_anchor_class",
        "format" => "unsupported_format",
        _ => "unsupported_artifact_content",
    };
    for (field, value) in unknown_fields() {
        // A stale manifest digest.
        let dir = forged(
            tmp.path(),
            &format!("{field}-stale"),
            "good_hub",
            |d, m| {
                flip_event_byte(d);
                m[field] = value.clone();
            },
            &[],
        );
        let mp = dir.join("manifest.json");
        let mut m: Value = read_json(&mp);
        m["digest"] = json!("0".repeat(64));
        write_json(&mp, &m);
        assert_refused(&verify_bundle_dir(&dir, &trust).unwrap(), "manifest_digest_mismatch");

        // Every digest recomputed: manifest.sig no longer verifies.
        let edit = |d: &Path, m: &mut Value| {
            flip_event_byte(d);
            m[field] = value.clone();
        };
        let dir = forged(tmp.path(), &format!("{field}-refreshed"), "good_hub", edit, &["*"]);
        assert_refused(&verify_bundle_dir(&dir, &trust).unwrap(), "invalid_manifest_signature");

        // Control: correctly signed, the unknown field the only obstacle.
        let dir =
            forged(tmp.path(), &format!("{field}-signed"), "good_hub", |_, m| m[field] = value.clone(), &[]);
        sign_bundle_offline(&dir, &sk);
        let v = verify_bundle_dir(&dir, &trust).unwrap();
        assert_eq!(
            (v.exit_code, v.reason.as_deref()),
            (2, Some(cannot_verify_reason(field))),
            "{field}: {v:?}"
        );
        assert!(!v.ok);

        // No key pinned and nothing tampered: exit 2, never a pass.
        let dir = forged(
            tmp.path(),
            &format!("{field}-unpinned"),
            "good_hub",
            |_, m| m[field] = value.clone(),
            &[],
        );
        let v = verify_bundle_dir(&dir, &BundleVerifyTrust::default()).unwrap();
        assert_eq!(
            (v.exit_code, v.reason.as_deref()),
            (2, Some(cannot_verify_reason(field))),
            "{field}: {v:?}"
        );

        // No key pinned and a stale file digest: refused, as without the field.
        let dir = forged(tmp.path(), &format!("{field}-unpinned-tampered"), "good_hub", edit, &[]);
        assert_refused(
            &verify_bundle_dir(&dir, &BundleVerifyTrust::default()).unwrap(),
            "file_digest_mismatch",
        );
    }

    // The signed unknown-class fixture is still "cannot verify".
    let v = verify_bundle_dir(&fixtures_root().join("anchor_unknown_class"), &trust).unwrap();
    assert_eq!((v.exit_code, v.reason.as_deref()), (2, Some("unknown_anchor_class")));
}

/// #2866: with the rest of the bundle in a format this verifier knows, an
/// unknown anchor class leaves every other check running. A tamper with
/// every digest refreshed and manifest.sig deleted gets the same refusal as
/// without the field; the anchor's own unknown files are digest-checked but
/// not read.
#[test]
fn an_unknown_anchor_class_leaves_every_other_check_running() {
    let tmp = tempdir().unwrap();
    let trust = anchor_trust();
    let tamper = |d: &Path| {
        flip_event_byte(d);
        remove_manifest_sig(d);
    };
    let control = forged(tmp.path(), "control", "good_hub", |d, _| tamper(d), &["*"]);
    let base = verify_bundle_dir(&control, &trust).unwrap();
    assert_eq!(base.exit_code, 1, "{base:?}");
    let dir = forged(
        tmp.path(),
        "class",
        "good_hub",
        |d, m| {
            tamper(d);
            m["anchor"] = json!({ "class": "zzz" });
        },
        &["*"],
    );
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert_eq!((v.exit_code, &v.reason, &v.offending), (1, &base.reason, &base.offending), "{v:?}");

    // An unknown file the class brings is digest-checked: a stale digest refuses.
    let with_file = |d: &Path, m: &mut Value| {
        std::fs::create_dir_all(d.join("anchor")).unwrap();
        std::fs::write(d.join("anchor/token"), b"token bytes").unwrap();
        m["files"]["anchor/token"] = json!("0".repeat(64));
        m["anchor"] = json!({ "class": "zzz" });
    };
    let dir = forged(tmp.path(), "file-stale", "good_hub", with_file, &[]);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert_refused(&v, "file_digest_mismatch");
    assert_eq!(v.offending, Some(json!({ "file": "anchor/token" })));
    // With its digest right and the manifest signed, it is reported, not read.
    let dir = forged(tmp.path(), "file-signed", "good_hub", with_file, &["anchor/token"]);
    sign_bundle_offline(&dir, &signing_key(FIXTURE_KEY_SEED).0);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert_eq!((v.exit_code, v.reason.as_deref()), (2, Some("unknown_anchor_class")), "{v:?}");
    assert!(
        v.warnings.iter().any(|w| w.contains("\"anchor/token\" is digest-checked but not read")),
        "{v:?}"
    );
    // It is still scanned as text for content a bundle must never carry.
    let dir = forged(
        tmp.path(),
        "file-secret",
        "good_hub",
        |d, m| {
            with_file(d, m);
            std::fs::write(d.join("anchor/token"), b"see ghp_0123456789abcdefFAKEFAKEFAKEFAKE0123").unwrap();
        },
        &["anchor/token"],
    );
    sign_bundle_offline(&dir, &signing_key(FIXTURE_KEY_SEED).0);
    assert_refused(&verify_bundle_dir(&dir, &trust).unwrap(), "forbidden_private_content");
    // A file in the format's own approvals/ namespace is never the anchor's.
    let dir = forged(
        tmp.path(),
        "approvals",
        "good_hub",
        |d, m| {
            std::fs::write(d.join("approvals/x.json"), b"{}").unwrap();
            m["files"]["approvals/x.json"] = json!(sha256_hex(b"{}"));
            m["anchor"] = json!({ "class": "zzz" });
        },
        &[],
    );
    assert_refused(&verify_bundle_dir(&dir, &trust).unwrap(), "unexpected_bundle_file");
}

/// #2866: for an unknown bundle `format` (rows unreadable), the pinned
/// `hub`/`org` head is checked against the checkpoint before exit 2, whether
/// or not manifest.sig can be checked.
#[test]
fn an_unknown_format_is_checked_against_the_pinned_heads() {
    let tmp = tempdir().unwrap();
    let v9 = |d: &Path, m: &mut Value| {
        remove_manifest_sig(d);
        m["format"] = json!("ua.evidence.bundle.v9");
    };
    let hub = forged(tmp.path(), "hub", "good_hub", v9, &[]);
    let org = forged(tmp.path(), "org", "good_org", v9, &[]);
    let (sk, _) = signing_key(FIXTURE_KEY_SEED);
    let signed_hub = forged(
        tmp.path(),
        "hub-signed",
        "good_hub",
        |_, m| m["format"] = json!("ua.evidence.bundle.v9"),
        &[],
    );
    sign_bundle_offline(&signed_hub, &sk);

    // No pin: exit 2, the ceiling for a bundle that cannot be authenticated.
    for dir in [&hub, &org, &signed_hub] {
        let v = verify_bundle_dir(dir, &anchor_trust()).unwrap();
        assert_eq!((v.exit_code, v.reason.as_deref()), (2, Some("unsupported_format")), "{v:?}");
    }

    let cp: BundleCheckpointFile = read_json(&fixtures_root().join("good_hub/ledger/checkpoint.json"));
    let (seq, hash) = (cp.checkpoint.seq.unwrap(), cp.checkpoint.hash.unwrap());
    let pin_hub = |seq: i64, hash: &str| BundleVerifyTrust {
        pinned_hub: Some(PinnedHubHead { seq, hash: hash.into() }),
        ..anchor_trust()
    };
    for dir in [&hub, &signed_hub] {
        assert_refused(&verify_bundle_dir(dir, &pin_hub(seq + 1, &hash)).unwrap(), "shortened_range");
        assert_refused(
            &verify_bundle_dir(dir, &pin_hub(seq, &"0".repeat(64))).unwrap(),
            "pinned_checkpoint_mismatch",
        );
        let v = verify_bundle_dir(dir, &pin_hub(seq, &hash)).unwrap();
        assert_eq!((v.exit_code, v.reason.as_deref()), (2, Some("unsupported_format")), "{v:?}");
    }

    let ocp: BundleCheckpointFile = read_json(&fixtures_root().join("good_org/ledger/checkpoint.json"));
    let c = &ocp.checkpoint;
    let pin_org = |org_id: &str, count: i64, head: &str, chain: &str| BundleVerifyTrust {
        pinned_org: Some(PinnedOrgHead {
            org_id: org_id.into(),
            global_head_hash: head.into(),
            org_row_count: count,
            org_chain_hash: chain.into(),
        }),
        ..anchor_trust()
    };
    let (org_id, count) = (c.org_id.clone().unwrap(), c.org_row_count.unwrap());
    let (from, chain) = (c.global_from_hash.clone().unwrap(), c.org_chain_hash.clone().unwrap());
    let zero = "0".repeat(64);
    for (trust, reason) in [
        (pin_org("other-org", 0, &from, &zero), "pinned_org_mismatch"),
        (pin_org(&org_id, count + 1, &from, &zero), "shortened_range"),
        (pin_org(&org_id, 0, &zero, &zero), "org_window_gap"),
        (pin_org(&org_id, count, &from, &zero), "org_chain_hash_mismatch"),
    ] {
        assert_refused(&verify_bundle_dir(&org, &trust).unwrap(), reason);
    }
    let v = verify_bundle_dir(&org, &pin_org(&org_id, count, &from, &chain)).unwrap();
    assert_eq!((v.exit_code, v.reason.as_deref()), (2, Some("unsupported_format")), "{v:?}");
}

/// Nit (b) of #2866: a missing or malformed checkpoint.json is a malformed
/// bundle (exit 1) behind any unknown field, as it is without one.
#[test]
fn a_missing_or_garbled_checkpoint_is_refused_behind_an_unknown_field() {
    let tmp = tempdir().unwrap();
    let trust = anchor_trust();
    type Case = (&'static str, fn(&Path, &mut Value), &'static [&'static str], &'static str);
    let cases: [Case; 4] = [
        (
            "unlisted",
            |d, m| {
                std::fs::remove_file(d.join("ledger/checkpoint.json")).unwrap();
                m["files"].as_object_mut().unwrap().remove("ledger/checkpoint.json");
            },
            &[],
            "missing_required_file",
        ),
        (
            "deleted",
            |d, _| std::fs::remove_file(d.join("ledger/checkpoint.json")).unwrap(),
            &[],
            "missing_file",
        ),
        (
            "garbled",
            |d, _| std::fs::write(d.join("ledger/checkpoint.json"), b"not json").unwrap(),
            &["ledger/checkpoint.json"],
            "invalid_checkpoint",
        ),
        (
            "no-key-id",
            |d, _| {
                edit_checkpoint_json(d, |cp| {
                    cp["checkpoint"].as_object_mut().unwrap().remove("key_id");
                })
            },
            &["ledger/checkpoint.json"],
            "invalid_checkpoint",
        ),
    ];
    for (name, edit, refresh, reason) in cases {
        let control = forged(
            tmp.path(),
            &format!("{name}-control"),
            "good_hub",
            |d, m| {
                remove_manifest_sig(d);
                edit(d, m);
            },
            refresh,
        );
        assert_refused(&verify_bundle_dir(&control, &trust).unwrap(), reason);
        for (field, value) in unknown_fields() {
            let dir = forged(
                tmp.path(),
                &format!("{name}-{field}"),
                "good_hub",
                |d, m| {
                    remove_manifest_sig(d);
                    edit(d, m);
                    m[field] = value;
                },
                refresh,
            );
            let v = verify_bundle_dir(&dir, &trust).unwrap();
            assert_refused(&v, reason);
        }
    }
}

/// #2866: an unknown checkpoint `format` is the same kind of field. With the
/// checkpoint key pinned, manifest.sig must verify before exit 2.
#[test]
fn an_unknown_checkpoint_format_does_not_turn_a_tamper_into_cannot_verify() {
    let tmp = tempdir().unwrap();
    let trust = anchor_trust();
    let v9 = |d: &Path| edit_checkpoint_json(d, |cp| cp["format"] = json!("ua.evidence.checkpoint.v9"));
    let dir = forged(
        tmp.path(),
        "tampered",
        "good_hub",
        |d, _| {
            flip_event_byte(d);
            v9(d);
        },
        &["*"],
    );
    assert_refused(&verify_bundle_dir(&dir, &trust).unwrap(), "invalid_manifest_signature");

    let dir = forged(tmp.path(), "signed", "good_hub", |d, _| v9(d), &["ledger/checkpoint.json"]);
    sign_bundle_offline(&dir, &signing_key(FIXTURE_KEY_SEED).0);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert_eq!((v.exit_code, v.reason.as_deref()), (2, Some("unsupported_checkpoint_format")), "{v:?}");

    // Behind an unknown bundle format too.
    let dir = forged(
        tmp.path(),
        "both",
        "good_hub",
        |d, m| {
            flip_event_byte(d);
            v9(d);
            m["format"] = json!("ua.evidence.bundle.v9");
        },
        &["*"],
    );
    assert_refused(&verify_bundle_dir(&dir, &trust).unwrap(), "invalid_manifest_signature");
}

/// Set `ledger/checkpoint.json`'s digest to the one its fields give, as an
/// attacker editing a field would.
fn redigest_checkpoint(dir: &Path) {
    let p = dir.join("ledger/checkpoint.json");
    let mut cp: BundleCheckpointFile = read_json(&p);
    cp.digest = cp.checkpoint.digest();
    std::fs::write(&p, to_canonical_bytes(&cp).unwrap()).unwrap();
}

fn fixture_checkpoint(base: &str) -> Checkpoint {
    read_json::<BundleCheckpointFile>(&fixtures_root().join(base).join("ledger/checkpoint.json")).checkpoint
}

fn pinned_anchor_key_trust() -> BundleVerifyTrust {
    let (_, pk) = signing_key(FIXTURE_KEY_SEED);
    BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk })
}

fn hub_pin(seq_offset: i64, hash: Option<&str>) -> BundleVerifyTrust {
    let c = fixture_checkpoint("good_hub");
    let hash = hash.map(str::to_string).unwrap_or_else(|| c.hash.clone().unwrap());
    BundleVerifyTrust {
        pinned_hub: Some(PinnedHubHead { seq: c.seq.unwrap() + seq_offset, hash }),
        ..anchor_trust()
    }
}

fn org_pin(
    org_id: Option<&str>,
    count_offset: i64,
    head: Option<&str>,
    chain: Option<&str>,
) -> BundleVerifyTrust {
    let c = fixture_checkpoint("good_org");
    BundleVerifyTrust {
        pinned_org: Some(PinnedOrgHead {
            org_id: org_id.map(str::to_string).unwrap_or_else(|| c.org_id.clone().unwrap()),
            global_head_hash: head.map(str::to_string).unwrap_or_else(|| c.global_from_hash.clone().unwrap()),
            org_row_count: c.org_row_count.unwrap() + count_offset,
            org_chain_hash: chain.map(str::to_string).unwrap_or_else(|| c.org_chain_hash.clone().unwrap()),
        }),
        ..anchor_trust()
    }
}

/// One tamper for [`unknown_fields_keep_every_main_path_refusal`].
struct ParityRow {
    name: &'static str,
    base: &'static str,
    edit: fn(&Path, &mut Value),
    refresh: &'static [&'static str],
    trust: fn() -> BundleVerifyTrust,
    /// The main path's refusal, when the row pins it.
    reason: Option<&'static str>,
    /// The refusal behind an unknown `format`/`artifact_content` when it
    /// differs: that gate sees the checkpoint, not the rows.
    gate_reason: Option<&'static str>,
    /// The check reads the ledger rows, whose schema an unknown `format` or
    /// `artifact_content` takes away: exit 2 there, by design.
    reads_rows: bool,
}

const ZERO_SIG: &str = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

fn parity_rows() -> Vec<ParityRow> {
    let row = |name, base, edit, refresh, reason| ParityRow {
        name,
        base,
        edit,
        refresh,
        trust: anchor_trust,
        reason: Some(reason),
        gate_reason: None,
        reads_rows: false,
    };
    vec![
        row(
            "manifest-digest",
            "good_hub",
            |_, m| m["digest"] = json!(STALE_DIGEST),
            &[],
            "manifest_digest_mismatch",
        ),
        row(
            "path",
            "good_hub",
            |_, m| m["files"]["../x"] = json!(STALE_DIGEST),
            &[],
            "invalid_manifest_path",
        ),
        row("file-digest", "good_hub", |d, _| flip_event_byte(d), &[], "file_digest_mismatch"),
        row(
            "missing-file",
            "good_hub",
            |d, _| std::fs::remove_file(d.join("withheld.json")).unwrap(),
            &[],
            "missing_file",
        ),
        row(
            "listed-file-dir",
            "good_hub",
            |d, _| {
                std::fs::remove_file(d.join("withheld.json")).unwrap();
                std::fs::create_dir(d.join("withheld.json")).unwrap();
            },
            &[],
            "invalid_file_type",
        ),
        row(
            "checkpoint-unlisted",
            "good_hub",
            |d, m| {
                std::fs::remove_file(d.join("ledger/checkpoint.json")).unwrap();
                m["files"].as_object_mut().unwrap().remove("ledger/checkpoint.json");
            },
            &[],
            "missing_required_file",
        ),
        row(
            "checkpoint-garbled",
            "good_hub",
            |d, _| std::fs::write(d.join("ledger/checkpoint.json"), b"{").unwrap(),
            &["ledger/checkpoint.json"],
            "invalid_checkpoint",
        ),
        row(
            "checkpoint-fields",
            "good_hub",
            |d, _| edit_checkpoint_json(d, |cp| cp["checkpoint"]["checkpoint_id"] = json!("")),
            &["ledger/checkpoint.json"],
            "invalid_checkpoint_fields",
        ),
        row(
            "manifest-org",
            "good_hub",
            |_, m| m["org_id"] = json!("acme"),
            &[],
            "manifest_checkpoint_mismatch",
        ),
        row(
            "checkpoint-digest",
            "good_hub",
            |d, _| edit_checkpoint_json(d, |cp| cp["digest"] = json!(STALE_DIGEST)),
            &["ledger/checkpoint.json"],
            "checkpoint_digest_mismatch",
        ),
        ParityRow {
            trust: pinned_anchor_key_trust,
            ..row(
                "key-mismatch",
                "good_hub",
                |d, _| {
                    edit_checkpoint_json(d, |cp| cp["checkpoint"]["key_id"] = json!(UNKNOWN_KEY_ID));
                    redigest_checkpoint(d);
                },
                &["ledger/checkpoint.json"],
                "key_mismatch",
            )
        },
        row(
            "checkpoint-signature",
            "good_hub",
            |d, _| edit_checkpoint_json(d, |cp| cp["signature"] = json!(ZERO_SIG)),
            &["ledger/checkpoint.json"],
            "invalid_checkpoint_signature",
        ),
        row(
            "manifest-signature",
            "good_hub",
            |d, _| flip_event_byte(d),
            &["*"],
            "invalid_manifest_signature",
        ),
        row(
            "manifest-signature-size",
            "good_hub",
            |d, _| std::fs::write(d.join("manifest.sig"), "0".repeat(4097)).unwrap(),
            &[],
            "file_too_large",
        ),
        ParityRow {
            trust: || hub_pin(1, None),
            ..row("hub-shortened", "good_hub", |d, _| remove_manifest_sig(d), &[], "shortened_range")
        },
        ParityRow {
            trust: || hub_pin(0, Some(STALE_DIGEST)),
            ..row(
                "hub-pin-hash",
                "good_hub",
                |d, _| remove_manifest_sig(d),
                &[],
                "pinned_checkpoint_mismatch",
            )
        },
        ParityRow {
            trust: || org_pin(Some("other-org"), 0, None, None),
            ..row("org-pin-id", "good_org", |d, _| remove_manifest_sig(d), &[], "pinned_org_mismatch")
        },
        ParityRow {
            trust: || org_pin(None, 1, None, None),
            ..row("org-shortened", "good_org", |d, _| remove_manifest_sig(d), &[], "shortened_range")
        },
        ParityRow {
            trust: || org_pin(None, -3, Some(STALE_DIGEST), None),
            ..row("org-gap", "good_org", |d, _| remove_manifest_sig(d), &[], "org_window_gap")
        },
        // The main path sees rows past the pinned count; the gate sees the
        // checkpoint's running hash disagree at an equal count.
        ParityRow {
            trust: || org_pin(None, 0, None, Some(STALE_DIGEST)),
            reason: None,
            gate_reason: Some("org_chain_hash_mismatch"),
            ..row("org-pin-chain", "good_org", |d, _| remove_manifest_sig(d), &[], "")
        },
        // Checks that read the rows (row hashes, receipts): an unknown
        // anchor class keeps them, an unknown format cannot run them.
        ParityRow {
            reason: None,
            reads_rows: true,
            ..row(
                "rows",
                "good_hub",
                |d, _| {
                    flip_event_byte(d);
                    remove_manifest_sig(d);
                },
                &["*"],
                "",
            )
        },
        ParityRow {
            reason: None,
            reads_rows: true,
            ..row(
                "receipt",
                "good_hub",
                |d, _| {
                    let p = d.join("approvals/10.json");
                    let mut r: Value = read_json(&p);
                    r["decision"] = json!("deny");
                    write_json(&p, &r);
                    remove_manifest_sig(d);
                },
                &["*"],
                "",
            )
        },
    ]
}

/// How a refusal site the main path reaches before it reads the rows is held
/// to parity behind an unknown field.
#[derive(Debug, Clone, Copy)]
enum Parity {
    /// A row in [`parity_rows`] pins this reason (as its `reason` or
    /// `gate_reason`).
    Row,
    /// No row can, or need, reach it; the text says why an unknown field
    /// cannot change the refusal.
    Exempt(&'static str),
}

/// The registry of every refusal site in `verify.rs` that the main path
/// reaches before it reads the rows (#2868 N-b): the function the site is in,
/// its reason, how many sites in that function give it, and how it is held
/// to parity. "Before the rows" is `verify_bundle_dir_with_limits` up to
/// [`ROWS_MARKER`], plus every function in `verify.rs` it calls from there,
/// transitively (so a new `check_*` helper is in scope as soon as the main
/// path calls it). A reason is the string literal, the value of the `const`
/// it names, or `via <callee>` when it is a variable bound from the error of
/// the call the enclosing `match` / `if let` examines.
///
/// The scan in [`unknown_fields_keep_every_main_path_refusal`] must find
/// exactly these sites, counts included: a new check, even one that reuses
/// a reason a row already covers, changes a count and fails it until the
/// check has a parity row (or an exemption) and its entry here.
const MAIN_PATH_REFUSALS: &[(&str, &str, usize, Parity)] = &[
    (
        MAIN_PATH,
        "symlink_not_allowed",
        3,
        Parity::Exempt("the bundle root, producer.json and manifest.json, read before any field is known"),
    ),
    (
        MAIN_PATH,
        "file_too_large",
        2,
        Parity::Exempt("producer.json and manifest.json, read before any field is known"),
    ),
    (
        MAIN_PATH,
        "invalid_manifest",
        5,
        Parity::Exempt(
            "2 sites before any field is known (non-regular/unparseable manifest.json), plus 3 format-specific checks (v4 requires canonicalization; v1-v3 forbid canonicalization/merkle) that run only after format_independent_gate accepts a known format",
        ),
    ),
    (
        "walk",
        "bundle_too_large",
        2,
        Parity::Exempt("the bundle walk depth and entry caps run before any field is known"),
    ),
    (
        "walk",
        "invalid_file_type",
        2,
        Parity::Exempt("the bundle walk refuses non-regular entries before any field is known"),
    ),
    (
        "walk",
        "symlink_not_allowed",
        1,
        Parity::Exempt("the bundle walk refuses symlinks before any field is known"),
    ),
    (
        MAIN_PATH,
        "via parse_manifest_anchor",
        2,
        Parity::Exempt(
            "the anchor's own fields: an unknown anchor class replaces them, and the gate behind an unknown format never reads them",
        ),
    ),
    (
        MAIN_PATH,
        "unexpected_bundle_file",
        1,
        Parity::Exempt("the file layout belongs to the format; an unknown anchor class owns unknown files"),
    ),
    // A required file, `anchor/commit` when the manifest names an anchor, and
    // `ledger/merkle.json` when a v4 manifest sets `manifest.merkle`.
    (MAIN_PATH, "missing_required_file", 3, Parity::Row),
    (
        "check_anchor",
        "via check_git_anchor_with_egress",
        1,
        Parity::Exempt("a check of a known anchor class, which an unknown field replaces"),
    ),
    (
        "check_anchor",
        "anchor_key_mismatch",
        1,
        Parity::Exempt("a check of a known anchor class, which an unknown field replaces"),
    ),
    ("format_independent_gate", "missing_required_file", 1, Parity::Row),
    ("invalid_checkpoint", "invalid_checkpoint", 1, Parity::Row),
    (
        "check_manifest_digest",
        "via compute_digest_typed",
        1,
        Parity::Exempt(
            "needs a float or unsafe integer in the manifest, which canonical export cannot write; the gate runs this same helper first",
        ),
    ),
    ("check_manifest_digest", "manifest_digest_mismatch", 1, Parity::Row),
    ("check_paths", "invalid_manifest_path", 1, Parity::Row),
    (
        "read_listed",
        "symlink_not_allowed",
        1,
        Parity::Exempt("the bundle walk refuses every symlink first; this branch catches only a race"),
    ),
    (
        "read_listed",
        "file_too_large",
        1,
        Parity::Exempt(
            "needs a size cap the parity rows do not set; the gate reads the listed files through this same helper",
        ),
    ),
    ("read_listed", "invalid_file_type", 1, Parity::Row),
    ("read_listed", "missing_file", 1, Parity::Row),
    (
        "read_listed",
        "invalid_file_digest",
        1,
        Parity::Exempt(
            "v4-only strict 64 lowercase ASCII hex check on manifest.files digests (#3384 Part 2); format_independent_gate calls read_listed for v4 bundles before exit 2 on unknown artifact_content, and v4_strict_file_digest_refusals_and_parity exercises padded and uppercase digests directly and behind unknown artifact_content",
        ),
    ),
    ("read_listed", "file_digest_mismatch", 1, Parity::Row),
    ("check_checkpoint", "invalid_checkpoint_fields", 1, Parity::Row),
    ("check_checkpoint", "manifest_checkpoint_mismatch", 1, Parity::Row),
    ("check_checkpoint", "checkpoint_digest_mismatch", 1, Parity::Row),
    // Not UTF-8, unreadable, a bad encoding, and a signature that does not verify.
    ("signatures", "invalid_manifest_signature", 4, Parity::Row),
    (
        "signatures",
        "symlink_not_allowed",
        1,
        Parity::Exempt("the bundle walk refuses every symlink first; this branch catches only a race"),
    ),
    ("signatures", "file_too_large", 1, Parity::Row),
    ("signatures", "key_mismatch", 1, Parity::Row),
    // A bad encoding, and a signature that does not verify.
    ("signatures", "invalid_checkpoint_signature", 2, Parity::Row),
    // v4 DSSE/in-toto signature verification (called by format_independent_gate for v4 bundles too;
    // v4_signatures_refusal_coverage_and_unknown_artifact_content_parity directly tests
    // invalid_attestation_statement, all 5 invalid_checkpoint_signature sites, signed + unsigned
    // key_mismatch, and oversized attestation.dsse.json file_too_large, including behind unknown
    // artifact_content).
    (
        "signatures_v4",
        "symlink_not_allowed",
        1,
        Parity::Exempt("the bundle walk refuses every symlink first; this branch catches only a race"),
    ),
    ("signatures_v4", "file_too_large", 1, Parity::Row),
    (
        "signatures_v4",
        "invalid_attestation_envelope",
        1,
        Parity::Exempt(
            "v4-only attestation.dsse.json non-regular/IO read failure; format_independent_gate runs signatures_v4 for v4 bundles before exit 2 on unknown artifact_content, and v4_vectors covers DSSE envelope refusals",
        ),
    ),
    (
        "signatures_v4",
        "expression",
        4,
        Parity::Exempt(
            "v4-only DSSE/in-toto/predicate refusals forwarded from verify_dsse_envelope, parse_and_verify_in_toto_statement, verify_statement_binds_manifest, and verify_predicate_matches_bundle; format_independent_gate runs signatures_v4 for v4 bundles, v4_vectors covers envelope/subject/predicate/key refusals, and v4_signatures_refusal_coverage_and_unknown_artifact_content_parity covers invalid_attestation_statement and key_mismatch",
        ),
    ),
    ("signatures_v4", "key_mismatch", 1, Parity::Row),
    ("signatures_v4", "invalid_checkpoint_signature", 5, Parity::Row),
    ("check_pins_against_checkpoint", "shortened_range", 2, Parity::Row),
    ("check_pins_against_checkpoint", "pinned_checkpoint_mismatch", 1, Parity::Row),
    ("check_pins_against_checkpoint", "pinned_org_mismatch", 1, Parity::Row),
    ("check_pins_against_checkpoint", "org_window_gap", 1, Parity::Row),
    ("check_pins_against_checkpoint", "org_chain_hash_mismatch", 1, Parity::Row),
];

/// The refusals `Run::go` gives inline after [`ROWS_MARKER`], with their
/// counts. Each reads the ledger rows (or a file in the format's own schema),
/// so an unknown `format` or `artifact_content` gives exit 2 there by design
/// and the `rows`/`receipt` parity rows stand for them. A check added after
/// the marker changes this list, so it is seen: if it does not read the rows,
/// it belongs before the marker with a parity row.
const ROWS_REGION_REFUSALS: &[(&str, usize)] = &[
    ("count_mismatch", 2),
    ("invalid_artifacts_index", 2),
    ("invalid_computation_definitions", 2),
    ("invalid_event_json", 1),
    ("invalid_evidence_rows", 1),
    ("invalid_policy_revisions", 1),
    ("invalid_withheld", 1),
    ("manifest_window_mismatch", 1),
    ("policy_revision_unbound", 1),
    ("var policy_trace_reason", 1),
    ("var attempt_trace_reason", 1),
    ("withheld_count_mismatch", 1),
];

/// The functions the main path calls once it reads the rows (and does not
/// call before) that can refuse. Each takes the parsed rows or receipts. A
/// new helper there is seen here, with the same rule as
/// [`ROWS_REGION_REFUSALS`].
const ROW_CHECKS: &[&str] = &[
    "check_attempt_contradictions",
    "check_egress",
    "check_hub_chain",
    "check_merkle",
    "check_org_chain",
    "check_receipts",
    "check_rows",
    "count",
    "load_receipts",
    "policy_ledger_bindings",
    "refuse_receipt",
    "refuse_trace",
    "verify_artifact_traces",
    "verify_computations",
    "verify_evidence_rows",
    "verify_org_chain_extended",
    "verify_policy_revisions",
    "verify_receipts_and_cross_links_extended",
];

/// The main path's function and the comment where it starts reading the rows.
const MAIN_PATH: &str = "go";
const ROWS_MARKER: &str = "// Parse remaining hashed files.";

/// The refusal sites of `verify.rs`, found with `syn` (#2868 N-b).
mod refusal_scan {
    use std::collections::{BTreeMap, BTreeSet};

    use syn::spanned::Spanned;
    use syn::visit::{self, Visit};
    use syn::{Expr, Item};

    /// One place that gives a refusal (exit 1).
    #[derive(Debug, Clone)]
    pub struct Site {
        pub func: String,
        pub line: usize,
        pub reason: String,
    }

    /// The refusal sites and the calls between the file's own functions.
    pub struct Scan {
        pub sites: Vec<Site>,
        /// `(caller, line, callee)` for every call of a plain function name.
        pub calls: Vec<(String, usize, String)>,
        pub fns: BTreeSet<String>,
    }

    /// What the main path reaches, split at the rows marker.
    #[derive(Debug, PartialEq, Eq)]
    pub struct Scope {
        /// `(function, reason) -> sites` before the rows.
        pub main: BTreeMap<(String, String), usize>,
        /// `reason -> sites` inline in the main function after the marker.
        pub rows_inline: BTreeMap<String, usize>,
        /// Functions reached only after the marker that hold a site.
        pub row_checks: BTreeSet<String>,
    }

    pub fn scan(src: &str) -> Scan {
        scan_sources(&[src])
    }

    pub fn scan_sources(sources: &[&str]) -> Scan {
        let mut consts = BTreeMap::new();
        let files: Vec<syn::File> =
            sources.iter().map(|s| syn::parse_file(s).expect("verifier source parses")).collect();
        for file in &files {
            for item in &file.items {
                if let Item::Const(c) = item
                    && let Expr::Lit(l) = &*c.expr
                    && let syn::Lit::Str(s) = &l.lit
                {
                    consts.insert(c.ident.to_string(), s.value());
                }
            }
        }
        let mut v = Visitor {
            consts,
            func: None,
            plumbing: false,
            scrutinee: Vec::new(),
            sites: Vec::new(),
            calls: Vec::new(),
            fns: BTreeSet::new(),
        };
        for file in &files {
            v.visit_file(file);
        }
        Scan { sites: v.sites, calls: v.calls, fns: v.fns }
    }

    /// Split `scan` at the line of `marker` inside `main_fn`.
    pub fn scope(src: &str, scan: &Scan, main_fn: &str, marker: &str) -> Scope {
        let marker_line = src
            .lines()
            .position(|l| l.trim() == marker)
            .unwrap_or_else(|| panic!("the rows marker {marker:?} is missing from verify.rs"))
            + 1;
        let reach = |pre: bool| -> BTreeSet<String> {
            let mut seen = BTreeSet::new();
            let mut todo: Vec<String> = scan
                .calls
                .iter()
                .filter(|(f, line, _)| f == main_fn && (*line < marker_line) == pre)
                .map(|(_, _, callee)| callee.clone())
                .collect();
            while let Some(f) = todo.pop() {
                if f == main_fn || !scan.fns.contains(&f) || !seen.insert(f.clone()) {
                    continue;
                }
                todo.extend(scan.calls.iter().filter(|(c, ..)| *c == f).map(|(_, _, callee)| callee.clone()));
            }
            seen
        };
        let pre = reach(true);
        let post = reach(false);
        let mut out =
            Scope { main: BTreeMap::new(), rows_inline: BTreeMap::new(), row_checks: BTreeSet::new() };
        for s in &scan.sites {
            if s.func == main_fn {
                if s.line < marker_line {
                    *out.main.entry((s.func.clone(), s.reason.clone())).or_default() += 1;
                } else {
                    *out.rows_inline.entry(s.reason.clone()).or_default() += 1;
                }
            } else if pre.contains(&s.func) {
                *out.main.entry((s.func.clone(), s.reason.clone())).or_default() += 1;
            } else if post.contains(&s.func) {
                out.row_checks.insert(s.func.clone());
            }
        }
        out
    }

    struct Visitor {
        consts: BTreeMap<String, String>,
        func: Option<String>,
        /// Inside `impl BundleVerdict` / `impl Refusal`: the constructors
        /// themselves, which forward a reason they are given.
        plumbing: bool,
        /// The callee each enclosing `match` / `if let` examines.
        scrutinee: Vec<Option<String>>,
        sites: Vec<Site>,
        calls: Vec<(String, usize, String)>,
        fns: BTreeSet<String>,
    }

    /// The function a scrutinee calls, through `?`, `&` and parentheses.
    fn callee(e: &Expr) -> Option<String> {
        match e {
            Expr::Call(c) => match &*c.func {
                Expr::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
                _ => None,
            },
            Expr::MethodCall(m) => Some(m.method.to_string()),
            Expr::Try(t) => callee(&t.expr),
            Expr::Reference(r) => callee(&r.expr),
            Expr::Paren(p) => callee(&p.expr),
            _ => None,
        }
    }

    impl Visitor {
        fn site(&mut self, arg: Option<&Expr>, line: usize) {
            if self.plumbing {
                return;
            }
            let Some(func) = self.func.clone() else { return };
            let reason = match arg {
                Some(Expr::Lit(l)) => match &l.lit {
                    syn::Lit::Str(s) => s.value(),
                    _ => "expression".to_string(),
                },
                Some(Expr::Path(p)) if p.path.get_ident().is_some() => {
                    let name = p.path.get_ident().unwrap().to_string();
                    match self.consts.get(&name) {
                        Some(v) => v.clone(),
                        None => match self.scrutinee.last().cloned().flatten() {
                            Some(c) => format!("via {c}"),
                            None => format!("var {name}"),
                        },
                    }
                }
                _ => "expression".to_string(),
            };
            self.sites.push(Site { func, line, reason });
        }
    }

    impl<'ast> Visit<'ast> for Visitor {
        fn visit_item_mod(&mut self, m: &'ast syn::ItemMod) {
            let test_only = m.attrs.iter().any(|a| {
                a.path().is_ident("cfg")
                    && a.meta.require_list().is_ok_and(|l| l.tokens.to_string().contains("test"))
            });
            if !test_only {
                visit::visit_item_mod(self, m);
            }
        }

        fn visit_item_impl(&mut self, i: &'ast syn::ItemImpl) {
            let ty = match &*i.self_ty {
                syn::Type::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
                _ => None,
            };
            let prev = self.plumbing;
            self.plumbing = matches!(ty.as_deref(), Some("BundleVerdict" | "Refusal" | "Verdict"));
            visit::visit_item_impl(self, i);
            self.plumbing = prev;
        }

        fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
            let name = f.sig.ident.to_string();
            let prev_plumbing = self.plumbing;
            if matches!(name.as_str(), "refuse" | "refuse_both" | "integrity" | "anchor_stop") {
                self.plumbing = true;
            }
            self.fns.insert(name.clone());
            let prev = self.func.replace(name);
            visit::visit_item_fn(self, f);
            self.func = prev;
            self.plumbing = prev_plumbing;
        }

        fn visit_impl_item_fn(&mut self, f: &'ast syn::ImplItemFn) {
            let name = f.sig.ident.to_string();
            self.fns.insert(name.clone());
            let prev = self.func.replace(name);
            visit::visit_impl_item_fn(self, f);
            self.func = prev;
        }

        fn visit_expr_match(&mut self, m: &'ast syn::ExprMatch) {
            self.visit_expr(&m.expr);
            self.scrutinee.push(callee(&m.expr));
            for arm in &m.arms {
                self.visit_arm(arm);
            }
            self.scrutinee.pop();
        }

        fn visit_expr_if(&mut self, i: &'ast syn::ExprIf) {
            if let Expr::Let(l) = &*i.cond {
                self.visit_expr(&l.expr);
                self.scrutinee.push(callee(&l.expr));
                self.visit_block(&i.then_branch);
                self.scrutinee.pop();
                if let Some((_, e)) = &i.else_branch {
                    self.visit_expr(e);
                }
            } else {
                visit::visit_expr_if(self, i);
            }
        }

        fn visit_expr_method_call(&mut self, m: &'ast syn::ExprMethodCall) {
            let line = m.method.span().start().line;
            if m.method == "refuse" || m.method == "set_refuse" {
                self.site(m.args.first(), line);
            }
            if matches!(&*m.receiver, Expr::Path(p) if p.path.is_ident("self"))
                && let Some(f) = &self.func
            {
                self.calls.push((f.clone(), line, m.method.to_string()));
            }
            if m.method == "map_err" {
                self.visit_expr(&m.receiver);
                self.scrutinee.push(callee(&m.receiver));
                for arg in &m.args {
                    self.visit_expr(arg);
                }
                self.scrutinee.pop();
                return;
            }
            visit::visit_expr_method_call(self, m);
        }

        fn visit_expr_call(&mut self, c: &'ast syn::ExprCall) {
            if let Expr::Path(p) = &*c.func {
                let segs: Vec<String> = p.path.segments.iter().map(|s| s.ident.to_string()).collect();
                let line = c.span().start().line;
                match segs.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
                    ["Refusal", "new"] => self.site(c.args.iter().nth(2), line),
                    ["Refusal", "integrity"] | ["integrity"] => self.site(c.args.first(), line),
                    ["refuse"] | ["refuse_both"] => self.site(c.args.iter().nth(1), line),
                    ["anchor_stop"] => self.site(c.args.first(), line),
                    [name] => {
                        if let Some(f) = &self.func {
                            self.calls.push((f.clone(), line, name.to_string()));
                        }
                    }
                    _ => {}
                }
            }
            visit::visit_expr_call(self, c);
        }
    }
}

/// Parity guard (#2866): every refusal the main path reaches stays a
/// refusal (exit 1) behind an injected unknown field. An unknown anchor
/// class keeps the same refusal for every row; an unknown `format` or
/// `artifact_content` keeps it for every check that does not read the rows,
/// and gives exit 2 for the ones that do. The source scan (#2868 N-b)
/// parses `verify.rs` with `syn` and must find exactly the refusal sites
/// [`MAIN_PATH_REFUSALS`], [`ROWS_REGION_REFUSALS`] and [`ROW_CHECKS`]
/// list: inline or in a helper the main path calls, with a literal, a
/// `const` or a variable reason, before the rows marker or after it. Each
/// site before the rows has a parity row or a stated exemption, and every
/// row's reason is a site there.
#[test]
fn unknown_fields_keep_every_main_path_refusal() {
    let tmp = tempdir().unwrap();
    let rows = parity_rows();
    for r in &rows {
        let trust = (r.trust)();
        let control = forged(tmp.path(), &format!("{}-control", r.name), r.base, r.edit, r.refresh);
        let base = verify_bundle_dir(&control, &trust).unwrap();
        assert_eq!(base.exit_code, 1, "{}: {base:?}", r.name);
        if let Some(reason) = r.reason {
            assert_eq!(base.reason.as_deref(), Some(reason), "{}: {base:?}", r.name);
        }
        for (field, value) in unknown_fields() {
            let edit = r.edit;
            let dir = forged(
                tmp.path(),
                &format!("{}-{field}", r.name),
                r.base,
                |d, m| {
                    edit(d, m);
                    m[field] = value;
                },
                r.refresh,
            );
            let v = verify_bundle_dir(&dir, &trust).unwrap();
            if field == "anchor" {
                assert_eq!(
                    (v.exit_code, &v.reason, &v.offending),
                    (1, &base.reason, &base.offending),
                    "{} {field}: {v:?}",
                    r.name
                );
            } else if r.reads_rows {
                assert_eq!(v.exit_code, 2, "{} {field}: {v:?}", r.name);
            } else {
                let expected = r.gate_reason.or(base.reason.as_deref());
                assert_eq!((v.exit_code, v.reason.as_deref()), (1, expected), "{} {field}: {v:?}", r.name);
            }
        }
    }

    let verify_src =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../ua-verify/src/verify.rs"))
            .unwrap();
    let extended_src =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../ua-verify/src/extended.rs"))
            .unwrap();
    let scan = refusal_scan::scan_sources(&[&verify_src, &extended_src]);
    let found = refusal_scan::scope(&verify_src, &scan, MAIN_PATH, ROWS_MARKER);
    let registered: BTreeMap<(String, String), usize> =
        MAIN_PATH_REFUSALS.iter().map(|(f, r, n, _)| ((f.to_string(), r.to_string()), *n)).collect();
    assert_eq!(registered.len(), MAIN_PATH_REFUSALS.len(), "MAIN_PATH_REFUSALS lists a site twice");
    assert_eq!(
        found.main, registered,
        "the refusal sites the main path reaches before the rows changed: give a new check a row in \
         parity_rows (or an exemption) and its entry in MAIN_PATH_REFUSALS"
    );
    let rows_region: BTreeMap<String, usize> =
        ROWS_REGION_REFUSALS.iter().map(|(r, n)| (r.to_string(), *n)).collect();
    assert_eq!(
        found.rows_inline, rows_region,
        "the refusals after {ROWS_MARKER:?} changed: a check that does not read the rows belongs before \
         the marker, with a parity row; one that does goes in ROWS_REGION_REFUSALS"
    );
    let row_checks: std::collections::BTreeSet<String> = ROW_CHECKS.iter().map(|f| f.to_string()).collect();
    assert_eq!(
        found.row_checks, row_checks,
        "the functions that refuse after {ROWS_MARKER:?} changed: one that does not read the rows belongs \
         before the marker, with a parity row; one that does goes in ROW_CHECKS"
    );

    let covered: Vec<&str> = rows.iter().flat_map(|r| [r.reason, r.gate_reason]).flatten().collect();
    for (func, reason, _, parity) in MAIN_PATH_REFUSALS {
        match parity {
            Parity::Row => assert!(
                covered.contains(reason),
                "{func}: main-path refusal {reason:?} has no parity row: add one to parity_rows, or give \
                 it Parity::Exempt with its reason"
            ),
            Parity::Exempt(why) => {
                assert!(!why.trim().is_empty(), "{func}: exempt {reason:?} states no reason")
            }
        }
    }
    for reason in covered {
        assert!(
            MAIN_PATH_REFUSALS.iter().any(|(_, r, _, p)| *r == reason && matches!(p, Parity::Row)),
            "parity row reason {reason:?} is no Parity::Row site of MAIN_PATH_REFUSALS"
        );
    }
}

/// #2868 N-b: the scan behind the parity guard sees each shape the old
/// text scan missed: a refusal in a helper the main path calls, a reason
/// passed as a `const` or bound from a callee's error, a second site reusing
/// a reason, and a refusal after the rows marker (inline or in a helper).
#[test]
fn the_parity_scan_sees_helpers_consts_variables_reuse_and_the_rows_region() {
    let src = r#"
const NAMED: &str = "const_reason";
impl BundleVerdict {
    fn refuse(self, reason: &str) -> Self { self.set_refuse(reason, "", None); self }
}
fn check_new() -> Result<(), Refusal> {
    Err(Refusal::integrity("helper_reason", String::new(), None))
}
fn deeper() -> Result<(), Refusal> {
    Err(Refusal::new(RefusedClaim::Integrity, "", "deep_reason", "", None))
}
fn check_outer() -> Result<(), Refusal> { deeper() }
fn produce() -> Result<(), (&'static str, String)> { Ok(()) }
fn row_check(v: &mut BundleVerdict) { v.set_refuse("row_helper_reason", "", None); }
fn unreached(v: BundleVerdict) -> BundleVerdict { v.refuse("unreached_reason", "", None) }
pub fn main_path(v: BundleVerdict) -> BundleVerdict {
    if let Err(r) = check_new() { return r.apply(v); }
    if let Err(r) = check_outer() { return r.apply(v); }
    if let Err((reason, detail)) = produce() { return v.refuse(reason, detail, None); }
    if a { return v.refuse(NAMED, "", None); }
    if b { return v.refuse("covered_reason", "", None); }
    if c { return v.refuse("covered_reason", "", None); }
    // rows start
    if d { return v.refuse("after_marker", "", None); }
    row_check(&mut v);
    v
}
"#;
    let scan = refusal_scan::scan(src);
    let found = refusal_scan::scope(src, &scan, "main_path", "// rows start");
    let key = |f: &str, r: &str| (f.to_string(), r.to_string());
    assert_eq!(
        found.main,
        BTreeMap::from([
            (key("check_new", "helper_reason"), 1),
            (key("deeper", "deep_reason"), 1),
            (key("main_path", "const_reason"), 1),
            (key("main_path", "covered_reason"), 2),
            (key("main_path", "via produce"), 1),
        ])
    );
    assert_eq!(found.rows_inline, BTreeMap::from([("after_marker".to_string(), 1)]));
    assert_eq!(found.row_checks, std::collections::BTreeSet::from(["row_check".to_string()]));
}

/// S1 of the #207 review, owner decision: with an unknown checkpoint
/// `format` the checkpoint's fields are not read, so a pinned `hub`/`org`
/// head cannot be compared and the bundle stays exit 2 (cannot verify), with
/// or without an unknown bundle `format`. Never exit 0.
#[test]
fn a_pinned_head_cannot_be_compared_with_an_unknown_checkpoint_format() {
    let tmp = tempdir().unwrap();
    let cp_v9 = |d: &Path| edit_checkpoint_json(d, |cp| cp["format"] = json!("ua.evidence.checkpoint.v9"));
    for (base, trust) in [("good_hub", hub_pin(1, None)), ("good_org", org_pin(None, 1, None, None))] {
        let control =
            forged(tmp.path(), &format!("{base}-control"), base, |d, _| remove_manifest_sig(d), &[]);
        assert_refused(&verify_bundle_dir(&control, &trust).unwrap(), "shortened_range");
        let edit = |d: &Path, _: &mut Value| {
            remove_manifest_sig(d);
            cp_v9(d);
        };
        let dir = forged(tmp.path(), &format!("{base}-cp"), base, edit, &["ledger/checkpoint.json"]);
        let v = verify_bundle_dir(&dir, &trust).unwrap();
        assert_eq!((v.exit_code, v.reason.as_deref()), (2, Some("unsupported_checkpoint_format")), "{v:?}");
        let both = |d: &Path, m: &mut Value| {
            edit(d, m);
            m["format"] = json!("ua.evidence.bundle.v9");
        };
        let dir = forged(tmp.path(), &format!("{base}-both"), base, both, &["ledger/checkpoint.json"]);
        let v = verify_bundle_dir(&dir, &trust).unwrap();
        assert_eq!((v.exit_code, v.reason.as_deref()), (2, Some("unsupported_format")), "{v:?}");
    }
}

/// S2 of the #207 review: with `--anchor-key` pinned, a checkpoint in an
/// unknown format that names no key (removed, or not a string) names "",
/// which is not the pinned key: `key_mismatch`, exit 1. With a trust file it
/// is an unknown key: exit 2, the main path's ceiling for an unknown key.
#[test]
fn an_unknown_checkpoint_format_naming_no_key_is_a_key_mismatch_under_anchor_key() {
    let tmp = tempdir().unwrap();
    type KeyEdit = (&'static str, fn(&mut Value));
    let key_edits: [KeyEdit; 2] = [
        ("removed", |cp| {
            cp["checkpoint"].as_object_mut().unwrap().remove("key_id");
        }),
        ("number", |cp| cp["checkpoint"]["key_id"] = json!(7)),
    ];
    for (name, key_edit) in key_edits {
        for (field, value) in
            [("format", json!("ua.evidence.bundle.v9")), ("artifact_content", json!("with_bytes"))]
        {
            let dir = forged(
                tmp.path(),
                &format!("{name}-{field}"),
                "good_hub",
                |d, m| {
                    flip_event_byte(d);
                    edit_checkpoint_json(d, |cp| {
                        cp["format"] = json!("ua.evidence.checkpoint.v9");
                        key_edit(cp);
                    });
                    m[field] = value;
                },
                &["*"],
            );
            assert_refused(&verify_bundle_dir(&dir, &pinned_anchor_key_trust()).unwrap(), "key_mismatch");
            let v = verify_bundle_dir(&dir, &anchor_trust()).unwrap();
            assert_eq!(v.exit_code, 2, "{name} {field}: {v:?}");
        }
        // #2868 N-a: with a known bundle format the checkpoint is parsed
        // strictly as the known shape before its format is read, so the same
        // checkpoint is invalid_checkpoint (exit 1) under either trust.
        let dir = forged(
            tmp.path(),
            &format!("{name}-known"),
            "good_hub",
            |d, _| {
                edit_checkpoint_json(d, |cp| {
                    cp["format"] = json!("ua.evidence.checkpoint.v9");
                    key_edit(cp);
                })
            },
            &["ledger/checkpoint.json"],
        );
        for trust in [pinned_anchor_key_trust(), anchor_trust()] {
            assert_refused(&verify_bundle_dir(&dir, &trust).unwrap(), "invalid_checkpoint");
        }
    }
}

/// N1 of the #207 review: under an unknown anchor class a listed
/// `anchor/commit` is one of the anchor's files, scanned as text like the
/// others.
#[test]
fn an_unknown_anchor_class_scans_a_listed_anchor_commit() {
    let tmp = tempdir().unwrap();
    let dir = forged(
        tmp.path(),
        "commit",
        "good_hub",
        |d, m| {
            std::fs::create_dir_all(d.join("anchor")).unwrap();
            std::fs::write(d.join("anchor/commit"), b"see ghp_0123456789abcdefFAKEFAKEFAKEFAKE0123").unwrap();
            m["files"]["anchor/commit"] = json!(STALE_DIGEST);
            m["anchor"] = json!({ "class": "zzz" });
        },
        &["anchor/commit"],
    );
    sign_bundle_offline(&dir, &signing_key(FIXTURE_KEY_SEED).0);
    assert_refused(&verify_bundle_dir(&dir, &anchor_trust()).unwrap(), "forbidden_private_content");
}

/// A relay cancel must not fabricate a separation-of-duties violation in the
/// exported evidence of another organization (#2880).
///
/// `relay::cancel` moves an approved draft to denied or revoked and rewrites
/// `approvals.resolved_by` to the canceller. In a `hub` bundle another
/// organization's labels are a placeholder, so the receipt's
/// `resolver_is_requester` is the checkpoint's self-resolved list, and that
/// list reads the row. A requester who cancels their own draft after someone
/// else approved it therefore turns a legitimate approve into "the requester
/// resolved it", and check 7 refuses the bundle with `receipt_sod_violation`.
///
/// The row rewrite below is what `relay::cancel` does, with no new resolved
/// event; the event records `resolved_by: null`, as a cross-organization
/// approve sits in the default ledger, and carries the decision's own
/// `resolver_is_requester` fact, which redaction does not touch.
#[test]
fn a_relay_cancel_in_another_organization_does_not_invent_a_receipt_sod_violation() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let payload = json!({ "action": "acme-deploy" });
    let canon = ua_core::canonical::to_string(&payload);
    let digest = sha256_hex(canon.as_bytes());

    let cp = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, created_at) \
                 VALUES ('acme', 'acme', 'Acme', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            // An approval in another organization, approved by someone who is
            // not the requester.
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, reason, resolved_by, \
                 resolved_transport, created_at, updated_at, resolved_at) \
                 VALUES (55, 'acme', 'deploy_prod', ?1, 'acme-requester', 'approved', NULL, 'acme-approver', \
                 'ui', '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
                [&canon],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.approval.resolved",
                    json!({
                        "approval_id": 55,
                        "tool": "deploy_prod",
                        "decision": "approve",
                        // Redacted: another organization's label never
                        // reaches the default ledger.
                        "resolved_by": Value::Null,
                        // The decision's own fact, which redaction does not
                        // touch and a later withdrawal cannot rewrite.
                        "resolver_is_requester": false,
                        "transport": "ui",
                        "payload_sha256": digest
                    }),
                )
                .by("system"),
            )?;
            // Exactly what `relay::cancel` does to the row: the canceller's
            // label lands in `resolved_by` and no new resolved event is
            // written. A cancel is not a resolution.
            tx.execute("UPDATE approvals SET status = 'revoked', resolved_by = 'acme-requester' WHERE id = 55", [])?;
            write_hub_cp_at_head(tx, "cp-acme-cancel", &sk, FIXTURE_KEY_ID)
        })
        .unwrap();

    let out = tempdir().unwrap();
    let dir = out.path().join("hub");
    db.read(|c| export_bundle(c, &dir, &export_opts(&cp))).unwrap();
    sign_bundle_offline(&dir, &sk);

    let v = verify_bundle_dir(&dir, &trust).unwrap();
    let receipt: ApprovalReceipt =
        serde_json::from_str(&std::fs::read_to_string(dir.join("approvals/55.json")).unwrap()).unwrap();
    assert!(
        !receipt.resolver_is_requester,
        "a cancel is not a resolution: acme-approver resolved this, not the requester"
    );
    assert_ne!(
        v.separation_of_duties.status,
        ClaimStatus::Refused,
        "a cancel created a separation-of-duties violation: {v:?}"
    );
    assert!(v.ok, "{v:?}");
}

/// The guard on the fix for #2880: a decision whose requester and resolver
/// really are the same person is still refused in another organization. The
/// reproducer above proves the decision's own fact wins over a rewritten row;
/// this proves the fact is not simply answered "no" for everyone.
#[test]
fn a_self_resolved_decision_in_another_organization_is_still_refused() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let payload = json!({ "action": "acme-deploy" });
    let canon = ua_core::canonical::to_string(&payload);
    let digest = sha256_hex(canon.as_bytes());

    let cp = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, created_at) \
                 VALUES ('acme', 'acme', 'Acme', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, reason, resolved_by, \
                 resolved_transport, created_at, updated_at, resolved_at) \
                 VALUES (56, 'acme', 'deploy_prod', ?1, 'acme-requester', 'approved', NULL, 'acme-requester', \
                 'ui', '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
                [&canon],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.approval.resolved",
                    json!({
                        "approval_id": 56,
                        "tool": "deploy_prod",
                        "decision": "approve",
                        "resolved_by": Value::Null,
                        "resolver_is_requester": true,
                        "transport": "ui",
                        "payload_sha256": digest
                    }),
                )
                .by("system"),
            )?;
            write_hub_cp_at_head(tx, "cp-acme-self", &sk, FIXTURE_KEY_ID)
        })
        .unwrap();

    let out = tempdir().unwrap();
    let dir = out.path().join("hub");
    db.read(|c| export_bundle(c, &dir, &export_opts(&cp))).unwrap();
    sign_bundle_offline(&dir, &sk);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert_eq!(v.exit_code, 1, "a self-approval must still be refused: {v:?}");
    assert_eq!(v.reason.as_deref(), Some("receipt_sod_violation"), "{v:?}");
}

/// A post-checkpoint relay cancel rewrites `approvals.resolved_at` to a time
/// after the checkpoint and overwrites `approvals.resolved_by` without writing
/// an `agent.approval.resolved` event (#2884).
///
/// That rewrite must not cause `snapshot.rs` (`self_resolved_approvals` and
/// `approval_facts`) to drop a checkpointed self-approval from a cross-org hub
/// bundle and launder a real `receipt_sod_violation`, and a signed bundle
/// reconstructed after the withdrawal must agree with one frozen before it.
#[test]
fn post_checkpoint_relay_cancel_cannot_launder_self_approval() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let payload = json!({ "action": "acme-deploy" });
    let canon = ua_core::canonical::to_string(&payload);
    let digest = sha256_hex(canon.as_bytes());

    let seed_and_cancel = |freeze_before_cancel: bool| {
        let (_d, db) = open_test_db();
        let cp = db
            .write(|tx| {
                tx.execute(
                    "INSERT INTO orgs (id, slug, display_name, created_at) \
                     VALUES ('acme', 'acme', 'Acme', '2026-11-20T00:00:00Z')",
                    [],
                )?;
                key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
                tx.execute(
                    "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, reason, resolved_by, \
                     resolved_transport, created_at, updated_at, resolved_at) \
                     VALUES (57, 'acme', 'deploy_prod', ?1, 'acme-requester', 'approved', NULL, 'acme-requester', \
                     'ui', '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
                    [&canon],
                )?;
                ledger::append(
                    tx,
                    EventInput::new(
                        "default",
                        "agent.approval.resolved",
                        json!({
                            "approval_id": 57,
                            "tool": "deploy_prod",
                            "decision": "approve",
                            "resolved_by": Value::Null,
                            "resolver_is_requester": true,
                            "transport": "ui",
                            "payload_sha256": digest
                        }),
                    )
                    .by("system"),
                )?;
                let cp = write_hub_cp_at_head(tx, "cp-acme-launder", &sk, FIXTURE_KEY_ID)?;
                if freeze_before_cancel {
                    snapshot_checkpoint(tx, &cp, "2026-11-20T00:06:00Z")?;
                }
                // Post-checkpoint relay cancel by a different actor: rewrites
                // `status`, `resolved_by`, and `resolved_at` past cutoff and
                // emits `relay.cancelled` (no `agent.approval.resolved`).
                tx.execute(
                    "UPDATE approvals SET status = 'revoked', resolved_by = 'acme-operator', \
                     resolved_at = '2099-01-01T00:00:00Z', updated_at = '2099-01-01T00:00:00Z' \
                     WHERE id = 57",
                    [],
                )?;
                ledger::append(
                    tx,
                    EventInput::new(
                        "acme",
                        "relay.cancelled",
                        json!({
                            "draft_id": 1,
                            "approval_id": 57,
                            "approval_status": "revoked",
                            "target": "example/repo#1",
                            "previous_status": "pending_approval",
                            "transport": "ui"
                        }),
                    )
                    .by("acme-operator"),
                )?;
                Ok(cp)
            })
            .unwrap();

        if !freeze_before_cancel {
            db.write(|tx| snapshot_checkpoint(tx, &cp, "2099-01-01T00:01:00Z")).unwrap();
        }
        let snap = db.read(|c| ua_store::evidence_bundle::snapshot_load(c, &cp)).unwrap().unwrap();
        assert!(
            snap.approval_facts.contains_key(&57),
            "approval_facts must keep checkpointed approval after post-checkpoint relay cancel"
        );
        assert!(
            snap.self_resolved(57),
            "self_resolved_approval_ids must keep checkpointed self-approval after post-checkpoint relay cancel"
        );

        let out = tempdir().unwrap();
        let dir = out.path().join("hub");
        db.read(|c| export_bundle(c, &dir, &export_opts(&cp))).unwrap();
        sign_bundle_offline(&dir, &sk);
        let v = verify_bundle_dir(&dir, &trust).unwrap();
        let receipt: ApprovalReceipt = read_json(&dir.join("approvals/57.json"));
        (v, receipt)
    };

    let (v_frozen, r_frozen) = seed_and_cancel(true);
    let (v_reconstructed, r_reconstructed) = seed_and_cancel(false);

    for (label, v, r) in
        [("frozen", &v_frozen, &r_frozen), ("reconstructed", &v_reconstructed, &r_reconstructed)]
    {
        assert!(r.resolver_is_requester, "{label}: receipt must preserve resolver_is_requester=true");
        assert_eq!(
            v.exit_code, 1,
            "{label}: post-checkpoint relay cancel must not launder self-approval: {v:?}"
        );
        assert_eq!(v.reason.as_deref(), Some("receipt_sod_violation"), "{label}: {v:?}");
    }
    assert_eq!(
        r_frozen.resolver_is_requester, r_reconstructed.resolver_is_requester,
        "frozen and reconstructed bundles must agree on resolver_is_requester"
    );
    assert_eq!(
        r_frozen.request_digest, r_reconstructed.request_digest,
        "frozen and reconstructed bundles must agree on request_digest"
    );
}

/// Historical pre-#2880 redacted approval (no `resolver_is_requester` and
/// `resolved_by: null` in the ledger) followed by a post-checkpoint withdrawal
/// by a different actor (#2884):
/// - Without a pre-withdrawal frozen snapshot, the historic resolver cannot be
///   proven from mutable `approvals.resolved_by`, so snapshot capture and
///   export fail closed (`UaError::Conflict`) for both self-approved and
///   legitimate approvals instead of laundering a violation or fabricating a
///   verdict.
/// - With a pre-withdrawal frozen snapshot, re-export after withdrawal stays
///   verifiable and preserves the exact checkpoint-time verdict.
#[test]
fn legacy_redacted_approval_fails_closed_after_withdrawal_and_keeps_frozen_truth() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let payload = json!({ "action": "acme-deploy-legacy" });
    let canon = ua_core::canonical::to_string(&payload);
    let digest = sha256_hex(canon.as_bytes());

    for (orig_resolver, expect_sod_violation, aid, cp_name) in [
        ("acme-requester", true, 58_i64, "cp-acme-legacy-self"),
        ("acme-approver", false, 61_i64, "cp-acme-legacy-ok"),
    ] {
        // 1. Reconstructed after withdrawal by a DIFFERENT actor (no prior
        //    frozen snapshot): must fail closed (`Conflict`), never trust
        //    mutable `approvals.resolved_by`.
        let (_d, db) = open_test_db();
        let cp = db
            .write(|tx| {
                tx.execute(
                    "INSERT INTO orgs (id, slug, display_name, created_at) \
                     VALUES ('acme', 'acme', 'Acme', '2026-11-20T00:00:00Z')",
                    [],
                )?;
                key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
                tx.execute(
                    "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, reason, resolved_by, \
                     resolved_transport, created_at, updated_at, resolved_at) \
                     VALUES (?1, 'acme', 'deploy_prod', ?2, 'acme-requester', 'approved', NULL, ?3, \
                     'ui', '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
                    rusqlite::params![aid, &canon, orig_resolver],
                )?;
                ledger::append(
                    tx,
                    EventInput::new(
                        "default",
                        "agent.approval.resolved",
                        json!({
                            "approval_id": aid,
                            "tool": "deploy_prod",
                            "decision": "approve",
                            "resolved_by": Value::Null,
                            "transport": "ui",
                            "payload_sha256": digest
                        }),
                    )
                    .by("system"),
                )?;
                let cp = write_hub_cp_at_head(tx, cp_name, &sk, FIXTURE_KEY_ID)?;
                // Different withdrawal actor rewrites the row and emits
                // `relay.cancelled`.
                tx.execute(
                    "UPDATE approvals SET status = 'revoked', resolved_by = 'acme-operator', \
                     resolved_at = '2099-01-01T00:00:00Z', updated_at = '2099-01-01T00:00:00Z' \
                     WHERE id = ?1",
                    [aid],
                )?;
                ledger::append(
                    tx,
                    EventInput::new(
                        "acme",
                        "relay.cancelled",
                        json!({
                            "draft_id": 2,
                            "approval_id": aid,
                            "approval_status": "revoked",
                            "target": "example/repo#2",
                            "previous_status": "pending_approval",
                            "transport": "ui"
                        }),
                    )
                    .by("acme-operator"),
                )?;
                Ok(cp)
            })
            .unwrap();

        let out = tempdir().unwrap();
        let export_err = db
            .read(|c| export_bundle(c, &out.path().join("reconstructed"), &export_opts(&cp)))
            .expect_err("reconstructing a withdrawn legacy redacted approval must fail closed");
        assert!(
            matches!(export_err, ua_core::UaError::Conflict { .. }),
            "expected Conflict when historic legacy resolver is unverifiable, got: {export_err:?}"
        );
        // Taking a snapshot still succeeds and records the approval as
        // indeterminate rather than blocking unrelated checkpoints/windows,
        // while exporting the affected window from that snapshot still fails closed.
        db.write(|tx| snapshot_checkpoint(tx, &cp, "2099-01-01T00:01:00Z")).unwrap();
        let snap = db.read(|c| ua_store::evidence_bundle::snapshot_load(c, &cp)).unwrap().unwrap();
        assert!(
            snap.self_resolved_indeterminate(aid),
            "post-withdrawal snapshot must record legacy approval {aid} as indeterminate"
        );
        assert!(
            !snap.self_resolved(aid),
            "indeterminate legacy approval {aid} must not fabricate self_resolved"
        );
        let frozen_affected_err = db
            .read(|c| export_bundle(c, &out.path().join("frozen-post-cancel"), &export_opts(&cp)))
            .expect_err("exporting an affected window from a post-withdrawal snapshot must fail closed");
        assert!(
            matches!(frozen_affected_err, ua_core::UaError::Conflict { .. }),
            "expected Conflict from affected window export, got: {frozen_affected_err:?}"
        );

        // 2. Frozen BEFORE the withdrawal: re-exporting after the different
        //    actor's withdrawal serves the frozen snapshot and preserves the
        //    exact pre-withdrawal verdict.
        let (_d2, db_frozen) = open_test_db();
        let cp_frozen = db_frozen
            .write(|tx| {
                tx.execute(
                    "INSERT INTO orgs (id, slug, display_name, created_at) \
                     VALUES ('acme', 'acme', 'Acme', '2026-11-20T00:00:00Z')",
                    [],
                )?;
                key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
                tx.execute(
                    "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, reason, resolved_by, \
                     resolved_transport, created_at, updated_at, resolved_at) \
                     VALUES (?1, 'acme', 'deploy_prod', ?2, 'acme-requester', 'approved', NULL, ?3, \
                     'ui', '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
                    rusqlite::params![aid, &canon, orig_resolver],
                )?;
                ledger::append(
                    tx,
                    EventInput::new(
                        "default",
                        "agent.approval.resolved",
                        json!({
                            "approval_id": aid,
                            "tool": "deploy_prod",
                            "decision": "approve",
                            "resolved_by": Value::Null,
                            "transport": "ui",
                            "payload_sha256": digest
                        }),
                    )
                    .by("system"),
                )?;
                let cp = write_hub_cp_at_head(tx, cp_name, &sk, FIXTURE_KEY_ID)?;
                snapshot_checkpoint(tx, &cp, "2026-11-20T00:06:00Z")?;
                tx.execute(
                    "UPDATE approvals SET status = 'revoked', resolved_by = 'acme-operator', \
                     resolved_at = '2099-01-01T00:00:00Z', updated_at = '2099-01-01T00:00:00Z' \
                     WHERE id = ?1",
                    [aid],
                )?;
                ledger::append(
                    tx,
                    EventInput::new(
                        "acme",
                        "relay.cancelled",
                        json!({
                            "draft_id": 2,
                            "approval_id": aid,
                            "approval_status": "revoked",
                            "target": "example/repo#2",
                            "previous_status": "pending_approval",
                            "transport": "ui"
                        }),
                    )
                    .by("acme-operator"),
                )?;
                Ok(cp)
            })
            .unwrap();

        let dir = out.path().join(format!("frozen-{aid}"));
        db_frozen.read(|c| export_bundle(c, &dir, &export_opts(&cp_frozen))).unwrap();
        sign_bundle_offline(&dir, &sk);
        let v = verify_bundle_dir(&dir, &trust).unwrap();
        if expect_sod_violation {
            assert_eq!(v.exit_code, 1, "frozen legacy self-approval must stay refused: {v:?}");
            assert_eq!(v.reason.as_deref(), Some("receipt_sod_violation"), "{v:?}");
        } else {
            assert!(v.ok, "frozen legacy legitimate approval must still verify: {v:?}");
        }
    }
    // 3. A post-checkpoint `agent.approval.resolved` event on a legacy redacted
    //    approval also invalidates the live row's `resolved_by` and must fail
    //    closed when reconstructing without a pre-existing frozen snapshot.
    let (_d3, db_later) = open_test_db();
    let cp_later = db_later
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, created_at) \
                 VALUES ('acme', 'acme', 'Acme', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, reason, resolved_by, \
                 resolved_transport, created_at, updated_at, resolved_at) \
                 VALUES (66, 'acme', 'deploy_prod', ?1, 'acme-requester', 'approved', NULL, 'acme-operator', \
                 'ui', '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
                [&canon],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.approval.resolved",
                    json!({
                        "approval_id": 66,
                        "tool": "deploy_prod",
                        "decision": "approve",
                        "resolved_by": Value::Null,
                        "transport": "ui",
                        "payload_sha256": digest
                    }),
                )
                .by("system"),
            )?;
            let cp = write_hub_cp_at_head(tx, "cp-acme-legacy-later-ev", &sk, FIXTURE_KEY_ID)?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.approval.resolved",
                    json!({
                        "approval_id": 66,
                        "tool": "deploy_prod",
                        "decision": "revoke",
                        "resolved_by": Value::Null,
                        "transport": "ui",
                        "payload_sha256": digest
                    }),
                )
                .by("system"),
            )?;
            Ok(cp)
        })
        .unwrap();
    let out = tempdir().unwrap();
    let later_err = db_later
        .read(|c| export_bundle(c, &out.path().join("later-ev"), &export_opts(&cp_later)))
        .expect_err("legacy redacted approval with post-checkpoint resolved event must fail closed");
    assert!(
        matches!(later_err, ua_core::UaError::Conflict { .. }),
        "expected Conflict when post-checkpoint resolved event supersedes live row, got: {later_err:?}"
    );
}

/// Positive control for #2884 (scope of indeterminate legacy decisions):
/// an older unprovable legacy redacted approval that was withdrawn before a
/// fresh checkpoint must NOT block creating/snapshotting that fresh checkpoint
/// or exporting a later incremental window that excludes the old decision,
/// while an export whose window includes the old decision still fails closed.
#[test]
fn indeterminate_legacy_approval_does_not_block_fresh_checkpoints_or_later_windows() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let old_canon = ua_core::canonical::to_string(&json!({ "action": "acme-legacy-old" }));
    let old_digest = sha256_hex(old_canon.as_bytes());
    let new_canon = ua_core::canonical::to_string(&json!({ "action": "acme-modern-new" }));
    let new_digest = sha256_hex(new_canon.as_bytes());

    let (_d, db) = open_test_db();
    let (cp_old, cp_fresh, old_head_seq) = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, created_at) \
                 VALUES ('acme', 'acme', 'Acme', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            // 1. Old legacy redacted approval (no `resolver_is_requester`,
            //    `resolved_by: null`), later withdrawn by a different actor.
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, reason, resolved_by, \
                 resolved_transport, created_at, updated_at, resolved_at) \
                 VALUES (67, 'acme', 'deploy_prod', ?1, 'acme-requester', 'approved', NULL, 'acme-requester', \
                 'ui', '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
                [&old_canon],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.approval.resolved",
                    json!({
                        "approval_id": 67,
                        "tool": "deploy_prod",
                        "decision": "approve",
                        "resolved_by": Value::Null,
                        "transport": "ui",
                        "payload_sha256": old_digest
                    }),
                )
                .by("system"),
            )?;
            // Withdraw approval 67 with a different actor so its historic
            // resolver is now unprovable.
            tx.execute(
                "UPDATE approvals SET status = 'revoked', resolved_by = 'acme-operator', \
                 resolved_at = '2026-11-21T00:00:00Z', updated_at = '2026-11-21T00:00:00Z' \
                 WHERE id = 67",
                [],
            )?;
            let cancel_ev = ledger::append(
                tx,
                EventInput::new(
                    "acme",
                    "relay.cancelled",
                    json!({
                        "draft_id": 7,
                        "approval_id": 67,
                        "approval_status": "revoked",
                        "target": "example/repo#7",
                        "previous_status": "pending_approval",
                        "transport": "ui"
                    }),
                )
                .by("acme-operator"),
            )?
            .expect("relay.cancelled appended");
            let cp_old = write_hub_cp_at_head(tx, "cp-old-boundary", &sk, FIXTURE_KEY_ID)?;

            // 2. Later modern legitimate approval in a subsequent window.
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, reason, resolved_by, \
                 resolved_transport, created_at, updated_at, resolved_at) \
                 VALUES (68, 'acme', 'deploy_prod', ?1, 'acme-requester', 'approved', NULL, 'acme-approver', \
                 'ui', '2026-11-22T00:04:00Z', '2026-11-22T00:05:00Z', '2026-11-22T00:05:00Z')",
                [&new_canon],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.approval.resolved",
                    json!({
                        "approval_id": 68,
                        "tool": "deploy_prod",
                        "decision": "approve",
                        "resolved_by": Value::Null,
                        "resolver_is_requester": false,
                        "transport": "ui",
                        "payload_sha256": new_digest
                    }),
                )
                .by("system"),
            )?;
            let cp_fresh = write_hub_cp_at_head(tx, "cp-fresh-later", &sk, FIXTURE_KEY_ID)?;
            Ok((cp_old, cp_fresh, cancel_ev.seq))
        })
        .unwrap();

    // Pinned earlier checkpoint so the verifier can verify the incremental window.
    let cp_old_rec = db.read(|c| ua_store::evidence::checkpoint_get(c, &cp_old)).unwrap().unwrap();
    let mut later_opts = export_opts(&cp_fresh);
    later_opts.from_seq = Some(old_head_seq);
    let mut later_trust = trust.clone();
    later_trust.pinned_hub =
        Some(PinnedHubHead { seq: cp_old_rec.seq.unwrap(), hash: cp_old_rec.hash.unwrap() });

    let out = tempdir().unwrap();

    // 1. Reconstructed export of the UNAFFECTED later window (excludes #67,
    //    includes only #68) succeeds, signs, and verifies cleanly.
    let dir_rec = out.path().join("later-reconstructed");
    let res_rec = db.read(|c| export_bundle(c, &dir_rec, &later_opts)).unwrap();
    sign_bundle_offline(&dir_rec, &sk);
    let v_rec = verify_bundle_dir(&dir_rec, &later_trust).unwrap();
    assert!(v_rec.ok, "unaffected later window (reconstructed) must verify: {v_rec:?}");
    assert!(!dir_rec.join("approvals/67.json").exists());
    assert!(dir_rec.join("approvals/68.json").exists());

    // 2. Taking a fresh snapshot for `cp_fresh` succeeds (recording #67 as
    //    indeterminate), and exporting the unaffected later window from the
    //    frozen snapshot matches the reconstructed export byte-for-byte.
    db.write(|tx| snapshot_checkpoint(tx, &cp_fresh, "2026-11-22T00:06:00Z")).unwrap();
    let snap = db.read(|c| ua_store::evidence_bundle::snapshot_load(c, &cp_fresh)).unwrap().unwrap();
    assert!(snap.self_resolved_indeterminate(67), "old withdrawn legacy approval 67 must be indeterminate");
    assert!(!snap.self_resolved(67));
    assert!(!snap.self_resolved_indeterminate(68));
    assert!(!snap.self_resolved(68));

    let dir_frz = out.path().join("later-frozen");
    let res_frz = db.read(|c| export_bundle(c, &dir_frz, &later_opts)).unwrap();
    sign_bundle_offline(&dir_frz, &sk);
    let v_frz = verify_bundle_dir(&dir_frz, &later_trust).unwrap();
    assert!(v_frz.ok, "unaffected later window (frozen) must verify: {v_frz:?}");
    assert_eq!(res_rec.manifest, res_frz.manifest, "unaffected later window frozen/reconstructed drift");
    assert_eq!(
        std::fs::read(dir_rec.join("approvals/68.json")).unwrap(),
        std::fs::read(dir_frz.join("approvals/68.json")).unwrap(),
        "unaffected later window receipt must match byte-for-byte"
    );

    // 3. Exporting the AFFECTED full window (includes #67) from `cp_fresh`
    //    still fails closed with Conflict.
    let affected_err = db
        .read(|c| export_bundle(c, &out.path().join("affected-full"), &export_opts(&cp_fresh)))
        .expect_err("export window that includes indeterminate approval 67 must fail closed");
    assert!(
        matches!(affected_err, ua_core::UaError::Conflict { .. }),
        "expected Conflict for affected window including #67, got: {affected_err:?}"
    );
}

/// Legacy controls for #2884:
/// 1. An unmutated legacy redacted cross-org approval (legitimate and
///    self-approved) still exports and verifies cleanly with signed
///    frozen/reconstructed agreement.
/// 2. A legacy in-clear default-org approval (no `resolver_is_requester`,
///    clear `resolved_by` in the ledger event) followed by a post-checkpoint
///    withdrawal by a different actor uses the immutable ledger label rather
///    than mutable `approvals.resolved_by`, so signed frozen and reconstructed
///    bundles agree for both legitimate and self-approved cases.
#[test]
fn legacy_controls_preserve_valid_and_in_clear_decisions_across_frozen_and_reconstructed() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let payload = json!({ "action": "legacy-control" });
    let canon = ua_core::canonical::to_string(&payload);
    let digest = sha256_hex(canon.as_bytes());

    // Control 1: valid unmutated legacy redacted cross-org approvals (both
    // legitimate and self-approved), comparing frozen vs reconstructed export.
    for (aid, orig_resolver, expect_sod) in
        [(62_i64, "acme-approver", false), (63_i64, "acme-requester", true)]
    {
        let (_d, db) = open_test_db();
        let cp = db
            .write(|tx| {
                tx.execute(
                    "INSERT INTO orgs (id, slug, display_name, created_at) \
                     VALUES ('acme', 'acme', 'Acme', '2026-11-20T00:00:00Z')",
                    [],
                )?;
                key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
                tx.execute(
                    "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, reason, resolved_by, \
                     resolved_transport, created_at, updated_at, resolved_at) \
                     VALUES (?1, 'acme', 'deploy_prod', ?2, 'acme-requester', 'approved', NULL, ?3, \
                     'ui', '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
                    rusqlite::params![aid, &canon, orig_resolver],
                )?;
                ledger::append(
                    tx,
                    EventInput::new(
                        "default",
                        "agent.approval.resolved",
                        json!({
                            "approval_id": aid,
                            "tool": "deploy_prod",
                            "decision": "approve",
                            "resolved_by": Value::Null,
                            "transport": "ui",
                            "payload_sha256": digest
                        }),
                    )
                    .by("system"),
                )?;
                write_hub_cp_at_head(tx, &format!("cp-legacy-valid-{aid}"), &sk, FIXTURE_KEY_ID)
            })
            .unwrap();

        let out = tempdir().unwrap();
        // Reconstructed (no stored snapshot yet)
        let dir_rec = out.path().join("reconstructed");
        let res_rec = db.read(|c| export_bundle(c, &dir_rec, &export_opts(&cp))).unwrap();
        sign_bundle_offline(&dir_rec, &sk);
        let v_rec = verify_bundle_dir(&dir_rec, &trust).unwrap();

        // Frozen (snapshot persisted, then exported)
        db.write(|tx| snapshot_checkpoint(tx, &cp, "2026-11-20T00:06:00Z")).unwrap();
        let dir_frz = out.path().join("frozen");
        let res_frz = db.read(|c| export_bundle(c, &dir_frz, &export_opts(&cp))).unwrap();
        sign_bundle_offline(&dir_frz, &sk);
        let v_frz = verify_bundle_dir(&dir_frz, &trust).unwrap();

        assert_eq!(
            res_rec.manifest, res_frz.manifest,
            "valid legacy control {aid}: frozen/reconstructed drift"
        );
        assert_eq!(
            std::fs::read(dir_rec.join(format!("approvals/{aid}.json"))).unwrap(),
            std::fs::read(dir_frz.join(format!("approvals/{aid}.json"))).unwrap(),
            "valid legacy control {aid}: receipt must match byte-for-byte"
        );
        for (mode, v) in [("reconstructed", &v_rec), ("frozen", &v_frz)] {
            if expect_sod {
                assert_eq!(v.exit_code, 1, "{mode} legacy self-approval must refuse: {v:?}");
                assert_eq!(v.reason.as_deref(), Some("receipt_sod_violation"), "{mode}: {v:?}");
            } else {
                assert!(v.ok, "{mode} valid legacy control must pass: {v:?}");
            }
        }
    }

    // Control 2: legacy in-clear default-org approvals (no
    // `resolver_is_requester`, clear `resolved_by` in the ledger) withdrawn
    // after the checkpoint by a DIFFERENT actor. Both frozen and reconstructed
    // exports use the immutable ledger label and agree.
    for (aid, orig_resolver, cancel_actor, expect_sod) in
        [(64_i64, "operator", "builder-1", false), (65_i64, "builder-1", "operator", true)]
    {
        let run_case = |freeze_before_cancel: bool| {
            let (_d, db) = open_test_db();
            let cp = db
                .write(|tx| {
                    key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
                    tx.execute(
                        "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, reason, \
                         resolved_by, resolved_transport, created_at, updated_at, resolved_at) \
                         VALUES (?1, 'default', 'deploy_prod', ?2, 'builder-1', 'approved', NULL, ?3, \
                         'ui', '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
                        rusqlite::params![aid, &canon, orig_resolver],
                    )?;
                    ledger::append(
                        tx,
                        EventInput::new(
                            "default",
                            "agent.approval.requested",
                            json!({
                                "approval_id": aid,
                                "tool": "deploy_prod",
                                "requested_by": "builder-1",
                                "payload_sha256": digest
                            }),
                        )
                        .by("builder-1"),
                    )?;
                    ledger::append(
                        tx,
                        EventInput::new(
                            "default",
                            "agent.approval.resolved",
                            json!({
                                "approval_id": aid,
                                "tool": "deploy_prod",
                                "decision": "approve",
                                "resolved_by": orig_resolver,
                                "transport": "ui",
                                "payload_sha256": digest
                            }),
                        )
                        .by(orig_resolver),
                    )?;
                    let cp =
                        write_hub_cp_at_head(tx, &format!("cp-legacy-clear-{aid}"), &sk, FIXTURE_KEY_ID)?;
                    if freeze_before_cancel {
                        snapshot_checkpoint(tx, &cp, "2026-11-20T00:06:00Z")?;
                    }
                    tx.execute(
                        "UPDATE approvals SET status = 'revoked', resolved_by = ?2, \
                         resolved_at = '2099-01-01T00:00:00Z', updated_at = '2099-01-01T00:00:00Z' \
                         WHERE id = ?1",
                        rusqlite::params![aid, cancel_actor],
                    )?;
                    ledger::append(
                        tx,
                        EventInput::new(
                            "default",
                            "relay.cancelled",
                            json!({
                                "draft_id": 3,
                                "approval_id": aid,
                                "approval_status": "revoked",
                                "target": "example/repo#3",
                                "previous_status": "pending_approval",
                                "transport": "ui"
                            }),
                        )
                        .by(cancel_actor),
                    )?;
                    Ok(cp)
                })
                .unwrap();

            if !freeze_before_cancel {
                db.write(|tx| snapshot_checkpoint(tx, &cp, "2099-01-01T00:01:00Z")).unwrap();
            }
            let snap = db.read(|c| ua_store::evidence_bundle::snapshot_load(c, &cp)).unwrap().unwrap();
            assert_eq!(snap.self_resolved(aid), expect_sod, "snapshot self_resolved mismatch for {aid}");

            let out = tempdir().unwrap();
            let dir = out.path().join("hub");
            db.read(|c| export_bundle(c, &dir, &export_opts(&cp))).unwrap();
            sign_bundle_offline(&dir, &sk);
            let v = verify_bundle_dir(&dir, &trust).unwrap();
            let receipt: ApprovalReceipt = read_json(&dir.join(format!("approvals/{aid}.json")));
            (v, receipt)
        };

        let (v_frz, r_frz) = run_case(true);
        let (v_rec, r_rec) = run_case(false);
        assert_eq!(r_frz.resolver_is_requester, expect_sod);
        assert_eq!(r_frz.resolver_is_requester, r_rec.resolver_is_requester);
        assert_eq!(r_frz.resolver.label, r_rec.resolver.label);
        for (mode, v) in [("frozen", &v_frz), ("reconstructed", &v_rec)] {
            if expect_sod {
                assert_eq!(v.exit_code, 1, "{mode} legacy in-clear self-approval must refuse: {v:?}");
                assert_eq!(v.reason.as_deref(), Some("receipt_sod_violation"), "{mode}: {v:?}");
            } else {
                assert!(v.ok, "{mode} legacy in-clear legitimate approval must verify: {v:?}");
            }
        }
    }
}

/// Cutting the `agent.approval.resolved` event scan by `seq` (not timestamp)
/// prevents a post-checkpoint resolved event that shares the checkpoint's
/// `created_at` from overwriting the checkpoint-time `resolver_is_requester`
/// fact (#2884).
#[test]
fn post_checkpoint_same_timestamp_resolved_event_cannot_overwrite_sod_fact() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let payload = json!({ "action": "acme-deploy-seq" });
    let canon = ua_core::canonical::to_string(&payload);
    let digest = sha256_hex(canon.as_bytes());

    let cp = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, created_at) \
                 VALUES ('acme', 'acme', 'Acme', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, reason, resolved_by, \
                 resolved_transport, created_at, updated_at, resolved_at) \
                 VALUES (59, 'acme', 'deploy_prod', ?1, 'acme-requester', 'approved', NULL, 'acme-requester', \
                 'ui', '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
                [&canon],
            )?;
            let ev1 = ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.approval.resolved",
                    json!({
                        "approval_id": 59,
                        "tool": "deploy_prod",
                        "decision": "approve",
                        "resolved_by": Value::Null,
                        "resolver_is_requester": true,
                        "transport": "ui",
                        "payload_sha256": digest
                    }),
                )
                .by("system"),
            )?
            .expect("ev1 appended");
            let cp = write_hub_cp_at_head(tx, "cp-acme-seq-cut", &sk, FIXTURE_KEY_ID)?;
            // A post-checkpoint resolved event at `seq > cp.seq` carrying the
            // exact same `created_at` as `ev1` (which is `cutoff_ts`): cutting
            // by timestamp would wrongly let this post-checkpoint event clear
            // `resolver_is_requester`, while cutting by `seq` excludes it.
            let payload2 = json!({
                "approval_id": 59,
                "tool": "deploy_prod",
                "decision": "revoke",
                "resolved_by": Value::Null,
                "resolver_is_requester": false,
                "transport": "ui",
                "payload_sha256": digest
            })
            .to_string();
            let ulid2 = "01JZZZZZZZZZZZZZZZZZZZZZ99";
            let eh2 = ledger::compute_entry_hash_v2(
                ev1.entry_hash.as_deref(),
                ulid2,
                "agent.approval.resolved",
                &payload2,
                Some("system"),
                None,
                None,
                &ev1.created_at,
                None,
                "default",
            );
            tx.execute(
                "INSERT INTO event_log (ulid, channel, payload, originator, created_at, prev_hash, entry_hash, org_id, hash_v) \
                 VALUES (?1, 'agent.approval.resolved', ?2, 'system', ?3, ?4, ?5, 'default', 2)",
                rusqlite::params![ulid2, payload2, ev1.created_at, ev1.entry_hash, eh2],
            )?;
            Ok(cp)
        })
        .unwrap();

    db.write(|tx| snapshot_checkpoint(tx, &cp, "2099-01-01T00:01:00Z")).unwrap();
    let snap = db.read(|c| ua_store::evidence_bundle::snapshot_load(c, &cp)).unwrap().unwrap();
    assert!(snap.self_resolved(59), "event after cp.seq must not overwrite checkpointed self-resolution");

    let out = tempdir().unwrap();
    let dir = out.path().join("hub");
    db.read(|c| export_bundle(c, &dir, &export_opts(&cp))).unwrap();
    sign_bundle_offline(&dir, &sk);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert_eq!(v.exit_code, 1, "post-checkpoint event must not clear checkpointed SoD violation: {v:?}");
    assert_eq!(v.reason.as_deref(), Some("receipt_sod_violation"), "{v:?}");
}

/// Control for #2884: a legitimate (non-self) cross-org approval followed by a
/// post-checkpoint relay cancel stays in `approval_facts`, stays out of
/// `self_resolved_approval_ids`, passes verification, and agrees across signed
/// frozen and reconstructed exports.
#[test]
fn post_checkpoint_relay_cancel_preserves_legitimate_approval_facts() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let payload = json!({ "action": "acme-deploy-ok" });
    let canon = ua_core::canonical::to_string(&payload);
    let digest = sha256_hex(canon.as_bytes());

    let run_case = |freeze_before_cancel: bool| {
        let (_d, db) = open_test_db();
        let cp = db
            .write(|tx| {
                tx.execute(
                    "INSERT INTO orgs (id, slug, display_name, created_at) \
                     VALUES ('acme', 'acme', 'Acme', '2026-11-20T00:00:00Z')",
                    [],
                )?;
                key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
                tx.execute(
                    "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, reason, resolved_by, \
                     resolved_transport, created_at, updated_at, resolved_at) \
                     VALUES (60, 'acme', 'deploy_prod', ?1, 'acme-requester', 'approved', NULL, 'acme-approver', \
                     'ui', '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
                    [&canon],
                )?;
                ledger::append(
                    tx,
                    EventInput::new(
                        "default",
                        "agent.approval.resolved",
                        json!({
                            "approval_id": 60,
                            "tool": "deploy_prod",
                            "decision": "approve",
                            "resolved_by": Value::Null,
                            "resolver_is_requester": false,
                            "transport": "ui",
                            "payload_sha256": digest
                        }),
                    )
                    .by("system"),
                )?;
                let cp = write_hub_cp_at_head(tx, "cp-acme-ok-cancel", &sk, FIXTURE_KEY_ID)?;
                if freeze_before_cancel {
                    snapshot_checkpoint(tx, &cp, "2026-11-20T00:06:00Z")?;
                }
                tx.execute(
                    "UPDATE approvals SET status = 'revoked', resolved_by = 'acme-requester', \
                     resolved_at = '2099-01-01T00:00:00Z', updated_at = '2099-01-01T00:00:00Z' \
                     WHERE id = 60",
                    [],
                )?;
                ledger::append(
                    tx,
                    EventInput::new(
                        "acme",
                        "relay.cancelled",
                        json!({
                            "draft_id": 4,
                            "approval_id": 60,
                            "approval_status": "revoked",
                            "target": "example/repo#4",
                            "previous_status": "pending_approval",
                            "transport": "ui"
                        }),
                    )
                    .by("acme-requester"),
                )?;
                Ok(cp)
            })
            .unwrap();

        if !freeze_before_cancel {
            db.write(|tx| snapshot_checkpoint(tx, &cp, "2099-01-01T00:01:00Z")).unwrap();
        }
        let snap = db.read(|c| ua_store::evidence_bundle::snapshot_load(c, &cp)).unwrap().unwrap();
        assert!(
            snap.approval_facts.contains_key(&60),
            "approval_facts must retain legitimate checkpointed approval after post-checkpoint relay cancel"
        );
        assert!(!snap.self_resolved(60), "legitimate approval must not become self-resolved");

        let out = tempdir().unwrap();
        let dir = out.path().join("hub");
        db.read(|c| export_bundle(c, &dir, &export_opts(&cp))).unwrap();
        sign_bundle_offline(&dir, &sk);
        let v = verify_bundle_dir(&dir, &trust).unwrap();
        let receipt: ApprovalReceipt = read_json(&dir.join("approvals/60.json"));
        (v, receipt)
    };

    let (v_frz, r_frz) = run_case(true);
    let (v_rec, r_rec) = run_case(false);
    assert!(v_frz.ok, "frozen legitimate approval must still verify: {v_frz:?}");
    assert!(v_rec.ok, "reconstructed legitimate approval must still verify: {v_rec:?}");
    assert!(!r_frz.resolver_is_requester);
    assert_eq!(r_frz.resolver_is_requester, r_rec.resolver_is_requester);
    assert_eq!(r_frz.request_digest, r_rec.request_digest);
}

/// Slice I7e: an event the ledger stamps with its caller's `actor` exports in
/// clear and verifies; an event another organization's caller wrote to the
/// default ledger carries `actor: null` (never that organization's id) and
/// still exports. Without `actor` in the channel's rule, both rows would be
/// withheld as `unlisted_payload`.
#[tokio::test]
async fn stamped_actors_export_in_clear_and_verify() {
    use ua_core::identity::Transport;
    use ua_core::{ActorKind, Caller, PrincipalKind, Profile};
    use ua_store::ledger::LedgerActor;

    const AGENT_ID: &str = "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b";
    const OTHER_ID: &str = "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5c";
    let bound = |org: &str, label: &str, id: &str| Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Http,
        org_id: org.into(),
        principal_kind: Some(PrincipalKind::Agent),
        principal_id: Some(id.into()),
        oauth: None,
    };
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    db.write(|tx| key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)).unwrap();
    for (who, task) in
        [(bound("default", "builder-1", AGENT_ID), 1), (bound("org-b", "builder-b", OTHER_ID), 2)]
    {
        let label = who.label.clone();
        let db2 = db.clone();
        ledger::scope_actor(LedgerActor::of(&who), async move {
            db2.write_async(move |tx| {
                ledger::append(
                    tx,
                    EventInput::new("default", "agent.task.completed", json!({ "task_id": task })).by(label),
                )
            })
            .await
        })
        .await
        .unwrap();
    }
    let cp = db.write(|tx| write_hub_cp_at_head(tx, "cp-actor", &sk, FIXTURE_KEY_ID)).unwrap();
    let out = tempdir().unwrap();
    let dir = out.path().join("actor");
    export_signed(&db, &cp, &dir, &sk);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    let done: Vec<BundleLedgerEvent> =
        read_events(&dir).into_iter().filter(|e| e.channel == "agent.task.completed").collect();
    assert_eq!(done.len(), 2);
    for e in &done {
        assert!(!e.redacted, "a stamped row is not withheld: {e:?}");
    }
    let p0: Value = serde_json::from_str(&done[0].payload).unwrap();
    let p1: Value = serde_json::from_str(&done[1].payload).unwrap();
    assert_eq!(p0["actor"], json!({ "org_id": "default", "kind": "agent", "id": AGENT_ID }));
    assert_eq!(p1["actor"], Value::Null);
    let all = std::fs::read_to_string(dir.join("ledger/events.jsonl")).unwrap();
    assert!(!all.contains(OTHER_ID), "another organization's id never reaches the default ledger");
}

/// Slice I7e fix round: the stamping boundary is a hash-chained ledger row
/// (`identity.actor.stamped_from`), so a hub bundle carries it in clear and
/// its chain verifies. The `ledger_meta` copy is not in the bundle at all.
#[tokio::test]
async fn the_stamping_boundary_marker_survives_export_and_verify() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    db.write(|tx| key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)).unwrap();
    db.write(|tx| {
        ledger::append(
            tx,
            EventInput::new("default", "agent.task.completed", json!({ "task_id": 1 })).by("builder-1"),
        )
    })
    .unwrap();
    let from = db.read(ledger::actor_from_seq).unwrap().expect("the first append marked the boundary");
    let cp = db.write(|tx| write_hub_cp_at_head(tx, "cp-marker", &sk, FIXTURE_KEY_ID)).unwrap();
    let out = tempdir().unwrap();
    let dir = out.path().join("marker");
    export_signed(&db, &cp, &dir, &sk);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    let markers: Vec<BundleLedgerEvent> =
        read_events(&dir).into_iter().filter(|e| e.channel == ledger::ACTOR_MARKER_CHANNEL).collect();
    assert_eq!(markers.len(), 1, "exactly one boundary, exported in clear");
    let m = &markers[0];
    assert!(!m.redacted, "the boundary is not withheld: {m:?}");
    assert_eq!(m.originator.as_deref(), Some("system"));
    assert!(m.entry_hash.is_some() && m.seq.is_some_and(|s| s > from));
    let p: Value = serde_json::from_str(&m.payload).unwrap();
    assert_eq!(p, json!({ "from_seq": from }), "the boundary itself is never stamped");
}

/// Regression for #2903 (case 1: inclusive `seq == cutoff_seq` pre-cutoff
/// approval survives post-checkpoint relay cancel). Approval 70's
/// `agent.approval.resolved` event is the checkpoint head (`seq == cutoff_seq`);
/// a post-checkpoint `relay::cancel` rewrites `approvals.resolved_at` to 2099
/// without writing a resolved event. Both frozen and reconstructed org bundles
/// must retain approval 70's ledger seq + timestamp in
/// `withheld_approval_stamps` and count 1 in `withheld.json`. Restoring
/// pre-#2903 row-only filtering or changing `seq <= max_seq` to `seq < max_seq`
/// both fail this test (count drops to 0).
#[test]
fn post_checkpoint_relay_cancel_preserves_org_withheld_approval_stamps() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let canon = ua_core::canonical::to_string(&json!({ "action": "acme-deploy-stamps" }));
    let digest = sha256_hex(canon.as_bytes());

    let run_case = |freeze_before_cancel: bool| {
        let (_d, db) = open_test_db();
        let (org_cp, head_ev) = db
            .write(|tx| {
                tx.execute(
                    "INSERT INTO orgs (id, slug, display_name, created_at) \
                     VALUES ('acme', 'acme', 'Acme', '2026-11-20T00:00:00Z')",
                    [],
                )?;
                key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
                tx.execute(
                    "INSERT INTO tasks (id, org_id, title, created_at) \
                     VALUES (170, 'acme', 't', '2026-11-20T00:02:00Z')",
                    [],
                )?;
                // Approval 70 alone: resolved via `agent.approval.resolved` at
                // the inclusive checkpoint head (`seq == cutoff_seq`).
                tx.execute(
                    "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, \
                     resolved_transport, created_at, updated_at, resolved_at) \
                     VALUES (70, 'acme', 'deploy_prod', ?1, 'acme-bot', 'approved', 'acme-human', 'ui', \
                     '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
                    [&canon],
                )?;
                ledger::append(
                    tx,
                    EventInput::new("acme", "agent.task.completed", json!({ "task_id": 170 })).by("acme-bot"),
                )?;
                let ev_resolved = ledger::append(
                    tx,
                    EventInput::new(
                        "default",
                        "agent.approval.resolved",
                        json!({
                            "approval_id": 70,
                            "tool": "deploy_prod",
                            "decision": "approve",
                            "resolved_by": Value::Null,
                            "resolver_is_requester": false,
                            "transport": "ui",
                            "payload_sha256": digest
                        }),
                    )
                    .by("system"),
                )?
                .expect("resolved event appended");
                let sum = compute_org_window_checkpoint(
                    tx,
                    "acme",
                    "2026-11-01T00:00:00Z",
                    "2099-12-31T23:59:59Z",
                    None,
                )?;
                let cp = Checkpoint {
                    checkpoint_id: "cp-acme-stamps-70".into(),
                    class: CheckpointClass::Org,
                    org_id: Some("acme".into()),
                    seq: None,
                    hash: None,
                    window: Some(sum.window),
                    global_from_hash: Some(sum.global_from_hash),
                    global_head_hash: Some(sum.global_head_hash),
                    org_row_count: Some(sum.org_row_count),
                    org_chain_hash: Some(sum.org_chain_hash),
                    key_id: FIXTURE_KEY_ID.into(),
                    signed_at: "2026-11-25T12:00:00Z".into(),
                };
                let d = checkpoint_write(tx, &cp, "2026-11-25T12:00:00Z")?;
                checkpoint_attach(tx, &cp.checkpoint_id, &sign_hex_digest(&sk, &d))?;
                if freeze_before_cancel {
                    snapshot_checkpoint(tx, &cp.checkpoint_id, "2026-11-25T12:01:00Z")?;
                }
                Ok((cp.checkpoint_id, ev_resolved))
            })
            .unwrap();

        // Post-checkpoint relay cancel rewrites approval 70's `resolved_at` past `cutoff_ts`.
        db.write(|tx| {
            tx.execute(
                "UPDATE approvals SET status = 'revoked', resolved_by = 'acme-bot', \
                 resolved_at = '2099-01-01T00:00:00Z', updated_at = '2099-01-01T00:00:00Z' \
                 WHERE id = 70",
                [],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "acme",
                    "relay.cancelled",
                    json!({
                        "draft_id": 7,
                        "approval_id": 70,
                        "approval_status": "revoked",
                        "target": "example/repo#7",
                        "previous_status": "pending_approval",
                        "transport": "ui"
                    }),
                )
                .by("acme-bot"),
            )?;
            Ok(())
        })
        .unwrap();

        let out = tempdir().unwrap();
        let dir = out.path().join("org");
        export_signed(&db, &org_cp, &dir, &sk);
        let v = verify_bundle_dir(&dir, &trust).unwrap();
        assert!(v.ok, "org bundle (freeze_before_cancel={freeze_before_cancel}) must verify: {v:?}");
        let raw = std::fs::read(dir.join("withheld.json")).unwrap();
        let report: WithheldReport = serde_json::from_slice(&raw).unwrap();

        if !freeze_before_cancel {
            db.write(|tx| snapshot_checkpoint(tx, &org_cp, "2099-01-01T00:01:00Z")).unwrap();
        }
        let snap = db.read(|c| ua_store::evidence_bundle::snapshot_load(c, &org_cp)).unwrap().unwrap();
        let expected_stamp = ua_store::evidence_bundle::snapshot::SnapshotApprovalStamp {
            seq: Some(head_ev.seq),
            created_at: ua_store::evidence_bundle::normalize_ts_utc(&head_ev.created_at),
        };
        assert_eq!(
            snap.withheld_approval_stamps,
            vec![expected_stamp],
            "snapshot stamps (freeze_before_cancel={freeze_before_cancel}) must carry approval 70's immutable event seq and timestamp"
        );
        assert_eq!(
            snap.withheld_rows.get(CLASS_APPROVALS_IN_DEFAULT_LEDGER),
            None,
            "new v3 snapshots store approval stamps in withheld_approval_stamps, not duplicated in withheld_rows"
        );
        (report, raw)
    };

    let (w_frozen, raw_frozen) = run_case(true);
    let (w_reconstructed, raw_reconstructed) = run_case(false);
    assert_eq!(
        w_frozen.classes.get(CLASS_APPROVALS_IN_DEFAULT_LEDGER),
        Some(&1),
        "frozen org bundle must count approval 70: {w_frozen:?}"
    );
    assert_eq!(
        w_reconstructed.classes.get(CLASS_APPROVALS_IN_DEFAULT_LEDGER),
        Some(&1),
        "reconstructed org bundle must retain approval 70 after post-checkpoint relay cancel: {w_reconstructed:?}"
    );
    assert_eq!(
        raw_frozen, raw_reconstructed,
        "frozen and reconstructed withheld.json must match byte-for-byte"
    );
}

/// Regression for #2903 (case 2: post-checkpoint approval sharing `cutoff_ts`
/// is excluded). Approval 72 is resolved strictly after `cutoff_seq` with the
/// exact same `created_at` and `approvals.resolved_at` as the checkpoint head.
/// Pre-#2903 row-timestamp filtering wrongly counted it; seq-bounded filtering
/// excludes it from both `snapshot.withheld_rows` and `withheld.json`.
#[test]
fn post_checkpoint_same_timestamp_approval_is_excluded_from_org_withheld_stamps() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let canon = ua_core::canonical::to_string(&json!({ "action": "acme-deploy-post-seq" }));
    let digest = sha256_hex(canon.as_bytes());
    let (_d, db) = open_test_db();

    let (org_cp, head_ev) = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, created_at) \
                 VALUES ('acme', 'acme', 'Acme', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            tx.execute(
                "INSERT INTO tasks (id, org_id, title, created_at) \
                 VALUES (172, 'acme', 't', '2026-11-20T00:02:00Z')",
                [],
            )?;
            let ev_head = ledger::append(
                tx,
                EventInput::new("acme", "agent.task.completed", json!({ "task_id": 172 })).by("acme-bot"),
            )?
            .expect("head event appended");
            let sum = compute_org_window_checkpoint(
                tx,
                "acme",
                "2026-11-01T00:00:00Z",
                "2099-12-31T23:59:59Z",
                None,
            )?;
            let cp = Checkpoint {
                checkpoint_id: "cp-acme-stamps-72".into(),
                class: CheckpointClass::Org,
                org_id: Some("acme".into()),
                seq: None,
                hash: None,
                window: Some(sum.window),
                global_from_hash: Some(sum.global_from_hash),
                global_head_hash: Some(sum.global_head_hash),
                org_row_count: Some(sum.org_row_count),
                org_chain_hash: Some(sum.org_chain_hash),
                key_id: FIXTURE_KEY_ID.into(),
                signed_at: "2026-11-25T12:00:00Z".into(),
            };
            let d = checkpoint_write(tx, &cp, "2026-11-25T12:00:00Z")?;
            checkpoint_attach(tx, &cp.checkpoint_id, &sign_hex_digest(&sk, &d))?;
            Ok((cp.checkpoint_id, ev_head))
        })
        .unwrap();

    // Post-checkpoint approval 72 shares `head_ev.created_at` (`cutoff_ts`),
    // but its `agent.approval.resolved` event has `seq > cutoff_seq`.
    db.write(|tx| {
        tx.execute(
            "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, \
             resolved_transport, created_at, updated_at, resolved_at) \
             VALUES (72, 'acme', 'deploy_prod', ?1, 'acme-bot', 'approved', 'acme-human', 'ui', \
             '2026-11-20T00:04:00Z', ?2, ?2)",
            rusqlite::params![&canon, &head_ev.created_at],
        )?;
        let payload72 = json!({
            "approval_id": 72,
            "tool": "deploy_prod",
            "decision": "approve",
            "resolved_by": Value::Null,
            "resolver_is_requester": false,
            "transport": "ui",
            "payload_sha256": digest
        })
        .to_string();
        let ulid72 = "01JZZZZZZZZZZZZZZZZZZZZZ72";
        let eh72 = ledger::compute_entry_hash_v2(
            head_ev.entry_hash.as_deref(),
            ulid72,
            "agent.approval.resolved",
            &payload72,
            Some("system"),
            None,
            None,
            &head_ev.created_at,
            None,
            "default",
        );
        tx.execute(
            "INSERT INTO event_log (ulid, channel, payload, originator, created_at, prev_hash, entry_hash, org_id, hash_v) \
             VALUES (?1, 'agent.approval.resolved', ?2, 'system', ?3, ?4, ?5, 'default', 2)",
            rusqlite::params![ulid72, payload72, head_ev.created_at, head_ev.entry_hash, eh72],
        )?;
        Ok(())
    })
    .unwrap();

    let out = tempdir().unwrap();
    let dir = out.path().join("org");
    export_signed(&db, &org_cp, &dir, &sk);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "org bundle must verify: {v:?}");
    let report: WithheldReport = read_json(&dir.join("withheld.json"));
    assert_eq!(
        report.classes.get(CLASS_APPROVALS_IN_DEFAULT_LEDGER),
        None,
        "post-checkpoint same-timestamp approval 72 must not appear in withheld.json: {report:?}"
    );

    db.write(|tx| snapshot_checkpoint(tx, &org_cp, "2099-01-01T00:01:00Z")).unwrap();
    let snap = db.read(|c| ua_store::evidence_bundle::snapshot_load(c, &org_cp)).unwrap().unwrap();
    assert!(
        snap.withheld_approval_stamps.is_empty(),
        "post-checkpoint same-timestamp approval 72 must not appear in snapshot stamps: {:?}",
        snap.withheld_approval_stamps
    );
    assert_eq!(
        snap.withheld_rows.get(CLASS_APPROVALS_IN_DEFAULT_LEDGER),
        None,
        "post-checkpoint same-timestamp approval 72 must not appear in withheld_rows: {:?}",
        snap.withheld_rows
    );
}

/// Regression for #2903 (case 3: legacy rows without an `agent.approval.resolved`
/// event still fall back to `approvals.resolved_at <= cutoff_ts`).
#[test]
fn legacy_resolved_approval_without_event_falls_back_to_resolved_at_for_org_withheld_stamps() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let canon = ua_core::canonical::to_string(&json!({ "action": "acme-deploy-legacy" }));
    let (_d, db) = open_test_db();

    let org_cp = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, created_at) \
                 VALUES ('acme', 'acme', 'Acme', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            tx.execute(
                "INSERT INTO tasks (id, org_id, title, created_at) \
                 VALUES (171, 'acme', 't', '2026-11-20T00:02:00Z')",
                [],
            )?;
            // Approval 71: legacy row with resolved_at <= cutoff_ts and no event (included).
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, \
                 resolved_transport, created_at, updated_at, resolved_at) \
                 VALUES (71, 'acme', 'deploy_prod', ?1, 'acme-bot', 'approved', 'acme-human', 'ui', \
                 '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
                [&canon],
            )?;
            // Approval 73: legacy row with resolved_at > cutoff_ts and no event (excluded).
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, \
                 resolved_transport, created_at, updated_at, resolved_at) \
                 VALUES (73, 'acme', 'deploy_prod', ?1, 'acme-bot', 'approved', 'acme-human', 'ui', \
                 '2026-11-20T00:04:00Z', '2099-01-01T00:00:00Z', '2099-01-01T00:00:00Z')",
                [&canon],
            )?;
            ledger::append(
                tx,
                EventInput::new("acme", "agent.task.completed", json!({ "task_id": 171 })).by("acme-bot"),
            )?;
            let sum = compute_org_window_checkpoint(
                tx,
                "acme",
                "2026-11-01T00:00:00Z",
                "2099-12-31T23:59:59Z",
                None,
            )?;
            let cp = Checkpoint {
                checkpoint_id: "cp-acme-stamps-71".into(),
                class: CheckpointClass::Org,
                org_id: Some("acme".into()),
                seq: None,
                hash: None,
                window: Some(sum.window),
                global_from_hash: Some(sum.global_from_hash),
                global_head_hash: Some(sum.global_head_hash),
                org_row_count: Some(sum.org_row_count),
                org_chain_hash: Some(sum.org_chain_hash),
                key_id: FIXTURE_KEY_ID.into(),
                signed_at: "2026-11-25T12:00:00Z".into(),
            };
            let d = checkpoint_write(tx, &cp, "2026-11-25T12:00:00Z")?;
            checkpoint_attach(tx, &cp.checkpoint_id, &sign_hex_digest(&sk, &d))?;
            Ok(cp.checkpoint_id)
        })
        .unwrap();

    let out = tempdir().unwrap();
    let dir = out.path().join("org");
    export_signed(&db, &org_cp, &dir, &sk);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "org bundle must verify: {v:?}");
    let report: WithheldReport = read_json(&dir.join("withheld.json"));
    assert_eq!(
        report.classes.get(CLASS_APPROVALS_IN_DEFAULT_LEDGER),
        Some(&1),
        "legacy approval 71 (and not future approval 73) must be counted: {report:?}"
    );

    db.write(|tx| snapshot_checkpoint(tx, &org_cp, "2026-11-25T12:01:00Z")).unwrap();
    let snap = db.read(|c| ua_store::evidence_bundle::snapshot_load(c, &org_cp)).unwrap().unwrap();
    assert_eq!(
        snap.withheld_approval_stamps,
        vec![ua_store::evidence_bundle::snapshot::SnapshotApprovalStamp {
            seq: None,
            created_at: ua_store::evidence_bundle::normalize_ts_utc("2026-11-20T00:05:00Z"),
        }],
        "legacy fallback must preserve normalized resolved_at timestamp with seq=None"
    );
}

/// Regression for #2913: in an incremental org export chained from `cp1` to
/// `cp2`, an approval resolved strictly after `cp1`'s head seq (`seq > start_seq`)
/// that shares `cp1`'s head timestamp must be counted in `cp2` (not dropped from
/// both bundles), while an approval at `seq == start_seq` with the same
/// timestamp must stay counted only in `cp1` (not double-counted in `cp2`).
#[test]
fn incremental_org_bundle_uses_seq_lower_bound_for_withheld_approval_stamps_on_timestamp_tie() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let canon = ua_core::canonical::to_string(&json!({ "action": "acme-deploy-tie" }));
    let digest = sha256_hex(canon.as_bytes());
    let shared_ts = "2026-11-20T00:05:00Z";
    let later_ts = "2026-11-20T00:06:00Z";

    let run_case = |freeze_snapshots: bool| {
        let (_d, db) = open_test_db();
        let (cp1_id, cp2_id, cp1_pin, seq_80, seq_81) = db
            .write(|tx| {
                tx.execute(
                    "INSERT INTO orgs (id, slug, display_name, created_at) \
                     VALUES ('acme', 'acme', 'Acme', '2026-11-20T00:00:00Z')",
                    [],
                )?;
                key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
                tx.execute(
                    "INSERT INTO tasks (id, org_id, title, created_at) \
                     VALUES (180, 'acme', 't1', '2026-11-20T00:02:00Z'), \
                            (181, 'acme', 't2', '2026-11-20T00:02:00Z')",
                    [],
                )?;
                tx.execute(
                    "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, \
                     resolved_transport, created_at, updated_at, resolved_at) \
                     VALUES (80, 'acme', 'deploy_prod', ?1, 'acme-bot', 'approved', 'acme-human', 'ui', \
                             '2026-11-20T00:04:00Z', ?2, ?2), \
                            (81, 'acme', 'deploy_prod', ?1, 'acme-bot', 'pending', NULL, NULL, \
                             '2026-11-20T00:04:00Z', '2026-11-20T00:04:00Z', NULL)",
                    rusqlite::params![&canon, shared_ts],
                )?;

                // Append a first acme event, then approval 80 resolved at `shared_ts`
                // (this row becomes `cp1`'s global head).
                let ev_t1 = ledger::append(
                    tx,
                    EventInput::new("acme", "agent.task.completed", json!({ "task_id": 180 })).by("acme-bot"),
                )?
                .expect("t1 event appended");
                let payload80 = json!({
                    "approval_id": 80,
                    "tool": "deploy_prod",
                    "decision": "approve",
                    "resolved_by": Value::Null,
                    "resolver_is_requester": false,
                    "transport": "ui",
                    "payload_sha256": digest
                })
                .to_string();
                let ulid80 = "01JZZZZZZZZZZZZZZZZZZZZZ80";
                let eh80 = ledger::compute_entry_hash_v2(
                    ev_t1.entry_hash.as_deref(),
                    ulid80,
                    "agent.approval.resolved",
                    &payload80,
                    Some("system"),
                    None,
                    None,
                    shared_ts,
                    None,
                    "default",
                );
                tx.execute(
                    "INSERT INTO event_log (ulid, channel, payload, originator, created_at, prev_hash, entry_hash, org_id, hash_v) \
                     VALUES (?1, 'agent.approval.resolved', ?2, 'system', ?3, ?4, ?5, 'default', 2)",
                    rusqlite::params![ulid80, payload80, shared_ts, ev_t1.entry_hash, eh80],
                )?;
                let seq_80 = tx.last_insert_rowid();

                let sum1 = compute_org_window_checkpoint(
                    tx,
                    "acme",
                    "2026-11-01T00:00:00Z",
                    "2099-12-31T23:59:59Z",
                    None,
                )?;
                let cp1_pin = PinnedOrgHead {
                    org_id: "acme".into(),
                    global_head_hash: sum1.global_head_hash.clone(),
                    org_row_count: sum1.org_row_count,
                    org_chain_hash: sum1.org_chain_hash.clone(),
                };
                let cp1 = Checkpoint {
                    checkpoint_id: "cp-acme-inc-1".into(),
                    class: CheckpointClass::Org,
                    org_id: Some("acme".into()),
                    seq: None,
                    hash: None,
                    window: Some(sum1.window),
                    global_from_hash: Some(sum1.global_from_hash),
                    global_head_hash: Some(sum1.global_head_hash.clone()),
                    org_row_count: Some(sum1.org_row_count),
                    org_chain_hash: Some(sum1.org_chain_hash),
                    key_id: FIXTURE_KEY_ID.into(),
                    signed_at: "2026-11-25T12:00:00Z".into(),
                };
                let d1 = checkpoint_write(tx, &cp1, "2026-11-25T12:00:00Z")?;
                checkpoint_attach(tx, &cp1.checkpoint_id, &sign_hex_digest(&sk, &d1))?;
                if freeze_snapshots {
                    snapshot_checkpoint(tx, &cp1.checkpoint_id, "2026-11-25T12:01:00Z")?;
                }

                // Immediately after `cp1`'s head (`seq_81 == seq_80 + 1`), resolve
                // approval 81 at the EXACT SAME timestamp `shared_ts`.
                tx.execute(
                    "UPDATE approvals SET status = 'approved', resolved_by = 'acme-human', \
                     resolved_transport = 'ui', updated_at = ?1, resolved_at = ?1 WHERE id = 81",
                    [shared_ts],
                )?;
                let payload81 = json!({
                    "approval_id": 81,
                    "tool": "deploy_prod",
                    "decision": "approve",
                    "resolved_by": Value::Null,
                    "resolver_is_requester": false,
                    "transport": "ui",
                    "payload_sha256": digest
                })
                .to_string();
                let ulid81 = "01JZZZZZZZZZZZZZZZZZZZZZ81";
                let eh81 = ledger::compute_entry_hash_v2(
                    Some(&eh80),
                    ulid81,
                    "agent.approval.resolved",
                    &payload81,
                    Some("system"),
                    None,
                    None,
                    shared_ts,
                    None,
                    "default",
                );
                tx.execute(
                    "INSERT INTO event_log (ulid, channel, payload, originator, created_at, prev_hash, entry_hash, org_id, hash_v) \
                     VALUES (?1, 'agent.approval.resolved', ?2, 'system', ?3, ?4, ?5, 'default', 2)",
                    rusqlite::params![ulid81, payload81, shared_ts, eh80, eh81],
                )?;
                let seq_81 = tx.last_insert_rowid();

                // Append a later acme event to close `cp2`.
                let payload_t2 = json!({ "task_id": 181 }).to_string();
                let ulid_t2 = "01JZZZZZZZZZZZZZZZZZZZZZ82";
                let eh_t2 = ledger::compute_entry_hash_v2(
                    Some(&eh81),
                    ulid_t2,
                    "agent.task.completed",
                    &payload_t2,
                    Some("acme-bot"),
                    None,
                    None,
                    later_ts,
                    None,
                    "acme",
                );
                tx.execute(
                    "INSERT INTO event_log (ulid, channel, payload, originator, created_at, prev_hash, entry_hash, org_id, hash_v) \
                     VALUES (?1, 'agent.task.completed', ?2, 'acme-bot', ?3, ?4, ?5, 'acme', 2)",
                    rusqlite::params![ulid_t2, payload_t2, later_ts, eh81, eh_t2],
                )?;

                let sum2 = compute_org_window_checkpoint(
                    tx,
                    "acme",
                    shared_ts,
                    "2099-12-31T23:59:59Z",
                    Some(sum1.global_head_hash.as_str()),
                )?;
                let cp2 = Checkpoint {
                    checkpoint_id: "cp-acme-inc-2".into(),
                    class: CheckpointClass::Org,
                    org_id: Some("acme".into()),
                    seq: None,
                    hash: None,
                    window: Some(sum2.window),
                    global_from_hash: Some(sum2.global_from_hash),
                    global_head_hash: Some(sum2.global_head_hash),
                    org_row_count: Some(sum2.org_row_count),
                    org_chain_hash: Some(sum2.org_chain_hash),
                    key_id: FIXTURE_KEY_ID.into(),
                    signed_at: "2026-11-25T12:05:00Z".into(),
                };
                let d2 = checkpoint_write(tx, &cp2, "2026-11-25T12:05:00Z")?;
                checkpoint_attach(tx, &cp2.checkpoint_id, &sign_hex_digest(&sk, &d2))?;
                if freeze_snapshots {
                    snapshot_checkpoint(tx, &cp2.checkpoint_id, "2026-11-25T12:06:00Z")?;
                }

                Ok((cp1.checkpoint_id, cp2.checkpoint_id, cp1_pin, seq_80, seq_81))
            })
            .unwrap();

        let out = tempdir().unwrap();
        let dir1 = out.path().join("org1");
        let dir2 = out.path().join("org2");
        export_signed(&db, &cp1_id, &dir1, &sk);
        export_signed(&db, &cp2_id, &dir2, &sk);
        let v1 = verify_bundle_dir(&dir1, &trust).unwrap();
        let mut cp2_trust = trust.clone();
        cp2_trust.pinned_org = Some(cp1_pin);
        let v2 = verify_bundle_dir(&dir2, &cp2_trust).unwrap();
        assert!(v1.ok, "cp1 (freeze={freeze_snapshots}) must verify: {v1:?}");
        assert!(v2.ok, "cp2 (freeze={freeze_snapshots}) must verify: {v2:?}");

        let raw1 = std::fs::read(dir1.join("withheld.json")).unwrap();
        let raw2 = std::fs::read(dir2.join("withheld.json")).unwrap();
        let w1: WithheldReport = serde_json::from_slice(&raw1).unwrap();
        let w2: WithheldReport = serde_json::from_slice(&raw2).unwrap();

        if !freeze_snapshots {
            db.write(|tx| snapshot_checkpoint(tx, &cp2_id, "2026-11-25T12:07:00Z")).unwrap();
        }
        let snap2 = db.read(|c| ua_store::evidence_bundle::snapshot_load(c, &cp2_id)).unwrap().unwrap();
        assert_eq!(
            snap2.withheld_approval_stamps,
            vec![
                ua_store::evidence_bundle::snapshot::SnapshotApprovalStamp {
                    seq: Some(seq_80),
                    created_at: ua_store::evidence_bundle::normalize_ts_utc(shared_ts),
                },
                ua_store::evidence_bundle::snapshot::SnapshotApprovalStamp {
                    seq: Some(seq_81),
                    created_at: ua_store::evidence_bundle::normalize_ts_utc(shared_ts),
                },
            ],
            "cp2 snapshot must record both approvals with their distinct event seqs"
        );
        (w1, w2, raw1, raw2)
    };

    let (w1_frozen, w2_frozen, raw1_frozen, raw2_frozen) = run_case(true);
    let (w1_live, w2_live, raw1_live, raw2_live) = run_case(false);

    // cp1 counts only approval 80 (seq_80 == cp1 head); approval 81 is past cp1's head.
    assert_eq!(
        w1_frozen.classes.get(CLASS_APPROVALS_IN_DEFAULT_LEDGER),
        Some(&1),
        "cp1 frozen must count only approval 80: {w1_frozen:?}"
    );
    assert_eq!(
        w1_live.classes.get(CLASS_APPROVALS_IN_DEFAULT_LEDGER),
        Some(&1),
        "cp1 live must count only approval 80: {w1_live:?}"
    );
    assert_eq!(raw1_frozen, raw1_live, "cp1 frozen and live withheld.json must match byte-for-byte");

    // cp2 counts only approval 81 (seq_81 > start_seq == seq_80 despite identical timestamp);
    // approval 80 at seq_80 == start_seq must NOT be double-counted.
    assert_eq!(
        w2_frozen.classes.get(CLASS_APPROVALS_IN_DEFAULT_LEDGER),
        Some(&1),
        "cp2 frozen must count approval 81 despite timestamp tie at lower bound: {w2_frozen:?}"
    );
    assert_eq!(
        w2_live.classes.get(CLASS_APPROVALS_IN_DEFAULT_LEDGER),
        Some(&1),
        "cp2 live must count approval 81 despite timestamp tie at lower bound: {w2_live:?}"
    );
    assert_eq!(raw2_frozen, raw2_live, "cp2 frozen and live withheld.json must match byte-for-byte");
}

/// Regression for #2913 backwards compatibility: a pre-#2913 `v3` snapshot
/// stored in `evidence_export_snapshot` without `withheld_approval_stamps`
/// (timestamps only in `withheld_rows["approvals_in_default_ledger"]`) still
/// loads cleanly and counts via the timestamp fallback.
#[test]
fn pre_2913_v3_snapshot_without_withheld_approval_stamps_loads_and_counts() {
    let ts_in = "2026-11-20T00:05:30Z";
    let ts_before = "2026-11-20T00:05:00Z";
    let raw = json!({
        "format": ua_store::evidence_bundle::snapshot::SNAPSHOT_FORMAT,
        "class": "org",
        "org_id": "acme",
        "checkpoint_digest": "abc",
        "cutoff_ts": "2026-11-20T00:06:00Z",
        "withheld_rows": {
            CLASS_APPROVALS_IN_DEFAULT_LEDGER: [ts_before, ts_in]
        },
        "message_rows": [],
        "task_ids": [],
        "approval_ids": [],
        "deliverable_ids": [],
        "release_revision_ids": [],
        "self_resolved_approval_ids": [],
        "approval_facts": {},
        "owned_ids": {},
        "artifact_runs": {}
    })
    .to_string();

    let snap: ua_store::evidence_bundle::ExportSnapshot = serde_json::from_str(&raw).unwrap();
    assert!(snap.withheld_approval_stamps.is_empty());
    let counts = snap.withheld_in_window(
        Some(ts_before),
        "2026-11-20T00:06:00Z",
        Some((10, 20)),
        &std::collections::BTreeSet::new(),
    );
    let approval_count = counts.iter().find(|(c, _)| c == CLASS_APPROVALS_IN_DEFAULT_LEDGER).map(|(_, n)| *n);
    assert_eq!(approval_count, Some(1), "legacy v3 snapshot must fall back to withheld_rows: {counts:?}");

    // When `withheld_approval_stamps` is populated alongside a legacy
    // `withheld_rows` entry, `withheld_in_window` uses the seq-aware stamps
    // without double-counting, while `seq: None` stamps still use timestamps.
    let mut mixed = snap;
    mixed.withheld_approval_stamps = vec![
        ua_store::evidence_bundle::snapshot::SnapshotApprovalStamp {
            seq: Some(10),
            created_at: ts_before.into(),
        },
        ua_store::evidence_bundle::snapshot::SnapshotApprovalStamp {
            seq: Some(11),
            created_at: ts_before.into(),
        },
        ua_store::evidence_bundle::snapshot::SnapshotApprovalStamp { seq: None, created_at: ts_in.into() },
        ua_store::evidence_bundle::snapshot::SnapshotApprovalStamp {
            seq: None,
            created_at: ts_before.into(),
        },
    ];
    let mixed_counts = mixed.withheld_in_window(
        Some(ts_before),
        "2026-11-20T00:06:00Z",
        Some((10, 20)),
        &std::collections::BTreeSet::new(),
    );
    let entries: Vec<u64> = mixed_counts
        .iter()
        .filter(|(c, _)| c == CLASS_APPROVALS_IN_DEFAULT_LEDGER)
        .map(|(_, n)| *n)
        .collect();
    assert_eq!(
        entries,
        vec![2],
        "expected single entry counting seq=11 (despite ts tie) + seq=None at ts_in, got {mixed_counts:?}"
    );
}

#[test]
fn withheld_class_sum_overflow_and_hash_v2_empty_org_id_refuse_without_panicking() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust = BundleVerifyTrust {
        anchor: Some(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk }),
        ..Default::default()
    };

    // 1. Overflowing `withheld.json` class counts must return a clean Refused verdict,
    //    not wrap or panic.
    let overflow_dir = tempdir().unwrap();
    let overflow_bundle = overflow_dir.path().join("bundle");
    copy_dir_recursive(&fixtures_root().join("good_hub"), &overflow_bundle);
    let mut classes = BTreeMap::new();
    classes.insert("a".to_string(), u64::MAX);
    classes.insert("b".to_string(), 1u64);
    let withheld = WithheldReport { total: 0, classes };
    std::fs::write(overflow_bundle.join("withheld.json"), to_canonical_bytes(&withheld).unwrap()).unwrap();
    remanifest_and_resign(&overflow_bundle, &sk, false);
    let v = verify_bundle_dir(&overflow_bundle, &trust).unwrap();
    assert!(!v.ok);
    assert_eq!(v.exit_code, 1);
    assert_eq!(v.reason.as_deref(), Some("withheld_count_mismatch"), "{v:?}");

    // 2. A hash_v = 2 event with an empty `org_id` must return a clean Refused verdict
    //    instead of panicking on `compute_entry_hash_for_version(...).expect(...)`.
    let bad_org_dir = tempdir().unwrap();
    let bad_org_bundle = bad_org_dir.path().join("bundle");
    copy_dir_recursive(&fixtures_root().join("good_hub"), &bad_org_bundle);
    let events_path = bad_org_bundle.join("ledger/events.jsonl");
    let raw = std::fs::read_to_string(&events_path).unwrap();
    let mut lines: Vec<String> = Vec::new();
    let mut mutated = false;
    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        let mut ev: BundleLedgerEvent = serde_json::from_str(line).unwrap();
        if !mutated && !ev.redacted && ev.entry_hash.is_some() {
            ev.hash_v = HASH_V2;
            ev.org_id = String::new();
            mutated = true;
        }
        lines.push(String::from_utf8(to_canonical_bytes(&ev).unwrap()).unwrap());
    }
    assert!(mutated, "fixture good_hub must contain at least one hashed non-redacted event");
    let mut out = lines.join("\n");
    out.push('\n');
    std::fs::write(&events_path, out).unwrap();
    remanifest_and_resign(&bad_org_bundle, &sk, false);
    let v = verify_bundle_dir(&bad_org_bundle, &trust).unwrap();
    assert!(!v.ok);
    assert_eq!(v.exit_code, 1);
    assert_eq!(v.reason.as_deref(), Some("invalid_org_id"), "{v:?}");
}

/// Task #2887 mixed-history acceptance test (written before flipping
/// `export_schema.rs`): a bundle spanning both pre-#2887 legacy string `actor`
/// rows and post-#2887 stamped `{org_id, kind, id}` `actor` rows on
/// `agent.config.revision` and `hub.session_credential.revoked` must export all
/// four rows in clear (zero `unlisted_payload` stubs) and verify offline.
#[tokio::test]
async fn mixed_history_bundle_exports_and_verifies_legacy_string_and_stamped_actor_rows() {
    use ua_core::{ActorKind, Caller, PrincipalKind, Profile, identity::Transport};
    use ua_store::ledger::{LedgerActor, scope_actor};

    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_dir, db) = open_test_db();

    let agent_id = "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b";
    let bound_caller = Caller {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        profile: Profile::Coordinator,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Http,
        org_id: "default".into(),
        principal_kind: Some(PrincipalKind::Agent),
        principal_id: Some(agent_id.into()),
        oauth: None,
    };
    let actor = LedgerActor::of(&bound_caller);
    assert!(actor.is_some());

    let doc1_canon = ua_core::canonical::to_string(&json!({ "rules": [{ "name": "legacy" }] }));
    let doc1_sha = sha256_hex(doc1_canon.as_bytes());
    let doc2_canon = ua_core::canonical::to_string(&json!({ "rules": [{ "name": "stamped" }] }));
    let doc2_sha = sha256_hex(doc2_canon.as_bytes());

    // 1. Pre-#2887 historical rows carrying string `actor`.
    let doc1_c = doc1_canon.clone();
    let doc1_s = doc1_sha.clone();
    db.write(move |tx| {
        key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
        tx.execute(
            "INSERT INTO config_revisions (kind, revision, action, actor, document, document_sha256, raw_sha256, created_at) \
             VALUES ('policy', 1, 'capture', 'operator', ?1, ?2, ?2, '2026-11-20T00:01:00Z')",
            params![doc1_c, doc1_s],
        )?;
        append_legacy_actor_row(
            tx,
            "default",
            "agent.config.revision",
            &json!({
                "schema": 1,
                "kind": "policy",
                "revision": 1,
                "action": "capture",
                "actor": "operator",
                "parent_revision": null,
                "restores_revision": null,
                "document_sha256": doc1_s,
                "raw_sha256": doc1_s,
                "approval_id": null,
                "diff": "+ rule-legacy",
            }),
            "operator",
        );
        append_legacy_actor_row(
            tx,
            "default",
            "hub.session_credential.revoked",
            &json!({
                "credential_id": "cred-legacy-1",
                "reason": "cancelled",
                "actor": "builder-1",
            }),
            "builder-1",
        );
        Ok(())
    })
    .unwrap();

    // 2. Post-#2887 rows written without string `actor`, stamped by `stamp_actor`
    //    inside `scope_actor` with `{org_id, kind, id}`.
    let sk_for_cp = sk.clone();
    let doc2_c = doc2_canon.clone();
    let doc2_s = doc2_sha.clone();
    let cp_id = scope_actor(actor, async {
        db.write_async(move |tx| {
            tx.execute(
                "INSERT INTO config_revisions (kind, revision, action, actor, document, document_sha256, raw_sha256, created_at) \
                 VALUES ('policy', 2, 'capture', 'builder-1', ?1, ?2, ?2, '2026-11-20T00:02:00Z')",
                params![doc2_c, doc2_s],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.config.revision",
                    json!({
                        "schema": 1,
                        "kind": "policy",
                        "revision": 2,
                        "action": "capture",
                        "parent_revision": 1,
                        "restores_revision": null,
                        "document_sha256": doc2_s,
                        "raw_sha256": doc2_s,
                        "approval_id": null,
                        "diff": "+ rule-stamped",
                    }),
                )
                .by("builder-1"),
            )?;
            let last = ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "hub.session_credential.revoked",
                    json!({
                        "credential_id": "cred-stamped-2",
                        "kind": "node",
                        "reason": "cancelled",
                    }),
                )
                .by("builder-1"),
            )?
            .unwrap();
            let cp = Checkpoint {
                checkpoint_id: "cp-mixed-actor".into(),
                class: CheckpointClass::Hub,
                org_id: None,
                seq: Some(last.seq),
                hash: last.entry_hash.clone(),
                window: None,
                global_from_hash: None,
                global_head_hash: None,
                org_row_count: None,
                org_chain_hash: None,
                key_id: FIXTURE_KEY_ID.into(),
                signed_at: "2026-11-25T12:00:00Z".into(),
            };
            let d = checkpoint_write(tx, &cp, "2026-11-25T12:00:00Z")?;
            checkpoint_attach(tx, &cp.checkpoint_id, &sign_hex_digest(&sk_for_cp, &d))?;
            Ok(cp.checkpoint_id)
        })
        .await
    })
    .await
    .unwrap();

    let out = tempdir().unwrap();
    let bundle_dir = out.path().join("mixed_actor");
    db.read(|c| export_bundle(c, &bundle_dir, &export_opts(&cp_id))).unwrap();
    sign_bundle_offline(&bundle_dir, &sk);

    let v = verify_bundle_dir(&bundle_dir, &trust).unwrap();
    assert!(v.ok, "mixed-history bundle must verify offline: {v:?}");
    assert_eq!(
        v.redacted_events.count, 0,
        "mixed-history bundle must not redact legacy or stamped rows: {v:?}"
    );

    let raw = std::fs::read_to_string(bundle_dir.join("ledger/events.jsonl")).unwrap();
    let events: Vec<BundleLedgerEvent> =
        raw.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect();

    let rev_rows: Vec<&BundleLedgerEvent> =
        events.iter().filter(|e| e.channel == "agent.config.revision").collect();
    assert_eq!(rev_rows.len(), 2, "expected legacy + stamped config revisions: {rev_rows:?}");
    for r in &rev_rows {
        assert!(!r.redacted, "agent.config.revision row must export in clear, not stub: {r:?}");
    }
    let rev1: Value = serde_json::from_str(&rev_rows[0].payload).unwrap();
    let rev2: Value = serde_json::from_str(&rev_rows[1].payload).unwrap();
    assert_eq!(rev1["actor"], json!("operator"));
    assert_eq!(rev2["actor"], json!({ "org_id": "default", "kind": "agent", "id": agent_id }));

    let cred_rows: Vec<&BundleLedgerEvent> =
        events.iter().filter(|e| e.channel == "hub.session_credential.revoked").collect();
    assert_eq!(cred_rows.len(), 2, "expected legacy + stamped credential revocations: {cred_rows:?}");
    for r in &cred_rows {
        assert!(!r.redacted, "hub.session_credential.revoked row must export in clear, not stub: {r:?}");
    }
    let c1: Value = serde_json::from_str(&cred_rows[0].payload).unwrap();
    let c2: Value = serde_json::from_str(&cred_rows[1].payload).unwrap();
    assert_eq!(c1["actor"], json!("builder-1"));
    assert_eq!(c2["actor"], json!({ "org_id": "default", "kind": "agent", "id": agent_id }));
    assert_eq!(c2["kind"], json!("node"));
}

// ===========================================================================
// Per-organization approval ledger events & evidence bundle migration (#3106)
// ===========================================================================

fn seed_org_cp(
    tx: &mut ua_store::WriteTx<'_>,
    cp_id: &str,
    org: &str,
    sk: &SigningKey,
    prev: Option<&Checkpoint>,
) -> ua_core::UaResult<Checkpoint> {
    let sum = compute_org_window_checkpoint(
        tx,
        org,
        "2026-11-01T00:00:00Z",
        "2099-12-31T23:59:59Z",
        prev.and_then(|p| p.global_head_hash.as_deref()),
    )?;
    let cp = Checkpoint {
        checkpoint_id: cp_id.into(),
        class: CheckpointClass::Org,
        org_id: Some(org.into()),
        seq: None,
        hash: None,
        window: Some(sum.window),
        global_from_hash: Some(sum.global_from_hash),
        global_head_hash: Some(sum.global_head_hash),
        org_row_count: Some(sum.org_row_count),
        org_chain_hash: Some(sum.org_chain_hash),
        key_id: FIXTURE_KEY_ID.into(),
        signed_at: "2026-11-25T12:00:00Z".into(),
    };
    let d = checkpoint_write(tx, &cp, "2026-11-25T12:00:00Z")?;
    checkpoint_attach(tx, &cp.checkpoint_id, &sign_hex_digest(sk, &d))?;
    Ok(cp)
}

#[test]
fn non_default_org_bundle_verifies_approvals_and_separation_of_duties() {
    use ua_store::evidence_bundle::{
        REQUESTED_ID_BY_APPROVAL_ID, REQUESTER_PAIR_SOURCE_BUNDLE, RESOLVER_IS_REQUESTER_BY_PAIR, ReceiptPair,
    };
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let canon = ua_core::canonical::to_string(&json!({ "title": "ship" }));
    let digest = sha256_hex(canon.as_bytes());
    let (org_cp, self_cp) = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, created_at) VALUES ('org-b', 'org-b', 'Org B', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            tx.execute(
                "INSERT INTO tasks (id, org_id, title, created_at) VALUES (101, 'org-b', 't', '2026-11-20T00:02:00Z')",
                [],
            )?;
            tx.execute(
                "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
                 VALUES (3, 'org-b', 101, 'file', 'd', 'org-b-bot', '2026-11-20T00:03:00Z')",
                [],
            )?;
            tx.execute(
                "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
                 VALUES (3, 'org-b', 3, 1, ?1, 'org-b-bot', '2026-11-20T00:03:00Z')",
                ["f".repeat(64)],
            )?;
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, resolved_transport, created_at, updated_at, resolved_at) \
                 VALUES (20, 'org-b', 'task_add', ?1, 'org-b-bot', 'approved', 'org-b-human', 'ui', '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
                [&canon],
            )?;
            tx.execute(
                "INSERT INTO deliverable_releases (approval_id, revision_id, org_id, requester, approver, destination, root_identity, staging_id, workflow_revision, ownership_generation) \
                 VALUES (20, 3, 'org-b', 'org-b-bot', 'org-b-human', 'out', 'root', 'stage', 1, 1)",
                [],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "org-b",
                    "agent.approval.requested",
                    json!({
                        "approval_id": 20, "tool": "task_add", "requested_by": "org-b-bot",
                        "requested_by_kind": "agent", "requested_by_id": "ag-b-1",
                        "payload_sha256": digest
                    }),
                )
                .by("org-b-bot"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "org-b",
                    "agent.approval.resolved",
                    json!({
                        "approval_id": 20, "tool": "task_add", "decision": "approve",
                        "resolved_by": "org-b-human", "resolved_by_kind": "user",
                        "resolved_by_id": "usr-b-1", "transport": "ui",
                        "payload_sha256": digest, "resolver_is_requester": false
                    }),
                )
                .by("org-b-human"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.deliverable.released",
                    json!({
                        "task_id": 101, "deliverable_id": 3, "revision_id": 3,
                        "sha256": "f".repeat(64), "approval_id": 20,
                        "approver": null, "destination": "out", "root_identity": "root"
                    }),
                )
                .by("system"),
            )?;
            let cp = seed_org_cp(tx, "cp-org-b-1", "org-b", &sk, None)?;

            // Second approval: self-approval by verified pair in org-b (must be refused by Check 7).
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, resolved_transport, created_at, updated_at, resolved_at) \
                 VALUES (21, 'org-b', 'task_add', ?1, 'org-b-user-a', 'approved', 'org-b-user-b', 'ui', '2026-11-20T00:06:00Z', '2026-11-20T00:07:00Z', '2026-11-20T00:07:00Z')",
                [&canon],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "org-b",
                    "agent.approval.requested",
                    json!({
                        "approval_id": 21, "tool": "task_add", "requested_by": "org-b-user-a",
                        "requested_by_kind": "user", "requested_by_id": "usr-b-same",
                        "payload_sha256": digest
                    }),
                )
                .by("org-b-user-a"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "org-b",
                    "agent.approval.resolved",
                    json!({
                        "approval_id": 21, "tool": "task_add", "decision": "approve",
                        "resolved_by": "org-b-user-b", "resolved_by_kind": "user",
                        "resolved_by_id": "usr-b-same", "transport": "ui",
                        "payload_sha256": digest, "resolver_is_requester": true
                    }),
                )
                .by("org-b-user-b"),
            )?;
            let cp_self = seed_org_cp(tx, "cp-org-b-self", "org-b", &sk, None)?;
            Ok((cp.checkpoint_id, cp_self.checkpoint_id))
        })
        .unwrap();

    let out = tempdir().unwrap();
    let dir = out.path().join("org_b");
    export_signed(&db, &org_cp, &dir, &sk);

    let withheld: WithheldReport = read_json(&dir.join("withheld.json"));
    assert_eq!(withheld.classes.get(CLASS_APPROVALS_IN_DEFAULT_LEDGER), None);

    let rec: ApprovalReceipt = read_json(&dir.join("approvals/1.json"));
    assert_eq!(rec.approval_id, 1);
    assert_eq!(rec.org_id, "org-b");
    assert_eq!(rec.ledger.seq, None);
    assert_eq!(rec.ledger.org_seq, Some(2));
    assert_eq!(rec.requester_pair, Some(ReceiptPair { kind: "agent".into(), id: "ag-b-1".into() }));
    assert_eq!(rec.resolver_pair, Some(ReceiptPair { kind: "user".into(), id: "usr-b-1".into() }));
    assert_eq!(rec.requester_pair_source.as_deref(), Some(REQUESTER_PAIR_SOURCE_BUNDLE));
    assert_eq!(rec.requested_id_source.as_deref(), Some(REQUESTED_ID_BY_APPROVAL_ID));
    assert_eq!(rec.resolver_is_requester_source.as_deref(), Some(RESOLVER_IS_REQUESTER_BY_PAIR));

    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    // Receipt and resolver label are bound to hash-verified org-b events
    // (only hub-global policy citation stays hub-asserted in an org bundle).
    assert_ne!(v.approvals.status, ClaimStatus::Unverified, "{:?}", v.approvals);
    assert!(v.approvals.basis.contains("1 receipt(s) bound"), "{:?}", v.approvals);
    assert!(v.approvals.basis.contains("0 resolver label(s)"), "{:?}", v.approvals);
    assert_ne!(v.separation_of_duties.status, ClaimStatus::NotApplicable, "{:?}", v.separation_of_duties);
    assert!(
        v.separation_of_duties.basis.contains("1 of them compared by pair"),
        "{:?}",
        v.separation_of_duties
    );
    // Deliverable release events stay in DEFAULT_ORG until #3107.
    assert_eq!(v.artifacts.status, ClaimStatus::Unverified, "{:?}", v.artifacts);

    // Self-approval in org-b is refused outright even when display labels differ.
    let self_dir = out.path().join("org_b_self");
    export_signed(&db, &self_cp, &self_dir, &sk);
    assert_refused(&verify_bundle_dir(&self_dir, &trust).unwrap(), "receipt_sod_violation");
}

#[test]
fn migrated_org_bundle_verifies_dense_approval_ordinals_in_evidence_rows() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let canon = ua_core::canonical::to_string(&json!({ "title": "ord" }));
    let digest = sha256_hex(canon.as_bytes());
    let org_cp = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, created_at) VALUES ('org-b', 'org-b', 'Org B', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            // Default approvals create a hub-id gap before org-b's ids (50, 75).
            for id in [1, 2] {
                tx.execute(
                    "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, created_at, updated_at) \
                     VALUES (?1, 'default', 'task_add', ?2, 'builder-1', 'pending', '2026-11-20T00:01:00Z', '2026-11-20T00:01:00Z')",
                    params![id, canon],
                )?;
            }
            tx.execute(
                "INSERT INTO tasks (id, org_id, title, created_at) VALUES (88, 'org-b', 't', '2026-11-20T00:02:00Z')",
                [],
            )?;
            ledger::append(
                tx,
                EventInput::new("org-b", "agent.task.created", json!({ "task_id": 88, "title": null }))
                    .by("org-b-bot"),
            )?;
            for aid in [50, 75] {
                tx.execute(
                    "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, resolved_transport, created_at, updated_at, resolved_at) \
                     VALUES (?1, 'org-b', 'task_add', ?2, 'org-b-bot', 'approved', 'org-b-human', 'ui', '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
                    params![aid, canon],
                )?;
                ledger::append(
                    tx,
                    EventInput::new(
                        "org-b",
                        "agent.approval.requested",
                        json!({
                            "approval_id": aid, "tool": "task_add", "requested_by": "org-b-bot",
                            "requested_by_kind": "agent", "requested_by_id": "ag-b-1",
                            "payload_sha256": digest
                        }),
                    )
                    .by("org-b-bot"),
                )?;
                ledger::append(
                    tx,
                    EventInput::new(
                        "org-b",
                        "agent.approval.resolved",
                        json!({
                            "approval_id": aid, "tool": "task_add", "decision": "approve",
                            "resolved_by": "org-b-human", "resolved_by_kind": "user",
                            "resolved_by_id": "usr-b-1", "transport": "ui",
                            "payload_sha256": digest, "resolver_is_requester": false
                        }),
                    )
                    .by("org-b-human"),
                )?;
            }
            Ok(seed_org_cp(tx, "cp-org-b-ord", "org-b", &sk, None)?.checkpoint_id)
        })
        .unwrap();

    let out = tempdir().unwrap();
    let dir = out.path().join("org_b_ord");
    export_signed(&db, &org_cp, &dir, &sk);
    assert!(verify_bundle_dir(&dir, &trust).unwrap().ok);

    let rows: Vec<EvidenceRow> = std::fs::read_to_string(dir.join("evidence/rows.jsonl"))
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let app_ids: Vec<Option<i64>> = rows.iter().map(|r| r.approval_id).collect();
    // 4 approval evidence rows (req/res for 50 -> 1, req/res for 75 -> 2); no raw hub ids.
    assert_eq!(app_ids, vec![Some(1), Some(1), Some(2), Some(2)], "{rows:?}");

    // Reject zero ordinal on an approval row.
    let zero_dir = out.path().join("zero");
    copy_dir_recursive(&dir, &zero_dir);
    rewrite_jsonl::<EvidenceRow>(&zero_dir.join("evidence/rows.jsonl"), |r| {
        if r.approval_id == Some(1) {
            r.approval_id = Some(0);
        }
    });
    remanifest_and_resign(&zero_dir, &sk, false);
    assert_refused(&verify_bundle_dir(&zero_dir, &trust).unwrap(), "evidence_row_mismatch");

    // Reject negative ordinal on an approval row.
    let neg_dir = out.path().join("neg");
    copy_dir_recursive(&dir, &neg_dir);
    rewrite_jsonl::<EvidenceRow>(&neg_dir.join("evidence/rows.jsonl"), |r| {
        if r.approval_id == Some(2) {
            r.approval_id = Some(-1);
        }
    });
    remanifest_and_resign(&neg_dir, &sk, false);
    assert_refused(&verify_bundle_dir(&neg_dir, &trust).unwrap(), "evidence_row_mismatch");

    // Reject an approval_id injected on a non-approval evidence row.
    let (_d2, db2) = open_test_db();
    let org_cp2 = db2
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, created_at) VALUES ('org-b', 'org-b', 'Org B', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            tx.execute(
                "INSERT INTO tasks (id, org_id, title, created_at) VALUES (88, 'org-b', 't', '2026-11-20T00:02:00Z')",
                [],
            )?;
            tx.execute(
                "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
                 VALUES (9, 'org-b', 88, 'file', 'd', 'org-b-bot', '2026-11-20T00:03:00Z')",
                [],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "org-b",
                    "agent.deliverable.created",
                    json!({ "org_id": "org-b", "deliverable_id": 9, "task_id": 88, "kind": "file" }),
                )
                .by("org-b-bot"),
            )?;
            Ok(seed_org_cp(tx, "cp-org-b-nonapp", "org-b", &sk, None)?.checkpoint_id)
        })
        .unwrap();
    let nonapp_dir = out.path().join("nonapp");
    export_signed(&db2, &org_cp2, &nonapp_dir, &sk);
    assert!(verify_bundle_dir(&nonapp_dir, &trust).unwrap().ok);
    rewrite_jsonl::<EvidenceRow>(&nonapp_dir.join("evidence/rows.jsonl"), |r| {
        r.approval_id = Some(1);
    });
    remanifest_and_resign(&nonapp_dir, &sk, false);
    assert_refused(&verify_bundle_dir(&nonapp_dir, &trust).unwrap(), "evidence_row_mismatch");
}

#[test]
fn non_default_org_incremental_bundle_binds_ledger_requester_pair_by_org_seq() {
    use ua_store::evidence_bundle::{REQUESTED_ID_BY_APPROVAL_ID, REQUESTER_PAIR_SOURCE_LEDGER, ReceiptPair};
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let (_d, db) = open_test_db();
    let canon = ua_core::canonical::to_string(&json!({ "title": "inc" }));
    let digest = sha256_hex(canon.as_bytes());
    let (cp1, cp2, req_hash) = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, created_at) VALUES ('org-b', 'org-b', 'Org B', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            // Extra default events so global seq != org_seq.
            for i in 1..=5 {
                ledger::append(
                    tx,
                    EventInput::new("default", "agent.task.created", json!({ "task_id": i, "title": null }))
                        .by("builder-1"),
                )?;
            }
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, created_at, updated_at) \
                 VALUES (30, 'org-b', 'task_add', ?1, 'org-b-bot', 'pending', '2026-11-20T00:04:00Z', '2026-11-20T00:04:00Z')",
                [&canon],
            )?;
            ledger::append(
                tx,
                EventInput::new("org-b", "agent.task.created", json!({ "task_id": 101, "title": null }))
                    .by("org-b-bot"),
            )?;
            let req_ev = ledger::append(
                tx,
                EventInput::new(
                    "org-b",
                    "agent.approval.requested",
                    json!({
                        "approval_id": 30, "tool": "task_add", "requested_by": "org-b-bot",
                        "requested_by_kind": "agent", "requested_by_id": "ag-b-1",
                        "payload_sha256": digest
                    }),
                )
                .by("org-b-bot"),
            )?
            .unwrap();
            let cp1 = seed_org_cp(tx, "cp-org-b-inc-1", "org-b", &sk, None)?;

            tx.execute(
                "UPDATE approvals SET status = 'approved', resolved_by = 'org-b-human', resolved_transport = 'ui', \
                 updated_at = '2026-11-20T00:05:00Z', resolved_at = '2026-11-20T00:05:00Z' WHERE id = 30",
                [],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "org-b",
                    "agent.approval.resolved",
                    json!({
                        "approval_id": 30, "tool": "task_add", "decision": "approve",
                        "resolved_by": "org-b-human", "resolved_by_kind": "user",
                        "resolved_by_id": "usr-b-1", "transport": "ui",
                        "payload_sha256": digest, "resolver_is_requester": false
                    }),
                )
                .by("org-b-human"),
            )?;
            let cp2 = seed_org_cp(tx, "cp-org-b-inc-2", "org-b", &sk, Some(&cp1))?;
            Ok((cp1, cp2, req_ev.entry_hash.unwrap()))
        })
        .unwrap();

    let out = tempdir().unwrap();
    let dir = out.path().join("inc");
    let mut opts = export_opts(&cp2.checkpoint_id);
    opts.from_org_seq = cp1.org_row_count;
    db.read(|c| export_bundle(c, &dir, &opts)).unwrap();
    sign_bundle_offline(&dir, &sk);

    let rec: ApprovalReceipt = read_json(&dir.join("approvals/1.json"));
    assert_eq!(rec.requester_pair_source.as_deref(), Some(REQUESTER_PAIR_SOURCE_LEDGER));
    assert_eq!(rec.requested_id_source.as_deref(), Some(REQUESTED_ID_BY_APPROVAL_ID));
    assert_eq!(rec.requester_pair, Some(ReceiptPair { kind: "agent".into(), id: "ag-b-1".into() }));
    assert_eq!(rec.resolver_pair, Some(ReceiptPair { kind: "user".into(), id: "usr-b-1".into() }));
    let pair_ref = rec.requester_pair_ref.as_ref().expect("ledger ref");
    assert_eq!(pair_ref.seq, None);
    assert_eq!(pair_ref.org_seq, Some(2));
    assert_eq!(pair_ref.head_hash, req_hash);

    let mut trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk });
    trust.pinned_org = Some(PinnedOrgHead {
        org_id: "org-b".into(),
        global_head_hash: cp1.global_head_hash.clone().unwrap(),
        org_row_count: cp1.org_row_count.unwrap(),
        org_chain_hash: cp1.org_chain_hash.clone().unwrap(),
    });
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");

    // Tampering org_seq past the bundle head refuses.
    let bad_seq = out.path().join("bad_seq");
    copy_dir_recursive(&dir, &bad_seq);
    edit_receipt(&bad_seq, 1, |r| {
        r.requester_pair_ref.as_mut().unwrap().org_seq = Some(99);
    });
    remanifest_and_resign(&bad_seq, &sk, false);
    assert_refused(&verify_bundle_dir(&bad_seq, &trust).unwrap(), "receipt_event_mismatch");

    // Tampering org_seq to point at the in-bundle resolved event (not a stub) refuses.
    let bad_in_window = out.path().join("bad_in_window");
    copy_dir_recursive(&dir, &bad_in_window);
    edit_receipt(&bad_in_window, 1, |r| {
        r.requester_pair_ref.as_mut().unwrap().org_seq = Some(3);
    });
    remanifest_and_resign(&bad_in_window, &sk, false);
    assert_refused(&verify_bundle_dir(&bad_in_window, &trust).unwrap(), "receipt_event_mismatch");
}

#[test]
fn request_in_default_resolve_in_org_degrades_cleanly_without_aborting_export() {
    use ua_store::evidence_bundle::{
        REQUESTER_PAIR_SOURCE_BUNDLE, REQUESTER_PAIR_SOURCE_LEGACY_DEFAULT, RESOLVER_IS_REQUESTER_BY_LABEL,
        RESOLVER_IS_REQUESTER_BY_PAIR, ReceiptPair,
    };
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let canon = ua_core::canonical::to_string(&json!({ "title": "split" }));
    let digest = sha256_hex(canon.as_bytes());
    let (org_cp, hub_cp) = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, created_at) VALUES ('org-b', 'org-b', 'Org B', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            // Case B (split transition): requested in DEFAULT_ORG pre-upgrade, resolved in org-b post-upgrade.
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, resolved_transport, created_at, updated_at, resolved_at) \
                 VALUES (40, 'org-b', 'task_add', ?1, 'org-b-bot', 'approved', 'org-b-human', 'ui', '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
                [&canon],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.approval.requested",
                    json!({
                        "approval_id": 40, "tool": "task_add", "requested_by": null,
                        "requested_by_kind": null, "requested_by_id": null,
                        "payload_sha256": digest
                    }),
                )
                .by("system"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "org-b",
                    "agent.approval.resolved",
                    json!({
                        "approval_id": 40, "tool": "task_add", "decision": "approve",
                        "resolved_by": "org-b-human", "resolved_by_kind": "user",
                        "resolved_by_id": "usr-b-1", "transport": "ui",
                        "payload_sha256": digest, "resolver_is_requester": false
                    }),
                )
                .by("org-b-human"),
            )?;
            // Case C (fully migrated): both events in org-b.
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, resolved_transport, created_at, updated_at, resolved_at) \
                 VALUES (41, 'org-b', 'task_add', ?1, 'org-b-bot', 'approved', 'org-b-human', 'ui', '2026-11-20T00:06:00Z', '2026-11-20T00:07:00Z', '2026-11-20T00:07:00Z')",
                [&canon],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "org-b",
                    "agent.approval.requested",
                    json!({
                        "approval_id": 41, "tool": "task_add", "requested_by": "org-b-bot",
                        "requested_by_kind": "agent", "requested_by_id": "ag-b-1",
                        "payload_sha256": digest
                    }),
                )
                .by("org-b-bot"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "org-b",
                    "agent.approval.resolved",
                    json!({
                        "approval_id": 41, "tool": "task_add", "decision": "approve",
                        "resolved_by": "org-b-human", "resolved_by_kind": "user",
                        "resolved_by_id": "usr-b-1", "transport": "ui",
                        "payload_sha256": digest, "resolver_is_requester": false
                    }),
                )
                .by("org-b-human"),
            )?;
            let org_cp = seed_org_cp(tx, "cp-org-b-split", "org-b", &sk, None)?;
            let hub_cp = write_hub_cp_at_head(tx, "cp-hub-split", &sk, FIXTURE_KEY_ID)?;
            Ok((org_cp.checkpoint_id, hub_cp))
        })
        .unwrap();

    let out = tempdir().unwrap();
    let org_dir = out.path().join("org_split");
    export_signed(&db, &org_cp, &org_dir, &sk);

    let withheld: WithheldReport = read_json(&org_dir.join("withheld.json"));
    assert_eq!(withheld.classes.get(CLASS_APPROVALS_IN_DEFAULT_LEDGER), Some(&1));

    let r1: ApprovalReceipt = read_json(&org_dir.join("approvals/1.json"));
    assert_eq!(r1.requester_pair_source.as_deref(), Some(REQUESTER_PAIR_SOURCE_LEGACY_DEFAULT));
    assert_eq!(r1.resolver_pair, Some(ReceiptPair { kind: "user".into(), id: "usr-b-1".into() }));
    assert_eq!(r1.requester_pair, None);
    assert_eq!(r1.requester_pair_ref, None);
    assert_eq!(r1.requested_id_source, None);
    assert_eq!(r1.resolver_is_requester_source.as_deref(), Some(RESOLVER_IS_REQUESTER_BY_LABEL));

    let r2: ApprovalReceipt = read_json(&org_dir.join("approvals/2.json"));
    assert_eq!(r2.requester_pair_source.as_deref(), Some(REQUESTER_PAIR_SOURCE_BUNDLE));
    assert_eq!(r2.requester_pair, Some(ReceiptPair { kind: "agent".into(), id: "ag-b-1".into() }));
    assert_eq!(r2.resolver_pair, Some(ReceiptPair { kind: "user".into(), id: "usr-b-1".into() }));
    assert_eq!(r2.resolver_is_requester_source.as_deref(), Some(RESOLVER_IS_REQUESTER_BY_PAIR));

    let v_org = verify_bundle_dir(&org_dir, &trust).unwrap();
    assert!(v_org.ok, "{v_org:?}");
    assert_eq!(v_org.approvals.status, ClaimStatus::Unverified, "{:?}", v_org.approvals);
    assert_eq!(
        v_org.separation_of_duties.status,
        ClaimStatus::HubAsserted,
        "{:?}",
        v_org.separation_of_duties
    );

    // Self-approval on the split receipt is still refused outright.
    let self_org = out.path().join("org_split_self");
    copy_dir_recursive(&org_dir, &self_org);
    edit_receipt(&self_org, 1, |r| {
        r.requester.label = "org-b-human".into();
        r.resolver_is_requester = true;
    });
    remanifest_and_resign(&self_org, &sk, false);
    assert_refused(&verify_bundle_dir(&self_org, &trust).unwrap(), "receipt_sod_violation");

    // Same fixture as a hub bundle: Case B carries requester_pair_source = "bundle",
    // requester_pair = None, resolver_pair = Some, and HubAsserted approvals/SoD.
    let hub_dir = out.path().join("hub_split");
    export_signed(&db, &hub_cp, &hub_dir, &sk);
    let hr40: ApprovalReceipt = read_json(&hub_dir.join("approvals/40.json"));
    assert_eq!(hr40.requester_pair_source.as_deref(), Some(REQUESTER_PAIR_SOURCE_BUNDLE));
    assert_eq!(hr40.requester_pair, None);
    assert_eq!(hr40.resolver_pair, Some(ReceiptPair { kind: "user".into(), id: "usr-b-1".into() }));
    let v_hub = verify_bundle_dir(&hub_dir, &trust).unwrap();
    assert!(v_hub.ok, "{v_hub:?}");
    assert_eq!(v_hub.approvals.status, ClaimStatus::HubAsserted, "{:?}", v_hub.approvals);
    assert!(v_hub.approvals.basis.contains("pair_missing_requester"), "{:?}", v_hub.approvals);
    assert_eq!(
        v_hub.separation_of_duties.status,
        ClaimStatus::HubAsserted,
        "{:?}",
        v_hub.separation_of_duties
    );
}

#[test]
fn migration_spanning_org_bundle_refuses_stripped_case_c_receipt_and_excess_legacy_default() {
    use ua_store::evidence_bundle::{REQUESTER_PAIR_SOURCE_LEGACY_DEFAULT, RESOLVER_IS_REQUESTER_BY_LABEL};
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let (_d, db) = open_test_db();
    let canon = ua_core::canonical::to_string(&json!({ "title": "neg" }));
    let digest = sha256_hex(canon.as_bytes());
    let (cp1, cp2, hub_cp, def_cp) = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, created_at) VALUES ('org-b', 'org-b', 'Org B', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            // Default approval for the DEFAULT_ORG rejection check.
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, resolved_transport, created_at, updated_at, resolved_at) \
                 VALUES (1, 'default', 'task_add', ?1, 'builder-1', 'approved', 'operator', 'ui', '2026-11-20T00:01:00Z', '2026-11-20T00:02:00Z', '2026-11-20T00:02:00Z')",
                [&canon],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.approval.requested",
                    json!({
                        "approval_id": 1, "tool": "task_add", "requested_by": "builder-1",
                        "requested_by_kind": "agent", "requested_by_id": "ag-def-1",
                        "payload_sha256": digest
                    }),
                )
                .by("builder-1"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.approval.resolved",
                    json!({
                        "approval_id": 1, "tool": "task_add", "decision": "approve",
                        "resolved_by": "operator", "resolved_by_kind": "user",
                        "resolved_by_id": "usr-def-1", "transport": "ui",
                        "payload_sha256": digest, "resolver_is_requester": false
                    }),
                )
                .by("operator"),
            )?;

            // Window 1 for org-b: Case B request in DEFAULT_ORG + Case C request in org-b.
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, created_at, updated_at) \
                 VALUES (50, 'org-b', 'task_add', ?1, 'org-b-bot', 'pending', '2026-11-20T00:03:00Z', '2026-11-20T00:03:00Z'), \
                        (51, 'org-b', 'task_add', ?1, 'org-b-bot', 'pending', '2026-11-20T00:03:00Z', '2026-11-20T00:03:00Z')",
                [&canon],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.approval.requested",
                    json!({
                        "approval_id": 50, "tool": "task_add", "requested_by": null,
                        "requested_by_kind": null, "requested_by_id": null,
                        "payload_sha256": digest
                    }),
                )
                .by("system"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "org-b",
                    "agent.approval.requested",
                    json!({
                        "approval_id": 51, "tool": "task_add", "requested_by": "org-b-bot",
                        "requested_by_kind": "agent", "requested_by_id": "ag-b-1",
                        "payload_sha256": digest
                    }),
                )
                .by("org-b-bot"),
            )?;
            let cp1 = seed_org_cp(tx, "cp-org-b-neg-1", "org-b", &sk, None)?;

            // Window 2 for org-b: resolve both 50 (Case B) and 51 (incremental Case C), plus in-bundle 52.
            tx.execute(
                "UPDATE approvals SET status = 'approved', resolved_by = 'org-b-human', resolved_transport = 'ui', \
                 updated_at = '2026-11-20T00:05:00Z', resolved_at = '2026-11-20T00:05:00Z' WHERE id IN (50, 51)",
                [],
            )?;
            for aid in [50, 51] {
                ledger::append(
                    tx,
                    EventInput::new(
                        "org-b",
                        "agent.approval.resolved",
                        json!({
                            "approval_id": aid, "tool": "task_add", "decision": "approve",
                            "resolved_by": "org-b-human", "resolved_by_kind": "user",
                            "resolved_by_id": "usr-b-1", "transport": "ui",
                            "payload_sha256": digest, "resolver_is_requester": false
                        }),
                    )
                    .by("org-b-human"),
                )?;
            }
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, resolved_transport, created_at, updated_at, resolved_at) \
                 VALUES (52, 'org-b', 'task_add', ?1, 'org-b-bot', 'approved', 'org-b-human', 'ui', '2026-11-20T00:06:00Z', '2026-11-20T00:07:00Z', '2026-11-20T00:07:00Z')",
                [&canon],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "org-b",
                    "agent.approval.requested",
                    json!({
                        "approval_id": 52, "tool": "task_add", "requested_by": "org-b-bot",
                        "requested_by_kind": "agent", "requested_by_id": "ag-b-1",
                        "payload_sha256": digest
                    }),
                )
                .by("org-b-bot"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "org-b",
                    "agent.approval.resolved",
                    json!({
                        "approval_id": 52, "tool": "task_add", "decision": "approve",
                        "resolved_by": "org-b-human", "resolved_by_kind": "user",
                        "resolved_by_id": "usr-b-1", "transport": "ui",
                        "payload_sha256": digest, "resolver_is_requester": false
                    }),
                )
                .by("org-b-human"),
            )?;
            let cp2 = seed_org_cp(tx, "cp-org-b-neg-2", "org-b", &sk, Some(&cp1))?;
            let hub_cp = write_hub_cp_at_head(tx, "cp-hub-neg", &sk, FIXTURE_KEY_ID)?;
            let def_cp = seed_org_cp(tx, "cp-def-neg", "default", &sk, None)?;
            Ok((cp1, cp2, hub_cp, def_cp))
        })
        .unwrap();

    let out = tempdir().unwrap();
    let base = out.path().join("base");
    let mut opts = export_opts(&cp2.checkpoint_id);
    opts.from_org_seq = cp1.org_row_count;
    db.read(|c| export_bundle(c, &base, &opts)).unwrap();
    sign_bundle_offline(&base, &sk);

    let mut trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    trust.pinned_org = Some(PinnedOrgHead {
        org_id: "org-b".into(),
        global_head_hash: cp1.global_head_hash.clone().unwrap(),
        org_row_count: cp1.org_row_count.unwrap(),
        org_chain_hash: cp1.org_chain_hash.clone().unwrap(),
    });
    assert!(verify_bundle_dir(&base, &trust).unwrap().ok);

    // (a) Stripping requester_pair_source/ref/pair to None on incremental Case C receipt (id=2) refuses.
    let stripped = out.path().join("stripped");
    copy_dir_recursive(&base, &stripped);
    edit_receipt(&stripped, 2, |r| {
        r.requester_pair_source = None;
        r.requester_pair_ref = None;
        r.requested_id_source = None;
        r.requester_pair = None;
        r.resolver_is_requester_source = Some(RESOLVER_IS_REQUESTER_BY_LABEL.into());
    });
    remanifest_and_resign(&stripped, &sk, false);
    assert_refused(&verify_bundle_dir(&stripped, &trust).unwrap(), "receipt_event_mismatch");

    // (b) Forging a second legacy_default receipt exceeding withheld_default (1) refuses.
    let excess = out.path().join("excess");
    copy_dir_recursive(&base, &excess);
    edit_receipt(&excess, 2, |r| {
        r.requester_pair_source = Some(REQUESTER_PAIR_SOURCE_LEGACY_DEFAULT.into());
        r.requester_pair_ref = None;
        r.requested_id_source = None;
        r.requester_pair = None;
        r.resolver_is_requester_source = Some(RESOLVER_IS_REQUESTER_BY_LABEL.into());
    });
    remanifest_and_resign(&excess, &sk, false);
    assert_refused(&verify_bundle_dir(&excess, &trust).unwrap(), "receipt_event_mismatch");

    // (c1) legacy_default on an org-b receipt whose requested event IS present in the bundle (id=3) refuses.
    let present_req = out.path().join("present_req");
    copy_dir_recursive(&base, &present_req);
    edit_receipt(&present_req, 3, |r| {
        r.requester_pair_source = Some(REQUESTER_PAIR_SOURCE_LEGACY_DEFAULT.into());
        r.requester_pair_ref = None;
        r.requested_id_source = None;
        r.requester_pair = None;
        r.resolver_is_requester_source = Some(RESOLVER_IS_REQUESTER_BY_LABEL.into());
    });
    remanifest_and_resign(&present_req, &sk, false);
    assert_refused(&verify_bundle_dir(&present_req, &trust).unwrap(), "receipt_event_mismatch");

    // (c2) legacy_default on a hub bundle receipt refuses.
    let hub_trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk });
    let hub_dir = out.path().join("hub_neg");
    export_signed(&db, &hub_cp, &hub_dir, &sk);
    edit_receipt(&hub_dir, 50, |r| {
        r.requester_pair_source = Some(REQUESTER_PAIR_SOURCE_LEGACY_DEFAULT.into());
        r.requester_pair_ref = None;
        r.requested_id_source = None;
        r.requester_pair = None;
        r.resolver_is_requester_source = Some(RESOLVER_IS_REQUESTER_BY_LABEL.into());
    });
    remanifest_and_resign(&hub_dir, &sk, false);
    assert_refused(&verify_bundle_dir(&hub_dir, &hub_trust).unwrap(), "receipt_event_mismatch");

    // (c3) legacy_default on a DEFAULT_ORG org bundle receipt refuses.
    let def_dir = out.path().join("def_neg");
    export_signed(&db, &def_cp.checkpoint_id, &def_dir, &sk);
    edit_receipt(&def_dir, 1, |r| {
        r.requester_pair_source = Some(REQUESTER_PAIR_SOURCE_LEGACY_DEFAULT.into());
        r.requester_pair_ref = None;
        r.requested_id_source = None;
        r.requester_pair = None;
        r.resolver_is_requester_source = Some(RESOLVER_IS_REQUESTER_BY_LABEL.into());
    });
    remanifest_and_resign(&def_dir, &sk, false);
    assert_refused(&verify_bundle_dir(&def_dir, &hub_trust).unwrap(), "receipt_event_mismatch");
}

#[test]
fn default_org_bundle_never_sees_migrated_non_default_approvals() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let canon = ua_core::canonical::to_string(&json!({ "title": "iso" }));
    let digest = sha256_hex(canon.as_bytes());
    let def_cp = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, created_at) VALUES ('org-b', 'org-b', 'Org B', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            ledger::append(
                tx,
                EventInput::new("default", "agent.task.created", json!({ "task_id": 1, "title": null }))
                    .by("builder-1"),
            )?;
            // Pre-migration org-b approval in DEFAULT_ORG: must stub as cross_org_events.
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, resolved_transport, created_at, updated_at, resolved_at) \
                 VALUES (60, 'org-b', 'task_add', ?1, 'org-b-bot', 'approved', 'org-b-human', 'ui', '2026-11-20T00:02:00Z', '2026-11-20T00:03:00Z', '2026-11-20T00:03:00Z')",
                [&canon],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.approval.resolved",
                    json!({
                        "approval_id": 60, "tool": "task_add", "decision": "approve",
                        "resolved_by": null, "transport": "ui", "payload_sha256": digest
                    }),
                )
                .by("system"),
            )?;
            // Post-migration org-b approval in org-b's own ledger: must NEVER appear in default's org bundle.
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, resolved_transport, created_at, updated_at, resolved_at) \
                 VALUES (61, 'org-b', 'task_add', ?1, 'org-b-secret-agent', 'approved', 'org-b-secret-human', 'ui', '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
                [&canon],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "org-b",
                    "agent.approval.requested",
                    json!({
                        "approval_id": 61, "tool": "task_add", "requested_by": "org-b-secret-agent",
                        "requested_by_kind": "agent", "requested_by_id": "ag-b-sec",
                        "payload_sha256": digest
                    }),
                )
                .by("org-b-secret-agent"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "org-b",
                    "agent.approval.resolved",
                    json!({
                        "approval_id": 61, "tool": "task_add", "decision": "approve",
                        "resolved_by": "org-b-secret-human", "resolved_by_kind": "user",
                        "resolved_by_id": "usr-b-sec", "transport": "ui",
                        "payload_sha256": digest, "resolver_is_requester": false
                    }),
                )
                .by("org-b-secret-human"),
            )?;
            Ok(seed_org_cp(tx, "cp-def-iso", "default", &sk, None)?.checkpoint_id)
        })
        .unwrap();

    let out = tempdir().unwrap();
    let dir = out.path().join("def_iso");
    export_signed(&db, &def_cp, &dir, &sk);
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");

    let events_raw = std::fs::read_to_string(dir.join("ledger/events.jsonl")).unwrap();
    assert!(!events_raw.contains("org-b-secret"), "migrated org-b labels leaked into default org bundle");
    let events: Vec<BundleLedgerEvent> = events_raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    // Only the 2 default-ledger rows (evidence.key.added, task.created, and the 1 pre-migration stub).
    let stubs: Vec<&BundleLedgerEvent> = events.iter().filter(|e| e.redacted).collect();
    assert_eq!(
        stubs.len(),
        1,
        "only pre-migration default-ledger org-b row stubs as cross_org_events: {events:?}"
    );
    assert_eq!(stubs[0].redacted_class.as_deref(), Some(CLASS_CROSS_ORG_EVENTS));
    assert!(events.iter().all(|e| e.org_id == "default"));
}

#[test]
fn legacy_default_ledger_approval_rows_preserve_withheld_and_unverified_verdicts() {
    use ua_store::evidence_bundle::{REQUESTER_PAIR_SOURCE_BUNDLE, ReceiptPair};
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let canon = ua_core::canonical::to_string(&json!({ "title": "legacy" }));
    let digest = sha256_hex(canon.as_bytes());
    let (org_cp, hub_cp) = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, created_at) VALUES ('org-b', 'org-b', 'Org B', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, resolved_transport, created_at, updated_at, resolved_at) \
                 VALUES (70, 'org-b', 'task_add', ?1, 'org-b-bot', 'approved', 'org-b-human', 'ui', '2026-11-20T00:02:00Z', '2026-11-20T00:03:00Z', '2026-11-20T00:03:00Z')",
                [&canon],
            )?;
            ledger::append(
                tx,
                EventInput::new("org-b", "agent.task.created", json!({ "task_id": 101, "title": null }))
                    .by("org-b-bot"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.approval.requested",
                    json!({
                        "approval_id": 70, "tool": "task_add", "requested_by": null,
                        "requested_by_kind": null, "requested_by_id": null,
                        "payload_sha256": digest
                    }),
                )
                .by("system"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.approval.resolved",
                    json!({
                        "approval_id": 70, "tool": "task_add", "decision": "approve",
                        "resolved_by": null, "resolved_by_kind": null, "resolved_by_id": null,
                        "transport": "ui", "payload_sha256": digest, "resolver_is_requester": false
                    }),
                )
                .by("system"),
            )?;
            let org_cp = seed_org_cp(tx, "cp-org-b-legacy", "org-b", &sk, None)?;
            let hub_cp = write_hub_cp_at_head(tx, "cp-hub-legacy", &sk, FIXTURE_KEY_ID)?;
            Ok((org_cp.checkpoint_id, hub_cp))
        })
        .unwrap();

    let out = tempdir().unwrap();
    let org_dir = out.path().join("org_legacy");
    export_signed(&db, &org_cp, &org_dir, &sk);
    let withheld: WithheldReport = read_json(&org_dir.join("withheld.json"));
    assert_eq!(withheld.classes.get(CLASS_APPROVALS_IN_DEFAULT_LEDGER), Some(&1));
    let v_org = verify_bundle_dir(&org_dir, &trust).unwrap();
    assert!(v_org.ok, "{v_org:?}");
    assert_eq!(v_org.approvals.status, ClaimStatus::Unverified, "{:?}", v_org.approvals);
    assert_eq!(
        v_org.separation_of_duties.status,
        ClaimStatus::NotApplicable,
        "{:?}",
        v_org.separation_of_duties
    );

    // Hub bundle redacts legacy Case A labels and refuses pairs on the legacy receipt.
    let hub_dir = out.path().join("hub_legacy");
    export_signed(&db, &hub_cp, &hub_dir, &sk);
    let rec: ApprovalReceipt = read_json(&hub_dir.join("approvals/70.json"));
    assert_eq!(rec.requester.label, LABEL_PLACEHOLDER);
    assert_eq!(rec.resolver.label, LABEL_PLACEHOLDER);
    assert_eq!(rec.requester_pair, None);
    assert_eq!(rec.resolver_pair, None);
    assert_eq!(rec.requester_pair_source, None);
    assert!(verify_bundle_dir(&hub_dir, &trust).unwrap().ok);

    edit_receipt(&hub_dir, 70, |r| {
        r.resolver_pair = Some(ReceiptPair { kind: "user".into(), id: "usr-forged".into() });
        r.requester_pair_source = Some(REQUESTER_PAIR_SOURCE_BUNDLE.into());
    });
    remanifest_and_resign(&hub_dir, &sk, false);
    assert_refused(&verify_bundle_dir(&hub_dir, &trust).unwrap(), "receipt_event_mismatch");
}

#[test]
fn hub_bundle_verifies_migrated_non_default_org_approval_pairs() {
    use ua_store::evidence_bundle::{
        REQUESTED_ID_BY_APPROVAL_ID, REQUESTER_PAIR_SOURCE_BUNDLE, RESOLVER_IS_REQUESTER_BY_PAIR, ReceiptPair,
    };
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let canon = ua_core::canonical::to_string(&json!({ "title": "both" }));
    let digest = sha256_hex(canon.as_bytes());
    let hub_cp = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, created_at) VALUES ('org-b', 'org-b', 'Org B', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            // Default org approval.
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, resolved_transport, created_at, updated_at, resolved_at) \
                 VALUES (80, 'default', 'task_add', ?1, 'builder-1', 'approved', 'operator', 'ui', '2026-11-20T00:02:00Z', '2026-11-20T00:03:00Z', '2026-11-20T00:03:00Z')",
                [&canon],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.approval.requested",
                    json!({
                        "approval_id": 80, "tool": "task_add", "requested_by": "builder-1",
                        "requested_by_kind": "agent", "requested_by_id": "ag-def-1",
                        "payload_sha256": digest
                    }),
                )
                .by("builder-1"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.approval.resolved",
                    json!({
                        "approval_id": 80, "tool": "task_add", "decision": "approve",
                        "resolved_by": "operator", "resolved_by_kind": "user",
                        "resolved_by_id": "usr-def-1", "transport": "ui",
                        "payload_sha256": digest, "resolver_is_requester": false
                    }),
                )
                .by("operator"),
            )?;
            // Migrated org-b approval in org-b's ledger.
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, resolved_transport, created_at, updated_at, resolved_at) \
                 VALUES (81, 'org-b', 'task_add', ?1, 'org-b-bot', 'approved', 'org-b-human', 'ui', '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
                [&canon],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "org-b",
                    "agent.approval.requested",
                    json!({
                        "approval_id": 81, "tool": "task_add", "requested_by": "org-b-bot",
                        "requested_by_kind": "agent", "requested_by_id": "ag-b-1",
                        "payload_sha256": digest
                    }),
                )
                .by("org-b-bot"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "org-b",
                    "agent.approval.resolved",
                    json!({
                        "approval_id": 81, "tool": "task_add", "decision": "approve",
                        "resolved_by": "org-b-human", "resolved_by_kind": "user",
                        "resolved_by_id": "usr-b-1", "transport": "ui",
                        "payload_sha256": digest, "resolver_is_requester": false
                    }),
                )
                .by("org-b-human"),
            )?;
            write_hub_cp_at_head(tx, "cp-hub-migrated-org", &sk, FIXTURE_KEY_ID)
        })
        .unwrap();

    let out = tempdir().unwrap();
    let dir = out.path().join("hub_migrated");
    export_signed(&db, &hub_cp, &dir, &sk);

    let r81: ApprovalReceipt = read_json(&dir.join("approvals/81.json"));
    assert_eq!(r81.org_id, "org-b");
    assert_eq!(r81.requester.label, "org-b-bot");
    assert_eq!(r81.resolver.label, "org-b-human");
    assert_eq!(r81.requester_pair, Some(ReceiptPair { kind: "agent".into(), id: "ag-b-1".into() }));
    assert_eq!(r81.resolver_pair, Some(ReceiptPair { kind: "user".into(), id: "usr-b-1".into() }));
    assert_eq!(r81.requester_pair_source.as_deref(), Some(REQUESTER_PAIR_SOURCE_BUNDLE));
    assert_eq!(r81.requested_id_source.as_deref(), Some(REQUESTED_ID_BY_APPROVAL_ID));
    assert_eq!(r81.resolver_is_requester_source.as_deref(), Some(RESOLVER_IS_REQUESTER_BY_PAIR));

    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    assert_eq!(v.approvals.status, ClaimStatus::Verified, "{:?}", v.approvals);
    assert_eq!(v.separation_of_duties.status, ClaimStatus::Verified, "{:?}", v.separation_of_duties);
    assert!(v.separation_of_duties.basis.contains("2 approve resolution(s)"), "{:?}", v.separation_of_duties);
}

/// #3107: A migrated non-default `org` bundle whose deliverable and approval
/// events live in its own ledger verifies artifact bindings, release state, and
/// completeness (never `Unverified`; `HubAsserted` when run links or policy
/// citations are unbound), refuses forged `not_provable_in_org_bundle` when
/// legacy default-ledger counts are 0, and refuses dropped revisions with
/// `artifact_index_incomplete`.
#[test]
fn non_default_org_bundle_verifies_migrated_artifacts_and_completeness() {
    let (sk, vk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: vk.clone() });
    let (_d, db) = open_test_db();
    let sha_rel = "a".repeat(64);
    let sha_unrel = "b".repeat(64);
    let canon = r#"{"destination":"out","revision_id":301}"#;
    let digest = sha256_hex(format!("deliverable_release\n{canon}").as_bytes());
    let org_cp = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) \
                 VALUES ('acme', 'acme', 'Acme', '[\"developer\",\"operator\"]', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &vk, "2026-11-20T00:00:00Z", None)?;
            tx.execute(
                "INSERT INTO tasks (id, org_id, title, created_at) \
                 VALUES (301, 'acme', 'Acme migrated deliverable', '2026-11-20T00:01:00Z')",
                [],
            )?;
            tx.execute(
                "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
                 VALUES (301, 'acme', 301, 'file', 'released-doc', 'acme-bot', '2026-11-20T00:03:00Z'), \
                        (302, 'acme', 301, 'commit', 'unreleased-commit', 'acme-bot', '2026-11-20T00:03:30Z')",
                [],
            )?;
            tx.execute(
                "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
                 VALUES (301, 'acme', 301, 1, ?1, 'acme-bot', '2026-11-20T00:03:00Z'), \
                        (302, 'acme', 302, 1, ?2, 'acme-bot', '2026-11-20T00:03:30Z')",
                params![sha_rel, sha_unrel],
            )?;
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, \
                 status, resolved_by, resolved_transport, created_at, updated_at, resolved_at) \
                 VALUES (320, 'acme', 'deliverable_release', ?1, 'acme-bot', \
                         'consumed', 'acme-human', 'ui', \
                         '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
                [&canon],
            )?;
            tx.execute(
                "INSERT INTO deliverable_releases (approval_id, revision_id, org_id, requester, approver, destination, \
                 root_identity, staging_id, workflow_revision, ownership_generation, released_at) \
                 VALUES (320, 301, 'acme', 'acme-bot', 'acme-human', 'out', 'root', 'stage', 1, 1, '2026-11-20T00:06:00Z')",
                [],
            )?;
            // All deliverable and approval events live in acme's own ledger (zero in default).
            ledger::append(
                tx,
                EventInput::new(
                    "acme",
                    "agent.deliverable.revised",
                    json!({
                        "org_id": "acme", "task_id": 301, "deliverable_id": 301, "kind": "file",
                        "revision_id": 301, "rev_no": 1, "identity": sha_rel, "size_bytes": 0
                    }),
                )
                .by("acme-bot"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "acme",
                    "agent.deliverable.revised",
                    json!({
                        "org_id": "acme", "task_id": 301, "deliverable_id": 302, "kind": "commit",
                        "revision_id": 302, "rev_no": 1, "identity": sha_unrel, "repo": "acme/repo"
                    }),
                )
                .by("acme-bot"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "acme",
                    "agent.approval.requested",
                    json!({
                        "approval_id": 320, "tool": "deliverable_release", "requested_by": "acme-bot",
                        "requested_by_kind": "agent", "requested_by_id": "ag-acme-1",
                        "payload_sha256": digest
                    }),
                )
                .by("acme-bot"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "acme",
                    "agent.approval.resolved",
                    json!({
                        "approval_id": 320, "tool": "deliverable_release", "decision": "approve",
                        "resolved_by": "acme-human", "resolved_by_kind": "user", "resolved_by_id": "usr-acme-1",
                        "transport": "ui", "payload_sha256": digest, "resolver_is_requester": false
                    }),
                )
                .by("acme-human"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "acme",
                    "agent.deliverable.released",
                    json!({
                        "task_id": 301, "deliverable_id": 301, "revision_id": 301, "sha256": sha_rel,
                        "size_bytes": 0, "approval_id": 320, "approver": "acme-human",
                        "destination": "out", "root_identity": "root"
                    }),
                )
                .by("acme-bot"),
            )?;
            let sum = compute_org_window_checkpoint(tx, "acme", "2026-11-01T00:00:00Z", "2099-12-31T23:59:59Z", None)?;
            let cp = Checkpoint {
                checkpoint_id: "cp-acme-migrated-art".into(),
                class: CheckpointClass::Org,
                org_id: Some("acme".into()),
                seq: None,
                hash: None,
                window: Some(sum.window),
                global_from_hash: Some(sum.global_from_hash),
                global_head_hash: Some(sum.global_head_hash),
                org_row_count: Some(sum.org_row_count),
                org_chain_hash: Some(sum.org_chain_hash),
                key_id: FIXTURE_KEY_ID.into(),
                signed_at: "2026-11-25T12:00:00Z".into(),
            };
            let d = checkpoint_write(tx, &cp, "2026-11-25T12:00:00Z")?;
            checkpoint_attach(tx, &cp.checkpoint_id, &sign_hex_digest(&sk, &d))?;
            Ok(cp.checkpoint_id)
        })
        .unwrap();

    let out = tempdir().unwrap();
    let dir = out.path().join("org_migrated");
    export_signed(&db, &org_cp, &dir, &sk);

    let withheld: WithheldReport = read_json(&dir.join("withheld.json"));
    assert_eq!(withheld.classes.get(CLASS_DELIVERABLES_IN_DEFAULT_LEDGER).copied().unwrap_or(0), 0);
    assert_eq!(withheld.classes.get(CLASS_APPROVALS_IN_DEFAULT_LEDGER).copied().unwrap_or(0), 0);

    let arts: Vec<ArtifactIndexEntry> = read_json(&dir.join("artifacts/index.json"));
    assert_eq!(arts.len(), 2);
    assert_eq!(arts[0].revision_id, 301);
    assert_eq!(arts[0].release_status, "released");
    assert!(arts[0].approval_id.is_some());
    assert_eq!(arts[1].revision_id, 302);
    assert_eq!(arts[1].release_status, "unreleased");

    // Migrated org-b bundle verifies artifacts without falling back to Unverified;
    // with no dispatch run link / policy config event in acme's ledger, it lands
    // explicitly on HubAsserted (never promoted to Verified or degraded to Unverified).
    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
    assert_eq!(v.artifacts.status, ClaimStatus::HubAsserted, "{:?}", v.artifacts);
    assert!(v.artifacts.basis.contains("hub-asserted"), "{:?}", v.artifacts);

    // 1. Forging not_provable_in_org_bundle on the unreleased artifact when legacy
    //    counts are 0 must refuse with broken_artifact_trace (never downgrade).
    let forged_np = out.path().join("forged_not_provable");
    export_signed(&db, &org_cp, &forged_np, &sk);
    let mut bad_arts = arts.clone();
    bad_arts[1].release_status = "not_provable_in_org_bundle".into();
    write_json(&forged_np.join("artifacts/index.json"), &bad_arts);
    remanifest_and_resign(&forged_np, &sk, false);
    assert_refused(&verify_bundle_dir(&forged_np, &trust).unwrap(), "broken_artifact_trace");

    // 2. Downgrading a provable release in the migrated org bundle to
    //    not_provable_in_org_bundle must refuse (caught as receipt_covers_mismatch
    //    when the approval receipt still covers the release).
    let downgraded = out.path().join("downgraded_release");
    export_signed(&db, &org_cp, &downgraded, &sk);
    let mut downgraded_arts = arts.clone();
    downgraded_arts[0].release_status = "not_provable_in_org_bundle".into();
    downgraded_arts[0].approval_id = None;
    write_json(&downgraded.join("artifacts/index.json"), &downgraded_arts);
    remanifest_and_resign(&downgraded, &sk, false);
    assert_refused(&verify_bundle_dir(&downgraded, &trust).unwrap(), "receipt_covers_mismatch");

    // 3. Dropping an org-b revision from artifacts/index.json must refuse with
    //    artifact_index_incomplete (Check 8 / ADV-3 active for migrated orgs).
    let dropped_dir = out.path().join("dropped_entry");
    export_signed(&db, &org_cp, &dropped_dir, &sk);
    let mut truncated = arts.clone();
    truncated.pop();
    write_json(&dropped_dir.join("artifacts/index.json"), &truncated);
    remanifest_and_resign(&dropped_dir, &sk, false);
    assert_refused(&verify_bundle_dir(&dropped_dir, &trust).unwrap(), "artifact_index_incomplete");
}

/// #3107 (CTO condition 3): `default`'s `org` bundle never sees another
/// organization's migrated `agent.deliverable.*` rows (not even as
/// `cross_org_events` stubs), while pre-migration foreign deliverable rows
/// sitting in `default` still stub as `cross_org_events`.
#[test]
fn default_org_bundle_never_sees_migrated_non_default_deliverables() {
    let (sk, vk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: vk.clone() });
    let (_d, db) = open_test_db();
    let sha_migrated = "c".repeat(64);
    let sha_legacy = "d".repeat(64);
    let def_cp = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) \
                 VALUES ('acme', 'acme', 'Acme', '[\"developer\",\"operator\"]', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &vk, "2026-11-20T00:00:00Z", None)?;
            tx.execute(
                "INSERT INTO tasks (id, org_id, title, created_at) \
                 VALUES (401, 'default', 'Default task', '2026-11-20T00:01:00Z'), \
                        (402, 'acme', 'Acme task', '2026-11-20T00:01:00Z')",
                [],
            )?;
            tx.execute(
                "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
                 VALUES (402, 'acme', 402, 'commit', 'acme-deliv', 'acme-bot', '2026-11-20T00:03:00Z')",
                [],
            )?;
            tx.execute(
                "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
                 VALUES (402, 'acme', 402, 1, ?1, 'acme-bot', '2026-11-20T00:03:00Z'), \
                        (403, 'acme', 402, 2, ?2, 'acme-bot', '2026-11-20T00:04:00Z')",
                params![sha_legacy, sha_migrated],
            )?;
            // One default-org event so default has an org checkpoint window.
            ledger::append(
                tx,
                EventInput::new("default", "agent.task.completed", json!({ "task_id": 401 })).by("builder-1"),
            )?;
            // One pre-migration foreign deliverable row sitting in DEFAULT_ORG: must stub as cross_org_events.
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.deliverable.revised",
                    json!({
                        "org_id": "acme", "task_id": 402, "deliverable_id": 402, "kind": "commit",
                        "revision_id": 402, "rev_no": 1, "identity": sha_legacy, "repo": "acme/legacy"
                    }),
                )
                .by("acme-bot"),
            )?;
            // One migrated acme deliverable row sitting in acme's own ledger: must NEVER appear in default's bundle.
            ledger::append(
                tx,
                EventInput::new(
                    "acme",
                    "agent.deliverable.revised",
                    json!({
                        "org_id": "acme", "task_id": 402, "deliverable_id": 402, "kind": "commit",
                        "revision_id": 403, "rev_no": 2, "identity": sha_migrated, "repo": "acme/migrated"
                    }),
                )
                .by("acme-bot"),
            )?;
            let sum = compute_org_window_checkpoint(tx, "default", "2026-11-01T00:00:00Z", "2099-12-31T23:59:59Z", None)?;
            let cp = Checkpoint {
                checkpoint_id: "cp-default-no-acme-deliv".into(),
                class: CheckpointClass::Org,
                org_id: Some("default".into()),
                seq: None,
                hash: None,
                window: Some(sum.window),
                global_from_hash: Some(sum.global_from_hash),
                global_head_hash: Some(sum.global_head_hash),
                org_row_count: Some(sum.org_row_count),
                org_chain_hash: Some(sum.org_chain_hash),
                key_id: FIXTURE_KEY_ID.into(),
                signed_at: "2026-11-25T12:00:00Z".into(),
            };
            let d = checkpoint_write(tx, &cp, "2026-11-25T12:00:00Z")?;
            checkpoint_attach(tx, &cp.checkpoint_id, &sign_hex_digest(&sk, &d))?;
            Ok(cp.checkpoint_id)
        })
        .unwrap();

    let out = tempdir().unwrap();
    let dir = out.path().join("default_org");
    export_signed(&db, &def_cp, &dir, &sk);

    let raw_events = std::fs::read_to_string(dir.join("ledger/events.jsonl")).unwrap();
    assert!(!raw_events.contains(&sha_migrated), "migrated acme revision must not appear in default bundle");
    assert!(!raw_events.contains("acme/migrated"));
    assert!(!raw_events.contains(&sha_legacy), "legacy acme revision must be stubbed, not in clear");
    assert!(!raw_events.contains("acme/legacy"));

    let lines: Vec<BundleLedgerEvent> = raw_events
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    // Default's ledger contains only default-org rows: evidence.key.added,
    // identity.actor.stamped_from, agent.task.completed (clear) + the 1 legacy
    // acme deliverable row (redacted cross_org_events stub). The migrated acme
    // row (org_id = 'acme') is completely absent — not even a stub.
    assert_eq!(lines.len(), 4, "{lines:?}");
    let redacted_rows: Vec<&BundleLedgerEvent> = lines.iter().filter(|l| l.redacted).collect();
    assert_eq!(redacted_rows.len(), 1, "{lines:?}");
    assert_eq!(redacted_rows[0].redacted_class.as_deref(), Some(CLASS_CROSS_ORG_EVENTS));
    assert!(lines.iter().all(|l| !l.channel.starts_with("agent.deliverable.")), "{lines:?}");

    let withheld: WithheldReport = read_json(&dir.join("withheld.json"));
    assert_eq!(withheld.classes.get(CLASS_CROSS_ORG_EVENTS), Some(&1));

    let v = verify_bundle_dir(&dir, &trust).unwrap();
    assert!(v.ok, "{v:?}");
}

/// #3153: Migrated non-default `agent.message.*` and `agent.mailbox.*` rows
/// live in their own organization's ledger partition: the org's own `org`
/// bundle stubs both as `private_messages` (zero body/label leakage, no
/// double-count against `message_index`), while `default`'s `org` bundle never
/// sees them at all (not even as stubs).
#[test]
fn org_bundle_stubs_migrated_messages_without_leaking_into_default_org_bundle() {
    let (sk, vk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: vk.clone() });
    let (_d, db) = open_test_db();
    let (acme_cp, default_cp) = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, created_at) \
                 VALUES ('acme', 'acme', 'Acme', '2026-11-20T00:00:00Z')",
                [],
            )?;
            key_add(tx, FIXTURE_KEY_ID, &vk, "2026-11-20T00:00:00Z", None)?;
            ledger::append(
                tx,
                EventInput::new("default", "agent.task.completed", json!({ "task_id": 1 })).by("builder-1"),
            )?;
            let msg_ev = ledger::append(
                tx,
                EventInput::new(
                    "acme",
                    "agent.message.handoff",
                    json!({
                        "message_id": "m-acme-1",
                        "act": "handoff",
                        "from_agent": "acme-sender",
                        "to_agent": "acme-receiver",
                        "body": "acme-secret-body-sentinel",
                        "task_id": 77,
                        "handoff": { "reviewed_head_sha": "a".repeat(40) }
                    }),
                )
                .by("acme-sender"),
            )?
            .unwrap();
            tx.execute(
                "ALTER TABLE message_index ADD COLUMN org_id TEXT NOT NULL DEFAULT 'default'",
                [],
            )?;
            tx.execute(
                "INSERT INTO message_index (org_id, message_id, recipient, sender, act, conversation_id, event_ulid, event_seq, created_at) \
                 VALUES ('acme', 'm-acme-1', 'acme-receiver', 'acme-sender', 'handoff', 'c-acme-1', ?1, ?2, ?3)",
                params![msg_ev.ulid, msg_ev.seq, msg_ev.created_at],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "acme",
                    "agent.mailbox.read",
                    json!({ "mailbox": "acme-receiver", "count": 1 }),
                )
                .by("acme-receiver"),
            )?;
            let def_sum = compute_org_window_checkpoint(
                tx,
                "default",
                "2026-11-01T00:00:00Z",
                "2099-12-31T23:59:59Z",
                None,
            )?;
            let cp_d = Checkpoint {
                checkpoint_id: "cp-def-msg".into(),
                class: CheckpointClass::Org,
                org_id: Some("default".into()),
                seq: None,
                hash: None,
                window: Some(def_sum.window),
                global_from_hash: Some(def_sum.global_from_hash),
                global_head_hash: Some(def_sum.global_head_hash),
                org_row_count: Some(def_sum.org_row_count),
                org_chain_hash: Some(def_sum.org_chain_hash),
                key_id: FIXTURE_KEY_ID.into(),
                signed_at: "2026-11-25T12:00:00Z".into(),
            };
            let dd = checkpoint_write(tx, &cp_d, "2026-11-25T12:00:00Z")?;
            checkpoint_attach(tx, &cp_d.checkpoint_id, &sign_hex_digest(&sk, &dd))?;

            let acme_sum = compute_org_window_checkpoint(
                tx,
                "acme",
                "2026-11-01T00:00:00Z",
                "2099-12-31T23:59:59Z",
                None,
            )?;
            let cp_a = Checkpoint {
                checkpoint_id: "cp-acme-msg".into(),
                class: CheckpointClass::Org,
                org_id: Some("acme".into()),
                seq: None,
                hash: None,
                window: Some(acme_sum.window),
                global_from_hash: Some(acme_sum.global_from_hash),
                global_head_hash: Some(acme_sum.global_head_hash),
                org_row_count: Some(acme_sum.org_row_count),
                org_chain_hash: Some(acme_sum.org_chain_hash),
                key_id: FIXTURE_KEY_ID.into(),
                signed_at: "2026-11-25T12:00:00Z".into(),
            };
            let da = checkpoint_write(tx, &cp_a, "2026-11-25T12:00:00Z")?;
            checkpoint_attach(tx, &cp_a.checkpoint_id, &sign_hex_digest(&sk, &da))?;
            Ok((cp_a.checkpoint_id, cp_d.checkpoint_id))
        })
        .unwrap();

    let out = tempdir().unwrap();
    let acme_dir = out.path().join("acme_org");
    export_signed(&db, &acme_cp, &acme_dir, &sk);
    let acme_raw = std::fs::read_to_string(acme_dir.join("ledger/events.jsonl")).unwrap();
    assert!(!acme_raw.contains("acme-secret-body-sentinel"));
    assert!(!acme_raw.contains("acme-sender"));
    assert!(!acme_raw.contains("acme-receiver"));
    let acme_lines: Vec<BundleLedgerEvent> =
        acme_raw.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(acme_lines.len(), 2, "{acme_lines:?}");
    assert!(
        acme_lines.iter().all(|l| l.redacted && l.redacted_class.as_deref() == Some(CLASS_PRIVATE_MESSAGES))
    );
    let acme_withheld: WithheldReport = read_json(&acme_dir.join("withheld.json"));
    // Exactly 2 private_messages (1 message stub + 1 mailbox stub); message_index row is NOT double-counted.
    assert_eq!(acme_withheld.classes.get(CLASS_PRIVATE_MESSAGES), Some(&2), "{acme_withheld:?}");
    assert!(verify_bundle_dir(&acme_dir, &trust).unwrap().ok);

    let def_dir = out.path().join("default_org");
    export_signed(&db, &default_cp, &def_dir, &sk);
    let def_raw = std::fs::read_to_string(def_dir.join("ledger/events.jsonl")).unwrap();
    assert!(!def_raw.contains("acme-secret-body-sentinel"));
    assert!(!def_raw.contains("acme-sender"));
    let def_lines: Vec<BundleLedgerEvent> =
        def_raw.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect();
    assert!(
        def_lines.iter().all(|l| !l.redacted),
        "migrated acme messages must not enter default bundle: {def_lines:?}"
    );
    let def_withheld: WithheldReport = read_json(&def_dir.join("withheld.json"));
    assert_eq!(def_withheld.classes.get(CLASS_PRIVATE_MESSAGES).copied().unwrap_or(0), 0);
    assert_eq!(def_withheld.classes.get(CLASS_CROSS_ORG_EVENTS).copied().unwrap_or(0), 0);
    assert!(verify_bundle_dir(&def_dir, &trust).unwrap().ok);
}

/// `#3155`: metadata-only `client_asserted` (`sdk.*`) rows in `evidence/rows.jsonl`
/// must match a redacted `unlisted_payload` stub in `ledger/events.jsonl`, carry
/// only validated provenance labels, and carry zero task/run/policy/approval
/// fields; forged or tampered rows are refused offline.
#[test]
fn client_asserted_sdk_rows_are_cross_checked_against_stubs() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust = BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk });
    let (_d, db, cp) = seed_hub_rows(&[("sdk.note", json!({ "note": "client-only-secret-text" }))]);
    let base = tempdir().unwrap();
    let dir = base.path().join("clean");
    export_signed(&db, &cp, &dir, &sk);

    // Baseline verifies and carries zero client payload text.
    let raw_rows = std::fs::read_to_string(dir.join("evidence/rows.jsonl")).unwrap();
    assert!(!raw_rows.contains("client-only-secret-text"));
    let orig_rows: Vec<EvidenceRow> =
        raw_rows.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect();
    let sdk_idx = orig_rows.iter().position(|r| r.kind == "sdk.note").expect("sdk.note evidence row present");
    assert_eq!(orig_rows[sdk_idx].labels[0], "client_asserted");
    assert_eq!(orig_rows[sdk_idx].labels[1], "untrusted");
    assert!(verify_bundle_dir(&dir, &trust).unwrap().ok);

    let check_refused = |label: &str, mutate: &dyn Fn(&mut EvidenceRow)| {
        let mut rows = orig_rows.clone();
        mutate(&mut rows[sdk_idx]);
        let work = tempdir().unwrap();
        let copy = work.path().join("b");
        export_signed(&db, &cp, &copy, &sk);
        let mut buf = Vec::new();
        for r in &rows {
            buf.extend_from_slice(&to_canonical_bytes(r).unwrap());
            buf.push(b'\n');
        }
        std::fs::write(copy.join("evidence/rows.jsonl"), buf).unwrap();
        remanifest_and_resign(&copy, &sk, false);
        let v = verify_bundle_dir(&copy, &trust).unwrap();
        assert!(!v.ok, "{label}: forged client_asserted row was accepted: {v:?}");
        assert_eq!(v.reason.as_deref(), Some("evidence_row_mismatch"), "{label}: {v:?}");
    };

    check_refused("missing stub ulid", &|r| r.id = "01ZZZZZZZZZZZZZZZZZZZZZZZZ".into());
    check_refused("forged task_id", &|r| r.task_id = Some(42));
    check_refused("dropped untrusted label", &|r| r.labels = vec!["client_asserted".into()]);
    check_refused("free-text author label", &|r| {
        r.labels = vec!["client_asserted".into(), "untrusted".into(), "author:bad actor name".into()];
    });
    check_refused("mismatched org_id", &|r| r.org_id = "other-org".into());
    check_refused("mismatched created_at", &|r| r.created_at = "2020-01-01T00:00:00Z".into());
}

/// `#3155` B1 regression: a pre-upgrade non-default `sdk.*` row sitting in the
/// `default` ledger partition must NOT become a `client_asserted` evidence row
/// in a `default` organization bundle (no foreign `author:` label or channel
/// leak), while a default-owned `sdk.*` row still emits its metadata row.
#[test]
fn legacy_foreign_sdk_row_in_default_partition_stays_bare_stub_in_default_org_bundle() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_dir, db) = open_test_db();
    db.write(|tx| {
        tx.execute_batch(
            "INSERT OR IGNORE INTO orgs (id, slug, display_name, created_at)
             VALUES ('org-b', 'org-b', 'Org B', '2026-11-20T00:00:00Z');
             CREATE TABLE IF NOT EXISTS agents (org_id TEXT NOT NULL, label TEXT NOT NULL);
             INSERT INTO agents (org_id, label) VALUES ('default', 'def-agent-only'), ('org-b', 'orgb-secret-agent');",
        )?;
        key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-25T00:00:00Z", None)?;
        // 1. Legacy pre-upgrade org-b sdk.* row sitting in the default partition (no actor.org_id).
        append_legacy_actor_row(
            tx,
            "default",
            "sdk.orgb_private_channel",
            &json!({ "note": "org-b-secret-body" }),
            "orgb-secret-agent",
        );
        // 2. Legacy default-only sdk.* row in default partition (uniquely owned by default).
        append_legacy_actor_row(
            tx,
            "default",
            "sdk.default_legacy",
            &json!({ "note": "default-legacy-body" }),
            "def-agent-only",
        );
        // 3. Negative: legacy org-b sdk.* row forging payload org_id / actor.org_id = "default"
        //    must STILL stay a bare stub (sdk.* payloads are client-written and never decide ownership).
        append_legacy_actor_row(
            tx,
            "default",
            "sdk.orgb_forged_default_claim",
            &json!({
                "note": "org-b-forged-body",
                "org_id": "default",
                "actor": { "org_id": "default", "kind": "agent", "id": "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b" }
            }),
            "orgb-secret-agent",
        );
        Ok(())
    })
    .unwrap();

    let cp_id = db
        .write(|tx| {
            let head: String = tx.query_row(
                "SELECT entry_hash FROM event_log WHERE entry_hash IS NOT NULL ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?;
            let mut chain = String::new();
            let mut count = 0i64;
            let mut stmt = tx.prepare(
                "SELECT entry_hash FROM event_log WHERE org_id = 'default' AND entry_hash IS NOT NULL ORDER BY seq ASC",
            )?;
            for h in stmt.query_map([], |r| r.get::<_, String>(0))? {
                chain = org_chain_fold(&chain, &h?);
                count += 1;
            }
            drop(stmt);
            let cp = Checkpoint {
                checkpoint_id: "cp-default-b1".into(),
                class: CheckpointClass::Org,
                org_id: Some("default".into()),
                window: Some(Window {
                    start: "2026-01-01T00:00:00Z".into(),
                    end: "2027-01-01T00:00:00Z".into(),
                }),
                seq: None,
                hash: None,
                global_from_hash: Some(GENESIS_HASH.into()),
                global_head_hash: Some(head),
                org_row_count: Some(count),
                org_chain_hash: Some(chain),
                key_id: FIXTURE_KEY_ID.into(),
                signed_at: "2026-11-25T12:00:00Z".into(),
            };
            let digest = checkpoint_write(tx, &cp, "2026-11-25T12:00:00Z")?;
            checkpoint_attach(tx, &cp.checkpoint_id, &sign_hex_digest(&sk, &digest))?;
            snapshot_checkpoint(tx, &cp.checkpoint_id, "2026-11-25T12:00:00Z")?;
            Ok(cp.checkpoint_id)
        })
        .unwrap();

    let out = tempdir().unwrap();
    let def_dir = out.path().join("default_org");
    export_signed(&db, &cp_id, &def_dir, &sk);
    assert!(verify_bundle_dir(&def_dir, &trust).unwrap().ok);

    let rows_raw = std::fs::read_to_string(def_dir.join("evidence/rows.jsonl")).unwrap();
    assert!(
        !rows_raw.contains("orgb-secret-agent"),
        "foreign originator leaked into default rows.jsonl: {rows_raw}"
    );
    assert!(
        !rows_raw.contains("sdk.orgb_private_channel"),
        "foreign sdk channel leaked into default rows.jsonl: {rows_raw}"
    );
    assert!(!rows_raw.contains("org-b-secret-body"));
    assert!(!rows_raw.contains("org-b-forged-body"));
    let rows: Vec<EvidenceRow> =
        rows_raw.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect();
    let kinds: Vec<&str> = rows.iter().map(|r| r.kind.as_str()).collect();
    assert!(kinds.contains(&"sdk.default_legacy"), "default-only legacy sdk row missing: {rows:?}");
    assert!(
        !kinds.contains(&"sdk.orgb_private_channel"),
        "legacy foreign sdk row must stay a bare stub: {rows:?}"
    );
    assert!(
        !kinds.contains(&"sdk.orgb_forged_default_claim"),
        "forged payload org_id / actor.org_id must never emit a default client_asserted row: {rows:?}"
    );

    // All three sdk.* ledger rows are still present as redacted unlisted_payload stubs.
    let ledger_raw = std::fs::read_to_string(def_dir.join("ledger/events.jsonl")).unwrap();
    let events: Vec<BundleLedgerEvent> = ledger_raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let stubs: Vec<&BundleLedgerEvent> = events.iter().filter(|e| e.redacted).collect();
    assert_eq!(stubs.len(), 3, "{stubs:?}");
    assert!(stubs.iter().all(|e| e.redacted_class.as_deref() == Some(CLASS_UNLISTED_PAYLOAD)));
}

/// `#3174` regression: `default_only_sdk_originators` must also inspect
/// `agent_tokens`, `agent_sessions`, and `principal_names` (case-insensitively
/// on foreign claims) so a foreign organization claiming a label only in one of
/// those tables prevents legacy `default`-partition `sdk.*` rows with that
/// originator from emitting `client_asserted` metadata rows into a `default`
/// org bundle.
#[test]
fn default_only_sdk_originators_excludes_foreign_tokens_sessions_and_principal_names() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_dir, db) = open_test_db();
    db.write(|tx| {
        tx.execute_batch(
            "INSERT OR IGNORE INTO orgs (id, slug, display_name, created_at)
             VALUES ('org-b', 'org-b', 'Org B', '2026-11-20T00:00:00Z');
             CREATE TABLE IF NOT EXISTS agents (org_id TEXT NOT NULL, label TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS principal_names (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 org_id TEXT NOT NULL,
                 kind TEXT NOT NULL,
                 id TEXT NOT NULL,
                 label TEXT NOT NULL COLLATE NOCASE
             );
             INSERT INTO agents (org_id, label) VALUES
                 ('default', 'shared-tok'),
                 ('default', 'shared-sess'),
                 ('default', 'shared-pname'),
                 ('default', 'def-only-builder');
             INSERT INTO agent_tokens (org_id, agent_label, token_hash) VALUES
                 ('org-b', 'shared-tok', 'hash-orgb-1');
             INSERT INTO agent_sessions (id, org_id, agent, started_at) VALUES
                 ('sess-orgb-1', 'org-b', 'shared-sess', '2026-11-20T00:00:00Z');
             INSERT INTO principal_names (org_id, kind, id, label) VALUES
                 ('org-b', 'agent', 'p-orgb-1', 'Shared-Pname');",
        )?;
        key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-25T00:00:00Z", None)?;
        append_legacy_actor_row(tx, "default", "sdk.orgb_token_row", &json!({ "k": 1 }), "shared-tok");
        append_legacy_actor_row(tx, "default", "sdk.orgb_session_row", &json!({ "k": 2 }), "shared-sess");
        append_legacy_actor_row(tx, "default", "sdk.orgb_pname_row", &json!({ "k": 3 }), "shared-pname");
        append_legacy_actor_row(tx, "default", "sdk.def_unique_row", &json!({ "k": 4 }), "def-only-builder");
        Ok(())
    })
    .unwrap();

    let cp_id = db
        .write(|tx| {
            let head: String = tx.query_row(
                "SELECT entry_hash FROM event_log WHERE entry_hash IS NOT NULL ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?;
            let mut chain = String::new();
            let mut count = 0i64;
            let mut stmt = tx.prepare(
                "SELECT entry_hash FROM event_log WHERE org_id = 'default' AND entry_hash IS NOT NULL ORDER BY seq ASC",
            )?;
            for h in stmt.query_map([], |r| r.get::<_, String>(0))? {
                chain = org_chain_fold(&chain, &h?);
                count += 1;
            }
            drop(stmt);
            let cp = Checkpoint {
                checkpoint_id: "cp-default-3174".into(),
                class: CheckpointClass::Org,
                org_id: Some("default".into()),
                window: Some(Window {
                    start: "2026-01-01T00:00:00Z".into(),
                    end: "2027-01-01T00:00:00Z".into(),
                }),
                seq: None,
                hash: None,
                global_from_hash: Some(GENESIS_HASH.into()),
                global_head_hash: Some(head),
                org_row_count: Some(count),
                org_chain_hash: Some(chain),
                key_id: FIXTURE_KEY_ID.into(),
                signed_at: "2026-11-25T12:00:00Z".into(),
            };
            let digest = checkpoint_write(tx, &cp, "2026-11-25T12:00:00Z")?;
            checkpoint_attach(tx, &cp.checkpoint_id, &sign_hex_digest(&sk, &digest))?;
            snapshot_checkpoint(tx, &cp.checkpoint_id, "2026-11-25T12:00:00Z")?;
            Ok(cp.checkpoint_id)
        })
        .unwrap();

    let out = tempdir().unwrap();
    let def_dir = out.path().join("default_org");
    export_signed(&db, &cp_id, &def_dir, &sk);
    assert!(verify_bundle_dir(&def_dir, &trust).unwrap().ok);

    let rows_raw = std::fs::read_to_string(def_dir.join("evidence/rows.jsonl")).unwrap();
    for forbidden in [
        "sdk.orgb_token_row",
        "sdk.orgb_session_row",
        "sdk.orgb_pname_row",
        "shared-tok",
        "shared-sess",
        "shared-pname",
    ] {
        assert!(!rows_raw.contains(forbidden), "foreign label/channel {forbidden} leaked: {rows_raw}");
    }
    let rows: Vec<EvidenceRow> =
        rows_raw.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect();
    let sdk_kinds: Vec<&str> =
        rows.iter().filter(|r| r.kind.starts_with("sdk.")).map(|r| r.kind.as_str()).collect();
    assert_eq!(sdk_kinds, vec!["sdk.def_unique_row"], "only default-only sdk row should emit: {rows:?}");
}

/// `#3431` Part A: with org-local agent labels (`#2790`), two organizations may
/// hold the same label (or ASCII case variant). In a `default` org bundle,
/// `default`-partition `sdk.*` rows from any colliding originator must
/// deterministically fail closed (kept as bare `unlisted_payload` stubs in
/// `ledger/events.jsonl`, omitted from `evidence/rows.jsonl`), while
/// non-colliding `default` originators, non-default `org` bundles, and `hub`
/// bundles still emit their `client_asserted` metadata rows with their own
/// `org_id`.
#[test]
fn colliding_sdk_originator_across_orgs_fails_closed_in_default_bundle_only() {
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_dir, db) = open_test_db();
    db.write(|tx| {
        tx.execute_batch(
            "INSERT OR IGNORE INTO orgs (id, slug, display_name, created_at)
             VALUES ('org-b', 'org-b', 'Org B', '2026-11-20T00:00:00Z');
             CREATE TABLE IF NOT EXISTS agents (org_id TEXT NOT NULL, label TEXT NOT NULL);
             INSERT INTO agents (org_id, label) VALUES
                 ('default', 'builder-1'),
                 ('org-b',   'builder-1'),
                 ('default', 'reviewer-1'),
                 ('org-b',   'Reviewer-1'),
                 ('default', 'default-only-builder');",
        )?;
        key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-25T00:00:00Z", None)?;
        // Default-partition sdk.* rows: exact collision, ASCII case collision, and unique default-only.
        append_legacy_actor_row(tx, "default", "sdk.def_colliding_exact", &json!({ "k": 1 }), "builder-1");
        append_legacy_actor_row(tx, "default", "sdk.def_colliding_case", &json!({ "k": 2 }), "reviewer-1");
        append_legacy_actor_row(tx, "default", "sdk.def_unique", &json!({ "k": 3 }), "default-only-builder");
        // Non-default org-b partition sdk.* rows with the colliding labels.
        append_legacy_actor_row(tx, "org-b", "sdk.orgb_colliding_exact", &json!({ "k": 4 }), "builder-1");
        append_legacy_actor_row(tx, "org-b", "sdk.orgb_colliding_case", &json!({ "k": 5 }), "Reviewer-1");
        Ok(())
    })
    .unwrap();

    let (cp_default, cp_orgb, cp_hub) = db
        .write(|tx| {
            let (head_seq, head_hash): (i64, String) = tx.query_row(
                "SELECT seq, entry_hash FROM event_log WHERE entry_hash IS NOT NULL ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let org_chain = |org: &str| -> ua_core::UaResult<(String, i64)> {
                let mut chain = String::new();
                let mut count = 0i64;
                let mut stmt = tx.prepare(
                    "SELECT entry_hash FROM event_log WHERE org_id = ?1 AND entry_hash IS NOT NULL ORDER BY seq ASC",
                )?;
                for h in stmt.query_map([org], |r| r.get::<_, String>(0))? {
                    chain = org_chain_fold(&chain, &h?);
                    count += 1;
                }
                Ok((chain, count))
            };
            let (def_chain, def_count) = org_chain("default")?;
            let (orgb_chain, orgb_count) = org_chain("org-b")?;

            let mk_org_cp = |id: &str, org: &str, chain: String, count: i64| Checkpoint {
                checkpoint_id: id.into(),
                class: CheckpointClass::Org,
                org_id: Some(org.into()),
                window: Some(Window {
                    start: "2026-01-01T00:00:00Z".into(),
                    end: "2027-01-01T00:00:00Z".into(),
                }),
                seq: None,
                hash: None,
                global_from_hash: Some(GENESIS_HASH.into()),
                global_head_hash: Some(head_hash.clone()),
                org_row_count: Some(count),
                org_chain_hash: Some(chain),
                key_id: FIXTURE_KEY_ID.into(),
                signed_at: "2026-11-25T12:00:00Z".into(),
            };

            let cp_def = mk_org_cp("cp-default-3431", "default", def_chain, def_count);
            let cp_b = mk_org_cp("cp-orgb-3431", "org-b", orgb_chain, orgb_count);
            let cp_h = Checkpoint {
                checkpoint_id: "cp-hub-3431".into(),
                class: CheckpointClass::Hub,
                org_id: None,
                window: None,
                seq: Some(head_seq),
                hash: Some(head_hash.clone()),
                global_from_hash: None,
                global_head_hash: None,
                org_row_count: None,
                org_chain_hash: None,
                key_id: FIXTURE_KEY_ID.into(),
                signed_at: "2026-11-25T12:00:00Z".into(),
            };
            for cp in [&cp_def, &cp_b, &cp_h] {
                let digest = checkpoint_write(tx, cp, "2026-11-25T12:00:00Z")?;
                checkpoint_attach(tx, &cp.checkpoint_id, &sign_hex_digest(&sk, &digest))?;
                snapshot_checkpoint(tx, &cp.checkpoint_id, "2026-11-25T12:00:00Z")?;
            }
            Ok((cp_def.checkpoint_id, cp_b.checkpoint_id, cp_h.checkpoint_id))
        })
        .unwrap();

    let out = tempdir().unwrap();

    // 1. Default org bundle: colliding sdk.* originators fail closed (bare stubs, no EvidenceRow),
    //    and repeated exports of the same frozen checkpoint are byte-identical.
    let def_dir_1 = out.path().join("default_org_1");
    let def_dir_2 = out.path().join("default_org_2");
    export_signed(&db, &cp_default, &def_dir_1, &sk);
    export_signed(&db, &cp_default, &def_dir_2, &sk);
    assert!(verify_bundle_dir(&def_dir_1, &trust).unwrap().ok);
    assert!(verify_bundle_dir(&def_dir_2, &trust).unwrap().ok);

    let def_rows_raw_1 = std::fs::read_to_string(def_dir_1.join("evidence/rows.jsonl")).unwrap();
    let def_rows_raw_2 = std::fs::read_to_string(def_dir_2.join("evidence/rows.jsonl")).unwrap();
    assert_eq!(def_rows_raw_1, def_rows_raw_2, "default bundle rows.jsonl must be deterministic");
    assert_eq!(
        std::fs::read_to_string(def_dir_1.join("ledger/events.jsonl")).unwrap(),
        std::fs::read_to_string(def_dir_2.join("ledger/events.jsonl")).unwrap(),
        "default bundle ledger/events.jsonl must be deterministic"
    );

    let def_rows: Vec<EvidenceRow> = def_rows_raw_1
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let def_sdk_kinds: Vec<&str> =
        def_rows.iter().filter(|r| r.kind.starts_with("sdk.")).map(|r| r.kind.as_str()).collect();
    assert_eq!(
        def_sdk_kinds,
        vec!["sdk.def_unique"],
        "colliding default sdk.* originators must fail closed in default org bundle: {def_rows:?}"
    );
    let def_unique_row = def_rows.iter().find(|r| r.kind == "sdk.def_unique").expect("sdk.def_unique row");
    assert!(def_unique_row.labels.contains(&"author:default-only-builder".to_string()));
    assert!(def_unique_row.labels.contains(&"client_asserted".to_string()));
    assert!(def_unique_row.labels.contains(&"untrusted".to_string()));
    let def_ledger: Vec<BundleLedgerEvent> = std::fs::read_to_string(def_dir_1.join("ledger/events.jsonl"))
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let def_unlisted: Vec<&BundleLedgerEvent> = def_ledger
        .iter()
        .filter(|e| e.redacted && e.redacted_class.as_deref() == Some(CLASS_UNLISTED_PAYLOAD))
        .collect();
    assert_eq!(
        def_unlisted.len(),
        3,
        "all 3 default-partition sdk.* rows must stay as unlisted_payload stubs: {def_unlisted:?}"
    );

    // 2. Non-default org-b bundle: unaffected by label collisions with default.
    let orgb_dir = out.path().join("orgb_org");
    export_signed(&db, &cp_orgb, &orgb_dir, &sk);
    assert!(verify_bundle_dir(&orgb_dir, &trust).unwrap().ok);
    let orgb_rows: Vec<EvidenceRow> = std::fs::read_to_string(orgb_dir.join("evidence/rows.jsonl"))
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let orgb_sdk: Vec<(&str, &str)> = orgb_rows
        .iter()
        .filter(|r| r.kind.starts_with("sdk."))
        .map(|r| (r.org_id.as_str(), r.kind.as_str()))
        .collect();
    assert_eq!(
        orgb_sdk,
        vec![("org-b", "sdk.orgb_colliding_exact"), ("org-b", "sdk.orgb_colliding_case")],
        "org-b org bundle must still emit its colliding-label sdk.* metadata rows: {orgb_rows:?}"
    );
    assert!(orgb_rows.iter().any(|r| r.labels.contains(&"author:builder-1".to_string())));
    assert!(orgb_rows.iter().any(|r| r.labels.contains(&"author:Reviewer-1".to_string())));

    // 3. Hub bundle: emits all 5 sdk.* metadata rows with distinct org_id attribution.
    let hub_dir = out.path().join("hub");
    export_signed(&db, &cp_hub, &hub_dir, &sk);
    assert!(verify_bundle_dir(&hub_dir, &trust).unwrap().ok);
    let hub_rows: Vec<EvidenceRow> = std::fs::read_to_string(hub_dir.join("evidence/rows.jsonl"))
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let hub_sdk: Vec<(&str, &str)> = hub_rows
        .iter()
        .filter(|r| r.kind.starts_with("sdk."))
        .map(|r| (r.org_id.as_str(), r.kind.as_str()))
        .collect();
    assert_eq!(
        hub_sdk,
        vec![
            ("default", "sdk.def_colliding_exact"),
            ("default", "sdk.def_colliding_case"),
            ("default", "sdk.def_unique"),
            ("org-b", "sdk.orgb_colliding_exact"),
            ("org-b", "sdk.orgb_colliding_case"),
        ],
        "hub bundle must emit all sdk.* metadata rows with distinct org_id: {hub_rows:?}"
    );
}

/// `#3174` regression: ephemeral org exports must allow a `window_to` preceding
/// the organization's first hashed event as an empty window (when `window_from`
/// is omitted) and reject `from_org_seq` pointing past `window_to`.
#[test]
fn ephemeral_org_bundle_guards_from_org_seq_against_window_to_and_allows_empty_pre_history_window() {
    let (_dir, db) = open_test_db();
    db.write(|tx| {
        tx.execute_batch(
            "INSERT OR IGNORE INTO orgs (id, slug, display_name, created_at)
             VALUES ('acme', 'acme', 'Acme', '2026-11-20T00:00:00Z');",
        )?;
        let mut prev = GENESIS_HASH.to_string();
        for (ulid, channel, ts) in [
            ("01TEST31740000000000000001", "agent.task.created", "2026-11-22T10:00:00Z"),
            ("01TEST31740000000000000002", "agent.task.updated", "2026-11-24T10:00:00Z"),
        ] {
            let payload_str = ua_core::canonical::to_string(&json!({ "org_id": "acme", "task_id": 1 }));
            let hash = compute_entry_hash_v2(
                Some(&prev),
                ulid,
                channel,
                &payload_str,
                Some("builder-1"),
                None,
                None,
                ts,
                None,
                "acme",
            );
            tx.execute(
                "INSERT INTO event_log (ulid, channel, payload, originator, created_at, prev_hash, entry_hash, org_id, hash_v) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 2)",
                params![ulid, channel, payload_str, "builder-1", ts, prev, hash, "acme"],
            )?;
            prev = hash;
        }
        Ok(())
    })
    .unwrap();

    // 1. window_from omitted + window_to before org's first hashed event -> empty window, not an error.
    let empty_bundle = db
        .read(|conn| {
            export_org_bundle_in_memory(
                conn,
                &OrgBundleExportOptions {
                    org_id: "acme".into(),
                    window_from: None,
                    window_to: Some("2026-11-21T00:00:00Z".into()),
                    from_org_seq: None,
                    checkpoint_id: None,
                    exported_at: "2026-11-25T12:00:00Z".into(),
                    host: "test-host".into(),
                    tool_version: "0.1.0-test".into(),
                    key_id: None,
                    ..Default::default()
                },
            )
        })
        .expect("pre-history window_to without window_from should succeed as empty window");
    let cp_file: BundleCheckpointFile =
        serde_json::from_str(&empty_bundle.files["ledger/checkpoint.json"]).unwrap();
    assert_eq!(cp_file.checkpoint.org_row_count, Some(0));
    assert_eq!(
        cp_file.checkpoint.window,
        Some(Window { start: "2026-11-21T00:00:00Z".into(), end: "2026-11-21T00:00:00Z".into() })
    );
    assert!(empty_bundle.files["ledger/events.jsonl"].trim().is_empty());

    // 2. from_org_seq=2 points to e2 (2026-11-24) which is after window_to (2026-11-23) -> refused.
    let err = db
        .read(|conn| {
            export_org_bundle_in_memory(
                conn,
                &OrgBundleExportOptions {
                    org_id: "acme".into(),
                    window_from: None,
                    window_to: Some("2026-11-23T00:00:00Z".into()),
                    from_org_seq: Some(2),
                    checkpoint_id: None,
                    exported_at: "2026-11-25T12:00:00Z".into(),
                    host: "test-host".into(),
                    tool_version: "0.1.0-test".into(),
                    key_id: None,
                    ..Default::default()
                },
            )
        })
        .unwrap_err()
        .to_string();
    assert!(err.contains("falls after window_to"), "unexpected error: {err}");

    // 3. from_org_seq=1 points to e1 (2026-11-22 <= window_to 2026-11-23) -> succeeds with 0 new rows.
    let ok_bundle = db
        .read(|conn| {
            export_org_bundle_in_memory(
                conn,
                &OrgBundleExportOptions {
                    org_id: "acme".into(),
                    window_from: None,
                    window_to: Some("2026-11-23T00:00:00Z".into()),
                    from_org_seq: Some(1),
                    checkpoint_id: None,
                    exported_at: "2026-11-25T12:00:00Z".into(),
                    host: "test-host".into(),
                    tool_version: "0.1.0-test".into(),
                    key_id: None,
                    ..Default::default()
                },
            )
        })
        .expect("from_org_seq at or before window_to should succeed");
    let ok_cp: BundleCheckpointFile =
        serde_json::from_str(&ok_bundle.files["ledger/checkpoint.json"]).unwrap();
    assert_eq!(ok_cp.checkpoint.org_row_count, Some(1));
    assert!(ok_bundle.files["ledger/events.jsonl"].trim().is_empty());
}

/// `#3164` regression: oversized inline org exports fail closed with
/// `bundle_too_large` once the running byte cap exceeds `INLINE_BUNDLE_MAX_BYTES`.
#[test]
fn inline_org_bundle_exceeding_max_bytes_fails_with_bundle_too_large() {
    let (_dir, db) = open_test_db();
    db.write(|tx| {
        tx.execute_batch(
            "INSERT OR IGNORE INTO orgs (id, slug, display_name, created_at)
             VALUES ('acme', 'acme', 'Acme', '2026-11-20T00:00:00Z');",
        )?;
        // ~6,500 redacted org rows (~370 bytes each in ledger/events.jsonl) > 2 MiB.
        let mut prev = GENESIS_HASH.to_string();
        for i in 1..=6_500u32 {
            let ulid = format!("01BIG316400000000000{:06}", i);
            let channel = "agent.task.updated";
            let payload_str = ua_core::canonical::to_string(&json!({
                "org_id": "acme",
                "task_id": i,
                "status": "doing",
            }));
            let ts = "2026-11-22T10:00:00Z";
            let hash = compute_entry_hash_v2(
                Some(&prev),
                &ulid,
                channel,
                &payload_str,
                Some("builder-1"),
                None,
                None,
                ts,
                None,
                "acme",
            );
            tx.execute(
                "INSERT INTO event_log (ulid, channel, payload, originator, created_at, prev_hash, entry_hash, org_id, hash_v) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 2)",
                params![ulid, channel, payload_str, "builder-1", ts, prev, hash, "acme"],
            )?;
            prev = hash;
        }
        Ok(())
    })
    .unwrap();

    let err = db
        .read(|conn| {
            export_org_bundle_in_memory(
                conn,
                &OrgBundleExportOptions {
                    org_id: "acme".into(),
                    window_from: None,
                    window_to: None,
                    from_org_seq: None,
                    checkpoint_id: None,
                    exported_at: "2026-11-25T12:00:00Z".into(),
                    host: "test-host".into(),
                    tool_version: "0.1.0-test".into(),
                    key_id: None,
                    ..Default::default()
                },
            )
        })
        .unwrap_err();
    assert_eq!(err.reason_code(), Some("bundle_too_large"), "unexpected error: {err}");
}

/// Sign an exported `ua.evidence.bundle.v4` directory offline by writing
/// `attestation.dsse.json` (canonical JCS in-toto Statement v1 + PureEdDSA
/// over raw PAE).
fn sign_v4_bundle_dir(dir: &Path, seed: [u8; 32]) {
    use ua_store::evidence_bundle::{
        ATTESTATION_DSSE_FILE, DSSE_PAYLOAD_TYPE_IN_TOTO, build_v4_attestation_statement,
        default_predicate_type_for_format, sign_dsse_ed25519, to_jcs_bytes,
    };
    let manifest_bytes = std::fs::read(dir.join("manifest.json")).unwrap();
    let manifest: BundleManifest = serde_json::from_slice(&manifest_bytes).unwrap();
    let cp_file: BundleCheckpointFile =
        serde_json::from_slice(&std::fs::read(dir.join("ledger/checkpoint.json")).unwrap()).unwrap();
    let predicate_type = default_predicate_type_for_format(&manifest.format);
    let stmt = build_v4_attestation_statement(&manifest, &manifest_bytes, &cp_file, predicate_type).unwrap();
    let payload_bytes = to_jcs_bytes(&stmt).unwrap();
    let sk = SigningKey::from_bytes(&seed);
    let env = sign_dsse_ed25519(&sk, &cp_file.checkpoint.key_id, DSSE_PAYLOAD_TYPE_IN_TOTO, &payload_bytes);
    std::fs::write(dir.join(ATTESTATION_DSSE_FILE), to_jcs_bytes(&env).unwrap()).unwrap();
}

/// Slice S3 (#3376): opt-in `ua.evidence.bundle.v4` export (hub + org),
/// offline DSSE signing, unified Check 1–12 verification, tamper refusals,
/// legacy `manifest.sig` ignorance, and unchanged `v3` default.
#[test]
fn v4_export_hub_and_org_sign_dsse_verify_and_tamper_checks() {
    use ua_store::evidence_bundle::{
        ATTESTATION_DSSE_FILE, BUNDLE_FORMAT_V3, BUNDLE_FORMAT_V4, BundleExportFormat,
        CANONICALIZATION_RFC8785_JCS, DEFAULT_UA_V4_PREDICATE_TYPE, DSSE_PAYLOAD_TYPE_IN_TOTO,
        LEGACY_MANIFEST_SIG_FILE, build_v4_attestation_statement, sign_dsse_ed25519, to_jcs_bytes,
    };

    let (_db_dir, db) = open_test_db();
    let sk = SigningKey::from_bytes(&FIXTURE_KEY_SEED);
    let (hub_cp_id, org_cp_id) = populate_sample_db(&db, &sk, FIXTURE_KEY_ID);
    let pk = hex::encode(sk.verifying_key().to_bytes());
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });

    // 1. Default export remains v3.
    let v3_dir = tempdir().unwrap();
    let v3_res = db.read(|c| export_bundle(c, v3_dir.path(), &export_opts(&hub_cp_id))).unwrap();
    assert_eq!(v3_res.manifest.format, BUNDLE_FORMAT_V3);
    assert_eq!(v3_res.manifest.canonicalization, None);

    // 2. Opt-in v4 hub export -> unsigned holds back exit 2 -> DSSE sign -> exit 0.
    let hub_v4 = tempdir().unwrap();
    let mut hub_opts = export_opts(&hub_cp_id);
    hub_opts.format = BundleExportFormat::V4;
    let hub_res = db.read(|c| export_bundle(c, hub_v4.path(), &hub_opts)).unwrap();
    assert_eq!(hub_res.manifest.format, BUNDLE_FORMAT_V4);
    assert_eq!(hub_res.manifest.canonicalization.as_deref(), Some(CANONICALIZATION_RFC8785_JCS));
    assert!(!hub_v4.path().join(ATTESTATION_DSSE_FILE).exists());
    assert!(!hub_v4.path().join(LEGACY_MANIFEST_SIG_FILE).exists());

    let unsigned = verify_bundle_dir(hub_v4.path(), &trust).unwrap();
    assert_eq!(
        (unsigned.exit_code, unsigned.reason.as_deref()),
        (2, Some("unsigned_bundle")),
        "{unsigned:?}"
    );

    sign_v4_bundle_dir(hub_v4.path(), FIXTURE_KEY_SEED);
    let verified_hub = verify_bundle_dir(hub_v4.path(), &trust).unwrap();
    assert!(verified_hub.ok, "signed v4 hub bundle must verify: {verified_hub:?}");
    assert_eq!(verified_hub.exit_code, 0);
    assert_eq!(verified_hub.integrity.status, ClaimStatus::Verified);
    assert_eq!(verified_hub.authorship.status, ClaimStatus::Verified);
    assert_eq!(verified_hub.completeness.status, ClaimStatus::Verified);
    assert!(!verified_hub.not_checked.is_empty());
    assert!(!verified_hub.not_checked.iter().any(|s| s == "egress_allow_list"));
    for opt in ["merkle_consistency", "external_transparency_log", "rfc3161_timestamp"] {
        assert!(
            verified_hub.not_checked.iter().any(|s| s == opt),
            "missing {opt} in {:?}",
            verified_hub.not_checked
        );
    }

    // 3. Opt-in v4 org export -> DSSE sign -> exit 0 (including hub cross-check!).
    let org_v4 = tempdir().unwrap();
    let mut org_opts = export_opts(&org_cp_id);
    org_opts.format = BundleExportFormat::V4;
    let org_res = db.read(|c| export_bundle(c, org_v4.path(), &org_opts)).unwrap();
    assert_eq!(org_res.manifest.format, BUNDLE_FORMAT_V4);
    sign_v4_bundle_dir(org_v4.path(), FIXTURE_KEY_SEED);
    let hub_cc = load_verified_hub_cross_check(hub_v4.path(), &trust).unwrap().unwrap();
    let mut org_trust = trust.clone();
    org_trust.hub_cross_check = Some(hub_cc);
    let verified_org = verify_bundle_dir(org_v4.path(), &org_trust).unwrap();
    assert!(verified_org.ok, "signed v4 org bundle with hub cross-check must verify: {verified_org:?}");
    assert_eq!(verified_org.completeness.status, ClaimStatus::Verified);

    // 4. Planting a legacy manifest.sig alongside attestation.dsse.json is ignored with a warning.
    let legacy_copy = tempdir().unwrap();
    copy_dir_recursive(hub_v4.path(), legacy_copy.path());
    std::fs::write(legacy_copy.path().join(LEGACY_MANIFEST_SIG_FILE), b"bogus-legacy-sig").unwrap();
    let v_legacy = verify_bundle_dir(legacy_copy.path(), &trust).unwrap();
    assert!(v_legacy.ok, "legacy manifest.sig must be ignored in v4: {v_legacy:?}");
    assert!(v_legacy.warnings.iter().any(|w| w.contains(LEGACY_MANIFEST_SIG_FILE)));

    // 5. Tampering ledger/events.jsonl fails closed with file_digest_mismatch (exit 1).
    let tampered_ev = tempdir().unwrap();
    copy_dir_recursive(hub_v4.path(), tampered_ev.path());
    let ev_path = tampered_ev.path().join("ledger/events.jsonl");
    let mut raw = std::fs::read(&ev_path).unwrap();
    raw.push(b' ');
    std::fs::write(&ev_path, &raw).unwrap();
    let v_ev = verify_bundle_dir(tampered_ev.path(), &trust).unwrap();
    assert_eq!((v_ev.exit_code, v_ev.reason.as_deref()), (1, Some("file_digest_mismatch")));

    // 6. Tampering predicate.counts inside a freshly signed DSSE envelope -> attestation_predicate_mismatch.
    let tampered_pred = tempdir().unwrap();
    copy_dir_recursive(hub_v4.path(), tampered_pred.path());
    let manifest_bytes = std::fs::read(tampered_pred.path().join("manifest.json")).unwrap();
    let manifest: BundleManifest = serde_json::from_slice(&manifest_bytes).unwrap();
    let cp_file: BundleCheckpointFile =
        serde_json::from_slice(&std::fs::read(tampered_pred.path().join("ledger/checkpoint.json")).unwrap())
            .unwrap();
    let mut stmt =
        build_v4_attestation_statement(&manifest, &manifest_bytes, &cp_file, DEFAULT_UA_V4_PREDICATE_TYPE)
            .unwrap();
    stmt.predicate.counts.events += 1;
    let payload = to_jcs_bytes(&stmt).unwrap();
    let env = sign_dsse_ed25519(&sk, &cp_file.checkpoint.key_id, DSSE_PAYLOAD_TYPE_IN_TOTO, &payload);
    std::fs::write(tampered_pred.path().join(ATTESTATION_DSSE_FILE), to_jcs_bytes(&env).unwrap()).unwrap();
    let v_pred = verify_bundle_dir(tampered_pred.path(), &trust).unwrap();
    assert_eq!((v_pred.exit_code, v_pred.reason.as_deref()), (1, Some("attestation_predicate_mismatch")));

    // 7. Tampering an approval receipt id -> receipt_id_mismatch (re-sealed manifest + DSSE).
    let tampered_rec = tempdir().unwrap();
    copy_dir_recursive(hub_v4.path(), tampered_rec.path());
    let receipt_rel = manifest
        .files
        .keys()
        .find(|k| k.starts_with("approvals/"))
        .expect("fixture has an approval receipt")
        .clone();
    let mut rec: ApprovalReceipt =
        serde_json::from_slice(&std::fs::read(tampered_rec.path().join(&receipt_rel)).unwrap()).unwrap();
    rec.receipt_id = "00".repeat(32);
    let rec_bytes = to_jcs_bytes(&rec).unwrap();
    std::fs::write(tampered_rec.path().join(&receipt_rel), &rec_bytes).unwrap();
    let mut m2 = manifest.clone();
    m2.files.insert(receipt_rel, sha256_hex(&rec_bytes));
    m2.digest = m2.recompute_digest().unwrap();
    std::fs::write(tampered_rec.path().join("manifest.json"), to_jcs_bytes(&m2).unwrap()).unwrap();
    sign_v4_bundle_dir(tampered_rec.path(), FIXTURE_KEY_SEED);
    let v_rec = verify_bundle_dir(tampered_rec.path(), &trust).unwrap();
    assert_eq!((v_rec.exit_code, v_rec.reason.as_deref()), (1, Some("receipt_id_mismatch")));
}

/// Slice S3 (#3376): exporting a `v4` bundle that carries an integer outside
/// IEEE 754 safe range `[-(2^53 - 1), 2^53 - 1]` fails closed with named error
/// `integer_out_of_safe_range`, while `v3` export on the exact same checkpoint
/// continues to succeed unchanged.
#[test]
fn v4_export_refuses_integer_out_of_safe_range_while_v3_succeeds() {
    use ua_store::evidence_bundle::{BUNDLE_FORMAT_V3, BundleExportFormat};

    let (_db_dir, db) = open_test_db();
    let sk = SigningKey::from_bytes(&FIXTURE_KEY_SEED);
    let (hub_cp_id, _) = populate_sample_db(&db, &sk, FIXTURE_KEY_ID);
    // Mutate one deliverable file's byte size to 2^53 (1 past MAX_SAFE_INTEGER).
    let unsafe_int: i64 = 1_i64 << 53;
    db.write(|tx| {
        let updated = tx.execute(
            "UPDATE deliverable_files SET size_bytes = ?1 WHERE revision_id = (SELECT MIN(revision_id) FROM deliverable_files)",
            params![unsafe_int],
        )?;
        assert_eq!(updated, 1, "expected at least one deliverable_files row in fixture db");
        Ok(())
    })
    .unwrap();

    // v4 export fails closed with named error code `integer_out_of_safe_range`.
    let v4_dir = tempdir().unwrap();
    let mut v4_opts = export_opts(&hub_cp_id);
    v4_opts.format = BundleExportFormat::V4;
    let err = db.read(|c| export_bundle(c, v4_dir.path(), &v4_opts)).unwrap_err();
    assert_eq!(
        err.reason_code(),
        Some("integer_out_of_safe_range"),
        "expected integer_out_of_safe_range refusal on v4 export, got: {err}"
    );
    assert!(!v4_dir.path().join("manifest.json").exists(), "refused v4 export must write nothing");

    // v3 export of the exact same checkpoint succeeds unchanged.
    let v3_dir = tempdir().unwrap();
    let v3_res = db.read(|c| export_bundle(c, v3_dir.path(), &export_opts(&hub_cp_id))).unwrap();
    assert_eq!(v3_res.manifest.format, BUNDLE_FORMAT_V3);
}

/// Slice S3 (#3376): bundle-level `signatures_v4` refusal coverage (resealing
/// digests so every refusal reaches `signatures_v4`, not Check 2):
/// - signed DSSE envelope with a non-in-toto payload -> `invalid_attestation_statement`;
/// - badly encoded and well-formed-but-wrong `ledger/checkpoint.json` signatures,
///   with and without `attestation.dsse.json` (and via `trust_keys` without `anchor`),
///   covering all five `signatures_v4::invalid_checkpoint_signature` sites;
/// - pinned key id mismatch (`key_mismatch`) with and without `attestation.dsse.json`;
/// - oversized `attestation.dsse.json` (`file_too_large` naming `attestation.dsse.json`);
/// - parity behind an unknown `artifact_content` (`format_independent_gate -> signatures_v4`).
#[test]
fn v4_signatures_refusal_coverage_and_unknown_artifact_content_parity() {
    use ua_store::evidence_bundle::{
        ATTESTATION_DSSE_FILE, BundleExportFormat, DSSE_PAYLOAD_TYPE_IN_TOTO, sign_dsse_ed25519, to_jcs_bytes,
    };

    let (_db_dir, db) = open_test_db();
    let sk = SigningKey::from_bytes(&FIXTURE_KEY_SEED);
    let (hub_cp_id, _) = populate_sample_db(&db, &sk, FIXTURE_KEY_ID);
    let pk = hex::encode(sk.verifying_key().to_bytes());
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let tf: TrustFile = serde_json::from_value(json!({
        "keys": [{
            "key_id": FIXTURE_KEY_ID,
            "public_key": pk,
        }]
    }))
    .unwrap();
    let keys_only_trust = BundleVerifyTrust { trust_keys: tf.keys, ..BundleVerifyTrust::default() };

    let base = tempdir().unwrap();
    let mut opts = export_opts(&hub_cp_id);
    opts.format = BundleExportFormat::V4;
    db.read(|c| export_bundle(c, base.path(), &opts)).unwrap();
    sign_v4_bundle_dir(base.path(), FIXTURE_KEY_SEED);
    assert!(verify_bundle_dir(base.path(), &trust).unwrap().ok, "control v4 bundle must verify");

    // Helper: rewrite checkpoint signature, reseal manifest.files + manifest.digest
    // in canonical JCS so digest checks pass first, optionally set artifact_content,
    // and either re-sign attestation.dsse.json or remove it.
    let prepare_cp_sig_case =
        |sig: &str, keep_dsse: bool, artifact_content: Option<&str>| -> tempfile::TempDir {
            let dir = tempdir().unwrap();
            copy_dir_recursive(base.path(), dir.path());
            let cp_path = dir.path().join("ledger/checkpoint.json");
            let mut cp_file: BundleCheckpointFile =
                serde_json::from_slice(&std::fs::read(&cp_path).unwrap()).unwrap();
            cp_file.signature = Some(sig.to_string());
            let cp_bytes = to_jcs_bytes(&cp_file).unwrap();
            std::fs::write(&cp_path, &cp_bytes).unwrap();

            let mut manifest: BundleManifest =
                serde_json::from_slice(&std::fs::read(dir.path().join("manifest.json")).unwrap()).unwrap();
            manifest.files.insert("ledger/checkpoint.json".into(), sha256_hex(&cp_bytes));
            if let Some(ac) = artifact_content {
                manifest.artifact_content = ac.into();
            }
            manifest.digest = manifest.recompute_digest().unwrap();
            std::fs::write(dir.path().join("manifest.json"), to_jcs_bytes(&manifest).unwrap()).unwrap();

            if keep_dsse {
                sign_v4_bundle_dir(dir.path(), FIXTURE_KEY_SEED);
            } else {
                std::fs::remove_file(dir.path().join(ATTESTATION_DSSE_FILE)).unwrap();
            }
            dir
        };

    // 1. Signed DSSE envelope whose payload is valid canonical JCS JSON but NOT a
    // valid in-toto Statement v1 -> invalid_attestation_statement (direct + unknown artifact_content).
    for artifact_content in [None, Some("future_inline")] {
        let dir = tempdir().unwrap();
        copy_dir_recursive(base.path(), dir.path());
        if let Some(ac) = artifact_content {
            let mut manifest: BundleManifest =
                serde_json::from_slice(&std::fs::read(dir.path().join("manifest.json")).unwrap()).unwrap();
            manifest.artifact_content = ac.into();
            manifest.digest = manifest.recompute_digest().unwrap();
            std::fs::write(dir.path().join("manifest.json"), to_jcs_bytes(&manifest).unwrap()).unwrap();
        }
        let non_statement = to_jcs_bytes(&json!({
            "_type": "https://in-toto.io/Statement/v0.1",
            "subject": [],
        }))
        .unwrap();
        let env = sign_dsse_ed25519(&sk, FIXTURE_KEY_ID, DSSE_PAYLOAD_TYPE_IN_TOTO, &non_statement);
        std::fs::write(dir.path().join(ATTESTATION_DSSE_FILE), to_jcs_bytes(&env).unwrap()).unwrap();
        let v = verify_bundle_dir(dir.path(), &trust).unwrap();
        assert_eq!(
            (v.exit_code, v.reason.as_deref()),
            (1, Some("invalid_attestation_statement")),
            "artifact_content={artifact_content:?}: {v:?}"
        );
        assert_eq!(
            v.offending.as_ref().and_then(|o| o.get("file")).and_then(Value::as_str),
            Some(ATTESTATION_DSSE_FILE)
        );
    }

    // 2. Badly encoded and well-formed-but-wrong checkpoint signatures, with and
    // without attestation.dsse.json (all 5 signatures_v4::invalid_checkpoint_signature sites).
    let bad_hex = "not-valid-hex!";
    let wrong_sig = "00".repeat(64);
    for (label, sig, keep_dsse, artifact_content, case_trust) in [
        ("dsse + bad-encoding", bad_hex, true, None, &trust),
        ("dsse + wrong-sig", wrong_sig.as_str(), true, None, &trust),
        (
            "dsse + wrong-sig + unknown-artifact-content",
            wrong_sig.as_str(),
            true,
            Some("future_inline"),
            &trust,
        ),
        ("unsigned + bad-encoding", bad_hex, false, None, &trust),
        ("unsigned + wrong-sig + anchor", wrong_sig.as_str(), false, None, &trust),
        ("unsigned + wrong-sig + trust_keys", wrong_sig.as_str(), false, None, &keys_only_trust),
    ] {
        let dir = prepare_cp_sig_case(sig, keep_dsse, artifact_content);
        let v = verify_bundle_dir(dir.path(), case_trust).unwrap();
        assert_eq!(
            (v.exit_code, v.reason.as_deref()),
            (1, Some("invalid_checkpoint_signature")),
            "{label}: {v:?}"
        );
        assert_eq!(
            v.offending.as_ref().and_then(|o| o.get("file")).and_then(Value::as_str),
            Some("ledger/checkpoint.json"),
            "{label}: {v:?}"
        );
    }

    // 3. Pinned key id differs from bundle's key_id -> key_mismatch (with and
    // without attestation.dsse.json, and behind unknown artifact_content).
    let wrong_key_trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: "different-pinned-key".into(), public_key: pk });
    for (label, keep_dsse, artifact_content) in [
        ("dsse + wrong pinned key", true, None),
        ("dsse + wrong pinned key + unknown-artifact-content", true, Some("future_inline")),
        ("unsigned + wrong pinned key", false, None),
    ] {
        let dir = tempdir().unwrap();
        copy_dir_recursive(base.path(), dir.path());
        if let Some(ac) = artifact_content {
            let mut manifest: BundleManifest =
                serde_json::from_slice(&std::fs::read(dir.path().join("manifest.json")).unwrap()).unwrap();
            manifest.artifact_content = ac.into();
            manifest.digest = manifest.recompute_digest().unwrap();
            std::fs::write(dir.path().join("manifest.json"), to_jcs_bytes(&manifest).unwrap()).unwrap();
            sign_v4_bundle_dir(dir.path(), FIXTURE_KEY_SEED);
        }
        if !keep_dsse {
            std::fs::remove_file(dir.path().join(ATTESTATION_DSSE_FILE)).unwrap();
        }
        let v = verify_bundle_dir(dir.path(), &wrong_key_trust).unwrap();
        assert_eq!((v.exit_code, v.reason.as_deref()), (1, Some("key_mismatch")), "{label}: {v:?}");
    }

    // 4. Oversized attestation.dsse.json -> file_too_large naming attestation.dsse.json
    // (keep max_file strictly above every other file in the bundle so only attestation.dsse.json exceeds it).
    let mut max_other_file: u64 = 0;
    fn scan_max_other(root: &Path, dir: &Path, max_other: &mut u64) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_dir() {
                scan_max_other(root, &path, max_other);
            } else if path.strip_prefix(root).unwrap() != Path::new("attestation.dsse.json") {
                *max_other = (*max_other).max(entry.metadata().unwrap().len());
            }
        }
    }
    scan_max_other(base.path(), base.path(), &mut max_other_file);
    let max_file = max_other_file + 128;
    let max_total = 10 * 1024 * 1024;
    for artifact_content in [None, Some("future_inline")] {
        let dir = tempdir().unwrap();
        copy_dir_recursive(base.path(), dir.path());
        if let Some(ac) = artifact_content {
            let mut manifest: BundleManifest =
                serde_json::from_slice(&std::fs::read(dir.path().join("manifest.json")).unwrap()).unwrap();
            manifest.artifact_content = ac.into();
            manifest.digest = manifest.recompute_digest().unwrap();
            std::fs::write(dir.path().join("manifest.json"), to_jcs_bytes(&manifest).unwrap()).unwrap();
        }
        std::fs::write(dir.path().join(ATTESTATION_DSSE_FILE), vec![b' '; (max_file + 64) as usize]).unwrap();
        let v = verify_bundle_dir_with_limits(dir.path(), &trust, max_file, max_total).unwrap();
        assert_eq!(
            (v.exit_code, v.reason.as_deref()),
            (1, Some("file_too_large")),
            "artifact_content={artifact_content:?}: {v:?}"
        );
        assert_eq!(
            v.offending.as_ref().and_then(|o| o.get("file")).and_then(Value::as_str),
            Some(ATTESTATION_DSSE_FILE),
            "artifact_content={artifact_content:?}: {v:?}"
        );
    }
}

/// Slice S4b (#3390): opt-in `--merkle` export (`ledger/merkle.json`,
/// `ua.evidence.merkle.v1`) on `v4` hub + org bundles (including redacted stubs),
/// refusal on `v3`, DSSE signing, pinned Merkle head `not_checked` behavior,
/// and direct bundle-level coverage of every Merkle refusal site.
#[test]
fn v4_merkle_export_sign_verify_and_all_refusal_sites() {
    use ua_store::evidence_bundle::{
        BundleExportFormat, MERKLE_FILE, MerkleConsistencyProofEntry, PinnedMerkleHead, UaV4MerkleFile,
        merkle, to_jcs_bytes,
    };

    let (_db_dir, db) = open_test_db();
    let sk = SigningKey::from_bytes(&FIXTURE_KEY_SEED);
    let (hub_cp_id, org_cp_id) = populate_sample_db(&db, &sk, FIXTURE_KEY_ID);
    let pk = hex::encode(sk.verifying_key().to_bytes());
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });

    // 1. `--merkle` is refused on v3 (default format unchanged).
    let v3_err_dir = tempdir().unwrap();
    let mut v3_opts = export_opts(&hub_cp_id);
    v3_opts.merkle = true;
    let err = db.read(|c| export_bundle(c, v3_err_dir.path(), &v3_opts)).unwrap_err();
    assert_eq!(err.reason_code(), Some("merkle_requires_v4"), "got: {err}");
    assert!(!v3_err_dir.path().join("manifest.json").exists());

    // 2. Opt-in v4 + merkle hub export -> DSSE sign -> verify without & with pinned Merkle head.
    let hub_merkle = tempdir().unwrap();
    let mut hub_opts = export_opts(&hub_cp_id);
    hub_opts.format = BundleExportFormat::V4;
    hub_opts.merkle = true;
    let hub_res = db.read(|c| export_bundle(c, hub_merkle.path(), &hub_opts)).unwrap();
    assert!(hub_res.manifest.merkle.is_some(), "manifest.merkle must be populated");
    assert!(hub_res.manifest.files.contains_key(MERKLE_FILE));
    assert!(hub_merkle.path().join(MERKLE_FILE).exists());

    // Confirm leaf hashes commit to the exact exported JCS lines (including any redacted stubs).
    let ev_raw = std::fs::read(hub_merkle.path().join("ledger/events.jsonl")).unwrap();
    let leaf_slices: Vec<&[u8]> = ev_raw.strip_suffix(b"\n").unwrap().split(|&b| b == b'\n').collect();
    let leaf_hashes: Vec<[u8; 32]> = leaf_slices.iter().map(|l| merkle::leaf_hash(l)).collect();
    let expected_root = hex::encode(merkle::mth_from_hashes(&leaf_hashes));
    let mf: UaV4MerkleFile =
        serde_json::from_slice(&std::fs::read(hub_merkle.path().join(MERKLE_FILE)).unwrap()).unwrap();
    assert_eq!(mf.tree_size, leaf_hashes.len() as u64);
    assert_eq!(mf.root_hash, expected_root);
    assert!(!mf.inclusion_proofs.is_empty(), "fixture approvals/releases must yield inclusion proofs");

    // 2b. Verify a v4 --merkle bundle containing a redacted hash-only stub commits
    //     the stub by its exact exported JCS line while `entry_hash` preserves
    //     the ledger hash form.
    {
        let (stub_seq, stub_hash): (i64, String) = db
            .write(|tx| {
                let hash = append_legacy_actor_row(
                    tx,
                    ua_core::DEFAULT_ORG,
                    "agent.message.sent",
                    &json!({"body": "private-body-must-be-stubbed", "to": "reviewer-1"}),
                    "builder-1",
                );
                let seq: i64 = tx.query_row("SELECT MAX(seq) FROM event_log", [], |r| r.get(0))?;
                Ok((seq, hash))
            })
            .unwrap();
        let stub_cp_id = "cp-hub-merkle-stub";
        let stub_cp = Checkpoint {
            checkpoint_id: stub_cp_id.into(),
            class: CheckpointClass::Hub,
            org_id: None,
            seq: Some(stub_seq),
            hash: Some(stub_hash),
            window: None,
            global_from_hash: None,
            global_head_hash: None,
            org_row_count: None,
            org_chain_hash: None,
            key_id: FIXTURE_KEY_ID.into(),
            signed_at: "2026-11-29T12:31:05Z".into(),
        };
        let stub_digest = db
            .write(|tx| {
                let d = checkpoint_write(tx, &stub_cp, "2026-11-29T12:31:05Z")?;
                let sig = sign_hex_digest(&sk, &d);
                checkpoint_attach(tx, stub_cp_id, &sig)?;
                Ok(d)
            })
            .unwrap();
        assert!(!stub_digest.is_empty());

        let stub_dir = tempdir().unwrap();
        let mut stub_opts = export_opts(stub_cp_id);
        stub_opts.format = BundleExportFormat::V4;
        stub_opts.merkle = true;
        let stub_res = db.read(|c| export_bundle(c, stub_dir.path(), &stub_opts)).unwrap();
        assert!(stub_res.manifest.counts.redacted_events >= 1, "expected redacted stub in bundle");
        sign_v4_bundle_dir(stub_dir.path(), FIXTURE_KEY_SEED);
        let stub_v = verify_bundle_dir(stub_dir.path(), &trust).unwrap();
        assert!(stub_v.ok, "redacted-stub v4 Merkle bundle must verify: {stub_v:?}");
        assert!(stub_v.redacted_events.count >= 1);
    }

    sign_v4_bundle_dir(hub_merkle.path(), FIXTURE_KEY_SEED);

    // Without pinned Merkle head -> exit 0, `merkle_consistency` STAYS in `not_checked`.
    let v_no_pin = verify_bundle_dir(hub_merkle.path(), &trust).unwrap();
    assert!(v_no_pin.ok, "{v_no_pin:?}");
    assert!(v_no_pin.not_checked.iter().any(|s| s == "merkle_consistency"));
    assert!(v_no_pin.not_checked.iter().any(|s| s == "external_transparency_log"));
    assert!(v_no_pin.not_checked.iter().any(|s| s == "rfc3161_timestamp"));

    // With same-size pinned Merkle head -> exit 0, `merkle_consistency` DROPPED from `not_checked`.
    let mut same_pin_trust = trust.clone();
    same_pin_trust.pinned_merkle_heads =
        vec![PinnedMerkleHead { tree_size: mf.tree_size, root_hash: mf.root_hash.clone() }];
    let v_same_pin = verify_bundle_dir(hub_merkle.path(), &same_pin_trust).unwrap();
    assert!(v_same_pin.ok, "{v_same_pin:?}");
    assert!(!v_same_pin.not_checked.iter().any(|s| s == "merkle_consistency"));
    assert!(v_same_pin.not_checked.iter().any(|s| s == "external_transparency_log"));
    assert!(v_same_pin.not_checked.iter().any(|s| s == "rfc3161_timestamp"));

    // 3. Opt-in v4 + merkle org export -> DSSE sign -> verify with hub cross-check.
    let org_merkle = tempdir().unwrap();
    let mut org_opts = export_opts(&org_cp_id);
    org_opts.format = BundleExportFormat::V4;
    org_opts.merkle = true;
    let org_res = db.read(|c| export_bundle(c, org_merkle.path(), &org_opts)).unwrap();
    assert!(org_res.manifest.merkle.is_some());
    sign_v4_bundle_dir(org_merkle.path(), FIXTURE_KEY_SEED);
    let hub_cc = load_verified_hub_cross_check(hub_merkle.path(), &trust).unwrap().unwrap();
    let mut org_trust = trust.clone();
    org_trust.hub_cross_check = Some(hub_cc);
    let v_org = verify_bundle_dir(org_merkle.path(), &org_trust).unwrap();
    assert!(v_org.ok, "signed v4 org Merkle bundle must verify: {v_org:?}");

    // Helper: copy hub_merkle, apply mutations to ledger/merkle.json + manifest, reseal DSSE.
    let reseal = |dir: &Path, mut m: BundleManifest, merkle_raw: Option<Vec<u8>>| {
        if let Some(bytes) = merkle_raw {
            std::fs::write(dir.join(MERKLE_FILE), &bytes).unwrap();
            m.files.insert(MERKLE_FILE.into(), sha256_hex(&bytes));
        }
        m.digest = m.recompute_digest().unwrap();
        std::fs::write(dir.join("manifest.json"), to_jcs_bytes(&m).unwrap()).unwrap();
        sign_v4_bundle_dir(dir, FIXTURE_KEY_SEED);
    };
    let base_manifest: BundleManifest =
        serde_json::from_slice(&std::fs::read(hub_merkle.path().join("manifest.json")).unwrap()).unwrap();

    // 4. `manifest.merkle` present without `ledger/merkle.json` in `manifest.files` -> `missing_required_file`.
    {
        let dir = tempdir().unwrap();
        copy_dir_recursive(hub_merkle.path(), dir.path());
        std::fs::remove_file(dir.path().join(MERKLE_FILE)).unwrap();
        let mut m = base_manifest.clone();
        m.files.remove(MERKLE_FILE);
        reseal(dir.path(), m, None);
        let v = verify_bundle_dir(dir.path(), &trust).unwrap();
        assert_eq!((v.exit_code, v.reason.as_deref()), (1, Some("missing_required_file")), "{v:?}");
    }

    // 5. `ledger/merkle.json` listed in `manifest.files` without `manifest.merkle` -> `unexpected_bundle_file`
    //    (both normal and behind an unknown anchor class).
    for unknown_anchor in [false, true] {
        let dir = tempdir().unwrap();
        copy_dir_recursive(hub_merkle.path(), dir.path());
        let mut m = base_manifest.clone();
        m.merkle = None;
        if unknown_anchor {
            m.anchor = Some(json!({ "class": "future_anchor_v99" }));
        }
        reseal(dir.path(), m, None);
        let v = verify_bundle_dir(dir.path(), &trust).unwrap();
        assert_eq!(
            (v.exit_code, v.reason.as_deref()),
            (1, Some("unexpected_bundle_file")),
            "unknown_anchor={unknown_anchor}: {v:?}"
        );
    }

    // 6. Malformed `ledger/merkle.json` (valid JCS JSON but unknown field) -> `invalid_merkle_file`.
    {
        let dir = tempdir().unwrap();
        copy_dir_recursive(hub_merkle.path(), dir.path());
        let mut val = serde_json::to_value(&mf).unwrap();
        val.as_object_mut().unwrap().insert("unexpected_field".into(), json!(true));
        reseal(dir.path(), base_manifest.clone(), Some(to_jcs_bytes(&val).unwrap()));
        let v = verify_bundle_dir(dir.path(), &trust).unwrap();
        assert_eq!((v.exit_code, v.reason.as_deref()), (1, Some("invalid_merkle_file")), "{v:?}");
    }

    // 7. `manifest.merkle` disagrees with valid `ledger/merkle.json` -> `merkle_metadata_mismatch`
    //    (cover `file`, `root_hash`, `tree_size`, and `epoch_id`).
    for (label, mutate_meta) in [
        (
            "file",
            Box::new(|r: &mut ua_store::evidence_bundle::UaV4MerkleRef| r.file = "other.json".into())
                as Box<dyn Fn(&mut ua_store::evidence_bundle::UaV4MerkleRef)>,
        ),
        ("root_hash", Box::new(|r| r.root_hash = "00".repeat(32))),
        ("tree_size", Box::new(|r| r.tree_size += 1)),
        ("epoch_id", Box::new(|r| r.epoch_id = Some("ep-other".into()))),
    ] {
        let dir = tempdir().unwrap();
        copy_dir_recursive(hub_merkle.path(), dir.path());
        let mut m = base_manifest.clone();
        mutate_meta(m.merkle.as_mut().unwrap());
        reseal(dir.path(), m, None);
        let v = verify_bundle_dir(dir.path(), &trust).unwrap();
        assert_eq!(
            (v.exit_code, v.reason.as_deref()),
            (1, Some("merkle_metadata_mismatch")),
            "{label}: {v:?}"
        );
    }

    // 8. `ledger/merkle.json` bad `format` -> `merkle_metadata_mismatch`.
    {
        let dir = tempdir().unwrap();
        copy_dir_recursive(hub_merkle.path(), dir.path());
        let mut bad_mf = mf.clone();
        bad_mf.format = "ua.evidence.merkle.v99".into();
        reseal(dir.path(), base_manifest.clone(), Some(to_jcs_bytes(&bad_mf).unwrap()));
        let v = verify_bundle_dir(dir.path(), &trust).unwrap();
        assert_eq!((v.exit_code, v.reason.as_deref()), (1, Some("merkle_metadata_mismatch")), "{v:?}");
    }

    // 9. `merkle_root_mismatch`, `merkle_inclusion_invalid`, `merkle_consistency_invalid`,
    //    `pinned_merkle_mismatch` (wrong root AND missing ledger/merkle.json downgrade), `shortened_merkle_tree`.
    {
        let dir = tempdir().unwrap();
        copy_dir_recursive(hub_merkle.path(), dir.path());
        let mut bad_mf = mf.clone();
        bad_mf.root_hash = "aa".repeat(32);
        let mut m = base_manifest.clone();
        m.merkle.as_mut().unwrap().root_hash = "aa".repeat(32);
        reseal(dir.path(), m, Some(to_jcs_bytes(&bad_mf).unwrap()));
        let v = verify_bundle_dir(dir.path(), &trust).unwrap();
        assert_eq!((v.exit_code, v.reason.as_deref()), (1, Some("merkle_root_mismatch")), "{v:?}");
    }
    {
        let dir = tempdir().unwrap();
        copy_dir_recursive(hub_merkle.path(), dir.path());
        let mut bad_mf = mf.clone();
        bad_mf.inclusion_proofs[0].leaf_hash = "bb".repeat(32);
        reseal(dir.path(), base_manifest.clone(), Some(to_jcs_bytes(&bad_mf).unwrap()));
        let v = verify_bundle_dir(dir.path(), &trust).unwrap();
        assert_eq!((v.exit_code, v.reason.as_deref()), (1, Some("merkle_inclusion_invalid")), "{v:?}");
    }
    {
        let dir = tempdir().unwrap();
        copy_dir_recursive(hub_merkle.path(), dir.path());
        let prior_size = (leaf_hashes.len() / 2).max(1);
        let cons = merkle::consistency_proof(prior_size, &leaf_hashes).unwrap();
        let mut bad_mf = mf.clone();
        bad_mf.consistency_proof = Some(MerkleConsistencyProofEntry {
            first_tree_size: prior_size as u64,
            first_root_hash: "cc".repeat(32),
            proof_hashes: cons.iter().map(hex::encode).collect(),
        });
        reseal(dir.path(), base_manifest.clone(), Some(to_jcs_bytes(&bad_mf).unwrap()));
        let v = verify_bundle_dir(dir.path(), &trust).unwrap();
        assert_eq!((v.exit_code, v.reason.as_deref()), (1, Some("merkle_consistency_invalid")), "{v:?}");
    }
    {
        let mut bad_pin = trust.clone();
        bad_pin.pinned_merkle_heads =
            vec![PinnedMerkleHead { tree_size: mf.tree_size, root_hash: "dd".repeat(32) }];
        let v = verify_bundle_dir(hub_merkle.path(), &bad_pin).unwrap();
        assert_eq!((v.exit_code, v.reason.as_deref()), (1, Some("pinned_merkle_mismatch")), "{v:?}");
    }
    {
        let mut short_pin = trust.clone();
        short_pin.pinned_merkle_heads =
            vec![PinnedMerkleHead { tree_size: mf.tree_size + 1, root_hash: mf.root_hash.clone() }];
        let v = verify_bundle_dir(hub_merkle.path(), &short_pin).unwrap();
        assert_eq!((v.exit_code, v.reason.as_deref()), (1, Some("shortened_merkle_tree")), "{v:?}");
    }
    {
        // Merkle-stripping downgrade attack: verifier pinned a Merkle head, bundle omits ledger/merkle.json.
        let no_merkle_v4 = tempdir().unwrap();
        let mut opts = export_opts(&hub_cp_id);
        opts.format = BundleExportFormat::V4;
        db.read(|c| export_bundle(c, no_merkle_v4.path(), &opts)).unwrap();
        sign_v4_bundle_dir(no_merkle_v4.path(), FIXTURE_KEY_SEED);
        let v = verify_bundle_dir(no_merkle_v4.path(), &same_pin_trust).unwrap();
        assert_eq!((v.exit_code, v.reason.as_deref()), (1, Some("pinned_merkle_mismatch")), "{v:?}");
    }
}

/// #3384 Part 2 (CTO ruling (b)): `ua.evidence.bundle.v4` enforces strict
/// 64 lowercase ASCII hex digests in `manifest.files` (no whitespace padding,
/// no trimming, no uppercase hex) in both verifier (directly and behind unknown
/// `artifact_content`) and statement builder, while leaving `v3` unchanged.
#[test]
fn v4_strict_file_digest_refusals_and_parity() {
    use ua_store::evidence_bundle::{
        BundleExportFormat, DEFAULT_UA_V4_PREDICATE_TYPE, build_v4_attestation_statement, to_jcs_bytes,
    };

    let (_db_dir, db) = open_test_db();
    let sk = SigningKey::from_bytes(&FIXTURE_KEY_SEED);
    let (hub_cp_id, _) = populate_sample_db(&db, &sk, FIXTURE_KEY_ID);
    let pk = hex::encode(sk.verifying_key().to_bytes());
    let trust = BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk });

    let base_v4 = tempdir().unwrap();
    let mut opts = export_opts(&hub_cp_id);
    opts.format = BundleExportFormat::V4;
    db.read(|c| export_bundle(c, base_v4.path(), &opts)).unwrap();
    sign_v4_bundle_dir(base_v4.path(), FIXTURE_KEY_SEED);

    let base_manifest: BundleManifest =
        serde_json::from_slice(&std::fs::read(base_v4.path().join("manifest.json")).unwrap()).unwrap();
    let base_cp: BundleCheckpointFile =
        serde_json::from_slice(&std::fs::read(base_v4.path().join("ledger/checkpoint.json")).unwrap())
            .unwrap();
    let good = base_manifest.files["withheld.json"].clone();

    for (label, bad_digest) in [("padded", format!("  {good}  ")), ("uppercase", good.to_ascii_uppercase())] {
        // 1. Statement builder refuses non-strict digest directly.
        let mut bad_m = base_manifest.clone();
        bad_m.files.insert("withheld.json".into(), bad_digest.clone());
        bad_m.digest = bad_m.recompute_digest().unwrap();
        let bad_bytes = to_jcs_bytes(&bad_m).unwrap();
        let err = build_v4_attestation_statement(&bad_m, &bad_bytes, &base_cp, DEFAULT_UA_V4_PREDICATE_TYPE)
            .expect_err(&format!("statement builder must refuse {label}"));
        assert_eq!(err.reason_code(), Some("invalid_file_digest"), "{label}: {err}");

        // 2. Verifier refuses directly AND behind unknown `artifact_content` (parity).
        for artifact_content in [None, Some("future_inline")] {
            let dir = tempdir().unwrap();
            copy_dir_recursive(base_v4.path(), dir.path());
            let mut m = base_manifest.clone();
            m.files.insert("withheld.json".into(), bad_digest.clone());
            if let Some(ac) = artifact_content {
                m.artifact_content = ac.into();
            }
            m.digest = m.recompute_digest().unwrap();
            std::fs::write(dir.path().join("manifest.json"), to_jcs_bytes(&m).unwrap()).unwrap();
            let v = verify_bundle_dir(dir.path(), &trust).unwrap();
            assert_eq!(
                (v.exit_code, v.reason.as_deref()),
                (1, Some("invalid_file_digest")),
                "{label} artifact_content={artifact_content:?}: {v:?}"
            );
        }
    }

    // 3. v3 continues to accept padded and uppercase `manifest.files` digests unchanged.
    let base_v3 = tempdir().unwrap();
    db.read(|c| export_bundle(c, base_v3.path(), &export_opts(&hub_cp_id))).unwrap();
    type DigestVariant = (&'static str, fn(&str) -> String);
    let v3_variants: &[DigestVariant] =
        &[("padded", |d| format!("  {d}  ")), ("uppercase", |d| d.to_ascii_uppercase())];
    for &(label, variant) in v3_variants {
        let dir = tempdir().unwrap();
        copy_dir_recursive(base_v3.path(), dir.path());
        let mut m: BundleManifest =
            serde_json::from_slice(&std::fs::read(dir.path().join("manifest.json")).unwrap()).unwrap();
        let orig = m.files["withheld.json"].clone();
        m.files.insert("withheld.json".into(), variant(&orig));
        m.digest = m.recompute_digest().unwrap();
        std::fs::write(dir.path().join("manifest.json"), to_canonical_bytes(&m).unwrap()).unwrap();
        sign_bundle_offline(dir.path(), &sk);
        let v = verify_bundle_dir(dir.path(), &trust).unwrap();
        assert!(v.ok, "v3 must remain unchanged for {label} digest: {v:?}");
    }
}

/// Real-exporter end-to-end Merkle growth test (#3390 review item 1) and
/// honest `v3` pinned-Merkle warning/not_checked check (item 2):
/// export -> pin -> append events -> export again (without embedded
/// `consistency_proof`) -> verify with old pin (exit 0, `merkle_consistency`
/// dropped), then verify a forked/tampered history against the same pin
/// (refused `pinned_merkle_mismatch`, exit 1).
#[test]
fn v4_merkle_real_exporter_growth_with_old_pin_and_v3_pin_warning() {
    use ua_store::evidence_bundle::{BundleExportFormat, MERKLE_FILE, PinnedMerkleHead, UaV4MerkleFile};

    let (_db_dir, db) = open_test_db();
    let sk = SigningKey::from_bytes(&FIXTURE_KEY_SEED);
    let (hub_cp1, _) = populate_sample_db(&db, &sk, FIXTURE_KEY_ID);
    let pk = hex::encode(sk.verifying_key().to_bytes());
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });

    // 1. Export v4 --merkle at checkpoint 1 and pin its (tree_size, root_hash).
    let export1 = tempdir().unwrap();
    let mut opts1 = export_opts(&hub_cp1);
    opts1.format = BundleExportFormat::V4;
    opts1.merkle = true;
    db.read(|c| export_bundle(c, export1.path(), &opts1)).unwrap();
    let mf1: UaV4MerkleFile =
        serde_json::from_slice(&std::fs::read(export1.path().join(MERKLE_FILE)).unwrap()).unwrap();
    assert!(mf1.consistency_proof.is_none());
    let old_pin = PinnedMerkleHead { tree_size: mf1.tree_size, root_hash: mf1.root_hash.clone() };

    // 2. Append new events to the hub ledger and sign checkpoint 2.
    let (seq2, hash2): (i64, String) = db
        .write(|tx| {
            let _ = append_legacy_actor_row(
                tx,
                ua_core::DEFAULT_ORG,
                "agent.task.created",
                &json!({"task_id": 9901, "status": "open"}),
                "builder-1",
            );
            let hash = append_legacy_actor_row(
                tx,
                ua_core::DEFAULT_ORG,
                "agent.task.completed",
                &json!({"task_id": 9901, "status": "done"}),
                "builder-1",
            );
            let seq: i64 = tx.query_row("SELECT MAX(seq) FROM event_log", [], |r| r.get(0))?;
            Ok((seq, hash))
        })
        .unwrap();
    let hub_cp2 = "cp-hub-grown";
    let cp2 = Checkpoint {
        checkpoint_id: hub_cp2.into(),
        class: CheckpointClass::Hub,
        org_id: None,
        seq: Some(seq2),
        hash: Some(hash2),
        window: None,
        global_from_hash: None,
        global_head_hash: None,
        org_row_count: None,
        org_chain_hash: None,
        key_id: FIXTURE_KEY_ID.into(),
        signed_at: "2026-11-29T12:35:00Z".into(),
    };
    db.write(|tx| {
        let d = checkpoint_write(tx, &cp2, "2026-11-29T12:35:00Z")?;
        let sig = sign_hex_digest(&sk, &d);
        checkpoint_attach(tx, hub_cp2, &sig)?;
        Ok(())
    })
    .unwrap();

    // 3. Export v4 --merkle at checkpoint 2 (larger tree, no consistency_proof written),
    //    sign DSSE, and verify against the older checkpoint-1 pin -> exit 0,
    //    `merkle_consistency` dropped from `not_checked`.
    let export2 = tempdir().unwrap();
    let mut opts2 = export_opts(hub_cp2);
    opts2.format = BundleExportFormat::V4;
    opts2.merkle = true;
    db.read(|c| export_bundle(c, export2.path(), &opts2)).unwrap();
    sign_v4_bundle_dir(export2.path(), FIXTURE_KEY_SEED);
    let mf2: UaV4MerkleFile =
        serde_json::from_slice(&std::fs::read(export2.path().join(MERKLE_FILE)).unwrap()).unwrap();
    assert!(mf2.tree_size > mf1.tree_size, "expected grown tree: {} > {}", mf2.tree_size, mf1.tree_size);
    assert!(mf2.consistency_proof.is_none());

    let mut pinned_trust = trust.clone();
    pinned_trust.pinned_merkle_heads = vec![old_pin.clone()];
    let v_grown = verify_bundle_dir(export2.path(), &pinned_trust).unwrap();
    assert!(v_grown.ok, "honest grown v4 Merkle bundle must verify against old pin: {v_grown:?}");
    assert!(
        !v_grown.not_checked.iter().any(|s| s == "merkle_consistency"),
        "merkle_consistency should be dropped once verified against old pin: {:?}",
        v_grown.not_checked
    );

    // 3b. Multi-pin verification (#3411): supplying both checkpoint-1 and
    //     checkpoint-2 pins verifies cleanly, and a forged older pin is still
    //     refused even when the newer pin matches the bundle head exactly.
    let new_pin = PinnedMerkleHead { tree_size: mf2.tree_size, root_hash: mf2.root_hash.clone() };
    let mut multi_ok_trust = trust.clone();
    multi_ok_trust.pinned_merkle_heads = vec![old_pin.clone(), new_pin.clone()];
    let v_multi_ok = verify_bundle_dir(export2.path(), &multi_ok_trust).unwrap();
    assert!(v_multi_ok.ok, "both honest pins must verify: {v_multi_ok:?}");
    assert!(!v_multi_ok.not_checked.iter().any(|s| s == "merkle_consistency"));

    let mut multi_bad_old_trust = trust.clone();
    multi_bad_old_trust.pinned_merkle_heads =
        vec![PinnedMerkleHead { tree_size: old_pin.tree_size, root_hash: "ee".repeat(32) }, new_pin];
    let v_multi_bad_old = verify_bundle_dir(export2.path(), &multi_bad_old_trust).unwrap();
    assert_eq!(
        (v_multi_bad_old.exit_code, v_multi_bad_old.reason.as_deref()),
        (1, Some("pinned_merkle_mismatch")),
        "older mismatched pin must be caught even when larger pin matches: {v_multi_bad_old:?}"
    );

    // 4. Tamper an early row in a forked export of the same grown length (valid
    //    chain/checkpoint/DSSE, rewritten history before `old_pin.tree_size`) ->
    //    must be refused with `pinned_merkle_mismatch` (exit 1).
    let (_fork_dir, fork_db) = open_test_db();
    let (_fork_cp1, _) = populate_sample_db(&fork_db, &sk, FIXTURE_KEY_ID);
    let (fork_seq2, fork_hash2): (i64, String) = fork_db
        .write(|tx| {
            // Rewrite row 1's payload and rebuild the entire ledger hash chain so
            // all non-Merkle checks pass and only the Merkle pin catches the fork.
            let mut stmt = tx.prepare(
                "SELECT seq, ulid, channel, payload, originator, episode_id, causal_parent_id, \
                 created_at, dedupe_key, org_id, hash_v FROM event_log ORDER BY seq ASC",
            )?;
            #[allow(clippy::type_complexity)]
            let rows: Vec<(
                i64,
                String,
                String,
                String,
                Option<String>,
                Option<String>,
                Option<String>,
                String,
                Option<String>,
                Option<String>,
                i64,
            )> = stmt
                .query_map([], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                        r.get(9)?,
                        r.get(10)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            drop(stmt);
            tx.execute("DROP TRIGGER IF EXISTS event_log_no_update", [])?;
            let mut prev: String = GENESIS_HASH.to_string();
            for (idx, (seq, ulid, ch, mut payload, orig, ep, cp, ts, dedupe, org_id, hv)) in
                rows.into_iter().enumerate()
            {
                if idx == 0 {
                    payload = json!({"task_id": 1, "status": "open", "rewritten": true}).to_string();
                }
                let entry_hash = ua_store::ledger::compute_entry_hash_for_version(
                    hv,
                    Some(prev.as_str()),
                    &ulid,
                    &ch,
                    &payload,
                    orig.as_deref(),
                    ep.as_deref(),
                    cp.as_deref(),
                    &ts,
                    dedupe.as_deref(),
                    org_id.as_deref(),
                )
                .unwrap();
                tx.execute(
                    "UPDATE event_log SET payload = ?1, prev_hash = ?2, entry_hash = ?3 WHERE seq = ?4",
                    rusqlite::params![payload, prev, entry_hash, seq],
                )?;
                prev = entry_hash;
            }
            let _ = append_legacy_actor_row(
                tx,
                ua_core::DEFAULT_ORG,
                "agent.task.created",
                &json!({"task_id": 9901, "status": "open"}),
                "builder-1",
            );
            let hash = append_legacy_actor_row(
                tx,
                ua_core::DEFAULT_ORG,
                "agent.task.completed",
                &json!({"task_id": 9901, "status": "done"}),
                "builder-1",
            );
            let seq: i64 = tx.query_row("SELECT MAX(seq) FROM event_log", [], |r| r.get(0))?;
            Ok((seq, hash))
        })
        .unwrap();
    let fork_cp_id = "cp-hub-forked";
    let fork_cp = Checkpoint {
        checkpoint_id: fork_cp_id.into(),
        class: CheckpointClass::Hub,
        org_id: None,
        seq: Some(fork_seq2),
        hash: Some(fork_hash2),
        window: None,
        global_from_hash: None,
        global_head_hash: None,
        org_row_count: None,
        org_chain_hash: None,
        key_id: FIXTURE_KEY_ID.into(),
        signed_at: "2026-11-29T12:35:00Z".into(),
    };
    fork_db
        .write(|tx| {
            let d = checkpoint_write(tx, &fork_cp, "2026-11-29T12:35:00Z")?;
            let sig = sign_hex_digest(&sk, &d);
            checkpoint_attach(tx, fork_cp_id, &sig)?;
            Ok(())
        })
        .unwrap();
    let fork_export = tempdir().unwrap();
    let mut fork_opts = export_opts(fork_cp_id);
    fork_opts.format = BundleExportFormat::V4;
    fork_opts.merkle = true;
    fork_db.read(|c| export_bundle(c, fork_export.path(), &fork_opts)).unwrap();
    sign_v4_bundle_dir(fork_export.path(), FIXTURE_KEY_SEED);

    let v_forked = verify_bundle_dir(fork_export.path(), &pinned_trust).unwrap();
    assert_eq!(
        (v_forked.exit_code, v_forked.reason.as_deref()),
        (1, Some("pinned_merkle_mismatch")),
        "rewritten history before old pin must be refused: {v_forked:?}"
    );

    // 5. Verifying a v3 bundle with a pinned Merkle head keeps exit 0, lists
    //    `merkle_consistency` in `not_checked`, and records an explicit warning.
    let v3_dir = tempdir().unwrap();
    db.read(|c| export_bundle(c, v3_dir.path(), &export_opts(&hub_cp1))).unwrap();
    sign_bundle_offline(v3_dir.path(), &sk);
    let v_v3_pinned = verify_bundle_dir(v3_dir.path(), &pinned_trust).unwrap();
    assert!(v_v3_pinned.ok, "v3 bundle with shared trust-file pin must still verify: {v_v3_pinned:?}");
    assert!(
        v_v3_pinned.not_checked.iter().any(|s| s == "merkle_consistency"),
        "v3 bundle with pin must list merkle_consistency in not_checked: {:?}",
        v_v3_pinned.not_checked
    );
    assert!(
        v_v3_pinned.warnings.iter().any(|w| w.contains("pinned Merkle head")),
        "v3 bundle with pin must warn: {:?}",
        v_v3_pinned.warnings
    );
}

/// `#3467` Part 1 offline verifier test matrix across both v3 and v4 bundles
/// and both Core (`VerifyOptions::core()`) and Extended
/// (`VerifyOptions::extended(None)`):
/// - accepted ONLY when `self_approved: true` + org `"default"` + tool
///   `"dispatch_task"` + one-shot + bundled policy names no SoD rule for
///   `"dispatch_task"`, reporting `"approved by its requester (hub owner, as
///   recorded by the hub)"` (`HubAsserted` in Extended, never `Verified`);
/// - removing each condition one at a time -> `receipt_sod_violation` in both
///   Core and Extended (for both v3 and v4):
///   1. `self_approved` absent (or `false`),
///   2. org != `"default"`,
///   3. tool != `"dispatch_task"` (`dispatch_resume`),
///   4. non-one-shot (`agent.approval.pass_granted` or `consumed` with
///      `pass_scope = "session"`),
///   5. bundled policy names `"dispatch_task"` in `sod_tools`,
///   6. bundled policy names `"dispatch_task"` in a `require_approval` rule
///      with `separation_of_duties: true`,
///   7. bundled policy revision missing its `document` (fail-closed).
#[test]
fn owner_dispatch_self_approval_verifier_matrix_v3_v4_core_and_extended() {
    use ua_store::evidence_bundle::BundleExportFormat;

    const PHRASE: &str = "approved by its requester (hub owner, as recorded by the hub)";
    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let ua_trust = ua_verify::Trust {
        anchor: Some(ua_verify::TrustKey { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() }),
        ..ua_verify::Trust::default()
    };

    struct Case {
        name: &'static str,
        org_id: &'static str,
        tool: &'static str,
        self_approved: Option<bool>,
        policy_doc: Option<Value>,
        strip_policy_doc_in_bundle: bool,
        policy_binding_mode_override: Option<&'static str>,
        unmatched_policy_sha: bool,
        add_pass_granted: bool,
        add_session_consumed: bool,
        expect_ok: bool,
    }

    let clean_policy = json!({
        "version": 1,
        "rules": [{ "name": "rate_dispatch", "type": "rate_limit", "tool": "dispatch_task", "action": "allow" }]
    });
    let sod_list_policy = json!({
        "version": 1,
        "sod_tools": ["dispatch_task"],
        "rules": []
    });
    let sod_rule_policy = json!({
        "version": 1,
        "rules": [{
            "name": "sod_dispatch",
            "type": "tool",
            "tool": "dispatch_task",
            "action": "require_approval",
            "separation_of_duties": true
        }]
    });
    let sod_glob_policy = json!({
        "version": 1,
        "rules": [{
            "name": "sod_dispatch_glob",
            "type": "tool",
            "tool": "dispatch_*",
            "action": "require_approval",
            "separation_of_duties": true
        }]
    });
    let sod_omitted_tool_policy = json!({
        "version": 1,
        "rules": [{
            "name": "sod_all",
            "type": "tool",
            "action": "require_approval",
            "separation_of_duties": true
        }]
    });
    let sod_multi_key_policy = json!({
        "version": 1,
        "rules": [{
            "name": "sod_alias",
            "type": "tool",
            "tool": "dispatch_task",
            "action": "require_approval",
            "separation_of_duties": false,
            "require_distinct_approver": true
        }]
    });

    let cases = [
        Case {
            name: "accepted_default_dispatch_task_one_shot_no_sod",
            org_id: "default",
            tool: "dispatch_task",
            self_approved: Some(true),
            policy_doc: Some(clean_policy.clone()),
            strip_policy_doc_in_bundle: false,
            policy_binding_mode_override: None,
            unmatched_policy_sha: false,
            add_pass_granted: false,
            add_session_consumed: false,
            expect_ok: true,
        },
        Case {
            name: "refuse_missing_self_approved",
            org_id: "default",
            tool: "dispatch_task",
            self_approved: None,
            policy_doc: Some(clean_policy.clone()),
            strip_policy_doc_in_bundle: false,
            policy_binding_mode_override: None,
            unmatched_policy_sha: false,
            add_pass_granted: false,
            add_session_consumed: false,
            expect_ok: false,
        },
        Case {
            name: "refuse_self_approved_false",
            org_id: "default",
            tool: "dispatch_task",
            self_approved: Some(false),
            policy_doc: Some(clean_policy.clone()),
            strip_policy_doc_in_bundle: false,
            policy_binding_mode_override: None,
            unmatched_policy_sha: false,
            add_pass_granted: false,
            add_session_consumed: false,
            expect_ok: false,
        },
        Case {
            name: "refuse_non_default_org",
            org_id: "org-b",
            tool: "dispatch_task",
            self_approved: Some(true),
            policy_doc: Some(clean_policy.clone()),
            strip_policy_doc_in_bundle: false,
            policy_binding_mode_override: None,
            unmatched_policy_sha: false,
            add_pass_granted: false,
            add_session_consumed: false,
            expect_ok: false,
        },
        Case {
            name: "refuse_wrong_tool",
            org_id: "default",
            tool: "dispatch_resume",
            self_approved: Some(true),
            policy_doc: Some(clean_policy.clone()),
            strip_policy_doc_in_bundle: false,
            policy_binding_mode_override: None,
            unmatched_policy_sha: false,
            add_pass_granted: false,
            add_session_consumed: false,
            expect_ok: false,
        },
        Case {
            name: "refuse_reusable_pass_granted",
            org_id: "default",
            tool: "dispatch_task",
            self_approved: Some(true),
            policy_doc: Some(clean_policy.clone()),
            strip_policy_doc_in_bundle: false,
            policy_binding_mode_override: None,
            unmatched_policy_sha: false,
            add_pass_granted: true,
            add_session_consumed: false,
            expect_ok: false,
        },
        Case {
            name: "refuse_reusable_pass_consumed",
            org_id: "default",
            tool: "dispatch_task",
            self_approved: Some(true),
            policy_doc: Some(clean_policy.clone()),
            strip_policy_doc_in_bundle: false,
            policy_binding_mode_override: None,
            unmatched_policy_sha: false,
            add_pass_granted: false,
            add_session_consumed: true,
            expect_ok: false,
        },
        Case {
            name: "refuse_policy_sod_tools_list",
            org_id: "default",
            tool: "dispatch_task",
            self_approved: Some(true),
            policy_doc: Some(sod_list_policy),
            strip_policy_doc_in_bundle: false,
            policy_binding_mode_override: None,
            unmatched_policy_sha: false,
            add_pass_granted: false,
            add_session_consumed: false,
            expect_ok: false,
        },
        Case {
            name: "refuse_policy_sod_rule",
            org_id: "default",
            tool: "dispatch_task",
            self_approved: Some(true),
            policy_doc: Some(sod_rule_policy),
            strip_policy_doc_in_bundle: false,
            policy_binding_mode_override: None,
            unmatched_policy_sha: false,
            add_pass_granted: false,
            add_session_consumed: false,
            expect_ok: false,
        },
        Case {
            name: "refuse_policy_sod_glob",
            org_id: "default",
            tool: "dispatch_task",
            self_approved: Some(true),
            policy_doc: Some(sod_glob_policy),
            strip_policy_doc_in_bundle: false,
            policy_binding_mode_override: None,
            unmatched_policy_sha: false,
            add_pass_granted: false,
            add_session_consumed: false,
            expect_ok: false,
        },
        Case {
            name: "refuse_policy_sod_omitted_tool",
            org_id: "default",
            tool: "dispatch_task",
            self_approved: Some(true),
            policy_doc: Some(sod_omitted_tool_policy),
            strip_policy_doc_in_bundle: false,
            policy_binding_mode_override: None,
            unmatched_policy_sha: false,
            add_pass_granted: false,
            add_session_consumed: false,
            expect_ok: false,
        },
        Case {
            name: "refuse_policy_sod_multi_key_alias",
            org_id: "default",
            tool: "dispatch_task",
            self_approved: Some(true),
            policy_doc: Some(sod_multi_key_policy),
            strip_policy_doc_in_bundle: false,
            policy_binding_mode_override: None,
            unmatched_policy_sha: false,
            add_pass_granted: false,
            add_session_consumed: false,
            expect_ok: false,
        },
        Case {
            name: "refuse_unregistered_drift_mode",
            org_id: "default",
            tool: "dispatch_task",
            self_approved: Some(true),
            policy_doc: Some(clean_policy.clone()),
            strip_policy_doc_in_bundle: false,
            policy_binding_mode_override: Some("unregistered_drift"),
            unmatched_policy_sha: false,
            add_pass_granted: false,
            add_session_consumed: false,
            expect_ok: false,
        },
        Case {
            name: "refuse_unmatched_policy_sha",
            org_id: "default",
            tool: "dispatch_task",
            self_approved: Some(true),
            policy_doc: None,
            strip_policy_doc_in_bundle: false,
            policy_binding_mode_override: None,
            unmatched_policy_sha: true,
            add_pass_granted: false,
            add_session_consumed: false,
            expect_ok: false,
        },
        Case {
            name: "refuse_missing_policy_document",
            org_id: "default",
            tool: "dispatch_task",
            self_approved: Some(true),
            policy_doc: Some(clean_policy),
            strip_policy_doc_in_bundle: true,
            policy_binding_mode_override: None,
            unmatched_policy_sha: false,
            add_pass_granted: false,
            add_session_consumed: false,
            expect_ok: false,
        },
        Case {
            name: "refuse_no_policy_evidence",
            org_id: "default",
            tool: "dispatch_task",
            self_approved: Some(true),
            policy_doc: None,
            strip_policy_doc_in_bundle: false,
            policy_binding_mode_override: None,
            unmatched_policy_sha: false,
            add_pass_granted: false,
            add_session_consumed: false,
            expect_ok: false,
        },
    ];

    for case in &cases {
        let (_d, db) = open_test_db();
        let payload_obj = json!({ "task_id": 7, "agent": "builder-1" });
        let canon = ua_core::canonical::to_string(&payload_obj);
        let digest = sha256_hex(canon.as_bytes());
        let cp_id = format!("cp-{}", case.name);
        db.write(|tx| {
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            if case.org_id != "default" {
                tx.execute(
                    "INSERT INTO orgs (id, slug, display_name, created_at) \
                     VALUES (?1, ?1, 'Org B', '2026-11-20T00:00:00Z')",
                    [case.org_id],
                )?;
            }
            let mut pol_sha: Option<String> = None;
            if let Some(doc) = &case.policy_doc {
                let doc_canon = ua_core::canonical::to_string(doc);
                let doc_sha = sha256_hex(doc_canon.as_bytes());
                pol_sha = Some(doc_sha.clone());
                let stored_doc = if case.strip_policy_doc_in_bundle { "" } else { doc_canon.as_str() };
                tx.execute(
                    "INSERT INTO config_revisions (kind, revision, action, actor, document, document_sha256, raw_sha256, created_at) \
                     VALUES ('policy', 1, 'commit', 'operator', ?1, ?2, ?2, '2026-11-20T00:01:00Z')",
                    params![stored_doc, doc_sha],
                )?;
                ledger::append(
                    tx,
                    EventInput::new(
                        "default",
                        "agent.config.revision",
                        json!({
                            "schema": 1,
                            "kind": "policy",
                            "revision": 1,
                            "action": "commit",
                            "document_sha256": doc_sha,
                            "raw_sha256": doc_sha,
                            "approval_id": null,
                            "diff": ""
                        }),
                    )
                    .by("operator"),
                )?;
            }
            tx.execute(
                "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, \
                 resolved_transport, created_at, updated_at, resolved_at) \
                 VALUES (10, ?1, ?2, ?3, 'operator', 'approved', 'operator', 'http', \
                 '2026-11-20T00:04:00Z', '2026-11-20T00:05:00Z', '2026-11-20T00:05:00Z')",
                params![case.org_id, case.tool, canon],
            )?;
            let mut req_ev = json!({
                "approval_id": 10,
                "tool": case.tool,
                "requested_by": "operator",
                "requested_by_kind": "user",
                "requested_by_id": "u-owner-1",
                "payload_sha256": digest,
            });
            let mut res_ev = json!({
                "approval_id": 10,
                "tool": case.tool,
                "decision": "approve",
                "resolved_by": "operator",
                "resolved_by_kind": "user",
                "resolved_by_id": "u-owner-1",
                "resolver_is_requester": true,
                "transport": "http",
                "payload_sha256": digest,
                "expires_at": "2026-11-21T00:05:00Z",
            });
            if let Some(sa) = case.self_approved {
                res_ev["self_approved"] = json!(sa);
            }
            if let Some(sha) = pol_sha {
                let mode = case.policy_binding_mode_override.unwrap_or("config_revision");
                if mode == "config_revision" {
                    req_ev["policy_revision"] = json!(1);
                    res_ev["policy_revision"] = json!(1);
                }
                req_ev["policy_document_sha256"] = json!(sha);
                req_ev["policy_binding_mode"] = json!(mode);
                res_ev["policy_document_sha256"] = json!(sha);
                res_ev["policy_binding_mode"] = json!(mode);
            } else if case.unmatched_policy_sha {
                let fake_sha = "e".repeat(64);
                req_ev["policy_document_sha256"] = json!(fake_sha);
                res_ev["policy_document_sha256"] = json!(fake_sha);
            }
            ledger::append(tx, EventInput::new(case.org_id, "agent.approval.requested", req_ev).by("operator"))?;
            ledger::append(tx, EventInput::new(case.org_id, "agent.approval.resolved", res_ev).by("operator"))?;
            if case.add_pass_granted {
                ledger::append(
                    tx,
                    EventInput::new(
                        case.org_id,
                        "agent.approval.pass_granted",
                        json!({
                            "pass_id": 1,
                            "source_approval_id": 10,
                            "tool": case.tool,
                            "scope_kind": "session",
                            "requester_kind": "user",
                            "requester_id": "u-owner-1",
                            "approved_by": "operator",
                            "max_uses": 5,
                            "expires_at": "2026-11-21T00:05:00Z"
                        }),
                    )
                    .by("operator"),
                )?;
            }
            if case.add_session_consumed {
                ledger::append(
                    tx,
                    EventInput::new(
                        case.org_id,
                        "agent.approval.consumed",
                        json!({
                            "approval_id": 10,
                            "pass_id": 1,
                            "pass_scope": "session",
                            "tool": case.tool,
                            "payload_sha256": digest
                        }),
                    )
                    .by("operator"),
                )?;
            }
            write_hub_cp_at_head(tx, &cp_id, &sk, FIXTURE_KEY_ID)?;
            Ok(())
        })
        .unwrap();

        for (fmt_label, fmt) in [("v3", BundleExportFormat::V3), ("v4", BundleExportFormat::V4)] {
            let out = tempdir().unwrap();
            let mut opts = export_opts(&cp_id);
            opts.format = fmt;
            db.read(|c| export_bundle(c, out.path(), &opts)).unwrap();
            match fmt {
                BundleExportFormat::V3 => sign_bundle_offline(out.path(), &sk),
                BundleExportFormat::V4 => sign_v4_bundle_dir(out.path(), FIXTURE_KEY_SEED),
                _ => unreachable!(),
            }

            let v_core = ua_verify::verify_bundle_with_options(
                out.path(),
                &ua_trust,
                &ua_verify::VerifyOptions::core(),
            );
            let v_ext = ua_verify::verify_bundle_with_options(
                out.path(),
                &ua_trust,
                &ua_verify::VerifyOptions::extended(None),
            );

            if case.expect_ok {
                assert!(v_core.ok, "{} ({fmt_label} core): {v_core:?}", case.name);
                assert!(
                    v_core.separation_of_duties.basis.contains(PHRASE),
                    "{} ({fmt_label} core) must report hub-owner self-approval phrase: {:?}",
                    case.name,
                    v_core.separation_of_duties
                );
                assert!(
                    !v_core.separation_of_duties.basis.contains("none resolved by its requester"),
                    "{} ({fmt_label} core) must not claim independent approval: {:?}",
                    case.name,
                    v_core.separation_of_duties
                );

                assert!(v_ext.ok, "{} ({fmt_label} extended): {v_ext:?}", case.name);
                assert_eq!(
                    v_ext.separation_of_duties.status,
                    ua_verify::Status::HubAsserted,
                    "{} ({fmt_label} extended) must never grade self-approval as Verified: {:?}",
                    case.name,
                    v_ext.separation_of_duties
                );
                assert!(
                    v_ext.separation_of_duties.basis.contains(PHRASE),
                    "{} ({fmt_label} extended) must report hub-owner self-approval phrase: {:?}",
                    case.name,
                    v_ext.separation_of_duties
                );
            } else {
                assert_eq!(
                    (v_core.exit_code, v_core.reason.as_deref()),
                    (1, Some("receipt_sod_violation")),
                    "{} ({fmt_label} core): {v_core:?}",
                    case.name
                );
                assert_eq!(
                    (v_ext.exit_code, v_ext.reason.as_deref()),
                    (1, Some("receipt_sod_violation")),
                    "{} ({fmt_label} extended): {v_ext:?}",
                    case.name
                );
            }
        }
    }
}

/// `#3475` (ua-store half): an interrupted-then-resumed run with one revision
/// per attempt exports rev 1 under attempt 1, rev 2 under attempt 2, the
/// pre-resume dispatch approval under attempt 1, the resume approval under
/// attempt 2, and a pre-resume approval without a transition attempt binding
/// with `attempt: None` (never overwritten by the later `dispatch_runs.attempt`).
/// Also proves a pre-fix frozen `v3` snapshot carrying the old buggy `attempt: 2`
/// heals from the immutable hash-verified ledger without re-reading `dispatch_runs`,
/// and that legacy revisions with missing attempts export and verify cleanly.
#[test]
fn resumed_run_exports_each_revision_and_approval_with_its_own_attempt() {
    use ua_store::evidence_bundle::BundleExportFormat;
    use ua_store::evidence_bundle::snapshot::{SnapshotRunFacts, snapshot_capture};

    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() });
    let (_d, db) = open_test_db();
    let rev1_sha = "1".repeat(40);
    let rev2_sha = "2".repeat(40);
    let rev3_sha = "3".repeat(40);
    let run_id = "run-2-drill";

    let cp_id = "cp-3475-resumed";
    db.write(|tx| {
        tx.execute_batch(
            "ALTER TABLE deliverable_revisions ADD COLUMN run_id TEXT;
             ALTER TABLE deliverable_revisions ADD COLUMN attempt INTEGER;
             ALTER TABLE deliverable_revisions ADD COLUMN fence INTEGER;
             ALTER TABLE deliverable_revisions ADD COLUMN binding_origin TEXT;",
        )?;
        key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
        let (pol_doc, pol_sha) = policy_doc(1);
        tx.execute(
            "INSERT INTO config_revisions (kind, revision, action, actor, document, document_sha256, raw_sha256, created_at) \
             VALUES ('policy', 1, 'commit', 'operator', ?1, ?2, ?2, '2026-11-20T00:01:00Z')",
            params![pol_doc, pol_sha],
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.config.revision",
                json!({
                    "schema": 1, "kind": "policy", "revision": 1, "action": "commit",
                    "document_sha256": pol_sha, "raw_sha256": pol_sha, "approval_id": null, "diff": ""
                }),
            )
            .by("operator"),
        )?;

        tx.execute(
            "INSERT INTO tasks (id, org_id, title, created_at) VALUES (2, 'default', 'Drill task', '2026-11-20T00:02:00Z')",
            [],
        )?;
        // Final state of `dispatch_runs` after resume: attempt = 2 overwrote attempt = 1.
        tx.execute(
            "INSERT INTO dispatch_runs (run_id, task_id, attempt, created_at) VALUES (?1, 2, 2, '2026-11-20T00:02:00Z')",
            [run_id],
        )?;
        tx.execute(
            "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
             VALUES (1, 'default', 2, 'commit', 'Drill line counter', 'builder-1', '2026-11-20T00:03:00Z')",
            [],
        )?;

        // Approval 2: pre-resume `dispatch_task` approval -> claimed at attempt 1.
        let p2 = ua_core::canonical::to_string(&json!({ "task_id": 2, "agent": "builder-1", "run_id": run_id }));
        let d2 = sha256_hex(p2.as_bytes());
        tx.execute(
            "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, \
             resolved_transport, created_at, updated_at, resolved_at, run_id) \
             VALUES (2, 'default', 'dispatch_task', ?1, 'builder-1', 'consumed', 'operator', 'ui', \
             '2026-11-20T00:02:00Z', '2026-11-20T00:02:10Z', '2026-11-20T00:02:10Z', ?2)",
            params![p2, run_id],
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.approval.requested",
                json!({
                    "approval_id": 2, "tool": "dispatch_task", "requested_by": "builder-1",
                    "requested_by_kind": "agent", "requested_by_id": "a-1", "payload_sha256": d2
                }),
            )
            .by("builder-1"),
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.approval.resolved",
                json!({
                    "approval_id": 2, "tool": "dispatch_task", "decision": "approve",
                    "resolved_by": "operator", "resolved_by_kind": "user", "resolved_by_id": "u-1",
                    "resolver_is_requester": false, "transport": "ui", "payload_sha256": d2,
                    "expires_at": "2026-11-21T00:02:10Z"
                }),
            )
            .by("operator"),
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.dispatch.transition",
                json!({
                    "org_id": "default", "actor_label": "builder-1", "run_id": run_id, "task_id": 2,
                    "agent_label": "builder-1", "state": "claimed", "run_state": "claimed",
                    "fence": 1, "attempt": 1, "retry_count": 0, "approval_id": 2,
                    "timestamp": "2026-11-20T00:02:15Z"
                }),
            )
            .by("builder-1"),
        )?;

        // Revision 1 recorded during attempt 1.
        tx.execute(
            "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at, run_id, attempt, fence, binding_origin) \
             VALUES (1, 'default', 1, 1, ?1, 'builder-1', '2026-11-20T00:03:00Z', ?2, 1, 1, 'live_run')",
            params![rev1_sha, run_id],
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.deliverable.revised",
                json!({
                    "org_id": "default", "deliverable_id": 1, "task_id": 2, "revision_id": 1,
                    "rev_no": 1, "kind": "commit", "identity": rev1_sha,
                    "run_id": run_id, "attempt": 1, "fence": 1, "binding_origin": "live_run"
                }),
            )
            .by("builder-1"),
        )?;

        // Approval 4: pre-resume non-transition approval linked to `run_id` without a transition attempt.
        let p4 = ua_core::canonical::to_string(&json!({ "task_id": 2, "note": "pre-resume" }));
        let d4 = sha256_hex(p4.as_bytes());
        tx.execute(
            "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, \
             resolved_transport, created_at, updated_at, resolved_at, run_id) \
             VALUES (4, 'default', 'task_add', ?1, 'builder-1', 'consumed', 'operator', 'ui', \
             '2026-11-20T00:03:10Z', '2026-11-20T00:03:20Z', '2026-11-20T00:03:20Z', ?2)",
            params![p4, run_id],
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.approval.requested",
                json!({
                    "approval_id": 4, "tool": "task_add", "requested_by": "builder-1",
                    "requested_by_kind": "agent", "requested_by_id": "a-1", "payload_sha256": d4
                }),
            )
            .by("builder-1"),
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.approval.resolved",
                json!({
                    "approval_id": 4, "tool": "task_add", "decision": "approve",
                    "resolved_by": "operator", "resolved_by_kind": "user", "resolved_by_id": "u-1",
                    "resolver_is_requester": false, "transport": "ui", "payload_sha256": d4,
                    "expires_at": "2026-11-21T00:03:20Z"
                }),
            )
            .by("operator"),
        )?;

        // Approval 3: post-lapse `dispatch_resume` approval -> resumed at attempt 2.
        let p3 = ua_core::canonical::to_string(&json!({ "run_id": run_id, "task_id": 2, "agent": "builder-1", "from_fence": 1 }));
        let d3 = sha256_hex(p3.as_bytes());
        tx.execute(
            "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, \
             resolved_transport, created_at, updated_at, resolved_at, run_id) \
             VALUES (3, 'default', 'dispatch_resume', ?1, 'builder-1', 'consumed', 'operator', 'ui', \
             '2026-11-20T00:04:00Z', '2026-11-20T00:04:10Z', '2026-11-20T00:04:10Z', ?2)",
            params![p3, run_id],
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.approval.requested",
                json!({
                    "approval_id": 3, "tool": "dispatch_resume", "requested_by": "builder-1",
                    "requested_by_kind": "agent", "requested_by_id": "a-1", "payload_sha256": d3
                }),
            )
            .by("builder-1"),
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.approval.resolved",
                json!({
                    "approval_id": 3, "tool": "dispatch_resume", "decision": "approve",
                    "resolved_by": "operator", "resolved_by_kind": "user", "resolved_by_id": "u-1",
                    "resolver_is_requester": false, "transport": "ui", "payload_sha256": d3,
                    "expires_at": "2026-11-21T00:04:10Z"
                }),
            )
            .by("operator"),
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.dispatch.transition",
                json!({
                    "org_id": "default", "actor_label": "builder-1", "run_id": run_id, "task_id": 2,
                    "agent_label": "builder-1", "state": "resumed", "run_state": "claimed",
                    "fence": 2, "attempt": 2, "retry_count": 1, "previous_fence": 1, "approval_id": 3,
                    "timestamp": "2026-11-20T00:04:15Z"
                }),
            )
            .by("builder-1"),
        )?;

        // Revision 2 recorded during attempt 2.
        tx.execute(
            "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at, run_id, attempt, fence, binding_origin) \
             VALUES (2, 'default', 1, 2, ?1, 'builder-1', '2026-11-20T00:05:00Z', ?2, 2, 2, 'live_run')",
            params![rev2_sha, run_id],
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.deliverable.revised",
                json!({
                    "org_id": "default", "deliverable_id": 1, "task_id": 2, "revision_id": 2,
                    "rev_no": 2, "kind": "commit", "identity": rev2_sha,
                    "run_id": run_id, "attempt": 2, "fence": 2, "binding_origin": "live_run"
                }),
            )
            .by("builder-1"),
        )?;

        // Revision 3: legacy revision on a separate undispatched task (no attempt recorded anywhere).
        tx.execute(
            "INSERT INTO tasks (id, org_id, title, created_at) VALUES (3, 'default', 'Legacy task', '2026-11-20T00:05:30Z')",
            [],
        )?;
        tx.execute(
            "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
             VALUES (2, 'default', 3, 'commit', 'Legacy commit', 'builder-1', '2026-11-20T00:05:30Z')",
            [],
        )?;
        tx.execute(
            "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
             VALUES (3, 'default', 2, 1, ?1, 'builder-1', '2026-11-20T00:05:35Z')",
            [&rev3_sha],
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.deliverable.revised",
                json!({
                    "org_id": "default", "deliverable_id": 2, "task_id": 3, "revision_id": 3,
                    "rev_no": 1, "kind": "commit", "identity": rev3_sha
                }),
            )
            .by("builder-1"),
        )?;

        write_hub_cp_at_head(tx, cp_id, &sk, FIXTURE_KEY_ID)?;
        Ok(())
    })
    .unwrap();

    // Freeze checkpoint and export v5 bundle.
    db.write(|tx| snapshot_checkpoint(tx, cp_id, "2026-11-20T00:06:00Z")).unwrap();
    let out = tempdir().unwrap();
    let b1 = out.path().join("v5-a");
    let mut opts = export_opts(cp_id);
    opts.format = BundleExportFormat::V5;
    let r1 = db.read(|c| export_bundle(c, &b1, &opts)).unwrap();
    let arts: Vec<ArtifactIndexEntry> = read_json(&b1.join("artifacts/index.json"));
    let a1 = arts.iter().find(|a| a.revision_id == 1).unwrap();
    let a2 = arts.iter().find(|a| a.revision_id == 2).unwrap();
    let a3 = arts.iter().find(|a| a.revision_id == 3).unwrap();
    assert_eq!((a1.run_id.as_deref(), a1.attempt), (Some(run_id), Some(1)), "rev 1 must keep attempt 1");
    assert_eq!((a2.run_id.as_deref(), a2.attempt), (Some(run_id), Some(2)), "rev 2 must keep attempt 2");
    assert_eq!((a3.run_id.as_deref(), a3.attempt), (None, None), "legacy missing attempt stays None");

    let rec2: ApprovalReceipt = read_json(&b1.join("approvals/2.json"));
    let rec3: ApprovalReceipt = read_json(&b1.join("approvals/3.json"));
    let rec4: ApprovalReceipt = read_json(&b1.join("approvals/4.json"));
    assert_eq!(
        (rec2.run_id.as_deref(), rec2.attempt),
        (Some(run_id), Some(1)),
        "pre-resume dispatch_task approval must be attempt 1, never 2"
    );
    assert_eq!(
        (rec3.run_id.as_deref(), rec3.attempt),
        (Some(run_id), Some(2)),
        "dispatch_resume approval must be attempt 2"
    );
    assert_eq!(
        (rec4.run_id.as_deref(), rec4.attempt),
        (Some(run_id), None),
        "approval without recorded attempt must export None, never 2"
    );

    // Verify v4 export verifies cleanly and re-export after deleting tasks/dispatch_runs is byte-identical.
    let b_v4 = out.path().join("v4");
    let mut v4_opts = export_opts(cp_id);
    v4_opts.format = BundleExportFormat::V4;
    db.read(|c| export_bundle(c, &b_v4, &v4_opts)).unwrap();
    sign_v4_bundle_dir(&b_v4, FIXTURE_KEY_SEED);
    let v = verify_bundle_dir(&b_v4, &trust).unwrap();
    assert!(v.ok, "resumed-run bundle must verify cleanly: {v:?}");

    // Also test a pre-fix frozen checkpoint whose snapshot stored the buggy attempt=2 for rev 1,
    // approval 2, and approval 4, and None for rev 3, even after `dispatch_runs` is deleted.
    let cp_prefix = "cp-3475-prefix";
    db.write(|tx| {
        write_hub_cp_at_head(tx, cp_prefix, &sk, FIXTURE_KEY_ID)?;
        let cp = ua_store::evidence::checkpoint_get(tx, cp_prefix)?.unwrap();
        let mut snap = snapshot_capture(tx, &cp)?;
        // Simulate pre-fix snapshot bug: overwritten attempt=2 on rev 1, approval 2, approval 4.
        snap.artifact_runs.insert(1, SnapshotRunFacts { run_id: Some(run_id.into()), attempt: Some(2) });
        snap.artifact_runs.insert(3, SnapshotRunFacts { run_id: None, attempt: None });
        snap.approval_facts.get_mut(&2).unwrap().attempt = Some(2);
        snap.approval_facts.get_mut(&4).unwrap().attempt = Some(2);
        tx.execute(
            "INSERT INTO evidence_export_snapshot (checkpoint_id, snapshot, created_at) VALUES (?1, ?2, ?3)",
            params![
                cp_prefix,
                String::from_utf8(to_canonical_bytes(&snap).unwrap()).unwrap(),
                "2026-11-20T00:06:00Z"
            ],
        )?;
        // Delete dispatch_runs + tasks to prove export never re-reads live dispatch_runs.
        tx.execute("DELETE FROM dispatch_runs", [])?;
        tx.execute("DELETE FROM tasks", [])?;
        Ok(())
    })
    .unwrap();

    // Re-export original checkpoint after deletes -> byte-identical!
    let b2 = out.path().join("v5-b");
    let r2 = db.read(|c| export_bundle(c, &b2, &opts)).unwrap();
    assert_eq!(r1.manifest, r2.manifest, "re-export drifted after deleting tasks/dispatch_runs");

    // Export pre-fix frozen checkpoint -> heals rev 1 + approval 2 to attempt 1, drops approval 4 to None,
    // keeps legacy rev 3 at (None, None) without reading dispatch_runs!
    let b_prefix = out.path().join("v5-prefix");
    let mut prefix_opts = export_opts(cp_prefix);
    prefix_opts.format = BundleExportFormat::V5;
    db.read(|c| export_bundle(c, &b_prefix, &prefix_opts)).unwrap();
    let p_arts: Vec<ArtifactIndexEntry> = read_json(&b_prefix.join("artifacts/index.json"));
    let pa1 = p_arts.iter().find(|a| a.revision_id == 1).unwrap();
    let pa2 = p_arts.iter().find(|a| a.revision_id == 2).unwrap();
    let pa3 = p_arts.iter().find(|a| a.revision_id == 3).unwrap();
    assert_eq!(
        (pa1.run_id.as_deref(), pa1.attempt),
        (Some(run_id), Some(1)),
        "pre-fix frozen checkpoint must heal rev 1 to attempt 1"
    );
    assert_eq!((pa2.run_id.as_deref(), pa2.attempt), (Some(run_id), Some(2)));
    assert_eq!((pa3.run_id.as_deref(), pa3.attempt), (None, None));
    let prec2: ApprovalReceipt = read_json(&b_prefix.join("approvals/2.json"));
    let prec3: ApprovalReceipt = read_json(&b_prefix.join("approvals/3.json"));
    let prec4: ApprovalReceipt = read_json(&b_prefix.join("approvals/4.json"));
    assert_eq!(
        (prec2.run_id.as_deref(), prec2.attempt),
        (Some(run_id), Some(1)),
        "pre-fix frozen checkpoint must heal approval 2 to attempt 1"
    );
    assert_eq!((prec3.run_id.as_deref(), prec3.attempt), (Some(run_id), Some(2)));
    assert_eq!(
        (prec4.run_id.as_deref(), prec4.attempt),
        (Some(run_id), None),
        "pre-fix frozen checkpoint must drop contradicted attempt=2 on approval 4"
    );

    // Helper: recompute manifest file digests (JCS) and re-sign DSSE attestation
    // after a semantic edit on a v5 bundle so hashes and signatures are valid.
    let remanifest_v5 = |dir: &Path| {
        use ua_store::evidence_bundle::to_jcs_bytes;
        let mp = dir.join("manifest.json");
        let mut m: BundleManifest = read_json(&mp);
        for (rel, digest) in m.files.iter_mut() {
            let bytes = std::fs::read(dir.join(rel)).unwrap();
            *digest = sha256_hex(&bytes);
        }
        m.digest = m.recompute_digest().unwrap();
        std::fs::write(&mp, to_jcs_bytes(&m).unwrap()).unwrap();
        sign_v4_bundle_dir(dir, FIXTURE_KEY_SEED);
    };

    let ua_trust = ua_verify::Trust {
        anchor: Some(ua_verify::TrustKey { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() }),
        ..ua_verify::Trust::default()
    };

    // Honest signed v5 bundle passes Core and Extended non-strict (and never triggers tamper).
    sign_v4_bundle_dir(&b1, FIXTURE_KEY_SEED);
    let v_core_ok = ua_verify::verify_bundle_with_options(&b1, &ua_trust, &ua_verify::VerifyOptions::core());
    assert!(v_core_ok.ok, "honest v5 resumed bundle must pass Core: {v_core_ok:?}");
    let v_ext_ok =
        ua_verify::verify_bundle_with_options(&b1, &ua_trust, &ua_verify::VerifyOptions::extended(None));
    assert!(v_ext_ok.ok, "honest v5 resumed bundle must pass Extended: {v_ext_ok:?}");

    // Legacy missing attempt (rev 3 has None/None, approval 4 has attempt=None):
    // under `--require-proven-match` it must stay exit 2 (`proven_match_required`),
    // NEVER a false tamper exit 1.
    let v_pm_legacy = ua_verify::verify_bundle_with_options(
        &b1,
        &ua_trust,
        &ua_verify::VerifyOptions::extended(None).with_require_proven_match(true),
    );
    assert_eq!(
        (v_pm_legacy.exit_code, v_pm_legacy.reason.as_deref()),
        (2, Some("proven_match_required")),
        "missing attempt/merge on honest bundle must stay exit 2 incomplete, never tamper: {v_pm_legacy:?}"
    );

    // 1. Edit rev 1 artifact attempt 1 -> 2 (exact pre-fix drill bug) and recompute
    //    hashes + re-sign -> refused exit 1 (`artifact_attempt_contradiction`) reporting
    //    both values in Core, Extended, and `--require-proven-match`.
    let bad_art_att = out.path().join("bad-art-att");
    copy_dir_recursive(&b1, &bad_art_att);
    let ap = bad_art_att.join("artifacts/index.json");
    let mut edited_arts: Vec<ArtifactIndexEntry> = read_json(&ap);
    edited_arts.iter_mut().find(|a| a.revision_id == 1).unwrap().attempt = Some(2);
    std::fs::write(&ap, ua_store::evidence_bundle::to_jcs_bytes(&edited_arts).unwrap()).unwrap();
    remanifest_v5(&bad_art_att);
    for (label, opts) in [
        ("core", ua_verify::VerifyOptions::core()),
        ("extended", ua_verify::VerifyOptions::extended(None)),
        ("proven_match", ua_verify::VerifyOptions::extended(None).with_require_proven_match(true)),
    ] {
        let v = ua_verify::verify_bundle_with_options(&bad_art_att, &ua_trust, &opts);
        assert_eq!(
            (v.exit_code, v.reason.as_deref()),
            (1, Some("artifact_attempt_contradiction")),
            "{label}: edited artifact attempt with recomputed hashes must refuse: {v:?}"
        );
        let detail = v.detail.as_deref().unwrap_or("");
        assert!(
            detail.contains('2') && detail.contains('1'),
            "{label}: detail must report both values: {detail}"
        );
        assert_ne!(
            v.attempt_trace.as_ref().map(|t| t.result),
            Some(ua_verify::TraceResult::ProvenMatch),
            "{label}: contradicted bundle must never score proven-match"
        );
    }

    // 2. Edit rev 1 artifact run_id (`run-2-drill` -> `run-other`) and recompute hashes ->
    //    refused exit 1 (`artifact_attempt_contradiction`) reporting both run_ids.
    let bad_art_run = out.path().join("bad-art-run");
    copy_dir_recursive(&b1, &bad_art_run);
    let ap = bad_art_run.join("artifacts/index.json");
    let mut edited_arts: Vec<ArtifactIndexEntry> = read_json(&ap);
    edited_arts.iter_mut().find(|a| a.revision_id == 1).unwrap().run_id = Some("run-other".into());
    std::fs::write(&ap, ua_store::evidence_bundle::to_jcs_bytes(&edited_arts).unwrap()).unwrap();
    remanifest_v5(&bad_art_run);
    let v_run =
        ua_verify::verify_bundle_with_options(&bad_art_run, &ua_trust, &ua_verify::VerifyOptions::core());
    assert_eq!(
        (v_run.exit_code, v_run.reason.as_deref()),
        (1, Some("artifact_attempt_contradiction")),
        "edited artifact run_id must refuse: {v_run:?}"
    );
    let d_run = v_run.detail.as_deref().unwrap_or("");
    assert!(d_run.contains("run-other") && d_run.contains(run_id), "must report both run_ids: {d_run}");

    // 3. Edit pre-resume approval 2 receipt attempt 1 -> 2, recompute receipt_id + hashes +
    //    re-sign -> refused exit 1 (`receipt_attempt_contradiction`) in Core, Extended, and
    //    `--require-proven-match`.
    let bad_rec_att = out.path().join("bad-rec-att");
    copy_dir_recursive(&b1, &bad_rec_att);
    let rp = bad_rec_att.join("approvals/2.json");
    let mut r2_edit: ApprovalReceipt = read_json(&rp);
    r2_edit.attempt = Some(2);
    r2_edit.receipt_id =
        r2_edit.compute_receipt_id_for_format(ua_store::evidence_bundle::BUNDLE_FORMAT_V5).unwrap();
    std::fs::write(&rp, ua_store::evidence_bundle::to_jcs_bytes(&r2_edit).unwrap()).unwrap();
    remanifest_v5(&bad_rec_att);
    for (label, opts) in [
        ("core", ua_verify::VerifyOptions::core()),
        ("extended", ua_verify::VerifyOptions::extended(None)),
        ("proven_match", ua_verify::VerifyOptions::extended(None).with_require_proven_match(true)),
    ] {
        let v = ua_verify::verify_bundle_with_options(&bad_rec_att, &ua_trust, &opts);
        assert_eq!(
            (v.exit_code, v.reason.as_deref()),
            (1, Some("receipt_attempt_contradiction")),
            "{label}: edited approval receipt attempt must refuse: {v:?}"
        );
        let detail = v.detail.as_deref().unwrap_or("");
        assert!(
            detail.contains('2') && detail.contains('1'),
            "{label}: detail must report both values: {detail}"
        );
    }

    // 4. Receipt vs covered artifact contradiction on `good_hub` (edit approvals/10.json
    //    attempt 1 -> 2 with recomputed receipt_id + manifest + sig) -> refused exit 1
    //    (`receipt_attempt_contradiction`) reporting both values; whereas setting attempt = None
    //    (missing on one side) is NOT a contradiction and stays valid exit 0!
    let good_cov_bad = out.path().join("good-cov-bad");
    copy_dir_recursive(&fixtures_root().join("good_hub"), &good_cov_bad);
    edit_receipt(&good_cov_bad, 10, |r| r.attempt = Some(2));
    remanifest_and_resign(&good_cov_bad, &sk, false);
    let v_cov_bad = verify_bundle_dir(&good_cov_bad, &trust).unwrap();
    assert_eq!(
        (v_cov_bad.exit_code, v_cov_bad.reason.as_deref()),
        (1, Some("receipt_attempt_contradiction")),
        "receipt attempt contradicting covered artifact must refuse: {v_cov_bad:?}"
    );
    let good_cov_none = out.path().join("good-cov-none");
    copy_dir_recursive(&fixtures_root().join("good_hub"), &good_cov_none);
    edit_receipt(&good_cov_none, 10, |r| r.attempt = None);
    remanifest_and_resign(&good_cov_none, &sk, false);
    let v_cov_none = verify_bundle_dir(&good_cov_none, &trust).unwrap();
    assert!(
        v_cov_none.ok,
        "missing attempt on receipt must not be treated as a contradiction: {v_cov_none:?}"
    );
}

/// `#3475` B1 regression: an unbound revision (interactive session, no run_id
/// on `agent.deliverable.revised` or `deliverable_revisions`) on a task that
/// already had `run-a`, later merged under `run-b` (via `agent.git.merged` or
/// `agent.github.pr_merged`), must NOT export the fallback guess `run-a` next
/// to `recorded_run_id = run-b` and must verify with exit 0 in Core/Extended
/// and exit 2 (`proven_match_required`, never tamper exit 1) under
/// `--require-proven-match` — including from a pre-fix frozen checkpoint.
#[test]
fn unbound_revision_merged_by_later_run_is_not_refused_as_tampered() {
    use ua_store::evidence_bundle::BundleExportFormat;
    use ua_store::evidence_bundle::snapshot::{SnapshotRunFacts, snapshot_capture};

    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let ua_trust = ua_verify::Trust {
        anchor: Some(ua_verify::TrustKey { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() }),
        ..ua_verify::Trust::default()
    };

    for (label, merge_channel) in
        [("git_merged", "agent.git.merged"), ("github_pr_merged", "agent.github.pr_merged")]
    {
        let (_d, db) = open_test_db();
        let sha = "a".repeat(40);
        let cp_fresh = format!("cp-b1-{label}-fresh");
        let cp_prefix = format!("cp-b1-{label}-prefix");

        db.write(|tx| {
            key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
            let (pol_doc, pol_sha) = policy_doc(1);
            tx.execute(
                "INSERT INTO config_revisions (kind, revision, action, actor, document, document_sha256, raw_sha256, created_at) \
                 VALUES ('policy', 1, 'commit', 'operator', ?1, ?2, ?2, '2026-11-20T00:00:01Z')",
                params![pol_doc, pol_sha],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.config.revision",
                    json!({
                        "schema": 1, "kind": "policy", "revision": 1, "action": "commit",
                        "document_sha256": pol_sha, "raw_sha256": pol_sha, "approval_id": null, "diff": ""
                    }),
                )
                .by("operator"),
            )?;

            tx.execute(
                "INSERT INTO tasks (id, org_id, title, created_at) VALUES (1, 'default', 'b1 repro', '2026-11-20T00:00:30Z')",
                [],
            )?;
            // Run A existed on the task before the interactive revision was recorded.
            tx.execute(
                "INSERT INTO dispatch_runs (run_id, task_id, attempt, created_at) \
                 VALUES ('run-a', 1, 1, '2026-11-20T00:01:00Z')",
                [],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.dispatch.transition",
                    json!({
                        "org_id": "default",
                        "actor_label": "builder-1",
                        "task_id": 1,
                        "run_id": "run-a",
                        "agent_label": "builder-1",
                        "state": "running",
                        "run_state": "running",
                        "attempt": 1,
                        "fence": 1,
                        "retry_count": 0,
                        "timestamp": "2026-11-20T00:01:00Z"
                    }),
                )
                .by("builder-1"),
            )?;

            // Interactive revision recorded with NO run binding.
            tx.execute(
                "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
                 VALUES (1, 'default', 1, 'commit', 'Interactive commit', 'operator', '2026-11-20T00:02:00Z')",
                [],
            )?;
            tx.execute(
                "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
                 VALUES (1, 'default', 1, 1, ?1, 'operator', '2026-11-20T00:02:00Z')",
                params![sha],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.deliverable.revised",
                    json!({
                        "org_id": "default",
                        "deliverable_id": 1,
                        "rev_no": 1,
                        "revision_id": 1,
                        "task_id": 1,
                        "kind": "commit",
                        "identity": sha
                    }),
                )
                .by("operator"),
            )?;

            // Run B is dispatched later and merges that commit under live_run.
            tx.execute(
                "INSERT INTO dispatch_runs (run_id, task_id, attempt, created_at) \
                 VALUES ('run-b', 1, 1, '2026-11-20T00:03:00Z')",
                [],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.dispatch.transition",
                    json!({
                        "org_id": "default",
                        "actor_label": "builder-1",
                        "task_id": 1,
                        "run_id": "run-b",
                        "agent_label": "builder-1",
                        "state": "running",
                        "run_state": "running",
                        "attempt": 1,
                        "fence": 1,
                        "retry_count": 0,
                        "timestamp": "2026-11-20T00:03:00Z"
                    }),
                )
                .by("builder-1"),
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    merge_channel,
                    json!({
                        "task_id": 1,
                        "head": sha,
                        "run_id": "run-b",
                        "attempt": 1,
                        "fence": 1,
                        "binding_origin": "live_run"
                    }),
                )
                .by("builder-1"),
            )?;

            write_hub_cp_at_head(tx, &cp_fresh, &sk, FIXTURE_KEY_ID)?;
            snapshot_checkpoint(tx, &cp_fresh, "2026-11-20T00:05:00Z")?;

            // Also build a pre-fix frozen snapshot carrying fallback `run-a` attempt 1.
            write_hub_cp_at_head(tx, &cp_prefix, &sk, FIXTURE_KEY_ID)?;
            let cp = ua_store::evidence::checkpoint_get(tx, &cp_prefix)?.unwrap();
            let mut snap = snapshot_capture(tx, &cp)?;
            snap.artifact_runs
                .insert(1, SnapshotRunFacts { run_id: Some("run-a".into()), attempt: Some(1) });
            tx.execute(
                "INSERT INTO evidence_export_snapshot (checkpoint_id, snapshot, created_at) VALUES (?1, ?2, ?3)",
                params![
                    cp_prefix,
                    String::from_utf8(to_canonical_bytes(&snap).unwrap()).unwrap(),
                    "2026-11-20T00:05:00Z"
                ],
            )?;
            // Delete dispatch_runs + tasks so both fresh and pre-fix exports prove no live-table read.
            tx.execute("DELETE FROM dispatch_runs", [])?;
            tx.execute("DELETE FROM tasks", [])?;
            Ok(())
        })
        .unwrap();

        for (cp_label, cp_id) in [("fresh", cp_fresh.as_str()), ("prefix", cp_prefix.as_str())] {
            let out = tempdir().unwrap();
            let mut opts = export_opts(cp_id);
            opts.format = BundleExportFormat::V5;
            db.read(|c| export_bundle(c, out.path(), &opts)).unwrap();
            sign_v4_bundle_dir(out.path(), FIXTURE_KEY_SEED);

            let arts: Vec<ArtifactIndexEntry> = read_json(&out.path().join("artifacts/index.json"));
            assert_eq!(arts.len(), 1, "{label}/{cp_label}");

            let v_core = ua_verify::verify_bundle_with_options(
                out.path(),
                &ua_trust,
                &ua_verify::VerifyOptions::core(),
            );
            assert!(v_core.ok, "{label}/{cp_label} core must pass exit 0 (art={:?}): {v_core:?}", arts[0]);

            assert_eq!(
                (arts[0].run_id.as_deref(), arts[0].attempt),
                (None, None),
                "{label}/{cp_label}: fallback guess run-a must yield to recorded merge run-b: {:?}",
                arts[0]
            );
            assert_eq!(
                (arts[0].recorded_run_id.as_deref(), arts[0].recorded_attempt),
                (Some("run-b"), Some(1)),
                "{label}/{cp_label}: recorded merge binding must stay intact"
            );

            let v_ext = ua_verify::verify_bundle_with_options(
                out.path(),
                &ua_trust,
                &ua_verify::VerifyOptions::extended(None),
            );
            assert!(v_ext.ok, "{label}/{cp_label} extended must pass exit 0: {v_ext:?}");

            let v_pm = ua_verify::verify_bundle_with_options(
                out.path(),
                &ua_trust,
                &ua_verify::VerifyOptions::extended(None).with_require_proven_match(true),
            );
            assert_eq!(
                (v_pm.exit_code, v_pm.reason.as_deref()),
                (2, Some("proven_match_required")),
                "{label}/{cp_label} --require-proven-match must be exit 2 (not tamper exit 1): {v_pm:?}"
            );
        }
    }
}

/// `#3475` R4 regression: exporter (`export.rs`) and verifier (`verify.rs` check 1b +
/// `attempt_trace.rs`) align on ALL clear in-window hash-verified
/// `agent.deliverable.revised` events:
/// 1. Disagreeing duplicate `agent.deliverable.revised` events (attempt 1 and attempt 2)
///    export `(None, None)` (R2/R4 fail-closed) and verify exit 0 in Core & Extended,
///    while forging `attempt: 1` OR `attempt: 2` on `artifacts/index.json` refuses exit 1
///    `artifact_attempt_contradiction` (proving check 1b + `attempt_trace` inspect all
///    revised events, not only the first).
/// 2. Windowed/incremental export (`from_seq` after rev 3's single revised event, with
///    release_cancelled inside window 2) respects window bounds and verifies exit 0 in Core & Extended.
/// 3. Redacted `agent.deliverable.revised` event (containing a secret token) does not
///    leak its redacted attempt binding into `artifacts/index.json` and verifies cleanly.
#[test]
fn r4_windowed_redacted_and_duplicate_revised_event_parity() {
    use ua_store::evidence_bundle::{BundleExportFormat, to_jcs_bytes};

    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let ua_trust = ua_verify::Trust {
        anchor: Some(ua_verify::TrustKey { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() }),
        ..ua_verify::Trust::default()
    };
    let (_d, db) = open_test_db();
    let sha1 = "b".repeat(40);
    let sha2 = "c".repeat(40);
    let sha3 = "f".repeat(40);
    let cp_full = "cp-r4-full";
    let cp_win = "cp-r4-win";
    let mut win_start_seq = 0i64;
    let mut win_prev_hash = String::new();

    db.write(|tx| {
        key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
        let (pol_doc, pol_sha) = policy_doc(1);
        tx.execute(
            "INSERT INTO config_revisions (kind, revision, action, actor, document, document_sha256, raw_sha256, created_at) \
             VALUES ('policy', 1, 'commit', 'operator', ?1, ?2, ?2, '2026-11-20T00:00:01Z')",
            params![pol_doc, pol_sha],
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.config.revision",
                json!({
                    "schema": 1, "kind": "policy", "revision": 1, "action": "commit",
                    "document_sha256": pol_sha, "raw_sha256": pol_sha, "approval_id": null, "diff": ""
                }),
            )
            .by("operator"),
        )?;

        tx.execute(
            "INSERT INTO tasks (id, org_id, title, created_at) VALUES (1, 'default', 'R4 task 1', '2026-11-20T00:01:00Z')",
            [],
        )?;
        tx.execute(
            "INSERT INTO dispatch_runs (run_id, task_id, attempt, created_at) VALUES ('run-r4', 1, 2, '2026-11-20T00:01:00Z')",
            [],
        )?;
        tx.execute(
            "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
             VALUES (1, 'default', 1, 'commit', 'Dup rev deliverable', 'builder-1', '2026-11-20T00:01:30Z')",
            [],
        )?;
        tx.execute(
            "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
             VALUES (1, 'default', 1, 1, ?1, 'builder-1', '2026-11-20T00:01:30Z')",
            params![sha1],
        )?;
        // Two disagreeing revised events for revision_id=1: attempt 1 and attempt 2.
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.deliverable.revised",
                json!({
                    "org_id": "default", "deliverable_id": 1, "task_id": 1, "revision_id": 1,
                    "rev_no": 1, "kind": "commit", "identity": sha1,
                    "run_id": "run-r4", "attempt": 1, "fence": 1, "binding_origin": "live_run"
                }),
            )
            .by("builder-1"),
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.deliverable.revised",
                json!({
                    "org_id": "default", "deliverable_id": 1, "task_id": 1, "revision_id": 1,
                    "rev_no": 1, "kind": "commit", "identity": sha1,
                    "run_id": "run-r4", "attempt": 2, "fence": 2, "binding_origin": "live_run"
                }),
            )
            .by("builder-1"),
        )?;

        // Revision 3: single clean revised event (attempt 1) before the window boundary.
        tx.execute(
            "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
             VALUES (3, 'default', 1, 2, ?1, 'builder-1', '2026-11-20T00:01:40Z')",
            params![sha3],
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.deliverable.revised",
                json!({
                    "org_id": "default", "deliverable_id": 1, "task_id": 1, "revision_id": 3,
                    "rev_no": 2, "kind": "commit", "identity": sha3,
                    "run_id": "run-r4", "attempt": 1, "fence": 1, "binding_origin": "live_run"
                }),
            )
            .by("builder-1"),
        )?;

        // Window boundary sits after rev 1 and rev 3's revised events.
        (win_start_seq, win_prev_hash) = tx.query_row(
            "SELECT seq, entry_hash FROM event_log ORDER BY seq DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;

        // Window 2: a release event referencing rev 3 + a revision (rev 2) whose
        // revised event contains a secret token and is therefore redacted in the bundle.
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.deliverable.release_cancelled",
                json!({ "org_id": "default", "deliverable_id": 1, "revision_id": 3, "reason": "window-marker" }),
            )
            .by("operator"),
        )?;

        tx.execute(
            "INSERT INTO tasks (id, org_id, title, created_at) VALUES (2, 'default', 'R4 task 2', '2026-11-20T00:03:00Z')",
            [],
        )?;
        tx.execute(
            "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
             VALUES (2, 'default', 2, 'commit', 'Redacted rev deliverable', 'builder-1', '2026-11-20T00:03:00Z')",
            [],
        )?;
        tx.execute(
            "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
             VALUES (2, 'default', 2, 1, ?1, 'builder-1', '2026-11-20T00:03:00Z')",
            params![sha2],
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.deliverable.revised",
                json!({
                    "org_id": "default", "deliverable_id": 2, "task_id": 2, "revision_id": 2,
                    "rev_no": 1, "kind": "commit", "identity": sha2,
                    "run_id": "run-secret", "attempt": 1,
                    "note": "leaked ghp_0123456789abcdef0123456789abcdef0123"
                }),
            )
            .by("builder-1"),
        )?;

        write_hub_cp_at_head(tx, cp_full, &sk, FIXTURE_KEY_ID)?;
        snapshot_checkpoint(tx, cp_full, "2026-11-20T00:04:00Z")?;
        write_hub_cp_at_head(tx, cp_win, &sk, FIXTURE_KEY_ID)?;
        // Simulate a frozen snapshot for `cp_win` that had no run for rev 2 so we prove
        // export does not pull `run-secret` out of the redacted revised event.
        let cp = ua_store::evidence::checkpoint_get(tx, cp_win)?.unwrap();
        let mut snap = ua_store::evidence_bundle::snapshot::snapshot_capture(tx, &cp)?;
        snap.artifact_runs.remove(&2);
        tx.execute(
            "INSERT INTO evidence_export_snapshot (checkpoint_id, snapshot, created_at) VALUES (?1, ?2, ?3)",
            params![
                cp_win,
                String::from_utf8(to_canonical_bytes(&snap).unwrap()).unwrap(),
                "2026-11-20T00:04:00Z"
            ],
        )?;
        Ok(())
    })
    .unwrap();

    // 1. Full export: disagreeing duplicate revised events export (None, None) and
    //    verify cleanly; forging EITHER attempt 1 OR attempt 2 on rev 1 refuses exit 1.
    let out = tempdir().unwrap();
    let b_full = out.path().join("full");
    let mut opts_full = export_opts(cp_full);
    opts_full.format = BundleExportFormat::V5;
    db.read(|c| export_bundle(c, &b_full, &opts_full)).unwrap();
    sign_v4_bundle_dir(&b_full, FIXTURE_KEY_SEED);

    let full_arts: Vec<ArtifactIndexEntry> = read_json(&b_full.join("artifacts/index.json"));
    let fa1 = full_arts.iter().find(|a| a.revision_id == 1).unwrap();
    assert_eq!(
        (fa1.run_id.as_deref(), fa1.attempt),
        (None, None),
        "disagreeing duplicate revised events must export both null"
    );
    let v_full_core =
        ua_verify::verify_bundle_with_options(&b_full, &ua_trust, &ua_verify::VerifyOptions::core());
    assert!(
        v_full_core.ok,
        "disagreeing duplicate revised events + redacted rev 2 must pass Core: {v_full_core:?}"
    );
    let v_full_ext =
        ua_verify::verify_bundle_with_options(&b_full, &ua_trust, &ua_verify::VerifyOptions::extended(None));
    assert!(
        v_full_ext.ok,
        "disagreeing duplicate revised events + redacted rev 2 must pass Extended: {v_full_ext:?}"
    );
    assert!(v_full_ext.redacted_events >= 1, "secret-bearing revised event must be redacted");

    // Forging rev 1 to attempt 1 (contradicts 2nd revised event) OR attempt 2 (contradicts
    // 1st revised event) MUST refuse exit 1 `artifact_attempt_contradiction`.
    for forged_att in [1i64, 2] {
        let dir = out.path().join(format!("dup-forged-{forged_att}"));
        copy_dir_recursive(&b_full, &dir);
        let ap = dir.join("artifacts/index.json");
        let mut arts: Vec<ArtifactIndexEntry> = read_json(&ap);
        let e = arts.iter_mut().find(|a| a.revision_id == 1).unwrap();
        e.run_id = Some("run-r4".into());
        e.attempt = Some(forged_att);
        std::fs::write(&ap, to_jcs_bytes(&arts).unwrap()).unwrap();
        let mp = dir.join("manifest.json");
        let mut m: BundleManifest = read_json(&mp);
        for (rel, digest) in m.files.iter_mut() {
            *digest = sha256_hex(&std::fs::read(dir.join(rel)).unwrap());
        }
        m.digest = m.recompute_digest().unwrap();
        std::fs::write(&mp, to_jcs_bytes(&m).unwrap()).unwrap();
        sign_v4_bundle_dir(&dir, FIXTURE_KEY_SEED);
        let v = ua_verify::verify_bundle_with_options(&dir, &ua_trust, &ua_verify::VerifyOptions::core());
        assert_eq!(
            (v.exit_code, v.reason.as_deref()),
            (1, Some("artifact_attempt_contradiction")),
            "forged attempt {forged_att} must contradict the other revised event: {v:?}"
        );
    }

    // 2. Windowed export (`from_seq = Some(win_start_seq)`): rev 3 enters via its window-2
    //    release_cancelled event (its revised event is before the window), and rev 2's
    //    revised event is redacted so `run-secret` must NOT leak into `artifacts/index.json`.
    let b_win = out.path().join("win");
    let mut opts_win = export_opts(cp_win);
    opts_win.format = BundleExportFormat::V5;
    opts_win.from_seq = Some(win_start_seq);
    db.read(|c| export_bundle(c, &b_win, &opts_win)).unwrap();
    sign_v4_bundle_dir(&b_win, FIXTURE_KEY_SEED);

    let win_arts: Vec<ArtifactIndexEntry> = read_json(&b_win.join("artifacts/index.json"));
    let wa3 = win_arts.iter().find(|a| a.revision_id == 3).unwrap();
    let wa2 = win_arts.iter().find(|a| a.revision_id == 2).unwrap();
    assert_eq!((wa3.run_id.as_deref(), wa3.attempt), (Some("run-r4"), Some(1)));
    assert_eq!(
        (wa2.run_id.as_deref(), wa2.attempt),
        (None, None),
        "exporter must not leak run_id/attempt from a redacted revised event"
    );
    let win_trust = ua_verify::Trust {
        anchor: Some(ua_verify::TrustKey { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() }),
        pinned_hub: Some(ua_verify::PinnedHub { seq: win_start_seq, hash: win_prev_hash }),
        ..ua_verify::Trust::default()
    };
    let v_win_core =
        ua_verify::verify_bundle_with_options(&b_win, &win_trust, &ua_verify::VerifyOptions::core());
    assert!(v_win_core.ok, "windowed + redacted bundle must pass Core: {v_win_core:?}");
    let v_win_ext =
        ua_verify::verify_bundle_with_options(&b_win, &win_trust, &ua_verify::VerifyOptions::extended(None));
    assert!(v_win_ext.ok, "windowed + redacted bundle must pass Extended: {v_win_ext:?}");
}

/// `#3475` R2 regression (Option 1 ruling `#1664`): a contradicted pair (revised event
/// attempt 1 vs stored column attempt 2 with agreeing run_id) and a half-recorded pair
/// (run_id present without attempt) both export `(None, None)` to satisfy `extended.rs:2968`
/// / `ADV7-2`, verifying exit 0 in Core and Extended and exit 2 under `--require-proven-match`.
#[test]
fn r2_contradicted_and_half_recorded_artifact_pairs_export_both_null() {
    use ua_store::evidence_bundle::BundleExportFormat;

    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let ua_trust = ua_verify::Trust {
        anchor: Some(ua_verify::TrustKey { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() }),
        ..ua_verify::Trust::default()
    };
    let (_d, db) = open_test_db();
    let sha1 = "1".repeat(40);
    let sha2 = "2".repeat(40);
    let cp_id = "cp-r2-pairs";

    db.write(|tx| {
        tx.execute_batch(
            "ALTER TABLE deliverable_revisions ADD COLUMN run_id TEXT;
             ALTER TABLE deliverable_revisions ADD COLUMN attempt INTEGER;",
        )?;
        key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
        let (pol_doc, pol_sha) = policy_doc(1);
        tx.execute(
            "INSERT INTO config_revisions (kind, revision, action, actor, document, document_sha256, raw_sha256, created_at) \
             VALUES ('policy', 1, 'commit', 'operator', ?1, ?2, ?2, '2026-11-20T00:00:01Z')",
            params![pol_doc, pol_sha],
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.config.revision",
                json!({
                    "schema": 1, "kind": "policy", "revision": 1, "action": "commit",
                    "document_sha256": pol_sha, "raw_sha256": pol_sha, "approval_id": null, "diff": ""
                }),
            )
            .by("operator"),
        )?;

        tx.execute(
            "INSERT INTO tasks (id, org_id, title, created_at) VALUES (1, 'default', 'R2 task', '2026-11-20T00:01:00Z')",
            [],
        )?;
        tx.execute(
            "INSERT INTO dispatch_runs (run_id, task_id, attempt, created_at) VALUES ('run-r2', 1, 2, '2026-11-20T00:01:00Z')",
            [],
        )?;
        tx.execute(
            "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
             VALUES (1, 'default', 1, 'commit', 'R2 deliverable', 'builder-1', '2026-11-20T00:01:30Z')",
            [],
        )?;
        // Rev 1: contradicted pair (revised event attempt=1 vs stored column attempt=2, agreeing run_id).
        tx.execute(
            "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at, run_id, attempt) \
             VALUES (1, 'default', 1, 1, ?1, 'builder-1', '2026-11-20T00:01:30Z', 'run-r2', 2)",
            params![sha1],
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.deliverable.revised",
                json!({
                    "org_id": "default", "deliverable_id": 1, "task_id": 1, "revision_id": 1,
                    "rev_no": 1, "kind": "commit", "identity": sha1,
                    "run_id": "run-r2", "attempt": 1
                }),
            )
            .by("builder-1"),
        )?;
        // Rev 2: half-recorded pair (run_id present without attempt).
        tx.execute(
            "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at, run_id, attempt) \
             VALUES (2, 'default', 1, 2, ?1, 'builder-1', '2026-11-20T00:02:00Z', 'run-r2', NULL)",
            params![sha2],
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.deliverable.revised",
                json!({
                    "org_id": "default", "deliverable_id": 1, "task_id": 1, "revision_id": 2,
                    "rev_no": 2, "kind": "commit", "identity": sha2,
                    "run_id": "run-r2"
                }),
            )
            .by("builder-1"),
        )?;

        write_hub_cp_at_head(tx, cp_id, &sk, FIXTURE_KEY_ID)?;
        snapshot_checkpoint(tx, cp_id, "2026-11-20T00:03:00Z")?;
        Ok(())
    })
    .unwrap();

    let out = tempdir().unwrap();
    let dir = out.path().join("r2");
    let mut opts = export_opts(cp_id);
    opts.format = BundleExportFormat::V5;
    db.read(|c| export_bundle(c, &dir, &opts)).unwrap();
    sign_v4_bundle_dir(&dir, FIXTURE_KEY_SEED);

    let arts: Vec<ArtifactIndexEntry> = read_json(&dir.join("artifacts/index.json"));
    let a1 = arts.iter().find(|a| a.revision_id == 1).unwrap();
    let a2 = arts.iter().find(|a| a.revision_id == 2).unwrap();
    assert_eq!(
        (a1.run_id.as_deref(), a1.attempt),
        (None, None),
        "contradicted attempt pair must export both null"
    );
    assert_eq!((a2.run_id.as_deref(), a2.attempt), (None, None), "half-recorded pair must export both null");

    let v_core = ua_verify::verify_bundle_with_options(&dir, &ua_trust, &ua_verify::VerifyOptions::core());
    assert!(v_core.ok, "R2 bundle must pass Core exit 0: {v_core:?}");
    let v_ext =
        ua_verify::verify_bundle_with_options(&dir, &ua_trust, &ua_verify::VerifyOptions::extended(None));
    assert!(v_ext.ok, "R2 bundle must pass Extended exit 0: {v_ext:?}");
    let v_pm = ua_verify::verify_bundle_with_options(
        &dir,
        &ua_trust,
        &ua_verify::VerifyOptions::extended(None).with_require_proven_match(true),
    );
    assert_eq!(
        (v_pm.exit_code, v_pm.reason.as_deref()),
        (2, Some("proven_match_required")),
        "R2 bundle under --require-proven-match must be exit 2 (not broken_artifact_trace or tamper): {v_pm:?}"
    );
}

/// `#3475` R5 regression: `check_attempt_contradictions` checks 2b and 3 must not
/// falsely refuse when:
/// 1. An earlier approval is cited by `agent.dispatch.transition` events at different
///    attempts (transitions disagree among themselves), while check 2a still refuses
///    a receipt that disagrees with its own `agent.approval.resolved` payload;
/// 2. A multi-cover approval receipt covers artifacts from different attempts
///    (covered artifacts disagree among themselves).
#[test]
fn r5_multi_attempt_transitions_and_multi_cover_receipts_do_not_falsely_refuse() {
    use ua_store::evidence_bundle::{BUNDLE_FORMAT_V5, BundleExportFormat, to_jcs_bytes};

    let (sk, pk) = signing_key(FIXTURE_KEY_SEED);
    let ua_trust = ua_verify::Trust {
        anchor: Some(ua_verify::TrustKey { key_id: FIXTURE_KEY_ID.into(), public_key: pk.clone() }),
        ..ua_verify::Trust::default()
    };
    let (_d, db) = open_test_db();
    let sha1 = "d".repeat(40);
    let sha2 = "e".repeat(40);
    let cp_id = "cp-r5";

    db.write(|tx| {
        key_add(tx, FIXTURE_KEY_ID, &pk, "2026-11-20T00:00:00Z", None)?;
        let (pol_doc, pol_sha) = policy_doc(1);
        tx.execute(
            "INSERT INTO config_revisions (kind, revision, action, actor, document, document_sha256, raw_sha256, created_at) \
             VALUES ('policy', 1, 'commit', 'operator', ?1, ?2, ?2, '2026-11-20T00:00:01Z')",
            params![pol_doc, pol_sha],
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.config.revision",
                json!({
                    "schema": 1, "kind": "policy", "revision": 1, "action": "commit",
                    "document_sha256": pol_sha, "raw_sha256": pol_sha, "approval_id": null, "diff": ""
                }),
            )
            .by("operator"),
        )?;

        tx.execute(
            "INSERT INTO tasks (id, org_id, title, created_at) VALUES (1, 'default', 'R5 task', '2026-11-20T00:01:00Z')",
            [],
        )?;
        tx.execute(
            "INSERT INTO dispatch_runs (run_id, task_id, attempt, created_at) VALUES ('run-r5', 1, 2, '2026-11-20T00:01:00Z')",
            [],
        )?;
        tx.execute(
            "INSERT INTO deliverables (id, org_id, task_id, kind, title, created_by, created_at) \
             VALUES (1, 'default', 1, 'commit', 'R5 deliverable', 'builder-1', '2026-11-20T00:01:30Z')",
            [],
        )?;
        tx.execute(
            "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
             VALUES (1, 'default', 1, 1, ?1, 'builder-1', '2026-11-20T00:01:30Z')",
            params![sha1],
        )?;
        tx.execute(
            "INSERT INTO deliverable_revisions (id, org_id, deliverable_id, rev_no, identity, producer, recorded_at) \
             VALUES (2, 'default', 1, 2, ?1, 'builder-1', '2026-11-20T00:02:30Z')",
            params![sha2],
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.deliverable.revised",
                json!({
                    "org_id": "default", "deliverable_id": 1, "task_id": 1, "revision_id": 1,
                    "rev_no": 1, "kind": "commit", "identity": sha1,
                    "run_id": "run-r5", "attempt": 1, "fence": 1, "binding_origin": "live_run"
                }),
            )
            .by("builder-1"),
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.deliverable.revised",
                json!({
                    "org_id": "default", "deliverable_id": 1, "task_id": 1, "revision_id": 2,
                    "rev_no": 2, "kind": "commit", "identity": sha2,
                    "run_id": "run-r5-b", "attempt": 2, "fence": 2, "binding_origin": "live_run"
                }),
            )
            .by("builder-1"),
        )?;

        // Approval 10: cited by BOTH attempt 1 and attempt 2 dispatch transitions.
        let p10 = ua_core::canonical::to_string(&json!({ "task_id": 1, "run_id": "run-r5" }));
        let d10 = sha256_hex(p10.as_bytes());
        tx.execute(
            "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, \
             resolved_transport, created_at, updated_at, resolved_at, run_id) \
             VALUES (10, 'default', 'dispatch_task', ?1, 'builder-1', 'consumed', 'operator', 'ui', \
             '2026-11-20T00:01:00Z', '2026-11-20T00:01:10Z', '2026-11-20T00:01:10Z', 'run-r5')",
            params![p10],
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.approval.requested",
                json!({
                    "approval_id": 10, "tool": "dispatch_task", "requested_by": "builder-1",
                    "requested_by_kind": "agent", "requested_by_id": "a-1", "payload_sha256": d10
                }),
            )
            .by("builder-1"),
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.approval.resolved",
                json!({
                    "approval_id": 10, "tool": "dispatch_task", "decision": "approve",
                    "resolved_by": "operator", "resolved_by_kind": "user", "resolved_by_id": "u-1",
                    "resolver_is_requester": false, "transport": "ui", "payload_sha256": d10,
                    "expires_at": "2026-11-21T00:01:10Z"
                }),
            )
            .by("operator"),
        )?;
        // Transition 1 (attempt 1) and Transition 2 (attempt 2) both cite approval 10.
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.dispatch.transition",
                json!({
                    "org_id": "default", "actor_label": "builder-1", "run_id": "run-r5", "task_id": 1,
                    "agent_label": "builder-1", "state": "claimed", "run_state": "claimed",
                    "fence": 1, "attempt": 1, "retry_count": 0, "approval_id": 10,
                    "timestamp": "2026-11-20T00:01:15Z"
                }),
            )
            .by("builder-1"),
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.dispatch.transition",
                json!({
                    "org_id": "default", "actor_label": "builder-1", "run_id": "run-r5", "task_id": 1,
                    "agent_label": "builder-1", "state": "resumed", "run_state": "claimed",
                    "fence": 2, "attempt": 2, "retry_count": 1, "approval_id": 10,
                    "timestamp": "2026-11-20T00:02:15Z"
                }),
            )
            .by("builder-1"),
        )?;

        // Approval 12: single-attempt transition (attempt 1 only) — editing its receipt
        // to attempt 2 MUST still refuse exit 1 (`receipt_attempt_contradiction`).
        let p12 = ua_core::canonical::to_string(&json!({ "task_id": 1, "run_id": "run-r5", "single": true }));
        let d12 = sha256_hex(p12.as_bytes());
        tx.execute(
            "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, \
             resolved_transport, created_at, updated_at, resolved_at, run_id) \
             VALUES (12, 'default', 'dispatch_task', ?1, 'builder-1', 'consumed', 'operator', 'ui', \
             '2026-11-20T00:01:02Z', '2026-11-20T00:01:12Z', '2026-11-20T00:01:12Z', 'run-r5')",
            params![p12],
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.approval.requested",
                json!({
                    "approval_id": 12, "tool": "dispatch_task", "requested_by": "builder-1",
                    "requested_by_kind": "agent", "requested_by_id": "a-1", "payload_sha256": d12
                }),
            )
            .by("builder-1"),
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.approval.resolved",
                json!({
                    "approval_id": 12, "tool": "dispatch_task", "decision": "approve",
                    "resolved_by": "operator", "resolved_by_kind": "user", "resolved_by_id": "u-1",
                    "resolver_is_requester": false, "transport": "ui", "payload_sha256": d12,
                    "expires_at": "2026-11-21T00:01:12Z"
                }),
            )
            .by("operator"),
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.dispatch.transition",
                json!({
                    "org_id": "default", "actor_label": "builder-1", "run_id": "run-r5", "task_id": 1,
                    "agent_label": "builder-1", "state": "claimed", "run_state": "claimed",
                    "fence": 1, "attempt": 1, "retry_count": 0, "approval_id": 12,
                    "timestamp": "2026-11-20T00:01:16Z"
                }),
            )
            .by("builder-1"),
        )?;

        // Approval 13: cited by two different `(run_id, attempt)` transitions:
        // `(run-r5, 1)` and `(run-r5-b, 2)`. A receipt with `(run-r5, 1)` passes,
        // while a cross-pair splice `(run-r5, 2)` or fabricated `(run-r5, 5)` refuses.
        let p13 = ua_core::canonical::to_string(&json!({ "task_id": 1, "run_id": "run-r5", "pair": true }));
        let d13 = sha256_hex(p13.as_bytes());
        tx.execute(
            "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, \
             resolved_transport, created_at, updated_at, resolved_at, run_id) \
             VALUES (13, 'default', 'dispatch_task', ?1, 'builder-1', 'consumed', 'operator', 'ui', \
             '2026-11-20T00:01:03Z', '2026-11-20T00:01:13Z', '2026-11-20T00:01:13Z', 'run-r5')",
            params![p13],
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.approval.requested",
                json!({
                    "approval_id": 13, "tool": "dispatch_task", "requested_by": "builder-1",
                    "requested_by_kind": "agent", "requested_by_id": "a-1", "payload_sha256": d13
                }),
            )
            .by("builder-1"),
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.approval.resolved",
                json!({
                    "approval_id": 13, "tool": "dispatch_task", "decision": "approve",
                    "resolved_by": "operator", "resolved_by_kind": "user", "resolved_by_id": "u-1",
                    "resolver_is_requester": false, "transport": "ui", "payload_sha256": d13,
                    "expires_at": "2026-11-21T00:01:13Z"
                }),
            )
            .by("operator"),
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.dispatch.transition",
                json!({
                    "org_id": "default", "actor_label": "builder-1", "run_id": "run-r5", "task_id": 1,
                    "agent_label": "builder-1", "state": "claimed", "run_state": "claimed",
                    "fence": 1, "attempt": 1, "retry_count": 0, "approval_id": 13,
                    "timestamp": "2026-11-20T00:01:17Z"
                }),
            )
            .by("builder-1"),
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.dispatch.transition",
                json!({
                    "org_id": "default", "actor_label": "builder-1", "run_id": "run-r5-b", "task_id": 1,
                    "agent_label": "builder-1", "state": "resumed", "run_state": "claimed",
                    "fence": 2, "attempt": 2, "retry_count": 1, "approval_id": 13,
                    "timestamp": "2026-11-20T00:02:17Z"
                }),
            )
            .by("builder-1"),
        )?;

        // Approval 11: releases BOTH rev 1 (`run-r5`, attempt 1) and rev 2 (`run-r5-b`, attempt 2) -> multi-cover.
        let p11 = ua_core::canonical::to_string(&json!({ "deliverable_id": 1, "revisions": [1, 2] }));
        let d11 = sha256_hex(p11.as_bytes());
        tx.execute(
            "INSERT INTO approvals (id, org_id, tool, payload, requested_by, status, resolved_by, \
             resolved_transport, created_at, updated_at, resolved_at, run_id) \
             VALUES (11, 'default', 'deliverable_release', ?1, 'builder-1', 'consumed', 'operator', 'ui', \
             '2026-11-20T00:02:40Z', '2026-11-20T00:02:45Z', '2026-11-20T00:02:45Z', 'run-r5')",
            params![p11],
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.approval.requested",
                json!({
                    "approval_id": 11, "tool": "deliverable_release", "requested_by": "builder-1",
                    "requested_by_kind": "agent", "requested_by_id": "a-1", "payload_sha256": d11
                }),
            )
            .by("builder-1"),
        )?;
        ledger::append(
            tx,
            EventInput::new(
                "default",
                "agent.approval.resolved",
                json!({
                    "approval_id": 11, "tool": "deliverable_release", "decision": "approve",
                    "resolved_by": "operator", "resolved_by_kind": "user", "resolved_by_id": "u-1",
                    "resolver_is_requester": false, "transport": "ui", "payload_sha256": d11,
                    "expires_at": "2026-11-21T00:02:45Z"
                }),
            )
            .by("operator"),
        )?;
        for (rev_id, sha) in [(1i64, &sha1), (2i64, &sha2)] {
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.deliverable.released",
                    json!({
                        "task_id": 1, "deliverable_id": 1, "revision_id": rev_id,
                        "sha256": sha, "approval_id": 11, "approver": "operator"
                    }),
                )
                .by("operator"),
            )?;
        }

        write_hub_cp_at_head(tx, cp_id, &sk, FIXTURE_KEY_ID)?;
        snapshot_checkpoint(tx, cp_id, "2026-11-20T00:03:00Z")?;
        Ok(())
    })
    .unwrap();

    let out = tempdir().unwrap();
    let b1 = out.path().join("r5-base");
    let mut opts = export_opts(cp_id);
    opts.format = BundleExportFormat::V5;
    db.read(|c| export_bundle(c, &b1, &opts)).unwrap();
    sign_v4_bundle_dir(&b1, FIXTURE_KEY_SEED);

    let remanifest_v5 = |dir: &Path| {
        let mp = dir.join("manifest.json");
        let mut m: BundleManifest = read_json(&mp);
        for (rel, digest) in m.files.iter_mut() {
            let bytes = std::fs::read(dir.join(rel)).unwrap();
            *digest = sha256_hex(&bytes);
        }
        m.digest = m.recompute_digest().unwrap();
        std::fs::write(&mp, to_jcs_bytes(&m).unwrap()).unwrap();
        sign_v4_bundle_dir(dir, FIXTURE_KEY_SEED);
    };

    // 1. Honest export passes Core & Extended; approval 10 has attempt = None because
    //    transitions disagreed (attempt 1 and 2).
    let r10: ApprovalReceipt = read_json(&b1.join("approvals/10.json"));
    assert_eq!((r10.run_id.as_deref(), r10.attempt), (Some("run-r5"), None));
    let r11: ApprovalReceipt = read_json(&b1.join("approvals/11.json"));
    assert_eq!(r11.covers.len(), 2, "approval 11 must cover both rev 1 and rev 2");
    assert!(
        ua_verify::verify_bundle_with_options(&b1, &ua_trust, &ua_verify::VerifyOptions::extended(None)).ok
    );

    // 2. Setting receipt 10 to `(run-r5, 1)` (one of `{(run-r5, 1), (run-r5, 2)}`),
    //    receipt 13 to `(run-r5, 1)` (one of `{(run-r5, 1), (run-r5-b, 2)}`), and
    //    receipt 11 to `(run-r5, 1)` (covers rev 1 `(run-r5, 1)` + rev 2 `(run-r5-b, 2)`)
    //    MUST pass in both Core and Extended.
    let multi_ok = out.path().join("r5-multi-ok");
    copy_dir_recursive(&b1, &multi_ok);
    for aid in [10i64, 11, 13] {
        let rp = multi_ok.join(format!("approvals/{aid}.json"));
        let mut r: ApprovalReceipt = read_json(&rp);
        r.run_id = Some("run-r5".into());
        r.attempt = Some(1);
        r.receipt_id = r.compute_receipt_id_for_format(BUNDLE_FORMAT_V5).unwrap();
        std::fs::write(&rp, to_jcs_bytes(&r).unwrap()).unwrap();
    }
    remanifest_v5(&multi_ok);
    let v_multi_core =
        ua_verify::verify_bundle_with_options(&multi_ok, &ua_trust, &ua_verify::VerifyOptions::core());
    assert!(
        v_multi_core.ok,
        "multi-attempt transitions + multi-cover receipt matching an observed pair must pass Core: {v_multi_core:?}"
    );
    let v_multi_ext = ua_verify::verify_bundle_with_options(
        &multi_ok,
        &ua_trust,
        &ua_verify::VerifyOptions::extended(None),
    );
    assert!(
        v_multi_ext.ok,
        "multi-attempt transitions + multi-cover receipt matching an observed pair must pass Extended: {v_multi_ext:?}"
    );

    // 3. Membership + pair-compatibility refusals (Core AND Extended):
    //    - multi-attempt transitions (approval 10): fabricated attempt 5 beside {1, 2} refuses
    //    - multi-cover receipt (approval 11): fabricated attempt 5 beside {1, 2} refuses
    //    - multi-run transitions (approval 13): cross-pair splice `(run-r5, 2)` beside
    //      `{(run-r5, 1), (run-r5-b, 2)}` refuses
    //    - multi-cover receipt (approval 11): cross-pair splice `(run-r5, 2)` beside
    //      `{(run-r5, 1), (run-r5-b, 2)}` refuses
    //    - single-transition approval 12: attempt 2 beside {1} refuses
    for (case_name, aid, run_override, attempt_override) in [
        ("multi_attempt_fabricated_5", 10i64, "run-r5", 5i64),
        ("multi_cover_fabricated_5", 11, "run-r5", 5),
        ("multi_run_pair_splice", 13, "run-r5", 2),
        ("multi_cover_pair_splice", 11, "run-r5", 2),
        ("single_transition_attempt_2", 12, "run-r5", 2),
    ] {
        let dir = out.path().join(format!("r5-bad-{case_name}"));
        copy_dir_recursive(&b1, &dir);
        let rp = dir.join(format!("approvals/{aid}.json"));
        let mut r: ApprovalReceipt = read_json(&rp);
        r.run_id = Some(run_override.into());
        r.attempt = Some(attempt_override);
        r.receipt_id = r.compute_receipt_id_for_format(BUNDLE_FORMAT_V5).unwrap();
        std::fs::write(&rp, to_jcs_bytes(&r).unwrap()).unwrap();
        remanifest_v5(&dir);
        for (prof, opts) in [
            ("core", ua_verify::VerifyOptions::core()),
            ("extended", ua_verify::VerifyOptions::extended(None)),
        ] {
            let v = ua_verify::verify_bundle_with_options(&dir, &ua_trust, &opts);
            assert_eq!(
                (v.exit_code, v.reason.as_deref()),
                (1, Some("receipt_attempt_contradiction")),
                "{case_name} ({prof}) must refuse exit 1 receipt_attempt_contradiction: {v:?}"
            );
        }
    }
}
