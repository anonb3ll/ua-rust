//! Integration and static guard tests for `#3186` Slice 1: client-asserted
//! caller provenance on approvals (`docs/approvals.md` §3).

use std::collections::BTreeMap;
use std::path::Path;

use rusqlite::params;
use serde_json::{Value, json};
use ua_core::identity::Transport;
use ua_core::{
    ActorKind, Caller, CallerProvenance, Config, DEFAULT_ORG, PrincipalKind, Profile, ProvenanceSource,
    UaError,
};
use ua_store::evidence::CheckpointClass;
use ua_store::evidence_bundle::egress::ledger_row_stub_class;
use ua_store::evidence_bundle::export_schema::schema_stub_class;
use ua_store::ledger::{self, EventQuery};
use ua_tools::approvals::{self, with_caller_provenance, with_verified_session_anchor};
use ua_tools::{Hub, Registry, builtin_registry};

fn test_hub(reusable_enabled: bool) -> (Hub, Registry, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(dir.path().to_path_buf());
    cfg.enforce_auth = true;
    cfg.human_identities = vec!["operator".into()];
    cfg.approval_tools = vec!["task_add".into()];
    cfg.approval_reusable_passes_enabled = reusable_enabled;
    cfg.approval_reusable_pass_max_hours = 8.0;
    cfg.approval_reusable_pass_default_max_uses = 10;
    let hub = Hub::in_memory(cfg).unwrap();
    (hub, builtin_registry(), dir)
}

fn human_default(label: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn seed_agent(hub: &Hub, org_id: &str, label: &str, profile: Profile) -> Caller {
    let now = ua_core::time::now();
    let agent_id = ua_store::principals::mint_agent_id().as_str().to_string();
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO agents (org_id, label, agent_id, created_at, updated_at) \
                 VALUES (?1, ?2, ?3, ?4, ?4)",
                params![org_id, label, agent_id, now],
            )?;
            Ok(())
        })
        .unwrap();
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: org_id.into(),
        principal_kind: Some(PrincipalKind::Agent),
        principal_id: Some(agent_id),
        oauth: None,
    }
}

fn seed_live_session_cred(hub: &Hub, org_id: &str, agent_label: &str, cred_id: &str) -> String {
    let now = ua_core::time::now();
    let expires = "2099-01-01T00:00:00+00:00";
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO session_credentials \
                 (org_id, credential_id, token_sha256, agent_label, node, item_id, attempt, \
                  tools_json, issued_by, issued_at, idle_expires_at, expires_at, kind) \
                 VALUES (?1, ?2, ?3, ?4, 'node-1', 'item-1', 1, '[\"task_add\"]', \
                         'operator', ?5, ?6, ?6, 'node')",
                params![org_id, cred_id, format!("hash-{cred_id}"), agent_label, now, expires],
            )?;
            Ok(())
        })
        .unwrap();
    format!("cred:{cred_id}")
}

fn allow_reusable_task_add(hub: &Hub) {
    hub.db()
        .write(|tx| {
            tx.execute(
                "UPDATE orgs SET approval_reusable_pass_tools = '[\"task_add\"]' WHERE id = ?1",
                params![DEFAULT_ORG],
            )?;
            Ok(())
        })
        .unwrap();
}

fn events(hub: &Hub, channel: &str) -> Vec<Value> {
    hub.db()
        .read(|c| {
            ledger::query(c, &EventQuery { channels: Some(vec![channel.into()]), ..Default::default() })
        })
        .unwrap()
        .into_iter()
        .map(|e| e.payload)
        .collect()
}

struct RawEventRow {
    originator: Option<String>,
    episode_id: Option<String>,
    causal_parent_id: Option<String>,
    dedupe_key: Option<String>,
    payload: String,
}

fn raw_events(hub: &Hub, channel: &str) -> Vec<RawEventRow> {
    let ch = channel.to_string();
    hub.db()
        .read(move |c| {
            let mut stmt = c.prepare(
                "SELECT originator, episode_id, causal_parent_id, dedupe_key, payload \
                 FROM event_log WHERE channel = ?1 ORDER BY seq ASC",
            )?;
            let rows = stmt
                .query_map([&ch], |r| {
                    Ok(RawEventRow {
                        originator: r.get(0)?,
                        episode_id: r.get(1)?,
                        causal_parent_id: r.get(2)?,
                        dedupe_key: r.get(3)?,
                        payload: r.get(4)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .unwrap()
}

fn assert_row_exports_in_clear(channel: &str, row: &RawEventRow) {
    let envelope = [
        row.originator.as_deref(),
        row.episode_id.as_deref(),
        row.causal_parent_id.as_deref(),
        row.dedupe_key.as_deref(),
    ];
    let parsed: Value = serde_json::from_str(&row.payload).unwrap();
    for class in [CheckpointClass::Org, CheckpointClass::Hub] {
        let schema_stub = schema_stub_class(channel, &parsed, class);
        assert!(
            schema_stub.is_none(),
            "{channel} ({class:?}) schema-stubbed as {schema_stub:?}: {}",
            row.payload
        );
        let full_stub = ledger_row_stub_class(class, channel, &row.payload, &envelope);
        assert!(
            full_stub.is_none(),
            "{channel} ({class:?}) egress-stubbed as {full_stub:?}: {}",
            row.payload
        );
    }
}

fn walk_rs(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            walk_rs(&p, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

/// Static guard (`docs/approvals.md` §3.1): `current_caller_provenance` and
/// `.caller_provenance(` may appear ONLY at the approval park/consume/refuse
/// recording sites, `WriteTx` capture (`ua-store/src/db.rs`), and
/// `Registry::call` spawn forwarding (`ua-tools/src/registry.rs`). No
/// authorization, policy, profile, or pass-matching code may read provenance.
#[test]
fn provenance_getter_is_confined_to_recording_and_spawn_forwarding_sites() {
    let crates_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("crates/ directory");
    let mut files = Vec::new();
    for entry in std::fs::read_dir(crates_root).unwrap().flatten() {
        let src = entry.path().join("src");
        if src.is_dir() {
            walk_rs(&src, &mut files);
        }
    }
    files.sort();
    assert!(!files.is_empty(), "expected workspace src/*.rs files under {}", crates_root.display());

    let allowed: BTreeMap<&str, usize> = BTreeMap::from([
        ("ua-store/src/approvals.rs", 2),
        ("ua-store/src/db.rs", 2),
        ("ua-tools/src/approvals.rs", 5),
        ("ua-tools/src/registry.rs", 1),
    ]);

    let mut observed: BTreeMap<String, Vec<(usize, String)>> = BTreeMap::new();
    for file in files {
        let rel = file.strip_prefix(crates_root).unwrap().to_string_lossy().replace('\\', "/");
        let text = std::fs::read_to_string(&file).unwrap();
        for (idx, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if code.contains("current_caller_provenance") || code.contains(".caller_provenance(") {
                observed.entry(rel.clone()).or_default().push((idx + 1, line.trim().to_string()));
            }
        }
    }

    for (rel, hits) in &observed {
        let Some(&max_allowed) = allowed.get(rel.as_str()) else {
            panic!(
                "disallowed caller provenance read in {rel} (authorization/policy/handler code must never read provenance): {hits:?}"
            );
        };
        assert!(
            hits.len() <= max_allowed,
            "caller provenance reads in {rel} grew from {max_allowed} to {}: {hits:?}",
            hits.len()
        );
    }
    assert!(!observed.is_empty(), "expected recording/forwarding sites to be detected");
}

#[tokio::test]
async fn provenance_is_strictly_non_authoritative_for_one_shot_and_reusable_passes() {
    let (hub, reg, _dir) = test_hub(true);
    allow_reusable_task_add(&hub);
    let dev_a = seed_agent(&hub, DEFAULT_ORG, "dev-a", Profile::Developer);
    let dev_b = seed_agent(&hub, DEFAULT_ORG, "dev-b", Profile::Developer);
    let op = human_default("operator");

    let prov_a =
        CallerProvenance::new(ProvenanceSource::HttpHeader, "client-a", Some("1.0.0"), Some("cursor"))
            .unwrap();
    let prov_b =
        CallerProvenance::new(ProvenanceSource::McpClientInfo, "client-b", Some("9.9.9"), Some("codex"))
            .unwrap();
    let prov_c = CallerProvenance::new(ProvenanceSource::Cli, "ua-cli", Some("0.1.0"), None).unwrap();

    // 1. Park a one-shot approval with prov_a; retry with prov_b reuses the pending row
    // and must NOT overwrite stored provenance.
    let err1 = with_caller_provenance(
        Some(prov_a.clone()),
        reg.call(&hub, &dev_a, "task_add", json!({ "title": "one-shot task" })),
    )
    .await
    .unwrap_err();
    let UaError::ApprovalRequired { approval_id: id1, .. } = err1 else {
        panic!("expected pending: {err1:?}");
    };
    let err1_retry = with_caller_provenance(
        Some(prov_b.clone()),
        reg.call(&hub, &dev_a, "task_add", json!({ "title": "one-shot task" })),
    )
    .await
    .unwrap_err();
    let UaError::ApprovalRequired { approval_id: id1_retry, .. } = err1_retry else {
        panic!("expected pending retry: {err1_retry:?}");
    };
    assert_eq!(id1, id1_retry);
    let row = hub.db().read(|c| approvals::get(c, DEFAULT_ORG, id1)).unwrap();
    assert_eq!(row.caller_provenance.as_ref(), Some(&prov_a), "retry must not overwrite stored provenance");

    // Approve one-shot pass.
    reg.call(&hub, &op, "approval_resolve", json!({ "id": id1, "decision": "approve" })).await.unwrap();

    // Peer dev_b presenting IDENTICAL prov_a MUST NOT satisfy dev_a's pass.
    let peer_err = with_caller_provenance(
        Some(prov_a.clone()),
        reg.call(&hub, &dev_b, "task_add", json!({ "title": "one-shot task" })),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(peer_err, UaError::ApprovalRequired { .. }),
        "peer must not spend dev_a pass: {peer_err:?}"
    );

    // Owner dev_a presenting COMPLETELY DIFFERENT prov_b STILL spends its valid one-shot pass.
    with_caller_provenance(
        Some(prov_b.clone()),
        reg.call(&hub, &dev_a, "task_add", json!({ "title": "one-shot task" })),
    )
    .await
    .expect("mutating provenance must never break a valid one-shot pass");

    let consumed = events(&hub, "agent.approval.consumed");
    assert_eq!(consumed.len(), 1);
    assert_eq!(consumed[0]["provenance_source"], "mcp_client_info");
    assert_eq!(consumed[0]["client_name"], "client-b");
    assert_eq!(consumed[0]["client_version"], "9.9.9");
    assert_eq!(consumed[0]["harness"], "codex");

    // 2. Reusable session pass: changing every provenance field (and None) neither satisfies
    // an unowned pass nor breaks a valid pass.
    let anchor_a = seed_live_session_cred(&hub, DEFAULT_ORG, "dev-a", "cred-prov-a");
    let err2 = with_caller_provenance(
        Some(prov_a.clone()),
        with_verified_session_anchor(
            Some(anchor_a.clone()),
            reg.call(&hub, &dev_a, "task_add", json!({ "title": "reusable seed" })),
        ),
    )
    .await
    .unwrap_err();
    let UaError::ApprovalRequired { approval_id: id2, .. } = err2 else {
        panic!("expected pending reusable: {err2:?}");
    };
    reg.call(
        &hub,
        &op,
        "approval_resolve",
        json!({ "id": id2, "decision": "approve", "pass_scope": "session", "pass_duration_secs": 3600, "pass_max_uses": 5 }),
    )
    .await
    .unwrap();

    // Peer dev_b presenting dev_a's exact provenance + same anchor cannot spend the pass.
    let peer_reuse = with_caller_provenance(
        Some(prov_a.clone()),
        with_verified_session_anchor(
            Some(anchor_a.clone()),
            reg.call(&hub, &dev_b, "task_add", json!({ "title": "peer attempt" })),
        ),
    )
    .await
    .unwrap_err();
    assert!(matches!(peer_reuse, UaError::ApprovalRequired { .. }));

    // Owner dev_a presenting completely mutated provenance (prov_b) spends reusable pass.
    with_caller_provenance(
        Some(prov_b.clone()),
        with_verified_session_anchor(
            Some(anchor_a.clone()),
            reg.call(&hub, &dev_a, "task_add", json!({ "title": "reusable with mutated prov" })),
        ),
    )
    .await
    .expect("mutating provenance must never break a valid reusable pass");

    // Owner dev_a presenting NO provenance (None) ALSO spends reusable pass.
    with_verified_session_anchor(
        Some(anchor_a),
        reg.call(&hub, &dev_a, "task_add", json!({ "title": "reusable with no prov" })),
    )
    .await
    .expect("missing provenance must never break a valid reusable pass");

    // 3. Denied call records presenting provenance on `agent.approval.refused`.
    let err3 = with_caller_provenance(
        Some(prov_a.clone()),
        reg.call(&hub, &dev_a, "task_add", json!({ "title": "deny me" })),
    )
    .await
    .unwrap_err();
    let UaError::ApprovalRequired { approval_id: id3, .. } = err3 else {
        panic!("expected pending deny: {err3:?}");
    };
    reg.call(&hub, &op, "approval_resolve", json!({ "id": id3, "decision": "deny" })).await.unwrap();
    let denied = with_caller_provenance(
        Some(prov_c.clone()),
        reg.call(&hub, &dev_a, "task_add", json!({ "title": "deny me" })),
    )
    .await
    .unwrap_err();
    assert_eq!(denied.reason_code(), Some("approval_denied"));
    let refused = events(&hub, approvals::REFUSED);
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0]["provenance_source"], "cli");
    assert_eq!(refused[0]["client_name"], "ua-cli");
    assert_eq!(refused[0]["client_version"], "0.1.0");
    assert!(refused[0].get("harness").is_none());
}

#[tokio::test]
async fn missing_provenance_stored_as_null_and_never_carries_over_across_spawns_or_calls() {
    let (hub, reg, _dir) = test_hub(false);
    let dev = seed_agent(&hub, DEFAULT_ORG, "dev-iso", Profile::Developer);
    let p1 = CallerProvenance::new(
        ProvenanceSource::HttpHeader,
        "spawn-client",
        Some("1.2.3"),
        Some("antigravity"),
    )
    .unwrap();
    let p2 = CallerProvenance::new(ProvenanceSource::Ui, "control-center", Some("0.1.0"), None).unwrap();

    // Call 1 with provenance p1 survives Registry::call spawn + Db::write_async.
    let e1 = with_caller_provenance(
        Some(p1.clone()),
        reg.call(&hub, &dev, "task_add", json!({ "title": "call-1-with-prov" })),
    )
    .await
    .unwrap_err();
    let UaError::ApprovalRequired { approval_id: id1, .. } = e1 else { panic!("{e1:?}") };
    let r1 = hub.db().read(|c| approvals::get(c, DEFAULT_ORG, id1)).unwrap();
    assert_eq!(r1.caller_provenance.as_ref(), Some(&p1));

    // Call 2 immediately after with NO provenance scope must store SQL NULL (never carry over p1, never default to internal).
    let e2 = reg.call(&hub, &dev, "task_add", json!({ "title": "call-2-no-prov" })).await.unwrap_err();
    let UaError::ApprovalRequired { approval_id: id2, .. } = e2 else { panic!("{e2:?}") };
    let r2 = hub.db().read(|c| approvals::get(c, DEFAULT_ORG, id2)).unwrap();
    assert_eq!(r2.caller_provenance, None);
    let raw_cols: (Option<String>, Option<String>, Option<String>, Option<String>) = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT caller_provenance_source, caller_client_name, caller_client_version, caller_harness \
                 FROM approvals WHERE org_id = ?1 AND id = ?2",
                params![DEFAULT_ORG, id2],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?)
        })
        .unwrap();
    assert_eq!(raw_cols, (None, None, None, None), "missing provenance must be SQL NULL");

    let req_events = events(&hub, "agent.approval.requested");
    let ev2 = req_events.iter().find(|e| e["approval_id"] == id2).expect("requested event for id2");
    assert!(ev2.get("provenance_source").is_none(), "must not default to internal: {ev2}");
    assert!(ev2.get("client_name").is_none(), "{ev2}");

    // Call 3 with p2 records p2 cleanly.
    let e3 = with_caller_provenance(
        Some(p2.clone()),
        reg.call(&hub, &dev, "task_add", json!({ "title": "call-3-with-p2" })),
    )
    .await
    .unwrap_err();
    let UaError::ApprovalRequired { approval_id: id3, .. } = e3 else { panic!("{e3:?}") };
    let r3 = hub.db().read(|c| approvals::get(c, DEFAULT_ORG, id3)).unwrap();
    assert_eq!(r3.caller_provenance.as_ref(), Some(&p2));
}

#[tokio::test]
async fn provenance_events_export_in_clear_without_stubbing() {
    let (hub, reg, _dir) = test_hub(false);
    let dev = seed_agent(&hub, DEFAULT_ORG, "dev-export", Profile::Developer);
    let op = human_default("operator");
    let prov = CallerProvenance::new(
        ProvenanceSource::McpClientInfo,
        "Claude Code",
        Some("2.1.0+rc1"),
        Some("claude-code"),
    )
    .unwrap();

    let err = with_caller_provenance(
        Some(prov.clone()),
        reg.call(&hub, &dev, "task_add", json!({ "title": "bundle export check" })),
    )
    .await
    .unwrap_err();
    let UaError::ApprovalRequired { approval_id, .. } = err else { panic!("{err:?}") };
    reg.call(&hub, &op, "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
        .await
        .unwrap();
    with_caller_provenance(
        Some(prov),
        reg.call(&hub, &dev, "task_add", json!({ "title": "bundle export check" })),
    )
    .await
    .unwrap();

    for ch in ["agent.approval.requested", "agent.approval.consumed"] {
        let rows = raw_events(&hub, ch);
        assert_eq!(rows.len(), 1, "expected 1 {ch} event");
        let payload: Value = serde_json::from_str(&rows[0].payload).unwrap();
        assert_eq!(payload["provenance_source"], "mcp_client_info");
        assert_eq!(payload["client_name"], "Claude-Code");
        assert_eq!(payload["client_version"], "2.1.0+rc1");
        assert_eq!(payload["harness"], "claude-code");
        assert_row_exports_in_clear(ch, &rows[0]);
    }
}

/// Regression test for `#3186` Slice 1 egress alignment:
/// a caller MUST NOT be able to cause its own `agent.approval.requested` or
/// `agent.approval.consumed` row to be withheld from exported evidence by
/// putting an egress-forbidden token shape (shorter than `redact_secrets`,
/// or reconstructed after character stripping) in `client_name`,
/// `client_version`, or `harness`.
#[tokio::test]
async fn egress_forbidden_token_shapes_cannot_hide_approval_events() {
    let (hub, reg, _dir) = test_hub(false);
    let dev = seed_agent(&hub, DEFAULT_ORG, "dev-egress", Profile::Developer);
    let op = human_default("operator");

    let short_ghp = "ghp_abcdefghijkl".to_string();
    let split_ghp = format!("ghp_!{}", "a1b2c3".repeat(6));
    let short_sk = format!("sk-{}", "a1b2c3".repeat(3));
    let npm_tok = format!("npm_{}", "a1b2c3".repeat(3));

    let probes: &[(&str, &str)] = &[
        ("short_ghp", &short_ghp),
        ("split_ghp", &split_ghp),
        ("short_sk", &short_sk),
        ("npm_tok", &npm_tok),
    ];

    for (idx, (label, probe)) in probes.iter().enumerate() {
        // 1. Probe in `client_name`: whole provenance is dropped, approval still parks with NULL,
        // and the full `ledger_row_stub_class` returns None.
        let prov_name =
            CallerProvenance::new(ProvenanceSource::HttpHeader, probe, Some("1.0.0"), Some("cursor"));
        let title_name = format!("probe-name-{idx}-{label}");
        let err = with_caller_provenance(
            prov_name,
            reg.call(&hub, &dev, "task_add", json!({ "title": title_name })),
        )
        .await
        .unwrap_err();
        let UaError::ApprovalRequired { approval_id: id_name, .. } = err else {
            panic!("{label} client_name did not park: {err:?}");
        };
        let row = hub.db().read(|c| approvals::get(c, DEFAULT_ORG, id_name)).unwrap();
        assert_eq!(row.caller_provenance, None, "{label}: client_name probe must park with null provenance");
        let req_row = raw_events(&hub, "agent.approval.requested").pop().unwrap();
        let req_json: Value = serde_json::from_str(&req_row.payload).unwrap();
        assert_eq!(req_json["approval_id"], id_name);
        assert!(req_json.get("provenance_source").is_none(), "{label}: {req_json}");
        assert!(req_json.get("client_name").is_none(), "{label}: {req_json}");
        assert_row_exports_in_clear("agent.approval.requested", &req_row);

        // Approve and consume while presenting the same forbidden probe in `client_name`:
        // `agent.approval.consumed` must drop provenance and still export in clear.
        reg.call(&hub, &op, "approval_resolve", json!({ "id": id_name, "decision": "approve" }))
            .await
            .unwrap();
        let prov_consume =
            CallerProvenance::new(ProvenanceSource::HttpHeader, probe, Some("1.0.0"), Some("cursor"));
        with_caller_provenance(
            prov_consume,
            reg.call(&hub, &dev, "task_add", json!({ "title": title_name })),
        )
        .await
        .unwrap();
        let cons_row = raw_events(&hub, "agent.approval.consumed").pop().unwrap();
        let cons_json: Value = serde_json::from_str(&cons_row.payload).unwrap();
        assert_eq!(cons_json["approval_id"], id_name);
        assert!(cons_json.get("client_name").is_none(), "{label}: {cons_json}");
        assert_row_exports_in_clear("agent.approval.consumed", &cons_row);

        // 2. Probe in `client_version`: version dropped, `client_name` kept, full scanner returns None.
        let prov_ver =
            CallerProvenance::new(ProvenanceSource::HttpHeader, "safe-client", Some(probe), Some("cursor"));
        let err = with_caller_provenance(
            prov_ver,
            reg.call(&hub, &dev, "task_add", json!({ "title": format!("probe-ver-{idx}-{label}") })),
        )
        .await
        .unwrap_err();
        let UaError::ApprovalRequired { approval_id: id_ver, .. } = err else { panic!("{err:?}") };
        let row_ver = hub.db().read(|c| approvals::get(c, DEFAULT_ORG, id_ver)).unwrap();
        let kept_ver = row_ver.caller_provenance.expect("safe client_name should remain");
        assert_eq!(kept_ver.client_name, "safe-client");
        assert_eq!(kept_ver.client_version, None, "{label}: forbidden client_version must be dropped");
        assert_eq!(kept_ver.harness.as_deref(), Some("cursor"));
        let req_ver = raw_events(&hub, "agent.approval.requested").pop().unwrap();
        let req_ver_json: Value = serde_json::from_str(&req_ver.payload).unwrap();
        assert_eq!(req_ver_json["approval_id"], id_ver);
        assert!(req_ver_json.get("client_version").is_none(), "{label}: {req_ver_json}");
        assert_row_exports_in_clear("agent.approval.requested", &req_ver);

        // 3. Probe in `harness`: harness dropped, `client_name` kept, full scanner returns None.
        let prov_har =
            CallerProvenance::new(ProvenanceSource::HttpHeader, "safe-client", Some("2.0.0"), Some(probe));
        let err = with_caller_provenance(
            prov_har,
            reg.call(&hub, &dev, "task_add", json!({ "title": format!("probe-har-{idx}-{label}") })),
        )
        .await
        .unwrap_err();
        let UaError::ApprovalRequired { approval_id: id_har, .. } = err else { panic!("{err:?}") };
        let row_har = hub.db().read(|c| approvals::get(c, DEFAULT_ORG, id_har)).unwrap();
        let kept_har = row_har.caller_provenance.expect("safe client_name should remain");
        assert_eq!(kept_har.client_name, "safe-client");
        assert_eq!(kept_har.client_version.as_deref(), Some("2.0.0"));
        assert_eq!(kept_har.harness, None, "{label}: forbidden harness must be dropped");
        let req_har = raw_events(&hub, "agent.approval.requested").pop().unwrap();
        let req_har_json: Value = serde_json::from_str(&req_har.payload).unwrap();
        assert_eq!(req_har_json["approval_id"], id_har);
        assert!(req_har_json.get("harness").is_none(), "{label}: {req_har_json}");
        assert_row_exports_in_clear("agent.approval.requested", &req_har);
    }
}
