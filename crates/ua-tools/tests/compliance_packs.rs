//! Tests for `#2998`: `ua Evidence` compliance mapping packs (SOC 2 CC6/CC7/CC8,
//! EU AI Act Article 12, ISO/IEC 42001 AIMS areas), offline bundle evaluation,
//! required-channel coverage enforcement, and the governed read-only
//! `compliance_pack_report` tool.

use std::path::{Path, PathBuf};

use ed25519_dalek::{Signer, SigningKey};
use serde_json::json;
use ua_core::identity::Transport;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile};
use ua_store::evidence::{
    Checkpoint, CheckpointClass, TrustAnchor, checkpoint_attach, checkpoint_write, key_add,
};
use ua_store::evidence_bundle::verify::BundleVerifyTrust;
use ua_store::evidence_bundle::{BundleManifest, ExportBundleOptions, export_bundle};
use ua_store::ledger::{self, EventInput};
use ua_tools::families::compliance_packs::{
    BUILTIN_PACK_IDS, ControlCoverage, builtin_pack, builtin_packs, evaluate_bundle, evaluate_bundle_for_org,
    load_pack_file, parse_and_validate_pack, render_markdown,
};
use ua_tools::{Hub, builtin_registry};

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .join("ua-store/tests/fixtures/evidence_bundles")
}

fn fixture_trust() -> BundleVerifyTrust {
    let raw = std::fs::read_to_string(fixtures_dir().join("trust.json")).expect("read fixture trust.json");
    let v: serde_json::Value = serde_json::from_str(&raw).expect("parse fixture trust.json");
    let trust_keys = v["keys"]
        .as_array()
        .expect("keys array")
        .iter()
        .map(|k| TrustAnchor {
            key_id: k["key_id"].as_str().unwrap().to_string(),
            public_key: k["public_key"].as_str().unwrap().to_string(),
        })
        .collect();
    BundleVerifyTrust { trust_keys, ..BundleVerifyTrust::default() }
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

#[test]
fn all_three_builtin_packs_parse_validate_against_export_schema_and_carry_disclaimers() {
    let packs = builtin_packs().expect("all built-in compliance packs must parse and validate");
    assert_eq!(packs.len(), 3);
    let ids: Vec<&str> = packs.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(ids, BUILTIN_PACK_IDS);

    // OnceLock cache returns identical packs on subsequent calls.
    assert_eq!(builtin_packs().unwrap(), packs);

    for pack in &packs {
        assert_eq!(pack.schema_version, 1);
        let disc = pack.disclaimer.to_ascii_lowercase();
        assert!(
            disc.contains("not legal advice") && disc.contains("mapping"),
            "pack {} must label itself as a mapping and not legal advice: {}",
            pack.id,
            pack.disclaimer
        );
        assert!(pack.controls.len() >= 3, "pack {} expected >= 3 controls", pack.id);
        for ctrl in &pack.controls {
            assert!(!ctrl.evidence_events.is_empty(), "{}::{} must cite event kinds", pack.id, ctrl.id);
            assert!(
                ctrl.evidence_events.iter().any(|ev| ev.required),
                "{}::{} must mark at least one required channel",
                pack.id,
                ctrl.id
            );
            assert!(!ctrl.known_gaps.is_empty(), "{}::{} must document known gaps", pack.id, ctrl.id);
            assert!(
                ctrl.query_hint.starts_with("compliance_pack_report("),
                "{}::{} query_hint must point to compliance_pack_report tool, got {:?}",
                pack.id,
                ctrl.id,
                ctrl.query_hint
            );
        }
    }
}

#[test]
fn pack_validation_rejects_stubbed_unknown_undeclared_and_missing_required() {
    let stubbed = r#"
schema_version: 1
id: bad-stub
title: Bad Stub Pack
framework: { name: Test, version: "1", reference_date: "2026-12-12", sources: ["test"] }
disclaimer: "Mapping only, not legal advice."
controls:
  - id: C1
    title: Uses stubbed channel
    description: desc
    status_note: note
    evidence_events:
      - channel: agent.gateway.decision
        fields: [tool]
        role: bad
        required: true
    bundle_artifacts: []
    verdict_claims: [integrity]
    query_hint: 'compliance_pack_report(pack="bad-stub", bundle_dir="<dir>")'
    known_gaps: [gap]
"#;
    let err = parse_and_validate_pack(stubbed).unwrap_err();
    assert!(err.to_string().contains("stubbed"), "expected stubbed channel error, got: {err}");

    let bad_field = r#"
schema_version: 1
id: bad-field
title: Bad Field Pack
framework: { name: Test, version: "1", reference_date: "2026-12-12", sources: ["test"] }
disclaimer: "Mapping only, not legal advice."
controls:
  - id: C1
    title: Uses nonexistent field
    description: desc
    status_note: note
    evidence_events:
      - channel: agent.token.issued
        fields: [nonexistent_secret_field]
        role: bad
        required: true
    bundle_artifacts: []
    verdict_claims: [integrity]
    query_hint: 'compliance_pack_report(pack="bad-field", bundle_dir="<dir>")'
    known_gaps: [gap]
"#;
    let err2 = parse_and_validate_pack(bad_field).unwrap_err();
    assert!(err2.to_string().contains("undeclared field"), "expected undeclared field error, got: {err2}");

    let no_required = r#"
schema_version: 1
id: no-required
title: No Required Channel Pack
framework: { name: Test, version: "1", reference_date: "2026-12-12", sources: ["test"] }
disclaimer: "Mapping only, not legal advice."
controls:
  - id: C1
    title: Missing required flag
    description: desc
    status_note: note
    evidence_events:
      - channel: agent.task.created
        fields: [task_id]
        role: supporting only
        required: false
    bundle_artifacts: []
    verdict_claims: [integrity]
    query_hint: 'compliance_pack_report(pack="no-required", bundle_dir="<dir>")'
    known_gaps: [gap]
"#;
    let err3 = parse_and_validate_pack(no_required).unwrap_err();
    assert!(
        err3.to_string().contains("required: true"),
        "expected missing required channel error, got: {err3}"
    );
}

#[test]
fn all_three_packs_run_over_good_hub_fixture_and_cite_matching_events() {
    let trust = fixture_trust();
    let bundle_dir = fixtures_dir().join("good_hub");

    for pack_id in BUILTIN_PACK_IDS {
        let pack = builtin_pack(pack_id).unwrap();
        let report = evaluate_bundle(&pack, &bundle_dir, &trust).unwrap();
        assert!(report.bundle_verified, "good_hub must verify for {pack_id}: {:?}", report.verdict);
        assert_eq!(report.controls.len(), pack.controls.len());

        // Every control row cites its event kinds and finds matching events in good_hub.
        for row in &report.controls {
            assert!(!row.cited_channels.is_empty(), "{pack_id}::{} must cite channels", row.control_id);
            assert!(
                row.missing_required_channels.is_empty(),
                "{pack_id}::{} unexpectedly missing required channels on good_hub: {:?}",
                row.control_id,
                row.missing_required_channels
            );
            assert!(
                row.matched_events_total > 0,
                "{pack_id}::{} expected >= 1 matched event in good_hub fixture, got 0",
                row.control_id
            );
            assert!(
                matches!(row.coverage, ControlCoverage::Evidenced | ControlCoverage::EvidencedPartial),
                "{pack_id}::{} unexpected coverage {:?}",
                row.control_id,
                row.coverage
            );
            assert!(!row.sample_citations.is_empty());
        }

        let md = render_markdown(&report);
        assert!(md.contains("not legal advice"), "markdown must carry disclaimer: {md}");
        assert!(
            !md.to_ascii_lowercase().contains("certified compliant"),
            "markdown must never claim compliance"
        );
    }
}

#[test]
fn supporting_channel_only_bundle_marks_cc8_and_art12_3_partial_never_evidenced() {
    // Regression test for Blocker 1: a verified bundle containing ONLY
    // supporting channels (`agent.task.created`, `agent.session.reaped`) and
    // ZERO config revisions, approvals, or deliverable releases must NEVER mark
    // SOC 2 CC8 or EU AI Act ART-12-3 as `Evidenced`.
    let tmp = tempfile::tempdir().unwrap();
    let cfg = Config::for_home(tmp.path().join("home"));
    let hub = Hub::in_memory(cfg).unwrap();

    let sk = SigningKey::from_bytes(&[0x55; 32]);
    let pub_hex = hex::encode(sk.verifying_key().to_bytes());
    let key_id = "k-regression-1";

    let cp_id = hub
        .db()
        .write(|tx| {
            key_add(tx, key_id, &pub_hex, "2026-12-01T00:00:00Z", Some("regression key"))?;
            ledger::append(
                tx,
                EventInput::new(
                    DEFAULT_ORG,
                    "agent.task.created",
                    json!({ "task_id": 1, "priority": 2, "parent_id": null }),
                )
                .by("builder-1"),
            )?;
            let last_ev = ledger::append(
                tx,
                EventInput::new(
                    DEFAULT_ORG,
                    "agent.session.reaped",
                    json!({ "session_ids": ["s-1"], "count": 1 }),
                )
                .by("system"),
            )?
            .expect("appended");
            let cp = Checkpoint {
                checkpoint_id: "cp-regression-1".into(),
                class: CheckpointClass::Hub,
                org_id: None,
                seq: Some(last_ev.seq),
                hash: last_ev.entry_hash,
                window: None,
                global_from_hash: None,
                global_head_hash: None,
                org_row_count: None,
                org_chain_hash: None,
                key_id: key_id.into(),
                signed_at: "2026-12-01T00:05:00Z".into(),
            };
            let digest = checkpoint_write(tx, &cp, "2026-12-01T00:05:00Z")?;
            let sig = sign_hex_digest(&sk, &digest);
            checkpoint_attach(tx, &cp.checkpoint_id, &sig)?;
            Ok(cp.checkpoint_id)
        })
        .unwrap();

    let bundle_dir = tmp.path().join("supporting_only_bundle");
    let opts = ExportBundleOptions {
        checkpoint_id: cp_id,
        from_seq: None,
        from_org_seq: None,
        exported_at: "2026-12-01T00:10:00Z".into(),
        host: "test-host.example.com".into(),
        tool_version: "0.1.0-test".into(),
        ..Default::default()
    };
    hub.db().read(|c| export_bundle(c, &bundle_dir, &opts)).unwrap();
    sign_bundle_offline(&bundle_dir, &sk);

    let trust = BundleVerifyTrust {
        trust_keys: vec![TrustAnchor { key_id: key_id.into(), public_key: pub_hex }],
        ..BundleVerifyTrust::default()
    };

    // SOC 2 CC8: only `agent.task.created` matched; all required change/approval/release channels are missing.
    let soc2 = builtin_pack("soc2").unwrap();
    let soc2_report = evaluate_bundle(&soc2, &bundle_dir, &trust).unwrap();
    assert!(soc2_report.bundle_verified, "synthetic bundle must verify cleanly: {:?}", soc2_report.verdict);
    assert_eq!(soc2_report.redacted_event_count, 0);

    let cc7 = soc2_report.controls.iter().find(|r| r.control_id == "CC7").unwrap();
    assert_eq!(cc7.matched_by_channel.get("agent.session.reaped"), Some(&1));
    assert_eq!(cc7.matched_by_channel.get("evidence.checkpoint.written"), Some(&0));
    assert_eq!(cc7.matched_by_channel.get("evidence.checkpoint.signed"), Some(&0));
    assert_eq!(
        cc7.coverage,
        ControlCoverage::EvidencedPartial,
        "CC7 with only supporting channels (agent.session.reaped / identity.actor.stamped_from) must be EvidencedPartial, never Evidenced"
    );
    assert_eq!(
        cc7.missing_required_channels,
        vec!["evidence.checkpoint.written", "evidence.checkpoint.signed"]
    );

    let cc8 = soc2_report.controls.iter().find(|r| r.control_id == "CC8").unwrap();
    assert_eq!(cc8.matched_events_total, 1);
    assert_eq!(
        cc8.coverage,
        ControlCoverage::EvidencedPartial,
        "CC8 with only agent.task.created must be EvidencedPartial, never Evidenced"
    );
    assert_eq!(
        cc8.missing_required_channels,
        vec![
            "agent.config.revision",
            "agent.approval.requested",
            "agent.approval.resolved",
            "agent.deliverable.released",
        ]
    );
    let soc2_md = render_markdown(&soc2_report);
    assert!(
        soc2_md.contains("**Missing Required Channels:**"),
        "markdown must list missing required channels"
    );
    assert!(soc2_md.contains("`agent.config.revision`"));
    assert!(soc2_md.contains("**Missing Artifacts:**"), "markdown must list missing artifacts");

    // EU AI Act ART-12-3: only `agent.session.reaped` matched; required human approval channels are missing.
    let eu = builtin_pack("eu-ai-act-art12").unwrap();
    let eu_report = evaluate_bundle(&eu, &bundle_dir, &trust).unwrap();
    assert!(eu_report.bundle_verified);
    let art12_3 = eu_report.controls.iter().find(|r| r.control_id == "ART-12-3").unwrap();
    assert_eq!(art12_3.matched_events_total, 1);
    assert_eq!(
        art12_3.coverage,
        ControlCoverage::EvidencedPartial,
        "ART-12-3 with only agent.session.reaped must be EvidencedPartial, never Evidenced"
    );
    assert_eq!(
        art12_3.missing_required_channels,
        vec!["agent.approval.requested", "agent.approval.resolved"]
    );
}

#[test]
fn tampered_bundle_marks_every_control_bundle_refused_and_emits_zero_citations() {
    let trust = fixture_trust();
    let good_hub = fixtures_dir().join("good_hub");
    let tmp = tempfile::tempdir().unwrap();
    let tampered = tmp.path().join("tampered_hub");
    copy_dir_all(&good_hub, &tampered);

    // Flip a byte in ledger/events.jsonl so offline verification refuses the bundle.
    let ev_path = tampered.join("ledger/events.jsonl");
    let original = std::fs::read_to_string(&ev_path).unwrap();
    std::fs::write(&ev_path, original.replacen("operator", "attacker", 1)).unwrap();

    let pack = builtin_pack("soc2-cc6-cc7-cc8").unwrap();
    let report = evaluate_bundle(&pack, &tampered, &trust).unwrap();
    assert!(!report.bundle_verified, "tampered bundle must be refused");
    for row in &report.controls {
        assert_eq!(row.coverage, ControlCoverage::BundleRefused);
        assert_eq!(row.matched_events_total, 0);
        assert!(row.sample_citations.is_empty());
    }
}

#[tokio::test]
async fn compliance_pack_report_tool_enforces_operator_authz_and_evaluates_bundles() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    std::fs::create_dir_all(&ws).unwrap();
    let mut cfg = Config::for_home(tmp.path().join("home"));
    cfg.workspace = Some(ws.clone());
    cfg.human_identities = vec!["operator".into()];
    let hub = Hub::in_memory(cfg).unwrap();
    let reg = builtin_registry();

    let good_hub = ws.join("good_hub");
    copy_dir_all(&fixtures_dir().join("good_hub"), &good_hub);
    let good_org = ws.join("good_org");
    copy_dir_all(&fixtures_dir().join("good_org"), &good_org);
    let trust_path = ws.join("trust.json");
    std::fs::copy(fixtures_dir().join("trust.json"), &trust_path).unwrap();

    let operator = Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: true,
        session_key: Some("s-op".into()),
        transport: Transport::Mcp,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    let dev_agent = Caller {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some("s-dev".into()),
        transport: Transport::Mcp,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    let coord_agent = Caller {
        label: "coord-bot".into(),
        kind: ActorKind::Agent,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: Some("s-coord".into()),
        transport: Transport::Mcp,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };

    let valid_args = json!({
        "pack": "soc2",
        "bundle_dir": good_hub.to_string_lossy(),
        "trust_file": trust_path.to_string_lossy(),
        "format": "markdown",
    });

    // Non-operator agents (even with Coordinator profile!) are refused before reading disk.
    let err_dev = reg.call(&hub, &dev_agent, "compliance_pack_report", valid_args.clone()).await.unwrap_err();
    assert_eq!(err_dev.code(), "denied", "developer agent must be denied: {err_dev}");
    let err_coord =
        reg.call(&hub, &coord_agent, "compliance_pack_report", valid_args.clone()).await.unwrap_err();
    assert_eq!(err_coord.code(), "denied", "coordinator agent must be denied: {err_coord}");

    // Verified operator succeeds on good_hub and receives both JSON report and rendered Markdown.
    let out = reg.call(&hub, &operator, "compliance_pack_report", valid_args).await.unwrap();
    assert_eq!(out["report"]["bundle_verified"], json!(true));
    assert_eq!(out["report"]["pack_id"], json!("soc2-cc6-cc7-cc8"));
    let md = out["markdown"].as_str().expect("markdown returned when format=markdown");
    assert!(md.contains("not legal advice"));
    assert!(md.contains("compliance_pack_report("));

    // Relative paths inside the hub workspace also resolve cleanly.
    let rel_out = reg
        .call(
            &hub,
            &operator,
            "compliance_pack_report",
            json!({
                "pack": "soc2",
                "bundle_dir": "good_hub",
                "trust_file": "trust.json",
                "expected_org_id": DEFAULT_ORG,
            }),
        )
        .await
        .unwrap();
    assert_eq!(rel_out["report"]["bundle_verified"], json!(true));

    // Explicit expected_org_id differing from caller.org_id is refused with org_mismatch.
    let err_org_arg = reg
        .call(
            &hub,
            &operator,
            "compliance_pack_report",
            json!({
                "pack": "soc2",
                "bundle_dir": "good_hub",
                "trust_file": "trust.json",
                "expected_org_id": "acme",
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err_org_arg.code(), "denied");
    assert_eq!(
        err_org_arg.reason_code(),
        Some("org_mismatch"),
        "mismatched expected_org_id must return org_mismatch, got: {err_org_arg}"
    );

    // Bundle whose manifest.org_id ("acme") differs from caller.org_id ("default") is refused.
    let err_foreign_bundle = reg
        .call(
            &hub,
            &operator,
            "compliance_pack_report",
            json!({
                "pack": "soc2",
                "bundle_dir": "good_org",
                "trust_file": "trust.json",
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err_foreign_bundle.code(), "denied");
    assert_eq!(
        err_foreign_bundle.reason_code(),
        Some("org_mismatch"),
        "foreign org bundle must return org_mismatch, got: {err_foreign_bundle}"
    );

    // Tampered bundle through the governed tool returns bundle_verified=false and bundle_refused rows.
    let tampered = ws.join("tampered_via_tool");
    copy_dir_all(&good_hub, &tampered);
    let ev_path = tampered.join("ledger/events.jsonl");
    let original = std::fs::read_to_string(&ev_path).unwrap();
    std::fs::write(&ev_path, original.replacen("operator", "attacker", 1)).unwrap();

    let tampered_out = reg
        .call(
            &hub,
            &operator,
            "compliance_pack_report",
            json!({
                "pack": "eu-ai-act-art12",
                "bundle_dir": tampered.to_string_lossy(),
                "trust_file": trust_path.to_string_lossy(),
            }),
        )
        .await
        .unwrap();
    assert_eq!(tampered_out["report"]["bundle_verified"], json!(false));
    assert!(tampered_out.get("markdown").is_none(), "default format=json omits markdown");
    for row in tampered_out["report"]["controls"].as_array().unwrap() {
        assert_eq!(row["coverage"], json!("bundle_refused"));
        assert_eq!(row["matched_events_total"], json!(0));
    }

    // Symlink bundle_dir and trust_file inside the workspace are refused.
    #[cfg(unix)]
    {
        let link_bundle = ws.join("bundle_link");
        std::os::unix::fs::symlink(&good_hub, &link_bundle).unwrap();
        let err = reg
            .call(
                &hub,
                &operator,
                "compliance_pack_report",
                json!({
                    "pack": "soc2",
                    "bundle_dir": link_bundle.to_string_lossy(),
                    "trust_file": trust_path.to_string_lossy(),
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(err.reason_code(), Some("bundle_symlink"), "expected bundle_symlink, got: {err}");

        let link_trust = ws.join("trust_link.json");
        std::os::unix::fs::symlink(&trust_path, &link_trust).unwrap();
        let err = reg
            .call(
                &hub,
                &operator,
                "compliance_pack_report",
                json!({
                    "pack": "soc2",
                    "bundle_dir": good_hub.to_string_lossy(),
                    "trust_file": link_trust.to_string_lossy(),
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(err.reason_code(), Some("trust_file_symlink"), "expected trust_file_symlink, got: {err}");
    }
}

#[tokio::test]
async fn yaml_and_trust_parse_errors_never_echo_file_content_canaries() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    std::fs::create_dir_all(&ws).unwrap();
    let mut cfg = Config::for_home(tmp.path().join("home"));
    cfg.workspace = Some(ws.clone());
    cfg.human_identities = vec!["operator".into()];
    let hub = Hub::in_memory(cfg).unwrap();
    let reg = builtin_registry();

    let good_hub = ws.join("good_hub");
    copy_dir_all(&fixtures_dir().join("good_hub"), &good_hub);
    let trust_path = ws.join("trust.json");
    std::fs::copy(fixtures_dir().join("trust.json"), &trust_path).unwrap();

    let env_canary_file = ws.join("canary-env.yaml");
    std::fs::write(&env_canary_file, "UA_HUB_SECRET=probe_canary_4242\nOTHER=x\n").unwrap();

    let unknown_field_canary_file = ws.join("canary-unknown-field.yaml");
    std::fs::write(&unknown_field_canary_file, "token: probe_canary_5353\n").unwrap();

    let bad_trust_canary_file = ws.join("canary-trust.json");
    std::fs::write(&bad_trust_canary_file, "\"probe_canary_6464\"").unwrap();

    // Direct load_pack_file checks (red-TDD canary redaction).
    let err_direct_env = load_pack_file(&env_canary_file).unwrap_err();
    assert!(
        !err_direct_env.to_string().contains("probe_canary_4242"),
        "load_pack_file must never echo env canary in error: {err_direct_env}"
    );
    assert!(
        !err_direct_env.to_string().contains("UA_HUB_SECRET"),
        "load_pack_file must never echo secret key name in error: {err_direct_env}"
    );

    let err_direct_unknown = load_pack_file(&unknown_field_canary_file).unwrap_err();
    assert!(
        !err_direct_unknown.to_string().contains("probe_canary_5353"),
        "load_pack_file must never echo unknown-field canary value in error: {err_direct_unknown}"
    );

    // Governed tool checks via Registry::call.
    let operator = Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: true,
        session_key: Some("s-op".into()),
        transport: Transport::Mcp,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };

    let err_tool_env = reg
        .call(
            &hub,
            &operator,
            "compliance_pack_report",
            json!({
                "pack_path": "canary-env.yaml",
                "bundle_dir": "good_hub",
                "trust_file": "trust.json",
            }),
        )
        .await
        .unwrap_err();
    assert!(
        !err_tool_env.to_string().contains("probe_canary_4242"),
        "compliance_pack_report must never echo env canary in error: {err_tool_env}"
    );
    assert!(
        !err_tool_env.to_string().contains("UA_HUB_SECRET"),
        "compliance_pack_report must never echo secret key name in error: {err_tool_env}"
    );

    let err_tool_unknown = reg
        .call(
            &hub,
            &operator,
            "compliance_pack_report",
            json!({
                "pack_path": "canary-unknown-field.yaml",
                "bundle_dir": "good_hub",
                "trust_file": "trust.json",
            }),
        )
        .await
        .unwrap_err();
    assert!(
        !err_tool_unknown.to_string().contains("probe_canary_5353"),
        "compliance_pack_report must never echo unknown-field canary in error: {err_tool_unknown}"
    );

    let err_tool_trust = reg
        .call(
            &hub,
            &operator,
            "compliance_pack_report",
            json!({
                "pack": "soc2",
                "bundle_dir": "good_hub",
                "trust_file": "canary-trust.json",
            }),
        )
        .await
        .unwrap_err();
    assert!(
        !err_tool_trust.to_string().contains("probe_canary_6464"),
        "compliance_pack_report must never echo trust_file canary in error: {err_tool_trust}"
    );
}

#[tokio::test]
async fn compliance_pack_report_confines_all_paths_to_hub_workspace() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    std::fs::create_dir_all(&ws).unwrap();
    let outside = tempfile::tempdir().unwrap();

    let mut cfg = Config::for_home(tmp.path().join("home"));
    cfg.workspace = Some(ws.clone());
    cfg.human_identities = vec!["operator".into()];
    let hub = Hub::in_memory(cfg).unwrap();
    let reg = builtin_registry();

    let ws_bundle = ws.join("good_hub");
    copy_dir_all(&fixtures_dir().join("good_hub"), &ws_bundle);
    let ws_trust = ws.join("trust.json");
    std::fs::copy(fixtures_dir().join("trust.json"), &ws_trust).unwrap();

    let outside_bundle = outside.path().join("good_hub");
    copy_dir_all(&fixtures_dir().join("good_hub"), &outside_bundle);
    let outside_trust = outside.path().join("trust.json");
    std::fs::copy(fixtures_dir().join("trust.json"), &outside_trust).unwrap();
    let outside_pack = outside.path().join("outside-pack.yaml");
    std::fs::write(&outside_pack, "UA_HUB_SECRET=outside_canary_7777\n").unwrap();
    let outside_missing = outside.path().join("does-not-exist");

    let operator = Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: true,
        session_key: Some("s-op".into()),
        transport: Transport::Mcp,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };

    // Outside bundle_dir is refused with outside_sandbox.
    let err_bundle = reg
        .call(
            &hub,
            &operator,
            "compliance_pack_report",
            json!({
                "pack": "soc2",
                "bundle_dir": outside_bundle.to_string_lossy(),
                "trust_file": "trust.json",
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err_bundle.code(), "denied");
    assert_eq!(err_bundle.reason_code(), Some("outside_sandbox"), "got: {err_bundle}");

    // Outside missing path returns the same outside_sandbox refusal (no existence oracle).
    let err_missing = reg
        .call(
            &hub,
            &operator,
            "compliance_pack_report",
            json!({
                "pack": "soc2",
                "bundle_dir": outside_missing.to_string_lossy(),
                "trust_file": "trust.json",
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err_missing.code(), "denied");
    assert_eq!(err_missing.reason_code(), Some("outside_sandbox"), "got: {err_missing}");

    // Outside pack_path is refused before reading (never echoes outside_canary_7777).
    let err_pack = reg
        .call(
            &hub,
            &operator,
            "compliance_pack_report",
            json!({
                "pack_path": outside_pack.to_string_lossy(),
                "bundle_dir": "good_hub",
                "trust_file": "trust.json",
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err_pack.code(), "denied");
    assert_eq!(err_pack.reason_code(), Some("outside_sandbox"), "got: {err_pack}");
    assert!(!err_pack.to_string().contains("outside_canary_7777"));

    // Outside trust_file is refused with outside_sandbox.
    let err_trust = reg
        .call(
            &hub,
            &operator,
            "compliance_pack_report",
            json!({
                "pack": "soc2",
                "bundle_dir": "good_hub",
                "trust_file": outside_trust.to_string_lossy(),
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err_trust.code(), "denied");
    assert_eq!(err_trust.reason_code(), Some("outside_sandbox"), "got: {err_trust}");

    // Symlink inside workspace escaping to outside directory is refused with outside_sandbox.
    #[cfg(unix)]
    {
        let escape_link = ws.join("escape_pack.yaml");
        std::os::unix::fs::symlink(&outside_pack, &escape_link).unwrap();
        let err_escape = reg
            .call(
                &hub,
                &operator,
                "compliance_pack_report",
                json!({
                    "pack_path": "escape_pack.yaml",
                    "bundle_dir": "good_hub",
                    "trust_file": "trust.json",
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(err_escape.code(), "denied");
        assert_eq!(err_escape.reason_code(), Some("outside_sandbox"), "got: {err_escape}");
    }
}

#[test]
fn evaluate_bundle_for_org_enforces_bundle_org_matching() {
    let trust = fixture_trust();
    let pack = builtin_pack("soc2").unwrap();
    let good_hub = fixtures_dir().join("good_hub");
    let good_org = fixtures_dir().join("good_org");

    // Org-class bundle ("acme") succeeds when expected_org_id matches "acme".
    let acme_report = evaluate_bundle_for_org(&pack, &good_org, &trust, Some("acme")).unwrap();
    assert!(acme_report.bundle_verified, "good_org must verify for org acme: {:?}", acme_report.verdict);

    // Org-class bundle ("acme") is refused when expected_org_id is "default".
    let err_wrong_org = evaluate_bundle_for_org(&pack, &good_org, &trust, Some(DEFAULT_ORG)).unwrap_err();
    assert_eq!(err_wrong_org.code(), "denied");
    assert_eq!(err_wrong_org.reason_code(), Some("org_mismatch"));

    // Hub-class bundle (org_id == None) is refused for non-default organizations.
    let err_hub_for_acme = evaluate_bundle_for_org(&pack, &good_hub, &trust, Some("acme")).unwrap_err();
    assert_eq!(err_hub_for_acme.code(), "denied");
    assert_eq!(err_hub_for_acme.reason_code(), Some("org_mismatch"));
}

fn copy_dir_all(src: &std::path::Path, dst: &std::path::Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_all(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), to).unwrap();
        }
    }
}
