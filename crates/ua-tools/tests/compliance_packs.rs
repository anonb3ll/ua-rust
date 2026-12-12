//! Tests for `#2998`: `ua Evidence` compliance mapping packs (SOC 2 CC6/CC7/CC8,
//! EU AI Act Article 12, ISO/IEC 42001 AIMS areas) and offline bundle evaluation.

use std::path::PathBuf;

use ua_store::evidence_bundle::verify::BundleVerifyTrust;
use ua_tools::families::compliance_packs::{
    BUILTIN_PACK_IDS, ControlCoverage, builtin_pack, builtin_packs, evaluate_bundle, parse_and_validate_pack,
    render_markdown,
};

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
        .map(|k| ua_store::evidence::TrustAnchor {
            key_id: k["key_id"].as_str().unwrap().to_string(),
            public_key: k["public_key"].as_str().unwrap().to_string(),
        })
        .collect();
    BundleVerifyTrust { trust_keys, ..BundleVerifyTrust::default() }
}

#[test]
fn all_three_builtin_packs_parse_validate_against_export_schema_and_carry_disclaimers() {
    let packs = builtin_packs().expect("all built-in compliance packs must parse and validate");
    assert_eq!(packs.len(), 3);
    let ids: Vec<&str> = packs.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(ids, BUILTIN_PACK_IDS);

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
            assert!(!ctrl.known_gaps.is_empty(), "{}::{} must document known gaps", pack.id, ctrl.id);
        }
    }
}

#[test]
fn pack_validation_rejects_stubbed_or_unknown_channels_and_undeclared_fields() {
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
    bundle_artifacts: []
    verdict_claims: [integrity]
    query_hint: "ua evidence compliance"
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
    bundle_artifacts: []
    verdict_claims: [integrity]
    query_hint: "ua evidence compliance"
    known_gaps: [gap]
"#;
    let err2 = parse_and_validate_pack(bad_field).unwrap_err();
    assert!(err2.to_string().contains("undeclared field"), "expected undeclared field error, got: {err2}");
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
