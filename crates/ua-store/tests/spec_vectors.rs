//! The reference verifier against the open spec's test vectors
//! (`spec/evidence/vectors/`). The standalone verifier (`crates/ua-verify`)
//! runs the same vectors; both must reach the documented exit code and
//! reason, so the spec, the reference and the standalone verifier agree.

use std::path::{Path, PathBuf};

use serde_json::Value;
use ua_store::evidence::TrustFile;
use ua_store::evidence_bundle::{BundleVerifyTrust, PinnedHubHead, verify_bundle_dir};

fn vectors_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/evidence/vectors")
}

/// Trust the way `ua evidence verify --trust-file` builds it: the highest
/// pinned `signed_checkpoints` entry is the pinned hub head.
fn trust(root: &Path, rel: Option<&str>) -> BundleVerifyTrust {
    let Some(rel) = rel else { return BundleVerifyTrust::default() };
    let tf: TrustFile = serde_json::from_slice(&std::fs::read(root.join(rel)).unwrap()).unwrap();
    let pinned_hub = tf
        .signed_checkpoints
        .iter()
        .max_by_key(|p| p.seq)
        .map(|p| PinnedHubHead { seq: p.seq, hash: p.hash.clone() });
    let pinned_merkle_heads =
        ua_store::evidence_bundle::resolve_pinned_merkle_heads(&tf.pinned_merkle_heads).unwrap();
    BundleVerifyTrust {
        trust_keys: tf.keys,
        revoked_key_ids: tf.revoked_key_ids,
        pinned_hub,
        git_anchor_keys: tf.git_anchor_keys,
        pinned_merkle_heads,
        ..BundleVerifyTrust::default()
    }
}

/// Vectors on which the reference stops earlier, at one of its extended
/// checks (spec §10, §11), with the same exit code. Each entry names the
/// reference's reason. Keep this list short: a vector belongs here only when
/// the broken core rule cannot be reached without also breaking an extended
/// one.
const EXTENDED_FIRST: &[(&str, &str)] = &[
    // The egress rule refuses any row in clear whose payload is not strict
    // JSON (it must be a stub) before receipts are checked.
    ("resolved-payload-not-json", "forbidden_private_content"),
    // The reference verifier's extended computation check reports
    // `computation_definition_mismatch` when an unavailable definition entry
    // retains `published_by_pair`, whereas core `ua-verify` reports
    // `invalid_computation_definitions`.
    ("v3-unavailable-published-by-pair", "computation_definition_mismatch"),
];

#[test]
fn reference_verifier_matches_spec_vectors() {
    let root = vectors_root();
    let expected: Value =
        serde_json::from_slice(&std::fs::read(root.join("expected.json")).unwrap()).unwrap();
    let vectors = expected["vectors"].as_array().unwrap();
    assert!(vectors.len() >= 65);
    let mut failures = Vec::new();
    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let verdict =
            verify_bundle_dir(&root.join("bundles").join(name), &trust(&root, v["trust"].as_str())).unwrap();
        let exit = v["exit"].as_u64().unwrap() as u8;
        let reason =
            EXTENDED_FIRST.iter().find(|(n, _)| *n == name).map(|(_, r)| *r).or(v["reason"].as_str());
        if verdict.exit_code != exit || verdict.reason.as_deref() != reason {
            failures.push(format!(
                "{name}: expected exit {exit} {reason:?}, got exit {} {:?} ({})",
                verdict.exit_code,
                verdict.reason,
                verdict.detail.as_deref().unwrap_or("")
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "reference verifier disagrees with the spec vectors:\n{}",
        failures.join("\n")
    );
}

#[test]
fn store_verifier_with_egress_policy_keeps_non_empty_inherent_not_checked() {
    let root = vectors_root();
    let hub_trust = trust(&root, Some("trust/trust.json"));

    let hub_verdict = verify_bundle_dir(&root.join("bundles/valid-hub"), &hub_trust).unwrap();
    assert!(hub_verdict.ok, "{hub_verdict:?}");
    assert!(!hub_verdict.not_checked.is_empty(), "not_checked must never be empty");
    assert!(
        !hub_verdict.not_checked.iter().any(|c| c == "egress_allow_list"),
        "StoreEgressPolicy checks egress_allow_list: {:?}",
        hub_verdict.not_checked
    );
    for inherent in ua_verify::INHERENT_NOT_CHECKED {
        assert!(
            hub_verdict.not_checked.iter().any(|c| c == inherent),
            "hub verdict missing inherent limit {inherent:?}: {:?}",
            hub_verdict.not_checked
        );
    }

    let org_verdict = verify_bundle_dir(&root.join("bundles/valid-org"), &hub_trust).unwrap();
    assert!(org_verdict.ok, "{org_verdict:?}");
    assert!(!org_verdict.not_checked.is_empty(), "not_checked must never be empty");
    assert!(
        !org_verdict.not_checked.iter().any(|c| c == "egress_allow_list"),
        "StoreEgressPolicy checks egress_allow_list: {:?}",
        org_verdict.not_checked
    );
    assert!(
        org_verdict.not_checked.iter().any(|c| c == "hub_cross_check"),
        "org verdict without hub cross-check must list hub_cross_check: {:?}",
        org_verdict.not_checked
    );
    for inherent in ua_verify::INHERENT_NOT_CHECKED {
        assert!(
            org_verdict.not_checked.iter().any(|c| c == inherent),
            "org verdict missing inherent limit {inherent:?}: {:?}",
            org_verdict.not_checked
        );
    }
}

#[test]
fn reference_verifier_matches_v4_spec_vectors() {
    let root = vectors_root().join("v4");
    let expected: Value =
        serde_json::from_slice(&std::fs::read(root.join("expected.json")).unwrap()).unwrap();
    let vectors = expected["vectors"].as_array().unwrap();
    assert!(vectors.len() >= 29, "v4 vector set shrank: {}", vectors.len());
    let mut failures = Vec::new();
    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let trust_cfg = trust(&root, v["trust"].as_str());
        let verdict = verify_bundle_dir(&root.join("bundles").join(name), &trust_cfg).unwrap();
        let exit = v["exit"].as_u64().unwrap() as u8;
        let reason = v["reason"].as_str();
        if verdict.exit_code != exit || verdict.reason.as_deref() != reason {
            failures.push(format!(
                "{name}: expected exit {exit} {reason:?}, got exit {} {:?} ({})",
                verdict.exit_code,
                verdict.reason,
                verdict.detail.as_deref().unwrap_or("")
            ));
        }
        if exit == 0 {
            if !trust_cfg.pinned_merkle_heads.is_empty() {
                assert!(
                    !verdict.not_checked.iter().any(|s| s == "merkle_consistency"),
                    "{name}: merkle_consistency should be omitted when pinned Merkle head verified"
                );
            } else {
                assert!(
                    verdict.not_checked.iter().any(|s| s == "merkle_consistency"),
                    "{name}: merkle_consistency must stay in not_checked without a Merkle pin"
                );
            }
            assert!(verdict.not_checked.iter().any(|s| s == "external_transparency_log"));
            assert!(verdict.not_checked.iter().any(|s| s == "rfc3161_timestamp"));
        }
    }
    assert!(
        failures.is_empty(),
        "reference verifier disagrees with v4 spec vectors:\n{}",
        failures.join("\n")
    );
}
