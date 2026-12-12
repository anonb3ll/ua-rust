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
    BundleVerifyTrust {
        trust_keys: tf.keys,
        revoked_key_ids: tf.revoked_key_ids,
        pinned_hub,
        git_anchor_keys: tf.git_anchor_keys,
        ..BundleVerifyTrust::default()
    }
}

#[test]
fn reference_verifier_matches_spec_vectors() {
    let root = vectors_root();
    let expected: Value =
        serde_json::from_slice(&std::fs::read(root.join("expected.json")).unwrap()).unwrap();
    let vectors = expected["vectors"].as_array().unwrap();
    assert!(vectors.len() >= 40);
    let mut failures = Vec::new();
    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let verdict =
            verify_bundle_dir(&root.join("bundles").join(name), &trust(&root, v["trust"].as_str())).unwrap();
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
    }
    assert!(
        failures.is_empty(),
        "reference verifier disagrees with the spec vectors:\n{}",
        failures.join("\n")
    );
}
