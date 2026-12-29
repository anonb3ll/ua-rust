//! The command line a downloaded `ua-verify` is used through: its version, and
//! the exit code for the two bundles `scripts/package-verifier.sh` packs as
//! samples.

use std::path::Path;
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    let vectors = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/evidence/vectors");
    Command::new(env!("CARGO_BIN_EXE_ua-verify")).current_dir(vectors).args(args).output().unwrap()
}

#[test]
fn version_names_the_binary_and_the_crate_version() {
    for flag in ["--version", "-V"] {
        let out = run(&[flag]);
        assert_eq!(out.status.code(), Some(0));
        assert_eq!(
            String::from_utf8(out.stdout).unwrap(),
            format!("ua-verify {}\n", env!("CARGO_PKG_VERSION"))
        );
    }
}

#[test]
fn the_packed_samples_verify_refuse_and_need_a_trusted_key() {
    let trust = "trust/trust.json";
    assert_eq!(run(&["bundles/valid-hub", "--trust-file", trust]).status.code(), Some(0));
    assert_eq!(run(&["bundles/row-hash", "--trust-file", trust]).status.code(), Some(1));
    assert_eq!(run(&["bundles/valid-hub"]).status.code(), Some(2));
}

#[test]
fn older_merkle_pin_conflict_fails_and_v3_pin_warns_honestly() {
    // 1. CLI Merkle pin conflicting with an older (smaller) trust-file pin must fail (exit 2).
    let tmp = std::env::temp_dir().join(format!("ua-verify-cli-pin-conflict-{}.json", std::process::id()));
    std::fs::write(
        &tmp,
        serde_json::json!({
            "keys": [],
            "pinned_merkle_heads": [
                { "tree_size": 3, "root_hash": "11".repeat(32) },
                { "tree_size": 7, "root_hash": "22".repeat(32) }
            ]
        })
        .to_string(),
    )
    .unwrap();
    let conflict = run(&[
        "bundles/valid-hub",
        "--trust-file",
        tmp.to_str().unwrap(),
        "--pinned-merkle-size",
        "3",
        "--pinned-merkle-root",
        &"33".repeat(32),
    ]);
    let _ = std::fs::remove_file(&tmp);
    assert_eq!(conflict.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&conflict.stderr);
    assert!(stderr.contains("tree_size 3"), "expected conflict at tree_size 3, got: {stderr}");

    // 2. Supplying a Merkle pin on a v3 bundle exits 0, lists `merkle_consistency`
    //    in `not_checked`, and emits an explicit warning instead of silently dropping the pin.
    let v3_pin = run(&[
        "bundles/valid-hub-v3",
        "--trust-file",
        "trust/trust.json",
        "--pinned-merkle-size",
        "3",
        "--pinned-merkle-root",
        &"00".repeat(32),
        "--json",
    ]);
    assert_eq!(v3_pin.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&v3_pin.stderr));
    let verdict: serde_json::Value = serde_json::from_slice(&v3_pin.stdout).unwrap();
    let not_checked = verdict["not_checked"].as_array().unwrap();
    assert!(
        not_checked.iter().any(|v| v.as_str() == Some("merkle_consistency")),
        "v3 bundle with pin must list merkle_consistency in not_checked: {verdict}"
    );
    let warnings = verdict["warnings"].as_array().unwrap();
    assert!(
        warnings.iter().any(|w| w.as_str().is_some_and(|s| s.contains("pinned Merkle head"))),
        "v3 bundle with pin must warn that the pin was not checked: {verdict}"
    );
}

#[test]
fn require_proven_match_refuses_handoff_flags() {
    let tmp_t = std::env::temp_dir().join(format!("ua-verify-cli-ht-{}.json", std::process::id()));
    let tmp_r = std::env::temp_dir().join(format!("ua-verify-cli-hr-{}.json", std::process::id()));
    std::fs::write(&tmp_t, "{}").unwrap();
    std::fs::write(&tmp_r, "{}").unwrap();
    let out = run(&[
        "--require-proven-match",
        "--handoff-target",
        tmp_t.to_str().unwrap(),
        "--handoff-receipt",
        tmp_r.to_str().unwrap(),
    ]);
    let _ = std::fs::remove_file(&tmp_t);
    let _ = std::fs::remove_file(&tmp_r);
    assert_eq!(out.status.code(), Some(2), "expected usage exit 2: {out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("cannot be combined"),
        "expected usage error refusing --require-proven-match with handoff flags, got: {stderr}"
    );
}

#[test]
fn strict_policy_distinguishes_legacy_evidence_from_tampering() {
    let valid = "v4/bundles/v4-valid-hub";
    let trust = "trust/trust.json";
    let normal = run(&[valid, "--trust-file", trust, "--json"]);
    assert_eq!(normal.status.code(), Some(0), "{normal:?}");

    // Usage errors also exit 2. Require a structured verdict from the actual
    // binary so an unsupported or ignored flag cannot satisfy the drill.
    let strict = |bundle: &str, code: i32, reason: &str| {
        let out = run(&[bundle, "--trust-file", trust, "--require-proven-match", "--json"]);
        assert_eq!(out.status.code(), Some(code), "{out:?}");
        let verdict: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(verdict["exit_code"], code);
        assert_eq!(verdict["ok"], false);
        assert_eq!(verdict["reason"], reason);
        verdict
    };
    let legacy = strict(valid, 2, "proven_match_required");
    assert_eq!(legacy["policy_trace"]["result"], "missing-legacy");
    assert_eq!(legacy["policy_trace"]["independently_verified"], false);
    strict("v4/bundles/v4-unsigned-tamper-beats-held-back", 1, "file_digest_mismatch");
}
