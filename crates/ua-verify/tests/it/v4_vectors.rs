//! Frozen Evidence Bundle v4 test vectors (`spec/evidence/vectors/v4/`) and
//! pure-Rust SPKI PEM / DSSE / predicate cross-check verification tests
//! (`docs/evidence-v4-design.md` §3, §6–§8, Slice S3).
//!
//! Regenerate the checked-in `spec/evidence/vectors/v4/bundles/` and
//! `expected.json` deterministically with:
//!
//! `cargo test -p ua-verify --test it v4_vectors::regenerate_v4_vectors -- --ignored`

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ua_verify::canonical::{parse_strict, sha256_hex, to_canonical_bytes};
use ua_verify::dsse::{
    ATTESTATION_DSSE_FILE, BUNDLE_FORMAT_V4, CANONICALIZATION_RFC8785_JCS, DEFAULT_UA_V4_PREDICATE_TYPE,
    DSSE_PAYLOAD_TYPE_IN_TOTO, DsseAuthorship, DsseEnvelope, DsseSignature, IN_TOTO_STATEMENT_V1_TYPE,
    LEGACY_MANIFEST_SIG_FILE, UaV4MerkleRef, build_v4_statement, build_v4_subjects, dsse_pae,
    ed25519_public_key_hex_to_pem, ed25519_spki_pem_to_public_key_hex, sign_dsse_ed25519,
    verify_dsse_envelope, verify_predicate_matches_bundle,
};
use ua_verify::jcs::{to_jcs_bytes, verify_v4_bundle_file_jcs};
use ua_verify::merkle::{
    MERKLE_ALGORITHM_RFC6962_SHA256, MERKLE_FILE, MERKLE_FILE_FORMAT, MERKLE_LEAF_CANONICALIZATION_JCS,
    MerkleConsistencyProofEntry, MerkleInclusionProofEntry, PinnedMerkleHead, UaV4MerkleFile,
    consistency_proof, inclusion_proof, leaf_hash, mth_from_hashes,
};
use ua_verify::model::{
    BUNDLE_FORMAT_V3, COMPUTATION_DEFINITIONS_FILE, CheckpointFile, Class, Event, Manifest, Receipt,
};
use ua_verify::{
    Trust, TrustFile, TrustKey, V4_OPTIONAL_NOT_CHECKED, VerifyOptions, verify_bundle,
    verify_bundle_with_options,
};

const FIXTURE_SEED: [u8; 32] = [0x42; 32];
const FIXTURE_KEY_ID: &str = "k-fixture-1";

fn v4_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/evidence/vectors/v4")
}

fn base_vectors_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/evidence/vectors")
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedV4 {
    spec_version: String,
    bundle_format: String,
    predicate_type: String,
    vectors: Vec<V4Vector>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct V4Vector {
    name: String,
    description: String,
    rule: String,
    trust: Option<String>,
    exit: u8,
    reason: Option<String>,
}

fn load_trust(trust: Option<&str>) -> Trust {
    match trust {
        None => Trust::default(),
        Some(rel) => {
            let tf: TrustFile = parse_strict(&std::fs::read(v4_root().join(rel)).expect("read trust file"))
                .expect("parse trust file");
            Trust::from_file(tf).expect("trust from file")
        }
    }
}

#[test]
fn v4_vectors_match_expected() {
    let root = v4_root();
    let expected: ExpectedV4 =
        parse_strict(&std::fs::read(root.join("expected.json")).expect("read v4 expected.json"))
            .expect("parse v4 expected.json");
    assert_eq!(expected.spec_version, ua_verify::SPEC_VERSION);
    assert_eq!(expected.bundle_format, BUNDLE_FORMAT_V4);
    assert_eq!(expected.predicate_type, DEFAULT_UA_V4_PREDICATE_TYPE);
    assert!(expected.vectors.len() >= 20, "v4 vector set shrank");

    let mut failures = Vec::new();
    for v in &expected.vectors {
        assert!(!v.description.is_empty() && !v.rule.is_empty(), "{} needs description and rule", v.name);
        let dir = root.join("bundles").join(&v.name);
        let trust = load_trust(v.trust.as_deref());

        // Check both Core and Extended (egress=None) profiles.
        for (label, verdict) in [
            ("core", verify_bundle(&dir, &trust)),
            ("extended", verify_bundle_with_options(&dir, &trust, &VerifyOptions::extended(None))),
        ] {
            if verdict.exit_code != v.exit || verdict.reason != v.reason {
                failures.push(format!(
                    "{} ({label}): expected exit {} {:?}, got exit {} {:?} ({})",
                    v.name,
                    v.exit,
                    v.reason,
                    verdict.exit_code,
                    verdict.reason,
                    verdict.detail.as_deref().unwrap_or("")
                ));
            }
            if v.exit == 0 {
                assert!(verdict.ok && verdict.reason.is_none(), "{} ({label})", v.name);
                assert!(
                    !verdict.not_checked.is_empty(),
                    "{} ({label}): not_checked must be non-empty",
                    v.name
                );
                if !trust.pinned_merkle_heads.is_empty() {
                    assert!(
                        !verdict.not_checked.iter().any(|s| s == "merkle_consistency"),
                        "{} ({label}): merkle_consistency must be omitted when pinned Merkle head verified: {:?}",
                        v.name,
                        verdict.not_checked
                    );
                    for opt in ["external_transparency_log", "rfc3161_timestamp"] {
                        assert!(
                            verdict.not_checked.iter().any(|s| s == opt),
                            "{} ({label}): missing {opt:?} in not_checked: {:?}",
                            v.name,
                            verdict.not_checked
                        );
                    }
                } else {
                    for opt in V4_OPTIONAL_NOT_CHECKED {
                        assert!(
                            verdict.not_checked.iter().any(|s| s == opt),
                            "{} ({label}): missing {opt:?} in not_checked: {:?}",
                            v.name,
                            verdict.not_checked
                        );
                    }
                }
                if v.name == "v4-valid-hub-ignores-legacy-sig" {
                    assert!(
                        verdict.warnings.iter().any(|w| w.contains(LEGACY_MANIFEST_SIG_FILE)),
                        "{} ({label}): expected warning about ignored manifest.sig, got {:?}",
                        v.name,
                        verdict.warnings
                    );
                }
            }
        }
    }
    assert!(failures.is_empty(), "v4 vector mismatches:\n{}", failures.join("\n"));
}

#[test]
fn every_v4_bundle_directory_has_an_expected_result() {
    let root = v4_root();
    let expected: ExpectedV4 =
        parse_strict(&std::fs::read(root.join("expected.json")).expect("read v4 expected.json"))
            .expect("parse v4 expected.json");
    let mut names: Vec<String> = expected.vectors.iter().map(|v| v.name.clone()).collect();
    names.sort();
    let mut dirs: Vec<String> = std::fs::read_dir(root.join("bundles"))
        .expect("read v4 bundles dir")
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    dirs.sort();
    assert_eq!(names, dirs);
}

/// Independent pure-Rust verification of RFC 8410 Ed25519 SPKI PEM, DSSE v1.0
/// PAE framing, PureEdDSA, and in-toto Statement v1 format (built to those
/// wire specifications; not executed against the `cosign` binary).
#[test]
fn pure_rust_offline_spki_pem_and_pae_format() {
    let dir = v4_root().join("bundles/v4-valid-hub");
    let manifest_bytes = std::fs::read(dir.join("manifest.json")).expect("read manifest.json");
    let dsse_bytes = std::fs::read(dir.join(ATTESTATION_DSSE_FILE)).expect("read attestation.dsse.json");

    let sk = SigningKey::from_bytes(&FIXTURE_SEED);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let pem = ed25519_public_key_hex_to_pem(&pk_hex).expect("encode spki pem");
    let roundtrip_hex = ed25519_spki_pem_to_public_key_hex(&pem).expect("decode spki pem");
    assert_eq!(roundtrip_hex, pk_hex);

    // Independently parse the DSSE envelope JSON and verify PureEdDSA over raw PAE.
    let env: Value = serde_json::from_slice(&dsse_bytes).expect("parse dsse json");
    let payload_type = env["payloadType"].as_str().expect("payloadType");
    assert_eq!(payload_type, DSSE_PAYLOAD_TYPE_IN_TOTO);
    let payload_b64 = env["payload"].as_str().expect("payload b64");
    let payload_bytes = STANDARD.decode(payload_b64).expect("decode payload");
    let sig_entry = &env["signatures"].as_array().expect("signatures")[0];
    assert_eq!(sig_entry["keyid"].as_str(), Some(FIXTURE_KEY_ID));
    let sig_bytes: [u8; 64] =
        STANDARD.decode(sig_entry["sig"].as_str().expect("sig b64")).expect("decode sig").try_into().unwrap();

    let mut pae =
        format!("DSSEv1 {} {} {} ", payload_type.len(), payload_type, payload_bytes.len()).into_bytes();
    pae.extend_from_slice(&payload_bytes);
    assert_eq!(pae, dsse_pae(payload_type, &payload_bytes));

    let pk_raw: [u8; 32] = hex::decode(&roundtrip_hex).unwrap().try_into().unwrap();
    let vk = VerifyingKey::from_bytes(&pk_raw).expect("valid ed25519 verifying key");
    vk.verify_strict(&pae, &Signature::from_bytes(&sig_bytes))
        .expect("PureEdDSA verification over raw PAE via SPKI PEM must succeed");

    // Verify in-toto Statement v1 binds raw manifest.json bytes and settled predicateType.
    let stmt: Value = serde_json::from_slice(&payload_bytes).expect("parse statement");
    assert_eq!(stmt["_type"].as_str(), Some(IN_TOTO_STATEMENT_V1_TYPE));
    assert_eq!(stmt["predicateType"].as_str(), Some(DEFAULT_UA_V4_PREDICATE_TYPE));
    let manifest_sha = hex::encode(Sha256::digest(&manifest_bytes));
    let subjects = stmt["subject"].as_array().expect("subjects");
    let manifest_subj =
        subjects.iter().find(|s| s["name"].as_str() == Some("manifest.json")).expect("manifest.json subject");
    assert_eq!(manifest_subj["digest"]["sha256"].as_str(), Some(manifest_sha.as_str()));
}

/// Every field in `UaV4BundlePredicate` and its `checkpoint` summary must match
/// `manifest.json` and `ledger/checkpoint.json` (`attestation_predicate_mismatch`).
#[test]
fn v4_predicate_cross_check_rejects_every_field_mutation() {
    let dir = v4_root().join("bundles/v4-valid-hub");
    let manifest_bytes = std::fs::read(dir.join("manifest.json")).unwrap();
    let manifest: Manifest = parse_strict(&manifest_bytes).unwrap();
    let cp_file: CheckpointFile =
        parse_strict(&std::fs::read(dir.join("ledger/checkpoint.json")).unwrap()).unwrap();
    let base_stmt =
        build_v4_statement(&manifest, &manifest_bytes, &cp_file, DEFAULT_UA_V4_PREDICATE_TYPE).unwrap();

    verify_predicate_matches_bundle(&base_stmt.predicate, &manifest, &cp_file)
        .expect("unmodified predicate matches");

    type PredicateMutator = fn(&mut ua_verify::dsse::UaV4BundlePredicate);
    let mutations: &[(&str, PredicateMutator)] = &[
        ("format", |p| p.format = BUNDLE_FORMAT_V3.into()),
        ("canonicalization", |p| p.canonicalization = "legacy".into()),
        ("class", |p| p.class = Class::Org),
        ("org_id", |p| p.org_id = Some("other-org".into())),
        ("artifact_content", |p| p.artifact_content = "inline".into()),
        ("manifest_digest", |p| p.manifest_digest = "00".repeat(32)),
        ("window.end", |p| p.window.end = "2099-01-01T00:00:00Z".into()),
        ("counts.events", |p| p.counts.events += 1),
        ("merkle", |p| {
            p.merkle = Some(UaV4MerkleRef {
                algorithm: "rfc6962-sha256".into(),
                epoch_id: None,
                file: "ledger/merkle.json".into(),
                leaf_canonicalization: CANONICALIZATION_RFC8785_JCS.into(),
                root_hash: "aa".repeat(32),
                tree_size: 1,
            });
        }),
        ("anchor", |p| p.anchor = Some(json!({ "class": "git_commit_ssh" }))),
        ("checkpoint.checkpoint_id", |p| p.checkpoint.checkpoint_id = "cp-other".into()),
        ("checkpoint.class", |p| p.checkpoint.class = Class::Org),
        ("checkpoint.digest", |p| p.checkpoint.digest = "ff".repeat(32)),
        ("checkpoint.format", |p| p.checkpoint.format = "ua.evidence.checkpoint.v99".into()),
        ("checkpoint.hash", |p| p.checkpoint.hash = Some("ee".repeat(32))),
        ("checkpoint.key_id", |p| p.checkpoint.key_id = "k-other".into()),
        ("checkpoint.org_id", |p| p.checkpoint.org_id = Some("acme".into())),
        ("checkpoint.seq", |p| p.checkpoint.seq = Some(9999)),
        ("checkpoint.signed_at", |p| p.checkpoint.signed_at = "2099-01-01T00:00:00Z".into()),
    ];

    for (label, mutate) in mutations {
        let mut pred = base_stmt.predicate.clone();
        mutate(&mut pred);
        let Err(err) = verify_predicate_matches_bundle(&pred, &manifest, &cp_file) else {
            panic!("mutation {label} must fail");
        };
        assert_eq!(err.exit_code, 1, "{label}");
        assert_eq!(err.reason, "attestation_predicate_mismatch", "{label}");
    }
}

/// Follow-up invariant from S2 review: `verify_dsse_envelope` trims
/// `expected_key_id` once at entry.
#[test]
fn v4_verify_dsse_envelope_trims_expected_key_id() {
    let dir = v4_root().join("bundles/v4-valid-hub");
    let dsse_bytes = std::fs::read(dir.join(ATTESTATION_DSSE_FILE)).unwrap();
    let sk = SigningKey::from_bytes(&FIXTURE_SEED);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let trust = Trust {
        anchor: Some(TrustKey { key_id: FIXTURE_KEY_ID.into(), public_key: pk_hex }),
        ..Trust::default()
    };
    let padded_key_id = format!("  {FIXTURE_KEY_ID}\t");
    let verified =
        verify_dsse_envelope(&dsse_bytes, &padded_key_id, &trust).expect("trimmed key_id verifies");
    assert_eq!(verified.authorship, DsseAuthorship::Verified { key_id: FIXTURE_KEY_ID.into() });
}

/// `build_v4_statement` must refuse a manifest with missing/wrong
/// `canonicalization` or non-v4 `format` (never silently default `"rfc8785-jcs"`).
#[test]
fn build_v4_statement_refuses_missing_or_wrong_canonicalization() {
    let dir = v4_root().join("bundles/v4-valid-hub");
    let manifest_bytes = std::fs::read(dir.join("manifest.json")).unwrap();
    let manifest: Manifest = parse_strict(&manifest_bytes).unwrap();
    let cp_file: CheckpointFile =
        parse_strict(&std::fs::read(dir.join("ledger/checkpoint.json")).unwrap()).unwrap();

    let mut missing = manifest.clone();
    missing.canonicalization = None;
    let err = build_v4_statement(&missing, &manifest_bytes, &cp_file, DEFAULT_UA_V4_PREDICATE_TYPE)
        .expect_err("missing canonicalization must fail");
    assert_eq!((err.exit_code, err.reason), (1, "invalid_manifest"));

    let mut wrong = manifest.clone();
    wrong.canonicalization = Some("legacy".into());
    let err = build_v4_statement(&wrong, &manifest_bytes, &cp_file, DEFAULT_UA_V4_PREDICATE_TYPE)
        .expect_err("wrong canonicalization must fail");
    assert_eq!((err.exit_code, err.reason), (1, "invalid_manifest"));

    let mut v3 = manifest.clone();
    v3.format = BUNDLE_FORMAT_V3.into();
    let err = build_v4_statement(&v3, &manifest_bytes, &cp_file, DEFAULT_UA_V4_PREDICATE_TYPE)
        .expect_err("v3 format must fail");
    assert_eq!((err.exit_code, err.reason), (1, "invalid_manifest"));
}

/// `verify_v4_bundle_file_jcs` skips opaque `anchor/commit`, accepts empty
/// `.jsonl`, and rejects missing trailing LF, CRLF, blank lines, pretty-printed
/// JSON, escaped ASCII keys, floats, and unsafe integers.
#[test]
fn v4_bundle_file_jcs_handles_opaque_files_and_jsonl_edges() {
    assert!(verify_v4_bundle_file_jcs("anchor/commit", b"tree 0000\nnot json\r\n").is_ok());
    assert!(verify_v4_bundle_file_jcs("evidence/rows.jsonl", b"").is_ok());
    assert!(verify_v4_bundle_file_jcs("evidence/rows.jsonl", b"{\"a\":1}\n{\"b\":2}\n").is_ok());

    let missing_nl = verify_v4_bundle_file_jcs("evidence/rows.jsonl", b"{\"a\":1}").unwrap_err();
    assert_eq!(missing_nl.reason, "bundle_not_canonical_jcs");

    let missing_nl_multi =
        verify_v4_bundle_file_jcs("ledger/events.jsonl", b"{\"a\":1}\n{\"b\":2}").unwrap_err();
    assert_eq!(missing_nl_multi.reason, "bundle_not_canonical_jcs");

    let crlf = verify_v4_bundle_file_jcs("evidence/rows.jsonl", b"{\"a\":1}\r\n").unwrap_err();
    assert_eq!(crlf.reason, "bundle_not_canonical_jcs");

    let blank = verify_v4_bundle_file_jcs("evidence/rows.jsonl", b"{\"a\":1}\n\n{\"b\":2}\n").unwrap_err();
    assert_eq!(blank.reason, "bundle_not_canonical_jcs");

    let trailing_blank = verify_v4_bundle_file_jcs("evidence/rows.jsonl", b"{\"a\":1}\n\n").unwrap_err();
    assert_eq!(trailing_blank.reason, "bundle_not_canonical_jcs");

    let bare_lf = verify_v4_bundle_file_jcs("evidence/rows.jsonl", b"\n").unwrap_err();
    assert_eq!(bare_lf.reason, "bundle_not_canonical_jcs");

    assert!(verify_v4_bundle_file_jcs("withheld.json", br#"{"classes":{},"total":0}"#).is_ok());
    let escaped =
        verify_v4_bundle_file_jcs("withheld.json", br#"{"classes":{},"t\u006ftal":0}"#).unwrap_err();
    assert_eq!(escaped.reason, "bundle_not_canonical_jcs");

    let float_err = verify_v4_bundle_file_jcs("artifacts/index.json", br#"[{"size":4096.0}]"#).unwrap_err();
    assert_eq!(float_err.reason, "unsupported_json_float");

    let big_int =
        verify_v4_bundle_file_jcs("artifacts/index.json", br#"[{"size":9007199254740993}]"#).unwrap_err();
    assert_eq!(big_int.reason, "integer_out_of_safe_range");
}

/// Without a pinned prior Merkle head, `merkle_consistency` MUST stay in
/// `not_checked` even when `ledger/merkle.json` carries a valid self-reported
/// `consistency_proof`. With a matching pin, `merkle_consistency` is dropped
/// while `external_transparency_log` and `rfc3161_timestamp` remain listed.
#[test]
fn v4_valid_hub_merkle_not_checked_depends_on_pinned_head_and_cli_flags() {
    let dir = v4_root().join("bundles/v4-valid-hub-merkle");
    let no_pin_trust = load_trust(Some("../trust/trust.json"));
    let v_no_pin = verify_bundle(&dir, &no_pin_trust);
    assert!(v_no_pin.ok, "{v_no_pin:?}");
    for opt in V4_OPTIONAL_NOT_CHECKED {
        assert!(v_no_pin.not_checked.iter().any(|s| s == opt), "missing {opt:?}: {:?}", v_no_pin.not_checked);
    }

    let pin_trust = load_trust(Some("trust/merkle-pin-valid.json"));
    let pin = pin_trust.pinned_merkle_heads.first().expect("valid merkle pin");
    let v_pin = verify_bundle(&dir, &pin_trust);
    assert!(v_pin.ok, "{v_pin:?}");
    assert!(!v_pin.not_checked.iter().any(|s| s == "merkle_consistency"), "{:?}", v_pin.not_checked);
    assert!(v_pin.not_checked.iter().any(|s| s == "external_transparency_log"));
    assert!(v_pin.not_checked.iter().any(|s| s == "rfc3161_timestamp"));

    // Exercise standalone `ua-verify` CLI `--pinned-merkle-size` / `--pinned-merkle-root`.
    let base_trust_path = v4_root().join("../trust/trust.json");
    let run = |extra: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_ua-verify"))
            .arg(&dir)
            .arg("--trust-file")
            .arg(&base_trust_path)
            .arg("--json")
            .args(extra)
            .output()
            .expect("run ua-verify")
    };

    let size_s = pin.tree_size.to_string();
    let ok_out = run(&["--pinned-merkle-size", &size_s, "--pinned-merkle-root", &pin.root_hash]);
    assert_eq!(ok_out.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&ok_out.stderr));
    let ok_json: Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    let nc: Vec<&str> = ok_json["not_checked"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    assert!(!nc.contains(&"merkle_consistency"), "not_checked={nc:?}");
    assert!(nc.contains(&"external_transparency_log"));
    assert!(nc.contains(&"rfc3161_timestamp"));

    let wrong_root = "00".repeat(32);
    let bad_out = run(&["--pinned-merkle-size", &size_s, "--pinned-merkle-root", &wrong_root]);
    assert_eq!(bad_out.status.code(), Some(1));
    let bad_json: Value = serde_json::from_slice(&bad_out.stdout).unwrap();
    assert_eq!(bad_json["reason"].as_str(), Some("pinned_merkle_mismatch"));

    let merkle_file: UaV4MerkleFile = parse_strict(&std::fs::read(dir.join(MERKLE_FILE)).unwrap()).unwrap();
    let bigger = (merkle_file.tree_size + 1).to_string();
    let short_out = run(&["--pinned-merkle-size", &bigger, "--pinned-merkle-root", &merkle_file.root_hash]);
    assert_eq!(short_out.status.code(), Some(1));
    let short_json: Value = serde_json::from_slice(&short_out.stdout).unwrap();
    assert_eq!(short_json["reason"].as_str(), Some("shortened_merkle_tree"));

    // Multi-pin CLI check (#3411): when the trust file already carries a larger
    // valid pin and CLI supplies a smaller mismatched pin, the smaller pin must
    // still be checked and refused (`pinned_merkle_mismatch`).
    assert!(merkle_file.tree_size >= 2);
    let pin_trust_path = v4_root().join("trust/merkle-pin-valid.json");
    let events_raw = std::fs::read(dir.join("ledger/events.jsonl")).unwrap();
    let first_leaf = events_raw.split(|&b| b == b'\n').next().unwrap();
    let first_leaf_root = hex::encode(ua_verify::merkle::leaf_hash(first_leaf));

    let multi_ok = std::process::Command::new(env!("CARGO_BIN_EXE_ua-verify"))
        .arg(&dir)
        .arg("--trust-file")
        .arg(&pin_trust_path)
        .arg("--json")
        .args(["--pinned-merkle-size", "1", "--pinned-merkle-root", &first_leaf_root])
        .output()
        .expect("run ua-verify multi-pin ok");
    assert_eq!(multi_ok.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&multi_ok.stderr));

    let multi_bad = std::process::Command::new(env!("CARGO_BIN_EXE_ua-verify"))
        .arg(&dir)
        .arg("--trust-file")
        .arg(&pin_trust_path)
        .arg("--json")
        .args(["--pinned-merkle-size", "1", "--pinned-merkle-root", &wrong_root])
        .output()
        .expect("run ua-verify multi-pin bad");
    assert_eq!(multi_bad.status.code(), Some(1));
    let multi_bad_json: Value = serde_json::from_slice(&multi_bad.stdout).unwrap();
    assert_eq!(multi_bad_json["reason"].as_str(), Some("pinned_merkle_mismatch"));
}

/// #3384 Part 2 (CTO ruling (b)): `build_v4_subjects` and `build_v4_statement`
/// must refuse whitespace-padded, uppercase, and malformed `manifest.files`
/// digests with `invalid_file_digest` instead of silently trimming/lowercasing.
#[test]
fn build_v4_subjects_and_statement_refuse_non_strict_hex_digests() {
    let dir = v4_root().join("bundles/v4-valid-hub");
    let manifest_bytes = std::fs::read(dir.join("manifest.json")).unwrap();
    let manifest: Manifest = parse_strict(&manifest_bytes).unwrap();
    let cp_file: CheckpointFile =
        parse_strict(&std::fs::read(dir.join("ledger/checkpoint.json")).unwrap()).unwrap();
    let good = manifest.files["withheld.json"].clone();

    let alpha_pos = good
        .char_indices()
        .find(|(_, ch)| ch.is_ascii_alphabetic())
        .map(|(i, _)| i)
        .expect("sha256 hex has at least one a-f letter");
    let mixed_case = format!(
        "{}{}{}",
        &good[..alpha_pos],
        good[alpha_pos..alpha_pos + 1].to_ascii_uppercase(),
        &good[alpha_pos + 1..]
    );
    for (label, bad_digest) in [
        ("leading space", format!(" {good}")),
        ("trailing space", format!("{good} ")),
        ("leading and trailing whitespace", format!("  {good}\n")),
        ("uppercase hex", good.to_ascii_uppercase()),
        ("mixed case hex", mixed_case),
        ("too short", good[..63].to_string()),
        ("non-hex char", format!("{}z", &good[..63])),
    ] {
        let mut files = manifest.files.clone();
        files.insert("withheld.json".into(), bad_digest.clone());
        let err = build_v4_subjects(&manifest_bytes, &files)
            .expect_err(&format!("build_v4_subjects must refuse {label}"));
        assert_eq!((err.exit_code, err.reason), (1, "invalid_file_digest"), "{label}");

        let mut m = manifest.clone();
        m.files = files;
        let err = build_v4_statement(&m, &manifest_bytes, &cp_file, DEFAULT_UA_V4_PREDICATE_TYPE)
            .expect_err(&format!("build_v4_statement must refuse {label}"));
        assert_eq!((err.exit_code, err.reason), (1, "invalid_file_digest"), "{label}");
    }
}

// ---------------------------------------------------------------------------
// Deterministic v4 bundle vector generator.
// ---------------------------------------------------------------------------

struct Bundle {
    files: BTreeMap<String, Vec<u8>>,
    manifest: Manifest,
    manifest_bytes: Vec<u8>,
    dsse_bytes: Option<Vec<u8>>,
    legacy_sig: Option<Vec<u8>>,
}

impl Bundle {
    fn from_v3_vector(name: &str) -> Self {
        let src = base_vectors_root().join("bundles").join(name);
        let mut manifest: Manifest =
            parse_strict(&std::fs::read(src.join("manifest.json")).unwrap()).unwrap();
        let mut files = BTreeMap::new();
        for rel in manifest.files.keys() {
            let raw = std::fs::read(src.join(rel)).unwrap();
            let recanon = if rel.ends_with(".jsonl") {
                let text = std::str::from_utf8(&raw).unwrap();
                let mut out = Vec::new();
                for line in text.lines().filter(|l| !l.trim().is_empty()) {
                    let v: Value = parse_strict(line.as_bytes()).unwrap();
                    out.extend_from_slice(&to_jcs_bytes(&v).unwrap());
                    out.push(b'\n');
                }
                out
            } else if rel.starts_with("approvals/") {
                let mut r: Receipt = parse_strict(&raw).unwrap();
                r.receipt_id = r.compute_receipt_id_for_format(BUNDLE_FORMAT_V4).unwrap();
                to_jcs_bytes(&r).unwrap()
            } else {
                let v: Value = parse_strict(&raw).unwrap();
                to_jcs_bytes(&v).unwrap()
            };
            files.insert(rel.clone(), recanon);
        }
        if !files.contains_key(COMPUTATION_DEFINITIONS_FILE) {
            files.insert(COMPUTATION_DEFINITIONS_FILE.into(), b"[]".to_vec());
        }
        manifest.format = BUNDLE_FORMAT_V4.into();
        manifest.canonicalization = Some(CANONICALIZATION_RFC8785_JCS.into());
        manifest.merkle = None;
        let defs: Vec<Value> = parse_strict(&files[COMPUTATION_DEFINITIONS_FILE]).unwrap();
        manifest.counts.computation_definitions = Some(defs.len() as u64);

        let mut b = Self { files, manifest, manifest_bytes: Vec::new(), dsse_bytes: None, legacy_sig: None };
        b.reseal_v4(FIXTURE_SEED, DEFAULT_UA_V4_PREDICATE_TYPE);
        b
    }

    fn reseal_manifest_v4(&mut self) {
        self.manifest.files = self.files.iter().map(|(k, v)| (k.clone(), sha256_hex(v))).collect();
        self.manifest.digest = self.manifest.compute_digest().unwrap();
        self.manifest_bytes = to_jcs_bytes(&self.manifest).unwrap();
    }

    fn reseal_v4(&mut self, seed: [u8; 32], predicate_type: &str) {
        self.reseal_manifest_v4();
        let cp_file: CheckpointFile = parse_strict(&self.files["ledger/checkpoint.json"]).unwrap();
        let stmt =
            build_v4_statement(&self.manifest, &self.manifest_bytes, &cp_file, predicate_type).unwrap();
        let payload_bytes = to_jcs_bytes(&stmt).unwrap();
        let sk = SigningKey::from_bytes(&seed);
        let env =
            sign_dsse_ed25519(&sk, &cp_file.checkpoint.key_id, DSSE_PAYLOAD_TYPE_IN_TOTO, &payload_bytes);
        self.dsse_bytes = Some(to_jcs_bytes(&env).unwrap());
    }

    fn with_merkle(&mut self, prior_size: usize) -> (UaV4MerkleFile, [u8; 32]) {
        let ev_bytes = self.files["ledger/events.jsonl"].clone();
        let leaves: Vec<&[u8]> =
            ev_bytes.strip_suffix(b"\n").expect("events.jsonl ends with LF").split(|&b| b == b'\n').collect();
        let leaf_hashes: Vec<[u8; 32]> = leaves.iter().map(|l| leaf_hash(l)).collect();
        let root = mth_from_hashes(&leaf_hashes);
        let prior_root = mth_from_hashes(&leaf_hashes[..prior_size]);

        let mut inclusion_proofs = Vec::new();
        for (idx, leaf) in leaves.iter().enumerate() {
            let ev: Event = parse_strict(leaf).unwrap();
            if idx == leaves.len() - 1 || (!ev.redacted && ev.channel == "agent.approval.resolved") {
                let proof = inclusion_proof(idx, &leaf_hashes).unwrap();
                inclusion_proofs.push(MerkleInclusionProofEntry {
                    leaf_index: idx as u64,
                    leaf_hash: hex::encode(leaf_hashes[idx]),
                    proof_hashes: proof.iter().map(hex::encode).collect(),
                    seq: ev.seq,
                    ulid: Some(ev.ulid),
                });
            }
        }
        let cons = consistency_proof(prior_size, &leaf_hashes).unwrap();
        let merkle_file = UaV4MerkleFile {
            format: MERKLE_FILE_FORMAT.into(),
            algorithm: MERKLE_ALGORITHM_RFC6962_SHA256.into(),
            leaf_canonicalization: MERKLE_LEAF_CANONICALIZATION_JCS.into(),
            tree_size: leaf_hashes.len() as u64,
            root_hash: hex::encode(root),
            epoch_id: None,
            inclusion_proofs,
            consistency_proof: Some(MerkleConsistencyProofEntry {
                first_tree_size: prior_size as u64,
                first_root_hash: hex::encode(prior_root),
                proof_hashes: cons.iter().map(hex::encode).collect(),
            }),
        };
        self.files.insert(MERKLE_FILE.into(), to_jcs_bytes(&merkle_file).unwrap());
        self.manifest.merkle = Some(UaV4MerkleRef {
            algorithm: MERKLE_ALGORITHM_RFC6962_SHA256.into(),
            epoch_id: None,
            file: MERKLE_FILE.into(),
            leaf_canonicalization: MERKLE_LEAF_CANONICALIZATION_JCS.into(),
            root_hash: hex::encode(root),
            tree_size: leaf_hashes.len() as u64,
        });
        self.reseal_v4(FIXTURE_SEED, DEFAULT_UA_V4_PREDICATE_TYPE);
        (merkle_file, prior_root)
    }

    fn write_to(&self, dir: &Path) {
        if dir.exists() {
            std::fs::remove_dir_all(dir).unwrap();
        }
        std::fs::create_dir_all(dir).unwrap();
        for (rel, bytes) in &self.files {
            let p = dir.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(p, bytes).unwrap();
        }
        std::fs::write(dir.join("manifest.json"), &self.manifest_bytes).unwrap();
        if let Some(dsse) = &self.dsse_bytes {
            std::fs::write(dir.join(ATTESTATION_DSSE_FILE), dsse).unwrap();
        }
        if let Some(sig) = &self.legacy_sig {
            std::fs::write(dir.join(LEGACY_MANIFEST_SIG_FILE), sig).unwrap();
        }
    }
}

#[test]
#[ignore]
fn regenerate_v4_vectors() {
    let root = v4_root();
    let bundles_dir = root.join("bundles");
    if bundles_dir.exists() {
        std::fs::remove_dir_all(&bundles_dir).unwrap();
    }
    std::fs::create_dir_all(&bundles_dir).unwrap();

    let trust = Some("../trust/trust.json".to_string());
    let revoked = Some("../trust/revoked.json".to_string());
    let mut expected = Vec::new();
    let mut add = |name: &str,
                   description: &str,
                   rule: &str,
                   trust_path: Option<String>,
                   exit: u8,
                   reason: Option<&str>,
                   b: &Bundle| {
        b.write_to(&bundles_dir.join(name));
        expected.push(V4Vector {
            name: name.into(),
            description: description.into(),
            rule: rule.into(),
            trust: trust_path,
            exit,
            reason: reason.map(str::to_string),
        });
    };

    // 1. Valid hub v4 bundle.
    let valid_hub = Bundle::from_v3_vector("valid-hub-v3");
    add(
        "v4-valid-hub",
        "Valid ua.evidence.bundle.v4 hub bundle signed with DSSE + in-toto Statement v1 (RFC 8785 JCS).",
        "§14",
        trust.clone(),
        0,
        None,
        &valid_hub,
    );

    // 2. Valid org v4 bundle.
    let valid_org = Bundle::from_v3_vector("valid-org");
    add(
        "v4-valid-org",
        "Valid ua.evidence.bundle.v4 org bundle signed with DSSE + in-toto Statement v1 (RFC 8785 JCS).",
        "§14",
        trust.clone(),
        0,
        None,
        &valid_org,
    );

    // 3. Valid v4 hub bundle with legacy manifest.sig planted on disk (ignored with warning).
    {
        let mut b = Bundle::from_v3_vector("valid-hub-v3");
        b.legacy_sig = Some(b"not-used-in-v4".to_vec());
        add(
            "v4-valid-hub-ignores-legacy-sig",
            "Valid v4 bundle with a legacy manifest.sig file on disk; v4 ignores manifest.sig with a warning.",
            "§14.2",
            trust.clone(),
            0,
            None,
            &b,
        );
    }

    // 4. Unsigned v4 bundle (missing attestation.dsse.json, even with legacy manifest.sig planted).
    {
        let mut b = Bundle::from_v3_vector("valid-hub-v3");
        b.dsse_bytes = None;
        let sk = SigningKey::from_bytes(&FIXTURE_SEED);
        let d: [u8; 32] = hex::decode(&b.manifest.digest).unwrap().try_into().unwrap();
        b.legacy_sig = Some(hex::encode(sk.sign(&d).to_bytes()).into_bytes());
        add(
            "v4-unsigned-missing-dsse",
            "v4 bundle omitting attestation.dsse.json holds back unsigned_bundle even when a valid legacy manifest.sig is planted.",
            "§14.2",
            trust.clone(),
            2,
            Some("unsigned_bundle"),
            &b,
        );
    }

    // 5. Unsigned v4 bundle with tampered file -> exit-1 tamper overrides held-back exit-2.
    {
        let mut b = Bundle::from_v3_vector("valid-hub-v3");
        b.dsse_bytes = None;
        b.files.insert("withheld.json".into(), br#"{"classes":{},"total":999}"#.to_vec());
        add(
            "v4-unsigned-tamper-beats-held-back",
            "Unsigned v4 bundle with a tampered file refuses exit 1 (file_digest_mismatch) ahead of held-back unsigned_bundle.",
            "§14.3",
            trust.clone(),
            1,
            Some("file_digest_mismatch"),
            &b,
        );
    }

    // 6. Valid v4 hub bundle with no trust -> unanchored (exit 2).
    add(
        "v4-unanchored",
        "Valid v4 hub bundle verified with no trust file or pinned key returns unanchored (exit 2).",
        "§14.3",
        None,
        2,
        Some("unanchored"),
        &valid_hub,
    );

    // 7. Valid v4 hub bundle with revoked key -> key_revoked (exit 2).
    add(
        "v4-key-revoked",
        "Valid v4 hub bundle whose signing key is revoked in verifier trust holds back key_revoked (exit 2).",
        "§14.3",
        revoked,
        2,
        Some("key_revoked"),
        &valid_hub,
    );

    // 8. DSSE bad payloadType -> invalid_attestation_envelope (exit 1).
    {
        let mut b = Bundle::from_v3_vector("valid-hub-v3");
        let cp_file: CheckpointFile = parse_strict(&b.files["ledger/checkpoint.json"]).unwrap();
        let stmt = build_v4_statement(&b.manifest, &b.manifest_bytes, &cp_file, DEFAULT_UA_V4_PREDICATE_TYPE)
            .unwrap();
        let payload = to_jcs_bytes(&stmt).unwrap();
        let sk = SigningKey::from_bytes(&FIXTURE_SEED);
        let env = sign_dsse_ed25519(&sk, &cp_file.checkpoint.key_id, "application/json", &payload);
        b.dsse_bytes = Some(to_jcs_bytes(&env).unwrap());
        add(
            "v4-dsse-bad-payload-type",
            "v4 attestation.dsse.json with payloadType != application/vnd.in-toto+json is refused.",
            "§14.3",
            trust.clone(),
            1,
            Some("invalid_attestation_envelope"),
            &b,
        );
    }

    // 9. DSSE signature over SHA-256(PAE) instead of raw PAE -> invalid_manifest_signature (exit 1).
    {
        let mut b = Bundle::from_v3_vector("valid-hub-v3");
        let cp_file: CheckpointFile = parse_strict(&b.files["ledger/checkpoint.json"]).unwrap();
        let stmt = build_v4_statement(&b.manifest, &b.manifest_bytes, &cp_file, DEFAULT_UA_V4_PREDICATE_TYPE)
            .unwrap();
        let payload = to_jcs_bytes(&stmt).unwrap();
        let pae = dsse_pae(DSSE_PAYLOAD_TYPE_IN_TOTO, &payload);
        let prehashed = Sha256::digest(&pae);
        let sk = SigningKey::from_bytes(&FIXTURE_SEED);
        let env = DsseEnvelope {
            payload_type: DSSE_PAYLOAD_TYPE_IN_TOTO.into(),
            payload: STANDARD.encode(&payload),
            signatures: vec![DsseSignature {
                keyid: cp_file.checkpoint.key_id.clone(),
                sig: STANDARD.encode(sk.sign(&prehashed).to_bytes()),
            }],
        };
        b.dsse_bytes = Some(to_jcs_bytes(&env).unwrap());
        add(
            "v4-dsse-prehashed-pae-sig",
            "v4 DSSE signature computed over SHA-256(PAE) instead of raw PAE PureEdDSA is refused.",
            "§14.3",
            trust.clone(),
            1,
            Some("invalid_manifest_signature"),
            &b,
        );
    }

    // 10. Valid DSSE signature over non-canonical pretty-printed statement -> attestation_not_canonical_jcs (exit 1).
    {
        let mut b = Bundle::from_v3_vector("valid-hub-v3");
        let cp_file: CheckpointFile = parse_strict(&b.files["ledger/checkpoint.json"]).unwrap();
        let stmt = build_v4_statement(&b.manifest, &b.manifest_bytes, &cp_file, DEFAULT_UA_V4_PREDICATE_TYPE)
            .unwrap();
        let pretty = serde_json::to_vec_pretty(&stmt).unwrap();
        let sk = SigningKey::from_bytes(&FIXTURE_SEED);
        let env = sign_dsse_ed25519(&sk, &cp_file.checkpoint.key_id, DSSE_PAYLOAD_TYPE_IN_TOTO, &pretty);
        b.dsse_bytes = Some(to_jcs_bytes(&env).unwrap());
        add(
            "v4-dsse-noncanonical-jcs-payload",
            "Valid DSSE signature over pretty-printed non-JCS in-toto statement payload is refused.",
            "§14.3",
            trust.clone(),
            1,
            Some("attestation_not_canonical_jcs"),
            &b,
        );
    }

    // 11. Valid DSSE sig over statement missing a file in subject -> attestation_subject_mismatch (exit 1).
    {
        let mut b = Bundle::from_v3_vector("valid-hub-v3");
        let cp_file: CheckpointFile = parse_strict(&b.files["ledger/checkpoint.json"]).unwrap();
        let mut stmt =
            build_v4_statement(&b.manifest, &b.manifest_bytes, &cp_file, DEFAULT_UA_V4_PREDICATE_TYPE)
                .unwrap();
        stmt.subject.retain(|s| s.name != "withheld.json");
        let payload = to_jcs_bytes(&stmt).unwrap();
        let sk = SigningKey::from_bytes(&FIXTURE_SEED);
        let env = sign_dsse_ed25519(&sk, &cp_file.checkpoint.key_id, DSSE_PAYLOAD_TYPE_IN_TOTO, &payload);
        b.dsse_bytes = Some(to_jcs_bytes(&env).unwrap());
        add(
            "v4-statement-subject-missing-file",
            "Valid DSSE attestation whose in-toto subject omits a manifest.files entry is refused.",
            "§14.3",
            trust.clone(),
            1,
            Some("attestation_subject_mismatch"),
            &b,
        );
    }

    // 12. Valid DSSE sig over statement with mismatched predicate.counts -> attestation_predicate_mismatch (exit 1).
    {
        let mut b = Bundle::from_v3_vector("valid-hub-v3");
        let cp_file: CheckpointFile = parse_strict(&b.files["ledger/checkpoint.json"]).unwrap();
        let mut stmt =
            build_v4_statement(&b.manifest, &b.manifest_bytes, &cp_file, DEFAULT_UA_V4_PREDICATE_TYPE)
                .unwrap();
        stmt.predicate.counts.events += 1;
        let payload = to_jcs_bytes(&stmt).unwrap();
        let sk = SigningKey::from_bytes(&FIXTURE_SEED);
        let env = sign_dsse_ed25519(&sk, &cp_file.checkpoint.key_id, DSSE_PAYLOAD_TYPE_IN_TOTO, &payload);
        b.dsse_bytes = Some(to_jcs_bytes(&env).unwrap());
        add(
            "v4-statement-predicate-mismatch",
            "Valid DSSE attestation whose predicate.counts disagrees with manifest.json is refused.",
            "§14.3",
            trust.clone(),
            1,
            Some("attestation_predicate_mismatch"),
            &b,
        );
    }

    // 13. Valid DSSE sig over statement with unknown predicateType -> unsupported_predicate_type (exit 2).
    {
        let mut b = Bundle::from_v3_vector("valid-hub-v3");
        b.reseal_v4(FIXTURE_SEED, "https://example.com/evidence/bundle/v99");
        add(
            "v4-statement-unsupported-predicate-type",
            "Valid DSSE attestation carrying an unrecognized predicateType URI holds back unsupported_predicate_type (exit 2).",
            "§14.3",
            trust.clone(),
            2,
            Some("unsupported_predicate_type"),
            &b,
        );
    }

    // 14. v4 manifest omitting canonicalization -> invalid_manifest (exit 1).
    {
        let mut b = Bundle::from_v3_vector("valid-hub-v3");
        b.manifest.canonicalization = None;
        b.reseal_manifest_v4();
        add(
            "v4-manifest-missing-canonicalization",
            "v4 manifest omitting canonicalization=\"rfc8785-jcs\" is refused.",
            "§14.2",
            trust.clone(),
            1,
            Some("invalid_manifest"),
            &b,
        );
    }

    // 15. v4 manifest listing attestation.dsse.json in manifest.files -> invalid_manifest_path (exit 1).
    {
        let mut b = Bundle::from_v3_vector("valid-hub-v3");
        let dsse = b.dsse_bytes.clone().unwrap();
        b.manifest.files.insert(ATTESTATION_DSSE_FILE.into(), sha256_hex(&dsse));
        b.manifest.digest = b.manifest.compute_digest().unwrap();
        b.manifest_bytes = to_jcs_bytes(&b.manifest).unwrap();
        add(
            "v4-manifest-lists-attestation-dsse",
            "v4 manifest listing attestation.dsse.json in manifest.files is refused (invalid_manifest_path).",
            "§14.2",
            trust.clone(),
            1,
            Some("invalid_manifest_path"),
            &b,
        );
    }

    // 16. v3 manifest carrying canonicalization -> invalid_manifest (exit 1).
    {
        let src = base_vectors_root().join("bundles/valid-hub-v3");
        let mut m: Manifest = parse_strict(&std::fs::read(src.join("manifest.json")).unwrap()).unwrap();
        let mut files = BTreeMap::new();
        for rel in m.files.keys() {
            files.insert(rel.clone(), std::fs::read(src.join(rel)).unwrap());
        }
        m.canonicalization = Some(CANONICALIZATION_RFC8785_JCS.into());
        m.digest = m.compute_digest().unwrap();
        let manifest_bytes = to_canonical_bytes(&m).unwrap();
        let sk = SigningKey::from_bytes(&FIXTURE_SEED);
        let d: [u8; 32] = hex::decode(&m.digest).unwrap().try_into().unwrap();
        let b = Bundle {
            files,
            manifest: m,
            manifest_bytes,
            dsse_bytes: None,
            legacy_sig: Some(hex::encode(sk.sign(&d).to_bytes()).into_bytes()),
        };
        add(
            "v4-v3-manifest-forbids-canonicalization",
            "v3 manifest carrying v4-only canonicalization field is refused (invalid_manifest).",
            "§14.2",
            trust.clone(),
            1,
            Some("invalid_manifest"),
            &b,
        );
    }

    // 17. v4 bundle file containing an integer outside IEEE 754 safe range -> integer_out_of_safe_range (exit 1).
    {
        let mut b = Bundle::from_v3_vector("valid-hub-v3");
        let mut arts: Vec<Value> = parse_strict(&b.files["artifacts/index.json"]).unwrap();
        arts[0]["size"] = json!(9_007_199_254_740_993_i64);
        b.files.insert("artifacts/index.json".into(), to_canonical_bytes(&arts).unwrap());
        b.reseal_v4(FIXTURE_SEED, DEFAULT_UA_V4_PREDICATE_TYPE);
        add(
            "v4-unsafe-integer-file",
            "v4 bundle whose artifacts/index.json carries integer 2^53 + 1 is refused (integer_out_of_safe_range).",
            "§14.1",
            trust.clone(),
            1,
            Some("integer_out_of_safe_range"),
            &b,
        );
    }

    // 18. v4 bundle file containing a floating-point number -> unsupported_json_float (exit 1).
    {
        let mut b = Bundle::from_v3_vector("valid-hub-v3");
        let mut arts: Vec<Value> = parse_strict(&b.files["artifacts/index.json"]).unwrap();
        arts[0]["size"] = json!(4096.0);
        b.files.insert("artifacts/index.json".into(), serde_json::to_vec(&arts).unwrap());
        b.reseal_v4(FIXTURE_SEED, DEFAULT_UA_V4_PREDICATE_TYPE);
        add(
            "v4-float-file",
            "v4 bundle whose artifacts/index.json carries float 4096.0 is refused (unsupported_json_float).",
            "§14.1",
            trust.clone(),
            1,
            Some("unsupported_json_float"),
            &b,
        );
    }

    // 19. v4 bundle file with non-canonical JSON escape ("\u0074otal" in withheld.json) -> bundle_not_canonical_jcs (exit 1).
    {
        let mut b = Bundle::from_v3_vector("valid-hub-v3");
        let text = String::from_utf8(b.files["withheld.json"].clone()).unwrap();
        let mutated = text.replace("\"total\"", "\"\\u0074otal\"");
        assert_ne!(text, mutated);
        b.files.insert("withheld.json".into(), mutated.into_bytes());
        b.reseal_v4(FIXTURE_SEED, DEFAULT_UA_V4_PREDICATE_TYPE);
        add(
            "v4-non-canonical-file",
            "v4 bundle whose withheld.json uses a non-canonical Unicode escape (\\u0074otal) is refused (bundle_not_canonical_jcs).",
            "§14.1",
            trust.clone(),
            1,
            Some("bundle_not_canonical_jcs"),
            &b,
        );
    }

    // 20. v4 bundle with pretty-printed manifest.json (resealed with valid DSSE signature) -> bundle_not_canonical_jcs (exit 1).
    {
        let mut b = Bundle::from_v3_vector("valid-hub-v3");
        b.manifest_bytes = serde_json::to_vec_pretty(&b.manifest).unwrap();
        let cp_file: CheckpointFile = parse_strict(&b.files["ledger/checkpoint.json"]).unwrap();
        let stmt = build_v4_statement(&b.manifest, &b.manifest_bytes, &cp_file, DEFAULT_UA_V4_PREDICATE_TYPE)
            .unwrap();
        let payload_bytes = to_jcs_bytes(&stmt).unwrap();
        let sk = SigningKey::from_bytes(&FIXTURE_SEED);
        let env =
            sign_dsse_ed25519(&sk, &cp_file.checkpoint.key_id, DSSE_PAYLOAD_TYPE_IN_TOTO, &payload_bytes);
        b.dsse_bytes = Some(to_jcs_bytes(&env).unwrap());
        add(
            "v4-non-canonical-manifest",
            "v4 bundle whose manifest.json is pretty-printed instead of canonical RFC 8785 JCS is refused (bundle_not_canonical_jcs).",
            "§14.1",
            trust.clone(),
            1,
            Some("bundle_not_canonical_jcs"),
            &b,
        );
    }

    // 21. v4 bundle whose non-empty ledger/events.jsonl omits the trailing LF newline -> bundle_not_canonical_jcs (exit 1).
    {
        let mut b = Bundle::from_v3_vector("valid-hub-v3");
        let events = b.files["ledger/events.jsonl"].clone();
        let stripped = events.strip_suffix(b"\n").expect("events.jsonl ends with LF").to_vec();
        assert!(!stripped.is_empty());
        b.files.insert("ledger/events.jsonl".into(), stripped);
        b.reseal_v4(FIXTURE_SEED, DEFAULT_UA_V4_PREDICATE_TYPE);
        add(
            "v4-jsonl-missing-trailing-newline",
            "v4 bundle whose non-empty ledger/events.jsonl omits its trailing LF newline is refused (bundle_not_canonical_jcs).",
            "§14.1",
            trust.clone(),
            1,
            Some("bundle_not_canonical_jcs"),
            &b,
        );
    }

    // 22. Valid v4 hub bundle with RFC 6962 Merkle checkpoint (inclusion + consistency proofs) + pinned Merkle trust.
    let v4_trust_dir = root.join("trust");
    std::fs::create_dir_all(&v4_trust_dir).unwrap();
    let sk = SigningKey::from_bytes(&FIXTURE_SEED);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let write_merkle_trust = |filename: &str, pin: PinnedMerkleHead| -> String {
        let tf = TrustFile {
            keys: vec![TrustKey { key_id: FIXTURE_KEY_ID.into(), public_key: pk_hex.clone() }],
            revoked_key_ids: Vec::new(),
            signed_checkpoints: Vec::new(),
            git_anchor_keys: Vec::new(),
            pinned_merkle_heads: vec![pin],
        };
        let json = serde_json::to_string_pretty(&tf).unwrap() + "\n";
        std::fs::write(v4_trust_dir.join(filename), json).unwrap();
        format!("trust/{filename}")
    };

    let mut merkle_hub = Bundle::from_v3_vector("valid-hub-v3");
    let prior_size = 3usize;
    let (merkle_file, prior_root) = merkle_hub.with_merkle(prior_size);
    let pin_valid_rel = write_merkle_trust(
        "merkle-pin-valid.json",
        PinnedMerkleHead { tree_size: prior_size as u64, root_hash: hex::encode(prior_root) },
    );
    let pin_mismatch_rel = write_merkle_trust(
        "merkle-pin-mismatch.json",
        PinnedMerkleHead { tree_size: prior_size as u64, root_hash: "00".repeat(32) },
    );
    let pin_shortened_rel = write_merkle_trust(
        "merkle-pin-shortened.json",
        PinnedMerkleHead { tree_size: merkle_file.tree_size + 1, root_hash: merkle_file.root_hash.clone() },
    );

    add(
        "v4-valid-hub-merkle",
        "Valid signed ua.evidence.bundle.v4 hub bundle with ledger/merkle.json (inclusion + consistency proofs) verified against a pinned prior Merkle head.",
        "§14.4",
        Some(pin_valid_rel),
        0,
        None,
        &merkle_hub,
    );

    // 23. Tampered Merkle root hash -> merkle_root_mismatch (exit 1).
    {
        let mut b = Bundle::from_v3_vector("valid-hub-v3");
        let (mut mf, _) = b.with_merkle(prior_size);
        let bad_root = "ff".repeat(32);
        mf.root_hash = bad_root.clone();
        b.files.insert(MERKLE_FILE.into(), to_jcs_bytes(&mf).unwrap());
        b.manifest.merkle.as_mut().unwrap().root_hash = bad_root;
        b.reseal_v4(FIXTURE_SEED, DEFAULT_UA_V4_PREDICATE_TYPE);
        add(
            "v4-merkle-root-mismatch",
            "v4 Merkle bundle whose ledger/merkle.json root_hash disagrees with recomputed MTH(events.jsonl) is refused (merkle_root_mismatch).",
            "§14.4",
            trust.clone(),
            1,
            Some("merkle_root_mismatch"),
            &b,
        );
    }

    // 24. Tampered Merkle inclusion proof hash -> merkle_inclusion_invalid (exit 1).
    {
        let mut b = Bundle::from_v3_vector("valid-hub-v3");
        let (mut mf, _) = b.with_merkle(prior_size);
        let first_proof = &mut mf.inclusion_proofs[0].proof_hashes[0];
        let mut raw = hex::decode(&first_proof).unwrap();
        raw[0] ^= 0x01;
        *first_proof = hex::encode(raw);
        b.files.insert(MERKLE_FILE.into(), to_jcs_bytes(&mf).unwrap());
        b.reseal_v4(FIXTURE_SEED, DEFAULT_UA_V4_PREDICATE_TYPE);
        add(
            "v4-merkle-inclusion-tamper",
            "v4 Merkle bundle whose ledger/merkle.json inclusion_proofs[0] has a flipped bit is refused (merkle_inclusion_invalid).",
            "§14.4",
            trust.clone(),
            1,
            Some("merkle_inclusion_invalid"),
            &b,
        );
    }

    // 25. Tampered Merkle consistency proof -> merkle_consistency_invalid (exit 1).
    {
        let mut b = Bundle::from_v3_vector("valid-hub-v3");
        let (mut mf, _) = b.with_merkle(prior_size);
        mf.consistency_proof.as_mut().unwrap().first_root_hash = "00".repeat(32);
        b.files.insert(MERKLE_FILE.into(), to_jcs_bytes(&mf).unwrap());
        b.reseal_v4(FIXTURE_SEED, DEFAULT_UA_V4_PREDICATE_TYPE);
        add(
            "v4-merkle-consistency-tamper",
            "v4 Merkle bundle carrying a forged consistency_proof is refused (merkle_consistency_invalid).",
            "§14.4",
            trust.clone(),
            1,
            Some("merkle_consistency_invalid"),
            &b,
        );
    }

    // 26. Valid self-consistent Merkle bundle contradicting verifier-pinned prior root -> pinned_merkle_mismatch (exit 1).
    add(
        "v4-merkle-pinned-mismatch",
        "Valid self-consistent v4 Merkle bundle contradicting verifier's pinned prior Merkle head is refused (pinned_merkle_mismatch).",
        "§14.4",
        Some(pin_mismatch_rel),
        1,
        Some("pinned_merkle_mismatch"),
        &merkle_hub,
    );

    // 27. Valid self-consistent Merkle bundle smaller than verifier-pinned tree_size -> shortened_merkle_tree (exit 1).
    add(
        "v4-merkle-shortened-tree",
        "Valid self-consistent v4 Merkle bundle with tree_size smaller than verifier's pinned Merkle head is refused (shortened_merkle_tree).",
        "§14.4",
        Some(pin_shortened_rel),
        1,
        Some("shortened_merkle_tree"),
        &merkle_hub,
    );

    // 28. v4 bundle whose manifest.files carries whitespace-padded SHA-256 digest -> invalid_file_digest (exit 1).
    {
        let mut b = Bundle::from_v3_vector("valid-hub-v3");
        let good = b.manifest.files["withheld.json"].clone();
        b.manifest.files.insert("withheld.json".into(), format!("  {good}  "));
        b.manifest.digest = b.manifest.compute_digest().unwrap();
        b.manifest_bytes = to_jcs_bytes(&b.manifest).unwrap();
        add(
            "v4-padded-file-digest",
            "v4 bundle whose manifest.files entry carries whitespace padding around a 64-hex digest is refused (invalid_file_digest).",
            "§14.2",
            trust.clone(),
            1,
            Some("invalid_file_digest"),
            &b,
        );
    }

    // 29. v4 bundle whose manifest.files carries uppercase SHA-256 hex digest -> invalid_file_digest (exit 1).
    {
        let mut b = Bundle::from_v3_vector("valid-hub-v3");
        let good = b.manifest.files["withheld.json"].clone();
        b.manifest.files.insert("withheld.json".into(), good.to_ascii_uppercase());
        b.manifest.digest = b.manifest.compute_digest().unwrap();
        b.manifest_bytes = to_jcs_bytes(&b.manifest).unwrap();
        add(
            "v4-uppercase-file-digest",
            "v4 bundle whose manifest.files entry carries uppercase hex characters is refused (invalid_file_digest).",
            "§14.2",
            trust,
            1,
            Some("invalid_file_digest"),
            &b,
        );
    }

    let doc = ExpectedV4 {
        spec_version: ua_verify::SPEC_VERSION.into(),
        bundle_format: BUNDLE_FORMAT_V4.into(),
        predicate_type: DEFAULT_UA_V4_PREDICATE_TYPE.into(),
        vectors: expected,
    };
    let json = serde_json::to_string_pretty(&doc).unwrap() + "\n";
    std::fs::write(root.join("expected.json"), json).unwrap();
}
