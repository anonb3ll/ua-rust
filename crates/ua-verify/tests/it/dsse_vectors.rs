//! Blocking invariant tests for DSSE v1.0, shared PAE, PureEdDSA, in-toto
//! Statement v1, `manifest.sig` v4 ignorance, revoked co-signer reporting, and
//! SPKI Ed25519 PEM (`docs/evidence-v4-design.md` §3.4–§3.5 & §8).

use std::collections::BTreeMap;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use ed25519_dalek::{Signer, SigningKey};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ua_verify::canonical::{parse_strict, sha256_hex};
use ua_verify::dsse::{
    ATTESTATION_DSSE_FILE, BUNDLE_FORMAT_V4, CANONICALIZATION_RFC8785_JCS, DEFAULT_UA_V4_PREDICATE_TYPE,
    DSSE_PAYLOAD_TYPE_IN_TOTO, DsseAuthorship, DsseEnvelope, DsseSignature, IN_TOTO_STATEMENT_V1_TYPE,
    InTotoStatement, LEGACY_MANIFEST_SIG_FILE, UaV4BundlePredicate, UaV4CheckpointSummary, V4AuthorshipFile,
    build_v4_subjects, cosign_dsse_ed25519, dsse_pae, ed25519_public_key_hex_to_pem,
    ed25519_public_key_hex_to_spki_der, ed25519_spki_pem_to_public_key_hex,
    parse_and_verify_in_toto_statement, sign_dsse_ed25519, v4_authorship_file, verify_dsse_envelope,
    verify_statement_binds_manifest,
};
use ua_verify::jcs::to_jcs_bytes;
use ua_verify::model::{ARTIFACT_CONTENT_HASH_ONLY, CHECKPOINT_FORMAT, Class, Counts, Window};
use ua_verify::{Trust, TrustKey};

const FIXTURE_KEY_ID: &str = "k-fixture-1";
const FIXTURE_SEED: [u8; 32] = [0x42; 32];
const COSIGNER_KEY_ID: &str = "k-cosigner-2";
const COSIGNER_SEED: [u8; 32] = [0x55; 32];

#[derive(Debug, Deserialize)]
struct PrimitivesFile {
    dsse_pae: Vec<PaeVector>,
    spki_pem: Vec<PemVector>,
}

#[derive(Debug, Deserialize)]
struct PaeVector {
    name: String,
    payload_type: String,
    payload: String,
    pae: String,
    sha256: String,
}

#[derive(Debug, Deserialize)]
struct PemVector {
    name: String,
    seed_fill_byte: u8,
    public_key_hex: String,
    spki_der_hex: String,
    pem: String,
}

fn load_primitives() -> PrimitivesFile {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/evidence/vectors/v4/primitives.json");
    parse_strict(&std::fs::read(&path).expect("read v4 primitives.json")).expect("parse v4 primitives.json")
}

fn key_pair(seed: [u8; 32]) -> (SigningKey, String) {
    let sk = SigningKey::from_bytes(&seed);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    (sk, pk_hex)
}

fn trust_with_anchor(key_id: &str, pk_hex: &str) -> Trust {
    Trust { anchor: Some(TrustKey { key_id: key_id.into(), public_key: pk_hex.into() }), ..Trust::default() }
}

fn sample_statement_and_manifest() -> (Vec<u8>, BTreeMap<String, String>, InTotoStatement<UaV4BundlePredicate>)
{
    let manifest_raw = br#"{"artifact_content":"hash_only","canonicalization":"rfc8785-jcs","class":"hub","format":"ua.evidence.bundle.v4"}"#.to_vec();
    let mut files = BTreeMap::new();
    files.insert("artifacts/index.json".into(), "11".repeat(32));
    files.insert("computations/definitions.json".into(), "22".repeat(32));
    files.insert("evidence/rows.jsonl".into(), "33".repeat(32));
    files.insert("ledger/checkpoint.json".into(), "44".repeat(32));
    files.insert("ledger/events.jsonl".into(), "55".repeat(32));
    files.insert("policy/revisions.json".into(), "66".repeat(32));
    files.insert("withheld.json".into(), "77".repeat(32));

    let stmt = InTotoStatement {
        statement_type: IN_TOTO_STATEMENT_V1_TYPE.into(),
        subject: build_v4_subjects(&manifest_raw, &files).expect("valid v4 subjects"),
        predicate_type: DEFAULT_UA_V4_PREDICATE_TYPE.into(),
        predicate: UaV4BundlePredicate {
            anchor: None,
            artifact_content: ARTIFACT_CONTENT_HASH_ONLY.into(),
            canonicalization: CANONICALIZATION_RFC8785_JCS.into(),
            checkpoint: UaV4CheckpointSummary {
                checkpoint_id: "cp-1".into(),
                class: Class::Hub,
                digest: "aa".repeat(32),
                format: CHECKPOINT_FORMAT.into(),
                hash: Some("bb".repeat(32)),
                key_id: FIXTURE_KEY_ID.into(),
                org_id: None,
                seq: Some(1),
                signed_at: "2026-12-27T00:00:00Z".into(),
            },
            class: Class::Hub,
            counts: Counts {
                events: 1,
                redacted_events: 0,
                unhashed_legacy_prefix: 0,
                approvals: 0,
                evidence_rows: 0,
                policy_revisions: 0,
                artifacts: 0,
                withheld_total: 0,
                computation_definitions: Some(0),
            },
            format: BUNDLE_FORMAT_V4.into(),
            manifest_digest: "cc".repeat(32),
            merkle: None,
            org_id: None,
            window: Window { start: "2026-12-27T00:00:00Z".into(), end: "2026-12-27T00:00:00Z".into() },
        },
    };
    (manifest_raw, files, stmt)
}

#[test]
fn pinned_pae_and_spki_pem_vectors_match() {
    let prim = load_primitives();
    for v in &prim.dsse_pae {
        let got = dsse_pae(&v.payload_type, v.payload.as_bytes());
        assert_eq!(got, v.pae.as_bytes(), "{}: PAE bytes mismatch", v.name);
        assert_eq!(sha256_hex(&got), v.sha256, "{}: PAE sha256 mismatch", v.name);
    }
    for v in &prim.spki_pem {
        let (_sk, pk_hex) = key_pair([v.seed_fill_byte; 32]);
        assert_eq!(pk_hex, v.public_key_hex, "{}: pubkey hex mismatch", v.name);
        let der = ed25519_public_key_hex_to_spki_der(&pk_hex).expect("spki der");
        assert_eq!(hex::encode(der), v.spki_der_hex, "{}: spki der mismatch", v.name);
        let pem = ed25519_public_key_hex_to_pem(&pk_hex).expect("pem");
        assert_eq!(pem, v.pem, "{}: pem mismatch", v.name);
        let decoded = ed25519_spki_pem_to_public_key_hex(&pem).expect("decode pem");
        assert_eq!(decoded, v.public_key_hex, "{}: pem round-trip mismatch", v.name);
    }
}

#[test]
fn valid_dsse_and_in_toto_statement_verify_end_to_end() {
    let (sk, pk_hex) = key_pair(FIXTURE_SEED);
    let (manifest_raw, files, stmt) = sample_statement_and_manifest();
    let payload_bytes = to_jcs_bytes(&stmt).expect("jcs statement");
    let env = sign_dsse_ed25519(&sk, FIXTURE_KEY_ID, DSSE_PAYLOAD_TYPE_IN_TOTO, &payload_bytes);
    let env_bytes = to_jcs_bytes(&env).expect("jcs envelope");

    let verified =
        verify_dsse_envelope(&env_bytes, FIXTURE_KEY_ID, &trust_with_anchor(FIXTURE_KEY_ID, &pk_hex))
            .expect("valid dsse");
    assert_eq!(verified.authorship, DsseAuthorship::Verified { key_id: FIXTURE_KEY_ID.into() });
    assert!(verified.revoked_cosigners.is_empty());
    assert!(verified.unverified_cosigners.is_empty());
    assert!(verified.warnings.is_empty());

    let parsed = parse_and_verify_in_toto_statement(&verified.payload_bytes, DEFAULT_UA_V4_PREDICATE_TYPE)
        .expect("valid statement");
    assert_eq!(parsed, stmt);
    verify_statement_binds_manifest(&parsed, &manifest_raw, &files).expect("subject bijection");
}

#[test]
fn prehashed_sha256_of_pae_is_refused() {
    // Blocking invariant: signing SHA-256(PAE) instead of raw PAE MUST fail.
    let (sk, pk_hex) = key_pair(FIXTURE_SEED);
    let (_manifest_raw, _files, stmt) = sample_statement_and_manifest();
    let payload_bytes = to_jcs_bytes(&stmt).expect("jcs statement");
    let pae = dsse_pae(DSSE_PAYLOAD_TYPE_IN_TOTO, &payload_bytes);
    let prehashed = Sha256::digest(&pae);
    let bad_sig = sk.sign(&prehashed);
    let env = DsseEnvelope {
        payload_type: DSSE_PAYLOAD_TYPE_IN_TOTO.into(),
        payload: STANDARD.encode(&payload_bytes),
        signatures: vec![DsseSignature {
            keyid: FIXTURE_KEY_ID.into(),
            sig: STANDARD.encode(bad_sig.to_bytes()),
        }],
    };
    let env_bytes = to_jcs_bytes(&env).unwrap();
    let err = verify_dsse_envelope(&env_bytes, FIXTURE_KEY_ID, &trust_with_anchor(FIXTURE_KEY_ID, &pk_hex))
        .expect_err("SHA-256(PAE) must be refused");
    assert_eq!(err.exit_code, 1);
    assert_eq!(err.reason, "invalid_manifest_signature");
}

#[test]
fn non_canonical_payload_is_refused_even_under_valid_dsse_signature() {
    // Blocking invariant: valid DSSE signature over non-canonical JCS payload
    // (pretty-printed or UTF-8-sorted instead of UTF-16-sorted) MUST fail.
    let (sk, pk_hex) = key_pair(FIXTURE_SEED);
    let (_manifest_raw, _files, stmt) = sample_statement_and_manifest();
    let pretty_payload = serde_json::to_vec_pretty(&stmt).unwrap();
    let env = sign_dsse_ed25519(&sk, FIXTURE_KEY_ID, DSSE_PAYLOAD_TYPE_IN_TOTO, &pretty_payload);
    let env_bytes = to_jcs_bytes(&env).unwrap();

    let verified =
        verify_dsse_envelope(&env_bytes, FIXTURE_KEY_ID, &trust_with_anchor(FIXTURE_KEY_ID, &pk_hex))
            .expect("dsse envelope itself is well-formed");
    let err = parse_and_verify_in_toto_statement(&verified.payload_bytes, DEFAULT_UA_V4_PREDICATE_TYPE)
        .expect_err("non-canonical payload must be refused");
    assert_eq!(err.exit_code, 1);
    assert_eq!(err.reason, "attestation_not_canonical_jcs");
}

#[test]
fn bad_base64_in_payload_uses_one_refusal_code() {
    // Review invariant: every bad base64 form in `envelope.payload` uses
    // one consistent refusal code (`invalid_attestation_envelope`, exit 1).
    let (sk, pk_hex) = key_pair(FIXTURE_SEED);
    let trust = trust_with_anchor(FIXTURE_KEY_ID, &pk_hex);
    let dummy_sig = STANDARD.encode(sk.sign(b"dummy").to_bytes());
    let sample_payload = b"{\"_type\":\"https://in-toto.io/Statement/v1\"}";
    let unpadded = STANDARD_NO_PAD.encode(sample_payload);
    assert_ne!(unpadded, STANDARD.encode(sample_payload));
    let with_space = format!(" {}", STANDARD.encode(sample_payload));

    for bad_payload in ["!!!not-base64!!!".to_string(), unpadded, with_space, "Zm9v\n".to_string()] {
        let env = DsseEnvelope {
            payload_type: DSSE_PAYLOAD_TYPE_IN_TOTO.into(),
            payload: bad_payload.clone(),
            signatures: vec![DsseSignature { keyid: FIXTURE_KEY_ID.into(), sig: dummy_sig.clone() }],
        };
        let env_bytes = to_jcs_bytes(&env).unwrap();
        let err = verify_dsse_envelope(&env_bytes, FIXTURE_KEY_ID, &trust)
            .expect_err(&format!("bad payload base64 {bad_payload:?} must fail"));
        assert_eq!(err.exit_code, 1);
        assert_eq!(err.reason, "invalid_attestation_envelope", "payload={bad_payload:?}");
    }
}

#[test]
fn duplicate_keyid_is_refused() {
    // Blocking invariant: duplicate `keyid` in signatures MUST be refused.
    let (sk, pk_hex) = key_pair(FIXTURE_SEED);
    let (_manifest_raw, _files, stmt) = sample_statement_and_manifest();
    let payload_bytes = to_jcs_bytes(&stmt).unwrap();
    let mut env = sign_dsse_ed25519(&sk, FIXTURE_KEY_ID, DSSE_PAYLOAD_TYPE_IN_TOTO, &payload_bytes);
    let dup = env.signatures[0].clone();
    env.signatures.push(dup);
    let env_bytes = to_jcs_bytes(&env).unwrap();

    for trust in [trust_with_anchor(FIXTURE_KEY_ID, &pk_hex), Trust::default()] {
        let err = verify_dsse_envelope(&env_bytes, FIXTURE_KEY_ID, &trust)
            .expect_err("duplicate keyid must be refused");
        assert_eq!(err.exit_code, 1);
        assert_eq!(err.reason, "invalid_manifest_signature");
    }
}

#[test]
fn revoked_cosigner_is_reported_and_valid_primary_still_verifies() {
    // Blocking invariant: a co-signature from a key in `revoked_key_ids`
    // MUST be reported in `revoked_cosigners` and `warnings`.
    let (sk1, pk1) = key_pair(FIXTURE_SEED);
    let (sk2, _pk2) = key_pair(COSIGNER_SEED);
    let (_manifest_raw, _files, stmt) = sample_statement_and_manifest();
    let payload_bytes = to_jcs_bytes(&stmt).unwrap();
    let mut env = sign_dsse_ed25519(&sk1, FIXTURE_KEY_ID, DSSE_PAYLOAD_TYPE_IN_TOTO, &payload_bytes);
    cosign_dsse_ed25519(&mut env, &sk2, COSIGNER_KEY_ID).expect("cosign");
    let env_bytes = to_jcs_bytes(&env).unwrap();

    let trust = Trust {
        keys: vec![TrustKey { key_id: FIXTURE_KEY_ID.into(), public_key: pk1 }],
        revoked_key_ids: vec![COSIGNER_KEY_ID.into()],
        ..Trust::default()
    };
    let verified = verify_dsse_envelope(&env_bytes, FIXTURE_KEY_ID, &trust).expect("primary valid");
    assert_eq!(verified.authorship, DsseAuthorship::Verified { key_id: FIXTURE_KEY_ID.into() });
    assert_eq!(verified.revoked_cosigners, vec![COSIGNER_KEY_ID.to_string()]);
    assert!(verified.warnings.iter().any(|w| w.contains(COSIGNER_KEY_ID) && w.contains("revoked")));
}

#[test]
fn manifest_sig_is_ignored_in_v4() {
    // Blocking invariant: a planted `manifest.sig` never satisfies v4
    // authorship; without `attestation.dsse.json`, v4 is unsigned.
    assert_eq!(
        v4_authorship_file(&["manifest.json", LEGACY_MANIFEST_SIG_FILE]),
        V4AuthorshipFile::Unsigned { ignored_legacy_manifest_sig: true }
    );
    assert_eq!(
        v4_authorship_file(&["manifest.json"]),
        V4AuthorshipFile::Unsigned { ignored_legacy_manifest_sig: false }
    );
    assert_eq!(
        v4_authorship_file(&["manifest.json", ATTESTATION_DSSE_FILE, LEGACY_MANIFEST_SIG_FILE]),
        V4AuthorshipFile::AttestationDsse { ignored_legacy_manifest_sig: true }
    );
    assert_eq!(
        v4_authorship_file(&["manifest.json", ATTESTATION_DSSE_FILE]),
        V4AuthorshipFile::AttestationDsse { ignored_legacy_manifest_sig: false }
    );
}

#[test]
fn subject_bijection_and_predicate_type_refusals() {
    let (manifest_raw, mut files, mut stmt) = sample_statement_and_manifest();
    // Missing file in subject fails closed.
    let mut missing = stmt.clone();
    missing.subject.pop();
    let err =
        verify_statement_binds_manifest(&missing, &manifest_raw, &files).expect_err("omitted file must fail");
    assert_eq!(err.exit_code, 1);
    assert_eq!(err.reason, "attestation_subject_mismatch");

    // Mutated manifest bytes fail subject check.
    let err = verify_statement_binds_manifest(&stmt, b"{\"mutated\":true}", &files)
        .expect_err("mutated manifest must fail");
    assert_eq!(err.exit_code, 1);
    assert_eq!(err.reason, "attestation_subject_mismatch");

    // Unknown predicateType returns exit 2 (`unsupported_predicate_type`).
    stmt.predicate_type = "https://example.invalid/unknown/v99".into();
    let bytes = to_jcs_bytes(&stmt).unwrap();
    let err = parse_and_verify_in_toto_statement(&bytes, DEFAULT_UA_V4_PREDICATE_TYPE)
        .expect_err("unknown predicateType must return exit 2");
    assert_eq!(err.exit_code, 2);
    assert_eq!(err.reason, "unsupported_predicate_type");

    // Wrong payloadType fails with invalid_attestation_envelope.
    let (sk, pk_hex) = key_pair(FIXTURE_SEED);
    let env = sign_dsse_ed25519(&sk, FIXTURE_KEY_ID, "application/json", b"{}");
    let env_bytes = to_jcs_bytes(&env).unwrap();
    let err = verify_dsse_envelope(&env_bytes, FIXTURE_KEY_ID, &trust_with_anchor(FIXTURE_KEY_ID, &pk_hex))
        .expect_err("wrong payloadType must refuse");
    assert_eq!(err.exit_code, 1);
    assert_eq!(err.reason, "invalid_attestation_envelope");

    // Extra file in manifest_files fails subject check.
    files.insert("extra.json".into(), "88".repeat(32));
    let (_, _, orig_stmt) = sample_statement_and_manifest();
    let err = verify_statement_binds_manifest(&orig_stmt, &manifest_raw, &files)
        .expect_err("extra manifest file must fail");
    assert_eq!(err.exit_code, 1);
    assert_eq!(err.reason, "attestation_subject_mismatch");
}

#[test]
fn trust_holds_and_key_mismatch_behave_per_spec() {
    let (sk, pk_hex) = key_pair(FIXTURE_SEED);
    let (_manifest_raw, _files, stmt) = sample_statement_and_manifest();
    let payload_bytes = to_jcs_bytes(&stmt).unwrap();
    let env = sign_dsse_ed25519(&sk, FIXTURE_KEY_ID, DSSE_PAYLOAD_TYPE_IN_TOTO, &payload_bytes);
    let env_bytes = to_jcs_bytes(&env).unwrap();

    // Unanchored -> HeldBack("unanchored") with payload still available for tamper checks.
    let unanchored = verify_dsse_envelope(&env_bytes, FIXTURE_KEY_ID, &Trust::default()).unwrap();
    assert!(matches!(unanchored.authorship, DsseAuthorship::HeldBack { reason: "unanchored", .. }));
    assert_eq!(unanchored.payload_bytes, payload_bytes);

    // Unknown key in trust file -> HeldBack("unknown_key").
    let other_trust = Trust {
        keys: vec![TrustKey { key_id: "k-other".into(), public_key: pk_hex.clone() }],
        ..Trust::default()
    };
    let unknown = verify_dsse_envelope(&env_bytes, FIXTURE_KEY_ID, &other_trust).unwrap();
    assert!(matches!(unknown.authorship, DsseAuthorship::HeldBack { reason: "unknown_key", .. }));

    // Revoked primary key -> HeldBack("key_revoked").
    let revoked_trust = Trust {
        keys: vec![TrustKey { key_id: FIXTURE_KEY_ID.into(), public_key: pk_hex.clone() }],
        revoked_key_ids: vec![FIXTURE_KEY_ID.into()],
        ..Trust::default()
    };
    let revoked = verify_dsse_envelope(&env_bytes, FIXTURE_KEY_ID, &revoked_trust).unwrap();
    assert!(matches!(revoked.authorship, DsseAuthorship::HeldBack { reason: "key_revoked", .. }));

    // Pinned anchor with wrong key_id -> exit 1 `key_mismatch`.
    let err = verify_dsse_envelope(&env_bytes, FIXTURE_KEY_ID, &trust_with_anchor("k-other", &pk_hex))
        .expect_err("pinned key_id mismatch must refuse");
    assert_eq!(err.exit_code, 1);
    assert_eq!(err.reason, "key_mismatch");

    // Malformed PEM rejected cleanly.
    assert!(ed25519_spki_pem_to_public_key_hex("not a pem").is_err());
    let wrong_header =
        format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", STANDARD.encode([0u8; 44]));
    assert!(ed25519_spki_pem_to_public_key_hex(&wrong_header).is_err());

    // Statement with float rejected with unsupported_json_float.
    let float_stmt: Value = json!({ "_type": IN_TOTO_STATEMENT_V1_TYPE, "x": 1.5 });
    let err = parse_and_verify_in_toto_statement(
        serde_json::to_string(&float_stmt).unwrap().as_bytes(),
        DEFAULT_UA_V4_PREDICATE_TYPE,
    )
    .expect_err("float in statement must fail");
    assert_eq!(err.exit_code, 1);
    assert_eq!(err.reason, "unsupported_json_float");
}

#[test]
fn pinned_revoked_key_and_whitespace_trimmed_trust_ids_match_v1_v3() {
    let (sk1, pk1) = key_pair(FIXTURE_SEED);
    let (sk2, _pk2) = key_pair(COSIGNER_SEED);
    let (_manifest_raw, _files, stmt) = sample_statement_and_manifest();
    let payload_bytes = to_jcs_bytes(&stmt).unwrap();
    let mut env = sign_dsse_ed25519(&sk1, FIXTURE_KEY_ID, DSSE_PAYLOAD_TYPE_IN_TOTO, &payload_bytes);
    cosign_dsse_ed25519(&mut env, &sk2, COSIGNER_KEY_ID).expect("cosign");
    let env_bytes = to_jcs_bytes(&env).unwrap();

    // Pinned key that is ALSO in `revoked_key_ids` MUST return HeldBack("key_revoked"),
    // matching v1-v3 (`verify.rs` checks revocation before anchor lookup).
    let pinned_and_revoked = Trust {
        anchor: Some(TrustKey { key_id: FIXTURE_KEY_ID.into(), public_key: pk1.clone() }),
        revoked_key_ids: vec![FIXTURE_KEY_ID.into()],
        ..Trust::default()
    };
    let res = verify_dsse_envelope(&env_bytes, FIXTURE_KEY_ID, &pinned_and_revoked).unwrap();
    assert!(matches!(res.authorship, DsseAuthorship::HeldBack { reason: "key_revoked", .. }));

    // Revoked key id with surrounding whitespace MUST still match both primary and co-signer.
    let ws_revoked_primary = Trust {
        anchor: Some(TrustKey { key_id: format!(" {FIXTURE_KEY_ID} "), public_key: format!(" {pk1} ") }),
        revoked_key_ids: vec![format!("  {FIXTURE_KEY_ID}\t"), format!(" {COSIGNER_KEY_ID} ")],
        ..Trust::default()
    };
    let res = verify_dsse_envelope(&env_bytes, FIXTURE_KEY_ID, &ws_revoked_primary).unwrap();
    assert!(matches!(res.authorship, DsseAuthorship::HeldBack { reason: "key_revoked", .. }));
    assert_eq!(res.revoked_cosigners, vec![COSIGNER_KEY_ID.to_string()]);
    assert!(res.unverified_cosigners.is_empty());

    // Trusted anchor / trust-file key id with surrounding whitespace verifies cleanly.
    let ws_anchor = Trust {
        anchor: Some(TrustKey { key_id: format!(" {FIXTURE_KEY_ID} "), public_key: format!(" {pk1} ") }),
        ..Trust::default()
    };
    let res = verify_dsse_envelope(&env_bytes, FIXTURE_KEY_ID, &ws_anchor).unwrap();
    assert_eq!(res.authorship, DsseAuthorship::Verified { key_id: FIXTURE_KEY_ID.into() });
    assert!(res.revoked_cosigners.is_empty());
    assert_eq!(res.unverified_cosigners, vec![COSIGNER_KEY_ID.to_string()]);
    assert!(res.warnings.iter().any(|w| w.contains(COSIGNER_KEY_ID) && w.contains("not verified")));

    // Trust carrying ONLY a revocation list (no anchor, no keys) answers `unanchored`
    // for a non-revoked key, matching v1-v3.
    let revocations_only = Trust { revoked_key_ids: vec!["k-some-other-revoked".into()], ..Trust::default() };
    let res = verify_dsse_envelope(&env_bytes, FIXTURE_KEY_ID, &revocations_only).unwrap();
    assert!(matches!(res.authorship, DsseAuthorship::HeldBack { reason: "unanchored", .. }));
}

#[test]
fn unverified_cosigner_with_arbitrary_bytes_is_reported_and_cosign_refuses_duplicate_keyid() {
    let (sk1, pk1) = key_pair(FIXTURE_SEED);
    let (_manifest_raw, _files, stmt) = sample_statement_and_manifest();
    let payload_bytes = to_jcs_bytes(&stmt).unwrap();
    let mut env = sign_dsse_ed25519(&sk1, FIXTURE_KEY_ID, DSSE_PAYLOAD_TYPE_IN_TOTO, &payload_bytes);

    // `cosign_dsse_ed25519` refuses duplicating an existing keyid (and empty keyid).
    let dup_err =
        cosign_dsse_ed25519(&mut env, &sk1, FIXTURE_KEY_ID).expect_err("cosign must refuse duplicate keyid");
    assert_eq!(dup_err.exit_code, 1);
    assert_eq!(dup_err.reason, "invalid_manifest_signature");
    let empty_err = cosign_dsse_ed25519(&mut env, &sk1, "   ").expect_err("cosign must refuse empty keyid");
    assert_eq!(empty_err.exit_code, 1);
    assert_eq!(empty_err.reason, "invalid_manifest_signature");

    // Appending an unverified witness co-signature (even 64 arbitrary bytes) never
    // passes in silence: it is listed in `unverified_cosigners` with a warning.
    env.signatures
        .push(DsseSignature { keyid: "k-witness-unverified".into(), sig: STANDARD.encode([0xABu8; 64]) });
    let env_bytes = to_jcs_bytes(&env).unwrap();
    let verified =
        verify_dsse_envelope(&env_bytes, FIXTURE_KEY_ID, &trust_with_anchor(FIXTURE_KEY_ID, &pk1)).unwrap();
    assert_eq!(verified.authorship, DsseAuthorship::Verified { key_id: FIXTURE_KEY_ID.into() });
    assert_eq!(verified.unverified_cosigners, vec!["k-witness-unverified".to_string()]);
    assert!(
        verified.warnings.iter().any(|w| w.contains("k-witness-unverified") && w.contains("not verified"))
    );
}
