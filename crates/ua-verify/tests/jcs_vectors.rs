//! Pinned RFC 8785 safe-integer JCS vectors (`spec/evidence/vectors/v4/primitives.json`)
//! and refusal invariants (`docs/evidence-v4-design.md` §3.2 & §8 ruling 3).

use std::path::Path;

use serde::Deserialize;
use serde_json::{Value, json};
use ua_verify::canonical::{parse_strict, parse_strict_json, sha256_hex, to_canonical_string};
use ua_verify::jcs::{
    JcsError, MAX_SAFE_INTEGER, MIN_SAFE_INTEGER, to_jcs_string, to_jcs_value_bytes,
    verify_canonical_jcs_bytes,
};

#[derive(Debug, Deserialize)]
struct PrimitivesFile {
    jcs_valid: Vec<JcsValidVector>,
    jcs_refused: Vec<JcsRefusedVector>,
}

#[derive(Debug, Deserialize)]
struct JcsValidVector {
    name: String,
    input: Value,
    canonical: String,
    sha256: String,
}

#[derive(Debug, Deserialize)]
struct JcsRefusedVector {
    name: String,
    raw_json: String,
    expected_code: String,
}

fn load_primitives() -> PrimitivesFile {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/evidence/vectors/v4/primitives.json");
    parse_strict(&std::fs::read(&path).expect("read v4 primitives.json")).expect("parse v4 primitives.json")
}

#[test]
fn pinned_jcs_vectors_match_canonical_text_and_sha256() {
    let prim = load_primitives();
    assert!(prim.jcs_valid.len() >= 3);
    for v in &prim.jcs_valid {
        let got = to_jcs_string(&v.input).unwrap_or_else(|e| panic!("{} failed: {e}", v.name));
        assert_eq!(got, v.canonical, "{}: canonical mismatch", v.name);
        assert_eq!(sha256_hex(got.as_bytes()), v.sha256, "{}: sha256 mismatch", v.name);
        let roundtrip = verify_canonical_jcs_bytes(got.as_bytes())
            .unwrap_or_else(|e| panic!("{} canonical verify failed: {e}", v.name));
        assert_eq!(roundtrip, v.input, "{}: round-trip value mismatch", v.name);
    }
}

#[test]
fn pinned_jcs_refusals_reject_floats_and_out_of_safe_range_integers() {
    let prim = load_primitives();
    assert!(prim.jcs_refused.len() >= 6);
    for v in &prim.jcs_refused {
        let parsed = parse_strict_json(&v.raw_json).expect("raw_json is valid JSON");
        let err = to_jcs_string(&parsed).expect_err(&format!("{} must fail", v.name));
        assert_eq!(err.code(), v.expected_code, "{}: wrong error code ({err})", v.name);
        let bytes_err = verify_canonical_jcs_bytes(v.raw_json.as_bytes()).expect_err("bytes check must fail");
        assert_eq!(bytes_err.code(), v.expected_code, "{}: bytes check wrong code", v.name);
    }
}

#[test]
fn utf16_sort_diverges_from_v1_v3_utf8_sort_on_surrogate_pair() {
    // U+1F600 (UTF-16: 0xD83D 0xDE00) sorts BEFORE U+FB33 (UTF-16: 0xFB33) in RFC 8785,
    // whereas v1-v3 UTF-8 byte sort puts U+FB33 (0xEF ...) before U+1F600 (0xF0 ...).
    let val = json!({ "\u{fb33}": 1, "\u{1f600}": 2 });
    let jcs = to_jcs_string(&val).unwrap();
    let v1_v3 = to_canonical_string(&val).unwrap();
    assert_eq!(jcs, "{\"😀\":2,\"דּ\":1}");
    assert_eq!(v1_v3, "{\"דּ\":1,\"😀\":2}");
    assert_ne!(jcs, v1_v3);
    // Feeding v1-v3 UTF-8-sorted bytes to v4 canonical JCS verifier MUST refuse.
    assert_eq!(verify_canonical_jcs_bytes(v1_v3.as_bytes()), Err(JcsError::NonCanonicalJcs));
}

#[test]
fn control_character_escaping_and_safe_int_edges() {
    let val = json!({
        "ctrl": "\u{0000}\u{0008}\u{0009}\u{000a}\u{000c}\u{000d}\u{001f}/\"\\",
        "min": MIN_SAFE_INTEGER,
        "max": MAX_SAFE_INTEGER,
    });
    let out = to_jcs_string(&val).unwrap();
    assert_eq!(
        out,
        format!(
            "{{\"ctrl\":\"\\u0000\\b\\t\\n\\f\\r\\u001f/\\\"\\\\\",\"max\":{MAX_SAFE_INTEGER},\"min\":{MIN_SAFE_INTEGER}}}"
        )
    );
    assert!(verify_canonical_jcs_bytes(out.as_bytes()).is_ok());

    // Duplicate key and whitespace/trailing bytes refused.
    assert_eq!(
        verify_canonical_jcs_bytes(b"{\"a\": 1}").unwrap_err().code(),
        "attestation_not_canonical_jcs"
    );
    assert_eq!(verify_canonical_jcs_bytes(b"{\"a\":1,\"a\":2}").unwrap_err().code(), "invalid_json");
    assert_eq!(verify_canonical_jcs_bytes(b"{\"a\":1} trailing").unwrap_err().code(), "invalid_json");

    // u64 above MAX_SAFE_INTEGER also refused.
    let big_u64 = serde_json::json!({ "big": u64::MAX });
    assert_eq!(to_jcs_value_bytes(&big_u64).unwrap_err().code(), "integer_out_of_safe_range");
}
