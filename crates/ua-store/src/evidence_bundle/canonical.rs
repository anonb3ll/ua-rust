//! Strict canonical JSON encoder for evidence bundle files
//! (`docs/evidence-export.md`, Bundle layout).
//!
//! Delegates all hashing, `org_chain_fold`, and bundle canonical JSON encoding
//! to `ua_verify::canonical` so exporter and verifier share one implementation.

use serde::Serialize;
use serde_json::Value;
use ua_core::{UaError, UaResult};

pub use ua_verify::canonical::{empty_org_chain_hash, org_chain_fold, sha256_hex};

/// Serialize `value` to canonical bundle JSON bytes, refusing any float.
pub fn to_canonical_bytes<T: Serialize>(value: &T) -> UaResult<Vec<u8>> {
    ua_verify::canonical::to_canonical_bytes(value).map_err(UaError::invalid)
}

/// Encode a `serde_json::Value` to canonical bundle JSON text, refusing floats.
pub fn to_canonical_string(v: &Value) -> UaResult<String> {
    ua_verify::canonical::to_canonical_string(v).map_err(UaError::invalid)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn canonical_sorts_keys_and_refuses_floats() {
        let v = json!({ "z": 1, "a": { "d": null, "b": [true, "hi"] } });
        assert_eq!(to_canonical_string(&v).unwrap(), r#"{"a":{"b":[true,"hi"],"d":null},"z":1}"#);
        let float_v = json!({ "score": 0.5 });
        let err = to_canonical_string(&float_v).unwrap_err().to_string();
        assert!(err.contains("floating-point"), "{err}");
    }

    #[test]
    fn org_chain_fold_is_deterministic() {
        let h1 = org_chain_fold("", "aaa");
        let h2 = org_chain_fold(&h1, "bbb");
        assert_eq!(h1, sha256_hex(b"aaa"));
        assert_eq!(h2, sha256_hex(format!("{h1}bbb").as_bytes()));
        assert_ne!(h1, h2);
    }
}
