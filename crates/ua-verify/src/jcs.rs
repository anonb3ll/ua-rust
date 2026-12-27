//! RFC 8785 JSON Canonicalization Scheme (JCS) for the `ua.evidence.bundle.v4`
//! schema (safe integers; floats refused).
//!
//! Conformance scope (`docs/evidence-v4-design.md` §3.2 & §8 ruling 3):
//! - Object members are sorted lexicographically by **UTF-16 code units**
//!   (`RFC 8785 §3.2.3`), NOT UTF-8 bytes. For example, `U+1F600` (surrogate
//!   pair `0xD83D 0xDE00`) sorts before `U+FB33` (`0xFB33`).
//! - Strings follow `RFC 8785 §3.2.2.2` escaping: `\"`, `\\`, `\b`, `\t`,
//!   `\n`, `\f`, `\r`, and `\u00xx` (lowercase hex) for other `U+0000..=U+001F`
//!   control characters; all other scalar values (`>= U+0020`, including `/`)
//!   are emitted as unescaped UTF-8.
//! - Numbers are restricted to IEEE 754 safe integers in
//!   `[-(2^53 - 1), 2^53 - 1]` (`[-9007199254740991, 9007199254740991]`).
//!   Any floating-point JSON number (including `-0.0`, `1.0`, `1.5`, `1e5`) is
//!   refused with [`JcsError::UnsupportedJsonFloat`] (`"unsupported_json_float"`).
//!   Any integer that fits in `i64` or `u64` but lies outside the safe range is
//!   refused with [`JcsError::IntegerOutOfSafeRange`]
//!   (`"integer_out_of_safe_range"`). Integers outside `i64`/`u64` (above
//!   `u64::MAX` or below `i64::MIN`) are parsed by `serde_json` as floats and
//!   are therefore refused with `"unsupported_json_float"`.
//!   This keeps `ua-verify` free of additional float-formatting dependencies
//!   while guaranteeing byte-identical JCS output across Rust, Go, JavaScript,
//!   and Python for every `v4` schema object.
//!
//! `v1`–`v3` bundle files continue to use [`crate::canonical::to_canonical_bytes`]
//! (UTF-8 byte key sort) and are never modified by this module.

use std::fmt;
use std::fmt::Write as _;

use serde::Serialize;
use serde_json::Value;

use crate::canonical::{parse_strict_json_bytes, sha256_hex};

/// Largest IEEE 754 exact safe integer (`2^53 - 1`).
pub const MAX_SAFE_INTEGER: i64 = (1_i64 << 53) - 1;
/// Smallest IEEE 754 exact safe integer (`-(2^53 - 1)`).
pub const MIN_SAFE_INTEGER: i64 = -MAX_SAFE_INTEGER;

/// Named error returned by RFC 8785 safe-integer JCS canonicalization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JcsError {
    /// A JSON floating-point number was encountered (refused in `v4` schemas).
    UnsupportedJsonFloat { value: String },
    /// A JSON integer lies outside the IEEE 754 safe range
    /// `[-(2^53 - 1), 2^53 - 1]`.
    IntegerOutOfSafeRange { value: String },
    /// The input bytes were not strict JSON (invalid syntax, duplicate key, or
    /// trailing tokens).
    InvalidJson(String),
    /// The input bytes were valid strict JSON, but did not match their
    /// canonical RFC 8785 JCS byte representation.
    NonCanonicalJcs,
    /// Value could not be converted to a `serde_json::Value`.
    Serialization(String),
}

impl JcsError {
    /// Stable machine-readable refusal reason code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedJsonFloat { .. } => "unsupported_json_float",
            Self::IntegerOutOfSafeRange { .. } => "integer_out_of_safe_range",
            Self::InvalidJson(_) => "invalid_json",
            Self::NonCanonicalJcs => "attestation_not_canonical_jcs",
            Self::Serialization(_) => "jcs_serialization_error",
        }
    }
}

impl fmt::Display for JcsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedJsonFloat { value } => {
                write!(f, "v4 JCS forbids floating-point numbers (got {value})")
            }
            Self::IntegerOutOfSafeRange { value } => write!(
                f,
                "v4 JCS integer {value} lies outside IEEE 754 safe range [{MIN_SAFE_INTEGER}, {MAX_SAFE_INTEGER}]"
            ),
            Self::InvalidJson(msg) => write!(f, "invalid strict JSON: {msg}"),
            Self::NonCanonicalJcs => write!(f, "JSON bytes are not canonical RFC 8785 JCS"),
            Self::Serialization(msg) => write!(f, "value is not JSON-serializable: {msg}"),
        }
    }
}

impl std::error::Error for JcsError {}

/// Serialize any [`Serialize`] value to RFC 8785 JCS bytes (safe integers;
/// floats refused).
pub fn to_jcs_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, JcsError> {
    let v = serde_json::to_value(value).map_err(|e| JcsError::Serialization(e.to_string()))?;
    to_jcs_value_bytes(&v)
}

/// Serialize a [`Value`] to RFC 8785 JCS UTF-8 bytes (safe integers; floats
/// refused).
pub fn to_jcs_value_bytes(v: &Value) -> Result<Vec<u8>, JcsError> {
    to_jcs_string(v).map(String::into_bytes)
}

/// Serialize a [`Value`] to RFC 8785 JCS text (safe integers; floats refused).
pub fn to_jcs_string(v: &Value) -> Result<String, JcsError> {
    let mut out = String::new();
    write_jcs(&mut out, v)?;
    Ok(out)
}

/// SHA-256 hex digest of the RFC 8785 JCS encoding of `value`.
pub fn jcs_sha256_hex<T: Serialize>(value: &T) -> Result<String, JcsError> {
    Ok(sha256_hex(&to_jcs_bytes(value)?))
}

/// Parse `raw` as strict JSON (refusing duplicate keys and trailing tokens),
/// canonicalize under RFC 8785 safe-integer JCS, and verify exact byte
/// equality with `raw`.
pub fn verify_canonical_jcs_bytes(raw: &[u8]) -> Result<Value, JcsError> {
    let value = parse_strict_json_bytes(raw).map_err(JcsError::InvalidJson)?;
    let canonical = to_jcs_value_bytes(&value)?;
    if canonical.as_slice() != raw {
        return Err(JcsError::NonCanonicalJcs);
    }
    Ok(value)
}

fn write_jcs(out: &mut String, v: &Value) -> Result<(), JcsError> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if !(MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&i) {
                    return Err(JcsError::IntegerOutOfSafeRange { value: i.to_string() });
                }
                let _ = write!(out, "{i}");
            } else if let Some(u) = n.as_u64() {
                if u > MAX_SAFE_INTEGER as u64 {
                    return Err(JcsError::IntegerOutOfSafeRange { value: u.to_string() });
                }
                let _ = write!(out, "{u}");
            } else {
                return Err(JcsError::UnsupportedJsonFloat { value: n.to_string() });
            }
        }
        Value::String(s) => write_jcs_string(out, s),
        Value::Array(arr) => {
            out.push('[');
            for (i, elem) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_jcs(out, elem)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            // RFC 8785 §3.2.3: sort property names by UTF-16 code units.
            entries.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push('{');
            for (i, (k, val)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_jcs_string(out, k);
                out.push(':');
                write_jcs(out, val)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// RFC 8785 §3.2.2.2 JSON string serialization.
fn write_jcs_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{0009}' => out.push_str("\\t"),
            '\u{000A}' => out.push_str("\\n"),
            '\u{000C}' => out.push_str("\\f"),
            '\u{000D}' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}
