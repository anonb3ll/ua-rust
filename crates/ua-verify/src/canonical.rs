//! The three byte encodings a verifier recomputes (spec/evidence/SPEC.md,
//! section 1), strict JSON parsing, and the timestamp rules.
//!
//! - **Bundle canonical JSON** (§1.2): sorted keys, compact, integers only,
//!   standard JSON string escaping (non-ASCII stays UTF-8).
//! - **Ledger hash form** (§1.3): the Python-compatible `json.dumps` form with
//!   `ensure_ascii=True`, used for row hashes and the checkpoint digest.
//! - **Strict JSON** (§1.4): duplicate object keys and trailing text refused.

use std::fmt::Write as _;

use serde::Serialize;
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};

/// The `prev_hash` of the first hashed row of a ledger, and the
/// `global_from_hash` of an `org` checkpoint whose window starts at genesis.
pub const GENESIS: &str = "GENESIS";

/// SHA-256 of `bytes` as lowercase hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// SHA-256 of an empty byte slice, used as the `org_chain_hash` when an
/// organization has zero rows from genesis.
pub fn empty_org_chain_hash() -> String {
    sha256_hex(b"")
}

/// Hub-internal canonical JSON text (compact, object keys sorted by UTF-8
/// bytes, scalars formatted via `serde_json` without refusing floats). Matches
/// `ua_core::canonical::to_string` so policy `document_sha256` recomputes
/// identically even when a policy document holds numeric floats.
pub fn to_hub_canonical_string(v: &Value) -> String {
    let mut out = String::new();
    write_hub_canonical(&mut out, v);
    out
}

fn write_hub_canonical(out: &mut String, v: &Value) {
    match v {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            out.push('{');
            for (i, (k, val)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_else(|_| "\"\"".into()));
                out.push(':');
                write_hub_canonical(out, val);
            }
            out.push('}');
        }
        Value::Array(arr) => {
            out.push('[');
            for (i, elem) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_hub_canonical(out, elem);
            }
            out.push(']');
        }
        other => out.push_str(&serde_json::to_string(other).unwrap_or_else(|_| "null".into())),
    }
}

/// Safe identifier/label characters for metadata-only evidence rows.
pub fn is_safe_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'/' | b'+' | b'-'))
}

/// Bundle canonical JSON of any serializable value. Refuses floats.
pub fn to_canonical_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let v = serde_json::to_value(value).map_err(|e| format!("value is not JSON-serializable: {e}"))?;
    to_canonical_string(&v).map(String::into_bytes)
}

/// Bundle canonical JSON text of a JSON value. Refuses floats.
pub fn to_canonical_string(v: &Value) -> Result<String, String> {
    let mut out = String::new();
    write_canonical(&mut out, v)?;
    Ok(out)
}

fn write_canonical(out: &mut String, v: &Value) -> Result<(), String> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                out.push_str(&n.to_string());
            } else {
                return Err(format!("bundle canonical JSON forbids floating-point numbers (got {n})"));
            }
        }
        Value::String(s) => out.push_str(&serde_json::to_string(s).map_err(|e| e.to_string())?),
        Value::Array(arr) => {
            out.push('[');
            for (i, elem) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(out, elem)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            out.push('{');
            for (i, (k, val)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).map_err(|e| e.to_string())?);
                out.push(':');
                write_canonical(out, val)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// A JSON string as Python's `json.dumps(..., ensure_ascii=True)` writes it.
pub fn py_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// One member of a ledger-form object: a string, `null`, or an integer.
pub enum PyField<'a> {
    Str(&'a str),
    Opt(Option<&'a str>),
    Int(Option<i64>),
    /// A pre-encoded value (a nested object), written as is.
    Raw(String),
}

/// A ledger-form object with members in the order given (the caller passes
/// them sorted by key).
pub fn py_object(fields: &[(&str, PyField<'_>)]) -> String {
    let mut out = String::from("{");
    for (i, (k, v)) in fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        py_json_str(&mut out, k);
        out.push(':');
        match v {
            PyField::Str(s) => py_json_str(&mut out, s),
            PyField::Opt(Some(s)) => py_json_str(&mut out, s),
            PyField::Opt(None) | PyField::Int(None) => out.push_str("null"),
            PyField::Int(Some(n)) => out.push_str(&n.to_string()),
            PyField::Raw(r) => out.push_str(r),
        }
    }
    out.push('}');
    out
}

/// The row a ledger hash covers (spec §5.2). `org_id` is used by `hash_v = 2`
/// only.
pub struct RowFields<'a> {
    pub prev_hash: Option<&'a str>,
    pub ulid: &'a str,
    pub channel: &'a str,
    pub payload: &'a str,
    pub originator: Option<&'a str>,
    pub episode_id: Option<&'a str>,
    pub causal_parent_id: Option<&'a str>,
    pub created_at: &'a str,
    pub dedupe_key: Option<&'a str>,
    pub org_id: &'a str,
}

/// A row's `entry_hash` under `hash_v`, or `None` for an unknown `hash_v` or a
/// `hash_v = 2` row whose `org_id` is empty.
pub fn entry_hash(hash_v: i64, r: &RowFields<'_>) -> Option<String> {
    let prev = PyField::Str(r.prev_hash.unwrap_or(GENESIS));
    let text = match hash_v {
        1 => py_object(&[
            ("causal_parent_id", PyField::Opt(r.causal_parent_id)),
            ("channel", PyField::Str(r.channel)),
            ("created_at", PyField::Str(r.created_at)),
            ("dedupe_key", PyField::Opt(r.dedupe_key)),
            ("episode_id", PyField::Opt(r.episode_id)),
            ("originator", PyField::Opt(r.originator)),
            ("payload", PyField::Str(r.payload)),
            ("prev_hash", prev),
            ("ulid", PyField::Str(r.ulid)),
        ]),
        2 => {
            if r.org_id.trim().is_empty() {
                return None;
            }
            py_object(&[
                ("causal_parent_id", PyField::Opt(r.causal_parent_id)),
                ("channel", PyField::Str(r.channel)),
                ("created_at", PyField::Str(r.created_at)),
                ("dedupe_key", PyField::Opt(r.dedupe_key)),
                ("episode_id", PyField::Opt(r.episode_id)),
                ("org_id", PyField::Str(r.org_id)),
                ("originator", PyField::Opt(r.originator)),
                ("payload", PyField::Str(r.payload)),
                ("prev_hash", prev),
                ("ulid", PyField::Str(r.ulid)),
            ])
        }
        _ => return None,
    };
    Some(sha256_hex(text.as_bytes()))
}

/// One step of the `org` running hash (spec §6.3): SHA-256 over the ASCII
/// text of the previous fold value followed by the row's `entry_hash` text.
pub fn org_chain_fold(prev: &str, entry_hash: &str) -> String {
    let mut h = Sha256::new();
    h.update(prev.as_bytes());
    h.update(entry_hash.as_bytes());
    hex::encode(h.finalize())
}

/// Parse strict JSON: duplicate keys and trailing text are refused.
pub fn parse_strict_json(text: &str) -> Result<Value, String> {
    let mut de = serde_json::Deserializer::from_str(text);
    let v = StrictSeed.deserialize(&mut de).map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    Ok(v)
}

/// [`parse_strict_json`] over bytes, which must be UTF-8.
pub fn parse_strict_json_bytes(bytes: &[u8]) -> Result<Value, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| format!("not valid UTF-8: {e}"))?;
    parse_strict_json(text)
}

/// Strict JSON into a typed value.
pub fn parse_strict<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    let v = parse_strict_json_bytes(bytes)?;
    serde_json::from_value(v).map_err(|e| e.to_string())
}

/// Strict JSON Lines into typed values; blank lines are skipped.
pub fn parse_jsonl_strict<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<Vec<T>, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| format!("not valid UTF-8: {e}"))?;
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let v = parse_strict_json(line).map_err(|e| format!("line {}: {e}", idx + 1))?;
        out.push(serde_json::from_value(v).map_err(|e| format!("line {}: {e}", idx + 1))?);
    }
    Ok(out)
}

struct StrictSeed;

impl<'de> DeserializeSeed<'de> for StrictSeed {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(StrictVisitor)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("strict JSON")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        Number::from_f64(v).map(Value::Number).ok_or_else(|| E::custom("non-finite number"))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_string()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(v) = seq.next_element_seed(StrictSeed)? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(k) = map.next_key::<String>()? {
            if out.contains_key(&k) {
                return Err(de::Error::custom(format!("duplicate key {k:?}")));
            }
            let v = map.next_value_seed(StrictSeed)?;
            out.insert(k, v);
        }
        Ok(Value::Object(out))
    }
}

fn parse_ts(s: &str) -> Option<jiff::Timestamp> {
    s.parse::<jiff::Timestamp>().ok()
}

/// Strict RFC 3339 (spec §1.5): `YYYY-MM-DDTHH:MM:SS`, an optional fraction
/// of 1 to 9 digits, then `Z` or `±HH:MM`, and nothing else.
pub fn is_strict_rfc3339(ts: &str) -> bool {
    let b = ts.as_bytes();
    let digits = |r: std::ops::Range<usize>| b.get(r).is_some_and(|s| s.iter().all(u8::is_ascii_digit));
    if b.len() < 20 || b.len() > 35 {
        return false;
    }
    let head = digits(0..4)
        && b[4] == b'-'
        && digits(5..7)
        && b[7] == b'-'
        && digits(8..10)
        && (b[10] == b'T' || b[10] == b't')
        && digits(11..13)
        && b[13] == b':'
        && digits(14..16)
        && b[16] == b':'
        && digits(17..19);
    if !head {
        return false;
    }
    let mut i = 19;
    if b.get(i) == Some(&b'.') {
        let start = i + 1;
        i = start;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == start || i - start > 9 {
            return false;
        }
    }
    let tz_ok = match &b[i..] {
        [b'Z'] | [b'z'] => true,
        [b'+' | b'-', h1, h2, b':', m1, m2] => [h1, h2, m1, m2].iter().all(|c| c.is_ascii_digit()),
        _ => false,
    };
    tz_ok && parse_ts(ts).is_some()
}

/// An RFC 3339 instant as UTC text (`...Z`, fraction kept only when non-zero),
/// or `raw` unchanged when it does not parse.
pub fn normalize_ts_utc(raw: &str) -> String {
    let Some(ts) = parse_ts(raw.trim()) else {
        return raw.to_string();
    };
    let nanos = ts.subsec_nanosecond();
    if nanos == 0 {
        ts.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
    } else {
        let frac = format!("{nanos:09}");
        format!("{}.{}Z", ts.strftime("%Y-%m-%dT%H:%M:%S"), frac.trim_end_matches('0'))
    }
}

/// Whether two timestamps name the same instant (lexical equality when either
/// does not parse).
pub fn same_instant(a: &str, b: &str) -> bool {
    match (parse_ts(a.trim()), parse_ts(b.trim())) {
        (Some(x), Some(y)) => x == y,
        _ => a == b,
    }
}

/// Compare two timestamps by instant when both parse as RFC 3339, falling back
/// to lexical comparison only if either fails to parse.
pub fn cmp_ts(a: &str, b: &str) -> std::cmp::Ordering {
    match (parse_ts(a.trim()), parse_ts(b.trim())) {
        (Some(x), Some(y)) => x.cmp(&y),
        _ => a.cmp(b),
    }
}

/// An RFC 3339 instant as nanoseconds since the epoch, or `None` when `ts` is
/// not strict RFC 3339.
pub fn ts_nanos(ts: &str) -> Option<i128> {
    if !is_strict_rfc3339(ts) {
        return None;
    }
    parse_ts(ts).map(|t| t.as_nanosecond())
}

/// Unix seconds as RFC 3339 UTC with a `+00:00` offset.
pub fn epoch_to_rfc3339(epoch: i64) -> Option<String> {
    jiff::Timestamp::from_second(epoch).ok().map(|t| t.strftime("%Y-%m-%dT%H:%M:%S+00:00").to_string())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn canonical_sorts_keys_and_refuses_floats() {
        let v = json!({ "z": 1, "a": { "d": null, "b": [true, "hi"] } });
        assert_eq!(to_canonical_string(&v).unwrap(), r#"{"a":{"b":[true,"hi"],"d":null},"z":1}"#);
        assert!(to_canonical_string(&json!({ "x": 0.5 })).is_err());
    }

    #[test]
    fn ledger_form_escapes_non_ascii() {
        let mut s = String::new();
        py_json_str(&mut s, "é\u{1F600}\"");
        assert_eq!(s, "\"\\u00e9\\ud83d\\ude00\\\"\"");
    }

    #[test]
    fn strict_json_refuses_duplicate_keys_and_trailing_text() {
        assert!(parse_strict_json(r#"{"a":1,"a":2}"#).is_err());
        assert!(parse_strict_json(r#"{"a":1} x"#).is_err());
        assert!(parse_strict_json(r#"{"a":1}"#).is_ok());
    }

    #[test]
    fn rfc3339_is_strict() {
        assert!(is_strict_rfc3339("2026-11-29T12:29:04Z"));
        assert!(is_strict_rfc3339("2026-11-29T12:29:04.5+01:00"));
        assert!(!is_strict_rfc3339("2026-11-29 12:29:04Z"));
        assert!(!is_strict_rfc3339("2026-11-29T12:29:04Z[UTC]"));
        assert!(same_instant("2026-11-29T12:29:04Z", "2026-11-29T12:29:04+00:00"));
        assert_eq!(normalize_ts_utc("2026-11-29T13:29:04+01:00"), "2026-11-29T12:29:04Z");
    }

    #[test]
    fn rfc3339_accepts_lowercase_t_and_z() {
        // §1.5 permits a lowercase `t` and `z`; the parser must agree.
        for ts in ["2026-11-29t12:29:04z", "2026-11-29t12:29:04Z", "2026-11-29T12:29:04z"] {
            assert!(is_strict_rfc3339(ts), "{ts}");
            assert!(same_instant(ts, "2026-11-29T12:29:04+00:00"), "{ts}");
            assert_eq!(normalize_ts_utc(ts), "2026-11-29T12:29:04Z");
        }
    }
}
