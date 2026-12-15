//! Secret-pattern detection and redaction shared across workspace crates.
//!
//! Used both by the repository audit (`ua-tools::families::audit::rules`) and
//! by write-time redaction before storage (memory notes, inter-agent messages,
//! task notes/comments, and event payloads).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

/// Replacement token substituted for every matched secret.
pub const REDACTED_MARKER: &str = "[REDACTED_SECRET]";

/// One secret regex pattern.
pub struct SecretShape {
    pub name: &'static str,
    pub rx: Regex,
}

fn rx(p: &str) -> Regex {
    Regex::new(p).expect("secret pattern compiles")
}

/// The credential shapes scanned by both the audit and write-time redaction.
pub fn secret_shapes() -> &'static Vec<SecretShape> {
    static SHAPES: OnceLock<Vec<SecretShape>> = OnceLock::new();
    SHAPES.get_or_init(|| {
        let s = |name, p: &str| SecretShape { name, rx: rx(p) };
        vec![
            s("Anthropic API key", r"sk-ant-[A-Za-z0-9_\-]{20,}"),
            s("OpenAI API key", r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{32,}\b"),
            s("AWS access key id", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
            s("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
            s("Slack token", r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
            s("Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
            s(
                "assigned secret literal",
                r#"(?i)\b(?:api_?key|secret|token|passwd|password|credential)\s*[:=]\s*["'](?P<val>[A-Za-z0-9+/=_\-]{16,})["']"#,
            ),
            s("GitHub fine-grained token", r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
            s("AWS secret access key", r#"(?i)aws_secret_access_key\s*[:=]\s*['"]?(?P<val>[^\s'"]{8,})['"]?"#),
            s("credential in URL", r"(?i)[a-z][a-z0-9+.-]{0,31}://[^\s/:@]+:(?P<val>[^\s/@]+)@"),
            s("JSON web token", r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
            s("Stripe key", r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{10,}"),
            s("Slack app token", r"\bxapp-[0-9A-Za-z-]{10,}"),
            s("Slack webhook", r"hooks\.slack\.com/services/[A-Za-z0-9_/-]{8,}"),
            s("HTTP Basic credentials", r"\bBasic (?P<val>[A-Za-z0-9+/]{12,}={0,2})"),
            s("session credential", r"\buas_[A-Za-z0-9_-]{40,}"),
            s("PuTTY private key", r"PuTTY-User-Key-File-\d+:"),
        ]
    })
}

fn pem_private_key_rx() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| rx(r"(?is)-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"))
}

pub const PLACEHOLDER_HINTS: [&str; 7] =
    ["example", "your", "placeholder", "changeme", "dummy", "xxxx", "redacted"];
const PLACEHOLDER_WORDS: [&str; 8] =
    ["pass", "password", "passwd", "passphrase", "pwd", "pw", "secret", "token"];

pub fn placeholder_shape() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| {
        rx(r"(?i)^<[^<>\s]+>$|^\$\{[^}]*\}$|^\$[A-Za-z_][A-Za-z0-9_]*$|^%[A-Za-z_][A-Za-z0-9_]*%$|^[*x.\x{2022}]+$")
    })
}

fn url_user() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| rx(r"://([^\s/:@]+):"))
}

/// Documentation shapes that stand in for a credential: a placeholder word,
/// an angle-bracket slot, a variable reference, a mask, or a URL password
/// that repeats its user name.
pub fn is_placeholder(value: &str, matched: &str) -> bool {
    let low = value.to_lowercase();
    let stripped = value.trim_matches(|c| c == '"' || c == '\'');
    let user_same = url_user().captures(matched).is_some_and(|c| c[1].to_lowercase() == low);
    PLACEHOLDER_HINTS.iter().any(|h| low.contains(h))
        || PLACEHOLDER_WORDS.contains(&stripped.to_lowercase().as_str())
        || placeholder_shape().is_match(stripped)
        || user_same
}

/// Decode a standard base64 string (padding optional), returning `None` on
/// any non-base64 byte or invalid length.
fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 == 1 {
        return None;
    }
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let trimmed = bytes.strip_suffix(b"==").or_else(|| bytes.strip_suffix(b"=")).unwrap_or(bytes);
    if bytes.len() != trimmed.len() && !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(trimmed.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for &b in trimmed {
        let v = val(b)?;
        buf = (buf << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

/// Whether `value` after `Basic ` looks like a real HTTP Basic credential
/// rather than English prose such as `"Basic Authentication"`.
///
/// Accepts values carrying non-letter base64 characters (`0-9`, `+`, `/`, `=`)
/// as well as letter-only base64 values (such as `dXNlcjpwYXNz` for
/// `user:pass`) that decode to valid printable UTF-8 containing `':'`.
pub fn looks_like_basic_credential(value: &str) -> bool {
    if value.chars().any(|c| c.is_ascii_digit() || matches!(c, '+' | '/' | '=')) {
        return true;
    }
    let Some(decoded) = decode_base64(value) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(&decoded) else {
        return false;
    };
    let Some((user, pass)) = text.split_once(':') else {
        return false;
    };
    (!user.is_empty() || !pass.is_empty()) && text.chars().all(|c| !c.is_control() || c == '\t')
}

/// Replace every credential-shaped match in `text` with `[REDACTED_SECRET]`;
/// returns the new text and how many matches were replaced. Placeholder values
/// are left alone, as in the audit itself.
pub fn redact_secrets(text: &str) -> (String, usize) {
    let mut count = 0usize;
    let mut out = pem_private_key_rx()
        .replace_all(text, |_: &regex::Captures<'_>| {
            count += 1;
            REDACTED_MARKER.to_string()
        })
        .into_owned();
    for shape in secret_shapes() {
        let current = out.clone();
        out = shape
            .rx
            .replace_all(&current, |caps: &regex::Captures<'_>| {
                let whole = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                let value = caps.name("val").map(|m| m.as_str()).unwrap_or(whole);
                if shape.name == "HTTP Basic credentials" && !looks_like_basic_credential(value) {
                    return whole.to_string();
                }
                if is_placeholder(value, whole) {
                    whole.to_string()
                } else {
                    count += 1;
                    REDACTED_MARKER.to_string()
                }
            })
            .into_owned();
    }
    (out, count)
}

/// Redact an optional string in place, returning the redacted option and count.
pub fn redact_opt(opt: Option<String>) -> (Option<String>, usize) {
    match opt {
        Some(s) => {
            let (clean, n) = redact_secrets(&s);
            (Some(clean), n)
        }
        None => (None, 0),
    }
}

/// Recursively redact every string value inside a JSON value in place,
/// returning the total number of redacted secret matches.
pub fn redact_json_strings(val: &mut Value) -> usize {
    match val {
        Value::String(s) => {
            let (clean, n) = redact_secrets(s);
            if n > 0 {
                *s = clean;
            }
            n
        }
        Value::Array(arr) => arr.iter_mut().map(redact_json_strings).sum(),
        Value::Object(map) => map.values_mut().map(redact_json_strings).sum(),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redacts_tokens_and_pem_blocks_but_leaves_placeholders() {
        let secret = ["ghp_", "9z8y7x6w5v4u3t2s1r0q9p8o7n6m5l4k3j2i"].concat();
        let input = format!("token={secret} and placeholder=<token>");
        let (out, n) = redact_secrets(&input);
        assert_eq!(n, 1);
        assert!(!out.contains(&secret));
        assert!(out.contains(REDACTED_MARKER));
        assert!(out.contains("<token>"));

        let pem = "before -----BEGIN PRIVATE KEY-----\nMIIEfake\n-----END PRIVATE KEY----- after";
        let (out, n) = redact_secrets(pem);
        assert_eq!(n, 1);
        assert_eq!(out, format!("before {REDACTED_MARKER} after"));
    }

    #[test]
    fn redacts_json_recursively() {
        let secret = ["sk-ant-", "abcdefghijklmnopqrstuvwxyz1234"].concat();
        let mut v = json!({ "a": secret, "b": ["ok", format!("key {secret}")] });
        let n = redact_json_strings(&mut v);
        assert_eq!(n, 2);
        assert_eq!(v["a"], REDACTED_MARKER);
        assert_eq!(v["b"][0], "ok");
        assert_eq!(v["b"][1], format!("key {REDACTED_MARKER}"));
    }

    #[test]
    fn redacts_letter_only_http_basic_credentials_but_not_prose() {
        // "user:pass" in base64 is "dXNlcjpwYXNz" (all ASCII letters, no padding).
        let header = ["Authorization: ", "Basic ", "dXNlcjpwYXNz"].concat();
        let (out, n) = redact_secrets(&header);
        assert_eq!(n, 1, "{out}");
        assert_eq!(out, format!("Authorization: {REDACTED_MARKER}"));

        let prose = "Uses Basic Authentication for local testing";
        let (out, n) = redact_secrets(prose);
        assert_eq!(n, 0, "{out}");
        assert_eq!(out, prose);
    }
}
