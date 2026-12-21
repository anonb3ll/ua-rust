//! Deterministic entry validation and verification for the Mission Gist Board
//! (`docs/team-board-and-steering.md` §3.2, task #3192).
//!
//! Verification checks text structure deterministically without running any
//! external commands.

use std::sync::OnceLock;

use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use ua_core::{UaError, UaResult};

/// Maximum Unicode character length for standard gists (`FACT`, `OBSERVED`,
/// `FAIL`, `CLAIM`, `ONBOARD`, `RETIRE`).
pub const MAX_CONTENT_CHARS: usize = 100;

/// Maximum Unicode character length for `PATCH_SUMMARY` and `SUGGESTION`.
pub const MAX_LONG_CONTENT_CHARS: usize = 300;

/// Maximum UTF-8 byte length for optional unfoldable `detail` (64 KiB).
pub const MAX_DETAIL_BYTES: usize = 65_536;

/// Maximum length of `board_id` and `work_label`.
pub const MAX_ID_CHARS: usize = 128;

/// Default TTL for `CLAIM` entries (1 hour).
pub const DEFAULT_CLAIM_TTL_SECONDS: i64 = 3_600;

/// Minimum allowed TTL for `CLAIM` entries (1 second).
pub const MIN_CLAIM_TTL_SECONDS: i64 = 1;

/// Maximum allowed TTL for `CLAIM` entries (24 hours).
pub const MAX_CLAIM_TTL_SECONDS: i64 = 86_400;

const NONE_TOKENS: &[&str] = &["(none)", "none", "-", "\u{2014}"];

const INVALID_EVIDENCE_PHRASES: &[&str] = &[
    "tbd",
    "pending",
    "not verified",
    "unverified",
    "should work",
    "should pass",
    "looks right",
    "looks correct",
    "seems to work",
    "to be verified",
    "will verify",
    "n/a",
];

const WEAK_EVIDENCE_SUBSTRINGS: &[&str] = &[
    "pending",
    "not verified",
    "unverified",
    "should",
    "will verify",
    "to be verified",
    "tbd",
    "looks",
    "seems",
];

/// Supported board entry types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EntryType {
    /// Verified durable fact or invariant (max 100 chars).
    Fact,
    /// Runtime, build, or diagnostic observation (max 100 chars).
    Observed,
    /// Observed failure; with `work_label`, invalidates the caller's latest
    /// `PATCH_SUMMARY` for that label (max 100 chars).
    Fail,
    /// Active work claim with TTL expiry (max 100 chars; default TTL 3600s).
    Claim,
    /// Candidate change summary; requires non-placeholder `evidence=` (max 300 chars).
    PatchSummary,
    /// Proposed improvement for another area; requires non-placeholder `evidence=` (max 300 chars).
    Suggestion,
    /// Worker session onboard lifecycle marker (max 100 chars).
    Onboard,
    /// Worker session retire lifecycle marker (max 100 chars).
    Retire,
}

impl EntryType {
    pub const ALL: &'static [EntryType] = &[
        EntryType::Fact,
        EntryType::Observed,
        EntryType::Fail,
        EntryType::Claim,
        EntryType::PatchSummary,
        EntryType::Suggestion,
        EntryType::Onboard,
        EntryType::Retire,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            EntryType::Fact => "FACT",
            EntryType::Observed => "OBSERVED",
            EntryType::Fail => "FAIL",
            EntryType::Claim => "CLAIM",
            EntryType::PatchSummary => "PATCH_SUMMARY",
            EntryType::Suggestion => "SUGGESTION",
            EntryType::Onboard => "ONBOARD",
            EntryType::Retire => "RETIRE",
        }
    }

    pub fn parse(raw: &str) -> UaResult<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "FACT" => Ok(EntryType::Fact),
            "OBSERVED" => Ok(EntryType::Observed),
            "FAIL" => Ok(EntryType::Fail),
            "CLAIM" => Ok(EntryType::Claim),
            "PATCH_SUMMARY" => Ok(EntryType::PatchSummary),
            "SUGGESTION" => Ok(EntryType::Suggestion),
            "ONBOARD" => Ok(EntryType::Onboard),
            "RETIRE" => Ok(EntryType::Retire),
            other => Err(UaError::invalid(format!(
                "unknown entry_type '{other}'; valid types are FACT, OBSERVED, FAIL, CLAIM, PATCH_SUMMARY, SUGGESTION, ONBOARD, RETIRE"
            ))),
        }
    }

    pub fn content_cap(self) -> usize {
        match self {
            EntryType::PatchSummary | EntryType::Suggestion => MAX_LONG_CONTENT_CHARS,
            _ => MAX_CONTENT_CHARS,
        }
    }
}

/// Validate a board identifier (ASCII `[A-Za-z0-9._:-]`, 1..=128 chars) and
/// refuse credential-shaped identifiers.
pub fn validate_board_id(raw: &str) -> UaResult<String> {
    let id = raw.trim();
    if id.is_empty() || id.len() > MAX_ID_CHARS {
        return Err(UaError::invalid(format!("board_id must be 1..={MAX_ID_CHARS} characters")));
    }
    if !id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-')) {
        return Err(UaError::invalid("board_id may only contain ASCII letters, digits, '.', '_', ':', '-'"));
    }
    if !crate::families::audit::rules::secret_spans(id).is_empty() {
        return Err(UaError::invalid("board_id must not contain credential-shaped values"));
    }
    Ok(id.to_string())
}

/// Resolve `board_id` from optional explicit `board_id` and `task_id`.
///
/// When both are supplied, `board_id` must equal `task:<task_id>` so entries
/// bound to a task cannot land on an unrelated board.
pub fn resolve_board_id(board_id: Option<&str>, task_id: Option<i64>) -> UaResult<String> {
    match (board_id.map(str::trim).filter(|s| !s.is_empty()), task_id) {
        (Some(bid), Some(tid)) => {
            if tid <= 0 {
                return Err(UaError::invalid("task_id must be a positive integer"));
            }
            let bid = validate_board_id(bid)?;
            let expected = format!("task:{tid}");
            if bid != expected {
                return Err(UaError::invalid(format!(
                    "board_id '{bid}' does not match task_id {tid} (expected '{expected}')"
                )));
            }
            Ok(bid)
        }
        (Some(bid), None) => validate_board_id(bid),
        (None, Some(tid)) => {
            if tid <= 0 {
                return Err(UaError::invalid("task_id must be a positive integer"));
            }
            Ok(format!("task:{tid}"))
        }
        (None, None) => Err(UaError::invalid("provide either board_id or task_id")),
    }
}

/// Validate an optional `work_label` (non-empty after trim, <= 128 chars, no control chars).
pub fn validate_work_label(raw: Option<&str>) -> UaResult<Option<String>> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if s.chars().count() > MAX_ID_CHARS {
        return Err(UaError::invalid(format!("work_label exceeds {MAX_ID_CHARS} characters")));
    }
    if s.chars().any(char::is_control) {
        return Err(UaError::invalid("work_label must not contain control characters"));
    }
    if !crate::families::audit::rules::secret_spans(s).is_empty() {
        return Err(UaError::invalid("work_label must not contain credential-shaped values"));
    }
    Ok(Some(s.to_string()))
}

/// Extract a pipe-separated `key=value` field (case-insensitive key) from a gist.
pub fn parse_pipe_field<'a>(content: &'a str, field_name: &str) -> Option<&'a str> {
    let target = field_name.to_ascii_lowercase();
    for part in content.split('|') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim().to_ascii_lowercase() == target
        {
            return Some(v.trim());
        }
    }
    None
}

/// True when `evidence=` is missing, empty, or starts with a placeholder phrase.
pub fn is_invalid_evidence(content: &str) -> bool {
    let Some(ev) = parse_pipe_field(content, "evidence") else {
        return true;
    };
    let norm = ev.trim().to_ascii_lowercase();
    if norm.is_empty() {
        return true;
    }
    for phrase in INVALID_EVIDENCE_PHRASES {
        if norm == *phrase {
            return true;
        }
        if let Some(tail) = norm.strip_prefix(phrase)
            && tail.chars().next().is_none_or(|c| !c.is_alphabetic())
        {
            return true;
        }
    }
    false
}

/// True when a `PATCH_SUMMARY`'s `evidence=` carries solid verification wording
/// and no weak qualifiers.
pub fn is_verified_checkpoint(content: &str) -> bool {
    static SOLID_RE: OnceLock<Regex> = OnceLock::new();
    let Some(ev) = parse_pipe_field(content, "evidence") else {
        return false;
    };
    let low = ev.trim().to_ascii_lowercase();
    if low.is_empty() {
        return false;
    }
    if WEAK_EVIDENCE_SUBSTRINGS.iter().any(|w| low.contains(w)) {
        return false;
    }
    let rx = SOLID_RE.get_or_init(|| {
        Regex::new(r"(?i)\b(pass(?:ed|es)?|verified|confirmed|no longer|now returns|now produces)\b")
            .expect("solid evidence regex compiles")
    });
    rx.is_match(ev)
}

/// Validated, normalized entry ready for insertion.
#[derive(Debug, Clone)]
pub struct ValidatedEntry {
    pub entry_type: EntryType,
    pub content: String,
    pub detail: Option<String>,
    pub work_label: Option<String>,
    pub ttl_seconds: Option<i64>,
    pub redacted_secrets: usize,
}

/// Validate and redact `content`, `detail`, `work_label`, and `ttl_seconds`
/// for `entry_type`. Credential shapes (`uas_...`, API keys, bearer headers,
/// PEM blocks) are redacted before storage; `work_label` refuses them outright.
pub fn validate_entry(
    entry_type: EntryType,
    content: &str,
    detail: Option<&str>,
    work_label: Option<&str>,
    ttl_seconds: Option<i64>,
) -> UaResult<ValidatedEntry> {
    let raw_trimmed = content.trim();
    if raw_trimmed.is_empty() {
        return Err(UaError::invalid("content must not be empty"));
    }
    if NONE_TOKENS.contains(&raw_trimmed.to_ascii_lowercase().as_str()) {
        return Err(UaError::invalid("content must carry a concrete finding, not a placeholder"));
    }
    // Check raw length against a generous pre-redaction bound (prevent regex work on huge payloads),
    // redact secrets, then enforce the exact per-type cap on the stored text.
    let cap = entry_type.content_cap();
    if raw_trimmed.chars().count() > cap * 4 {
        return Err(UaError::invalid(format!(
            "content too long for {}: {} > {cap} chars (put longer trace in detail)",
            entry_type.as_str(),
            raw_trimmed.chars().count()
        )));
    }
    let (redacted_content, content_redactions) = ua_core::redact::redact_secrets(raw_trimmed);
    let trimmed = redacted_content.trim();
    let char_len = trimmed.chars().count();
    if char_len > cap {
        return Err(UaError::invalid(format!(
            "content too long for {}: {char_len} > {cap} chars (put longer trace in detail)",
            entry_type.as_str()
        )));
    }
    if matches!(entry_type, EntryType::PatchSummary | EntryType::Suggestion) && is_invalid_evidence(trimmed) {
        return Err(UaError::invalid(format!(
            "{} requires a concrete 'evidence=' field (placeholder phrases like tbd/pending/unverified/should work are rejected)",
            entry_type.as_str()
        )));
    }

    let mut total_redactions = content_redactions;
    let clean_detail = match detail {
        Some(d) => {
            if d.len() > MAX_DETAIL_BYTES {
                return Err(UaError::invalid(format!(
                    "detail exceeds {MAX_DETAIL_BYTES} bytes ({} bytes)",
                    d.len()
                )));
            }
            if d.trim().is_empty() {
                None
            } else {
                let (redacted_detail, n) = ua_core::redact::redact_secrets(d);
                total_redactions += n;
                if redacted_detail.len() > MAX_DETAIL_BYTES {
                    return Err(UaError::invalid(format!(
                        "detail exceeds {MAX_DETAIL_BYTES} bytes after redaction ({} bytes)",
                        redacted_detail.len()
                    )));
                }
                Some(redacted_detail)
            }
        }
        None => None,
    };

    let clean_label = validate_work_label(work_label)?;

    let resolved_ttl = match entry_type {
        EntryType::Claim => {
            let ttl = ttl_seconds.unwrap_or(DEFAULT_CLAIM_TTL_SECONDS);
            if !(MIN_CLAIM_TTL_SECONDS..=MAX_CLAIM_TTL_SECONDS).contains(&ttl) {
                return Err(UaError::invalid(format!(
                    "ttl_seconds must be between {MIN_CLAIM_TTL_SECONDS} and {MAX_CLAIM_TTL_SECONDS}"
                )));
            }
            Some(ttl)
        }
        _ => {
            if ttl_seconds.is_some() {
                return Err(UaError::invalid("ttl_seconds is only valid for CLAIM entries"));
            }
            None
        }
    };

    Ok(ValidatedEntry {
        entry_type,
        content: trimmed.to_string(),
        detail: clean_detail,
        work_label: clean_label,
        ttl_seconds: resolved_ttl,
        redacted_secrets: total_redactions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_placeholder_evidence() {
        for bad in [
            "change=fix parser",
            "change=fix parser | evidence=",
            "change=fix parser | evidence=TBD",
            "change=fix parser | evidence=pending CI",
            "change=fix parser | evidence=should work after rebase",
            "change=fix parser | evidence=N/A",
            "change=fix parser | evidence=looks right",
        ] {
            assert!(is_invalid_evidence(bad), "expected invalid: {bad}");
        }
        assert!(!is_invalid_evidence("change=fix parser | evidence=cargo test board passed (12/12)"));
    }

    #[test]
    fn verified_checkpoint_detects_solid_evidence() {
        assert!(is_verified_checkpoint("change=a | evidence=pytest tests/x.py passed"));
        assert!(!is_verified_checkpoint("change=a | evidence=pending rerun, passed locally"));
        assert!(!is_verified_checkpoint("change=a | evidence=compiled cleanly"));
    }

    #[test]
    fn validates_caps_and_ttl() {
        let too_long = "x".repeat(101);
        assert!(validate_entry(EntryType::Fact, &too_long, None, None, None).is_err());
        let ok_patch = format!("change={} | evidence=passed", "x".repeat(250));
        assert!(validate_entry(EntryType::PatchSummary, &ok_patch, None, None, None).is_ok());
        assert!(validate_entry(EntryType::Fact, "fact", None, None, Some(60)).is_err());
        assert!(validate_entry(EntryType::Claim, "claiming parser", None, None, Some(0)).is_err());
    }

    #[test]
    fn resolve_board_id_refuses_mismatched_task_pair() {
        assert_eq!(resolve_board_id(Some("task:7"), Some(7)).unwrap(), "task:7");
        assert_eq!(resolve_board_id(None, Some(7)).unwrap(), "task:7");
        assert_eq!(resolve_board_id(Some("mission:alpha"), None).unwrap(), "mission:alpha");
        assert!(resolve_board_id(Some("task:5"), Some(7)).is_err());
        assert!(resolve_board_id(Some("mission:alpha"), Some(7)).is_err());
        assert!(resolve_board_id(Some("task:0"), Some(0)).is_err());
    }
}
