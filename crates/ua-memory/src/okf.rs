//! Open Knowledge Format (OKF) v0.3 concept metadata, read from a note's YAML
//! front matter (`docs/memory.md`, "OKF profile"; task #3156).
//!
//! OKF (<https://github.com/open-knowledge-format/open-knowledge-format>) is a
//! vendor-neutral format for knowledge as Markdown files with YAML front
//! matter. A note is an OKF *concept* when its front matter is a mapping with
//! a non-empty `type`; that is the only key OKF requires. Vault pages copied
//! into memory by `vault_to_memory_ingest` keep their front matter in the
//! note content, so their OKF metadata is read back from the content on every
//! read: nothing is stored twice, and unknown keys survive every round trip.
//!
//! What is read (OKF v0.3 §4-§7):
//!
//! - `type`, `resource`, and the number of `sources` entries;
//! - lifecycle: `status` (`draft`, `stable`, `deprecated`; absent means
//!   `stable`; any other value is `unknown`, which OKF says is not current),
//!   `stale_after` (an instant; stale means "check again", not "false") and
//!   `superseded_by`;
//! - trust: `generated: {by, at}` and `verified: [{by, at}]` (a bare mapping
//!   is a one-item list; an event needs both `by` and `at`). The trust tier
//!   counts only *current* events, those at or after `generated.at` (or all
//!   when `generated` is absent): none is `unverified`, non-human actors only
//!   is `machine-confirmed`, any `human:<id>` actor is `human-reviewed`.
//!
//! Timestamps are RFC 3339 date-times with an offset or bare dates (the start
//! of that day in UTC); a date-time without an offset is invalid and ignored.
//!
//! **The trust tier is declared, not verified.** Anyone who can write a note
//! can write `verified: {by: human:x}` into it, so the tier is reported as
//! `trust_source: "frontmatter"` and never raises a note's rank or grants any
//! authority. ua's own verified-human signals stay the canonical tier
//! (`memory.tier.v1`) and verified-human ownership. Lifecycle signals only
//! ever lower a note ([`Concept::rank_factor`]), which is the safe direction:
//! a writer can demote a note it could already edit, and nothing else.
//!
//! **Legacy statuses.** Vault pages written before this profile carry free
//! text statuses (`current`, `proposed`, `archived`, ...). [`STATUS_ALIASES`]
//! maps the common ones explicitly; anything else is `unknown` and reported
//! with its raw value, but recall does not demote it.

use serde_json::{Map, Value, json};

/// OKF version this reader follows.
pub const OKF_VERSION: &str = "0.3";

/// Rank multiplier for a retired concept (`deprecated`, or `superseded_by` set).
pub const RETIRED_FACTOR: f64 = 0.5;
/// Rank multiplier for a concept past its `stale_after`.
pub const STALE_FACTOR: f64 = 0.8;

/// Explicit mapping from legacy vault statuses to OKF lifecycle values.
/// Compared case-insensitively after trimming; anything not listed (and not
/// an OKF value) is `unknown`.
pub const STATUS_ALIASES: &[(&str, Lifecycle)] = &[
    ("current", Lifecycle::Stable),
    ("active", Lifecycle::Stable),
    ("published", Lifecycle::Stable),
    ("approved", Lifecycle::Stable),
    ("approved-reference", Lifecycle::Stable),
    ("ready", Lifecycle::Stable),
    ("complete", Lifecycle::Stable),
    ("completed", Lifecycle::Stable),
    ("done", Lifecycle::Stable),
    ("proposed", Lifecycle::Draft),
    ("proposal", Lifecycle::Draft),
    ("wip", Lifecycle::Draft),
    ("working", Lifecycle::Draft),
    ("for-review", Lifecycle::Draft),
    ("research", Lifecycle::Draft),
    ("raw-research", Lifecycle::Draft),
    ("archived", Lifecycle::Deprecated),
    ("superseded", Lifecycle::Deprecated),
    ("retired", Lifecycle::Deprecated),
    ("obsolete", Lifecycle::Deprecated),
    ("historical-reference", Lifecycle::Deprecated),
];

/// OKF lifecycle status (§5.4), plus `Unknown` for a value OKF does not define.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lifecycle {
    Draft,
    Stable,
    Deprecated,
    Unknown,
}

impl Lifecycle {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Stable => "stable",
            Self::Deprecated => "deprecated",
            Self::Unknown => "unknown",
        }
    }

    /// The lifecycle for a raw `status` value: OKF values first, then
    /// [`STATUS_ALIASES`], else `Unknown`.
    pub fn parse(raw: &str) -> Self {
        let s = raw.trim().to_ascii_lowercase();
        match s.as_str() {
            "draft" => Self::Draft,
            "stable" => Self::Stable,
            "deprecated" => Self::Deprecated,
            _ => STATUS_ALIASES.iter().find(|(k, _)| *k == s).map(|(_, v)| *v).unwrap_or(Self::Unknown),
        }
    }
}

/// OKF trust tier (§5.3), lowest to highest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TrustTier {
    Unverified,
    MachineConfirmed,
    HumanReviewed,
}

impl TrustTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unverified => "unverified",
            Self::MachineConfirmed => "machine-confirmed",
            Self::HumanReviewed => "human-reviewed",
        }
    }
}

/// One `generated` or `verified` event: an actor and an instant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub by: String,
    /// The instant as written.
    pub at: String,
    /// Milliseconds since the epoch.
    pub at_ms: i64,
}

impl Event {
    fn claims_human_review(&self) -> bool {
        self.by.trim_start().to_ascii_lowercase().starts_with("human:")
    }
}

/// The OKF metadata of one concept.
#[derive(Debug, Clone, PartialEq)]
pub struct Concept {
    pub kind: String,
    pub resource: Option<String>,
    pub status: Lifecycle,
    /// The `status` value as written, when present.
    pub status_raw: Option<String>,
    pub stale_after: Option<String>,
    pub stale_after_ms: Option<i64>,
    pub superseded_by: Option<String>,
    pub generated: Option<Event>,
    /// Well-formed verification events, in file order.
    pub verified: Vec<Event>,
    pub source_count: usize,
}

/// Milliseconds since the epoch for an OKF timestamp: an RFC 3339 date-time
/// with an offset, or a bare `YYYY-MM-DD` date (00:00 UTC). A date-time
/// without an offset is invalid (`None`).
pub fn instant_ms(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if let Ok(ts) = s.parse::<jiff::Timestamp>() {
        return Some(ts.as_millisecond());
    }
    if s.len() == 10
        && let Ok(d) = s.parse::<jiff::civil::Date>()
    {
        return d
            .at(0, 0, 0, 0)
            .to_zoned_datetime(jiff::tz::TimeZone::UTC)
            .ok()
            .map(|z| z.timestamp().as_millisecond());
    }
    None
}

/// The front-matter block of `text` (without delimiters), when the note
/// starts with a `---` line and has a closing `---` or `...` line.
fn front_matter(text: &str) -> Option<&str> {
    let t = text.strip_prefix('\u{feff}').unwrap_or(text);
    let rest = t.strip_prefix("---\n").or_else(|| t.strip_prefix("---\r\n"))?;
    let mut offset = 0;
    for line in rest.split_inclusive('\n') {
        let l = line.trim_end();
        if l == "---" || l == "..." {
            return Some(&rest[..offset]);
        }
        offset += line.len();
    }
    None
}

fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn event(v: &Value) -> Option<Event> {
    let m = v.as_object()?;
    let by = m.get("by").and_then(scalar)?;
    let at = m.get("at").and_then(scalar)?;
    let at_ms = instant_ms(&at)?;
    Some(Event { by, at, at_ms })
}

/// The OKF concept in `text`'s front matter, or `None` when the note has no
/// front matter, it is not a YAML mapping, or it has no non-empty `type`.
pub fn parse(text: &str) -> Option<Concept> {
    let block = front_matter(text)?;
    if block.trim().is_empty() {
        return None;
    }
    let Value::Object(meta) = serde_saphyr::from_str::<Value>(block).ok()? else {
        return None;
    };
    from_map(&meta)
}

/// [`parse`] over an already-parsed front-matter mapping.
pub fn from_map(meta: &Map<String, Value>) -> Option<Concept> {
    let kind = meta.get("type").and_then(scalar)?;
    let status_raw = meta.get("status").and_then(scalar);
    let status = status_raw.as_deref().map(Lifecycle::parse).unwrap_or(Lifecycle::Stable);
    let stale_after = meta.get("stale_after").and_then(scalar);
    let stale_after_ms = stale_after.as_deref().and_then(instant_ms);
    let verified = match meta.get("verified") {
        Some(Value::Array(items)) => items.iter().filter_map(event).collect(),
        Some(v @ Value::Object(_)) => event(v).into_iter().collect(),
        _ => Vec::new(),
    };
    let source_count = match meta.get("sources") {
        Some(Value::Array(items)) => items.len(),
        _ => 0,
    };
    Some(Concept {
        kind,
        resource: meta.get("resource").and_then(scalar),
        status,
        status_raw,
        stale_after,
        stale_after_ms,
        superseded_by: meta.get("superseded_by").and_then(scalar),
        generated: meta.get("generated").and_then(event),
        verified,
        source_count,
    })
}

impl Concept {
    /// Verification events that count toward the trust tier (§5.3): those at
    /// or after `generated.at`, or all of them when `generated` is absent.
    pub fn current_verifications(&self) -> impl Iterator<Item = &Event> {
        let since = self.generated.as_ref().map(|g| g.at_ms);
        self.verified.iter().filter(move |e| since.is_none_or(|s| e.at_ms >= s))
    }

    /// The trust tier declared by the front matter (§5.3).
    pub fn trust_tier(&self) -> TrustTier {
        let mut tier = TrustTier::Unverified;
        for e in self.current_verifications() {
            tier = tier.max(if e.claims_human_review() {
                TrustTier::HumanReviewed
            } else {
                TrustTier::MachineConfirmed
            });
        }
        tier
    }

    /// Past `stale_after` at `at_ms` (§5.5). `false` without a valid `stale_after`.
    pub fn is_stale_at(&self, at_ms: i64) -> bool {
        self.stale_after_ms.is_some_and(|s| at_ms >= s)
    }

    /// Deprecated, or replaced by another concept.
    pub fn is_retired(&self) -> bool {
        self.status == Lifecycle::Deprecated || self.superseded_by.is_some()
    }

    /// Current knowledge in OKF's sense: `stable` and not superseded.
    pub fn is_current(&self) -> bool {
        self.status == Lifecycle::Stable && self.superseded_by.is_none()
    }

    /// Recall rank multiplier at `at_ms`: [`RETIRED_FACTOR`] when retired,
    /// times [`STALE_FACTOR`] when stale; `1.0` otherwise. Never above 1.
    pub fn rank_factor(&self, at_ms: i64) -> f64 {
        let mut f = 1.0;
        if self.is_retired() {
            f *= RETIRED_FACTOR;
        }
        if self.is_stale_at(at_ms) {
            f *= STALE_FACTOR;
        }
        f
    }

    /// The `okf` block readers return. `stale` is `null` when no instant is given.
    pub fn block(&self, at_ms: Option<i64>) -> Value {
        let current: Vec<&Event> = self.current_verifications().collect();
        let latest = current.iter().max_by_key(|e| e.at_ms);
        let mut v = json!({
            "version": OKF_VERSION,
            "type": self.kind,
            "status": self.status.as_str(),
            "current": self.is_current(),
            "trust_tier": self.trust_tier().as_str(),
            "trust_source": "frontmatter",
            "stale": at_ms.map(|t| self.is_stale_at(t)),
        });
        let o = v.as_object_mut().expect("object");
        if let Some(raw) = &self.status_raw
            && raw.to_ascii_lowercase() != self.status.as_str()
        {
            o.insert("status_raw".into(), json!(raw));
        }
        if let Some(s) = &self.stale_after {
            o.insert("stale_after".into(), json!(s));
        }
        if let Some(s) = &self.superseded_by {
            o.insert("superseded_by".into(), json!(s));
        }
        if let Some(r) = &self.resource {
            o.insert("resource".into(), json!(r));
        }
        if let Some(g) = &self.generated {
            o.insert("generated".into(), json!({ "by": g.by, "at": g.at }));
        }
        if let Some(l) = latest {
            o.insert("verified".into(), json!({ "by": l.by, "at": l.at, "current_count": current.len() }));
        }
        if self.verified.len() > current.len() {
            o.insert("verified_before_last_change".into(), json!(self.verified.len() - current.len()));
        }
        if self.source_count > 0 {
            o.insert("sources".into(), json!(self.source_count));
        }
        v
    }
}

/// The `okf` block for a note's content at `at_ms`, or `None` when the
/// content is not an OKF concept.
pub fn block_for(content: &str, at_ms: Option<i64>) -> Option<Value> {
    parse(content).map(|c| c.block(at_ms))
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: i64 = 1_781_870_400_000; // 2026-06-19T12:00:00Z

    fn note(fm: &str) -> String {
        format!("---\n{fm}\n---\n\n# Body\n")
    }

    #[test]
    fn needs_front_matter_with_a_type() {
        assert!(parse("# no front matter").is_none());
        assert!(parse(&note("title: x")).is_none());
        assert!(parse(&note("type: \"\"")).is_none());
        assert!(parse("---\ntype: Metric\n").is_none(), "unterminated block is not front matter");
        let c = parse(&note("type: Metric")).expect("concept");
        assert_eq!(c.kind, "Metric");
        assert_eq!(c.status, Lifecycle::Stable, "absent status is stable");
        assert_eq!(c.trust_tier(), TrustTier::Unverified);
        assert!(c.is_current());
    }

    #[test]
    fn statuses_map_okf_values_aliases_and_unknown() {
        for (raw, want) in [
            ("draft", Lifecycle::Draft),
            ("Stable", Lifecycle::Stable),
            ("deprecated", Lifecycle::Deprecated),
            ("current", Lifecycle::Stable),
            ("proposed", Lifecycle::Draft),
            ("archived", Lifecycle::Deprecated),
            ("pass", Lifecycle::Unknown),
        ] {
            let c = parse(&note(&format!("type: Page\nstatus: {raw}"))).unwrap();
            assert_eq!(c.status, want, "{raw}");
        }
        let c = parse(&note("type: Page\nstatus: shipped")).unwrap();
        assert!(!c.is_current(), "unknown status is not current");
        assert!(!c.is_retired(), "unknown status is not retired");
        assert_eq!(c.rank_factor(T0), 1.0, "recall does not demote an unknown status");
        assert_eq!(c.block(None)["status_raw"], "shipped");
    }

    #[test]
    fn trust_tier_counts_only_current_events() {
        let c = parse(&note(
            "type: Metric\n\
             generated: { by: agent-1/model-a, at: 2026-06-20T22:53:05Z }\n\
             verified:\n  - { by: human:reviewer-1, at: 2026-06-19T09:00:00Z }\n  - { by: process:nightly, at: 2026-06-21T02:00:00Z }",
        ))
        .unwrap();
        // The human check predates the last generation, so it no longer counts.
        assert_eq!(c.trust_tier(), TrustTier::MachineConfirmed);
        let b = c.block(None);
        assert_eq!(b["verified"]["by"], "process:nightly");
        assert_eq!(b["verified_before_last_change"], 1);

        let c = parse(&note("type: Metric\nverified: { by: \"human:reviewer-1\", at: 2026-06-25 }")).unwrap();
        assert_eq!(c.trust_tier(), TrustTier::HumanReviewed, "bare mapping, no generated: all count");
    }

    #[test]
    fn malformed_events_and_naive_times_are_ignored() {
        let c = parse(&note(
            "type: Metric\nverified:\n  - { by: human:reviewer-1 }\n  - { by: human:reviewer-1, at: 2026-06-25T09:00:00 }\n  - { at: 2026-06-25T09:00:00Z }",
        ))
        .unwrap();
        assert!(c.verified.is_empty());
        assert_eq!(c.trust_tier(), TrustTier::Unverified);
        assert_eq!(instant_ms("2026-06-25T09:00:00"), None);
        assert_eq!(instant_ms("2026-06-19"), Some(1_781_827_200_000));
        assert_eq!(instant_ms("2026-06-19T12:00:00Z"), Some(T0));
    }

    #[test]
    fn staleness_and_retirement_only_lower_the_rank() {
        let c = parse(&note("type: Playbook\nstale_after: 2026-06-19T12:00:00Z")).unwrap();
        assert!(!c.is_stale_at(T0 - 1));
        assert!(c.is_stale_at(T0), "stale on the instant itself");
        assert_eq!(c.rank_factor(T0), STALE_FACTOR);
        assert_eq!(c.block(Some(T0))["stale"], true);
        assert_eq!(c.block(None)["stale"], Value::Null);

        let c = parse(&note("type: Playbook\nstatus: deprecated\nstale_after: 2020-01-01")).unwrap();
        assert!((c.rank_factor(T0) - RETIRED_FACTOR * STALE_FACTOR).abs() < 1e-12);
        let c = parse(&note("type: Playbook\nsuperseded_by: /playbooks/new.md")).unwrap();
        assert!(c.is_retired() && !c.is_current());
        assert_eq!(c.block(None)["superseded_by"], "/playbooks/new.md");

        let c = parse(&note(
            "type: Metric\nverified: { by: \"human:reviewer-1\", at: 2026-06-25T09:00:00Z }\nstatus: stable",
        ))
        .unwrap();
        assert_eq!(c.rank_factor(T0), 1.0, "a declared human review never raises the rank");
    }

    #[test]
    fn crlf_bom_and_sources_count() {
        let text = "\u{feff}---\r\ntype: Table\r\nresource: https://example.com/t\r\nsources:\r\n  - resource: https://example.com/a\r\n  - resource: https://example.com/b\r\n---\r\nbody";
        let c = parse(text).unwrap();
        assert_eq!(c.source_count, 2);
        let b = c.block(None);
        assert_eq!(b["resource"], "https://example.com/t");
        assert_eq!(b["sources"], 2);
        assert_eq!(b["trust_source"], "frontmatter");
    }
}
