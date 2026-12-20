//! Deterministic structural extractor and `#3119` replace fail-safe guard
//! (`docs/knowledge-graph.md`, "Episodes and ingestion", slice K4, task #3146).
//!
//! Runs with zero model calls and zero network access:
//! - Strips Markdown fenced code blocks and inline code spans so code samples
//!   never generate false-positive links, tasks, URLs, or mentions.
//! - Parses leading YAML front matter (`---` … `---`) and maps ontology
//!   predicate keys (core pack + organization-published predicates) to
//!   structured facts (`confidence = 1.0`).
//! - Extracts `[[wikilinks]]`, PR references, `#task` / `task:N` references,
//!   GitHub / `repo:` repositories, `project:` identifiers, `branch:` /
//!   slash-prefixed branches, URLs, and known agents / organization members.
//! - Enforces the per-episode hard caps (`64` entities, `128` facts, `32`
//!   aliases per entity, `16 KiB` total `span_json`) and reports every cap hit
//!   explicitly in [`ExtractionTruncation`].

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use ua_core::{UaError, UaResult};

use crate::entity;

/// Maximum extracted entities per episode (`docs/knowledge-graph.md`).
pub const MAX_EPISODE_ENTITIES: usize = 64;
/// Maximum extracted facts per episode (`docs/knowledge-graph.md`).
pub const MAX_EPISODE_FACTS: usize = 128;
/// Maximum aliases kept per extracted entity (`docs/knowledge-graph.md`).
pub const MAX_ALIASES_PER_ENTITY: usize = 32;
/// Maximum cumulative UTF-8 bytes of `span_json` per episode (`docs/knowledge-graph.md`).
pub const MAX_SPAN_JSON_BYTES: usize = 16 * 1024;
/// Confidence stamped on exact external keys and explicit front-matter facts.
pub const CONFIDENCE_KEY: f64 = 1.0;
/// Confidence stamped on alias / name-based structural extractions.
pub const CONFIDENCE_ALIAS: f64 = 0.9;
/// Minimum closed rows required before the `#3119` fail-safe trips (must exceed this AND >75%).
pub const FAILSAFE_MIN_CLOSES: usize = 10;

const MAX_VALUE_BYTES: usize = 256;

const BRANCH_PREFIXES: &[&str] = &[
    "task", "feat", "feature", "fix", "bugfix", "chore", "docs", "ci", "refactor", "release", "hotfix", "wip",
];

/// Core ontology predicates eligible for deterministic front-matter mapping.
/// `(predicate_name, is_literal, default_range_class)`
const CORE_FM_PREDICATES: &[(&str, bool, &str)] = &[
    ("works_on", false, "Work"),
    ("owns", false, "Thing"),
    ("part_of", false, "Thing"),
    ("depends_on_service", false, "Service"),
    ("located_in", false, "Place"),
    ("decided", false, "Decision"),
    ("about", false, "Thing"),
    ("uses", false, "Tool"),
    ("reports_to", false, "Person"),
    ("homepage", true, "Document"),
    ("started_on", true, "Thing"),
];

/// `#3119` fail-safe guard (`docs/knowledge-graph.md`, "Pipeline" step 5):
/// replacing a source or index slice that would close **more than 10** rows
/// AND **more than 75%** of its currently live rows is refused with
/// `ingest_failsafe_triggered` unless `force == true`.
///
/// Returns `Ok(true)` when the threshold was tripped and overridden by
/// `force == true` (so the caller records a forced-override ledger event),
/// and `Ok(false)` when within safe bounds.
pub fn check_replace_failsafe(live_count: usize, closing_count: usize, force: bool) -> UaResult<bool> {
    let tripped = live_count > 0
        && closing_count > FAILSAFE_MIN_CLOSES
        && (closing_count as u128) * 4 > (live_count as u128) * 3;
    if !tripped {
        return Ok(false);
    }
    if force {
        return Ok(true);
    }
    let pct = (closing_count * 100) / live_count;
    Err(UaError::invalid_code(
        "ingest_failsafe_triggered",
        format!(
            "replacement would close {closing_count} of {live_count} live rows ({pct}%, exceeding >{FAILSAFE_MIN_CLOSES} and >75%); pass force=true to override"
        ),
    ))
}

/// Hint for one known organization member (matches by immutable `user_id` or name).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberHint {
    pub user_id: String,
    pub name: String,
}

/// Hint for one known agent (matches by immutable `agent_id` or label).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentHint {
    pub agent_id: String,
    pub label: String,
}

/// Hint for an organization-published predicate usable in YAML front matter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PredicateHint {
    pub name: String,
    pub is_literal: bool,
    pub range_class: Option<String>,
}

/// Input to [`extract_structural`].
#[derive(Debug, Clone, Default)]
pub struct ExtractInput<'a> {
    /// Subject label / title (for example a note's title or path stem) used as
    /// the subject of front-matter facts when no explicit `subject`/`title` key
    /// is declared in front matter.
    pub title: Option<&'a str>,
    /// Raw Markdown text (optional leading YAML front matter + body).
    pub content: &'a str,
    /// Known organization members for deterministic `Person` extraction.
    pub members: &'a [MemberHint],
    /// Known agents for deterministic `Agent` extraction.
    pub agents: &'a [AgentHint],
    /// Additional organization-published predicates beyond the core pack.
    pub extra_predicates: &'a [PredicateHint],
}

/// One deterministically extracted entity candidate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExtractedEntity {
    pub class: String,
    pub label: String,
    pub aliases: Vec<String>,
    pub keys: Vec<String>,
    pub confidence: f64,
    pub span_json: Value,
}

/// Object of an extracted fact: either an entity reference or a literal value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FactObject {
    Entity { class: String, label: String, key: Option<String> },
    Literal { value: String },
}

/// One deterministically extracted fact (typically from YAML front matter).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExtractedFact {
    pub subject_class: String,
    pub subject_label: String,
    pub predicate: String,
    pub object: FactObject,
    pub confidence: f64,
    pub span_json: Value,
}

/// Explicit cap-hit reporting (`docs/knowledge-graph.md`: never fail silently).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractionTruncation {
    pub entities_truncated: bool,
    pub facts_truncated: bool,
    pub aliases_truncated: bool,
    pub spans_truncated: bool,
}

/// Output of [`extract_structural`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ExtractionResult {
    pub entities: Vec<ExtractedEntity>,
    pub facts: Vec<ExtractedFact>,
    /// Cleaned `[[wikilink]]` targets in document order (useful for `links_to`).
    pub wikilink_targets: Vec<String>,
    pub span_bytes_used: usize,
    pub truncated: ExtractionTruncation,
}

// ---------------------------------------------------------------------------
// Front-matter splitter & minimal YAML mapping parser (no external crate)
// ---------------------------------------------------------------------------

/// Split a leading `---` … `---` YAML front-matter block from Markdown body.
pub fn split_front_matter(text: &str) -> (Option<&str>, &str) {
    let t = text.strip_prefix('\u{feff}').unwrap_or(text);
    let Some(rest) = t.strip_prefix("---\n").or_else(|| t.strip_prefix("---\r\n")) else {
        return (None, text);
    };
    let mut offset = 0usize;
    for line in rest.split_inclusive('\n') {
        if line.trim_end() == "---" {
            let body = &rest[offset + line.len()..];
            return (Some(&rest[..offset]), body);
        }
        offset += line.len();
    }
    (None, text)
}

fn unquote_yaml_scalar(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        return s[1..s.len() - 1].trim().to_string();
    }
    // Strip trailing inline comment (` # ...`) on unquoted scalars.
    let no_comment = match s.find(" #").or_else(|| s.find("\t#")) {
        Some(idx) => &s[..idx],
        None => s,
    };
    no_comment.trim().to_string()
}

fn parse_front_matter_map(block: &str) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut current_key: Option<String> = None;

    for raw_line in block.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // Block sequence item under the active top-level key.
        if (raw_line.starts_with(' ') || raw_line.starts_with('\t'))
            && let Some(item) = trimmed.strip_prefix("- ")
            && let Some(ref key) = current_key
        {
            let val = unquote_yaml_scalar(item);
            if !val.is_empty() {
                map.entry(key.clone()).or_default().push(val);
            }
            continue;
        }
        // Indented nested mapping lines reset nothing; only top-level `key: val` starts a new key.
        if raw_line.starts_with(' ') || raw_line.starts_with('\t') {
            continue;
        }
        let Some((raw_k, raw_v)) = raw_line.split_once(':') else {
            current_key = None;
            continue;
        };
        let key = unquote_yaml_scalar(raw_k).to_ascii_lowercase();
        if key.is_empty() {
            current_key = None;
            continue;
        }
        let val_part = raw_v.trim();
        if val_part.is_empty() {
            current_key = Some(key);
            continue;
        }
        current_key = Some(key.clone());
        if !val_part.starts_with("[[")
            && let Some(inner) = val_part.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        {
            for item in inner.split(',') {
                let v = unquote_yaml_scalar(item);
                if !v.is_empty() {
                    map.entry(key.clone()).or_default().push(v);
                }
            }
        } else {
            let v = unquote_yaml_scalar(val_part);
            if !v.is_empty() {
                map.entry(key).or_default().push(v);
            }
        }
    }
    map
}

// ---------------------------------------------------------------------------
// Code-fence and inline-code masking (preserves byte structure, removes decoys)
// ---------------------------------------------------------------------------

/// Replace fenced code blocks (`` ``` `` / `~~~`) and inline backtick code
/// spans with spaces so code snippets never trigger structural extractions.
pub fn mask_markdown_code(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let mut fence: Option<(u8, usize)> = None;

    for line in body.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if let Some((fch, flen)) = fence {
            let count = trimmed.bytes().take_while(|&b| b == fch).count();
            let rest_empty = trimmed[count..].trim().is_empty();
            if count >= flen && rest_empty {
                fence = None;
            }
            out.push('\n');
            continue;
        }
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            let fch = trimmed.as_bytes()[0];
            let flen = trimmed.bytes().take_while(|&b| b == fch).count();
            fence = Some((fch, flen));
            out.push('\n');
            continue;
        }
        // Mask inline backtick code spans on this line.
        mask_inline_code_line(line, &mut out);
    }
    out
}

fn mask_inline_code_line(line: &str, out: &mut String) {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        if bytes[i] == b'`' {
            let mut ticks = 0;
            while i + ticks < len && bytes[i + ticks] == b'`' {
                ticks += 1;
            }
            // Find matching closing run of exact length `ticks`.
            let search_start = i + ticks;
            let mut j = search_start;
            let mut found = None;
            while j < len {
                if bytes[j] == b'`' {
                    let mut run = 0;
                    while j + run < len && bytes[j + run] == b'`' {
                        run += 1;
                    }
                    if run == ticks {
                        found = Some(j + run);
                        break;
                    }
                    j += run;
                } else {
                    j += 1;
                }
            }
            if let Some(end) = found {
                for _ in i..end {
                    out.push(' ');
                }
                i = end;
                continue;
            }
            // Unclosed backticks: keep literal text.
            out.push_str(&line[i..i + ticks]);
            i += ticks;
        } else {
            let ch = line[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
}

// ---------------------------------------------------------------------------
// Collector enforcing per-episode caps & deduplication
// ---------------------------------------------------------------------------

struct Collector {
    entities: Vec<ExtractedEntity>,
    /// Deduplication index: `(class, canonical_key_or_norm_label) -> index in entities`.
    entity_index: HashMap<(String, String), usize>,
    facts: Vec<ExtractedFact>,
    fact_seen: BTreeSet<(String, String, String, String)>,
    wikilink_targets: Vec<String>,
    wikilink_seen: BTreeSet<String>,
    span_bytes_used: usize,
    truncated: ExtractionTruncation,
}

impl Collector {
    fn new() -> Self {
        Self {
            entities: Vec::new(),
            entity_index: HashMap::new(),
            facts: Vec::new(),
            fact_seen: BTreeSet::new(),
            wikilink_targets: Vec::new(),
            wikilink_seen: BTreeSet::new(),
            span_bytes_used: 0,
            truncated: ExtractionTruncation::default(),
        }
    }

    fn alloc_span(&mut self, candidate: Value) -> Value {
        let bytes = candidate.to_string().len();
        if self.span_bytes_used + bytes <= MAX_SPAN_JSON_BYTES {
            self.span_bytes_used += bytes;
            candidate
        } else {
            self.truncated.spans_truncated = true;
            json!({})
        }
    }

    fn push_entity(
        &mut self,
        class: &str,
        label: &str,
        aliases: &[&str],
        keys: &[&str],
        confidence: f64,
        span: Value,
    ) {
        let label = label.trim();
        if label.is_empty() || label.len() > MAX_VALUE_BYTES || label.chars().any(char::is_control) {
            return;
        }
        let norm_label = entity::normalize(label);
        if norm_label.is_empty() {
            return;
        }
        let dedup_key = keys
            .first()
            .map(|k| entity::normalize(k))
            .filter(|k| !k.is_empty())
            .unwrap_or_else(|| norm_label.clone());
        let map_key = (class.to_string(), dedup_key);

        if let Some(&idx) = self.entity_index.get(&map_key) {
            let ent = &mut self.entities[idx];
            if confidence > ent.confidence {
                ent.confidence = confidence;
            }
            for &a in aliases {
                Self::merge_alias(ent, a, &mut self.truncated);
            }
            for &k in keys {
                Self::merge_key(ent, k);
            }
            return;
        }

        if self.entities.len() >= MAX_EPISODE_ENTITIES {
            self.truncated.entities_truncated = true;
            return;
        }

        let span_json = self.alloc_span(span);
        let mut ent = ExtractedEntity {
            class: class.to_string(),
            label: label.to_string(),
            aliases: Vec::new(),
            keys: Vec::new(),
            confidence,
            span_json,
        };
        for &a in aliases {
            Self::merge_alias(&mut ent, a, &mut self.truncated);
        }
        for &k in keys {
            Self::merge_key(&mut ent, k);
        }
        let idx = self.entities.len();
        self.entities.push(ent);
        self.entity_index.insert(map_key, idx);
    }

    fn merge_alias(ent: &mut ExtractedEntity, raw: &str, trunc: &mut ExtractionTruncation) {
        let a = raw.trim();
        if a.is_empty() || a.len() > MAX_VALUE_BYTES || a.chars().any(char::is_control) {
            return;
        }
        let norm = entity::normalize(a);
        if norm.is_empty() || norm == entity::normalize(&ent.label) {
            return;
        }
        if ent.aliases.iter().any(|existing| entity::normalize(existing) == norm) {
            return;
        }
        if ent.aliases.len() >= MAX_ALIASES_PER_ENTITY {
            trunc.aliases_truncated = true;
            return;
        }
        ent.aliases.push(a.to_string());
    }

    fn merge_key(ent: &mut ExtractedEntity, raw: &str) {
        let k = raw.trim();
        if k.is_empty() || k.len() > MAX_VALUE_BYTES || k.chars().any(char::is_control) {
            return;
        }
        let norm = entity::normalize(k);
        if norm.is_empty() || ent.keys.iter().any(|existing| entity::normalize(existing) == norm) {
            return;
        }
        ent.keys.push(k.to_string());
    }

    fn push_fact(
        &mut self,
        subject_class: &str,
        subject_label: &str,
        predicate: &str,
        object: FactObject,
        confidence: f64,
        span: Value,
    ) {
        let obj_sig = match &object {
            FactObject::Entity { class, label, key } => {
                format!("e:{}:{}:{}", class, entity::normalize(label), key.as_deref().unwrap_or(""))
            }
            FactObject::Literal { value } => format!("l:{}", entity::normalize(value)),
        };
        let dedup =
            (subject_class.to_string(), entity::normalize(subject_label), predicate.to_string(), obj_sig);
        if !self.fact_seen.insert(dedup) {
            return;
        }
        if self.facts.len() >= MAX_EPISODE_FACTS {
            self.truncated.facts_truncated = true;
            return;
        }
        let span_json = self.alloc_span(span);
        self.facts.push(ExtractedFact {
            subject_class: subject_class.to_string(),
            subject_label: subject_label.to_string(),
            predicate: predicate.to_string(),
            object,
            confidence,
            span_json,
        });
    }

    fn push_wikilink_target(&mut self, target: &str) {
        let t = target.trim();
        if !t.is_empty() && self.wikilink_seen.insert(t.to_string()) {
            self.wikilink_targets.push(t.to_string());
        }
    }
}

// ---------------------------------------------------------------------------
// Extraction scanners
// ---------------------------------------------------------------------------

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_branch_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-')
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

fn is_url_byte(b: u8) -> bool {
    b.is_ascii_graphic() && !matches!(b, b'<' | b'>' | b'"' | b'\'' | b'`' | b'[' | b']' | b'{' | b'}')
}

fn trim_trailing_punct(s: &str) -> &str {
    s.trim_end_matches(['.', ',', ';', ':', ')', ']', '}', '!', '?'])
}

fn strip_wikilink_brackets(raw: &str) -> (&str, Option<&str>) {
    let s = raw.trim();
    if let Some(inner) = s.strip_prefix("[[").and_then(|x| x.strip_suffix("]]")) {
        let (target, alias) = match inner.split_once('|') {
            Some((t, a)) => (t.trim(), Some(a.trim()).filter(|x| !x.is_empty())),
            None => (inner.trim(), None),
        };
        let target = target.split('#').next().unwrap_or(target).trim();
        (target, alias)
    } else {
        (s, None)
    }
}

fn extract_front_matter(
    fm_block: &str,
    default_title: Option<&str>,
    extra_predicates: &[PredicateHint],
    col: &mut Collector,
) {
    let map = parse_front_matter_map(fm_block);
    if map.is_empty() {
        return;
    }

    let subject_class = map
        .get("class")
        .or_else(|| map.get("entity_class"))
        .and_then(|v| v.first())
        .map(String::as_str)
        .unwrap_or("Document");
    let subject_label = map
        .get("title")
        .or_else(|| map.get("name"))
        .and_then(|v| v.first())
        .map(String::as_str)
        .or(default_title);

    if let Some(subj) = subject_label {
        let aliases: Vec<&str> =
            map.get("aliases").map(|v| v.iter().map(String::as_str).collect()).unwrap_or_default();
        let keys: Vec<&str> =
            map.get("keys").map(|v| v.iter().map(String::as_str).collect()).unwrap_or_default();
        if !aliases.is_empty()
            || !keys.is_empty()
            || map.contains_key("class")
            || map.contains_key("entity_class")
        {
            let conf = if !keys.is_empty() { CONFIDENCE_KEY } else { CONFIDENCE_ALIAS };
            col.push_entity(
                subject_class,
                subj,
                &aliases,
                &keys,
                conf,
                json!({ "source": "frontmatter", "field": "subject" }),
            );
        }
    }

    // Build predicate lookup table (core + organization extras).
    let mut pred_lookup: HashMap<String, (bool, String)> = HashMap::new();
    for &(name, is_lit, range) in CORE_FM_PREDICATES {
        pred_lookup.insert(name.to_string(), (is_lit, range.to_string()));
    }
    for p in extra_predicates {
        pred_lookup.insert(
            p.name.trim().to_ascii_lowercase(),
            (p.is_literal, p.range_class.clone().unwrap_or_else(|| "Thing".to_string())),
        );
    }

    if let Some(subj) = subject_label {
        for (key, values) in &map {
            let Some((is_literal, range_class)) = pred_lookup.get(key) else {
                continue;
            };
            for val in values {
                if *is_literal {
                    col.push_fact(
                        subject_class,
                        subj,
                        key,
                        FactObject::Literal { value: val.clone() },
                        CONFIDENCE_KEY,
                        json!({ "source": "frontmatter", "key": key }),
                    );
                } else {
                    let (target, alias) = strip_wikilink_brackets(val);
                    if target.is_empty() {
                        continue;
                    }
                    let alias_slice: Vec<&str> = alias.into_iter().collect();
                    col.push_entity(
                        range_class,
                        target,
                        &alias_slice,
                        &[],
                        CONFIDENCE_KEY,
                        json!({ "source": "frontmatter", "key": key }),
                    );
                    col.push_fact(
                        subject_class,
                        subj,
                        key,
                        FactObject::Entity {
                            class: range_class.clone(),
                            label: target.to_string(),
                            key: None,
                        },
                        CONFIDENCE_KEY,
                        json!({ "source": "frontmatter", "key": key }),
                    );
                }
            }
        }
    }
}

fn extract_wikilinks(text: &str, col: &mut Collector) {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i + 4 <= len {
        if bytes[i] == b'[' && bytes[i + 1] == b'[' {
            let start = i + 2;
            if let Some(rel_end) = text[start..].find("]]") {
                let raw = &text[start..start + rel_end];
                if !raw.contains(['\n', '\r', '[', ']']) {
                    let (target_raw, alias) = match raw.split_once('|') {
                        Some((t, a)) => (t.trim(), Some(a.trim()).filter(|x| !x.is_empty())),
                        None => (raw.trim(), None),
                    };
                    let target = target_raw.split('#').next().unwrap_or(target_raw).trim();
                    let target = target.trim_end_matches('\\').trim();
                    if !target.is_empty() {
                        col.push_wikilink_target(target);
                        let label = target.rsplit('/').next().unwrap_or(target).trim();
                        let mut aliases = Vec::new();
                        if let Some(a) = alias {
                            aliases.push(a);
                        }
                        if label != target {
                            aliases.push(target);
                        }
                        col.push_entity(
                            "Concept",
                            label,
                            &aliases,
                            &[],
                            CONFIDENCE_ALIAS,
                            json!({ "source": "wikilink", "target": target }),
                        );
                    }
                    i = start + rel_end + 2;
                    continue;
                }
            }
            i += 2;
            continue;
        }
        i += 1;
    }
}

/// Extract URLs (`https://...` / `http://...`), promoting GitHub repository
/// URLs (`https://github.com/<owner>/<repo>`) into `Repository` entities.
/// Returns byte ranges of extracted URLs so downstream scanners (`#123`,
/// branches) don't double-parse URL fragments.
fn extract_urls(text: &str, col: &mut Collector) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i + 8 < len {
        let is_https = bytes[i..].starts_with(b"https://");
        let is_http = !is_https && bytes[i..].starts_with(b"http://");
        if (is_https || is_http) && (i == 0 || !is_word_byte(bytes[i - 1])) {
            let mut end = i;
            while end < len && is_url_byte(bytes[end]) {
                end += 1;
            }
            let raw = trim_trailing_punct(&text[i..end]);
            let clean_end = i + raw.len();
            if raw.len() > 10 {
                spans.push((i, clean_end));
                if let Some((owner, repo, pr_num)) = parse_github_url(raw) {
                    let repo_url = format!("https://github.com/{owner}/{repo}");
                    let slug = format!("{owner}/{repo}");
                    col.push_entity(
                        "Repository",
                        repo,
                        &[&slug],
                        &[&repo_url],
                        CONFIDENCE_KEY,
                        json!({ "source": "url", "url": raw }),
                    );
                    if let Some(pr) = pr_num {
                        let pr_key = format!("pr:{pr}");
                        let pr_label = format!("PR #{pr}");
                        col.push_entity(
                            "Deliverable",
                            &pr_label,
                            &[],
                            &[&pr_key],
                            CONFIDENCE_KEY,
                            json!({ "source": "url", "url": raw }),
                        );
                    }
                } else {
                    let norm_url = raw.trim_end_matches('/');
                    let label = norm_url
                        .strip_prefix("https://")
                        .or_else(|| norm_url.strip_prefix("http://"))
                        .unwrap_or(norm_url);
                    col.push_entity(
                        "Document",
                        label,
                        &[],
                        &[norm_url],
                        CONFIDENCE_KEY,
                        json!({ "source": "url", "url": norm_url }),
                    );
                }
            }
            i = clean_end.max(i + 1);
            continue;
        }
        i += 1;
    }
    spans
}

fn parse_github_url(url: &str) -> Option<(&str, &str, Option<&str>)> {
    let rest = url.strip_prefix("https://github.com/").or_else(|| url.strip_prefix("http://github.com/"))?;
    let mut parts = rest.split('/');
    let owner = parts.next()?.trim();
    let repo_raw = parts.next()?.trim();
    let repo = repo_raw.strip_suffix(".git").unwrap_or(repo_raw);
    if owner.is_empty() || repo.is_empty() {
        return None;
    }
    let pr = match (parts.next(), parts.next()) {
        (Some("pull"), Some(num)) => {
            let digits = num.split(['#', '?']).next().unwrap_or(num);
            (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())).then_some(digits)
        }
        _ => None,
    };
    Some((owner, repo, pr))
}

fn in_ranges(pos: usize, ranges: &[(usize, usize)]) -> bool {
    ranges.iter().any(|&(s, e)| pos >= s && pos < e)
}

/// Extract PR refs (`PR #42`, `pr:42`), task refs (`#42`, `task:42`),
/// `repo:<owner>/<name>`, `project:<name>`, and branches (`branch:<name>`,
/// `<prefix>/<name>`).
fn extract_refs(text: &str, url_ranges: &[(usize, usize)], col: &mut Collector) {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut pr_hash_positions: BTreeSet<usize> = BTreeSet::new();

    // Pass 1: PR references (`PR #42`, `pr #42`, `pr:42`).
    let mut i = 0;
    while i + 3 <= len {
        if in_ranges(i, url_ranges) {
            i += 1;
            continue;
        }
        if bytes[i..i + 2].eq_ignore_ascii_case(b"pr") && (i == 0 || !is_word_byte(bytes[i - 1])) {
            let mut j = i + 2;
            let mut matched_sep = false;
            if j < len && bytes[j] == b':' {
                j += 1;
                matched_sep = true;
            } else if j < len && matches!(bytes[j], b' ' | b'\t') {
                while j < len && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                if j < len && bytes[j] == b'#' {
                    pr_hash_positions.insert(j);
                    j += 1;
                    matched_sep = true;
                }
            } else if j < len && bytes[j] == b'#' {
                pr_hash_positions.insert(j);
                j += 1;
                matched_sep = true;
            }
            if matched_sep {
                let start = j;
                let mut end = start;
                while end < len && bytes[end].is_ascii_digit() {
                    end += 1;
                }
                let digits = end - start;
                let next_ok = end == len || !is_word_byte(bytes[end]);
                if (1..=6).contains(&digits) && next_ok {
                    let num = &text[start..end];
                    let key = format!("pr:{num}");
                    let label = format!("PR #{num}");
                    col.push_entity(
                        "Deliverable",
                        &label,
                        &[],
                        &[&key],
                        CONFIDENCE_KEY,
                        json!({ "source": "pr_ref", "id": num }),
                    );
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }

    // Pass 2: Task references (`#42`, `task:42`, `task-42`, `task 42`), skipping PR `#`.
    i = 0;
    while i < len {
        if in_ranges(i, url_ranges) {
            i += 1;
            continue;
        }
        if bytes[i] == b'#' && !pr_hash_positions.contains(&i) {
            let prev_ok =
                i == 0 || (!is_word_byte(bytes[i - 1]) && !matches!(bytes[i - 1], b'&' | b'/' | b'#'));
            if prev_ok {
                let start = i + 1;
                let mut end = start;
                while end < len && bytes[end].is_ascii_digit() {
                    end += 1;
                }
                let digits = end - start;
                let next_ok = end == len || !is_word_byte(bytes[end]);
                if (1..=6).contains(&digits) && next_ok {
                    let num = &text[start..end];
                    let key = format!("task:{num}");
                    let alias = format!("#{num}");
                    col.push_entity(
                        "Task",
                        &key,
                        &[&alias],
                        &[&key],
                        CONFIDENCE_KEY,
                        json!({ "source": "task_ref", "id": num }),
                    );
                    i = end;
                    continue;
                }
            }
        }
        if i + 5 <= len && bytes[i..i + 4].eq_ignore_ascii_case(b"task") {
            let prev_ok = i == 0 || !is_word_byte(bytes[i - 1]);
            if prev_ok {
                let sep = bytes[i + 4];
                let mut start = i + 5;
                let sep_ok = if matches!(sep, b':' | b'-' | b'_' | b'/') {
                    true
                } else if matches!(sep, b' ' | b'\t') {
                    while start < len && matches!(bytes[start], b' ' | b'\t') {
                        start += 1;
                    }
                    start < len && bytes[start].is_ascii_digit()
                } else {
                    false
                };
                if sep_ok {
                    let mut end = start;
                    while end < len && bytes[end].is_ascii_digit() {
                        end += 1;
                    }
                    let digits = end - start;
                    let next_ok = end == len || !is_word_byte(bytes[end]);
                    if (1..=6).contains(&digits) && next_ok {
                        let num = &text[start..end];
                        let key = format!("task:{num}");
                        let alias = format!("#{num}");
                        col.push_entity(
                            "Task",
                            &key,
                            &[&alias],
                            &[&key],
                            CONFIDENCE_KEY,
                            json!({ "source": "task_ref", "id": num }),
                        );
                        i = end;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }

    // Pass 3: `repo:<owner>/<name>`, `project:<name>`, `branch:<name>`, and `<prefix>/<branch>`.
    i = 0;
    while i < len {
        if in_ranges(i, url_ranges) {
            i += 1;
            continue;
        }
        let prev_ok = i == 0 || !is_word_byte(bytes[i - 1]);
        if prev_ok && i + 5 < len && bytes[i..i + 5].eq_ignore_ascii_case(b"repo:") {
            let start = i + 5;
            let mut end = start;
            while end < len && is_branch_byte(bytes[end]) {
                end += 1;
            }
            let cand = trim_trailing_punct(&text[start..end]);
            if !cand.is_empty() && !cand.contains("..") {
                let label = cand.rsplit('/').next().unwrap_or(cand);
                let key = format!("repo:{}", cand.to_lowercase());
                let aliases: Vec<&str> = if label != cand { vec![cand] } else { Vec::new() };
                col.push_entity(
                    "Repository",
                    label,
                    &aliases,
                    &[&key],
                    CONFIDENCE_KEY,
                    json!({ "source": "repo_ref", "repo": cand }),
                );
                i = end;
                continue;
            }
        }
        if prev_ok && i + 8 < len && bytes[i..i + 8].eq_ignore_ascii_case(b"project:") {
            let start = i + 8;
            let mut end = start;
            while end < len && is_ident_byte(bytes[end]) {
                end += 1;
            }
            let cand = text[start..end].trim_end_matches('.');
            if !cand.is_empty() {
                col.push_entity(
                    "Project",
                    cand,
                    &[],
                    &[],
                    CONFIDENCE_ALIAS,
                    json!({ "source": "project_ref", "project": cand }),
                );
                i = end;
                continue;
            }
        }
        if prev_ok && i + 7 < len && bytes[i..i + 7].eq_ignore_ascii_case(b"branch:") {
            let start = i + 7;
            let mut end = start;
            while end < len && is_branch_byte(bytes[end]) {
                end += 1;
            }
            let cand = trim_trailing_punct(&text[start..end]);
            if !cand.is_empty() && !cand.contains("..") && !cand.starts_with('/') {
                let key = format!("branch:{}", cand.to_lowercase());
                col.push_entity(
                    "Concept",
                    cand,
                    &[],
                    &[&key],
                    CONFIDENCE_KEY,
                    json!({ "source": "branch_ref", "branch": cand }),
                );
                i = end;
                continue;
            }
        }
        let branch_prev_ok =
            i == 0 || (!is_word_byte(bytes[i - 1]) && !matches!(bytes[i - 1], b'/' | b'.' | b':'));
        if branch_prev_ok && bytes[i].is_ascii_alphabetic() {
            let mut matched = None;
            for &prefix in BRANCH_PREFIXES {
                let plen = prefix.len();
                if i + plen + 1 < len
                    && bytes[i..i + plen].eq_ignore_ascii_case(prefix.as_bytes())
                    && bytes[i + plen] == b'/'
                {
                    let mut end = i + plen + 1;
                    while end < len && is_branch_byte(bytes[end]) {
                        end += 1;
                    }
                    let cand = trim_trailing_punct(&text[i..end]);
                    // Skip pure `task/<digits>` (already captured as Task ref).
                    let rest = &cand[plen + 1..];
                    let is_task_digits =
                        prefix == "task" && !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
                    if !rest.is_empty() && !cand.contains("..") && !is_task_digits {
                        matched = Some((cand, end));
                    }
                    break;
                }
            }
            if let Some((cand, end)) = matched {
                let key = format!("branch:{}", cand.to_lowercase());
                col.push_entity(
                    "Concept",
                    cand,
                    &[],
                    &[&key],
                    CONFIDENCE_KEY,
                    json!({ "source": "branch_ref", "branch": cand }),
                );
                i = end;
                continue;
            }
        }
        i += 1;
    }
}

fn contains_word_ci(haystack_lower: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return false;
    }
    let hb = haystack_lower.as_bytes();
    let nb = needle_lower.as_bytes();
    let mut start = 0;
    while let Some(rel) = haystack_lower[start..].find(needle_lower) {
        let pos = start + rel;
        let end = pos + nb.len();
        let before_ok = pos == 0 || !is_word_byte(hb[pos - 1]);
        let after_ok = end == hb.len() || !is_word_byte(hb[end]);
        if before_ok && after_ok {
            return true;
        }
        let step = haystack_lower[pos..].chars().next().map_or(1, char::len_utf8);
        start = pos + step;
    }
    false
}

fn extract_known_actors(text: &str, members: &[MemberHint], agents: &[AgentHint], col: &mut Collector) {
    if members.is_empty() && agents.is_empty() {
        return;
    }
    let lower = text.to_lowercase();
    for ag in agents {
        let id_low = ag.agent_id.trim().to_lowercase();
        let lbl_low = ag.label.trim().to_lowercase();
        if !id_low.is_empty() && contains_word_ci(&lower, &id_low) {
            col.push_entity(
                "Agent",
                &ag.label,
                &[],
                &[&ag.agent_id],
                CONFIDENCE_KEY,
                json!({ "source": "agent_id", "agent_id": ag.agent_id }),
            );
        } else if lbl_low.len() >= 2 && contains_word_ci(&lower, &lbl_low) {
            let keys: Vec<&str> =
                if !ag.agent_id.trim().is_empty() { vec![ag.agent_id.as_str()] } else { Vec::new() };
            col.push_entity(
                "Agent",
                &ag.label,
                &[],
                &keys,
                CONFIDENCE_ALIAS,
                json!({ "source": "agent_label", "label": ag.label }),
            );
        }
    }
    for m in members {
        let id_low = m.user_id.trim().to_lowercase();
        let name_low = m.name.trim().to_lowercase();
        if !id_low.is_empty() && contains_word_ci(&lower, &id_low) {
            col.push_entity(
                "Person",
                &m.name,
                &[],
                &[&m.user_id],
                CONFIDENCE_KEY,
                json!({ "source": "member_id", "user_id": m.user_id }),
            );
        } else if name_low.len() >= 2 && contains_word_ci(&lower, &name_low) {
            let keys: Vec<&str> =
                if !m.user_id.trim().is_empty() { vec![m.user_id.as_str()] } else { Vec::new() };
            col.push_entity(
                "Person",
                &m.name,
                &[],
                &keys,
                CONFIDENCE_ALIAS,
                json!({ "source": "member_name", "name": m.name }),
            );
        }
    }
}

/// Deterministically extract entities, front-matter facts, and cleaned
/// wikilink targets from `input` under the per-episode hard caps
/// (`docs/knowledge-graph.md`, K4).
pub fn extract_structural(input: &ExtractInput<'_>) -> ExtractionResult {
    let mut col = Collector::new();
    let (fm, body) = split_front_matter(input.content);

    if let Some(block) = fm {
        extract_front_matter(block, input.title, input.extra_predicates, &mut col);
    }

    let masked_body = mask_markdown_code(body);
    let combined = match input.title {
        Some(t) if !t.trim().is_empty() => format!("{t}\n{masked_body}"),
        _ => masked_body,
    };

    extract_wikilinks(&combined, &mut col);
    let url_ranges = extract_urls(&combined, &mut col);
    extract_refs(&combined, &url_ranges, &mut col);
    extract_known_actors(&combined, input.members, input.agents, &mut col);

    ExtractionResult {
        entities: col.entities,
        facts: col.facts,
        wikilink_targets: col.wikilink_targets,
        span_bytes_used: col.span_bytes_used,
        truncated: col.truncated,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn failsafe_enforces_more_than_ten_and_more_than_75_percent() {
        // <= 10 closes: allowed even at 100%.
        assert!(!check_replace_failsafe(10, 10, false).unwrap());
        // > 10 closes but exactly 75% (12 of 16): allowed (strictly > 75%).
        assert!(!check_replace_failsafe(16, 12, false).unwrap());
        // 11 of 14 (78.5%): refused without force.
        let err = check_replace_failsafe(14, 11, false).unwrap_err();
        assert_eq!(err.reason_code(), Some("ingest_failsafe_triggered"));
        // Same case with force=true: allowed and signals forced override.
        assert!(check_replace_failsafe(14, 11, true).unwrap());
        // Empty live set: never trips.
        assert!(!check_replace_failsafe(0, 0, false).unwrap());
    }

    #[test]
    fn code_blocks_and_inline_code_produce_zero_false_positives() {
        let md = "\
---
title: Code Immunity
---
Real link [[ValidNote]] and task #42.

```rust
// Decoys inside fenced code must be ignored:
let link = \"[[FakeFenced]]\";
let task = \"#999 PR #888 https://github.com/acme/fake-repo\";
let branch = \"feat/fake-branch project:fake-proj\";
```

Inline decoy `[[FakeInline]] #777 PR #666 https://decoy.example/x` stays ignored.
";
        let res = extract_structural(&ExtractInput {
            title: Some("Code Immunity"),
            content: md,
            ..Default::default()
        });
        let labels: Vec<&str> = res.entities.iter().map(|e| e.label.as_str()).collect();
        assert_eq!(labels, vec!["ValidNote", "task:42"]);
        assert_eq!(res.wikilink_targets, vec!["ValidNote"]);
    }

    #[test]
    fn structural_extraction_meets_k4_precision_and_recall_floors() {
        // Synthetic multi-document fixture with ground-truth entities and facts
        // testing docs/knowledge-graph.md floors: precision >= 0.98, recall >= 0.95.
        let members = [MemberHint { user_id: "usr-01".into(), name: "Ada".into() }];
        let agents = [AgentHint { agent_id: "agt-01".into(), label: "builder-1".into() }];

        type DocCase<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)], &'a [(&'a str, &'a str)]);
        let docs: &[DocCase<'_>] = &[
            (
                "Billing Service",
                "---\nclass: Service\ntitle: Billing Service\nowns: [[Ledger DB]]\ndepends_on_service: Auth API\nhomepage: https://billing.example/docs\n---\nMaintained by Ada and builder-1 on https://github.com/acme/billing-svc/pull/104.\nTracks #3146 and branch feat/bitemporal-facts.\n",
                &[
                    ("Service", "billing service"),
                    ("Thing", "ledger db"),
                    ("Service", "auth api"),
                    ("Repository", "billing-svc"),
                    ("Deliverable", "pr #104"),
                    ("Task", "task:3146"),
                    ("Concept", "feat/bitemporal-facts"),
                    ("Agent", "builder-1"),
                    ("Person", "ada"),
                ],
                &[
                    ("owns", "ledger db"),
                    ("depends_on_service", "auth api"),
                    ("homepage", "https://billing.example/docs"),
                ],
            ),
            (
                "Release Plan",
                "See [[Architecture#Overview|Arch]] and project:ua-rust with repo:acme/core-hub.\nReview PR #512 and task:901, docs at https://docs.example.org/spec.\n```\n[[Ignored]] #9999\n```\n",
                &[
                    ("Concept", "architecture"),
                    ("Document", "docs.example.org/spec"),
                    ("Deliverable", "pr #512"),
                    ("Task", "task:901"),
                    ("Repository", "core-hub"),
                    ("Project", "ua-rust"),
                ],
                &[],
            ),
        ];

        let mut tp = 0usize;
        let mut fp = 0usize;
        let mut fn_count = 0usize;

        for &(title, content, want_entities, want_facts) in docs {
            let res = extract_structural(&ExtractInput {
                title: Some(title),
                content,
                members: &members,
                agents: &agents,
                extra_predicates: &[],
            });
            let got_ent: BTreeSet<(String, String)> =
                res.entities.iter().map(|e| (e.class.clone(), entity::normalize(&e.label))).collect();
            let exp_ent: BTreeSet<(String, String)> =
                want_entities.iter().map(|&(c, l)| (c.to_string(), l.to_string())).collect();

            tp += got_ent.intersection(&exp_ent).count();
            fp += got_ent.difference(&exp_ent).count();
            fn_count += exp_ent.difference(&got_ent).count();

            let got_facts: BTreeSet<(String, String)> = res
                .facts
                .iter()
                .map(|f| {
                    let obj = match &f.object {
                        FactObject::Entity { label, .. } => entity::normalize(label),
                        FactObject::Literal { value } => entity::normalize(value),
                    };
                    (f.predicate.clone(), obj)
                })
                .collect();
            let exp_facts: BTreeSet<(String, String)> =
                want_facts.iter().map(|&(p, o)| (p.to_string(), o.to_string())).collect();

            tp += got_facts.intersection(&exp_facts).count();
            fp += got_facts.difference(&exp_facts).count();
            fn_count += exp_facts.difference(&got_facts).count();
        }

        let precision = tp as f64 / (tp + fp) as f64;
        let recall = tp as f64 / (tp + fn_count) as f64;
        assert!(precision >= 0.98, "precision {precision:.4} below 0.98 floor (tp={tp}, fp={fp})");
        assert!(recall >= 0.95, "recall {recall:.4} below 0.95 floor (tp={tp}, fn={fn_count})");
    }

    #[test]
    fn per_episode_caps_truncate_and_report_explicitly() {
        let mut body = String::new();
        for i in 1..=80 {
            body.push_str(&format!("[[Entity{i}]] "));
        }
        let res = extract_structural(&ExtractInput { title: None, content: &body, ..Default::default() });
        assert_eq!(res.entities.len(), MAX_EPISODE_ENTITIES);
        assert!(res.truncated.entities_truncated);

        // Fact cap (128): 140 front-matter `about` values.
        let mut fm = String::from("---\ntitle: Big\nabout:\n");
        for i in 1..=140 {
            fm.push_str(&format!("  - Topic{i}\n"));
        }
        fm.push_str("---\nbody\n");
        let fm_res =
            extract_structural(&ExtractInput { title: Some("Big"), content: &fm, ..Default::default() });
        assert_eq!(fm_res.facts.len(), MAX_EPISODE_FACTS);
        assert!(fm_res.truncated.facts_truncated);

        // Alias cap (32) on subject.
        let mut afm = String::from("---\nclass: Project\ntitle: ManyAliases\naliases:\n");
        for i in 1..=40 {
            afm.push_str(&format!("  - Alias{i}\n"));
        }
        afm.push_str("---\n");
        let a_res = extract_structural(&ExtractInput {
            title: Some("ManyAliases"),
            content: &afm,
            ..Default::default()
        });
        assert_eq!(a_res.entities[0].aliases.len(), MAX_ALIASES_PER_ENTITY);
        assert!(a_res.truncated.aliases_truncated);
    }

    #[test]
    fn unclosed_wikilink_opener_does_not_drop_later_valid_wikilinks() {
        let res = extract_structural(&ExtractInput {
            title: None,
            content: "see [[ broken then [[Real]] and also [[ unclosed at end",
            ..Default::default()
        });
        assert_eq!(res.wikilink_targets, vec!["Real"]);
        assert!(res.entities.iter().any(|e| e.label == "Real" && e.class == "Concept"));

        let multiline = extract_structural(&ExtractInput {
            title: None,
            content: "first [[ unclosed\nsecond [[AfterNewline]]",
            ..Default::default()
        });
        assert_eq!(multiline.wikilink_targets, vec!["AfterNewline"]);
    }

    #[test]
    fn contains_word_ci_advances_across_multibyte_utf8_without_panicking() {
        // Multi-byte needle immediately after an ASCII word char previously
        // panicked on `start = pos + 1` (mid-codepoint slice).
        assert!(!contains_word_ci("fooélodie", "élodie"));
        assert!(contains_word_ci("fooélodie met élodie today", "élodie"));

        let res = extract_structural(&ExtractInput {
            title: None,
            content: "prefixÉlodie did not match, then Élodie shipped the fix.",
            members: &[MemberHint { user_id: "usr-elodie".into(), name: "Élodie".into() }],
            ..Default::default()
        });
        assert!(res.entities.iter().any(|e| e.class == "Person" && e.label == "Élodie"));
    }
}
