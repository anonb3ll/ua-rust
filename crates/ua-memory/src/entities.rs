//! Deterministic entity extraction and persistence for `memory_entities`
//! (`docs/memory.md` §4 & §6, task #3113).
//!
//! Extracts task ids, branch names, `project:<name>` identifiers,
//! `[[wikilinks]]` and code names from a note's title, content and tags — no
//! model call, bounded at [`MAX_NOTE_ENTITIES`] distinct `(kind, value)` pairs
//! per note, lowercased for exact equality matching.
//!
//! Code names (kind [`CODE_KIND`]) come last, so they never take a place from
//! another kind. Only the code history lookup reads them (`docs/graph.md`,
//! "Code symbols"): search, the graph leg and the mention projection skip them.

use std::collections::HashSet;

use ua_core::UaResult;
use ua_store::memory_entities::CODE_KIND;
use ua_store::{WriteTx, memory_entities};

/// Maximum entity rows persisted per note (`docs/memory.md` §4).
pub const MAX_NOTE_ENTITIES: usize = 64;

/// Maximum UTF-8 byte length of a single extracted entity value.
const MAX_ENTITY_VALUE_BYTES: usize = 256;

/// Neutral branch prefixes recognized as branch names in free text without an
/// explicit `branch:` prefix.
const BRANCH_PREFIXES: &[&str] = &[
    "task", "feat", "feature", "fix", "bugfix", "chore", "docs", "ci", "refactor", "release", "hotfix", "wip",
];

/// Deterministically extract `(kind, value)` pairs from a note's title,
/// content, and tags. Values are lowercased, deduplicated in extraction order,
/// and capped at [`MAX_NOTE_ENTITIES`].
pub fn extract(title: Option<&str>, content: &str, tags: &[String]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();

    let mut push = |kind: &str, raw: &str| {
        if out.len() >= MAX_NOTE_ENTITIES {
            return;
        }
        let val = raw.trim().to_lowercase();
        if val.is_empty() || val.len() > MAX_ENTITY_VALUE_BYTES {
            return;
        }
        let key = (kind.to_string(), val);
        if seen.insert(key.clone()) {
            out.push(key);
        }
    };

    let sources = [title.unwrap_or(""), content];
    for text in sources {
        extract_tasks(text, &mut push);
        extract_branches(text, &mut push);
        extract_projects(text, &mut push);
        extract_wikilinks(text, &mut push);
    }
    for tag in tags {
        extract_tasks(tag, &mut push);
        extract_branches(tag, &mut push);
        extract_projects(tag, &mut push);
    }
    for text in sources {
        extract_code(text, &mut push);
    }

    out
}

/// The code names in `text`, as written (`::` as `.`), first occurrence first.
pub fn code_names(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    extract_code(text, &mut |_, name| {
        if !out.iter().any(|n| n == name) {
            out.push(name.to_string());
        }
    });
    out
}

/// Extract `code` entities: names in single backticks that are plainly code.
/// One word such as `status` is not enough; the name must carry `_`, `::`, a
/// dot between names, an inner capital after a small letter, or end in `()`.
/// Paths count as names with a dot. `::` is stored as `.`, as the code index
/// writes qualified names.
fn extract_code(text: &str, push: &mut impl FnMut(&str, &str)) {
    let mut fenced = false;
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if fenced {
            continue;
        }
        for (i, span) in line.split('`').enumerate() {
            if i % 2 == 1
                && let Some(name) = code_name(span)
            {
                push(CODE_KIND, &name);
            }
        }
    }
}

/// `raw` as a stored code name, or `None` when it does not look like one.
fn code_name(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let called = raw.ends_with("()");
    let name = raw.strip_suffix("()").unwrap_or(raw).replace("::", ".");
    let starts = name.starts_with(|c: char| c.is_alphabetic() || c == '_');
    let clean = name.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '/' | '-' | '$'));
    if !starts || !clean || name.contains("..") || name.ends_with(['.', '/', '-']) {
        return None;
    }
    let camel = name.chars().zip(name.chars().skip(1)).any(|(a, b)| a.is_lowercase() && b.is_uppercase());
    (called || camel || name.contains(['_', '.'])).then_some(name)
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_branch_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-')
}

fn is_project_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

fn trim_trailing_punct(s: &str) -> &str {
    s.trim_end_matches(['.', ',', ';', ':', ')', ']', '}'])
}

/// Extract `task` entities from `#<digits>` and `task[:/_-\s]<digits>`.
fn extract_tasks(text: &str, push: &mut impl FnMut(&str, &str)) {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        // Pattern 1: `#<1..=6 digits>` not preceded by word char, `&`, or `/`.
        if bytes[i] == b'#' {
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
                    push("task", &text[start..end]);
                    i = end;
                    continue;
                }
            }
        }

        // Pattern 2: `task` (case-insensitive) + separator + `<1..=6 digits>`.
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
                    // Allow optional `#` after whitespace: `task #42` is also handled by Pattern 1,
                    // but `task 42` lands here.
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
                        push("task", &text[start..end]);
                        i = end;
                        continue;
                    }
                }
            }
        }

        i += 1;
    }
}

/// Extract `branch` entities from `branch:<name>` and `<prefix>/<rest>`.
fn extract_branches(text: &str, push: &mut impl FnMut(&str, &str)) {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        // Explicit `branch:<name>`
        if i + 7 <= len && bytes[i..i + 7].eq_ignore_ascii_case(b"branch:") {
            let prev_ok = i == 0 || !is_word_byte(bytes[i - 1]);
            if prev_ok {
                let start = i + 7;
                let mut end = start;
                while end < len && is_branch_char(bytes[end]) {
                    end += 1;
                }
                let candidate = trim_trailing_punct(&text[start..end]);
                if !candidate.is_empty() && !candidate.contains("..") && !candidate.starts_with('/') {
                    push("branch", candidate);
                    i = end;
                    continue;
                }
            }
        }

        // Standard slash-prefixed branch `<prefix>/<rest>`
        let prev_ok = i == 0 || (!is_word_byte(bytes[i - 1]) && !matches!(bytes[i - 1], b'/' | b'.' | b':'));
        if prev_ok && bytes[i].is_ascii_alphabetic() {
            let mut matched = None;
            for &prefix in BRANCH_PREFIXES {
                let plen = prefix.len();
                if i + plen + 1 < len
                    && bytes[i..i + plen].eq_ignore_ascii_case(prefix.as_bytes())
                    && bytes[i + plen] == b'/'
                {
                    let mut end = i + plen + 1;
                    while end < len && is_branch_char(bytes[end]) {
                        end += 1;
                    }
                    let candidate = trim_trailing_punct(&text[i..end]);
                    if candidate.len() > plen + 1 && !candidate.contains("..") {
                        matched = Some((candidate, end));
                    }
                    break;
                }
            }
            if let Some((candidate, end)) = matched {
                push("branch", candidate);
                i = end;
                continue;
            }
        }

        i += 1;
    }
}

/// Extract `project` entities from `project:<name>`.
fn extract_projects(text: &str, push: &mut impl FnMut(&str, &str)) {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i + 8 < len {
        if bytes[i..i + 8].eq_ignore_ascii_case(b"project:") {
            let prev_ok = i == 0 || !is_word_byte(bytes[i - 1]);
            if prev_ok && bytes[i + 8].is_ascii_alphanumeric() {
                let start = i + 8;
                let mut end = start;
                while end < len && is_project_char(bytes[end]) {
                    end += 1;
                }
                let candidate = text[start..end].trim_end_matches('.');
                if !candidate.is_empty() {
                    push("project", candidate);
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }
}

/// Extract `wikilink` entities from `[[Target]]` or `[[Target|Alias]]`.
fn extract_wikilinks(text: &str, push: &mut impl FnMut(&str, &str)) {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i + 4 <= len {
        if bytes[i] == b'[' && bytes[i + 1] == b'[' {
            let start = i + 2;
            if let Some(rel_end) = text[start..].find("]]") {
                let raw = &text[start..start + rel_end];
                if !raw.contains(['\n', '\r', '[', ']']) {
                    let target = raw.split_once('|').map_or(raw, |(t, _)| t).trim();
                    if !target.is_empty() {
                        push("wikilink", target);
                    }
                }
                i = start + rel_end + 2;
                continue;
            }
            break;
        }
        i += 1;
    }
}

/// Replace every `memory_entities` row of `(org_id, note_id)` with the
/// deterministically extracted entities for `(title, content, tags)`.
pub fn replace_for_note(
    tx: &WriteTx<'_>,
    org_id: &str,
    note_id: &str,
    title: Option<&str>,
    content: &str,
    tags: &[String],
    retired_at: Option<&str>,
) -> UaResult<()> {
    let rows = extract(title, content, tags);
    memory_entities::replace_for_note(tx, org_id, note_id, &rows, retired_at)
}

/// Mark every live entity row of `(org_id, note_id)` retired at `ts`
/// (called when a note is superseded or deleted).
pub fn retire_for_note(tx: &WriteTx<'_>, org_id: &str, note_id: &str, ts: &str) -> UaResult<()> {
    memory_entities::retire_for_note(tx, org_id, note_id, ts)
}

/// Populate missing derived rows without changing notes, visibility, revisions
/// or the source ledger. A retry skips committed rows, including retired ones.
pub fn backfill_entities(db: &ua_store::Db, org: &str) -> UaResult<usize> {
    let now = ua_core::time::now();
    if db.read(|c| ua_store::org::org_status(c, org))?.is_none() {
        return Err(ua_core::UaError::not_found("organization not found"));
    }
    let mut after = 0;
    let mut total = 0;
    loop {
        let (last, added) = db.write(|tx| {
            let page = memory_entities::missing_page(tx, org, after, &now)?;
            let mut added = 0;
            for note in &page {
                let Ok(tags) = serde_json::from_str::<Vec<String>>(&note.tags) else {
                    continue;
                };
                if tags.iter().any(|tag| tag == crate::note::DELETED_TAG) {
                    continue;
                }
                let rows = extract(note.title.as_deref(), &note.content, &tags);
                if !rows.is_empty() {
                    memory_entities::replace_for_note(tx, org, &note.id, &rows, None)?;
                    added += rows.len();
                }
            }
            Ok((page.last().map(|n| n.seq), added))
        })?;
        total += added;
        let Some(seq) = last else { break };
        after = seq;
    }
    // Notes whose rows were derived before code names were extracted.
    after = 0;
    loop {
        let (last, added) = db.write(|tx| {
            let page = memory_entities::without_code_page(tx, org, after, &now)?;
            let mut added = 0;
            for note in &page {
                let Ok(tags) = serde_json::from_str::<Vec<String>>(&note.tags) else {
                    continue;
                };
                if tags.iter().any(|tag| tag == crate::note::DELETED_TAG) {
                    continue;
                }
                let rows: Vec<_> = extract(note.title.as_deref(), &note.content, &tags)
                    .into_iter()
                    .filter(|(kind, _)| kind == CODE_KIND)
                    .collect();
                added += memory_entities::add_for_note(tx, org, &note.id, &rows)?;
            }
            Ok((page.last().map(|n| n.seq), added))
        })?;
        total += added;
        let Some(seq) = last else { return Ok(total) };
        after = seq;
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_NOTE_ENTITIES, extract};

    #[test]
    fn extracts_tasks_branches_projects_and_wikilinks_deterministically() {
        let got = extract(
            Some("Fix #42 on feat/Ledger-Anchor"),
            "See task-99, task/42, branch:builder-1/task-42, project:Web-App, and [[Runbook/Sync|Sync]]. \
             Ignore https://example.com#777 and &#39; and src/main.rs.",
            &["project:api".into(), "branch:fix/edge-case".into()],
        );
        assert!(got.contains(&("task".into(), "42".into())), "{got:?}");
        assert!(got.contains(&("task".into(), "99".into())), "{got:?}");
        assert!(!got.iter().any(|(k, v)| k == "task" && (v == "777" || v == "39")), "{got:?}");
        assert!(got.contains(&("branch".into(), "feat/ledger-anchor".into())), "{got:?}");
        assert!(got.contains(&("branch".into(), "task/42".into())), "{got:?}");
        assert!(got.contains(&("branch".into(), "builder-1/task-42".into())), "{got:?}");
        assert!(got.contains(&("branch".into(), "fix/edge-case".into())), "{got:?}");
        assert!(!got.iter().any(|(k, v)| k == "branch" && v.contains("src/")), "{got:?}");
        assert!(got.contains(&("project".into(), "web-app".into())), "{got:?}");
        assert!(got.contains(&("project".into(), "api".into())), "{got:?}");
        assert!(got.contains(&("wikilink".into(), "runbook/sync".into())), "{got:?}");
    }

    #[test]
    fn code_names_are_backticked_identifiers_and_come_last() {
        let got = extract(
            None,
            "`close_merged` calls `Store::open()` and `ledger.append`, see `src/Main.rs`, `parseTable`, `run()`. \
             Not code: `status`, `a b_c`, `--flag_x`, `x..y_z`, plain close_other.\n\
             ```\n`fenced_name`\n```\n#7",
            &["project:api".into()],
        );
        let code: Vec<&str> = got.iter().filter(|(k, _)| k == "code").map(|(_, v)| v.as_str()).collect();
        assert_eq!(
            code,
            ["close_merged", "store.open", "ledger.append", "src/main.rs", "parsetable", "run"],
            "{got:?}"
        );
        assert_eq!(got[0], ("task".into(), "7".into()));
        assert_eq!(got[1], ("project".into(), "api".into()), "code names follow every other kind");
    }

    #[test]
    fn caps_at_max_note_entities() {
        let content: String = (1..=100).map(|i| format!("#{i} ")).collect();
        let got = extract(None, &content, &[]);
        assert_eq!(got.len(), MAX_NOTE_ENTITIES);
        assert_eq!(got[0], ("task".into(), "1".into()));
        assert_eq!(got[63], ("task".into(), "64".into()));
    }
}
