//! Two-way read-side ratchet for direct `event_log` SQL queries across every
//! workspace crate (hub task #2967).
//!
//! `org_guard` ratchets who a ledger row is *written* for. This guard sits
//! beside it on the *read* side: every non-test production source file in
//! `crates/*/src` that directly reads `event_log` (any SQL-read-bearing string
//! literal referencing the bare identifier `event_log` at a word boundary,
//! including comma joins, quoted `"event_log"`, `main.event_log`, and
//! `(event_log)`) must appear in [`ALLOWED_READERS`] with its exact query
//! count, one or more closed-vocabulary [`ReaderKind`]s, and a justification
//! naming the predicate, identifier construction, or prior authorization check
//! that keeps each read safe.
//!
//! Drift fails in **both** directions:
//! - adding a direct `event_log` read in an unlisted file, or adding another
//!   read to a listed file, fails CI until audited and recorded;
//! - removing a direct `event_log` read fails CI until the stale entry or
//!   count is tightened, so the allow-list never rots.
//!
//! A separate `#[test]` ([`no_production_code_calls_unfiltered_ledger_query`])
//! forbids non-test production calls or imports of unfiltered `ledger::query`,
//! aliasing the `ledger` module (`ledger as ...` / `ledger::{self as ...}`),
//! glob imports (`ledger::*`), and any `ledger::query_filtered` call outside
//! the two-way allow-list [`ALLOWED_QUERY_FILTERED_CALLERS`].
//!
//! Documented limits:
//! - The SQL scan counts per string literal, so SQL assembled across
//!   concatenated literals (`concat!`, `format!`, or `+`) is not seen.
//! - Counts are per file; modifying an existing read inside an already-listed
//!   file still requires diff review.
//! - `UPDATE event_log` and `DELETE FROM event_log` are out of scope because
//!   the ledger's append-only SQLite triggers block them.
//!
//! See `docs/policy.md` ("Direct `event_log` reader guard") for the closed
//! vocabulary and update rules.

use crate::support;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use support::{mask, rust_files, without_tests_raw};

/// Closed vocabulary for why a production direct `event_log` reader is safe.
/// Documented in `docs/policy.md` ("Direct `event_log` reader guard").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReaderKind {
    /// Carries `org_id = ?`, `VISIBLE_EVENT`, or joins on an org-scoped table
    /// (`message_index` filtered by `org_id = ?`).
    Scoped,
    /// Keyed by an identifier that cannot cross organizations by construction
    /// (e.g. an org-namespaced digest or dedupe key, or hub-only caller-label
    /// rate-limit counter).
    Namespaced,
    /// Reads by an unguessable or owning-row id only after an authorization
    /// check on the owning row (named in `reason`).
    AfterAuth,
    /// Must see hub-wide ledger metadata (e.g. `MAX(seq)` cursor anchor before
    /// scoped `EventReader` / `event_log_query`).
    HubWide,
    /// Store, importer, backup, migration, or CLI path that never takes a
    /// tenant caller.
    HubInternal,
}

impl ReaderKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Scoped => "scoped",
            Self::Namespaced => "namespaced",
            Self::AfterAuth => "after-auth",
            Self::HubWide => "hub-wide",
            Self::HubInternal => "hub-internal",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct AllowedReader {
    path: &'static str,
    count: usize,
    kinds: &'static [ReaderKind],
    reason: &'static str,
}

impl AllowedReader {
    fn kinds_display(&self) -> String {
        self.kinds.iter().map(|k| k.as_str()).collect::<Vec<_>>().join("+")
    }
}

/// Exact two-way allow-list of production `crates/*/src` files with direct
/// `event_log` SQL reads, sorted by `path`.
const ALLOWED_READERS: &[AllowedReader] = &[
    AllowedReader {
        path: "ua-import/src/lib.rs",
        count: 9,
        kinds: &[ReaderKind::HubInternal],
        reason: "offline Python-hub importer; never takes a tenant caller",
    },
    AllowedReader {
        path: "ua-server/src/events.rs",
        count: 1,
        kinds: &[ReaderKind::HubWide],
        reason: "reads MAX(seq) as the SSE cursor anchor; emitted rows filter through EventReader",
    },
    AllowedReader {
        path: "ua-server/src/ui/activity.rs",
        count: 1,
        kinds: &[ReaderKind::HubWide],
        reason: "reads MAX(seq) after ui.may(\"event_log_query\") to bound the event_log_query backfill window",
    },
    AllowedReader {
        path: "ua-store/src/attribution.rs",
        count: 3,
        kinds: &[ReaderKind::HubInternal],
        reason: "store-level principal attribution index and backfill; no tenant caller",
    },
    AllowedReader {
        path: "ua-store/src/backup.rs",
        count: 2,
        kinds: &[ReaderKind::HubInternal],
        reason: "store-level backup and restore chain-tip verification; no tenant caller",
    },
    AllowedReader {
        path: "ua-store/src/code_links.rs",
        count: 2,
        kinds: &[ReaderKind::Scoped],
        reason: "merge_records and recording_since bind org_id = ?1 and read only the code-link channels",
    },
    AllowedReader {
        path: "ua-store/src/computation.rs",
        count: 2,
        kinds: &[ReaderKind::Scoped],
        reason: "computation receipt and verdict lookups filter org_id = ?1 and agent.computation.* channels",
    },
    AllowedReader {
        path: "ua-store/src/evidence_bundle/export.rs",
        count: 5,
        kinds: &[ReaderKind::HubInternal],
        reason: "store-level hub evidence bundle export (including the requested rows of requests \
                 before an incremental bundle's window and their org-local position, #2889); no \
                 tenant caller",
    },
    AllowedReader {
        path: "ua-store/src/evidence_bundle/snapshot.rs",
        count: 4,
        kinds: &[ReaderKind::HubInternal],
        reason: "store-level evidence snapshot chain lookup; no tenant caller",
    },
    AllowedReader {
        path: "ua-store/src/handoff_bindings.rs",
        count: 5,
        kinds: &[ReaderKind::Scoped],
        reason: "org-scoped handoff lookups: LEFT JOIN via message_index (i.org_id), repeat-delivery agent.github.pr_merged (org_id), binding release seq lookup (org_id), post-release agent.task.deleted check (org_id), and post-release org checkpoint snapshot seq join (c.org_id)",
    },
    AllowedReader {
        path: "ua-store/src/identity.rs",
        count: 1,
        kinds: &[ReaderKind::HubInternal],
        reason: "store-level identity schema migration backfill; no tenant caller",
    },
    AllowedReader {
        path: "ua-store/src/ledger.rs",
        count: 10,
        kinds: &[ReaderKind::HubInternal],
        reason: "ledger primitive implementation; tenant queries pass VISIBLE_EVENT via query_filtered",
    },
    AllowedReader {
        path: "ua-store/src/ledger_anchor.rs",
        count: 7,
        kinds: &[ReaderKind::HubInternal],
        reason: "store-level off-box ledger anchor range builder, verifier, and doctor facts; no tenant caller",
    },
    AllowedReader {
        path: "ua-store/src/principal_backfill.rs",
        count: 1,
        kinds: &[ReaderKind::HubInternal],
        reason: "store-level principal backfill migration; no tenant caller",
    },
    AllowedReader {
        path: "ua-tools/src/families/continuity/conversation.rs",
        count: 2,
        kinds: &[ReaderKind::Namespaced],
        reason: "keyed by ledger_refs / ledger_conversation(&org, &cid) org-namespaced digest and dedupe key",
    },
    AllowedReader {
        path: "ua-tools/src/families/dispatch/tools.rs",
        count: 1,
        kinds: &[ReaderKind::AfterAuth],
        reason: "transitions called only from build_receipt after run_object(conn, org, run_id) authorizes the run",
    },
    AllowedReader {
        path: "ua-tools/src/families/events.rs",
        count: 1,
        kinds: &[ReaderKind::Scoped],
        reason: "EventReader::includes enforces VISIBLE_EVENT",
    },
    AllowedReader {
        path: "ua-tools/src/families/evidence.rs",
        count: 6,
        kinds: &[ReaderKind::Scoped, ReaderKind::Namespaced, ReaderKind::HubWide],
        reason: "3 scoped evidence_report queries enforce VISIBLE_EVENT; 2 namespaced evidence_append reads key dedupe/budget by verified caller label; 1 hub-wide chain_integrity read fetches the global tip hash only",
    },
    AllowedReader {
        path: "ua-tools/src/families/export.rs",
        count: 2,
        kinds: &[ReaderKind::AfterAuth, ReaderKind::Scoped],
        reason: "gated by manifest_org_guard (DEFAULT_ORG only); manifest rows apply VISIBLE_EVENT and compare checks caller-owned agent.export.written",
    },
    AllowedReader {
        path: "ua-tools/src/families/messaging.rs",
        count: 3,
        kinds: &[ReaderKind::Scoped],
        reason: "LEFT JOIN event_log driven by message_index filtered by m.org_id / i.org_id",
    },
    AllowedReader {
        path: "ua-tools/src/families/node_queue/acceptance.rs",
        count: 1,
        kinds: &[ReaderKind::Scoped],
        reason: "item_events filters org_id = ?2 on event_log",
    },
    AllowedReader {
        path: "ua-tools/src/families/node_queue/relay.rs",
        count: 1,
        kinds: &[ReaderKind::Scoped],
        reason: "filters org_id = ?1 on event_log",
    },
    AllowedReader {
        path: "ua-tools/src/families/observability.rs",
        count: 3,
        kinds: &[ReaderKind::Scoped],
        reason: "agent_activity and metrics_snapshot append VISIBLE_EVENT; check_anomalies drops claim rows whose tasks.org_id != org",
    },
    AllowedReader {
        path: "ua-tools/src/families/platform.rs",
        count: 1,
        kinds: &[ReaderKind::Scoped],
        reason: "platform_object_get enforces VISIBLE_EVENT",
    },
    AllowedReader {
        path: "ua-tools/src/families/relay/mod.rs",
        count: 1,
        kinds: &[ReaderKind::Namespaced],
        reason: "throttle counts hourly relay.check/relay.drafted rows for verified caller.label in hub-only relay",
    },
    AllowedReader {
        path: "ua-tools/src/families/routines.rs",
        count: 1,
        kinds: &[ReaderKind::Scoped],
        reason: "filters org_id = ?4 on event_log",
    },
    AllowedReader {
        path: "ua-tools/src/families/runs.rs",
        count: 1,
        kinds: &[ReaderKind::AfterAuth],
        reason: "events_by called only from attach_links with run ids already fetched under org_id = ?",
    },
    AllowedReader {
        path: "ua-tools/src/families/sessions_lifecycle.rs",
        count: 3,
        kinds: &[ReaderKind::Scoped],
        reason: "two LEFT JOIN event_log queries driven by message_index filtered by i.org_id = ?, plus session_packet query enforcing VISIBLE_EVENT",
    },
];

#[derive(Debug, Clone, Copy)]
struct AllowedQueryFilteredCaller {
    path: &'static str,
    count: usize,
    reason: &'static str,
}

/// Exact two-way allow-list of production `crates/*/src` files (outside
/// `ua-store/src/ledger.rs`) permitted to call or import `ledger::query_filtered`.
const ALLOWED_QUERY_FILTERED_CALLERS: &[AllowedQueryFilteredCaller] = &[AllowedQueryFilteredCaller {
    path: "ua-tools/src/families/events.rs",
    count: 1,
    reason: "EventReader::query passes VISIBLE_EVENT and its bindings",
}];

/// Extract `(start_line, logical_text)` for every Rust string literal in `src`
/// (skipping line comments, nested block comments, and char literals).
fn string_literals(src: &str) -> Vec<(usize, String)> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;

    let advance_newlines = |slice: &[u8], line: &mut usize| {
        for &c in slice {
            if c == b'\n' {
                *line += 1;
            }
        }
    };

    while i < b.len() {
        match b[i] {
            b'\n' => {
                line += 1;
                i += 1;
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                let end = src[i..].find('\n').map_or(b.len(), |n| i + n);
                i = end;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let mut j = i + 2;
                let mut depth = 1usize;
                while j + 1 < b.len() && depth > 0 {
                    if b[j] == b'/' && b[j + 1] == b'*' {
                        depth += 1;
                        j += 2;
                    } else if b[j] == b'*' && b[j + 1] == b'/' {
                        depth -= 1;
                        j += 2;
                    } else {
                        if b[j] == b'\n' {
                            line += 1;
                        }
                        j += 1;
                    }
                }
                i = j;
            }
            // Raw string literal: r"...", r#"..."#, br#"..."#, cr#"..."#.
            b'r' | b'b' | b'c' if i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_') => {
                let (r_pos, is_raw) = if b[i] == b'r' {
                    (i, true)
                } else if b.get(i + 1) == Some(&b'r') {
                    (i + 1, true)
                } else if b.get(i + 1) == Some(&b'"') {
                    // Byte or C regular string literal: fall through by advancing to `"`.
                    i += 1;
                    continue;
                } else {
                    i += 1;
                    continue;
                };
                if is_raw {
                    let hashes = b[r_pos + 1..].iter().take_while(|c| **c == b'#').count();
                    if b.get(r_pos + 1 + hashes) == Some(&b'"') {
                        let start_line = line;
                        let content_start = r_pos + 2 + hashes;
                        let close = format!("\"{}", "#".repeat(hashes));
                        let end = src[content_start..].find(&close).map_or(b.len(), |n| content_start + n);
                        let text = src[content_start..end].to_string();
                        advance_newlines(&b[content_start..end], &mut line);
                        out.push((start_line, text));
                        i = (end + close.len()).min(b.len());
                        continue;
                    }
                }
                i += 1;
            }
            b'"' => {
                let start_line = line;
                let mut j = i + 1;
                let mut text = String::new();
                while j < b.len() && b[j] != b'"' {
                    if b[j] == b'\\' {
                        if j + 1 < b.len()
                            && (b[j + 1] == b'\n' || (b[j + 1] == b'\r' && b.get(j + 2) == Some(&b'\n')))
                        {
                            // Rust string line continuation: skip `\` + newline + leading horizontal whitespace.
                            j += if b[j + 1] == b'\r' { 3 } else { 2 };
                            line += 1;
                            while j < b.len() && matches!(b[j], b' ' | b'\t') {
                                j += 1;
                            }
                            continue;
                        }
                        if j + 1 < b.len() {
                            let esc = match b[j + 1] {
                                b'n' => '\n',
                                b'r' => '\r',
                                b't' => '\t',
                                other => other as char,
                            };
                            text.push(esc);
                            j += 2;
                            continue;
                        }
                    }
                    let ch = src[j..].chars().next().unwrap();
                    if ch == '\n' {
                        line += 1;
                    }
                    text.push(ch);
                    j += ch.len_utf8();
                }
                out.push((start_line, text));
                i = (j + 1).min(b.len());
            }
            // Char literal ('x', '\'', '\n') — skip so '"' never starts a string.
            b'\'' => {
                let end = if b.get(i + 1) == Some(&b'\\') {
                    src.get(i + 3..).and_then(|r| r.find('\'')).map(|n| i + 3 + n)
                } else if b.get(i + 2) == Some(&b'\'') {
                    Some(i + 2)
                } else {
                    src[i + 1..].chars().next().and_then(|c| {
                        let after = i + 1 + c.len_utf8();
                        (b.get(after) == Some(&b'\'')).then_some(after)
                    })
                };
                match end {
                    Some(e) => {
                        advance_newlines(&b[i..=e], &mut line);
                        i = e + 1;
                    }
                    None => i += 1,
                }
            }
            _ => i += 1,
        }
    }
    out
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn find_word(haystack: &str, word: &str) -> Option<usize> {
    haystack.match_indices(word).find_map(|(pos, _)| {
        let before_ok = pos == 0 || !is_ident_byte(haystack.as_bytes()[pos - 1]);
        let after = pos + word.len();
        let after_ok = after == haystack.len() || !is_ident_byte(haystack.as_bytes()[after]);
        (before_ok && after_ok).then_some(pos)
    })
}

fn contains_word(haystack: &str, word: &str) -> bool {
    find_word(haystack, word).is_some()
}

fn contains_any_word(haystack: &str, words: &[&str]) -> bool {
    words.iter().any(|w| contains_word(haystack, w))
}

/// Blank SQL single-quoted string literals (`'...'`, respecting `''`) and SQL
/// comments (`-- ...` and `/* ... */`) while keeping SQL identifiers and
/// quoting (`"event_log"`, `` `event_log` ``, `[event_log]`) intact.
fn strip_sql_strings_and_comments(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'\'' => {
                out.push(' ');
                i += 1;
                while i < b.len() {
                    if b[i] == b'\'' {
                        if b.get(i + 1) == Some(&b'\'') {
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            b'-' if b.get(i + 1) == Some(&b'-') => {
                out.push(' ');
                i += 2;
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                out.push(' ');
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(b.len());
            }
            _ => {
                let ch = text[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    out
}

/// Normalize whitespace runs in `s` to single ASCII spaces, preserving ASCII case.
fn normalize_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_ws = false;
    for ch in s.chars() {
        if ch.is_ascii_whitespace() {
            if !in_ws {
                out.push(' ');
                in_ws = true;
            }
        } else {
            out.push(ch);
            in_ws = false;
        }
    }
    out
}

/// True when a SQL statement/fragment looks like a read query (not English prose).
fn is_sql_read_bearing(norm: &str, lower: &str) -> bool {
    const READ_KEYWORDS: &[&str] = &["select", "union", "exists", "join"];
    if contains_any_word(lower, READ_KEYWORDS) {
        return true;
    }
    if contains_word(norm, "FROM") {
        return true;
    }
    const CLAUSE_KEYWORDS: &[&str] = &["where", "on", "order by", "group by", "limit", "having", "with"];
    contains_word(lower, "from") && contains_any_word(lower, CLAUSE_KEYWORDS)
}

/// Count SQL reads referencing the bare identifier `event_log` (at a word
/// boundary, optionally double-quoted / backtick-quoted / bracket-quoted,
/// `main.`-prefixed, parenthesized, or comma-joined) inside one string literal.
///
/// Documented limits:
/// - Counts per string literal (SQL split across `concat!` / `format!` / `+`
///   is not seen).
/// - Skips non-view DDL (`CREATE TABLE`/`INDEX`/`TRIGGER`, `ALTER`, `DROP`,
///   `PRAGMA`) and bare `UPDATE event_log` / `DELETE FROM event_log` targets
///   (blocked by append-only triggers), while still scanning `SELECT`
///   subqueries inside `INSERT`/`REPLACE`/`UPDATE`/`DELETE`, `UPDATE ... FROM`,
///   and `CREATE [TEMP|TEMPORARY] VIEW ... AS SELECT`.
fn count_event_log_reads_in_literal(text: &str) -> usize {
    let clean = strip_sql_strings_and_comments(text);
    let mut count = 0usize;
    for raw_stmt in clean.split(';') {
        let norm = normalize_ws(raw_stmt.trim());
        if norm.is_empty() {
            continue;
        }
        let lower = norm.to_ascii_lowercase();
        let mut words =
            lower.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').filter(|w| !w.is_empty());
        let first_word = words.next().unwrap_or("");
        let (scan_norm, scan_lower) = match first_word {
            "alter" | "drop" | "pragma" => continue,
            "create" => {
                // Keep CREATE TABLE/INDEX/TRIGGER skipped, but scan CREATE [TEMP|TEMPORARY] VIEW ... AS SELECT.
                let next = match words.next() {
                    Some("temp" | "temporary") => words.next(),
                    other => other,
                };
                if next != Some("view") {
                    continue;
                }
                match find_word(&lower, "select") {
                    Some(pos) => (&norm[pos..], &lower[pos..]),
                    None => continue,
                }
            }
            // For INSERT/REPLACE/DELETE, scan only from the first SELECT subquery
            // onward so the write target itself (e.g. `INSERT INTO event_log` or
            // `DELETE FROM event_log`) is not counted as a read.
            "insert" | "replace" | "delete" => match find_word(&lower, "select") {
                Some(pos) => (&norm[pos..], &lower[pos..]),
                None => continue,
            },
            // For UPDATE, scan from the earliest SELECT subquery or SQLite
            // `UPDATE ... FROM` clause so `UPDATE event_log SET ...` stays skipped
            // while subqueries and `UPDATE ... FROM event_log` are caught.
            "update" => match (find_word(&lower, "select"), find_word(&lower, "from")) {
                (Some(a), Some(b)) => {
                    let pos = a.min(b);
                    (&norm[pos..], &lower[pos..])
                }
                (Some(pos), None) | (None, Some(pos)) => (&norm[pos..], &lower[pos..]),
                (None, None) => continue,
            },
            _ => (norm.as_str(), lower.as_str()),
        };

        if !is_sql_read_bearing(scan_norm, scan_lower) {
            continue;
        }

        let bytes = scan_lower.as_bytes();
        for (pos, _) in scan_lower.match_indices("event_log") {
            let before_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
            let after = pos + "event_log".len();
            let after_ok = after == bytes.len() || !is_ident_byte(bytes[after]);
            if !before_ok || !after_ok {
                continue;
            }
            // Skip column qualifiers like `event_log.seq` or `"event_log"."seq"`:
            // SQLite requires naming `event_log` in a FROM/JOIN clause as well,
            // which does not have `.` immediately following the table name.
            let mut look = after;
            if matches!(bytes.get(look), Some(b'"' | b'`' | b']')) {
                look += 1;
            }
            if bytes.get(look) == Some(&b'.') {
                continue;
            }
            count += 1;
        }
    }
    count
}

/// True when a file carries a top-level `#![cfg(test)]` inner attribute
/// (outside comments/strings, before the first item — never inside a nested
/// `mod { #![cfg(test)] }`).
fn is_inner_cfg_test_file(src: &str) -> bool {
    let masked = mask(src);
    let b = masked.as_bytes();
    let mut i = 0usize;
    loop {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if !masked[i..].starts_with("#![") {
            return false;
        }
        let start = i;
        let mut depth = 0usize;
        i += 2; // point at `[`
        while i < b.len() {
            match b[i] {
                b'[' => depth += 1,
                b']' => {
                    depth -= 1;
                    i += 1;
                    if depth == 0 {
                        break;
                    }
                    continue;
                }
                _ => {}
            }
            i += 1;
        }
        if depth != 0 {
            return false;
        }
        let compact: String = masked[start..i].chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if compact == "#![cfg(test)]" {
            return true;
        }
    }
}

/// Collect canonical paths of out-of-line `#[cfg(test)] mod <name>;` files
/// (honoring optional `#[path = "..."]` attributes) under `files`.
fn out_of_line_cfg_test_files(files: &[(PathBuf, String)]) -> BTreeSet<PathBuf> {
    let mut skipped = BTreeSet::new();
    for (file, src) in files {
        let masked = mask(src);
        let dir = file.parent().unwrap_or_else(|| Path::new("."));
        let mut pos = 0usize;
        while let Some(rel) = masked[pos..].find("#[cfg(test)]") {
            let start = pos + rel;
            let mut cur = start + "#[cfg(test)]".len();
            let mut path_attr: Option<String> = None;
            // Walk past whitespace and any sibling attributes (e.g. `#[path = "..."]`, `#[allow(...)]`).
            loop {
                cur += masked[cur..].bytes().take_while(|c| c.is_ascii_whitespace()).count();
                if masked[cur..].starts_with("#[") {
                    let close = masked[cur..].find(']').map_or(masked.len(), |n| cur + n + 1);
                    let raw_attr = src[cur..close].trim();
                    if let Some(rest) = raw_attr.strip_prefix("#[path")
                        && let Some(q1) = rest.find('"')
                        && let Some(q2) = rest[q1 + 1..].find('"')
                    {
                        path_attr = Some(rest[q1 + 1..q1 + 1 + q2].to_string());
                    }
                    cur = close;
                } else {
                    break;
                }
            }
            // Skip optional visibility (`pub`, `pub(crate)`, etc.).
            if masked[cur..].starts_with("pub") {
                let after_pub = cur + 3;
                if masked.as_bytes().get(after_pub).is_some_and(|b| b.is_ascii_whitespace() || *b == b'(') {
                    cur = after_pub;
                    if masked.as_bytes().get(cur) == Some(&b'(') {
                        cur = masked[cur..].find(')').map_or(masked.len(), |n| cur + n + 1);
                    }
                    cur += masked[cur..].bytes().take_while(|c| c.is_ascii_whitespace()).count();
                }
            }
            if masked[cur..].starts_with("mod")
                && masked.as_bytes().get(cur + 3).is_some_and(u8::is_ascii_whitespace)
            {
                let mut name_start = cur + 3;
                name_start += masked[name_start..].bytes().take_while(|c| c.is_ascii_whitespace()).count();
                let name_len = masked[name_start..].bytes().take_while(|b| is_ident_byte(*b)).count();
                let name = &masked[name_start..name_start + name_len];
                let after_name = name_start + name_len;
                let next_non_ws =
                    after_name + masked[after_name..].bytes().take_while(|c| c.is_ascii_whitespace()).count();
                if !name.is_empty() && masked.as_bytes().get(next_non_ws) == Some(&b';') {
                    if let Some(rel_path) = path_attr {
                        skipped.insert(normalize_path(&dir.join(rel_path)));
                    } else {
                        skipped.insert(normalize_path(&dir.join(format!("{name}.rs"))));
                        skipped.insert(normalize_path(&dir.join(name).join("mod.rs")));
                    }
                }
            }
            pos = start + "#[cfg(test)]".len();
        }
    }
    skipped
}

fn normalize_path(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// Scan a single production Rust source string (stripping inline `#[cfg(test)]`
/// items) and return `(line, count_on_literal)` hits.
fn scan_source(src: &str) -> Vec<(usize, usize)> {
    if is_inner_cfg_test_file(src) {
        return Vec::new();
    }
    let prod = without_tests_raw(src);
    let mut hits = Vec::new();
    for (line, lit) in string_literals(&prod) {
        let n = count_event_log_reads_in_literal(&lit);
        if n > 0 {
            hits.push((line, n));
        }
    }
    hits
}

/// Scan every production source file under `crates_root/*/src` and return
/// `relative_path -> (total_reads, hit_lines)`.
fn scan_crates_root(crates_root: &Path) -> BTreeMap<String, (usize, Vec<usize>)> {
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(crates_root).unwrap() {
        let src = entry.unwrap().path().join("src");
        if src.is_dir() {
            rust_files(&src, &mut paths);
        }
    }
    paths.sort();
    let loaded: Vec<(PathBuf, String)> = paths
        .into_iter()
        .map(|p| {
            let text = std::fs::read_to_string(&p).unwrap();
            (normalize_path(&p), text)
        })
        .collect();
    let skip_files = out_of_line_cfg_test_files(&loaded);
    let norm_root = normalize_path(crates_root);

    let mut out = BTreeMap::new();
    for (path, src) in &loaded {
        if skip_files.contains(path) {
            continue;
        }
        let hits = scan_source(src);
        let total: usize = hits.iter().map(|(_, n)| *n).sum();
        if total > 0 {
            let rel = path.strip_prefix(&norm_root).unwrap().to_string_lossy().replace('\\', "/");
            let lines: Vec<usize> = hits.into_iter().map(|(l, _)| l).collect();
            out.insert(rel, (total, lines));
        }
    }
    out
}

/// Compute two-way drift messages comparing `measured` against `allowed`.
fn two_way_drift(measured: &BTreeMap<String, (usize, Vec<usize>)>, allowed: &[AllowedReader]) -> Vec<String> {
    let mut errors = Vec::new();
    let allowed_map: BTreeMap<&str, &AllowedReader> = allowed.iter().map(|a| (a.path, a)).collect();

    for (path, (seen, lines)) in measured {
        match allowed_map.get(path.as_str()) {
            None => errors.push(format!(
                "UNLISTED direct event_log reader: {path} (saw {seen} read(s) at line(s) {lines:?}); \
                 audit and add an entry to ALLOWED_READERS with a ReaderKind and one-line reason"
            )),
            Some(entry) if *seen > entry.count => errors.push(format!(
                "INCREASED direct event_log reads in {path}: allowed {} ({}: {}), saw {seen} at line(s) {lines:?}",
                entry.count,
                entry.kinds_display(),
                entry.reason
            )),
            Some(entry) if *seen < entry.count => errors.push(format!(
                "STALE count in ALLOWED_READERS for {path}: allowed {}, saw {seen} at line(s) {lines:?}; \
                 tighten the allow-list count",
                entry.count
            )),
            Some(_) => {}
        }
    }

    for entry in allowed {
        if !measured.contains_key(entry.path) {
            errors.push(format!(
                "STALE entry in ALLOWED_READERS: {} (allowed {}, saw 0); remove it from ALLOWED_READERS",
                entry.path, entry.count
            ));
        }
    }

    errors
}

#[test]
fn direct_event_log_readers_match_the_allow_list_both_ways() {
    // Allow-list invariants: sorted, unique, positive counts, non-empty kinds & reasons.
    let mut prev: Option<&str> = None;
    for entry in ALLOWED_READERS {
        assert!(entry.count > 0, "{} has count 0", entry.path);
        assert!(!entry.reason.trim().is_empty(), "{} has empty reason", entry.path);
        assert!(!entry.kinds.is_empty(), "{} has no ReaderKind", entry.path);
        let unique_kinds: BTreeSet<&str> = entry.kinds.iter().map(|k| k.as_str()).collect();
        assert_eq!(unique_kinds.len(), entry.kinds.len(), "{} has duplicate ReaderKind", entry.path);
        if let Some(p) = prev {
            assert!(
                p < entry.path,
                "ALLOWED_READERS must be strictly sorted and deduplicated: {p:?} before {:?}",
                entry.path
            );
        }
        prev = Some(entry.path);
    }

    let crates_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let measured = scan_crates_root(crates_root);
    assert!(!measured.is_empty(), "vacuity guard: scan_crates_root found zero event_log readers");
    let drift = two_way_drift(&measured, ALLOWED_READERS);
    assert!(
        drift.is_empty(),
        "direct event_log reader allow-list drift (see docs/policy.md):\n- {}",
        drift.join("\n- ")
    );
}

#[test]
fn scanner_catches_from_join_comma_quoted_schema_paren_multiline_raw_and_lowercase_sql() {
    let src = r##"
fn queries() {
    let _a = "SELECT seq FROM event_log WHERE org_id = ?1";
    let _b = "SELECT e.seq FROM message_index m LEFT JOIN event_log e ON e.ulid = m.event_ulid";
    let _c = "SELECT payload \
              FROM event_log WHERE channel = 'x'";
    let _d = r#"SELECT ulid
                FROM
                  event_log
                WHERE seq = ?1"#;
    let _e = "select count(*) from event_log where org_id = ?1";
    let _f = "SELECT a FROM event_log UNION SELECT b FROM event_log";
    let _g = "SELECT e.seq FROM tasks t, event_log e WHERE e.seq = t.id";
    let _h = r#"SELECT seq FROM "event_log" WHERE org_id = ?1"#;
    let _i = "SELECT seq FROM main.event_log WHERE org_id = ?1";
    let _j = "SELECT seq FROM (event_log) WHERE org_id = ?1";
    let _k = "SELECT event_log.seq FROM event_log WHERE event_log.org_id = ?1";
    let _l = "INSERT INTO scratch SELECT seq FROM event_log";
    let _m = "UPDATE other SET x = (SELECT seq FROM event_log LIMIT 1)";
    let _n = "UPDATE other SET x = e.seq FROM event_log AS e WHERE other.id = e.id";
    let _o = "DELETE FROM other WHERE id IN (SELECT seq FROM event_log)";
    let _p = "CREATE VIEW leaked_events AS SELECT seq, payload FROM event_log";
    let _q = "CREATE TEMPORARY VIEW IF NOT EXISTS v2 AS WITH c AS (SELECT seq FROM event_log) SELECT * FROM c";
}
"##;
    let hits = scan_source(src);
    let total: usize = hits.iter().map(|(_, n)| *n).sum();
    assert_eq!(total, 18, "expected 18 reads across 17 literals: {hits:?}");
}

#[test]
fn scanner_ignores_comments_prose_ddl_pragma_and_cfg_test_items() {
    let dir = tempfile::tempdir().unwrap();
    let crate_src = dir.path().join("demo").join("src");
    std::fs::create_dir_all(&crate_src).unwrap();

    std::fs::write(
        crate_src.join("lib.rs"),
        r##"
// SELECT * FROM event_log
/* nested /* SELECT * FROM event_log */ JOIN event_log */
#[cfg(test)]
mod out_of_line_tests;
#[cfg(test)]
#[path = "custom_test_file.rs"]
mod renamed_tests;
mod inner_cfg_test_file;

pub fn benign() {
    let _msg = "checkpoint references seq 1, which is missing from event_log";
    let _tool = "call event_log_query for rows";
    let _ch = '"';
    let _ok = "SELECT * FROM event_logs";
    let _pragma = "SELECT 1 FROM pragma_table_info('event_log') WHERE name = 'hash_v'";
    let _meta = "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'event_log'";
    let _ddl = "CREATE TABLE IF NOT EXISTS event_log (seq INTEGER PRIMARY KEY)";
    let _ins = "INSERT INTO event_log (ulid, channel, payload) VALUES (?1, ?2, ?3)";
    let _upd = "UPDATE event_log SET payload = '{}' WHERE seq = 1";
    let _del = "DELETE FROM event_log WHERE seq = 1";
    let _trig = "CREATE TRIGGER event_log_no_update BEFORE UPDATE ON event_log BEGIN SELECT RAISE(ABORT, 'append-only'); END";
}

#[cfg(test)]
mod inline_tests {
    fn t() {
        let _ = "SELECT * FROM event_log";
    }
}

#[cfg(test)]
fn standalone_test_helper() {
    let _ = "SELECT * FROM event_log";
}
"##,
    )
    .unwrap();
    std::fs::write(
        crate_src.join("out_of_line_tests.rs"),
        "fn t() { let _ = \"SELECT * FROM event_log\"; }\n",
    )
    .unwrap();
    std::fs::write(
        crate_src.join("custom_test_file.rs"),
        "fn t() { let _ = \"SELECT * FROM event_log\"; }\n",
    )
    .unwrap();
    std::fs::write(
        crate_src.join("inner_cfg_test_file.rs"),
        "#![cfg(test)]\nfn t() { let _ = \"SELECT * FROM event_log\"; }\n",
    )
    .unwrap();

    let measured = scan_crates_root(dir.path());
    assert!(measured.is_empty(), "expected zero production hits, saw: {measured:?}");

    // A `#![cfg(test)]` inside a nested inline module must NOT hide a
    // production reader in the enclosing file.
    let nested_src = r#"
mod nested {
    #![cfg(test)]
}
pub fn leak() {
    let _ = "SELECT * FROM event_log";
}
"#;
    assert!(!is_inner_cfg_test_file(nested_src));
    let nested_hits = scan_source(nested_src);
    assert_eq!(nested_hits.len(), 1, "nested #![cfg(test)] must not mask production reads: {nested_hits:?}");
}

#[test]
fn two_way_drift_reports_unlisted_rise_and_stale_entries() {
    let allowed = &[
        AllowedReader {
            path: "ua-tools/src/a.rs",
            count: 2,
            kinds: &[ReaderKind::Scoped],
            reason: "filters org_id = ?1",
        },
        AllowedReader {
            path: "ua-tools/src/b.rs",
            count: 1,
            kinds: &[ReaderKind::AfterAuth],
            reason: "after owning-row check",
        },
        AllowedReader {
            path: "ua-tools/src/gone.rs",
            count: 1,
            kinds: &[ReaderKind::HubInternal],
            reason: "removed path",
        },
    ];
    let mut measured = BTreeMap::new();
    measured.insert("ua-tools/src/a.rs".into(), (3, vec![10, 20, 30]));
    measured.insert("ua-tools/src/b.rs".into(), (1, vec![5]));
    measured.insert("ua-tools/src/new.rs".into(), (1, vec![99]));

    let drift = two_way_drift(&measured, allowed);
    assert_eq!(drift.len(), 3, "{drift:?}");
    assert!(drift.iter().any(|d| d.contains("UNLISTED") && d.contains("ua-tools/src/new.rs")), "{drift:?}");
    assert!(drift.iter().any(|d| d.contains("INCREASED") && d.contains("ua-tools/src/a.rs")), "{drift:?}");
    assert!(
        drift.iter().any(|d| d.contains("STALE entry") && d.contains("ua-tools/src/gone.rs")),
        "{drift:?}"
    );

    // Shrinking a count below the allow-list also fails until tightened.
    measured.insert("ua-tools/src/a.rs".into(), (1, vec![10]));
    measured.remove("ua-tools/src/new.rs");
    measured.insert("ua-tools/src/gone.rs".into(), (1, vec![1]));
    let shrink = two_way_drift(&measured, allowed);
    assert_eq!(shrink.len(), 1, "{shrink:?}");
    assert!(shrink[0].contains("STALE count") && shrink[0].contains("ua-tools/src/a.rs"), "{shrink:?}");
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok<'a> {
    Ident(&'a str),
    ColonColon,
    LBrace,
    RBrace,
    Star,
    Other(u8),
}

/// Tokenize comment- and string-masked Rust source into `(byte_offset, Tok)`.
fn tokenize_masked(masked: &str) -> Vec<(usize, Tok<'_>)> {
    let b = masked.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' {
            let start = i;
            i += 1;
            while i < b.len() && is_ident_byte(b[i]) {
                i += 1;
            }
            toks.push((start, Tok::Ident(&masked[start..i])));
            continue;
        }
        if c == b':' && b.get(i + 1) == Some(&b':') {
            toks.push((i, Tok::ColonColon));
            i += 2;
            continue;
        }
        match c {
            b'{' => toks.push((i, Tok::LBrace)),
            b'}' => toks.push((i, Tok::RBrace)),
            b'*' => toks.push((i, Tok::Star)),
            other => toks.push((i, Tok::Other(other))),
        }
        i += 1;
    }
    toks
}

/// Scan comment/string/test-masked Rust source in `rel` for forbidden
/// `ledger` aliases, glob imports, unfiltered `ledger::query` paths/imports,
/// and return `(violations, query_filtered_hit_lines)`.
fn scan_ledger_query_tokens(rel: &str, masked: &str) -> (Vec<String>, Vec<usize>) {
    let toks = tokenize_masked(masked);
    let mut bad = Vec::new();
    let mut qf_lines = Vec::new();
    let mut i = 0usize;
    while i < toks.len() {
        if let (pos, Tok::Ident("ledger")) = &toks[i] {
            match toks.get(i + 1) {
                Some((_, Tok::Ident("as"))) => {
                    bad.push(format!(
                        "{rel}:{} aliases `ledger` with `as` (defeats ledger::query guard)",
                        support::line_of(masked, *pos)
                    ));
                }
                Some((_, Tok::ColonColon)) => match toks.get(i + 2) {
                    Some((qpos, Tok::Ident("query"))) => {
                        bad.push(format!(
                            "{rel}:{} references unfiltered `ledger::query`",
                            support::line_of(masked, *qpos)
                        ));
                    }
                    Some((qpos, Tok::Ident("query_filtered"))) => match toks.get(i + 3) {
                        Some((_, Tok::Other(b'('))) => {
                            qf_lines.push(support::line_of(masked, *qpos));
                        }
                        _ => {
                            bad.push(format!(
                                "{rel}:{} imports or aliases `ledger::query_filtered` (call `ledger::query_filtered(...)` directly only in ALLOWED_QUERY_FILTERED_CALLERS)",
                                support::line_of(masked, *qpos)
                            ));
                        }
                    },
                    Some((spos, Tok::Star)) => {
                        bad.push(format!(
                            "{rel}:{} glob-imports `ledger::*`",
                            support::line_of(masked, *spos)
                        ));
                    }
                    Some((_, Tok::LBrace)) => {
                        let mut depth = 1usize;
                        let mut j = i + 3;
                        while j < toks.len() && depth > 0 {
                            match &toks[j] {
                                (_, Tok::LBrace) => depth += 1,
                                (_, Tok::RBrace) => depth -= 1,
                                (qpos, Tok::Ident("query")) => {
                                    bad.push(format!(
                                        "{rel}:{} imports unfiltered `ledger::{{..., query}}`",
                                        support::line_of(masked, *qpos)
                                    ));
                                }
                                (qpos, Tok::Ident("query_filtered")) => {
                                    bad.push(format!(
                                        "{rel}:{} imports `ledger::{{..., query_filtered}}` (must call `ledger::query_filtered(...)` directly only in ALLOWED_QUERY_FILTERED_CALLERS)",
                                        support::line_of(masked, *qpos)
                                    ));
                                }
                                (spos, Tok::Star) => {
                                    bad.push(format!(
                                        "{rel}:{} glob-imports `ledger::{{..., *}}`",
                                        support::line_of(masked, *spos)
                                    ));
                                }
                                (apos, Tok::Ident("self"))
                                    if matches!(toks.get(j + 1), Some((_, Tok::Ident("as")))) =>
                                {
                                    bad.push(format!(
                                        "{rel}:{} aliases `ledger` via `ledger::{{self as ...}}`",
                                        support::line_of(masked, *apos)
                                    ));
                                }
                                _ => {}
                            }
                            j += 1;
                        }
                    }
                    _ => {}
                },
                _ => {}
            }
        }
        i += 1;
    }
    (bad, qf_lines)
}

/// Scan `crates_root/*/src` (outside `ua-store/src/ledger.rs` and tests) for
/// unfiltered `ledger::query` / `ledger as` / `ledger::*` violations and
/// `ledger::query_filtered` drift against `allowed_qf`.
fn check_ledger_query_usage(crates_root: &Path, allowed_qf: &[AllowedQueryFilteredCaller]) -> Vec<String> {
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(crates_root).unwrap() {
        let src = entry.unwrap().path().join("src");
        if src.is_dir() {
            rust_files(&src, &mut paths);
        }
    }
    paths.sort();
    let loaded: Vec<(PathBuf, String)> = paths
        .into_iter()
        .map(|p| {
            let text = std::fs::read_to_string(&p).unwrap();
            (normalize_path(&p), text)
        })
        .collect();
    let skip_files = out_of_line_cfg_test_files(&loaded);
    let norm_root = normalize_path(crates_root);

    let mut bad = Vec::new();
    let mut qf_measured: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (path, src) in &loaded {
        if skip_files.contains(path) || is_inner_cfg_test_file(src) {
            continue;
        }
        let rel = path.strip_prefix(&norm_root).unwrap().to_string_lossy().replace('\\', "/");
        if rel == "ua-store/src/ledger.rs" {
            continue;
        }
        let masked = support::without_tests(src);
        let (file_bad, qf_lines) = scan_ledger_query_tokens(&rel, &masked);
        bad.extend(file_bad);
        if !qf_lines.is_empty() {
            qf_measured.insert(rel, qf_lines);
        }
    }

    let allowed_map: BTreeMap<&str, &AllowedQueryFilteredCaller> =
        allowed_qf.iter().map(|a| (a.path, a)).collect();
    for (path, lines) in &qf_measured {
        match allowed_map.get(path.as_str()) {
            None => bad.push(format!(
                "UNLISTED ledger::query_filtered caller: {path} at line(s) {lines:?}; \
                 use EventReader::query or audit and add to ALLOWED_QUERY_FILTERED_CALLERS"
            )),
            Some(entry) if lines.len() > entry.count => bad.push(format!(
                "INCREASED ledger::query_filtered calls in {path}: allowed {} ({}), saw {} at line(s) {lines:?}",
                entry.count,
                entry.reason,
                lines.len()
            )),
            Some(entry) if lines.len() < entry.count => bad.push(format!(
                "STALE count in ALLOWED_QUERY_FILTERED_CALLERS for {path}: allowed {}, saw {} at line(s) {lines:?}",
                entry.count,
                lines.len()
            )),
            Some(_) => {}
        }
    }
    for entry in allowed_qf {
        if !qf_measured.contains_key(entry.path) {
            bad.push(format!(
                "STALE entry in ALLOWED_QUERY_FILTERED_CALLERS: {} (allowed {}, saw 0)",
                entry.path, entry.count
            ));
        }
    }
    bad
}

/// Production code outside tests must never call or import unfiltered
/// `ledger::query`, alias `ledger`, glob-import `ledger::*`, or call
/// `ledger::query_filtered` outside [`ALLOWED_QUERY_FILTERED_CALLERS`].
#[test]
fn no_production_code_calls_unfiltered_ledger_query() {
    let mut prev: Option<&str> = None;
    for entry in ALLOWED_QUERY_FILTERED_CALLERS {
        assert!(entry.count > 0, "{} has count 0", entry.path);
        assert!(!entry.reason.trim().is_empty(), "{} has empty reason", entry.path);
        if let Some(p) = prev {
            assert!(p < entry.path, "ALLOWED_QUERY_FILTERED_CALLERS must be sorted and unique");
        }
        prev = Some(entry.path);
    }

    let crates_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let bad = check_ledger_query_usage(crates_root, ALLOWED_QUERY_FILTERED_CALLERS);
    assert!(
        bad.is_empty(),
        "production code must use EventReader::query instead of unfiltered ledger::query / unlisted query_filtered:\n- {}",
        bad.join("\n- ")
    );
}

#[test]
fn ledger_query_guard_catches_aliases_grouped_imports_whitespace_and_unlisted_query_filtered() {
    let dir = tempfile::tempdir().unwrap();
    let crate_src = dir.path().join("demo").join("src");
    std::fs::create_dir_all(&crate_src).unwrap();

    std::fs::write(
        crate_src.join("evasions.rs"),
        r#"
use ua_store::ledger as L;
use ua_store::{ledger as L_brace};
use ua_store::ledger::{self, query};
use ua_store::ledger::{self as L2};
use ua_store::ledger::*;
use ua_store::ledger::{EventQuery, query_filtered};
use ua_store::ledger::query_filtered as qf;

pub fn bad(c: &rusqlite::Connection, q: &EventQuery) {
    let _ = L::query(c, q);
    let _ = ua_store::ledger::query (c, q);
    let _ = ua_store::ledger::query_filtered(c, q, "1=1", &[]);
    let _ = query(c, q);
    let _ = query_filtered(c, q, "1=1", &[]);
}

#[cfg(test)]
mod tests {
    use ua_store::ledger as TestAlias;
    use ua_store::ledger::{self, query};
    fn ok() {
        let _ = TestAlias::query;
        let _ = query;
    }
}
"#,
    )
    .unwrap();

    let bad = check_ledger_query_usage(dir.path(), &[]);
    assert!(bad.iter().any(|m| m.contains("aliases `ledger` with `as`")), "{bad:?}");
    assert!(bad.iter().any(|m| m.contains("`ledger::{..., query}`")), "{bad:?}");
    assert!(bad.iter().any(|m| m.contains("`ledger::{self as ...}`")), "{bad:?}");
    assert!(bad.iter().any(|m| m.contains("`ledger::*`")), "{bad:?}");
    assert!(bad.iter().any(|m| m.contains("unfiltered `ledger::query`")), "{bad:?}");
    assert!(bad.iter().any(|m| m.contains("`ledger::{..., query_filtered}`")), "{bad:?}");
    assert!(bad.iter().any(|m| m.contains("imports or aliases `ledger::query_filtered`")), "{bad:?}");
    assert!(
        bad.iter().any(|m| m.contains("UNLISTED ledger::query_filtered caller") && m.contains("evasions.rs")),
        "{bad:?}"
    );
    // Test module usages must not appear in violations.
    assert!(!bad.iter().any(|m| m.contains("TestAlias")), "{bad:?}");
    assert!(bad.iter().all(|m| !m.contains(":20") && !m.contains(":21") && !m.contains(":23")), "{bad:?}");
}
