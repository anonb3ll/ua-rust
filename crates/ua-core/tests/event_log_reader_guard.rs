//! Two-way read-side ratchet for direct `event_log` SQL queries across every
//! workspace crate (hub task #2967).
//!
//! `org_guard` ratchets who a ledger row is *written* for. This guard sits
//! beside it on the *read* side: every non-test production source file in
//! `crates/*/src` that directly queries `event_log` (`FROM event_log` or
//! `JOIN event_log` in a string literal) must appear in [`ALLOWED_READERS`]
//! with its exact query count, a closed-vocabulary [`ReaderKind`], and a
//! one-line justification naming the predicate, identifier construction, or
//! prior authorization check that keeps it safe.
//!
//! Drift fails in **both** directions:
//! - adding a direct `event_log` read in an unlisted file, or adding another
//!   read to a listed file, fails CI until audited and recorded;
//! - removing a direct `event_log` read fails CI until the stale entry or
//!   count is tightened, so the allow-list never rots.
//!
//! See `docs/policy.md` ("Direct `event_log` reader guard") for the closed
//! vocabulary and update rules.

mod support;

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
    kind: ReaderKind,
    reason: &'static str,
}

/// Exact two-way allow-list of production `crates/*/src` files with direct
/// `FROM event_log` / `JOIN event_log` SQL queries, sorted by `path`.
const ALLOWED_READERS: &[AllowedReader] = &[
    AllowedReader {
        path: "ua-import/src/lib.rs",
        count: 9,
        kind: ReaderKind::HubInternal,
        reason: "offline Python-hub importer; never takes a tenant caller",
    },
    AllowedReader {
        path: "ua-server/src/events.rs",
        count: 1,
        kind: ReaderKind::HubWide,
        reason: "reads MAX(seq) as the SSE cursor anchor; emitted rows filter through EventReader",
    },
    AllowedReader {
        path: "ua-server/src/ui/activity.rs",
        count: 1,
        kind: ReaderKind::HubWide,
        reason: "reads MAX(seq) after ui.may(\"event_log_query\") to bound the event_log_query backfill window",
    },
    AllowedReader {
        path: "ua-store/src/attribution.rs",
        count: 3,
        kind: ReaderKind::HubInternal,
        reason: "store-level principal attribution index and backfill; no tenant caller",
    },
    AllowedReader {
        path: "ua-store/src/backup.rs",
        count: 2,
        kind: ReaderKind::HubInternal,
        reason: "store-level backup and restore chain-tip verification; no tenant caller",
    },
    AllowedReader {
        path: "ua-store/src/evidence_bundle/export.rs",
        count: 3,
        kind: ReaderKind::HubInternal,
        reason: "store-level hub evidence bundle export; no tenant caller",
    },
    AllowedReader {
        path: "ua-store/src/evidence_bundle/snapshot.rs",
        count: 4,
        kind: ReaderKind::HubInternal,
        reason: "store-level evidence snapshot chain lookup; no tenant caller",
    },
    AllowedReader {
        path: "ua-store/src/identity.rs",
        count: 1,
        kind: ReaderKind::HubInternal,
        reason: "store-level identity schema migration backfill; no tenant caller",
    },
    AllowedReader {
        path: "ua-store/src/ledger.rs",
        count: 10,
        kind: ReaderKind::HubInternal,
        reason: "ledger primitive implementation; tenant queries pass VISIBLE_EVENT via query_filtered",
    },
    AllowedReader {
        path: "ua-store/src/principal_backfill.rs",
        count: 1,
        kind: ReaderKind::HubInternal,
        reason: "store-level principal backfill migration; no tenant caller",
    },
    AllowedReader {
        path: "ua-tools/src/families/continuity/conversation.rs",
        count: 2,
        kind: ReaderKind::Namespaced,
        reason: "keyed by ledger_refs / ledger_conversation(&org, &cid) org-namespaced digest and dedupe key",
    },
    AllowedReader {
        path: "ua-tools/src/families/dispatch/tools.rs",
        count: 1,
        kind: ReaderKind::AfterAuth,
        reason: "transitions called only from build_receipt after run_object(conn, org, run_id) authorizes the run",
    },
    AllowedReader {
        path: "ua-tools/src/families/events.rs",
        count: 1,
        kind: ReaderKind::Scoped,
        reason: "EventReader::includes enforces VISIBLE_EVENT",
    },
    AllowedReader {
        path: "ua-tools/src/families/evidence.rs",
        count: 6,
        kind: ReaderKind::Scoped,
        reason: "evidence_report queries enforce VISIBLE_EVENT; evidence_append keys dedupe/budget by verified caller label; chain_integrity reads global tip hash only",
    },
    AllowedReader {
        path: "ua-tools/src/families/export.rs",
        count: 2,
        kind: ReaderKind::AfterAuth,
        reason: "gated by manifest_org_guard (DEFAULT_ORG only); manifest rows apply VISIBLE_EVENT and compare checks caller-owned agent.export.written",
    },
    AllowedReader {
        path: "ua-tools/src/families/messaging.rs",
        count: 3,
        kind: ReaderKind::Scoped,
        reason: "LEFT JOIN event_log driven by message_index filtered by m.org_id / i.org_id",
    },
    AllowedReader {
        path: "ua-tools/src/families/node_queue/acceptance.rs",
        count: 1,
        kind: ReaderKind::Scoped,
        reason: "item_events filters org_id = ?2 on event_log",
    },
    AllowedReader {
        path: "ua-tools/src/families/node_queue/relay.rs",
        count: 1,
        kind: ReaderKind::Scoped,
        reason: "filters org_id = ?1 on event_log",
    },
    AllowedReader {
        path: "ua-tools/src/families/observability.rs",
        count: 3,
        kind: ReaderKind::Scoped,
        reason: "agent_activity and metrics_snapshot append VISIBLE_EVENT; check_anomalies drops claim rows whose tasks.org_id != org",
    },
    AllowedReader {
        path: "ua-tools/src/families/platform.rs",
        count: 1,
        kind: ReaderKind::Scoped,
        reason: "platform_object_get enforces VISIBLE_EVENT",
    },
    AllowedReader {
        path: "ua-tools/src/families/relay/mod.rs",
        count: 1,
        kind: ReaderKind::Namespaced,
        reason: "throttle counts hourly relay.check/relay.drafted rows for verified caller.label in hub-only relay",
    },
    AllowedReader {
        path: "ua-tools/src/families/routines.rs",
        count: 1,
        kind: ReaderKind::Scoped,
        reason: "filters org_id = ?4 on event_log",
    },
    AllowedReader {
        path: "ua-tools/src/families/runs.rs",
        count: 1,
        kind: ReaderKind::AfterAuth,
        reason: "events_by called only from attach_links with run ids already fetched under org_id = ?",
    },
    AllowedReader {
        path: "ua-tools/src/families/sessions_lifecycle.rs",
        count: 3,
        kind: ReaderKind::Scoped,
        reason: "two LEFT JOIN event_log queries driven by message_index filtered by i.org_id = ?, plus session_packet query enforcing VISIBLE_EVENT",
    },
    AllowedReader {
        path: "ua-tools/src/families/zulip.rs",
        count: 1,
        kind: ReaderKind::Namespaced,
        reason: "throttle counts hourly agent.zulip.send_checked rows for verified caller.label in hub-only zulip",
    },
];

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

fn contains_sql_keyword(lower_norm: &str) -> bool {
    const KEYWORDS: &[&str] =
        &["select", "where", "join", "delete", "union", "order by", "group by", "limit", "exists"];
    KEYWORDS.iter().any(|kw| {
        lower_norm.match_indices(kw).any(|(pos, _)| {
            let before_ok = pos == 0 || !is_ident_byte(lower_norm.as_bytes()[pos - 1]);
            let after = pos + kw.len();
            let after_ok = after == lower_norm.len() || !is_ident_byte(lower_norm.as_bytes()[after]);
            before_ok && after_ok
        })
    })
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

/// Count SQL `FROM event_log` / `JOIN event_log` reads inside one string literal.
fn count_event_log_reads_in_literal(text: &str) -> usize {
    let norm = normalize_ws(text);
    let lower = norm.to_ascii_lowercase();
    let has_other_sql = contains_sql_keyword(&lower);
    let mut count = 0usize;
    for kw in ["from event_log", "join event_log"] {
        for (pos, _) in lower.match_indices(kw) {
            let before_ok = pos == 0 || !is_ident_byte(lower.as_bytes()[pos - 1]);
            let after = pos + kw.len();
            let after_ok = after == lower.len() || !is_ident_byte(lower.as_bytes()[after]);
            if !before_ok || !after_ok {
                continue;
            }
            let raw_kw = &norm[pos..pos + 4];
            let uppercase_kw = raw_kw == "FROM" || raw_kw == "JOIN";
            if uppercase_kw || has_other_sql {
                count += 1;
            }
        }
    }
    count
}

/// True when a file carries an inner `#![cfg(test)]` attribute outside comments/strings.
fn is_inner_cfg_test_file(src: &str) -> bool {
    let compact: String = mask(src).chars().filter(|c| !c.is_ascii_whitespace()).collect();
    compact.contains("#![cfg(test)]")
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
                entry.kind.as_str(),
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
    // Allow-list invariants: sorted, unique, positive counts, non-empty reasons.
    let mut prev: Option<&str> = None;
    for entry in ALLOWED_READERS {
        assert!(entry.count > 0, "{} has count 0", entry.path);
        assert!(!entry.reason.trim().is_empty(), "{} has empty reason", entry.path);
        assert!(!entry.kind.as_str().is_empty(), "{} has invalid ReaderKind", entry.path);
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
fn scanner_catches_from_join_multiline_raw_and_lowercase_sql() {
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
}
"##;
    let hits = scan_source(src);
    let total: usize = hits.iter().map(|(_, n)| *n).sum();
    assert_eq!(total, 7, "expected 7 reads across 6 literals: {hits:?}");
}

#[test]
fn scanner_ignores_comments_prose_and_cfg_test_items() {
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
}

#[test]
fn two_way_drift_reports_unlisted_rise_and_stale_entries() {
    let allowed = &[
        AllowedReader {
            path: "ua-tools/src/a.rs",
            count: 2,
            kind: ReaderKind::Scoped,
            reason: "filters org_id = ?1",
        },
        AllowedReader {
            path: "ua-tools/src/b.rs",
            count: 1,
            kind: ReaderKind::AfterAuth,
            reason: "after owning-row check",
        },
        AllowedReader {
            path: "ua-tools/src/gone.rs",
            count: 1,
            kind: ReaderKind::HubInternal,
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

/// Production code outside tests must never call or import unfiltered
/// `ledger::query` (use `EventReader::query`, which enforces `VISIBLE_EVENT`).
#[test]
fn no_production_code_calls_unfiltered_ledger_query() {
    let crates_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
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
    for (path, src) in &loaded {
        if skip_files.contains(path) || is_inner_cfg_test_file(src) {
            continue;
        }
        let rel = path.strip_prefix(&norm_root).unwrap().to_string_lossy().replace('\\', "/");
        if rel == "ua-store/src/ledger.rs" {
            continue;
        }
        let masked = support::without_tests(src);
        for pat in ["ledger::query(", "ledger::query as ", "ledger::query;"] {
            for idx in support::find_all(&masked, pat) {
                bad.push(format!("{rel}:{} uses unfiltered `{pat}`", support::line_of(&masked, idx)));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "production code must use EventReader::query instead of unfiltered ledger::query:\n- {}",
        bad.join("\n- ")
    );
}
