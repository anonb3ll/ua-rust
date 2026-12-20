//! Live board snapshot projection, patch lifecycle tracking, conservative
//! code-anchor deduplication, and compact rendering
//! (`docs/team-board-and-steering.md` §3.3, task #3192).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use jiff::Timestamp;
use regex::Regex;
use serde_json::{Value, json};
use ua_store::board::BoardEntryRow;

use super::verify::{is_verified_checkpoint, parse_pipe_field};

/// Maximum number of recent rows considered when constructing the live board view.
pub const MAX_RECENT_WINDOW: usize = 2_000;

/// Format the unfold handle for an entry with `detail`.
pub fn handle_for(entry_seq: i64) -> String {
    format!("G{entry_seq}")
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SemanticAnchor {
    entry_type: String,
    files: Vec<String>,
    symbols: Vec<String>,
    lines: Vec<u32>,
    errors: Vec<String>,
    tests: Vec<String>,
}

fn extract_semantic_anchor(entry_type: &str, content: &str) -> Option<SemanticAnchor> {
    static FILE_RE: OnceLock<Regex> = OnceLock::new();
    static SYM_RE: OnceLock<Regex> = OnceLock::new();
    static LINE_RE: OnceLock<Regex> = OnceLock::new();
    static ERR_RE: OnceLock<Regex> = OnceLock::new();
    static TEST_RE: OnceLock<Regex> = OnceLock::new();

    let file_re = FILE_RE.get_or_init(|| {
        Regex::new(r"\b([A-Za-z0-9_./-]+\.(?:rs|py|ts|tsx|js|jsx|go|java|c|cpp|h|hpp|sql))\b")
            .expect("file anchor regex compiles")
    });
    let sym_re = SYM_RE.get_or_init(|| {
        Regex::new(r"\b(?:fn|struct|enum|trait|impl|def|class|function)\s+([A-Za-z_][A-Za-z0-9_]*)")
            .expect("symbol anchor regex compiles")
    });
    let line_re = LINE_RE.get_or_init(|| {
        Regex::new(r"(?i)(?:\bline\s+(\d+)\b|\.(?:rs|py|ts|tsx|js|jsx|go|java|c|cpp|h|hpp|sql):(\d+)\b)")
            .expect("line anchor regex compiles")
    });
    let err_re = ERR_RE
        .get_or_init(|| Regex::new(r"\b([A-Z][A-Za-z]*(?:Error|Exception|Warning))\b").expect("err regex"));
    let test_re = TEST_RE.get_or_init(|| {
        Regex::new(r"\b(test_[A-Za-z0-9_]+(?:\.(?:rs|py|ts|js))?(?:::[A-Za-z0-9_:]+)?)\b")
            .expect("test regex")
    });

    let files: BTreeSet<String> = file_re.captures_iter(content).map(|c| c[1].to_string()).collect();
    let symbols: BTreeSet<String> = sym_re.captures_iter(content).map(|c| c[1].to_string()).collect();
    let mut lines = BTreeSet::new();
    for cap in line_re.captures_iter(content) {
        if let Some(m) = cap.get(1).or_else(|| cap.get(2))
            && let Ok(n) = m.as_str().parse::<u32>()
        {
            lines.insert(n);
        }
    }
    let errors: BTreeSet<String> = err_re.captures_iter(content).map(|c| c[1].to_string()).collect();
    let tests: BTreeSet<String> = test_re.captures_iter(content).map(|c| c[1].to_string()).collect();

    let (has_file, has_sym, has_line) = (!files.is_empty(), !symbols.is_empty(), !lines.is_empty());
    let (has_err, has_test) = (!errors.is_empty(), !tests.is_empty());

    // A bare test name alone is never a strong anchor: two findings about one
    // test are typically distinct findings.
    let strong = (has_file && has_sym)
        || (has_file && has_line)
        || (has_file && has_test)
        || (has_err && (has_file || has_line || has_test));
    if !strong {
        return None;
    }

    Some(SemanticAnchor {
        entry_type: entry_type.to_string(),
        files: files.into_iter().collect(),
        symbols: symbols.into_iter().collect(),
        lines: lines.into_iter().collect(),
        errors: errors.into_iter().collect(),
        tests: tests.into_iter().collect(),
    })
}

fn normalized_content_key(entry_type: &str, content: &str) -> (String, String) {
    let collapsed = content.split_whitespace().collect::<Vec<_>>().join(" ");
    (entry_type.to_string(), collapsed)
}

fn is_claim_live(row: &BoardEntryRow, now: Timestamp) -> bool {
    match row.expires_at.as_deref() {
        None => true,
        Some(ts) => ts.parse::<Timestamp>().map(|exp| exp > now).unwrap_or(false),
    }
}

/// One folded finding or suggestion in the live board view.
///
/// `entry_seq`, `agent_label`, `content`, and `created_at` always correspond
/// to the representative (first) row; `latest_entry_seq` and
/// `latest_created_at` record the newest row folded into it.
#[derive(Debug, Clone)]
pub struct FoldedItem {
    pub entry_seq: i64,
    pub latest_entry_seq: i64,
    pub entry_type: String,
    pub content: String,
    pub agent_label: String,
    pub authors: Vec<String>,
    pub work_label: Option<String>,
    pub created_at: String,
    pub latest_created_at: String,
    pub count: usize,
    pub handles: Vec<String>,
}

impl FoldedItem {
    pub fn to_json(&self) -> Value {
        json!({
            "entry_seq": self.entry_seq,
            "latest_entry_seq": self.latest_entry_seq,
            "entry_type": self.entry_type,
            "content": self.content,
            "agent_label": self.agent_label,
            "authors": self.authors,
            "work_label": self.work_label,
            "created_at": self.created_at,
            "latest_created_at": self.latest_created_at,
            "count": self.count,
            "handles": self.handles,
        })
    }
}

/// One live `PATCH_SUMMARY` candidate with verification and invalidation status.
#[derive(Debug, Clone)]
pub struct PatchView {
    pub entry_seq: i64,
    pub agent_label: String,
    pub principal_kind: String,
    pub principal_id: String,
    pub work_label: Option<String>,
    pub content: String,
    pub created_at: String,
    pub handle: Option<String>,
    pub verified_checkpoint: bool,
    pub invalidated_by_fail: bool,
    pub invalidated_reason: Option<String>,
    pub local_failures: usize,
}

impl PatchView {
    pub fn status_tags(&self) -> Vec<String> {
        let mut tags = Vec::new();
        if self.verified_checkpoint {
            tags.push("verified".to_string());
        }
        if self.invalidated_by_fail {
            tags.push("invalidated".to_string());
        }
        if self.local_failures > 0 {
            tags.push(format!("local_failures={}", self.local_failures));
        }
        tags
    }

    pub fn to_json(&self) -> Value {
        json!({
            "entry_seq": self.entry_seq,
            "agent_label": self.agent_label,
            "principal_kind": self.principal_kind,
            "principal_id": self.principal_id,
            "work_label": self.work_label,
            "content": self.content,
            "created_at": self.created_at,
            "handle": self.handle,
            "patch_status": self.status_tags().join(","),
            "verified_checkpoint": self.verified_checkpoint,
            "invalidated_by_fail": self.invalidated_by_fail,
            "invalidated_reason": self.invalidated_reason,
            "local_failures": self.local_failures,
        })
    }
}

/// Computed live view over a board's recent entries.
#[derive(Debug, Clone)]
pub struct BoardSnapshot {
    pub board_id: String,
    pub total_in_window: usize,
    pub expired_claims_hidden: usize,
    pub active_claims: Vec<Value>,
    pub patches: Vec<PatchView>,
    pub suggestions: Vec<FoldedItem>,
    pub findings: Vec<FoldedItem>,
    pub lifecycle: Vec<Value>,
    pub rendered: String,
}

fn fold_durable(rows: &[&BoardEntryRow]) -> Vec<FoldedItem> {
    let mut items: Vec<FoldedItem> = Vec::new();
    let mut exact_idx: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut sem_idx: BTreeMap<SemanticAnchor, usize> = BTreeMap::new();

    for row in rows {
        let exact = normalized_content_key(&row.entry_type, &row.content);
        let sem = extract_semantic_anchor(&row.entry_type, &row.content);
        let existing =
            exact_idx.get(&exact).copied().or_else(|| sem.as_ref().and_then(|k| sem_idx.get(k).copied()));

        if let Some(idx) = existing {
            let item = &mut items[idx];
            item.count += 1;
            item.latest_entry_seq = row.entry_seq;
            item.latest_created_at = row.created_at.clone();
            if !item.authors.contains(&row.agent_label) {
                item.authors.push(row.agent_label.clone());
            }
            if row.detail.is_some() {
                item.handles.push(handle_for(row.entry_seq));
            }
            exact_idx.entry(exact).or_insert(idx);
            if let Some(k) = sem {
                sem_idx.entry(k).or_insert(idx);
            }
        } else {
            let idx = items.len();
            let handles = if row.detail.is_some() { vec![handle_for(row.entry_seq)] } else { Vec::new() };
            items.push(FoldedItem {
                entry_seq: row.entry_seq,
                latest_entry_seq: row.entry_seq,
                entry_type: row.entry_type.clone(),
                content: row.content.clone(),
                agent_label: row.agent_label.clone(),
                authors: vec![row.agent_label.clone()],
                work_label: row.work_label.clone(),
                created_at: row.created_at.clone(),
                latest_created_at: row.created_at.clone(),
                count: 1,
                handles,
            });
            exact_idx.insert(exact, idx);
            if let Some(k) = sem {
                sem_idx.insert(k, idx);
            }
        }
    }
    items
}

/// Build the live view snapshot from chronological `rows` (`entry_seq ASC`) at `now`.
pub fn build_snapshot(board_id: &str, rows: &[BoardEntryRow], now: Timestamp) -> BoardSnapshot {
    let mut active_claims = Vec::new();
    let mut expired_claims_hidden = 0usize;
    let mut lifecycle = Vec::new();
    let mut finding_rows: Vec<&BoardEntryRow> = Vec::new();
    let mut suggestion_rows: Vec<&BoardEntryRow> = Vec::new();

    // Track patches: keyed by (principal_kind, principal_id, work_label) when work_label is Some,
    // or standalone when work_label is None.
    let mut labelled_patches: BTreeMap<(String, String, String), PatchView> = BTreeMap::new();
    let mut labelled_fail_counts: BTreeMap<(String, String, String), usize> = BTreeMap::new();
    let mut standalone_patches: Vec<PatchView> = Vec::new();

    for row in rows {
        match row.entry_type.as_str() {
            "CLAIM" => {
                if is_claim_live(row, now) {
                    active_claims.push(json!({
                        "entry_seq": row.entry_seq,
                        "agent_label": row.agent_label,
                        "principal_kind": row.principal_kind,
                        "principal_id": row.principal_id,
                        "content": row.content,
                        "work_label": row.work_label,
                        "created_at": row.created_at,
                        "expires_at": row.expires_at,
                        "handle": row.detail.as_ref().map(|_| handle_for(row.entry_seq)),
                    }));
                } else {
                    expired_claims_hidden += 1;
                }
            }
            "PATCH_SUMMARY" => {
                let verified = is_verified_checkpoint(&row.content);
                let handle = row.detail.as_ref().map(|_| handle_for(row.entry_seq));
                if let Some(ref wl) = row.work_label {
                    let key = (row.principal_kind.clone(), row.principal_id.clone(), wl.clone());
                    let prior_fails = labelled_fail_counts.get(&key).copied().unwrap_or(0);
                    labelled_patches.insert(
                        key,
                        PatchView {
                            entry_seq: row.entry_seq,
                            agent_label: row.agent_label.clone(),
                            principal_kind: row.principal_kind.clone(),
                            principal_id: row.principal_id.clone(),
                            work_label: Some(wl.clone()),
                            content: row.content.clone(),
                            created_at: row.created_at.clone(),
                            handle,
                            verified_checkpoint: verified,
                            invalidated_by_fail: false,
                            invalidated_reason: None,
                            local_failures: prior_fails,
                        },
                    );
                } else {
                    standalone_patches.push(PatchView {
                        entry_seq: row.entry_seq,
                        agent_label: row.agent_label.clone(),
                        principal_kind: row.principal_kind.clone(),
                        principal_id: row.principal_id.clone(),
                        work_label: None,
                        content: row.content.clone(),
                        created_at: row.created_at.clone(),
                        handle,
                        verified_checkpoint: verified,
                        invalidated_by_fail: false,
                        invalidated_reason: None,
                        local_failures: 0,
                    });
                }
            }
            "FAIL" => {
                if let Some(ref wl) = row.work_label {
                    let key = (row.principal_kind.clone(), row.principal_id.clone(), wl.clone());
                    let count = labelled_fail_counts.entry(key.clone()).or_insert(0);
                    *count += 1;
                    if let Some(patch) = labelled_patches.get_mut(&key) {
                        patch.local_failures = *count;
                        patch.invalidated_by_fail = true;
                        patch.invalidated_reason = Some(row.content.clone());
                    }
                }
                finding_rows.push(row);
            }
            "FACT" | "OBSERVED" => finding_rows.push(row),
            "SUGGESTION" => suggestion_rows.push(row),
            "ONBOARD" | "RETIRE" => {
                lifecycle.push(json!({
                    "entry_seq": row.entry_seq,
                    "entry_type": row.entry_type,
                    "agent_label": row.agent_label,
                    "content": row.content,
                    "created_at": row.created_at,
                }));
            }
            _ => {}
        }
    }

    let mut patches: Vec<PatchView> = labelled_patches.into_values().chain(standalone_patches).collect();
    patches.sort_by_key(|p| p.entry_seq);

    let findings = fold_durable(&finding_rows);
    let suggestions = fold_durable(&suggestion_rows);
    let rendered = render_markdown(board_id, &active_claims, &patches, &suggestions, &findings);

    BoardSnapshot {
        board_id: board_id.to_string(),
        total_in_window: rows.len(),
        expired_claims_hidden,
        active_claims,
        patches,
        suggestions,
        findings,
        lifecycle,
        rendered,
    }
}

fn render_markdown(
    board_id: &str,
    active_claims: &[Value],
    patches: &[PatchView],
    suggestions: &[FoldedItem],
    findings: &[FoldedItem],
) -> String {
    let mut lines = vec![format!("## Board `{board_id}`")];

    if !active_claims.is_empty() {
        lines.push("### Active Claims".to_string());
        for c in active_claims {
            let label = c["agent_label"].as_str().unwrap_or("");
            let text = c["content"].as_str().unwrap_or("");
            let handle = c["handle"].as_str().map(|h| format!(" [{h}]")).unwrap_or_default();
            lines.push(format!("- [{label}] {text}{handle}"));
        }
    }

    if !patches.is_empty() {
        lines.push("### Patch Summaries".to_string());
        for p in patches {
            let status = p.status_tags();
            let badge = if status.is_empty() { String::new() } else { format!(" ({})", status.join(", ")) };
            let handle = p.handle.as_ref().map(|h| format!(" [{h}]")).unwrap_or_default();
            let wl = p.work_label.as_ref().map(|w| format!(" #{w}")).unwrap_or_default();
            lines.push(format!("- [{}]{wl}{badge} {}{handle}", p.agent_label, p.content));
        }
    }

    if !suggestions.is_empty() {
        lines.push("### Suggestions".to_string());
        for s in suggestions {
            let mult = if s.count > 1 { format!(" (x{})", s.count) } else { String::new() };
            let handles =
                if s.handles.is_empty() { String::new() } else { format!(" [{}]", s.handles.join(",")) };
            let target = parse_pipe_field(&s.content, "area").map(|a| format!(" ({a})")).unwrap_or_default();
            lines.push(format!("- [{}]{target} {}{mult}{handles}", s.agent_label, s.content));
        }
    }

    if !findings.is_empty() {
        lines.push("### Shared Findings".to_string());
        for f in findings {
            let mult = if f.count > 1 { format!(" (x{})", f.count) } else { String::new() };
            let handles =
                if f.handles.is_empty() { String::new() } else { format!(" [{}]", f.handles.join(",")) };
            lines.push(format!("- [{}] {}: {}{mult}{handles}", f.agent_label, f.entry_type, f.content));
        }
    }

    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(seq: i64, kind: &str, pid: &str, label: &str, content: &str, wl: Option<&str>) -> BoardEntryRow {
        BoardEntryRow {
            id: format!("id-{seq}"),
            org_id: "default".into(),
            board_id: "task:1".into(),
            entry_seq: seq,
            task_id: Some(1),
            principal_kind: "agent".into(),
            principal_id: pid.into(),
            agent_label: label.into(),
            entry_type: kind.into(),
            content: content.into(),
            detail: None,
            work_label: wl.map(str::to_string),
            expires_at: None,
            created_at: "2026-12-20T00:00:00Z".into(),
            ledger_ulid: format!("ulid-{seq}"),
        }
    }

    #[test]
    fn code_anchor_folding_requires_strong_anchor() {
        let now: Timestamp = "2026-12-20T01:00:00Z".parse().unwrap();
        let rows = vec![
            row(1, "FAIL", "a1", "builder-1", "parser.rs:42 panics with ValueError", None),
            row(2, "FAIL", "a2", "builder-2", "hit ValueError at parser.rs:42 on empty input", None),
            // Bare test names alone must NOT fold.
            row(3, "FAIL", "a1", "builder-1", "test_alpha fails on timeout", None),
            row(4, "FAIL", "a2", "builder-2", "test_alpha fails on schema check", None),
        ];
        let snap = build_snapshot("task:1", &rows, now);
        assert_eq!(snap.findings.len(), 3);
        assert_eq!(snap.findings[0].count, 2);
        assert_eq!(snap.findings[0].authors, vec!["builder-1", "builder-2"]);
        assert_eq!(snap.findings[1].count, 1);
        assert_eq!(snap.findings[2].count, 1);
    }

    #[test]
    fn patch_replacement_and_fail_invalidation() {
        let now: Timestamp = "2026-12-20T01:00:00Z".parse().unwrap();
        let rows = vec![
            row(
                1,
                "PATCH_SUMMARY",
                "a1",
                "builder-1",
                "change=v1 | evidence=cargo test passed",
                Some("wl-1"),
            ),
            row(2, "FAIL", "a1", "builder-1", "edge case still panics", Some("wl-1")),
        ];
        let snap = build_snapshot("task:1", &rows, now);
        assert_eq!(snap.patches.len(), 1);
        assert!(snap.patches[0].verified_checkpoint);
        assert!(snap.patches[0].invalidated_by_fail);
        assert_eq!(snap.patches[0].local_failures, 1);
    }
}
