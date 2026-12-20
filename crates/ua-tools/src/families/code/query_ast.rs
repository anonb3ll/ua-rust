//! `fs_query_ast`: structural source queries with tree-sitter.
//!
//! Parsing is in-process and never executes repository code. The walker and
//! sandbox checks are shared with `fs_index_symbols` so the two tools cannot
//! drift on which files they may read.

use std::ops::ControlFlow;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use tree_sitter::{Parser, Query, QueryCursor, QueryCursorOptions, StreamingIterator};
use ua_core::UaResult;
use ua_core::safety::{readable_entry, resolve_in_root};

use super::index::{
    INDEX_FILE_MAX_BYTES, INDEX_MAX_FILES, dot, rel_slash, source_files, target_kind, workspace_key,
};
use super::lang::{Lang, SUPPORTED_LANGUAGES};
use crate::families::workspace::beneath::{self, Kind};
use crate::families::workspace::{ReadRefusal, Sandbox, read_regular, sandbox_default_only};
use crate::registry::{Registry, ToolCtx, blocking, tool};

/// Longest query source accepted, in bytes.
const AST_QUERY_MAX_BYTES: usize = 8 * 1024;
/// Default and maximum number of captures returned by one call.
const AST_QUERY_DEFAULT_LIMIT: usize = 100;
const AST_QUERY_MAX_LIMIT: usize = 500;
/// Longest text snippet returned per capture, in characters.
const AST_MATCH_TEXT_MAX: usize = 400;
/// Wall-clock budget for one query over a workspace, in milliseconds.
const AST_QUERY_BUDGET_MS: u64 = 5_000;
/// Maximum filesystem entries walked (including non-matching or oversized
/// files) before stopping with `truncated: true`.
const AST_QUERY_MAX_WALKED_ENTRIES: usize = 50_000;
/// In-progress match limit for one file; reaching it marks the answer truncated.
const AST_QUERY_MATCH_LIMIT: u32 = 2_048;

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AstQueryArgs {
    /// Language to parse: go, javascript, python, rust, tsx or typescript.
    pub language: String,
    /// Tree-sitter S-expression query. It must name at least one capture, such
    /// as `@name`, for example `(function_item name: (identifier) @name)`.
    pub query: String,
    /// Workspace-relative directory or file to search (default ".").
    #[serde(default = "dot")]
    pub path: String,
    /// Maximum captures to return (1-500, default 100).
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn default_limit() -> usize {
    AST_QUERY_DEFAULT_LIMIT
}

fn truncate_text(s: &str) -> (String, bool) {
    if s.chars().count() <= AST_MATCH_TEXT_MAX {
        return (s.to_string(), false);
    }
    let mut out: String = s.chars().take(AST_MATCH_TEXT_MAX).collect();
    out.push('…');
    (out, true)
}

/// 1-based character column for `byte`, given tree-sitter's 0-based byte
/// column as a fallback when the line cannot be sliced as UTF-8.
fn char_column(text: &str, byte: usize, byte_column: usize) -> usize {
    let line_start = byte.saturating_sub(byte_column);
    text.get(line_start..byte).map(|s| s.chars().count() + 1).unwrap_or(byte_column + 1)
}

fn run_query(sb: &Sandbox, lang: Lang, path: &str, query_src: &str, limit: usize) -> UaResult<Value> {
    run_query_with_bounds(
        sb,
        lang,
        path,
        query_src,
        limit,
        Duration::from_millis(AST_QUERY_BUDGET_MS),
        AST_QUERY_MAX_WALKED_ENTRIES,
    )
}

fn run_query_with_bounds(
    sb: &Sandbox,
    lang: Lang,
    path: &str,
    query_src: &str,
    limit: usize,
    budget: Duration,
    max_walked_entries: usize,
) -> UaResult<Value> {
    let query_src = query_src.trim();
    if query_src.is_empty() {
        return Err(ua_core::UaError::invalid("query must not be empty"));
    }
    if query_src.len() > AST_QUERY_MAX_BYTES {
        return Err(ua_core::UaError::invalid(format!(
            "query is too long ({} bytes; maximum {AST_QUERY_MAX_BYTES})",
            query_src.len()
        )));
    }
    let grammar = lang.grammar();
    let query = Query::new(&grammar, query_src)
        .map_err(|e| ua_core::UaError::invalid(format!("invalid tree-sitter query: {e}")))?;
    if query.capture_names().is_empty() {
        return Err(ua_core::UaError::invalid("query must name at least one capture, for example @name"));
    }

    let roots = std::slice::from_ref(&sb.root);
    let target = resolve_in_root(path, roots, false)?;
    let kind = target_kind(sb, &target, path)?;
    let prefix = rel_slash(&sb.root, &target);
    if kind != Kind::File && kind != Kind::Dir {
        return Err(ua_core::UaError::not_found(format!(
            "target path {path:?} is not a regular file or directory"
        )));
    }
    if kind == Kind::File && Lang::from_path(&target) != Some(lang) {
        return Err(ua_core::UaError::invalid(format!("path {path:?} is not a {} file", lang.name())));
    }

    let shown_path = if prefix.is_empty() { ".".to_string() } else { prefix.clone() };
    let deadline = Instant::now() + budget;
    let candidates: Box<dyn Iterator<Item = PathBuf>> = if kind == Kind::File {
        Box::new(std::iter::once(target.clone()))
    } else {
        Box::new(source_files(&target).map(ignore::DirEntry::into_path))
    };

    let mut parser = Parser::new();
    parser
        .set_language(&grammar)
        .map_err(|e| ua_core::UaError::internal(format!("failed to load language grammar: {e}")))?;
    let mut cursor = QueryCursor::new();
    cursor.set_match_limit(AST_QUERY_MATCH_LIMIT);

    let mut results: Vec<Value> = Vec::new();
    let mut files_scanned = 0usize;
    let mut files_parsed = 0usize;
    let mut parse_failed = 0usize;
    let mut parse_failed_files: Vec<String> = Vec::new();
    let mut parse_errors = 0usize;
    let mut parse_error_files: Vec<String> = Vec::new();
    let mut skipped_large = 0usize;
    let mut truncated = false;
    let mut budget_exhausted = false;
    let mut match_limit_exceeded = false;

    'files: for (entries_walked, p) in candidates.enumerate() {
        if Instant::now() >= deadline {
            budget_exhausted = true;
            truncated = true;
            break;
        }
        if entries_walked >= max_walked_entries {
            truncated = true;
            break;
        }
        if Lang::from_path(&p) != Some(lang) {
            continue;
        }
        if files_scanned >= INDEX_MAX_FILES {
            truncated = true;
            break;
        }
        let Some((real, root)) = readable_entry(&p, roots) else {
            continue;
        };
        let Ok(meta) = beneath::stat(&root, &real) else {
            continue;
        };
        if meta.kind != Kind::File {
            continue;
        }
        if meta.len > INDEX_FILE_MAX_BYTES {
            skipped_large += 1;
            continue;
        }
        let bytes = match read_regular(&root, &real, INDEX_FILE_MAX_BYTES) {
            Ok(bytes) => bytes,
            Err(ReadRefusal::TooLarge(_)) => {
                skipped_large += 1;
                continue;
            }
            Err(_) => continue,
        };
        files_scanned += 1;
        let text = String::from_utf8_lossy(&bytes);
        let rel = rel_slash(&sb.root, &p);
        let Some(tree) = parser.parse(text.as_bytes(), None) else {
            parse_failed += 1;
            if parse_failed_files.len() < 20 {
                parse_failed_files.push(rel);
            }
            continue;
        };
        if tree.root_node().has_error() {
            parse_errors += 1;
            if parse_error_files.len() < 20 {
                parse_error_files.push(rel.clone());
            }
        }
        files_parsed += 1;

        let mut ticks = 0u32;
        let mut timed_out_in_file = false;
        let mut progress = |_: &tree_sitter::QueryCursorState| {
            ticks = ticks.wrapping_add(1);
            if ticks.is_multiple_of(256) && Instant::now() >= deadline {
                timed_out_in_file = true;
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        };
        let options = QueryCursorOptions::new().progress_callback(&mut progress);
        {
            let mut matches = cursor.matches_with_options(&query, tree.root_node(), text.as_bytes(), options);
            while let Some(m) = matches.next() {
                for capture in m.captures() {
                    if results.len() >= limit {
                        truncated = true;
                        break 'files;
                    }
                    let node = capture.node;
                    let name = query.capture_names().get(capture.index as usize).copied().unwrap_or("?");
                    let start = node.start_position();
                    let end = node.end_position();
                    let line_no = start.row + 1;
                    let end_line_no = end.row + 1;
                    let column = char_column(&text, node.start_byte(), start.column);
                    let end_column = char_column(&text, node.end_byte(), end.column);
                    let raw = node.utf8_text(text.as_bytes()).unwrap_or("");
                    let (snippet, snippet_truncated) = truncate_text(raw);
                    results.push(json!({
                        "file_path": rel,
                        "language": lang.name(),
                        "capture": name,
                        "node_kind": node.kind(),
                        "line_no": line_no,
                        "column": column,
                        "end_line_no": end_line_no,
                        "end_column": end_column,
                        "start_byte": node.start_byte(),
                        "end_byte": node.end_byte(),
                        "text": snippet,
                        "text_truncated": snippet_truncated,
                    }));
                }
            }
        }
        if timed_out_in_file {
            budget_exhausted = true;
            truncated = true;
            break 'files;
        }
        if cursor.did_exceed_match_limit() {
            match_limit_exceeded = true;
            truncated = true;
            break;
        }
    }

    let mut out = json!({
        "workspace": workspace_key(sb),
        "path": shown_path,
        "language": lang.name(),
        "files_scanned": files_scanned,
        "files_parsed": files_parsed,
        "parse_failed": parse_failed,
        "parse_failed_files": parse_failed_files,
        "parse_errors": parse_errors,
        "parse_error_files": parse_error_files,
        "skipped_large_files": skipped_large,
        "degraded": parse_failed > 0 || parse_errors > 0,
        "truncated": truncated,
        "budget_exhausted": budget_exhausted,
        "match_limit_exceeded": match_limit_exceeded,
        "limit": limit,
        "matches": results,
    });
    if parse_failed > 0 || parse_errors > 0 {
        let mut parts = Vec::new();
        if parse_failed > 0 {
            parts.push(format!("{parse_failed} file(s) could not be parsed"));
        }
        if parse_errors > 0 {
            parts.push(format!("{parse_errors} file(s) parsed with syntax errors (partial results)"));
        }
        out["warning"] = json!(format!("{}; results are incomplete for those files.", parts.join("; ")));
    }
    Ok(out)
}

async fn query(ctx: ToolCtx, a: AstQueryArgs) -> UaResult<Value> {
    let lang = Lang::from_name(&a.language).ok_or_else(|| {
        ua_core::UaError::invalid(format!(
            "unsupported language {:?}; supported: {}",
            a.language,
            SUPPORTED_LANGUAGES.join(", ")
        ))
    })?;
    let limit = a.limit.clamp(1, AST_QUERY_MAX_LIMIT);
    let sb = sandbox_default_only(&ctx)?;
    let AstQueryArgs { query, path, .. } = a;
    blocking(move || run_query(&sb, lang, &path, &query, limit)).await
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "fs_query_ast",
            "Run a tree-sitter S-expression query over source files of one language under a workspace \
             path. Parsing is in-process and executes no project code. The query must name at least \
             one capture (for example `@name`). Returns matches with file_path, language, capture, \
             node_kind, line_no, column, end_line_no, end_column, start_byte, end_byte, text (at most \
             400 characters) and text_truncated. Lines and columns are 1-based; column counts \
             characters. Languages: go, javascript, python, rust, tsx, \
             typescript (short aliases accepted). Skips VCS, dependency, hook and build directories, \
             gitignored paths and files over 1 MB. limit defaults to 100 and is capped at 500. \
             Returns {workspace, path, language, files_scanned, files_parsed, parse_failed, \
             parse_failed_files, parse_errors, parse_error_files, skipped_large_files, degraded, \
             truncated, budget_exhausted, match_limit_exceeded, limit, matches, [warning]}.",
            |ctx: ToolCtx, a: AstQueryArgs| async move { query(ctx, a).await },
        )
        .family("code")
        .read_only(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_sandbox(dir: &tempfile::TempDir) -> Sandbox {
        let root = std::fs::canonicalize(dir.path()).unwrap();
        Sandbox { root, read_roots: Vec::new() }
    }

    #[test]
    fn walked_entry_cap_stops_non_matching_file_walks() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..10 {
            std::fs::write(dir.path().join(format!("note_{i}.txt")), "plain text").unwrap();
        }
        let sb = test_sandbox(&dir);
        let out = run_query_with_bounds(
            &sb,
            Lang::Rust,
            ".",
            "(function_item name: (identifier) @name)",
            100,
            Duration::from_secs(5),
            4,
        )
        .unwrap();
        assert_eq!(out["files_scanned"], 0, "{out}");
        assert_eq!(out["truncated"], true, "{out}");
        assert_eq!(out["budget_exhausted"], false, "{out}");
    }

    #[test]
    fn deadline_stops_non_matching_file_walks() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..5 {
            std::fs::write(dir.path().join(format!("note_{i}.txt")), "plain text").unwrap();
        }
        let sb = test_sandbox(&dir);
        let out = run_query_with_bounds(
            &sb,
            Lang::Rust,
            ".",
            "(function_item name: (identifier) @name)",
            100,
            Duration::ZERO,
            100,
        )
        .unwrap();
        assert_eq!(out["files_scanned"], 0, "{out}");
        assert_eq!(out["truncated"], true, "{out}");
        assert_eq!(out["budget_exhausted"], true, "{out}");
    }
}
