//! `fs_index_symbols`, `fs_list_symbols`, `fs_search_symbols`, `fs_repo_map`,
//! `fs_index_status`, `fs_reference_candidates`.
//! The structural query tool `fs_query_ast` lives in `query_ast`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use rusqlite::Connection;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ua_core::safety::{DEPENDENCY_DIRS, HOOK_DIRS, readable_entry, resolve_in_root};
use ua_core::{UaError, UaResult};
use ua_store::code_calls::{CallFile, current_files, replace_files};
use ua_store::code_symbols::{
    FileRow, IndexedContent, IndexedFile, ReferenceRow, ReplaceSymbolsParams, SymbolRow,
    index_status as store_index_status, indexed_content, load_file_records, load_known_code_files,
    reference_candidates as store_reference_candidates, reference_counts, replace_scoped,
};
use ua_store::{EventInput, ledger};

use super::calls::EXTRACTOR_VERSION;
use super::compact::{
    OutputFormat, PageArgs, RowSchema, apply_paging, index_state_fingerprint, parse_state_fingerprint,
    query_fingerprint,
};
use super::lang::{
    Lang, ParseFailure, SUPPORTED_LANGUAGES, function_keyword, module_prefix, parse_indexed,
    parse_with_calls, qualified_symbol_name,
};
use crate::families::workspace::beneath::{self, Kind};
use crate::families::workspace::{ReadRefusal, Sandbox, read_regular, sandbox_default_only};
use crate::policy;
use crate::registry::{Registry, ToolCtx, blocking, tool};

/// Directories never indexed, besides hook and dependency trees.
const SKIP_DIRS: &[&str] = &[
    "__pycache__",
    ".tox",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    "dist",
    "build",
    ".next",
    ".worktrees",
];
/// Source files larger than this are skipped.
pub(super) const INDEX_FILE_MAX_BYTES: u64 = 1024 * 1024;
/// Upper bound on files one index run parses.
pub(super) const INDEX_MAX_FILES: usize = 20_000;
const SEARCH_LIMIT: i64 = 100;
/// Evidence tier of a row matched by name in a syntax tree. Resolved tiers
/// (`scoped` in `call_graph`, `compiler`) are named in
/// docs/code-intelligence.md.
const EVIDENCE_SYNTACTIC: &str = "syntactic";
const SEMANTIC_NOTE: &str = "semantic symbol search is not available in this build (no symbol embeddings); \
                             these results are a lexical name match";

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IndexArgs {
    /// Directory (or one file) to index, relative to the workspace root (default ".").
    #[serde(default = "dot")]
    pub path: String,
    /// Override the sync fail-safe guard if re-indexing would remove more than
    /// `sync_guard.min_removed` (default 10) AND more than `sync_guard.max_share`
    /// (default 75%) of currently indexed symbols under this path. Overrides are
    /// recorded on the organization's ledger (`agent.sync.failsafe_overridden`).
    #[serde(default)]
    pub force: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListArgs {
    /// Source file, relative to the workspace root.
    pub file_path: String,
    /// Token budget for the whole serialized answer (~4 chars/token); trims
    /// whole rows and returns `next_cursor` when more remain.
    #[serde(default)]
    pub max_tokens: Option<i64>,
    /// Opaque continuation cursor returned by a previous budgeted call.
    #[serde(default)]
    pub cursor: Option<String>,
    /// Output representation: `json` (default) or `compact` (tab-separated text).
    #[serde(default)]
    pub format: Option<OutputFormat>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchArgs {
    /// Substring of the symbol name (case-insensitive).
    pub query: String,
    /// Ask for a semantic match. This build answers with a name match and says so.
    #[serde(default)]
    pub semantic: bool,
    /// Token budget for the whole serialized answer (~4 chars/token); trims
    /// whole rows and returns `next_cursor` when more remain.
    #[serde(default)]
    pub max_tokens: Option<i64>,
    /// Opaque continuation cursor returned by a previous budgeted call.
    #[serde(default)]
    pub cursor: Option<String>,
    /// Output representation: `json` (default) or `compact` (tab-separated text).
    #[serde(default)]
    pub format: Option<OutputFormat>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RepoMapArgs {
    /// Workspace-relative directory or file to map (default ".").
    #[serde(default = "dot")]
    pub path: String,
    /// Target size of the map in tokens (about 4 characters each), default 1000.
    #[serde(default = "default_budget")]
    pub token_budget: i64,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StatusArgs {
    /// Directory or file whose indexed records to report (default ".").
    #[serde(default = "dot")]
    pub path: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReferenceArgs {
    /// Symbol short name to look up in the reference candidate map.
    pub symbol: String,
    /// Directory or file to search (default ".").
    #[serde(default = "dot")]
    pub path: String,
    /// Token budget for the whole serialized answer (~4 chars/token); trims
    /// whole rows and returns `next_cursor` when more remain.
    #[serde(default)]
    pub max_tokens: Option<i64>,
    /// Opaque continuation cursor returned by a previous budgeted call.
    #[serde(default)]
    pub cursor: Option<String>,
    /// Output representation: `json` (default) or `compact` (tab-separated text).
    #[serde(default)]
    pub format: Option<OutputFormat>,
}

pub(super) fn dot() -> String {
    ".".into()
}

fn default_budget() -> i64 {
    1000
}

/// The key symbols are stored under: the canonical workspace root.
pub(super) fn workspace_key(sb: &Sandbox) -> String {
    sb.root.to_string_lossy().into_owned()
}

/// `p` relative to the workspace root with `/` separators ("" for the root).
pub(super) fn rel_slash(root: &Path, p: &Path) -> String {
    let rel = p.strip_prefix(root).unwrap_or(p);
    rel.components().map(|c| c.as_os_str().to_string_lossy()).collect::<Vec<_>>().join("/")
}

fn skip_dir(name: &str) -> bool {
    let lower = name.to_lowercase();
    HOOK_DIRS.contains(&lower.as_str())
        || DEPENDENCY_DIRS.contains(&lower.as_str())
        || SKIP_DIRS.contains(&lower.as_str())
}

struct Scan {
    prefix: String,
    files: Vec<IndexedFile>,
    unchanged: usize,
    removed: Vec<String>,
    calls: Vec<CallFile>,
    failures: BTreeMap<&'static str, usize>,
    failed_files: Vec<String>,
    skipped_large: usize,
    truncated: bool,
}

pub(super) fn source_files(dir: &Path) -> impl Iterator<Item = ignore::DirEntry> {
    ignore::WalkBuilder::new(dir)
        .hidden(false)
        .follow_links(false)
        .require_git(false)
        .git_global(false)
        .sort_by_file_name(|a, b| a.cmp(b))
        .filter_entry(|e| {
            e.depth() == 0
                || !e.file_type().is_some_and(|t| t.is_dir())
                || !skip_dir(&e.file_name().to_string_lossy())
        })
        .build()
        .flatten()
        .filter(|e| e.file_type().is_some_and(|t| t.is_file()))
}

fn scan(
    sb: &Sandbox,
    path: &str,
    force: bool,
    records: &HashMap<String, ua_store::code_symbols::StoredFile>,
    known: &HashSet<String>,
    with_calls: &HashMap<String, String>,
    recorded_at: &str,
) -> UaResult<Scan> {
    let roots = std::slice::from_ref(&sb.root);
    let target = resolve_in_root(path, roots, false)?;
    // Checked beneath the root, without following a link swapped in since.
    let kind = target_kind(sb, &target, path)?;
    let prefix = rel_slash(&sb.root, &target);
    let mut scan = Scan {
        prefix,
        files: Vec::new(),
        unchanged: 0,
        removed: Vec::new(),
        calls: Vec::new(),
        failures: BTreeMap::new(),
        failed_files: Vec::new(),
        skipped_large: 0,
        truncated: false,
    };
    let candidates: Box<dyn Iterator<Item = PathBuf>> = if kind == Kind::File {
        Box::new(std::iter::once(target.clone()))
    } else {
        Box::new(source_files(&target).map(ignore::DirEntry::into_path))
    };
    let mut considered = 0usize;
    let mut seen: HashSet<String> = HashSet::new();
    for p in candidates {
        let Some(lang) = Lang::from_path(&p) else { continue };
        let Some((real, root)) = readable_entry(&p, roots) else { continue };
        // Stat and read beneath the root: a link or FIFO swapped in after
        // the check is refused, never followed or blocked on.
        let Ok(meta) = beneath::stat(&root, &real) else { continue };
        if meta.kind != Kind::File {
            continue;
        }
        if meta.len > INDEX_FILE_MAX_BYTES {
            scan.skipped_large += 1;
            continue;
        }
        if considered >= INDEX_MAX_FILES {
            scan.truncated = true;
            break;
        }
        considered += 1;
        let bytes = match read_regular(&root, &real, INDEX_FILE_MAX_BYTES) {
            Ok(bytes) => bytes,
            Err(ReadRefusal::TooLarge(_)) => {
                scan.skipped_large += 1;
                continue;
            }
            Err(_) => continue,
        };
        let rel = rel_slash(&sb.root, &p);
        let sha256 = hex::encode(Sha256::digest(&bytes));
        if !force
            && let Some(rec) = records.get(&rel)
            && rec.language == lang.name()
            && rec.size == meta.len as i64
            && rec.content_sha256 == sha256
            && with_calls.get(&rel) == Some(&sha256)
        {
            scan.unchanged += 1;
            seen.insert(rel);
            continue;
        }
        let text = String::from_utf8_lossy(&bytes);
        let (parsed, calls) = match parse_with_calls(lang, &rel, &text) {
            Ok(parsed) => parsed,
            Err(f) => {
                // Keep the file in `seen`: a parse failure must not look like a
                // deletion and wipe its last successfully indexed rows (or trip
                // the sync failsafe when a large file is mid-edit).
                seen.insert(rel.clone());
                *scan.failures.entry(f.code()).or_default() += 1;
                if scan.failed_files.len() < 20 {
                    scan.failed_files.push(rel);
                }
                continue;
            }
        };
        let prefix = module_prefix(lang, &rel, &text);
        let symbols: Vec<SymbolRow> = parsed
            .symbols
            .into_iter()
            .map(|s| {
                let qualified_name = qualified_symbol_name(prefix.as_deref(), &s);
                SymbolRow {
                    file_path: rel.clone(),
                    language: lang.name().to_string(),
                    symbol_name: s.name,
                    qualified_name,
                    symbol_type: s.sym_type.to_string(),
                    symbol_kind: s.kind.to_string(),
                    parent_name: s.parent,
                    signature: s.signature,
                    docstring: s.docstring,
                    line_no: s.line_no as i64,
                }
            })
            .collect();
        let references: Vec<ReferenceRow> = parsed
            .references
            .into_iter()
            .map(|r| ReferenceRow {
                file_path: rel.clone(),
                language: lang.name().to_string(),
                symbol_name: r.name,
                occurrence: r.occurrence.to_string(),
                line_no: r.line_no as i64,
                column_no: r.column as i64,
            })
            .collect();
        scan.calls.push(CallFile {
            file_path: rel.clone(),
            language: lang.name().to_string(),
            content_sha256: sha256.clone(),
            extractor_version: EXTRACTOR_VERSION,
            truncated: calls.truncated,
            sites: calls.sites,
            imports: calls.imports,
        });
        let file = FileRow {
            file_path: rel.clone(),
            language: lang.name().to_string(),
            size: meta.len as i64,
            mtime_ns: meta.mtime_ns,
            content_sha256: sha256,
            symbols_count: symbols.len(),
            references_count: references.len(),
            refs_truncated: parsed.references_truncated,
            indexed_at: recorded_at.to_string(),
        };
        seen.insert(rel);
        scan.files.push(IndexedFile { file, symbols, references });
    }
    if !scan.truncated {
        let mut removed: Vec<String> = known.iter().filter(|p| !seen.contains(*p)).cloned().collect();
        removed.sort();
        scan.removed = removed;
    }
    Ok(scan)
}

fn degraded_detail(failures: &BTreeMap<&'static str, usize>, sample: &[String]) -> Value {
    let affected: usize = failures.values().sum();
    let primary = if failures.contains_key(ParseFailure::GrammarUnavailable.code()) {
        "grammar_unavailable"
    } else {
        "parse_failed"
    };
    json!({
        "mode": "degraded",
        "reason": primary,
        "files_affected": affected,
        "reason_counts": failures,
        "sample_files": sample,
        "warning": format!(
            "{affected} file(s) could not be parsed ({primary}); their symbols are missing. \
             Treat a missing symbol there as unknown, not absent."
        ),
    })
}

pub(super) async fn index(ctx: &ToolCtx, path: String, force: bool) -> UaResult<Value> {
    let sb = sandbox_default_only(ctx)?;
    let thresholds = policy::loaded_sync_guard(ctx.hub.cfg())?;
    let ws = workspace_key(&sb);
    let target = resolve_in_root(&path, std::slice::from_ref(&sb.root), false)?;
    target_kind(&sb, &target, &path)?;
    let prefix = rel_slash(&sb.root, &target);
    let org = ctx.caller.org_id.clone();
    let (ws_load, prefix_load, org_load) = (ws.clone(), prefix.clone(), org.clone());
    let (records, known, with_calls) = ctx
        .hub
        .db()
        .read_async(move |c| {
            let records = load_file_records(c, &org_load, &ws_load, &prefix_load)?;
            let known = load_known_code_files(c, &org_load, &ws_load, &prefix_load)?;
            let with_calls = current_files(c, &org_load, &ws_load, &prefix_load, EXTRACTOR_VERSION)?;
            Ok((records, known, with_calls))
        })
        .await?;
    let recorded_at = ctx.hub.cfg().clock.now();
    let (sb2, path2, recorded_at_scan) = (sb.clone(), path.clone(), recorded_at.clone());
    let mut scan =
        blocking(move || scan(&sb2, &path2, force, &records, &known, &with_calls, &recorded_at_scan)).await?;

    let count =
        |t: &str| scan.files.iter().flat_map(|f| f.symbols.iter()).filter(|s| s.symbol_type == t).count();
    let (classes, functions, methods) = (count("class"), count("function"), count("method"));
    let mut languages: BTreeMap<String, usize> = BTreeMap::new();
    for f in &scan.files {
        *languages.entry(f.file.language.clone()).or_default() += 1;
    }
    let files_indexed = scan.files.len();
    let symbols_indexed: usize = scan.files.iter().map(|f| f.symbols.len()).sum();
    let files_unchanged = scan.unchanged;
    let shown_path = if scan.prefix.is_empty() { ".".to_string() } else { scan.prefix.clone() };

    let event = json!({
        "path": shown_path,
        "files_indexed": files_indexed,
        "symbols_indexed": symbols_indexed,
    });
    let by_actor = ctx.caller.label.clone();
    let by_event = ctx.caller.label.clone();
    let recorded_at2 = recorded_at.clone();
    let (ws2, prefix_prefix, shown2) = (ws.clone(), scan.prefix.clone(), shown_path.clone());
    let files = std::mem::take(&mut scan.files);
    let removed = std::mem::take(&mut scan.removed);
    let calls = std::mem::take(&mut scan.calls);
    let (outcome, calls_written) = ctx
        .hub
        .db()
        .write_async(move |tx| {
            let outcome = replace_scoped(
                tx,
                &ReplaceSymbolsParams {
                    org_id: &org,
                    workspace: &ws2,
                    prefix: &prefix_prefix,
                    shown_path: &shown2,
                    force,
                    actor: &by_actor,
                    recorded_at: &recorded_at2,
                    thresholds,
                },
                &files,
                &removed,
            )?;
            let calls_written = replace_files(tx, &org, &ws2, &calls, &removed)?;
            // ORG-EVENT-DEFAULT: the rows are the caller's organization's. The
            // event names DEFAULT_ORG, which is that organization for every
            // caller until memberships exist (the org_guard test holds every
            // event there). It must name the rows' organization in the same
            // change that lets a second organization have callers.
            ledger::append(
                tx,
                EventInput::new(ua_core::DEFAULT_ORG, "agent.code.indexed", event).by(by_event),
            )?;
            Ok((outcome, calls_written))
        })
        .await?;

    let mut out = json!({
        "workspace": ws,
        "path": shown_path,
        "files_indexed": outcome.files_written,
        "symbols_indexed": outcome.written,
        "references_indexed": outcome.references_written,
        "calls_indexed": calls_written,
        "files_unchanged": files_unchanged,
        "files_removed": outcome.files_removed,
        "classes": classes,
        "functions": functions,
        "methods": methods,
        "languages": languages,
        "skipped_large_files": scan.skipped_large,
        "truncated": scan.truncated,
        "grammars": "statically linked: go, javascript (jsx), python, rust, typescript, tsx",
        "degraded": !scan.failures.is_empty(),
    });
    if let Some(ulid) = outcome.decision.override_event_ulid() {
        out["failsafe_overridden"] = json!(true);
        out["override_event_ulid"] = json!(ulid);
    }
    if !scan.failures.is_empty() {
        let detail = degraded_detail(&scan.failures, &scan.failed_files);
        out["warning"] = detail["warning"].clone();
        out["degraded_detail"] = detail;
    }
    Ok(out)
}

fn row_json(r: &rusqlite::Row<'_>, with_file: bool) -> rusqlite::Result<Value> {
    let mut v = json!({
        "name": r.get::<_, String>("symbol_name")?,
        "qualified_name": r.get::<_, String>("qualified_name")?,
        "type": r.get::<_, String>("symbol_type")?,
        "kind": r.get::<_, String>("symbol_kind")?,
        "parent": r.get::<_, Option<String>>("parent_name")?,
        "signature": r.get::<_, String>("signature")?,
        "docstring": r.get::<_, String>("docstring")?,
        "line_no": r.get::<_, i64>("line_no")?,
    });
    if with_file {
        v["file_path"] = json!(r.get::<_, String>("file_path")?);
        v["language"] = json!(r.get::<_, String>("language")?);
    }
    Ok(v)
}

/// The kind of a resolved target, stat-ed beneath the workspace root
/// without following a symlink: a link found there (swapped in after the
/// check, or dangling) is refused, a missing path is `not_found`.
pub(super) fn target_kind(sb: &Sandbox, target: &Path, shown: &str) -> UaResult<Kind> {
    match beneath::stat(&sb.root, target) {
        Ok(e) if e.kind == Kind::Symlink => Err(beneath::symlink_refused(shown)),
        Ok(e) => Ok(e.kind),
        Err(e) if beneath::is_symlink_refusal(&e) => Err(beneath::to_ua(e, shown)),
        Err(_) => Err(UaError::not_found(format!("target path {shown:?} does not exist"))),
    }
}

fn list_symbols(
    conn: &Connection,
    org: &str,
    sb: &Sandbox,
    file_path: &str,
    page: &PageArgs,
) -> UaResult<Value> {
    page.validate()?;
    let p = resolve_in_root(file_path, std::slice::from_ref(&sb.root), false)?;
    if target_kind(sb, &p, file_path)? != Kind::File {
        return Err(UaError::not_found(format!("file {file_path:?} does not exist")));
    }
    let ws = workspace_key(sb);
    let rel = rel_slash(&sb.root, &p);
    let need_cursor_state = page.max_tokens.is_some() || page.cursor.is_some();
    // One read snapshot over the rows and the cursor's index fingerprint so a
    // concurrent re-index cannot mix old rows with a new cursor.
    let _snapshot =
        if need_cursor_state && conn.is_autocommit() { Some(conn.unchecked_transaction()?) } else { None };
    let mut stmt = conn.prepare(
        "SELECT * FROM code_symbols WHERE org_id = ?1 AND workspace = ?2 AND file_path = ?3 \
         ORDER BY line_no, id",
    )?;
    let rows: Vec<Value> = stmt
        .query_map([org.to_string(), ws.clone(), rel.clone()], |r| row_json(r, false))?
        .collect::<Result<_, _>>()?;
    if !rows.is_empty() {
        let body = json!({ "symbols": rows, "degraded": false, "source": "index" });
        if !page.is_active() {
            return Ok(body);
        }
        let q_hash = query_fingerprint(&json!({ "file_path": rel }));
        let i_hash = if need_cursor_state {
            index_state_fingerprint(conn, org, &ws, &rel, None)?
        } else {
            String::new()
        };
        return apply_paging(
            body,
            "symbols",
            RowSchema::ListSymbols,
            "fs_list_symbols",
            &q_hash,
            &i_hash,
            page,
        );
    }
    // Not indexed yet: parse on the fly.
    let Some(lang) = Lang::from_path(&p) else {
        let body = json!({
            "symbols": [],
            "degraded": false,
            "source": "parse",
            "note": format!("no grammar for this file type; supported: {}", SUPPORTED_LANGUAGES.join(", ")),
        });
        if !page.is_active() {
            return Ok(body);
        }
        let q_hash = query_fingerprint(&json!({ "file_path": rel }));
        let i_hash = if need_cursor_state {
            let status = store_index_status(conn, org, &ws, &rel)?;
            parse_state_fingerprint(status.latest_indexed_at.as_deref(), &[])
        } else {
            String::new()
        };
        return apply_paging(
            body,
            "symbols",
            RowSchema::ListSymbols,
            "fs_list_symbols",
            &q_hash,
            &i_hash,
            page,
        );
    };
    // Read beneath the root from the opened descriptor: a link swapped in is
    // refused and a FIFO swapped in is not blocked on (this runs while a
    // database read connection is held).
    let bytes = read_regular(&sb.root, &p, INDEX_FILE_MAX_BYTES).map_err(|e| match e {
        ReadRefusal::TooLarge(_) => {
            UaError::invalid(format!("file is larger than {INDEX_FILE_MAX_BYTES} bytes"))
        }
        ReadRefusal::Directory | ReadRefusal::NotRegular => {
            UaError::invalid(format!("{file_path} is not a regular file"))
        }
        ReadRefusal::Io(e) if beneath::is_symlink_refusal(&e) => beneath::to_ua(e, file_path),
        ReadRefusal::Io(e) => UaError::invalid(format!("cannot read {file_path}: {e}")),
    })?;
    let text = String::from_utf8_lossy(&bytes);
    let body = match parse_indexed(lang, &text) {
        Ok(parsed) => {
            let prefix = module_prefix(lang, &rel, &text);
            let symbols: Vec<Value> = parsed
                .symbols
                .iter()
                .map(|s| {
                    json!({
                        "name": s.name,
                        "qualified_name": qualified_symbol_name(prefix.as_deref(), s),
                        "type": s.sym_type,
                        "kind": s.kind,
                        "parent": s.parent,
                        "signature": s.signature,
                        "docstring": s.docstring,
                        "line_no": s.line_no,
                    })
                })
                .collect();
            json!({ "symbols": symbols, "degraded": false, "source": "parse" })
        }
        Err(f) => {
            let mut failures = BTreeMap::new();
            failures.insert(f.code(), 1);
            let detail = degraded_detail(&failures, std::slice::from_ref(&rel));
            json!({
                "symbols": [],
                "degraded": true,
                "source": "parse",
                "warning": detail["warning"].clone(),
                "degraded_detail": detail,
            })
        }
    };
    if !page.is_active() {
        return Ok(body);
    }
    let q_hash = query_fingerprint(&json!({ "file_path": rel }));
    let i_hash = if need_cursor_state {
        let status = store_index_status(conn, org, &ws, &rel)?;
        parse_state_fingerprint(status.latest_indexed_at.as_deref(), &bytes)
    } else {
        String::new()
    };
    apply_paging(body, "symbols", RowSchema::ListSymbols, "fs_list_symbols", &q_hash, &i_hash, page)
}

fn like_escape(q: &str) -> String {
    let mut s = String::with_capacity(q.len() + 2);
    s.push('%');
    for c in q.chars() {
        if matches!(c, '%' | '_' | '\\') {
            s.push('\\');
        }
        s.push(c);
    }
    s.push('%');
    s
}

fn search_symbols(
    conn: &Connection,
    org: &str,
    ws: &str,
    query: &str,
    semantic: bool,
    page: &PageArgs,
) -> UaResult<Value> {
    page.validate()?;
    let need_cursor_state = page.max_tokens.is_some() || page.cursor.is_some();
    // One read snapshot over the rows and the cursor's index fingerprint so a
    // concurrent re-index cannot mix old rows with a new cursor.
    let _snapshot =
        if need_cursor_state && conn.is_autocommit() { Some(conn.unchecked_transaction()?) } else { None };
    let q = query.trim();
    let mut stmt = conn.prepare(
        "SELECT * FROM code_symbols WHERE org_id = ?1 AND workspace = ?2 \
         AND (symbol_name LIKE ?3 ESCAPE '\\' OR qualified_name LIKE ?3 ESCAPE '\\') \
         ORDER BY (lower(symbol_name) = lower(?4)) DESC, \
                  (lower(qualified_name) = lower(?4)) DESC, \
                  (substr(lower(qualified_name), 1, length(?4)) = lower(?4)) DESC, \
                  (substr(lower(symbol_name), 1, length(?4)) = lower(?4)) DESC, \
                  length(symbol_name), symbol_name, file_path, line_no \
         LIMIT ?5",
    )?;
    let results: Vec<Value> = stmt
        .query_map(rusqlite::params![org, ws, like_escape(q), q, SEARCH_LIMIT], |r| row_json(r, true))?
        .collect::<Result<_, _>>()?;
    let mut out = json!({ "results": results, "degraded": false });
    if semantic {
        out["semantic"] = json!(false);
        out["note"] = json!(SEMANTIC_NOTE);
    }
    if !page.is_active() {
        return Ok(out);
    }
    let q_hash = query_fingerprint(&json!({ "query": q, "semantic": semantic }));
    let i_hash =
        if need_cursor_state { index_state_fingerprint(conn, org, ws, "", None)? } else { String::new() };
    apply_paging(out, "results", RowSchema::SearchSymbols, "fs_search_symbols", &q_hash, &i_hash, page)
}

fn index_status(conn: &Connection, org: &str, ws: &str, prefix: &str) -> UaResult<Value> {
    let status = store_index_status(conn, org, ws, prefix)?;
    let shown = if prefix.is_empty() { "." } else { prefix };
    Ok(json!({
        "workspace": ws,
        "path": shown,
        "index_version": 2,
        "files_indexed": status.files_indexed,
        "symbols_indexed": status.symbols_indexed,
        "references_indexed": status.references_indexed,
        "files_without_records": status.files_without_records,
        "files_with_truncated_refs": status.files_with_truncated_refs,
        "latest_indexed_at": status
            .latest_indexed_at
            .filter(|s| !s.is_empty())
            .map(Value::String)
            .unwrap_or(Value::Null),
        "degraded": false,
    }))
}

/// Files among `indexed` whose bytes no longer hash to what was indexed. A
/// file that is gone, or cannot be read beneath the root, counts as changed.
/// The size is compared first, so a file is read and hashed only when its
/// size still matches the record.
pub(super) fn changed_files(sb: &Sandbox, indexed: &[(String, Option<IndexedContent>)]) -> Vec<String> {
    indexed
        .iter()
        .filter(|(rel, rec)| {
            // Rows without a file record are reported by `files_without_records`.
            let Some(rec) = rec else { return false };
            let path = sb.root.join(rel);
            match beneath::stat(&sb.root, &path) {
                Ok(meta) if meta.kind == Kind::File && i64::try_from(meta.len).ok() == Some(rec.size) => {}
                _ => return true,
            }
            let now = read_regular(&sb.root, &path, INDEX_FILE_MAX_BYTES)
                .ok()
                .map(|bytes| hex::encode(Sha256::digest(&bytes)));
            now.as_deref() != Some(rec.sha256.as_str())
        })
        .map(|(rel, _)| rel.clone())
        .collect()
}

async fn reference_candidates(ctx: ToolCtx, a: ReferenceArgs) -> UaResult<Value> {
    let page = PageArgs::new(a.max_tokens, a.cursor, a.format);
    page.validate()?;
    let (sb, org) = (sandbox_default_only(&ctx)?, ctx.caller.org_id.clone());
    let ws = workspace_key(&sb);
    let target = resolve_in_root(&a.path, std::slice::from_ref(&sb.root), false)?;
    target_kind(&sb, &target, &a.path)?;
    let prefix = rel_slash(&sb.root, &target);
    let symbol = a.symbol.trim().to_string();
    if symbol.is_empty() {
        return Err(UaError::invalid("symbol must not be empty"));
    }
    let need_cursor_state = page.max_tokens.is_some() || page.cursor.is_some();
    let (name, prefix_db) = (symbol.clone(), prefix.clone());
    let (rows, counts, status, indexed, index_hash) = ctx
        .hub
        .db()
        .read_async(move |c| {
            // One read snapshot over the rows, counts, status, file records and
            // the cursor's index fingerprint, so a concurrent re-index cannot
            // mix old rows with new counts or a new cursor.
            let _snapshot = if c.is_autocommit() { Some(c.unchecked_transaction()?) } else { None };
            let rows = store_reference_candidates(c, &org, &ws, &name, &prefix_db)?;
            let counts = reference_counts(c, &org, &ws, &name, &prefix_db)?;
            let status = store_index_status(c, &org, &ws, &prefix_db)?;
            let files: BTreeSet<&str> = rows.iter().map(|r| r.file_path.as_str()).collect();
            let indexed = files
                .into_iter()
                .map(|f| Ok((f.to_string(), indexed_content(c, &org, &ws, f)?)))
                .collect::<UaResult<Vec<_>>>()?;
            let index_hash = if need_cursor_state {
                index_state_fingerprint(c, &org, &ws, &prefix_db, status.latest_indexed_at.as_deref())?
            } else {
                String::new()
            };
            Ok((rows, counts, status, indexed, index_hash))
        })
        .await?;
    let changed = blocking(move || Ok(changed_files(&sb, &indexed))).await?;

    let nothing_indexed = status.files_indexed == 0 && status.symbols_indexed == 0;
    let mut reasons: Vec<&str> = Vec::new();
    if nothing_indexed {
        reasons.push("nothing_indexed");
    }
    if status.files_with_truncated_refs > 0 {
        reasons.push("references_truncated");
    }
    if status.files_without_records > 0 {
        reasons.push("files_without_records");
    }
    if !changed.is_empty() {
        reasons.push("files_changed");
    }
    // Why there is no reference row. Never a claim that the symbol is unused.
    let has_reference_row = rows.iter().any(|r| r.occurrence == "reference");
    let absence = if counts.references > 0 || has_reference_row {
        Value::Null
    } else if nothing_indexed {
        json!("nothing_indexed")
    } else if counts.definitions > 0 || counts.declared_in_workspace {
        json!("declared_without_references")
    } else {
        json!("name_not_indexed")
    };
    let total = (counts.definitions + counts.references).max(rows.len() as i64);
    let truncated = total > rows.len() as i64;
    let results: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "file_path": r.file_path,
                "language": r.language,
                "name": r.name,
                "occurrence": r.occurrence,
                "line_no": r.line_no,
                "column": r.column,
                "evidence": EVIDENCE_SYNTACTIC,
            })
        })
        .collect();
    let mut note = String::from(
        "syntactic identifier candidates from the code index (first occurrence per file and \
         occurrence kind); this is not a semantic reference query and does not list every occurrence",
    );
    if !absence.is_null() {
        note.push_str(
            ". No reference was found in the index: treat this as unknown, not as proof that the \
             symbol is unused",
        );
    }
    let out = json!({
        "symbol": symbol,
        "results": results,
        "total": total,
        "truncated": truncated,
        "absence": absence,
        "index": {
            "files_indexed": status.files_indexed,
            "files_with_truncated_refs": status.files_with_truncated_refs,
            "files_without_records": status.files_without_records,
            "latest_indexed_at": status.latest_indexed_at.filter(|s| !s.is_empty()),
        },
        "changed_files": changed,
        "degraded": !reasons.is_empty(),
        "degraded_reasons": reasons,
        "semantic": false,
        "note": note,
    });
    if !page.is_active() {
        return Ok(out);
    }
    let q_hash = query_fingerprint(&json!({ "symbol": symbol, "path": prefix }));
    apply_paging(
        out,
        "results",
        RowSchema::ReferenceCandidates,
        "fs_reference_candidates",
        &q_hash,
        &index_hash,
        &page,
    )
}

// ---------------------------------------------------------------------------
// Repository map
// ---------------------------------------------------------------------------

struct MapSym {
    file: String,
    language: String,
    name: String,
    sym_type: String,
    kind: String,
    parent: Option<String>,
    signature: String,
    docstring: String,
    line_no: i64,
}

fn load_map_symbols(conn: &Connection, org: &str, ws: &str) -> UaResult<Vec<MapSym>> {
    let mut stmt = conn.prepare(
        "SELECT file_path, language, symbol_name, symbol_type, symbol_kind, parent_name, signature, docstring, \
         line_no FROM code_symbols WHERE org_id = ?1 AND workspace = ?2 ORDER BY id",
    )?;
    let rows = stmt
        .query_map([org, ws], |r| {
            Ok(MapSym {
                file: r.get(0)?,
                language: r.get(1)?,
                name: r.get(2)?,
                sym_type: r.get(3)?,
                kind: r.get(4)?,
                parent: r.get(5)?,
                signature: r.get(6)?,
                docstring: r.get(7)?,
                line_no: r.get(8)?,
            })
        })?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

pub(super) fn estimate_tokens(text: &str) -> i64 {
    (text.chars().count() as i64 + 3) / 4
}

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// PageRank over files and symbols: containment edges (file → symbol,
/// container → member) and reference edges (a symbol whose signature or
/// docstring names another symbol). Returns files, best first.
fn rank_files(syms: &[MapSym]) -> Vec<String> {
    let mut index: HashMap<String, usize> = HashMap::new();
    let node = |key: String, index: &mut HashMap<String, usize>| {
        let n = index.len();
        *index.entry(key).or_insert(n)
    };
    for s in syms {
        node(s.file.clone(), &mut index);
    }
    for s in syms {
        node(format!("{}::{}", s.file, s.name), &mut index);
    }
    let n = index.len();
    let mut out_edges: Vec<Vec<usize>> = vec![Vec::new(); n];
    let id = |k: &str| index.get(k).copied();
    let mut by_name: HashMap<&str, usize> = HashMap::new();
    for s in syms {
        if let Some(i) = id(&format!("{}::{}", s.file, s.name)) {
            by_name.insert(&s.name, i);
        }
    }
    for s in syms {
        let Some(me) = id(&format!("{}::{}", s.file, s.name)) else { continue };
        if let Some(f) = id(&s.file) {
            out_edges[f].push(me);
        }
        if let Some(p) = s.parent.as_ref().and_then(|p| id(&format!("{}::{}", s.file, p))) {
            out_edges[p].push(me);
        }
        let text = format!("{} {}", s.signature, s.docstring);
        for tok in text.split(|c: char| !is_ident(c)) {
            if tok.chars().count() > 3
                && let Some(&other) = by_name.get(tok)
                && other != me
            {
                out_edges[me].push(other);
            }
        }
    }
    let d = 0.85;
    let nf = n as f64;
    let mut pr = vec![1.0 / nf; n];
    for _ in 0..20 {
        let sink: f64 = (0..n).filter(|&u| out_edges[u].is_empty()).map(|u| pr[u]).sum();
        let mut next = vec![(1.0 - d) / nf + d * sink / nf; n];
        for (u, edges) in out_edges.iter().enumerate() {
            if edges.is_empty() {
                continue;
            }
            let share = d * pr[u] / edges.len() as f64;
            for &v in edges {
                next[v] += share;
            }
        }
        pr = next;
    }
    let mut files: BTreeMap<&str, f64> = BTreeMap::new();
    for s in syms {
        let f = files.entry(&s.file).or_insert_with(|| id(&s.file).map(|i| pr[i]).unwrap_or(0.0));
        if let Some(i) = id(&format!("{}::{}", s.file, s.name)) {
            *f += pr[i];
        }
    }
    let mut ranked: Vec<(&str, f64)> = files.into_iter().collect();
    ranked.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal).then(a.0.cmp(b.0)));
    ranked.into_iter().map(|(f, _)| f.to_string()).collect()
}

fn file_block(file: &str, syms: &[&MapSym]) -> Vec<String> {
    let mut lines = vec![format!("## `{file}`")];
    let mut syms: Vec<&&MapSym> = syms.iter().collect();
    syms.sort_by_key(|s| s.line_no);
    let containers: Vec<&&MapSym> = syms.iter().copied().filter(|s| s.sym_type == "class").collect();
    let mut shown_methods = std::collections::HashSet::new();
    for c in &containers {
        let mut l = format!("  - `{} {}`", c.kind, c.name);
        if !c.docstring.is_empty() {
            l.push_str(&format!(" — *{}*", c.docstring));
        }
        lines.push(l);
        for m in
            syms.iter().filter(|m| m.sym_type == "method" && m.parent.as_deref() == Some(c.name.as_str()))
        {
            shown_methods.insert((m.name.as_str(), m.line_no));
            lines.push(format!("    - `{} {}{}`", function_keyword(&m.language), m.name, m.signature));
        }
    }
    for f in syms.iter().filter(|s| s.sym_type == "function" && s.parent.is_none()) {
        let mut l = format!("  - `{} {}{}`", function_keyword(&f.language), f.name, f.signature);
        if !f.docstring.is_empty() {
            l.push_str(&format!(" — *{}*", f.docstring));
        }
        lines.push(l);
    }
    // Methods of types declared elsewhere (impl blocks, Go receivers).
    for m in syms
        .iter()
        .filter(|m| m.sym_type == "method" && !shown_methods.contains(&(m.name.as_str(), m.line_no)))
    {
        let parent = m.parent.as_deref().unwrap_or("?");
        lines.push(format!("  - `{} {parent}.{}{}`", function_keyword(&m.language), m.name, m.signature));
    }
    lines.push(String::new());
    lines
}

fn render_map(path: &str, prefix: &str, all: Vec<MapSym>, budget: i64) -> String {
    let owned: Vec<MapSym> = all
        .into_iter()
        .filter(|s| prefix.is_empty() || s.file == prefix || s.file.starts_with(&format!("{prefix}/")))
        .collect();
    if owned.is_empty() {
        return format!("# Repository Map: {path}\n\n*No indexed symbols found under {path:?}.*");
    }
    let mut by_file: HashMap<&str, Vec<&MapSym>> = HashMap::new();
    for s in &owned {
        by_file.entry(&s.file).or_default().push(s);
    }
    let mut lines = vec![format!("# Codebase Map: {path}"), String::new()];
    let mut tokens = estimate_tokens(&lines.join("\n"));
    for file in rank_files(&owned) {
        if tokens >= budget {
            lines.push("... [truncated to fit token budget]".into());
            break;
        }
        let block = file_block(&file, by_file.get(file.as_str()).map(Vec::as_slice).unwrap_or(&[]));
        let block_tokens = estimate_tokens(&block.join("\n"));
        if tokens + block_tokens > budget && lines.len() > 2 {
            lines.push("... [truncated to fit token budget]".into());
            break;
        }
        lines.extend(block);
        tokens += block_tokens;
    }
    lines.join("\n").trim().to_string()
}

async fn repo_map(ctx: ToolCtx, a: RepoMapArgs) -> UaResult<Value> {
    let sb = sandbox_default_only(&ctx)?;
    let target = resolve_in_root(&a.path, std::slice::from_ref(&sb.root), false)?;
    target_kind(&sb, &target, &a.path)?;
    let prefix = rel_slash(&sb.root, &target);
    let ws = workspace_key(&sb);
    let budget = a.token_budget.clamp(1, 100_000);

    let (org, ws2) = (ctx.caller.org_id.clone(), ws.clone());
    let mut syms = ctx.hub.db().read_async(move |c| load_map_symbols(c, &org, &ws2)).await?;
    if syms.is_empty() {
        index(&ctx, ".".into(), false).await?;
        let (org, ws2) = (ctx.caller.org_id.clone(), ws.clone());
        syms = ctx.hub.db().read_async(move |c| load_map_symbols(c, &org, &ws2)).await?;
    }
    let path = a.path.clone();
    let map = blocking(move || Ok(render_map(&path, &prefix, syms, budget))).await?;
    Ok(json!({
        "workspace": ws,
        "path": a.path,
        "token_budget": budget,
        "estimated_tokens": estimate_tokens(&map),
        "repo_map": map,
    }))
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "fs_index_symbols",
            "Index code symbols (classes, structs, traits, interfaces, functions, methods) under a \
             workspace directory with tree-sitter (Rust, Python, JS/JSX, TS/TSX, Go; grammars compiled \
             in). Skips VCS, dependency and build directories, gitignored paths and files over 1 MB. \
             Changed files are reparsed and replaced individually using per-file content hashes; \
             unchanged files and deleted-file cleanup are reported. Adds qualified names and bounded \
             syntactic reference candidates and call sites for fs_call_graph (guarded by the sync fail-safe: refuses if >10 symbols \
             and >75% of the indexed scope's current symbols would be removed unless force=true). \
             Returns {workspace, path, files_indexed, symbols_indexed, references_indexed, \
             calls_indexed, files_unchanged, files_removed, classes, functions, methods, languages, degraded, \
             [warning], [failsafe_overridden], [override_event_ulid]}.",
            |ctx: ToolCtx, a: IndexArgs| async move { index(&ctx, a.path, a.force).await },
        )
        .family("code"),
    );
    r.add(
        tool(
            "fs_list_symbols",
            "List the symbols of one workspace file in line order, from the index or, when the file is \
             not indexed yet, by parsing it now. Supports optional max_tokens, cursor, and \
             format=json|compact. Returns {symbols: [{name, qualified_name, type, kind, \
             parent, signature, docstring, line_no}], degraded} (or format/compact when compact, and \
             next_cursor when budgeted).",
            |ctx: ToolCtx, a: ListArgs| async move {
                let page = PageArgs::new(a.max_tokens, a.cursor, a.format);
                page.validate()?;
                let (sb, org) = (sandbox_default_only(&ctx)?, ctx.caller.org_id.clone());
                ctx.hub.db().read_async(move |c| list_symbols(c, &org, &sb, &a.file_path, &page)).await
            },
        )
        .family("code")
        .read_only(),
    );
    r.add(
        tool(
            "fs_search_symbols",
            "Search indexed symbols of this workspace by short name or qualified name substring \
             (exact and prefix matches first, max 100). semantic=true is accepted but answered with \
             the name match and a note. Supports optional max_tokens, cursor, and format=json|compact. \
             Returns {results: [{file_path, language, name, \
             qualified_name, type, kind, parent, signature, docstring, line_no}], degraded, \
             [semantic, note]} (or format/compact when compact, and next_cursor when budgeted).",
            |ctx: ToolCtx, a: SearchArgs| async move {
                let page = PageArgs::new(a.max_tokens, a.cursor, a.format);
                page.validate()?;
                let (ws, org) = (workspace_key(&sandbox_default_only(&ctx)?), ctx.caller.org_id.clone());
                ctx.hub
                    .db()
                    .read_async(move |c| search_symbols(c, &org, &ws, &a.query, a.semantic, &page))
                    .await
            },
        )
        .family("code")
        .read_only(),
    );
    r.add(
        tool(
            "fs_repo_map",
            "Markdown map of the codebase under a workspace path: files ranked by PageRank over \
             containment and name references, with their classes and function signatures, trimmed to \
             token_budget (default 1000). Indexes the workspace first when nothing is indexed. Returns \
             {workspace, path, token_budget, estimated_tokens, repo_map}.",
            repo_map,
        )
        .family("code"),
    );
    r.add(
        tool(
            "fs_index_status",
            "Report the stored qualified code index for a workspace path: indexed files, symbols, \
             reference candidates, files whose old rows lack a per-file record, files with truncated \
             reference maps and the latest index time. Reads the database only; does not scan disk. \
             Returns {workspace, path, index_version, files_indexed, symbols_indexed, \
             references_indexed, files_without_records, files_with_truncated_refs, latest_indexed_at, \
             degraded}.",
            |ctx: ToolCtx, a: StatusArgs| async move {
                let (sb, org) = (sandbox_default_only(&ctx)?, ctx.caller.org_id.clone());
                let ws = workspace_key(&sb);
                let target = resolve_in_root(&a.path, std::slice::from_ref(&sb.root), false)?;
                target_kind(&sb, &target, &a.path)?;
                let prefix = rel_slash(&sb.root, &target);
                ctx.hub.db().read_async(move |c| index_status(c, &org, &ws, &prefix)).await
            },
        )
        .family("code")
        .read_only(),
    );
    r.add(
        tool(
            "fs_reference_candidates",
            "Look up syntactic name occurrences stored by the code index for one symbol short name \
             (first occurrence per file and occurrence kind, definition before references, max 100). \
             Candidates are not resolved references and do not list every occurrence; use a \
             language-server backend for exact references. Optional path narrows the workspace subtree. \
             Supports optional max_tokens, cursor, and format=json|compact. \
             Returns {symbol, results: [{file_path, language, name, occurrence, line_no, column, \
             evidence}], total, truncated, absence, index: {files_indexed, files_with_truncated_refs, \
             files_without_records, latest_indexed_at}, changed_files, degraded, degraded_reasons, \
             semantic, note} (or format/compact when compact, and next_cursor when budgeted). absence \
             says why no reference was found (nothing_indexed, \
             name_not_indexed, declared_without_references) and never means unused; changed_files \
             lists result files edited since they were indexed.",
            reference_candidates,
        )
        .family("code")
        .read_only(),
    );
}
