//! `fs_index_symbols`, `fs_list_symbols`, `fs_search_symbols`, `fs_repo_map`,
//! `fs_index_status`, `fs_reference_candidates`.
//! The structural query tool `fs_query_ast` lives in `query_ast`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use rusqlite::{Connection, params};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;
use ua_core::safety::{DEPENDENCY_DIRS, HOOK_DIRS, guard_inside_root, resolve_in_root};
use ua_core::{UaError, UaResult};
use ua_store::code_symbols::{
    IndexedContent, IndexedSymbol, index_status as store_index_status, indexed_content,
    reference_candidates as store_reference_candidates, reference_counts, symbol, symbol_texts,
};
use ua_store::code_views::{
    BlobKey, FileStat, ParsedBlob, REASON_VIEW_MOVED, REFUSED, ReferenceRow, Refresh, RefreshOutcome,
    SymbolRow, View, ViewFile, blob_keys, file_stats, mark_refused, refresh, unparsed_files, view_containing,
    view_files, view_roots, views,
};
use ua_store::sync_guard::REASON_FAILSAFE_REFUSED;

use super::calls::EXTRACTOR_VERSION;
use super::checkout::{Checkouts, view_root};
use super::compact::{
    OutputFormat, PageArgs, RowSchema, apply_paging, parse_state, query_fingerprint, view_state,
};
use super::freshness::{read_checked, settled_ctime, stat_matches};
use super::lang::{
    Lang, ParseFailure, SUPPORTED_LANGUAGES, function_keyword, module_prefix, parse_indexed,
    parse_with_calls, qualified_symbol_name,
};
use super::words::{Ranking, query_words};
use crate::Hub;
use crate::families::workspace::beneath::{self, Kind};
use crate::families::workspace::{
    ReadRefusal, Sandbox, default_org_roots, read_regular, sandbox_default_only,
};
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
/// Scans one index call makes when the index moves under it.
const INDEX_ATTEMPTS: usize = 3;
/// Files one background pass parses, over every view it visits.
const PASS_MAX_PARSED: usize = 500;
const SEARCH_LIMIT: i64 = 100;
/// Evidence tier of a row matched by name in a syntax tree. Resolved tiers
/// (`scoped` in `call_graph`, `compiler`) are named in
/// docs/code-intelligence.md.
const EVIDENCE_SYNTACTIC: &str = "syntactic";
const NOTHING_INDEXED: &str = "nothing is indexed under this path; run fs_index_symbols on it (needed once per \
                               workspace and per worktree, and after an upgrade that rebuilds the index)";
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
    /// Substring of the symbol name (case-insensitive), or several words
    /// separated by spaces.
    pub query: String,
    /// Ask for a semantic match. This build answers with a name match and says so.
    #[serde(default)]
    pub semantic: bool,
    /// Directory or file to search (default "."). A path in an indexed
    /// worktree searches that worktree.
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

/// How an answer names the view it came from.
pub(super) fn view_json(v: &View) -> Value {
    json!({ "root": if v.root.is_empty() { "." } else { v.root.as_str() }, "revision": v.revision })
}

pub(super) fn skip_dir(name: &str) -> bool {
    let lower = name.to_lowercase();
    HOOK_DIRS.contains(&lower.as_str())
        || DEPENDENCY_DIRS.contains(&lower.as_str())
        || SKIP_DIRS.contains(&lower.as_str())
}

/// What the index held when a scan started.
struct Before {
    view: Option<View>,
    /// Every other view of the workspace.
    others: Vec<View>,
    /// The mapped files under the scanned path, with their extractor version.
    files: HashMap<String, (ViewFile, i64)>,
    /// Files under it whose contents could not be parsed.
    unparsed: HashMap<String, FileStat>,
    /// Stored contents, of any view, that need no parsing.
    blobs: HashSet<BlobKey>,
}

/// How a scan of the workspace differs between a call and the background pass.
#[derive(Clone)]
struct Limits {
    /// Take a file as unchanged when its stat says so, without reading it.
    trust_stat: bool,
    /// Files that may still be parsed, `None` for any number. The rest keep
    /// their old rows.
    parses_left: Option<Arc<AtomicUsize>>,
    stop: Option<CancellationToken>,
}

struct Scan {
    files: Vec<ViewFile>,
    parsed: Vec<ParsedBlob>,
    unchanged: usize,
    removed: Vec<String>,
    gone_views: Vec<View>,
    languages: BTreeMap<String, usize>,
    failures: BTreeMap<&'static str, usize>,
    failed_files: Vec<String>,
    /// Failed files to record, and recorded ones that no longer fail.
    unparsed: Vec<(String, FileStat)>,
    no_longer_unparsed: Vec<String>,
    skipped_large: usize,
    truncated: bool,
    /// Changed files left for a later scan by [`Limits::parses_left`].
    deferred: usize,
}

impl Scan {
    fn failed(&mut self, f: ParseFailure, path: String) {
        *self.failures.entry(f.code()).or_default() += 1;
        if self.failed_files.len() < 20 {
            self.failed_files.push(path);
        }
    }

    fn writes_nothing(&self) -> bool {
        self.files.is_empty()
            && self.removed.is_empty()
            && self.gone_views.is_empty()
            && self.unparsed.is_empty()
            && self.no_longer_unparsed.is_empty()
    }

    fn result(&self) -> &'static str {
        match (self.truncated || self.deferred > 0, self.failures.is_empty()) {
            (true, _) => "truncated",
            (_, false) => "parse_failures",
            _ => "complete",
        }
    }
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

/// A source file the index covers, stat-ed beneath the root.
pub(super) struct Source {
    pub lang: Lang,
    pub meta: beneath::Entry,
}

/// `p` as the index sees it, `None` when it never holds such a file. The index
/// and the check before a read both choose files with it, and leave out one
/// larger than [`INDEX_FILE_MAX_BYTES`].
///
/// `p` comes from a walk of a resolved directory that follows no link, so it
/// is its own real path. The stat, and every read after it, is made beneath
/// the root: a link anywhere on the path, or a FIFO swapped in, is refused.
pub(super) fn source(root: &Path, p: &Path) -> Option<Source> {
    let lang = Lang::from_path(p)?;
    guard_inside_root(p, root, "", false).ok()?;
    let meta = beneath::stat(root, p).ok().filter(|m| m.kind == Kind::File)?;
    Some(Source { lang, meta })
}

/// Parse one file's contents into the rows its blob holds. Names come from the
/// repository-relative path, so they are equal in every checkout.
pub(super) fn parse_blob(lang: Lang, key: &BlobKey, text: &str) -> Result<ParsedBlob, ParseFailure> {
    let (parsed, calls, contracts) = parse_with_calls(lang, &key.repo_path, text)?;
    let prefix = module_prefix(lang, &key.repo_path, text);
    let symbols = parsed
        .symbols
        .into_iter()
        .map(|s| {
            let qualified_name = qualified_symbol_name(prefix.as_deref(), &s);
            SymbolRow {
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
    let references = parsed
        .references
        .into_iter()
        .map(|r| ReferenceRow {
            symbol_name: r.name,
            occurrence: r.occurrence.to_string(),
            line_no: r.line_no as i64,
            column_no: r.column as i64,
        })
        .collect();
    Ok(ParsedBlob {
        key: key.clone(),
        symbols,
        references,
        refs_truncated: parsed.references_truncated,
        sites: calls.sites,
        imports: calls.imports,
        calls_truncated: calls.truncated,
        contracts: contracts.rows,
        contracts_truncated: contracts.truncated,
        partial: parsed.partial,
    })
}

fn scan(
    sb: &Sandbox,
    target: &Path,
    shown: &str,
    force: bool,
    limits: &Limits,
    before: &Before,
) -> UaResult<Scan> {
    // Checked beneath the root, without following a link swapped in since.
    let kind = target_kind(sb, target, shown)?;
    let mut scan = Scan {
        files: Vec::new(),
        parsed: Vec::new(),
        unchanged: 0,
        removed: Vec::new(),
        gone_views: Vec::new(),
        languages: BTreeMap::new(),
        failures: BTreeMap::new(),
        failed_files: Vec::new(),
        unparsed: Vec::new(),
        no_longer_unparsed: Vec::new(),
        skipped_large: 0,
        truncated: false,
        deferred: 0,
    };
    let candidates: Box<dyn Iterator<Item = PathBuf>> = if kind == Kind::File {
        Box::new(std::iter::once(target.to_path_buf()))
    } else {
        Box::new(source_files(target).map(ignore::DirEntry::into_path))
    };
    let mut checkouts = Checkouts::new(&sb.root);
    let mut considered = 0usize;
    let mut seen: HashSet<String> = HashSet::new();
    let mut parsed: HashSet<BlobKey> = HashSet::new();
    let mut still_unparsed: HashSet<String> = HashSet::new();
    for p in candidates {
        if limits.stop.as_ref().is_some_and(CancellationToken::is_cancelled) {
            return Err(UaError::invalid("the hub is stopping; nothing was indexed"));
        }
        let Some(Source { lang, meta }) = source(&sb.root, &p) else { continue };
        if meta.len > INDEX_FILE_MAX_BYTES {
            scan.skipped_large += 1;
            continue;
        }
        if considered >= INDEX_MAX_FILES {
            scan.truncated = true;
            break;
        }
        considered += 1;
        let rel = rel_slash(&sb.root, &p);
        if limits.trust_stat
            && let Some((old, version)) = before.files.get(&rel)
            && *version == EXTRACTOR_VERSION
            && stat_matches((old.size, old.mtime_ns, old.ctime_ns), &meta)
        {
            seen.insert(rel);
            scan.unchanged += 1;
            continue;
        }
        // Contents this extractor already failed on fail again.
        let known = before.unparsed.get(&rel).filter(|f| !force && f.extractor_version == EXTRACTOR_VERSION);
        if limits.trust_stat && known.is_some_and(|f| stat_matches((f.size, f.mtime_ns, f.ctime_ns), &meta)) {
            seen.insert(rel.clone());
            still_unparsed.insert(rel.clone());
            scan.failed(ParseFailure::ParseFailed, rel);
            continue;
        }
        let bytes = match read_regular(&sb.root, &p, INDEX_FILE_MAX_BYTES) {
            Ok(bytes) => bytes,
            Err(ReadRefusal::TooLarge(_)) => {
                scan.skipped_large += 1;
                continue;
            }
            Err(_) => continue,
        };
        // Seen from here on, whatever happens next: a parse failure must not
        // look like a deletion and wipe the file's last good rows (or trip the
        // sync failsafe when a large file is mid-edit).
        seen.insert(rel.clone());
        let (repo, repo_path) = checkouts.locate(&p);
        let file = ViewFile {
            path: rel,
            blob: BlobKey {
                repo,
                repo_path,
                language: lang.name().to_string(),
                content_sha256: hex::encode(Sha256::digest(&bytes)),
            },
            size: bytes.len() as i64,
            mtime_ns: meta.mtime_ns,
            ctime_ns: settled_ctime(meta.ctime_ns),
        };
        if !force
            && let Some((old, version)) = before.files.get(&file.path)
            && *version == EXTRACTOR_VERSION
            && old.blob == file.blob
        {
            scan.unchanged += 1;
            // Same contents under another stat: only the stat is written.
            if *old != file {
                scan.files.push(file);
            }
            continue;
        }
        let stat = || FileStat {
            size: file.size,
            mtime_ns: file.mtime_ns,
            ctime_ns: file.ctime_ns,
            content_sha256: file.blob.content_sha256.clone(),
            extractor_version: EXTRACTOR_VERSION,
            partial: false,
        };
        if let Some(old) = known.filter(|f| f.content_sha256 == file.blob.content_sha256) {
            still_unparsed.insert(file.path.clone());
            if *old != stat() {
                scan.unparsed.push((file.path.clone(), stat()));
            }
            scan.failed(ParseFailure::ParseFailed, file.path);
            continue;
        }
        let stored = parsed.contains(&file.blob) || (!force && before.blobs.contains(&file.blob));
        if !stored {
            if let Some(left) = &limits.parses_left {
                // One scan at a time counts down, so this is not a race.
                let Some(rest) = left.load(Relaxed).checked_sub(1) else {
                    scan.deferred += 1;
                    continue;
                };
                left.store(rest, Relaxed);
            }
            match parse_blob(lang, &file.blob, &String::from_utf8_lossy(&bytes)) {
                Ok(blob) => {
                    parsed.insert(file.blob.clone());
                    scan.parsed.push(blob);
                }
                Err(f) => {
                    // A missing grammar says nothing about the contents.
                    if matches!(f, ParseFailure::ParseFailed) {
                        still_unparsed.insert(file.path.clone());
                        if before.unparsed.get(&file.path) != Some(&stat()) {
                            scan.unparsed.push((file.path.clone(), stat()));
                        }
                    }
                    scan.failed(f, file.path);
                    continue;
                }
            }
        }
        *scan.languages.entry(file.blob.language.clone()).or_default() += 1;
        scan.files.push(file);
    }
    if !scan.truncated {
        scan.removed = before.files.keys().filter(|p| !seen.contains(*p)).cloned().collect();
        scan.removed.sort();
    }
    // Past the file limit, a file that was not seen may still be there.
    let settled = |p: &&String| !still_unparsed.contains(*p) && (!scan.truncated || seen.contains(*p));
    scan.no_longer_unparsed = before.unparsed.keys().filter(settled).cloned().collect();
    // Only a root that is gone: one that cannot be read may come back.
    let gone = |v: &View| {
        beneath::stat(&sb.root, &sb.root.join(&v.root))
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    };
    scan.gone_views = before.others.iter().filter(|v| !v.root.is_empty() && gone(v)).cloned().collect();
    Ok(scan)
}

/// What an answer parsed from a file with a small syntax error says.
const PARTIAL_NOTE: &str = "the file has a syntax error; the code in it was left out. \
     Treat a missing symbol there as unknown, not absent.";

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

/// One request to bring the view of `path` up to date.
struct Job {
    hub: Hub,
    org: String,
    sb: Sandbox,
    path: String,
    force: bool,
    actor: String,
    limits: Limits,
    /// Refresh an existing view only, and write nothing when nothing changed.
    background: bool,
}

struct Indexed {
    prefix: String,
    scan: Scan,
    outcome: RefreshOutcome,
}

/// Run `job`, scanning again when another refresh changed the index in
/// between. `None` when a background job had nothing to write.
async fn run(job: &Job) -> UaResult<Option<Indexed>> {
    let mut attempt = 1;
    loop {
        match run_once(job).await {
            Err(e) if e.reason_code() == Some(REASON_VIEW_MOVED) && attempt < INDEX_ATTEMPTS => attempt += 1,
            other => return other,
        }
    }
}

async fn run_once(job: &Job) -> UaResult<Option<Indexed>> {
    let Job { hub, sb, path, force, background, .. } = job;
    let (force, background) = (*force, *background);
    let thresholds = policy::loaded_sync_guard(hub.cfg())?;
    let ws = workspace_key(sb);
    let target = resolve_in_root(path, std::slice::from_ref(&sb.root), false)?;
    target_kind(sb, &target, path)?;
    let prefix = rel_slash(&sb.root, &target);
    let org = job.org.clone();
    let checkout = {
        let (root, target) = (sb.root.clone(), target.clone());
        blocking(move || Ok(view_root(&root, &target))).await?
    };
    let (ws_load, prefix_load, org_load) = (ws.clone(), prefix.clone(), org.clone());
    let (root, before) = hub
        .db()
        .read_async(move |c| {
            let _snapshot = if c.is_autocommit() { Some(c.unchecked_transaction()?) } else { None };
            // A view that exists keeps answering for its directory, so it is
            // the one to refresh even if its `.git` is gone.
            let root = match view_containing(c, &org_load, &ws_load, &prefix_load)? {
                Some(v) if v.root.len() > checkout.len() => v.root,
                _ => checkout,
            };
            let (own, others): (Vec<View>, Vec<View>) =
                views(c, &org_load, &ws_load)?.into_iter().partition(|v| v.root == root);
            let view = own.into_iter().next();
            let id = view.as_ref().map_or(0, |v| v.id);
            let files = view_files(c, &org_load, id, &prefix_load)?;
            let unparsed = unparsed_files(c, &org_load, id, &prefix_load)?;
            let blobs = blob_keys(c, &org_load, EXTRACTOR_VERSION)?;
            Ok((root, Before { view, others, files, unparsed, blobs }))
        })
        .await?;
    if background && before.view.is_none() {
        return Ok(None);
    }
    let expected = before.view.as_ref().map(|v| (v.id, v.revision));
    let refresh_result = before.view.as_ref().map(|v| v.refresh_result.clone());
    let (sb2, shown, limits) = (sb.clone(), path.clone(), job.limits.clone());
    let scan = blocking(move || scan(&sb2, &target, &shown, force, &limits, &before)).await?;
    // A refusal is over once the files are as indexed again, so write that.
    let was_refused = refresh_result.as_deref() == Some(REFUSED);
    if background && scan.writes_nothing() && !was_refused {
        return Ok(None);
    }

    let shown_path = if prefix.is_empty() { ".".to_string() } else { prefix.clone() };
    let recorded_at = hub.cfg().clock.now();
    let (actor, scope) = (job.actor.clone(), prefix.clone());
    let (scan, outcome) = hub
        .db()
        .write_async(move |tx| {
            let refreshed = refresh(
                tx,
                &Refresh {
                    org_id: &org,
                    workspace: &ws,
                    root: &root,
                    expected,
                    prefix: &scope,
                    shown_path: &shown_path,
                    extractor_version: EXTRACTOR_VERSION,
                    files: &scan.files,
                    parsed: &scan.parsed,
                    removed: &scan.removed,
                    unparsed: &scan.unparsed,
                    no_longer_unparsed: &scan.no_longer_unparsed,
                    gone_views: &scan.gone_views,
                    refresh_result: scan.result(),
                    force,
                    actor: &actor,
                    recorded_at: &recorded_at,
                    thresholds,
                },
            )?;
            if refreshed.changed() {
                let mut event = json!({
                    "path": shown_path,
                    "files_indexed": refreshed.files_written,
                    "symbols_indexed": refreshed.symbols,
                });
                if background {
                    event["trigger"] = json!("background");
                }
                super::record(tx, &org, "agent.code.indexed", event, actor)?;
            }
            Ok((scan, refreshed))
        })
        .await?;
    Ok(Some(Indexed { prefix, scan, outcome }))
}

async fn index(ctx: &ToolCtx, path: String, force: bool) -> UaResult<Value> {
    let sb = sandbox_default_only(ctx)?;
    let ws = workspace_key(&sb);
    let job = Job {
        hub: ctx.hub.clone(),
        org: ctx.caller.org_id.clone(),
        sb,
        path,
        force,
        actor: ctx.caller.label.clone(),
        limits: Limits { trust_stat: false, parses_left: None, stop: None },
        background: false,
    };
    let Some(Indexed { prefix, scan, outcome }) = run(&job).await? else {
        return Err(UaError::internal("an index call ended without a refresh"));
    };
    let (org, view) = (ctx.caller.org_id.clone(), outcome.view.id);
    let scope = prefix.clone();
    let stats = ctx.hub.db().read_async(move |c| file_stats(c, &org, view, &scope)).await?;
    let mut partial: Vec<String> = stats.into_iter().filter(|(_, f)| f.partial).map(|(p, _)| p).collect();
    partial.sort();
    let shown_path = if prefix.is_empty() { ".".to_string() } else { prefix };

    let of_type = |t: &str| outcome.symbol_types.get(t).copied().unwrap_or(0);
    let mut out = json!({
        "workspace": ws,
        "path": shown_path,
        "view": view_json(&outcome.view),
        "files_indexed": outcome.files_written,
        "files_shared": outcome.files_shared,
        "symbols_indexed": outcome.symbols,
        "references_indexed": outcome.references,
        "calls_indexed": outcome.calls,
        "files_unchanged": scan.unchanged,
        "files_removed": outcome.files_removed,
        "views_dropped": outcome.views_dropped,
        "classes": of_type("class"),
        "functions": of_type("function"),
        "methods": of_type("method"),
        "languages": scan.languages,
        "skipped_large_files": scan.skipped_large,
        "truncated": scan.truncated,
        "grammars": "statically linked: go, javascript (jsx), python, rust, typescript, tsx",
        "degraded": !scan.failures.is_empty() || !partial.is_empty(),
    });
    if !partial.is_empty() {
        out["files_partial"] = json!(partial.len());
        out["partial_files"] = json!(partial.iter().take(20).collect::<Vec<_>>());
        out["warning"] = json!(format!("{} file(s): {PARTIAL_NOTE}", partial.len()));
    }
    if let Some(ulid) = outcome.decision.override_event_ulid() {
        out["failsafe_overridden"] = json!(true);
        out["override_event_ulid"] = json!(ulid);
    }
    if !scan.failures.is_empty() {
        let detail = degraded_detail(&scan.failures, &scan.failed_files);
        let failed = detail["warning"].as_str().unwrap_or_default();
        out["warning"] = json!(match out["warning"].as_str() {
            Some(partial) => format!("{failed} {partial}"),
            None => failed.to_string(),
        });
        out["degraded_detail"] = detail;
    }
    Ok(out)
}

/// What one background pass did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PassSummary {
    /// Views whose files were compared.
    pub views: usize,
    /// Of those, views written to.
    pub refreshed: usize,
    /// Refreshes the sync guard refused; their old rows stay.
    pub refused: usize,
    pub failed: usize,
    /// Files parsed, at most 500 in one pass.
    pub parsed: usize,
}

/// Refresh every checkout that is already indexed, one after the other, and
/// create none. An unchanged one costs a walk and writes nothing.
pub async fn refresh_pass(hub: &Hub, ct: &CancellationToken) -> UaResult<PassSummary> {
    // The code tools refuse every other organization, so only this one has
    // views (see `sandbox_default_only`).
    let org = ua_core::DEFAULT_ORG;
    let views = hub.db().read_async(move |c| view_roots(c, org)).await?;
    // A root that is no longer configured is not read any more.
    let (roots, _) = default_org_roots(hub.cfg());
    let parses_left = Arc::new(AtomicUsize::new(PASS_MAX_PARSED));
    let mut out = PassSummary::default();
    for (ws, root) in views {
        if ct.is_cancelled() {
            break;
        }
        let ws = PathBuf::from(ws);
        // A checkout that is gone is dropped by the refresh of another view.
        if !roots.contains(&ws) || !ws.join(&root).is_dir() {
            continue;
        }
        let job = Job {
            hub: hub.clone(),
            org: org.to_string(),
            sb: Sandbox { root: ws, read_roots: Vec::new() },
            path: if root.is_empty() { dot() } else { root.clone() },
            force: false,
            actor: "system".to_string(),
            limits: Limits {
                trust_stat: true,
                parses_left: Some(parses_left.clone()),
                stop: Some(ct.clone()),
            },
            background: true,
        };
        out.views += 1;
        match run(&job).await {
            Ok(written) => out.refreshed += usize::from(written.is_some()),
            Err(_) if ct.is_cancelled() => break,
            Err(e) if e.reason_code() == Some(REASON_FAILSAFE_REFUSED) => {
                out.refused += 1;
                refused(hub, &job, root, e.to_string()).await?;
            }
            Err(e) => {
                out.failed += 1;
                tracing::warn!(view = %job.path, error = %e, "code index: background refresh failed");
            }
        }
    }
    out.parsed = PASS_MAX_PARSED - parses_left.load(Relaxed);
    Ok(out)
}

/// Record a refused background refresh once, for `freshness` to show.
async fn refused(hub: &Hub, job: &Job, root: String, why: String) -> UaResult<()> {
    let (org, ws, path, actor) =
        (job.org.clone(), workspace_key(&job.sb), job.path.clone(), job.actor.clone());
    let new = hub
        .db()
        .write_async(move |tx| {
            let Some(view) = views(tx, &org, &ws)?.into_iter().find(|v| v.root == root) else {
                return Ok(false);
            };
            let new = mark_refused(tx, &org, &view)?;
            if new {
                super::record(
                    tx,
                    &org,
                    "agent.code.refresh_refused",
                    json!({ "path": path, "reason": why }),
                    actor,
                )?;
            }
            Ok(new)
        })
        .await?;
    if new {
        tracing::warn!(view = %job.path, "code index: background refresh refused; run fs_index_symbols");
    }
    Ok(())
}

/// Spawn the background refresh when `[code_index] refresh_secs` is set. Stops
/// promptly when `ct` is cancelled.
pub fn spawn_refresher(hub: &Hub, ct: CancellationToken) -> Option<tokio::task::JoinHandle<()>> {
    let every = hub.cfg().code_index.refresh_secs;
    if every == 0 {
        return None;
    }
    let hub = hub.clone();
    Some(tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(every.max(10)));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = ct.cancelled() => return,
                _ = tick.tick() => {}
            }
            match refresh_pass(&hub, &ct).await {
                Ok(s) if s.refreshed > 0 => tracing::info!(
                    views = s.views,
                    refreshed = s.refreshed,
                    parsed = s.parsed,
                    "code index: background refresh"
                ),
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e, "code index: background pass failed"),
            }
        }
    }))
}

/// Columns [`row_json`] reads, over the files of view `?2`.
const SYMBOL_ROWS: &str = "SELECT f.path AS file_path, b.language, s.* FROM code_view_files f \
     JOIN code_blobs b ON b.org_id = f.org_id AND b.id = f.blob_id \
     JOIN code_blob_symbols s ON s.org_id = f.org_id AND s.blob_id = f.blob_id \
     WHERE f.org_id = ?1 AND f.view_id = ?2";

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

/// The row [`row_json`] makes of the same declaration, with its file.
fn symbol_json(s: IndexedSymbol) -> Value {
    json!({
        "name": s.name,
        "qualified_name": s.qualified_name,
        "type": s.symbol_type,
        "kind": s.kind,
        "parent": s.parent,
        "signature": s.signature,
        "docstring": s.docstring,
        "line_no": s.line_no,
        "file_path": s.file_path,
        "language": s.language,
    })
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

async fn list_symbols(ctx: ToolCtx, a: ListArgs) -> UaResult<Value> {
    let page = PageArgs::new(a.max_tokens, a.cursor, a.format);
    page.validate()?;
    let (sb, org) = (sandbox_default_only(&ctx)?, ctx.caller.org_id.clone());
    let p = resolve_in_root(&a.file_path, std::slice::from_ref(&sb.root), false)?;
    if target_kind(&sb, &p, &a.file_path)? != Kind::File {
        return Err(UaError::not_found(format!("file {:?} does not exist", a.file_path)));
    }
    let rel = rel_slash(&sb.root, &p);
    let (sb2, target) = (sb.clone(), p.clone());
    let read = move |c: &Connection, view: Option<&View>| file_symbols(c, &org, &sb2, view, &p, &a.file_path);
    let ((mut out, i_hash), check) = read_checked(&ctx, &sb, &target, false, read).await?;
    let check = if out["source"] == "parse" { check.parsed_now() } else { check };
    out["freshness"] = check.json(page.max_tokens.is_none());
    if !page.is_active() {
        return Ok(out);
    }
    let q_hash = query_fingerprint(&json!({ "file_path": rel }));
    apply_paging(out, "symbols", RowSchema::ListSymbols, "fs_list_symbols", &q_hash, &i_hash, &page)
}

/// The symbols of file `p` from the index, else parsed now, and the state a
/// cursor over them binds.
fn file_symbols(
    conn: &Connection,
    org: &str,
    sb: &Sandbox,
    view: Option<&View>,
    p: &Path,
    file_path: &str,
) -> UaResult<(Value, String)> {
    let rel = rel_slash(&sb.root, p);
    let mut stmt = conn.prepare(&format!("{SYMBOL_ROWS} AND f.path = ?3 ORDER BY s.line_no, s.id"))?;
    let rows: Vec<Value> = stmt
        .query_map(params![org, view.map_or(0, |v| v.id), rel], |r| row_json(r, false))?
        .collect::<Result<_, _>>()?;
    if !rows.is_empty() {
        let body = json!({ "symbols": rows, "degraded": false, "source": "index" });
        return Ok((body, view_state(view)));
    }
    // Not indexed yet: parse on the fly.
    let Some(lang) = Lang::from_path(p) else {
        let body = json!({
            "symbols": [],
            "degraded": false,
            "source": "parse",
            "note": format!("no grammar for this file type; supported: {}", SUPPORTED_LANGUAGES.join(", ")),
        });
        return Ok((body, parse_state(view, &[])));
    };
    // Read beneath the root from the opened descriptor: a link swapped in is
    // refused and a FIFO swapped in is not blocked on (this runs while a
    // database read connection is held).
    let bytes = read_regular(&sb.root, p, INDEX_FILE_MAX_BYTES).map_err(|e| match e {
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
            let (_, repo_path) = Checkouts::new(&sb.root).locate(p);
            let prefix = module_prefix(lang, &repo_path, &text);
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
            let mut body = json!({ "symbols": symbols, "degraded": parsed.partial, "source": "parse" });
            if parsed.partial {
                body["warning"] = json!(PARTIAL_NOTE);
            }
            body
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
    Ok((body, parse_state(view, &bytes)))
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

async fn search_symbols(ctx: ToolCtx, a: SearchArgs) -> UaResult<Value> {
    let page = PageArgs::new(a.max_tokens, a.cursor, a.format);
    page.validate()?;
    let (sb, org) = (sandbox_default_only(&ctx)?, ctx.caller.org_id.clone());
    let target = resolve_in_root(&a.path, std::slice::from_ref(&sb.root), false)?;
    target_kind(&sb, &target, &a.path)?;
    let prefix = rel_slash(&sb.root, &target);
    let q = a.query.trim().to_string();
    let (q_db, prefix_db) = (q.clone(), prefix.clone());
    let read = move |c: &Connection, view: Option<&View>| matching_symbols(c, &org, view, &prefix_db, &q_db);
    let ((results, by_words), check) = read_checked(&ctx, &sb, &target, false, read).await?;
    let mut out = json!({ "results": results, "degraded": false });
    if let Some(n) = by_words {
        out["words"] = json!({ "searched": query_words(&q), "results": n });
    }
    if a.semantic {
        out["semantic"] = json!(false);
        out["note"] = json!(SEMANTIC_NOTE);
    }
    out["freshness"] = check.json(page.max_tokens.is_none());
    if !page.is_active() {
        return Ok(out);
    }
    let q_hash = query_fingerprint(&json!({ "query": q, "semantic": a.semantic, "path": prefix }));
    let i_hash = view_state(check.view.as_ref());
    apply_paging(out, "results", RowSchema::SearchSymbols, "fs_search_symbols", &q_hash, &i_hash, &page)
}

/// Name matches first, then, for a query of several words, the declarations
/// that match enough of them. The second value counts those, and is `None`
/// when words were not searched.
fn matching_symbols(
    conn: &Connection,
    org: &str,
    view: Option<&View>,
    prefix: &str,
    q: &str,
) -> UaResult<(Vec<Value>, Option<usize>)> {
    let mut stmt = conn.prepare(&format!(
        "{SYMBOL_ROWS} \
         AND (s.symbol_name LIKE ?3 ESCAPE '\\' OR s.qualified_name LIKE ?3 ESCAPE '\\') \
         AND (?6 = '' OR f.path = ?6 OR substr(f.path, 1, length(?6) + 1) = ?6 || '/') \
         ORDER BY (lower(s.symbol_name) = lower(?4)) DESC, \
                  (lower(s.qualified_name) = lower(?4)) DESC, \
                  (substr(lower(s.qualified_name), 1, length(?4)) = lower(?4)) DESC, \
                  (substr(lower(s.symbol_name), 1, length(?4)) = lower(?4)) DESC, \
                  length(s.symbol_name), s.symbol_name, f.path, s.line_no \
         LIMIT ?5"
    ))?;
    let view_id = view.map_or(0, |v| v.id);
    let rows = stmt
        .query_map(params![org, view_id, like_escape(q), q, SEARCH_LIMIT, prefix], |r| row_json(r, true))?;
    let mut rows = rows.collect::<Result<Vec<_>, _>>()?;
    let words = query_words(q);
    let room = (SEARCH_LIMIT as usize).saturating_sub(rows.len());
    if words.is_empty() || room == 0 {
        return Ok((rows, None));
    }
    // The name matches are in `rows` already, so they are left out here.
    let mut ranking = Ranking::new(&words);
    symbol_texts(conn, org, view_id, prefix, &like_escape(q), |t| ranking.add(&t))?;
    let found = ranking.best(room);
    for (path, id) in &found {
        rows.extend(symbol(conn, org, view_id, path, *id)?.map(symbol_json));
    }
    Ok((rows, Some(found.len())))
}

async fn index_status(ctx: ToolCtx, a: StatusArgs) -> UaResult<Value> {
    let (sb, org) = (sandbox_default_only(&ctx)?, ctx.caller.org_id.clone());
    let target = resolve_in_root(&a.path, std::slice::from_ref(&sb.root), false)?;
    target_kind(&sb, &target, &a.path)?;
    let prefix = rel_slash(&sb.root, &target);
    let shown = if prefix.is_empty() { dot() } else { prefix.clone() };
    let read = move |c: &Connection, view: Option<&View>| {
        store_index_status(c, &org, view.map_or(0, |v| v.id), &prefix)
    };
    let (status, check) = read_checked(&ctx, &sb, &target, false, read).await?;
    let view = check.view.as_ref();
    let mut out = json!({
        "workspace": workspace_key(&sb),
        "path": shown,
        "index_version": 3,
        "view": view.map(view_json),
        "refreshed_at": view.map(|v| v.refreshed_at.as_str()),
        "refresh_result": view.map(|v| v.refresh_result.as_str()),
        "freshness": check.json(true),
        "files_indexed": status.files_indexed,
        "symbols_indexed": status.symbols_indexed,
        "references_indexed": status.references_indexed,
        "files_with_truncated_refs": status.files_with_truncated_refs,
        "latest_indexed_at": status.latest_indexed_at,
        "degraded": status.files_indexed == 0,
        "degraded_reasons": if status.files_indexed == 0 { vec!["nothing_indexed"] } else { vec![] },
    });
    if status.files_indexed == 0 {
        out["note"] = json!(NOTHING_INDEXED);
    }
    Ok(out)
}

/// Files among `indexed` whose bytes no longer hash to what was indexed. A
/// file that is gone, or cannot be read beneath the root, counts as changed.
/// The size is compared first, so a file is read and hashed only when its
/// size still matches the record.
pub(super) fn changed_files(sb: &Sandbox, indexed: &[(String, Option<IndexedContent>)]) -> Vec<String> {
    indexed
        .iter()
        .filter(|(rel, rec)| {
            // The path is not in the view any more.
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
    let target = resolve_in_root(&a.path, std::slice::from_ref(&sb.root), false)?;
    target_kind(&sb, &target, &a.path)?;
    let prefix = rel_slash(&sb.root, &target);
    let symbol = a.symbol.trim().to_string();
    if symbol.is_empty() {
        return Err(UaError::invalid("symbol must not be empty"));
    }
    let (name, prefix_db) = (symbol.clone(), prefix.clone());
    let read = move |c: &Connection, view: Option<&View>| {
        let id = view.map_or(0, |v| v.id);
        let rows = store_reference_candidates(c, &org, id, &name, &prefix_db)?;
        let counts = reference_counts(c, &org, id, &name, &prefix_db)?;
        let status = store_index_status(c, &org, id, &prefix_db)?;
        let files: BTreeSet<&str> = rows.iter().map(|r| r.file_path.as_str()).collect();
        let indexed = files
            .into_iter()
            .map(|f| Ok((f.to_string(), indexed_content(c, &org, id, f)?)))
            .collect::<UaResult<Vec<_>>>()?;
        Ok((rows, counts, status, indexed))
    };
    let ((rows, counts, status, indexed), check) = read_checked(&ctx, &sb, &target, false, read).await?;
    let changed = check.changed_among(sb, indexed).await?;
    let view = check.view.as_ref();

    let nothing_indexed = status.files_indexed == 0;
    let mut reasons: Vec<&str> = Vec::new();
    if nothing_indexed {
        reasons.push("nothing_indexed");
    }
    if status.files_with_truncated_refs > 0 {
        reasons.push("references_truncated");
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
    } else if counts.definitions > 0 || counts.declared_in_view {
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
            "view": view.map(view_json),
            "files_with_truncated_refs": status.files_with_truncated_refs,
            "latest_indexed_at": status.latest_indexed_at,
        },
        "freshness": check.json(page.max_tokens.is_none()),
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
        &view_state(view),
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

fn load_map_symbols(conn: &Connection, org: &str, view: i64) -> UaResult<Vec<MapSym>> {
    let mut stmt = conn.prepare(
        "SELECT f.path, b.language, s.symbol_name, s.symbol_type, s.symbol_kind, s.parent_name, s.signature, \
         s.docstring, s.line_no FROM code_view_files f \
         JOIN code_blobs b ON b.org_id = f.org_id AND b.id = f.blob_id \
         JOIN code_blob_symbols s ON s.org_id = f.org_id AND s.blob_id = f.blob_id \
         WHERE f.org_id = ?1 AND f.view_id = ?2 ORDER BY f.path, s.id",
    )?;
    let rows = stmt
        .query_map(params![org, view], |r| {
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

    let org = ctx.caller.org_id.clone();
    let read = move |c: &Connection, view: Option<&View>| {
        let id = view.map_or(0, |v| v.id);
        Ok((store_index_status(c, &org, id, "")?.files_indexed, load_map_symbols(c, &org, id)?))
    };
    let ((files, syms), check) = read_checked(&ctx, &sb, &target, false, read).await?;
    let path = a.path.clone();
    let map = blocking(move || Ok(render_map(&path, &prefix, syms, budget))).await?;
    let mut out = json!({
        "workspace": ws,
        "path": a.path,
        "view": check.view.as_ref().map(view_json),
        "freshness": check.json(true),
        "token_budget": budget,
        "estimated_tokens": estimate_tokens(&map),
        "repo_map": map,
        "degraded": files == 0,
        "degraded_reasons": if files == 0 { vec!["nothing_indexed"] } else { vec![] },
    });
    if files == 0 {
        out["note"] = json!(NOTHING_INDEXED);
    }
    Ok(out)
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
             A path in a git worktree the workspace walk skips (.worktrees/<name>) indexes that worktree as \
             its own view; contents another checkout already holds are not stored twice (files_shared). \
             Returns {workspace, path, view: {root, revision}, files_indexed, files_shared, \
             symbols_indexed, references_indexed, calls_indexed, files_unchanged, files_removed, \
             views_dropped, classes, functions, methods, languages, degraded, \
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
             parent, signature, docstring, line_no}], degraded, source, freshness} (or format/compact when compact, and \
             next_cursor when budgeted).",
            list_symbols,
        )
        .family("code")
        .read_only(),
    );
    r.add(
        tool(
            "fs_search_symbols",
            "Search indexed symbols of this workspace by short name or qualified name substring \
             (exact and prefix matches first, max 100). Several words separated by spaces also find \
             declarations whose name, qualified name, signature or docstring has at least half of them \
             (and two), best match first, after the substring matches. semantic=true is accepted but answered with \
             the name match and a note. Optional path narrows the subtree, or searches an indexed \
             worktree. Supports optional max_tokens, cursor, and format=json|compact. \
             Returns {results: [{file_path, language, name, \
             qualified_name, type, kind, parent, signature, docstring, line_no}], degraded, freshness, \
             [words: {searched, results}], [semantic, note]} (or format/compact when compact, and next_cursor when budgeted).",
            search_symbols,
        )
        .family("code")
        .read_only(),
    );
    r.add(
        tool(
            "fs_repo_map",
            "Markdown map of the codebase under a workspace path: files ranked by PageRank over \
             containment and name references, with their classes and function signatures, trimmed to \
             token_budget (default 1000). Reads the code index and never builds it: run fs_index_symbols \
             first. Returns {workspace, path, view, freshness, token_budget, estimated_tokens, repo_map, degraded, \
             degraded_reasons, [note]}.",
            repo_map,
        )
        .family("code")
        .read_only(),
    );
    r.add(
        tool(
            "fs_index_status",
            "Report the stored qualified code index for a workspace path: indexed files, symbols, \
             reference candidates, files with truncated reference maps, the latest index time, and the view \
             (checkout) that answers for the path with its revision and last refresh. freshness: {state: \
             current|stale|unknown, revision, changed, added, removed, paths, [reason], [refresh]} compares \
             the index with the files under the path now; the other code tools return it too. On stale, run \
             fs_index_symbols and ask again. Writes nothing. Returns {workspace, path, index_version, view: {root, revision}, \
             refreshed_at, refresh_result, freshness, files_indexed, symbols_indexed, references_indexed, \
             files_with_truncated_refs, latest_indexed_at, degraded, degraded_reasons, [note]}.",
            index_status,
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
             evidence}], total, truncated, absence, index: {view, files_indexed, files_with_truncated_refs, \
             latest_indexed_at}, freshness, changed_files, degraded, degraded_reasons, \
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
