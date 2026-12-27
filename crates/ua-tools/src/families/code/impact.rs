//! `fs_change_impact`: what a change can break.
//!
//! A diff is first turned into the declarations it adds, changes or removes,
//! by parsing each file before and after it. Their callers then come from the
//! code index as in `fs_call_graph`. A file the diff cannot be split for
//! counts as changed whole, and the answer says so.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::time::{Duration, Instant};

use rusqlite::Connection;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::safety::resolve_in_root;
use ua_core::{UaError, UaResult};
use ua_graph::code_links::Change;
use ua_store::code_calls::{Declaration, call_index_status, declarations_in};
use ua_store::code_symbols::{IndexedContent, index_status, indexed_content, reference_counts};
use ua_store::code_views::View;

use super::call_graph::{
    Follow, Graph, MAX_DEPTH, MAX_LIMIT, MinEvidence, Row, callers, crate_root, declaration_json, dir_of,
    index_json, index_reasons, row_json, yes,
};
use super::calls::EXTRACTOR_VERSION;
use super::changes::{Side, compare};
use super::checkout::Checkouts;
use super::compact::{OutputFormat, PageArgs, RowSchema, apply_paging, query_fingerprint, view_state};
use super::diff::{self, FilePatch, MAX_DIFF_BYTES, Version};
use super::freshness::read_checked;
use super::index::{INDEX_FILE_MAX_BYTES, dot, rel_slash, source, target_kind};
use super::lang::Lang;
use crate::families::workspace::beneath::Kind;
use crate::families::workspace::{Sandbox, read_regular, sandbox_default_only};
use crate::registry::{Registry, ToolCtx, blocking, tool};

const DEFAULT_LIMIT: usize = 100;
/// Files of one change that are looked at, in its order.
const MAX_FILES: usize = 200;
/// Changed declarations whose callers are followed.
const MAX_CHANGED: usize = 500;
/// Changed declarations, and files with tests, that an answer lists.
const MAX_CHANGED_LISTED: usize = 100;
const MAX_TEST_FILES: usize = 50;
/// The same, and files, under `max_tokens`, where only rows can be trimmed.
const MAX_LISTED_BUDGETED: usize = 20;
/// Call sites read for one answer.
const MAX_SITES: usize = 200_000;
/// Longest the files of a diff may take to read and parse.
const PARSE_BUDGET: Duration = Duration::from_secs(5);

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeImpactArgs {
    /// A unified diff, such as the output of `git diff`, at most 1 MiB. It may
    /// be applied to the files already or not. Give this or `files`.
    #[serde(default)]
    pub diff: Option<String>,
    /// Changed files, when there is no diff. Every declaration in them counts
    /// as changed.
    #[serde(default)]
    pub files: Option<Vec<String>>,
    /// Directory the paths in `diff` or `files` are relative to (default "."):
    /// the root of the repository or of the worktree. Callers are looked for
    /// in the whole view that holds it.
    #[serde(default = "dot")]
    pub path: String,
    /// How many calls away to follow, 1 to 5 (default 2). Only `scoped` calls
    /// are followed further.
    #[serde(default = "two")]
    pub depth: u32,
    /// `syntactic` (default) also returns calls matched by name alone; `scoped`
    /// leaves them out and counts them.
    #[serde(default)]
    pub min_evidence: MinEvidence,
    /// Include callers in test code (default true); they are marked `in_test`.
    #[serde(default = "yes")]
    pub include_tests: bool,
    /// Return only callers in test code: the tests that reach the change.
    #[serde(default)]
    pub only_tests: bool,
    /// Most rows returned (default 100, maximum 500).
    #[serde(default)]
    pub limit: Option<usize>,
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

fn two() -> u32 {
    2
}

/// `path` without `.` and empty parts, or `None` when it is absolute, goes up
/// or names nothing.
pub(super) fn relative(path: &str) -> Option<String> {
    if path.starts_with('/') || path.contains(['\0', '\\']) {
        return None;
    }
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
    (!parts.is_empty() && !parts.contains(&"..")).then(|| parts.join("/"))
}

// ---------------------------------------------------------------------------
// From a diff to declarations
// ---------------------------------------------------------------------------

/// A declaration the change touches. Paths are relative to the workspace.
#[derive(Debug, Clone)]
struct Changed {
    /// `None` when the change adds it.
    old: Option<String>,
    /// `None` when the change removes it.
    new: Option<String>,
    change: Change,
    /// As the diff shows it; `id` means nothing.
    declared: Declaration,
}

impl Changed {
    /// Where the index may hold it, whether or not it has seen the change.
    fn paths(&self) -> impl Iterator<Item = &str> {
        [self.new.as_deref(), self.old.as_deref().filter(|o| self.new.as_deref() != Some(*o))]
            .into_iter()
            .flatten()
    }

    /// What the same declaration keeps when it moves to another file. Names
    /// follow the path except in a Go package and at the root of a Rust module.
    fn identity(&self, repo: &str) -> (String, String, String) {
        let path = self.new.as_deref().or(self.old.as_deref()).unwrap_or_default();
        let place = match self.declared.language.as_str() {
            "go" => dir_of(path),
            "rust" => crate_root(path),
            _ => "",
        };
        (repo.to_string(), place.to_string(), self.declared.qualified_name.clone())
    }
}

/// How one changed file was turned into declarations.
#[derive(Debug, Clone)]
enum Mapping {
    /// By comparing its two versions.
    Compared { applied: Option<bool>, symbols: usize, outside: bool },
    /// It could not be: every declaration the index has for it counts.
    Whole(&'static str),
    /// Not a language the index covers.
    NotCode,
}

#[derive(Debug, Clone)]
struct ChangedFile {
    old: Option<String>,
    new: Option<String>,
    mapping: Mapping,
}

impl ChangedFile {
    fn path(&self) -> &str {
        self.new.as_deref().or(self.old.as_deref()).unwrap_or_default()
    }

    fn json(&self) -> Value {
        let change = match (&self.old, &self.new) {
            (None, _) => "added",
            (_, None) => "removed",
            (Some(o), Some(n)) if o != n => "renamed",
            _ => "modified",
        };
        let mut v = json!({ "file_path": self.path(), "change": change });
        if change == "renamed" {
            v["old_path"] = json!(self.old);
        }
        match &self.mapping {
            Mapping::Compared { applied, symbols, outside } => {
                v["mapping"] = json!("symbols");
                v["symbols"] = json!(symbols);
                if *outside {
                    v["outside_declarations"] = json!(true);
                }
                if let Some(applied) = applied {
                    v["applied"] = json!(applied);
                }
            }
            Mapping::Whole(why) => {
                v["mapping"] = json!("whole_file");
                v["reason"] = json!(why);
            }
            Mapping::NotCode => v["mapping"] = json!("not_code"),
        }
        v
    }
}

/// A change, before the index is asked about it.
#[derive(Debug, Default)]
struct Prepared {
    files_total: usize,
    files: Vec<ChangedFile>,
    changed: Vec<Changed>,
    /// Some files were not compared for lack of time.
    time_cut: bool,
}

/// Both versions of a patched file, and whether the disk holds the new one.
fn versions(sb: &Sandbox, f: &FilePatch) -> Result<(Side, Side, Option<bool>), &'static str> {
    if let Some(reason) = f.opaque {
        return Err(reason);
    }
    let (old, new) = match (&f.old, &f.new) {
        (None, _) => return Ok((Side::Absent, Side::Text(f.whole(Version::New)), None)),
        (_, None) => return Ok((Side::Text(f.whole(Version::Old)), Side::Absent, None)),
        (Some(old), Some(new)) => (old, new),
    };
    let read = |rel: &str| -> Result<String, &'static str> {
        let p = sb.root.join(rel);
        source(&sb.root, &p).ok_or("file_not_found")?;
        let bytes = read_regular(&sb.root, &p, INDEX_FILE_MAX_BYTES).map_err(|_| "file_not_readable")?;
        String::from_utf8(bytes).map_err(|_| "not_text")
    };
    let at_new = read(new);
    if let Ok(text) = &at_new
        && let Some(before) = f.turn(text, Version::New)
    {
        return Ok((Side::Text(before), Side::Text(text.clone()), Some(true)));
    }
    let at_old = if old == new { at_new } else { read(old).or(at_new) };
    let text = at_old?;
    let after = f.turn(&text, Version::Old).ok_or("diff_does_not_fit")?;
    Ok((Side::Text(text), Side::Text(after), Some(false)))
}

/// Turn a diff's files, whose paths are relative to the workspace by now,
/// into changed declarations.
fn prepare(sb: &Sandbox, patches: Vec<FilePatch>, budget: Duration) -> Prepared {
    let started = Instant::now();
    let mut out = Prepared { files_total: patches.len(), ..Prepared::default() };
    let mut times: HashMap<String, usize> = HashMap::new();
    for p in
        patches.iter().flat_map(|f| f.old.iter().chain(f.new.as_ref().filter(|n| f.old.as_ref() != Some(n))))
    {
        *times.entry(p.clone()).or_default() += 1;
    }
    let mut checkouts = Checkouts::new(&sb.root);
    let mut identities = Vec::new();
    for f in patches.into_iter().take(MAX_FILES) {
        let mut file = ChangedFile { old: f.old.clone(), new: f.new.clone(), mapping: Mapping::NotCode };
        let language = Lang::from_path(Path::new(file.path()));
        // One of several patches of a file says nothing about the whole of it.
        let repeated = f.old.iter().chain(&f.new).any(|p| times.get(p).is_some_and(|n| *n > 1));
        let found = match language {
            None => {
                out.files.push(file);
                continue;
            }
            Some(_) if repeated => Err("file_repeated"),
            Some(_) if started.elapsed() >= budget => {
                out.time_cut = true;
                Err("time_budget")
            }
            Some(lang) => versions(sb, &f).and_then(|(before, after, applied)| {
                let mut locate = |p: &Option<String>| {
                    let p = p.as_deref().unwrap_or(file.path());
                    checkouts.locate(&sb.root.join(p))
                };
                let ((_, old_rel), (repo, new_rel)) = (locate(&f.old), locate(&f.new));
                let found = compare(&old_rel, &before, &new_rel, &after).ok_or("parse_failed")?;
                Ok((lang, repo, old_rel, new_rel, applied, found))
            }),
        };
        file.mapping = match found {
            Err(why) => Mapping::Whole(why),
            Ok((lang, repo, old_rel, new_rel, applied, found)) => {
                let symbols = found.symbols.len();
                for s in found.symbols {
                    let removed = s.change == Change::Removed;
                    let (path, rel) = if removed { (&f.old, &old_rel) } else { (&f.new, &new_rel) };
                    let c = Changed {
                        old: f.old.clone().filter(|_| s.change != Change::Added),
                        new: f.new.clone().filter(|_| !removed),
                        change: s.change,
                        declared: Declaration {
                            id: 0,
                            file_path: path.clone().unwrap_or_default(),
                            repo_path: rel.clone(),
                            language: lang.name().to_string(),
                            name: s.declared.name,
                            qualified_name: s.qualified_name,
                            kind: s.declared.kind.to_string(),
                            parent: s.declared.parent,
                            line_no: i64::try_from(s.declared.line).unwrap_or(i64::MAX),
                            abstract_parent: s.declared.abstract_parent,
                        },
                    };
                    identities.push(c.identity(&repo));
                    out.changed.push(c);
                }
                Mapping::Compared { applied, symbols, outside: found.outside }
            }
        };
        out.files.push(file);
    }
    join_moved(&mut out.changed, &identities);
    out
}

/// One declaration removed from one file and added to another under the same
/// name is one that moved. Left as two, they would compete for its calls.
fn join_moved(changed: &mut Vec<Changed>, identities: &[(String, String, String)]) {
    let mut ends: HashMap<_, (Vec<usize>, Vec<usize>)> = HashMap::new();
    for (i, c) in changed.iter().enumerate() {
        let (from, to) = ends.entry(&identities[i]).or_default();
        match c.change {
            Change::Removed => from.push(i),
            Change::Added => to.push(i),
            Change::Modified => {}
        }
    }
    let mut gone = HashSet::new();
    for (from, to) in ends.into_values() {
        if let ([from], [to]) = (&from[..], &to[..]) {
            changed[*to].old = changed[*from].old.clone();
            changed[*to].change = Change::Modified;
            gone.insert(*from);
        }
    }
    let mut i = 0;
    changed.retain(|_| {
        i += 1;
        !gone.contains(&(i - 1))
    });
}

// ---------------------------------------------------------------------------
// From declarations to callers
// ---------------------------------------------------------------------------

/// A declaration the answer starts from.
struct Start {
    declared: Declaration,
    change: &'static str,
    moved_from: Option<String>,
    in_index: bool,
}

struct Impact {
    body: Value,
    files: Vec<(String, Option<IndexedContent>)>,
    reasons: Vec<&'static str>,
}

/// The declarations of a change as the index knows them. One it does not hold
/// (removed and already refreshed away, or not there yet) is supposed, for
/// this answer only.
fn starts(g: &mut Graph<'_>, p: &Prepared) -> UaResult<(Vec<Start>, usize)> {
    let mut out: Vec<Start> = Vec::new();
    let mut total = 0;
    let mut seen = HashSet::new();
    for c in &p.changed {
        let named = g.declared(&c.declared.name)?;
        let mut found: Vec<Declaration> = Vec::new();
        for path in c.paths() {
            found = named
                .iter()
                .filter(|d| d.file_path == path && d.qualified_name == c.declared.qualified_name)
                .cloned()
                .collect();
            if !found.is_empty() {
                break;
            }
        }
        let in_index = !found.is_empty();
        total += found.len().max(1);
        if out.len() >= MAX_CHANGED {
            continue;
        }
        if !in_index {
            found.push(g.suppose(c.declared.clone())?);
        }
        let moved_from = c.old.clone().filter(|o| c.new.as_ref().is_some_and(|n| n != o));
        for declared in found {
            if seen.insert(declared.id) {
                let change = c.change.as_str();
                out.push(Start { declared, change, moved_from: moved_from.clone(), in_index });
            }
        }
    }
    for f in p.files.iter().filter(|f| matches!(f.mapping, Mapping::Whole(_))) {
        for path in f.new.iter().chain(f.old.iter().filter(|o| f.new.as_ref() != Some(o))) {
            let found = declarations_in(g.conn, g.org, g.view, path)?;
            if found.is_empty() {
                continue;
            }
            for d in found {
                let declared = g.numbered(d);
                if seen.insert(declared.id) {
                    total += 1;
                    if out.len() < MAX_CHANGED {
                        out.push(Start { declared, change: "unknown", moved_from: None, in_index: true });
                    }
                }
            }
            break;
        }
    }
    out.truncate(MAX_CHANGED);
    Ok((out, total))
}

/// One row for each caller and evidence, at its smallest distance.
fn nearest(rows: impl IntoIterator<Item = Row>) -> Vec<Row> {
    let mut out: BTreeMap<(Option<String>, String, Option<i64>, bool), Row> = BTreeMap::new();
    // `callers` keeps its rows by depth first, so the nearest comes first.
    for r in rows {
        match out.entry((r.name.clone(), r.file.clone(), r.line, r.scoped)) {
            std::collections::btree_map::Entry::Vacant(e) => drop(e.insert(r)),
            std::collections::btree_map::Entry::Occupied(mut e) => {
                let kept = e.get_mut();
                kept.lines.extend(r.lines);
                kept.of.extend(r.of);
                kept.sites += r.sites;
                kept.passed_only &= r.passed_only;
                kept.in_test |= r.in_test;
                kept.candidates = kept.candidates.max(r.candidates);
            }
        }
    }
    out.into_values().collect()
}

fn answer(
    conn: &Connection,
    org: &str,
    view: Option<&View>,
    a: &ChangeImpactArgs,
    prefix: &str,
    p: &Prepared,
) -> UaResult<Impact> {
    let view_id = view.map_or(0, |v| v.id);
    let budgeted = a.max_tokens.is_some();
    let status = call_index_status(conn, org, view_id, EXTRACTOR_VERSION)?;
    let nothing_indexed = index_status(conn, org, view_id, prefix)?.files_indexed == 0;
    let mut reasons = index_reasons(&status, nothing_indexed);
    if p.files_total > p.files.len() {
        reasons.push("changed_files_truncated");
    }
    if p.files.iter().any(|f| matches!(f.mapping, Mapping::Whole(_))) {
        reasons.push("whole_file_mapping");
    }
    if p.time_cut {
        reasons.push("time_budget");
    }
    let mut g = Graph::new(conn, org, view_id, MAX_SITES);
    // Without an index under `path`, another checkout's view would answer.
    let (starts, changed_total) =
        if nothing_indexed { (Vec::new(), p.changed.len()) } else { starts(&mut g, p)? };
    if !nothing_indexed && changed_total > starts.len() {
        reasons.push("changed_symbols_cut");
    }

    let follow = Follow { depth: a.depth, min_evidence: a.min_evidence, include_tests: a.include_tests };
    let from: Vec<Declaration> = starts.iter().map(|s| s.declared.clone()).collect();
    let walk = callers(&mut g, &follow, &from)?;
    if walk.expansion_cut {
        reasons.push("expansion_cut");
    }
    if g.sites_cut {
        reasons.push("sites_cut");
    }
    let mut rows = nearest(walk.rows.into_values());
    let found_any = !rows.is_empty();
    let mut by_distance: BTreeMap<u32, [usize; 3]> = BTreeMap::new();
    let mut test_files: BTreeSet<String> = BTreeSet::new();
    for r in &rows {
        let n = by_distance.entry(r.depth).or_default();
        n[usize::from(!r.scoped)] += 1;
        if r.in_test {
            n[2] += 1;
            test_files.insert(r.file.clone());
        }
    }
    let before = rows.len();
    if a.only_tests {
        rows.retain(|r| r.in_test);
    }
    let not_in_test = before - rows.len();
    rows.sort_by(|x, y| {
        (x.depth, !x.scoped, x.in_test, &x.file, x.line, &x.name)
            .cmp(&(y.depth, !y.scoped, y.in_test, &y.file, y.line, &y.name))
    });
    let limit = a.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    let total = rows.len();
    rows.truncate(limit);

    let own: HashSet<(&str, &str, i64)> =
        from.iter().map(|d| (d.qualified_name.as_str(), d.file_path.as_str(), d.line_no)).collect();
    let mut files: BTreeSet<String> = starts
        .iter()
        .filter(|s| s.in_index)
        .map(|s| s.declared.file_path.clone())
        .chain(p.files.iter().map(|f| f.path().to_string()))
        .collect();
    let results: Vec<Value> = rows
        .iter()
        .map(|r| {
            files.insert(r.file.clone());
            let mut v = row_json(r);
            v["calls_symbol"] = json!(r.of);
            if let (Some(name), Some(line)) = (&r.name, r.line)
                && own.contains(&(name.as_str(), r.file.as_str(), line))
            {
                v["also_changed"] = json!(true);
            }
            v
        })
        .collect();

    let listed = if budgeted { MAX_LISTED_BUDGETED } else { MAX_CHANGED_LISTED };
    let changed = starts
        .iter()
        .take(listed)
        .map(|s| {
            let d = &s.declared;
            let mut v = declaration_json(d);
            v["change"] = json!(s.change);
            v["in_index"] = json!(s.in_index);
            if let Some(from) = &s.moved_from {
                v["moved_from"] = json!(from);
            }
            if !matches!(d.kind.as_str(), "function" | "method" | "macro") {
                // Types are used in ways that are not calls.
                let n = reference_counts(conn, org, view_id, &d.name, "")?.references;
                v["referenced_in_files"] = json!(n);
            }
            Ok(v)
        })
        .collect::<UaResult<Vec<_>>>()?;

    let absence = if nothing_indexed {
        json!("nothing_indexed")
    } else if starts.is_empty() {
        json!("no_declaration_changed")
    } else if !found_any {
        json!("no_calls_found")
    } else if total == 0 {
        json!("no_test_callers_found")
    } else {
        Value::Null
    };
    let omitted = walk.omitted;
    let mut body = json!({
        "changed": changed,
        "changed_total": changed_total,
        "files": p.files.iter().take(if budgeted { MAX_LISTED_BUDGETED } else { MAX_FILES })
            .map(ChangedFile::json).collect::<Vec<_>>(),
        "files_total": p.files_total,
        "files_considered": p.files.len(),
        "depth": a.depth,
        "results": results,
        "total": total,
        "truncated": total > limit,
        "by_distance": by_distance.iter().map(|(depth, [scoped, syntactic, in_test])| json!({
            "depth": depth, "scoped": scoped, "syntactic": syntactic, "in_test": in_test,
        })).collect::<Vec<_>>(),
        "test_files_total": test_files.len(),
        "omitted": {
            "below_min_evidence": omitted.below_min_evidence,
            "in_test": omitted.in_test,
            "not_in_test": not_in_test,
            "values_matched_by_name": omitted.values_matched_by_name,
            "name_only_past_first_step": omitted.name_only_past_first_step,
            "resolved_elsewhere": omitted.resolved_elsewhere,
            "over_limit": total.saturating_sub(limit),
        },
        "absence": absence,
        "index": index_json(view, &status),
        "note": "callers the index found, not all there can be: calls through reflection, generated code or \
                 another repository, uses that are not calls, and edits since the index was refreshed are not \
                 in it. Few or no rows do not mean the change is safe",
    });
    if !budgeted {
        body["test_files"] = json!(test_files.iter().take(MAX_TEST_FILES).collect::<Vec<_>>());
    }
    let files = files
        .into_iter()
        .map(|f| Ok((f.clone(), indexed_content(conn, org, view_id, &f)?)))
        .collect::<UaResult<Vec<_>>>()?;
    Ok(Impact { body, files, reasons })
}

/// The changed files as patches; a file given by name alone has no text.
fn patches(a: &ChangeImpactArgs) -> UaResult<Vec<FilePatch>> {
    match (&a.diff, &a.files) {
        (Some(d), None) => diff::parse(d),
        (None, Some(files)) => {
            if files.iter().map(String::len).sum::<usize>() > MAX_DIFF_BYTES {
                return Err(UaError::invalid(format!("files is larger than {MAX_DIFF_BYTES} bytes")));
            }
            let mut seen = HashSet::new();
            let mut out = Vec::new();
            for f in files {
                let p = relative(f).ok_or_else(|| {
                    UaError::invalid(format!(
                        "file {f:?} must be relative, without `..`, to the directory in path"
                    ))
                })?;
                if seen.insert(p.clone()) {
                    out.push(FilePatch { old: Some(p.clone()), new: Some(p), ..FilePatch::default() });
                }
            }
            if out.is_empty() {
                return Err(UaError::invalid("files must not be empty"));
            }
            Ok(out)
        }
        _ => Err(UaError::invalid("give either diff or files")),
    }
}

async fn change_impact(ctx: ToolCtx, a: ChangeImpactArgs) -> UaResult<Value> {
    let page = PageArgs::new(a.max_tokens, a.cursor.clone(), a.format);
    page.validate()?;
    if !(1..=MAX_DEPTH).contains(&a.depth) {
        return Err(UaError::invalid(format!("depth must be between 1 and {MAX_DEPTH}")));
    }
    if a.only_tests && !a.include_tests {
        return Err(UaError::invalid("only_tests needs include_tests"));
    }
    let (sb, org) = (sandbox_default_only(&ctx)?, ctx.caller.org_id.clone());
    let target = resolve_in_root(&a.path, std::slice::from_ref(&sb.root), false)?;
    if target_kind(&sb, &target, &a.path)? != Kind::Dir {
        return Err(UaError::invalid("path must be the directory the changed paths are relative to"));
    }
    let prefix = rel_slash(&sb.root, &target);

    let mut list = patches(&a)?;
    for p in list.iter_mut().flat_map(|f| [&mut f.old, &mut f.new]).flatten() {
        if !prefix.is_empty() {
            *p = format!("{prefix}/{p}");
        }
    }
    let whole = a.files.is_some();
    let (root, input) = (sb.clone(), query_fingerprint(&json!({ "diff": a.diff, "files": a.files })));
    let prepared = blocking(move || {
        if !whole {
            return Ok(prepare(&root, list, PARSE_BUDGET));
        }
        let mapping = |p: &Option<String>| match p.as_deref().and_then(|p| Lang::from_path(Path::new(p))) {
            Some(_) => Mapping::Whole("no_diff"),
            None => Mapping::NotCode,
        };
        Ok(Prepared {
            files_total: list.len(),
            files: list
                .into_iter()
                .take(MAX_FILES)
                .map(|f| ChangedFile { mapping: mapping(&f.new), old: f.old, new: f.new })
                .collect(),
            ..Prepared::default()
        })
    })
    .await?;
    let q_hash = query_fingerprint(&json!({
        "input": input,
        "path": prefix,
        "depth": a.depth,
        "min_evidence": if a.min_evidence == MinEvidence::Scoped { "scoped" } else { "syntactic" },
        "include_tests": a.include_tests,
        "only_tests": a.only_tests,
        "limit": a.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT),
    }));
    // The changed files are read from disk, so they are part of the state too.
    let read_state = query_fingerprint(&json!(format!("{prepared:?}")));

    let read = move |c: &Connection, view: Option<&View>| answer(c, &org, view, &a, &prefix, &prepared);
    let (Impact { mut body, files, mut reasons }, check) =
        read_checked(&ctx, &sb, &target, true, read).await?;
    let changed = check.changed_among(sb, files).await?;
    if !changed.is_empty() {
        reasons.push("files_changed");
    }
    body["freshness"] = check.json(page.max_tokens.is_none());
    body["changed_files"] = json!(changed);
    body["degraded"] = json!(!reasons.is_empty());
    body["degraded_reasons"] = json!(reasons);
    apply_paging(
        body,
        "results",
        RowSchema::CallGraph,
        "fs_change_impact",
        &q_hash,
        &format!("{}:{read_state}", view_state(check.view.as_ref())),
        &page,
    )
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "fs_change_impact",
            "What a change can break, from the code index (run fs_index_symbols first): send a unified diff \
             (applied or not) or a list of files, get the declarations it adds, modifies or removes, their \
             callers by distance, and the tests that reach them (only_tests=true for those alone). path is \
             the directory the changed paths are relative to; depth 1-5. Evidence is scoped (the call fits \
             one declaration) or syntactic (only the name matches), as in fs_call_graph. A file that cannot \
             be compared counts as changed whole (mapping: whole_file). Everything left out is counted; few \
             or no rows never mean the change is safe. Supports max_tokens, cursor and format=json|compact. \
             Returns {changed: [{name, kind, file_path, line_no, change, in_index, [moved_from], \
             [referenced_in_files]}], changed_total, files, files_total, files_considered, depth, results: \
             [{name, file_path, line_no, depth, evidence, in_test, call_lines, calls, calls_symbol, \
             [also_changed], [passed_as_value], [candidates]}], total, truncated, by_distance, [test_files], \
             test_files_total, omitted, absence, index, freshness, changed_files, degraded, \
             degraded_reasons, note}.",
            change_impact,
        )
        .family("code")
        .read_only(),
    );
}
