//! `fs_call_graph`: who calls a declaration and what it calls.
//!
//! Call sites are stored as written (`calls`). This module decides, when the
//! question is asked, which current declaration each one can mean. A call is
//! `scoped` when its receiver, path, imports or file leave exactly one
//! declaration; otherwise it is `syntactic`: the name matches and that is all.
//! Whatever is left out of an answer is counted in it.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::rc::Rc;

use rusqlite::Connection;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::safety::resolve_in_root;
use ua_core::{UaError, UaResult};
use ua_store::code_calls::{
    CallIndexStatus, CallSiteRow, Declaration, ImportRow, StoredCall, bare_calls_in_file, call_index_status,
    calls_inside, calls_naming, declaration_at, declarations_in, declarations_named, imports_of,
};
use ua_store::code_symbols::{IndexedContent, index_status, indexed_content, reference_counts};
use ua_store::code_views::View;

use super::calls::EXTRACTOR_VERSION;
use super::compact::{
    OutputFormat, PageArgs, RowSchema, apply_call_path_format, apply_paging, query_fingerprint,
};
use super::freshness::read_edited;
use super::index::{dot, rel_slash, target_kind, view_json};
use super::overlay::Overlay;
use crate::families::workspace::sandbox_default_only;
use crate::registry::{Registry, ToolCtx, tool};

pub(super) const MAX_DEPTH: u32 = 5;
const DEFAULT_LIMIT: usize = 50;
pub(super) const MAX_LIMIT: usize = 500;
/// Declarations one question may start from.
const MAX_DECLARATIONS: usize = 50;
/// Call sites read for one name.
const MAX_SITES_PER_NAME: usize = 20_000;
/// Declarations expanded by one call, over all depths.
const MAX_EXPANDED: usize = 2_000;
/// First path segments of Go's standard library that a workspace directory is
/// likely to share a last segment with.
const GO_STD_ROOTS: &[&str] = &[
    "archive",
    "bufio",
    "bytes",
    "compress",
    "container",
    "context",
    "crypto",
    "database",
    "debug",
    "embed",
    "encoding",
    "errors",
    "expvar",
    "flag",
    "fmt",
    "go",
    "hash",
    "html",
    "image",
    "io",
    "iter",
    "log",
    "maps",
    "math",
    "mime",
    "net",
    "os",
    "path",
    "plugin",
    "reflect",
    "regexp",
    "runtime",
    "slices",
    "sort",
    "strconv",
    "strings",
    "sync",
    "syscall",
    "testing",
    "text",
    "time",
    "unicode",
    "unique",
    "unsafe",
];
/// Lines and undeclared names listed before only the count is given.
const MAX_LINES: usize = 10;
const MAX_UNDECLARED: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// What calls the symbol.
    #[default]
    Callers,
    /// What the symbol calls.
    Callees,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MinEvidence {
    /// Name matches and better.
    #[default]
    Syntactic,
    /// Only calls that fit exactly one declaration.
    Scoped,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CallGraphArgs {
    /// Short name (`count`) or a qualified name or its tail (`Inventory.count`).
    pub symbol: String,
    /// `callers` (default) or `callees`.
    #[serde(default)]
    pub direction: Direction,
    /// Directory or file the symbol is declared in (default "."). Callers are
    /// looked for in the whole view that holds it: the workspace, or the
    /// worktree the path is in.
    #[serde(default = "dot")]
    pub path: String,
    /// How many calls away to follow, 1 to 5 (default 1). Only `scoped` calls
    /// are followed further.
    #[serde(default = "one")]
    pub depth: u32,
    /// `syntactic` (default) also returns calls matched by name alone; `scoped`
    /// leaves them out and counts them.
    #[serde(default)]
    pub min_evidence: MinEvidence,
    /// Include callers in test code (default true); they are marked `in_test`.
    #[serde(default = "yes")]
    pub include_tests: bool,
    /// Most rows returned (default 50, maximum 500).
    #[serde(default)]
    pub limit: Option<usize>,
    /// Return one shortest chain of `scoped` calls from `symbol` to this symbol
    /// instead of a list. `direction` must be `callees`.
    #[serde(default)]
    pub to: Option<String>,
    /// Token budget for the whole serialized answer (~4 chars/token); trims
    /// whole rows and returns `next_cursor` when more remain.
    #[serde(default)]
    pub max_tokens: Option<i64>,
    /// Opaque continuation cursor returned by a previous budgeted call. Not
    /// supported together with `to`.
    #[serde(default)]
    pub cursor: Option<String>,
    /// Output representation: `json` (default) or `compact` (tab-separated text).
    #[serde(default)]
    pub format: Option<OutputFormat>,
}

impl CallGraphArgs {
    fn follow(&self) -> Follow {
        Follow { depth: self.depth, min_evidence: self.min_evidence, include_tests: self.include_tests }
    }
}

fn one() -> u32 {
    1
}

pub(super) fn yes() -> bool {
    true
}

/// How far a walk goes and what it keeps.
#[derive(Debug, Clone, Copy)]
pub(super) struct Follow {
    pub depth: u32,
    pub min_evidence: MinEvidence,
    pub include_tests: bool,
}

// ---------------------------------------------------------------------------
// Resolution
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    Rust,
    Python,
    Js,
    Go,
}

fn family(language: &str) -> Family {
    match language {
        "rust" => Family::Rust,
        "python" => Family::Python,
        "go" => Family::Go,
        _ => Family::Js,
    }
}

/// What one call site can mean, as indexes into the declarations of its name.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Meaning {
    Scoped(usize),
    /// The name matches these and nothing decides between them.
    Name(Vec<usize>),
    /// The source points somewhere other than the declarations we hold.
    Elsewhere,
}

/// `crates/ua-store/src/db.rs` is `[crates, ua_store, src, db]`.
fn components(path: &str) -> Vec<String> {
    let mut parts: Vec<String> = path.split('/').map(|p| p.replace('-', "_")).collect();
    if let Some(last) = parts.last_mut()
        && let Some((stem, _)) = last.split_once('.')
    {
        *last = stem.to_string();
    }
    if parts.last().is_some_and(|l| matches!(l.as_str(), "mod" | "lib" | "main" | "__init__" | "index")) {
        parts.pop();
    }
    parts
}

pub(super) fn dir_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(d, _)| d)
}

/// The part of a Rust path before `src/`, `tests/`, `benches/` or `examples/`.
pub(super) fn crate_root(path: &str) -> &str {
    let mut at = 0;
    let mut root = "";
    for part in path.split('/') {
        if matches!(part, "src" | "tests" | "benches" | "examples") {
            root = path[..at].trim_end_matches('/');
        }
        at += part.len() + 1;
    }
    root
}

fn capitalized(s: &str) -> bool {
    s.chars().next().is_some_and(char::is_uppercase)
}

fn is_free(d: &Declaration) -> bool {
    d.parent.is_none()
}

/// A declaration that can be called or constructed.
fn callable(d: &Declaration, form: &str, fam: Family) -> bool {
    if family(&d.language) != fam || (d.kind == "macro") != (form == "macro") {
        return false;
    }
    match form {
        "new" => d.kind == "class",
        _ => !matches!(d.kind.as_str(), "trait" | "interface" | "type" | "enum" | "union"),
    }
}

struct Site<'a> {
    file: &'a str,
    fam: Family,
    site: &'a CallSiteRow,
    imports: &'a [ImportRow],
}

/// How an import path relates to the workspace.
enum ModuleMatch {
    Found(Vec<usize>),
    /// It names this workspace, but not where these declarations are: a
    /// re-export, or a layout the path rules do not know.
    Inside,
    Outside,
}

impl Site<'_> {
    fn one_or_names(found: Vec<usize>) -> Meaning {
        if let [only] = found[..] { Meaning::Scoped(only) } else { Meaning::Name(found) }
    }

    /// The candidates (by index) whose file the module path can mean.
    fn module(&self, module: &str, decls: &[Declaration], among: &[usize]) -> ModuleMatch {
        let pick = |f: &dyn Fn(&Declaration) -> bool| -> Vec<usize> {
            among.iter().copied().filter(|i| f(&decls[*i])).collect()
        };
        let found = |v: Vec<usize>, inside: bool| match (v.is_empty(), inside) {
            (false, _) => ModuleMatch::Found(v),
            (true, true) => ModuleMatch::Inside,
            (true, false) => ModuleMatch::Outside,
        };
        // Exact module first, then a path that only contains the segments.
        let by_segments = |segs: &[String], extra: &dyn Fn(&Declaration) -> bool, relative: bool| {
            let exact = pick(&|d| extra(d) && components(&d.file_path).ends_with(segs));
            if !exact.is_empty() {
                return ModuleMatch::Found(exact);
            }
            let within = pick(&|d| {
                let comps = components(&d.file_path);
                let mut rest = comps.iter();
                extra(d) && segs.iter().all(|s| rest.any(|c| c == s))
            });
            let inside = relative
                || segs
                    .first()
                    .is_some_and(|s| among.iter().any(|i| components(&decls[*i].file_path).contains(s)));
            found(within, inside)
        };
        match self.fam {
            Family::Rust => {
                let mut segs: Vec<&str> = module.split("::").filter(|s| !s.is_empty()).collect();
                let relative = matches!(segs.first(), Some(&("crate" | "self" | "super")));
                let above = segs.iter().filter(|s| **s == "super").count();
                segs.retain(|s| !matches!(*s, "crate" | "self" | "super"));
                while segs.last().is_some_and(|s| capitalized(s)) {
                    segs.pop();
                }
                let segs: Vec<String> = segs.iter().map(|s| s.replace('-', "_")).collect();
                let root = crate_root(self.file);
                if !relative {
                    if segs.is_empty() {
                        return ModuleMatch::Outside;
                    }
                    return by_segments(&segs, &|_| true, false);
                }
                if segs.is_empty() && above > 0 {
                    // `use super::*` in an inline module means this file.
                    let here = pick(&|d| d.file_path == self.file);
                    if !here.is_empty() {
                        return ModuleMatch::Found(here);
                    }
                    let near = pick(&|d| dir_of(&d.file_path) == dir_of(self.file));
                    return found(near, true);
                }
                by_segments(&segs, &|d| crate_root(&d.file_path) == root, true)
            }
            Family::Python => {
                let dots = module.chars().take_while(|c| *c == '.').count();
                let segs: Vec<String> =
                    module.split('.').filter(|s| !s.is_empty()).map(str::to_string).collect();
                let mut base = dir_of(self.file);
                for _ in 1..dots {
                    base = dir_of(base);
                }
                by_segments(
                    &segs,
                    &|d| dots == 0 || base.is_empty() || d.file_path.starts_with(&format!("{base}/")),
                    dots > 0,
                )
            }
            Family::Js => {
                if module.starts_with('.') {
                    let mut parts: Vec<&str> =
                        dir_of(self.file).split('/').filter(|p| !p.is_empty()).collect();
                    for p in module.split('/') {
                        match p {
                            "." | "" => {}
                            ".." => {
                                parts.pop();
                            }
                            p => parts.push(p),
                        }
                    }
                    let want = components(&parts.join("/"));
                    return found(pick(&|d| components(&d.file_path) == want), true);
                }
                let segs: Vec<String> = module
                    .trim_start_matches(['@', '~'])
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .map(|s| s.replace('-', "_"))
                    .collect();
                by_segments(&segs, &|_| true, false)
            }
            Family::Go => {
                let path: Vec<&str> = module.split('/').collect();
                if path.first().is_some_and(|f| GO_STD_ROOTS.contains(f)) {
                    return ModuleMatch::Outside;
                }
                // `example.com/shop/rate` is `<root>/rate` where the module's
                // root directory also holds the importing file.
                let shared = |d: &Declaration| -> usize {
                    let dir: Vec<&str> = dir_of(&d.file_path).split('/').filter(|p| !p.is_empty()).collect();
                    let n = path.iter().rev().zip(dir.iter().rev()).take_while(|(a, b)| a == b).count();
                    let root = dir[..dir.len() - n].join("/");
                    let from = dir_of(self.file);
                    let holds = root.is_empty() || from == root || from.starts_with(&format!("{root}/"));
                    if holds { n } else { 0 }
                };
                let best = among.iter().map(|i| shared(&decls[*i])).max().unwrap_or(0);
                if best > 0 {
                    return ModuleMatch::Found(pick(&|d| shared(d) == best));
                }
                // The module's own root package has no directory to compare.
                let last = path.last().copied().unwrap_or_default();
                let root = pick(&|d| {
                    dir_of(&d.repo_path).is_empty() && d.qualified_name.split('.').next() == Some(last)
                });
                found(root, false)
            }
        }
    }

    /// Declarations of the called name on type `ty`.
    fn on_type(&self, ty: &str, decls: &[Declaration], among: &[usize]) -> Meaning {
        // The type may be imported under another name.
        let import = self.imports.iter().find(|i| i.local_name == ty && i.name != "*");
        let ty = import.map_or(ty, |i| if i.name == "default" { ty } else { i.name.as_str() });
        let own: Vec<usize> =
            among.iter().copied().filter(|i| decls[*i].parent.as_deref() == Some(ty)).collect();
        if own.is_empty() {
            // It may come from a trait, a base class or an embedded type.
            let inherited = self.fam != Family::Rust || among.iter().any(|i| decls[*i].abstract_parent);
            let methods: Vec<usize> = among.iter().copied().filter(|i| !is_free(&decls[*i])).collect();
            return if inherited && !methods.is_empty() {
                Meaning::Name(methods)
            } else {
                Meaning::Elsewhere
            };
        }
        if own.len() == 1 {
            return match import.map(|i| self.module(&i.module, decls, &own)) {
                Some(ModuleMatch::Outside) => Meaning::Elsewhere,
                _ => Meaning::Scoped(own[0]),
            };
        }
        let narrowed = |f: &dyn Fn(&Declaration) -> bool| -> Option<usize> {
            let v: Vec<usize> = own.iter().copied().filter(|i| f(&decls[*i])).collect();
            if let [only] = v[..] { Some(only) } else { None }
        };
        if let Some(i) = import {
            match self.module(&i.module, decls, &own) {
                ModuleMatch::Found(v) => return Self::one_or_names(v),
                ModuleMatch::Outside => return Meaning::Elsewhere,
                ModuleMatch::Inside => return Meaning::Name(own),
            }
        }
        narrowed(&|d| d.file_path == self.file)
            .or_else(|| narrowed(&|d| dir_of(&d.file_path) == dir_of(self.file)))
            .map_or(Meaning::Name(own), Meaning::Scoped)
    }

    fn by_import(&self, module: &str, decls: &[Declaration], among: &[usize]) -> Meaning {
        match self.module(module, decls, among) {
            ModuleMatch::Found(v) => Self::one_or_names(v),
            ModuleMatch::Inside if !among.is_empty() => Meaning::Name(among.to_vec()),
            _ => Meaning::Elsewhere,
        }
    }

    fn bare(&self, decls: &[Declaration], all: &[usize]) -> Meaning {
        let free: Vec<usize> = all.iter().copied().filter(|i| is_free(&decls[*i])).collect();
        if free.is_empty() {
            return Meaning::Elsewhere;
        }
        let within = |f: &dyn Fn(&Declaration) -> bool| -> Vec<usize> {
            free.iter().copied().filter(|i| f(&decls[*i])).collect()
        };
        let here = within(&|d| d.file_path == self.file);
        if !here.is_empty() {
            return Self::one_or_names(here);
        }
        let name = self.site.callee_name.as_str();
        if let Some(i) = self.imports.iter().find(|i| i.local_name == name) {
            return self.by_import(&i.module, decls, &free);
        }
        if self.site.form == "macro" {
            return Self::one_or_names(free);
        }
        let mut open = false;
        for i in self.imports.iter().filter(|i| i.local_name == "*") {
            match self.module(&i.module, decls, &free) {
                ModuleMatch::Found(v) => return Self::one_or_names(v),
                ModuleMatch::Inside => open = true,
                ModuleMatch::Outside => {}
            }
        }
        if self.fam == Family::Go {
            let package = within(&|d| dir_of(&d.file_path) == dir_of(self.file));
            return if !package.is_empty() {
                Self::one_or_names(package)
            } else if open {
                Meaning::Name(free)
            } else {
                Meaning::Elsewhere
            };
        }
        Meaning::Name(free)
    }

    fn meaning(&self, decls: &[Declaration]) -> Meaning {
        let all: Vec<usize> = decls
            .iter()
            .enumerate()
            .filter(|(_, d)| callable(d, &self.site.form, self.fam))
            .map(|(i, _)| i)
            .collect();
        if all.is_empty() {
            return Meaning::Elsewhere;
        }
        if self.site.style == "bare" {
            return self.renamed(decls, &all).unwrap_or_else(|| self.bare(decls, &all));
        }
        if let Some(ty) = &self.site.receiver_type {
            return self.on_type(ty, decls, &all);
        }
        let methods = || -> Vec<usize> { all.iter().copied().filter(|i| !is_free(&decls[*i])).collect() };
        let by_name = |v: Vec<usize>| if v.is_empty() { Meaning::Elsewhere } else { Meaning::Name(v) };
        let Some(q) = &self.site.qualifier else {
            return by_name(methods());
        };
        let sep = if self.fam == Family::Rust && self.site.style == "path" { "::" } else { "." };
        let segs: Vec<&str> = q.split(sep).filter(|s| !s.is_empty()).collect();
        let (Some(first), Some(last)) = (segs.first(), segs.last()) else {
            return by_name(methods());
        };
        if capitalized(last) && (segs.len() == 1 || self.fam == Family::Rust) {
            // `Type::f`, `Type.f`. A capitalized Python or JS name may also be
            // a module alias, which no declaration has as its parent.
            return self.on_type(last, decls, &all);
        }
        let free: Vec<usize> = all.iter().copied().filter(|i| is_free(&decls[*i])).collect();
        if let Some(i) = self.imports.iter().find(|i| i.local_name == *first) {
            let mut full: Vec<&str> = vec![i.module.as_str()];
            // `from . import store` puts the module in the name.
            if i.name != "*" && i.name != "default" {
                full.push(&i.name);
            }
            full.extend(&segs[1..]);
            let joined = match self.fam {
                Family::Rust => full.join("::"),
                Family::Python => {
                    let (head, tail) = full.split_at(1);
                    let gap = if tail.is_empty() || head[0].ends_with('.') { "" } else { "." };
                    format!("{}{gap}{}", head[0], tail.join("."))
                }
                Family::Js | Family::Go => i.module.clone(),
            };
            // An imported object rather than a module: only its method fits.
            if free.is_empty() {
                return if self.fam == Family::Go { Meaning::Elsewhere } else { by_name(methods()) };
            }
            return self.by_import(&joined, decls, &free);
        }
        if self.site.style == "path" {
            return if free.is_empty() { Meaning::Elsewhere } else { self.by_import(q, decls, &free) };
        }
        by_name(methods())
    }

    /// `use a::f as g; g()` is stored as a call of `g`; the declarations of
    /// `g` are not what it means.
    fn renamed(&self, decls: &[Declaration], all: &[usize]) -> Option<Meaning> {
        let i = self.imports.iter().find(|i| i.local_name == self.site.callee_name)?;
        if matches!(i.name.as_str(), "*" | "default") {
            return None;
        }
        // The caller looked declarations up by the original name when it differs.
        let named = all.iter().any(|x| decls[*x].name == i.name);
        (!named).then_some(Meaning::Elsewhere)
    }
}

// ---------------------------------------------------------------------------
// Walking
// ---------------------------------------------------------------------------

pub(super) struct Graph<'c> {
    pub conn: &'c Connection,
    pub org: &'c str,
    pub view: i64,
    /// Files read for this answer; their stored rows do not count.
    over: &'c Overlay,
    imports: HashMap<i64, Rc<Vec<ImportRow>>>,
    names: HashMap<String, Rc<Vec<Declaration>>>,
    ids: HashMap<(i64, String), i64>,
    /// Call sites this answer may still read.
    sites_left: usize,
    pub sites_cut: bool,
}

impl<'c> Graph<'c> {
    pub fn new(conn: &'c Connection, org: &'c str, view: i64, over: &'c Overlay, max_sites: usize) -> Self {
        Graph {
            conn,
            org,
            view,
            over,
            imports: HashMap::new(),
            names: HashMap::new(),
            ids: HashMap::new(),
            sites_left: max_sites,
            sites_cut: false,
        }
    }

    /// Two files of a view may hold the same stored contents. Number their
    /// declarations apart.
    pub fn numbered(&mut self, mut d: Declaration) -> Declaration {
        let next = self.ids.len() as i64;
        d.id = *self.ids.entry((d.id, d.file_path.clone())).or_insert(next);
        d
    }

    /// The declaration a call site names as its caller.
    fn caller(&mut self, call: &StoredCall) -> UaResult<Option<Declaration>> {
        let (Some(name), Some(line)) = (&call.site.caller_name, call.site.caller_line) else {
            return Ok(None);
        };
        let d = if self.over.covers(&call.file_path) {
            self.over.declared_at(&call.file_path, line, name).cloned()
        } else {
            declaration_at(self.conn, self.org, self.view, &call.file_path, line, name)?
        };
        Ok(d.map(|d| self.numbered(d)))
    }

    /// Take `d` as declared for this answer only, though the index does not
    /// hold it, and return it as numbered here.
    pub fn suppose(&mut self, mut d: Declaration) -> UaResult<Declaration> {
        let mut named = self.declared(&d.name)?.as_ref().clone();
        // Stored ids are positive, so these stay apart from them.
        d.id = -1 - self.ids.len() as i64;
        let d = self.numbered(d);
        named.push(d.clone());
        self.names.insert(d.name.clone(), Rc::new(named));
        Ok(d)
    }

    pub fn declared(&mut self, name: &str) -> UaResult<Rc<Vec<Declaration>>> {
        if let Some(d) = self.names.get(name) {
            return Ok(d.clone());
        }
        let mut d = declarations_named(self.conn, self.org, self.view, name)?;
        if !self.over.is_empty() {
            d.retain(|d| !self.over.covers(&d.file_path));
            d.extend_from_slice(self.over.declared(name));
            d.sort_by(|x, y| (&x.file_path, x.line_no).cmp(&(&y.file_path, y.line_no)));
        }
        let d = Rc::new(d.into_iter().map(|d| self.numbered(d)).collect::<Vec<_>>());
        self.names.insert(name.to_string(), d.clone());
        Ok(d)
    }

    fn imports(&mut self, blob_id: i64) -> UaResult<Rc<Vec<ImportRow>>> {
        if let Some(i) = self.imports.get(&blob_id) {
            return Ok(i.clone());
        }
        let i = Rc::new(match self.over.imports(blob_id) {
            Some(i) => i.clone(),
            None => imports_of(self.conn, self.org, blob_id)?,
        });
        self.imports.insert(blob_id, i.clone());
        Ok(i)
    }

    /// The meaning of `call` with the declarations its indexes refer to.
    fn resolve(&mut self, call: &StoredCall) -> UaResult<(Meaning, Rc<Vec<Declaration>>)> {
        let imports = self.imports(call.blob_id)?;
        let written = call.site.callee_name.as_str();
        // `import { area as a }`: look the original name up.
        let original = imports
            .iter()
            .find(|i| {
                call.site.style == "bare"
                    && i.local_name == written
                    && !matches!(i.name.as_str(), "*" | "default" | "self")
            })
            .map_or(written, |i| i.name.as_str())
            .to_string();
        let decls = self.declared(&original)?;
        let site =
            Site { file: &call.file_path, fam: family(&call.language), site: &call.site, imports: &imports };
        Ok((site.meaning(&decls), decls))
    }

    /// Declarations `symbol` names under `prefix`.
    fn find(&mut self, symbol: &str, prefix: &str) -> UaResult<Vec<Declaration>> {
        let dotted = symbol.trim().replace("::", ".");
        let short = dotted.rsplit('.').next().unwrap_or(&dotted).to_string();
        let tail = format!(".{dotted}");
        let named = self.declared(&short)?;
        Ok(named
            .iter()
            .filter(|d| {
                (short == dotted || d.qualified_name == dotted || d.qualified_name.ends_with(&tail))
                    && (prefix.is_empty()
                        || d.file_path == prefix
                        || d.file_path.starts_with(&format!("{prefix}/")))
            })
            .cloned()
            .collect())
    }

    /// Call sites that may name `name`, including through a renaming import.
    fn sites_naming(&mut self, name: &str) -> UaResult<Vec<StoredCall>> {
        let most = MAX_SITES_PER_NAME.min(self.sites_left);
        if most == 0 {
            self.sites_cut = true;
            return Ok(Vec::new());
        }
        let mut out = calls_naming(self.conn, self.org, self.view, name, most)?;
        if out.len() >= most {
            self.sites_cut = true;
        }
        out.extend(renamed_calls(self.conn, self.org, self.view, name)?);
        if !self.over.is_empty() {
            out.retain(|c| !self.over.covers(&c.file_path));
            out.extend(self.over.calls_naming(name).cloned());
        }
        self.sites_left = self.sites_left.saturating_sub(out.len());
        Ok(out)
    }

    /// Call sites inside the declaration `d`.
    fn sites_inside(&self, d: &Declaration) -> UaResult<Vec<StoredCall>> {
        if self.over.covers(&d.file_path) {
            return Ok(self.over.calls_inside(&d.file_path, d.line_no));
        }
        calls_inside(self.conn, self.org, self.view, &d.file_path, d.line_no)
    }

    /// Every declaration of the file at `path`, in line order.
    pub fn declared_in(&mut self, path: &str) -> UaResult<Vec<Declaration>> {
        let d = if self.over.covers(path) {
            self.over.declared_in(path)
        } else {
            declarations_in(self.conn, self.org, self.view, path)?
        };
        Ok(d.into_iter().map(|d| self.numbered(d)).collect())
    }

    /// How many files refer to `name`.
    pub fn references(&self, name: &str) -> UaResult<i64> {
        let count = |prefix| reference_counts(self.conn, self.org, self.view, name, prefix);
        let mut n = count("")?.references + self.over.references(name);
        for path in self.over.paths() {
            n -= count(path)?.references;
        }
        Ok(n)
    }
}

/// Bare calls of a local name that a file imported from `name`.
fn renamed_calls(conn: &Connection, org: &str, view: i64, name: &str) -> UaResult<Vec<StoredCall>> {
    let mut out = Vec::new();
    for (blob, local) in ua_store::code_calls::renamed_imports(conn, org, view, name)? {
        out.extend(bare_calls_in_file(conn, org, view, blob, &local)?);
    }
    Ok(out)
}

/// One row of the answer: a declaration at the other end of one or more calls.
pub(super) struct Row {
    pub name: Option<String>,
    pub file: String,
    pub line: Option<i64>,
    pub depth: u32,
    pub scoped: bool,
    pub in_test: bool,
    pub lines: BTreeSet<i64>,
    pub sites: usize,
    pub passed_only: bool,
    /// The declaration one step closer to the symbol asked about.
    pub of: BTreeSet<String>,
    pub candidates: usize,
}

#[derive(Default)]
pub(super) struct Omitted {
    pub below_min_evidence: usize,
    pub in_test: usize,
    pub values_matched_by_name: usize,
    /// Calls past the first step that fit a followed declaration by name only.
    pub name_only_past_first_step: usize,
    pub resolved_elsewhere: usize,
    pub over_limit: usize,
    pub undeclared: BTreeMap<String, usize>,
}

pub(super) type RowKey = (u32, Option<String>, String, Option<i64>, bool);

pub(super) struct Walk {
    pub rows: BTreeMap<RowKey, Row>,
    pub omitted: Omitted,
    pub expansion_cut: bool,
}

impl Walk {
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        a: &Follow,
        depth: u32,
        scoped: bool,
        call: &StoredCall,
        name: Option<String>,
        file: &str,
        line: Option<i64>,
        of: String,
        candidates: usize,
    ) -> bool {
        let value = call.site.form == "value";
        if value && !scoped {
            // An argument that happens to share the name is most often a variable.
            self.omitted.values_matched_by_name += 1;
            return false;
        }
        if call.site.in_test && !a.include_tests {
            self.omitted.in_test += 1;
            return false;
        }
        if !scoped && a.min_evidence == MinEvidence::Scoped {
            self.omitted.below_min_evidence += 1;
            return false;
        }
        let key = (depth, name.clone(), file.to_string(), line, scoped);
        let row = self.rows.entry(key).or_insert_with(|| Row {
            name,
            file: file.to_string(),
            line,
            depth,
            scoped,
            in_test: call.site.in_test,
            lines: BTreeSet::new(),
            sites: 0,
            passed_only: true,
            of: BTreeSet::new(),
            candidates,
        });
        row.lines.insert(call.site.line_no);
        row.sites += 1;
        row.passed_only &= value;
        row.of.insert(of);
        true
    }

    /// Counts a name match that is not followed because it is past the first
    /// step, where it would only multiply guesses.
    fn skip_name_only(&mut self, a: &Follow, call: &StoredCall) {
        if call.site.form == "value" {
            self.omitted.values_matched_by_name += 1;
        } else if call.site.in_test && !a.include_tests {
            self.omitted.in_test += 1;
        } else {
            self.omitted.name_only_past_first_step += 1;
        }
    }
}

pub(super) fn callers(g: &mut Graph<'_>, a: &Follow, start: &[Declaration]) -> UaResult<Walk> {
    let mut walk = Walk { rows: BTreeMap::new(), omitted: Omitted::default(), expansion_cut: false };
    let mut seen: HashSet<i64> = start.iter().map(|d| d.id).collect();
    let mut frontier: Vec<Declaration> = start.to_vec();
    // Name matches of earlier steps: one site can fit declarations at several.
    let mut named: HashSet<(String, i64)> = HashSet::new();
    for depth in 1..=a.depth {
        let mut next: Vec<Declaration> = Vec::new();
        let mut named_here: Vec<(String, i64)> = Vec::new();
        let names: BTreeSet<String> = frontier.iter().map(|d| d.name.clone()).collect();
        let ids: HashSet<i64> = frontier.iter().map(|d| d.id).collect();
        for name in names {
            for call in g.sites_naming(&name)? {
                let (meaning, decls) = g.resolve(&call)?;
                let (scoped, hit, candidates) = match &meaning {
                    Meaning::Scoped(i) => (true, ids.contains(&decls[*i].id).then_some(*i), 1),
                    Meaning::Name(v) => {
                        let hit = v.iter().copied().find(|i| ids.contains(&decls[*i].id));
                        if hit.is_some() {
                            let key = (call.file_path.clone(), call.id);
                            if depth > 1 && !named.contains(&key) {
                                walk.skip_name_only(a, &call);
                            }
                            named_here.push(key);
                        }
                        if depth > 1 {
                            continue;
                        }
                        (false, hit, v.len())
                    }
                    Meaning::Elsewhere => (false, None, 0),
                };
                let Some(hit) = hit else {
                    if depth == 1 {
                        walk.omitted.resolved_elsewhere += 1;
                    }
                    continue;
                };
                let s = &call.site;
                let kept = walk.add(
                    a,
                    depth,
                    scoped,
                    &call,
                    s.caller_name.clone(),
                    &call.file_path,
                    s.caller_line,
                    decls[hit].qualified_name.clone(),
                    candidates,
                );
                if kept
                    && scoped
                    && depth < a.depth
                    && let Some(d) = g.caller(&call)?
                    && !seen.contains(&d.id)
                {
                    if seen.len() >= MAX_EXPANDED {
                        walk.expansion_cut = true;
                        continue;
                    }
                    seen.insert(d.id);
                    next.push(d);
                }
            }
        }
        if next.is_empty() {
            break;
        }
        named.extend(named_here);
        frontier = next;
    }
    Ok(walk)
}

fn callees(g: &mut Graph<'_>, a: &Follow, start: &[Declaration]) -> UaResult<Walk> {
    let mut walk = Walk { rows: BTreeMap::new(), omitted: Omitted::default(), expansion_cut: false };
    let mut seen: HashSet<i64> = start.iter().map(|d| d.id).collect();
    let mut frontier: Vec<Declaration> = start.to_vec();
    for depth in 1..=a.depth {
        let mut next = Vec::new();
        for from in &frontier {
            for call in g.sites_inside(from)? {
                if call.site.caller_name.as_deref() != Some(from.qualified_name.as_str()) {
                    continue;
                }
                let (meaning, decls) = g.resolve(&call)?;
                let of = from.qualified_name.clone();
                match meaning {
                    Meaning::Scoped(i) => {
                        let d = &decls[i];
                        let (name, line) = (Some(d.qualified_name.clone()), Some(d.line_no));
                        let kept = walk.add(a, depth, true, &call, name, &d.file_path, line, of, 1);
                        if kept && depth < a.depth && !seen.contains(&d.id) {
                            if seen.len() >= MAX_EXPANDED {
                                walk.expansion_cut = true;
                                continue;
                            }
                            seen.insert(d.id);
                            next.push(d.clone());
                        }
                    }
                    Meaning::Name(v) if depth == 1 => {
                        // One declaration fits by name: say which. Several: say how many.
                        let only = if let [i] = v[..] { Some(&decls[i]) } else { None };
                        let name = only.map_or(call.site.callee_name.clone(), |d| d.qualified_name.clone());
                        let file = only.map_or("", |d| d.file_path.as_str());
                        walk.add(
                            a,
                            depth,
                            false,
                            &call,
                            Some(name),
                            file,
                            only.map(|d| d.line_no),
                            of,
                            v.len(),
                        );
                    }
                    Meaning::Name(_) => walk.skip_name_only(a, &call),
                    Meaning::Elsewhere if depth == 1 && call.site.form != "value" => {
                        *walk.omitted.undeclared.entry(call.site.callee_name.clone()).or_default() += 1;
                    }
                    Meaning::Elsewhere => {}
                }
            }
        }
        if next.is_empty() {
            break;
        }
        frontier = next;
    }
    Ok(walk)
}

/// A shortest chain of `scoped` calls between two sets of declarations.
fn path_between(
    g: &mut Graph<'_>,
    a: &CallGraphArgs,
    start: &[Declaration],
    goal: &[Declaration],
) -> UaResult<(Option<Vec<Value>>, bool)> {
    let goals: HashSet<i64> = goal.iter().map(|d| d.id).collect();
    let step = |d: &Declaration, line: Option<i64>| json!({ "name": d.qualified_name, "file_path": d.file_path, "line_no": d.line_no, "called_at": line });
    let mut from: HashMap<i64, (i64, i64)> = HashMap::new();
    let mut known: HashMap<i64, Declaration> = start.iter().map(|d| (d.id, d.clone())).collect();
    let mut frontier: Vec<i64> = start.iter().map(|d| d.id).collect();
    for _ in 0..a.depth {
        let mut next = Vec::new();
        for id in frontier {
            let at = known[&id].clone();
            for call in g.sites_inside(&at)? {
                if call.site.caller_name.as_deref() != Some(at.qualified_name.as_str())
                    || (call.site.in_test && !a.include_tests)
                {
                    continue;
                }
                let (Meaning::Scoped(i), decls) = g.resolve(&call)? else { continue };
                let d = &decls[i];
                // Checked before `known`: a recursive chain ends where it began.
                if goals.contains(&d.id) {
                    let mut chain = vec![step(d, Some(call.site.line_no))];
                    let mut cur = id;
                    loop {
                        let prev = from.get(&cur).copied();
                        chain.push(step(&known[&cur], prev.map(|(_, l)| l)));
                        match prev {
                            Some((p, _)) => cur = p,
                            None => break,
                        }
                    }
                    chain.reverse();
                    return Ok((Some(chain), false));
                }
                if known.contains_key(&d.id) {
                    continue;
                }
                if known.len() >= MAX_EXPANDED {
                    return Ok((None, true));
                }
                known.insert(d.id, d.clone());
                from.insert(d.id, (id, call.site.line_no));
                next.push(d.id);
            }
        }
        frontier = next;
    }
    Ok((None, false))
}

pub(super) fn row_json(r: &Row) -> Value {
    let mut v = json!({
        "name": r.name,
        "file_path": (!r.file.is_empty()).then_some(&r.file),
        "line_no": r.line,
        "depth": r.depth,
        "evidence": if r.scoped { "scoped" } else { "syntactic" },
        "in_test": r.in_test,
        "call_lines": r.lines.iter().take(MAX_LINES).collect::<Vec<_>>(),
        "calls": r.sites,
    });
    if r.passed_only {
        v["passed_as_value"] = json!(true);
    }
    if !r.scoped {
        v["candidates"] = json!(r.candidates);
    }
    v
}

pub(super) fn index_json(view: Option<&View>, status: &CallIndexStatus) -> Value {
    json!({
        "view": view.map(view_json),
        "files_indexed": status.files_indexed,
        "files_without_calls": status.files_without_calls,
        "files_with_truncated_calls": status.files_with_truncated_calls,
        "latest_indexed_at": status.latest_indexed_at.as_deref().filter(|s| !s.is_empty()),
    })
}

struct Answer {
    body: Value,
    /// Files the answer rests on, with the hash each had when indexed.
    files: Vec<(String, Option<IndexedContent>)>,
    reasons: Vec<&'static str>,
}

pub(super) fn declaration_json(d: &Declaration) -> Value {
    json!({ "name": d.qualified_name, "kind": d.kind, "file_path": d.file_path, "line_no": d.line_no })
}

pub(super) fn index_reasons(
    status: &CallIndexStatus,
    over: &Overlay,
    nothing_indexed: bool,
) -> Vec<&'static str> {
    let mut reasons = Vec::new();
    if nothing_indexed {
        reasons.push("nothing_indexed");
    }
    if status.files_without_calls > 0 {
        reasons.push("files_without_calls");
    }
    if status.files_with_truncated_calls > 0 || over.calls_truncated {
        reasons.push("calls_truncated");
    }
    reasons
}

fn answer(
    conn: &Connection,
    org: &str,
    view: Option<&View>,
    over: &Overlay,
    a: &CallGraphArgs,
    prefix: &str,
) -> UaResult<Answer> {
    let view_id = view.map_or(0, |v| v.id);
    let status = call_index_status(conn, org, view_id, EXTRACTOR_VERSION)?;
    // The view may hold nothing where the path points: a worktree that was
    // never indexed is not in the workspace's view.
    let nothing_indexed = index_status(conn, org, view_id, prefix)?.files_indexed == 0;
    let mut reasons = index_reasons(&status, over, nothing_indexed);
    let mut g = Graph::new(conn, org, view_id, over, usize::MAX);
    let mut start = g.find(&a.symbol, prefix)?;
    let declared = start.len();
    if declared > MAX_DECLARATIONS {
        start.truncate(MAX_DECLARATIONS);
        reasons.push("declarations_cut");
    }
    let mut files: BTreeSet<String> = start.iter().map(|d| d.file_path.clone()).collect();
    let mut body = json!({
        "symbol": a.symbol.trim(),
        "direction": if a.direction == Direction::Callers { "callers" } else { "callees" },
        "depth": a.depth,
        "declarations": start.iter().map(declaration_json).collect::<Vec<_>>(),
        "declarations_total": declared,
        "index": index_json(view, &status),
    });

    if let Some(to) = &a.to {
        let goal = g.find(to, "")?;
        let (chain, cut) = path_between(&mut g, a, &start, &goal)?;
        if cut {
            reasons.push("expansion_cut");
        }
        for s in chain.iter().flatten() {
            files.insert(s["file_path"].as_str().unwrap_or_default().to_string());
        }
        body["to"] = json!(to.trim());
        body["to_declarations"] =
            json!(goal.iter().take(MAX_DECLARATIONS).map(declaration_json).collect::<Vec<_>>());
        body["call_path"] = json!(chain);
        body["note"] = json!(
            "a chain of scoped calls, shortest first found within depth; null means none was found, not \
             that none exists"
        );
    } else {
        let walk = match a.direction {
            Direction::Callers => callers(&mut g, &a.follow(), &start)?,
            Direction::Callees => callees(&mut g, &a.follow(), &start)?,
        };
        if walk.expansion_cut {
            reasons.push("expansion_cut");
        }
        let limit = a.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
        let total = walk.rows.len();
        let mut rows: Vec<Row> = walk.rows.into_values().collect();
        rows.sort_by(|x, y| {
            (x.depth, !x.scoped, x.in_test, &x.file, x.line, &x.name)
                .cmp(&(y.depth, !y.scoped, y.in_test, &y.file, y.line, &y.name))
        });
        let mut omitted = walk.omitted;
        omitted.over_limit = total.saturating_sub(limit);
        rows.truncate(limit);
        let found_any = total > 0;
        let results: Vec<Value> = rows
            .iter()
            .map(|r| {
                if !r.file.is_empty() {
                    files.insert(r.file.clone());
                }
                let mut v = row_json(r);
                // Which end each row belongs to, when that is not obvious.
                if r.depth > 1 || declared > 1 {
                    v[if a.direction == Direction::Callers { "calls_symbol" } else { "called_by" }] =
                        json!(r.of);
                }
                v
            })
            .collect();
        let undeclared: usize = omitted.undeclared.values().sum();
        body["results"] = json!(results);
        body["total"] = json!(total);
        body["truncated"] = json!(omitted.over_limit > 0);
        body["omitted"] = json!({
            "below_min_evidence": omitted.below_min_evidence,
            "in_test": omitted.in_test,
            "values_matched_by_name": omitted.values_matched_by_name,
            "name_only_past_first_step": omitted.name_only_past_first_step,
            "over_limit": omitted.over_limit,
        });
        if a.direction == Direction::Callers {
            body["omitted"]["resolved_elsewhere"] = json!(omitted.resolved_elsewhere);
        } else {
            let mut names: Vec<(&String, &usize)> = omitted.undeclared.iter().collect();
            names.sort_by(|x, y| y.1.cmp(x.1).then(x.0.cmp(y.0)));
            body["omitted"]["not_declared_here"] = json!(undeclared);
            body["not_declared_here"] =
                json!(names.iter().take(MAX_UNDECLARED).map(|(n, _)| n).collect::<Vec<_>>());
        }
        body["absence"] = if found_any {
            Value::Null
        } else if nothing_indexed {
            json!("nothing_indexed")
        } else if declared == 0 {
            json!("name_not_indexed")
        } else {
            json!("no_calls_found")
        };
        if !found_any {
            body["note"] = json!("nothing found in the index is not proof that nothing calls it");
        }
    }
    if g.sites_cut {
        reasons.push("sites_cut");
    }
    let files = files
        .into_iter()
        .map(|f| Ok((f.clone(), indexed_content(conn, org, view_id, &f)?)))
        .collect::<UaResult<Vec<_>>>()?;
    Ok(Answer { body, files, reasons })
}

async fn call_graph(ctx: ToolCtx, mut a: CallGraphArgs) -> UaResult<Value> {
    let page = PageArgs::new(a.max_tokens, a.cursor.clone(), a.format);
    page.validate()?;
    if a.symbol.trim().is_empty() {
        return Err(UaError::invalid("symbol must not be empty"));
    }
    if !(1..=MAX_DEPTH).contains(&a.depth) {
        return Err(UaError::invalid(format!("depth must be between 1 and {MAX_DEPTH}")));
    }
    if let Some(to) = &a.to {
        if to.trim().is_empty() {
            return Err(UaError::invalid("to must not be empty"));
        }
        if a.direction != Direction::Callees {
            return Err(UaError::invalid("to needs direction=callees: the chain runs from symbol to it"));
        }
        if a.cursor.is_some() {
            return Err(UaError::invalid("cursor is not supported with to (call chain)"));
        }
        if a.depth == 1 {
            a.depth = MAX_DEPTH;
        }
    }
    let (sb, org) = (sandbox_default_only(&ctx)?, ctx.caller.org_id.clone());
    let target = resolve_in_root(&a.path, std::slice::from_ref(&sb.root), false)?;
    target_kind(&sb, &target, &a.path)?;
    let prefix = rel_slash(Path::new(&sb.root), &target);
    let is_path = a.to.is_some();
    let q_hash = if !is_path && page.is_active() {
        query_fingerprint(&json!({
            "symbol": a.symbol.trim(),
            "direction": if a.direction == Direction::Callers { "callers" } else { "callees" },
            "path": prefix,
            "depth": a.depth,
            "min_evidence": if a.min_evidence == MinEvidence::Scoped { "scoped" } else { "syntactic" },
            "include_tests": a.include_tests,
            "limit": a.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT),
        }))
    } else {
        String::new()
    };
    // A caller can be in any file of the view, not only under `path`.
    let read =
        move |c: &Connection, view: Option<&View>, over: &Overlay| answer(c, &org, view, over, &a, &prefix);
    let (Answer { mut body, files, mut reasons }, check) = read_edited(&ctx, &sb, &target, read).await?;
    let changed = check.changed_among(sb, files).await?;
    if !changed.is_empty() {
        reasons.push("files_changed");
    }
    body["freshness"] = check.json(page.max_tokens.is_none());
    body["changed_files"] = json!(changed);
    body["degraded"] = json!(!reasons.is_empty());
    body["degraded_reasons"] = json!(reasons);
    if !page.is_active() {
        return Ok(body);
    }
    if is_path {
        apply_call_path_format(body, &page)
    } else {
        apply_paging(
            body,
            "results",
            RowSchema::CallGraph,
            "fs_call_graph",
            &q_hash,
            &check.answer_state(),
            &page,
        )
    }
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "fs_call_graph",
            "Who calls a symbol, or what it calls, from the code index (run fs_index_symbols first). \
             direction=callers|callees, depth 1-5, to=<symbol> for one call chain between two symbols. \
             Each row is a declaration with evidence: scoped (its receiver, path, import or file fits one \
             declaration) or syntactic (only the name matches; candidates says how many). Callers in tests \
             are included and marked in_test. Everything left out is counted in omitted. absence says why \
             nothing was found and never means unused. Supports optional max_tokens, cursor (not with to), \
             and format=json|compact. Returns {symbol, direction, depth, declarations, \
             declarations_total, results: [{name, file_path, line_no, depth, evidence, in_test, call_lines, \
             calls, [passed_as_value], [candidates], [calls_symbol|called_by]}], total, truncated, omitted, \
             absence, index, freshness, changed_files, degraded, degraded_reasons, [note]} (or format/compact when \
             compact, and next_cursor when budgeted), or call_path with to.",
            call_graph,
        )
        .family("code")
        .read_only(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_become_module_components() {
        assert_eq!(components("crates/ua-store/src/db.rs"), ["crates", "ua_store", "src", "db"]);
        assert_eq!(components("app/__init__.py"), ["app"]);
        assert_eq!(components("web/shapes/index.ts"), ["web", "shapes"]);
        assert_eq!(crate_root("crates/a/src/x/y.rs"), "crates/a");
        assert_eq!(crate_root("crates/a/tests/t.rs"), "crates/a");
        assert_eq!(crate_root("src/lib.rs"), "");
    }
}
