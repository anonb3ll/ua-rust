//! Static guard against shadowing `ua_store::ledger::ACTOR_KEY` (`"actor"`) in
//! ledger event payloads (`#2887`).
//!
//! `ua_store::ledger::stamp_actor` reserves the top-level `"actor"` key on
//! every ledger event payload for the verified principal object
//! `{org_id, kind, id}` from the active `scope_actor` task-local. Because
//! `stamp_actor` does not overwrite an existing `"actor"` key, any event
//! writer that inserts a string `"actor"` into a ledger payload silently
//! defeats principal-ID attribution.
//!
//! This test parses every non-test `.rs` file under `crates/*/src/` with `syn`
//! (failing closed on any parse error and skipping `#[cfg(test)]` items,
//! modules and files, the same way `label_key_guard.rs` and `sql_guard.rs`
//! do). It inspects every call to `EventInput::new`, `ledger::append`, and
//! ledger-emitting helpers (both same-file helpers and cross-module helpers
//! such as `agents::emit`, `node_queue::emit`, `tasks::emit`, `note::emit`,
//! `workspace::record`, `vault::record`), and flags any argument expression or
//! local variable flowing into such a call that writes a top-level `"actor"`
//! key via:
//!
//! - a `json!({ ... "actor": ... })` macro literal,
//! - an index assignment `v["actor"] = ...`, or
//! - a map insertion `...insert("actor", ...)`.
//!
//! `crates/ua-store/src/ledger.rs` is the sole authorized writer of
//! `ACTOR_KEY` (`stamp_actor`) and is exempted by path.
//!
//! Tool replies and database row serializers (e.g. `Ok(json!({ "actor": who }))`)
//! do not flow into a ledger-emitting call and are not flagged.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use proc_macro2::{TokenStream, TokenTree};
use syn::visit::{self, Visit};
use syn::{AttrStyle, Attribute, Block, Expr, File, Item, ItemFn, ItemMod, Local, Pat, Stmt};

/// Files the scan must visit so a broken workspace-root lookup can never pass
/// vacuously with 0 violations.
const HOT_FILES: &[&str] = &[
    "ua-tools/src/config_revisions.rs",
    "ua-tools/src/families/dispatch/halt.rs",
    "ua-tools/src/families/dispatch/mod.rs",
    "ua-tools/src/families/governance/lifecycle.rs",
    "ua-tools/src/families/continuity/queue.rs",
];

/// The sole file authorized to write `ACTOR_KEY` into a ledger event payload.
const ALLOWED_WRITER: &str = "ua-store/src/ledger.rs";

/// Temporary upper bounds for the non-governance files cleared in parallel by
/// PR #347 (`#2995`), so `#2887` and `#2995` remain merge-order independent.
/// Each entry allows `count <= cap` (0 passes once `#2995` has landed); every
/// other file in the workspace has an implicit cap of 0.
const TRANSITIONAL_347_CAPS: &[(&str, usize)] = &[
    ("ua-memory/src/lifecycle.rs", 3),
    ("ua-memory/src/save.rs", 1),
    ("ua-tools/src/families/nodes.rs", 4),
    ("ua-tools/src/families/node_queue/claim.rs", 1),
    ("ua-tools/src/families/node_queue/command.rs", 1),
    ("ua-tools/src/families/node_queue/mod.rs", 3),
    ("ua-tools/src/families/node_queue/receipt.rs", 2),
];

/// Known cross-module (or direct) ledger-emitting call targets, matched by
/// trailing path segments.
const KNOWN_SINK_SUFFIXES: &[&[&str]] = &[
    &["EventInput", "new"],
    &["ledger", "append"],
    &["agents", "emit"],
    &["agents", "emit_ulid"],
    &["node_queue", "emit"],
    &["tasks", "emit"],
    &["note", "emit"],
    &["workspace", "record"],
    &["vault", "record"],
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct Hit {
    line: usize,
    detail: String,
}

// ---------------------------------------------------------------------------
// Workspace traversal (mirrors label_key_guard.rs)
// ---------------------------------------------------------------------------

fn workspace_crates_dir() -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest.parent().expect("crates/<pkg> has parent crates/").to_path_buf()
}

fn is_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| {
        if !a.path().is_ident("cfg") {
            return false;
        }
        let mut found = false;
        let _ = a.parse_nested_meta(|m| {
            if m.path.is_ident("test") {
                found = true;
            }
            Ok(())
        });
        found
    })
}

fn has_inner_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| matches!(a.style, AttrStyle::Inner(_)) && is_cfg_test(std::slice::from_ref(a)))
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut entries: Vec<_> = rd.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.path());
    for entry in entries {
        let p = entry.path();
        if p.is_dir() {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if matches!(name, "target" | ".git" | "tests" | "benches" | "examples") {
                continue;
            }
            collect_rs_files(&p, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

fn cfg_test_mod_paths(file_path: &Path, ast: &File) -> BTreeSet<PathBuf> {
    let mut skip = BTreeSet::new();
    let dir = file_path.parent().unwrap_or_else(|| Path::new(""));
    let stem = file_path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let mod_dir = if matches!(stem, "mod" | "lib" | "main") { dir.to_path_buf() } else { dir.join(stem) };
    for item in &ast.items {
        if let Item::Mod(ItemMod { attrs, ident, content: None, .. }) = item
            && is_cfg_test(attrs)
        {
            let name = ident.to_string();
            skip.insert(mod_dir.join(format!("{name}.rs")));
            skip.insert(mod_dir.join(&name).join("mod.rs"));
        }
    }
    skip
}

// ---------------------------------------------------------------------------
// AST inspection
// ---------------------------------------------------------------------------

fn path_segments(path: &syn::Path) -> Vec<String> {
    path.segments.iter().map(|s| s.ident.to_string()).collect()
}

fn path_matches_sink(segs: &[String], local_sinks: &BTreeSet<String>) -> bool {
    if segs.len() == 1 && local_sinks.contains(&segs[0]) {
        return true;
    }
    KNOWN_SINK_SUFFIXES.iter().any(|suffix| {
        segs.len() >= suffix.len()
            && segs[segs.len() - suffix.len()..].iter().zip(suffix.iter()).all(|(a, b)| a == b)
    })
}

/// Does a `json!(...)` token stream contain a JSON object key `"actor" :`?
/// Scans top-level and nested braces inside `json!` (but only when `"actor"`
/// is immediately followed by `:`).
fn json_tokens_have_actor_key(tokens: TokenStream) -> Option<usize> {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    for (i, tt) in trees.iter().enumerate() {
        match tt {
            TokenTree::Group(g) => {
                if let Some(line) = json_tokens_have_actor_key(g.stream()) {
                    return Some(line);
                }
            }
            TokenTree::Literal(lit)
                if lit.to_string() == "\"actor\""
                    && matches!(trees.get(i + 1), Some(TokenTree::Punct(p)) if p.as_char() == ':') =>
            {
                return Some(lit.span().start().line);
            }
            _ => {}
        }
    }
    None
}

/// Does an expression directly construct a `json!` containing `"actor":`?
fn expr_direct_actor_json_line(expr: &Expr) -> Option<usize> {
    struct Finder(Option<usize>);
    impl<'ast> Visit<'ast> for Finder {
        fn visit_macro(&mut self, mac: &'ast syn::Macro) {
            if self.0.is_some() {
                return;
            }
            if mac.path.segments.last().is_some_and(|s| s.ident == "json")
                && let Some(line) = json_tokens_have_actor_key(mac.tokens.clone())
            {
                self.0 = Some(line);
            }
        }
        fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {
            // Do not descend into unrelated nested closures.
        }
    }
    let mut f = Finder(None);
    f.visit_expr(expr);
    f.0
}

fn is_actor_str_lit(expr: &Expr) -> bool {
    matches!(expr, Expr::Lit(syn::ExprLit { lit: syn::Lit::Str(s), .. }) if s.value() == "actor")
}

fn root_ident_of_expr(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Path(p) if p.qself.is_none() && p.path.segments.len() == 1 => {
            Some(p.path.segments[0].ident.to_string())
        }
        Expr::Reference(r) => root_ident_of_expr(&r.expr),
        Expr::MethodCall(m) => root_ident_of_expr(&m.receiver),
        Expr::Paren(p) => root_ident_of_expr(&p.expr),
        Expr::Group(g) => root_ident_of_expr(&g.expr),
        _ => None,
    }
}

/// Collect all identifier names referenced inside an argument expression
/// (e.g. `scrub(&org, payload)` -> `{"org", "payload"}`).
fn expr_referenced_idents(expr: &Expr) -> Vec<String> {
    struct Idents(Vec<String>);
    impl<'ast> Visit<'ast> for Idents {
        fn visit_expr_path(&mut self, p: &'ast syn::ExprPath) {
            if p.qself.is_none() && p.path.segments.len() == 1 {
                self.0.push(p.path.segments[0].ident.to_string());
            }
        }
    }
    let mut v = Idents(Vec::new());
    v.visit_expr(expr);
    v.0
}

/// Collect imported ledger sinks (e.g. `use crate::families::tasks::{..., emit}`)
/// so bare `emit(...)` calls in sibling modules are tracked too.
fn collect_use_sinks(tree: &syn::UseTree, prefix: &mut Vec<String>, out: &mut BTreeSet<String>) {
    match tree {
        syn::UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            collect_use_sinks(&p.tree, prefix, out);
            prefix.pop();
        }
        syn::UseTree::Name(n) => {
            let mut full = prefix.clone();
            full.push(n.ident.to_string());
            if path_matches_sink(&full, &BTreeSet::new()) {
                out.insert(n.ident.to_string());
            }
        }
        syn::UseTree::Rename(r) => {
            let mut full = prefix.clone();
            full.push(r.ident.to_string());
            if path_matches_sink(&full, &BTreeSet::new()) {
                out.insert(r.rename.to_string());
            }
        }
        syn::UseTree::Group(g) => {
            for item in &g.items {
                collect_use_sinks(item, prefix, out);
            }
        }
        syn::UseTree::Glob(_) => {}
    }
}

/// Find local helper functions in `ast` whose bodies call a ledger sink
/// (directly or transitively within the same file) AND take a payload
/// parameter (so we catch `emit(tx, &org, CHAN, json!({ "actor": ... }))` and
/// `append_global_event(tx, payload, ...)`), plus ledger sinks imported via `use`.
fn collect_local_sinks(ast: &File) -> BTreeSet<String> {
    let mut fn_calls: BTreeMap<String, Vec<Vec<String>>> = BTreeMap::new();
    let mut sinks = BTreeSet::new();

    struct FnCollector<'a> {
        fn_calls: &'a mut BTreeMap<String, Vec<Vec<String>>>,
        sinks: &'a mut BTreeSet<String>,
    }
    impl<'ast> Visit<'ast> for FnCollector<'_> {
        fn visit_item_mod(&mut self, m: &'ast ItemMod) {
            if !is_cfg_test(&m.attrs) {
                visit::visit_item_mod(self, m);
            }
        }
        fn visit_item_use(&mut self, u: &'ast syn::ItemUse) {
            if !is_cfg_test(&u.attrs) {
                let mut prefix = Vec::new();
                collect_use_sinks(&u.tree, &mut prefix, self.sinks);
            }
        }
        fn visit_item_fn(&mut self, f: &'ast ItemFn) {
            if is_cfg_test(&f.attrs) {
                return;
            }
            // Only functions taking a `Value` parameter can forward a JSON payload.
            let takes_value = f.sig.inputs.iter().any(|arg| {
                let syn::FnArg::Typed(pt) = arg else { return false };
                let s = quote_ty_ident(&pt.ty);
                s.as_deref() == Some("Value")
            });
            if !takes_value {
                return;
            }
            struct CallPaths(Vec<Vec<String>>);
            impl<'ast> Visit<'ast> for CallPaths {
                fn visit_expr_call(&mut self, c: &'ast syn::ExprCall) {
                    if let Expr::Path(p) = &*c.func {
                        self.0.push(path_segments(&p.path));
                    }
                    visit::visit_expr_call(self, c);
                }
            }
            let mut cp = CallPaths(Vec::new());
            cp.visit_block(&f.block);
            self.fn_calls.insert(f.sig.ident.to_string(), cp.0);
        }
    }

    FnCollector { fn_calls: &mut fn_calls, sinks: &mut sinks }.visit_file(ast);

    loop {
        let before = sinks.len();
        for (name, calls) in &fn_calls {
            if sinks.contains(name) {
                continue;
            }
            if calls.iter().any(|segs| path_matches_sink(segs, &sinks)) {
                sinks.insert(name.clone());
            }
        }
        if sinks.len() == before {
            break;
        }
    }
    sinks
}

fn quote_ty_ident(ty: &syn::Type) -> Option<String> {
    match ty {
        syn::Type::Path(tp) => tp.path.segments.last().map(|s| s.ident.to_string()),
        syn::Type::Reference(r) => quote_ty_ident(&r.elem),
        _ => None,
    }
}

/// Scan a single block (and nested closures/blocks) tracking tainted local
/// JSON variables whose `"actor"` key was set, and reporting any ledger sink
/// call that consumes a tainted variable or a direct `json!({ "actor": ... })`.
fn scan_block(
    block: &Block,
    local_sinks: &BTreeSet<String>,
    outer_tainted: &BTreeMap<String, usize>,
    hits: &mut Vec<Hit>,
) {
    let mut tainted = outer_tainted.clone();
    for stmt in &block.stmts {
        scan_stmt(stmt, local_sinks, &mut tainted, hits);
    }
}

fn scan_stmt(
    stmt: &Stmt,
    local_sinks: &BTreeSet<String>,
    tainted: &mut BTreeMap<String, usize>,
    hits: &mut Vec<Hit>,
) {
    match stmt {
        Stmt::Local(Local { pat, init: Some(init), .. }) => {
            scan_expr(&init.expr, local_sinks, tainted, hits);
            bind_pat_taint(pat, &init.expr, tainted);
            if let Some((_, diverge)) = &init.diverge {
                scan_expr(diverge, local_sinks, tainted, hits);
            }
        }
        Stmt::Expr(expr, _) => {
            check_mutation(expr, tainted);
            scan_expr(expr, local_sinks, tainted, hits);
        }
        Stmt::Item(Item::Fn(f)) if !is_cfg_test(&f.attrs) => {
            scan_block(&f.block, local_sinks, &BTreeMap::new(), hits);
        }
        _ => {}
    }
}

fn bind_pat_taint(pat: &Pat, expr: &Expr, tainted: &mut BTreeMap<String, usize>) {
    match (pat, expr) {
        (Pat::Tuple(pt), Expr::Tuple(et)) => {
            for (p, e) in pt.elems.iter().zip(et.elems.iter()) {
                bind_pat_taint(p, e, tainted);
            }
        }
        _ => {
            if let Some(name) = pat_ident(pat) {
                if let Some(line) = expr_direct_actor_json_line(expr) {
                    tainted.insert(name, line);
                } else if let Some(src) = root_ident_of_expr(expr)
                    && let Some(&line) = tainted.get(&src)
                {
                    tainted.insert(name, line);
                } else {
                    tainted.remove(&name);
                }
            }
        }
    }
}

fn pat_ident(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(i) => Some(i.ident.to_string()),
        Pat::Type(t) => pat_ident(&t.pat),
        _ => None,
    }
}

fn check_mutation(expr: &Expr, tainted: &mut BTreeMap<String, usize>) {
    match expr {
        // `payload["actor"] = ...;`
        Expr::Assign(a) => {
            if let Expr::Index(idx) = &*a.left
                && is_actor_str_lit(&idx.index)
                && let Some(var) = root_ident_of_expr(&idx.expr)
            {
                let line = match &*idx.index {
                    Expr::Lit(l) => l.lit.span().start().line,
                    _ => 0,
                };
                tainted.insert(var, line);
            }
        }
        // `payload.as_object_mut().unwrap().insert("actor".into(), ...)` or `.remove("actor")`
        Expr::MethodCall(mc) => {
            let method = mc.method.to_string();
            if method == "insert"
                && mc.args.first().is_some_and(expr_mentions_actor_lit)
                && let Some(var) = root_ident_of_expr(&mc.receiver)
            {
                tainted.insert(var, mc.method.span().start().line);
            } else if method == "remove"
                && mc.args.first().is_some_and(expr_mentions_actor_lit)
                && let Some(var) = root_ident_of_expr(&mc.receiver)
            {
                tainted.remove(&var);
            }
        }
        _ => {}
    }
}

fn expr_mentions_actor_lit(expr: &Expr) -> bool {
    if is_actor_str_lit(expr) {
        return true;
    }
    match expr {
        Expr::MethodCall(m) => expr_mentions_actor_lit(&m.receiver),
        Expr::Call(c) => c.args.iter().any(expr_mentions_actor_lit),
        Expr::Reference(r) => expr_mentions_actor_lit(&r.expr),
        _ => false,
    }
}

fn scan_expr(
    expr: &Expr,
    local_sinks: &BTreeSet<String>,
    tainted: &mut BTreeMap<String, usize>,
    hits: &mut Vec<Hit>,
) {
    match expr {
        Expr::Call(call) => {
            if let Expr::Path(p) = &*call.func {
                let segs = path_segments(&p.path);
                if path_matches_sink(&segs, local_sinks) {
                    let sink_name = segs.join("::");
                    for arg in &call.args {
                        if let Some(line) = expr_direct_actor_json_line(arg) {
                            hits.push(Hit {
                                line,
                                detail: format!(
                                    "{sink_name}(...) writes top-level \"actor\" in json! payload"
                                ),
                            });
                        } else {
                            for ident in expr_referenced_idents(arg) {
                                if let Some(&line) = tainted.get(&ident) {
                                    hits.push(Hit {
                                        line,
                                        detail: format!(
                                            "{sink_name}(...) passes `{ident}` which sets top-level \"actor\""
                                        ),
                                    });
                                    break;
                                }
                            }
                        }
                    }
                    // Also inspect nested expressions (e.g. `ledger::append(tx, EventInput::new(...))`).
                    for arg in &call.args {
                        if !matches!(arg, Expr::Macro(_)) {
                            scan_expr(arg, local_sinks, tainted, hits);
                        }
                    }
                    return;
                }
            }
            scan_expr(&call.func, local_sinks, tainted, hits);
            for arg in &call.args {
                scan_expr(arg, local_sinks, tainted, hits);
            }
        }
        Expr::MethodCall(mc) => {
            check_mutation(expr, tainted);
            scan_expr(&mc.receiver, local_sinks, tainted, hits);
            for arg in &mc.args {
                scan_expr(arg, local_sinks, tainted, hits);
            }
        }
        Expr::Block(b) => scan_block(&b.block, local_sinks, tainted, hits),
        Expr::Async(a) => scan_block(&a.block, local_sinks, tainted, hits),
        Expr::Closure(c) => {
            let mut sub = tainted.clone();
            scan_expr(&c.body, local_sinks, &mut sub, hits);
        }
        Expr::If(i) => {
            scan_expr(&i.cond, local_sinks, tainted, hits);
            scan_block(&i.then_branch, local_sinks, tainted, hits);
            if let Some((_, eb)) = &i.else_branch {
                let mut sub = tainted.clone();
                scan_expr(eb, local_sinks, &mut sub, hits);
            }
        }
        Expr::Match(m) => {
            scan_expr(&m.expr, local_sinks, tainted, hits);
            for arm in &m.arms {
                let mut sub = tainted.clone();
                scan_expr(&arm.body, local_sinks, &mut sub, hits);
            }
        }
        Expr::Loop(l) => scan_block(&l.body, local_sinks, tainted, hits),
        Expr::While(w) => {
            scan_expr(&w.cond, local_sinks, tainted, hits);
            scan_block(&w.body, local_sinks, tainted, hits);
        }
        Expr::ForLoop(f) => {
            scan_expr(&f.expr, local_sinks, tainted, hits);
            scan_block(&f.body, local_sinks, tainted, hits);
        }
        Expr::Try(t) => scan_expr(&t.expr, local_sinks, tainted, hits),
        Expr::Await(a) => scan_expr(&a.base, local_sinks, tainted, hits),
        Expr::Return(r) => {
            if let Some(e) = &r.expr {
                scan_expr(e, local_sinks, tainted, hits);
            }
        }
        Expr::Let(l) => scan_expr(&l.expr, local_sinks, tainted, hits),
        Expr::Binary(b) => {
            scan_expr(&b.left, local_sinks, tainted, hits);
            scan_expr(&b.right, local_sinks, tainted, hits);
        }
        Expr::Unary(u) => scan_expr(&u.expr, local_sinks, tainted, hits),
        Expr::Reference(r) => scan_expr(&r.expr, local_sinks, tainted, hits),
        Expr::Paren(p) => scan_expr(&p.expr, local_sinks, tainted, hits),
        Expr::Tuple(t) => {
            for e in &t.elems {
                scan_expr(e, local_sinks, tainted, hits);
            }
        }
        Expr::Struct(s) => {
            for f in &s.fields {
                scan_expr(&f.expr, local_sinks, tainted, hits);
            }
            if let Some(rest) = &s.rest {
                scan_expr(rest, local_sinks, tainted, hits);
            }
        }
        Expr::Array(a) => {
            for e in &a.elems {
                scan_expr(e, local_sinks, tainted, hits);
            }
        }
        Expr::Assign(a) => {
            check_mutation(expr, tainted);
            scan_expr(&a.right, local_sinks, tainted, hits);
        }
        Expr::Macro(m) => {
            // Catch `EventInput::new` / `ledger::append` nested inside macro args if any.
            let _ = m;
        }
        _ => {}
    }
}

fn scan_source(src: &str) -> Result<Vec<Hit>, String> {
    let ast: File = syn::parse_file(src).map_err(|e| format!("syn parse error: {e}"))?;
    if has_inner_cfg_test(&ast.attrs) {
        return Ok(Vec::new());
    }
    let local_sinks = collect_local_sinks(&ast);
    let mut hits = Vec::new();

    struct ItemScanner<'a> {
        local_sinks: &'a BTreeSet<String>,
        hits: &'a mut Vec<Hit>,
    }
    impl<'ast> Visit<'ast> for ItemScanner<'_> {
        fn visit_item_mod(&mut self, m: &'ast ItemMod) {
            if !is_cfg_test(&m.attrs) {
                visit::visit_item_mod(self, m);
            }
        }
        fn visit_item_fn(&mut self, f: &'ast ItemFn) {
            if is_cfg_test(&f.attrs) {
                return;
            }
            scan_block(&f.block, self.local_sinks, &BTreeMap::new(), self.hits);
        }
        fn visit_impl_item_fn(&mut self, f: &'ast syn::ImplItemFn) {
            if is_cfg_test(&f.attrs) {
                return;
            }
            scan_block(&f.block, self.local_sinks, &BTreeMap::new(), self.hits);
        }
        fn visit_trait_item_fn(&mut self, f: &'ast syn::TraitItemFn) {
            if is_cfg_test(&f.attrs) {
                return;
            }
            if let Some(body) = &f.default {
                scan_block(body, self.local_sinks, &BTreeMap::new(), self.hits);
            }
        }
    }

    ItemScanner { local_sinks: &local_sinks, hits: &mut hits }.visit_file(&ast);
    // Deduplicate hits that trigger both on `EventInput::new(...)` and its enclosing `ledger::append(...)`.
    hits.sort_by(|a, b| a.line.cmp(&b.line).then_with(|| a.detail.cmp(&b.detail)));
    hits.dedup_by_key(|h| h.line);
    Ok(hits)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn non_client_ledger_writers_do_not_shadow_actor_key() {
    let crates_dir = workspace_crates_dir();
    let mut all_files = Vec::new();
    let Ok(rd) = std::fs::read_dir(&crates_dir) else {
        panic!("could not read workspace crates dir {}", crates_dir.display());
    };
    let mut crate_dirs: Vec<PathBuf> = rd.filter_map(Result::ok).map(|e| e.path()).collect();
    crate_dirs.sort();
    for cdir in crate_dirs {
        let src_dir = cdir.join("src");
        if src_dir.is_dir() {
            collect_rs_files(&src_dir, &mut all_files);
        }
    }

    let mut skip_cfg_test_files = BTreeSet::new();
    let mut parsed_files: Vec<(String, String)> = Vec::new();
    for path in &all_files {
        let rel =
            path.strip_prefix(&crates_dir).expect("path under crates/").to_string_lossy().replace('\\', "/");
        let src = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        let ast: File = syn::parse_file(&src).unwrap_or_else(|e| panic!("syn failed to parse {rel}: {e}"));
        for s in cfg_test_mod_paths(path, &ast) {
            skip_cfg_test_files.insert(s);
        }
        parsed_files.push((rel, src));
    }

    // Vacuity check: ensure we actually scanned the workspace and saw HOT_FILES.
    assert!(
        parsed_files.len() >= 100,
        "vacuity check failed: expected >= 100 crate source files, scanned {}",
        parsed_files.len()
    );
    let seen: BTreeSet<&str> = parsed_files.iter().map(|(r, _)| r.as_str()).collect();
    for hot in HOT_FILES {
        assert!(seen.contains(hot), "vacuity check failed: expected hot file {hot} in scan");
    }

    let caps: BTreeMap<&str, usize> = TRANSITIONAL_347_CAPS.iter().copied().collect();
    let mut failures = Vec::new();
    for (idx, (rel, src)) in parsed_files.iter().enumerate() {
        if rel == ALLOWED_WRITER || skip_cfg_test_files.contains(&all_files[idx]) {
            continue;
        }
        let hits = scan_source(src).unwrap_or_else(|e| panic!("{rel}: {e}"));
        let cap = caps.get(rel.as_str()).copied().unwrap_or(0);
        if hits.len() > cap {
            for h in &hits {
                failures.push(format!("{rel}:{} — {} (cap {cap}, found {})", h.line, h.detail, hits.len()));
            }
        }
    }

    assert!(
        failures.is_empty(),
        "ledger event writers must not shadow `ACTOR_KEY` (\"actor\") with a payload field:\n  {}\n\
         Drop string \"actor\" (letting `originator` + `stamp_actor` carry attribution) or use \"actor_label\" \
         when a reader genuinely parses a display label.",
        failures.join("\n  ")
    );
}

#[test]
fn guard_catches_direct_wrapped_and_mutated_actor_shadowing_and_allows_safe_shapes() {
    // 1. Direct EventInput::new with json!({ "actor": who }).
    let direct = scan_source(
        r#"
        fn bad(tx: &mut WriteTx<'_>, who: &str) {
            let _ = ledger::append(tx, EventInput::new("default", "agent.x", json!({ "actor": who })).by(who));
        }
        "#,
    )
    .unwrap();
    assert_eq!(direct.len(), 1, "direct json! actor must be caught: {direct:?}");

    // 2. Same-file helper `emit` with wrapper `scrub`.
    let wrapped = scan_source(
        r#"
        fn emit(tx: &mut WriteTx<'_>, org: &str, ch: &str, payload: Value, by: &str) {
            let _ = ledger::append(tx, EventInput::new(org, ch, payload).by(by));
        }
        fn bad(tx: &mut WriteTx<'_>, org: &str, who: &str) {
            emit(tx, org, "agent.x", scrub(org, json!({ "task_id": 1, "actor": who })), who);
        }
        "#,
    )
    .unwrap();
    assert_eq!(wrapped.len(), 1, "wrapped helper emit actor must be caught: {wrapped:?}");

    // 3. Index mutation `payload["actor"] = ...` flowing into ledger::append.
    let mutated = scan_source(
        r#"
        fn bad(tx: &mut WriteTx<'_>, who: &str, mut payload: Value) {
            payload["actor"] = json!(who);
            let _ = ledger::append(tx, EventInput::new("default", "agent.x", payload).by(who));
        }
        "#,
    )
    .unwrap();
    assert_eq!(mutated.len(), 1, "index-mutated payload actor must be caught: {mutated:?}");

    // 4. Local variable initialized from json!({ "actor": who }) passed to cross-module agents::emit.
    let local_var = scan_source(
        r#"
        fn bad(tx: &mut WriteTx<'_>, org: &str, who: &str) {
            let payload = json!({ "kind": "k", "actor": who });
            let _ = agents::emit(tx, org, "agent.x", payload, who, None);
        }
        "#,
    )
    .unwrap();
    assert_eq!(local_var.len(), 1, "local variable actor must be caught: {local_var:?}");

    // 5. Map `.insert("actor", ...)` flowing into ledger sink.
    let inserted = scan_source(
        r#"
        fn bad(tx: &mut WriteTx<'_>, who: &str) {
            let mut payload = json!({});
            payload.as_object_mut().unwrap().insert("actor".into(), json!(who));
            let _ = ledger::append(tx, EventInput::new("default", "agent.x", payload).by(who));
        }
        "#,
    )
    .unwrap();
    assert_eq!(inserted.len(), 1, "map insert actor must be caught: {inserted:?}");

    // 5b. Imported cross-module sink + tuple destructuring.
    let imported_tuple = scan_source(
        r#"
        use crate::families::tasks::{emit, other};
        fn bad(tx: &mut WriteTx<'_>, org: &str, who: &str) {
            let (by, payload) = (who.to_string(), json!({ "actor": who }));
            let _ = emit(tx, org, "agent.x", payload, &by);
        }
        "#,
    )
    .unwrap();
    assert_eq!(
        imported_tuple.len(),
        1,
        "imported sink + tuple destructuring must be caught: {imported_tuple:?}"
    );

    // 6. Safe: API tool reply with `"actor": who`, ledger payload with `"actor_label": who` or omitted.
    let safe = scan_source(
        r#"
        fn good(tx: &mut WriteTx<'_>, org: &str, who: &str) -> Value {
            let _ = ledger::append(tx, EventInput::new(org, "agent.x", json!({ "actor_label": who })).by(who));
            json!({ "ok": true, "actor": who })
        }
        "#,
    )
    .unwrap();
    assert!(safe.is_empty(), "safe API reply and actor_label must not be flagged: {safe:?}");

    // 7. Safe: local variable with `"actor"` removed before ledger sink.
    let cleaned = scan_source(
        r#"
        fn good_cleaned(tx: &mut WriteTx<'_>, who: &str) -> Value {
            let reply = json!({ "task_id": 1, "actor": who });
            let mut logged = reply.clone();
            logged.as_object_mut().unwrap().remove("actor");
            let _ = ledger::append(tx, EventInput::new("default", "agent.x", logged).by(who));
            reply
        }
        "#,
    )
    .unwrap();
    assert!(cleaned.is_empty(), "cleaned local variable must not be flagged: {cleaned:?}");
}
