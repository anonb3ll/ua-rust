//! The label-key ratchet (`docs/store.md`, "Label-key ratchet"; slice I2 of
//! `docs/identity-migration.md`): SQL that keys on a principal's label may
//! only go away, because gate 1 moves every such key to an immutable id.
//!
//! The test scans the non-test source of every workspace crate (including
//! `ua-store`) with `syn`, the way the raw-SQL ratchet (`sql_guard.rs`) does:
//! a file `syn` cannot parse fails the test (fail closed), inline
//! `#[cfg(test)]` code, inner `#![cfg(test)]` files and modules, and
//! out-of-line `#[cfg(test)] mod m;` files are skipped, and comments and
//! attributes (so doc comments) are never read. Every string literal is
//! read, including literals inside macro invocations (`format!`, `vec!`,
//! `concat!`, `macro_rules!` bodies), and the SQL in it is tokenized. Per
//! file it counts three categories:
//!
//! - `label_predicate`: a predicate on a column of [`LABEL_COLUMNS`] (the
//!   label-shaped columns of the design's inventory, §1.4);
//! - `attribution_predicate`: a predicate on a column of
//!   [`ATTRIBUTION_COLUMNS`] (§1.3), which records who did something and
//!   must never become a lookup key;
//! - `caller_label_bind`: `caller.label` passed straight into a
//!   `params!` / `named_params!` bind list.
//!
//! # The counting rule
//!
//! SQL text is tokenized first (case-insensitive; `'..'` strings and `--` /
//! `/* */` comments dropped; `"col"` and `` `col` `` are identifiers), so the
//! pattern below is over tokens, not characters. In regex form, with `COL`
//! one name from the column set and `BOUND` a bound value:
//!
//! ```text
//! REF   = ( ident "." )* COL                       -- t.col, "col"
//!       | ( lower | upper ) "(" ( ident "." )* COL ")"
//! BOUND = "?" digits? | ":" ident | "@" ident | "$" ident
//!       | "{" ... "}"          -- format arg, after = / == only; never {..:?}
//!       | ( lower | upper ) "("
//! PRED  = REF ( COLLATE ident )? ( "=" | "==" | IS ) BOUND   -- IS NOT excluded
//!       | REF ( COLLATE ident )? NOT? IN "("
//!       | BOUND ( "=" | "==" | IS ) REF                       -- reversed
//! ```
//!
//! Each `PRED` match counts once. Not counted:
//!
//! - **`SET` assignments.** From a `SET` keyword to the `WHERE`, `FROM`,
//!   `RETURNING` or `;` at the same paren depth (or the `)` that closes it),
//!   `COL = ?` is an assignment (`UPDATE t SET resolved_by = ?5`,
//!   `DO UPDATE SET agent = ?1`): it writes a label and keys on nothing. A
//!   predicate inside a parenthesised subquery in the `SET` list, or after
//!   the `WHERE`, is counted.
//! - a column compared with another column (`ON n.agent = a.label`, a
//!   trigger's `label = NEW.agent`), and `!=`, `<>`, `IS NOT`, `LIKE`;
//! - `{:?}` / `{x:?}` (Debug output) and `is {}` (prose in a message).
//!
//! Each count is compared with [`BASELINE_FILE`]. A file above its baseline,
//! or a file missing from it with a nonzero count, fails: resolve the
//! principal once and key by its id instead. A file below its baseline
//! passes and prints a notice: lower the baseline in the same change. The
//! baseline is only ever lowered by hand, never regenerated upward.
//!
//! Before comparing, a vacuity check ([`vacuity`]) fails the test when the
//! scan saw no files, missed one of [`HOT_FILES`], or measured 0 for a
//! baseline entry, so a workspace-root bug that scans nothing cannot pass by
//! reading every count as "fell to 0". A file whose last predicate is really
//! removed therefore needs its baseline line deleted in the same change.
//!
//! Known limits (the raw-SQL ratchet bounds where new SQL may appear at all):
//! a column name supplied by a `format!` argument rather than written in the
//! literal (`format!("{col} = ?")`), and SQL split across `concat!` pieces
//! between the column and its operator, are not seen. `caller_label_bind` is
//! a speed bump, not a guarantee: `let me = &caller.label; params![me]` binds
//! the same label and is not counted. The predicate counts are the
//! load-bearing ones.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use syn::visit::{self, Visit};
use syn::{AttrStyle, Attribute, Expr, File, Item, ItemMod, LitStr, Stmt};

/// Label-shaped columns: the column set of the design's §1.4 measure, the
/// columns that hold a principal's label as a key or as a reference carrying
/// a credential, ownership, work or authority. `provider_accounts.label` is a
/// hub table (§1.3) but shares the name and is counted with the rest.
const LABEL_COLUMNS: &[&str] = &[
    "label",
    "agent",
    "agent_label",
    "node",
    "from_agent",
    "to_agent",
    "requested_by",
    "resolved_by",
    "claimed_by",
    "owner",
    "recipient",
    "sender",
    "identity",
    "subject",
    "target",
];

/// Attribution columns: the names of the design's §1.3 columns (who did
/// something, by label, carrying no authority) that are not already in
/// [`LABEL_COLUMNS`] (`owner`, `resolved_by` and `requested_by` are in both
/// lists and count there).
const ATTRIBUTION_COLUMNS: &[&str] = &[
    "actor",
    "added_by",
    "approved_by",
    "approving_by",
    "asserted_by",
    "assigned_by",
    "attested_by",
    "author",
    "authorized_by",
    "bound_by",
    "caller",
    "cancelled_by",
    "consumed_by",
    "created_by",
    "decided_by",
    "declined_by",
    "granted_by",
    "imposed_by",
    "issued_by",
    "linked_by",
    "originator",
    "parked_by",
    "proposer",
    "published_by",
    "recorded_by",
    "registered_by",
    "released_by",
    "replaced_by",
    "reported_by",
    "retired_by",
    "reviewed_by",
    "revoked_by",
    "started_by",
    "updated_by",
    "yanked_by",
];

/// The checked-in baseline, relative to this crate's manifest directory.
const BASELINE_FILE: &str = "tests/label_key_guard/baseline.txt";

/// Files the scan must find, each with label predicates today: the three
/// hottest files of the design's §1.4 list. If one moves or is split, point
/// this at its new path in the same change.
const HOT_FILES: &[&str] = &[
    "ua-tools/src/families/harness_config/mod.rs",
    "ua-tools/src/families/nodes.rs",
    "ua-tools/src/families/governance/lifecycle.rs",
];

const CATEGORIES: &[&str] = &["label_predicate", "attribution_predicate", "caller_label_bind"];

// ---------------------------------------------------------------------------
// SQL tokens and predicates
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    /// An identifier or keyword, lowercased; a quoted identifier unquoted.
    Ident(String),
    /// `?`, `?NNN`, `:name`, `@name`, `$name`.
    Placeholder,
    /// A `{..}` format interpolation.
    Interp,
    Dot,
    LParen,
    RParen,
    Semi,
    /// `=`, `==`, `!=`, `<>`, `<`, `>`, `<=`, `>=`.
    Op(&'static str),
    Other,
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn tokenize(sql: &str) -> Vec<Tok> {
    let cs: Vec<char> = sql.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < cs.len() {
        let c = cs[i];
        let next = cs.get(i + 1).copied();
        if c.is_whitespace() {
            i += 1;
        } else if c == '-' && next == Some('-') {
            while i < cs.len() && cs[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && next == Some('*') {
            i += 2;
            while i < cs.len() && !(cs[i] == '*' && cs.get(i + 1) == Some(&'/')) {
                i += 1;
            }
            i += 2;
        } else if c == '\'' {
            // A SQL string literal; `''` is an escaped quote.
            i += 1;
            while i < cs.len() {
                if cs[i] == '\'' {
                    if cs.get(i + 1) == Some(&'\'') {
                        i += 2;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            i += 1;
            out.push(Tok::Other);
        } else if c == '"' || c == '`' {
            let close = c;
            let start = i + 1;
            i = start;
            while i < cs.len() && cs[i] != close {
                i += 1;
            }
            out.push(Tok::Ident(cs[start..i.min(cs.len())].iter().collect::<String>().to_ascii_lowercase()));
            i += 1;
        } else if c == '{' {
            if next == Some('{') {
                i += 2;
                out.push(Tok::Other);
                continue;
            }
            let start = i;
            while i < cs.len() && cs[i] != '}' {
                i += 1;
            }
            // `{:?}` / `{x:?}` is `Debug` output in a message, never SQL.
            let debug = cs[start..i.min(cs.len())].iter().collect::<String>().contains(":?");
            i += 1;
            out.push(if debug { Tok::Other } else { Tok::Interp });
        } else if c == '?' {
            i += 1;
            while i < cs.len() && cs[i].is_ascii_digit() {
                i += 1;
            }
            out.push(Tok::Placeholder);
        } else if matches!(c, ':' | '@' | '$') && next.is_some_and(is_ident_start) {
            i += 1;
            while i < cs.len() && is_ident_char(cs[i]) {
                i += 1;
            }
            out.push(Tok::Placeholder);
        } else if is_ident_start(c) {
            let start = i;
            while i < cs.len() && is_ident_char(cs[i]) {
                i += 1;
            }
            out.push(Tok::Ident(cs[start..i].iter().collect::<String>().to_ascii_lowercase()));
        } else if c.is_ascii_digit() {
            while i < cs.len() && is_ident_char(cs[i]) {
                i += 1;
            }
            out.push(Tok::Other);
        } else {
            let two: Option<&'static str> = match (c, next) {
                ('=', Some('=')) => Some("=="),
                ('!', Some('=')) => Some("!="),
                ('<', Some('>')) => Some("<>"),
                ('<', Some('=')) => Some("<="),
                ('>', Some('=')) => Some(">="),
                _ => None,
            };
            if let Some(op) = two {
                out.push(Tok::Op(op));
                i += 2;
                continue;
            }
            out.push(match c {
                '.' => Tok::Dot,
                '(' => Tok::LParen,
                ')' => Tok::RParen,
                ';' => Tok::Semi,
                '=' => Tok::Op("="),
                '<' => Tok::Op("<"),
                '>' => Tok::Op(">"),
                _ => Tok::Other,
            });
            i += 1;
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ColumnClass {
    Label,
    Attribution,
}

fn column_class(name: &str) -> Option<ColumnClass> {
    if LABEL_COLUMNS.contains(&name) {
        Some(ColumnClass::Label)
    } else if ATTRIBUTION_COLUMNS.contains(&name) {
        Some(ColumnClass::Attribution)
    } else {
        None
    }
}

fn ident_at(toks: &[Tok], i: usize) -> Option<&str> {
    match toks.get(i) {
        Some(Tok::Ident(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn is_case_fold(toks: &[Tok], i: usize) -> bool {
    matches!(ident_at(toks, i), Some("lower" | "upper"))
}

/// A column reference starting at `i`: an identifier that is not a
/// qualifier (`t` in `t.col`), or `lower(col)` / `upper(col)`. Returns the
/// column's name and the index just past the reference.
fn column_ref(toks: &[Tok], i: usize) -> Option<(&str, usize)> {
    if is_case_fold(toks, i) && toks.get(i + 1) == Some(&Tok::LParen) {
        let mut j = i + 2;
        while ident_at(toks, j).is_some() && toks.get(j + 1) == Some(&Tok::Dot) {
            j += 2;
        }
        let name = ident_at(toks, j)?;
        return (toks.get(j + 1) == Some(&Tok::RParen)).then_some((name, j + 2));
    }
    let name = ident_at(toks, i)?;
    if toks.get(i + 1) == Some(&Tok::Dot) {
        return None;
    }
    Some((name, i + 1))
}

/// A bound value starting at `i`: a placeholder, a format interpolation
/// (after `=` / `==` only: `is {}` is prose), or a case-folding call
/// (`lower(?)`).
fn is_bound_value(toks: &[Tok], i: usize) -> bool {
    match toks.get(i) {
        Some(Tok::Placeholder) => true,
        Some(Tok::Interp) => matches!(toks.get(i.wrapping_sub(1)), Some(Tok::Op(_))),
        Some(Tok::Ident(_)) => is_case_fold(toks, i) && toks.get(i + 1) == Some(&Tok::LParen),
        _ => false,
    }
}

fn is_equality(toks: &[Tok], i: usize) -> Option<usize> {
    match toks.get(i) {
        Some(Tok::Op("=" | "==")) => Some(i + 1),
        Some(Tok::Ident(s)) if s == "is" && ident_at(toks, i + 1) != Some("not") => Some(i + 1),
        _ => None,
    }
}

/// Whether the column reference ending just before `j` is compared with a
/// bound value or tested with `IN (`.
fn keys_on_column(toks: &[Tok], mut j: usize) -> bool {
    if ident_at(toks, j) == Some("collate") {
        j += 2;
    }
    if let Some(k) = is_equality(toks, j) {
        return is_bound_value(toks, k);
    }
    if ident_at(toks, j) == Some("not") {
        j += 1;
    }
    ident_at(toks, j) == Some("in") && toks.get(j + 1) == Some(&Tok::LParen)
}

/// The label-keyed predicates in one piece of SQL text, by column class.
fn predicates(sql: &str) -> Vec<(ColumnClass, String)> {
    let toks = tokenize(sql);
    let mut out = Vec::new();
    let mut depth = 0usize;
    // The paren depth of an open `SET` list, where `col = ?` is an assignment.
    let mut set_depth: Option<usize> = None;
    let mut i = 0;
    while i < toks.len() {
        match &toks[i] {
            Tok::LParen => depth += 1,
            Tok::RParen => {
                depth = depth.saturating_sub(1);
                if set_depth.is_some_and(|d| depth < d) {
                    set_depth = None;
                }
            }
            Tok::Semi => set_depth = None,
            Tok::Ident(s) if s == "set" => set_depth = Some(depth),
            Tok::Ident(s)
                if matches!(s.as_str(), "where" | "from" | "returning") && set_depth == Some(depth) =>
            {
                set_depth = None;
            }
            _ => {}
        }
        let assignment = set_depth == Some(depth);
        // `col = ?`, `col IN (`, `lower(col) = ?`.
        if let Some((name, end)) = column_ref(&toks, i)
            && let Some(class) = column_class(name)
            && !assignment
            && keys_on_column(&toks, end)
        {
            out.push((class, name.to_string()));
        }
        // `? = col`.
        if matches!(toks[i], Tok::Placeholder | Tok::Interp)
            && !assignment
            && let Some(k) = is_equality(&toks, i + 1)
            && (toks[i] == Tok::Placeholder || matches!(toks[i + 1], Tok::Op(_)))
            && let Some((name, _)) = column_ref(&toks, k)
            && let Some(class) = column_class(name)
        {
            out.push((class, name.to_string()));
        }
        i += 1;
    }
    out
}

// ---------------------------------------------------------------------------
// `#[cfg(test)]` handling (as in `sql_guard.rs`)
// ---------------------------------------------------------------------------

fn cfg_tokens_require_test(tokens: TokenStream) -> bool {
    let items: Vec<TokenTree> = tokens.into_iter().collect();
    if items.len() == 1
        && let TokenTree::Ident(id) = &items[0]
        && id == "test"
    {
        return true;
    }
    if items.len() >= 2
        && let TokenTree::Ident(id) = &items[0]
        && id == "all"
        && let TokenTree::Group(g) = &items[1]
        && g.delimiter() == Delimiter::Parenthesis
    {
        return split_tt_commas(g.stream()).into_iter().any(cfg_tokens_require_test);
    }
    false
}

fn split_tt_commas(stream: TokenStream) -> Vec<TokenStream> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    for tt in stream {
        if let TokenTree::Punct(p) = &tt
            && p.as_char() == ','
        {
            if !cur.is_empty() {
                out.push(cur.drain(..).collect());
            }
            continue;
        }
        cur.push(tt);
    }
    if !cur.is_empty() {
        out.push(cur.into_iter().collect());
    }
    out
}

fn attr_is_cfg_test(attr: &Attribute) -> bool {
    attr.path().is_ident("cfg")
        && matches!(&attr.meta, syn::Meta::List(list) if cfg_tokens_require_test(list.tokens.clone()))
}

fn attrs_have_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(attr_is_cfg_test)
}

fn attrs_have_inner_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| matches!(a.style, AttrStyle::Inner(_)) && attr_is_cfg_test(a))
}

fn attr_path_value(attrs: &[Attribute]) -> Option<String> {
    attrs.iter().find_map(|attr| {
        if attr.path().is_ident("path")
            && let syn::Meta::NameValue(nv) = &attr.meta
            && let Expr::Lit(lit) = &nv.value
            && let syn::Lit::Str(s) = &lit.lit
        {
            return Some(s.value());
        }
        None
    })
}

fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(x) => &x.attrs,
        Item::Enum(x) => &x.attrs,
        Item::ExternCrate(x) => &x.attrs,
        Item::Fn(x) => &x.attrs,
        Item::ForeignMod(x) => &x.attrs,
        Item::Impl(x) => &x.attrs,
        Item::Macro(x) => &x.attrs,
        Item::Mod(x) => &x.attrs,
        Item::Static(x) => &x.attrs,
        Item::Struct(x) => &x.attrs,
        Item::Trait(x) => &x.attrs,
        Item::TraitAlias(x) => &x.attrs,
        Item::Type(x) => &x.attrs,
        Item::Union(x) => &x.attrs,
        Item::Use(x) => &x.attrs,
        _ => &[],
    }
}

fn impl_item_attrs(item: &syn::ImplItem) -> &[Attribute] {
    match item {
        syn::ImplItem::Const(x) => &x.attrs,
        syn::ImplItem::Fn(x) => &x.attrs,
        syn::ImplItem::Type(x) => &x.attrs,
        syn::ImplItem::Macro(x) => &x.attrs,
        _ => &[],
    }
}

fn trait_item_attrs(item: &syn::TraitItem) -> &[Attribute] {
    match item {
        syn::TraitItem::Const(x) => &x.attrs,
        syn::TraitItem::Fn(x) => &x.attrs,
        syn::TraitItem::Type(x) => &x.attrs,
        syn::TraitItem::Macro(x) => &x.attrs,
        _ => &[],
    }
}

fn expr_attrs(expr: &Expr) -> &[Attribute] {
    match expr {
        Expr::Array(x) => &x.attrs,
        Expr::Assign(x) => &x.attrs,
        Expr::Async(x) => &x.attrs,
        Expr::Await(x) => &x.attrs,
        Expr::Binary(x) => &x.attrs,
        Expr::Block(x) => &x.attrs,
        Expr::Break(x) => &x.attrs,
        Expr::Call(x) => &x.attrs,
        Expr::Cast(x) => &x.attrs,
        Expr::Closure(x) => &x.attrs,
        Expr::Const(x) => &x.attrs,
        Expr::Continue(x) => &x.attrs,
        Expr::Field(x) => &x.attrs,
        Expr::ForLoop(x) => &x.attrs,
        Expr::Group(x) => &x.attrs,
        Expr::If(x) => &x.attrs,
        Expr::Index(x) => &x.attrs,
        Expr::Infer(x) => &x.attrs,
        Expr::Let(x) => &x.attrs,
        Expr::Lit(x) => &x.attrs,
        Expr::Loop(x) => &x.attrs,
        Expr::Macro(x) => &x.attrs,
        Expr::Match(x) => &x.attrs,
        Expr::MethodCall(x) => &x.attrs,
        Expr::Paren(x) => &x.attrs,
        Expr::Path(x) => &x.attrs,
        Expr::Range(x) => &x.attrs,
        Expr::RawAddr(x) => &x.attrs,
        Expr::Reference(x) => &x.attrs,
        Expr::Repeat(x) => &x.attrs,
        Expr::Return(x) => &x.attrs,
        Expr::Struct(x) => &x.attrs,
        Expr::Try(x) => &x.attrs,
        Expr::TryBlock(x) => &x.attrs,
        Expr::Tuple(x) => &x.attrs,
        Expr::Unary(x) => &x.attrs,
        Expr::Unsafe(x) => &x.attrs,
        Expr::While(x) => &x.attrs,
        Expr::Yield(x) => &x.attrs,
        _ => &[],
    }
}

/// Out-of-line `#[cfg(test)] mod m;` targets (honouring `#[path]`).
struct TestModFinder<'a> {
    file_path: &'a Path,
    excluded_files: &'a mut BTreeSet<PathBuf>,
    excluded_dirs: &'a mut BTreeSet<PathBuf>,
}

impl<'ast> Visit<'ast> for TestModFinder<'_> {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if node.content.is_none() && attrs_have_cfg_test(&node.attrs) {
            let parent_dir = self.file_path.parent().unwrap_or_else(|| Path::new(""));
            let stem = self.file_path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            let is_mod_root = matches!(stem, "lib" | "main" | "mod");
            let name = node.ident.to_string();
            let mut candidates = Vec::new();
            if let Some(rel) = attr_path_value(&node.attrs) {
                candidates.push(parent_dir.join(&rel));
                if !is_mod_root {
                    candidates.push(parent_dir.join(stem).join(&rel));
                }
            } else if is_mod_root {
                candidates.push(parent_dir.join(format!("{name}.rs")));
                candidates.push(parent_dir.join(&name).join("mod.rs"));
            } else {
                candidates.push(parent_dir.join(stem).join(format!("{name}.rs")));
                candidates.push(parent_dir.join(stem).join(&name).join("mod.rs"));
                candidates.push(parent_dir.join(format!("{name}.rs")));
            }
            for cand in candidates {
                if let Ok(canon) = std::fs::canonicalize(&cand) {
                    if canon.file_name().and_then(|n| n.to_str()) == Some("mod.rs")
                        && let Some(dir) = canon.parent()
                    {
                        self.excluded_dirs.insert(dir.to_path_buf());
                    }
                    self.excluded_files.insert(canon);
                }
            }
            return;
        }
        if attrs_have_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_item_mod(self, node);
    }
}

// ---------------------------------------------------------------------------
// Source scanner
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct Site {
    category: &'static str,
    line: usize,
    what: String,
}

#[derive(Default)]
struct SiteCollector {
    sites: Vec<Site>,
}

impl SiteCollector {
    fn sql(&mut self, text: &str, line: usize) {
        for (class, col) in predicates(text) {
            let category = match class {
                ColumnClass::Label => "label_predicate",
                ColumnClass::Attribution => "attribution_predicate",
            };
            self.sites.push(Site { category, line, what: col });
        }
    }

    /// Every string literal in a macro's tokens, skipping `#[..]` / `#![..]`
    /// attributes (doc comments inside `macro_rules!`).
    fn tokens(&mut self, stream: TokenStream) {
        let tts: Vec<TokenTree> = stream.into_iter().collect();
        let mut i = 0;
        while i < tts.len() {
            if let TokenTree::Punct(p) = &tts[i]
                && p.as_char() == '#'
            {
                let mut j = i + 1;
                if let Some(TokenTree::Punct(bang)) = tts.get(j)
                    && bang.as_char() == '!'
                {
                    j += 1;
                }
                if let Some(TokenTree::Group(g)) = tts.get(j)
                    && g.delimiter() == Delimiter::Bracket
                {
                    i = j + 1;
                    continue;
                }
            }
            match &tts[i] {
                TokenTree::Group(g) => self.tokens(g.stream()),
                TokenTree::Literal(lit) => {
                    if let Ok(s) = syn::parse2::<LitStr>(TokenTree::Literal(lit.clone()).into()) {
                        self.sql(&s.value(), lit.span().start().line);
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }

    /// `caller.label` in a bind list.
    fn caller_label_binds(&mut self, stream: TokenStream) {
        let tts: Vec<TokenTree> = stream.into_iter().collect();
        for (i, tt) in tts.iter().enumerate() {
            match tt {
                TokenTree::Group(g) => self.caller_label_binds(g.stream()),
                // `caller.label`, also as `ctx.caller.label` or
                // `caller.label.as_str()`: the label is the bound value.
                TokenTree::Ident(id) if id == "caller" => {
                    if let (Some(TokenTree::Punct(dot)), Some(TokenTree::Ident(field))) =
                        (tts.get(i + 1), tts.get(i + 2))
                        && dot.as_char() == '.'
                        && field == "label"
                    {
                        let line = id.span().start().line;
                        self.sites.push(Site {
                            category: "caller_label_bind",
                            line,
                            what: "caller.label".into(),
                        });
                    }
                }
                _ => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for SiteCollector {
    fn visit_attribute(&mut self, _: &'ast Attribute) {}

    fn visit_item(&mut self, node: &'ast Item) {
        if !attrs_have_cfg_test(item_attrs(node)) {
            visit::visit_item(self, node);
        }
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if !attrs_have_inner_cfg_test(&node.attrs) {
            visit::visit_item_mod(self, node);
        }
    }

    fn visit_impl_item(&mut self, node: &'ast syn::ImplItem) {
        if !attrs_have_cfg_test(impl_item_attrs(node)) {
            visit::visit_impl_item(self, node);
        }
    }

    fn visit_trait_item(&mut self, node: &'ast syn::TraitItem) {
        if !attrs_have_cfg_test(trait_item_attrs(node)) {
            visit::visit_trait_item(self, node);
        }
    }

    fn visit_stmt(&mut self, node: &'ast Stmt) {
        let skip = match node {
            Stmt::Local(l) => attrs_have_cfg_test(&l.attrs),
            Stmt::Macro(m) => attrs_have_cfg_test(&m.attrs),
            Stmt::Item(_) | Stmt::Expr(..) => false,
        };
        if !skip {
            visit::visit_stmt(self, node);
        }
    }

    fn visit_expr(&mut self, node: &'ast Expr) {
        if !attrs_have_cfg_test(expr_attrs(node)) {
            visit::visit_expr(self, node);
        }
    }

    fn visit_arm(&mut self, node: &'ast syn::Arm) {
        if !attrs_have_cfg_test(&node.attrs) {
            visit::visit_arm(self, node);
        }
    }

    fn visit_field_value(&mut self, node: &'ast syn::FieldValue) {
        if !attrs_have_cfg_test(&node.attrs) {
            visit::visit_field_value(self, node);
        }
    }

    fn visit_lit_str(&mut self, node: &'ast LitStr) {
        self.sql(&node.value(), node.span().start().line);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        self.tokens(node.tokens.clone());
        let last = node.path.segments.last().map(|s| s.ident.to_string());
        if matches!(last.as_deref(), Some("params" | "named_params")) {
            self.caller_label_binds(node.tokens.clone());
        }
        visit::visit_macro(self, node);
    }
}

fn sites_in(ast: &File) -> Vec<Site> {
    let mut c = SiteCollector::default();
    c.visit_file(ast);
    c.sites
}

fn rust_files_under(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files_under(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// `(crate/relative/path, sites)` for every non-test source file under
/// `crates_dir/*/src`.
fn scan_crates_dir(crates_dir: &Path) -> Vec<(String, Vec<Site>)> {
    let mut crate_dirs: Vec<PathBuf> = std::fs::read_dir(crates_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.join("src").is_dir())
        .collect();
    crate_dirs.sort();

    let mut excluded_files = BTreeSet::new();
    let mut excluded_dirs = BTreeSet::new();
    let mut parsed = Vec::new();
    for cdir in crate_dirs {
        let krate = cdir.file_name().unwrap().to_string_lossy().into_owned();
        let mut files = Vec::new();
        rust_files_under(&cdir.join("src"), &mut files);
        files.sort();
        for f in files {
            let rel = f.strip_prefix(&cdir).unwrap().to_string_lossy().replace('\\', "/");
            let key = format!("{krate}/{rel}");
            let text = std::fs::read_to_string(&f).unwrap();
            let ast = syn::parse_file(&text).unwrap_or_else(|e| panic!("syn failed to parse {key}: {e}"));
            if attrs_have_inner_cfg_test(&ast.attrs) {
                continue;
            }
            let mut finder = TestModFinder {
                file_path: &f,
                excluded_files: &mut excluded_files,
                excluded_dirs: &mut excluded_dirs,
            };
            finder.visit_file(&ast);
            parsed.push((key, f, ast));
        }
    }

    let mut out = Vec::new();
    for (key, path, ast) in parsed {
        if let Ok(canon) = std::fs::canonicalize(&path)
            && (excluded_files.contains(&canon) || excluded_dirs.iter().any(|d| canon.starts_with(d)))
        {
            continue;
        }
        out.push((key, sites_in(&ast)));
    }
    out
}

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

type Counts = BTreeMap<(String, String), usize>;

fn counts_of(files: &[(String, Vec<Site>)]) -> Counts {
    let mut out = Counts::new();
    for (key, sites) in files {
        for s in sites {
            *out.entry((s.category.to_string(), key.clone())).or_default() += 1;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Baseline
// ---------------------------------------------------------------------------

/// Parses `category path count` lines; `#` starts a comment.
fn parse_baseline(text: &str) -> Result<Counts, String> {
    let mut out = Counts::new();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        let [category, path, count] = parts[..] else {
            return Err(format!("{BASELINE_FILE}:{}: expected `category path count`, got {raw:?}", n + 1));
        };
        if !CATEGORIES.contains(&category) {
            return Err(format!("{BASELINE_FILE}:{}: unknown category {category:?}", n + 1));
        }
        let count: usize =
            count.parse().map_err(|_| format!("{BASELINE_FILE}:{}: bad count {count:?}", n + 1))?;
        if out.insert((category.to_string(), path.to_string()), count).is_some() {
            return Err(format!("{BASELINE_FILE}:{}: duplicate entry for {category} {path}", n + 1));
        }
    }
    Ok(out)
}

fn render_baseline(counts: &Counts) -> String {
    let mut out = String::new();
    for category in CATEGORIES {
        let total: usize = counts.iter().filter(|((c, _), _)| c == category).map(|(_, n)| n).sum();
        let files = counts.iter().filter(|((c, _), n)| c == category && **n > 0).count();
        let _ = writeln!(out, "# {category}: {total} in {files} files");
        for ((c, path), n) in counts {
            if c == category && *n > 0 {
                let _ = writeln!(out, "{c} {path} {n}");
            }
        }
    }
    out
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Verdict {
    /// Counts above the baseline, or new files with a nonzero count.
    failures: Vec<String>,
    /// Counts below the baseline: lower it.
    stale: Vec<String>,
}

fn compare(baseline: &Counts, measured: &Counts) -> Verdict {
    let mut v = Verdict::default();
    let keys: BTreeSet<&(String, String)> = baseline.keys().chain(measured.keys()).collect();
    for key @ (category, path) in keys {
        let base = baseline.get(key).copied();
        let now = measured.get(key).copied().unwrap_or(0);
        match base {
            None if now > 0 => v.failures.push(format!(
                "{path}: {now} new {category} site(s), and the file has no baseline entry (baseline 0)"
            )),
            Some(b) if now > b => {
                v.failures.push(format!("{path}: {category} rose from {b} to {now}"));
            }
            Some(b) if now < b => {
                v.stale.push(format!("{category} {path} {b} -> {now}"));
            }
            _ => {}
        }
    }
    v
}

/// Fails a scan that cannot be the real workspace: no files, a missing
/// [`HOT_FILES`] entry, or a baseline entry measured at 0.
fn vacuity(files: &[(String, Vec<Site>)], baseline: &Counts, measured: &Counts) -> Result<(), String> {
    let mut problems = Vec::new();
    if files.is_empty() {
        problems.push("the scan found no source files".to_string());
    }
    let scanned: BTreeSet<&str> = files.iter().map(|(k, _)| k.as_str()).collect();
    for hot in HOT_FILES {
        if !scanned.contains(hot) {
            problems.push(format!("the scan did not find {hot}"));
        }
    }
    for (key @ (category, path), n) in baseline {
        if *n >= 1 && measured.get(key).copied().unwrap_or(0) == 0 {
            problems.push(format!("{category} {path}: baseline {n}, measured 0"));
        }
    }
    if problems.is_empty() {
        return Ok(());
    }
    Err(format!(
        "label-key ratchet: the scan looks vacuous, so it proves nothing.\n  {}\n\nCheck the workspace \
         root the guard scans ({}). If a file's last predicate was really removed, delete its line \
         from {BASELINE_FILE}; if a hot file moved, update HOT_FILES.",
        problems.join("\n  "),
        crates_dir().display(),
    ))
}

fn baseline_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(BASELINE_FILE)
}

fn sites_listing(files: &[(String, Vec<Site>)], only: Option<&BTreeSet<(String, String)>>) -> String {
    let mut out = String::new();
    for (key, sites) in files {
        for s in sites {
            if only.is_none_or(|o| o.contains(&(s.category.to_string(), key.clone()))) {
                let _ = writeln!(out, "  {key}:{} {} on `{}`", s.line, s.category, s.what);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// The ratchet
// ---------------------------------------------------------------------------

#[test]
fn label_keyed_sql_only_goes_down() {
    let files = scan_crates_dir(&crates_dir());
    let measured = counts_of(&files);
    let text = std::fs::read_to_string(baseline_path())
        .unwrap_or_else(|e| panic!("cannot read {BASELINE_FILE}: {e}"));
    let baseline = parse_baseline(&text).unwrap_or_else(|e| panic!("{e}"));
    if let Err(e) = vacuity(&files, &baseline, &measured) {
        panic!("{e}");
    }
    let verdict = compare(&baseline, &measured);

    if !verdict.stale.is_empty() {
        eprintln!(
            "label-key ratchet: these counts fell below {BASELINE_FILE}. Lower the baseline to the \
             new count in this change (it only ever goes down):\n  {}",
            verdict.stale.join("\n  ")
        );
    }
    if !verdict.failures.is_empty() {
        let risen: BTreeSet<(String, String)> = measured
            .iter()
            .filter(|(k, n)| baseline.get(*k).copied().unwrap_or(0) < **n)
            .map(|(k, _)| k.clone())
            .collect();
        panic!(
            "label-key ratchet: SQL that keys on a principal's label went up.\n  {}\n\nSites in those \
             files:\n{}\nRemove the new predicate: resolve the principal once and key the query by its \
             id (docs/identity-migration.md, Resolution). Do not raise {BASELINE_FILE}; edit it only \
             to lower a count.",
            verdict.failures.join("\n  "),
            sites_listing(&files, Some(&risen)),
        );
    }
}

/// Prints the measured counts in the baseline format (and each site with
/// `LABEL_KEY_GUARD_SITES=1`), for reviewing or lowering the baseline:
/// `cargo test -p ua-store --test it label_key_guard::print_measured -- --ignored --nocapture`.
#[test]
#[ignore]
fn print_measured() {
    let files = scan_crates_dir(&crates_dir());
    print!("{}", render_baseline(&counts_of(&files)));
    if std::env::var_os("LABEL_KEY_GUARD_SITES").is_some() {
        print!("{}", sites_listing(&files, None));
    }
}

// ---------------------------------------------------------------------------
// Self-tests
// ---------------------------------------------------------------------------

fn labels(sql: &str) -> Vec<String> {
    predicates(sql).into_iter().filter(|(c, _)| *c == ColumnClass::Label).map(|(_, n)| n).collect()
}

fn attributions(sql: &str) -> Vec<String> {
    predicates(sql).into_iter().filter(|(c, _)| *c == ColumnClass::Attribution).map(|(_, n)| n).collect()
}

#[test]
fn counts_each_predicate_shape() {
    assert_eq!(labels("SELECT * FROM agents WHERE label = ?1"), ["label"]);
    assert_eq!(labels("WHERE org_id = ?1 AND node = ?2 AND agent = ?3"), ["node", "agent"]);
    assert_eq!(labels("WHERE a.agent_label == ?"), ["agent_label"]);
    assert_eq!(labels("WHERE \"claimed_by\" = :who"), ["claimed_by"]);
    assert_eq!(labels("WHERE owner IS @me"), ["owner"]);
    assert_eq!(labels("WHERE target = $t"), ["target"]);
    assert_eq!(labels("WHERE recipient = {who}"), ["recipient"]);
    assert_eq!(labels("WHERE sender = lower(?1)"), ["sender"]);
    assert_eq!(labels("WHERE lower(identity) = lower(?)"), ["identity"]);
    assert_eq!(labels("WHERE upper(t.subject) = ?"), ["subject"]);
    assert_eq!(labels("WHERE label COLLATE NOCASE = ?"), ["label"]);
    assert_eq!(labels("WHERE to_agent IN (?, ?)"), ["to_agent"]);
    assert_eq!(labels("WHERE from_agent NOT IN (SELECT x FROM y)"), ["from_agent"]);
    assert_eq!(labels("WHERE node IN (SELECT node FROM nodes WHERE agent = ?1)"), ["node", "agent"]);
    assert_eq!(labels("WHERE ?1 = requested_by"), ["requested_by"]);
    assert_eq!(labels("WHERE ?2 == lower(t.resolved_by)"), ["resolved_by"]);
    assert_eq!(labels("WHERE LABEL = ?"), ["label"]);
    assert_eq!(attributions("WHERE created_by = ? AND author = ?2"), ["created_by", "author"]);
    assert_eq!(labels("WHERE created_by = ?"), Vec::<String>::new());
}

#[test]
fn ignores_what_does_not_key_on_a_label() {
    for sql in [
        "SELECT label, agent FROM agents WHERE org_id = ?1",
        "JOIN nodes n ON n.agent = a.label",
        "WHERE agent IS NULL",
        "WHERE agent IS NOT ?",
        "WHERE agent != ? AND node <> ?",
        "WHERE agent_id = ?",
        "only a verified human identity can save; verified identity is {:?}",
        "the agent is {}",
        "status={:?}, owner={:?}",
        "label = NEW.agent COLLATE NOCASE",
        "WHERE org_label = ?",
        "WHERE x = 'agent = ?'",
        "WHERE x = ? -- agent = ?\n",
        "WHERE x = ? /* agent = ? */",
        "INSERT INTO agents (label, agent) VALUES (?1, ?2)",
    ] {
        assert_eq!(predicates(sql), Vec::new(), "{sql}");
    }
}

#[test]
fn set_list_assignments_are_not_predicates() {
    assert_eq!(labels("UPDATE t SET claimed_by = ?1, owner = ?2 WHERE id = ?3"), Vec::<String>::new());
    assert_eq!(labels("UPDATE t SET resolved_by = ?3 WHERE org_id = ?4 AND node = ?1"), ["node"]);
    assert_eq!(
        labels("UPDATE t SET x = (SELECT y FROM z WHERE agent = ?1), owner = ?2 WHERE id = ?"),
        ["agent"]
    );
    assert_eq!(
        labels(
            "INSERT INTO t (agent) VALUES (?1) ON CONFLICT (id) DO UPDATE SET agent = ?1 WHERE label = ?2"
        ),
        ["label"]
    );
    assert_eq!(labels("UPDATE t SET a = 1; SELECT * FROM t WHERE agent = ?"), ["agent"]);
    assert_eq!(labels("UPDATE t SET claimed_by = ? RETURNING id"), Vec::<String>::new());
}

fn scan_source(src: &str) -> Vec<(&'static str, String)> {
    let ast = syn::parse_file(src).unwrap();
    sites_in(&ast).into_iter().map(|s| (s.category, s.what)).collect()
}

#[test]
fn scanner_reads_literals_in_code_and_macros() {
    let src = r##"
        const Q: &str = "SELECT 1 FROM agents WHERE label = ?1";
        fn f(c: &Connection, caller: &Caller) {
            let _ = c.query_row(r#"SELECT 1 FROM t WHERE "agent" = ?1"#, params![caller.label], |r| r.get(0));
            let s = format!("SELECT 1 FROM t WHERE node = ?1 AND {x}", x = "owner IN (?2)");
            let v = vec!["DELETE FROM t WHERE created_by = ?"];
            c.execute("UPDATE t SET a = 1 \
                       WHERE claimed_by = ?1", named_params! { ":l": &ctx.caller.label.as_str() });
        }
        macro_rules! q { () => { "WHERE recipient = ?" } }
    "##;
    let mut got = scan_source(src);
    got.sort();
    let mut want = vec![
        ("label_predicate", "label".to_string()),
        ("label_predicate", "agent".to_string()),
        ("label_predicate", "node".to_string()),
        ("label_predicate", "owner".to_string()),
        ("attribution_predicate", "created_by".to_string()),
        ("label_predicate", "claimed_by".to_string()),
        ("label_predicate", "recipient".to_string()),
        ("caller_label_bind", "caller.label".to_string()),
        ("caller_label_bind", "caller.label".to_string()),
    ];
    want.sort();
    assert_eq!(got, want);
}

#[test]
fn scanner_skips_tests_comments_and_attributes() {
    let src = r#"
        //! Module docs: WHERE label = ?
        /// Docs: WHERE agent = ?1
        #[doc = "WHERE node = ?"]
        fn f() {
            // WHERE owner = ?
            /* WHERE target = ? */
            #[cfg(test)]
            let _q = "WHERE subject = ?";
            let _n = "SELECT label FROM agents";
            let _m = format!("{}", params![caller.org_id]);
        }
        #[cfg(test)]
        mod tests { const Q: &str = "WHERE sender = ?"; }
        #[cfg(all(test, feature = "x"))]
        fn only_in_tests() { let _ = "WHERE identity = ?"; }
        mod inner { #![cfg(test)] const Q: &str = "WHERE recipient = ?"; }
        macro_rules! m { () => { /// WHERE claimed_by = ?
            fn g() {} } }
        impl T { #[cfg(test)] fn t() { let _ = "WHERE to_agent = ?"; } }
    "#;
    assert_eq!(scan_source(src), Vec::new());
}

#[test]
fn scanner_counts_cfg_not_test_and_skips_out_of_line_test_modules() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("demo/src");
    std::fs::create_dir_all(src.join("lib")).unwrap();
    std::fs::write(
        src.join("lib.rs"),
        "#[cfg(test)] mod tests;\n#[cfg(test)] #[path = \"extra_tests.rs\"] mod extra;\nmod lib_part;\n\
         #[cfg(not(test))] const Q: &str = \"WHERE label = ?\";\n",
    )
    .unwrap();
    std::fs::write(src.join("tests.rs"), "const Q: &str = \"WHERE agent = ?\";\n").unwrap();
    std::fs::write(src.join("extra_tests.rs"), "const Q: &str = \"WHERE node = ?\";\n").unwrap();
    std::fs::write(src.join("lib_part.rs"), "const Q: &str = \"WHERE owner = ?\";\n").unwrap();
    std::fs::write(src.join("only_tests.rs"), "#![cfg(test)]\nconst Q: &str = \"WHERE target = ?\";\n")
        .unwrap();
    let counts = counts_of(&scan_crates_dir(dir.path()));
    let want: Counts = [
        (("label_predicate".to_string(), "demo/src/lib.rs".to_string()), 1),
        (("label_predicate".to_string(), "demo/src/lib_part.rs".to_string()), 1),
    ]
    .into_iter()
    .collect();
    assert_eq!(counts, want);
}

#[test]
#[should_panic(expected = "syn failed to parse demo/src/lib.rs")]
fn scanner_fails_closed_on_unparseable_source() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("demo/src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("lib.rs"), "fn broken( {").unwrap();
    scan_crates_dir(dir.path());
}

fn counts(entries: &[(&str, &str, usize)]) -> Counts {
    entries.iter().map(|(c, p, n)| ((c.to_string(), p.to_string()), *n)).collect()
}

#[test]
fn ratchet_fails_on_a_rise_or_a_new_file_and_passes_on_a_fall() {
    let base = counts(&[("label_predicate", "a/src/x.rs", 3), ("label_predicate", "a/src/y.rs", 2)]);

    assert_eq!(compare(&base, &base), Verdict::default());

    let risen = counts(&[("label_predicate", "a/src/x.rs", 4), ("label_predicate", "a/src/y.rs", 2)]);
    let v = compare(&base, &risen);
    assert_eq!(v.failures, ["a/src/x.rs: label_predicate rose from 3 to 4"]);
    assert!(v.stale.is_empty());

    let new_file = counts(&[
        ("label_predicate", "a/src/x.rs", 3),
        ("label_predicate", "a/src/y.rs", 2),
        ("attribution_predicate", "a/src/z.rs", 1),
    ]);
    let v = compare(&base, &new_file);
    assert_eq!(v.failures.len(), 1);
    assert!(v.failures[0].starts_with("a/src/z.rs: 1 new attribution_predicate"), "{v:?}");

    // A category new to a file with other baseline entries is new too.
    let new_category = counts(&[
        ("label_predicate", "a/src/x.rs", 3),
        ("label_predicate", "a/src/y.rs", 2),
        ("caller_label_bind", "a/src/x.rs", 1),
    ]);
    assert_eq!(compare(&base, &new_category).failures.len(), 1);

    // Falling, including a file that vanished, passes and asks for a lower baseline.
    let fallen = counts(&[("label_predicate", "a/src/x.rs", 1)]);
    let v = compare(&base, &fallen);
    assert!(v.failures.is_empty());
    assert_eq!(v.stale, ["label_predicate a/src/x.rs 3 -> 1", "label_predicate a/src/y.rs 2 -> 0"]);
}

#[test]
fn vacuity_fails_an_empty_or_wrong_root_scan() {
    let base = counts(&[("label_predicate", "ua-tools/src/families/nodes.rs", 2)]);
    let hot_files = |extra: &[&str]| -> Vec<(String, Vec<Site>)> {
        HOT_FILES.iter().chain(extra).map(|k| (k.to_string(), Vec::new())).collect()
    };

    // Nothing scanned (a root one level off): fails, naming every gap.
    let e = vacuity(&[], &base, &Counts::new()).unwrap_err();
    assert!(e.contains("found no source files"), "{e}");
    for hot in HOT_FILES {
        assert!(e.contains(&format!("did not find {hot}")), "{e}");
    }
    assert!(e.contains("label_predicate ua-tools/src/families/nodes.rs: baseline 2, measured 0"), "{e}");

    // A hot file missing from an otherwise plausible scan fails.
    let mut files = hot_files(&[]);
    files.retain(|(k, _)| k != HOT_FILES[0]);
    let measured = counts(&[("label_predicate", "ua-tools/src/families/nodes.rs", 2)]);
    assert!(vacuity(&files, &base, &measured).unwrap_err().contains(HOT_FILES[0]));

    // A baseline entry measured at 0 fails; above 0 (even below baseline) passes.
    assert!(vacuity(&hot_files(&[]), &base, &Counts::new()).is_err());
    let fallen = counts(&[("label_predicate", "ua-tools/src/families/nodes.rs", 1)]);
    assert_eq!(vacuity(&hot_files(&[]), &base, &fallen), Ok(()));
}

#[test]
fn the_real_scan_is_not_vacuous() {
    let files = scan_crates_dir(&crates_dir());
    assert!(files.len() > 100, "scanned only {} files", files.len());
    let measured = counts_of(&files);
    for hot in HOT_FILES {
        let n = measured.get(&("label_predicate".to_string(), hot.to_string())).copied().unwrap_or(0);
        assert!(n >= 1, "{hot}: {n} label predicates");
    }
}

#[test]
fn baseline_file_parses_and_round_trips() {
    let text = std::fs::read_to_string(baseline_path()).unwrap();
    let parsed = parse_baseline(&text).unwrap();
    assert!(parsed.values().all(|n| *n > 0), "the baseline lists only nonzero counts");
    assert_eq!(parse_baseline(&render_baseline(&parsed)).unwrap(), parsed);
    assert!(parse_baseline("label_predicate a/src/x.rs").is_err());
    assert!(parse_baseline("bogus a/src/x.rs 1").is_err());
    assert!(parse_baseline("label_predicate a/src/x.rs 1\nlabel_predicate a/src/x.rs 2").is_err());
}

#[test]
fn column_sets_are_disjoint_lowercase_and_sorted_where_promised() {
    for c in LABEL_COLUMNS.iter().chain(ATTRIBUTION_COLUMNS) {
        assert_eq!(*c, c.to_ascii_lowercase());
    }
    for c in ATTRIBUTION_COLUMNS {
        assert!(!LABEL_COLUMNS.contains(c), "{c} is in both column sets");
    }
    assert!(ATTRIBUTION_COLUMNS.is_sorted());
    assert_eq!(LABEL_COLUMNS.len(), 15);
}
