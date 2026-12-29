//! Symbol extraction with tree-sitter.
//!
//! The grammars (Rust, Python, JavaScript/JSX, TypeScript/TSX, Go) are
//! compiled into the binary from their crates; nothing is downloaded at run
//! time. Extraction looks at declarations at file level, inside classes,
//! traits, impls, interfaces, namespaces and modules; it does not descend into
//! function bodies.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::Serialize;
use tree_sitter::{Language, Node, Parser, Tree};

use super::calls::{self, FileCalls, Span};
use super::contracts::{self, FileContracts};

/// Languages with a grammar compiled in.
pub const SUPPORTED_LANGUAGES: &[&str] = &["go", "javascript", "python", "rust", "tsx", "typescript"];

/// Deepest nesting of containers followed (modules in modules, classes in namespaces).
const MAX_DEPTH: usize = 32;
const MAX_SIGNATURE_CHARS: usize = 300;
const MAX_DOC_CHARS: usize = 300;
/// Most distinct name/occurrence candidates kept per file in the reference map.
pub(super) const MAX_REFERENCES_PER_FILE: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Rust,
    Python,
    JavaScript,
    TypeScript,
    Tsx,
    Go,
}

impl Lang {
    pub fn from_path(p: &Path) -> Option<Lang> {
        let ext = p.extension()?.to_str()?.to_ascii_lowercase();
        Some(match ext.as_str() {
            "rs" => Lang::Rust,
            "py" | "pyi" => Lang::Python,
            "js" | "jsx" | "mjs" | "cjs" => Lang::JavaScript,
            "ts" | "mts" | "cts" => Lang::TypeScript,
            "tsx" => Lang::Tsx,
            "go" => Lang::Go,
            _ => return None,
        })
    }

    /// Parse a language name accepted by tools that take an explicit language.
    /// Canonical names come from [`SUPPORTED_LANGUAGES`]; common short aliases
    /// are accepted so callers do not have to guess.
    pub fn from_name(name: &str) -> Option<Lang> {
        match name.trim().to_ascii_lowercase().as_str() {
            "rust" | "rs" => Some(Lang::Rust),
            "python" | "py" => Some(Lang::Python),
            "javascript" | "js" | "jsx" => Some(Lang::JavaScript),
            "typescript" | "ts" => Some(Lang::TypeScript),
            "tsx" => Some(Lang::Tsx),
            "go" => Some(Lang::Go),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Lang::Rust => "rust",
            Lang::Python => "python",
            Lang::JavaScript => "javascript",
            Lang::TypeScript => "typescript",
            Lang::Tsx => "tsx",
            Lang::Go => "go",
        }
    }

    pub(super) fn grammar(self) -> Language {
        match self {
            Lang::Rust => tree_sitter_rust::LANGUAGE.into(),
            Lang::Python => tree_sitter_python::LANGUAGE.into(),
            Lang::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
            Lang::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            Lang::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            Lang::Go => tree_sitter_go::LANGUAGE.into(),
        }
    }
}

/// The keyword a function is written with, for repository maps.
pub fn function_keyword(language: &str) -> &'static str {
    match language {
        "rust" => "fn",
        "python" => "def",
        "go" => "func",
        _ => "function",
    }
}

/// One declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Symbol {
    pub name: String,
    /// `class`, `function` or `method`, as in the original hub.
    #[serde(rename = "type")]
    pub sym_type: &'static str,
    /// Language-level kind: class, struct, enum, union, trait, interface,
    /// type, function, method or macro.
    pub kind: &'static str,
    pub parent: Option<String>,
    pub signature: String,
    /// First line of the doc comment or docstring.
    pub docstring: String,
    /// 1-based.
    pub line_no: usize,
}

/// Why a file produced no symbol table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseFailure {
    GrammarUnavailable,
    ParseFailed,
}

impl ParseFailure {
    pub fn code(self) -> &'static str {
        match self {
            ParseFailure::GrammarUnavailable => "grammar_unavailable",
            ParseFailure::ParseFailed => "parse_failed",
        }
    }
}

/// One identifier candidate found in a file: the first occurrence of a name
/// for each occurrence kind (`definition` or `reference`). This is a syntactic
/// map from names to places, not a resolved reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceCand {
    pub name: String,
    pub occurrence: &'static str,
    /// 1-based line.
    pub line_no: usize,
    /// 1-based character column.
    pub column: usize,
}

/// Everything the index stores for one parsed file.
#[derive(Debug, Clone)]
pub struct ParsedFile {
    pub symbols: Vec<Symbol>,
    pub references: Vec<ReferenceCand>,
    pub references_truncated: bool,
    /// Parts of the file have a syntax error and were left out.
    pub partial: bool,
}

/// Most error nodes of a file that is still read around them.
const MAX_ERRORS: usize = 10;
/// Largest share of a file those may cover, as one part in this many.
const ERROR_SHARE: usize = 100;

/// Parse `src` and list its declarations in source order.
pub fn parse_symbols(lang: Lang, src: &str) -> Result<Vec<Symbol>, ParseFailure> {
    Ok(parse_indexed(lang, src)?.symbols)
}

/// Parse `src` once for both the declaration table and the reference
/// candidates.
pub fn parse_indexed(lang: Lang, src: &str) -> Result<ParsedFile, ParseFailure> {
    Ok(parse(lang, src, true)?.0)
}

/// [`parse_indexed`] plus the call sites and imports of the file at `rel`.
pub(super) fn parse_with_calls(
    lang: Lang,
    rel: &str,
    src: &str,
) -> Result<(ParsedFile, FileCalls, FileContracts), ParseFailure> {
    let (parsed, tree, spans) = parse(lang, src, true)?;
    let prefix = module_prefix(lang, rel, src);
    let spans: Vec<Span> = parsed
        .symbols
        .iter()
        .zip(spans)
        .map(|(s, (start, end))| Span {
            start,
            end,
            line: s.line_no,
            qualified_name: qualified_symbol_name(prefix.as_deref(), s),
            parent: s.parent.clone(),
        })
        .collect();
    let (root, test_path) = (tree.root_node(), calls::is_test_path(lang, rel));
    let calls = calls::extract(lang, root, src, &spans, test_path);
    let contracts = contracts::extract(lang, root, src, &spans, test_path);
    Ok((parsed, calls, contracts))
}

/// One declaration with its qualified name and the bytes it covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SpannedSymbol {
    pub name: String,
    pub qualified_name: String,
    pub kind: &'static str,
    pub parent: Option<String>,
    /// 1-based.
    pub line: usize,
    pub start: usize,
    pub end: usize,
}

/// The declarations of the file at `rel`, in source order, with their spans.
/// Comparing versions needs all of them, so any syntax error is a failure.
pub(crate) fn spanned_symbols(lang: Lang, rel: &str, src: &str) -> Result<Vec<SpannedSymbol>, ParseFailure> {
    let (parsed, _, spans) = parse(lang, src, false)?;
    let prefix = module_prefix(lang, rel, src);
    Ok(parsed
        .symbols
        .iter()
        .zip(spans)
        .map(|(s, (start, end))| SpannedSymbol {
            name: s.name.clone(),
            qualified_name: qualified_symbol_name(prefix.as_deref(), s),
            kind: s.kind,
            parent: s.parent.clone(),
            line: s.line_no,
            start,
            end,
        })
        .collect())
}

/// The parsed file, its tree, and the byte span of each symbol in order.
type Parsed = (ParsedFile, Tree, Vec<(usize, usize)>);

/// Whether the syntax errors under `root` are so few and small that the rest
/// of the tree can be trusted. A token the parser had to add, such as a closing
/// brace, moves the end of what is around it, so one of those is too many.
fn errors_are_local(root: Node, src: &str) -> bool {
    let (mut count, mut bytes) = (0usize, 0usize);
    let mut left = vec![root];
    while let Some(n) = left.pop() {
        if n.is_missing() {
            return false;
        }
        if n.is_error() {
            count += 1;
            bytes += n.end_byte() - n.start_byte();
            if count > MAX_ERRORS || bytes.saturating_mul(ERROR_SHARE) > src.len() {
                return false;
            }
        }
        let mut cursor = n.walk();
        left.extend(n.children(&mut cursor).filter(|c| c.has_error() || c.is_missing()));
    }
    true
}

fn parse(lang: Lang, src: &str, around_errors: bool) -> Result<Parsed, ParseFailure> {
    let mut parser = Parser::new();
    parser.set_language(&lang.grammar()).map_err(|_| ParseFailure::GrammarUnavailable)?;
    let tree = parser.parse(src, None).ok_or(ParseFailure::ParseFailed)?;
    let partial = tree.root_node().has_error();
    if partial && !(around_errors && errors_are_local(tree.root_node(), src)) {
        return Err(ParseFailure::ParseFailed);
    }
    let mut ex = Extractor { src: src.as_bytes(), lang, out: Vec::new(), spans: Vec::new() };
    ex.walk_container(tree.root_node(), None, 0);
    let mut found: Vec<(Symbol, (usize, usize))> = ex.out.into_iter().zip(ex.spans).collect();
    found.sort_by_key(|(s, _)| s.line_no);
    let (symbols, spans): (Vec<Symbol>, Vec<(usize, usize)>) = found.into_iter().unzip();
    let (references, references_truncated) = collect_references(tree.root_node(), src, &symbols);
    Ok((ParsedFile { symbols, references, references_truncated, partial }, tree, spans))
}

fn is_reference_node(kind: &str) -> bool {
    matches!(
        kind,
        "identifier"
            | "type_identifier"
            | "field_identifier"
            | "shorthand_field_identifier"
            | "property_identifier"
            | "private_property_identifier"
            | "shorthand_property_identifier"
            | "shorthand_property_identifier_pattern"
            | "package_identifier"
            | "namespace_identifier"
    )
}

fn collect_references(root: Node, src: &str, symbols: &[Symbol]) -> (Vec<ReferenceCand>, bool) {
    // Each declaration's line and name. The first matching identifier in
    // source order is the declared name and takes the entry, so a later use
    // of the same name on that line (one-line recursion) is a reference.
    let mut definitions: HashMap<usize, Vec<&str>> = HashMap::new();
    for s in symbols {
        definitions.entry(s.line_no).or_default().push(s.name.as_str());
    }
    let mut seen: HashSet<(String, &'static str)> = HashSet::new();
    let mut out = Vec::new();
    let mut truncated = false;
    walk_references(root, src, &mut definitions, &mut seen, &mut out, &mut truncated, 0);
    (out, truncated)
}

fn walk_references(
    node: Node,
    src: &str,
    definitions: &mut HashMap<usize, Vec<&str>>,
    seen: &mut HashSet<(String, &'static str)>,
    out: &mut Vec<ReferenceCand>,
    truncated: &mut bool,
    depth: usize,
) {
    if *truncated || depth > 512 || node.is_error() {
        return;
    }
    let kind = node.kind();
    if is_reference_node(kind)
        && let Ok(text) = node.utf8_text(src.as_bytes())
    {
        let chars = text.chars().count();
        if (2..=128).contains(&chars) && text.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '$') {
            let pos = node.start_position();
            let line_no = pos.row + 1;
            let declared = definitions
                .get_mut(&line_no)
                .and_then(|names| names.iter().position(|n| *n == text).map(|i| names.swap_remove(i)))
                .is_some();
            let occurrence = if declared { "definition" } else { "reference" };
            let key = (text.to_string(), occurrence);
            if !seen.contains(&key) {
                let line_start = node.start_byte().saturating_sub(pos.column);
                let column = src
                    .get(line_start..node.start_byte())
                    .map(|s| s.chars().count() + 1)
                    .unwrap_or(pos.column + 1);
                if out.len() >= MAX_REFERENCES_PER_FILE {
                    *truncated = true;
                    return;
                }
                seen.insert(key);
                out.push(ReferenceCand { name: text.to_string(), occurrence, line_no, column });
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk_references(child, src, definitions, seen, out, truncated, depth + 1);
        if *truncated {
            return;
        }
    }
}

/// The module/package prefix for a file, using path components for Rust,
/// Python and JavaScript/TypeScript and the `package` clause for Go.
pub fn module_prefix(lang: Lang, rel_path: &str, src: &str) -> Option<String> {
    let parts: Vec<&str> = rel_path.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
    if parts.is_empty() {
        return None;
    }
    let with_ext = parts[parts.len() - 1];
    let (stem, _) = with_ext.rsplit_once('.').unwrap_or((with_ext, ""));
    match lang {
        Lang::Go => go_package(src),
        Lang::Rust => {
            let start = parts.iter().rposition(|p| *p == "src").map(|i| i + 1).unwrap_or(0);
            let mut dirs: Vec<&str> = parts[start..parts.len() - 1].to_vec();
            if !matches!(stem, "lib" | "main" | "mod") {
                dirs.push(stem);
            }
            join_prefix(&dirs, ".")
        }
        Lang::Python | Lang::JavaScript | Lang::TypeScript | Lang::Tsx => {
            let mut dirs: Vec<&str> = parts[..parts.len() - 1].to_vec();
            let drop_stem = matches!(lang, Lang::Python) && stem == "__init__"
                || matches!(lang, Lang::JavaScript | Lang::TypeScript | Lang::Tsx) && stem == "index";
            if !drop_stem {
                dirs.push(stem);
            }
            if dirs.first() == Some(&"src") {
                dirs.remove(0);
            }
            join_prefix(&dirs, ".")
        }
    }
}

fn join_prefix(parts: &[&str], sep: &str) -> Option<String> {
    let cleaned: Vec<&str> = parts.iter().copied().filter(|p| !p.is_empty()).collect();
    if cleaned.is_empty() { None } else { Some(cleaned.join(sep)) }
}

/// The package name from a Go file's `package` clause, skipping comments.
fn go_package(src: &str) -> Option<String> {
    let mut in_block = false;
    for line in src.lines() {
        let mut rest = line.trim();
        if in_block {
            if let Some(end) = rest.find("*/") {
                in_block = false;
                rest = rest[end + 2..].trim();
            } else {
                continue;
            }
        }
        while rest.starts_with("/*") {
            if let Some(end) = rest.find("*/") {
                rest = rest[end + 2..].trim();
            } else {
                in_block = true;
                break;
            }
        }
        if in_block || rest.is_empty() || rest.starts_with("//") {
            continue;
        }
        if let Some(after) = rest.strip_prefix("package")
            && after.starts_with(char::is_whitespace)
        {
            let name = after.trim_start().split(|c: char| c.is_whitespace() || c == ';').next()?;
            if !name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || c == '_') {
                return Some(name.to_string());
            }
        }
    }
    None
}

/// The qualified name: `module.Parent.name`, with a missing module or parent
/// omitted. The `?` placeholder for an unresolved Go receiver is omitted.
pub fn qualified_symbol_name(prefix: Option<&str>, sym: &Symbol) -> String {
    let mut out = String::new();
    if let Some(p) = prefix
        && !p.is_empty()
    {
        out.push_str(p);
        out.push('.');
    }
    if let Some(parent) = sym.parent.as_deref()
        && !parent.is_empty()
        && parent != "?"
    {
        out.push_str(parent);
        out.push('.');
    }
    out.push_str(&sym.name);
    out
}

struct Extractor<'a> {
    src: &'a [u8],
    lang: Lang,
    out: Vec<Symbol>,
    /// Bytes each symbol covers, in step with `out`.
    spans: Vec<(usize, usize)>,
}

fn collapse(s: &str, cap: usize) -> String {
    let one: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if one.chars().count() > cap { one.chars().take(cap).collect::<String>() + "…" } else { one }
}

impl<'a> Extractor<'a> {
    fn text(&self, n: Node) -> &'a str {
        n.utf8_text(self.src).unwrap_or("")
    }

    fn field_text(&self, n: Node, field: &str) -> Option<String> {
        n.child_by_field_name(field).map(|c| self.text(c).to_string()).filter(|s| !s.is_empty())
    }

    fn push(&mut self, n: Node, name: String, kind: &'static str, parent: Option<&str>, signature: String) {
        let sym_type = match kind {
            "function" | "macro" => {
                if parent.is_some() {
                    "method"
                } else {
                    "function"
                }
            }
            "method" => "method",
            _ => "class",
        };
        let kind = if kind == "function" && parent.is_some() { "method" } else { kind };
        self.spans.push((n.start_byte(), n.end_byte()));
        self.out.push(Symbol {
            name,
            sym_type,
            kind,
            parent: parent.map(str::to_string),
            signature,
            docstring: self.docstring(n),
            line_no: n.start_position().row + 1,
        });
    }

    /// Parameters plus return type, whitespace collapsed.
    fn signature(&self, n: Node) -> String {
        let params = n.child_by_field_name("parameters").map(|p| self.text(p)).unwrap_or("");
        let ret = match self.lang {
            Lang::Rust | Lang::Python => {
                n.child_by_field_name("return_type").map(|r| format!(" -> {}", self.text(r)))
            }
            Lang::Go => n.child_by_field_name("result").map(|r| format!(" {}", self.text(r))),
            _ => n.child_by_field_name("return_type").map(|r| self.text(r).to_string()),
        };
        collapse(&format!("{params}{}", ret.unwrap_or_default()), MAX_SIGNATURE_CHARS)
    }

    fn docstring(&self, n: Node) -> String {
        let raw = match self.lang {
            Lang::Python => self.python_docstring(n),
            _ => self.leading_comment(n),
        };
        raw.map(|d| collapse(&d, MAX_DOC_CHARS)).unwrap_or_default()
    }

    /// The first statement of a Python body when it is a string.
    fn python_docstring(&self, n: Node) -> Option<String> {
        let body = n.child_by_field_name("body")?;
        let first = body.named_child(0)?;
        if first.kind() != "expression_statement" {
            return None;
        }
        let s = first.named_child(0)?;
        if s.kind() != "string" {
            return None;
        }
        let t = self.text(s);
        let t = t.trim_start_matches(|c: char| c.is_ascii_alphabetic());
        let t = t.trim_matches(|c| c == '"' || c == '\'');
        t.lines().map(str::trim).find(|l| !l.is_empty()).map(str::to_string)
    }

    /// The doc comment directly above `n` (skipping attributes and decorators).
    fn leading_comment(&self, n: Node) -> Option<String> {
        let mut anchor = n;
        // In JS/TS an exported declaration's comment sits above the export.
        if let Some(p) = n.parent()
            && p.kind() == "export_statement"
        {
            anchor = p;
        }
        let mut lines: Vec<String> = Vec::new();
        let mut cur = anchor.prev_sibling();
        let mut expected_row = anchor.start_position().row;
        while let Some(c) = cur {
            let kind = c.kind();
            if kind == "attribute_item" || kind == "decorator" {
                expected_row = c.start_position().row;
                cur = c.prev_sibling();
                continue;
            }
            if !kind.contains("comment") {
                break;
            }
            let text = self.text(c);
            // Node text may include a trailing newline; count only real lines.
            let end_row = c.start_position().row + text.trim_end().lines().count().saturating_sub(1);
            if end_row + 1 < expected_row {
                break;
            }
            let doc = match self.lang {
                Lang::Rust => text.starts_with("///") || text.starts_with("/**"),
                Lang::Go => text.starts_with("//") || text.starts_with("/*"),
                _ => text.starts_with("/**") || text.starts_with("//"),
            };
            if !doc {
                break;
            }
            lines.insert(0, text.to_string());
            expected_row = c.start_position().row;
            cur = c.prev_sibling();
        }
        let joined = lines.join("\n");
        joined
            .lines()
            .map(|l| {
                l.trim()
                    .trim_start_matches("/**")
                    .trim_start_matches("/*")
                    .trim_end_matches("*/")
                    .trim_start_matches('/')
                    .trim_start_matches('!')
                    .trim_start_matches('*')
                    .trim()
            })
            .find(|l| !l.is_empty())
            .map(str::to_string)
    }

    fn walk_container(&mut self, n: Node, parent: Option<&str>, depth: usize) {
        if depth > MAX_DEPTH {
            return;
        }
        let mut cursor = n.walk();
        let children: Vec<Node> = n.named_children(&mut cursor).collect();
        for c in children {
            match self.lang {
                Lang::Python => self.python(c, parent, depth),
                Lang::Rust => self.rust(c, parent, depth),
                Lang::Go => self.go(c),
                Lang::JavaScript | Lang::TypeScript | Lang::Tsx => self.js(c, parent, depth),
            }
        }
    }

    fn python(&mut self, n: Node, parent: Option<&str>, depth: usize) {
        match n.kind() {
            "decorated_definition" => {
                if let Some(def) = n.child_by_field_name("definition") {
                    self.python(def, parent, depth);
                }
            }
            "class_definition" => {
                let Some(name) = self.field_text(n, "name") else { return };
                self.push(n, name.clone(), "class", parent, String::new());
                if let Some(body) = n.child_by_field_name("body") {
                    self.walk_container(body, Some(&name), depth + 1);
                }
            }
            "function_definition" => {
                let Some(name) = self.field_text(n, "name") else { return };
                let sig = self.signature(n);
                self.push(n, name, "function", parent, sig);
            }
            _ => {}
        }
    }

    fn rust(&mut self, n: Node, parent: Option<&str>, depth: usize) {
        let named = |kind: &'static str, me: &mut Self| {
            if let Some(name) = me.field_text(n, "name") {
                me.push(n, name, kind, parent, String::new());
            }
        };
        match n.kind() {
            "function_item" | "function_signature_item" => {
                let Some(name) = self.field_text(n, "name") else { return };
                let sig = self.signature(n);
                self.push(n, name, "function", parent, sig);
            }
            "macro_definition" => {
                if let Some(name) = self.field_text(n, "name") {
                    self.push(n, name, "macro", parent, String::new());
                }
            }
            "struct_item" => named("struct", self),
            "enum_item" => named("enum", self),
            "union_item" => named("union", self),
            "type_item" => named("type", self),
            "trait_item" => {
                let Some(name) = self.field_text(n, "name") else { return };
                self.push(n, name.clone(), "trait", parent, String::new());
                if let Some(body) = n.child_by_field_name("body") {
                    self.walk_container(body, Some(&name), depth + 1);
                }
            }
            "impl_item" => {
                let ty = self.field_text(n, "type").unwrap_or_default();
                let ty = ty.split('<').next().unwrap_or("").trim().to_string();
                if let Some(body) = n.child_by_field_name("body") {
                    let p = (!ty.is_empty()).then_some(ty);
                    self.walk_container(body, p.as_deref(), depth + 1);
                }
            }
            "mod_item" => {
                if let Some(body) = n.child_by_field_name("body") {
                    self.walk_container(body, None, depth + 1);
                }
            }
            _ => {}
        }
    }

    fn go(&mut self, n: Node) {
        match n.kind() {
            "function_declaration" => {
                let Some(name) = self.field_text(n, "name") else { return };
                let sig = self.signature(n);
                self.push(n, name, "function", None, sig);
            }
            "method_declaration" => {
                let Some(name) = self.field_text(n, "name") else { return };
                let recv = n.child_by_field_name("receiver").map(|r| self.receiver_type(r));
                let sig = self.signature(n);
                let recv = recv.flatten();
                self.push(n, name, "function", Some(recv.as_deref().unwrap_or("?")), sig);
            }
            "type_declaration" => {
                let mut cursor = n.walk();
                let specs: Vec<Node> = n.named_children(&mut cursor).collect();
                for spec in specs {
                    if !matches!(spec.kind(), "type_spec" | "type_alias") {
                        continue;
                    }
                    let Some(name) = self.field_text(spec, "name") else { continue };
                    let kind = match spec.child_by_field_name("type").map(|t| t.kind()) {
                        Some("struct_type") => "struct",
                        Some("interface_type") => "interface",
                        _ => "type",
                    };
                    // The comment sits above the `type` keyword, not the spec.
                    let mut sym_node = spec;
                    if n.named_child_count() == 1 {
                        sym_node = n;
                    }
                    self.push(sym_node, name, kind, None, String::new());
                }
            }
            _ => {}
        }
    }

    /// The type name in a Go method receiver, without `*` or type parameters.
    fn receiver_type(&self, recv: Node) -> Option<String> {
        let text = self.text(recv);
        let inner = text.trim().trim_start_matches('(').trim_end_matches(')');
        let ty = inner.split_whitespace().last()?;
        let ty = ty.trim_start_matches('*');
        Some(ty.split('[').next().unwrap_or(ty).to_string())
    }

    fn js(&mut self, n: Node, parent: Option<&str>, depth: usize) {
        match n.kind() {
            "export_statement" => {
                if let Some(decl) = n.child_by_field_name("declaration") {
                    self.js(decl, parent, depth);
                }
            }
            "class_declaration" | "abstract_class_declaration" | "class" => {
                let Some(name) = self.field_text(n, "name") else { return };
                self.push(n, name.clone(), "class", parent, String::new());
                if let Some(body) = n.child_by_field_name("body") {
                    self.walk_container(body, Some(&name), depth + 1);
                }
            }
            "interface_declaration" => {
                let Some(name) = self.field_text(n, "name") else { return };
                self.push(n, name.clone(), "interface", parent, String::new());
                if let Some(body) = n.child_by_field_name("body") {
                    self.walk_container(body, Some(&name), depth + 1);
                }
            }
            "type_alias_declaration" => {
                if let Some(name) = self.field_text(n, "name") {
                    self.push(n, name, "type", parent, String::new());
                }
            }
            "enum_declaration" => {
                if let Some(name) = self.field_text(n, "name") {
                    self.push(n, name, "enum", parent, String::new());
                }
            }
            "function_declaration" | "generator_function_declaration" | "function_signature" => {
                let Some(name) = self.field_text(n, "name") else { return };
                let sig = self.signature(n);
                self.push(n, name, "function", parent, sig);
            }
            "method_definition" | "method_signature" | "abstract_method_signature" => {
                let Some(name) = self.field_text(n, "name") else { return };
                let sig = self.signature(n);
                self.push(n, name, "method", parent, sig);
            }
            "lexical_declaration" | "variable_declaration" => {
                let mut cursor = n.walk();
                let decls: Vec<Node> = n.named_children(&mut cursor).collect();
                for d in decls {
                    if d.kind() != "variable_declarator" {
                        continue;
                    }
                    let Some(value) = d.child_by_field_name("value") else { continue };
                    if !matches!(value.kind(), "arrow_function" | "function_expression" | "function") {
                        continue;
                    }
                    let Some(id) = d.child_by_field_name("name").filter(|i| i.kind() == "identifier") else {
                        continue;
                    };
                    let name = self.text(id).to_string();
                    let mut sig = self.signature(value);
                    if sig.is_empty() {
                        // `x => x`: a single bare parameter.
                        sig = value
                            .child_by_field_name("parameter")
                            .map(|p| format!("({})", self.text(p)))
                            .unwrap_or_default();
                    }
                    // Document comments sit above the declaration statement.
                    self.push(n, name, "function", parent, sig);
                }
            }
            "internal_module" | "module" => {
                if let Some(body) = n.child_by_field_name("body") {
                    self.walk_container(body, parent, depth + 1);
                }
            }
            "expression_statement" => {
                // `namespace X {}` parses as an expression statement in TS.
                if let Some(inner) = n.named_child(0)
                    && inner.kind() == "internal_module"
                {
                    self.js(inner, parent, depth);
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_symbols() {
        let src = "/// A point.\n#[derive(Debug)]\npub struct Point { x: i32 }\n\nimpl Point {\n    /// Make one.\n    pub fn new(x: i32) -> Self { Point { x } }\n}\n\nfn helper() {}\n";
        let s = parse_symbols(Lang::Rust, src).unwrap();
        let names: Vec<_> = s.iter().map(|s| (s.name.as_str(), s.sym_type, s.parent.as_deref())).collect();
        assert_eq!(
            names,
            [("Point", "class", None), ("new", "method", Some("Point")), ("helper", "function", None)]
        );
        assert_eq!(s[0].docstring, "A point.");
        assert_eq!(s[1].docstring, "Make one.");
        assert_eq!(s[1].signature, "(x: i32) -> Self");
    }

    #[test]
    fn a_small_error_leaves_out_only_itself() {
        // Valid TypeScript that the grammar rejects: `unique` is a keyword too.
        let odd = "function odd(unique: string[]) {\n  for (let i = 0; i < unique.length; i += 1) {\n    seen(i);\n  }\n}\n";
        let rest: String =
            (0..40).map(|i| format!("export function f{i}(): number {{\n  return g{i}();\n}}\n")).collect();
        let src = format!("{odd}{rest}");
        let parsed = parse_indexed(Lang::TypeScript, &src).unwrap();
        assert!(parsed.partial);
        assert_eq!(parsed.symbols.len(), 41);
        assert_eq!((parsed.symbols[40].name.as_str(), parsed.symbols[40].line_no), ("f39", 123));
        let (_, calls, _) = parse_with_calls(Lang::TypeScript, "a.ts", &src).unwrap();
        assert!(calls.sites.iter().any(|s| s.callee_name == "g39"));
        assert!(!parse_indexed(Lang::TypeScript, &rest).unwrap().partial);
        // Comparing versions still needs every declaration.
        assert_eq!(spanned_symbols(Lang::TypeScript, "a.ts", &src).unwrap_err(), ParseFailure::ParseFailed);
        // The same error is too much of a small file.
        assert_eq!(parse_indexed(Lang::TypeScript, odd).unwrap_err(), ParseFailure::ParseFailed);
        // A missing brace could hide or move what follows it.
        let open = format!("{rest}function open() {{\n  g1();\n");
        assert_eq!(parse_indexed(Lang::TypeScript, &open).unwrap_err(), ParseFailure::ParseFailed);
        let many = format!("{}{rest}{rest}{rest}{rest}", odd.repeat(MAX_ERRORS + 1));
        assert_eq!(parse_indexed(Lang::TypeScript, &many).unwrap_err(), ParseFailure::ParseFailed);
    }

    #[test]
    fn syntax_errors_are_parse_failures_not_partial_symbol_tables() {
        assert_eq!(parse_symbols(Lang::Rust, "fn broken( {\n").unwrap_err(), ParseFailure::ParseFailed);
        let src = "pub fn good() {}\n";
        let ok = parse_indexed(Lang::Rust, src).unwrap();
        assert_eq!(ok.symbols.len(), 1);
        assert!(ok.references.iter().any(|r| r.name == "good" && r.occurrence == "definition"));
        assert_eq!(module_prefix(Lang::Rust, "src/nested/mod.rs", ""), Some("nested".into()));
        assert_eq!(module_prefix(Lang::Python, "src/app/inventory.py", ""), Some("app.inventory".into()));
        assert_eq!(module_prefix(Lang::Go, "cmd/main.go", "package main\n"), Some("main".into()));
    }
}
