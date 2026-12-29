//! Call sites and import names of one parsed file.
//!
//! Extraction is file-local and never guesses a target. It records what the
//! source says: the name called, the path or receiver in front of it, the
//! receiver's type when the file states one, and the declaration the call is
//! in. `call_graph` decides what that can mean.

use std::collections::{HashMap, HashSet};

use tree_sitter::Node;
use ua_store::code_calls::{CallSiteRow, ImportRow};

use super::lang::Lang;

/// Raised whenever extraction of any kind changes, so unchanged files
/// are read again. 2: a use of a name on its own declaring line is a
/// reference, not part of the definition (#3296). 3: routes and environment
/// names (#3289). 4: files with a small syntax error are read around it
/// (#3459).
pub(super) const EXTRACTOR_VERSION: i64 = 4;
/// Most call sites kept for one file.
pub(super) const MAX_CALLS_PER_FILE: usize = 20_000;
const MAX_WALK_DEPTH: usize = 512;
const MAX_QUALIFIER_CHARS: usize = 160;

/// Standard Rust macros: never a workspace declaration worth a row.
const STD_MACROS: &[&str] = &[
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "eprintln",
    "format",
    "format_args",
    "matches",
    "panic",
    "print",
    "println",
    "todo",
    "unimplemented",
    "unreachable",
    "vec",
    "write",
    "writeln",
];
/// Rust prelude constructors, written as calls.
const PRELUDE_CONSTRUCTORS: &[&str] = &["Some", "Ok", "Err"];

/// An indexed declaration and the bytes it spans.
pub(super) struct Span {
    pub start: usize,
    pub end: usize,
    pub line: usize,
    pub qualified_name: String,
    pub parent: Option<String>,
}

#[derive(Debug, Default)]
pub(super) struct FileCalls {
    pub sites: Vec<CallSiteRow>,
    pub imports: Vec<ImportRow>,
    pub truncated: bool,
}

/// `true` when the path alone marks a file as test code.
pub(super) fn is_test_path(lang: Lang, rel: &str) -> bool {
    let mut parts = rel.split('/').rev();
    let file = parts.next().unwrap_or_default();
    if parts.any(|d| matches!(d, "tests" | "test" | "__tests__" | "testdata")) {
        return true;
    }
    match lang {
        Lang::Go => file.ends_with("_test.go"),
        Lang::Python => file.starts_with("test_") || file.ends_with("_test.py") || file == "conftest.py",
        Lang::Rust => file == "tests.rs",
        Lang::JavaScript | Lang::TypeScript | Lang::Tsx => file.contains(".test.") || file.contains(".spec."),
    }
}

pub(super) fn extract(lang: Lang, root: Node, src: &str, spans: &[Span], test_path: bool) -> FileCalls {
    let mut w = Walker { lang, src, spans, out: FileCalls::default() };
    w.walk(root, &Scope { in_test: test_path, locals: None }, 0);
    w.out
        .imports
        .sort_by(|a, b| (&a.local_name, &a.module, &a.name).cmp(&(&b.local_name, &b.module, &b.name)));
    w.out.imports.dedup();
    w.out
}

/// What one outermost function binds.
#[derive(Default)]
struct Locals {
    /// Bound name to its type; `None` when unknown or bound to two types.
    types: HashMap<String, Option<String>>,
    /// Functions declared inside the function, which the index does not hold.
    functions: HashSet<String>,
}

impl Locals {
    fn bind(&mut self, name: &str, ty: Option<String>) {
        self.types
            .entry(name.to_string())
            .and_modify(|old| {
                if *old != ty {
                    *old = None;
                }
            })
            .or_insert(ty);
    }
}

struct Scope<'l> {
    in_test: bool,
    locals: Option<&'l Locals>,
}

struct Walker<'a> {
    lang: Lang,
    src: &'a str,
    spans: &'a [Span],
    out: FileCalls,
}

/// The named children of `n`, without those that are syntax errors.
pub(super) fn children<'t>(n: Node<'t>) -> Vec<Node<'t>> {
    // Most nodes are leaves, and a cursor is not free.
    if n.named_child_count() == 0 {
        return Vec::new();
    }
    let mut c = n.walk();
    n.named_children(&mut c).filter(|c| !c.is_error()).collect()
}

/// A Rust function or module behind `#[test]` or `#[cfg(test)]`.
pub(super) fn rust_test_item(n: Node, src: &str) -> bool {
    if !matches!(n.kind(), "function_item" | "mod_item") {
        return false;
    }
    let mut prev = n.prev_named_sibling();
    while let Some(p) = prev {
        if p.kind() == "attribute_item" {
            let t = src.get(p.byte_range()).unwrap_or("");
            if t.contains("test") && !t.contains("not(test") {
                return true;
            }
        } else if !p.kind().contains("comment") {
            return false;
        }
        prev = p.prev_named_sibling();
    }
    false
}

fn is_name(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '$')
}

fn capitalized(s: &str) -> bool {
    s.chars().next().is_some_and(char::is_uppercase)
}

/// The named type behind references, smart pointers, options and paths:
/// `&mut Arc<store::Db>` is `Db`. `None` for anything that is not one name.
pub(super) fn simple_type(text: &str) -> Option<String> {
    let mut t = text.trim().trim_start_matches(':').trim();
    loop {
        let before = t;
        t = t.trim_start_matches(['&', '*', '?']).trim_start();
        if let Some(rest) = t.strip_prefix('\'') {
            t = rest.trim_start_matches(|c: char| c.is_alphanumeric() || c == '_').trim_start();
        }
        for word in ["mut ", "dyn ", "impl ", "readonly "] {
            t = t.strip_prefix(word).unwrap_or(t).trim_start();
        }
        t = t.trim_matches(['"']).trim();
        for wrapper in ["Arc", "Rc", "Box", "Option", "Optional", "Promise"] {
            if let Some(inner) = t.strip_prefix(wrapper).map(str::trim_start)
                && ((inner.starts_with('<') && inner.ends_with('>'))
                    || (inner.starts_with('[') && inner.ends_with(']')))
            {
                t = inner[1..inner.len() - 1].trim();
            }
        }
        for none in ["| null", "| undefined", "| None"] {
            t = t.strip_suffix(none).unwrap_or(t).trim_end();
        }
        if t == before {
            break;
        }
    }
    let t = t.split(['<', '[']).next().unwrap_or(t).trim();
    let last = t.rsplit("::").next().unwrap_or(t);
    let last = last.rsplit('.').next().unwrap_or(last).trim();
    is_name(last).then(|| last.to_string())
}

impl<'a> Walker<'a> {
    fn text(&self, n: Node) -> &'a str {
        self.src.get(n.byte_range()).unwrap_or("")
    }

    fn field(&self, n: Node, name: &str) -> Option<&'a str> {
        n.child_by_field_name(name).map(|c| self.text(c))
    }

    fn is_function(&self, n: Node) -> bool {
        matches!(
            n.kind(),
            "function_item"
                | "function_definition"
                | "function_declaration"
                | "generator_function_declaration"
                | "method_declaration"
                | "method_definition"
                | "arrow_function"
                | "function_expression"
                | "func_literal"
        )
    }

    fn walk(&mut self, n: Node, scope: &Scope<'_>, depth: usize) {
        if depth > MAX_WALK_DEPTH {
            self.out.truncated = true;
            return;
        }
        if self.out.truncated {
            return;
        }
        let owned;
        let mut inner = Scope {
            in_test: scope.in_test || (self.lang == Lang::Rust && rust_test_item(n, self.src)),
            locals: scope.locals,
        };
        if scope.locals.is_none() && self.is_function(n) {
            let mut locals = Locals::default();
            for c in children(n) {
                self.collect_locals(c, &mut locals, depth);
            }
            owned = locals;
            inner.locals = Some(&owned);
        }
        self.visit(n, &inner);
        for c in children(n) {
            self.walk(c, &inner, depth + 1);
        }
    }

    // -- local bindings ------------------------------------------------------

    fn collect_locals(&self, n: Node, out: &mut Locals, depth: usize) {
        if depth > MAX_WALK_DEPTH {
            return;
        }
        let typed = |field: &str| self.field(n, field).and_then(simple_type);
        match n.kind() {
            "function_item" | "function_definition" | "function_declaration" => {
                if let Some(name) = self.field(n, "name") {
                    out.functions.insert(name.to_string());
                }
            }
            // Rust
            "parameter" => self.bind_pattern(n.child_by_field_name("pattern"), typed("type"), out),
            "let_declaration" => {
                let ty = typed("type").or_else(|| n.child_by_field_name("value").and_then(|v| self.infer(v)));
                self.bind_pattern(n.child_by_field_name("pattern"), ty, out);
            }
            "closure_parameters" => {
                for c in children(n).into_iter().filter(|c| c.kind() == "identifier") {
                    out.bind(self.text(c), None);
                }
            }
            // Python
            "typed_parameter" => self.bind_pattern(n.named_child(0), typed("type"), out),
            "typed_default_parameter" => {
                self.bind_pattern(n.child_by_field_name("name"), typed("type"), out);
            }
            "parameters" | "lambda_parameters" | "formal_parameters" => {
                for c in children(n).into_iter().filter(|c| c.kind() == "identifier") {
                    out.bind(self.text(c), None);
                }
            }
            "assignment" => {
                let ty = typed("type").or_else(|| n.child_by_field_name("right").and_then(|v| self.infer(v)));
                self.bind_pattern(n.child_by_field_name("left"), ty, out);
            }
            // JavaScript and TypeScript
            "required_parameter" | "optional_parameter" => {
                self.bind_pattern(n.child_by_field_name("pattern"), typed("type"), out);
            }
            "variable_declarator" => {
                let ty = typed("type").or_else(|| n.child_by_field_name("value").and_then(|v| self.infer(v)));
                self.bind_pattern(n.child_by_field_name("name"), ty, out);
            }
            // Go
            "parameter_declaration" | "var_spec" => {
                let ty = typed("type");
                let mut c = n.walk();
                for name in n.children_by_field_name("name", &mut c) {
                    out.bind(self.text(name), ty.clone());
                }
            }
            "short_var_declaration" => {
                let left = n.child_by_field_name("left").map(children).unwrap_or_default();
                let right = n.child_by_field_name("right").map(children).unwrap_or_default();
                for (i, name) in left.iter().enumerate() {
                    // `s, err := NewServer()`: the constructor's type is the first name's.
                    let value = if right.len() == left.len() || i == 0 { right.get(i) } else { None };
                    out.bind(self.text(*name), value.and_then(|v| self.infer(*v)));
                }
            }
            _ => {}
        }
        for c in children(n) {
            self.collect_locals(c, out, depth + 1);
        }
    }

    fn bind_pattern(&self, pattern: Option<Node>, ty: Option<String>, out: &mut Locals) {
        let Some(p) = pattern else { return };
        match p.kind() {
            "identifier" => out.bind(self.text(p), ty),
            "mut_pattern" => {
                self.bind_pattern(p.named_child(p.named_child_count().saturating_sub(1) as _), ty, out)
            }
            // An attribute or index on the left binds no name.
            "attribute" | "subscript" | "member_expression" => {}
            _ => {
                for c in children(p) {
                    self.bind_pattern(Some(c), None, out);
                }
            }
        }
    }

    /// The type an expression plainly constructs. A caller only acts on it
    /// when that type declares the method being called.
    fn infer(&self, n: Node) -> Option<String> {
        match n.kind() {
            "try_expression"
            | "await_expression"
            | "await"
            | "parenthesized_expression"
            | "expression_list" => self.infer(n.named_child(0)?),
            "reference_expression" => self.infer(n.child_by_field_name("value")?),
            "unary_expression" => self.infer(n.child_by_field_name("operand")?),
            "struct_expression" => self.field(n, "name").and_then(simple_type),
            "composite_literal" => self.field(n, "type").and_then(simple_type),
            "new_expression" => self.field(n, "constructor").and_then(simple_type),
            "call" => self.field(n, "function").and_then(simple_type).filter(|t| capitalized(t)),
            "call_expression" => {
                let f = n.child_by_field_name("function")?;
                match (self.lang, f.kind()) {
                    (Lang::Rust, "scoped_identifier") => {
                        self.field(f, "path").and_then(simple_type).filter(|t| capitalized(t) && t != "Self")
                    }
                    (Lang::Go, "identifier" | "selector_expression") => {
                        let name = self.text(f).rsplit('.').next()?;
                        name.strip_prefix("New").filter(|t| capitalized(t)).map(str::to_string)
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    // -- sites ---------------------------------------------------------------

    fn visit(&mut self, n: Node, scope: &Scope<'_>) {
        match (self.lang, n.kind()) {
            (Lang::Python, "call") => {
                if let Some(f) = n.child_by_field_name("function") {
                    self.callee(f, "call", scope);
                }
            }
            (Lang::Python, "decorator") => {
                if let Some(f) = n.named_child(0).filter(|f| f.kind() != "call") {
                    self.callee(f, "call", scope);
                }
            }
            (_, "call_expression") => {
                if let Some(f) = n.child_by_field_name("function") {
                    self.callee(f, "call", scope);
                }
            }
            (_, "new_expression") => {
                if let Some(f) = n.child_by_field_name("constructor") {
                    self.callee(f, "new", scope);
                }
            }
            (Lang::JavaScript | Lang::Tsx, "jsx_opening_element" | "jsx_self_closing_element") => {
                if let Some(f) = n.child_by_field_name("name").filter(|f| capitalized(self.text(*f))) {
                    self.callee(f, "call", scope);
                }
            }
            (Lang::Rust, "macro_invocation") => {
                if let Some(m) = n.child_by_field_name("macro") {
                    let name = self.text(m).rsplit("::").next().unwrap_or("");
                    if !STD_MACROS.contains(&name) {
                        self.push(name, "macro", "bare", None, None, m, scope);
                    }
                }
            }
            (Lang::Rust, "token_tree") => self.token_tree(n, scope),
            // A function handed over rather than called.
            (_, "arguments" | "argument_list") => {
                for c in children(n) {
                    self.value(c, scope);
                }
            }
            (_, "field_initializer" | "pair" | "keyword_argument" | "keyed_element") => {
                let value = n.child_by_field_name("value").or_else(|| n.named_child(1));
                if let Some(v) = value {
                    self.value(v, scope);
                }
            }
            (_, "jsx_expression") => {
                if let Some(v) = n.named_child(0) {
                    self.value(v, scope);
                }
            }
            (Lang::Rust, "use_declaration") => {
                if let Some(arg) = n.child_by_field_name("argument") {
                    self.rust_use(arg, "");
                }
            }
            (Lang::Python, "import_statement" | "import_from_statement") => self.python_import(n),
            (Lang::Go, "import_spec") => self.go_import(n),
            (_, "import_statement" | "export_statement") => self.js_import(n),
            (Lang::JavaScript | Lang::TypeScript | Lang::Tsx, "variable_declarator") => self.js_require(n),
            _ => {}
        }
    }

    fn value(&mut self, v: Node, scope: &Scope<'_>) {
        let v = if v.kind() == "literal_element" { v.named_child(0).unwrap_or(v) } else { v };
        match v.kind() {
            "identifier" => {
                let bound = scope.locals.is_some_and(|l| l.types.contains_key(self.text(v)));
                if !bound {
                    self.callee(v, "value", scope);
                }
            }
            "scoped_identifier" => self.callee(v, "value", scope),
            // `store.Refill`, `self.on_close`: a method or package function.
            // Other members are far more often plain fields.
            "selector_expression" if self.field(v, "field").is_some_and(capitalized) => {
                self.callee(v, "value", scope);
            }
            "attribute" | "member_expression"
                if self.field(v, "object").is_some_and(|o| matches!(o, "self" | "cls" | "this")) =>
            {
                self.callee(v, "value", scope);
            }
            _ => {}
        }
    }

    fn callee(&mut self, f: Node, form: &'static str, scope: &Scope<'_>) {
        let (owner, name, style) = match f.kind() {
            "identifier" | "type_identifier" => (None, Some(f), "bare"),
            "scoped_identifier" => (f.child_by_field_name("path"), f.child_by_field_name("name"), "path"),
            "field_expression" => (f.child_by_field_name("value"), f.child_by_field_name("field"), "member"),
            "attribute" => (f.child_by_field_name("object"), f.child_by_field_name("attribute"), "member"),
            "member_expression" => {
                (f.child_by_field_name("object"), f.child_by_field_name("property"), "member")
            }
            "selector_expression" => {
                (f.child_by_field_name("operand"), f.child_by_field_name("field"), "member")
            }
            "generic_function" => {
                if let Some(inner) = f.child_by_field_name("function") {
                    self.callee(inner, form, scope);
                }
                return;
            }
            "parenthesized_expression" | "non_null_expression" => {
                if let Some(inner) = f.named_child(0) {
                    self.callee(inner, form, scope);
                }
                return;
            }
            _ => return,
        };
        let Some(name_node) = name else { return };
        let name = self.text(name_node);
        if style == "bare" && scope.locals.is_some_and(|l| l.functions.contains(name)) {
            return;
        }
        let inferred = owner.filter(|_| style == "member").and_then(|o| self.infer(o));
        let qualifier = owner.map(|o| self.text(o));
        self.push(name, form, style, qualifier, inferred, name_node, scope);
    }

    /// Macro arguments are tokens, not expressions: a name directly before
    /// `(` is read as a call.
    fn token_tree(&mut self, n: Node, scope: &Scope<'_>) {
        let mut c = n.walk();
        let kids: Vec<Node> = n.children(&mut c).collect();
        for pair in kids.windows(2) {
            let (id, args) = (pair[0], pair[1]);
            if id.kind() != "identifier"
                || args.kind() != "token_tree"
                || !self.text(args).starts_with('(')
                || !self.src.get(id.end_byte()..args.start_byte()).is_some_and(|s| s.trim().is_empty())
            {
                continue;
            }
            let before = self.src.get(..id.start_byte()).unwrap_or("").trim_end();
            let chain = |s: &'a str| {
                let from = s
                    .char_indices()
                    .rev()
                    .take_while(|(_, c)| c.is_alphanumeric() || matches!(c, '_' | ':' | '.'))
                    .last()
                    .map_or(s.len(), |(i, _)| i);
                &s[from..]
            };
            let (style, qualifier) = if let Some(rest) = before.strip_suffix("::") {
                ("path", Some(chain(rest)))
            } else if let Some(rest) = before.strip_suffix('.') {
                ("member", Some(chain(rest)))
            } else if before.ends_with("fn") {
                continue;
            } else {
                ("bare", None)
            };
            let name = self.text(id);
            if style == "bare" && scope.locals.is_some_and(|l| l.functions.contains(name)) {
                continue;
            }
            self.push(name, "call", style, qualifier, None, id, scope);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        name: &str,
        form: &'static str,
        style: &'static str,
        qualifier: Option<&str>,
        inferred: Option<String>,
        at: Node,
        scope: &Scope<'_>,
    ) {
        if !is_name(name) || (style == "bare" && PRELUDE_CONSTRUCTORS.contains(&name)) {
            return;
        }
        if self.out.sites.len() >= MAX_CALLS_PER_FILE {
            self.out.truncated = true;
            return;
        }
        let pos = at.start_byte();
        let caller =
            self.spans.iter().filter(|s| s.start <= pos && pos < s.end).min_by_key(|s| s.end - s.start);
        let qualifier = qualifier
            .map(|q| q.split_whitespace().collect::<String>())
            .map(|q| strip_generics(&q))
            .filter(|q| {
                !q.is_empty()
                    && q.chars().count() <= MAX_QUALIFIER_CHARS
                    && q.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '$' | '.' | ':'))
            });
        let receiver_type = match qualifier.as_deref() {
            Some("self" | "Self" | "cls" | "this") => caller.and_then(|c| {
                // A class body's own span is the class, not one of its methods.
                c.parent.clone().filter(|p| p != "?")
            }),
            Some(q) if style == "member" => {
                scope.locals.and_then(|l| l.types.get(q).cloned().flatten()).or(inferred)
            }
            _ => inferred,
        };
        self.out.sites.push(CallSiteRow {
            callee_name: name.to_string(),
            form: form.to_string(),
            style: style.to_string(),
            qualifier,
            receiver_type,
            caller_name: caller.map(|c| c.qualified_name.clone()),
            caller_line: caller.map(|c| c.line as i64),
            line_no: at.start_position().row as i64 + 1,
            in_test: scope.in_test,
        });
    }

    // -- imports -------------------------------------------------------------

    fn import(&mut self, local: &str, module: &str, name: &str) {
        if local == "*" || is_name(local) {
            self.out.imports.push(ImportRow {
                local_name: local.to_string(),
                module: module.to_string(),
                name: name.to_string(),
            });
        }
    }

    fn rust_use(&mut self, n: Node, prefix: &str) {
        let join = |p: &str| if prefix.is_empty() { p.to_string() } else { format!("{prefix}::{p}") };
        let split = |full: &str| match full.rsplit_once("::") {
            Some((m, last)) => (m.to_string(), last.to_string()),
            None => (String::new(), full.to_string()),
        };
        match n.kind() {
            "use_list" => {
                for c in children(n) {
                    self.rust_use(c, prefix);
                }
            }
            "scoped_use_list" => {
                let p = self.field(n, "path").map(join).unwrap_or_else(|| prefix.to_string());
                if let Some(list) = n.child_by_field_name("list") {
                    self.rust_use(list, &p);
                }
            }
            "use_as_clause" => {
                if let (Some(path), Some(alias)) = (self.field(n, "path"), self.field(n, "alias")) {
                    let (m, last) = split(&join(path));
                    self.import(alias, &m, &last);
                }
            }
            "use_wildcard" => {
                let p = n.named_child(0).map(|c| join(self.text(c))).unwrap_or_else(|| prefix.to_string());
                self.import("*", &p, "*");
            }
            "self" => {
                let (m, last) = split(prefix);
                self.import(&last, &m, &last);
            }
            _ => {
                let (m, last) = split(&join(self.text(n)));
                self.import(&last, &m, &last);
            }
        }
    }

    fn python_import(&mut self, n: Node) {
        let module = n.child_by_field_name("module_name");
        let from = module.map(|m| self.text(m));
        for c in children(n).into_iter().filter(|c| Some(*c) != module) {
            let (path, alias) = match c.kind() {
                "aliased_import" => (self.field(c, "name").unwrap_or(""), self.field(c, "alias")),
                "wildcard_import" => ("*", None),
                "dotted_name" => (self.text(c), None),
                _ => continue,
            };
            match from {
                Some(m) => self.import(alias.unwrap_or(path), m, path),
                // `import a.b` binds `a`; calls are written `a.b.f()`.
                None => self.import(
                    alias.unwrap_or_else(|| path.split('.').next().unwrap_or(path)),
                    if alias.is_some() { path } else { path.split('.').next().unwrap_or(path) },
                    "*",
                ),
            }
        }
    }

    fn go_import(&mut self, n: Node) {
        let Some(path) = self.field(n, "path").map(|p| p.trim_matches(['"', '`'])) else { return };
        let mut last = path.rsplit('/').next().unwrap_or(path);
        // `example.com/shop/v2` is still package `shop`.
        if last.strip_prefix('v').is_some_and(|d| !d.is_empty() && d.chars().all(|c| c.is_ascii_digit())) {
            last = path.rsplit('/').nth(1).unwrap_or(last);
        }
        match self.field(n, "name") {
            Some(".") => self.import("*", path, "*"),
            alias => self.import(alias.unwrap_or(last), path, "*"),
        }
    }

    fn js_import(&mut self, n: Node) {
        let Some(module) = self.field(n, "source").map(|s| s.trim_matches(['"', '\'', '`'])) else { return };
        let mut stack = children(n);
        while let Some(c) = stack.pop() {
            match c.kind() {
                "import_specifier" => {
                    if let Some(name) = self.field(c, "name") {
                        self.import(self.field(c, "alias").unwrap_or(name), module, name);
                    }
                }
                "namespace_import" => {
                    if let Some(id) = c.named_child(0) {
                        self.import(self.text(id), module, "*");
                    }
                }
                "import_clause" | "named_imports" => stack.extend(children(c)),
                "identifier" => self.import(self.text(c), module, "default"),
                _ => {}
            }
        }
    }

    /// `const x = require("./y")` and `const { a } = require("./y")`.
    fn js_require(&mut self, n: Node) {
        let Some(v) = n.child_by_field_name("value").filter(|v| v.kind() == "call_expression") else {
            return;
        };
        if self.field(v, "function") != Some("require") {
            return;
        }
        let Some(arg) = v.child_by_field_name("arguments").and_then(|a| a.named_child(0)) else { return };
        let module = self.text(arg).trim_matches(['"', '\'', '`']);
        let Some(name) = n.child_by_field_name("name") else { return };
        if name.kind() == "identifier" {
            return self.import(self.text(name), module, "*");
        }
        for c in children(name) {
            match c.kind() {
                "shorthand_property_identifier_pattern" => self.import(self.text(c), module, self.text(c)),
                "pair_pattern" => {
                    if let (Some(k), Some(v)) = (self.field(c, "key"), self.field(c, "value")) {
                        self.import(v, module, k);
                    }
                }
                _ => {}
            }
        }
    }
}

/// `Vec::<T>` and `Vec<T>` are `Vec`.
fn strip_generics(q: &str) -> String {
    let mut out = String::with_capacity(q.len());
    let mut depth = 0usize;
    for c in q.chars() {
        match c {
            '<' => depth += 1,
            '>' if depth > 0 => depth -= 1,
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out.replace("::::", "::").trim_end_matches("::").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn types_are_reduced_to_one_name() {
        for (text, want) in [
            ("&'a mut Arc<store::Db>", Some("Db")),
            ("Option<Box<dyn Speak>>", Some("Speak")),
            (": Circle | null", Some("Circle")),
            ("*Server", Some("Server")),
            ("Optional[Inventory]", Some("Inventory")),
            ("\"Inventory\"", Some("Inventory")),
            ("Vec<Item>", Some("Vec")),
            ("(i32, i32)", None),
            ("", None),
        ] {
            assert_eq!(simple_type(text).as_deref(), want, "{text}");
        }
        assert_eq!(strip_generics("Vec::<T>"), "Vec");
        assert_eq!(strip_generics("Map<K,V>::Entry"), "Map::Entry");
    }

    #[test]
    fn test_paths() {
        assert!(is_test_path(Lang::Rust, "crates/a/tests/x.rs"));
        assert!(is_test_path(Lang::Go, "store/store_test.go"));
        assert!(is_test_path(Lang::Python, "app/test_stock.py"));
        assert!(is_test_path(Lang::TypeScript, "web/a.test.ts"));
        assert!(!is_test_path(Lang::Rust, "src/contest.rs"));
    }
}
