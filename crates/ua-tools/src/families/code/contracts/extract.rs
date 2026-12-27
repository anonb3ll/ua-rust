//! Routes served and called, and environment names read and set, in one parsed
//! file.
//!
//! Extraction is file-local, like that of call sites. A path is read when the
//! file spells it out: a string, a template, a concatenation, or a constant of
//! the same file. A prefix is joined when the same file mounts the router.

use std::collections::{HashMap, HashSet};

use tree_sitter::Node;
use ua_store::code_contracts::ContractRow;

use super::paths::{Refused, served, used};
use crate::families::code::calls::{Span, children, rust_test_item};
use crate::families::code::lang::Lang;

mod values;

/// Most rows kept for one file.
const MAX_ROWS: usize = 1000;
const MAX_WALK_DEPTH: usize = 512;
/// Mounts followed from a route to the outermost router.
const MAX_MOUNTS: usize = 8;
const MAX_NAME_CHARS: usize = 128;

const METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
/// Calls that test or cut a string: their argument names no request.
const TEXT_CALLS: &[&str] = &[
    "starts_with",
    "startsWith",
    "startswith",
    "HasPrefix",
    "ends_with",
    "endsWith",
    "endswith",
    "HasSuffix",
    "strip_prefix",
    "strip_suffix",
    "TrimPrefix",
    "TrimSuffix",
    "removeprefix",
    "removesuffix",
    "contains",
    "includes",
    "Contains",
    "split",
    "replace",
    "trim_start_matches",
    "trim_end_matches",
];
/// Constructors of a server's outermost router, and of one mounted elsewhere.
const APPS: &[&str] = &[
    "FastAPI",
    "Flask",
    "Starlette",
    "Quart",
    "Sanic",
    "express",
    "fastify",
    "Fastify",
    "Hono",
    "Koa",
    "NewServeMux",
    "NewRouter",
];
const ROUTERS: &[&str] = &["APIRouter", "Blueprint", "Router"];

#[derive(Debug, Default)]
pub(in crate::families::code) struct FileContracts {
    pub rows: Vec<ContractRow>,
    /// Rows were left out: too many, or a path or name that is too long.
    pub truncated: bool,
}

pub(in crate::families::code) fn extract(
    lang: Lang,
    root: Node,
    src: &str,
    spans: &[Span],
    test_path: bool,
) -> FileContracts {
    let mut f = File {
        lang,
        src,
        spans,
        constants: HashMap::new(),
        routers: HashMap::new(),
        mounts: HashMap::new(),
        routes: HashMap::new(),
        around: Vec::new(),
        above: HashMap::new(),
        taken: HashSet::new(),
        env: src.as_bytes().windows(3).any(|w| w.eq_ignore_ascii_case(b"env")),
        from_env: HashSet::new(),
        values: HashSet::new(),
        seen: HashSet::new(),
        out: FileContracts::default(),
    };
    // What is bound and mounted anywhere in the file comes before what uses it.
    let mut nodes = Vec::new();
    f.gather(root, None, 0, &mut nodes);
    nodes.iter().for_each(|n| f.constant(*n));
    if f.env {
        f.values(&nodes);
    }
    nodes.iter().for_each(|n| f.wiring(*n));
    for n in nodes {
        if let Some(s) = f.served(n) {
            f.claim(s.path);
            f.routes.insert(n.id(), s);
        }
    }
    f.walk(root, test_path, false, 0);
    f.out
}

/// A variable that holds a router.
#[derive(Clone)]
struct Router {
    prefix: String,
    /// The outermost one, so the prefix is all there is.
    app: bool,
    /// The router it is a group of.
    group_of: Option<String>,
}

/// Where a router or a function that returns one is mounted.
#[derive(Clone)]
struct Mount<'t> {
    prefix: String,
    on: Option<String>,
    at: Node<'t>,
}

#[derive(Clone, Copy)]
enum Around<'t> {
    Call(Node<'t>),
    Named(Node<'t>),
}

struct File<'a, 't> {
    lang: Lang,
    src: &'a str,
    spans: &'a [Span],
    /// Strings bound to a name once, and their nodes; `None` when bound to two.
    constants: HashMap<String, Option<(String, usize)>>,
    routers: HashMap<String, Router>,
    /// By name; `None` when mounted in two places.
    mounts: HashMap<String, Option<Mount<'t>>>,
    /// By the node that registers each.
    routes: HashMap<usize, Served<'t>>,
    /// Calls something is an argument of, and declarations it is in, each with
    /// the next one around it. Asking a node for its parent starts at the root.
    around: Vec<(Around<'t>, Option<usize>)>,
    /// The innermost of `around` for each call.
    above: HashMap<usize, usize>,
    /// Nodes already read as the path of a served route.
    taken: HashSet<usize>,
    /// Whether the file mentions an environment at all.
    env: bool,
    /// Names bound to what an environment name holds.
    from_env: HashSet<String>,
    /// Nodes of what is written as the value of an environment name.
    values: HashSet<usize>,
    seen: HashSet<ContractRow>,
    out: FileContracts,
}

struct Served<'t> {
    path: Node<'t>,
    methods: Option<String>,
    /// The router it is registered on, when that is a name.
    on: Option<String>,
    /// The path stands for everything below it.
    below: bool,
}

fn method(name: &str) -> Option<&'static str> {
    METHODS.iter().find(|m| m.eq_ignore_ascii_case(name)).copied()
}

fn list(mut methods: Vec<&'static str>) -> Option<String> {
    methods.sort_unstable();
    methods.dedup();
    (!methods.is_empty()).then(|| methods.join(","))
}

fn is_string(kind: &str) -> bool {
    matches!(
        kind,
        "string" | "string_literal" | "raw_string_literal" | "interpreted_string_literal" | "template_string"
    )
}

fn is_call(kind: &str) -> bool {
    matches!(kind, "call" | "call_expression" | "new_expression")
}

fn callee<'t>(call: Node<'t>) -> Option<Node<'t>> {
    call.child_by_field_name("function").or_else(|| call.child_by_field_name("constructor"))
}

/// Positional arguments.
fn args<'t>(call: Node<'t>) -> Vec<Node<'t>> {
    let all = call.child_by_field_name("arguments").map(children).unwrap_or_default();
    all.into_iter().filter(|a| a.kind() != "keyword_argument" && !a.kind().contains("comment")).collect()
}

/// `owner.name(...)`: the owner and the name of what is called.
fn parts<'t>(f: Node<'t>) -> (Option<Node<'t>>, Option<Node<'t>>) {
    let field = |a: &str, b: &str| (f.child_by_field_name(a), f.child_by_field_name(b));
    match f.kind() {
        "field_expression" => field("value", "field"),
        "attribute" => field("object", "attribute"),
        "member_expression" => field("object", "property"),
        "selector_expression" => field("operand", "field"),
        "scoped_identifier" => field("path", "name"),
        "generic_function" => f.child_by_field_name("function").map_or((None, None), parts),
        "identifier" => (None, Some(f)),
        _ => (None, None),
    }
}

impl<'a, 't> File<'a, 't> {
    fn text(&self, n: Node) -> &'a str {
        self.src.get(n.byte_range()).unwrap_or("")
    }

    /// The name of what `call` calls, without its owner.
    fn called(&self, call: Node) -> &'a str {
        callee(call).and_then(|f| parts(f).1).map_or("", |n| self.text(n))
    }

    fn owner(&self, call: Node) -> Option<&'a str> {
        callee(call).and_then(|f| parts(f).0).map(|n| self.text(n))
    }

    fn keyword(&self, call: Node<'t>, name: &str) -> Option<Node<'t>> {
        let all = call.child_by_field_name("arguments").map(children).unwrap_or_default();
        all.into_iter()
            .filter(|a| a.kind() == "keyword_argument")
            .find(|a| a.child_by_field_name("name").is_some_and(|n| self.text(n) == name))
            .and_then(|a| a.child_by_field_name("value"))
    }

    /// The value of `name` in an object literal.
    fn property(&self, object: Node<'t>, name: &str) -> Option<Node<'t>> {
        children(object)
            .into_iter()
            .filter(|p| p.kind() == "pair")
            .find(|p| {
                p.child_by_field_name("key").is_some_and(|k| self.text(k).trim_matches(['"', '\'']) == name)
            })
            .and_then(|p| p.child_by_field_name("value"))
    }

    /// The nodes that may bind a string, make or mount a router, serve a route
    /// or give an environment name its value.
    fn gather(&mut self, n: Node<'t>, around: Option<usize>, depth: usize, out: &mut Vec<Node<'t>>) {
        if depth > MAX_WALK_DEPTH {
            self.out.truncated = true;
            return;
        }
        if is_call(n.kind())
            || matches!(
                n.kind(),
                "const_item"
                    | "static_item"
                    | "variable_declarator"
                    | "assignment"
                    | "const_spec"
                    | "short_var_declaration"
                    | "attribute_item"
            )
            || (self.env && values::may_hold_a_value(n.kind()))
        {
            out.push(n);
        }
        let call = is_call(n.kind());
        if let Some(at) = around.filter(|_| call) {
            self.above.insert(n.id(), at);
        }
        let name = match n.kind() {
            "let_declaration" => n.child_by_field_name("pattern"),
            "function_item" | "function_declaration" | "function_definition" | "variable_declarator" => {
                n.child_by_field_name("name")
            }
            _ => None,
        };
        let enter = |f: &mut Self, what| {
            f.around.push((what, around));
            Some(f.around.len() - 1)
        };
        let within = name.map_or(around, |name| enter(self, Around::Named(name)));
        for c in children(n) {
            let given = call && matches!(c.kind(), "arguments" | "argument_list");
            let within = if given { enter(self, Around::Call(n)) } else { within };
            self.gather(c, within, depth + 1, out);
        }
    }

    // -- strings -------------------------------------------------------------

    /// The text of a string expression, with `{}` for what it fills in.
    fn literal(&self, n: Node) -> Option<String> {
        self.literal_at(n, 0)
    }

    fn literal_at(&self, n: Node, depth: usize) -> Option<String> {
        if depth > 32 {
            return None;
        }
        let next = |n: Option<Node>| self.literal_at(n?, depth + 1);
        match n.kind() {
            kind if is_string(kind) => self.string(n),
            "identifier" => self.constants.get(self.text(n))?.as_ref().map(|(text, _)| text.clone()),
            "reference_expression" => next(n.child_by_field_name("value")),
            "parenthesized_expression" | "as_expression" | "satisfies_expression" => next(n.named_child(0)),
            "macro_invocation" if n.child_by_field_name("macro").map(|m| self.text(m)) == Some("format") => {
                let tokens = children(n).into_iter().find(|c| c.kind() == "token_tree")?;
                next(children(tokens).into_iter().find(|c| is_string(c.kind())))
            }
            // `"/x/{}".format(id)` and `fmt.Sprintf("/x/%s", id)`.
            "call" if self.called(n) == "format" => next(parts(callee(n)?).0),
            "call_expression" if self.lang == Lang::Go && self.called(n) == "Sprintf" => {
                next(args(n).first().copied())
            }
            "binary_expression" | "binary_operator" => {
                let (left, right) = (n.child_by_field_name("left")?, n.child_by_field_name("right")?);
                match self.text(n.child_by_field_name("operator")?) {
                    "+" => {
                        let (l, r) = (next(Some(left)), next(Some(right)));
                        if l.is_none() && r.is_none() {
                            return None;
                        }
                        Some(l.unwrap_or_else(|| "{}".into()) + r.as_deref().unwrap_or("{}"))
                    }
                    "%" => next(Some(left)),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn string(&self, n: Node) -> Option<String> {
        // What is filled in is code, which may hold strings of its own.
        let mut text = String::new();
        let mut at = n.start_byte();
        for c in children(n) {
            if matches!(c.kind(), "template_substitution" | "interpolation") {
                text.push_str(self.src.get(at..c.start_byte())?);
                text.push_str("{}");
                at = c.end_byte();
            }
        }
        text.push_str(self.src.get(at..n.end_byte())?);
        let quote = text.find(['"', '\'', '`'])?;
        let mark = text[quote..].chars().next()?;
        let inner = text[quote..].trim_end_matches('#').trim_matches(mark);
        if inner.contains(['\\', '\n']) {
            return None;
        }
        // Go and Python fill in `%s` and its like.
        if matches!(self.lang, Lang::Go | Lang::Python) && inner.contains('%') {
            return Some(
                ["%s", "%d", "%v", "%q"].iter().fold(inner.to_string(), |t, verb| t.replace(verb, "{}")),
            );
        }
        Some(inner.to_string())
    }

    fn constant(&mut self, n: Node<'t>) {
        let (name, value) = match n.kind() {
            "const_item" | "static_item" | "variable_declarator" => {
                (n.child_by_field_name("name"), n.child_by_field_name("value"))
            }
            "assignment" => (n.child_by_field_name("left"), n.child_by_field_name("right")),
            "const_spec" => {
                (n.child_by_field_name("name"), n.child_by_field_name("value").and_then(|v| v.named_child(0)))
            }
            _ => return,
        };
        let (Some(name), Some(value)) = (name, value) else { return };
        if name.kind() != "identifier" || !is_string(value.kind()) {
            return;
        }
        let node = value.id();
        let Some(value) = self.string(value) else { return };
        self.constants
            .entry(self.text(name).to_string())
            .and_modify(|old| {
                if old.as_ref().is_none_or(|(text, _)| *text != value) {
                    *old = None;
                }
            })
            .or_insert(Some((value, node)));
    }

    /// `n` is the path or prefix of a served route, so neither it nor the
    /// constant it names is a use.
    fn claim(&mut self, n: Node<'t>) {
        self.taken.insert(n.id());
        if n.kind() == "identifier"
            && let Some(Some((_, node))) = self.constants.get(self.text(n))
        {
            self.taken.insert(*node);
        }
    }

    // -- routers and mounts --------------------------------------------------

    fn wiring(&mut self, n: Node<'t>) {
        match n.kind() {
            "assignment" => self.router(n.child_by_field_name("left"), n.child_by_field_name("right")),
            "variable_declarator" => {
                self.router(n.child_by_field_name("name"), n.child_by_field_name("value"))
            }
            "short_var_declaration" => {
                let first = |f: &str| n.child_by_field_name(f).and_then(|l| l.named_child(0));
                self.router(first("left"), first("right"));
            }
            kind if is_call(kind) => self.mounting(n),
            _ => {}
        }
    }

    fn prefix_of(&self, call: Node<'t>) -> Option<Node<'t>> {
        self.keyword(call, "prefix").or_else(|| self.keyword(call, "url_prefix"))
    }

    fn router(&mut self, name: Option<Node<'t>>, value: Option<Node<'t>>) {
        let (Some(name), Some(call)) = (name, value.filter(|v| is_call(v.kind()))) else { return };
        let made = self.called(call);
        let group = matches!(made, "Group" | "group");
        if !group
            && !APPS.contains(&made)
            && !ROUTERS.contains(&made)
            && !(made == "Default" || made == "New")
        {
            return;
        }
        let object = args(call).into_iter().find(|a| a.kind() == "object");
        let node = if group {
            args(call).first().copied()
        } else {
            self.prefix_of(call).or_else(|| self.property(object?, "prefix"))
        };
        if let Some(node) = node {
            self.claim(node);
        }
        let prefix = node.and_then(|p| self.literal(p));
        let router = Router {
            prefix: prefix.unwrap_or_default(),
            app: !group && !ROUTERS.contains(&made),
            group_of: group.then(|| self.owner(call).unwrap_or("").to_string()),
        };
        self.routers.insert(self.text(name).to_string(), router);
    }

    /// The path a call puts in front of the routers it is given.
    fn mount_path(&self, call: Node<'t>) -> Option<String> {
        let given = args(call);
        match self.called(call) {
            "nest" | "Route" | "Mount" | "mount" | "use" | "route" | "group" | "Group" if given.len() > 1 => {
                self.literal(given[0]).filter(|p| p.starts_with('/'))
            }
            "include_router" | "register_blueprint" => {
                Some(self.prefix_of(call).and_then(|p| self.literal(p)).unwrap_or_default())
            }
            "Mount" => given.first().and_then(|p| self.literal(*p)),
            _ => None,
        }
    }

    fn mounting(&mut self, call: Node<'t>) {
        let Some(prefix) = self.mount_path(call) else { return };
        let on = self.owner(call).map(str::to_string);
        if let Some(node) = self.prefix_of(call) {
            self.claim(node);
        }
        for given in args(call) {
            if self.literal(given).is_some() {
                self.claim(given);
                continue;
            }
            // `tasks_router()` as well as `tasks_router`.
            let what = if is_call(given.kind()) { callee(given) } else { Some(given) };
            let Some(what) = what.filter(|w| {
                matches!(w.kind(), "identifier" | "attribute" | "member_expression" | "selector_expression")
            }) else {
                continue;
            };
            let mount = Mount { prefix: prefix.clone(), on: on.clone(), at: call };
            self.mounts
                .entry(self.text(what).to_string())
                .and_modify(|old| {
                    if old.as_ref().is_none_or(|o| o.at.id() != call.id()) {
                        *old = None;
                    }
                })
                .or_insert(Some(mount));
        }
    }

    /// What stands in front of a route registered at `at` on router `on`, and
    /// whether that is all of it.
    fn in_front(&self, at: Node<'t>, on: Option<&str>, left: usize) -> (String, bool) {
        if left == 0 {
            return (String::new(), false);
        }
        let mounted = |name: &str, inner: &str| {
            self.mounts.get(name).and_then(Option::as_ref).map(|m| {
                let (outer, _) = self.in_front(m.at, m.on.as_deref(), left - 1);
                (format!("{outer}{}{inner}", m.prefix.trim_end_matches('/')), true)
            })
        };
        if let Some(name) = on {
            let own = self.routers.get(name);
            let prefix = own.map_or("", |r| r.prefix.trim_end_matches('/'));
            if let Some(found) = mounted(name, prefix) {
                return found;
            }
            if let Some(r) = own {
                let (outer, known) = match r.group_of.as_deref() {
                    Some(parent) if parent != name => self.in_front(at, Some(parent), left - 1),
                    _ => (String::new(), r.app),
                };
                return (outer + prefix, known);
            }
        }
        let mut next = self.above.get(&at.id()).copied();
        while let Some((around, outer)) = next.and_then(|i| self.around.get(i)) {
            match *around {
                Around::Call(call) => {
                    if let Some(prefix) = self.mount_path(call) {
                        let (outer, _) = self.in_front(call, self.owner(call), left - 1);
                        return (outer + prefix.trim_end_matches('/'), true);
                    }
                }
                Around::Named(name) => {
                    if let Some(found) = mounted(self.text(name), "") {
                        return found;
                    }
                }
            }
            next = *outer;
        }
        (String::new(), false)
    }

    // -- served routes -------------------------------------------------------

    /// The route `n` registers.
    fn served(&self, n: Node<'t>) -> Option<Served<'t>> {
        if n.kind() == "attribute_item" {
            return self.rust_attribute(n);
        }
        if !is_call(n.kind()) {
            return None;
        }
        let (name, given) = (self.called(n), args(n));
        let path = *given.first()?;
        // The owner of a call in a chain is all of the chain before it.
        let on = self.owner(n).filter(|o| o.len() <= MAX_NAME_CHARS).map(str::to_string);
        let route = |methods, below| Some(Served { path, methods, on: on.clone(), below });
        match self.lang {
            Lang::Rust => match name {
                "route" if given.len() == 2 => {
                    let (methods, handler) = self.method_router(given[1]);
                    let known = self.literal(path).is_some_and(|p| p.starts_with('/'));
                    (known || handler).then_some(())?;
                    route(list(methods), false)
                }
                "route_service" if given.len() == 2 => route(None, false),
                "nest_service" if given.len() == 2 => route(None, true),
                _ => None,
            },
            Lang::Python => {
                let listed = || {
                    let all = self.keyword(n, "methods").map(children).unwrap_or_default();
                    all.into_iter().filter_map(|m| method(&self.string(m)?)).collect::<Vec<_>>()
                };
                let decorates = n.parent().is_some_and(|p| p.kind() == "decorator");
                match name {
                    "route" | "api_route" | "websocket" if decorates && on.is_some() => {
                        let methods = listed();
                        let methods =
                            if methods.is_empty() && name != "websocket" { vec!["GET"] } else { methods };
                        route(list(methods), false)
                    }
                    m if decorates && on.is_some() && method(m).is_some() => {
                        // `mock.patch("module.name")` is no route.
                        self.literal(path).is_none_or(|p| p.is_empty() || p.starts_with('/')).then_some(())?;
                        route(method(m).map(str::to_string), false)
                    }
                    "Route" | "WebSocketRoute" | "add_api_route" | "add_url_rule" | "add_route"
                        if given.len() > 1 || self.keyword(n, "endpoint").is_some() =>
                    {
                        route(list(listed()), false)
                    }
                    _ => {
                        let m = name.strip_prefix("add_").and_then(method)?;
                        (given.len() > 1).then_some(())?;
                        route(Some(m.to_string()), false)
                    }
                }
            }
            Lang::JavaScript | Lang::TypeScript | Lang::Tsx => {
                let owner = on.as_deref()?;
                let lower = owner.to_ascii_lowercase();
                let known = self.routers.contains_key(owner)
                    || ["app", "router", "server", "fastify"].iter().any(|w| lower.ends_with(w));
                known.then_some(())?;
                if name == "route" && given.len() == 1 {
                    // `router.route("/x").get(h).post(h)`
                    let (mut methods, mut at) = (Vec::new(), n);
                    while let Some(member) = at.parent().filter(|p| p.kind() == "member_expression") {
                        methods.extend(
                            member.child_by_field_name("property").and_then(|p| method(self.text(p))),
                        );
                        let Some(call) = member.parent().filter(|c| is_call(c.kind())) else { break };
                        at = call;
                    }
                    return route(list(methods), false);
                }
                (given.len() > 1 && !given[1..].iter().all(|a| a.kind() == "object")).then_some(())?;
                match name {
                    "all" => route(None, false),
                    m => route(Some(method(m)?.to_string()), false),
                }
            }
            Lang::Go => match name {
                "HandleFunc" | "Handle" if given.len() == 2 => {
                    let chained =
                        n.parent().filter(|p| p.kind() == "selector_expression").and_then(|p| p.parent());
                    let methods =
                        chained.filter(|c| is_call(c.kind()) && self.called(*c) == "Methods").map(|c| {
                            args(c).into_iter().filter_map(|m| method(&self.string(m)?)).collect::<Vec<_>>()
                        });
                    route(methods.and_then(list), false)
                }
                m => {
                    let owner = on.as_deref()?;
                    let client =
                        matches!(owner, "http" | "resty") || owner.to_ascii_lowercase().ends_with("client");
                    (given.len() == 2 && !client).then_some(())?;
                    self.literal(path).filter(|p| p.starts_with('/'))?;
                    matches!(
                        given[1].kind(),
                        "identifier" | "selector_expression" | "func_literal" | "call_expression"
                    )
                    .then_some(())?;
                    route(Some(method(m)?.to_string()), false)
                }
            },
        }
    }

    /// The methods of `get(a).post(b)`, and whether it is such a chain. A loop:
    /// a chain may have any length.
    fn method_router(&self, n: Node<'t>) -> (Vec<&'static str>, bool) {
        let (mut methods, mut chain, mut at) = (Vec::new(), false, Some(n));
        while let Some(call) = at.filter(|c| is_call(c.kind())) {
            let name = self.called(call);
            let verb = method(name);
            chain |= name == "any" || verb.is_some();
            if let Some(m) = verb.filter(|m| !methods.contains(m)) {
                methods.push(m);
            }
            at = callee(call).and_then(|f| parts(f).0);
        }
        (methods, chain)
    }

    /// `#[get("/x")]`.
    fn rust_attribute(&self, n: Node<'t>) -> Option<Served<'t>> {
        let attribute = n.named_child(0)?;
        let name = attribute.named_child(0)?;
        let name = self.text(name).rsplit("::").next()?;
        let tokens = children(attribute).into_iter().find(|c| c.kind() == "token_tree")?;
        let path = tokens.named_child(0).filter(|p| is_string(p.kind()))?;
        self.string(path).filter(|p| p.starts_with('/'))?;
        Some(Served { path, methods: Some(method(name)?.to_string()), on: None, below: false })
    }

    fn serve(&mut self, n: Node<'t>, s: Served<'t>, in_test: bool) {
        let (front, known) = self.in_front(n, s.on.as_deref(), MAX_MOUNTS);
        let mut methods = s.methods;
        let mut path = self.literal(s.path);
        if self.lang == Lang::Go
            && let Some(p) = &path
        {
            // `GET example.com/x/`: a method, a host, and all below.
            let (verb, rest) = p.split_once(' ').unwrap_or(("", p));
            methods = methods.or_else(|| method(verb).map(str::to_string));
            let rest = &rest[rest.find('/').unwrap_or(0)..];
            let pattern = matches!(self.called(n), "HandleFunc" | "Handle");
            path =
                Some(if pattern && rest.ends_with('/') { format!("{rest}{{*}}") } else { rest.to_string() });
        }
        if s.below {
            path = path.map(|p| format!("{}/{{*}}", p.trim_end_matches('/')));
        }
        let key = match path.map(|p| served(&(front + &p))) {
            Some(Ok(key)) => key,
            Some(Err(Refused::TooLong)) => {
                self.out.truncated = true;
                return;
            }
            // Counted by an answer: calls of it look like calls of nothing.
            None | Some(Err(Refused::NotAPath)) => String::new(),
        };
        self.push("route", "provides", methods, key, (!known, false), s.path, in_test);
    }

    // -- used routes ---------------------------------------------------------

    /// The method of the request a path is an argument of, or that the call
    /// around it only looks at text.
    fn request(&self, path: Node<'t>) -> Option<Option<&'static str>> {
        let (mut at, mut calls) = (path, 0);
        for _ in 0..10 {
            let Some(p) = at.parent() else { break };
            if is_call(p.kind()) && p.child_by_field_name("arguments").is_some_and(|a| a.id() == at.id()) {
                let name = self.called(p);
                if TEXT_CALLS.contains(&name) {
                    return None;
                }
                let given = args(p);
                let spelled = |a: &Node<'t>| {
                    is_string(a.kind())
                        .then(|| self.string(*a))
                        .flatten()
                        .filter(|s| METHODS.contains(&s.as_str()))
                };
                if let Some(m) = given.iter().find_map(spelled) {
                    return Some(method(&m));
                }
                if name == "fetch" {
                    let options = given.get(1).filter(|o| o.kind() == "object");
                    return Some(match (given.len(), options) {
                        (1, _) => Some("GET"),
                        (_, Some(o)) => match self.property(*o, "method") {
                            Some(m) => self.literal(m).as_deref().and_then(method),
                            None if children(*o).iter().all(|c| c.kind() == "pair") => Some("GET"),
                            None => None,
                        },
                        _ => None,
                    });
                }
                if let Some(m) = method(name) {
                    return Some(Some(m));
                }
                calls += 1;
                if calls > 1 {
                    break;
                }
            } else if !matches!(
                p.kind(),
                "arguments"
                    | "argument_list"
                    | "reference_expression"
                    | "parenthesized_expression"
                    | "token_tree"
                    | "macro_invocation"
                    | "binary_expression"
                    | "binary_operator"
                    | "field_expression"
                    | "member_expression"
                    | "attribute"
                    | "try_expression"
            ) && !is_call(p.kind())
            {
                break;
            }
            at = p;
        }
        Some(None)
    }

    fn uses(&mut self, n: Node<'t>, in_test: bool) {
        let Some(text) = self.literal(n).filter(|t| t.contains('/')) else { return };
        let imported =
            n.parent().is_some_and(|p| p.kind().starts_with("import") || p.kind() == "export_statement");
        if imported {
            return;
        }
        match used(&text) {
            Ok(u) => {
                let Some(m) = self.request(n) else { return };
                let place = (u.partial, u.other_host);
                self.push("route", "uses", m.map(str::to_string), u.key, place, n, in_test);
            }
            Err(Refused::TooLong) => self.out.truncated = true,
            Err(Refused::NotAPath) => {}
        }
    }

    // -- environment names ---------------------------------------------------

    /// The name `n` reads or sets, never a value: neither the default a read
    /// falls back to nor what is set is looked at.
    fn environment(&self, n: Node<'t>) -> Option<(&'static str, String)> {
        let assigned = |n: Node<'t>| {
            let to = n.parent().filter(|p| matches!(p.kind(), "assignment" | "assignment_expression"));
            let left = to.and_then(|p| p.child_by_field_name("left"));
            if left.is_some_and(|l| l.id() == n.id()) { "provides" } else { "uses" }
        };
        let holder =
            |t: &str| matches!(t, "process.env" | "import.meta.env" | "Bun.env" | "os.environ" | "environ");
        match n.kind() {
            kind if is_call(kind) => {
                let name = self.called(n);
                let owner = self.owner(n).unwrap_or("");
                let std = owner == "env" || owner.ends_with("::env") || owner == "Deno.env";
                let role = match (self.lang, name) {
                    (Lang::Rust, "var" | "var_os") if std || owner.is_empty() => "uses",
                    (Lang::Rust, "set_var") if std || owner.is_empty() => "provides",
                    (Lang::Rust, "env") if !owner.is_empty() && args(n).len() == 2 => "provides",
                    // `Arg::new("home").env("NAME")`
                    (Lang::Rust, "env") if owner.contains("::") && args(n).len() == 1 => "uses",
                    (Lang::Python, "getenv") => "uses",
                    (Lang::Python, "get") if holder(owner) => "uses",
                    (Lang::Python, "setdefault") if holder(owner) => "provides",
                    (Lang::Python, "setenv") => "provides",
                    (Lang::Go, "Getenv" | "LookupEnv") => "uses",
                    (Lang::Go, "Setenv") => "provides",
                    (Lang::JavaScript | Lang::TypeScript | Lang::Tsx, "get") if std => "uses",
                    (Lang::JavaScript | Lang::TypeScript | Lang::Tsx, "set") if std => "provides",
                    _ => return None,
                };
                Some((role, self.literal(*args(n).first()?)?))
            }
            "macro_invocation" => {
                let name = self.text(n.child_by_field_name("macro")?).rsplit("::").next()?;
                matches!(name, "env" | "option_env").then_some(())?;
                let tokens = children(n).into_iter().find(|c| c.kind() == "token_tree")?;
                Some(("uses", self.string(tokens.named_child(0).filter(|c| is_string(c.kind()))?)?))
            }
            // `#[arg(long, env = "NAME")]`
            "attribute_item" => {
                let attribute = n.named_child(0)?;
                let tokens = children(attribute).into_iter().find(|c| c.kind() == "token_tree")?;
                let all = children(tokens);
                let at = all.iter().position(|c| c.kind() == "identifier" && self.text(*c) == "env")?;
                let name = all.get(at + 1).filter(|c| is_string(c.kind()))?;
                let between = self.src.get(all[at].end_byte()..name.start_byte())?;
                (between.trim() == "=").then_some(())?;
                Some(("uses", self.string(*name)?))
            }
            "member_expression" if holder(self.text(n.child_by_field_name("object")?)) => {
                let name = self.text(n.child_by_field_name("property")?);
                Some((assigned(n), name.to_string()))
            }
            "subscript" | "subscript_expression" => {
                let of = n.child_by_field_name("value").or_else(|| n.child_by_field_name("object"))?;
                holder(self.text(of)).then_some(())?;
                let name = n.child_by_field_name("subscript").or_else(|| n.child_by_field_name("index"))?;
                Some((assigned(n), self.literal(name)?))
            }
            _ => None,
        }
    }

    fn name(&mut self, role: &'static str, name: &str, at: Node<'t>, in_test: bool) {
        let ok = name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_');
        // A secret written where a name belongs is not a name.
        if !ok || (!name.contains('_') && super::paths::looks_like_a_key(name)) {
            return;
        }
        if name.len() > MAX_NAME_CHARS {
            self.out.truncated = true;
            return;
        }
        self.push("env", role, None, name.to_string(), (false, false), at, in_test);
    }

    // -- the walk ------------------------------------------------------------

    /// `joined`: `n` is part of a path already read whole.
    fn walk(&mut self, n: Node<'t>, in_test: bool, joined: bool, depth: usize) {
        if depth > MAX_WALK_DEPTH || self.taken.contains(&n.id()) {
            self.out.truncated |= depth > MAX_WALK_DEPTH;
            return;
        }
        if self.out.truncated && self.out.rows.len() >= MAX_ROWS {
            return;
        }
        let mut joined = joined || self.values.contains(&n.id());
        let in_test = in_test || (self.lang == Lang::Rust && rust_test_item(n, self.src));
        if let Some(s) = self.routes.remove(&n.id()) {
            self.serve(n, s, in_test);
        }
        if let Some((role, name)) = self.environment(n) {
            self.name(role, &name, n, in_test);
        }
        match n.kind() {
            // `const { NAME } = process.env`
            "variable_declarator"
                if n.child_by_field_name("value")
                    .is_some_and(|v| matches!(self.text(v), "process.env" | "import.meta.env")) =>
            {
                for c in n.child_by_field_name("name").map(children).unwrap_or_default() {
                    let name = match c.kind() {
                        "shorthand_property_identifier_pattern" => Some(c),
                        "pair_pattern" => c.child_by_field_name("key"),
                        "object_assignment_pattern" => c.child_by_field_name("left"),
                        _ => None,
                    };
                    if let Some(name) = name {
                        self.name("uses", self.text(name), name, in_test);
                    }
                }
            }
            kind if is_string(kind) => {
                if !joined {
                    self.uses(n, in_test);
                }
            }
            // What is joined may still read an environment name.
            "binary_expression" | "binary_operator"
                if !joined && self.literal(n).is_some_and(|t| t.contains('/')) =>
            {
                self.uses(n, in_test);
                joined = true;
            }
            _ => {}
        }
        for c in children(n) {
            self.walk(c, in_test, joined, depth + 1);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        kind: &'static str,
        role: &'static str,
        method: Option<String>,
        key: String,
        (partial, other_host): (bool, bool),
        at: Node<'t>,
        in_test: bool,
    ) {
        let pos = at.start_byte();
        let within =
            self.spans.iter().filter(|s| s.start <= pos && pos < s.end).min_by_key(|s| s.end - s.start);
        let row = ContractRow {
            kind,
            role,
            method,
            key,
            partial,
            other_host,
            symbol_name: within.map(|s| s.qualified_name.clone()),
            line_no: at.start_position().row as i64 + 1,
            in_test,
        };
        if self.seen.contains(&row) {
            return;
        }
        if self.out.rows.len() >= MAX_ROWS {
            self.out.truncated = true;
            return;
        }
        self.seen.insert(row.clone());
        self.out.rows.push(row);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::families::code::lang::parse_with_calls;

    fn rows(lang: Lang, rel: &str, src: &str) -> FileContracts {
        parse_with_calls(lang, rel, src).unwrap().2
    }

    /// `role method key`, with `~` before a partial key.
    fn routes(lang: Lang, rel: &str, src: &str) -> Vec<String> {
        shown(&rows(lang, rel, src), "route")
    }

    fn shown(f: &FileContracts, kind: &str) -> Vec<String> {
        let line = |r: &ContractRow| {
            let method = r.method.as_deref().unwrap_or("-");
            format!("{} {method} {}{}", r.role, if r.partial { "~" } else { "" }, r.key)
        };
        f.rows.iter().filter(|r| r.kind == kind).map(line).collect()
    }

    #[test]
    fn rust_routes() {
        let src = r##"
const LOGIN: &str = "/login";
fn app() -> Router {
    Router::new().nest("/api", tasks()).route(LOGIN, get(page).post(submit)).route(other::PATH, get(x))
        .nest_service("/static", files()).nest("/v2", Router::new().route("/ping", any(h)))
}
fn tasks() -> Router { Router::new().route("/tasks/{id}", axum::routing::get(one)) }
#[get("/rocket/<id>")]
fn rocket() {}
async fn call(c: &Client, base: &str, id: &str) {
    c.post(format!("{base}/api/tasks/{id}?x=1")).send().await;
    let url = base.to_string() + "/api/tasks/" + id + "/close";
    if path.starts_with("/api/") {}
    let p = "/usr/bin/env";
}
#[cfg(test)]
mod tests { fn t() { get("/api/tasks/1"); } }
"##;
        let f = rows(Lang::Rust, "src/app.rs", src);
        assert_eq!(
            shown(&f, "route"),
            [
                "provides - ~/static/{*}",
                "provides GET ~",
                "provides GET,POST ~/login",
                "provides - /v2/ping",
                "provides GET /api/tasks/{}",
                "provides GET ~/rocket/{}",
                "uses POST ~/api/tasks/{}",
                "uses - ~/api/tasks/{}/close",
                "uses GET /api/tasks/1",
            ]
        );
        assert!(!f.truncated);
        assert_eq!(f.rows.iter().filter(|r| r.in_test).count(), 1);
        assert_eq!(f.rows[4].symbol_name.as_deref(), Some("app.tasks"));
    }

    #[test]
    fn python_routes() {
        let src = r#"
app = FastAPI()
api = APIRouter(prefix="/tasks")
app.include_router(api, prefix="/api")
loose = APIRouter()
bp = Blueprint("bp", __name__, url_prefix="/shop")

@app.get("/healthz")
def health(): ...

@api.post("/{task_id}")
def one(task_id): ...

@api.get("")
def all(): ...

@loose.delete("/x")
def x(): ...

@bp.route("/cart", methods=["GET", "POST"])
def cart(): ...

@mock.patch("os.path")
def patched(): ...

routes = [Mount("/inner", routes=[Route("/y", y, methods=["PUT"])])]

def call(base, i):
    requests.get(f"{base}/api/tasks/{i}", timeout=3)
    requests.request("DELETE", "%s/api/tasks/%s" % (base, i))
    client.post("/api/tasks/{}".format(i))
"#;
        assert_eq!(
            routes(Lang::Python, "app/main.py", src),
            [
                "provides GET /healthz",
                "provides POST /api/tasks/{}",
                "provides GET /api/tasks",
                "provides DELETE ~/x",
                "provides GET,POST ~/shop/cart",
                "provides PUT /inner/y",
                "uses GET ~/api/tasks/{}",
                "uses DELETE ~/api/tasks/{}",
                "uses POST /api/tasks/{}",
            ]
        );
    }

    #[test]
    fn web_routes() {
        let src = r#"
import x from "/lib/x";
const app = express();
const router = express.Router();
app.use("/api", router);
app.get("/healthz", (req, res) => res.send("ok"));
router.post("/tasks/:id", handler);
router.route("/notes").get(list).put(save);
async function load(id: string) {
  await fetch(`${BASE}/api/tasks/${id}`, { method: "POST", body });
  await fetch("/api/notes");
  await fetch(BASE + "/api/tasks/" + id, options);
  await api.get("/api/notes", { params });
}
"#;
        for lang in [Lang::TypeScript, Lang::Tsx] {
            assert_eq!(
                routes(lang, "src/server.ts", src),
                [
                    "provides GET /healthz",
                    "provides POST /api/tasks/{}",
                    "provides GET,PUT /api/notes",
                    "uses POST ~/api/tasks/{}",
                    "uses GET /api/notes",
                    "uses - ~/api/tasks/{}",
                    "uses GET /api/notes",
                ]
            );
        }
    }

    #[test]
    fn go_routes() {
        let src = r#"package main

const health = "/healthz"

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/tasks/{id}", one)
	mux.HandleFunc(health, ok)
	http.Handle("/static/", files)
	r.HandleFunc("/m", m).Methods("GET", "PUT")
	r.Route("/v1", func(r chi.Router) { r.Get("/tasks", list) })
	g := gin.New()
	v2 := g.Group("/v2")
	v2.POST("/tasks/:id", save)
	http.Post(base+"/api/tasks/"+id, "application/json", nil)
	http.Get(fmt.Sprintf("%s/api/tasks/%d", base, id))
	http.NewRequest("DELETE", "http://localhost:80/v1/tasks", nil)
}
"#;
        assert_eq!(
            routes(Lang::Go, "cmd/main.go", src),
            [
                "provides POST /api/tasks/{}",
                "provides - /healthz",
                "provides - ~/static/{*}",
                "provides GET,PUT ~/m",
                "provides GET /v1/tasks",
                "provides POST /v2/tasks/{}",
                "uses POST ~/api/tasks/{}",
                "uses GET ~/api/tasks/{}",
                "uses DELETE /v1/tasks",
            ]
        );
    }

    #[test]
    fn environment_names_and_never_values() {
        let cases: [(Lang, &str, &str, &[&str]); 4] = [
            (
                Lang::Rust,
                "src/a.rs",
                r#"
const KEY: &str = "APP_KEY";
#[derive(Args)]
struct A { #[arg(long, env = "APP_HOME")] home: String }
fn f() {
    std::env::var("APP_PORT").unwrap_or("MARKER".into());
    env::var(KEY);
    Command::new("x").env("APP_MODE", "MARKER");
    let v = env!("CARGO_PKG_VERSION");
}
"#,
                &[
                    "uses APP_HOME",
                    "uses APP_PORT",
                    "uses APP_KEY",
                    "provides APP_MODE",
                    "uses CARGO_PKG_VERSION",
                ],
            ),
            (
                Lang::Python,
                "a.py",
                "a = os.getenv('APP_PORT', 'MARKER')\nb = os.environ['APP_KEY']\nos.environ['APP_MODE'] = 'MARKER'\nos.environ.get('APP_HOME', 'MARKER')\n",
                &["uses APP_PORT", "uses APP_KEY", "provides APP_MODE", "uses APP_HOME"],
            ),
            (
                Lang::TypeScript,
                "a.ts",
                "const a = process.env.APP_PORT ?? 'MARKER';\nprocess.env['APP_MODE'] = 'MARKER';\nconst { APP_KEY, APP_HOME = 'MARKER' } = process.env;\n",
                &["uses APP_PORT", "provides APP_MODE", "uses APP_KEY", "uses APP_HOME"],
            ),
            (
                Lang::Go,
                "a.go",
                "package a\nfunc f() { os.Getenv(\"APP_PORT\"); os.Setenv(\"APP_MODE\", \"MARKER\"); os.Getenv(\"abcdefghij0123456789AB\") }\n",
                &["uses APP_PORT", "provides APP_MODE"],
            ),
        ];
        for (lang, rel, src, want) in cases {
            let f = rows(lang, rel, src);
            let got: Vec<String> =
                f.rows.iter().filter(|r| r.kind == "env").map(|r| format!("{} {}", r.role, r.key)).collect();
            assert_eq!(got, want, "{rel}");
            assert!(!format!("{:?}", f.rows).contains("MARKER"), "{:?}", f.rows);
        }
    }

    /// Values that look like paths, wherever the four languages write one.
    #[test]
    fn a_value_is_never_a_route() {
        let cases: [(Lang, &str); 4] = [
            (
                Lang::Rust,
                r#"
const FALLBACK: &str = "/vault/MARKER";
#[derive(Args)]
struct A { #[arg(long, env = "APP_A", default_value = "/vault/MARKER")] home: String }
fn f() {
    env::var("APP_B").unwrap_or("https://h.example/a/MARKER".into());
    std::env::var("APP_C").ok().map(|v| v.trim().to_string()).unwrap_or_else(|| "/vault/MARKER".to_string());
    env::var("APP_D").map_or("/vault/MARKER", |v| v);
    env::var("APP_E").unwrap_or(FALLBACK.into());
    option_env!("APP_F").unwrap_or("/vault/MARKER");
    Command::new("x").env("APP_G", "/vault/MARKER").envs([("APP_X", "/vault/MARKER")]);
    env::set_var("APP_H", "/vault/MARKER");
    let v = match env::var("APP_I") { Ok(v) => v, Err(_) => "/vault/MARKER".into() };
    let v = if let Ok(v) = env::var("APP_J") { v } else { String::from("/vault/MARKER") };
    if env::var("APP_K").unwrap() == "/vault/MARKER" {}
    println!("{}", env::var("APP_X").unwrap_or("/vault/MARKER".into()));
    Arg::new("m").env("APP_M").default_value("/vault/MARKER");
    Arg::new("n").default_value("/vault/MARKER").env("APP_N");
    let Ok(v) = env::var("APP_O") else { return "/vault/MARKER".into() };
    let v = if env::var("APP_P").is_ok() { "/vault/".to_string() + "MARKER" } else { return "/vault/MARKER".into() };
    let base = env::var("APP_L").ok();
    let base = base.unwrap_or("/vault/MARKER".into());
    get(format!("{base}/api/kept"));
    get(FALLBACK.to_string() + "/api/also");
}
"#,
            ),
            (
                Lang::Python,
                r#"
FALLBACK = "/vault/MARKER"
a = os.getenv('APP_A', 'https://h.example/a/MARKER')
os.environ['APP_B'] = '/vault/MARKER'
b = os.environ.get('APP_C', FALLBACK)
c = os.environ.get('APP_D') or '/vault/MARKER'
os.environ.setdefault('APP_E', '/vault/MARKER')
monkeypatch.setenv('APP_F', '/vault/MARKER')
d = os.getenv('APP_G')
if not d:
    d = '/vault/MARKER'
e = '/vault/MARKER' if os.getenv('APP_H') is None else 'x'
f = os.getenv('APP_I') == '/vault/MARKER'
run(cmd, env={**os.environ, 'APP_X': '/vault/MARKER'})
os.environ.update({'APP_X': '/vault/MARKER'})
g = env.str('APP_X', default='/vault/MARKER')
h = click.option('--h', envvar='APP_X', default='/vault/MARKER')
i = typer.Option('/vault/MARKER', envvar='APP_X')
j = Field(default='/vault/MARKER', env='APP_X')
k = Field('/vault/MARKER', env='APP_X')
client.run('image', environment={'APP_X': '/vault/MARKER'})
environment['APP_X'] = '/vault/MARKER'
l = (m := os.getenv('APP_L')) or '/vault/MARKER'
if (q := os.getenv('APP_Q')) is None:
    q = '/vault/MARKER'
n = os.environ['APP_M'] if 'APP_M' in os.environ else '/vault/' 'MARKER'
def o():
    if not os.getenv('APP_N'):
        return '/vault/MARKER'
requests.get(f"{os.getenv('APP_J', 'https://h.example/a/MARKER')}/api/kept")
requests.get(os.getenv('APP_K', '/vault/MARKER') + '/api/also')
"#,
            ),
            (
                Lang::TypeScript,
                r#"
const FALLBACK = '/vault/MARKER';
const a = process.env.APP_A ?? 'https://x.example/a/MARKER';
const b = (process.env.APP_B as string) || cond || '/vault/MARKER';
process.env['APP_C'] = '/vault/MARKER';
process.env.APP_D ??= FALLBACK;
const { APP_E = '/vault/MARKER' } = process.env;
const c = process.env.APP_F ? process.env.APP_F : '/vault/MARKER';
const d = process.env.APP_G !== '/vault/MARKER';
spawn('x', { env: { ...process.env, APP_X: '/vault/MARKER' } });
Object.assign(process.env, { APP_X: '/vault/MARKER' });
let e = import.meta.env.APP_H;
if (!e) e = '/vault/MARKER';
const f = getEnv('APP_X', '/vault/MARKER');
Deno.env.set('APP_I', '/vault/MARKER');
const g = new Container({ environment: { APP_X: '/vault/MARKER' } });
const h = convict({ hook: { format: String, default: '/vault/MARKER', env: 'APP_X' } });
const i = z.string().default('/vault/MARKER');
const j = new Option('--j').env('APP_X').default('/vault/MARKER');
let k; const l = (k = process.env.APP_L) || '/vault/MARKER';
function m() { if (!process.env.APP_M) { return '/vault/MARKER'; } }
const n = String(process.env.APP_N) || '/vault/MARKER';
axios.get(`${process.env.APP_J ?? 'https://x.example/a/MARKER'}/api/kept`);
axios.get((process.env.APP_K || '/vault/MARKER') + '/api/also');
"#,
            ),
            (
                Lang::Go,
                r#"package a

const fallback = "/vault/MARKER"

func f() {
	os.Setenv("APP_A", "/vault/MARKER")
	a := os.Getenv("APP_B")
	if a == "" {
		a = "https://h.example/a/MARKER"
	}
	b, ok := os.LookupEnv("APP_C")
	if !ok {
		b = fallback
	}
	c := cmp.Or(os.Getenv("APP_D"), "/vault/MARKER")
	d := envOr("APP_X", "/vault/MARKER")
	if os.Getenv("APP_E") == "/vault/MARKER" {
	}
	e := &cli.StringFlag{Name: "e", Value: "/vault/MARKER", EnvVars: []string{"APP_X"}}
	viper.SetDefault("APP_X", "/vault/MARKER")
	g := task{Environment: map[string]string{"APP_X": "/vault/MARKER"}}
	if h := os.Getenv("APP_G"); h == "" {
		return "/vault/MARKER"
	}
	http.Get(a + "/api/kept")
	http.Get(os.Getenv("APP_F") + "/api/also")
}
"#,
            ),
        ];
        for (lang, src) in cases {
            let f = rows(lang, "src/a", src);
            // The paths joined to a read are still there.
            assert_eq!(shown(&f, "route"), ["uses GET ~/api/kept", "uses GET ~/api/also"], "{lang:?}");
            assert!(!format!("{:?}", f.rows).contains("MARKER"), "{:?}", f.rows);
            // So is every name, those inside a joined path included.
            for name in src.split("APP_").skip(1).filter_map(|t| t.chars().next()).filter(|c| *c != 'X') {
                let name = format!("APP_{name}");
                assert!(f.rows.iter().any(|r| r.kind == "env" && r.key == name), "{lang:?} {name}");
            }
        }
    }

    /// A chain of any length does not end the stack, and the hub with it.
    #[test]
    fn a_long_chain_is_read() {
        let chain = format!("fn f() {{ Router::new().route(\"/x\", get(a){}) }}\n", ".b()".repeat(30_000));
        let read = move || {
            let f = rows(Lang::Rust, "src/a.rs", &chain);
            assert_eq!(shown(&f, "route"), ["provides GET ~/x"]);
            assert!(f.truncated);
        };
        std::thread::Builder::new().stack_size(2 << 20).spawn(read).unwrap().join().unwrap();
    }

    /// What is around a route is looked up once, not climbed to from each.
    #[test]
    fn each_route_of_a_long_router_has_its_prefix() {
        let routes: String = (0..240).map(|i| format!(".route(\"/r{i}\", get(a))")).collect();
        let src = format!(
            "fn app() -> Router {{ Router::new().nest(\"/api\", inner()) }}\nfn inner() -> Router {{ Router::new(){routes} }}\n"
        );
        let f = rows(Lang::Rust, "src/a.rs", &src);
        let served = shown(&f, "route");
        assert_eq!((served.len(), f.truncated), (240, false));
        assert!(served.iter().all(|r| r.starts_with("provides GET /api/r")), "{served:?}");
    }

    #[test]
    fn what_is_cut_is_said() {
        let many: String = (0..MAX_ROWS + 5).map(|i| format!("a = '/api/n{i}'\n")).collect();
        let f = rows(Lang::Python, "a.py", &many);
        assert_eq!((f.rows.len(), f.truncated), (MAX_ROWS, true));
        let long = format!("a = '/api/{}'\n", "word-".repeat(60));
        let f = rows(Lang::Python, "a.py", &long);
        assert_eq!((f.rows.len(), f.truncated), (0, true));
        let name = format!("os.getenv('{}')\n", "LONG_".repeat(40));
        assert!(rows(Lang::Python, "a.py", &name).truncated);
    }
}
