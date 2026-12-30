//! Where a `Caller` is built or changed (task #2790). Its fields decide what
//! the hub lets it do: `kind` is the authority, `label` whose work it is,
//! `profile` and `enforce_profile` which tools it sees, `transport` what the
//! policy asks of it. `org_guard` holds its organization and `principal_guard`
//! its verified principal; this test holds the rest, in the non-test code of
//! **every workspace crate** (it walks `crates/*/src` as they do and reads
//! only source). Every list is an exact, two-way count, so a new site fails
//! and so does a stale entry:
//!
//! - a `Caller { .. }` literal appears only in the HTTP resolver's
//!   `caller_for` ([`LITERALS`]), whose two copy the resolved credential's
//!   label and kind and never take them from anything else;
//! - every other caller comes from a named constructor in
//!   `ua-core/src/identity.rs`, called only where [`CONSTRUCTORS`] says. A
//!   constructor missing from that table fails, called or not;
//! - nothing assigns or mutably borrows one of those fields. The scan cannot
//!   see types, so the few assignments to other types' fields of the same
//!   name are counted in [`OTHER_FIELDS`];
//! - an `AuthIdentity`, whose kind `caller_for` copies, is built outside the
//!   resolver only at [`IDENTITIES`], each with its exact kind;
//! - `Caller` is not renamed, reached as `<Caller>::` or implemented for
//!   elsewhere, and it never gains `Deserialize`, so no input can become one.
//!
//! What it cannot see is code a macro writes. Private fields would close that;
//! they wait until test code builds its callers through constructors too.

use crate::support;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::LazyLock;

use regex::Regex;
use support::{close_brace, line_of, sources, without_tests};

/// Where `Caller` and its constructors live.
const HOME: &str = "ua-core/src/identity.rs";

/// Where a credential becomes an `AuthIdentity`, and that a `Caller`.
const RESOLVER: &str = "ua-server/src/auth.rs";

/// The files that may hold a `Caller { .. }` literal: `(path suffix, count)`.
const LITERALS: &[(&str, usize)] = &[(RESOLVER, 2)];

/// The fields every resolver literal must copy from the credential, exactly.
const LITERAL_FIELDS: &[(&str, &str)] = &[("label", "id.label.clone()"), ("kind", "id.kind")];

/// Every constructor of `Caller` and the only non-test calls to it.
const CONSTRUCTORS: &[(&str, &[(&str, usize)])] = &[
    // Unauthenticated: the stdio server and an unconfirmed CLI call.
    ("local", &[("ua-cli/src/main.rs", 1), ("ua-server/src/mcp.rs", 1)]),
    // The hub itself. Only tests act as it; a job has its own label.
    ("system", &[]),
    ("system_for", &[]),
    ("system_job", &[("ua-tools/src/families/github/mod.rs", 1), ("ua-tools/src/families/steering.rs", 1)]),
    // An agent no credential signed in: an unattended routine, a benchmark.
    ("unattended_run", &[("ua-memory/src/bench.rs", 1), ("ua-tools/src/families/routines.rs", 1)]),
    // The two that make a human without a credential.
    ("attended_run", &[("ua-tools/src/families/routines.rs", 1)]),
    ("confirmed_hub_owner", &[("ua-cli/src/main.rs", 1)]),
    // Another tool surface: the GitHub job's, and the policy overlay's
    // narrowing of a signed-in caller.
    ("with_profile", &[("ua-tools/src/families/github/mod.rs", 1), ("ua-tools/src/registry.rs", 1)]),
];

/// The one constructor written as a method, `caller.with_profile(..)`.
const METHOD: &str = "with_profile";

/// The guarded fields. `org_id`, `principal_*` and `oauth` have guards of
/// their own; `session_key` grants nothing.
const FIELDS: &str = "kind|label|profile|enforce_profile|transport";

/// Assignments to a field of the same name on another type: `(path suffix,
/// receiver and field, count)`.
const OTHER_FIELDS: &[(&str, &str, usize)] = &[
    // The latest label a cost rollup saw.
    ("ua-cost/src/rollup.rs", "self.label", 1),
    // `AuthIdentity::transport`, the connection the request arrived on.
    (RESOLVER, "identity.transport", 1),
];

/// Receivers that are `tracing` span keys (`otel.kind = ..`), not values.
const SPAN_KEYS: &[&str] = &["otel", "ua"];

/// `AuthIdentity::in_default` calls outside the resolver: `(path suffix, kind
/// argument, count)`. No other file may hold an `AuthIdentity { .. }` literal.
const IDENTITIES: &[(&str, &str, usize)] = &[
    // An unverified event stream's re-check, under the kind it came in with.
    ("ua-server/src/events.rs", "self.kind", 1),
    ("ua-server/src/mcp.rs", "ua_core::ActorKind::Anonymous", 2),
    // A Slack user mapped to a hub owner, checked at admission.
    ("ua-server/src/slack_api.rs", "ActorKind::Human", 1),
];

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).unwrap()
}

static LITERAL: LazyLock<Regex> = LazyLock::new(|| re(r"\bCaller\s*\{"));
static IDENTITY: LazyLock<Regex> = LazyLock::new(|| re(r"\bAuthIdentity\s*\{"));
static IN_DEFAULT: LazyLock<Regex> = LazyLock::new(|| re(r"\bAuthIdentity\s*::\s*in_default\b"));
static CONSTRUCTOR: LazyLock<Regex> = LazyLock::new(|| {
    let names: Vec<&str> = CONSTRUCTORS.iter().map(|(n, _)| *n).collect();
    re(&format!(r"(?:\bCaller\s*::\s*({})|\.\s*({METHOD}))\b", names.join("|")))
});
/// The receiver path (`a.b`), then the field. An unnamed receiver, such as a
/// call's result, leaves the path empty.
static ASSIGN: LazyLock<Regex> =
    LazyLock::new(|| re(&format!(r"((?:\w+\s*\.\s*)*\w+)?\s*\.\s*({FIELDS})\s*=[^=>]")));
static BORROW: LazyLock<Regex> =
    LazyLock::new(|| re(&format!(r"&\s*mut\s+(?:\w+\s*\.\s*)+({FIELDS})\b\s*[^\s.(\w]")));
/// Ways to reach `Caller` that the patterns above would miss.
static INDIRECT: LazyLock<Vec<(Regex, &str)>> = LazyLock::new(|| {
    vec![
        (re(r"\bCaller\s+as\s"), "renames Caller"),
        (re(r"\btype\s+\w+\s*=\s*(?:\w+\s*::\s*)*Caller\s*;"), "renames Caller"),
        (re(r"<\s*(?:\w+\s*::\s*)*Caller\s*>\s*::"), "reaches Caller through a qualified path"),
        (re(r"\bimpl\b[^{};()]*\bCaller\s*(?:where[^{};]*)?\{"), "implements for Caller"),
    ]
});

fn squash(v: &str) -> String {
    v.split_whitespace().collect()
}

/// The top-level, comma-separated parts of `body`.
fn parts(body: &str) -> Vec<&str> {
    let (mut depth, mut start, mut out) = (0i32, 0, Vec::new());
    for (i, c) in body.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                out.push(body[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(body[start..].trim());
    out
}

/// The value of field `name` in a literal's body; the shorthand reads as the
/// name itself.
fn field(body: &str, name: &str) -> Option<String> {
    parts(body).into_iter().find_map(|p| match p.split_once(':') {
        Some((n, v)) if n.trim() == name => Some(squash(v)),
        None if p == name => Some(name.to_string()),
        _ => None,
    })
}

/// The arguments of the call whose name ends at `at`, or `None` when it is
/// not called there (a function value).
fn call_args(m: &str, at: usize) -> Option<Vec<&str>> {
    let rest = &m[at..];
    let open = rest.len() - rest.trim_start().len();
    if !rest[open..].starts_with('(') {
        return None;
    }
    let mut depth = 0i32;
    for (i, c) in rest[open..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            return Some(parts(&rest[open + 1..open + i]));
        }
    }
    None
}

/// Whether the `Type {` at `at` opens a definition or a function body rather
/// than a literal.
fn is_definition(m: &str, at: usize) -> bool {
    let before = m[..at].trim_end_matches(|c: char| c.is_alphanumeric() || c == '_' || c == ':').trim_end();
    ["struct", "impl", "enum", "->", "for"].iter().any(|k| before.ends_with(k))
}

/// The constructors `Caller` has: every `fn` of its `impl` that returns
/// `Self`.
fn constructors_of(home: &str) -> Vec<String> {
    let m = without_tests(home);
    let open = m.find("impl Caller {").expect("identity.rs has no `impl Caller`") + "impl Caller ".len();
    re(r"\bfn\s+(\w+)[^{;]*->\s*(?:Self|Caller)\s*(?:where[^{;]*)?\{")
        .captures_iter(&m[open..close_brace(&m, open)])
        .map(|c| c[1].to_string())
        .collect()
}

type Counts = BTreeMap<(String, String), usize>;

/// What the scan found: violations with no allowance, and the counted sites
/// as `(path suffix or path, what)`.
fn scan(files: &[(PathBuf, String)]) -> (Vec<String>, Counts) {
    let mut out = Vec::new();
    let mut counts = Counts::new();
    for (path, src) in files {
        let unix = path.to_string_lossy().replace('\\', "/");
        let file = unix.rsplit_once("crates/").map_or(unix.as_str(), |(_, f)| f).to_string();
        if file == HOME {
            continue;
        }
        // A test module for one platform is test code too.
        let m = without_tests(&src.replace("#[cfg(all(test, unix))]", "#[cfg(test)]"));
        let mut say = |at: usize, what: String| out.push(format!("{file}:{}: {what}", line_of(&m, at)));
        let mut count = |what: String| *counts.entry((file.clone(), what)).or_default() += 1;

        for at in LITERAL.find_iter(&m).map(|f| f.start()).filter(|&at| !is_definition(&m, at)) {
            let open = at + m[at..].find('{').unwrap();
            let body = &m[open + 1..close_brace(&m, open) - 1];
            for (name, want) in LITERAL_FIELDS {
                let got = field(body, name).unwrap_or_default();
                if got != *want {
                    say(at, format!("Caller literal sets {name} to `{got}`, not `{want}`"));
                }
            }
            count("a Caller literal".into());
        }
        for c in CONSTRUCTOR.captures_iter(&m) {
            count(format!("Caller::{}", c.get(1).map_or(METHOD, |n| n.as_str())));
        }
        for c in ASSIGN.captures_iter(&m) {
            let receiver = c.get(1).map_or(String::new(), |r| squash(r.as_str()));
            if SPAN_KEYS.contains(&receiver.split('.').next().unwrap_or_default()) {
                continue;
            }
            count(format!("an assignment to {receiver}.{}", &c[2]));
        }
        for f in BORROW.find_iter(&m) {
            say(f.start(), format!("mutably borrows a guarded field: `{}`", squash(f.as_str())));
        }
        for (pattern, what) in INDIRECT.iter() {
            for f in pattern.find_iter(&m) {
                say(f.start(), (*what).to_string());
            }
        }
        if file != RESOLVER {
            for f in IDENTITY.find_iter(&m).filter(|f| !is_definition(&m, f.start())) {
                say(f.start(), "builds an AuthIdentity literal outside the resolver".into());
            }
            for f in IN_DEFAULT.find_iter(&m) {
                match call_args(&m, f.end()).and_then(|a| a.get(1).map(|k| squash(k))) {
                    Some(kind) => count(format!("an AuthIdentity of kind {kind}")),
                    None => say(f.start(), "uses AuthIdentity::in_default as a value".into()),
                }
            }
        }
    }
    (out, counts)
}

/// Every allowed site, in [`scan`]'s own words.
fn allowed() -> Counts {
    let mut want = Counts::new();
    let mut add = |file: &str, what: String, n: usize| want.insert((file.to_string(), what), n);
    for (file, n) in LITERALS {
        add(file, "a Caller literal".into(), *n);
    }
    for (name, sites) in CONSTRUCTORS {
        for (file, n) in *sites {
            add(file, format!("Caller::{name}"), *n);
        }
    }
    for (file, path, n) in OTHER_FIELDS {
        add(file, format!("an assignment to {path}"), *n);
    }
    for (file, kind, n) in IDENTITIES {
        add(file, format!("an AuthIdentity of kind {kind}"), *n);
    }
    want
}

/// Violations in `files`, including a count that is not exactly the allowed
/// one. An allowed site in a file not scanned is missing, so a fragment is
/// judged only on what it holds (`whole` false).
fn findings(files: &[(PathBuf, String)], whole: bool) -> Vec<String> {
    let (mut out, mut got) = scan(files);
    let want = allowed();
    if whole {
        for key in want.keys() {
            got.entry(key.clone()).or_default();
        }
    }
    for ((file, what), n) in got {
        let max = want.get(&(file.clone(), what.clone())).copied().unwrap_or(0);
        if n > max || (whole && n < max) {
            out.push(format!("{file}: {what}: {n} site(s), {max} allowed (tests/it/caller_guard.rs)"));
        }
    }
    out
}

#[test]
fn a_caller_is_built_and_changed_only_where_listed() {
    let files = sources();
    assert!(files.len() > 100, "found only {} source files", files.len());
    let found = findings(&files, true);
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn every_constructor_is_listed() {
    let files = sources();
    let home = files.iter().find(|(p, _)| p.to_string_lossy().replace('\\', "/").ends_with(HOME)).unwrap();
    let listed: Vec<&str> = CONSTRUCTORS.iter().map(|(n, _)| *n).collect();
    assert_eq!(constructors_of(&home.1), listed, "list every constructor of Caller, in source order");
    // A new one is seen however it is written.
    let with = |f: &str| constructors_of(&format!("impl Caller {{ {f} }}"));
    assert_eq!(with("pub const fn admin(l: &str) -> Self { x }"), ["admin"]);
    assert_eq!(with("fn admin<T>(l: T) -> Caller where T: Into<String> { x }"), ["admin"]);
    assert!(with("pub fn is_oauth(&self) -> bool { x }").is_empty());
}

/// The traits `Caller` derives, as written above the struct.
fn derives_of(home: &str) -> Vec<String> {
    let m = without_tests(home);
    let before = &m[..m.find("pub struct Caller {").expect("identity.rs has no `struct Caller`")];
    let attrs = &before[before.rfind(['}', ';']).map_or(0, |n| n + 1)..];
    re(r"#\[\s*derive\(([^)]*)\)")
        .captures_iter(attrs)
        .flat_map(|c| c[1].split(',').map(|t| t.trim().to_string()).collect::<Vec<_>>())
        .collect()
}

/// No input can become a caller: the type is not `Deserialize`, by derive or
/// by hand, and has no `Default` or `From` that would build one unseen.
#[test]
fn a_caller_is_never_deserialized() {
    let files = sources();
    let home = files.iter().find(|(p, _)| p.to_string_lossy().replace('\\', "/").ends_with(HOME)).unwrap();
    assert_eq!(derives_of(&home.1), ["Debug", "Clone", "Serialize"]);
    let hand = re(r"\bimpl\b[^{};()]*\bfor\s+Caller\b");
    assert!(!hand.is_match(&without_tests(&home.1)), "a trait implemented for Caller by hand");
    // Both ways to add it are seen.
    let src = "struct A;\n#[derive(Debug)]\n#[derive(Clone, Deserialize)]\npub struct Caller { }";
    assert_eq!(derives_of(src), ["Debug", "Clone", "Deserialize"]);
    assert!(hand.is_match("impl<'de> Deserialize<'de> for Caller { }"));
}

/// Findings of one snippet of function body at `path`.
fn at(path: &str, body: &str) -> Vec<String> {
    findings(&[(PathBuf::from(format!("crates/{path}")), format!("fn f() {{ {body} }}"))], false)
}

const TOOL: &str = "ua-tools/src/families/org.rs";

#[test]
fn a_new_literal_is_caught() {
    let lit = "let c = Caller { label: id.label.clone(), kind: id.kind, profile };";
    for body in [
        lit,
        "let c = ua_core::Caller { label: x, kind: ActorKind::Human, profile };",
        "let c = Caller { kind: ActorKind::Human, ..ctx.caller.clone() };",
        "g(Caller\n{ label, ..c })",
    ] {
        assert!(
            at(TOOL, body).iter().any(|f| f.contains("a Caller literal: 1 site(s), 0 allowed")),
            "{body}"
        );
    }
    // The resolver's two, no third, and only with the credential's own values.
    assert!(at(RESOLVER, &lit.repeat(2)).is_empty());
    assert_eq!(at(RESOLVER, &lit.repeat(3)).len(), 1);
    for bad in ["ActorKind::Human", "args.kind", "if x { ActorKind::Human } else { id.kind }"] {
        let found = at(RESOLVER, &lit.replace("id.kind", bad));
        assert_eq!(found.len(), 1, "{bad}: {found:?}");
        assert!(found[0].contains("sets kind to"), "{found:?}");
    }
    assert_eq!(
        at(RESOLVER, "let c = Caller { kind: id.kind, ..other };").len(),
        1,
        "the label is not copied"
    );
}

#[test]
fn a_new_call_to_a_constructor_is_caught() {
    for (name, sites) in CONSTRUCTORS {
        let call = if *name == METHOD { "c.with_profile(p);".into() } else { format!("Caller::{name}(x);") };
        assert_eq!(at(TOOL, &call).len(), 1, "{call}");
        for (file, n) in *sites {
            assert!(at(file, &call.repeat(*n)).is_empty(), "{file}: {call}");
            assert_eq!(at(file, &call.repeat(n + 1)).len(), 1, "{file}: {call}");
        }
    }
    // Passed as a function, or split over lines.
    assert_eq!(at(TOOL, "let c = label.map(Caller::confirmed_hub_owner);").len(), 1);
    assert_eq!(at(TOOL, "let c = ua_core::Caller\n    ::attended_run(x, p);").len(), 1);
    assert_eq!(at(TOOL, "let c = c\n    .with_profile(p);").len(), 1);
}

#[test]
fn a_changed_field_is_caught() {
    for body in [
        "c.kind = ActorKind::Human;",
        "ctx.caller.kind = k;",
        "c.label = args.label;",
        "caller.profile = Profile::Operator;",
        "c.enforce_profile = false;",
        "c.transport = Transport::Internal;",
        "(*c).kind = k;",
        "c\n    .kind = k;",
        "std::mem::replace(&mut c.kind, k);",
        "g(&mut ctx.caller.enforce_profile);",
    ] {
        let found = at(TOOL, body);
        assert_eq!(found.len(), 1, "{body}: {found:?}");
    }
    for ok in [
        "if c.kind == ActorKind::Human {}",
        "match c.kind { k if k != other.kind => {} _ => {} }",
        "info_span!(\"x\", otel.kind = \"server\", ua.caller.kind = %k);",
        "let sql = \"UPDATE t SET x = 1 WHERE t.kind = 'agent'\";",
        "let kind = c.kind;",
        "g(&mut c.kinds, &c.kind);",
    ] {
        let found = at(TOOL, ok);
        assert!(found.is_empty(), "{ok}: {found:?}");
    }
    assert!(at(RESOLVER, "identity.transport = t;").is_empty());
    assert_eq!(at(RESOLVER, "identity.kind = k;").len(), 1);
}

#[test]
fn a_new_identity_is_caught() {
    let slack = "ua-server/src/slack_api.rs";
    let human = "let id = AuthIdentity::in_default(who.clone(), ActorKind::Human, true);";
    assert!(at(slack, human).is_empty());
    assert_eq!(at(slack, &human.repeat(2)).len(), 1);
    assert_eq!(at("ua-server/src/api.rs", human).len(), 1);
    assert_eq!(at("ua-server/src/mcp.rs", human).len(), 1, "that file's are anonymous");
    assert_eq!(at("ua-server/src/api.rs", "let id = AuthIdentity { kind: k, ..id };").len(), 1);
    assert_eq!(at("ua-server/src/api.rs", "let f = AuthIdentity::in_default;").len(), 1);
    assert!(at(RESOLVER, &format!("{human} let id = AuthIdentity {{ kind: k, ..id }};")).is_empty());
}

#[test]
fn another_way_to_reach_the_type_is_caught() {
    let file = |src: &str| findings(&[(PathBuf::from(format!("crates/{TOOL}")), src.to_string())], false);
    for src in [
        "use ua_core::Caller as C;",
        "use ua_core::{Caller as C, Profile};",
        "type C = ua_core::Caller;",
        "fn f() { <ua_core::Caller>::local(l, t); }",
        "impl From<X> for Caller { fn from(x: X) -> Self { Self { kind: k } } }",
        "impl Admin for ua_core::Caller { fn up(self) -> Self { self } }",
        "impl<'de> serde::Deserialize<'de> for Caller { }",
    ] {
        let found = file(src);
        assert_eq!(found.len(), 1, "{src}: {found:?}");
    }
    for ok in [
        "use ua_core::{Caller, Profile};",
        "fn f(c: &Caller) -> Option<Caller> { None }",
        "fn f(id: &AuthIdentity) -> Caller { caller_for(id) }",
        "struct S { caller: Caller, other: Vec<Caller> }",
        "impl Family { fn f(&self, c: &Caller) {} }",
        "fn f(ok: impl FnOnce(&str) -> bool) -> Caller { x }",
        "fn f() { prompt.system; path.local; }",
        "#[cfg(all(test, unix))]\nmod t { fn f() { Caller { kind: k }; } }",
        "impl Of<Caller> for S { }",
        "#[cfg(test)]\nmod t { fn f() { Caller { kind: k }; c.kind = k; Caller::attended_run(l, p); } }",
        "// Caller { kind: ActorKind::Human }\nconst S: &str = \"Caller::attended_run(x, p)\";",
    ] {
        let found = file(ok);
        assert!(found.is_empty(), "{ok}: {found:?}");
    }
}

/// A list entry that no longer matches anything fails too, so no allowance
/// outlives its site.
#[test]
fn a_stale_allowance_is_caught() {
    let mut files = sources();
    let slack = files.iter_mut().find(|(p, _)| p.ends_with("slack_api.rs")).unwrap();
    slack.1 = slack.1.replace("AuthIdentity::in_default(identity.clone(), ActorKind::Human, true)", "id");
    let found = findings(&files, true);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("0 site(s), 1 allowed"), "{found:?}");
}
