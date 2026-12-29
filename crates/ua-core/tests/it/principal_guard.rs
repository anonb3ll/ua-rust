//! Condition D1 of `docs/identity-migration.md` (slice I7a): a caller's
//! verified principal (`Caller::principal_kind` / `principal_id`) is set
//! only where a credential becomes a caller, from the credential row's own
//! type, and never from a tool argument. This test keeps that true in the
//! non-test code of **every workspace crate** (it walks `crates/*/src`, as
//! `org_guard` does, and reads only source):
//!
//! - in a `Caller { .. }` literal, `principal_kind` and `principal_id` are
//!   `None`, except in the HTTP resolver's `caller_for`
//!   ([`RESOLVER_ALLOWED`]), whose two literals copy the resolved
//!   credential's principal ([`RESOLVER_KIND`], [`RESOLVER_ID`]);
//! - nothing assigns `.principal_kind = ...` or `.principal_id = ...`;
//! - an `AuthIdentity { .. }` literal names a `principal` other than `None`
//!   only in the resolver itself (`ua-server/src/auth.rs`), which reads it
//!   from a managed token's, a static token's agent row's, an OAuth grant's
//!   or a session credential's id.
//!
//! `Caller` also never deserializes either field (`skip_deserializing`, a
//! unit test in `identity.rs`), so a serialized caller cannot carry one in.

use crate::support;

use std::path::PathBuf;

use support::{close_brace, find_all, line_of, sources, without_tests};

/// The value of field `name` in a struct literal body, `Some(name)` for the
/// shorthand, `None` when absent.
fn field<'a>(body: &'a str, name: &'a str) -> Option<&'a str> {
    let mut depth = 0i32;
    let mut start = 0;
    for (i, c) in body.char_indices().chain([(body.len(), ',')]) {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                let f = body[start..i].trim();
                if let Some(v) = f.strip_prefix(name) {
                    let v = v.trim_start();
                    if v.is_empty() {
                        return Some(name);
                    }
                    if let Some(v) = v.strip_prefix(':') {
                        return Some(v.trim());
                    }
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    None
}

/// The only places a `Caller { .. }` literal may set a principal, as (path
/// suffix, literals allowed there): the HTTP resolver's `caller_for`.
const RESOLVER_ALLOWED: &[(&str, usize)] = &[("ua-server/src/auth.rs", 2)];

/// The values the resolver's literals copy from the resolved credential.
const RESOLVER_KIND: &str = "id.principal.as_ref().map(|p| p.0)";
const RESOLVER_ID: &str = "id.principal.as_ref().map(|p| p.1.clone())";
const RESOLVER_OAUTH: &str = "caller_oauth_for(id)";

/// The one file that may build an `AuthIdentity` naming a principal.
const AUTH_IDENTITY_HOME: &str = "ua-server/src/auth.rs";

fn squash(v: &str) -> String {
    v.split_whitespace().collect()
}

fn findings(files: &[(PathBuf, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (path, src) in files {
        let name = path.display();
        let m = without_tests(src);
        let unix = path.to_string_lossy().replace('\\', "/");
        let mut resolver_left =
            RESOLVER_ALLOWED.iter().find(|(suffix, _)| unix.ends_with(suffix)).map_or(0, |(_, n)| *n);
        let mut oauth_resolver_left = resolver_left;
        for ty in ["Caller", "AuthIdentity"] {
            for at in find_all(&m, &format!("{ty} {{")) {
                let before = m[..at].trim_end_matches(|c: char| c.is_alphanumeric() || c == '_' || c == ':');
                let before = before.trim_end();
                if ["struct", "impl", "enum", "->", "for"].iter().any(|k| before.ends_with(k)) {
                    continue;
                }
                let open = at + ty.len() + 1;
                let body = &m[open + 1..close_brace(&m, open) - 1];
                if ty == "AuthIdentity" {
                    if let Some(v) = field(body, "principal")
                        && v != "None"
                        && !unix.ends_with(AUTH_IDENTITY_HOME)
                    {
                        out.push(format!(
                            "{name}:{}: AuthIdentity literal sets principal to `{v}` outside the resolver",
                            line_of(&m, at)
                        ));
                    }
                    continue;
                }
                let kind = field(body, "principal_kind").map(squash);
                let id = field(body, "principal_id").map(squash);
                let oauth = field(body, "oauth").map(squash);
                let none = |v: &Option<String>| v.as_deref().is_none_or(|v| v == "None");
                if !none(&oauth) {
                    if oauth_resolver_left > 0 && oauth.as_deref() == Some(&squash(RESOLVER_OAUTH)) {
                        oauth_resolver_left -= 1;
                    } else {
                        out.push(format!(
                            "{name}:{}: Caller literal sets oauth (`{}`) outside the resolver",
                            line_of(&m, at),
                            oauth.unwrap_or_default()
                        ));
                    }
                }
                if none(&kind) && none(&id) {
                    continue;
                }
                if resolver_left > 0
                    && kind.as_deref() == Some(&squash(RESOLVER_KIND))
                    && id.as_deref() == Some(&squash(RESOLVER_ID))
                {
                    resolver_left -= 1;
                    continue;
                }
                out.push(format!(
                    "{name}:{}: Caller literal sets a principal (`{}`, `{}`) outside the resolver",
                    line_of(&m, at),
                    kind.unwrap_or_default(),
                    id.unwrap_or_default()
                ));
            }
        }
        for pat in [".principal_kind =", ".principal_id =", ".oauth ="] {
            for (at, _) in m.match_indices(pat) {
                if m[at..].starts_with(&format!("{pat}=")) {
                    continue;
                }
                out.push(format!("{name}:{}: assigns `{pat}` outside the resolver", line_of(&m, at)));
            }
        }
    }
    out
}

#[test]
fn only_the_resolver_sets_a_callers_principal() {
    let files = sources();
    assert!(files.len() > 100, "found only {} source files", files.len());
    let resolver: Vec<_> =
        files.iter().filter(|(p, _)| p.to_string_lossy().ends_with(AUTH_IDENTITY_HOME)).collect();
    assert_eq!(resolver.len(), 1, "the resolver file was not scanned");
    // Vacuity: the resolver's two literals are found and allowed.
    let m = without_tests(&resolver[0].1);
    assert_eq!(m.matches(RESOLVER_KIND).count(), 2, "the resolver's literals moved; update this guard");
    assert_eq!(
        m.matches(RESOLVER_OAUTH).count(),
        2,
        "the resolver's oauth literals moved; update this guard"
    );
    let found = findings(&files);
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn the_guard_catches_a_principal_set_anywhere_else() {
    let at = |path: &str, src: &str| findings(&[(PathBuf::from(path), src.to_string())]);
    let tool = "crates/ua-tools/src/families/org.rs";
    assert!(at(tool, "fn f() { Caller { label: x, principal_kind: None, principal_id: None }; }").is_empty());
    assert_eq!(
        at(tool, "fn f() { Caller { label: x, principal_kind: Some(k), principal_id: None }; }").len(),
        1
    );
    assert_eq!(
        at(tool, "fn f(principal_id: Option<String>) { Caller { label: x, principal_id }; }").len(),
        1
    );
    assert_eq!(at(tool, "fn f() { c.principal_kind = Some(PrincipalKind::Agent); }").len(), 1);
    assert_eq!(at(tool, "fn f() { c.principal_id = args.id; }").len(), 1);
    assert_eq!(at(tool, "fn f() { c.oauth = Some(x); }").len(), 1);
    assert_eq!(at(tool, "fn f() { Caller { label: x, oauth: Some(o) }; }").len(), 1);
    assert!(at(tool, "fn f() -> bool { c.principal_id == None }").is_empty());
    assert_eq!(at(tool, "fn f() { AuthIdentity { label: x, principal: Some(p) }; }").len(), 1);
    assert!(at(tool, "fn f() { AuthIdentity { label: x, principal: None }; }").is_empty());
    // The resolver's two literals, and no third, and only those values.
    let lit = format!("Caller {{ label: x, principal_kind: {RESOLVER_KIND}, principal_id: {RESOLVER_ID} }};");
    let resolver = |n: usize| at("crates/ua-server/src/auth.rs", &format!("fn f() {{ {} }}", lit.repeat(n)));
    assert!(resolver(2).is_empty());
    assert_eq!(resolver(3).len(), 1);
    assert_eq!(at("crates/ua-server/src/mcp.rs", &format!("fn f() {{ {lit} }}")).len(), 1);
    assert_eq!(
        at(
            "crates/ua-server/src/auth.rs",
            "fn f() { Caller { principal_kind: Some(args.kind), principal_id: None }; }"
        )
        .len(),
        1
    );
    assert!(
        at("crates/ua-server/src/auth.rs", "fn f() { AuthIdentity { principal: v.principal }; }").is_empty()
    );
    // Test code is not scanned.
    assert!(at(tool, "#[cfg(test)]\nmod t { fn f() { c.principal_id = x; } }").is_empty());
}
