//! The adapter inventory (`docs/organization-limits.md`): every HTTP route
//! and every MCP method, with how it reaches the organization's budget and
//! why. A route added, moved or removed without its row here fails, so a new
//! adapter cannot run work outside the budget unnoticed.
//!
//! Pure source scan of every non-test file in the workspace, so it covers
//! routes behind optional features too. Each method of a route is a row of
//! its own.

#[path = "../../../ua-core/tests/support/mod.rs"]
mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use support::{close_brace, find_all, line_of, mask, sources, without_tests, without_tests_raw};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Class {
    /// One governed call: the registry charges it.
    Registry,
    /// Several calls, or work around the call: one permit for the request.
    RequestPermit,
    /// An event stream: one permit for the setup, none while it delivers.
    StreamSetup,
    /// Answers whatever the budget says.
    Control,
    /// Health, sign-in, OAuth, static files, and webhooks that check their
    /// own signature.
    Unauthenticated,
    /// Always the same refusal, or a redirect to the page that replaced it;
    /// runs nothing.
    Retired,
    /// Answers from configuration and the caller's own identity; runs no
    /// governed call.
    Local,
}
use Class::*;

/// `(file, method and path, class, reason)`.
type Row = (&'static str, &'static str, Class, &'static str);

const HEALTH: &str = "liveness and readiness never depend on a budget";
const SIGN_IN: &str = "sign-in and account routes work before and without an organization's budget";
const OAUTH: &str = "OAuth endpoint: its own client authentication, no governed call";
const STATIC: &str = "embedded file or redirect; reads no data";
const CONTROL_CALL: &str = "one call the admission table exempts, so people can always decide";
const ONE_CALL: &str = "one governed call";
const PAGE: &str = "the page extractor takes one permit for every call of the page";
const ACTION: &str = "the page extractor takes one write permit for the action";
const MOVED: &str = "redirects to the application page that replaced it; reads no data";
const GONE: &str = "answers that the feature is gone or not built";
const SIGNED: &str = "the sender's signature is checked here; what it starts goes through the registry";

const ROUTES: &[Row] = &[
    ("api.rs", "GET /healthz", Unauthenticated, HEALTH),
    ("api.rs", "GET /readyz", Unauthenticated, HEALTH),
    ("api.rs", "GET /api/whoami", Local, "the caller's own identity"),
    ("api.rs", "GET /api/tools", Local, "the tool list, from the registry's table"),
    ("api.rs", "POST /api/tools/{name}", Registry, ONE_CALL),
    ("api.rs", "GET /api/events/stream", StreamSetup, "admission call and replay under one read permit"),
    ("api.rs", "POST /api/llm/v1/chat/completions", Retired, GONE),
    ("api.rs", "POST /api/session-capture", Retired, GONE),
    ("compat_api.rs", "GET /api/tasks", RequestPermit, "two reads side by side"),
    ("compat_api.rs", "POST /api/tasks", Registry, ONE_CALL),
    ("compat_api.rs", "POST /api/action/task", Registry, ONE_CALL),
    ("compat_api.rs", "POST /api/action/approval", Control, CONTROL_CALL),
    ("compat_api.rs", "POST /api/action/approval-pass", Control, CONTROL_CALL),
    ("compat_api.rs", "POST /api/action/node-session", Registry, "one governed call for each action"),
    ("compat_api.rs", "GET /api/approvals", Control, CONTROL_CALL),
    (
        "compat_api.rs",
        "POST /api/approvals/request",
        RequestPermit,
        "the permit is held while the approval is filed",
    ),
    ("compat_api.rs", "GET /api/approvals/{id}", Control, CONTROL_CALL),
    ("compat_api.rs", "GET /api/sessions", Registry, ONE_CALL),
    ("compat_api.rs", "GET /api/capability-catalog", Local, "the tool list, from the registry's table"),
    ("compat_api.rs", "GET /api/board", RequestPermit, "two reads side by side"),
    ("compat_api.rs", "GET /api/queue-health", Registry, ONE_CALL),
    ("compat_api.rs", "ANY /api/nodes/{*rest}", Retired, GONE),
    ("node_api.rs", "POST /api/node/register", Registry, ONE_CALL),
    ("node_api.rs", "POST /api/node/heartbeat", Registry, ONE_CALL),
    ("node_api.rs", "POST /api/node/dispatch", Registry, ONE_CALL),
    (
        "node_api.rs",
        "POST /api/node/claim",
        Registry,
        "one governed call; a longer wait admits each later look itself",
    ),
    ("node_api.rs", "POST /api/node/receipt", Registry, ONE_CALL),
    ("node_api.rs", "POST /api/node/events", Registry, ONE_CALL),
    ("node_api.rs", "POST /api/node/followups", Registry, ONE_CALL),
    ("node_api.rs", "POST /api/node/permission", Registry, ONE_CALL),
    ("node_api.rs", "POST /api/node/session_credential", Registry, ONE_CALL),
    ("node_api.rs", "POST /api/node/wake", Registry, ONE_CALL),
    ("node_api.rs", "POST /api/node/wake/check", Registry, ONE_CALL),
    ("node_api.rs", "POST /api/node/wake/receipt", Registry, ONE_CALL),
    ("node_api.rs", "GET /api/node/config", Registry, ONE_CALL),
    ("node_api.rs", "POST /api/node/config", Registry, ONE_CALL),
    ("node_api.rs", "GET /api/harness-config", Registry, ONE_CALL),
    ("node_api.rs", "GET /api/nodes", RequestPermit, "two reads"),
    ("node_api.rs", "GET /api/nodes/acceptance", Registry, ONE_CALL),
    (
        "inbox_api.rs",
        "POST /api/inbox/session",
        RequestPermit,
        "registration, wake opt-in and context in one write",
    ),
    ("inbox_api.rs", "GET /api/inbox/summary", Registry, ONE_CALL),
    ("inbox_api.rs", "POST /api/inbox/session/owed", Registry, ONE_CALL),
    ("platform_api.rs", "GET /api/runs", Registry, ONE_CALL),
    ("platform_api.rs", "GET /api/runs/{run_id}", Registry, ONE_CALL),
    ("platform_api.rs", "GET /api/costs", Registry, ONE_CALL),
    ("platform_api.rs", "GET /api/platform/manifest", Registry, ONE_CALL),
    ("platform_api.rs", "GET /api/platform/objects/{kind}", Registry, ONE_CALL),
    ("platform_api.rs", "GET /api/platform/objects/{kind}/{id}", Registry, ONE_CALL),
    ("platform_api.rs", "GET /api/platform/provenance-graph", Registry, "one governed read"),
    ("platform_api.rs", "ANY /api/platform/{*rest}", Retired, GONE),
    ("platform_api.rs", "GET /api/evidence", Registry, ONE_CALL),
    ("platform_api.rs", "POST /api/evidence", Registry, ONE_CALL),
    ("platform_api.rs", "ANY /api/evidence/{*rest}", Retired, GONE),
    ("platform_api.rs", "ANY /api/work-products", Retired, GONE),
    ("platform_api.rs", "ANY /api/work-products/{*rest}", Retired, GONE),
    ("proposals_api.rs", "GET /api/work-proposals", Registry, ONE_CALL),
    ("proposals_api.rs", "GET /api/work-proposals/{proposal_id}", Registry, ONE_CALL),
    ("proposals_api.rs", "ANY /api/org-proposals", Retired, GONE),
    ("proposals_api.rs", "ANY /api/org-proposals/{*rest}", Retired, GONE),
    ("proposals_api.rs", "ANY /api/proposals", Retired, GONE),
    ("proposals_api.rs", "ANY /api/proposals/{*rest}", Retired, GONE),
    ("github_api.rs", "POST /api/github/webhook", Unauthenticated, SIGNED),
    ("github_api.rs", "POST /api/github/webhook/{org}", Unauthenticated, SIGNED),
    ("slack_api.rs", "POST /api/slack/commands", Unauthenticated, SIGNED),
    ("slack_api.rs", "POST /api/slack/events", Unauthenticated, SIGNED),
    ("slack_api.rs", "ANY /api/slack/commands", Retired, "404 while the integration is not configured"),
    ("slack_api.rs", "ANY /api/slack/events", Retired, "404 while the integration is not configured"),
    ("login.rs", "GET /", Unauthenticated, STATIC),
    ("login.rs", "GET /login", Unauthenticated, SIGN_IN),
    ("login.rs", "POST /login/passkey/start", Unauthenticated, SIGN_IN),
    ("login.rs", "POST /login/passkey/finish", Unauthenticated, SIGN_IN),
    ("login.rs", "GET /login/link", Unauthenticated, SIGN_IN),
    ("login.rs", "POST /login/link", Unauthenticated, SIGN_IN),
    ("login.rs", "POST /logout", Unauthenticated, SIGN_IN),
    ("login.rs", "POST /login/switch", Unauthenticated, SIGN_IN),
    ("login.rs", "GET /login/passkeys", Unauthenticated, SIGN_IN),
    ("login.rs", "POST /login/passkeys/register/start", Unauthenticated, SIGN_IN),
    ("login.rs", "POST /login/passkeys/register/finish", Unauthenticated, SIGN_IN),
    ("login.rs", "GET /api/session", Local, "the caller's own session and organizations"),
    ("login.rs", "GET /login/assets/login.js", Unauthenticated, STATIC),
    ("login.rs", "GET /login/assets/page.css", Unauthenticated, STATIC),
    ("oauth/mod.rs", "GET /.well-known/oauth-authorization-server", Unauthenticated, OAUTH),
    ("oauth/mod.rs", "GET /.well-known/oauth-protected-resource", Unauthenticated, OAUTH),
    ("oauth/mod.rs", "GET /.well-known/oauth-protected-resource/mcp", Unauthenticated, OAUTH),
    ("oauth/mod.rs", "GET /oauth/authorize", Unauthenticated, OAUTH),
    ("oauth/mod.rs", "POST /oauth/authorize", Unauthenticated, OAUTH),
    ("oauth/mod.rs", "POST /oauth/token", Unauthenticated, OAUTH),
    ("oauth/mod.rs", "POST /oauth/revoke", Unauthenticated, OAUTH),
    ("oauth/mod.rs", "POST /oauth/register", Unauthenticated, OAUTH),
    ("ui/mod.rs", "GET /ui", Unauthenticated, STATIC),
    ("ui/mod.rs", "GET /ui/", Unauthenticated, STATIC),
    ("ui/mod.rs", "GET /ui/app", Unauthenticated, STATIC),
    ("ui/mod.rs", "GET /ui/app/", Unauthenticated, STATIC),
    ("ui/mod.rs", "GET /ui/app/{*path}", Unauthenticated, STATIC),
    ("ui/mod.rs", "GET /ui/inbox", Retired, MOVED),
    ("ui/mod.rs", "GET /ui/approvals/{id}", Retired, MOVED),
    ("ui/mod.rs", "GET /ui/work", Retired, MOVED),
    ("ui/mod.rs", "GET /ui/tasks/{id}", Retired, MOVED),
    ("ui/mod.rs", "GET /ui/plans", Retired, MOVED),
    ("ui/mod.rs", "GET /ui/plans/{id}", Retired, MOVED),
    ("ui/mod.rs", "GET /ui/delegations/{id}", Retired, MOVED),
    ("ui/mod.rs", "GET /ui/agents", RequestPermit, PAGE),
    ("ui/mod.rs", "GET /ui/messages", RequestPermit, PAGE),
    ("ui/mod.rs", "GET /ui/runs", RequestPermit, PAGE),
    ("ui/mod.rs", "GET /ui/runs/{id}", RequestPermit, PAGE),
    ("ui/mod.rs", "GET /ui/routines", RequestPermit, PAGE),
    ("ui/mod.rs", "GET /ui/costs", RequestPermit, PAGE),
    ("ui/mod.rs", "GET /ui/memory", RequestPermit, PAGE),
    ("ui/mod.rs", "GET /ui/memory/{id}", RequestPermit, PAGE),
    ("ui/mod.rs", "GET /ui/kg", RequestPermit, PAGE),
    ("ui/mod.rs", "GET /ui/kg/entities/{id}", RequestPermit, PAGE),
    ("ui/mod.rs", "GET /ui/kg/review", RequestPermit, PAGE),
    ("ui/mod.rs", "POST /ui/kg/review/facts/{id}", RequestPermit, ACTION),
    ("ui/mod.rs", "POST /ui/kg/review/merges", RequestPermit, ACTION),
    ("ui/mod.rs", "POST /ui/kg/review/ontology/publish", RequestPermit, ACTION),
    ("ui/mod.rs", "GET /ui/kg/graph", RequestPermit, PAGE),
    ("ui/mod.rs", "GET /ui/computations", RequestPermit, PAGE),
    ("ui/mod.rs", "GET /ui/computations/{id}", RequestPermit, PAGE),
    ("ui/mod.rs", "POST /ui/computations/{id}/verify", RequestPermit, ACTION),
    ("ui/mod.rs", "GET /ui/activity", RequestPermit, PAGE),
    ("ui/mod.rs", "GET /ui/activity/stream", StreamSetup, "the page extractor's permit, for the setup only"),
    ("ui/mod.rs", "NEST /ui/static", Unauthenticated, STATIC),
    ("lib.rs", "NEST /mcp", RequestPermit, "the MCP service; each method has its row in MCP_METHODS"),
    ("mcp.rs", "FALLBACK", RequestPermit, "the MCP service under /mcp"),
];

/// Every method `UaMcp` handles, by the name of its handler function.
const MCP_METHODS: &[(&str, &str, Class, &str)] = &[
    ("get_info", "server information", Local, "what the server supports"),
    ("supported_protocol_versions", "protocol versions", Local, "what the server supports"),
    (
        "initialize",
        "initialize",
        Local,
        "version negotiation; the session layer keeps one entry in its bounded sessions file, and no row",
    ),
    ("discover", "server/discover", Local, "what the server supports"),
    ("list_tools", "tools/list", Local, "the tool list, from the registry's table"),
    ("call_tool", "tools/call", RequestPermit, "held across the handle, the task row and the call"),
    ("get_task", "tasks/get", RequestPermit, "one read, upkeep of the task included"),
    ("update_task", "tasks/update", RequestPermit, "one write, carried into the resumed call"),
    ("cancel_task", "tasks/cancel", Control, "stopping work never waits for a budget"),
    ("list_resources", "resources/list", Local, "a fixed list"),
    ("list_resource_templates", "resources/templates/list", Local, "a fixed list"),
    ("read_resource", "resources/read", Registry, ONE_CALL),
    ("list_prompts", "prompts/list", Registry, ONE_CALL),
    ("get_prompt", "prompts/get", Registry, ONE_CALL),
];

/// The ways to put a handler on a router.
const REGISTRATIONS: &[(&str, Option<&str>)] = &[
    (".route(", None),
    (".route_service(", Some("SERVICE")),
    (".nest(", Some("NEST")),
    (".nest_service(", Some("NEST")),
    (".fallback(", Some("FALLBACK")),
    (".fallback_service(", Some("FALLBACK")),
    (".method_not_allowed_fallback(", Some("FALLBACK")),
];

const METHODS: &[&str] =
    &["get", "post", "put", "patch", "delete", "head", "options", "trace", "connect", "any", "on"];

/// Ways around the scan: a handler put on a router by a path call.
const FORBIDDEN: &[&str] = &["Router::route(", "Router::nest(", "Router::fallback(", "MethodRouter"];

/// The end of the argument that starts at `from`, in masked text.
fn arg_end(m: &str, from: usize) -> usize {
    let (mut depth, mut pipe) = (0usize, false);
    for (i, c) in m[from..].char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' if depth == 0 => return from + i,
            ')' | ']' | '}' => depth -= 1,
            '|' if depth == 0 => pipe = !pipe,
            ',' if depth == 0 && !pipe => return from + i,
            _ => {}
        }
    }
    m.len()
}

/// The path a route's first argument names: a literal, or a constant of the
/// same file.
fn path_of(raw: &str, arg: &str) -> Option<String> {
    let literal = |s: &str| Some(s.trim().strip_prefix('"')?.split_once('"')?.0.to_string());
    let arg = arg.trim();
    literal(arg).or_else(|| {
        let (_, rest) = raw.split_once(&format!("const {arg}: &str ="))?;
        literal(rest)
    })
}

/// The registrations in one file: `method path` and its line.
fn routes_in(src: &str) -> Vec<(String, usize)> {
    let (m, raw) = (without_tests(src), without_tests_raw(src));
    let mut out = Vec::new();
    for &(pat, kind) in REGISTRATIONS {
        for at in m.match_indices(pat).map(|(i, _)| i) {
            let (line, first) = (line_of(&m, at), at + pat.len());
            if kind == Some("FALLBACK") {
                out.push(("FALLBACK".to_string(), line));
                continue;
            }
            let end = arg_end(&m, first);
            let path = path_of(&raw, &raw[first..end]).unwrap_or_else(|| "<unreadable path>".into());
            if let Some(kind) = kind {
                out.push((format!("{kind} {path}"), line));
                continue;
            }
            // `get(..).post(..)`, and `wrapped(post(..))`.
            let handler = m.get(end + 1..arg_end(&m, end + 1)).unwrap_or_default();
            let before = out.len();
            for method in METHODS {
                if find_all(handler, &format!("{method}(")).next().is_some() {
                    out.push((format!("{} {path}", method.to_uppercase()), line));
                }
            }
            if out.len() == before {
                out.push((format!("<unreadable method> {path}"), line));
            }
        }
    }
    out
}

fn check(files: &[(String, String)], rows: &[Row]) -> Vec<String> {
    let mut errors = Vec::new();
    let mut listed: BTreeSet<(&str, &str)> = BTreeSet::new();
    for (file, route, _, reason) in rows {
        if !listed.insert((file, route)) {
            errors.push(format!("{file}: {route} is listed twice"));
        }
        if reason.trim().is_empty() {
            errors.push(format!("{file}: {route} has no reason"));
        }
    }
    let mut found: BTreeSet<(String, String)> = BTreeSet::new();
    for (file, src) in files {
        for (route, line) in routes_in(src) {
            if !listed.contains(&(file.as_str(), route.as_str())) {
                errors.push(format!(
                    "{file}:{line}: {route} is not in the inventory; decide how it reaches the \
                     organization's budget and add its row"
                ));
            }
            if !found.insert((file.clone(), route.clone())) {
                errors.push(format!("{file}:{line}: {route} is registered twice"));
            }
        }
        let m = without_tests(src);
        for pat in FORBIDDEN {
            for at in find_all(&m, pat) {
                let line = line_of(&m, at);
                // The one helper that wraps a route in its own gate.
                if file == "github_api.rs" && *pat == "MethodRouter" {
                    continue;
                }
                errors.push(format!("{file}:{line}: `{pat}` hides a route from this inventory"));
            }
        }
    }
    for (file, route) in listed {
        if !found.contains(&(file.to_string(), route.to_string())) {
            errors.push(format!("{file}: {route} is listed and no longer registered; remove its row"));
        }
    }
    errors
}

/// The workspace's files, named within `ua-server/src`, or by crate.
fn files() -> Vec<(String, String)> {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    sources()
        .into_iter()
        .map(|(p, src)| {
            let rel = p.strip_prefix(crates).unwrap().to_string_lossy().replace('\\', "/");
            (rel.strip_prefix("ua-server/src/").unwrap_or(&rel).to_string(), src)
        })
        .collect()
}

/// The functions of the `impl` block that `header` opens.
fn functions_of(src: &str, header: &str) -> BTreeSet<String> {
    let m = mask(src);
    let Some(at) = m.find(header) else { return BTreeSet::new() };
    let open = at + m[at..].find('{').unwrap();
    let body = &m[open + 1..close_brace(&m, open) - 1];
    let mut depth = 0usize;
    let mut out = BTreeSet::new();
    for (i, c) in body.char_indices() {
        match c {
            '{' | '(' => depth += 1,
            '}' | ')' => depth -= 1,
            'f' if depth == 0 && body[i..].starts_with("fn ") && body[..i].ends_with(' ') => {
                let name = &body[i + 3..];
                let end = name.find(|c: char| !(c.is_alphanumeric() || c == '_')).unwrap();
                out.insert(name[..end].to_string());
            }
            _ => {}
        }
    }
    out
}

#[test]
fn every_route_is_in_the_inventory() {
    let errors = check(&files(), ROUTES);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let mut totals: BTreeMap<Class, usize> = BTreeMap::new();
    for (_, _, class, _) in ROUTES {
        *totals.entry(*class).or_default() += 1;
    }
    println!("{} HTTP routes: {totals:?}", ROUTES.len());
}

#[test]
fn every_mcp_method_is_in_the_inventory() {
    let files = files();
    let handlers: Vec<&(String, String)> =
        files.iter().filter(|(_, src)| without_tests(src).contains("impl ServerHandler for")).collect();
    assert_eq!(handlers.iter().map(|(f, _)| f.as_str()).collect::<Vec<_>>(), ["mcp.rs"]);
    let handled = functions_of(&handlers[0].1, "impl ServerHandler for UaMcp");
    let listed: BTreeSet<String> = MCP_METHODS.iter().map(|(f, ..)| f.to_string()).collect();
    assert_eq!(handled, listed, "each MCP method needs a row that says how it reaches the budget");
    assert_eq!(listed.len(), MCP_METHODS.len(), "a method is listed twice");
    let mut totals: BTreeMap<Class, usize> = BTreeMap::new();
    for (_, method, class, reason) in MCP_METHODS {
        assert!(!reason.trim().is_empty(), "{method} has no reason");
        *totals.entry(*class).or_default() += 1;
    }
    println!("{} MCP methods: {totals:?}", MCP_METHODS.len());
}

#[test]
fn the_guard_fails_in_both_directions() {
    let rows: &[Row] = &[
        ("a.rs", "GET /one", Registry, "x"),
        ("a.rs", "POST /one", Registry, "x"),
        ("a.rs", "POST /two", Registry, "x"),
        ("a.rs", "NEST /three", Registry, "x"),
        ("a.rs", "FALLBACK", Registry, "x"),
    ];
    let clean = r#"
        const TWO: &str = "/two";
        fn routes() { Router::new()
            .route("/one", get(|s, q| one(s, q)).post(two))
            // .route("/comment", get(x))
            .route(
                TWO,
                capped(post(|s, i| two(s, i))).layer(limit),
            )
            .nest("/three", inner)
            .fallback_service(service) }
        #[cfg(test)]
        mod tests { fn t() { Router::new().route("/test", get(x)); } }
    "#;
    let errors = |src: &str| check(&[("a.rs".to_string(), src.to_string())], rows);
    assert_eq!(errors(clean), Vec::<String>::new());
    for (from, to, want) in [
        (".nest(", ".route(\"/new\", get(x)).nest(", "GET /new is not in the inventory"),
        ("get(|s, q| one(s, q)).", "delete(x).get(|s, q| one(s, q)).", "DELETE /one is not in the inventory"),
        ("get(|s, q| one(s, q)).post(two)", "post(two)", "GET /one is listed and no longer registered"),
        ("TWO,", "&format!(\"/x\"),", "<unreadable path>"),
        ("get(|s, q| one(s, q)).post(two)", "handler()", "<unreadable method> /one"),
        (".nest(\"/three\", inner)", ".nest_service(\"/four\", inner)", "NEST /four is not in the inventory"),
        ("fn routes() {", "fn sly() { Router::route(r, \"/x\", h) } fn routes() {", "hides a route"),
    ] {
        assert!(clean.contains(from), "{from}");
        let got = errors(&clean.replacen(from, to, 1));
        assert!(got.iter().any(|e| e.contains(want)), "{want}: {got:?}");
    }
    let methods = functions_of(
        "impl ServerHandler for X { fn a(&self) { fn inner() {} } async fn b() -> Y { x(|| {}) } }",
        "impl ServerHandler for X",
    );
    assert_eq!(methods.into_iter().collect::<Vec<_>>(), ["a", "b"]);
}
