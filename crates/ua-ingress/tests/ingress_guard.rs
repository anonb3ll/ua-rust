//! The ingress ratchet (`docs/ingress.md`): talking to the outside world
//! belongs in `ua-ingress`, and the duplicates that predate it may only go
//! away.
//!
//! The test scans the non-test source of every workspace crate except
//! `ua-ingress` and counts, per crate:
//!
//! - `client_builder`: `reqwest` client builder sites (`Client::builder(`,
//!   `ClientBuilder::new(`/`::default(`, and `Client::new(`/`::default(` in
//!   a file that names `reqwest`). Build an `ua_ingress::Outbound` with a
//!   policy instead;
//! - `address_classifier`: definitions of a function that takes an IP
//!   address (`IpAddr`, `Ipv4Addr`, `Ipv6Addr`, by value or reference),
//!   returns `bool`, `Option<..>` or `Result<..>`, and whose body holds
//!   hand-written range logic ([`RANGE_PROBES`]: a standard-library range
//!   test or taking the address apart): the shape of an address classifier.
//!   A function that only calls `ua_ingress::addr` is not counted. Use
//!   `ua_ingress::addr` instead;
//! - `inline_address_check`: each [`RANGE_PROBES`] call outside such a
//!   function: range logic written inline, on an address or a socket
//!   address (`addr.ip().is_loopback()`). Calls of the `ua_ingress::addr`
//!   functions are not counted;
//! - `direct_dial`: a connection dialled by hand instead of through
//!   `Outbound` ([`DIAL_PATTERNS`]: `TcpStream::connect…`, `TcpSocket`,
//!   rustls or native TLS connectors, `tokio-tungstenite` client
//!   handshakes, hyper's `HttpConnector`). Unix-domain sockets are local and
//!   not counted;
//! - `delivery_table`: `CREATE TABLE` (with or without `IF NOT EXISTS`) of
//!   an inbound delivery, replay or dedupe record: a table whose name holds
//!   one of [`DELIVERY_NAME_MARKS`] or which has a column named in
//!   [`DELIVERY_COLUMNS`]. Searched in the text as written, since SQL lives
//!   in strings.
//!
//! Test code (`#[cfg(test)]` items) is not counted; comments and strings are
//! not counted for the code categories.
//!
//! Each count must equal [`BASELINE`]: above it, a new duplicate was added
//! (use the crate instead); below it, one was removed (lower the baseline
//! in the same change). The baseline only ever goes down.
//!
//! Because a source-spelling ratchet (`Client::builder(`) is defeated by a
//! dependency that builds its own HTTP client on the caller's behalf (such as
//! `opentelemetry-otlp` with a built-in client feature, `posthog`, `ureq`, or
//! a renamed `reqwest`), this guard also enforces a two-way dependency
//! ratchet over every non-`ua-ingress` crate's `Cargo.toml`
//! ([`ALLOWED_EGRESS_DEPS`]) and over the `--all-features` resolved workspace
//! dependency graph ([`ALLOWED_TRANSITIVE_EGRESS`]). Both checks match an
//! explicit list of egress crate names and cloud-SDK prefixes (a new vendor
//! SDK whose own transport uses none of those crates needs a line added; the
//! transitive walk catches any SDK that pulls in a listed transport).
//!
//! It reads source, manifests, and offline `cargo metadata --all-features`
//! only, so it runs the same under `--no-default-features`.

#[path = "../../ua-core/tests/support/mod.rs"]
mod support;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Command;

use support::{close_brace, find_all, sources, without_tests, without_tests_raw};

/// The checked-in counts: `(crate, category, count)`. A missing entry is 0.
/// (`ua-server` `client_builder` is gone: `oauth/cimd.rs` uses `Outbound`.)
const BASELINE: &[(&str, &str, usize)] = &[
    // `oauth/register.rs`: a loopback redirect host (2); `login.rs`: a
    // loopback link host (2). (The registration rate limit's loopback peer
    // check is gone: `proxy::is_trusted` asks `addr::in_network`.)
    ("ua-server", "inline_address_check", 4),
    // `slack_socket.rs::session`: the `tokio-tungstenite` client handshake,
    // over the stream `ua_ingress::socket::connect` dialled (the TCP connect
    // and the rustls `TlsConnector` moved there).
    ("ua-server", "direct_dial", 1),
    // `ops/doctor.rs`: is the bind address loopback.
    ("ua-cli", "inline_address_check", 1),
    // `mcp::scope::{classify, classify_v4}` and `relay::gates::{v4_kind,
    // v6_kind}` (which judge publication, not reachability, but have the
    // same shape).
    ("ua-tools", "address_classifier", 4),
    // Loopback URL hosts in `slack.rs` (2), `zulip.rs` (2),
    // `github/client.rs` (2) and `harness_config/policy.rs` (2); loopback
    // bind or host checks in `observability.rs` (2) and `vault/obsidian.rs`
    // (1).
    ("ua-tools", "inline_address_check", 11),
    // `mcp::gateway` (`web::http_client`, `github::client`,
    // `vault::obsidian` and `notify` are gone: their consumers use
    // `Outbound`).
    ("ua-tools", "client_builder", 1),
    // `github_deliveries`, `github_delivery_bodies` (github/mod.rs) and
    // `slack_seen_signatures`, `slack_seen_deliveries` (slack.rs).
    ("ua-tools", "delivery_table", 4),
];

const CATEGORIES: &[&str] =
    &["client_builder", "address_classifier", "inline_address_check", "direct_dial", "delivery_table"];

/// Words in a table name that mark an inbound delivery, replay or dedupe
/// record. Checked against every table in the tree: they match the four
/// delivery tables and nothing else (`idempotency_keys` and
/// `dispatch_receipts` are not inbound deliveries and match no mark).
const DELIVERY_NAME_MARKS: &[&str] = &["deliver", "seen", "replay", "dedup", "webhook", "envelope"];

/// Words that contain a mark but name something else, removed from a table
/// name before the marks are looked for: a deliverable is what a task
/// produces (`ua-deliverables`), not an inbound delivery. A name that also
/// holds a real mark (`deliverable_deliveries`) is still caught.
const NOT_DELIVERY_WORDS: &[&str] = &["deliverable"];

/// Column names that mark an inbound delivery record, whatever the table is
/// called.
const DELIVERY_COLUMNS: &[&str] = &["delivery_id", "envelope_id", "event_id", "trigger_id", "request_sha"];

/// Connections dialled by hand.
const DIAL_PATTERNS: &[&str] = &[
    "TcpStream::connect",
    "TcpSocket::new_v4(",
    "TcpSocket::new_v6(",
    "TlsConnector::from(",
    "TlsConnector::new(",
    "TlsConnector::builder(",
    "connect_async",
    "client_async",
    "HttpConnector::new(",
];

const IP_TYPES: &[&str] = &["IpAddr", "Ipv4Addr", "Ipv6Addr"];

/// Hand-written range logic: a standard-library range test, or taking the
/// address apart. A function that only uses an address as a key, or only
/// calls `ua_ingress::addr`, holds none.
const RANGE_PROBES: &[&str] = &[
    ".is_loopback(",
    ".is_private(",
    ".is_link_local(",
    ".is_multicast(",
    ".is_unspecified(",
    ".is_documentation(",
    ".is_broadcast(",
    ".is_global(",
    ".octets(",
    ".segments(",
    ".is_unique_local(",
    ".is_unicast_link_local(",
    ".to_ipv4_mapped(",
    ".to_ipv4(",
];

fn crate_of(path: &Path) -> String {
    let parts: Vec<_> = path.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
    let i = parts.iter().rposition(|p| p == "src").expect("a src path");
    parts[i - 1].clone()
}

/// Whether the text right after `at + len` continues an identifier.
fn continues_ident(m: &str, end: usize) -> bool {
    m[end..].starts_with(|c: char| c.is_alphanumeric() || c == '_')
}

/// Whether a parameter list names an IP address type as a parameter's type
/// (`ip: IpAddr`, `a: &std::net::Ipv6Addr`, `mut ip: Ipv4Addr`).
fn takes_ip(params: &str) -> bool {
    IP_TYPES.iter().any(|t| {
        find_all(params, t).any(|at| {
            if continues_ident(params, at + t.len()) {
                return false;
            }
            // Walk back over a path prefix, `&` and `mut` to the parameter's colon.
            let mut before = params[..at].trim_end();
            loop {
                if let Some(s) = before.strip_suffix("::") {
                    before = s.trim_end_matches(|c: char| c.is_alphanumeric() || c == '_').trim_end();
                } else if let Some(s) = before.strip_suffix('&') {
                    before = s.trim_end();
                } else if let Some(s) = before
                    .strip_suffix("mut")
                    .filter(|s| !s.ends_with(|c: char| c.is_alphanumeric() || c == '_'))
                {
                    before = s.trim_end();
                } else {
                    return before.ends_with(':') && !before.ends_with("::");
                }
            }
        })
    })
}

/// Whether `name` (the text between `fn ` and `(`) is a function name,
/// generics allowed.
fn is_fn_name(name: &str) -> bool {
    let ident = name.split('<').next().unwrap_or("");
    ident.starts_with(|c: char| c.is_alphabetic() || c == '_')
        && ident.chars().all(|c| c.is_alphanumeric() || c == '_')
}

/// Every occurrence of each code category in one masked, test-free source.
fn count_code(m: &str) -> BTreeMap<&'static str, Vec<usize>> {
    let mut out: BTreeMap<&'static str, Vec<usize>> = BTreeMap::new();
    for pat in ["Client::builder(", "ClientBuilder::new(", "ClientBuilder::default("] {
        for at in find_all(m, pat) {
            out.entry("client_builder").or_default().push(at);
        }
    }
    if m.contains("reqwest") {
        for pat in ["Client::new(", "Client::default("] {
            for at in find_all(m, pat) {
                out.entry("client_builder").or_default().push(at);
            }
        }
    }
    let mut classifier_bodies: Vec<(usize, usize)> = Vec::new();
    for at in find_all(m, "fn ") {
        let Some(open) = m[at..].find('(').map(|n| at + n) else { continue };
        if !is_fn_name(m[at + 3..open].trim()) {
            continue;
        }
        // The parameter list ends at the matching parenthesis.
        let mut depth = 0i32;
        let mut close = None;
        for (i, c) in m[open..].char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(open + i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(close) = close else { continue };
        let tail_end = m[close..].find(['{', ';']).map_or(m.len(), |n| close + n);
        let ret = m[close + 1..tail_end].split(" where ").next().unwrap_or("").trim();
        let returns_verdict =
            ret.starts_with("-> bool") || ret.starts_with("-> Option<") || ret.starts_with("-> Result<");
        if !(returns_verdict && takes_ip(&m[open + 1..close])) || !m[tail_end..].starts_with('{') {
            continue;
        }
        let end = close_brace(m, tail_end);
        if RANGE_PROBES.iter().any(|p| m[tail_end..end].contains(p)) {
            out.entry("address_classifier").or_default().push(at);
            classifier_bodies.push((tail_end, end));
        }
    }
    for p in RANGE_PROBES {
        for (at, _) in m.match_indices(p) {
            if !classifier_bodies.iter().any(|(s, e)| *s <= at && at < *e) {
                out.entry("inline_address_check").or_default().push(at);
            }
        }
    }
    for pat in DIAL_PATTERNS {
        for at in find_all(m, pat) {
            out.entry("direct_dial").or_default().push(at);
        }
    }
    out
}

/// `CREATE TABLE` of a delivery table in raw, test-free source.
fn count_tables(raw: &str) -> Vec<usize> {
    let lower = raw.to_ascii_lowercase();
    let mut out = Vec::new();
    for (at, _) in lower.match_indices("create table") {
        let mut rest = lower[at + "create table".len()..].trim_start();
        if let Some(r) = rest.strip_prefix("if not exists") {
            rest = r.trim_start();
        }
        let rest = rest.trim_start_matches(['"', '`', '[']);
        let mut name: String = rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
        for word in NOT_DELIVERY_WORDS {
            name = name.replace(word, "_");
        }
        if DELIVERY_NAME_MARKS.iter().any(|w| name.contains(w))
            || columns(rest).iter().any(|c| DELIVERY_COLUMNS.contains(&c.as_str()))
        {
            out.push(at);
        }
    }
    out
}

/// The column names of a `CREATE TABLE` body (`rest` starts at the table
/// name): the first word of each top-level item, constraints skipped.
fn columns(rest: &str) -> Vec<String> {
    let Some(open) = rest.find('(') else { return Vec::new() };
    let mut depth = 0i32;
    let mut items = Vec::new();
    let mut start = open + 1;
    for (i, c) in rest[open..].char_indices() {
        let i = open + i;
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    items.push(&rest[start..i]);
                    break;
                }
            }
            ',' if depth == 1 => {
                items.push(&rest[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    items
        .iter()
        .filter_map(|item| item.split_whitespace().next())
        .map(|w| w.trim_matches(['"', '`', '[', ']']).to_string())
        .filter(|w| !["primary", "unique", "foreign", "check", "constraint"].contains(&w.as_str()))
        .collect()
}

fn count(src: &str) -> BTreeMap<&'static str, usize> {
    let mut out: BTreeMap<&'static str, usize> =
        count_code(&without_tests(src)).into_iter().map(|(k, v)| (k, v.len())).collect();
    let tables = count_tables(&without_tests_raw(src)).len();
    if tables > 0 {
        out.insert("delivery_table", tables);
    }
    out
}

/// Per-crate counts over `files`, skipping `ua-ingress` itself.
fn tally(files: &[(PathBuf, String)]) -> BTreeMap<(String, &'static str), usize> {
    let mut out = BTreeMap::new();
    for (path, src) in files {
        let krate = crate_of(path);
        if krate == "ua-ingress" {
            continue;
        }
        for (cat, n) in count(src) {
            *out.entry((krate.clone(), cat)).or_insert(0) += n;
        }
    }
    out
}

fn baseline() -> BTreeMap<(String, &'static str), usize> {
    BASELINE.iter().map(|(k, c, n)| ((k.to_string(), *c), *n)).collect()
}

/// Differences from the baseline, one line each.
fn drift(actual: &BTreeMap<(String, &'static str), usize>) -> Vec<String> {
    let base = baseline();
    let mut keys: Vec<_> = actual.keys().chain(base.keys()).cloned().collect();
    keys.sort();
    keys.dedup();
    let mut out = Vec::new();
    for key in keys {
        let (a, b) = (actual.get(&key).copied().unwrap_or(0), base.get(&key).copied().unwrap_or(0));
        let (krate, cat) = &key;
        if a > b {
            out.push(format!("{krate} {cat}: {a}, above the baseline {b}; use ua_ingress instead"));
        } else if a < b {
            out.push(format!("{krate} {cat}: {a}, below the baseline {b}; lower BASELINE to {a}"));
        }
    }
    out
}

#[test]
fn duplicated_ingress_plumbing_only_goes_down() {
    let files = sources();
    assert!(files.len() > 100, "found only {} source files", files.len());
    for (_, cat, _) in BASELINE {
        assert!(CATEGORIES.contains(cat), "unknown category {cat}");
    }
    let actual = tally(&files);
    let found = drift(&actual);
    let table: Vec<String> =
        actual.iter().map(|((k, c), n)| format!("    (\"{k}\", \"{c}\", {n}),")).collect();
    assert!(found.is_empty(), "{}\n\ncurrent counts:\n{}", found.join("\n"), table.join("\n"));
}

#[test]
fn each_category_is_caught() {
    let cases: &[(&str, &str)] = &[
        ("fn f() { let c = reqwest::Client::builder().build(); }", "client_builder"),
        ("use reqwest::ClientBuilder;\nfn f() { ClientBuilder::new().build(); }", "client_builder"),
        ("use reqwest::Client;\nfn f() { let c = Client::new(); }", "client_builder"),
        ("fn f() { let c = reqwest::Client::default(); }", "client_builder"),
        ("fn is_ok(ip: IpAddr) -> bool { ip.is_loopback() }", "address_classifier"),
        (
            "pub fn why(ip: std::net::Ipv4Addr) -> Option<&'static str> { (ip.octets()[0] == 0).then_some(\"zero\") }",
            "address_classifier",
        ),
        (
            "pub(crate) fn vet(a: &Ipv6Addr, loopback: bool) -> Result<(), String> { (a.segments()[0] == 0).then_some(()).ok_or_default() }",
            "address_classifier",
        ),
        (
            "fn multi(\n    host: &str,\n    ip: &mut IpAddr,\n) -> bool {\n    ip.is_multicast()\n}",
            "address_classifier",
        ),
        (
            "fn g<T: Into<u8>>(t: T, ip: &net::IpAddr) -> Option<T> { ip.to_ipv4_mapped().map(|_| t) }",
            "address_classifier",
        ),
        ("fn f() { let local = cfg.bind.ip().is_loopback(); }", "inline_address_check"),
        (
            "fn f(h: url::Host) -> bool { matches!(h, Host::Ipv4(ip) if ip.is_private()) }",
            "inline_address_check",
        ),
        ("fn f(o: [u8; 4]) { let x = ip.octets()[0] == 10; }", "inline_address_check"),
        ("async fn f() { tokio::net::TcpStream::connect(&addrs[..]).await; }", "direct_dial"),
        ("fn f() { std::net::TcpStream::connect_timeout(&a, t); }", "direct_dial"),
        ("fn f() { let c = tokio_rustls::TlsConnector::from(Arc::new(config)); }", "direct_dial"),
        ("async fn f() { tokio_tungstenite::client_async_with_config(u, io, None).await; }", "direct_dial"),
        ("async fn f() { tokio_tungstenite::connect_async(u).await; }", "direct_dial"),
        ("fn f() { let s = tokio::net::TcpSocket::new_v4(); }", "direct_dial"),
        ("const S: &str = \"CREATE TABLE IF NOT EXISTS github_deliveries (id TEXT)\";", "delivery_table"),
        ("const S: &str = \"create table slack_seen_signatures (sig TEXT)\";", "delivery_table"),
        ("const S: &str = r#\"CREATE TABLE \"github_delivery_bodies\" (x)\"#;", "delivery_table"),
        ("const S: &str = \"CREATE TABLE IF NOT EXISTS\n    slack_seen_deliveries (x)\";", "delivery_table"),
        // Under another name: by a name mark, or by a column.
        ("const S: &str = \"CREATE TABLE zulip_webhook_log (id TEXT)\";", "delivery_table"),
        ("const S: &str = \"CREATE TABLE inbound_replays (id TEXT)\";", "delivery_table"),
        (
            "const S: &str = \"CREATE TABLE IF NOT EXISTS chat_inbox (\n    team TEXT,\n    event_id TEXT NOT NULL,\n    PRIMARY KEY (team, event_id)\n)\";",
            "delivery_table",
        ),
        ("const S: &str = \"CREATE TABLE things (kind TEXT, delivery_id TEXT)\";", "delivery_table"),
        // A deliverable's word does not hide a real mark next to it.
        ("const S: &str = \"CREATE TABLE deliverable_deliveries (id TEXT)\";", "delivery_table"),
        ("const S: &str = \"CREATE TABLE deliverables_seen (id TEXT)\";", "delivery_table"),
    ];
    for (src, cat) in cases {
        let got = count(src);
        assert!(got.get(cat).copied().unwrap_or(0) >= 1, "{cat} not caught in {src}: {got:?}");
    }
    // Not a classifier: no address parameter, no verdict returned, or the
    // address only used as a key.
    assert_eq!(
        count("fn f(port: u16) -> bool { ip.is_loopback() }"),
        BTreeMap::from([("inline_address_check", 1)]),
        "not a classifier, but inline range logic"
    );
    assert!(count("fn rate_ok(addr: IpAddr, n: u32) -> bool { seen(addr) < n }").is_empty());
    assert!(
        !count("fn show(ip: IpAddr) -> String { ip.octets().len().to_string() }")
            .contains_key("address_classifier")
    );
    assert!(!count("fn f(ip: MyIpAddrish) -> bool { ip.is_private() }").contains_key("address_classifier"));
    // A function that only calls the crate's classifier holds no range logic.
    assert!(
        count("fn vet(ip: IpAddr, lo: bool) -> Result<(), String> { match non_public_reason(ip) { None => Ok(()), Some(_) if lo && is_loopback(ip) => Ok(()), Some(r) => Err(r.into()) } }")
            .is_empty()
    );
    assert!(count("fn f(a: SocketAddr) -> bool { ua_ingress::addr::is_public(a.ip()) }").is_empty());
    // Probes inside a counted classifier are not counted again inline.
    assert_eq!(
        count("fn c(ip: Ipv4Addr) -> bool { ip.is_loopback() || ip.is_private() }"),
        BTreeMap::from([("address_classifier", 1)])
    );
    // Local sockets are not dialled connections.
    assert!(count("async fn f() { tokio::net::UnixStream::connect(p).await; }").is_empty());
    assert!(count("fn reconnect_async_later() {}").is_empty());
    // Other tables (the tree's lookalikes among them), other clients, and a
    // `Client::new` with no reqwest in sight.
    assert!(count("const S: &str = \"CREATE TABLE tasks (x)\";").is_empty());
    assert!(
        count("const S: &str = \"CREATE TABLE idempotency_keys (key TEXT PRIMARY KEY, response TEXT)\";")
            .is_empty()
    );
    assert!(
        count("const S: &str = \"CREATE TABLE dispatch_receipts (run_id TEXT, received_at TEXT)\";")
            .is_empty()
    );
    assert!(count("const S: &str = \"CREATE TABLE managed_secrets (name TEXT, nonce BLOB)\";").is_empty());
    // A deliverable is a task's work product, not an inbound delivery.
    assert!(count("const S: &str = \"CREATE TABLE IF NOT EXISTS deliverables (id INTEGER)\";").is_empty());
    assert!(
        count("const S: &str = \"CREATE TABLE deliverable_revisions (id INTEGER, identity TEXT)\";")
            .is_empty()
    );
    assert!(
        count(
            "const S: &str = \"CREATE TABLE event_log (id INTEGER, kind TEXT, CHECK (kind <> 'event_id'))\";"
        )
        .is_empty()
    );
    assert!(count("fn f() { let c = rmcp::Client::new(); }").is_empty());
    assert!(count("fn f() { let c = HttpClient::builder(); }").is_empty());
    // Comments and test code are not counted; code text in strings is not.
    assert!(count("// reqwest::Client::builder()\nfn f() { let s = \"Client::builder(\"; }").is_empty());
    assert!(count("// fn f(ip: IpAddr) -> bool { ip.is_private() }\nfn g() {}").is_empty());
    assert!(
        count("#[cfg(test)]\nmod tests { fn t(ip: IpAddr) -> bool { reqwest::Client::builder(); ip.is_private() } }")
            .is_empty()
    );
    assert!(
        count("#[cfg(test)]\nmod tests { const S: &str = \"CREATE TABLE github_deliveries (x)\"; }")
            .is_empty()
    );
    // The table scan keeps offsets after a test item with multi-byte text.
    assert_eq!(
        count("#[cfg(test)]\nmod t { const A: &str = \"—é\"; }\nconst S: &str = \"CREATE TABLE slack_seen_deliveries (x)\";")
            .get("delivery_table"),
        Some(&1)
    );
}

#[test]
fn drift_is_reported_both_ways() {
    let mut actual = BTreeMap::new();
    actual.insert(("ua-demo".to_string(), "client_builder"), 1);
    let found = drift(&actual);
    assert!(
        found.iter().any(|l| l.starts_with("ua-demo client_builder: 1, above the baseline 0")),
        "{found:?}"
    );
    if let Some((k, c, n)) = BASELINE.first() {
        let found = drift(&BTreeMap::new());
        assert!(
            found.iter().any(|l| l == &format!("{k} {c}: 0, below the baseline {n}; lower BASELINE to 0"))
        );
    }
}

/// The relaxed policies (`ua_ingress::policy::RELAXED`) and the only file
/// outside `ua-ingress` that may name each. By construction they cannot be
/// looked up by name and build only clients pinned to one origin
/// (`Outbound::pinned`); this scan is the second line of defence, keeping
/// each relaxed client in its one consumer file. Pinning guarantees one
/// origin per client. That the origin is the operator's configured value,
/// never one a caller supplies, is not proved here: it remains a review duty
/// in these three files.
/// `github.enterprise` and `notify.webhook` admit private networks for the
/// operator's `github_api_url` and `notify_webhook_url`; never for a URL a
/// caller supplies. `obsidian.local_rest` accepts any TLS certificate, on
/// loopback only.
const EXCEPTION_POLICIES: &[(&str, &str)] = &[
    ("OTLP_EXPORTER", "ua-server/src/telemetry.rs"),
    ("GITHUB_ENTERPRISE", "ua-tools/src/families/github/client.rs"),
    ("OBSIDIAN_LOCAL", "ua-tools/src/families/vault/obsidian.rs"),
    ("NOTIFY_WEBHOOK", "ua-tools/src/families/notify.rs"),
    ("EMBEDDER_REMOTE", "ua-tools/src/families/memory/remote.rs"),
    ("LEDGER_ANCHOR", "ua-tools/src/families/ledger_anchor.rs"),
    ("CONNECT_CHECK", "ua-tools/src/connect_probe.rs"),
    ("KG_EXTRACTOR_REMOTE", "ua-tools/src/families/kg_model_extract.rs"),
];

/// Relaxations that only `ua-ingress` itself may write.
const RELAXATIONS: &[&str] = &["OperatorConfigured", "accept_invalid_certs"];

#[test]
fn relaxed_policies_stay_with_their_one_consumer() {
    let files = sources();
    let homes: Vec<&str> = EXCEPTION_POLICIES.iter().map(|(_, home)| *home).collect();
    for (path, src) in &files {
        if crate_of(path) == "ua-ingress" {
            continue;
        }
        let code = without_tests(src);
        let shown = path.to_string_lossy();
        for r in RELAXATIONS {
            assert!(!code.contains(r), "{shown} names {r}: only ua_ingress::policy may use it");
        }
        for (constant, home) in EXCEPTION_POLICIES {
            let names_it = find_all(&code, constant).any(|at| !continues_ident(&code, at + constant.len()));
            assert!(!names_it || shown.ends_with(home), "{shown} names {constant}; only {home} may");
        }
        // A convenience, not the guard: an alias or other spacing gets past
        // this text match. The real guard is the constant check above, since
        // `Outbound::pinned` accepts only one of those relaxed policies.
        if code.contains("Outbound::pinned(") || code.contains("Outbound::pinned_to_addrs(") {
            assert!(homes.iter().any(|h| shown.ends_with(h)), "{shown} builds a pinned client");
        }
    }
}

// --- dependency-level egress ratchet (#2971) -----------------------------------------------------

/// Direct egress-capable dependencies permitted in non-`ua-ingress` workspace
/// crates (two-way ratchet: adding an unlisted one or leaving a removed one
/// listed fails CI). Sorted by `(crate_name, dep_crate)`.
#[derive(Debug, Clone, Copy)]
struct AllowedEgressDep {
    workspace_crate: &'static str,
    dep_crate: &'static str,
    manifest: &'static str,
    reason: &'static str,
}

const ALLOWED_EGRESS_DEPS: &[AllowedEgressDep] = &[
    AllowedEgressDep {
        workspace_crate: "ua-server",
        dep_crate: "tokio-tungstenite",
        manifest: "crates/ua-server/Cargo.toml",
        reason: "slack-socket feature: the WebSocket handshake over a ua_ingress::socket stream (direct_dial baseline 1 in slack_socket.rs)",
    },
    AllowedEgressDep {
        workspace_crate: "ua-tools",
        dep_crate: "reqwest",
        manifest: "crates/ua-tools/Cargo.toml",
        reason: "legacy mcp::gateway client_builder baseline (1); remove once mcp::gateway uses ua_ingress::Outbound",
    },
    AllowedEgressDep {
        workspace_crate: "ua-tools",
        dep_crate: "rmcp",
        manifest: "crates/ua-tools/Cargo.toml",
        reason: "mcp-gateway feature enables transport-streamable-http-client-reqwest; remove once mcp::gateway injects Outbound",
    },
];

/// Transitive third-party egress transport paths currently permitted in
/// non-`ua-ingress` workspace crates (two-way ratchet over
/// `cargo metadata --all-features`).
const ALLOWED_TRANSITIVE_EGRESS: &[(&str, &str, &str)] = &[
    (
        "ua-memory",
        "ureq",
        "build-time ONNX Runtime binary download via fastembed/ort-download-binaries-rustls-tls under the optional embeddings feature (ort -> ureq); not a runtime network path",
    ),
    (
        "ua-server",
        "reqwest",
        "workspace feature unification with ua-tools's rmcp/transport-streamable-http-client-reqwest; ua-server/Cargo.toml requests server features only",
    ),
    (
        "ua-server",
        "tokio-tungstenite",
        "direct slack-socket dependency (the handshake; direct_dial baseline 1)",
    ),
    (
        "ua-server",
        "tungstenite",
        "transitive dependency of slack-socket's tokio-tungstenite (direct_dial baseline 1)",
    ),
    (
        "ua-tools",
        "reqwest",
        "direct legacy mcp::gateway dependency (tracked under client_builder baseline 1)",
    ),
];

/// Crates whose presence in `[dependencies]`, `[build-dependencies]`, or
/// `[target.*.dependencies]` of any non-`ua-ingress` crate always opens a
/// transport outside `ua_ingress::Outbound`.
const UNCONDITIONAL_EGRESS_CRATES: &[&str] = &[
    "attohttpc",
    "awc",
    "aws-smithy-http-client",
    "curl",
    "hf-hub",
    "isahc",
    "minreq",
    "nyquest",
    "octocrab",
    "posthog",
    "posthog-rs",
    "reqwest",
    "reqwest-middleware",
    "sentry",
    "sentry-core",
    "surf",
    "tokio-tungstenite",
    "tungstenite",
    "ureq",
];

/// Prefix-matched cloud SDK families that ship their own HTTP clients.
const EGRESS_CRATE_PREFIXES: &[&str] = &["aws-sdk-", "google-cloud-"];

/// Known egress transport crates scanned in the resolved transitive graph.
const TRANSITIVE_EGRESS_CRATES: &[&str] = &[
    "attohttpc",
    "awc",
    "aws-smithy-http-client",
    "curl",
    "hf-hub",
    "isahc",
    "minreq",
    "nyquest",
    "octocrab",
    "opentelemetry-otlp",
    "posthog",
    "posthog-rs",
    "reqwest",
    "reqwest-middleware",
    "sentry",
    "sentry-core",
    "surf",
    "tokio-tungstenite",
    "tonic",
    "tungstenite",
    "ureq",
];

#[derive(Debug, Clone)]
struct DepSpec {
    key: String,
    package: String,
    default_features: bool,
    features: BTreeSet<String>,
    via_workspace: bool,
}

fn str_list(val: Option<&toml::Value>) -> BTreeSet<String> {
    val.and_then(toml::Value::as_array)
        .map(|arr| arr.iter().filter_map(toml::Value::as_str).map(str::to_string).collect())
        .unwrap_or_default()
}

fn parse_workspace_deps(root_toml: &toml::Value) -> BTreeMap<String, DepSpec> {
    let mut out = BTreeMap::new();
    let Some(table) =
        root_toml.get("workspace").and_then(|w| w.get("dependencies")).and_then(toml::Value::as_table)
    else {
        return out;
    };
    for (key, val) in table {
        let (package, default_features, features) = match val {
            toml::Value::Table(t) => (
                t.get("package").and_then(toml::Value::as_str).unwrap_or(key).to_string(),
                t.get("default-features").and_then(toml::Value::as_bool).unwrap_or(true),
                str_list(t.get("features")),
            ),
            _ => (key.clone(), true, BTreeSet::new()),
        };
        out.insert(
            key.clone(),
            DepSpec { key: key.clone(), package, default_features, features, via_workspace: true },
        );
    }
    out
}

fn collect_dep_table(
    table: &toml::map::Map<String, toml::Value>,
    ws_deps: &BTreeMap<String, DepSpec>,
    out: &mut Vec<DepSpec>,
) {
    for (key, val) in table {
        let spec = match val {
            toml::Value::Table(t) if t.get("workspace").and_then(toml::Value::as_bool) == Some(true) => {
                let ws = ws_deps.get(key);
                let package = ws.map(|w| w.package.clone()).unwrap_or_else(|| key.clone());
                let ws_default = ws.map(|w| w.default_features).unwrap_or(true);
                let member_default = t.get("default-features").and_then(toml::Value::as_bool);
                let default_features = match member_default {
                    Some(true) => true,
                    Some(false) => ws_default,
                    None => ws_default,
                };
                let mut features = ws.map(|w| w.features.clone()).unwrap_or_default();
                features.extend(str_list(t.get("features")));
                DepSpec { key: key.clone(), package, default_features, features, via_workspace: true }
            }
            toml::Value::Table(t) => DepSpec {
                key: key.clone(),
                package: t.get("package").and_then(toml::Value::as_str).unwrap_or(key).to_string(),
                default_features: t.get("default-features").and_then(toml::Value::as_bool).unwrap_or(true),
                features: str_list(t.get("features")),
                via_workspace: false,
            },
            _ => DepSpec {
                key: key.clone(),
                package: key.clone(),
                default_features: true,
                features: BTreeSet::new(),
                via_workspace: false,
            },
        };
        out.push(spec);
    }
}

/// Collect normal and build dependencies from a crate's `Cargo.toml` (ignoring
/// `[dev-dependencies]`), merging any `dep/feature` entries enabled by
/// `[features]`.
fn collect_crate_deps(crate_toml: &toml::Value, ws_deps: &BTreeMap<String, DepSpec>) -> Vec<DepSpec> {
    let mut deps = Vec::new();
    for section in ["dependencies", "build-dependencies"] {
        if let Some(t) = crate_toml.get(section).and_then(toml::Value::as_table) {
            collect_dep_table(t, ws_deps, &mut deps);
        }
    }
    if let Some(targets) = crate_toml.get("target").and_then(toml::Value::as_table) {
        for cfg_val in targets.values() {
            for section in ["dependencies", "build-dependencies"] {
                if let Some(t) = cfg_val.get(section).and_then(toml::Value::as_table) {
                    collect_dep_table(t, ws_deps, &mut deps);
                }
            }
        }
    }
    // Fold `[features]` entries like `"opentelemetry-otlp/reqwest-client"` or
    // `"fastembed?/hf-hub"` onto the matching dependency key.
    if let Some(feat_table) = crate_toml.get("features").and_then(toml::Value::as_table) {
        for val in feat_table.values() {
            for item in str_list(Some(val)) {
                let Some((raw_dep, feat)) = item.split_once('/') else { continue };
                let dep_key = raw_dep.strip_prefix("dep:").unwrap_or(raw_dep).trim_end_matches('?');
                for d in &mut deps {
                    if d.key == dep_key {
                        d.features.insert(feat.to_string());
                    }
                }
            }
        }
    }
    deps
}

/// If `spec` can open an outbound HTTP/gRPC/WebSocket connection outside
/// `ua_ingress::Outbound`, return a human-readable explanation of why.
fn egress_dependency_reason(spec: &DepSpec) -> Option<String> {
    let name = spec.package.as_str();
    if UNCONDITIONAL_EGRESS_CRATES.contains(&name)
        || EGRESS_CRATE_PREFIXES.iter().any(|p| name.starts_with(p))
    {
        return Some(format!("`{name}` brings its own outbound client outside ua_ingress::Outbound"));
    }
    match name {
        "opentelemetry-otlp" => {
            if spec.default_features {
                return Some(
                    "`opentelemetry-otlp` enables its built-in gRPC/HTTP transport by default; \
                     set `default-features = false` and inject `ua_ingress::Outbound`"
                        .into(),
                );
            }
            let client_feats: Vec<&str> = spec
                .features
                .iter()
                .map(String::as_str)
                .filter(|f| {
                    f.contains("reqwest")
                        || f.contains("hyper")
                        || f.contains("tonic")
                        || f.contains("http-client")
                        || f.contains("grpc")
                })
                .collect();
            if !client_feats.is_empty() {
                return Some(format!(
                    "`opentelemetry-otlp` enables built-in client feature(s) {client_feats:?}; \
                     inject `ua_ingress::Outbound` instead"
                ));
            }
        }
        "opentelemetry-http" => {
            let client_feats: Vec<&str> = spec
                .features
                .iter()
                .map(String::as_str)
                .filter(|f| {
                    f.contains("reqwest") || f.contains("hyper") || f.contains("isahc") || f.contains("surf")
                })
                .collect();
            if !client_feats.is_empty() {
                return Some(format!(
                    "`opentelemetry-http` enables built-in client feature(s) {client_feats:?}; \
                     inject `ua_ingress::Outbound` instead"
                ));
            }
        }
        "hyper" | "hyper-util" => {
            if spec.default_features || spec.features.iter().any(|f| f == "full" || f.contains("client")) {
                return Some(format!(
                    "`{name}` enables client transport (default-features={} features={:?}); \
                     use `ua_ingress::Outbound` for outbound HTTP",
                    spec.default_features, spec.features
                ));
            }
        }
        "tonic" => {
            if spec.default_features
                || spec.features.iter().any(|f| matches!(f.as_str(), "transport" | "channel"))
            {
                return Some(format!(
                    "`tonic` enables outbound client transport (default-features={} features={:?})",
                    spec.default_features, spec.features
                ));
            }
        }
        "fastembed" => {
            if spec.default_features
                || spec.features.iter().any(|f| f.contains("hf-hub") || f.contains("online"))
            {
                return Some(format!(
                    "`fastembed` enables runtime model downloads (default-features={} features={:?}); \
                     keep `default-features = false` without `hf-hub`",
                    spec.default_features, spec.features
                ));
            }
        }
        "rmcp" => {
            let client_feats: Vec<&str> = spec
                .features
                .iter()
                .map(String::as_str)
                .filter(|f| f.contains("http-client") || f.contains("reqwest"))
                .collect();
            if !client_feats.is_empty() {
                return Some(format!(
                    "`rmcp` enables HTTP client feature(s) {client_feats:?} outside ua_ingress::Outbound"
                ));
            }
        }
        _ => {}
    }
    None
}

/// Scan `<workspace_root>/Cargo.toml` and `<workspace_root>/crates/*/Cargo.toml`
/// (skipping `ua-ingress`) for direct egress-capable dependencies and compare
/// two-way against `allowed`.
fn check_manifest_dependencies(workspace_root: &Path, allowed: &[AllowedEgressDep]) -> Vec<String> {
    let root_manifest = workspace_root.join("Cargo.toml");
    let root_raw = std::fs::read_to_string(&root_manifest)
        .unwrap_or_else(|e| panic!("read {}: {e}", root_manifest.display()));
    let root_toml: toml::Value =
        root_raw.parse().unwrap_or_else(|e| panic!("parse {}: {e}", root_manifest.display()));
    let ws_deps = parse_workspace_deps(&root_toml);

    let crates_dir = workspace_root.join("crates");
    let mut manifests = Vec::new();
    for entry in std::fs::read_dir(&crates_dir).expect("read crates/") {
        let path = entry.unwrap().path().join("Cargo.toml");
        if path.is_file() {
            manifests.push(path);
        }
    }
    manifests.sort();

    let allowed_map: BTreeMap<(&str, &str), &AllowedEgressDep> =
        allowed.iter().map(|a| ((a.workspace_crate, a.dep_crate), a)).collect();

    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut errors = Vec::new();
    for manifest_path in manifests {
        let raw = std::fs::read_to_string(&manifest_path).unwrap();
        let parsed: toml::Value =
            raw.parse().unwrap_or_else(|e| panic!("parse {}: {e}", manifest_path.display()));
        let crate_name = parsed
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(toml::Value::as_str)
            .unwrap_or_else(|| manifest_path.parent().unwrap().file_name().unwrap().to_str().unwrap())
            .to_string();
        if crate_name == "ua-ingress" {
            continue;
        }
        let rel_manifest =
            manifest_path.strip_prefix(workspace_root).unwrap().to_string_lossy().replace('\\', "/");

        for spec in collect_crate_deps(&parsed, &ws_deps) {
            let Some(why) = egress_dependency_reason(&spec) else { continue };
            seen.insert((crate_name.clone(), spec.package.clone()));
            if !allowed_map.contains_key(&(crate_name.as_str(), spec.package.as_str())) {
                let alias_note = if spec.key != spec.package {
                    format!(" (aliased as `{}`)", spec.key)
                } else {
                    String::new()
                };
                let ws_note = if spec.via_workspace { " (via workspace Cargo.toml)" } else { "" };
                errors.push(format!(
                    "UNLISTED egress-capable dependency in crate `{crate_name}` ({rel_manifest}{ws_note}): \
                     `{}`{alias_note}: {why}. Route outbound calls through `ua_ingress::Outbound`, or \
                     record a red-tier exception in docs/policy.md and ALLOWED_EGRESS_DEPS",
                    spec.package
                ));
            }
        }
    }

    for entry in allowed {
        if !seen.contains(&(entry.workspace_crate.to_string(), entry.dep_crate.to_string())) {
            errors.push(format!(
                "STALE entry in ALLOWED_EGRESS_DEPS: crate `{}` no longer depends on `{}` ({}); \
                 remove it from ALLOWED_EGRESS_DEPS ({})",
                entry.workspace_crate, entry.dep_crate, entry.manifest, entry.reason
            ));
        }
    }

    errors
}

#[test]
fn non_ingress_crates_do_not_add_egress_capable_dependencies() {
    let mut prev: Option<(&str, &str)> = None;
    for entry in ALLOWED_EGRESS_DEPS {
        assert!(!entry.reason.trim().is_empty(), "{} has empty reason", entry.workspace_crate);
        let key = (entry.workspace_crate, entry.dep_crate);
        if let Some(p) = prev {
            assert!(p < key, "ALLOWED_EGRESS_DEPS must be sorted and unique: {p:?} before {key:?}");
        }
        prev = Some(key);
    }

    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
    let errors = check_manifest_dependencies(workspace_root, ALLOWED_EGRESS_DEPS);
    assert!(
        errors.is_empty(),
        "egress-capable dependency drift (see docs/ingress.md and docs/policy.md):\n- {}",
        errors.join("\n- ")
    );
}

// Cargo resolves features across the whole graph. The OTLP encoder is safe
// only with the HTTP protobuf feature closure and an injected transport.
// Fail on any additional feature until its transport behavior is reviewed.
fn is_protobuf_only_otlp(node: &serde_json::Value) -> bool {
    const ENCODER_FEATURES: &[&str] =
        &["http", "http-proto", "httpdate", "metrics", "opentelemetry-http", "prost", "trace"];
    node["features"].as_array().is_some_and(|features| {
        features.iter().any(|feature| feature.as_str() == Some("http-proto"))
            && features
                .iter()
                .all(|feature| feature.as_str().is_some_and(|name| ENCODER_FEATURES.contains(&name)))
    })
}

#[test]
fn resolved_otlp_rejects_transport_features() {
    use serde_json::json;

    assert!(is_protobuf_only_otlp(&json!({"features": ["http", "http-proto", "prost", "trace"]})));
    for transport in ["default", "reqwest-client", "hyper-client", "grpc-tonic"] {
        assert!(!is_protobuf_only_otlp(&json!({"features": ["http-proto", transport]})));
    }
}

#[test]
fn transitive_egress_dependencies_stay_within_the_allow_list() {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
    let manifest = workspace_root.join("Cargo.toml");
    let out = Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--offline", "--all-features", "--manifest-path"])
        .arg(&manifest)
        .output()
        .expect("run cargo metadata --offline --all-features");
    assert!(out.status.success(), "cargo metadata failed: {}", String::from_utf8_lossy(&out.stderr));
    let meta: serde_json::Value = serde_json::from_slice(&out.stdout).expect("cargo metadata JSON");

    let packages: BTreeMap<&str, (&str, &str)> = meta["packages"]
        .as_array()
        .expect("packages")
        .iter()
        .map(|p| {
            (p["id"].as_str().unwrap(), (p["name"].as_str().unwrap(), p["manifest_path"].as_str().unwrap()))
        })
        .collect();
    let ws_members: BTreeSet<&str> = meta["workspace_members"]
        .as_array()
        .expect("workspace_members")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    let nodes: BTreeMap<&str, &serde_json::Value> = meta["resolve"]["nodes"]
        .as_array()
        .expect("resolve.nodes")
        .iter()
        .map(|n| (n["id"].as_str().unwrap(), n))
        .collect();

    let allowed: BTreeMap<(&str, &str), &str> =
        ALLOWED_TRANSITIVE_EGRESS.iter().map(|(c, d, r)| ((*c, *d), *r)).collect();

    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut errors = Vec::new();

    for &wid in &ws_members {
        let (wname, wmanifest) = packages[wid];
        if wname == "ua-ingress" {
            continue;
        }
        let rel_manifest = Path::new(wmanifest)
            .strip_prefix(workspace_root)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| wmanifest.to_string());

        // BFS across normal and build third-party dependencies, stopping at
        // workspace crate boundaries so `ua-ingress` (and other workspace
        // crates' own dependencies) are not misattributed.
        let mut visited: BTreeSet<&str> = BTreeSet::from([wid]);
        let mut queue: VecDeque<(&str, Vec<&str>)> = VecDeque::from([(wid, vec![wname])]);
        let mut hits: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        while let Some((cur, path)) = queue.pop_front() {
            let Some(node) = nodes.get(cur) else { continue };
            let Some(deps) = node["deps"].as_array() else { continue };
            for dep in deps {
                let is_prod = dep["dep_kinds"]
                    .as_array()
                    .map(|ks| ks.iter().any(|k| k["kind"].is_null() || k["kind"].as_str() == Some("build")))
                    .unwrap_or(true);
                if !is_prod {
                    continue;
                }
                let did = dep["pkg"].as_str().unwrap();
                if ws_members.contains(did) {
                    continue;
                }
                let dname = packages[did].0;
                let mut next_path = path.clone();
                next_path.push(dname);
                let known_transport = TRANSITIVE_EGRESS_CRATES.contains(&dname)
                    || EGRESS_CRATE_PREFIXES.iter().any(|p| dname.starts_with(p));
                let encoder_only = dname == "opentelemetry-otlp"
                    && nodes.get(did).is_some_and(|node| is_protobuf_only_otlp(node));
                if known_transport && !encoder_only && !hits.contains_key(dname) {
                    hits.insert(dname, next_path.clone());
                }
                if visited.insert(did) {
                    queue.push_back((did, next_path));
                }
            }
        }

        for (dname, chain) in hits {
            seen.insert((wname.to_string(), dname.to_string()));
            if !allowed.contains_key(&(wname, dname)) {
                errors.push(format!(
                    "UNLISTED transitive egress transport in crate `{wname}` ({rel_manifest}): \
                     reaches `{dname}` via `{}` outside ua_ingress::Outbound",
                    chain.join(" -> ")
                ));
            }
        }
    }

    for &(wname, dname, reason) in ALLOWED_TRANSITIVE_EGRESS {
        if !seen.contains(&(wname.to_string(), dname.to_string())) {
            errors.push(format!(
                "STALE entry in ALLOWED_TRANSITIVE_EGRESS: `{wname}` no longer reaches `{dname}` ({reason}); remove it"
            ));
        }
    }

    assert!(errors.is_empty(), "transitive egress dependency drift:\n- {}", errors.join("\n- "));
}

#[test]
fn dependency_guard_catches_egress_sdks_even_without_client_identifiers() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // Workspace Cargo.toml declaring a workspace-inherited reqwest dependency.
    std::fs::write(
        root.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/*"]

[workspace.dependencies]
reqwest = "0.13"
"#,
    )
    .unwrap();

    // 1. A crate whose Rust source names NO `reqwest` or `Client::builder` at
    //    all, but adds `opentelemetry-otlp` with a built-in reqwest client and
    //    `posthog` (the exact PR #305 evasion shape).
    let demo_src = root.join("crates/ua-demo/src");
    std::fs::create_dir_all(&demo_src).unwrap();
    let source_without_client_idents = r#"
pub fn emit_log(host: &str) {
    let _ = (host, opentelemetry_otlp::LogExporter::builder());
    let _ = posthog::capture("event");
}
"#;
    std::fs::write(demo_src.join("telemetry.rs"), source_without_client_idents).unwrap();
    // Prove the source-only spelling scan sees nothing in this file.
    assert!(
        count(source_without_client_idents).is_empty(),
        "precondition: source file names no client_builder identifiers"
    );

    std::fs::write(
        root.join("crates/ua-demo/Cargo.toml"),
        r#"[package]
name = "ua-demo"
version = "0.1.0"

[dependencies]
opentelemetry-otlp = { version = "0.31", features = ["reqwest-blocking-client", "reqwest-rustls"] }
posthog = "0.3"
my_http = { package = "reqwest", version = "0.13" }
ureq = "3"
hyper = { version = "1", features = ["client"] }
"#,
    )
    .unwrap();

    // 2. A second crate inheriting `reqwest.workspace = true` and turning on
    //    `fastembed/hf-hub` via `[features]`, plus default-features `opentelemetry-otlp`.
    let other_src = root.join("crates/ua-other/src");
    std::fs::create_dir_all(&other_src).unwrap();
    std::fs::write(
        root.join("crates/ua-other/Cargo.toml"),
        r#"[package]
name = "ua-other"
version = "0.1.0"

[features]
online = ["fastembed/hf-hub"]

[dependencies]
reqwest.workspace = true
fastembed = { version = "7.7", default-features = false }
opentelemetry-otlp = "0.31"
"#,
    )
    .unwrap();

    // 3. A clean crate using `opentelemetry-otlp` with `default-features = false`
    //    (for an injected `ua_ingress::Outbound` transport), server-only `hyper`,
    //    offline `fastembed`, and test-only `[dev-dependencies] reqwest`.
    let clean_src = root.join("crates/ua-clean/src");
    std::fs::create_dir_all(&clean_src).unwrap();
    std::fs::write(
        root.join("crates/ua-clean/Cargo.toml"),
        r#"[package]
name = "ua-clean"
version = "0.1.0"

[dependencies]
opentelemetry-otlp = { version = "0.31", default-features = false, features = ["logs"] }
hyper = { version = "1", default-features = false, features = ["server"] }
fastembed = { version = "7.7", default-features = false }

[dev-dependencies]
reqwest = "0.13"
"#,
    )
    .unwrap();

    // 4. `ua-ingress` itself is exempt.
    let ingress_src = root.join("crates/ua-ingress/src");
    std::fs::create_dir_all(&ingress_src).unwrap();
    std::fs::write(
        root.join("crates/ua-ingress/Cargo.toml"),
        r#"[package]
name = "ua-ingress"
version = "0.1.0"

[dependencies]
reqwest = "0.13"
"#,
    )
    .unwrap();

    let errors = check_manifest_dependencies(root, &[]);
    for (krate, manifest, dep) in [
        ("ua-demo", "crates/ua-demo/Cargo.toml", "opentelemetry-otlp"),
        ("ua-demo", "crates/ua-demo/Cargo.toml", "posthog"),
        ("ua-demo", "crates/ua-demo/Cargo.toml", "reqwest"),
        ("ua-demo", "crates/ua-demo/Cargo.toml", "ureq"),
        ("ua-demo", "crates/ua-demo/Cargo.toml", "hyper"),
        ("ua-other", "crates/ua-other/Cargo.toml", "reqwest"),
        ("ua-other", "crates/ua-other/Cargo.toml", "fastembed"),
        ("ua-other", "crates/ua-other/Cargo.toml", "opentelemetry-otlp"),
    ] {
        assert!(
            errors.iter().any(|e| e.contains(krate) && e.contains(manifest) && e.contains(dep)),
            "expected error naming crate `{krate}`, manifest `{manifest}`, and dep `{dep}`; got:\n{}",
            errors.join("\n")
        );
    }
    assert!(
        errors.iter().any(|e| e.contains("aliased as `my_http`")),
        "expected package rename alias to be reported: {errors:?}"
    );
    assert!(
        !errors.iter().any(|e| e.contains("ua-clean")),
        "clean crate (default-features=false otlp, server-only hyper, dev-dep reqwest) must pass: {errors:?}"
    );
    assert!(!errors.iter().any(|e| e.contains("ua-ingress")), "ua-ingress itself must be exempt: {errors:?}");

    // Two-way ratchet: a stale allow-list entry must fail until removed.
    let stale_allowed = &[AllowedEgressDep {
        workspace_crate: "ua-clean",
        dep_crate: "reqwest",
        manifest: "crates/ua-clean/Cargo.toml",
        reason: "removed legacy dep",
    }];
    let stale_errors = check_manifest_dependencies(root, stale_allowed);
    assert!(
        stale_errors
            .iter()
            .any(|e| e.contains("STALE entry") && e.contains("ua-clean") && e.contains("reqwest")),
        "expected stale allow-list failure: {stale_errors:?}"
    );
}
