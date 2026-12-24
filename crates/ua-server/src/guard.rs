//! Browser-facing request guard for `/`, `/api`, `/ui`, `/login`, `/logout` and `/oauth`.
//!
//! - DNS rebinding: a request naming a host that is neither in
//!   `allowed_hosts` nor the host of `public_url` is refused, and each
//!   refused host is logged once at warn level. The names checked are the
//!   `Host` header and the request target's authority: HTTP/2 carries the
//!   host in the `:authority` pseudo-header (`uri().authority()`) and may
//!   send no `Host` at all, and an HTTP/1.1 absolute-form target carries one
//!   too. Every name present must be allowed. (A request naming no host
//!   cannot come from a browser and is let through.)
//! - CSRF on the JSON API: a state-changing `/api` request must not be
//!   cross-site (`Sec-Fetch-Site`, `Origin`), and a body must be sent as
//!   `application/json`, which a cross-site page cannot do without a CORS
//!   preflight this server never grants (except the signed Slack routes,
//!   which take a form and no credential). The `/ui` forms have their own
//!   CSRF check (`ui::csrf`), and `POST /login/link` and a `POST /logout`
//!   without a live session, which have no session to hold a token, check
//!   their origin with `same_origin_form`.

use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};

use axum::extract::{Request, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use ua_core::Config;

use crate::AppState;

/// Refused hosts already logged; bounded so a flood of names cannot grow it.
static LOGGED_HOSTS: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Mutex::default);
const LOGGED_HOSTS_MAX: usize = 256;

fn header_str<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

/// `host[:port]` or `[v6]:port` without the port, lower-cased, without the
/// trailing dot of a fully qualified name (`hub.example.com.` names the same
/// host as `hub.example.com`).
fn host_only(raw: &str) -> String {
    let raw = raw.trim().to_ascii_lowercase();
    if let Some(rest) = raw.strip_prefix('[') {
        return rest.split(']').next().unwrap_or("").to_string();
    }
    let host = match raw.rsplit_once(':') {
        Some((h, port)) if port.chars().all(|c| c.is_ascii_digit()) && !h.contains(':') => h.to_string(),
        _ => raw,
    };
    match host.strip_suffix('.') {
        Some(h) if !h.is_empty() && !h.ends_with('.') => h.to_string(),
        _ => host,
    }
}

fn refuse(status: StatusCode, msg: &str) -> Response {
    let body = serde_json::json!({ "ok": false, "error": "request_refused", "message": msg });
    (status, axum::Json(body)).into_response()
}

/// Every host the request names: its `Host` header and its target's
/// authority (HTTP/2 `:authority`, or an absolute-form HTTP/1.1 target).
fn named_hosts<'a>(h: &'a HeaderMap, uri: &'a Uri) -> Vec<&'a str> {
    let mut named = Vec::with_capacity(2);
    if let Some(host) = header_str(h, header::HOST.as_str()) {
        named.push(host);
    }
    if let Some(authority) = uri.authority() {
        named.push(authority.host());
    }
    named
}

/// Whether every host the request names is allowed. A request naming none
/// (not a browser) passes.
pub fn host_allowed(allowed: &[String], h: &HeaderMap, uri: &Uri) -> bool {
    named_hosts(h, uri).into_iter().all(|host| {
        let host = host_only(host);
        allowed.iter().any(|a| host_only(a) == host)
    })
}

/// `host[:port]` the request was sent to, for comparing with `Origin`: the
/// `Host` header, else the HTTP/2 `:authority`.
pub(crate) fn request_authority<'a>(h: &'a HeaderMap, uri: &'a Uri) -> Option<&'a str> {
    header_str(h, header::HOST.as_str()).or_else(|| uri.authority().map(|a| a.as_str()))
}

/// `allowed_hosts` plus the host of `public_url`, when it is set.
pub fn effective_allowed_hosts(cfg: &Config) -> Vec<String> {
    let mut hosts = cfg.allowed_hosts.clone();
    if let Some(h) = cfg
        .public_url
        .as_deref()
        .and_then(|u| url::Url::parse(u).ok())
        .and_then(|u| u.host_str().map(|h| h.trim_start_matches('[').trim_end_matches(']').to_string()))
    {
        hosts.push(h);
    }
    hosts
}

/// True the first time `host` is seen (so it is logged once).
fn first_refusal(host: &str) -> bool {
    let Ok(mut seen) = LOGGED_HOSTS.lock() else { return false };
    if seen.contains(host) || seen.len() >= LOGGED_HOSTS_MAX {
        return false;
    }
    seen.insert(host.to_string())
}

/// Whether `authority` (`host[:port]` from `Host`, `:authority`, or a trusted
/// `X-Forwarded-Host`) matches the host and port of parsed `origin` (with
/// default ports and case normalized).
fn origin_matches_authority(origin: &url::Url, authority: &str) -> bool {
    if !matches!(origin.scheme(), "http" | "https")
        || authority.is_empty()
        || authority.contains(['@', '/', '?', '#', '\\'])
    {
        return false;
    }
    url::Url::parse(&format!("{}://{authority}/", origin.scheme())).is_ok_and(|a| {
        a.host() == origin.host() && a.port_or_known_default() == origin.port_or_known_default()
    })
}

/// Refuse cross-site requests by `Sec-Fetch-Site` and `Origin`. `Origin`
/// must name the host the request was sent to (`Host` or HTTP/2 `:authority`),
/// a trusted proxy's `X-Forwarded-Host`, or the origin of `public_url` —
/// matching `ui::csrf::check_origin` so proxied `/api` browser requests work
/// the same way as `/ui` requests (#2940).
fn same_origin(h: &HeaderMap, uri: &Uri, cfg: &Config, peer_ip: Option<std::net::IpAddr>) -> bool {
    if header_str(h, "sec-fetch-site") == Some("cross-site") {
        return false;
    }
    let Some(origin_raw) = header_str(h, header::ORIGIN.as_str()) else { return true };
    let Ok(origin) = url::Url::parse(origin_raw) else { return false };
    let names = |host: &str| origin_matches_authority(&origin, host);
    let proxy_trusted = crate::proxy::is_trusted(cfg, peer_ip);
    let public = cfg.public_url.as_deref().and_then(|u| url::Url::parse(u).ok());
    request_authority(h, uri).is_some_and(names)
        || (proxy_trusted && crate::proxy::forwarded_last(h, "x-forwarded-host").is_some_and(names))
        || public.is_some_and(|p| p.origin().is_tuple() && origin.origin() == p.origin())
}

/// Whether a sign-in or sign-out form POST comes from this hub's own page.
/// There is no session, so no CSRF token can vouch for the request and the browser's
/// headers decide, more strictly than in [`same_origin`]:
///
/// - `Sec-Fetch-Site`, when sent, must be `same-origin` (`same-site`, another
///   port or subdomain, is refused too). It then excuses `Origin: null`, which
///   a page under `Referrer-Policy: no-referrer` sends to its own origin, but
///   not an `Origin` naming another host.
/// - Without it (browsers omit it over plain HTTP to anything but loopback),
///   `Origin` must pass [`same_origin`]; `null` does not.
/// - With neither header the request passes: browsers send `Origin` on every
///   cross-origin POST, so this is a command-line client.
///
/// A repeated or unreadable header is refused.
pub(crate) fn same_origin_form(
    h: &HeaderMap,
    uri: &Uri,
    cfg: &Config,
    peer_ip: Option<std::net::IpAddr>,
) -> bool {
    for name in ["sec-fetch-site", header::ORIGIN.as_str()] {
        let mut values = h.get_all(name).iter();
        if values.next().is_some_and(|v| v.to_str().is_err()) || values.next().is_some() {
            return false;
        }
    }
    match header_str(h, "sec-fetch-site") {
        Some("same-origin") if header_str(h, header::ORIGIN.as_str()) == Some("null") => true,
        Some("same-origin") | None => same_origin(h, uri, cfg, peer_ip),
        Some(_) => false,
    }
}

fn has_body(h: &HeaderMap) -> bool {
    match header_str(h, header::CONTENT_LENGTH.as_str()) {
        Some(n) => n.trim() != "0",
        None => h.contains_key(header::TRANSFER_ENCODING) || h.contains_key(header::CONTENT_TYPE),
    }
}

fn is_json(h: &HeaderMap) -> bool {
    header_str(h, header::CONTENT_TYPE.as_str()).is_some_and(|c| {
        let mime = c.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
        mime == "application/json" || (mime.starts_with("application/") && mime.ends_with("+json"))
    })
}

pub async fn protect(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let path = req.uri().path();
    let api = path == "/api" || path.starts_with("/api/");
    let ui = path == "/ui" || path.starts_with("/ui/");
    let auth_flow = path == "/login"
        || path.starts_with("/login/")
        || path == "/logout"
        || path == "/oauth"
        || path.starts_with("/oauth/");
    // `/` only redirects to `/ui`, but it answers before authentication.
    let bare = path == "/";
    if !(api || ui || auth_flow || bare) {
        return next.run(req).await;
    }
    let cfg = state.hub.cfg();
    let h = req.headers();
    if !host_allowed(&effective_allowed_hosts(cfg), h, req.uri()) {
        let host: String =
            named_hosts(h, req.uri()).join(" ").chars().filter(|c| !c.is_control()).take(255).collect();
        if first_refusal(&host) {
            tracing::warn!(host = %host, "refused a request for a host outside allowed_hosts and public_url; \
                add it to allowed_hosts if this hub is reached by that name (logged once per host)");
        }
        return refuse(StatusCode::FORBIDDEN, "host not allowed (add it to allowed_hosts)");
    }
    let safe = matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if api && !safe {
        let peer_ip = crate::proxy::peer_ip(req.extensions());
        if !same_origin(h, req.uri(), cfg, peer_ip) {
            return refuse(StatusCode::FORBIDDEN, "cross-site request");
        }
        // Slack sends slash commands as a form. Those routes take no cookie
        // or bearer, so a cross-site form gains nothing; they authenticate by
        // signature over the raw body.
        if has_body(h) && !is_json(h) && !crate::slack_api::is_slack_path(path) {
            return refuse(StatusCode::UNSUPPORTED_MEDIA_TYPE, "send the body as application/json");
        }
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_matching_ignores_port_and_case() {
        let allowed = vec!["localhost".to_string(), "127.0.0.1".into(), "::1".into()];
        let mut h = HeaderMap::new();
        let uri = Uri::from_static("/api/whoami");
        for (host, ok) in [
            ("localhost:8765", true),
            ("LOCALHOST", true),
            ("127.0.0.1:1", true),
            ("[::1]:8765", true),
            ("evil.example.com", false),
            ("localhost.evil.example.com:8765", false),
        ] {
            h.insert(header::HOST, host.parse().unwrap());
            assert_eq!(host_allowed(&allowed, &h, &uri), ok, "{host}");
        }
    }

    #[test]
    fn public_url_host_is_allowed_automatically() {
        let mut cfg = Config::for_home(std::env::temp_dir());
        cfg.public_url = Some("https://hub.example.com".into());
        let allowed = effective_allowed_hosts(&cfg);
        let mut h = HeaderMap::new();
        let uri = Uri::from_static("/api/whoami");
        h.insert(header::HOST, "hub.example.com".parse().unwrap());
        assert!(host_allowed(&allowed, &h, &uri));
        h.insert(header::HOST, "other.example.com".parse().unwrap());
        assert!(!host_allowed(&allowed, &h, &uri));
        cfg.public_url = Some("http://[::1]:8765".into());
        assert!(effective_allowed_hosts(&cfg).contains(&"::1".to_string()));
    }

    /// HTTP/2 names the host in `:authority` (the URI) and may send no
    /// `Host`: the same allowlist applies. When both are present, both must
    /// be allowed.
    #[test]
    fn the_http2_authority_is_checked_like_host() {
        let allowed = vec!["localhost".to_string(), "::1".into(), "hub.example.com".into()];
        let none = HeaderMap::new();
        for (uri, ok) in [
            ("https://hub.example.com/api/whoami", true),
            ("https://hub.example.com:8443/ui", true),
            ("http://[::1]:8765/ui", true),
            ("https://rebound.example.net/api/whoami", false),
            ("https://user@rebound.example.net/api/whoami", false),
            ("/api/whoami", true),
        ] {
            assert_eq!(host_allowed(&allowed, &none, &uri.parse().unwrap()), ok, "{uri}");
        }
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "hub.example.com".parse().unwrap());
        let rebound: Uri = "https://rebound.example.net/api/whoami".parse().unwrap();
        assert!(!host_allowed(&allowed, &h, &rebound), "an allowed Host does not excuse the authority");
        h.insert(header::HOST, "rebound.example.net".parse().unwrap());
        let good: Uri = "https://hub.example.com/api/whoami".parse().unwrap();
        assert!(!host_allowed(&allowed, &h, &good), "an allowed authority does not excuse the Host");
        // Origin comparison uses the authority when there is no Host header.
        let cfg = Config::for_home(std::env::temp_dir());
        let mut o = HeaderMap::new();
        o.insert(header::ORIGIN, "https://hub.example.com".parse().unwrap());
        assert!(same_origin(&o, &good, &cfg, None));
        o.insert(header::ORIGIN, "https://rebound.example.net".parse().unwrap());
        assert!(!same_origin(&o, &good, &cfg, None));
    }

    /// Proxied `/api` requests honor `public_url` and trusted `X-Forwarded-Host`
    /// while refusing untrusted `X-Forwarded-Host` (#2940).
    #[test]
    fn same_origin_matches_public_url_and_trusted_proxy_forwarded_host() {
        let mut cfg = Config::for_home(std::env::temp_dir());
        cfg.public_url = Some("https://hub.example.com".into());
        cfg.trusted_proxies = vec!["10.0.0.1".into()];
        let uri = Uri::from_static("/api/tools/task_list");

        // Rewritten Host: localhost:8765 with Origin matching public_url -> allowed.
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "localhost:8765".parse().unwrap());
        h.insert(header::ORIGIN, "https://hub.example.com".parse().unwrap());
        assert!(same_origin(&h, &uri, &cfg, None));
        // Wrong scheme against https public_url -> refused.
        h.insert(header::ORIGIN, "http://hub.example.com".parse().unwrap());
        assert!(!same_origin(&h, &uri, &cfg, None));

        // Trusted proxy X-Forwarded-Host -> allowed; untrusted peer -> refused.
        let mut xf = HeaderMap::new();
        xf.insert(header::HOST, "localhost:8765".parse().unwrap());
        xf.insert("x-forwarded-host", "proxy.example.com:8443".parse().unwrap());
        xf.insert(header::ORIGIN, "https://proxy.example.com:8443".parse().unwrap());
        let trusted: std::net::IpAddr = "10.0.0.1".parse().unwrap();
        let untrusted: std::net::IpAddr = "10.0.0.2".parse().unwrap();
        assert!(same_origin(&xf, &uri, &cfg, Some(trusted)));
        assert!(!same_origin(&xf, &uri, &cfg, Some(untrusted)));
        assert!(!same_origin(&xf, &uri, &cfg, None));

        // Case and default port normalization against Host.
        let mut norm = HeaderMap::new();
        norm.insert(header::HOST, "HUB.EXAMPLE.COM:443".parse().unwrap());
        norm.insert(header::ORIGIN, "https://hub.example.com".parse().unwrap());
        assert!(same_origin(&norm, &uri, &Config::for_home(std::env::temp_dir()), None));
    }

    /// A sign-in form behind a proxy: a rewritten `Host` needs `public_url` or
    /// a trusted `X-Forwarded-Host`, and `Sec-Fetch-Site: same-origin` does
    /// not excuse an `Origin` naming another host (#3205).
    #[test]
    fn same_origin_form_behind_a_proxy_and_with_malformed_headers() {
        let uri = Uri::from_static("/login/link");
        let mut cfg = Config::for_home(std::env::temp_dir());
        cfg.trusted_proxies = vec!["10.0.0.1".into()];
        let trusted: std::net::IpAddr = "10.0.0.1".parse().unwrap();
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "localhost:8765".parse().unwrap());
        h.insert("x-forwarded-host", "hub.example.com".parse().unwrap());
        h.insert(header::ORIGIN, "https://hub.example.com".parse().unwrap());
        for site in [None, Some("same-origin")] {
            if let Some(site) = site {
                h.insert("sec-fetch-site", site.parse().unwrap());
            }
            assert!(same_origin_form(&h, &uri, &cfg, Some(trusted)), "{site:?}");
            assert!(!same_origin_form(&h, &uri, &cfg, None), "{site:?}");
            let mut public = cfg.clone();
            public.public_url = Some("https://hub.example.com".into());
            assert!(same_origin_form(&h, &uri, &public, None), "{site:?}");
        }
        // Repeated or unreadable headers are refused, whatever comes first.
        h.append("sec-fetch-site", "cross-site".parse().unwrap());
        assert!(!same_origin_form(&h, &uri, &cfg, Some(trusted)));
        h.insert("sec-fetch-site", axum::http::HeaderValue::from_bytes(b"\xff").unwrap());
        assert!(!same_origin_form(&h, &uri, &cfg, Some(trusted)));
        h.remove("sec-fetch-site");
        h.append(header::ORIGIN, "https://other.example.net".parse().unwrap());
        assert!(!same_origin_form(&h, &uri, &cfg, Some(trusted)));
    }

    /// Edge cases: a trailing dot names the same host (only one dot), case
    /// does not matter in `:authority` either, and an allowed IPv6
    /// `:authority` does not excuse a `Host` naming another host.
    #[test]
    fn host_edge_cases() {
        let allowed = vec!["hub.example.com".to_string(), "::1".into()];
        let none = HeaderMap::new();
        for (uri, ok) in [
            ("https://hub.example.com./api/whoami", true),
            ("https://hub.example.com../api/whoami", false),
            ("https://HUB.Example.COM:8443/api/whoami", true),
            ("https://REBOUND.example.net/api/whoami", false),
            ("http://[::1]:8765/api/whoami", true),
            ("http://[::2]:8765/api/whoami", false),
        ] {
            assert_eq!(host_allowed(&allowed, &none, &uri.parse().unwrap()), ok, "{uri}");
        }
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "HUB.EXAMPLE.COM.:443".parse().unwrap());
        assert!(host_allowed(&allowed, &h, &Uri::from_static("/api/whoami")));
        h.insert(header::HOST, "rebound.example.net".parse().unwrap());
        let v6: Uri = "http://[::1]:8765/api/whoami".parse().unwrap();
        assert!(!host_allowed(&allowed, &h, &v6), "an allowed IPv6 authority does not excuse the Host");
        h.insert(header::HOST, "[::1]:8765".parse().unwrap());
        assert!(host_allowed(&allowed, &h, &v6));
        // An allowlist entry written with a trailing dot matches too.
        let dotted = vec!["hub.example.com.".to_string()];
        assert!(host_allowed(&dotted, &none, &"https://hub.example.com/".parse().unwrap()));
    }

    #[test]
    fn each_refused_host_is_logged_once() {
        assert!(first_refusal("once.example.com"));
        assert!(!first_refusal("once.example.com"));
        assert!(first_refusal("twice.example.com"));
    }
}
