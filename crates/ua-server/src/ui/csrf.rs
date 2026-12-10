//! CSRF protection for state-changing UI requests.
//!
//! This is the one CSRF check on `/ui`; the auth middleware leaves `/ui` to
//! it ([`crate::auth::authenticate`]). The expected token depends on how the
//! request authenticated:
//!
//! - **Browser session** (the auth middleware put a
//!   [`crate::login::UiSession`] in the request extensions): the session's
//!   own CSRF token, the one `GET /api/session` returns. No `ua_csrf` cookie
//!   is involved or issued.
//! - **Anything else** (a bearer token, or local anonymous use with
//!   `enforce_auth` off): a double-submit token. A random per-browser token
//!   lives in the `ua_csrf` cookie (`SameSite=Strict`, `HttpOnly`, path
//!   `/ui`), and the presented token must equal it.
//!
//! Either way the token is inserted as [`CsrfToken`], pages render it into
//! `hx-headers` on `<body>`, so every htmx request sends it as the
//! `X-CSRF-Token` header, and plain forms carry it in a hidden `_csrf` field
//! for clients without JavaScript. A non-safe request is refused unless the
//! presented token equals the expected one (constant-time compare). A
//! cross-site `Sec-Fetch-Site` or an `Origin` that matches neither the host
//! the request names nor the origin of `public_url` is refused before the
//! token is checked.
//!
//! `X-Forwarded-Host` and `X-Forwarded-Proto` count only from a peer in
//! `trusted_proxies` ([`crate::proxy`]); anyone else can set them. The
//! cookie is `Secure` when the request came over HTTPS: an `https` request
//! URI, `X-Forwarded-Proto: https` from a trusted proxy, or a request for
//! the authority of an `https` `public_url` (a TLS terminator such as
//! `tailscale serve` keeps the inbound `Host`).
//!
//! The same middleware sets the UI's security headers (CSP without inline
//! script or style, no framing, no MIME sniffing).

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use rand::Rng;
use subtle::ConstantTimeEq;
use url::Url;

use crate::AppState;
use crate::proxy;

pub const COOKIE: &str = "ua_csrf";
pub const HEADER: &str = "x-csrf-token";
pub const FIELD: &str = "_csrf";

/// Largest form body buffered to look for the `_csrf` field.
const FORM_LIMIT: usize = 1024 * 1024;

const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'";

/// The request's CSRF token, inserted into request extensions.
#[derive(Debug, Clone)]
pub struct CsrfToken(pub String);

fn valid_token(t: &str) -> bool {
    t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit())
}

fn new_token() -> String {
    let bytes: [u8; 32] = rand::rng().random();
    hex::encode(bytes)
}

/// The `ua_csrf` cookie value, when it is well formed.
pub fn cookie_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, _)| *k == COOKIE)
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| valid_token(v))
}

fn refuse(msg: &str) -> Response {
    let body = format!(
        "<!doctype html><title>Request refused</title><p>Request refused: {msg}. Reload the page and try again.</p>"
    );
    let mut resp = (StatusCode::FORBIDDEN, body).into_response();
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    resp
}

fn header_str<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

/// What the origin and scheme checks know about the request's path to the hub.
#[derive(Debug, Clone, Copy, Default)]
struct Trust<'a> {
    /// The TCP peer is in `trusted_proxies`, so its forwarded headers count.
    proxy: bool,
    /// The configured `public_url`, when it is set and parses.
    public: Option<&'a Url>,
}

/// Whether `authority` (`host[:port]` from `Host` or `:authority`) names the
/// host and port of `url`, the port defaulting by scheme.
fn same_authority(authority: &str, url: &Url) -> bool {
    if authority.is_empty() || authority.contains(['@', '/', '?', '#', '\\']) {
        return false;
    }
    Url::parse(&format!("{}://{authority}/", url.scheme()))
        .is_ok_and(|a| a.host() == url.host() && a.port_or_known_default() == url.port_or_known_default())
}

/// Refuse cross-site requests by `Sec-Fetch-Site` and `Origin`. `Origin`
/// must name the host the request was sent to (the `Host` header, else the
/// HTTP/2 `:authority`), the `X-Forwarded-Host` of a trusted proxy, or the
/// origin of `public_url`.
fn check_origin(h: &HeaderMap, uri: &axum::http::Uri, trust: Trust<'_>) -> Result<(), &'static str> {
    if header_str(h, "sec-fetch-site") == Some("cross-site") {
        return Err("cross-site request");
    }
    let Some(origin) = header_str(h, header::ORIGIN.as_str()) else { return Ok(()) };
    let names = |host: &str| origin == format!("http://{host}") || origin == format!("https://{host}");
    let ok = crate::guard::request_authority(h, uri).is_some_and(names)
        || (trust.proxy && proxy::forwarded_last(h, "x-forwarded-host").is_some_and(names))
        || trust.public.is_some_and(|public| {
            let public = public.origin();
            public.is_tuple() && Url::parse(origin).is_ok_and(|o| o.origin() == public)
        });
    if ok { Ok(()) } else { Err("origin does not match this host") }
}

/// Constant-time token compare. An empty expected token matches nothing.
fn token_matches(expected: &str, presented: Option<&str>) -> bool {
    !expected.is_empty()
        && presented
            .is_some_and(|p| p.len() == expected.len() && bool::from(p.as_bytes().ct_eq(expected.as_bytes())))
}

fn is_form(h: &HeaderMap) -> bool {
    header_str(h, header::CONTENT_TYPE.as_str())
        .is_some_and(|c| c.to_ascii_lowercase().starts_with("application/x-www-form-urlencoded"))
}

/// Whether the browser reached the hub over HTTPS, so the cookie may be
/// `Secure`.
fn is_https(h: &HeaderMap, uri: &axum::http::Uri, trust: Trust<'_>) -> bool {
    uri.scheme_str() == Some("https")
        || (trust.proxy
            && proxy::forwarded_last(h, "x-forwarded-proto").is_some_and(|p| p.eq_ignore_ascii_case("https")))
        || trust.public.is_some_and(|public| {
            public.scheme() == "https"
                && crate::guard::request_authority(h, uri).is_some_and(|a| same_authority(a, public))
        })
}

/// The middleware. Layer it on the `/ui` router only.
pub async fn protect(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let cfg = state.hub.cfg();
    let public = cfg.public_url.as_deref().and_then(|u| Url::parse(u).ok());
    let trust =
        Trust { proxy: proxy::is_trusted(cfg, proxy::peer_ip(req.extensions())), public: public.as_ref() };
    // A browser session, put there by the auth middleware (which runs
    // first: it is layered on the whole router, this only on `/ui`), brings
    // its own token. Only without one does the `ua_csrf` cookie count.
    let session = crate::login::csrf_token(req.extensions()).map(str::to_string);
    let existing = if session.is_some() { None } else { cookie_token(req.headers()) };
    let safe = matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    let secure = is_https(req.headers(), req.uri(), trust);
    let mut req = req;
    if !safe {
        if let Err(why) = check_origin(req.headers(), req.uri(), trust) {
            return refuse(why);
        }
        let expected = match (&session, &existing) {
            (Some(t), _) | (None, Some(t)) => t.clone(),
            (None, None) => return refuse("missing CSRF cookie"),
        };
        let mut presented = header_str(req.headers(), HEADER).map(str::to_string);
        if presented.is_none() && is_form(req.headers()) {
            let (parts, body) = req.into_parts();
            let bytes = match axum::body::to_bytes(body, FORM_LIMIT).await {
                Ok(b) => b,
                Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, "form too large").into_response(),
            };
            presented = serde_urlencoded::from_bytes::<Vec<(String, String)>>(&bytes)
                .ok()
                .and_then(|pairs| pairs.into_iter().find(|(k, _)| k == FIELD).map(|(_, v)| v));
            req = Request::from_parts(parts, Body::from(bytes));
        }
        if !token_matches(&expected, presented.as_deref()) {
            return refuse("missing or invalid CSRF token");
        }
    }
    let (token, fresh) = match (session, existing) {
        (Some(t), _) | (None, Some(t)) => (t, false),
        (None, None) => (new_token(), true),
    };
    req.extensions_mut().insert(CsrfToken(token.clone()));
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    if fresh {
        let cookie = format!(
            "{COOKIE}={token}; Path=/ui; SameSite=Strict; HttpOnly{}",
            if secure { "; Secure" } else { "" }
        );
        if let Ok(v) = HeaderValue::from_str(&cookie) {
            h.append(header::SET_COOKIE, v);
        }
    }
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_compare_needs_an_exact_non_empty_match() {
        let t = "a".repeat(43);
        assert!(token_matches(&t, Some(&t)));
        assert!(!token_matches(&t, None));
        assert!(!token_matches(&t, Some("")));
        assert!(!token_matches(&t, Some(&"a".repeat(42))));
        assert!(!token_matches(&t, Some(&"b".repeat(43))));
        assert!(!token_matches("", Some("")));
        assert!(!token_matches("", None));
    }

    #[test]
    fn cookie_parsing_rejects_malformed_tokens() {
        let good = "a".repeat(64);
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_str(&format!("x=1; {COOKIE}={good}")).unwrap());
        assert_eq!(cookie_token(&h), Some(good));
        h.insert(header::COOKIE, HeaderValue::from_static("ua_csrf=short"));
        assert_eq!(cookie_token(&h), None);
    }

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for &(k, v) in pairs {
            h.append(k, HeaderValue::from_static(v));
        }
        h
    }

    const URI: &str = "/ui/tasks";

    #[test]
    fn origin_must_match_host() {
        let uri = axum::http::Uri::from_static(URI);
        let none = Trust::default();
        let mut h = headers(&[("host", "hub.example.com"), ("origin", "https://hub.example.com")]);
        assert!(check_origin(&h, &uri, none).is_ok());
        h.insert(header::ORIGIN, HeaderValue::from_static("https://evil.example.net"));
        assert!(check_origin(&h, &uri, none).is_err());
        h.remove(header::ORIGIN);
        h.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(check_origin(&h, &uri, none).is_err());
    }

    #[test]
    fn forwarded_host_counts_only_from_a_trusted_proxy() {
        let uri = axum::http::Uri::from_static(URI);
        // A local page (or any process) forges the header to match its own origin.
        let h = headers(&[
            ("host", "127.0.0.1:8765"),
            ("origin", "https://evil.example.net"),
            ("x-forwarded-host", "evil.example.net"),
        ]);
        assert_eq!(check_origin(&h, &uri, Trust::default()), Err("origin does not match this host"));
        assert!(check_origin(&h, &uri, Trust { proxy: true, public: None }).is_ok());
        // From a trusted proxy the entry it wrote (the last) counts, not an earlier one.
        let h = headers(&[
            ("host", "127.0.0.1:8765"),
            ("origin", "https://evil.example.net"),
            ("x-forwarded-host", "evil.example.net, hub.example.com"),
        ]);
        assert!(check_origin(&h, &uri, Trust { proxy: true, public: None }).is_err());
    }

    #[test]
    fn the_public_url_origin_is_accepted() {
        let uri = axum::http::Uri::from_static(URI);
        let public = Url::parse("https://hub.example.com").unwrap();
        let trust = Trust { proxy: false, public: Some(&public) };
        for origin in ["https://hub.example.com", "https://HUB.example.com:443"] {
            let mut h = headers(&[("host", "127.0.0.1:8765")]);
            h.insert(header::ORIGIN, HeaderValue::from_static(origin));
            assert!(check_origin(&h, &uri, trust).is_ok(), "{origin}");
        }
        for origin in
            ["http://hub.example.com", "https://hub.example.com:8443", "https://evil.example.net", "null"]
        {
            let mut h = headers(&[("host", "127.0.0.1:8765")]);
            h.insert(header::ORIGIN, HeaderValue::from_static(origin));
            assert!(check_origin(&h, &uri, trust).is_err(), "{origin}");
        }
    }

    #[test]
    fn secure_needs_https_the_public_authority_or_a_trusted_proxy() {
        let plain = axum::http::Uri::from_static(URI);
        let public = Url::parse("https://hub.example.com").unwrap();
        let with_public = Trust { proxy: false, public: Some(&public) };
        let forged = headers(&[("host", "127.0.0.1:8765"), ("x-forwarded-proto", "https")]);
        assert!(!is_https(&forged, &plain, Trust::default()), "forwarded proto from anyone is ignored");
        assert!(!is_https(&forged, &plain, with_public), "a loopback host is not the public authority");
        assert!(is_https(&forged, &plain, Trust { proxy: true, public: None }));
        assert!(is_https(
            &HeaderMap::new(),
            &axum::http::Uri::from_static("https://hub.example.com/ui"),
            Trust::default()
        ));
        // Behind a TLS terminator that keeps the inbound Host (tailscale serve).
        for host in ["hub.example.com", "Hub.Example.com:443"] {
            let mut h = HeaderMap::new();
            h.insert(header::HOST, HeaderValue::from_static(host));
            assert!(is_https(&h, &plain, with_public), "{host}");
            assert!(!is_https(&h, &plain, Trust::default()), "{host} without public_url");
        }
        for host in ["hub.example.com:8765", "other.example.com", "x@hub.example.com", ""] {
            let mut h = HeaderMap::new();
            h.insert(header::HOST, HeaderValue::from_static(host));
            assert!(!is_https(&h, &plain, with_public), "{host}");
        }
        let http_public = Url::parse("http://hub.example.com").unwrap();
        let h = headers(&[("host", "hub.example.com")]);
        assert!(!is_https(&h, &plain, Trust { proxy: false, public: Some(&http_public) }));
    }
}
