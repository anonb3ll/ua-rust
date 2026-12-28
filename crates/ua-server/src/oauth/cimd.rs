//! Client ID Metadata Documents (draft-ietf-oauth-client-id-metadata-document).
//!
//! A URL-shaped `client_id` is the client's registration: the hub fetches the
//! JSON document at that URL on first use. Because an unauthenticated
//! `/oauth/authorize` call can trigger the fetch, it is fenced:
//!
//! - the URL must be canonical `https` with a DNS host, a path, and no port,
//!   credentials, query, fragment or dot segments; an optional host allowlist
//!   (`oauth_cimd_allow`) narrows it further;
//! - every address the host resolves to must be globally routable
//!   (`ua_ingress::addr`: no loopback, private, link-local, CGNAT,
//!   documentation, multicast or reserved ranges, no NAT64, 6to4 or
//!   IPv4-compatible form, and no IPv6 form that embeds a non-public IPv4
//!   address), enforced at connect time and re-checked on the peer address
//!   by `ua_ingress::Outbound` under `oauth.cimd`, so DNS rebinding cannot
//!   swap it afterwards;
//! - no redirects, no proxy, a 5 s timeout and a 5 KiB body cap;
//! - at most four fetches run at once;
//! - results are cached for an hour, failures for a minute.
//!
//! The document must name the same `client_id`, list `redirect_uris`, and
//! describe a public client (`token_endpoint_auth_method` `none`).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;
use ua_ingress::{Outbound, OutboundError, Request, StatusCode, Url, policy};

pub const MAX_DOCUMENT_BYTES: usize = 5 * 1024;
const _: () = assert!(policy::OAUTH_CIMD.max_body_bytes == MAX_DOCUMENT_BYTES);
const CACHE_TTL: Duration = Duration::from_secs(3600);
const NEGATIVE_TTL: Duration = Duration::from_secs(60);
const MAX_CACHE: usize = 512;
const MAX_INFLIGHT: usize = 4;

/// A rejected client id URL or document. The message is safe to show and log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CimdError(pub String);

impl std::fmt::Display for CimdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn err<T>(msg: impl Into<String>) -> Result<T, CimdError> {
    Err(CimdError(msg.into()))
}

/// A client described by a metadata document. Always a public client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CimdClient {
    pub client_id: String,
    /// Display name, always carrying the document's host.
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
}

/// True for a URL-shaped client id (valid or not).
pub fn looks_like_cimd(client_id: &str) -> bool {
    client_id.starts_with("https://")
}

fn host_allowed(host: &str, allow: &[String]) -> bool {
    allow.is_empty()
        || allow.iter().any(|e| {
            let e = e.trim().to_ascii_lowercase();
            match e.strip_prefix('.') {
                Some(suffix) => host == suffix || host.ends_with(&format!(".{suffix}")),
                None => host == e,
            }
        })
}

/// Validate a client id URL. Returns its host.
pub fn validate_client_id_url(client_id: &str, allow: &[String]) -> Result<String, CimdError> {
    if client_id.len() > 2048 {
        return err("client_id URL is too long");
    }
    if !client_id.is_ascii() || client_id.chars().any(|c| c.is_ascii_whitespace() || c.is_ascii_control()) {
        return err("client_id URL must be printable ASCII without whitespace");
    }
    if client_id.contains('\\') || client_id.contains('%') {
        return err("client_id URL may not contain backslashes or percent-encoding");
    }
    let url =
        url::Url::parse(client_id).map_err(|e| CimdError(format!("client_id URL is malformed: {e}")))?;
    if url.scheme() != "https" {
        return err("client_id URL must use https");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return err("client_id URL may not carry credentials");
    }
    if url.port().is_some() {
        return err("client_id URL may not carry a port");
    }
    if url.query().is_some() || url.fragment().is_some() {
        return err("client_id URL may not carry a query or fragment");
    }
    let host = match url.host() {
        Some(url::Host::Domain(d)) => d.to_string(),
        Some(_) => return err("client_id URL host must be a DNS name, not an IP address"),
        None => return err("client_id URL has no host"),
    };
    let labels: Vec<&str> = host.trim_end_matches('.').split('.').collect();
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    };
    if labels.len() < 2 || !labels.iter().all(|l| label_ok(l)) {
        return err("client_id URL host is not a valid DNS name");
    }
    let path = url.path();
    if path.is_empty() || path == "/" {
        return err("client_id URL must have a path");
    }
    // The parser silently resolves dot segments; compare against the input
    // so what is validated is exactly what was presented.
    if url.as_str() != client_id {
        return err("client_id URL is not in canonical form");
    }
    if path.split('/').any(|s| s == "." || s == "..") {
        return err("client_id URL may not contain dot segments");
    }
    if !host_allowed(&host, allow) {
        return err(format!("client_id host {host} is not in oauth_cimd_allow"));
    }
    Ok(host)
}

/// True only for globally routable unicast addresses, NAT64 and 6to4 forms
/// refused whatever they carry. The one classifier lives in
/// `ua_ingress::addr`; this is a re-export of its strict class
/// (`Class::GlobalUnicastOnly`).
pub use ua_ingress::addr::is_global_unicast as is_public_ip;

/// Vet resolved addresses: every one must be public. Returns the address to
/// pin the connection to.
pub fn vet_addresses(addrs: &[SocketAddr]) -> Result<SocketAddr, CimdError> {
    let Some(first) = addrs.first() else { return err("client_id host does not resolve") };
    if let Some(bad) = addrs.iter().find(|a| !is_public_ip(a.ip())) {
        return err(format!("client_id host resolves to a non-public address ({})", bad.ip()));
    }
    Ok(*first)
}

/// Validate a fetched document against its URL.
pub fn parse_document(client_id: &str, host: &str, body: &[u8]) -> Result<CimdClient, CimdError> {
    if body.len() > MAX_DOCUMENT_BYTES {
        return err("client metadata document is too large");
    }
    let doc: Value =
        serde_json::from_slice(body).map_err(|_| CimdError("client metadata document is not JSON".into()))?;
    let Some(obj) = doc.as_object() else { return err("client metadata document must be a JSON object") };
    if obj.get("client_id").and_then(Value::as_str) != Some(client_id) {
        return err("client metadata document client_id does not match its URL");
    }
    if obj.contains_key("client_secret") || obj.contains_key("client_secret_expires_at") {
        return err("client metadata document may not carry a client secret");
    }
    let method = obj.get("token_endpoint_auth_method").and_then(Value::as_str).unwrap_or("none");
    if method != "none" {
        return err("client metadata document must describe a public client (auth method none)");
    }
    let redirect_uris: Vec<String> = match obj.get("redirect_uris").and_then(Value::as_array) {
        Some(a) if !a.is_empty() => {
            a.iter()
                .map(|v| v.as_str().map(str::to_string))
                .collect::<Option<_>>()
                .ok_or_else(|| CimdError("client metadata document redirect_uris must be strings".into()))?
        }
        _ => return err("client metadata document must list redirect_uris"),
    };
    for uri in &redirect_uris {
        super::register::check_redirect_uri(uri).map_err(CimdError)?;
    }
    let grant_types: Vec<String> = match obj.get("grant_types") {
        None => vec!["authorization_code".into(), "refresh_token".into()],
        Some(v) => v
            .as_array()
            .and_then(|a| a.iter().map(|g| g.as_str().map(str::to_string)).collect::<Option<Vec<_>>>())
            .ok_or_else(|| CimdError("client metadata document grant_types must be strings".into()))?,
    };
    if grant_types.iter().any(|g| g != "authorization_code" && g != "refresh_token") {
        return err("client metadata document requests an unsupported grant type");
    }
    let name: String = obj
        .get("client_name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(80)
        .collect();
    let name = name.trim();
    Ok(CimdClient {
        client_id: client_id.to_string(),
        client_name: if name.is_empty() { host.to_string() } else { format!("{name} ({host})") },
        redirect_uris,
        grant_types,
    })
}

struct Entry {
    result: Result<CimdClient, CimdError>,
    expires: Instant,
}

static CACHE: LazyLock<Mutex<HashMap<String, Entry>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
static INFLIGHT: LazyLock<tokio::sync::Semaphore> =
    LazyLock::new(|| tokio::sync::Semaphore::new(MAX_INFLIGHT));

fn cached(client_id: &str) -> Option<Result<CimdClient, CimdError>> {
    let cache = CACHE.lock().ok()?;
    let e = cache.get(client_id)?;
    (e.expires > Instant::now()).then(|| e.result.clone())
}

fn store(client_id: &str, result: Result<CimdClient, CimdError>) {
    let ttl = if result.is_ok() { CACHE_TTL } else { NEGATIVE_TTL };
    if let Ok(mut cache) = CACHE.lock() {
        let now = Instant::now();
        cache.retain(|_, e| e.expires > now);
        if cache.len() >= MAX_CACHE
            && let Some(oldest) = cache.iter().min_by_key(|(_, e)| e.expires).map(|(k, _)| k.clone())
        {
            cache.remove(&oldest);
        }
        cache.insert(client_id.to_string(), Entry { result, expires: now + ttl });
    }
}

/// Resolve a URL client id, from cache or by fetching its document. The URL
/// (and the allowlist) is re-validated on every call.
pub async fn resolve(client_id: &str, allow: &[String]) -> Result<CimdClient, CimdError> {
    let host = validate_client_id_url(client_id, allow)?;
    if let Some(hit) = cached(client_id) {
        return hit;
    }
    let Ok(_permit) = INFLIGHT.try_acquire() else {
        // Not negatively cached: the client did nothing wrong.
        return err("too many client metadata fetches in flight; retry shortly");
    };
    let result = match fetch(client_id).await {
        Ok(body) => parse_document(client_id, &host, &body),
        Err(e) => Err(e),
    };
    store(client_id, result.clone());
    result
}

fn outbound_error(e: OutboundError) -> CimdError {
    match e {
        OutboundError::Lookup { why, .. } if why == "timed out" => {
            CimdError("client_id host lookup timed out".into())
        }
        OutboundError::Lookup { .. } => CimdError("client_id host does not resolve".into()),
        OutboundError::AddressRefused { ip, .. } | OutboundError::PeerRefused { ip, .. } => {
            CimdError(format!("client_id host resolves to a non-public address ({ip})"))
        }
        OutboundError::TooLarge { .. } => CimdError("client metadata document is too large".into()),
        OutboundError::Redirect(_) => {
            CimdError("client metadata document redirected; redirects are refused".into())
        }
        OutboundError::UnknownPolicy(_) | OutboundError::InvalidPolicy { .. } => {
            CimdError("client metadata fetch could not start".into())
        }
        OutboundError::UrlRefused { .. }
        | OutboundError::NotSent { .. }
        | OutboundError::Unverified
        | OutboundError::HeaderRefused(_)
        | OutboundError::CleartextSecret { .. }
        | OutboundError::Timeout
        | OutboundError::Body(_)
        | OutboundError::Transport(_) => CimdError("client metadata document fetch failed".into()),
    }
}

async fn fetch(client_id: &str) -> Result<Vec<u8>, CimdError> {
    let url = Url::parse(client_id).map_err(|_| CimdError("client metadata fetch could not start".into()))?;
    let client = Outbound::new(policy::OAUTH_CIMD)
        .map_err(|_| CimdError("client metadata fetch could not start".into()))?;
    fetch_with(&client, url).await
}

async fn fetch_with(client: &Outbound, url: Url) -> Result<Vec<u8>, CimdError> {
    let req = Request::get(url)
        .header(ua_ingress::header::ACCEPT.as_str(), "application/json")
        .map_err(|_| CimdError("client metadata fetch could not start".into()))?;
    let resp = client.send(req).await.map_err(outbound_error)?;
    if resp.status().is_redirection() {
        return err("client metadata document redirected; redirects are refused");
    }
    if resp.status() != StatusCode::OK {
        return err(format!("client metadata document returned HTTP {}", resp.status().as_u16()));
    }
    resp.bytes().await.map_err(outbound_error)
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;

    const ID: &str = "https://app.example.com/oauth/client.json";

    #[test]
    fn url_rules() {
        assert_eq!(validate_client_id_url(ID, &[]).unwrap(), "app.example.com");
        for bad in [
            "http://app.example.com/c.json",
            "https://app.example.com",
            "https://app.example.com/",
            "https://user:pw@app.example.com/c.json",
            "https://app.example.com:8443/c.json",
            "https://app.example.com/c.json?x=1",
            "https://app.example.com/c.json#f",
            "https://127.0.0.1/c.json",
            "https://[::1]/c.json",
            "https://localhost/c.json",
            "https://APP.example.com/c.json",
            "https://app.example.com/a/../c.json",
            "https://app.example.com/a/%2e%2e/c.json",
            "https://app.example.com/c json",
        ] {
            assert!(validate_client_id_url(bad, &[]).is_err(), "{bad} should be refused");
        }
    }

    #[test]
    fn allowlist() {
        let allow = vec![".example.com".to_string()];
        assert!(validate_client_id_url(ID, &allow).is_ok());
        assert!(validate_client_id_url("https://evil.test/c.json", &allow).is_err());
        assert!(validate_client_id_url("https://notexample.com/c.json", &allow).is_err());
    }

    #[test]
    fn private_addresses_are_refused() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.100.100.100",
            "0.0.0.0",
            "198.18.0.1",
            "192.0.2.1",
            "255.255.255.255",
            "::1",
            "::",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "2002:7f00:1::",
            "2001:db8::1",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(!is_public_ip(ip), "{ip} must not be public");
        }
        for ip in ["93.184.216.34", "1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(is_public_ip(ip), "{ip} is public");
        }
        // Refused since the classifier became the union with the web one:
        // translated forms of non-public IPv4, the 3fff::/20 documentation
        // range, IETF assignments in 2001::/23, and space outside 2000::/3.
        for ip in
            ["::ffff:0:127.0.0.1", "::ffff:0:10.0.0.1", "3fff::1", "2001:100::1", "4000::1", "::1:0:0:1"]
        {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(!is_public_ip(ip), "{ip} must not be public");
        }
    }

    #[test]
    fn one_private_address_poisons_the_set() {
        let public: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let private: SocketAddr = "10.0.0.5:443".parse().unwrap();
        assert_eq!(vet_addresses(&[public]).unwrap(), public);
        assert!(vet_addresses(&[public, private]).is_err());
        assert!(vet_addresses(&[]).is_err());
    }

    #[test]
    fn document_rules() {
        let ok = format!(
            r#"{{"client_id":"{ID}","client_name":"Editor","redirect_uris":["http://127.0.0.1:3000/cb"]}}"#
        );
        let c = parse_document(ID, "app.example.com", ok.as_bytes()).unwrap();
        assert_eq!(c.client_name, "Editor (app.example.com)");
        let wrong_id = r#"{"client_id":"https://other.example.com/c.json","redirect_uris":["https://a.example.com/cb"]}"#;
        assert!(parse_document(ID, "app.example.com", wrong_id.as_bytes()).is_err());
        let secret = format!(
            r#"{{"client_id":"{ID}","client_secret":"x","redirect_uris":["https://a.example.com/cb"]}}"#
        );
        assert!(parse_document(ID, "app.example.com", secret.as_bytes()).is_err());
        let confidential = format!(
            r#"{{"client_id":"{ID}","token_endpoint_auth_method":"client_secret_basic","redirect_uris":["https://a.example.com/cb"]}}"#
        );
        assert!(parse_document(ID, "app.example.com", confidential.as_bytes()).is_err());
        let no_redirects = format!(r#"{{"client_id":"{ID}"}}"#);
        assert!(parse_document(ID, "app.example.com", no_redirects.as_bytes()).is_err());
        for bad_redirect in [
            "anything:/cb",
            "x:/cb",
            "myapp://callback",
            "http://evil.example.com/cb",
            "https:/callback",
            "https:callback",
            "https:///callback",
            r"https:\\callback",
            "http:/127.0.0.1/cb",
            "https://a.example.com/\tcb",
            " https://a.example.com/cb",
            "https://a.example.com/cb\n",
            "https://a.example.com/cb\x1f",
            r"https://a.example.com/cb\x",
            "https://known.example@other.example/cb",
            "https://user:pass@other.example/cb",
            "https://@other.example/cb",
        ] {
            let doc = serde_json::json!({
                "client_id": ID,
                "client_name": "Editor",
                "redirect_uris": [bad_redirect],
            })
            .to_string();
            assert!(
                parse_document(ID, "app.example.com", doc.as_bytes()).is_err(),
                "expected CIMD redirect refusal for {bad_redirect:?}"
            );
        }
        let big = vec![b' '; MAX_DOCUMENT_BYTES + 1];
        assert!(parse_document(ID, "app.example.com", &big).is_err());
    }

    #[test]
    fn outbound_error_messages_match_cimd_contract() {
        assert_eq!(
            outbound_error(OutboundError::Lookup { host: "app.example.com".into(), why: "timed out".into() })
                .0,
            "client_id host lookup timed out"
        );
        assert_eq!(
            outbound_error(OutboundError::Lookup {
                host: "app.example.com".into(),
                why: "no address".into(),
            })
            .0,
            "client_id host does not resolve"
        );
        assert_eq!(
            outbound_error(OutboundError::AddressRefused {
                host: "app.example.com".into(),
                ip: "10.0.0.5".parse().unwrap(),
                reason: "private",
            })
            .0,
            "client_id host resolves to a non-public address (10.0.0.5)"
        );
        assert_eq!(
            outbound_error(OutboundError::PeerRefused {
                host: "app.example.com".into(),
                ip: "127.0.0.1".parse().unwrap(),
                reason: "loopback",
            })
            .0,
            "client_id host resolves to a non-public address (127.0.0.1)"
        );
        assert_eq!(
            outbound_error(OutboundError::TooLarge { limit: MAX_DOCUMENT_BYTES }).0,
            "client metadata document is too large"
        );
        assert_eq!(
            outbound_error(OutboundError::Redirect("too many".into())).0,
            "client metadata document redirected; redirects are refused"
        );
        assert_eq!(outbound_error(OutboundError::Timeout).0, "client metadata document fetch failed");
        assert_eq!(
            outbound_error(OutboundError::Transport("reset".into())).0,
            "client metadata document fetch failed"
        );
        assert_eq!(outbound_error(OutboundError::Unverified).0, "client metadata document fetch failed");
    }

    #[tokio::test]
    async fn fetch_with_enforces_status_redirects_headers_and_size_cap() {
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_srv = seen.clone();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let seen_srv = seen_srv.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 2048];
                    loop {
                        let Ok(n) = sock.read(&mut tmp).await else { return };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let req = String::from_utf8_lossy(&buf).to_string();
                    seen_srv.lock().unwrap().push(req.clone());
                    let path = req.split_whitespace().nth(1).unwrap_or("/");
                    let resp = match path {
                        "/ok" => {
                            let body = r#"{"ok":true}"#;
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        }
                        "/redirect" => {
                            "HTTP/1.1 302 Found\r\nLocation: /ok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_string()
                        }
                        "/missing" => {
                            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_string()
                        }
                        "/too-big-cl" => {
                            let body = "a".repeat(MAX_DOCUMENT_BYTES + 1);
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        }
                        "/too-big-stream" => {
                            let body = "b".repeat(MAX_DOCUMENT_BYTES + 1);
                            format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{body}")
                        }
                        "/exact" => {
                            let body = "c".repeat(MAX_DOCUMENT_BYTES);
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        }
                        _ => "HTTP/1.1 500 Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string(),
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let client = Outbound::new(policy::OAUTH_CIMD.loopback_test_hook()).unwrap();
        let url = |p: &str| Url::parse(&format!("http://{addr}{p}")).unwrap();

        let body = fetch_with(&client, url("/ok")).await.unwrap();
        assert_eq!(body, br#"{"ok":true}"#);
        let first_req = seen.lock().unwrap()[0].to_ascii_lowercase();
        assert!(first_req.contains("accept: application/json\r\n"), "{first_req}");

        let before = seen.lock().unwrap().len();
        let err = fetch_with(&client, url("/redirect")).await.unwrap_err();
        assert_eq!(err.0, "client metadata document redirected; redirects are refused");
        assert_eq!(seen.lock().unwrap().len(), before + 1, "redirect target must not be fetched");

        let err = fetch_with(&client, url("/missing")).await.unwrap_err();
        assert_eq!(err.0, "client metadata document returned HTTP 404");

        let err = fetch_with(&client, url("/too-big-cl")).await.unwrap_err();
        assert_eq!(err.0, "client metadata document is too large");

        let err = fetch_with(&client, url("/too-big-stream")).await.unwrap_err();
        assert_eq!(err.0, "client metadata document is too large");

        let exact = fetch_with(&client, url("/exact")).await.unwrap();
        assert_eq!(exact.len(), MAX_DOCUMENT_BYTES);

        // The production policy (without loopback hook) refuses loopback before connecting.
        let strict = Outbound::new(policy::OAUTH_CIMD).unwrap();
        let before = seen.lock().unwrap().len();
        let err = fetch_with(&strict, Url::parse("https://127.0.0.1/ok").unwrap()).await.unwrap_err();
        assert_eq!(err.0, "client_id host resolves to a non-public address (127.0.0.1)");
        assert_eq!(seen.lock().unwrap().len(), before);
    }

    /// Task #3403 (Slice S5): full end-to-end CIMD (`ClientKind::MetadataDocument`)
    /// + PKCE `S256` flow -> `uao_` bearer token calling MCP `2026-07-28`
    /// `server/discover` and stateless `tools/call` (`profile_status`), plus
    /// confirming `<issuer>/mcp` audience mismatch is refused on `/api`.
    #[cfg(feature = "mcp-server")]
    #[tokio::test]
    async fn cimd_client_pkce_s256_end_to_end_2026_07_28_and_audience_refusal() {
        use std::sync::Arc;

        use axum::body::Body;
        use axum::http::{Request, StatusCode, header};
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use http_body_util::BodyExt as _;
        use serde_json::json;
        use sha2::{Digest as _, Sha256};
        use tokio_util::sync::CancellationToken;
        use tower::ServiceExt as _;

        const CIMD_CLIENT_ID: &str = "https://cimd-2026.example.com/oauth/client.json";
        const CIMD_REDIRECT: &str = "https://cimd-2026.example.com/callback";
        const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-cimd-s5-verifier";
        const BASE: &str = "https://hub.example.com";

        let doc = format!(
            r#"{{"client_id":"{CIMD_CLIENT_ID}","client_name":"CIMD 2026 Client","redirect_uris":["{CIMD_REDIRECT}"],"token_endpoint_auth_method":"none"}}"#
        );
        let parsed = parse_document(CIMD_CLIENT_ID, "cimd-2026.example.com", doc.as_bytes()).unwrap();
        store(CIMD_CLIENT_ID, Ok(parsed));

        let mut cfg = ua_core::Config::for_home(std::env::temp_dir());
        cfg.public_url = Some(BASE.into());
        cfg.enforce_auth = true;
        cfg.oauth_enabled = true;
        cfg.oauth_dcr_enabled = false;
        cfg.oauth_cimd_enabled = true;
        cfg.oauth_cimd_allow = vec![".example.com".into()];
        cfg.mcp_protocol_2026_enabled = true;
        cfg.human_identities = vec!["operator".into()];
        cfg.oauth_identities = vec!["remote-agent".into()];
        cfg.apply_oauth_profiles();

        let hub = ua_tools::Hub::in_memory(cfg).unwrap();
        ua_tools::people::bootstrap(&hub).unwrap();
        let state = crate::AppState::new(hub, Arc::new(ua_tools::builtin_registry()));
        let app = crate::router(state.clone(), CancellationToken::new());

        let send = |req: Request<Body>| {
            let app = app.clone();
            async move { app.oneshot(req).await.unwrap() }
        };
        let body_text = |resp: axum::response::Response| async move {
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            String::from_utf8(bytes.to_vec()).unwrap()
        };

        // 1. Metadata advertises CIMD without DCR when `oauth_dcr_enabled = false`.
        let meta_resp =
            send(Request::get("/.well-known/oauth-authorization-server").body(Body::empty()).unwrap()).await;
        assert_eq!(meta_resp.status(), StatusCode::OK);
        let meta: Value = serde_json::from_str(&body_text(meta_resp).await).unwrap();
        assert_eq!(meta["client_id_metadata_document_supported"], true);
        assert!(meta.get("registration_endpoint").is_none());

        // 2. Sign in operator via login link.
        let link = crate::login::create_login_link(&state.hub, "operator", "cimd-test").unwrap();
        let link_token = link.split("token=").nth(1).unwrap();
        let login_body =
            url::form_urlencoded::Serializer::new(String::new()).append_pair("token", link_token).finish();
        let login_resp = send(
            Request::post("/login/link")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(login_body))
                .unwrap(),
        )
        .await;
        assert!(login_resp.status().is_redirection());
        let cookie = login_resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|v| v.starts_with("ua_session="))
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        // 3a. Unauthenticated request error for a CIMD client must NOT redirect (#3424).
        let bad_q = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("response_type", "token"),
                ("client_id", CIMD_CLIENT_ID),
                ("redirect_uri", CIMD_REDIRECT),
                ("state", "unauth-cimd"),
            ])
            .finish();
        let unauth_err =
            send(Request::get(format!("/oauth/authorize?{bad_q}")).body(Body::empty()).unwrap()).await;
        assert_eq!(unauth_err.status(), StatusCode::BAD_REQUEST);
        assert!(unauth_err.headers().get(header::LOCATION).is_none());

        // 3b. Drive `/oauth/authorize` with the CIMD URL client_id + PKCE S256.
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER.as_bytes()));
        let auth_q = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("response_type", "code"),
                ("client_id", CIMD_CLIENT_ID),
                ("redirect_uri", CIMD_REDIRECT),
                ("scope", "mcp"),
                ("state", "cimd-state"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ])
            .finish();
        let page_resp = send(
            Request::get(format!("/oauth/authorize?{auth_q}"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(page_resp.status(), StatusCode::OK);
        let html = body_text(page_resp).await;
        assert!(html.contains("CIMD 2026 Client (cimd-2026.example.com)"), "{html}");
        assert!(html.contains(&format!("Client ID: <code>{CIMD_CLIENT_ID}</code>")), "{html}");
        assert!(html.contains(&format!("Redirect URI: <code>{CIMD_REDIRECT}</code>")), "{html}");
        assert!(html.contains("self-reported and unverified"), "{html}");
        assert!(!html.contains("Loopback redirect warning:"), "{html}");
        let extract_hidden = |name: &str| -> String {
            let marker = format!("name=\"{name}\" value=\"");
            let start = html.find(&marker).unwrap() + marker.len();
            html[start..].split('"').next().unwrap().to_string()
        };
        let (rid, csrf) = (extract_hidden("request_id"), extract_hidden("csrf"));
        let decide_body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("request_id", rid.as_str()),
                ("csrf", csrf.as_str()),
                ("decision", "approve"),
                ("identity", "remote-agent"),
            ])
            .finish();
        let decide_resp = send(
            Request::post("/oauth/authorize")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &cookie)
                .body(Body::from(decide_body))
                .unwrap(),
        )
        .await;
        assert!(decide_resp.status().is_redirection());
        let loc = decide_resp.headers().get(header::LOCATION).unwrap().to_str().unwrap().to_string();
        assert!(loc.starts_with(CIMD_REDIRECT), "{loc}");
        let parsed_loc = url::Url::parse(&loc).unwrap();
        let code = parsed_loc.query_pairs().find(|(k, _)| k == "code").unwrap().1.to_string();
        assert!(code.starts_with("uac_"));

        // 4. Exchange code with PKCE verifier -> `uao_` bearer token.
        let tok_body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("grant_type", "authorization_code"),
                ("client_id", CIMD_CLIENT_ID),
                ("code", code.as_str()),
                ("redirect_uri", CIMD_REDIRECT),
                ("code_verifier", VERIFIER),
            ])
            .finish();
        let tok_resp = send(
            Request::post("/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(tok_body))
                .unwrap(),
        )
        .await;
        assert_eq!(tok_resp.status(), StatusCode::OK);
        let tok_json: Value = serde_json::from_str(&body_text(tok_resp).await).unwrap();
        let access = tok_json["access_token"].as_str().unwrap();
        assert!(access.starts_with("uao_"));
        let bearer = format!("Bearer {access}");

        // 5. Call `2026-07-28` `server/discover` and stateless `tools/call` (`profile_status`).
        let disc_body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "server/discover",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        });
        let disc_resp = send(
            Request::post("/mcp")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::ACCEPT, "application/json, text/event-stream")
                .header("mcp-protocol-version", "2026-07-28")
                .header("mcp-method", "server/discover")
                .header(header::HOST, "localhost")
                .body(Body::from(disc_body.to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(disc_resp.status(), StatusCode::OK);
        assert!(disc_resp.headers().get("mcp-session-id").is_none());

        let call_body = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "profile_status",
                "arguments": {},
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        });
        let call_resp = send(
            Request::post("/mcp")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::ACCEPT, "application/json, text/event-stream")
                .header("mcp-protocol-version", "2026-07-28")
                .header("mcp-method", "tools/call")
                .header("mcp-name", "profile_status")
                .header(header::HOST, "localhost")
                .body(Body::from(call_body.to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(call_resp.status(), StatusCode::OK);
        assert!(call_resp.headers().get("mcp-session-id").is_none());
        let call_text = body_text(call_resp).await;
        let call_rpc: Value = serde_json::from_str(call_text.trim())
            .or_else(|_| {
                call_text
                    .lines()
                    .find_map(|l| l.strip_prefix("data:").map(str::trim))
                    .map(serde_json::from_str)
                    .unwrap()
            })
            .unwrap();
        let ps = ua_tools::connect_probe::parse_tool_call_result(&call_rpc, "profile_status").unwrap();
        assert_eq!(ps["identity"], "remote-agent");
        assert_eq!(ps["profile"], "public");

        // 6. Audience mismatch: `<issuer>/mcp` CIMD token is refused on `/api/whoami`.
        let api_resp = send(
            Request::get("/api/whoami")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::HOST, "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(api_resp.status(), StatusCode::UNAUTHORIZED);
    }
}
