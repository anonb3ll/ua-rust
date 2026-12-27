//! Guarded Streamable HTTP `/mcp` probe client for `ua connect --check`
//! (task #3002).
//!
//! Lives in `ua-tools` (the sole consumer of [`ua_ingress::policy::CONNECT_CHECK`]
//! outside `ua-ingress`, preserving the one-way dependency boundary
//! `ua-cli -> ua-tools -> ua-ingress`).

use std::net::IpAddr;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use serde_json::{Value, json};
use ua_ingress::{Outbound, Request, StatusCode, Url, policy};
use url::Host;

/// Legacy MCP protocol revision used for `initialize` + `Mcp-Session-Id` probing.
pub const MCP_PROTOCOL_LEGACY: &str = "2025-06-18";
/// Sessionless MCP protocol revision used for `server/discover` + SEP-2243 probing.
pub const MCP_PROTOCOL_2026: &str = "2026-07-28";

const BASE64_HEADER_PREFIX: &str = "=?base64?";
const BASE64_HEADER_SUFFIX: &str = "?=";

/// Negotiated transport mode returned by [`McpProbeClient::connect`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpProbeSession {
    /// Legacy sessionful MCP (`initialize` + `Mcp-Session-Id`).
    Legacy { protocol_version: String, session_id: String },
    /// Sessionless MCP `2026-07-28` (`server/discover` + per-request `_meta` and SEP-2243 headers).
    Stateless2026 { supported_versions: Vec<String>, ttl_ms: Option<u64>, cache_scope: Option<String> },
}

impl McpProbeSession {
    pub fn protocol_version(&self) -> &str {
        match self {
            Self::Legacy { protocol_version, .. } => protocol_version.as_str(),
            Self::Stateless2026 { .. } => MCP_PROTOCOL_2026,
        }
    }

    pub fn session_id(&self) -> Option<&str> {
        match self {
            Self::Legacy { session_id, .. } => Some(session_id.as_str()),
            Self::Stateless2026 { .. } => None,
        }
    }
}

/// Result of an RFC 9728 + RFC 8414 OAuth discovery probe against a hub `/mcp`
/// endpoint (`ua connect --check` on `--auth oauth` configurations).
#[derive(Debug, Clone, Serialize)]
pub struct OAuthDiscoveryReport {
    pub resource_metadata_url: String,
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub pkce_s256: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration_endpoint: Option<String>,
    pub client_id_metadata_document_supported: bool,
}

/// Non-200 HTTP status returned by the MCP endpoint, carried inside
/// `anyhow::Error` so callers can distinguish retryable 5xx / rate-limit
/// failures from non-retryable 4xx refusals without string-parsing (task #3094).
#[derive(Debug)]
pub struct HttpStatusError {
    pub status: u16,
    pub context: String,
}

impl std::fmt::Display for HttpStatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} returned HTTP {}", self.context, self.status)
    }
}

impl std::error::Error for HttpStatusError {}

/// Escape ASCII and Unicode control characters (including ANSI ESC `\x1b` and
/// C1 controls) so untrusted server text cannot inject terminal escape
/// sequences when printed.
pub fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_control() {
            out.extend(ch.escape_default());
        } else {
            out.push(ch);
        }
    }
    out
}

/// Return the canonical origin (`scheme://host[:port]`) of an MCP URL.
pub fn url_origin(raw: &str) -> Result<String> {
    let parsed = Url::parse(raw).with_context(|| format!("invalid MCP URL {raw:?}"))?;
    Ok(parsed.origin().ascii_serialization())
}

/// True when `raw` points to a loopback host (`localhost` or a loopback
/// IPv4/IPv6 literal per [`ua_ingress::addr::is_loopback`]).
///
/// Subdomains such as `*.localhost` are deliberately excluded because their
/// resolved address is not verified ahead of an HTTPS connection.
pub fn is_loopback_url(raw: &str) -> Result<bool> {
    let parsed = Url::parse(raw).with_context(|| format!("invalid MCP URL {raw:?}"))?;
    let is_lo = match parsed.host() {
        Some(Host::Ipv4(ip)) => ua_ingress::addr::is_loopback(IpAddr::V4(ip)),
        Some(Host::Ipv6(ip)) => ua_ingress::addr::is_loopback(IpAddr::V6(ip)),
        Some(Host::Domain(d)) => d.trim_end_matches('.').eq_ignore_ascii_case("localhost"),
        None => false,
    };
    Ok(is_lo)
}

/// Validate and normalize a hub MCP URL (`http` or `https`, appending `/mcp`
/// only when the path is empty or `/`).
pub fn normalize_mcp_url(raw: &str) -> Result<String> {
    let mut parsed = Url::parse(raw).with_context(|| format!("invalid hub URL {raw:?}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => bail!("hub URL must use http or https, got {other:?}"),
    }
    if parsed.host_str().is_none() {
        bail!("hub URL must include a host: {raw:?}");
    }
    if parsed.path().is_empty() || parsed.path() == "/" {
        parsed.set_path("/mcp");
    }
    Ok(parsed.to_string())
}

/// Extract a JSON-RPC payload from either `application/json` or Streamable HTTP
/// SSE (`data: {...}`).
pub fn parse_mcp_body(body: &str) -> Result<Value> {
    let trimmed = body.trim();
    if trimmed.starts_with('{') {
        return serde_json::from_str(trimmed).context("invalid JSON-RPC response body");
    }
    for line in trimmed.lines() {
        if let Some(data) = line.strip_prefix("data:").map(str::trim)
            && data.starts_with('{')
        {
            return serde_json::from_str(data).context("invalid SSE JSON-RPC response body");
        }
    }
    bail!("no JSON-RPC payload found in /mcp response")
}

/// Extract parsed JSON from an MCP `tools/call` result (`content[0].text` or
/// `structuredContent`).
pub fn parse_tool_call_result(rpc: &Value, tool_name: &str) -> Result<Value> {
    if let Some(err) = rpc.get("error") {
        bail!("{tool_name} JSON-RPC error: {}", sanitize_terminal_text(&err.to_string()));
    }
    let result = rpc.get("result").ok_or_else(|| anyhow::anyhow!("{tool_name}: missing result"))?;
    if result.get("isError").and_then(Value::as_bool) == Some(true) {
        let msg = result
            .get("content")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(|c| c.get("text"))
            .and_then(Value::as_str)
            .unwrap_or("tool returned isError=true");
        bail!("{tool_name} failed: {}", sanitize_terminal_text(msg));
    }
    if let Some(sc) = result.get("structuredContent") {
        return Ok(sc.clone());
    }
    let text = result
        .get("content")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(|c| c.get("text"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("{tool_name}: response has no text content"))?;
    serde_json::from_str(text).with_context(|| format!("{tool_name}: content is not JSON"))
}

/// Origin-pinned Streamable HTTP MCP client for `ua connect --check`.
pub struct McpProbeClient {
    http: Outbound,
    url: Url,
    token: Option<SecretString>,
    session_id: Option<String>,
    stateless_2026: bool,
    client_version: String,
    next_id: u64,
}

impl McpProbeClient {
    pub fn new(url: &str, token: Option<SecretString>) -> Result<Self> {
        let parsed = Url::parse(url).with_context(|| format!("invalid MCP URL {url:?}"))?;
        let http = Outbound::pinned(policy::CONNECT_CHECK, &parsed)
            .map_err(|e| anyhow::anyhow!("cannot initialize MCP check client: {e}"))?;
        Ok(Self {
            http,
            url: parsed,
            token,
            session_id: None,
            stateless_2026: false,
            client_version: env!("CARGO_PKG_VERSION").to_string(),
            next_id: 1,
        })
    }

    async fn post_raw_with_headers(
        &self,
        payload: &Value,
        extra_headers: &[(&str, &str)],
        include_session_id: bool,
    ) -> Result<(StatusCode, Option<String>, String)> {
        let bytes = serde_json::to_vec(payload)?;
        let mut req = Request::post(self.url.clone())
            .header("accept", "application/json, text/event-stream")
            .map_err(|e| anyhow::anyhow!("header error: {e}"))?
            .body("application/json", bytes)
            .map_err(|e| anyhow::anyhow!("body error: {e}"))?;
        if include_session_id && let Some(sid) = &self.session_id {
            req = req.header("mcp-session-id", sid).map_err(|e| anyhow::anyhow!("session header: {e}"))?;
        }
        for (name, value) in extra_headers {
            req = req.header(name, value).map_err(|e| anyhow::anyhow!("header {name} error: {e}"))?;
        }
        if let Some(tok) = &self.token {
            req = req
                .secret_header("authorization", &format!("Bearer {}", tok.expose_secret()))
                .map_err(|e| anyhow::anyhow!("auth header: {e}"))?;
        }
        let resp = self
            .http
            .send(req)
            .await
            .map_err(|e| anyhow::anyhow!("HTTP request to {} failed: {e}", self.url))?;
        let status = resp.status();
        let sid = resp.headers().get("mcp-session-id").and_then(|v| v.to_str().ok()).map(str::to_string);
        let raw_bytes = resp.bytes().await.map_err(|e| anyhow::anyhow!("failed reading body: {e}"))?;
        let body = String::from_utf8(raw_bytes).context("MCP response was not UTF-8")?;
        Ok((status, sid, body))
    }

    async fn post_raw(&self, payload: &Value) -> Result<(StatusCode, Option<String>, String)> {
        self.post_raw_with_headers(payload, &[], true).await
    }

    async fn get_json(&self, target: Url, label: &str) -> Result<Value> {
        let req = Request::get(target.clone())
            .header("accept", "application/json")
            .map_err(|e| anyhow::anyhow!("header error: {e}"))?;
        let resp =
            self.http.send(req).await.map_err(|e| anyhow::anyhow!("HTTP request to {target} failed: {e}"))?;
        let status = resp.status();
        let raw_bytes = resp.bytes().await.map_err(|e| anyhow::anyhow!("failed reading body: {e}"))?;
        if status != StatusCode::OK {
            return Err(HttpStatusError { status: status.as_u16(), context: label.to_string() }.into());
        }
        serde_json::from_slice(&raw_bytes).with_context(|| format!("{label} did not return valid JSON"))
    }

    /// Verify RFC 9728 + RFC 8414 OAuth discovery readiness against `/mcp`
    /// without presenting a static bearer token.
    ///
    /// Checks:
    /// 1. Unauthenticated `initialize` to `/mcp` returns HTTP `401` with a
    ///    `Bearer` `WWW-Authenticate` header carrying `resource_metadata`.
    /// 2. `GET` on the same-origin `resource_metadata` URL returns HTTP `200`
    ///    JSON with a non-empty `authorization_servers` list.
    /// 3. `GET` on the authorization server's RFC 8414 metadata document
    ///    returns HTTP `200` JSON with `issuer`, `authorization_endpoint`,
    ///    `token_endpoint`, and `S256` in `code_challenge_methods_supported`.
    pub async fn probe_oauth_discovery(&self, client_version: &str) -> Result<OAuthDiscoveryReport> {
        let init = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "ua-connect-check", "version": client_version }
            }
        });
        let bytes = serde_json::to_vec(&init)?;
        let req = Request::post(self.url.clone())
            .header("accept", "application/json, text/event-stream")
            .map_err(|e| anyhow::anyhow!("header error: {e}"))?
            .body("application/json", bytes)
            .map_err(|e| anyhow::anyhow!("body error: {e}"))?;
        let resp = self
            .http
            .send(req)
            .await
            .map_err(|e| anyhow::anyhow!("HTTP request to {} failed: {e}", self.url))?;
        let status = resp.status();
        let www_auth_values: Vec<String> = resp
            .headers()
            .get_all("www-authenticate")
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_string))
            .collect();
        let _ = resp.bytes().await;

        if status != StatusCode::UNAUTHORIZED {
            if status == StatusCode::OK {
                bail!(
                    "expected HTTP 401 OAuth challenge from /mcp, got HTTP 200 \
                     (authentication may be disabled on this hub)"
                );
            }
            return Err(HttpStatusError {
                status: status.as_u16(),
                context: "OAuth challenge probe on /mcp".into(),
            }
            .into());
        }

        let header_refs: Vec<&str> = www_auth_values.iter().map(String::as_str).collect();
        let rm_raw = extract_resource_metadata_url(&header_refs).ok_or_else(|| {
            anyhow::anyhow!(
                "HTTP 401 WWW-Authenticate header is missing RFC 9728 `resource_metadata` \
                 (OAuth may not be enabled on this hub)"
            )
        })?;
        let rm_url = Url::parse(&rm_raw)
            .with_context(|| format!("invalid resource_metadata URL {}", sanitize_terminal_text(&rm_raw)))?;
        if rm_url.origin() != self.url.origin() {
            bail!(
                "resource_metadata origin `{}` differs from configured hub origin `{}`",
                sanitize_terminal_text(&rm_url.origin().ascii_serialization()),
                self.url.origin().ascii_serialization()
            );
        }

        let pr_meta = self.get_json(rm_url.clone(), "OAuth protected resource metadata").await?;
        let auth_server_raw = pr_meta
            .get("authorization_servers")
            .and_then(Value::as_array)
            .and_then(|arr| arr.iter().find_map(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "protected resource metadata is missing a non-empty `authorization_servers` entry"
                )
            })?;
        let auth_server_url = Url::parse(auth_server_raw).with_context(|| {
            format!("invalid authorization_servers entry {}", sanitize_terminal_text(auth_server_raw))
        })?;
        if auth_server_url.origin() != self.url.origin() {
            bail!(
                "authorization_servers[0] origin `{}` differs from configured hub origin `{}`",
                sanitize_terminal_text(&auth_server_url.origin().ascii_serialization()),
                self.url.origin().ascii_serialization()
            );
        }

        let as_url = authorization_server_metadata_url(&auth_server_url)?;
        let as_meta = self.get_json(as_url, "OAuth authorization server metadata").await?;

        let issuer = as_meta
            .get("issuer")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("authorization server metadata is missing `issuer`"))?
            .to_string();
        if issuer.trim_end_matches('/') != auth_server_raw.trim_end_matches('/') {
            bail!(
                "authorization server metadata `issuer` `{}` does not match `{}`",
                sanitize_terminal_text(&issuer),
                sanitize_terminal_text(auth_server_raw)
            );
        }

        let authorization_endpoint = validate_http_url_field(&as_meta, "authorization_endpoint")?;
        let token_endpoint = validate_http_url_field(&as_meta, "token_endpoint")?;
        let pkce_s256 = as_meta
            .get("code_challenge_methods_supported")
            .and_then(Value::as_array)
            .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("S256")));
        if !pkce_s256 {
            bail!("authorization server metadata does not advertise PKCE `S256`");
        }

        let registration_endpoint = as_meta
            .get("registration_endpoint")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let client_id_metadata_document_supported =
            as_meta.get("client_id_metadata_document_supported").and_then(Value::as_bool).unwrap_or(false);

        Ok(OAuthDiscoveryReport {
            resource_metadata_url: rm_url.to_string(),
            issuer,
            authorization_endpoint,
            token_endpoint,
            pkce_s256,
            registration_endpoint,
            client_id_metadata_document_supported,
        })
    }

    /// Negotiate dual-mode MCP connectivity: try `2026-07-28` `server/discover`
    /// first, and fall back cleanly to legacy `2025-06-18` `initialize` +
    /// `Mcp-Session-Id` when the server does not advertise `2026-07-28`.
    pub async fn connect(&mut self, client_version: &str) -> Result<McpProbeSession> {
        self.client_version = client_version.to_string();
        let id = self.next_id;
        self.next_id += 1;
        let discover = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "server/discover",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": MCP_PROTOCOL_2026,
                    "io.modelcontextprotocol/clientCapabilities": {},
                    "io.modelcontextprotocol/clientInfo": {
                        "name": "ua-connect-check",
                        "version": client_version
                    }
                }
            }
        });
        let (status, _sid, body) = self
            .post_raw_with_headers(
                &discover,
                &[("mcp-protocol-version", MCP_PROTOCOL_2026), ("mcp-method", "server/discover")],
                false,
            )
            .await?;

        if status == StatusCode::OK {
            if let Ok(rpc) = parse_mcp_body(&body)
                && let Some(result) = rpc.get("result")
            {
                let supported_versions: Vec<String> = result
                    .get("supportedVersions")
                    .and_then(Value::as_array)
                    .map(|arr| arr.iter().filter_map(Value::as_str).map(str::to_string).collect())
                    .unwrap_or_default();
                if supported_versions.iter().any(|v| v == MCP_PROTOCOL_2026) {
                    self.stateless_2026 = true;
                    self.session_id = None;
                    let ttl_ms = result.get("ttlMs").and_then(Value::as_u64);
                    let cache_scope = result.get("cacheScope").and_then(Value::as_str).map(str::to_string);
                    return Ok(McpProbeSession::Stateless2026 { supported_versions, ttl_ms, cache_scope });
                }
            }
            // Server answered 200 with either a JSON-RPC error (e.g. method not
            // found) or a version list that omits 2026-07-28: fall back to
            // legacy initialize.
            return self.initialize_legacy(client_version).await;
        }

        if matches!(status, StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED)
        {
            return self.initialize_legacy(client_version).await;
        }

        Err(HttpStatusError { status: status.as_u16(), context: "MCP server/discover".into() }.into())
    }

    async fn initialize_legacy(&mut self, client_version: &str) -> Result<McpProbeSession> {
        self.client_version = client_version.to_string();
        self.stateless_2026 = false;
        self.session_id = None;
        let id = self.next_id;
        self.next_id += 1;
        let init = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_LEGACY,
                "capabilities": {},
                "clientInfo": { "name": "ua-connect-check", "version": client_version }
            }
        });
        let (status, sid, body) = self.post_raw(&init).await?;
        if status != StatusCode::OK {
            return Err(HttpStatusError { status: status.as_u16(), context: "MCP initialize".into() }.into());
        }
        let rpc = parse_mcp_body(&body)?;
        if let Some(err) = rpc.get("error") {
            bail!("MCP initialize error: {}", sanitize_terminal_text(&err.to_string()));
        }
        let protocol_version = rpc
            .get("result")
            .and_then(|r| r.get("protocolVersion"))
            .and_then(Value::as_str)
            .unwrap_or(MCP_PROTOCOL_LEGACY)
            .to_string();
        let sid =
            sid.ok_or_else(|| anyhow::anyhow!("MCP initialize response missing mcp-session-id header"))?;
        self.session_id = Some(sid.clone());

        let notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {}
        });
        let (status2, _, _) = self.post_raw(&notif).await?;
        if status2 != StatusCode::ACCEPTED && status2 != StatusCode::OK {
            return Err(HttpStatusError {
                status: status2.as_u16(),
                context: "MCP notifications/initialized".into(),
            }
            .into());
        }
        Ok(McpProbeSession::Legacy { protocol_version, session_id: sid })
    }

    /// Perform the legacy MCP `initialize` + `notifications/initialized`
    /// handshake and return the negotiated `mcp-session-id`.
    pub async fn initialize(&mut self, client_version: &str) -> Result<String> {
        match self.initialize_legacy(client_version).await? {
            McpProbeSession::Legacy { session_id, .. } => Ok(session_id),
            McpProbeSession::Stateless2026 { .. } => unreachable!(),
        }
    }

    /// Send a JSON-RPC request using the negotiated MCP mode (stateless
    /// `2026-07-28` with SEP-2243 headers + `_meta`, or legacy `Mcp-Session-Id`).
    pub async fn rpc(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        if self.stateless_2026 {
            let params_with_meta = inject_2026_meta(params, &self.client_version);
            let encoded_name =
                extract_mcp_name(method, &params_with_meta).map(|n| encode_sep2243_header_value(&n));
            let mut headers = vec![("mcp-protocol-version", MCP_PROTOCOL_2026), ("mcp-method", method)];
            if let Some(ref name) = encoded_name {
                headers.push(("mcp-name", name.as_str()));
            }
            let req = json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": method,
                "params": params_with_meta,
            });
            let (status, _, body) = self.post_raw_with_headers(&req, &headers, false).await?;
            if status != StatusCode::OK {
                return Err(
                    HttpStatusError { status: status.as_u16(), context: format!("MCP {method}") }.into()
                );
            }
            return parse_mcp_body(&body);
        }

        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let (status, _, body) = self.post_raw(&req).await?;
        if status != StatusCode::OK {
            return Err(HttpStatusError { status: status.as_u16(), context: format!("MCP {method}") }.into());
        }
        parse_mcp_body(&body)
    }
}

fn inject_2026_meta(params: Value, client_version: &str) -> Value {
    let mut obj = match params {
        Value::Object(map) => map,
        _ => serde_json::Map::new(),
    };
    let meta = obj.entry("_meta").or_insert_with(|| Value::Object(serde_json::Map::new()));
    if !meta.is_object() {
        *meta = Value::Object(serde_json::Map::new());
    }
    if let Some(meta_map) = meta.as_object_mut() {
        meta_map.entry("io.modelcontextprotocol/protocolVersion").or_insert_with(|| json!(MCP_PROTOCOL_2026));
        meta_map.entry("io.modelcontextprotocol/clientCapabilities").or_insert_with(|| json!({}));
        meta_map
            .entry("io.modelcontextprotocol/clientInfo")
            .or_insert_with(|| json!({ "name": "ua-connect-check", "version": client_version }));
    }
    Value::Object(obj)
}

fn extract_mcp_name(method: &str, params: &Value) -> Option<String> {
    let key = match method {
        "tools/call" | "prompts/get" => "name",
        "resources/read" | "resources/subscribe" | "resources/unsubscribe" => "uri",
        "tasks/get" | "tasks/update" | "tasks/cancel" => "taskId",
        _ => return None,
    };
    params.get(key)?.as_str().map(str::to_owned)
}

fn encode_sep2243_header_value(value: &str) -> String {
    let bytes = value.as_bytes();
    let needs_b64 = !value.is_empty()
        && (matches!(bytes.first(), Some(b' ' | b'\t'))
            || matches!(bytes.last(), Some(b' ' | b'\t'))
            || value.chars().any(|c| (c as u32) < 0x20 || (c as u32) > 0x7E)
            || (value.starts_with(BASE64_HEADER_PREFIX) && value.ends_with(BASE64_HEADER_SUFFIX)));
    if needs_b64 {
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        format!("{BASE64_HEADER_PREFIX}{encoded}{BASE64_HEADER_SUFFIX}")
    } else {
        value.to_string()
    }
}

fn validate_http_url_field(doc: &Value, field: &str) -> Result<String> {
    let raw = doc
        .get(field)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("authorization server metadata is missing `{field}`"))?;
    let parsed = Url::parse(raw)
        .with_context(|| format!("authorization server metadata `{field}` is not a valid URL"))?;
    match parsed.scheme() {
        "http" | "https" if parsed.host_str().is_some() => Ok(raw.to_string()),
        _ => bail!("authorization server metadata `{field}` must use http or https"),
    }
}

/// Build the RFC 8414 §3 authorization server metadata URL from an issuer URL.
fn authorization_server_metadata_url(issuer: &Url) -> Result<Url> {
    let mut url = issuer.clone();
    url.set_query(None);
    url.set_fragment(None);
    let trimmed_path = issuer.path().trim_matches('/');
    if trimmed_path.is_empty() {
        url.set_path("/.well-known/oauth-authorization-server");
    } else {
        url.set_path(&format!("/.well-known/oauth-authorization-server/{trimmed_path}"));
    }
    Ok(url)
}

/// Parse RFC 9728 `resource_metadata` from one or more `WWW-Authenticate`
/// headers, accepting only parameters attached to a `Bearer` challenge.
fn extract_resource_metadata_url(headers: &[&str]) -> Option<String> {
    for header in headers {
        let bytes = header.as_bytes();
        let mut i = 0;
        let mut in_bearer = false;

        while i < bytes.len() {
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b',') {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            let start = i;
            while i < bytes.len() && !matches!(bytes[i], b' ' | b'\t' | b',' | b'=') {
                i += 1;
            }
            let token = &header[start..i];
            let mut ws = i;
            while ws < bytes.len() && matches!(bytes[ws], b' ' | b'\t') {
                ws += 1;
            }

            if ws < bytes.len() && bytes[ws] == b'=' {
                i = ws + 1;
                while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                    i += 1;
                }
                let value = if i < bytes.len() && bytes[i] == b'"' {
                    i += 1;
                    let mut val = String::new();
                    while i < bytes.len() {
                        if bytes[i] == b'\\' && i + 1 < bytes.len() {
                            val.push(bytes[i + 1] as char);
                            i += 2;
                        } else if bytes[i] == b'"' {
                            i += 1;
                            break;
                        } else {
                            let ch = header[i..].chars().next()?;
                            val.push(ch);
                            i += ch.len_utf8();
                        }
                    }
                    val
                } else {
                    let vstart = i;
                    while i < bytes.len() && !matches!(bytes[i], b' ' | b'\t' | b',') {
                        i += 1;
                    }
                    header[vstart..i].to_string()
                };

                if in_bearer && token.eq_ignore_ascii_case("resource_metadata") && !value.is_empty() {
                    return Some(value);
                }
            } else {
                // Auth scheme token (e.g., `Bearer`, `Basic`).
                in_bearer = token.eq_ignore_ascii_case("bearer");
                i = ws;
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_terminal_text_escapes_c0_and_c1_controls() {
        let hostile = "ok \x1b[31mred\x1b[0m \u{009b}2J\r\nforged";
        let clean = sanitize_terminal_text(hostile);
        assert!(!clean.chars().any(char::is_control), "control char remained: {clean:?}");
        assert!(clean.contains("\\u{1b}[31mred"));
        assert!(clean.contains("\\u{9b}2J"));
        assert!(clean.contains("\\r\\nforged"));
    }

    #[test]
    fn url_origin_and_loopback_classification() {
        assert_eq!(url_origin("http://127.0.0.1:8765/mcp").unwrap(), "http://127.0.0.1:8765");
        assert_eq!(url_origin("https://hub.example:443/custom/mcp").unwrap(), "https://hub.example");
        assert!(is_loopback_url("http://127.0.0.1:8765/mcp").unwrap());
        assert!(is_loopback_url("http://[::1]:8765/mcp").unwrap());
        assert!(is_loopback_url("http://localhost:8765/mcp").unwrap());
        assert!(!is_loopback_url("http://sub.localhost:8765/mcp").unwrap());
        assert!(!is_loopback_url("https://evil.localhost/mcp").unwrap());
        assert!(!is_loopback_url("https://collector.example/mcp").unwrap());
        assert!(!is_loopback_url("http://10.0.0.5:8765/mcp").unwrap());
    }

    #[test]
    fn extract_resource_metadata_parses_bearer_challenges_only() {
        assert_eq!(
            extract_resource_metadata_url(&[
                r#"Bearer realm="ua", resource_metadata="https://hub.example/.well-known/oauth-protected-resource/mcp", scope="mcp""#
            ])
            .as_deref(),
            Some("https://hub.example/.well-known/oauth-protected-resource/mcp")
        );
        assert_eq!(
            extract_resource_metadata_url(&[
                r#"Basic realm="other""#,
                r#"bearer RESOURCE_METADATA="https://hub.example/.well-known/oauth-protected-resource""#
            ])
            .as_deref(),
            Some("https://hub.example/.well-known/oauth-protected-resource")
        );
        assert_eq!(
            extract_resource_metadata_url(&[
                r#"Basic realm="ua", resource_metadata="https://evil.example/meta""#
            ]),
            None
        );
        assert_eq!(extract_resource_metadata_url(&[r#"Bearer realm="ua""#]), None);
    }

    #[test]
    fn authorization_server_metadata_url_follows_rfc8414() {
        let root = Url::parse("https://hub.example").unwrap();
        assert_eq!(
            authorization_server_metadata_url(&root).unwrap().as_str(),
            "https://hub.example/.well-known/oauth-authorization-server"
        );
        let with_path = Url::parse("https://hub.example/tenant-a").unwrap();
        assert_eq!(
            authorization_server_metadata_url(&with_path).unwrap().as_str(),
            "https://hub.example/.well-known/oauth-authorization-server/tenant-a"
        );
    }

    #[test]
    fn sep2243_header_helpers_extract_and_encode_names() {
        assert_eq!(
            extract_mcp_name("tools/call", &json!({ "name": "profile_status" })).as_deref(),
            Some("profile_status")
        );
        assert_eq!(
            extract_mcp_name("prompts/get", &json!({ "name": "skill:deploy@1" })).as_deref(),
            Some("skill:deploy@1")
        );
        assert_eq!(
            extract_mcp_name("resources/read", &json!({ "uri": "ua://tasks/open" })).as_deref(),
            Some("ua://tasks/open")
        );
        assert_eq!(extract_mcp_name("tools/list", &json!({})), None);

        assert_eq!(encode_sep2243_header_value("profile_status"), "profile_status");
        assert_eq!(encode_sep2243_header_value(" leading"), "=?base64?IGxlYWRpbmc=?=");
        assert_eq!(encode_sep2243_header_value("=?base64?abc?="), "=?base64?PT9iYXNlNjQ/YWJjPz0=?=");

        let meta = inject_2026_meta(json!({ "name": "profile_status", "arguments": {} }), "0.1.1");
        assert_eq!(meta["_meta"]["io.modelcontextprotocol/protocolVersion"], MCP_PROTOCOL_2026);
        assert_eq!(meta["_meta"]["io.modelcontextprotocol/clientCapabilities"], json!({}));
        assert_eq!(meta["_meta"]["io.modelcontextprotocol/clientInfo"]["version"], "0.1.1");
    }
}
