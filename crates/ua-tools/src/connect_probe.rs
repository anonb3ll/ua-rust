//! Guarded Streamable HTTP `/mcp` probe client for `ua connect --check`
//! (task #3002).
//!
//! Lives in `ua-tools` (the sole consumer of [`ua_ingress::policy::CONNECT_CHECK`]
//! outside `ua-ingress`, preserving the one-way dependency boundary
//! `ua-cli -> ua-tools -> ua-ingress`).

use std::net::IpAddr;

use anyhow::{Context, Result, bail};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use ua_ingress::{Outbound, Request, StatusCode, Url, policy};
use url::Host;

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
    next_id: u64,
}

impl McpProbeClient {
    pub fn new(url: &str, token: Option<SecretString>) -> Result<Self> {
        let parsed = Url::parse(url).with_context(|| format!("invalid MCP URL {url:?}"))?;
        let http = Outbound::pinned(policy::CONNECT_CHECK, &parsed)
            .map_err(|e| anyhow::anyhow!("cannot initialize MCP check client: {e}"))?;
        Ok(Self { http, url: parsed, token, session_id: None, next_id: 1 })
    }

    async fn post_raw(&self, payload: &Value) -> Result<(StatusCode, Option<String>, String)> {
        let bytes = serde_json::to_vec(payload)?;
        let mut req = Request::post(self.url.clone())
            .header("accept", "application/json, text/event-stream")
            .map_err(|e| anyhow::anyhow!("header error: {e}"))?
            .body("application/json", bytes)
            .map_err(|e| anyhow::anyhow!("body error: {e}"))?;
        if let Some(sid) = &self.session_id {
            req = req.header("mcp-session-id", sid).map_err(|e| anyhow::anyhow!("session header: {e}"))?;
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

    /// Perform the MCP `initialize` + `notifications/initialized` handshake and
    /// return the negotiated `mcp-session-id`.
    pub async fn initialize(&mut self, client_version: &str) -> Result<String> {
        let id = self.next_id;
        self.next_id += 1;
        let init = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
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
        Ok(sid)
    }

    /// Send a JSON-RPC request inside the initialized MCP session.
    pub async fn rpc(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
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
}
