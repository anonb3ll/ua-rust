//! MCP `2026-07-28` Multi Round-Trip Request (MRTR, SEP-2322) `input_required`
//! approval transport (`docs/mcp-2026-07-28-design.md` §5, task `#3381`).
//!
//! Security invariants:
//! - `input_required` is strictly a notification and resume transport over
//!   `Registry::call` -> `ua_tools::approvals::gate`. It is never a second
//!   approval path.
//! - Client-supplied `inputResponses` is **never** trusted as an approval
//!   decision. Execution succeeds only if an independent authorized human
//!   resolved the exact approval row via `approval_resolve`.
//! - `requestState` is sealed via `rmcp::model::RequestStateCodec` (HMAC-SHA256
//!   integrity, not encryption) and stores only non-secret routing metadata
//!   (`{ approval_id, gate_tool, round, expires_at_ms }`), never raw arguments
//!   or secrets.
//! - Associated data binds `(org_id, owner_key, principal_digest, tool_name,
//!   keyed HMAC-SHA256(canonical_payload(args)))`, so tampering, cross-caller
//!   or cross-org replay, tool substitution, or mutating any argument fails
//!   closed with JSON-RPC `-32602` (`"invalid or expired requestState"`).
//! - Approval URLs are constructed exclusively from configured `cfg.public_url`
//!   (`{public_url}/ui/approvals/{approval_id}`), never from `Host` or
//!   `X-Forwarded-Host`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use rand::TryRngCore;
use rmcp::model::{
    ElicitRequest, ElicitRequestParams, InputRequest, InputRequests, InputRequiredResult, InputResponses,
    RequestMetaObject, RequestStateCodec, SealOptions,
};
use secrecy::zeroize::Zeroizing;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use ua_core::Config;
use ua_core::time::Clock;

use crate::mcp_sessions::CallerOwner;

/// Maximum number of MRTR approval rounds per gated tool call before falling
/// back cleanly to `CallToolResult::structured_error(approval_required)`.
///
/// Round 1 (initial call) emits `round = 1`; round 2 (first retry) emits
/// `round = 2`; round 3 (`>= MAX_MRTR_APPROVAL_ROUNDS`) falls back to
/// `structured_error` if still pending.
pub const MAX_MRTR_APPROVAL_ROUNDS: u8 = 3;

/// Hard upper bound (seconds) on `requestState` TTL (15 minutes).
pub const MAX_REQUEST_STATE_TTL_SECS: u64 = 15 * 60;

/// Single opaque error message returned for every `requestState` verification
/// failure (malformed, tampered, expired, cross-caller, cross-org, wrong tool,
/// or mutated arguments).
pub const INVALID_REQUEST_STATE_MESSAGE: &str = "invalid or expired requestState";

const CODEC_KEY_DOMAIN: &[u8] = b"ua-mcp-mrtr-request-state-v1\0";
const ARGS_KEY_DOMAIN: &[u8] = b"ua-mcp-mrtr-args-key-v1\0";
const AD_DOMAIN: &[u8] = b"ua-mcp-mrtr-ad-v1\0";
const ARGS_MAC_DOMAIN: &[u8] = b"ua-mcp-mrtr-args-v1\0";

type HmacSha256 = Hmac<Sha256>;

/// Caller and request binding mixed into the MRTR `requestState` associated
/// data (`AD`) so a sealed state can only be opened by the exact same
/// `(org_id, owner, tool_name, canonical_args)`.
#[derive(Clone, Copy)]
pub struct MrtrCallBinding<'a> {
    pub org_id: &'a str,
    pub owner: &'a CallerOwner,
    pub tool_name: &'a str,
    pub args: &'a Value,
}

/// Non-secret JSON payload sealed inside an MRTR `requestState`.
///
/// `RequestStateCodec` authenticates (HMAC-SHA256) rather than encrypts; never
/// store raw tool arguments, secrets, or credentials here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MrtrApprovalState {
    pub approval_id: i64,
    pub gate_tool: String,
    pub round: u8,
    /// Expiry timestamp (unix milliseconds) checked against `cfg.clock` in
    /// addition to `RequestStateCodec`'s wall-clock TTL.
    pub expires_at_ms: i64,
}

/// Process-scoped cryptographic state and observability counters for MCP
/// `2026-07-28` MRTR approval transport.
///
/// Keys are freshly generated from the OS CSPRNG per hub process and zeroized
/// on drop. Because `requestState` carries at most a 15-minute TTL and direct
/// non-MRTR retries without `requestState` continue to succeed through
/// `approvals::gate`, pre-restart `requestState` values fail closed (`-32602`)
/// without requiring any extra database table or startup writes.
pub struct McpMrtrState {
    codec: RequestStateCodec,
    args_key: Zeroizing<[u8; 32]>,
    missing_public_url_fallbacks: AtomicU64,
}

impl std::fmt::Debug for McpMrtrState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpMrtrState")
            .field("codec", &self.codec)
            .field("args_key", &"<redacted>")
            .field("missing_public_url_fallbacks", &self.missing_public_url_fallbacks())
            .finish()
    }
}

impl Default for McpMrtrState {
    fn default() -> Self {
        Self::new()
    }
}

impl McpMrtrState {
    /// Construct a new process-scoped MRTR state with CSPRNG-derived keys.
    pub fn new() -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.try_fill_bytes(&mut *seed).expect("OS CSPRNG unavailable for MRTR signing key");
        Self::from_seed(&seed)
    }

    /// Construct an MRTR state deterministically from a 32-byte seed (for tests).
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let codec_key = derive_key(seed, CODEC_KEY_DOMAIN);
        let args_key = derive_key(seed, ARGS_KEY_DOMAIN);
        let codec = RequestStateCodec::try_new(codec_key.as_slice())
            .expect("32-byte derived key meets RequestStateCodec::MIN_KEY_LENGTH");
        Self { codec, args_key, missing_public_url_fallbacks: AtomicU64::new(0) }
    }

    /// Count of eligible `2026-07-28` MRTR approval responses that fell back to
    /// `structured_error` because `cfg.public_url` was unset or invalid.
    pub fn missing_public_url_fallbacks(&self) -> u64 {
        self.missing_public_url_fallbacks.load(Ordering::Relaxed)
    }

    /// Record one missing/invalid `public_url` fallback and return the new total.
    pub fn record_missing_public_url_fallback(&self) -> u64 {
        self.missing_public_url_fallbacks.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Seal `MrtrApprovalState` bound to `binding` with TTL
    /// `min(approval_pass_ttl, 15 minutes)`.
    pub fn seal_approval(
        &self,
        cfg: &Config,
        binding: MrtrCallBinding<'_>,
        approval_id: i64,
        gate_tool: &str,
        round: u8,
    ) -> Result<String, rmcp::model::RequestStateError> {
        let ttl = request_state_ttl(cfg);
        self.seal_approval_with_ttl(cfg.clock, binding, approval_id, gate_tool, round, ttl)
    }

    fn seal_approval_with_ttl(
        &self,
        clock: Clock,
        binding: MrtrCallBinding<'_>,
        approval_id: i64,
        gate_tool: &str,
        round: u8,
        ttl: Duration,
    ) -> Result<String, rmcp::model::RequestStateError> {
        let ttl_ms = i64::try_from(ttl.as_millis()).unwrap_or(i64::MAX);
        let expires_at_ms = clock.now_ms().saturating_add(ttl_ms);
        let state = MrtrApprovalState { approval_id, gate_tool: gate_tool.to_string(), round, expires_at_ms };
        let ad = self.build_associated_data(binding);
        self.codec.seal_json_with(&state, &SealOptions::new().associated_data(&ad).ttl(ttl))
    }

    /// Open and verify a client-supplied `requestState` against `binding` and
    /// both wall-clock and `clock` expiry bounds.
    ///
    /// Returns `None` on every failure so callers map all verification errors to
    /// a single opaque JSON-RPC `-32602` error.
    pub fn open_approval(
        &self,
        clock: Clock,
        binding: MrtrCallBinding<'_>,
        sealed: &str,
    ) -> Option<MrtrApprovalState> {
        if sealed.is_empty() {
            return None;
        }
        let ad = self.build_associated_data(binding);
        let state: MrtrApprovalState = self.codec.open_json_with(sealed, &ad).ok()?;
        if clock.now_ms() > state.expires_at_ms {
            return None;
        }
        if state.approval_id <= 0
            || state.gate_tool.is_empty()
            || state.round == 0
            || state.round > MAX_MRTR_APPROVAL_ROUNDS
        {
            return None;
        }
        Some(state)
    }

    fn compute_args_mac(&self, args: &Value) -> [u8; 32] {
        let canon = ua_tools::approvals::canonical_payload(args);
        let mut mac = <HmacSha256 as KeyInit>::new_from_slice(self.args_key.as_slice())
            .expect("HMAC accepts 32-byte key");
        mac.update(ARGS_MAC_DOMAIN);
        mac.update(canon.as_bytes());
        let bytes = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        out
    }

    fn build_associated_data(&self, binding: MrtrCallBinding<'_>) -> Vec<u8> {
        let args_mac = self.compute_args_mac(binding.args);
        let mut ad = Vec::with_capacity(256);
        ad.extend_from_slice(AD_DOMAIN);
        push_len_prefixed(&mut ad, binding.org_id.as_bytes());
        push_len_prefixed(&mut ad, binding.owner.owner_key.as_bytes());
        match binding.owner.principal_digest.as_deref() {
            Some(p) => {
                ad.push(1);
                push_len_prefixed(&mut ad, p.as_bytes());
            }
            None => ad.push(0),
        }
        push_len_prefixed(&mut ad, binding.tool_name.as_bytes());
        ad.extend_from_slice(&args_mac);
        ad
    }
}

/// Deterministic `inputRequests` map key for an approval elicitation.
pub fn approval_request_key(approval_id: i64) -> String {
    format!("ua_approval_{approval_id}")
}

/// Effective TTL for a sealed MRTR `requestState`:
/// `min(approval_pass_ttl_hours, 15 minutes)`.
pub fn request_state_ttl(cfg: &Config) -> Duration {
    let secs = if cfg.approval_pass_ttl_hours.is_finite() && cfg.approval_pass_ttl_hours > 0.0 {
        let raw_secs = cfg.approval_pass_ttl_hours * 3600.0;
        if raw_secs >= MAX_REQUEST_STATE_TTL_SECS as f64 {
            MAX_REQUEST_STATE_TTL_SECS
        } else {
            (raw_secs.floor() as u64).max(1)
        }
    } else {
        MAX_REQUEST_STATE_TTL_SECS
    };
    Duration::from_secs(secs.min(MAX_REQUEST_STATE_TTL_SECS))
}

/// True when the per-request `2026-07-28` `_meta["io.modelcontextprotocol/clientCapabilities"]`
/// advertises URL-mode elicitation (`elicitation.url` object present).
pub fn client_supports_url_elicitation(meta: &RequestMetaObject) -> bool {
    meta.client_capabilities().and_then(|caps| caps.elicitation).and_then(|elicit| elicit.url).is_some()
}

/// Build `{public_url}/ui/approvals/{approval_id}` exclusively from configured
/// `cfg.public_url`, serialized from the parsed URL (never the raw input string).
/// Returns `None` when unset, blank, containing inner control characters
/// (tabs/newlines), non-`http`/`https`, missing a host, or carrying
/// userinfo/query/fragment.
pub fn approval_url(public_url: Option<&str>, approval_id: i64) -> Option<String> {
    let raw = public_url?.trim();
    if raw.is_empty() || raw.chars().any(char::is_control) {
        return None;
    }
    let parsed = url::Url::parse(raw).ok()?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.has_host()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    Some(format!("{}/ui/approvals/{approval_id}", parsed.as_str().trim_end_matches('/')))
}

/// True when `inputResponses` carries a `"decline"` or `"cancel"` elicitation
/// action (for the approval request key or any elicitation entry).
///
/// Note: `"accept"` is **never** treated as an approval; callers always
/// re-enter `Registry::call` -> `approvals::gate`.
pub fn is_declined_or_cancelled(input_responses: Option<&InputResponses>, approval_id: i64) -> bool {
    let Some(map) = input_responses else {
        return false;
    };
    let key = approval_request_key(approval_id);
    if let Some(val) = map.get(&key) {
        return matches!(val.get("action").and_then(Value::as_str), Some("decline" | "cancel"));
    }
    map.values().any(|val| matches!(val.get("action").and_then(Value::as_str), Some("decline" | "cancel")))
}

/// Construct the SEP-2322 `InputRequiredResult` carrying a URL-mode
/// `ElicitRequest` pointing to `url` and the HMAC-sealed `requestState`.
pub fn build_input_required(
    approval_id: i64,
    gate_tool: &str,
    url: String,
    request_state: String,
) -> InputRequiredResult {
    let key = approval_request_key(approval_id);
    let mut requests = InputRequests::new();
    requests.insert(
        key.clone(),
        InputRequest::Elicitation(ElicitRequest::new(ElicitRequestParams::UrlElicitationParams {
            meta: None,
            message: format!(
                "Human approval #{approval_id} is required before `{gate_tool}` can execute. \
                 Open the approval URL to review and resolve it, then retry."
            ),
            url,
            elicitation_id: key,
        })),
    );
    InputRequiredResult::new(Some(requests), Some(request_state))
}

fn derive_key(seed: &[u8; 32], domain: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(seed).expect("HMAC accepts 32-byte key");
    mac.update(domain);
    let bytes = mac.finalize().into_bytes();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&bytes);
    out
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    buf.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::json;
    use ua_core::{ActorKind, DEFAULT_ORG, PrincipalKind};

    use super::*;
    use crate::auth::AuthIdentity;

    fn agent_owner(org: &str, label: &str, principal_id: Option<&str>) -> CallerOwner {
        CallerOwner::from_identity(&AuthIdentity {
            label: label.into(),
            kind: ActorKind::Agent,
            verified: true,
            grant: None,
            org_id: org.into(),
            principal: principal_id.map(|id| (PrincipalKind::Agent, id.into())),
            hub_bearer: true,
            oauth_grant_id: None,
            oauth_client_id: None,
            transport: crate::uds::Transport::Tcp,
        })
        .unwrap()
    }

    #[test]
    fn seal_open_binds_caller_org_tool_args_and_excludes_raw_args_from_payload() {
        let mrtr = McpMrtrState::from_seed(&[0x42; 32]);
        let mut cfg = Config::for_home(std::env::temp_dir());
        cfg.clock = Clock::fixed("2026-12-27T10:00:00Z").unwrap();
        cfg.approval_pass_ttl_hours = 24.0;

        let owner_a = agent_owner(DEFAULT_ORG, "builder-1", Some("ag-1"));
        let owner_b = agent_owner(DEFAULT_ORG, "builder-2", Some("ag-2"));
        let owner_org_b = agent_owner("org-b", "builder-1", Some("ag-1"));

        let args = json!({ "b": "secret-sentinel-value", "a": 7 });
        let reordered_args = json!({ "a": 7, "b": "secret-sentinel-value" });
        let mutated_args = json!({ "a": 8, "b": "secret-sentinel-value" });

        let bind = |org_id, owner, tool_name, args| MrtrCallBinding { org_id, owner, tool_name, args };
        let sealed = mrtr
            .seal_approval(&cfg, bind(DEFAULT_ORG, &owner_a, "task_add", &args), 42, "task_add", 1)
            .unwrap();

        // Sealed body is signed (not encrypted): verify raw argument values NEVER appear inside it.
        let parts: Vec<&str> = sealed.split('.').collect();
        assert_eq!(parts.len(), 3, "expected rs1.<body>.<tag>: {sealed}");
        let body_bytes = URL_SAFE_NO_PAD.decode(parts[1]).unwrap();
        let body_text = String::from_utf8_lossy(&body_bytes);
        assert!(
            !body_text.contains("secret-sentinel-value"),
            "raw arguments must never be stored in requestState: {body_text}"
        );

        // Exact args and key-reordered canonical-equivalent args open cleanly.
        let opened = mrtr
            .open_approval(cfg.clock, bind(DEFAULT_ORG, &owner_a, "task_add", &reordered_args), &sealed)
            .expect("canonical-equivalent args must open");
        assert_eq!(opened.approval_id, 42);
        assert_eq!(opened.gate_tool, "task_add");
        assert_eq!(opened.round, 1);
        assert_eq!(opened.expires_at_ms - cfg.clock.now_ms(), 900_000);

        // Mutated args, wrong tool, foreign caller, foreign org, tampered tag, wrong key all fail.
        assert!(
            mrtr.open_approval(cfg.clock, bind(DEFAULT_ORG, &owner_a, "task_add", &mutated_args), &sealed)
                .is_none()
        );
        assert!(
            mrtr.open_approval(cfg.clock, bind(DEFAULT_ORG, &owner_a, "task_delete", &args), &sealed)
                .is_none()
        );
        assert!(
            mrtr.open_approval(cfg.clock, bind(DEFAULT_ORG, &owner_b, "task_add", &args), &sealed).is_none()
        );
        assert!(
            mrtr.open_approval(cfg.clock, bind("org-b", &owner_org_b, "task_add", &args), &sealed).is_none()
        );
        // Even with identical CallerOwner bytes, differing org_id alone fails closed.
        assert!(mrtr.open_approval(cfg.clock, bind("org-b", &owner_a, "task_add", &args), &sealed).is_none());

        let mut tampered = sealed.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert!(
            mrtr.open_approval(cfg.clock, bind(DEFAULT_ORG, &owner_a, "task_add", &args), &tampered)
                .is_none()
        );

        let other_mrtr = McpMrtrState::from_seed(&[0x99; 32]);
        assert!(
            other_mrtr
                .open_approval(cfg.clock, bind(DEFAULT_ORG, &owner_a, "task_add", &args), &sealed)
                .is_none()
        );

        // Clock expiry (15m + 1ms later) fails closed.
        let expired_clock = Clock::fixed("2026-12-27T10:15:01Z").unwrap();
        assert!(
            mrtr.open_approval(expired_clock, bind(DEFAULT_ORG, &owner_a, "task_add", &args), &sealed)
                .is_none()
        );
    }

    #[test]
    fn wall_clock_ttl_expiry_and_ttl_clamping() {
        let mut cfg = Config::for_home(std::env::temp_dir());
        cfg.approval_pass_ttl_hours = 24.0;
        assert_eq!(request_state_ttl(&cfg), Duration::from_secs(900));
        cfg.approval_pass_ttl_hours = 0.05; // 3 minutes
        assert_eq!(request_state_ttl(&cfg), Duration::from_secs(180));
        cfg.approval_pass_ttl_hours = 0.0;
        assert_eq!(request_state_ttl(&cfg), Duration::from_secs(900));

        // Verify RequestStateCodec's native wall-clock TTL also expires tokens.
        let mrtr = McpMrtrState::from_seed(&[0x11; 32]);
        let owner = agent_owner(DEFAULT_ORG, "builder-1", None);
        let args = json!({ "title": "short-ttl" });
        let binding =
            MrtrCallBinding { org_id: DEFAULT_ORG, owner: &owner, tool_name: "task_add", args: &args };
        let sealed = mrtr
            .seal_approval_with_ttl(Clock::System, binding, 7, "task_add", 1, Duration::from_millis(1))
            .unwrap();
        std::thread::sleep(Duration::from_millis(20));
        assert!(mrtr.open_approval(Clock::System, binding, &sealed).is_none());
    }

    #[test]
    fn approval_url_validates_scheme_host_and_rejects_unsafe_values() {
        assert_eq!(
            approval_url(Some("https://hub.example.com"), 42).as_deref(),
            Some("https://hub.example.com/ui/approvals/42")
        );
        assert_eq!(
            approval_url(Some("https://hub.example.com/"), 42).as_deref(),
            Some("https://hub.example.com/ui/approvals/42")
        );
        assert_eq!(
            approval_url(Some("https:hub.example.com"), 42).as_deref(),
            Some("https://hub.example.com/ui/approvals/42")
        );
        assert_eq!(
            approval_url(Some("http://127.0.0.1:8765/prefix/"), 9).as_deref(),
            Some("http://127.0.0.1:8765/prefix/ui/approvals/9")
        );
        for bad in [
            None,
            Some(""),
            Some("   "),
            Some("not-a-url"),
            Some("ftp://hub.example.com"),
            Some("javascript:alert(1)"),
            Some("https://user:pass@hub.example.com"),
            Some("https://hub.example.com?x=1"),
            Some("https://hub.example.com#frag"),
            Some("https://hub.example.com/\tprefix"),
            Some("https://hub.example.com/\nprefix"),
        ] {
            assert_eq!(approval_url(bad, 42), None, "expected None for {bad:?}");
        }
    }

    #[test]
    fn client_capabilities_url_elicitation_detection() {
        let with_url: RequestMetaObject = serde_json::from_value(json!({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": { "elicitation": { "url": {} } }
        }))
        .unwrap();
        assert!(client_supports_url_elicitation(&with_url));

        for raw in [
            json!({ "io.modelcontextprotocol/clientCapabilities": {} }),
            json!({ "io.modelcontextprotocol/clientCapabilities": { "elicitation": {} } }),
            json!({ "io.modelcontextprotocol/clientCapabilities": { "elicitation": { "form": {} } } }),
            json!({ "io.modelcontextprotocol/clientCapabilities": { "elicitation": { "url": null } } }),
            json!({ "io.modelcontextprotocol/clientCapabilities": { "elicitation": { "url": false } } }),
            json!({}),
        ] {
            let meta: RequestMetaObject = serde_json::from_value(raw.clone()).unwrap();
            assert!(!client_supports_url_elicitation(&meta), "expected false for {raw}");
        }
    }

    #[test]
    fn input_responses_decline_cancel_detection() {
        let accept: InputResponses =
            serde_json::from_value(json!({ "ua_approval_42": { "action": "accept" } })).unwrap();
        assert!(!is_declined_or_cancelled(Some(&accept), 42));

        let decline: InputResponses =
            serde_json::from_value(json!({ "ua_approval_42": { "action": "decline" } })).unwrap();
        assert!(is_declined_or_cancelled(Some(&decline), 42));

        let cancel: InputResponses =
            serde_json::from_value(json!({ "ua_approval_42": { "action": "cancel" } })).unwrap();
        assert!(is_declined_or_cancelled(Some(&cancel), 42));

        assert!(!is_declined_or_cancelled(None, 42));
    }
}
