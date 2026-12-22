//! Harness usage parsers, billing detection, and interactive transcript readers
//! (`docs/cost-ledger.md` §3.2, §3.3, §10, slice S4, task #3080).
//!
//! - **Stream parsers** ([`StreamUsageParser`], [`parse_claude_stream_json`],
//!   [`parse_codex_jsonl`], [`parse_agy_stream_json`]): fold harness JSONL
//!   stdout into [`ParsedUsage`] without inventing prices. Cut-short or
//!   unpriced runs stay `cost_complete = false`.
//! - **Billing detection** ([`parse_claude_auth_status`],
//!   [`parse_codex_login_status`], [`resolve_executor_billing`]): observe
//!   billing from configured provider accounts, CLI status output, and
//!   session/env evidence. Never grant `subscription` without matching
//!   evidence; when uncertain, stay [`Billing::Unknown`].
//! - **Interactive transcript readers** ([`measure_claude_transcript`],
//!   [`measure_codex_transcript`]): read local session JSONL stores
//!   (`<projects>/<proj>/<session>.jsonl` plus `<session>/subagents/*.jsonl`
//!   for Claude Code; `sessions/YYYY/MM/DD/rollout-*-<session>.jsonl` for
//!   Codex), counting each Claude assistant message once per message id and
//!   measuring Codex cumulative deltas over disjoint `[since, until)` windows.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde_json::{Map, Value, json};
use ua_core::{UaError, UaResult};

use crate::class::Billing;
use crate::money::{MICROUSD_PER_USD, Rounding, parse_usd, parse_usd_f64};
use crate::record::Tokens;

/// Maximum single stdout JSONL line accepted by [`StreamUsageParser`] (1 MiB).
const MAX_STREAM_LINE_BYTES: usize = 1024 * 1024;
/// Lines scanned at the head of a Codex rollout for `session_meta`.
const CODEX_SESSION_META_LINES: usize = 5;
/// Environment variables that cause Codex to bill an API provider instead of a
/// subscription login.
pub const CODEX_PROVIDER_KEYS: &[&str] = &["CODEX_API_KEY", "OPENAI_API_KEY", "OPENROUTER_API_KEY"];
/// Environment variables that cause Claude Code to bill an API provider.
pub const CLAUDE_API_KEYS: &[&str] = &["ANTHROPIC_API_KEY"];

/// Harnesses with dedicated stream-JSON / transcript usage parsers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HarnessKind {
    Claude,
    Codex,
    Antigravity,
    Pi,
    Acp,
}

impl HarnessKind {
    /// Canonical lowercase spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            HarnessKind::Claude => "claude",
            HarnessKind::Codex => "codex",
            HarnessKind::Antigravity => "agy",
            HarnessKind::Pi => "pi",
            HarnessKind::Acp => "acp",
        }
    }

    /// Recognize a harness or node-backend name.
    pub fn parse(name: &str) -> Option<Self> {
        let lower = name.trim().to_ascii_lowercase();
        match lower.as_str() {
            "claude" | "claude-code" | "claude_code" | "acp:claude" => Some(Self::Claude),
            "codex" | "codex-cli" | "acp:codex" => Some(Self::Codex),
            "agy" | "antigravity" | "agy-interactive" => Some(Self::Antigravity),
            "pi" | "pi-coding-agent" | "pi-cli" | "pi_cli" | "acp:pi" => Some(Self::Pi),
            "acp" | "acp-agent" => Some(Self::Acp),
            other if other.starts_with("acp:") => Some(Self::Acp),
            _ => None,
        }
    }

    /// Detect the harness from its configured name or the basename of `argv[0]`.
    pub fn detect_from_harness(name: &str, argv: &[String]) -> Option<Self> {
        if let Some(k) = Self::parse(name) {
            return Some(k);
        }
        let lower_name = name.trim().to_ascii_lowercase();
        if lower_name.starts_with("claude-") || lower_name.starts_with("claude_") {
            return Some(Self::Claude);
        }
        if lower_name.starts_with("codex-") || lower_name.starts_with("codex_") {
            return Some(Self::Codex);
        }
        if lower_name.starts_with("agy-")
            || lower_name.starts_with("agy_")
            || lower_name.starts_with("antigravity")
        {
            return Some(Self::Antigravity);
        }
        if lower_name.starts_with("pi-") || lower_name.starts_with("pi_") {
            return Some(Self::Pi);
        }
        if lower_name.starts_with("acp-") || lower_name.starts_with("acp_") {
            return Some(Self::Acp);
        }
        let prog = argv.first()?.trim();
        let base = Path::new(prog).file_name()?.to_str()?.to_ascii_lowercase();
        let stem = base.strip_suffix(".exe").unwrap_or(&base);
        Self::parse(stem)
    }
}

/// Normalized usage extracted from a harness output stream, receipt, or
/// interactive transcript.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUsage {
    pub provider: Option<String>,
    pub model: Option<String>,
    pub tokens: Tokens,
    /// Explicit USD figure reported by the harness in integer micro-USD, or
    /// `None` when tokens only were reported (never invented).
    pub cost_microusd: Option<i64>,
    /// `true` only when a complete terminal usage summary was observed; `false`
    /// for cut-short, failed, or unpriced runs.
    pub cost_complete: bool,
    pub billing: Billing,
    /// Claude Code `system/init.apiKeySource` (`"none"` for OAuth login).
    pub api_key_source: Option<String>,
    /// Codex `thread.started.thread_id`.
    pub thread_id: Option<String>,
    /// Harness session id when reported in the stream.
    pub session_id: Option<String>,
}

impl Default for ParsedUsage {
    fn default() -> Self {
        Self {
            provider: None,
            model: None,
            tokens: Tokens::default(),
            cost_microusd: None,
            cost_complete: false,
            billing: Billing::Unknown,
            api_key_source: None,
            thread_id: None,
            session_id: None,
        }
    }
}

impl ParsedUsage {
    /// True when at least one token counter or explicit cost was measured.
    pub fn has_measurements(&self) -> bool {
        self.tokens.input > 0
            || self.tokens.output > 0
            || self.tokens.cache_read > 0
            || self.tokens.cache_write > 0
            || self.tokens.reasoning > 0
            || self.cost_microusd.is_some()
    }

    /// Fold `other` into `self`, preserving sticky `cost_complete` and sticky
    /// `api` billing (`api > unknown > subscription > local`).
    pub fn merge(&mut self, other: &ParsedUsage) -> UaResult<()> {
        self.tokens = add_tokens(self.tokens, other.tokens)?;
        self.cost_microusd = match (self.cost_microusd, other.cost_microusd) {
            (Some(a), Some(b)) => Some(a.checked_add(b).ok_or_else(overflow)?),
            _ => None,
        };
        self.cost_complete = self.cost_complete && other.cost_complete;
        self.billing = most_chargeable(self.billing, other.billing);
        if self.provider.is_none() {
            self.provider = other.provider.clone();
        }
        if other.model.is_some() {
            self.model = other.model.clone();
        }
        if self.api_key_source.is_none() {
            self.api_key_source = other.api_key_source.clone();
        }
        if self.thread_id.is_none() {
            self.thread_id = other.thread_id.clone();
        }
        if self.session_id.is_none() {
            self.session_id = other.session_id.clone();
        }
        Ok(())
    }

    /// Bounded JSON representation suitable for `dispatch_runs.usage` or
    /// `node_dispatch.receipt_json.usage` (typed fields only, no free text).
    pub fn to_json_value(&self) -> Value {
        let mut obj = Map::new();
        if let Some(p) = &self.provider {
            obj.insert("provider".into(), json!(p));
        }
        if let Some(m) = &self.model {
            obj.insert("model".into(), json!(m));
        }
        obj.insert("billing".into(), json!(self.billing.as_str()));
        obj.insert("input_tokens".into(), json!(self.tokens.input));
        obj.insert("output_tokens".into(), json!(self.tokens.output));
        obj.insert("cache_read_tokens".into(), json!(self.tokens.cache_read));
        obj.insert("cache_write_tokens".into(), json!(self.tokens.cache_write));
        obj.insert("reasoning_tokens".into(), json!(self.tokens.reasoning));
        if let Some(c) = self.cost_microusd {
            obj.insert("cost_microusd".into(), json!(c));
            obj.insert("cost_usd".into(), json!(microusd_decimal_string(c)));
        }
        obj.insert("cost_complete".into(), json!(self.cost_complete));
        if let Some(s) = &self.session_id {
            obj.insert("session_id".into(), json!(s));
        }
        Value::Object(obj)
    }

    /// Parse a bounded usage object submitted in a node receipt or CLI input.
    /// Accepts snake_case hub fields (cache-inclusive), ACP camelCase fields
    /// (`inputTokens`, `outputTokens`, `cachedReadTokens`, `cachedWriteTokens`,
    /// `thoughtTokens`, `totalTokens`, `cost: { amount, currency: "USD" }`),
    /// and Pi fields (`input`, `output`, `cacheRead`, `cacheWrite`,
    /// `reasoning`, `thinking`, `totalTokens`, `cost: { total }`).
    ///
    /// Raw Pi and ACP receipt objects apply the same cache/thought token
    /// normalization as [`parse_pi_jsonl`] and [`parse_acp_jsonl`], while hub
    /// snake_case fields preserve their cache-inclusive meaning.
    /// Returns `None` if `v` is not a JSON object or carries no valid usage fields.
    pub fn from_receipt_json(v: &Value) -> Option<Self> {
        let obj = v.as_object()?;
        let has_hub_snake = obj.contains_key("input_tokens")
            || obj.contains_key("output_tokens")
            || obj.contains_key("cache_read_tokens")
            || obj.contains_key("cache_write_tokens")
            || obj.contains_key("cached_input_tokens")
            || obj.contains_key("cache_creation_input_tokens")
            || obj.contains_key("reasoning_tokens")
            || obj.contains_key("reasoning_output_tokens")
            || obj.contains_key("thinking_tokens");
        let has_acp_camel = obj.contains_key("inputTokens")
            || obj.contains_key("outputTokens")
            || obj.contains_key("cachedReadTokens")
            || obj.contains_key("cacheReadTokens")
            || obj.contains_key("cachedWriteTokens")
            || obj.contains_key("cacheWriteTokens")
            || obj.contains_key("thoughtTokens")
            || obj.contains_key("reasoningTokens");
        let has_pi_short = obj.contains_key("input")
            || obj.contains_key("output")
            || obj.contains_key("cacheRead")
            || obj.contains_key("cacheWrite")
            || obj.contains_key("reasoning")
            || obj.contains_key("thinking");

        let input = opt_nonneg_i64(obj.get("input_tokens"))
            .or_else(|| opt_nonneg_i64(obj.get("inputTokens")))
            .or_else(|| opt_nonneg_i64(obj.get("input")));
        let output = opt_nonneg_i64(obj.get("output_tokens"))
            .or_else(|| opt_nonneg_i64(obj.get("outputTokens")))
            .or_else(|| opt_nonneg_i64(obj.get("output")));
        let cache_read = opt_nonneg_i64(obj.get("cache_read_tokens"))
            .or_else(|| opt_nonneg_i64(obj.get("cached_input_tokens")))
            .or_else(|| opt_nonneg_i64(obj.get("cachedReadTokens")))
            .or_else(|| opt_nonneg_i64(obj.get("cacheReadTokens")))
            .or_else(|| opt_nonneg_i64(obj.get("cacheRead")));
        let cache_write = opt_nonneg_i64(obj.get("cache_write_tokens"))
            .or_else(|| opt_nonneg_i64(obj.get("cache_creation_input_tokens")))
            .or_else(|| opt_nonneg_i64(obj.get("cachedWriteTokens")))
            .or_else(|| opt_nonneg_i64(obj.get("cacheWriteTokens")))
            .or_else(|| opt_nonneg_i64(obj.get("cacheWrite")));
        let reasoning = opt_nonneg_i64(obj.get("reasoning_tokens"))
            .or_else(|| opt_nonneg_i64(obj.get("reasoning_output_tokens")))
            .or_else(|| opt_nonneg_i64(obj.get("thoughtTokens")))
            .or_else(|| opt_nonneg_i64(obj.get("reasoningTokens")))
            .or_else(|| opt_nonneg_i64(obj.get("thinking_tokens")))
            .or_else(|| opt_nonneg_i64(obj.get("reasoning")))
            .or_else(|| opt_nonneg_i64(obj.get("thinking")));
        let total_tokens =
            opt_nonneg_i64(obj.get("totalTokens")).or_else(|| opt_nonneg_i64(obj.get("total_tokens")));
        let cost_microusd = obj
            .get("cost_microusd")
            .and_then(Value::as_i64)
            .filter(|&c| c >= 0)
            .or_else(|| parse_opt_usd(obj.get("cost_usd")))
            .or_else(|| parse_opt_usd(obj.get("total_cost_usd")))
            .or_else(|| parse_acp_or_pi_cost(obj.get("cost")));
        let billing = obj
            .get("billing")
            .and_then(Value::as_str)
            .and_then(|s| Billing::parse(s).ok())
            .unwrap_or(Billing::Unknown);
        let provider = obj.get("provider").and_then(Value::as_str).and_then(sanitize_label);
        let model = obj.get("model").and_then(Value::as_str).and_then(sanitize_label);
        let session_id = obj
            .get("session_id")
            .or_else(|| obj.get("sessionId"))
            .and_then(Value::as_str)
            .and_then(sanitize_id);
        let reported_complete = obj.get("cost_complete").and_then(Value::as_bool);

        let any_field = input.is_some()
            || output.is_some()
            || cache_read.is_some()
            || cache_write.is_some()
            || reasoning.is_some()
            || cost_microusd.is_some()
            || reported_complete.is_some()
            || obj.get("billing").and_then(Value::as_str).is_some();
        if !any_field {
            return None;
        }
        let raw_tokens = Tokens {
            input: input.unwrap_or(0),
            output: output.unwrap_or(0),
            cache_read: cache_read.unwrap_or(0),
            cache_write: cache_write.unwrap_or(0),
            reasoning: reasoning.unwrap_or(0),
        };
        let tokens = if has_hub_snake {
            raw_tokens
        } else if has_acp_camel {
            normalize_acp_tokens(raw_tokens, total_tokens)
        } else if has_pi_short {
            normalize_pi_tokens(raw_tokens, total_tokens)
        } else {
            raw_tokens
        };
        let default_complete = cost_microusd.is_some() || !billing.needs_dollars();
        let cost_complete = reported_complete.unwrap_or(default_complete);
        Some(Self {
            provider,
            model,
            tokens,
            cost_microusd,
            cost_complete,
            billing,
            api_key_source: None,
            thread_id: None,
            session_id,
        })
    }
}

/// Format integer micro-USD as an exact decimal string (without `$`), e.g.
/// `12_500 -> "0.0125"`, `5_000_000 -> "5.00"`.
pub fn microusd_decimal_string(microusd: i64) -> String {
    let sign = if microusd < 0 { "-" } else { "" };
    let abs = microusd.unsigned_abs();
    let dollars = abs / (MICROUSD_PER_USD as u64);
    let rem = abs % (MICROUSD_PER_USD as u64);
    let frac = format!("{rem:06}");
    let trimmed = frac.trim_end_matches('0');
    let shown = if trimmed.len() < 2 { &frac[..2] } else { trimmed };
    format!("{sign}{dollars}.{shown}")
}

/// Format integer micro-USD with a leading `$`, e.g. `12_500 -> "$0.0125"`.
pub fn format_microusd(microusd: i64) -> String {
    if microusd < 0 {
        format!("-${}", microusd_decimal_string(microusd.saturating_neg()))
    } else {
        format!("${}", microusd_decimal_string(microusd))
    }
}

/// Most chargeable billing of two: `api > unknown > subscription > local`.
pub fn most_chargeable(a: Billing, b: Billing) -> Billing {
    let rank = |x: Billing| match x {
        Billing::Api => 3,
        Billing::Unknown => 2,
        Billing::Subscription => 1,
        Billing::Local => 0,
    };
    if rank(a) >= rank(b) { a } else { b }
}

fn overflow() -> UaError {
    UaError::invalid_code("cost_overflow", "token or cost total overflows i64")
}

fn add_tokens(a: Tokens, b: Tokens) -> UaResult<Tokens> {
    Ok(Tokens {
        input: a.input.checked_add(b.input).ok_or_else(overflow)?,
        output: a.output.checked_add(b.output).ok_or_else(overflow)?,
        cache_read: a.cache_read.checked_add(b.cache_read).ok_or_else(overflow)?,
        cache_write: a.cache_write.checked_add(b.cache_write).ok_or_else(overflow)?,
        reasoning: a.reasoning.checked_add(b.reasoning).ok_or_else(overflow)?,
    })
}

fn opt_nonneg_i64(v: Option<&Value>) -> Option<i64> {
    let v = v?;
    if v.is_boolean() {
        return None;
    }
    v.as_i64().filter(|&n| n >= 0)
}

fn parse_opt_usd(v: Option<&Value>) -> Option<i64> {
    let v = v?;
    match v {
        Value::String(s) => parse_usd(s, Rounding::Up).ok(),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                let i = i64::try_from(u).ok()?;
                i.checked_mul(MICROUSD_PER_USD)
            } else {
                let f = n.as_f64()?;
                parse_usd_f64(f, Rounding::Up).ok()
            }
        }
        _ => None,
    }
}

/// Sanitize a provider/model name to the evidence export's safe label alphabet
/// (`[A-Za-z0-9._:@/+-]`, 1..=128). Drops `<synthetic>` and empty/invalid values.
pub fn sanitize_label(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() || t == "<synthetic>" {
        return None;
    }
    let clean: String = t
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '@' | '/' | '+' | '-'))
        .take(128)
        .collect();
    if clean.is_empty() { None } else { Some(clean) }
}

/// Sanitize a run/session id to `[A-Za-z0-9._:-]`, 1..=128.
pub fn sanitize_id(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() || t.len() > 128 {
        return None;
    }
    if t.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-')) {
        Some(t.to_string())
    } else {
        None
    }
}

/// Validate a harness session id used to locate files on disk: no path
/// separators or `..` segments, `[A-Za-z0-9][A-Za-z0-9._:-]{0,127}`.
pub fn valid_session_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_alphanumeric()
        && !s.contains("..")
        && bytes.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

// ---------------------------------------------------------------------------
// Stream-JSON / JSONL parsers (Claude Code, Codex, Antigravity)
// ---------------------------------------------------------------------------

/// Streaming line-by-line usage accumulator for a running dispatch child.
/// Survives run-log truncation; tracks one small token tuple per distinct
/// Claude assistant message id so streamed chunk updates deduplicate.
#[derive(Debug)]
pub struct StreamUsageParser {
    kind: HarnessKind,
    events_count: usize,
    // Claude state
    claude_model: Option<String>,
    claude_api_key_source: Option<String>,
    claude_session_id: Option<String>,
    claude_result: Option<(Tokens, Option<i64>, bool)>, // (tokens, cost_microusd, is_error)
    claude_messages: HashMap<String, Tokens>,
    // Codex state
    codex_thread_id: Option<String>,
    codex_tokens: Tokens,
    codex_turns: usize,
    codex_failed: bool,
    // Antigravity state
    agy_model: Option<String>,
    agy_provider: Option<String>,
    agy_session_id: Option<String>,
    agy_result: Option<(Tokens, Option<i64>, bool)>, // (tokens, cost_microusd, ok)
    // Pi (--mode json) state
    pi_provider: Option<String>,
    pi_model: Option<String>,
    pi_session_id: Option<String>,
    pi_tokens: Tokens,
    pi_cost_microusd: i64,
    pi_cost_seen: bool,
    pi_all_priced: bool,
    pi_message_end_count: usize,
    pi_turn_end_tokens: Tokens,
    pi_turn_end_cost_microusd: i64,
    pi_turn_end_cost_seen: bool,
    pi_turn_end_all_priced: bool,
    pi_turn_end_count: usize,
    pi_agent_end_tokens: Tokens,
    pi_agent_end_cost_microusd: i64,
    pi_agent_end_cost_seen: bool,
    pi_agent_end_all_priced: bool,
    pi_agent_end_count: usize,
    pi_agent_ended: bool,
    pi_failed: bool,
    // ACP (JSON-RPC / relay) state
    acp_provider: Option<String>,
    acp_model: Option<String>,
    acp_session_id: Option<String>,
    acp_turn_tokens: Tokens,
    acp_turn_cost_microusd: i64,
    acp_turn_cost_seen: bool,
    acp_turn_all_priced: bool,
    acp_turn_count: usize,
    acp_update_tokens: Option<Tokens>,
    acp_update_cost_microusd: Option<i64>,
    acp_saw_terminal: bool,
    acp_failed: bool,
    // Remainder of an incomplete stdout line across chunks
    pending: String,
    drop_current_line: bool,
}

impl StreamUsageParser {
    pub fn new(kind: HarnessKind) -> Self {
        Self {
            kind,
            events_count: 0,
            claude_model: None,
            claude_api_key_source: None,
            claude_session_id: None,
            claude_result: None,
            claude_messages: HashMap::new(),
            codex_thread_id: None,
            codex_tokens: Tokens::default(),
            codex_turns: 0,
            codex_failed: false,
            agy_model: None,
            agy_provider: None,
            agy_session_id: None,
            agy_result: None,
            pi_provider: None,
            pi_model: None,
            pi_session_id: None,
            pi_tokens: Tokens::default(),
            pi_cost_microusd: 0,
            pi_cost_seen: false,
            pi_all_priced: true,
            pi_message_end_count: 0,
            pi_turn_end_tokens: Tokens::default(),
            pi_turn_end_cost_microusd: 0,
            pi_turn_end_cost_seen: false,
            pi_turn_end_all_priced: true,
            pi_turn_end_count: 0,
            pi_agent_end_tokens: Tokens::default(),
            pi_agent_end_cost_microusd: 0,
            pi_agent_end_cost_seen: false,
            pi_agent_end_all_priced: true,
            pi_agent_end_count: 0,
            pi_agent_ended: false,
            pi_failed: false,
            acp_provider: None,
            acp_model: None,
            acp_session_id: None,
            acp_turn_tokens: Tokens::default(),
            acp_turn_cost_microusd: 0,
            acp_turn_cost_seen: false,
            acp_turn_all_priced: true,
            acp_turn_count: 0,
            acp_update_tokens: None,
            acp_update_cost_microusd: None,
            acp_saw_terminal: false,
            acp_failed: false,
            pending: String::new(),
            drop_current_line: false,
        }
    }

    pub fn kind(&self) -> HarnessKind {
        self.kind
    }

    /// Feed an arbitrary UTF-8 chunk from stdout (may split across lines).
    pub fn push_chunk(&mut self, text: &str) {
        for piece in text.split_inclusive('\n') {
            if let Some(body) = piece.strip_suffix('\n') {
                let body = body.strip_suffix('\r').unwrap_or(body);
                if self.drop_current_line {
                    self.pending.clear();
                    self.drop_current_line = false;
                } else if self.pending.is_empty() {
                    self.push_line(body);
                } else if self.pending.len() + body.len() <= MAX_STREAM_LINE_BYTES {
                    let mut line = std::mem::take(&mut self.pending);
                    line.push_str(body);
                    self.push_line(&line);
                } else {
                    self.pending.clear();
                }
            } else if !self.drop_current_line {
                if self.pending.len() + piece.len() <= MAX_STREAM_LINE_BYTES {
                    self.pending.push_str(piece);
                } else {
                    self.pending.clear();
                    self.drop_current_line = true;
                }
            }
        }
    }

    /// Feed one complete line of stdout.
    pub fn push_line(&mut self, line: &str) {
        let trimmed = line.trim();
        if trimmed.len() > MAX_STREAM_LINE_BYTES || !trimmed.starts_with('{') {
            return;
        }
        let Ok(Value::Object(event)) = serde_json::from_str::<Value>(trimmed) else {
            return;
        };
        self.events_count += 1;
        match self.kind {
            HarnessKind::Claude => self.push_claude(&event),
            HarnessKind::Codex => self.push_codex(&event),
            HarnessKind::Antigravity => self.push_agy(&event),
            HarnessKind::Pi => self.push_pi(&event),
            HarnessKind::Acp => self.push_acp(&event),
        }
    }

    fn push_claude(&mut self, event: &Map<String, Value>) {
        let etype = event.get("type").and_then(Value::as_str).unwrap_or("");
        if etype == "system" {
            if event.get("subtype").and_then(Value::as_str) == Some("init") {
                if self.claude_api_key_source.is_none() {
                    self.claude_api_key_source =
                        event.get("apiKeySource").and_then(Value::as_str).map(str::to_string);
                }
                if self.claude_session_id.is_none() {
                    self.claude_session_id =
                        event.get("session_id").and_then(Value::as_str).and_then(sanitize_id);
                }
            }
            if self.claude_model.is_none() {
                self.claude_model = event.get("model").and_then(Value::as_str).and_then(sanitize_label);
            }
            return;
        }
        if etype == "result" {
            let is_error = event.get("is_error").and_then(Value::as_bool).unwrap_or(false);
            if self.claude_session_id.is_none() {
                self.claude_session_id =
                    event.get("session_id").and_then(Value::as_str).and_then(sanitize_id);
            }
            let tokens = event.get("usage").and_then(extract_anthropic_tokens).unwrap_or_default();
            let cost =
                parse_opt_usd(event.get("total_cost_usd")).or_else(|| parse_opt_usd(event.get("cost_usd")));
            if tokens_any(tokens) || cost.is_some() {
                self.claude_result = Some((tokens, cost, is_error));
            }
            return;
        }
        if etype == "assistant"
            && let Some(msg) = event.get("message").and_then(Value::as_object)
        {
            if self.claude_model.is_none() {
                self.claude_model = msg.get("model").and_then(Value::as_str).and_then(sanitize_label);
            }
            if let Some(raw_usage) = msg.get("usage")
                && let Some(tokens) = extract_anthropic_tokens(raw_usage)
            {
                let key = msg
                    .get("id")
                    .and_then(Value::as_str)
                    .or_else(|| event.get("requestId").and_then(Value::as_str))
                    .or_else(|| event.get("uuid").and_then(Value::as_str))
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("_anon{}", self.events_count));
                // Keep the latest snapshot for a streamed message id.
                self.claude_messages.insert(key, tokens);
            }
        }
    }

    fn push_codex(&mut self, event: &Map<String, Value>) {
        let etype = event.get("type").and_then(Value::as_str).unwrap_or("");
        match etype {
            "thread.started" => {
                if self.codex_thread_id.is_none() {
                    self.codex_thread_id =
                        event.get("thread_id").and_then(Value::as_str).and_then(sanitize_id);
                }
            }
            "turn.completed" => {
                self.codex_turns += 1;
                if let Some(t) = event.get("usage").and_then(extract_codex_tokens) {
                    self.codex_tokens = saturating_add_tokens(self.codex_tokens, t);
                }
            }
            "turn.failed" | "error" => {
                self.codex_failed = true;
            }
            _ => {}
        }
    }

    fn push_agy(&mut self, event: &Map<String, Value>) {
        let etype = event.get("event").and_then(Value::as_str).unwrap_or("");
        if etype == "init" {
            if self.agy_model.is_none() {
                self.agy_model = event
                    .get("model")
                    .or_else(|| event.get("init").and_then(|i| i.get("model")))
                    .and_then(Value::as_str)
                    .and_then(sanitize_label);
            }
            if self.agy_session_id.is_none() {
                self.agy_session_id = event
                    .get("session_id")
                    .or_else(|| event.get("init").and_then(|i| i.get("session_id")))
                    .and_then(Value::as_str)
                    .and_then(sanitize_id);
            }
            return;
        }
        if etype == "result"
            && let Some(res) = event.get("result").and_then(Value::as_object)
        {
            if self.agy_model.is_none() {
                self.agy_model = res.get("model").and_then(Value::as_str).and_then(sanitize_label);
            }
            if self.agy_provider.is_none() {
                self.agy_provider = res.get("provider").and_then(Value::as_str).and_then(sanitize_label);
            }
            if self.agy_session_id.is_none() {
                self.agy_session_id = res.get("session_id").and_then(Value::as_str).and_then(sanitize_id);
            }
            let ok = res.get("status").and_then(Value::as_str) == Some("SUCCESS");
            if let Some(raw_usage) = res.get("usage").and_then(Value::as_object) {
                let tokens = Tokens {
                    input: opt_nonneg_i64(raw_usage.get("input_tokens")).unwrap_or(0),
                    output: opt_nonneg_i64(raw_usage.get("output_tokens")).unwrap_or(0),
                    cache_read: opt_nonneg_i64(raw_usage.get("cache_read_tokens"))
                        .or_else(|| opt_nonneg_i64(raw_usage.get("cached_input_tokens")))
                        .unwrap_or(0),
                    cache_write: opt_nonneg_i64(raw_usage.get("cache_write_tokens")).unwrap_or(0),
                    reasoning: opt_nonneg_i64(raw_usage.get("reasoning_tokens"))
                        .or_else(|| opt_nonneg_i64(raw_usage.get("thinking_tokens")))
                        .unwrap_or(0),
                };
                let cost = parse_opt_usd(raw_usage.get("total_cost_usd"))
                    .or_else(|| parse_opt_usd(raw_usage.get("cost_usd")))
                    .or_else(|| parse_opt_usd(res.get("total_cost_usd")))
                    .or_else(|| parse_opt_usd(res.get("cost_usd")));
                if tokens_any(tokens) || cost.is_some() {
                    self.agy_result = Some((tokens, cost, ok));
                }
            }
        }
    }

    fn push_pi(&mut self, event: &Map<String, Value>) {
        let etype = event.get("type").and_then(Value::as_str).unwrap_or("");
        match etype {
            "session" => {
                if self.pi_session_id.is_none() {
                    self.pi_session_id = event
                        .get("id")
                        .or_else(|| event.get("session_id"))
                        .or_else(|| event.get("sessionId"))
                        .and_then(Value::as_str)
                        .and_then(sanitize_id);
                }
            }
            "message_end" => {
                if let Some(msg) = event.get("message").and_then(Value::as_object) {
                    if is_pi_error_stop(msg) {
                        self.pi_failed = true;
                    }
                    if is_pi_assistant_msg(msg) {
                        self.capture_pi_meta(msg);
                        if let Some((tokens, cost)) = extract_pi_message_usage(msg, event) {
                            self.pi_message_end_count += 1;
                            self.pi_tokens = saturating_add_tokens(self.pi_tokens, tokens);
                            match cost {
                                Some(c) => {
                                    self.pi_cost_seen = true;
                                    self.pi_cost_microusd = self.pi_cost_microusd.saturating_add(c);
                                }
                                None => self.pi_all_priced = false,
                            }
                        }
                    }
                }
            }
            "turn_end" => {
                if let Some(msg) = event.get("message").and_then(Value::as_object) {
                    if is_pi_error_stop(msg) {
                        self.pi_failed = true;
                    }
                    if is_pi_assistant_msg(msg) {
                        self.capture_pi_meta(msg);
                        if let Some((tokens, cost)) = extract_pi_message_usage(msg, event) {
                            self.pi_turn_end_count += 1;
                            self.pi_turn_end_tokens = saturating_add_tokens(self.pi_turn_end_tokens, tokens);
                            match cost {
                                Some(c) => {
                                    self.pi_turn_end_cost_seen = true;
                                    self.pi_turn_end_cost_microusd =
                                        self.pi_turn_end_cost_microusd.saturating_add(c);
                                }
                                None => self.pi_turn_end_all_priced = false,
                            }
                        }
                    }
                }
            }
            "agent_end" => {
                self.pi_agent_ended = true;
                if let Some(msgs) = event.get("messages").and_then(Value::as_array) {
                    for raw_msg in msgs {
                        let Some(msg) = raw_msg.as_object() else { continue };
                        if is_pi_error_stop(msg) {
                            self.pi_failed = true;
                        }
                        if is_pi_assistant_msg(msg) {
                            self.capture_pi_meta(msg);
                            if let Some((tokens, cost)) = extract_pi_message_usage(msg, event) {
                                self.pi_agent_end_count += 1;
                                self.pi_agent_end_tokens =
                                    saturating_add_tokens(self.pi_agent_end_tokens, tokens);
                                match cost {
                                    Some(c) => {
                                        self.pi_agent_end_cost_seen = true;
                                        self.pi_agent_end_cost_microusd =
                                            self.pi_agent_end_cost_microusd.saturating_add(c);
                                    }
                                    None => self.pi_agent_end_all_priced = false,
                                }
                            }
                        }
                    }
                }
            }
            "error" => {
                self.pi_failed = true;
            }
            _ => {}
        }
    }

    fn capture_pi_meta(&mut self, msg: &Map<String, Value>) {
        if self.pi_provider.is_none() {
            self.pi_provider = msg.get("provider").and_then(Value::as_str).and_then(sanitize_label);
        }
        if let Some(m) = msg.get("model").and_then(Value::as_str).and_then(sanitize_label) {
            self.pi_model = Some(m);
        }
    }

    fn capture_acp_meta(&mut self, obj: &Map<String, Value>) {
        if self.acp_session_id.is_none() {
            self.acp_session_id = obj
                .get("sessionId")
                .or_else(|| obj.get("session_id"))
                .or_else(|| obj.get("acp_session_id"))
                .and_then(Value::as_str)
                .and_then(sanitize_id);
        }
        if self.acp_provider.is_none() {
            self.acp_provider = obj.get("provider").and_then(Value::as_str).and_then(sanitize_label);
        }
        if let Some(m) = obj.get("model").and_then(Value::as_str).and_then(sanitize_label) {
            self.acp_model = Some(m);
        }
    }

    fn push_acp(&mut self, event: &Map<String, Value>) {
        self.capture_acp_meta(event);
        if event.get("error").is_some_and(|e| !e.is_null()) {
            self.acp_failed = true;
            return;
        }

        // 1. JSON-RPC 2.0 `session/update` notification with `sessionUpdate == "usage_update"`.
        if event.get("method").and_then(Value::as_str) == Some("session/update")
            && let Some(params) = event.get("params").and_then(Value::as_object)
        {
            self.capture_acp_meta(params);
            if let Some(update) = params.get("update").and_then(Value::as_object) {
                self.capture_acp_meta(update);
                if update.get("sessionUpdate").and_then(Value::as_str) == Some("usage_update") {
                    let usage_val = update
                        .get("cumulativeUsage")
                        .or_else(|| update.get("cumulative_usage"))
                        .or_else(|| update.get("usage"));
                    if let Some(tokens) = usage_val
                        .and_then(extract_acp_tokens)
                        .or_else(|| extract_acp_tokens(&Value::Object(update.clone())))
                    {
                        self.acp_update_tokens = Some(tokens);
                    }
                    if let Some(cost) = parse_acp_or_pi_cost(update.get("cost"))
                        .or_else(|| parse_opt_usd(update.get("cost_usd")))
                        .or_else(|| parse_opt_usd(update.get("total_cost_usd")))
                    {
                        self.acp_update_cost_microusd = Some(cost);
                    }
                }
            }
            return;
        }

        // 2. JSON-RPC 2.0 `session/prompt` response (`result` object).
        if let Some(result) = event.get("result").and_then(Value::as_object) {
            self.capture_acp_meta(result);
            self.record_acp_turn_object(result);
            return;
        }

        // 3. Flat / relay ACP JSONL events (`acp_kind` / `kind` / `type`).
        //    Do not match bare `type: "result"` without ACP markers so a native
        //    Claude Code `stream-json` result line is never hijacked here.
        let explicit_acp_kind = event.get("acp_kind").or_else(|| event.get("kind")).and_then(Value::as_str);
        let kind = explicit_acp_kind.or_else(|| {
            let t = event.get("type").and_then(Value::as_str)?;
            if t == "result" {
                let looks_acp = event.get("stopReason").is_some()
                    || event.get("usage").and_then(|u| u.get("inputTokens")).is_some();
                looks_acp.then_some(t)
            } else {
                Some(t)
            }
        });
        match kind.unwrap_or("") {
            "usage_update" => {
                let container = event.get("data").and_then(Value::as_object).unwrap_or(event);
                self.capture_acp_meta(container);
                let usage_val = container
                    .get("cumulativeUsage")
                    .or_else(|| container.get("cumulative_usage"))
                    .or_else(|| container.get("usage"));
                if let Some(tokens) = usage_val
                    .and_then(extract_acp_tokens)
                    .or_else(|| extract_acp_tokens(&Value::Object(container.clone())))
                {
                    self.acp_update_tokens = Some(tokens);
                }
                if let Some(cost) = parse_acp_or_pi_cost(container.get("cost"))
                    .or_else(|| parse_opt_usd(container.get("cost_usd")))
                    .or_else(|| parse_opt_usd(container.get("total_cost_usd")))
                {
                    self.acp_update_cost_microusd = Some(cost);
                }
            }
            "turn_end" | "prompt_response" | "result" => {
                let container = event.get("data").and_then(Value::as_object).unwrap_or(event);
                self.capture_acp_meta(container);
                self.record_acp_turn_object(container);
            }
            "error" | "turn_failed" => {
                self.acp_failed = true;
            }
            _ => {}
        }
    }

    fn record_acp_turn_object(&mut self, obj: &Map<String, Value>) {
        if let Some(stop) = obj.get("stopReason").or_else(|| obj.get("stop_reason")).and_then(Value::as_str) {
            match stop {
                "cancelled" | "canceled" | "error" | "failed" => self.acp_failed = true,
                _ => self.acp_saw_terminal = true,
            }
        }
        let usage_obj = obj.get("usage");
        let tokens = usage_obj.and_then(extract_acp_tokens);
        let cost = parse_acp_or_pi_cost(obj.get("cost"))
            .or_else(|| parse_opt_usd(obj.get("cost_usd")))
            .or_else(|| parse_opt_usd(obj.get("total_cost_usd")))
            .or_else(|| usage_obj.and_then(|u| parse_acp_or_pi_cost(u.get("cost"))))
            .or_else(|| usage_obj.and_then(|u| parse_opt_usd(u.get("cost_usd"))))
            .or_else(|| usage_obj.and_then(|u| parse_opt_usd(u.get("total_cost_usd"))));
        if let Some(t) = tokens {
            self.acp_turn_count += 1;
            self.acp_turn_tokens = saturating_add_tokens(self.acp_turn_tokens, t);
            match cost {
                Some(c) => {
                    self.acp_turn_cost_seen = true;
                    self.acp_turn_cost_microusd = self.acp_turn_cost_microusd.saturating_add(c);
                }
                None => self.acp_turn_all_priced = false,
            }
        } else if let Some(c) = cost {
            self.acp_turn_cost_seen = true;
            self.acp_turn_cost_microusd = self.acp_turn_cost_microusd.saturating_add(c);
        }
    }

    /// Flush any remaining trailing line and emit the final [`ParsedUsage`].
    /// `clean_exit` should be `true` only when the process exited 0 without
    /// timeout, shutdown, or kill-switch interruption.
    pub fn finish(mut self, clean_exit: bool) -> Option<ParsedUsage> {
        if !self.drop_current_line && !self.pending.is_empty() {
            let tail = std::mem::take(&mut self.pending);
            self.push_line(&tail);
        }
        match self.kind {
            HarnessKind::Claude => {
                if let Some((tokens, cost_microusd, is_error)) = self.claude_result {
                    return Some(ParsedUsage {
                        provider: Some("anthropic".into()),
                        model: self.claude_model,
                        tokens,
                        cost_microusd,
                        cost_complete: clean_exit && !is_error && cost_microusd.is_some(),
                        billing: Billing::Unknown,
                        api_key_source: self.claude_api_key_source,
                        thread_id: None,
                        session_id: self.claude_session_id,
                    });
                }
                if self.claude_messages.is_empty() {
                    return None;
                }
                let mut total = Tokens::default();
                for t in self.claude_messages.values() {
                    total = saturating_add_tokens(total, *t);
                }
                Some(ParsedUsage {
                    provider: Some("anthropic".into()),
                    model: self.claude_model,
                    tokens: total,
                    cost_microusd: None,
                    // No terminal result event: cut short, never complete.
                    cost_complete: false,
                    billing: Billing::Unknown,
                    api_key_source: self.claude_api_key_source,
                    thread_id: None,
                    session_id: self.claude_session_id,
                })
            }
            HarnessKind::Codex => {
                if !tokens_any(self.codex_tokens) {
                    return None;
                }
                Some(ParsedUsage {
                    provider: Some("openai".into()),
                    model: None,
                    tokens: self.codex_tokens,
                    cost_microusd: None,
                    // Codex reports tokens only; clean_exit && !failed lets a
                    // proven subscription/local run classify complete while
                    // api/unknown billing forces incomplete in ua_cost::record.
                    cost_complete: clean_exit && !self.codex_failed && self.codex_turns > 0,
                    billing: Billing::Unknown,
                    api_key_source: None,
                    thread_id: self.codex_thread_id.clone(),
                    session_id: self.codex_thread_id,
                })
            }
            HarnessKind::Antigravity => {
                let (tokens, cost_microusd, ok) = self.agy_result?;
                Some(ParsedUsage {
                    provider: self.agy_provider,
                    model: self.agy_model,
                    tokens,
                    cost_microusd,
                    cost_complete: clean_exit && ok && cost_microusd.is_some(),
                    billing: Billing::Unknown,
                    api_key_source: None,
                    thread_id: None,
                    session_id: self.agy_session_id,
                })
            }
            HarnessKind::Pi => {
                let (tokens, cost_seen, all_priced, cost_sum, count) = if self.pi_message_end_count > 0 {
                    (
                        self.pi_tokens,
                        self.pi_cost_seen,
                        self.pi_all_priced,
                        self.pi_cost_microusd,
                        self.pi_message_end_count,
                    )
                } else if self.pi_turn_end_count > 0 {
                    (
                        self.pi_turn_end_tokens,
                        self.pi_turn_end_cost_seen,
                        self.pi_turn_end_all_priced,
                        self.pi_turn_end_cost_microusd,
                        self.pi_turn_end_count,
                    )
                } else {
                    (
                        self.pi_agent_end_tokens,
                        self.pi_agent_end_cost_seen,
                        self.pi_agent_end_all_priced,
                        self.pi_agent_end_cost_microusd,
                        self.pi_agent_end_count,
                    )
                };
                if count == 0 || (!tokens_any(tokens) && !cost_seen) {
                    return None;
                }
                let mixed_partial_pricing = cost_seen && !all_priced;
                let cost_microusd = if cost_seen && all_priced { Some(cost_sum) } else { None };
                Some(ParsedUsage {
                    provider: self.pi_provider,
                    model: self.pi_model,
                    tokens,
                    cost_microusd,
                    cost_complete: clean_exit
                        && !self.pi_failed
                        && self.pi_agent_ended
                        && !mixed_partial_pricing,
                    billing: Billing::Unknown,
                    api_key_source: None,
                    thread_id: None,
                    session_id: self.pi_session_id,
                })
            }
            HarnessKind::Acp => {
                let (tokens, cost_microusd, mixed_partial_pricing) = if self.acp_turn_count > 0 {
                    let mixed = self.acp_turn_cost_seen && !self.acp_turn_all_priced;
                    let cost = if self.acp_turn_cost_seen && self.acp_turn_all_priced {
                        Some(self.acp_turn_cost_microusd)
                    } else if mixed {
                        None
                    } else {
                        self.acp_update_cost_microusd
                    };
                    (self.acp_turn_tokens, cost, mixed)
                } else if let Some(t) = self.acp_update_tokens {
                    (t, self.acp_update_cost_microusd, false)
                } else {
                    let c = self.acp_update_cost_microusd?;
                    (Tokens::default(), Some(c), false)
                };
                if !tokens_any(tokens) && cost_microusd.is_none() {
                    return None;
                }
                Some(ParsedUsage {
                    provider: self.acp_provider,
                    model: self.acp_model,
                    tokens,
                    cost_microusd,
                    cost_complete: clean_exit
                        && !self.acp_failed
                        && (self.acp_saw_terminal || self.acp_turn_count > 0)
                        && !mixed_partial_pricing,
                    billing: Billing::Unknown,
                    api_key_source: None,
                    thread_id: None,
                    session_id: self.acp_session_id,
                })
            }
        }
    }
}

/// Parse Claude Code `--output-format stream-json` stdout.
pub fn parse_claude_stream_json(stdout: &str, clean_exit: bool) -> Option<ParsedUsage> {
    parse_harness_output(HarnessKind::Claude, stdout, clean_exit)
}

/// Parse `codex exec --json` stdout.
pub fn parse_codex_jsonl(stdout: &str, clean_exit: bool) -> Option<ParsedUsage> {
    parse_harness_output(HarnessKind::Codex, stdout, clean_exit)
}

/// Parse `agy -p --output-format stream-json` stdout.
pub fn parse_agy_stream_json(stdout: &str, clean_exit: bool) -> Option<ParsedUsage> {
    parse_harness_output(HarnessKind::Antigravity, stdout, clean_exit)
}

/// Parse `pi --mode json` stdout JSONL event streams.
pub fn parse_pi_jsonl(stdout: &str, clean_exit: bool) -> Option<ParsedUsage> {
    parse_harness_output(HarnessKind::Pi, stdout, clean_exit)
}

/// Parse ACP JSON-RPC 2.0 / relay usage streams (`session/update` `usage_update`
/// notifications and `session/prompt` results).
pub fn parse_acp_jsonl(stdout: &str, clean_exit: bool) -> Option<ParsedUsage> {
    parse_harness_output(HarnessKind::Acp, stdout, clean_exit)
}

/// Parse stdout for any supported harness kind.
pub fn parse_harness_output(kind: HarnessKind, stdout: &str, clean_exit: bool) -> Option<ParsedUsage> {
    let mut parser = StreamUsageParser::new(kind);
    parser.push_chunk(stdout);
    parser.finish(clean_exit)
}

fn tokens_any(t: Tokens) -> bool {
    t.input > 0 || t.output > 0 || t.cache_read > 0 || t.cache_write > 0 || t.reasoning > 0
}

fn saturating_add_tokens(a: Tokens, b: Tokens) -> Tokens {
    Tokens {
        input: a.input.saturating_add(b.input),
        output: a.output.saturating_add(b.output),
        cache_read: a.cache_read.saturating_add(b.cache_read),
        cache_write: a.cache_write.saturating_add(b.cache_write),
        reasoning: a.reasoning.saturating_add(b.reasoning),
    }
}

/// Anthropic usage: `input_tokens` excludes cache reads and writes, so total
/// prompt tokens processed = `input_tokens + cache_read + cache_write`, while
/// `cache_read` and `cache_write` are preserved in their own columns.
fn extract_anthropic_tokens(v: &Value) -> Option<Tokens> {
    let obj = v.as_object()?;
    let uncached = opt_nonneg_i64(obj.get("input_tokens"));
    let read = opt_nonneg_i64(obj.get("cache_read_input_tokens"));
    let write = opt_nonneg_i64(obj.get("cache_creation_input_tokens"));
    let output = opt_nonneg_i64(obj.get("output_tokens"));
    let reasoning =
        opt_nonneg_i64(obj.get("thinking_tokens")).or_else(|| opt_nonneg_i64(obj.get("reasoning_tokens")));
    if uncached.is_none() && read.is_none() && write.is_none() && output.is_none() && reasoning.is_none() {
        return None;
    }
    let total_input =
        uncached.unwrap_or(0).saturating_add(read.unwrap_or(0)).saturating_add(write.unwrap_or(0));
    Some(Tokens {
        input: total_input,
        output: output.unwrap_or(0),
        cache_read: read.unwrap_or(0),
        cache_write: write.unwrap_or(0),
        reasoning: reasoning.unwrap_or(0),
    })
}

/// OpenAI / Codex convention: `cached_input_tokens` is already included in
/// `input_tokens`.
fn extract_codex_tokens(v: &Value) -> Option<Tokens> {
    let obj = v.as_object()?;
    let input = opt_nonneg_i64(obj.get("input_tokens"));
    let output = opt_nonneg_i64(obj.get("output_tokens"));
    let cached = opt_nonneg_i64(obj.get("cached_input_tokens"));
    let reasoning = opt_nonneg_i64(obj.get("reasoning_output_tokens"))
        .or_else(|| opt_nonneg_i64(obj.get("reasoning_tokens")));
    if input.is_none() && output.is_none() && cached.is_none() && reasoning.is_none() {
        return None;
    }
    Some(Tokens {
        input: input.unwrap_or(0),
        output: output.unwrap_or(0),
        cache_read: cached.unwrap_or(0),
        cache_write: 0,
        reasoning: reasoning.unwrap_or(0),
    })
}

/// Parse an ACP (`{ "amount": 0.012, "currency": "USD" }`) or Pi
/// (`{ "total": 0.007 }`) cost object into integer microdollars. Fails closed
/// to `None` when an explicit `currency` is anything other than `"USD"`.
fn parse_acp_or_pi_cost(v: Option<&Value>) -> Option<i64> {
    let obj = v?.as_object()?;
    if let Some(currency) = obj.get("currency").and_then(Value::as_str)
        && !currency.trim().eq_ignore_ascii_case("USD")
    {
        return None;
    }
    parse_opt_usd(obj.get("amount")).or_else(|| parse_opt_usd(obj.get("total")))
}

fn is_pi_assistant_msg(msg: &Map<String, Value>) -> bool {
    match msg.get("role").and_then(Value::as_str) {
        Some("assistant") => true,
        None => msg.get("usage").is_some(),
        Some(_) => false,
    }
}

fn is_pi_error_stop(msg: &Map<String, Value>) -> bool {
    matches!(
        msg.get("stopReason").or_else(|| msg.get("stop_reason")).and_then(Value::as_str),
        Some("error" | "aborted")
    )
}

/// Fold Pi cache tokens into total prompt `input` unless `totalTokens` shows
/// `input` is already cache-inclusive (OpenAI vs Anthropic/pi-ai convention).
fn normalize_pi_tokens(raw: Tokens, total_tokens: Option<i64>) -> Tokens {
    let input_already_includes_cache = total_tokens.is_some_and(|tot| {
        (raw.cache_read > 0 || raw.cache_write > 0)
            && tot == raw.input.saturating_add(raw.output).saturating_add(raw.reasoning)
    });
    let total_input = if input_already_includes_cache {
        raw.input
    } else {
        raw.input.saturating_add(raw.cache_read).saturating_add(raw.cache_write)
    };
    Tokens { input: total_input, ..raw }
}

fn normalize_acp_tokens(mut t: Tokens, total_tokens: Option<i64>) -> Tokens {
    if let Some(tot) = total_tokens
        && tot > t.input.saturating_add(t.output)
    {
        let diff = tot - t.input.saturating_add(t.output);
        let cache_sum = t.cache_read.saturating_add(t.cache_write);
        if cache_sum > 0 && diff == cache_sum {
            t.input = t.input.saturating_add(cache_sum);
        } else if t.cache_read > 0 && diff == t.cache_read {
            t.input = t.input.saturating_add(t.cache_read);
        } else if t.reasoning > 0 && diff == t.reasoning {
            t.output = t.output.saturating_add(t.reasoning);
        } else if cache_sum > 0 && t.reasoning > 0 && diff == cache_sum.saturating_add(t.reasoning) {
            t.input = t.input.saturating_add(cache_sum);
            t.output = t.output.saturating_add(t.reasoning);
        }
    }
    t
}

/// Extract token counts and optional USD cost from a Pi `--mode json` message.
/// Pi (`pi-ai`) uses `input`, `output`, `cacheRead`, `cacheWrite`, optional
/// `reasoning`/`thinking`, `totalTokens`, and `cost.total`. When `totalTokens`
/// equals `input + output + reasoning` with `cacheRead > 0`, `input` already
/// includes cached prompt tokens (OpenAI convention); otherwise `cacheRead` and
/// `cacheWrite` are added into total prompt `input` (Anthropic/pi-ai convention).
fn extract_pi_message_usage(
    msg: &Map<String, Value>,
    event: &Map<String, Value>,
) -> Option<(Tokens, Option<i64>)> {
    let raw = msg.get("usage")?.as_object()?;
    let input = opt_nonneg_i64(raw.get("input")).or_else(|| opt_nonneg_i64(raw.get("input_tokens")));
    let output = opt_nonneg_i64(raw.get("output")).or_else(|| opt_nonneg_i64(raw.get("output_tokens")));
    let cache_read = opt_nonneg_i64(raw.get("cacheRead"))
        .or_else(|| opt_nonneg_i64(raw.get("cache_read_tokens")))
        .or_else(|| opt_nonneg_i64(raw.get("cache_read_input_tokens")))
        .or_else(|| opt_nonneg_i64(raw.get("cached_input_tokens")));
    let cache_write = opt_nonneg_i64(raw.get("cacheWrite"))
        .or_else(|| opt_nonneg_i64(raw.get("cache_write_tokens")))
        .or_else(|| opt_nonneg_i64(raw.get("cache_creation_input_tokens")));
    let reasoning = opt_nonneg_i64(raw.get("reasoning"))
        .or_else(|| opt_nonneg_i64(raw.get("reasoning_tokens")))
        .or_else(|| opt_nonneg_i64(raw.get("thinking")))
        .or_else(|| opt_nonneg_i64(raw.get("thinking_tokens")));
    let cost = parse_acp_or_pi_cost(raw.get("cost"))
        .or_else(|| parse_opt_usd(raw.get("total_cost_usd")))
        .or_else(|| parse_opt_usd(raw.get("cost_usd")))
        .or_else(|| parse_opt_usd(msg.get("cost_usd")))
        .or_else(|| parse_opt_usd(event.get("cost_usd")));
    if input.is_none()
        && output.is_none()
        && cache_read.is_none()
        && cache_write.is_none()
        && reasoning.is_none()
        && cost.is_none()
    {
        return None;
    }
    let total_tokens =
        opt_nonneg_i64(raw.get("totalTokens")).or_else(|| opt_nonneg_i64(raw.get("total_tokens")));
    let tokens = normalize_pi_tokens(
        Tokens {
            input: input.unwrap_or(0),
            output: output.unwrap_or(0),
            cache_read: cache_read.unwrap_or(0),
            cache_write: cache_write.unwrap_or(0),
            reasoning: reasoning.unwrap_or(0),
        },
        total_tokens,
    );
    Some((tokens, cost))
}

/// Extract token counts from an ACP usage object (camelCase `inputTokens`,
/// `outputTokens`, `cachedReadTokens`, `cachedWriteTokens`, `thoughtTokens`,
/// `reasoningTokens` or snake_case equivalents).
///
/// Per the ACP token-usage convention, `thoughtTokens` is part of `outputTokens`
/// and `cachedReadTokens` / `cachedWriteTokens` are normally included in
/// `inputTokens` (`totalTokens == inputTokens + outputTokens`). When
/// `totalTokens` is present and exceeds `inputTokens + outputTokens` by the
/// reported cache tokens (or by `thoughtTokens`), the excluded breakdown is
/// folded into `input` (or `output`) so `input + output` stays accurate without
/// double-counting.
fn extract_acp_tokens(v: &Value) -> Option<Tokens> {
    let obj = v.as_object()?;
    let input = opt_nonneg_i64(obj.get("inputTokens")).or_else(|| opt_nonneg_i64(obj.get("input_tokens")));
    let output = opt_nonneg_i64(obj.get("outputTokens")).or_else(|| opt_nonneg_i64(obj.get("output_tokens")));
    let cache_read = opt_nonneg_i64(obj.get("cachedReadTokens"))
        .or_else(|| opt_nonneg_i64(obj.get("cacheReadTokens")))
        .or_else(|| opt_nonneg_i64(obj.get("cache_read_tokens")))
        .or_else(|| opt_nonneg_i64(obj.get("cached_input_tokens")));
    let cache_write = opt_nonneg_i64(obj.get("cachedWriteTokens"))
        .or_else(|| opt_nonneg_i64(obj.get("cacheWriteTokens")))
        .or_else(|| opt_nonneg_i64(obj.get("cache_write_tokens")));
    let reasoning = opt_nonneg_i64(obj.get("thoughtTokens"))
        .or_else(|| opt_nonneg_i64(obj.get("reasoningTokens")))
        .or_else(|| opt_nonneg_i64(obj.get("reasoning_tokens")))
        .or_else(|| opt_nonneg_i64(obj.get("thinking_tokens")));
    if input.is_none()
        && output.is_none()
        && cache_read.is_none()
        && cache_write.is_none()
        && reasoning.is_none()
    {
        return None;
    }
    let total_tokens =
        opt_nonneg_i64(obj.get("totalTokens")).or_else(|| opt_nonneg_i64(obj.get("total_tokens")));
    Some(normalize_acp_tokens(
        Tokens {
            input: input.unwrap_or(0),
            output: output.unwrap_or(0),
            cache_read: cache_read.unwrap_or(0),
            cache_write: cache_write.unwrap_or(0),
            reasoning: reasoning.unwrap_or(0),
        },
        total_tokens,
    ))
}

// ---------------------------------------------------------------------------
// Billing detection
// ---------------------------------------------------------------------------

/// Classify billing from `claude auth status` JSON output and the run's
/// `apiKeySource` stream evidence (`"none"` required for `Subscription`).
pub fn parse_claude_auth_status(stdout: &str, api_key_source: Option<&str>) -> Billing {
    let Ok(Value::Object(status)) = serde_json::from_str::<Value>(stdout) else {
        return Billing::Unknown;
    };
    if status.get("loggedIn").and_then(Value::as_bool) != Some(true) {
        return Billing::Unknown;
    }
    match status.get("authMethod").and_then(Value::as_str) {
        Some("claude.ai") if api_key_source == Some("none") => Billing::Subscription,
        Some("api_key" | "third_party") => Billing::Api,
        _ => Billing::Unknown,
    }
}

/// Classify billing from `codex login status` stdout/stderr, child environment
/// provider-key presence, and the session rollout's `session_meta.model_provider`.
pub fn parse_codex_login_status(
    stdout: &str,
    stderr: &str,
    env_has_provider_key: bool,
    session_provider: Option<&str>,
) -> Billing {
    if env_has_provider_key {
        return Billing::Unknown;
    }
    let text = if !stderr.trim().is_empty() { stderr } else { stdout };
    let first = text.trim().lines().next().unwrap_or("").trim().to_ascii_lowercase();
    if first.starts_with("logged in using chatgpt") {
        if session_provider == Some("openai") { Billing::Subscription } else { Billing::Unknown }
    } else if first.starts_with("logged in using an api key") {
        Billing::Api
    } else {
        Billing::Unknown
    }
}

/// Resolve billing for a supervised dispatch run from:
/// 1. The configured `provider_accounts.billing` (`api`, `subscription`, `local`,
///    `unknown`) when present — overridden fail-safe to `Api` if Claude stream
///    evidence shows a non-`"none"` `apiKeySource` or a metered API key is
///    present in `env`.
/// 2. Otherwise, metered API keys in `env` force `Billing::Api`.
/// 3. Otherwise, preserve `parsed.billing` (defaults to `Billing::Unknown`).
pub fn resolve_executor_billing(
    kind: HarnessKind,
    account_billing: Option<&str>,
    parsed: Option<&ParsedUsage>,
    env: &BTreeMap<String, String>,
) -> Billing {
    let has_claude_key = CLAUDE_API_KEYS.iter().any(|k| env.get(*k).is_some_and(|v| !v.is_empty()));
    let has_codex_key = CODEX_PROVIDER_KEYS.iter().any(|k| env.get(*k).is_some_and(|v| !v.is_empty()));
    let claude_api_evidence = kind == HarnessKind::Claude
        && (has_claude_key
            || parsed
                .and_then(|p| p.api_key_source.as_deref())
                .is_some_and(|src| !src.is_empty() && src != "none"));
    let codex_api_evidence = kind == HarnessKind::Codex && has_codex_key;
    let generic_api_evidence =
        matches!(kind, HarnessKind::Pi | HarnessKind::Acp) && (has_claude_key || has_codex_key);

    if let Some(acct) = account_billing.and_then(|s| Billing::parse(s).ok()) {
        if acct != Billing::Api && (claude_api_evidence || codex_api_evidence || generic_api_evidence) {
            return Billing::Api;
        }
        return acct;
    }
    if claude_api_evidence || codex_api_evidence || generic_api_evidence {
        return Billing::Api;
    }
    parsed.map_or(Billing::Unknown, |p| p.billing)
}

// ---------------------------------------------------------------------------
// Interactive transcript readers (Claude Code + Codex)
// ---------------------------------------------------------------------------

/// One half-open UTC time window `[since, until)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    pub since: Timestamp,
    pub until: Option<Timestamp>,
}

impl Window {
    pub fn contains(&self, when: Timestamp) -> bool {
        when >= self.since && self.until.is_none_or(|u| when < u)
    }
}

/// Sort windows by start time and refuse empty, reversed, or overlapping spans.
pub fn validate_windows(windows: &[Window]) -> UaResult<Vec<Window>> {
    if windows.is_empty() {
        return Err(UaError::invalid("at least one window is required"));
    }
    let mut spans = windows.to_vec();
    spans.sort_by_key(|w| w.since);
    for i in 0..spans.len() {
        let cur = spans[i];
        if let Some(end) = cur.until
            && end <= cur.since
        {
            return Err(UaError::invalid(format!("window {},{} is empty or reversed", cur.since, end)));
        }
        if let Some(next) = spans.get(i + 1) {
            match cur.until {
                None => {
                    return Err(UaError::invalid(format!("windows overlap at {}", next.since)));
                }
                Some(end) if end > next.since => {
                    return Err(UaError::invalid(format!("windows overlap at {}", next.since)));
                }
                Some(_) => {}
            }
        }
    }
    Ok(spans)
}

/// Locate a Claude Code session's main transcript (`<projects>/<proj>/<session>.jsonl`)
/// and any subagent transcripts (`<projects>/<proj>/<session>/subagents/*.jsonl`).
pub fn find_claude_transcript_files(session_id: &str, projects_dir: &Path) -> Vec<PathBuf> {
    if !valid_session_id(session_id) {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(projects_dir) else {
        return Vec::new();
    };
    let filename = format!("{session_id}.jsonl");
    let mut main: Option<PathBuf> = None;
    let mut dirs: Vec<PathBuf> =
        entries.filter_map(Result::ok).map(|e| e.path()).filter(|p| p.is_dir()).collect();
    dirs.sort();
    for proj in dirs {
        let candidate = proj.join(&filename);
        if candidate.is_file() {
            main = Some(candidate);
            break;
        }
    }
    let Some(main_path) = main else {
        return Vec::new();
    };
    let mut out = vec![main_path.clone()];
    if let Some(parent) = main_path.parent() {
        let subagents = parent.join(session_id).join("subagents");
        if let Ok(sub_entries) = std::fs::read_dir(subagents) {
            let mut extra: Vec<PathBuf> = sub_entries
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("jsonl"))
                .collect();
            extra.sort();
            out.extend(extra);
        }
    }
    out
}

/// Measure Claude Code usage across `paths` for assistant messages whose first
/// streamed line falls in any of `windows`. Counts each message once per
/// `<filename>:<message.id || requestId || uuid>` at its final streamed usage.
/// Names the run for the model that produced the most output tokens.
pub fn measure_claude_transcript(paths: &[PathBuf], windows: &[Window]) -> UaResult<Option<ParsedUsage>> {
    let spans = validate_windows(windows)?;
    struct MsgEntry {
        started: Option<Timestamp>,
        model: Option<String>,
        tokens: Tokens,
    }
    let mut messages: HashMap<String, MsgEntry> = HashMap::new();
    for path in paths {
        let file_tag = path.file_name().and_then(|n| n.to_str()).unwrap_or("transcript");
        let Ok(file) = File::open(path) else {
            continue;
        };
        let reader = BufReader::new(file);
        for line in reader.lines().map_while(Result::ok) {
            let trimmed = line.trim();
            if !trimmed.starts_with('{') {
                continue;
            }
            let Ok(Value::Object(record)) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };
            if record.get("type").and_then(Value::as_str) != Some("assistant") {
                continue;
            }
            let Some(msg) = record.get("message").and_then(Value::as_object) else {
                continue;
            };
            let Some(raw_usage) = msg.get("usage") else {
                continue;
            };
            let Some(tokens) = extract_anthropic_tokens(raw_usage) else {
                continue;
            };
            let id = msg
                .get("id")
                .and_then(Value::as_str)
                .or_else(|| record.get("requestId").and_then(Value::as_str))
                .or_else(|| record.get("uuid").and_then(Value::as_str))
                .unwrap_or("");
            if id.is_empty() {
                continue;
            }
            let key = format!("{file_tag}:{id}");
            let raw_model = msg.get("model").and_then(Value::as_str);
            let is_synthetic = raw_model == Some("<synthetic>");
            let model = raw_model.and_then(sanitize_label);
            let ts = record
                .get("timestamp")
                .and_then(Value::as_str)
                .and_then(|s| s.trim().parse::<Timestamp>().ok());
            if is_synthetic {
                messages.remove(&key);
                continue;
            }
            messages
                .entry(key)
                .and_modify(|e| {
                    if model.is_some() {
                        e.model = model.clone();
                    }
                    e.tokens = tokens;
                })
                .or_insert(MsgEntry { started: ts, model, tokens });
        }
    }

    let mut total = Tokens::default();
    let mut matched = false;
    let mut output_by_model: BTreeMap<String, i64> = BTreeMap::new();
    for entry in messages.values() {
        let Some(when) = entry.started else {
            continue;
        };
        if !spans.iter().any(|w| w.contains(when)) {
            continue;
        }
        matched = true;
        total = add_tokens(total, entry.tokens)?;
        if let Some(m) = &entry.model {
            let slot = output_by_model.entry(m.clone()).or_insert(0);
            *slot = slot.saturating_add(entry.tokens.output);
        }
    }
    if !matched {
        return Ok(None);
    }
    let dominant_model = output_by_model
        .into_iter()
        .max_by(|(m1, o1), (m2, o2)| o1.cmp(o2).then_with(|| m2.cmp(m1)))
        .map(|(m, _)| m);
    Ok(Some(ParsedUsage {
        provider: Some("anthropic".into()),
        model: dominant_model,
        tokens: total,
        cost_microusd: None,
        cost_complete: false,
        billing: Billing::Unknown,
        api_key_source: None,
        thread_id: None,
        session_id: None,
    }))
}

/// Locate a Codex session rollout (`<codex_dir>/sessions/YYYY/MM/DD/rollout-*-<session>.jsonl`).
pub fn find_codex_transcript_file(session_id: &str, codex_dir: &Path) -> Option<PathBuf> {
    if !valid_session_id(session_id) {
        return None;
    }
    let sessions = codex_dir.join("sessions");
    let suffix = format!("-{session_id}.jsonl");
    let mut stack = vec![sessions];
    let mut matches = Vec::new();
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file()
                && let Some(name) = path.file_name().and_then(|n| n.to_str())
                && name.starts_with("rollout-")
                && name.ends_with(&suffix)
            {
                matches.push(path);
            }
        }
    }
    matches.sort();
    matches.pop()
}

/// Read `session_meta.payload.model_provider` from the head of a Codex rollout.
pub fn codex_session_model_provider(path: &Path) -> Option<String> {
    let file = File::open(path).ok()?;
    let reader = BufReader::new(file);
    for line in reader.lines().take(CODEX_SESSION_META_LINES).map_while(Result::ok) {
        let Ok(Value::Object(record)) = serde_json::from_str::<Value>(line.trim()) else {
            continue;
        };
        if record.get("type").and_then(Value::as_str) == Some("session_meta")
            && let Some(provider) =
                record.get("payload").and_then(|p| p.get("model_provider")).and_then(Value::as_str)
        {
            return Some(provider.to_string());
        }
    }
    None
}

/// Measure Codex usage across disjoint `windows` from cumulative `token_count`
/// snapshots in a rollout JSONL file.
pub fn measure_codex_transcript(path: &Path, windows: &[Window]) -> UaResult<Option<ParsedUsage>> {
    let spans = validate_windows(windows)?;
    let Ok(file) = File::open(path) else {
        return Ok(None);
    };
    let records: Vec<Map<String, Value>> = BufReader::new(file)
        .lines()
        .map_while(Result::ok)
        .filter_map(|line| {
            let t = line.trim();
            if !t.starts_with('{') {
                return None;
            }
            match serde_json::from_str::<Value>(t) {
                Ok(Value::Object(m)) => Some(m),
                _ => None,
            }
        })
        .collect();

    let mut total = Tokens::default();
    let mut matched = false;
    let mut output_by_model: BTreeMap<String, i64> = BTreeMap::new();
    let mut fallback_model: Option<String> = None;

    for span in &spans {
        let mut before: Option<Tokens> = None;
        let mut last: Option<Tokens> = None;
        let mut previous: Option<Tokens> = None;
        let mut active_model: Option<String> = None;
        let mut span_model: Option<String> = None;

        for record in &records {
            let when = record
                .get("timestamp")
                .and_then(Value::as_str)
                .and_then(|s| s.trim().parse::<Timestamp>().ok());
            let Some(payload) = record.get("payload").and_then(Value::as_object) else {
                continue;
            };
            if record.get("type").and_then(Value::as_str) == Some("turn_context") {
                if let Some(m) = payload.get("model").and_then(Value::as_str).and_then(sanitize_label) {
                    active_model = Some(m.clone());
                    if span_model.is_none() || when.is_some_and(|w| span.contains(w)) {
                        span_model = Some(m);
                    }
                }
                continue;
            }
            if payload.get("type").and_then(Value::as_str) != Some("token_count") {
                continue;
            }
            let Some(total_obj) = payload
                .get("info")
                .and_then(Value::as_object)
                .and_then(|i| i.get("total_token_usage"))
                .and_then(Value::as_object)
            else {
                continue;
            };
            let (Some(when), Some(inp), Some(out)) = (
                when,
                opt_nonneg_i64(total_obj.get("input_tokens")),
                opt_nonneg_i64(total_obj.get("output_tokens")),
            ) else {
                continue;
            };
            let snap = Tokens {
                input: inp,
                output: out,
                cache_read: opt_nonneg_i64(total_obj.get("cached_input_tokens")).unwrap_or(0),
                cache_write: 0,
                reasoning: opt_nonneg_i64(total_obj.get("reasoning_output_tokens"))
                    .or_else(|| opt_nonneg_i64(total_obj.get("reasoning_tokens")))
                    .unwrap_or(0),
            };
            if when < span.since {
                before = Some(snap);
            } else if span.contains(when) {
                last = Some(snap);
                if let Some(m) = &active_model {
                    let prev_out = previous.map_or(0, |p| p.output);
                    let delta = (snap.output - prev_out).max(0);
                    let slot = output_by_model.entry(m.clone()).or_insert(0);
                    *slot = slot.saturating_add(delta);
                }
            }
            previous = Some(snap);
        }

        if let Some(last) = last {
            let base = before.unwrap_or_default();
            let delta = Tokens {
                input: (last.input - base.input).max(0),
                output: (last.output - base.output).max(0),
                cache_read: (last.cache_read - base.cache_read).max(0),
                cache_write: 0,
                reasoning: (last.reasoning - base.reasoning).max(0),
            };
            total = add_tokens(total, delta)?;
            matched = true;
            if span_model.is_some() {
                fallback_model = span_model;
            }
        }
    }

    if !matched {
        return Ok(None);
    }
    let dominant_model = output_by_model
        .into_iter()
        .max_by(|(m1, o1), (m2, o2)| o1.cmp(o2).then_with(|| m2.cmp(m1)))
        .map(|(m, _)| m)
        .or(fallback_model);

    Ok(Some(ParsedUsage {
        provider: Some("openai".into()),
        model: dominant_model,
        tokens: total,
        cost_microusd: None,
        cost_complete: false,
        billing: Billing::Unknown,
        api_key_source: None,
        thread_id: None,
        session_id: None,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn claude_stream_json_parses_result_and_cache_tokens() {
        let out = r#"
{"type":"system","subtype":"init","apiKeySource":"none","session_id":"sess-abc","model":"claude-sonnet-4-5"}
{"type":"assistant","message":{"id":"msg_1","model":"claude-sonnet-4-5","usage":{"input_tokens":10,"output_tokens":5}}}
{"type":"result","is_error":false,"total_cost_usd":0.0125,"usage":{"input_tokens":100,"cache_read_input_tokens":500,"cache_creation_input_tokens":50,"output_tokens":200}}
"#;
        let parsed = parse_claude_stream_json(out, true).expect("parsed");
        assert_eq!(parsed.provider.as_deref(), Some("anthropic"));
        assert_eq!(parsed.model.as_deref(), Some("claude-sonnet-4-5"));
        assert_eq!(parsed.tokens.input, 650);
        assert_eq!(parsed.tokens.output, 200);
        assert_eq!(parsed.tokens.cache_read, 500);
        assert_eq!(parsed.tokens.cache_write, 50);
        assert_eq!(parsed.cost_microusd, Some(12_500));
        assert!(parsed.cost_complete);
        assert_eq!(parsed.api_key_source.as_deref(), Some("none"));
        assert_eq!(parsed.session_id.as_deref(), Some("sess-abc"));
    }

    #[test]
    fn claude_cut_short_deduplicates_streamed_messages_and_marks_incomplete() {
        let out = r#"
{"type":"system","subtype":"init","model":"claude-opus-4-5"}
{"type":"assistant","message":{"id":"msg_1","usage":{"input_tokens":10,"output_tokens":5}}}
{"type":"assistant","message":{"id":"msg_1","usage":{"input_tokens":10,"output_tokens":42}}}
{"type":"assistant","message":{"id":"msg_2","usage":{"input_tokens":20,"cache_read_input_tokens":30,"output_tokens":15}}}
"#;
        let parsed = parse_claude_stream_json(out, false).expect("parsed");
        assert_eq!(parsed.tokens.input, 60); // 10 + (20 + 30)
        assert_eq!(parsed.tokens.output, 57); // 42 (not 5+42) + 15
        assert_eq!(parsed.tokens.cache_read, 30);
        assert_eq!(parsed.cost_microusd, None);
        assert!(!parsed.cost_complete);
    }

    #[test]
    fn codex_jsonl_sums_turns_and_tracks_thread_id() {
        let out = r#"
preamble line
{"type":"thread.started","thread_id":"th-99"}
{"type":"turn.completed","usage":{"input_tokens":1000,"cached_input_tokens":400,"output_tokens":120,"reasoning_output_tokens":30}}
{"type":"turn.completed","usage":{"input_tokens":500,"cached_input_tokens":100,"output_tokens":80}}
"#;
        let parsed = parse_codex_jsonl(out, true).expect("parsed");
        assert_eq!(parsed.provider.as_deref(), Some("openai"));
        assert_eq!(parsed.thread_id.as_deref(), Some("th-99"));
        assert_eq!(parsed.tokens.input, 1500);
        assert_eq!(parsed.tokens.output, 200);
        assert_eq!(parsed.tokens.cache_read, 500);
        assert_eq!(parsed.tokens.reasoning, 30);
        assert_eq!(parsed.cost_microusd, None);
        assert!(parsed.cost_complete);
    }

    #[test]
    fn agy_stream_json_parses_result_usage() {
        let out = r#"
{"event":"init","model":"gemini-3-pro","session_id":"agy-sess-1"}
{"event":"step_update","step_update":{"step_type":"tool","state":"DONE"}}
{"event":"result","result":{"status":"SUCCESS","response":"ok","usage":{"input_tokens":2000,"output_tokens":450,"thinking_tokens":120}}}
"#;
        let parsed = parse_agy_stream_json(out, true).expect("parsed");
        assert_eq!(parsed.provider, None);
        assert_eq!(parsed.model.as_deref(), Some("gemini-3-pro"));
        assert_eq!(parsed.session_id.as_deref(), Some("agy-sess-1"));
        assert_eq!(parsed.tokens.input, 2000);
        assert_eq!(parsed.tokens.output, 450);
        assert_eq!(parsed.tokens.reasoning, 120);
        assert_eq!(parsed.cost_microusd, None);
        assert!(!parsed.cost_complete);
    }

    #[test]
    fn pi_jsonl_parses_message_end_without_double_counting_turn_or_agent_end() {
        let out = r#"
{"type":"session","id":"pi-sess-1","cwd":"/tmp"}
{"type":"message_end","message":{"role":"assistant","provider":"anthropic","model":"claude-sonnet-4-5","stopReason":"stop","usage":{"input":1000,"output":250,"cacheRead":400,"cacheWrite":50,"totalTokens":1700,"cost":{"total":0.0075}}}}
{"type":"turn_end","message":{"role":"assistant","provider":"anthropic","model":"claude-sonnet-4-5","stopReason":"stop","usage":{"input":1000,"output":250,"cacheRead":400,"cacheWrite":50,"totalTokens":1700,"cost":{"total":0.0075}}}}
{"type":"message_end","message":{"role":"assistant","provider":"anthropic","model":"claude-sonnet-4-5","stopReason":"stop","usage":{"input":500,"output":100,"reasoning":40,"cost":{"total":0.0025}}}}
{"type":"agent_end","messages":[{"role":"assistant","usage":{"input":1000,"output":250,"cacheRead":400,"cacheWrite":50,"cost":{"total":0.0075}}},{"role":"assistant","usage":{"input":500,"output":100,"reasoning":40,"cost":{"total":0.0025}}}]}
"#;
        let parsed = parse_pi_jsonl(out, true).expect("parsed pi");
        assert_eq!(parsed.provider.as_deref(), Some("anthropic"));
        assert_eq!(parsed.model.as_deref(), Some("claude-sonnet-4-5"));
        assert_eq!(parsed.session_id.as_deref(), Some("pi-sess-1"));
        assert_eq!(parsed.tokens.input, 1950); // (1000+400+50) + 500
        assert_eq!(parsed.tokens.output, 350);
        assert_eq!(parsed.tokens.cache_read, 400);
        assert_eq!(parsed.tokens.cache_write, 50);
        assert_eq!(parsed.tokens.reasoning, 40);
        assert_eq!(parsed.cost_microusd, Some(10_000));
        assert!(parsed.cost_complete);

        // Cut-short stream (no agent_end) or error stopReason marks incomplete.
        let cut = r#"
{"type":"message_end","message":{"role":"assistant","stopReason":"error","usage":{"input":100,"output":20}}}
"#;
        let p_cut = parse_pi_jsonl(cut, true).expect("parsed cut pi");
        assert!(!p_cut.cost_complete);
    }

    #[test]
    fn pi_jsonl_falls_back_to_agent_end_messages_and_handles_openai_inclusive_cache() {
        let out = r#"
{"type":"agent_end","messages":[{"role":"user","content":"hi"},{"role":"assistant","provider":"openai","model":"gpt-5","stopReason":"stop","usage":{"input":1000,"output":200,"cacheRead":400,"totalTokens":1200}}]}
"#;
        let parsed = parse_pi_jsonl(out, true).expect("parsed fallback");
        assert_eq!(parsed.provider.as_deref(), Some("openai"));
        assert_eq!(parsed.model.as_deref(), Some("gpt-5"));
        // totalTokens == input + output -> input already includes cacheRead.
        assert_eq!(parsed.tokens.input, 1000);
        assert_eq!(parsed.tokens.cache_read, 400);
        assert_eq!(parsed.tokens.output, 200);
        assert_eq!(parsed.cost_microusd, None);
        assert!(parsed.cost_complete);
    }

    #[test]
    fn acp_jsonl_parses_prompt_results_and_usage_updates_and_rejects_non_usd() {
        let out = r#"
{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"acp-sess-1","update":{"sessionUpdate":"usage_update","used":1200,"size":200000,"cost":{"amount":0.015,"currency":"USD"},"usage":{"inputTokens":900,"outputTokens":300}}}}
{"jsonrpc":"2.0","id":1,"result":{"stopReason":"end_turn","usage":{"inputTokens":1000,"outputTokens":250,"cachedReadTokens":300,"cachedWriteTokens":50,"thoughtTokens":100},"cost":{"amount":0.012,"currency":"USD"}}}
{"jsonrpc":"2.0","id":2,"result":{"stopReason":"end_turn","usage":{"inputTokens":500,"outputTokens":150,"thoughtTokens":50},"cost":{"amount":0.008,"currency":"USD"}}}
"#;
        let parsed = parse_acp_jsonl(out, true).expect("parsed acp");
        assert_eq!(parsed.session_id.as_deref(), Some("acp-sess-1"));
        // Result turns win over intermediate usage_update without double-counting.
        assert_eq!(parsed.tokens.input, 1500);
        assert_eq!(parsed.tokens.output, 400);
        assert_eq!(parsed.tokens.cache_read, 300);
        assert_eq!(parsed.tokens.cache_write, 50);
        assert_eq!(parsed.tokens.reasoning, 150);
        assert_eq!(parsed.cost_microusd, Some(20_000));
        assert!(parsed.cost_complete);

        // Cumulative usage_update-only stream using ACP RFD `cumulativeUsage` takes latest
        // snapshot and rejects non-USD cost.
        let updates_only = r#"
{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"acp-sess-2","update":{"sessionUpdate":"usage_update","cost":{"amount":1.50,"currency":"EUR"},"cumulativeUsage":{"inputTokens":400,"outputTokens":100}}}}
{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"acp-sess-2","update":{"sessionUpdate":"usage_update","cost":{"amount":2.50,"currency":"EUR"},"cumulativeUsage":{"inputTokens":800,"outputTokens":200}}}}
"#;
        let p_upd = parse_acp_jsonl(updates_only, true).expect("parsed acp updates");
        assert_eq!(p_upd.tokens.input, 800);
        assert_eq!(p_upd.tokens.output, 200);
        assert_eq!(p_upd.cost_microusd, None, "non-USD currency must fail closed to None");
        assert!(!p_upd.cost_complete, "no terminal prompt result means incomplete");

        // When totalTokens > inputTokens + outputTokens by cache tokens, fold cache into input.
        let cache_outside = r#"{"jsonrpc":"2.0","id":4,"result":{"stopReason":"end_turn","usage":{"inputTokens":100,"outputTokens":50,"cachedReadTokens":400,"cachedWriteTokens":50,"totalTokens":600}}}"#;
        let p_co = parse_acp_jsonl(cache_outside, true).expect("parsed cache outside");
        assert_eq!(p_co.tokens.input, 550); // 100 + 400 + 50
        assert_eq!(p_co.tokens.output, 50);
        assert_eq!(p_co.tokens.cache_read, 400);
        assert_eq!(p_co.tokens.cache_write, 50);

        // Native Claude stream-json result line must NOT be hijacked by the ACP parser.
        let claude_line = r#"{"type":"result","is_error":false,"total_cost_usd":0.05,"usage":{"input_tokens":10,"cache_read_input_tokens":90000,"cache_creation_input_tokens":5000,"output_tokens":300}}"#;
        assert!(
            parse_acp_jsonl(claude_line, true).is_none(),
            "ACP parser must not swallow native Claude stream-json result lines"
        );

        // Cancelled ACP turn marks incomplete.
        let cancelled = r#"{"jsonrpc":"2.0","id":3,"result":{"stopReason":"cancelled","usage":{"inputTokens":100,"outputTokens":10}}}"#;
        let p_can = parse_acp_jsonl(cancelled, true).expect("parsed cancelled acp");
        assert!(!p_can.cost_complete);

        // Receipt JSON accepts ACP camelCase directly.
        let from_rec = ParsedUsage::from_receipt_json(&json!({
            "inputTokens": 600,
            "outputTokens": 120,
            "cachedReadTokens": 100,
            "thoughtTokens": 30,
            "cost": { "amount": 0.005, "currency": "USD" },
            "billing": "api"
        }))
        .expect("acp receipt json");
        assert_eq!(from_rec.tokens.input, 600);
        assert_eq!(from_rec.tokens.output, 120);
        assert_eq!(from_rec.tokens.cache_read, 100);
        assert_eq!(from_rec.tokens.reasoning, 30);
        assert_eq!(from_rec.cost_microusd, Some(5_000));
    }

    #[test]
    fn from_receipt_json_normalizes_pi_and_acp_while_preserving_hub_snake_case() {
        // 1. Raw Pi receipt (Anthropic/pi-ai convention: cache outside input) matches parse_pi_jsonl.
        let pi_raw = json!({
            "input": 1000,
            "output": 250,
            "cacheRead": 400,
            "cacheWrite": 50,
            "reasoning": 40,
            "cost": { "total": 0.012 }
        });
        let pi_rec = ParsedUsage::from_receipt_json(&pi_raw).expect("pi receipt");
        let pi_stream_line = json!({
            "type": "message_end",
            "message": { "role": "assistant", "usage": pi_raw }
        })
        .to_string();
        let pi_stream = parse_pi_jsonl(&pi_stream_line, true).expect("pi stream");
        assert_eq!(pi_rec.tokens, pi_stream.tokens);
        assert_eq!(pi_rec.tokens.input, 1450);
        assert_eq!(pi_rec.tokens.output, 250);
        assert_eq!(pi_rec.tokens.cache_read, 400);
        assert_eq!(pi_rec.tokens.cache_write, 50);
        assert_eq!(pi_rec.tokens.reasoning, 40);

        // Pi OpenAI convention (totalTokens == input + output + reasoning): input already includes cache.
        let pi_openai_raw = json!({
            "input": 1000,
            "output": 250,
            "cacheRead": 400,
            "totalTokens": 1250
        });
        let pi_openai_rec = ParsedUsage::from_receipt_json(&pi_openai_raw).expect("pi openai receipt");
        let pi_openai_line = json!({
            "type": "message_end",
            "message": { "role": "assistant", "usage": pi_openai_raw }
        })
        .to_string();
        let pi_openai_stream = parse_pi_jsonl(&pi_openai_line, true).expect("pi openai stream");
        assert_eq!(pi_openai_rec.tokens, pi_openai_stream.tokens);
        assert_eq!(pi_openai_rec.tokens.input, 1000);

        // 2. Raw ACP receipt with totalTokens > inputTokens + outputTokens matches parse_acp_jsonl.
        let acp_raw = json!({
            "inputTokens": 1000,
            "outputTokens": 250,
            "cachedReadTokens": 400,
            "cachedWriteTokens": 50,
            "thoughtTokens": 30,
            "totalTokens": 1730
        });
        let acp_rec = ParsedUsage::from_receipt_json(&acp_raw).expect("acp receipt");
        let acp_stream_line = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": { "stopReason": "end_turn", "usage": acp_raw }
        })
        .to_string();
        let acp_stream = parse_acp_jsonl(&acp_stream_line, true).expect("acp stream");
        assert_eq!(acp_rec.tokens, acp_stream.tokens);
        assert_eq!(acp_rec.tokens.input, 1450);
        assert_eq!(acp_rec.tokens.output, 280);
        assert_eq!(acp_rec.tokens.cache_read, 400);
        assert_eq!(acp_rec.tokens.cache_write, 50);
        assert_eq!(acp_rec.tokens.reasoning, 30);

        // 3. Hub snake_case fields keep their cache-inclusive meaning (no folding).
        let hub_rec = ParsedUsage::from_receipt_json(&json!({
            "input_tokens": 1000,
            "output_tokens": 250,
            "cache_read_tokens": 400,
            "cache_write_tokens": 50,
            "reasoning_tokens": 30
        }))
        .expect("hub snake_case receipt");
        assert_eq!(hub_rec.tokens.input, 1000);
        assert_eq!(hub_rec.tokens.output, 250);
        assert_eq!(hub_rec.tokens.cache_read, 400);
        assert_eq!(hub_rec.tokens.cache_write, 50);
        assert_eq!(hub_rec.tokens.reasoning, 30);
    }

    #[test]
    fn billing_detection_enforces_evidence_and_fail_safe() {
        assert_eq!(
            parse_claude_auth_status(r#"{"loggedIn":true,"authMethod":"claude.ai"}"#, Some("none")),
            Billing::Subscription
        );
        // Without apiKeySource=none, subscription is never granted.
        assert_eq!(
            parse_claude_auth_status(r#"{"loggedIn":true,"authMethod":"claude.ai"}"#, None),
            Billing::Unknown
        );
        assert_eq!(
            parse_claude_auth_status(r#"{"loggedIn":true,"authMethod":"api_key"}"#, Some("env")),
            Billing::Api
        );
        assert_eq!(
            parse_codex_login_status("", "Logged in using ChatGPT\n", false, Some("openai")),
            Billing::Subscription
        );
        // Provider key in env or non-openai provider refuses subscription.
        assert_eq!(
            parse_codex_login_status("", "Logged in using ChatGPT\n", true, Some("openai")),
            Billing::Unknown
        );
        assert_eq!(
            parse_codex_login_status("", "Logged in using ChatGPT\n", false, Some("openrouter")),
            Billing::Unknown
        );
        // Executor billing fail-safe overrides subscription, local, and unknown
        // accounts to api whenever a metered API key is present in env.
        let mut env = BTreeMap::new();
        env.insert("ANTHROPIC_API_KEY".into(), "sk-ant-test".into());
        for acct in ["subscription", "local", "unknown"] {
            assert_eq!(
                resolve_executor_billing(HarnessKind::Claude, Some(acct), None, &env),
                Billing::Api,
                "claude {acct} must fail-safe to api when ANTHROPIC_API_KEY is set"
            );
        }
        let mut codex_env = BTreeMap::new();
        codex_env.insert("OPENAI_API_KEY".into(), "sk-openai-test".into());
        for acct in ["subscription", "local", "unknown"] {
            assert_eq!(
                resolve_executor_billing(HarnessKind::Codex, Some(acct), None, &codex_env),
                Billing::Api,
                "codex {acct} must fail-safe to api when OPENAI_API_KEY is set"
            );
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("ua-cost-{tag}-{}-{n}", std::process::id()))
    }

    #[test]
    fn claude_transcript_deduplicates_messages_and_includes_subagents() {
        let dir = temp_dir("claude-tr");
        let proj = dir.join("proj-a");
        let sub = proj.join("sess-1").join("subagents");
        fs::create_dir_all(&sub).unwrap();
        fs::write(
            proj.join("sess-1.jsonl"),
            concat!(
                r#"{"type":"assistant","timestamp":"2026-12-15T10:00:01Z","message":{"id":"m1","model":"claude-sonnet-4-5","usage":{"input_tokens":100,"output_tokens":10}}}"#, "\n",
                r#"{"type":"assistant","timestamp":"2026-12-15T10:00:02Z","message":{"id":"m1","model":"claude-sonnet-4-5","usage":{"input_tokens":100,"output_tokens":50}}}"#, "\n",
                r#"{"type":"assistant","timestamp":"2026-12-15T09:59:00Z","message":{"id":"m_old","model":"claude-sonnet-4-5","usage":{"input_tokens":999,"output_tokens":999}}}"#, "\n",
                r#"{"type":"assistant","timestamp":"2026-12-15T10:00:03Z","message":{"id":"m_syn","model":"<synthetic>","usage":{"input_tokens":500,"output_tokens":500}}}"#, "\n",
            ),
        )
        .unwrap();
        fs::write(
            sub.join("sub-1.jsonl"),
            concat!(
                r#"{"type":"assistant","timestamp":"2026-12-15T10:00:05Z","message":{"id":"m1","model":"claude-haiku-4-5","usage":{"input_tokens":40,"cache_read_input_tokens":60,"output_tokens":20}}}"#, "\n",
            ),
        )
        .unwrap();

        let files = find_claude_transcript_files("sess-1", &dir);
        assert_eq!(files.len(), 2);
        let win = Window {
            since: "2026-12-15T10:00:00Z".parse().unwrap(),
            until: Some("2026-12-15T10:01:00Z".parse().unwrap()),
        };
        let measured = measure_claude_transcript(&files, &[win]).unwrap().expect("measured");
        assert_eq!(measured.provider.as_deref(), Some("anthropic"));
        // Dominant output model is sonnet (50 > 20).
        assert_eq!(measured.model.as_deref(), Some("claude-sonnet-4-5"));
        assert_eq!(measured.tokens.input, 200); // 100 + (40 + 60)
        assert_eq!(measured.tokens.output, 70); // 50 + 20
        assert_eq!(measured.tokens.cache_read, 60);
        assert_eq!(measured.cost_microusd, None);
        assert!(!measured.cost_complete);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn codex_transcript_computes_window_delta_and_provider() {
        let dir = temp_dir("codex-tr");
        let day = dir.join("sessions/2026/12/15");
        fs::create_dir_all(&day).unwrap();
        let rollout = day.join("rollout-2026-12-15-sess-c1.jsonl");
        fs::write(
            &rollout,
            concat!(
                r#"{"type":"session_meta","timestamp":"2026-12-15T09:00:00Z","payload":{"model_provider":"openai"}}"#, "\n",
                r#"{"type":"turn_context","timestamp":"2026-12-15T09:59:00Z","payload":{"model":"gpt-5.2-codex"}}"#, "\n",
                r#"{"type":"event_msg","timestamp":"2026-12-15T09:59:50Z","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":100,"cached_input_tokens":20,"output_tokens":30}}}}"#, "\n",
                r#"{"type":"event_msg","timestamp":"2026-12-15T10:00:10Z","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":350,"cached_input_tokens":100,"output_tokens":90}}}}"#, "\n",
            ),
        )
        .unwrap();

        let found = find_codex_transcript_file("sess-c1", &dir).expect("found");
        assert_eq!(codex_session_model_provider(&found).as_deref(), Some("openai"));
        let win = Window {
            since: "2026-12-15T10:00:00Z".parse().unwrap(),
            until: Some("2026-12-15T10:01:00Z".parse().unwrap()),
        };
        let measured = measure_codex_transcript(&found, &[win]).unwrap().expect("measured");
        assert_eq!(measured.provider.as_deref(), Some("openai"));
        assert_eq!(measured.model.as_deref(), Some("gpt-5.2-codex"));
        assert_eq!(measured.tokens.input, 250);
        assert_eq!(measured.tokens.output, 60);
        assert_eq!(measured.tokens.cache_read, 80);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn microusd_formatting_and_session_id_validation() {
        assert_eq!(format_microusd(0), "$0.00");
        assert_eq!(format_microusd(12_500), "$0.0125");
        assert_eq!(format_microusd(5_000_000), "$5.00");
        assert_eq!(format_microusd(1), "$0.000001");
        assert!(valid_session_id("sess-123_abc.4"));
        assert!(!valid_session_id("../etc/passwd"));
        assert!(!valid_session_id("a/b"));
        assert!(!valid_session_id(""));
    }
}
