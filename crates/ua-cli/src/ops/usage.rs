//! Interactive harness usage measurement and Stop/SessionEnd transcript hook
//! (`docs/cost-ledger.md` §3.3, §10, slice S4, task #3080).
//!
//! - `ua usage measure`: reads local Claude Code (`~/.claude/projects/<proj>/<session>.jsonl`
//!   plus `<session>/subagents/*.jsonl`) or Codex (`~/.codex/sessions/.../rollout-*-<session>.jsonl`)
//!   transcripts over disjoint `[since, until)` windows, prints normalized usage JSON, and with
//!   `--report` submits a `cost_record` (`source: "harness_reported"`) call over Streamable HTTP
//!   `/mcp` using [`ua_tools::connect_probe::McpProbeClient`].
//! - `ua usage hook`: Claude Code `PostToolUse` / `Stop` / `SessionEnd` hook handler. Tracks
//!   active task runs and a forward-only session cursor in `~/.cache/ua-usage-hook/<session>.json`
//!   under an exclusive file lock so `Stop`, `SessionEnd`, and task transitions never double-count
//!   a message. Does not modify any live agent configuration files (red tier).

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use jiff::Timestamp;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use ua_tools::connect_probe::{HttpStatusError, McpProbeClient, normalize_mcp_url, parse_tool_call_result};
use ua_tools::families::cost::{
    HarnessKind, ParsedUsage, Window, microusd_decimal_string, usage as cost_usage,
};

const TOOL_SUFFIX_CLAIM: &str = "task_claim";
const TOOL_SUFFIX_UPDATE: &str = "task_update";

#[derive(Debug, Args)]
pub struct UsageArgs {
    #[command(subcommand)]
    pub cmd: UsageCmd,
}

#[derive(Debug, Subcommand)]
pub enum UsageCmd {
    /// Measure a local Claude Code or Codex session transcript and optionally
    /// report `harness_reported` usage to the hub via `cost_record`.
    Measure(MeasureArgs),
    /// Handle Claude Code Stop / SessionEnd / PostToolUse hook JSON on stdin
    /// and report incremental `harness_reported` usage via `cost_record`.
    Hook(HookArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum HarnessArg {
    Claude,
    Codex,
}

impl From<HarnessArg> for HarnessKind {
    fn from(h: HarnessArg) -> Self {
        match h {
            HarnessArg::Claude => HarnessKind::Claude,
            HarnessArg::Codex => HarnessKind::Codex,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum BillingArg {
    Api,
    Subscription,
    Local,
    Unknown,
}

impl BillingArg {
    fn as_str(self) -> &'static str {
        match self {
            BillingArg::Api => "api",
            BillingArg::Subscription => "subscription",
            BillingArg::Local => "local",
            BillingArg::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Args)]
pub struct MeasureArgs {
    /// Harness whose transcript to read (default: detect CLAUDECODE=1).
    #[arg(long, value_enum)]
    pub harness: Option<HarnessArg>,
    /// Harness session id (default: CLAUDE_CODE_SESSION_ID for Claude Code).
    #[arg(long)]
    pub session: Option<String>,
    /// Window start (RFC 3339). Mutually exclusive with --window.
    #[arg(long)]
    pub since: Option<String>,
    /// Window end (RFC 3339, optional; default open-ended).
    #[arg(long)]
    pub until: Option<String>,
    /// Repeatable disjoint START,END RFC 3339 window.
    #[arg(long = "window", value_name = "START,END")]
    pub windows: Vec<String>,
    /// Billing classification (never inferred from transcripts; default unknown).
    #[arg(long, value_enum, default_value = "unknown")]
    pub billing: BillingArg,
    /// Override Claude Code projects directory (default $UA_NODE_CLAUDE_PROJECTS
    /// or $CLAUDE_CONFIG_DIR/projects or ~/.claude/projects).
    #[arg(long)]
    pub claude_dir: Option<PathBuf>,
    /// Override Codex home directory (default $CODEX_HOME or ~/.codex).
    #[arg(long)]
    pub codex_dir: Option<PathBuf>,
    /// Also submit `cost_record` (`source: "harness_reported"`) to the hub.
    #[arg(long)]
    pub report: bool,
    /// Task id to associate with `--report`.
    #[arg(long)]
    pub task: Option<i64>,
    /// Run id to associate with `--report`.
    #[arg(long)]
    pub run: Option<String>,
    /// Hub Streamable HTTP MCP URL (default $UA_HTTP_HUB_URL).
    #[arg(long, env = "UA_HTTP_HUB_URL")]
    pub hub_url: Option<String>,
    /// Environment variable holding the bearer token (default UA_AGENT_BEARER_TOKEN).
    #[arg(long, default_value = "UA_AGENT_BEARER_TOKEN")]
    pub token_env: String,
    /// Optional explicit idempotency key for `--report`.
    #[arg(long)]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Args)]
pub struct HookArgs {
    /// Override hook cursor state directory (default ~/.cache/ua-usage-hook).
    #[arg(long, env = "UA_USAGE_HOOK_STATE_DIR")]
    pub state_dir: Option<PathBuf>,
    /// Override Claude Code projects directory.
    #[arg(long, env = "UA_NODE_CLAUDE_PROJECTS")]
    pub claude_dir: Option<PathBuf>,
    /// Hub Streamable HTTP MCP URL (default $UA_HTTP_HUB_URL, then ~/.claude.json).
    #[arg(long, env = "UA_HTTP_HUB_URL")]
    pub hub_url: Option<String>,
    /// Billing classification (default unknown; never inferred from transcript).
    #[arg(long, value_enum, default_value = "unknown")]
    pub billing: BillingArg,
    /// Run even when CLAUDECODE!=1 (for testing or non-Claude wrappers).
    #[arg(long)]
    pub force: bool,
    /// Return non-zero on errors instead of best-effort exit 0.
    #[arg(long)]
    pub strict: bool,
}

pub async fn run(args: UsageArgs) -> Result<ExitCode> {
    match args.cmd {
        UsageCmd::Measure(m) => run_measure(m).await,
        UsageCmd::Hook(h) => {
            let strict = h.strict;
            match run_hook(h).await {
                Ok(()) => Ok(ExitCode::SUCCESS),
                Err(e) if strict => Err(e),
                Err(_) => Ok(ExitCode::SUCCESS),
            }
        }
    }
}

fn default_claude_projects() -> PathBuf {
    if let Ok(explicit) = std::env::var("UA_NODE_CLAUDE_PROJECTS")
        && !explicit.trim().is_empty()
    {
        return super::expand_tilde(Path::new(explicit.trim()));
    }
    if let Ok(cfg_dir) = std::env::var("CLAUDE_CONFIG_DIR")
        && !cfg_dir.trim().is_empty()
    {
        return super::expand_tilde(Path::new(cfg_dir.trim())).join("projects");
    }
    super::expand_tilde(Path::new("~/.claude/projects"))
}

fn default_codex_dir() -> PathBuf {
    if let Ok(explicit) = std::env::var("CODEX_HOME")
        && !explicit.trim().is_empty()
    {
        return super::expand_tilde(Path::new(explicit.trim()));
    }
    super::expand_tilde(Path::new("~/.codex"))
}

fn default_state_dir() -> PathBuf {
    super::expand_tilde(Path::new("~/.cache/ua-usage-hook"))
}

fn parse_window_args(since: Option<&str>, until: Option<&str>, windows: &[String]) -> Result<Vec<Window>> {
    if !windows.is_empty() && (since.is_some() || until.is_some()) {
        bail!("use either --since/--until or --window, not both");
    }
    if !windows.is_empty() {
        let mut out = Vec::with_capacity(windows.len());
        for raw in windows {
            let Some((a, b)) = raw.split_once(',') else {
                bail!("--window must be START,END; got {raw:?}");
            };
            let start =
                a.trim().parse::<Timestamp>().with_context(|| format!("invalid window start {a:?}"))?;
            let end = b.trim().parse::<Timestamp>().with_context(|| format!("invalid window end {b:?}"))?;
            out.push(Window { since: start, until: Some(end) });
        }
        return cost_usage::validate_windows(&out).map_err(|e| anyhow::anyhow!("{e}"));
    }
    let Some(s) = since else {
        bail!("pass --since <RFC3339> or one or more --window <START,END>");
    };
    let start = s.trim().parse::<Timestamp>().with_context(|| format!("invalid --since {s:?}"))?;
    let end = match until {
        Some(u) => Some(u.trim().parse::<Timestamp>().with_context(|| format!("invalid --until {u:?}"))?),
        None => None,
    };
    cost_usage::validate_windows(&[Window { since: start, until: end }]).map_err(|e| anyhow::anyhow!("{e}"))
}

fn detect_harness_and_session(
    harness: Option<HarnessArg>,
    session: Option<String>,
) -> Result<(HarnessKind, String)> {
    let kind = match harness {
        Some(h) => HarnessKind::from(h),
        None if std::env::var("CLAUDECODE").ok().as_deref() == Some("1") => HarnessKind::Claude,
        None => bail!("could not detect harness; pass --harness claude|codex"),
    };
    let sid = session
        .or_else(|| {
            if kind == HarnessKind::Claude { std::env::var("CLAUDE_CODE_SESSION_ID").ok() } else { None }
        })
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("missing session id; pass --session <id>"))?;
    if !cost_usage::valid_session_id(&sid) {
        bail!("invalid session id {sid:?}");
    }
    Ok((kind, sid))
}

fn measure_local(
    kind: HarnessKind,
    session_id: &str,
    windows: &[Window],
    claude_dir: Option<&Path>,
    codex_dir: Option<&Path>,
) -> Result<Option<ParsedUsage>> {
    match kind {
        HarnessKind::Claude => {
            let dir = claude_dir.map(PathBuf::from).unwrap_or_else(default_claude_projects);
            let files = cost_usage::find_claude_transcript_files(session_id, &dir);
            if files.is_empty() {
                bail!("no Claude Code transcript found for session {session_id:?} under {}", dir.display());
            }
            cost_usage::measure_claude_transcript(&files, windows).map_err(|e| anyhow::anyhow!("{e}"))
        }
        HarnessKind::Codex => {
            let dir = codex_dir.map(PathBuf::from).unwrap_or_else(default_codex_dir);
            let Some(path) = cost_usage::find_codex_transcript_file(session_id, &dir) else {
                bail!("no Codex rollout found for session {session_id:?} under {}", dir.display());
            };
            cost_usage::measure_codex_transcript(&path, windows).map_err(|e| anyhow::anyhow!("{e}"))
        }
        HarnessKind::Antigravity | HarnessKind::Pi | HarnessKind::Acp => {
            bail!("local transcript measurement is supported for claude and codex")
        }
    }
}

fn build_idempotency_key(
    harness: HarnessKind,
    session_id: &str,
    run_id: Option<&str>,
    windows: &[Window],
) -> String {
    let mut hasher = Sha256::new();
    for w in windows {
        hasher.update(w.since.to_string().as_bytes());
        hasher.update(b",");
        if let Some(u) = w.until {
            hasher.update(u.to_string().as_bytes());
        }
        hasher.update(b";");
    }
    let digest = hex::encode(hasher.finalize());
    let short = &digest[..16];
    let scope = run_id.unwrap_or("session");
    format!("hook:{}:{session_id}:{scope}:{short}", harness.as_str())
}

fn cost_record_args(
    idempotency_key: String,
    billing: BillingArg,
    session_id: &str,
    run_id: Option<&str>,
    task_id: Option<i64>,
    usage: &ParsedUsage,
) -> Value {
    let mut args = Map::new();
    args.insert("idempotency_key".into(), json!(idempotency_key));
    args.insert("source".into(), json!("harness_reported"));
    args.insert("billing".into(), json!(billing.as_str()));
    args.insert("session_id".into(), json!(session_id));
    if let Some(r) = run_id {
        args.insert("run_id".into(), json!(r));
    }
    if let Some(t) = task_id {
        args.insert("task_id".into(), json!(t));
    }
    if let Some(p) = &usage.provider {
        args.insert("provider".into(), json!(p));
    }
    if let Some(m) = &usage.model {
        args.insert("model".into(), json!(m));
    }
    args.insert("input_tokens".into(), json!(usage.tokens.input));
    args.insert("output_tokens".into(), json!(usage.tokens.output));
    args.insert("cache_read_tokens".into(), json!(usage.tokens.cache_read));
    args.insert("cache_write_tokens".into(), json!(usage.tokens.cache_write));
    args.insert("reasoning_tokens".into(), json!(usage.tokens.reasoning));
    if let Some(c) = usage.cost_microusd {
        args.insert("cost_usd".into(), json!(microusd_decimal_string(c)));
    }
    let complete = match billing {
        BillingArg::Subscription | BillingArg::Local => true,
        BillingArg::Api | BillingArg::Unknown => usage.cost_complete && usage.cost_microusd.is_some(),
    };
    args.insert("cost_complete".into(), json!(complete));
    Value::Object(args)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailureDisposition {
    /// Permanent payload refusal that cannot succeed on retry (e.g.
    /// `idempotency_conflict`, `run_fenced`, `invalid_argument`, `not_found`,
    /// JSON-RPC `-32600`/`-32601`/`-32602`, HTTP 400/404/409/410/413/422):
    /// settle the pending entry so it does not re-post on every future hook call.
    SettleRefused,
    /// Transient transport/network/5xx/408/429 failure or caller/config state
    /// failure (HTTP 401/403, `unauthenticated`, `denied`, `approval_required`,
    /// bad `--hub-url`): keep pending for retry once fixed.
    RetryLater,
}

fn classify_http_error(err: &anyhow::Error) -> FailureDisposition {
    if let Some(http) = err.downcast_ref::<HttpStatusError>()
        && matches!(http.status, 400 | 404 | 409 | 410 | 413 | 422)
    {
        return FailureDisposition::SettleRefused;
    }
    FailureDisposition::RetryLater
}

fn classify_rpc_outcome(
    rpc: &Value,
    tool_name: &str,
) -> std::result::Result<Value, (anyhow::Error, FailureDisposition)> {
    if let Some(err) = rpc.get("error") {
        let code = err.get("code").and_then(Value::as_i64);
        let disp = match code {
            // JSON-RPC invalid request / method not found / invalid params are
            // permanent payload refusals, not transient or auth outages.
            Some(-32602..=-32600) => FailureDisposition::SettleRefused,
            _ => FailureDisposition::RetryLater,
        };
        let e = parse_tool_call_result(rpc, tool_name)
            .err()
            .unwrap_or_else(|| anyhow::anyhow!("{tool_name} JSON-RPC error"));
        return Err((e, disp));
    }
    if rpc.get("result").and_then(|r| r.get("isError")).and_then(Value::as_bool) == Some(true) {
        let result = &rpc["result"];
        let structured = result.get("structuredContent").cloned().or_else(|| {
            result
                .get("content")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(|c| c.get("text"))
                .and_then(Value::as_str)
                .and_then(|s| serde_json::from_str::<Value>(s).ok())
        });
        let err_code = structured.as_ref().and_then(|v| v.get("error")).and_then(Value::as_str);
        let disp = match err_code {
            Some("invalid_argument" | "not_found" | "conflict" | "not_implemented") => {
                FailureDisposition::SettleRefused
            }
            _ => FailureDisposition::RetryLater,
        };
        let e = parse_tool_call_result(rpc, tool_name)
            .err()
            .unwrap_or_else(|| anyhow::anyhow!("{tool_name} returned isError=true"));
        return Err((e, disp));
    }
    parse_tool_call_result(rpc, tool_name).map_err(|e| (e, FailureDisposition::RetryLater))
}

async fn post_cost_record_classified(
    hub_url: &str,
    token: Option<SecretString>,
    args: Value,
) -> std::result::Result<Value, (anyhow::Error, FailureDisposition)> {
    let url = normalize_mcp_url(hub_url).map_err(|e| (e, FailureDisposition::RetryLater))?;
    let mut client = McpProbeClient::new(&url, token).map_err(|e| (e, FailureDisposition::RetryLater))?;
    client.initialize(env!("CARGO_PKG_VERSION")).await.map_err(|e| {
        let d = classify_http_error(&e);
        (e, d)
    })?;
    let rpc =
        client.rpc("tools/call", json!({ "name": "cost_record", "arguments": args })).await.map_err(|e| {
            let d = classify_http_error(&e);
            (e, d)
        })?;
    classify_rpc_outcome(&rpc, "cost_record")
}

async fn post_cost_record(hub_url: &str, token: Option<SecretString>, args: Value) -> Result<Value> {
    post_cost_record_classified(hub_url, token, args).await.map_err(|(e, _)| e)
}

async fn run_measure(args: MeasureArgs) -> Result<ExitCode> {
    let (kind, session_id) = detect_harness_and_session(args.harness, args.session)?;
    let windows = parse_window_args(args.since.as_deref(), args.until.as_deref(), &args.windows)?;
    let measured =
        measure_local(kind, &session_id, &windows, args.claude_dir.as_deref(), args.codex_dir.as_deref())?;
    let Some(usage) = measured else {
        println!("{}", json!({ "ok": true, "measured": false, "session_id": session_id }));
        return Ok(ExitCode::SUCCESS);
    };
    let mut out = usage.to_json_value();
    if let Some(obj) = out.as_object_mut() {
        obj.insert("session_id".into(), json!(session_id));
        obj.insert("billing".into(), json!(args.billing.as_str()));
    }
    if args.report {
        let hub_url = args
            .hub_url
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow::anyhow!("--report requires --hub-url or UA_HTTP_HUB_URL"))?;
        let token = std::env::var(&args.token_env)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(SecretString::from);
        let key = args
            .idempotency_key
            .unwrap_or_else(|| build_idempotency_key(kind, &session_id, args.run.as_deref(), &windows));
        let rec_args =
            cost_record_args(key, args.billing, &session_id, args.run.as_deref(), args.task, &usage);
        let reply = post_cost_record(&hub_url, token, rec_args).await?;
        if let Some(obj) = out.as_object_mut() {
            obj.insert("reported".into(), reply);
        }
    }
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// Stop / SessionEnd / PostToolUse hook handler
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ActiveRun {
    run: String,
    agent: String,
    since: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct HookSessionState {
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    self_label: Option<String>,
    #[serde(default)]
    runs: BTreeMap<String, ActiveRun>,
    /// Queued `[since, until)` windows awaiting successful `cost_record` POST
    /// delivery so transient hub outages are retried on the next hook call
    /// without losing the window or double-counting.
    #[serde(default)]
    pending: Vec<PendingReport>,
}

fn hub_from_env_or_claude_json(explicit_url: Option<&str>) -> Option<(String, Option<SecretString>)> {
    if let Some(url) = explicit_url.map(str::trim).filter(|s| !s.is_empty()) {
        let tok = std::env::var("UA_AGENT_BEARER_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(SecretString::from);
        return Some((url.to_string(), tok));
    }
    let path = super::expand_tilde(Path::new("~/.claude.json"));
    let raw = fs::read_to_string(path).ok()?;
    let cfg: Value = serde_json::from_str(&raw).ok()?;
    let entry = cfg.get("mcpServers")?.get("unified-agent")?;
    let url = entry.get("url").and_then(Value::as_str)?.trim();
    if url.is_empty() {
        return None;
    }
    let tok = entry
        .get("headers")
        .and_then(|h| h.get("Authorization"))
        .and_then(Value::as_str)
        .map(|s| s.strip_prefix("Bearer ").unwrap_or(s).trim().to_string())
        .filter(|s| !s.is_empty())
        .map(SecretString::from);
    Some((url.to_string(), tok))
}

fn parse_tool_reply(response: Option<&Value>) -> Map<String, Value> {
    let mut cur = match response {
        Some(v) => v.clone(),
        None => return Map::new(),
    };
    if let Some(content) = cur.get("content") {
        cur = content.clone();
    }
    if let Some(arr) = cur.as_array() {
        let joined: String = arr.iter().filter_map(|b| b.get("text").and_then(Value::as_str)).collect();
        cur = Value::String(joined);
    }
    if let Some(s) = cur.as_str() {
        return serde_json::from_str::<Value>(s)
            .ok()
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
    }
    cur.as_object().cloned().unwrap_or_default()
}

struct FileLock {
    _file: File,
}

impl FileLock {
    fn acquire(state_dir: &Path, session: &str) -> Result<Self> {
        super::ensure_dir_private(state_dir)?;
        let lock_path = state_dir.join(format!("{session}.lock"));
        let file = OpenOptions::new().create(true).append(true).open(&lock_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            // SAFETY: flock on a live open file descriptor owned by `file`.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                bail!("could not lock {}", lock_path.display());
            }
        }
        Ok(Self { _file: file })
    }
}

fn load_state(path: &Path) -> HookSessionState {
    fs::read_to_string(path).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn save_state(path: &Path, state: &HookSessionState) -> Result<()> {
    let bytes = serde_json::to_vec(state)?;
    super::write_atomic_file(path, &bytes, true)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PendingReport {
    task_id: Option<i64>,
    run_id: Option<String>,
    since: String,
    until: String,
}

impl PendingReport {
    fn from_window(task_id: Option<i64>, run_id: Option<String>, window: Window) -> Self {
        Self {
            task_id,
            run_id,
            since: window.since.to_string(),
            until: window.until.map(|t| t.to_string()).unwrap_or_default(),
        }
    }

    fn to_window(&self) -> Option<Window> {
        let since = self.since.parse::<Timestamp>().ok()?;
        let until = self.until.parse::<Timestamp>().ok()?;
        if until <= since {
            return None;
        }
        Some(Window { since, until: Some(until) })
    }
}

fn queue_report(state: &mut HookSessionState, report: PendingReport) {
    if !state.pending.contains(&report) {
        state.pending.push(report);
    }
}

fn advance_window(state: &mut HookSessionState, since_raw: Option<&str>, until: Timestamp) -> Option<Window> {
    let cursor = state.cursor.as_deref().and_then(|s| s.parse::<Timestamp>().ok());
    let mut start =
        since_raw.and_then(|s| s.parse::<Timestamp>().ok()).or(cursor).unwrap_or(Timestamp::UNIX_EPOCH);
    if let Some(c) = cursor
        && c > start
    {
        start = c;
    }
    if until <= start {
        return None;
    }
    state.cursor = Some(until.to_string());
    Some(Window { since: start, until: Some(until) })
}

async fn run_hook(args: HookArgs) -> Result<()> {
    if !args.force && std::env::var("CLAUDECODE").ok().as_deref() != Some("1") {
        return Ok(());
    }
    let mut stdin_buf = String::new();
    std::io::stdin().read_to_string(&mut stdin_buf)?;
    let data: Value = serde_json::from_str(if stdin_buf.trim().is_empty() { "{}" } else { &stdin_buf })?;
    let session = data.get("session_id").and_then(Value::as_str).unwrap_or("").trim().to_string();
    if !cost_usage::valid_session_id(&session) {
        return Ok(());
    }
    let event = data.get("hook_event_name").and_then(Value::as_str).unwrap_or("");
    let state_dir = args.state_dir.clone().unwrap_or_else(default_state_dir);
    let state_path = state_dir.join(format!("{session}.json"));
    let now = Timestamp::now();

    let reports: Vec<PendingReport> = {
        let _lock = FileLock::acquire(&state_dir, &session)?;
        let mut state = load_state(&state_path);
        match event {
            "Stop" | "SessionEnd" => {
                if state.runs.is_empty() {
                    if let Some(window) = advance_window(&mut state, None, now) {
                        queue_report(&mut state, PendingReport::from_window(None, None, window));
                    }
                } else {
                    // Attribute the `[cursor, now)` delta to the most-recently-started
                    // active run (deterministic when multiple runs exist in legacy state).
                    let chosen_key = state
                        .runs
                        .iter()
                        .max_by(|(ka, a), (kb, b)| a.since.cmp(&b.since).then_with(|| ka.cmp(kb)))
                        .map(|(k, _)| k.clone());
                    let active = chosen_key.as_ref().and_then(|k| state.runs.get(k).cloned());
                    if event == "SessionEnd" {
                        state.runs.clear();
                    }
                    if let (Some(task_key), Some(active)) = (chosen_key, active)
                        && let Some(window) = advance_window(&mut state, Some(&active.since), now)
                    {
                        queue_report(
                            &mut state,
                            PendingReport::from_window(
                                task_key.parse::<i64>().ok(),
                                Some(active.run),
                                window,
                            ),
                        );
                    }
                }
            }
            "PostToolUse" => {
                let tool = data.get("tool_name").and_then(Value::as_str).unwrap_or("");
                let short = tool.rsplit("__").next().unwrap_or(tool);
                if short == TOOL_SUFFIX_CLAIM || short == TOOL_SUFFIX_UPDATE {
                    let params =
                        data.get("tool_input").and_then(Value::as_object).cloned().unwrap_or_default();
                    let reply = parse_tool_reply(data.get("tool_response"));
                    if let Some(caller) = reply.get("verified_caller").and_then(Value::as_str)
                        && !caller.is_empty()
                    {
                        state.self_label = Some(caller.to_string());
                    } else if short == TOOL_SUFFIX_CLAIM
                        && state.self_label.is_none()
                        && let Some(agent) = reply.get("current_run_agent").and_then(Value::as_str)
                        && !agent.is_empty()
                    {
                        state.self_label = Some(agent.to_string());
                    }
                    let reply_task = reply
                        .get("id")
                        .and_then(Value::as_i64)
                        .or_else(|| params.get("id").and_then(Value::as_i64));
                    if let Some(tid) = reply_task {
                        let tkey = tid.to_string();
                        let reply_run = reply.get("current_run_id").and_then(Value::as_str);
                        let status = params.get("status").and_then(Value::as_str);
                        let ending = (short == TOOL_SUFFIX_UPDATE
                            && status.is_some_and(|s| s != "doing")
                            && state.runs.contains_key(&tkey))
                            || state.runs.get(&tkey).is_some_and(|r| {
                                reply.contains_key("current_run_id") && reply_run != Some(r.run.as_str())
                            });
                        if ending && let Some(active) = state.runs.remove(&tkey) {
                            let boundary = reply
                                .get("claimed_at")
                                .and_then(Value::as_str)
                                .and_then(|s| s.parse::<Timestamp>().ok())
                                .unwrap_or(now);
                            if let Some(window) = advance_window(&mut state, Some(&active.since), boundary) {
                                queue_report(
                                    &mut state,
                                    PendingReport::from_window(Some(tid), Some(active.run), window),
                                );
                            }
                        }
                        let should_remember = (short == TOOL_SUFFIX_CLAIM
                            && !params.get("usage_only").and_then(Value::as_bool).unwrap_or(false))
                            || (short == TOOL_SUFFIX_UPDATE && status == Some("doing"));
                        if should_remember
                            && let Some(run_id) = reply_run.and_then(cost_usage::sanitize_id)
                            && let Some(agent) = reply.get("current_run_agent").and_then(Value::as_str)
                            && state.self_label.as_deref() == Some(agent)
                        {
                            let since = reply
                                .get("claimed_at")
                                .and_then(Value::as_str)
                                .filter(|s| s.parse::<Timestamp>().is_ok())
                                .map(str::to_string)
                                .unwrap_or_else(|| now.to_string());
                            let since_ts = since.parse::<Timestamp>().unwrap_or(now);
                            let same = state.runs.get(&tkey).is_some_and(|r| r.run == run_id);
                            if !same {
                                let others: Vec<String> = state.runs.keys().cloned().collect();
                                for other in others {
                                    if let Some(old) = state.runs.remove(&other)
                                        && let Some(window) =
                                            advance_window(&mut state, Some(&old.since), since_ts)
                                    {
                                        queue_report(
                                            &mut state,
                                            PendingReport::from_window(
                                                other.parse::<i64>().ok(),
                                                Some(old.run),
                                                window,
                                            ),
                                        );
                                    }
                                }
                                state
                                    .runs
                                    .insert(tkey, ActiveRun { run: run_id, agent: agent.to_string(), since });
                            }
                        }
                    }
                }
            }
            _ => return Ok(()),
        }
        let pending = state.pending.clone();
        save_state(&state_path, &state)?;
        pending
    };

    if reports.is_empty() {
        return Ok(());
    }
    let Some((hub_url, token)) = hub_from_env_or_claude_json(args.hub_url.as_deref()) else {
        return Ok(());
    };
    let claude_dir = args.claude_dir.unwrap_or_else(default_claude_projects);
    let files = cost_usage::find_claude_transcript_files(&session, &claude_dir);
    if files.is_empty() {
        return Ok(());
    }
    let log_path = state_dir.join("report.log");
    let mut settled: Vec<PendingReport> = Vec::new();
    let mut first_err: Option<anyhow::Error> = None;
    for rep in reports {
        let Some(window) = rep.to_window() else {
            settled.push(rep);
            continue;
        };
        let measured = match cost_usage::measure_claude_transcript(&files, &[window]) {
            Ok(Some(u)) => u,
            Ok(None) => {
                settled.push(rep);
                continue;
            }
            Err(e) => {
                let err = anyhow::anyhow!("measure failed: {e}");
                if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&log_path) {
                    let _ = writeln!(
                        f,
                        "{} session={session} task={:?} measure_err: {err}",
                        Timestamp::now(),
                        rep.task_id
                    );
                }
                if first_err.is_none() {
                    first_err = Some(err);
                }
                continue;
            }
        };
        let key = build_idempotency_key(HarnessKind::Claude, &session, rep.run_id.as_deref(), &[window]);
        let rec_args =
            cost_record_args(key, args.billing, &session, rep.run_id.as_deref(), rep.task_id, &measured);
        let outcome = post_cost_record_classified(&hub_url, token.clone(), rec_args).await;
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&log_path) {
            let status = match &outcome {
                Ok(_) => "ok".to_string(),
                Err((e, FailureDisposition::SettleRefused)) => format!("settled_refusal: {e}"),
                Err((e, FailureDisposition::RetryLater)) => format!("err: {e}"),
            };
            let _ = writeln!(f, "{} session={session} task={:?} {status}", Timestamp::now(), rep.task_id);
        }
        match outcome {
            Ok(_) => settled.push(rep),
            Err((e, FailureDisposition::SettleRefused)) => {
                // Non-retryable 4xx / tool refusal (e.g. `idempotency_conflict`):
                // drop from `pending` so future hooks do not re-post forever.
                settled.push(rep);
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
            Err((e, FailureDisposition::RetryLater)) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    if !settled.is_empty() {
        let _lock = FileLock::acquire(&state_dir, &session)?;
        let mut state = load_state(&state_path);
        state.pending.retain(|p| !settled.contains(p));
        save_state(&state_path, &state)?;
    }
    if args.strict
        && let Some(e) = first_err
    {
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_report_round_trips_and_deduplicates_until_settled() {
        let mut state = HookSessionState::default();
        let t1: Timestamp = "2026-12-15T10:00:00Z".parse().unwrap();
        let t2: Timestamp = "2026-12-15T10:05:00Z".parse().unwrap();
        let w = advance_window(&mut state, Some(&t1.to_string()), t2).expect("window");
        let rep = PendingReport::from_window(Some(42), Some("run-1".into()), w);
        queue_report(&mut state, rep.clone());
        queue_report(&mut state, rep.clone());
        assert_eq!(state.pending.len(), 1);
        let serialized = serde_json::to_string(&state).unwrap();
        let loaded: HookSessionState = serde_json::from_str(&serialized).unwrap();
        assert_eq!(loaded.pending.len(), 1);
        let restored = loaded.pending[0].to_window().expect("restored window");
        assert_eq!(restored.since, t1);
        assert_eq!(restored.until, Some(t2));
    }

    #[test]
    fn hook_delivery_classifier_settles_4xx_refusals_and_retries_network_and_5xx() {
        for code in [400u16, 404, 409, 410, 413, 422] {
            let err: anyhow::Error =
                HttpStatusError { status: code, context: "MCP tools/call".into() }.into();
            assert_eq!(classify_http_error(&err), FailureDisposition::SettleRefused, "{code}");
        }
        // Auth/permission/rate-limit/timeout/5xx stay pending for retry.
        for code in [401u16, 403, 408, 429, 500, 502, 503] {
            let err: anyhow::Error =
                HttpStatusError { status: code, context: "MCP tools/call".into() }.into();
            assert_eq!(classify_http_error(&err), FailureDisposition::RetryLater, "{code}");
        }
        assert_eq!(
            classify_http_error(&anyhow::anyhow!("HTTP request failed: connection refused")),
            FailureDisposition::RetryLater
        );

        let tool_err_rpc = |error_code: &str| {
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "isError": true,
                    "structuredContent": {
                        "ok": false,
                        "error": error_code,
                        "message": format!("{error_code} refusal")
                    }
                }
            })
        };
        for settle_code in ["conflict", "invalid_argument", "not_found", "not_implemented"] {
            assert_eq!(
                classify_rpc_outcome(&tool_err_rpc(settle_code), "cost_record").unwrap_err().1,
                FailureDisposition::SettleRefused,
                "{settle_code}"
            );
        }
        for retry_code in ["unauthenticated", "denied", "approval_required", "internal"] {
            assert_eq!(
                classify_rpc_outcome(&tool_err_rpc(retry_code), "cost_record").unwrap_err().1,
                FailureDisposition::RetryLater,
                "{retry_code}"
            );
        }

        for code in [-32600i64, -32601, -32602] {
            let rpc = json!({ "jsonrpc": "2.0", "id": 1, "error": { "code": code, "message": "bad" } });
            assert_eq!(
                classify_rpc_outcome(&rpc, "cost_record").unwrap_err().1,
                FailureDisposition::SettleRefused,
                "{code}"
            );
        }
        for code in [-32002i64, -32603] {
            let rpc = json!({ "jsonrpc": "2.0", "id": 1, "error": { "code": code, "message": "retry" } });
            assert_eq!(
                classify_rpc_outcome(&rpc, "cost_record").unwrap_err().1,
                FailureDisposition::RetryLater,
                "{code}"
            );
        }
    }
}
