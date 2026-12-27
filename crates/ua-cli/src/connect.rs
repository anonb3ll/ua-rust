//! `ua connect <harness>`: configure a coding-agent harness to talk to a `ua`
//! hub over Streamable HTTP `/mcp`, with optional governance hooks, unified
//! diff preview, timestamped backups, and live MCP conformance verification
//! (`--check`).

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use anyhow::{Context, Result, bail};
use clap::{Args, ValueEnum};
use secrecy::SecretString;
use serde::Serialize;
use serde_json::{Map, Value, json};
use similar::TextDiff;
use ua_core::Config;
use ua_tools::connect_probe::{
    McpProbeClient, OAuthDiscoveryReport, is_loopback_url, normalize_mcp_url, parse_tool_call_result,
    sanitize_terminal_text, url_origin,
};

const DEFAULT_TOKEN_ENV: &str = "UA_TOKEN";

/// Supported coding-agent harnesses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Harness {
    /// Claude Code (`~/.claude.json` or `./.mcp.json`).
    #[value(alias = "claude-code")]
    Claude,
    /// OpenAI Codex CLI (`~/.codex/config.toml`).
    Codex,
    /// Cursor (`~/.cursor/mcp.json` or `./.cursor/mcp.json`).
    Cursor,
    /// Gemini CLI (`~/.gemini/settings.json` or `./.gemini/settings.json`).
    #[value(alias = "gemini-cli")]
    Gemini,
    /// Antigravity (`~/.gemini/antigravity/mcp_config.json`).
    #[value(alias = "antigravity")]
    Agy,
    /// GitHub Copilot CLI (`~/.copilot/mcp-config.json`).
    #[value(alias = "copilot-cli")]
    Copilot,
    /// OpenCode (`~/.config/opencode/opencode.json` or `./opencode.json`).
    Opencode,
    /// Hermes (`~/.hermes/config.yaml`).
    Hermes,
}

impl Harness {
    #[cfg(test)]
    pub const ALL: [Self; 8] = [
        Self::Claude,
        Self::Codex,
        Self::Cursor,
        Self::Gemini,
        Self::Agy,
        Self::Copilot,
        Self::Opencode,
        Self::Hermes,
    ];

    pub const fn slug(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Cursor => "cursor",
            Self::Gemini => "gemini",
            Self::Agy => "agy",
            Self::Copilot => "copilot",
            Self::Opencode => "opencode",
            Self::Hermes => "hermes",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Claude => "Claude Code",
            Self::Codex => "Codex",
            Self::Cursor => "Cursor",
            Self::Gemini => "Gemini CLI",
            Self::Agy => "Antigravity",
            Self::Copilot => "GitHub Copilot",
            Self::Opencode => "OpenCode",
            Self::Hermes => "Hermes",
        }
    }

    const fn format(self) -> ConfigFormat {
        match self {
            Self::Codex => ConfigFormat::Toml,
            Self::Hermes => ConfigFormat::Yaml,
            Self::Claude | Self::Cursor | Self::Gemini | Self::Agy | Self::Copilot | Self::Opencode => {
                ConfigFormat::Json
            }
        }
    }

    fn default_path(self, scope: ConfigScope, home: &Path, cwd: &Path) -> Result<PathBuf> {
        match (self, scope) {
            (Self::Claude, ConfigScope::User) => Ok(home.join(".claude.json")),
            (Self::Claude, ConfigScope::Project) => Ok(cwd.join(".mcp.json")),
            (Self::Codex, ConfigScope::User) => Ok(home.join(".codex").join("config.toml")),
            (Self::Codex, ConfigScope::Project) => {
                bail!(
                    "codex uses user-scoped ~/.codex/config.toml; omit --scope project or pass --config-path"
                )
            }
            (Self::Cursor, ConfigScope::User) => Ok(home.join(".cursor").join("mcp.json")),
            (Self::Cursor, ConfigScope::Project) => Ok(cwd.join(".cursor").join("mcp.json")),
            (Self::Gemini, ConfigScope::User) => Ok(home.join(".gemini").join("settings.json")),
            (Self::Gemini, ConfigScope::Project) => Ok(cwd.join(".gemini").join("settings.json")),
            (Self::Agy, ConfigScope::User) => {
                Ok(home.join(".gemini").join("antigravity").join("mcp_config.json"))
            }
            (Self::Agy, ConfigScope::Project) => {
                bail!(
                    "agy uses user-scoped ~/.gemini/antigravity/mcp_config.json; omit --scope project or pass --config-path"
                )
            }
            (Self::Copilot, ConfigScope::User) => Ok(home.join(".copilot").join("mcp-config.json")),
            (Self::Copilot, ConfigScope::Project) => {
                bail!(
                    "copilot uses user-scoped ~/.copilot/mcp-config.json; omit --scope project or pass --config-path"
                )
            }
            (Self::Opencode, ConfigScope::User) => {
                Ok(home.join(".config").join("opencode").join("opencode.json"))
            }
            (Self::Opencode, ConfigScope::Project) => Ok(cwd.join("opencode.json")),
            (Self::Hermes, ConfigScope::User) => Ok(home.join(".hermes").join("config.yaml")),
            (Self::Hermes, ConfigScope::Project) => {
                bail!(
                    "hermes uses user-scoped ~/.hermes/config.yaml; omit --scope project or pass --config-path"
                )
            }
        }
    }

    fn default_hooks_path(self, scope: ConfigScope, home: &Path, cwd: &Path) -> Option<PathBuf> {
        match (self, scope) {
            (Self::Claude, ConfigScope::User) => Some(home.join(".claude").join("settings.json")),
            (Self::Claude, ConfigScope::Project) => Some(cwd.join(".claude").join("settings.json")),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigFormat {
    Json,
    Toml,
    Yaml,
}

/// How the harness authenticates to the hub's `/mcp` endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthMode {
    /// Reference a bearer-token environment variable (never writes a raw token to disk).
    Token,
    /// Omit static auth headers so the harness uses MCP OAuth discovery against `/mcp`.
    Oauth,
}

/// Where to write the harness configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConfigScope {
    /// User-level configuration under `$HOME`.
    User,
    /// Project-local configuration under the current directory.
    Project,
}

/// Arguments for `ua connect`.
#[derive(Debug, Args)]
pub struct ConnectArgs {
    /// Target harness to configure or check.
    #[arg(value_enum)]
    pub harness: Harness,
    /// Hub Streamable HTTP MCP endpoint (defaults to http://<bind>/mcp from config, or http://127.0.0.1:8765/mcp).
    #[arg(long)]
    pub url: Option<String>,
    /// Server key name in the harness configuration.
    #[arg(long, default_value = "ua")]
    pub name: String,
    /// Authentication mode written to the harness config.
    #[arg(long, value_enum, default_value_t = AuthMode::Token)]
    pub auth: AuthMode,
    /// Environment variable name holding the bearer token (when `--auth token`, defaults to `UA_TOKEN`;
    /// when passed explicitly with `--check` on an `--auth oauth` entry, runs the full MCP handshake with it).
    #[arg(long)]
    pub token_env: Option<String>,
    /// Optional path to a file containing the bearer token for `--check` (overrides `--token-env`).
    #[arg(long)]
    pub token_file: Option<PathBuf>,
    /// User-level (`$HOME`) or project-local config scope.
    #[arg(long, value_enum, default_value_t = ConfigScope::User)]
    pub scope: ConfigScope,
    /// Explicit path to the harness config file (overrides default path detection).
    #[arg(long)]
    pub config_path: Option<PathBuf>,
    /// Also install optional governance hooks where supported (Claude Code `SessionStart`,
    /// which runs `ua call profile_status` against the local `$UA_HOME` database).
    #[arg(long)]
    pub hooks: bool,
    /// Explicit path for the Claude Code hooks config file (only supported with `claude`).
    #[arg(long)]
    pub hooks_path: Option<PathBuf>,
    /// Show the exact diff and plan without writing or backing up any files.
    #[arg(long)]
    pub dry_run: bool,
    /// Run a live MCP conformance check against the configured hub (list tools, governed call, ledger row).
    #[arg(long)]
    pub check: bool,
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct FileChangeReport {
    path: String,
    kind: &'static str,
    changed: bool,
    wrote: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    backup_path: Option<String>,
    diff: String,
}

#[derive(Debug, Serialize)]
struct ConnectReport {
    ok: bool,
    harness: Harness,
    display_name: &'static str,
    server_name: String,
    url: String,
    auth: AuthMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_env: Option<String>,
    dry_run: bool,
    files: Vec<FileChangeReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hooks_note: Option<String>,
}

#[derive(Debug, Serialize)]
struct CheckReport {
    ok: bool,
    harness: Harness,
    display_name: &'static str,
    server_name: String,
    config_path: String,
    config_valid: bool,
    url: String,
    auth: AuthMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_env: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    oauth_discovery: Option<OAuthDiscoveryReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    protocol_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_id: Option<String>,
    tools_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    caller_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    caller_org_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    caller_profile: Option<String>,
    ledger_mode: &'static str,
    ledger_row_visible: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    ledger_event_ulid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ledger_event_seq: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<String>,
    latency_ms: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    errors: Vec<String>,
}

impl ConnectArgs {
    fn effective_token_env(&self) -> &str {
        self.token_env.as_deref().unwrap_or(DEFAULT_TOKEN_ENV)
    }

    fn has_explicit_token_override(&self) -> bool {
        self.token_file.is_some() || self.token_env.is_some()
    }
}

/// Entrypoint for `ua connect`.
pub async fn run(args: ConnectArgs, explicit_config: Option<&Path>) -> Result<ExitCode> {
    validate_server_name(&args.name)?;
    validate_env_name(args.effective_token_env(), "--token-env")?;
    if args.hooks_path.is_some() && args.harness != Harness::Claude {
        bail!(
            "--hooks-path is only supported for `claude` (Claude Code SessionStart JSON); got `{}`",
            args.harness.slug()
        );
    }

    let home = user_home()?;
    let cwd = std::env::current_dir().context("cannot determine current working directory")?;
    let config_path = match &args.config_path {
        Some(p) => p.clone(),
        None => args.harness.default_path(args.scope, &home, &cwd)?,
    };

    if args.check {
        let report = run_check(&args, &config_path).await?;
        print_check_report(&report, args.json)?;
        return Ok(if report.ok { ExitCode::SUCCESS } else { ExitCode::from(1) });
    }

    let url = resolve_hub_url(args.url.as_deref(), explicit_config)?;
    let report = run_write(&args, &config_path, &url, &home, &cwd)?;
    print_connect_report(&report, args.json)?;
    Ok(ExitCode::SUCCESS)
}

fn validate_server_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        bail!("--name must be 1..=64 ASCII letters, digits, '-' or '_'; got {name:?}");
    }
    Ok(())
}

fn validate_env_name(var: &str, label: &str) -> Result<()> {
    let mut chars = var.chars();
    let Some(first) = chars.next() else {
        bail!("{label} cannot be empty");
    };
    if var.len() > 64
        || !(first.is_ascii_uppercase() || first == '_')
        || !chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    {
        bail!("{label} must match [A-Z_][A-Z0-9_]{{0,63}}; got {var:?}");
    }
    Ok(())
}

/// Validate an environment variable name read from a harness config file
/// without echoing the raw value (which may be a pasted literal secret).
fn validate_config_env_name(var: &str, key_path: &str) -> Result<()> {
    let mut chars = var.chars();
    let Some(first) = chars.next() else {
        bail!("{key_path}: literal token not supported (empty env-var placeholder)");
    };
    if var.len() > 64
        || !(first.is_ascii_uppercase() || first == '_')
        || !chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    {
        bail!(
            "{key_path}: literal token not supported; expected an env-var name matching [A-Z_][A-Z0-9_]{{0,63}}"
        );
    }
    Ok(())
}

fn user_home() -> Result<PathBuf> {
    if let Some(h) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(h));
    }
    #[cfg(windows)]
    if let Some(h) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(h));
    }
    bail!("HOME is not set; pass --config-path explicitly")
}

fn map_unspecified_bind(bind: SocketAddr) -> SocketAddr {
    match bind {
        SocketAddr::V4(v4) if *v4.ip() == Ipv4Addr::UNSPECIFIED => {
            SocketAddr::from((Ipv4Addr::LOCALHOST, v4.port()))
        }
        SocketAddr::V6(v6) if *v6.ip() == Ipv6Addr::UNSPECIFIED => {
            SocketAddr::from((Ipv6Addr::LOCALHOST, v6.port()))
        }
        other => other,
    }
}

fn resolve_hub_url(explicit_url: Option<&str>, explicit_config: Option<&Path>) -> Result<String> {
    let raw = if let Some(u) = explicit_url {
        u.trim().to_string()
    } else {
        let cfg = match explicit_config {
            Some(p) => {
                if !p.exists() {
                    bail!("explicit --config file {} does not exist", p.display());
                }
                Some(
                    Config::load_from(p)
                        .with_context(|| format!("failed to load hub config {}", p.display()))?,
                )
            }
            None => Config::load().ok(),
        };
        let bind = cfg.map(|c| c.bind).unwrap_or_else(|| "127.0.0.1:8765".parse().expect("valid loopback"));
        let connect_bind = map_unspecified_bind(bind);
        format!("http://{connect_bind}/mcp")
    };
    normalize_mcp_url(&raw)
}

fn run_write(
    args: &ConnectArgs,
    config_path: &Path,
    url: &str,
    home: &Path,
    cwd: &Path,
) -> Result<ConnectReport> {
    let existing = read_existing_no_symlink(config_path)?;
    let old_text = existing.clone().unwrap_or_default();
    let token_env = args.effective_token_env();
    let new_text =
        merge_harness_config(args.harness, existing.as_deref(), &args.name, url, args.auth, token_env)?;

    let mut files = vec![apply_file_change(config_path, "mcp_config", &old_text, &new_text, args.dry_run)?];
    let mut hooks_note = None;

    if args.hooks {
        let target =
            args.hooks_path.clone().or_else(|| args.harness.default_hooks_path(args.scope, home, cwd));
        if let Some(hpath) = target {
            let old_hooks = read_existing_no_symlink(&hpath)?;
            let old_h_text = old_hooks.clone().unwrap_or_default();
            let new_h_text = merge_claude_hooks(old_hooks.as_deref())?;
            files.push(apply_file_change(&hpath, "hooks", &old_h_text, &new_h_text, args.dry_run)?);
        } else {
            hooks_note = Some(format!(
                "{} does not have a standard hook file managed by `ua connect`; configure MCP only",
                args.harness.display_name()
            ));
        }
    }

    Ok(ConnectReport {
        ok: true,
        harness: args.harness,
        display_name: args.harness.display_name(),
        server_name: args.name.clone(),
        url: url.to_string(),
        auth: args.auth,
        token_env: (args.auth == AuthMode::Token).then(|| token_env.to_string()),
        dry_run: args.dry_run,
        files,
        hooks_note,
    })
}

fn read_existing_no_symlink(path: &Path) -> Result<Option<String>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!("refusing to read or modify symlink target {}", path.display());
            }
            if !meta.is_file() {
                bail!("target path {} exists and is not a regular file", path.display());
            }
            let text =
                fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
            Ok(Some(text))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("failed to inspect {}", path.display())),
    }
}

fn render_unified_diff(path: &Path, old_text: &str, new_text: &str) -> String {
    let label = path.display().to_string();
    let old_label = if old_text.is_empty() { "/dev/null".to_string() } else { format!("a/{label}") };
    let new_label = format!("b/{label}");
    TextDiff::from_lines(old_text, new_text)
        .unified_diff()
        .context_radius(3)
        .header(&old_label, &new_label)
        .to_string()
}

fn apply_file_change(
    path: &Path,
    kind: &'static str,
    old_text: &str,
    new_text: &str,
    dry_run: bool,
) -> Result<FileChangeReport> {
    let changed = old_text != new_text;
    let diff = if changed { render_unified_diff(path, old_text, new_text) } else { String::new() };

    if !changed || dry_run {
        return Ok(FileChangeReport {
            path: path.display().to_string(),
            kind,
            changed,
            wrote: false,
            backup_path: None,
            diff,
        });
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create parent directory {}", parent.display()))?;
    }

    let existed = path.exists();
    let backup_path = if existed { Some(write_backup(path, old_text)?) } else { None };
    atomic_write_file(path, new_text, existed)?;

    Ok(FileChangeReport {
        path: path.display().to_string(),
        kind,
        changed: true,
        wrote: true,
        backup_path: backup_path.map(|p| p.display().to_string()),
        diff,
    })
}

fn write_backup(path: &Path, contents: &str) -> Result<PathBuf> {
    let stamp = jiff::Timestamp::now().strftime("%Y%m%dT%H%M%SZ").to_string();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow::anyhow!("invalid target filename {}", path.display()))?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));

    for attempt in 0u32..100 {
        let bak_name = if attempt == 0 {
            format!("{file_name}.ua-bak.{stamp}")
        } else {
            format!("{file_name}.ua-bak.{stamp}.{attempt}")
        };
        let candidate = parent.join(bak_name);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        match opts.open(&candidate) {
            Ok(mut f) => {
                f.write_all(contents.as_bytes())
                    .with_context(|| format!("failed writing backup {}", candidate.display()))?;
                f.sync_all().with_context(|| format!("failed syncing backup {}", candidate.display()))?;
                return Ok(candidate);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e).with_context(|| format!("failed creating backup {}", candidate.display()));
            }
        }
    }
    bail!("could not allocate a unique backup path beside {}", path.display())
}

fn atomic_write_file(path: &Path, contents: &str, existed: bool) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow::anyhow!("invalid target filename {}", path.display()))?;
    let existing_mode = if existed {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::symlink_metadata(path).ok().map(|m| m.permissions().mode() & 0o777)
        }
        #[cfg(not(unix))]
        {
            None::<u32>
        }
    } else {
        None
    };

    let tmp = parent.join(format!(".{file_name}.ua-tmp.{}.{}", std::process::id(), ulid::Ulid::generate()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(existing_mode.unwrap_or(0o600));
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let write_res = (|| -> Result<()> {
        let mut f =
            opts.open(&tmp).with_context(|| format!("failed creating temp file {}", tmp.display()))?;
        f.write_all(contents.as_bytes())
            .with_context(|| format!("failed writing temp file {}", tmp.display()))?;
        f.sync_all().with_context(|| format!("failed syncing temp file {}", tmp.display()))?;
        drop(f);
        // Re-check target is not a symlink right before rename.
        if let Ok(meta) = fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            bail!("refusing to overwrite symlink {}", path.display());
        }
        fs::rename(&tmp, path)
            .with_context(|| format!("failed moving {} into {}", tmp.display(), path.display()))?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

fn merge_harness_config(
    harness: Harness,
    existing: Option<&str>,
    server_name: &str,
    url: &str,
    auth: AuthMode,
    token_env: &str,
) -> Result<String> {
    match harness.format() {
        ConfigFormat::Json => merge_json_config(harness, existing, server_name, url, auth, token_env),
        ConfigFormat::Toml => merge_codex_toml(existing, server_name, url, auth, token_env),
        ConfigFormat::Yaml => merge_hermes_yaml(existing, server_name, url, auth, token_env),
    }
}

fn json_servers_container_key(harness: Harness) -> &'static str {
    match harness {
        Harness::Opencode => "mcp",
        _ => "mcpServers",
    }
}

fn build_json_entry(harness: Harness, url: &str, auth: AuthMode, token_env: &str) -> Value {
    let auth_header = |expr: String| json!({ "Authorization": format!("Bearer {expr}") });
    match harness {
        Harness::Claude => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("http"));
            obj.insert("url".into(), json!(url));
            if auth == AuthMode::Token {
                obj.insert("headers".into(), auth_header(format!("${{{token_env}}}")));
            }
            Value::Object(obj)
        }
        Harness::Cursor => {
            let mut obj = Map::new();
            obj.insert("url".into(), json!(url));
            if auth == AuthMode::Token {
                obj.insert("headers".into(), auth_header(format!("${{env:{token_env}}}")));
            }
            Value::Object(obj)
        }
        Harness::Gemini => {
            let mut obj = Map::new();
            obj.insert("httpUrl".into(), json!(url));
            if auth == AuthMode::Token {
                obj.insert("headers".into(), auth_header(format!("${token_env}")));
            }
            Value::Object(obj)
        }
        Harness::Agy => {
            let mut obj = Map::new();
            obj.insert("serverUrl".into(), json!(url));
            if auth == AuthMode::Token {
                obj.insert("headers".into(), auth_header(format!("${{{token_env}}}")));
            }
            Value::Object(obj)
        }
        Harness::Copilot => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("http"));
            obj.insert("url".into(), json!(url));
            if auth == AuthMode::Token {
                obj.insert("headers".into(), auth_header(format!("${{{token_env}}}")));
            }
            obj.insert("tools".into(), json!(["*"]));
            Value::Object(obj)
        }
        Harness::Opencode => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("remote"));
            obj.insert("url".into(), json!(url));
            obj.insert("enabled".into(), json!(true));
            if auth == AuthMode::Token {
                obj.insert("headers".into(), auth_header(format!("{{env:{token_env}}}")));
            }
            Value::Object(obj)
        }
        Harness::Codex | Harness::Hermes => unreachable!("non-JSON harness"),
    }
}

fn merge_json_config(
    harness: Harness,
    existing: Option<&str>,
    server_name: &str,
    url: &str,
    auth: AuthMode,
    token_env: &str,
) -> Result<String> {
    let mut root: Map<String, Value> = match existing.map(str::trim).filter(|s| !s.is_empty()) {
        None => Map::new(),
        Some(text) => {
            let v: Value = serde_json::from_str(text)
                .with_context(|| format!("existing {} config is not valid JSON", harness.display_name()))?;
            match v {
                Value::Object(map) => map,
                _ => bail!("existing {} config root must be a JSON object", harness.display_name()),
            }
        }
    };

    let container_key = json_servers_container_key(harness);
    let entry = build_json_entry(harness, url, auth, token_env);
    match root.get_mut(container_key) {
        Some(Value::Object(servers)) => {
            servers.insert(server_name.to_string(), entry);
        }
        Some(_) => {
            bail!("existing {} config field {container_key:?} is not a JSON object", harness.display_name());
        }
        None => {
            let mut servers = Map::new();
            servers.insert(server_name.to_string(), entry);
            root.insert(container_key.to_string(), Value::Object(servers));
        }
    }

    let mut out = serde_json::to_string_pretty(&Value::Object(root))?;
    out.push('\n');
    Ok(out)
}

fn merge_codex_toml(
    existing: Option<&str>,
    server_name: &str,
    url: &str,
    auth: AuthMode,
    token_env: &str,
) -> Result<String> {
    let mut doc: toml_edit::DocumentMut = match existing.filter(|s| !s.trim().is_empty()) {
        None => toml_edit::DocumentMut::new(),
        Some(text) => text.parse().context("existing Codex config is not valid TOML")?,
    };

    let servers_item = doc.entry("mcp_servers").or_insert_with(|| {
        let mut t = toml_edit::Table::new();
        t.set_implicit(true);
        toml_edit::Item::Table(t)
    });
    let Some(servers_tbl) = servers_item.as_table_like_mut() else {
        bail!("existing Codex config field `mcp_servers` is not a TOML table");
    };

    let mut entry = toml_edit::Table::new();
    entry.insert("url", toml_edit::value(url));
    if auth == AuthMode::Token {
        entry.insert("bearer_token_env_var", toml_edit::value(token_env));
    }
    servers_tbl.insert(server_name, toml_edit::Item::Table(entry));

    let mut out = doc.to_string();
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

fn merge_hermes_yaml(
    existing: Option<&str>,
    server_name: &str,
    url: &str,
    auth: AuthMode,
    token_env: &str,
) -> Result<String> {
    let mut root: Map<String, Value> = match existing.map(str::trim).filter(|s| !s.is_empty()) {
        None => Map::new(),
        Some(text) => {
            let v: Value =
                serde_saphyr::from_str(text).context("existing Hermes config is not valid YAML")?;
            match v {
                Value::Null => Map::new(),
                Value::Object(map) => map,
                _ => bail!("existing Hermes config root must be a YAML mapping"),
            }
        }
    };

    let mut entry = Map::new();
    entry.insert("url".into(), json!(url));
    if auth == AuthMode::Token {
        entry.insert("headers".into(), json!({ "Authorization": format!("Bearer ${{{token_env}}}") }));
    }

    match root.get_mut("mcp_servers") {
        Some(Value::Object(servers)) => {
            servers.insert(server_name.to_string(), Value::Object(entry));
        }
        Some(Value::Null) | None => {
            let mut servers = Map::new();
            servers.insert(server_name.to_string(), Value::Object(entry));
            root.insert("mcp_servers".into(), Value::Object(servers));
        }
        Some(_) => bail!("existing Hermes config field `mcp_servers` is not a YAML mapping"),
    }

    let mut out = serde_saphyr::to_string(&Value::Object(root))
        .map_err(|e| anyhow::anyhow!("cannot serialize Hermes YAML: {e}"))?;
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

const CLAUDE_HOOK_COMMAND: &str = "ua call profile_status";

fn merge_claude_hooks(existing: Option<&str>) -> Result<String> {
    let mut root: Map<String, Value> = match existing.map(str::trim).filter(|s| !s.is_empty()) {
        None => Map::new(),
        Some(text) => {
            let v: Value =
                serde_json::from_str(text).context("existing Claude settings file is not valid JSON")?;
            match v {
                Value::Object(map) => map,
                _ => bail!("existing Claude settings root must be a JSON object"),
            }
        }
    };

    let hook_entry = json!({
        "hooks": [
            {
                "type": "command",
                "command": CLAUDE_HOOK_COMMAND
            }
        ]
    });

    let hooks_obj = match root.entry("hooks".to_string()) {
        serde_json::map::Entry::Occupied(e) => {
            let v = e.into_mut();
            let Some(m) = v.as_object_mut() else {
                bail!("existing Claude settings field `hooks` is not a JSON object");
            };
            m
        }
        serde_json::map::Entry::Vacant(e) => {
            e.insert(Value::Object(Map::new())).as_object_mut().expect("inserted object")
        }
    };

    let session_start = match hooks_obj.entry("SessionStart".to_string()) {
        serde_json::map::Entry::Occupied(e) => {
            let v = e.into_mut();
            let Some(arr) = v.as_array_mut() else {
                bail!("existing Claude settings field `hooks.SessionStart` is not a JSON array");
            };
            arr
        }
        serde_json::map::Entry::Vacant(e) => {
            e.insert(Value::Array(Vec::new())).as_array_mut().expect("inserted array")
        }
    };

    let already_present = session_start.iter().any(|item| {
        item.get("hooks").and_then(Value::as_array).is_some_and(|hs| {
            hs.iter().any(|h| h.get("command").and_then(Value::as_str) == Some(CLAUDE_HOOK_COMMAND))
        })
    });
    if !already_present {
        session_start.push(hook_entry);
    }

    let mut out = serde_json::to_string_pretty(&Value::Object(root))?;
    out.push('\n');
    Ok(out)
}

#[derive(Debug)]
struct ParsedHarnessEntry {
    url: String,
    auth: AuthMode,
    token_env: Option<String>,
}

fn parse_configured_entry(
    harness: Harness,
    config_path: &Path,
    server_name: &str,
) -> Result<ParsedHarnessEntry> {
    let raw = read_existing_no_symlink(config_path)?.ok_or_else(|| {
        anyhow::anyhow!(
            "{} config not found at {}; run `ua connect {}` first",
            harness.display_name(),
            config_path.display(),
            harness.slug()
        )
    })?;

    match harness.format() {
        ConfigFormat::Json => {
            let root: Value = serde_json::from_str(&raw).with_context(|| {
                format!("{} config at {} is not valid JSON", harness.display_name(), config_path.display())
            })?;
            let container = json_servers_container_key(harness);
            let entry = root.get(container).and_then(|m| m.get(server_name)).ok_or_else(|| {
                anyhow::anyhow!(
                    "{} config at {} has no `{container}.{server_name}` entry",
                    harness.display_name(),
                    config_path.display()
                )
            })?;
            let url_key = match harness {
                Harness::Gemini => "httpUrl",
                Harness::Agy => "serverUrl",
                _ => "url",
            };
            let url = entry
                .get(url_key)
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("`{container}.{server_name}` is missing `{url_key}`"))?;
            let url = normalize_mcp_url(url)?;
            let auth_header = entry
                .get("headers")
                .and_then(|h| h.get("Authorization").or_else(|| h.get("authorization")))
                .and_then(Value::as_str);
            let (auth, token_env) = match auth_header {
                Some(h) => {
                    let key_path = format!("{container}.{server_name}.headers.Authorization");
                    (AuthMode::Token, extract_env_var_from_header(h, &key_path)?)
                }
                None => (AuthMode::Oauth, None),
            };
            Ok(ParsedHarnessEntry { url, auth, token_env })
        }
        ConfigFormat::Toml => {
            let doc: toml_edit::DocumentMut = raw
                .parse()
                .with_context(|| format!("Codex config at {} is not valid TOML", config_path.display()))?;
            let entry = doc
                .get("mcp_servers")
                .and_then(|s| s.as_table_like())
                .and_then(|s| s.get(server_name))
                .and_then(|e| e.as_table_like())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "Codex config at {} has no `[mcp_servers.{server_name}]` table",
                        config_path.display()
                    )
                })?;
            let url = entry
                .get("url")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("`[mcp_servers.{server_name}]` is missing `url`"))?;
            let url = normalize_mcp_url(url)?;
            let token_env = match entry.get("bearer_token_env_var") {
                Some(v) => {
                    let name = v
                        .as_str()
                        .ok_or_else(|| anyhow::anyhow!("`bearer_token_env_var` must be a string"))?;
                    let key_path = format!("[mcp_servers.{server_name}].bearer_token_env_var");
                    validate_config_env_name(name, &key_path)?;
                    Some(name.to_string())
                }
                None => None,
            };
            let auth = if token_env.is_some() { AuthMode::Token } else { AuthMode::Oauth };
            Ok(ParsedHarnessEntry { url, auth, token_env })
        }
        ConfigFormat::Yaml => {
            let root: Value = serde_saphyr::from_str(&raw)
                .with_context(|| format!("Hermes config at {} is not valid YAML", config_path.display()))?;
            let entry = root.get("mcp_servers").and_then(|m| m.get(server_name)).ok_or_else(|| {
                anyhow::anyhow!(
                    "Hermes config at {} has no `mcp_servers.{server_name}` entry",
                    config_path.display()
                )
            })?;
            let url = entry
                .get("url")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("`mcp_servers.{server_name}` is missing `url`"))?;
            let url = normalize_mcp_url(url)?;
            let auth_header = entry
                .get("headers")
                .and_then(|h| h.get("Authorization").or_else(|| h.get("authorization")))
                .and_then(Value::as_str);
            let (auth, token_env) = match auth_header {
                Some(h) => {
                    let key_path = format!("mcp_servers.{server_name}.headers.Authorization");
                    (AuthMode::Token, extract_env_var_from_header(h, &key_path)?)
                }
                None => (AuthMode::Oauth, None),
            };
            Ok(ParsedHarnessEntry { url, auth, token_env })
        }
    }
}

/// Extract and validate an environment variable name from a harness auth header
/// template such as `Bearer ${UA_TOKEN}`, `Bearer ${env:UA_TOKEN}`,
/// `Bearer $UA_TOKEN`, or `Bearer {env:UA_TOKEN}`.
///
/// Never echoes raw header or token material in errors; literal tokens and
/// malformed placeholders fail with `key_path` and `"literal token not supported"`.
fn extract_env_var_from_header(header: &str, key_path: &str) -> Result<Option<String>> {
    let rest = header.trim().strip_prefix("Bearer ").unwrap_or(header).trim();
    let candidate = if let Some(inner) = rest.strip_prefix("${env:").and_then(|s| s.strip_suffix('}')) {
        Some(inner)
    } else if let Some(inner) = rest.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
        Some(inner)
    } else if let Some(inner) = rest.strip_prefix("{env:").and_then(|s| s.strip_suffix('}')) {
        Some(inner)
    } else {
        rest.strip_prefix('$')
    };
    match candidate {
        Some(name) => {
            validate_config_env_name(name, key_path)?;
            Ok(Some(name.to_string()))
        }
        None => bail!(
            "{key_path}: literal token not supported; use an env-var placeholder such as `${{UA_TOKEN}}`"
        ),
    }
}

/// Resolve the bearer token ONLY from operator-supplied inputs (`--token-file`
/// or `--token-env`). Never accepts an environment variable name read from a
/// harness config file, and never reads ambient `UA_TOKEN` when checking an
/// `--auth oauth` entry unless `--token-env` or `--token-file` was passed
/// explicitly.
fn resolve_check_token(args: &ConnectArgs, auth: AuthMode) -> Result<Option<SecretString>> {
    if let Some(path) = &args.token_file {
        let raw = read_existing_no_symlink(path)?
            .ok_or_else(|| anyhow::anyhow!("token file {} does not exist", path.display()))?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("token file {} is empty", path.display());
        }
        return Ok(Some(SecretString::from(trimmed.to_string())));
    }
    if auth == AuthMode::Oauth && args.token_env.is_none() {
        return Ok(None);
    }
    let env_name = args.effective_token_env();
    match std::env::var(env_name) {
        Ok(v) if !v.trim().is_empty() => Ok(Some(SecretString::from(v.trim().to_string()))),
        _ => Ok(None),
    }
}

async fn run_check(args: &ConnectArgs, config_path: &Path) -> Result<CheckReport> {
    let started = Instant::now();
    let mut errors = Vec::new();

    let parsed = match parse_configured_entry(args.harness, config_path, &args.name) {
        Ok(p) => p,
        Err(e) => {
            return Ok(CheckReport {
                ok: false,
                harness: args.harness,
                display_name: args.harness.display_name(),
                server_name: args.name.clone(),
                config_path: config_path.display().to_string(),
                config_valid: false,
                url: args.url.clone().unwrap_or_default(),
                auth: args.auth,
                token_env: None,
                oauth_discovery: None,
                protocol_version: None,
                session_id: None,
                tools_count: 0,
                caller_label: None,
                caller_org_id: None,
                caller_profile: None,
                ledger_mode: "not_run",
                ledger_row_visible: false,
                ledger_event_ulid: None,
                ledger_event_seq: None,
                note: None,
                latency_ms: started.elapsed().as_millis() as u64,
                errors: vec![format!("{e:#}")],
            });
        }
    };

    let parsed_origin = url_origin(&parsed.url)?;
    let (url, url_mismatch_error) = if args.scope == ConfigScope::Project {
        match &args.url {
            Some(override_url) => {
                let expected_url = normalize_mcp_url(override_url)?;
                let expected_origin = url_origin(&expected_url)?;
                if parsed_origin != expected_origin {
                    (
                        parsed.url.clone(),
                        Some(format!(
                            "project config URL origin `{parsed_origin}` does not match `--url` origin \
                             `{expected_origin}`; refusing to probe an unexpected host"
                        )),
                    )
                } else {
                    (parsed.url.clone(), None)
                }
            }
            None => (parsed.url.clone(), None),
        }
    } else {
        let resolved = match &args.url {
            Some(override_url) => normalize_mcp_url(override_url)?,
            None => parsed.url.clone(),
        };
        (resolved, None)
    };

    let mut report = CheckReport {
        ok: false,
        harness: args.harness,
        display_name: args.harness.display_name(),
        server_name: args.name.clone(),
        config_path: config_path.display().to_string(),
        config_valid: true,
        url: url.clone(),
        auth: parsed.auth,
        token_env: parsed.token_env.clone(),
        oauth_discovery: None,
        protocol_version: None,
        session_id: None,
        tools_count: 0,
        caller_label: None,
        caller_org_id: None,
        caller_profile: None,
        ledger_mode: "not_run",
        ledger_row_visible: false,
        ledger_event_ulid: None,
        ledger_event_seq: None,
        note: None,
        latency_ms: 0,
        errors: Vec::new(),
    };

    let effective_token_env = args.effective_token_env();

    // Never let a harness config file redirect token lookup to an arbitrary env var.
    if args.token_file.is_none()
        && let Some(file_var) = parsed.token_env.as_deref()
        && file_var != effective_token_env
    {
        report.errors.push(format!(
            "config references `${{{file_var}}}`, which differs from `--token-env {effective_token_env}`; \
             pass `--token-env {file_var}` explicitly to use it"
        ));
        report.latency_ms = started.elapsed().as_millis() as u64;
        return Ok(report);
    }

    if let Some(err) = url_mismatch_error {
        report.errors.push(err);
        report.latency_ms = started.elapsed().as_millis() as u64;
        return Ok(report);
    }

    let token = resolve_check_token(args, parsed.auth)?;

    // Under `--scope project`, refuse contacting a non-loopback origin chosen
    // by the repository config unless `--url` confirmed that origin.
    if args.scope == ConfigScope::Project && args.url.is_none() && !is_loopback_url(&url)? {
        report.errors.push(format!(
            "refusing to probe non-loopback project-config origin `{parsed_origin}` \
             without explicit confirmation; pass `--url {url}` to confirm the target hub"
        ));
        report.latency_ms = started.elapsed().as_millis() as u64;
        return Ok(report);
    }

    if parsed.auth == AuthMode::Token && token.is_none() {
        errors.push(format!(
            "bearer token not set in environment variable `{effective_token_env}` (or pass --token-file)"
        ));
        report.latency_ms = started.elapsed().as_millis() as u64;
        report.errors = errors;
        return Ok(report);
    }

    if parsed.auth == AuthMode::Oauth && args.has_explicit_token_override() && token.is_none() {
        errors.push(format!(
            "bearer token not set in environment variable `{effective_token_env}` (or pass --token-file)"
        ));
        report.latency_ms = started.elapsed().as_millis() as u64;
        report.errors = errors;
        return Ok(report);
    }

    if args.scope == ConfigScope::Project && !args.json {
        eprintln!("  target: {parsed_origin} (project-scope config)");
    }

    let mut client = match McpProbeClient::new(&url, token) {
        Ok(c) => c,
        Err(e) => {
            report.latency_ms = started.elapsed().as_millis() as u64;
            report.errors.push(format!("{e:#}"));
            return Ok(report);
        }
    };

    // OAuth entry without an explicit bearer token override: verify RFC 9728 +
    // RFC 8414 OAuth discovery readiness instead of sending an unauthenticated
    // MCP initialize that will always return 401.
    if parsed.auth == AuthMode::Oauth && !args.has_explicit_token_override() {
        match client.probe_oauth_discovery(env!("CARGO_PKG_VERSION")).await {
            Ok(discovery) => {
                report.ok = true;
                report.oauth_discovery = Some(discovery);
                report.note = Some(
                    "OAuth discovery passed; live MCP handshake and ledger check run after \
                     interactive OAuth sign-in in the harness (or pass --token-file / --token-env \
                     with an OAuth access token)."
                        .into(),
                );
            }
            Err(e) => {
                report.errors.push(format!("OAuth discovery failed: {e:#}"));
            }
        }
        report.latency_ms = started.elapsed().as_millis() as u64;
        return Ok(report);
    }

    // 1. Dual-mode negotiation (`server/discover` for 2026-07-28, else legacy
    //    `initialize` + `notifications/initialized`).
    match client.connect(env!("CARGO_PKG_VERSION")).await {
        Ok(session) => {
            report.protocol_version = Some(session.protocol_version().to_string());
            report.session_id = session.session_id().map(str::to_string);
        }
        Err(e) => {
            report.latency_ms = started.elapsed().as_millis() as u64;
            report.errors.push(format!("handshake failed: {e:#}"));
            return Ok(report);
        }
    }

    // 2. List tools (`tools/list`).
    let tool_names: Vec<String> = match client.rpc("tools/list", json!({})).await {
        Ok(rpc) => {
            if let Some(err) = rpc.get("error") {
                errors.push(format!("tools/list error: {}", sanitize_terminal_text(&err.to_string())));
                Vec::new()
            } else {
                rpc.get("result")
                    .and_then(|r| r.get("tools"))
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|t| t.get("name").and_then(Value::as_str).map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default()
            }
        }
        Err(e) => {
            errors.push(format!("tools/list failed: {e:#}"));
            Vec::new()
        }
    };
    report.tools_count = tool_names.len();
    if tool_names.is_empty() {
        errors.push("tools/list returned 0 tools".into());
    }

    // 3. One governed read-only call (`profile_status`).
    if tool_names.iter().any(|t| t == "profile_status") {
        match client.rpc("tools/call", json!({ "name": "profile_status", "arguments": {} })).await {
            Ok(rpc) => match parse_tool_call_result(&rpc, "profile_status") {
                Ok(ps) => {
                    report.caller_label = ps
                        .get("identity")
                        .or_else(|| ps.get("agent_label"))
                        .or_else(|| ps.get("label"))
                        .or_else(|| ps.get("caller"))
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    report.caller_org_id = ps.get("org_id").and_then(Value::as_str).map(str::to_string);
                    report.caller_profile = ps.get("profile").and_then(Value::as_str).map(str::to_string);
                }
                Err(e) => errors.push(format!("{e:#}")),
            },
            Err(e) => errors.push(format!("profile_status call failed: {e:#}")),
        }
    } else {
        errors.push("governed tool `profile_status` was not advertised by tools/list".into());
    }

    // 4. Ledger row visibility proof (`evidence_append` + `event_log_query`).
    let can_append = tool_names.iter().any(|t| t == "evidence_append");
    let can_query = tool_names.iter().any(|t| t == "event_log_query");
    if can_append && can_query {
        report.ledger_mode = "append_and_verify";
        let probe_id = ulid::Ulid::generate().to_string();
        let append_args = json!({
            "channel": "sdk.connect.check",
            "payload": {
                "harness": args.harness.slug(),
                "probe_id": probe_id,
            },
            "dedupe_key": format!("ua-connect-check:{probe_id}"),
        });
        match client.rpc("tools/call", json!({ "name": "evidence_append", "arguments": append_args })).await {
            Ok(rpc) => match parse_tool_call_result(&rpc, "evidence_append") {
                Ok(app) => {
                    let ulid =
                        app.get("event_ulid").and_then(Value::as_str).map(str::to_string).unwrap_or_default();
                    if ulid.is_empty() {
                        errors.push("evidence_append succeeded without returning event_ulid".into());
                    } else {
                        report.ledger_event_ulid = Some(ulid.clone());
                        let query_args = json!({ "channels": ["sdk.connect.check"], "limit": 10 });
                        match client
                            .rpc("tools/call", json!({ "name": "event_log_query", "arguments": query_args }))
                            .await
                        {
                            Ok(qrpc) => match parse_tool_call_result(&qrpc, "event_log_query") {
                                Ok(qres) => {
                                    let found =
                                        qres.get("events").and_then(Value::as_array).and_then(|evs| {
                                            evs.iter().find(|e| {
                                                e.get("ulid").and_then(Value::as_str) == Some(ulid.as_str())
                                            })
                                        });
                                    if let Some(ev) = found {
                                        report.ledger_row_visible = true;
                                        report.ledger_event_seq = ev.get("seq").and_then(Value::as_i64);
                                    } else {
                                        errors.push(format!(
                                            "appended ledger event {ulid} was not returned by event_log_query"
                                        ));
                                    }
                                }
                                Err(e) => errors.push(format!("{e:#}")),
                            },
                            Err(e) => errors.push(format!("event_log_query call failed: {e:#}")),
                        }
                    }
                }
                Err(e) => errors.push(format!("{e:#}")),
            },
            Err(e) => errors.push(format!("evidence_append call failed: {e:#}")),
        }
    } else if can_query {
        report.ledger_mode = "read_only";
        match client
            .rpc("tools/call", json!({ "name": "event_log_query", "arguments": { "limit": 5 } }))
            .await
        {
            Ok(qrpc) => match parse_tool_call_result(&qrpc, "event_log_query") {
                Ok(qres) => {
                    if qres.get("events").and_then(Value::as_array).is_some() {
                        report.ledger_row_visible = true;
                        report.ledger_event_seq = qres.get("seq_cursor").and_then(Value::as_i64);
                    } else {
                        errors.push("event_log_query response missing events array".into());
                    }
                }
                Err(e) => errors.push(format!("{e:#}")),
            },
            Err(e) => errors.push(format!("event_log_query call failed: {e:#}")),
        }
    } else {
        report.ledger_mode = "profile_restricted";
    }

    report.latency_ms = started.elapsed().as_millis() as u64;
    report.ok = errors.is_empty();
    report.errors = errors;
    Ok(report)
}

fn print_connect_report(report: &ConnectReport, as_json: bool) -> Result<()> {
    if as_json {
        println!("{}", serde_json::to_string_pretty(report)?);
        return Ok(());
    }
    let mode = if report.dry_run { "dry-run" } else { "connected" };
    println!("ua connect {} ({mode})", report.display_name);
    println!("  server: {}", report.server_name);
    println!("  url:    {}", report.url);
    match (&report.auth, &report.token_env) {
        (AuthMode::Token, Some(var)) => println!("  auth:   bearer token via ${var}"),
        (AuthMode::Oauth, _) => println!("  auth:   OAuth (MCP discovery)"),
        _ => {}
    }
    for f in &report.files {
        let state = if !f.changed {
            "unchanged"
        } else if f.wrote {
            "updated"
        } else {
            "would update"
        };
        println!("  file:   {} ({}, {state})", f.path, f.kind);
        if let Some(bak) = &f.backup_path {
            println!("  backup: {bak}");
        }
        if !f.diff.is_empty() {
            let mut indented = String::new();
            for line in f.diff.lines() {
                let _ = writeln!(indented, "    {line}");
            }
            print!("{indented}");
        }
    }
    if let Some(note) = &report.hooks_note {
        println!("  note:   {note}");
    }
    if !report.dry_run {
        println!("\nVerify with: ua connect --check {}", report.harness.slug());
    }
    Ok(())
}

fn format_ledger_status(mode: &str, visible: bool, seq: Option<i64>) -> &'static str {
    match (mode, visible, seq) {
        ("read_only", true, None) => "query ok",
        (_, true, _) => "visible: yes",
        _ => "visible: no",
    }
}

fn print_check_report(report: &CheckReport, as_json: bool) -> Result<()> {
    if as_json {
        println!("{}", serde_json::to_string_pretty(report)?);
        return Ok(());
    }
    let verdict = if report.ok { "PASS" } else { "FAIL" };
    println!("ua connect --check {} -> {verdict} ({} ms)", report.display_name, report.latency_ms);
    println!("  config: {} ({})", report.config_path, if report.config_valid { "valid" } else { "invalid" });
    if !report.url.is_empty() {
        println!("  url:    {}", sanitize_terminal_text(&report.url));
    }
    if let Some(oauth) = &report.oauth_discovery {
        let dcr = if oauth.registration_endpoint.is_some() { "enabled" } else { "disabled" };
        println!(
            "  oauth:  ready (issuer: {}, PKCE S256, DCR: {dcr})",
            sanitize_terminal_text(&oauth.issuer)
        );
    }
    if report.tools_count > 0 {
        println!("  tools:  {} advertised", report.tools_count);
    }
    if let Some(label) = &report.caller_label {
        let label = sanitize_terminal_text(label);
        let profile = sanitize_terminal_text(report.caller_profile.as_deref().unwrap_or("unknown"));
        let org = sanitize_terminal_text(report.caller_org_id.as_deref().unwrap_or("default"));
        println!("  caller: {label} (profile: {profile}, org: {org})");
    }
    let ledger_status =
        format_ledger_status(report.ledger_mode, report.ledger_row_visible, report.ledger_event_seq);
    println!("  ledger: {} ({ledger_status})", report.ledger_mode);
    if let (Some(ulid), Some(seq)) = (&report.ledger_event_ulid, report.ledger_event_seq) {
        println!("  event:  {} (seq {seq})", sanitize_terminal_text(ulid));
    }
    if let Some(note) = &report.note {
        println!("  note:   {}", sanitize_terminal_text(note));
    }
    for err in &report.errors {
        eprintln!("  error:  {}", sanitize_terminal_text(err));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_url_appends_mcp_only_on_empty_or_root_path() {
        assert_eq!(normalize_mcp_url("http://127.0.0.1:8765").unwrap(), "http://127.0.0.1:8765/mcp");
        assert_eq!(normalize_mcp_url("http://127.0.0.1:8765/").unwrap(), "http://127.0.0.1:8765/mcp");
        assert_eq!(
            normalize_mcp_url("https://hub.example/custom/mcp").unwrap(),
            "https://hub.example/custom/mcp"
        );
        assert!(normalize_mcp_url("ftp://example.com/mcp").is_err());
    }

    #[test]
    fn extract_env_var_handles_every_harness_placeholder_syntax() {
        let kp = "mcpServers.ua.headers.Authorization";
        assert_eq!(
            extract_env_var_from_header("Bearer ${UA_TOKEN}", kp).unwrap().as_deref(),
            Some("UA_TOKEN")
        );
        assert_eq!(
            extract_env_var_from_header("Bearer ${env:UA_TOKEN}", kp).unwrap().as_deref(),
            Some("UA_TOKEN")
        );
        assert_eq!(
            extract_env_var_from_header("Bearer {env:UA_TOKEN}", kp).unwrap().as_deref(),
            Some("UA_TOKEN")
        );
        assert_eq!(extract_env_var_from_header("Bearer $UA_TOKEN", kp).unwrap().as_deref(), Some("UA_TOKEN"));
        // Literal tokens and unsafe/malformed placeholder text must be rejected WITHOUT echoing token material.
        for bad in [
            "Bearer literal-secret-canary",
            "Bearer $literal-dollar-canary",
            "Bearer ${bad\x1b[31mvar}",
            "Bearer ${lowercase_canary}",
            "Bearer ${}",
            "Bearer $1INVALID_CANARY",
        ] {
            let err = extract_env_var_from_header(bad, kp).unwrap_err().to_string();
            assert!(
                err.contains(kp) && err.contains("literal token not supported"),
                "bad={bad:?}, err={err}"
            );
            assert!(!err.contains("canary") && !err.contains("CANARY"), "secret echoed in error: {err}");
        }
    }

    #[test]
    fn resolve_hub_url_maps_unspecified_binds_and_rejects_bad_explicit_config() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("does-not-exist.toml");
        assert!(resolve_hub_url(None, Some(&missing)).is_err());

        let broken = dir.path().join("broken.toml");
        fs::write(&broken, "bind = [not valid toml\n").unwrap();
        assert!(resolve_hub_url(None, Some(&broken)).is_err());

        let v4_wild = dir.path().join("v4-wild.toml");
        fs::write(&v4_wild, "bind = \"0.0.0.0:9123\"\n").unwrap();
        assert_eq!(resolve_hub_url(None, Some(&v4_wild)).unwrap(), "http://127.0.0.1:9123/mcp");

        let v6_wild = dir.path().join("v6-wild.toml");
        fs::write(&v6_wild, "bind = \"[::]:9124\"\n").unwrap();
        assert_eq!(resolve_hub_url(None, Some(&v6_wild)).unwrap(), "http://[::1]:9124/mcp");
    }

    #[test]
    fn format_ledger_status_uses_query_ok_for_empty_read_only_ledger() {
        assert_eq!(format_ledger_status("read_only", true, None), "query ok");
        assert_eq!(format_ledger_status("read_only", true, Some(42)), "visible: yes");
        assert_eq!(format_ledger_status("append_and_verify", true, Some(7)), "visible: yes");
        assert_eq!(format_ledger_status("read_only", false, None), "visible: no");
    }

    #[test]
    fn all_harnesses_roundtrip_write_and_parse_in_token_and_oauth_modes() {
        let dir = tempfile::tempdir().unwrap();
        for harness in Harness::ALL {
            for auth in [AuthMode::Token, AuthMode::Oauth] {
                let path = dir.path().join(format!("{}-{:?}.cfg", harness.slug(), auth));
                let merged =
                    merge_harness_config(harness, None, "ua", "http://127.0.0.1:8765/mcp", auth, "UA_TOKEN")
                        .unwrap();
                fs::write(&path, &merged).unwrap();
                let parsed = parse_configured_entry(harness, &path, "ua").unwrap();
                assert_eq!(parsed.url, "http://127.0.0.1:8765/mcp", "{harness:?} {auth:?}");
                assert_eq!(parsed.auth, auth, "{harness:?} {auth:?}");
                if auth == AuthMode::Token {
                    assert_eq!(parsed.token_env.as_deref(), Some("UA_TOKEN"), "{harness:?}");
                } else {
                    assert_eq!(parsed.token_env, None, "{harness:?}");
                }
            }
        }
    }
}
