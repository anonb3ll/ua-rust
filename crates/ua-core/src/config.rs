//! Configuration.
//!
//! Layers, lowest to highest precedence:
//! 1. built-in defaults,
//! 2. a TOML file (`$UA_CONFIG`, else `$UA_HOME/config.toml` when present),
//! 3. `UA_*` environment variables (`UA_VAULT_PATH` sets `vault_path`).
//!
//! List settings accept either a TOML array or a comma/space separated string,
//! so `UA_VAULT_WRITE_DIRS="Inbox,Logs"` works from the environment.
//! Secret values are held in [`SecretString`] and never appear in `Debug`.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;

use figment::Figment;
use figment::providers::{Env, Format, Serialized, Toml};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Deserializer, Serialize};

/// Programs `run_cmd` may start when `UA_SHELL_ALLOWLIST` is unset.
pub const DEFAULT_SHELL_ALLOWLIST: &[&str] = &[
    "ls", "cat", "head", "tail", "grep", "find", "wc", "sed", "awk", "git", "python3", "uv", "pytest",
    "ruff", "diff", "sort", "uniq", "which", "echo", "date", "cargo",
];

/// The public GitHub REST API.
pub const DEFAULT_GITHUB_API_URL: &str = "https://api.github.com";

/// Vault directories agents may write to by default.
pub const DEFAULT_VAULT_WRITE_DIRS: &[&str] = &["Inbox", "Logs", "Wiki"];

/// Default idle eviction timeout (seconds) for Streamable HTTP MCP sessions
/// (`mcp_session_idle_timeout_s` / `UA_MCP_SESSION_IDLE_TIMEOUT_S`): 30 minutes,
/// matching the legacy hub. `0` disables idle eviction.
pub const DEFAULT_MCP_SESSION_IDLE_TIMEOUT_S: u64 = 1800;

/// Default retention window (seconds) for resumable Streamable HTTP MCP session
/// state (`mcp_session_resume_ttl_s` / `UA_MCP_SESSION_RESUME_TTL_S`): 24 hours.
/// `0` disables transparent session resumption across idle evictions and restarts.
pub const DEFAULT_MCP_SESSION_RESUME_TTL_S: u64 = 86_400;

/// Unix-socket listeners for the node channel (docs/executor.md, section 6.1).
///
/// Every field is unset by default: the hub serves TCP only and binds no Unix
/// socket unless `dir` names an existing private directory (owned by the hub
/// uid, mode `2750` when a group listener is configured).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Sockets {
    /// Directory holding every listener's socket. `None` binds none.
    pub dir: Option<PathBuf>,
    /// The node's uid: `node` and `runs` accept this uid only.
    pub node_uid: Option<u32>,
    /// The operator group: `operator` accepts its members (people).
    pub operator_gid: Option<u32>,
    /// The client group: `client` accepts its members; a bearer is still
    /// required on every request.
    pub client_gid: Option<u32>,
}

/// The full runtime configuration.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct Config {
    /// Data directory: database, keys, caches.
    pub home: PathBuf,
    /// SQLite database path. Defaults to `$home/ua.db`.
    pub db_path: Option<PathBuf>,
    /// Root that `fs_write`, `run_cmd` and `git_*` are confined to.
    pub workspace: Option<PathBuf>,
    /// Operator-configured workspace roots for non-default organizations
    /// (`[org_workspaces]`, task #3101). Keys are organization ids; values are
    /// absolute directories (leading `~/` expanded). Checked at load
    /// ([`Config::check_org_workspaces`]) and canonically on every call.
    pub org_workspaces: BTreeMap<String, PathBuf>,
    /// Existing private directory for approval-gated file deliverable releases.
    pub deliverable_release_root: Option<PathBuf>,
    /// Extra read-only roots for `fs_read`/`fs_list`/`fs_search`.
    #[serde(deserialize_with = "string_or_list")]
    pub read_roots: Vec<PathBuf>,
    /// Markdown knowledge vault (Obsidian-compatible). Vault tools are off when unset.
    pub vault_path: Option<PathBuf>,
    /// Vault directories (relative to the vault) agents may write to.
    #[serde(deserialize_with = "string_or_list")]
    pub vault_write_dirs: Vec<String>,
    /// Vault directory holding raw captures awaiting inbox ingest.
    pub vault_inbox_dir: String,
    /// Refuse a `vault_write` overwrite of an existing note without `expected_revision`.
    pub vault_require_revision: bool,
    /// Lowest memory-note confidence `memory_promote` accepts.
    pub promote_min_confidence: f64,
    /// Obsidian Local REST API base URL (loopback only), e.g. `https://127.0.0.1:27124`.
    pub obsidian_api_url: Option<String>,
    /// Obsidian Local REST API key (`UA_OBSIDIAN_API_KEY`).
    #[serde(skip_serializing)]
    pub obsidian_api_key: Option<SecretString>,
    /// HTTP listen address. Keep it on loopback and put a proxy in front.
    pub bind: SocketAddr,
    /// With a loopback `bind`, also hold the other loopback family on the
    /// same port (`127.0.0.1` and `[::1]`), so no other local process can
    /// take the address `localhost` resolves to; `ua serve` refuses to start
    /// when it is already in use. `false` serves `bind` alone (`ua doctor`
    /// warns). Ignored for other binds and under socket activation.
    pub bind_all_loopback: bool,
    /// Unix-socket listeners for the node channel; all unset binds none
    /// (docs/executor.md, section 6.1).
    pub sockets: Sockets,
    /// Require a verified credential on every HTTP request.
    pub enforce_auth: bool,
    /// Host headers the HTTP hub answers (DNS-rebinding guard).
    #[serde(deserialize_with = "string_or_list")]
    pub allowed_hosts: Vec<String>,
    /// Reverse proxies whose `X-Forwarded-For`, `X-Forwarded-Host` and
    /// `X-Forwarded-Proto` headers are believed: IP addresses or CIDR
    /// networks (`127.0.0.1`, `10.0.0.0/8`, `::1`). Forwarded headers from
    /// any other peer are ignored. Empty (the default) ignores them all.
    #[serde(deserialize_with = "string_or_list")]
    pub trusted_proxies: Vec<String>,
    /// Static agent tokens: `label:token,label:token` or a path to a file of such lines.
    #[serde(skip_serializing)]
    pub agent_tokens: Option<SecretString>,
    /// Identities that are humans (operators). Only humans resolve approvals.
    #[serde(deserialize_with = "string_or_list")]
    pub human_identities: Vec<String>,
    /// Identities that may run lifecycle operator actions (`node_retire`,
    /// `node_unretire`). Unset means `human_identities`; an empty list means
    /// nobody. Setting it replaces that default rather than adding to it.
    #[serde(default, deserialize_with = "opt_string_or_list", skip_serializing_if = "Option::is_none")]
    pub lifecycle_operators: Option<Vec<String>>,
    /// The fleet roster: the agent labels `agent_list` reports as fleet
    /// agents (the Python hub's `UA_AGENT_LABELS`). It is a read filter, not
    /// an authorization: any authenticated label still works. Empty (the
    /// default) is an open roster, where every well-formed label that is not
    /// a human identity is listed. Either way, an agent bound to a registered
    /// node is listed. Like every label-keyed setting it belongs to the
    /// default organization: other organizations' listings ignore it.
    #[serde(deserialize_with = "string_or_list")]
    pub agent_roster: Vec<String>,
    /// Remote nodes one agent may hold in service (registered, not retired).
    /// A registration of a new node name past it is refused (`node_limit`).
    pub node_max_per_agent: u32,
    /// How long a node work item queued for a node that is not live waits
    /// for it before it fails (`waiting_expired_node_offline`), in seconds.
    /// Clamped to 60-604800.
    pub node_queue_wait_s: u64,
    /// Seconds between node queue sweeps under `ua serve` (expired waits,
    /// lapsed leases, undelivered command notices). 0 turns the sweep off;
    /// claims still sweep their own node.
    pub node_wait_sweep_s: u64,
    /// Mint session credentials (`uas_…`) for claimed ACP node items
    /// (`POST /api/node/session_credential`). Read on every request, so
    /// turning it off refuses every outstanding credential at once.
    pub session_credentials_enabled: bool,
    /// Hold real work from a node until its latest device acceptance run is
    /// accepted (attested by an operator). Off by default.
    pub node_require_acceptance: bool,
    /// The harness-config root a node is told about in `GET /api/node/config`
    /// (`config_root_hint`). Advisory only: a node writes under its own
    /// configured root. Unset reports the node default,
    /// `~/.unified_agent/harness-config`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_config_root_hint: Option<String>,
    /// Test hook: how long one harness config change-summary diff may take,
    /// in milliseconds, instead of the built-in limit (`Some(0)` makes every
    /// diff time out). It cannot be set from TOML or the environment.
    #[serde(skip)]
    pub harness_config_diff_timeout_ms: Option<u64>,
    /// Planning canvas boards one agent may create per organization (`graph_canvas_write`).
    /// Creating a new board past it is refused (`canvas_limit`); updating a
    /// board is never capped.
    pub graph_canvas_max_boards_per_agent: u32,
    /// Planning canvas boards an organization may hold. Creating a new board past
    /// it is refused (`canvas_limit`).
    pub graph_canvas_max_boards: u32,
    /// Prior scenes kept per board for `graph_canvas_history` and
    /// `graph_canvas_restore`; older revisions are dropped. 0 keeps none.
    pub graph_canvas_history_max: u32,
    /// Total bytes of prior scenes kept per board. Past it the oldest
    /// revisions are dropped first, whatever `graph_canvas_history_max`
    /// allows; a single revision larger than the budget is not kept.
    pub graph_canvas_history_max_bytes: u64,
    /// Maximum graph nodes one organization may hold in `graph_nodes`.
    /// Creating a new node past it is refused (`graph_quota_exceeded`).
    pub graph_max_nodes_per_org: u64,
    /// Maximum graph edges one organization may hold in `graph_edges`.
    /// Asserting a new edge past it is refused (`graph_quota_exceeded`).
    pub graph_max_edges_per_org: u64,
    /// Maximum live (`valid_to IS NULL`) incident edges a single graph node
    /// may carry. Prevents unbounded parallel-edge fanout DoS on a single node.
    pub graph_max_live_edges_per_node: u64,
    /// Maximum KG episodes one organization may ingest per rolling hour
    /// (`docs/knowledge-graph.md`, K4). `0` disables the hourly rate cap.
    pub kg_ingest_max_episodes_per_hour: u64,
    /// Interval in seconds for the scheduled background KG structural ingest
    /// loop (`0` disables the background loop; manual `kg_ingest` still runs).
    pub kg_ingest_interval_s: u64,
    /// Interval in seconds for the scheduled background KG community rebuild
    /// loop (`0` disables the background loop; docs/knowledge-graph.md K8).
    pub kg_communities_interval_s: u64,
    /// Client evidence events (`evidence_append`) one identity may append per
    /// rolling hour. Past it the call is refused (`rate_limited`). Counted
    /// from the ledger, so it holds across restarts.
    pub evidence_append_max_per_hour: u32,
    /// Serialized payload bytes one identity may append through
    /// `evidence_append` per rolling hour (`rate_limited` past it).
    pub evidence_append_max_bytes_per_hour: u64,
    /// Programs `run_cmd` may run. Setting it replaces the default list.
    #[serde(deserialize_with = "string_or_list")]
    pub shell_allowlist: Vec<String>,
    /// Cargo config files above a workspace root that `run_cmd` lets cargo
    /// read, each pinned to the SHA-256 of its content. Cargo is refused
    /// under any other ancestor cargo config, and under a listed one whose
    /// content no longer matches. TOML only:
    /// `trusted_cargo_configs = [{ path = "~/.cargo/config.toml", sha256 = "..." }]`.
    pub trusted_cargo_configs: Vec<TrustedCargoConfig>,
    /// Tools that always need a one-time human approval.
    #[serde(deserialize_with = "string_or_list")]
    pub approval_tools: Vec<String>,
    /// Hours an approved, unconsumed one-shot pass stays valid.
    pub approval_pass_ttl_hours: f64,
    /// Opt-in hub switch for session-scoped reusable approval passes (`#3185`).
    /// Off by default; even when true, each organization must also opt tools in
    /// via `org_settings_update(approval_reusable_pass_tools = [...])`.
    pub approval_reusable_passes_enabled: bool,
    /// Opt-in hub switch allowing a verified hub owner in the `default`
    /// organization to self-approve their own one-shot `dispatch_task` request
    /// from a live Control Center browser session (`#3467`, default `false`).
    pub approval_owner_dispatch_self_approve_enabled: bool,
    /// Opt-in hub switch letting a verified hub owner, in a live Control Center
    /// browser session, approve one start of each planned run together with a
    /// work proposal's items (`docs/plan-starts.md`, `#3491`, default `false`).
    /// Turning it off ends every unspent start.
    pub plan_start_approval_enabled: bool,
    /// Maximum duration (hours, hard ceiling 8.0, default 8.0) of a reusable approval pass.
    pub approval_reusable_pass_max_hours: f64,
    /// Default use cap (default 10, 1..=100) when an approver grants a reusable pass
    /// without specifying `pass_max_uses`.
    pub approval_reusable_pass_default_max_uses: u32,
    /// Policy rules file (YAML).
    pub policy_file: Option<PathBuf>,
    /// Per-organization admission limits file (YAML,
    /// `docs/organization-limits.md`). Unset means no limits.
    pub organization_limits_file: Option<PathBuf>,
    /// Opt-in gate refusing governed calls and policy authorizations when the
    /// live evaluated policy does not match the latest captured
    /// `config_revisions` (`kind = 'policy'`) row (default `false`; `#3416`, `#3397` Q1).
    pub require_captured_policy: bool,
    /// Agents revoked from every always-gated (prod) action, whatever approvals they hold.
    #[serde(deserialize_with = "string_or_list")]
    pub revoked_agents: Vec<String>,
    /// Prod-action scopes: label → `merge|delete|...` (actions or tool names).
    /// Empty means nobody is restricted; once set, an unlisted agent has no scope.
    pub agent_scopes: BTreeMap<String, String>,
    /// Identity label → default profile name. Unlisted identities get `developer`.
    /// Legacy profile names are accepted and rewritten to the current name.
    pub profiles: BTreeMap<String, String>,
    /// User-defined session profiles (`[profile_definitions.<name>]`, TOML only,
    /// `docs/profiles.md`, task `#2743`).
    #[serde(default)]
    pub profile_definitions: BTreeMap<String, crate::profiles::ProfileDef>,
    /// Per-agent workspace overrides: label → root (or `"deny"`).
    pub agent_workspaces: BTreeMap<String, String>,
    /// Embedding model for semantic memory search (needs the `embeddings` feature).
    pub embed_model: String,
    /// Memory embedder backend configuration (`[memory]` table).
    pub memory: MemoryConfig,
    /// Knowledge-graph model extraction and resolution configuration (`[kg]` table, task #3149).
    pub kg: KgConfig,
    /// Fail-safe thresholds for bulk source-replacement operations (`[sync_guard]` table, task #3119).
    pub sync_guard: SyncGuardConfig,
    /// Code index settings (`[code_index]` table, task #3285).
    pub code_index: CodeIndexConfig,

    /// Operator-owned trace export configuration.
    pub telemetry: TelemetryConfig,
    /// Test hook: OpenAI-compatible embedder API key handed in directly instead
    /// of through `UA_EMBED_API_KEY`. It cannot be set from TOML or the environment.
    #[serde(skip)]
    pub embed_api_key_value: Option<SecretString>,
    /// Test hook: OpenAI-compatible KG model-extractor API key handed in directly
    /// instead of through `UA_KG_EXTRACT_API_KEY`. It cannot be set from TOML or
    /// the environment.
    #[serde(skip)]
    pub kg_extract_api_key_value: Option<SecretString>,
    /// Edition: `full` (default) or `core`, which hides ledger features.
    pub edition: String,
    /// Public base URL of the hub, e.g. `https://hub.example.com`. It is the
    /// OAuth issuer, the passkey origin and the base of login links. Defaults
    /// to `http://<bind>`.
    pub public_url: Option<String>,
    /// When true, parking an approval enqueues a notify-only notice: the tool
    /// name and a link to its page, nothing else. Off by default, so a hub
    /// does not send until an operator turns it on. It creates no credential.
    #[serde(default)]
    pub approval_notify: bool,
    /// Run the OAuth 2.1 authorization server for remote MCP clients.
    pub oauth_enabled: bool,
    /// Accept RFC 7591 dynamic client registration at `/oauth/register`.
    pub oauth_dcr_enabled: bool,
    /// Hours a dynamically registered client that never received a grant
    /// is kept before it is pruned.
    pub oauth_dcr_unused_ttl_hours: f64,
    /// Dynamic client registrations allowed per remote address per hour.
    pub oauth_dcr_rate_per_hour: u32,
    /// Accept URL client ids (Client ID Metadata Documents). The hub then
    /// fetches public HTTPS URLs on behalf of unauthenticated `/oauth/authorize` calls.
    pub oauth_cimd_enabled: bool,
    /// Hosts whose client metadata documents may be fetched (a leading `.`
    /// admits subdomains). Empty admits any public host.
    #[serde(deserialize_with = "string_or_list")]
    pub oauth_cimd_allow: Vec<String>,
    /// Identities a human may bind an OAuth grant to on the consent page.
    /// The first one is preselected. Human identities are never allowed.
    #[serde(deserialize_with = "string_or_list")]
    pub oauth_identities: Vec<String>,
    /// Default profile for OAuth identities without an entry in `profiles`.
    /// A legacy profile name is accepted and rewritten to the current name.
    pub oauth_profile: String,
    /// Access token lifetime in seconds.
    pub oauth_access_ttl_secs: u64,
    /// Refresh token lifetime in days.
    pub oauth_refresh_ttl_days: u64,
    /// Confidential clients for the `client_credentials` grant:
    /// `client_id|secret|identity` entries separated by commas or newlines.
    #[serde(skip_serializing)]
    pub oauth_client_credentials: Option<SecretString>,
    /// Send the browser session cookie with `Secure`. Turn off only for plain
    /// `http://localhost` development.
    pub ui_cookie_secure: bool,
    /// Browser session lifetime in hours.
    pub ui_session_ttl_hours: u64,
    /// Lifetime of a `ua login-link` URL in seconds.
    pub login_link_ttl_secs: u64,
    /// WebAuthn relying-party id. Defaults to the host of `public_url`.
    pub webauthn_rp_id: Option<String>,
    /// `web_search` provider: `auto` (an API provider whose key is set, else
    /// `ddg`), `ddg` (keyless DuckDuckGo), `brave` or `tavily`.
    pub search_provider: String,
    /// Brave Search API key. `BRAVE_API_KEY` is also read when this is unset.
    #[serde(skip_serializing)]
    pub brave_api_key: Option<SecretString>,
    /// Tavily API key. `TAVILY_API_KEY` is also read when this is unset.
    #[serde(skip_serializing)]
    pub tavily_api_key: Option<SecretString>,
    /// Minutes a cached `web_search` answer stays fresh; 0 turns the cache off.
    pub search_cache_ttl_min: f64,
    /// Directories holding Dash/Zeal `.docset` bundles, as a list or a
    /// colon-separated string. The `dash_*` tools are off when empty.
    #[serde(deserialize_with = "colon_or_list")]
    pub dash_docsets: Vec<PathBuf>,
    /// Test hook: lets `web_fetch` and `web_search` reach loopback addresses
    /// (and only those). It cannot be set from TOML or the environment.
    #[serde(skip)]
    pub fetch_allow_loopback: bool,
    /// Test hook: replaces the DuckDuckGo endpoint `web_search` queries. It
    /// cannot be set from TOML or the environment.
    #[serde(skip)]
    pub search_endpoint: Option<String>,
    /// Test hook: directory prepended to `PATH` for `python_lint_and_format`
    /// only, so a stub `ruff` can be found. It cannot be set from TOML or the
    /// environment. The program name stays `ruff`; this does not add a shell.
    #[serde(skip)]
    pub python_lint_path_prepend: Option<PathBuf>,
    /// Test hook: replaces the 30-second per-step timeout of
    /// `python_lint_and_format`. It cannot be set from TOML or the environment.
    #[serde(skip)]
    pub python_lint_timeout: Option<std::time::Duration>,
    /// Outbound notification webhook (`notify`, `flush_digest`). Unset keeps
    /// notifications in the outbox with status `not_configured`. Must use
    /// `https` for any non-loopback destination when `notify_webhook_secret`
    /// or URL credentials are set; plain `http` with credentials is allowed
    /// only on loopback, while unauthenticated plain `http` remains allowed
    /// for operator-configured peers.
    pub notify_webhook_url: Option<String>,
    /// Header name that carries `notify_webhook_secret`.
    pub notify_webhook_header: String,
    /// Header value sent with every webhook delivery (e.g. `Bearer ...`).
    /// Never sent over plain `http` to a non-loopback address (`https` is
    /// required; loopback `http` is allowed).
    #[serde(skip_serializing)]
    pub notify_webhook_secret: Option<SecretString>,
    /// Delivery attempts per notification (1-10) before it is marked failed.
    pub notify_max_attempts: u32,
    /// Operator-configured off-box ledger anchor sink URL (`UA_LEDGER_ANCHOR_URL`).
    /// Unset keeps off-box ledger anchoring dormant. Only sequence numbers,
    /// counts, timestamps, and SHA-256 chain hashes leave the box — never
    /// event payloads, actor labels, org names, or channel names. Must use
    /// `https` for any non-loopback destination when `ledger_anchor_secret` or
    /// URL credentials are set; plain `http` with credentials is allowed only
    /// on loopback.
    pub ledger_anchor_url: Option<String>,
    /// Header name that carries `ledger_anchor_secret` (`UA_LEDGER_ANCHOR_HEADER`).
    pub ledger_anchor_header: String,
    /// Header value sent with every off-box ledger anchor request (e.g.
    /// `Bearer ...`), from `UA_LEDGER_ANCHOR_SECRET`; keep it out of the
    /// config file. Never sent over plain `http` to a non-loopback address.
    #[serde(skip_serializing)]
    pub ledger_anchor_secret: Option<SecretString>,
    /// Seconds between periodic off-box ledger anchor ticks in `ua serve`
    /// (`UA_LEDGER_ANCHOR_INTERVAL_S`). `0` disables the background ticker
    /// while keeping manual `ua evidence anchor` enabled.
    pub ledger_anchor_interval_s: u64,
    /// Maximum age in seconds an unanchored hashed ledger event may wait
    /// before `system_doctor` reports `ledger_anchor` as `DEGRADED`
    /// (`UA_LEDGER_ANCHOR_MAX_STALE_S`).
    pub ledger_anchor_max_stale_s: u64,
    /// Delivery attempts per anchor push (1-10) before recording a failure
    /// (`UA_LEDGER_ANCHOR_MAX_ATTEMPTS`). Anchor failures never block or
    /// refuse ledger writes.
    pub ledger_anchor_max_attempts: u32,
    /// Slack signing secret, from the `UA_SLACK_SIGNING_SECRET` environment
    /// variable; keep it out of the config file. Only the Slack routes read
    /// it (docs/slack.md); no tool does. Never logged, never written to the
    /// database.
    #[serde(skip_serializing)]
    pub slack_signing_secret: Option<SecretString>,
    /// Serve the Slack routes (`/api/slack/commands`, `/api/slack/events`).
    /// Off by default; the routes are mounted only when this is on and
    /// `UA_SLACK_SIGNING_SECRET` is set (docs/slack.md). Like other settings
    /// it can come from the environment (`UA_SLACK_ENABLED`);
    /// `slack_identities` cannot.
    pub slack_enabled: bool,
    /// Which Slack user acts as which hub identity: `[[slack_identities]]`
    /// tables of `team_id`, `user_id` and `identity`. A request from a pair
    /// not listed is refused. Read from TOML only, never the environment.
    /// Checked at load ([`Config::check_slack_identities`]).
    pub slack_identities: Vec<SlackIdentity>,
    /// Serve Slack over Socket Mode: the hub opens an outbound WebSocket to
    /// Slack, so it needs no public URL. Off by default; runs only when this
    /// is on, `UA_SLACK_APP_TOKEN` is set and the binary has the
    /// `slack-socket` feature (docs/slack.md#socket-mode). Independent of
    /// `slack_enabled` and the signing secret.
    pub slack_socket_mode: bool,
    /// Test hook: an app-level token handed in directly instead of through
    /// `UA_SLACK_APP_TOKEN`. It cannot be set from TOML or the environment.
    #[serde(skip)]
    pub slack_app_token_value: Option<SecretString>,
    /// Test hook: the Slack Web API base Socket Mode opens connections at,
    /// instead of `https://slack.com/api`, and permission for a loopback
    /// `ws://` socket URL. It cannot be set from TOML or the environment.
    #[serde(skip)]
    pub slack_socket_test_api: Option<String>,
    /// Agent harnesses `dispatch_task` may start, by name (`[harnesses.<name>]`).
    /// Empty means dispatch only records runs and spawns nothing.
    pub harnesses: BTreeMap<String, HarnessConfig>,
    /// Seconds a dispatch run's lease lasts; a live supervisor renews it.
    pub dispatch_lease_seconds: u64,
    /// Seconds between lease-reaper sweeps under `ua serve`. Unset, a third of
    /// `dispatch_lease_seconds`; 0 turns the background loop off (the one
    /// sweep at startup still runs).
    pub dispatch_reaper_interval_s: Option<u64>,
    /// Days to retain finished dispatch run logs under `$home/runs` before the
    /// lease reaper prunes them. Default 30; 0 disables automatic pruning.
    pub dispatch_log_retention_days: u64,
    /// Hours a stored tool output (`run_cmd`'s `output_handle` or a generic
    /// oversized tool result, read with `tool_output_read`) is kept. Default
    /// 24, at most 720; 0 stores nothing, so a truncated `run_cmd` returns no
    /// handle and generic oversized results are returned inline.
    pub tool_output_retention_hours: u64,
    /// Maximum serialized JSON byte length a tool result may return inline on
    /// interactive agent transports (`mcp`, `stdio`) before `Registry::call`
    /// stores it in `tool_outputs` and returns a bounded `{oversized: true,
    /// output_handle, bytes, preview}` envelope instead. Default 256 KiB
    /// (`262_144`); `0` disables generic result spilling. Off for `http`,
    /// `cli`, `ui`, `internal`, and `slack` adapters.
    pub tool_result_cap_bytes: usize,
    /// Storage retention settings (days, off by default, org-scopable) for
    /// `message_index`, `tool_calls`, and ended `agent_sessions`.
    pub retention: RetentionConfig,
    /// Directory of reviewed YAML workflow definitions read by `workflow_list`
    /// and `workflow_run`. Defaults to `$home/workflows`. Definitions are
    /// executable: review a change to this directory like code.
    pub workflow_dir: Option<PathBuf>,
    /// Allow `routine_fire`, and run due cron routines once a minute from
    /// `ua serve` (`UA_ROUTINES_ENABLED`). Off by default.
    pub routines_enabled: bool,
    /// Default wall-clock budget of an autonomous cycle, in seconds.
    pub autonomy_max_time_s: f64,
    /// Default token budget of an autonomous cycle.
    pub autonomy_max_tokens: i64,
    /// Default retry budget of an autonomous cycle.
    pub autonomy_max_retries: i64,
    /// Default cost budget of an autonomous cycle, in cents.
    pub autonomy_max_cost_cents: f64,
    /// Validation gates for the autonomous-cycle green path: a program and its
    /// arguments, run in the task worktree, that must exit 0. Empty (the
    /// default) means no cycle is ever green-path eligible, so every merge and
    /// PR transition waits for a human approval.
    #[serde(deserialize_with = "string_or_list")]
    pub cycle_validation_command: Vec<String>,
    /// Extra hub environment variable names passed through to the validation
    /// command (for example a toolchain location). The command otherwise
    /// gets a cleared environment with a fresh, empty HOME. `UA_*` names and
    /// credential-looking names are never passed, even when listed.
    #[serde(deserialize_with = "string_or_list")]
    pub cycle_validation_env: Vec<String>,
    /// GitHub REST API base URL: `https://api.github.com` (default) or a
    /// GitHub Enterprise Server API root such as `https://ghe.example.com/api/v3`.
    /// Every GitHub request goes to this host and nowhere else.
    pub github_api_url: String,
    /// Name of the environment variable holding the GitHub token the hub
    /// reads CI runs and pull requests with (read access to checks, actions,
    /// pull requests and metadata of the bound repositories). The token is
    /// never stored in the database or the config file and never logged.
    /// Unset: no GitHub lookups at all.
    pub github_token_env: Option<String>,
    /// Name of the environment variable holding the secret that
    /// the default organization's webhook routes (`POST /api/github/webhook`
    /// and `POST /api/github/webhook/default`) verify `X-Hub-Signature-256`
    /// with. Unset: those routes refuse every delivery.
    pub github_webhook_secret_env: Option<String>,
    /// Seconds between polls of the bound repositories' open pull requests
    /// under `ua serve` (a fallback for hubs GitHub cannot reach). 0 (the
    /// default) turns polling off.
    pub github_poll_interval_s: u64,
    /// GitHub Apps whose check runs count as CI, by app slug or numeric app
    /// id. A check run from any other app is never graded `verified`; a
    /// workflow run (GitHub Actions) always may be. Default `["github-actions"]`.
    #[serde(deserialize_with = "string_or_list")]
    pub github_ci_apps: Vec<String>,
    /// Which workflow verifies which check, by check name: a workflow name
    /// (`"CI"`) or a workflow file path (`".github/workflows/ci.yml"`, which
    /// pins the run to that file). Unmapped, a check with no bound job is
    /// verified only by a run whose name is the check's name (ASCII case-blind).
    pub github_check_workflows: BTreeMap<String, String>,
    /// Require the workflow file at the run's head to be the same blob as on
    /// the repository's default branch before a check is graded `verified`,
    /// so a branch cannot rewrite the workflow that grades it. Off by default:
    /// the comparison is still recorded (`observed.workflow_unchanged`), but a
    /// branch that legitimately changes its workflow can still verify.
    pub github_require_default_branch_workflow: bool,
    /// Judge a bound job on its latest attempt only, keeping earlier attempts
    /// in `observed`. Off by default: every attempt must agree, so a
    /// rerun-to-green stays a mismatch and a flaky failure cannot be retried
    /// away unnoticed.
    pub github_ci_latest_attempt_only: bool,
    /// Hours a webhook payload's own timestamp (`merged_at`, `updated_at`,
    /// `completed_at`, ...) may lag behind the hub clock before the delivery
    /// is refused as stale. 0 turns the check off. Default 24.
    pub github_webhook_max_age_hours: u64,
    /// Most GitHub webhook deliveries handled at once, across both
    /// unauthenticated routes (`POST /api/github/webhook` and
    /// `POST /api/github/webhook/{org}`), body read included. A delivery
    /// over the cap waits up to `github_webhook_busy_wait_ms` for a slot,
    /// then is answered 429 before its body is read. 0 is taken as 1.
    /// Default 16.
    pub github_webhook_max_in_flight: usize,
    /// Milliseconds a delivery may take to send its whole body once it holds
    /// a slot; a slower one is answered 408 and its slot freed. Clamped to
    /// 50-60000. Default 10000 (GitHub's own delivery timeout).
    pub github_webhook_read_timeout_ms: u64,
    /// Milliseconds a delivery waits for a slot when
    /// `github_webhook_max_in_flight` are taken, before it is answered 429.
    /// Clamped to 0-10000. Default 2000.
    pub github_webhook_busy_wait_ms: u64,
    /// The branch a merged pull request must target to close its task, by
    /// project. Unlisted projects use the repository's default branch.
    pub github_merge_branches: BTreeMap<String, String>,
    /// The web host pull request links must name (`https://<host>/owner/name/pull/n`).
    /// Unset: `github.com` for the public API, else the host of `github_api_url`.
    pub github_web_host: Option<String>,
    /// The origin label stamped on migration manifests
    /// (`export_migration_manifest`). Unset: `local`.
    pub source_host: Option<String>,
    /// Test hook: a GitHub token handed in directly instead of through
    /// `github_token_env`. It cannot be set from TOML or the environment.
    #[serde(skip)]
    pub github_token_value: Option<SecretString>,
    /// Test hook: a webhook secret handed in directly instead of through
    /// `github_webhook_secret_env`. It cannot be set from TOML or the environment.
    #[serde(skip)]
    pub github_webhook_secret_value: Option<SecretString>,
    /// Key(s) that encrypt managed secrets at rest (`UA_MANAGED_SECRET_KEY`):
    /// 32 random bytes as base64 or 64 hex characters. A comma-separated list
    /// rotates keys: the first encrypts new writes, every key decrypts.
    /// Unset, `managed_secret_set` refuses and stored secrets cannot be used.
    #[serde(skip_serializing)]
    pub managed_secret_key: Option<SecretString>,
    /// Downstream MCP servers declared by the operator, by name
    /// (`[mcp_servers.<name>]`, TOML only). Each entry has the shape
    /// `mcp_server_register` takes plus `review_expires_at`; see docs/mcp.md.
    /// A bad entry refuses only itself.
    pub mcp_servers: BTreeMap<String, serde_json::Value>,
    /// Days an `mcp_server_register` or `mcp_server_review` approval keeps a
    /// downstream MCP server usable before it must be reviewed again (1-365).
    pub mcp_review_ttl_days: u32,
    /// Seconds an idle Streamable HTTP `/mcp` session stays live in memory
    /// before its session worker is evicted (`UA_MCP_SESSION_IDLE_TIMEOUT_S`).
    /// Default 1800 (30 minutes). `0` disables idle eviction.
    pub mcp_session_idle_timeout_s: u64,
    /// Seconds resumable Streamable HTTP `/mcp` session state is retained for
    /// transparent caller-scoped recovery across idle evictions and hub
    /// restarts (`UA_MCP_SESSION_RESUME_TTL_S`). Default 86400 (24 hours).
    /// `0` disables transparent session resumption.
    pub mcp_session_resume_ttl_s: u64,
    /// Enable MCP `2026-07-28` sessionless dual-mode protocol support on `/mcp`
    /// alongside legacy sessionful (`2025-06-18` / `2025-11-25`) sessions
    /// (`UA_MCP_PROTOCOL_2026_ENABLED`). Default `true` (acts as an off-switch;
    /// setting `false` restricts `/mcp` to `<= 2025-11-25`, and already
    /// connected `2026-07-28` clients will fail until they reconnect).
    pub mcp_protocol_2026_enabled: bool,
    /// Enable opt-in server-minted, HMAC-authenticated sessionless context
    /// handles (`X-UA-Context-Handle`, `uah_...`) on MCP `2026-07-28` requests
    /// (`UA_MCP_STATELESS_HANDLES_ENABLED`). Default `false`. When enabled,
    /// verified callers (excluding `uas_` session credentials) may explicitly
    /// opt into a handle via `X-UA-Context-Handle: new` or `profile_activate` /
    /// `session_start` to bind session-scoped profiles and `hdl:`-anchored
    /// reusable approval passes without `Mcp-Session-Id`.
    pub mcp_stateless_handles_enabled: bool,
    /// Enable MCP `2026-07-28` multi round-trip request (MRTR, SEP-2322)
    /// `input_required` approval transport on `/mcp`
    /// (`UA_MCP_MRTR_APPROVALS_ENABLED`). Default `false`. When enabled on
    /// `MCP-Protocol-Version >= 2026-07-28` for clients advertising URL-mode
    /// elicitation (`elicitation.url`) and a configured `public_url`, approval
    /// gates emit `resultType: "input_required"` pointing to
    /// `{public_url}/ui/approvals/{approval_id}` with an HMAC-sealed
    /// `requestState`. `inputResponses` is never trusted as an approval;
    /// every retry re-enters `approvals::gate` in SQLite.
    pub mcp_mrtr_approvals_enabled: bool,
    /// Enable the MCP `2026-07-28` `io.modelcontextprotocol/tasks` extension
    /// bridge (SEP-2663) on `/mcp` (`UA_MCP_TASKS_EXTENSION_ENABLED`). Default
    /// `false`. When enabled on `MCP-Protocol-Version >= 2026-07-28`, `server/discover`
    /// advertises `io.modelcontextprotocol/tasks`, `tools/call` materializes
    /// asynchronous tasks ONLY for tools explicitly marked `task_eligible`, and
    /// `tasks/get`, `tasks/update`, and `tasks/cancel` operate over the
    /// tenant-scoped `mcp_tasks` index with active task caps, bounded TTL/payloads,
    /// and strict approval non-bypass.
    pub mcp_tasks_extension_enabled: bool,
    /// GitHub repositories (`owner/repo`) the public relay (`relay_manage`)
    /// may comment on. Empty means the relay sends nowhere.
    #[serde(deserialize_with = "string_or_list")]
    pub relay_github_repos: Vec<String>,
    /// Name of the managed secret, bound to consumer `relay:github`, holding
    /// the token the relay posts GitHub comments with.
    pub relay_github_secret: Option<String>,
    /// GitHub REST API base URL (https). Change it only for GitHub Enterprise.
    pub relay_github_api_url: String,
    /// Host names the relay treats as internal, besides the built-in private
    /// suffixes (`.internal`, `.local`, `.lan`, ...): machine names, intranet
    /// domains.
    #[serde(deserialize_with = "string_or_list")]
    pub relay_internal_hosts: Vec<String>,
    /// Private denylist for the relay: regular expressions (matched
    /// case-insensitively) a public message must not match. A TOML list, or
    /// one pattern per line in `UA_RELAY_DENYLIST`. Never serialized, logged
    /// or returned; a draft that matches is told only that it matched.
    #[serde(skip_serializing, deserialize_with = "lines_or_list")]
    pub relay_denylist: Vec<SecretString>,
    /// Longest relay message, in characters (1-65000).
    pub relay_max_chars: usize,
    /// GitHub accounts and teams (`user` or `org/team`, case-insensitive) a
    /// relay message may @-mention. Every other mention is refused.
    #[serde(deserialize_with = "string_or_list")]
    pub relay_mention_allowlist: Vec<String>,
    /// Link shorteners and redirectors the relay refuses to link to: a
    /// shortened link hides where it leads from the human who approves it.
    #[serde(deserialize_with = "string_or_list")]
    pub relay_redirector_hosts: Vec<String>,
    /// Gate runs (`check` and `draft`) one caller may make per hour, so the
    /// private denylist cannot be probed term by term. 0 refuses every run.
    pub relay_checks_per_hour: u32,
    /// The clock the memory domain reads for "now" (search recency and age
    /// discount, expiry, stored timestamps). Always the wall clock in a
    /// running hub; tests and the retrieval bench inject a fixed one. Not
    /// configurable from a file or the environment.
    #[serde(skip)]
    pub clock: crate::time::Clock,
}

/// Per-table retention window in days (`None` or `Some(0)` = keep forever).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionPolicy {
    /// Days to retain `message_index` rows, and `agent_questions` rows after
    /// they close (`None` or `0` = off). Open questions are never pruned.
    /// From the moment retention is enabled for an organization, new
    /// `agent.message.*` ledger rows omit free-text bodies (bodies written
    /// before retention was enabled stay in the append-only `event_log`).
    pub messages_days: Option<u32>,
    /// Days to retain `tool_calls` telemetry rows (`None` or `0` = off).
    pub tool_calls_days: Option<u32>,
    /// Days to retain ended (`completed`/`failed`/`abandoned`) `agent_sessions`
    /// rows (`None` or `0` = off). Live sessions are never pruned.
    pub sessions_days: Option<u32>,
}

/// Storage retention settings for `message_index`, closed `agent_questions`,
/// `tool_calls`, and ended `agent_sessions` (task #3074). Off by default; org-scopable via
/// `[retention.orgs.<org_id>]`. `event_log` is append-only and never deleted.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct RetentionConfig {
    /// Hub-wide defaults (all off by default).
    #[serde(flatten)]
    pub default: RetentionPolicy,
    /// Per-organization overrides (`org_id -> RetentionPolicy`). Setting a
    /// field to `0` keeps that table forever for the organization even when
    /// the hub default is positive.
    #[serde(default)]
    pub orgs: BTreeMap<String, RetentionPolicy>,
}

impl RetentionConfig {
    fn resolve(&self, org_id: &str, pick: impl Fn(&RetentionPolicy) -> Option<u32>) -> Option<u32> {
        let days = self.orgs.get(org_id).and_then(&pick).or_else(|| pick(&self.default));
        days.filter(|&d| d > 0)
    }

    pub fn messages_days_for(&self, org_id: &str) -> Option<u32> {
        self.resolve(org_id, |p| p.messages_days)
    }

    pub fn tool_calls_days_for(&self, org_id: &str) -> Option<u32> {
        self.resolve(org_id, |p| p.tool_calls_days)
    }

    pub fn sessions_days_for(&self, org_id: &str) -> Option<u32> {
        self.resolve(org_id, |p| p.sessions_days)
    }

    pub fn any_enabled(&self) -> bool {
        let any_in = |p: &RetentionPolicy| {
            p.messages_days.is_some_and(|d| d > 0)
                || p.tool_calls_days.is_some_and(|d| d > 0)
                || p.sessions_days.is_some_and(|d| d > 0)
        };
        any_in(&self.default) || self.orgs.values().any(any_in)
    }
}

/// Memory embedder configuration (`[memory]` table in `config.toml`).
///
/// The local model name remains the top-level `embed_model` setting. API keys
/// for `openai_compat` come exclusively from the `UA_EMBED_API_KEY` environment
/// variable, never from `config.toml`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct MemoryConfig {
    /// Embedder backend: `auto` (default), `local`, `ollama`, `openai_compat`, or `off`.
    pub embedder: String,
    /// Model name sent to Ollama (Ollama model names differ from Hugging Face ids).
    pub ollama_model: String,
    /// Ollama server base URL. Defaults to loopback `http://127.0.0.1:11434`.
    pub ollama_url: String,
    /// OpenAI-compatible `/v1/embeddings` base URL (or full endpoint URL).
    pub openai_compat_url: Option<String>,
    /// Optional model name for `openai_compat`; defaults to top-level `embed_model`.
    pub openai_compat_model: Option<String>,
}

impl Default for MemoryConfig {
    fn default() -> Self {
        Self {
            embedder: "auto".into(),
            ollama_model: "nomic-embed-text".into(),
            ollama_url: "http://127.0.0.1:11434".into(),
            openai_compat_url: None,
            openai_compat_model: None,
        }
    }
}

/// Valid `[memory].embedder` values.
pub const MEMORY_EMBEDDER_MODES: &[&str] = &["auto", "local", "ollama", "openai_compat", "off"];

/// Valid `[kg.extract].backend` values (`docs/knowledge-graph.md`, K7).
pub const KG_EXTRACT_BACKENDS: &[&str] = &["off", "openai_compat"];

/// Default hub confidence threshold for model-extracted `auto_accept` predicates.
pub const DEFAULT_KG_ACCEPT_THRESHOLD: f64 = 0.85;

/// Default per-organization hourly episode budget for model extraction.
pub const DEFAULT_KG_MAX_EPISODES_PER_HOUR: u32 = 200;

/// Default Tier-3 entity resolution review threshold (`same_as` in `state = 'proposed'`).
pub const DEFAULT_KG_MERGE_REVIEW: f64 = 0.80;

/// Default entity resolution automatic-merge threshold (tiers 1-2 by default).
pub const DEFAULT_KG_MERGE_AUTO: f64 = 0.97;

/// Model-assisted knowledge-graph extraction settings (`[kg.extract]` table,
/// `docs/knowledge-graph.md`, K7, task #3149).
///
/// Off by default (`backend = "off"`). Enabling requires BOTH hub
/// configuration here AND per-organization opt-in (`orgs.kg_model_extraction = 1`).
/// API keys come exclusively from `UA_KG_EXTRACT_API_KEY` (never `config.toml`).
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct KgExtractConfig {
    /// Extraction backend: `off` (default) or `openai_compat`.
    pub backend: String,
    /// OpenAI-compatible `/v1` base URL (or full `/chat/completions` URL).
    pub openai_compat_url: Option<String>,
    /// Model name sent to the OpenAI-compatible chat-completions endpoint.
    pub openai_compat_model: Option<String>,
    /// Hub default confidence threshold for predicates with `auto_accept = true`
    /// (default `0.85`). Organizations may raise this via `kg_accept_threshold`
    /// but never lower it below the hub default.
    pub accept_threshold: f64,
    /// Maximum episodes per organization per rolling hour eligible for model
    /// extraction (default `200`; `0` disables model extraction calls).
    pub max_episodes_per_hour: u32,
}

impl Default for KgExtractConfig {
    fn default() -> Self {
        Self {
            backend: "off".into(),
            openai_compat_url: None,
            openai_compat_model: None,
            accept_threshold: DEFAULT_KG_ACCEPT_THRESHOLD,
            max_episodes_per_hour: DEFAULT_KG_MAX_EPISODES_PER_HOUR,
        }
    }
}

impl KgExtractConfig {
    pub fn check(&self) -> anyhow::Result<()> {
        let backend = self.backend.as_str();
        if !KG_EXTRACT_BACKENDS.contains(&backend) {
            anyhow::bail!(
                "kg.extract.backend = {:?}: must be one of {}",
                backend,
                KG_EXTRACT_BACKENDS.join(", ")
            );
        }
        if !self.accept_threshold.is_finite() || !(0.0..=1.0).contains(&self.accept_threshold) {
            anyhow::bail!(
                "kg.extract.accept_threshold = {:?}: must be a finite number between 0.0 and 1.0",
                self.accept_threshold
            );
        }
        Ok(())
    }

    /// True when the hub operator configured `openai_compat` with both a
    /// non-empty URL and non-empty model name.
    pub fn is_endpoint_configured(&self) -> bool {
        self.backend == "openai_compat"
            && self.openai_compat_url.as_deref().is_some_and(|s| !s.trim().is_empty())
            && self.openai_compat_model.as_deref().is_some_and(|s| !s.trim().is_empty())
    }
}

/// Entity resolution Tier 3/4 scoring thresholds (`[kg.resolution]` table).
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct KgResolutionConfig {
    /// Minimum deterministic score to emit a `state = 'proposed'` `same_as`
    /// edge for the review queue (default `0.80`).
    pub merge_review: f64,
    /// Automatic-merge threshold (default `0.97`, tiers 1-2 unless lowered).
    pub merge_auto: f64,
}

impl Default for KgResolutionConfig {
    fn default() -> Self {
        Self { merge_review: DEFAULT_KG_MERGE_REVIEW, merge_auto: DEFAULT_KG_MERGE_AUTO }
    }
}

impl KgResolutionConfig {
    pub fn check(&self) -> anyhow::Result<()> {
        if !self.merge_review.is_finite() || !(0.0..=1.0).contains(&self.merge_review) {
            anyhow::bail!(
                "kg.resolution.merge_review = {:?}: must be a finite number between 0.0 and 1.0",
                self.merge_review
            );
        }
        if !self.merge_auto.is_finite() || !(0.0..=1.0).contains(&self.merge_auto) {
            anyhow::bail!(
                "kg.resolution.merge_auto = {:?}: must be a finite number between 0.0 and 1.0",
                self.merge_auto
            );
        }
        if self.merge_review > self.merge_auto {
            anyhow::bail!(
                "kg.resolution.merge_review ({}) must not exceed kg.resolution.merge_auto ({})",
                self.merge_review,
                self.merge_auto
            );
        }
        Ok(())
    }
}

/// Knowledge-graph configuration (`[kg]` table in `config.toml`).
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct KgConfig {
    pub extract: KgExtractConfig,
    pub resolution: KgResolutionConfig,
}

impl KgConfig {
    pub fn check(&self) -> anyhow::Result<()> {
        self.extract.check()?;
        self.resolution.check()?;
        Ok(())
    }
}

/// Default minimum removed items before the sync fail-safe share threshold trips.
pub const DEFAULT_SYNC_GUARD_MIN_REMOVED: usize = 10;
/// Default maximum removed share of current live items before refusing replacement.
pub const DEFAULT_SYNC_GUARD_MAX_SHARE: f64 = 0.75;

/// Fail-safe thresholds for bulk source-replacement operations (`[sync_guard]`
/// table, task #3119).
///
/// A replacement that would remove strictly more than `min_removed` items AND
/// strictly more than `max_share` of the source's current live items is
/// refused with no mutation unless an explicit `force` override is passed.
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct SyncGuardConfig {
    /// Minimum removed items before the share check can refuse (default `10`).
    pub min_removed: usize,
    /// Maximum allowed removed share of current live items in `[0.0, 1.0]` (default `0.75`).
    pub max_share: f64,
}

impl Default for SyncGuardConfig {
    fn default() -> Self {
        Self { min_removed: DEFAULT_SYNC_GUARD_MIN_REMOVED, max_share: DEFAULT_SYNC_GUARD_MAX_SHARE }
    }
}

impl SyncGuardConfig {
    /// Validate that `max_share` is a finite fraction in `[0.0, 1.0]`.
    pub fn check(&self) -> anyhow::Result<()> {
        if !self.max_share.is_finite() || !(0.0..=1.0).contains(&self.max_share) {
            anyhow::bail!(
                "sync_guard.max_share = {:?}: must be a finite number between 0.0 and 1.0",
                self.max_share
            );
        }
        Ok(())
    }
}

/// Code index settings (`[code_index]` table, `docs/code-intelligence.md`).
#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct CodeIndexConfig {
    /// Seconds between background refreshes of the checkouts already indexed
    /// (default `0`: off; a smaller value than 10 counts as 10).
    pub refresh_secs: u64,
}

/// One Slack user the Slack routes accept, and the hub identity it acts as.
/// Slack's `user_name` and display names are never used for identity: only
/// this exact (`team_id`, `user_id`) pair.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SlackIdentity {
    /// Slack workspace id, e.g. `T0000000000`.
    pub team_id: String,
    /// Slack user id in that workspace, e.g. `U0000000000`.
    pub user_id: String,
    /// Hub identity label. Must be a `human_identities` entry: a person
    /// typing in Slack never acts under an agent label.
    pub identity: String,
    /// Whether this Slack user may resolve approvals with `/approve`. Off by
    /// default, so turning Slack on does not widen who can approve. When on,
    /// `approval_resolve`'s own rules still apply (a human other than the
    /// requester, and a profile that allows it).
    #[serde(default)]
    pub can_approve: bool,
}

/// A Slack id: a prefix letter from `prefixes`, then 2 to 31 uppercase
/// letters or digits.
fn slack_id_ok(id: &str, prefixes: &[u8]) -> bool {
    let b = id.as_bytes();
    (3..=32).contains(&b.len())
        && prefixes.contains(&b[0])
        && b.iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

/// A cargo config file above a workspace root that the operator reviewed
/// and lets `run_cmd`'s cargo read, as long as its content is unchanged.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TrustedCargoConfig {
    /// The file, e.g. `~/.cargo/config.toml`.
    pub path: PathBuf,
    /// Hex SHA-256 of the file's bytes.
    pub sha256: String,
}

/// One agent harness: a CLI coding agent dispatch runs as a child process.
///
/// The program runs without a shell. Each `argv` element may carry the
/// placeholders `{run_id}`, `{task_id}`, `{agent}`, `{fence}`, `{worktree}`
/// and `{prompt}`, substituted literally. The child environment starts empty:
/// only the process plumbing (`PATH`, `HOME`, locale, ...), the names in
/// `env_allowlist` and the dispatch binding (`UA_DISPATCH_*`) are passed, and
/// hub secrets such as `UA_AGENT_TOKENS` never are.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct HarnessConfig {
    /// Program and arguments, e.g. `["agent-cli", "--print", "{prompt}"]`.
    pub argv: Vec<String>,
    /// Extra parent environment names the child may inherit.
    pub env_allowlist: Vec<String>,
    /// Wall-clock limit in seconds; the whole process group is killed after it.
    pub timeout_s: u64,
    /// Bytes of combined output kept in the run log; the rest is discarded.
    pub output_cap_bytes: u64,
    /// Working directory when the task records no worktree.
    pub workdir: Option<PathBuf>,
    /// Give the child a session credential (`uas_…`) the hub mints for this
    /// run as `UA_AGENT_BEARER_TOKEN`. It runs as the dispatched agent under
    /// the `acp-session` tool ceiling, confined to the run's task, and may
    /// report its own run's outcome (`dispatch_report_self`, that run and
    /// fence only). It stops working when the run ends, is cancelled or resumed, or its wall-clock
    /// limit passes. Needs `session_credentials_enabled`; without it the run
    /// launches with no credential. The agent's own bearer is never passed.
    /// Off by default. (The name is kept for configuration compatibility.)
    pub pass_agent_token: bool,
    /// Fixed, non-secret environment values for the child, e.g. `{
    /// PI_SKIP_VERSION_CHECK = "1" }`. Values take the argv placeholders. A
    /// name in the hub's `UA_` namespace, a hub secret or a binding name is
    /// never set. A credential-looking name or value is refused at load:
    /// secrets belong in `env_allowlist`, passed from the hub's environment.
    /// The approval binds each value's SHA-256, never the value.
    pub env: BTreeMap<String, String>,
    /// Names never passed to the child, even when inherited or listed in
    /// `env_allowlist` or `env`: e.g. metered provider keys a subscription
    /// CLI must not fall back to.
    pub env_denylist: Vec<String>,
    /// Absolute directories put in front of the child's `PATH`, e.g.
    /// `~/.local/bin`. A relative or empty entry, or one containing `:`, is
    /// refused at load.
    pub path_prepend: Vec<PathBuf>,
    /// Text written to the child's standard input, then closed. Takes the
    /// argv placeholders plus `{prompt_json}` (the prompt as a JSON string).
    /// Unset, standard input is empty.
    pub stdin: Option<String>,
    /// The provider account (`provider_account_register`) this harness bills.
    /// `dispatch_task` refuses the harness while the account is disabled or
    /// rate-limited, and records the account on the run.
    pub provider_account: Option<String>,
    /// When this harness's account is disabled or rate-limited, run the
    /// first other harness (by name) whose account has the same provider and
    /// billing type and is available, instead of refusing. Off by default.
    pub provider_fallback: bool,
    /// Let `provider_fallback` also pick an account of another billing type
    /// (e.g. a metered `api` account for a `subscription` one). Off by
    /// default.
    pub provider_fallback_cross_billing: bool,
    /// Case-insensitive phrases that, on a line of the child's standard
    /// error, mark a failed run as hitting its provider's usage limit
    /// (`provider_quota_exhausted`), which rate-limits the harness's account.
    /// Standard output (the model's own text) is never matched. Empty, no
    /// run of this harness is ever classified as a quota failure.
    pub quota_patterns: Vec<String>,
    /// Also match `quota_patterns` against the error text of structured JSON
    /// error events on standard output (Pi's `--mode json`): a line that is a
    /// JSON object with `type = "error"`, or whose `message.stopReason` is
    /// `"error"`. Only the event's error fields are read.
    pub quota_json_errors: bool,
}

impl Default for HarnessConfig {
    fn default() -> Self {
        Self {
            argv: Vec::new(),
            env_allowlist: Vec::new(),
            timeout_s: 3600,
            output_cap_bytes: 1024 * 1024,
            workdir: None,
            pass_agent_token: false,
            env: BTreeMap::new(),
            env_denylist: Vec::new(),
            path_prepend: Vec::new(),
            stdin: None,
            provider_account: None,
            provider_fallback: false,
            provider_fallback_cross_billing: false,
            quota_patterns: Vec::new(),
            quota_json_errors: false,
        }
    }
}

/// Whether an environment name reads like a credential.
pub fn env_name_looks_secret(name: &str) -> bool {
    let up = name.to_ascii_uppercase();
    [
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "APIKEY",
        "API_KEY",
        "API-KEY",
        "PRIVATE_KEY",
        "BEARER",
        "CREDENTIAL",
    ]
    .iter()
    .any(|m| up.contains(m))
        || up.split('_').any(|part| part == "KEY" || part == "KEYS")
}

/// Credential shapes, as the security audit's secret rules know them.
static CREDENTIAL_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(concat!(
        r"sk-ant-[A-Za-z0-9_\-]{20,}",
        r"|\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}",
        r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
        r"|\bgh[pousr]_[A-Za-z0-9]{20,}",
        r"|\bgithub_pat_[A-Za-z0-9_]{20,}",
        r"|\bxox[baprs]-[A-Za-z0-9\-]{10,}",
        r"|\bxapp-[0-9A-Za-z-]{10,}",
        r"|\bAIza[0-9A-Za-z_\-]{35}",
        r"|\b[sr]k_(?:live|test)_[A-Za-z0-9]{10,}",
        r"|\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
        r"|\buas_[A-Za-z0-9_-]{20,}",
        r"|(?i:\b(?:bearer|basic)\s+[A-Za-z0-9+/._~=-]{12,})",
        r"|(?i:[a-z][a-z0-9+.-]{0,31}://[^\s/:@]+:[^\s/@]+@)",
        r"|(?i:\b(?:api[_-]?key|secret|token|passwd|password|credential)\s*[:=])",
        r"|-----BEGIN [A-Z ]*PRIVATE KEY-----",
        r"|PuTTY-User-Key-File-\d+:",
    ))
    .expect("credential pattern")
});

/// Whether a value reads like a credential (a provider key, a token, a
/// password assignment, a URL with a password, a private key).
pub fn value_looks_secret(value: &str) -> bool {
    CREDENTIAL_RE.is_match(value)
}

/// The most `quota_patterns` one harness may list.
pub const MAX_QUOTA_PATTERNS: usize = 32;
const QUOTA_PATTERN_CHARS: std::ops::RangeInclusive<usize> = 3..=200;

impl HarnessConfig {
    /// Refuse a harness whose `env` carries a credential, whose
    /// `path_prepend` holds a relative, empty or `:`-containing entry, or
    /// whose `quota_patterns` are too many, too short or too long.
    pub fn check(&self, name: &str) -> anyhow::Result<()> {
        for (k, v) in &self.env {
            if env_name_looks_secret(k) || value_looks_secret(v) {
                anyhow::bail!(
                    "harnesses.{name}.env.{k}: looks like a credential; fixed env values are shown to approvers \
                     as hashes but stored in config, so list the name in env_allowlist and pass it from the hub's \
                     environment"
                );
            }
        }
        for p in &self.path_prepend {
            let text = p.to_string_lossy();
            if text.trim().is_empty() || text.contains(':') || !p.is_absolute() {
                anyhow::bail!(
                    "harnesses.{name}.path_prepend: {text:?} must be an absolute directory without ':' \
                     (a relative entry would resolve inside the run's worktree)"
                );
            }
        }
        if self.quota_patterns.len() > MAX_QUOTA_PATTERNS {
            anyhow::bail!("harnesses.{name}.quota_patterns: at most {MAX_QUOTA_PATTERNS} patterns");
        }
        if let Some(p) =
            self.quota_patterns.iter().find(|p| !QUOTA_PATTERN_CHARS.contains(&p.trim().chars().count()))
        {
            anyhow::bail!("harnesses.{name}.quota_patterns: {p:?} must be 3-200 characters");
        }
        Ok(())
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            home: default_home(),
            db_path: None,
            workspace: None,
            org_workspaces: BTreeMap::new(),
            deliverable_release_root: None,
            read_roots: Vec::new(),
            vault_path: None,
            vault_write_dirs: DEFAULT_VAULT_WRITE_DIRS.iter().map(|s| s.to_string()).collect(),
            vault_inbox_dir: "Inbox".into(),
            vault_require_revision: false,
            promote_min_confidence: 0.7,
            obsidian_api_url: None,
            obsidian_api_key: None,
            bind: SocketAddr::from(([127, 0, 0, 1], 8765)),
            bind_all_loopback: true,
            sockets: Sockets::default(),
            enforce_auth: true,
            allowed_hosts: vec!["localhost".into(), "127.0.0.1".into(), "::1".into()],
            trusted_proxies: Vec::new(),
            agent_tokens: None,
            human_identities: Vec::new(),
            lifecycle_operators: None,
            agent_roster: Vec::new(),
            node_max_per_agent: 8,
            node_queue_wait_s: 3600,
            node_wait_sweep_s: 60,
            session_credentials_enabled: false,
            node_require_acceptance: false,
            harness_config_root_hint: None,
            harness_config_diff_timeout_ms: None,
            graph_canvas_max_boards_per_agent: 50,
            graph_canvas_max_boards: 1000,
            graph_canvas_history_max: 20,
            graph_canvas_history_max_bytes: 10_000_000,
            graph_max_nodes_per_org: 500_000,
            graph_max_edges_per_org: 2_000_000,
            graph_max_live_edges_per_node: 5_000,
            kg_ingest_max_episodes_per_hour: 200,
            kg_ingest_interval_s: 0,
            kg_communities_interval_s: 0,
            evidence_append_max_per_hour: 120,
            evidence_append_max_bytes_per_hour: 2 * 1024 * 1024,
            shell_allowlist: Vec::new(),
            trusted_cargo_configs: Vec::new(),
            approval_tools: Vec::new(),
            approval_pass_ttl_hours: 24.0,
            approval_reusable_passes_enabled: false,
            approval_owner_dispatch_self_approve_enabled: false,
            plan_start_approval_enabled: false,
            approval_reusable_pass_max_hours: 8.0,
            approval_reusable_pass_default_max_uses: 10,
            policy_file: None,
            organization_limits_file: None,
            require_captured_policy: false,
            revoked_agents: Vec::new(),
            agent_scopes: BTreeMap::new(),
            profiles: BTreeMap::new(),
            profile_definitions: BTreeMap::new(),
            agent_workspaces: BTreeMap::new(),
            embed_model: "BAAI/bge-small-en-v1.5".into(),
            memory: MemoryConfig::default(),
            kg: KgConfig::default(),
            sync_guard: SyncGuardConfig::default(),
            code_index: CodeIndexConfig::default(),
            telemetry: TelemetryConfig::default(),
            embed_api_key_value: None,
            kg_extract_api_key_value: None,
            edition: "full".into(),
            public_url: None,
            approval_notify: false,
            oauth_enabled: false,
            oauth_dcr_enabled: true,
            oauth_dcr_unused_ttl_hours: 24.0,
            oauth_dcr_rate_per_hour: 20,
            oauth_cimd_enabled: false,
            oauth_cimd_allow: Vec::new(),
            oauth_identities: vec!["remote-agent".into()],
            oauth_profile: "public".into(),
            oauth_access_ttl_secs: 3600,
            oauth_refresh_ttl_days: 30,
            oauth_client_credentials: None,
            ui_cookie_secure: true,
            ui_session_ttl_hours: 12,
            login_link_ttl_secs: 600,
            webauthn_rp_id: None,
            search_provider: "auto".into(),
            brave_api_key: None,
            tavily_api_key: None,
            search_cache_ttl_min: 60.0,
            dash_docsets: Vec::new(),
            fetch_allow_loopback: false,
            search_endpoint: None,
            python_lint_path_prepend: None,
            python_lint_timeout: None,
            notify_webhook_url: None,
            notify_webhook_header: "Authorization".into(),
            notify_webhook_secret: None,
            notify_max_attempts: 3,
            ledger_anchor_url: None,
            ledger_anchor_header: "Authorization".into(),
            ledger_anchor_secret: None,
            ledger_anchor_interval_s: 300,
            ledger_anchor_max_stale_s: 900,
            ledger_anchor_max_attempts: 3,
            slack_signing_secret: None,
            slack_enabled: false,
            slack_identities: Vec::new(),
            slack_socket_mode: false,
            slack_app_token_value: None,
            slack_socket_test_api: None,
            harnesses: BTreeMap::new(),
            dispatch_lease_seconds: 300,
            dispatch_reaper_interval_s: None,
            dispatch_log_retention_days: 30,
            tool_output_retention_hours: 24,
            tool_result_cap_bytes: 256 * 1024,
            retention: RetentionConfig::default(),
            workflow_dir: None,
            routines_enabled: false,
            autonomy_max_time_s: 3600.0,
            autonomy_max_tokens: 100_000,
            autonomy_max_retries: 3,
            autonomy_max_cost_cents: 1000.0,
            cycle_validation_command: Vec::new(),
            cycle_validation_env: Vec::new(),
            github_api_url: DEFAULT_GITHUB_API_URL.into(),
            github_token_env: None,
            github_webhook_secret_env: None,
            github_poll_interval_s: 0,
            github_ci_apps: vec!["github-actions".into()],
            github_check_workflows: BTreeMap::new(),
            github_require_default_branch_workflow: false,
            github_ci_latest_attempt_only: false,
            github_webhook_max_age_hours: 24,
            github_webhook_max_in_flight: 16,
            github_webhook_read_timeout_ms: 10_000,
            github_webhook_busy_wait_ms: 2_000,
            github_merge_branches: BTreeMap::new(),
            github_web_host: None,
            source_host: None,
            github_token_value: None,
            github_webhook_secret_value: None,
            managed_secret_key: None,
            mcp_servers: BTreeMap::new(),
            mcp_review_ttl_days: 90,
            mcp_session_idle_timeout_s: DEFAULT_MCP_SESSION_IDLE_TIMEOUT_S,
            mcp_session_resume_ttl_s: DEFAULT_MCP_SESSION_RESUME_TTL_S,
            mcp_protocol_2026_enabled: true,
            mcp_stateless_handles_enabled: false,
            mcp_mrtr_approvals_enabled: false,
            mcp_tasks_extension_enabled: false,
            relay_github_repos: Vec::new(),
            relay_github_secret: None,
            relay_github_api_url: "https://api.github.com".into(),
            relay_internal_hosts: Vec::new(),
            relay_denylist: Vec::new(),
            relay_max_chars: 10_000,
            relay_mention_allowlist: Vec::new(),
            relay_redirector_hosts: DEFAULT_REDIRECTOR_HOSTS.iter().map(|h| h.to_string()).collect(),
            relay_checks_per_hour: 60,
            clock: crate::time::Clock::System,
        }
    }
}

/// Link shorteners and redirectors the relay refuses by default.
pub const DEFAULT_REDIRECTOR_HOSTS: [&str; 16] = [
    "bit.ly",
    "buff.ly",
    "cutt.ly",
    "goo.gl",
    "is.gd",
    "lnkd.in",
    "ow.ly",
    "rb.gy",
    "rebrand.ly",
    "shorturl.at",
    "t.co",
    "t.ly",
    "tiny.cc",
    "tinyurl.com",
    "v.gd",
    "href.li",
];

fn default_home() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(".")).join(".ua-rust")
}

/// The default workspace root for the data directory `home`: the sibling
/// `<parent>/<name>-workspace` (`~/.ua-rust` gives `~/.ua-rust-workspace`,
/// `/var/lib/ua-rust` gives `/var/lib/ua-rust-workspace`).
///
/// The workspace is where agents write and run commands, so it is never
/// placed inside `home`, next to the database, the config and the keys.
/// `home` is normalized lexically first (`.` dropped, `..` applied); a
/// relative `home` with no final name (`.`) is made absolute against the
/// current directory. A filesystem root has no sibling: it gets
/// `<root>/ua-workspace`, which is inside `home`, and `ua doctor` fails
/// that layout until `workspace` is set.
pub fn default_workspace(home: &Path) -> PathBuf {
    fn normalize(p: &Path) -> PathBuf {
        let mut out = PathBuf::new();
        for c in p.components() {
            match c {
                // `..` cancels a name; above a root it stays at the root;
                // a leading `..` of a relative path is kept.
                std::path::Component::ParentDir => match out.components().next_back() {
                    Some(std::path::Component::Normal(_)) => {
                        out.pop();
                    }
                    Some(std::path::Component::RootDir | std::path::Component::Prefix(_)) => {}
                    _ => out.push(".."),
                },
                std::path::Component::CurDir => {}
                other => out.push(other.as_os_str()),
            }
        }
        out
    }
    let mut norm = normalize(home);
    if norm.file_name().is_none()
        && norm.is_relative()
        && let Ok(abs) = std::path::absolute(home)
    {
        norm = normalize(&abs);
    }
    match (norm.parent(), norm.file_name()) {
        (Some(parent), Some(name)) => {
            let mut sibling = name.to_os_string();
            sibling.push("-workspace");
            parent.join(sibling)
        }
        _ => norm.join("ua-workspace"),
    }
}

fn expand_tilde(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    p.to_path_buf()
}

fn toml_string(s: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Render the starter `config.toml` written by `ua init`.
///
/// The initial hub owner is added to `human_identities` and assigned the
/// `coordinator` profile so authenticated Control Center browser sessions
/// (which enforce profiles) can use Start, Assign, Message, Accept, and
/// Send back without widening the narrower `operator` allow-list profile.
pub fn render_init_toml(
    home: &Path,
    workspace: &Path,
    operator: &str,
    agent: Option<&str>,
    policy_path: Option<&Path>,
) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    out.push_str("# Generated by `ua init`.\n");
    out.push_str("# UA_* environment variables override settings in this file.\n\n");
    let _ = writeln!(out, "home = {}", toml_string(&home.display().to_string()));
    let _ = writeln!(out, "workspace = {}", toml_string(&workspace.display().to_string()));
    if let Some(p) = policy_path {
        let _ = writeln!(out, "policy_file = {}", toml_string(&p.display().to_string()));
    }
    out.push_str("read_roots = []\n\n");
    out.push_str("bind = \"127.0.0.1:8765\"\n");
    out.push_str("enforce_auth = true\n");
    out.push_str("allowed_hosts = [\"localhost\", \"127.0.0.1\", \"::1\"]\n\n");
    let _ = writeln!(out, "human_identities = [{}]", toml_string(operator));
    out.push_str("approval_tools = [\"git_merge_task\"]\n");
    out.push_str("routines_enabled = false\n\n");
    out.push_str("[profiles]\n");
    let _ = writeln!(out, "{} = \"coordinator\"", toml_string(operator));
    if let Some(a) = agent.filter(|a| *a != operator) {
        let _ = writeln!(out, "{} = \"developer\"", toml_string(a));
    }
    out
}

/// Operator-owned settings for OTLP/HTTP trace export.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TelemetryConfig {
    pub enabled: bool,
    pub otlp_endpoint: Option<String>,
    pub service_name: String,
    pub export_timeout_ms: u64,
    pub sample_ratio: f64,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            otlp_endpoint: None,
            service_name: "ua-rust".into(),
            export_timeout_ms: 5000,
            sample_ratio: 1.0,
        }
    }
}

fn telemetry_env(keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| std::env::var(key).ok())
}

fn append_trace_path(raw: &str, generic: bool) -> String {
    let Ok(mut url) = url::Url::parse(raw) else { return raw.into() };
    let path = url.path().trim_end_matches('/');
    if (generic && !path.ends_with("/v1/traces")) || path.is_empty() {
        url.set_path(&format!("{path}/v1/traces"));
        url.into()
    } else {
        raw.into()
    }
}

impl TelemetryConfig {
    /// Resolve and validate the endpoint without networking or exposing URL contents.
    pub fn endpoint(&self) -> anyhow::Result<url::Url> {
        anyhow::ensure!(
            (100..=10_000).contains(&self.export_timeout_ms),
            "telemetry export timeout must be 100–10000 ms"
        );
        anyhow::ensure!((0.0..=1.0).contains(&self.sample_ratio), "telemetry sample ratio must be 0–1");
        let raw =
            self.otlp_endpoint.as_deref().ok_or_else(|| anyhow::anyhow!("telemetry endpoint is unset"))?;
        let url = url::Url::parse(raw).map_err(|_| anyhow::anyhow!("invalid telemetry endpoint"))?;
        anyhow::ensure!(
            matches!(url.scheme(), "http" | "https")
                && url.has_host()
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none(),
            "telemetry endpoint requires HTTP or HTTPS without userinfo or a fragment"
        );
        Ok(url)
    }

    /// Read environment-only collector credentials. Never include the source string in errors.
    pub fn headers(&self) -> anyhow::Result<Vec<(String, SecretString)>> {
        let Some(raw) = telemetry_env(&[
            "UA_TELEMETRY_OTLP_HEADERS",
            "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
            "OTEL_EXPORTER_OTLP_HEADERS",
        ]) else {
            return Ok(Vec::new());
        };
        if raw.trim().is_empty() {
            return Ok(Vec::new());
        }
        raw.split(',')
            .map(|entry| {
                let invalid = || anyhow::anyhow!("invalid telemetry header");
                let (key, value) = entry.split_once('=').ok_or_else(invalid)?;
                let key =
                    percent_encoding::percent_decode_str(key.trim()).decode_utf8().map_err(|_| invalid())?;
                let value = percent_encoding::percent_decode_str(value.trim())
                    .decode_utf8()
                    .map_err(|_| invalid())?;
                let name = http::HeaderName::from_bytes(key.as_bytes()).map_err(|_| invalid())?;
                http::HeaderValue::from_str(&value).map_err(|_| invalid())?;
                Ok((name.to_string(), SecretString::from(value.into_owned())))
            })
            .collect()
    }
}

/// Return the scheme, host and port without userinfo, path, query or fragment.
pub fn redact_url_origin(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(url) => {
            let origin = url.origin().ascii_serialization();
            if origin == "null" { format!("{}://<redacted>", url.scheme()) } else { origin }
        }
        Err(_) => "<invalid URL>".into(),
    }
}

impl Config {
    /// Load from defaults, the TOML file and the `UA_*` environment.
    pub fn load() -> anyhow::Result<Self> {
        Self::load_inner(None, true)
    }

    /// Load with an explicit config file (tests, `--config`).
    pub fn load_from(path: &Path) -> anyhow::Result<Self> {
        Self::load_inner(Some(path), true)
    }

    fn load_inner(explicit: Option<&Path>, with_env: bool) -> anyhow::Result<Self> {
        let mut cfg = Self::figment(explicit, with_env).extract::<Config>().map(Self::normalized)?;
        cfg.telemetry.otlp_endpoint =
            cfg.telemetry.otlp_endpoint.take().map(|raw| append_trace_path(&raw, false)).or_else(|| {
                if !with_env {
                    return None;
                }
                telemetry_env(&["OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"]).or_else(|| {
                    telemetry_env(&["OTEL_EXPORTER_OTLP_ENDPOINT"]).map(|raw| append_trace_path(&raw, true))
                })
            });
        cfg.check_profiles()?;
        cfg.check_memory()?;
        cfg.check_kg()?;
        cfg.check_sync_guard()?;
        cfg.check_slack_identities()?;
        cfg.check_trusted_proxies()?;
        cfg.check_org_workspaces()?;
        for (name, h) in &cfg.harnesses {
            h.check(name)?;
        }
        Ok(cfg)
    }

    /// Validate `[profile_definitions.<name>]` syntax/DAG/reservations and
    /// refuse `acp-session` or unknown profile names in `profiles` or
    /// `oauth_profile` (`docs/profiles.md` §2.3-2.4, task `#2743`).
    pub fn check_profiles(&self) -> anyhow::Result<()> {
        crate::ProfileCatalog::check_definitions_syntax(&self.profile_definitions)
            .map_err(|e| anyhow::anyhow!(e))?;
        let reserved = |name: &str| name.trim().parse::<crate::Profile>().is_ok_and(|p| !p.assignable());
        let known_assignable = |name: &str| {
            let trimmed = name.trim();
            trimmed.parse::<crate::Profile>().is_ok_and(|p| p.assignable())
                || self.profile_definitions.contains_key(trimmed)
        };
        if reserved(&self.oauth_profile) {
            anyhow::bail!(
                "oauth_profile = {:?}: that profile is reserved for session credentials and cannot be configured",
                self.oauth_profile
            );
        }
        if !known_assignable(&self.oauth_profile) {
            anyhow::bail!(
                "oauth_profile = {:?}: unknown profile (define it under [profile_definitions.<name>] or use a built-in profile)",
                self.oauth_profile
            );
        }
        if let Some((label, p)) = self.profiles.iter().find(|(_, p)| reserved(p)) {
            anyhow::bail!(
                "profiles.{label} = {p:?}: that profile is reserved for session credentials and cannot be configured"
            );
        }
        if let Some((label, p)) = self.profiles.iter().find(|(_, p)| !known_assignable(p)) {
            anyhow::bail!(
                "profiles.{label} = {p:?}: unknown profile (define it under [profile_definitions.<name>] or use a built-in profile)"
            );
        }
        Ok(())
    }

    /// Refuse a `slack_identities` table the Slack routes could not use
    /// safely: a malformed team or user id, an empty identity, a (`team_id`,
    /// `user_id`) pair listed twice, or an identity that is not in
    /// `human_identities` (a person typing in Slack never acts as an agent).
    pub fn check_slack_identities(&self) -> anyhow::Result<()> {
        let mut seen = std::collections::BTreeSet::new();
        for (i, m) in self.slack_identities.iter().enumerate() {
            if !slack_id_ok(&m.team_id, b"T") {
                anyhow::bail!("slack_identities[{i}].team_id {:?} is not a Slack team id (T...)", m.team_id);
            }
            if !slack_id_ok(&m.user_id, b"UW") {
                anyhow::bail!(
                    "slack_identities[{i}].user_id {:?} is not a Slack user id (U... or W...)",
                    m.user_id
                );
            }
            let label = m.identity.trim();
            if label.is_empty() || label != m.identity {
                anyhow::bail!("slack_identities[{i}].identity must be a label without surrounding spaces");
            }
            if !seen.insert((m.team_id.as_str(), m.user_id.as_str())) {
                anyhow::bail!(
                    "slack_identities: team_id {:?} user_id {:?} is listed twice",
                    m.team_id,
                    m.user_id
                );
            }
            // Configuration consistency, not authority: whether the mapped
            // person acts as a human is decided per delivery from the user
            // rows (`ua_org::people::hub_owner_label`, slice M2b).
            if !self.human_identities.iter().any(|h| h == label) {
                anyhow::bail!(
                    "slack_identities[{i}].identity {label:?} is not in human_identities: a Slack user can be \
                     mapped only to a human identity, never to an agent label"
                );
            }
        }
        Ok(())
    }

    /// The `slack_identities` entry for a Slack (`team_id`, `user_id`) pair.
    /// Exact, case-sensitive match. A pair listed more than once, or mapped
    /// to an identity that is not (or no longer) a human, maps to nobody
    /// (fail closed).
    pub fn slack_identity(&self, team_id: &str, user_id: &str) -> Option<&SlackIdentity> {
        let mut hits = self.slack_identities.iter().filter(|m| m.team_id == team_id && m.user_id == user_id);
        let first = hits.next()?;
        (hits.next().is_none() && self.human_identities.iter().any(|h| h == &first.identity)).then_some(first)
    }

    /// Refuse a `trusted_proxies` entry that is not an IP address or a CIDR
    /// network.
    pub fn check_trusted_proxies(&self) -> anyhow::Result<()> {
        for (i, entry) in self.trusted_proxies.iter().enumerate() {
            if let Err(why) = parse_ip_net(entry) {
                anyhow::bail!("trusted_proxies[{i}] = {entry:?}: {why}");
            }
        }
        Ok(())
    }

    /// The `trusted_proxies` networks as `(address, prefix length)`. An entry
    /// that does not parse is left out (it trusts nothing); `Config::load`
    /// refuses one.
    pub fn trusted_proxy_nets(&self) -> Vec<(IpAddr, u8)> {
        self.trusted_proxies.iter().filter_map(|e| parse_ip_net(e).ok()).collect()
    }

    /// Validate `[memory]` settings.
    pub fn check_memory(&self) -> anyhow::Result<()> {
        let mode = self.memory.embedder.as_str();
        if !MEMORY_EMBEDDER_MODES.contains(&mode) {
            anyhow::bail!(
                "memory.embedder = {:?}: must be one of {}",
                mode,
                MEMORY_EMBEDDER_MODES.join(", ")
            );
        }
        Ok(())
    }

    /// Validate `[sync_guard]` settings.
    pub fn check_sync_guard(&self) -> anyhow::Result<()> {
        self.sync_guard.check()
    }

    /// Validate `[kg]` (`[kg.extract]` and `[kg.resolution]`) settings.
    pub fn check_kg(&self) -> anyhow::Result<()> {
        self.kg.check()
    }

    /// Hub-side paths that no non-default organization's workspace root may
    /// equal, contain, or sit inside (`docs/org-workspaces.md`, task #3101):
    /// `workspace_root`, `read_roots`, `agent_workspaces`, `home`, `vault_path`,
    /// `deliverable_release_root`, and `db_path` (plus its parent directory)
    /// when `db_path` is set outside `home`.
    pub fn hub_side_paths(&self) -> Vec<(String, PathBuf)> {
        let mut out = vec![
            ("workspace_root".to_string(), expand_tilde(&self.workspace_root())),
            ("home".to_string(), expand_tilde(&self.home)),
        ];
        for (i, r) in self.read_roots.iter().enumerate() {
            out.push((format!("read_roots[{i}]"), expand_tilde(r)));
        }
        for (agent, raw) in &self.agent_workspaces {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("deny") {
                out.push((format!("agent_workspaces[{agent:?}]"), expand_tilde(Path::new(trimmed))));
            }
        }
        if let Some(v) = &self.vault_path {
            out.push(("vault_path".to_string(), expand_tilde(v)));
        }
        if let Some(r) = &self.deliverable_release_root {
            out.push(("deliverable_release_root".to_string(), expand_tilde(r)));
        }
        if let Some(db) = &self.db_path {
            let db_exp = expand_tilde(db);
            let home_norm = normalize_lexical(&expand_tilde(&self.home));
            let db_norm = normalize_lexical(&db_exp);
            if !paths_overlap(&db_norm, &home_norm) {
                out.push(("db_path".to_string(), db_exp.clone()));
                if let Some(parent) = db_exp.parent()
                    && !parent.as_os_str().is_empty()
                {
                    out.push(("db_path directory".to_string(), parent.to_path_buf()));
                }
            }
        }
        out
    }

    /// Validate `[org_workspaces]` lexically at hub start
    /// (`docs/org-workspaces.md`, task #3101): every entry must be keyed to a
    /// non-default organization, be an absolute path after `~/` expansion, be
    /// mutually disjoint from every other organization's root, and not overlap
    /// any hub-side path ([`Config::hub_side_paths`]).
    pub fn check_org_workspaces(&self) -> anyhow::Result<()> {
        let mut entries: Vec<(&str, PathBuf)> = Vec::with_capacity(self.org_workspaces.len());
        for (org, raw) in &self.org_workspaces {
            let key = org.trim();
            if key.is_empty() {
                anyhow::bail!("org_workspaces contains an empty organization key");
            }
            if key == crate::DEFAULT_ORG {
                anyhow::bail!(
                    "org_workspaces[{key:?}]: the default organization uses `workspace`, not `[org_workspaces]`"
                );
            }
            let expanded = expand_tilde(raw);
            if !expanded.is_absolute() {
                anyhow::bail!("org_workspaces[{key:?}] = {:?}: workspace root must be an absolute path", raw);
            }
            entries.push((key, normalize_lexical(&expanded)));
        }

        for i in 0..entries.len() {
            for j in (i + 1)..entries.len() {
                let (org_a, path_a) = &entries[i];
                let (org_b, path_b) = &entries[j];
                if paths_overlap(path_a, path_b) {
                    anyhow::bail!(
                        "org_workspaces[{org_a:?}] ({}) overlaps org_workspaces[{org_b:?}] ({})",
                        path_a.display(),
                        path_b.display()
                    );
                }
            }
        }

        let hub_paths: Vec<(String, PathBuf)> =
            self.hub_side_paths().into_iter().map(|(label, p)| (label, normalize_lexical(&p))).collect();
        if !entries.is_empty() {
            for (label, hub_path) in &hub_paths {
                if !hub_path.is_absolute() {
                    anyhow::bail!(
                        "org_workspaces cannot be checked safely against relative hub path {label} ({}); \
                         configure an absolute path",
                        hub_path.display()
                    );
                }
            }
        }
        for (org, org_path) in &entries {
            for (label, hub_path) in &hub_paths {
                if paths_overlap(org_path, hub_path) {
                    anyhow::bail!(
                        "org_workspaces[{org:?}] ({}) overlaps hub path {label} ({})",
                        org_path.display(),
                        hub_path.display()
                    );
                }
            }
        }
        Ok(())
    }

    /// API key for `openai_compat` embeddings, from `UA_EMBED_API_KEY` only
    /// (never from `config.toml`), trimmed; `None` when unset or blank.
    pub fn embed_api_key(&self) -> Option<SecretString> {
        secret_from(&self.embed_api_key_value, Some("UA_EMBED_API_KEY"))
    }

    /// API key for `[kg.extract]` `openai_compat` model extraction, from
    /// `UA_KG_EXTRACT_API_KEY` only (never from `config.toml`, never a Google
    /// API-key path), trimmed; `None` when unset or blank.
    pub fn kg_extract_api_key(&self) -> Option<SecretString> {
        secret_from(&self.kg_extract_api_key_value, Some("UA_KG_EXTRACT_API_KEY"))
    }

    /// The Slack signing secret, trimmed; `None` when unset or blank.
    pub fn slack_signing_secret(&self) -> Option<SecretString> {
        secret_from(&self.slack_signing_secret, None)
    }

    /// The Slack app-level token for Socket Mode, from the environment
    /// variable `UA_SLACK_APP_TOKEN` only (never the config file), trimmed;
    /// `None` when unset or blank. Never logged.
    pub fn slack_app_token(&self) -> Option<SecretString> {
        secret_from(&self.slack_app_token_value, Some("UA_SLACK_APP_TOKEN"))
    }

    fn figment(explicit: Option<&Path>, with_env: bool) -> Figment {
        let mut defaults = Config::default();
        if with_env {
            if let Some(name) = telemetry_env(&["OTEL_SERVICE_NAME"]) {
                defaults.telemetry.service_name = name;
            }
            if let Some(timeout) =
                telemetry_env(&["OTEL_EXPORTER_OTLP_TRACES_TIMEOUT", "OTEL_EXPORTER_OTLP_TIMEOUT"])
            {
                // An invalid fallback is diagnosed only if export is enabled and uses it.
                defaults.telemetry.export_timeout_ms = timeout.parse().unwrap_or(0);
            }
        }
        let mut fig = Figment::from(Serialized::defaults(defaults));
        let file = explicit
            .map(Path::to_path_buf)
            .or_else(|| std::env::var_os("UA_CONFIG").map(PathBuf::from))
            .or_else(|| {
                let home = std::env::var_os("UA_HOME").map(PathBuf::from).unwrap_or_else(default_home);
                let p = expand_tilde(&home).join("config.toml");
                p.exists().then_some(p)
            });
        if let Some(f) = file {
            fig = fig.merge(Toml::file(f));
        }
        if with_env {
            // MCP servers and the Slack identity map come from TOML only: no
            // JSON-in-an-environment-variable form.
            fig = fig.merge(
                Env::prefixed("UA_")
                    .filter(|k| {
                        let lower = k.as_str().to_ascii_lowercase();
                        !lower.starts_with("telemetry_")
                            && !lower.starts_with("sync_guard_")
                            && !lower.starts_with("code_index_")
                    })
                    .ignore(&[
                        "code_index",
                        "config",
                        "mcp_servers",
                        "profile_definitions",
                        "slack_identities",
                        "embed_api_key",
                        "sync_guard",
                        "telemetry",
                        "telemetry_otlp_headers",
                    ]),
            );
            // `[sync_guard]` table overrides: map ONLY the two supported keys.
            fig = fig.merge(
                Env::prefixed("UA_SYNC_GUARD_")
                    .only(&["min_removed", "max_share"])
                    .map(|k| format!("sync_guard.{}", k.as_str().to_ascii_lowercase()).into()),
            );
            // `[code_index]` table override: its one key.
            fig = fig.merge(
                Env::prefixed("UA_CODE_INDEX_")
                    .only(&["refresh_secs"])
                    .map(|k| format!("code_index.{}", k.as_str().to_ascii_lowercase()).into()),
            );
            // `[memory]` table overrides: map ONLY the five supported keys so
            // unrelated `UA_MEMORY_*` variables (e.g. from a shared Python hub
            // env file such as `UA_MEMORY_PROVIDER` or `UA_MEMORY_RRF_K`) do
            // not collide with `MemoryConfig`'s `deny_unknown_fields`.
            fig = fig.merge(
                Env::prefixed("UA_MEMORY_")
                    .only(&[
                        "embedder",
                        "ollama_model",
                        "ollama_url",
                        "openai_compat_url",
                        "openai_compat_model",
                    ])
                    .map(|k| format!("memory.{}", k.as_str().to_ascii_lowercase()).into()),
            );
        }
        if with_env {
            fig = fig.merge(
                Env::prefixed("UA_TELEMETRY_")
                    .only(&["enabled", "otlp_endpoint", "service_name", "export_timeout_ms", "sample_ratio"])
                    .map(|key| format!("telemetry.{}", key.as_str().to_ascii_lowercase()).into()),
            );
        }
        fig
    }

    fn normalized(mut self) -> Self {
        self.home = expand_tilde(&self.home);
        self.db_path = self.db_path.map(|p| expand_tilde(&p));
        self.workspace = self.workspace.map(|p| expand_tilde(&p));
        self.org_workspaces =
            self.org_workspaces.into_iter().map(|(k, p)| (k.trim().to_string(), expand_tilde(&p))).collect();
        self.vault_path = self.vault_path.map(|p| expand_tilde(&p));
        self.deliverable_release_root = self.deliverable_release_root.map(|p| expand_tilde(&p));
        self.read_roots = self.read_roots.iter().map(|p| expand_tilde(p)).collect();
        self.public_url = self.public_url.map(|u| u.trim().trim_end_matches('/').to_string());
        self.canonicalize_profile_names();
        self.apply_oauth_profiles();
        self.policy_file = self.policy_file.map(|p| expand_tilde(&p));
        self.organization_limits_file = self.organization_limits_file.map(|p| expand_tilde(&p));
        self.dash_docsets = self.dash_docsets.iter().map(|p| expand_tilde(p)).collect();
        for h in self.harnesses.values_mut() {
            h.workdir = h.workdir.as_deref().map(expand_tilde);
            h.path_prepend = h.path_prepend.iter().map(|p| expand_tilde(p)).collect();
        }
        self.workflow_dir = self.workflow_dir.map(|p| expand_tilde(&p));
        self.github_api_url = self.github_api_url.trim().trim_end_matches('/').to_string();
        if self.github_api_url.is_empty() {
            self.github_api_url = DEFAULT_GITHUB_API_URL.into();
        }
        for t in &mut self.trusted_cargo_configs {
            t.path = expand_tilde(&t.path);
            t.sha256 = t.sha256.trim().to_ascii_lowercase();
        }
        self.memory.embedder = self.memory.embedder.trim().to_ascii_lowercase();
        self.memory.ollama_model = self.memory.ollama_model.trim().to_string();
        self.memory.ollama_url = self.memory.ollama_url.trim().trim_end_matches('/').to_string();
        if self.memory.ollama_url.is_empty() {
            self.memory.ollama_url = MemoryConfig::default().ollama_url;
        }
        self.memory.openai_compat_url = self
            .memory
            .openai_compat_url
            .take()
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty());
        self.memory.openai_compat_model =
            self.memory.openai_compat_model.take().map(|m| m.trim().to_string()).filter(|m| !m.is_empty());
        self
    }

    /// The GitHub token: the test hook, else the variable `github_token_env`
    /// names (trimmed; empty means none). Never logged.
    pub fn github_token(&self) -> Option<SecretString> {
        secret_from(&self.github_token_value, self.github_token_env.as_deref())
    }

    /// The GitHub webhook secret: the test hook, else the variable
    /// The host pull request links must name: `github_web_host`, else
    /// `github.com` for the public API, else the API host (GHES serves the
    /// web UI and `/api/v3` on one host). Lowercase.
    pub fn github_web_host(&self) -> String {
        if let Some(h) = self.github_web_host.as_deref().map(str::trim).filter(|h| !h.is_empty()) {
            return h.to_ascii_lowercase();
        }
        let host = self
            .github_api_url
            .split("://")
            .nth(1)
            .and_then(|rest| rest.split(['/', ':']).next())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if host.is_empty() || host == "api.github.com" { "github.com".into() } else { host }
    }

    /// `github_webhook_secret_env` names (trimmed; empty means none).
    pub fn github_webhook_secret(&self) -> Option<SecretString> {
        secret_from(&self.github_webhook_secret_value, self.github_webhook_secret_env.as_deref())
    }

    /// Seconds between lease-reaper sweeps; 0 means off. See
    /// `dispatch_reaper_interval_s`.
    pub fn dispatch_reaper_interval(&self) -> u64 {
        self.dispatch_reaper_interval_s.unwrap_or_else(|| (self.dispatch_lease_seconds / 3).max(1))
    }

    /// Rewrite legacy profile names in `profiles` and `oauth_profile` to the
    /// current names. Unknown names are left as written: they fall back to
    /// `developer` wherever a profile is resolved, as before.
    fn canonicalize_profile_names(&mut self) {
        for p in self.profiles.values_mut() {
            if let Some(name) = crate::Profile::canonical_name(p.trim()) {
                *p = name.to_string();
            }
        }
        if let Some(name) = crate::Profile::canonical_name(self.oauth_profile.trim()) {
            self.oauth_profile = name.to_string();
        }
    }

    /// Give every OAuth identity without an explicit `profiles` entry the
    /// `oauth_profile`, so a remote grant never falls back to the broad default.
    pub fn apply_oauth_profiles(&mut self) {
        for label in &self.oauth_identities {
            self.profiles.entry(label.clone()).or_insert_with(|| self.oauth_profile.clone());
        }
    }

    /// The hub's public base URL, without a trailing slash.
    pub fn public_base_url(&self) -> String {
        match &self.public_url {
            Some(u) if !u.trim().is_empty() => u.trim().trim_end_matches('/').to_string(),
            _ => format!("http://{}", self.bind),
        }
    }

    /// Parse `oauth_client_credentials` into `(client_id, secret, identity)`.
    /// A client id listed twice is dropped entirely (fail closed).
    pub fn oauth_client_credentials(&self) -> Vec<(String, SecretString, String)> {
        let Some(raw) = &self.oauth_client_credentials else { return Vec::new() };
        let rows: Vec<(String, String, String)> = raw
            .expose_secret()
            .split([',', '\n'])
            .filter_map(|e| {
                let mut it = e.trim().splitn(3, '|');
                let (id, secret, label) = (it.next()?.trim(), it.next()?.trim(), it.next()?.trim());
                (!id.is_empty() && !secret.is_empty() && !label.is_empty())
                    .then(|| (id.to_string(), secret.to_string(), label.to_string()))
            })
            .collect();
        rows.iter()
            .filter(|(id, _, _)| rows.iter().filter(|(other, _, _)| other == id).count() == 1)
            .map(|(id, secret, label)| (id.clone(), SecretString::from(secret.clone()), label.clone()))
            .collect()
    }

    /// A config rooted in `home`, for tests and embedded use.
    pub fn for_home(home: impl Into<PathBuf>) -> Self {
        Self { home: home.into(), ..Self::default() }
    }

    pub fn db_path(&self) -> PathBuf {
        self.db_path.clone().unwrap_or_else(|| self.home.join("ua.db"))
    }

    /// Root that file and command tools are confined to: `workspace` when
    /// set, else [`default_workspace`] of `home`, a sibling of the data
    /// directory, never inside it.
    pub fn workspace_root(&self) -> PathBuf {
        self.workspace.clone().unwrap_or_else(|| default_workspace(&self.home))
    }

    /// Where reviewed workflow definitions live.
    pub fn workflow_dir(&self) -> PathBuf {
        self.workflow_dir.clone().unwrap_or_else(|| self.home.join("workflows"))
    }

    /// Idle eviction timeout for in-memory Streamable HTTP `/mcp` sessions.
    /// `None` when `mcp_session_idle_timeout_s == 0` (idle eviction disabled).
    pub fn mcp_session_idle_timeout(&self) -> Option<std::time::Duration> {
        (self.mcp_session_idle_timeout_s > 0)
            .then(|| std::time::Duration::from_secs(self.mcp_session_idle_timeout_s))
    }

    /// Retention window for resumable Streamable HTTP `/mcp` session state.
    /// `None` when `mcp_session_resume_ttl_s == 0` (resumption disabled).
    pub fn mcp_session_resume_ttl(&self) -> Option<std::time::Duration> {
        (self.mcp_session_resume_ttl_s > 0)
            .then(|| std::time::Duration::from_secs(self.mcp_session_resume_ttl_s))
    }

    pub fn shell_allowlist(&self) -> Vec<String> {
        if self.shell_allowlist.is_empty() {
            DEFAULT_SHELL_ALLOWLIST.iter().map(|s| s.to_string()).collect()
        } else {
            self.shell_allowlist.clone()
        }
    }

    /// Prod-action scopes of `label`, lower-cased. `None` when scopes are not configured.
    pub fn prod_scopes(&self, label: &str) -> Option<Vec<String>> {
        if self.agent_scopes.is_empty() {
            return None;
        }
        let raw = self.agent_scopes.get(label).map(String::as_str).unwrap_or("");
        Some(
            raw.split(['|', ',', ' '])
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
        )
    }

    /// The profile configuration gives `label` explicitly: a `profiles` entry
    /// naming a known, assignable profile (an `oauth_identities` label gets
    /// `oauth_profile` that way when the config is loaded). `None` where a
    /// caller would otherwise fall back to the broad `developer` default, so
    /// OAuth credentials, whose identity is meant to be narrowed, require it.
    pub fn explicit_profile(&self, label: &str) -> Option<crate::Profile> {
        let raw = self.profiles.get(label)?.trim();
        if let Ok(p) = raw.parse::<crate::Profile>() {
            return p.assignable().then_some(p);
        }
        self.profile_definitions.contains_key(raw).then(|| crate::Profile::Custom(raw.to_string()))
    }

    /// The identities allowed to run lifecycle operator actions:
    /// `lifecycle_operators` when it is set, else `human_identities`.
    pub fn lifecycle_operators(&self) -> &[String] {
        self.lifecycle_operators.as_deref().unwrap_or(&self.human_identities)
    }

    pub fn is_lifecycle_operator(&self, label: &str) -> bool {
        self.lifecycle_operators().iter().any(|o| o == label)
    }

    /// Parse the static token list into `(label, token)` pairs.
    ///
    /// Accepts `label:token` entries separated by commas or newlines, or a
    /// path to a file containing them. A token listed for two different
    /// labels authenticates nobody (fail closed).
    pub fn static_tokens(&self) -> Vec<(String, SecretString)> {
        let Some(raw) = &self.agent_tokens else { return Vec::new() };
        let raw = raw.expose_secret();
        let text = if !raw.contains(':') && Path::new(raw.trim()).is_file() {
            std::fs::read_to_string(raw.trim()).unwrap_or_default()
        } else {
            raw.to_string()
        };
        let mut pairs: Vec<(String, String)> = text
            .split([',', '\n'])
            .filter_map(|e| {
                let e = e.trim();
                if e.is_empty() || e.starts_with('#') {
                    return None;
                }
                let (label, tok) = e.split_once(':')?;
                let (label, tok) = (label.trim(), tok.trim());
                (!label.is_empty() && !tok.is_empty()).then(|| (label.to_string(), tok.to_string()))
            })
            .collect();
        let collided: Vec<String> = pairs
            .iter()
            .filter(|(l, t)| pairs.iter().any(|(l2, t2)| t2 == t && l2 != l))
            .map(|(_, t)| t.clone())
            .collect();
        pairs.retain(|(_, t)| !collided.contains(t));
        pairs.into_iter().map(|(l, t)| (l, SecretString::from(t))).collect()
    }
}

/// Parse an IP address or a CIDR network (`10.0.0.0/8`, `::1/128`) into
/// `(address, prefix length)`. A bare address is a network of one. Host
/// bits set below the prefix are allowed (`10.1.2.3/8` names `10.0.0.0/8`).
pub fn parse_ip_net(raw: &str) -> Result<(IpAddr, u8), String> {
    let raw = raw.trim();
    let (addr, prefix) = match raw.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (raw, None),
    };
    let ip: IpAddr = addr.parse().map_err(|_| "not an IP address or CIDR network".to_string())?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        None => max,
        Some(p) => match p.parse::<u8>() {
            Ok(n) if n <= max && !p.starts_with('+') => n,
            _ => return Err(format!("prefix length must be a number from 0 to {max}")),
        },
    };
    Ok((ip, prefix))
}

/// A secret handed in directly, else read from the environment variable `name`.
fn secret_from(direct: &Option<SecretString>, name: Option<&str>) -> Option<SecretString> {
    if let Some(s) = direct.as_ref().filter(|s| !s.expose_secret().trim().is_empty()) {
        return Some(s.clone());
    }
    let name = name.map(str::trim).filter(|n| !n.is_empty())?;
    let value = std::env::var(name).ok()?;
    let value = value.trim();
    (!value.is_empty()).then(|| SecretString::from(value.to_string()))
}

/// Deserialize either a list or a comma/whitespace separated string.
fn string_or_list<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: From<String>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    let items = match OneOrMany::deserialize(d)? {
        OneOrMany::One(s) => {
            s.split([',', ' ', '\n']).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect()
        }
        OneOrMany::Many(v) => v,
    };
    Ok(items.into_iter().map(T::from).collect())
}

/// Deserialize either a list or a newline separated string. For values that
/// may hold commas and spaces themselves (regular expressions).
fn lines_or_list<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: From<String>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    let items = match OneOrMany::deserialize(d)? {
        OneOrMany::One(s) => s.lines().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect(),
        OneOrMany::Many(v) => v,
    };
    Ok(items.into_iter().map(T::from).collect())
}

/// [`string_or_list`] for a setting whose absence means something other
/// than an empty list.
fn opt_string_or_list<'de, D>(d: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    string_or_list(d).map(Some)
}

/// Deserialize either a list or a colon/newline separated string. Paths can
/// hold spaces, so unlike [`string_or_list`] a space does not split.
fn colon_or_list<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: From<String>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    let items = match OneOrMany::deserialize(d)? {
        OneOrMany::One(s) => {
            s.split([':', '\n']).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect()
        }
        OneOrMany::Many(v) => v,
    };
    Ok(items.into_iter().map(T::from).collect())
}

fn normalize_lexical(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

#[cfg(test)]
mod tests {
    #[test]
    fn telemetry_endpoint_normalization_and_origin_redaction() {
        let origin = "https://collector.example.com:4318";
        assert_eq!(append_trace_path(origin, false), format!("{origin}/v1/traces"));
        assert_eq!(append_trace_path(&format!("{origin}/"), false), format!("{origin}/v1/traces"));
        assert_eq!(append_trace_path(&format!("{origin}/signal"), false), format!("{origin}/signal"));
        assert_eq!(
            append_trace_path(&format!("{origin}/prefix/?key=value"), true),
            format!("{origin}/prefix/v1/traces?key=value")
        );
        assert_eq!(append_trace_path(&format!("{origin}/v1/traces"), true), format!("{origin}/v1/traces"));
        assert_eq!(
            redact_url_origin("https://user:pass@collector.example.com:4318/signal?q=secret#fragment"),
            origin
        );
        assert_eq!(redact_url_origin("invalid-with-credential"), "<invalid URL>");
    }

    #[test]
    fn telemetry_config_is_opt_in_validated_and_refuses_toml_headers() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.toml");
        std::fs::write(&path, "[telemetry]\notlp_endpoint = 'https://collector.example.com'").unwrap();
        let cfg = Config::load_inner(Some(&path), false).unwrap();
        assert!(!cfg.telemetry.enabled);
        assert_eq!(cfg.telemetry.endpoint().unwrap().path(), "/v1/traces");
        assert_eq!(cfg.telemetry.service_name, "ua-rust");
        let mut telemetry = cfg.telemetry;
        telemetry.sample_ratio = f64::NAN;
        assert!(telemetry.endpoint().is_err());
        telemetry.sample_ratio = 0.0;
        telemetry.export_timeout_ms = 10_001;
        assert!(telemetry.endpoint().is_err());
        std::fs::write(&path, "[telemetry]\notlp_headers = 'authorization=fixture'").unwrap();
        assert!(Config::load_inner(Some(&path), false).is_err());
    }

    #[test]
    fn sockets_are_off_by_default_and_parse_as_a_section() {
        assert!(Config::default().sockets.dir.is_none(), "no listener is bound by default");
        let s: Sockets =
            serde_json::from_str(r#"{"dir":"/run/ua-hub","node_uid":1001,"operator_gid":1002}"#).unwrap();
        assert_eq!(s.dir.as_deref(), Some(Path::new("/run/ua-hub")));
        assert_eq!((s.node_uid, s.operator_gid, s.client_gid), (Some(1001), Some(1002), None));
    }

    use super::*;

    #[test]
    fn the_default_workspace_is_a_sibling_of_home_never_inside_it() {
        let w = |h: &str| default_workspace(Path::new(h));
        assert_eq!(w("/srv/op/.ua-rust"), PathBuf::from("/srv/op/.ua-rust-workspace"));
        assert_eq!(w("/var/lib/ua-rust/"), PathBuf::from("/var/lib/ua-rust-workspace"));
        assert_eq!(w("/var/lib/./ua-rust/x/.."), PathBuf::from("/var/lib/ua-rust-workspace"));
        assert_eq!(w("data"), PathBuf::from("data-workspace"));
        assert_eq!(w("../data"), PathBuf::from("../data-workspace"));
        assert_eq!(w("../../x/../data/"), PathBuf::from("../../data-workspace"));
        assert_eq!(w("/../srv/hub"), PathBuf::from("/srv/hub-workspace"));
        // No final name: made absolute first, so it is still a sibling.
        let cwd = std::env::current_dir().unwrap();
        if let (Some(parent), Some(name)) = (cwd.parent(), cwd.file_name()) {
            let mut sibling = name.to_os_string();
            sibling.push("-workspace");
            assert_eq!(w("."), parent.join(sibling));
        }
        // A root has no sibling; doctor fails this layout.
        assert_eq!(w("/"), PathBuf::from("/ua-workspace"));

        let mut cfg = Config::for_home("/srv/hub");
        assert_eq!(cfg.workspace_root(), PathBuf::from("/srv/hub-workspace"));
        assert!(!cfg.workspace_root().starts_with(&cfg.home));
        cfg.workspace = Some("/srv/work".into());
        assert_eq!(cfg.workspace_root(), PathBuf::from("/srv/work"));
    }

    /// The Zulip bridge was removed: a config file that still has its keys
    /// loads as if they were not there, whatever their values, and every
    /// other key in it still counts.
    #[test]
    fn a_config_with_the_removed_zulip_keys_still_loads() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("c.toml");
        std::fs::write(
            &file,
            "zulip_site = \"https://chat.example.com\"\n\
             zulip_email = \"bot@example.com\"\n\
             zulip_retired = \"0\"\n\
             zulip_link_hosts = [\"docs.example.com\"]\n\
             zulip_mention_allowlist = []\n\
             zulip_send_calls_per_hour = \"not a number\"\n\
             notify_max_attempts = 4\n\
             [zulip_channels]\n\
             general = \"general\"\n",
        )
        .unwrap();
        let cfg = Config::load_inner(Some(&file), false).unwrap();
        assert_eq!(cfg.notify_max_attempts, 4);
    }

    #[test]
    fn the_python_lint_test_hooks_cannot_be_set_from_toml() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("c.toml");
        std::fs::write(&file, "python_lint_path_prepend = \"/srv/bin\"\npython_lint_timeout = 1\n").unwrap();
        let cfg = Config::load_inner(Some(&file), false).unwrap();
        assert!(cfg.python_lint_path_prepend.is_none());
        assert!(cfg.python_lint_timeout.is_none());
    }

    #[test]
    fn the_session_credential_profile_cannot_be_configured() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("c.toml");
        std::fs::write(&file, "[profiles]\nbuilder-1 = \"acp-session\"\n").unwrap();
        let err = Config::load_inner(Some(&file), false).unwrap_err().to_string();
        assert!(err.contains("profiles.builder-1"), "{err}");
        std::fs::write(&file, "oauth_profile = \"acp-session\"\n").unwrap();
        let err = Config::load_inner(Some(&file), false).unwrap_err().to_string();
        assert!(err.contains("oauth_profile"), "{err}");
        std::fs::write(&file, "oauth_profile = \"research\"\n[profiles]\nbuilder-1 = \"reviewer\"\n")
            .unwrap();
        assert!(Config::load_inner(Some(&file), false).is_ok());
    }

    #[test]
    fn slack_identities_are_checked_at_load() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("c.toml");
        let base =
            "human_identities = [\"operator\", \"reviewer-1\"]\n[profiles]\nbuilder-1 = \"developer\"\n";
        let row = |team: &str, user: &str, who: &str| {
            format!(
                "[[slack_identities]]\nteam_id = \"{team}\"\nuser_id = \"{user}\"\nidentity = \"{who}\"\n"
            )
        };
        let load = |rows: &str| {
            std::fs::write(&file, format!("{base}{rows}")).unwrap();
            Config::load_inner(Some(&file), false)
        };
        let ok = load(&format!(
            "{}{}can_approve = true\n",
            row("T0001", "U0001", "operator"),
            row("T0001", "U0002", "reviewer-1")
        ))
        .unwrap();
        let who = |t: &str, u: &str| ok.slack_identity(t, u).map(|m| (m.identity.clone(), m.can_approve));
        assert_eq!(who("T0001", "U0001"), Some(("operator".into(), false)), "can_approve defaults to false");
        assert_eq!(who("T0001", "U0002"), Some(("reviewer-1".into(), true)));
        assert_eq!(who("T0002", "U0001"), None, "the team is part of the key");
        assert_eq!(who("t0001", "u0001"), None, "exact match only");
        assert!(!ok.slack_enabled, "off by default");

        let dup =
            load(&format!("{}{}", row("T0001", "U0001", "operator"), row("T0001", "U0001", "reviewer-1")));
        assert!(dup.unwrap_err().to_string().contains("listed twice"));
        let unknown = load(&row("T0001", "U0001", "someone-else")).unwrap_err().to_string();
        assert!(unknown.contains("not in human_identities"), "{unknown}");
        // An agent label, even one with an explicit profile, is refused.
        let agent = load(&row("T0001", "U0001", "builder-1")).unwrap_err().to_string();
        assert!(agent.contains("never to an agent label"), "{agent}");
        for (team, user) in [("X0001", "U0001"), ("T0001", "B0001"), ("T0001", "U00 1"), ("T0001", "u0001")] {
            let err = load(&row(team, user, "operator")).unwrap_err().to_string();
            assert!(err.contains("slack_identities[0]"), "{team} {user}: {err}");
        }
        std::fs::write(&file, format!("{base}[[slack_identities]]\nteam_id = \"T0001\"\nuser_id = \"U0001\"\nidentity = \"operator\"\nuser_name = \"operator\"\n")).unwrap();
        assert!(Config::load_inner(Some(&file), false).is_err(), "unknown fields are refused");
    }

    #[test]
    fn a_slack_pair_listed_twice_maps_to_nobody() {
        let mut cfg = Config::for_home(std::env::temp_dir());
        cfg.human_identities = vec!["operator".into(), "reviewer-1".into()];
        let m = SlackIdentity {
            team_id: "T0001".into(),
            user_id: "U0001".into(),
            identity: "operator".into(),
            can_approve: false,
        };
        cfg.slack_identities = vec![m.clone(), SlackIdentity { identity: "reviewer-1".into(), ..m.clone() }];
        assert!(cfg.slack_identity("T0001", "U0001").is_none());
        // A mapping whose identity is no longer a human maps to nobody.
        cfg.slack_identities = vec![m];
        assert!(cfg.slack_identity("T0001", "U0001").is_some());
        cfg.human_identities.clear();
        assert_eq!(cfg.slack_identity("T0001", "U0001"), None);
    }

    #[test]
    fn toml_layer_and_lists() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("c.toml");
        std::fs::write(
            &file,
            "home = \"/data/ua\"\nvault_write_dirs = \"Inbox, Wiki\"\nagent_tokens = \"alpha:t1,beta:t2,gamma:t1\"\noauth_profile = \"cloud-assistant\"\n[profiles]\nops = \"operator\"\nlead = \"chief-of-staff\"\n",
        )
        .unwrap();
        let cfg = Config::load_inner(Some(&file), false).unwrap();
        assert_eq!(cfg.home, PathBuf::from("/data/ua"));
        assert_eq!(cfg.vault_write_dirs, vec!["Inbox", "Wiki"]);
        assert_eq!(cfg.profiles.get("ops").map(String::as_str), Some("operator"));
        assert_eq!(
            cfg.profiles.get("lead").map(String::as_str),
            Some("coordinator"),
            "legacy name rewritten"
        );
        assert_eq!(cfg.oauth_profile, "remote-assistant", "legacy name rewritten");
        // t1 is shared by alpha and gamma: neither authenticates.
        let toks = cfg.static_tokens();
        assert_eq!(toks.len(), 1);
        assert_eq!(toks[0].0, "beta");
        assert!(!format!("{cfg:?}").contains("t2"), "secrets must not leak through Debug");
    }

    #[test]
    fn the_code_index_refresh_is_off_until_set() {
        assert_eq!(Config::for_home("/data/ua").code_index.refresh_secs, 0);
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("c.toml");
        std::fs::write(&file, "home = \"/data/ua\"\n[code_index]\nrefresh_secs = 300\n").unwrap();
        assert_eq!(Config::load_inner(Some(&file), false).unwrap().code_index.refresh_secs, 300);
        std::fs::write(&file, "home = \"/data/ua\"\n[code_index]\nrefresh = 300\n").unwrap();
        assert!(Config::load_inner(Some(&file), false).is_err(), "a misspelt key is refused");
    }

    #[test]
    fn harness_tables() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("c.toml");
        std::fs::write(
            &file,
            "dispatch_lease_seconds = 60\n[harnesses.echo]\nargv = [\"echo\", \"{prompt}\"]\ntimeout_s = 5\n",
        )
        .unwrap();
        let cfg = Config::load_inner(Some(&file), false).unwrap();
        let h = &cfg.harnesses["echo"];
        assert_eq!(h.argv, vec!["echo", "{prompt}"]);
        assert_eq!(h.timeout_s, 5);
        assert_eq!(h.output_cap_bytes, 1024 * 1024, "unset fields keep their defaults");
        assert_eq!(cfg.dispatch_lease_seconds, 60);
        assert_eq!(cfg.dispatch_reaper_interval(), 20, "the reaper runs every third of a lease by default");
        assert_eq!(cfg.dispatch_log_retention_days, 30);
        let off = dir.path().join("off.toml");
        std::fs::write(&off, "dispatch_reaper_interval_s = 0\ndispatch_log_retention_days = 0\n").unwrap();
        let off_cfg = Config::load_inner(Some(&off), false).unwrap();
        assert_eq!(off_cfg.dispatch_reaper_interval(), 0);
        assert_eq!(off_cfg.dispatch_log_retention_days, 0);
    }

    #[test]
    fn a_pi_harness_table_parses() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pi.toml");
        std::fs::write(
            &file,
            r#"
[harnesses.pi]
argv = ["pi", "--print", "--mode", "json", "--provider", "openai-codex", "--model", "gpt-5.5", "{prompt}"]
env_denylist = ["OPENAI_API_KEY", "PI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY"]
env = { PI_SKIP_VERSION_CHECK = "1" }
path_prepend = ["~/.local/bin"]
provider_account = "pi-subscription"
provider_fallback = true
"#,
        )
        .unwrap();
        let cfg = Config::load_inner(Some(&file), false).unwrap();
        let h = &cfg.harnesses["pi"];
        assert_eq!(h.env["PI_SKIP_VERSION_CHECK"], "1");
        assert_eq!(
            h.env_denylist,
            vec!["OPENAI_API_KEY", "PI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY"]
        );
        assert_eq!(h.provider_account.as_deref(), Some("pi-subscription"));
        assert!(h.provider_fallback);
        assert!(h.stdin.is_none());
        assert!(!h.path_prepend[0].to_string_lossy().starts_with('~'), "tilde expanded");
    }

    #[test]
    fn trusted_proxies_parse_addresses_and_networks_and_refuse_anything_else() {
        assert!(Config::default().trusted_proxies.is_empty(), "no proxy is trusted by default");
        let ok = |s: &str| parse_ip_net(s).unwrap();
        assert_eq!(ok("127.0.0.1"), ("127.0.0.1".parse().unwrap(), 32));
        assert_eq!(ok(" ::1 "), ("::1".parse().unwrap(), 128));
        assert_eq!(ok("10.0.0.0/8"), ("10.0.0.0".parse().unwrap(), 8));
        assert_eq!(ok("fd7a:115c:a1e0::/48"), ("fd7a:115c:a1e0::".parse().unwrap(), 48));
        assert_eq!(ok("0.0.0.0/0").1, 0);
        for bad in [
            "",
            "localhost",
            "10.0.0.0/33",
            "::1/129",
            "10.0.0.0/",
            "10.0.0.0/+8",
            "10.0.0.0/8/8",
            "10.0.0/8",
        ] {
            assert!(parse_ip_net(bad).is_err(), "{bad:?} parsed");
        }

        let dir = tempfile::tempdir().unwrap();
        let load = |name: &str, body: &str| {
            let file = dir.path().join(name);
            std::fs::write(&file, body).unwrap();
            Config::load_inner(Some(&file), false)
        };
        let cfg = load("list.toml", "trusted_proxies = [\"127.0.0.1\", \"10.0.0.0/8\"]\n").unwrap();
        assert_eq!(cfg.trusted_proxy_nets().len(), 2);
        // The comma separated string form, as a `UA_TRUSTED_PROXIES` variable gives it.
        let cfg = load("string.toml", "trusted_proxies = \"::1, 192.0.2.0/24\"\n").unwrap();
        assert_eq!(cfg.trusted_proxies, vec!["::1".to_string(), "192.0.2.0/24".into()]);
        let e =
            load("bad.toml", "trusted_proxies = [\"::1\", \"proxy.example.com\"]\n").unwrap_err().to_string();
        assert!(e.contains("trusted_proxies[1]") && e.contains("proxy.example.com"), "{e}");
        let e = load("prefix.toml", "trusted_proxies = [\"10.0.0.0/40\"]\n").unwrap_err().to_string();
        assert!(e.contains("prefix length"), "{e}");
    }

    /// Review findings: credential-looking `env` values were copied into
    /// approvals verbatim, and a relative `path_prepend` entry resolved
    /// inside the run's worktree. Both are refused at load.
    #[test]
    fn harness_env_credentials_and_relative_path_prepend_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let load = |name: &str, body: &str| {
            let file = dir.path().join(name);
            std::fs::write(&file, format!("[harnesses.h]\nargv = [\"h\"]\n{body}\n")).unwrap();
            Config::load_inner(Some(&file), false)
        };
        for (i, body) in [
            "env = { OPENAI_API_KEY = \"x\" }",
            "env = { PI_CONFIG = \"sk-proj-abcdefghijklmnopqrstuvwxyz012345\" }",
            "env = { PROXY = \"https://user:hunter2@proxy.example.com\" }",
            "env = { AUTH_HEADER_VALUE = \"Bearer abcdefghijklmnop\" }",
            "env = { EXTRA = \"password=hunter2\" }",
        ]
        .iter()
        .enumerate()
        {
            let e = load(&format!("env{i}.toml"), body).unwrap_err().to_string();
            assert!(e.contains("looks like a credential"), "{body}: {e}");
            assert!(!e.contains("hunter2") && !e.contains("sk-proj"), "the value is never echoed: {e}");
        }
        for (i, body) in
            ["path_prepend = [\"bin\"]", "path_prepend = [\"\"]", "path_prepend = [\"/opt/a:/opt/b\"]"]
                .iter()
                .enumerate()
        {
            let e = load(&format!("path{i}.toml"), body).unwrap_err().to_string();
            assert!(e.contains("path_prepend"), "{body}: {e}");
        }
        let cfg = load(
            "ok.toml",
            "env = { PI_SKIP_VERSION_CHECK = \"1\" }\npath_prepend = [\"/opt/pi/bin\"]\n\
             quota_patterns = [\"usage limit\"]\nquota_json_errors = true\nprovider_fallback_cross_billing = true",
        )
        .unwrap();
        let h = &cfg.harnesses["h"];
        assert_eq!(h.quota_patterns, vec!["usage limit"]);
        assert!(h.quota_json_errors && h.provider_fallback_cross_billing);
        assert!(load("q.toml", "quota_patterns = [\"ab\"]").is_err(), "a too-short pattern is refused");
    }

    #[test]
    fn lifecycle_operators_default_to_humans_and_replace_when_set() {
        let dir = tempfile::tempdir().unwrap();
        let load = |name: &str, body: &str| {
            let file = dir.path().join(name);
            std::fs::write(&file, body).unwrap();
            Config::load_inner(Some(&file), false).unwrap()
        };
        let cfg = load("unset.toml", "human_identities = [\"operator\"]\n");
        assert!(cfg.is_lifecycle_operator("operator"));
        assert!(!cfg.is_lifecycle_operator("ops-bot"));

        let cfg =
            load("set.toml", "human_identities = [\"operator\"]\nlifecycle_operators = \"ops-bot, ops-2\"\n");
        assert_eq!(cfg.lifecycle_operators(), ["ops-bot", "ops-2"]);
        assert!(!cfg.is_lifecycle_operator("operator"), "setting the list replaces the default");

        let cfg = load("empty.toml", "human_identities = [\"operator\"]\nlifecycle_operators = []\n");
        assert!(!cfg.is_lifecycle_operator("operator"), "an empty list means nobody");
    }

    #[test]
    fn github_settings_name_variables_and_never_print_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("c.toml");
        std::fs::write(
            &file,
            "github_api_url = \"https://ghe.example.com/api/v3/\"\ngithub_token_env = \"UA_TEST_UNSET_GITHUB_TOKEN_VAR\"\n",
        )
        .unwrap();
        let mut cfg = Config::load_inner(Some(&file), false).unwrap();
        assert_eq!(cfg.github_api_url, "https://ghe.example.com/api/v3", "trailing slash trimmed");
        assert!(cfg.github_token().is_none(), "an unset variable means no token");
        assert_eq!(cfg.github_poll_interval_s, 0, "polling is off by default");
        cfg.github_token_value = Some(SecretString::from("token-test-value-not-real".to_string()));
        assert!(cfg.github_token().is_some());
        assert!(
            !format!("{cfg:?}").contains("token-test-value-not-real"),
            "the token must not leak through Debug"
        );
        assert!(Config::default().github_webhook_secret().is_none());
        assert_eq!(cfg.github_web_host(), "ghe.example.com", "GHES serves links on the API host");
        let d = Config::default();
        assert_eq!(d.github_web_host(), "github.com");
        assert_eq!(d.github_ci_apps, vec!["github-actions".to_string()]);
        assert_eq!(d.github_webhook_max_age_hours, 24);
        assert_eq!(d.github_webhook_max_in_flight, 16);
        assert_eq!(d.github_webhook_read_timeout_ms, 10_000);
        assert_eq!(d.github_webhook_busy_wait_ms, 2_000);
        assert!(!d.github_require_default_branch_workflow && !d.github_ci_latest_attempt_only);
    }

    #[test]
    fn trusted_cargo_configs_are_path_and_hash_pairs() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("c.toml");
        std::fs::write(
            &file,
            "trusted_cargo_configs = [{ path = \"/opt/ws/.cargo/config.toml\", sha256 = \" ABCDEF \" }]\n",
        )
        .unwrap();
        let cfg = Config::load_inner(Some(&file), false).unwrap();
        assert_eq!(
            cfg.trusted_cargo_configs,
            vec![TrustedCargoConfig { path: "/opt/ws/.cargo/config.toml".into(), sha256: "abcdef".into() }]
        );
        assert!(Config::default().trusted_cargo_configs.is_empty(), "nothing is trusted by default");
        // A misspelled key is an error, not a silently ignored entry.
        std::fs::write(&file, "trusted_cargo_configs = [{ path = \"/x\", sha = \"ab\" }]\n").unwrap();
        assert!(Config::load_inner(Some(&file), false).is_err());
    }

    #[test]
    fn mcp_server_tables_and_the_secret_key() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("c.toml");
        std::fs::write(
            &file,
            "managed_secret_key = \"k-one\"\n[mcp_servers.docs]\ntransport = \"streamable_http\"\n\
             url = \"https://docs.example.com/mcp\"\n[mcp_servers.docs.tools]\nsearch = \"read\"\n",
        )
        .unwrap();
        let cfg = Config::load_inner(Some(&file), false).unwrap();
        let docs = &cfg.mcp_servers["docs"];
        assert_eq!(docs["url"], "https://docs.example.com/mcp");
        assert_eq!(docs["tools"]["search"], "read");
        assert_eq!(cfg.mcp_review_ttl_days, 90);
        assert_eq!(
            cfg.managed_secret_key.as_ref().map(|k| k.expose_secret().to_string()).as_deref(),
            Some("k-one")
        );
        assert!(!format!("{cfg:?}").contains("k-one"), "the key must not leak through Debug");
    }

    #[test]
    fn relay_settings_and_a_private_denylist() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("c.toml");
        std::fs::write(
            &file,
            "relay_github_repos = \"acme/widgets, acme/docs\"\nrelay_github_secret = \"relay-gh\"\n\
             relay_denylist = [\"project[- ]falcon\", \"a, b\"]\nrelay_max_chars = 500\n",
        )
        .unwrap();
        let cfg = Config::load_inner(Some(&file), false).unwrap();
        assert_eq!(cfg.relay_github_repos, vec!["acme/widgets", "acme/docs"]);
        assert_eq!(cfg.relay_github_secret.as_deref(), Some("relay-gh"));
        assert_eq!(cfg.relay_github_api_url, "https://api.github.com");
        assert_eq!(cfg.relay_max_chars, 500);
        assert_eq!(cfg.relay_checks_per_hour, 60);
        assert!(cfg.relay_redirector_hosts.iter().any(|h| h == "bit.ly"));
        assert!(cfg.relay_mention_allowlist.is_empty());
        let deny: Vec<&str> = cfg.relay_denylist.iter().map(|p| p.expose_secret()).collect();
        assert_eq!(deny, vec!["project[- ]falcon", "a, b"], "list items are not split on commas");
        assert!(!format!("{cfg:?}").contains("falcon"), "the denylist must not leak through Debug");
        let one: Vec<SecretString> =
            lines_or_list(serde_json::Value::String("x y\n\n z,w \n".into())).unwrap();
        assert_eq!(one.iter().map(|p| p.expose_secret()).collect::<Vec<_>>(), vec!["x y", "z,w"]);
    }

    #[test]
    fn deliverable_release_root_expands_leading_tilde() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("c.toml");
        std::fs::write(&file, "deliverable_release_root = \"~/ua-releases\"\n").unwrap();
        let cfg = Config::load_inner(Some(&file), false).unwrap();
        let expected = expand_tilde(Path::new("~/ua-releases"));
        assert_eq!(cfg.deliverable_release_root, Some(expected));
        if std::env::var_os("HOME").is_some() {
            assert!(
                cfg.deliverable_release_root.as_ref().is_some_and(|p| p.is_absolute()),
                "expected absolute path when HOME is set: {:?}",
                cfg.deliverable_release_root
            );
        }
    }

    #[test]
    fn check_org_workspaces_accepts_disjoint_and_refuses_every_overlap_case() {
        let base = Config::for_home(PathBuf::from("/srv/ua/hubdata"));
        let make = || {
            let mut c = base.clone();
            c.workspace = Some(PathBuf::from("/srv/ua/default-ws"));
            c.read_roots = vec![PathBuf::from("/srv/ua/read-only")];
            c.agent_workspaces.insert("agent-a".into(), "/srv/ua/agent-ws".into());
            c.vault_path = Some(PathBuf::from("/srv/ua/vault"));
            c.deliverable_release_root = Some(PathBuf::from("/srv/ua/releases"));
            c.db_path = Some(PathBuf::from("/srv/ua/dbdir/ua.db"));
            c
        };

        // Valid disjoint entries.
        let mut ok = make();
        ok.org_workspaces.insert("org-b".into(), PathBuf::from("/srv/ua/orgs/org-b"));
        ok.org_workspaces.insert("org-c".into(), PathBuf::from("/srv/ua/orgs/org-c"));
        ok.check_org_workspaces().unwrap();

        // 1. Relative path.
        let mut c = make();
        c.org_workspaces.insert("org-b".into(), PathBuf::from("relative/org-b"));
        assert!(c.check_org_workspaces().is_err(), "relative path must fail");

        // 2. Key `default`.
        let mut c = make();
        c.org_workspaces.insert("default".into(), PathBuf::from("/srv/ua/orgs/default"));
        assert!(c.check_org_workspaces().is_err(), "default key must fail");

        // 3. Nested / equal org entries.
        let mut c = make();
        c.org_workspaces.insert("org-b".into(), PathBuf::from("/srv/ua/orgs/org-b"));
        c.org_workspaces.insert("org-c".into(), PathBuf::from("/srv/ua/orgs/org-b/nested"));
        assert!(c.check_org_workspaces().is_err(), "nested org entries must fail");

        // 4. Inside or containing every hub-side path.
        let overlapping = [
            "/srv/ua/default-ws",
            "/srv/ua/default-ws/sub",
            "/srv/ua",
            "/srv/ua/read-only/sub",
            "/srv/ua/agent-ws/sub",
            "/srv/ua/hubdata/sub",
            "/srv/ua/vault/sub",
            "/srv/ua/releases/sub",
            "/srv/ua/dbdir",
            "/srv/ua/dbdir/sub",
            "/srv/ua/dbdir/ua.db",
        ];
        for bad in overlapping {
            let mut c = make();
            c.org_workspaces.insert("org-b".into(), PathBuf::from(bad));
            assert!(c.check_org_workspaces().is_err(), "overlap with {bad} must fail");
        }

        // 5. db_path inside home does not block sibling dirs outside home.
        let mut c = make();
        c.db_path = Some(PathBuf::from("/srv/ua/hubdata/ua.db"));
        c.org_workspaces.insert("org-b".into(), PathBuf::from("/srv/ua/dbdir/org-b"));
        c.check_org_workspaces().unwrap();

        // 5b. Relative hub-side path fails closed when org_workspaces is non-empty.
        let mut c = make();
        c.read_roots.push(PathBuf::from("relative/read-root"));
        c.org_workspaces.insert("org-b".into(), PathBuf::from("/srv/ua/orgs/org-b"));
        assert!(c.check_org_workspaces().is_err(), "relative hub-side path must fail");

        // 6. TOML load expands leading `~/` and runs check_org_workspaces.
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("c.toml");
        std::fs::write(
            &file,
            "home = \"/srv/ua/hubdata\"\nworkspace = \"/srv/ua/default-ws\"\n[org_workspaces]\norg-b = \"/srv/ua/orgs/org-b\"\n",
        )
        .unwrap();
        let loaded = Config::load_inner(Some(&file), false).unwrap();
        assert_eq!(loaded.org_workspaces.get("org-b"), Some(&PathBuf::from("/srv/ua/orgs/org-b")));

        let bad_file = dir.path().join("bad.toml");
        std::fs::write(
            &bad_file,
            "home = \"/srv/ua/hubdata\"\nworkspace = \"/srv/ua/default-ws\"\n[org_workspaces]\norg-b = \"/srv/ua/default-ws/sub\"\n",
        )
        .unwrap();
        assert!(Config::load_inner(Some(&bad_file), false).is_err());
    }

    #[test]
    fn kg_extract_and_resolution_config_defaults_and_validation() {
        let def = Config::default();
        assert_eq!(def.kg.extract.backend, "off");
        assert!(!def.kg.extract.is_endpoint_configured());
        assert_eq!(def.kg.extract.accept_threshold, DEFAULT_KG_ACCEPT_THRESHOLD);
        assert_eq!(def.kg.extract.max_episodes_per_hour, DEFAULT_KG_MAX_EPISODES_PER_HOUR);
        assert_eq!(def.kg.resolution.merge_review, DEFAULT_KG_MERGE_REVIEW);
        assert_eq!(def.kg.resolution.merge_auto, DEFAULT_KG_MERGE_AUTO);

        let dir = tempfile::tempdir().unwrap();
        let ok_file = dir.path().join("kg-ok.toml");
        std::fs::write(
            &ok_file,
            "[kg.extract]\nbackend = \"openai_compat\"\nopenai_compat_url = \"https://llm.example.com/v1\"\n\
             openai_compat_model = \"example-model\"\naccept_threshold = 0.9\nmax_episodes_per_hour = 50\n\
             [kg.resolution]\nmerge_review = 0.82\nmerge_auto = 0.98\n",
        )
        .unwrap();
        let ok = Config::load_inner(Some(&ok_file), false).unwrap();
        assert!(ok.kg.extract.is_endpoint_configured());
        assert_eq!(ok.kg.extract.accept_threshold, 0.9);
        assert_eq!(ok.kg.extract.max_episodes_per_hour, 50);
        assert_eq!(ok.kg.resolution.merge_review, 0.82);
        assert_eq!(ok.kg.resolution.merge_auto, 0.98);

        // Unknown backend and inverted thresholds fail closed.
        let bad_backend = dir.path().join("kg-bad-backend.toml");
        std::fs::write(&bad_backend, "[kg.extract]\nbackend = \"google\"\n").unwrap();
        assert!(Config::load_inner(Some(&bad_backend), false).is_err());

        let bad_res = dir.path().join("kg-bad-res.toml");
        std::fs::write(&bad_res, "[kg.resolution]\nmerge_review = 0.99\nmerge_auto = 0.80\n").unwrap();
        assert!(Config::load_inner(Some(&bad_res), false).is_err());
    }

    #[test]
    fn mcp_session_timeout_and_resume_settings() {
        let def = Config::default();
        assert_eq!(def.mcp_session_idle_timeout_s, DEFAULT_MCP_SESSION_IDLE_TIMEOUT_S);
        assert_eq!(def.mcp_session_idle_timeout(), Some(std::time::Duration::from_secs(1800)));
        assert_eq!(def.mcp_session_resume_ttl_s, DEFAULT_MCP_SESSION_RESUME_TTL_S);
        assert_eq!(def.mcp_session_resume_ttl(), Some(std::time::Duration::from_secs(86_400)));

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("mcp-sessions.toml");
        std::fs::write(&file, "mcp_session_idle_timeout_s = 0\nmcp_session_resume_ttl_s = 0\n").unwrap();
        let disabled = Config::load_inner(Some(&file), false).unwrap();
        assert_eq!(disabled.mcp_session_idle_timeout(), None);
        assert_eq!(disabled.mcp_session_resume_ttl(), None);

        std::fs::write(&file, "mcp_session_idle_timeout_s = 900\nmcp_session_resume_ttl_s = 3600\n").unwrap();
        let custom = Config::load_inner(Some(&file), false).unwrap();
        assert_eq!(custom.mcp_session_idle_timeout(), Some(std::time::Duration::from_secs(900)));
        assert_eq!(custom.mcp_session_resume_ttl(), Some(std::time::Duration::from_secs(3600)));
    }

    #[test]
    fn mcp_protocol_2026_enabled_defaults_true_and_parses_toml() {
        let def = Config::default();
        assert!(def.mcp_protocol_2026_enabled, "mcp_protocol_2026_enabled must default to true");

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("mcp-2026.toml");
        std::fs::write(&file, "mcp_protocol_2026_enabled = false\n").unwrap();
        let disabled = Config::load_inner(Some(&file), false).unwrap();
        assert!(!disabled.mcp_protocol_2026_enabled);

        std::fs::write(&file, "mcp_protocol_2026_enabled = true\n").unwrap();
        let enabled = Config::load_inner(Some(&file), false).unwrap();
        assert!(enabled.mcp_protocol_2026_enabled);
    }

    #[test]
    fn mcp_stateless_handles_enabled_defaults_false_and_parses_toml() {
        let def = Config::default();
        assert!(!def.mcp_stateless_handles_enabled, "mcp_stateless_handles_enabled must default to false");

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("mcp-handles.toml");
        std::fs::write(&file, "mcp_stateless_handles_enabled = true\n").unwrap();
        let enabled = Config::load_inner(Some(&file), false).unwrap();
        assert!(enabled.mcp_stateless_handles_enabled);

        std::fs::write(&file, "mcp_stateless_handles_enabled = false\n").unwrap();
        let disabled = Config::load_inner(Some(&file), false).unwrap();
        assert!(!disabled.mcp_stateless_handles_enabled);
    }

    #[test]
    fn mcp_mrtr_approvals_enabled_defaults_false_and_parses_toml() {
        let def = Config::default();
        assert!(!def.mcp_mrtr_approvals_enabled, "mcp_mrtr_approvals_enabled must default to false");

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("mcp-mrtr.toml");
        std::fs::write(&file, "mcp_mrtr_approvals_enabled = true\n").unwrap();
        let enabled = Config::load_inner(Some(&file), false).unwrap();
        assert!(enabled.mcp_mrtr_approvals_enabled);

        std::fs::write(&file, "mcp_mrtr_approvals_enabled = false\n").unwrap();
        let disabled = Config::load_inner(Some(&file), false).unwrap();
        assert!(!disabled.mcp_mrtr_approvals_enabled);
    }

    #[test]
    fn mcp_tasks_extension_enabled_defaults_false_and_parses_toml() {
        let def = Config::default();
        assert!(!def.mcp_tasks_extension_enabled, "mcp_tasks_extension_enabled must default to false");

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("mcp-tasks.toml");
        std::fs::write(&file, "mcp_tasks_extension_enabled = true\n").unwrap();
        let enabled = Config::load_inner(Some(&file), false).unwrap();
        assert!(enabled.mcp_tasks_extension_enabled);

        std::fs::write(&file, "mcp_tasks_extension_enabled = false\n").unwrap();
        let disabled = Config::load_inner(Some(&file), false).unwrap();
        assert!(!disabled.mcp_tasks_extension_enabled);
    }
}
