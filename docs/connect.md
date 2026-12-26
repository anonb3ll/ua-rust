# Connecting Harnesses (`ua connect`)

`ua connect` configures a coding-agent harness to talk to a `ua` hub over
Streamable HTTP (`/mcp`) and verifies the connection end-to-end with a
governed conformance probe (`--check`).

## Quick start

```bash
# 1. Initialize and start a local hub (skip if connecting to an existing remote hub)
ua init --agent builder-1
ua serve &

# 2. Export the agent bearer token issued by `ua init` or `ua token issue`
export UA_TOKEN="<token>"

# 3. Preview and write the harness MCP config (atomic write + timestamped backup)
ua connect claude --dry-run
ua connect claude

# 4. Run a live MCP conformance check (list tools, governed call, visible ledger row)
ua connect --check claude
```

## Supported harnesses

Close the target harness before running `ua connect` — harnesses such as Claude
Code and Hermes rewrite their own configuration files while running, which can
overwrite edits or cause races.

| Harness (`ua connect <harness>`) | Default user config path | Project scope (`--scope project`) | Format | Server key / URL field | Auth placeholder | Placeholder status |
|---|---|---|---|---|---|---|
| `claude` (`claude-code`) | `~/.claude.json` | `./.mcp.json` | JSON | `mcpServers.<name>.url` (`type: "http"`) | `${VAR}` | Verified |
| `codex` | `~/.codex/config.toml` | — | TOML | `[mcp_servers.<name>].url` + `bearer_token_env_var` | `bearer_token_env_var` | Verified |
| `cursor` | `~/.cursor/mcp.json` | `./.cursor/mcp.json` | JSON | `mcpServers.<name>.url` | `${env:VAR}` | Verified |
| `gemini` (`gemini-cli`) | `~/.gemini/settings.json` | `./.gemini/settings.json` | JSON | `mcpServers.<name>.httpUrl` | `$VAR` | Verified |
| `agy` (`antigravity`) | `~/.gemini/antigravity/mcp_config.json` | — | JSON | `mcpServers.<name>.serverUrl` | `${VAR}` | Syntax-checked (`--check` round-trip) |
| `copilot` (`copilot-cli`) | `~/.copilot/mcp-config.json` | — | JSON | `mcpServers.<name>.url` (`type: "http"`, `tools: ["*"]`) | `${VAR}` | Syntax-checked (`--check` round-trip) |
| `opencode` | `~/.config/opencode/opencode.json` | `./opencode.json` | JSON | `mcp.<name>.url` (`type: "remote"`, `enabled: true`) | `{env:VAR}` | Verified |
| `hermes` | `~/.hermes/config.yaml` | — | YAML | `mcp_servers.<name>.url` | `${VAR}` | Syntax-checked (`--check` round-trip) |

## Safety properties

- **No raw secrets on disk:** `--auth token` (default) writes only the harness's
  native environment variable reference (`${UA_TOKEN}`, `${env:UA_TOKEN}`,
  `$UA_TOKEN`, `{env:UA_TOKEN}`, or Codex's `bearer_token_env_var`). Use
  `--auth oauth` to omit static auth headers and let the harness use MCP OAuth
  discovery against `/mcp`.
- **Non-destructive merges with backups:** Existing unrelated config keys and
  other MCP servers are preserved. Before modifying an existing file,
  `ua connect` writes a collision-safe timestamped backup
  (`<file>.ua-bak.<YYYYMMDDTHHMMSSZ>`, mode `0600`) and atomically replaces the
  target via a sibling temp file. Symlink targets (for config files, hook files,
  and `--token-file`) are refused.
  - **Formatting and comments:** Codex preserves TOML comments and key ordering
    via `toml_edit`. JSON configs (`claude`, `cursor`, `gemini`, `agy`,
    `copilot`, `opencode`) are re-serialized with alphabetized object keys.
    Hermes (`~/.hermes/config.yaml`) is round-tripped through a YAML 1.2
    serializer, which strips inline YAML comments (the timestamped backup keeps
    the original file verbatim).
  - **Same-name replacement:** Re-running `ua connect` with an existing `--name`
    rebuilds that server entry (replacing `url`, auth headers, and harness
    defaults rather than field-merging custom extra keys on that entry). The
    timestamped backup retains any prior fields.
- **Diff preview & idempotency:** `--dry-run` prints the unified diff without
  modifying files or creating backups. Re-running with identical settings is a
  no-op (`changed: false`, no duplicate backup).
- **Optional hooks (`claude` only):** `--hooks` installs a Claude Code
  `SessionStart` hook (`ua call profile_status`) in `~/.claude/settings.json`
  (or `./.claude/settings.json` under `--scope project`). That hook executes
  `profile_status` against the local `$UA_HOME` hub database — not a remote
  `--url` hub — so omit `--hooks` if you only connect to a remote hub.
  `--hooks-path` is accepted only for `claude`.

## Live conformance (`--check`)

`ua connect --check <harness>` reads the configured harness file and executes a
real Streamable HTTP `/mcp` session through `ua-ingress` (`policy::CONNECT_CHECK`,
pinned to the target hub origin, zero redirects, refusing cleartext bearer
tokens to non-loopback hosts):

- **Operator-controlled credentials only:** For `--auth token` entries,
  `--check` reads the bearer token strictly from the operator's `--token-env`
  (default `UA_TOKEN`) or `--token-file`. It never reads an environment
  variable named by the config file; if the file references a different
  variable (for example `${OTHER_TOKEN}`), `--check` fails before making any
  network request until you explicitly pass `--token-env OTHER_TOKEN` (or
  `--token-file`).
- **OAuth discovery check (`--auth oauth`):** When a harness entry has no
  static bearer header and neither `--token-file` nor `--token-env` is passed
  explicitly, `--check` ignores ambient `$UA_TOKEN` and verifies OAuth
  readiness instead: `/mcp` must answer HTTP `401` with an RFC 9728
  `WWW-Authenticate` `resource_metadata` URL on the same origin, the protected
  resource metadata must advertise a same-origin authorization server, and its
  RFC 8414 metadata must return HTTP `200` with `issuer`,
  `authorization_endpoint`, `token_endpoint`, and PKCE `S256`. The live MCP
  handshake and ledger check run after interactive OAuth sign-in in the harness
  (or pass `--token-file` / `--token-env` with an OAuth access token to run the
  full four-step probe directly).
- **Project-scope origin confirmation:** Under `--scope project`, `--check`
  refuses to probe a non-loopback origin from a repository config file unless
  you confirm that origin with `--url`, and refuses if `--url` has a different
  origin than the project file.

The live probe verifies four steps:

1. `initialize` + `notifications/initialized` handshake;
2. `tools/list` verifying a non-empty governed tool catalog;
3. `tools/call` (`profile_status`) verifying authenticated caller identity;
4. `tools/call` (`evidence_append` on `sdk.connect.check` + `event_log_query`)
   verifying the appended event ULID is immediately visible in the tamper-evident
   ledger (or read-only query / profile-restricted status for restricted profiles).
   Note: `sdk.connect.check` is a live write on the `sdk.*` prefix, which
   evidence export bundles redact as an `unlisted_payload` stub; bundles whose
   time window includes a `--check` write will therefore report `partial` for
   `completeness` and `receipts`.

Pass `--json` for machine-readable output suitable for CI or scripts. Exits `0`
on pass and `1` on failure.

## Streamable HTTP session lifecycle

Long-lived MCP clients (such as interactive coding harnesses and daemon
connectors) keep a Streamable HTTP session open across idle periods and hub
restarts:

- `mcp_session_idle_timeout_s` (`UA_MCP_SESSION_IDLE_TIMEOUT_S`, default `1800`
  = 30 minutes; `0` disables idle eviction) controls how long an idle
  in-memory session worker stays live in the hub.
- `mcp_session_resume_ttl_s` (`UA_MCP_SESSION_RESUME_TTL_S`, default `86400` =
  24 hours; `0` disables transparent resumption) retains the non-secret
  `initialize` handshake state for caller-scoped recovery after idle eviction
  or a hub restart (persisted atomically as mode `0600`
  `$UA_HOME/mcp_sessions.json` on file-backed hubs).
- Every live and resumable session is bound to a non-secret SHA-256 digest of
  the caller's verified identity, organization, authentication class, and
  session-credential grant. A different caller, different organization (even
  under the same agent label), or different session grant presenting another
  caller's `Mcp-Session-Id` receives HTTP `404 Not Found` on `GET`, `POST`,
  and `DELETE`, and cannot inspect, hijack, or terminate the session. Explicit
  `DELETE /mcp` by the rightful owner permanently removes the session from
  memory and disk.
