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

| Harness (`ua connect <harness>`) | Default user config path | Project scope (`--scope project`) | Format | Server key / URL field |
|---|---|---|---|---|
| `claude` (`claude-code`) | `~/.claude.json` | `./.mcp.json` | JSON | `mcpServers.<name>.url` (`type: "http"`) |
| `codex` | `~/.codex/config.toml` | — | TOML | `[mcp_servers.<name>].url` + `bearer_token_env_var` |
| `cursor` | `~/.cursor/mcp.json` | `./.cursor/mcp.json` | JSON | `mcpServers.<name>.url` |
| `gemini` (`gemini-cli`) | `~/.gemini/settings.json` | `./.gemini/settings.json` | JSON | `mcpServers.<name>.httpUrl` |
| `agy` (`antigravity`) | `~/.gemini/antigravity/mcp_config.json` | — | JSON | `mcpServers.<name>.serverUrl` |
| `copilot` (`copilot-cli`) | `~/.copilot/mcp-config.json` | — | JSON | `mcpServers.<name>.url` (`type: "http"`, `tools: ["*"]`) |
| `opencode` | `~/.config/opencode/opencode.json` | `./opencode.json` | JSON | `mcp.<name>.url` (`type: "remote"`, `enabled: true`) |
| `hermes` | `~/.hermes/config.yaml` | — | YAML | `mcp_servers.<name>.url` |

## Safety properties

- **No raw secrets on disk:** `--auth token` (default) writes only the harness's
  native environment variable reference (`${UA_TOKEN}`, `${env:UA_TOKEN}`,
  `$UA_TOKEN`, `{env:UA_TOKEN}`, or Codex's `bearer_token_env_var`). Use
  `--auth oauth` to omit static auth headers and let the harness use MCP OAuth
  discovery against `/mcp`.
- **Non-destructive merges with backups:** Existing unrelated config keys,
  other MCP servers, and Codex TOML comments are preserved. Before modifying an
  existing file, `ua connect` writes a collision-safe timestamped backup
  (`<file>.ua-bak.<YYYYMMDDTHHMMSSZ>`) and atomically replaces the target via a
  sibling temp file. Symlink targets are refused.
- **Diff preview & idempotency:** `--dry-run` prints the unified diff without
  modifying files or creating backups. Re-running with identical settings is a
  no-op (`changed: false`, no duplicate backup).
- **Optional hooks:** `--hooks` installs a `SessionStart` hook (`ua call
  profile_status`) for harnesses with a standard hook file (`claude`:
  `~/.claude/settings.json` or `./.claude/settings.json`).

## Live conformance (`--check`)

`ua connect --check <harness>` reads the configured harness file, resolves the
bearer token from the configured environment variable (or `--token-file`), and
executes a real Streamable HTTP `/mcp` session through `ua-ingress`
(`policy::CONNECT_CHECK`, pinned to the target hub origin, zero redirects,
refusing cleartext bearer tokens to non-loopback hosts):

1. `initialize` + `notifications/initialized` handshake;
2. `tools/list` verifying a non-empty governed tool catalog;
3. `tools/call` (`profile_status`) verifying authenticated caller identity;
4. `tools/call` (`evidence_append` on `sdk.connect.check` + `event_log_query`)
   verifying the appended event ULID is immediately visible in the tamper-evident
   ledger (or read-only / profile-restricted status for restricted profiles).

Pass `--json` for machine-readable output suitable for CI or scripts. Exits `0`
on pass and `1` on failure.
