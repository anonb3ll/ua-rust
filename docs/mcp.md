# Downstream MCP servers

The hub can call tools on other MCP servers for an agent, so the agent needs
only the hub's MCP entry and never holds the downstream credential. Three
pieces make this work:

- **Managed secrets**: an encrypted, write-only store of credentials, each
  bound to one consumer.
- **The server registry**: downstream servers an operator registered and a
  human approved, or that are declared in `config.toml`.
- **`mcp_gateway`**: the tool that calls one catalogued tool on one
  registered server.

## Managed secrets

| Tool | Who | What |
|---|---|---|
| `managed_secret_set` | A verified human of the caller's organization | Store a value for one consumer in the caller's organization. Returns metadata and a fingerprint, never the value. Replacing an existing value needs a one-time human approval. |
| `managed_secret_list` | Profiles that see it (not `developer` or `reviewer`) | The caller's organization's secrets: name, consumer, fingerprint, size, key id, who set it. |
| `managed_secret_delete` | As for `set`, plus a one-time human approval | The approval binds the name, consumer and current fingerprint. |

- **Admin is an identity, not a profile.** Who may set, delete, register,
  review or revoke is decided by the verified identity: a human, or an agent
  listed in `human_identities` or `lifecycle_operators`. The `operator`
  profile grants none of it, because an agent may activate any profile that
  ranks no higher than its default.
- **Replacing a value.** A first `managed_secret_set` of a name needs no
  approval (unless `approval_tools` lists it). Setting a name that already
  holds a value parks for a one-time human approval bound to the name,
  consumer, size and the new value's fingerprint; the identical retry after
  approval stores it. Swapping a credential is as consequential as deleting
  it, and a gateway write approved earlier no longer applies (see
  [Calling a tool](#calling-a-tool)).

- **Organizations.** A secret belongs to one organization, keyed by
  `(org_id, name)`; the tools act in the caller's organization and another
  organization's secret of the same name answers as a missing one. A
  downstream MCP server's and the relay's secrets are the default
  organization's (both are hub-scoped). The names `github:token` and
  `github:webhook-secret` and consumers of kind `github` are an
  organization's GitHub credentials and are written only by
  `github_credential_set` and `github_credential_clear`
  ([github](github.md#credentials-per-organization)); a secret stored
  under one of those names before (say, the relay's) can no longer be
  rotated with `managed_secret_set`: delete it and store it under a new
  name. Every downstream server is the hub's, the default
  organization's: its secrets are the default organization's, a stdio
  server runs as a process on the hub's host, and a Streamable HTTP server
  is reached from the hub's network position (loopback, tailnet and
  private ranges its `address_scope` admits), with or without secrets,
  and its registration (URL or command, address scope, secret names and
  whether each is stored, review state) is the hub's configuration. So
  another organization's caller is refused (`org_unsupported`) by every
  `mcp_gateway` action (`call`, and `list` live or static) and by
  `mcp_server_list`, until servers are per organization. The refusal is
  the tools' registry pre-gate: it depends on the caller alone and comes
  before any registry approval gate (so nothing is parked), before the
  server is resolved, the policy check, the call slot, any secret read
  and any spawn or connection. Such a call writes no
  `agent.mcp_gateway.call` event, so nothing it sends reaches the default
  organization's ledger.
- **Encryption.** AES-256-GCM, a fresh random 96-bit nonce per write, and the
  secret's organization, name and consumer as associated data, so a row
  copied into another organization or under another name or consumer does
  not decrypt (a row stored before organizations binds its name and consumer
  only, and decrypts only in the default organization). The key comes from `managed_secret_key`
  (or `UA_MANAGED_SECRET_KEY`): 32 random bytes as base64 or 64 hex
  characters, for example `openssl rand -base64 32`. It is never stored in
  the database. With no key, `managed_secret_set` is refused; there is no
  plaintext mode.
- **Rotation.** Give a comma-separated list: the first key encrypts new
  writes and every key decrypts. `managed_secret_list` shows
  `key_current: false` for rows sealed with an older key; set them again,
  then drop the old key.
- **Consumer.** Required, with no default. A downstream MCP server `docs`
  only loads secrets bound to consumer `mcp:docs`. Rebinding a name to
  another consumer needs a delete first.
- **Fingerprint.** HMAC-SHA256 of the value under a key derived from the
  encryption key (first 128 bits, hex). Someone who can read metadata or the
  approval queue cannot test a guessed value against it.
- **What is recorded.** `managed_secret.set` and `managed_secret.deleted`
  ledger events carry the name and consumer only (`null` for another
  organization's secret, whose events are attributed to `system`). `tool_calls` rows never hold
  arguments. If an operator lists `managed_secret_set` in `approval_tools`, the
  approval binds the name, consumer, fingerprint and size, not the value.
- **No read path.** No tool returns a value. Only the consumer's own code
  decrypts one, in-process, at the moment it is used.

## Registering a server

`mcp_server_register` takes a name (`[a-z0-9][a-z0-9_-]{0,63}`), a server
spec and an optional `review_days`. It is for a human or an operator, and it
always needs a one-time human approval bound to the whole spec. The spec is
checked before anyone is asked, so a request that would fail never reaches
the approval queue.

```json
{
  "name": "docs",
  "server": {
    "transport": "streamable_http",
    "url": "https://docs.example.com/mcp",
    "address_scope": "public",
    "secrets": [{ "secret": "docs-token", "inject": "bearer" }],
    "tools": { "search": "read", "get_page": "read", "put_page": "write" },
    "read_profiles": ["developer", "reviewer"],
    "timeout_s": 30
  },
  "review_days": 90
}
```

| Field | Meaning |
|---|---|
| `transport` | `stdio` (a child process) or `streamable_http`. |
| `command`, `binary_sha256`, `args`, `cwd`, `env` | stdio only. `command` is an absolute path, run without a shell. `binary_sha256` is the 64-character hex SHA-256 of the executable file at `command`; `mcp_server_register` and `mcp_server_review` compute and pin it automatically when omitted, and reject a mismatched value. `env` holds non-secret settings; loader and interpreter hooks (`LD_*`, `DYLD_*`, `PATH`, `NODE_OPTIONS`, ...), the hub's `UA_*` names and anything that looks like a credential are refused. |
| `url`, `address_scope` | streamable_http only. See [Address scope](#security-boundaries). |
| `secrets` | Managed secrets injected by name: `bearer` (HTTP `Authorization`), `header:<Name>` (another HTTP header) or `env:<NAME>` (a stdio child's environment). Each must be bound to consumer `mcp:<name>`. At most 8. |
| `tools` | Every downstream tool the gateway may call, classified `read` or `write` by the reviewer. 1-256 entries. Nothing the server says about its own tools (annotations, its tool list) changes this. |
| `tool_sha256` | Optional map of catalogued tool name to 64-character lowercase hex SHA-256 of its canonical JSON definition `{"description": ..., "input_schema": ..., "name": ...}` (object keys sorted recursively; a missing description hashes as `""`). Obtain digests from `mcp_gateway` with `action: "list", live: true` (`definition_sha256`). Because `tool_sha256` is part of the spec, `spec_sha256` and approvals commit to it; updating a pin requires a spec edit and a fresh human approval. |
| `read_profiles` | Profiles whose sessions may call the read tools. Empty: operators (verified humans, `human_identities`) only, so a server meant for agents names their profiles. An anonymous caller never reads from a server with `secrets`. |
| `timeout_s` | One call's budget, connection included: 1-120, default 30. |

`mcp_server_review` renews the review window for `review_days` from now
(default `mcp_review_ttl_days`, 90) and needs a one-time human approval bound
to the server's current spec. `mcp_server_revoke` (always gated) makes the
gateway refuse the server and orphans its credentials: the approval payload
lists every managed secret bound to `mcp:<name>` (`orphaned_secrets`, names
and fingerprints), and the approved revocation deletes them, each with a
`managed_secret.deleted` event. A revoked name can be registered again with a
new approval, perhaps at another endpoint, so it starts with no credential:
the operator sets the secrets again for the new registration. A secret set
after the revocation was requested changes the payload and needs a new
approval. `mcp_server_list` shows every server with its status (`active`,
`review_expired`, `review_required`, `revoked` or `misconfigured`), its
secret names and whether each is stored. It never shows a secret value,
and it refuses another organization's caller (`org_unsupported`).

Each change appends an `agent.mcp_server` ledger event (`registered`,
`reviewed`, `revoked`) with the spec hash and approval id, in the same
transaction as the change.

### Servers in config

An operator can also declare servers in `config.toml`. Each table has the
same fields as the spec, plus `review_expires_at` (a date or an RFC 3339
timestamp). There is no environment-variable form.

```toml
[mcp_servers.codegraph]
transport = "stdio"
command = "/usr/local/bin/codegraph-mcp"
binary_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
args = ["--read-only"]
secrets = [{ secret = "codegraph-key", inject = "env:CODEGRAPH_KEY" }]
review_expires_at = "2027-03-01"

[mcp_servers.codegraph.tools]
search_graph = "read"
get_code_snippet = "read"
index_repository = "write"
```

A config entry is usable until its `review_expires_at`, or later if
`mcp_server_review` renews it. An entry without `review_expires_at` needs a
review first. A bad entry refuses only itself. `mcp_server_revoke` works on a
config entry too. The revocation is tied to the entry's exact spec, so it
holds until the entry is edited, and the edit counts as a new declaration. A
name cannot be both declared in config and registered.

## Calling a tool

```json
{ "server": "docs", "tool": "search", "arguments": { "query": "lease reaper" } }
```

`mcp_gateway` with `action: "call"` (the default) checks, in order:

1. The server exists, is not revoked, and is inside its review window.
2. The tool is in the server's `tools`. Any other tool is refused
   (`tool_not_catalogued`), even if the server offers it.
3. A read from a server with `secrets` needs an authenticated caller
   (`identity_required`): a local stdio process or HTTP without enforced auth
   is anonymous. Then a human may read; anyone else needs a profile in
   `read_profiles`, or, when it is empty, an identity in `human_identities` or
   `lifecycle_operators`. A write needs an authenticated caller who is not in `revoked_agents` and, when
   `agent_scopes` is set, is scoped for `mcp_gateway_write`.
4. The policy file runs under the name `mcp_gateway.<server>.<tool>`, so a
   rule such as `tool: "mcp_gateway.docs.*"` holds however the call is made.
5. The server has a free call slot (4 at a time). A busy server refuses the
   call (`server_busy`) instead of queuing it.
6. For a stdio server, the executable at `command` is checked against its
   pinned `binary_sha256`. A mismatch refuses (`binary_digest_mismatch`), an
   unreadable or non-regular file refuses (`binary_unreadable`), and a stdio
   server with `secrets` but no pinned digest refuses (`binary_not_pinned`)
   before any secret is decrypted.
7. The server's secrets decrypt for consumer `mcp:<server>`.
8. A write, or a call a policy rule sends to approval, needs a one-time human
   approval. A write's approval binds the server, the tool, the exact
   arguments, the spec hash, any pinned `binary_sha256` or `tool_sha256`, and
   each injected secret's keyed fingerprint (`secrets: {name: fingerprint}`)
   under the queue name `mcp_gateway_write`, so a credential, stdio binary, or
   pinned tool definition replaced after the approval needs a new one. The
   first call parks with an `approval_id`, and the identical call runs once a
   human approves it. Steps 5-7 come first, so a call that would fail locally
   does not spend the approval.
9. The call runs within the server's timeout. The outbound client negotiates
   dual-mode MCP automatically: it probes downstream Streamable HTTP and stdio
   servers with MCP `2026-07-28` (`server/discover`, per-request `_meta`, and
   SEP-2243 `Mcp-Method`/`Mcp-Name` headers, sessionless over HTTP), and falls
   back to the legacy `initialize` + `Mcp-Session-Id` handshake (`<= 2025-11-25`)
   when the server returns a `server/discover` version list without
   `2026-07-28`, returns any JSON-RPC error other than the modern rejections
   `-32020` (`HEADER_MISMATCH`) and `-32021` (`MISSING_REQUIRED_CLIENT_CAPABILITY`),
   or (on stdio) closes immediately or stays silent past the bounded probe
   timeout (`min(10 s, timeout / 2)`). On stdio fallback, the gateway kills the
   first child and re-verifies `binary_sha256` before starting the second child.
   Transport/HTTP failures (`401`, `403`, `429`, non-JSON `5xx`), future-only
   version lists, and modern rejections (`-32020`/`-32021`) fail closed without
   fallback. When `tool_sha256` pins the tool, the gateway fetches `tools/list`
   inside the opened session before calling `call_tool` and refuses
   (`tool_definition_changed`, audited on
   `agent.mcp_gateway.call`) if the digest differs, the tool is omitted or
   listed more than once, or the listing exceeds 20 pages; to accept an
   intentional change, update `tool_sha256` via a spec edit (re-registration or
   config update) and approve it again.

`action: "list"` returns the catalogued tools, their class, and any configured
`pinned_sha256`. With `live: true` it also asks the server for each catalogued
tool's description, input schema, live `definition_sha256`, and (when pinned)
`pin_match`, and counts the uncatalogued tools without naming them. `live`
counts as a read.

The result is `{server, tool, access, is_error, content, structured_content?,
truncated?, untrusted: true, trust}`. `content` keeps text blocks; other block
types appear as `{type, omitted: true}`. A downstream tool error comes back
with `is_error: true`.

## Security boundaries

- **Callers name servers, not endpoints.** An agent supplies a server name and
  a tool name, never a URL, a command or a credential.
- **Address scope.** A URL server is registered with one scope: `public`
  (global unicast, the default), `private` (RFC 1918, `100.64.0.0/10` as used
  by tailnets, and `fc00::/7`) or `loopback`. The URL host must be inside it
  at registration: a loopback or private address, or `localhost`, needs that
  scope registered explicitly. Plain `http` is allowed only for `loopback` and
  `private`. URLs may not carry credentials, a query or a fragment. Link-local
  and metadata addresses, multicast, unspecified, documentation and reserved
  ranges, and IPv6 forms that embed an IPv4 address (compatible, translated,
  NAT64, 6to4) are in no scope. An IPv4-mapped address is judged as its IPv4.
- **Origin pinning.** The HTTP client ignores proxy variables and follows no
  redirect. Its resolver answers only for the registered host name, checks
  every address it returns against the scope, and hands the connection only
  those addresses, so a rebinding DNS answer cannot redirect a call.
- **Stdio children.** Every registered or reviewed stdio server pins the
  SHA-256 digest (`binary_sha256`) of the regular file at `command` in its
  approval payload and record. A stdio server with `secrets` and no pinned
  digest is refused (`binary_not_pinned`), and a binary whose digest changed
  is refused (`binary_digest_mismatch`) before secrets decrypt or any child
  spawns. The child starts from an empty environment: a few
  plumbing names (`PATH`, `HOME`, `LANG`, ...), the spec's `env`, and its
  injected secrets. It never inherits the hub's environment, so
  `UA_MANAGED_SECRET_KEY` and agent tokens stay out of it. Its stderr is
  discarded. It runs in its own process group, and the whole group is killed
  after every call, on success, error or timeout.
- **Redaction.** Every injected secret is removed from the result and from
  any error text: the raw value; its percent-encoding and hex in either case;
  its base64 (standard or URL-safe, padded or not) at all three byte offsets,
  so it is found inside a larger blob such as `Basic base64("user:" + v)`;
  each of these with whitespace ignored, so a value split by spaces or line
  breaks is found; and any substring of one of these forms at least
  `max(12, len/2)` long (a partial echo). A shorter fragment (at least
  `max(8, len/3)`) that remains, or a value split across text blocks or
  string values, cannot be redacted cleanly: the result is withheld and comes
  back as `is_error: true, withheld: true` with a fixed message (ledger
  outcome `withheld`); an error message is replaced the same way. Redaction
  happens before the size cap, so a cut can never leave part of a credential.
- **Bounds.** Arguments are at most 64 KB. A stdio message (one line) is at
  most 1 MiB and a stdio call reads at most 4 MiB. An HTTP JSON body or SSE
  event is at most 1 MiB. The returned content is capped at 256 KB
  (`truncated: true`). Every call has the server's timeout.
- **Untrusted output.** Downstream text is data written by someone else. The
  result carries the hub's `trust` marker.
- **Logs.** rmcp logs whole requests and responses at debug and trace. The
  `ua` binary drops rmcp events below info after `UA_LOG` is parsed, so no
  directive (not even `rmcp::service=debug`) brings them back.
- **Evidence.** Every gateway call, refused or not, appends exactly one
  `agent.mcp_gateway.call` event: action, server, tool, access, caller,
  argument and result sizes, outcome, latency and any approval id. The event
  never holds the arguments, the result or a secret.

## Limits

- Each call opens a fresh session: a `2026-07-28` stdio server starts once per
  call, while an older `initialize`-only stdio server starts twice (once for
  the bounded `server/discover` probe, then restarted after a fresh
  `binary_sha256` check for `initialize`).
- On `2026-07-28` Streamable HTTP servers, a tool whose input schema declares
  `x-mcp-header` requires selected arguments to be copied into `Mcp-Param-*`
  headers. The client only learns those annotations from `tools/list`, which
  the gateway fetches before `call_tool` only for tools pinned in `tool_sha256`;
  an unpinned tool using `x-mcp-header` can therefore be refused by the
  downstream server.
- A `2026-07-28` downstream server that answers `tools/call` with
  `input_required` or starts an async task fails with `transport_error`: the
  gateway makes one attempt and does not continue multi-round or task
  interactions, preserving one-shot approval binding for writes.
- `tool_sha256` pins what the downstream server advertises in `tools/list`
  (catching description and schema rug-pulls before `call_tool`), not what the
  remote implementation actually executes at runtime.
- Pinning is opt-in per catalogued tool: an unpinned tool has no rug-pull
  protection (`mcp_gateway` `action: "list"` omits `pinned_sha256` for unpinned
  tools), so any server whose tools can write or execute should pin them.
- Stdio `binary_sha256` pins the executable file at `command` itself, not
  shared libraries or script files passed in `args` to a generic interpreter
  (such as `node` or `python3`), and cannot close a concurrent filesystem
  swap between the pre-spawn hash and `execve`. Point `command` at a
  self-contained binary or an executable script in a directory unprivileged
  processes cannot write.
- Policy `rate_limit` and `cooldown` rules count `tool_calls` rows. Those rows
  carry the tool name `mcp_gateway`, so rate-limit `mcp_gateway` itself; a
  rate limit on `mcp_gateway.<server>.<tool>` never trips.
- The public relay (`relay_manage`) loads its GitHub token from the same
  store, bound to consumer `relay:github`; see [relay.md](relay.md).

## Hub MCP server: resources and prompts

When built with the `mcp-server` feature, the hub's own MCP server (`/mcp`
Streamable HTTP and `ua mcp` stdio) advertises `tools`, `resources`, and
`prompts`. Every resource read and prompt lookup routes strictly through
`Registry::call` inside the caller's `SessionGrant` scope — never reading
SQLite directly — so profile visibility, session grants, organization
isolation, memory visibility fences, skill yank enforcement, and `tool_calls`
auditing apply identically to direct tool calls.

### Resources

Listings (`resources/list`, `resources/templates/list`) include only entries
whose backing tool is visible to the caller:

| URI / Template | Backing tool | MIME type |
|---|---|---|
| `ua://tasks/open` | `task_list` (`status="open"`, `fields="compact"`) | `application/json` |
| `ua://tasks/doing` | `task_list` (`status="doing"`, `fields="compact"`) | `application/json` |
| `ua://tasks/{id}/packet` | `session_packet` (`task_id`) | `application/json` |
| `ua://memory/recent` | `memory_list` (`limit=25`) | `application/json` |
| `ua://memory/{id}` | `memory_get` (`id`) | `application/json` |
| `ua://memory/search/{query}` | `memory_search` (`query`) | `application/json` |

### Prompts

Prompts expose reviewed, version-pinned organization skills under the naming
contract `skill:<name>@<version>` (positive integer version required):

- `prompts/list` checks `visible_to` for `skill_registry` first (returning an
  empty list when hidden so unauthorized profiles never learn skill names),
  invokes `skill_registry { action: "list" }` in the caller's organization,
  and omits yanked versions.
- `prompts/get` parses `skill:<name>@<version>` (failing closed with
  `-32602` on unpinned or malformed names) and invokes
  `skill_registry { action: "get", params: { name, version } }`, returning the
  hash-verified `SKILL.md` text as a single `user` prompt message. Missing or
  cross-organization skills fail with `-32002` (`not_found`), yanked versions
  fail with `conflict` (`reason_code: "yanked"`), and hidden profiles fail with
  `profile_denied` — matching `tools/call skill_registry` identically.
- `list_changed` notifications remain deferred until they can be scoped per
  organization and session grant.

### Protocol versions

`/mcp` serves MCP `2026-07-28` (sessionless `server/discover` and per-request
`_meta`) alongside legacy sessionful protocol versions (`2024-11-05` through
`2025-11-25` with `Mcp-Session-Id`). Mixed-mode requests (`MCP-Protocol-Version:
2026-07-28` paired with `Mcp-Session-Id`) fail closed with HTTP `400`
(`-32020`).

`mcp_protocol_2026_enabled` (`UA_MCP_PROTOCOL_2026_ENABLED`) defaults to `true`
and acts as an off-switch to restrict `/mcp` to `<= 2025-11-25`. New
connections fall back cleanly to `<= 2025-11-25` when it is off, but already
connected `2026-07-28` clients fail with HTTP `400` (`-32022`) until they
reconnect.

### Sessionless context handles

`mcp_stateless_handles_enabled` (`UA_MCP_STATELESS_HANDLES_ENABLED`) defaults
to `false`. When enabled on `/mcp` for `MCP-Protocol-Version: 2026-07-28`,
verified callers (excluding `uas_` session credentials, which keep their own
`cred:` anchor and fixed `acp-session` profile) may explicitly opt into a
server-minted, HMAC-SHA256-authenticated context handle (`uah_...`) by sending
`X-UA-Context-Handle: new` or by calling `profile_activate` or `session_start`
without a handle header. Purely stateless `server/discover`, `tools/list`, and
other `tools/call` requests without opt-in never mint handles or write rows to
`mcp_context_handles`.

Each caller holds at most one live handle at a time: repeating
`X-UA-Context-Handle: new` in the same process returns the existing live handle
in the `X-UA-Context-Handle` response header without creating a second row, and
after a hub restart explicit `X-UA-Context-Handle: new` and `profile_activate`
without a handle header fail closed with HTTP `409` (`-32020`) until the caller
presents its existing handle or it expires or is revoked. Plain `session_start`
without an `X-UA-Context-Handle` header after a hub restart runs without a
handle (no `X-UA-Context-Handle` response header, no new handle minted) and
adds a `context_handle_note` to the tool result noting that an active handle
already exists for the caller. Only SHA-256 digests (`hdl:<64-hex>`) are
persisted in SQLite (`mcp_context_handles`, `session_profiles`,
`approval_passes`), never raw handles; the HMAC signing key in
`mcp_handle_keys` is stored in the hub database (counted in the restore
credential inventory, same class as `ui_keys`), so the database file must stay
operator-only at rest. Presenting an invalid, tampered,
expired, revoked, or foreign `X-UA-Context-Handle` — or sending
`X-UA-Context-Handle` while the flag is disabled, or `X-UA-Session` on a
`2026-07-28` request — fails closed with HTTP `400` (`-32602`) rather than
falling back to the default profile. Unexpected storage errors while verifying
a handle fail closed with HTTP `500` (`-32603`) without evicting the live
in-memory cache entry. Calling `session_end`, running `ua restore
--revoke-sessions` (full or sessions-only/rehearsal mode), or transitioning an
agent via `agent_pause`, `agent_terminate`, `agent_retire`, or `agent_forget`
revokes matching active `hdl:` handles and immediately invalidates any
`hdl:`-anchored reusable approval pass. Limit: callers authenticated without a
registered `principal_id` (so `principal_digest` is `NULL`) cannot be matched
by `principal_digest` during agent lifecycle revocation; their handles still
revoke via `session_end`, `restore --revoke-sessions`, or idle/hard expiry.

### MRTR `input_required` approvals

`mcp_mrtr_approvals_enabled` (`UA_MCP_MRTR_APPROVALS_ENABLED`) defaults to
`false`. When enabled, `/mcp` maps `approval_required` tool outcomes to an MCP
`2026-07-28` Multi Round-Trip Request (SEP-2322) `input_required` response
**only** when all four conditions hold:

1. The HTTP request negotiated `MCP-Protocol-Version >= 2026-07-28` (legacy
   `< 2026-07-28` sessions and `ua mcp` stdio never emit `input_required`).
2. `mcp_mrtr_approvals_enabled` is `true`.
3. The request's `_meta["io.modelcontextprotocol/clientCapabilities"]`
   advertises URL-mode elicitation (`elicitation.url`).
4. `public_url` is configured and parses as a valid `http`/`https` base URL
   (without userinfo, query, or fragment). The approval URL is always built
   exclusively from `public_url` as `{public_url}/ui/approvals/{approval_id}`,
   never from `Host` or `X-Forwarded-Host`.

Whenever any condition is unmet, `/mcp` falls back to the standard
`CallToolResult::structured_error` (`approval_required`) payload. When a
request meets conditions 1–3 but `public_url` is unset or invalid, the hub
increments `mrtr_missing_public_url_fallbacks` and emits a structured
`tracing::warn!` log (without secrets or raw tokens) so operators can spot
missing `public_url` configuration.

Security and lifecycle guarantees:

- **`inputResponses` is never trusted as an approval.** Sending
  `inputResponses: { "<key>": { "action": "accept" } }` never authorizes a
  gated tool call; every retry re-enters `Registry::call` -> `approvals::gate`
  in SQLite and succeeds only if an independent authorized human resolved the
  exact approval row via `approval_resolve`. Sending `"decline"` or `"cancel"`
  ends the MRTR loop and returns `structured_error(approval_required)` without
  executing the tool.
- **Cryptographic `requestState` binding.** `requestState` is signed (not
  encrypted) via `rmcp::model::RequestStateCodec` (HMAC-SHA256) and carries
  only non-secret metadata (`{ approval_id, gate_tool, round, expires_at_ms }`),
  never raw tool arguments or secrets. Associated data binds
  `(org_id, owner_key, principal_digest, tool_name, keyed HMAC-SHA256 of
  canonicalized arguments)`. Any tampered, malformed, expired, cross-caller,
  cross-org, wrong-tool, or mutated-argument `requestState` — as well as any
  `requestState` sent on `< 2026-07-28` or while the flag is disabled — fails
  closed with JSON-RPC `-32602` (`"invalid or expired requestState"`) before
  re-entering `Registry::call`.
- **Bounds and replay safety.** `requestState` TTL is
  `min(approval_pass_ttl_hours, 15 minutes)` (900 seconds maximum), and MRTR
  rounds are capped at `3` (`MAX_MRTR_APPROVAL_ROUNDS = 3`; a still-pending
  round 3 falls back cleanly to `structured_error(approval_required)`).
  Replaying an unexpired `requestState` after the one-shot pass has been
  consumed never re-executes on the spent pass (`approvals::gate` parks a
  fresh pending approval).
- **Restart semantics.** The MRTR signing and argument-MAC keys are
  process-scoped CSPRNG keys zeroized on drop (zero database tables or startup
  writes). After a hub restart, any pre-restart `requestState` fails closed
  with `-32602`, while direct non-MRTR retries without `requestState` continue
  to succeed through `approvals::gate` once a human approves the row.

### `io.modelcontextprotocol/tasks` extension (SEP-2663)

`mcp_tasks_extension_enabled` (`UA_MCP_TASKS_EXTENSION_ENABLED`) defaults to
`false`. When enabled on `/mcp` for `MCP-Protocol-Version >= 2026-07-28`,
`server/discover` advertises `extensions["io.modelcontextprotocol/tasks"] = {}`
(legacy `initialize` and `ua mcp` stdio never advertise it and reject
`tasks/*` with `-32601` Method not found).

When a `2026-07-28` client declares `io.modelcontextprotocol/tasks` in its
per-request `_meta["io.modelcontextprotocol/clientCapabilities"].extensions` and
invokes a tool explicitly opted in via `ToolDef::task_eligible = true`, `/mcp`
materializes an asynchronous task (`resultType: "task"`) backed by the
tenant-scoped SQLite `mcp_tasks` index (`mcp_tasks.v1` +
`organization.v1.tools.mcp_tasks`) and returns `CreateTaskResult` only after
the `mcp_tasks` row is durably committed.

- **Curated eligible tool set.** Only long-running tools explicitly marked
  `task_eligible` may materialize a task: `dispatch_task`, `workflow_run`,
  `langgraph_workflow_run`, `run_cmd`, and `computation_execute`. Every other
  tool — including security-critical and synchronous tools (`approval_resolve`,
  `managed_secret_*`, `agent_token_*`, `org_*`, `profile_*`) — always runs
  synchronously and never materializes a task.
- **Bounds and capacity caps.** Default `ttlMs` is `300_000` (5 minutes) for
  `in_process` tasks and `3_600_000` (1 hour, matching the hard cap and harness
  run defaults) for durable `dispatch_run` and `workflow_run` tasks (`rmcp
  3.12.1` `CallToolRequestParams` does not carry a client-requested TTL field).
  `pollIntervalMs` is `1_000` (minimum `500`), and stored `result_json` /
  `error_json` payloads are capped at `256 KiB` (oversized results are wrapped
  in a compact `payload_too_large` structured error). Concurrent active
  (`working` / `input_required`) tasks are capped at **16** per caller
  (`owner_key`), **64** per organization, and **512** hub-wide; typed argument
  validation runs before touching capacity, and slot reservation runs
  atomically in SQLite (`insert_checked_returning_expired`) ahead of
  `Registry::start_deferred` so excess creation fails closed with JSON-RPC
  `-32000` (`resource_exhausted`) without consuming a one-time approval pass.
- **Tenant & caller isolation.** `mcp_tasks` stores only hashed `owner_key` and
  `principal_digest` (zero cleartext principal labels). `tasks/get`,
  `tasks/update`, and `tasks/cancel` enforce `(org_id, owner)` ownership;
  same-org operators may also cancel via `tasks/cancel`. Unknown, foreign, and
  cross-organization task IDs return an identical opaque `not_found` error
  (`RESOURCE_NOT_FOUND` `-32002`, mapped to `-32602` on `2026-07-28` per
  SEP-2164/SEP-2663) and never leak task existence.
- **Approval gate priority and `tasks/update` non-bypass.** Pre-execution
  admission, typed argument checks, and `approvals::gate` run before spawning
  background work (releasing any temporary reserved slot immediately if
  refused or pending), so unapproved or malformed calls retain zero active task
  slots. Inside background execution, durable `workflow_run` tasks that pause
  on a step approval (`status = 'pending-approval'`) transition to
  `input_required` with a URL elicitation to
  `{public_url}/ui/approvals/{approval_id}` when `public_url` is configured;
  non-workflow-resume tools (`dispatch_task`, `run_cmd`,
  `langgraph_workflow_run`, `computation_execute`) and `workflow_run` without
  `public_url` settle cleanly as `completed` with a `CallToolResult` structured
  `approval_required` error (`isError: true`) so clients receive `approval_id`
  and retry cleanly after approval instead of hanging in `input_required`.
  `tasks/update` **never** trusts client `inputResponses` as an approval
  decision; it only re-checks live SQLite approval state and uses an atomic
  compare-and-set (`input_required` -> `working`) to resume a backing
  `workflow_run` through `Registry::call` at most once after an independent
  human resolves the approval via `approval_resolve`.
- **Cooperative cancellation, audit trail, TTL expiry, and restart sweep.**
  `tasks/cancel` only marks `mcp_tasks` as `cancelled` once the underlying work
  has actually stopped: in-process workers and nested workflow steps (such as
  `run_cmd` under a policy rate limit) are cooperatively aborted and awaited
  even under policy reservations (killing child processes and recording
  `tool_calls` rows with outcome `cancelled`), `dispatch_run` backing checks
  the governed `dispatch_cancel` result (keeping the task active on
  approval/error so cancellation can be retried, and recording
  `"cancelled; node has not confirmed the stop"` on node dispatches with
  `cessation: "unknown"`), and `workflow_run` backing atomically cancels the
  active `workflow_runs` row/lease and transitions `mcp_tasks` in a single
  SQLite transaction (persisting `backing_id` as soon as the workflow run ID is
  proposed). Confirmed cancellations append an attributed org-scoped
  `mcp.task.cancelled` ledger event (recording `operator_override` when a
  same-org operator cancels another caller's task). On reads (`tasks/get`,
  `tasks/update`, `tasks/cancel`) and in the background reaper, durable
  `dispatch_run` / `workflow_run` tasks with a known `backing_id` refresh
  backing state **before** expiry (the capacity pre-insert sweep skips tasks
  with a `backing_id` so backing-state logic stays in one place, retrying once
  after a backed reconciliation if capacity is hit): `dispatch_runs` stay live
  while `claimed|launched|running`; `workflow_runs` stay live while `running`
  with an active worker or live lease (`workflows::lease_is_live`), while
  `pending-approval` with an approval row still `pending`, or while
  `pending-approval` with an `approved` row until the later of `expires_at`
  and `approval_resolved_at + ttl_ms` (and winning `tasks/update` CAS resets
  `expires_at = now + ttl_ms`). A paused workflow whose approval is `denied`,
  `revoked`, `expired`, `consumed`, or missing settles as `failed` (naming
  the state) only when checked inside the write transaction to still be
  `pending-approval` on that approval, freeing its capacity slot without
  failing a directly or concurrently resumed run; an abandoned lapsed-lease
  workflow or an `approved` workflow left unresumed past its resume deadline
  expires (re-checking liveness inside the write transaction) with `run_id` in
  the error so the durable run can still be resumed. Overdue `in_process` tasks (and durable tasks without
  a live backing run) transition to `failed` (firing active in-process
  cancellation tokens immediately), and expired terminal rows past retention
  are pruned both on read and by the background reaper (which runs regardless
  of `mcp_tasks_extension_enabled`). Only `ua serve`, after acquiring the serve
  lock, runs the startup sweep marking interrupted `in_process` `working` tasks
  — and durable `working` tasks with `backing_id IS NULL` — as `failed`
  (`"hub restarted while task was in progress"`), while leaving durable tasks
  with a recorded `backing_id` intact.

### OpenTelemetry MCP spans

When compiled with `--features otel` and enabled via `[telemetry].enabled = true`
([telemetry.md](telemetry.md)), the hub emits `SpanKind::Server` spans on
`target = "ua_server"` for `server/discover`, `tools/list`, `tools/call`,
`tasks/get`, `tasks/update`, `tasks/cancel`, `resources/list`,
`resources/templates/list`, `resources/read`, `prompts/list`, and `prompts/get`
using the pinned OpenTelemetry GenAI MCP semantic conventions (`1.39.0`,
resource schema URL `https://opentelemetry.io/schemas/1.39.0`):

- **Trace context propagation (SEP-414 + `#3041`).** For authenticated callers
  only (`!anonymous_kind(id.kind)`), `/mcp` extracts W3C `traceparent` and
  `tracestate` from JSON-RPC `params._meta` first and falls back to HTTP
  headers when `_meta` lacks a valid `traceparent`. Anonymous and refused
  requests never continue a caller-supplied trace. Child `execute_tool
  {gen_ai.tool.name}` spans inherit the handler's MCP server span.
- **Span names and attributes.** Spans emit `otel.name` (`"{mcp.method.name}
  {target}"` when a low-cardinality target exists, otherwise
  `"{mcp.method.name}"`), `mcp.method.name`, `mcp.protocol.version`,
  `ua.mcp.mode` (`"sessionful"` or `"sessionless"`), sanitized
  `jsonrpc.request.id` (printable ASCII, <= 64 chars), `gen_ai.operation.name`
  and `gen_ai.tool.name` (`"<unknown>"` for unregistered names),
  `gen_ai.prompt.name` (validated `skill:<name>@<version>` or `"<invalid>"`),
  `mcp.resource.uri` (template/route URI only, or `"<unknown>"`), optional
  `ua.mcp.mrtr_round`, optional bounded `ua.mcp.task_status`
  (`"working"`, `"input_required"`, `"completed"`, `"failed"`, or `"cancelled"`),
  and bounded `error.type` codes.
- **Strict redaction.** `mcp.session.id` emits only a non-reversible 16-hex
  SHA-256 correlation digest (or is omitted when no session/handle is active).
  Raw `Mcp-Session-Id`, raw `X-UA-Context-Handle`, raw `requestState`, tool
  arguments and results, task payloads and IDs, raw `resources/read` query
  strings or paths, credentials, and raw error text are never exported, and
  `rmcp` spans remain excluded from the export target allowlist.
