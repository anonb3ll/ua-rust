# Telemetry and OpenTelemetry export

> **Status.** Governed tool spans (S1) and opt-in OTLP/HTTP trace export
> (S2, task #3004).

`ua` exposes structured tool-execution telemetry that plugs into standard
OpenTelemetry backends (Langfuse, Datadog, Grafana Tempo, Honeycomb, or an
operator's SIEM via an OpenTelemetry Collector) using the OpenTelemetry GenAI
Semantic Conventions over OTLP/HTTP-protobuf.

## 1. Goals and non-goals

### Goals

- **Interoperate via standard OTLP/HTTP-protobuf.** Export traces to any
  OpenTelemetry-compatible collector or APM backend without introducing a
  custom wire protocol or competing with downstream observability platforms.
- **Off by default at compile time and runtime.** Export support lives behind
  an optional `otel` Cargo feature (not in default features) and is further
  gated at runtime by `[telemetry].enabled = false`
  ([design-principles.md](design-principles.md), principle #11).
- **Zero overhead when disabled.** Builds without `--features otel` compile in
  no OpenTelemetry crates, no exporter tasks, and no subscriber reload layer.
  Builds with `--features otel` and `[telemetry].enabled = false` install an
  inert reload slot and perform no span serialization, background batching, or
  outbound network I/O.
- **Governed `execute_tool` spans from one call path.** Every tool invocation
  runs through `Registry::call` or `Registry::run_read`
  ([design-principles.md](design-principles.md), principle #1), so MCP, HTTP,
  Control Center UI, CLI, stdio, Slack, and internal callers emit identical
  span shapes and governance attributes.
- **Strict privacy and egress boundaries.** Tool arguments, tool results, raw
  error strings, and credentials never leave the process in telemetry, and all
  collector HTTP traffic flows through `ua-ingress`
  ([design-principles.md](design-principles.md), principle #3).

### Non-goals

- **No LLM inference spans.** Per
  [design-principles.md](design-principles.md) principle #9 (*"The hub governs;
  agents do the work. The hub makes no model calls."*), the hub never emits
  `chat`, `text_completion`, or model-invocation `gen_ai.*` spans, token usage
  counts, or prompt/completion bodies. Upstream agent harnesses own model-call
  spans and correlate hub tool executions via W3C Trace Context propagation.
- **No built-in trace storage, query API, or dashboard UI.** The SQLite
  `tool_calls` table and hash-chained ledger remain the hub's authoritative
  audit record; OpenTelemetry export is a live operational feed to external
  collectors, not a replacement for the ledger.
- **No gRPC (`tonic`) exporter and no unguarded HTTP client.** OTLP/gRPC is out
  of scope because it would bypass `ua_ingress::Outbound` and fail the
  workspace egress dependency ratchet.
- **No silent activation from ambient environment variables.** Export is
  normatively gated on explicit `[telemetry].enabled = true` (or
  `UA_TELEMETRY_ENABLED=true`). Setting `OTEL_EXPORTER_OTLP_ENDPOINT` or
  `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` alone in a shell or container never
  activates outbound network traffic (see [Section 5](#5-configuration-lifecycle-reload-and-observability)
  and [Section 6](#6-delivery-slices-and-resolved-decisions)).

## 2. GenAI semantic conventions mapping

### Span hierarchy and context propagation

```text
[Upstream agent trace (external)]
  ├── HTTP API routes: W3C traceparent / tracestate on HTTP headers
  │     └── HTTP server span (SpanKind::Server, custom INFO TraceLayer in ua-server)
  │           └── execute_tool {gen_ai.tool.name} (SpanKind::Internal, ua-tools)
  │                 └── Downstream handler work (store queries, approvals, guarded egress)
  └── Streamable HTTP MCP (/mcp): SEP-414 params._meta traceparent/tracestate, else HTTP headers
        └── {mcp.method.name}[ {target}] (SpanKind::Server, UaMcp handlers in ua-server)
              └── execute_tool {gen_ai.tool.name} (SpanKind::Internal, ua-tools)
                    └── Downstream handler work (store queries, approvals, guarded egress)
```

1. **Outer HTTP server span (`SpanKind::Server`, S2).** HTTP API requests
   arrive through `tower_http::trace::TraceLayer` in
   `crates/ua-server/src/lib.rs`. On `main`, `TraceLayer::new_for_http()` emits
   a default `DEBUG`-level span that records the raw `uri` including query
   strings (such as `GET /login/link?token=...` in
   `crates/ua-server/src/login.rs`), which would both be dropped by the
   `INFO`-and-above OTel allowlist (§3.3) and violate query-string redaction if
   raised to `INFO` as-is. In S2, replace the default span maker with a custom
   `make_span_with` that opens an `INFO`-level span recording **only** the HTTP
   method and matched route template (`MatchedPath` / path without query
   string). When the `otel` feature and runtime export are enabled, that
   middleware extracts W3C `traceparent` and `tracestate` headers (via
   OpenTelemetry's `TraceContextPropagator`) and attaches the extracted parent
   context to the outer request span. Invalid or absent trace headers are
   ignored and start a fresh root trace.
2. **MCP span propagation (S1 stdio/in-process + S2 Streamable HTTP).**
   `UaMcp::call_tool` (as well as `read_resource`, `list_prompts`, and
   `get_prompt`) dispatches governed calls through `UaMcp::invoke` in
   `crates/ua-server/src/mcp.rs`, which spawns each call onto
   `self.state.calls` (`tokio_util::task::TaskTracker::spawn`) so graceful
   shutdown drains in-flight calls.
   - **Why `Span::current()` alone does not link `/mcp`:** the hub mounts
     `StreamableHttpService` with `LocalSessionManager` and
     `with_legacy_session_mode(true)` (`crates/ua-server/src/mcp.rs:553-563`),
     which makes sessions stateful. `rmcp` spawns each session worker with a
     bare `tokio::spawn` (uninstrumented), and subsequent `tools/call` POSTs
     reach `UaMcp::invoke` over the session channel rather than inside the
     axum HTTP request span. Inside `UaMcp::invoke`, `tracing::Span::current()`
     is therefore **not** the HTTP request span.
   - **S1 (ambient span preservation for stdio / in-process callers):**
     instrumenting `self.state.calls.spawn(call)` with
     `.instrument(tracing::Span::current())` (matching the existing
     `tokio::spawn(scoped.instrument(tracing::Span::current()))` in
     `crates/ua-tools/src/registry.rs`) preserves parent-child linkage for
     stdio and in-process callers and prevents `calls.spawn` from detaching
     from any span opened inside `invoke`.
   - **S2 + MCP `2026-07-28` SEP-414 W3C trace extraction (`attach_mcp_parent`):**
     Every `UaMcp` handler (`discover`, `list_tools`, `call_tool`, `get_task`,
     `update_task`, `cancel_task`, `list_resources`, `list_resource_templates`,
     `read_resource`, `list_prompts`, `get_prompt`) opens an `INFO`-level
     `SpanKind::Server`
     span on `target = "ua_server"` and runs its body (including
     `self.state.calls.spawn(call.instrument(Span::current()))` in
     `UaMcp::invoke`) inside that span so `execute_tool` inherits it directly.
     For authenticated HTTP callers only (`!anonymous_kind(id.kind)`, `#3041`),
     `attach_mcp_parent` checks JSON-RPC `params._meta.traceparent` (and
     optional `params._meta.tracestate`, SEP-414) first and falls back to the
     per-request HTTP `Parts` headers (`HeaderExtractor`) when `_meta` lacks a
     valid `traceparent`. Anonymous and refused callers never continue a
     caller-supplied trace.
3. **Tool span (`SpanKind::Internal`).** Emitted inside
   `Registry::call_scoped` and `Registry::run_read` in
   `crates/ua-tools/src/registry.rs`. Its OpenTelemetry span name follows the
   GenAI semantic convention `execute_tool {gen_ai.tool.name}` (for example,
   `execute_tool task_claim`). Every pre-execution check (admission, profile
   overlay, policy evaluation, `pre_gate`, approval gate) and handler execution
   is covered by this span, and governance attributes are recorded on it as
   decisions resolve.

### Standard GenAI and OpenTelemetry attributes

| Attribute | Type | Source / rule |
|---|---|---|
| `otel.name` | `string` | `"execute_tool {gen_ai.tool.name}"` (OpenTelemetry span display name). |
| `otel.kind` | `string` | Constant `"internal"`. |
| `otel.status_code` | `string` | `"OK"` on `Ok`, `"ERROR"` on `Err(err)`. Mapped cleanly to OpenTelemetry span status via `tracing-opentelemetry` in S2 without adding OpenTelemetry crates to S1. |
| `otel.status_message` | `string` | `err.code()` on `Err(err)` (never `err.to_string()`). Omitted on `Ok`. |
| `gen_ai.operation.name` | `string` | Constant `"execute_tool"`. |
| `gen_ai.tool.name` | `string` | `def.name` (the registered tool name). |
| `gen_ai.tool.type` | `string` | `"extension"` when `def.name == "mcp_gateway"` (invoking a registered downstream MCP server); `"function"` for all built-in hub tools. |
| `gen_ai.agent.id` | `string` | `caller.principal_id` **only** when `caller.principal_kind` is `Some(PrincipalKind::Agent \| PrincipalKind::Node \| PrincipalKind::System)` (`agents.agent_id`, `nodes.node_id`, or system principal id). **Omitted** when `principal_kind` is `Some(PrincipalKind::User)` or `None` so human/person `users.id` values (for example from Control Center UI sessions) are never exported as `gen_ai.agent.id`. |
| `gen_ai.agent.name` | `string` | `caller.label` **only** when `caller.kind` is `ActorKind::Agent` or `ActorKind::System`. **Omitted** for `ActorKind::Human`, `ActorKind::Person` (member), and `ActorKind::Anonymous` so personal/human identifiers and unauthenticated local labels are never exported as agent names. |
| `error.type` | `string` | Exact `err.code()` (stable `UaError::code()` string: `invalid_argument`, `not_found`, `denied`, `approval_required`, `conflict`, `unauthenticated`, `not_implemented`, `internal`). Omitted on `Ok`. |

### Hub governance attributes (`ua.*`)

| Attribute | Type | Source / rule |
|---|---|---|
| `ua.org.id` | `string` | `caller.org_id` (the verified organization scope of the call). Starts unset on span creation and is recorded once `Registry::admit` resolves the caller (or recorded from the incoming verified `caller.org_id` on early refusal inside `admit`). |
| `ua.caller.kind` | `string` | Serialized `ActorKind` (`agent`, `human`, `system`, `anonymous`, `person`). |
| `ua.caller.profile` | `string` | Post-overlay `caller.profile` resolved during `Registry::admit`. Starts unset (`tracing::field::Empty`) on span creation and is recorded once `admit` resolves the overlay; if a call is refused inside `admit` before overlay resolution completes, `ua.caller.profile` records the pre-overlay session profile on early refusal or remains unset (never an unapplied overlay). |
| `ua.transport` | `string` | Serialized `Transport` (`stdio`, `http`, `mcp`, `cli`, `ui`, `internal`, `slack`). |
| `ua.tool.family` | `string` | `def.family` (tool family name). |
| `ua.tool.action` | `string` | Routed action name for consolidated tools (from `Route::recorded` / action dispatch). Omitted when the tool has no routed action. |
| `ua.tool.read_only` | `bool` | `def.read_only`. |
| `ua.tool.always_gated` | `bool` | `def.always_gated`. |
| `ua.tool.page_skip` | `bool` | Optional internal diagnostic (`skip_eligible(...)`): `true` when a read-only UI page read skips writing a `tool_calls` row (allows reconciling OTel span counts against `tool_calls` rows; omitted on early refusal before execution). |
| `ua.outcome` | `string` | Bounded 4-value terminal enum: `"ok"` (`Ok`), `"approval_required"` (`UaError::ApprovalRequired`), `"denied"` (`UaError::Denied`), or `"error"` (all other `UaError` variants). The exact `UaError::code()` is always carried separately on `error.type`. |
| `ua.error.reason_code` | `string` | `err.reason_code()` when present (e.g. `approval_denied`, `role_read_only`, `stale_fence`, `tool_deferred`). Omitted when `None`. |
| `ua.policy.rule` | `string` | **Optional.** Matched policy rule name/id when policy evaluation matches a rule. Populated in **S2** once `Registry::admit` returns the matched rule ID; **omitted in S1** and whenever no rule matched. |
| `ua.approval.gated` | `bool` | `plan.gated` (whether an approval gate applied to the call). |
| `ua.approval.outcome` | `string` | `"pass"`, `"pending"`, or `"denied"` (from `GateOutcome` or handler-raised `UaError::ApprovalRequired`). Omitted when `ua.approval.gated == false`. |
| `ua.approval.id` | `int` | Approval row id when an approval gate passed, parked (`pending`), or denied the call. Omitted when no approval row was involved. |

### MCP server span attributes (`1.39.0`)

`crates/ua-server/src/telemetry.rs` pins the OpenTelemetry Semantic Conventions
revision via `OTEL_MCP_SEMCONV_VERSION = "1.39.0"` and attaches
`OTEL_SEMCONV_SCHEMA_URL = "https://opentelemetry.io/schemas/1.39.0"` to the
exported `Resource`. Each instrumented `UaMcp` handler emits:

| Attribute | Type | Source / redaction rule |
|---|---|---|
| `otel.name` | `string` | `"{mcp.method.name} {target}"` when a low-cardinality target exists (`tools/call <registered_tool>`, `prompts/get <validated_prompt>`, `resources/read <template_uri>`), else `"{mcp.method.name}"`. |
| `otel.kind` | `string` | Constant `"server"`. |
| `mcp.method.name` | `string` | Exact JSON-RPC method (`server/discover`, `tools/list`, `tools/call`, `tasks/get`, `tasks/update`, `tasks/cancel`, `resources/list`, `resources/templates/list`, `resources/read`, `prompts/list`, `prompts/get`). |
| `mcp.protocol.version` | `string` | Effective negotiated version (`"2025-06-18"`, `"2025-11-25"`, `"2026-07-28"`, ...). |
| `ua.mcp.mode` | `string` | `"sessionful"` (legacy `< 2026-07-28`) or `"sessionless"` (`>= 2026-07-28`). |
| `jsonrpc.request.id` | `string` | Stringified JSON-RPC `id`, stripped of control/non-ASCII characters and capped at 64 chars. |
| `mcp.session.id` | `string` | Non-reversible 16-hex SHA-256 correlation digest when a session or verified context handle is active; omitted otherwise. Never raw `Mcp-Session-Id` or `X-UA-Context-Handle`. |
| `gen_ai.operation.name` | `string` | `"execute_tool"` on `tools/call`; omitted on other MCP methods. |
| `gen_ai.tool.name` | `string` | Registered tool name on `tools/call`, or `"<unknown>"` when unregistered. |
| `gen_ai.prompt.name` | `string` | Validated `skill:<name>@<version>` on `prompts/get`, or `"<invalid>"` on parse/character failure. |
| `mcp.resource.uri` | `string` | Static route or template URI only on `resources/read` (e.g. `"ua://memory/search/{query}"`, `"ua://vault/notes/{path}"`), or `"<unknown>"`. Never raw query strings, memory IDs, or vault paths. |
| `ua.mcp.mrtr_round` | `int` | Optional MRTR approval round number when `input_required` or `requestState` is active. |
| `ua.mcp.task_status` | `string` | Optional bounded SEP-2663 task status (`"working"`, `"input_required"`, `"completed"`, `"failed"`, or `"cancelled"`) on `tools/call` task materialization and `tasks/*`. Never exports task payloads or task IDs. |
| `error.type` | `string` | Bounded `UaError::code()` or static JSON-RPC error code name (never raw error text). |

Where OpenTelemetry Semantic Conventions `1.39.0` suggests `error.type = "tool_error"`,
`ua-server` records its bounded `UaError::code()` (or static JSON-RPC error code
name) so collectors keep fine-grained error classification without raw error text.

### Resource attributes

The OpenTelemetry `Resource` attached to exported telemetry records schema URL
`https://opentelemetry.io/schemas/1.39.0` (`OTEL_SEMCONV_SCHEMA_URL`) and
contains only:

| Resource attribute | Value |
|---|---|
| `service.name` | Configured `[telemetry].service_name` (default `"ua-rust"`). |
| `service.version` | `env!("CARGO_PKG_VERSION")`. |

Hostnames (`host.name`), OS user names (`process.owner`), command-line
arguments (`process.command_args`), executable paths, and environment dumps are
omitted by default so local machine topology and paths are not leaked to
external collectors.

### Optional future metrics (low-cardinality contract)

Metrics export is not required for S1 or S2, but any future OTel metrics
instruments (`ua.tool.call.duration` histogram in seconds and
`ua.tool.call.total` monotonic counter) must obey a strict low-cardinality
attribute allowlist:

- **Allowed metric attributes:** `gen_ai.tool.name`, `gen_ai.tool.type`,
  `ua.tool.family`, `ua.transport`, `ua.caller.kind`, `ua.caller.profile`,
  `ua.outcome`, `error.type`.
- **Forbidden metric attributes:** `ua.approval.id`, `gen_ai.agent.id`,
  `gen_ai.agent.name`, `ua.org.id`, `ua.policy.rule`, and any unbounded or
  per-entity identifier. Keeping these off metric dimensions prevents time
  series cardinality explosion and cross-tenant metric key leakage.

## 3. Hard privacy and secret-redaction invariants

These invariants are mandatory across every slice and are verified by unit
tests in S1 and S2:

1. **Arguments and results are permanently forbidden.**
   `gen_ai.tool.call.arguments` and `gen_ai.tool.call.result` are **never**
   recorded on any span or event, with no opt-in configuration flag. Tool
   arguments may carry secrets (`ToolDef::secret_args`, such as
   `managed_secret_set` and `github_credential_set`), and tool results contain
   vault notes, organizational memories, source files, and downstream MCP
   payloads.
2. **No human identifiers, raw error strings, or request metadata leaks.**
   - **Non-human principals only on `gen_ai.agent.*`:** `gen_ai.agent.id` is
     emitted **only** when `caller.principal_kind` is
     `Some(PrincipalKind::Agent | PrincipalKind::Node | PrincipalKind::System)`
     — **never** for `PrincipalKind::User` (human/person `users.id` from
     Control Center UI sessions). Likewise, `gen_ai.agent.name` is emitted
     **only** for `ActorKind::Agent | ActorKind::System` — never for
     `ActorKind::Human`, `ActorKind::Person`, or `ActorKind::Anonymous`.
   - Never attach `err.to_string()` or `format!("{err:?}")` to span attributes,
     `otel.status_message`, or events; only `err.code()` and
     `err.reason_code()` are exported.
   - Never attach URL query strings, HTTP `Authorization`, `Cookie`,
     `X-API-Key`, or other credential headers, raw `caller.session_key`, raw
     `Mcp-Session-Id`, raw `X-UA-Context-Handle`, raw MRTR `requestState`, or
     raw `resources/read` query/path parameters.
   - HTTP server spans record only the HTTP method and matched route template
     without query strings (preventing leaks such as `/login/link?token=...`).
3. **Explicit target allowlist for OTel export.**
   The `tracing_opentelemetry` layer is filtered by an explicit target
   allowlist rather than inheriting `UA_LOG`:
   - Allowed targets (at `INFO` and above only): `ua_tools`, `ua_server`,
     `ua_store`, `ua_ingress`, `ua_core`, and `tower_http`.
   - Because only those targets are admitted, third-party protocol crates that
     log raw MCP payloads or Slack Socket Mode connection tickets (`rmcp`,
     `tungstenite`, `tokio_tungstenite`) can never enter the OTel pipeline
     regardless of `UA_LOG` directives. Meanwhile, the local stderr log layer
     in `crates/ua-cli/src/main.rs` continues to enforce `CAPPED_TARGETS`
     (dropping `DEBUG`/`TRACE` from those crates).
4. **Environment-only collector credentials.**
   Collector authentication headers (`UA_TELEMETRY_OTLP_HEADERS`, falling back
   to `OTEL_EXPORTER_OTLP_HEADERS`) are read from the process environment into
   `secrecy::SecretString` values. They are rejected if placed in `config.toml`
   (`deny_unknown_fields`), excluded from Figment's `UA_` configuration merge,
   and never serialized by `ua config`.
5. **Origin-only endpoint logging.**
   Any log line, warning, `system_doctor` finding, or `ua doctor` line that
   mentions the configured collector endpoint redacts it through a shared
   `redact_url_origin` helper (scheme, host, and port only; path, query string,
   and userinfo stripped). Because `redact_url_origin` is currently private in
   `crates/ua-tools/src/families/observability.rs`, S2 moves this pure
   string/URL helper into `ua-core` so `ua-tools`, `ua-server`, and `ua-cli`
   share one implementation and test vector.
6. **Self-tracing suppression.**
   The custom OTLP HTTP exporter runs inside OpenTelemetry's context
   suppression guard so exporting a batch of spans never generates nested HTTP
   or `ua_ingress` telemetry spans that recurse back into the exporter.
7. **Fail-open, non-blocking export.**
   Spans flow through a bounded `BatchSpanProcessor` with bounded queue size
   and export timeout. If the collector is unreachable, slow, or rejects a
   batch, spans are dropped rather than blocking tool execution or failing
   governed calls. Export failures emit a rate-limited `tracing::warn!` (origin
   and error class only, never header values or payloads) and update an atomic
   health counter surfaced by `system_doctor`.
8. **Operator-only `[telemetry]` configuration and hub-wide feed.**
   Even without arguments or results, exported spans reveal the operational
   shape of every governed call (`ua.org.id`, `gen_ai.agent.name`, tool names,
   policy rule, approval outcomes and ids, transport, and profile). An
   agent-writable collector setting would therefore act as a covert
   exfiltration channel. Accordingly:
   - The `[telemetry]` configuration sub-table and `UA_TELEMETRY_*` environment
     variables are **operator-only**: loaded exclusively from the operator's
     `config.toml` and process environment.
   - No governed MCP tool, HTTP API endpoint, `config_revisions` agent write
     path, or per-organization configuration may mutate, enable, or redirect
     `[telemetry]`.
   - Enabling or changing `[telemetry]` on a running hub is a **red-tier**
     operator configuration change.
   - OpenTelemetry export is a single **hub-operator operational feed** with no
     per-organization collector split; in a multi-organization hub, the
     operator's collector receives spans for every organization (tagged with
     `ua.org.id`). S2 documents this tenant-visibility boundary in
     [organization.md](organization.md).

## 4. Egress and SSRF boundary (`ua-ingress`)

All outbound collector traffic must pass through `ua-ingress`
([ingress.md](ingress.md)), obeying the same SSRF, redirect, proxy, and
credential-transport rules as every other outbound integration in `ua-rust`.

### Transport choice: OTLP/HTTP-protobuf only

- Use `opentelemetry-otlp` with `default-features = false` and `http-proto`
  encoding, supplying a custom `opentelemetry_http::HttpClient` implementation
  backed by `ua_ingress::Outbound::pinned(policy::OTLP_EXPORTER, &endpoint)`.
- Do **not** enable `reqwest-client`, `reqwest-blocking-client`, `hyper-client`,
  or `grpc-tonic` features on `opentelemetry-otlp`. This keeps `reqwest`,
  `tonic`, and any other third-party HTTP/gRPC client out of the non-`ua-ingress`
  dependency graph so the two-way egress ratchets in
  `crates/ua-ingress/tests/it/ingress_guard.rs` (`ALLOWED_EGRESS_DEPS`,
  `ALLOWED_TRANSITIVE_EGRESS`, and source-level client checks) stay green
  without adding exemptions.

### Crate placement

`crates/ua-ingress/tests/it/dependencies.rs` enforces that only `ua-tools` and
`ua-server` may depend on `ua-ingress` (`ua-cli` and `ua-core` cannot). The
OTLP exporter and `Outbound`-backed `HttpClient` therefore live in `ua-server`
(for example, `crates/ua-server/src/telemetry.rs`), which:

- Already depends on `ua-ingress` and owns the HTTP `TraceLayer` / W3C header
  extraction;
- Is already depended on by `ua-cli`, so `ua-cli` invokes a small constructor
  function in `ua-server` that returns only an **opaque handle** (activate /
  flush / shutdown) — keeping `ua-cli` independent of `ua-ingress` and
  preventing `opentelemetry` types from leaking into `ua-cli`'s public surface
  or pinning its dependency graph; and
- Avoids growing `ua-tools` (per [design-principles.md](design-principles.md)
  principle #8).

### `policy::OTLP_EXPORTER` specification

Add `pub const OTLP_EXPORTER: Policy` in `crates/ua-ingress/src/policy.rs`,
placed in `ua_ingress::policy::RELAXED` (never in public `POLICIES`, so
`Outbound::named` and `policy::lookup` refuse it) and registered with its single
consumer file in `EXCEPTION_POLICIES` in
`crates/ua-ingress/tests/it/ingress_guard.rs`:

| Field | Value | Rationale |
|---|---|---|
| `name` | `"telemetry.otlp_exporter"` | Stable policy identifier for logs and errors. |
| `schemes` | `Schemes::HttpOrHttps` | Allows `https://` for remote collectors and `http://` for local loopback (or unauthenticated private-network) collectors. |
| `hosts` | `Hosts::Any` | Collector host is operator-configured and pinned to one origin by `Outbound::pinned`. |
| `default_port_only` | `false` | Standard OTLP/HTTP listens on port `4318` or a custom port. |
| `addresses` | `Addresses::OperatorConfigured` | Permits public, loopback, and private-network (RFC 1918, shared address space, ULA) collectors configured by the operator, while unconditionally blocking cloud metadata (`addr::is_cloud_metadata`), link-local, unspecified, multicast, broadcast, documentation, and reserved ranges at both DNS lookup and peer connect. |
| `max_redirects` | `0` | Required for `OperatorConfigured`; a collector response must never redirect telemetry payloads or headers to another origin. |
| `allow_scheme_downgrade` | `false` | Never downgrade `https://` to `http://`. |
| `accept_invalid_certs` | `false` | TLS certificate validation is always enforced. |
| `max_body_bytes` | `64 * 1024` (64 KiB) | Caps the collector's `ExportTraceServiceResponse` body. |
| `connect_timeout` | `5s` | Bounded TCP + TLS connect budget. |
| `request_timeout` | `10s` | Bounded single-batch export budget. |
| `total_timeout` | `10s` | Matches `request_timeout` (no redirects). |

Ambient proxy variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`) are ignored
automatically because `ua_ingress::Outbound` configures `no_proxy`.

### Cleartext secret protection

Every header parsed from `UA_TELEMETRY_OTLP_HEADERS` /
`OTEL_EXPORTER_OTLP_HEADERS` is attached to each export request through
`ua_ingress::Request::secret_header`. `ua-ingress` enforces that a request
carrying any secret header over plain `http://` to a non-loopback address fails
closed with `OutboundError::CleartextSecret` (both on IP literals and after DNS
resolution), while permitting local development collectors on loopback
(`http://127.0.0.1:4318` and `http://[::1]:4318`). Any authenticated remote
collector (including one on a private network) must use `https://`.

## 5. Configuration, lifecycle, reload, and observability

### `[telemetry]` configuration schema (operator-only)

In `crates/ua-core/src/config.rs`, add a `TelemetryConfig` sub-table nested
under `Config::telemetry` following the `MemoryConfig` pattern
(`#[serde(default, deny_unknown_fields)]`). `[telemetry]` is **operator-only**:
loaded exclusively from the operator's `config.toml` and `UA_TELEMETRY_*`
environment variables, and unreachable/unwritable from any governed MCP tool,
`config_revisions` agent write path, or per-organization setting:

```toml
[telemetry]
enabled = false
# otlp_endpoint = "https://otlp.example.com:4318/v1/traces"
service_name = "ua-rust"
export_timeout_ms = 5000
sample_ratio = 1.0
```

- `enabled: bool` — default `false`. Must be set explicitly (`true` in
  `config.toml` or `UA_TELEMETRY_ENABLED=true`) to activate export; ambient
  `OTEL_*` variables alone never turn export on.
- `otlp_endpoint: Option<String>` — collector URL. Endpoint normalization
  follows the OTLP/HTTP specification while preserving the pinned origin:
  - Signal-specific `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` is used **verbatim**
    (never append `/v1/traces`, so collectors serving traces on a custom path
    work as configured).
  - Generic base `OTEL_EXPORTER_OTLP_ENDPOINT` appends `/v1/traces` when it
    does not already end in `/v1/traces`.
  - `[telemetry].otlp_endpoint` and `UA_TELEMETRY_OTLP_ENDPOINT` are used
    verbatim when a non-empty signal path is present, and append `/v1/traces`
    only when given a bare origin (empty or `/` path).
- `service_name: String` — default `"ua-rust"`.
- `export_timeout_ms: u64` — default `5000`, validated within `100..=10_000` so
  it stays within `policy::OTLP_EXPORTER`'s `request_timeout`.
- `sample_ratio: f64` — default `1.0`, validated within `0.0..=1.0`, backed by
  `ParentBased(TraceIdRatioBased)` so upstream agent trace sampling decisions
  are always respected.
- Collector auth headers are **not** fields of `TelemetryConfig`. Putting
  `otlp_headers` in `config.toml` fails deserialization via
  `deny_unknown_fields`.

### Environment variables and precedence

Configuration merges via Figment using an explicit allowlist matching
`UA_MEMORY_`:

- Top-level `Env::prefixed("UA_").ignore(...)` ignores `"telemetry_otlp_headers"`
  (alongside existing ignored secret/table keys).
- Nested `Env::prefixed("UA_TELEMETRY_").only(&["enabled", "otlp_endpoint", "service_name", "export_timeout_ms", "sample_ratio"]).map(|k| format!("telemetry.{}", k.as_str().to_ascii_lowercase()).into())`
  maps only the supported keys so unrelated `UA_TELEMETRY_*` variables do not
  collide with `deny_unknown_fields`.
- Standard `OTEL_*` environment variables act as lowest-priority fallbacks
  before defaults (and never activate export on their own):

**Precedence (highest to lowest):**
`UA_TELEMETRY_*` > `config.toml` `[telemetry]` > `OTEL_*` > defaults.

| Setting | `UA_TELEMETRY_*` | `config.toml` | `OTEL_*` fallback | Default |
|---|---|---|---|---|
| Enable export | `UA_TELEMETRY_ENABLED` | `[telemetry].enabled` | *(none — explicit opt-in required)* | `false` |
| Traces endpoint | `UA_TELEMETRY_OTLP_ENDPOINT` | `[telemetry].otlp_endpoint` | `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` (verbatim), then `OTEL_EXPORTER_OTLP_ENDPOINT` (`+/v1/traces`) | `None` |
| Service name | `UA_TELEMETRY_SERVICE_NAME` | `[telemetry].service_name` | `OTEL_SERVICE_NAME` | `"ua-rust"` |
| Export timeout (ms) | `UA_TELEMETRY_EXPORT_TIMEOUT_MS` | `[telemetry].export_timeout_ms` | `OTEL_EXPORTER_OTLP_TRACES_TIMEOUT`, then `OTEL_EXPORTER_OTLP_TIMEOUT` | `5000` |
| Sample ratio | `UA_TELEMETRY_SAMPLE_RATIO` | `[telemetry].sample_ratio` | *(none)* | `1.0` |
| Collector headers (env-only) | `UA_TELEMETRY_OTLP_HEADERS` | *rejected* | `OTEL_EXPORTER_OTLP_TRACES_HEADERS`, then `OTEL_EXPORTER_OTLP_HEADERS` | `None` |

Header strings follow the W3C/OTel `key=value,key2=value2` syntax (with
percent-decoding per the OTLP specification) and are stored as
`Vec<(String, SecretString)>`.

### Subscriber reload and shutdown lifecycle

`crates/ua-cli/src/main.rs` installs the global `tracing_subscriber::registry()`
at the start of `run()` *before* `load_config()` runs (so config errors are
logged). To attach the OTel layer after config loads without re-initializing
the global subscriber:

1. **Before `load_config()`:** under `#[cfg(feature = "otel")]`, register an initially disabled
   `tracing_subscriber::reload::Layer` export filter alongside
   `log_layer(filter, std::io::stderr)`. The OpenTelemetry layer itself stays
   installed so `OpenTelemetrySpanExt` can find its context hook across reloads.
   Without the `otel` feature the subscriber has no export layer or filter.
2. **Post-config activation (allowlisted commands only):** after `load_config()`
   succeeds, activate the OTel layer through the opaque telemetry handle
   returned by `ua-server` (internally calling `reload::Handle::modify`)
   **only** for subcommands that execute governed tools (`Cmd::Serve`,
   `Cmd::Mcp { .. }`, and `Cmd::Call { .. }`) and only when
   `cfg.telemetry.enabled` is `true` and validation passes. Administrative and
   offline subcommands (`Cmd::Config`, `Cmd::Doctor`, `Cmd::Init`,
   `Cmd::Backup`, `Cmd::Restore`, `Cmd::Evidence`, `Cmd::Org`, `Cmd::Import`,
   `Cmd::Tools`, `Cmd::Token`, `Cmd::LoginLink`, `Cmd::LoginRevoke`,
   `Cmd::Memory`) never initialize an exporter or make network connections.
3. **Bounded flush on shutdown:**
   - **`ua serve`:** `serve_until_shutdown` in `crates/ua-cli/src/main.rs`
     drains HTTP, in-flight MCP calls, background loops, and dispatch
     supervisors against `SHUTDOWN_GRACE` (`10s`). Once those complete (or
     before the WAL checkpoint), call the opaque handle's bounded flush and
     shutdown method within the remaining `SHUTDOWN_GRACE` budget (capped at
     `export_timeout_ms`), logging a warning if the flush times out so shutdown
     is never stalled by an unreachable collector.
   - **`ua mcp` and `ua call`:** call the opaque handle's flush and shutdown
     method before returning the process `ExitCode`, bounded by
     `export_timeout_ms`.

### Build features and doctor observability

1. **`BUILD_FEATURES` registration (`crates/ua-tools/src/lib.rs`).**
   Add `BuildFeature` for `otel` (`key: "otel"`, `feature: "otel"`,
   `enabled: cfg!(feature = "otel")`, `tools: &[]`,
   `without: "no OpenTelemetry OTLP trace export"`). This automatically surfaces
   `otel` in `ua --version`, `capability_catalog`, and `system_doctor`'s build
   metadata.
2. **`build_features_check` exclusion
   (`crates/ua-tools/src/families/observability.rs`).**
   Exclude `"otel"` from the default-features `DORMANT` check alongside
   `"embeddings"` (`f.feature != "embeddings" && f.feature != "otel"`), because
   both features are off by default and report status in their own dedicated
   doctor rows.
3. **`telemetry` finding in `system_doctor`.**
   Wrap the check in `hub_resource_check(&ctx.caller, "telemetry", ...)` so
   non-default organizations see a neutral `DORMANT` status without disclosing
   hub-host telemetry configuration ([organization.md](organization.md)). For
   default-organization / operator readers, `system_doctor` makes no network
   calls and reports:
   - `DORMANT`: `[telemetry].enabled = false` (states whether the `otel`
     feature is compiled in).
   - `MISCONFIGURED`: `[telemetry].enabled = true` when the `otel` feature is
     not compiled in, when `otlp_endpoint` is unset or unparseable, or when
     auth headers are configured for a non-loopback `http://` endpoint.
   - `DEGRADED`: enabled and initialized, but the exporter's runtime health
     counter recorded dropped/failed batches since startup (includes origin-only
     endpoint via `redact_url_origin` and drop count, never header values).
   - `LIVE`: enabled and active against the origin-redacted endpoint (plus
     `headers_configured: bool`, never header values).
4. **Offline `ua doctor` (`crates/ua-cli/src/ops/doctor.rs`).**
   Include a matching static configuration check (sharing `ua-core`'s
   `redact_url_origin` helper) so operators can verify feature compilation,
   endpoint origin syntax, and cleartext-secret rules before starting
   `ua serve`.

## 6. Delivery slices and resolved decisions

### Delivery slices

| Slice | Scope | Dependencies / risk |
|---|---|---|
| **S0** *(this PR)* | Design specification (`docs/telemetry.md`) and changelog fragment (`changelog.d/3004.md`). | Docs only; no code or dependency changes. |
| **S1** | Pure `tracing` `execute_tool` span instrumentation in `crates/ua-tools/src/registry.rs` (`call_scoped` and `run_read`) with all S1 GenAI and `ua.*` governance attributes (`otel.status_code`/`otel.status_message`, bounded 4-value `ua.outcome`, post-`admit` `ua.caller.profile` and `ua.org.id`, non-human-only `gen_ai.agent.id` and `gen_ai.agent.name`; optional `ua.policy.rule` deferred to S2), `UaMcp::invoke` `TaskTracker::spawn` `.instrument(Span::current())` propagation for stdio/in-process callers in `crates/ua-server/src/mcp.rs`, and unit tests capturing emitted spans and enforcing every redaction invariant (no arguments, no results, no raw error strings, no `session_key`, and a UI-session / `PrincipalKind::User` caller test confirming neither `gen_ai.agent.id` nor `gen_ai.agent.name` is exported). | Zero new dependencies; zero `Cargo.toml` / `ua-ingress` changes. |
| **S2** *(red tier)* | `otel` Cargo feature (off by default), `policy::OTLP_EXPORTER` in `ua-ingress` (`RELAXED` + `EXCEPTION_POLICIES`), `Outbound`-backed `opentelemetry_http::HttpClient`, operator-only `[telemetry]` config in `ua-core` + `config.example.toml`, promoting `redact_url_origin` into `ua-core`, opaque activate/flush/shutdown telemetry handle from `ua-server` to `ua-cli` with `tracing_subscriber::reload::Layer` lifecycle and `SHUTDOWN_GRACE` flush, custom `INFO`-level `TraceLayer` `make_span_with` (method + matched route only, no query string) + W3C `traceparent`/`tracestate` extraction on HTTP routes and inside `UaMcp::invoke` from `RequestContext`'s `axum::http::request::Parts`, `ua.policy.rule` emission once `Registry::admit` returns the matched rule ID, `BUILD_FEATURES` + `system_doctor` + `ua doctor` checks, and updates to `docs/stack.md`, `docs/operations.md`, and `docs/organization.md`. | Requires explicit maintainer review for new outbound policy, egress crate boundaries, red-tier operator config, and Cargo dependencies. |

### Resolved design decisions

The three design questions raised in S0 have been resolved for S2:

1. **Traces only in S2; logs deferred to S3.** S2 exports traces only
   (`execute_tool`, custom HTTP server spans, and `UaMcp::invoke` spans). OTLP
   log-record export (`opentelemetry-appender-tracing`) is deferred to a
   separate slice S3 so log volume and structured-log redaction are audited
   independently.
2. **Expose `[telemetry].sample_ratio`, default `1.0`, `ParentBased`.** S2
   exposes `[telemetry].sample_ratio` (`0.0..=1.0`, default `1.0`, backed by
   `ParentBased(TraceIdRatioBased)`) so high-volume installations can bound
   export volume while always honoring upstream agent trace sampling decisions.
3. **Explicit `[telemetry].enabled = true` is normative.** Setting
   `OTEL_EXPORTER_OTLP_ENDPOINT` or `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` alone
   never enables export. An operator must explicitly opt in via
   `[telemetry].enabled = true` or `UA_TELEMETRY_ENABLED=true` so ambient
   `OTEL_*` variables in a container or workstation shell never silently enable
   outbound network traffic (aligning with
   [design-principles.md](design-principles.md) principles #6 and #11).
