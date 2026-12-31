//! MCP adapter on the official `rmcp` SDK.
//!
//! Tool listing/calls, resource listing/reads, and prompt listing/gets are
//! implemented by hand (not with the macro router) so every list is filtered
//! per caller profile and session grant, and every read, prompt get, or call
//! goes through the governed [`ua_tools::Registry::call`] path (never reading
//! SQLite directly or bypassing organization, role, visibility, yank, or audit
//! checks).

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use rmcp::model::{
    CacheScope, CallToolRequestParams, CallToolResponse, CallToolResult, CancelTaskMethod, CancelTaskParams,
    DiscoverResult, ErrorCode, GetPromptRequestParams, GetPromptResponse, GetPromptResult, GetTaskMethod,
    GetTaskParams, GetTaskResult, Implementation, InitializeRequestParams, InitializeResult, JsonRpcError,
    ListPromptsResult, ListResourceTemplatesResult, ListResourcesResult, ListToolsResult, NumberOrString,
    PaginatedRequestParams, Prompt, PromptMessage, ProtocolVersion, ReadResourceRequestParams,
    ReadResourceResponse, ReadResourceResult, RequestId, Resource, ResourceContents, ResourceTemplate, Role,
    ServerCapabilities, ServerConfig, TASKS_EXTENSION_ID, TaskStatus, Tool, ToolAnnotations,
    UpdateTaskMethod, UpdateTaskParams,
};
use rmcp::service::RequestContext;
use rmcp::transport::streamable_http_server::session::SessionStore;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ErrorData, RoleServer, ServerHandler, ServiceExt};
use serde_json::{Value, json};
use sha2::Digest as _;
use tokio_util::sync::CancellationToken;
use tracing::Instrument as _;
use ua_core::identity::Transport;
use ua_core::{Caller, UaError};
use ua_tools::grant::{self, SessionGrant};
use ua_tools::org_limits::Work;
use ua_tools::{Spend, ToolDef};

use crate::AppState;
use crate::auth::{AuthIdentity, LOCAL_LABEL, caller_for, session_key};
use crate::limits;
use crate::mcp_handles::{HandleMintError, HandleVerifyError, McpHandleRegistry};
use crate::mcp_mrtr::{INVALID_REQUEST_STATE_MESSAGE, MAX_MRTR_APPROVAL_ROUNDS, MrtrCallBinding};
use crate::mcp_sessions::{CallerOwner, McpSessionRegistry, SESSIONS_FILE_NAME};
use crate::mcp_tasks::{TaskSpawnOutcome, TaskSpawnRequest};

const MIME_JSON: &str = "application/json";
const DISCOVER_TTL_MS: u64 = 300_000;

struct StaticResourceSpec {
    uri: &'static str,
    name: &'static str,
    description: &'static str,
    backing_tool: &'static str,
}

struct ResourceTemplateSpec {
    uri_template: &'static str,
    name: &'static str,
    description: &'static str,
    backing_tool: &'static str,
}

const STATIC_RESOURCES: &[StaticResourceSpec] = &[
    StaticResourceSpec {
        uri: "ua://tasks/open",
        name: "open-tasks",
        description: "Open tasks visible in the caller's organization (compact view).",
        backing_tool: "task_list",
    },
    StaticResourceSpec {
        uri: "ua://tasks/doing",
        name: "doing-tasks",
        description: "In-progress tasks visible in the caller's organization (compact view).",
        backing_tool: "task_list",
    },
    StaticResourceSpec {
        uri: "ua://memory/recent",
        name: "recent-memory",
        description: "Most recent organizational memory notes visible to the caller.",
        backing_tool: "memory_list",
    },
    StaticResourceSpec {
        uri: "ua://memory/context-pack",
        name: "context-pack",
        description: "Scoped, budgeted, fenced context pack (verified decisions, caller episodes, and open contradictions).",
        backing_tool: "context_pack",
    },
    StaticResourceSpec {
        uri: "ua://plans",
        name: "active-plans",
        description: "Active multi-step plans visible in the caller's organization.",
        backing_tool: "plan_manage",
    },
    StaticResourceSpec {
        uri: "ua://vault/notes",
        name: "vault-notes",
        description: "Notes inside the configured vault visible to the caller.",
        backing_tool: "vault_list",
    },
    StaticResourceSpec {
        uri: "ua://org/chart",
        name: "org-chart",
        description: "Organization registry: offices, role grants, agent seats, and service identities.",
        backing_tool: "org_registry_read",
    },
    StaticResourceSpec {
        uri: "ua://org/members",
        name: "org-members",
        description: "Human memberships of the caller's organization (human members and hub owners only).",
        backing_tool: "org_member_list",
    },
];

const RESOURCE_TEMPLATES: &[ResourceTemplateSpec] = &[
    ResourceTemplateSpec {
        uri_template: "ua://tasks/{id}/packet",
        name: "task-packet",
        description: "Scoped cross-harness session packet for a task (goal, workflow, handoffs, memory).",
        backing_tool: "session_packet",
    },
    ResourceTemplateSpec {
        uri_template: "ua://tasks/{id}/context-pack",
        name: "task-context-pack",
        description: "Scoped, budgeted context pack for a task (task notes, title matches, decisions, episodes, contradictions).",
        backing_tool: "context_pack",
    },
    ResourceTemplateSpec {
        uri_template: "ua://memory/context-pack/{query}",
        name: "memory-context-pack-query",
        description: "Scoped, budgeted context pack for a percent-encoded query.",
        backing_tool: "context_pack",
    },
    ResourceTemplateSpec {
        uri_template: "ua://memory/{id}",
        name: "memory-note",
        description: "Full organizational memory note visible to the caller.",
        backing_tool: "memory_get",
    },
    ResourceTemplateSpec {
        uri_template: "ua://memory/search/{query}",
        name: "memory-search",
        description: "Scoped hybrid search across organizational memory (percent-encoded query).",
        backing_tool: "memory_search",
    },
    ResourceTemplateSpec {
        uri_template: "ua://plans/{id}",
        name: "plan-detail",
        description: "Full plan metadata, steps, checkpoints, and next actionable step in the caller's organization.",
        backing_tool: "plan_manage",
    },
    ResourceTemplateSpec {
        uri_template: "ua://vault/notes/{path}",
        name: "vault-note",
        description: "Read a note beneath the configured vault root by vault-relative path.",
        backing_tool: "vault_read",
    },
];

/// Parsed route for a `ua://` MCP resource URI (tasks, memory, plans, vault, and org).
#[derive(Debug, PartialEq, Eq)]
struct ResourceRoute {
    /// Low-cardinality static URI or template (never raw query strings, ids, or paths).
    template_uri: &'static str,
    tool: &'static str,
    args: Value,
}

/// Parsed reference for an org-scoped MCP prompt (`skill:<name>@<version>`).
#[derive(Debug, PartialEq, Eq)]
struct SkillPromptRef {
    name: String,
    version: i64,
}

/// One MCP server instance. For stdio, `fixed_caller` is the local caller.
#[derive(Clone)]
pub struct UaMcp {
    state: AppState,
    fixed_caller: Option<Arc<Caller>>,
}

impl UaMcp {
    pub fn new(state: AppState) -> Self {
        Self { state, fixed_caller: None }
    }

    pub fn stdio(state: AppState, label: Option<String>) -> Self {
        let label = label.unwrap_or_else(|| LOCAL_LABEL.to_string());
        let caller = Caller::local(label, Transport::Stdio);
        Self { state, fixed_caller: Some(Arc::new(caller)) }
    }

    fn caller(&self, ctx: &RequestContext<RoleServer>) -> Caller {
        self.caller_with_handle(ctx, None)
    }

    fn is_http_2026(&self, ctx: &RequestContext<RoleServer>) -> bool {
        self.fixed_caller.is_none()
            && ctx
                .extensions
                .get::<axum::http::request::Parts>()
                .is_some_and(|p| p.extensions.get::<McpProtocol2026Marker>().is_some())
    }

    fn identity(&self, ctx: &RequestContext<RoleServer>) -> AuthIdentity {
        let parts = ctx.extensions.get::<axum::http::request::Parts>();
        parts
            .and_then(|p| p.extensions.get::<AuthIdentity>().cloned())
            .unwrap_or_else(|| AuthIdentity::in_default(LOCAL_LABEL, ua_core::ActorKind::Anonymous, false))
    }

    fn caller_with_handle(
        &self,
        ctx: &RequestContext<RoleServer>,
        handle_hash_override: Option<&str>,
    ) -> Caller {
        if let Some(c) = &self.fixed_caller {
            return (**c).clone();
        }
        let parts = ctx.extensions.get::<axum::http::request::Parts>();
        let id = self.identity(ctx);
        let is_2026 = parts.is_some_and(|p| p.extensions.get::<McpProtocol2026Marker>().is_some());
        let key = if is_2026 {
            handle_hash_override
                .or_else(|| {
                    parts.and_then(|p| p.extensions.get::<VerifiedMcpContextHandle>()).map(|h| h.0.as_str())
                })
                .map(ua_store::mcp_handles::handle_anchor)
        } else {
            parts.and_then(|p| session_key(&p.headers))
        };
        caller_for(&self.state, &id, key, Transport::Mcp)
    }

    fn map_tool_call_result(
        &self,
        ctx: &RequestContext<RoleServer>,
        tool_name: &str,
        mrtr_args: Option<&Value>,
        next_round: u8,
        result: Result<Value, UaError>,
    ) -> CallToolResponse {
        match result {
            Ok(v) => {
                record_mcp_ok(&tracing::Span::current());
                CallToolResult::structured(v).into()
            }
            Err(UaError::ApprovalRequired { tool: gate_tool, approval_id }) => {
                record_mcp_error_code(&tracing::Span::current(), "approval_required");
                let err_json = UaError::ApprovalRequired { tool: gate_tool.clone(), approval_id }.to_json();
                let Some(saved_args) = mrtr_args else {
                    return CallToolResult::structured_error(err_json).into();
                };
                let cfg = self.state.hub.cfg();

                let Some(url) = crate::mcp_mrtr::approval_url(cfg.public_url.as_deref(), approval_id) else {
                    let count = self.state.mrtr.record_missing_public_url_fallback();
                    tracing::warn!(
                        tool = %gate_tool,
                        approval_id,
                        fallback_count = count,
                        "MCP MRTR approval transport fell back to structured_error because public_url is unset or invalid"
                    );
                    return CallToolResult::structured_error(err_json).into();
                };

                let identity = self.identity(ctx);
                let owner = match CallerOwner::from_identity(&identity) {
                    Ok(owner) => owner,
                    Err(msg) => {
                        record_mcp_error_code(&tracing::Span::current(), "denied");
                        return CallToolResult::structured_error(
                            UaError::denied("oauth_grant_missing", msg).to_json(),
                        )
                        .into();
                    }
                };
                let binding =
                    MrtrCallBinding { org_id: &identity.org_id, owner: &owner, tool_name, args: saved_args };

                match self.state.mrtr.seal_approval(cfg, binding, approval_id, &gate_tool, next_round) {
                    Ok(sealed) => {
                        tracing::Span::current().record("ua.mcp.mrtr_round", i64::from(next_round));
                        crate::mcp_mrtr::build_input_required(approval_id, &gate_tool, url, sealed).into()
                    }
                    Err(e) => {
                        tracing::warn!(
                            tool = %gate_tool,
                            approval_id,
                            error = %e,
                            "MCP MRTR failed to seal requestState; falling back to structured_error"
                        );
                        CallToolResult::structured_error(err_json).into()
                    }
                }
            }
            Err(e) => {
                record_mcp_error_code(&tracing::Span::current(), e.code());
                CallToolResult::structured_error(limits::error_json(&e)).into()
            }
        }
    }

    /// The session-credential grant of this request, if it carries one.
    fn grant(&self, ctx: &RequestContext<RoleServer>) -> Option<Arc<SessionGrant>> {
        if self.fixed_caller.is_some() {
            return None;
        }
        let parts = ctx.extensions.get::<axum::http::request::Parts>();
        parts.and_then(|p| p.extensions.get::<AuthIdentity>()).and_then(|id| id.grant.clone())
    }

    /// Names of tools visible to this request's caller under its profile and grant.
    async fn visible_tool_names(&self, ctx: &RequestContext<RoleServer>) -> BTreeSet<&'static str> {
        let caller = self.caller(ctx);
        let registry = &self.state.registry;
        grant::scope(self.grant(ctx), async {
            registry.visible_to(&self.state.hub, &caller).into_iter().map(|def| def.name).collect()
        })
        .await
    }

    /// Re-check the single-organization policy for a live stdio session so
    /// listing tools, resources or prompts fails closed if a second
    /// organization is created after startup.
    async fn ensure_stdio_allowed(&self) -> Result<(), ErrorData> {
        if self.fixed_caller.is_none() {
            return Ok(());
        }
        self.state
            .hub
            .db()
            .read_async(ua_tools::people::require_single_org_for_anonymous)
            .await
            .map_err(ua_error_to_mcp)
    }

    /// The server-verified session anchor (`cred:<id>`, `hdl:<hash>`, or
    /// `mcp:<sid>`) carried by this HTTP MCP request. Never populated for stdio
    /// (`fixed_caller`) or unverified callers.
    fn session_anchor(
        &self,
        ctx: &RequestContext<RoleServer>,
        handle_hash_override: Option<&str>,
    ) -> Option<String> {
        if self.fixed_caller.is_some() {
            return None;
        }
        let parts = ctx.extensions.get::<axum::http::request::Parts>()?;
        if let Some(grant_anchor) = parts
            .extensions
            .get::<AuthIdentity>()
            .and_then(|id| id.grant.as_ref().map(|g| format!("cred:{}", g.credential_id)))
        {
            return Some(grant_anchor);
        }
        if let Some(h) = handle_hash_override {
            return Some(ua_store::mcp_handles::handle_anchor(h));
        }
        parts.extensions.get::<VerifiedMcpSessionAnchor>().map(|a| a.0.clone())
    }

    /// Client-asserted caller provenance for this MCP request (`docs/approvals.md`
    /// §3.3, task `#3186` Slice 1). Reads `ctx.peer.peer_info()` (available on
    /// both Streamable HTTP — including resumed sessions — and stdio) plus any
    /// optional `X-UA-Harness` HTTP header, falling back to HTTP provenance
    /// headers when `clientInfo` is absent or rejected. Never used for
    /// authorization, pass matching, or policy decisions.
    fn provenance(&self, ctx: &RequestContext<RoleServer>) -> Option<ua_core::CallerProvenance> {
        let parts = ctx.extensions.get::<axum::http::request::Parts>();
        let harness = parts.and_then(|p| p.headers.get("x-ua-harness")).and_then(|v| v.to_str().ok());
        if let Some(peer) = ctx.peer.peer_info()
            && let Some(p) = ua_core::CallerProvenance::new(
                ua_core::ProvenanceSource::McpClientInfo,
                &peer.client_info.name,
                Some(&peer.client_info.version),
                harness,
            )
        {
            return Some(p);
        }
        parts.and_then(|p| crate::auth::provenance_from_headers(&p.headers))
    }

    /// Invoke one governed registry tool under this request's caller and grant.
    async fn invoke(
        &self,
        ctx: &RequestContext<RoleServer>,
        tool: &str,
        args: Value,
    ) -> Result<Value, UaError> {
        self.invoke_with_handle(ctx, tool, args, None).await
    }

    async fn invoke_with_handle(
        &self,
        ctx: &RequestContext<RoleServer>,
        tool: &str,
        args: Value,
        handle_hash_override: Option<&str>,
    ) -> Result<Value, UaError> {
        let caller = self.caller_with_handle(ctx, handle_hash_override);
        let (registry, hub, name) = (self.state.registry.clone(), self.state.hub.clone(), tool.to_string());
        // Its own tracked task: a shutdown waits for the call to finish (up
        // to its grace period) even if the session awaiting it is dropped.
        let call = ua_tools::approvals::with_caller_provenance(
            self.provenance(ctx),
            ua_tools::approvals::with_verified_session_anchor(
                self.session_anchor(ctx, handle_hash_override),
                grant::scope(self.grant(ctx), async move { registry.call(&hub, &caller, &name, args).await }),
            ),
        );
        let span = tracing::Span::current();
        self.state
            .calls
            .spawn(limits::carried(call.instrument(span)))
            .await
            .unwrap_or_else(|e| Err(UaError::internal(format!("tool call task failed: {e}"))))
    }

    fn mcp_protocol_version(&self, ctx: &RequestContext<RoleServer>) -> Option<String> {
        ctx.protocol_version()
            .map(|v| v.as_str().to_string())
            .or_else(|| self.is_http_2026(ctx).then(|| ProtocolVersion::V_2026_07_28.as_str().to_string()))
    }

    fn mcp_mode(&self, ctx: &RequestContext<RoleServer>) -> &'static str {
        if self.is_http_2026(ctx)
            || ctx.protocol_version().is_some_and(|v| v.as_str() >= ProtocolVersion::V_2026_07_28.as_str())
        {
            "sessionless"
        } else {
            "sessionful"
        }
    }

    /// Non-reversible 16-hex correlation digest for `mcp.session.id`. Never
    /// emits raw `Mcp-Session-Id` or `X-UA-Context-Handle`.
    fn redacted_session_id(&self, ctx: &RequestContext<RoleServer>) -> Option<String> {
        if self.fixed_caller.is_some() {
            return None;
        }
        let parts = ctx.extensions.get::<axum::http::request::Parts>()?;
        if self.is_http_2026(ctx) {
            parts.extensions.get::<VerifiedMcpContextHandle>().map(|h| sha256_prefix_16(&h.0))
        } else {
            parts
                .headers
                .get(MCP_SESSION_ID_HEADER)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(sha256_prefix_16)
        }
    }

    /// Build the pinned OpenTelemetry GenAI MCP server span (`target: "ua_server"`,
    /// `otel.kind = "server"`) for an `UaMcp` handler and attach SEP-414 `_meta`
    /// or HTTP W3C trace context for authenticated HTTP callers (`#3041`).
    #[allow(clippy::too_many_arguments)]
    fn mcp_server_span(
        &self,
        ctx: &RequestContext<RoleServer>,
        method: &'static str,
        target: Option<&str>,
        gen_ai_operation: Option<&'static str>,
        gen_ai_tool: Option<&'static str>,
        gen_ai_prompt: Option<&str>,
        resource_uri: Option<&'static str>,
    ) -> tracing::Span {
        let otel_name = match target {
            Some(t) => Cow::Owned(format!("{method} {t}")),
            None => Cow::Borrowed(method),
        };
        let protocol_version = self.mcp_protocol_version(ctx);
        let mode = self.mcp_mode(ctx);
        let request_id = sanitize_request_id(&ctx.id);
        let session_id = self.redacted_session_id(ctx);

        let span = if self.fixed_caller.is_none() {
            tracing::info_span!(
                target: "ua_server",
                parent: None,
                "mcp_request",
                otel.name = %otel_name,
                otel.kind = "server",
                otel.status_code = tracing::field::Empty,
                otel.status_message = tracing::field::Empty,
                otel.status_description = tracing::field::Empty,
                mcp.method.name = method,
                mcp.protocol.version = protocol_version.as_deref(),
                ua.mcp.mode = mode,
                jsonrpc.request.id = request_id.as_deref(),
                mcp.session.id = session_id.as_deref(),
                gen_ai.operation.name = gen_ai_operation,
                gen_ai.tool.name = gen_ai_tool,
                gen_ai.prompt.name = gen_ai_prompt,
                mcp.resource.uri = resource_uri,
                ua.mcp.mrtr_round = tracing::field::Empty,
                ua.mcp.task_status = tracing::field::Empty,
                error.type = tracing::field::Empty,
            )
        } else {
            tracing::info_span!(
                target: "ua_server",
                "mcp_request",
                otel.name = %otel_name,
                otel.kind = "server",
                otel.status_code = tracing::field::Empty,
                otel.status_message = tracing::field::Empty,
                otel.status_description = tracing::field::Empty,
                mcp.method.name = method,
                mcp.protocol.version = protocol_version.as_deref(),
                ua.mcp.mode = mode,
                jsonrpc.request.id = request_id.as_deref(),
                mcp.session.id = session_id.as_deref(),
                gen_ai.operation.name = gen_ai_operation,
                gen_ai.tool.name = gen_ai_tool,
                gen_ai.prompt.name = gen_ai_prompt,
                mcp.resource.uri = resource_uri,
                ua.mcp.mrtr_round = tracing::field::Empty,
                ua.mcp.task_status = tracing::field::Empty,
                error.type = tracing::field::Empty,
            )
        };

        #[cfg(feature = "otel")]
        if self.fixed_caller.is_none() {
            let parts = ctx.extensions.get::<axum::http::request::Parts>();
            crate::telemetry::attach_mcp_parent(
                &span,
                ctx.meta.get_traceparent(),
                ctx.meta.get_tracestate(),
                parts.map(|p| &p.headers),
                parts.and_then(|p| p.extensions.get()),
            );
        }

        span
    }
}

fn sha256_prefix_16(raw: &str) -> String {
    let digest = sha2::Sha256::digest(raw.as_bytes());
    hex::encode(&digest[..8])
}

fn sanitize_request_id(id: &RequestId) -> Option<String> {
    let raw = match id {
        NumberOrString::Number(n) => Cow::Owned(n.to_string()),
        NumberOrString::String(s) => Cow::Borrowed(s.as_ref()),
    };
    let cleaned: String = raw.chars().filter(|c| c.is_ascii() && !c.is_ascii_control()).take(64).collect();
    (!cleaned.is_empty()).then_some(cleaned)
}

fn bounded_ua_error_code(raw: &str) -> Option<&'static str> {
    match raw {
        "invalid_argument" => Some("invalid_argument"),
        "not_found" => Some("not_found"),
        "denied" => Some("denied"),
        "approval_required" => Some("approval_required"),
        "conflict" => Some("conflict"),
        "unauthenticated" => Some("unauthenticated"),
        "not_implemented" => Some("not_implemented"),
        "internal" => Some("internal"),
        "resource_exhausted" => Some("resource_exhausted"),
        _ => None,
    }
}

fn bounded_task_status(status: TaskStatus) -> &'static str {
    match status {
        TaskStatus::Working => "working",
        TaskStatus::InputRequired => "input_required",
        TaskStatus::Completed => "completed",
        TaskStatus::Failed => "failed",
        TaskStatus::Cancelled => "cancelled",
        _ => "unknown",
    }
}

fn bounded_mcp_error_type(err: &ErrorData) -> &'static str {
    if let Some(code) =
        err.data.as_ref().and_then(|d| d.get("error")).and_then(Value::as_str).and_then(bounded_ua_error_code)
    {
        return code;
    }
    match err.code {
        ErrorCode::PARSE_ERROR => "parse_error",
        ErrorCode::INVALID_REQUEST => "invalid_request",
        ErrorCode::METHOD_NOT_FOUND => "method_not_found",
        ErrorCode::INVALID_PARAMS => "invalid_params",
        ErrorCode::INTERNAL_ERROR => "internal_error",
        ErrorCode::RESOURCE_NOT_FOUND => "resource_not_found",
        ErrorCode::HEADER_MISMATCH => "header_mismatch",
        ErrorCode::UNSUPPORTED_PROTOCOL_VERSION => "unsupported_protocol_version",
        _ => "jsonrpc_error",
    }
}

fn record_mcp_ok(span: &tracing::Span) {
    span.record("otel.status_code", "OK");
}

fn record_mcp_error_code(span: &tracing::Span, code: &'static str) {
    span.record("error.type", code);
    span.record("otel.status_code", "ERROR");
    span.record("otel.status_message", code);
    span.record("otel.status_description", code);
}

fn record_mcp_result<T>(span: &tracing::Span, result: &Result<T, ErrorData>) {
    match result {
        Ok(_) => record_mcp_ok(span),
        Err(err) => record_mcp_error_code(span, bounded_mcp_error_type(err)),
    }
}

fn span_prompt_name(skill: &SkillPromptRef) -> Option<String> {
    if skill.name.len() > 64
        || !skill.name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return None;
    }
    Some(format!("skill:{}@{}", skill.name, skill.version))
}

pub fn to_mcp_tool(def: &ToolDef) -> Tool {
    let mut schema = match &def.input_schema {
        Value::Object(m) => m.clone(),
        _ => serde_json::Map::new(),
    };
    if ua_tools::families::workspace::outputs::tool_result_cap_eligible(def) {
        let props = schema.entry("properties").or_insert_with(|| Value::Object(serde_json::Map::new()));
        if let Value::Object(map) = props {
            map.entry(ua_tools::families::workspace::outputs::RESULT_CAP_OPT_OUT_ARG).or_insert_with(|| {
                json!({
                    "type": "boolean",
                    "description": "Return full unredacted result inline (skip redacted oversized handle)."
                })
            });
        }
    }
    let mut tool = Tool::new(def.name, def.description, Arc::new(schema));
    tool.annotations = Some(ToolAnnotations::new().read_only(def.read_only).destructive(def.always_gated));
    tool
}

/// Percent-decode a URI component, failing closed on malformed escapes, NUL
/// bytes, or invalid UTF-8.
fn percent_decode(input: &str) -> Result<String, &'static str> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("malformed percent-encoding in resource URI");
            }
            let hi = hex_val(bytes[i + 1]).ok_or("malformed percent-encoding in resource URI")?;
            let lo = hex_val(bytes[i + 2]).ok_or("malformed percent-encoding in resource URI")?;
            let decoded = (hi << 4) | lo;
            if decoded == 0 {
                return Err("NUL byte is not allowed in resource URI");
            }
            out.push(decoded);
            i += 3;
        } else {
            if bytes[i] == 0 {
                return Err("NUL byte is not allowed in resource URI");
            }
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "resource URI is not valid UTF-8")
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Resolve a `ua://` resource URI into its single governed tool call.
fn parse_resource_uri(uri: &str) -> Result<ResourceRoute, ErrorData> {
    let rest = uri.strip_prefix("ua://").ok_or_else(|| {
        ErrorData::resource_not_found(format!("unsupported resource URI scheme: {uri:?}"), None)
    })?;
    match rest {
        "tasks/open" => Ok(ResourceRoute {
            template_uri: "ua://tasks/open",
            tool: "task_list",
            args: json!({ "status": "open", "fields": "compact" }),
        }),
        "tasks/doing" => Ok(ResourceRoute {
            template_uri: "ua://tasks/doing",
            tool: "task_list",
            args: json!({ "status": "doing", "fields": "compact" }),
        }),
        "memory/recent" => Ok(ResourceRoute {
            template_uri: "ua://memory/recent",
            tool: "memory_list",
            args: json!({ "limit": 25 }),
        }),
        "memory/context-pack" => Ok(ResourceRoute {
            template_uri: "ua://memory/context-pack",
            tool: "context_pack",
            args: json!({ "budget": 4_000, "format": "hook" }),
        }),
        "plans" => Ok(ResourceRoute {
            template_uri: "ua://plans",
            tool: "plan_manage",
            args: json!({ "action": "list", "params": { "status": "active" } }),
        }),
        "vault/notes" => Ok(ResourceRoute {
            template_uri: "ua://vault/notes",
            tool: "vault_list",
            args: json!({ "glob": "**/*.md" }),
        }),
        "org/chart" => {
            Ok(ResourceRoute { template_uri: "ua://org/chart", tool: "org_registry_read", args: json!({}) })
        }
        "org/members" => {
            Ok(ResourceRoute { template_uri: "ua://org/members", tool: "org_member_list", args: json!({}) })
        }
        _ => {
            if let Some(tail) = rest.strip_prefix("tasks/")
                && let Some(raw_id) = tail.strip_suffix("/packet")
            {
                let id: i64 = raw_id.parse().map_err(|_| {
                    ErrorData::invalid_params(format!("invalid task id in resource URI: {uri:?}"), None)
                })?;
                if id <= 0 {
                    return Err(ErrorData::invalid_params(
                        format!("task id must be positive in resource URI: {uri:?}"),
                        None,
                    ));
                }
                return Ok(ResourceRoute {
                    template_uri: "ua://tasks/{id}/packet",
                    tool: "session_packet",
                    args: json!({ "task_id": id }),
                });
            }
            if let Some(tail) = rest.strip_prefix("tasks/")
                && let Some(raw_id) = tail.strip_suffix("/context-pack")
            {
                let id: i64 = raw_id.parse().map_err(|_| {
                    ErrorData::invalid_params(format!("invalid task id in resource URI: {uri:?}"), None)
                })?;
                if id <= 0 {
                    return Err(ErrorData::invalid_params(
                        format!("task id must be positive in resource URI: {uri:?}"),
                        None,
                    ));
                }
                return Ok(ResourceRoute {
                    template_uri: "ua://tasks/{id}/context-pack",
                    tool: "context_pack",
                    args: json!({ "task_id": id, "budget": 4_000 }),
                });
            }
            if let Some(raw_query) = rest.strip_prefix("memory/context-pack/") {
                let query = percent_decode(raw_query).map_err(|m| ErrorData::invalid_params(m, None))?;
                if query.trim().is_empty() {
                    return Err(ErrorData::invalid_params("context_pack query must not be empty", None));
                }
                return Ok(ResourceRoute {
                    template_uri: "ua://memory/context-pack/{query}",
                    tool: "context_pack",
                    args: json!({ "query": query, "budget": 4_000 }),
                });
            }
            if let Some(raw_query) = rest.strip_prefix("memory/search/") {
                let query = percent_decode(raw_query).map_err(|m| ErrorData::invalid_params(m, None))?;
                if query.trim().is_empty() {
                    return Err(ErrorData::invalid_params("memory search query must not be empty", None));
                }
                return Ok(ResourceRoute {
                    template_uri: "ua://memory/search/{query}",
                    tool: "memory_search",
                    args: json!({ "query": query }),
                });
            }
            if let Some(raw_id) = rest.strip_prefix("memory/") {
                let id = percent_decode(raw_id).map_err(|m| ErrorData::invalid_params(m, None))?;
                if id.is_empty() || id.contains('/') {
                    return Err(ErrorData::invalid_params(
                        format!("invalid memory id in resource URI: {uri:?}"),
                        None,
                    ));
                }
                return Ok(ResourceRoute {
                    template_uri: "ua://memory/{id}",
                    tool: "memory_get",
                    args: json!({ "id": id }),
                });
            }
            if let Some(raw_id) = rest.strip_prefix("plans/") {
                let id = percent_decode(raw_id).map_err(|m| ErrorData::invalid_params(m, None))?;
                if id.is_empty() || id.contains('/') {
                    return Err(ErrorData::invalid_params(
                        format!("invalid plan id in resource URI: {uri:?}"),
                        None,
                    ));
                }
                return Ok(ResourceRoute {
                    template_uri: "ua://plans/{id}",
                    tool: "plan_manage",
                    args: json!({ "action": "get", "params": { "plan_id": id } }),
                });
            }
            if let Some(raw_path) = rest.strip_prefix("vault/notes/") {
                let path = percent_decode(raw_path).map_err(|m| ErrorData::invalid_params(m, None))?;
                if path.trim().is_empty() {
                    return Err(ErrorData::invalid_params("vault note path must not be empty", None));
                }
                return Ok(ResourceRoute {
                    template_uri: "ua://vault/notes/{path}",
                    tool: "vault_read",
                    args: json!({ "path": path }),
                });
            }
            Err(ErrorData::resource_not_found(format!("unknown resource URI: {uri:?}"), None))
        }
    }
}

/// Parse a version-pinned MCP prompt name `skill:<name>@<version>`, failing
/// closed on missing prefix, unpinned version, invalid skill name characters,
/// or non-positive version numbers.
fn parse_prompt_name(raw: &str) -> Result<SkillPromptRef, ErrorData> {
    let rest = raw.strip_prefix("skill:").ok_or_else(|| {
        ErrorData::invalid_params(
            format!("unsupported prompt name {raw:?}; expected \"skill:<name>@<version>\""),
            None,
        )
    })?;
    let Some((name, ver_str)) = rest.rsplit_once('@') else {
        return Err(ErrorData::invalid_params(
            format!("prompt name {raw:?} must pin a version (\"skill:<name>@<version>\")"),
            None,
        ));
    };
    if name.is_empty()
        || name.contains('/')
        || name.contains('@')
        || name.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(ErrorData::invalid_params(format!("invalid skill name in prompt {raw:?}"), None));
    }
    let version: i64 = ver_str
        .parse()
        .map_err(|_| ErrorData::invalid_params(format!("invalid skill version in prompt {raw:?}"), None))?;
    if version <= 0 {
        return Err(ErrorData::invalid_params(
            format!("skill version must be positive in prompt {raw:?}"),
            None,
        ));
    }
    Ok(SkillPromptRef { name: name.to_string(), version })
}

fn short_hash(hash: &str) -> &str {
    &hash[..hash.len().min(12)]
}

/// Map a governed [`UaError`] to an MCP JSON-RPC error, preserving `not_found`
/// as `RESOURCE_NOT_FOUND` (`-32002`) and attaching the exact `UaError::to_json`
/// payload in `data` so callers observe identical semantics to `tools/call`
/// (with the fields of a refusal by the organization's budget beside it).
fn ua_error_to_mcp(err: UaError) -> ErrorData {
    let code = err.code();
    let msg = err.to_string();
    let data = Some(limits::error_json(&err));
    match code {
        "not_found" => ErrorData::resource_not_found(msg, data),
        "invalid_argument" => ErrorData::invalid_params(msg, data),
        "unauthenticated" | "denied" | "conflict" | "approval_required" => {
            ErrorData::invalid_request(msg, data)
        }
        _ => ErrorData::internal_error(msg, data),
    }
}

/// Tell [`guard_mcp_session`] that the budget refused this request. Only for
/// an error that ended the request before any of it ran: a handle minted for
/// it is then taken back.
fn note_refusal(ctx: &RequestContext<RoleServer>, e: &UaError) {
    if limits::is_refusal(e)
        && let Some(handle) = Mcp2026HandleContext::of(ctx)
    {
        handle.set_outcome(HandleResponseOutcome::Refused);
    }
}

/// [`ua_error_to_mcp`] for the first governed step of a request, which may be
/// a refusal by the budget ([`note_refusal`]).
fn refused_or_failed(ctx: &RequestContext<RoleServer>, e: UaError) -> ErrorData {
    note_refusal(ctx, &e);
    ua_error_to_mcp(e)
}

impl ServerHandler for UaMcp {
    fn get_info(&self) -> ServerConfig {
        let builder = ServerCapabilities::builder().enable_tools().enable_resources().enable_prompts();
        let capabilities = if self.fixed_caller.is_none() && self.state.hub.cfg().mcp_tasks_extension_enabled
        {
            builder.enable_tasks().build()
        } else {
            builder.build()
        };
        ServerConfig::new(capabilities)
            .with_server_info(Implementation::new("ua-rust", env!("CARGO_PKG_VERSION")))
            .with_instructions(crate::INSTRUCTIONS)
    }

    async fn initialize(
        &self,
        request: InitializeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<InitializeResult, ErrorData> {
        context.peer.set_peer_info(request.clone());
        let mut result = self.negotiate_initialize(&request)?;
        // SEP-2663 tasks extension is never advertised on legacy `initialize`
        // (<= 2025-11-25); only `2026-07-28` `server/discover` advertises it.
        if let Some(exts) = result.capabilities.extensions.as_mut() {
            exts.remove(TASKS_EXTENSION_ID);
            if exts.is_empty() {
                result.capabilities.extensions = None;
            }
        }
        Ok(result)
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        if self.state.hub.cfg().mcp_protocol_2026_enabled {
            Cow::Borrowed(ProtocolVersion::KNOWN_VERSIONS)
        } else {
            Cow::Borrowed(ProtocolVersion::known_up_to(&ProtocolVersion::V_2025_11_25))
        }
    }

    async fn discover(&self, ctx: RequestContext<RoleServer>) -> Result<DiscoverResult, ErrorData> {
        let span = self.mcp_server_span(&ctx, "server/discover", None, None, None, None, None);
        async {
            let result = async {
                self.ensure_stdio_allowed().await?;
                let versions = self.supported_protocol_versions().into_owned();
                Ok(DiscoverResult::from_server_info(versions, self.get_info())
                    .with_ttl_ms(DISCOVER_TTL_MS)
                    .with_cache_scope(CacheScope::Private))
            }
            .await;
            record_mcp_result(&tracing::Span::current(), &result);
            result
        }
        .instrument(span)
        .await
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let span = self.mcp_server_span(&ctx, "tools/list", None, None, None, None, None);
        async {
            let result = async {
                self.ensure_stdio_allowed().await?;
                let caller = self.caller(&ctx);
                let registry = &self.state.registry;
                let tools = grant::scope(self.grant(&ctx), async {
                    registry.visible_to(&self.state.hub, &caller).into_iter().map(to_mcp_tool).collect()
                })
                .await;
                Ok(ListToolsResult::with_all_items(tools))
            }
            .await;
            record_mcp_result(&tracing::Span::current(), &result);
            result
        }
        .instrument(span)
        .await
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let registered_tool = self.state.registry.get(&request.name).map(|d| d.name);
        let gen_ai_tool = registered_tool.unwrap_or("<unknown>");
        let span = self.mcp_server_span(
            &ctx,
            "tools/call",
            registered_tool,
            Some("execute_tool"),
            Some(gen_ai_tool),
            None,
            None,
        );
        async {
            let result: Result<CallToolResponse, ErrorData> = async {
                let args = request.arguments.map(Value::Object).unwrap_or(Value::Null);
                let cfg = self.state.hub.cfg();
                let is_http_2026 = self.is_http_2026(&ctx);

                // Verify any client-supplied MRTR `requestState` BEFORE entering
                // `Registry::call` or minting any handle. Never trust `inputResponses`
                // as an approval decision.
                let prior_mrtr_state = if let Some(raw_state) = request.request_state.as_deref() {
                    if !is_http_2026 || !cfg.mcp_mrtr_approvals_enabled {
                        return Err(ErrorData::invalid_params(INVALID_REQUEST_STATE_MESSAGE, None));
                    }
                    let identity = self.identity(&ctx);
                    let owner = CallerOwner::from_identity(&identity)
                        .map_err(|msg| ErrorData::invalid_request(msg, None))?;
                    let binding = MrtrCallBinding {
                        org_id: &identity.org_id,
                        owner: &owner,
                        tool_name: &request.name,
                        args: &args,
                    };
                    let opened = self
                        .state
                        .mrtr
                        .open_approval(cfg.clock, binding, raw_state)
                        .ok_or_else(|| ErrorData::invalid_params(INVALID_REQUEST_STATE_MESSAGE, None))?;
                    tracing::Span::current().record("ua.mcp.mrtr_round", i64::from(opened.round));
                    if crate::mcp_mrtr::is_declined_or_cancelled(
                        request.input_responses.as_ref(),
                        opened.approval_id,
                    ) {
                        record_mcp_error_code(&tracing::Span::current(), "approval_required");
                        let err = UaError::ApprovalRequired {
                            tool: opened.gate_tool,
                            approval_id: opened.approval_id,
                        };
                        return Ok(CallToolResult::structured_error(err.to_json()).into());
                    }
                    Some(opened)
                } else {
                    None
                };

                let next_round = prior_mrtr_state.as_ref().map_or(1, |s| s.round.saturating_add(1));
                let can_seal_mrtr = is_http_2026
                    && cfg.mcp_mrtr_approvals_enabled
                    && crate::mcp_mrtr::client_supports_url_elicitation(&ctx.meta)
                    && next_round < MAX_MRTR_APPROVAL_ROUNDS;
                // Only clone arguments when this call could actually seal an MRTR requestState.
                let mrtr_args = can_seal_mrtr.then(|| args.clone());

                // The call's budget, before a handle is minted or a task row
                // written for it. The call itself then rides on it.
                let spend = Spend::Call { name: &request.name, args: &args };
                let permit = match limits::request(&self.state, &self.caller(&ctx), spend).await {
                    Ok(permit) => permit,
                    Err(e) => {
                        note_refusal(&ctx, &e);
                        return Ok(self.map_tool_call_result(&ctx, &request.name, None, next_round, Err(e)));
                    }
                };
                limits::holding(permit, async {
                    let handle_ctx = Mcp2026HandleContext::of(&ctx);

                    // Explicit opt-in mint on `profile_activate` / `session_start` when
                    // running on MCP 2026-07-28 with `mcp_stateless_handles_enabled = true`
                    // and no `X-UA-Context-Handle` header was provided.
                    if (request.name == "profile_activate" || request.name == "session_start")
                        && let Some(ref hctx) = handle_ctx
                        && hctx.active_handle_hash.is_none()
                        && hctx.eligible
                    {
                        match hctx.registry.mint_or_reuse(&hctx.org_id, &hctx.owner).await {
                            Ok(minted) => {
                                let minted_digest = sha256_prefix_16(&minted.handle_hash);
                                tracing::Span::current().record("mcp.session.id", minted_digest.as_str());
                                let result = self
                                    .invoke_with_handle(&ctx, &request.name, args, Some(&minted.handle_hash))
                                    .await;
                                if result.is_ok() || !minted.newly_minted {
                                    hctx.set_outcome(HandleResponseOutcome::Emit(minted.raw_handle));
                                } else {
                                    hctx.registry
                                        .rollback_fresh_mint(&hctx.org_id, &hctx.owner, &minted.handle_hash)
                                        .await;
                                }
                                return Ok(self.map_tool_call_result(
                                    &ctx,
                                    &request.name,
                                    mrtr_args.as_ref(),
                                    next_round,
                                    result,
                                ));
                            }
                            Err(HandleMintError::LiveHandleExistsElsewhere) => {
                                if request.name == "session_start" {
                                    // Plain `session_start` without an `X-UA-Context-Handle`
                                    // header is not an explicit handle request; when a live
                                    // handle already exists in SQLite (e.g. after hub restart)
                                    // and the caller did not present a handle, run
                                    // `session_start` without a handle (same as flag off —
                                    // not a downgrade because no handle was presented) and
                                    // note the existing handle in the payload.
                                    let result = self.invoke(&ctx, &request.name, args).await;
                                    let result = result.map(|mut v| {
                                        if let Some(obj) = v.as_object_mut() {
                                            obj.insert(
                                                "context_handle_note".into(),
                                                json!(HANDLE_CONFLICT_MESSAGE),
                                            );
                                        }
                                        v
                                    });
                                    return Ok(self.map_tool_call_result(
                                        &ctx,
                                        &request.name,
                                        mrtr_args.as_ref(),
                                        next_round,
                                        result,
                                    ));
                                }
                                hctx.set_outcome(HandleResponseOutcome::Conflict409);
                                return Err(ErrorData::header_mismatch(HANDLE_CONFLICT_MESSAGE, None));
                            }
                            Err(HandleMintError::OrgInactiveOrDenied(msg)) => {
                                record_mcp_error_code(&tracing::Span::current(), "denied");
                                return Ok(CallToolResult::structured_error(
                                    UaError::denied("org_inactive", msg).to_json(),
                                )
                                .into());
                            }
                            Err(HandleMintError::Internal(msg)) => {
                                record_mcp_error_code(&tracing::Span::current(), "internal");
                                return Ok(CallToolResult::structured_error(
                                    UaError::internal(msg).to_json(),
                                )
                                .into());
                            }
                        }
                    }

                    let client_supports_tasks =
                        ctx.client_capabilities().is_some_and(|caps| caps.supports_tasks());
                    let is_task_eligible =
                        self.state.registry.get(&request.name).is_some_and(|def| def.task_eligible);

                    if is_http_2026
                        && cfg.mcp_tasks_extension_enabled
                        && client_supports_tasks
                        && is_task_eligible
                    {
                        let identity = self.identity(&ctx);
                        let owner = CallerOwner::from_identity(&identity)
                            .map_err(|msg| ErrorData::invalid_request(msg, None))?;
                        let spawn_req = TaskSpawnRequest {
                            identity,
                            owner,
                            caller: self.caller(&ctx),
                            grant: self.grant(&ctx),
                            session_anchor: self.session_anchor(&ctx, None),
                            provenance: self.provenance(&ctx),
                            tool_name: request.name.to_string(),
                            args,
                        };
                        return match self.state.tasks.spawn_task(spawn_req).await? {
                            TaskSpawnOutcome::Task(created) => {
                                let current = tracing::Span::current();
                                current
                                    .record("ua.mcp.task_status", bounded_task_status(created.task.status));
                                record_mcp_ok(&current);
                                Ok(CallToolResponse::Task(*created))
                            }
                            TaskSpawnOutcome::SyncResult(result) => Ok(self.map_tool_call_result(
                                &ctx,
                                &request.name,
                                mrtr_args.as_ref(),
                                next_round,
                                result,
                            )),
                        };
                    }

                    let result = self.invoke(&ctx, &request.name, args).await;
                    if request.name == "session_end"
                        && result.is_ok()
                        && let Some(ref hctx) = handle_ctx
                        && let Some(ref hash) = hctx.active_handle_hash
                    {
                        hctx.registry.forget_cached(&hctx.org_id, &hctx.owner, hash).await;
                        hctx.set_outcome(HandleResponseOutcome::Revoked);
                    }
                    Ok(self.map_tool_call_result(&ctx, &request.name, mrtr_args.as_ref(), next_round, result))
                })
                .await
            }
            .await;
            if let Err(ref err) = result {
                record_mcp_error_code(&tracing::Span::current(), bounded_mcp_error_type(err));
            }
            result
        }
        .instrument(span)
        .await
    }

    async fn get_task(
        &self,
        request: GetTaskParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<GetTaskResult, ErrorData> {
        let span = self.mcp_server_span(&ctx, "tasks/get", None, None, None, None, None);
        async {
            let result = async {
                if !self.state.hub.cfg().mcp_tasks_extension_enabled || !self.is_http_2026(&ctx) {
                    return Err(ErrorData::method_not_found::<GetTaskMethod>());
                }
                let identity = self.identity(&ctx);
                let owner = CallerOwner::from_identity(&identity)
                    .map_err(|msg| ErrorData::invalid_request(msg, None))?;
                // One read, before the row is loaded. The upkeep of this one
                // task ([`McpTaskBridge::get_task`]) rides on it.
                let spend = Spend::Work { operation: "tasks/get", work: Work::Read };
                let permit = limits::request(&self.state, &self.caller(&ctx), spend)
                    .await
                    .map_err(|e| refused_or_failed(&ctx, e))?;
                limits::holding(permit, self.state.tasks.get_task(&identity, &owner, &request.task_id)).await
            }
            .await;
            let current = tracing::Span::current();
            if let Ok(ref got) = result {
                current.record("ua.mcp.task_status", bounded_task_status(got.task.status()));
            }
            record_mcp_result(&current, &result);
            result
        }
        .instrument(span)
        .await
    }

    async fn update_task(
        &self,
        request: UpdateTaskParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<(), ErrorData> {
        let span = self.mcp_server_span(&ctx, "tasks/update", None, None, None, None, None);
        async {
            let result = async {
                if !self.state.hub.cfg().mcp_tasks_extension_enabled || !self.is_http_2026(&ctx) {
                    return Err(ErrorData::method_not_found::<UpdateTaskMethod>());
                }
                let identity = self.identity(&ctx);
                let owner = CallerOwner::from_identity(&identity)
                    .map_err(|msg| ErrorData::invalid_request(msg, None))?;
                let caller = self.caller(&ctx);
                let grant = self.grant(&ctx);
                let session_anchor = self.session_anchor(&ctx, None);
                let provenance = self.provenance(&ctx);
                // The write the resumed workflow needs, before the row is
                // loaded: a refusal leaves the task waiting for this call.
                let spend = Spend::Work { operation: "workflow_run", work: Work::Write };
                let permit = limits::request(&self.state, &caller, spend)
                    .await
                    .map_err(|e| refused_or_failed(&ctx, e))?;
                let update = self.state.tasks.update_task(
                    &identity,
                    &owner,
                    caller,
                    grant,
                    session_anchor,
                    provenance,
                    &request.task_id,
                    &request.input_responses,
                );
                limits::holding(permit, update).await
            }
            .await;
            record_mcp_result(&tracing::Span::current(), &result);
            result
        }
        .instrument(span)
        .await
    }

    async fn cancel_task(
        &self,
        request: CancelTaskParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<(), ErrorData> {
        let span = self.mcp_server_span(&ctx, "tasks/cancel", None, None, None, None, None);
        async {
            let result = async {
                if !self.state.hub.cfg().mcp_tasks_extension_enabled || !self.is_http_2026(&ctx) {
                    return Err(ErrorData::method_not_found::<CancelTaskMethod>());
                }
                let identity = self.identity(&ctx);
                let owner = CallerOwner::from_identity(&identity)
                    .map_err(|msg| ErrorData::invalid_request(msg, None))?;
                let caller = self.caller(&ctx);
                let grant = self.grant(&ctx);
                let session_anchor = self.session_anchor(&ctx, None);
                let provenance = self.provenance(&ctx);
                self.state
                    .tasks
                    .cancel_task(
                        &identity,
                        &owner,
                        caller,
                        grant,
                        session_anchor,
                        provenance,
                        &request.task_id,
                    )
                    .await
            }
            .await;
            record_mcp_result(&tracing::Span::current(), &result);
            result
        }
        .instrument(span)
        .await
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, ErrorData> {
        let span = self.mcp_server_span(&ctx, "resources/list", None, None, None, None, None);
        async {
            let result = async {
                self.ensure_stdio_allowed().await?;
                let visible = self.visible_tool_names(&ctx).await;
                let items = STATIC_RESOURCES
                    .iter()
                    .filter(|spec| visible.contains(spec.backing_tool))
                    .map(|spec| {
                        Resource::new(spec.uri, spec.name)
                            .with_description(spec.description)
                            .with_mime_type(MIME_JSON)
                    })
                    .collect();
                Ok(ListResourcesResult::with_all_items(items))
            }
            .await;
            record_mcp_result(&tracing::Span::current(), &result);
            result
        }
        .instrument(span)
        .await
    }

    async fn list_resource_templates(
        &self,
        _request: Option<PaginatedRequestParams>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<ListResourceTemplatesResult, ErrorData> {
        let span = self.mcp_server_span(&ctx, "resources/templates/list", None, None, None, None, None);
        async {
            let result = async {
                self.ensure_stdio_allowed().await?;
                let visible = self.visible_tool_names(&ctx).await;
                let items = RESOURCE_TEMPLATES
                    .iter()
                    .filter(|spec| visible.contains(spec.backing_tool))
                    .map(|spec| {
                        ResourceTemplate::new(spec.uri_template, spec.name)
                            .with_description(spec.description)
                            .with_mime_type(MIME_JSON)
                    })
                    .collect();
                Ok(ListResourceTemplatesResult::with_all_items(items))
            }
            .await;
            record_mcp_result(&tracing::Span::current(), &result);
            result
        }
        .instrument(span)
        .await
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, ErrorData> {
        let parsed = parse_resource_uri(&request.uri);
        let template_uri = parsed.as_ref().ok().map(|route| route.template_uri);
        let span = self.mcp_server_span(
            &ctx,
            "resources/read",
            template_uri,
            None,
            None,
            None,
            Some(template_uri.unwrap_or("<unknown>")),
        );
        async {
            let result = async {
                if request.request_state.is_some() {
                    return Err(ErrorData::invalid_params(INVALID_REQUEST_STATE_MESSAGE, None));
                }
                let uri = request.uri;
                let route = parsed?;
                let value = self
                    .invoke(&ctx, route.tool, route.args)
                    .await
                    .map_err(|e| refused_or_failed(&ctx, e))?;
                let text = serde_json::to_string_pretty(&value).map_err(|e| {
                    ErrorData::internal_error(format!("failed to serialize resource: {e}"), None)
                })?;
                let content = ResourceContents::TextResourceContents {
                    uri,
                    mime_type: Some(MIME_JSON.to_string()),
                    text,
                    meta: None,
                };
                Ok(ReadResourceResult::new(vec![content]).into())
            }
            .await;
            record_mcp_result(&tracing::Span::current(), &result);
            result
        }
        .instrument(span)
        .await
    }

    async fn list_prompts(
        &self,
        _request: Option<PaginatedRequestParams>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, ErrorData> {
        let span = self.mcp_server_span(&ctx, "prompts/list", None, None, None, None, None);
        async {
            let result = async {
                self.ensure_stdio_allowed().await?;
                let visible = self.visible_tool_names(&ctx).await;
                if !visible.contains("skill_registry") {
                    return Ok(ListPromptsResult::with_all_items(Vec::new()));
                }
                let value = self
                    .invoke(&ctx, "skill_registry", json!({ "action": "list", "params": {} }))
                    .await
                    .map_err(|e| refused_or_failed(&ctx, e))?;
                let mut prompts: Vec<Prompt> = value["skills"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|s| s["yanked"] != json!(true))
                    .filter_map(|s| {
                        let name = s["name"].as_str()?;
                        let version = s["version"].as_i64().filter(|&v| v > 0)?;
                        let hash = s["content_hash"].as_str().unwrap_or("");
                        let desc = if hash.is_empty() {
                            format!("Reviewed organization skill {name} v{version}")
                        } else {
                            format!(
                                "Reviewed organization skill {name} v{version} (sha256:{})",
                                short_hash(hash)
                            )
                        };
                        Some(
                            Prompt::new(format!("skill:{name}@{version}"), Some(desc), None)
                                .with_title(format!("{name} v{version}")),
                        )
                    })
                    .collect();
                prompts.sort_by(|a, b| a.name.cmp(&b.name));
                Ok(ListPromptsResult::with_all_items(prompts))
            }
            .await;
            record_mcp_result(&tracing::Span::current(), &result);
            result
        }
        .instrument(span)
        .await
    }

    async fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<GetPromptResponse, ErrorData> {
        let parsed = parse_prompt_name(&request.name);
        let validated_prompt = parsed.as_ref().ok().and_then(span_prompt_name);
        let span = self.mcp_server_span(
            &ctx,
            "prompts/get",
            validated_prompt.as_deref(),
            None,
            None,
            Some(validated_prompt.as_deref().unwrap_or("<invalid>")),
            None,
        );
        async {
            let result = async {
                if request.request_state.is_some() {
                    return Err(ErrorData::invalid_params(INVALID_REQUEST_STATE_MESSAGE, None));
                }
                let skill = parsed?;
                if request.arguments.as_ref().is_some_and(|m| !m.is_empty()) {
                    return Err(ErrorData::invalid_params("skill prompts do not accept arguments", None));
                }
                let value = self
                    .invoke(
                        &ctx,
                        "skill_registry",
                        json!({ "action": "get", "params": { "name": skill.name, "version": skill.version } }),
                    )
                    .await
                    .map_err(|e| refused_or_failed(&ctx, e))?;
                let content = value["content"].as_str().ok_or_else(|| {
                    ErrorData::internal_error("skill_registry response missing content", None)
                })?;
                let version = value["version"].as_i64().unwrap_or(skill.version);
                let hash = value["content_hash"].as_str().unwrap_or("");
                let desc = if hash.is_empty() {
                    format!("Reviewed organization skill {} v{}", skill.name, version)
                } else {
                    format!(
                        "Reviewed organization skill {} v{} (sha256:{})",
                        skill.name,
                        version,
                        short_hash(hash)
                    )
                };
                let msg = PromptMessage::new_text(Role::User, content);
                Ok(GetPromptResult::new(vec![msg]).with_description(desc).into())
            }
            .await;
            record_mcp_result(&tracing::Span::current(), &result);
            result
        }
        .instrument(span)
        .await
    }
}

const MCP_SESSION_ID_HEADER: &str = "mcp-session-id";
const MCP_PROTOCOL_VERSION_HEADER: &str = "mcp-protocol-version";
const UA_CONTEXT_HANDLE_HEADER: &str = "x-ua-context-handle";
const UA_SESSION_HEADER: &str = "x-ua-session";

const INVALID_HANDLE_MESSAGE: &str = "invalid or expired context handle";
const HANDLE_CONFLICT_MESSAGE: &str = "an active context handle already exists for this caller; \
    present your existing handle or wait for expiry or revocation";

#[derive(Clone)]
struct McpGuardState {
    registry: Arc<McpSessionRegistry>,
    handle_registry: Arc<McpHandleRegistry>,
    protocol_2026_enabled: bool,
    stateless_handles_enabled: bool,
}

/// Marker inserted on every MCP `>= 2026-07-28` request so [`UaMcp::caller`]
/// never falls back to legacy `Mcp-Session-Id` or `X-UA-Session` headers.
#[derive(Clone, Copy, Debug)]
struct McpProtocol2026Marker;

/// Server-verified `2026-07-28` context handle SHA-256 digest attached to
/// request extensions after [`McpHandleRegistry::verify`] or explicit mint.
#[derive(Clone, Debug)]
struct VerifiedMcpContextHandle(String);

enum HandleResponseOutcome {
    Unchanged,
    Emit(secrecy::zeroize::Zeroizing<String>),
    Revoked,
    Conflict409,
    /// The organization's budget refused the request before any of it ran.
    Refused,
}

/// Per-request bridge between [`guard_mcp_session`] and the method handlers:
/// opt-in handle minting (`profile_activate` / `session_start`), `session_end`
/// handle revocation, and a refusal by the organization's budget, whose
/// success status would otherwise keep a handle minted for the request.
#[derive(Clone)]
struct Mcp2026HandleContext {
    registry: Arc<McpHandleRegistry>,
    org_id: String,
    owner: CallerOwner,
    eligible: bool,
    active_handle_hash: Option<String>,
    outcome: Arc<std::sync::Mutex<HandleResponseOutcome>>,
}

impl Mcp2026HandleContext {
    fn of(ctx: &RequestContext<RoleServer>) -> Option<Self> {
        ctx.extensions.get::<axum::http::request::Parts>()?.extensions.get::<Self>().cloned()
    }

    fn set_outcome(&self, next: HandleResponseOutcome) {
        *self.outcome.lock().unwrap_or_else(|e| e.into_inner()) = next;
    }

    fn take_outcome(&self) -> HandleResponseOutcome {
        std::mem::replace(
            &mut *self.outcome.lock().unwrap_or_else(|e| e.into_inner()),
            HandleResponseOutcome::Unchanged,
        )
    }
}

fn session_not_found_response() -> Response {
    (StatusCode::NOT_FOUND, "Not Found: Session not found").into_response()
}

fn jsonrpc_status_response(status: StatusCode, error: ErrorData) -> Response {
    let payload = JsonRpcError::new(None, error);
    let body = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
    (status, [(header::CONTENT_TYPE, MIME_JSON)], body).into_response()
}

fn jsonrpc_bad_request_response(error: ErrorData) -> Response {
    jsonrpc_status_response(StatusCode::BAD_REQUEST, error)
}

fn attach_handle_header(resp: &mut Response, raw_handle: &str) {
    if let Ok(val) = header::HeaderValue::from_str(raw_handle) {
        resp.headers_mut().insert(header::HeaderName::from_static(UA_CONTEXT_HANDLE_HEADER), val);
    }
}

/// Caller-ownership and dual-mode protocol guard for `/mcp`:
///
/// - Rejects invalid or conflicting `MCP-Protocol-Version` headers (`400`).
/// - Rejects cross-mode header mixing (`MCP-Protocol-Version: 2026-07-28` with
///   `Mcp-Session-Id`) fail-closed (`400`, JSON-RPC `-32020`).
/// - Rejects `MCP-Protocol-Version >= 2026-07-28` fail-closed (`400`, JSON-RPC
///   `-32022`) when `mcp_protocol_2026_enabled` is `false`.
/// - Enforces that any legacy `Mcp-Session-Id` presented on `GET`, `POST`, or
///   `DELETE` belongs to the authenticated caller (same organization,
///   authentication class, identity, immutable principal, and session-credential
///   grant) before forwarding to `rmcp`, and scopes the caller digest for
///   [`McpSessionRegistry`]'s `SessionStore` callbacks.
async fn guard_mcp_session(State(guard): State<McpGuardState>, mut req: Request, next: Next) -> Response {
    let mut req_protocol_version: Option<String> = None;
    for val in req.headers().get_all(MCP_PROTOCOL_VERSION_HEADER) {
        let Ok(raw) = val.to_str() else {
            return jsonrpc_bad_request_response(ErrorData::header_mismatch(
                "MCP-Protocol-Version header is not valid UTF-8",
                None,
            ));
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return jsonrpc_bad_request_response(ErrorData::header_mismatch(
                "MCP-Protocol-Version header must not be empty",
                None,
            ));
        }
        if let Some(prev) = &req_protocol_version {
            if prev != trimmed {
                return jsonrpc_bad_request_response(ErrorData::header_mismatch(
                    "conflicting MCP-Protocol-Version headers",
                    None,
                ));
            }
        } else {
            req_protocol_version = Some(trimmed.to_string());
        }
    }

    let is_2026_or_later =
        req_protocol_version.as_deref().is_some_and(|v| v >= ProtocolVersion::V_2026_07_28.as_str());

    // Fail closed on cross-mode header mixing: 2026-07-28 is strictly
    // sessionless and never accepts Mcp-Session-Id.
    if is_2026_or_later && req.headers().contains_key(MCP_SESSION_ID_HEADER) {
        return jsonrpc_bad_request_response(ErrorData::header_mismatch(
            "Mcp-Session-Id header is not permitted with MCP-Protocol-Version 2026-07-28",
            None,
        ));
    }

    // Fail closed when MCP 2026-07-28 dual-mode support is disabled.
    if let Some(version) = req_protocol_version.as_deref()
        && is_2026_or_later
        && !guard.protocol_2026_enabled
    {
        let requested: ProtocolVersion = serde_json::from_value(Value::String(version.to_string()))
            .unwrap_or(ProtocolVersion::V_2026_07_28);
        return jsonrpc_bad_request_response(ErrorData::unsupported_protocol_version(
            requested,
            ProtocolVersion::known_up_to(&ProtocolVersion::V_2025_11_25),
        ));
    }

    let registry = &guard.registry;
    let identity = req
        .extensions()
        .get::<AuthIdentity>()
        .cloned()
        .unwrap_or_else(|| AuthIdentity::in_default(LOCAL_LABEL, ua_core::ActorKind::Anonymous, false));
    let owner = match CallerOwner::from_identity(&identity) {
        Ok(owner) => owner,
        Err(msg) => {
            return jsonrpc_status_response(StatusCode::UNAUTHORIZED, ErrorData::invalid_request(msg, None));
        }
    };

    if is_2026_or_later {
        // X-UA-Session is never accepted as a 2026-07-28 handle or verified anchor.
        if req.headers().contains_key(UA_SESSION_HEADER) {
            return jsonrpc_bad_request_response(ErrorData::invalid_params(
                "X-UA-Session header is not permitted with MCP-Protocol-Version 2026-07-28",
                None,
            ));
        }

        req.extensions_mut().insert(McpProtocol2026Marker);

        let mut req_handle: Option<String> = None;
        for val in req.headers().get_all(UA_CONTEXT_HANDLE_HEADER) {
            let Ok(raw) = val.to_str() else {
                return jsonrpc_bad_request_response(ErrorData::invalid_params(INVALID_HANDLE_MESSAGE, None));
            };
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return jsonrpc_bad_request_response(ErrorData::invalid_params(INVALID_HANDLE_MESSAGE, None));
            }
            if let Some(prev) = &req_handle {
                if prev != trimmed {
                    return jsonrpc_bad_request_response(ErrorData::invalid_params(
                        "conflicting X-UA-Context-Handle headers",
                        None,
                    ));
                }
            } else {
                req_handle = Some(trimmed.to_string());
            }
        }

        if req_handle.is_some() && !guard.stateless_handles_enabled {
            return jsonrpc_bad_request_response(ErrorData::invalid_params(
                "stateless context handles are disabled",
                None,
            ));
        }

        let eligible = identity.verified && identity.grant.is_none();
        let mut active_handle_hash: Option<String> = None;
        let mut verified_raw_for_echo: Option<secrecy::zeroize::Zeroizing<String>> = None;
        let mut fresh_mint_for_rollback: Option<String> = None;

        if guard.stateless_handles_enabled
            && let Some(raw_handle) = req_handle.as_deref()
        {
            if raw_handle == "new" {
                if *req.method() != Method::POST {
                    return jsonrpc_bad_request_response(ErrorData::invalid_params(
                        "X-UA-Context-Handle: new requires POST",
                        None,
                    ));
                }
                if !eligible {
                    return jsonrpc_bad_request_response(ErrorData::invalid_params(
                        "context handles require a verified caller without a session credential",
                        None,
                    ));
                }
                match guard.handle_registry.mint_or_reuse(&identity.org_id, &owner).await {
                    Ok(minted) => {
                        if minted.newly_minted {
                            fresh_mint_for_rollback = Some(minted.handle_hash.clone());
                        }
                        active_handle_hash = Some(minted.handle_hash);
                        verified_raw_for_echo = Some(minted.raw_handle);
                    }
                    Err(HandleMintError::LiveHandleExistsElsewhere) => {
                        return jsonrpc_status_response(
                            StatusCode::CONFLICT,
                            ErrorData::header_mismatch(HANDLE_CONFLICT_MESSAGE, None),
                        );
                    }
                    Err(HandleMintError::OrgInactiveOrDenied(msg)) => {
                        return jsonrpc_status_response(
                            StatusCode::FORBIDDEN,
                            ErrorData::invalid_request(msg, None),
                        );
                    }
                    Err(HandleMintError::Internal(msg)) => {
                        return jsonrpc_status_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            ErrorData::internal_error(msg, None),
                        );
                    }
                }
            } else {
                if !eligible {
                    return jsonrpc_bad_request_response(ErrorData::invalid_params(
                        INVALID_HANDLE_MESSAGE,
                        None,
                    ));
                }
                match guard.handle_registry.verify(raw_handle, &identity.org_id, &owner).await {
                    Ok(verified) => {
                        active_handle_hash = Some(verified.handle_hash);
                        verified_raw_for_echo = Some(verified.raw_handle);
                    }
                    Err(HandleVerifyError::InvalidOrExpired) => {
                        return jsonrpc_bad_request_response(ErrorData::invalid_params(
                            INVALID_HANDLE_MESSAGE,
                            None,
                        ));
                    }
                    Err(HandleVerifyError::Storage(msg)) => {
                        tracing::warn!(error = %msg, "MCP context handle verification storage error");
                        return jsonrpc_status_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            ErrorData::internal_error("context handle storage error", None),
                        );
                    }
                }
            }
        }

        if let Some(ref hash) = active_handle_hash {
            req.extensions_mut().insert(VerifiedMcpContextHandle(hash.clone()));
        }

        let handle_ctx = if guard.stateless_handles_enabled && *req.method() == Method::POST {
            let ctx = Mcp2026HandleContext {
                registry: guard.handle_registry.clone(),
                org_id: identity.org_id.clone(),
                owner: owner.clone(),
                eligible,
                active_handle_hash: active_handle_hash.clone(),
                outcome: Arc::new(std::sync::Mutex::new(HandleResponseOutcome::Unchanged)),
            };
            req.extensions_mut().insert(ctx.clone());
            Some(ctx)
        } else {
            None
        };

        let mcp_anchor = identity
            .grant
            .as_ref()
            .map(|g| format!("cred:{}", g.credential_id))
            .or_else(|| active_handle_hash.as_deref().map(ua_store::mcp_handles::handle_anchor));
        if let Some(ref anchor) = mcp_anchor {
            req.extensions_mut().insert(VerifiedMcpSessionAnchor(anchor.clone()));
        }

        let mut resp = ua_tools::approvals::with_verified_session_anchor(
            mcp_anchor,
            registry.scope_caller(owner.clone(), next.run(req)),
        )
        .await;

        let outcome = handle_ctx
            .as_ref()
            .map(Mcp2026HandleContext::take_outcome)
            .unwrap_or(HandleResponseOutcome::Unchanged);
        let refused = matches!(outcome, HandleResponseOutcome::Refused);
        match outcome {
            HandleResponseOutcome::Conflict409 => {
                return jsonrpc_status_response(
                    StatusCode::CONFLICT,
                    ErrorData::header_mismatch(HANDLE_CONFLICT_MESSAGE, None),
                );
            }
            HandleResponseOutcome::Revoked => {}
            HandleResponseOutcome::Emit(raw) => {
                if resp.status().is_success() {
                    attach_handle_header(&mut resp, &raw);
                }
            }
            HandleResponseOutcome::Unchanged | HandleResponseOutcome::Refused => {
                let success = resp.status().is_success();
                match fresh_mint_for_rollback {
                    Some(hash) if refused || !success => {
                        guard.handle_registry.rollback_fresh_mint(&identity.org_id, &owner, &hash).await;
                    }
                    _ => {
                        if success && let Some(raw) = verified_raw_for_echo {
                            attach_handle_header(&mut resp, &raw);
                        }
                    }
                }
            }
        }
        return resp;
    }

    let mut req_sid: Option<String> = None;
    for val in req.headers().get_all(MCP_SESSION_ID_HEADER) {
        let Ok(raw) = val.to_str() else {
            return session_not_found_response();
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(prev) = &req_sid {
            if prev != trimmed {
                return (StatusCode::BAD_REQUEST, "Bad Request: conflicting Mcp-Session-Id headers")
                    .into_response();
            }
        } else {
            req_sid = Some(trimmed.to_string());
        }
    }

    if let Some(sid) = req_sid.as_deref()
        && !registry.check_access(sid, &owner).await
    {
        return session_not_found_response();
    }

    let method = req.method().clone();
    let mcp_anchor = identity.grant.as_ref().map(|g| format!("cred:{}", g.credential_id)).or_else(|| {
        if identity.verified { req_sid.as_deref().map(ua_store::approvals::mcp_session_anchor) } else { None }
    });
    if let Some(ref anchor) = mcp_anchor {
        req.extensions_mut().insert(VerifiedMcpSessionAnchor(anchor.clone()));
    }
    let resp = ua_tools::approvals::with_verified_session_anchor(
        mcp_anchor,
        registry.scope_caller(owner.clone(), next.run(req)),
    )
    .await;

    if let Some(resp_sid) = resp
        .headers()
        .get(MCP_SESSION_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        registry.record_live_session(resp_sid, &owner).await;
    } else if let Some(sid) = req_sid.as_deref() {
        if (method == Method::DELETE && resp.status().is_success()) || resp.status() == StatusCode::NOT_FOUND
        {
            registry.forget_live_session(sid).await;
        } else if resp.status().is_success() {
            registry.touch_session(sid, &owner).await;
        }
    }

    resp
}

/// Server-verified session anchor attached to HTTP request extensions by
/// [`guard_mcp_session`] so [`UaMcp::invoke`] can re-scope it across `rmcp`
/// and `state.calls.spawn` task boundaries (`docs/approvals.md` §2.2, `#3185`).
#[derive(Clone, Debug)]
struct VerifiedMcpSessionAnchor(String);

/// The Streamable HTTP service mounted at `/mcp`.
pub fn http_service(state: AppState, ct: CancellationToken) -> Router {
    http_service_with_session_cap(state, ct, None)
}

fn http_service_with_session_cap(
    state: AppState,
    ct: CancellationToken,
    max_sessions_override: Option<usize>,
) -> Router {
    let cfg = state.hub.cfg();
    // Same list as the `/api` and `/ui` guard: `allowed_hosts` plus the host of `public_url`.
    let hosts = crate::guard::effective_allowed_hosts(cfg);

    let mut session_manager = LocalSessionManager::default();
    session_manager.session_config.keep_alive = cfg.mcp_session_idle_timeout();
    let session_manager = Arc::new(session_manager);

    let persist_path = state.hub.db().path().map(|_| cfg.home.join(SESSIONS_FILE_NAME));
    let registry = Arc::new(match max_sessions_override {
        Some(cap) => McpSessionRegistry::with_max_sessions(
            cfg.mcp_session_resume_ttl(),
            persist_path,
            cfg.clock,
            Some(session_manager.clone()),
            cap,
        ),
        None => McpSessionRegistry::new(
            cfg.mcp_session_resume_ttl(),
            persist_path,
            cfg.clock,
            Some(session_manager.clone()),
        ),
    });

    let mut config = StreamableHttpServerConfig::default()
        .with_allowed_hosts(hosts)
        .with_legacy_session_mode(true)
        .with_stateless_protocol_metadata_required(true)
        .with_cancellation_token(ct);
    if registry.resumption_enabled() {
        config.session_store = Some(registry.clone() as Arc<dyn SessionStore>);
    }

    let handle_registry = Arc::new(McpHandleRegistry::new(state.hub.db().clone(), cfg));
    let guard_state = McpGuardState {
        registry,
        handle_registry,
        protocol_2026_enabled: cfg.mcp_protocol_2026_enabled,
        stateless_handles_enabled: cfg.mcp_stateless_handles_enabled,
    };
    let service = StreamableHttpService::new(move || Ok(UaMcp::new(state.clone())), session_manager, config);
    Router::new()
        .fallback_service(service)
        .layer(axum::middleware::from_fn_with_state(guard_state, guard_mcp_session))
}

/// Serve MCP over stdin/stdout until the client disconnects.
///
/// Stdio runs as an unauthenticated local caller, which is single-organization
/// only: refuse to start whenever `orgs` holds any organization other than
/// `default` (active or suspended) or cannot be read.
pub async fn serve_stdio(state: AppState, label: Option<String>) -> anyhow::Result<()> {
    let hub = state.hub.clone();
    tokio::task::spawn_blocking(move || crate::auth::check_local_auth_policy(&hub))
        .await
        .map_err(|e| anyhow::anyhow!("local auth policy check failed: {e}"))??;
    let server = UaMcp::stdio(state, label).serve(rmcp::transport::stdio()).await?;
    server.waiting().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_uri_parser_accepts_known_task_and_memory_routes() {
        assert_eq!(
            parse_resource_uri("ua://tasks/open").unwrap(),
            ResourceRoute {
                template_uri: "ua://tasks/open",
                tool: "task_list",
                args: json!({ "status": "open", "fields": "compact" }),
            }
        );
        assert_eq!(
            parse_resource_uri("ua://tasks/doing").unwrap(),
            ResourceRoute {
                template_uri: "ua://tasks/doing",
                tool: "task_list",
                args: json!({ "status": "doing", "fields": "compact" }),
            }
        );
        assert_eq!(
            parse_resource_uri("ua://tasks/42/packet").unwrap(),
            ResourceRoute {
                template_uri: "ua://tasks/{id}/packet",
                tool: "session_packet",
                args: json!({ "task_id": 42 }),
            }
        );
        assert_eq!(
            parse_resource_uri("ua://tasks/42/context-pack").unwrap(),
            ResourceRoute {
                template_uri: "ua://tasks/{id}/context-pack",
                tool: "context_pack",
                args: json!({ "task_id": 42, "budget": 4_000 }),
            }
        );
        assert_eq!(
            parse_resource_uri("ua://memory/context-pack").unwrap(),
            ResourceRoute {
                template_uri: "ua://memory/context-pack",
                tool: "context_pack",
                args: json!({ "budget": 4_000, "format": "hook" }),
            }
        );
        assert_eq!(
            parse_resource_uri("ua://memory/context-pack/ledger%20anchor").unwrap(),
            ResourceRoute {
                template_uri: "ua://memory/context-pack/{query}",
                tool: "context_pack",
                args: json!({ "query": "ledger anchor", "budget": 4_000 }),
            }
        );
        assert_eq!(
            parse_resource_uri("ua://memory/recent").unwrap(),
            ResourceRoute {
                template_uri: "ua://memory/recent",
                tool: "memory_list",
                args: json!({ "limit": 25 }),
            }
        );
        assert_eq!(
            parse_resource_uri("ua://memory/mem-abc").unwrap(),
            ResourceRoute {
                template_uri: "ua://memory/{id}",
                tool: "memory_get",
                args: json!({ "id": "mem-abc" }),
            }
        );
        assert_eq!(
            parse_resource_uri("ua://memory/search/ledger%20anchor").unwrap(),
            ResourceRoute {
                template_uri: "ua://memory/search/{query}",
                tool: "memory_search",
                args: json!({ "query": "ledger anchor" }),
            }
        );
    }

    #[test]
    fn resource_uri_parser_fails_closed_on_bad_scheme_ids_or_escapes() {
        for bad in [
            "http://tasks/open",
            "ua://unknown/thing",
            "ua://tasks/0/packet",
            "ua://tasks/-3/packet",
            "ua://tasks/abc/packet",
            "ua://tasks/0/context-pack",
            "ua://tasks/-3/context-pack",
            "ua://tasks/abc/context-pack",
            "ua://memory/context-pack/",
            "ua://memory/context-pack/%20",
            "ua://memory/",
            "ua://memory/a/b",
            "ua://memory/search/",
            "ua://memory/search/%20",
            "ua://memory/search/%ZZ",
            "ua://memory/search/%00",
        ] {
            assert!(parse_resource_uri(bad).is_err(), "expected refusal for {bad:?}");
        }
    }

    #[test]
    fn prompt_name_parser_accepts_pinned_skills_and_rejects_bad_inputs() {
        assert_eq!(
            parse_prompt_name("skill:release-check@1").unwrap(),
            SkillPromptRef { name: "release-check".into(), version: 1 }
        );
        assert_eq!(
            parse_prompt_name("skill:a1@42").unwrap(),
            SkillPromptRef { name: "a1".into(), version: 42 }
        );
        for bad in [
            "",
            "release-check@1",
            "skill:release-check",
            "skill:@1",
            "skill:release-check@",
            "skill:release-check@0",
            "skill:release-check@-2",
            "skill:release-check@abc",
            "skill:a/b@1",
            "skill:a@b@1",
            "skill:a b@1",
            "skill:a\0b@1",
        ] {
            assert!(parse_prompt_name(bad).is_err(), "expected refusal for {bad:?}");
        }
    }

    #[test]
    fn resource_uri_parser_accepts_plans_vault_and_org_routes() {
        assert_eq!(
            parse_resource_uri("ua://plans").unwrap(),
            ResourceRoute {
                template_uri: "ua://plans",
                tool: "plan_manage",
                args: json!({ "action": "list", "params": { "status": "active" } }),
            }
        );
        assert_eq!(
            parse_resource_uri("ua://plans/plan-abc").unwrap(),
            ResourceRoute {
                template_uri: "ua://plans/{id}",
                tool: "plan_manage",
                args: json!({ "action": "get", "params": { "plan_id": "plan-abc" } }),
            }
        );
        assert_eq!(
            parse_resource_uri("ua://vault/notes").unwrap(),
            ResourceRoute {
                template_uri: "ua://vault/notes",
                tool: "vault_list",
                args: json!({ "glob": "**/*.md" }),
            }
        );
        assert_eq!(
            parse_resource_uri("ua://vault/notes/Wiki/Architecture.md").unwrap(),
            ResourceRoute {
                template_uri: "ua://vault/notes/{path}",
                tool: "vault_read",
                args: json!({ "path": "Wiki/Architecture.md" }),
            }
        );
        assert_eq!(
            parse_resource_uri("ua://vault/notes/Wiki%2FDesign%20Doc.md").unwrap(),
            ResourceRoute {
                template_uri: "ua://vault/notes/{path}",
                tool: "vault_read",
                args: json!({ "path": "Wiki/Design Doc.md" }),
            }
        );
        assert_eq!(
            parse_resource_uri("ua://org/chart").unwrap(),
            ResourceRoute { template_uri: "ua://org/chart", tool: "org_registry_read", args: json!({}) }
        );
        assert_eq!(
            parse_resource_uri("ua://org/members").unwrap(),
            ResourceRoute { template_uri: "ua://org/members", tool: "org_member_list", args: json!({}) }
        );
        for bad in [
            "ua://plans/",
            "ua://plans/a/b",
            "ua://plans/%00",
            "ua://plans/%ZZ",
            "ua://vault/notes/",
            "ua://vault/notes/%20",
            "ua://vault/notes/%00",
            "ua://vault/notes/%ZZ",
            "ua://org/unknown",
        ] {
            assert!(parse_resource_uri(bad).is_err(), "expected refusal for {bad:?}");
        }
    }

    #[test]
    fn mcp_span_redaction_helpers_cap_and_bound_values() {
        // Request id sanitization strips control chars & non-ASCII and caps at 64 chars.
        assert_eq!(sanitize_request_id(&NumberOrString::Number(42)).as_deref(), Some("42"));
        assert_eq!(
            sanitize_request_id(&NumberOrString::String("req-\n\t\x00-ok-é".into())).as_deref(),
            Some("req--ok-")
        );
        let long_id = "a".repeat(120);
        assert_eq!(sanitize_request_id(&NumberOrString::String(long_id.into())).map(|s| s.len()), Some(64));
        assert_eq!(sanitize_request_id(&NumberOrString::String("\x00\r\n".into())), None);

        // Session digest is deterministic 16 lowercase hex chars, never the raw session value.
        let raw_sid = "mcp-session-secret-raw-id-0123456789";
        let digest = sha256_prefix_16(raw_sid);
        assert_eq!(digest.len(), 16);
        assert!(digest.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));
        assert_ne!(digest, raw_sid);
        assert_eq!(digest, sha256_prefix_16(raw_sid));

        // Error types are strictly bounded static codes, never raw error messages.
        let secret_err = ErrorData::invalid_params("raw secret detail must never appear", None);
        assert_eq!(bounded_mcp_error_type(&secret_err), "invalid_params");
        let ua_err = ua_error_to_mcp(UaError::denied("profile_denied", "sensitive detail"));
        assert_eq!(bounded_mcp_error_type(&ua_err), "denied");
    }

    /// Regression test (CTO review on ua-rust#462): once a live session's
    /// ownership entry is LRU-evicted past the cap, its `LocalSessionManager`
    /// worker is closed and `guard_mcp_session` fails closed with HTTP `404`
    /// for foreign callers (and the evicted owner) on `POST`, `GET`, and `DELETE`.
    #[tokio::test]
    async fn evicted_live_session_closes_worker_and_fails_closed_for_foreign_caller() {
        use axum::body::Body;
        use http_body_util::BodyExt;
        use secrecy::SecretString;
        use tower::ServiceExt;

        let tok_a = "evict-test-a-token-not-real-0123456789ab";
        let tok_b = "evict-test-b-token-not-real-0123456789ab";
        let mut cfg = ua_core::Config::for_home(std::env::temp_dir());
        cfg.oauth_enabled = false;
        cfg.enforce_auth = true;
        cfg.mcp_session_idle_timeout_s = 1800;
        cfg.mcp_session_resume_ttl_s = 0;
        cfg.agent_tokens = Some(SecretString::from(format!("builder-1:{tok_a},builder-2:{tok_b}")));

        let hub = ua_tools::Hub::in_memory(cfg).unwrap();
        let state = AppState::new(hub, Arc::new(ua_tools::builtin_registry()));
        let app = Router::new()
            .nest_service(
                "/mcp",
                http_service_with_session_cap(state.clone(), CancellationToken::new(), Some(2)),
            )
            .layer(axum::middleware::from_fn_with_state(state.clone(), crate::auth::authenticate))
            .layer(axum::middleware::from_fn_with_state(state.clone(), crate::guard::protect))
            .with_state(state);

        let open_session = |app: Router, tok: &'static str| async move {
            let init = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": { "name": "evict-test", "version": "0.1" }
                }
            });
            let req = Request::post("/mcp")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {tok}"))
                .header("accept", "application/json, text/event-stream")
                .header("host", "localhost")
                .body(Body::from(init.to_string()))
                .unwrap();
            let resp = app.oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            resp.headers().get(MCP_SESSION_ID_HEADER).unwrap().to_str().unwrap().to_string()
        };

        // Open victim session (slot 1/2), then fill and exceed cap (2/2 -> evicts victim).
        let sid_victim = open_session(app.clone(), tok_a).await;
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let _sid_b1 = open_session(app.clone(), tok_b).await;
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let _sid_b2 = open_session(app.clone(), tok_b).await;

        // Foreign caller presenting evicted victim sid MUST get opaque 404 on POST, GET, DELETE.
        let rpc = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "profile_status", "arguments": {} }
        });
        for (method, body) in [
            (Method::POST, Body::from(rpc.to_string())),
            (Method::GET, Body::empty()),
            (Method::DELETE, Body::empty()),
        ] {
            let mut b = Request::builder()
                .method(method.clone())
                .uri("/mcp")
                .header("authorization", format!("Bearer {tok_b}"))
                .header("mcp-session-id", sid_victim.as_str())
                .header("host", "localhost");
            if method == Method::POST {
                b = b
                    .header("content-type", "application/json")
                    .header("accept", "application/json, text/event-stream");
            } else if method == Method::GET {
                b = b.header("accept", "text/event-stream");
            }
            let resp = app.clone().oneshot(b.body(body).unwrap()).await.unwrap();
            let status = resp.status();
            let text =
                String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
            assert_eq!(status, StatusCode::NOT_FOUND, "foreign {method} on evicted sid must 404: {text}");
            assert_eq!(text, "Not Found: Session not found");
        }
    }
}
