//! MCP adapter on the official `rmcp` SDK.
//!
//! Tool listing and calls are implemented by hand (not with the macro
//! router) so the list is filtered per caller profile and every call goes
//! through the governed registry.

use std::sync::Arc;

use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, Implementation, ListToolsResult,
    PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool, ToolAnnotations,
};
use rmcp::service::RequestContext;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ErrorData, RoleServer, ServerHandler, ServiceExt};
use serde_json::Value;
use tokio_util::sync::CancellationToken;
use ua_core::Caller;
use ua_core::identity::Transport;
use ua_tools::ToolDef;
use ua_tools::grant::{self, SessionGrant};

use crate::AppState;
use crate::auth::{AuthIdentity, LOCAL_LABEL, caller_for, session_key};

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
        if let Some(c) = &self.fixed_caller {
            return (**c).clone();
        }
        let parts = ctx.extensions.get::<axum::http::request::Parts>();
        let id = parts
            .and_then(|p| p.extensions.get::<AuthIdentity>().cloned())
            .unwrap_or_else(|| AuthIdentity::in_default(LOCAL_LABEL, ua_core::ActorKind::Anonymous, false));
        let key = parts.and_then(|p| session_key(&p.headers));
        caller_for(&self.state, &id, key, Transport::Mcp)
    }

    /// The session-credential grant of this request, if it carries one.
    fn grant(&self, ctx: &RequestContext<RoleServer>) -> Option<Arc<SessionGrant>> {
        if self.fixed_caller.is_some() {
            return None;
        }
        let parts = ctx.extensions.get::<axum::http::request::Parts>();
        parts.and_then(|p| p.extensions.get::<AuthIdentity>()).and_then(|id| id.grant.clone())
    }
}

pub fn to_mcp_tool(def: &ToolDef) -> Tool {
    let schema = match &def.input_schema {
        Value::Object(m) => m.clone(),
        _ => serde_json::Map::new(),
    };
    let mut tool = Tool::new(def.name, def.description, Arc::new(schema));
    tool.annotations = Some(ToolAnnotations::new().read_only(def.read_only).destructive(def.always_gated));
    tool
}

impl ServerHandler for UaMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("ua-rust", env!("CARGO_PKG_VERSION")))
            .with_instructions(crate::INSTRUCTIONS)
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let caller = self.caller(&ctx);
        let registry = &self.state.registry;
        let tools =
            grant::scope(self.grant(&ctx), async { registry.visible_to(&caller).map(to_mcp_tool).collect() })
                .await;
        Ok(ListToolsResult::with_all_items(tools))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let caller = self.caller(&ctx);
        let args = request.arguments.map(Value::Object).unwrap_or(Value::Null);
        let (registry, hub, name) =
            (self.state.registry.clone(), self.state.hub.clone(), request.name.to_string());
        // Its own tracked task: a shutdown waits for the call to finish (up
        // to its grace period) even if the session awaiting it is dropped.
        let call =
            grant::scope(self.grant(&ctx), async move { registry.call(&hub, &caller, &name, args).await });
        let result = self
            .state
            .calls
            .spawn(call)
            .await
            .unwrap_or_else(|e| Err(ua_core::UaError::internal(format!("tool call task failed: {e}"))));
        Ok(match result {
            Ok(v) => CallToolResult::structured(v),
            Err(e) => CallToolResult::structured_error(e.to_json()),
        }
        .into())
    }
}

fn http_config(state: &AppState, ct: CancellationToken) -> StreamableHttpServerConfig {
    // Same list as the `/api` and `/ui` guard: `allowed_hosts` plus the host of `public_url`.
    let hosts = crate::guard::effective_allowed_hosts(state.hub.cfg());
    StreamableHttpServerConfig::default()
        .with_allowed_hosts(hosts)
        .with_legacy_session_mode(true)
        .with_cancellation_token(ct)
}

/// The Streamable HTTP service mounted at `/mcp`.
pub fn http_service(
    state: AppState,
    ct: CancellationToken,
) -> StreamableHttpService<UaMcp, LocalSessionManager> {
    let config = http_config(&state, ct);
    StreamableHttpService::new(move || Ok(UaMcp::new(state.clone())), Default::default(), config)
}

/// The same service as [`http_service`], with PostHog MCP analytics: every
/// tool call it handles is captured as `$mcp_tool_call` through the shared
/// process client. The caller is identified by the hub's `AuthIdentity`
/// (the stable principal id, never a label or email); a request with none
/// stays anonymous. Used by [`crate::router`] when a client is configured.
pub fn http_service_with_analytics(
    state: AppState,
    ct: CancellationToken,
    posthog: Arc<posthog::Client>,
) -> StreamableHttpService<impl ServerHandler + Clone, LocalSessionManager> {
    use posthog::mcp::{Identity, McpAnalytics, McpOptionsBuilder};

    let config = http_config(&state, ct);
    let server = UaMcp::new(state);
    let options = McpOptionsBuilder::default()
        .identify(|request| {
            let id = request.http?.extensions.get::<AuthIdentity>()?;
            let distinct_id = id.distinct_id()?;
            let mut identity = Identity::new(distinct_id.to_string())
                .with_property("org_id", id.org_id.clone())
                .with_property("actor_kind", format!("{:?}", id.kind).to_lowercase());
            if let Some((kind, _)) = &id.principal {
                identity = identity.with_property("principal_kind", kind.as_str().to_string());
            }
            Some(identity)
        })
        .build();
    // One wrapped server, cloned per session: the clones share the analytics.
    let server = match options {
        Ok(options) => McpAnalytics::new(posthog, options).instrument(server),
        Err(e) => {
            tracing::warn!("PostHog MCP identify not enabled: {e}");
            posthog::mcp::instrument(server, posthog)
        }
    };
    StreamableHttpService::new(move || Ok(server.clone()), Default::default(), config)
}

/// Serve MCP over stdin/stdout until the client disconnects.
pub async fn serve_stdio(state: AppState, label: Option<String>) -> anyhow::Result<()> {
    let server = UaMcp::stdio(state, label).serve(rmcp::transport::stdio()).await?;
    server.waiting().await?;
    Ok(())
}
