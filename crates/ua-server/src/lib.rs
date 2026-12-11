//! Adapters over the governed tool registry: MCP (stdio and Streamable
//! HTTP), the HTTP/JSON API, and the web UI. Every adapter resolves a
//! [`ua_core::Caller`] and calls [`ua_tools::Registry::call`]; none of them
//! runs a tool directly.

pub mod api;
pub mod auth;
pub mod compat_api;
pub mod events;
pub mod github_api;
pub mod guard;
pub mod inbox_api;
pub mod listen;
pub mod login;
#[cfg(feature = "mcp-server")]
pub mod mcp;
pub mod node_api;
pub mod oauth;
pub mod platform_api;
pub mod posthog_logs;
pub mod proposals_api;
pub mod proxy;
pub mod slack_api;
#[cfg(feature = "slack-socket")]
pub mod slack_socket;
pub mod uds;
pub mod ui;

use std::sync::Arc;

use axum::Router;
use futures::FutureExt;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use ua_tools::{Hub, Registry};

/// Shared state for HTTP handlers.
#[derive(Clone)]
pub struct AppState {
    pub hub: Hub,
    pub registry: Arc<Registry>,
    /// The browser-session cookie key, cached so authenticated UI requests
    /// do not read `ui_keys` ([`login::CookieKeyCache`]).
    pub cookie_key: Arc<login::CookieKeyCache>,
    /// Short-TTL cache (~1 s) for the single-organization auth-policy check
    /// on live unauthenticated event streams ([`auth::AuthPolicyCache`]).
    pub auth_policy: Arc<auth::AuthPolicyCache>,
    /// Cancelled when the server shuts down: long-lived responses (event
    /// streams) end on it so a graceful shutdown does not wait on them.
    /// [`router`] sets it to the server's token.
    pub shutdown: CancellationToken,
    /// MCP tool calls in flight, each run as its own task so a shutdown can
    /// wait for it even when the MCP session it came from is torn down.
    pub calls: TaskTracker,
    /// The process-wide PostHog client, `None` when `POSTHOG_PROJECT_TOKEN` is
    /// not configured. Built once in [`serve_http_on`] ([`init_posthog`]);
    /// call sites capture through `if let Some(ph) = &state.posthog`.
    pub posthog: Option<Arc<posthog::Client>>,
}

impl AppState {
    pub fn new(hub: Hub, registry: Arc<Registry>) -> Self {
        Self {
            hub,
            registry,
            cookie_key: Arc::new(login::CookieKeyCache::new()),
            auth_policy: Arc::new(auth::AuthPolicyCache::new()),
            shutdown: CancellationToken::new(),
            calls: TaskTracker::new(),
            posthog: None,
        }
    }
}

/// Build the one PostHog client for this process from `POSTHOG_PROJECT_TOKEN`
/// and `POSTHOG_HOST`. A missing token never breaks the hub: it warns outside
/// production and returns `None`, and every capture is guarded on the option.
pub async fn init_posthog() -> Option<Arc<posthog::Client>> {
    let env = |key: &str| std::env::var(key).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let Some(token) = env("POSTHOG_PROJECT_TOKEN") else {
        if std::env::var("APP_ENV").as_deref() != Ok("production") {
            tracing::warn!(
                "POSTHOG_PROJECT_TOKEN variable required by PostHog is missing or un-configured, this causes events to be silently missed. This error stops appearing once POSTHOG_PROJECT_TOKEN is configured"
            );
        }
        return None;
    };
    let host = env("POSTHOG_HOST").unwrap_or_else(|| "https://us.i.posthog.com".to_string());
    // Error tracking: uncaught panics (in any thread or tokio task, including
    // request handlers) reach PostHog through the SDK's process-wide panic hook,
    // which routes through the SDK's global client. The previously installed
    // hook still runs afterwards. Set up once, here.
    let panic_options = posthog::ClientOptionsBuilder::default()
        .api_key(token.clone())
        .host(host.as_str())
        .error_tracking(
            posthog::ErrorTrackingOptionsBuilder::default()
                .capture_panics(true)
                .build()
                .expect("valid PostHog error tracking options"),
        )
        .build();
    match panic_options {
        Ok(options) => {
            if let Err(e) = posthog::init_global(options).await {
                tracing::warn!("PostHog panic capture not enabled: {e}");
            }
        }
        Err(e) => tracing::warn!("PostHog panic capture not enabled: {e}"),
    }
    let options = posthog::ClientOptions::from((token.as_str(), host.as_str()));
    Some(Arc::new(posthog::client(options).await))
}

pub const INSTRUCTIONS: &str = "Agent-operations hub. One governed tool surface for every agent: tasks, plans, \
delegation, messages, memory, vault and workspace tools behind identity, profile, policy and approval checks. \
Search memory before asking the user to repeat themselves. Calls that need a human return approval_required with \
an approval id; retry the identical call after it is approved.";

/// Whether this build serves MCP (`/mcp`, `ua mcp`): the `mcp-server`
/// feature, on by default.
pub const MCP_SERVER: bool = cfg!(feature = "mcp-server");

/// What `ua serve` logs at startup when [`MCP_SERVER`] is off.
pub const NO_MCP_SERVER_WARNING: &str = "built without the mcp-server feature: this hub serves no MCP (no /mcp \
route, no `ua mcp`); MCP clients cannot connect. The JSON API (/api/tools), the UI and OAuth for /api still work.";

/// Build the full HTTP router: `/mcp` (with the `mcp-server` feature),
/// `/api`, health, and the Slack routes when configured
/// ([`slack_api::mount_status`]). Cancelling `ct` ends MCP sessions and open event streams.
pub fn router(state: AppState, ct: CancellationToken) -> Router {
    let state = AppState { shutdown: ct.clone(), ..state };
    #[cfg(feature = "mcp-server")]
    let app = match state.posthog.clone() {
        Some(ph) => {
            Router::new().nest_service("/mcp", mcp::http_service_with_analytics(state.clone(), ct, ph))
        }
        None => Router::new().nest_service("/mcp", mcp::http_service(state.clone(), ct)),
    };
    #[cfg(not(feature = "mcp-server"))]
    let app = {
        // Only the MCP service holds the token; `state.shutdown` has a clone.
        let _ = ct;
        Router::new()
    };
    app.merge(api::routes())
        .merge(oauth::routes())
        .merge(login::routes())
        .merge(compat_api::routes())
        .merge(inbox_api::routes())
        .merge(github_api::routes(state.hub.cfg()))
        .merge(node_api::routes())
        .merge(platform_api::routes())
        .merge(proposals_api::routes())
        .merge(slack_api::routes(state.hub.cfg()))
        .merge(ui::routes(state.clone()))
        .layer(axum::middleware::from_fn_with_state(state.clone(), auth::authenticate))
        .layer(axum::middleware::from_fn_with_state(state.clone(), guard::protect))
        .layer(tower_http::trace::TraceLayer::new_for_http())
        .with_state(state)
}

/// Start the Slack Socket Mode transport on the task tracker when
/// configured ([`ua_tools::families::slack::socket_status`]), and log one line
/// saying whether it runs and, if not, why. It stops when `ct` is cancelled.
pub fn start_slack_socket(state: &AppState, ct: &CancellationToken) {
    use ua_tools::families::slack::{self, SocketState};
    let cfg = state.hub.cfg();
    match slack::socket_status(cfg) {
        #[cfg(feature = "slack-socket")]
        Ok(token) => {
            tracing::info!("Slack Socket Mode starting");
            slack::set_socket_state(SocketState::Connecting);
            state.calls.spawn(slack_socket::run(state.clone(), token, ct.clone()));
        }
        // ua-tools reports the feature on while this crate was built without
        // it (feature unification): the transport is not here either.
        #[cfg(not(feature = "slack-socket"))]
        Ok(_) => {
            let _ = ct;
            slack::set_socket_state(SocketState::NotCompiled);
            tracing::warn!(
                "Slack Socket Mode not started: ua-server was built without the slack-socket feature"
            );
        }
        Err(why) => {
            let _ = ct;
            if cfg.slack_socket_mode && !slack::SOCKET_COMPILED {
                slack::set_socket_state(SocketState::NotCompiled);
                tracing::warn!("{why}");
            } else if cfg.slack_socket_mode {
                tracing::warn!("{why}");
            } else {
                tracing::info!("{why}");
            }
        }
    }
}

/// Serve HTTP until `ct` is cancelled, binding `bind` (and, for a loopback
/// `bind`, the other loopback family of its port: [`listen::bind_hub`]).
pub async fn serve_http(state: AppState, ct: CancellationToken) -> anyhow::Result<()> {
    serve_http_on(state, ct, listen::Inherited::None).await
}

/// Serve HTTP until `ct` is cancelled on the sockets a service manager passed
/// (`inherited`, taken with [`listen::Inherited::take`] before the runtime
/// started), or, when none were passed, on the addresses [`serve_http`]
/// binds. Every listener serves the same router with the peer address as
/// `ConnectInfo<SocketAddr>`.
pub async fn serve_http_on(
    mut state: AppState,
    ct: CancellationToken,
    inherited: listen::Inherited,
) -> anyhow::Result<()> {
    // Refuse before sweeping Slack commands or binding a port if unauthenticated
    // mode is configured on a multi-organization database.
    auth::check_auth_policy(&state.hub)?;
    // The once-only bootstrap of the configured hub owners (slice M2 of
    // docs/identity-migration.md), before any sign-in can be served: each
    // `human_identities` label without a tombstone gets its user and its
    // default-organization owner membership.
    let hub = state.hub.clone();
    tokio::task::spawn_blocking(move || ua_tools::people::bootstrap(&hub)).await??;
    let bind = state.hub.cfg().bind;
    // Before anything is served: Slack commands admitted before the hub last
    // stopped, with no recorded outcome, are ledgered (outcome unknown).
    match slack_api::sweep_abandoned(&state.hub).await {
        Ok(0) => {}
        Ok(n) => tracing::warn!(
            n,
            "Slack commands admitted before the last stop have no recorded outcome; ledgered as abandoned (outcome unknown, check tool_calls)"
        ),
        Err(e) => tracing::warn!(code = e.code(), "could not sweep abandoned Slack commands"),
    }
    let socket_activated = !inherited.is_none();
    let acquired = listen::acquire(bind, state.hub.cfg().bind_all_loopback, inherited)?;
    // Nodes learn from `hub_features` whether runs may outlive a hub restart.
    ua_tools::families::nodes::set_port_held(acquired.port_held);
    let mut listeners = Vec::new();
    for l in acquired.listeners {
        listeners.push(tokio::net::TcpListener::from_std(l)?);
    }
    let addrs: Vec<String> =
        listeners.iter().filter_map(|l| l.local_addr().ok()).map(|a| a.to_string()).collect();
    tracing::info!(
        %bind,
        listen = %addrs.join(", "),
        socket_activated,
        port_held = acquired.port_held,
        tools = state.registry.len(),
        mcp = MCP_SERVER,
        "hub listening"
    );
    if !MCP_SERVER {
        tracing::warn!("{NO_MCP_SERVER_WARNING}");
    }
    match slack_api::mount_status(state.hub.cfg()) {
        Ok(_) => tracing::info!(
            commands = slack_api::COMMANDS_PATH,
            events = slack_api::EVENTS_PATH,
            "Slack routes mounted"
        ),
        Err(why) => tracing::info!("{why}"),
    }
    // One PostHog client per process, shared through the state the router clones.
    state.posthog = init_posthog().await;
    // PostHog Logs: only the lines written through `ph_logs` are exported.
    let ph_logs = posthog_logs::PostHogLogs::init().await;
    if let Some(logs) = &ph_logs {
        logs.info(
            "hub started",
            &[
                ("tool_count", state.registry.len().to_string()),
                ("mcp_server", MCP_SERVER.to_string()),
                ("listeners", addrs.len().to_string()),
                ("socket_activated", socket_activated.to_string()),
            ],
        );
        if !MCP_SERVER {
            logs.warn("hub built without the mcp-server feature", &[]);
        }
    }
    start_slack_socket(&state, &ct);
    let app = router(state.clone(), ct.clone());
    let app_tcp = app.clone().into_make_service_with_connect_info::<std::net::SocketAddr>();
    // One router (one MCP session manager) behind every listener; each drains on the same token.
    let mut servers: Vec<_> = listeners
        .into_iter()
        .map(|listener| {
            let ct = ct.clone();
            axum::serve(listener, app_tcp.clone())
                .with_graceful_shutdown(async move { ct.cancelled_owned().await })
                .into_future()
                .boxed()
        })
        .collect();
    servers.extend(socket_servers(&state, &app, &ct)?);
    let served = futures::future::try_join_all(servers).await;
    // `capture` is fire-and-forget: deliver queued events before the process exits.
    if let Some(ph) = &state.posthog {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            ph.flush().await;
            ph.shutdown().await;
        })
        .await;
    }
    if let Some(logs) = ph_logs {
        match &served {
            Ok(_) => logs.info("hub stopped", &[]),
            Err(e) => logs.warn("hub stopped with a listener error", &[("error_kind", format!("{:?}", e.kind()))]),
        }
        logs.shutdown().await;
    }
    served?;
    Ok(())
}

/// One bound Unix-socket listener and the policy it enforces, or `None` for a
/// listener whose accept policy cannot be evaluated yet (fail closed: the
/// socket is not opened at all).
type SocketServer = std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send>>;

fn socket_spec(
    name: uds::ListenerName,
    cfg: &ua_core::Config,
) -> anyhow::Result<Option<(uds::Policy, Option<u32>)>> {
    let sockets = &cfg.sockets;
    let uid_policy = |uid: Option<u32>| -> anyhow::Result<Option<(uds::Policy, Option<u32>)>> {
        let Some(uid) = uid else { return Ok(None) };
        let group = uds::primary_gid_of(uid)
            .map_err(|e| anyhow::anyhow!("uid {uid} has no resolvable primary group: {e}"))?;
        Ok(Some((uds::Policy::Uid(uid), Some(group))))
    };
    let group_policy = |gid: Option<u32>| gid.map(|g| (uds::Policy::Group(g), Some(g)));
    Ok(match name {
        uds::ListenerName::Node | uds::ListenerName::Runs => {
            // A node listener needs the node's uid; without it none is opened,
            // the same fail-closed answer as a group listener without its
            // group, and doctor says the same.
            let Some((policy, group)) = uid_policy(sockets.node_uid)? else {
                return Ok(None);
            };
            Some((policy, group))
        }
        uds::ListenerName::Operator => group_policy(sockets.operator_gid),
        uds::ListenerName::Client => group_policy(sockets.client_gid),
        // The MCP listener's policy needs the peer's cgroup (Linux) or pool
        // uid and nonce (macOS), neither of which this hub reads yet.
        uds::ListenerName::Mcp => None,
    })
}

/// Bind and serve every configured Unix-socket listener.
///
/// Inert unless `[sockets] dir` is set: with no directory the hub binds no
/// socket and the returned list is empty, so serving behaviour is unchanged.
fn socket_servers(
    state: &AppState,
    app: &axum::Router,
    ct: &CancellationToken,
) -> anyhow::Result<Vec<SocketServer>> {
    let cfg = state.hub.cfg();
    let Some(root) = cfg.sockets.dir.clone() else {
        return Ok(Vec::new());
    };
    let owner = uds::own_uid();
    // The root itself: traversable, not writable by the groups that use it.
    uds::check_socket_root(&root, owner)?;
    let uds_app = app.clone().into_make_service_with_connect_info::<uds::UdsPeer>();
    let mut servers = Vec::new();
    for name in uds::ListenerName::ALL {
        let Some((policy, group)) = socket_spec(name, cfg)? else {
            tracing::warn!(
                listener = name.as_str(),
                node_uid = cfg.sockets.node_uid,
                "unix listener not opened: its accept policy is not configured or not \
                 implementable here (fail closed)"
            );
            continue;
        };
        let dir = root.join(name.as_str());
        // Fail start on a directory another user can reach (R6).
        uds::check_listener_dir(&dir, owner, group)?;
        let listener = uds::bind_socket(&dir.join(name.socket_file()))?;
        tracing::info!(
            listener = name.as_str(),
            socket = %dir.join(name.socket_file()).display(),
            "unix listener bound"
        );
        let guarded = uds::Guarded::new(listener, name, policy, dir, owner, group);
        let ct = ct.clone();
        servers.push(
            axum::serve(guarded, uds_app.clone())
                .with_graceful_shutdown(async move { ct.cancelled_owned().await })
                .into_future()
                .boxed(),
        );
    }
    Ok(servers)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn state(cfg: ua_core::Config) -> AppState {
        AppState::new(Hub::in_memory(cfg).unwrap(), Arc::new(ua_tools::builtin_registry()))
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("ua-socket-spec-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        dir
    }

    /// A per-listener directory in mode 2750 belonging to `gid`, as a group
    /// listener needs it.
    fn listener_dir(root: &std::path::Path, name: uds::ListenerName, gid: u32) {
        use std::os::unix::ffi::OsStrExt;
        let dir = root.join(name.as_str());
        std::fs::create_dir(&dir).unwrap();
        let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path; the uid is left unchanged.
        assert_eq!(unsafe { libc::chown(c.as_ptr(), u32::MAX, gid) }, 0, "chgrp {gid} {}", dir.display());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o2750)).unwrap();
    }

    /// Every listener's policy configured for this process.
    fn all_policies(cfg: &mut ua_core::Config) -> (u32, u32) {
        let me = uds::own_uid();
        let primary = uds::primary_gid_of(me).expect("this uid has a passwd entry");
        cfg.sockets.node_uid = Some(me);
        cfg.sockets.operator_gid = Some(primary);
        cfg.sockets.client_gid = Some(primary);
        (me, primary)
    }

    #[test]
    fn socket_spec_opens_nothing_unconfigured_and_never_mcp() {
        let cfg = ua_core::Config::for_home(std::env::temp_dir());
        for name in uds::ListenerName::ALL {
            assert_eq!(socket_spec(name, &cfg).unwrap(), None, "{} with no [sockets] config", name.as_str());
        }

        let mut cfg = ua_core::Config::for_home(std::env::temp_dir());
        let (me, primary) = all_policies(&mut cfg);
        for name in uds::ListenerName::ALL {
            let want = match name {
                uds::ListenerName::Node | uds::ListenerName::Runs => {
                    Some((uds::Policy::Uid(me), Some(primary)))
                }
                uds::ListenerName::Operator | uds::ListenerName::Client => {
                    Some((uds::Policy::Group(primary), Some(primary)))
                }
                // Every other listener configured, and still no MCP socket.
                uds::ListenerName::Mcp => None,
            };
            assert_eq!(socket_spec(name, &cfg).unwrap(), want, "{}", name.as_str());
        }
    }

    #[tokio::test]
    async fn socket_servers_bind_nothing_by_default_and_never_mcp() {
        let ct = CancellationToken::new();

        // No `[sockets]` configuration: no socket, no error.
        let st = state(ua_core::Config::for_home(std::env::temp_dir()));
        let app = router(st.clone(), ct.clone());
        assert!(socket_servers(&st, &app, &ct).unwrap().is_empty(), "no dir binds no socket");

        // A directory alone opens nothing: every listener lacks its policy.
        let root = temp_dir("dir-only");
        let mut cfg = ua_core::Config::for_home(std::env::temp_dir());
        cfg.sockets.dir = Some(root.clone());
        let st = state(cfg);
        assert!(socket_servers(&st, &app, &ct).unwrap().is_empty(), "a dir without policies binds nothing");
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0, "nothing is created under the root");
        let _ = std::fs::remove_dir_all(&root);

        // Every policy configured, and an MCP directory that would pass the
        // checks: the four other listeners bind, MCP does not.
        let root = temp_dir("all");
        let mut cfg = ua_core::Config::for_home(std::env::temp_dir());
        cfg.sockets.dir = Some(root.clone());
        let (_, primary) = all_policies(&mut cfg);
        for name in uds::ListenerName::ALL {
            listener_dir(&root, name, primary);
        }
        let st = state(cfg);
        let servers = socket_servers(&st, &app, &ct).unwrap();
        assert_eq!(servers.len(), 4, "node, runs, operator and client");
        for name in uds::ListenerName::ALL {
            let sock = root.join(name.as_str()).join(name.socket_file());
            assert_eq!(sock.exists(), name != uds::ListenerName::Mcp, "{}", sock.display());
        }
        assert_eq!(std::fs::read_dir(root.join("mcp")).unwrap().count(), 0, "the MCP directory stays empty");
        drop(servers);
        let _ = std::fs::remove_dir_all(&root);
    }
}
