//! HTTP authentication.
//!
//! A bearer starting `uas_` is a session credential and is checked only as
//! one ([`ua_tools::families::node_queue::credentials::verify`], every
//! request, nothing cached). Either kind, a node session's (bound to a
//! claimed ACP item) or a local dispatch run's (bound to the run and its
//! fence), is accepted on `/mcp`, `/api/tools` and `/api/whoami` only (any
//! other path answers 403), and runs as its agent under the `acp-session`
//! profile and the credential's grant. The row's kind decides which binding
//! it is checked against.
//!
//! Other bearer credentials, tried in order:
//! 1. static tokens from configuration (`UA_AGENT_TOKENS`),
//! 2. managed tokens, stored as SHA-256 digests in `agent_tokens`,
//! 3. OAuth access tokens (`uao_…`, digests in `oauth_tokens`), checked for
//!    expiry, revocation and audience: a token for `<issuer>/mcp` is valid on
//!    `/mcp` only; a token for `<issuer>` is valid on `/mcp` and `/api`.
//!
//! Without a bearer, a Control Center session cookie authenticates `/ui` and
//! `/api` requests (never `/mcp`), and every state-changing cookie request
//! must carry the session's CSRF token: on `/api` in `X-CSRF-Token`, checked
//! here; on `/ui` in that header or a `_csrf` form field, checked by
//! [`crate::ui::csrf::protect`] (the one CSRF check there).
//!
//! Comparison is constant time. A 401 carries the RFC 9728 challenge
//! (`resource_metadata`) when OAuth is on. With `enforce_auth` off — a
//! single-organization mode only, refused whenever `orgs` holds any
//! organization other than `default` (active or suspended) — requests without
//! a credential run as the local anonymous identity with the full tool
//! surface, like stdio.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use secrecy::ExposeSecret;
use subtle::ConstantTimeEq;
use ua_core::{ActorKind, PrincipalKind, Profile};
use ua_tools::families::node_queue::credentials;
use ua_tools::grant::SessionGrant;

use crate::AppState;
use crate::login::{self, CSRF_HEADER};
use crate::oauth;
use crate::uds::{Transport, UdsPeer};

/// The verified principal of one HTTP request.
#[derive(Debug, Clone)]
pub struct AuthIdentity {
    pub label: String,
    pub kind: ActorKind,
    pub verified: bool,
    /// Set for a session credential (either kind): the request runs under
    /// this grant.
    pub grant: Option<Arc<SessionGrant>>,
    /// The organization the credential resolves to: a managed token's
    /// (`agent_tokens.org_id`, its agent's), a session credential's
    /// (`session_credentials.org_id`), a Control Center session's (the
    /// membership its login chose, slice M2), else the default organization
    /// (static tokens, OAuth grants and anonymous callers).
    pub org_id: String,
    /// The principal the credential row is bound to, by its own type
    /// (condition D1 of `docs/identity-migration.md`, slice I7a): a managed
    /// token's `agent_id`, a static token's `'default'` agent row, an OAuth
    /// grant's `subject_id`, a session credential's agent id (else its node
    /// id), a Control Center session's user (`('user', users.id)`, slice
    /// M2). `None` for a person signed in any other way (a bearer token on a
    /// configured human label, Slack, the CLI), an anonymous caller, and a
    /// legacy row whose id is still `NULL`. It
    /// becomes [`ua_core::Caller::principal_kind`] / `principal_id` in
    /// [`caller_for`], and nowhere else.
    pub principal: Option<(PrincipalKind, String)>,
    /// Whether this identity authenticated with a hub bearer token (a static
    /// token from `UA_AGENT_TOKENS` or a managed `agent_tokens` token), as
    /// opposed to an OAuth token, a Control Center session cookie, a `uas_`
    /// session credential, or anonymous access. Bearer-only hook endpoints
    /// (`/api/inbox/*`) require this.
    pub hub_bearer: bool,
    /// How the request reached the hub (docs/executor.md, section 6.1). A
    /// Unix-socket connection carries the listener that accepted it and the
    /// kernel's peer record; a node credential is bound to both. TCP requests
    /// carry [`Transport::Tcp`].
    pub transport: Transport,
}

impl AuthIdentity {
    /// An identity in the default organization, bound to no principal id.
    pub fn in_default(label: impl Into<String>, kind: ActorKind, verified: bool) -> Self {
        Self {
            label: label.into(),
            kind,
            verified,
            grant: None,
            org_id: ua_core::DEFAULT_ORG.to_string(),
            principal: None,
            hub_bearer: false,
            transport: Transport::Tcp,
        }
    }

    /// The PostHog distinct id of this request's caller: the stable id of the
    /// principal the credential is bound to (`users.id`, an agent or node id),
    /// never a label, name or email. `None` for an anonymous caller or a
    /// credential bound to no principal id, which has no stable key: such a
    /// request is not captured against a person.
    pub fn distinct_id(&self) -> Option<&str> {
        self.principal.as_ref().map(|(_, id)| id.as_str()).filter(|id| !id.is_empty())
    }

    /// A PostHog event for this request's caller, already identified: the
    /// distinct id is [`Self::distinct_id`], the person properties go in
    /// `$set` (principal kind, organization and, in the default organization
    /// only, the name, as the ledger does), and the client's session key, when
    /// it sent one, is the `$session_id`. `None` when the caller has no stable
    /// id. Handlers build their events with this and add their own properties.
    pub fn posthog_event(&self, name: &str, session_key: Option<&str>) -> Option<posthog::Event> {
        let distinct_id = self.distinct_id()?;
        let mut event = posthog::Event::new(name, distinct_id);
        let mut person = serde_json::Map::new();
        if let Some((kind, _)) = &self.principal {
            person.insert("principal_kind".into(), kind.as_str().into());
        }
        person.insert("org_id".into(), self.org_id.clone().into());
        person.insert("actor_kind".into(), format!("{:?}", self.kind).to_lowercase().into());
        if self.org_id == ua_core::DEFAULT_ORG && self.verified {
            person.insert("name".into(), self.label.clone().into());
        }
        let _ = event.insert_prop("$set", serde_json::Value::Object(person));
        if let Some(session) = session_key {
            let _ = event.insert_prop("$session_id", session);
        }
        Some(event)
    }
}

/// Like [`AuthIdentity::posthog_event`], for code that holds the governed
/// [`ua_core::Caller`] built from the identity (the `/ui` handlers) rather than
/// the identity itself. Same distinct id (the principal id), same `$set`
/// person properties minus the name, and the caller's session key as
/// `$session_id`. `None` when the caller has no stable principal id.
pub fn caller_posthog_event(caller: &ua_core::Caller, name: &str) -> Option<posthog::Event> {
    let distinct_id = caller.principal_id.as_deref().filter(|id| !id.is_empty())?;
    let mut event = posthog::Event::new(name, distinct_id);
    let mut person = serde_json::Map::new();
    if let Some(kind) = &caller.principal_kind {
        person.insert("principal_kind".into(), kind.as_str().into());
    }
    person.insert("org_id".into(), caller.org_id.clone().into());
    person.insert("actor_kind".into(), format!("{:?}", caller.kind).to_lowercase().into());
    let _ = event.insert_prop("$set", serde_json::Value::Object(person));
    if let Some(session) = &caller.session_key {
        let _ = event.insert_prop("$session_id", session.as_str());
    }
    Some(event)
}

/// What a static or managed token resolves to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenIdentity {
    /// The label the caller acts under.
    pub label: String,
    /// The token's organization.
    pub org_id: String,
    /// The agent the token is bound to, read by id (a managed token) or
    /// once by its configured label in the default organization (a static
    /// token). `None` when no agent row holds an id for it yet.
    pub agent_id: Option<String>,
    /// The label the credential row recorded, when it differs from
    /// [`Self::label`] (a managed token whose agent was renamed): label
    /// refusals apply to both names.
    pub recorded: Option<String>,
}

/// Label used for unauthenticated local callers.
pub use ua_core::identity::LOCAL_LABEL;

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers.get(header::AUTHORIZATION)?.to_str().ok()?.strip_prefix("Bearer ").map(str::trim)
}

/// Resolve a presented static or managed token to an identity label, its
/// organization and the agent it is bound to. Blocking: it reads
/// `agent_tokens` and `agents`.
///
/// A static token is hub configuration and always resolves to the default
/// organization; it is refused while another organization's agent holds
/// its label, and is bound to the default organization's agent row its
/// label names. A managed token resolves to its own organization, which
/// must be its agent's, and, when its row carries an agent id, to that
/// agent under the label it holds now
/// ([`ua_tools::families::tokens::resolve_managed_token`]).
pub fn lookup_token(state: &AppState, token: &str) -> Option<TokenIdentity> {
    let presented = token.as_bytes();
    let mut found = None;
    // Check every static entry so timing does not depend on the match position.
    for (label, secret) in state.hub.cfg().static_tokens() {
        if bool::from(secret.expose_secret().as_bytes().ct_eq(presented)) {
            found = Some(label);
        }
    }
    let reserved = ua_tools::families::agents::Reserved::of(state.hub.cfg());
    if let Some(label) = found {
        let bound = state.hub.db().read(|c| {
            if ua_tools::families::tokens::held_outside_default(c, &reserved, &label)? {
                return Ok(None);
            }
            Ok(Some(ua_tools::families::tokens::static_token_agent_id(c, &label)?))
        });
        // Fails closed: an unreadable state refuses the token.
        let agent_id = bound.ok().flatten()?;
        return Some(TokenIdentity {
            label,
            org_id: ua_core::DEFAULT_ORG.to_string(),
            agent_id,
            recorded: None,
        });
    }
    let found = state
        .hub
        .db()
        .read(|c| ua_tools::families::tokens::resolve_managed_token(c, &reserved, token))
        .ok()
        .flatten()?;
    let recorded = (found.recorded != found.label).then_some(found.recorded);
    Some(TokenIdentity { label: found.label, org_id: found.org_id, agent_id: found.agent_id, recorded })
}

fn path_is(path: &str, prefix: &str) -> bool {
    path == prefix || path.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('/'))
}

/// Whether a row of another organization holds `label`, for a credential
/// that always resolves to the default organization (a Control Center
/// session, a Slack human). Fails closed: an unreadable state refuses.
pub async fn held_outside_default(state: &AppState, label: &str) -> bool {
    let label = label.to_string();
    let reserved = ua_tools::families::agents::Reserved::of(state.hub.cfg());
    state
        .hub
        .db()
        .read_async(move |c| ua_tools::families::tokens::held_outside_default(c, &reserved, &label))
        .await
        .unwrap_or(true)
}

/// Whether `label`, or the agent `agent_id` names, is a retired agent
/// identity. A lifecycle row keeps the label it was written under, so a
/// renamed agent is found by its id too: the credential's own id (slice
/// I7a), and `label`'s holder's id inside `is_retired` (slice I7c). Fails closed: an
/// unreadable lifecycle state refuses the credential for now.
fn retired(state: &AppState, label: &str, agent_id: Option<&str>) -> bool {
    state
        .hub
        .db()
        .read(|c| {
            Ok(ua_tools::families::governance::is_retired(c, label)?
                || match agent_id {
                    Some(id) => ua_store::principal_ids::agent_retired_by_id(c, id)?,
                    None => false,
                })
        })
        .unwrap_or(true)
}

/// The principal an agent credential names, when it names an id. A person's
/// credential names none until memberships exist (slice M1): a person who
/// heartbeats has an `agents` row, and recording a person's act against
/// that agent is what the writer-passed pairs exist to prevent (open
/// question 14 of `docs/identity-migration.md`).
fn agent_principal(is_agent: bool, agent_id: Option<String>) -> Option<(PrincipalKind, String)> {
    is_agent.then_some(agent_id).flatten().map(|id| (PrincipalKind::Agent, id))
}

/// Resolve any bearer credential for a request to `path`. A retired agent
/// identity resolves to nothing, whichever credential it presents (a static
/// token in configuration cannot be revoked any other way). The lookups
/// (managed tokens, OAuth tokens, agent lifecycle) run off the async runtime.
pub async fn resolve_bearer(state: &AppState, token: &str, path: &str) -> Option<AuthIdentity> {
    let (state, token, path) = (state.clone(), token.to_string(), path.to_string());
    tokio::task::spawn_blocking(move || resolve_bearer_blocking(&state, &token, &path)).await.ok().flatten()
}

/// [`resolve_bearer`] for code already off the async runtime: it reads the
/// database on the calling thread.
pub fn resolve_bearer_blocking(state: &AppState, token: &str, path: &str) -> Option<AuthIdentity> {
    // A session credential is never a static, managed or OAuth token.
    if credentials::is_session_token(token) {
        return None;
    }
    let cfg = state.hub.cfg();
    if let Some(TokenIdentity { label, org_id, agent_id, recorded }) = lookup_token(state, token) {
        // Human identities are hub configuration, the default organization's.
        let human = org_id == ua_core::DEFAULT_ORG && cfg.is_human(&label);
        let kind = if human { ActorKind::Human } else { ActorKind::Agent };
        if !human
            && (retired(state, &label, agent_id.as_deref())
                || recorded.as_deref().is_some_and(|r| retired(state, r, None)))
        {
            return None;
        }
        let principal = agent_principal(!human, agent_id);
        return Some(AuthIdentity {
            label,
            kind,
            verified: true,
            grant: None,
            org_id,
            principal,
            hub_bearer: true,
            transport: Transport::Tcp,
        });
    }
    if !cfg.oauth_enabled || !token.starts_with(oauth::ACCESS_PREFIX) {
        return None;
    }
    let access = oauth::store::lookup_access(state, token)?;
    // Slice I7a: a grant bound to an agent id signs in as that agent, under
    // the label it holds now; the agent must be in the grant's organization.
    // A legacy grant whose id is still `NULL` signs in by its subject label.
    let subject = match &access.subject_id {
        Some(id) => {
            let agent =
                state.hub.db().read(|c| ua_store::principal_ids::agent_by_id(c, id)).ok().flatten()?;
            if agent.org_id != access.org_id {
                return None;
            }
            agent.label
        }
        None => access.subject.clone(),
    };
    // Audience (RFC 8707): the hub-wide resource covers /mcp and /api; the
    // MCP resource covers /mcp only.
    let hub_wide = access.resource == oauth::issuer(cfg);
    let audience_ok = hub_wide || (access.resource == oauth::mcp_resource(cfg) && path_is(path, "/mcp"));
    // OAuth grants never act as a human, even if the configuration changed,
    // and never fall back to the `developer` default: an identity whose
    // explicit profile was removed from configuration is refused. A grant
    // carries no organization yet, so it resolves to the default one and is
    // refused for a subject another organization's agent holds.
    let reserved = ua_tools::families::agents::Reserved::of(cfg);
    let elsewhere = state
        .hub
        .db()
        .read(|c| ua_tools::families::tokens::held_outside_default(c, &reserved, &subject))
        .unwrap_or(true);
    (audience_ok
        // The caller below is built in the default organization
        // (`AuthIdentity::in_default`), so this is what stops a grant of
        // another organization resolving as a default-organization identity.
        // Every grant is the default's today (OAuth identities are hub
        // configuration); multi-organization OAuth must revisit it and build
        // the identity in the grant's organization (compare
        // `tokens::list_oauth_sessions`, which scopes the read the same way).
        && access.org_id == ua_core::DEFAULT_ORG
        && !cfg.is_human(&subject)
        && cfg.explicit_profile(&subject).is_some()
        && !elsewhere
        && !retired(state, &subject, access.subject_id.as_deref())
        && (subject == access.subject || !retired(state, &access.subject, None)))
    .then(|| AuthIdentity {
        principal: agent_principal(true, access.subject_id),
        ..AuthIdentity::in_default(subject, ActorKind::Agent, true)
    })
}

/// The paths a session credential is accepted on: each runs its registry
/// calls inside the credential's grant.
fn session_credential_path(path: &str) -> bool {
    path_is(path, "/mcp") || path_is(path, "/api/tools") || path == "/api/whoami"
}

/// Verify a `uas_` bearer for `path`: the identity, or the refusal to send.
async fn resolve_session_credential(
    state: &AppState,
    token: &str,
    path: &str,
) -> Result<AuthIdentity, Box<Response>> {
    if !session_credential_path(path) {
        let body = serde_json::json!({
            "ok": false,
            "error": "denied",
            "reason_code": "session_credential_path",
            "message": "a session credential is valid on /mcp, /api/tools and /api/whoami only",
        });
        return Err(Box::new((StatusCode::FORBIDDEN, axum::Json(body)).into_response()));
    }
    let (hub, token) = (state.hub.clone(), token.to_string());
    match tokio::task::spawn_blocking(move || credentials::verify(&hub, &token)).await {
        Ok(Ok(v)) => Ok(AuthIdentity {
            label: v.subject,
            kind: ActorKind::Agent,
            verified: true,
            grant: Some(Arc::new(v.grant)),
            org_id: v.org,
            principal: v.principal,
            hub_bearer: false,
            transport: Transport::Tcp,
        }),
        Ok(Err(refused)) => Err(Box::new(unauthorized(
            state,
            Some("invalid_token"),
            &format!("session credential refused: {}", refused.check),
        ))),
        Err(_) => {
            Err(Box::new(unauthorized(state, Some("invalid_token"), "session credential refused: internal")))
        }
    }
}

fn is_public_path(path: &str) -> bool {
    path == "/healthz"
        || path.starts_with("/.well-known/")
        || path_is(path, "/oauth")
        || path_is(path, "/login")
        || path == "/logout"
        // GitHub signs its deliveries instead (see `github_api`): the default
        // organization's route and each organization's one segment below it.
        || crate::github_api::is_webhook_path(path)
        // Slack signs its requests too (see `slack_api`); 404 unless mounted.
        || crate::slack_api::is_slack_path(path)
}

/// Enforce the single-organization rule for unauthenticated mode (`enforce_auth = false`).
///
/// When `enforce_auth` is `false`, `orgs` must hold no organization other than
/// `default` (active or suspended). Counts are read directly from the store,
/// never from a caller, and any unreadable or missing `orgs` table fails
/// closed.
pub fn check_auth_policy(hub: &ua_tools::Hub) -> ua_core::UaResult<()> {
    if hub.cfg().enforce_auth {
        return Ok(());
    }
    let counts = hub.db().read(ua_store::org::org_counts)?.ok_or_else(|| {
        ua_core::UaError::denied(
            "auth_required_multi_org",
            "refusing to run with enforce_auth = false: orgs table is missing",
        )
    })?;
    if counts.has_non_default() {
        return Err(ua_core::UaError::denied(
            "auth_required_multi_org",
            format!(
                "refusing to run with enforce_auth = false while the store holds {} organizations \
                 ({} non-default, active or suspended): unauthenticated mode is single-organization \
                 only; set enforce_auth = true (UA_ENFORCE_AUTH=true)",
                counts.total, counts.non_default
            ),
        ));
    }
    Ok(())
}

/// TTL for caching a passing (`Ok(())`) single-organization auth-policy check
/// on live unauthenticated event streams. Keeps per-event delivery from taking
/// a pooled reader on every broadcast while bounding any stale window to ~1 s
/// (HTTP requests and `StreamAuth::recheck` still bypass the cache, and any
/// failure invalidates it immediately).
pub const AUTH_POLICY_CACHE_TTL: Duration = Duration::from_secs(1);

/// Short-TTL cache for the single-organization auth-policy check on live
/// unauthenticated event streams. Only `Ok(())` is cached; failures are never
/// cached and immediately clear any cached entry.
pub struct AuthPolicyCache {
    ttl: Duration,
    last_ok: Mutex<Option<Instant>>,
}

impl AuthPolicyCache {
    pub fn new() -> Self {
        Self::with_ttl(AUTH_POLICY_CACHE_TTL)
    }

    pub fn with_ttl(ttl: Duration) -> Self {
        Self { ttl, last_ok: Mutex::new(None) }
    }

    /// True when a passing check completed within `ttl`.
    pub fn is_fresh(&self) -> bool {
        let guard = self.last_ok.lock().unwrap_or_else(|e| e.into_inner());
        guard.is_some_and(|at| at.elapsed() < self.ttl)
    }

    /// Record a passing single-organization check.
    pub fn record_ok(&self) {
        *self.last_ok.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
    }

    /// Clear any cached passing check immediately (called on any failure).
    pub fn invalidate(&self) {
        *self.last_ok.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

impl Default for AuthPolicyCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Fixed response message for refused unauthenticated requests so internal
/// store errors or organization metadata never leak to anonymous callers.
const UNAUTH_REFUSED_MSG: &str =
    "authentication required: unauthenticated mode is single-organization only; set enforce_auth = true";

/// Request-time fail-closed check for unauthenticated non-public HTTP requests
/// when `enforce_auth` is `false`. Re-reads `orgs` from the store (uncached)
/// so creating a second organization while the hub is running closes anonymous
/// HTTP access immediately with zero window.
async fn check_unauthenticated_allowed(state: &AppState) -> Result<(), &'static str> {
    let hub = state.hub.clone();
    match tokio::task::spawn_blocking(move || check_auth_policy(&hub)).await {
        Ok(Ok(())) => {
            state.auth_policy.record_ok();
            Ok(())
        }
        Ok(Err(e)) => {
            state.auth_policy.invalidate();
            tracing::warn!(error = %e, "refusing unauthenticated request");
            Err(UNAUTH_REFUSED_MSG)
        }
        Err(e) => {
            state.auth_policy.invalidate();
            tracing::warn!(error = %e, "refusing unauthenticated request: auth policy check task failed");
            Err(UNAUTH_REFUSED_MSG)
        }
    }
}

pub async fn authenticate(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let public = is_public_path(&path);
    // `/api/inbox/*` is strictly hub-bearer-only: a browser session cookie
    // must never authenticate hook routes.
    let cookie_scope = (path_is(&path, "/ui") || path_is(&path, "/api")) && !path_is(&path, "/api/inbox");
    let mut ui_fence: Option<ua_tools::people::UiSessionFence> = None;
    let identity = if let Some(tok) =
        bearer(req.headers()).filter(|t| !public && credentials::is_session_token(t))
    {
        match resolve_session_credential(&state, tok, &path).await {
            Ok(id) => id,
            Err(resp) => return *resp,
        }
    } else if let Some(tok) = bearer(req.headers()) {
        match resolve_bearer(&state, tok, &path).await {
            Some(id) => id,
            None if public => anonymous(),
            None => return unauthorized(&state, Some("invalid_token"), "invalid token"),
        }
    } else if let Some(session) =
        if cookie_scope { login::session_from_headers(&state, req.headers()).await } else { None }
    {
        // `/ui` has exactly one CSRF check, `ui::csrf::protect`: it expects
        // this session's token in the header or the `_csrf` form field (no-JS
        // forms send no header) and checks the origin. Every `/ui` route is
        // in `ui::routes`, under that layer, and its handlers' `Ui`
        // extractor refuses a request that layer did not pass. Everything
        // else in cookie scope (`/api`) needs the header here.
        if login::is_unsafe(req.method()) && !path_is(&path, "/ui") {
            let provided = req.headers().get(CSRF_HEADER).and_then(|v| v.to_str().ok());
            if !login::csrf_matches(&session, provided) {
                let body = serde_json::json!({ "ok": false, "error": "csrf", "message": "missing or wrong X-CSRF-Token" });
                return (StatusCode::FORBIDDEN, axum::Json(body)).into_response();
            }
        }
        // A Control Center session holds one membership (slice M2), re-
        // validated as the session was read: a verified person, in the
        // membership's organization, under its name there, bound to the
        // user's id. In the default organization it is still refused, like
        // a static token, while a row of another organization holds its
        // name. Defence in depth: it cannot fire today, because a hub
        // owner's name is a configuration-reserved label (`agents::Reserved`),
        // which `held_outside_default` always answers as the default
        // organization's. Names are org-local, so a session of another
        // organization is not compared with other organizations' rows.
        if session.org_id == ua_core::DEFAULT_ORG && held_outside_default(&state, &session.label).await {
            return unauthorized(&state, Some("invalid_token"), "session refused");
        }
        let id = session_identity(&session);
        ui_fence = Some(session.fence());
        req.extensions_mut().insert(session);
        id
    } else if state.hub.cfg().enforce_auth && !public {
        if path_is(&path, "/ui") && matches!(*req.method(), Method::GET | Method::HEAD) {
            let next = req.uri().path_and_query().map(|p| p.as_str().to_string()).unwrap_or_default();
            let q = url::form_urlencoded::Serializer::new(String::new()).append_pair("next", &next).finish();
            return Redirect::to(&format!("/login?{q}")).into_response();
        }
        return unauthorized(&state, None, "bearer token required");
    } else if !public {
        match check_unauthenticated_allowed(&state).await {
            Ok(()) => anonymous(),
            Err(msg) => return unauthorized(&state, None, msg),
        }
    } else {
        anonymous()
    };
    // A Unix-socket connection's kernel peer record: the authentication above
    // decides who the caller is; this says how it reached the hub, which a
    // node credential is bound to (docs/executor.md, section 6.2).
    let mut identity = identity;
    identity.transport =
        transport_of(req.extensions().get::<ConnectInfo<UdsPeer>>().map(|ConnectInfo(peer)| *peer));
    req.extensions_mut().insert(identity);
    ua_tools::people::scope_ui_session(ui_fence, next.run(req)).await
}

/// The identity a Control Center session acts as: the person (`('user',
/// users.id)`) in the membership's organization, under its name there. Its
/// kind is decided by the user's id, re-read on every request
/// ([`login::UiSession::hub_owner`]): a hub owner acts as a human (the
/// transitional operator authority every `is_human` check reads until M2b);
/// any other person, such as a hub owner removed from `human_identities`
/// whose membership stays, acts as a member, which no human, agent or
/// local-trust check admits. The one place a session becomes an identity
/// (the request middleware and the event stream's re-check both use it).
pub fn session_identity(session: &login::UiSession) -> AuthIdentity {
    AuthIdentity {
        label: session.label.clone(),
        kind: ua_tools::people::session_actor_kind(session.hub_owner),
        verified: true,
        grant: None,
        org_id: session.org_id.clone(),
        principal: Some((PrincipalKind::User, session.user_id.clone())),
        hub_bearer: false,
        transport: Transport::Tcp,
    }
}

fn anonymous() -> AuthIdentity {
    AuthIdentity::in_default(LOCAL_LABEL, ActorKind::Anonymous, false)
}

/// The transport an identity carries from its connection: the listener and
/// kernel peer record when the request arrived on a Unix socket, TCP
/// otherwise. The one place a request's transport is decided.
pub fn transport_of(peer: Option<UdsPeer>) -> Transport {
    peer.map_or(Transport::Tcp, Transport::Uds)
}

fn unauthorized(state: &AppState, error: Option<&str>, msg: &str) -> Response {
    let body = serde_json::json!({ "ok": false, "error": "unauthenticated", "message": msg });
    let challenge = oauth::www_authenticate(state.hub.cfg(), error);
    (StatusCode::UNAUTHORIZED, [(header::WWW_AUTHENTICATE, challenge)], axum::Json(body)).into_response()
}

/// Build the governed caller for one request, in the organization the
/// credential resolved to ([`AuthIdentity::org_id`]): the resolver is the one
/// source of a caller's organization besides the hub's own jobs.
pub fn caller_for(
    state: &AppState,
    id: &AuthIdentity,
    session_key: Option<String>,
    transport: ua_core::identity::Transport,
) -> ua_core::Caller {
    // A session credential runs under its fixed profile; no client session
    // key can rebind it.
    if id.grant.is_some() {
        return ua_core::Caller {
            label: id.label.clone(),
            kind: id.kind,
            profile: Profile::AcpSession,
            enforce_profile: true,
            session_key: None,
            transport,
            org_id: id.org_id.clone(),
            principal_kind: id.principal.as_ref().map(|p| p.0),
            principal_id: id.principal.as_ref().map(|p| p.1.clone()),
        };
    }
    let agent_id = match &id.principal {
        Some((PrincipalKind::Agent, agent_id)) => Some(agent_id.as_str()),
        _ => None,
    };
    let profile = match &id.principal {
        // A person outside the default organization, or one who is not a hub
        // owner: the membership's profile is M3's (`org_memberships.profile`,
        // checked against the organization's `allowed_profiles`); until then
        // the narrow default the design names for people, never a profile
        // configured for the same name (a hub owner removed from
        // `human_identities` does not keep its `profiles` entry).
        Some((PrincipalKind::User, _))
            if !ua_tools::people::person_keeps_configured_profile(id.kind, &id.org_id) =>
        {
            Profile::Reviewer
        }
        _ => ua_tools::sessions::resolve_profile_for(
            &state.hub,
            &id.org_id,
            &id.label,
            agent_id,
            session_key.as_deref(),
        ),
    };
    ua_core::Caller {
        label: id.label.clone(),
        kind: id.kind,
        profile,
        // Only verified callers are filtered; local anonymous use keeps the
        // full surface, as stdio does.
        enforce_profile: id.verified,
        session_key,
        transport,
        org_id: id.org_id.clone(),
        // Condition D1: the verified principal comes from the credential
        // row's own type (`AuthIdentity::principal`), never from a request.
        principal_kind: id.principal.as_ref().map(|p| p.0),
        principal_id: id.principal.as_ref().map(|p| p.1.clone()),
    }
}

/// Client session key: the legacy MCP session header, else `X-UA-Session`.
pub fn session_key(headers: &HeaderMap) -> Option<String> {
    ["mcp-session-id", "x-ua-session"]
        .iter()
        .find_map(|h| headers.get(*h).and_then(|v| v.to_str().ok()))
        .map(|s| s.chars().take(128).collect())
}
