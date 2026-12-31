//! Browser sign-in for the Control Center.
//!
//! A human signs in with a passkey (WebAuthn, `webauthn-rs`). On a fresh
//! install there is no passkey yet, so `ua login-link <label>` prints a
//! short-lived, single-use URL that opens one session; the human then
//! registers a passkey at `/login/passkeys`.
//!
//! A session is a random id in an encrypted (`PrivateCookieJar`) cookie named
//! `ua_session`: `HttpOnly`, `SameSite=Lax`, `Path=/`, and `Secure` unless
//! `ui_cookie_secure` is off. The database keeps only its SHA-256 digest plus
//! a per-session CSRF token. The auth middleware honours the cookie on `/ui`
//! and `/api` only, never on `/mcp`. Every state-changing cookie request
//! needs the session's CSRF token: on `/api` in the `X-CSRF-Token` header
//! (checked by the auth middleware), on `/ui` in that header or a `_csrf`
//! form field (checked by `ui::csrf::protect`). See `docs/auth.md`.
//!
//! A session holds one **membership** (slice M2 of
//! `docs/identity-migration.md`): a person (`users.id`) in one organization,
//! under the name that membership has there. Login goes by credential, never
//! by name: a login link names its user, a passkey row names its user, and
//! the session is bound to that user and the membership the login chose.
//! Every request re-validates the membership
//! (`ua_tools::people::session_member`): a removed or renamed membership, a
//! suspended user or organization, or a session opened before M2 (no user)
//! does not resolve, exactly like a missing session, and the row is revoked
//! then. The cookie's session id ends in the membership's **generation** at
//! login (`<id>.<generation>`, all of it under the stored digest), and a
//! session resolves only while that is still the membership's generation: a
//! rename, or a removal and re-add, ends it even within the same second.
//! Whether the session acts as a human (hub authority) is decided by its
//! user's id on every request (`ua_tools::people::is_hub_owner`), never by
//! the name. Switching organization
//! (`POST /login/switch`) replaces the session: a new id and a new CSRF
//! token. A configured label no longer decides who signs in; the bootstrap
//! turned each one into a hub owner's membership once.
//!
//! Revocation and issuance are serialized at commit. Every write that issues
//! a credential (a session from a login link, a passkey or a switch; a
//! passkey; an OAuth grant) re-checks its source in the same transaction:
//! the link is consumed there, the sign-in ceremony is consumed and the
//! passkey re-read there, and a session a credential comes from is re-read
//! there ([`session_in_tx`]). A `ua login-revoke` that commits between a
//! request's check and its write therefore refuses the write ([`Fenced`]).
//!
//! Routes:
//! - `GET  /login`                          sign-in page
//! - `POST /login/passkey/start|finish`     passkey assertion ceremony
//! - `GET|POST /login/link`                 one-time login link (POST consumes)
//! - `POST /logout`
//! - `POST /login/switch`                   switch organization (new session id and CSRF token)
//! - `GET  /login/passkeys`                 manage passkeys (signed in)
//! - `POST /login/passkeys/register/start|finish`
//! - `GET  /api/session`                    who is signed in, plus the CSRF token

use std::sync::RwLock;
use std::time::{Duration, Instant};

use axum::extract::{Query, State};
use axum::http::{Extensions, HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Extension, Form, Json, Router};
use axum_extra::extract::cookie::{Cookie, Key, PrivateCookieJar, SameSite};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use ua_core::{UaError, UaResult};
use ua_store::{EventInput, ledger};
use ua_tools::Hub;
use ua_tools::families::tokens::digest;
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential,
    Url, Uuid, Webauthn, WebauthnBuilder,
};

use crate::AppState;
use crate::auth::AuthIdentity;
use crate::oauth::{html_escape, html_page, random_token, ts_in};
use ua_tools::people::Membership;

/// Name of the browser session cookie.
pub const SESSION_COOKIE: &str = "ua_session";
/// Header carrying the CSRF token on state-changing cookie requests.
pub const CSRF_HEADER: &str = "x-csrf-token";
const SESSION_PREFIX: &str = "uis_";
const LINK_PREFIX: &str = "ual_";
const CEREMONY_TTL_SECS: i64 = 300;

/// A live browser session, inserted as a request extension on cookie-authenticated
/// `/ui` and `/api` requests. Templates render `csrf_token` into forms or an
/// `hx-headers` attribute.
#[derive(Debug, Clone)]
pub struct UiSession {
    /// The membership's name in [`Self::org_id`].
    pub label: String,
    pub csrf_token: String,
    pub expires_at: String,
    /// The person (`users.id`) the session is bound to.
    pub user_id: String,
    /// The organization of the membership the login chose.
    pub org_id: String,
    /// Whether the session's user is a hub owner now, by id
    /// (`ua_tools::people::is_hub_owner`), read on every request. Only a hub
    /// owner's session acts as a human ([`crate::auth::session_identity`])
    /// or consents for an OAuth client.
    pub hub_owner: bool,
    pub(crate) id_hash: String,
    /// The membership generation the cookie's session id ends in.
    pub(crate) generation: i64,
    /// Ephemeral `#3457` non-owner `approval_resolve` capability computed live
    /// in [`live_session`] (false for hub owners, default org, and non-eligible
    /// roles).
    pub(crate) narrow_approval_resolve: bool,
}

impl UiSession {
    /// The commit-time fence carried into credential-issuing tools for this
    /// browser session.
    pub fn fence(&self) -> ua_tools::people::UiSessionFence {
        ua_tools::people::UiSessionFence {
            id_hash: self.id_hash.clone(),
            generation: self.generation,
            user_id: self.user_id.clone(),
            org_id: self.org_id.clone(),
            narrow_approval_resolve: self.narrow_approval_resolve,
            direct_owner_dispatch_self_approve: self.hub_owner && self.org_id == ua_core::DEFAULT_ORG,
        }
    }
}

/// The CSRF token of the request's browser session, if it has one. The UI
/// calls this from a handler that received the request extensions.
pub fn csrf_token(ext: &axum::http::Extensions) -> Option<&str> {
    ext.get::<UiSession>().map(|s| s.csrf_token.as_str())
}

pub fn routes() -> Router<AppState> {
    Router::new()
        // The hub's bare address, typed into a browser. `/ui` sends a
        // signed-out visitor on to `/login`.
        .route("/", get(|| async { Redirect::to(DEFAULT_NEXT) }))
        .route("/login", get(login_page))
        .route("/login/passkey/start", post(passkey_login_start))
        .route("/login/passkey/finish", post(passkey_login_finish))
        .route("/login/link", get(link_page).post(link_consume))
        .route("/logout", post(logout))
        .route("/login/switch", post(switch_org))
        .route("/login/passkeys", get(passkeys_page))
        .route("/login/passkeys/register/start", post(passkey_register_start))
        .route("/login/passkeys/register/finish", post(passkey_register_finish))
        .route("/api/session", get(api_session))
        .route(LOGIN_JS_PATH, get(login_js))
        .route(PAGE_CSS_PATH, get(page_css))
}

// ---------------------------------------------------------------- sessions

/// How long the in-memory copy of the cookie key is trusted before it is
/// read again. Bounds how long a key replaced outside this process (the
/// `ui_keys` row deleted or rewritten) keeps being used.
pub const COOKIE_KEY_TTL: Duration = Duration::from_secs(60);

/// The cookie encryption key, cached in [`AppState`] so an authenticated UI
/// request does not query `ui_keys` to *read* a cookie. The key is created
/// on first use and re-read at most every [`COOKIE_KEY_TTL`], at once after
/// [`CookieKeyCache::invalidate`], and on every sign-in: a new cookie is
/// always encrypted with the key `ui_keys` holds now, never a cached copy
/// the table no longer has.
///
/// Nothing in the hub deletes or replaces the row; rotating means deleting
/// it outside the hub (the next read creates a new key). Code that ever
/// does so in-process must call [`CookieKeyCache::invalidate`].
pub struct CookieKeyCache {
    slot: RwLock<Option<(Key, Instant)>>,
    ttl: Duration,
}

impl Default for CookieKeyCache {
    fn default() -> Self {
        Self::with_ttl(COOKIE_KEY_TTL)
    }
}

impl CookieKeyCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// A cache whose copy lapses after `ttl` (tests use a short one).
    pub fn with_ttl(ttl: Duration) -> Self {
        Self { slot: RwLock::new(None), ttl }
    }

    /// Drop the cached key; the next request reads `ui_keys` again.
    pub fn invalidate(&self) {
        *self.slot.write().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn fresh(&self) -> Option<Key> {
        let slot = self.slot.read().unwrap_or_else(|e| e.into_inner());
        slot.as_ref().filter(|(_, at)| at.elapsed() < self.ttl).map(|(k, _)| k.clone())
    }

    fn store(&self, key: &Key) {
        *self.slot.write().unwrap_or_else(|e| e.into_inner()) = Some((key.clone(), Instant::now()));
    }
}

fn parse_key(hexkey: &str) -> UaResult<Key> {
    let bytes = hex::decode(hexkey).map_err(|_| UaError::internal("cookie key is corrupt"))?;
    Key::try_from(bytes.as_slice()).map_err(|_| UaError::internal("cookie key is too short"))
}

/// Read the cookie key from `ui_keys`, creating it on first use. Blocking.
fn load_cookie_key(hub: &Hub) -> UaResult<Key> {
    let read = |hub: &Hub| {
        hub.db().read(|c| {
            Ok(c.query_row("SELECT key_hex FROM ui_keys WHERE name = 'cookie'", [], |r| {
                r.get::<_, String>(0)
            })
            .optional()?)
        })
    };
    if let Some(hexkey) = read(hub)? {
        return parse_key(&hexkey);
    }
    let fresh = hex::encode(Key::generate().master());
    hub.db().write(|tx| {
        tx.execute(
            "INSERT OR IGNORE INTO ui_keys (name, key_hex, created_at) VALUES ('cookie', ?1, ?2)",
            params![fresh, ua_core::time::now()],
        )?;
        Ok(())
    })?;
    // Another process may have won the insert: use whichever key is stored.
    parse_key(&read(hub)?.ok_or_else(|| UaError::internal("cookie key missing"))?)
}

/// The cookie key: the cached copy, else read off the async runtime.
async fn cookie_key(state: &AppState) -> UaResult<Key> {
    if let Some(k) = state.cookie_key.fresh() {
        return Ok(k);
    }
    stored_cookie_key(state).await
}

/// The key `ui_keys` holds now (created if missing), read off the async
/// runtime; it replaces the cached copy. Used to encrypt every new cookie.
async fn stored_cookie_key(state: &AppState) -> UaResult<Key> {
    let hub = state.hub.clone();
    let key = tokio::task::spawn_blocking(move || load_cookie_key(&hub))
        .await
        .map_err(|e| UaError::internal(format!("blocking task failed: {e}")))??;
    state.cookie_key.store(&key);
    Ok(key)
}

/// [`cookie_key`] for code already off the async runtime.
fn cookie_key_blocking(state: &AppState) -> UaResult<Key> {
    if let Some(k) = state.cookie_key.fresh() {
        return Ok(k);
    }
    let key = load_cookie_key(&state.hub)?;
    state.cookie_key.store(&key);
    Ok(key)
}

/// The digest of the session id in the request's (decrypted) cookie, and
/// the membership generation the id ends in (`<id>.<generation>`). An id
/// without one (a cookie from before generations) names no session.
fn session_id_hash(headers: &HeaderMap, key: Key) -> Option<(String, i64)> {
    let jar = PrivateCookieJar::from_headers(headers, key);
    let raw = jar.get(SESSION_COOKIE)?.value().to_string();
    let generation = raw.rsplit_once('.')?.1.parse().ok()?;
    Some((digest(&raw), generation))
}

/// What a stored session resolves to.
enum Resolved {
    /// No live row: missing, revoked or expired.
    Missing,
    /// A live row whose membership no longer holds it: removed, renamed (or
    /// renamed back), re-added, at another generation, no longer signing
    /// in, or, for a person who is not a hub owner, a name an agent holds.
    /// The caller revokes the row, so it stays ended whatever happens next.
    Ended,
    Live(UiSession),
}

/// The session `id_hash` names, re-validated: its user must be the member
/// its organization and label name (the check M1 left for M2, made before
/// anything reads the session's `user_id`), at the `generation` the cookie
/// carries, and that membership must still sign in. Whether its user is a
/// hub owner is read here too, by id.
fn live_session(
    c: &rusqlite::Connection,
    cfg: &ua_core::Config,
    hub: Option<&ua_tools::Hub>,
    id_hash: &str,
    generation: i64,
) -> UaResult<Resolved> {
    let Some(row) = ua_store::people::ui_session(c, id_hash)? else { return Ok(Resolved::Missing) };
    let Some(m) =
        ua_tools::people::session_member(c, &row.org_id, &row.label, row.user_id.as_deref(), generation)?
    else {
        return Ok(Resolved::Ended);
    };
    let hub_owner = ua_tools::people::is_hub_owner(c, cfg, &m.user_id)?;
    let narrow_approval_resolve = if let Some(hub) = hub
        && !hub_owner
        && m.org_id != ua_core::DEFAULT_ORG
    {
        hub.org_profile_catalog_on_conn(c, &m.org_id)
            .and_then(|cat| ua_tools::people::resolve_person_access_for_member(c, &m, &cat))
            .map(|a| a.narrow_approval_resolve)
            .unwrap_or(false)
    } else {
        false
    };
    Ok(Resolved::Live(UiSession {
        label: m.name,
        csrf_token: row.csrf,
        expires_at: row.expires_at,
        user_id: m.user_id,
        org_id: m.org_id,
        hub_owner,
        id_hash: id_hash.to_string(),
        generation,
        narrow_approval_resolve,
    }))
}

/// What a credential-issuing write transaction did. Each one re-reads its
/// source (the session, login link, ceremony or passkey it was validated
/// against) inside the transaction that writes the credential, so a
/// revocation (`ua login-revoke`, a logout, a membership change) and the
/// issue are serialized at commit: whichever commits first, no credential
/// outlives the revocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fenced<T> {
    /// The source was still live in the issuing transaction, and the
    /// credential was written in it.
    Issued(T),
    /// The source was revoked, used, expired or changed before the issuing
    /// transaction: nothing was issued. The caller answers as it answers a
    /// request without that source.
    SourceGone,
}

/// Session `sess` re-read inside the caller's transaction ([`live_session`]
/// at the generation it was validated at): `None` unless it is still live,
/// unrevoked and unexpired, and still bound to the same user and
/// organization. A credential issued from a session calls this in the
/// transaction that writes the credential, never only before it.
pub fn session_in_tx(
    c: &rusqlite::Connection,
    cfg: &ua_core::Config,
    sess: &UiSession,
) -> UaResult<Option<UiSession>> {
    Ok(match live_session(c, cfg, None, &sess.id_hash, sess.generation)? {
        Resolved::Live(now) => (now.user_id == sess.user_id && now.org_id == sess.org_id).then_some(now),
        _ => None,
    })
}

/// The live session named by the request's cookie. It holds a membership,
/// re-validated on every request ([`live_session`]): a removed or renamed
/// membership loses its sessions at once, and the row is revoked then. The
/// cookie key comes from the in-memory cache and the session row is read off
/// the async runtime.
pub async fn session_from_headers(state: &AppState, headers: &HeaderMap) -> Option<UiSession> {
    if !headers.contains_key(header::COOKIE) {
        return None;
    }
    let key = cookie_key(state).await.ok()?;
    let (id_hash, generation) = session_id_hash(headers, key)?;
    let (hub, hash) = (state.hub.clone(), id_hash.clone());
    match state
        .hub
        .db()
        .read_async(move |c| live_session(c, hub.cfg(), Some(&hub), &hash, generation))
        .await
        .ok()?
    {
        Resolved::Live(s) => Some(s),
        Resolved::Missing => None,
        Resolved::Ended => {
            let _ =
                state.hub.db().write_async(move |tx| ua_store::people::revoke_ui_session(tx, &id_hash)).await;
            None
        }
    }
}

/// [`session_from_headers`] for code already off the async runtime (the
/// event stream's periodic re-check).
pub fn session_from_headers_blocking(state: &AppState, headers: &HeaderMap) -> Option<UiSession> {
    if !headers.contains_key(header::COOKIE) {
        return None;
    }
    let key = cookie_key_blocking(state).ok()?;
    let (id_hash, generation) = session_id_hash(headers, key)?;
    let cfg = state.hub.cfg();
    let hub = &state.hub;
    match state.hub.db().read(|c| live_session(c, cfg, Some(hub), &id_hash, generation)).ok()? {
        Resolved::Live(s) => Some(s),
        Resolved::Missing => None,
        Resolved::Ended => {
            let _ = state.hub.db().write(|tx| ua_store::people::revoke_ui_session(tx, &id_hash));
            None
        }
    }
}

/// Constant-time CSRF check. A session without a token matches nothing.
pub fn csrf_matches(session: &UiSession, provided: Option<&str>) -> bool {
    !session.csrf_token.is_empty()
        && provided.is_some_and(|p| bool::from(p.as_bytes().ct_eq(session.csrf_token.as_bytes())))
}

/// Whether a method changes state (and so needs the CSRF header).
pub fn is_unsafe(method: &Method) -> bool {
    !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// The request's `User-Agent`, bounded, as a session records it.
fn user_agent(headers: &HeaderMap) -> Option<String> {
    header_str(headers, "user-agent").map(|s| s.chars().take(300).collect())
}

fn session_ttl(cfg: &ua_core::Config) -> i64 {
    cfg.ui_session_ttl_hours.clamp(1, 24 * 30) as i64 * 3600
}

/// Insert a fresh session (new id, new CSRF token) for `m` inside `tx`.
/// Returns the raw cookie value.
fn open_session(
    tx: &mut ua_store::WriteTx<'_>,
    m: &Membership,
    method: &str,
    user_agent: Option<&str>,
    ttl: i64,
) -> UaResult<String> {
    // The membership's generation now, read in the transaction that opens
    // the session, ends the id; the digest covers it, so it cannot be
    // changed without naming another (no) row.
    let generation = ua_tools::people::membership_generation(tx, &m.org_id, &m.user_id)?
        .ok_or_else(|| UaError::invalid("the membership no longer exists"))?;
    let raw = format!("{}.{generation}", random_token(SESSION_PREFIX));
    let (hash, csrf, expires_at) = (digest(&raw), random_token(""), ts_in(ttl));
    ua_store::people::open_ui_session(
        tx,
        &ua_store::people::NewUiSession {
            id_hash: &hash,
            org_id: &m.org_id,
            user_id: &m.user_id,
            label: &m.name,
            csrf: &csrf,
            method,
            expires_at: &expires_at,
            user_agent,
        },
    )?;
    Ok(raw)
}

/// The login's ledger event, attributed to the session's organization (`m.org_id`)
/// so tenant admins see their own members' sign-ins without seeing other organizations.
fn login_event(m: &Membership, method: &str) -> EventInput {
    let payload = json!({
        "method": method,
        "identity": m.name,
        "user_id": m.user_id,
        "org_id": m.org_id,
    });
    EventInput::new(&m.org_id, "agent.ui.login", payload).by(m.name.clone())
}

/// A failed sign-in's ledger event, attributed to the target organization on the
/// same terms as [`login_event`]. Emitted only on bounded single-use ceremony/link
/// Emitted only on cryptographically verified or authenticated-session
/// refusals (after a WebAuthn assertion verifies, after a single-use login
/// link is consumed, or from an authenticated UI session) — never on
/// unverified assertions or unauthenticated probes, so an unauthenticated
/// caller cannot append unbounded rows to a tenant's hash-chained ledger.
fn login_failed_event(
    org_id: &str,
    method: &str,
    reason: &str,
    user_id: &str,
    identity: Option<&str>,
) -> EventInput {
    let mut payload = json!({
        "method": method,
        "reason": reason,
        "user_id": user_id,
        "org_id": org_id,
    });
    if let Some(name) = identity {
        payload["identity"] = json!(name);
    }
    let ev = EventInput::new(org_id, "agent.ui.login_failed", payload);
    match identity {
        Some(name) => ev.by(name.to_string()),
        None => ev,
    }
}

/// A browser-session cookie (no `Max-Age`): the server-side row bounds its
/// life, and closing the browser drops it.
fn session_cookie(state: &AppState, raw: String) -> Cookie<'static> {
    Cookie::build((SESSION_COOKIE, raw))
        .http_only(true)
        .secure(state.hub.cfg().ui_cookie_secure)
        .same_site(SameSite::Lax)
        .path("/")
        .build()
}

/// A response that sets a fresh session cookie.
async fn with_session(state: &AppState, raw: String, resp: Response) -> Response {
    match stored_cookie_key(state).await {
        Ok(key) => (PrivateCookieJar::new(key).add(session_cookie(state, raw)), resp).into_response(),
        Err(e) => server_error(e),
    }
}

fn clear_cookie(state: &AppState) -> String {
    let secure = if state.hub.cfg().ui_cookie_secure { "; Secure" } else { "" };
    format!("{SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0{secure}")
}

/// Mint a single-use login link for a hub owner, named by its membership's
/// name in the default organization. Prints nothing; the caller (the
/// `ua login-link` CLI, on the hub host) shows the URL to the operator.
///
/// The bootstrap runs first, so a fresh install's configured hub owner has
/// its user and membership. The link names the user by id; consuming it
/// signs in that user's default-organization membership under the name it
/// holds then. Any other person's credential needs the two-person rule
/// (`docs/organization.md`, *Credentials for people*; M3), so it is refused
/// here.
pub fn create_login_link(hub: &Hub, label: &str, created_by: &str) -> UaResult<String> {
    ua_tools::people::bootstrap(hub)?;
    let cfg = hub.cfg().clone();
    let member = hub.db().read(|c| ua_tools::people::hub_owner_member(c, &cfg, label))?.ok_or_else(|| {
        UaError::invalid(format!("{label} is not a hub owner's name in the default organization"))
    })?;
    let raw = random_token(LINK_PREFIX);
    let ttl = hub.cfg().login_link_ttl_secs.clamp(30, 24 * 3600) as i64;
    let (hash, by) = (digest(&raw), created_by.to_string());
    hub.db().write(|tx| {
        ua_store::people::insert_login_link(tx, &hash, &member.user_id, &member.name, &by, &ts_in(ttl))?;
        ledger::append(
            tx,
            EventInput::new(
                ua_core::DEFAULT_ORG,
                "agent.ui.login_link_created",
                json!({ "identity": member.name, "user_id": member.user_id }),
            )
            .by(by.clone()),
        )?;
        Ok(())
    })?;
    Ok(format!("{}/login/link?token={raw}", hub.cfg().public_base_url()))
}

/// Revoke a person's Control Center credentials on the hub host (`ua
/// login-revoke`), by user id: every live session in every organization
/// (each ends on its next request and is never revived), every unused login
/// link and every pending passkey ceremony, with `passkeys` every registered
/// passkey (so the person cannot sign in again until a hub owner's login
/// link), and with `oauth_grants` every live OAuth grant the person approved
/// (its tokens and authorization codes, via `revoke_family`). `who` is a user
/// id, or the name of a membership of the default organization (resolved to
/// its user once). The membership itself and the hub-owner configuration are
/// left alone: removing hub authority is a `human_identities` change (see
/// `docs/operations.md`, *Revoking and recovering a person's access*). One
/// ledger event names the user id and the counts.
pub fn revoke_person(
    hub: &Hub,
    who: &str,
    passkeys: bool,
    oauth_grants: bool,
    by: &str,
) -> UaResult<(String, ua_store::people::RevokedCredentials)> {
    let who = who.trim();
    let user_id = match who.parse::<ua_core::UserId>() {
        Ok(id) => id.as_str().to_string(),
        Err(_) => hub
            .db()
            .read(|c| ua_store::people::membership_by_name(c, ua_core::DEFAULT_ORG, who))?
            .map(|m| m.user_id)
            .ok_or_else(|| {
                UaError::invalid(format!("no membership of the default organization is named {who:?}"))
            })?,
    };
    let by = by.to_string();
    let uid = user_id.clone();
    let revoked = hub.db().write(move |tx| {
        let mut r = ua_store::people::revoke_user_credentials(tx, &uid, passkeys)?;
        if oauth_grants {
            let grants = ua_store::people::live_oauth_grant_families_approved_by(tx, &uid)?;
            for family_id in &grants.revocable {
                r.oauth_tokens += ua_tools::families::tokens::revoke_family(tx, family_id, "login_revoke")?;
            }
            r.oauth_grants = grants.revocable.len();
            r.ambiguous_oauth_grants = grants.ambiguous;
        }
        ledger::append(
            tx,
            EventInput::new(
                ua_core::DEFAULT_ORG,
                "agent.ui.credentials_revoked",
                json!({
                    "user_id": uid,
                    "sessions": r.sessions,
                    "login_links": r.login_links,
                    "ceremonies": r.ceremonies,
                    "passkeys": r.passkeys,
                    "oauth_grants": r.oauth_grants,
                    "oauth_tokens": r.oauth_tokens,
                    "ambiguous_oauth_grants": r.ambiguous_oauth_grants,
                }),
            )
            .by(by.clone()),
        )?;
        Ok(r)
    })?;
    Ok((user_id, revoked))
}

/// Where a sign-in goes when `next` is missing or refused.
const DEFAULT_NEXT: &str = "/ui";

/// Keep post-login redirects on this site. `next` must be a path on this
/// hub: printable ASCII only (`0x21..=0x7e`: no space, no control character
/// such as the tab or newline browsers strip, which turns `/\t/evil` into
/// `//evil`, and nothing that cannot go in a `Location` header), starting
/// with one `/` (not `//`), with no backslash (browsers read it as `/`), and
/// still on the same origin when joined onto a fixed base. Anything else
/// gets [`DEFAULT_NEXT`].
fn safe_next(next: Option<&str>) -> String {
    match next {
        Some(n) if is_local_path(n) => n.to_string(),
        _ => DEFAULT_NEXT.into(),
    }
}

fn is_local_path(n: &str) -> bool {
    const BASE: &str = "http://hub.invalid/";
    if !n.starts_with('/')
        || n.starts_with("//")
        || !n.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b'\\')
    {
        return false;
    }
    let Ok(base) = url::Url::parse(BASE) else { return false };
    base.join(n).is_ok_and(|u| u.origin() == base.origin() && u.host_str() == base.host_str())
}

fn server_error(e: UaError) -> Response {
    tracing::warn!(error = %e, "login error");
    json_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "internal error")
}

fn json_error(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({ "ok": false, "error": code, "message": message })),
    )
        .into_response()
}

// ---------------------------------------------------------------- passkeys

/// Whether `url` is an origin browsers treat as potentially trustworthy
/// without TLS: `http://localhost` (and `*.localhost`) or a loopback address.
fn is_loopback_origin(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(d)) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            d == "localhost" || d.ends_with(".localhost")
        }
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

fn origin_warning(cfg: &ua_core::Config, include_passkey_origin: bool) -> Option<String> {
    let has_humans = !cfg.human_identities.is_empty();
    let origin = url::Url::parse(&cfg.public_base_url()).ok();
    if let Some(origin) = origin
        && origin.scheme() == "http"
        && !is_loopback_origin(&origin)
    {
        let mut broken = Vec::new();
        if cfg.ui_cookie_secure {
            broken.push(
                "browsers drop the Secure session cookie on http://, so sign-in bounces back to /login",
            );
        }
        if has_humans {
            broken.push("passkeys need a secure context (https:// or localhost)");
        }
        if !broken.is_empty() {
            return Some(format!(
                "the public origin {} is plain http on a non-loopback host: {}. Serve the hub over HTTPS \
                 (for example a private-network TLS terminator such as `tailscale serve`, or a reverse proxy) and set \
                 public_url to the https:// address; see docs/auth.md",
                origin.origin().ascii_serialization(),
                broken.join("; ")
            ));
        }
    }
    if include_passkey_origin && has_humans {
        return passkey_origin_warning(cfg);
    }
    None
}

/// A startup warning when browser sign-in cannot work at the effective
/// public origin: plain `http://` on a non-loopback host while the session
/// cookie is `Secure` (browsers drop it) or passkeys are usable (WebAuthn
/// needs a secure context). `None` when the origin is fine.
///
/// `ua serve` warns rather than refuses: bearer-token clients on `/mcp` and
/// `/api` still work over plain HTTP on a trusted network.
pub fn insecure_origin_warning(cfg: &ua_core::Config) -> Option<String> {
    origin_warning(cfg, false)
}

/// The startup warning logged by `ua serve`: [`insecure_origin_warning`] when
/// plain `http://` on a non-loopback host breaks cookies or passkeys, else
/// [`passkey_origin_warning`] when human sign-in is configured on an origin
/// where WebAuthn passkeys cannot run (such as numeric loopback `127.0.0.1`).
pub fn startup_origin_warning(cfg: &ua_core::Config) -> Option<String> {
    origin_warning(cfg, true)
}

fn localhost_suggestion(origin: &url::Url) -> String {
    match origin.port() {
        Some(port) => format!("http://localhost:{port}"),
        None => "http://localhost".to_string(),
    }
}

/// Build the WebAuthn relying-party verifier for `cfg`, or explain why
/// passkeys are unavailable at this origin and how to configure one.
fn build_webauthn(cfg: &ua_core::Config) -> Result<Webauthn, String> {
    let base = cfg.public_base_url();
    let origin = Url::parse(&base).map_err(|e| format!("public_url is not a URL: {e}"))?;
    match origin.host() {
        Some(url::Host::Ipv4(_) | url::Host::Ipv6(_)) if is_loopback_origin(&origin) => {
            let suggested = localhost_suggestion(&origin);
            return Err(format!(
                "Passkeys require a domain name, not a numeric loopback address ({base}). \
                 Set public_url = \"{suggested}\" (or an https:// domain) and open the hub at \
                 that same origin to use passkeys; leave webauthn_rp_id unset or match that \
                 domain. Until then, sign in with `ua login-link <label>`."
            ));
        }
        Some(url::Host::Ipv4(_) | url::Host::Ipv6(_)) => {
            return Err(format!(
                "Passkeys require a domain name, not an IP address ({base}). \
                 Set public_url to an https:// domain (and a matching webauthn_rp_id, if set) \
                 and open the hub at that same origin."
            ));
        }
        Some(url::Host::Domain(_)) => {
            if origin.scheme() != "https" && !(origin.scheme() == "http" && is_loopback_origin(&origin)) {
                return Err(format!(
                    "Passkeys require a secure context (https://<domain> or http://localhost:<port>), \
                     not {base}. Serve the hub over HTTPS, set public_url to that https:// origin, \
                     and open the hub at that same address."
                ));
            }
        }
        None => return Err("public_url has no host".to_string()),
    }
    let rp_id = match &cfg.webauthn_rp_id {
        Some(id) if !id.trim().is_empty() => id.trim().to_string(),
        _ => origin.host_str().ok_or("public_url has no host")?.to_string(),
    };
    WebauthnBuilder::new(&rp_id, &origin).and_then(|b| b.rp_name("ua-rust hub").build()).map_err(|e| {
        format!(
            "Passkeys are unavailable for origin {base} (webauthn_rp_id={rp_id}): {e}. \
             Set public_url to https://<domain> or http://localhost:<port>, ensure \
             webauthn_rp_id matches that domain (or leave it unset), and open the hub at that \
             same origin."
        )
    })
}

/// Actionable explanation when passkeys cannot be used at the hub's effective
/// origin (for example a numeric loopback address such as `http://127.0.0.1:8765`,
/// where WebAuthn requires a domain name). `None` when passkeys are ready.
pub fn passkey_origin_warning(cfg: &ua_core::Config) -> Option<String> {
    build_webauthn(cfg).err()
}

fn webauthn(state: &AppState) -> Result<Webauthn, String> {
    build_webauthn(state.hub.cfg())
}

fn user_uuid(label: &str) -> Uuid {
    use sha2::Digest;
    let d = sha2::Sha256::digest(label.as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&d[..16]);
    Uuid::from_bytes(b)
}

/// The passkeys bound to user `user_id`. A passkey registered before M2
/// names no user and is not offered (it is never adopted by name).
async fn load_passkeys(hub: &Hub, user_id: &str) -> UaResult<Vec<(String, Passkey)>> {
    let user_id = user_id.to_string();
    let rows = hub.db().read_async(move |c| ua_store::people::passkeys_of(c, &user_id)).await?;
    Ok(rows
        .into_iter()
        .filter_map(|r| serde_json::from_str::<Passkey>(&r.passkey).ok().map(|p| (r.cred_id, p)))
        .collect())
}

fn cred_key(p: &Passkey) -> String {
    serde_json::to_value(p.cred_id()).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
}

/// Save a ceremony state for user `user_id` (the person whose passkeys it
/// offers, or the signed-in person registering one).
async fn save_state(
    hub: &Hub,
    kind: &str,
    (label, user_id): (&str, &str),
    session_hash: Option<&str>,
    state: &impl serde::Serialize,
) -> UaResult<String> {
    let id = random_token("uaw_");
    let state_json = serde_json::to_string(state).map_err(|e| UaError::internal(e.to_string()))?;
    let (hash, kind, label, user_id, session_hash) = (
        digest(&id),
        kind.to_string(),
        label.to_string(),
        user_id.to_string(),
        session_hash.map(str::to_string),
    );
    hub.db()
        .write_async(move |tx| {
            tx.execute("DELETE FROM webauthn_states WHERE expires_at <= ?1", [ua_core::time::now()])?;
            tx.execute(
                "INSERT INTO webauthn_states (id_hash, kind, label, session_hash, state, expires_at, user_id) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![hash, kind, label, session_hash, state_json, ts_in(CEREMONY_TTL_SECS), user_id],
            )?;
            Ok(())
        })
        .await?;
    Ok(id)
}

/// A consumed ceremony state: its user and the serialized `webauthn-rs`
/// state.
struct Ceremony {
    user_id: String,
    state: String,
}

/// Consume a registration ceremony state (single use). A state with no user
/// (started before M2) is consumed and refused. A sign-in ceremony is
/// consumed by the transaction that opens the session instead
/// ([`commit_passkey_login`]).
async fn take_state(
    hub: &Hub,
    id: &str,
    kind: &str,
    session_hash: Option<&str>,
) -> UaResult<Option<Ceremony>> {
    let (hash, kind, session_hash) = (digest(id), kind.to_string(), session_hash.map(str::to_string));
    hub.db()
        .write_async(move |tx| {
            type Row = (String, Option<String>, String, Option<String>);
            let row: Option<Row> = tx
                .query_row(
                    "SELECT state, session_hash, expires_at, user_id FROM webauthn_states \
                     WHERE id_hash = ?1 AND kind = ?2",
                    params![hash, kind],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            tx.execute("DELETE FROM webauthn_states WHERE id_hash = ?1", [&hash])?;
            Ok(row.and_then(|(state, sess, expires, user_id)| {
                let user_id = user_id?;
                (expires > ua_core::time::now() && sess == session_hash)
                    .then_some(Ceremony { user_id, state })
            }))
        })
        .await
}

/// A pending sign-in ceremony, read but not consumed: the transaction that
/// opens the session consumes it ([`commit_passkey_login`]), so a revocation
/// that deletes it first refuses the sign-in.
struct PendingLogin {
    id_hash: String,
    label: String,
    user_id: String,
    state: String,
}

/// Read the unexpired sign-in ceremony `id` (one with a user, started by no
/// session) without consuming it.
async fn peek_login_state(hub: &Hub, id: &str) -> UaResult<Option<PendingLogin>> {
    let hash = digest(id);
    hub.db()
        .read_async(move |c| {
            Ok(ua_store::people::login_ceremony(c, &hash, &ua_core::time::now())?.map(|r| PendingLogin {
                id_hash: hash.clone(),
                label: r.label,
                user_id: r.user_id,
                state: r.state,
            }))
        })
        .await
}

/// Delete the ceremony `id_hash` (a refused sign-in still uses it up).
async fn discard_state(hub: &Hub, id_hash: String) {
    let _ = hub.db().write_async(move |tx| ua_store::people::delete_ceremony(tx, &id_hash)).await;
}

/// Persisted WebAuthn authentication ceremony state alongside the target
/// organization id, stored in `webauthn_states.state` without a schema change.
#[derive(serde::Serialize, serde::Deserialize)]
struct LoginCeremonyState {
    org_id: String,
    auth: PasskeyAuthentication,
}

fn decode_login_ceremony_state(raw: &str) -> (String, Option<PasskeyAuthentication>) {
    if let Ok(wrapped) = serde_json::from_str::<LoginCeremonyState>(raw) {
        return (wrapped.org_id, Some(wrapped.auth));
    }
    if let Ok(auth) = serde_json::from_str::<PasskeyAuthentication>(raw) {
        return (ua_core::DEFAULT_ORG.to_string(), Some(auth));
    }
    let org_id = serde_json::from_str::<Value>(raw)
        .ok()
        .and_then(|v| v.get("org_id").and_then(Value::as_str).map(str::to_string))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| ua_core::DEFAULT_ORG.to_string());
    (org_id, None)
}

/// A verified passkey assertion, ready to open a session.
#[derive(Debug, Clone)]
pub struct PasskeyLogin<'a> {
    /// The digest of the ceremony's state id.
    pub ceremony_hash: &'a str,
    /// The organization the ceremony targets.
    pub org_id: &'a str,
    /// The user the ceremony offered passkeys of.
    pub user_id: &'a str,
    /// `passkeys.cred_id` of the credential that signed the assertion.
    pub cred_id: &'a str,
    /// The credential with its new counter and backup state, serialized.
    pub passkey: Option<&'a str>,
    pub user_agent: Option<&'a str>,
}

/// The passkey sign-in's issuing transaction. The ceremony is consumed
/// here (its delete must hit one row: a revocation deletes a person's
/// ceremonies), the credential must still be one of the user's passkeys (a
/// revocation with `--passkeys` deletes them), and the user must still hold
/// a membership in `p.org_id` that signs in; only then is the session opened
/// and the login recorded, all in `tx`. Any miss is [`Fenced::SourceGone`],
/// answered with the generic refusal; when the ceremony itself was consumed,
/// a bounded `agent.ui.login_failed` event is recorded in `p.org_id`.
#[doc(hidden)]
pub fn commit_passkey_login(
    tx: &mut ua_store::WriteTx<'_>,
    cfg: &ua_core::Config,
    p: &PasskeyLogin<'_>,
) -> UaResult<Fenced<(String, Membership)>> {
    let now = ua_core::time::now();
    if !ua_store::people::consume_login_ceremony(tx, p.ceremony_hash, p.user_id, &now)? {
        return Ok(Fenced::SourceGone);
    }
    if !ua_store::people::passkey_held(tx, p.cred_id, p.user_id)? {
        let identity = ua_store::people::membership_of(tx, p.org_id, p.user_id)?.map(|m| m.name);
        ledger::append(
            tx,
            login_failed_event(p.org_id, "passkey", "passkey_revoked", p.user_id, identity.as_deref()),
        )?;
        return Ok(Fenced::SourceGone);
    }
    let Some(m) = ua_tools::people::login_member(tx, p.org_id, p.user_id)? else {
        let identity = ua_store::people::membership_of(tx, p.org_id, p.user_id)?.map(|m| m.name);
        ledger::append(
            tx,
            login_failed_event(p.org_id, "passkey", "membership_ineligible", p.user_id, identity.as_deref()),
        )?;
        return Ok(Fenced::SourceGone);
    };
    tx.execute(
        "UPDATE passkeys SET passkey = COALESCE(?3, passkey), last_used_at = ?4 WHERE cred_id = ?1 AND user_id = ?2",
        params![p.cred_id, p.user_id, p.passkey, now],
    )?;
    let raw = open_session(tx, &m, "passkey", p.user_agent, session_ttl(cfg))?;
    ledger::append(tx, login_event(&m, "passkey"))?;
    Ok(Fenced::Issued((raw, m)))
}

#[derive(Deserialize)]
struct LoginStart {
    label: String,
    /// Target organization id. Omitted or blank defaults to the default organization.
    #[serde(default)]
    org: Option<String>,
}

/// Start a passkey sign-in. The name is only a hint to find the person's
/// passkeys in `org` (defaulting to the default organization); who signs in is
/// decided by the credential at the finish. Missing organization, missing
/// membership, or missing passkeys all return the same generic error so this
/// route never reveals whether an organization or membership exists.
async fn passkey_login_start(State(state): State<AppState>, Json(body): Json<LoginStart>) -> Response {
    let wa = match webauthn(&state) {
        Ok(w) => w,
        Err(e) => return json_error(StatusCode::SERVICE_UNAVAILABLE, "passkeys_unavailable", &e),
    };
    let label = body.label.trim().to_string();
    let target_org = body
        .org
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(ua_core::DEFAULT_ORG)
        .to_string();
    let generic =
        || json_error(StatusCode::BAD_REQUEST, "no_passkey", "no passkey is registered for that identity");
    let (hint, org_q) = (label.clone(), target_org.clone());
    let member =
        match state.hub.db().read_async(move |c| ua_tools::people::named_member(c, &org_q, &hint)).await {
            Ok(Some(m)) => m,
            Ok(None) => return generic(),
            Err(e) => return server_error(e),
        };
    let keys = match load_passkeys(&state.hub, &member.user_id).await {
        Ok(k) if !k.is_empty() => k,
        Ok(_) => return generic(),
        Err(e) => return server_error(e),
    };
    let creds: Vec<Passkey> = keys.into_iter().map(|(_, p)| p).collect();
    let (options, auth_state) = match wa.start_passkey_authentication(&creds) {
        Ok(v) => v,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, "passkey_error", &e.to_string()),
    };
    let wrapped = LoginCeremonyState { org_id: member.org_id.clone(), auth: auth_state };
    match save_state(&state.hub, "login", (&member.name, &member.user_id), None, &wrapped).await {
        Ok(id) => Json(json!({ "ok": true, "state_id": id, "options": options })).into_response(),
        Err(e) => server_error(e),
    }
}

#[derive(Deserialize)]
struct LoginFinish {
    state_id: String,
    credential: PublicKeyCredential,
    next: Option<String>,
}

async fn passkey_login_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<LoginFinish>,
) -> Response {
    let refused =
        || json_error(StatusCode::UNAUTHORIZED, "passkey_refused", "the passkey sign-in was not accepted");
    let wa = match webauthn(&state) {
        Ok(w) => w,
        Err(e) => return json_error(StatusCode::SERVICE_UNAVAILABLE, "passkeys_unavailable", &e),
    };
    let ceremony = match peek_login_state(&state.hub, &body.state_id).await {
        Ok(Some(v)) => v,
        Ok(None) => {
            discard_state(&state.hub, digest(&body.state_id)).await;
            return refused();
        }
        Err(e) => return server_error(e),
    };
    let (ceremony_org_id, decoded_auth) = decode_login_ceremony_state(&ceremony.state);
    // Validate: the assertion, against a credential the ceremony's user
    // holds now. Unverified assertions discard the ceremony and log via
    // `tracing` only (no ledger append, so an unauthenticated caller cannot
    // append unbounded rows to a tenant's hash-chained ledger).
    let verified = match decoded_auth {
        Some(auth_state) => match wa.finish_passkey_authentication(&body.credential, &auth_state) {
            Ok(r) => Some(r),
            Err(e) => {
                tracing::info!(
                    identity = %ceremony.label,
                    org_id = %ceremony_org_id,
                    error = %e,
                    "passkey assertion refused"
                );
                None
            }
        },
        None => {
            tracing::info!(
                identity = %ceremony.label,
                org_id = %ceremony_org_id,
                "passkey assertion refused (unreadable ceremony state)"
            );
            None
        }
    };
    let keys = match load_passkeys(&state.hub, &ceremony.user_id).await {
        Ok(k) => k,
        Err(e) => return server_error(e),
    };
    let matched = verified.and_then(|result| {
        keys.into_iter().find(|(_, pk)| pk.cred_id() == result.cred_id()).map(|(id, mut pk)| {
            // The new counter / backup state of the signing credential.
            pk.update_credential(&result);
            (id, serde_json::to_string(&pk).ok())
        })
    });
    let Some((cred_id, passkey)) = matched else {
        discard_state(&state.hub, ceremony.id_hash).await;
        return refused();
    };
    // Commit: the ceremony is consumed, the passkey re-checked and the
    // session opened in one transaction.
    let (hub, ua) = (state.hub.clone(), user_agent(&headers));
    let committed = state
        .hub
        .db()
        .write_async(move |tx| {
            let login = PasskeyLogin {
                ceremony_hash: &ceremony.id_hash,
                org_id: &ceremony_org_id,
                user_id: &ceremony.user_id,
                cred_id: &cred_id,
                passkey: passkey.as_deref(),
                user_agent: ua.as_deref(),
            };
            commit_passkey_login(tx, hub.cfg(), &login)
        })
        .await;
    match committed {
        Ok(Fenced::Issued((raw, member))) => {
            let next = safe_next(body.next.as_deref());
            with_session(
                &state,
                raw,
                Json(json!({ "ok": true, "identity": member.name, "next": next })).into_response(),
            )
            .await
        }
        Ok(Fenced::SourceGone) => refused(),
        Err(e) => server_error(e),
    }
}

async fn passkey_register_start(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(sess) = session_from_headers(&state, &headers).await else {
        return json_error(StatusCode::UNAUTHORIZED, "unauthenticated", "sign in first");
    };
    if !csrf_matches(&sess, header_str(&headers, CSRF_HEADER)) {
        return json_error(StatusCode::FORBIDDEN, "csrf", "missing or wrong CSRF token");
    }
    let wa = match webauthn(&state) {
        Ok(w) => w,
        Err(e) => return json_error(StatusCode::SERVICE_UNAVAILABLE, "passkeys_unavailable", &e),
    };
    let exclude = load_passkeys(&state.hub, &sess.user_id)
        .await
        .map(|k| k.into_iter().map(|(_, p)| p.cred_id().clone()).collect::<Vec<_>>())
        .unwrap_or_default();
    let (options, reg_state) = match wa.start_passkey_registration(
        user_uuid(&sess.user_id),
        &sess.label,
        &sess.label,
        Some(exclude),
    ) {
        Ok(v) => v,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, "passkey_error", &e.to_string()),
    };
    match save_state(&state.hub, "register", (&sess.label, &sess.user_id), Some(&sess.id_hash), &reg_state)
        .await
    {
        Ok(id) => Json(json!({ "ok": true, "state_id": id, "options": options })).into_response(),
        Err(e) => server_error(e),
    }
}

#[derive(Deserialize)]
struct RegisterFinish {
    state_id: String,
    credential: RegisterPublicKeyCredential,
    name: Option<String>,
}

async fn passkey_register_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<RegisterFinish>,
) -> Response {
    let Some(sess) = session_from_headers(&state, &headers).await else {
        return json_error(StatusCode::UNAUTHORIZED, "unauthenticated", "sign in first");
    };
    if !csrf_matches(&sess, header_str(&headers, CSRF_HEADER)) {
        return json_error(StatusCode::FORBIDDEN, "csrf", "missing or wrong CSRF token");
    }
    let wa = match webauthn(&state) {
        Ok(w) => w,
        Err(e) => return json_error(StatusCode::SERVICE_UNAVAILABLE, "passkeys_unavailable", &e),
    };
    let st = match take_state(&state.hub, &body.state_id, "register", Some(&sess.id_hash)).await {
        Ok(Some(c)) if c.user_id == sess.user_id => c.state,
        Ok(_) => return json_error(StatusCode::BAD_REQUEST, "expired", "registration expired; start again"),
        Err(e) => return server_error(e),
    };
    let Ok(reg_state) = serde_json::from_str::<PasskeyRegistration>(&st) else {
        return json_error(StatusCode::BAD_REQUEST, "expired", "registration expired; start again");
    };
    let passkey = match wa.finish_passkey_registration(&body.credential, &reg_state) {
        Ok(p) => p,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, "passkey_refused", &e.to_string()),
    };
    let name: String = body.name.unwrap_or_default().chars().filter(|c| !c.is_control()).take(60).collect();
    let (id, json) = (cred_key(&passkey), serde_json::to_string(&passkey).unwrap_or_default());
    let hub = state.hub.clone();
    let res = state
        .hub
        .db()
        .write_async(move |tx| {
            let new = NewPasskey { cred_id: &id, passkey: &json, name: Some(name.as_str()) };
            commit_passkey_registration(tx, hub.cfg(), &sess, &new)
        })
        .await;
    match res {
        Ok(Fenced::Issued(())) => Json(json!({ "ok": true })).into_response(),
        Ok(Fenced::SourceGone) => json_error(StatusCode::UNAUTHORIZED, "unauthenticated", "sign in first"),
        Err(UaError::Conflict(_)) => {
            json_error(StatusCode::CONFLICT, "duplicate", "that passkey is already registered")
        }
        Err(e) => server_error(e),
    }
}

/// A passkey to register for the signed-in person.
#[derive(Debug, Clone)]
pub struct NewPasskey<'a> {
    pub cred_id: &'a str,
    /// The serialized `webauthn-rs` passkey.
    pub passkey: &'a str,
    /// The person's name for it (blank is no name).
    pub name: Option<&'a str>,
}

/// The passkey registration's issuing transaction: session `sess` is
/// re-read in `tx` ([`session_in_tx`]) and the passkey is inserted, bound to
/// the session's user, only while the session is still live, with its
/// ledger event. A session revoked since it was validated (a revocation
/// with `--passkeys` included) is [`Fenced::SourceGone`] and nothing is
/// written.
#[doc(hidden)]
pub fn commit_passkey_registration(
    tx: &mut ua_store::WriteTx<'_>,
    cfg: &ua_core::Config,
    sess: &UiSession,
    k: &NewPasskey<'_>,
) -> UaResult<Fenced<()>> {
    let Some(now) = session_in_tx(tx, cfg, sess)? else { return Ok(Fenced::SourceGone) };
    let name = k.name.map(str::trim).filter(|n| !n.is_empty());
    // The passkey is the person's (`user_id`), not a name's.
    tx.execute(
        "INSERT INTO passkeys (cred_id, label, name, passkey, created_at, user_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![k.cred_id, now.label, name, k.passkey, ua_core::time::now(), now.user_id],
    )?;
    let event = EventInput::new(
        &now.org_id,
        "agent.ui.passkey_registered",
        json!({ "identity": now.label, "user_id": now.user_id, "org_id": now.org_id }),
    )
    .by(now.label.clone());
    ledger::append(tx, event)?;
    Ok(Fenced::Issued(()))
}

// ---------------------------------------------------------------- login link

#[derive(Deserialize)]
struct LinkQuery {
    token: Option<String>,
}

/// Let `resp`'s own form POST name its origin. [`html_page`]'s `no-referrer`
/// makes it say `Origin: null`, which over plain HTTP (no `Sec-Fetch-Site`)
/// looks like any other site's ([`crate::guard::same_origin_form`]).
/// `strict-origin` names the origin and still never the page's path or query,
/// so never a login link's token.
fn with_form_origin(mut resp: Response) -> Response {
    resp.headers_mut().insert(header::REFERRER_POLICY, HeaderValue::from_static("strict-origin"));
    resp
}

/// The one answer to a login link that signs nobody in, whatever the reason:
/// unknown, used, expired or its person no longer eligible.
fn dead_link_page() -> Response {
    html_page(
        StatusCode::BAD_REQUEST,
        "Link expired",
        "<h1>This link is no longer valid</h1><p>Login links work once and expire quickly. Run \
         <code>ua login-link &lt;label&gt;</code> for a new one.</p>",
    )
}

/// The membership the login link `token` would sign in now, without consuming
/// it: the choice [`consume_login_link`] makes.
fn peek_login_link(c: &rusqlite::Connection, token: &str) -> UaResult<Option<Membership>> {
    match ua_store::people::login_link_user(c, &digest(token.trim()))?.flatten() {
        Some(user_id) => ua_tools::people::login_member(c, ua_core::DEFAULT_ORG, &user_id),
        None => Ok(None),
    }
}

/// Name the account the link opens, so a person sent someone else's link can
/// notice, and show a confirmation button. The GET never consumes the link,
/// so a link preview or prefetch cannot burn it. A link that signs nobody in
/// gets [`dead_link_page`].
async fn link_page(State(state): State<AppState>, Query(q): Query<LinkQuery>) -> Response {
    let token = q.token.unwrap_or_default();
    let peeked = token.clone();
    let member = match state.hub.db().read_async(move |c| peek_login_link(c, &peeked)).await {
        Ok(Some(m)) => m,
        Ok(None) => return dead_link_page(),
        Err(e) => return server_error(e),
    };
    let notice = match passkey_origin_warning(state.hub.cfg()) {
        Some(reason) => format!(
            "<div class=\"notice\"><p><strong>Passkeys are unavailable at this origin.</strong> \
             Continue opens the Control Center directly.</p><p class=\"hint\">{}</p></div>",
            html_escape(&reason)
        ),
        None => String::new(),
    };
    let body = format!(
        "<h1>Sign in to the hub</h1><p>This one-time link signs this browser in to the Control Center as \
<strong>{}</strong>. Continue only if that is your account.</p>\
<form method=\"post\" action=\"/login/link\"><input type=\"hidden\" name=\"token\" value=\"{}\">\
<button type=\"submit\">Continue</button></form>{notice}",
        html_escape(&member.name),
        html_escape(&token)
    );
    with_form_origin(html_page(StatusCode::OK, "Sign in", &body))
}

#[derive(Deserialize)]
struct LinkForm {
    token: String,
}

/// The login link's issuing transaction: the link `token` is consumed, its
/// user's default-organization membership resolved and the session opened,
/// with the login's ledger event, all in `tx`, so a revocation commits
/// either before it (the link has expired: [`Fenced::SourceGone`]) or after
/// it (and revokes the session it opened). The link names its user; it
/// signs in that user's default-organization membership under the name it
/// holds now. A link minted before M2 names no user and is consumed and
/// refused.
#[doc(hidden)]
pub fn consume_login_link(
    tx: &mut ua_store::WriteTx<'_>,
    cfg: &ua_core::Config,
    token: &str,
    user_agent: Option<&str>,
) -> UaResult<Fenced<(String, Membership)>> {
    let (hash, now) = (digest(token.trim()), ua_core::time::now());
    let user = ua_store::people::login_link_user(tx, &hash)?;
    if user.is_some() {
        tx.execute("UPDATE login_links SET used_at = ?2 WHERE token_hash = ?1", params![hash, now])?;
    }
    let Some(user_id) = user.flatten() else { return Ok(Fenced::SourceGone) };
    let Some(m) = ua_tools::people::login_member(tx, ua_core::DEFAULT_ORG, &user_id)? else {
        let identity = ua_store::people::membership_of(tx, ua_core::DEFAULT_ORG, &user_id)?.map(|m| m.name);
        ledger::append(
            tx,
            login_failed_event(
                ua_core::DEFAULT_ORG,
                "login_link",
                "membership_ineligible",
                &user_id,
                identity.as_deref(),
            ),
        )?;
        return Ok(Fenced::SourceGone);
    };
    let raw = open_session(tx, &m, "login_link", user_agent, session_ttl(cfg))?;
    ledger::append(tx, login_event(&m, "login_link"))?;
    Ok(Fenced::Issued((raw, m)))
}

/// Consume the link and open its session. A POST from another site is refused
/// before the link is looked up, so the link stays usable: it could otherwise
/// sign this browser in to an account the person did not choose.
async fn link_consume(
    State(state): State<AppState>,
    uri: Uri,
    extensions: Extensions,
    headers: HeaderMap,
    Form(f): Form<LinkForm>,
) -> Response {
    let peer_ip = crate::proxy::peer_ip(&extensions);
    if !crate::guard::same_origin_form(&headers, &uri, state.hub.cfg(), peer_ip) {
        return html_page(
            StatusCode::FORBIDDEN,
            "Request refused",
            "<h1>This sign-in did not come from the hub's own page</h1><p>The login link was not used. Open \
             it again and press Continue. If this repeats behind a reverse proxy, set \
             <code>public_url</code> to the address you open.</p>",
        );
    }
    let (hub, ua) = (state.hub.clone(), user_agent(&headers));
    let consumed = state
        .hub
        .db()
        .write_async(move |tx| consume_login_link(tx, hub.cfg(), &f.token, ua.as_deref()))
        .await;
    match consumed {
        Ok(Fenced::Issued((raw, _))) => {
            let dest = if passkey_origin_warning(state.hub.cfg()).is_none() {
                "/login/passkeys"
            } else {
                DEFAULT_NEXT
            };
            with_session(&state, raw, Redirect::to(dest).into_response()).await
        }
        Ok(Fenced::SourceGone) => dead_link_page(),
        Err(e) => server_error(e),
    }
}

// ---------------------------------------------------------------- logout, session

#[derive(Deserialize)]
struct LogoutForm {
    csrf: Option<String>,
}

/// End the session and clear its cookie. With a live session the CSRF token
/// vouches for the request. Without one there is no token to check, and the
/// `SameSite=Lax` cookie is also missing from another site's POST, so the
/// request must come from the hub's own page: clearing the cookie on any
/// other would let that site sign the browser out.
async fn logout(
    State(state): State<AppState>,
    uri: Uri,
    extensions: Extensions,
    headers: HeaderMap,
    Form(f): Form<LogoutForm>,
) -> Response {
    if let Some(sess) = session_from_headers(&state, &headers).await {
        let provided = header_str(&headers, CSRF_HEADER).or(f.csrf.as_deref());
        if !csrf_matches(&sess, provided) {
            return json_error(StatusCode::FORBIDDEN, "csrf", "missing or wrong CSRF token");
        }
        let sess = sess.clone();
        let res = state
            .hub
            .db()
            .write_async(move |tx| {
                tx.execute(
                    "UPDATE ui_sessions SET revoked_at = ?2 WHERE id_hash = ?1 AND revoked_at IS NULL",
                    params![sess.id_hash, ua_core::time::now()],
                )?;
                let event = EventInput::new(
                    &sess.org_id,
                    "agent.ui.logout",
                    json!({ "identity": sess.label, "user_id": sess.user_id, "org_id": sess.org_id }),
                )
                .by(sess.label.clone());
                ledger::append(tx, event)?;
                Ok(())
            })
            .await;
        if let Err(e) = res {
            return server_error(e);
        }
    } else if !crate::guard::same_origin_form(
        &headers,
        &uri,
        state.hub.cfg(),
        crate::proxy::peer_ip(&extensions),
    ) {
        return html_page(
            StatusCode::FORBIDDEN,
            "Request refused",
            "<h1>This sign-out did not come from the hub's own page</h1><p>Nothing was changed. Open the hub \
             and sign out there. If this repeats behind a reverse proxy, set <code>public_url</code> to the \
             address you open.</p>",
        );
    }
    ([(header::SET_COOKIE, clear_cookie(&state))], Redirect::to("/login")).into_response()
}

#[derive(Deserialize)]
struct SwitchForm {
    org: String,
    csrf: Option<String>,
}

/// `POST /login/switch`: move a signed-in person to their membership in
/// another organization. The membership is chosen by the session's user id,
/// never by a name; the old session is revoked and a new one opened, so the
/// session id and the CSRF token both change. An organization the person
/// holds no signing-in membership in, and one that does not exist, get the
/// same answer, so a refusal never says whether an organization exists.
async fn switch_org(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<SwitchForm>,
) -> Response {
    let Some(sess) = session_from_headers(&state, &headers).await else {
        return json_error(StatusCode::UNAUTHORIZED, "unauthenticated", "sign in first");
    };
    let provided = header_str(&headers, CSRF_HEADER).or(f.csrf.as_deref());
    if !csrf_matches(&sess, provided) {
        return json_error(StatusCode::FORBIDDEN, "csrf", "missing or wrong CSRF token");
    }
    let (hub, ua, target) = (state.hub.clone(), user_agent(&headers), f.org.trim().to_string());
    let switched = state
        .hub
        .db()
        .write_async(move |tx| commit_switch(tx, hub.cfg(), &sess, &target, ua.as_deref()))
        .await;
    match switched {
        Ok(Fenced::Issued(Some((raw, m)))) => {
            let body = Json(json!({ "ok": true, "org_id": m.org_id, "identity": m.name })).into_response();
            with_session(&state, raw, body).await
        }
        Ok(Fenced::Issued(None)) => {
            json_error(StatusCode::NOT_FOUND, "not_found", "no such organization membership")
        }
        Ok(Fenced::SourceGone) => json_error(StatusCode::UNAUTHORIZED, "unauthenticated", "sign in first"),
        Err(e) => server_error(e),
    }
}

/// The organization switch's issuing transaction: session `sess` is re-read
/// in `tx` ([`session_in_tx`]); only while it is still live is it revoked
/// and a session opened for the user's membership of `target` (chosen by
/// the user's id, never by a name), with the ledger event. A session
/// revoked since it was validated is [`Fenced::SourceGone`] and nothing is
/// written; `Issued(None)` is an organization the person holds no
/// signing-in membership in (or one that does not exist).
#[doc(hidden)]
pub fn commit_switch(
    tx: &mut ua_store::WriteTx<'_>,
    cfg: &ua_core::Config,
    sess: &UiSession,
    target: &str,
    user_agent: Option<&str>,
) -> UaResult<Fenced<Option<(String, Membership)>>> {
    let Some(now) = session_in_tx(tx, cfg, sess)? else { return Ok(Fenced::SourceGone) };
    let Some(m) = ua_tools::people::login_member(tx, target, &now.user_id)? else {
        if let Some(m) = ua_store::people::membership_of(tx, target, &now.user_id)? {
            ledger::append(
                tx,
                login_failed_event(&m.org_id, "switch", "membership_ineligible", &m.user_id, Some(&m.name)),
            )?;
        }
        return Ok(Fenced::Issued(None));
    };
    if ua_store::people::revoke_ui_session(tx, &now.id_hash)? != 1 {
        return Ok(Fenced::SourceGone);
    }
    let raw = open_session(tx, &m, "switch", user_agent, session_ttl(cfg))?;
    // Hub-global cross-org transition link (ids only; kept in DEFAULT_ORG so
    // the destination tenant never learns `from_org_id`).
    ledger::append(
        tx,
        EventInput::new(
            ua_core::DEFAULT_ORG,
            "agent.ui.org_switched",
            json!({ "user_id": m.user_id, "from_org_id": now.org_id, "to_org_id": m.org_id }),
        ),
    )?;
    // Destination-org sign-in event so the tenant admin sees their member sign in.
    ledger::append(tx, login_event(&m, "switch"))?;
    Ok(Fenced::Issued(Some((raw, m))))
}

/// Effective profile name and Control Center action capabilities for `caller`
/// (`GET /api/session`), computed from the same effective-profile resolver the
/// tool registry uses so pages can warn before a click when a profile lacks a
/// tool or manager action.
fn session_profile_capabilities(hub: &ua_tools::Hub, caller: &ua_core::Caller) -> (String, Value) {
    if !caller.enforce_profile {
        return (
            caller.profile.as_str().to_string(),
            json!({
                "dispatch_task": true,
                "dispatch_cancel": true,
                "task_add": true,
                "task_update": true,
                "message_send": true,
                "task_review_accept": true,
                "task_review_send_back": true,
                "approval_resolve": true,
                "work_proposal_decide": true,
            }),
        );
    }
    match ua_tools::registry::resolve_effective(hub, caller) {
        ua_tools::registry::EffectiveProfile::Resolved { caller: eff, resolved, .. } => {
            let universe = hub.profile_catalog().universe();
            let can_update = resolved.allows_tool("task_update");
            (
                eff.profile.as_str().to_string(),
                json!({
                    "dispatch_task": resolved.allows_tool("dispatch_task"),
                    "dispatch_cancel": resolved.allows_tool("dispatch_cancel"),
                    "task_add": resolved.allows_tool("task_add"),
                    "task_update": can_update,
                    "message_send": resolved.allows_tool("message_send"),
                    "task_review_accept": can_update
                        && resolved.allows_action("coordination_manage", "task_review_accept", universe),
                    "task_review_send_back": can_update
                        && resolved.allows_action("coordination_manage", "task_review_send_back", universe),
                    "approval_resolve": resolved.allows_tool("approval_resolve"),
                    "work_proposal_decide": resolved.allows_action(
                        "coordination_manage",
                        "work_proposal_decide",
                        universe,
                    ),
                }),
            )
        }
        ua_tools::registry::EffectiveProfile::UnknownProfile(_)
        | ua_tools::registry::EffectiveProfile::PolicyUnavailable(_) => (
            caller.profile.as_str().to_string(),
            json!({
                "dispatch_task": false,
                "dispatch_cancel": false,
                "task_add": false,
                "task_update": false,
                "message_send": false,
                "task_review_accept": false,
                "task_review_send_back": false,
                "approval_resolve": false,
                "work_proposal_decide": false,
            }),
        ),
    }
}

/// `GET /api/session`: the caller's identity, effective profile capabilities,
/// and, for a cookie session, its organization, its CSRF token and the header
/// to send it in, and the organizations the person may switch to (their own
/// memberships only).
async fn api_session(
    State(state): State<AppState>,
    Extension(id): Extension<AuthIdentity>,
    headers: HeaderMap,
    session: Option<Extension<UiSession>>,
) -> Json<Value> {
    let caller = crate::auth::caller_for(
        &state,
        &id,
        crate::auth::session_key(&headers),
        ua_core::identity::Transport::Http,
    );
    let (profile_name, ui_capabilities) = session_profile_capabilities(&state.hub, &caller);
    let mut v = json!({
        "identity": id.label,
        "kind": id.kind,
        "verified": id.verified,
        "auth": if session.is_some() { "cookie" } else if id.verified { "bearer" } else { "none" },
        "csrf_header": "X-CSRF-Token",
        "profile": profile_name,
        "enforce_profile": caller.enforce_profile,
        "ui_capabilities": ui_capabilities,
    });
    if let Some(Extension(s)) = session {
        v["csrf_token"] = json!(s.csrf_token);
        v["expires_at"] = json!(s.expires_at);
        v["org_id"] = json!(s.org_id);
        v["hub_owner"] = json!(s.hub_owner);
        v["owner_dispatch_self_approve_enabled"] =
            json!(state.hub.cfg().approval_owner_dispatch_self_approve_enabled);
        v["plan_start_approval_enabled"] = json!(state.hub.cfg().plan_start_approval_enabled);
        let user_id = s.user_id.clone();
        let orgs: Vec<Value> = state
            .hub
            .db()
            .read_async(move |c| ua_tools::people::sign_in_memberships(c, &user_id))
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|m| json!({ "org_id": m.org_id, "identity": m.name, "role": m.role }))
            .collect();
        v["memberships"] = json!(orgs);
    }
    Json(v)
}

// ---------------------------------------------------------------- pages

/// The sign-in pages' script and the shared page style, served from the hub
/// so the pages carry no inline script or style (see the CSP in
/// [`crate::oauth::html_page`]).
pub const LOGIN_JS_PATH: &str = "/login/assets/login.js";
pub const PAGE_CSS_PATH: &str = "/login/assets/page.css";
const LOGIN_JS: &str = include_str!("../assets/login/login.js");
const PAGE_CSS: &str = include_str!("../assets/login/page.css");

fn asset(content_type: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "no-cache"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        body,
    )
        .into_response()
}

async fn login_js() -> Response {
    asset("text/javascript; charset=utf-8", LOGIN_JS)
}

async fn page_css() -> Response {
    asset("text/css; charset=utf-8", PAGE_CSS)
}

#[derive(Deserialize)]
struct LoginQuery {
    next: Option<String>,
}

async fn login_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LoginQuery>,
) -> Response {
    let next = safe_next(q.next.as_deref());
    if session_from_headers(&state, &headers).await.is_some() {
        return Redirect::to(&next).into_response();
    }
    let body = match passkey_origin_warning(state.hub.cfg()) {
        None => format!(
            "<h1>Sign in</h1><label for=\"label\">Identity</label><input id=\"label\" autocomplete=\"username webauthn\" \
value=\"{first}\"><button id=\"go\" type=\"button\" data-next=\"{next}\">Sign in with a passkey</button>\
<p id=\"msg\" class=\"hint\"></p>\
<p class=\"hint\">First sign-in on a new hub: run <code>ua login-link &lt;label&gt;</code> on the hub host and open \
the link it prints, then register a passkey.</p><script src=\"{LOGIN_JS_PATH}\" defer></script>",
            first = html_escape(state.hub.cfg().human_identities.first().map(String::as_str).unwrap_or("")),
            next = html_escape(&next),
        ),
        Some(reason) => format!(
            "<h1>Sign in</h1><div class=\"notice\"><p><strong>Passkeys are unavailable at this origin.</strong></p>\
<p>{reason}</p></div>\
<p class=\"hint\">Sign in now with a one-time link: run <code>ua login-link &lt;label&gt;</code> on the hub host and \
open the link it prints.</p>",
            reason = html_escape(&reason),
        ),
    };
    html_page(StatusCode::OK, "Sign in", &body)
}

async fn passkeys_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(sess) = session_from_headers(&state, &headers).await else {
        return Redirect::to("/login?next=/login/passkeys").into_response();
    };
    let user_id = sess.user_id.clone();
    let keys = state
        .hub
        .db()
        .read_async(move |c| ua_store::people::passkeys_of(c, &user_id))
        .await
        .unwrap_or_default();
    let warning = passkey_origin_warning(state.hub.cfg());
    let list: String = if keys.is_empty() {
        if warning.is_none() {
            "<p class=\"hint\">No passkey yet. Register one so you can sign in without a login link.</p>"
                .into()
        } else {
            String::new()
        }
    } else {
        format!(
            "<ul>{}</ul>",
            keys.iter()
                .map(|k| {
                    format!(
                        "<li>{} <span class=\"hint\">added {}, last used {}</span></li>",
                        html_escape(k.name.as_deref().unwrap_or("passkey")),
                        html_escape(&k.created_at),
                        html_escape(k.last_used_at.as_deref().unwrap_or("never"))
                    )
                })
                .collect::<Vec<_>>()
                .join("")
        )
    };
    let body = match warning {
        None => format!(
            "<h1>Passkeys for {label}</h1>{list}<label for=\"name\">Name for a new passkey</label>\
<input id=\"name\" placeholder=\"laptop\"><button id=\"add\" type=\"button\" data-csrf=\"{csrf}\">Register a passkey</button>\
<p id=\"msg\" class=\"hint\"></p><p><a href=\"/ui\">Open the Control Center</a></p>\
<form method=\"post\" action=\"/logout\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
<button class=\"secondary\" type=\"submit\">Sign out</button></form><script src=\"{LOGIN_JS_PATH}\" defer></script>",
            label = html_escape(&sess.label),
            csrf = html_escape(&sess.csrf_token),
        ),
        Some(reason) => format!(
            "<h1>Passkeys for {label}</h1><div class=\"notice\"><p><strong>Passkeys are unavailable at this origin.</strong></p>\
<p>{reason}</p></div><p><a class=\"button\" href=\"/ui\">Open the Control Center</a></p>{list}\
<form method=\"post\" action=\"/logout\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
<button class=\"secondary\" type=\"submit\">Sign out</button></form>",
            label = html_escape(&sess.label),
            reason = html_escape(&reason),
            csrf = html_escape(&sess.csrf_token),
        ),
    };
    // The sign-out form must still work once the session has expired.
    with_form_origin(html_page(StatusCode::OK, "Passkeys", &body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_stays_on_site() {
        assert_eq!(safe_next(Some("/ui/tasks")), "/ui/tasks");
        assert_eq!(safe_next(Some("//evil.example.com")), "/ui");
        assert_eq!(safe_next(Some("https://evil.example.com")), "/ui");
        assert_eq!(safe_next(Some("/\\evil.example.com")), "/ui");
        assert_eq!(safe_next(None), "/ui");
    }

    #[test]
    fn next_refuses_what_a_browser_would_turn_into_another_host() {
        // `Query` has already decoded the value, so `/%09/evil` arrives as a
        // tab; the literal `%09` stays a harmless path segment.
        for bad in [
            "/\t/evil.example.com",
            "/\n/evil.example.com",
            "/\r/evil.example.com",
            "/\u{0}",
            "/\u{7f}",
            "//evil.example.com",
            "/\\evil.example.com",
            "/ui\\..\\..\\evil",
            "/ /evil.example.com",
            "/ui/work x",
            "/é",
            "/ui/\u{2028}",
            "",
            "ui/work",
            "evil.example.com",
            "https://evil.example.com/",
            "javascript:alert(1)",
        ] {
            assert_eq!(safe_next(Some(bad)), "/ui", "{bad:?}");
        }
        for good in
            ["/ui/work?x=1", "/ui", "/login/passkeys", "/ui/tasks/7?flash=task_created#c", "/%09/evil"]
        {
            assert_eq!(safe_next(Some(good)), good, "{good:?}");
        }
        // Whatever is kept is a valid `Location` value.
        for n in ["/ui/work?x=1", "/%09/evil"] {
            assert!(axum::http::HeaderValue::from_str(&safe_next(Some(n))).is_ok());
        }
    }

    #[test]
    fn plain_http_remote_origin_is_flagged() {
        let mut cfg = ua_core::Config::for_home(std::env::temp_dir());
        cfg.human_identities = vec!["operator".into()];
        // Default: http://127.0.0.1:8765 is loopback, a secure context.
        assert!(insecure_origin_warning(&cfg).is_none());
        for ok in ["http://localhost:8765", "http://[::1]:8765", "https://hub.example.com"] {
            cfg.public_url = Some(ok.into());
            assert!(insecure_origin_warning(&cfg).is_none(), "{ok}");
        }
        cfg.public_url = Some("http://hub.example.com".into());
        let w = insecure_origin_warning(&cfg).expect("warns");
        assert!(w.contains("Secure session cookie") && w.contains("passkeys"), "{w}");
        // Bound to every interface without a public_url: http://0.0.0.0:8765.
        cfg.public_url = None;
        cfg.bind = "0.0.0.0:8765".parse().unwrap();
        assert!(insecure_origin_warning(&cfg).is_some());
        // Nothing browser-facing is on: no warning.
        cfg.ui_cookie_secure = false;
        cfg.human_identities.clear();
        assert!(insecure_origin_warning(&cfg).is_none());
    }

    #[test]
    fn passkey_origin_warning_covers_loopback_localhost_and_https() {
        let mut cfg = ua_core::Config::for_home(std::env::temp_dir());

        // IPv4 loopback derived from bind (default 127.0.0.1:8765 and custom port).
        cfg.bind = "127.0.0.1:18765".parse().unwrap();
        let w = passkey_origin_warning(&cfg).expect("IPv4 loopback warns");
        assert!(w.contains("http://127.0.0.1:18765"), "{w}");
        assert!(w.contains("public_url = \"http://localhost:18765\""), "{w}");
        assert!(w.contains("https://"), "{w}");
        assert!(w.contains("ua login-link"), "{w}");

        // IPv6 loopback derived from bind.
        cfg.bind = "[::1]:18765".parse().unwrap();
        let w = passkey_origin_warning(&cfg).expect("IPv6 loopback warns");
        assert!(w.contains("http://[::1]:18765"), "{w}");
        assert!(w.contains("public_url = \"http://localhost:18765\""), "{w}");

        // Explicit localhost origin works for WebAuthn.
        cfg.bind = "127.0.0.1:18765".parse().unwrap();
        cfg.public_url = Some("http://localhost:18765".into());
        assert!(passkey_origin_warning(&cfg).is_none(), "localhost origin supports passkeys");

        // Configured HTTPS origin works with default or suffix webauthn_rp_id.
        cfg.public_url = Some("https://hub.example.com".into());
        assert!(passkey_origin_warning(&cfg).is_none());
        cfg.webauthn_rp_id = Some("example.com".into());
        assert!(passkey_origin_warning(&cfg).is_none());

        // Mismatched webauthn_rp_id produces actionable guidance.
        cfg.webauthn_rp_id = Some("other.example.net".into());
        let w = passkey_origin_warning(&cfg).expect("mismatched rp_id warns");
        assert!(w.contains("webauthn_rp_id=other.example.net"), "{w}");
        assert!(w.contains("public_url"), "{w}");
        cfg.webauthn_rp_id = None;

        // Non-loopback IP and plain HTTP remote domain both produce guidance.
        cfg.public_url = Some("https://192.0.2.1:8765".into());
        let w = passkey_origin_warning(&cfg).expect("non-loopback IP warns");
        assert!(w.contains("IP address"), "{w}");
        assert!(w.contains("https://"), "{w}");

        cfg.public_url = Some("http://hub.example.com".into());
        let w = passkey_origin_warning(&cfg).expect("plain HTTP domain warns");
        assert!(w.contains("https://<domain>"), "{w}");

        // startup_origin_warning warns on numeric loopback only when human sign-in is configured,
        // while insecure_origin_warning stays None on loopback.
        let mut startup = ua_core::Config::for_home(std::env::temp_dir());
        startup.bind = "127.0.0.1:18765".parse().unwrap();
        assert!(startup_origin_warning(&startup).is_none());
        startup.human_identities = vec!["operator".into()];
        assert!(insecure_origin_warning(&startup).is_none());
        let w = startup_origin_warning(&startup).expect("human loopback startup warns");
        assert!(w.contains("http://localhost:18765"), "{w}");
        startup.public_url = Some("http://localhost:18765".into());
        assert!(startup_origin_warning(&startup).is_none());
    }
}
