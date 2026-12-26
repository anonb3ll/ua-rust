//! Clients, grants and tokens in the hub database (`oauth.v1`, defined in
//! `ua_tools::families::tokens`). Every credential is stored as a SHA-256
//! digest.

use rusqlite::{OptionalExtension, params};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use ua_core::{Config, UaResult};
use ua_store::{EventInput, WriteTx, ledger};
use ua_tools::families::tokens::digest;

use super::{ACCESS_PREFIX, REFRESH_PREFIX, cimd, random_token, ts_in};
use crate::AppState;

#[derive(Clone)]
pub enum ClientSecret {
    /// Public client: no secret, PKCE is the proof.
    None,
    /// Registered confidential client: SHA-256 of the secret.
    Hash(String),
    /// Configured `client_credentials` client.
    Configured(SecretString),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientKind {
    Registered,
    MetadataDocument,
    /// A `client_credentials` client pinned to one identity in configuration.
    Configured {
        identity: String,
    },
}

#[derive(Clone)]
pub struct Client {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub secret: ClientSecret,
    pub kind: ClientKind,
}

impl Client {
    pub fn is_public(&self) -> bool {
        matches!(self.secret, ClientSecret::None)
    }

    pub fn allows_grant(&self, grant: &str) -> bool {
        self.grant_types.iter().any(|g| g == grant)
    }

    /// Constant-time check of a presented secret.
    pub fn secret_matches(&self, presented: &str) -> bool {
        match &self.secret {
            ClientSecret::None => false,
            ClientSecret::Hash(h) => bool::from(digest(presented).as_bytes().ct_eq(h.as_bytes())),
            ClientSecret::Configured(s) => {
                // Compare digests so the comparison length does not leak the secret length.
                bool::from(digest(presented).as_bytes().ct_eq(digest(s.expose_secret()).as_bytes()))
            }
        }
    }
}

/// Why a client id could not be resolved.
pub enum ClientLookup {
    Found(Client),
    Unknown,
    Rejected(String),
}

fn configured(cfg: &Config, client_id: &str) -> Option<Client> {
    cfg.oauth_client_credentials().into_iter().find(|(id, _, _)| id == client_id).map(
        |(id, secret, identity)| Client {
            client_name: format!("{id} (configured)"),
            client_id: id,
            redirect_uris: Vec::new(),
            grant_types: vec!["client_credentials".into()],
            secret: ClientSecret::Configured(secret),
            kind: ClientKind::Configured { identity },
        },
    )
}

fn json_list(raw: &str) -> Vec<String> {
    serde_json::from_str(raw).unwrap_or_default()
}

/// Resolve a client id: configured clients, then registered ones, then (when
/// enabled) a Client ID Metadata Document.
pub async fn load_client(state: &AppState, client_id: &str) -> UaResult<ClientLookup> {
    let cfg = state.hub.cfg();
    if client_id.is_empty() || client_id.len() > 2048 {
        return Ok(ClientLookup::Unknown);
    }
    if let Some(c) = configured(cfg, client_id) {
        return Ok(ClientLookup::Found(c));
    }
    let id = client_id.to_string();
    let row = state
        .hub
        .db()
        .read_async(move |c| {
            Ok(c.query_row(
                "SELECT client_id, client_name, redirect_uris, grant_types, secret_hash FROM oauth_clients \
                 WHERE client_id = ?1",
                [&id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Option<String>>(4)?,
                    ))
                },
            )
            .optional()?)
        })
        .await?;
    if let Some((client_id, name, redirects, grants, secret_hash)) = row {
        return Ok(ClientLookup::Found(Client {
            client_name: name.unwrap_or_else(|| client_id.clone()),
            client_id,
            redirect_uris: json_list(&redirects),
            grant_types: json_list(&grants),
            secret: secret_hash.map(ClientSecret::Hash).unwrap_or(ClientSecret::None),
            kind: ClientKind::Registered,
        }));
    }
    if cfg.oauth_cimd_enabled && cimd::looks_like_cimd(client_id) {
        return Ok(match cimd::resolve(client_id, &cfg.oauth_cimd_allow).await {
            Ok(c) => ClientLookup::Found(Client {
                client_id: c.client_id,
                client_name: c.client_name,
                redirect_uris: c.redirect_uris,
                grant_types: c.grant_types,
                secret: ClientSecret::None,
                kind: ClientKind::MetadataDocument,
            }),
            Err(e) => {
                tracing::info!(reason = %e, "client metadata document rejected");
                ClientLookup::Rejected(e.0)
            }
        });
    }
    Ok(ClientLookup::Unknown)
}

/// Tokens handed to a client.
pub struct Issued {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_in: u64,
    pub scope: String,
}

impl Issued {
    pub fn to_json(&self) -> Value {
        let mut v = json!({
            "access_token": self.access_token,
            "token_type": "Bearer",
            "expires_in": self.expires_in,
            "scope": self.scope,
        });
        if let Some(r) = &self.refresh_token {
            v["refresh_token"] = json!(r);
        }
        v
    }
}

/// What a grant family is bound to.
pub struct GrantInfo<'a> {
    pub family_id: &'a str,
    pub client_id: &'a str,
    pub subject: &'a str,
    pub scope: &'a str,
    pub resource: &'a str,
}

/// Record a new grant (one approved sign-in or client-credentials session).
///
/// The grant carries its organization (`oauth_grants.org_id`, slice I5a of
/// `docs/identity-migration.md`). OAuth identities are hub configuration and
/// act only in the default organization (a subject another organization
/// holds is refused on use, `held_outside_default`), so every grant is the
/// default's. The `identity.v1.tools.credentials` triggers fill
/// `subject_id` from the subject in that organization in this statement.
pub fn insert_grant(
    tx: &WriteTx<'_>,
    g: &GrantInfo<'_>,
    client_name: &str,
    approved_by: &str,
    approved_by_user_id: Option<&str>,
    grant_type: &str,
) -> UaResult<()> {
    tx.execute(
        "INSERT INTO oauth_grants (org_id, family_id, client_id, client_name, subject, approved_by, \
         approved_by_user_id, grant_type, scope, resource, created_at) \
         VALUES (?10, ?1, ?2, ?3, ?4, ?5, ?11, ?6, ?7, ?8, ?9)",
        params![
            g.family_id,
            g.client_id,
            client_name,
            g.subject,
            approved_by,
            grant_type,
            g.scope,
            g.resource,
            ua_core::time::now(),
            ua_core::DEFAULT_ORG,
            approved_by_user_id
        ],
    )?;
    Ok(())
}

/// Mint an access token (and optionally a refresh token) in a grant family.
pub fn issue_tokens(
    tx: &mut WriteTx<'_>,
    cfg: &Config,
    g: &GrantInfo<'_>,
    with_refresh: bool,
) -> UaResult<Issued> {
    let now = ua_core::time::now();
    let ttl = cfg.oauth_access_ttl_secs.clamp(60, 30 * 24 * 3600);
    let access = random_token(ACCESS_PREFIX);
    let insert = |tx: &WriteTx<'_>, raw: &str, kind: &str, expires: &str| -> UaResult<()> {
        tx.execute(
            "INSERT INTO oauth_tokens (token_hash, kind, family_id, client_id, subject, scope, resource, issued_at, \
             expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![digest(raw), kind, g.family_id, g.client_id, g.subject, g.scope, g.resource, now, expires],
        )?;
        Ok(())
    };
    insert(tx, &access, "access", &ts_in(ttl as i64))?;
    let refresh = if with_refresh {
        let r = random_token(REFRESH_PREFIX);
        let days = cfg.oauth_refresh_ttl_days.clamp(1, 365) as i64;
        insert(tx, &r, "refresh", &ts_in(days * 24 * 3600))?;
        Some(r)
    } else {
        None
    };
    tx.execute("UPDATE oauth_clients SET last_used_at = ?2 WHERE client_id = ?1", params![g.client_id, now])?;
    ledger::append(
        tx,
        EventInput::new(ua_core::DEFAULT_ORG,
            "agent.oauth.token_issued",
            json!({ "client_id": g.client_id, "identity": g.subject, "session_id": g.family_id, "refresh": with_refresh }),
        )
        .by(g.subject.to_string()),
    )?;
    Ok(Issued { access_token: access, refresh_token: refresh, expires_in: ttl, scope: g.scope.to_string() })
}

/// A live access token.
#[derive(Debug, Clone)]
pub struct AccessInfo {
    pub family_id: String,
    pub subject: String,
    pub client_id: String,
    pub resource: String,
    pub scope: String,
    /// The grant's organization (`oauth_grants.org_id`).
    pub org_id: String,
    /// The agent the grant is bound to (`oauth_grants.subject_id`, slice
    /// I7a): the resolver reads the subject through it. `None` for a legacy
    /// grant whose id is still `NULL`.
    pub subject_id: Option<String>,
    /// Last recorded accepted use timestamp of this grant, if any.
    pub last_used_at: Option<String>,
}

/// Throttle `oauth_grants.last_used_at` writes to at most once per minute per
/// grant after its initial use so bursty API/MCP traffic does not serialize
/// SQLite writes.
const LAST_USED_TOUCH_SECS: i64 = 60;

/// Look up a presented access token: active, unexpired, its grant unrevoked.
/// Read-only; callers must call [`touch_grant_last_used`] only after all
/// audience, organization, retirement, and profile checks accept the token.
pub fn lookup_access(state: &AppState, token: &str) -> Option<AccessInfo> {
    if !token.starts_with(ACCESS_PREFIX) {
        return None;
    }
    let hash = digest(token);
    let now = ua_core::time::now();
    state
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT t.subject, t.client_id, t.resource, t.scope, g.org_id, g.subject_id, g.family_id, g.last_used_at \
                 FROM oauth_tokens t \
                 JOIN oauth_grants g ON g.family_id = t.family_id \
                 WHERE t.token_hash = ?1 AND t.kind = 'access' AND t.status = 'active' AND t.expires_at > ?2 \
                 AND g.revoked_at IS NULL",
                params![hash, now],
                |r| {
                    Ok(AccessInfo {
                        subject: r.get(0)?,
                        client_id: r.get(1)?,
                        resource: r.get(2)?,
                        scope: r.get(3)?,
                        org_id: r.get(4)?,
                        subject_id: r.get(5)?,
                        family_id: r.get(6)?,
                        last_used_at: r.get(7)?,
                    })
                },
            )
            .optional()?)
        })
        .ok()
        .flatten()
}

/// Stamp `oauth_grants.last_used_at` after an access token has been fully
/// accepted. Writes immediately on first use (`last_used_at` is `None`) and at
/// most once per [`LAST_USED_TOUCH_SECS`] afterwards.
pub fn touch_grant_last_used(state: &AppState, family_id: &str, last_used_at: Option<&str>) {
    let now = ua_core::time::now();
    let should_touch = match last_used_at.and_then(ua_core::time::parse_ts) {
        None => true,
        Some(prev) => {
            ua_core::time::parse_ts(&now).is_some_and(|cur| (cur - prev).as_secs() >= LAST_USED_TOUCH_SECS)
        }
    };
    if should_touch {
        let _ = state.hub.db().write(|tx| {
            tx.execute(
                "UPDATE oauth_grants SET last_used_at = ?2 WHERE family_id = ?1 AND revoked_at IS NULL",
                params![family_id, now],
            )?;
            Ok(())
        });
    }
}

/// A new grant family id (shown to operators as the session id).
pub fn new_family_id() -> String {
    ulid::Ulid::generate().to_string().to_lowercase()
}
