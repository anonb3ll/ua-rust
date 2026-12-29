//! Server-minted, HMAC-SHA256-authenticated, SQLite-backed sessionless context
//! handles for MCP `2026-07-28` (`docs/mcp-2026-07-28-design.md` §4, task
//! `#3368`).
//!
//! Wire format: `uah_<handle_id_b64url>.<mac_b64url>`
//! - `handle_id`: 16 CSPRNG bytes (`URL_SAFE_NO_PAD`, 22 chars).
//! - `mac`: `HMAC-SHA256(hub_handle_key, "ua-mcp-handle-v1\0" || handle_id || owner_key || principal_digest_or_empty)`
//!   verified in constant time via `subtle::ConstantTimeEq`.
//! - SQLite (`mcp_context_handles`) stores ONLY `handle_hash = sha256(handle_id)`,
//!   never cleartext handles.
//! - A per-process `Zeroizing` in-memory cache maps `(org_id, owner_key,
//!   principal_digest)` to its live raw handle so repeat opt-in requests in the
//!   same process return the existing live handle without inserting a second
//!   row, while repeat opt-in after a hub restart fails closed (`409` / `-32020`).

use std::collections::HashMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use jiff::SignedDuration;
use rand::TryRngCore;
use secrecy::zeroize::Zeroizing;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, RwLock};
use ua_core::Config;
use ua_core::time::{Clock, format_ts, parse_ts};
use ua_store::Db;
use ua_store::mcp_handles::{
    HARD_MAX_TTL_S, InsertHandleOutcome, MAX_HUB_HANDLES, NewMcpContextHandle, TOUCH_WRITE_THROTTLE_S,
};

use crate::mcp_sessions::CallerOwner;

const WIRE_PREFIX: &str = "uah_";
const MAC_DOMAIN: &[u8] = b"ua-mcp-handle-v1\0";
const HANDLE_ID_BYTES: usize = 16;
const MAC_BYTES: usize = 32;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct LiveHandleKey {
    org_id: String,
    owner_key: String,
    principal_digest: Option<String>,
}

impl LiveHandleKey {
    fn new(org_id: &str, owner: &CallerOwner) -> Self {
        Self {
            org_id: org_id.to_string(),
            owner_key: owner.owner_key.clone(),
            principal_digest: owner.principal_digest.clone(),
        }
    }
}

struct CachedLiveHandle {
    handle_hash: String,
    raw_handle: Zeroizing<String>,
    /// Number of callers handed this handle via [`McpHandleRegistry::mint_or_reuse`].
    /// `rollback_fresh_mint` only deletes the handle when `checkouts == 1` so a
    /// concurrent caller that reused the handle never receives a revoked/deleted token.
    checkouts: usize,
}

/// Result of a successful handle mint or same-process live-handle reuse.
pub struct MintedHandle {
    pub handle_hash: String,
    pub raw_handle: Zeroizing<String>,
    pub newly_minted: bool,
}

impl std::fmt::Debug for MintedHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MintedHandle")
            .field("handle_hash", &self.handle_hash)
            .field("raw_handle", &"<redacted>")
            .field("newly_minted", &self.newly_minted)
            .finish()
    }
}

/// Result of verifying an incoming `X-UA-Context-Handle`.
pub struct VerifiedHandle {
    pub handle_hash: String,
    pub raw_handle: Zeroizing<String>,
}

impl std::fmt::Debug for VerifiedHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedHandle")
            .field("handle_hash", &self.handle_hash)
            .field("raw_handle", &"<redacted>")
            .finish()
    }
}

/// Failure modes when minting/reusing a context handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandleMintError {
    /// A live handle already exists in SQLite for this caller, but its raw
    /// token is not held in this process's RAM cache (e.g. after hub restart).
    LiveHandleExistsElsewhere,
    /// Caller's organization is missing or suspended.
    OrgInactiveOrDenied(String),
    /// Unexpected storage or RNG failure.
    Internal(String),
}

/// Failure modes when verifying a presented context handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandleVerifyError {
    /// Malformed, tampered, expired, revoked, unknown, or foreign caller/org.
    InvalidOrExpired,
    /// Unexpected storage failure while reading the signing key or handle row,
    /// or updating `last_used_at` / `idle_expires_at`.
    Storage(String),
}

/// Server-side registry for MCP `2026-07-28` sessionless context handles.
pub struct McpHandleRegistry {
    db: Db,
    clock: Clock,
    idle_ttl_s: u64,
    hard_ttl_s: u64,
    max_handles: usize,
    signing_key: RwLock<Option<Zeroizing<[u8; 32]>>>,
    /// Serializes mint/reuse and fresh-mint rollback across SQLite and
    /// `live_cache` so concurrent opt-in requests cannot race into a false
    /// `LiveHandleExistsElsewhere` (409) or delete a handle another caller just
    /// reused.
    mint_lock: Mutex<()>,
    live_cache: RwLock<HashMap<LiveHandleKey, CachedLiveHandle>>,
}

impl McpHandleRegistry {
    /// Construct a registry from `db` and hub `cfg`.
    ///
    /// Hard expiry is capped at `min(mcp_session_resume_ttl_s, 86_400)` (or
    /// `86_400` when `mcp_session_resume_ttl_s == 0`, which disables legacy
    /// JSON file resumption). Sliding idle expiry uses
    /// `mcp_session_idle_timeout_s` clamped to the hard cap.
    pub fn new(db: Db, cfg: &Config) -> Self {
        Self::with_max_handles(db, cfg, MAX_HUB_HANDLES)
    }

    pub fn with_max_handles(db: Db, cfg: &Config, max_handles: usize) -> Self {
        let hard_ttl_s = if cfg.mcp_session_resume_ttl_s == 0 {
            HARD_MAX_TTL_S
        } else {
            cfg.mcp_session_resume_ttl_s.min(HARD_MAX_TTL_S)
        }
        .max(1);
        let idle_ttl_s = if cfg.mcp_session_idle_timeout_s == 0 {
            hard_ttl_s
        } else {
            cfg.mcp_session_idle_timeout_s.min(hard_ttl_s)
        }
        .max(1);
        Self {
            db,
            clock: cfg.clock,
            idle_ttl_s,
            hard_ttl_s,
            max_handles: max_handles.max(1),
            signing_key: RwLock::new(None),
            mint_lock: Mutex::new(()),
            live_cache: RwLock::new(HashMap::new()),
        }
    }

    async fn load_existing_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>, String> {
        if let Some(k) = self.signing_key.read().await.as_ref() {
            return Ok(Some(Zeroizing::new(**k)));
        }
        let loaded =
            self.db.read_async(ua_store::mcp_handles::load_signing_key).await.map_err(|e| e.to_string())?;
        if let Some(ref k) = loaded {
            *self.signing_key.write().await = Some(Zeroizing::new(**k));
        }
        Ok(loaded)
    }

    async fn ensure_key(&self, now: &str) -> Result<Zeroizing<[u8; 32]>, String> {
        if let Some(k) = self.load_existing_key().await? {
            return Ok(k);
        }
        let now_owned = now.to_string();
        let key = self
            .db
            .write_async(move |tx| ua_store::mcp_handles::ensure_signing_key(tx, &now_owned))
            .await
            .map_err(|e| e.to_string())?;
        *self.signing_key.write().await = Some(Zeroizing::new(*key));
        Ok(key)
    }

    /// Mint a new handle for `(org_id, owner)` or return the existing live
    /// handle cached in this process. Refuses to mint a second handle when a
    /// live row already exists in SQLite (`LiveHandleExistsElsewhere` if this
    /// process restarted and no longer holds the raw handle in RAM).
    pub async fn mint_or_reuse(
        &self,
        org_id: &str,
        owner: &CallerOwner,
    ) -> Result<MintedHandle, HandleMintError> {
        let _mint_guard = self.mint_lock.lock().await;

        let now_ts = self.clock.timestamp();
        let now_str = format_ts(now_ts);
        let key = self.ensure_key(&now_str).await.map_err(HandleMintError::Internal)?;

        let mut handle_id = Zeroizing::new([0u8; HANDLE_ID_BYTES]);
        rand::rngs::OsRng
            .try_fill_bytes(&mut *handle_id)
            .map_err(|e| HandleMintError::Internal(format!("OS CSPRNG unavailable: {e}")))?;

        let handle_hash = hex::encode(Sha256::digest(*handle_id));
        let mac = compute_mac(&key, &handle_id, &owner.owner_key, owner.principal_digest.as_deref());
        let raw_handle = format_wire(&handle_id, &mac);

        let idle_exp = now_ts + SignedDuration::from_secs(i64::try_from(self.idle_ttl_s).unwrap_or(i64::MAX));
        let hard_exp = now_ts + SignedDuration::from_secs(i64::try_from(self.hard_ttl_s).unwrap_or(i64::MAX));
        let idle_str = format_ts(idle_exp);
        let hard_str = format_ts(hard_exp);

        let org_owned = org_id.to_string();
        let owner_key_owned = owner.owner_key.clone();
        let principal_owned = owner.principal_digest.clone();
        let hash_owned = handle_hash.clone();
        let now_owned = now_str.clone();
        let max_handles = self.max_handles;

        let outcome = self
            .db
            .write_async(move |tx| {
                ua_store::mcp_handles::insert_or_return_live(
                    tx,
                    &NewMcpContextHandle {
                        handle_hash: &hash_owned,
                        org_id: &org_owned,
                        owner_key: &owner_key_owned,
                        principal_digest: principal_owned.as_deref(),
                        now: &now_owned,
                        idle_expires_at: &idle_str,
                        hard_expires_at: &hard_str,
                    },
                    max_handles,
                )
            })
            .await
            .map_err(|e| match e.code() {
                "denied" | "not_found" => HandleMintError::OrgInactiveOrDenied(e.to_string()),
                _ => HandleMintError::Internal(e.to_string()),
            })?;

        let cache_key = LiveHandleKey::new(org_id, owner);
        match outcome {
            InsertHandleOutcome::Inserted(row) => {
                let mut cache = self.live_cache.write().await;
                if !cache.contains_key(&cache_key) && cache.len() >= self.max_handles {
                    cache.clear();
                }
                cache.insert(
                    cache_key,
                    CachedLiveHandle {
                        handle_hash: row.handle_hash.clone(),
                        raw_handle: raw_handle.clone(),
                        checkouts: 1,
                    },
                );
                Ok(MintedHandle { handle_hash: row.handle_hash, raw_handle, newly_minted: true })
            }
            InsertHandleOutcome::ExistingLive(row) => {
                let mut cache = self.live_cache.write().await;
                if let Some(cached) = cache.get_mut(&cache_key)
                    && ct_eq_str(&cached.handle_hash, &row.handle_hash)
                {
                    cached.checkouts = cached.checkouts.saturating_add(1);
                    return Ok(MintedHandle {
                        handle_hash: row.handle_hash,
                        raw_handle: cached.raw_handle.clone(),
                        newly_minted: false,
                    });
                }
                Err(HandleMintError::LiveHandleExistsElsewhere)
            }
        }
    }

    /// Verify `raw_handle` cryptographically (HMAC-SHA256 + constant-time
    /// comparison) and against SQLite (`mcp_context_handles` liveness,
    /// non-revocation, expiry, org, and caller ownership), sliding
    /// `idle_expires_at` at most once every 60 seconds.
    pub async fn verify(
        &self,
        raw_handle: &str,
        org_id: &str,
        owner: &CallerOwner,
    ) -> Result<VerifiedHandle, HandleVerifyError> {
        let (handle_id, presented_mac) = parse_wire(raw_handle).ok_or(HandleVerifyError::InvalidOrExpired)?;

        let key = self
            .load_existing_key()
            .await
            .map_err(HandleVerifyError::Storage)?
            .ok_or(HandleVerifyError::InvalidOrExpired)?;

        let expected_mac = compute_mac(&key, &handle_id, &owner.owner_key, owner.principal_digest.as_deref());
        if !bool::from(expected_mac.ct_eq(&presented_mac)) {
            return Err(HandleVerifyError::InvalidOrExpired);
        }

        let handle_hash = hex::encode(Sha256::digest(*handle_id));
        let now_ts = self.clock.timestamp();
        let now_str = format_ts(now_ts);

        let org_owned = org_id.to_string();
        let hash_owned = handle_hash.clone();
        let row = self
            .db
            .read_async(move |c| ua_store::mcp_handles::get_by_hash(c, &org_owned, &hash_owned))
            .await
            .map_err(|e| HandleVerifyError::Storage(e.to_string()))?
            .ok_or(HandleVerifyError::InvalidOrExpired)?;

        if !ct_eq_str(&row.owner_key, &owner.owner_key)
            || !ct_eq_opt(&row.principal_digest, &owner.principal_digest)
            || row.revoked_at.is_some()
            || row.idle_expires_at.as_str() <= now_str.as_str()
            || row.hard_expires_at.as_str() <= now_str.as_str()
        {
            self.forget_cached(org_id, owner, &handle_hash).await;
            return Err(HandleVerifyError::InvalidOrExpired);
        }

        let needs_touch = match parse_ts(&row.last_used_at) {
            Some(last) => now_ts.duration_since(last).as_secs() >= TOUCH_WRITE_THROTTLE_S,
            None => true,
        };
        if needs_touch {
            let candidate_idle =
                now_ts + SignedDuration::from_secs(i64::try_from(self.idle_ttl_s).unwrap_or(i64::MAX));
            let hard_ts = parse_ts(&row.hard_expires_at).unwrap_or(candidate_idle);
            let clamped_idle = if candidate_idle > hard_ts { hard_ts } else { candidate_idle };
            let new_idle_str = format_ts(clamped_idle);
            let org_owned = org_id.to_string();
            let hash_owned = handle_hash.clone();
            let now_owned = now_str.clone();
            let touched = self
                .db
                .write_async(move |tx| {
                    ua_store::mcp_handles::touch_if_live(
                        tx,
                        &org_owned,
                        &hash_owned,
                        &now_owned,
                        &new_idle_str,
                    )
                })
                .await
                .map_err(|e| HandleVerifyError::Storage(e.to_string()))?;
            if !touched {
                self.forget_cached(org_id, owner, &handle_hash).await;
                return Err(HandleVerifyError::InvalidOrExpired);
            }
        }

        Ok(VerifiedHandle { handle_hash, raw_handle: Zeroizing::new(raw_handle.to_string()) })
    }

    /// Roll back a freshly inserted handle when the enclosing request failed
    /// before issuing the handle back to the caller. Skips deletion if another
    /// concurrent caller already reused the handle from the live cache.
    pub async fn rollback_fresh_mint(&self, org_id: &str, owner: &CallerOwner, handle_hash: &str) {
        let _mint_guard = self.mint_lock.lock().await;
        let cache_key = LiveHandleKey::new(org_id, owner);
        let should_delete = {
            let mut cache = self.live_cache.write().await;
            match cache.get(&cache_key) {
                Some(cached) if ct_eq_str(&cached.handle_hash, handle_hash) => {
                    if cached.checkouts > 1 {
                        false
                    } else {
                        cache.remove(&cache_key);
                        true
                    }
                }
                _ => false,
            }
        };
        if should_delete {
            let org_owned = org_id.to_string();
            let hash_owned = handle_hash.to_string();
            let _ = self
                .db
                .write_async(move |tx| ua_store::mcp_handles::delete_by_hash(tx, &org_owned, &hash_owned))
                .await;
        }
    }

    /// Remove a handle from the per-process RAM cache when it is revoked or
    /// invalidated.
    pub async fn forget_cached(&self, org_id: &str, owner: &CallerOwner, handle_hash: &str) {
        let key = LiveHandleKey::new(org_id, owner);
        let mut cache = self.live_cache.write().await;
        if cache.get(&key).is_some_and(|c| ct_eq_str(&c.handle_hash, handle_hash)) {
            cache.remove(&key);
        }
    }
}

fn compute_mac(
    key: &[u8; 32],
    handle_id: &[u8; HANDLE_ID_BYTES],
    owner_key: &str,
    principal_digest: Option<&str>,
) -> [u8; MAC_BYTES] {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key).expect("HMAC accepts 32-byte key");
    mac.update(MAC_DOMAIN);
    mac.update(handle_id);
    mac.update(owner_key.as_bytes());
    if let Some(p) = principal_digest {
        mac.update(p.as_bytes());
    }
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; MAC_BYTES];
    out.copy_from_slice(&bytes);
    out
}

fn format_wire(handle_id: &[u8; HANDLE_ID_BYTES], mac: &[u8; MAC_BYTES]) -> Zeroizing<String> {
    let id_b64 = URL_SAFE_NO_PAD.encode(handle_id);
    let mac_b64 = URL_SAFE_NO_PAD.encode(mac);
    Zeroizing::new(format!("{WIRE_PREFIX}{id_b64}.{mac_b64}"))
}

fn parse_wire(raw: &str) -> Option<(Zeroizing<[u8; HANDLE_ID_BYTES]>, [u8; MAC_BYTES])> {
    let rest = raw.strip_prefix(WIRE_PREFIX)?;
    let (id_b64, mac_b64) = rest.split_once('.')?;
    if id_b64.is_empty() || mac_b64.is_empty() || mac_b64.contains('.') {
        return None;
    }
    let id_vec = Zeroizing::new(URL_SAFE_NO_PAD.decode(id_b64).ok()?);
    let mac_vec = URL_SAFE_NO_PAD.decode(mac_b64).ok()?;
    if id_vec.len() != HANDLE_ID_BYTES || mac_vec.len() != MAC_BYTES {
        return None;
    }
    let mut id = Zeroizing::new([0u8; HANDLE_ID_BYTES]);
    id.copy_from_slice(&id_vec);
    let mut mac = [0u8; MAC_BYTES];
    mac.copy_from_slice(&mac_vec);
    Some((id, mac))
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn ct_eq_opt(a: &Option<String>, b: &Option<String>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => ct_eq_str(x, y),
        (None, None) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use ua_core::{ActorKind, DEFAULT_ORG, PrincipalKind};
    use ua_tools::Hub;

    use super::*;
    use crate::auth::AuthIdentity;

    fn agent_identity(org: &str, label: &str, principal_id: Option<&str>) -> AuthIdentity {
        AuthIdentity {
            label: label.into(),
            kind: ActorKind::Agent,
            verified: true,
            grant: None,
            org_id: org.into(),
            principal: principal_id.map(|id| (PrincipalKind::Agent, id.into())),
            hub_bearer: true,
            oauth_grant_id: None,
            oauth_client_id: None,
            transport: crate::uds::Transport::Tcp,
        }
    }

    #[tokio::test]
    async fn mint_verify_reuse_and_restart_conflict() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().to_path_buf());
        cfg.clock = Clock::fixed("2026-12-27T10:00:00Z").unwrap();
        cfg.mcp_session_idle_timeout_s = 1800;
        cfg.mcp_session_resume_ttl_s = 86_400;

        let hub = Hub::open(cfg.clone()).unwrap();
        let reg = McpHandleRegistry::new(hub.db().clone(), &cfg);
        let owner =
            CallerOwner::from_identity(&agent_identity(DEFAULT_ORG, "builder-1", Some("ag-1"))).unwrap();

        let minted = reg.mint_or_reuse(DEFAULT_ORG, &owner).await.unwrap();
        assert!(minted.newly_minted);
        assert!(minted.raw_handle.starts_with("uah_"));
        assert_eq!(hub.db().read(ua_store::mcp_handles::count_rows).unwrap(), 1);

        // Repeat mint in same process returns the exact same handle without a second row.
        let reused = reg.mint_or_reuse(DEFAULT_ORG, &owner).await.unwrap();
        assert!(!reused.newly_minted);
        assert_eq!(*reused.raw_handle, *minted.raw_handle);
        assert_eq!(reused.handle_hash, minted.handle_hash);
        assert_eq!(hub.db().read(ua_store::mcp_handles::count_rows).unwrap(), 1);

        // Verify succeeds for rightful owner and fails for tampered MAC or foreign owner.
        let verified = reg.verify(&minted.raw_handle, DEFAULT_ORG, &owner).await.unwrap();
        assert_eq!(verified.handle_hash, minted.handle_hash);

        let mut tampered = minted.raw_handle.to_string();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert_eq!(
            reg.verify(&tampered, DEFAULT_ORG, &owner).await.unwrap_err(),
            HandleVerifyError::InvalidOrExpired
        );

        let other =
            CallerOwner::from_identity(&agent_identity(DEFAULT_ORG, "builder-2", Some("ag-2"))).unwrap();
        assert_eq!(
            reg.verify(&minted.raw_handle, DEFAULT_ORG, &other).await.unwrap_err(),
            HandleVerifyError::InvalidOrExpired
        );

        // Simulated hub restart: fresh registry over the same SQLite DB.
        let reg_after_restart = McpHandleRegistry::new(hub.db().clone(), &cfg);
        // Existing handle still verifies across restart using persisted signing key!
        let verified2 = reg_after_restart.verify(&minted.raw_handle, DEFAULT_ORG, &owner).await.unwrap();
        assert_eq!(verified2.handle_hash, minted.handle_hash);
        // Minting a second handle while live row exists fails closed with LiveHandleExistsElsewhere.
        let err = reg_after_restart.mint_or_reuse(DEFAULT_ORG, &owner).await.err().unwrap();
        assert_eq!(err, HandleMintError::LiveHandleExistsElsewhere);
        assert_eq!(hub.db().read(ua_store::mcp_handles::count_rows).unwrap(), 1);
    }

    #[tokio::test]
    async fn sliding_idle_touch_is_throttled_and_clamped_to_hard_cap() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().to_path_buf());
        cfg.clock = Clock::fixed("2026-12-27T10:00:00Z").unwrap();
        cfg.mcp_session_idle_timeout_s = 600;
        cfg.mcp_session_resume_ttl_s = 900;

        let hub = Hub::open(cfg.clone()).unwrap();
        let owner = CallerOwner::from_identity(&agent_identity(DEFAULT_ORG, "builder-1", None)).unwrap();

        let reg0 = McpHandleRegistry::new(hub.db().clone(), &cfg);
        let minted = reg0.mint_or_reuse(DEFAULT_ORG, &owner).await.unwrap();

        // 30s later (< 60s throttle): verify succeeds, last_used_at does NOT update.
        cfg.clock = Clock::fixed("2026-12-27T10:00:30Z").unwrap();
        let reg30 = McpHandleRegistry::new(hub.db().clone(), &cfg);
        reg30.verify(&minted.raw_handle, DEFAULT_ORG, &owner).await.unwrap();
        let row30 = hub
            .db()
            .read(|c| ua_store::mcp_handles::get_by_hash(c, DEFAULT_ORG, &minted.handle_hash))
            .unwrap()
            .unwrap();
        assert_eq!(row30.last_used_at, "2026-12-27T10:00:00+00:00");
        assert_eq!(row30.idle_expires_at, "2026-12-27T10:10:00+00:00");

        // 7m later (>= 60s throttle, < 10m idle): idle slides to 10:17 clamped to hard cap 10:15!
        cfg.clock = Clock::fixed("2026-12-27T10:07:00Z").unwrap();
        let reg7m = McpHandleRegistry::new(hub.db().clone(), &cfg);
        reg7m.verify(&minted.raw_handle, DEFAULT_ORG, &owner).await.unwrap();
        let row7m = hub
            .db()
            .read(|c| ua_store::mcp_handles::get_by_hash(c, DEFAULT_ORG, &minted.handle_hash))
            .unwrap()
            .unwrap();
        assert_eq!(row7m.last_used_at, "2026-12-27T10:07:00+00:00");
        assert_eq!(row7m.idle_expires_at, "2026-12-27T10:15:00+00:00");
        assert_eq!(row7m.hard_expires_at, "2026-12-27T10:15:00+00:00");

        // At 10:15:00 (hard expiry): verify fails closed.
        cfg.clock = Clock::fixed("2026-12-27T10:15:00Z").unwrap();
        let reg15m = McpHandleRegistry::new(hub.db().clone(), &cfg);
        assert_eq!(
            reg15m.verify(&minted.raw_handle, DEFAULT_ORG, &owner).await.unwrap_err(),
            HandleVerifyError::InvalidOrExpired
        );
    }

    #[tokio::test]
    async fn verify_storage_error_returns_storage_and_keeps_live_cache() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().to_path_buf());
        cfg.clock = Clock::fixed("2026-12-27T10:05:00Z").unwrap();
        cfg.mcp_session_idle_timeout_s = 1800;
        cfg.mcp_session_resume_ttl_s = 86_400;

        let hub = Hub::open(cfg.clone()).unwrap();
        let reg = McpHandleRegistry::new(hub.db().clone(), &cfg);
        let owner =
            CallerOwner::from_identity(&agent_identity(DEFAULT_ORG, "builder-1", Some("ag-1"))).unwrap();

        let minted = reg.mint_or_reuse(DEFAULT_ORG, &owner).await.unwrap();

        // Backdate last_used_at so the next verify triggers touch_if_live, then
        // inject a SQLite UPDATE failure via trigger.
        hub.db()
            .write(|tx| {
                tx.execute(
                    "UPDATE mcp_context_handles SET last_used_at = '2026-12-27T10:00:00+00:00' \
                     WHERE handle_hash = ?1",
                    [&minted.handle_hash],
                )?;
                tx.execute_batch(
                    "CREATE TRIGGER test_fail_touch BEFORE UPDATE ON mcp_context_handles \
                     BEGIN SELECT RAISE(ABORT, 'injected touch storage failure'); END;",
                )?;
                Ok(())
            })
            .unwrap();

        let err = reg.verify(&minted.raw_handle, DEFAULT_ORG, &owner).await.unwrap_err();
        assert!(
            matches!(err, HandleVerifyError::Storage(ref m) if m.contains("injected touch storage failure")),
            "expected Storage error, got {err:?}"
        );

        // Cache entry MUST still be intact (mint_or_reuse returns the cached handle, not 409!).
        let reused = reg.mint_or_reuse(DEFAULT_ORG, &owner).await.unwrap();
        assert!(!reused.newly_minted);
        assert_eq!(*reused.raw_handle, *minted.raw_handle);

        // Once the storage error clears, verify succeeds immediately.
        hub.db().write(|tx| Ok(tx.execute_batch("DROP TRIGGER test_fail_touch;")?)).unwrap();
        let verified = reg.verify(&minted.raw_handle, DEFAULT_ORG, &owner).await.unwrap();
        assert_eq!(verified.handle_hash, minted.handle_hash);

        // A read failure during get_by_hash also returns Storage (not InvalidOrExpired).
        hub.db()
            .write(|tx| {
                Ok(tx.execute_batch("ALTER TABLE mcp_context_handles RENAME TO mcp_context_handles_bak;")?)
            })
            .unwrap();
        let read_err = reg.verify(&minted.raw_handle, DEFAULT_ORG, &owner).await.unwrap_err();
        assert!(
            matches!(read_err, HandleVerifyError::Storage(_)),
            "read failure must return Storage, got {read_err:?}"
        );
        hub.db()
            .write(|tx| {
                Ok(tx.execute_batch("ALTER TABLE mcp_context_handles_bak RENAME TO mcp_context_handles;")?)
            })
            .unwrap();
        reg.verify(&minted.raw_handle, DEFAULT_ORG, &owner).await.unwrap();
    }

    #[tokio::test]
    async fn concurrent_mint_or_reuse_returns_same_handle_without_409() {
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().to_path_buf());
        cfg.clock = Clock::fixed("2026-12-27T10:00:00Z").unwrap();
        let hub = Hub::open(cfg.clone()).unwrap();
        let reg = Arc::new(McpHandleRegistry::new(hub.db().clone(), &cfg));
        let owner =
            CallerOwner::from_identity(&agent_identity(DEFAULT_ORG, "builder-1", Some("ag-1"))).unwrap();

        let n = 16;
        let barrier = Arc::new(tokio::sync::Barrier::new(n));
        let mut tasks = Vec::with_capacity(n);
        for _ in 0..n {
            let reg = reg.clone();
            let owner = owner.clone();
            let barrier = barrier.clone();
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                reg.mint_or_reuse(DEFAULT_ORG, &owner).await
            }));
        }

        let mut results = Vec::with_capacity(n);
        for t in tasks {
            results.push(t.await.unwrap().expect("concurrent mint_or_reuse must not 409"));
        }
        let first_raw = results[0].raw_handle.as_str().to_string();
        let first_hash = results[0].handle_hash.clone();
        let newly_minted_count = results.iter().filter(|r| r.newly_minted).count();
        assert_eq!(newly_minted_count, 1, "exactly one caller must be marked newly_minted");
        for r in &results {
            assert_eq!(r.raw_handle.as_str(), first_raw);
            assert_eq!(r.handle_hash, first_hash);
        }
        assert_eq!(hub.db().read(ua_store::mcp_handles::count_rows).unwrap(), 1);
    }

    #[tokio::test]
    async fn rollback_fresh_mint_preserves_reused_handle_and_deletes_unreused_handle() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().to_path_buf());
        cfg.clock = Clock::fixed("2026-12-27T10:00:00Z").unwrap();
        let hub = Hub::open(cfg.clone()).unwrap();
        let reg = McpHandleRegistry::new(hub.db().clone(), &cfg);

        // Case 1: Call A mints -> Call B reuses -> Call A rolls back -> handle MUST survive for Call B.
        let owner_a =
            CallerOwner::from_identity(&agent_identity(DEFAULT_ORG, "builder-1", Some("ag-1"))).unwrap();
        let mint_a = reg.mint_or_reuse(DEFAULT_ORG, &owner_a).await.unwrap();
        assert!(mint_a.newly_minted);
        let reuse_b = reg.mint_or_reuse(DEFAULT_ORG, &owner_a).await.unwrap();
        assert!(!reuse_b.newly_minted);
        assert_eq!(*reuse_b.raw_handle, *mint_a.raw_handle);

        reg.rollback_fresh_mint(DEFAULT_ORG, &owner_a, &mint_a.handle_hash).await;
        assert_eq!(hub.db().read(ua_store::mcp_handles::count_rows).unwrap(), 1);
        let verified = reg.verify(&reuse_b.raw_handle, DEFAULT_ORG, &owner_a).await.unwrap();
        assert_eq!(verified.handle_hash, mint_a.handle_hash);

        // Case 2: Call C mints -> nobody else reuses -> Call C rolls back -> handle IS deleted.
        let owner_c =
            CallerOwner::from_identity(&agent_identity(DEFAULT_ORG, "builder-2", Some("ag-2"))).unwrap();
        let mint_c = reg.mint_or_reuse(DEFAULT_ORG, &owner_c).await.unwrap();
        assert!(mint_c.newly_minted);
        assert_eq!(hub.db().read(ua_store::mcp_handles::count_rows).unwrap(), 2);

        reg.rollback_fresh_mint(DEFAULT_ORG, &owner_c, &mint_c.handle_hash).await;
        assert_eq!(hub.db().read(ua_store::mcp_handles::count_rows).unwrap(), 1);
        assert_eq!(
            reg.verify(&mint_c.raw_handle, DEFAULT_ORG, &owner_c).await.unwrap_err(),
            HandleVerifyError::InvalidOrExpired
        );
    }

    #[tokio::test]
    async fn persisted_v1_hub_bearer_context_handle_verifies_while_v1_oauth_handle_fails_closed() {
        // Fixed pre-upgrade ua-mcp-owner-v1 digest for
        // (org="default", verified=true, auth_class="hub_bearer", kind="agent", label="builder-1", grant=None).
        const EXPECTED_V1_HUB_BEARER_KEY: &str =
            "2c2c829b95ef846b782a2b20946c0ed4130afafa860daf70bbbd713f77c89359";

        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().to_path_buf());
        cfg.clock = Clock::fixed("2026-12-27T10:00:00Z").unwrap();
        cfg.mcp_session_idle_timeout_s = 1800;
        cfg.mcp_session_resume_ttl_s = 86_400;

        let hub = Hub::open(cfg.clone()).unwrap();
        let now = "2026-12-27T10:00:00+00:00";
        let idle = "2026-12-27T10:30:00+00:00";
        let hard = "2026-12-28T10:00:00+00:00";
        let key = hub.db().write(|tx| ua_store::mcp_handles::ensure_signing_key(tx, now)).unwrap();

        // 1. Seed a pre-upgrade v1 hub_bearer context handle directly against the fixed v1 digest.
        let bearer_owner =
            CallerOwner::from_identity(&agent_identity(DEFAULT_ORG, "builder-1", Some("ag-1"))).unwrap();
        assert_eq!(bearer_owner.owner_key, EXPECTED_V1_HUB_BEARER_KEY);
        let bearer_id = [0x11u8; HANDLE_ID_BYTES];
        let bearer_hash = hex::encode(Sha256::digest(bearer_id));
        let bearer_mac = compute_mac(
            &key,
            &bearer_id,
            EXPECTED_V1_HUB_BEARER_KEY,
            bearer_owner.principal_digest.as_deref(),
        );
        let bearer_wire = format_wire(&bearer_id, &bearer_mac);

        // 2. Seed a pre-upgrade v1 OAuth context handle (computed with ua-mcp-owner-v1 and no grant digest).
        let oauth_id_struct = AuthIdentity {
            label: "remote-agent".into(),
            kind: ActorKind::Agent,
            verified: true,
            grant: None,
            org_id: DEFAULT_ORG.into(),
            principal: Some((PrincipalKind::Agent, "ag-remote".into())),
            hub_bearer: false,
            oauth_grant_id: Some("fam-1".into()),
            oauth_client_id: Some("client-1".into()),
            transport: crate::uds::Transport::Tcp,
        };
        let oauth_v2_owner = CallerOwner::from_identity(&oauth_id_struct).unwrap();
        let mut h = Sha256::new();
        h.update(b"ua-mcp-owner-v1\0");
        let org_bytes = DEFAULT_ORG.as_bytes();
        h.update((org_bytes.len() as u64).to_be_bytes());
        h.update(org_bytes);
        h.update([1u8]);
        for bytes in [b"oauth".as_slice(), b"\"agent\"".as_slice(), b"remote-agent".as_slice()] {
            h.update((bytes.len() as u64).to_be_bytes());
            h.update(bytes);
        }
        h.update([0u8]);
        let oauth_v1_key = hex::encode(h.finalize());
        assert_ne!(oauth_v1_key, oauth_v2_owner.owner_key);
        let legacy_handle_id = [0x22u8; HANDLE_ID_BYTES];
        let oauth_hash = hex::encode(Sha256::digest(legacy_handle_id));
        let oauth_mac =
            compute_mac(&key, &legacy_handle_id, &oauth_v1_key, oauth_v2_owner.principal_digest.as_deref());
        let oauth_wire = format_wire(&legacy_handle_id, &oauth_mac);

        hub.db()
            .write(|tx| {
                ua_store::mcp_handles::insert_or_return_live(
                    tx,
                    &NewMcpContextHandle {
                        handle_hash: &bearer_hash,
                        org_id: DEFAULT_ORG,
                        owner_key: EXPECTED_V1_HUB_BEARER_KEY,
                        principal_digest: bearer_owner.principal_digest.as_deref(),
                        now,
                        idle_expires_at: idle,
                        hard_expires_at: hard,
                    },
                    ua_store::mcp_handles::MAX_HUB_HANDLES,
                )?;
                ua_store::mcp_handles::insert_or_return_live(
                    tx,
                    &NewMcpContextHandle {
                        handle_hash: &oauth_hash,
                        org_id: DEFAULT_ORG,
                        owner_key: &oauth_v1_key,
                        principal_digest: oauth_v2_owner.principal_digest.as_deref(),
                        now,
                        idle_expires_at: idle,
                        hard_expires_at: hard,
                    },
                    ua_store::mcp_handles::MAX_HUB_HANDLES,
                )?;
                Ok(())
            })
            .unwrap();

        let reg = McpHandleRegistry::new(hub.db().clone(), &cfg);
        // Saved v1 hub_bearer handle still verifies cleanly after upgrade.
        let verified = reg.verify(&bearer_wire, DEFAULT_ORG, &bearer_owner).await.unwrap();
        assert_eq!(verified.handle_hash, bearer_hash);
        // Saved v1 OAuth handle fails closed under ua-mcp-owner-v2.
        assert_eq!(
            reg.verify(&oauth_wire, DEFAULT_ORG, &oauth_v2_owner).await.unwrap_err(),
            HandleVerifyError::InvalidOrExpired
        );
    }
}
