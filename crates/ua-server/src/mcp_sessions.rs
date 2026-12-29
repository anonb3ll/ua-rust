//! Caller-scoped, organization-scoped Streamable HTTP MCP session ownership
//! and resumable [`SessionStore`] persistence (task #3169).
//!
//! `rmcp`'s [`SessionStore`] methods receive only `session_id: &str`, never the
//! HTTP request's verified [`AuthIdentity`]. This module binds every live and
//! persisted MCP session to a non-secret SHA-256 ownership digest derived from
//! the caller's verified identity (`org_id`, `verified`, authentication class,
//! `ActorKind`, `label`, optional immutable `principal_id`, and `SessionGrant`
//! binding/tools), enforces ownership on every `GET`, `POST`, and `DELETE`
//! carrying `Mcp-Session-Id` before forwarding to `rmcp`, and scopes the caller
//! digest in a `tokio::task_local!` so `SessionStore::{store, load, delete}`
//! enforce the exact same boundary.
//!
//! File-backed hubs persist only non-secret `InitializeRequestParams` + hashed
//! owner digests atomically to mode `0600` `$UA_HOME/mcp_sessions.json` (never
//! raw bearer tokens, secrets, or cleartext labels/org ids). In-memory hubs
//! stay purely in memory.

use std::collections::HashMap;
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rmcp::model::InitializeRequestParams;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::session::{
    SessionManager, SessionState, SessionStore, SessionStoreError,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, RwLock};
use ua_core::time::Clock;
use ua_tools::grant::{GrantBinding, SessionGrant};

use crate::auth::AuthIdentity;

/// Maximum number of live/persisted MCP sessions retained in memory and on disk.
const MAX_STORED_SESSIONS: usize = 4096;

/// Hard cap on `$UA_HOME/mcp_sessions.json` read/write size (fail closed above this).
const MAX_PERSIST_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum serialized byte size of a single session's `InitializeRequestParams`
/// accepted into the persisted session store. Oversized handshakes stay live
/// and caller-scoped in memory, but are skipped from disk persistence so one
/// client cannot bloat `$UA_HOME/mcp_sessions.json` past `MAX_PERSIST_FILE_BYTES`.
const MAX_SESSION_INIT_PARAMS_BYTES: usize = 8 * 1024;

/// Minimum interval (milliseconds) between disk flushes triggered purely by
/// sliding `last_used_at` touches; `store` and `delete` always flush immediately.
const TOUCH_FLUSH_INTERVAL_MS: i64 = 60_000;

/// Schema version for `$UA_HOME/mcp_sessions.json`.
const PERSIST_VERSION: u32 = 1;

/// Filename inside `$UA_HOME` for persisted resumable MCP session state.
pub const SESSIONS_FILE_NAME: &str = "mcp_sessions.json";

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

tokio::task_local! {
    static CURRENT_MCP_OWNER: CallerOwner;
}

/// Non-secret cryptographic ownership binding for one authenticated MCP HTTP caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerOwner {
    /// 64-char hex SHA-256 digest of caller ownership fields:
    /// - non-OAuth callers (`hub_bearer`, `session_credential`, `anonymous`):
    ///   `(org_id, verified, auth_class, kind, label, grant)` under domain
    ///   `ua-mcp-owner-v1`,
    /// - OAuth callers (`oauth`): the same fields plus `oauth_grant_digest`
    ///   under domain `ua-mcp-owner-v2`.
    pub owner_key: String,
    /// Optional 64-char hex SHA-256 digest of `(principal_kind, principal_id)`.
    pub principal_digest: Option<String>,
}

impl CallerOwner {
    /// Derive a deterministic, non-secret ownership digest from `id`.
    /// Never includes raw bearer tokens or secret material.
    ///
    /// Non-OAuth callers keep the exact `ua-mcp-owner-v1` byte layout so
    /// existing hub-bearer and session-credential MCP sessions, context
    /// handles, and tasks stay valid across upgrades. OAuth callers use
    /// `ua-mcp-owner-v2` with their per-grant digest so distinct grants on the
    /// same `oauth_identities` agent label stay isolated and pre-upgrade `v1`
    /// OAuth bindings fail closed.
    ///
    /// Fails closed if an OAuth identity is missing a non-empty
    /// `oauth_grant_id`, or if a non-OAuth identity carries `oauth_grant_id`.
    pub fn from_identity(id: &AuthIdentity) -> Result<Self, &'static str> {
        let auth_class = if id.grant.is_some() {
            "session_credential"
        } else if id.hub_bearer {
            "hub_bearer"
        } else if id.verified {
            "oauth"
        } else {
            "anonymous"
        };
        let oauth_grant_digest = match auth_class {
            "oauth" => {
                let fid = id
                    .oauth_grant_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("oauth caller missing grant family_id")?;
                Some(ua_store::mcp_handles::oauth_grant_digest(&id.org_id, fid))
            }
            _ => {
                if id.oauth_grant_id.is_some() {
                    return Err("non-oauth caller unexpectedly carries oauth_grant_id");
                }
                None
            }
        };

        let mut h = Sha256::new();
        if oauth_grant_digest.is_some() {
            h.update(b"ua-mcp-owner-v2\0");
        } else {
            h.update(b"ua-mcp-owner-v1\0");
        }
        hash_len_prefixed(&mut h, id.org_id.as_bytes());
        h.update([u8::from(id.verified)]);
        hash_len_prefixed(&mut h, auth_class.as_bytes());
        let kind_json = serde_json::to_string(&id.kind).unwrap_or_default();
        hash_len_prefixed(&mut h, kind_json.as_bytes());
        hash_len_prefixed(&mut h, id.label.as_bytes());
        match &id.grant {
            Some(grant) => {
                h.update([1u8]);
                hash_grant(&mut h, grant);
            }
            None => {
                h.update([0u8]);
            }
        }
        if let Some(digest) = &oauth_grant_digest {
            h.update([1u8]);
            hash_len_prefixed(&mut h, digest.as_bytes());
        }
        let owner_key = hex::encode(h.finalize());

        let principal_digest =
            id.principal.as_ref().map(|(kind, pid)| ua_store::mcp_handles::principal_digest(*kind, pid));

        Ok(Self { owner_key, principal_digest })
    }

    /// True when `self` is authorized to access a session bound to
    /// `(stored_key, stored_principal)`.
    ///
    /// If a session was opened before the agent had an immutable `agents` row
    /// (`stored_principal == None`) and the same verified `(org, auth_class,
    /// kind, label, grant)` now carries a `principal_digest`, access is allowed
    /// and the caller's principal is pinned onto the session going forward.
    /// Once pinned, a missing or different principal is always refused.
    pub(crate) fn matches(&self, stored_key: &str, stored_principal: &Option<String>) -> bool {
        if !ct_eq_str(&self.owner_key, stored_key) {
            return false;
        }
        match (stored_principal, &self.principal_digest) {
            (Some(stored), Some(caller)) => ct_eq_str(stored, caller),
            (Some(_), None) => false,
            (None, Some(_)) | (None, None) => true,
        }
    }
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn hash_len_prefixed(h: &mut Sha256, bytes: &[u8]) {
    h.update((bytes.len() as u64).to_be_bytes());
    h.update(bytes);
}

fn hash_grant(h: &mut Sha256, grant: &SessionGrant) {
    hash_len_prefixed(h, grant.credential_id.as_bytes());
    match &grant.binding {
        GrantBinding::NodeItem { item_id } => {
            hash_len_prefixed(h, b"node");
            hash_len_prefixed(h, item_id.as_bytes());
        }
        GrantBinding::DispatchRun { run_id, fence } => {
            hash_len_prefixed(h, b"dispatch");
            hash_len_prefixed(h, run_id.as_bytes());
            h.update(fence.to_be_bytes());
        }
    }
    match grant.task_id {
        Some(tid) => {
            h.update([1u8]);
            h.update(tid.to_be_bytes());
        }
        None => h.update([0u8]),
    }
    h.update((grant.tools.len() as u64).to_be_bytes());
    for tool in &grant.tools {
        hash_len_prefixed(h, tool.as_bytes());
    }
}

#[derive(Debug, Clone)]
struct LiveOwner {
    owner_key: String,
    principal_digest: Option<String>,
    last_used_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedSession {
    session_id: String,
    owner_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    principal_digest: Option<String>,
    initialize_params: InitializeRequestParams,
    created_at_ms: i64,
    last_used_at_ms: i64,
    #[serde(skip)]
    disk_last_used_at_ms: i64,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedFile {
    version: u32,
    sessions: Vec<PersistedSession>,
}

#[derive(Default)]
struct RegistryState {
    live_owners: HashMap<String, LiveOwner>,
    persisted: HashMap<String, PersistedSession>,
}

/// Caller-scoped ownership guard and optional [`SessionStore`] for `/mcp`.
pub struct McpSessionRegistry {
    state: RwLock<RegistryState>,
    resume_ttl_ms: Option<i64>,
    persist_path: Option<PathBuf>,
    clock: Clock,
    persist_lock: Mutex<()>,
    max_sessions: usize,
    session_manager: Option<std::sync::Arc<LocalSessionManager>>,
}

impl McpSessionRegistry {
    /// Build a session registry. Loads existing non-expired sessions from
    /// `persist_path` when both `resume_ttl` and `persist_path` are `Some`.
    pub fn new(
        resume_ttl: Option<std::time::Duration>,
        persist_path: Option<PathBuf>,
        clock: Clock,
        session_manager: Option<std::sync::Arc<LocalSessionManager>>,
    ) -> Self {
        Self::with_max_sessions(resume_ttl, persist_path, clock, session_manager, MAX_STORED_SESSIONS)
    }

    pub(crate) fn with_max_sessions(
        resume_ttl: Option<std::time::Duration>,
        persist_path: Option<PathBuf>,
        clock: Clock,
        session_manager: Option<std::sync::Arc<LocalSessionManager>>,
        max_sessions: usize,
    ) -> Self {
        let max_sessions = max_sessions.max(1);
        let resume_ttl_ms = resume_ttl.map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
        let persist_path = if resume_ttl_ms.is_some() { persist_path } else { None };
        let mut initial = RegistryState::default();
        if let (Some(ttl_ms), Some(path)) = (resume_ttl_ms, persist_path.as_deref()) {
            let now_ms = clock.now_ms();
            initial.persisted = load_persisted_sessions(path, now_ms, ttl_ms, max_sessions);
        }
        Self {
            state: RwLock::new(initial),
            resume_ttl_ms,
            persist_path,
            clock,
            persist_lock: Mutex::new(()),
            max_sessions,
            session_manager,
        }
    }

    /// True when transparent [`SessionStore`] resumption is enabled.
    pub fn resumption_enabled(&self) -> bool {
        self.resume_ttl_ms.is_some()
    }

    /// Run `fut` with `caller` bound as the active MCP HTTP request owner so
    /// [`SessionStore`] callbacks (`store`, `load`, `delete`) bind strictly to
    /// the authenticated caller of this HTTP request.
    pub async fn scope_caller<F: Future>(&self, caller: CallerOwner, fut: F) -> F::Output {
        CURRENT_MCP_OWNER.scope(caller, fut).await
    }

    /// Check whether `caller` is authorized to access `session_id`.
    ///
    /// Fails closed: returns `true` ONLY when `session_id` has a matching
    /// ownership entry in `live_owners` or a non-expired matching entry in
    /// `persisted`. Any unknown, evicted, expired, or foreign session id
    /// returns `false` so `guard_mcp_session` responds with opaque HTTP `404`.
    pub async fn check_access(&self, session_id: &str, caller: &CallerOwner) -> bool {
        let now_ms = self.clock.now_ms();
        let guard = self.state.read().await;
        if let Some(live) = guard.live_owners.get(session_id) {
            return caller.matches(&live.owner_key, &live.principal_digest);
        }
        if let (Some(ttl_ms), Some(persisted)) = (self.resume_ttl_ms, guard.persisted.get(session_id))
            && !is_expired(now_ms, persisted.last_used_at_ms, ttl_ms)
        {
            return caller.matches(&persisted.owner_key, &persisted.principal_digest);
        }
        false
    }

    /// Record ownership of a newly created or active live MCP session, closing
    /// any live `rmcp` session worker whose ownership entry was LRU-evicted.
    pub async fn record_live_session(&self, session_id: &str, caller: &CallerOwner) {
        let now_ms = self.clock.now_ms();
        let evicted = {
            let mut guard = self.state.write().await;
            insert_live_owner(&mut guard.live_owners, session_id, caller, now_ms, self.max_sessions)
        };
        self.close_evicted_worker(evicted).await;
    }

    /// Update `last_used_at` (and upgrade `None -> Some` principal binding) on a
    /// successful request for `session_id`. Flushes disk only when throttled
    /// interval elapsed or principal binding upgraded.
    pub async fn touch_session(&self, session_id: &str, caller: &CallerOwner) {
        let now_ms = self.clock.now_ms();
        let mut should_flush = false;
        let evicted = {
            let mut guard = self.state.write().await;
            let mut evicted = None;
            if let Some(live) = guard.live_owners.get_mut(session_id) {
                if caller.matches(&live.owner_key, &live.principal_digest) {
                    if live.principal_digest.is_none() && caller.principal_digest.is_some() {
                        live.principal_digest = caller.principal_digest.clone();
                    }
                    live.last_used_at_ms = now_ms;
                }
            } else {
                evicted =
                    insert_live_owner(&mut guard.live_owners, session_id, caller, now_ms, self.max_sessions);
            }
            if let Some(entry) = guard.persisted.get_mut(session_id)
                && caller.matches(&entry.owner_key, &entry.principal_digest)
            {
                if entry.principal_digest.is_none() && caller.principal_digest.is_some() {
                    entry.principal_digest = caller.principal_digest.clone();
                    should_flush = true;
                }
                entry.last_used_at_ms = now_ms;
                if now_ms.saturating_sub(entry.disk_last_used_at_ms) >= TOUCH_FLUSH_INTERVAL_MS {
                    should_flush = true;
                }
            }
            evicted
        };
        self.close_evicted_worker(evicted).await;
        if should_flush {
            self.persist_snapshot().await;
        }
    }

    /// Remove `session_id` from the live-owner map (e.g. after rightful owner
    /// `DELETE` or idle eviction when resumption is disabled).
    pub async fn forget_live_session(&self, session_id: &str) {
        let mut guard = self.state.write().await;
        guard.live_owners.remove(session_id);
    }

    async fn close_evicted_worker(&self, evicted: Option<String>) {
        if let (Some(sid), Some(mgr)) = (evicted, self.session_manager.as_ref()) {
            let _ = mgr.close_session(&sid.into()).await;
        }
    }

    async fn persist_snapshot(&self) {
        let Some(path) = self.persist_path.clone() else {
            return;
        };
        let Some(ttl_ms) = self.resume_ttl_ms else {
            return;
        };
        let _write_guard = self.persist_lock.lock().await;
        let now_ms = self.clock.now_ms();
        let mut snapshot: Vec<PersistedSession> = {
            let mut guard = self.state.write().await;
            prune_expired(&mut guard.persisted, now_ms, ttl_ms);
            for entry in guard.persisted.values_mut() {
                entry.disk_last_used_at_ms = entry.last_used_at_ms;
            }
            guard.persisted.values().cloned().collect()
        };
        // Sort most-recently-used first so if serialized bytes ever exceed
        // MAX_PERSIST_FILE_BYTES, oldest entries are trimmed before writing.
        snapshot.sort_by_key(|s| std::cmp::Reverse(s.last_used_at_ms));
        let bytes = match serialize_bounded_persisted_file(&mut snapshot, MAX_PERSIST_FILE_BYTES as usize) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(error = %e, "failed to serialize MCP session store");
                return;
            }
        };
        let write_result = tokio::task::spawn_blocking(move || write_persisted_bytes(&path, &bytes)).await;
        match write_result {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "failed to persist MCP session store");
            }
            Err(e) => {
                tracing::warn!(error = %e, "MCP session store persistence task failed");
            }
        }
    }
}

#[async_trait::async_trait]
impl SessionStore for McpSessionRegistry {
    async fn load(&self, session_id: &str) -> Result<Option<SessionState>, SessionStoreError> {
        let Ok(caller) = CURRENT_MCP_OWNER.try_with(Clone::clone) else {
            return Ok(None);
        };
        let Some(ttl_ms) = self.resume_ttl_ms else {
            return Ok(None);
        };
        let now_ms = self.clock.now_ms();
        let mut should_flush = false;
        let (loaded, evicted) = {
            let mut guard = self.state.write().await;
            let expired = guard
                .persisted
                .get(session_id)
                .is_some_and(|e| is_expired(now_ms, e.last_used_at_ms, ttl_ms));
            if expired {
                guard.persisted.remove(session_id);
                guard.live_owners.remove(session_id);
                should_flush = true;
                (None, None)
            } else if let Some(entry) = guard.persisted.get_mut(session_id) {
                if !caller.matches(&entry.owner_key, &entry.principal_digest) {
                    (None, None)
                } else {
                    if entry.principal_digest.is_none() && caller.principal_digest.is_some() {
                        entry.principal_digest = caller.principal_digest.clone();
                        should_flush = true;
                    }
                    entry.last_used_at_ms = now_ms;
                    if now_ms.saturating_sub(entry.disk_last_used_at_ms) >= TOUCH_FLUSH_INTERVAL_MS {
                        should_flush = true;
                    }
                    let state = SessionState::new(entry.initialize_params.clone());
                    let upgraded = CallerOwner {
                        owner_key: entry.owner_key.clone(),
                        principal_digest: entry.principal_digest.clone(),
                    };
                    let evicted = insert_live_owner(
                        &mut guard.live_owners,
                        session_id,
                        &upgraded,
                        now_ms,
                        self.max_sessions,
                    );
                    (Some(state), evicted)
                }
            } else {
                (None, None)
            }
        };
        self.close_evicted_worker(evicted).await;
        if should_flush {
            self.persist_snapshot().await;
        }
        Ok(loaded)
    }

    async fn store(&self, session_id: &str, state: &SessionState) -> Result<(), SessionStoreError> {
        let Ok(caller) = CURRENT_MCP_OWNER.try_with(Clone::clone) else {
            return Err(std::io::Error::other("missing MCP caller ownership scope").into());
        };
        let Some(ttl_ms) = self.resume_ttl_ms else {
            return Ok(());
        };
        let params_len = serde_json::to_vec(&state.initialize_params).map(|b| b.len()).unwrap_or(usize::MAX);
        let now_ms = self.clock.now_ms();
        let (persisted_written, evicted) = {
            let mut guard = self.state.write().await;
            let evicted =
                insert_live_owner(&mut guard.live_owners, session_id, &caller, now_ms, self.max_sessions);
            if params_len > MAX_SESSION_INIT_PARAMS_BYTES {
                tracing::warn!(
                    bytes = params_len,
                    max_bytes = MAX_SESSION_INIT_PARAMS_BYTES,
                    "skipping persistence of oversized MCP initialize params"
                );
                (false, evicted)
            } else {
                prune_expired(&mut guard.persisted, now_ms, ttl_ms);
                if !guard.persisted.contains_key(session_id) && guard.persisted.len() >= self.max_sessions {
                    evict_oldest_persisted(&mut guard.persisted);
                }
                guard.persisted.insert(
                    session_id.to_owned(),
                    PersistedSession {
                        session_id: session_id.to_owned(),
                        owner_key: caller.owner_key.clone(),
                        principal_digest: caller.principal_digest.clone(),
                        initialize_params: state.initialize_params.clone(),
                        created_at_ms: now_ms,
                        last_used_at_ms: now_ms,
                        disk_last_used_at_ms: now_ms,
                    },
                );
                (true, evicted)
            }
        };
        self.close_evicted_worker(evicted).await;
        if persisted_written {
            self.persist_snapshot().await;
        }
        Ok(())
    }

    async fn delete(&self, session_id: &str) -> Result<(), SessionStoreError> {
        let Ok(caller) = CURRENT_MCP_OWNER.try_with(Clone::clone) else {
            return Ok(());
        };
        let removed_persisted = {
            let mut guard = self.state.write().await;
            if let Some(entry) = guard.persisted.get(session_id)
                && !caller.matches(&entry.owner_key, &entry.principal_digest)
            {
                return Ok(());
            }
            if let Some(live) = guard.live_owners.get(session_id)
                && !caller.matches(&live.owner_key, &live.principal_digest)
            {
                return Ok(());
            }
            guard.live_owners.remove(session_id);
            guard.persisted.remove(session_id).is_some()
        };
        if removed_persisted {
            self.persist_snapshot().await;
        }
        Ok(())
    }
}

fn is_expired(now_ms: i64, last_used_at_ms: i64, ttl_ms: i64) -> bool {
    now_ms.saturating_sub(last_used_at_ms) > ttl_ms
}

fn prune_expired(map: &mut HashMap<String, PersistedSession>, now_ms: i64, ttl_ms: i64) {
    map.retain(|_, entry| !is_expired(now_ms, entry.last_used_at_ms, ttl_ms));
}

fn evict_oldest_persisted(map: &mut HashMap<String, PersistedSession>) {
    if let Some(oldest_key) =
        map.iter().min_by_key(|(_, entry)| entry.last_used_at_ms).map(|(k, _)| k.clone())
    {
        map.remove(&oldest_key);
    }
}

fn insert_live_owner(
    map: &mut HashMap<String, LiveOwner>,
    session_id: &str,
    caller: &CallerOwner,
    now_ms: i64,
    max_sessions: usize,
) -> Option<String> {
    let mut evicted = None;
    if !map.contains_key(session_id)
        && map.len() >= max_sessions
        && let Some(oldest_key) =
            map.iter().min_by_key(|(_, entry)| entry.last_used_at_ms).map(|(k, _)| k.clone())
    {
        map.remove(&oldest_key);
        evicted = Some(oldest_key);
    }
    map.insert(
        session_id.to_owned(),
        LiveOwner {
            owner_key: caller.owner_key.clone(),
            principal_digest: caller.principal_digest.clone(),
            last_used_at_ms: now_ms,
        },
    );
    evicted
}

fn serialize_bounded_persisted_file(
    sessions: &mut Vec<PersistedSession>,
    max_bytes: usize,
) -> std::io::Result<Vec<u8>> {
    loop {
        let file = PersistedFile { version: PERSIST_VERSION, sessions: sessions.clone() };
        let bytes =
            serde_json::to_vec(&file).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        if bytes.len() <= max_bytes || sessions.is_empty() {
            return Ok(bytes);
        }
        sessions.pop();
    }
}

fn is_valid_hex_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn load_persisted_sessions(
    path: &Path,
    now_ms: i64,
    ttl_ms: i64,
    max_sessions: usize,
) -> HashMap<String, PersistedSession> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return HashMap::new(),
        Err(e) => {
            tracing::warn!(error = %e, "could not stat persisted MCP session store; starting empty");
            return HashMap::new();
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        tracing::warn!("refusing non-regular or symlinked MCP session store file; starting empty");
        return HashMap::new();
    }
    if meta.len() > MAX_PERSIST_FILE_BYTES {
        tracing::warn!(
            bytes = meta.len(),
            max_bytes = MAX_PERSIST_FILE_BYTES,
            "persisted MCP session store exceeds size limit; starting empty"
        );
        return HashMap::new();
    }
    let raw = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) => {
            tracing::warn!(error = %e, "could not read persisted MCP session store; starting empty");
            return HashMap::new();
        }
    };
    let parsed: PersistedFile = match serde_json::from_slice(&raw) {
        Ok(f) => f,
        Err(e) => {
            tracing::warn!(error = %e, "corrupt persisted MCP session store; starting empty");
            return HashMap::new();
        }
    };
    if parsed.version != PERSIST_VERSION {
        tracing::warn!(
            version = parsed.version,
            expected = PERSIST_VERSION,
            "unsupported persisted MCP session store version; starting empty"
        );
        return HashMap::new();
    }

    let mut valid: Vec<PersistedSession> = parsed
        .sessions
        .into_iter()
        .filter(|s| {
            !s.session_id.is_empty()
                && s.session_id.len() <= 256
                && is_valid_hex_digest(&s.owner_key)
                && s.principal_digest.as_deref().is_none_or(is_valid_hex_digest)
                && !is_expired(now_ms, s.last_used_at_ms, ttl_ms)
        })
        .collect();
    if valid.len() > max_sessions {
        valid.sort_by_key(|s| std::cmp::Reverse(s.last_used_at_ms));
        valid.truncate(max_sessions);
    }
    let mut out = HashMap::with_capacity(valid.len());
    for mut entry in valid {
        entry.disk_last_used_at_ms = entry.last_used_at_ms;
        out.insert(entry.session_id.clone(), entry);
    }
    out
}

fn write_persisted_bytes(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing parent directory"))?;
    match std::fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "refusing symlinked or non-directory MCP session store parent",
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
            }
        }
        Err(e) => return Err(e),
    }
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing to overwrite symlinked MCP session store file",
        ));
    }

    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{SESSIONS_FILE_NAME}.{}.{seq}.tmp", std::process::id()));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing to replace symlinked MCP session store file",
        ));
    }
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::time::Duration;

    use ua_core::{ActorKind, PrincipalKind};

    use super::*;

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

    fn oauth_identity(org: &str, label: &str, principal_id: Option<&str>, family_id: &str) -> AuthIdentity {
        AuthIdentity {
            label: label.into(),
            kind: ActorKind::Agent,
            verified: true,
            grant: None,
            org_id: org.into(),
            principal: principal_id.map(|id| (PrincipalKind::Agent, id.into())),
            hub_bearer: false,
            oauth_grant_id: Some(family_id.into()),
            oauth_client_id: Some("client-1".into()),
            transport: crate::uds::Transport::Tcp,
        }
    }

    #[test]
    fn caller_owner_distinguishes_org_label_auth_class_principal_and_grant() {
        let a_default = CallerOwner::from_identity(&agent_identity("default", "builder-1", Some("ag-1")))
            .expect("hub_bearer owner");
        let a_org_b = CallerOwner::from_identity(&agent_identity("org-b", "builder-1", Some("ag-1")))
            .expect("org-b owner");
        let a_other_label = CallerOwner::from_identity(&agent_identity("default", "builder-2", Some("ag-1")))
            .expect("other label owner");
        let a_other_principal =
            CallerOwner::from_identity(&agent_identity("default", "builder-1", Some("ag-2")))
                .expect("other principal owner");

        let a_oauth_1 =
            CallerOwner::from_identity(&oauth_identity("default", "builder-1", Some("ag-1"), "fam-1"))
                .expect("oauth grant 1");
        let a_oauth_2 =
            CallerOwner::from_identity(&oauth_identity("default", "builder-1", Some("ag-1"), "fam-2"))
                .expect("oauth grant 2");

        // OAuth identity without a grant family_id (or blank) must fail closed.
        let mut oauth_missing = agent_identity("default", "builder-1", Some("ag-1"));
        oauth_missing.hub_bearer = false;
        assert!(CallerOwner::from_identity(&oauth_missing).is_err());
        oauth_missing.oauth_grant_id = Some("   ".into());
        assert!(CallerOwner::from_identity(&oauth_missing).is_err());

        // Contradictory non-OAuth identity carrying oauth_grant_id also fails closed.
        let mut bearer_with_oauth = agent_identity("default", "builder-1", Some("ag-1"));
        bearer_with_oauth.oauth_grant_id = Some("fam-1".into());
        assert!(CallerOwner::from_identity(&bearer_with_oauth).is_err());

        let mut grant_id_1 = agent_identity("default", "builder-1", Some("ag-1"));
        grant_id_1.hub_bearer = false;
        grant_id_1.grant = Some(Arc::new(SessionGrant {
            tools: BTreeSet::from(["task_list".into()]),
            credential_id: "0123456789abcdef".into(),
            binding: GrantBinding::NodeItem { item_id: "nd-1".into() },
            task_id: Some(10),
        }));
        let a_grant_1 = CallerOwner::from_identity(&grant_id_1).expect("session grant 1");

        let mut grant_id_2 = grant_id_1.clone();
        grant_id_2.grant = Some(Arc::new(SessionGrant {
            tools: BTreeSet::from(["task_list".into()]),
            credential_id: "fedcba9876543210".into(),
            binding: GrantBinding::NodeItem { item_id: "nd-2".into() },
            task_id: Some(11),
        }));
        let a_grant_2 = CallerOwner::from_identity(&grant_id_2).expect("session grant 2");

        assert_ne!(a_default.owner_key, a_org_b.owner_key);
        assert_ne!(a_default.owner_key, a_other_label.owner_key);
        assert_ne!(a_default.owner_key, a_oauth_1.owner_key);
        assert_ne!(a_oauth_1.owner_key, a_oauth_2.owner_key);
        assert_ne!(a_default.owner_key, a_grant_1.owner_key);
        assert_ne!(a_grant_1.owner_key, a_grant_2.owner_key);
        assert!(!a_other_principal.matches(&a_default.owner_key, &a_default.principal_digest));

        // Unpinned session upgrades when the same verified identity gains an immutable principal id,
        // while a pinned session refuses an unpinned caller.
        let unpinned = CallerOwner::from_identity(&agent_identity("default", "builder-1", None))
            .expect("unpinned owner");
        assert!(a_default.matches(&unpinned.owner_key, &unpinned.principal_digest));
        assert!(!unpinned.matches(&a_default.owner_key, &a_default.principal_digest));
    }

    #[tokio::test]
    async fn persisted_v1_oauth_session_fails_closed_under_v2_owner_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SESSIONS_FILE_NAME);
        let clock = Clock::fixed("2026-12-18T12:00:00Z").unwrap();
        let id = oauth_identity("default", "remote-agent", Some("ag-remote"), "fam-1");
        let v2_owner = CallerOwner::from_identity(&id).expect("v2 oauth owner");

        // Compute the pre-upgrade ua-mcp-owner-v1 owner_key for the same OAuth identity.
        let mut h = Sha256::new();
        h.update(b"ua-mcp-owner-v1\0");
        hash_len_prefixed(&mut h, id.org_id.as_bytes());
        h.update([u8::from(id.verified)]);
        hash_len_prefixed(&mut h, b"oauth");
        let kind_json = serde_json::to_string(&id.kind).unwrap();
        hash_len_prefixed(&mut h, kind_json.as_bytes());
        hash_len_prefixed(&mut h, id.label.as_bytes());
        h.update([0u8]);
        let v1_key = hex::encode(h.finalize());
        assert_ne!(v1_key, v2_owner.owner_key);

        let now_ms = clock.now_ms();
        let file = PersistedFile {
            version: PERSIST_VERSION,
            sessions: vec![PersistedSession {
                session_id: "sid-legacy-v1".into(),
                owner_key: v1_key,
                principal_digest: v2_owner.principal_digest.clone(),
                initialize_params: InitializeRequestParams::default(),
                created_at_ms: now_ms,
                last_used_at_ms: now_ms,
                disk_last_used_at_ms: now_ms,
            }],
        };
        let bytes = serde_json::to_vec(&file).unwrap();
        write_persisted_bytes(&path, &bytes).unwrap();

        let reg = McpSessionRegistry::new(Some(Duration::from_secs(3600)), Some(path), clock, None);
        assert!(!reg.check_access("sid-legacy-v1", &v2_owner).await);
        assert!(reg.scope_caller(v2_owner, reg.load("sid-legacy-v1")).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn persisted_v1_hub_bearer_session_still_loads_against_fixed_v1_digest() {
        // Fixed pre-upgrade ua-mcp-owner-v1 digest for
        // (org="default", verified=true, auth_class="hub_bearer", kind="agent", label="builder-1", grant=None).
        const EXPECTED_V1_HUB_BEARER_KEY: &str =
            "2c2c829b95ef846b782a2b20946c0ed4130afafa860daf70bbbd713f77c89359";

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SESSIONS_FILE_NAME);
        let clock = Clock::fixed("2026-12-18T12:00:00Z").unwrap();
        let owner =
            CallerOwner::from_identity(&agent_identity("default", "builder-1", Some("ag-1"))).unwrap();
        assert_eq!(owner.owner_key, EXPECTED_V1_HUB_BEARER_KEY);

        let now_ms = clock.now_ms();
        let file = PersistedFile {
            version: PERSIST_VERSION,
            sessions: vec![PersistedSession {
                session_id: "sid-v1-bearer".into(),
                owner_key: EXPECTED_V1_HUB_BEARER_KEY.into(),
                principal_digest: owner.principal_digest.clone(),
                initialize_params: InitializeRequestParams::default(),
                created_at_ms: now_ms,
                last_used_at_ms: now_ms,
                disk_last_used_at_ms: now_ms,
            }],
        };
        let bytes = serde_json::to_vec(&file).unwrap();
        write_persisted_bytes(&path, &bytes).unwrap();

        let reg = McpSessionRegistry::new(Some(Duration::from_secs(3600)), Some(path), clock, None);
        assert!(reg.check_access("sid-v1-bearer", &owner).await);
        assert!(reg.scope_caller(owner, reg.load("sid-v1-bearer")).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn persisted_store_round_trips_mode_0600_and_refuses_symlinks_and_corrupt_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SESSIONS_FILE_NAME);
        let clock = Clock::fixed("2026-12-18T12:00:00Z").unwrap();
        let owner =
            CallerOwner::from_identity(&agent_identity("default", "builder-1", Some("ag-1"))).unwrap();
        let reg = McpSessionRegistry::new(Some(Duration::from_secs(3600)), Some(path.clone()), clock, None);
        let state = SessionState::new(InitializeRequestParams::default());

        reg.scope_caller(owner.clone(), reg.store("sid-1", &state)).await.unwrap();
        assert!(path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "persisted MCP session store must be mode 0600");
        }
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("builder-1"), "cleartext agent label must not be written to disk");

        // Reload on fresh registry (simulating hub restart): same owner loads, other owner fails.
        let reg2 = McpSessionRegistry::new(Some(Duration::from_secs(3600)), Some(path.clone()), clock, None);
        assert!(reg2.scope_caller(owner.clone(), reg2.load("sid-1")).await.unwrap().is_some());
        let other = CallerOwner::from_identity(&agent_identity("org-b", "builder-1", Some("ag-1"))).unwrap();
        assert!(reg2.scope_caller(other, reg2.load("sid-1")).await.unwrap().is_none());

        // Expired clock refuses load.
        let later = Clock::fixed("2026-12-18T14:00:01Z").unwrap();
        let reg_expired =
            McpSessionRegistry::new(Some(Duration::from_secs(3600)), Some(path.clone()), later, None);
        assert!(reg_expired.scope_caller(owner.clone(), reg_expired.load("sid-1")).await.unwrap().is_none());

        // Corrupt JSON fails closed (starts empty).
        std::fs::write(&path, b"{not json").unwrap();
        let reg_corrupt =
            McpSessionRegistry::new(Some(Duration::from_secs(3600)), Some(path.clone()), clock, None);
        assert!(reg_corrupt.scope_caller(owner.clone(), reg_corrupt.load("sid-1")).await.unwrap().is_none());

        // Symlinked store path is refused on both load and write.
        #[cfg(unix)]
        {
            let target = dir.path().join("outside.json");
            std::fs::write(&target, b"{}").unwrap();
            let link_path = dir.path().join("link_sessions.json");
            std::os::unix::fs::symlink(&target, &link_path).unwrap();
            assert!(write_persisted_bytes(&link_path, b"{}").is_err());
        }
    }

    #[tokio::test]
    async fn check_access_fails_closed_on_unknown_or_evicted_sessions_and_skips_oversized_params() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SESSIONS_FILE_NAME);
        let clock = Clock::fixed("2026-12-18T12:00:00Z").unwrap();
        let owner_a =
            CallerOwner::from_identity(&agent_identity("default", "builder-1", Some("ag-1"))).unwrap();
        let owner_b =
            CallerOwner::from_identity(&agent_identity("default", "builder-2", Some("ag-2"))).unwrap();

        // 1. Unknown session id always fails closed.
        let reg = McpSessionRegistry::with_max_sessions(None, None, clock, None, 2);
        assert!(!reg.check_access("unknown-sid", &owner_a).await);

        // 2. Evicting or forgetting a live owner fails closed for both victim and foreign callers.
        reg.record_live_session("sid-victim", &owner_a).await;
        assert!(reg.check_access("sid-victim", &owner_a).await);
        assert!(!reg.check_access("sid-victim", &owner_b).await);
        reg.forget_live_session("sid-victim").await;
        assert!(!reg.check_access("sid-victim", &owner_a).await);
        assert!(!reg.check_access("sid-victim", &owner_b).await);

        // 3. Oversized InitializeRequestParams (> MAX_SESSION_INIT_PARAMS_BYTES) stays
        //    live and caller-scoped in memory without being persisted to disk or
        //    corrupting existing persisted entries.
        let reg_p = McpSessionRegistry::new(Some(Duration::from_secs(3600)), Some(path.clone()), clock, None);
        let small = SessionState::new(InitializeRequestParams::default());
        reg_p.scope_caller(owner_a.clone(), reg_p.store("sid-small", &small)).await.unwrap();

        let mut big_params = InitializeRequestParams::default();
        big_params.client_info.name = "x".repeat(MAX_SESSION_INIT_PARAMS_BYTES + 1024);
        let big = SessionState::new(big_params);
        reg_p.scope_caller(owner_a.clone(), reg_p.store("sid-big", &big)).await.unwrap();

        // Live ownership still enforced in memory for sid-big.
        assert!(reg_p.check_access("sid-big", &owner_a).await);
        assert!(!reg_p.check_access("sid-big", &owner_b).await);

        // After restart, sid-small loads cleanly and sid-big was skipped from disk.
        let reloaded =
            McpSessionRegistry::new(Some(Duration::from_secs(3600)), Some(path.clone()), clock, None);
        assert!(reloaded.scope_caller(owner_a.clone(), reloaded.load("sid-small")).await.unwrap().is_some());
        assert!(reloaded.scope_caller(owner_a.clone(), reloaded.load("sid-big")).await.unwrap().is_none());
    }
}
