//! SQLite storage for MCP `2026-07-28` sessionless context handles
//! (`docs/mcp-2026-07-28-design.md` §4, task `#3368`).
//!
//! Only SHA-256 digests of raw handle IDs (`handle_hash`) and caller ownership
//! digests (`owner_key`, `principal_digest`) are persisted — never cleartext
//! handles, bearer tokens, or principal labels (`tests/it/label_key_guard.rs`).
//! The 32-byte hub handle signing key is stored in `mcp_handle_keys` (separate
//! from `ui_keys`) so verified handles survive hub restarts.

use rand::TryRngCore;
use rusqlite::{Connection, OptionalExtension, Row, params};
use secrecy::zeroize::Zeroizing;
use sha2::{Digest, Sha256};
use ua_core::{PrincipalKind, UaError, UaResult};

use crate::{Procedure, SchemaPart, WriteTx};

/// Key identifier for the active hub handle HMAC-SHA256 signing key.
pub const DEFAULT_KEY_ID: &str = "v1";

/// Maximum number of `mcp_context_handles` rows retained hub-wide.
pub const MAX_HUB_HANDLES: usize = 4096;

/// Hard ceiling (seconds) on any context handle lifetime (24 hours).
pub const HARD_MAX_TTL_S: u64 = 86_400;

/// Minimum interval (seconds) between sliding `last_used_at` / `idle_expires_at`
/// writes in SQLite.
pub const TOUCH_WRITE_THROTTLE_S: i64 = 60;

/// Prefix for server-verified context handle anchors stored in
/// `session_profiles.session_key`, `approvals.requested_session_anchor`, and
/// `approval_passes.scope_session_key`.
pub const HANDLE_ANCHOR_PREFIX: &str = "hdl:";

/// `mcp_handles.v1`: hub handle signing key table (`mcp_handle_keys`, hub-scoped)
/// and tenant-scoped `mcp_context_handles` liveness table.
pub const SCHEMA: SchemaPart = SchemaPart {
    name: "mcp_handles.v1",
    sql: "
CREATE TABLE IF NOT EXISTS mcp_handle_keys (
    kid        TEXT PRIMARY KEY,
    key_hex    TEXT NOT NULL
               CHECK (length(key_hex) = 64 AND key_hex NOT GLOB '*[^0-9a-f]*'),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mcp_context_handles (
    handle_hash      TEXT PRIMARY KEY
                     CHECK (length(handle_hash) = 64 AND handle_hash NOT GLOB '*[^0-9a-f]*'),
    org_id           TEXT NOT NULL REFERENCES orgs(id),
    owner_key        TEXT NOT NULL
                     CHECK (length(owner_key) = 64 AND owner_key NOT GLOB '*[^0-9a-f]*'),
    principal_digest TEXT
                     CHECK (principal_digest IS NULL OR (length(principal_digest) = 64 AND principal_digest NOT GLOB '*[^0-9a-f]*')),
    created_at       TEXT NOT NULL,
    last_used_at     TEXT NOT NULL,
    idle_expires_at  TEXT NOT NULL,
    hard_expires_at  TEXT NOT NULL,
    revoked_at       TEXT
);

CREATE INDEX IF NOT EXISTS idx_mcp_handles_org_owner
    ON mcp_context_handles(org_id, owner_key, revoked_at);
CREATE INDEX IF NOT EXISTS idx_mcp_handles_org_principal
    ON mcp_context_handles(org_id, principal_digest, revoked_at);
CREATE INDEX IF NOT EXISTS idx_mcp_handles_lru
    ON mcp_context_handles(revoked_at, last_used_at);
",
};

/// `organization.v1.tools.mcp_handles`: generated org-existence,
/// org-immutability, and no-move triggers on `mcp_context_handles`.
pub const TENANT_PART: Procedure =
    crate::org::tenant_part("organization.v1.tools.mcp_handles", &["mcp_context_handles"]);

/// One persisted row from `mcp_context_handles`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpContextHandleRow {
    pub handle_hash: String,
    pub org_id: String,
    pub owner_key: String,
    pub principal_digest: Option<String>,
    pub created_at: String,
    pub last_used_at: String,
    pub idle_expires_at: String,
    pub hard_expires_at: String,
    pub revoked_at: Option<String>,
}

/// Parameters for inserting a newly minted context handle.
pub struct NewMcpContextHandle<'a> {
    pub handle_hash: &'a str,
    pub org_id: &'a str,
    pub owner_key: &'a str,
    pub principal_digest: Option<&'a str>,
    pub now: &'a str,
    pub idle_expires_at: &'a str,
    pub hard_expires_at: &'a str,
}

/// Outcome of [`insert_or_return_live`]: either a brand-new row was inserted,
/// or the caller already holds an active unrevoked, unexpired handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InsertHandleOutcome {
    Inserted(McpContextHandleRow),
    ExistingLive(McpContextHandleRow),
}

/// True when `s` is a 64-character lowercase hex SHA-256 digest.
pub fn is_valid_hex_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Compute the deterministic, non-secret SHA-256 digest of a principal
/// `(kind, principal_id)` shared across `McpSessionRegistry`,
/// `McpHandleRegistry`, and agent lifecycle handle revocation.
pub fn principal_digest(kind: PrincipalKind, principal_id: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"ua-mcp-principal-v1\0");
    let kind_bytes = kind.as_str().as_bytes();
    h.update((kind_bytes.len() as u64).to_be_bytes());
    h.update(kind_bytes);
    let pid_bytes = principal_id.as_bytes();
    h.update((pid_bytes.len() as u64).to_be_bytes());
    h.update(pid_bytes);
    hex::encode(h.finalize())
}

/// Compute the deterministic, non-secret SHA-256 digest of an OAuth grant
/// `(org_id, family_id)` shared across `CallerOwner` v2 (`ua-mcp-owner-v2`),
/// MCP sessions, stateless context handles, and MCP tasks.
pub fn oauth_grant_digest(org_id: &str, family_id: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"ua-oauth-grant-v1\0");
    let org_bytes = org_id.as_bytes();
    h.update((org_bytes.len() as u64).to_be_bytes());
    h.update(org_bytes);
    let fid_bytes = family_id.as_bytes();
    h.update((fid_bytes.len() as u64).to_be_bytes());
    h.update(fid_bytes);
    hex::encode(h.finalize())
}

/// Format the non-clear session/approval anchor for a verified context handle.
pub fn handle_anchor(handle_hash: &str) -> String {
    format!("{HANDLE_ANCHOR_PREFIX}{handle_hash}")
}

/// Extract the validated 64-char lowercase hex `handle_hash` from a `hdl:` anchor.
pub fn parse_handle_anchor(anchor: &str) -> Option<&str> {
    anchor.strip_prefix(HANDLE_ANCHOR_PREFIX).filter(|h| is_valid_hex_sha256(h))
}

const HANDLE_COLUMNS: &str = "handle_hash, org_id, owner_key, principal_digest, created_at, \
    last_used_at, idle_expires_at, hard_expires_at, revoked_at";

fn row_to_handle(r: &Row<'_>) -> rusqlite::Result<McpContextHandleRow> {
    Ok(McpContextHandleRow {
        handle_hash: r.get(0)?,
        org_id: r.get(1)?,
        owner_key: r.get(2)?,
        principal_digest: r.get(3)?,
        created_at: r.get(4)?,
        last_used_at: r.get(5)?,
        idle_expires_at: r.get(6)?,
        hard_expires_at: r.get(7)?,
        revoked_at: r.get(8)?,
    })
}

fn decode_signing_key(hex_key: &str) -> UaResult<Zeroizing<[u8; 32]>> {
    let raw = Zeroizing::new(
        hex::decode(hex_key).map_err(|_| UaError::internal("mcp handle signing key is corrupt"))?,
    );
    let mut out = Zeroizing::new([0u8; 32]);
    if raw.len() != 32 {
        return Err(UaError::internal("mcp handle signing key has invalid length"));
    }
    out.copy_from_slice(&raw);
    Ok(out)
}

/// Read the persisted 32-byte hub handle signing key if present.
pub fn load_signing_key(conn: &Connection) -> UaResult<Option<Zeroizing<[u8; 32]>>> {
    let raw: Option<Zeroizing<String>> = conn
        .query_row("SELECT key_hex FROM mcp_handle_keys WHERE kid = ?1", [DEFAULT_KEY_ID], |r| {
            r.get::<_, String>(0)
        })
        .optional()?
        .map(Zeroizing::new);
    match raw {
        Some(hex_key) => Ok(Some(decode_signing_key(&hex_key)?)),
        None => Ok(None),
    }
}

/// Read the persisted 32-byte hub handle signing key, atomically generating
/// and storing a CSPRNG key in `mcp_handle_keys` on first use.
pub fn ensure_signing_key(tx: &mut WriteTx<'_>, now: &str) -> UaResult<Zeroizing<[u8; 32]>> {
    if let Some(existing) = load_signing_key(tx)? {
        return Ok(existing);
    }
    let mut bytes = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng
        .try_fill_bytes(&mut *bytes)
        .map_err(|e| UaError::internal(format!("OS CSPRNG unavailable: {e}")))?;
    let hex_key = Zeroizing::new(hex::encode(*bytes));
    tx.execute(
        "INSERT OR IGNORE INTO mcp_handle_keys (kid, key_hex, created_at) VALUES (?1, ?2, ?3)",
        params![DEFAULT_KEY_ID, hex_key.as_str(), now],
    )?;
    load_signing_key(tx)?.ok_or_else(|| UaError::internal("mcp handle signing key missing after insert"))
}

/// Look up one handle row strictly inside `org_id`.
pub fn get_by_hash(
    conn: &Connection,
    org_id: &str,
    handle_hash: &str,
) -> UaResult<Option<McpContextHandleRow>> {
    let sql =
        format!("SELECT {HANDLE_COLUMNS} FROM mcp_context_handles WHERE org_id = ?1 AND handle_hash = ?2");
    Ok(conn.query_row(&sql, params![org_id, handle_hash], row_to_handle).optional()?)
}

/// Find an unrevoked, unexpired handle for `(org_id, owner_key, principal_digest)`.
pub fn find_live_for_owner(
    conn: &Connection,
    org_id: &str,
    owner_key: &str,
    principal_digest: Option<&str>,
    now: &str,
) -> UaResult<Option<McpContextHandleRow>> {
    let sql = format!(
        "SELECT {HANDLE_COLUMNS} FROM mcp_context_handles \
         WHERE org_id = ?1 AND owner_key = ?2 \
           AND ((?3 IS NULL AND principal_digest IS NULL) OR principal_digest = ?3) \
           AND revoked_at IS NULL AND idle_expires_at > ?4 AND hard_expires_at > ?4 \
         ORDER BY created_at DESC, handle_hash DESC LIMIT 1"
    );
    Ok(conn.query_row(&sql, params![org_id, owner_key, principal_digest, now], row_to_handle).optional()?)
}

/// Atomically return an existing live handle for `(org_id, owner_key,
/// principal_digest)` if one exists, or insert a new handle while enforcing
/// active-organization admission and the hub-wide cap (`max_handles`) via
/// expired/revoked cleanup and LRU eviction.
pub fn insert_or_return_live(
    tx: &mut WriteTx<'_>,
    new_row: &NewMcpContextHandle<'_>,
    max_handles: usize,
) -> UaResult<InsertHandleOutcome> {
    crate::org::require_active_org(tx, new_row.org_id, "no context handle minted")?;
    let max_handles = max_handles.max(1);

    if let Some(existing) =
        find_live_for_owner(tx, new_row.org_id, new_row.owner_key, new_row.principal_digest, new_row.now)?
    {
        return Ok(InsertHandleOutcome::ExistingLive(existing));
    }

    // Prune expired handles first so dead rows do not consume cap slots.
    tx.execute(
        "DELETE FROM mcp_context_handles WHERE idle_expires_at <= ?1 OR hard_expires_at <= ?1",
        params![new_row.now],
    )?;

    let current_count: i64 = tx.query_row("SELECT COUNT(*) FROM mcp_context_handles", [], |r| r.get(0))?;
    let max_i64 = i64::try_from(max_handles).unwrap_or(i64::MAX);
    if current_count >= max_i64 {
        let to_evict = current_count - max_i64 + 1;
        tx.execute(
            "DELETE FROM mcp_context_handles \
             WHERE handle_hash IN ( \
                 SELECT handle_hash FROM mcp_context_handles \
                 ORDER BY CASE WHEN revoked_at IS NOT NULL THEN 0 ELSE 1 END ASC, \
                          last_used_at ASC, created_at ASC, handle_hash ASC \
                 LIMIT ?1 \
             )",
            params![to_evict],
        )?;
    }

    tx.execute(
        "INSERT INTO mcp_context_handles ( \
            handle_hash, org_id, owner_key, principal_digest, \
            created_at, last_used_at, idle_expires_at, hard_expires_at, revoked_at \
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?6, ?7, NULL)",
        params![
            new_row.handle_hash,
            new_row.org_id,
            new_row.owner_key,
            new_row.principal_digest,
            new_row.now,
            new_row.idle_expires_at,
            new_row.hard_expires_at,
        ],
    )?;

    let inserted = get_by_hash(tx, new_row.org_id, new_row.handle_hash)?
        .ok_or_else(|| UaError::internal("mcp context handle missing after insert"))?;
    Ok(InsertHandleOutcome::Inserted(inserted))
}

/// Update `last_used_at` and sliding `idle_expires_at` on a live handle.
/// Returns `true` only when the row is still unrevoked and unexpired at `now`.
pub fn touch_if_live(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    handle_hash: &str,
    now: &str,
    new_idle_expires_at: &str,
) -> UaResult<bool> {
    let n = tx.execute(
        "UPDATE mcp_context_handles \
         SET last_used_at = ?3, idle_expires_at = ?4 \
         WHERE org_id = ?1 AND handle_hash = ?2 \
           AND revoked_at IS NULL AND idle_expires_at > ?3 AND hard_expires_at > ?3",
        params![org_id, handle_hash, now, new_idle_expires_at],
    )?;
    Ok(n == 1)
}

/// Revoke a handle immediately in `org_id`. Returns `true` when an unrevoked
/// row was transitioned to revoked.
pub fn revoke_by_hash(tx: &mut WriteTx<'_>, org_id: &str, handle_hash: &str, now: &str) -> UaResult<bool> {
    let n = tx.execute(
        "UPDATE mcp_context_handles SET revoked_at = ?3 \
         WHERE org_id = ?1 AND handle_hash = ?2 AND revoked_at IS NULL",
        params![org_id, handle_hash, now],
    )?;
    Ok(n == 1)
}

/// Revoke every live handle in `org_id` bound to `principal_digest`.
/// Returns the number of handles transitioned from active to revoked.
pub fn revoke_by_principal(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    principal_digest: &str,
    now: &str,
) -> UaResult<u64> {
    let n = tx.execute(
        "UPDATE mcp_context_handles SET revoked_at = ?3 \
         WHERE org_id = ?1 AND principal_digest = ?2 AND revoked_at IS NULL",
        params![org_id, principal_digest, now],
    )?;
    Ok(n as u64)
}

/// Delete a newly minted handle (used only to roll back an unissued mint when
/// the enclosing HTTP request fails before returning the handle).
pub fn delete_by_hash(tx: &mut WriteTx<'_>, org_id: &str, handle_hash: &str) -> UaResult<bool> {
    let n = tx.execute(
        "DELETE FROM mcp_context_handles WHERE org_id = ?1 AND handle_hash = ?2",
        params![org_id, handle_hash],
    )?;
    Ok(n == 1)
}

/// True when `handle_hash` in `org_id` exists, is unrevoked, and has not passed
/// either `idle_expires_at` or `hard_expires_at` at `now`.
pub fn is_live(conn: &Connection, org_id: &str, handle_hash: &str, now: &str) -> UaResult<bool> {
    let live: bool = conn.query_row(
        "SELECT EXISTS ( \
             SELECT 1 FROM mcp_context_handles \
             WHERE org_id = ?1 AND handle_hash = ?2 \
               AND revoked_at IS NULL AND idle_expires_at > ?3 AND hard_expires_at > ?3 \
         )",
        params![org_id, handle_hash, now],
        |r| r.get(0),
    )?;
    Ok(live)
}

/// Count all rows in `mcp_context_handles`.
pub fn count_rows(conn: &Connection) -> UaResult<i64> {
    Ok(conn.query_row("SELECT COUNT(*) FROM mcp_context_handles", [], |r| r.get(0))?)
}

#[cfg(test)]
mod tests {
    use ua_core::DEFAULT_ORG;

    use super::*;
    use crate::Db;

    fn test_db() -> Db {
        let parts: Vec<crate::Part> = vec![
            crate::ledger::SCHEMA.into(),
            crate::org::STORE_PART.into(),
            SCHEMA.into(),
            TENANT_PART.into(),
        ];
        Db::open_in_memory(&parts).unwrap()
    }

    fn hex64(tag: u8) -> String {
        format!("{tag:02x}").repeat(32)
    }

    #[test]
    fn signing_key_persists_and_is_idempotent() {
        let db = test_db();
        assert!(db.read(load_signing_key).unwrap().is_none());

        let k1 = db.write(|tx| ensure_signing_key(tx, "2026-12-27T00:00:00+00:00")).unwrap();
        let k2 = db.write(|tx| ensure_signing_key(tx, "2026-12-27T00:05:00+00:00")).unwrap();
        let k3 = db.read(load_signing_key).unwrap().unwrap();
        assert_eq!(*k1, *k2);
        assert_eq!(*k1, *k3);
    }

    #[test]
    fn insert_or_return_live_prevents_second_live_handle_and_tracks_liveness() {
        let db = test_db();
        let h1 = hex64(0x11);
        let h2 = hex64(0x22);
        let owner = hex64(0xaa);
        let principal = hex64(0xbb);
        let t0 = "2026-12-27T00:00:00+00:00";
        let idle = "2026-12-27T00:30:00+00:00";
        let hard = "2026-12-28T00:00:00+00:00";

        let out1 = db
            .write(|tx| {
                insert_or_return_live(
                    tx,
                    &NewMcpContextHandle {
                        handle_hash: &h1,
                        org_id: DEFAULT_ORG,
                        owner_key: &owner,
                        principal_digest: Some(&principal),
                        now: t0,
                        idle_expires_at: idle,
                        hard_expires_at: hard,
                    },
                    MAX_HUB_HANDLES,
                )
            })
            .unwrap();
        assert!(matches!(out1, InsertHandleOutcome::Inserted(ref r) if r.handle_hash == h1));
        assert_eq!(db.read(count_rows).unwrap(), 1);

        // Second insert for same caller returns ExistingLive without inserting a second row.
        let out2 = db
            .write(|tx| {
                insert_or_return_live(
                    tx,
                    &NewMcpContextHandle {
                        handle_hash: &h2,
                        org_id: DEFAULT_ORG,
                        owner_key: &owner,
                        principal_digest: Some(&principal),
                        now: "2026-12-27T00:05:00+00:00",
                        idle_expires_at: "2026-12-27T00:35:00+00:00",
                        hard_expires_at: "2026-12-28T00:05:00+00:00",
                    },
                    MAX_HUB_HANDLES,
                )
            })
            .unwrap();
        assert!(matches!(out2, InsertHandleOutcome::ExistingLive(ref r) if r.handle_hash == h1));
        assert_eq!(db.read(count_rows).unwrap(), 1);

        // Liveness checks: live before expiry, dead at/after idle or hard expiry, dead in foreign org.
        assert!(db.read(|c| is_live(c, DEFAULT_ORG, &h1, "2026-12-27T00:10:00+00:00")).unwrap());
        assert!(!db.read(|c| is_live(c, DEFAULT_ORG, &h1, idle)).unwrap());
        assert!(!db.read(|c| is_live(c, DEFAULT_ORG, &h1, hard)).unwrap());
        assert!(!db.read(|c| is_live(c, "org-other", &h1, "2026-12-27T00:10:00+00:00")).unwrap());

        // Sliding touch extends idle_expires_at.
        let touched = db
            .write(|tx| {
                touch_if_live(tx, DEFAULT_ORG, &h1, "2026-12-27T00:15:00+00:00", "2026-12-27T00:45:00+00:00")
            })
            .unwrap();
        assert!(touched);
        assert!(db.read(|c| is_live(c, DEFAULT_ORG, &h1, "2026-12-27T00:40:00+00:00")).unwrap());

        // Revocation immediately fails is_live and allows minting a fresh handle.
        let revoked =
            db.write(|tx| revoke_by_hash(tx, DEFAULT_ORG, &h1, "2026-12-27T00:20:00+00:00")).unwrap();
        assert!(revoked);
        assert!(!db.read(|c| is_live(c, DEFAULT_ORG, &h1, "2026-12-27T00:20:00+00:00")).unwrap());

        let out3 = db
            .write(|tx| {
                insert_or_return_live(
                    tx,
                    &NewMcpContextHandle {
                        handle_hash: &h2,
                        org_id: DEFAULT_ORG,
                        owner_key: &owner,
                        principal_digest: Some(&principal),
                        now: "2026-12-27T00:21:00+00:00",
                        idle_expires_at: "2026-12-27T00:51:00+00:00",
                        hard_expires_at: "2026-12-28T00:21:00+00:00",
                    },
                    MAX_HUB_HANDLES,
                )
            })
            .unwrap();
        assert!(matches!(out3, InsertHandleOutcome::Inserted(ref r) if r.handle_hash == h2));
    }

    #[test]
    fn hub_wide_cap_evicts_lru_and_suspended_org_is_refused() {
        let db = test_db();
        let h1 = hex64(0x01);
        let h2 = hex64(0x02);
        let h3 = hex64(0x03);
        let o1 = hex64(0xa1);
        let o2 = hex64(0xa2);
        let o3 = hex64(0xa3);

        // Insert 2 handles under cap=2, touch h1 so h2 becomes LRU, then insert h3 -> h2 evicted.
        db.write(|tx| {
            insert_or_return_live(
                tx,
                &NewMcpContextHandle {
                    handle_hash: &h1,
                    org_id: DEFAULT_ORG,
                    owner_key: &o1,
                    principal_digest: None,
                    now: "2026-12-27T00:00:00+00:00",
                    idle_expires_at: "2026-12-27T01:00:00+00:00",
                    hard_expires_at: "2026-12-28T00:00:00+00:00",
                },
                2,
            )?;
            insert_or_return_live(
                tx,
                &NewMcpContextHandle {
                    handle_hash: &h2,
                    org_id: DEFAULT_ORG,
                    owner_key: &o2,
                    principal_digest: None,
                    now: "2026-12-27T00:01:00+00:00",
                    idle_expires_at: "2026-12-27T01:01:00+00:00",
                    hard_expires_at: "2026-12-28T00:01:00+00:00",
                },
                2,
            )?;
            touch_if_live(tx, DEFAULT_ORG, &h1, "2026-12-27T00:05:00+00:00", "2026-12-27T01:05:00+00:00")?;
            insert_or_return_live(
                tx,
                &NewMcpContextHandle {
                    handle_hash: &h3,
                    org_id: DEFAULT_ORG,
                    owner_key: &o3,
                    principal_digest: None,
                    now: "2026-12-27T00:06:00+00:00",
                    idle_expires_at: "2026-12-27T01:06:00+00:00",
                    hard_expires_at: "2026-12-28T00:06:00+00:00",
                },
                2,
            )?;
            Ok(())
        })
        .unwrap();

        assert_eq!(db.read(count_rows).unwrap(), 2);
        assert!(db.read(|c| is_live(c, DEFAULT_ORG, &h1, "2026-12-27T00:10:00+00:00")).unwrap());
        assert!(!db.read(|c| is_live(c, DEFAULT_ORG, &h2, "2026-12-27T00:10:00+00:00")).unwrap());
        assert!(db.read(|c| is_live(c, DEFAULT_ORG, &h3, "2026-12-27T00:10:00+00:00")).unwrap());

        // Suspended org refuses minting.
        db.write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                 VALUES ('org-susp', 'org-susp', 'Suspended', 'suspended', '[]', '2026-12-27T00:00:00+00:00')",
                [],
            )?;
            Ok(())
        })
        .unwrap();
        let err = db
            .write(|tx| {
                insert_or_return_live(
                    tx,
                    &NewMcpContextHandle {
                        handle_hash: &hex64(0x04),
                        org_id: "org-susp",
                        owner_key: &o1,
                        principal_digest: None,
                        now: "2026-12-27T00:10:00+00:00",
                        idle_expires_at: "2026-12-27T01:10:00+00:00",
                        hard_expires_at: "2026-12-28T00:10:00+00:00",
                    },
                    MAX_HUB_HANDLES,
                )
            })
            .expect_err("suspended org must be refused");
        assert_eq!(err.code(), "denied");
    }

    #[test]
    fn oauth_grant_digest_is_deterministic_hex_and_org_family_scoped() {
        let g_a = oauth_grant_digest(DEFAULT_ORG, "01fam-a");
        let g_b = oauth_grant_digest(DEFAULT_ORG, "01fam-b");
        let g_other_org = oauth_grant_digest("org-b", "01fam-a");
        assert!(is_valid_hex_sha256(&g_a));
        assert_eq!(g_a, oauth_grant_digest(DEFAULT_ORG, "01fam-a"));
        assert_ne!(g_a, g_b);
        assert_ne!(g_a, g_other_org);
        // Domain-separated from principal_digest and length-prefixed against concatenation collisions.
        assert_ne!(g_a, principal_digest(PrincipalKind::Agent, "01fam-a"));
        assert_ne!(oauth_grant_digest("ab", "c"), oauth_grant_digest("a", "bc"));
    }

    #[test]
    fn parse_handle_anchor_validates_prefix_and_lowercase_hex() {
        let valid = hex64(0xab);
        assert_eq!(parse_handle_anchor(&handle_anchor(&valid)), Some(valid.as_str()));
        assert_eq!(parse_handle_anchor(&format!("hdl:{}", valid.to_uppercase())), None);
        assert_eq!(parse_handle_anchor("mcp:0123"), None);
        assert_eq!(parse_handle_anchor("hdl:short"), None);
    }

    #[test]
    fn revoke_by_principal_is_org_and_principal_scoped() {
        let db = test_db();
        let now = "2026-12-27T00:00:00+00:00";
        let idle = "2026-12-27T00:30:00+00:00";
        let hard = "2026-12-28T00:00:00+00:00";
        let d_a = principal_digest(PrincipalKind::Agent, "ag-target");
        let d_b = principal_digest(PrincipalKind::Agent, "ag-other");
        assert!(is_valid_hex_sha256(&d_a));
        assert_ne!(d_a, d_b);
        assert_ne!(d_a, principal_digest(PrincipalKind::User, "ag-target"));

        let h_target = hex64(0x11);
        let h_other_principal = hex64(0x22);
        let h_null_principal = hex64(0x33);
        let h_other_org = hex64(0x44);

        db.write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                 VALUES ('org-b', 'org-b', 'Org B', 'active', '[]', ?1)",
                params![now],
            )?;
            for (h, org, owner, pd) in [
                (&h_target, DEFAULT_ORG, hex64(0xa1), Some(d_a.as_str())),
                (&h_other_principal, DEFAULT_ORG, hex64(0xa2), Some(d_b.as_str())),
                (&h_null_principal, DEFAULT_ORG, hex64(0xa3), None),
                (&h_other_org, "org-b", hex64(0xa4), Some(d_a.as_str())),
            ] {
                insert_or_return_live(
                    tx,
                    &NewMcpContextHandle {
                        handle_hash: h,
                        org_id: org,
                        owner_key: &owner,
                        principal_digest: pd,
                        now,
                        idle_expires_at: idle,
                        hard_expires_at: hard,
                    },
                    MAX_HUB_HANDLES,
                )?;
            }
            Ok(())
        })
        .unwrap();

        let revoked =
            db.write(|tx| revoke_by_principal(tx, DEFAULT_ORG, &d_a, "2026-12-27T00:05:00+00:00")).unwrap();
        assert_eq!(revoked, 1);
        assert!(!db.read(|c| is_live(c, DEFAULT_ORG, &h_target, "2026-12-27T00:05:00+00:00")).unwrap());
        assert!(
            db.read(|c| is_live(c, DEFAULT_ORG, &h_other_principal, "2026-12-27T00:05:00+00:00")).unwrap()
        );
        assert!(
            db.read(|c| is_live(c, DEFAULT_ORG, &h_null_principal, "2026-12-27T00:05:00+00:00")).unwrap()
        );
        assert!(db.read(|c| is_live(c, "org-b", &h_other_org, "2026-12-27T00:05:00+00:00")).unwrap());
    }
}
