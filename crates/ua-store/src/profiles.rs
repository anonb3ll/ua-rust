//! Tenant-scoped SQLite storage and append-only revision history for
//! organization-governed session profile definitions (`docs/profiles.md` §5,
//! task `#2743` Slice 2).
//!
//! All SQL over `org_profiles` and `org_profile_revisions` lives here
//! (`tests/it/sql_guard.rs`). Every query scopes strictly to `org_id = ?1` and
//! never keys on principal labels (`tests/it/label_key_guard.rs`).

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use ua_core::profiles::{Profile, ProfileDef};
use ua_core::{DEFAULT_ORG, UaError, UaResult};

use crate::evidence_bundle::canonical::{sha256_hex, to_canonical_string};
use crate::ledger::{self, EventInput};
use crate::{Procedure, SchemaPart, WriteTx};

/// Ledger channel appended on every `org_profiles` create, update, delete, or
/// rollback (`docs/profiles.md` §5, task `#2743` Slice 2).
pub const PROFILE_REVISION_CHANNEL: &str = "agent.profile.revision";

/// Maximum serialized byte size of one `org_profiles.definition_json`.
pub const MAX_DEFINITION_JSON_BYTES: usize = 16_384;

/// `profiles.v1`: tenant-scoped `org_profiles` table and append-only
/// `org_profile_revisions` audit trail.
pub const SCHEMA: SchemaPart = SchemaPart {
    name: "profiles.v1",
    sql: "
CREATE TABLE IF NOT EXISTS org_profiles (
    org_id            TEXT NOT NULL REFERENCES orgs(id),
    name              TEXT NOT NULL CHECK (length(name) BETWEEN 2 AND 48),
    version           INTEGER NOT NULL CHECK (version >= 1),
    definition_json   TEXT NOT NULL
                      CHECK (json_valid(definition_json) AND length(definition_json) <= 16384),
    definition_sha256 TEXT NOT NULL
                      CHECK (length(definition_sha256) = 64 AND definition_sha256 NOT GLOB '*[^0-9a-f]*'),
    updated_by        TEXT NOT NULL,
    updated_by_kind   TEXT NOT NULL CHECK (updated_by_kind IN ('agent','user','node','system')),
    updated_by_id     TEXT,
    updated_at        TEXT NOT NULL,
    PRIMARY KEY (org_id, name)
);
CREATE INDEX IF NOT EXISTS idx_org_profiles_org ON org_profiles (org_id, name);

CREATE TABLE IF NOT EXISTS org_profile_revisions (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id            TEXT NOT NULL REFERENCES orgs(id),
    name              TEXT NOT NULL CHECK (length(name) BETWEEN 2 AND 48),
    version           INTEGER NOT NULL CHECK (version >= 1),
    action            TEXT NOT NULL CHECK (action IN ('create','update','delete','rollback')),
    prev_sha256       TEXT CHECK (prev_sha256 IS NULL OR (length(prev_sha256) = 64 AND prev_sha256 NOT GLOB '*[^0-9a-f]*')),
    definition_json   TEXT CHECK (definition_json IS NULL OR (json_valid(definition_json) AND length(definition_json) <= 16384)),
    definition_sha256 TEXT CHECK (definition_sha256 IS NULL OR (length(definition_sha256) = 64 AND definition_sha256 NOT GLOB '*[^0-9a-f]*')),
    actor_kind        TEXT NOT NULL CHECK (actor_kind IN ('agent','user','node','system')),
    actor_id          TEXT,
    actor_label       TEXT NOT NULL,
    approval_id       INTEGER,
    created_at        TEXT NOT NULL,
    UNIQUE (org_id, name, version),
    CHECK ((action = 'delete') = (definition_json IS NULL)),
    CHECK ((action = 'delete') = (definition_sha256 IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_org_profile_revisions_org_name
    ON org_profile_revisions (org_id, name, version);

CREATE TRIGGER IF NOT EXISTS org_profile_revisions_no_update
BEFORE UPDATE ON org_profile_revisions
BEGIN
    SELECT RAISE(ABORT, 'org_profile_revisions rows are append-only and cannot be updated');
END;

CREATE TRIGGER IF NOT EXISTS org_profile_revisions_no_delete
BEFORE DELETE ON org_profile_revisions
BEGIN
    SELECT RAISE(ABORT, 'org_profile_revisions rows are append-only and cannot be deleted');
END;
",
};

/// `organization.v1.profiles`: standard org-existence, org-immutability, and
/// no-move triggers on `org_profiles` and `org_profile_revisions`.
pub const TENANT_PART: Procedure =
    crate::org::tenant_part("organization.v1.profiles", &["org_profiles", "org_profile_revisions"]);

/// One live row from `org_profiles`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgProfileRow {
    pub org_id: String,
    pub name: String,
    pub version: i64,
    pub definition_json: String,
    pub definition_sha256: String,
    pub updated_by: String,
    pub updated_by_kind: String,
    pub updated_by_id: Option<String>,
    pub updated_at: String,
}

/// One append-only row from `org_profile_revisions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgProfileRevisionRow {
    pub id: i64,
    pub org_id: String,
    pub name: String,
    pub version: i64,
    pub action: String,
    pub prev_sha256: Option<String>,
    pub definition_json: Option<String>,
    pub definition_sha256: Option<String>,
    pub actor_kind: String,
    pub actor_id: Option<String>,
    pub actor_label: String,
    pub approval_id: Option<i64>,
    pub created_at: String,
}

/// Input to [`put_org_profile`].
pub struct PutOrgProfile<'a> {
    pub org_id: &'a str,
    pub name: &'a str,
    pub def: &'a ProfileDef,
    pub expected_sha256: Option<&'a str>,
    pub actor_kind: &'a str,
    pub actor_id: Option<&'a str>,
    pub actor_label: &'a str,
    pub approval_id: i64,
}

/// Input to [`delete_org_profile`].
pub struct DeleteOrgProfile<'a> {
    pub org_id: &'a str,
    pub name: &'a str,
    pub expected_sha256: Option<&'a str>,
    pub actor_kind: &'a str,
    pub actor_id: Option<&'a str>,
    pub actor_label: &'a str,
    pub approval_id: i64,
}

/// Input to [`rollback_org_profile`].
pub struct RollbackOrgProfile<'a> {
    pub org_id: &'a str,
    pub name: &'a str,
    pub target_version: i64,
    pub expected_sha256: Option<&'a str>,
    pub actor_kind: &'a str,
    pub actor_id: Option<&'a str>,
    pub actor_label: &'a str,
    pub approval_id: i64,
}

/// Serialize a [`ProfileDef`] into deterministic canonical JSON and compute
/// its 64-char lowercase SHA-256 hex digest.
pub fn canonical_definition(def: &ProfileDef) -> UaResult<(String, String)> {
    let val = serde_json::to_value(def)
        .map_err(|e| UaError::invalid(format!("invalid profile definition: {e}")))?;
    let canon = to_canonical_string(&val)?;
    if canon.len() > MAX_DEFINITION_JSON_BYTES {
        return Err(UaError::invalid(format!(
            "profile definition JSON exceeds {MAX_DEFINITION_JSON_BYTES} bytes"
        )));
    }
    let sha = sha256_hex(canon.as_bytes());
    Ok((canon, sha))
}

/// Loaded `org_profiles` definitions for one organization, keeping unparseable
/// rows in `corrupt` so callers fail closed on those names (and any children
/// extending them) rather than falling back to wider built-ins.
#[derive(Debug, Clone, Default)]
pub struct OrgProfileDefs {
    pub defs: BTreeMap<String, ProfileDef>,
    pub corrupt: BTreeSet<String>,
}

fn table_exists(conn: &Connection, table: &str) -> UaResult<bool> {
    Ok(conn
        .query_row("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1", [table], |_| Ok(true))
        .optional()?
        .unwrap_or(false))
}

fn map_profile_row(r: &Row<'_>) -> rusqlite::Result<OrgProfileRow> {
    Ok(OrgProfileRow {
        org_id: r.get(0)?,
        name: r.get(1)?,
        version: r.get(2)?,
        definition_json: r.get(3)?,
        definition_sha256: r.get(4)?,
        updated_by: r.get(5)?,
        updated_by_kind: r.get(6)?,
        updated_by_id: r.get(7)?,
        updated_at: r.get(8)?,
    })
}

fn map_revision_row(r: &Row<'_>) -> rusqlite::Result<OrgProfileRevisionRow> {
    Ok(OrgProfileRevisionRow {
        id: r.get(0)?,
        org_id: r.get(1)?,
        name: r.get(2)?,
        version: r.get(3)?,
        action: r.get(4)?,
        prev_sha256: r.get(5)?,
        definition_json: r.get(6)?,
        definition_sha256: r.get(7)?,
        actor_kind: r.get(8)?,
        actor_id: r.get(9)?,
        actor_label: r.get(10)?,
        approval_id: r.get(11)?,
        created_at: r.get(12)?,
    })
}

/// Cache version key for `org_id`: `(max_revision_id, allowed_profiles_json)`.
/// Propagates SQLite errors (never masks a DB failure as an empty org).
pub fn org_profile_cache_version(conn: &Connection, org_id: &str) -> UaResult<(i64, String)> {
    let rev_id = if table_exists(conn, "org_profile_revisions")? {
        conn.query_row(
            "SELECT COALESCE(MAX(id), 0) FROM org_profile_revisions WHERE org_id = ?1",
            [org_id],
            |r| r.get::<_, i64>(0),
        )?
    } else {
        0
    };
    let allowed = if table_exists(conn, "orgs")? {
        conn.query_row("SELECT allowed_profiles FROM orgs WHERE id = ?1", [org_id], |r| r.get::<_, String>(0))
            .optional()?
            .unwrap_or_default()
    } else {
        String::new()
    };
    Ok((rev_id, allowed))
}

/// List all live `org_profiles` rows for `org_id`, ordered by name.
pub fn list_org_profiles(conn: &Connection, org_id: &str) -> UaResult<Vec<OrgProfileRow>> {
    if !table_exists(conn, "org_profiles")? {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT org_id, name, version, definition_json, definition_sha256, \
                updated_by, updated_by_kind, updated_by_id, updated_at \
         FROM org_profiles WHERE org_id = ?1 ORDER BY name ASC",
    )?;
    let rows = stmt.query_map([org_id], map_profile_row)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(UaError::from)
}

/// Load all live `org_profiles` definitions for `org_id`.
///
/// Any row whose `definition_json` fails to deserialize is recorded in
/// [`OrgProfileDefs::corrupt`] (never silently skipped), so catalog resolution
/// fails closed on that profile name and anything extending it instead of
/// falling back to a wider built-in or `config.toml` definition.
pub fn load_org_defs(conn: &Connection, org_id: &str) -> UaResult<OrgProfileDefs> {
    let rows = list_org_profiles(conn, org_id)?;
    let mut out = OrgProfileDefs::default();
    for row in rows {
        match serde_json::from_str::<ProfileDef>(&row.definition_json) {
            Ok(def) => {
                out.defs.insert(row.name, def);
            }
            Err(err) => {
                tracing::warn!(
                    org_id = org_id,
                    profile = %row.name,
                    error = %err,
                    "corrupt org_profiles row; failing closed on profile"
                );
                out.corrupt.insert(row.name);
            }
        }
    }
    Ok(out)
}

/// Read one live `org_profiles` row in `org_id`.
pub fn get_org_profile(conn: &Connection, org_id: &str, name: &str) -> UaResult<Option<OrgProfileRow>> {
    if !table_exists(conn, "org_profiles")? {
        return Ok(None);
    }
    Ok(conn
        .query_row(
            "SELECT org_id, name, version, definition_json, definition_sha256, \
                    updated_by, updated_by_kind, updated_by_id, updated_at \
             FROM org_profiles WHERE org_id = ?1 AND name = ?2",
            params![org_id, name],
            map_profile_row,
        )
        .optional()?)
}

/// List append-only revisions for `(org_id, name)`, newest version first.
pub fn list_revisions(
    conn: &Connection,
    org_id: &str,
    name: &str,
    limit: usize,
) -> UaResult<Vec<OrgProfileRevisionRow>> {
    if !table_exists(conn, "org_profile_revisions")? {
        return Ok(Vec::new());
    }
    let lim = limit.clamp(1, 200) as i64;
    let mut stmt = conn.prepare(
        "SELECT id, org_id, name, version, action, prev_sha256, definition_json, \
                definition_sha256, actor_kind, actor_id, actor_label, approval_id, created_at \
         FROM org_profile_revisions \
         WHERE org_id = ?1 AND name = ?2 \
         ORDER BY version DESC LIMIT ?3",
    )?;
    let rows = stmt.query_map(params![org_id, name, lim], map_revision_row)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(UaError::from)
}

/// Read a specific revision `(org_id, name, version)`.
pub fn get_revision(
    conn: &Connection,
    org_id: &str,
    name: &str,
    version: i64,
) -> UaResult<Option<OrgProfileRevisionRow>> {
    if !table_exists(conn, "org_profile_revisions")? {
        return Ok(None);
    }
    Ok(conn
        .query_row(
            "SELECT id, org_id, name, version, action, prev_sha256, definition_json, \
                    definition_sha256, actor_kind, actor_id, actor_label, approval_id, created_at \
             FROM org_profile_revisions \
             WHERE org_id = ?1 AND name = ?2 AND version = ?3",
            params![org_id, name, version],
            map_revision_row,
        )
        .optional()?)
}

fn next_version(tx: &WriteTx<'_>, org_id: &str, name: &str) -> UaResult<i64> {
    let max_ver: i64 = tx.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM org_profile_revisions WHERE org_id = ?1 AND name = ?2",
        params![org_id, name],
        |r| r.get(0),
    )?;
    Ok(max_ver + 1)
}

fn check_expected_sha(current: Option<&str>, expected: Option<&str>, name: &str) -> UaResult<()> {
    let Some(exp) = expected else { return Ok(()) };
    let exp_norm = exp.trim().to_ascii_lowercase();
    match current {
        Some(cur) if cur.eq_ignore_ascii_case(&exp_norm) => Ok(()),
        Some(cur) => Err(UaError::conflict_code(
            "profile_revision_conflict",
            format!("profile {name:?} has current sha256 {cur}, not expected {exp_norm}"),
        )),
        None => Err(UaError::conflict_code(
            "profile_revision_conflict",
            format!("profile {name:?} does not exist, cannot match expected_sha256 {exp_norm}"),
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn append_revision_event(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    name: &str,
    version: i64,
    action: &str,
    prev_sha256: Option<&str>,
    definition_sha256: Option<&str>,
    approval_id: i64,
    originator: &str,
) -> UaResult<()> {
    // Do NOT include `"actor"` here: `ledger::append` stamps the scoped
    // verified `actor` pair automatically (`actor_key_guard`).
    let mut payload = serde_json::Map::new();
    payload.insert("org_id".into(), json!(org_id));
    payload.insert("profile".into(), json!(name));
    payload.insert("version".into(), json!(version));
    payload.insert("action".into(), json!(action));
    if let Some(prev) = prev_sha256 {
        payload.insert("prev_sha256".into(), json!(prev));
    }
    if let Some(sha) = definition_sha256 {
        payload.insert("definition_sha256".into(), json!(sha));
    }
    payload.insert("approval_id".into(), json!(approval_id));
    ledger::append(
        tx,
        EventInput::new(org_id, PROFILE_REVISION_CHANNEL, Value::Object(payload)).by(originator),
    )?;
    Ok(())
}

/// Create or update an organization-scoped profile definition atomically with
/// its append-only revision row and `agent.profile.revision` ledger event.
pub fn put_org_profile(
    tx: &mut WriteTx<'_>,
    input: PutOrgProfile<'_>,
) -> UaResult<(OrgProfileRow, OrgProfileRevisionRow)> {
    let existing = get_org_profile(tx, input.org_id, input.name)?;
    let prev_sha = existing.as_ref().map(|r| r.definition_sha256.as_str());
    check_expected_sha(prev_sha, input.expected_sha256, input.name)?;

    let (canon_json, sha) = canonical_definition(input.def)?;
    let version = next_version(tx, input.org_id, input.name)?;
    let action = if existing.is_some() { "update" } else { "create" };
    let now = ua_core::time::now();

    tx.execute(
        "INSERT INTO org_profiles \
             (org_id, name, version, definition_json, definition_sha256, \
              updated_by, updated_by_kind, updated_by_id, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
         ON CONFLICT(org_id, name) DO UPDATE SET \
             version = excluded.version, \
             definition_json = excluded.definition_json, \
             definition_sha256 = excluded.definition_sha256, \
             updated_by = excluded.updated_by, \
             updated_by_kind = excluded.updated_by_kind, \
             updated_by_id = excluded.updated_by_id, \
             updated_at = excluded.updated_at",
        params![
            input.org_id,
            input.name,
            version,
            canon_json,
            sha,
            input.actor_label,
            input.actor_kind,
            input.actor_id,
            now
        ],
    )?;

    tx.execute(
        "INSERT INTO org_profile_revisions \
             (org_id, name, version, action, prev_sha256, definition_json, definition_sha256, \
              actor_kind, actor_id, actor_label, approval_id, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            input.org_id,
            input.name,
            version,
            action,
            prev_sha,
            canon_json,
            sha,
            input.actor_kind,
            input.actor_id,
            input.actor_label,
            input.approval_id,
            now
        ],
    )?;
    let rev_id = tx.last_insert_rowid();

    append_revision_event(
        tx,
        input.org_id,
        input.name,
        version,
        action,
        prev_sha,
        Some(&sha),
        input.approval_id,
        input.actor_label,
    )?;

    let row = OrgProfileRow {
        org_id: input.org_id.to_string(),
        name: input.name.to_string(),
        version,
        definition_json: canon_json.clone(),
        definition_sha256: sha.clone(),
        updated_by: input.actor_label.to_string(),
        updated_by_kind: input.actor_kind.to_string(),
        updated_by_id: input.actor_id.map(str::to_string),
        updated_at: now.clone(),
    };
    let rev = OrgProfileRevisionRow {
        id: rev_id,
        org_id: input.org_id.to_string(),
        name: input.name.to_string(),
        version,
        action: action.to_string(),
        prev_sha256: prev_sha.map(str::to_string),
        definition_json: Some(canon_json),
        definition_sha256: Some(sha),
        actor_kind: input.actor_kind.to_string(),
        actor_id: input.actor_id.map(str::to_string),
        actor_label: input.actor_label.to_string(),
        approval_id: Some(input.approval_id),
        created_at: now,
    };
    Ok((row, rev))
}

/// Delete an organization-scoped profile definition (leaving an append-only
/// `delete` tombstone revision and `agent.profile.revision` ledger event).
pub fn delete_org_profile(
    tx: &mut WriteTx<'_>,
    input: DeleteOrgProfile<'_>,
) -> UaResult<OrgProfileRevisionRow> {
    let Some(existing) = get_org_profile(tx, input.org_id, input.name)? else {
        return Err(UaError::not_found(format!(
            "profile {:?} is not defined in organization {:?}",
            input.name, input.org_id
        )));
    };
    check_expected_sha(Some(&existing.definition_sha256), input.expected_sha256, input.name)?;

    let version = next_version(tx, input.org_id, input.name)?;
    let now = ua_core::time::now();

    tx.execute(
        "DELETE FROM org_profiles WHERE org_id = ?1 AND name = ?2",
        params![input.org_id, input.name],
    )?;
    tx.execute(
        "INSERT INTO org_profile_revisions \
             (org_id, name, version, action, prev_sha256, definition_json, definition_sha256, \
              actor_kind, actor_id, actor_label, approval_id, created_at) \
         VALUES (?1, ?2, ?3, 'delete', ?4, NULL, NULL, ?5, ?6, ?7, ?8, ?9)",
        params![
            input.org_id,
            input.name,
            version,
            existing.definition_sha256,
            input.actor_kind,
            input.actor_id,
            input.actor_label,
            input.approval_id,
            now
        ],
    )?;
    let rev_id = tx.last_insert_rowid();

    append_revision_event(
        tx,
        input.org_id,
        input.name,
        version,
        "delete",
        Some(&existing.definition_sha256),
        None,
        input.approval_id,
        input.actor_label,
    )?;

    Ok(OrgProfileRevisionRow {
        id: rev_id,
        org_id: input.org_id.to_string(),
        name: input.name.to_string(),
        version,
        action: "delete".to_string(),
        prev_sha256: Some(existing.definition_sha256),
        definition_json: None,
        definition_sha256: None,
        actor_kind: input.actor_kind.to_string(),
        actor_id: input.actor_id.map(str::to_string),
        actor_label: input.actor_label.to_string(),
        approval_id: Some(input.approval_id),
        created_at: now,
    })
}

/// Roll back an organization-scoped profile definition to a prior non-delete
/// revision `target_version`, recording a new monotonic `'rollback'` revision
/// and `agent.profile.revision` ledger event.
pub fn rollback_org_profile(
    tx: &mut WriteTx<'_>,
    input: RollbackOrgProfile<'_>,
) -> UaResult<(OrgProfileRow, OrgProfileRevisionRow)> {
    let Some(target) = get_revision(tx, input.org_id, input.name, input.target_version)? else {
        return Err(UaError::not_found(format!(
            "profile {:?} has no revision {} in organization {:?}",
            input.name, input.target_version, input.org_id
        )));
    };
    let (Some(canon_json), Some(sha)) = (target.definition_json, target.definition_sha256) else {
        return Err(UaError::invalid(format!(
            "revision {} of profile {:?} is a delete tombstone; use profile_definition_delete to delete a profile",
            input.target_version, input.name
        )));
    };
    let existing = get_org_profile(tx, input.org_id, input.name)?;
    let prev_sha = existing.as_ref().map(|r| r.definition_sha256.as_str());
    check_expected_sha(prev_sha, input.expected_sha256, input.name)?;

    let version = next_version(tx, input.org_id, input.name)?;
    let now = ua_core::time::now();

    tx.execute(
        "INSERT INTO org_profiles \
             (org_id, name, version, definition_json, definition_sha256, \
              updated_by, updated_by_kind, updated_by_id, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
         ON CONFLICT(org_id, name) DO UPDATE SET \
             version = excluded.version, \
             definition_json = excluded.definition_json, \
             definition_sha256 = excluded.definition_sha256, \
             updated_by = excluded.updated_by, \
             updated_by_kind = excluded.updated_by_kind, \
             updated_by_id = excluded.updated_by_id, \
             updated_at = excluded.updated_at",
        params![
            input.org_id,
            input.name,
            version,
            canon_json,
            sha,
            input.actor_label,
            input.actor_kind,
            input.actor_id,
            now
        ],
    )?;
    tx.execute(
        "INSERT INTO org_profile_revisions \
             (org_id, name, version, action, prev_sha256, definition_json, definition_sha256, \
              actor_kind, actor_id, actor_label, approval_id, created_at) \
         VALUES (?1, ?2, ?3, 'rollback', ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            input.org_id,
            input.name,
            version,
            prev_sha,
            canon_json,
            sha,
            input.actor_kind,
            input.actor_id,
            input.actor_label,
            input.approval_id,
            now
        ],
    )?;
    let rev_id = tx.last_insert_rowid();

    append_revision_event(
        tx,
        input.org_id,
        input.name,
        version,
        "rollback",
        prev_sha,
        Some(&sha),
        input.approval_id,
        input.actor_label,
    )?;

    let row = OrgProfileRow {
        org_id: input.org_id.to_string(),
        name: input.name.to_string(),
        version,
        definition_json: canon_json.clone(),
        definition_sha256: sha.clone(),
        updated_by: input.actor_label.to_string(),
        updated_by_kind: input.actor_kind.to_string(),
        updated_by_id: input.actor_id.map(str::to_string),
        updated_at: now.clone(),
    };
    let rev = OrgProfileRevisionRow {
        id: rev_id,
        org_id: input.org_id.to_string(),
        name: input.name.to_string(),
        version,
        action: "rollback".to_string(),
        prev_sha256: prev_sha.map(str::to_string),
        definition_json: Some(canon_json),
        definition_sha256: Some(sha),
        actor_kind: input.actor_kind.to_string(),
        actor_id: input.actor_id.map(str::to_string),
        actor_label: input.actor_label.to_string(),
        approval_id: Some(input.approval_id),
        created_at: now,
    };
    Ok((row, rev))
}

fn matches_profile_name(stored: &str, target: &str) -> bool {
    let trimmed = stored.trim();
    if trimmed.eq_ignore_ascii_case(target) {
        return true;
    }
    if let (Ok(a), Ok(b)) = (Profile::parse_id(trimmed), Profile::parse_id(target)) {
        return a == b;
    }
    false
}

/// Find every live reference to profile `name` inside `org_id` across all
/// consumer tables (`orgs.allowed_profiles` when `include_allowed_profiles`,
/// `offices.profiles`, `org_seats.profile`, `org_memberships.profile`,
/// `session_profiles.profile`, `skill_assignments`, `mcp_servers.read_profiles`
/// in `default`, and sibling `org_profiles` `extends` references).
pub fn find_profile_references(
    conn: &Connection,
    org_id: &str,
    name: &str,
    include_allowed_profiles: bool,
) -> UaResult<Vec<String>> {
    let mut refs = Vec::new();

    if include_allowed_profiles && table_exists(conn, "orgs")? {
        let raw: Option<String> = conn
            .query_row("SELECT allowed_profiles FROM orgs WHERE id = ?1", [org_id], |r| r.get(0))
            .optional()?;
        if let Some(raw) = raw
            && let Ok(list) = serde_json::from_str::<Vec<String>>(&raw)
            && list.iter().any(|p| matches_profile_name(p, name))
        {
            refs.push(format!("orgs.allowed_profiles({org_id})"));
        }
    }

    if table_exists(conn, "offices")? {
        let mut stmt = conn.prepare("SELECT slug, profiles FROM offices WHERE org_id = ?1")?;
        let rows = stmt.query_map([org_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (slug, raw) = row?;
            if let Ok(list) = serde_json::from_str::<Vec<String>>(&raw)
                && list.iter().any(|p| matches_profile_name(p, name))
            {
                refs.push(format!("offices({slug})"));
            }
        }
    }

    if table_exists(conn, "org_seats")? {
        let mut stmt = conn.prepare("SELECT label, profile FROM org_seats WHERE org_id = ?1")?;
        let rows = stmt.query_map([org_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (label, profile) = row?;
            if matches_profile_name(&profile, name) {
                refs.push(format!("org_seats({label})"));
            }
        }
    }

    if table_exists(conn, "org_memberships")? {
        let mut stmt = conn.prepare(
            "SELECT user_id, profile FROM org_memberships WHERE org_id = ?1 AND profile IS NOT NULL",
        )?;
        let rows = stmt.query_map([org_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (uid, profile) = row?;
            if matches_profile_name(&profile, name) {
                refs.push(format!("org_memberships({uid})"));
            }
        }
    }

    if table_exists(conn, "session_profiles")? {
        let mut stmt = conn.prepare("SELECT identity, profile FROM session_profiles WHERE org_id = ?1")?;
        let rows = stmt.query_map([org_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (identity, profile) = row?;
            if matches_profile_name(&profile, name) {
                refs.push(format!("session_profiles({identity})"));
            }
        }
    }

    if table_exists(conn, "skill_assignments")? {
        // Filter `target` in Rust (never in SQL WHERE) to preserve `label_key_guard`.
        let mut stmt = conn.prepare(
            "SELECT skill_name, target FROM skill_assignments WHERE org_id = ?1 AND target_type = 'profile'",
        )?;
        let rows = stmt.query_map([org_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (skill, target) = row?;
            if matches_profile_name(&target, name) {
                refs.push(format!("skill_assignments({skill})"));
            }
        }
    }

    if org_id == DEFAULT_ORG && table_exists(conn, "mcp_servers")? {
        let mut stmt = conn.prepare("SELECT name, spec_json FROM mcp_servers")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (server_name, raw) = row?;
            if let Ok(v) = serde_json::from_str::<Value>(&raw)
                && let Some(arr) = v.get("read_profiles").and_then(Value::as_array)
                && arr.iter().filter_map(Value::as_str).any(|p| matches_profile_name(p, name))
            {
                refs.push(format!("mcp_servers({server_name})"));
            }
        }
    }

    if table_exists(conn, "org_profiles")? {
        let mut stmt =
            conn.prepare("SELECT name, definition_json FROM org_profiles WHERE org_id = ?1 AND name != ?2")?;
        let rows =
            stmt.query_map(params![org_id, name], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (sibling, raw) = row?;
            if let Ok(def) = serde_json::from_str::<ProfileDef>(&raw)
                && def.extends.as_deref().is_some_and(|e| matches_profile_name(e, name))
            {
                refs.push(format!("org_profiles.extends({sibling})"));
            }
        }
    }

    refs.sort();
    refs.dedup();
    Ok(refs)
}
