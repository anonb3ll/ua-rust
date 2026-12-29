//! `skill_registry`: the skills registry kernel of the Python hub.
//!
//! A skill version is immutable: `(name, version)` with the SHA-256 of its
//! content, never updated or deleted (triggers refuse both). Publishing the
//! same content again returns the existing version. A skill is assigned to an
//! agent label or a profile, always pinned to the version that was approved;
//! an agent assignment wins over a profile assignment of the same skill. The
//! harness config bundle served to a node carries the skills resolved for the
//! node's agent (see [`super::harness_config`]).
//!
//! Actions (`action` + `params`, as in the Python hub):
//! - `publish` {name, path}: review one skill (`SKILL.md`, or a skill
//!   directory with `SKILL.md` and supporting files such as `scripts/`,
//!   `templates/`, `references/`) in the workspace, copy every file into the
//!   hub's staging table and ask for a human approval that shows `SKILL.md` in
//!   full plus the canonical package manifest and the text of every supporting
//!   text file; `publish` {staging_id}: after approval, version that staged
//!   copy (the workspace is never read again);
//! - `list` {name?}, `get` {name, version?};
//! - `assign` {skill_name, target, target_type?, version?}, `unassign`;
//! - `resolve` {agent_label, profile?}: what an agent is assigned (the
//!   caller's own, or any agent's for an operator);
//! - `drift` {surface_dir, agent_label?, profile?}: a read-only comparison of
//!   a skills directory in the workspace with the registry.
//!
//! A skill's text lands in the harness of every node it reaches, so it is a
//! prompt-injection path: publish, assign and unassign are operator actions
//! (a human or a lifecycle operator), and each needs a one-time human
//! approval bound to the content (publish: the staged `SKILL.md`, package
//! manifest, supporting text files and review findings; assign: target, pinned
//! version and hash; unassign: the target). `skill_review` refuses
//! permission-bearing front matter and hidden text; supporting text files are
//! screened for hidden Unicode and credential material, executable bits are
//! never honoured, and nothing executes at publish or install time.
//! Paths are resolved inside the workspace without following symlinks (on
//! Unix, workspace reads open each segment with `openat` + `O_NOFOLLOW` from
//! the workspace root fd), and outputs never carry the hub's filesystem paths.
//! Events: `skill.published`, `skill.assigned` and `skill.unassigned`, in the
//! same transaction.
//!
//! Organizations: every version, assignment and staged publish belongs to
//! one organization (`org_id`, `skill_registry.v2.tenant_keys` and
//! `organization.v1.tools.skills`). Every read and write is scoped to the
//! caller's organization: another organization's skill, version, assignment
//! or staging id answers exactly as a missing one, two organizations may
//! publish and assign the same name and version independently, and the
//! skills a node is served are its caller's organization's. A write by a
//! caller whose organization `orgs` does not hold is refused before anything
//! is read or written.
//!
//! Multi-file skill packages reuse the Python hub's canonical `package_manifest`
//! (schema version 1) and base64 `package_payload` format; every member's hash
//! and size are verified on read (`get`, `resolve`, and harness config bundles)
//! and on catalog `install`, and imported Python-hub packages continue to
//! verify. Permanent per-org version yanks (`yank` -> `skill_version_yanks` +
//! `skill.yanked`) immediately block `assign`, `install`, `get`, `resolve`,
//! `node_config`, and re-importing/re-publishing the yanked `content_hash`.
//! See `docs/skills.md` and `docs/skill-sources.md`.

use std::collections::{BTreeMap, BTreeSet};
#[cfg(not(unix))]
use std::fs::OpenOptions;
#[cfg(not(unix))]
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use icu_normalizer::ComposingNormalizer;
use rusqlite::{Connection, OptionalExtension, Row, params};
use schemars::JsonSchema;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use ua_core::{Profile, UaError, UaResult};
use ua_store::{EventInput, Procedure, SchemaPart, ledger};

use super::agents::verified;
use super::audit::rules::{check_private_key, check_secrets};
use super::harness_config::render::{content_hash, py_dumps};
use super::skills::hidden_chars;
use crate::approvals::{self, GateOutcome};
use crate::families::plans::ledger_text;
use crate::hub::Hub;
use crate::registry::{Registry, ToolCtx, blocking, tool};
use ua_org::authz::{Authority, Authz};

/// The approval tool name `publish` and `assign` park under.
pub const GATE: &str = "skill_registry";

pub const SCHEMA: SchemaPart = SchemaPart {
    name: "skill_registry.v1",
    sql: "
CREATE TABLE IF NOT EXISTS skill_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    version INTEGER NOT NULL,
    content_hash TEXT NOT NULL,
    source TEXT NOT NULL,
    content TEXT NOT NULL,
    published_by TEXT,
    published_at TEXT NOT NULL,
    package_manifest TEXT,
    package_payload TEXT,
    UNIQUE(name, version)
);
CREATE INDEX IF NOT EXISTS idx_skill_versions_name ON skill_versions(name);
CREATE INDEX IF NOT EXISTS idx_skill_versions_name_hash ON skill_versions(name, content_hash);
CREATE TABLE IF NOT EXISTS skill_assignments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    skill_name TEXT NOT NULL,
    target_type TEXT NOT NULL CHECK(target_type IN ('agent','profile')),
    target TEXT NOT NULL,
    pinned_version INTEGER,
    assigned_by TEXT,
    assigned_at TEXT NOT NULL,
    UNIQUE(skill_name, target_type, target)
);
CREATE INDEX IF NOT EXISTS idx_skill_assignments_target ON skill_assignments(target_type, target);
-- A publish request's own copy of the SKILL.md: approved and published
-- from here, never re-read from the workspace.
CREATE TABLE IF NOT EXISTS skill_publish_staging (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    content TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    source TEXT NOT NULL,
    findings_json TEXT NOT NULL DEFAULT '[]',
    requested_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    published_version INTEGER
);
CREATE TRIGGER IF NOT EXISTS skill_versions_immutable_update BEFORE UPDATE ON skill_versions
BEGIN SELECT RAISE(ABORT, 'skill versions and provenance are immutable'); END;
CREATE TRIGGER IF NOT EXISTS skill_versions_immutable_delete BEFORE DELETE ON skill_versions
BEGIN SELECT RAISE(ABORT, 'skill versions and provenance are immutable'); END;
",
};

/// `skill_registry.v3.packages`: add `package_manifest` and `package_payload`
/// columns to `skill_publish_staging` so multi-file packages are copied into
/// the hub at staging time and never re-read from the workspace.
pub const PACKAGES_SCHEMA: SchemaPart = SchemaPart {
    name: "skill_registry.v3.packages",
    sql: "
ALTER TABLE skill_publish_staging ADD COLUMN package_manifest TEXT;
ALTER TABLE skill_publish_staging ADD COLUMN package_payload TEXT;
",
};

/// `skill_registry.v4.source_id`: bind staged Git imports to the originating
/// `skill_sources.id` so source revocation reaches already-staged and in-flight
/// imports at both stage commit and publish time.
pub const SOURCE_ID_SCHEMA: SchemaPart = SchemaPart {
    name: "skill_registry.v4.source_id",
    sql: "
ALTER TABLE skill_publish_staging ADD COLUMN source_id TEXT;
",
};

/// `skill_registry.v5.yanks`: permanent per-organization skill version yanks
/// (`docs/skill-sources.md` §6). Born tenant-scoped (`org_id TEXT NOT NULL`);
/// generated `*_org_exists` and `*_org_immutable` triggers come from
/// [`YANKS_TENANT_PART`].
pub const YANKS_SCHEMA: SchemaPart = SchemaPart {
    name: "skill_registry.v5.yanks",
    sql: "
CREATE TABLE IF NOT EXISTS skill_version_yanks (
    org_id TEXT NOT NULL DEFAULT 'default',
    name TEXT NOT NULL,
    version INTEGER NOT NULL,
    content_hash TEXT NOT NULL,
    reason TEXT,
    yanked_by TEXT NOT NULL,
    yanked_at TEXT NOT NULL,
    PRIMARY KEY (org_id, name, version)
);
CREATE INDEX IF NOT EXISTS idx_skill_version_yanks_org_hash
    ON skill_version_yanks(org_id, content_hash);
CREATE TRIGGER IF NOT EXISTS skill_version_yanks_immutable_update
BEFORE UPDATE ON skill_version_yanks
BEGIN
    SELECT RAISE(ABORT, 'skill version yanks are permanent and cannot be modified');
END;
CREATE TRIGGER IF NOT EXISTS skill_version_yanks_immutable_delete
BEFORE DELETE ON skill_version_yanks
BEGIN
    SELECT RAISE(ABORT, 'skill version yanks are permanent and cannot be deleted');
END;
",
};

/// `organization.v1.tools.skill_yanks`: installs `skill_version_yanks_org_exists`
/// and `skill_version_yanks_org_immutable` after `skill_registry.v5.yanks` and
/// `organization.v1.store`.
pub const YANKS_TENANT_PART: Procedure =
    ua_store::org::tenant_part("organization.v1.tools.skill_yanks", &["skill_version_yanks"]);

/// `skill_registry.v2.tenant_keys`: rebuild `skill_versions` around
/// `UNIQUE(org_id, name, version)` and `skill_assignments` around
/// `UNIQUE(org_id, skill_name, target_type, target)`, each with
/// `org_id TEXT NOT NULL DEFAULT 'default'`. Both keep their AUTOINCREMENT ids
/// (and the sequence), their indexes and triggers (the `skill_versions`
/// immutability triggers included), and gain an index led by `org_id`.
/// `skill_publish_staging` is keyed by a hub-global random id, so it needs no
/// rebuild: `organization.v1.tools.skills` adds its `org_id`.
///
/// Runs standalone outside the shared migration transaction so
/// `PRAGMA foreign_keys = OFF` takes effect before the rebuild transaction and
/// `PRAGMA foreign_keys = ON` is restored afterwards (`docs/organization.md`,
/// "Global keys and table rebuilds"). Safe to re-run after a crash before
/// recording: an existing `org_id` is kept (`COALESCE(org_id, 'default')`).
pub const TENANT_KEYS: Procedure = Procedure {
    name: "skill_registry.v2.tenant_keys",
    version: 1,
    standalone: true,
    run: rebuild_tenant_keys,
    args: &["skill_versions", "skill_assignments"],
};

/// `organization.v1.tools.skills`: installs the `*_org_exists` and
/// `*_org_immutable` triggers of the three skill tables (and `org_id` on
/// `skill_publish_staging`) after `skill_registry.v2.tenant_keys` and
/// `organization.v1.store`.
pub const TENANT_PART: Procedure = ua_store::org::tenant_part(
    "organization.v1.tools.skills",
    &["skill_versions", "skill_assignments", "skill_publish_staging"],
);

/// One table the rebuild re-creates.
struct Rebuild {
    table: &'static str,
    /// The new table's body (after `CREATE TABLE <table>_new`).
    body: &'static str,
    /// Every column but `org_id`, copied by name.
    cols: &'static str,
    /// The index led by `org_id`.
    org_index: &'static str,
}

const REBUILDS: [Rebuild; 2] = [
    Rebuild {
        table: "skill_versions",
        body: "(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL DEFAULT 'default',
    name TEXT NOT NULL,
    version INTEGER NOT NULL,
    content_hash TEXT NOT NULL,
    source TEXT NOT NULL,
    content TEXT NOT NULL,
    published_by TEXT,
    published_at TEXT NOT NULL,
    package_manifest TEXT,
    package_payload TEXT,
    UNIQUE(org_id, name, version)
)",
        cols: "id, name, version, content_hash, source, content, published_by, published_at, \
               package_manifest, package_payload",
        org_index: "CREATE INDEX IF NOT EXISTS idx_skill_versions_org_name ON skill_versions(org_id, name);",
    },
    Rebuild {
        table: "skill_assignments",
        body: "(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL DEFAULT 'default',
    skill_name TEXT NOT NULL,
    target_type TEXT NOT NULL CHECK(target_type IN ('agent','profile')),
    target TEXT NOT NULL,
    pinned_version INTEGER,
    assigned_by TEXT,
    assigned_at TEXT NOT NULL,
    UNIQUE(org_id, skill_name, target_type, target)
)",
        cols: "id, skill_name, target_type, target, pinned_version, assigned_by, assigned_at",
        org_index: "CREATE INDEX IF NOT EXISTS idx_skill_assignments_org_target \
                    ON skill_assignments(org_id, target_type, target);",
    },
];

fn rebuild_tenant_keys(conn: &Connection, _args: &'static [&'static str]) -> anyhow::Result<String> {
    anyhow::ensure!(conn.is_autocommit(), "skill_registry.v2.tenant_keys must run outside a transaction");
    let mut log = Vec::new();
    conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
    log.push("PRAGMA foreign_keys = OFF;".to_string());

    let res = (|| -> anyhow::Result<()> {
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        log.push("BEGIN IMMEDIATE;".to_string());
        rebuild_body(conn, &mut log)?;
        conn.execute_batch("COMMIT;")?;
        log.push("COMMIT;".to_string());
        Ok(())
    })();

    if res.is_err() && !conn.is_autocommit() {
        let _ = conn.execute_batch("ROLLBACK;");
    }
    let fk_res = conn.execute_batch("PRAGMA foreign_keys = ON;");
    res?;
    fk_res?;
    log.push("PRAGMA foreign_keys = ON;".to_string());
    Ok(log.join("\n"))
}

fn names(conn: &Connection, sql: &str, table: Option<&str>) -> anyhow::Result<BTreeSet<String>> {
    let mut stmt = conn.prepare(sql)?;
    let rows = match table {
        Some(t) => stmt.query_map([t], |r| r.get(0))?.collect::<Result<_, _>>()?,
        None => stmt.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?,
    };
    Ok(rows)
}

fn named_sql(conn: &Connection, kind: &str, table: &str) -> anyhow::Result<Vec<(String, String)>> {
    Ok(conn
        .prepare(
            "SELECT name, sql FROM sqlite_master \
             WHERE type = ?1 AND tbl_name = ?2 AND sql IS NOT NULL ORDER BY name",
        )?
        .query_map([kind, table], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?)
}

fn step(conn: &Connection, log: &mut Vec<String>, stmt: &str) -> anyhow::Result<()> {
    let stmt = format!("{};", stmt.trim().trim_end_matches(';'));
    conn.execute_batch(&stmt)?;
    log.push(stmt);
    Ok(())
}

fn rebuild_body(conn: &Connection, log: &mut Vec<String>) -> anyhow::Result<()> {
    const ALL_TRIGGERS: &str = "SELECT name FROM sqlite_master WHERE type = 'trigger' ORDER BY name";
    const ALL_VIEWS: &str = "SELECT name FROM sqlite_master WHERE type = 'view' ORDER BY name";
    let triggers_before = names(conn, ALL_TRIGGERS, None)?;
    // Views are dropped before the tables are swapped (SQLite's
    // `ALTER TABLE ... RENAME` validates every view and fails on one that
    // names a dropped table) and re-created, in their original order, after.
    let views: Vec<(String, String)> = conn
        .prepare(
            "SELECT name, sql FROM sqlite_master WHERE type = 'view' AND sql IS NOT NULL ORDER BY rowid",
        )?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let views_before = names(conn, ALL_VIEWS, None)?;
    for (name, _) in &views {
        step(conn, log, &format!("DROP VIEW \"{}\"", name.replace('"', "\"\"")))?;
    }

    for rb in &REBUILDS {
        let t = rb.table;
        let exists: bool = conn
            .query_row("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1", [t], |_| Ok(true))
            .optional()?
            .unwrap_or(false);
        anyhow::ensure!(exists, "{t} does not exist; apply skill_registry.v1 first");
        let indexes = named_sql(conn, "index", t)?;
        let triggers = named_sql(conn, "trigger", t)?;
        let seq: Option<i64> = conn
            .query_row("SELECT seq FROM sqlite_sequence WHERE name = ?1", [t], |r| r.get(0))
            .optional()?;
        let has_org_id: bool = conn
            .query_row("SELECT 1 FROM pragma_table_info(?1) WHERE name = 'org_id'", [t], |_| Ok(true))
            .optional()?
            .unwrap_or(false);
        let org_expr = if has_org_id { "COALESCE(org_id, 'default')" } else { "'default'" };

        step(conn, log, &format!("CREATE TABLE {t}_new {}", rb.body))?;
        step(
            conn,
            log,
            &format!(
                "INSERT INTO {t}_new (org_id, {cols}) SELECT {org_expr}, {cols} FROM {t}",
                cols = rb.cols
            ),
        )?;
        step(conn, log, &format!("DROP TABLE {t}"))?;
        step(conn, log, &format!("ALTER TABLE {t}_new RENAME TO {t}"))?;
        // Keep the AUTOINCREMENT high-water mark, so an id freed by a delete
        // is never handed out again.
        if let Some(seq) = seq {
            step(conn, log, &format!("DELETE FROM sqlite_sequence WHERE name IN ('{t}', '{t}_new')"))?;
            step(
                conn,
                log,
                &format!(
                    "INSERT INTO sqlite_sequence (name, seq) \
                     SELECT '{t}', MAX({seq}, COALESCE((SELECT MAX(id) FROM {t}), 0))"
                ),
            )?;
        }
        for (_, sql) in &indexes {
            step(conn, log, sql)?;
        }
        step(conn, log, rb.org_index)?;
        for (_, sql) in &triggers {
            step(conn, log, sql)?;
        }
        let after = names(
            conn,
            "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = ?1 AND sql IS NOT NULL",
            Some(t),
        )?;
        for (name, _) in &indexes {
            anyhow::ensure!(after.contains(name), "index {name} missing after the {t} rebuild");
        }
    }

    for (_, sql) in &views {
        step(conn, log, sql)?;
    }

    for rb in &REBUILDS {
        let t = rb.table;
        let fk_violations: Vec<(String, Option<i64>, String, i64)> = conn
            .prepare(&format!("PRAGMA foreign_key_check({t})"))?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<Result<_, _>>()?;
        anyhow::ensure!(
            fk_violations.is_empty(),
            "PRAGMA foreign_key_check({t}) reported {} violation(s): {fk_violations:?}",
            fk_violations.len(),
        );
    }
    let triggers_after = names(conn, ALL_TRIGGERS, None)?;
    anyhow::ensure!(
        triggers_after == triggers_before,
        "trigger set changed across the skill table rebuild (before: {triggers_before:?}, after: {triggers_after:?})"
    );
    let views_after = names(conn, ALL_VIEWS, None)?;
    anyhow::ensure!(
        views_after == views_before,
        "view set changed across the skill table rebuild (before: {views_before:?}, after: {views_after:?})"
    );
    Ok(())
}

const NAME_MAX: usize = 64;
/// Skills one resolution returns.
pub const MAX_RESOLVED_SKILLS: usize = 20;
/// Characters of each skill's `SKILL.md` preview a `resolve` answer carries in `content`.
const CONTENT_CAP: usize = 4000;
/// Maximum byte size of `SKILL.md`.
pub const MAX_SKILL_FILE_BYTES: usize = 64 * 1024;
/// Maximum number of files in a skill package (including `SKILL.md`).
pub const MAX_PACKAGE_FILES: usize = 128;
/// Maximum directory entries visited while walking a skill package.
pub const MAX_PACKAGE_ENTRIES: usize = 512;
/// Maximum byte size of a single supporting file in a skill package.
pub const MAX_PACKAGE_FILE_BYTES: usize = 512 * 1024;
/// Maximum total raw bytes across every file in a skill package.
pub const MAX_PACKAGE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum length in bytes of a relative file path inside a skill package.
pub const MAX_PACKAGE_PATH: usize = 240;
/// Maximum path segment depth inside a skill package (e.g. `a/b/...`).
pub const MAX_PACKAGE_DEPTH: usize = 8;
/// Maximum total bytes of supporting UTF-8 text files shown in a publish
/// approval payload. Staging fails closed above this cap so a human never
/// approves text that was truncated out of the approval payload.
pub const MAX_APPROVAL_TEXT_BYTES: usize = 256 * 1024;
/// File extensions allowed for non-UTF-8 (or NUL-containing) binary assets in
/// a skill package. Any other extension (including `.md`, `.txt`, `.sh`,
/// `.py`) must be valid UTF-8 text with no NUL bytes so the approver sees it
/// verbatim in the approval payload.
pub const BINARY_ASSET_EXTENSIONS: &[&str] = &["png", "jpg", "jpeg", "gif", "webp", "ico", "pdf"];
/// Canonical manifest schema version (matches the Python hub).
pub const PACKAGE_SCHEMA_VERSION: u64 = 1;
/// File mode recorded for every file published by this hub (`0o644`).
/// Executable bits are never honoured.
pub(crate) const MODE_FILE: u64 = 0o644;
/// Supporting-file mode accepted when verifying packages imported from the
/// Python hub (`0o755`), never honoured as executable and never accepted on
/// `SKILL.md`.
const MODE_EXEC_IMPORTED: u64 = 0o755;
const MAX_DRIFT_SKILLS: usize = 100;
const MAX_DRIFT_ENTRIES: usize = 10_000;

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= NAME_MAX
        && name
            .split('-')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))
}

pub(crate) fn check_name(raw: &str) -> UaResult<String> {
    let name = raw.trim();
    if valid_name(name) {
        Ok(name.to_string())
    } else {
        Err(UaError::invalid(format!(
            "skill name {raw:?} must be kebab-case (lowercase letters, digits, hyphens), at most {NAME_MAX} chars"
        )))
    }
}

fn check_target_type(raw: Option<&str>) -> UaResult<&'static str> {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("agent") => Ok("agent"),
        Some("profile") => Ok("profile"),
        Some(_) => Err(UaError::invalid("target_type must be one of agent, profile")),
    }
}

/// A profile target in its current name (built-in, legacy alias, or live
/// organization-defined profile in `org`), resolved on the caller's existing
/// SQLite connection so write paths re-check under the write lock without a
/// nested pool borrow.
fn profile_target_on_conn(hub: &Hub, conn: &Connection, org: &str, raw: &str) -> UaResult<String> {
    let trimmed = raw.trim();
    if let Some(resolved) = hub.org_profile_catalog_on_conn(conn, org)?.resolve_name_for_org(org, trimmed) {
        return Ok(resolved.id.as_str().to_string());
    }
    let names: Vec<&str> = Profile::ALL.iter().map(|p| p.as_str()).collect();
    Err(UaError::invalid(format!(
        "unknown profile {raw:?} in organization {org:?}; built-ins: {}",
        names.join(", ")
    )))
}

fn default_profile_on_conn(hub: &Hub, conn: &Connection, org: &str, label: &str) -> Profile {
    if org != ua_core::DEFAULT_ORG {
        return Profile::Developer;
    }
    let Some(raw) = hub.cfg().profiles.get(label) else {
        return Profile::Developer;
    };
    hub.org_profile_catalog_on_conn(conn, org)
        .map(|catalog| crate::sessions::default_profile_with_catalog(hub.cfg(), &catalog, org, label))
        .unwrap_or_else(|_| Profile::Custom(raw.trim().to_string()))
}

/// The names a profile's assignments may be stored under: its current name
/// and its legacy alias (rows imported from the Python hub).
fn profile_keys(profile: &str) -> Vec<String> {
    match profile.parse::<Profile>() {
        Ok(p) => {
            let mut v = vec![p.as_str().to_string()];
            v.extend(p.legacy_alias().map(str::to_string));
            v
        }
        Err(_) => vec![profile.to_ascii_lowercase()],
    }
}

/// The YAML front matter of a `SKILL.md`, when it has a readable one.
pub(crate) fn frontmatter(text: &str) -> Option<Map<String, Value>> {
    let rest = text.strip_prefix("---\n")?;
    let end = rest.find("\n---\n")?;
    match serde_saphyr::from_str::<Value>(&rest[..end]) {
        Ok(Value::Object(m)) => Some(m),
        _ => None,
    }
}

// --- packages & rows --------------------------------------------------------------

/// One verified file member of a skill package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PackageMember {
    pub path: String,
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub mode: u64,
}

impl PackageMember {
    pub fn text(&self) -> Option<&str> {
        if self.bytes.contains(&0) { None } else { std::str::from_utf8(&self.bytes).ok() }
    }

    pub fn to_wire_json(&self) -> Value {
        if let Some(text) = self.text() {
            json!({
                "path": self.path,
                "bytes": self.bytes.len(),
                "sha256": self.sha256,
                "encoding": "utf-8",
                "content": text,
            })
        } else {
            json!({
                "path": self.path,
                "bytes": self.bytes.len(),
                "sha256": self.sha256,
                "encoding": "base64",
                "content": BASE64.encode(&self.bytes),
            })
        }
    }

    pub fn to_approval_json(&self) -> Value {
        if let Some(text) = self.text() {
            json!({
                "path": self.path,
                "bytes": self.bytes.len(),
                "sha256": self.sha256,
                "encoding": "utf-8",
                "content": text,
            })
        } else {
            json!({
                "path": self.path,
                "bytes": self.bytes.len(),
                "sha256": self.sha256,
                "encoding": "binary",
                "content": Value::Null,
            })
        }
    }
}

pub(crate) fn sha256_bytes(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Whether `path` has a lowercase file extension on [`BINARY_ASSET_EXTENSIONS`].
/// Paths without an extension (or with an empty stem) return `false`.
pub(crate) fn is_allowed_binary_extension(path: &str) -> bool {
    let file_name = path.rsplit('/').next().unwrap_or(path);
    let Some((stem, ext)) = file_name.rsplit_once('.') else {
        return false;
    };
    if stem.is_empty() || ext.is_empty() {
        return false;
    }
    let ext = ext.to_ascii_lowercase();
    BINARY_ASSET_EXTENSIONS.contains(&ext.as_str())
}

/// Canonical relative member path inside a skill package: no absolute paths,
/// no `..`/`.` segments, no hidden files or directories (leading `.`), no
/// backslashes, colons, C0/C1 control characters, or hidden/bidi Unicode code
/// points, within depth and length limits.
pub(crate) fn validate_package_path(value: &str) -> UaResult<String> {
    if value.is_empty()
        || value.len() > MAX_PACKAGE_PATH
        || value.starts_with('/')
        || value.ends_with('/')
        || value.contains('\\')
        || value.contains(':')
        || value.chars().any(|c| c.is_control() || super::skills::hidden_char(c))
    {
        return Err(UaError::invalid(format!("unsafe supporting file path {value:?}")));
    }
    let parts: Vec<&str> = value.split('/').collect();
    if parts.len() > MAX_PACKAGE_DEPTH {
        return Err(UaError::invalid(format!(
            "supporting file path {value:?} exceeds the {MAX_PACKAGE_DEPTH}-level depth limit"
        )));
    }
    for part in &parts {
        if part.is_empty() || *part == "." || *part == ".." {
            return Err(UaError::invalid(format!("unsafe supporting file path {value:?}")));
        }
        if part.starts_with('.') {
            return Err(UaError::invalid(format!(
                "hidden file or directory {value:?} is not allowed in a skill package"
            )));
        }
    }
    Ok(value.to_string())
}

pub(crate) fn portable_collision_key(path: &str) -> String {
    ComposingNormalizer::new_nfc().normalize(path).to_lowercase()
}

pub(crate) fn build_manifest(members: &BTreeMap<String, PackageMember>) -> Value {
    let files: Vec<Value> = members
        .values()
        .map(|m| {
            json!({
                "path": m.path,
                "sha256": m.sha256,
                "bytes": m.bytes.len(),
                "mode": m.mode,
            })
        })
        .collect();
    json!({
        "schema_version": PACKAGE_SCHEMA_VERSION,
        "files": files,
    })
}

/// Version content hash: for a `SKILL.md`-only package, the SHA-256 of
/// `SKILL.md` (preserving single-file compatibility); for a multi-file
/// package, the SHA-256 of the canonical JSON manifest (`py_dumps`).
pub(crate) fn package_hash(manifest: &Value) -> String {
    let files = manifest["files"].as_array();
    if let Some(files) = files
        && files.len() == 1
        && files[0]["path"] == "SKILL.md"
        && let Some(sha) = files[0]["sha256"].as_str()
    {
        return sha.to_string();
    }
    content_hash(&py_dumps(manifest, None))
}

fn encode_payload(members: &BTreeMap<String, PackageMember>) -> String {
    let mut map = Map::new();
    for (path, member) in members {
        map.insert(path.clone(), Value::String(BASE64.encode(&member.bytes)));
    }
    py_dumps(&Value::Object(map), None)
}

const LIST_COLS: &str =
    "id, name, version, content_hash, source, published_by, published_at, package_manifest";
const FULL_COLS: &str = "id, name, version, content_hash, source, published_by, published_at, package_manifest, content, package_payload";

fn version_row(r: &Row<'_>) -> rusqlite::Result<Value> {
    let manifest: Option<String> = r.get(7)?;
    Ok(json!({
        "id": r.get::<_, i64>(0)?,
        "name": r.get::<_, String>(1)?,
        "version": r.get::<_, i64>(2)?,
        "content_hash": r.get::<_, String>(3)?,
        "published_by": r.get::<_, Option<String>>(5)?,
        "published_at": r.get::<_, String>(6)?,
        "package_manifest": manifest.and_then(|m| serde_json::from_str::<Value>(&m).ok()),
    }))
}

struct RawVersionRow {
    public: Value,
    source: String,
    content: String,
    content_hash: String,
    manifest_raw: Option<String>,
    payload_raw: Option<String>,
}

fn raw_version_row(r: &Row<'_>) -> rusqlite::Result<RawVersionRow> {
    let mut public = version_row(r)?;
    let content: String = r.get(8)?;
    public["content"] = json!(content);
    Ok(RawVersionRow {
        public,
        content_hash: r.get(3)?,
        source: r.get(4)?,
        manifest_raw: r.get(7)?,
        content,
        payload_raw: r.get(9)?,
    })
}

/// Verify a persisted skill package (both `SKILL.md` and every supporting file)
/// against its stored manifest and version hash, returning all verified members.
/// Legacy single-file rows without a manifest verify `SKILL.md` directly.
fn verify_and_decode(
    content: &str,
    stored_hash: &str,
    manifest_raw: Option<&str>,
    payload_raw: Option<&str>,
) -> UaResult<Vec<PackageMember>> {
    let bad = || UaError::conflict("skill content hash does not match the reviewed registry version");
    let skill_md_hash = content_hash(content);
    let Some(m_str) = manifest_raw else {
        if content.len() > MAX_SKILL_FILE_BYTES || skill_md_hash != stored_hash {
            return Err(bad());
        }
        return Ok(vec![PackageMember {
            path: "SKILL.md".into(),
            bytes: content.as_bytes().to_vec(),
            sha256: skill_md_hash,
            mode: MODE_FILE,
        }]);
    };
    if m_str.len() > MAX_PACKAGE_FILES * 1024 {
        return Err(bad());
    }
    // Python's `_store_version` always inserts `package_manifest` and
    // `package_payload` together, and Python's `_verify_package_row` itself
    // refuses a row where `package_manifest` is non-NULL and `package_payload`
    // is NULL. Only legacy single-file rows have both columns NULL (handled
    // above).
    let p_str = payload_raw.ok_or_else(bad)?;
    if p_str.len() > MAX_PACKAGE_BYTES * 2 {
        return Err(bad());
    }
    let manifest: Value = serde_json::from_str(m_str).map_err(|_| bad())?;
    let payload: Map<String, Value> = serde_json::from_str(p_str).map_err(|_| bad())?;
    if manifest["schema_version"].as_u64() != Some(PACKAGE_SCHEMA_VERSION) {
        return Err(bad());
    }
    let items = manifest["files"].as_array().ok_or_else(bad)?;
    if items.is_empty() || items.len() > MAX_PACKAGE_FILES {
        return Err(bad());
    }
    let mut members: BTreeMap<String, PackageMember> = BTreeMap::new();
    let mut portable_names: BTreeSet<String> = BTreeSet::new();
    let mut total = 0usize;
    for item in items {
        let raw_path = item["path"].as_str().ok_or_else(bad)?;
        let path = validate_package_path(raw_path).map_err(|_| bad())?;
        if !portable_names.insert(portable_collision_key(&path)) || members.contains_key(&path) {
            return Err(bad());
        }
        let mode = item["mode"].as_u64().ok_or_else(bad)?;
        let mode_ok = if path == "SKILL.md" {
            mode == MODE_FILE
        } else {
            mode == MODE_FILE || mode == MODE_EXEC_IMPORTED
        };
        if !mode_ok {
            return Err(bad());
        }
        let expected_sha = item["sha256"].as_str().ok_or_else(bad)?;
        let expected_bytes = item["bytes"].as_u64().ok_or_else(bad)?;
        let b64 = payload.get(&path).and_then(Value::as_str).ok_or_else(bad)?;
        let bytes = BASE64.decode(b64).map_err(|_| bad())?;
        let cap = if path == "SKILL.md" { MAX_SKILL_FILE_BYTES } else { MAX_PACKAGE_FILE_BYTES };
        total = total.saturating_add(bytes.len());
        if bytes.len() > cap || bytes.len() as u64 != expected_bytes || total > MAX_PACKAGE_BYTES {
            return Err(bad());
        }
        let actual_sha = sha256_bytes(&bytes);
        if actual_sha != expected_sha {
            return Err(bad());
        }
        members.insert(path.clone(), PackageMember { path, bytes, sha256: actual_sha, mode });
    }
    if payload.len() != members.len() {
        return Err(bad());
    }
    let Some(md) = members.get("SKILL.md") else {
        return Err(bad());
    };
    if md.bytes != content.as_bytes() {
        return Err(bad());
    }
    let rebuilt = build_manifest(&members);
    if py_dumps(&rebuilt, None) != py_dumps(&manifest, None) || package_hash(&rebuilt) != stored_hash {
        return Err(bad());
    }
    Ok(members.into_values().collect())
}

struct LoadedVersion {
    public: Value,
    source: String,
    members: Vec<PackageMember>,
}

enum LoadOutcome {
    Missing,
    Yanked { version: i64 },
    AttestationFailed { version: i64 },
    Loaded(LoadedVersion),
}

fn is_version_yanked(c: &Connection, org: &str, name: &str, version: i64) -> UaResult<bool> {
    Ok(c.query_row(
        "SELECT 1 FROM skill_version_yanks WHERE org_id = ?1 AND name = ?2 AND version = ?3",
        params![org, name, version],
        |_| Ok(true),
    )
    .optional()?
    .unwrap_or(false))
}

/// If any version in `org` with `content_hash` has been yanked, returns its
/// `(name, version)` so re-importing or re-publishing the same content is
/// refused (`docs/skill-sources.md` §6).
fn find_yanked_hash(c: &Connection, org: &str, content_hash: &str) -> UaResult<Option<(String, i64)>> {
    Ok(c.query_row(
        "SELECT name, version FROM skill_version_yanks WHERE org_id = ?1 AND content_hash = ?2 \
         ORDER BY yanked_at DESC, version DESC LIMIT 1",
        params![org, content_hash],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()?)
}

fn fetch_raw_version(
    c: &Connection,
    org: &str,
    name: &str,
    version: Option<i64>,
) -> UaResult<Option<RawVersionRow>> {
    Ok(match version {
        Some(v) => c
            .query_row(
                &format!(
                    "SELECT {FULL_COLS} FROM skill_versions WHERE org_id = ?1 AND name = ?2 AND version = ?3"
                ),
                params![org, name, v],
                raw_version_row,
            )
            .optional()?,
        None => c
            .query_row(
                &format!(
                    "SELECT {FULL_COLS} FROM skill_versions WHERE org_id = ?1 AND name = ?2 \
                     ORDER BY version DESC LIMIT 1"
                ),
                params![org, name],
                raw_version_row,
            )
            .optional()?,
    })
}

/// Load and verify a version without refusing yanked versions (used when
/// computing upgrade diffs from a previously yanked version to a fresh fix).
fn load_version_raw_verified(
    c: &Connection,
    org: &str,
    name: &str,
    version: Option<i64>,
) -> UaResult<Option<LoadedVersion>> {
    let Some(raw) = fetch_raw_version(c, org, name, version)? else {
        return Ok(None);
    };
    let members = verify_and_decode(
        &raw.content,
        &raw.content_hash,
        raw.manifest_raw.as_deref(),
        raw.payload_raw.as_deref(),
    )?;
    let mut public = raw.public;
    public["files"] = Value::Array(members.iter().map(PackageMember::to_wire_json).collect());
    Ok(Some(LoadedVersion { public, source: raw.source, members }))
}

fn load_version_outcome(
    c: &Connection,
    org: &str,
    name: &str,
    version: Option<i64>,
) -> UaResult<LoadOutcome> {
    let Some(raw) = fetch_raw_version(c, org, name, version)? else {
        return Ok(LoadOutcome::Missing);
    };
    let ver = raw.public["version"].as_i64().unwrap_or_default();
    if is_version_yanked(c, org, name, ver)? || find_yanked_hash(c, org, &raw.content_hash)?.is_some() {
        return Ok(LoadOutcome::Yanked { version: ver });
    }
    let members = match verify_and_decode(
        &raw.content,
        &raw.content_hash,
        raw.manifest_raw.as_deref(),
        raw.payload_raw.as_deref(),
    ) {
        Ok(m) => m,
        Err(UaError::Conflict { .. }) => return Ok(LoadOutcome::AttestationFailed { version: ver }),
        Err(e) => return Err(e),
    };
    let mut public = raw.public;
    public["files"] = Value::Array(members.iter().map(PackageMember::to_wire_json).collect());
    Ok(LoadOutcome::Loaded(LoadedVersion { public, source: raw.source, members }))
}

/// A version of `name` in `org` (the latest when `version` is `None`),
/// verified end-to-end across every package member and checked against
/// `skill_version_yanks`. Another organization's version reads as missing; a
/// yanked version returns `conflict` (`yanked`); a tampered stored file is
/// refused (`conflict`).
fn load_version(
    c: &Connection,
    org: &str,
    name: &str,
    version: Option<i64>,
) -> UaResult<Option<LoadedVersion>> {
    match load_version_outcome(c, org, name, version)? {
        LoadOutcome::Missing => Ok(None),
        LoadOutcome::Yanked { version: v } => Err(UaError::conflict_code(
            "yanked",
            format!("skill {name:?} v{v} has been yanked and cannot be served"),
        )),
        LoadOutcome::AttestationFailed { .. } => {
            Err(UaError::conflict("skill content hash does not match the reviewed registry version"))
        }
        LoadOutcome::Loaded(loaded) => Ok(Some(loaded)),
    }
}

fn assignment_row(r: &Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": r.get::<_, i64>(0)?,
        "skill_name": r.get::<_, String>(1)?,
        "target_type": r.get::<_, String>(2)?,
        "target": r.get::<_, String>(3)?,
        "pinned_version": r.get::<_, Option<i64>>(4)?,
        "assigned_by": r.get::<_, Option<String>>(5)?,
        "assigned_at": r.get::<_, String>(6)?,
    }))
}

const ASSIGN_COLS: &str = "id, skill_name, target_type, target, pinned_version, assigned_by, assigned_at";

// --- resolution -------------------------------------------------------------------

/// One skill resolved for an agent.
#[derive(Debug, Clone)]
pub(crate) struct Resolved {
    pub name: String,
    pub version: i64,
    pub hash: String,
    pub content: String,
    pub package_manifest: Option<Value>,
    pub files: Vec<PackageMember>,
    /// `agent` or `profile`: which assignment matched.
    pub via: &'static str,
}

/// One assigned skill whose stored version failed hash or member attestation.
#[derive(Debug, Clone)]
pub(crate) struct SkippedSkill {
    pub name: String,
    pub version: Option<i64>,
    pub via: &'static str,
    pub reason: &'static str,
}

/// Resolve the skills assigned to `agent` in `org` directly or through
/// `profile`, failing closed per skill: a stored version whose hash or member
/// attestation fails is skipped (never served) and returned in the skipped
/// list so callers such as harness config bundle assembly can keep serving
/// other valid skills.
pub(crate) fn resolve_with_skips(
    c: &Connection,
    org: &str,
    agent: &str,
    profile: Option<&str>,
) -> UaResult<(Vec<Resolved>, Vec<SkippedSkill>)> {
    let agent = agent.trim();
    if agent.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let rows = |target_type: &str, targets: &[String]| -> UaResult<Vec<(String, Option<i64>)>> {
        let mut out: Vec<(String, Option<i64>)> = Vec::new();
        for t in targets {
            let mut stmt = c.prepare(
                "SELECT skill_name, pinned_version FROM skill_assignments \
                 WHERE org_id = ?1 AND target_type = ?2 AND target = ?3 ORDER BY skill_name",
            )?;
            out.extend(
                stmt.query_map(params![org, target_type, t], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<Result<Vec<_>, _>>()?,
            );
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    };
    let mut picked: Vec<(String, Option<i64>, &'static str)> = Vec::new();
    let mut seen = BTreeSet::new();
    for (name, pin) in rows("agent", &[agent.to_string()])? {
        if seen.insert(name.clone()) {
            picked.push((name, pin, "agent"));
        }
    }
    if let Some(p) = profile {
        for (name, pin) in rows("profile", &profile_keys(p))? {
            if seen.insert(name.clone()) {
                picked.push((name, pin, "profile"));
            }
        }
    }
    let mut out = Vec::new();
    let mut skipped = Vec::new();
    for (name, pin, via) in picked.into_iter().take(MAX_RESOLVED_SKILLS) {
        let loaded = match load_version_outcome(c, org, &name, pin)? {
            LoadOutcome::Loaded(loaded) => loaded,
            LoadOutcome::Missing => continue,
            LoadOutcome::Yanked { version } => {
                skipped.push(SkippedSkill { name, version: Some(version), via, reason: "yanked" });
                continue;
            }
            LoadOutcome::AttestationFailed { version } => {
                skipped.push(SkippedSkill {
                    name,
                    version: Some(version),
                    via,
                    reason: "attestation_failed",
                });
                continue;
            }
        };
        let manifest = match &loaded.public["package_manifest"] {
            Value::Null => None,
            other => Some(other.clone()),
        };
        out.push(Resolved {
            version: loaded.public["version"].as_i64().unwrap_or_default(),
            hash: loaded.public["content_hash"].as_str().unwrap_or_default().to_string(),
            content: loaded.public["content"].as_str().unwrap_or_default().to_string(),
            package_manifest: manifest,
            files: loaded.members,
            name,
            via,
        });
    }
    Ok((out, skipped))
}

/// The skills assigned to `agent` in `org` directly or through `profile`: direct
/// assignments first (each source sorted by name), a direct one winning over
/// a profile one of the same skill, at most [`MAX_RESOLVED_SKILLS`]. Missing or
/// yanked versions are omitted; a stored version whose hash or member
/// attestation fails is refused, never served.
pub(crate) fn resolve(
    c: &Connection,
    org: &str,
    agent: &str,
    profile: Option<&str>,
) -> UaResult<Vec<Resolved>> {
    let (resolved, skipped) = resolve_with_skips(c, org, agent, profile)?;
    if skipped.iter().any(|s| s.reason != "yanked") {
        return Err(UaError::conflict("skill content hash does not match the reviewed registry version"));
    }
    Ok(resolved)
}

// --- actions ----------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SkillRegistryArgs {
    /// `publish`, `list`, `get`, `assign`, `unassign`, `resolve`, `drift`,
    /// `yank`, `install`, `source_add`, `source_revoke`, `source_list`,
    /// `source_refresh`, `source_discover`, or `source_import`.
    pub action: String,
    /// The action's parameters (see the tool description).
    #[serde(default)]
    pub params: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishParams {
    #[serde(default)]
    name: Option<String>,
    /// Stage the skill at this workspace path and ask for approval.
    #[serde(default)]
    path: Option<String>,
    /// Publish this approved staged copy.
    #[serde(default)]
    staging_id: Option<String>,
    /// Accepted for compatibility; the verified caller is always the author.
    #[serde(default)]
    #[allow(dead_code)]
    author: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListParams {
    #[serde(default)]
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GetParams {
    name: String,
    #[serde(default)]
    version: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssignParams {
    #[serde(default)]
    skill_name: Option<String>,
    #[serde(default)]
    name: Option<String>,
    target: String,
    #[serde(default)]
    target_type: Option<String>,
    #[serde(default)]
    version: Option<i64>,
    #[serde(default)]
    #[allow(dead_code)]
    author: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolveParams {
    agent_label: String,
    #[serde(default)]
    profile: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DriftParams {
    surface_dir: String,
    #[serde(default)]
    agent_label: Option<String>,
    #[serde(default)]
    profile: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct YankParams {
    name: String,
    version: i64,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallParams {
    name: String,
    #[serde(default)]
    version: Option<i64>,
    #[serde(default)]
    expected_hash: Option<String>,
    target_dir: String,
    #[serde(default)]
    overwrite: bool,
}

fn params<T: DeserializeOwned>(raw: Option<Value>) -> UaResult<T> {
    let raw = match raw {
        None | Some(Value::Null) => json!({}),
        Some(v) => v,
    };
    serde_json::from_value(raw).map_err(|e| UaError::invalid(format!("params: {e}")))
}

fn author(ctx: &ToolCtx) -> UaResult<String> {
    verified(&ctx.caller).map(str::to_string).ok_or_else(|| {
        UaError::denied("identity_required", "changing the skill registry requires an authenticated identity")
    })
}

/// An operator (a human or a lifecycle operator) of the caller's
/// organization: what changes the skills every node of an agent or profile
/// is served. Refuses an unknown or suspended organization early before
/// anything is read or written; every write transaction re-checks
/// `require_active_org` inside the transaction so a mid-call suspension still
/// stops the write.
pub(super) fn operator(ctx: &ToolCtx, what: &str) -> UaResult<String> {
    let org = ctx.caller.org_id.as_str();
    ctx.hub.db().read(|c| ua_store::org::require_active_org(c, org, "the skill registry was not changed"))?;
    let who = author(ctx)?;
    if !Authz::new(ctx.hub.cfg()).holds(
        &ctx.caller,
        &[Authority::Operator, Authority::LifecycleOperator],
        org,
    ) {
        return Err(UaError::denied(
            "operator_required",
            format!("{what} is an operator action (a human or a lifecycle operator)"),
        ));
    }
    Ok(who)
}

/// Human-only operator authority check (`docs/skill-sources.md` §1 & §6):
/// requires an active org in `orgs`, a verified identity, and
/// [`Authority::Operator`] (human operator only; never an agent or lifecycle
/// operator). Every write transaction also re-checks `require_active_org`.
pub(super) fn human_operator(ctx: &ToolCtx, what: &str) -> UaResult<String> {
    let org = ctx.caller.org_id.as_str();
    ctx.hub.db().read(|c| ua_store::org::require_active_org(c, org, "the skill registry was not changed"))?;
    let who = author(ctx)?;
    if !Authz::new(ctx.hub.cfg()).holds(&ctx.caller, &[Authority::Operator], org) {
        return Err(UaError::denied(
            "operator_required",
            format!("{what} requires a human operator of this organization"),
        ));
    }
    Ok(who)
}

/// Append a skill registry event about a row of organization `org`.
///
/// ORG-EVENT-DEFAULT: the ledger row stays in the default organization (the
/// `org_guard` test admits no other value). For another organization the
/// caller passes the skill name, target, source path and content hash
/// through [`ledger_text`], so they are `null` there (a content hash is an
/// unsalted digest of the skill text, which a guess could confirm), and the
/// originator is the neutral `system`, never the acting label. Only the
/// version, the target type, the hub-generated staging id and timestamps
/// reach the default ledger.
pub(super) fn emit(
    tx: &mut ua_store::WriteTx<'_>,
    org: &str,
    channel: &str,
    payload: Value,
    by: &str,
) -> UaResult<()> {
    ledger::append(
        tx,
        EventInput::new(ua_core::DEFAULT_ORG, channel, payload)
            .by(crate::approvals::ledger_originator(org, by)),
    )?;
    Ok(())
}

/// Evaluate the one-time human approval for `payload` inside `tx`.
/// Returns `Ok(Ok(approval_id))` on pass, `Ok(Err(approval_id))` when pending,
/// or `Err` when denied.
pub(super) fn gate_pass(
    tx: &mut ua_store::WriteTx<'_>,
    ctx: &ToolCtx,
    payload: &Value,
) -> UaResult<Result<i64, i64>> {
    match approvals::gate(tx, ctx.hub.cfg(), &ctx.caller, GATE, payload)? {
        GateOutcome::Pass { approval_id } => Ok(Ok(approval_id)),
        GateOutcome::Pending { approval_id } => Ok(Err(approval_id)),
        GateOutcome::Denied { approval_id, reason } => Err(UaError::denied(
            "approval_denied",
            format!("approval {approval_id} was denied: {}", reason.unwrap_or_default()),
        )),
    }
}

/// Evaluate the one-time human approval for `payload` inside `tx`.
/// `Ok(Some(id))` when it is pending (the caller commits and reports it).
fn gate(tx: &mut ua_store::WriteTx<'_>, ctx: &ToolCtx, payload: &Value) -> UaResult<Option<i64>> {
    match gate_pass(tx, ctx, payload)? {
        Ok(_) => Ok(None),
        Err(approval_id) => Ok(Some(approval_id)),
    }
}

pub(super) fn pending(out: Result<Value, i64>) -> UaResult<Value> {
    out.map_err(|approval_id| UaError::ApprovalRequired { tool: GATE.into(), approval_id })
}

fn positive(version: Option<i64>) -> UaResult<Option<i64>> {
    match version {
        Some(v) if v < 1 => Err(UaError::invalid("version must be a positive integer")),
        other => Ok(other),
    }
}

/// Resolve `raw` to `(sandbox_root, validated_relative_segments)` inside the
/// caller's workspace sandbox, honoring `agent_workspaces` (`deny` and
/// per-agent roots) and non-default org refusal via `workspace::sandbox`.
/// Rejects NUL bytes, `..`, and out-of-sandbox absolute paths with `not_found`
/// so missing and out-of-sandbox paths get the same refusal. Actual directory
/// traversal happens strictly via `openat` (`install_fs` on Unix) so no middle
/// segment can be swapped for a symlink between check and read.
fn workspace_relative(ctx: &ToolCtx, raw: &str) -> UaResult<(PathBuf, Vec<String>)> {
    let not_found = || UaError::not_found(format!("{raw:?} does not exist inside the workspace"));
    let raw_t = raw.trim();
    if raw_t.contains('\0') {
        return Err(not_found());
    }
    let sb = crate::families::workspace::sandbox_default_only(ctx)?;
    let ws_real = sb.root;
    let configured_root = match ctx.hub.cfg().agent_workspaces.get(&ctx.caller.label) {
        Some(v) => {
            let trimmed = v.trim();
            if let Some(rest) = trimmed.strip_prefix("~/")
                && let Some(home) = std::env::var_os("HOME")
            {
                PathBuf::from(home).join(rest)
            } else {
                PathBuf::from(trimmed)
            }
        }
        None => ctx.hub.cfg().workspace_root(),
    };
    let p = Path::new(if raw_t.is_empty() { "." } else { raw_t });
    let rel: PathBuf = if p.is_absolute() {
        p.strip_prefix(&ws_real)
            .or_else(|_| p.strip_prefix(&configured_root))
            .map_err(|_| not_found())?
            .to_path_buf()
    } else {
        p.to_path_buf()
    };
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => parts.push(seg.to_string_lossy().into_owned()),
            Component::CurDir => {}
            _ => return Err(not_found()),
        }
    }
    Ok((ws_real, parts))
}

#[cfg(not(unix))]
fn is_regular_file(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file())
}

#[cfg(not(unix))]
fn is_real_dir(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_dir())
}

/// Resolve the skill directory and workspace-relative `SKILL.md` path from a
/// publish target (either a `SKILL.md` file or a skill directory). Refuses
/// symlinks, missing `SKILL.md`, and publishing directly from the workspace
/// root.
#[cfg(not(unix))]
fn skill_dir(target: &Path, rel: &str, shown: &str) -> UaResult<(PathBuf, String)> {
    let (dir, rel_dir) = if is_regular_file(target) {
        if target.file_name().is_none_or(|n| n != "SKILL.md") {
            return Err(UaError::invalid(format!("{shown:?} is a file but not a SKILL.md")));
        }
        let parent = target.parent().map(Path::to_path_buf).unwrap_or_default();
        let rel_dir = rel.rsplit_once('/').map(|(d, _)| d.to_string()).unwrap_or_default();
        if rel_dir.is_empty() {
            return Err(UaError::invalid(
                "SKILL.md must live inside its own skill directory, not at the workspace root",
            ));
        }
        (parent, rel_dir)
    } else if is_real_dir(target) {
        if rel.is_empty() {
            return Err(UaError::invalid(
                "publish takes one skill directory inside the workspace, not the workspace root",
            ));
        }
        (target.to_path_buf(), rel.to_string())
    } else {
        return Err(UaError::invalid(format!("{shown:?} is neither a SKILL.md nor a skill directory")));
    };
    let md = dir.join("SKILL.md");
    match std::fs::symlink_metadata(&md) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(UaError::invalid("SKILL.md is a symlink; symlinks are not followed"));
        }
        Ok(m) if m.file_type().is_file() => {}
        _ => {
            return Err(UaError::invalid(format!(
                "{shown:?} has no SKILL.md at its root; publish takes one skill directory or SKILL.md file"
            )));
        }
    }
    let rel_md = format!("{rel_dir}/SKILL.md");
    Ok((dir, rel_md))
}

/// Read a regular non-symlink file up to `cap` bytes without blocking on
/// special files or following a symlink swapped into place.
#[cfg(not(unix))]
fn read_regular_nofollow(path: &Path, label: &str, cap: usize) -> UaResult<Vec<u8>> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|_| UaError::invalid(format!("{label} could not be read")))?;
    if meta.file_type().is_symlink() {
        return Err(UaError::invalid(format!("{label} is a symlink; symlinks are not followed")));
    }
    if !meta.file_type().is_file() {
        return Err(UaError::invalid(format!("{label} is a special file and cannot be packaged")));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    let mut file = opts.open(path).map_err(|_| UaError::invalid(format!("{label} could not be read")))?;
    let opened = file.metadata().map_err(|_| UaError::invalid(format!("{label} could not be read")))?;
    if !opened.is_file() {
        return Err(UaError::invalid(format!("{label} is a special file and cannot be packaged")));
    }
    let mut buf = Vec::new();
    (&mut file)
        .take(cap as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| UaError::invalid(format!("{label} could not be read")))?;
    if buf.len() > cap {
        return Err(UaError::invalid(format!("{label} exceeds the {cap}-byte limit")));
    }
    Ok(buf)
}

/// Capture every regular file inside `dir` (without following symlinks) into
/// an in-memory map keyed by canonical POSIX relative path. Every file is
/// recorded with mode `0o644` (executable bits on disk are never honoured).
#[cfg(not(unix))]
fn capture_package(dir: &Path, shown: &str) -> UaResult<BTreeMap<String, PackageMember>> {
    if !is_real_dir(dir) {
        return Err(UaError::invalid(format!("{shown:?} is not a skill directory")));
    }
    let mut members: BTreeMap<String, PackageMember> = BTreeMap::new();
    let mut portable_names: BTreeSet<String> = BTreeSet::new();
    let mut todo: Vec<(PathBuf, String)> = vec![(dir.to_path_buf(), String::new())];
    let mut entries_seen = 0usize;
    let mut total_bytes = 0usize;

    while let Some((cur_dir, rel_prefix)) = todo.pop() {
        let mut children: Vec<std::fs::DirEntry> = std::fs::read_dir(&cur_dir)
            .map_err(|_| UaError::invalid(format!("cannot read {shown:?}")))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| UaError::invalid(format!("cannot read {shown:?}")))?;
        children.sort_by_key(|e| e.file_name());

        for entry in children {
            entries_seen += 1;
            if entries_seen > MAX_PACKAGE_ENTRIES {
                return Err(UaError::invalid(format!(
                    "skill package exceeds the {MAX_PACKAGE_ENTRIES}-entry directory limit"
                )));
            }
            let file_name = entry
                .file_name()
                .to_str()
                .map(str::to_string)
                .ok_or_else(|| UaError::invalid("skill package contains a non-UTF-8 file name"))?;
            let rel = if rel_prefix.is_empty() { file_name } else { format!("{rel_prefix}/{file_name}") };
            let rel = validate_package_path(&rel)?;
            if !portable_names.insert(portable_collision_key(&rel)) {
                return Err(UaError::invalid(format!(
                    "skill package refuses case-insensitive or Unicode path collision at {rel:?}"
                )));
            }
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|_| UaError::invalid(format!("cannot inspect {rel:?}")))?;
            if meta.file_type().is_symlink() {
                return Err(UaError::invalid(format!(
                    "supporting path {rel:?} is a symlink; symlinks are not followed"
                )));
            }
            if meta.file_type().is_dir() {
                todo.push((path, rel));
                continue;
            }
            if !meta.file_type().is_file() {
                return Err(UaError::invalid(format!(
                    "supporting path {rel:?} is a special file and cannot be packaged"
                )));
            }
            if members.len() >= MAX_PACKAGE_FILES {
                return Err(UaError::invalid(format!(
                    "skill package exceeds the {MAX_PACKAGE_FILES}-file limit"
                )));
            }
            let cap = if rel == "SKILL.md" { MAX_SKILL_FILE_BYTES } else { MAX_PACKAGE_FILE_BYTES };
            let bytes = read_regular_nofollow(&path, &rel, cap)?;
            total_bytes = total_bytes.saturating_add(bytes.len());
            if total_bytes > MAX_PACKAGE_BYTES {
                return Err(UaError::invalid(format!(
                    "skill package exceeds the {MAX_PACKAGE_BYTES}-byte total size limit"
                )));
            }
            let sha256 = sha256_bytes(&bytes);
            members.insert(rel.clone(), PackageMember { path: rel, bytes, sha256, mode: MODE_FILE });
        }
    }

    let Some(md) = members.get("SKILL.md") else {
        return Err(UaError::invalid(format!(
            "{shown:?} has no SKILL.md at its root; publish takes one skill directory or SKILL.md file"
        )));
    };
    if std::str::from_utf8(&md.bytes).is_err() {
        return Err(UaError::invalid("SKILL.md must be valid UTF-8"));
    }
    Ok(members)
}

/// Audit every captured supporting file (text or binary) for credential
/// material, hidden Unicode, binary extension allowlist compliance, and the
/// approval review text cap.
///
/// - Credentials / private keys and non-UTF-8 files outside
///   [`BINARY_ASSET_EXTENSIONS`] (for example a `.md`, `.txt`, `.sh`, or `.py`
///   containing a NUL byte) are refused immediately.
/// - Hidden Unicode in any member (scanned via `String::from_utf8_lossy`)
///   produces a `high`-severity `SKILL-HIDDEN-TEXT` finding that blocks publish.
/// - Disallowed, malformed, or non-YAML/TOML front matter in any companion
///   `.md` member (the same `policy::front_matter_findings` check that
///   `harness_config::effective` enforces) produces a `high`-severity
///   `SKILL-PERMISSIONS` finding that blocks publish.
/// - Every allowlisted binary member produces a `medium`-severity
///   `SKILL-BINARY-ASSET` finding carrying its `path`, `bytes`, and `sha256`
///   so the human approver reviews it explicitly.
fn audit_supporting_files(members: &BTreeMap<String, PackageMember>) -> UaResult<Vec<Value>> {
    let mut findings = Vec::new();
    let mut text_bytes = 0usize;
    for (path, member) in members {
        if path == "SKILL.md" {
            continue;
        }
        let lossy = String::from_utf8_lossy(&member.bytes);
        if !check_secrets("skill-package-payload", &lossy).is_empty()
            || !check_private_key(path, &lossy).is_empty()
        {
            return Err(UaError::invalid(format!(
                "supporting file {path:?} contains credential material and cannot be published"
            )));
        }
        for (line, ch) in hidden_chars(&lossy) {
            findings.push(json!({
                "rule": "SKILL-HIDDEN-TEXT",
                "severity": "high",
                "file": path,
                "path": path,
                "line": line,
                "message": format!("hidden Unicode code point U+{:04X} in supporting file {path:?}", ch as u32),
            }));
        }
        if path.to_ascii_lowercase().ends_with(".md") {
            for issue in super::harness_config::policy::front_matter_findings(
                &lossy,
                super::skills::FrontMatterOf::Skill,
            ) {
                findings.push(json!({
                    "rule": "SKILL-PERMISSIONS",
                    "severity": "high",
                    "file": path,
                    "path": path,
                    "line": 1,
                    "message": format!("supporting file {path:?}: {issue}"),
                }));
            }
        }
        if let Some(text) = member.text() {
            text_bytes = text_bytes.saturating_add(text.len());
            if text_bytes > MAX_APPROVAL_TEXT_BYTES {
                return Err(UaError::invalid(format!(
                    "supporting text files exceed the {MAX_APPROVAL_TEXT_BYTES}-byte approval review limit"
                )));
            }
        } else {
            if !is_allowed_binary_extension(path) {
                return Err(UaError::invalid(format!(
                    "supporting file {path:?} contains NUL or non-UTF-8 bytes; only allowlisted binary assets ({}) may be non-text",
                    BINARY_ASSET_EXTENSIONS.join(", ")
                )));
            }
            findings.push(json!({
                "rule": "SKILL-BINARY-ASSET",
                "severity": "medium",
                "file": path,
                "path": path,
                "bytes": member.bytes.len(),
                "sha256": member.sha256,
                "line": Value::Null,
                "message": format!(
                    "binary asset {path:?} ({} bytes, sha256 {}) is not shown as text; verify before approving",
                    member.bytes.len(),
                    member.sha256
                ),
            }));
        }
    }
    Ok(findings)
}

/// One staged publish: the hub's own copy of `SKILL.md` and every supporting
/// file, taken when the publish was requested. The approval shows and binds
/// this copy, and an approved publish versions it without reading the
/// workspace again.
struct Staged {
    id: String,
    name: String,
    content: String,
    content_hash: String,
    source: String,
    source_id: Option<String>,
    findings: Value,
    requested_by: String,
    published_version: Option<i64>,
    package_manifest: Option<String>,
    package_payload: Option<String>,
}

fn load_staged(c: &Connection, org: &str, id: &str) -> UaResult<Option<Staged>> {
    Ok(c.query_row(
        "SELECT id, name, content, content_hash, source, source_id, findings_json, requested_by, \
         published_version, package_manifest, package_payload \
         FROM skill_publish_staging WHERE org_id = ?1 AND id = ?2",
        params![org, id],
        |r| {
            let findings: String = r.get(6)?;
            Ok(Staged {
                id: r.get(0)?,
                name: r.get(1)?,
                content: r.get(2)?,
                content_hash: r.get(3)?,
                source: r.get(4)?,
                source_id: r.get(5)?,
                findings: serde_json::from_str(&findings).unwrap_or_else(|_| json!([])),
                requested_by: r.get(7)?,
                published_version: r.get(8)?,
                package_manifest: r.get(9)?,
                package_payload: r.get(10)?,
            })
        },
    )
    .optional()?)
}

fn active_source_pinned_sha(c: &Connection, org: &str, source_id: &str, what: &str) -> UaResult<String> {
    let row: Option<(String, String)> = c
        .query_row(
            "SELECT status, pinned_sha FROM skill_sources WHERE org_id = ?1 AND id = ?2",
            params![org, source_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((status, pinned_sha)) = row else {
        return Err(UaError::conflict(format!(
            "skill source {source_id:?} does not exist; {what} is refused"
        )));
    };
    if status != "active" {
        return Err(UaError::conflict(format!("skill source {source_id:?} is revoked; {what} is refused")));
    }
    Ok(pinned_sha)
}

/// Parse `git:<canonical_url>@<40-char-sha>:<repo_path>` provenance strings.
fn parse_git_provenance(source: &str) -> Option<(&str, &str, &str)> {
    let rest = source.strip_prefix("git:")?;
    let (url, tail) = rest.split_once('@')?;
    let (sha, repo_path) = tail.split_once(':')?;
    if url.is_empty() || sha.len() != 40 || !sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    Some((url, sha, repo_path))
}

/// Deterministic member diff between a previously published package version and
/// a newly staged version (`docs/skill-sources.md` §5): `added`, `removed`,
/// `modified`, and `unchanged` paths with old/new byte counts and SHA-256 hashes.
fn compute_member_diff(prev_members: &[PackageMember], new_members: &[PackageMember]) -> Value {
    let prev_map: BTreeMap<&str, &PackageMember> =
        prev_members.iter().map(|m| (m.path.as_str(), m)).collect();
    let new_map: BTreeMap<&str, &PackageMember> = new_members.iter().map(|m| (m.path.as_str(), m)).collect();
    let mut all_paths: BTreeSet<&str> = prev_map.keys().copied().collect();
    all_paths.extend(new_map.keys().copied());

    let (mut added, mut removed, mut modified, mut unchanged) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for path in all_paths {
        match (prev_map.get(path), new_map.get(path)) {
            (None, Some(new_m)) => added.push(json!({
                "path": path,
                "new_bytes": new_m.bytes.len(),
                "new_sha256": new_m.sha256,
            })),
            (Some(old_m), None) => removed.push(json!({
                "path": path,
                "old_bytes": old_m.bytes.len(),
                "old_sha256": old_m.sha256,
            })),
            (Some(old_m), Some(new_m))
                if old_m.sha256 != new_m.sha256 || old_m.bytes.len() != new_m.bytes.len() =>
            {
                modified.push(json!({
                    "path": path,
                    "old_bytes": old_m.bytes.len(),
                    "new_bytes": new_m.bytes.len(),
                    "old_sha256": old_m.sha256,
                    "new_sha256": new_m.sha256,
                }));
            }
            (Some(_), Some(new_m)) => unchanged.push(json!({
                "path": path,
                "bytes": new_m.bytes.len(),
                "sha256": new_m.sha256,
            })),
            (None, None) => {}
        }
    }
    json!({
        "added": added,
        "removed": removed,
        "modified": modified,
        "unchanged": unchanged,
    })
}

fn compute_skill_md_diff(prev_md: &str, new_md: &str) -> String {
    let diff =
        similar::TextDiff::configure().timeout(std::time::Duration::from_secs(2)).diff_lines(prev_md, new_md);
    diff.unified_diff().context_radius(3).header("a/SKILL.md", "b/SKILL.md").to_string()
}

/// Escape control characters (such as ESC and CR) and hidden Unicode characters
/// before rendering approval diff text so terminals and UI views cannot be
/// spoofed.
fn escape_display_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c == '\n' || c == '\t' {
            out.push(c);
        } else if c.is_control() || super::skills::hidden_char(c) {
            use std::fmt::Write;
            let _ = write!(&mut out, "\\u{{{:04X}}}", c as u32);
        } else {
            out.push(c);
        }
    }
    out
}

/// Format a human-readable summary of `member_diff`, source changes, pin
/// advances, and `skill_md_diff` for `ApprovalRow::display`
/// (`approval_pending`, `approvals::get`, and Inbox UI).
pub(crate) fn approval_display(
    _c: &Connection,
    approval_org: &str,
    payload: &Value,
) -> UaResult<Option<Value>> {
    if payload["action"].as_str() != Some("publish") {
        return Ok(None);
    }
    let org = payload["org_id"].as_str().unwrap_or(ua_core::DEFAULT_ORG);
    if org != approval_org {
        return Ok(None);
    }
    let member_diff = payload.get("member_diff");
    let pin_advance = match (payload["source_pinned_sha"].as_str(), payload["new_sha"].as_str()) {
        (Some(pin), Some(new)) if pin != new => Some((pin, new)),
        _ => None,
    };
    if member_diff.is_none() && pin_advance.is_none() {
        return Ok(None);
    }

    let mut lines: Vec<String> = Vec::new();
    let source_changed = payload["source_changed"].as_bool().unwrap_or(false);
    if source_changed {
        let skill_name = payload["name"].as_str().unwrap_or("?");
        lines.push(format!(
            "WARNING: SOURCE CHANGED — a different repository or path is claiming existing skill {skill_name:?}"
        ));
    }
    if let Some(prev_v) = payload["previous_version"].as_i64() {
        let prev_hash = payload["previous_content_hash"].as_str().unwrap_or("");
        let new_hash = payload["content_hash"].as_str().unwrap_or("");
        lines.push(format!("Upgrade from v{prev_v} ({prev_hash}) to new revision ({new_hash})"));
    }
    if let Some((pin, new)) = pin_advance {
        lines.push(format!("Pin advance: {pin} \u{2192} {new} (explicit upgrade from tracking_ref tip)"));
    }
    if let Some(prev_src) = payload["previous_source"].as_str() {
        lines.push(format!("Previous source: {prev_src}"));
    }
    if let Some(src) = payload["source"].as_str() {
        lines.push(format!("Source: {src}"));
    }
    if let Some(member_diff) = member_diff {
        lines.push("Members:".into());
        for item in member_diff["added"].as_array().into_iter().flatten() {
            lines.push(format!(
                "+ {} ({} bytes, sha256 {})",
                item["path"].as_str().unwrap_or("?"),
                item["new_bytes"].as_u64().unwrap_or(0),
                item["new_sha256"].as_str().unwrap_or("?"),
            ));
        }
        for item in member_diff["removed"].as_array().into_iter().flatten() {
            lines.push(format!(
                "- {} ({} bytes, sha256 {})",
                item["path"].as_str().unwrap_or("?"),
                item["old_bytes"].as_u64().unwrap_or(0),
                item["old_sha256"].as_str().unwrap_or("?"),
            ));
        }
        for item in member_diff["modified"].as_array().into_iter().flatten() {
            lines.push(format!(
                "~ {} ({} -> {} bytes, sha256 {} -> {})",
                item["path"].as_str().unwrap_or("?"),
                item["old_bytes"].as_u64().unwrap_or(0),
                item["new_bytes"].as_u64().unwrap_or(0),
                item["old_sha256"].as_str().unwrap_or("?"),
                item["new_sha256"].as_str().unwrap_or("?"),
            ));
        }
        for item in member_diff["unchanged"].as_array().into_iter().flatten() {
            lines.push(format!(
                "  {} (unchanged, {} bytes)",
                item["path"].as_str().unwrap_or("?"),
                item["bytes"].as_u64().unwrap_or(0),
            ));
        }
    }
    let skill_md_diff = payload["skill_md_diff"].as_str().unwrap_or_default();
    if !skill_md_diff.is_empty() {
        lines.push(String::new());
        lines.push(skill_md_diff.trim_end().to_string());
    }
    let diff_text = escape_display_text(&lines.join("\n"));
    let mut lines_added = 0usize;
    let mut lines_removed = 0usize;
    let mut in_hunk = false;
    for l in skill_md_diff.lines() {
        if l.starts_with("@@ ") {
            in_hunk = true;
        } else if in_hunk {
            if l.starts_with('+') {
                lines_added += 1;
            } else if l.starts_with('-') {
                lines_removed += 1;
            }
        }
    }
    let mut out = json!({
        "previous_version": payload["previous_version"],
        "previous_content_hash": payload["previous_content_hash"],
        "previous_source": payload["previous_source"],
        "source_changed": source_changed,
        "lines_added": lines_added,
        "lines_removed": lines_removed,
        "diff": diff_text,
    });
    if let Some(diff) = member_diff {
        out["member_diff"] = diff.clone();
    }
    if let Some((pin, new)) = pin_advance {
        out["source_pinned_sha"] = json!(pin);
        out["new_sha"] = json!(new);
    }
    Ok(Some(out))
}

/// What a publish approval shows and binds: the organization, the full staged
/// `SKILL.md` (at most 64 KiB), its hash, the review's findings, for staged
/// packages the canonical manifest (every file's path, size, hash and mode)
/// plus every supporting file's full text (within `MAX_APPROVAL_TEXT_BYTES`),
/// Git provenance and `source_id` / `source_pinned_sha` when imported from a
/// Git source, and on upgrade the member diff, `previous_source`,
/// `source_changed`, and `SKILL.md` unified diff against the latest published
/// version (§5).
fn staged_payload(c: &Connection, org: &str, s: &Staged) -> UaResult<Value> {
    let members = verify_and_decode(
        &s.content,
        &s.content_hash,
        s.package_manifest.as_deref(),
        s.package_payload.as_deref(),
    )?;
    let mut payload = json!({
        "action": "publish",
        "org_id": org,
        "staging_id": s.id,
        "name": s.name,
        "content_hash": s.content_hash,
        "content": s.content,
        "review_findings": s.findings,
    });
    if let Some(sid) = &s.source_id {
        payload["source_id"] = json!(sid);
        let pinned: Option<String> = c
            .query_row(
                "SELECT pinned_sha FROM skill_sources WHERE org_id = ?1 AND id = ?2",
                params![org, sid],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(pin) = pinned {
            payload["source_pinned_sha"] = json!(pin);
        }
    }
    if let Some((canonical_url, new_sha, repo_path)) = parse_git_provenance(&s.source) {
        payload["source"] = json!(s.source);
        payload["canonical_url"] = json!(canonical_url);
        payload["new_sha"] = json!(new_sha);
        payload["repo_path"] = json!(repo_path);
    }
    if let Some(m_str) = &s.package_manifest {
        let manifest: Value =
            serde_json::from_str(m_str).map_err(|_| UaError::conflict("staged skill manifest is corrupt"))?;
        let mut supporting_text = 0usize;
        let mut package_files = Vec::new();
        for member in &members {
            if member.path == "SKILL.md" {
                continue;
            }
            if let Some(text) = member.text() {
                supporting_text = supporting_text.saturating_add(text.len());
                if supporting_text > MAX_APPROVAL_TEXT_BYTES {
                    return Err(UaError::invalid(format!(
                        "supporting text files exceed the {MAX_APPROVAL_TEXT_BYTES}-byte approval review limit"
                    )));
                }
            }
            package_files.push(member.to_approval_json());
        }
        payload["package_manifest"] = manifest;
        payload["package_files"] = Value::Array(package_files);
    }
    if let Some(prev) = load_version_raw_verified(c, org, &s.name, None)?
        && prev.public["content_hash"].as_str() != Some(s.content_hash.as_str())
    {
        let prev_md = prev.public["content"].as_str().unwrap_or_default();
        let prev_ver = prev.public["version"].as_i64().unwrap_or_default();
        let prev_source_id: Option<String> = c
            .query_row(
                "SELECT source_id FROM skill_publish_staging \
                 WHERE org_id = ?1 AND name = ?2 AND published_version = ?3 \
                 ORDER BY created_at DESC LIMIT 1",
                params![org, s.name, prev_ver],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let source_id_changed = match (&prev_source_id, &s.source_id) {
            (Some(a), Some(b)) => a != b,
            _ => false,
        };
        let source_changed = source_id_changed
            || match (parse_git_provenance(&prev.source), parse_git_provenance(&s.source)) {
                (Some((p_url, _, p_path)), Some((n_url, _, n_path))) => p_url != n_url || p_path != n_path,
                (None, None) => false,
                _ => true,
            };
        payload["previous_version"] = prev.public["version"].clone();
        payload["previous_content_hash"] = prev.public["content_hash"].clone();
        payload["previous_source"] = json!(prev.source);
        payload["source_changed"] = json!(source_changed);
        payload["member_diff"] = compute_member_diff(&prev.members, &members);
        payload["skill_md_diff"] = json!(compute_skill_md_diff(prev_md, &s.content));
        if parse_git_provenance(&s.source).is_some() || parse_git_provenance(&prev.source).is_some() {
            payload["previous_sha"] = match parse_git_provenance(&prev.source) {
                Some((_, old_sha, _)) => json!(old_sha),
                None => Value::Null,
            };
        }
    }
    Ok(payload)
}

fn existing_version(c: &Connection, org: &str, name: &str, hash: &str) -> UaResult<Option<Value>> {
    let raw = c
        .query_row(
            &format!(
                "SELECT {FULL_COLS} FROM skill_versions WHERE org_id = ?1 AND name = ?2 AND content_hash = ?3 \
                 ORDER BY version DESC LIMIT 1"
            ),
            params![org, name, hash],
            raw_version_row,
        )
        .optional()?;
    let Some(raw) = raw else {
        return Ok(None);
    };
    verify_and_decode(
        &raw.content,
        &raw.content_hash,
        raw.manifest_raw.as_deref(),
        raw.payload_raw.as_deref(),
    )?;
    let mut public = raw.public;
    if let Some(obj) = public.as_object_mut() {
        obj.remove("content");
    }
    Ok(Some(public))
}

/// Screen, manifest, stage into `skill_publish_staging`, and park a one-time
/// human publish approval for an already-captured package (`members`).
/// Shared by D1 workspace `publish {name, path}` and D2b `source_import`.
pub(super) fn stage_members(
    ctx: &ToolCtx,
    who: &str,
    name: String,
    source_provenance: String,
    source_id: Option<String>,
    members: BTreeMap<String, PackageMember>,
    mut review: Value,
) -> UaResult<Value> {
    let md = members.get("SKILL.md").ok_or_else(|| UaError::invalid("skill package is missing SKILL.md"))?;
    if md.bytes.contains(&0) {
        return Err(UaError::invalid("SKILL.md must not contain NUL bytes"));
    }
    let text = std::str::from_utf8(&md.bytes)
        .map_err(|_| UaError::invalid("SKILL.md must be valid UTF-8"))?
        .to_string();
    let support_findings = audit_supporting_files(&members)?;
    if !support_findings.is_empty() {
        if let Some(arr) = review["findings"].as_array_mut() {
            arr.extend(support_findings.iter().cloned());
        }
        if let Some(summary) = review["summary"].as_object_mut() {
            for f in &support_findings {
                if let Some(sev) = f["severity"].as_str()
                    && let Some(count) = summary.get_mut(sev)
                {
                    *count = json!(count.as_u64().unwrap_or(0) + 1);
                }
            }
        }
        if support_findings.iter().any(|f| f["severity"] == "high") {
            review["status"] = json!("fail");
        } else if support_findings.iter().any(|f| f["severity"] == "medium") && review["status"] == "pass" {
            review["status"] = json!("warn");
        }
    }
    if review["status"] == "fail" {
        return Ok(json!({ "ok": false, "blocked": true, "name": name, "review": review }));
    }
    if let Some(fm) = frontmatter(&text)
        && let Some(fm_name) = fm.get("name").and_then(Value::as_str)
        && fm_name != name
    {
        return Err(UaError::invalid(format!(
            "publish name {name:?} does not match the SKILL.md frontmatter name {fm_name:?}"
        )));
    }
    let manifest = build_manifest(&members);
    let manifest_json = py_dumps(&manifest, None);
    let payload_json = encode_payload(&members);
    let hash = package_hash(&manifest);
    let findings: Vec<Value> = review["findings"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|f| {
            let mut out = json!({
                "rule": f["rule"],
                "severity": f["severity"],
                "message": f["message"],
                "line": f["line"],
            });
            for key in ["path", "bytes", "sha256"] {
                if let Some(v) = f.get(key)
                    && !v.is_null()
                {
                    out[key] = v.clone();
                }
            }
            out
        })
        .collect();
    let caller = ctx.caller.clone();
    let cfg = ctx.hub.cfg().clone();
    let who = who.to_string();
    let org = ctx.caller.org_id.as_str();
    ctx.hub.db().write(|tx| {
        ua_store::org::require_active_org(tx, org, "the skill registry was not changed")?;
        // M1: re-check source revocation inside the write transaction so a
        // revoke racing an in-flight fetch still blocks staging.
        if let Some(sid) = source_id.as_deref() {
            active_source_pinned_sha(tx, org, sid, "import")?;
        }
        // §6: re-importing or re-publishing a yanked content_hash is refused,
        // never idempotent.
        if let Some((y_name, y_ver)) = find_yanked_hash(tx, org, &hash)? {
            return Err(UaError::conflict_code(
                "yanked",
                format!(
                    "content_hash {hash} matches yanked skill {y_name:?} v{y_ver}; \
                     re-importing or re-publishing a yanked revision is refused"
                ),
            ));
        }
        if let Some(skill) = existing_version(tx, org, &name, &hash)? {
            return Ok(json!({ "ok": true, "idempotent": true, "skill": skill, "review": review }));
        }
        let reuse: Option<String> = tx
            .query_row(
                "SELECT id FROM skill_publish_staging WHERE org_id = ?1 AND name = ?2 AND content_hash = ?3 \
                 AND source = ?4 AND COALESCE(source_id, '') = COALESCE(?5, '') AND requested_by = ?6 \
                 AND published_version IS NULL ORDER BY created_at DESC LIMIT 1",
                params![org, name, hash, source_provenance, source_id, who],
                |r| r.get(0),
            )
            .optional()?;
        let id = match reuse {
            Some(id) => id,
            None => {
                let id = format!("sk-{}", &uuid::Uuid::new_v4().simple().to_string()[..16]);
                tx.execute(
                    "INSERT INTO skill_publish_staging (org_id, id, name, content, content_hash, source, \
                     source_id, findings_json, requested_by, created_at, package_manifest, package_payload) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                    params![
                        org,
                        id,
                        name,
                        text,
                        hash,
                        source_provenance,
                        source_id,
                        json!(findings).to_string(),
                        who,
                        ua_core::time::now(),
                        manifest_json,
                        payload_json
                    ],
                )?;
                id
            }
        };
        let staged = load_staged(tx, org, &id)?.ok_or_else(|| UaError::internal("staged row vanished"))?;
        let approval_payload = staged_payload(tx, org, &staged)?;
        let state = approvals::request(tx, &cfg, &caller, GATE, &approval_payload)?;
        let mut resp = json!({
            "ok": false,
            "status": format!("approval_{}", state.status()),
            "approval_id": state.approval_id(),
            "staging_id": id,
            "name": name,
            "content_hash": hash,
            "source": source_provenance,
            "package_manifest": manifest,
            "review": review,
            "next": "once a human approves, call publish {staging_id}; the staged copy is published, not the source",
        });
        if let Some(sid) = &source_id {
            resp["source_id"] = json!(sid);
        }
        if let Some(diff) = approval_payload.get("member_diff") {
            resp["previous_version"] = approval_payload["previous_version"].clone();
            resp["member_diff"] = diff.clone();
        }
        Ok(resp)
    })
}

/// `publish {name, path}`: review the skill, copy every file into the hub's
/// staging table and ask for the approval. It never publishes; after approval,
/// `publish {staging_id}` versions the staged copy without reading the
/// workspace again.
fn stage(ctx: &ToolCtx, who: &str, name: Option<String>, path: &str) -> UaResult<Value> {
    if !ctx.allows_tool("fs_read") {
        return Err(UaError::denied(
            "profile_denied",
            "staging a workspace skill reads the workspace and requires read access",
        ));
    }
    let name = check_name(name.as_deref().unwrap_or_default())?;
    let (sb_root, parts) = workspace_relative(ctx, path)?;
    let (dir_name, rel_md, members) = install_fs::capture_workspace_skill(&sb_root, &parts, path)?;
    let md_text = std::str::from_utf8(&members["SKILL.md"].bytes)
        .map_err(|_| UaError::invalid("SKILL.md must be valid UTF-8"))?;
    let member_paths: BTreeSet<String> = members.keys().cloned().collect();
    let review = super::skills::review_in_memory(&dir_name, md_text, &member_paths, "info");
    stage_members(ctx, who, name, rel_md, None, members, review)
}

/// `publish {staging_id}`: version the staged copy behind its approval.
fn publish_staged(ctx: &ToolCtx, who: &str, id: &str) -> UaResult<Value> {
    let org = ctx.caller.org_id.as_str();
    ctx.hub
        .db()
        .write(|tx| {
            ua_store::org::require_active_org(tx, org, "the skill registry was not changed")?;
            // Another organization's staged copy answers exactly as a missing one.
            let missing = || UaError::not_found(format!("no staged publish {id:?} of yours"));
            let staged = load_staged(tx, org, id.trim())?.ok_or_else(missing)?;
            if staged.requested_by != who {
                return Err(missing());
            }
            // M1: if this staged import came from a Git source, refuse publishing
            // if that source has been revoked since staging.
            if let Some(sid) = staged.source_id.as_deref() {
                active_source_pinned_sha(tx, org, sid, "publish")?;
            }
            verify_and_decode(
                &staged.content,
                &staged.content_hash,
                staged.package_manifest.as_deref(),
                staged.package_payload.as_deref(),
            )?;
            // §6: if this content_hash was yanked (including between stage and
            // publish), refuse instead of returning idempotent or publishing.
            if let Some((y_name, y_ver)) = find_yanked_hash(tx, org, &staged.content_hash)? {
                return Err(UaError::conflict_code(
                    "yanked",
                    format!(
                        "content_hash {} matches yanked skill {y_name:?} v{y_ver}; \
                         re-publishing a yanked revision is refused",
                        staged.content_hash
                    ),
                ));
            }
            if let Some(skill) = existing_version(tx, org, &staged.name, &staged.content_hash)? {
                return Ok(Ok(json!({ "ok": true, "idempotent": true, "skill": skill })));
            }
            if staged.published_version.is_some() {
                return Err(UaError::conflict("this staged publish was already used"));
            }
            let approval_payload = staged_payload(tx, org, &staged)?;
            if let Some(approval) = gate(tx, ctx, &approval_payload)? {
                return Ok(Err(approval));
            }
            let next: i64 = tx.query_row(
                "SELECT COALESCE(MAX(version), 0) + 1 FROM skill_versions WHERE org_id = ?1 AND name = ?2",
                params![org, staged.name],
                |r| r.get(0),
            )?;
            let now = ua_core::time::now();
            tx.execute(
                "INSERT INTO skill_versions (org_id, name, version, content_hash, source, content, \
                 published_by, published_at, package_manifest, package_payload) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    org,
                    staged.name,
                    next,
                    staged.content_hash,
                    staged.source,
                    staged.content,
                    who,
                    now,
                    staged.package_manifest,
                    staged.package_payload
                ],
            )?;
            tx.execute(
                "UPDATE skill_publish_staging SET published_version = ?3 WHERE org_id = ?1 AND id = ?2",
                params![org, staged.id, next],
            )?;
            emit(
                tx,
                org,
                "skill.published",
                json!({
                    "name": ledger_text(org, &staged.name),
                    "version": next,
                    "content_hash": ledger_text(org, &staged.content_hash),
                    "source": ledger_text(org, &staged.source),
                    "staging_id": staged.id,
                    "published_at": now,
                }),
                who,
            )?;
            let skill = tx.query_row(
                &format!(
                    "SELECT {LIST_COLS} FROM skill_versions WHERE org_id = ?1 AND name = ?2 AND version = ?3"
                ),
                params![org, staged.name, next],
                version_row,
            )?;
            Ok(Ok(json!({ "ok": true, "idempotent": false, "skill": skill })))
        })
        .and_then(pending)
}

#[cfg(test)]
pub(super) fn publish_staged_for_test(ctx: &ToolCtx, who: &str, id: &str) -> UaResult<Value> {
    publish_staged(ctx, who, id)
}

fn publish(ctx: &ToolCtx, p: PublishParams) -> UaResult<Value> {
    let who = operator(ctx, "publishing a skill")?;
    match (p.staging_id.as_deref(), p.path.as_deref()) {
        (Some(id), None) => publish_staged(ctx, &who, id),
        (None, Some(path)) => stage(ctx, &who, p.name, path),
        _ => Err(UaError::invalid(
            "publish takes {name, path} to stage and request approval, or {staging_id} to publish an approved \
             staged copy",
        )),
    }
}

fn list(ctx: &ToolCtx, p: ListParams) -> UaResult<Value> {
    let name = p.name.filter(|n| !n.trim().is_empty());
    let org = ctx.caller.org_id.as_str();
    ctx.hub.db().read(|c| {
        let mut stmt = c.prepare(
            "SELECT sv.id, sv.name, sv.version, sv.content_hash, sv.source, sv.published_by, \
                    sv.published_at, sv.package_manifest, \
                    (SELECT y.yanked_at FROM skill_version_yanks y \
                     WHERE y.org_id = sv.org_id \
                       AND ((y.name = sv.name AND y.version = sv.version) OR y.content_hash = sv.content_hash) \
                     ORDER BY (y.name = sv.name AND y.version = sv.version) DESC, y.yanked_at DESC \
                     LIMIT 1) AS yanked_at, \
                    (SELECT y.reason FROM skill_version_yanks y \
                     WHERE y.org_id = sv.org_id \
                       AND ((y.name = sv.name AND y.version = sv.version) OR y.content_hash = sv.content_hash) \
                     ORDER BY (y.name = sv.name AND y.version = sv.version) DESC, y.yanked_at DESC \
                     LIMIT 1) AS yank_reason \
             FROM skill_versions sv \
             WHERE sv.org_id = ?1 AND (?2 IS NULL OR sv.name = ?2) \
             ORDER BY sv.name, sv.version DESC",
        )?;
        let skills = stmt
            .query_map(params![org, name], |r| {
                let mut v = version_row(r)?;
                let yanked_at: Option<String> = r.get(8)?;
                let yank_reason: Option<String> = r.get(9)?;
                v["yanked"] = json!(yanked_at.is_some());
                if let Some(at) = yanked_at {
                    v["yanked_at"] = json!(at);
                    if let Some(reason) = yank_reason {
                        v["yank_reason"] = json!(reason);
                    }
                }
                Ok(v)
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(json!({ "skills": skills }))
    })
}

fn get(ctx: &ToolCtx, p: GetParams) -> UaResult<Value> {
    let version = positive(p.version)?;
    ctx.hub
        .db()
        .read(|c| load_version(c, &ctx.caller.org_id, &p.name, version))?
        .map(|loaded| loaded.public)
        .ok_or_else(|| UaError::not_found(format!("unknown skill: {:?}", p.name)))
}

fn assign(ctx: &ToolCtx, p: AssignParams) -> UaResult<Value> {
    let who = operator(ctx, "assigning a skill")?;
    assign_as(ctx, who, p)
}

/// `assign` for `who`, an operator of the caller's organization.
fn assign_as(ctx: &ToolCtx, who: String, p: AssignParams) -> UaResult<Value> {
    let name = check_name(p.skill_name.as_deref().or(p.name.as_deref()).unwrap_or_default())?;
    let ttype = check_target_type(p.target_type.as_deref())?;
    let raw_target = p.target.trim().to_string();
    if raw_target.is_empty() {
        return Err(UaError::invalid("target is required"));
    }
    let pin = positive(p.version)?;
    let org = ctx.caller.org_id.as_str();
    ctx.hub.db().write(|tx| {
        ua_store::org::require_active_org(tx, org, "the skill registry was not changed")?;
        // Resolve the target profile inside the write transaction so a
        // concurrent `profile_definition_delete` (including between approval
        // parking and commit) cannot leave a dangling profile assignment.
        let target = if ttype == "profile" {
            profile_target_on_conn(&ctx.hub, tx, org, &raw_target)?
        } else {
            raw_target.clone()
        };
        // The approved version is always the pin: a later version reaches
        // nobody until it is assigned (and approved) itself.
        let found: Option<(i64, String)> = match pin {
            Some(v) => tx
                .query_row(
                    "SELECT version, content_hash FROM skill_versions \
                     WHERE org_id = ?1 AND name = ?2 AND version = ?3",
                    params![org, name, v],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?,
            None => tx
                .query_row(
                    "SELECT version, content_hash FROM skill_versions WHERE org_id = ?1 AND name = ?2 \
                     ORDER BY version DESC LIMIT 1",
                    params![org, name],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?,
        };
        let Some((pin, hash)) = found else {
            return Err(match pin {
                Some(v) => UaError::not_found(format!("unknown version {v} for skill {name:?}")),
                None => UaError::not_found(format!("skill {name:?} has no published version yet")),
            });
        };
        // §6: a yanked version (or any version carrying a yanked content_hash)
        // can never be assigned.
        if is_version_yanked(tx, org, &name, pin)? || find_yanked_hash(tx, org, &hash)?.is_some() {
            return Err(UaError::conflict_code(
                "yanked",
                format!("skill {name:?} v{pin} has been yanked and cannot be assigned"),
            ));
        }
        // The skill rides into the harness of every node of this agent or
        // profile: a human approves the assignment of this content first.
        // The payload binds the organization, so a pass is never consumed
        // across organizations.
        let payload = json!({
            "action": "assign",
            "org_id": org,
            "skill_name": name,
            "target_type": ttype,
            "target": target,
            "version": pin,
            "content_hash": hash,
        });
        if let Some(id) = gate(tx, ctx, &payload)? {
            return Ok(Err(id));
        }
        let now = ua_core::time::now();
        tx.execute(
            "INSERT INTO skill_assignments (org_id, skill_name, target_type, target, pinned_version, assigned_by, \
             assigned_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
             ON CONFLICT(org_id, skill_name, target_type, target) DO UPDATE SET \
             pinned_version = excluded.pinned_version, assigned_by = excluded.assigned_by, \
             assigned_at = excluded.assigned_at",
            params![org, name, ttype, target, pin, who, now],
        )?;
        emit(
            tx,
            org,
            "skill.assigned",
            json!({
                "name": ledger_text(org, &name),
                "target_type": ttype,
                "target": ledger_text(org, &target),
                "version": pin,
            }),
            &who,
        )?;
        let row = tx.query_row(
            &format!(
                "SELECT {ASSIGN_COLS} FROM skill_assignments \
                 WHERE org_id = ?1 AND skill_name = ?2 AND target_type = ?3 AND target = ?4"
            ),
            params![org, name, ttype, target],
            assignment_row,
        )?;
        Ok(Ok(json!({ "assignment": row })))
    })
    .and_then(pending)
}

fn unassign(ctx: &ToolCtx, p: AssignParams) -> UaResult<Value> {
    let who = operator(ctx, "unassigning a skill")?;
    unassign_as(ctx, who, p)
}

/// `unassign` for `who`, an operator of the caller's organization.
fn unassign_as(ctx: &ToolCtx, who: String, p: AssignParams) -> UaResult<Value> {
    let name = check_name(p.skill_name.as_deref().or(p.name.as_deref()).unwrap_or_default())?;
    let ttype = check_target_type(p.target_type.as_deref())?;
    let target = p.target.trim().to_string();
    if target.is_empty() {
        return Err(UaError::invalid("target is required"));
    }
    // Unassigning is idempotent and also clears a profile's rows stored
    // under its legacy name.
    let targets = if ttype == "profile" { profile_keys(&target) } else { vec![target.clone()] };
    let org = ctx.caller.org_id.as_str();
    ctx.hub
        .db()
        .write(|tx| {
            ua_store::org::require_active_org(tx, org, "the skill registry was not changed")?;
            let mut present = 0;
            for t in &targets {
                present += tx.query_row(
                    "SELECT COUNT(*) FROM skill_assignments \
                     WHERE org_id = ?1 AND skill_name = ?2 AND target_type = ?3 AND target = ?4",
                    params![org, name, ttype, t],
                    |r| r.get::<_, i64>(0),
                )?;
            }
            if present == 0 {
                return Ok(Ok(json!({ "removed": false })));
            }
            // Removing a skill changes what every node of the target is served:
            // a human approves it too.
            let payload = json!({
                "action": "unassign",
                "org_id": org,
                "skill_name": name,
                "target_type": ttype,
                "target": target,
            });
            if let Some(id) = gate(tx, ctx, &payload)? {
                return Ok(Err(id));
            }
            let mut removed = 0;
            for t in &targets {
                removed += tx.execute(
                    "DELETE FROM skill_assignments \
                     WHERE org_id = ?1 AND skill_name = ?2 AND target_type = ?3 AND target = ?4",
                    params![org, name, ttype, t],
                )?;
            }
            if removed > 0 {
                emit(
                    tx,
                    org,
                    "skill.unassigned",
                    json!({
                        "name": ledger_text(org, &name),
                        "target_type": ttype,
                        "target": ledger_text(org, &target),
                    }),
                    &who,
                )?;
            }
            Ok(Ok(json!({ "removed": removed > 0 })))
        })
        .and_then(pending)
}

fn resolve_action(ctx: &ToolCtx, p: ResolveParams) -> UaResult<Value> {
    let who = author(ctx)?;
    let label = p.agent_label.trim().to_string();
    if label != who
        && !Authz::new(ctx.hub.cfg()).holds(
            &ctx.caller,
            &[Authority::Operator, Authority::LifecycleOperator],
            &ctx.caller.org_id,
        )
        && !ctx.org_operator(&ctx.caller.org_id)?
    {
        return Err(UaError::denied(
            "not_own_agent",
            "resolve shows the caller's own skills; an operator may resolve any agent's",
        ));
    }
    let raw_profile = p.profile.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    let org = ctx.caller.org_id.as_str();
    let (profile, skills) = ctx.hub.db().read(|c| {
        let profile = match raw_profile.as_deref() {
            Some(raw) => Some(profile_target_on_conn(&ctx.hub, c, org, raw)?),
            None if label.is_empty() => None,
            None => Some(default_profile_on_conn(&ctx.hub, c, org, &label).as_str().to_string()),
        };
        let skills = resolve(c, org, &label, profile.as_deref())?;
        Ok((profile, skills))
    })?;
    let skills: Vec<Value> = skills
        .into_iter()
        .map(|s| {
            json!({
                "name": s.name,
                "version": s.version,
                "hash": s.hash,
                "via": s.via,
                "content": s.content.chars().take(CONTENT_CAP).collect::<String>(),
                "package_manifest": s.package_manifest,
                "files": s.files.iter().map(PackageMember::to_wire_json).collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(json!({ "agent_label": label, "profile": profile, "skills": skills }))
}

/// Normalize imported Python-hub `0o755` modes to `0o644` when computing the
/// drift comparison hash, because `capture_package` never honours on-disk
/// execute bits and always records `0o644`. Stored `content_hash` values are
/// unchanged; this prevents imported executable packages from reading as
/// permanently stale when on-disk file bytes match.
fn drift_compare_hash(stored_hash: &str, manifest: Option<&Value>) -> String {
    let Some(m) = manifest else {
        return stored_hash.to_string();
    };
    let Some(files) = m["files"].as_array() else {
        return stored_hash.to_string();
    };
    if !files.iter().any(|f| f["mode"].as_u64().is_some_and(|mode| mode != MODE_FILE)) {
        return stored_hash.to_string();
    }
    let mut normalized = m.clone();
    if let Some(items) = normalized["files"].as_array_mut() {
        for item in items {
            item["mode"] = json!(MODE_FILE);
        }
    }
    package_hash(&normalized)
}

fn drift(ctx: &ToolCtx, p: DriftParams) -> UaResult<Value> {
    let who = author(ctx)?;
    if !ctx.allows_tool("fs_read") {
        return Err(UaError::denied(
            "profile_denied",
            "checking skill drift reads the workspace and requires read access",
        ));
    }
    let label = p.agent_label.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    if let Some(ref l) = label
        && l != &who
        && !Authz::new(ctx.hub.cfg()).holds(
            &ctx.caller,
            &[Authority::Operator, Authority::LifecycleOperator],
            &ctx.caller.org_id,
        )
    {
        return Err(UaError::denied(
            "not_own_agent",
            "drift with agent_label checks the caller's own skills; an operator may check any agent's",
        ));
    }
    let (sb_root, parts) = workspace_relative(ctx, &p.surface_dir)?;
    let on_disk = install_fs::scan_workspace_drift(&sb_root, &parts, &p.surface_dir)?;
    let raw_profile = p.profile.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    // The registry side: every skill's latest non-yanked version (excluding
    // both exact `(name, version)` yanks and hash-yanked twins), any yanked
    // versions (so installed-but-yanked skills are flagged rather than called
    // unregistered), and with an agent the versions it resolves to (pins honoured).
    let org = ctx.caller.org_id.as_str();
    let (all_latest, yanked_rows, resolved) = ctx.hub.db().read(|c| {
        let profile = match (raw_profile.as_deref(), &label) {
            (Some(raw), _) => Some(profile_target_on_conn(&ctx.hub, c, org, raw)?),
            (None, Some(l)) => {
                Some(default_profile_on_conn(&ctx.hub, c, org, l).as_str().to_string())
            }
            (None, None) => None,
        };
        let mut stmt = c.prepare(
            "SELECT sv.name, sv.version, sv.content_hash, sv.package_manifest \
             FROM skill_versions sv \
             WHERE sv.org_id = ?1 \
               AND NOT EXISTS ( \
                   SELECT 1 FROM skill_version_yanks y \
                   WHERE y.org_id = sv.org_id \
                     AND ((y.name = sv.name AND y.version = sv.version) OR y.content_hash = sv.content_hash) \
               ) \
               AND sv.version = ( \
                   SELECT MAX(sv2.version) FROM skill_versions sv2 \
                   WHERE sv2.org_id = sv.org_id AND sv2.name = sv.name \
                     AND NOT EXISTS ( \
                         SELECT 1 FROM skill_version_yanks y2 \
                         WHERE y2.org_id = sv2.org_id \
                           AND ((y2.name = sv2.name AND y2.version = sv2.version) OR y2.content_hash = sv2.content_hash) \
                     ) \
               )",
        )?;
        let rows = stmt
            .query_map([org], |r| {
                let name: String = r.get(0)?;
                let version: i64 = r.get(1)?;
                let hash: String = r.get(2)?;
                let manifest: Option<String> = r.get(3)?;
                let manifest = manifest.and_then(|s| serde_json::from_str::<Value>(&s).ok());
                let cmp = drift_compare_hash(&hash, manifest.as_ref());
                Ok((name, version, hash, cmp))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut y_stmt = c.prepare(
            "SELECT y.name, y.version, y.content_hash, y.yanked_at, y.reason, sv.package_manifest \
             FROM skill_version_yanks y \
             LEFT JOIN skill_versions sv \
               ON sv.org_id = y.org_id AND sv.name = y.name AND sv.version = y.version \
             WHERE y.org_id = ?1 \
             ORDER BY y.version DESC",
        )?;
        let yanked_rows = y_stmt
            .query_map([org], |r| {
                let name: String = r.get(0)?;
                let version: i64 = r.get(1)?;
                let hash: String = r.get(2)?;
                let yanked_at: String = r.get(3)?;
                let reason: Option<String> = r.get(4)?;
                let manifest: Option<String> = r.get(5)?;
                let manifest = manifest.and_then(|s| serde_json::from_str::<Value>(&s).ok());
                let cmp = drift_compare_hash(&hash, manifest.as_ref());
                Ok((name, version, hash, cmp, yanked_at, reason))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let resolved = match &label {
            Some(l) => Some(resolve(c, org, l, profile.as_deref())?),
            None => None,
        };
        Ok((rows, yanked_rows, resolved))
    })?;
    let mut yanked_by_name: BTreeMap<String, (i64, String, Option<String>)> = BTreeMap::new();
    let mut yanked_by_hash: BTreeMap<String, (String, i64, String, Option<String>)> = BTreeMap::new();
    for (y_name, y_ver, y_hash, y_cmp, y_at, y_reason) in yanked_rows {
        yanked_by_name.entry(y_name.clone()).or_insert_with(|| (y_ver, y_at.clone(), y_reason.clone()));
        yanked_by_hash
            .entry(y_cmp)
            .or_insert_with(|| (y_name.clone(), y_ver, y_at.clone(), y_reason.clone()));
        yanked_by_hash.entry(y_hash).or_insert((y_name, y_ver, y_at, y_reason));
    }
    let latest_all: BTreeMap<String, (i64, String, String)> =
        all_latest.into_iter().map(|(n, v, h, cmp)| (n, (v, h, cmp))).collect();
    let scoped = resolved.is_some();
    let latest: BTreeMap<String, (i64, String, String)> = match &resolved {
        Some(list) => list
            .iter()
            .map(|s| {
                let cmp = drift_compare_hash(&s.hash, s.package_manifest.as_ref());
                (s.name.clone(), (s.version, s.hash.clone(), cmp))
            })
            .collect(),
        None => latest_all.clone(),
    };
    let mut names: BTreeSet<String> = on_disk.keys().cloned().collect();
    names.extend(latest.keys().cloned());
    let (mut missing, mut stale, mut unregistered, mut unassigned, mut synced, mut yanked) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for name in names {
        let disk = on_disk.get(&name);
        let reg = latest.get(&name);
        match (disk, reg) {
            (None, Some((v, _, _))) => missing.push(json!({ "name": name, "registry_version": v })),
            (None, None) => {}
            (Some(h), None) => {
                if let Some((y_skill, y_ver, y_at, y_reason)) = yanked_by_hash.get(h) {
                    yanked.push(json!({
                        "name": name,
                        "on_disk_hash": h,
                        "yanked_skill": y_skill,
                        "yanked_version": y_ver,
                        "yanked_at": y_at,
                        "reason": y_reason,
                    }));
                } else if !latest_all.contains_key(&name)
                    && let Some((y_ver, y_at, y_reason)) = yanked_by_name.get(&name)
                {
                    yanked.push(json!({
                        "name": name,
                        "on_disk_hash": h,
                        "yanked_skill": name,
                        "yanked_version": y_ver,
                        "yanked_at": y_at,
                        "reason": y_reason,
                    }));
                } else {
                    match (scoped, latest_all.get(&name)) {
                        (true, Some((v, _, _))) => {
                            unassigned
                                .push(json!({ "name": name, "on_disk_hash": h, "registry_version": v }));
                        }
                        _ => unregistered.push(json!({ "name": name, "on_disk_hash": h })),
                    }
                }
            }
            (Some(h), Some((v, rh, cmp))) if h != cmp => {
                if let Some((y_skill, y_ver, y_at, y_reason)) = yanked_by_hash.get(h) {
                    yanked.push(json!({
                        "name": name,
                        "on_disk_hash": h,
                        "yanked_skill": y_skill,
                        "yanked_version": y_ver,
                        "yanked_at": y_at,
                        "reason": y_reason,
                        "replacement_version": v,
                    }));
                }
                stale.push(json!({
                    "name": name, "on_disk_hash": h, "registry_hash": rh, "registry_version": v,
                }));
            }
            (Some(_), Some((v, _, _))) => synced.push(json!({ "name": name, "version": v })),
        }
    }
    Ok(json!({
        "root": p.surface_dir,
        "comparison": if label.is_some() { "resolved_assignments" } else { "latest_published" },
        "missing": missing,
        "stale": stale,
        "yanked": yanked,
        "unregistered": unregistered,
        "unassigned": unassigned,
        "synced": synced,
    }))
}

const MAX_YANK_REASON_BYTES: usize = 500;

fn yank(ctx: &ToolCtx, p: YankParams) -> UaResult<Value> {
    let who = human_operator(ctx, "yanking a skill version")?;
    yank_as(ctx, who, p)
}

/// `yank` for `who`, a human operator of the caller's organization
/// (`docs/skill-sources.md` §6). Permanent: writes `skill_version_yanks` and
/// appends `skill.yanked` in the same transaction behind a human approval.
fn yank_as(ctx: &ToolCtx, who: String, p: YankParams) -> UaResult<Value> {
    let name = check_name(&p.name)?;
    let version = positive(Some(p.version))?.unwrap_or(1);
    let reason = match p.reason {
        None => None,
        Some(raw) => {
            if raw.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
                return Err(UaError::invalid("yank reason must not contain control characters"));
            }
            let trimmed = raw.trim().to_string();
            if trimmed.is_empty() {
                None
            } else if trimmed.len() > MAX_YANK_REASON_BYTES {
                return Err(UaError::invalid(format!(
                    "yank reason exceeds the {MAX_YANK_REASON_BYTES}-byte limit"
                )));
            } else {
                Some(trimmed)
            }
        }
    };
    let org = ctx.caller.org_id.as_str();
    ctx.hub
        .db()
        .write(|tx| {
            ua_store::org::require_active_org(tx, org, "the skill registry was not changed")?;
            // Another organization's version answers identically to missing (`not_found`).
            let content_hash: String = tx
                .query_row(
                    "SELECT content_hash FROM skill_versions \
                     WHERE org_id = ?1 AND name = ?2 AND version = ?3",
                    params![org, name, version],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or_else(|| UaError::not_found(format!("unknown version {version} for skill {name:?}")))?;
            if is_version_yanked(tx, org, &name, version)? {
                return Err(UaError::conflict_code(
                    "yanked",
                    format!("skill {name:?} v{version} is already yanked; yanks are permanent"),
                ));
            }
            let payload = json!({
                "action": "yank",
                "org_id": org,
                "name": name,
                "version": version,
                "content_hash": content_hash,
                "reason": reason,
            });
            if let Some(approval_id) = gate(tx, ctx, &payload)? {
                return Ok(Err(approval_id));
            }
            let now = ua_core::time::now();
            tx.execute(
                "INSERT INTO skill_version_yanks (org_id, name, version, content_hash, reason, yanked_by, yanked_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![org, name, version, content_hash, reason, who, now],
            )?;
            emit(
                tx,
                org,
                "skill.yanked",
                json!({
                    "name": ledger_text(org, &name),
                    "version": version,
                    "content_hash": ledger_text(org, &content_hash),
                    "reason": reason.as_deref().map(|r| ledger_text(org, r)).unwrap_or(Value::Null),
                    "yanked_at": now,
                }),
                &who,
            )?;
            Ok(Ok(json!({
                "ok": true,
                "yank": {
                    "name": name,
                    "version": version,
                    "content_hash": content_hash,
                    "reason": reason,
                    "yanked_by": who,
                    "yanked_at": now,
                },
            })))
        })
        .and_then(pending)
}

/// Parse and validate an install `target_dir` relative to the caller's sandbox
/// root BEFORE touching the filesystem: refuses empty paths, NUL bytes,
/// backslashes, `..`, out-of-sandbox absolute paths, non-UTF-8 segments,
/// control characters, and hidden/bidi Unicode code points.
fn parse_install_target_parts(
    sb: &crate::families::workspace::Sandbox,
    raw: &str,
) -> UaResult<(Vec<String>, String)> {
    let raw_t = raw.trim();
    if raw_t.is_empty() || raw_t.contains('\0') || raw_t.contains('\\') {
        return Err(UaError::invalid(format!("unsafe install target_dir {raw:?}")));
    }
    let p = Path::new(raw_t);
    let rel: PathBuf = if p.is_absolute() {
        p.strip_prefix(&sb.root)
            .map_err(|_| {
                UaError::denied("outside_sandbox", format!("target_dir {raw:?} is outside the sandbox"))
            })?
            .to_path_buf()
    } else {
        p.to_path_buf()
    };

    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| UaError::invalid(format!("target_dir {raw:?} contains non-UTF-8")))?;
                if s.is_empty() || s.chars().any(|c| c.is_control() || super::skills::hidden_char(c)) {
                    return Err(UaError::invalid(format!("unsafe install target_dir {raw:?}")));
                }
                parts.push(s.to_string());
            }
            Component::CurDir => {}
            _ => {
                return Err(UaError::denied(
                    "outside_sandbox",
                    format!("target_dir {raw:?} escapes the sandbox"),
                ));
            }
        }
    }
    if parts.is_empty() {
        return Err(UaError::invalid("target_dir must name a directory inside the workspace"));
    }
    let rel_str = parts.join("/");
    Ok((parts, rel_str))
}

/// Apply the hub's workspace safety guards (`guard_inside_root` for hook and
/// dependency directories, plus `guard_configured_hooks_dir` /
/// `guard_configured_hooks` for custom `core.hooksPath`) to `target_dir`,
/// `<target_dir>/<name>`, and every member path before creating any directory
/// or file.
async fn guard_install_paths(
    sb: &crate::families::workspace::Sandbox,
    target_rel: &str,
    shown_target: &str,
    name: &str,
    members: &[PackageMember],
) -> UaResult<()> {
    let target_path = sb.root.join(target_rel);
    let dest_path = target_path.join(name);
    let dest_shown = format!("{shown_target}/{name}");
    ua_core::safety::guard_inside_root(&target_path, &sb.root, shown_target, true)?;
    ua_core::safety::guard_inside_root(&dest_path, &sb.root, &dest_shown, true)?;
    crate::families::workspace::guard_configured_hooks_dir(&target_path, &sb.root, shown_target).await?;
    crate::families::workspace::guard_configured_hooks_dir(&dest_path, &sb.root, &dest_shown).await?;
    for m in members {
        let clean = validate_package_path(&m.path)?;
        let member_path = dest_path.join(&clean);
        let member_shown = format!("{dest_shown}/{clean}");
        ua_core::safety::guard_inside_root(&member_path, &sb.root, &member_shown, true)?;
        crate::families::workspace::guard_configured_hooks(&member_path, &sb.root, &member_shown).await?;
    }
    Ok(())
}

/// All normalized and raw content hashes published for `(org, name)` (including
/// yanked versions, so `install { overwrite: true }` can upgrade away from an
/// installed yanked v1 to a fixed v2 while still refusing to wipe unknown or
/// locally modified files).
fn known_version_hashes(c: &Connection, org: &str, name: &str) -> UaResult<BTreeSet<String>> {
    let mut stmt = c.prepare(
        "SELECT content_hash, package_manifest FROM skill_versions WHERE org_id = ?1 AND name = ?2",
    )?;
    let rows = stmt
        .query_map(params![org, name], |r| {
            let hash: String = r.get(0)?;
            let manifest: Option<String> = r.get(1)?;
            let manifest = manifest.and_then(|s| serde_json::from_str::<Value>(&s).ok());
            Ok((hash, manifest))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut hashes = BTreeSet::new();
    for (hash, manifest) in rows {
        hashes.insert(drift_compare_hash(&hash, manifest.as_ref()));
        hashes.insert(hash);
    }
    Ok(hashes)
}

/// Verify that an already-captured on-disk directory is an unmodified copy of a
/// published registry version of `name`, and that its `SKILL.md` declares
/// `name`. Returns the sorted list of exact relative file paths inside it so
/// cleanup unlinks only those verified files (never `remove_dir_all` on unknown
/// files).
fn verify_existing_matches_registry(
    name: &str,
    existing_members: &BTreeMap<String, PackageMember>,
    known_hashes: &BTreeSet<String>,
) -> UaResult<Vec<String>> {
    let md = existing_members.get("SKILL.md").ok_or_else(|| {
        UaError::conflict(format!("refusing to overwrite {name:?}: existing directory is missing SKILL.md"))
    })?;
    let md_text = std::str::from_utf8(&md.bytes).map_err(|_| {
        UaError::conflict(format!("refusing to overwrite {name:?}: existing SKILL.md is not UTF-8"))
    })?;
    let fm_name =
        frontmatter(md_text).and_then(|fm| fm.get("name").and_then(Value::as_str).map(str::to_string));
    if fm_name.as_deref() != Some(name) {
        return Err(UaError::conflict(format!(
            "refusing to overwrite {name:?}: existing SKILL.md does not declare name {name:?}"
        )));
    }
    let pkg_hash = package_hash(&build_manifest(existing_members));
    let single_hash = (existing_members.len() == 1).then(|| content_hash(md_text));
    let matched =
        known_hashes.contains(&pkg_hash) || single_hash.as_deref().is_some_and(|h| known_hashes.contains(h));
    if !matched {
        return Err(UaError::conflict(format!(
            "refusing to overwrite {name:?}: existing files do not match any published registry version of \
             {name:?}; unknown or modified files will not be deleted"
        )));
    }
    Ok(existing_members.keys().cloned().collect())
}

#[cfg(unix)]
mod install_fs {
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::{CStr, CString};
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Component, Path};

    use ua_core::{UaError, UaResult};

    use super::{
        MAX_DRIFT_ENTRIES, MAX_DRIFT_SKILLS, MAX_PACKAGE_BYTES, MAX_PACKAGE_ENTRIES, MAX_PACKAGE_FILE_BYTES,
        MAX_PACKAGE_FILES, MAX_SKILL_FILE_BYTES, MODE_FILE, PackageMember, build_manifest, package_hash,
        portable_collision_key, sha256_bytes, validate_package_path, verify_existing_matches_registry,
    };

    /// Flags for directory handles used only for path traversal and `*at`
    /// syscalls (`openat`, `mkdirat`, `fstat`, `fstatat`, `renameat`,
    /// `unlinkat`). `O_PATH` on Linux allows traversing execute-only (`0711` /
    /// `0111`) ancestor directories without requiring read permission on them.
    #[cfg(target_os = "linux")]
    const ANCESTOR_DIR_FLAGS: libc::c_int =
        libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    const ANCESTOR_DIR_FLAGS: libc::c_int =
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

    /// Flags for directory handles whose entries will be read (`fdopendir`).
    const READ_DIR_FLAGS: libc::c_int =
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

    fn c_seg(s: &str) -> UaResult<CString> {
        CString::new(s).map_err(|_| UaError::invalid(format!("path segment {s:?} contains a NUL byte")))
    }

    fn openat_ancestor_dir(at: libc::c_int, name: &CStr) -> io::Result<OwnedFd> {
        // SAFETY: `name` is a valid NUL-terminated string; non-negative fd is owned by us.
        let fd = unsafe { libc::openat(at, name.as_ptr(), ANCESTOR_DIR_FLAGS) };
        if fd < 0 { Err(io::Error::last_os_error()) } else { Ok(unsafe { OwnedFd::from_raw_fd(fd) }) }
    }

    fn openat_dir(at: libc::c_int, name: &CStr) -> io::Result<OwnedFd> {
        // SAFETY: `name` is a valid NUL-terminated string; non-negative fd is owned by us.
        let fd = unsafe { libc::openat(at, name.as_ptr(), READ_DIR_FLAGS) };
        if fd < 0 { Err(io::Error::last_os_error()) } else { Ok(unsafe { OwnedFd::from_raw_fd(fd) }) }
    }

    fn mkdirat_0755(parent: &OwnedFd, name: &CStr) -> io::Result<()> {
        // SAFETY: `parent` is a valid open directory fd and `name` is NUL-terminated.
        let rc = unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o755) };
        if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    fn fstat_dev_ino(fd: &OwnedFd) -> io::Result<(libc::dev_t, libc::ino_t)> {
        let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
        // SAFETY: `fd` is a valid open descriptor and `st` points to writable `stat` storage.
        let rc = unsafe { libc::fstat(fd.as_raw_fd(), st.as_mut_ptr()) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            // SAFETY: `fstat` succeeded and initialized `st`.
            let st = unsafe { st.assume_init() };
            Ok((st.st_dev, st.st_ino))
        }
    }

    fn fstatat_nofollow(parent: &OwnedFd, name: &CStr) -> io::Result<libc::stat> {
        let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
        // SAFETY: `parent` is a valid open directory fd, `name` is NUL-terminated, `st` is writable.
        let rc = unsafe {
            libc::fstatat(parent.as_raw_fd(), name.as_ptr(), st.as_mut_ptr(), libc::AT_SYMLINK_NOFOLLOW)
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            // SAFETY: `fstatat` succeeded and initialized `st`.
            Ok(unsafe { st.assume_init() })
        }
    }

    fn renameat_same(parent: &OwnedFd, old: &CStr, new: &CStr) -> io::Result<()> {
        // SAFETY: `parent` is an open directory fd; `old` and `new` are NUL-terminated.
        let rc =
            unsafe { libc::renameat(parent.as_raw_fd(), old.as_ptr(), parent.as_raw_fd(), new.as_ptr()) };
        if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    fn unlinkat_entry(parent: &OwnedFd, name: &CStr, is_dir: bool) -> io::Result<()> {
        let flags = if is_dir { libc::AT_REMOVEDIR } else { 0 };
        // SAFETY: `parent` is an open directory fd and `name` is NUL-terminated.
        let rc = unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), flags) };
        if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    fn read_dir_names(dir: &OwnedFd) -> io::Result<Vec<String>> {
        // Open a fresh fd to `.` so `fdopendir` / `closedir` owns its own fd
        // and starts at offset 0 without closing `dir`.
        let dot = c".";
        let dup_fd = openat_dir(dir.as_raw_fd(), dot)?;
        let raw_fd = std::os::fd::IntoRawFd::into_raw_fd(dup_fd);
        // SAFETY: `raw_fd` is a valid open directory fd whose ownership transfers to `fdopendir`.
        let dirp = unsafe { libc::fdopendir(raw_fd) };
        if dirp.is_null() {
            let err = io::Error::last_os_error();
            // SAFETY: `fdopendir` failed so we still own `raw_fd`.
            unsafe {
                libc::close(raw_fd);
            }
            return Err(err);
        }
        struct DirGuard(*mut libc::DIR);
        impl Drop for DirGuard {
            fn drop(&mut self) {
                // SAFETY: `self.0` is a valid `DIR*` returned by `fdopendir`.
                unsafe {
                    libc::closedir(self.0);
                }
            }
        }
        let _guard = DirGuard(dirp);
        let mut names = Vec::new();
        loop {
            // SAFETY: `dirp` is valid and owned exclusively by this function.
            let entry = unsafe { libc::readdir(dirp) };
            if entry.is_null() {
                break;
            }
            // SAFETY: `d_name` is a NUL-terminated C string inside `entry`.
            let cstr = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            let bytes = cstr.to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            let s = std::str::from_utf8(bytes).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "directory contains non-UTF-8 entry name")
            })?;
            names.push(s.to_string());
        }
        names.sort();
        Ok(names)
    }

    /// Open `sb_root` component-by-component from `/` with
    /// `O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` (on Linux; `O_RDONLY`
    /// elsewhere), so execute-only (`0711` / `0111`) ancestors work, then walk
    /// (and optionally create) each validated segment of `parts` relative to
    /// its parent dirfd.
    fn open_dir_chain(
        sb_root: &Path,
        parts: &[String],
        create_missing: bool,
        shown: &str,
    ) -> UaResult<OwnedFd> {
        let mut cur: Option<OwnedFd> = None;
        for comp in sb_root.components() {
            let next = match comp {
                Component::RootDir => openat_ancestor_dir(libc::AT_FDCWD, c"/")
                    .map_err(|e| UaError::internal(format!("cannot open root directory: {e}")))?,
                Component::Normal(seg) => {
                    let at = cur
                        .as_ref()
                        .ok_or_else(|| UaError::internal("sandbox root is not absolute"))?
                        .as_raw_fd();
                    let cname = CString::new(seg.as_bytes())
                        .map_err(|_| UaError::invalid("sandbox root contains a NUL byte"))?;
                    openat_ancestor_dir(at, &cname).map_err(|e| {
                        if e.raw_os_error() == Some(libc::ELOOP) {
                            UaError::invalid(
                                "sandbox root passes through a symlink; symlinks are not followed",
                            )
                        } else {
                            UaError::invalid(format!("cannot open sandbox root: {e}"))
                        }
                    })?
                }
                _ => return Err(UaError::invalid("sandbox root is not canonical")),
            };
            cur = Some(next);
        }
        let mut cur_fd = cur.ok_or_else(|| UaError::invalid("sandbox root is empty"))?;

        for seg in parts {
            let cseg = c_seg(seg)?;
            let next_fd = match openat_ancestor_dir(cur_fd.as_raw_fd(), &cseg) {
                Ok(fd) => fd,
                Err(e) if create_missing && e.kind() == io::ErrorKind::NotFound => {
                    match mkdirat_0755(&cur_fd, &cseg) {
                        Ok(()) => {}
                        Err(me) if me.kind() == io::ErrorKind::AlreadyExists => {}
                        Err(me) => {
                            return Err(UaError::invalid(format!(
                                "cannot create target_dir {shown:?}: {me}"
                            )));
                        }
                    }
                    openat_ancestor_dir(cur_fd.as_raw_fd(), &cseg).map_err(|oe| {
                        if oe.raw_os_error() == Some(libc::ELOOP) {
                            UaError::invalid(format!(
                                "target_dir {shown:?} passes through a symlink; symlinks are not followed"
                            ))
                        } else if oe.raw_os_error() == Some(libc::ENOTDIR) {
                            UaError::invalid(format!(
                                "target_dir {shown:?} path component is not a directory"
                            ))
                        } else {
                            UaError::invalid(format!("cannot open target_dir {shown:?}: {oe}"))
                        }
                    })?
                }
                Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                    return Err(UaError::invalid(format!(
                        "target_dir {shown:?} passes through a symlink; symlinks are not followed"
                    )));
                }
                Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => {
                    return Err(UaError::invalid(format!(
                        "target_dir {shown:?} path component is not a directory"
                    )));
                }
                Err(e) => {
                    return Err(UaError::invalid(format!("cannot inspect target_dir {shown:?}: {e}")));
                }
            };
            cur_fd = next_fd;
        }
        Ok(cur_fd)
    }

    /// Re-walk the entire parent chain from `sb_root` through `parts` without
    /// following symlinks and verify it still resolves to the exact `(dev, ino)`
    /// of our pinned `target_fd`.
    fn verify_dir_chain_identity(
        sb_root: &Path,
        parts: &[String],
        expected: (libc::dev_t, libc::ino_t),
        shown: &str,
    ) -> UaResult<()> {
        let verified_fd = open_dir_chain(sb_root, parts, false, shown)?;
        let actual = fstat_dev_ino(&verified_fd)
            .map_err(|e| UaError::internal(format!("cannot stat target_dir {shown:?}: {e}")))?;
        if actual != expected {
            return Err(UaError::conflict(format!("target_dir {shown:?} changed during install; aborting")));
        }
        Ok(())
    }

    fn read_regular_at(parent: &OwnedFd, seg: &CStr, label: &str, cap: usize) -> UaResult<Vec<u8>> {
        let flags = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `parent` is a valid open directory fd and `seg` is NUL-terminated.
        let fd = unsafe { libc::openat(parent.as_raw_fd(), seg.as_ptr(), flags) };
        if fd < 0 {
            let err = io::Error::last_os_error();
            return Err(if err.raw_os_error() == Some(libc::ELOOP) {
                UaError::invalid(format!("{label} is a symlink; symlinks are not followed"))
            } else {
                UaError::invalid(format!("{label} could not be read: {err}"))
            });
        }
        // SAFETY: `fd` is a valid newly opened descriptor.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut file = File::from(owned);
        let meta = file.metadata().map_err(|_| UaError::invalid(format!("{label} could not be read")))?;
        if !meta.is_file() {
            return Err(UaError::invalid(format!("{label} is a special file")));
        }
        if meta.len() > cap as u64 {
            return Err(UaError::invalid(format!("{label} exceeds the {cap}-byte limit")));
        }
        let mut buf = Vec::new();
        Read::by_ref(&mut file)
            .take((cap as u64) + 1)
            .read_to_end(&mut buf)
            .map_err(|_| UaError::invalid(format!("{label} could not be read")))?;
        if buf.len() > cap {
            return Err(UaError::invalid(format!("{label} exceeds the {cap}-byte limit")));
        }
        Ok(buf)
    }

    /// Capture every file inside `root_fd` strictly via `openat` / `fstatat`
    /// without following symlinks, enforcing D1 package rules so any unknown,
    /// hidden, symlinked, or special file is detected before overwrite.
    fn capture_package_from_dirfd(
        root_fd: &OwnedFd,
        label: &str,
    ) -> UaResult<BTreeMap<String, PackageMember>> {
        fn walk(
            dir_fd: &OwnedFd,
            prefix: &str,
            members: &mut BTreeMap<String, PackageMember>,
            portable: &mut BTreeSet<String>,
            entries_seen: &mut usize,
            total_bytes: &mut usize,
            label: &str,
        ) -> UaResult<()> {
            let names = read_dir_names(dir_fd)
                .map_err(|e| UaError::invalid(format!("cannot read {label:?}: {e}")))?;
            for name in names {
                *entries_seen += 1;
                if *entries_seen > MAX_PACKAGE_ENTRIES {
                    return Err(UaError::invalid(format!(
                        "directory {label:?} exceeds the {MAX_PACKAGE_ENTRIES}-entry limit"
                    )));
                }
                let rel = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
                let clean = validate_package_path(&rel)?;
                let cseg = c_seg(&name)?;
                let st = fstatat_nofollow(dir_fd, &cseg)
                    .map_err(|e| UaError::invalid(format!("cannot inspect {clean:?}: {e}")))?;
                let ftype = st.st_mode & libc::S_IFMT;
                if ftype == libc::S_IFLNK {
                    return Err(UaError::invalid(format!(
                        "symlink {clean:?} inside {label:?} is not allowed"
                    )));
                }
                if ftype == libc::S_IFDIR {
                    let sub_fd = openat_dir(dir_fd.as_raw_fd(), &cseg)
                        .map_err(|e| UaError::invalid(format!("cannot descend into {clean:?}: {e}")))?;
                    walk(&sub_fd, &clean, members, portable, entries_seen, total_bytes, label)?;
                } else if ftype == libc::S_IFREG {
                    if members.len() >= MAX_PACKAGE_FILES {
                        return Err(UaError::invalid(format!(
                            "directory {label:?} exceeds the {MAX_PACKAGE_FILES}-file limit"
                        )));
                    }
                    if !portable.insert(portable_collision_key(&clean)) {
                        return Err(UaError::invalid(format!("colliding path {clean:?}")));
                    }
                    let cap = if clean == "SKILL.md" { MAX_SKILL_FILE_BYTES } else { MAX_PACKAGE_FILE_BYTES };
                    let bytes = read_regular_at(dir_fd, &cseg, &clean, cap)?;
                    *total_bytes = total_bytes.saturating_add(bytes.len());
                    if *total_bytes > MAX_PACKAGE_BYTES {
                        return Err(UaError::invalid(format!(
                            "directory {label:?} exceeds the {MAX_PACKAGE_BYTES}-byte limit"
                        )));
                    }
                    let sha256 = sha256_bytes(&bytes);
                    members
                        .insert(clean.clone(), PackageMember { path: clean, bytes, sha256, mode: MODE_FILE });
                } else {
                    return Err(UaError::invalid(format!("special file {clean:?} is not allowed")));
                }
            }
            Ok(())
        }

        let mut members = BTreeMap::new();
        let mut portable = BTreeSet::new();
        let mut entries_seen = 0usize;
        let mut total_bytes = 0usize;
        walk(root_fd, "", &mut members, &mut portable, &mut entries_seen, &mut total_bytes, label)?;
        Ok(members)
    }

    /// Open `sb_root` component-by-component from `/` and walk `parts` via
    /// `openat(..., O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` without following
    /// symlinks. Missing components return `not_found` (matching out-of-sandbox
    /// refusals), symlinks return `invalid`, and non-directory components map
    /// via `not_dir`.
    fn open_workspace_dir_chain(
        sb_root: &Path,
        parts: &[String],
        shown: &str,
        not_dir: impl Fn() -> UaError,
    ) -> UaResult<OwnedFd> {
        let not_found = || UaError::not_found(format!("{shown:?} does not exist inside the workspace"));
        let mut cur_fd = open_dir_chain(sb_root, &[], false, shown)?;
        for seg in parts {
            let cseg = c_seg(seg)?;
            cur_fd = match openat_ancestor_dir(cur_fd.as_raw_fd(), &cseg) {
                Ok(fd) => fd,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(not_found()),
                Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                    return Err(UaError::invalid(format!(
                        "{shown:?} passes through a symlink; symlinks are not followed"
                    )));
                }
                Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => {
                    // On Linux, `O_PATH | O_DIRECTORY | O_NOFOLLOW` can return
                    // `ENOTDIR` rather than `ELOOP` when the entry is a symlink;
                    // check `fstatat(..., AT_SYMLINK_NOFOLLOW)` so symlinks keep
                    // their explicit `invalid_argument` refusal.
                    if let Ok(st) = fstatat_nofollow(&cur_fd, &cseg)
                        && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK
                    {
                        return Err(UaError::invalid(format!(
                            "{shown:?} passes through a symlink; symlinks are not followed"
                        )));
                    }
                    return Err(not_dir());
                }
                Err(_) => return Err(not_found()),
            };
        }
        Ok(cur_fd)
    }

    /// Resolve a workspace publish target (`SKILL.md` or a skill directory)
    /// strictly via per-segment `openat` handles and capture its entire package
    /// without re-traversing string paths.
    pub(super) fn capture_workspace_skill(
        sb_root: &Path,
        parts: &[String],
        shown: &str,
    ) -> UaResult<(String, String, BTreeMap<String, PackageMember>)> {
        let not_found = || UaError::not_found(format!("{shown:?} does not exist inside the workspace"));
        if parts.is_empty() {
            return Err(UaError::invalid(
                "publish takes one skill directory inside the workspace, not the workspace root",
            ));
        }
        let parent_parts = &parts[..parts.len() - 1];
        let last = &parts[parts.len() - 1];
        let parent_fd = open_workspace_dir_chain(sb_root, parent_parts, shown, not_found)?;
        let last_c = c_seg(last)?;
        let st = match fstatat_nofollow(&parent_fd, &last_c) {
            Ok(st) => st,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(not_found()),
            Err(_) => return Err(not_found()),
        };
        let ftype = st.st_mode & libc::S_IFMT;
        if ftype == libc::S_IFLNK {
            return Err(UaError::invalid(format!(
                "{shown:?} passes through a symlink; symlinks are not followed"
            )));
        }
        let (dir_fd, dir_name, rel_dir) = if ftype == libc::S_IFREG {
            if last != "SKILL.md" {
                return Err(UaError::invalid(format!("{shown:?} is a file but not a SKILL.md")));
            }
            if parent_parts.is_empty() {
                return Err(UaError::invalid(
                    "SKILL.md must live inside its own skill directory, not at the workspace root",
                ));
            }
            let dir_fd = openat_dir(parent_fd.as_raw_fd(), c".").map_err(|_| not_found())?;
            (dir_fd, parent_parts[parent_parts.len() - 1].clone(), parent_parts.join("/"))
        } else if ftype == libc::S_IFDIR {
            let dir_fd = openat_dir(parent_fd.as_raw_fd(), &last_c).map_err(|e| {
                if e.raw_os_error() == Some(libc::ELOOP) {
                    UaError::invalid(format!("{shown:?} passes through a symlink; symlinks are not followed"))
                } else {
                    not_found()
                }
            })?;
            match fstatat_nofollow(&dir_fd, c"SKILL.md") {
                Ok(md_st) if (md_st.st_mode & libc::S_IFMT) == libc::S_IFLNK => {
                    return Err(UaError::invalid("SKILL.md is a symlink; symlinks are not followed"));
                }
                Ok(md_st) if (md_st.st_mode & libc::S_IFMT) == libc::S_IFREG => {}
                _ => {
                    return Err(UaError::invalid(format!(
                        "{shown:?} has no SKILL.md at its root; publish takes one skill directory or SKILL.md file"
                    )));
                }
            }
            (dir_fd, last.clone(), parts.join("/"))
        } else {
            return Err(UaError::invalid(format!("{shown:?} is neither a SKILL.md nor a skill directory")));
        };
        let members = capture_package_from_dirfd(&dir_fd, shown)?;
        if !members.contains_key("SKILL.md") {
            return Err(UaError::invalid(format!(
                "{shown:?} has no SKILL.md at its root; publish takes one skill directory or SKILL.md file"
            )));
        }
        Ok((dir_name, format!("{rel_dir}/SKILL.md"), members))
    }

    /// Scan a workspace surface directory for drift strictly via per-segment
    /// `openat` / `fstatat` handles without following symlinks.
    pub(super) fn scan_workspace_drift(
        sb_root: &Path,
        parts: &[String],
        shown: &str,
    ) -> UaResult<BTreeMap<String, String>> {
        let not_dir = || UaError::invalid(format!("not a directory: {shown:?}"));
        let root_anc = open_workspace_dir_chain(sb_root, parts, shown, not_dir)?;
        let root_fd = openat_dir(root_anc.as_raw_fd(), c".")
            .map_err(|e| UaError::invalid(format!("cannot read {shown:?}: {e}")))?;
        let names =
            read_dir_names(&root_fd).map_err(|e| UaError::invalid(format!("cannot read {shown:?}: {e}")))?;
        if names.len() > MAX_DRIFT_ENTRIES {
            return Err(UaError::invalid(format!(
                "drift scan exceeds the {MAX_DRIFT_ENTRIES}-entry work limit"
            )));
        }
        let mut on_disk: BTreeMap<String, String> = BTreeMap::new();
        let mut skills_seen = 0usize;
        for name in names {
            let Ok(cseg) = c_seg(&name) else { continue };
            let Ok(st) = fstatat_nofollow(&root_fd, &cseg) else { continue };
            if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                continue;
            }
            let Ok(child_fd) = openat_dir(root_fd.as_raw_fd(), &cseg) else { continue };
            let Ok(md_st) = fstatat_nofollow(&child_fd, c"SKILL.md") else { continue };
            if (md_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                continue;
            }
            skills_seen += 1;
            if skills_seen > MAX_DRIFT_SKILLS {
                return Err(UaError::invalid(format!(
                    "drift scan exceeds the {MAX_DRIFT_SKILLS}-skill directory limit"
                )));
            }
            let members = capture_package_from_dirfd(&child_fd, &name)?;
            let hash = package_hash(&build_manifest(&members));
            on_disk.insert(name, hash);
        }
        Ok(on_disk)
    }

    /// Write one verified package member inside `stage_fd` using `mkdirat`,
    /// `openat(O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o644)`,
    /// and `fchmod(0o644)`. Records every created subdir and file in `cleanup`.
    fn write_member_at_0644(
        stage_fd: &OwnedFd,
        rel_path: &str,
        bytes: &[u8],
        created_dirs: &mut Vec<String>,
        created_files: &mut Vec<String>,
    ) -> UaResult<()> {
        let clean = validate_package_path(rel_path)?;
        let segments: Vec<&str> = clean.split('/').collect();
        let mut owned_dir: Option<OwnedFd> = None;
        let mut prefix = String::new();
        for dir_seg in &segments[..segments.len() - 1] {
            let parent = owned_dir.as_ref().unwrap_or(stage_fd);
            let cseg = c_seg(dir_seg)?;
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(dir_seg);
            let next_fd = match openat_dir(parent.as_raw_fd(), &cseg) {
                Ok(fd) => fd,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    mkdirat_0755(parent, &cseg)
                        .map_err(|me| UaError::internal(format!("cannot create staging subdir: {me}")))?;
                    created_dirs.push(prefix.clone());
                    openat_dir(parent.as_raw_fd(), &cseg)
                        .map_err(|oe| UaError::internal(format!("cannot open staging subdir: {oe}")))?
                }
                Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                    return Err(UaError::invalid(format!(
                        "install staging path {clean:?} hit a symlink; symlinks are not followed"
                    )));
                }
                Err(e) => {
                    return Err(UaError::internal(format!("cannot inspect staging subdir: {e}")));
                }
            };
            owned_dir = Some(next_fd);
        }

        let leaf_parent = owned_dir.as_ref().unwrap_or(stage_fd);
        let leaf_c = c_seg(segments[segments.len() - 1])?;
        let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `leaf_parent` is a valid open directory fd and `leaf_c` is NUL-terminated.
        let fd =
            unsafe { libc::openat(leaf_parent.as_raw_fd(), leaf_c.as_ptr(), flags, 0o644 as libc::c_uint) };
        if fd < 0 {
            let err = io::Error::last_os_error();
            return Err(if err.raw_os_error() == Some(libc::ELOOP) {
                UaError::invalid(format!("install path {clean:?} is a symlink; symlinks are not followed"))
            } else {
                UaError::internal(format!("cannot create staged file {clean:?}: {err}"))
            });
        }
        // SAFETY: `fd` is a valid newly opened descriptor.
        let mut file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        created_files.push(clean.clone());
        file.write_all(bytes)
            .map_err(|e| UaError::internal(format!("cannot write staged file {clean:?}: {e}")))?;
        file.set_permissions(std::fs::Permissions::from_mode(0o644))
            .map_err(|e| UaError::internal(format!("cannot set 0644 mode on {clean:?}: {e}")))?;
        file.sync_all().map_err(|e| UaError::internal(format!("cannot sync staged file {clean:?}: {e}")))?;
        let meta = file.metadata().map_err(|e| UaError::internal(format!("cannot stat staged file: {e}")))?;
        if !meta.is_file() || meta.len() != bytes.len() as u64 {
            return Err(UaError::internal(format!("staged file {clean:?} failed post-write check")));
        }
        Ok(())
    }

    /// Unlink ONLY the exact listed relative file paths and their parent
    /// subdirectories inside `dir_fd`, then `rmdir` `dir_name` inside
    /// `parent_fd`. Never traverses unknown entries and never deletes unknown
    /// files.
    fn unlink_known_tree(
        parent_fd: &OwnedFd,
        dir_name: &CStr,
        dir_fd: &OwnedFd,
        rel_files: &[String],
        extra_dirs: &[String],
    ) {
        let mut subdirs: BTreeSet<String> = extra_dirs.iter().cloned().collect();
        for rel in rel_files {
            let segs: Vec<&str> = rel.split('/').collect();
            if segs.is_empty() {
                continue;
            }
            let mut cur_owned: Option<OwnedFd> = None;
            let mut prefix = String::new();
            let mut ok = true;
            for d in &segs[..segs.len() - 1] {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(d);
                subdirs.insert(prefix.clone());
                let p = cur_owned.as_ref().unwrap_or(dir_fd);
                let Ok(cseg) = CString::new(*d) else {
                    ok = false;
                    break;
                };
                match openat_dir(p.as_raw_fd(), &cseg) {
                    Ok(fd) => cur_owned = Some(fd),
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok && let Ok(leaf) = CString::new(segs[segs.len() - 1]) {
                let p = cur_owned.as_ref().unwrap_or(dir_fd);
                let _ = unlinkat_entry(p, &leaf, false);
            }
        }
        // Remove subdirectories deepest-first.
        let mut dirs: Vec<String> = subdirs.into_iter().collect();
        dirs.sort_by(|a, b| {
            let da = a.matches('/').count();
            let db = b.matches('/').count();
            db.cmp(&da).then_with(|| b.cmp(a))
        });
        for rel_dir in dirs {
            let segs: Vec<&str> = rel_dir.split('/').collect();
            if segs.is_empty() {
                continue;
            }
            let mut cur_owned: Option<OwnedFd> = None;
            let mut ok = true;
            for d in &segs[..segs.len() - 1] {
                let p = cur_owned.as_ref().unwrap_or(dir_fd);
                let Ok(cseg) = CString::new(*d) else {
                    ok = false;
                    break;
                };
                match openat_dir(p.as_raw_fd(), &cseg) {
                    Ok(fd) => cur_owned = Some(fd),
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok && let Ok(leaf) = CString::new(segs[segs.len() - 1]) {
                let p = cur_owned.as_ref().unwrap_or(dir_fd);
                let _ = unlinkat_entry(p, &leaf, true);
            }
        }
        let _ = unlinkat_entry(parent_fd, dir_name, true);
    }

    struct StageFdCleanup<'a> {
        parent_fd: &'a OwnedFd,
        stage_fd: Option<OwnedFd>,
        stage_name: CString,
        created_dirs: Vec<String>,
        created_files: Vec<String>,
        armed: bool,
    }

    impl<'a> StageFdCleanup<'a> {
        fn disarm(&mut self) {
            self.armed = false;
            self.stage_fd = None;
        }
    }

    impl Drop for StageFdCleanup<'_> {
        fn drop(&mut self) {
            if self.armed
                && let Some(stage_fd) = self.stage_fd.take()
            {
                unlink_known_tree(
                    self.parent_fd,
                    &self.stage_name,
                    &stage_fd,
                    &self.created_files,
                    &self.created_dirs,
                );
            }
        }
    }

    /// Sweep any leftover `.<name>.ua-backup-*` directories inside `target_fd`
    /// left behind by a prior interrupted overwrite, unlinking ONLY entries
    /// whose files verify against a published registry version of `name` (or
    /// empty backup directories). Symlinks and directories containing unknown
    /// or modified files are left untouched.
    fn cleanup_verified_leftover_backups(target_fd: &OwnedFd, name: &str, known_hashes: &BTreeSet<String>) {
        let Ok(entries) = read_dir_names(target_fd) else {
            return;
        };
        let prefix = format!(".{name}.ua-backup-");
        for entry_name in entries {
            if !entry_name.starts_with(&prefix) {
                continue;
            }
            let Ok(entry_c) = CString::new(entry_name.as_str()) else {
                continue;
            };
            let Ok(st) = fstatat_nofollow(target_fd, &entry_c) else {
                continue;
            };
            if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                continue;
            }
            let Ok(b_fd) = openat_dir(target_fd.as_raw_fd(), &entry_c) else {
                continue;
            };
            let Ok(child_names) = read_dir_names(&b_fd) else {
                continue;
            };
            if child_names.is_empty() {
                let _ = unlinkat_entry(target_fd, &entry_c, true);
                continue;
            }
            if let Ok(captured) = capture_package_from_dirfd(&b_fd, name)
                && let Ok(verified_paths) = verify_existing_matches_registry(name, &captured, known_hashes)
            {
                unlink_known_tree(target_fd, &entry_c, &b_fd, &verified_paths, &[]);
            }
        }
    }

    /// Dirfd-anchored atomic stage-and-swap inside `sb_root/parts/<name>`.
    ///
    /// Anchors every `mkdirat`, `openat`, `fstatat`, `renameat`, and `unlinkat`
    /// to open directory file descriptors (`O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`),
    /// re-verifies the full parent chain identity immediately before swap,
    /// invokes `record_audit` before committing the swap (so a failed ledger
    /// append aborts cleanly without leaving an unaudited install on disk),
    /// unlinks only verified files from the backup, and sweeps verified
    /// leftover `.<name>.ua-backup-*` directories.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn stage_and_swap_members_with_hook(
        sb_root: &Path,
        parts: &[String],
        shown_target: &str,
        name: &str,
        members: &[PackageMember],
        overwrite: bool,
        known_hashes: &BTreeSet<String>,
        before_swap: impl FnOnce(),
        record_audit: impl FnOnce() -> UaResult<()>,
    ) -> UaResult<()> {
        let target_fd = open_dir_chain(sb_root, parts, true, shown_target)?;
        let target_id = fstat_dev_ino(&target_fd)
            .map_err(|e| UaError::internal(format!("cannot stat target_dir {shown_target:?}: {e}")))?;
        let name_c = c_seg(name)?;

        let replacing: Option<Vec<String>> = match fstatat_nofollow(&target_fd, &name_c) {
            Ok(st) => {
                let ftype = st.st_mode & libc::S_IFMT;
                if ftype == libc::S_IFLNK {
                    return Err(UaError::invalid(format!(
                        "install destination {name:?} is a symlink; symlinks are not followed"
                    )));
                }
                if ftype != libc::S_IFDIR {
                    return Err(UaError::invalid(format!(
                        "install destination {name:?} exists and is not a directory"
                    )));
                }
                if !overwrite {
                    return Err(UaError::conflict(format!(
                        "skill directory {name:?} already exists; pass overwrite: true to replace"
                    )));
                }
                let dest_fd = openat_dir(target_fd.as_raw_fd(), &name_c).map_err(|e| {
                    if e.raw_os_error() == Some(libc::ELOOP) {
                        UaError::invalid(format!(
                            "install destination {name:?} is a symlink; symlinks are not followed"
                        ))
                    } else {
                        UaError::invalid(format!("cannot inspect destination {name:?}: {e}"))
                    }
                })?;
                let existing_entries = read_dir_names(&dest_fd)
                    .map_err(|e| UaError::invalid(format!("cannot read destination {name:?}: {e}")))?;
                if existing_entries.is_empty() {
                    Some(Vec::new())
                } else {
                    let existing_members = capture_package_from_dirfd(&dest_fd, name).map_err(|e| {
                        UaError::conflict(format!(
                            "refusing to overwrite {name:?}: existing directory does not match a published \
                             registry version of {name:?} ({e})"
                        ))
                    })?;
                    let verified_paths =
                        verify_existing_matches_registry(name, &existing_members, known_hashes)?;
                    Some(verified_paths)
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(UaError::invalid(format!("cannot inspect destination {name:?}: {e}")));
            }
        };

        let nonce = &uuid::Uuid::new_v4().simple().to_string()[..12];
        let stage_name = format!(".{name}.ua-install-{nonce}");
        let stage_c = c_seg(&stage_name)?;
        mkdirat_0755(&target_fd, &stage_c)
            .map_err(|e| UaError::internal(format!("cannot create install staging dir: {e}")))?;
        let stage_fd = openat_dir(target_fd.as_raw_fd(), &stage_c)
            .map_err(|e| UaError::internal(format!("cannot open install staging dir: {e}")))?;
        let mut cleanup = StageFdCleanup {
            parent_fd: &target_fd,
            stage_fd: Some(stage_fd),
            stage_name: stage_c.clone(),
            created_dirs: Vec::new(),
            created_files: Vec::new(),
            armed: true,
        };

        let mut seen_portable = BTreeSet::new();
        for m in members {
            let clean = validate_package_path(&m.path)?;
            if !seen_portable.insert(portable_collision_key(&clean)) {
                return Err(UaError::conflict(format!("duplicate or colliding member path {clean:?}")));
            }
            let sfd = cleanup.stage_fd.as_ref().expect("stage_fd held while armed");
            write_member_at_0644(
                sfd,
                &clean,
                &m.bytes,
                &mut cleanup.created_dirs,
                &mut cleanup.created_files,
            )?;
        }

        before_swap();

        // Re-verify the entire parent chain from `sb_root` right before swap so
        // any symlink swapped into a parent directory aborts the install cleanly.
        verify_dir_chain_identity(sb_root, parts, target_id, shown_target)?;

        // Re-check destination via `target_fd` right before swap.
        match fstatat_nofollow(&target_fd, &name_c) {
            Ok(st) if (st.st_mode & libc::S_IFMT) == libc::S_IFLNK => {
                return Err(UaError::invalid(format!(
                    "install destination {name:?} became a symlink; symlinks are not followed"
                )));
            }
            Ok(_) if replacing.is_none() => {
                return Err(UaError::conflict(format!(
                    "skill directory {name:?} appeared concurrently; pass overwrite: true to replace"
                )));
            }
            _ => {}
        }

        // Write `skill.installed` to the ledger BEFORE committing the renameat
        // swap so a failed ledger append never leaves an unaudited install on disk.
        record_audit()?;

        if let Some(existing_paths) = replacing {
            let backup_name = format!(".{name}.ua-backup-{nonce}");
            let backup_c = c_seg(&backup_name)?;
            renameat_same(&target_fd, &name_c, &backup_c)
                .map_err(|e| UaError::internal(format!("cannot move existing skill aside for swap: {e}")))?;
            match renameat_same(&target_fd, &stage_c, &name_c) {
                Ok(()) => {
                    cleanup.disarm();
                    // Re-verify parent chain before unlinking ONLY the verified
                    // files of the previous registry version inside `backup_fd`,
                    // and sweep any verified leftover backup dirs.
                    if verify_dir_chain_identity(sb_root, parts, target_id, shown_target).is_ok() {
                        if let Ok(backup_fd) = openat_dir(target_fd.as_raw_fd(), &backup_c) {
                            unlink_known_tree(&target_fd, &backup_c, &backup_fd, &existing_paths, &[]);
                        }
                        cleanup_verified_leftover_backups(&target_fd, name, known_hashes);
                    }
                }
                Err(e) => {
                    let _ = renameat_same(&target_fd, &backup_c, &name_c);
                    return Err(UaError::internal(format!("cannot commit staged skill install: {e}")));
                }
            }
        } else {
            renameat_same(&target_fd, &stage_c, &name_c)
                .map_err(|e| UaError::internal(format!("cannot commit staged skill install: {e}")))?;
            cleanup.disarm();
            if verify_dir_chain_identity(sb_root, parts, target_id, shown_target).is_ok() {
                cleanup_verified_leftover_backups(&target_fd, name, known_hashes);
            }
        }
        Ok(())
    }
}

#[cfg(not(unix))]
mod install_fs {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::path::{Path, PathBuf};

    use ua_core::{UaError, UaResult};

    use super::{
        MAX_DRIFT_ENTRIES, MAX_DRIFT_SKILLS, PackageMember, build_manifest, capture_package, is_real_dir,
        is_regular_file, package_hash, portable_collision_key, skill_dir, validate_package_path,
        verify_existing_matches_registry,
    };

    fn walk_existing_workspace(sb_root: &Path, parts: &[String], shown: &str) -> UaResult<PathBuf> {
        let not_found = || UaError::not_found(format!("{shown:?} does not exist inside the workspace"));
        let mut cur = sb_root.to_path_buf();
        for seg in parts {
            cur.push(seg);
            let meta = std::fs::symlink_metadata(&cur).map_err(|_| not_found())?;
            if meta.file_type().is_symlink() {
                return Err(UaError::invalid(format!(
                    "{shown:?} passes through a symlink; symlinks are not followed"
                )));
            }
        }
        Ok(cur)
    }

    pub(super) fn capture_workspace_skill(
        sb_root: &Path,
        parts: &[String],
        shown: &str,
    ) -> UaResult<(String, String, BTreeMap<String, PackageMember>)> {
        let target = walk_existing_workspace(sb_root, parts, shown)?;
        let rel = parts.join("/");
        let (dir, rel_md) = skill_dir(&target, &rel, shown)?;
        let dir_name = dir.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let members = capture_package(&dir, shown)?;
        if !members.contains_key("SKILL.md") {
            return Err(UaError::invalid(format!(
                "{shown:?} has no SKILL.md at its root; publish takes one skill directory or SKILL.md file"
            )));
        }
        Ok((dir_name, rel_md, members))
    }

    pub(super) fn scan_workspace_drift(
        sb_root: &Path,
        parts: &[String],
        shown: &str,
    ) -> UaResult<BTreeMap<String, String>> {
        let root = walk_existing_workspace(sb_root, parts, shown)?;
        if !is_real_dir(&root) {
            return Err(UaError::invalid(format!("not a directory: {shown:?}")));
        }
        let mut on_disk: BTreeMap<String, String> = BTreeMap::new();
        let mut entries = 0;
        let mut dirs = Vec::new();
        for e in
            std::fs::read_dir(&root).map_err(|e| UaError::invalid(format!("cannot read {shown:?}: {e}")))?
        {
            let Ok(e) = e else { continue };
            entries += 1;
            if entries > MAX_DRIFT_ENTRIES {
                return Err(UaError::invalid(format!(
                    "drift scan exceeds the {MAX_DRIFT_ENTRIES}-entry work limit"
                )));
            }
            let path = e.path();
            if is_real_dir(&path) && is_regular_file(&path.join("SKILL.md")) {
                dirs.push(path);
                if dirs.len() > MAX_DRIFT_SKILLS {
                    return Err(UaError::invalid(format!(
                        "drift scan exceeds the {MAX_DRIFT_SKILLS}-skill directory limit"
                    )));
                }
            }
        }
        dirs.sort();
        for d in dirs {
            let name = d.file_name().unwrap_or_default().to_string_lossy().into_owned();
            let members = capture_package(&d, &name)?;
            let hash = package_hash(&build_manifest(&members));
            on_disk.insert(name, hash);
        }
        Ok(on_disk)
    }

    fn walk_target_dir(sb_root: &Path, parts: &[String], create: bool, shown: &str) -> UaResult<PathBuf> {
        let mut cur = sb_root.to_path_buf();
        for seg in parts {
            cur.push(seg);
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(UaError::invalid(format!(
                            "target_dir {shown:?} passes through a symlink; symlinks are not followed"
                        )));
                    }
                    if !meta.file_type().is_dir() {
                        return Err(UaError::invalid(format!(
                            "target_dir {shown:?} path component is not a directory"
                        )));
                    }
                }
                Err(e) if create && e.kind() == std::io::ErrorKind::NotFound => {
                    std::fs::create_dir(&cur)
                        .map_err(|err| UaError::invalid(format!("cannot create target_dir: {err}")))?;
                }
                Err(e) => {
                    return Err(UaError::invalid(format!("cannot inspect target_dir {shown:?}: {e}")));
                }
            }
        }
        Ok(cur)
    }

    fn unlink_known_paths(root: &Path, rel_files: &[String], extra_dirs: &[String]) {
        let mut dirs: BTreeSet<PathBuf> = extra_dirs.iter().map(|d| root.join(d)).collect();
        for rel in rel_files {
            let p = root.join(rel);
            let _ = std::fs::remove_file(&p);
            let mut cur = p.parent();
            while let Some(parent) = cur {
                if parent == root {
                    break;
                }
                dirs.insert(parent.to_path_buf());
                cur = parent.parent();
            }
        }
        let mut sorted: Vec<PathBuf> = dirs.into_iter().collect();
        sorted.sort_by(|a, b| b.components().count().cmp(&a.components().count()));
        for d in sorted {
            let _ = std::fs::remove_dir(d);
        }
        let _ = std::fs::remove_dir(root);
    }

    fn cleanup_verified_leftover_backups(target_root: &Path, name: &str, known_hashes: &BTreeSet<String>) {
        let Ok(rd) = std::fs::read_dir(target_root) else {
            return;
        };
        let prefix = format!(".{name}.ua-backup-");
        for entry in rd.flatten() {
            let fname = entry.file_name().to_string_lossy().into_owned();
            if !fname.starts_with(&prefix) {
                continue;
            }
            let p = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                continue;
            }
            let has_entries = std::fs::read_dir(&p).ok().is_some_and(|mut it| it.next().is_some());
            if !has_entries {
                let _ = std::fs::remove_dir(&p);
                continue;
            }
            if let Ok(captured) = capture_package(&p, name)
                && let Ok(verified_paths) = verify_existing_matches_registry(name, &captured, known_hashes)
            {
                unlink_known_paths(&p, &verified_paths, &[]);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn stage_and_swap_members_with_hook(
        sb_root: &Path,
        parts: &[String],
        shown_target: &str,
        name: &str,
        members: &[PackageMember],
        overwrite: bool,
        known_hashes: &BTreeSet<String>,
        before_swap: impl FnOnce(),
        record_audit: impl FnOnce() -> UaResult<()>,
    ) -> UaResult<()> {
        let target_root = walk_target_dir(sb_root, parts, true, shown_target)?;
        let dest = target_root.join(name);
        let replacing = match std::fs::symlink_metadata(&dest) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(UaError::invalid(format!(
                        "install destination {name:?} is a symlink; symlinks are not followed"
                    )));
                }
                if !meta.file_type().is_dir() {
                    return Err(UaError::invalid(format!(
                        "install destination {name:?} exists and is not a directory"
                    )));
                }
                if !overwrite {
                    return Err(UaError::conflict(format!(
                        "skill directory {name:?} already exists; pass overwrite: true to replace"
                    )));
                }
                let has_entries = std::fs::read_dir(&dest)
                    .map_err(|e| UaError::invalid(format!("cannot inspect destination {name:?}: {e}")))?
                    .next()
                    .is_some();
                if !has_entries {
                    Some(Vec::new())
                } else {
                    let existing = capture_package(&dest, name).map_err(|e| {
                        UaError::conflict(format!(
                            "refusing to overwrite {name:?}: existing directory does not match a published \
                             registry version of {name:?} ({e})"
                        ))
                    })?;
                    Some(verify_existing_matches_registry(name, &existing, known_hashes)?)
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(UaError::invalid(format!("cannot inspect destination {name:?}: {e}"))),
        };

        let nonce = &uuid::Uuid::new_v4().simple().to_string()[..12];
        let stage_dir = target_root.join(format!(".{name}.ua-install-{nonce}"));
        std::fs::create_dir(&stage_dir)
            .map_err(|e| UaError::internal(format!("cannot create install staging dir: {e}")))?;
        let mut created_files = Vec::new();
        let mut created_dirs = Vec::new();
        let write_res: UaResult<()> = (|| {
            let mut seen_portable = BTreeSet::new();
            for m in members {
                let clean = validate_package_path(&m.path)?;
                if !seen_portable.insert(portable_collision_key(&clean)) {
                    return Err(UaError::conflict(format!("duplicate or colliding member path {clean:?}")));
                }
                let full = stage_dir.join(&clean);
                if let Some(parent) = full.parent()
                    && parent != stage_dir
                    && !parent.exists()
                {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| UaError::internal(format!("cannot create staging subdir: {e}")))?;
                    if let Ok(rel_d) = parent.strip_prefix(&stage_dir) {
                        created_dirs.push(rel_d.to_string_lossy().into_owned());
                    }
                }
                let mut f =
                    OpenOptions::new().write(true).create_new(true).open(&full).map_err(|e| {
                        UaError::internal(format!("cannot create staged file {clean:?}: {e}"))
                    })?;
                created_files.push(clean);
                f.write_all(&m.bytes)
                    .map_err(|e| UaError::internal(format!("cannot write staged file: {e}")))?;
                f.sync_all().map_err(|e| UaError::internal(format!("cannot sync staged file: {e}")))?;
            }
            Ok(())
        })();
        if let Err(e) = write_res {
            unlink_known_paths(&stage_dir, &created_files, &created_dirs);
            return Err(e);
        }

        before_swap();

        if let Err(e) = walk_target_dir(sb_root, parts, false, shown_target) {
            unlink_known_paths(&stage_dir, &created_files, &created_dirs);
            return Err(e);
        }
        if let Err(e) = record_audit() {
            unlink_known_paths(&stage_dir, &created_files, &created_dirs);
            return Err(e);
        }
        if let Some(existing_paths) = replacing {
            let backup_dir = target_root.join(format!(".{name}.ua-backup-{nonce}"));
            std::fs::rename(&dest, &backup_dir)
                .map_err(|e| UaError::internal(format!("cannot move existing skill aside for swap: {e}")))?;
            match std::fs::rename(&stage_dir, &dest) {
                Ok(()) => {
                    if walk_target_dir(sb_root, parts, false, shown_target).is_ok() {
                        unlink_known_paths(&backup_dir, &existing_paths, &[]);
                        cleanup_verified_leftover_backups(&target_root, name, known_hashes);
                    }
                }
                Err(e) => {
                    let _ = std::fs::rename(&backup_dir, &dest);
                    unlink_known_paths(&stage_dir, &created_files, &created_dirs);
                    return Err(UaError::internal(format!("cannot commit staged skill install: {e}")));
                }
            }
        } else {
            if let Err(e) = std::fs::rename(&stage_dir, &dest) {
                unlink_known_paths(&stage_dir, &created_files, &created_dirs);
                return Err(UaError::internal(format!("cannot commit staged skill install: {e}")));
            }
            if walk_target_dir(sb_root, parts, false, shown_target).is_ok() {
                cleanup_verified_leftover_backups(&target_root, name, known_hashes);
            }
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn stage_and_swap_members(
    sb_root: &Path,
    parts: &[String],
    shown_target: &str,
    name: &str,
    members: &[PackageMember],
    overwrite: bool,
    known_hashes: &BTreeSet<String>,
    record_audit: impl FnOnce() -> UaResult<()>,
) -> UaResult<()> {
    install_fs::stage_and_swap_members_with_hook(
        sb_root,
        parts,
        shown_target,
        name,
        members,
        overwrite,
        known_hashes,
        || {},
        record_audit,
    )
}

/// Catalog `install`: re-verify every package member against `package_manifest`
/// and `content_hash`, refuse yanked versions or mismatched `expected_hash`,
/// enforce the caller's workspace sandbox and safety guards (`hook_dir`,
/// `dependency_dir`, configured `core.hooksPath`), materialize atomically into
/// `<target_dir>/<name>` via dirfd-anchored `openat`/`mkdirat`/`renameat` at
/// mode `0o644`, and record `skill.installed` in the ledger
/// (`docs/skill-sources.md` §4 & §6).
async fn install(ctx: ToolCtx, p: InstallParams) -> UaResult<Value> {
    let who = author(&ctx)?;
    if !ctx.allows_tool("fs_write") {
        return Err(UaError::denied(
            "profile_denied",
            "installing a skill writes to the workspace and requires write access",
        ));
    }
    let name = check_name(&p.name)?;
    let version = positive(p.version)?;
    let expected_hash = match p.expected_hash {
        None => None,
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(UaError::invalid("expected_hash must be a 64-character hex SHA-256"));
            }
            Some(trimmed.to_ascii_lowercase())
        }
    };

    // Load and re-verify strictly inside the caller's organization BEFORE
    // checking workspace sandbox/paths, so another org's skill returns `not_found`.
    let org = ctx.caller.org_id.clone();
    let name_q = name.clone();
    let (loaded, known_hashes) = ctx
        .hub
        .db()
        .read_async(move |c| {
            let loaded = load_version(c, &org, &name_q, version)?.ok_or_else(|| match version {
                Some(v) => UaError::not_found(format!("unknown version {v} for skill {name_q:?}")),
                None => UaError::not_found(format!("unknown skill: {name_q:?}")),
            })?;
            let known = known_version_hashes(c, &org, &name_q)?;
            Ok((loaded, known))
        })
        .await?;
    let verified_hash = loaded.public["content_hash"].as_str().unwrap_or_default().to_string();
    let verified_version = loaded.public["version"].as_i64().unwrap_or_default();
    if let Some(exp) = expected_hash.as_deref()
        && exp != verified_hash
    {
        return Err(UaError::conflict_code(
            "hash_mismatch",
            format!(
                "expected_hash {exp} does not match verified registry hash {verified_hash} for {name:?} v{verified_version}"
            ),
        ));
    }

    // Resolve through the caller's workspace sandbox (enforces `agent_workspaces = deny`,
    // per-agent workspace roots, and non-default org refusal) and apply all
    // workspace safety guards to target_dir, destination, and every member path.
    let sb = crate::families::workspace::sandbox_default_only(&ctx)?;
    let (parts, target_rel) = parse_install_target_parts(&sb, &p.target_dir)?;
    guard_install_paths(&sb, &target_rel, &p.target_dir, &name, &loaded.members).await?;

    let installed_rel = format!("{target_rel}/{name}");
    let files: Vec<Value> = loaded
        .members
        .iter()
        .map(|m| {
            json!({
                "path": m.path,
                "bytes": m.bytes.len(),
                "sha256": m.sha256,
                "mode": MODE_FILE,
            })
        })
        .collect();
    let file_count = files.len();

    let sb_root = sb.root.clone();
    let shown_target = p.target_dir.clone();
    let name_w = name.clone();
    let members_w = loaded.members.clone();
    let overwrite = p.overwrite;
    let hub_w = ctx.hub.clone();
    let org_ev = ctx.caller.org_id.clone();
    let name_ev = name.clone();
    let hash_ev = verified_hash.clone();
    let target_ev = installed_rel.clone();
    blocking(move || {
        stage_and_swap_members(
            &sb_root,
            &parts,
            &shown_target,
            &name_w,
            &members_w,
            overwrite,
            &known_hashes,
            move || {
                hub_w.db().write(|tx| {
                    ua_store::org::require_active_org(tx, &org_ev, "the skill was not installed")?;
                    emit(
                        tx,
                        &org_ev,
                        "skill.installed",
                        json!({
                            "name": ledger_text(&org_ev, &name_ev),
                            "version": verified_version,
                            "content_hash": ledger_text(&org_ev, &hash_ev),
                            "target": ledger_text(&org_ev, &target_ev),
                            "file_count": file_count,
                        }),
                        &who,
                    )?;
                    Ok(())
                })
            },
        )
    })
    .await?;

    Ok(json!({
        "ok": true,
        "name": name,
        "version": verified_version,
        "content_hash": verified_hash,
        "installed_path": installed_rel,
        "file_count": file_count,
        "files": files,
    }))
}

async fn skill_registry(ctx: ToolCtx, a: SkillRegistryArgs) -> UaResult<Value> {
    let raw = a.action.trim().to_ascii_lowercase();
    let action = crate::routes::action_of("skill_registry", Some(&a.action))?;
    if action == "install" {
        return install(ctx, params(a.params)?).await;
    }
    blocking(move || match action {
        "publish" => publish(&ctx, params(a.params)?),
        "list" => list(&ctx, params(a.params)?),
        "get" => get(&ctx, params(a.params)?),
        "assign" => assign(&ctx, params(a.params)?),
        "unassign" => unassign(&ctx, params(a.params)?),
        "resolve" => resolve_action(&ctx, params(a.params)?),
        "drift" => drift(&ctx, params(a.params)?),
        "yank" => yank(&ctx, params(a.params)?),
        "source_add" => super::skill_sources::source_add(&ctx, params(a.params)?),
        "source_revoke" => super::skill_sources::source_revoke(&ctx, params(a.params)?),
        "source_list" => super::skill_sources::source_list(&ctx, params(a.params)?),
        "source_refresh" => super::skill_sources::source_refresh(&ctx, params(a.params)?),
        "source_discover" => super::skill_sources::source_discover(&ctx, params(a.params)?),
        "source_import" => super::skill_sources::source_import(&ctx, params(a.params)?),
        "catalog" | "team_install" | "starter_preview" | "starter_install" => {
            Err(UaError::invalid(format!("action {raw:?} (the skill catalog) is not ported to this hub")))
        }
        "source_" => {
            Err(UaError::invalid(format!("action {raw:?} (git skill sources) is not ported to this hub")))
        }
        other => Err(crate::routes::unhandled("skill_registry", other)),
    })
    .await
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "skill_registry",
            "The skills registry: immutable content-hash versions of agent skills (single-file SKILL.md or \
             multi-file packages with supporting files such as scripts/, templates/, references/), assigned to an \
             agent label or a profile and pinned to the approved version. publish, assign and unassign are operator \
             actions, each behind a one-time human approval. Actions: publish {name, path} (review a skill directory \
             or SKILL.md in the workspace, stage every file into the hub and ask for approval showing SKILL.md, the \
             manifest, supporting text files and upgrade diffs; refused when skill_review finds a high-severity \
             issue, including permission front matter, hidden text or credentials), publish {staging_id} (version \
             the approved staged copy without re-reading the source), list {name?}, get {name, version?}, assign \
             {skill_name, target, target_type: agent|profile, version?} (an agent assignment wins over a profile \
             one), unassign {skill_name, target, target_type}, resolve {agent_label, profile?} (own skills, or any \
             agent's for an operator; omits yanked versions), drift {surface_dir, agent_label?, profile?} \
             (read-only: missing, stale, yanked, unregistered, unassigned and synced skills), yank {name, version, \
             reason?} (human operator only, behind human approval: permanently yank a published version, blocking \
             assign, install, get, resolve, node_config and re-importing/re-publishing the yanked content_hash), \
             install {name, version?, expected_hash?, target_dir, overwrite?} (re-verify every member against \
             package_manifest and content_hash, check optional expected_hash, enforce workspace sandbox and hook / \
             dependency guards, and atomically materialize into <target_dir>/<name> with O_NOFOLLOW and mode 0o644; \
             overwrite defaults to false and only replaces unmodified published versions of the skill), source_add \
             tracking_ref?, allowed_subpaths?} (human operator only, behind human approval: register an https:// Git \
             skill source pinned to an exact 40-char commit SHA), source_revoke {source_id, reason?} (human operator \
             only, behind human approval: terminally revoke a skill source), source_list {status?} (list this \
             organization's skill sources), source_refresh {source_id} (resolve the source's tracking_ref to a \
             candidate SHA and report changes without moving pinned_sha), source_discover {source_id, sha?} \
             (plumbing-only discovery of candidate skill packages under allowed_subpaths at pinned_sha), \
             source_import {source_id, path, name?, sha?} (operator: read blobs by object id, run full D1 screens, \
             stage into skill_publish_staging with git provenance and upgrade member diff for human publish \
             approval). The harness config bundle served to a node carries the verified skill packages resolved for \
             its agent.",
            skill_registry,
        )
        .gates_in_handler()
        .family("skills"),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_kebab_case() {
        assert!(valid_name("review-diff"));
        assert!(valid_name("a1"));
        for bad in ["", "-a", "a-", "a--b", "A", "a_b", &"x".repeat(65)] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn frontmatter_is_read() {
        let fm = frontmatter("---\nname: x\ndescription: Does a thing.\n---\nbody\n").unwrap();
        assert_eq!(fm["description"], "Does a thing.");
        assert!(frontmatter("no front matter").is_none());
    }

    /// Organization B's write paths (stage, publish, assign, unassign) and the
    /// organization binding of their approvals. `ua_org::authz` refuses B's
    /// callers operator authority until memberships exist, so the tool
    /// entry points cannot reach these paths for B; this test calls the
    /// functions behind the operator check with an organization-B caller,
    /// and approves B's requests in SQL (no human can approve outside the
    /// default organization yet). B cannot stage from the hub workspace,
    /// which is the default organization's (`workspace::sandbox`), so its
    /// staged row is made in SQL from the default organization's.
    #[tokio::test]
    async fn organization_b_writes_and_approvals_bind_its_organization() {
        use ua_core::{ActorKind, Caller, Profile, identity::Transport};
        let ws = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let mut cfg = ua_core::Config::for_home(home.path());
        cfg.human_identities = vec!["operator".into()];
        cfg.workspace = Some(ws.path().to_path_buf());
        let hub = crate::Hub::in_memory(cfg).unwrap();
        hub.db()
            .write(|tx| {
                tx.execute(
                    "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) VALUES \
                     ('org-b', 'org-b', 'Org B', '[\"developer\"]', '2026-01-01T00:00:00+00:00')",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        let dir = ws.path().join("skills").join("review-diff");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("SKILL.md"),
            "---\nname: review-diff\ndescription: Check a change for correctness. Use when asked to review a \
             diff before it lands.\n---\n\n# Check a change\n\nRead the whole diff.\n",
        )
        .unwrap();
        let ctx = |org: &str| ToolCtx {
            hub: hub.clone(),
            caller: Caller {
                label: "ops-bot".into(),
                kind: ActorKind::Agent,
                profile: Profile::Developer,
                enforce_profile: true,
                session_key: Some("s1".into()),
                transport: Transport::Mcp,
                org_id: org.into(),
                principal_kind: None,
                principal_id: None,
                oauth: None,
            },
            resolved_profile: None,
        };
        let (b, a) = (ctx("org-b"), ctx(ua_core::DEFAULT_ORG));
        let who = "ops-bot";
        let approval = |id: i64| -> (String, Value) {
            hub.db()
                .read(move |c| {
                    let (org, payload): (String, String) =
                        c.query_row("SELECT org_id, payload FROM approvals WHERE id = ?1", [id], |r| {
                            Ok((r.get(0)?, r.get(1)?))
                        })?;
                    Ok((org, serde_json::from_str(&payload)?))
                })
                .unwrap()
        };
        let approve = |id: i64| {
            hub.db()
                .write(move |tx| {
                    tx.execute(
                        "UPDATE approvals SET status = 'approved', resolved_by = 'operator', resolved_at = ?2, \
                         updated_at = ?2 WHERE id = ?1",
                        params![id, ua_core::time::now()],
                    )?;
                    Ok(())
                })
                .unwrap()
        };
        let parked = |r: UaResult<Value>| match r {
            Err(UaError::ApprovalRequired { approval_id, .. }) => approval_id,
            other => panic!("expected an approval: {other:?}"),
        };
        let params_of = |target: &str| AssignParams {
            skill_name: Some("review-diff".into()),
            name: None,
            target: target.into(),
            target_type: None,
            version: None,
            author: None,
        };

        // B may not read the hub workspace at all: nothing is staged.
        let e = stage(&b, who, Some("review-diff".into()), "skills/review-diff").unwrap_err();
        assert_eq!(e.reason_code(), Some("org_unsupported"), "{e:?}");
        let staged_rows = |org: &'static str| {
            hub.db()
                .read(move |c| {
                    Ok(c.query_row(
                        "SELECT COUNT(*) FROM skill_publish_staging WHERE org_id = ?1",
                        [org],
                        |r| r.get::<_, i64>(0),
                    )?)
                })
                .unwrap()
        };
        assert_eq!(staged_rows("org-b"), 0);

        // The default organization stages; its request binds the default.
        let staged_a = stage(&a, who, Some("review-diff".into()), "skills/review-diff").unwrap();
        let a_staging = staged_a["staging_id"].as_str().unwrap().to_string();
        let (org, payload) = approval(staged_a["approval_id"].as_i64().unwrap());
        assert_eq!((org.as_str(), payload["org_id"].as_str()), ("default", Some("default")), "{payload}");

        // B's staged copy of the same content (SQL; see above).
        let b_staging = "sk-orgb-not-real".to_string();
        let (from, to) = (a_staging.clone(), b_staging.clone());
        hub.db()
            .write(move |tx| {
                tx.execute(
                    "INSERT INTO skill_publish_staging (org_id, id, name, content, content_hash, source, \
                     findings_json, requested_by, created_at) SELECT 'org-b', ?2, name, content, content_hash, \
                     source, findings_json, requested_by, created_at FROM skill_publish_staging WHERE id = ?1",
                    params![from, to],
                )?;
                Ok(())
            })
            .unwrap();
        // The default organization never reuses B's unpublished row.
        assert_ne!(a_staging, b_staging);

        // B publishes its staged copy behind an approval that binds B.
        let b_req = parked(publish_staged(&b, who, &b_staging));
        let (org, payload) = approval(b_req);
        assert_eq!((org.as_str(), payload["org_id"].as_str()), ("org-b", Some("org-b")), "{payload}");
        approve(b_req);
        let published = publish_staged(&b, who, &b_staging).unwrap();
        assert_eq!(
            (published["idempotent"].as_bool(), published["skill"]["version"].as_i64()),
            (Some(false), Some(1))
        );
        let versions = |org: &'static str| {
            hub.db()
                .read(move |c| {
                    Ok(c.query_row("SELECT COUNT(*) FROM skill_versions WHERE org_id = ?1", [org], |r| {
                        r.get::<_, i64>(0)
                    })?)
                })
                .unwrap()
        };
        assert_eq!((versions("org-b"), versions("default")), (1, 0));

        // Identical content staged in the default organization after B
        // published it is not idempotent: B's version is not the default's.
        let again = stage(&a, who, Some("review-diff".into()), "skills/review-diff").unwrap();
        assert_ne!(again["idempotent"], true, "{again}");
        assert_eq!(again["status"], "approval_pending", "{again}");

        // B assigns and unassigns; each approval binds B.
        let req = parked(assign_as(&b, who.into(), params_of("builder-1")));
        assert_eq!(approval(req).1["org_id"], "org-b");
        approve(req);
        let assigned = assign_as(&b, who.into(), params_of("builder-1")).unwrap();
        assert_eq!(assigned["assignment"]["pinned_version"], 1, "{assigned}");
        let req = parked(unassign_as(&b, who.into(), params_of("builder-1")));
        assert_eq!(approval(req).1["org_id"], "org-b");
        approve(req);
        assert_eq!(unassign_as(&b, who.into(), params_of("builder-1")).unwrap()["removed"], true);

        // B's registry events reach the default ledger with no name, target,
        // source or content hash, and the neutral originator.
        let events: Vec<(String, String, String)> = hub
            .db()
            .read(|c| {
                let mut stmt = c.prepare(
                    "SELECT channel, COALESCE(originator, ''), payload FROM event_log \
                     WHERE channel LIKE 'skill.%' ORDER BY seq",
                )?;
                let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
                Ok(rows.collect::<Result<Vec<_>, _>>()?)
            })
            .unwrap();
        let channels: Vec<&str> = events.iter().map(|e| e.0.as_str()).collect();
        assert_eq!(channels, ["skill.published", "skill.assigned", "skill.unassigned"], "{events:?}");
        let b_hash = hub
            .db()
            .read(|c| {
                Ok(c.query_row("SELECT content_hash FROM skill_versions WHERE org_id = 'org-b'", [], |r| {
                    r.get::<_, String>(0)
                })?)
            })
            .unwrap();
        for (channel, originator, payload) in &events {
            assert_eq!(originator, crate::approvals::NEUTRAL_ORIGINATOR, "{channel}");
            for secret in ["review-diff", "builder-1", "SKILL.md", "ops-bot", b_hash.as_str()] {
                assert!(!payload.contains(secret), "{channel} carries {secret}: {payload}");
            }
            let p: Value = serde_json::from_str(payload).unwrap();
            assert_eq!(p["name"], Value::Null, "{payload}");
        }
        let published: Value = serde_json::from_str(&events[0].2).unwrap();
        assert_eq!((published["version"].as_i64(), published["content_hash"].is_null()), (Some(1), true));
        assert_eq!(published["staging_id"], b_staging.as_str());
        let assigned: Value = serde_json::from_str(&events[1].2).unwrap();
        assert_eq!((assigned["target_type"].as_str(), assigned["target"].is_null()), (Some("agent"), true));

        // The default organization's own events keep their names.
        let staged = again["staging_id"].as_str().unwrap().to_string();
        approve(again["approval_id"].as_i64().unwrap());
        publish_staged(&a, who, &staged).unwrap();
        let (originator, payload): (String, String) = hub
            .db()
            .read(|c| {
                Ok(c.query_row(
                    "SELECT originator, payload FROM event_log WHERE channel = 'skill.published' \
                     ORDER BY seq DESC LIMIT 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            })
            .unwrap();
        assert_eq!(originator, who);
        let p: Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(p["name"], "review-diff", "{payload}");
        assert!(p["content_hash"].is_string(), "{payload}");
    }

    #[tokio::test]
    async fn org_b_yank_binds_org_id_redacts_ledger_and_masks_foreign_versions() {
        use ua_core::{ActorKind, Caller, Profile, identity::Transport};
        let home = tempfile::tempdir().unwrap();
        let mut cfg = ua_core::Config::for_home(home.path());
        cfg.human_identities = vec!["operator".into()];
        let hub = crate::Hub::in_memory(cfg).unwrap();
        hub.db()
            .write(|tx| {
                tx.execute(
                    "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) VALUES \
                     ('org-b', 'org-b', 'Org B', '[\"developer\", \"coordinator\"]', '2026-01-01T00:00:00+00:00')",
                    [],
                )?;
                let md = "---\nname: secret-skill\ndescription: Secret org skill.\n---\nBody.\n";
                let h = content_hash(md);
                tx.execute(
                    "INSERT INTO skill_versions (org_id, name, version, content_hash, source, content, \
                     published_by, published_at) VALUES ('org-b', 'secret-skill', 1, ?1, 'skills/secret-skill/SKILL.md', \
                     ?2, 'operator', '2026-01-01T00:00:00+00:00')",
                    params![h, md],
                )?;
                tx.execute(
                    "INSERT INTO skill_versions (org_id, name, version, content_hash, source, content, \
                     published_by, published_at) VALUES ('default', 'default-only', 1, ?1, 'skills/default-only/SKILL.md', \
                     ?2, 'operator', '2026-01-01T00:00:00+00:00')",
                    params![h, md],
                )?;
                Ok(())
            })
            .unwrap();

        let b_ctx = ToolCtx {
            hub: hub.clone(),
            caller: Caller {
                label: "operator".into(),
                kind: ActorKind::Human,
                profile: Profile::Coordinator,
                enforce_profile: true,
                session_key: Some("s1".into()),
                transport: Transport::Mcp,
                org_id: "org-b".into(),
                principal_kind: None,
                principal_id: None,
                oauth: None,
            },
            resolved_profile: None,
        };

        // Attempting to yank a default-org skill from org-b returns `not_found`.
        let foreign_err = yank_as(
            &b_ctx,
            "operator".into(),
            YankParams { name: "default-only".into(), version: 1, reason: Some("nope".into()) },
        )
        .unwrap_err();
        assert_eq!(foreign_err.code(), "not_found");

        // Yanking org-b's own version parks an approval bound to org-b.
        let req_id = match yank_as(
            &b_ctx,
            "operator".into(),
            YankParams { name: "secret-skill".into(), version: 1, reason: Some("secret-leak-note".into()) },
        ) {
            Err(UaError::ApprovalRequired { approval_id, .. }) => approval_id,
            other => panic!("expected pending approval: {other:?}"),
        };
        let (a_org, a_payload): (String, Value) = hub
            .db()
            .read(move |c| {
                let (o, p): (String, String) =
                    c.query_row("SELECT org_id, payload FROM approvals WHERE id = ?1", [req_id], |r| {
                        Ok((r.get(0)?, r.get(1)?))
                    })?;
                Ok((o, serde_json::from_str(&p)?))
            })
            .unwrap();
        assert_eq!(a_org, "org-b");
        assert_eq!(a_payload["org_id"], "org-b");
        assert_eq!(a_payload["action"], "yank");

        hub.db()
            .write(move |tx| {
                tx.execute(
                    "UPDATE approvals SET status = 'approved', resolved_by = 'operator', resolved_at = ?2, \
                     updated_at = ?2 WHERE id = ?1",
                    params![req_id, ua_core::time::now()],
                )?;
                Ok(())
            })
            .unwrap();
        let res = yank_as(
            &b_ctx,
            "operator".into(),
            YankParams { name: "secret-skill".into(), version: 1, reason: Some("secret-leak-note".into()) },
        )
        .unwrap();
        assert_eq!(res["ok"], true);

        // Verify ORG-EVENT-DEFAULT redaction on `skill.yanked`.
        let (orig, payload): (String, String) = hub
            .db()
            .read(|c| {
                Ok(c.query_row(
                    "SELECT COALESCE(originator, ''), payload FROM event_log \
                     WHERE channel = 'skill.yanked' ORDER BY seq DESC LIMIT 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            })
            .unwrap();
        assert_eq!(orig, crate::approvals::NEUTRAL_ORIGINATOR);
        for secret in ["secret-skill", "secret-leak-note", "operator"] {
            assert!(!payload.contains(secret), "skill.yanked leaked {secret}: {payload}");
        }
        let p: Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(p["name"], Value::Null);
        assert_eq!(p["content_hash"], Value::Null);
        assert_eq!(p["reason"], Value::Null);
        assert_eq!(p["version"], 1);
    }

    #[test]
    fn install_stage_failure_leaves_no_partial_package_on_disk() {
        let root = tempfile::tempdir().unwrap();
        let ws_real = root.path().canonicalize().unwrap();
        let parts = vec!["skills".to_string()];
        let members = vec![
            PackageMember {
                path: "SKILL.md".into(),
                bytes: b"---\nname: atomic-test\ndescription: Test.\n---\nBody.\n".to_vec(),
                sha256: sha256_bytes(b"---\nname: atomic-test\ndescription: Test.\n---\nBody.\n"),
                mode: MODE_FILE,
            },
            // Invalid path forces a failure mid-staging AFTER SKILL.md has been written.
            PackageMember {
                path: "../escape.txt".into(),
                bytes: b"bad".to_vec(),
                sha256: sha256_bytes(b"bad"),
                mode: MODE_FILE,
            },
        ];
        let known = BTreeSet::new();
        let err = stage_and_swap_members(
            &ws_real,
            &parts,
            "skills",
            "atomic-test",
            &members,
            false,
            &known,
            || Ok(()),
        )
        .unwrap_err();
        assert_eq!(err.code(), "invalid_argument");
        assert!(!ws_real.join("skills/atomic-test").exists(), "failed install must leave no destination dir");
        let leftover: Vec<_> = std::fs::read_dir(ws_real.join("skills")).unwrap().collect();
        assert!(leftover.is_empty(), "failed install must clean up staging dir: {leftover:?}");
    }

    #[test]
    fn install_audit_failure_prevents_swap_and_cleans_up_staging() {
        let root = tempfile::tempdir().unwrap();
        let ws_real = root.path().canonicalize().unwrap();
        let parts = vec!["skills".to_string()];
        let md = b"---\nname: audit-fail\ndescription: Test.\n---\nBody.\n";
        let members = vec![PackageMember {
            path: "SKILL.md".into(),
            bytes: md.to_vec(),
            sha256: sha256_bytes(md),
            mode: MODE_FILE,
        }];
        let known = BTreeSet::new();
        let err =
            stage_and_swap_members(&ws_real, &parts, "skills", "audit-fail", &members, false, &known, || {
                Err(UaError::internal("simulated ledger write failure"))
            })
            .unwrap_err();
        assert_eq!(err.code(), "internal");
        assert!(
            !ws_real.join("skills/audit-fail").exists(),
            "failed ledger append must prevent swap and leave no unaudited install"
        );
        let leftover: Vec<_> = std::fs::read_dir(ws_real.join("skills")).unwrap().collect();
        assert!(leftover.is_empty(), "failed ledger append must clean up staging dir: {leftover:?}");
    }

    #[cfg(unix)]
    #[test]
    fn install_parent_symlink_swap_before_rename_aborts_without_touching_outside() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let ws_real = root.path().canonicalize().unwrap();
        let outside_real = outside.path().canonicalize().unwrap();

        // Plant a decoy skill directory inside `outside` to verify it is neither
        // overwritten nor deleted if a parent dir is swapped for a symlink.
        let outside_dest = outside_real.join("swap-skill");
        std::fs::create_dir_all(&outside_dest).unwrap();
        std::fs::write(outside_dest.join("SKILL.md"), "outside sentinel").unwrap();
        std::fs::write(outside_dest.join("precious.txt"), "do not touch").unwrap();

        let md = b"---\nname: swap-skill\ndescription: Test.\n---\nBody.\n";
        let members = vec![PackageMember {
            path: "SKILL.md".into(),
            bytes: md.to_vec(),
            sha256: sha256_bytes(md),
            mode: MODE_FILE,
        }];
        let parts = vec!["area".to_string(), "skills".to_string()];
        let known = BTreeSet::new();

        // Deterministically swap `<ws>/area` for a symlink to `outside` right
        // after staging finishes and right before the `renameat` swap.
        let area_path = ws_real.join("area");
        let moved_area = ws_real.join("area-moved");
        let outside_for_hook = outside_real.clone();
        let audit_called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let audit_flag = audit_called.clone();
        let err = install_fs::stage_and_swap_members_with_hook(
            &ws_real,
            &parts,
            "area/skills",
            "swap-skill",
            &members,
            false,
            &known,
            move || {
                std::fs::rename(&area_path, &moved_area).unwrap();
                symlink(&outside_for_hook, &area_path).unwrap();
            },
            move || {
                audit_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(err.code(), "invalid_argument", "expected symlink refusal, got {err:?}");
        assert!(
            !audit_called.load(std::sync::atomic::Ordering::SeqCst),
            "aborted symlink swap must not record an audit event"
        );

        // Outside directory must be completely untouched.
        assert_eq!(std::fs::read_to_string(outside_dest.join("SKILL.md")).unwrap(), "outside sentinel");
        assert_eq!(std::fs::read_to_string(outside_dest.join("precious.txt")).unwrap(), "do not touch");
        // Original moved target dir must have cleaned up its staging dir and have no installed skill.
        let orig_skills = ws_real.join("area-moved/skills");
        assert!(!orig_skills.join("swap-skill").exists());
        let leftover: Vec<_> = std::fs::read_dir(&orig_skills).unwrap().collect();
        assert!(leftover.is_empty(), "staging dir must be cleaned up on abort: {leftover:?}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn install_traverses_execute_only_ancestor_with_o_path() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let ws_real = root.path().canonicalize().unwrap();
        let exec_only_ancestor = ws_real.join("exec-only");
        let target_dir = exec_only_ancestor.join("skills");
        std::fs::create_dir_all(&target_dir).unwrap();

        struct RestoreMode(PathBuf);
        impl Drop for RestoreMode {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
            }
        }
        // Mode 0o111 denies O_RDONLY even to the owner while allowing O_PATH traversal.
        std::fs::set_permissions(&exec_only_ancestor, std::fs::Permissions::from_mode(0o111)).unwrap();
        let _restore = RestoreMode(exec_only_ancestor.clone());

        let md = b"---\nname: exec-ancestor\ndescription: Test.\n---\nBody.\n";
        let members = vec![PackageMember {
            path: "SKILL.md".into(),
            bytes: md.to_vec(),
            sha256: sha256_bytes(md),
            mode: MODE_FILE,
        }];
        let parts = vec!["exec-only".to_string(), "skills".to_string()];
        let known = BTreeSet::new();
        stage_and_swap_members(
            &ws_real,
            &parts,
            "exec-only/skills",
            "exec-ancestor",
            &members,
            false,
            &known,
            || Ok(()),
        )
        .expect("O_PATH ancestor walk must traverse execute-only (0111/0711) ancestors");

        assert_eq!(std::fs::read(target_dir.join("exec-ancestor/SKILL.md")).unwrap(), md);
    }

    #[test]
    fn install_cleans_verified_leftover_backups_and_preserves_unverified_ones() {
        let root = tempfile::tempdir().unwrap();
        let ws_real = root.path().canonicalize().unwrap();
        let target_dir = ws_real.join("skills");
        std::fs::create_dir_all(&target_dir).unwrap();

        let old_md = b"---\nname: sweep-skill\ndescription: Old v1.\n---\nOld.\n";
        let old_ref = b"old reference\n";
        let mut old_map = BTreeMap::new();
        old_map.insert(
            "SKILL.md".into(),
            PackageMember {
                path: "SKILL.md".into(),
                bytes: old_md.to_vec(),
                sha256: sha256_bytes(old_md),
                mode: MODE_FILE,
            },
        );
        old_map.insert(
            "references/a.md".into(),
            PackageMember {
                path: "references/a.md".into(),
                bytes: old_ref.to_vec(),
                sha256: sha256_bytes(old_ref),
                mode: MODE_FILE,
            },
        );
        let old_hash = package_hash(&build_manifest(&old_map));
        let mut known = BTreeSet::new();
        known.insert(old_hash);

        // 1. Legitimate leftover backup matching published v1 -> MUST be cleaned up.
        let valid_backup = target_dir.join(".sweep-skill.ua-backup-deadbeef1234");
        std::fs::create_dir_all(valid_backup.join("references")).unwrap();
        std::fs::write(valid_backup.join("SKILL.md"), old_md).unwrap();
        std::fs::write(valid_backup.join("references/a.md"), old_ref).unwrap();

        // 2. Empty leftover backup -> MUST be cleaned up.
        let empty_backup = target_dir.join(".sweep-skill.ua-backup-empty0000000");
        std::fs::create_dir_all(&empty_backup).unwrap();

        // 3. Unverified backup dir holding an extra unknown file -> MUST NOT be deleted.
        let trap_backup = target_dir.join(".sweep-skill.ua-backup-trap99999999");
        std::fs::create_dir_all(trap_backup.join("references")).unwrap();
        std::fs::write(trap_backup.join("SKILL.md"), old_md).unwrap();
        std::fs::write(trap_backup.join("references/a.md"), old_ref).unwrap();
        std::fs::write(trap_backup.join("unknown.txt"), "keep me").unwrap();

        let new_md = b"---\nname: sweep-skill\ndescription: New v2.\n---\nNew.\n";
        let new_members = vec![PackageMember {
            path: "SKILL.md".into(),
            bytes: new_md.to_vec(),
            sha256: sha256_bytes(new_md),
            mode: MODE_FILE,
        }];
        let parts = vec!["skills".to_string()];
        stage_and_swap_members(
            &ws_real,
            &parts,
            "skills",
            "sweep-skill",
            &new_members,
            false,
            &known,
            || Ok(()),
        )
        .expect("install succeeds and sweeps verified leftover backups");

        assert!(!valid_backup.exists(), "verified leftover backup must be removed");
        assert!(!empty_backup.exists(), "empty leftover backup must be removed");
        assert_eq!(
            std::fs::read_to_string(trap_backup.join("unknown.txt")).unwrap(),
            "keep me",
            "unverified backup containing unknown files must never be deleted"
        );
    }

    #[test]
    fn stage_refuses_enforced_profile_without_fs_read() {
        use ua_core::{ActorKind, Caller, Profile, identity::Transport};

        let ws = tempfile::tempdir().unwrap();
        let cfg = ua_core::Config { workspace: Some(ws.path().to_path_buf()), ..Default::default() };
        let hub = crate::Hub::in_memory(cfg).unwrap();
        let caller = Caller {
            label: "ops-bot".into(),
            kind: ActorKind::Agent,
            profile: Profile::Operator,
            enforce_profile: true,
            session_key: Some("s-op".into()),
            transport: Transport::Mcp,
            org_id: ua_core::DEFAULT_ORG.into(),
            principal_kind: None,
            principal_id: None,
            oauth: None,
        };
        let ctx = ToolCtx { hub, caller, resolved_profile: None };
        let err = stage(&ctx, "ops-bot", Some("demo-skill".into()), "skills/demo-skill").unwrap_err();
        assert_eq!(err.reason_code(), Some("profile_denied"), "{err:?}");
        assert!(
            err.to_string().contains("reads the workspace"),
            "expected stage()'s own fs_read guard message, got: {err}"
        );
    }
}
