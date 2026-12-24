//! Storage schema of the organization registry.
//!
//! Released parts are checksum-locked by `ua-store` (SHA-256 of `sql`): never
//! edit one; add a new versioned part instead.
//!
//! This part is the registry slice. It creates the `orgs` row the design's
//! office table references, and the office, role, seat and service tables.
//! It does not add `org_id` to the existing tenant tables, and it is not
//! `organization.v1` or `organization.v3`: those parts land with the tenancy
//! and team slices. The `CREATE TABLE IF NOT EXISTS` statements match the
//! design's `orgs` and `offices` columns, so a later part that creates the
//! same tables leaves them in place.

use ua_store::SchemaPart;

pub const SCHEMA: SchemaPart = SchemaPart {
    name: "organization.registry.v1",
    sql: "
CREATE TABLE IF NOT EXISTS orgs (
    id                        TEXT PRIMARY KEY,
    slug                      TEXT NOT NULL UNIQUE,
    display_name              TEXT NOT NULL,
    status                    TEXT NOT NULL DEFAULT 'active'
                              CHECK (status IN ('active','suspended')),
    allowed_profiles          TEXT NOT NULL
        DEFAULT '[\"public\",\"remote-assistant\",\"research\",\"acp-session\",\"reviewer\",\"developer\",\"lead\"]'
        CHECK (json_valid(allowed_profiles) AND json_type(allowed_profiles) = 'array'),
    memory_default_visibility TEXT NOT NULL DEFAULT 'private'
                              CHECK (memory_default_visibility IN ('private','team','org')),
    self_organization         INTEGER NOT NULL DEFAULT 1 CHECK (self_organization IN (0,1)),
    proposal_daily_limit      INTEGER NOT NULL DEFAULT 10 CHECK (proposal_daily_limit > 0),
    memory_consolidator_label TEXT,
    allow_remote_embedder     INTEGER NOT NULL DEFAULT 0 CHECK (allow_remote_embedder IN (0,1)),
    created_at                TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS orgs_no_delete BEFORE DELETE ON orgs
BEGIN SELECT RAISE(ABORT, 'organizations are suspended, never deleted'); END;

INSERT OR IGNORE INTO orgs (id, slug, display_name, status, allowed_profiles,
                            memory_default_visibility, created_at)
    VALUES ('default', 'default', 'Default organization', 'active',
            '[\"public\",\"remote-assistant\",\"remote-vault-curator\",\"research\",\"acp-session\",\"operator\",\"reviewer\",\"developer\",\"lead\",\"coordinator\"]',
            'org', '2026-01-01T00:00:00+00:00');

CREATE TABLE IF NOT EXISTS offices (
    id         TEXT PRIMARY KEY,
    org_id     TEXT NOT NULL REFERENCES orgs(id),
    slug       TEXT NOT NULL,
    name       TEXT NOT NULL,
    profiles   TEXT NOT NULL CHECK (json_valid(profiles) AND json_type(profiles) = 'array'),
    created_at TEXT NOT NULL,
    UNIQUE (org_id, slug),
    UNIQUE (org_id, id)
);

CREATE TABLE IF NOT EXISTS org_role_grants (
    org_id   TEXT NOT NULL REFERENCES orgs(id),
    label    TEXT NOT NULL COLLATE NOCASE,
    role     TEXT NOT NULL
             CHECK (role IN ('org_owner','org_admin','team_lead','member','auditor')),
    added_by TEXT NOT NULL,
    added_at TEXT NOT NULL,
    PRIMARY KEY (org_id, label)
);

CREATE TABLE IF NOT EXISTS org_seats (
    org_id     TEXT NOT NULL,
    label      TEXT NOT NULL COLLATE NOCASE,
    office_id  TEXT NOT NULL,
    profile    TEXT NOT NULL,
    agent_kind TEXT NOT NULL CHECK (agent_kind IN ('local','cloud')),
    created_at TEXT NOT NULL,
    PRIMARY KEY (org_id, label),
    FOREIGN KEY (org_id, office_id) REFERENCES offices(org_id, id)
);

CREATE TABLE IF NOT EXISTS org_service_identities (
    org_id TEXT NOT NULL REFERENCES orgs(id),
    label  TEXT NOT NULL COLLATE NOCASE,
    PRIMARY KEY (org_id, label)
);
",
};

pub fn schema_parts() -> Vec<SchemaPart> {
    vec![SCHEMA]
}

/// `organization.v2.org_approval_roles` (task #3102): the roles whose
/// membership in an organization may resolve its approvals there, a JSON
/// array of writer roles (`["org_owner"]` by default). One additive column on
/// `orgs`; the registry validates values in `update_settings`.
pub const ORG_APPROVAL_ROLES_PART: SchemaPart = SchemaPart {
    name: "organization.v2.org_approval_roles",
    sql: "ALTER TABLE orgs ADD COLUMN approval_roles TEXT NOT NULL DEFAULT '[\"org_owner\"]' \
          CHECK (json_valid(approval_roles) AND json_type(approval_roles) = 'array');",
};

/// `organization.v2.kg_extraction` (task #3149, KG K7): per-organization
/// opt-in for model-assisted KG extraction (`kg_model_extraction`, default off;
/// `org_owner` authority) and optional per-organization confidence floor
/// override (`kg_accept_threshold`, `org_admin` authority; may only raise the
/// hub default, never lower it).
pub const ORG_KG_EXTRACTION_PART: SchemaPart = SchemaPart {
    name: "organization.v2.kg_extraction",
    sql: "ALTER TABLE orgs ADD COLUMN kg_model_extraction INTEGER NOT NULL DEFAULT 0 \
          CHECK (kg_model_extraction IN (0,1));\n\
          ALTER TABLE orgs ADD COLUMN kg_accept_threshold REAL \
          CHECK (kg_accept_threshold IS NULL OR (kg_accept_threshold >= 0.0 AND kg_accept_threshold <= 1.0));",
};

/// `organization.v2.steering` (task #3195, slice 4): per-organization opt-in
/// settings for the built-in nudge-only steering reactor (off by default,
/// `org_owner`-only and human-approval-gated via `org_settings_update`).
pub const ORG_STEERING_PART: SchemaPart = SchemaPart {
    name: "organization.v2.steering",
    sql: "ALTER TABLE orgs ADD COLUMN steering_idle_watchdog INTEGER NOT NULL DEFAULT 0 \
          CHECK (steering_idle_watchdog IN (0,1));\n\
          ALTER TABLE orgs ADD COLUMN steering_idle_window_secs INTEGER NOT NULL DEFAULT 900 \
          CHECK (steering_idle_window_secs >= 60 AND steering_idle_window_secs <= 86400);\n\
          ALTER TABLE orgs ADD COLUMN steering_publish_nudge INTEGER NOT NULL DEFAULT 0 \
          CHECK (steering_publish_nudge IN (0,1));\n\
          ALTER TABLE orgs ADD COLUMN steering_max_nudges_per_claim INTEGER NOT NULL DEFAULT 3 \
          CHECK (steering_max_nudges_per_claim >= 1 AND steering_max_nudges_per_claim <= 20);",
};

/// `organization.v3.steering_halt` (`docs/steering-halts.md` §5, task #3226
/// Slice 1): per-organization opt-in settings for `silence_watchdog` and
/// `duplicate_claim_guard`, defaulting to off and `warn` mode (`org_owner` +
/// human-approval-gated via `org_settings_update`).
pub const ORG_STEERING_HALT_PART: SchemaPart = SchemaPart {
    name: "organization.v3.steering_halt",
    sql: "ALTER TABLE orgs ADD COLUMN steering_silence_watchdog INTEGER NOT NULL DEFAULT 0 \
          CHECK (steering_silence_watchdog IN (0,1));\n\
          ALTER TABLE orgs ADD COLUMN steering_silence_window_secs INTEGER NOT NULL DEFAULT 1800 \
          CHECK (steering_silence_window_secs >= 300 AND steering_silence_window_secs <= 86400);\n\
          ALTER TABLE orgs ADD COLUMN steering_duplicate_claim_guard INTEGER NOT NULL DEFAULT 0 \
          CHECK (steering_duplicate_claim_guard IN (0,1));\n\
          ALTER TABLE orgs ADD COLUMN steering_halt_mode TEXT NOT NULL DEFAULT 'warn' \
          CHECK (steering_halt_mode IN ('warn', 'enforce'));\n\
          ALTER TABLE orgs ADD COLUMN steering_max_halts_per_hour INTEGER NOT NULL DEFAULT 3 \
          CHECK (steering_max_halts_per_hour >= 1 AND steering_max_halts_per_hour <= 20);",
};

/// `organization.v4.approval_reusable_passes` (`docs/approvals.md` §2.3,
/// task #3185 Slice 1): per-organization opt-in allow-list of tools eligible
/// for session-scoped reusable approval passes. Defaults to `'[]'` (empty);
/// managed by `org_owner` via human-approved `org_settings_update` and bounded
/// to the compiled low-risk opt-in tool set.
pub const ORG_APPROVAL_REUSABLE_PASSES_PART: SchemaPart = SchemaPart {
    name: "organization.v4.approval_reusable_passes",
    sql: "ALTER TABLE orgs ADD COLUMN approval_reusable_pass_tools TEXT NOT NULL DEFAULT '[]' \
          CHECK (json_valid(approval_reusable_pass_tools) AND json_type(approval_reusable_pass_tools) = 'array');",
};

/// The name of [`PEOPLE_PART`].
pub const PEOPLE_PART_NAME: &str = "organization.v2.people";

/// `organization.v2.people`: people (`docs/identity-migration.md`, slice M1;
/// `docs/organization.md`, *People*). Schema only: nothing writes these
/// tables yet. The bootstrap, `authz` reading memberships and login choosing
/// one are M2; adding and changing memberships is M3; enrolment stays closed.
///
/// - `users`: one row per human, global across organizations, carrying **no
///   name** (open question 3), not even a display name: a person's name is
///   org-local and lives on the membership, so nothing global can carry one
///   person's name across an organization boundary. The id is a hub-minted
///   UUIDv7, never derived from a name; it never changes, a row's rowid never
///   changes, a row is never deleted (a user is suspended instead), and an
///   insert colliding with an existing row is refused rather than replacing
///   it.
/// - `org_memberships`: one row per user and organization, `PRIMARY KEY
///   (org_id, user_id)`, and the person's name in that organization, unique
///   per organization case-insensitively (`org_memberships_org_name_nocase`),
///   like an agent label; an agent label and a person name are different
///   resource types and never collide (§10 row 13). One user may hold
///   different names in different organizations. The `role` `CHECK` holds
///   the contract's five values (open question 7). The membership's user
///   never changes, and a write that would replace another membership
///   (`INSERT OR REPLACE`, `UPDATE OR REPLACE` of the name) is refused,
///   because REPLACE deletes the other row without its delete trigger.
///   No separate guard covers an `UPDATE OR REPLACE` that changes
///   `user_id`: `org_memberships_user_immutable` fires first and aborts.
///   Every insert, rename and delete writes `principal_names` (kind `user`)
///   in the same statement, as I4's triggers do for agents and nodes: an
///   insert opens an interval from `added_at`, a rename closes it and opens
///   the new name, a delete closes it. A close stamps SQLite's `now`, clamped
///   to the interval's `from_at` so an interval never closes before it opens
///   (`added_at` comes from the writer's clock, which may be ahead of
///   SQLite's), and a rename's new interval opens at that close. Its `org_id`
///   triggers come from [`PEOPLE_TENANT_PART`].
/// - `org_bootstrap`: the once-only tombstone of the bootstrap (M2), one row
///   per configured label, naming the user it created. Written once, never
///   changed or deleted, so a restart never re-promotes a removed owner.
///
/// Released parts are immutable; a change is a new part.
pub const PEOPLE_PART: SchemaPart = SchemaPart {
    name: PEOPLE_PART_NAME,
    sql: "
CREATE TABLE users (
    id         TEXT PRIMARY KEY NOT NULL,
    status     TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended')),
    bootstrap  INTEGER NOT NULL DEFAULT 0 CHECK (bootstrap IN (0,1)),
    created_at TEXT NOT NULL
);
CREATE TRIGGER users_id_immutable BEFORE UPDATE OF id ON users
WHEN NEW.id IS NOT OLD.id
BEGIN SELECT RAISE(ABORT, 'a user''s id cannot change'); END;
CREATE TRIGGER users_no_rowid_update BEFORE UPDATE ON users
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN SELECT RAISE(ABORT, 'a user row''s rowid cannot change'); END;
CREATE TRIGGER users_no_delete BEFORE DELETE ON users
BEGIN SELECT RAISE(ABORT, 'users are suspended, never deleted'); END;
CREATE TRIGGER users_replace_refused BEFORE INSERT ON users
WHEN EXISTS (SELECT 1 FROM users u WHERE u.id = NEW.id OR u.rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'a user already holds this id'); END;

CREATE TABLE org_memberships (
    org_id   TEXT NOT NULL REFERENCES orgs(id),
    user_id  TEXT NOT NULL REFERENCES users(id),
    name     TEXT NOT NULL,
    role     TEXT NOT NULL
             CHECK (role IN ('org_owner','org_admin','team_lead','member','auditor')),
    profile  TEXT,
    consolidate_private INTEGER NOT NULL DEFAULT 0 CHECK (consolidate_private IN (0,1)),
    added_by TEXT NOT NULL,
    added_at TEXT NOT NULL,
    PRIMARY KEY (org_id, user_id)
);
CREATE UNIQUE INDEX org_memberships_org_name_nocase ON org_memberships (org_id, name COLLATE NOCASE);
CREATE INDEX org_memberships_by_user ON org_memberships (user_id);
-- No separate replace guard for an `UPDATE OR REPLACE` that changes
-- `user_id`: `org_memberships_user_immutable` is a BEFORE trigger and aborts
-- any change of the user before conflict resolution runs, so the REPLACE
-- never gets to delete the row it would collide with.
CREATE TRIGGER org_memberships_user_immutable BEFORE UPDATE OF user_id ON org_memberships
WHEN NEW.user_id IS NOT OLD.user_id
BEGIN SELECT RAISE(ABORT, 'a membership''s user cannot change'); END;
CREATE TRIGGER org_memberships_no_rowid_update BEFORE UPDATE ON org_memberships
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN SELECT RAISE(ABORT, 'a membership row''s rowid cannot change'); END;
CREATE TRIGGER org_memberships_replace_refused BEFORE INSERT ON org_memberships
WHEN EXISTS (SELECT 1 FROM org_memberships m
             WHERE m.rowid = NEW.rowid
                OR (m.org_id = NEW.org_id AND (m.user_id = NEW.user_id OR m.name = NEW.name COLLATE NOCASE)))
BEGIN SELECT RAISE(ABORT, 'a membership already holds this user or name in this organization'); END;
CREATE TRIGGER org_memberships_rename_replace_refused BEFORE UPDATE OF name ON org_memberships
WHEN EXISTS (SELECT 1 FROM org_memberships m
             WHERE m.org_id = NEW.org_id AND m.name = NEW.name COLLATE NOCASE AND m.rowid IS NOT OLD.rowid)
BEGIN SELECT RAISE(ABORT, 'a membership already holds this user or name in this organization'); END;
CREATE TRIGGER org_memberships_name_open AFTER INSERT ON org_memberships
BEGIN
    INSERT INTO principal_names (org_id, kind, id, label, from_at)
    VALUES (NEW.org_id, 'user', NEW.user_id, NEW.name, NEW.added_at);
END;
-- A close stamps SQLite's `now` but never before the interval opened
-- (`from_at` is the writer's `added_at`, from a clock that may be ahead of
-- SQLite's), and the renamed interval opens where the old one closed.
CREATE TRIGGER org_memberships_name_rename AFTER UPDATE OF name ON org_memberships
WHEN NEW.name IS NOT OLD.name COLLATE BINARY
BEGIN
    UPDATE principal_names
    SET to_at = CASE WHEN strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now') < from_at THEN from_at
                     ELSE strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now') END
    WHERE org_id = OLD.org_id AND kind = 'user' AND id = OLD.user_id AND to_at IS NULL;
    INSERT INTO principal_names (org_id, kind, id, label, from_at)
    VALUES (NEW.org_id, 'user', NEW.user_id, NEW.name,
            COALESCE((SELECT p.to_at FROM principal_names p
                      WHERE p.org_id = OLD.org_id AND p.kind = 'user' AND p.id = OLD.user_id
                      ORDER BY p.seq DESC LIMIT 1),
                     strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now')));
END;
CREATE TRIGGER org_memberships_name_close AFTER DELETE ON org_memberships
BEGIN
    UPDATE principal_names
    SET to_at = CASE WHEN strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now') < from_at THEN from_at
                     ELSE strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now') END
    WHERE org_id = OLD.org_id AND kind = 'user' AND id = OLD.user_id AND to_at IS NULL;
END;

CREATE TABLE org_bootstrap (
    label     TEXT PRIMARY KEY NOT NULL COLLATE NOCASE,
    user_id   TEXT NOT NULL REFERENCES users(id),
    synced_at TEXT NOT NULL
);
CREATE TRIGGER org_bootstrap_fixed BEFORE UPDATE ON org_bootstrap
BEGIN SELECT RAISE(ABORT, 'the bootstrap tombstone is written once and never changed'); END;
CREATE TRIGGER org_bootstrap_no_delete BEFORE DELETE ON org_bootstrap
BEGIN SELECT RAISE(ABORT, 'the bootstrap tombstone is written once and never changed'); END;
CREATE TRIGGER org_bootstrap_no_replace BEFORE INSERT ON org_bootstrap
WHEN EXISTS (SELECT 1 FROM org_bootstrap b WHERE b.label = NEW.label OR b.rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'the bootstrap tombstone is written once and never changed'); END;
",
};

/// The name of [`PEOPLE_TENANT_PART`].
pub const PEOPLE_TENANT_PART_NAME: &str = "organization.v2.people.tenant";

/// `organization.v2.people.tenant`: the generated `_org_exists`,
/// `_org_immutable` and no-move triggers of `org_memberships`, which is born
/// with `org_id NOT NULL`, so the part adds no column and backfills nothing.
/// Applied right after [`PEOPLE_PART`]. `users` and `org_bootstrap` are
/// global identity: the membership carries the organization.
pub const PEOPLE_TENANT_PART: ua_store::Procedure =
    ua_store::org::tenant_part(PEOPLE_TENANT_PART_NAME, &["org_memberships"]);

/// The people parts (slice M1), in application order. Not in
/// [`schema_parts`]: `ua-tools` registers them after the identity backfill
/// (I6), because a membership writes the name timeline (`principal_names`,
/// `identity.v1.store`).
pub fn people_parts() -> Vec<ua_store::Part> {
    vec![PEOPLE_PART.into(), PEOPLE_TENANT_PART.into()]
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;

    #[test]
    fn the_registry_part_keeps_its_checksum() {
        let sum = hex::encode(Sha256::digest(SCHEMA.sql.as_bytes()));
        assert_eq!(
            (SCHEMA.name, sum.as_str()),
            ("organization.registry.v1", "407e631c88b4e9c632fdffaa883fe1ac93d70744ac78134584e70a2dd9a7ab62"),
            "released schema part checksum"
        );
    }
}
