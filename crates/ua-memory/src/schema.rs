//! Storage schema of the memory domain: the notes table with its FTS5 index
//! and triggers, the version history and the note vectors.
//!
//! Released parts are checksum-locked by `ua-store` (SHA-256 of `sql`): never
//! edit one; add a new versioned part (`"memory.v2"`) instead.

use ua_store::{Part, Procedure, SchemaPart};

/// Notes, their full-text index and the triggers that keep it current.
///
/// `seq` is the stable integer key the external-content FTS table mirrors
/// (an implicit rowid may change on VACUUM); `id` is the public note id.
/// Every timestamp column holds the storage form of `ua_core::time`
/// (`YYYY-MM-DDTHH:MM:SS+00:00`), so SQL compares them as text.
pub const SCHEMA: SchemaPart = SchemaPart {
    name: "memory.v1",
    sql: "
CREATE TABLE IF NOT EXISTS memory (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    title TEXT,
    content TEXT NOT NULL,
    tags TEXT NOT NULL DEFAULT '[]',
    author TEXT,
    updated_by TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    salience REAL NOT NULL DEFAULT 0.5,
    confidence REAL,
    last_accessed TEXT,
    access_count INTEGER NOT NULL DEFAULT 0,
    source_host TEXT,
    superseded_by TEXT,
    expires_at TEXT,
    feedback_helpful INTEGER NOT NULL DEFAULT 0,
    feedback_not_helpful INTEGER NOT NULL DEFAULT 0,
    feedback_stale INTEGER NOT NULL DEFAULT 0,
    feedback_wrong INTEGER NOT NULL DEFAULT 0,
    recalled_count INTEGER NOT NULL DEFAULT 0,
    upvoted_count INTEGER NOT NULL DEFAULT 0,
    last_recalled_at TEXT,
    epistemic TEXT CHECK (epistemic IS NULL OR epistemic IN ('fact','inferred')),
    evidence TEXT,
    valid_from TEXT,
    valid_to TEXT,
    contradicts TEXT
);
CREATE INDEX IF NOT EXISTS idx_memory_updated ON memory(updated_at);
CREATE INDEX IF NOT EXISTS idx_memory_superseded ON memory(superseded_by);
CREATE INDEX IF NOT EXISTS idx_memory_author ON memory(author);

CREATE VIRTUAL TABLE IF NOT EXISTS memory_fts USING fts5(
    title, content, tags,
    content='memory', content_rowid='seq',
    tokenize='porter unicode61 remove_diacritics 2'
);
CREATE TRIGGER IF NOT EXISTS memory_fts_ai AFTER INSERT ON memory BEGIN
    INSERT INTO memory_fts(rowid, title, content, tags)
        VALUES (new.seq, new.title, new.content, new.tags);
END;
CREATE TRIGGER IF NOT EXISTS memory_fts_ad AFTER DELETE ON memory BEGIN
    INSERT INTO memory_fts(memory_fts, rowid, title, content, tags)
        VALUES ('delete', old.seq, old.title, old.content, old.tags);
END;
CREATE TRIGGER IF NOT EXISTS memory_fts_au AFTER UPDATE OF title, content, tags ON memory BEGIN
    INSERT INTO memory_fts(memory_fts, rowid, title, content, tags)
        VALUES ('delete', old.seq, old.title, old.content, old.tags);
    INSERT INTO memory_fts(rowid, title, content, tags)
        VALUES (new.seq, new.title, new.content, new.tags);
END;
",
};

/// Prior content and tags of every note, newest 50 per note. The trigger
/// records whichever path changed the note, attributed to whoever wrote the
/// replaced state; `recorded_at` is when it was replaced.
pub const VERSIONS_SCHEMA: SchemaPart = SchemaPart {
    name: "memory_versions.v1",
    sql: "
CREATE TABLE IF NOT EXISTS memory_versions (
    note_id TEXT NOT NULL REFERENCES memory(id) ON DELETE CASCADE,
    version INTEGER NOT NULL CHECK (version >= 1),
    content TEXT NOT NULL,
    tags TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    actor TEXT,
    recorded_at TEXT NOT NULL,
    PRIMARY KEY (note_id, version)
);
CREATE TRIGGER IF NOT EXISTS memory_versions_capture
BEFORE UPDATE OF content, tags ON memory
FOR EACH ROW
WHEN (OLD.content IS NOT NEW.content OR OLD.tags IS NOT NEW.tags)
BEGIN
    INSERT INTO memory_versions (note_id, version, content, tags, updated_at, actor, recorded_at)
    VALUES (
        OLD.id,
        COALESCE((SELECT MAX(version) FROM memory_versions WHERE note_id = OLD.id), 0) + 1,
        OLD.content,
        OLD.tags,
        OLD.updated_at,
        COALESCE(OLD.updated_by, OLD.author),
        strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now')
    );
    DELETE FROM memory_versions
    WHERE note_id = OLD.id
      AND version <= (SELECT MAX(version) FROM memory_versions WHERE note_id = OLD.id) - 50;
END;
",
};

/// One vector per note. `content_sha` is the SHA-256 of the embedded text
/// (title, a blank line, content), so a stale vector is detectable.
pub const EMBEDDINGS_SCHEMA: SchemaPart = SchemaPart {
    name: "memory_embeddings.v1",
    sql: "
CREATE TABLE IF NOT EXISTS memory_embeddings (
    note_id TEXT PRIMARY KEY NOT NULL REFERENCES memory(id) ON DELETE CASCADE,
    model TEXT NOT NULL,
    dim INTEGER NOT NULL,
    embedding BLOB NOT NULL,
    content_sha TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_memory_embeddings_model ON memory_embeddings(model);
",
};

/// The released, organization-free parts, in application order. The
/// organization parts ([`TENANT_PART`], [`ORG_SCOPE`]) need
/// `organization.v1.store` and are listed by [`org_parts`].
pub fn schema_parts() -> Vec<SchemaPart> {
    vec![SCHEMA, VERSIONS_SCHEMA, EMBEDDINGS_SCHEMA]
}

/// `organization.v1.memory`: `org_id` on `memory`, `memory_versions` and
/// `memory_embeddings` (every existing row filled with the default
/// organization, so nothing is moved or dropped) and their generated
/// `*_org_exists` / `*_org_immutable` triggers. No key rebuild: a note id is
/// hub-generated (random, never caller-chosen) and the version and vector
/// keys are led by it, so two organizations can never collide on a key.
/// Applied after [`schema_parts`] and `organization.v1.store`.
pub const TENANT_PART: Procedure =
    ua_store::org::tenant_part("organization.v1.memory", &["memory", "memory_versions", "memory_embeddings"]);

/// `memory.v2.org_scope`: the version-capture trigger recreated so the
/// history row names its note's organization (the `memory_versions.v1`
/// trigger leaves `org_id` to its default, which would file another
/// organization's history under the default one), triggers that keep a
/// version, a vector and a supersede pointer (set by an update, or already
/// set on an insert) in their note's organization,
/// and indexes led by `org_id` for the listing and the vector scan.
///
/// Every row is in the default organization when this part runs (the tenant
/// part has just added the column), so no row moves and none is dropped.
pub const ORG_SCOPE: SchemaPart = SchemaPart {
    name: "memory.v2.org_scope",
    sql: "
DROP TRIGGER IF EXISTS memory_versions_capture;
CREATE TRIGGER memory_versions_capture
BEFORE UPDATE OF content, tags ON memory
FOR EACH ROW
WHEN (OLD.content IS NOT NEW.content OR OLD.tags IS NOT NEW.tags)
BEGIN
    INSERT INTO memory_versions (org_id, note_id, version, content, tags, updated_at, actor, recorded_at)
    VALUES (
        OLD.org_id,
        OLD.id,
        COALESCE((SELECT MAX(version) FROM memory_versions WHERE note_id = OLD.id), 0) + 1,
        OLD.content,
        OLD.tags,
        OLD.updated_at,
        COALESCE(OLD.updated_by, OLD.author),
        strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now')
    );
    DELETE FROM memory_versions
    WHERE note_id = OLD.id
      AND version <= (SELECT MAX(version) FROM memory_versions WHERE note_id = OLD.id) - 50;
END;

CREATE TRIGGER IF NOT EXISTS memory_versions_org_parent BEFORE INSERT ON memory_versions
WHEN EXISTS (SELECT 1 FROM memory WHERE id = NEW.note_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'memory note belongs to another organization'); END;
CREATE TRIGGER IF NOT EXISTS memory_versions_org_parent_update BEFORE UPDATE OF note_id ON memory_versions
WHEN EXISTS (SELECT 1 FROM memory WHERE id = NEW.note_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'memory note belongs to another organization'); END;

CREATE TRIGGER IF NOT EXISTS memory_embeddings_org_parent BEFORE INSERT ON memory_embeddings
WHEN EXISTS (SELECT 1 FROM memory WHERE id = NEW.note_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'memory note belongs to another organization'); END;
CREATE TRIGGER IF NOT EXISTS memory_embeddings_org_parent_update BEFORE UPDATE OF note_id ON memory_embeddings
WHEN EXISTS (SELECT 1 FROM memory WHERE id = NEW.note_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'memory note belongs to another organization'); END;

CREATE TRIGGER IF NOT EXISTS memory_org_superseded_by BEFORE UPDATE OF superseded_by ON memory
WHEN NEW.superseded_by IS NOT NULL
 AND EXISTS (SELECT 1 FROM memory WHERE id = NEW.superseded_by AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'memory note belongs to another organization'); END;
CREATE TRIGGER IF NOT EXISTS memory_org_superseded_by_insert BEFORE INSERT ON memory
WHEN NEW.superseded_by IS NOT NULL
 AND EXISTS (SELECT 1 FROM memory WHERE id = NEW.superseded_by AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'memory note belongs to another organization'); END;

CREATE INDEX IF NOT EXISTS idx_memory_org_updated ON memory(org_id, updated_at);
CREATE INDEX IF NOT EXISTS idx_memory_embeddings_org_model ON memory_embeddings(org_id, model);
",
};

/// `memory.chunks.v1`: overlapping chunk vectors for long notes, born
/// tenant-scoped (`org_id NOT NULL`), plus same-organization parent fences
/// on both `memory_chunks` and `memory_embeddings`.
pub const CHUNKS_SCHEMA: SchemaPart = SchemaPart {
    name: "memory.chunks.v1",
    sql: "
CREATE TABLE IF NOT EXISTS memory_chunks (
    org_id      TEXT NOT NULL,
    note_id     TEXT NOT NULL REFERENCES memory(id) ON DELETE CASCADE,
    idx         INTEGER NOT NULL CHECK (idx >= 0),
    model       TEXT NOT NULL,
    dim         INTEGER NOT NULL,
    embedding   BLOB NOT NULL,
    content_sha TEXT NOT NULL,
    PRIMARY KEY (note_id, idx)
);
CREATE INDEX IF NOT EXISTS idx_memory_chunks_org_model ON memory_chunks(org_id, model);
CREATE TRIGGER IF NOT EXISTS memory_chunks_org_fence
BEFORE INSERT ON memory_chunks
WHEN NEW.org_id IS NOT (SELECT org_id FROM memory WHERE id = NEW.note_id)
BEGIN SELECT RAISE(ABORT, 'memory_chunks org_id differs from its note'); END;
CREATE TRIGGER IF NOT EXISTS memory_chunks_org_fence_update
BEFORE UPDATE OF note_id ON memory_chunks
WHEN NEW.org_id IS NOT (SELECT org_id FROM memory WHERE id = NEW.note_id)
BEGIN SELECT RAISE(ABORT, 'memory_chunks org_id differs from its note'); END;
CREATE TRIGGER IF NOT EXISTS memory_embeddings_org_fence
BEFORE INSERT ON memory_embeddings
WHEN NEW.org_id IS NOT (SELECT org_id FROM memory WHERE id = NEW.note_id)
BEGIN SELECT RAISE(ABORT, 'memory_embeddings org_id differs from its note'); END;
",
};

/// `organization.v1.memory_chunks`: generated `memory_chunks_org_exists` and
/// `memory_chunks_org_immutable` triggers. `memory_chunks` already carries
/// `org_id NOT NULL` from [`CHUNKS_SCHEMA`].
pub const CHUNKS_TENANT_PART: Procedure =
    ua_store::org::tenant_part("organization.v1.memory_chunks", &["memory_chunks"]);

/// The name of [`IDENTITY_PART`].
pub const IDENTITY_PART_NAME: &str = "identity.v1.memory";

/// The note author's id (slice I5b of `docs/identity-migration.md`): the
/// author decides a private note's visibility. Writer-passed (NULL until a
/// writer passes it): the author is the caller's *claimed* label for an
/// anonymous caller, and a person who heartbeats has an `agents` row, so
/// resolving the label would take an id from a request argument or record a
/// person's note against an agent. Under the open question 14 ruling the id
/// comes only from the authenticated credential (`Caller.principal_kind`,
/// slice I7a); the agreement check, which also watches `author`, refuses an
/// id the label does not name.
pub const IDENTITY_REFS: &[&str] = &["memory.author>author_id@agent:passed"];

/// `identity.v1.memory`. Not in [`org_parts`]: `ua-tools` registers it after
/// the principal ids (`identity.v1.principals`) and the work family's part.
pub const IDENTITY_PART: Procedure = ua_store::principal_refs::ref_part(IDENTITY_PART_NAME, IDENTITY_REFS);

/// The organization parts, in application order, after [`schema_parts`] and
/// `organization.v1.store`. [`SCOPE_PART`] is last: it needs `org_id`.
pub fn org_parts() -> Vec<Part> {
    vec![
        TENANT_PART.into(),
        ORG_SCOPE.into(),
        CHUNKS_SCHEMA.into(),
        CHUNKS_TENANT_PART.into(),
        SCOPE_PART.into(),
        FEEDBACK_SCHEMA.into(),
        FEEDBACK_TENANT_PART.into(),
        EPISODES_PART.into(),
        LINKS_PART.into(),
        LINKS_TENANT_PART.into(),
        TIER_PART.into(),
    ]
}

/// The name of [`EPISODES_PART`].
pub const EPISODES_PART_NAME: &str = "memory.episodes.v1";

/// `memory.episodes.v1` (`docs/memory.md` §6, Distillation and Episodes):
/// one `memory_distill` note per session or run. `episode_key` is
/// `session:<id>` or `run:<id>`; the partial unique index makes concurrent
/// first distillations for the same session/run leave one note.
pub const EPISODES_PART: SchemaPart = SchemaPart {
    name: EPISODES_PART_NAME,
    sql: "
ALTER TABLE memory ADD COLUMN episode_key TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS memory_episode_key
    ON memory (org_id, episode_key) WHERE episode_key IS NOT NULL;
",
};

/// Look up an entity within its organization before filtering candidate notes.
pub const ENTITY_INDEX_PART: SchemaPart = SchemaPart {
    name: "memory.entities.v1.lookup",
    sql: "CREATE INDEX IF NOT EXISTS idx_memory_entities_kv
          ON memory_entities(org_id, kind, value, retired_at);",
};

/// The name of [`TIER_PART`].
pub const TIER_PART_NAME: &str = "memory.tier.v1";

/// `memory.tier.v1` (`docs/memory.md`, Knowledge tiers): modeled (`canonical`)
/// vs `learned` knowledge tier on `memory`, with promotion metadata
/// (`promoted_by`, `promoted_at`, `promoted_reason`).
///
/// - Existing and newly created notes land in the conservative default
///   `'learned'` with `NULL` promotion metadata (no historical or automated
///   write is silently canonical).
/// - Triggers enforce state consistency: a `canonical` row must record both
///   `promoted_by` and `promoted_at`; a `learned` row must not carry stale
///   promotion metadata.
pub const TIER_PART: SchemaPart = SchemaPart {
    name: TIER_PART_NAME,
    sql: "
ALTER TABLE memory ADD COLUMN knowledge_tier TEXT NOT NULL DEFAULT 'learned'
    CHECK (knowledge_tier IN ('learned','canonical'));
ALTER TABLE memory ADD COLUMN promoted_by TEXT;
ALTER TABLE memory ADD COLUMN promoted_at TEXT;
ALTER TABLE memory ADD COLUMN promoted_reason TEXT;

CREATE TRIGGER IF NOT EXISTS memory_tier_canonical_insert BEFORE INSERT ON memory
WHEN (NEW.knowledge_tier = 'canonical' AND (NEW.promoted_by IS NULL OR NEW.promoted_at IS NULL))
  OR (NEW.knowledge_tier = 'learned' AND (NEW.promoted_by IS NOT NULL OR NEW.promoted_at IS NOT NULL OR NEW.promoted_reason IS NOT NULL))
BEGIN SELECT RAISE(ABORT, 'canonical memory note requires promoted_by and promoted_at; learned note must not carry promotion metadata'); END;

CREATE TRIGGER IF NOT EXISTS memory_tier_canonical_update
BEFORE UPDATE OF knowledge_tier, promoted_by, promoted_at, promoted_reason ON memory
WHEN (NEW.knowledge_tier = 'canonical' AND (NEW.promoted_by IS NULL OR NEW.promoted_at IS NULL))
  OR (NEW.knowledge_tier = 'learned' AND (NEW.promoted_by IS NOT NULL OR NEW.promoted_at IS NOT NULL OR NEW.promoted_reason IS NOT NULL))
BEGIN SELECT RAISE(ABORT, 'canonical memory note requires promoted_by and promoted_at; learned note must not carry promotion metadata'); END;

CREATE INDEX IF NOT EXISTS idx_memory_org_tier
    ON memory(org_id, knowledge_tier) WHERE knowledge_tier = 'canonical';
",
};

/// The name of [`LINKS_PART`].
pub const LINKS_PART_NAME: &str = "memory.links.v1";

/// `memory.links.v1` (`docs/memory.md` §4, the link and entity store): the
/// `memory_entities` and `memory_links` tables, the organization fences and
/// the accepted-relation mirrors for `supersedes`, `contradicts` and
/// `evidence`. `memory.superseded_by`, `memory.contradicts` and
/// `memory:<id>` evidence refs stay authoritative; the mirrors only copy
/// them. `extends`, `derives` and proposed contradictions live only in
/// `memory_links`, and a proposed contradiction is never attenuated until it
/// is accepted. The backfill gives notes that predate this part their edges;
/// every statement is idempotent.
pub const LINKS_PART: SchemaPart = SchemaPart {
    name: LINKS_PART_NAME,
    sql: "
CREATE TABLE IF NOT EXISTS memory_entities (
    org_id  TEXT NOT NULL,
    note_id TEXT NOT NULL REFERENCES memory(id) ON DELETE CASCADE,
    kind    TEXT NOT NULL,
    value   TEXT NOT NULL,
    retired_at TEXT,
    PRIMARY KEY (note_id, kind, value)
);
CREATE TABLE IF NOT EXISTS memory_links (
    org_id      TEXT NOT NULL,
    src_id      TEXT NOT NULL REFERENCES memory(id) ON DELETE CASCADE,
    dst_id      TEXT NOT NULL REFERENCES memory(id) ON DELETE CASCADE,
    rel         TEXT NOT NULL
                CHECK (rel IN ('supersedes','contradicts','evidence','extends','derives')),
    asserted_by TEXT NOT NULL,
    proposed    INTEGER NOT NULL DEFAULT 0 CHECK (proposed IN (0,1)),
    actor       TEXT,
    created_at  TEXT NOT NULL,
    retired_at  TEXT,
    CHECK (src_id != dst_id),
    CHECK (proposed = 0 OR rel = 'contradicts'),
    PRIMARY KEY (src_id, dst_id, rel, asserted_by)
);
CREATE INDEX IF NOT EXISTS idx_memory_links_dst ON memory_links(org_id, dst_id, rel);
CREATE INDEX IF NOT EXISTS idx_memory_links_proposed ON memory_links(org_id, rel, proposed, retired_at);
CREATE TRIGGER IF NOT EXISTS memory_links_org_fence
BEFORE INSERT ON memory_links
WHEN NEW.org_id IS NOT (SELECT org_id FROM memory WHERE id = NEW.src_id)
  OR NEW.org_id IS NOT (SELECT org_id FROM memory WHERE id = NEW.dst_id)
BEGIN SELECT RAISE(ABORT, 'memory_links org_id differs from its notes'); END;
CREATE TRIGGER IF NOT EXISTS memory_links_org_fence_update
BEFORE UPDATE OF org_id, src_id, dst_id ON memory_links
WHEN NEW.org_id IS NOT (SELECT org_id FROM memory WHERE id = NEW.src_id)
  OR NEW.org_id IS NOT (SELECT org_id FROM memory WHERE id = NEW.dst_id)
BEGIN SELECT RAISE(ABORT, 'memory_links org_id differs from its notes'); END;
CREATE TRIGGER IF NOT EXISTS memory_entities_org_fence
BEFORE INSERT ON memory_entities
WHEN NEW.org_id IS NOT (SELECT org_id FROM memory WHERE id = NEW.note_id)
BEGIN SELECT RAISE(ABORT, 'memory_entities org_id differs from its note'); END;
CREATE TRIGGER IF NOT EXISTS memory_entities_org_fence_update
BEFORE UPDATE OF org_id, note_id ON memory_entities
WHEN NEW.org_id IS NOT (SELECT org_id FROM memory WHERE id = NEW.note_id)
BEGIN SELECT RAISE(ABORT, 'memory_entities org_id differs from its note'); END;
CREATE TRIGGER IF NOT EXISTS memory_links_mirror_supersedes
AFTER UPDATE OF superseded_by ON memory
WHEN OLD.superseded_by IS NOT NEW.superseded_by
BEGIN
    DELETE FROM memory_links
     WHERE rel = 'supersedes' AND dst_id = NEW.id AND asserted_by = OLD.superseded_by
       AND OLD.superseded_by IS NOT NEW.superseded_by;
    INSERT OR IGNORE INTO memory_links (org_id, src_id, dst_id, rel, asserted_by, actor, created_at)
    SELECT m.org_id, m.id, NEW.id, 'supersedes', m.id, NEW.updated_by, NEW.updated_at
      FROM memory m
     WHERE m.id = NEW.superseded_by AND m.org_id = NEW.org_id AND m.id != NEW.id;
END;
CREATE TRIGGER IF NOT EXISTS memory_links_mirror_supersedes_insert
AFTER INSERT ON memory
WHEN NEW.superseded_by IS NOT NULL
BEGIN
    INSERT OR IGNORE INTO memory_links (org_id, src_id, dst_id, rel, asserted_by, actor, created_at)
    SELECT m.org_id, m.id, NEW.id, 'supersedes', m.id, NEW.updated_by, NEW.updated_at
      FROM memory m
     WHERE m.id = NEW.superseded_by AND m.org_id = NEW.org_id AND m.id != NEW.id;
END;
CREATE TRIGGER IF NOT EXISTS memory_links_mirror_contradicts
AFTER UPDATE OF contradicts ON memory
WHEN OLD.contradicts IS NOT NEW.contradicts
BEGIN
    DELETE FROM memory_links
     WHERE rel = 'contradicts' AND proposed = 0 AND asserted_by = NEW.id;
    INSERT OR IGNORE INTO memory_links (org_id, src_id, dst_id, rel, asserted_by, actor, created_at)
    SELECT NEW.org_id, NEW.id, m.id, 'contradicts', NEW.id, NEW.updated_by, NEW.updated_at
      FROM json_each(CASE WHEN NEW.contradicts IS NOT NULL AND json_valid(NEW.contradicts)
                          THEN NEW.contradicts ELSE '[]' END) j
      JOIN memory m ON m.id = j.value AND m.org_id = NEW.org_id
     WHERE NEW.contradicts IS NOT NULL AND m.id != NEW.id;
END;
CREATE TRIGGER IF NOT EXISTS memory_links_mirror_contradicts_insert
AFTER INSERT ON memory
WHEN NEW.contradicts IS NOT NULL
BEGIN
    INSERT OR IGNORE INTO memory_links (org_id, src_id, dst_id, rel, asserted_by, actor, created_at)
    SELECT NEW.org_id, NEW.id, m.id, 'contradicts', NEW.id, NEW.updated_by, NEW.updated_at
      FROM json_each(CASE WHEN json_valid(NEW.contradicts) THEN NEW.contradicts ELSE '[]' END) j
      JOIN memory m ON m.id = j.value AND m.org_id = NEW.org_id
     WHERE m.id != NEW.id;
END;
CREATE TRIGGER IF NOT EXISTS memory_links_mirror_evidence
AFTER UPDATE OF evidence ON memory
WHEN OLD.evidence IS NOT NEW.evidence
BEGIN
    DELETE FROM memory_links
     WHERE rel = 'evidence' AND proposed = 0 AND asserted_by = NEW.id;
    INSERT OR IGNORE INTO memory_links (org_id, src_id, dst_id, rel, asserted_by, actor, created_at)
    SELECT NEW.org_id, NEW.id, m.id, 'evidence', NEW.id, NEW.updated_by, NEW.updated_at
      FROM json_each(CASE WHEN NEW.evidence IS NOT NULL AND json_valid(NEW.evidence)
                          THEN NEW.evidence ELSE '[]' END) j
      JOIN memory m ON m.id = substr(j.value, 8) AND m.org_id = NEW.org_id
     WHERE NEW.evidence IS NOT NULL AND typeof(j.value) = 'text' AND j.value LIKE 'memory:%'
       AND m.id != NEW.id;
END;
CREATE TRIGGER IF NOT EXISTS memory_links_mirror_evidence_insert
AFTER INSERT ON memory
WHEN NEW.evidence IS NOT NULL
BEGIN
    INSERT OR IGNORE INTO memory_links (org_id, src_id, dst_id, rel, asserted_by, actor, created_at)
    SELECT NEW.org_id, NEW.id, m.id, 'evidence', NEW.id, NEW.updated_by, NEW.updated_at
      FROM json_each(CASE WHEN json_valid(NEW.evidence) THEN NEW.evidence ELSE '[]' END) j
      JOIN memory m ON m.id = substr(j.value, 8) AND m.org_id = NEW.org_id
     WHERE typeof(j.value) = 'text' AND j.value LIKE 'memory:%' AND m.id != NEW.id;
END;
INSERT OR IGNORE INTO memory_links (org_id, src_id, dst_id, rel, asserted_by, actor, created_at)
SELECT s.org_id, s.id, t.id, 'supersedes', s.id, t.updated_by, t.updated_at
  FROM memory t JOIN memory s ON s.id = t.superseded_by AND s.org_id = t.org_id
 WHERE s.id != t.id;
INSERT OR IGNORE INTO memory_links (org_id, src_id, dst_id, rel, asserted_by, actor, created_at)
SELECT m.org_id, m.id, t.id, 'contradicts', m.id, m.updated_by, m.updated_at
  FROM memory m
  JOIN json_each(CASE WHEN json_valid(m.contradicts) THEN m.contradicts ELSE '[]' END) j
  JOIN memory t ON t.id = j.value AND t.org_id = m.org_id
 WHERE m.contradicts IS NOT NULL AND t.id != m.id;
INSERT OR IGNORE INTO memory_links (org_id, src_id, dst_id, rel, asserted_by, actor, created_at)
SELECT m.org_id, m.id, t.id, 'evidence', m.id, m.updated_by, m.updated_at
  FROM memory m
  JOIN json_each(CASE WHEN json_valid(m.evidence) THEN m.evidence ELSE '[]' END) j
  JOIN memory t ON t.id = substr(j.value, 8) AND t.org_id = m.org_id
 WHERE m.evidence IS NOT NULL AND typeof(j.value) = 'text' AND j.value LIKE 'memory:%'
   AND t.id != m.id;
",
};

/// `organization.v1.memory_links`: the generated organization triggers and
/// no-move guards for the two tenant tables of [`LINKS_PART`].
pub const LINKS_TENANT_PART: Procedure =
    ua_store::org::tenant_part("organization.v1.memory_links", &["memory_entities", "memory_links"]);

/// The name of [`FEEDBACK_SCHEMA`].
pub const FEEDBACK_PART_NAME: &str = "memory.feedback.v1";

/// `memory.feedback.v1` (`docs/memory.md` §6, "Confirmation is recorded"):
/// one row per `memory_feedback` call, written in the same transaction as
/// the note's counters, so "confirmed by a verified human" can be evaluated.
///
/// - `actor_type` is `human` only for a verified human caller
///   (`ua_org::authz::human`); every other caller records `agent`.
/// - `actor` is attribution (the caller's label at the time), never a
///   lookup key.
/// - `kind` is the signal (`helpful`, `not_helpful`, `stale`, `wrong`).
///
/// Born tenant-scoped (`org_id NOT NULL`), with a fence that keeps a row in
/// its note's organization; [`FEEDBACK_TENANT_PART`] adds the generated
/// organization triggers and the no-move guards.
pub const FEEDBACK_SCHEMA: SchemaPart = SchemaPart {
    name: FEEDBACK_PART_NAME,
    sql: "
CREATE TABLE IF NOT EXISTS memory_feedback_events (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id     TEXT NOT NULL,
    note_id    TEXT NOT NULL REFERENCES memory(id) ON DELETE CASCADE,
    actor_type TEXT NOT NULL CHECK (actor_type IN ('human','agent')),
    actor      TEXT NOT NULL,
    kind       TEXT NOT NULL,
    at         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_memory_feedback_events_note
    ON memory_feedback_events(org_id, note_id, actor_type, kind);
CREATE TRIGGER IF NOT EXISTS memory_feedback_events_org_fence
BEFORE INSERT ON memory_feedback_events
WHEN NEW.org_id IS NOT (SELECT org_id FROM memory WHERE id = NEW.note_id)
BEGIN SELECT RAISE(ABORT, 'memory_feedback_events org_id differs from its note'); END;
CREATE TRIGGER IF NOT EXISTS memory_feedback_events_org_fence_update
BEFORE UPDATE OF note_id ON memory_feedback_events
WHEN NEW.org_id IS NOT (SELECT org_id FROM memory WHERE id = NEW.note_id)
BEGIN SELECT RAISE(ABORT, 'memory_feedback_events org_id differs from its note'); END;
",
};

/// `organization.v1.memory_feedback_events`: the generated
/// `memory_feedback_events_org_exists` / `_org_immutable` triggers and the
/// no-move guards. The table already carries `org_id NOT NULL` from
/// [`FEEDBACK_SCHEMA`].
pub const FEEDBACK_TENANT_PART: Procedure =
    ua_store::org::tenant_part("organization.v1.memory_feedback_events", &["memory_feedback_events"]);

/// The name of [`SCOPE_PART`].
pub const SCOPE_PART_NAME: &str = "memory.scope.v1";

/// `memory.scope.v1` (`docs/memory.md`, Scoped recall): who a note belongs
/// to and who may read it. Two tiers only: `team` needs `organization.v3`
/// and comes with `memory.scope.v2`, so the column refuses it.
///
/// - `visibility` defaults to the **narrowest** tier, so an insert that
///   forgets it fails closed: a `private` row needs an `owner_id`, and the
///   triggers below refuse one without.
/// - `owner_id` is a key, never a label: `users.id` for a human owner,
///   `memory.author_id` (`identity.v1.memory`) for an agent, the note's
///   `org_id` for an organization. A legacy agent note whose `author_id` is
///   NULL keeps a NULL `owner_id`; it can only be `org`-visible.
/// - `owner_verified` is proof, not inference: only the write path sets it
///   (a verified human writing its own note) and `ua memory attest-owners`.
///   It needs an `owner_id`.
/// - `credential_id` names the session credential behind a session-grant
///   write. Nothing sets it yet: a grant reaches no memory writer.
///
/// No backfill here: the stores that use only `ua-memory`'s parts (the
/// domain tests, the bench) have no `org_memberships`. The hub runs
/// [`SCOPE_BACKFILL_PART`] after the people parts.
pub const SCOPE_PART: SchemaPart = SchemaPart {
    name: SCOPE_PART_NAME,
    sql: "
ALTER TABLE memory ADD COLUMN visibility TEXT NOT NULL DEFAULT 'private'
    CHECK (visibility IN ('private','org'));
ALTER TABLE memory ADD COLUMN owner_type TEXT
    CHECK (owner_type IS NULL OR owner_type IN ('human','agent','org','team'));
ALTER TABLE memory ADD COLUMN owner_id TEXT;
ALTER TABLE memory ADD COLUMN owner_verified INTEGER NOT NULL DEFAULT 0
    CHECK (owner_verified IN (0,1));
ALTER TABLE memory ADD COLUMN credential_id TEXT;

CREATE TRIGGER IF NOT EXISTS memory_scope_owner_insert BEFORE INSERT ON memory
WHEN (NEW.visibility = 'private' OR NEW.owner_verified = 1) AND NEW.owner_id IS NULL
BEGIN SELECT RAISE(ABORT, 'a private or owner-verified memory note needs an owner_id'); END;
CREATE TRIGGER IF NOT EXISTS memory_scope_owner_update
BEFORE UPDATE OF visibility, owner_id, owner_verified ON memory
WHEN (NEW.visibility = 'private' OR NEW.owner_verified = 1) AND NEW.owner_id IS NULL
BEGIN SELECT RAISE(ABORT, 'a private or owner-verified memory note needs an owner_id'); END;

CREATE INDEX IF NOT EXISTS idx_memory_org_scope ON memory(org_id, visibility, owner_type, owner_id);
",
};

/// The name of [`SCOPE_BACKFILL_PART`].
pub const SCOPE_BACKFILL_PART_NAME: &str = "memory.scope.v1.backfill";

/// `memory.scope.v1.backfill`: parity for the notes written before
/// [`SCOPE_PART`]. Every note becomes `org`-visible (what every note was),
/// and gets an owner:
///
/// 1. a human, when its `author` is a membership's name **in the note's own
///    organization** (a person's name is org-local, `org_memberships.name`;
///    `users` carries none), so the same spelling in another organization
///    re-owns nothing;
/// 2. else its agent, keyed by `author_id` (NULL when the write carried no
///    verified agent id);
/// 3. else its organization.
///
/// `owner_verified` stays 0 for every row: no historical write carries
/// proof of who made it. Registered by `ua-tools` after
/// `organization.v2.people` and `identity.v1.memory`, whose tables it reads.
pub const SCOPE_BACKFILL_PART: SchemaPart = SchemaPart {
    name: SCOPE_BACKFILL_PART_NAME,
    sql: "
UPDATE memory SET visibility = 'org';
UPDATE memory SET owner_type = 'human',
                  owner_id = (SELECT m.user_id FROM org_memberships m
                               WHERE m.org_id = memory.org_id
                                 AND m.name = memory.author COLLATE NOCASE)
 WHERE EXISTS (SELECT 1 FROM org_memberships m
                WHERE m.org_id = memory.org_id
                  AND m.name = memory.author COLLATE NOCASE);
UPDATE memory SET owner_type = 'agent', owner_id = author_id
 WHERE owner_type IS NULL AND author IS NOT NULL;
UPDATE memory SET owner_type = 'org', owner_id = org_id
 WHERE owner_type IS NULL;
",
};
