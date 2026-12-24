//! Storage for release-to-handoff bindings and the narrow receipt grants over
//! them (`docs/artifact-handoff.md`, schema part `handoff.bindings.v1`, task
//! #3103).
//!
//! A `handoff_bindings` row links one sealed handoff note and one typed
//! handoff message to one deliverable revision under a random id. It moves
//! forward only: bound at seal, cited by a review, frozen at merge. It holds
//! references, never labels, bodies or ledger event ids; the note and message
//! stay the only records of who said what.
//!
//! A `handoff_receipt_grants` row lets one user read the detached
//! `ua.handoff.v1` receipt of one released binding until it expires or is
//! revoked. The hub stores the operator's offline signature and never a key.
//!
//! All SQL for both tables lives here (`tests/sql_guard.rs`). Every query
//! scopes to `org_id = ?1` and keys on ids only (`tests/label_key_guard.rs`);
//! callers compare labels in Rust.

use rusqlite::{Connection, OptionalExtension, Row, params};
use serde_json::Value;
use ua_core::{UaError, UaResult};

use crate::schema::{Procedure, SchemaPart};
use crate::{EventInput, WriteTx, ledger};

/// The bindings, grants, and the triggers that keep both forward-only.
pub const SCHEMA: SchemaPart = SchemaPart {
    name: "handoff.bindings.v1",
    sql: "
CREATE TABLE IF NOT EXISTS handoff_bindings (
    binding_id         TEXT PRIMARY KEY
                       CHECK (length(binding_id) = 32 AND binding_id NOT GLOB '*[^0-9a-f]*'),
    org_id             TEXT NOT NULL REFERENCES orgs(id),
    note_id            INTEGER NOT NULL,
    message_id         TEXT NOT NULL,
    task_id            INTEGER NOT NULL,
    deliverable_id     INTEGER NOT NULL,
    revision_id        INTEGER NOT NULL,
    rev_no             INTEGER NOT NULL CHECK (rev_no >= 1),
    repo               TEXT NOT NULL,
    head_sha           TEXT NOT NULL CHECK (length(head_sha) = 40 AND head_sha NOT GLOB '*[^0-9a-f]*'),
    bound_at           TEXT NOT NULL,
    review_recorded_at TEXT,
    merge_commit       TEXT CHECK (merge_commit IS NULL OR
                           (length(merge_commit) = 40 AND merge_commit NOT GLOB '*[^0-9a-f]*')),
    released_at        TEXT,
    CHECK ((merge_commit IS NULL) = (released_at IS NULL)),
    CHECK (merge_commit IS NULL OR review_recorded_at IS NOT NULL),
    UNIQUE (org_id, note_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_handoff_bindings_release
    ON handoff_bindings (org_id, task_id, merge_commit) WHERE merge_commit IS NOT NULL;
CREATE TRIGGER IF NOT EXISTS handoff_bindings_fixed
BEFORE UPDATE ON handoff_bindings
WHEN OLD.released_at IS NOT NULL
  OR NOT (OLD.rowid IS NEW.rowid
    AND OLD.binding_id IS NEW.binding_id
    AND OLD.note_id IS NEW.note_id
    AND OLD.message_id IS NEW.message_id
    AND OLD.task_id IS NEW.task_id
    AND OLD.deliverable_id IS NEW.deliverable_id
    AND OLD.revision_id IS NEW.revision_id
    AND OLD.rev_no IS NEW.rev_no
    AND OLD.repo IS NEW.repo
    AND OLD.head_sha IS NEW.head_sha
    AND OLD.bound_at IS NEW.bound_at)
BEGIN SELECT RAISE(ABORT, 'a handoff binding never changes what it binds, and a released one never changes'); END;
CREATE TRIGGER IF NOT EXISTS handoff_bindings_no_delete
BEFORE DELETE ON handoff_bindings
BEGIN SELECT RAISE(ABORT, 'handoff bindings are never deleted'); END;

CREATE TABLE IF NOT EXISTS handoff_receipt_grants (
    grant_id        TEXT PRIMARY KEY
                    CHECK (length(grant_id) = 32 AND grant_id NOT GLOB '*[^0-9a-f]*'),
    org_id          TEXT NOT NULL REFERENCES orgs(id),
    binding_id      TEXT NOT NULL REFERENCES handoff_bindings(binding_id),
    grantee_user_id TEXT NOT NULL,
    manifest_digest TEXT NOT NULL
                    CHECK (length(manifest_digest) = 64 AND manifest_digest NOT GLOB '*[^0-9a-f]*'),
    key_id          TEXT NOT NULL,
    target_sha256   TEXT NOT NULL
                    CHECK (length(target_sha256) = 64 AND target_sha256 NOT GLOB '*[^0-9a-f]*'),
    created_at      TEXT NOT NULL,
    expires_at      TEXT NOT NULL,
    signature       TEXT,
    revoked_at      TEXT
);
CREATE INDEX IF NOT EXISTS idx_handoff_receipt_grants_grantee
    ON handoff_receipt_grants (org_id, grantee_user_id, manifest_digest);
CREATE TRIGGER IF NOT EXISTS handoff_receipt_grants_released
BEFORE INSERT ON handoff_receipt_grants
WHEN NOT EXISTS (SELECT 1 FROM handoff_bindings b
    WHERE b.binding_id = NEW.binding_id AND b.org_id = NEW.org_id AND b.released_at IS NOT NULL)
BEGIN SELECT RAISE(ABORT, 'a receipt grant needs a released binding of its own organization'); END;
CREATE TRIGGER IF NOT EXISTS handoff_receipt_grants_fixed
BEFORE UPDATE ON handoff_receipt_grants
WHEN OLD.revoked_at IS NOT NULL
  OR (OLD.signature IS NOT NULL AND OLD.signature IS NOT NEW.signature)
  OR NOT (OLD.rowid IS NEW.rowid
    AND OLD.grant_id IS NEW.grant_id
    AND OLD.binding_id IS NEW.binding_id
    AND OLD.grantee_user_id IS NEW.grantee_user_id
    AND OLD.manifest_digest IS NEW.manifest_digest
    AND OLD.key_id IS NEW.key_id
    AND OLD.target_sha256 IS NEW.target_sha256
    AND OLD.created_at IS NEW.created_at
    AND OLD.expires_at IS NEW.expires_at)
BEGIN SELECT RAISE(ABORT, 'a receipt grant is fixed: it is signed once and revoked once'); END;
CREATE TRIGGER IF NOT EXISTS handoff_receipt_grants_no_delete
BEFORE DELETE ON handoff_receipt_grants
BEGIN SELECT RAISE(ABORT, 'receipt grants are revoked, never deleted'); END;
",
};

/// Generated organization triggers and no-move guards for both tables.
pub const TENANT_PART: Procedure = crate::org::tenant_part(
    "organization.v1.handoff_bindings",
    &["handoff_bindings", "handoff_receipt_grants"],
);

/// `handoff.bindings.v2`: how the merge that released a binding was observed:
/// `"git"` when `git_merge_task` ran the merge itself, `"forge"` when the hub
/// linked a pull request merged on GitHub from its report. Existing released
/// rows are NULL and read as `"git"` (v1). Additive column, no rebuild.
pub const MERGE_EVIDENCE_SCHEMA: SchemaPart = SchemaPart {
    name: "handoff.bindings.v2",
    sql: "
ALTER TABLE handoff_bindings ADD COLUMN merge_evidence TEXT
    CHECK (merge_evidence IS NULL OR merge_evidence IN ('git','forge'));
",
};

/// `handoff.bindings.v3.message_index`: org-scoped lookup index on
/// `handoff_bindings (org_id, message_id)` for `valid_binding_for_message`
/// (task `#3243`). Additive index, no rebuild.
pub const MESSAGE_INDEX_SCHEMA: SchemaPart = SchemaPart {
    name: "handoff.bindings.v3.message_index",
    sql: "
CREATE INDEX IF NOT EXISTS idx_handoff_bindings_message
    ON handoff_bindings (org_id, message_id);
",
};

/// One `handoff_bindings` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub binding_id: String,
    pub note_id: i64,
    pub message_id: String,
    pub task_id: i64,
    pub deliverable_id: i64,
    pub revision_id: i64,
    pub rev_no: i64,
    pub repo: String,
    pub head_sha: String,
    pub merge_commit: Option<String>,
    /// `"git"` or `"forge"` once released; `None` before release and on rows
    /// released before `handoff.bindings.v2` (read as `"git"`).
    pub merge_evidence: Option<String>,
    pub released_at: Option<String>,
}

const BINDING_COLUMNS: &str = "binding_id, note_id, message_id, task_id, deliverable_id, revision_id, rev_no, \
                               repo, head_sha, merge_commit, merge_evidence, released_at";

fn binding_row(r: &Row<'_>) -> rusqlite::Result<Binding> {
    Ok(Binding {
        binding_id: r.get(0)?,
        note_id: r.get(1)?,
        message_id: r.get(2)?,
        task_id: r.get(3)?,
        deliverable_id: r.get(4)?,
        revision_id: r.get(5)?,
        rev_no: r.get(6)?,
        repo: r.get(7)?,
        head_sha: r.get(8)?,
        merge_commit: r.get(9)?,
        merge_evidence: r.get(10)?,
        released_at: r.get(11)?,
    })
}

/// The private message facts a binding is checked against. They never leave
/// the hub.
#[derive(Debug, Clone)]
pub struct MessageFacts {
    pub sender: String,
    pub recipient: String,
    pub act: String,
    pub task_id: Option<i64>,
    pub target_session: Option<String>,
    pub sender_id: Option<String>,
    pub recipient_id: Option<String>,
    /// The full payload, or `None` once retention removed it.
    pub payload: Option<String>,
}

/// The deliverable revision a binding names.
#[derive(Debug, Clone)]
pub struct RevisionFacts {
    pub deliverable_id: i64,
    pub rev_no: i64,
    pub identity: String,
    pub producer: String,
    pub task_id: i64,
    pub kind: String,
    pub repo: Option<String>,
}

/// One `handoff_receipt_grants` row with its release's merge commit.
#[derive(Debug, Clone)]
pub struct Grant {
    pub grant_id: String,
    pub key_id: String,
    pub target_sha256: String,
    pub created_at: String,
    pub expires_at: String,
    pub signature: Option<String>,
    pub revoked_at: Option<String>,
    /// The binding's merge evidence (`None` reads as `"git"`).
    pub merge_evidence: Option<String>,
}

const GRANT_COLUMNS: &str = "g.grant_id, g.key_id, g.target_sha256, g.created_at, g.expires_at, g.signature, g.revoked_at, b.merge_evidence";

fn grant_row(r: &Row<'_>) -> rusqlite::Result<Grant> {
    Ok(Grant {
        grant_id: r.get(0)?,
        key_id: r.get(1)?,
        target_sha256: r.get(2)?,
        created_at: r.get(3)?,
        expires_at: r.get(4)?,
        signature: r.get(5)?,
        revoked_at: r.get(6)?,
        merge_evidence: r.get(7)?,
    })
}

/// Message `message_id` of organization `org`.
pub fn message_facts(c: &Connection, org: &str, message_id: &str) -> UaResult<Option<MessageFacts>> {
    Ok(c.query_row(
        "SELECT i.sender, i.recipient, i.act, i.task_id, i.target_session, i.sender_id, i.recipient_id, \
         COALESCE(i.org_payload, e.payload) \
         FROM message_index i LEFT JOIN event_log e ON e.ulid = i.event_ulid \
         WHERE i.org_id = ?1 AND i.message_id = ?2 AND i.legacy_person_address = 0",
        params![org, message_id],
        |r| {
            Ok(MessageFacts {
                sender: r.get(0)?,
                recipient: r.get(1)?,
                act: r.get(2)?,
                task_id: r.get(3)?,
                target_session: r.get(4)?,
                sender_id: r.get(5)?,
                recipient_id: r.get(6)?,
                payload: r.get(7)?,
            })
        },
    )
    .optional()?)
}

/// Deliverable revision `revision_id` of organization `org`.
pub fn revision_facts(c: &Connection, org: &str, revision_id: i64) -> UaResult<Option<RevisionFacts>> {
    Ok(c.query_row(
        "SELECT r.deliverable_id, r.rev_no, r.identity, r.producer, d.task_id, d.kind, d.repo \
         FROM deliverable_revisions r JOIN deliverables d ON d.id = r.deliverable_id AND d.org_id = r.org_id \
         WHERE r.org_id = ?1 AND r.id = ?2",
        params![org, revision_id],
        |r| {
            Ok(RevisionFacts {
                deliverable_id: r.get(0)?,
                rev_no: r.get(1)?,
                identity: r.get(2)?,
                producer: r.get(3)?,
                task_id: r.get(4)?,
                kind: r.get(5)?,
                repo: r.get(6)?,
            })
        },
    )
    .optional()?)
}

/// The state of handoff note `note_id` of organization `org`.
pub fn note_state(c: &Connection, org: &str, note_id: i64) -> UaResult<Option<String>> {
    Ok(c.query_row(
        "SELECT state FROM session_handoff_notes WHERE org_id = ?1 AND id = ?2",
        params![org, note_id],
        |r| r.get(0),
    )
    .optional()?)
}

/// The agent label owning session `session_id` of organization `org`.
pub fn session_agent(c: &Connection, org: &str, session_id: &str) -> UaResult<Option<String>> {
    Ok(c.query_row(
        "SELECT agent FROM agent_sessions WHERE org_id = ?1 AND id = ?2",
        params![org, session_id],
        |r| r.get(0),
    )
    .optional()?)
}

pub fn binding(c: &Connection, org: &str, binding_id: &str) -> UaResult<Option<Binding>> {
    Ok(c.query_row(
        &format!("SELECT {BINDING_COLUMNS} FROM handoff_bindings WHERE org_id = ?1 AND binding_id = ?2"),
        params![org, binding_id],
        binding_row,
    )
    .optional()?)
}

pub fn binding_of_note(c: &Connection, org: &str, note_id: i64) -> UaResult<Option<Binding>> {
    Ok(c.query_row(
        &format!("SELECT {BINDING_COLUMNS} FROM handoff_bindings WHERE org_id = ?1 AND note_id = ?2"),
        params![org, note_id],
        binding_row,
    )
    .optional()?)
}

/// The current valid (unreleased, non-superseded) binding for `message_id` in
/// organization `org`, if exactly one stands. Returns `Ok(None)` when none
/// stands or when more than one active seal binds the same message (fail
/// closed rather than guessing).
pub fn valid_binding_for_message(
    c: &Connection,
    org: &str,
    message_id: &str,
) -> UaResult<Option<(String, i64)>> {
    let mut stmt = c.prepare(
        "SELECT b.binding_id, b.revision_id \
         FROM handoff_bindings b \
         JOIN session_handoff_notes n ON n.org_id = b.org_id AND n.id = b.note_id \
         WHERE b.org_id = ?1 AND b.message_id = ?2 AND b.released_at IS NULL \
           AND n.state IN ('sealed', 'assigned', 'delivered') \
         LIMIT 2",
    )?;
    let rows: Vec<(String, i64)> = stmt
        .query_map(params![org, message_id], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let [one] = rows.as_slice() else { return Ok(None) };
    Ok(Some(one.clone()))
}

/// The binding frozen for `task_id`'s merge commit, if one was.
pub fn released_binding(
    c: &Connection,
    org: &str,
    task_id: i64,
    merge_commit: &str,
) -> UaResult<Option<Binding>> {
    Ok(c.query_row(
        &format!(
            "SELECT {BINDING_COLUMNS} FROM handoff_bindings \
             WHERE org_id = ?1 AND task_id = ?2 AND merge_commit = ?3"
        ),
        params![org, task_id, merge_commit],
        binding_row,
    )
    .optional()?)
}

pub fn insert_binding(tx: &mut WriteTx<'_>, org: &str, b: &Binding, now: &str) -> UaResult<()> {
    tx.execute(
        "INSERT INTO handoff_bindings (org_id, binding_id, note_id, message_id, task_id, deliverable_id, \
         revision_id, rev_no, repo, head_sha, bound_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            org,
            b.binding_id,
            b.note_id,
            b.message_id,
            b.task_id,
            b.deliverable_id,
            b.revision_id,
            b.rev_no,
            b.repo,
            b.head_sha,
            now
        ],
    )?;
    Ok(())
}

/// Point the binding at the task's stored `review` check at its head, by that
/// row's `recorded_at`. A later re-record moves `recorded_at` on, so a review
/// that does not cite the binding again drops the citation.
pub fn cite_review(tx: &mut WriteTx<'_>, org: &str, binding_id: &str) -> UaResult<()> {
    let n = tx.execute(
        "UPDATE handoff_bindings SET review_recorded_at = (SELECT k.recorded_at FROM task_checks k \
         WHERE k.org_id = handoff_bindings.org_id AND k.task_id = handoff_bindings.task_id \
           AND k.name = 'review' AND k.head_sha = handoff_bindings.head_sha) \
         WHERE org_id = ?1 AND binding_id = ?2 AND released_at IS NULL",
        params![org, binding_id],
    )?;
    if n != 1 {
        return Err(UaError::conflict("the handoff binding is already released; its review cannot change"));
    }
    Ok(())
}

/// Freeze the one binding that `task_id`'s passing review at `head` cites,
/// when its seal is still valid, and return its id. `None` leaves the release
/// unlinked: no citation, a contradicted review, a superseded seal, another
/// repository or a merge commit that is already linked. `evidence` is how the
/// merge was observed: `"git"` or `"forge"`.
#[allow(clippy::too_many_arguments)]
pub fn freeze_release(
    tx: &mut WriteTx<'_>,
    org: &str,
    task_id: i64,
    head: &str,
    repo: &str,
    merge_commit: &str,
    now: &str,
    evidence: &str,
) -> UaResult<Option<String>> {
    let Some(binding_id) = releasable(tx, org, task_id, head, repo)? else { return Ok(None) };
    if released_binding(tx, org, task_id, merge_commit)?.is_some() {
        return Ok(None);
    }
    tx.execute(
        "UPDATE handoff_bindings SET merge_commit = ?3, released_at = ?4, merge_evidence = ?5 \
         WHERE org_id = ?1 AND binding_id = ?2",
        params![org, binding_id, merge_commit, now, evidence],
    )?;
    Ok(Some(binding_id))
}

/// The binding a merge of `head` into `repo` would freeze now.
pub fn releasable(
    c: &Connection,
    org: &str,
    task_id: i64,
    head: &str,
    repo: &str,
) -> UaResult<Option<String>> {
    let cited: Vec<(String, String)> = {
        let mut stmt = c.prepare(
            "SELECT b.binding_id, b.repo FROM handoff_bindings b \
             JOIN task_checks k ON k.org_id = b.org_id AND k.task_id = b.task_id AND k.name = 'review' \
               AND k.head_sha = b.head_sha AND k.recorded_at = b.review_recorded_at \
             JOIN session_handoff_notes n ON n.org_id = b.org_id AND n.id = b.note_id \
             WHERE b.org_id = ?1 AND b.task_id = ?2 AND b.head_sha = ?3 AND b.released_at IS NULL \
               AND k.outcome = 'pass' \
               AND COALESCE(json_extract(k.verification_json, '$.verdict'), '') <> 'mismatch' \
               AND n.state IN ('sealed', 'assigned', 'delivered')",
        )?;
        stmt.query_map(params![org, task_id, head], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?
    };
    let [(binding_id, bound_repo)] = cited.as_slice() else { return Ok(None) };
    Ok(bound_repo.eq_ignore_ascii_case(repo).then(|| binding_id.clone()))
}

/// Live bundle ordinals for a released binding plus `#3223` ordinal-shift
/// hazard detection (without altering bundle or receipt formats).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrdinalCheck {
    /// Whether `b.task_id` still exists in `tasks` for `org`. If false, no
    /// exported bundle can match this grant's live ordinal.
    pub task_exists: bool,
    pub task_ordinal: i64,
    pub deliverable_ordinal: i64,
    /// True when an older task (`id < b.task_id`) in `org` was deleted after
    /// the release or a post-release `org` checkpoint snapshot recorded a
    /// different ordinal for `b.task_id`.
    pub older_task_ordinal_shifted: bool,
}

/// The task's and deliverable's 1-based positions among the organization's
/// rows: the ordinals an `org` evidence bundle's artifact index carries.
pub fn bundle_ordinals(c: &Connection, org: &str, task_id: i64, deliverable_id: i64) -> UaResult<(i64, i64)> {
    Ok(c.query_row(
        "SELECT (SELECT COUNT(*) FROM tasks WHERE org_id = ?1 AND id <= ?2), \
         (SELECT COUNT(*) FROM deliverables WHERE org_id = ?1 AND id <= ?3)",
        params![org, task_id, deliverable_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?)
}

/// Compute live bundle ordinals for `b` and check whether task deletion since
/// release may have shifted `b.task_id`'s ordinal relative to an already
/// exported evidence bundle (`#3223`).
pub fn check_bundle_ordinals(c: &Connection, org: &str, b: &Binding) -> UaResult<OrdinalCheck> {
    let (task_exists, task_ordinal, deliverable_ordinal): (bool, i64, i64) = c.query_row(
        "SELECT EXISTS(SELECT 1 FROM tasks WHERE org_id = ?1 AND id = ?2), \
                (SELECT COUNT(*) FROM tasks WHERE org_id = ?1 AND id <= ?2), \
                (SELECT COUNT(*) FROM deliverables WHERE org_id = ?1 AND id <= ?3)",
        params![org, b.task_id, b.deliverable_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    if !task_exists {
        return Ok(OrdinalCheck {
            task_exists: false,
            task_ordinal,
            deliverable_ordinal,
            older_task_ordinal_shifted: false,
        });
    }

    // Strict ledger commit order for the binding's release avoids 1-second
    // timestamp ambiguity; falls back to `b.released_at` if no ledger row exists.
    let release_seq: Option<i64> = c.query_row(
        "SELECT MAX(seq) FROM event_log \
         WHERE org_id = ?1 \
           AND channel = 'agent.lifecycle.handoff' \
           AND json_valid(payload) \
           AND json_extract(payload, '$.kind') = 'handoff_binding' \
           AND json_extract(payload, '$.state') = 'released' \
           AND json_extract(payload, '$.binding_id') = ?2",
        params![org, &b.binding_id],
        |r| r.get(0),
    )?;

    // Check post-release `agent.task.deleted` events in this org, covering both
    // the deleted root (`$.task_id`) and any cascaded descendants (`$.subtree`)
    // in case an older task was reparented under a newer deleted root.
    let older_deleted: bool = c.query_row(
        "SELECT EXISTS ( \
             SELECT 1 FROM event_log \
             WHERE org_id = ?1 \
               AND channel = 'agent.task.deleted' \
               AND ((?2 IS NOT NULL AND seq > ?2) \
                    OR (?2 IS NULL AND ?3 IS NOT NULL AND created_at >= ?3)) \
               AND json_valid(payload) \
               AND ( \
                   (json_type(payload, '$.task_id') = 'integer' \
                    AND json_extract(payload, '$.task_id') < ?4) \
                   OR (json_type(payload, '$.subtree') = 'array' \
                       AND EXISTS ( \
                           SELECT 1 FROM json_each(payload, '$.subtree') s \
                           WHERE s.type = 'integer' AND s.value < ?4 \
                       )) \
               ) \
         )",
        params![org, release_seq, b.released_at.as_deref(), b.task_id],
        |r| r.get(0),
    )?;

    // Also inspect post-release `org` checkpoint snapshots when present so a
    // direct row deletion outside `task_delete` is still detected.
    let mut snapshot_ordinal_shifted = false;
    if !older_deleted {
        let has_snapshots: bool = c.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'evidence_export_snapshot') \
             AND EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'evidence_checkpoint')",
            [],
            |r| r.get(0),
        )?;
        if has_snapshots {
            let mut stmt = c.prepare(
                "SELECT s.snapshot \
                 FROM evidence_export_snapshot s \
                 JOIN evidence_checkpoint c ON c.checkpoint_id = s.checkpoint_id \
                 LEFT JOIN event_log e ON e.entry_hash = c.global_head_hash COLLATE NOCASE \
                 WHERE c.class = 'org' AND c.org_id = ?1 \
                   AND ( \
                       (?2 IS NOT NULL AND e.seq IS NOT NULL AND e.seq >= ?2) \
                       OR ((?2 IS NULL OR e.seq IS NULL) AND ?3 IS NOT NULL AND c.created_at >= ?3) \
                   )",
            )?;
            let snaps: Vec<String> = stmt
                .query_map(params![org, release_seq, b.released_at.as_deref()], |r| r.get(0))?
                .collect::<Result<_, _>>()?;
            for raw in snaps {
                if let Ok(snap) = serde_json::from_str::<crate::evidence_bundle::ExportSnapshot>(&raw)
                    && snap.org_id.as_deref() == Some(org)
                    && snap.task_ordinal(b.task_id).is_some_and(|ord| ord != task_ordinal)
                {
                    snapshot_ordinal_shifted = true;
                    break;
                }
            }
        }
    }

    Ok(OrdinalCheck {
        task_exists: true,
        task_ordinal,
        deliverable_ordinal,
        older_task_ordinal_shifted: older_deleted || snapshot_ordinal_shifted,
    })
}

/// A receipt grant to store.
#[derive(Debug, Clone)]
pub struct NewGrant<'a> {
    pub grant_id: &'a str,
    pub binding_id: &'a str,
    pub grantee_user_id: &'a str,
    pub manifest_digest: &'a str,
    pub key_id: &'a str,
    pub target_sha256: &'a str,
    pub created_at: &'a str,
    pub expires_at: &'a str,
}

pub fn insert_grant(tx: &mut WriteTx<'_>, org: &str, g: &NewGrant<'_>) -> UaResult<()> {
    tx.execute(
        "INSERT INTO handoff_receipt_grants (org_id, grant_id, binding_id, grantee_user_id, manifest_digest, \
         key_id, target_sha256, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            org,
            g.grant_id,
            g.binding_id,
            g.grantee_user_id,
            g.manifest_digest,
            g.key_id,
            g.target_sha256,
            g.created_at,
            g.expires_at
        ],
    )?;
    Ok(())
}

pub fn grant(c: &Connection, org: &str, grant_id: &str) -> UaResult<Option<Grant>> {
    Ok(c.query_row(
        &format!(
            "SELECT {GRANT_COLUMNS} FROM handoff_receipt_grants g \
             JOIN handoff_bindings b ON b.binding_id = g.binding_id AND b.org_id = g.org_id \
             WHERE g.org_id = ?1 AND g.grant_id = ?2"
        ),
        params![org, grant_id],
        grant_row,
    )
    .optional()?)
}

/// Every signed, unrevoked grant of `user_id` for one release and bundle,
/// newest first. The caller checks the window and the key.
pub fn grants_for(
    c: &Connection,
    org: &str,
    user_id: &str,
    merge_commit: &str,
    manifest_digest: &str,
) -> UaResult<Vec<Grant>> {
    let mut stmt = c.prepare(&format!(
        "SELECT {GRANT_COLUMNS} FROM handoff_receipt_grants g \
         JOIN handoff_bindings b ON b.binding_id = g.binding_id AND b.org_id = g.org_id \
         WHERE g.org_id = ?1 AND g.grantee_user_id = ?2 AND b.merge_commit = ?3 AND g.manifest_digest = ?4 \
           AND g.signature IS NOT NULL AND g.revoked_at IS NULL ORDER BY g.created_at DESC, g.grant_id"
    ))?;
    Ok(stmt
        .query_map(params![org, user_id, merge_commit, manifest_digest], grant_row)?
        .collect::<Result<_, _>>()?)
}

pub fn set_grant_signature(tx: &mut WriteTx<'_>, org: &str, grant_id: &str, signature: &str) -> UaResult<()> {
    tx.execute(
        "UPDATE handoff_receipt_grants SET signature = ?3 WHERE org_id = ?1 AND grant_id = ?2",
        params![org, grant_id, signature],
    )?;
    Ok(())
}

pub fn revoke_grant(tx: &mut WriteTx<'_>, org: &str, grant_id: &str, now: &str) -> UaResult<()> {
    tx.execute(
        "UPDATE handoff_receipt_grants SET revoked_at = ?3 WHERE org_id = ?1 AND grant_id = ?2",
        params![org, grant_id, now],
    )?;
    Ok(())
}

/// Append one event about a binding or grant to its organization's own
/// ledger, on the restricted handoff-note channel: evidence bundles withhold
/// it, and without a note or session id only its writer and an unrestricted
/// reader see it.
pub fn record(tx: &mut WriteTx<'_>, org: &str, by: &str, payload: Value) -> UaResult<()> {
    ledger::append(tx, EventInput::new(org, "agent.lifecycle.handoff", payload).by(by))?;
    Ok(())
}

// --- pull requests merged on the forge (docs/artifact-handoff.md, task #3221) ---------------

/// The ledger channel a merged pull request is recorded on.
pub const PR_MERGED_CHANNEL: &str = "agent.github.pr_merged";

/// One task of a project bound to a repository, with the fields the caller
/// parses for the `evidence_ref` / `closes:` link. No status filter: the
/// task a merge resolves to is resolved whatever its state.
#[derive(Debug, Clone)]
pub struct TaskLink {
    pub id: i64,
    pub project: String,
    pub evidence_ref: Option<String>,
    pub notes: Option<String>,
    pub claimed_by: Option<String>,
    pub next_owner: Option<String>,
}

/// Every task of `org` in a project bound to `repo` (case-blind), oldest first.
pub fn project_tasks_for_repo(c: &Connection, org: &str, repo: &str) -> UaResult<Vec<TaskLink>> {
    let mut stmt = c.prepare(
        "SELECT t.id, t.project, t.evidence_ref, t.notes, t.claimed_by, t.next_owner \
         FROM tasks t JOIN project_repo_bindings b ON b.org_id = ?2 AND b.project = t.project \
         WHERE t.org_id = ?2 AND lower(b.repo) = lower(?1) ORDER BY t.id",
    )?;
    let rows = stmt
        .query_map(params![repo, org], |r| {
            Ok(TaskLink {
                id: r.get(0)?,
                project: r.get::<_, Option<String>>(1)?.unwrap_or_else(|| "default".into()),
                evidence_ref: r.get(2)?,
                notes: r.get(3)?,
                claimed_by: r.get(4)?,
                next_owner: r.get(5)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Whether any handoff binding for `task_id` at `head` in `repo` was ever cited
/// by a review, whatever its seal's state now. Used only to decide whether an
/// unlinked merge gets the withheld admin row.
pub fn cited_binding(c: &Connection, org: &str, task_id: i64, head: &str, repo: &str) -> UaResult<bool> {
    let found: Option<i64> = c
        .query_row(
            "SELECT 1 FROM handoff_bindings WHERE org_id = ?1 AND task_id = ?2 AND head_sha = ?3 \
             AND lower(repo) = lower(?4) AND review_recorded_at IS NOT NULL LIMIT 1",
            params![org, task_id, head, repo],
            |r| r.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

/// What one merged pull request carries for its merge row and freeze.
#[derive(Debug, Clone)]
pub struct ForgeMerge<'a> {
    pub org: &'a str,
    pub repo: &'a str,
    pub pr: u64,
    pub head: &'a str,
    pub merge_commit: &'a str,
    pub base_ref: &'a str,
    /// `webhook`, `poll` or `queue`.
    pub merge_source: &'a str,
    /// The acting hub/GitHub caller label.
    pub by: &'a str,
    pub now: &'a str,
}

/// The result of [`record_forge_merge`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgeOutcome {
    /// The merge row was written by this call (false on a repeat delivery).
    pub recorded: bool,
    /// The release is linked to a sealed, cited handoff.
    pub linked: bool,
    /// A cited binding existed for this task and head (any seal state), so an
    /// unlinked merge is the actionable case for an organization admin.
    pub cited: bool,
}

/// Record a pull request merged on the forge and, when its sealed cited
/// handoff is still valid, freeze it, in one transaction.
///
/// The row is written for every resolved merge whether or not a handoff links,
/// so it never discloses one. A repeated delivery of the same merge finds the
/// row and writes nothing more. A failed freeze rolls back only itself: the
/// row stays and the release is unlinked.
pub fn record_forge_merge(tx: &mut WriteTx<'_>, task_id: i64, m: &ForgeMerge<'_>) -> UaResult<ForgeOutcome> {
    let org = m.org;
    let seen: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM event_log WHERE org_id = ?1 AND channel = ?2 \
             AND json_extract(payload, '$.task_id') = ?3 AND json_extract(payload, '$.merge_commit') = ?4 \
             LIMIT 1",
            params![org, PR_MERGED_CHANNEL, task_id, m.merge_commit],
            |r| r.get(0),
        )
        .optional()?;
    if seen.is_some() {
        let linked =
            released_binding(tx, org, task_id, m.merge_commit)?.is_some_and(|b| b.head_sha == m.head);
        let cited = cited_binding(tx, org, task_id, m.head, m.repo)?;
        return Ok(ForgeOutcome { recorded: false, linked, cited });
    }
    ledger::append(
        tx,
        EventInput::new(
            org,
            PR_MERGED_CHANNEL,
            serde_json::json!({
                "task_id": task_id,
                "repo": m.repo,
                "pr": m.pr,
                "head": m.head,
                "merge_commit": m.merge_commit,
                "base_ref": m.base_ref,
                "merge_source": m.merge_source,
            }),
        )
        .by(m.by),
    )?;
    // A release `git_merge_task` already froze for this merge commit answers
    // linked on the first forge row too (D8): the row is new, the link is not.
    let already = released_binding(tx, m.org, task_id, m.merge_commit)?;
    let linked = if already.as_ref().is_some_and(|b| b.head_sha == m.head) {
        true
    } else {
        let frozen = tx.savepoint(|tx| {
            let Some(id) =
                freeze_release(tx, m.org, task_id, m.head, m.repo, m.merge_commit, m.now, "forge")?
            else {
                return Ok(false);
            };
            // By the hub, not the merge reporter: merging alone gives no view of
            // the handoff (the same rule as `freeze_in_tx`).
            record(
                tx,
                m.org,
                "system",
                serde_json::json!({ "kind": "handoff_binding", "state": "released", "binding_id": id }),
            )?;
            Ok(true)
        });
        frozen.unwrap_or_else(|e| {
            tracing::warn!(task_id, error = %e, "could not link a forge-merged release to its handoff");
            false
        })
    };
    let cited = if linked { false } else { cited_binding(tx, m.org, task_id, m.head, m.repo)? };
    if !linked && cited {
        // The actionable case for an org admin, in the merge's own transaction
        // so a crash cannot lose it: withheld channel only.
        record(
            tx,
            m.org,
            "system",
            serde_json::json!({ "kind": "handoff_binding", "state": "unlinked", "task_id": task_id }),
        )?;
    }
    Ok(ForgeOutcome { recorded: true, linked, cited })
}

/// Whether a forge merge of `head` for `task_id` is linked now: an already
/// released binding at that head, or one [`releasable`] would freeze.
pub fn forge_link_state(
    c: &Connection,
    org: &str,
    task_id: i64,
    head: &str,
    repo: &str,
    merge_commit: &str,
) -> UaResult<bool> {
    if released_binding(c, org, task_id, merge_commit)?.is_some_and(|b| b.head_sha == head) {
        return Ok(true);
    }
    Ok(releasable(c, org, task_id, head, repo)?.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_index_schema_indexes_org_and_message_id() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE orgs (id TEXT PRIMARY KEY);
             CREATE TABLE session_handoff_notes (
                 id INTEGER PRIMARY KEY,
                 org_id TEXT NOT NULL,
                 state TEXT NOT NULL
             );",
        )
        .unwrap();
        let applied =
            crate::schema::apply(&mut conn, &[SCHEMA, MERGE_EVIDENCE_SCHEMA, MESSAGE_INDEX_SCHEMA]).unwrap();
        assert_eq!(applied, vec![SCHEMA.name, MERGE_EVIDENCE_SCHEMA.name, MESSAGE_INDEX_SCHEMA.name]);
        let exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_handoff_bindings_message'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(exists, 1);

        let mut stmt = conn
            .prepare(
                "EXPLAIN QUERY PLAN \
                 SELECT b.binding_id, b.revision_id \
                 FROM handoff_bindings b \
                 JOIN session_handoff_notes n ON n.org_id = b.org_id AND n.id = b.note_id \
                 WHERE b.org_id = ?1 AND b.message_id = ?2 AND b.released_at IS NULL \
                   AND n.state IN ('sealed', 'assigned', 'delivered') \
                 LIMIT 2",
            )
            .unwrap();
        let plan: Vec<String> = stmt
            .query_map(params!["default", "msg-1"], |r| r.get::<_, String>(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(
            plan.iter().any(|detail| detail.contains("idx_handoff_bindings_message")),
            "expected query plan to use idx_handoff_bindings_message, got: {plan:?}"
        );
    }
}
