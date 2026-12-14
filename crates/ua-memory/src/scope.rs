//! Scoped recall (`memory.scope.v1`, `docs/memory.md` §3): a note's
//! visibility tier, its owner, whether the hub can prove that owner, and
//! the read scope every reader of memory applies.
//!
//! Rules this module owns:
//! - a note is `private` or `org`; `team` waits for `memory.scope.v2`;
//! - a note saved without `visibility` takes its organization's
//!   `memory_default_visibility`, and a default of `team` is `private`
//!   (no team table to place it in), without reading any team table;
//! - the owner is a key (`users.id`, the verified agent id, the
//!   organization id), never a label;
//! - `owner_verified` is set by the write path only for a verified human
//!   writing its own note, and by [`attest_owners`]; never from a request;
//! - a `private` note needs an owner a later read can match: a verified
//!   human or agent with an id. An anonymous caller writes `org` notes only;
//! - a reader sees its organization's `org` notes and the `private` notes it
//!   owns, by the same key the writer stamped ([`ReadScope::for_caller`]).
//!   An unverified caller sees `org` notes only. An invisible note answers
//!   exactly like a missing one.

use rusqlite::types::Value as SqlValue;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use ua_core::{Caller, PrincipalKind, UaError, UaResult};
use ua_org::authz;
use ua_store::graph::VisibilityScope;
pub use ua_store::graph::{MEMORY_SCOPE_M, MEMORY_SCOPE_S};
use ua_store::{Db, EventInput, WriteTx, ledger};

/// A note's visibility tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Visibility {
    /// The owner only.
    Private,
    /// Every member of the note's organization.
    Org,
}

impl Visibility {
    /// The stored spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::Org => "org",
        }
    }

    /// Order by reach: a replacement must reach at least as far as the note
    /// it supersedes. `team` (v2) will sit between the two.
    pub(crate) fn reach(self) -> u8 {
        match self {
            Self::Private => 0,
            Self::Org => 2,
        }
    }

    /// A requested tier. `team` is refused until `memory.scope.v2`, so a
    /// writer that asks for it fails instead of writing a row no membership
    /// can authorise.
    pub fn parse(raw: &str) -> UaResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "private" => Ok(Self::Private),
            "org" => Ok(Self::Org),
            "team" => Err(UaError::invalid(
                "visibility 'team' is not available yet: teams arrive with organization.v3; \
                 use 'private' or 'org'",
            )),
            other => Err(UaError::invalid(format!("visibility must be one of private, org; got {other:?}"))),
        }
    }

    /// A stored value. Anything unrecognised reads as the narrowest tier.
    pub(crate) fn from_stored(raw: &str) -> Self {
        if raw == "org" { Self::Org } else { Self::Private }
    }
}

/// What a reader may see: one organization's notes, and within it the
/// `org` notes plus the `private` notes the caller owns. Every read of
/// memory binds one, so there is no unscoped reader to forget.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReadScope {
    /// The caller's organization.
    pub org: String,
    /// The caller's owner key; [`VisibilityScope::org_only`] for a caller
    /// whose identity the hub cannot prove.
    pub vis: VisibilityScope,
}

impl ReadScope {
    /// Sees organization `org`'s `org` notes only: an unverified caller, or
    /// a hub job reading on no one's behalf.
    pub fn org_only(org: impl Into<String>) -> Self {
        Self { org: org.into(), vis: VisibilityScope::org_only() }
    }

    /// The scope of `caller` in its own organization. The owner key is the
    /// one [`write_owner`] stamps on the caller's own notes:
    /// - a person: the user its credential is bound to, else the user its
    ///   membership name names in the organization;
    /// - an agent: its verified agent id;
    /// - anyone the hub cannot verify (anonymous, system, a session
    ///   credential naming no agent id): no key, `org` notes only.
    pub fn for_caller(c: &Connection, caller: &Caller) -> UaResult<Self> {
        let org = caller.org_id.clone();
        if authz::verified_label(caller).is_none() {
            return Ok(Self::org_only(org));
        }
        let key = if authz::person(caller) {
            let user = match caller.principal() {
                Some((PrincipalKind::User, id)) => Some(id.to_string()),
                _ => membership_user(c, &org, &caller.label)?,
            };
            user.map(|u| ("human", u))
        } else {
            match caller.principal() {
                Some((PrincipalKind::Agent, id)) => Some(("agent", id.to_string())),
                _ => None,
            }
        };
        Ok(match key {
            Some((kind, id)) => Self { org, vis: VisibilityScope::for_principal(kind, id, Vec::new()) },
            None => Self::org_only(org),
        })
    }

    /// [`Self::for_caller`] on a read connection of `db`.
    pub async fn resolve(db: &Db, caller: &Caller) -> UaResult<Self> {
        let caller = caller.clone();
        db.read_async(move |c| Self::for_caller(c, &caller)).await
    }

    /// The binds of [`MEMORY_SCOPE_M`] (and [`ua_store::graph::MEMORY_SCOPE_S`]),
    /// in order: the organization, then the owner key (or two `NULL`s).
    pub fn binds(&self) -> Vec<SqlValue> {
        let [ot, oid] = self.vis.memory_owner_binds();
        vec![SqlValue::Text(self.org.clone()), ot, oid]
    }
}

/// Who a new note belongs to, and whether the hub can prove it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Owner {
    pub kind: &'static str,
    pub id: Option<String>,
    pub verified: bool,
}

impl Owner {
    /// Can a read later match this owner to one principal? Only a human or
    /// an agent with an id can own a `private` note.
    pub(crate) fn can_own_private(&self) -> bool {
        matches!(self.kind, "human" | "agent") && self.id.is_some()
    }

    /// The same principal as a stored note's owner?
    pub(crate) fn is(&self, owner_type: Option<&str>, owner_id: Option<&str>) -> bool {
        self.id.is_some() && owner_type == Some(self.kind) && owner_id == self.id.as_deref()
    }
}

/// Organization `org`'s default tier for a note saved without one. A
/// default of `team` (or anything unknown) is `private`.
pub(crate) fn default_visibility(c: &Connection, org: &str) -> UaResult<Visibility> {
    let v: Option<String> = c
        .query_row("SELECT memory_default_visibility FROM orgs WHERE id = ?1", [org], |r| r.get(0))
        .optional()?;
    Ok(match v.as_deref() {
        Some("org") => Visibility::Org,
        _ => Visibility::Private,
    })
}

/// The user a membership name names in organization `org`
/// (case-insensitive, as the membership index is), if any. `None` on a
/// store without the people parts.
fn membership_user(c: &Connection, org: &str, name: &str) -> UaResult<Option<String>> {
    let people: bool = c.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'org_memberships')",
        [],
        |r| r.get(0),
    )?;
    if !people {
        return Ok(None);
    }
    Ok(c.query_row(
        "SELECT user_id FROM org_memberships WHERE org_id = ?1 AND name = ?2 COLLATE NOCASE",
        params![org, name],
        |r| r.get(0),
    )
    .optional()?)
}

/// The owner of a note `caller` creates in `org` with stamped `author`.
///
/// - A person (a human, or a member signed in by id): the user its
///   credential is bound to, else the membership its verified label names
///   in `org`. Verified only for a verified human with a user.
/// - Anyone else who names an author (an agent, or an unverified caller
///   claiming one): that agent, keyed by the verified agent id (`None` for a
///   claimed author), as the backfill owns such notes.
/// - A caller naming no one: the organization.
pub(crate) fn write_owner(
    c: &Connection,
    caller: &Caller,
    org: &str,
    author: Option<&str>,
) -> UaResult<Owner> {
    if authz::person(caller) {
        let user = match caller.principal() {
            Some((PrincipalKind::User, id)) => Some(id.to_string()),
            _ => membership_user(c, org, &caller.label)?,
        };
        let verified = authz::human(caller) && user.is_some();
        return Ok(Owner { kind: "human", id: user, verified });
    }
    Ok(match author {
        Some(a) => Owner { kind: "agent", id: caller.actor_agent_id(a).map(str::to_string), verified: false },
        None => Owner { kind: "org", id: Some(org.to_string()), verified: false },
    })
}

/// Whether `caller` owns `note`.
///
/// When `note` carries a principal owner (`owner_type` is `"human"` or
/// `"agent"` with a non-null `owner_id`), match `(owner_type, owner_id)` via
/// [`write_owner`]. Otherwise (a legacy or un-id'd row), fall back to `author`
/// equality while keeping person and agent namespaces separate.
pub(crate) fn caller_owns_note(
    c: &Connection,
    caller: &Caller,
    note: &super::note::Note,
    author: Option<&str>,
) -> UaResult<bool> {
    if matches!(note.owner_type.as_deref(), Some("human" | "agent")) && note.owner_id.is_some() {
        let me = write_owner(c, caller, &note.org_id, author)?;
        return Ok(me.is(note.owner_type.as_deref(), note.owner_id.as_deref()));
    }
    let Some(verified_actor) = super::note::verified(caller) else {
        return Ok(false);
    };
    let kind_ok = match note.owner_type.as_deref() {
        Some("human") => authz::person(caller),
        _ => !authz::person(caller),
    };
    Ok(kind_ok && note.author.as_deref() == Some(verified_actor))
}

/// Refuse a `private` note this caller could never read back as itself.
pub(crate) fn check_private_owner(caller: &Caller, owner: &Owner, vis: Visibility) -> UaResult<()> {
    if vis != Visibility::Private {
        return Ok(());
    }
    if authz::verified_label(caller).is_none() {
        return Err(UaError::denied(
            "verified_identity_required",
            "an unverified caller can write only org-visible notes: pass visibility='org', or authenticate",
        ));
    }
    if !owner.can_own_private() {
        return Err(UaError::denied(
            "owner_required",
            "a private note needs an owner the hub can identify (a verified human or agent with an id); \
             pass visibility='org'",
        ));
    }
    Ok(())
}

/// Re-own organization `org`'s agent notes written under the name of
/// `user_id`'s membership there to that user, when the membership appears
/// after the note was written (the people bootstrap, an import). Case-insensitive, like
/// membership names, and only within `org`: the same spelling in another
/// organization is someone else. Moves the owner id, never the proof: a
/// note that was not `owner_verified` stays unverified. Idempotent.
pub fn reown_for_user(tx: &mut WriteTx<'_>, org: &str, user_id: &str) -> UaResult<usize> {
    // Keyed by the membership's user id; the author is compared with the
    // membership's own name, column to column, as the backfill does.
    Ok(tx.execute(
        "UPDATE memory SET owner_type = 'human', owner_id = ?2 \
         WHERE org_id = ?1 AND owner_type = 'agent' AND EXISTS ( \
             SELECT 1 FROM org_memberships m \
             WHERE m.org_id = memory.org_id AND m.user_id = ?2 AND m.name = memory.author COLLATE NOCASE)",
        params![org, user_id],
    )?)
}

/// What [`attest_owners`] did.
#[derive(Debug, Clone)]
pub struct AttestReport {
    pub org_id: String,
    pub name: String,
    pub user_id: String,
    /// Notes re-owned from the agent with this name to its user first.
    pub reowned: usize,
    /// Notes newly marked `owner_verified`, oldest first.
    pub attested: Vec<String>,
    /// Notes of this owner that were already verified.
    pub already_verified: i64,
}

impl AttestReport {
    /// The report as JSON, for the CLI.
    pub fn to_json(&self) -> Value {
        json!({
            "org_id": self.org_id,
            "name": self.name,
            "user_id": self.user_id,
            "reowned": self.reowned,
            "attested": self.attested,
            "already_verified": self.already_verified,
        })
    }
}

/// `ua memory attest-owners --org <org> --author <name>`: an operator's
/// statement that the notes written under membership `name` in `org` are
/// that person's. Re-owns the agent notes written under the name (as
/// [`reown_for_user`]), then marks every note the user owns verified, one
/// `agent.memory.owner_verified` ledger event per note (ids only). Refused
/// for a name that is not a membership in `org`. Idempotent: a second run
/// attests nothing. The only path besides a verified human's own write
/// that sets `owner_verified`.
pub fn attest_owners(tx: &mut WriteTx<'_>, org: &str, name: &str, actor: &str) -> UaResult<AttestReport> {
    let name = name.trim();
    let user_id = membership_user(tx, org, name)?.ok_or_else(|| {
        UaError::not_found(format!("{name:?} is not a membership name in organization {org:?}"))
    })?;
    let reowned = reown_for_user(tx, org, &user_id)?;
    let pending: Vec<String> = tx
        .prepare(
            "SELECT id FROM memory WHERE org_id = ?1 AND owner_type = 'human' AND owner_id = ?2 \
             AND owner_verified = 0 ORDER BY seq",
        )?
        .query_map(params![org, user_id], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    let already_verified: i64 = tx.query_row(
        "SELECT COUNT(*) FROM memory WHERE org_id = ?1 AND owner_type = 'human' AND owner_id = ?2 \
         AND owner_verified = 1",
        params![org, user_id],
        |r| r.get(0),
    )?;
    for id in &pending {
        tx.execute("UPDATE memory SET owner_verified = 1 WHERE org_id = ?1 AND id = ?2", params![org, id])?;
        // Ids only, on the note's own organization's ledger (task #2954's
        // target shape; the older memory events still write the default one).
        ledger::append(
            tx,
            EventInput::new(org, "agent.memory.owner_verified", json!({ "id": id, "owner_type": "human" }))
                .by(actor.to_string()),
        )?;
    }
    Ok(AttestReport {
        org_id: org.to_string(),
        name: name.to_string(),
        user_id,
        reowned,
        attested: pending,
        already_verified,
    })
}

/// Give every note without an owner one, by the rule of
/// `memory.scope.v1.backfill`: a membership named by its author in its own
/// organization, else its agent (keyed by `author_id`), else its
/// organization. For the importer, whose rows arrive `org`-visible with no
/// owner; never touches `owner_verified` or a note that has an owner.
/// Returns how many notes it gave an owner.
pub fn backfill_owners(tx: &mut WriteTx<'_>) -> UaResult<usize> {
    let mut n = tx.execute(
        "UPDATE memory SET owner_type = 'human',
                  owner_id = (SELECT m.user_id FROM org_memberships m
                               WHERE m.org_id = memory.org_id
                                 AND m.name = memory.author COLLATE NOCASE)
         WHERE owner_type IS NULL
           AND EXISTS (SELECT 1 FROM org_memberships m
                        WHERE m.org_id = memory.org_id
                          AND m.name = memory.author COLLATE NOCASE)",
        [],
    )?;
    n += tx.execute(
        "UPDATE memory SET owner_type = 'agent', owner_id = author_id
         WHERE owner_type IS NULL AND author IS NOT NULL",
        [],
    )?;
    n +=
        tx.execute("UPDATE memory SET owner_type = 'org', owner_id = org_id WHERE owner_type IS NULL", [])?;
    Ok(n)
}
