//! The contradiction workbench (`docs/memory.md` §4, task #3055):
//! `memory_conflicts` lists open contradiction pairs the caller can see,
//! including proposed ones; `memory_conflict_resolve` accepts a proposal,
//! supersedes one side, marks both valid over different ranges, or dismisses
//! the pair. Every change goes through `ua-store`'s `memory_conflicts`
//! repository so raw SQL stays inside `ua-store`.

use serde_json::{Value, json};
use ua_core::{Caller, Config, UaError, UaResult};
use ua_org::authz::{self, OrgRole};
use ua_store::{Db, EventInput, ledger, memory_conflicts};

use super::note::{self, Note, SUPERSEDED_BY_HUMAN_TAG};
use super::scope::{self, ReadScope, Visibility};

/// Most conflict pairs one `memory_conflicts` call returns.
pub const MAX_CONFLICTS: i64 = 200;
/// Default page size for `memory_conflicts`.
pub const DEFAULT_CONFLICTS: i64 = 50;

/// Escape note text for a review inbox so titles and content are never
/// markup, commands or parseable fields.
pub fn escape_html_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn summary(n: &Note) -> Value {
    let mut v = json!({
        "id": n.id,
        "title": n.title,
        "author": n.author,
        "visibility": n.visibility,
        "owner_type": n.owner_type,
        "owner_id": n.owner_id,
        "knowledge_tier": n.knowledge_tier,
        "created_at": n.created_at,
        "updated_at": n.updated_at,
        "valid_from": n.valid_from,
        "valid_to": n.valid_to,
        "superseded_by": n.superseded_by,
        "salience": n.salience,
        "confidence": n.confidence,
    });
    if let Some(by) = &n.promoted_by {
        v["promoted_by"] = json!(by);
    }
    if let Some(at) = &n.promoted_at {
        v["promoted_at"] = json!(at);
    }
    if let Some(reason) = &n.promoted_reason {
        v["promoted_reason"] = json!(reason);
    }
    v
}

fn escaped(n: &Note) -> Value {
    json!({
        "title": n.title.as_deref().map(escape_html_text).unwrap_or_default(),
        "content": escape_html_text(&n.content),
    })
}

/// List open `contradicts` links whose two notes the caller can see, proposed
/// ones included and marked `proposed`. Note text is returned both raw
/// (`src`/`dst`) and HTML-escaped (`escaped`) for a review inbox.
pub async fn list_conflicts(
    db: &Db,
    caller: &Caller,
    include_proposed: bool,
    limit: Option<i64>,
) -> UaResult<Value> {
    let limit = limit.unwrap_or(DEFAULT_CONFLICTS);
    if !(1..=MAX_CONFLICTS).contains(&limit) {
        return Err(UaError::invalid(format!("limit must be between 1 and {MAX_CONFLICTS}")));
    }
    let who = caller.clone();
    db.read_async(move |c| {
        let scope = ReadScope::for_caller(c, &who)?;
        let rows = memory_conflicts::list_conflicts(c, &scope.org, &scope.vis, include_proposed, limit)?;
        let mut conflicts = Vec::new();
        for row in rows {
            let Some(src) = note::fetch(c, &scope, &row.src_id)? else { continue };
            let Some(dst) = note::fetch(c, &scope, &row.dst_id)? else { continue };
            conflicts.push(json!({
                "src_id": row.src_id,
                "dst_id": row.dst_id,
                "asserted_by": row.asserted_by,
                "proposed": row.proposed,
                "actor": row.actor,
                "created_at": row.created_at,
                "src": summary(&src),
                "dst": summary(&dst),
                "escaped": { "src": escaped(&src), "dst": escaped(&dst) },
            }));
        }
        Ok(json!({
            "conflicts": conflicts,
            "count": conflicts.len(),
            "limit": limit,
            "include_proposed": include_proposed,
        }))
    })
    .await
}

/// One resolution action `memory_conflict_resolve` records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution {
    /// Accept a proposed contradiction: write it into `memory.contradicts` of
    /// the asserting source note and delete the proposed row.
    Accept,
    /// Note A is kept and supersedes B (A is the replacement; B is superseded).
    SupersedeA,
    /// Note B is kept and supersedes A.
    SupersedeB,
    /// Both notes stay valid over different ranges: the earlier note's
    /// `valid_to` and the later note's `valid_from` are set to the boundary.
    BothValid,
    /// Dismiss the pair: the contradiction link is closed.
    Dismiss,
}

impl Resolution {
    pub fn parse(raw: &str) -> UaResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "accept" => Ok(Self::Accept),
            "supersede_a" => Ok(Self::SupersedeA),
            "supersede_b" => Ok(Self::SupersedeB),
            "both_valid" => Ok(Self::BothValid),
            "dismiss" => Ok(Self::Dismiss),
            other => Err(UaError::invalid(format!(
                "resolution must be one of accept, supersede_a, supersede_b, both_valid, dismiss; got {other:?}"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::SupersedeA => "supersede_a",
            Self::SupersedeB => "supersede_b",
            Self::BothValid => "both_valid",
            Self::Dismiss => "dismiss",
        }
    }
}

/// What `memory_conflict_resolve` was asked to do.
#[derive(Debug, Clone)]
pub struct ResolveRequest {
    /// Note A of the pair.
    pub a_id: String,
    /// Note B of the pair.
    pub b_id: String,
    /// The action.
    pub resolution: Resolution,
    /// `both_valid` only: the boundary instant (ISO date or datetime). Defaults
    /// to the later note's `valid_from` when set, else the clock.
    pub split_at: Option<String>,
}

/// When a superseded note stopped being valid (the save path's rule): the
/// replacement's `valid_from` when it is after the old note's start, else the
/// resolution time; a note superseded within the second it started ends one
/// second later; one whose validity has not begun cannot be superseded now.
fn supersede_valid_to(old: &Note, replacement_from: Option<&str>, now: &str) -> UaResult<String> {
    let start = old.valid_from.clone().unwrap_or_else(|| old.created_at.clone());
    if let Some(r) = replacement_from
        && r > start.as_str()
    {
        return Ok(r.to_string());
    }
    if now > start.as_str() {
        return Ok(now.to_string());
    }
    if now == start {
        return note::plus_secs(&start, 1).ok_or_else(|| UaError::internal("bad stored timestamp"));
    }
    Err(UaError::invalid(format!(
        "memory note {:?} only becomes valid at {start}; superseding it now would leave it no valid instant",
        old.id
    )))
}

fn start_of(n: &Note) -> (String, String, String) {
    (n.valid_from.clone().unwrap_or_else(|| n.created_at.clone()), n.created_at.clone(), n.id.clone())
}

/// Resolve an open contradiction between `a_id` and `b_id`.
///
/// The resolver must own both notes, or be a verified human who can see both
/// and holds `team_lead` or above in the organization. `accept` applies only
/// to a proposed contradiction: it writes `memory.contradicts` on the
/// asserting source note and deletes the proposed row (the mirror creates the
/// accepted edge). Every other action closes the contradiction link.
pub async fn resolve_conflict(
    db: &Db,
    cfg: &Config,
    caller: &Caller,
    req: ResolveRequest,
) -> UaResult<Value> {
    let a = req.a_id.trim().to_string();
    let b = req.b_id.trim().to_string();
    if a.is_empty() || b.is_empty() {
        return Err(UaError::invalid("a_id and b_id must be memory note ids"));
    }
    if a == b {
        return Err(UaError::invalid("a contradiction needs two different notes"));
    }
    let split_at = req.split_at.as_deref().map(|v| note::parse_instant(v, "split_at", true)).transpose()?;
    if split_at.is_some() && req.resolution != Resolution::BothValid {
        return Err(UaError::invalid("split_at applies only to both_valid"));
    }
    let who = caller.clone();
    let org = caller.org_id.clone();
    let actor = caller.label.clone();
    let resolution = req.resolution;
    let cfg_write = cfg.clone();
    let clock = cfg.clock;
    db.write_async(move |tx| {
        note::require_org(tx, &org)?;
        let scope = ReadScope::for_caller(tx, &who)?;
        let now = clock.now();
        let a_note = note::fetch(tx, &scope, &a)?
            .ok_or_else(|| UaError::not_found(format!("no memory note with id {a:?}")))?;
        let b_note = note::fetch(tx, &scope, &b)?
            .ok_or_else(|| UaError::not_found(format!("no memory note with id {b:?}")))?;
        if a_note.is_deleted() || b_note.is_deleted() {
            return Err(UaError::invalid(
                "a deleted note cannot take part in a contradiction resolution",
            ));
        }
        let links = memory_conflicts::open_between(tx, &org, &a, &b)?;
        let Some(link) = links.first() else {
            return Err(UaError::not_found(format!(
                "no open contradiction between {a:?} and {b:?}"
            )));
        };
        // The resolver: owner of both notes, or a verified human with
        // team_lead or above in the organization (who can see both, since
        // both notes were just fetched under the caller's scope).
        let verified_actor = note::verified(&who);
        let owns_both = match verified_actor {
            Some(_) => {
                scope::caller_owns_note(tx, &who, &a_note, verified_actor)?
                    && scope::caller_owns_note(tx, &who, &b_note, verified_actor)?
            }
            None => false,
        };
        let human_lead =
            authz::person(&who) && authz::holds_org_role(tx, &who, OrgRole::TeamLead, &org)?;
        if !(owns_both || human_lead) {
            return Err(UaError::denied(
                "not_owner",
                format!(
                    "resolving a contradiction needs the owner of both notes or a verified human with \
                     team_lead or above; {} is neither",
                    who.label
                ),
            ));
        }

        // Close or accept the link first (or after, for supersession); all
        // writes share this transaction.
        let stamp = memory_conflicts::WriteStamp { org: &org, actor: &actor, now: &now };
        let note_for_id = |id: &str| -> Option<&Note> {
            if id == a_note.id {
                Some(&a_note)
            } else if id == b_note.id {
                Some(&b_note)
            } else {
                None
            }
        };
        // Remove `dst` from the asserting source's authoritative contradicts
        // list, when the link is accepted (its mirror row follows). Proposed
        // rows are only ever deleted.
        let close_contradiction = |tx: &mut ua_store::WriteTx<'_>| -> UaResult<()> {
            for l in &links {
                if !l.proposed && let Some(src) = note_for_id(&l.src_id) {
                    let remaining: Vec<String> =
                        src.contradicts.iter().filter(|id| **id != l.dst_id).cloned().collect();
                    if remaining.len() != src.contradicts.len() {
                        let json = note::json_opt(&remaining);
                        memory_conflicts::set_contradicts(tx, &stamp, &src.id, json.as_deref())?;
                    }
                }
            }
            memory_conflicts::delete_proposed_between(tx, &org, &a, &b)?;
            memory_conflicts::close_between(tx, &org, &a, &b)?;
            Ok(())
        };

        let mut extra = json!({});
        match resolution {
            Resolution::Accept => {
                let Some(proposed) = links.iter().find(|l| l.proposed) else {
                    return Err(UaError::invalid(
                        "accept applies only to a proposed contradiction; no proposed link exists for this pair",
                    ));
                };
                let Some(src) = note_for_id(&proposed.src_id) else {
                    return Err(UaError::internal("proposed contradiction names a note outside the pair"));
                };
                if src.is_canonical() {
                    super::tier::require_canonical_authority(tx, &cfg_write, &who, &org)?;
                }
                let mut list = src.contradicts.clone();
                if !list.iter().any(|id| id == &proposed.dst_id) {
                    list.push(proposed.dst_id.clone());
                }
                // Delete every proposal first, then write the authoritative
                // list; its mirror creates the accepted edge.
                memory_conflicts::delete_proposed_between(tx, &org, &a, &b)?;
                let json = note::json_opt(&list);
                memory_conflicts::set_contradicts(tx, &stamp, &src.id, json.as_deref())?;
                extra = json!({
                    "src_id": proposed.src_id,
                    "dst_id": proposed.dst_id,
                    "accepted_link": true,
                });
            }
            Resolution::Dismiss => {
                if links.iter().any(|l| !l.proposed && note_for_id(&l.src_id).is_some_and(Note::is_canonical))
                {
                    super::tier::require_canonical_authority(tx, &cfg_write, &who, &org)?;
                }
                close_contradiction(tx)?;
            }
            Resolution::SupersedeA | Resolution::SupersedeB => {
                let (losing, kept) = if resolution == Resolution::SupersedeA {
                    (&b_note, &a_note)
                } else {
                    (&a_note, &b_note)
                };
                if losing.is_canonical() {
                    super::tier::require_canonical_authority(tx, &cfg_write, &who, &org)?;
                }
                if losing.superseded_by.is_some() || kept.superseded_by.is_some() {
                    return Err(UaError::invalid(
                        "both notes must be unsuperseded to supersede one with the other",
                    ));
                }
                if Visibility::from_stored(&kept.visibility).reach()
                    < Visibility::from_stored(&losing.visibility).reach()
                {
                    return Err(UaError::invalid(format!(
                        "memory note {:?} is {}-visible; its replacement {:?} must be at least as visible",
                        losing.id, losing.visibility, kept.id
                    )));
                }
                let valid_to = supersede_valid_to(losing, kept.valid_from.as_deref(), &now)?;
                let mut tags = losing.tags.clone();
                if authz::human(&who) || losing.is_canonical() {
                    tags.push(SUPERSEDED_BY_HUMAN_TAG.to_string());
                    tags.sort();
                    tags.dedup();
                }
                let tags_json = note::json_text(&tags);
                let changed = memory_conflicts::mark_superseded(
                    tx,
                    &stamp,
                    &losing.id,
                    &kept.id,
                    &valid_to,
                    &tags_json,
                )?;
                if changed == 0 {
                    return Err(UaError::conflict(format!(
                        "memory note {:?} changed while resolving; retry",
                        losing.id
                    )));
                }
                close_contradiction(tx)?;
                extra = json!({
                    "kept_id": kept.id,
                    "superseded_id": losing.id,
                    "valid_to": valid_to,
                });
            }
            Resolution::BothValid => {
                if a_note.is_canonical() || b_note.is_canonical() {
                    super::tier::require_canonical_authority(tx, &cfg_write, &who, &org)?;
                }
                if a_note.superseded_by.is_some() || b_note.superseded_by.is_some() {
                    return Err(UaError::invalid(
                        "both_valid needs two unsuperseded notes; supersede or restore one first",
                    ));
                }
                let (ka, kb) = (start_of(&a_note), start_of(&b_note));
                let (earlier, later) = if ka <= kb {
                    (&a_note, &b_note)
                } else {
                    (&b_note, &a_note)
                };
                let earlier_start = earlier.valid_from.clone().unwrap_or_else(|| earlier.created_at.clone());
                let boundary = split_at
                    .clone()
                    .or_else(|| later.valid_from.clone())
                    .unwrap_or_else(|| now.clone());
                if boundary <= earlier_start {
                    return Err(UaError::invalid(format!(
                        "split_at {boundary} must be after the earlier note's start {earlier_start}"
                    )));
                }
                memory_conflicts::set_valid_to(tx, &stamp, &earlier.id, &boundary)?;
                memory_conflicts::set_valid_from(tx, &stamp, &later.id, &boundary)?;
                close_contradiction(tx)?;
                extra = json!({
                    "earlier_id": earlier.id,
                    "later_id": later.id,
                    "boundary": boundary,
                });
            }
        }
        // Ids only, on the affected notes' organization's ledger (the tenant
        // event shape; `note::emit`'s older default-org convention predates it).
        let payload = json!({
            "src_id": a,
            "dst_id": b,
            "resolution": resolution.as_str(),
            "proposed": link.proposed,
        });
        ledger::append(
            tx,
            EventInput::new(&org, "agent.memory.conflict_resolved", payload).by(actor.clone()),
        )?;
        Ok(json!({
            "resolved": true,
            "resolution": resolution.as_str(),
            "a_id": a,
            "b_id": b,
            "link_proposed": link.proposed,
            "extra": extra,
        }))
    })
    .await
}
