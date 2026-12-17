//! Modeled (`canonical`) vs `learned` knowledge tier (`memory.tier.v1`,
//! `docs/memory.md`, task #3118).
//!
//! Every note created by `memory_save`, `memory_distill`, or import starts in
//! the conservative `learned` tier. Only a verified human with canonical-tier
//! authority (a verified human operator in `default`, or an active
//! `org_admin`/`org_owner` person session in the note's organization) can
//! promote a note to `canonical` or demote it back to `learned`, or edit,
//! supersede, or delete an existing `canonical` note.
//!
//! Promotion and demotion record actor, timestamp, optional reason, and a
//! hash-chained ledger event (`agent.memory.promoted` / `agent.memory.demoted`)
//! on the note's own organization ledger in the same write transaction.

use rusqlite::{Connection, params};
use serde_json::{Value, json};
use ua_core::{Caller, Config, UaError, UaResult};
use ua_org::authz::{self, OrgRole};
use ua_store::{Db, EventInput, ledger};

use super::note;
use super::scope::{ReadScope, Visibility};

/// Longest human-supplied promotion or demotion reason accepted (characters).
pub const MAX_REASON_CHARS: usize = 500;

/// Knowledge tier of a memory note.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnowledgeTier {
    /// Default tier for agent-authored, synced, imported, or distilled notes.
    Learned,
    /// Human-curated authoritative note promoted by a verified human.
    Canonical,
}

impl KnowledgeTier {
    pub fn parse(raw: &str) -> UaResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "learned" => Ok(Self::Learned),
            "canonical" => Ok(Self::Canonical),
            other => Err(UaError::invalid(format!("tier must be one of learned, canonical; got {other:?}"))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Learned => "learned",
            Self::Canonical => "canonical",
        }
    }
}

/// Refuse any caller that does not hold verified-human canonical-tier
/// authority in `org`: a verified human operator in `DEFAULT_ORG` (passing
/// `membership_gate` when backed by a Control Center session), or an active
/// `org_admin` / `org_owner` person session in `org`.
///
/// Called inside write transactions so membership revocation, role demotion,
/// or organization suspension is never bypassed by TOCTOU.
pub(crate) fn require_canonical_authority(
    conn: &Connection,
    cfg: &Config,
    caller: &Caller,
    org: &str,
) -> UaResult<()> {
    if authz::verified_label(caller).is_none() {
        return Err(UaError::denied(
            "unverified",
            "canonical memory tier operations require a verified human identity",
        ));
    }
    if !authz::person(caller) {
        return Err(UaError::denied(
            "human_only",
            format!(
                "only a verified human identity can promote, demote, or modify canonical memory notes; \
                 verified identity is {:?}",
                caller.label
            ),
        ));
    }
    authz::membership_gate(conn, caller, false)?;
    authz::require_org_operator(conn, cfg, caller, OrgRole::OrgAdmin, org)?;
    Ok(())
}

/// Promote a memory note to `canonical` or demote it back to `learned`.
///
/// Requires a verified human with canonical-tier authority in the caller's
/// organization (re-checked inside the write transaction). Scoped visibility
/// rules are unchanged: an invisible or cross-organization note answers
/// `not_found`, identical to a missing note. Promotion refuses deleted or
/// superseded notes. Idempotent when the note already holds `tier`.
pub async fn set_tier(
    db: &Db,
    cfg: &Config,
    caller: &Caller,
    id: String,
    tier: KnowledgeTier,
    reason: Option<String>,
) -> UaResult<Value> {
    let id = id.trim().to_string();
    if id.is_empty() {
        return Err(UaError::invalid("id must be a memory note id"));
    }
    let trimmed_reason = reason.map(|r| r.trim().to_string()).filter(|r| !r.is_empty());
    if let Some(r) = &trimmed_reason
        && r.chars().count() > MAX_REASON_CHARS
    {
        return Err(UaError::invalid(format!("reason must be at most {MAX_REASON_CHARS} characters")));
    }
    let (reason, redacted) = ua_core::redact::redact_opt(trimmed_reason);

    let who = caller.clone();
    let org = caller.org_id.clone();
    let actor = caller.label.clone();
    let cfg_cloned = cfg.clone();
    let clock = cfg.clock;
    db.write_async(move |tx| {
        note::require_org(tx, &org)?;
        require_canonical_authority(tx, &cfg_cloned, &who, &org)?;
        let scope = ReadScope::for_caller(tx, &who)?;
        let n = note::require(tx, &scope, &id)?;
        let prev_tier = n.knowledge_tier.clone();

        if tier == KnowledgeTier::Canonical {
            if n.is_deleted() {
                return Err(UaError::invalid(format!(
                    "memory note {id:?} is deleted; restore it before promoting to canonical"
                )));
            }
            if n.superseded_by.is_some() {
                return Err(UaError::invalid(format!(
                    "memory note {id:?} is superseded; restore it or promote its replacement instead"
                )));
            }
        }

        if prev_tier == tier.as_str() {
            let mut res = n.summary_in(tx, &scope)?;
            res["previous_tier"] = json!(prev_tier);
            res["changed"] = json!(false);
            res["revision"] = json!(n.revision());
            return Ok(res);
        }

        let ts = clock.now();
        match tier {
            KnowledgeTier::Canonical => {
                tx.execute(
                    "UPDATE memory SET knowledge_tier = 'canonical', promoted_by = ?1, promoted_at = ?2, \
                     promoted_reason = ?3, updated_at = ?2, updated_by = ?1 \
                     WHERE id = ?4 AND org_id = ?5",
                    params![actor, ts, reason, id, org],
                )?;
            }
            KnowledgeTier::Learned => {
                tx.execute(
                    "UPDATE memory SET knowledge_tier = 'learned', promoted_by = NULL, promoted_at = NULL, \
                     promoted_reason = NULL, updated_at = ?1, updated_by = ?2 \
                     WHERE id = ?3 AND org_id = ?4",
                    params![ts, actor, id, org],
                )?;
            }
        }

        // Private notes keep free-text reason and label out of the ledger payload.
        let is_org_vis = n.visibility == Visibility::Org.as_str();
        let channel = match tier {
            KnowledgeTier::Canonical => "agent.memory.promoted",
            KnowledgeTier::Learned => "agent.memory.demoted",
        };
        let payload = json!({
            "id": id,
            "from_tier": prev_tier,
            "to_tier": tier.as_str(),
            "changed_by": if is_org_vis { json!(actor) } else { Value::Null },
            "at": ts,
            "has_reason": reason.is_some(),
            "reason": if is_org_vis { json!(reason) } else { Value::Null },
        });
        ledger::append(tx, EventInput::new(&org, channel, payload).by(actor.clone()))?;

        let updated = note::require_unscoped(tx, &org, &id)?;
        let mut res = updated.summary_in(tx, &scope)?;
        res["previous_tier"] = json!(prev_tier);
        res["changed"] = json!(true);
        res["revision"] = json!(updated.revision());
        if redacted > 0 {
            res["redacted"] = json!(redacted);
        }
        Ok(res)
    })
    .await
}
