//! A note's lifecycle after it is saved: soft delete (`memory_delete`),
//! undelete and un-supersede (`memory_restore`), and feedback
//! (`memory_feedback`).

use rusqlite::params;
use serde_json::{Value, json};
use ua_core::{Caller, Config, UaError, UaResult};
use ua_store::Db;
use ua_store::memory_feedback::{self, FeedbackActor, FeedbackEvent};

use super::entities;
use super::note::{
    self, DELETED_BY_HUMAN_TAG, DELETED_TAG, SUPERSEDED_BY_HUMAN_TAG, assert_privileged, emit, json_list,
    json_text, ledger_label, verified,
};
use super::scope::{self, ReadScope};

/// Soft-delete note `id` of the caller's organization as `caller`: its
/// content becomes an attributed tombstone and it is tagged [`DELETED_TAG`].
/// Returns `{deleted}`; `false` for a missing note, another organization's
/// and one the caller cannot see, alike.
pub async fn delete(db: &Db, cfg: &Config, caller: &Caller, id: String) -> UaResult<Value> {
    let Some(actor) = verified(caller).map(str::to_string) else {
        return Err(UaError::denied(
            "unverified",
            "memory_delete requires a verified identity; an unverified or spoofed author is refused",
        ));
    };
    let human = ua_org::authz::human(caller);
    let (who, label, org, cfg_write) =
        (caller.clone(), caller.label.clone(), caller.org_id.clone(), cfg.clone());
    db.write_async(move |tx| {
        note::require_org(tx, &org)?;
        // A note the caller cannot see answers like a missing one.
        let scope = ReadScope::for_caller(tx, &who)?;
        let Some(n) = note::fetch(tx, &scope, &id)? else { return Ok(json!({ "deleted": false })) };
        if n.is_deleted() {
            return Ok(json!({ "deleted": false }));
        }
        if n.is_canonical() {
            super::tier::require_canonical_authority(tx, &cfg_write, &who, &org)?;
        }
        let is_owner = scope::caller_owns_note(tx, &who, &n, Some(actor.as_str()))?;
        if !is_owner && !human && !n.is_canonical() {
            return Err(UaError::denied(
                "not_owner",
                format!(
                    "memory note {:?} is owned by {:?}; you are {actor:?}. Only the note owner or a verified \
                     human identity can delete it.",
                    id,
                    n.author.as_deref().unwrap_or_default()
                ),
            ));
        }
        // Read inside the write, so timestamps follow commit order.
        let ts = cfg_write.clock.now();
        let tombstone =
            note::tombstone_block(n.author.as_deref(), n.title.as_deref(), &n.content, Some(&actor), &ts);
        let mut tags = n.tags.clone();
        tags.push(DELETED_TAG.into());
        if human || n.is_canonical() {
            tags.push(DELETED_BY_HUMAN_TAG.into());
        }
        tags.sort();
        tags.dedup();
        // The row stays: the tombstone keeps the text, the version
        // history keeps the prior state, and memory_restore undoes it.
        let since = note::last_version(tx, &org, &id)?;
        tx.execute(
            "UPDATE memory SET content = ?1, tags = ?2, updated_at = ?3, updated_by = ?4 \
             WHERE id = ?5 AND org_id = ?6",
            params![tombstone.trim_start_matches('\n'), json_text(&tags), ts, actor, id, org],
        )?;
        note::stamp_versions(tx, &org, &id, since, &ts)?;
        entities::retire_for_note(tx, &org, &id, &ts)?;
        emit(
            tx,
            &org,
            "agent.memory.deleted",
            json!({
                "id": id,
                "owner": ledger_label(&org, n.author.as_deref()),
                "by_human": human,
            }),
            &label,
        )?;
        Ok(json!({ "deleted": true }))
    })
    .await
}

/// Re-promote superseded note `id` of the caller's organization, or undo its
/// soft delete from the newest version recorded before the delete, as
/// `caller`. `cfg.human_identities`
/// names the identities whose deletes only a human may undo.
pub async fn restore(db: &Db, cfg: &Config, caller: &Caller, id: String) -> UaResult<Value> {
    let caller = caller.clone();
    // Only the human identities list, not the whole config.
    let humans = cfg.human_identities.clone();
    let cfg_write = cfg.clone();
    let clock = cfg.clock;
    db.write_async(move |tx| {
        let org = caller.org_id.clone();
        note::require_org(tx, &org)?;
        let scope = ReadScope::for_caller(tx, &caller)?;
        let n = note::require(tx, &scope, &id)?;
        if n.is_canonical() {
            super::tier::require_canonical_authority(tx, &cfg_write, &caller, &org)?;
        }
        // A replacement the caller cannot see is treated as no replacement
        // (as the eligibility filter treats it): its id is never returned.
        let superseded_by = match &n.superseded_by {
            Some(by) if note::fetch(tx, &scope, by)?.is_some() => Some(by.clone()),
            _ => None,
        };
        let actor = verified(&caller).map(str::to_string);
        let human = ua_org::authz::human(&caller) || n.is_canonical();
        if n.is_deleted() {
            let Some(actor) = actor else {
                return Err(UaError::denied(
                    "unverified",
                    "restoring a deleted memory note requires a verified identity; an unverified or spoofed \
                     author is refused",
                ));
            };
            // A delete a human made is undone only by a human; an older
            // tombstone is judged by the identity that wrote it.
            let human_deleted = n.tags.iter().any(|t| t == DELETED_BY_HUMAN_TAG)
                || n.updated_by.as_deref().is_some_and(|u| humans.iter().any(|h| h == u));
            if human_deleted && !human {
                return Err(UaError::denied(
                    "human_only",
                    format!(
                        "memory note {:?} was deleted by a verified human ({:?}); only a verified human \
                         identity can restore it.",
                        id,
                        n.updated_by.as_deref().unwrap_or_default()
                    ),
                ));
            }
            let is_owner = scope::caller_owns_note(tx, &caller, &n, Some(actor.as_str()))?;
            if !is_owner && !human {
                return Err(UaError::denied(
                    "not_owner",
                    format!(
                        "memory note {:?} is owned by {:?}; you are {actor:?}. Only the note owner or a \
                         verified human identity can restore it.",
                        id,
                        n.author.as_deref().unwrap_or_default()
                    ),
                ));
            }
            let prior = {
                let mut stmt = tx.prepare(
                    "SELECT version, content, tags FROM memory_versions WHERE note_id = ?1 AND org_id = ?2 \
                     ORDER BY version DESC",
                )?;
                let rows = stmt.query_map(params![id, org], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?))
                })?;
                let mut found = None;
                for row in rows {
                    let (version, content, tags) = row?;
                    let tags = json_list(tags);
                    if !tags.iter().any(|t| t == DELETED_TAG) {
                        found = Some((version, content, tags));
                        break;
                    }
                }
                found
            };
            let Some((version, content, mut tags)) = prior else {
                return Err(UaError::invalid(format!(
                    "memory note {:?} has no recorded version from before its deletion, so it cannot be \
                     restored in place. memory_get still reads the tombstone, which keeps the deleted text; \
                     save that as a new note instead.",
                    id
                )));
            };
            tags.sort();
            tags.dedup();
            // A restored broadcast or high-salience note stays human-only.
            assert_privileged(&caller, &tags, Some(n.salience))?;
            // Read inside the write, so timestamps follow commit order.
            let ts = clock.now();
            let since = note::last_version(tx, &org, &id)?;
            tx.execute(
                "UPDATE memory SET content = ?1, tags = ?2, updated_at = ?3, updated_by = ?4 \
                 WHERE id = ?5 AND org_id = ?6",
                params![content, json_text(&tags), ts, actor, id, org],
            )?;
            note::stamp_versions(tx, &org, &id, since, &ts)?;
            entities::replace_for_note(tx, &org, &id, n.title.as_deref(), &content, &tags, None)?;
            emit(
                tx,
                &org,
                "agent.memory.restored",
                json!({
                    "id": id,
                    "was_deleted": true,
                    "restored_version": version,
                }),
                &caller.label,
            )?;
            let revision = note::require_unscoped(tx, &org, &id)?.revision();
            let mut res = json!({
                "id": id,
                "restored": true,
                "was_superseded_by": null,
                "was_deleted": true,
                "restored_version": version,
                "revision": revision,
            });
            if let Some(by) = &superseded_by {
                // Undelete only; a second memory_restore re-promotes it.
                res["superseded_by"] = json!(by);
            }
            return Ok(res);
        }

        let Some(was) = superseded_by else {
            return Ok(json!({ "id": id, "restored": false, "was_superseded_by": null }));
        };
        // Restore reverses a supersede: require a verified caller, enforce the
        // human_only rule when a human superseded the note (matching soft
        // delete), require the note owner or a verified human, and re-check
        // privileged tags and salience.
        if !human {
            let Some(actor) = actor.as_deref() else {
                return Err(UaError::denied(
                    "unverified",
                    "restoring a superseded memory note requires a verified identity",
                ));
            };
            let repl_author = note::fetch(tx, &scope, &was)?.and_then(|r| r.author);
            let human_superseded = n.tags.iter().any(|t| t == SUPERSEDED_BY_HUMAN_TAG)
                || repl_author.as_deref().is_some_and(|a| humans.iter().any(|h| h == a));
            if human_superseded {
                return Err(UaError::denied(
                    "human_only",
                    format!(
                        "memory note {:?} was superseded by a verified human ({:?}); only a verified human \
                         identity can restore it.",
                        id,
                        repl_author.as_deref().unwrap_or_default()
                    ),
                ));
            }
            let is_owner = scope::caller_owns_note(tx, &caller, &n, Some(actor))?;
            if !is_owner {
                return Err(UaError::denied(
                    "not_owner",
                    "only the note owner or a verified human can restore it",
                ));
            }
        }
        assert_privileged(&caller, &n.tags, Some(n.salience))?;
        let stripped = n.tags.iter().any(|t| t == SUPERSEDED_BY_HUMAN_TAG);
        let final_tags: Vec<String> = if stripped {
            let mut restored_tags = n.tags.clone();
            restored_tags.retain(|t| t != SUPERSEDED_BY_HUMAN_TAG);
            restored_tags
        } else {
            n.tags.clone()
        };
        let new_tags = stripped.then(|| json_text(&final_tags));
        let since = if stripped { note::last_version(tx, &org, &id)? } else { 0 };
        tx.execute(
            "UPDATE memory SET superseded_by = NULL, valid_to = NULL, \
             tags = COALESCE(?1, tags) WHERE id = ?2 AND org_id = ?3",
            params![new_tags, id, org],
        )?;
        if stripped {
            let ts = clock.now();
            note::stamp_versions(tx, &org, &id, since, &ts)?;
        }
        entities::replace_for_note(tx, &org, &id, n.title.as_deref(), &n.content, &final_tags, None)?;
        emit(
            tx,
            &org,
            "agent.memory.restored",
            json!({ "id": id, "was_superseded_by": was }),
            &caller.label,
        )?;
        Ok(json!({ "id": id, "restored": true, "was_superseded_by": was }))
    })
    .await
}

const SIGNALS: [(&str, &str); 4] = [
    ("helpful", "feedback_helpful"),
    ("not_helpful", "feedback_not_helpful"),
    ("stale", "feedback_stale"),
    ("wrong", "feedback_wrong"),
];

/// Record `signal` (`helpful`, `not_helpful`, `stale` or `wrong`) on note
/// `id` of the caller's organization. Returns the note's counters and its
/// `confidence_posterior`.
///
/// Besides the counters, writes one `memory_feedback_events` row in the same
/// transaction (`docs/memory.md` §6): `actor_type` is `human` only for a
/// verified human caller (`ua_org::authz::human`), `actor` the caller's
/// label (attribution), `kind` the signal. A `helpful` row from a verified
/// human is what makes a note "human-confirmed" for `context_pack`.
pub async fn feedback(db: &Db, cfg: &Config, caller: &Caller, id: String, signal: String) -> UaResult<Value> {
    let signal = signal.trim().to_lowercase();
    let Some((_, column)) = SIGNALS.iter().find(|(s, _)| *s == signal) else {
        return Err(UaError::invalid("signal must be one of helpful, not_helpful, stale, wrong"));
    };
    let column = *column;
    let actor_type = if ua_org::authz::human(caller) { FeedbackActor::Human } else { FeedbackActor::Agent };
    let (who, label, org, now, clock) =
        (caller.clone(), caller.label.clone(), caller.org_id.clone(), cfg.clock.now(), cfg.clock);
    db.write_async(move |tx| {
        note::require_org(tx, &org)?;
        let scope = ReadScope::for_caller(tx, &who)?;
        note::require(tx, &scope, &id)?;
        // Feedback is not an edit: content, tags and updated_at stay. A
        // helpful vote is also an explicit upvote for ranking.
        let upvote = if signal == "helpful" { ", upvoted_count = upvoted_count + 1" } else { "" };
        tx.execute(
            &format!("UPDATE memory SET {column} = {column} + 1{upvote} WHERE id = ?1 AND org_id = ?2"),
            params![id, org],
        )?;
        // Read inside the write, so event times follow commit order.
        let at = clock.now();
        memory_feedback::record(
            tx,
            &FeedbackEvent { org_id: &org, note_id: &id, actor_type, actor: &label, kind: &signal, at: &at },
        )?;
        emit(tx, &org, "agent.memory.feedback", json!({ "id": id, "signal": signal }), &label)?;
        let n = note::require(tx, &scope, &id)?;
        let open = note::open_contradictions(tx, &scope, None, &now)?.get(&id).copied().unwrap_or(0);
        let mut res = json!({ "id": id, "signal": signal });
        if let (Some(obj), Value::Object(summary)) = (res.as_object_mut(), n.summary_in(tx, &scope)?) {
            obj.extend(summary);
        }
        res["confidence_posterior"] = n.confidence_block(open);
        Ok(res)
    })
    .await
}
