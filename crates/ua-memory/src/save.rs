//! Saving a note (`memory_save`): create, update, append, a cross-author
//! overwrite, supersede, and the compare-and-set and idempotency guards.

use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use ua_core::{Caller, Config, UaError, UaResult};
use ua_store::{Db, WriteTx, memory_entities};

use super::embed::{self, BruteForceIndex, VectorIndex, embedder_for_org};
use super::entities;
use super::note::{
    self, Eligibility, Note, SUPERSEDED_BY_HUMAN_TAG, assert_privileged, embed_text, emit, json_opt,
    json_text, ledger_label, ledger_text, linked_note, text_sha, verified, write_author,
};
use super::rank;
use super::scope::{self, ReadScope, Visibility};
use crate::blocking;

/// What to save. The `memory_save` tool documents each field for agents.
#[derive(Debug, Clone, Default)]
pub struct SaveRequest {
    /// Note text (Markdown). Must not be empty.
    pub content: String,
    /// Short title. On update, omitted keeps the stored title.
    pub title: Option<String>,
    /// Tags. On update, omitted keeps the stored tags; `[]` clears them. The
    /// `broadcast` tag is reserved for a verified human.
    pub tags: Option<Vec<String>>,
    /// Existing note id to update. Omit to create a note.
    pub id: Option<String>,
    /// Your agent label. A verified caller's identity is stamped instead; a
    /// claim that contradicts it is refused.
    pub author: Option<String>,
    /// Append an attributed block to an existing note instead of replacing
    /// its content. Safe on a peer's note. Needs `id`.
    pub append: bool,
    /// Replace or supersede a note owned by another author. Restricted to a
    /// verified human operator; on in-place update the replaced content is kept
    /// as an attributed tombstone at the end of the new content.
    pub overwrite: bool,
    /// On create: only report similar existing notes, write nothing.
    pub check_only: bool,
    /// Importance 0-1 (default 0.5). Above 0.8 is reserved for a verified human.
    pub salience: Option<f64>,
    /// Author-stated confidence 0-1.
    pub confidence: Option<f64>,
    /// ISO date or datetime after which the note drops out of default search
    /// and listing. It is never deleted.
    pub expires_at: Option<String>,
    /// Remove a stored expiry.
    pub clear_expires_at: bool,
    /// Client token for retry safety: a replay returns the first receipt.
    pub idempotency_key: Option<String>,
    /// `fact` (observed) or `inferred` (concluded; needs `evidence`).
    pub epistemic: Option<String>,
    /// Supporting refs `<kind>:<id>`; kind one of approval, commit,
    /// delegation, event, memory, pr, run, session, task, url, vault. At most
    /// 20; merged with stored refs on update. Adding a new `task:` ref on
    /// update is restricted to the note owner or a verified human with
    /// `overwrite=true`.
    pub evidence: Option<Vec<String>>,
    /// ISO date or datetime the claim became true.
    pub valid_from: Option<String>,
    /// On create only: id of a live note this one replaces. The old note
    /// leaves default search and listing but stays readable and restorable.
    pub supersedes: Option<String>,
    /// Ids of notes this one disputes without replacing them. On update a
    /// list replaces the stored links and `[]` clears them.
    pub contradicts: Option<Vec<String>>,
    /// On update: replace the stored evidence with `evidence` instead of merging.
    pub evidence_replace: bool,
    /// On update: the `revision` `memory_get` returned. If the note changed
    /// since, nothing is written and the call fails with `conflict`.
    pub expected_revision: Option<String>,
    /// `private` (the owner only: a verified human, or an agent whose
    /// credential names its id) or `org` (every member of the organization).
    /// On create, omitted takes the organization's default, or the
    /// visibility of the note it supersedes; on update, omitted keeps it.
    /// Only the owner widens a note. `team` is not available yet.
    pub visibility: Option<String>,
    /// On create only: the episode key (`session:<id>` or `run:<id>`) that
    /// makes this note a `memory_distill` episode. Set only by
    /// [`crate::distill`]; immutable and never accepted from `memory_save`.
    pub episode_key: Option<String>,
}

/// Validated arguments.
struct Prepared {
    content: String,
    title: Option<String>,
    tags: Option<Vec<String>>,
    id: Option<String>,
    author: Option<String>,
    append: bool,
    overwrite: bool,
    check_only: bool,
    salience: Option<f64>,
    confidence: Option<f64>,
    expires_at: Option<String>,
    clear_expires_at: bool,
    idempotency_key: Option<String>,
    epistemic: Option<String>,
    evidence: Vec<String>,
    valid_from: Option<String>,
    supersedes: Option<String>,
    contradicts: Option<Vec<String>>,
    evidence_replace: bool,
    expected_revision: Option<String>,
    visibility: Option<Visibility>,
    episode_key: Option<String>,
    redacted: usize,
}

fn unit_interval(v: Option<f64>, field: &str) -> UaResult<Option<f64>> {
    match v {
        Some(x) if !x.is_finite() || !(0.0..=1.0).contains(&x) => {
            Err(UaError::invalid(format!("{field} must be between 0 and 1; got {x}")))
        }
        other => Ok(other),
    }
}

impl Prepared {
    fn new(caller: &Caller, a: SaveRequest) -> UaResult<Self> {
        if a.content.trim().is_empty() {
            return Err(UaError::invalid("content must not be empty"));
        }
        let author = write_author(caller, a.author)?;
        let visibility = a.visibility.as_deref().map(Visibility::parse).transpose()?;
        let epistemic = match a.epistemic.as_deref().map(|s| s.trim().to_lowercase()) {
            None => None,
            Some(e) if e == "fact" || e == "inferred" => Some(e),
            Some(other) => {
                return Err(UaError::invalid(format!(
                    "epistemic must be one of fact, inferred; got {other:?}"
                )));
            }
        };
        let evidence = note::normalize_evidence(a.evidence)?;
        let contradicts = match a.contradicts {
            None => None,
            Some(list) => Some(note::normalize_ids(Some(list), "contradicts")?),
        };
        let valid_from =
            a.valid_from.as_deref().map(|v| note::parse_instant(v, "valid_from", true)).transpose()?;
        let supersedes = match a.supersedes {
            None => None,
            Some(s) if s.trim().is_empty() => {
                return Err(UaError::invalid("supersedes must be a memory note id"));
            }
            Some(s) => Some(s.trim().to_string()),
        };
        if supersedes.is_some() && a.id.is_some() {
            return Err(UaError::invalid(
                "supersedes is only supported when creating the replacement note (omit id)",
            ));
        }
        if a.append && a.overwrite {
            return Err(UaError::invalid("pass at most one of append or overwrite"));
        }
        if a.append && a.id.is_none() {
            return Err(UaError::invalid("append=True requires an existing note id to append to"));
        }
        if a.check_only && a.id.is_some() {
            return Err(UaError::invalid(
                "check_only=True is only supported when creating a new note (omitting id)",
            ));
        }
        if let Some(rev) = &a.expected_revision {
            if a.id.is_none() {
                return Err(UaError::invalid(
                    "expected_revision applies to an update; pass the note id with it",
                ));
            }
            let ok = rev.strip_prefix("sha256:").is_some_and(|h| {
                h.len() == 64 && h.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
            });
            if !ok {
                return Err(UaError::invalid(
                    "expected_revision must be the `revision` memory_get returned ('sha256:' + 64 lowercase hex)",
                ));
            }
        }
        if a.expires_at.is_some() && a.clear_expires_at {
            return Err(UaError::invalid("pass either expires_at or clear_expires_at=True, not both"));
        }
        let episode_key = match a.episode_key {
            None => None,
            Some(k) => {
                if a.id.is_some() {
                    return Err(UaError::invalid("episode_key is only set on creation"));
                }
                let key = k.trim().to_string();
                let valid = key
                    .split_once(':')
                    .is_some_and(|(kind, id)| matches!(kind, "session" | "run") && !id.trim().is_empty());
                if !valid {
                    return Err(UaError::invalid("episode_key must be session:<id> or run:<id>"));
                }
                Some(key)
            }
        };
        let expires_at =
            a.expires_at.as_deref().map(|v| note::parse_instant(v, "expires_at", true)).transpose()?;
        let tags = a.tags.map(|t| {
            let mut t: Vec<String> =
                t.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
            t.sort();
            t.dedup();
            t
        });
        let salience = unit_interval(a.salience, "salience")?;
        let confidence = unit_interval(a.confidence, "confidence")?;
        // A requested broadcast tag or high salience is gated before anything
        // is read; tags kept from the stored note are checked again later.
        if tags.is_some() || salience.is_some() {
            assert_privileged(caller, tags.as_deref().unwrap_or(&[]), salience)?;
        }
        // Non-human callers may never create a note carrying reserved `meta:*`
        // system markers (such as `meta:deleted`, `meta:deleted-by-human`, or
        // `meta:superseded-by-human`). On updates, adding any new `meta:*` tag
        // not already on the stored note is refused in `update()`.
        if a.id.is_none()
            && !ua_org::authz::human(caller)
            && let Some(bad) = tags.as_deref().unwrap_or(&[]).iter().find(|t| t.starts_with("meta:"))
        {
            return Err(UaError::denied(
                "human_only",
                format!("reserved system tag {bad:?} cannot be set by a non-human caller"),
            ));
        }
        let mut redacted = 0usize;
        let (content, n) = ua_core::redact::redact_secrets(&a.content);
        redacted += n;
        let (title, n) = ua_core::redact::redact_opt(a.title);
        redacted += n;
        let tags = tags.map(|list| {
            let mut cleaned: Vec<String> = list
                .into_iter()
                .map(|t| {
                    let (clean, n) = ua_core::redact::redact_secrets(&t);
                    redacted += n;
                    clean
                })
                .collect();
            cleaned.sort();
            cleaned.dedup();
            cleaned
        });
        let evidence: Vec<String> = evidence
            .into_iter()
            .map(|ev| {
                let (clean, n) = ua_core::redact::redact_secrets(&ev);
                redacted += n;
                clean
            })
            .collect();
        Ok(Self {
            content,
            title,
            tags,
            id: a.id.map(|s| s.trim().to_string()),
            author,
            append: a.append,
            overwrite: a.overwrite,
            check_only: a.check_only,
            salience,
            confidence,
            expires_at,
            clear_expires_at: a.clear_expires_at,
            idempotency_key: a.idempotency_key.filter(|k| !k.trim().is_empty()),
            epistemic,
            evidence,
            valid_from,
            supersedes,
            contradicts,
            evidence_replace: a.evidence_replace,
            expected_revision: a.expected_revision,
            visibility,
            episode_key,
            redacted,
        })
    }
}

/// A memory event's free-text field: recorded (under the default-ledger
/// rule of [`ledger_text`]) only for an `org` note. A `private` note's
/// event carries ids only, never its title, tags, author or revision (a
/// plain hash lets an auditor confirm guessed content).
fn scoped_text(org: &str, visibility: &str, v: Value) -> Value {
    if visibility == Visibility::Org.as_str() { ledger_text(org, v) } else { Value::Null }
}

struct Outcome {
    result: Value,
    /// Note to (re-)embed after commit: id, title, content.
    embed_after: Option<(String, Option<String>, String)>,
    previous_mentions: Vec<(String, String)>,
}

/// A save and what it replaced.
#[derive(Debug)]
pub struct Saved {
    /// The receipt [`save`] returns.
    pub result: Value,
    /// Mention keys (`(kind, value)`) that the updated or superseded note
    /// held before this save, read in the save's own transaction. The caller
    /// uses them to prune the knowledge graph's projection of keys no note
    /// backs any more. They can name a private note's mentions, so they are
    /// never part of the receipt.
    pub previous_mentions: Vec<(String, String)>,
}

/// Create a note (no `id`) or update one, as `caller`, in the caller's
/// organization. Returns `{id, created, revision}` (and `similar` on create),
/// or `{similar}` for `check_only`. Only the caller's organization's notes
/// are read, updated, superseded, contradicted or reported as similar.
///
/// With an available embedder, a new note is embedded before the write so
/// its single vector and (for long notes) chunk vectors commit with it; an
/// updated note is re-embedded after the commit, and its vectors are stored
/// only if the note still holds that text. If a re-embed fails, stale rows
/// are left untouched and are never scored until backfilled.
pub async fn save(db: &Db, cfg: &Config, caller: &Caller, req: SaveRequest) -> UaResult<Value> {
    Ok(save_tracked(db, cfg, caller, req).await?.result)
}

/// [`save`], also reporting the mention keys the save replaced.
pub async fn save_tracked(db: &Db, cfg: &Config, caller: &Caller, req: SaveRequest) -> UaResult<Saved> {
    let p = Prepared::new(caller, req)?;
    let embedder = embedder_for_org(db, cfg, &caller.org_id).await;
    let identity = embedder.identity();

    // Create: embed first, so the single vector and chunks commit with the
    // note and the similar-note check can run. Failure only drops the semantic part.
    let mut create_vecs: Option<(Vec<f32>, Vec<Vec<f32>>)> = None;
    let mut similar: Vec<Value> = Vec::new();
    if p.id.is_none() && embedder.available() {
        let e = embedder.clone();
        if p.check_only {
            let text = embed_text(p.title.as_deref(), &p.content);
            match blocking(move || Ok(embed::embed_one(&*e, text))).await? {
                Ok(v) => create_vecs = Some((v, Vec::new())),
                Err(err) => {
                    tracing::debug!(category = err.category, error = %err.message, "memory_save: no embedding")
                }
            }
        } else {
            let (title, content) = (p.title.clone(), p.content.clone());
            match blocking(move || Ok(embed::embed_note(&*e, title.as_deref(), &content))).await? {
                Ok(vecs) => create_vecs = Some(vecs),
                Err(err) => {
                    tracing::debug!(category = err.category, error = %err.message, "memory_save: no embedding")
                }
            }
        }
        if let Some((v, _)) = create_vecs.as_ref() {
            let (v, m, content, who) = (v.clone(), identity.clone(), p.content.clone(), caller.clone());
            let now = cfg.clock.now();
            similar = db
                .read_async(move |c| {
                    let scope = ReadScope::for_caller(c, &who)?;
                    similar_notes(c, &scope, &m, &v, &content, &now)
                })
                .await?;
        }
    }
    if p.check_only {
        let mut out = json!({ "similar": similar });
        if p.redacted > 0 {
            out["redacted"] = json!(p.redacted);
        }
        return Ok(Saved { result: out, previous_mentions: Vec::new() });
    }

    let org = caller.org_id.clone();
    let caller = caller.clone();
    let m = identity.clone();
    let cfg_write = cfg.clone();
    let outcome = db
        .write_async(move |tx| {
            write(tx, &cfg_write, &caller, p, create_vecs.map(|(v, chunks)| (m, v, chunks)), similar)
        })
        .await?;
    let saved = Saved { result: outcome.result, previous_mentions: outcome.previous_mentions };

    // Update: embed the committed text (single vector plus chunks for long
    // notes), and store the vectors only if the note still holds that text.
    if let Some((id, title, content)) = outcome.embed_after
        && embedder.available()
    {
        let text = embed_text(title.as_deref(), &content);
        let sha = text_sha(&text);
        let e = embedder.clone();
        match blocking(move || Ok(embed::embed_note(&*e, title.as_deref(), &content))).await? {
            Ok((v, chunks)) => {
                let clock = cfg.clock;
                let res = db
                    .write_async(move |tx| {
                        // The writer's own re-read of the row it just committed.
                        if let Some(n) = note::fetch_unscoped(tx, &org, &id)?
                            && text_sha(&embed_text(n.title.as_deref(), &n.content)) == sha
                        {
                            embed::store_vector(tx, &org, &id, &identity, &v, &sha, &clock.now())?;
                            embed::store_chunks(tx, &org, &id, &identity, &chunks, &sha)?;
                        }
                        Ok(())
                    })
                    .await;
                if let Err(e) = res {
                    tracing::warn!(error = %e, "memory_save: could not store embedding");
                }
            }
            Err(err) => {
                tracing::debug!(category = err.category, error = %err.message, "memory_save: no embedding")
            }
        }
    }
    Ok(saved)
}

/// The live notes `scope` can see that are at least
/// [`rank::DEDUP_THRESHOLD`] similar to a new note's vector: a note the
/// caller cannot see is never compared or returned.
fn similar_notes(
    conn: &rusqlite::Connection,
    scope: &ReadScope,
    model: &str,
    v: &[f32],
    content: &str,
    now: &str,
) -> UaResult<Vec<Value>> {
    let elig = Eligibility {
        scope: scope.clone(),
        include_expired: true,
        now: now.to_string(),
        ..Default::default()
    };
    let hits = BruteForceIndex.nearest(conn, model, v, &elig.filter(), rank::DEDUP_THRESHOLD, 10)?;
    let mut out = Vec::new();
    for (id, sim) in hits {
        if let Some(n) = note::fetch(conn, scope, &id)? {
            out.push(json!({
                "id": id,
                "title": n.title,
                "similarity": sim,
                "conflict": rank::detect_conflict(content, &n.content),
            }));
        }
    }
    Ok(out)
}

/// The stored key of a save's `idempotency_key`: scoped to `memory_save` and
/// to the caller, so a memory key never shares a row with another tool's key
/// (a `message_send` client id, say) or another caller's. `%` and `/` in the
/// label are escaped, so the caller part always ends at the first `/` after
/// the prefix and two callers' keys never meet.
///
/// `idempotency_keys` is keyed by `(org_id, key)` and a receipt is read only
/// in the caller's organization. Another organization's key text also keeps
/// its organization prefix (`org:<org>/…`) as defence in depth, byte for byte
/// the form it had before the rebuild, escaped the same way as the label:
/// the organization part ends at the first `/`, so no organization id, label
/// and key can spell another organization's key. The same label and key in
/// two organizations are two rows, and neither replays the other's receipt. The default organization keeps the
/// `memory_save/<label>/<key>` form byte for byte, so pre-upgrade scoped
/// receipts still replay.
fn scoped_key(caller: &Caller, key: &str) -> String {
    let label = key_part(&caller.label);
    if caller.org_id == ua_core::DEFAULT_ORG {
        format!("{SAVE_TOOL}/{label}/{key}")
    } else {
        format!("org:{}/{SAVE_TOOL}/{label}/{key}", key_part(&caller.org_id))
    }
}

/// One `/`-delimited part of a stored key: `%` and `/` escaped.
fn key_part(s: &str) -> String {
    s.replace('%', "%25").replace('/', "%2F")
}

const SAVE_TOOL: &str = "memory_save";

/// The saved receipt of an earlier save under `key`: this caller's scoped key,
/// else a pre-upgrade raw key that `memory_save` itself wrote. Only
/// `memory_save` rows are read, so another tool's use of the same text is
/// invisible and the key answers like a fresh one.
///
/// A raw key was hub-wide, so its receipt replays only for the caller that
/// wrote or last updated the note it names; for anyone else the key is fresh
/// and the save goes ahead under that caller's scoped key, rather than being
/// silently answered with another caller's receipt.
fn saved_receipt(
    tx: &WriteTx<'_>,
    caller: &Caller,
    scope: &ReadScope,
    key: &str,
) -> UaResult<Option<String>> {
    let read = |k: &str| -> UaResult<Option<String>> {
        Ok(tx
            .query_row(
                "SELECT result_json FROM idempotency_keys WHERE org_id = ?1 AND key = ?2 AND tool = ?3",
                params![caller.org_id, k, SAVE_TOOL],
                |r| r.get(0),
            )
            .optional()?)
    };
    if let Some(raw) = read(&scoped_key(caller, key))? {
        return Ok(Some(raw));
    }
    // Every pre-upgrade key was the default organization's.
    if caller.org_id != ua_core::DEFAULT_ORG {
        return Ok(None);
    }
    let Some(raw) = read(key)? else { return Ok(None) };
    let id = serde_json::from_str::<Value>(&raw)
        .ok()
        .and_then(|v| v.get("id").and_then(Value::as_str).map(str::to_string));
    let Some(id) = id else { return Ok(None) };
    let mine = match note::fetch(tx, scope, &id)? {
        Some(n) => {
            if matches!(n.owner_type.as_deref(), Some("human" | "agent")) && n.owner_id.is_some() {
                scope::caller_owns_note(tx, caller, &n, verified(caller))?
            } else {
                let kind_ok = match n.owner_type.as_deref() {
                    Some("human") => ua_org::authz::person(caller),
                    _ => !ua_org::authz::person(caller),
                };
                let me = Some(caller.label.as_str());
                kind_ok && (n.author.as_deref() == me || n.updated_by.as_deref() == me)
            }
        }
        None => false,
    };
    Ok(mine.then_some(raw))
}

fn idempotent_replay(
    tx: &WriteTx<'_>,
    cfg: &Config,
    caller: &Caller,
    scope: &ReadScope,
    p: &Prepared,
) -> UaResult<Option<Value>> {
    let Some(key) = &p.idempotency_key else { return Ok(None) };
    let Some(raw) = saved_receipt(tx, caller, scope, key)? else { return Ok(None) };
    let mut cached: Value = serde_json::from_str(&raw).map_err(|e| UaError::internal(e.to_string()))?;
    // A receipt names a note the caller can see, or it is not returned:
    // notes are never hard-deleted, so a receipt whose note this caller
    // cannot see names another organization's note or one narrowed away
    // from the caller, and returning it would hand over that note's id and
    // revision. The refusal names neither.
    if let Some(id) = cached.get("id").and_then(Value::as_str)
        && note::fetch(tx, scope, id)?.is_none()
    {
        return Err(UaError::conflict_code(
            "idempotency_key_conflict",
            "this idempotency_key is already recorded for a save this caller cannot replay; \
             nothing was written. Retry with a new idempotency_key",
        ));
    }
    // The receipt is returned only if this caller could make the save now.
    let check_id = p.id.clone().or_else(|| cached.get("id").and_then(Value::as_str).map(str::to_string));
    let mut replay_tags = p.tags.clone().unwrap_or_default();
    if let Some(id) = check_id
        && let Some(n) = note::fetch(tx, scope, &id)?
    {
        if n.is_deleted() {
            return Err(UaError::invalid(format!(
                "memory note {id:?} is deleted. memory_get can still read the tombstone; \
                 a save cannot clear meta:deleted or restore the note."
            )));
        }
        if n.is_canonical() {
            super::tier::require_canonical_authority(tx, cfg, caller, &caller.org_id)?;
        }
        if p.tags.is_none() {
            replay_tags = n.tags;
        }
    }
    assert_privileged(caller, &replay_tags, p.salience)?;
    // Filter cached `similar` entries against the caller's current read scope
    // so a replay never hands back the id or title of a note since narrowed
    // away from this caller.
    if let Some(entries) = cached.get_mut("similar").and_then(Value::as_array_mut) {
        let mut visible = Vec::with_capacity(entries.len());
        for entry in entries.drain(..) {
            let keep = match entry.get("id").and_then(Value::as_str) {
                Some(id) => note::fetch(tx, scope, id)?.is_some(),
                None => false,
            };
            if keep {
                visible.push(entry);
            }
        }
        *entries = visible;
    }
    Ok(Some(cached))
}

fn record_idempotency(
    tx: &WriteTx<'_>,
    caller: &Caller,
    p: &Prepared,
    result: &Value,
    ts: &str,
) -> UaResult<()> {
    if let Some(key) = &p.idempotency_key {
        tx.execute(
            "INSERT INTO idempotency_keys (org_id, key, tool, result_json, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![caller.org_id, scoped_key(caller, key), SAVE_TOOL, result.to_string(), ts],
        )?;
    }
    Ok(())
}

type CreateVectors = (String, Vec<f32>, Vec<Vec<f32>>);

fn write(
    tx: &mut WriteTx<'_>,
    cfg: &Config,
    caller: &Caller,
    p: Prepared,
    vectors: Option<CreateVectors>,
    similar: Vec<Value>,
) -> UaResult<Outcome> {
    note::require_org(tx, &caller.org_id)?;
    // Every note this save reads (its target, a linked note, a receipt's
    // note) is read through the caller's scope: a hidden note is not_found.
    let scope = ReadScope::for_caller(tx, caller)?;
    if let Some(cached) = idempotent_replay(tx, cfg, caller, &scope, &p)? {
        return Ok(Outcome { result: cached, embed_after: None, previous_mentions: Vec::new() });
    }
    // Read inside the write transaction, so timestamps (and version
    // history) follow commit order under contention.
    let ts = cfg.clock.now();
    match p.id.clone() {
        Some(id) => update(tx, cfg, caller, &scope, p, &id, &ts),
        None => create(tx, cfg, caller, &scope, p, vectors, similar, &ts),
    }
}

fn update(
    tx: &mut WriteTx<'_>,
    cfg: &Config,
    caller: &Caller,
    scope: &ReadScope,
    p: Prepared,
    id: &str,
    ts: &str,
) -> UaResult<Outcome> {
    let org = caller.org_id.as_str();
    let old = note::fetch(tx, scope, id)?.ok_or_else(|| {
        UaError::not_found(format!("no memory note with id {id:?}; omit id to create a new note"))
    })?;
    if let Some(expected) = &p.expected_revision {
        // Checked before the deleted refusal: a copy read before a delete is
        // a conflict with the current revision.
        let current = old.revision();
        if &current != expected {
            return Err(UaError::conflict(format!(
                "memory note {id:?} changed since your read: expected revision {expected}, current revision \
                 {current}. Nothing was written: memory_get it, merge your change into the current content, \
                 and save again with the new revision"
            )));
        }
    }
    if old.is_deleted() {
        return Err(UaError::invalid(format!(
            "memory note {id:?} is deleted. memory_get can still read the tombstone; \
             a save cannot clear meta:deleted or restore the note."
        )));
    }
    if old.is_canonical() {
        super::tier::require_canonical_authority(tx, cfg, caller, org)?;
    }
    let author = p.author.as_deref();
    let verified_actor = verified(caller);
    let human = ua_org::authz::human(caller);
    let canonical_human = old.is_canonical();
    if !human && old.tags.iter().any(|t| t == SUPERSEDED_BY_HUMAN_TAG) {
        return Err(UaError::denied(
            "human_only",
            format!(
                "memory note {id:?} was superseded by a verified human; only a verified human \
                 identity can edit or restore it."
            ),
        ));
    }
    let owner = old.author.as_deref();
    let has_owner = owner.is_some()
        || (matches!(old.owner_type.as_deref(), Some("human" | "agent")) && old.owner_id.is_some());
    let is_owner = verified_actor.is_some() && scope::caller_owns_note(tx, caller, &old, verified_actor)?;
    let peer = has_owner && !is_owner;
    // Clobber guard: only the verified note owner or a verified human operator
    // with `overwrite=true` may replace an existing note in place.
    if !p.append && peer && !(p.overwrite && (human || canonical_human)) {
        return Err(UaError::denied(
            "not_owner",
            format!(
                "memory note {id:?} is owned by {:?}; you are {}. Pass append=True to add an attributed block \
                 without destroying it. Replacing another agent's note is refused; only the note owner or a \
                 verified human with overwrite=True may replace it.",
                owner.unwrap_or_default(),
                verified_actor.unwrap_or("anonymous")
            ),
        ));
    }

    let final_title = p.title.clone().or_else(|| old.title.clone());
    let final_content = if p.append {
        format!("{}\n\n---\n*[{} · {ts}]*\n\n{}", old.content, author.unwrap_or("unknown"), p.content)
    } else if peer {
        // A cross-author replace keeps the peer's work as a tombstone.
        format!(
            "{}{}",
            p.content,
            note::tombstone_block(owner, old.title.as_deref(), &old.content, author, ts)
        )
    } else {
        p.content.clone()
    };
    let mut final_tags = p.tags.clone().unwrap_or_else(|| old.tags.clone());
    if !human {
        // Non-human callers may neither add new `meta:*` system markers (e.g.
        // forging `meta:superseded-by-human` or `meta:deleted` on a peer's
        // note via `append=true`) nor strip existing `meta:*` markers on update.
        if let Some(req_tags) = &p.tags
            && let Some(bad) = req_tags.iter().find(|t| t.starts_with("meta:") && !old.tags.contains(t))
        {
            return Err(UaError::denied(
                "human_only",
                format!("reserved system tag {bad:?} cannot be added by a non-human caller"),
            ));
        }
        for t in &old.tags {
            if t.starts_with("meta:") && !final_tags.contains(t) {
                final_tags.push(t.clone());
            }
        }
        final_tags.sort();
        final_tags.dedup();
    }
    // A broadcast or high-salience note stays human-only even when `tags` or
    // `salience` is omitted or cleared on update.
    assert_privileged(caller, &old.tags, Some(old.salience))?;
    assert_privileged(caller, &final_tags, p.salience)?;

    // Epistemic metadata and new `task:` evidence refs stay with the owner
    // unless a verified human overwrites; other evidence refs may be added by
    // anyone.
    if peer
        && !(p.overwrite && (human || canonical_human))
        && (p.epistemic.is_some() || p.valid_from.is_some() || p.contradicts.is_some() || p.evidence_replace)
    {
        return Err(UaError::denied(
            "not_owner",
            format!(
                "memory note {id:?} is owned by {:?}; its epistemic, valid_from and contradicts fields and its \
                 existing evidence stay with its owner. You may add non-task evidence refs or append an \
                 attributed block.",
                owner.unwrap_or_default()
            ),
        ));
    }
    let adding_task_ref = p.evidence.iter().any(|r| is_task_evidence_ref(r) && !old.evidence.contains(r));
    if peer && !(p.overwrite && (human || canonical_human)) && adding_task_ref {
        return Err(UaError::denied(
            "not_owner",
            format!(
                "memory note {id:?} is owned by {:?}; task: evidence refs stay with its owner \
                 (or a verified human with overwrite=True). You may add non-task evidence refs \
                 or append an attributed block.",
                owner.unwrap_or_default()
            ),
        ));
    }
    let final_epistemic = p.epistemic.clone().or_else(|| old.epistemic.clone());
    let mut final_evidence = if p.evidence_replace { Vec::new() } else { old.evidence.clone() };
    for r in &p.evidence {
        if !final_evidence.contains(r) {
            final_evidence.push(r.clone());
        }
    }
    if final_evidence.len() > note::MAX_EVIDENCE_REFS {
        return Err(UaError::invalid(format!(
            "evidence accepts at most {} refs per note; pass evidence_replace=True with the refs to keep",
            note::MAX_EVIDENCE_REFS
        )));
    }
    if final_epistemic.as_deref() == Some("inferred") && final_evidence.is_empty() {
        return Err(UaError::invalid("an inferred note must carry evidence refs"));
    }
    if let Some(list) = &p.contradicts {
        for linked in list {
            if linked == id {
                return Err(UaError::invalid("a note cannot contradict itself"));
            }
            linked_note(tx, scope, linked, "contradicts")?;
        }
    }
    let final_contradicts = p.contradicts.clone().unwrap_or_else(|| old.contradicts.clone());
    // Labelling a legacy note: it has been valid since it was created.
    let mut final_valid_from = p.valid_from.clone().or_else(|| old.valid_from.clone());
    if final_valid_from.is_none() && (final_epistemic.is_some() || !final_evidence.is_empty()) {
        final_valid_from = Some(old.created_at.clone());
    }
    let final_salience = p.salience.unwrap_or(old.salience);
    let final_confidence = p.confidence.or(old.confidence);
    let final_expires =
        if p.clear_expires_at { None } else { p.expires_at.clone().or_else(|| old.expires_at.clone()) };
    let old_vis = Visibility::from_stored(&old.visibility);
    let final_vis = match p.visibility {
        Some(v) if v != old_vis => {
            change_visibility(tx, caller, &old, author, old_vis, v)?;
            v
        }
        _ => old_vis,
    };

    let since = note::last_version(tx, org, id)?;
    tx.execute(
        "UPDATE memory SET content = ?1, title = ?2, tags = ?3, updated_at = ?4, updated_by = ?5, salience = ?6, \
         confidence = ?7, expires_at = ?8, epistemic = ?9, evidence = ?10, valid_from = ?11, contradicts = ?12, \
         visibility = ?15 WHERE id = ?13 AND org_id = ?14",
        params![
            final_content,
            final_title,
            json_text(&final_tags),
            ts,
            author,
            final_salience,
            final_confidence,
            final_expires,
            final_epistemic,
            json_opt(&final_evidence),
            final_valid_from,
            json_opt(&final_contradicts),
            id,
            org,
            final_vis.as_str()
        ],
    )?;
    note::stamp_versions(tx, org, id, since, ts)?;
    let narrowed = final_vis.reach() < old_vis.reach();
    let previous_mentions = memory_entities::keys_for_note(tx, org, id)?;
    entities::replace_for_note(
        tx,
        org,
        id,
        final_title.as_deref(),
        &final_content,
        &final_tags,
        narrowed.then_some(ts),
    )?;
    let saved = note::require_unscoped(tx, org, id)?;
    let revision = saved.revision();
    let vis = saved.visibility.as_str();
    emit(
        tx,
        org,
        "agent.memory.saved",
        json!({
            "id": id,
            "created": false,
            "mode": if p.append { "append" } else { "replace" },
            "visibility": vis,
            "author": if vis == Visibility::Org.as_str() { ledger_label(org, author) } else { Value::Null },
            "title": scoped_text(org, vis, json!(saved.title)),
            "tags": scoped_text(org, vis, json!(saved.tags)),
            "revision": scoped_text(org, vis, json!(revision)),
        }),
        &caller.label,
    )?;
    let mut result = json!({ "id": id, "created": false, "revision": revision });
    if p.redacted > 0 {
        result["redacted"] = json!(p.redacted);
    }
    record_idempotency(tx, caller, &p, &result, ts)?;
    let changed =
        (old.title.as_deref(), old.content.as_str()) != (saved.title.as_deref(), saved.content.as_str());
    let embed_after = changed.then(|| (id.to_string(), saved.title.clone(), saved.content.clone()));
    Ok(Outcome { result, embed_after, previous_mentions })
}

/// Change a note's visibility from `from` to `to`, or refuse. Widening is
/// the owner's alone; narrowing is the owner's or a verified human's, and
/// needs an owner a `private` read can match. A note that supersedes
/// another cannot be narrowed below it, so superseding never hides a note
/// from someone who could read it.
fn change_visibility(
    tx: &WriteTx<'_>,
    caller: &Caller,
    old: &Note,
    author: Option<&str>,
    from: Visibility,
    to: Visibility,
) -> UaResult<()> {
    let id = old.id.as_str();
    let me = scope::write_owner(tx, caller, &old.org_id, author)?;
    let is_owner = me.is(old.owner_type.as_deref(), old.owner_id.as_deref());
    if to.reach() > from.reach() {
        if !is_owner {
            return Err(UaError::denied(
                "not_owner",
                format!("only the owner of memory note {id:?} can widen its visibility to {:?}", to.as_str()),
            ));
        }
        return Ok(());
    }
    if !is_owner && !ua_org::authz::human(caller) {
        return Err(UaError::denied(
            "not_owner",
            format!("only the owner of memory note {id:?} or a verified human can narrow its visibility"),
        ));
    }
    if to == Visibility::Private
        && !(matches!(old.owner_type.as_deref(), Some("human" | "agent")) && old.owner_id.is_some())
    {
        return Err(UaError::invalid(format!(
            "memory note {id:?} has no owner a private read can match (owner_type {:?}); it stays org-visible",
            old.owner_type
        )));
    }
    let wider: Option<String> = tx
        .query_row(
            "SELECT id FROM memory WHERE org_id = ?1 AND superseded_by = ?2 AND visibility = 'org' LIMIT 1",
            params![old.org_id, id],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(sup) = wider
        && to.reach() < Visibility::Org.reach()
    {
        return Err(UaError::invalid(format!(
            "memory note {id:?} supersedes {sup:?}, which is org-visible; a replacement cannot be narrowed \
             below the note it supersedes"
        )));
    }
    Ok(())
}

/// When a superseded note stopped being valid: the replacement's
/// `valid_from` when it is after the old note's start, else now. A note
/// superseded within the second it started ends one second later; one whose
/// validity has not begun cannot be superseded now.
fn supersede_valid_to(old: &Note, replacement_from: Option<&str>, ts: &str) -> UaResult<String> {
    let start = old.valid_from.clone().unwrap_or_else(|| old.created_at.clone());
    if let Some(r) = replacement_from
        && r > start.as_str()
    {
        return Ok(r.to_string());
    }
    if ts > start.as_str() {
        return Ok(ts.to_string());
    }
    if ts == start {
        return note::plus_secs(&start, 1).ok_or_else(|| UaError::internal("bad stored timestamp"));
    }
    Err(UaError::invalid(format!(
        "memory note {:?} only becomes valid at {start}; superseding it now would leave it no valid instant. \
         Give the replacement a valid_from after {start}, or correct the note's valid_from first.",
        old.id
    )))
}

fn new_note_id(tx: &WriteTx<'_>) -> UaResult<String> {
    for _ in 0..8 {
        let id: String = uuid::Uuid::new_v4().simple().to_string().chars().take(12).collect();
        let taken: bool =
            tx.query_row("SELECT EXISTS (SELECT 1 FROM memory WHERE id = ?1)", [&id], |r| r.get(0))?;
        if !taken {
            return Ok(id);
        }
    }
    Err(UaError::internal("could not allocate a memory note id"))
}

#[allow(clippy::too_many_arguments)]
fn create(
    tx: &mut WriteTx<'_>,
    cfg: &Config,
    caller: &Caller,
    scope: &ReadScope,
    p: Prepared,
    vectors: Option<CreateVectors>,
    similar: Vec<Value>,
    ts: &str,
) -> UaResult<Outcome> {
    let org = caller.org_id.as_str();
    let author = p.author.as_deref();
    let verified_actor = verified(caller);
    let human = ua_org::authz::human(caller);
    if p.epistemic.as_deref() == Some("inferred") && p.evidence.is_empty() {
        return Err(UaError::invalid("an inferred note must carry evidence refs"));
    }
    let contradicts = p.contradicts.clone().unwrap_or_default();
    for linked in &contradicts {
        linked_note(tx, scope, linked, "contradicts")?;
    }
    let target = match &p.supersedes {
        None => None,
        Some(sid) => {
            let target = linked_note(tx, scope, sid, "supersedes")?;
            if let Some(by) = &target.superseded_by {
                return Err(UaError::invalid(format!(
                    "memory note {sid:?} is already superseded by {by:?}; supersede that note instead"
                )));
            }
            if target.is_canonical() {
                super::tier::require_canonical_authority(tx, cfg, caller, org)?;
            }
            let target_canonical_human = target.is_canonical();
            let target_owner = target.author.as_deref();
            let target_has_owner = target_owner.is_some()
                || (matches!(target.owner_type.as_deref(), Some("human" | "agent"))
                    && target.owner_id.is_some());
            let target_is_owner =
                verified_actor.is_some() && scope::caller_owns_note(tx, caller, &target, verified_actor)?;
            if target_has_owner && !target_is_owner && !(p.overwrite && (human || target_canonical_human)) {
                return Err(UaError::denied(
                    "not_owner",
                    format!(
                        "memory note {sid:?} is owned by {:?}; you are {}. Superseding another agent's note is \
                         refused; only the note owner or a verified human with overwrite=True may supersede it, \
                         or save yours with contradicts=[...] so its owner can resolve it.",
                        target_owner.unwrap_or_default(),
                        verified_actor.unwrap_or("anonymous")
                    ),
                ));
            }
            assert_privileged(caller, &target.tags, Some(target.salience))?;
            if contradicts.contains(sid) {
                return Err(UaError::invalid("pass a note in supersedes or contradicts, not both"));
            }
            Some(target)
        }
    };

    // Scope: an explicit tier, else the superseded note's (a replacement
    // reaches exactly as far), else the organization's default.
    let vis = match (p.visibility, &target) {
        (Some(v), _) => v,
        (None, Some(t)) => Visibility::from_stored(&t.visibility),
        (None, None) => scope::default_visibility(tx, org)?,
    };
    if let Some(t) = &target
        && vis.reach() < Visibility::from_stored(&t.visibility).reach()
    {
        return Err(UaError::invalid(format!(
            "memory note {:?} is {}-visible; its replacement must be at least as visible (got {:?}), \
             so superseding never hides a note",
            t.id,
            t.visibility,
            vis.as_str()
        )));
    }
    let owner = scope::write_owner(tx, caller, org, author)?;
    scope::check_private_owner(caller, &owner, vis)?;

    let id = new_note_id(tx)?;
    let tags = p.tags.clone().unwrap_or_default();
    // A labelled note is valid from its creation unless told otherwise.
    let valid_from = p
        .valid_from
        .clone()
        .or_else(|| (p.epistemic.is_some() || !p.evidence.is_empty()).then(|| ts.to_string()));
    let host = note::source_host(tx, caller);
    // The author's verified agent id (slice I7a, condition D1): only when the
    // note is written as the caller itself by a credential bound to an agent
    // id; a claimed author (an anonymous caller naming one) is never given
    // an id. It is written in this transaction, after the row, and only when
    // there is one, so a memory store without the identity parts (the
    // domain tests, the bench) never names the column.
    let author_id = author.and_then(|a| caller.actor_agent_id(a));
    tx.execute(
        "INSERT INTO memory (org_id, id, title, content, tags, author, updated_by, created_at, updated_at, \
         salience, confidence, source_host, expires_at, epistemic, evidence, valid_from, contradicts, \
         visibility, owner_type, owner_id, owner_verified) \
         VALUES (?15, ?1, ?2, ?3, ?4, ?5, ?5, ?6, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?16, ?17, ?18, ?19)",
        params![
            id,
            p.title,
            p.content,
            json_text(&tags),
            author,
            ts,
            p.salience.unwrap_or(0.5),
            p.confidence,
            host,
            p.expires_at,
            p.epistemic,
            json_opt(&p.evidence),
            valid_from,
            json_opt(&contradicts),
            org,
            vis.as_str(),
            owner.kind,
            owner.id,
            owner.verified
        ],
    )?;
    if let Some(author_id) = author_id {
        ua_store::principal_ids::set_memory_author_id(tx, org, &id, author_id)?;
    }
    if let Some(episode_key) = &p.episode_key {
        ua_store::memory_episodes::set_episode_key(tx, org, &id, episode_key)?;
    }
    entities::replace_for_note(tx, org, &id, p.title.as_deref(), &p.content, &tags, None)?;

    let mut previous_mentions = Vec::new();
    if let Some(target) = &target {
        // Invalidate, never delete: the old note keeps its content and
        // memory_restore reverses the pointer. When a verified human supersedes
        // a note, mark it with `SUPERSEDED_BY_HUMAN_TAG` so only a verified
        // human can un-supersede it.
        let valid_to = supersede_valid_to(target, valid_from.as_deref(), ts)?;
        let mut target_tags = target.tags.clone();
        if human || target.is_canonical() {
            target_tags.push(SUPERSEDED_BY_HUMAN_TAG.into());
            target_tags.sort();
            target_tags.dedup();
        }
        let since = note::last_version(tx, org, &target.id)?;
        let n = tx.execute(
            "UPDATE memory SET superseded_by = ?1, valid_to = ?2, tags = ?3 \
             WHERE id = ?4 AND org_id = ?5 AND superseded_by IS NULL",
            params![id, valid_to, json_text(&target_tags), target.id, org],
        )?;
        if n != 1 {
            return Err(UaError::conflict(format!(
                "memory note {:?} was superseded concurrently; re-read it and supersede the current note instead",
                target.id
            )));
        }
        note::stamp_versions(tx, org, &target.id, since, ts)?;
        previous_mentions = memory_entities::keys_for_note(tx, org, &target.id)?;
        entities::retire_for_note(tx, org, &target.id, ts)?;
        emit(
            tx,
            org,
            "agent.memory.superseded",
            json!({
                "id": target.id,
                "superseded_by": id,
                "valid_to": valid_to,
            }),
            &caller.label,
        )?;
    }

    if let Some((model, v, chunks)) = vectors {
        let sha = text_sha(&embed_text(p.title.as_deref(), &p.content));
        embed::store_vector(tx, org, &id, &model, &v, &sha, ts)?;
        embed::store_chunks(tx, org, &id, &model, &chunks, &sha)?;
    }

    let saved = note::require_unscoped(tx, org, &id)?;
    let revision = saved.revision();
    let v = vis.as_str();
    emit(
        tx,
        org,
        "agent.memory.saved",
        json!({
            "id": id,
            "created": true,
            "mode": "create",
            "visibility": v,
            "author": if vis == Visibility::Org { ledger_label(org, author) } else { Value::Null },
            "title": scoped_text(org, v, json!(saved.title)),
            "tags": scoped_text(org, v, json!(saved.tags)),
            "revision": scoped_text(org, v, json!(revision)),
            "supersedes": p.supersedes,
        }),
        &caller.label,
    )?;
    let mut result = json!({ "id": id, "created": true, "similar": similar, "revision": revision });
    if let Some(sid) = &p.supersedes {
        result["supersedes"] = json!(sid);
    }
    if p.redacted > 0 {
        result["redacted"] = json!(p.redacted);
    }
    record_idempotency(tx, caller, &p, &result, ts)?;
    Ok(Outcome { result, embed_after: None, previous_mentions })
}

/// True when `r` names a `task:<id>` evidence ref (trimmed and ASCII
/// case-insensitive on the kind prefix so padded or mixed-case forms cannot
/// bypass the ownership check).
fn is_task_evidence_ref(r: &str) -> bool {
    r.trim().split_once(':').is_some_and(|(kind, _)| kind.eq_ignore_ascii_case("task"))
}

#[cfg(test)]
mod tests {
    use super::is_task_evidence_ref;

    #[test]
    fn task_evidence_ref_check_matches_trimmed_case_insensitive_prefix() {
        for yes in ["task:42", "Task:42", "TASK:42", " task:42 ", "\tTaSk:99\n"] {
            assert!(is_task_evidence_ref(yes), "expected true for {yes:?}");
        }
        for no in ["pr:42", "commit:abc", "task", "tasks:42", ""] {
            assert!(!is_task_evidence_ref(no), "expected false for {no:?}");
        }
    }
}
