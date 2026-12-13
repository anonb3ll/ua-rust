//! `context_pack`, slice P2 (`docs/memory.md` §6): the memory an agent
//! should start a task with, cut to a token budget.
//!
//! Two sections, in this order:
//!
//! 1. **task**: notes carrying the evidence ref `task:<id>`, highest salience
//!    first, ties by note id;
//! 2. **title**: notes the scoped BM25 leg of `memory_search` matches for the
//!    task's title plus the query (AND pass first, then OR), ties by note id.
//!    A note already in the task section is not repeated.
//!
//! Every candidate passes the readers' eligibility rule: the caller's
//! organization, its `org` notes plus the `private` notes it owns, no
//! deleted, index, superseded or expired notes, and with `as_of` the notes
//! valid at that instant. Both sections read through `ua-store`'s scoped
//! repository reads under that one rule ([`store_eligibility`] of the
//! [`Eligibility`] `memory_search` builds): the task section through
//! `memory_lexical::evidence_linked_ids_scoped`, the title section through
//! `memory_search`'s own lexical leg, whose candidates and BM25 statistics
//! come from eligible notes only. Each kept note is then loaded by the
//! scoped [`note::fetch`], so a note the caller cannot see is never read.
//!
//! **Budget.** An item costs the chunker's estimate of its title and content
//! ([`crate::chunks::CHARS_PER_TOKEN`] characters per token, rounded up).
//! The pack is always a prefix of the ranked candidates: the first item that
//! would exceed what is left of the budget ends the pack, and no later
//! (smaller) item is taken in its place. A first item larger than the whole
//! budget is not truncated, because a cut note could drop the sentence that
//! qualifies the rest; the pack is then empty and `stopped_at` names the note
//! so the caller can fetch it with `memory_get`.
//!
//! **Determinism.** Same notes, same task title, same query, same budget and
//! same `as_of` give the same pack. Without `as_of`, the clock decides only
//! which notes have expired.
//!
//! **Not a recall.** Building a pack is a read only: it writes no access or
//! recall counter (`memory_search` does), so `recall_maintenance`'s "never
//! recalled" signal stays meaningful.

use std::collections::HashSet;

use rusqlite::Connection;
use serde_json::{Value, json};
use ua_core::{Config, UaError, UaResult};
use ua_store::Db;
use ua_store::memory_lexical;

use super::chunks::{CHARS_PER_TOKEN, embed_source};
use super::note::{self, Eligibility, Note, mark_untrusted};
use super::scope::ReadScope;
use super::search::{lexical_leg, round9, store_eligibility};

/// Largest budget accepted, in estimated tokens.
pub const MAX_BUDGET: i64 = 200_000;
/// Most task-linked candidates considered.
const TASK_CANDIDATES: i64 = 200;

/// What to pack. The `context_pack` tool documents each field for agents.
#[derive(Debug, Clone, Default)]
pub struct PackRequest {
    /// Task whose `task:<id>` notes lead the pack.
    pub task_id: Option<i64>,
    /// The task's title, resolved by the caller of this function in the
    /// reader's own organization. Its terms join `query` for the title
    /// section.
    pub task_title: Option<String>,
    /// Extra search text for the title section.
    pub query: Option<String>,
    /// Token budget, 1..=[`MAX_BUDGET`].
    pub budget: i64,
    /// ISO datetime with a UTC offset: pack as of that instant.
    pub as_of: Option<String>,
}

/// Estimated tokens of a note: its embedded text (title, blank line,
/// content) at [`CHARS_PER_TOKEN`] characters per token, rounded up.
pub fn estimate_tokens(title: Option<&str>, content: &str) -> usize {
    embed_source(title, content).chars().count().div_ceil(CHARS_PER_TOKEN)
}

/// A ranked candidate: the note is loaded only when the budget reaches it.
struct Candidate {
    id: String,
    section: &'static str,
    why: String,
}

/// Task-linked note ids, through `ua-store`'s scoped repository read under
/// the same eligibility.
fn task_note_ids(conn: &Connection, elig: &Eligibility, task_id: i64) -> UaResult<Vec<String>> {
    memory_lexical::evidence_linked_ids_scoped(
        conn,
        &store_eligibility(elig),
        &format!("task:{task_id}"),
        TASK_CANDIDATES,
    )
}

/// Query tokens for the title section: the task title's words, then the
/// query's, quotes dropped, first occurrence kept (case-insensitive).
fn title_tokens(title: Option<&str>, query: Option<&str>) -> Vec<String> {
    let mut seen = HashSet::new();
    [title, query]
        .into_iter()
        .flatten()
        .flat_map(|t| t.replace('"', " ").split_whitespace().map(str::to_string).collect::<Vec<_>>())
        .filter(|t| seen.insert(t.to_lowercase()))
        .collect()
}

fn candidates(
    conn: &Connection,
    elig: &Eligibility,
    task_id: Option<i64>,
    tokens: &[String],
) -> UaResult<Vec<Candidate>> {
    let mut out: Vec<Candidate> = Vec::new();
    if let Some(t) = task_id {
        for id in task_note_ids(conn, elig, t)? {
            out.push(Candidate { id, section: "task", why: format!("evidence ref task:{t}") });
        }
    }
    if tokens.is_empty() {
        return Ok(out);
    }
    let taken: HashSet<String> = out.iter().map(|c| c.id.clone()).collect();
    let leg = lexical_leg(conn, tokens, elig, false)?;
    // The ranking key `memory_search` gives its lexical leg: AND-pass hits
    // before OR-pass hits, then BM25 (lower is better), then note id.
    let mut ranked: Vec<(String, (u8, f64))> = leg
        .hits
        .iter()
        .filter(|(id, _)| !taken.contains(id))
        .map(|(id, h)| (id.clone(), (u8::from(!h.and_mode), round9(h.score))))
        .collect();
    ranked.sort_by(|(ia, ka), (ib, kb)| {
        ka.0.cmp(&kb.0)
            .then(ka.1.partial_cmp(&kb.1).unwrap_or(std::cmp::Ordering::Equal))
            .then_with(|| ia.cmp(ib))
    });
    for (i, (id, key)) in ranked.into_iter().enumerate() {
        let mode = if key.0 == 0 { "all terms" } else { "some terms" };
        out.push(Candidate {
            id,
            section: "title",
            why: format!("title/query match ({mode}), rank {}", i + 1),
        });
    }
    Ok(out)
}

fn build(conn: &Connection, req: &PackRequest, elig: &Eligibility, tokens: &[String]) -> UaResult<Value> {
    let cands = candidates(conn, elig, req.task_id, tokens)?;
    let budget = req.budget as usize;
    let mut used = 0usize;
    let mut kept: Vec<(Candidate, Note, usize)> = Vec::new();
    let mut stopped_at = Value::Null;
    let mut total = 0usize;
    let mut cands = cands.into_iter();
    for c in cands.by_ref() {
        // Both sources admitted only eligible notes; the read is scoped too,
        // so a row the caller cannot see is never loaded.
        let Some(n) = note::fetch(conn, &elig.scope, &c.id)? else { continue };
        total += 1;
        let cost = estimate_tokens(n.title.as_deref(), &n.content);
        if used + cost > budget {
            stopped_at = json!({ "id": n.id, "title": n.title, "section": c.section, "tokens": cost });
            break;
        }
        used += cost;
        kept.push((c, n, cost));
    }
    total += cands.len();
    let linked: Vec<String> = kept.iter().flat_map(|(_, n, _)| n.linked_ids()).collect();
    let seen = note::visible_ids(conn, &elig.scope, &linked)?;
    let items: Vec<Value> = kept
        .iter()
        .map(|(c, n, cost)| {
            let mut item = n.summary_seen(&seen);
            item["content"] = json!(n.content);
            item["section"] = json!(c.section);
            item["why"] = json!(c.why);
            item["tokens"] = json!(cost);
            item["citation"] = json!({ "note_id": n.id, "section": c.section });
            mark_untrusted(&mut item);
            item
        })
        .collect();
    let mut out = json!({
        "items": items,
        "budget": budget,
        "tokens_used": used,
        "candidates": total,
        "omitted": total - kept.len(),
        "stopped_at": stopped_at,
        "token_estimate": format!("{CHARS_PER_TOKEN} characters per token"),
        "task_id": req.task_id,
    });
    if let Some(at) = &elig.as_of {
        out["as_of"] = json!(at);
    }
    Ok(out)
}

/// Build a context pack for `scope`: returns `{items, budget, tokens_used,
/// candidates, omitted, stopped_at, token_estimate, task_id, as_of?}`. Each
/// item is a note summary with its `content`, `section` (`task` or
/// `title`), `why`, `tokens`, `citation` and the untrusted marker. Writes
/// nothing.
pub async fn context_pack(db: &Db, cfg: &Config, scope: &ReadScope, req: PackRequest) -> UaResult<Value> {
    if !(1..=MAX_BUDGET).contains(&req.budget) {
        return Err(UaError::invalid(format!("budget must be between 1 and {MAX_BUDGET} tokens")));
    }
    let query = req.query.as_deref().map(str::trim).filter(|q| !q.is_empty());
    if req.task_id.is_none() && query.is_none() {
        return Err(UaError::invalid("pass task_id, query, or both"));
    }
    let as_of = req.as_of.as_deref().map(|v| note::parse_instant(v, "as_of", false)).transpose()?;
    let tokens = title_tokens(req.task_title.as_deref(), query);
    let elig = Eligibility { scope: scope.clone(), as_of, now: cfg.clock.now(), ..Default::default() };
    db.read_async(move |c| build(c, &req, &elig, &tokens)).await
}

#[cfg(test)]
mod tests {
    use super::{estimate_tokens, title_tokens};

    #[test]
    fn tokens_round_up_over_title_blank_line_and_content() {
        // "" + "\n\n" + 2 chars = 4 chars = 1 token; one more char is 2.
        assert_eq!(estimate_tokens(None, "ab"), 1);
        assert_eq!(estimate_tokens(None, "abc"), 2);
        assert_eq!(estimate_tokens(Some("t"), "ab"), 2);
    }

    #[test]
    fn title_tokens_keep_the_first_spelling_and_drop_quotes() {
        assert_eq!(
            title_tokens(Some("Fix \"Ledger\" anchor"), Some("ledger drift")),
            vec!["Fix", "Ledger", "anchor", "drift"]
        );
        assert!(title_tokens(None, None).is_empty());
    }
}
