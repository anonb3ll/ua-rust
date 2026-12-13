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
//! Every candidate passes the one eligibility filter the other readers use
//! ([`Eligibility::filter`]): the caller's organization, its `org` notes plus
//! the `private` notes it owns, no deleted, index, superseded or expired
//! notes, and with `as_of` the notes valid at that instant. The lexical leg
//! takes its candidates and its BM25 statistics from eligible notes only, so
//! a note the caller cannot see neither appears nor moves a visible note's
//! rank.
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

use std::collections::{HashMap, HashSet};

use rusqlite::Connection;
use rusqlite::types::Value as SqlValue;
use serde_json::{Value, json};
use ua_core::{Config, UaError, UaResult};
use ua_store::Db;

use super::chunks::{CHARS_PER_TOKEN, embed_source};
use super::note::{self, Eligibility, NOTE_COLS, Note, mark_untrusted};
use super::scope::ReadScope;
use super::search::{lexical_leg, round9};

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

struct Candidate {
    note: Note,
    section: &'static str,
    why: String,
}

fn task_notes(conn: &Connection, elig: &Eligibility, task_id: i64) -> UaResult<Vec<Note>> {
    let f = elig.filter();
    let sql = format!(
        "SELECT {NOTE_COLS} FROM memory m WHERE {} AND m.evidence IS NOT NULL AND json_valid(m.evidence) \
         AND EXISTS (SELECT 1 FROM json_each(m.evidence) e WHERE e.value = ?) \
         ORDER BY COALESCE(m.salience, 0.5) DESC, m.id ASC LIMIT ?",
        f.sql
    );
    let mut p = f.params;
    p.push(SqlValue::Text(format!("task:{task_id}")));
    p.push(SqlValue::Integer(TASK_CANDIDATES));
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(rusqlite::params_from_iter(p), Note::from_row)?;
    Ok(rows.collect::<Result<_, _>>()?)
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
        for n in task_notes(conn, elig, t)? {
            out.push(Candidate { note: n, section: "task", why: format!("evidence ref task:{t}") });
        }
    }
    if tokens.is_empty() {
        return Ok(out);
    }
    let taken: HashSet<String> = out.iter().map(|c| c.note.id.clone()).collect();
    let leg = lexical_leg(conn, tokens, elig, false)?;
    let ids: Vec<String> =
        leg.hits.iter().map(|(id, _)| id.clone()).filter(|id| !taken.contains(id)).collect();
    // The same filter again on the fetch: the leg already admitted only
    // eligible notes, and this keeps the rows it returns under that rule too.
    let mut notes = note::fetch_many(conn, &ids, &elig.filter())?;
    // The ranking key `memory_search` gives its lexical leg: AND-pass hits
    // before OR-pass hits, then BM25 (lower is better).
    let keys: HashMap<&str, (u8, f64)> =
        leg.hits.iter().map(|(id, h)| (id.as_str(), (u8::from(!h.and_mode), round9(h.score)))).collect();
    let key = |id: &str| keys.get(id).copied().unwrap_or((2, 0.0));
    notes.sort_by(|a, b| {
        let (ka, kb) = (key(&a.id), key(&b.id));
        ka.0.cmp(&kb.0)
            .then(ka.1.partial_cmp(&kb.1).unwrap_or(std::cmp::Ordering::Equal))
            .then_with(|| a.id.cmp(&b.id))
    });
    for (i, n) in notes.into_iter().enumerate() {
        let mode = if key(&n.id).0 == 0 { "all terms" } else { "some terms" };
        out.push(Candidate {
            note: n,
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
    let mut kept: Vec<(Candidate, usize)> = Vec::new();
    let mut stopped_at = Value::Null;
    let total = cands.len();
    for c in cands {
        let cost = estimate_tokens(c.note.title.as_deref(), &c.note.content);
        if used + cost > budget {
            stopped_at = json!({
                "id": c.note.id,
                "title": c.note.title,
                "section": c.section,
                "tokens": cost,
            });
            break;
        }
        used += cost;
        kept.push((c, cost));
    }
    let linked: Vec<String> = kept.iter().flat_map(|(c, _)| c.note.linked_ids()).collect();
    let seen = note::visible_ids(conn, &elig.scope, &linked)?;
    let items: Vec<Value> = kept
        .iter()
        .map(|(c, cost)| {
            let mut item = c.note.summary_seen(&seen);
            item["content"] = json!(c.note.content);
            item["section"] = json!(c.section);
            item["why"] = json!(c.why);
            item["tokens"] = json!(cost);
            item["citation"] = json!({ "note_id": c.note.id, "section": c.section });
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
