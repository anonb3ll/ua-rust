//! `memory_distill` (`docs/memory.md` §6, Distillation): turn a session or
//! run into one episode note. The caller must own that session or run; the
//! tool handler checks that before calling [`distill`]. A repeat call updates
//! the same note (the `episode_key` column is unique per organization), and
//! two concurrent first calls leave one note.

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use ua_core::{Caller, Config, UaError, UaResult};
use ua_store::Db;

use super::save::{self, SaveRequest};

/// Most characters accepted in `outcome`.
pub const MAX_OUTCOME_CHARS: usize = 4000;
/// Most items accepted in each list field.
pub const MAX_LIST_ITEMS: usize = 50;
/// Most characters accepted in one list item.
pub const MAX_ITEM_CHARS: usize = 1000;
/// Most characters accepted in the rendered episode note.
pub const MAX_EPISODE_CHARS: usize = 16000;

/// What to distill. The `memory_distill` tool documents each field.
#[derive(Debug, Clone, Default)]
pub struct DistillRequest {
    /// `session:<id>` or `run:<id>`.
    pub episode_key: String,
    /// Evidence naming the session or run (and its task when one is known).
    pub evidence: Vec<String>,
    pub outcome: Option<String>,
    pub decisions: Option<Vec<String>>,
    pub learnings: Option<Vec<String>>,
    pub open_questions: Option<Vec<String>>,
}

fn clean_list(field: &str, list: Option<Vec<String>>) -> UaResult<Option<Vec<String>>> {
    let Some(list) = list else { return Ok(None) };
    if list.len() > MAX_LIST_ITEMS {
        return Err(UaError::invalid(format!("{field} accepts at most {MAX_LIST_ITEMS} items")));
    }
    let mut out = Vec::new();
    for item in list {
        let item = item.trim().to_string();
        if item.is_empty() {
            continue;
        }
        if item.chars().count() > MAX_ITEM_CHARS {
            return Err(UaError::invalid(format!("{field} item exceeds {MAX_ITEM_CHARS} characters")));
        }
        out.push(item);
    }
    Ok((!out.is_empty()).then_some(out))
}

fn section(out: &mut String, heading: &str, body: &str) {
    out.push_str("## ");
    out.push_str(heading);
    out.push('\n');
    out.push_str(body);
    out.push_str("\n\n");
}

fn list_section(out: &mut String, heading: &str, items: &[String]) {
    let body = items.iter().map(|i| format!("- {i}\n")).collect::<String>();
    section(out, heading, body.trim_end());
}

fn render(req: &DistillRequest) -> UaResult<(String, String)> {
    let key = req.episode_key.trim();
    let valid = key
        .split_once(':')
        .is_some_and(|(kind, id)| matches!(kind, "session" | "run") && !id.trim().is_empty());
    if !valid {
        return Err(UaError::invalid("episode_key must be session:<id> or run:<id>"));
    }
    let outcome = req.outcome.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    if let Some(o) = &outcome
        && o.chars().count() > MAX_OUTCOME_CHARS
    {
        return Err(UaError::invalid(format!("outcome exceeds {MAX_OUTCOME_CHARS} characters")));
    }
    let decisions = clean_list("decisions", req.decisions.clone())?;
    let learnings = clean_list("learnings", req.learnings.clone())?;
    let open_questions = clean_list("open_questions", req.open_questions.clone())?;
    if outcome.is_none() && decisions.is_none() && learnings.is_none() && open_questions.is_none() {
        return Err(UaError::invalid("pass at least one of outcome, decisions, learnings or open_questions"));
    }
    let mut content = String::new();
    if let Some(o) = outcome {
        section(&mut content, "Outcome", &o);
    }
    if let Some(items) = decisions {
        list_section(&mut content, "Decisions", &items);
    }
    if let Some(items) = learnings {
        list_section(&mut content, "Learnings", &items);
    }
    if let Some(items) = open_questions {
        list_section(&mut content, "Open questions", &items);
    }
    let content = content.trim_end().to_string();
    if content.chars().count() > MAX_EPISODE_CHARS {
        return Err(UaError::invalid(format!("episode exceeds {MAX_EPISODE_CHARS} characters")));
    }
    Ok((key.to_string(), content))
}

fn existing_id(conn: &Connection, org: &str, key: &str) -> UaResult<Option<String>> {
    Ok(conn
        .query_row("SELECT id FROM memory WHERE org_id = ?1 AND episode_key = ?2", params![org, key], |r| {
            r.get::<_, String>(0)
        })
        .optional()?)
}

/// Write or update the episode note for `req`. The caller owns the session
/// or run (checked by the tool handler). Returns `{id, created, revision,
/// episode_key}`.
pub async fn distill(db: &Db, cfg: &Config, caller: &Caller, req: DistillRequest) -> UaResult<Value> {
    let (key, content) = render(&req)?;
    if req.evidence.is_empty() {
        return Err(UaError::invalid("episode evidence naming the session or run is required"));
    }
    let title = format!("Episode: {key}");
    let org = caller.org_id.clone();
    let lookup =
        |org: String, key: String| async move { db.read_async(move |c| existing_id(c, &org, &key)).await };
    let mut existing = lookup(org.clone(), key.clone()).await?;
    for _ in 0..3 {
        let save_req = match &existing {
            Some(id) => SaveRequest {
                id: Some(id.clone()),
                content: content.clone(),
                title: Some(title.clone()),
                evidence: Some(req.evidence.clone()),
                evidence_replace: true,
                ..Default::default()
            },
            None => SaveRequest {
                content: content.clone(),
                title: Some(title.clone()),
                evidence: Some(req.evidence.clone()),
                episode_key: Some(key.clone()),
                ..Default::default()
            },
        };
        match save::save(db, cfg, caller, save_req).await {
            Ok(v) => {
                return Ok(json!({
                    "id": v["id"],
                    "created": v["created"],
                    "revision": v["revision"],
                    "episode_key": key,
                }));
            }
            Err(UaError::Conflict(msg)) if existing.is_none() && msg.contains("episode_key") => {
                existing = lookup(org.clone(), key.clone()).await?;
                if existing.is_none() {
                    return Err(UaError::Conflict(msg));
                }
            }
            Err(e) => return Err(e),
        }
    }
    Err(UaError::Conflict("episode note could not be written; retry memory_distill".into()))
}
