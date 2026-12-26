//! Notes that name a piece of code (`docs/graph.md`, "Code symbols").

use rusqlite::Connection;
use serde_json::{Value, json};
use ua_core::UaResult;
use ua_store::memory_entities::CODE_KIND;
use ua_store::memory_lexical;

use crate::note::{self, Eligibility, mark_untrusted};
use crate::scope::ReadScope;
use crate::search::store_eligibility;

/// Most matching notes counted; past it the total is a lower bound.
const MAX_COUNTED: i64 = 1000;

/// Notes `scope` may read that name one of `names` (lower-cased, `.` between
/// segments), and how many there are. Visibility is decided in the query, so
/// a hidden note changes neither the rows nor the count.
///
/// A name in a note carries no repository, so a note is a `candidate` unless
/// it also names one of `paths`.
pub fn notes_naming(
    conn: &Connection,
    scope: &ReadScope,
    names: &[String],
    paths: &[String],
    limit: usize,
) -> UaResult<(Vec<Value>, usize)> {
    let elig = Eligibility { scope: scope.clone(), now: ua_core::time::now(), ..Default::default() };
    let keys: Vec<(String, String)> =
        names.iter().map(|n| (CODE_KIND.to_string(), n.to_lowercase())).collect();
    let refs =
        memory_lexical::entity_matched_refs_scoped(conn, &store_eligibility(&elig), &keys, MAX_COUNTED)?;
    let mut out = Vec::new();
    for r in refs.iter().take(limit) {
        let Some(n) = note::fetch(conn, scope, &r.id)? else { continue };
        let mut item = json!({
            "id": n.id,
            "title": n.title,
            "author": n.author,
            "excerpt": n.content.chars().take(300).collect::<String>(),
            "names": r.value,
            "match": if paths.iter().any(|p| n.content.contains(p.as_str())) { "named" } else { "candidate" },
            "citation": { "note_id": n.id },
        });
        mark_untrusted(&mut item);
        out.push(item);
    }
    Ok((out, refs.len()))
}
