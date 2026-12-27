//! Vault notes that name a piece of code (`docs/graph.md`, "Code symbols").
//!
//! Read from disk for each question, as `vault_search` does, so no page's code
//! names are stored and an edited page answers at once.

use std::time::{Duration, Instant};

use serde_json::{Value, json};
use ua_core::{UaResult, VaultWriteScope};
use ua_memory::entities::code_names;

use super::{SEARCH_FILE_MAX_BYTES, Vault, mark_untrusted, read_text_lossy, stem};

/// Longest one question reads the vault; past it the total is a lower bound.
const TIME_BUDGET: Duration = Duration::from_secs(2);
const MAX_LINE_CHARS: usize = 300;

/// Notes the caller may read that name one of `names` in backticks, whatever
/// the case (`.` between segments), those that also name one of `paths` first.
/// Without a path a note is a `candidate`: its name carries no repository.
pub(crate) fn notes_naming(v: &Vault, names: &[String], paths: &[String], limit: usize) -> UaResult<Value> {
    let started = Instant::now();
    let names: Vec<String> = names.iter().map(|n| n.to_lowercase()).collect();
    // A note holds a name only if it holds the name's last segment.
    let mut stems: Vec<&str> =
        names.iter().map(|n| if n.contains('/') { n } else { n.rsplit('.').next().unwrap_or(n) }).collect();
    stems.sort_unstable();
    stems.dedup();
    let dir = v.resolve(if v.vault_write_scope == VaultWriteScope::CuratedOnly { "Wiki" } else { "." })?;

    let (mut sure, mut unsure, mut cut) = (Vec::new(), Vec::new(), false);
    for f in v.notes_under(&dir) {
        if started.elapsed() > TIME_BUDGET {
            cut = true;
            break;
        }
        let Some(text) = read_text_lossy(&v.root, &f, SEARCH_FILE_MAX_BYTES) else { continue };
        let lower = text.to_lowercase();
        if !stems.iter().any(|s| lower.contains(s)) {
            continue;
        }
        let held: Vec<String> = code_names(&text).into_iter().map(|n| n.to_lowercase()).collect();
        // Longest first, as the caller sorts them.
        let Some(name) = names.iter().find(|n| held.contains(n)) else { continue };
        let line =
            text.lines().enumerate().find(|(_, l)| code_names(l).iter().any(|n| n.to_lowercase() == *name));
        let named = paths.iter().any(|p| text.contains(p.as_str()));
        let rel = v.rel(&f);
        let mut item = json!({
            "path": rel,
            "title": stem(&f),
            "line_no": line.map(|(i, _)| i + 1),
            "line": line.map(|(_, l)| l.trim().chars().take(MAX_LINE_CHARS).collect::<String>()),
            "names": name,
            "match": if named { "named" } else { "candidate" },
            "citation": format!("vault:{rel}"),
        });
        if v.is_inbox(&rel) {
            mark_untrusted(&mut item);
        }
        if named { sure.push(item) } else { unsure.push(item) }
    }
    let total = sure.len() + unsure.len();
    sure.append(&mut unsure);
    sure.truncate(limit);
    Ok(json!({ "total": total, "truncated": cut || total > sure.len(), "items": sure }))
}
