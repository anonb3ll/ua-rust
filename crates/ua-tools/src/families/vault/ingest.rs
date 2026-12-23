//! The inbox ingest pipeline: `vault_ingest_status` (content-hash gate),
//! `vault_archive_plan` (read-only filing plan) and `vault_to_memory_ingest`.

use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use rusqlite::{Connection, OptionalExtension, params};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::{UaError, UaResult};
use ua_store::graph::MEMORY_NOT_DELETED_M;
use ua_store::{EventInput, WriteTx, ledger};

use super::{
    READ_MAX_BYTES, Vault, attributed_agent, frontmatter, read_note, read_text_lossy, sha256_hex, vault,
};
use crate::registry::{Registry, ToolCtx, blocking, tool};

static PROCESSED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^\s*processed\s*→\s*(?P<target>.+?)\s*$").expect("static regex"));
static SUPERSEDED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?mi)^\s*superseded(?:\s*[-_]\s*by)?\s*:\s*(?P<target>.+?)\s*$").expect("static regex")
});

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IngestStatusArgs {
    /// Vault-relative capture path.
    pub path: String,
    /// Record the current hash as ingested (after folding the capture into the wiki).
    #[serde(default)]
    pub mark: bool,
    /// Your agent label; required with `mark`. A verified identity is stamped instead.
    pub agent: Option<String>,
    /// Wiki pages the capture fed, recorded with `mark`.
    pub pages: Option<Vec<String>>,
    /// Optional note stored with the mark.
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ArchivePlanArgs {
    /// Inbox directory to plan for (default: the configured inbox).
    pub inbox_path: Option<String>,
    /// Archive root; destinations go below `<archive_root>/<as_of>/` (default `Archive/inbox-archive`).
    pub archive_root: Option<String>,
    /// Date stamp for the destination folder, `YYYY-MM-DD` (default: today).
    pub as_of: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ToMemoryArgs {
    /// Vault directories whose top-level `.md` notes are copied (default: `Wiki` and the inbox).
    pub subdirs: Option<Vec<String>>,
    /// Author to stamp on the memory notes (default: the caller's label). A
    /// verified identity is stamped instead.
    pub author: Option<String>,
}

/// Ledger state of one note: `{path, content_hash, status, last_ingested_at, agent, pages}`.
/// `status` is `new`, `unchanged`, `changed` or `empty`. Read-only.
pub(crate) fn classify(v: &Vault, conn: &Connection, p: &Path) -> UaResult<Value> {
    let rel = v.rel(p);
    let data = read_note(&v.root, p, &rel, READ_MAX_BYTES)?;
    let hash = sha256_hex(&data);
    let row: Option<(String, String, String, String)> = conn
        .query_row(
            "SELECT content_hash, ingested_at, agent, pages FROM vault_ingest_ledger WHERE path = ?1",
            params![rel],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let status = if String::from_utf8_lossy(&data).trim().is_empty() {
        "empty"
    } else {
        match &row {
            None => "new",
            Some((h, ..)) if *h == hash => "unchanged",
            Some(_) => "changed",
        }
    };
    let pages: Value =
        row.as_ref().and_then(|r| serde_json::from_str(&r.3).ok()).unwrap_or_else(|| json!([]));
    Ok(json!({
        "path": rel,
        "content_hash": hash,
        "status": status,
        "last_ingested_at": row.as_ref().map(|r| r.1.clone()),
        "agent": row.as_ref().map(|r| r.2.clone()),
        "pages": pages,
    }))
}

/// One ingest mark, as [`record_mark`] writes it.
struct Mark<'a> {
    /// The caller's organization: the row's and the event's.
    org: &'a str,
    by: &'a str,
    path: &'a str,
    content_hash: &'a str,
    agent: &'a str,
    /// The verified `(kind, id)` pair of `agent` (slice I7a, condition D1):
    /// the caller's own when it marks as itself, else both `None`, a `NULL`
    /// pair (an anonymous caller's claimed label is not recorded).
    agent_pair: (Option<&'a str>, Option<&'a str>),
    pages: &'a [String],
    reason: Option<&'a str>,
    now: &'a str,
}

/// Record `m` in the ingest ledger and append `agent.vault.ingest_marked`,
/// both in `m.org`. The ledger's `path` key is still hub-wide (the
/// `(org_id, path)` rebuild is in `docs/organization.md`), so a path whose row
/// is another organization's is refused (`org_unsupported`) rather than
/// rewritten: the `DO UPDATE` touches only a row of the caller's own
/// organization, and when it touches none nothing is recorded and no event
/// claims a mark. A silent no-op would reply `marked` and log an event for a
/// write that did not happen, and a second row for the path cannot exist under
/// the hub-wide key, so refusing is the one consistent outcome.
///
/// A re-mark rewrites the attributed `agent`, so it rewrites its
/// writer-passed pair in the same statement (slice I7a, hub #2856 N2): the
/// new marker's pair, or `NULL` for an anonymous claim. Otherwise a pair set
/// by one principal would stay beside another's label, which the pair's
/// agreement check refuses, and a re-mark by anyone else would fail.
fn record_mark(tx: &mut WriteTx<'_>, m: &Mark<'_>) -> UaResult<()> {
    let pages_json = serde_json::to_string(m.pages)?;
    // The `vault_ingest_ledger_org_no_move` guard aborts the upsert's insert
    // when another organization holds the path, before the conflict branch can
    // no-op. The abort means the same as the zero-row case below, so it answers
    // the same way.
    let changed = match tx.execute(
        "INSERT INTO vault_ingest_ledger (path, content_hash, agent, pages, reason, ingested_at, org_id, \
         agent_kind, agent_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
         ON CONFLICT(path) DO UPDATE SET content_hash = excluded.content_hash, agent = excluded.agent, \
         agent_kind = excluded.agent_kind, agent_id = excluded.agent_id, \
         pages = excluded.pages, reason = excluded.reason, ingested_at = excluded.ingested_at \
         WHERE vault_ingest_ledger.org_id = excluded.org_id",
        params![
            m.path,
            m.content_hash,
            m.agent,
            pages_json,
            m.reason,
            m.now,
            m.org,
            m.agent_pair.0,
            m.agent_pair.1
        ],
    ) {
        Ok(n) => n,
        Err(e) if ua_store::org::is_org_no_move(&e) => 0,
        Err(e) => return Err(e.into()),
    };
    if changed == 0 {
        return Err(UaError::denied(
            "org_unsupported",
            "this note's ingest mark is not this organization's to change; nothing was marked",
        ));
    }
    ledger::append(
        tx,
        EventInput::new(
            m.org,
            "agent.vault.ingest_marked",
            json!({"path": m.path, "content_hash": m.content_hash, "agent": m.agent, "pages": m.pages}),
        )
        .by(m.by),
    )?;
    Ok(())
}

async fn ingest_status(ctx: ToolCtx, a: IngestStatusArgs) -> UaResult<Value> {
    let v = vault(&ctx)?;
    let p = v.resolve(&a.path)?;
    if !p.is_file() {
        return Err(UaError::not_found(format!("no such note: {}", a.path)));
    }
    if !a.mark {
        return ctx.hub.db().read_async(move |conn| classify(&v, conn, &p)).await;
    }
    let can_mark =
        ctx.hub.resolve_profile(&ctx.caller.profile).is_some_and(|p| p.constraints.vault_ingest_mark);
    if !can_mark {
        return Err(UaError::denied(
            "profile_denied",
            format!(
                "profile {} cannot mark vault ingest status (vault_ingest_mark = false); read-only checks remain allowed",
                ctx.caller.profile
            ),
        ));
    }
    let agent = attributed_agent(&ctx.caller, a.agent.as_deref())?
        .ok_or_else(|| UaError::invalid("agent label is required to mark an ingest"))?;
    let pages: Vec<String> = a
        .pages
        .unwrap_or_default()
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let reason = a.reason.map(|r| r.trim().to_string()).filter(|r| !r.is_empty());
    let by = ctx.caller.label.clone();
    let (pair_kind, pair_id) = ctx.caller.actor_pair(&agent);
    let pair_id = pair_id.map(str::to_string);
    // The caller's organization, which `vault` above has already held to the
    // default one (`require_hub_org`). The row and its event both carry it,
    // and `record_mark` refuses to rewrite another organization's row. What
    // still depends on the fence: `classify` reads the ledger by `path` alone
    // (hub-wide until the `(org_id, path)` rebuild in `docs/organization.md`),
    // and another organization's mark of a path blocks this one's.
    let org = ctx.caller.org_id.clone();
    ctx.hub
        .db()
        .write_async(move |tx| {
            let c = classify(&v, tx, &p)?;
            if c["status"] == "empty" {
                return Err(UaError::invalid(format!(
                    "note {:?} is empty; refusing to mark it ingested",
                    a.path
                )));
            }
            let now = ua_core::time::now();
            record_mark(
                tx,
                &Mark {
                    org: &org,
                    by: &by,
                    path: c["path"].as_str().unwrap_or_default(),
                    content_hash: c["content_hash"].as_str().unwrap_or_default(),
                    agent: &agent,
                    agent_pair: (pair_kind, pair_id.as_deref()),
                    pages: &pages,
                    reason: reason.as_deref(),
                    now: &now,
                },
            )?;
            Ok(json!({
                "path": c["path"],
                "content_hash": c["content_hash"],
                "status": "marked",
                "previous_status": c["status"],
                "last_ingested_at": now,
                "agent": agent,
                "pages": pages,
                "reason": reason,
            }))
        })
        .await
}

fn archive_plan(v: &Vault, conn: &Connection, a: ArchivePlanArgs) -> UaResult<Value> {
    let inbox = a.inbox_path.unwrap_or_else(|| v.inbox.clone());
    let archive_root = a.archive_root.unwrap_or_else(|| "Archive/inbox-archive".into());
    if archive_root.split('/').any(|p| p == ".." || p.starts_with('.')) || archive_root.starts_with('/') {
        return Err(UaError::invalid(
            "archive_root must be a vault-relative path without '..' or hidden parts",
        ));
    }
    let root = v.resolve(&inbox)?;
    if !root.is_dir() {
        return Err(UaError::invalid(format!("inbox path is not a directory: {inbox}")));
    }
    let as_of =
        super::day_or_today(a.as_of.as_deref()).map_err(|_| UaError::invalid("as_of must be YYYY-MM-DD"))?;
    let prefix = format!("{}/{as_of}", archive_root.trim_end_matches('/'));
    let (mut ready, mut only, mut auth, mut pending) = (0, 0, 0, 0);
    let mut candidates = Vec::new();
    for note in v.notes_under(&root) {
        let Some(text) = read_text_lossy(&v.root, &note, READ_MAX_BYTES) else { continue };
        let meta = frontmatter::metadata(&text);
        let processed = PROCESSED.captures(&text).map(|c| c["target"].trim().to_string());
        // A `superseded:` marker counts in the body or in the front matter.
        let superseded = SUPERSEDED.captures(&text).map(|c| c["target"].trim().to_string());
        let status = frontmatter::scalar_lower(&meta, "status");
        let shipped = ["implementation_status", "implementation", "shipped"]
            .iter()
            .any(|k| matches!(frontmatter::scalar_lower(&meta, k).as_deref(), Some("shipped" | "true")));
        let ingest = classify(v, conn, &note)?;
        let ingest_status = ingest["status"].as_str().unwrap_or("new").to_string();
        let (classification, action, reason, promotion) = if superseded.is_some() {
            ("archive-only", "move", "explicit superseded marker", "none")
        } else if processed.is_some() && ingest_status == "unchanged" {
            let authoritative = status.as_deref() == Some("final") || shipped;
            if authoritative {
                ("authoritative", "move", "processed marker and unchanged ingest ledger", "authoritative")
            } else {
                ("archive-only", "move", "processed marker and unchanged ingest ledger", "none")
            }
        } else {
            ("pending", "hold", "missing processed marker or ingest ledger is new/changed", "none")
        };
        if action == "move" {
            ready += 1;
            if classification == "authoritative" {
                auth += 1;
            } else {
                only += 1;
            }
        } else {
            pending += 1;
        }
        let relative = super::rel_to(&root, &note);
        candidates.push(json!({
            "source": v.rel(&note),
            "destination": format!("{prefix}/{relative}"),
            "action": action,
            "classification": classification,
            "promotion": promotion,
            "reason": reason,
            "status": status,
            "shipped": shipped,
            "ingest_status": ingest_status,
            "processed_target": processed,
            "superseded_target": superseded,
        }));
    }
    Ok(json!({
        "inbox": v.rel(&root),
        "archive_root": prefix,
        "read_only": true,
        "counts": {"archive_ready": ready, "archive_only": only, "authoritative": auth, "pending": pending},
        "candidates": candidates,
    }))
}

/// Top-level `.md` notes of one vault directory, sorted, at most 500.
fn top_level_notes(v: &Vault, dir: &str) -> Vec<std::path::PathBuf> {
    let Ok(p) = v.resolve(dir) else { return Vec::new() };
    let Ok(rd) = std::fs::read_dir(&p) else { return Vec::new() };
    let mut out: Vec<_> = rd
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|f| {
            f.extension().and_then(|e| e.to_str()) == Some("md")
                && !f.file_name().is_some_and(|n| n.to_string_lossy().starts_with('.'))
                && v.readable(f).is_some_and(|r| r.is_file())
        })
        .collect();
    out.sort();
    out.truncate(500);
    out
}

async fn to_memory(ctx: ToolCtx, a: ToMemoryArgs) -> UaResult<Value> {
    let v = vault(&ctx)?;
    let author =
        attributed_agent(&ctx.caller, a.author.as_deref())?.unwrap_or_else(|| ctx.caller.label.clone());
    let subdirs = a.subdirs.unwrap_or_else(|| vec!["Wiki".into(), v.inbox.clone()]);
    let v2 = v.clone();
    // (subdir, rel path, title, content)
    let notes: Vec<(String, String, String, String)> = blocking(move || {
        let mut out = Vec::new();
        for sub in subdirs.iter().filter(|s| !s.trim().is_empty()) {
            for f in top_level_notes(&v2, sub) {
                let text = read_text_lossy(&v2.root, &f, READ_MAX_BYTES).unwrap_or_default();
                out.push((sub.clone(), v2.rel(&f), super::stem(&f), text.trim().to_string()));
            }
        }
        Ok(out)
    })
    .await?;

    let reg = crate::builtin_registry_shared();
    let (mut ingested, mut skipped, mut unchanged) = (0usize, 0usize, 0usize);
    let mut processed = Vec::new();
    for (sub, rel, title, content) in notes {
        if content.is_empty() {
            skipped += 1;
            continue;
        }
        let sub_tag = format!("vault:{}", sub.trim_matches('/').to_lowercase().replace(' ', "_"));
        let (t, st, who) = (title.clone(), sub_tag.clone(), ctx.caller.clone());
        // The note this vault page was copied into before, if any, among the
        // notes the ingesting caller can see (the save below writes as it).
        let existing: Option<(String, String)> = ctx
            .hub
            .db()
            .read_async(move |conn| {
                let scope = ua_memory::scope::ReadScope::for_caller(conn, &who)?;
                let (pred, sp) = (ua_memory::scope::MEMORY_SCOPE_M, scope.binds());
                let mut p = vec![rusqlite::types::Value::Text(t), rusqlite::types::Value::Text(st)];
                p.extend(sp);
                Ok(conn
                    .query_row(
                        &format!(
                            // Tags that do not parse prove no vault tag, so
                            // that note is left alone and the page is copied
                            // into a new one.
                            "SELECT m.id, m.content FROM memory m WHERE m.title = ? \
                             AND CASE WHEN json_valid(m.tags, 3) \
                             THEN EXISTS (SELECT 1 FROM json_each(m.tags) WHERE value = ?) ELSE 0 END \
                             AND {pred} AND {MEMORY_NOT_DELETED_M} \
                             ORDER BY m.seq LIMIT 1"
                        ),
                        rusqlite::params_from_iter(p),
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?)
            })
            .await?;
        let mut args = json!({
            "content": content,
            "title": title,
            "tags": ["vault", sub_tag],
            "author": author,
        });
        // Evidence refs carry no whitespace: spaces are percent-encoded.
        let evidence = format!("vault:{}", rel.replace(' ', "%20"));
        if evidence.chars().count() <= 206 && !evidence.chars().any(char::is_whitespace) {
            args["evidence"] = json!([evidence]);
        }
        match &existing {
            Some((_, old)) if *old == content => {
                unchanged += 1;
                continue;
            }
            Some((id, _)) => {
                args["id"] = json!(id);
                args["overwrite"] = json!(true);
            }
            None => {}
        }
        match reg.call(&ctx.hub, &ctx.caller, "memory_save", args).await {
            Ok(_) => {
                ingested += 1;
                processed.push(rel);
            }
            Err(e) => {
                tracing::debug!(error = %e, path = %rel, "vault note not copied to memory");
                skipped += 1;
            }
        }
    }
    Ok(json!({
        "ingested_count": ingested,
        "skipped_count": skipped,
        "unchanged_count": unchanged,
        "notes_processed": processed,
    }))
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "vault_ingest_status",
            "The inbox ingest gate. Hashes a capture (sha256) and compares it with the ingest ledger: new (never ingested), unchanged (skip it), changed (re-ingest it) or empty (reject it). After folding a new/changed capture into the wiki, call again with mark=true, an agent and the wiki pages it fed. Returns {path, content_hash, status, last_ingested_at, agent, pages}.",
            ingest_status,
        )
        .family("vault"),
    );
    r.add(
        tool(
            "vault_archive_plan",
            "Read-only plan for filing processed inbox captures. A `processed → <target>` marker makes a capture movable only while its ingest ledger hash is unchanged; `status: final` or `implementation_status: shipped` front matter marks it authoritative, others archive-only; a `superseded: <target>` marker is movable but never promotes. Destinations keep the inbox-relative path below <archive_root>/<as_of>. Never moves anything.",
            |ctx: ToolCtx, a: ArchivePlanArgs| async move {
                let v = vault(&ctx)?;
                ctx.hub.db().read_async(move |conn| archive_plan(&v, conn, a)).await
            },
        )
        .family("vault")
        .read_only(),
    );
    r.add(
        tool(
            "vault_to_memory_ingest",
            "Copy the top-level .md notes of vault directories (default Wiki and the inbox; at most 500 each, nested folders skipped) into memory notes tagged `vault` and `vault:<dir>`, so memory search sees them. Re-running updates a changed copy and skips an unchanged one. Returns {ingested_count, skipped_count, unchanged_count, notes_processed}.",
            to_memory,
        )
        .family("vault"),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mark<'a>(org: &'a str, hash: &'a str, agent: &'a str) -> Mark<'a> {
        Mark {
            org,
            by: agent,
            path: "Inbox/idea.md",
            content_hash: hash,
            agent,
            agent_pair: (None, None),
            pages: &[],
            reason: None,
            now: "2026-01-01T00:00:00+00:00",
        }
    }

    /// Hub #2856 N2 (slice I7a): a re-mark rewrites the attributed agent and
    /// its writer-passed pair in one statement. Another principal's re-mark
    /// records its own pair rather than being refused, and an anonymous
    /// claim records a `NULL` pair. A write that changes the label alone,
    /// leaving the old pair, is what the pair's check refuses.
    #[test]
    fn a_re_mark_rewrites_the_pair_with_the_agent() {
        const A: &str = "0190a5b2-0000-7000-8000-00000000000a";
        const B: &str = "0190a5b2-0000-7000-8000-00000000000b";
        let hub = crate::Hub::in_memory(ua_core::Config::for_home(std::env::temp_dir())).unwrap();
        hub.db()
            .write(|tx| {
                tx.execute_batch(&format!(
                    "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) VALUES
                         ('default', 'curator-1', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', '{A}'),
                         ('default', 'curator-2', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', '{B}');"
                ))?;
                let first = Mark { agent_pair: (Some("agent"), Some(A)), ..mark(ua_core::DEFAULT_ORG, "h1", "curator-1") };
                record_mark(tx, &first)
            })
            .unwrap();
        let row = |hub: &crate::Hub| -> String {
            one(
                hub,
                "SELECT agent || ':' || COALESCE(agent_kind, '-') || ':' || COALESCE(agent_id, '-') \
                 FROM vault_ingest_ledger",
            )
        };
        assert_eq!(row(&hub), format!("curator-1:agent:{A}"));
        // The label alone, leaving curator-1's pair, is refused by the check.
        let e = hub
            .db()
            .write(|tx| {
                tx.execute("UPDATE vault_ingest_ledger SET agent = 'curator-2'", [])?;
                Ok(())
            })
            .unwrap_err();
        assert!(e.to_string().contains("agent_id"), "{e}");
        // Another principal's re-mark records its own pair.
        hub.db()
            .write(|tx| {
                let again = Mark {
                    agent_pair: (Some("agent"), Some(B)),
                    ..mark(ua_core::DEFAULT_ORG, "h2", "curator-2")
                };
                record_mark(tx, &again)
            })
            .unwrap();
        assert_eq!(row(&hub), format!("curator-2:agent:{B}"));
        // An anonymous claim (no verified pair) records a NULL pair.
        hub.db().write(|tx| record_mark(tx, &mark(ua_core::DEFAULT_ORG, "h3", "claimed-1"))).unwrap();
        assert_eq!(row(&hub), "claimed-1:-:-");
    }

    fn one<T: rusqlite::types::FromSql>(hub: &crate::Hub, sql: &str) -> T {
        hub.db().read(|c| Ok(c.query_row(sql, [], |r| r.get(0))?)).unwrap()
    }

    /// #2870: the vault tools are fenced to the default organization, so a
    /// tool-level test cannot tell the caller's organization from
    /// `DEFAULT_ORG`. Past that fence (calling `record_mark` directly, as a
    /// tool would once the fence is lifted), a fresh path marked by another
    /// organization records its ledger row and its event in that
    /// organization, not the default one.
    #[test]
    fn a_fresh_path_marked_by_another_organization_records_the_row_and_its_event_there() {
        let hub = crate::Hub::in_memory(ua_core::Config::for_home(std::env::temp_dir())).unwrap();
        hub.db()
            .write(|tx| {
                tx.execute(
                    "INSERT INTO orgs (memory_default_visibility, id, slug, display_name, allowed_profiles, created_at) \
                     VALUES ('org', 'org-b', 'org-b', 'B', '[]', '2026-01-01T00:00:00+00:00')",
                    [],
                )?;
                record_mark(tx, &mark("org-b", "h1", "curator-b"))
            })
            .unwrap();
        let row: String =
            one(&hub, "SELECT org_id || ':' || content_hash || ':' || agent FROM vault_ingest_ledger");
        assert_eq!(row, "org-b:h1:curator-b");
        let event: String = one(
            &hub,
            "SELECT org_id || ':' || json_extract(payload, '$.path') || ':' || \
             json_extract(payload, '$.content_hash') \
             FROM event_log WHERE channel = 'agent.vault.ingest_marked'",
        );
        assert_eq!(event, "org-b:Inbox/idea.md:h1", "the event is the marking organization's");
        assert_eq!(
            one::<i64>(
                &hub,
                "SELECT COUNT(*) FROM event_log WHERE org_id = 'default' AND channel LIKE 'agent.vault.%'"
            ),
            0
        );
    }

    /// S2 of the I5d review, at the store level (the vault tools refuse every
    /// organization but the default one before they reach the ledger): a
    /// mark from another organization of a path the default organization
    /// marked is refused, the default row is not rewritten, and no event is
    /// appended in either organization. The default organization's own
    /// re-mark still updates its row, and the row and its event both carry
    /// the marking organization.
    #[test]
    fn another_organizations_mark_of_a_marked_path_is_refused_and_logs_nothing() {
        let hub = crate::Hub::in_memory(ua_core::Config::for_home(std::env::temp_dir())).unwrap();
        hub.db()
            .write(|tx| {
                tx.execute(
                    "INSERT INTO orgs (memory_default_visibility, id, slug, display_name, allowed_profiles, created_at) \
                     VALUES ('org', 'org-b', 'org-b', 'B', '[]', '2026-01-01T00:00:00+00:00')",
                    [],
                )?;
                record_mark(tx, &mark(ua_core::DEFAULT_ORG, "h1", "curator-1"))
            })
            .unwrap();
        let e = hub.db().write(|tx| record_mark(tx, &mark("org-b", "h2", "intruder-1"))).unwrap_err();
        assert_eq!(e.reason_code(), Some("org_unsupported"), "{e}");
        let row: String =
            one(&hub, "SELECT org_id || ':' || content_hash || ':' || agent FROM vault_ingest_ledger");
        assert_eq!(row, "default:h1:curator-1", "the default organization's row is untouched");
        let events = "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.vault.ingest_marked'";
        assert_eq!(
            one::<i64>(&hub, &format!("{events} AND org_id = 'org-b'")),
            0,
            "no event claims the mark"
        );
        assert_eq!(one::<i64>(&hub, &format!("{events} AND org_id = 'default'")), 1);

        hub.db().write(|tx| record_mark(tx, &mark(ua_core::DEFAULT_ORG, "h3", "curator-2"))).unwrap();
        let row: String =
            one(&hub, "SELECT org_id || ':' || content_hash || ':' || agent FROM vault_ingest_ledger");
        assert_eq!(row, "default:h3:curator-2", "the owner's re-mark updates its row");
        assert_eq!(one::<i64>(&hub, "SELECT COUNT(*) FROM vault_ingest_ledger"), 1);
        assert_eq!(one::<i64>(&hub, &format!("{events} AND org_id = 'default'")), 2);
        assert_eq!(one::<i64>(&hub, &format!("{events} AND org_id IS NOT 'default'")), 0);
    }
}
