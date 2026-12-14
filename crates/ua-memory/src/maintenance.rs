//! `memory_prune_candidates`, `recall_maintenance`, and embedding backfill.
//! None of these ever deletes or rewrites a note.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use rusqlite::params;
use serde_json::{Value, json};
use ua_core::time::Clock;
use ua_core::{Config, UaError, UaResult};
use ua_store::Db;

use crate::blocking;

use super::chunks::{self, BACKFILL_BATCH};
use super::embed::{self, embedder_for_org};
use super::note::{
    self, DELETED_TAG, INDEX_TAG, NOTE_COLS, Note, days_ago, embed_text, fetch_unscoped, text_sha,
};
use super::scope::{MEMORY_SCOPE_M, ReadScope};

/// Thresholds for [`prune_candidates`]. The `memory_prune_candidates` tool
/// documents each field for agents.
#[derive(Debug, Clone, Default)]
pub struct PruneRequest {
    /// Notes below this salience are candidates. Default 0.3.
    pub salience_threshold: Option<f64>,
    /// Notes not updated for this many days, never accessed and with salience
    /// at most 0.5 are candidates. Default 30.
    pub max_age_days: Option<f64>,
    /// Most candidates returned. Default 50.
    pub limit: Option<i64>,
}

/// The notes `scope` can see that are not soft-deleted and not index notes
/// ([`INDEX_TAG`]), newest first, with the linked notes among them the
/// scope can see (for [`Note::superseded_seen`]).
fn live_notes(
    conn: &rusqlite::Connection,
    scope: &ReadScope,
) -> UaResult<(Vec<Note>, std::collections::HashSet<String>)> {
    let (pred, mut p) = (MEMORY_SCOPE_M, scope.binds());
    let sql = format!(
        "SELECT {NOTE_COLS} FROM memory m \
         WHERE {pred} AND NOT EXISTS (SELECT 1 FROM json_each(m.tags) WHERE value = ?) \
         AND NOT EXISTS (SELECT 1 FROM json_each(m.tags) WHERE value = ?) \
         ORDER BY m.updated_at DESC, m.seq DESC"
    );
    p.push(rusqlite::types::Value::Text(DELETED_TAG.into()));
    p.push(rusqlite::types::Value::Text(INDEX_TAG.into()));
    let mut stmt = conn.prepare(&sql)?;
    let notes: Vec<Note> =
        stmt.query_map(rusqlite::params_from_iter(p), Note::from_row)?.collect::<Result<_, _>>()?;
    let linked: Vec<String> = notes.iter().flat_map(Note::linked_ids).collect();
    let seen = note::visible_ids(conn, scope, &linked)?;
    Ok((notes, seen))
}

/// The live notes `scope` can see that look superseded, low-salience, or
/// old and never accessed, most reasons first.
/// `cfg.clock` dates the age cutoff.
pub async fn prune_candidates(db: &Db, cfg: &Config, scope: &ReadScope, a: PruneRequest) -> UaResult<Value> {
    let threshold = a.salience_threshold.unwrap_or(0.3);
    let max_age = a.max_age_days.unwrap_or(30.0);
    if !threshold.is_finite() || !max_age.is_finite() {
        return Err(UaError::invalid("salience_threshold and max_age_days must be finite numbers"));
    }
    let limit = a.limit.unwrap_or(50).max(0) as usize;
    let cutoff = days_ago(&cfg.clock, max_age);
    let scope = scope.clone();
    db.read_async(move |c| {
        let mut candidates: Vec<(usize, f64, Value)> = Vec::new();
        let (notes, seen) = live_notes(c, &scope)?;
        for n in notes {
            let mut reasons = Vec::new();
            // A replacement the caller cannot see is no replacement.
            let superseded_by = n.superseded_by.clone().filter(|_| n.superseded_seen(&seen));
            if superseded_by.is_some() {
                reasons.push("superseded");
            }
            if n.salience < threshold {
                reasons.push("low_salience");
            }
            if n.updated_at < cutoff && n.access_count == 0 && n.salience <= 0.5 {
                reasons.push("decayed_unused");
            }
            if reasons.is_empty() {
                continue;
            }
            candidates.push((
                reasons.len(),
                n.salience,
                json!({
                    "id": n.id,
                    "title": n.title,
                    "tags": n.tags,
                    "author": n.author,
                    "updated_at": n.updated_at,
                    "salience": n.salience,
                    "access_count": n.access_count,
                    "superseded_by": superseded_by,
                    "reasons": reasons,
                }),
            ));
        }
        // Most reasons first, then lowest salience.
        candidates
            .sort_by(|x, y| y.0.cmp(&x.0).then(x.1.partial_cmp(&y.1).unwrap_or(std::cmp::Ordering::Equal)));
        let total = candidates.len();
        let out: Vec<Value> = candidates.into_iter().take(limit).map(|(_, _, v)| v).collect();
        Ok(json!({
            "candidate_count": total,
            "returned_count": out.len(),
            "salience_threshold": threshold,
            "max_age_days": max_age,
            "candidates": out,
        }))
    })
    .await
}

/// Thresholds for [`recall_maintenance`]. The `recall_maintenance` tool
/// documents each field for agents.
#[derive(Debug, Clone)]
pub struct MaintenanceRequest {
    /// Must stay true: this pass only reports.
    pub dry_run: bool,
    /// Notes not updated for this many days, never recalled and with salience
    /// at most 0.5 are stale. Default 120.
    pub stale_days: Option<f64>,
    /// Notes whose stated confidence is below this are flagged. Default 0.35.
    pub confidence_floor: Option<f64>,
    /// Most entries per list. Default 100.
    pub limit: Option<i64>,
}

fn candidate(n: &Note, reason: &str) -> Value {
    json!({
        "id": n.id,
        "title": n.title,
        "tags": n.tags,
        "author": n.author,
        "updated_at": n.updated_at,
        "salience": n.salience,
        "confidence": n.confidence,
        "recalled_count": n.recalled_count,
        "reason": reason,
    })
}

/// Maximum number of [`BACKFILL_BATCH`]-sized batches processed in a single
/// `recall_maintenance` / [`backfill_embeddings`] pass (8 batches × 8 notes =
/// 64 notes), so one maintenance call cannot stall by re-embedding an entire
/// corpus after a vector-identity change.
pub const MAX_BACKFILL_BATCHES_PER_PASS: usize = 8;

/// Maximum number of live-note rows the discovery scan of one pass inspects
/// in one organization, whether or not it finds stale work. On a corpus whose
/// vectors are all fresh the scan used to read the whole organization on every
/// tick; with this budget a pass stops, saves its cursor and reports where the
/// next pass resumes, so a 10,000-note organization is covered in about ten
/// passes instead of one long read.
pub const MAX_SCAN_ROWS_PER_PASS: usize = 1024;
/// Most rows one discovery read inspects before it releases its reader lease.
/// A pass makes several short reads rather than one long one.
const SCAN_ROWS_PER_LEASE: usize = 256;
/// Rows per page query. Each page costs one page query and at most one
/// batched chunk-totals query ([`CHUNK_TOTALS_SQL`]).
const SCAN_PAGE_ROWS: usize = 64;

/// Per-pass work limits for [`backfill_embeddings_budgeted`]. `None` means
/// unbounded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackfillBudget {
    /// Most embedding batches (up to [`BACKFILL_BATCH`] notes each) a pass
    /// attempts.
    pub max_batches: Option<usize>,
    /// Most live-note rows the discovery scan inspects in a pass.
    pub max_rows_scanned: Option<usize>,
}

impl BackfillBudget {
    /// The budget of the background worker and `recall_maintenance`:
    /// [`MAX_BACKFILL_BATCHES_PER_PASS`] batches and
    /// [`MAX_SCAN_ROWS_PER_PASS`] scanned rows.
    pub const PER_PASS: Self = Self {
        max_batches: Some(MAX_BACKFILL_BATCHES_PER_PASS),
        max_rows_scanned: Some(MAX_SCAN_ROWS_PER_PASS),
    };
    /// Run until the end of the organization's notes.
    pub const UNBOUNDED: Self = Self { max_batches: None, max_rows_scanned: None };
}

/// Cooldown before retrying a note that failed to embed with a runtime error
/// for the same `(identity, content_sha)`. Measured on `Config.clock` so tests
/// can advance time deterministically; editing the note (new `content_sha`) or
/// changing the active vector identity bypasses the cooldown immediately.
const FAILED_NOTE_COOLDOWN_MS: i64 = 15 * 60 * 1000;
/// Base and maximum exponential backoff delays after HTTP 401/403
/// (`auth_refused`) in background backfill (1m → 2m → 4m → … → 60m), measured
/// on `Config.clock` so a revoked API key never keeps sending bearer tokens
/// every minute.
const AUTH_BACKOFF_BASE_MS: i64 = 60_000;
const AUTH_BACKOFF_MAX_MS: i64 = 60 * 60 * 1000;
/// Per-note chunk freshness: how many chunk rows the note has, and how many
/// match `(identity, content_sha)`. Run once per live note by
/// `embedding_freshness_counts`; the backfill scan uses the batched
/// [`CHUNK_TOTALS_SQL`] instead.
///
/// The unary `+` on `org_id` keeps SQLite off `idx_memory_chunks_org_model`.
/// Without table statistics the planner prefers that index for
/// `org_id = ? AND note_id = ?`, which reads every chunk row of the
/// organization for each note: a full backfill scan became O(notes × chunks)
/// and kept an idle `ua serve` at a full core. Leading on the
/// `(note_id, idx)` primary key makes it one short range per note; `org_id`
/// is still checked on each row.
pub(crate) const CHUNK_FRESHNESS_SQL: &str = "SELECT COUNT(*), \
        COALESCE(SUM(CASE WHEN model = ?3 AND content_sha = ?4 THEN 1 ELSE 0 END), 0) \
     FROM memory_chunks \
     WHERE +org_id = ?1 AND note_id = ?2";
/// Chunk rows of a page of notes (`?2`, a JSON array of note ids) in
/// organization `?1`, counted per `(note, model, content_sha)`. The backfill
/// scan runs it once per page instead of [`CHUNK_FRESHNESS_SQL`] once per
/// note, and compares each group with the note's expected identity and
/// fingerprint in Rust. `+org_id` keeps it on the `(note_id, idx)` primary
/// key, as in [`CHUNK_FRESHNESS_SQL`].
pub(crate) const CHUNK_TOTALS_SQL: &str = "SELECT note_id, model, content_sha, COUNT(*) \
     FROM memory_chunks \
     WHERE +org_id = ?1 AND note_id IN (SELECT value FROM json_each(?2)) \
     GROUP BY note_id, model, content_sha";
/// One page of the backfill scan: live notes of `?1` after `memory.seq` `?2`,
/// in `seq` order, with their single vector's identity and fingerprint.
/// Unscoped on purpose: a hub job writing vectors on no caller's behalf
/// embeds every visibility.
const SCAN_PAGE_SQL: &str = "SELECT m.seq, m.id, m.title, m.content, e.model, e.content_sha \
     FROM memory m \
     LEFT JOIN memory_embeddings e ON e.note_id = m.id AND e.org_id = m.org_id \
     WHERE m.org_id = ?1 \
       AND m.seq > ?2 \
       AND m.superseded_by IS NULL \
       AND NOT EXISTS (SELECT 1 FROM json_each(m.tags) WHERE value = ?3) \
       AND NOT EXISTS (SELECT 1 FROM json_each(m.tags) WHERE value = ?5) \
     ORDER BY m.seq ASC \
     LIMIT ?4";
const MAX_TRACKED_CURSORS: usize = 4096;
const MAX_TRACKED_FAILURES: usize = 8192;
const MAX_TRACKED_AUTH_BACKOFFS: usize = 4096;

type CursorKey = (u64, String, String);
type FailedKey = (u64, String, String);
type FailedEntry = (String, String, i64);
type AuthBackoffKey = (u64, String);

#[derive(Clone)]
struct AuthBackoffEntry {
    target: String,
    identity: String,
    failures: u32,
    recorded_ms: i64,
    next_retry_ms: i64,
}

fn cursor_map() -> &'static Mutex<HashMap<CursorKey, i64>> {
    static MAP: OnceLock<Mutex<HashMap<CursorKey, i64>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn failed_map() -> &'static Mutex<HashMap<FailedKey, FailedEntry>> {
    static MAP: OnceLock<Mutex<HashMap<FailedKey, FailedEntry>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn auth_backoff_map() -> &'static Mutex<HashMap<AuthBackoffKey, AuthBackoffEntry>> {
    static MAP: OnceLock<Mutex<HashMap<AuthBackoffKey, AuthBackoffEntry>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn auth_backoff_target(cfg: &Config) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}",
        cfg.memory.embedder.trim().to_ascii_lowercase(),
        cfg.embed_model.trim(),
        cfg.memory.ollama_url.trim(),
        cfg.memory.ollama_model.trim(),
        cfg.memory.openai_compat_url.as_deref().unwrap_or("").trim(),
        cfg.memory.openai_compat_model.as_deref().unwrap_or("").trim(),
    )
}

fn active_auth_backoff(db_id: u64, org: &str, target: &str, now_ms: i64) -> Option<String> {
    let m = auth_backoff_map().lock().ok()?;
    let entry = m.get(&(db_id, org.to_string()))?;
    if entry.target == target && now_ms >= entry.recorded_ms && now_ms < entry.next_retry_ms {
        Some(entry.identity.clone())
    } else {
        None
    }
}

fn record_auth_refused(db_id: u64, org: &str, target: &str, identity: &str, clock: Clock) {
    let now_ms = clock.now_ms();
    if let Ok(mut m) = auth_backoff_map().lock() {
        let key = (db_id, org.to_string());
        if m.len() >= MAX_TRACKED_AUTH_BACKOFFS && !m.contains_key(&key) {
            m.retain(|_, e| now_ms >= e.recorded_ms && now_ms < e.next_retry_ms);
            if m.len() >= MAX_TRACKED_AUTH_BACKOFFS {
                m.clear();
            }
        }
        let failures = m.get(&key).filter(|e| e.target == target).map_or(1, |e| e.failures.saturating_add(1));
        let shift = failures.saturating_sub(1).min(10);
        let delay_ms = AUTH_BACKOFF_BASE_MS.saturating_mul(1i64 << shift).min(AUTH_BACKOFF_MAX_MS);
        m.insert(
            key,
            AuthBackoffEntry {
                target: target.to_string(),
                identity: identity.to_string(),
                failures,
                recorded_ms: now_ms,
                next_retry_ms: now_ms.saturating_add(delay_ms),
            },
        );
    }
}

fn clear_auth_refused(db_id: u64, org: &str) {
    if let Ok(mut m) = auth_backoff_map().lock() {
        m.remove(&(db_id, org.to_string()));
    }
}

fn load_cursor(db_id: u64, org: &str, identity: &str) -> i64 {
    cursor_map()
        .lock()
        .ok()
        .and_then(|m| m.get(&(db_id, org.to_string(), identity.to_string())).copied())
        .unwrap_or(0)
}

fn save_cursor(db_id: u64, org: &str, identity: &str, cursor: i64) {
    if let Ok(mut m) = cursor_map().lock() {
        let key = (db_id, org.to_string(), identity.to_string());
        if cursor <= 0 {
            m.remove(&key);
        } else {
            if m.len() >= MAX_TRACKED_CURSORS && !m.contains_key(&key) {
                m.clear();
            }
            m.insert(key, cursor);
        }
    }
}

fn cooldown_active(now_ms: i64, recorded_ms: i64) -> bool {
    now_ms >= recorded_ms && (now_ms - recorded_ms) < FAILED_NOTE_COOLDOWN_MS
}

fn is_in_failed_cooldown(
    db_id: u64,
    org: &str,
    note_id: &str,
    identity: &str,
    sha: &str,
    now_ms: i64,
) -> bool {
    let Ok(m) = failed_map().lock() else { return false };
    let Some((f_id, f_sha, at_ms)) = m.get(&(db_id, org.to_string(), note_id.to_string())) else {
        return false;
    };
    f_id == identity && f_sha == sha && cooldown_active(now_ms, *at_ms)
}

fn record_failed_note(db_id: u64, org: &str, note_id: &str, identity: &str, sha: &str, clock: Clock) {
    let now_ms = clock.now_ms();
    if let Ok(mut m) = failed_map().lock() {
        if m.len() >= MAX_TRACKED_FAILURES {
            m.retain(|_, (_, _, at_ms)| cooldown_active(now_ms, *at_ms));
            if m.len() >= MAX_TRACKED_FAILURES {
                m.clear();
            }
        }
        m.insert(
            (db_id, org.to_string(), note_id.to_string()),
            (identity.to_string(), sha.to_string(), now_ms),
        );
    }
}

fn clear_failed_note(db_id: u64, org: &str, note_id: &str) {
    if let Ok(mut m) = failed_map().lock() {
        m.remove(&(db_id, org.to_string(), note_id.to_string()));
    }
}

/// Summary of one [`backfill_embeddings`] pass over an organization.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackfillReport {
    /// Active canonical vector identity (`backend:model@revision`).
    pub identity: String,
    /// False when the configured embedder is unavailable (no vectors written).
    pub available: bool,
    /// Live notes whose single vector and chunks were written by this pass.
    pub notes_embedded: usize,
    /// Total chunk rows written across those notes.
    pub chunks_written: usize,
    /// Number of bounded write batches (at most [`BACKFILL_BATCH`] notes each).
    pub batches: usize,
    /// Notes whose embedding failed with a runtime error.
    pub failed: usize,
    /// True when the pass stopped early because the embedder reported
    /// `model_acquisition`, `auth_refused`, or `disabled`.
    pub stopped_unavailable: bool,
    /// True when the pass stopped or was skipped because the embedder refused
    /// authentication (HTTP 401/403) and is in exponential backoff.
    pub stopped_auth_refused: bool,
    /// True when the pass stopped before the end of the organization's notes
    /// with work possibly left: it reached the batch cap with a stale note
    /// waiting, or its scan budget ran out. A later pass resumes at `cursor`.
    pub has_more: bool,
    /// Live-note rows the discovery scan read (at most the budget's
    /// `max_rows_scanned`).
    pub rows_scanned: usize,
    /// Read statements the discovery scan ran: one per page of notes, plus one
    /// batched chunk lookup for each page holding a note whose single vector
    /// is fresh.
    pub scan_statements: usize,
    /// True when the pass stopped because its scan budget ran out, whether or
    /// not it found stale notes.
    pub scan_limited: bool,
    /// True when the scan read past the organization's last live note; the
    /// next pass starts from the beginning.
    pub reached_end: bool,
    /// The continuation cursor: the next pass inspects only notes with a
    /// `memory.seq` above it. `None` when the pass reached the end or did not
    /// scan.
    pub cursor: Option<i64>,
}

impl BackfillReport {
    pub fn to_json(&self) -> Value {
        json!({
            "identity": self.identity,
            "available": self.available,
            "notes_embedded": self.notes_embedded,
            "chunks_written": self.chunks_written,
            "batches": self.batches,
            "failed": self.failed,
            "stopped_unavailable": self.stopped_unavailable,
            "stopped_auth_refused": self.stopped_auth_refused,
            "has_more": self.has_more,
            "rows_scanned": self.rows_scanned,
            "scan_statements": self.scan_statements,
            "scan_limited": self.scan_limited,
            "reached_end": self.reached_end,
            "cursor": self.cursor,
        })
    }
}

struct PendingNote {
    seq: i64,
    id: String,
    title: Option<String>,
    content: String,
    sha: String,
}

struct ScanRow {
    seq: i64,
    id: String,
    title: Option<String>,
    content: String,
    emb_model: Option<String>,
    emb_sha: Option<String>,
}

struct EmbeddedNote {
    id: String,
    expected_sha: String,
    single: Vec<f32>,
    chunks: Vec<Vec<f32>>,
}

/// What one discovery read found.
struct ScanStep {
    /// Stale notes to embed, in `seq` order (at most [`BACKFILL_BATCH`]).
    pending: Vec<PendingNote>,
    /// `seq` of the last row inspected (the input cursor when none was).
    cursor: i64,
    /// Every live note after the input cursor was inspected.
    reached_end: bool,
    /// Rows the page queries returned.
    rows: usize,
    /// Statements run (page queries and chunk lookups).
    statements: usize,
}

/// The rows of one page with each note's fingerprint (`content_sha` of its
/// embedded text) and whether its single vector and every expected chunk are
/// fresh for `identity`. Chunk totals come from one [`CHUNK_TOTALS_SQL`]
/// lookup by organization and note id, for the notes whose single vector is
/// fresh (a stale single vector makes the note stale whatever its chunks).
fn page_freshness(
    chunk_stmt: &mut rusqlite::CachedStatement<'_>,
    org: &str,
    identity: &str,
    rows: Vec<ScanRow>,
    statements: &mut usize,
) -> UaResult<Vec<(ScanRow, String, bool)>> {
    let mut out: Vec<(ScanRow, String, bool)> = Vec::with_capacity(rows.len());
    // note id -> (index in `out`, expected chunk count)
    let mut want: HashMap<String, (usize, i64)> = HashMap::new();
    for row in rows {
        let text = embed_text(row.title.as_deref(), &row.content);
        let sha = text_sha(&text);
        let single_fresh =
            row.emb_model.as_deref() == Some(identity) && row.emb_sha.as_deref() == Some(sha.as_str());
        if single_fresh {
            want.insert(row.id.clone(), (out.len(), chunks::chunk_text(&text).len() as i64));
        }
        out.push((row, sha, false));
    }
    if want.is_empty() {
        return Ok(out);
    }
    let ids = Value::from(want.keys().map(|k| Value::from(k.as_str())).collect::<Vec<_>>()).to_string();
    // note id -> (all chunk rows, rows matching identity and fingerprint)
    let mut totals: HashMap<String, (i64, i64)> = HashMap::new();
    *statements += 1;
    let groups = chunk_stmt.query_map(params![org, ids], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?))
    })?;
    for g in groups {
        let (note_id, model, sha, n) = g?;
        let Some(&(i, _)) = want.get(&note_id) else { continue };
        let t = totals.entry(note_id).or_default();
        t.0 += n;
        if model == identity && sha == out[i].1 {
            t.1 += n;
        }
    }
    for (note_id, (i, expected)) in want {
        let (total, fresh) = totals.get(&note_id).copied().unwrap_or((0, 0));
        out[i].2 = total == expected && fresh == expected;
    }
    Ok(out)
}

/// Inspect at most `max_rows` live notes of `org` with `seq > cursor`, in
/// `seq` order, and collect up to [`BACKFILL_BATCH`] whose single vector or
/// chunk vectors are missing or stale for `identity`, skipping notes in
/// per-`(identity, content_sha)` failure cooldown. One call is one short
/// reader lease. The returned cursor is past every row inspected, fresh or
/// not; `reached_end` is set only when no live note after it remains.
fn next_stale_batch(
    conn: &rusqlite::Connection,
    db_id: u64,
    org: &str,
    identity: &str,
    cursor: i64,
    now_ms: i64,
    max_rows: usize,
) -> UaResult<ScanStep> {
    let mut step = ScanStep { pending: Vec::new(), cursor, reached_end: false, rows: 0, statements: 0 };
    let mut page_stmt = conn.prepare_cached(SCAN_PAGE_SQL)?;
    let mut chunk_stmt = conn.prepare_cached(CHUNK_TOTALS_SQL)?;

    while step.pending.len() < BACKFILL_BATCH && step.rows < max_rows {
        let limit = (max_rows - step.rows).min(SCAN_PAGE_ROWS);
        let rows: Vec<ScanRow> = page_stmt
            .query_map(params![org, step.cursor, DELETED_TAG, limit as i64, INDEX_TAG], |r| {
                Ok(ScanRow {
                    seq: r.get(0)?,
                    id: r.get(1)?,
                    title: r.get(2)?,
                    content: r.get(3)?,
                    emb_model: r.get(4)?,
                    emb_sha: r.get(5)?,
                })
            })?
            .collect::<Result<_, _>>()?;
        step.statements += 1;
        step.rows += rows.len();
        let fetched = rows.len();
        let mut inspected = 0usize;
        for (row, sha, fresh) in page_freshness(&mut chunk_stmt, org, identity, rows, &mut step.statements)? {
            step.cursor = row.seq;
            inspected += 1;
            if !fresh && !is_in_failed_cooldown(db_id, org, &row.id, identity, &sha, now_ms) {
                step.pending.push(PendingNote {
                    seq: row.seq,
                    id: row.id,
                    title: row.title,
                    content: row.content,
                    sha,
                });
                if step.pending.len() == BACKFILL_BATCH {
                    break;
                }
            }
        }
        if fetched < limit {
            // A short page is the last one; it is the end only if every row
            // on it was inspected.
            step.reached_end = inspected == fetched;
            break;
        }
    }
    Ok(step)
}

/// Backfill missing or stale single vectors and chunk vectors for live notes
/// in organization `org` within [`BackfillBudget::PER_PASS`]: at most
/// [`MAX_BACKFILL_BATCHES_PER_PASS`] write batches of [`BACKFILL_BATCH`] (8)
/// notes and at most [`MAX_SCAN_ROWS_PER_PASS`] scanned rows, so one call can
/// neither re-embed nor read an unbounded corpus. Keeps a per-org cursor
/// across passes and places runtime-failing notes on a per-`(identity,
/// content_sha)` cooldown so persistently failing notes never starve later
/// notes. Embeddings are computed outside any database lock, and each write
/// re-verifies the note's text hash before storing.
pub async fn backfill_embeddings(db: &Db, cfg: &Config, org: &str) -> UaResult<BackfillReport> {
    backfill_embeddings_budgeted(db, cfg, org, BackfillBudget::PER_PASS).await
}

/// Same as [`backfill_embeddings`] with an explicit optional batch cap and
/// the default scan budget ([`MAX_SCAN_ROWS_PER_PASS`]); `None` runs until
/// the end of the organization's notes with no scan budget either.
pub async fn backfill_embeddings_capped(
    db: &Db,
    cfg: &Config,
    org: &str,
    max_batches: Option<usize>,
) -> UaResult<BackfillReport> {
    let budget = match max_batches {
        Some(n) => BackfillBudget { max_batches: Some(n), max_rows_scanned: Some(MAX_SCAN_ROWS_PER_PASS) },
        None => BackfillBudget::UNBOUNDED,
    };
    backfill_embeddings_budgeted(db, cfg, org, budget).await
}

/// One backfill pass over organization `org` within `budget`. The discovery
/// scan reads in short leases of at most [`SCAN_ROWS_PER_LEASE`] rows,
/// advances its cursor past every row it inspects, and stops at the end of
/// the organization's notes (`reached_end`, cursor reset), when the row
/// budget runs out (`scan_limited`, cursor kept, even if no stale note was
/// found), or when the batch cap is reached with a stale note waiting
/// (`has_more`, cursor just before that note).
pub async fn backfill_embeddings_budgeted(
    db: &Db,
    cfg: &Config,
    org: &str,
    budget: BackfillBudget,
) -> UaResult<BackfillReport> {
    let db_id = db.instance_id();
    let backoff_target = auth_backoff_target(cfg);
    if let Some(identity) = active_auth_backoff(db_id, org, &backoff_target, cfg.clock.now_ms()) {
        return Ok(BackfillReport {
            identity,
            available: false,
            stopped_unavailable: true,
            stopped_auth_refused: true,
            ..Default::default()
        });
    }

    let embedder = embedder_for_org(db, cfg, org).await;
    let identity = embedder.identity();
    let mut report =
        BackfillReport { identity: identity.clone(), available: embedder.available(), ..Default::default() };
    if !embedder.available() {
        return Ok(report);
    }

    let mut cursor: i64 = load_cursor(db_id, org, &identity);
    let mut batches_attempted: usize = 0;
    loop {
        let lease_rows = match budget.max_rows_scanned {
            Some(max) => {
                let left = max.saturating_sub(report.rows_scanned);
                if left == 0 {
                    report.scan_limited = true;
                    report.has_more = true;
                    break;
                }
                left.min(SCAN_ROWS_PER_LEASE)
            }
            None => SCAN_ROWS_PER_LEASE,
        };
        let (org_r, id_r, now_ms) = (org.to_string(), identity.clone(), cfg.clock.now_ms());
        let step = db
            .read_async(move |c| next_stale_batch(c, db_id, &org_r, &id_r, cursor, now_ms, lease_rows))
            .await?;
        report.rows_scanned += step.rows;
        report.scan_statements += step.statements;
        let batch = step.pending;
        let Some(first_seq) = batch.first().map(|n| n.seq) else {
            // Nothing stale in this lease: keep going from past it.
            cursor = step.cursor;
            if step.reached_end {
                report.reached_end = true;
                break;
            }
            continue;
        };
        if let Some(cap) = budget.max_batches
            && batches_attempted >= cap
        {
            // Resume at the waiting stale note, past the fresh rows before it.
            cursor = first_seq - 1;
            report.has_more = true;
            break;
        }
        batches_attempted += 1;
        report.batches += 1;

        let mut embedded: Vec<EmbeddedNote> = Vec::new();
        for note in batch {
            let e = embedder.clone();
            let (title, content) = (note.title, note.content);
            match blocking(move || Ok(embed::embed_note(&*e, title.as_deref(), &content))).await? {
                Ok((single, chunks)) => {
                    clear_failed_note(db_id, org, &note.id);
                    clear_auth_refused(db_id, org);
                    embedded.push(EmbeddedNote { id: note.id, expected_sha: note.sha, single, chunks });
                }
                Err(err) if err.category == "auth_refused" => {
                    tracing::warn!(
                        category = err.category,
                        error = %err.message,
                        org = %org,
                        "memory backfill: embedder authentication refused; backing off"
                    );
                    record_auth_refused(db_id, org, &backoff_target, &identity, cfg.clock);
                    report.stopped_unavailable = true;
                    report.stopped_auth_refused = true;
                    break;
                }
                Err(err) if matches!(err.category, "disabled" | "model_acquisition") => {
                    tracing::debug!(
                        category = err.category,
                        error = %err.message,
                        "memory backfill: embedder unavailable; stopping pass"
                    );
                    report.stopped_unavailable = true;
                    break;
                }
                Err(err) => {
                    tracing::debug!(
                        category = err.category,
                        error = %err.message,
                        note_id = %note.id,
                        "memory backfill: note embed failed"
                    );
                    record_failed_note(db_id, org, &note.id, &identity, &note.sha, cfg.clock);
                    report.failed += 1;
                }
            }
        }

        if !embedded.is_empty() {
            let (org_w, id_w, clock) = (org.to_string(), identity.clone(), cfg.clock);
            let (written_notes, written_chunks) = db
                .write_async(move |tx| {
                    // Read inside the write, so vector timestamps follow commit order.
                    let ts = clock.now();
                    let mut notes_n = 0usize;
                    let mut chunks_n = 0usize;
                    let mut seen_ids: HashMap<String, ()> = HashMap::new();
                    for item in embedded {
                        if seen_ids.insert(item.id.clone(), ()).is_some() {
                            continue;
                        }
                        // A hub job writing vectors, on no caller's behalf.
                        if let Some(n) = fetch_unscoped(tx, &org_w, &item.id)?
                            && !n.is_deleted()
                            && n.superseded_by.is_none()
                            && text_sha(&embed_text(n.title.as_deref(), &n.content)) == item.expected_sha
                        {
                            embed::store_vector(
                                tx,
                                &org_w,
                                &item.id,
                                &id_w,
                                &item.single,
                                &item.expected_sha,
                                &ts,
                            )?;
                            chunks_n += embed::store_chunks(
                                tx,
                                &org_w,
                                &item.id,
                                &id_w,
                                &item.chunks,
                                &item.expected_sha,
                            )?;
                            notes_n += 1;
                        }
                    }
                    Ok((notes_n, chunks_n))
                })
                .await?;
            report.notes_embedded += written_notes;
            report.chunks_written += written_chunks;
        }

        if report.stopped_unavailable {
            // Retry this batch's unwritten notes on the next pass.
            cursor = first_seq - 1;
            break;
        }
        cursor = step.cursor;
        if step.reached_end {
            report.reached_end = true;
            break;
        }
    }

    if report.reached_end {
        save_cursor(db_id, org, &identity, 0);
    } else {
        save_cursor(db_id, org, &identity, cursor);
        report.cursor = Some(cursor);
    }
    Ok(report)
}

/// Freshness breakdown of live memory notes for an organization, computed
/// without network calls or model loading (for `system_doctor`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EmbeddingCounts {
    /// Live (non-deleted, non-superseded) notes in the organization.
    pub live_notes: i64,
    /// Live notes whose single vector and every expected chunk vector match
    /// both the active vector identity and the note's current `content_sha`.
    pub fresh_embedded: i64,
    /// Live notes that have a `memory_embeddings` row, but it is stale
    /// (imported, wrong identity, mismatched `content_sha`, or missing/stale
    /// chunks) and therefore excluded from semantic scoring.
    pub stale_embedded: i64,
}

/// Count live notes, fresh (scorable) embeddings, and stale embeddings for
/// organization `org` against the exact `active_identity` that semantic search
/// uses for that organization (`None` when no embedder is available for `org`).
/// Never loads a model or touches the network.
pub fn embedding_freshness_counts(
    conn: &rusqlite::Connection,
    org: &str,
    active_identity: Option<&str>,
) -> UaResult<EmbeddingCounts> {
    let mut counts = EmbeddingCounts::default();
    let mut stmt = conn.prepare(
        "SELECT m.id, m.title, m.content, e.model, e.content_sha \
         FROM memory m \
         LEFT JOIN memory_embeddings e ON e.note_id = m.id AND e.org_id = m.org_id \
         WHERE m.org_id = ?1 \
           AND m.superseded_by IS NULL \
           AND NOT EXISTS (SELECT 1 FROM json_each(m.tags) WHERE value = ?2) \
           AND NOT EXISTS (SELECT 1 FROM json_each(m.tags) WHERE value = ?3)",
    )?;
    let mut chunk_stmt = conn.prepare(CHUNK_FRESHNESS_SQL)?;
    let rows = stmt.query_map(params![org, DELETED_TAG, INDEX_TAG], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Option<String>>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, Option<String>>(3)?,
            r.get::<_, Option<String>>(4)?,
        ))
    })?;
    for row in rows {
        let (id, title, content, emb_model, emb_sha) = row?;
        counts.live_notes += 1;
        let Some(model) = emb_model else {
            continue;
        };
        let Some(want) = active_identity else {
            counts.stale_embedded += 1;
            continue;
        };
        let text = embed_text(title.as_deref(), &content);
        let sha = text_sha(&text);
        let single_fresh = model == want && emb_sha.as_deref() == Some(sha.as_str());
        if !single_fresh {
            counts.stale_embedded += 1;
            continue;
        }
        let expected_chunks = chunks::chunk_text(&text).len() as i64;
        let (total_chunks, fresh_chunks): (i64, i64) =
            chunk_stmt.query_row(params![org, &id, want, &sha], |r| Ok((r.get(0)?, r.get(1)?)))?;
        if total_chunks == expected_chunks && fresh_chunks == expected_chunks {
            counts.fresh_embedded += 1;
        } else {
            counts.stale_embedded += 1;
        }
    }
    Ok(counts)
}

/// Run one bounded backfill step across every active organization, resolving
/// each organization's embedder independently (honoring its own
/// `orgs.allow_remote_embedder` setting) and never touching suspended orgs.
/// Each organization gets `max_batches_per_org` batches and
/// [`MAX_SCAN_ROWS_PER_PASS`] scanned rows.
pub async fn backfill_all_orgs_step(
    db: &Db,
    cfg: &Config,
    max_batches_per_org: usize,
) -> UaResult<Vec<(String, BackfillReport)>> {
    let budget = BackfillBudget {
        max_batches: Some(max_batches_per_org),
        max_rows_scanned: Some(MAX_SCAN_ROWS_PER_PASS),
    };
    backfill_all_orgs_step_budgeted(db, cfg, budget).await
}

/// [`backfill_all_orgs_step`] with an explicit per-organization budget. Every
/// active organization gets the whole budget in every step and keeps its own
/// cursor, so one large organization cannot starve the others: a step costs
/// at most one budget per organization, and each organization's scan
/// continues where its previous step stopped.
pub async fn backfill_all_orgs_step_budgeted(
    db: &Db,
    cfg: &Config,
    budget: BackfillBudget,
) -> UaResult<Vec<(String, BackfillReport)>> {
    let orgs: Vec<String> = db
        .read_async(|c| {
            let mut stmt =
                c.prepare("SELECT id FROM orgs WHERE status = 'active' ORDER BY id = ?1 DESC, id")?;
            let rows = stmt.query_map([ua_core::DEFAULT_ORG], |r| r.get::<_, String>(0))?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        })
        .await?;
    let mut reports = Vec::with_capacity(orgs.len());
    for org in orgs {
        let rep = backfill_embeddings_budgeted(db, cfg, &org, budget).await?;
        reports.push((org, rep));
    }
    Ok(reports)
}

/// The stale (old, never recalled, salience <= 0.5) and low-confidence
/// notes `scope` can see, plus a best-effort embedding backfill pass in batches
/// of [`BACKFILL_BATCH`] (8) notes. Refuses `dry_run = false`: it never
/// deletes or modifies any note. `cfg.clock` dates the staleness cutoff.
pub async fn recall_maintenance(
    db: &Db,
    cfg: &Config,
    scope: &ReadScope,
    a: MaintenanceRequest,
) -> UaResult<Value> {
    let org = scope.org.as_str();
    if !a.dry_run {
        return Err(UaError::invalid(
            "recall_maintenance never deletes; it is a report. Review the candidates, then remove specific \
             notes with memory_delete(id=...).",
        ));
    }
    let stale_days = a.stale_days.unwrap_or(120.0);
    let floor = a.confidence_floor.unwrap_or(0.35);
    if !stale_days.is_finite() || !floor.is_finite() {
        return Err(UaError::invalid("stale_days and confidence_floor must be finite numbers"));
    }
    let limit = a.limit.unwrap_or(100).max(0) as usize;
    let cutoff = days_ago(&cfg.clock, stale_days);
    let read_scope = scope.clone();
    let mut out = db
        .read_async(move |c| {
            let (notes, seen) = live_notes(c, &read_scope)?;
            // Unsuperseded, oldest first; a hidden replacement does not count.
            let mut notes: Vec<Note> = notes.into_iter().filter(|n| !n.superseded_seen(&seen)).collect();
            notes.reverse();
            let (mut stale, mut low) = (Vec::new(), Vec::new());
            for n in &notes {
                if n.updated_at < cutoff && n.recalled_count == 0 && n.salience <= 0.5 {
                    stale.push(candidate(n, "stale_unrecalled"));
                }
                if n.confidence.is_some_and(|x| x < floor) {
                    low.push(candidate(n, "low_confidence"));
                }
            }
            Ok(json!({
                "dry_run": true,
                "deletes_nothing": true,
                "stale_days": stale_days,
                "confidence_floor": floor,
                "stale_count": stale.len(),
                "low_confidence_count": low.len(),
                "stale": stale.into_iter().take(limit).collect::<Vec<_>>(),
                "low_confidence": low.into_iter().take(limit).collect::<Vec<_>>(),
                "next_step": "review, then memory_delete(id=...) per note you want gone",
            }))
        })
        .await?;
    let backfill = match backfill_embeddings(db, cfg, org).await {
        Ok(rep) => rep.to_json(),
        Err(e) => {
            tracing::warn!(error = %e, "recall_maintenance: embedding backfill failed");
            json!({ "error": e.to_string() })
        }
    };
    out["embeddings"] = backfill;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use rusqlite::Connection;

    use super::{CHUNK_FRESHNESS_SQL, CHUNK_TOTALS_SQL};
    use crate::embed::{CHUNKS_FOR_NOTES_SQL, DELETE_NOTE_CHUNKS_SQL};
    use crate::schema::CHUNKS_SCHEMA;

    /// The query plan for `sql` (every parameter bound to NULL), one detail
    /// line per step.
    fn plan(conn: &Connection, sql: &str) -> String {
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let nulls = vec![rusqlite::types::Null; stmt.parameter_count()];
        let rows = stmt.query_map(rusqlite::params_from_iter(nulls), |r| r.get::<_, String>(3)).unwrap();
        rows.map(Result::unwrap).collect::<Vec<_>>().join("\n")
    }

    /// The chunk lookups run for every page of the backfill scan (and per
    /// note in `system_doctor`), so each must stay a primary-key range. On an unanalyzed database
    /// SQLite otherwise picks `idx_memory_chunks_org_model` for
    /// `org_id = ? AND note_id = ?` and reads every chunk row of the
    /// organization per note, which kept an idle `ua serve` at a full core.
    #[test]
    fn per_note_chunk_lookups_use_the_primary_key() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE orgs (id TEXT PRIMARY KEY); \
             CREATE TABLE memory (id TEXT PRIMARY KEY, org_id TEXT NOT NULL, seq INTEGER, \
                                  title TEXT, content TEXT NOT NULL DEFAULT ''); \
             CREATE TABLE memory_embeddings (note_id TEXT PRIMARY KEY, org_id TEXT NOT NULL);",
        )
        .unwrap();
        conn.execute_batch(CHUNKS_SCHEMA.sql).unwrap();
        // Many chunks in one organization, as on a real hub.
        conn.execute_batch(
            "INSERT INTO orgs VALUES ('org-a'); \
             WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 199) \
             INSERT INTO memory (id, org_id, seq) SELECT 'note-' || i, 'org-a', i FROM n; \
             INSERT INTO memory_chunks (org_id, note_id, idx, model, dim, embedding, content_sha) \
             SELECT 'org-a', m.id, k.i, 'model-a', 2, x'00000000', 'sha' \
             FROM memory m, (SELECT 0 AS i UNION ALL SELECT 1 UNION ALL SELECT 2) k;",
        )
        .unwrap();

        for (name, sql) in [
            ("chunk freshness", CHUNK_FRESHNESS_SQL),
            ("chunk totals", CHUNK_TOTALS_SQL),
            ("chunk delete", DELETE_NOTE_CHUNKS_SQL),
            ("chunks for notes", CHUNKS_FOR_NOTES_SQL),
        ] {
            let p = plan(&conn, sql);
            assert!(
                !p.contains("idx_memory_chunks_org_model"),
                "{name} scans the organization's chunks:\n{p}"
            );
            assert!(
                p.contains("sqlite_autoindex_memory_chunks_1"),
                "{name} is not a primary-key lookup:\n{p}"
            );
        }

        // The hint changes the plan only: same rows as the unhinted filter.
        let hinted: (i64, i64) = conn
            .query_row(CHUNK_FRESHNESS_SQL, rusqlite::params!["org-a", "note-7", "model-a", "sha"], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!(hinted, (3, 3));
        let other_org: (i64, i64) = conn
            .query_row(CHUNK_FRESHNESS_SQL, rusqlite::params!["org-b", "note-7", "model-a", "sha"], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!(other_org, (0, 0));

        // The batched lookup groups the same rows per note, and only for the
        // organization asked.
        let totals = |org: &str| -> Vec<(String, String, String, i64)> {
            let mut stmt = conn.prepare(CHUNK_TOTALS_SQL).unwrap();
            let rows = stmt
                .query_map(rusqlite::params![org, r#"["note-7","note-8","note-missing"]"#], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })
                .unwrap();
            let mut v: Vec<_> = rows.map(Result::unwrap).collect();
            v.sort();
            v
        };
        let s = |x: &str| x.to_string();
        assert_eq!(
            totals("org-a"),
            vec![(s("note-7"), s("model-a"), s("sha"), 3), (s("note-8"), s("model-a"), s("sha"), 3)]
        );
        assert!(totals("org-b").is_empty());
    }
}
