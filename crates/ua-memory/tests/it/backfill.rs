//! The embedding backfill's discovery scan is bounded per pass: separate
//! budgets for rows scanned and batches embedded, an explicit continuation
//! cursor (also when a pass finds nothing stale), batched chunk freshness,
//! and commit-time validation against the note's current text.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ua_core::Config;
use ua_core::time::Clock;
use ua_memory::{
    BackfillBudget, BackfillReport, EmbedError, Embedder, MAX_BACKFILL_BATCHES_PER_PASS,
    MAX_SCAN_ROWS_PER_PASS, backfill_all_orgs_step, backfill_all_orgs_step_budgeted, backfill_embeddings,
    backfill_embeddings_budgeted, register_embedder, register_remote_embedder,
};
use ua_store::{Db, ledger};

const T0: &str = "2026-01-10T00:00:00+00:00";
const ORG: &str = ua_core::DEFAULT_ORG;

fn db() -> Db {
    let mut parts: Vec<ua_store::Part> = ua_store::schema::parts(&[ledger::SCHEMA, ledger::META_SCHEMA]);
    parts.push(ua_store::org::STORE_PART.into());
    parts.extend(ua_memory::schema_parts().into_iter().map(ua_store::Part::from));
    parts.extend(ua_memory::org_parts());
    Db::open_in_memory(&parts).unwrap()
}

fn cfg(model: &str, ts: &str) -> Config {
    let mut cfg = Config::for_home(std::env::temp_dir());
    cfg.embed_model = model.into();
    cfg.clock = Clock::fixed(ts).unwrap();
    cfg
}

/// An in-process embedder that counts the notes it is asked to embed and can
/// be told to refuse authentication.
struct CountingEmbedder {
    model: String,
    calls: Arc<AtomicUsize>,
    refuse_auth: Arc<AtomicBool>,
}

impl CountingEmbedder {
    fn register(model: &str) -> (Arc<AtomicUsize>, Arc<AtomicBool>) {
        let (calls, refuse_auth) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(false)));
        register_embedder(Arc::new(Self {
            model: model.into(),
            calls: calls.clone(),
            refuse_auth: refuse_auth.clone(),
        }));
        (calls, refuse_auth)
    }
}

impl Embedder for CountingEmbedder {
    fn model(&self) -> &str {
        &self.model
    }
    fn backend(&self) -> &str {
        "local"
    }
    fn revision(&self) -> &str {
        "scan-budget-test"
    }
    fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, EmbedError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.refuse_auth.load(Ordering::SeqCst) {
            return Err(EmbedError::auth_refused("key revoked"));
        }
        Ok(vec![vec![1.0, 0.0]; texts.len()])
    }
}

fn add_org(db: &Db, id: &str, status: &str, allow_remote: bool) {
    let (id, status) = (id.to_string(), status.to_string());
    db.write(move |tx| {
        tx.execute(
            "INSERT INTO orgs (id, slug, display_name, status, allow_remote_embedder, created_at) \
             VALUES (?1, ?1, ?1, ?2, ?3, ?4)",
            rusqlite::params![id, status, allow_remote as i64, T0],
        )?;
        Ok(())
    })
    .unwrap();
}

/// `n` short `org`-visible notes `<prefix>-0` .. `<prefix>-<n-1>`, in `seq`
/// order.
fn add_notes(db: &Db, org: &str, prefix: &str, n: usize) {
    let (org, prefix) = (org.to_string(), prefix.to_string());
    db.write(move |tx| {
        tx.execute(
            "WITH RECURSIVE k(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM k WHERE i + 1 < ?3) \
             INSERT INTO memory (visibility, id, org_id, title, content, tags, created_at, updated_at) \
             SELECT 'org', ?2 || '-' || i, ?1, 'Note ' || i, 'Body of note ' || i, '[]', ?4, ?4 FROM k",
            rusqlite::params![org, prefix, n as i64, T0],
        )?;
        Ok(())
    })
    .unwrap();
}

fn count(db: &Db, sql: &str) -> i64 {
    let sql = sql.to_string();
    db.read(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?)).unwrap()
}

fn only(reports: Vec<(String, BackfillReport)>) -> BackfillReport {
    assert_eq!(reports.len(), 1, "{reports:?}");
    reports.into_iter().next().unwrap().1
}

/// On a 10,000-note organization whose vectors are all fresh, each worker
/// tick reads at most `MAX_SCAN_ROWS_PER_PASS` rows with a handful of
/// statements, embeds nothing, and still moves its cursor past every row it
/// read, so a sparse stale note near the end is reached and embedded within a
/// bounded number of ticks.
#[tokio::test]
async fn all_fresh_corpus_is_scanned_in_bounded_ticks_and_a_late_stale_note_is_found() {
    const NOTES: usize = 10_000;
    let model = "scan-budget-all-fresh";
    let (calls, _) = CountingEmbedder::register(model);
    let db = db();
    let cfg = cfg(model, T0);
    add_notes(&db, ORG, "fresh", NOTES);

    // Make every note fresh in one unbounded pass.
    let warm = backfill_embeddings_budgeted(&db, &cfg, ORG, BackfillBudget::UNBOUNDED).await.unwrap();
    assert_eq!(warm.notes_embedded, NOTES, "{warm:?}");
    assert!(warm.reached_end && warm.cursor.is_none() && !warm.has_more, "{warm:?}");
    let embeds_after_warmup = calls.load(Ordering::SeqCst);

    let ticks_per_sweep = NOTES.div_ceil(MAX_SCAN_ROWS_PER_PASS);
    let mut previous = 0i64;
    for tick in 1..=ticks_per_sweep {
        let rep = only(backfill_all_orgs_step(&db, &cfg, MAX_BACKFILL_BATCHES_PER_PASS).await.unwrap());
        assert_eq!((rep.notes_embedded, rep.batches, rep.failed), (0, 0, 0), "tick {tick}: {rep:?}");
        assert!(rep.rows_scanned <= MAX_SCAN_ROWS_PER_PASS, "tick {tick}: {rep:?}");
        // One page query plus one batched chunk lookup per 64 rows: 32 for a
        // full budget. A per-note chunk lookup would be over a thousand.
        assert!(rep.scan_statements <= 40, "tick {tick}: {rep:?}");
        if tick < ticks_per_sweep {
            assert_eq!(rep.rows_scanned, MAX_SCAN_ROWS_PER_PASS, "tick {tick}: {rep:?}");
            assert!(rep.scan_limited && rep.has_more && !rep.reached_end, "tick {tick}: {rep:?}");
            // `seq` runs 1..=NOTES, so the cursor is exactly the rows read so far.
            let cursor = rep.cursor.expect("a scan-limited tick returns its cursor");
            assert_eq!(cursor, previous + MAX_SCAN_ROWS_PER_PASS as i64, "tick {tick}: {rep:?}");
            previous = cursor;
        } else {
            assert_eq!(rep.rows_scanned, NOTES - previous as usize, "{rep:?}");
            assert!(rep.reached_end && !rep.scan_limited && !rep.has_more, "{rep:?}");
            assert_eq!(rep.cursor, None, "{rep:?}");
        }
    }
    assert_eq!(calls.load(Ordering::SeqCst), embeds_after_warmup, "fresh ticks never call the embedder");

    // The next sweep starts over.
    let rep = only(backfill_all_orgs_step(&db, &cfg, MAX_BACKFILL_BATCHES_PER_PASS).await.unwrap());
    assert_eq!(rep.cursor, Some(MAX_SCAN_ROWS_PER_PASS as i64), "{rep:?}");

    // One stale note near the end: every tick stays bounded and the note is
    // embedded within one sweep.
    db.write(|tx| {
        tx.execute("UPDATE memory SET content = 'Edited near the end' WHERE id = 'fresh-9990'", [])?;
        Ok(())
    })
    .unwrap();
    let mut embedded_on = None;
    for tick in 1..=ticks_per_sweep {
        let rep = only(backfill_all_orgs_step(&db, &cfg, MAX_BACKFILL_BATCHES_PER_PASS).await.unwrap());
        assert!(rep.rows_scanned <= MAX_SCAN_ROWS_PER_PASS, "tick {tick}: {rep:?}");
        if rep.notes_embedded > 0 {
            assert_eq!(rep.notes_embedded, 1, "{rep:?}");
            embedded_on = Some(tick);
            break;
        }
    }
    assert!(embedded_on.is_some(), "the late stale note was never embedded");
    assert_eq!(calls.load(Ordering::SeqCst), embeds_after_warmup + 1);
}

/// A corpus that is all stale (first embedding, then a model change) finishes
/// in passes of at most `MAX_BACKFILL_BATCHES_PER_PASS` batches; later stale
/// rows are never starved, and every vector ends on the new identity.
#[tokio::test]
async fn large_stale_corpus_and_model_change_finish_in_bounded_passes() {
    const NOTES: usize = 300;
    let per_pass = MAX_BACKFILL_BATCHES_PER_PASS * 8;
    let (old_model, new_model) = ("scan-budget-model-old", "scan-budget-model-new");
    CountingEmbedder::register(old_model);
    CountingEmbedder::register(new_model);
    let db = db();
    add_notes(&db, ORG, "stale", NOTES);

    for model in [old_model, new_model] {
        let cfg = cfg(model, T0);
        let mut total = 0usize;
        let mut passes = 0usize;
        loop {
            let rep = backfill_embeddings(&db, &cfg, ORG).await.unwrap();
            passes += 1;
            assert!(rep.notes_embedded <= per_pass, "{model} pass {passes}: {rep:?}");
            assert!(rep.rows_scanned <= MAX_SCAN_ROWS_PER_PASS, "{model} pass {passes}: {rep:?}");
            total += rep.notes_embedded;
            if rep.reached_end {
                break;
            }
            assert!(rep.has_more && rep.cursor.is_some(), "{model} pass {passes}: {rep:?}");
            assert!(passes < 20, "{model}: backfill does not converge");
        }
        assert_eq!(total, NOTES, "{model}");
        assert_eq!(passes, NOTES.div_ceil(per_pass), "{model}");
        let identity = ua_memory::vector_identity("local", model, "scan-budget-test");
        let on_identity =
            count(&db, &format!("SELECT COUNT(*) FROM memory_embeddings WHERE model = '{identity}'"));
        assert_eq!(on_identity, NOTES as i64, "{model}");
        // A further pass finds nothing.
        let rep = backfill_embeddings(&db, &cfg, ORG).await.unwrap();
        assert_eq!(rep.notes_embedded, 0, "{model}: {rep:?}");
        assert!(rep.reached_end, "{model}: {rep:?}");
    }
}

/// Missing or mismatched chunk rows make a long note stale even when its
/// single vector is fresh; the batched lookup sees them per note.
#[tokio::test]
async fn stale_chunks_of_one_note_are_found_by_the_batched_lookup() {
    let model = "scan-budget-chunks";
    CountingEmbedder::register(model);
    let db = db();
    let cfg = cfg(model, T0);
    add_notes(&db, ORG, "short", 20);
    let long = "Chunked paragraph text. ".repeat(400);
    db.write(move |tx| {
        tx.execute(
            "INSERT INTO memory (visibility, id, org_id, title, content, tags, created_at, updated_at) \
             VALUES ('org', 'long-note', ?1, 'Long', ?2, '[]', ?3, ?3)",
            rusqlite::params![ORG, long, T0],
        )?;
        Ok(())
    })
    .unwrap();
    let warm = backfill_embeddings_budgeted(&db, &cfg, ORG, BackfillBudget::UNBOUNDED).await.unwrap();
    assert_eq!(warm.notes_embedded, 21, "{warm:?}");
    let chunks = count(&db, "SELECT COUNT(*) FROM memory_chunks WHERE note_id = 'long-note'");
    assert!(chunks > 1, "the long note is chunked: {chunks}");
    assert_eq!(backfill_embeddings(&db, &cfg, ORG).await.unwrap().notes_embedded, 0);

    // One chunk with a stale fingerprint.
    db.write(|tx| {
        tx.execute(
            "UPDATE memory_chunks SET content_sha = 'stale' WHERE note_id = 'long-note' AND idx = 0",
            [],
        )?;
        Ok(())
    })
    .unwrap();
    let rep = backfill_embeddings(&db, &cfg, ORG).await.unwrap();
    assert_eq!(rep.notes_embedded, 1, "{rep:?}");
    assert_eq!(rep.chunks_written as i64, chunks, "{rep:?}");

    // A missing chunk.
    db.write(|tx| {
        tx.execute("DELETE FROM memory_chunks WHERE note_id = 'long-note' AND idx = 1", [])?;
        Ok(())
    })
    .unwrap();
    let rep = backfill_embeddings(&db, &cfg, ORG).await.unwrap();
    assert_eq!(rep.notes_embedded, 1, "{rep:?}");
    assert_eq!(count(&db, "SELECT COUNT(*) FROM memory_chunks WHERE note_id = 'long-note'"), chunks);
    assert_eq!(backfill_embeddings(&db, &cfg, ORG).await.unwrap().notes_embedded, 0);
}

/// An embedder that edits the note it is embedding, as a concurrent
/// `memory_save` would between the scan and the commit.
struct EditingEmbedder {
    db: Mutex<Option<Db>>,
}

impl Embedder for EditingEmbedder {
    fn model(&self) -> &str {
        "scan-budget-edit-race"
    }
    fn backend(&self) -> &str {
        "local"
    }
    fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, EmbedError> {
        if texts.iter().any(|t| t.contains("EDIT_DURING_EMBED"))
            && let Some(db) = self.db.lock().unwrap().take()
        {
            db.write(|tx| {
                tx.execute("UPDATE memory SET content = 'Edited after the scan' WHERE id = 'racy-0'", [])?;
                Ok(())
            })
            .unwrap();
        }
        Ok(vec![vec![1.0, 0.0]; texts.len()])
    }
}

/// A note edited after the scan read it never gets the vector computed from
/// its old text; the next pass embeds the new text.
#[tokio::test]
async fn an_edit_between_scan_and_commit_never_publishes_a_stale_vector() {
    let db = db();
    register_embedder(Arc::new(EditingEmbedder { db: Mutex::new(Some(db.clone())) }));
    let cfg = cfg("scan-budget-edit-race", T0);
    db.write(|tx| {
        tx.execute(
            "INSERT INTO memory (visibility, id, org_id, title, content, tags, created_at, updated_at) \
             VALUES ('org', 'racy-0', ?1, 'Racy', 'EDIT_DURING_EMBED original', '[]', ?2, ?2)",
            rusqlite::params![ORG, T0],
        )?;
        Ok(())
    })
    .unwrap();

    let first = backfill_embeddings(&db, &cfg, ORG).await.unwrap();
    assert_eq!((first.batches, first.notes_embedded), (1, 0), "{first:?}");
    assert_eq!(count(&db, "SELECT COUNT(*) FROM memory_embeddings WHERE note_id = 'racy-0'"), 0);

    let second = backfill_embeddings(&db, &cfg, ORG).await.unwrap();
    assert_eq!(second.notes_embedded, 1, "the edited text is embedded next: {second:?}");
    let third = backfill_embeddings(&db, &cfg, ORG).await.unwrap();
    assert_eq!(third.notes_embedded, 0, "{third:?}");
}

/// Organizations with different embedder settings each get their own budget
/// and cursor in every step: an organization without remote embedding scans
/// nothing and keeps no vectors, the two that allow it advance side by side,
/// and a suspended organization is never touched.
#[tokio::test]
async fn organizations_advance_independently_under_their_own_settings() {
    struct RemoteEmbedder;
    impl Embedder for RemoteEmbedder {
        fn model(&self) -> &str {
            "scan-budget-remote"
        }
        fn backend(&self) -> &str {
            "openai_compat"
        }
        fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, EmbedError> {
            Ok(vec![vec![0.0, 1.0]; texts.len()])
        }
    }
    register_remote_embedder(Arc::new(RemoteEmbedder));
    let db = db();
    let cfg = cfg("scan-budget-remote", T0);
    add_org(&db, "org-r1", "active", true);
    add_org(&db, "org-r2", "active", true);
    add_org(&db, "org-s", "suspended", true);
    for (org, prefix) in [(ORG, "local"), ("org-r1", "r1"), ("org-r2", "r2"), ("org-s", "sus")] {
        add_notes(&db, org, prefix, 100);
    }

    let budget = BackfillBudget { max_batches: Some(2), max_rows_scanned: Some(40) };
    let mut done = std::collections::HashSet::new();
    let mut steps = 0;
    while done.len() < 2 {
        steps += 1;
        assert!(steps < 50, "remote organizations never finished");
        let reports = backfill_all_orgs_step_budgeted(&db, &cfg, budget).await.unwrap();
        let orgs: Vec<&str> = reports.iter().map(|(o, _)| o.as_str()).collect();
        assert_eq!(orgs, vec![ORG, "org-r1", "org-r2"], "suspended orgs are skipped");
        let local = &reports[0].1;
        assert!(!local.available && local.rows_scanned == 0 && local.notes_embedded == 0, "{local:?}");
        for (org, rep) in &reports[1..] {
            assert!(rep.available, "{org}: {rep:?}");
            assert!(rep.rows_scanned <= 40 && rep.batches <= 2, "{org}: {rep:?}");
            if rep.reached_end {
                done.insert(org.clone());
            } else {
                assert!(rep.notes_embedded > 0 && rep.cursor.is_some(), "{org} advances every step: {rep:?}");
            }
        }
        // Same layout, same budget: the two remote organizations keep pace.
        assert_eq!(reports[1].1.notes_embedded, reports[2].1.notes_embedded, "{reports:?}");
    }
    for (org, want) in [(ORG, 0), ("org-r1", 100), ("org-r2", 100), ("org-s", 0)] {
        let n = count(&db, &format!("SELECT COUNT(*) FROM memory_embeddings WHERE org_id = '{org}'"));
        assert_eq!(n, want, "{org}");
    }
}

/// An auth refusal stops the pass at the first request, the organization is
/// skipped (no scan, no request) until the backoff expires, and the retry
/// resumes at the note that was refused.
#[tokio::test]
async fn auth_refusal_backs_off_without_scanning_and_resumes_at_the_refused_note() {
    let model = "scan-budget-auth";
    let (calls, refuse) = CountingEmbedder::register(model);
    let db = db();
    add_notes(&db, ORG, "auth", 20);
    refuse.store(true, Ordering::SeqCst);

    let r0 = backfill_embeddings(&db, &cfg(model, "2026-01-10T00:00:00+00:00"), ORG).await.unwrap();
    assert!(r0.stopped_auth_refused && r0.stopped_unavailable && !r0.has_more, "{r0:?}");
    assert_eq!((r0.notes_embedded, calls.load(Ordering::SeqCst)), (0, 1), "{r0:?}");
    assert_eq!(r0.cursor, Some(0), "resume at the refused note: {r0:?}");

    let r1 = backfill_embeddings(&db, &cfg(model, "2026-01-10T00:00:30+00:00"), ORG).await.unwrap();
    assert!(r1.stopped_auth_refused && !r1.available, "{r1:?}");
    assert_eq!((r1.rows_scanned, calls.load(Ordering::SeqCst)), (0, 1), "backed off: {r1:?}");

    refuse.store(false, Ordering::SeqCst);
    let r2 = backfill_embeddings(&db, &cfg(model, "2026-01-10T00:01:01+00:00"), ORG).await.unwrap();
    assert_eq!(r2.notes_embedded, 20, "{r2:?}");
    assert!(r2.reached_end && !r2.stopped_auth_refused, "{r2:?}");
}

/// Malformed `memory.tags` written directly to SQLite must never crash the
/// embedding backfill scan: benign non-JSON text is still scanned and
/// embedded, while undecodable text carrying `meta:deleted`, `meta:index`,
/// or `\` fails closed and is skipped (#3228).
#[tokio::test]
async fn backfill_tolerates_malformed_memory_tags_and_fails_closed() {
    let model = "scan-budget-malformed-tags";
    let (_calls, _refuse) = CountingEmbedder::register(model);
    let db = db();
    add_notes(&db, ORG, "mal", 5);
    db.write_async(|tx| {
        for (id, raw) in [
            ("mal-1", "not-json"),
            ("mal-2", "[meta:deleted"),
            ("mal-3", "[meta:index"),
            ("mal-4", r#"["ok", \bad"#),
        ] {
            tx.execute("UPDATE memory SET tags = ?1 WHERE id = ?2", rusqlite::params![raw, id])?;
        }
        Ok(())
    })
    .await
    .unwrap();

    let report = backfill_embeddings(&db, &cfg(model, T0), ORG).await.unwrap();
    assert!(report.reached_end, "{report:?}");
    assert_eq!(report.notes_embedded, 2, "only mal-0 (valid) and mal-1 (benign non-json): {report:?}");

    let embedded: Vec<String> = db
        .read_async(|c| {
            let mut stmt =
                c.prepare("SELECT note_id FROM memory_embeddings WHERE org_id = ?1 ORDER BY note_id")?;
            let rows = stmt
                .query_map(rusqlite::params![ORG], |r| r.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await
        .unwrap();
    assert_eq!(embedded, vec!["mal-0".to_string(), "mal-1".to_string()]);
}
