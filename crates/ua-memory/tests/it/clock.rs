//! Every memory write and report reads the injected clock (`Config.clock`),
//! not the wall clock: save, delete, restore, feedback, version history and
//! both maintenance reports.

use serde_json::{Value, json};
use ua_core::time::Clock;
use ua_core::{ActorKind, Caller, Config, Profile, identity::Transport};
use ua_memory::maintenance::{MaintenanceRequest, PruneRequest};
use ua_memory::save::SaveRequest;
use ua_memory::search::GetRequest;
use ua_memory::{lifecycle, maintenance, save, search};
use ua_store::{Db, ledger};

const T1: &str = "2026-01-10T00:00:00+00:00";
const T2: &str = "2026-02-10T00:00:00+00:00";
const T3: &str = "2026-03-10T00:00:00+00:00";
const T4: &str = "2026-04-10T00:00:00+00:00";

fn db() -> Db {
    let mut parts: Vec<ua_store::Part> = ua_store::schema::parts(&[ledger::SCHEMA, ledger::META_SCHEMA]);
    parts.push(ua_store::org::STORE_PART.into());
    parts.extend(ua_memory::schema_parts().into_iter().map(ua_store::Part::from));
    parts.extend(ua_memory::org_parts());
    Db::open_in_memory(&parts).unwrap()
}

fn at(ts: &str) -> Config {
    let mut cfg = Config::for_home(std::env::temp_dir());
    cfg.embed_model = "lexical-only-clock-test-model".into();
    cfg.clock = Clock::fixed(ts).unwrap();
    cfg
}

fn agent() -> Caller {
    Caller {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

async fn get(db: &Db, cfg: &Config, id: &str, as_of: Option<&str>) -> Value {
    let req = GetRequest {
        id: id.into(),
        as_of: as_of.map(str::to_string),
        include_versions: true,
        count_access: false,
    };
    search::get(db, cfg, &ua_memory::scope::ReadScope::org_only(ua_core::DEFAULT_ORG), req).await.unwrap()
}

async fn put(db: &Db, cfg: &Config, req: SaveRequest) -> String {
    save::save(db, cfg, &agent(), req).await.unwrap()["id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn save_delete_and_restore_stamp_the_injected_clock() {
    let db = db();
    let req = SaveRequest {
        content: "The kiln reached cone six.".into(),
        title: Some("Kiln".into()),
        ..Default::default()
    };
    let id = put(&db, &at(T1), req).await;
    let note = get(&db, &at(T1), &id, None).await;
    assert_eq!((note["created_at"].as_str(), note["updated_at"].as_str()), (Some(T1), Some(T1)), "{note}");

    // An update stamps updated_at, and the captured prior version is
    // recorded at the same instant, not at SQLite's wall clock.
    let req = SaveRequest {
        id: Some(id.clone()),
        content: "The kiln reached cone seven.".into(),
        ..Default::default()
    };
    put(&db, &at(T2), req).await;
    let note = get(&db, &at(T2), &id, None).await;
    assert_eq!(note["created_at"], T1);
    assert_eq!(note["updated_at"], T2);
    assert_eq!(note["versions"][0]["updated_at"], T1, "{note}");
    assert_eq!(note["versions"][0]["recorded_at"], T2, "{note}");

    lifecycle::delete(&db, &at(T3), &agent(), id.clone()).await.unwrap();
    let note = get(&db, &at(T3), &id, None).await;
    assert_eq!(note["updated_at"], T3);
    assert_eq!(note["versions"][0]["recorded_at"], T3, "{note}");

    lifecycle::restore(&db, &at(T4), &agent(), id.clone()).await.unwrap();
    let note = get(&db, &at(T4), &id, None).await;
    assert_eq!(note["updated_at"], T4);
    assert_eq!(note["content"], "The kiln reached cone seven.");
    let recorded: Vec<&str> =
        note["versions"].as_array().unwrap().iter().map(|v| v["recorded_at"].as_str().unwrap()).collect();
    assert_eq!(recorded, [T4, T3, T2], "{note}");

    // get(as_of) limits history to versions recorded by then.
    let then = get(&db, &at(T4), &id, Some("2026-02-20T00:00:00+00:00")).await;
    assert_eq!(then["versions_total"], 1, "{then}");
}

#[tokio::test]
async fn feedback_counts_contradictions_live_on_the_injected_clock() {
    let db = db();
    let cfg = at(T1);
    let a = put(&db, &cfg, SaveRequest { content: "The cache is redis.".into(), ..Default::default() }).await;
    let disputing = SaveRequest {
        content: "The cache is memcached.".into(),
        contradicts: Some(vec![a.clone()]),
        expires_at: Some(T3.into()),
        ..Default::default()
    };
    put(&db, &cfg, disputing).await;
    let open = |v: Value| v["confidence_posterior"]["open_contradictions"].clone();
    let before = lifecycle::feedback(&db, &at(T2), &agent(), a.clone(), "helpful".into()).await.unwrap();
    assert_eq!(open(before), json!(1));
    let after = lifecycle::feedback(&db, &at(T4), &agent(), a.clone(), "helpful".into()).await.unwrap();
    assert_eq!(open(after), json!(0));
}

#[tokio::test]
async fn maintenance_ages_notes_on_the_injected_clock() {
    let db = db();
    let id =
        put(&db, &at(T1), SaveRequest { content: "An unused scratch note.".into(), ..Default::default() })
            .await;
    let org = ua_core::DEFAULT_ORG;

    let prune = |cfg: Config| {
        let db = &db;
        async move {
            let req = PruneRequest { max_age_days: Some(30.0), ..Default::default() };
            maintenance::prune_candidates(db, &cfg, &ua_memory::scope::ReadScope::org_only(org), req)
                .await
                .unwrap()["candidates"]
                .clone()
        }
    };
    assert_eq!(prune(at("2026-01-20T00:00:00+00:00")).await, json!([]));
    let old = prune(at("2026-02-20T00:00:00+00:00")).await;
    assert_eq!(old[0]["id"], json!(id), "{old}");
    assert_eq!(old[0]["reasons"], json!(["decayed_unused"]), "{old}");

    let stale = |cfg: Config| {
        let db = &db;
        async move {
            let req = MaintenanceRequest {
                dry_run: true,
                stale_days: Some(120.0),
                confidence_floor: None,
                limit: None,
            };
            maintenance::recall_maintenance(db, &cfg, &ua_memory::scope::ReadScope::org_only(org), req)
                .await
                .unwrap()["stale_count"]
                .clone()
        }
    };
    assert_eq!(stale(at(T4)).await, json!(0));
    assert_eq!(stale(at("2026-06-10T00:00:00+00:00")).await, json!(1));
}

/// Hold the write lock for 1.5 s, then return the wall-clock second at which
/// it is released. `started` fires once the lock is held.
fn hold_writes(db: &Db) -> (tokio::sync::oneshot::Receiver<()>, tokio::task::JoinHandle<String>) {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let db = db.clone();
    let held = tokio::spawn(async move {
        db.write_async(move |_| {
            let _ = tx.send(());
            std::thread::sleep(std::time::Duration::from_millis(1500));
            Ok(ua_core::time::now())
        })
        .await
        .unwrap()
    });
    (rx, held)
}

/// Save, delete and restore read the clock inside the write transaction,
/// not when the call is queued: a write queued behind a held lock is
/// stamped no earlier than the lock's release. Otherwise version k could be
/// recorded after version k+1 under contention.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writes_read_the_clock_inside_the_transaction() {
    let db = db();
    let cfg = Config::for_home(std::env::temp_dir()); // the wall clock
    let id = put(&db, &cfg, SaveRequest { content: "First text.".into(), ..Default::default() }).await;

    let (started, held) = hold_writes(&db);
    started.await.unwrap();
    let req = SaveRequest { id: Some(id.clone()), content: "Second text.".into(), ..Default::default() };
    put(&db, &cfg, req).await;
    let released = held.await.unwrap();
    let note = get(&db, &cfg, &id, None).await;
    assert!(note["updated_at"].as_str().unwrap() >= released.as_str(), "save: {note} vs {released}");
    assert!(note["versions"][0]["recorded_at"].as_str().unwrap() >= released.as_str(), "{note}");

    let (started, held) = hold_writes(&db);
    started.await.unwrap();
    lifecycle::delete(&db, &cfg, &agent(), id.clone()).await.unwrap();
    let released = held.await.unwrap();
    let note = get(&db, &cfg, &id, None).await;
    assert!(note["updated_at"].as_str().unwrap() >= released.as_str(), "delete: {note} vs {released}");

    let (started, held) = hold_writes(&db);
    started.await.unwrap();
    lifecycle::restore(&db, &cfg, &agent(), id.clone()).await.unwrap();
    let released = held.await.unwrap();
    let note = get(&db, &cfg, &id, None).await;
    assert!(note["updated_at"].as_str().unwrap() >= released.as_str(), "restore: {note} vs {released}");
}

/// Backfill failure cooldown runs on `Config.clock`: a runtime-failing note is
/// skipped while within 15 minutes on the injected clock and retried once the
/// injected clock advances past the cooldown window.
#[tokio::test]
async fn backfill_failure_cooldown_uses_injected_clock() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use ua_memory::{EmbedError, Embedder, register_embedder};

    struct FlakyEmbedder {
        model: String,
        fail: Arc<AtomicBool>,
    }
    impl Embedder for FlakyEmbedder {
        fn model(&self) -> &str {
            &self.model
        }
        fn backend(&self) -> &str {
            "local"
        }
        fn revision(&self) -> &str {
            "clock-test"
        }
        fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, EmbedError> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(EmbedError::runtime("transient failure"));
            }
            Ok(vec![vec![1.0, 0.0]; texts.len()])
        }
    }

    let model = "clock-cooldown-embedder-test";
    let fail = Arc::new(AtomicBool::new(true));
    register_embedder(Arc::new(FlakyEmbedder { model: model.into(), fail: fail.clone() }));

    let cfg_at = |ts: &str| {
        let mut c = at(ts);
        c.embed_model = model.into();
        c
    };

    let db = db();
    let t0 = "2026-01-10T00:00:00+00:00";
    let t_plus_5m = "2026-01-10T00:05:00+00:00";
    let t_plus_16m = "2026-01-10T00:16:00+00:00";

    // Save fails to embed; note is stored without a vector.
    put(&db, &cfg_at(t0), SaveRequest { content: "cooldown test note".into(), ..Default::default() }).await;

    // Backfill at T0 fails -> enters 15-minute cooldown on injected clock.
    let rep0 = maintenance::backfill_embeddings(&db, &cfg_at(t0), ua_core::DEFAULT_ORG).await.unwrap();
    assert_eq!(rep0.failed, 1);
    assert_eq!(rep0.notes_embedded, 0);

    // Embedder recovers, but at T0 + 5m the note is still in cooldown.
    fail.store(false, Ordering::SeqCst);
    let rep5 = maintenance::backfill_embeddings(&db, &cfg_at(t_plus_5m), ua_core::DEFAULT_ORG).await.unwrap();
    assert_eq!(rep5.batches, 0, "still in cooldown at +5m: {rep5:?}");
    assert_eq!(rep5.notes_embedded, 0);

    // At T0 + 16m (> 15m cooldown), backfill retries and embeds cleanly.
    let rep16 =
        maintenance::backfill_embeddings(&db, &cfg_at(t_plus_16m), ua_core::DEFAULT_ORG).await.unwrap();
    assert_eq!(rep16.batches, 1, "cooldown expired at +16m: {rep16:?}");
    assert_eq!(rep16.notes_embedded, 1);
}

/// Index notes (`meta:index`, carried over from the Python hub) stay out of
/// every maintenance path: prune candidates, embedding freshness counts and
/// the backfill scan (task #2929).
#[tokio::test]
async fn index_notes_stay_out_of_maintenance() {
    use std::sync::Arc;
    use ua_memory::{EmbedError, Embedder, register_embedder};

    struct ConstantEmbedder;
    impl Embedder for ConstantEmbedder {
        fn model(&self) -> &str {
            "index-maintenance-embedder-test"
        }
        fn backend(&self) -> &str {
            "local"
        }
        fn revision(&self) -> &str {
            "index-test"
        }
        fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, EmbedError> {
            Ok(vec![vec![1.0, 0.0]; texts.len()])
        }
    }
    register_embedder(Arc::new(ConstantEmbedder));

    let db = db();
    let org = ua_core::DEFAULT_ORG;
    // Saved with no embedder, so neither note has a vector yet.
    let real =
        put(&db, &at(T1), SaveRequest { content: "An unused scratch note.".into(), ..Default::default() })
            .await;
    let index = put(
        &db,
        &at(T1),
        SaveRequest {
            content: "Memory Index: scratch".into(),
            title: Some("tagindex_scratch".into()),
            ..Default::default()
        },
    )
    .await;
    let index_w = index.clone();
    db.write(move |tx| {
        tx.execute(
            "UPDATE memory SET tags = '[\"meta:index\",\"meta:index:tag\"]' WHERE id = ?1",
            rusqlite::params![index_w],
        )?;
        Ok(())
    })
    .unwrap();

    // Prune: both notes are old, unused and unembedded; only the real one is a candidate.
    let req = PruneRequest { max_age_days: Some(30.0), ..Default::default() };
    let candidates =
        maintenance::prune_candidates(&db, &at(T2), &ua_memory::scope::ReadScope::org_only(org), req)
            .await
            .unwrap()["candidates"]
            .clone();
    let ids: Vec<&str> = candidates.as_array().unwrap().iter().map(|c| c["id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec![real.as_str()], "{candidates}");

    // Freshness counts: the index note is not a live note.
    let counts = db.read(|c| ua_memory::embedding_freshness_counts(c, org, None)).unwrap();
    assert_eq!(counts.live_notes, 1, "{counts:?}");

    // Backfill embeds the real note only.
    let mut cfg = at(T2);
    cfg.embed_model = "index-maintenance-embedder-test".into();
    let rep = maintenance::backfill_embeddings(&db, &cfg, org).await.unwrap();
    assert_eq!(rep.notes_embedded, 1, "{rep:?}");
    let embedded: Vec<String> = db
        .read(|c| {
            let mut stmt = c.prepare("SELECT note_id FROM memory_embeddings ORDER BY note_id")?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
        .unwrap();
    assert_eq!(embedded, vec![real.clone()]);
    assert!(!embedded.contains(&index));
}
