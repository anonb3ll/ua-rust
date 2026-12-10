//! The domain API on a bare database, without the tool registry: save,
//! search, read, delete and restore a note.

use serde_json::json;
use ua_core::UaError;
use ua_core::{ActorKind, Caller, Config, Profile, identity::Transport};
use ua_memory::save::SaveRequest;
use ua_memory::search::{GetRequest, SearchRequest};
use ua_memory::{lifecycle, save, search};
use ua_store::{Db, ledger};

fn db() -> Db {
    let mut parts: Vec<ua_store::Part> = ua_store::schema::parts(&[ledger::SCHEMA, ledger::META_SCHEMA]);
    parts.push(ua_store::org::STORE_PART.into());
    parts.extend(ua_memory::schema_parts().into_iter().map(ua_store::Part::from));
    parts.extend(ua_memory::org_parts());
    Db::open_in_memory(&parts).unwrap()
}

fn cfg() -> Config {
    let mut cfg = Config::for_home(std::env::temp_dir());
    // No registered embedder for this model: search is lexical only.
    cfg.embed_model = "lexical-only-domain-test-model".into();
    cfg
}

fn agent(label: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
    }
}

fn get_req(id: &str) -> GetRequest {
    GetRequest { id: id.into(), as_of: None, include_versions: true, count_access: false }
}

#[tokio::test]
async fn save_search_get_delete_restore_without_a_registry() {
    let (db, cfg, a) = (db(), cfg(), agent("builder-1"));
    let saved = save::save(
        &db,
        &cfg,
        &a,
        SaveRequest {
            content: "The wombat cache is enabled on port 8080.".into(),
            title: Some("Wombat cache".into()),
            tags: Some(vec!["infra".into()]),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(saved["created"], json!(true));
    let id = saved["id"].as_str().unwrap().to_string();
    assert!(saved["revision"].as_str().unwrap().starts_with("sha256:"));

    let hits = search::search(
        &db,
        &cfg,
        ua_core::DEFAULT_ORG,
        SearchRequest { query: "wombat".into(), ..Default::default() },
    )
    .await
    .unwrap();
    assert_eq!(hits["retrieval"]["mode"], json!("lexical_fallback"));
    assert_eq!(hits["results"][0]["id"], json!(id));
    assert_eq!(hits["results"][0]["trust"]["level"], json!("untrusted"));

    let note = search::get(&db, &cfg, ua_core::DEFAULT_ORG, get_req(&id)).await.unwrap();
    assert_eq!(note["author"], json!("builder-1"));
    assert_eq!(note["access_count"], json!(1), "the search counted one access");

    // Another agent may not delete it; the owner may, and may restore it.
    let err = lifecycle::delete(&db, &cfg, &agent("builder-2"), id.clone()).await.unwrap_err();
    assert!(
        matches!(&err, ua_core::UaError::Denied { reason_code, .. } if reason_code == "not_owner"),
        "{err:?}"
    );
    let deleted = lifecycle::delete(&db, &cfg, &a, id.clone()).await.unwrap();
    assert_eq!(deleted, json!({ "deleted": true }));
    let gone = search::search(
        &db,
        &cfg,
        ua_core::DEFAULT_ORG,
        SearchRequest { query: "wombat".into(), ..Default::default() },
    )
    .await
    .unwrap();
    assert_eq!(gone["results"], json!([]));
    let restored = lifecycle::restore(&db, &cfg, &a, id.clone()).await.unwrap();
    assert_eq!(restored["restored"], json!(true));
    assert_eq!(restored["was_deleted"], json!(true));

    // Each change appended its ledger event in the same transaction (the
    // ledger's own stamping-boundary marker aside).
    let channels: Vec<String> = db
        .read(|c| {
            let mut stmt = c.prepare("SELECT channel FROM event_log WHERE channel <> ?1 ORDER BY seq")?;
            let rows = stmt.query_map([ua_store::ledger::ACTOR_MARKER_CHANNEL], |r| r.get(0))?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
        .unwrap();
    assert_eq!(channels, ["agent.memory.saved", "agent.memory.deleted", "agent.memory.restored"]);
}

/// A tombstone written before deletes were tagged `meta:deleted-by-human` is
/// judged by who wrote it: when `updated_by` is a configured human identity,
/// only a human may restore the note.
#[tokio::test]
async fn a_legacy_human_delete_is_restored_only_by_a_human() {
    let db = db();
    let mut cfg = cfg();
    cfg.human_identities = vec!["operator".into()];
    let owner = agent("builder-1");
    let saved = save::save(
        &db,
        &cfg,
        &owner,
        SaveRequest { content: "Legacy note.".into(), title: Some("Legacy".into()), ..Default::default() },
    )
    .await
    .unwrap();
    let id = saved["id"].as_str().unwrap().to_string();
    let legacy_delete = |id: String, by: &'static str| {
        db.write(move |tx| {
            tx.execute(
                "UPDATE memory SET content = 'tombstone', tags = '[\"meta:deleted\"]', updated_by = ?1 \
                 WHERE id = ?2",
                rusqlite::params![by, id],
            )?;
            Ok(())
        })
        .unwrap()
    };

    legacy_delete(id.clone(), "operator");
    let err = lifecycle::restore(&db, &cfg, &owner, id.clone()).await.unwrap_err();
    assert!(matches!(&err, UaError::Denied { reason_code, .. } if reason_code == "human_only"), "{err:?}");
    let human = Caller { kind: ActorKind::Human, ..agent("operator") };
    let restored = lifecycle::restore(&db, &cfg, &human, id.clone()).await.unwrap();
    assert_eq!(restored["restored"], json!(true));

    // Deleted by an identity that is not a configured human: the owner may restore it.
    legacy_delete(id.clone(), "builder-1");
    let restored = lifecycle::restore(&db, &cfg, &owner, id.clone()).await.unwrap();
    assert_eq!(restored["restored"], json!(true));
    assert_eq!(
        search::get(&db, &cfg, ua_core::DEFAULT_ORG, get_req(&id)).await.unwrap()["content"],
        json!("Legacy note.")
    );
}

/// Index notes the importer carries over from the Python hub (`tagindex_*`,
/// `masterindex*`, tagged `meta:index`) stay out of listing and search unless
/// a tag filter asks for them, as on the Python hub (task #2929).
#[tokio::test]
async fn index_notes_are_hidden_unless_a_tag_filter_asks_for_them() {
    let (db, cfg, a) = (db(), cfg(), agent("builder-1"));
    let mut ids = Vec::new();
    for title in ["Wombat runbook", "Memory Index: wombat"] {
        let saved = save::save(
            &db,
            &cfg,
            &a,
            SaveRequest {
                content: format!("{title}: wombat details."),
                title: Some(title.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        ids.push(saved["id"].as_str().unwrap().to_string());
    }
    let (real, index) = (ids[0].clone(), ids[1].clone());
    let index_w = index.clone();
    db.write(move |tx| {
        tx.execute(
            "UPDATE memory SET tags = '[\"meta:index\",\"meta:index:tag\"]' WHERE id = ?1",
            rusqlite::params![index_w],
        )?;
        Ok(())
    })
    .unwrap();

    let ids_of = |v: &serde_json::Value, key: &str| -> Vec<String> {
        v[key].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap().to_string()).collect()
    };
    let search = |tags: Option<Vec<String>>| {
        search::search(
            &db,
            &cfg,
            ua_core::DEFAULT_ORG,
            SearchRequest { query: "wombat".into(), tags, ..Default::default() },
        )
    };
    let list = |tag: Option<String>| {
        search::list(&db, &cfg, ua_core::DEFAULT_ORG, search::ListRequest { tag, ..Default::default() })
    };

    assert_eq!(ids_of(&search(None).await.unwrap(), "results"), vec![real.clone()]);
    assert_eq!(ids_of(&list(None).await.unwrap(), "items"), vec![real.clone()]);
    assert_eq!(
        ids_of(&search(Some(vec!["meta:index".into()])).await.unwrap(), "results"),
        vec![index.clone()]
    );
    assert_eq!(ids_of(&list(Some("meta:index:tag".into())).await.unwrap(), "items"), vec![index.clone()]);
    // memory_get still reads an index note by id.
    assert_eq!(
        search::get(&db, &cfg, ua_core::DEFAULT_ORG, get_req(&index)).await.unwrap()["id"],
        json!(index)
    );
}

/// Un-superseding a note via `memory_restore` requires the verified note owner
/// or a verified human (refusing anonymous callers and other agents), and
/// enforces privileged-tag checks for `broadcast` notes (#2943).
#[tokio::test]
async fn restore_superseded_enforces_identity_owner_and_broadcast_privilege() {
    let (db, cfg) = (db(), cfg());
    let owner = agent("builder-1");
    let other = agent("builder-2");
    let anon = Caller { kind: ActorKind::Anonymous, label: "local".into(), ..agent("local") };
    let human = Caller { kind: ActorKind::Human, ..agent("operator") };

    // 1. Owned note superseded by its owner.
    let old_id = save::save(
        &db,
        &cfg,
        &owner,
        SaveRequest { content: "First fact about widgets.".into(), ..Default::default() },
    )
    .await
    .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    save::save(
        &db,
        &cfg,
        &owner,
        SaveRequest {
            content: "Updated fact about widgets.".into(),
            supersedes: Some(old_id.clone()),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Anonymous caller is refused (unverified).
    let err = lifecycle::restore(&db, &cfg, &anon, old_id.clone()).await.unwrap_err();
    assert!(matches!(&err, UaError::Denied { reason_code, .. } if reason_code == "unverified"), "{err:?}");
    // Another verified agent is refused (not_owner).
    let err = lifecycle::restore(&db, &cfg, &other, old_id.clone()).await.unwrap_err();
    assert!(matches!(&err, UaError::Denied { reason_code, .. } if reason_code == "not_owner"), "{err:?}");
    // Owner succeeds.
    let res = lifecycle::restore(&db, &cfg, &owner, old_id.clone()).await.unwrap();
    assert_eq!(res["restored"], json!(true));

    // 2. Broadcast-tagged note superseded by a human: even if an agent's label
    // matches `author`, a non-human cannot un-supersede a broadcast note.
    let bc_id = save::save(
        &db,
        &cfg,
        &human,
        SaveRequest {
            content: "Fleet broadcast notice.".into(),
            tags: Some(vec!["broadcast".into()]),
            ..Default::default()
        },
    )
    .await
    .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    save::save(
        &db,
        &cfg,
        &human,
        SaveRequest {
            content: "Newer fleet broadcast notice.".into(),
            tags: Some(vec!["broadcast".into()]),
            supersedes: Some(bc_id.clone()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    // Simulate a broadcast note whose author column matches a non-human agent.
    let bc_w = bc_id.clone();
    db.write(move |tx| {
        tx.execute("UPDATE memory SET author = 'builder-1' WHERE id = ?1", rusqlite::params![bc_w])?;
        Ok(())
    })
    .unwrap();

    let err = lifecycle::restore(&db, &cfg, &owner, bc_id.clone()).await.unwrap_err();
    assert!(matches!(&err, UaError::Denied { .. }), "non-human must not restore broadcast: {err:?}");
    let err = lifecycle::restore(&db, &cfg, &anon, bc_id.clone()).await.unwrap_err();
    assert!(matches!(&err, UaError::Denied { .. }), "anonymous must not restore broadcast: {err:?}");
    // Verified human succeeds.
    let res = lifecycle::restore(&db, &cfg, &human, bc_id.clone()).await.unwrap();
    assert_eq!(res["restored"], json!(true));
}

/// `prune_candidates` and `recall_maintenance` clamp huge positive and
/// negative finite day counts without overflowing or falling back to
/// `clock.now()` (#2943).
#[tokio::test]
async fn age_thresholds_clamp_huge_positive_and_negative_values() {
    use ua_memory::maintenance::{self, MaintenanceRequest, PruneRequest};

    let (db, cfg, a) = (db(), cfg(), agent("builder-1"));
    save::save(
        &db,
        &cfg,
        &a,
        SaveRequest { content: "Fresh low-salience note.".into(), salience: Some(0.4), ..Default::default() },
    )
    .await
    .unwrap();

    // Huge positive finite values clamp to 0001-01-01 without overflowing or
    // falling back to `now` (which would falsely flag the fresh note).
    let pruned = maintenance::prune_candidates(
        &db,
        &cfg,
        ua_core::DEFAULT_ORG,
        PruneRequest { max_age_days: Some(1e15), salience_threshold: Some(0.1), ..Default::default() },
    )
    .await
    .unwrap();
    assert_eq!(pruned["candidate_count"], json!(0), "fresh note must not match 1e15-day cutoff: {pruned}");

    let maint = maintenance::recall_maintenance(
        &db,
        &cfg,
        ua_core::DEFAULT_ORG,
        MaintenanceRequest { stale_days: Some(1e15), dry_run: true, confidence_floor: None, limit: None },
    )
    .await
    .unwrap();
    assert_eq!(maint["stale_count"], json!(0), "fresh note must not match 1e15-day stale cutoff: {maint}");

    // Huge negative finite values clamp to 9999-12-31 (future cutoff) cleanly
    // without overflowing or falling back to `now`.
    let pruned_neg = maintenance::prune_candidates(
        &db,
        &cfg,
        ua_core::DEFAULT_ORG,
        PruneRequest { max_age_days: Some(-1e15), salience_threshold: Some(0.1), ..Default::default() },
    )
    .await
    .unwrap();
    assert_eq!(
        pruned_neg["candidate_count"],
        json!(1),
        "future cutoff should flag unaccessed note with salience <= 0.5: {pruned_neg}"
    );

    let maint_neg = maintenance::recall_maintenance(
        &db,
        &cfg,
        ua_core::DEFAULT_ORG,
        MaintenanceRequest { stale_days: Some(-1e15), dry_run: true, confidence_floor: None, limit: None },
    )
    .await
    .unwrap();
    assert_eq!(
        maint_neg["stale_count"],
        json!(1),
        "future cutoff should flag unrecalled note with salience <= 0.5: {maint_neg}"
    );
}
