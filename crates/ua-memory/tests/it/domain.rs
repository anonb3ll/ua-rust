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
        oauth: None,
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
        &ua_memory::scope::ReadScope::org_only(ua_core::DEFAULT_ORG),
        SearchRequest { query: "wombat".into(), ..Default::default() },
    )
    .await
    .unwrap();
    assert_eq!(hits["retrieval"]["mode"], json!("lexical_fallback"));
    assert_eq!(hits["results"][0]["id"], json!(id));
    assert_eq!(hits["results"][0]["trust"]["level"], json!("untrusted"));

    let note =
        search::get(&db, &cfg, &ua_memory::scope::ReadScope::org_only(ua_core::DEFAULT_ORG), get_req(&id))
            .await
            .unwrap();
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
        &ua_memory::scope::ReadScope::org_only(ua_core::DEFAULT_ORG),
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
        search::get(&db, &cfg, &ua_memory::scope::ReadScope::org_only(ua_core::DEFAULT_ORG), get_req(&id))
            .await
            .unwrap()["content"],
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
    let scope = ua_memory::scope::ReadScope::org_only(ua_core::DEFAULT_ORG);
    let search = |tags: Option<Vec<String>>| {
        search::search(
            &db,
            &cfg,
            &scope,
            SearchRequest { query: "wombat".into(), tags, ..Default::default() },
        )
    };
    let list = |tag: Option<String>| {
        search::list(&db, &cfg, &scope, search::ListRequest { tag, ..Default::default() })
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
        search::get(&db, &cfg, &ua_memory::scope::ReadScope::org_only(ua_core::DEFAULT_ORG), get_req(&index))
            .await
            .unwrap()["id"],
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
        &ua_memory::scope::ReadScope::org_only(ua_core::DEFAULT_ORG),
        PruneRequest { max_age_days: Some(1e15), salience_threshold: Some(0.1), ..Default::default() },
    )
    .await
    .unwrap();
    assert_eq!(pruned["candidate_count"], json!(0), "fresh note must not match 1e15-day cutoff: {pruned}");

    let maint = maintenance::recall_maintenance(
        &db,
        &cfg,
        &ua_memory::scope::ReadScope::org_only(ua_core::DEFAULT_ORG),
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
        &ua_memory::scope::ReadScope::org_only(ua_core::DEFAULT_ORG),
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
        &ua_memory::scope::ReadScope::org_only(ua_core::DEFAULT_ORG),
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

/// Human-supersede restore protection (`human_only`), owner-or-human
/// `overwrite=true` gating (in-place and supersede), anonymous author-spoofing
/// refusal, and salience re-checks on restore (#2950).
#[tokio::test]
async fn human_supersede_overwrite_and_salience_restore_guards() {
    let (db, mut cfg) = (db(), cfg());
    cfg.human_identities = vec!["operator".into()];
    let b1 = agent("builder-1");
    let b2 = agent("builder-2");
    let anon = Caller { kind: ActorKind::Anonymous, label: "local".into(), ..agent("local") };
    let op = Caller { kind: ActorKind::Human, ..agent("operator") };
    // A verified human whose label is NOT in `cfg.human_identities` still
    // stamps `meta:superseded-by-human` so non-humans cannot undo it.
    let unlisted_human = Caller { kind: ActorKind::Human, ..agent("alice-human") };

    // 1. Agent saves note A; peer agent cannot overwrite or supersede it even
    //    with `overwrite=true`, and anonymous cannot spoof the owner's author.
    let note_a = save::save(
        &db,
        &cfg,
        &b1,
        SaveRequest {
            content: "Original fact A.".into(),
            tags: Some(vec!["pref".into()]),
            ..Default::default()
        },
    )
    .await
    .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let e_peer_update = save::save(
        &db,
        &cfg,
        &b2,
        SaveRequest {
            id: Some(note_a.clone()),
            content: "Peer overwrite.".into(),
            overwrite: true,
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(e_peer_update.reason_code(), Some("not_owner"), "{e_peer_update:?}");

    let e_peer_supersede = save::save(
        &db,
        &cfg,
        &b2,
        SaveRequest {
            content: "Peer supersede.".into(),
            supersedes: Some(note_a.clone()),
            overwrite: true,
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(e_peer_supersede.reason_code(), Some("not_owner"), "{e_peer_supersede:?}");

    let e_anon_spoof_update = save::save(
        &db,
        &cfg,
        &anon,
        SaveRequest {
            id: Some(note_a.clone()),
            author: Some("builder-1".into()),
            content: "Spoofed update.".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(e_anon_spoof_update.reason_code(), Some("not_owner"), "{e_anon_spoof_update:?}");

    let e_anon_spoof_supersede = save::save(
        &db,
        &cfg,
        &anon,
        SaveRequest {
            author: Some("builder-1".into()),
            content: "Spoofed supersede.".into(),
            supersedes: Some(note_a.clone()),
            overwrite: true,
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(e_anon_spoof_supersede.reason_code(), Some("not_owner"), "{e_anon_spoof_supersede:?}");

    // 2. Verified human supersedes note A with `overwrite=true`: builder-1
    //    (note owner) MUST be refused `human_only` on `memory_restore`.
    save::save(
        &db,
        &cfg,
        &op,
        SaveRequest {
            content: "Human correction for A.".into(),
            supersedes: Some(note_a.clone()),
            overwrite: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let e_owner_restore = lifecycle::restore(&db, &cfg, &b1, note_a.clone()).await.unwrap_err();
    assert_eq!(e_owner_restore.reason_code(), Some("human_only"), "{e_owner_restore:?}");

    // Even if a legacy row lacked `meta:superseded-by-human`, replacement author
    // matching `cfg.human_identities` still enforces `human_only`.
    let a_w = note_a.clone();
    db.write(move |tx| {
        tx.execute("UPDATE memory SET tags = '[\"pref\"]' WHERE id = ?1", rusqlite::params![a_w])?;
        Ok(())
    })
    .unwrap();
    let e_legacy_human = lifecycle::restore(&db, &cfg, &b1, note_a.clone()).await.unwrap_err();
    assert_eq!(e_legacy_human.reason_code(), Some("human_only"), "{e_legacy_human:?}");

    // Verified human restores A cleanly and strips `meta:superseded-by-human`.
    let restored = lifecycle::restore(&db, &cfg, &op, note_a.clone()).await.unwrap();
    assert_eq!(restored["restored"], json!(true));
    let got_a = search::get(
        &db,
        &cfg,
        &ua_memory::scope::ReadScope::org_only(ua_core::DEFAULT_ORG),
        get_req(&note_a),
    )
    .await
    .unwrap();
    assert_eq!(got_a["tags"], json!(["pref"]), "meta:superseded-by-human must be stripped on restore");

    // 3. A verified human unlisted in `cfg.human_identities` also blocks agent
    //    un-supersede via `meta:superseded-by-human`, and the note owner CANNOT
    //    strip `meta:superseded-by-human` via `memory_save` update to bypass it.
    save::save(
        &db,
        &cfg,
        &unlisted_human,
        SaveRequest {
            content: "Unlisted human correction.".into(),
            supersedes: Some(note_a.clone()),
            overwrite: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let e_strip_marker = save::save(
        &db,
        &cfg,
        &b1,
        SaveRequest {
            id: Some(note_a.clone()),
            content: "Owner tries to strip meta:superseded-by-human.".into(),
            tags: Some(vec!["pref".into()]),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(e_strip_marker.reason_code(), Some("human_only"), "{e_strip_marker:?}");
    let e_unlisted = lifecycle::restore(&db, &cfg, &b1, note_a.clone()).await.unwrap_err();
    assert_eq!(e_unlisted.reason_code(), Some("human_only"), "{e_unlisted:?}");
    let restored2 = lifecycle::restore(&db, &cfg, &unlisted_human, note_a.clone()).await.unwrap();
    assert_eq!(restored2["restored"], json!(true));
    let got_a2 = search::get(
        &db,
        &cfg,
        &ua_memory::scope::ReadScope::org_only(ua_core::DEFAULT_ORG),
        get_req(&note_a),
    )
    .await
    .unwrap();
    assert_eq!(got_a2["tags"], json!(["pref"]));

    // 3b. Non-human callers CANNOT forge `meta:*` markers on create or on a
    //     peer's note via `append=true`, and existing `meta:*` tags are
    //     preserved when a non-human omits them on update.
    for forged in [
        vec!["meta:superseded-by-human".to_string()],
        vec!["meta:deleted".to_string(), "meta:deleted-by-human".to_string()],
    ] {
        let e_create = save::save(
            &db,
            &cfg,
            &b2,
            SaveRequest {
                content: "Forged create.".into(),
                tags: Some(forged.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert_eq!(e_create.reason_code(), Some("human_only"), "create {forged:?}: {e_create:?}");

        let e_peer_append = save::save(
            &db,
            &cfg,
            &b2,
            SaveRequest {
                id: Some(note_a.clone()),
                append: true,
                content: "Peer tries to forge meta tag.".into(),
                tags: Some(forged.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert_eq!(e_peer_append.reason_code(), Some("human_only"), "append {forged:?}: {e_peer_append:?}");
    }
    // Owner can still edit `note_a` (peer forgery did not lock it or soft-delete it).
    save::save(
        &db,
        &cfg,
        &b1,
        SaveRequest {
            id: Some(note_a.clone()),
            content: "Owner edit still works.".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    // Existing `meta:*` tags (e.g. `meta:index`) are preserved when a non-human
    // updates with a tag list that omits them.
    let idx_note = save::save(
        &db,
        &cfg,
        &b1,
        SaveRequest {
            content: "Indexed note.".into(),
            tags: Some(vec!["pref".into()]),
            ..Default::default()
        },
    )
    .await
    .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let idx_w = idx_note.clone();
    db.write(move |tx| {
        tx.execute(
            "UPDATE memory SET tags = '[\"meta:index\",\"pref\"]' WHERE id = ?1",
            rusqlite::params![idx_w],
        )?;
        Ok(())
    })
    .unwrap();
    save::save(
        &db,
        &cfg,
        &b1,
        SaveRequest {
            id: Some(idx_note.clone()),
            content: "Updated indexed note.".into(),
            tags: Some(vec!["other".into()]),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let got_idx = search::get(
        &db,
        &cfg,
        &ua_memory::scope::ReadScope::org_only(ua_core::DEFAULT_ORG),
        get_req(&idx_note),
    )
    .await
    .unwrap();
    assert_eq!(
        got_idx["tags"],
        json!(["meta:index", "other"]),
        "existing meta:* tag must be preserved on non-human update"
    );

    // 4. High-salience (> 0.8) note owned by builder-1: restoring either a
    //    superseded or soft-deleted high-salience note stays `human_only`, and
    //    an agent cannot strip `broadcast` via `tags: []`.
    let hi_id = save::save(
        &db,
        &cfg,
        &op,
        SaveRequest { content: "Critical invariant.".into(), salience: Some(0.95), ..Default::default() },
    )
    .await
    .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let hi_w = hi_id.clone();
    db.write(move |tx| {
        tx.execute("UPDATE memory SET author = 'builder-1', owner_type = 'agent', owner_id = NULL, owner_verified = 0 WHERE id = ?1", rusqlite::params![hi_w])?;
        Ok(())
    })
    .unwrap();
    // Agent cannot supersede a high-salience note even if author matches.
    let e_hi_sup = save::save(
        &db,
        &cfg,
        &b1,
        SaveRequest {
            content: "Agent tries to supersede high salience.".into(),
            supersedes: Some(hi_id.clone()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(e_hi_sup.reason_code(), Some("human_only"), "{e_hi_sup:?}");

    // Simulate a non-human supersede pointer on the high-salience note: owner
    // restore MUST still fail `human_only` because `assert_privileged` checks salience.
    let dummy = save::save(&db, &cfg, &b1, SaveRequest { content: "Dummy.".into(), ..Default::default() })
        .await
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (hi_w2, dummy_w) = (hi_id.clone(), dummy.clone());
    db.write(move |tx| {
        tx.execute("UPDATE memory SET superseded_by = ?2 WHERE id = ?1", rusqlite::params![hi_w2, dummy_w])?;
        Ok(())
    })
    .unwrap();
    let e_hi_restore_sup = lifecycle::restore(&db, &cfg, &b1, hi_id.clone()).await.unwrap_err();
    assert_eq!(e_hi_restore_sup.reason_code(), Some("human_only"), "{e_hi_restore_sup:?}");
    assert_eq!(lifecycle::restore(&db, &cfg, &op, hi_id.clone()).await.unwrap()["restored"], json!(true));

    // Delete as builder-1, then restore as builder-1 -> refused `human_only`
    // because the restored note carries salience 0.95.
    lifecycle::delete(&db, &cfg, &b1, hi_id.clone()).await.unwrap();
    let e_hi_restore_del = lifecycle::restore(&db, &cfg, &b1, hi_id.clone()).await.unwrap_err();
    assert_eq!(e_hi_restore_del.reason_code(), Some("human_only"), "{e_hi_restore_del:?}");
    assert_eq!(lifecycle::restore(&db, &cfg, &op, hi_id.clone()).await.unwrap()["restored"], json!(true));

    // Broadcast tag cannot be stripped by an agent passing `tags: Some([])`.
    let bc_id = save::save(
        &db,
        &cfg,
        &op,
        SaveRequest {
            content: "Fleet broadcast.".into(),
            tags: Some(vec!["broadcast".into()]),
            ..Default::default()
        },
    )
    .await
    .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let bc_w = bc_id.clone();
    db.write(move |tx| {
        tx.execute("UPDATE memory SET author = 'builder-1', owner_type = 'agent', owner_id = NULL, owner_verified = 0 WHERE id = ?1", rusqlite::params![bc_w])?;
        Ok(())
    })
    .unwrap();
    let e_strip_bc = save::save(
        &db,
        &cfg,
        &b1,
        SaveRequest {
            id: Some(bc_id),
            content: "Stripped broadcast.".into(),
            tags: Some(vec![]),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(e_strip_bc.reason_code(), Some("human_only"), "{e_strip_bc:?}");
}

/// Adding a new `task:<id>` evidence ref on update is restricted to the note
/// owner or a verified human with `overwrite=true`, so a peer cannot steer
/// someone else's note into a task's `context_pack` (#3012).
#[tokio::test]
async fn task_evidence_refs_stay_with_note_owner_or_human_overwrite() {
    use ua_memory::pack::{self, PackRequest};
    use ua_memory::scope::ReadScope;

    let (db, cfg) = (db(), cfg());
    let owner = agent("builder-1");
    let peer = agent("builder-2");
    let anon = Caller { kind: ActorKind::Anonymous, label: "local".into(), ..agent("local") };
    let human = Caller { kind: ActorKind::Human, ..agent("operator") };
    let scope = ReadScope::org_only(ua_core::DEFAULT_ORG);

    let pack_ids = |task_id: i64| {
        let (db, cfg, scope) = (&db, &cfg, &scope);
        async move {
            let p = pack::context_pack(
                db,
                cfg,
                scope,
                PackRequest { task_id: Some(task_id), budget: 10_000, ..Default::default() },
            )
            .await
            .unwrap();
            p["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["id"].as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        }
    };

    // Owner creates an org-visible note without any task evidence ref.
    let note_a = save::save(
        &db,
        &cfg,
        &owner,
        SaveRequest {
            title: Some("Deploy checklist".into()),
            content: "Check healthz after rollout.".into(),
            visibility: Some("org".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Peer agent B trying to add `task:42` via append is refused (`not_owner`),
    //    and `context_pack(task_id=42)` must NOT return A's note.
    let err = save::save(
        &db,
        &cfg,
        &peer,
        SaveRequest {
            id: Some(note_a.clone()),
            append: true,
            content: "Steer into task 42.".into(),
            evidence: Some(vec!["task:42".into()]),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.reason_code(), Some("not_owner"), "{err:?}");
    assert!(pack_ids(42).await.is_empty(), "peer must not steer note A into task:42 pack");

    // 2. Whitespace and case variants (` task:42 `, `Task:42`) cannot bypass.
    let err_ws = save::save(
        &db,
        &cfg,
        &peer,
        SaveRequest {
            id: Some(note_a.clone()),
            append: true,
            content: "Whitespace variant.".into(),
            evidence: Some(vec![" task:42 ".into()]),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err_ws.reason_code(), Some("not_owner"), "{err_ws:?}");

    let err_case = save::save(
        &db,
        &cfg,
        &peer,
        SaveRequest {
            id: Some(note_a.clone()),
            append: true,
            content: "Case variant.".into(),
            evidence: Some(vec!["Task:42".into()]),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(
        err_case.reason_code() == Some("not_owner") || err_case.code() == "invalid_argument",
        "{err_case:?}"
    );
    assert!(pack_ids(42).await.is_empty(), "variants must not steer note A into task:42 pack");

    // 3. Peer agent B with `overwrite=true` (non-human) is still refused (`not_owner`).
    let err_peer_ow = save::save(
        &db,
        &cfg,
        &peer,
        SaveRequest {
            id: Some(note_a.clone()),
            overwrite: true,
            content: "Peer overwrite with task ref.".into(),
            evidence: Some(vec!["task:42".into()]),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err_peer_ow.reason_code(), Some("not_owner"), "{err_peer_ow:?}");

    // 4. Anonymous caller (even spoofing owner's author) cannot add `task:42`.
    let err_anon = save::save(
        &db,
        &cfg,
        &anon,
        SaveRequest {
            id: Some(note_a.clone()),
            author: Some("builder-1".into()),
            append: true,
            content: "Spoofed append with task ref.".into(),
            evidence: Some(vec!["task:42".into()]),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err_anon.reason_code(), Some("not_owner"), "{err_anon:?}");

    // 5. Verified human WITHOUT `overwrite=true` (append) is refused (`not_owner`).
    let err_human_append = save::save(
        &db,
        &cfg,
        &human,
        SaveRequest {
            id: Some(note_a.clone()),
            append: true,
            content: "Human append without overwrite.".into(),
            evidence: Some(vec!["task:42".into()]),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err_human_append.reason_code(), Some("not_owner"), "{err_human_append:?}");

    // 6. Peer agent B adding a non-task evidence ref (`pr:99`) still succeeds.
    save::save(
        &db,
        &cfg,
        &peer,
        SaveRequest {
            id: Some(note_a.clone()),
            append: true,
            content: "Linked PR 99.".into(),
            evidence: Some(vec!["pr:99".into()]),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let got = search::get(&db, &cfg, &scope, get_req(&note_a)).await.unwrap();
    assert_eq!(got["evidence"], json!(["pr:99"]));

    // 7. Note owner A adding `task:42` succeeds and appears in `context_pack(task_id=42)`.
    save::save(
        &db,
        &cfg,
        &owner,
        SaveRequest {
            id: Some(note_a.clone()),
            append: true,
            content: "Owner links task 42.".into(),
            evidence: Some(vec!["task:42".into()]),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(pack_ids(42).await, vec![note_a.clone()]);

    // 8. Peer re-submitting already-present `task:42` alongside a non-task ref
    //    is harmless, while adding a new `task:99` is still refused (`not_owner`).
    save::save(
        &db,
        &cfg,
        &peer,
        SaveRequest {
            id: Some(note_a.clone()),
            append: true,
            content: "Peer adds commit ref.".into(),
            evidence: Some(vec!["task:42".into(), "commit:abc123".into()]),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let err_new_task = save::save(
        &db,
        &cfg,
        &peer,
        SaveRequest {
            id: Some(note_a.clone()),
            append: true,
            content: "Peer tries another task.".into(),
            evidence: Some(vec!["task:42".into(), "task:99".into()]),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err_new_task.reason_code(), Some("not_owner"), "{err_new_task:?}");
    assert!(pack_ids(99).await.is_empty());

    // 9. Verified human WITH `overwrite=true` adding `task:77` succeeds.
    save::save(
        &db,
        &cfg,
        &human,
        SaveRequest {
            id: Some(note_a.clone()),
            overwrite: true,
            content: "Human overwrite links task 77.".into(),
            evidence: Some(vec!["task:77".into()]),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(pack_ids(77).await, vec![note_a]);
}

/// A malformed `memory.tags` row written directly to SQLite must never fail
/// listing, lexical search, tag filtering, maintenance, freshness counts, or
/// conflict listing: benign non-JSON text is tolerated as live (and fails tag
/// inclusion without raising), while undecodable text containing
/// `meta:deleted`, `meta:index`, or `\` fails closed (#3228).
#[tokio::test]
async fn malformed_memory_tags_rows_never_fail_queries_and_fail_closed() {
    use std::collections::BTreeSet;
    use ua_memory::maintenance::{
        MaintenanceRequest, PruneRequest, embedding_freshness_counts, prune_candidates, recall_maintenance,
    };
    use ua_memory::scope::ReadScope;
    use ua_memory::search::ListRequest;
    use ua_store::graph::VisibilityScope;
    use ua_store::memory_conflicts;

    let (db, cfg, a) = (db(), cfg(), agent("builder-1"));
    let save_note = |title: &str, tags: Vec<&str>| {
        let (db, cfg, a) = (&db, &cfg, &a);
        let title = title.to_string();
        let tags: Vec<String> = tags.into_iter().map(str::to_string).collect();
        async move {
            let v = save::save(
                db,
                cfg,
                a,
                SaveRequest {
                    content: format!("Quokka observation for {title}."),
                    title: Some(title),
                    tags: Some(tags),
                    salience: Some(0.2),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            v["id"].as_str().unwrap().to_string()
        }
    };

    let good = save_note("good-note", vec!["alpha"]).await;
    let corrupt_benign = save_note("corrupt-benign", vec!["alpha"]).await;
    let corrupt_deleted = save_note("corrupt-deleted", vec!["alpha"]).await;
    let corrupt_index = save_note("corrupt-index", vec!["alpha"]).await;
    let corrupt_backslash = save_note("corrupt-backslash", vec!["alpha"]).await;

    // Seed open `contradicts` links covering both `m.tags` (src) and `s.tags` (dst)
    // before corrupting `memory.tags` via raw SQL.
    db.write_async({
        let (good, benign, deleted) = (good.clone(), corrupt_benign.clone(), corrupt_deleted.clone());
        let (index, backslash) = (corrupt_index.clone(), corrupt_backslash.clone());
        move |tx| {
            let links = [(&good, &benign), (&good, &deleted), (&deleted, &good)];
            for (src, dst) in links {
                tx.execute(
                    "INSERT INTO memory_links (org_id, src_id, dst_id, rel, asserted_by, proposed, created_at) \
                     VALUES (?1, ?2, ?3, 'contradicts', 'builder-1', 0, '2026-01-10T00:00:00+00:00')",
                    rusqlite::params![ua_core::DEFAULT_ORG, src, dst],
                )?;
            }
            for (id, raw) in [
                (&benign, "not-json"),
                (&deleted, "[meta:deleted"),
                (&index, "[meta:index"),
                (&backslash, r#"["alpha", \bad"#),
            ] {
                tx.execute("UPDATE memory SET tags = ?1 WHERE id = ?2", rusqlite::params![raw, id])?;
            }
            Ok(())
        }
    })
    .await
    .unwrap();

    let scope = ReadScope::org_only(ua_core::DEFAULT_ORG);
    let ids_of = |v: &serde_json::Value, key: &str| -> BTreeSet<String> {
        v[key].as_array().unwrap().iter().map(|row| row["id"].as_str().unwrap().to_string()).collect()
    };
    let live_expected: BTreeSet<String> = [good.clone(), corrupt_benign.clone()].into_iter().collect();
    let only_good: BTreeSet<String> = [good.clone()].into_iter().collect();

    // 1. `search::list` (exercises `note::Eligibility::filter`).
    let listed = search::list(&db, &cfg, &scope, ListRequest::default()).await.unwrap();
    assert_eq!(ids_of(&listed, "items"), live_expected, "list: {listed}");

    let listed_alpha =
        search::list(&db, &cfg, &scope, ListRequest { tag: Some("alpha".into()), ..Default::default() })
            .await
            .unwrap();
    assert_eq!(ids_of(&listed_alpha, "items"), only_good, "list(alpha): {listed_alpha}");

    let listed_untagged =
        search::list(&db, &cfg, &scope, ListRequest { tag: Some("untagged".into()), ..Default::default() })
            .await
            .unwrap();
    assert!(ids_of(&listed_untagged, "items").is_empty(), "list(untagged): {listed_untagged}");

    let listed_index =
        search::list(&db, &cfg, &scope, ListRequest { tag: Some("meta:index".into()), ..Default::default() })
            .await
            .unwrap();
    assert!(ids_of(&listed_index, "items").is_empty(), "list(meta:index): {listed_index}");

    // 2. `search::search` (exercises `ua_store::memory_lexical::build_eligibility_sql`).
    let found =
        search::search(&db, &cfg, &scope, SearchRequest { query: "quokka".into(), ..Default::default() })
            .await
            .unwrap();
    assert_eq!(ids_of(&found, "results"), live_expected, "search: {found}");

    let found_alpha = search::search(
        &db,
        &cfg,
        &scope,
        SearchRequest { query: "quokka".into(), tags: Some(vec!["alpha".into()]), ..Default::default() },
    )
    .await
    .unwrap();
    assert_eq!(ids_of(&found_alpha, "results"), only_good, "search(alpha): {found_alpha}");

    let found_untagged = search::search(
        &db,
        &cfg,
        &scope,
        SearchRequest { query: "quokka".into(), tags: Some(vec!["untagged".into()]), ..Default::default() },
    )
    .await
    .unwrap();
    assert!(ids_of(&found_untagged, "results").is_empty(), "search(untagged): {found_untagged}");

    let found_index = search::search(
        &db,
        &cfg,
        &scope,
        SearchRequest { query: "quokka".into(), tags: Some(vec!["meta:index".into()]), ..Default::default() },
    )
    .await
    .unwrap();
    assert!(ids_of(&found_index, "results").is_empty(), "search(meta:index): {found_index}");

    // 3. `maintenance::prune_candidates` and `maintenance::recall_maintenance` (exercise `live_notes`).
    let pruned = prune_candidates(
        &db,
        &cfg,
        &scope,
        PruneRequest { salience_threshold: Some(0.3), ..Default::default() },
    )
    .await
    .unwrap();
    assert_eq!(ids_of(&pruned, "candidates"), live_expected, "prune_candidates: {pruned}");

    let maint = recall_maintenance(
        &db,
        &cfg,
        &scope,
        MaintenanceRequest { dry_run: true, stale_days: Some(0.0), confidence_floor: None, limit: None },
    )
    .await
    .unwrap();
    assert_eq!(maint["dry_run"], serde_json::json!(true), "recall_maintenance: {maint}");

    // 4. `maintenance::embedding_freshness_counts` & `memory_conflicts::list_conflicts`.
    let (counts, conflicts) = db
        .read_async(move |conn| {
            let counts = embedding_freshness_counts(conn, ua_core::DEFAULT_ORG, None)?;
            let vis = VisibilityScope::org_only();
            let conflicts = memory_conflicts::list_conflicts(conn, ua_core::DEFAULT_ORG, &vis, true, 50)?;
            Ok((counts, conflicts))
        })
        .await
        .unwrap();
    assert_eq!(counts.live_notes, 2, "only good + benign corrupt rows count as live: {counts:?}");
    let pairs: Vec<(String, String)> = conflicts.into_iter().map(|r| (r.src_id, r.dst_id)).collect();
    assert_eq!(
        pairs,
        vec![(good, corrupt_benign)],
        "malformed rows carrying meta:deleted fail closed on both src (m) and dst (s)"
    );
}
