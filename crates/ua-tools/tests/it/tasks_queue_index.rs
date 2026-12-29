//! `tasks.v4.queue_order`: the partial expression index `idx_tasks_org_queue`
//! in `task_list`'s default order.
//!
//! A live status queue (`org_id`, `status`, neither archived nor parked) is
//! read in index order, for the first page and for a cursor's next page,
//! without a temporary B-tree. The pages are the ones the listing returned
//! before the index: the same rows, order, truncation and cursors, with ties,
//! a priority change between pages, the archived and parked views and the
//! optional filters. A populated database from before the part takes it on
//! open, and opening again applies nothing.

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, Profile, identity::Transport};
use ua_tools::families::tasks::QUEUE_ORDER;
use ua_tools::{Hub, Registry, builtin_registry};

const INDEX: &str = "idx_tasks_org_queue";
const ORG_B: &str = "org-b";
/// The listing's source: the index must key the expression it orders by.
const LIST_RS: &str = include_str!("../../src/families/tasks/list.rs");

/// `PRIORITY_RANK_SQL` as `list.rs` declares it.
fn rank_sql() -> &'static str {
    let decl = "const PRIORITY_RANK_SQL: &str = \"";
    let at = LIST_RS.find(decl).expect("list.rs declares PRIORITY_RANK_SQL") + decl.len();
    let len = LIST_RS[at..].find('"').unwrap();
    &LIST_RS[at..at + len]
}

fn agent() -> Caller {
    Caller {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some("s1".into()),
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

struct H {
    hub: Hub,
    reg: Registry,
}

impl H {
    fn new() -> Self {
        let mut cfg = Config::for_home(std::env::temp_dir());
        cfg.human_identities = vec!["operator".into()];
        Self { hub: Hub::in_memory(cfg).unwrap(), reg: builtin_registry() }
    }

    async fn ok(&self, tool: &str, args: Value) -> Value {
        match self.reg.call(&self.hub, &agent(), tool, args.clone()).await {
            Ok(v) => v,
            Err(e) => panic!("{tool}({args}) failed: {e}"),
        }
    }

    fn sql(&self, sql: &str) {
        self.hub
            .db()
            .write(|tx| {
                tx.execute_batch(sql)?;
                Ok(())
            })
            .unwrap();
    }

    fn drop_index(&self) {
        self.sql(&format!("DROP INDEX {INDEX};"));
    }

    /// `EXPLAIN QUERY PLAN` details for `sql` with `params` bound.
    fn plan(&self, sql: &str, params: &[&dyn rusqlite::ToSql]) -> Vec<String> {
        self.hub
            .db()
            .read(|c| {
                let mut stmt = c.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
                let rows = stmt.query_map(params, |r| r.get::<_, String>(3))?.collect::<Result<_, _>>()?;
                Ok(rows)
            })
            .unwrap()
    }

    /// The ids `filter` selects in organization `org`, in the listing's
    /// order computed here (rank, then `created_at`, then id), read without
    /// any index.
    fn reference(&self, org: &str, filter: &str) -> Vec<i64> {
        let mut rows: Vec<(i64, String, i64)> = self
            .hub
            .db()
            .read(|c| {
                let mut stmt = c.prepare(&format!(
                    "SELECT id, priority, created_at FROM tasks NOT INDEXED WHERE org_id = ?1 AND {filter}"
                ))?;
                let rows = stmt
                    .query_map([org], |r| {
                        let rank = match r.get::<_, String>(1)?.as_str() {
                            "high" => 0,
                            "med" => 1,
                            _ => 2,
                        };
                        Ok((rank, r.get::<_, String>(2)?, r.get::<_, i64>(0)?))
                    })?
                    .collect::<Result<_, _>>()?;
                Ok(rows)
            })
            .unwrap();
        rows.sort();
        rows.into_iter().map(|(_, _, id)| id).collect()
    }

    /// Every page of `args` (with `limit`), following `next_cursor`, as the
    /// tool returned it. `between` runs after the first page.
    async fn pages(&self, args: &Value, limit: i64, between: Option<&str>) -> Vec<Value> {
        let mut out = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut a = args.clone();
            a["limit"] = json!(limit);
            if let Some(c) = &cursor {
                a["cursor"] = json!(c);
            }
            let page = self.ok("task_list", a).await;
            cursor = page["next_cursor"].as_str().map(str::to_string);
            assert_eq!(page["truncated"], json!(cursor.is_some()), "{page}");
            out.push(page);
            if out.len() == 1
                && let Some(sql) = between
            {
                self.sql(sql);
            }
            if cursor.is_none() {
                break;
            }
            assert!(out.len() < 200, "the cursor walk ends");
        }
        out
    }
}

fn ids(pages: &[Value]) -> Vec<i64> {
    pages
        .iter()
        .flat_map(|p| p["tasks"].as_array().unwrap().iter().map(|t| t["id"].as_i64().unwrap()))
        .collect()
}

/// A queue with ties: 48 default-organization tasks over three priorities,
/// two projects and one parent, `created_at` drawn from four instants (so
/// equal ranks tie on it and fall back to the id), some doing, done,
/// archived or parked; and organization B's tasks beside them, with the same
/// keys, which never appear.
async fn seed(h: &H) -> i64 {
    let root =
        h.ok("task_add", json!({ "title": "root", "priority": "med", "project": "alpha" })).await["id"]
            .as_i64()
            .unwrap();
    for i in 0..47 {
        let priority = ["high", "med", "low"][i % 3];
        let project = ["alpha", "beta"][i % 2];
        let mut args = json!({ "title": format!("task {i}"), "priority": priority, "project": project });
        if i % 5 == 0 {
            args["parent_id"] = json!(root);
        }
        h.ok("task_add", args).await;
    }
    h.sql(
        "UPDATE tasks SET created_at = '2026-01-0' || (1 + id % 4) || 'T00:00:00+00:00';
         UPDATE tasks SET status = 'doing' WHERE id % 7 = 3;
         UPDATE tasks SET status = 'done' WHERE id % 11 = 4;
         UPDATE tasks SET archived_at = '2026-02-01T00:00:00+00:00' WHERE id % 9 = 2;
         UPDATE tasks SET parked_at = '2026-02-02T00:00:00+00:00' WHERE id % 13 = 6;",
    );
    h.sql(&format!(
        "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at)
             VALUES ('{ORG_B}', '{ORG_B}', 'Org B', '[\"developer\"]', '2026-01-01T00:00:00+00:00');
         INSERT INTO tasks (title, priority, project, created_at, updated_at, org_id)
             SELECT 'b ' || id, priority, project, created_at, updated_at, '{ORG_B}' FROM tasks;"
    ));
    root
}

/// The listings the comparison walks: arguments, and the rows they select
/// as a SQL filter for the reference order.
fn shapes(root: i64) -> Vec<(Value, String)> {
    let live = "archived_at IS NULL AND parked_at IS NULL";
    vec![
        (json!({}), format!("status = 'open' AND {live}")),
        (json!({ "fields": "compact" }), format!("status = 'open' AND {live}")),
        (json!({ "status": "doing" }), format!("status = 'doing' AND {live}")),
        (json!({ "status": "done" }), format!("status = 'done' AND {live}")),
        (json!({ "project": "alpha" }), format!("status = 'open' AND project = 'alpha' AND {live}")),
        (json!({ "priority": "low" }), format!("status = 'open' AND priority = 'low' AND {live}")),
        (json!({ "parent_id": root }), format!("status = 'open' AND parent_id = {root} AND {live}")),
        (json!({ "status": "all" }), live.to_string()),
        (
            json!({ "archived": true, "status": "all" }),
            "archived_at IS NOT NULL AND parked_at IS NULL".to_string(),
        ),
        (
            json!({ "parked": true, "status": "all" }),
            "archived_at IS NULL AND parked_at IS NOT NULL".to_string(),
        ),
        (
            json!({ "archived": true }),
            "status = 'open' AND archived_at IS NOT NULL AND parked_at IS NULL".into(),
        ),
    ]
}

#[test]
fn the_index_keys_the_listings_own_order() {
    let rank = rank_sql();
    assert_eq!(rank, "CASE priority WHEN 'high' THEN 0 WHEN 'med' THEN 1 ELSE 2 END");
    // The indexed expression is the one the listing orders and pages by,
    // character for character; a changed expression needs a new part.
    assert!(QUEUE_ORDER.sql.contains(rank), "{}", QUEUE_ORDER.sql);
    for fragment in [
        "{PRIORITY_RANK_SQL} AS _page_rank",
        "ORDER BY _page_rank, created_at, id",
        "({PRIORITY_RANK_SQL} > ? OR ({PRIORITY_RANK_SQL} = ? AND (created_at > ? OR (created_at = ? AND id > ?))))",
        "\"archived_at IS NULL\"",
        "\"parked_at IS NULL\"",
        "f.push(\"org_id = ?\"",
    ] {
        assert!(LIST_RS.contains(fragment), "list.rs no longer has {fragment:?}: re-check the queue index");
    }
    assert!(
        QUEUE_ORDER.sql.contains("WHERE archived_at IS NULL AND parked_at IS NULL"),
        "the predicates are the live view's: {}",
        QUEUE_ORDER.sql
    );
}

#[tokio::test]
async fn the_default_queue_reads_in_index_order_without_a_sort() {
    let h = H::new();
    seed(&h).await;
    let rank = rank_sql();
    let select = format!("SELECT *, {rank} AS _page_rank FROM tasks WHERE org_id = ?1 AND status = ?2");
    let live = "archived_at IS NULL AND parked_at IS NULL";
    let order = "ORDER BY _page_rank, created_at, id LIMIT 101";
    let cursor =
        format!("({rank} > ?3 OR ({rank} = ?3 AND (created_at > ?4 OR (created_at = ?4 AND id > ?5))))");
    let first = format!("{select} AND {live} {order}");
    let next = format!("{select} AND {live} AND {cursor} {order}");
    let (org, status, at_rank, at, id) =
        (ua_core::DEFAULT_ORG, "open", 1_i64, "2026-01-02T00:00:00+00:00", 9_i64);
    let first_params: [&dyn rusqlite::ToSql; 2] = [&org, &status];
    let next_params: [&dyn rusqlite::ToSql; 5] = [&org, &status, &at_rank, &at, &id];

    for (name, sql, params) in
        [("first page", &first, &first_params[..]), ("next page", &next, &next_params[..])]
    {
        let plan = h.plan(sql, params);
        assert!(
            plan.iter().any(|d| d.contains(&format!("USING INDEX {INDEX} (org_id=? AND status=?"))),
            "{name}: {plan:?}"
        );
        assert!(!plan.iter().any(|d| d.contains("TEMP B-TREE")), "{name}: {plan:?}");
    }
    // The optional filters the index carries keep the same plan.
    for filter in ["project = 'alpha'", "priority = 'low'", "parent_id = 1"] {
        let plan = h.plan(&format!("{select} AND {filter} AND {live} {order}"), &first_params);
        assert!(plan.iter().any(|d| d.contains(INDEX)), "{filter}: {plan:?}");
        assert!(!plan.iter().any(|d| d.contains("TEMP B-TREE")), "{filter}: {plan:?}");
    }
    // The archived and parked views cannot use the partial index.
    for view in
        ["archived_at IS NOT NULL AND parked_at IS NULL", "archived_at IS NULL AND parked_at IS NOT NULL"]
    {
        let plan = h.plan(&format!("{select} AND {view} {order}"), &first_params);
        assert!(!plan.iter().any(|d| d.contains(INDEX)), "{view}: {plan:?}");
    }

    // Without the index, the same query sorts (the plan before the part).
    h.drop_index();
    let plan = h.plan(&first, &first_params);
    assert!(plan.iter().any(|d| d.contains("TEMP B-TREE FOR ORDER BY")), "{plan:?}");
}

#[tokio::test]
async fn every_page_sequence_matches_the_listing_without_the_index() {
    let h = H::new();
    let root = seed(&h).await;
    for limit in [1, 4, 7, 100] {
        let mut with = Vec::new();
        for (args, filter) in shapes(root) {
            let pages = h.pages(&args, limit, None).await;
            assert_eq!(ids(&pages), h.reference(ua_core::DEFAULT_ORG, &filter), "{args} limit {limit}");
            with.push(pages);
        }
        // The same walks with the index dropped, as the listing ran before
        // the part: identical pages, truncation and cursors.
        let h2 = H::new();
        seed(&h2).await;
        h2.drop_index();
        for ((args, _), expected) in shapes(root).into_iter().zip(&with) {
            let pages = h2.pages(&args, limit, None).await;
            assert_eq!(
                strip_times(&pages),
                strip_times(expected),
                "{args} limit {limit}: pages differ from the listing without the index"
            );
        }
    }
}

/// Pages without the per-hub wall-clock fields (`updated_at` is the time
/// `seed` ran on each hub); every key the order or cursor reads stays.
fn strip_times(pages: &[Value]) -> Vec<Value> {
    pages
        .iter()
        .map(|p| {
            let mut p = p.clone();
            for t in p["tasks"].as_array_mut().unwrap() {
                let t = t.as_object_mut().unwrap();
                t.remove("updated_at");
            }
            p
        })
        .collect()
}

#[tokio::test]
async fn a_priority_change_between_pages_pages_as_before() {
    // After the first page, two live open high tasks move to low and med and
    // a low one to high: the cursor keeps its place in the order (a moved
    // task can appear again or be skipped), as it did without the index.
    let change =
        "UPDATE tasks SET priority = 'low' WHERE id = 5; UPDATE tasks SET priority = 'med' WHERE id = 8;
                  UPDATE tasks SET priority = 'high' WHERE id = 7;";
    let mut walks = Vec::new();
    for drop in [false, true] {
        let h = H::new();
        seed(&h).await;
        if drop {
            h.drop_index();
        }
        walks.push(strip_times(&h.pages(&json!({}), 3, Some(change)).await));
    }
    assert_eq!(walks[0], walks[1]);
    assert!(ids(&walks[0]).len() > 3);
}

#[tokio::test]
async fn an_unknown_cursor_version_is_still_refused() {
    let h = H::new();
    seed(&h).await;
    let cursor = hex::encode(json!([2, 1, "2026-01-02T00:00:00+00:00", 9]).to_string());
    let e = h.reg.call(&h.hub, &agent(), "task_list", json!({ "cursor": cursor })).await.unwrap_err();
    assert_eq!(e.code(), "invalid_argument", "{e}");
}

/// A populated database from the build before the part takes it on open;
/// opening again applies nothing. The build before refuses the migrated
/// file (the unknown-part fence) and accepts it again after the documented
/// manual rollback, which drops the index and its record.
#[tokio::test]
async fn a_populated_database_takes_the_index_on_open_and_rolls_back_by_hand() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(dir.path().join("home"));
    cfg.human_identities = vec!["operator".into()];
    // Every part but this one: the registration prefix before it, then the
    // parts registered after it (`memory.feedback.v1` and its tenant part),
    // which touch no task table, so a store that has them and lacks this part
    // stands for the build before.
    let before: Vec<ua_store::Part> = ua_tools::schema_parts()
        .into_iter()
        .take_while(|p| p.name != QUEUE_ORDER.name)
        .chain(ua_tools::schema_parts().into_iter().skip_while(|p| p.name != QUEUE_ORDER.name).skip(1))
        .collect();
    assert_eq!(before.len() + 1, ua_tools::schema_parts().len());
    let known_before: Vec<&str> =
        ua_tools::known_schema_part_names().into_iter().filter(|n| *n != QUEUE_ORDER.name).collect();
    {
        let db = ua_store::Db::open(&cfg.db_path(), &before).unwrap();
        db.write(|tx| {
            tx.execute_batch(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 300)
                 INSERT INTO tasks (title, priority, status, created_at, updated_at, archived_at, parked_at)
                 SELECT 'legacy ' || i,
                        CASE i % 3 WHEN 0 THEN 'high' WHEN 1 THEN 'med' ELSE 'low' END,
                        CASE i % 4 WHEN 3 THEN 'doing' ELSE 'open' END,
                        '2026-01-0' || (1 + i % 5) || 'T00:00:00+00:00', '2026-01-01T00:00:00+00:00',
                        CASE WHEN i % 10 = 0 THEN '2026-02-01T00:00:00+00:00' END,
                        CASE WHEN i % 15 = 1 THEN '2026-02-01T00:00:00+00:00' END
                 FROM n;",
            )?;
            Ok(())
        })
        .unwrap();
    }
    let has_index = |path: &std::path::Path| -> bool {
        let c = rusqlite::Connection::open(path).unwrap();
        c.query_row("SELECT count(*) FROM sqlite_master WHERE type = 'index' AND name = ?1", [INDEX], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap()
            == 1
    };
    let path = cfg.db_path();
    assert!(!has_index(&path));

    // The upgrade applies exactly this part; a second pass applies nothing.
    {
        let mut conn = rusqlite::Connection::open(&path).unwrap();
        assert_eq!(
            ua_store::schema::apply(&mut conn, &ua_tools::schema_parts()).unwrap(),
            [QUEUE_ORDER.name]
        );
        assert!(ua_store::schema::apply(&mut conn, &ua_tools::schema_parts()).unwrap().is_empty());
    }
    assert!(has_index(&path));
    let walk = {
        let hub = Hub::open(cfg.clone()).unwrap();
        let h = H { hub, reg: builtin_registry() };
        let pages = h.pages(&json!({}), 25, None).await;
        assert_eq!(
            ids(&pages),
            h.reference(
                ua_core::DEFAULT_ORG,
                "status = 'open' AND archived_at IS NULL AND parked_at IS NULL"
            )
        );
        pages
    };

    // The build before refuses the migrated file, naming only this part.
    let fence = ua_store::identity::fence_at(&path, &known_before).unwrap();
    assert!(fence.refuses);
    assert_eq!(fence.unknown_parts, [QUEUE_ORDER.name]);

    // Manual rollback (hub stopped): drop the index and its record. The
    // build before accepts the file again, with every row kept, and the
    // listing pages the same without the index.
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(&format!(
            "BEGIN; DROP INDEX {INDEX}; DELETE FROM schema_parts WHERE name = '{}'; COMMIT;",
            QUEUE_ORDER.name
        ))
        .unwrap();
    }
    assert!(!ua_store::identity::fence_at(&path, &known_before).unwrap().refuses);
    {
        let db = ua_store::Db::open(&path, &before).unwrap();
        let rows: i64 =
            db.read(|c| Ok(c.query_row("SELECT count(*) FROM tasks", [], |r| r.get(0))?)).unwrap();
        assert_eq!(rows, 300);
    }
    // Opening with this build again re-applies the part.
    let hub = Hub::open(cfg.clone()).unwrap();
    let h = H { hub, reg: builtin_registry() };
    assert_eq!(h.pages(&json!({}), 25, None).await, walk);
    drop(h);
    assert!(has_index(&path));
}
