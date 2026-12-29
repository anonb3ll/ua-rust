//! Page-wide task reads look up rows by id (task #3040).
//!
//! `task_list` decorates a page with `ua_store::task_reads` queries, and its
//! ranked mode loads hit rows the same way, each keyed by a JSON array of task
//! ids. Without planner statistics SQLite preferred an `org_id`-prefixed index
//! for these and walked every task in the organization for a page of a few
//! rows. These tests pin the rowid plan on a fresh hub, which has no
//! statistics, so a regression shows here and not only as slow pages.

use ua_core::{Config, DEFAULT_ORG};
use ua_tools::Hub;

fn plan(hub: &Hub, sql: &str) -> String {
    hub.db()
        .read(|c| {
            let mut stmt = c.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
            let rows = stmt
                .query_map(rusqlite::params![DEFAULT_ORG, "[1,2,3]"], |r| r.get::<_, String>(3))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows.join(" | "))
        })
        .unwrap()
}

fn assert_rowid_lookups(name: &str, plan: &str) {
    assert!(
        plan.contains("INTEGER PRIMARY KEY (rowid=?)"),
        "{name} must look tasks up by rowid, got: {plan}"
    );
    assert!(
        !plan.contains("(org_id=?)"),
        "{name} must not walk an org_id-prefixed index over the organization, got: {plan}"
    );
}

#[test]
fn page_decoration_and_ranked_rows_use_rowid_lookups() {
    let hub = Hub::in_memory(Config::for_home(std::env::temp_dir())).unwrap();
    let queries = [
        ("task_parent_links", ua_store::task_reads::PARENT_LINKS_SQL),
        ("task_updated_at", ua_store::task_reads::UPDATED_AT_SQL),
        ("ranked page rows", ua_tools::families::tasks::TASK_ROWS_BY_IDS_SQL),
    ];
    for (name, sql) in queries {
        assert_rowid_lookups(name, &plan(&hub, sql));
    }
}
