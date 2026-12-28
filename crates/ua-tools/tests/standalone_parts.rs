//! Every standalone schema part, stopped where it hurts: its work committed
//! and its record did not (`ua_store::schema`, task #2790). The build before
//! the part must refuse that database, and this build must finish the upgrade.

use rusqlite::Connection;
use ua_store::schema::PartKind;
use ua_store::{Db, Part};

#[test]
fn an_upgrade_stopped_before_its_record_never_opens_in_the_older_build() {
    let all = ua_tools::schema_parts();
    let standalone: Vec<usize> =
        (0..all.len()).filter(|i| matches!(all[*i].kind, PartKind::Procedure(p) if p.standalone)).collect();
    assert!(standalone.len() >= 11, "the tree has eleven or more: {}", standalone.len());
    let dir = tempfile::tempdir().unwrap();
    for i in standalone {
        let name = all[i].name;
        let (before, through): (&[Part], &[Part]) = (&all[..i], &all[..=i]);
        let path = dir.path().join(format!("{name}.db"));
        drop(Db::open(&path, before).unwrap());
        // The process dies between the two commits: the record is refused.
        let sql = |sql: &str| Connection::open(&path).unwrap().execute_batch(sql).unwrap();
        sql("CREATE TRIGGER stop BEFORE UPDATE ON schema_parts BEGIN SELECT RAISE(ABORT, 'stopped'); END;");
        let e = Db::open(&path, through).err().unwrap_or_else(|| panic!("{name}: recorded")).to_string();
        assert!(e.contains("stopped"), "{name}: {e}");
        sql("DROP TRIGGER stop;");

        let e = Db::open(&path, before).err().unwrap_or_else(|| panic!("{name}: the older build opened it"));
        let newer = e.downcast_ref::<ua_store::schema::NewerSchema>();
        assert_eq!(newer.map(|n| n.unknown.as_slice()), Some(&[name.to_string()][..]), "{name}: {e:#}");

        drop(Db::open(&path, &all).unwrap_or_else(|e| panic!("{name}: {e:#}")));
        let conn = Connection::open(&path).unwrap();
        assert!(ua_store::schema::unrecorded_parts(&conn, &all).unwrap().is_empty(), "{name}");
        let started: i64 = conn
            .query_row("SELECT COUNT(*) FROM schema_parts WHERE checksum LIKE 'started:%'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(started, 0, "{name}");
    }
}
