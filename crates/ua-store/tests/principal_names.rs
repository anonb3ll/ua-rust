//! Slice I7e of `docs/identity-migration.md` (open question 5): ledger
//! attribution through renames and reuse.
//!
//! - A new event carries `actor: {org_id, kind, id}`, stamped by the ledger
//!   from the verified principal scoped over the write
//!   (`ledger::scope_actor`), only when the event's originator is exactly the
//!   caller's label: a claimed label never yields an id.
//! - A legacy event (before the `actor_from_seq` marker) is attributed by
//!   resolving its originator through `principal_names` at the event's own
//!   `created_at`.
//! - Both survive a rename done directly in SQL, and a label reused after
//!   the rename does not take the old holder's events.
//!
//! The store here is the ledger, the organization part and the principal
//! parts over minimal `agents` / `nodes` tables; every value is fake.

use rusqlite::params;
use serde_json::{Value, json};
use ua_core::identity::Transport;
use ua_core::{ActorKind, Caller, PrincipalKind, Profile, UaError};
use ua_store::attribution::{Attribution, Via, attribute};
use ua_store::db::Db;
use ua_store::ledger::{self, EventInput, LedgerActor};
use ua_store::principals::{PRINCIPALS_PART, STORE_PART, mint_agent_id};
use ua_store::{Part, SchemaPart};

const AGENTS: SchemaPart = SchemaPart {
    name: "test.agents",
    sql: "
CREATE TABLE agents (label TEXT PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default', created_at TEXT NOT NULL);
CREATE TABLE nodes (node TEXT PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default', registered_at TEXT NOT NULL);
",
};

fn db() -> Db {
    let parts: [Part; 6] = [
        ledger::SCHEMA.into(),
        ledger::META_SCHEMA.into(),
        ua_store::org::STORE_PART.into(),
        AGENTS.into(),
        STORE_PART.into(),
        PRINCIPALS_PART.into(),
    ];
    let db = Db::open_in_memory(&parts).unwrap();
    db.write(|tx| {
        tx.execute(
            "INSERT INTO orgs (id, slug, display_name, created_at) VALUES ('org-b', 'org-b', 'B', ?1)",
            [ua_core::time::now()],
        )?;
        Ok(())
    })
    .unwrap();
    db
}

fn sql(db: &Db, s: &str, p: &[&dyn rusqlite::ToSql]) {
    db.write(|tx| {
        tx.execute(s, p)?;
        Ok(())
    })
    .unwrap();
}

/// An agent row born at `at`, with a fresh id; returns the id.
fn agent(db: &Db, org: &str, label: &str, at: &str) -> String {
    let id = mint_agent_id().to_string();
    sql(
        db,
        "INSERT INTO agents (org_id, label, created_at, agent_id) VALUES (?1, ?2, ?3, ?4)",
        &[&org, &label, &at, &id],
    );
    id
}

/// A legacy event, copied in as an import copies one (no stamping build has
/// appended yet, so it sits before the `actor_from_seq` marker).
fn legacy(db: &Db, org: &str, originator: &str, at: &str, payload: Value) -> i64 {
    db.write(|tx| {
        tx.execute(
            "INSERT INTO event_log (ulid, channel, payload, originator, created_at, org_id) \
             VALUES (?1, 'agent.task.completed', ?2, ?3, ?4, ?5)",
            params![ulid::Ulid::generate().to_string(), payload.to_string(), originator, at, org],
        )?;
        Ok(tx.last_insert_rowid())
    })
    .unwrap()
}

fn caller(org: &str, label: &str, principal: Option<&str>) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Http,
        org_id: org.into(),
        principal_kind: principal.map(|_| PrincipalKind::Agent),
        principal_id: principal.map(str::to_string),
        oauth: None,
    }
}

/// Append one event inside a call by `who`, the way the registry scopes a
/// governed call, attributed to `originator`.
async fn append_as(
    db: &Db,
    who: &Caller,
    channel: &str,
    originator: &str,
    payload: Value,
) -> Result<i64, UaError> {
    let (db, channel, originator) = (db.clone(), channel.to_string(), originator.to_string());
    ledger::scope_actor(LedgerActor::of(who), async move {
        db.write_async(move |tx| {
            let ev =
                ledger::append(tx, EventInput::new(ua_core::DEFAULT_ORG, channel, payload).by(originator))?;
            Ok(ev.expect("not deduplicated").seq)
        })
        .await
    })
    .await
}

fn payload(db: &Db, seq: i64) -> Value {
    db.read(|c| {
        let p: String = c.query_row("SELECT payload FROM event_log WHERE seq = ?1", [seq], |r| r.get(0))?;
        Ok(serde_json::from_str(&p).unwrap())
    })
    .unwrap()
}

fn who(db: &Db, seq: i64) -> Attribution {
    db.read(|c| attribute(c, seq)).unwrap().expect("the event exists")
}

fn principal(id: &str, via: Via) -> Attribution {
    Attribution::Principal { org_id: "default".into(), kind: "agent".into(), id: id.into(), via }
}

fn unknown(reason: &'static str) -> Attribution {
    Attribution::Unknown { reason }
}

#[tokio::test]
async fn a_rename_by_sql_keeps_every_event_on_the_same_principal() {
    let db = db();
    let a = agent(&db, "default", "builder-1", "2026-01-01T00:00:00+00:00");
    let old = legacy(&db, "default", "builder-1", "2026-01-02T00:00:00+00:00", json!({ "task_id": 1 }));
    // The first stamping append marks where legacy ends.
    let bound = caller("default", "builder-1", Some(&a));
    let new =
        append_as(&db, &bound, "agent.task.completed", "builder-1", json!({ "task_id": 2 })).await.unwrap();
    assert!(db.read(ledger::actor_from_seq).unwrap().is_some_and(|from| old < from && from <= new));
    assert_eq!(payload(&db, new)["actor"], json!({ "org_id": "default", "kind": "agent", "id": a }));
    assert!(payload(&db, old).get("actor").is_none(), "a legacy row is never rewritten");

    sql(&db, "UPDATE agents SET label = 'builder-9' WHERE agent_id = ?1", &[&a]);

    assert_eq!(who(&db, old), principal(&a, Via::NameAt), "legacy: the name it held at the event's time");
    assert_eq!(who(&db, new), principal(&a, Via::Actor), "stamped: the id, whatever its label is now");
}

#[tokio::test]
async fn a_reused_label_does_not_take_the_old_holders_events() {
    let db = db();
    let a = agent(&db, "default", "builder-1", "2026-01-01T00:00:00+00:00");
    let a_event = legacy(&db, "default", "builder-1", "2026-01-02T00:00:00+00:00", json!({ "task_id": 1 }));
    // Rename A away (the trigger closes its interval now), then reuse the
    // label for B, born later.
    sql(&db, "UPDATE agents SET label = 'builder-9' WHERE agent_id = ?1", &[&a]);
    let b = agent(&db, "default", "builder-1", "2099-01-01T00:00:00+00:00");
    let b_event = legacy(&db, "default", "builder-1", "2099-01-02T00:00:00+00:00", json!({ "task_id": 2 }));
    let between = legacy(&db, "default", "builder-1", "2098-01-01T00:00:00+00:00", json!({ "task_id": 3 }));

    assert_eq!(who(&db, a_event), principal(&a, Via::NameAt));
    assert_eq!(who(&db, b_event), principal(&b, Via::NameAt), "the new holder only from its own birth");
    assert_eq!(who(&db, between), unknown("no_principal_at"), "nobody held the name then");

    // Stamped events after the reuse: each holder's own id, never the other's.
    let a_now = caller("default", "builder-9", Some(&a));
    let b_now = caller("default", "builder-1", Some(&b));
    let by_a =
        append_as(&db, &a_now, "agent.task.completed", "builder-9", json!({ "task_id": 4 })).await.unwrap();
    let by_b =
        append_as(&db, &b_now, "agent.task.completed", "builder-1", json!({ "task_id": 5 })).await.unwrap();
    assert_eq!(who(&db, by_a), principal(&a, Via::Actor));
    assert_eq!(who(&db, by_b), principal(&b, Via::Actor));
    // And the legacy events read the same after the marker was set.
    assert_eq!(who(&db, a_event), principal(&a, Via::NameAt));
    assert_eq!(who(&db, b_event), principal(&b, Via::NameAt));
}

#[test]
fn an_event_in_the_second_a_name_changed_hands_is_ambiguous_not_guessed() {
    let db = db();
    let (a, b) = (mint_agent_id().to_string(), mint_agent_id().to_string());
    // Two intervals of one name meeting at one second, written directly.
    sql(
        &db,
        "INSERT INTO principal_names (org_id, kind, id, label, from_at) \
         VALUES ('default', 'agent', ?1, 'builder-1', '2026-01-01T00:00:00+00:00')",
        &[&a],
    );
    sql(&db, "UPDATE principal_names SET to_at = '2026-06-01T00:00:00+00:00' WHERE id = ?1", &[&a]);
    sql(
        &db,
        "INSERT INTO principal_names (org_id, kind, id, label, from_at) \
         VALUES ('default', 'agent', ?1, 'builder-1', '2026-06-01T00:00:00+00:00')",
        &[&b],
    );
    let edge = legacy(&db, "default", "builder-1", "2026-06-01T00:00:00+00:00", json!({}));
    let before = legacy(&db, "default", "builder-1", "2026-05-31T23:59:59+00:00", json!({}));
    let after = legacy(&db, "default", "builder-1", "2026-06-01T00:00:01+00:00", json!({}));
    assert_eq!(who(&db, edge), unknown("ambiguous"));
    assert_eq!(who(&db, before), principal(&a, Via::NameAt));
    assert_eq!(who(&db, after), principal(&b, Via::NameAt));
    // The name in another organization is another timeline.
    let elsewhere = legacy(&db, "org-b", "builder-1", "2026-03-01T00:00:00+00:00", json!({}));
    assert_eq!(who(&db, elsewhere), unknown("no_principal_at"));
}

#[tokio::test]
async fn a_claimed_label_yields_no_actor_id() {
    let db = db();
    let a = agent(&db, "default", "builder-1", "2026-01-01T00:00:00+00:00");
    let _peer = agent(&db, "default", "builder-2", "2026-01-01T00:00:00+00:00");

    // An anonymous caller naming a live agent's label.
    let anonymous = caller("default", "builder-1", None);
    let claimed = append_as(&db, &anonymous, "agent.task.completed", "builder-1", json!({})).await.unwrap();
    assert!(payload(&db, claimed).get("actor").is_none());
    assert_eq!(who(&db, claimed), unknown("not_recorded"), "no label fallback after the marker");

    // A verified agent writing an event attributed to another label.
    let bound = caller("default", "builder-1", Some(&a));
    let other = append_as(&db, &bound, "agent.task.completed", "builder-2", json!({})).await.unwrap();
    assert!(payload(&db, other).get("actor").is_none());
    assert_eq!(who(&db, other), unknown("not_recorded"));

    // Outside any scoped call (a system job, the CLI): no actor either.
    let bare = db
        .write(|tx| {
            Ok(ledger::append(
                tx,
                EventInput::new(ua_core::DEFAULT_ORG, "agent.task.completed", json!({})).by("builder-1"),
            )?
            .unwrap()
            .seq)
        })
        .unwrap();
    assert_eq!(who(&db, bare), unknown("not_recorded"));

    // A writer cannot hand the ledger an actor object of its own on a hub
    // channel; a client channel's payload is the client's and never read as one.
    let forged = json!({ "actor": { "org_id": "default", "kind": "agent", "id": a } });
    let err = append_as(&db, &bound, "agent.task.completed", "builder-1", forged.clone()).await.unwrap_err();
    assert_eq!(err.reason_code(), Some("actor_reserved"), "{err}");
    let client = append_as(&db, &bound, "sdk.note", "builder-1", forged).await.unwrap();
    assert_eq!(payload(&db, client)["actor"]["id"], json!(a), "the client's payload is kept as written");
    assert_eq!(who(&db, client), unknown("not_recorded"));
    // A label belongs in `actor_label`. A writer-supplied `actor` of any type on
    // a hub channel is refused, so the ledger's own stamp is the only `actor`
    // a reader can see there (#3008).
    let err = append_as(&db, &bound, "agent.task.completed", "builder-1", json!({ "actor": "builder-1" }))
        .await
        .unwrap_err();
    assert_eq!(err.reason_code(), Some("actor_reserved"), "{err}");
    let labelled =
        append_as(&db, &bound, "agent.task.completed", "builder-1", json!({ "actor_label": "builder-1" }))
            .await
            .unwrap();
    assert_eq!(payload(&db, labelled)["actor_label"], json!("builder-1"));
    assert_eq!(payload(&db, labelled)["actor"]["id"], json!(a), "the verified principal is stamped");
    // The chain still verifies: the actor sits inside the hashed payload,
    // under the existing hash form.
    let report = db.read(ledger::verify).unwrap();
    assert!(report.ok, "{report:?}");
    let forms: Vec<i64> = db
        .read(|c| {
            let mut st = c.prepare("SELECT DISTINCT hash_v FROM event_log")?;
            Ok(st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?)
        })
        .unwrap();
    assert_eq!(forms, [ledger::HASH_V2]);
}

#[tokio::test]
async fn another_organizations_actor_never_reaches_the_default_ledger() {
    let db = db();
    let b_id = agent(&db, "org-b", "builder-b", "2026-01-01T00:00:00+00:00");
    let in_b = caller("org-b", "builder-b", Some(&b_id));
    // An org-b caller's event in the default organization's ledger
    // (`ORG-EVENT-DEFAULT`): the key is present and null, as the approval
    // pairs are, so the row keeps its shape and carries no org-b id.
    let seq = append_as(&db, &in_b, "agent.task.completed", "builder-b", json!({})).await.unwrap();
    assert_eq!(payload(&db, seq)["actor"], Value::Null);
    assert!(!payload(&db, seq).to_string().contains(&b_id));
    assert_eq!(who(&db, seq), unknown("redacted"));
}

#[test]
fn an_unknown_kind_reads_unknown_and_never_falls_back_to_the_label() {
    let db = db();
    let a = agent(&db, "default", "builder-1", "2026-01-01T00:00:00+00:00");
    // Mark the ledger as stamped, then copy in a row whose actor names a
    // kind this build does not know, under a live label.
    let first = db
        .write(|tx| {
            Ok(ledger::append(tx, EventInput::new(ua_core::DEFAULT_ORG, "agent.task.completed", json!({})))?
                .unwrap()
                .seq)
        })
        .unwrap();
    let odd = legacy(
        &db,
        "default",
        "builder-1",
        &ua_core::time::now(),
        json!({ "actor": { "org_id": "default", "kind": "robot", "id": a } }),
    );
    assert!(odd > first);
    assert_eq!(who(&db, odd), unknown("unknown_kind"));
    let foreign = legacy(
        &db,
        "default",
        "builder-1",
        &ua_core::time::now(),
        json!({ "actor": { "org_id": "org-b", "kind": "agent", "id": a } }),
    );
    assert_eq!(who(&db, foreign), unknown("other_organization"));
}

/// Fix round: the boundary between legacy and stamped events is the
/// hash-chained `identity.actor.stamped_from` event. The `ledger_meta` row
/// is a cache: moving or deleting it changes no attribution, and deleting
/// the event breaks verification.
#[tokio::test]
async fn moving_the_meta_row_does_not_change_attribution() {
    let db = db();
    let a = agent(&db, "default", "builder-1", "2026-01-01T00:00:00+00:00");
    let bound = caller("default", "builder-1", Some(&a));
    let stamped = append_as(&db, &bound, "agent.task.completed", "builder-1", json!({})).await.unwrap();
    // Seq `stamped + 1` is the boundary, written in the same transaction.
    let (channel, originator, marker): (String, String, String) = db
        .read(|c| {
            Ok(c.query_row(
                "SELECT channel, originator, payload FROM event_log WHERE seq = ?1",
                [stamped + 1],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?)
        })
        .unwrap();
    assert_eq!(channel, ledger::ACTOR_MARKER_CHANNEL);
    assert_eq!(originator, "system");
    assert_eq!(serde_json::from_str::<Value>(&marker).unwrap(), json!({ "from_seq": stamped }));
    // An unverified write under the same live label after the boundary.
    let anonymous = caller("default", "builder-1", None);
    let claimed = append_as(&db, &anonymous, "agent.task.completed", "builder-1", json!({})).await.unwrap();
    assert_eq!(who(&db, claimed), unknown("not_recorded"));

    // Push the cached boundary past every row: were it read, the claimed row
    // would turn legacy and resolve to the live label's holder.
    let set_meta = |v: i64| {
        sql(&db, "UPDATE ledger_meta SET value = ?1 WHERE key = ?2", &[&v, &ledger::ACTOR_FROM_KEY]);
    };
    set_meta(i64::MAX);
    assert_eq!(who(&db, claimed), unknown("not_recorded"), "the meta row is not read");
    assert_eq!(who(&db, stamped), principal(&a, Via::Actor));
    set_meta(1);
    assert_eq!(db.read(ledger::actor_from_seq).unwrap(), Some(stamped));
    sql(&db, "DELETE FROM ledger_meta WHERE key = ?1", &[&ledger::ACTOR_FROM_KEY]);
    assert_eq!(db.read(ledger::actor_from_seq).unwrap(), Some(stamped));
    assert_eq!(who(&db, claimed), unknown("not_recorded"));
    // Later writes never add a second boundary.
    append_as(&db, &bound, "agent.task.completed", "builder-1", json!({})).await.unwrap();
    let markers: i64 = db
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE channel = ?1",
                [ledger::ACTOR_MARKER_CHANNEL],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(markers, 1);
    assert!(db.read(ledger::verify).unwrap().ok);

    // Removing the boundary itself is tampering the chain shows.
    db.write(|tx| {
        tx.execute_batch("DROP TRIGGER event_log_no_delete")?;
        tx.execute("DELETE FROM event_log WHERE seq = ?1", [stamped + 1])?;
        Ok(())
    })
    .unwrap();
    let report = db.read(ledger::verify).unwrap();
    assert!(!report.ok, "{report:?}");
}

/// On a stamped event, a writer-supplied `actor` is never attribution — and
/// since `#3008` it is never recorded at all on a hub channel: the write is
/// refused (`actor_reserved`) whatever the type, so only the ledger's own
/// `{org_id, kind, id}` object can appear there. A client channel keeps the
/// client's payload as written, where a string names nobody.
#[tokio::test]
async fn a_writer_supplied_actor_string_is_never_read_as_attribution() {
    let db = db();
    let a = agent(&db, "default", "builder-1", "2026-01-01T00:00:00+00:00");
    let _b = agent(&db, "default", "builder-2", "2026-01-01T00:00:00+00:00");
    let bound = caller("default", "builder-1", Some(&a));
    let anonymous = caller("default", "builder-1", None);
    // Set the boundary first, so every row below is read as stamped.
    let first = append_as(&db, &bound, "agent.task.completed", "builder-1", json!({})).await.unwrap();
    assert!(db.read(ledger::actor_from_seq).unwrap().is_some_and(|f| f <= first));

    // Every writer-supplied `actor` on a hub channel is refused — verified or
    // not, string or object — so the only `actor` a reader sees there is the
    // stamp the ledger wrote (#3008).
    for value in [json!("builder-1"), json!(a), json!("builder-2")] {
        let err = append_as(&db, &anonymous, "agent.task.completed", "builder-1", json!({ "actor": value }))
            .await
            .unwrap_err();
        assert_eq!(err.reason_code(), Some("actor_reserved"), "{err}");
    }
    let err = append_as(&db, &bound, "agent.task.completed", "builder-1", json!({ "actor": "builder-2" }))
        .await
        .unwrap_err();
    assert_eq!(err.reason_code(), Some("actor_reserved"), "{err}");
    // A client channel's payload is the client's: its string is kept as written
    // and never read as attribution.
    let client =
        append_as(&db, &bound, "sdk.note", "builder-1", json!({ "actor": "builder-1" })).await.unwrap();
    assert!(payload(&db, client)["actor"].is_string(), "the writer's string is kept as written");
    assert_eq!(who(&db, client), unknown("not_recorded"), "a string names nobody");
    // Outside any call, too.
    let bare_err = db
        .write(|tx| {
            ledger::append(
                tx,
                EventInput::new(
                    ua_core::DEFAULT_ORG,
                    "agent.task.completed",
                    json!({ "actor": "builder-2" }),
                )
                .by("builder-2"),
            )
        })
        .unwrap_err();
    assert_eq!(bare_err.reason_code(), Some("actor_reserved"), "{bare_err}");
}
