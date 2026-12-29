//! The runtime half of ledger attribution (`#3008`).
//!
//! `ua_store::ledger::stamp_actor` writes the caller's verified principal into
//! an event's payload as `actor: {org_id, kind, id}` on every hub-written
//! channel. The static guard in `actor_key_guard.rs` catches a literal `actor`
//! key in a writer; it cannot see one assembled at runtime, and before this the
//! ledger trusted any pre-existing `actor` key and dropped the stamp instead.
//! These tests pin the runtime rule: on a non-client channel a writer-supplied
//! `actor` of *any* type is refused (`actor_reserved`) and nothing is recorded,
//! while the client channels (`sdk.*`, `agent.log*`), whose payload the client
//! writes, keep their own `actor` and are never stamped.

use serde_json::{Value, json};
use ua_core::identity::Transport;
use ua_core::{ActorKind, Caller, PrincipalKind, Profile};
use ua_store::Part;
use ua_store::db::Db;
use ua_store::ledger::{self, ACTOR_KEY, EventInput, LedgerActor, scope_actor};

const AGENT_ID: &str = "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b";

fn db() -> Db {
    let parts: [Part; 3] =
        [ledger::SCHEMA.into(), ledger::META_SCHEMA.into(), ua_store::org::STORE_PART.into()];
    Db::open_in_memory(&parts).unwrap()
}

/// The caller a governed tool call runs as: a bound agent in the default
/// organization, with a verified principal.
fn bound_caller() -> Caller {
    Caller {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Http,
        org_id: "default".into(),
        principal_kind: Some(PrincipalKind::Agent),
        principal_id: Some(AGENT_ID.into()),
        oauth: None,
    }
}

/// Events a test wrote, excluding the ledger's own attribution marker, which
/// the first append seeds.
fn row_count(db: &Db) -> i64 {
    db.read(|c| {
        c.query_row(
            "SELECT COUNT(*) FROM event_log WHERE channel != ?1",
            [ledger::ACTOR_MARKER_CHANNEL],
            |r| r.get(0),
        )
        .map_err(Into::into)
    })
    .unwrap()
}

fn payload_of(db: &Db, channel: &str) -> Value {
    db.read(|c| {
        c.query_row("SELECT payload FROM event_log WHERE channel = ?1", [channel], |r| r.get::<_, String>(0))
            .map_err(Into::into)
    })
    .map(|s: String| serde_json::from_str(&s).unwrap())
    .unwrap()
}

/// A key the static scanner cannot see: built at runtime from the public
/// constant, never written as a literal in this file.
fn runtime_actor_payload(value: Value) -> Value {
    let mut obj = json!({ "task_id": 7 });
    obj.as_object_mut().unwrap().insert(format!("{}{}", "act", "or"), value);
    obj
}

#[tokio::test]
async fn a_runtime_assembled_actor_key_cannot_suppress_the_stamp() {
    let db = db();
    let actor = LedgerActor::of(&bound_caller());
    assert!(actor.is_some(), "the test caller must be a verified agent principal");
    let before = row_count(&db);
    let err = scope_actor(actor, async {
        db.write_async(|tx| {
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.task.completed",
                    runtime_actor_payload(json!("someone-else")),
                )
                .by("builder-1"),
            )
        })
        .await
    })
    .await
    .expect_err("a writer-supplied `actor` must be refused, not silently trusted");
    assert_eq!(err.code(), "invalid_argument");
    assert_eq!(err.reason_code(), Some("actor_reserved"));
    assert_eq!(row_count(&db), before, "a refused event must not be recorded");
}

#[tokio::test]
async fn a_writer_supplied_actor_object_is_still_refused() {
    let db = db();
    let actor = LedgerActor::of(&bound_caller());
    let err = scope_actor(actor, async {
        db.write_async(|tx| {
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.task.completed",
                    runtime_actor_payload(json!({ "id": AGENT_ID, "kind": "agent", "org_id": "default" })),
                )
                .by("builder-1"),
            )
        })
        .await
    })
    .await
    .expect_err("an `actor` object written by the event's writer is refused");
    assert_eq!(err.reason_code(), Some("actor_reserved"));
}

#[tokio::test]
async fn without_a_scoped_caller_a_writer_still_cannot_forge_actor() {
    // No `scope_actor` here: there is no stamp to suppress, and the rule is
    // absolute on hub-written channels. A reader must never see an `actor` the
    // ledger did not write.
    let db = db();
    let err = db
        .write(|tx| {
            ledger::append(
                tx,
                EventInput::new("default", "agent.task.completed", runtime_actor_payload(json!("operator")))
                    .by("operator"),
            )
        })
        .expect_err("a forged `actor` is refused with or without a scoped caller");
    assert_eq!(err.reason_code(), Some("actor_reserved"));
    assert_eq!(row_count(&db), 0);
}

#[tokio::test]
async fn a_client_channel_keeps_its_own_actor_and_is_never_stamped() {
    let db = db();
    let actor = LedgerActor::of(&bound_caller());
    scope_actor(actor, async {
        db.write_async(|tx| {
            for (n, channel) in ["sdk.connect.check", "agent.log"].into_iter().enumerate() {
                ledger::append(
                    tx,
                    EventInput::new("default", channel, runtime_actor_payload(json!("client-label")))
                        .by(format!("label-{n}")),
                )?;
            }
            Ok(())
        })
        .await
    })
    .await
    .expect("the client writes these payloads; an `actor` there is legal");
    for channel in ["sdk.connect.check", "agent.log"] {
        let p = payload_of(&db, channel);
        assert_eq!(p[ACTOR_KEY], json!("client-label"), "the client's own `actor` is left alone");
    }
}

#[tokio::test]
async fn actor_label_is_left_alone_and_the_verified_stamp_is_added() {
    let db = db();
    let actor = LedgerActor::of(&bound_caller());
    scope_actor(actor, async {
        db.write_async(|tx| {
            ledger::append(
                tx,
                EventInput::new(
                    "default",
                    "agent.dispatch.transition",
                    json!({ "task_id": 7, "actor_label": "builder-1" }),
                )
                .by("builder-1"),
            )
        })
        .await
    })
    .await
    .expect("`actor_label` is the supported place for a human-readable label");
    let p = payload_of(&db, "agent.dispatch.transition");
    assert_eq!(p["actor_label"], json!("builder-1"));
    assert_eq!(p[ACTOR_KEY]["id"], json!(AGENT_ID), "the verified principal is stamped");
    assert_eq!(p[ACTOR_KEY]["kind"], json!("agent"));
}

#[tokio::test]
async fn a_non_object_payload_is_unaffected() {
    let db = db();
    let actor = LedgerActor::of(&bound_caller());
    scope_actor(actor, async {
        db.write_async(|tx| {
            ledger::append(
                tx,
                EventInput::new("default", "agent.note", json!("plain string")).by("builder-1"),
            )
        })
        .await
    })
    .await
    .expect("a payload with no keys cannot carry an `actor`");
    assert_eq!(row_count(&db), 1);
}
