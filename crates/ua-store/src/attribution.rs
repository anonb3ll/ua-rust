//! Who a ledger event is attributed to (slice I7e of
//! `docs/identity-migration.md`; open question 5).
//!
//! An event is read one of two ways, chosen by its `seq` against the
//! stamping boundary, never by what its payload claims. The boundary is the
//! hash-chained [`ledger::ACTOR_MARKER_CHANNEL`] event, so editing or deleting
//! the [`ledger::ACTOR_FROM_KEY`] meta row (a cache only) moves nothing, and
//! removing the event breaks `ledger::verify`:
//!
//! - **Stamped** (at or after the marker): the build that wrote it stamps
//!   `actor: {org_id, kind, id}` from the caller's verified principal
//!   (`crate::ledger`, module docs). The event is attributed to that id,
//!   whatever its label is now, so a rename after the event changes nothing.
//!   An event with no `actor` object (no verified principal, a label the
//!   caller only claimed, a system or client event) is **not recorded**: it
//!   never falls back to its originator's label. A kind the reader does not
//!   know is `unknown`, also without a label fallback (the ruling's first
//!   condition). An `actor` naming another organization than the event's,
//!   or `null` (the cross-organization redaction), names nobody.
//! - **Legacy** (before the marker, or every event of a ledger no stamping
//!   build has appended to): the originator's label is resolved through
//!   `principal_names` at the event's own `created_at`, in the event's
//!   organization (the ruling's second condition). A rename after the event
//!   closes the old interval and leaves it in place, so the event keeps its
//!   principal; a label reused after a rename or forget opens a new interval
//!   from the new row's creation, so the new holder is not credited with the
//!   old holder's events. Interval ends compare at whole seconds, both
//!   inclusive: an event in the very second a name changed hands can match
//!   two principals, and is then `ambiguous`, never guessed. A legacy event
//!   whose payload carries an `actor` is still read by its label: before the
//!   marker no build stamped one, so a payload `actor` there is not a
//!   verified one.
//!
//! The lookup is keyed by the event's `seq`; the name comparison is between
//! the event's own `originator` column and the timeline's `label` column, so
//! no caller-supplied label is a key here.

use rusqlite::{Connection, OptionalExtension};
use serde::Serialize;
use serde_json::Value;
use ua_core::UaResult;

use crate::ledger;

/// How an [`Attribution::Principal`] was established.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Via {
    /// The event's stamped `actor`.
    Actor,
    /// A legacy event's originator, resolved through `principal_names` at
    /// the event's time.
    NameAt,
}

/// Who an event is attributed to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Attribution {
    /// One principal.
    Principal { org_id: String, kind: String, id: String, via: Via },
    /// Nobody can be named; `reason` says why.
    Unknown { reason: &'static str },
}

impl Attribution {
    fn unknown(reason: &'static str) -> Self {
        Self::Unknown { reason }
    }

    /// The `(kind, id)` this attributes to, if any.
    pub fn principal(&self) -> Option<(&str, &str)> {
        match self {
            Self::Principal { kind, id, .. } => Some((kind, id)),
            Self::Unknown { .. } => None,
        }
    }
}

/// The principal kinds an `actor` may name (`principal_names.kind`).
const KINDS: &[&str] = &["agent", "node", "user"];

fn table_exists(conn: &Connection, name: &str) -> UaResult<bool> {
    Ok(conn
        .query_row("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1", [name], |_| Ok(true))
        .optional()?
        .unwrap_or(false))
}

fn has_event_org(conn: &Connection) -> UaResult<bool> {
    Ok(conn
        .query_row("SELECT 1 FROM pragma_table_info('event_log') WHERE name = 'org_id'", [], |_| Ok(true))
        .optional()?
        .unwrap_or(false))
}

/// Who the event at `seq` is attributed to; `None` when there is no such
/// event. See the module docs for the rules.
pub fn attribute(conn: &Connection, seq: i64) -> UaResult<Option<Attribution>> {
    let with_org = has_event_org(conn)?;
    let row: Option<(String, String, Option<String>, String)> = conn
        .query_row(
            if with_org {
                "SELECT channel, payload, originator, org_id FROM event_log WHERE seq = ?1"
            } else {
                "SELECT channel, payload, originator, 'default' FROM event_log WHERE seq = ?1"
            },
            [seq],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((channel, payload, originator, org)) = row else {
        return Ok(None);
    };
    let stamped = ledger::actor_from_seq(conn)?.is_some_and(|from| seq >= from);
    if stamped {
        return Ok(Some(stamped_actor(&channel, &payload, &org)));
    }
    if originator.is_none() {
        return Ok(Some(Attribution::unknown("not_recorded")));
    }
    if !with_org || !table_exists(conn, "principal_names")? {
        return Ok(Some(Attribution::unknown("no_name_timeline")));
    }
    Ok(Some(name_at(conn, seq, &org)?))
}

/// A stamped event's attribution: its `actor` object, or nobody.
fn stamped_actor(channel: &str, payload: &str, event_org: &str) -> Attribution {
    if ledger::is_client_channel(channel) {
        return Attribution::unknown("not_recorded");
    }
    let payload: Value = serde_json::from_str(payload).unwrap_or(Value::Null);
    let actor = match payload.get(ledger::ACTOR_KEY) {
        Some(Value::Object(a)) => a,
        Some(Value::Null) => return Attribution::unknown("redacted"),
        // Absent, or a label on a channel that records one: not stamped.
        _ => return Attribution::unknown("not_recorded"),
    };
    let field = |k: &str| actor.get(k).and_then(Value::as_str).filter(|s| !s.is_empty());
    let (Some(kind), Some(id), Some(org)) = (field("kind"), field("id"), field("org_id")) else {
        return Attribution::unknown("malformed_actor");
    };
    if !KINDS.contains(&kind) {
        return Attribution::unknown("unknown_kind");
    }
    if org != event_org {
        return Attribution::unknown("other_organization");
    }
    Attribution::Principal { org_id: org.into(), kind: kind.into(), id: id.into(), via: Via::Actor }
}

/// A legacy event's originator, resolved through `principal_names` at the
/// event's own time in the event's organization.
fn name_at(conn: &Connection, seq: i64, org: &str) -> UaResult<Attribution> {
    // Whole seconds of the storage form (`YYYY-MM-DDTHH:MM:SS`); an imported
    // row written with a space separator compares as the same instant.
    let mut stmt = conn.prepare(
        "SELECT DISTINCT p.kind, p.id FROM event_log e JOIN principal_names p \
           ON p.org_id = e.org_id AND p.label = e.originator \
          AND (p.from_at IS NULL \
               OR substr(p.from_at, 1, 19) <= replace(substr(e.created_at, 1, 19), ' ', 'T')) \
          AND (p.to_at IS NULL \
               OR replace(substr(e.created_at, 1, 19), ' ', 'T') <= substr(p.to_at, 1, 19)) \
         WHERE e.seq = ?1 LIMIT 2",
    )?;
    let hits: Vec<(String, String)> =
        stmt.query_map([seq], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
    Ok(match hits.as_slice() {
        [] => Attribution::unknown("no_principal_at"),
        [(kind, id)] => Attribution::Principal {
            org_id: org.into(),
            kind: kind.clone(),
            id: id.clone(),
            via: Via::NameAt,
        },
        _ => Attribution::unknown("ambiguous"),
    })
}
