//! `event_log_query` and `event_log_verify`.
//!
//! [`EventScope`] defines the channel filters for both `event_log_query` and
//! the event streams. The ledger tool also hides rows whose existence would
//! leak a private record — mailbox messages, session handoff notes and
//! conversation handoffs — before selecting its page.

use rusqlite::{Connection, ToSql, params_from_iter};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::{Caller, Config, DEFAULT_ORG, UaError, UaResult};
use ua_org::authz::{Authority, Authz};
use ua_store::ledger::{self, Event, EventPage, EventQuery};

use super::agents::verified;
use super::evidence::{CLIENT_EVIDENCE_SOURCE, is_client_channel};
use super::injection::mark_untrusted;
use super::messaging::may_read_all_mail;
use crate::registry::{Registry, ToolCtx, tool};

/// Largest page `event_log_query` returns.
pub const MAX_LIMIT: usize = 1000;

// Five channel groups hide their rows from readers outside the record:
// `agent.message.*` follows the mailbox index (a label-only ledger read
// cannot receive mail addressed to a specific session),
// `agent.lifecycle.handoff` follows the handoff note's parties and the
// session owner, `agent.conversation.handoff` follows the conversation's
// participants and the linked task's holders, and `agent.mailbox.*`
// (read/ack receipts) is the mailbox owner's own telemetry, unrestricted
// readers only, and `agent.lifecycle.handoff_hook` (a hook-reported handoff
// from `lifecycle_record`) is its writer's own, note-reading operators only —
// it names a session but never joins its owner, so no caller can place a row
// in another session's view. The chain-metadata exception still shows an outsider that a
// hidden row exists and when — placeholder and chain-head ULIDs encode
// millisecond creation time and `seq` bounds its neighbours — never its
// content, channel or parties. Placeholder order matches `bindings()`.
pub(super) const VISIBLE_EVENT: &str = "(
    (channel NOT GLOB 'agent.message.*'
        AND channel NOT GLOB 'agent.mailbox.*'
        AND channel <> 'agent.lifecycle.handoff'
        AND channel <> 'agent.lifecycle.handoff_hook'
        AND channel <> 'agent.conversation.handoff'
        AND (org_id = ? OR ?))
    OR (channel GLOB 'agent.message.*' AND org_id = ? AND (? OR EXISTS (
        SELECT 1 FROM active_message_index i WHERE i.event_ulid = event_log.ulid
          AND i.org_id = event_log.org_id
          AND (i.sender = ? OR (i.recipient = ? AND i.target_session IS NULL))
    )))
    OR (channel = 'agent.lifecycle.handoff' AND org_id = ? AND json_valid(event_log.payload) AND (
        ? OR EXISTS (
        SELECT 1 FROM session_handoff_notes n
          WHERE n.id = json_extract(event_log.payload, '$.note_id')
            AND n.org_id = event_log.org_id
            AND ? IN (n.agent, n.assigned_to, n.delivered_to)
    ) OR EXISTS (
        SELECT 1 FROM agent_sessions s
          WHERE s.id = json_extract(event_log.payload, '$.session_id')
            AND s.org_id = event_log.org_id
            AND s.agent = ?
    )))
    OR (channel = 'agent.conversation.handoff' AND org_id = ? AND json_valid(event_log.payload) AND (
        ? OR EXISTS (
        SELECT 1 FROM active_message_index i
          WHERE i.conversation_id = json_extract(event_log.payload, '$.conversation_id')
            AND i.org_id = event_log.org_id
            AND (i.sender = ? OR (i.recipient = ? AND i.target_session IS NULL))
    ) OR EXISTS (
        SELECT 1 FROM tasks t
          WHERE t.id = json_extract(event_log.payload, '$.task_id') AND t.org_id = event_log.org_id
            AND ? IN (t.claimed_by, t.next_owner)
    )))
    OR (channel GLOB 'agent.mailbox.*' AND org_id = ? AND ?)
    OR (channel = 'agent.lifecycle.handoff_hook' AND org_id = ? AND ?)
    -- The writer of a restricted row sees its own write: a hook handoff is
    -- its writer's observation, and read/ack receipts are written by the
    -- mailbox owner.
    OR (org_id = ? AND event_log.originator = ?)
)";

/// Record visibility for a ledger reader. A stream keeps the reader it
/// authenticated with and rechecks that identity while the stream is open.
#[derive(Clone)]
pub struct EventReader {
    unrestricted: bool,
    note_reader: bool,
    party: Option<String>,
    /// The caller's organization: the only one whose `tool_calls` it reads.
    org: String,
    /// The caller's verified label, in any organization: whose calls a
    /// restricted reader counts, inside [`EventReader::org`] only.
    own: Option<String>,
}

/// The `tool_calls` rows a reader counts, as a SQL condition with three `?`
/// placeholders bound by [`EventReader::call_bindings`]: the reader's own
/// organization only, and in it every caller's calls for an unrestricted
/// reader, else only the reader's own (an unverified restricted reader
/// counts none).
pub(super) const CALL_SCOPE: &str = "(org_id = ? AND (? OR caller = ?))";

impl EventReader {
    pub fn new(cfg: &Config, caller: &Caller) -> Self {
        let unrestricted = may_read_all_mail(cfg, caller);
        // LocalTrustReader stays inside note_reader on purpose: with auth
        // enforcement off the ledger is a message board, same as mail.
        // recover_note is stricter and still refuses unverified callers.
        let note_reader = unrestricted
            || (verified(caller).is_some()
                && Authz::new(cfg).holds(
                    caller,
                    &[Authority::Operator, Authority::LifecycleOperator],
                    DEFAULT_ORG,
                ));
        Self {
            unrestricted,
            note_reader,
            party: verified(caller)
                .filter(|_| caller.org_id == DEFAULT_ORG && !ua_org::authz::ordinary_person(caller))
                .map(str::to_owned),
            org: caller.org_id.clone(),
            own: verified(caller).filter(|_| !ua_org::authz::ordinary_person(caller)).map(str::to_owned),
        }
    }

    /// May read every mailbox and restricted record (LocalTrustReader or
    /// Operator, so auth-off board readers too).
    pub(super) fn unrestricted(&self) -> bool {
        self.unrestricted
    }

    /// The bindings of [`CALL_SCOPE`]: the reader's organization, whether it
    /// counts every caller, and its own verified label. A `tool_calls` reader
    /// never counts another organization's calls, unrestricted or not.
    pub(super) fn call_bindings(&self) -> [&dyn ToSql; 3] {
        [&self.org, &self.unrestricted, &self.own]
    }

    /// Whether the reader counts `label`'s calls (inside its own
    /// organization, see [`CALL_SCOPE`]).
    pub(super) fn counts_calls_of(&self, label: &str) -> bool {
        self.unrestricted || self.own.as_deref() == Some(label)
    }

    /// The reader's organization.
    pub fn org(&self) -> &str {
        &self.org
    }

    /// Normalize and authorize an explicit `org_id` filter for this reader.
    ///
    /// A hub-wide reader (`self.unrestricted`, whose `VISIBLE_EVENT` already
    /// spans organizations) may filter by any organization id. Any other
    /// reader may pass `None` or its own `self.org`; any other organization
    /// id is refused with `org_forbidden` via plain string comparison with no
    /// `orgs` table lookup (zero existence oracle).
    pub fn check_org_filter(&self, org_id: Option<&str>) -> UaResult<Option<String>> {
        let Some(org) = org_id.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        if !self.unrestricted && org != self.org {
            return Err(UaError::denied("org_forbidden", "cannot query another organization's events"));
        }
        Ok(Some(org.to_string()))
    }

    /// Project this reader's organization and `tool_calls` visibility into the
    /// pure-data scope consumed by `ua_store::metrics`.
    pub(super) fn metric_scope(&self) -> ua_store::metrics::MetricScope {
        ua_store::metrics::MetricScope {
            org_id: self.org.clone(),
            unrestricted: self.unrestricted,
            own_caller: self.own.clone(),
            cost_operator: false,
            own_principal: None,
        }
    }

    pub(super) fn bindings(&self) -> [&dyn ToSql; 21] {
        [
            &self.org,
            &self.unrestricted,
            // `agent.message.*` lives in each organization's own ledger partition (#3153).
            &self.org,
            &self.unrestricted,
            &self.own,
            &self.own,
            &DEFAULT_ORG,
            &self.note_reader,
            &self.party,
            &self.party,
            &DEFAULT_ORG,
            &self.unrestricted,
            &self.party,
            &self.party,
            &self.party,
            // `agent.mailbox.*` lives in each organization's own ledger partition (#3153).
            &self.org,
            &self.unrestricted,
            // `agent.lifecycle.handoff_hook` lives in its own organization's ledger partition (#3431).
            &self.org,
            &self.note_reader,
            // A writer sees its own write within its own organization's partition.
            &self.org,
            &self.own,
        ]
    }

    /// Whether this reader may see an ordinary-channel (non-restricted) live
    /// event in memory without hitting SQLite: unrestricted readers see every
    /// organization; every other reader sees only its own organization's rows
    /// (matching the `(org_id = ? OR ?)` clause of [`VISIBLE_EVENT`]).
    pub fn can_see_ordinary(&self, event: &Event) -> bool {
        self.unrestricted || event.org_id == self.org
    }

    /// One page this reader may see, with [`ledger::Liveness`] over its
    /// visible events when the query asks for it.
    pub fn query(&self, conn: &Connection, query: &EventQuery) -> UaResult<EventPage> {
        ledger::query_filtered(conn, query, VISIBLE_EVENT, &self.bindings())
    }

    /// Rows on these channels need a persisted index to authorize a live row.
    pub fn needs_visibility_check(event: &Event) -> bool {
        event.channel.starts_with("agent.message.")
            || event.channel.starts_with("agent.mailbox.")
            || event.channel == "agent.lifecycle.handoff"
            || event.channel == "agent.lifecycle.handoff_hook"
            || event.channel == "agent.conversation.handoff"
    }

    pub fn includes(&self, conn: &Connection, seq: i64) -> UaResult<bool> {
        let sql = format!("SELECT EXISTS(SELECT 1 FROM event_log WHERE seq = ? AND ({VISIBLE_EVENT}))");
        let bindings = std::iter::once(&seq as &dyn ToSql).chain(self.bindings());
        let mut stmt = conn.prepare_cached(&sql)?;
        Ok(stmt.query_row(params_from_iter(bindings), |row| row.get(0))?)
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QueryArgs {
    /// Channel names. A trailing `*` matches a prefix (`agent.task.*`), a bare
    /// `*` matches every channel, anything else is exact. Unioned with
    /// `channel_prefix`.
    pub channels: Option<Vec<String>>,
    /// Either a ULID cursor (exclusive: pass back `cursor` to read the next
    /// events in ULID order, which imported history need not share with
    /// `seq`) or an RFC 3339 time (events created at or after
    /// it). Not with `after_seq`.
    pub since: Option<String>,
    /// 1-1000, default 100.
    pub limit: Option<usize>,
    /// Only events after this sequence number: the gap-free cursor (pass back
    /// `seq_cursor`). Not with a ULID `since`.
    pub after_seq: Option<i64>,
    /// Channel prefix, e.g. `agent.task.` (unioned with `channels`).
    pub channel_prefix: Option<String>,
    /// Only events whose payload's top-level `item_id` equals this.
    pub item_id: Option<String>,
    /// Only events of this organization. A hub-wide reader may pass any
    /// organization id; any other caller may pass only its own organization
    /// id (passing another organization id is refused with `org_forbidden`).
    pub org_id: Option<String>,
}

/// Whether `s` is a ULID: 26 Crockford base32 characters, the first at most
/// `7` (the 128-bit range).
fn is_ulid(s: &str) -> bool {
    s.len() == 26
        && s.bytes().next().is_some_and(|b| (b'0'..=b'7').contains(&b))
        && s.bytes().all(|b| b.is_ascii_digit() || (b.is_ascii_alphabetic() && !b"IiLlOoUu".contains(&b)))
}

/// Split `since` into an exclusive ULID cursor or an inclusive time bound in
/// the stored form. Anything else is refused rather than compared as text.
fn parse_since(since: Option<String>) -> UaResult<(Option<String>, Option<String>)> {
    let Some(s) = since.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) else {
        return Ok((None, None));
    };
    if is_ulid(&s) {
        return Ok((Some(s.to_ascii_uppercase()), None));
    }
    match ua_core::time::parse_ts(&s) {
        Some(ts) => Ok((None, Some(ua_core::time::format_ts(ts)))),
        None => Err(UaError::invalid(format!("since must be a ULID cursor or an RFC 3339 time, got {s:?}"))),
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VerifyArgs {}

/// Which channels and organization a reader sees: the listed channels (a
/// trailing `*` is a prefix) together with every channel that starts with the
/// prefix, optionally narrowed to one organization.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EventScope {
    pub channels: Option<Vec<String>>,
    pub channel_prefix: Option<String>,
    pub org_id: Option<String>,
}

impl EventScope {
    /// Whether a live event falls in this scope. Same rule as the SQL in
    /// [`ledger::query`] (see [`EventQuery::channel_matches`]).
    pub fn matches(&self, ev: &Event) -> bool {
        self.org_id.as_deref().is_none_or(|o| ev.org_id == o)
            && self.query(None, None, None).channel_matches(&ev.channel)
    }

    /// The ledger query for this scope.
    pub fn query(&self, after_seq: Option<i64>, since: Option<String>, limit: Option<usize>) -> EventQuery {
        EventQuery {
            channels: self.channels.clone(),
            channel_prefix: self.channel_prefix.clone(),
            org_id: self.org_id.clone(),
            since,
            after_seq,
            limit,
            ..Default::default()
        }
    }

    /// Scoped rows after `after_seq`, at most `limit`: the oldest ones after
    /// the cursor, so repeated calls page forward (see [`ledger::query`]).
    pub fn read_after(
        &self,
        conn: &Connection,
        reader: &EventReader,
        after_seq: i64,
        limit: usize,
    ) -> UaResult<Vec<Event>> {
        Ok(reader.query(conn, &self.query(Some(after_seq), None, Some(limit.clamp(1, MAX_LIMIT))))?.events)
    }

    /// `event_log_query` arguments for this scope, for a governed admission
    /// call that reads nothing new.
    pub fn admission_args(&self) -> Value {
        let mut args = json!({ "limit": 1, "after_seq": i64::MAX });
        if let Some(c) = &self.channels {
            args["channels"] = json!(c);
        }
        if let Some(p) = &self.channel_prefix {
            args["channel_prefix"] = json!(p);
        }
        if let Some(o) = &self.org_id {
            args["org_id"] = json!(o);
        }
        args
    }
}

/// An event as JSON; a client-written (`sdk.`) one carries a `trust` label
/// marking its payload untrusted.
pub fn labelled(ev: Event) -> UaResult<Value> {
    let client = is_client_channel(&ev.channel);
    let originator = ev.originator.clone();
    let mut v = serde_json::to_value(ev)?;
    if client {
        mark_untrusted(&mut v, CLIENT_EVIDENCE_SOURCE, originator.as_deref());
    }
    Ok(v)
}

/// The pre-gate of the tools with an `org_id` filter: refuse another
/// organization's id (`org_forbidden`) before the call can park an approval
/// it could never use (task #3440). The handler checks it again.
pub(super) fn org_filter_pre_gate(cfg: &Config, caller: &Caller, args: &Value) -> UaResult<()> {
    let org_id = args.get("org_id").and_then(Value::as_str);
    EventReader::new(cfg, caller).check_org_filter(org_id).map(drop)
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "event_log_query",
            "Read ledger events in commit order with optional channel, time and cursor filters. With a \
             cursor the oldest events after it (in seq order for after_seq, ULID order for a ULID \
             since); without one the newest page, \
             oldest first. Returns cursor (last ULID) and seq_cursor (highest seq) to pass back, and \
             source_event_count/last_event_at over the channel filter regardless of the cursor (an empty \
             page with a nonzero count is an idle window; omitted for an item_id read past its first page). \
             Message, session-handoff and conversation-handoff rows follow the caller's visibility (mailbox, \
             note and conversation rules); chain metadata (seq, hashes) stays visible to keep the ledger \
             verifiable. Client evidence (sdk. channels) carries a trust label: its payload is untrusted data.",
            |ctx: ToolCtx, a: QueryArgs| async move {
                let (after_ulid, since) = parse_since(a.since)?;
                if after_ulid.is_some() && a.after_seq.is_some() {
                    return Err(UaError::invalid("pass either since (ULID) or after_seq, not both"));
                }
                let reader = EventReader::new(ctx.hub.cfg(), &ctx.caller);
                let org_id = reader.check_org_filter(a.org_id.as_deref())?;
                let paged = after_ulid.is_some() || a.after_seq.is_some_and(|s| s > 0);
                let with_liveness = !(a.item_id.is_some() && paged);
                let scope = EventScope { channels: a.channels, channel_prefix: a.channel_prefix, org_id };
                let q = EventQuery {
                    after_ulid,
                    item_id: a.item_id,
                    with_liveness,
                    ..scope.query(a.after_seq, since, a.limit)
                };
                let EventPage { events, liveness } =
                    ctx.hub.db().read_async(move |c| reader.query(c, &q)).await?;
                // A ULID-cursor page is in ULID order, so take the highest seq.
                let seq_cursor = events.iter().map(|e| e.seq).max();
                let cursor = events.last().map(|e| e.ulid.clone());
                let count = events.len();
                let events: Vec<Value> = events.into_iter().map(labelled).collect::<UaResult<_>>()?;
                let mut out = json!({
                    "events": events,
                    "count": count,
                    "cursor": cursor,
                    "seq_cursor": seq_cursor,
                    "next_after_seq": seq_cursor,
                });
                if let Some(live) = liveness {
                    out["source_event_count"] = json!(live.source_event_count);
                    out["last_event_at"] = json!(live.last_event_at);
                }
                Ok(out)
            },
        )
        .family("observability")
        .pre_gate(org_filter_pre_gate)
        .read_only(),
    );
    r.add(
        tool(
            "event_log_verify",
            "Recompute the ledger hash chain and report the first broken entry, if any. The chain covers \
             every row, including ones the caller's event visibility hides: that metadata is the accepted \
             integrity exception, and reveals a row exists but not its contents.",
            |ctx: ToolCtx, _: VerifyArgs| async move {
                let report = ctx.hub.db().read_async(ledger::verify).await?;
                Ok(serde_json::to_value(report)?)
            },
        )
        .family("observability")
        .read_only(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(channel: &str) -> Event {
        Event {
            seq: 1,
            ulid: String::new(),
            channel: channel.into(),
            payload: Value::Null,
            originator: None,
            episode_id: None,
            causal_parent_id: None,
            created_at: String::new(),
            dedupe_key: None,
            prev_hash: None,
            entry_hash: None,
            org_id: DEFAULT_ORG.into(),
        }
    }

    #[test]
    fn scope_matches_like_the_query() {
        let all = EventScope::default();
        assert!(all.matches(&ev("agent.task.updated")));
        let prefix = EventScope { channels: None, channel_prefix: Some("agent.task.".into()), org_id: None };
        assert!(prefix.matches(&ev("agent.task.updated")));
        assert!(!prefix.matches(&ev("agent.memory.saved")));
        let both = EventScope {
            channels: Some(vec!["agent.memory.saved".into(), "agent.node.*".into()]),
            channel_prefix: Some("agent.task.".into()),
            org_id: None,
        };
        assert!(both.matches(&ev("agent.task.updated")), "the prefix is unioned with the list");
        assert!(both.matches(&ev("agent.memory.saved")));
        assert!(both.matches(&ev("agent.node.item")), "a trailing * is a prefix");
        assert!(!both.matches(&ev("agent.memory.deleted")));
        let empty = EventScope { channels: Some(vec![]), channel_prefix: None, org_id: None };
        assert!(empty.matches(&ev("x")), "an empty list does not filter");
        let star = EventScope { channels: Some(vec!["*".into()]), channel_prefix: None, org_id: None };
        assert!(star.matches(&ev("x")), "a bare * matches everything");
        let org_scoped = EventScope { channels: None, channel_prefix: None, org_id: Some("org-b".into()) };
        assert!(!org_scoped.matches(&ev("agent.task.updated")));
        let org_b_ev = Event { org_id: "org-b".into(), ..ev("agent.task.updated") };
        assert!(org_scoped.matches(&org_b_ev));
    }

    #[test]
    fn since_is_a_ulid_cursor_or_a_time() {
        assert_eq!(
            parse_since(Some("01j8zqzqzqzqzqzqzqzqzqzqzq".into())).unwrap(),
            (Some("01J8ZQZQZQZQZQZQZQZQZQZQZQ".into()), None)
        );
        assert_eq!(
            parse_since(Some("2026-12-09T15:00:00-06:00".into())).unwrap(),
            (None, Some("2026-12-09T21:00:00+00:00".into()))
        );
        assert_eq!(parse_since(Some("  ".into())).unwrap(), (None, None));
        for bad in ["yesterday", "81J8ZQZQZQZQZQZQZQZQZQZQZQ", "01J8ZQZQZQZQZQZQZQZQZQZQZI", "2026-13-01"] {
            assert!(parse_since(Some(bad.into())).is_err(), "{bad}");
        }
    }
}
