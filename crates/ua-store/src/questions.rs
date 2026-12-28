//! Questions an agent asks a person while it keeps working
//! (`docs/attention.md`, slice 2, task #3406): schema part `questions.v1`.
//!
//! A question is `open`, then exactly one of `answered`, `defaulted` or
//! `withdrawn`. A trigger refuses any later change to a closed one, so the
//! first change wins whoever writes it. Every read and write is scoped to one
//! organization, and no query keys on a label: who owns a question is
//! compared in Rust ([`QuestionRow::asked_by`]).

use rusqlite::{Connection, OptionalExtension, Row, params};
use serde_json::{Value, json};
use ua_core::{UaError, UaResult};

use crate::schema::{Procedure, SchemaPart};
use crate::{EventInput, WriteTx, ledger, principal_ids};

/// The ledger channels. Their events carry ids, flags and the asker's
/// estimate, never the question, an option or the answer.
pub const CHANNEL_ASKED: &str = "agent.question.asked";
pub const CHANNEL_ANSWERED: &str = "agent.question.answered";
pub const CHANNEL_DEFAULTED: &str = "agent.question.defaulted";
pub const CHANNEL_WITHDRAWN: &str = "agent.question.withdrawn";

/// `questions.v1`: the questions table.
pub const SCHEMA: SchemaPart = SchemaPart {
    name: "questions.v1",
    sql: "
CREATE TABLE IF NOT EXISTS agent_questions (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL REFERENCES orgs(id),
    asker_label     TEXT NOT NULL,
    asker_id        TEXT,
    session_id      TEXT,
    task_id         INTEGER,
    question        TEXT NOT NULL,
    why             TEXT NOT NULL,
    options_json    TEXT NOT NULL,
    recommended     TEXT,
    blocks          TEXT NOT NULL CHECK (blocks IN ('nothing','part','all')),
    minutes         INTEGER NOT NULL CHECK (minutes BETWEEN 1 AND 480),
    needs_go        INTEGER NOT NULL CHECK (needs_go IN (0,1)),
    default_option  TEXT,
    default_after   TEXT,
    state           TEXT NOT NULL DEFAULT 'open'
                    CHECK (state IN ('open','answered','defaulted','withdrawn')),
    chosen_option   TEXT,
    answer_text     TEXT,
    closed_label    TEXT,
    closed_user_id  TEXT,
    closed_at       TEXT,
    created_at      TEXT NOT NULL,
    CHECK ((default_option IS NULL) = (default_after IS NULL)),
    CHECK (needs_go = 0 OR default_option IS NULL),
    CHECK ((state = 'open') = (closed_at IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_agent_questions_org_state
    ON agent_questions (org_id, state, created_at);
CREATE INDEX IF NOT EXISTS idx_agent_questions_org_session
    ON agent_questions (org_id, session_id, state) WHERE session_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_agent_questions_org_task
    ON agent_questions (org_id, task_id) WHERE task_id IS NOT NULL;
CREATE TRIGGER IF NOT EXISTS agent_questions_closed_is_final
BEFORE UPDATE ON agent_questions WHEN OLD.state <> 'open'
BEGIN SELECT RAISE(ABORT, 'a closed question does not change'); END;
",
};

/// `organization.v1.questions`: the generated organization triggers.
pub const TENANT_PART: Procedure = crate::org::tenant_part("organization.v1.questions", &["agent_questions"]);

/// One stored question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuestionRow {
    pub id: String,
    pub asker_label: String,
    pub asker_id: Option<String>,
    pub session_id: Option<String>,
    pub task_id: Option<i64>,
    pub question: String,
    pub why: String,
    pub options_json: String,
    pub recommended: Option<String>,
    pub blocks: String,
    pub minutes: i64,
    pub needs_go: bool,
    pub default_option: Option<String>,
    pub default_after: Option<String>,
    pub state: String,
    pub chosen_option: Option<String>,
    pub answer_text: Option<String>,
    pub closed_label: Option<String>,
    pub closed_at: Option<String>,
    pub created_at: String,
}

impl QuestionRow {
    /// Whether the agent `label` (with verified id `id`, when it has one)
    /// asked this. Two ids decide; the label decides only when either side
    /// has none.
    pub fn asked_by(&self, label: &str, id: Option<&str>) -> bool {
        match (self.asker_id.as_deref(), id) {
            (Some(a), Some(b)) => a == b,
            _ => self.asker_label == label,
        }
    }
}

/// A validated question to store.
#[derive(Debug, Clone)]
pub struct NewQuestion<'a> {
    pub asker_label: &'a str,
    pub asker_id: Option<&'a str>,
    pub session_id: Option<&'a str>,
    pub task_id: Option<i64>,
    pub question: &'a str,
    pub why: &'a str,
    pub options_json: &'a str,
    pub recommended: Option<&'a str>,
    pub blocks: &'a str,
    pub minutes: i64,
    pub needs_go: bool,
    pub default_option: Option<&'a str>,
    pub default_after: Option<&'a str>,
}

/// How a question closes.
#[derive(Debug, Clone, Copy)]
pub enum Close<'a> {
    Answered { option: Option<&'a str>, text: Option<&'a str> },
    Defaulted,
    Withdrawn,
}

/// Which questions [`list`] returns.
#[derive(Debug, Clone, Default)]
pub struct Filter<'a> {
    pub id: Option<&'a str>,
    pub state: Option<&'a str>,
    pub session_id: Option<&'a str>,
    pub task_id: Option<i64>,
}

const COLUMNS: &str = "id, asker_label, asker_id, session_id, task_id, question, why, options_json, \
     recommended, blocks, minutes, needs_go, default_option, default_after, state, chosen_option, \
     answer_text, closed_label, closed_at, created_at";

const FILTER: &str = "org_id = ?1 AND (?2 IS NULL OR id = ?2) AND (?3 IS NULL OR state = ?3) \
     AND (?4 IS NULL OR session_id = ?4) AND (?5 IS NULL OR task_id = ?5)";

fn row_of(r: &Row<'_>) -> rusqlite::Result<QuestionRow> {
    Ok(QuestionRow {
        id: r.get(0)?,
        asker_label: r.get(1)?,
        asker_id: r.get(2)?,
        session_id: r.get(3)?,
        task_id: r.get(4)?,
        question: r.get(5)?,
        why: r.get(6)?,
        options_json: r.get(7)?,
        recommended: r.get(8)?,
        blocks: r.get(9)?,
        minutes: r.get(10)?,
        needs_go: r.get(11)?,
        default_option: r.get(12)?,
        default_after: r.get(13)?,
        state: r.get(14)?,
        chosen_option: r.get(15)?,
        answer_text: r.get(16)?,
        closed_label: r.get(17)?,
        closed_at: r.get(18)?,
        created_at: r.get(19)?,
    })
}

/// Question `id` of `org`; another organization's reads as missing.
pub fn get(conn: &Connection, org: &str, id: &str) -> UaResult<Option<QuestionRow>> {
    let sql = format!("SELECT {COLUMNS} FROM agent_questions WHERE org_id = ?1 AND id = ?2");
    Ok(conn.query_row(&sql, params![org, id], row_of).optional()?)
}

/// Up to `limit` questions of `org`, those that block the most first, then
/// oldest first; and how many match in all.
pub fn list(conn: &Connection, org: &str, f: &Filter<'_>, limit: i64) -> UaResult<(Vec<QuestionRow>, i64)> {
    let total = conn.query_row(
        &format!("SELECT COUNT(*) FROM agent_questions WHERE {FILTER}"),
        params![org, f.id, f.state, f.session_id, f.task_id],
        |r| r.get(0),
    )?;
    let sql = format!(
        "SELECT {COLUMNS} FROM agent_questions WHERE {FILTER} \
         ORDER BY CASE blocks WHEN 'all' THEN 0 WHEN 'part' THEN 1 ELSE 2 END, created_at, id LIMIT ?6"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params![org, f.id, f.state, f.session_id, f.task_id, limit], row_of)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok((rows, total))
}

/// Every open question of `org`, oldest first (the asker's limits are
/// counted over it).
pub fn open(conn: &Connection, org: &str) -> UaResult<Vec<QuestionRow>> {
    let sql = format!(
        "SELECT {COLUMNS} FROM agent_questions WHERE org_id = ?1 AND state = 'open' ORDER BY created_at, id"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([org], row_of)?.collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn record(tx: &mut WriteTx<'_>, org: &str, channel: &str, by: &str, payload: Value) -> UaResult<()> {
    ledger::append(tx, EventInput::new(org, channel, payload).by(by))?;
    Ok(())
}

/// Store an open question and its [`CHANNEL_ASKED`] event. Returns its id.
pub fn insert(tx: &mut WriteTx<'_>, org: &str, q: &NewQuestion<'_>) -> UaResult<String> {
    let id = ulid::Ulid::generate().to_string();
    tx.execute(
        "INSERT INTO agent_questions (org_id, id, asker_label, asker_id, session_id, task_id, question, why, \
         options_json, recommended, blocks, minutes, needs_go, default_option, default_after, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            org,
            id,
            q.asker_label,
            q.asker_id,
            q.session_id,
            q.task_id,
            q.question,
            q.why,
            q.options_json,
            q.recommended,
            q.blocks,
            q.minutes,
            q.needs_go,
            q.default_option,
            q.default_after,
            ua_core::time::now(),
        ],
    )?;
    let payload = json!({
        "question_id": id,
        "session_id": q.session_id,
        "task_id": q.task_id,
        "blocks": q.blocks,
        "minutes": q.minutes,
        "needs_go": q.needs_go,
        "has_default": q.default_option.is_some(),
    });
    record(tx, org, CHANNEL_ASKED, q.asker_label, payload)?;
    Ok(id)
}

/// Close open question `q` of `org` and append its event. `user_id` is the
/// verified person's, when the caller is one with a user row. The caller has
/// read `q` in this transaction and checked that it is open and that `by` may
/// close it this way.
pub fn close(
    tx: &mut WriteTx<'_>,
    org: &str,
    q: &QuestionRow,
    how: Close<'_>,
    by: &str,
    user_id: Option<&str>,
) -> UaResult<()> {
    let (state, channel, option, text) = match how {
        Close::Answered { option, text } => ("answered", CHANNEL_ANSWERED, option, text),
        Close::Defaulted => ("defaulted", CHANNEL_DEFAULTED, q.default_option.as_deref(), None),
        Close::Withdrawn => ("withdrawn", CHANNEL_WITHDRAWN, None, None),
    };
    let n = tx.execute(
        "UPDATE agent_questions SET state = ?3, chosen_option = ?4, answer_text = ?5, closed_label = ?6, \
         closed_user_id = ?7, closed_at = ?8 WHERE org_id = ?1 AND id = ?2 AND state = 'open'",
        params![org, q.id, state, option, text, by, user_id, ua_core::time::now()],
    )?;
    if n != 1 {
        return Err(UaError::conflict(format!("question {} is no longer open", q.id)));
    }
    let mut payload = json!({
        "question_id": q.id,
        "session_id": q.session_id,
        "task_id": q.task_id,
        "asked_at": q.created_at,
    });
    if matches!(how, Close::Answered { .. }) {
        payload["chose_option"] = json!(option.is_some());
        payload["as_recommended"] = json!(option.is_some() && option == q.recommended.as_deref());
    }
    record(tx, org, channel, by, payload)
}

/// Delete the questions of `org` closed before `cutoff`; an open one stays
/// whatever its age. Called by [`crate::retention::prune_retained`].
pub fn prune_closed(tx: &WriteTx<'_>, org: &str, cutoff: &str) -> UaResult<usize> {
    Ok(tx.execute(
        "DELETE FROM agent_questions WHERE org_id = ?1 AND state <> 'open' AND closed_at < ?2",
        params![org, cutoff],
    )?)
}

/// The label an agent of `org` holds now. With an id, a rename is followed,
/// and an agent that no longer exists is `None`: its old label may be
/// another agent's by now. Without an id, the `stored` label.
pub fn current_label(
    conn: &Connection,
    org: &str,
    id: Option<&str>,
    stored: &str,
) -> UaResult<Option<String>> {
    let Some(id) = id else { return Ok(Some(stored.to_string())) };
    Ok(principal_ids::agent_by_id(conn, id)?.filter(|a| a.org_id == org).map(|a| a.label))
}

/// The agent holding task `task_id` of `org` now, under its present label,
/// while the task is being worked on.
pub fn task_holder(conn: &Connection, org: &str, task_id: i64) -> UaResult<Option<String>> {
    let stored = conn
        .query_row(
            "SELECT claimed_by FROM tasks WHERE org_id = ?1 AND id = ?2 AND status = 'doing'",
            params![org, task_id],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten();
    let Some(stored) = stored else { return Ok(None) };
    let id = principal_ids::task_claimant_id(conn, org, task_id)?;
    current_label(conn, org, id.as_deref(), &stored)
}
