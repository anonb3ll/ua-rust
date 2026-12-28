//! Questions an agent asks a person while it keeps working
//! (`docs/attention.md`, slice 2, task #3406): the `question_*` actions of
//! `coordination_manage`. SQL lives in [`ua_store::questions`].
//!
//! An answer is information. It approves nothing: a gated call still needs
//! its own approval, and `needs_go` only tells the reader so.

use rusqlite::Connection;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use ua_core::redact::redact_secrets;
use ua_core::{Caller, UaError, UaResult};
use ua_store::WriteTx;
use ua_store::questions::{self as store, Close, Filter, NewQuestion, QuestionRow};

use super::injection::{display_text, mark_untrusted};
use super::{agents, messaging};
use crate::registry::ToolCtx;

/// The hub service an answer is mailed from.
const SENDER: &str = "hub-questions";

const QUESTION_MAX: usize = 300;
const WHY_MAX: usize = 600;
const OPTIONS_MAX: usize = 4;
const KEY_MAX: usize = 32;
const LABEL_MAX: usize = 120;
const EFFECT_MAX: usize = 200;
const ANSWER_MAX: usize = 2000;
const MINUTES_MAX: i64 = 480;
/// A default leaves a person at least this long to answer.
const DEFAULT_MIN_WAIT_MINUTES: i64 = 15;
const DEFAULT_MAX_WAIT_DAYS: i64 = 30;
const OPEN_PER_SESSION: usize = 5;
const OPEN_PER_AGENT: usize = 20;
const BLOCKS: [&str; 3] = ["nothing", "part", "all"];
const STATES: [&str; 4] = ["open", "answered", "defaulted", "withdrawn"];
const LIST_DEFAULT: i64 = 50;
const LIST_MAX: i64 = 200;

// --- arguments ------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QuestionOption {
    /// Short key the answer names: 1-32 lowercase letters, digits, `-` or `_`.
    pub key: String,
    /// The choice in a few words, at most 120 characters.
    pub label: String,
    /// What happens if it is chosen, at most 200 characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AskArgs {
    /// The question, one line of at most 300 characters.
    pub question: String,
    /// Why it matters, in plain words, at most 600 characters.
    pub why: String,
    /// Up to 4 choices. With none, the answer is free text.
    #[serde(default)]
    pub options: Vec<QuestionOption>,
    /// Key of the option you recommend.
    pub recommended: Option<String>,
    /// How much of your work waits for the answer: `nothing`, `part` or `all`.
    pub blocks: String,
    /// Minutes you expect the person to need, 1 to 480.
    pub minutes: i64,
    /// The step after the answer needs a person's go. Forbids a default.
    #[serde(default)]
    pub needs_go: bool,
    /// Key of the option you will take if nobody answers. Needs `default_after`.
    pub default_option: Option<String>,
    /// When you may take the default: an RFC 3339 time from 15 minutes to 30
    /// days ahead.
    pub default_after: Option<String>,
    /// The task it is about.
    pub task_id: Option<i64>,
    /// Your own open hub session. The answer goes there while it is open.
    pub session_id: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListArgs {
    /// Only this question.
    pub question_id: Option<String>,
    /// `open` (default), `answered`, `defaulted`, `withdrawn` or `all`. With
    /// `question_id` the default is `all`.
    pub state: Option<String>,
    /// Only questions of this session.
    pub session_id: Option<String>,
    /// Only questions about this task.
    pub task_id: Option<i64>,
    /// Rows, 1-200 (default 50).
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IdArgs {
    /// The question.
    pub question_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AnswerArgs {
    /// The question.
    pub question_id: String,
    /// Key of the chosen option.
    pub option: Option<String>,
    /// An answer in words, or a remark on the chosen option, at most 2000
    /// characters.
    pub text: Option<String>,
}

// --- checks ---------------------------------------------------------------------

/// `raw` as [`display_text`] leaves it, redacted, and refused when empty or
/// too long.
fn text(field: &str, raw: &str, max: usize, lines: bool, redacted: &mut usize) -> UaResult<String> {
    let t = display_text(field, raw, lines)?;
    if t.is_empty() {
        return Err(UaError::invalid(format!("{field} is required")));
    }
    if t.chars().count() > max {
        return Err(UaError::invalid(format!("{field} must be at most {max} characters")));
    }
    let (clean, n) = redact_secrets(&t);
    *redacted += n;
    Ok(clean)
}

fn key_ok(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= KEY_MAX
        && k.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

fn options(raw: Vec<QuestionOption>, redacted: &mut usize) -> UaResult<Vec<QuestionOption>> {
    if raw.len() > OPTIONS_MAX {
        return Err(UaError::invalid(format!("a question has at most {OPTIONS_MAX} options")));
    }
    let mut out: Vec<QuestionOption> = Vec::with_capacity(raw.len());
    for o in raw {
        let key = o.key.trim().to_string();
        if !key_ok(&key) {
            return Err(UaError::invalid(format!(
                "option key {key:?} must be 1-{KEY_MAX} lowercase letters, digits, '-' or '_'"
            )));
        }
        if out.iter().any(|x| x.key == key) {
            return Err(UaError::invalid(format!("option key {key:?} is used twice")));
        }
        let label = text("option label", &o.label, LABEL_MAX, false, redacted)?;
        let effect = match agents::clean(o.effect.as_deref()) {
            Some(e) => Some(text("option effect", &e, EFFECT_MAX, false, redacted)?),
            None => None,
        };
        out.push(QuestionOption { key, label, effect });
    }
    Ok(out)
}

/// `named` as one of the option keys, or an error that lists them.
fn option_key(field: &str, named: Option<&str>, options: &[QuestionOption]) -> UaResult<Option<String>> {
    let Some(k) = agents::clean(named) else { return Ok(None) };
    if options.iter().any(|o| o.key == k) {
        return Ok(Some(k));
    }
    let keys: Vec<&str> = options.iter().map(|o| o.key.as_str()).collect();
    Err(UaError::invalid(format!("{field} {k:?} is not one of the question's options {keys:?}")))
}

fn default_time(raw: &str) -> UaResult<String> {
    let at = ua_core::time::parse_ts(raw.trim())
        .ok_or_else(|| UaError::invalid("default_after must be an RFC 3339 time"))?;
    let wait = at.as_second() - ua_core::time::now_ms() / 1000;
    // A minute of grace, so "15 minutes from now" survives the call itself.
    let allowed = (DEFAULT_MIN_WAIT_MINUTES - 1) * 60..=DEFAULT_MAX_WAIT_DAYS * 86_400;
    if !allowed.contains(&wait) {
        return Err(UaError::invalid(format!(
            "default_after must be from {DEFAULT_MIN_WAIT_MINUTES} minutes to {DEFAULT_MAX_WAIT_DAYS} days ahead"
        )));
    }
    Ok(ua_core::time::format_ts(at))
}

fn default_due(q: &QuestionRow) -> bool {
    q.default_after
        .as_deref()
        .and_then(ua_core::time::parse_ts)
        .is_some_and(|t| t.as_millisecond() <= ua_core::time::now_ms())
}

/// The agent asking, taking a default or withdrawing.
fn agent_label(caller: &Caller) -> UaResult<String> {
    if ua_org::authz::person(caller) {
        return Err(UaError::denied("agent_identity_required", "only an agent asks or takes a default"));
    }
    agents::acting_label(caller, None, "agent")
}

fn load(c: &Connection, org: &str, id: &str) -> UaResult<QuestionRow> {
    store::get(c, org, id)?.ok_or_else(|| UaError::not_found(format!("no question {id:?}")))
}

/// Question `id`, refused with its final state when it is closed.
fn load_open(c: &Connection, org: &str, id: &str) -> UaResult<QuestionRow> {
    let q = load(c, org, id)?;
    if q.state == "open" {
        return Ok(q);
    }
    let how = match (q.state.as_str(), q.chosen_option.as_deref()) {
        ("answered", Some(o)) => format!("answered with option {o:?}"),
        ("answered", None) => "answered in words".into(),
        ("defaulted", Some(o)) => format!("defaulted: the agent took its default {o:?}"),
        (s, _) => s.to_string(),
    };
    Err(UaError::conflict_code(
        format!("question_{}", q.state),
        format!("question {id} is already {how} at {}", q.closed_at.as_deref().unwrap_or("an unknown time")),
    ))
}

fn require_asker(q: &QuestionRow, caller: &Caller, label: &str) -> UaResult<()> {
    if q.asked_by(label, caller.actor_agent_id(label)) {
        return Ok(());
    }
    Err(UaError::denied(
        "not_asker",
        format!("only {:?}, who asked question {}, may do this", q.asker_label, q.id),
    ))
}

/// A question as callers read it. Its text is another agent's (or a
/// person's) words, so it is marked untrusted.
pub(super) fn view(q: &QuestionRow) -> Value {
    let mut v = json!({
        "question_id": q.id,
        "asked_by": q.asker_label,
        "session_id": q.session_id,
        "task_id": q.task_id,
        "question": q.question,
        "why": q.why,
        "options": serde_json::from_str::<Value>(&q.options_json).unwrap_or_else(|_| json!([])),
        "recommended": q.recommended,
        "blocks": q.blocks,
        "minutes": q.minutes,
        "needs_go": q.needs_go,
        "default_option": q.default_option,
        "default_after": q.default_after,
        "default_due": q.state == "open" && default_due(q),
        "state": q.state,
        "chosen_option": q.chosen_option,
        "answer": q.answer_text,
        "closed_by": q.closed_label,
        "closed_at": q.closed_at,
        "created_at": q.created_at,
    });
    mark_untrusted(&mut v, "question", Some(&q.asker_label));
    v
}

/// The words of the option the asker recommends.
pub(super) fn recommended_label(q: &QuestionRow) -> Option<String> {
    let opts: Vec<QuestionOption> = serde_json::from_str(&q.options_json).ok()?;
    opts.into_iter().find(|o| Some(&o.key) == q.recommended.as_ref()).map(|o| o.label)
}

// --- actions --------------------------------------------------------------------

/// `coordination_manage(action="question_ask")`.
pub(crate) async fn question_ask(ctx: ToolCtx, a: AskArgs) -> UaResult<Value> {
    let label = agent_label(&ctx.caller)?;
    let mut redacted = 0;
    let question = text("question", &a.question, QUESTION_MAX, false, &mut redacted)?;
    let why = text("why", &a.why, WHY_MAX, true, &mut redacted)?;
    let opts = options(a.options, &mut redacted)?;
    let recommended = option_key("recommended", a.recommended.as_deref(), &opts)?;
    let blocks = a.blocks.trim().to_string();
    if !BLOCKS.contains(&blocks.as_str()) {
        return Err(UaError::invalid(format!("blocks must be one of {}", BLOCKS.join(", "))));
    }
    if !(1..=MINUTES_MAX).contains(&a.minutes) {
        return Err(UaError::invalid(format!("minutes must be 1 to {MINUTES_MAX}")));
    }
    let default_option = option_key("default_option", a.default_option.as_deref(), &opts)?;
    let default_after = agents::clean(a.default_after.as_deref());
    if default_option.is_some() != default_after.is_some() {
        return Err(UaError::invalid("pass default_option and default_after together, or neither"));
    }
    if a.needs_go && default_option.is_some() {
        return Err(UaError::invalid("a question whose next step needs a person's go has no default"));
    }
    let default_after = default_after.as_deref().map(default_time).transpose()?;
    let options_json = serde_json::to_string(&opts).map_err(|e| UaError::internal(e.to_string()))?;
    let session = agents::clean(a.session_id.as_deref());
    let (org, caller) = (ctx.caller.org_id.clone(), ctx.caller.clone());
    ctx.hub
        .db()
        .write_async(move |tx| {
            agents::require_org(tx, &org)?;
            if let Some(s) = &session {
                agents::require_own_open_session(tx, &org, s, &label)?;
                agents::touch_session(tx, &org, s, true)?;
            }
            if let Some(t) = a.task_id
                && ua_store::task_reads::task_title(tx, &org, t)?.is_none()
            {
                return Err(UaError::not_found(format!("no task with id {t}")));
            }
            let asker_id = caller.actor_agent_id(&label);
            check_limits(&store::open(tx, &org)?, &label, asker_id, session.as_deref())?;
            let id = store::insert(
                tx,
                &org,
                &NewQuestion {
                    asker_label: &label,
                    asker_id,
                    session_id: session.as_deref(),
                    task_id: a.task_id,
                    question: &question,
                    why: &why,
                    options_json: &options_json,
                    recommended: recommended.as_deref(),
                    blocks: &blocks,
                    minutes: a.minutes,
                    needs_go: a.needs_go,
                    default_option: default_option.as_deref(),
                    default_after: default_after.as_deref(),
                },
            )?;
            let mut out = view(&load(tx, &org, &id)?);
            if redacted > 0 {
                out["redacted"] = json!(redacted);
            }
            Ok(out)
        })
        .await
}

/// Refuse a question past the asker's limits, listing the open ones so the
/// agent can group or withdraw them.
fn check_limits(open: &[QuestionRow], label: &str, id: Option<&str>, session: Option<&str>) -> UaResult<()> {
    let mine: Vec<&QuestionRow> = open.iter().filter(|q| q.asked_by(label, id)).collect();
    let here: Vec<&QuestionRow> =
        mine.iter().copied().filter(|q| session.is_some() && q.session_id.as_deref() == session).collect();
    let (rows, limit, whose) = if here.len() >= OPEN_PER_SESSION {
        (here, OPEN_PER_SESSION, "this session")
    } else if mine.len() >= OPEN_PER_AGENT {
        (mine, OPEN_PER_AGENT, "you")
    } else {
        return Ok(());
    };
    let ids: Vec<&str> = rows.iter().map(|q| q.id.as_str()).collect();
    Err(UaError::conflict_code(
        "question_limit",
        format!(
            "{whose} already asked {limit} open questions; group them or withdraw one first: {}",
            ids.join(", ")
        ),
    ))
}

/// `coordination_manage(action="question_list")`.
pub(crate) async fn question_list(ctx: ToolCtx, a: ListArgs) -> UaResult<Value> {
    let id = agents::clean(a.question_id.as_deref());
    let state = agents::clean(a.state.as_deref())
        .unwrap_or_else(|| if id.is_some() { "all" } else { "open" }.to_string());
    if state != "all" && !STATES.contains(&state.as_str()) {
        return Err(UaError::invalid(format!("state must be all or one of {}", STATES.join(", "))));
    }
    let limit = a.limit.unwrap_or(LIST_DEFAULT);
    if !(1..=LIST_MAX).contains(&limit) {
        return Err(UaError::invalid(format!("limit must be 1 to {LIST_MAX}")));
    }
    let session = agents::clean(a.session_id.as_deref());
    let org = ctx.caller.org_id.clone();
    ctx.hub
        .db()
        .read_async(move |c| {
            let filter = Filter {
                id: id.as_deref(),
                state: (state != "all").then_some(state.as_str()),
                session_id: session.as_deref(),
                task_id: a.task_id,
            };
            let (rows, total) = store::list(c, &org, &filter, limit)?;
            let questions: Vec<Value> = rows.iter().map(view).collect();
            Ok(json!({ "questions": questions, "count": questions.len(), "total": total, "state": state }))
        })
        .await
}

/// `coordination_manage(action="question_take_default")`.
pub(crate) async fn question_take_default(ctx: ToolCtx, a: IdArgs) -> UaResult<Value> {
    let label = agent_label(&ctx.caller)?;
    let (org, caller) = (ctx.caller.org_id.clone(), ctx.caller.clone());
    ctx.hub
        .db()
        .write_async(move |tx| {
            agents::require_org(tx, &org)?;
            let id = a.question_id.trim();
            require_asker(&load(tx, &org, id)?, &caller, &label)?;
            let q = load_open(tx, &org, id)?;
            let Some(after) = q.default_after.as_deref() else {
                return Err(UaError::invalid(format!("question {id} has no default; wait for the answer")));
            };
            if !default_due(&q) {
                return Err(UaError::conflict_code(
                    "default_not_due",
                    format!(
                        "the default of question {id} may be taken from {after}; a person can still answer"
                    ),
                ));
            }
            store::close(tx, &org, &q, Close::Defaulted, &label, None)?;
            Ok(view(&load(tx, &org, id)?))
        })
        .await
}

/// `coordination_manage(action="question_withdraw")`.
pub(crate) async fn question_withdraw(ctx: ToolCtx, a: IdArgs) -> UaResult<Value> {
    let person = ua_org::authz::person(&ctx.caller);
    let label = if person { ctx.caller.label.clone() } else { agent_label(&ctx.caller)? };
    let (org, caller) = (ctx.caller.org_id.clone(), ctx.caller.clone());
    ctx.hub
        .db()
        .write_async(move |tx| {
            agents::require_org(tx, &org)?;
            let id = a.question_id.trim();
            let q = load(tx, &org, id)?;
            if !person {
                require_asker(&q, &caller, &label)?;
            }
            let q = load_open(tx, &org, id)?;
            store::close(tx, &org, &q, Close::Withdrawn, &label, ua_org::authz::person_user_id(&caller))?;
            Ok(view(&load(tx, &org, id)?))
        })
        .await
}

/// `coordination_manage(action="question_answer")`: a verified person's
/// answer, mailed in the same transaction (see [`deliver_to`]).
pub(crate) async fn question_answer(ctx: ToolCtx, a: AnswerArgs) -> UaResult<Value> {
    if !ua_org::authz::person(&ctx.caller) {
        return Err(UaError::denied("human_required", "only a verified person answers a question"));
    }
    let mut redacted = 0;
    let words = match agents::clean(a.text.as_deref()) {
        Some(t) => Some(text("text", &t, ANSWER_MAX, true, &mut redacted)?),
        None => None,
    };
    let (org, caller) = (ctx.caller.org_id.clone(), ctx.caller.clone());
    let minimize = ctx.hub.cfg().retention.messages_days_for(&org).is_some();
    ctx.hub
        .db()
        .write_async(move |tx| {
            agents::require_org(tx, &org)?;
            let id = a.question_id.trim();
            let q = load_open(tx, &org, id)?;
            let opts: Vec<QuestionOption> = serde_json::from_str(&q.options_json)
                .map_err(|e| UaError::internal(format!("question {id} options: {e}")))?;
            let chosen = option_key("option", a.option.as_deref(), &opts)?;
            if chosen.is_none() && words.is_none() {
                return Err(UaError::invalid("pass option, text or both"));
            }
            let how = Close::Answered { option: chosen.as_deref(), text: words.as_deref() };
            store::close(tx, &org, &q, how, &caller.label, ua_org::authz::person_user_id(&caller))?;
            let label = opts.iter().find(|o| Some(&o.key) == chosen.as_ref()).map(|o| o.label.as_str());
            let to = deliver_to(tx, &org, &q)?;
            let delivered = match &to {
                Some(to) => {
                    let whose = if to.asker { "your".into() } else { format!("{}'s", q.asker_label) };
                    let head = format!("{} answered {whose} question {}: {}", caller.label, q.id, q.question);
                    let body = answer_body(&head, chosen.as_deref(), label, words.as_deref());
                    let mid = format!("question-{id}-answer");
                    let sent = messaging::send_system(
                        tx, &org, SENDER, &to.agent, to.session, &mid, &body, q.task_id, minimize,
                    )?;
                    json!({
                        "to_agent": sent["to_agent"],
                        "to_session": sent["to_session"],
                        "message_id": sent["message_id"],
                    })
                }
                None => Value::Null,
            };
            let mut out = view(&load(tx, &org, id)?);
            if delivered.is_null() {
                out["not_delivered"] = json!(
                    "nobody was told: the agent that asked no longer exists and nobody holds the task; \
                     the answer is stored with the question"
                );
            }
            out["delivered"] = delivered;
            if redacted > 0 {
                out["redacted"] = json!(redacted);
            }
            Ok(out)
        })
        .await
}

/// The mail for an answer. Words that do not fit a message are cut, and the
/// mail says where the whole answer is; the stored answer is never cut.
fn answer_body(head: &str, chosen: Option<&str>, label: Option<&str>, words: Option<&str>) -> String {
    const TAIL: &str = "An answer approves nothing: a gated call still needs its own approval.";
    const CUT: &str = " [cut to fit; question_list has the whole answer]";
    let mut b = format!("{head}\n");
    if let (Some(k), Some(l)) = (chosen, label) {
        b.push_str(&format!("Choice: {k} ({l})\n"));
    }
    if let Some(w) = words {
        b.push_str("In words: ");
        let room = messaging::MAX_BODY_BYTES.saturating_sub(b.len() + 1 + TAIL.len());
        if w.len() <= room {
            b.push_str(w);
        } else {
            b.push_str(&w[..w.floor_char_boundary(room.saturating_sub(CUT.len()))]);
            b.push_str(CUT);
        }
        b.push('\n');
    }
    b.push_str(TAIL);
    b
}

/// Where an answer goes.
struct Recipient<'q> {
    agent: String,
    session: Option<&'q str>,
    /// Whether `agent` is the one that asked.
    asker: bool,
}

/// Who gets the answer: the asking session while it is open, else the agent
/// holding the task now, else the agent that asked. Agents are named by the
/// label they hold now, so a rename is followed. A session still filed under
/// the asker's earlier label cannot be read by it, so that mail goes to the
/// label. `None` when the asker no longer exists and nobody holds the task.
fn deliver_to<'q>(tx: &WriteTx<'_>, org: &str, q: &'q QuestionRow) -> UaResult<Option<Recipient<'q>>> {
    let asker = store::current_label(tx, org, q.asker_id.as_deref(), &q.asker_label)?;
    if let Some(s) = q.session_id.as_deref()
        && let Some(r) = agents::session_ref(tx, org, s)?
        && !r.ended()
        && r.status != "abandoned"
        && let Some(agent) = &asker
    {
        let session = (r.agent == *agent).then_some(s);
        return Ok(Some(Recipient { agent: agent.clone(), session, asker: true }));
    }
    if let Some(t) = q.task_id
        && let Some(agent) = store::task_holder(tx, org, t)?
    {
        let asker = asker.as_ref() == Some(&agent);
        return Ok(Some(Recipient { agent, session: None, asker }));
    }
    Ok(asker.map(|agent| Recipient { agent, session: None, asker: true }))
}
