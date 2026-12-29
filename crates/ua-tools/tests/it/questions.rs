//! Questions an agent asks a person (`docs/attention.md`, slice 2), through
//! the governed registry path.

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, Profile, UaError, identity::Transport};
use ua_tools::{Hub, Registry, builtin_registry};

const FAKE_KEY: &str = "sk-test-00000000000000000000000000000000";
const ORG_B: &str = "org-b";

struct Env {
    hub: Hub,
    reg: Registry,
    _home: tempfile::TempDir,
}

fn agent(label: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some(format!("{label}-key")),
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn human() -> Caller {
    Caller { kind: ActorKind::Human, profile: Profile::Operator, enforce_profile: false, ..agent("operator") }
}

fn ask(extra: Value) -> Value {
    let mut q = json!({
        "question": "Keep the old parser?",
        "why": "The new one drops two formats that few files use.",
        "options": [
            { "key": "keep", "label": "Keep both", "effect": "More code to maintain" },
            { "key": "drop", "label": "Drop the old one" },
        ],
        "recommended": "drop",
        "blocks": "part",
        "minutes": 5,
    });
    for (k, v) in extra.as_object().unwrap() {
        q[k] = v.clone();
    }
    q
}

fn in_minutes(n: i64) -> String {
    (jiff::Timestamp::now() + jiff::SignedDuration::from_mins(n)).to_string()
}

impl Env {
    fn new() -> Self {
        let home = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(home.path());
        cfg.human_identities = vec!["operator".into()];
        Self { hub: Hub::in_memory(cfg).unwrap(), reg: builtin_registry(), _home: home }
    }

    async fn call(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, who, tool, args).await
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Value {
        self.call(who, tool, args.clone()).await.unwrap_or_else(|e| panic!("{tool}({args}) failed: {e}"))
    }

    async fn manage(&self, who: &Caller, action: &str, params: Value) -> Result<Value, UaError> {
        self.call(who, "coordination_manage", json!({ "action": action, "params": params })).await
    }

    async fn did(&self, who: &Caller, action: &str, params: Value) -> Value {
        self.manage(who, action, params.clone())
            .await
            .unwrap_or_else(|e| panic!("{action}({params}) failed: {e}"))
    }

    async fn refused(&self, who: &Caller, action: &str, params: Value) -> UaError {
        match self.manage(who, action, params.clone()).await {
            Ok(v) => panic!("{action}({params}) should fail, got {v}"),
            Err(e) => e,
        }
    }

    async fn start(&self, who: &Caller) -> String {
        let v = self.ok(who, "session_start", json!({ "kind": "interactive" })).await;
        v["session_id"].as_str().unwrap().to_string()
    }

    async fn task(&self) -> i64 {
        self.ok(&human(), "task_add", json!({ "title": "Fix the parser" })).await["id"].as_i64().unwrap()
    }

    /// One new question's id.
    async fn asked(&self, who: &Caller, extra: Value) -> String {
        self.did(who, "question_ask", ask(extra)).await["question_id"].as_str().unwrap().to_string()
    }

    async fn mail(&self, who: &Caller, params: Value) -> Vec<Value> {
        self.did(who, "message_inbox", params).await["messages"].as_array().unwrap().clone()
    }

    async fn activity(&self, who: &Caller, sid: &str) -> Value {
        let v = self.ok(who, "session_list", json!({})).await;
        v["sessions"].as_array().unwrap().iter().find(|s| s["id"] == json!(sid)).unwrap()["activity"].clone()
    }

    fn sql(&self, sql: &str) {
        let sql = sql.to_string();
        self.hub.db().write(move |tx| Ok(tx.execute_batch(&sql)?)).unwrap();
    }

    fn events(&self) -> Vec<(String, String)> {
        self.hub
            .db()
            .read(|c| {
                let mut s = c.prepare(
                    "SELECT channel, payload FROM event_log WHERE channel GLOB 'agent.question.*' ORDER BY seq",
                )?;
                let rows = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
                Ok(rows)
            })
            .unwrap()
    }
}

#[tokio::test]
async fn an_answer_reaches_the_asking_session_and_nothing_free_text_reaches_the_events() {
    let e = Env::new();
    let (a, b) = (agent("builder-1"), agent("builder-2"));
    let (sid, t) = (e.start(&a).await, e.task().await);
    let out =
        e.did(&a, "question_ask", ask(json!({ "session_id": sid, "task_id": t, "blocks": "all" }))).await;
    let id = out["question_id"].as_str().unwrap().to_string();
    assert_eq!((&out["state"], &out["asked_by"]), (&json!("open"), &json!("builder-1")), "{out}");
    assert_eq!(out["trust"]["level"], "untrusted");
    assert_eq!(e.activity(&a, &sid).await, "waiting_on_person");

    // Anyone in the organization reads it; only a verified person answers it.
    let seen = e.did(&b, "question_list", json!({ "task_id": t })).await;
    assert_eq!((&seen["total"], &seen["questions"][0]["question_id"]), (&json!(1), &json!(id)));
    for who in [&a, &b] {
        let err = e.refused(who, "question_answer", json!({ "question_id": id, "option": "drop" })).await;
        assert_eq!(err.reason_code(), Some("human_required"));
    }
    for bad in [json!({ "question_id": id }), json!({ "question_id": id, "option": "other" })] {
        e.refused(&human(), "question_answer", bad).await;
    }

    let out = e
        .did(
            &human(),
            "question_answer",
            json!({ "question_id": id, "option": "drop", "text": "After the release." }),
        )
        .await;
    assert_eq!((&out["state"], &out["chosen_option"]), (&json!("answered"), &json!("drop")), "{out}");
    assert_eq!(out["delivered"]["to_session"], json!(sid), "{out}");
    assert_eq!(e.activity(&a, &sid).await, "working");

    let mail = e.mail(&a, json!({ "session_id": sid })).await;
    assert_eq!(mail.len(), 1, "{mail:?}");
    assert_eq!((&mail[0]["from_agent"], &mail[0]["act"]), (&json!("hub-questions"), &json!("inform")));
    let body = mail[0]["body"].as_str().unwrap();
    for part in [id.as_str(), "drop (Drop the old one)", "After the release.", "approves nothing"] {
        assert!(body.contains(part), "{part:?} is missing from {body:?}");
    }

    let events = e.events();
    let channels: Vec<&str> = events.iter().map(|(c, _)| c.as_str()).collect();
    assert_eq!(channels, ["agent.question.asked", "agent.question.answered"]);
    assert!(events[1].1.contains("\"as_recommended\":true"), "{events:?}");
    for (_, p) in &events {
        for words in ["parser", "Drop", "drops", "release"] {
            assert!(!p.contains(words), "{words:?} is in {p}");
        }
    }
}

#[tokio::test]
async fn the_first_change_wins_and_a_later_one_is_told_the_final_state() {
    let e = Env::new();
    let (a, b) = (agent("builder-1"), agent("builder-2"));
    let id = e.asked(&a, json!({ "default_option": "keep", "default_after": in_minutes(20) })).await;
    let q = json!({ "question_id": id });

    // Not before its time, and by nobody but the asker.
    let early = e.refused(&a, "question_take_default", q.clone()).await;
    assert_eq!(early.reason_code(), Some("default_not_due"));
    assert_eq!(e.refused(&b, "question_take_default", q.clone()).await.reason_code(), Some("not_asker"));
    assert_eq!(e.refused(&b, "question_withdraw", q.clone()).await.reason_code(), Some("not_asker"));
    e.refused(&human(), "question_take_default", q.clone()).await;

    e.sql("UPDATE agent_questions SET default_after = '2026-01-01T00:00:00Z'");
    let due = e.did(&a, "question_list", q.clone()).await;
    assert_eq!(due["questions"][0]["default_due"], json!(true));
    let out = e.did(&a, "question_take_default", q.clone()).await;
    assert_eq!((&out["state"], &out["chosen_option"]), (&json!("defaulted"), &json!("keep")));
    assert_eq!(out["closed_by"], "builder-1", "a default is the agent's choice");

    let late = e.refused(&human(), "question_answer", json!({ "question_id": id, "option": "drop" })).await;
    assert_eq!(late.reason_code(), Some("question_defaulted"));
    assert!(late.to_string().contains("keep"), "{late}");
    for who in [&a, &human()] {
        e.refused(who, "question_withdraw", q.clone()).await;
    }
    assert!(e.mail(&a, json!({})).await.is_empty(), "a refused answer sends no mail");
    assert_eq!(e.events().len(), 2);

    // The table refuses a change to a closed question from any writer.
    let forced = e
        .hub
        .db()
        .write(|tx| Ok(tx.execute("UPDATE agent_questions SET state = 'open', closed_at = NULL", [])?));
    assert!(forced.is_err());

    // The asker withdraws its own; a person withdraws any. Neither is due a default.
    for who in [a.clone(), human()] {
        let id = e.asked(&a, json!({})).await;
        e.refused(&a, "question_take_default", json!({ "question_id": id })).await;
        let out = e.did(&who, "question_withdraw", json!({ "question_id": id })).await;
        assert_eq!((&out["state"], &out["closed_by"]), (&json!("withdrawn"), &json!(who.label)));
    }
    assert_eq!(e.did(&a, "question_list", json!({})).await["total"], json!(0));
    assert_eq!(e.did(&a, "question_list", json!({ "state": "all" })).await["total"], json!(3));
}

#[tokio::test]
async fn an_answer_follows_the_task_when_the_asking_session_is_gone() {
    let e = Env::new();
    let (a, b) = (agent("builder-1"), agent("builder-2"));
    let (sid, t) = (e.start(&a).await, e.task().await);
    let with_task = e.asked(&a, json!({ "session_id": sid, "task_id": t })).await;
    let without = e.asked(&a, json!({ "session_id": sid })).await;
    e.ok(&a, "session_end", json!({ "session_id": sid })).await;
    assert_eq!(e.activity(&a, &sid).await, "ended");
    e.ok(&b, "task_claim", json!({ "id": t })).await;

    let to = |v: Value| v["delivered"]["to_agent"].clone();
    let answer = |id: &str| json!({ "question_id": id, "text": "Keep it." });
    assert_eq!(to(e.did(&human(), "question_answer", answer(&with_task)).await), "builder-2");
    assert_eq!(to(e.did(&human(), "question_answer", answer(&without)).await), "builder-1");
    assert_eq!((e.mail(&b, json!({})).await.len(), e.mail(&a, json!({})).await.len()), (1, 1));
}

#[tokio::test]
async fn a_bad_question_is_refused_and_secrets_are_redacted() {
    let e = Env::new();
    let (a, b) = (agent("builder-1"), agent("builder-2"));
    let theirs = e.start(&b).await;
    let soon = in_minutes(60);
    for bad in [
        json!({ "question": "" }),
        json!({ "question": "x".repeat(301) }),
        json!({ "question": "two\nlines" }),
        json!({ "question": "\u{200b}" }),
        json!({ "question": "Keep \u{202e}parser?" }),
        json!({ "question": "two\u{2028}lines" }),
        json!({ "options": [{ "key": "a", "label": "x\u{2066}y" }] }),
        json!({ "why": " " }),
        json!({ "why": "x".repeat(601) }),
        json!({ "blocks": "some" }),
        json!({ "minutes": 0 }),
        json!({ "minutes": 481 }),
        json!({ "recommended": "other" }),
        json!({ "options": [{ "key": "A b", "label": "x" }] }),
        json!({ "options": [{ "key": "drop", "label": "x" }, { "key": "drop", "label": "y" }] }),
        json!({ "options": (0..5).map(|i| json!({ "key": format!("k{i}"), "label": "x" })).collect::<Vec<_>>() }),
        json!({ "default_option": "keep" }),
        json!({ "default_after": soon }),
        json!({ "default_option": "keep", "default_after": soon, "needs_go": true }),
        json!({ "default_option": "keep", "default_after": in_minutes(5) }),
        json!({ "default_option": "keep", "default_after": in_minutes(60 * 24 * 31) }),
        json!({ "default_option": "keep", "default_after": "tomorrow" }),
        json!({ "session_id": theirs }),
        json!({ "session_id": "no-such-session" }),
        json!({ "task_id": 999_999 }),
        json!({ "unknown": 1 }),
    ] {
        e.refused(&a, "question_ask", ask(bad)).await;
    }
    e.refused(&human(), "question_ask", ask(json!({}))).await;
    assert!(e.events().is_empty());

    let out = e.did(&a, "question_ask", ask(json!({ "why": format!("It uses {FAKE_KEY}\nand more") }))).await;
    assert!(!out.to_string().contains(FAKE_KEY) && out["redacted"].as_i64() > Some(0), "{out}");
}

#[tokio::test]
async fn open_questions_are_limited_and_the_most_blocking_come_first() {
    let e = Env::new();
    let (a, b) = (agent("builder-1"), agent("builder-2"));
    let sid = e.start(&a).await;
    let mut ids = Vec::new();
    for blocks in ["nothing", "part", "all", "nothing", "part"] {
        ids.push(e.asked(&a, json!({ "session_id": sid, "blocks": blocks })).await);
    }
    let listed = e.did(&b, "question_list", json!({ "session_id": sid, "limit": 4 })).await;
    let order: Vec<&str> =
        listed["questions"].as_array().unwrap().iter().map(|q| q["question_id"].as_str().unwrap()).collect();
    assert_eq!(order, [&ids[2], &ids[1], &ids[4], &ids[0]]);
    assert_eq!((&listed["count"], &listed["total"]), (&json!(4), &json!(5)));

    let full = e.refused(&a, "question_ask", ask(json!({ "session_id": sid }))).await;
    assert_eq!(full.reason_code(), Some("question_limit"));
    assert!(ids.iter().all(|id| full.to_string().contains(id.as_str())), "{full}");
    for _ in 5..20 {
        e.asked(&a, json!({})).await;
    }
    let full = e.refused(&a, "question_ask", ask(json!({}))).await;
    assert_eq!(full.reason_code(), Some("question_limit"));
    e.asked(&b, json!({})).await;
    e.did(&a, "question_withdraw", json!({ "question_id": ids[0] })).await;
    e.asked(&a, json!({})).await;
}

#[tokio::test]
async fn another_organizations_question_reads_as_missing() {
    let e = Env::new();
    e.sql(&format!(
        "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at)
         VALUES ('{ORG_B}', 'b', 'B', 'active', '[\"developer\",\"operator\"]', 't0');"
    ));
    let a = agent("builder-1");
    let b = Caller { org_id: ORG_B.into(), ..agent("b-builder") };
    let b_person = Caller { kind: ActorKind::Person, org_id: ORG_B.into(), ..agent("b-person") };
    let id = e.asked(&a, json!({})).await;
    let theirs = e.asked(&b, json!({})).await;

    for (who, other, own) in [(&b, &id, &theirs), (&a, &theirs, &id)] {
        let all = e.did(who, "question_list", json!({ "state": "all" })).await;
        assert_eq!((&all["total"], &all["questions"][0]["question_id"]), (&json!(1), &json!(own)));
        assert_eq!(e.did(who, "question_list", json!({ "question_id": other })).await["total"], json!(0));
        for action in ["question_withdraw", "question_take_default"] {
            let got = e.refused(who, action, json!({ "question_id": other })).await;
            let missing = e.refused(who, action, json!({ "question_id": "none" })).await;
            assert_eq!(got.to_string().replace(other.as_str(), "none"), missing.to_string());
        }
    }
    for who in [&b_person, &human()] {
        let (other, args) = if who.org_id == ORG_B { (&id, "x") } else { (&theirs, "x") };
        assert!(
            e.manage(who, "question_answer", json!({ "question_id": other, "text": args })).await.is_err()
        );
    }
    // Each organization's events are its own.
    let n: i64 = e
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.question.asked' AND org_id = 'org-b'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(n, 1);
}

#[tokio::test]
async fn an_answer_of_any_accepted_length_is_delivered() {
    let e = Env::new();
    let a = agent("builder-1");
    for (wide, cut) in [("a", false), ("\u{7b54}", true), ("\u{1f980}", true)] {
        let words = wide.repeat(2000);
        let options = json!([{ "key": "keep", "label": wide.repeat(120) }]);
        let q = json!({ "question": wide.repeat(300), "options": options, "recommended": "keep" });
        let id = e.asked(&a, q).await;
        let args = json!({ "question_id": id, "option": "keep", "text": words });
        let out = e.did(&human(), "question_answer", args).await;
        assert_eq!(out["answer"], json!(words), "the stored answer is whole");

        let mail = e.mail(&a, json!({})).await;
        let body = mail.last().unwrap()["body"].as_str().unwrap();
        assert!(body.len() <= 4096 && body.contains(&id), "{} bytes", body.len());
        assert!(body.ends_with("still needs its own approval."), "{body}");
        assert_eq!(body.contains("question_list has the whole answer"), cut);
        assert_eq!(body.contains(&words), !cut);
    }
    let long = json!({ "question_id": e.asked(&a, json!({})).await, "text": "a".repeat(2001) });
    e.refused(&human(), "question_answer", long).await;
}

/// `who` as the hub resolves it from a token: with its agent id.
fn verified(e: &Env, label: &str) -> Caller {
    let l = label.to_string();
    let id: String = e
        .hub
        .db()
        .read(move |c| Ok(c.query_row("SELECT agent_id FROM agents WHERE label = ?1", [l], |r| r.get(0))?))
        .unwrap();
    Caller { principal_kind: Some(ua_core::PrincipalKind::Agent), principal_id: Some(id), ..agent(label) }
}

#[tokio::test]
async fn an_answer_follows_a_renamed_agent_and_never_reaches_the_old_labels_next_owner() {
    let e = Env::new();
    for label in ["builder-1", "builder-2"] {
        e.ok(&agent(label), "agent_heartbeat", json!({})).await;
    }
    let (a, b) = (verified(&e, "builder-1"), verified(&e, "builder-2"));
    let (sid, t) = (e.start(&a).await, e.task().await);
    e.ok(&b, "task_claim", json!({ "id": t })).await;
    let in_session = e.asked(&a, json!({ "session_id": sid })).await;
    let plain = e.asked(&a, json!({})).await;
    let on_task = e.asked(&a, json!({ "task_id": t })).await;
    let orphan = e.asked(&a, json!({})).await;

    for (old, new) in [("builder-1", "builder-3"), ("builder-2", "builder-4")] {
        e.did(&human(), "agent_rename", json!({ "agent": old, "new_label": new })).await;
        e.ok(&agent(old), "agent_heartbeat", json!({})).await;
    }
    let answer = |id: &str| json!({ "question_id": id, "text": "Keep it." });
    for (id, to) in [(&in_session, "builder-3"), (&plain, "builder-3"), (&on_task, "builder-4")] {
        let out = e.did(&human(), "question_answer", answer(id)).await;
        assert_eq!(out["delivered"]["to_agent"], to, "{out}");
        assert_eq!(out["delivered"]["to_session"], Value::Null, "{out}");
        assert!(out.get("not_delivered").is_none(), "{out}");
    }
    for old in ["builder-1", "builder-2"] {
        assert!(e.mail(&agent(old), json!({})).await.is_empty(), "{old} is another agent now");
    }
    // The asker's own mail says "your"; the task holder's names the asker.
    let body = |m: &[Value]| m[0]["body"].as_str().unwrap().to_string();
    let own = body(&e.mail(&verified(&e, "builder-3"), json!({})).await);
    assert!(own.contains("answered your question"), "{own}");
    let held = body(&e.mail(&verified(&e, "builder-4"), json!({})).await);
    assert!(held.contains("answered builder-1's question"), "{held}");

    // An asker that no longer exists gets no mail, and neither does whoever has its label.
    e.sql("UPDATE agent_questions SET asker_id = 'gone' WHERE state = 'open'");
    let out = e.did(&human(), "question_answer", answer(&orphan)).await;
    assert_eq!((&out["state"], &out["delivered"]), (&json!("answered"), &Value::Null), "{out}");
    assert!(out["not_delivered"].as_str().unwrap().contains("nobody was told"), "{out}");
}
