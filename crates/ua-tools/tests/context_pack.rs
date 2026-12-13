//! `context_pack`, slice P2 (task #3011, `docs/memory.md` §6): notes tied to
//! the task by a `task:<id>` evidence ref, then scoped title matches, cut to
//! a token budget at 4 characters per token. Every candidate passes the
//! readers' one eligibility filter, the pack is deterministic for the same
//! state and `as_of`, and building it counts no access or recall.
//!
//! Every call goes through `builtin_registry().call(..)`. Every value is fake.

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, PrincipalKind, Profile, UaError, identity::Transport};
use ua_tools::{Hub, Registry, builtin_registry};

const ORG_B: &str = "org-b-pack";
const AGENT: &str = "builder-pack-1";
const OTHER: &str = "builder-pack-2";
/// Agent labels are one hub-wide namespace, so org B's agent has its own.
const AGENT_B: &str = "builder-pack-b1";
const CLOCK: &str = "2026-06-01T00:00:00+00:00";

fn caller(label: &str, org: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some(format!("{label}-s")),
        transport: Transport::Mcp,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
    }
}

/// `(id, access_count, recalled_count, last_accessed, last_recalled_at)`.
type Counters = (String, i64, i64, Option<String>, Option<String>);

struct H {
    hub: Hub,
    reg: Registry,
    _dir: tempfile::TempDir,
}

impl H {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path());
        cfg.embed_model = "pack-lexical-only-model".into();
        cfg.clock = ua_core::time::Clock::fixed(CLOCK).unwrap();
        let hub = Hub::in_memory(cfg).unwrap();
        ua_tools::people::bootstrap(&hub).unwrap();
        hub.db()
            .write(|tx| {
                tx.execute(
                    "INSERT INTO orgs (id, slug, display_name, allowed_profiles, memory_default_visibility, created_at)
                     VALUES (?1, ?1, 'Org', '[\"developer\",\"operator\"]', 'org', '2026-01-01T00:00:00+00:00')",
                    [ORG_B],
                )?;
                Ok(())
            })
            .unwrap();
        Self { hub, reg: builtin_registry(), _dir: dir }
    }

    async fn call(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, who, tool, args).await
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Value {
        match self.call(who, tool, args.clone()).await {
            Ok(v) => v,
            Err(e) => panic!("{tool}({args}) as {}: {e:?}", who.label),
        }
    }

    async fn save(&self, who: &Caller, args: Value) -> String {
        self.ok(who, "memory_save", args).await["id"].as_str().unwrap().to_string()
    }

    async fn task(&self, who: &Caller, title: &str) -> i64 {
        self.ok(who, "task_add", json!({ "title": title, "project": "web" })).await["id"].as_i64().unwrap()
    }

    /// Agent `label` of `org` with a credential naming its agent id, so it
    /// can own `private` notes.
    async fn bound(&self, label: &str, org: &str) -> Caller {
        let plain = caller(label, org);
        self.ok(&plain, "agent_heartbeat", json!({})).await;
        let (l, o) = (label.to_string(), org.to_string());
        let id: String = self
            .hub
            .db()
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT agent_id FROM agents WHERE label = ?1 AND org_id = ?2",
                    [&l, &o],
                    |r| r.get(0),
                )?)
            })
            .unwrap();
        Caller { principal_kind: Some(PrincipalKind::Agent), principal_id: Some(id), ..plain }
    }

    /// `(id, access_count, recalled_count, last_accessed, last_recalled_at)`
    /// of every note, by id.
    fn counters(&self) -> Vec<Counters> {
        self.hub
            .db()
            .read(|c| {
                let mut stmt = c.prepare(
                    "SELECT id, access_count, recalled_count, last_accessed, last_recalled_at FROM memory ORDER BY id",
                )?;
                let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?;
                Ok(rows.collect::<Result<_, _>>()?)
            })
            .unwrap()
    }
}

fn ids(v: &Value) -> Vec<String> {
    v["items"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap().to_string()).collect()
}

fn sections(v: &Value) -> Vec<String> {
    v["items"].as_array().unwrap().iter().map(|r| r["section"].as_str().unwrap().to_string()).collect()
}

/// 37 characters of content plus a 1-character title plus the blank line
/// between them: 40 characters, 10 tokens.
const TEN_TOKENS: &str = "kestrelfake budget note body text 01x";

#[tokio::test]
async fn budget_cut_stops_at_the_boundary() {
    let h = H::new();
    let a = h.bound(AGENT, DEFAULT_ORG).await;
    let t = h.task(&a, "Unrelated chore").await;
    let ev = format!("task:{t}");
    let mut by_rank = Vec::new();
    for s in [0.7, 0.6, 0.5] {
        by_rank.push(
            h.save(&a, json!({ "title": "k", "content": TEN_TOKENS, "salience": s, "evidence": [ev] })).await,
        );
    }

    // Exactly the budget: everything fits, the boundary is inclusive.
    let p = h.ok(&a, "context_pack", json!({ "task_id": t, "budget": 30 })).await;
    assert_eq!(ids(&p), by_rank, "{p}");
    assert!(p["items"].as_array().unwrap().iter().all(|i| i["tokens"] == 10), "{p}");
    assert_eq!(p["tokens_used"], 30);
    assert!(p["stopped_at"].is_null(), "{p}");

    // One token short of the third note: the pack ends before it.
    let p = h.ok(&a, "context_pack", json!({ "task_id": t, "budget": 29 })).await;
    assert_eq!(ids(&p), by_rank[..2], "{p}");
    assert_eq!(p["tokens_used"], 20);
    assert_eq!(p["omitted"], 1);
    assert_eq!(p["stopped_at"]["id"], by_rank[2]);
    assert_eq!(p["stopped_at"]["tokens"], 10);

    // A first note larger than the whole budget is not truncated: the pack is
    // empty and names it, so the caller can fetch it deliberately.
    let p = h.ok(&a, "context_pack", json!({ "task_id": t, "budget": 9 })).await;
    assert!(ids(&p).is_empty(), "{p}");
    assert_eq!(p["tokens_used"], 0);
    assert_eq!(p["stopped_at"]["id"], by_rank[0]);

    // A smaller later note never jumps the cut: the pack is a prefix.
    let small =
        h.save(&a, json!({ "title": "k", "content": "tiny", "salience": 0.1, "evidence": [ev] })).await;
    let p = h.ok(&a, "context_pack", json!({ "task_id": t, "budget": 25 })).await;
    assert_eq!(ids(&p), by_rank[..2], "{p}");
    assert!(!ids(&p).contains(&small));

    for bad in [0, -1, 200_001] {
        let e = h.call(&a, "context_pack", json!({ "task_id": t, "budget": bad })).await.unwrap_err();
        assert_eq!(e.code(), "invalid_argument", "{bad}: {e}");
    }
    let e = h.call(&a, "context_pack", json!({ "budget": 100 })).await.unwrap_err();
    assert_eq!(e.code(), "invalid_argument", "{e}");
}

#[tokio::test]
async fn task_linked_notes_come_before_title_matches() {
    let h = H::new();
    let a = h.bound(AGENT, DEFAULT_ORG).await;
    let t = h.task(&a, "Wombatfake cache migration").await;
    let ev = format!("task:{t}");
    let all = h
        .save(&a, json!({ "title": "Wombatfake cache migration plan", "content": "wombatfake cache migration steps" }))
        .await;
    let some =
        h.save(&a, json!({ "title": "Wombatfake notes", "content": "wombatfake burrow layout" })).await;
    let linked = h
        .save(&a, json!({ "title": "Quokka", "content": "quokkafake unrelated text", "evidence": [ev] }))
        .await;
    // Linked and matching: listed once, in the task section.
    let both = h
        .save(
            &a,
            json!({ "title": "Wombatfake cache", "content": "wombatfake cache migration", "evidence": [ev] }),
        )
        .await;
    h.save(&a, json!({ "title": "Elsewhere", "content": "nothing in common" })).await;

    let p = h.ok(&a, "context_pack", json!({ "task_id": t, "budget": 10_000 })).await;
    let got = ids(&p);
    assert_eq!(sections(&p), ["task", "task", "title", "title"], "{p}");
    let mut task_part = vec![linked.clone(), both.clone()];
    task_part.sort();
    assert_eq!(got[..2], task_part, "equal salience breaks by note id: {p}");
    assert_eq!(got[2..], [all.clone(), some.clone()], "all-terms match before some-terms match: {p}");
    for item in p["items"].as_array().unwrap() {
        assert_eq!(item["citation"]["note_id"], item["id"]);
        assert_eq!(item["citation"]["section"], item["section"]);
        assert_eq!(item["trust"]["level"], "untrusted");
        assert!(item["content"].is_string());
    }

    // The query joins the title: a note only the query names is a title match.
    let q = h.save(&a, json!({ "title": "Platypus", "content": "platypusfake ledger" })).await;
    let p =
        h.ok(&a, "context_pack", json!({ "task_id": t, "query": "platypusfake", "budget": 10_000 })).await;
    assert!(ids(&p).contains(&q), "{p}");
    // Query alone, no task: only the title section.
    let p = h.ok(&a, "context_pack", json!({ "query": "platypusfake", "budget": 10_000 })).await;
    assert_eq!(ids(&p), [q], "{p}");
    assert_eq!(sections(&p), ["title"]);

    // A task of another organization is a missing task.
    let b = h.bound(AGENT_B, ORG_B).await;
    let e = h.call(&b, "context_pack", json!({ "task_id": t, "budget": 100 })).await.unwrap_err();
    assert_eq!(e.code(), "not_found", "{e}");
}

#[tokio::test]
async fn another_orgs_note_or_one_out_of_scope_is_never_returned() {
    let h = H::new();
    let a = h.bound(AGENT, DEFAULT_ORG).await;
    let other = h.bound(OTHER, DEFAULT_ORG).await;
    let b = h.bound(AGENT_B, ORG_B).await;
    let t = h.task(&a, "Heronfake rollout").await;
    let ev = format!("task:{t}");

    let shared = h
        .save(&a, json!({ "title": "Heronfake rollout", "content": "heronfake shared", "evidence": [ev] }))
        .await;
    let mine = h
        .save(&a, json!({ "title": "Heronfake mine", "content": "heronfake mine", "visibility": "private", "evidence": [ev] }))
        .await;
    let theirs = h
        .save(
            &other,
            json!({ "title": "Heronfake rollout secret", "content": "heronfake theirs", "visibility": "private", "evidence": [ev] }),
        )
        .await;
    let org_b = h
        .save(&b, json!({ "title": "Heronfake rollout", "content": "heronfake other org", "evidence": [ev] }))
        .await;
    let deleted = h
        .save(&a, json!({ "title": "Heronfake rollout gone", "content": "heronfake gone", "evidence": [ev] }))
        .await;
    h.ok(&a, "memory_delete", json!({ "id": deleted })).await;
    let old = h
        .save(&a, json!({ "title": "Heronfake rollout old", "content": "heronfake old", "evidence": [ev] }))
        .await;
    let new = h
        .save(&a, json!({ "title": "Heronfake rollout new", "content": "heronfake new", "evidence": [ev], "supersedes": old }))
        .await;

    let p = h.ok(&a, "context_pack", json!({ "task_id": t, "query": "heronfake", "budget": 100_000 })).await;
    let got = ids(&p);
    for want in [&shared, &mine, &new] {
        assert!(got.contains(want), "{want} missing: {p}");
    }
    for hidden in [&theirs, &org_b, &deleted, &old] {
        assert!(!got.contains(hidden), "{hidden} leaked: {p}");
        assert!(!p.to_string().contains(hidden.as_str()), "{hidden} named anywhere: {p}");
    }

    // The other agent sees its own private note, not the caller's.
    let p =
        h.ok(&other, "context_pack", json!({ "task_id": t, "query": "heronfake", "budget": 100_000 })).await;
    assert!(ids(&p).contains(&theirs), "{p}");
    assert!(!ids(&p).contains(&mine), "{p}");

    // Org B's caller sees only its own organization's note, by query.
    let p = h.ok(&b, "context_pack", json!({ "query": "heronfake", "budget": 100_000 })).await;
    assert_eq!(ids(&p), [org_b], "{p}");
}

#[tokio::test]
async fn determinism_two_runs_are_identical_and_as_of_is_honoured() {
    let h = H::new();
    let a = h.bound(AGENT, DEFAULT_ORG).await;
    let t = h.task(&a, "Egretfake index").await;
    let ev = format!("task:{t}");
    // Identical notes tie on every signal: the note id decides.
    let mut twins = Vec::new();
    for _ in 0..3 {
        twins.push(h.save(&a, json!({ "title": "Egretfake index", "content": "egretfake twin" })).await);
    }
    twins.sort();
    h.save(&a, json!({ "title": "Egretfake linked", "content": "egretfake linked", "evidence": [ev] })).await;
    // Valid only from a later instant than the clock.
    let later = h
        .save(&a, json!({ "title": "Egretfake index later", "content": "egretfake later", "valid_from": "2026-09-01T00:00:00+00:00" }))
        .await;

    let args = json!({ "task_id": t, "query": "egretfake", "budget": 10_000 });
    let one = h.ok(&a, "context_pack", args.clone()).await;
    let two = h.ok(&a, "context_pack", args).await;
    assert_eq!(one, two);
    let title_ids: Vec<String> = ids(&one)
        .into_iter()
        .zip(sections(&one))
        .filter(|(id, s)| s == "title" && twins.contains(id))
        .map(|(id, _)| id)
        .collect();
    assert_eq!(title_ids, twins, "ties break by note id: {one}");

    // as_of before the later note's validity leaves it out, after includes it;
    // repeated runs at one as_of agree.
    let before =
        json!({ "task_id": t, "query": "egretfake", "budget": 10_000, "as_of": "2026-07-01T00:00:00+00:00" });
    let p1 = h.ok(&a, "context_pack", before.clone()).await;
    let p2 = h.ok(&a, "context_pack", before).await;
    assert_eq!(p1, p2);
    assert_eq!(p1["as_of"], "2026-07-01T00:00:00+00:00");
    assert!(!ids(&p1).contains(&later), "{p1}");
    let after =
        json!({ "task_id": t, "query": "egretfake", "budget": 10_000, "as_of": "2026-10-01T00:00:00+00:00" });
    let p3 = h.ok(&a, "context_pack", after).await;
    assert!(ids(&p3).contains(&later), "{p3}");
    // Before any note was recorded, nothing qualifies.
    let p4 = h
        .ok(&a, "context_pack", json!({ "task_id": t, "query": "egretfake", "budget": 10_000, "as_of": "2026-01-01T00:00:00+00:00" }))
        .await;
    assert!(ids(&p4).is_empty(), "{p4}");

    let e = h
        .call(&a, "context_pack", json!({ "task_id": t, "budget": 10, "as_of": "2026-07-01T00:00:00" }))
        .await
        .unwrap_err();
    assert_eq!(e.code(), "invalid_argument", "a naive as_of is refused: {e}");
}

#[tokio::test]
async fn pack_reads_leave_access_counters_unchanged() {
    let h = H::new();
    let a = h.bound(AGENT, DEFAULT_ORG).await;
    let t = h.task(&a, "Ibisfake cache").await;
    let ev = format!("task:{t}");
    h.save(&a, json!({ "title": "Ibisfake linked", "content": "ibisfake linked", "evidence": [ev] })).await;
    h.save(&a, json!({ "title": "Ibisfake cache", "content": "ibisfake match" })).await;

    let before = h.counters();
    for _ in 0..3 {
        let p =
            h.ok(&a, "context_pack", json!({ "task_id": t, "query": "ibisfake", "budget": 10_000 })).await;
        assert_eq!(ids(&p).len(), 2, "{p}");
    }
    assert_eq!(h.counters(), before, "context_pack must not count accesses or recalls");

    // Control: memory_search on the same notes does count, so the check above
    // would have seen a bump.
    h.ok(&a, "memory_search", json!({ "query": "ibisfake" })).await;
    assert_ne!(h.counters(), before);
}

#[tokio::test]
async fn peer_cannot_steer_note_into_task_pack_via_task_evidence_ref() {
    let h = H::new();
    let owner = h.bound(AGENT, DEFAULT_ORG).await;
    let peer = h.bound(OTHER, DEFAULT_ORG).await;
    let human = Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Mcp,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
    };

    let t = h.task(&owner, "Falconfake release").await;
    let t2 = h.task(&owner, "Ospreyfake audit").await;
    let ev = format!("task:{t}");
    let note = h
        .save(
            &owner,
            json!({
                "title": "Unrelated note",
                "content": "quokkafake neutral text",
                "visibility": "org",
            }),
        )
        .await;

    // Peer cannot attach a new `task:<id>` evidence ref (nor whitespace/case
    // variants), and the note stays out of the task's context_pack.
    let e = h
        .call(
            &peer,
            "memory_save",
            json!({ "id": note, "append": true, "content": "steer", "evidence": [ev] }),
        )
        .await
        .unwrap_err();
    assert_eq!(e.reason_code(), Some("not_owner"), "{e:?}");
    let e_ws = h
        .call(
            &peer,
            "memory_save",
            json!({ "id": note, "append": true, "content": "steer ws", "evidence": [format!(" task:{t} ")] }),
        )
        .await
        .unwrap_err();
    assert_eq!(e_ws.reason_code(), Some("not_owner"), "{e_ws:?}");
    let p = h.ok(&owner, "context_pack", json!({ "task_id": t, "budget": 10_000 })).await;
    assert!(!ids(&p).contains(&note), "peer must not steer note into task pack: {p}");

    // Peer can still add non-task evidence refs.
    h.ok(
        &peer,
        "memory_save",
        json!({ "id": note, "append": true, "content": "linked PR", "evidence": ["pr:99"] }),
    )
    .await;

    // Verified human without overwrite is refused; owner succeeds.
    let e_human = h
        .call(
            &human,
            "memory_save",
            json!({ "id": note, "append": true, "content": "human append", "evidence": [format!("task:{t}")] }),
        )
        .await
        .unwrap_err();
    assert_eq!(e_human.reason_code(), Some("not_owner"), "{e_human:?}");

    h.ok(
        &owner,
        "memory_save",
        json!({ "id": note, "append": true, "content": "owner link", "evidence": [format!("task:{t}")] }),
    )
    .await;
    let p = h.ok(&owner, "context_pack", json!({ "task_id": t, "budget": 10_000 })).await;
    assert_eq!(ids(&p), std::slice::from_ref(&note), "{p}");

    // Verified human with overwrite=true succeeds for a new task ref.
    h.ok(
        &human,
        "memory_save",
        json!({
            "id": note,
            "overwrite": true,
            "content": "human overwrite link",
            "evidence": [format!("task:{t2}")],
        }),
    )
    .await;
    let p2 = h.ok(&owner, "context_pack", json!({ "task_id": t2, "budget": 10_000 })).await;
    assert_eq!(ids(&p2), [note], "{p2}");
}
