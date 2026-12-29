//! Scoped recall (`memory.scope.v1`, task #2847, `docs/memory.md` §3): a
//! note's visibility, its owner (a key, never a label), whether the hub can
//! prove that owner, and who can read it: every reader of memory sees its
//! organization's `org` notes and the `private` notes it owns, and an
//! invisible note answers exactly like a missing one.
//!
//! Negative rows first: they fail on a tree without the slice. Every value
//! is fake.

#[path = "../common/old_store.rs"]
mod old_store;

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, PrincipalKind, Profile, UaError, identity::Transport};
use ua_tools::families::memory::{SCOPE_BACKFILL_PART, scope};
use ua_tools::{Hub, Registry, builtin_registry};

const ORG_B: &str = "org-b-scope";
const ORG_P: &str = "org-private-scope";
const AGENT: &str = "builder-scope-1";
const HUMAN: &str = "operator";

fn add_org(db: &ua_store::Db, id: &str, default_visibility: &str) {
    let (id, v) = (id.to_string(), default_visibility.to_string());
    db.write(move |tx| {
        tx.execute(
            "INSERT INTO orgs (id, slug, display_name, allowed_profiles, memory_default_visibility, created_at)
             VALUES (?1, ?1, 'Org', '[\"developer\",\"operator\"]', ?2, '2026-01-01T00:00:00+00:00')",
            [&id, &v],
        )?;
        Ok(())
    })
    .unwrap();
}

fn caller(label: &str, kind: ActorKind, org: &str) -> Caller {
    Caller {
        label: label.into(),
        kind,
        profile: if kind == ActorKind::Human { Profile::Operator } else { Profile::Developer },
        enforce_profile: kind != ActorKind::Human,
        session_key: Some(format!("{label}-s")),
        transport: Transport::Mcp,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn agent(org: &str) -> Caller {
    caller(AGENT, ActorKind::Agent, org)
}

fn human() -> Caller {
    caller(HUMAN, ActorKind::Human, DEFAULT_ORG)
}

fn anonymous() -> Caller {
    caller("anon-claim", ActorKind::Anonymous, DEFAULT_ORG)
}

const OTHER: &str = "builder-scope-2";

fn reason(e: &UaError) -> String {
    e.reason_code().map(str::to_string).unwrap_or_else(|| e.code().to_string())
}

struct H {
    hub: Hub,
    reg: Registry,
    _dir: tempfile::TempDir,
}

impl H {
    fn new() -> Self {
        Self::with_clock(None)
    }

    fn single_org() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path());
        cfg.human_identities = vec![HUMAN.into()];
        cfg.embed_model = "scope-lexical-only-model".into();
        let hub = Hub::in_memory(cfg).unwrap();
        ua_tools::people::bootstrap(&hub).unwrap();
        Self { hub, reg: builtin_registry(), _dir: dir }
    }

    fn with_fixed_clock(ts: &str) -> Self {
        Self::with_clock(Some(ua_core::time::Clock::fixed(ts).unwrap()))
    }

    fn with_clock(clock: Option<ua_core::time::Clock>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path());
        cfg.human_identities = vec![HUMAN.into()];
        cfg.embed_model = "scope-lexical-only-model".into();
        if let Some(c) = clock {
            cfg.clock = c;
        }
        let hub = Hub::in_memory(cfg).unwrap();
        ua_tools::people::bootstrap(&hub).unwrap();
        add_org(hub.db(), ORG_B, "org");
        add_org(hub.db(), ORG_P, "private");
        Self { hub, reg: builtin_registry(), _dir: dir }
    }

    async fn call(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, who, tool, args).await
    }

    async fn save(&self, who: &Caller, args: Value) -> String {
        match self.call(who, "memory_save", args.clone()).await {
            Ok(v) => v["id"].as_str().unwrap().to_string(),
            Err(e) => panic!("memory_save({args}) as {}: {e:?}", who.label),
        }
    }

    /// `(visibility, owner_type, owner_id, owner_verified)` of a note.
    fn scope_of(&self, id: &str) -> (String, Option<String>, Option<String>, i64) {
        let id = id.to_string();
        self.hub
            .db()
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT visibility, owner_type, owner_id, owner_verified FROM memory WHERE id = ?1",
                    [&id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )?)
            })
            .unwrap()
    }

    fn text(&self, sql: &str) -> String {
        let sql = sql.to_string();
        self.hub.db().read(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?)).unwrap()
    }

    fn sql(&self, sql: &str) -> Result<(), String> {
        let sql = sql.to_string();
        self.hub
            .db()
            .write(move |tx| {
                tx.execute_batch(&sql)?;
                Ok(())
            })
            .map_err(|e| e.to_string())
    }

    /// Agent `label` of `org`, registered, with a credential naming its
    /// agent id: the owner key of its notes.
    async fn bound(&self, label: &str, org: &str) -> Caller {
        let plain = caller(label, ActorKind::Agent, org);
        self.reg.call(&self.hub, &plain, "agent_heartbeat", json!({})).await.unwrap();
        let id =
            self.text(&format!("SELECT agent_id FROM agents WHERE label = '{label}' AND org_id = '{org}'"));
        Caller { principal_kind: Some(PrincipalKind::Agent), principal_id: Some(id), ..plain }
    }

    fn user_of(&self, org: &str, name: &str) -> String {
        self.text(&format!("SELECT user_id FROM org_memberships WHERE org_id = '{org}' AND name = '{name}'"))
    }

    /// The payload of the newest event on `channel` naming note `id`.
    fn event(&self, channel: &str, id: &str) -> Value {
        let raw = self.text(&format!(
            "SELECT payload FROM event_log WHERE channel = '{channel}' \
             AND json_extract(payload, '$.id') = '{id}' ORDER BY seq DESC LIMIT 1"
        ));
        serde_json::from_str(&raw).unwrap()
    }
}

// --- schema ------------------------------------------------------------------------------------

/// The column default is the narrowest tier, and a private row needs an
/// owner, so an insert that forgets the scope fails closed; `team` waits for
/// `memory.scope.v2`.
#[tokio::test]
async fn an_insert_that_forgets_its_scope_or_asks_for_team_is_refused() {
    let h = H::new();
    let now = "2026-01-01T00:00:00+00:00";
    let forgot = h.sql(&format!(
        "INSERT INTO memory (org_id, id, content, created_at, updated_at) VALUES ('default', 'forgot000001', 'x', '{now}', '{now}')"
    ));
    assert!(forgot.unwrap_err().contains("needs an owner_id"));
    let team = h.sql(&format!(
        "INSERT INTO memory (org_id, id, content, visibility, created_at, updated_at) \
         VALUES ('default', 'team00000001', 'x', 'team', '{now}', '{now}')"
    ));
    assert!(team.unwrap_err().contains("CHECK"));
    let unproven = h.sql(&format!(
        "INSERT INTO memory (org_id, id, content, visibility, owner_verified, created_at, updated_at) \
         VALUES ('default', 'proof0000001', 'x', 'org', 1, '{now}', '{now}')"
    ));
    assert!(unproven.unwrap_err().contains("needs an owner_id"));
    h.sql(&format!(
        "INSERT INTO memory (org_id, id, content, visibility, created_at, updated_at) \
         VALUES ('default', 'orgnote00001', 'x', 'org', '{now}', '{now}')"
    ))
    .unwrap();
    // Narrowing a note with no owner is refused by the same rule.
    assert!(h.sql("UPDATE memory SET visibility = 'private' WHERE id = 'orgnote00001'").is_err());
}

/// The backfill: every note becomes org-visible; the owner is the
/// membership the author names *in the note's own organization*, else the
/// agent (by `author_id`), else the organization; nothing is verified.
#[tokio::test]
async fn the_backfill_owns_by_membership_in_the_notes_own_organization_and_verifies_nothing() {
    let h = H::new();
    let now = "2026-01-01T00:00:00+00:00";
    // The same spelling names two different people in two organizations.
    h.sql(&format!(
        "INSERT INTO users (id, created_at) VALUES ('u-scope-a', '{now}'), ('u-scope-b', '{now}');
         INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) VALUES
             ('default', 'u-scope-a', 'Wren', 'member', 'test', '{now}'),
             ('{ORG_B}', 'u-scope-b', 'wren', 'member', 'test', '{now}');
         INSERT INTO memory (org_id, id, content, author, visibility, created_at, updated_at) VALUES
             ('default', 'bf-human-a01', 'x', 'WREN', 'org', '{now}', '{now}'),
             ('{ORG_B}', 'bf-human-b01', 'x', 'wren', 'org', '{now}', '{now}'),
             ('default', 'bf-agent-001', 'x', 'some-agent', 'org', '{now}', '{now}'),
             ('default', 'bf-nobody-01', 'x', NULL, 'org', '{now}', '{now}');
         UPDATE memory SET visibility = 'org';"
    ))
    .unwrap();
    // Make them look pre-scope, then run the released backfill over them.
    h.sql(
        "UPDATE memory SET owner_type = NULL WHERE id LIKE 'bf-%';
         UPDATE memory SET visibility = 'private', owner_id = 'placeholder' WHERE id LIKE 'bf-%';",
    )
    .unwrap();
    h.sql(SCOPE_BACKFILL_PART.sql).unwrap();
    let s = |id| h.scope_of(id);
    assert_eq!(s("bf-human-a01"), ("org".into(), Some("human".into()), Some("u-scope-a".into()), 0));
    assert_eq!(s("bf-human-b01"), ("org".into(), Some("human".into()), Some("u-scope-b".into()), 0));
    assert_eq!(s("bf-agent-001"), ("org".into(), Some("agent".into()), None, 0));
    assert_eq!(s("bf-nobody-01"), ("org".into(), Some("org".into()), Some("default".into()), 0));
}

/// An upgraded store: notes written before the scope parts are all
/// org-visible afterwards, and none is verified.
#[tokio::test]
async fn a_store_upgraded_past_the_scope_parts_keeps_every_note_org_visible() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(dir.path());
    cfg.embed_model = "scope-lexical-only-model".into();
    {
        let db = ua_store::Db::open(&cfg.db_path(), &old_store::without(|_| false)).unwrap();
        db.write(|tx| {
            tx.execute_batch(
                "INSERT INTO memory (id, title, content, tags, author, created_at, updated_at) VALUES
                     ('legacyscope1', 'Legacy', 'A legacy fake note.', '[]', 'builder-legacy',
                      '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00');",
            )?;
            Ok(())
        })
        .unwrap();
    }
    let hub = Hub::open(cfg).unwrap();
    let got: (String, Option<String>, i64) = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT visibility, owner_type, owner_verified FROM memory WHERE id = 'legacyscope1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?)
        })
        .unwrap();
    assert_eq!(got, ("org".into(), Some("agent".into()), 0));
}

// --- the writer --------------------------------------------------------------------------------

/// `private` is written only for an owner a later read can match: a
/// verified human, or an agent whose credential names its id. Anyone else
/// is refused, never quietly given an `org` note it did not ask for.
#[tokio::test]
async fn private_is_written_only_for_an_owner_a_reader_can_match() {
    let h = H::new();
    let user = h.user_of(DEFAULT_ORG, HUMAN);
    let mine = h.save(&human(), json!({ "content": "secret fake", "visibility": "private" })).await;
    assert_eq!(h.scope_of(&mine), ("private".into(), Some("human".into()), Some(user), 1));
    let a = h.bound(AGENT, DEFAULT_ORG).await;
    let theirs = h.save(&a, json!({ "content": "agent secret fake", "visibility": "private" })).await;
    assert_eq!(h.scope_of(&theirs), ("private".into(), Some("agent".into()), a.principal_id.clone(), 0));

    let e = h
        .call(&anonymous(), "memory_save", json!({ "content": "anon fake", "visibility": "private" }))
        .await
        .unwrap_err();
    assert_eq!(reason(&e), "auth_required_multi_org", "{e}");
    let single = H::single_org();
    let e = single
        .call(&anonymous(), "memory_save", json!({ "content": "anon fake", "visibility": "private" }))
        .await
        .unwrap_err();
    assert_eq!(reason(&e), "verified_identity_required", "{e}");
    let e = h
        .call(&agent(DEFAULT_ORG), "memory_save", json!({ "content": "plain fake", "visibility": "private" }))
        .await
        .unwrap_err();
    assert_eq!(reason(&e), "owner_required", "{e}");
}

/// An organization whose default is `private` (or `team`, which has no
/// table to read yet, so `private`) writes `private` notes for an owner it
/// can match, and refuses a writer it cannot match unless it asks for `org`.
#[tokio::test]
async fn a_private_default_writes_private_notes_and_refuses_an_unmatchable_writer() {
    let h = H::new();
    let a = h.bound("builder-scope-p", ORG_P).await;
    let id = h.save(&a, json!({ "content": "p fake" })).await;
    assert_eq!(h.scope_of(&id), ("private".into(), Some("agent".into()), a.principal_id.clone(), 0));
    h.sql(&format!("UPDATE orgs SET memory_default_visibility = 'team' WHERE id = '{ORG_B}'")).unwrap();
    let id = h.save(&h.bound("builder-scope-b", ORG_B).await, json!({ "content": "t fake" })).await;
    assert_eq!(h.scope_of(&id).0, "private");
    let e = h.call(&agent(ORG_P), "memory_save", json!({ "content": "plain fake" })).await.unwrap_err();
    assert_eq!(reason(&e), "owner_required", "{e}");
    let id = h.save(&agent(ORG_P), json!({ "content": "plain fake", "visibility": "org" })).await;
    assert_eq!(h.scope_of(&id), ("org".into(), Some("agent".into()), None, 0));
    // On a multi-org hub, anonymous callers are refused fail-closed; on a
    // single-org hub, the default organization's default stays `org` and an
    // anonymous caller only claims its author, writing `org` notes.
    let e = h
        .call(&anonymous(), "memory_save", json!({ "content": "anon fake", "author": "claimed-agent" }))
        .await
        .unwrap_err();
    assert_eq!(reason(&e), "auth_required_multi_org", "{e}");
    let single = H::single_org();
    let id = single.save(&anonymous(), json!({ "content": "anon fake", "author": "claimed-agent" })).await;
    assert_eq!(single.scope_of(&id), ("org".into(), Some("agent".into()), None, 0));
    let id = single.save(&anonymous(), json!({ "content": "anon fake" })).await;
    assert_eq!(single.scope_of(&id), ("org".into(), Some("org".into()), Some(DEFAULT_ORG.into()), 0));
}

#[tokio::test]
async fn team_visibility_is_refused_until_teams_exist() {
    let h = H::new();
    let e = h
        .call(&human(), "memory_save", json!({ "content": "team fake", "visibility": "team" }))
        .await
        .unwrap_err();
    assert_eq!(e.code(), UaError::invalid("").code(), "{e}");
    assert!(e.to_string().contains("organization.v3"), "{e}");
}

/// A verified human writing its own note is the only write that is
/// verified; an agent's note is keyed by its agent id, never its label.
#[tokio::test]
async fn owners_are_keys_and_only_a_verified_humans_own_note_is_verified() {
    let h = H::new();
    let user = h.user_of(DEFAULT_ORG, HUMAN);
    let mine = h.save(&human(), json!({ "content": "human fake" })).await;
    assert_eq!(h.scope_of(&mine), ("org".into(), Some("human".into()), Some(user), 1));

    h.reg.call(&h.hub, &agent(DEFAULT_ORG), "agent_heartbeat", json!({})).await.unwrap();
    let agent_id = h.text(&format!("SELECT agent_id FROM agents WHERE label = '{AGENT}'"));
    let bound = Caller {
        principal_kind: Some(PrincipalKind::Agent),
        principal_id: Some(agent_id.clone()),
        ..agent(DEFAULT_ORG)
    };
    let theirs = h.save(&bound, json!({ "content": "agent fake" })).await;
    assert_eq!(h.scope_of(&theirs), ("org".into(), Some("agent".into()), Some(agent_id), 0));

    let plain = h.save(&agent(DEFAULT_ORG), json!({ "content": "plain fake" })).await;
    assert_eq!(h.scope_of(&plain), ("org".into(), Some("agent".into()), None, 0));
}

/// A `private` row widens only at its owner's hand, and its ledger events
/// carry ids only.
#[tokio::test]
async fn a_private_row_widens_only_by_its_owner_and_its_events_carry_ids_only() {
    let h = H::new();
    let user = h.user_of(DEFAULT_ORG, HUMAN);
    let now = "2026-01-01T00:00:00+00:00";
    h.sql(&format!(
        "INSERT INTO memory (org_id, id, title, content, tags, author, visibility, owner_type, owner_id, \
             owner_verified, created_at, updated_at) \
         VALUES ('default', 'private00001', 'Heron fake-title', 'secret fake', '[\"heron-tag\"]', '{HUMAN}', \
             'private', 'human', '{user}', 1, '{now}', '{now}')"
    ))
    .unwrap();
    let id = "private00001";
    h.save(&human(), json!({ "id": id, "content": "more secret fake", "append": true })).await;
    let p = h.event("agent.memory.saved", id);
    assert_eq!(p["visibility"], "private");
    for field in ["title", "tags", "author", "revision"] {
        assert!(p[field].is_null(), "{field} leaked: {p}");
    }
    let e = h
        .call(
            &agent(DEFAULT_ORG),
            "memory_save",
            json!({ "id": id, "content": "x", "append": true, "visibility": "org" }),
        )
        .await
        .unwrap_err();
    // Another caller cannot see the note at all: not_found, as if missing.
    assert_eq!(e.code(), UaError::not_found("").code(), "{e}");
    assert_eq!(h.scope_of(id).0, "private");
    h.save(&human(), json!({ "id": id, "content": "secret fake", "visibility": "org" })).await;
    assert_eq!(h.scope_of(id).0, "org");
    assert_eq!(h.event("agent.memory.saved", id)["title"], "Heron fake-title");
    // A replacement takes its target's tier unless it names a wider one; it
    // never narrows.
    h.sql("UPDATE memory SET visibility = 'private' WHERE id = 'private00001'").unwrap();
    let r = h.save(&human(), json!({ "content": "replacement fake", "supersedes": id })).await;
    assert_eq!(h.scope_of(&r).0, "private");
    h.save(&human(), json!({ "id": r, "content": "replacement fake", "visibility": "org" })).await;
    let r2 = h
        .save(&human(), json!({ "content": "replacement 2 fake", "supersedes": r, "visibility": "org" }))
        .await;
    assert_eq!(h.scope_of(&r2).0, "org");
    let e = h
        .call(
            &human(),
            "memory_save",
            json!({ "content": "narrow fake", "supersedes": r2, "visibility": "private" }),
        )
        .await
        .unwrap_err();
    assert!(e.to_string().contains("at least as visible"), "{e}");
}

// --- re-own and attest -------------------------------------------------------------------------

/// A membership that appears after a note re-owns the agent notes written
/// under its name in its own organization only, and never verifies them;
/// `attest-owners` is the operator's path to verified, refused for a name
/// that is no membership, and idempotent.
#[tokio::test]
async fn reown_moves_the_owner_not_the_proof_and_attest_is_the_only_promotion() {
    let h = H::new();
    let now = "2026-01-01T00:00:00+00:00";
    let here = h.save(&agent(DEFAULT_ORG), json!({ "content": "a fake", "author": AGENT })).await;
    let there = h.save(&agent(ORG_B), json!({ "content": "b fake", "author": AGENT })).await;
    h.sql(&format!(
        "INSERT INTO users (id, created_at) VALUES ('u-scope-late', '{now}');
         INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at)
             VALUES ('default', 'u-scope-late', '{}', 'member', 'test', '{now}');",
        AGENT.to_uppercase()
    ))
    .unwrap();

    let n = h.hub.db().write(|tx| scope::reown_for_user(tx, DEFAULT_ORG, "u-scope-late")).unwrap();
    assert_eq!(n, 1);
    assert_eq!(h.scope_of(&here), ("org".into(), Some("human".into()), Some("u-scope-late".into()), 0));
    assert_eq!(h.scope_of(&there).1.as_deref(), Some("agent"), "another organization's note moved");

    let e =
        h.hub.db().write(|tx| scope::attest_owners(tx, DEFAULT_ORG, "nobody-fake", "operator")).unwrap_err();
    assert_eq!(e.code(), UaError::not_found("").code(), "{e}");

    let r = h.hub.db().write(|tx| scope::attest_owners(tx, DEFAULT_ORG, AGENT, "operator")).unwrap();
    assert_eq!(r.attested, vec![here.clone()]);
    assert_eq!(h.scope_of(&here).3, 1);
    assert_eq!(h.event("agent.memory.owner_verified", &here), json!({ "id": here, "owner_type": "human" }));
    let again = h.hub.db().write(|tx| scope::attest_owners(tx, DEFAULT_ORG, AGENT, "operator")).unwrap();
    assert!(again.attested.is_empty());
    assert_eq!(again.already_verified, 1);
    assert_eq!(h.scope_of(&there).3, 0);
}

// --- the readers -------------------------------------------------------------------------------

/// The error a reader gets for note `id`, with the id taken out: an
/// invisible note and a missing one must give the same code, reason and text.
fn shape(e: &UaError, id: &str) -> (String, String, String) {
    (e.code().to_string(), reason(e), e.to_string().replace(id, "<id>"))
}

fn ids(v: &Value, key: &str) -> Vec<String> {
    v[key].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap().to_string()).collect()
}

/// A private note is read by its owner and by no one else, on every
/// reader: by id, search, list, links, the platform object reader, export,
/// and every write path that reads its target first. To anyone else it is
/// exactly a missing note.
#[tokio::test]
async fn a_private_note_is_read_by_its_owner_only_and_is_otherwise_a_missing_note() {
    let h = H::new();
    let owner = h.bound(AGENT, DEFAULT_ORG).await;
    let other = h.bound(OTHER, DEFAULT_ORG).await;
    let id = h
        .save(&owner, json!({ "title": "Heron", "content": "heronfake secret", "visibility": "private" }))
        .await;
    let shared = h.save(&owner, json!({ "content": "heronfake shared", "visibility": "org" })).await;
    const MISSING: &str = "nosuchnote01";

    // The owner reads it everywhere.
    let got = h.call(&owner, "memory_get", json!({ "id": id })).await.unwrap();
    assert_eq!(got["content"], "heronfake secret");
    let found = h.call(&owner, "memory_search", json!({ "query": "heronfake" })).await.unwrap();
    assert!(ids(&found, "results").contains(&id), "{found}");
    let listed = h.call(&owner, "memory_list", json!({})).await.unwrap();
    assert!(ids(&listed, "items").contains(&id), "{listed}");

    for who in [other.clone(), agent(DEFAULT_ORG), human()] {
        let l = who.label.clone();
        let hidden = h.call(&who, "memory_get", json!({ "id": id })).await.unwrap_err();
        let missing = h.call(&who, "memory_get", json!({ "id": MISSING })).await.unwrap_err();
        assert_eq!(shape(&hidden, &id), shape(&missing, MISSING), "{l}: memory_get is an oracle");
        let found = h.call(&who, "memory_search", json!({ "query": "heronfake" })).await.unwrap();
        assert_eq!(ids(&found, "results"), vec![shared.clone()], "{l}: search");
        let listed = h.call(&who, "memory_list", json!({})).await.unwrap();
        assert!(!ids(&listed, "items").contains(&id), "{l}: list");
        let p = h.call(&who, "platform_object_get", json!({ "kind": "memory_note", "id": id })).await;
        let q = h.call(&who, "platform_object_get", json!({ "kind": "memory_note", "id": MISSING })).await;
        match (p, q) {
            (Err(a), Err(b)) => assert_eq!(shape(&a, &id), shape(&b, MISSING), "{l}: platform_object_get"),
            (a, b) => assert_eq!(
                a.map(|v| v.to_string().replace(&id, "<id>")).ok(),
                b.map(|v| v.to_string().replace(MISSING, "<id>")).ok(),
                "{l}: platform_object_get"
            ),
        }
    }
    // On a multi-org hub, anonymous callers are refused fail-closed before reading.
    let anon_err = h.call(&anonymous(), "memory_get", json!({ "id": id })).await.unwrap_err();
    assert_eq!(reason(&anon_err), "auth_required_multi_org", "{anon_err}");
    // On a single-org hub, anonymous callers still cannot see another caller's private note.
    let single = H::single_org();
    let s_owner = single.bound(AGENT, DEFAULT_ORG).await;
    let s_id = single.save(&s_owner, json!({ "content": "heronfake secret", "visibility": "private" })).await;
    let s_shared = single.save(&s_owner, json!({ "content": "heronfake shared", "visibility": "org" })).await;
    let anon_hidden = single.call(&anonymous(), "memory_get", json!({ "id": s_id })).await.unwrap_err();
    let anon_missing = single.call(&anonymous(), "memory_get", json!({ "id": MISSING })).await.unwrap_err();
    assert_eq!(shape(&anon_hidden, &s_id), shape(&anon_missing, MISSING), "anon: memory_get is an oracle");
    let anon_found =
        single.call(&anonymous(), "memory_search", json!({ "query": "heronfake" })).await.unwrap();
    assert_eq!(ids(&anon_found, "results"), vec![s_shared], "anon: search");
    let anon_listed = single.call(&anonymous(), "memory_list", json!({})).await.unwrap();
    assert!(!ids(&anon_listed, "items").contains(&s_id), "anon: list");
    let anon = anonymous();
    let hidden = single
        .call(&anon, "platform_object_get", json!({ "kind": "memory_note", "id": s_id }))
        .await
        .unwrap_err();
    let missing = single
        .call(&anon, "platform_object_get", json!({ "kind": "memory_note", "id": MISSING }))
        .await
        .unwrap_err();
    assert_eq!(missing.code(), "not_found");
    assert_eq!(shape(&hidden, &s_id), shape(&missing, MISSING), "anon: platform_object_get");

    // Every write path that reads its target first: hidden is not_found.
    let (hr, or) = (&h, &other);
    let w = |args: Value| async move { hr.call(or, "memory_save", args).await.unwrap_err() };
    let hidden = w(json!({ "id": id, "content": "x", "append": true })).await;
    let missing = w(json!({ "id": MISSING, "content": "x", "append": true })).await;
    assert_eq!(shape(&hidden, &id), shape(&missing, MISSING), "update");
    let hidden = w(json!({ "content": "x", "supersedes": id })).await;
    let missing = w(json!({ "content": "x", "supersedes": MISSING })).await;
    assert_eq!(shape(&hidden, &id), shape(&missing, MISSING), "supersedes");
    let hidden = w(json!({ "content": "x", "contradicts": [id] })).await;
    let missing = w(json!({ "content": "x", "contradicts": [MISSING] })).await;
    assert_eq!(shape(&hidden, &id), shape(&missing, MISSING), "contradicts");
    for tool in ["memory_restore", "memory_feedback"] {
        let mut a = json!({ "id": id });
        let mut b = json!({ "id": MISSING });
        if tool == "memory_feedback" {
            a["signal"] = json!("wrong");
            b["signal"] = json!("wrong");
        }
        let hidden = h.call(&other, tool, a).await.unwrap_err();
        let missing = h.call(&other, tool, b).await.unwrap_err();
        assert_eq!(shape(&hidden, &id), shape(&missing, MISSING), "{tool}");
    }
    let del = h.call(&other, "memory_delete", json!({ "id": id })).await.unwrap();
    assert_eq!(del, h.call(&other, "memory_delete", json!({ "id": MISSING })).await.unwrap());
    assert_eq!(h.scope_of(&id).0, "private");
    let got = h.call(&owner, "memory_get", json!({ "id": id })).await.unwrap();
    assert_eq!(got["content"], "heronfake secret", "nothing the outsider did reached the note");
    assert_eq!(got["feedback_wrong"], 0);

    // Export carries the caller's visible notes only.
    let out = h.call(&other, "export_memory", json!({ "write_to_vault": false })).await.unwrap();
    assert!(!out["content"].as_str().unwrap().contains("heronfake secret"), "{out}");
    let out = h.call(&owner, "export_memory", json!({ "write_to_vault": false })).await.unwrap();
    assert!(out["content"].as_str().unwrap().contains("heronfake secret"));
}

/// Links to a note the caller cannot see read as absent: a hidden
/// replacement does not hide the note it supersedes (`superseded_by` reads
/// as null and the note stays live in search and listing), a hidden
/// contradiction is not counted, and neither id appears in `links`.
#[tokio::test]
async fn links_to_a_hidden_note_read_as_absent() {
    let h = H::new();
    let owner = h.bound(AGENT, DEFAULT_ORG).await;
    let reader = h.bound(OTHER, DEFAULT_ORG).await;
    let target = h.save(&reader, json!({ "content": "egretfake target", "visibility": "org" })).await;
    let hider = h
        .save(
            &owner,
            json!({ "content": "egretfake hider", "visibility": "private", "contradicts": [target] }),
        )
        .await;
    // Only raw SQL can make a hidden replacement: the writer refuses to
    // supersede a note with a narrower one.
    h.sql(&format!("UPDATE memory SET superseded_by = '{hider}' WHERE id = '{target}'")).unwrap();

    let got = h.call(&reader, "memory_get", json!({ "id": target })).await.unwrap();
    assert!(got["superseded_by"].is_null(), "{got}");
    assert!(!got.to_string().contains(&hider), "the hidden id leaked: {got}");
    assert_eq!(got["confidence_posterior"]["open_contradictions"].as_i64().unwrap_or(0), 0, "{got}");
    let found = h.call(&reader, "memory_search", json!({ "query": "egretfake" })).await.unwrap();
    assert_eq!(ids(&found, "results"), vec![target.clone()], "{found}");
    assert!(!found.to_string().contains(&hider), "{found}");
    let listed = h.call(&reader, "memory_list", json!({})).await.unwrap();
    assert!(ids(&listed, "items").contains(&target), "{listed}");

    // The owner of the replacement sees the supersession and the dispute.
    let got = h.call(&owner, "memory_get", json!({ "id": target })).await.unwrap();
    assert_eq!(got["superseded_by"], json!(hider), "{got}");
    assert_eq!(got["confidence_posterior"]["open_contradictions"], 1, "{got}");
    let listed = h.call(&owner, "memory_list", json!({})).await.unwrap();
    assert!(!ids(&listed, "items").contains(&target), "superseded for the owner: {listed}");
    let got = h.call(&owner, "memory_get", json!({ "id": hider })).await.unwrap();
    assert_eq!(got["contradicts"], json!([target]), "{got}");
}

// --- scoped lexical BM25 (task #2975, acceptance items 8 & 29) ---------------------------------

/// Reset access/recall telemetry counters so repeated searches compare
/// byte-identically without counter drift in `access_count` / `explanation.access`.
fn reset_access_counters(h: &H) {
    h.sql(
        "UPDATE memory SET access_count = 0, last_accessed = NULL, \
         recalled_count = 0, last_recalled_at = NULL",
    )
    .unwrap();
}

/// Acceptance item 8 (strict differential isolation): inserting >`FTS_LIMIT`
/// hidden notes (other org + other owner's `private`) that heavily repeat the
/// query's terms leaves every visible query's ids, order, raw lexical scores,
/// combined scores, counts, explanations, confidence fields, and `session_packet`
/// `related_memory` bit-for-bit identical — including stemming (`running`),
/// non-idempotent Porter stems (`universal`), and diacritics (`café`).
#[tokio::test]
async fn differential_isolation_lexical_scores_and_order_are_bit_identical_with_heavy_hidden_noise() {
    let h = H::with_fixed_clock("2026-03-01T00:00:00+00:00");
    let reader = h.bound(AGENT, DEFAULT_ORG).await;
    let other_same_org = h.bound(OTHER, DEFAULT_ORG).await;
    let other_org = h.bound("builder-org-b", ORG_B).await;

    // Visible corpus with non-trivial IDF and varying field frequencies.
    let v_orchid = h
        .save(
            &reader,
            json!({
                "title": "Orchid guide",
                "content": "Amber orchid shelf by the café window with running universal checks.",
                "tags": ["orchid"],
                "visibility": "org"
            }),
        )
        .await;
    let v_amber = h
        .save(
            &reader,
            json!({
                "title": "Amber log",
                "content": "Amber amber resin notes in the shed with universal calibration.",
                "tags": ["amber"],
                "visibility": "org"
            }),
        )
        .await;
    let v_cafe = h
        .save(
            &reader,
            json!({
                "title": "Café rota",
                "content": "Running café tests twice daily with orchid telemetry.",
                "visibility": "private"
            }),
        )
        .await;
    // Extra visible notes so df < N/2 and BM25 IDF is strongly positive.
    for i in 0..8 {
        h.save(
            &reader,
            json!({
                "title": format!("Unrelated ledger {i}"),
                "content": format!("Routine stone bridge inspection report number {i}."),
                "visibility": "org"
            }),
        )
        .await;
    }

    // Create a task so `session_packet` exercises `related_memory` too.
    let task = h
        .call(
            &reader,
            "task_add",
            json!({
                "title": "Review amber orchid café calibration",
                "notes": "Verify running universal checks for amber orchid."
            }),
        )
        .await
        .unwrap();
    let task_id = task["id"].as_i64().unwrap();

    // Record SQLite's whole-index `bm25()` before noise to prove the noise
    // fixture would move whole-index BM25 significantly (a weak fixture check).
    let raw_sqlite_bm25 = |h: &H, note_id: &str| -> f64 {
        let note_id = note_id.to_string();
        h.hub
            .db()
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT bm25(memory_fts, 3.0, 1.0, 2.0) \
                     FROM memory_fts JOIN memory m ON m.seq = memory_fts.rowid \
                     WHERE memory_fts MATCH '\"amber\" OR \"orchid\"' AND m.id = ?1",
                    [note_id],
                    |r| r.get::<_, f64>(0),
                )?)
            })
            .unwrap()
    };
    let global_bm25_before = raw_sqlite_bm25(&h, &v_orchid);

    let queries = ["amber orchid", "café running universal", "orchid"];
    let mut baseline_searches = Vec::new();
    for q in queries {
        reset_access_counters(&h);
        let res = h.call(&reader, "memory_search", json!({ "query": q, "limit": 20 })).await.unwrap();
        assert!(!res["results"].as_array().unwrap().is_empty(), "query {q} matched nothing: {res}");
        assert_eq!(res["retrieval"]["lexical_truncated"], json!(false), "{res}");
        baseline_searches.push((q, res));
    }
    let baseline_packet = h.call(&reader, "session_packet", json!({ "task_id": task_id })).await.unwrap();
    let baseline_related = baseline_packet["memory"].clone();
    assert!(!baseline_related.as_array().unwrap().is_empty(), "{baseline_packet}");

    // Confirm stemming & diacritics tokenization matched the café/running note.
    let cafe_ids = ids(&baseline_searches[1].1, "results");
    assert!(cafe_ids.contains(&v_cafe), "café/running note missed: {:?}", baseline_searches[1].1);
    assert!(cafe_ids.contains(&v_orchid));
    assert!(cafe_ids.contains(&v_amber));

    // Insert 260 hidden notes (> FTS_LIMIT = 200): 130 in ORG_B and 130 private
    // to another agent in DEFAULT_ORG, heavily repeating "orchid", "amber",
    // "café", "running", and "universal" with long bodies so whole-index N, df,
    // and avgdl all shift dramatically.
    let heavy_orchid = "orchid ".repeat(25) + &"long filler prose words ".repeat(15);
    let heavy_amber = "amber café running universal ".repeat(15);
    let mut batch = String::new();
    let now = "2026-01-02T00:00:00+00:00";
    let other_id = other_same_org.principal_id.as_deref().unwrap();
    let other_org_id = other_org.principal_id.as_deref().unwrap();
    for i in 0..130 {
        batch.push_str(&format!(
            "INSERT INTO memory (org_id, id, title, content, tags, visibility, owner_type, owner_id, \
             created_at, updated_at) VALUES \
             ('{ORG_B}', 'hidorg{i:06}', 'Orchid orchid', '{heavy_orchid}', '[\"orchid\"]', \
              'org', 'agent', '{other_org_id}', '{now}', '{now}');\n"
        ));
        batch.push_str(&format!(
            "INSERT INTO memory (org_id, id, title, content, tags, visibility, owner_type, owner_id, \
             created_at, updated_at) VALUES \
             ('default', 'hidprv{i:06}', 'Amber café', '{heavy_amber}', '[\"amber\"]', \
              'private', 'agent', '{other_id}', '{now}', '{now}');\n"
        ));
    }
    h.sql(&batch).unwrap();

    // Prove the noise fixture moves SQLite's whole-index bm25() substantially.
    let global_bm25_after = raw_sqlite_bm25(&h, &v_orchid);
    assert!(
        (global_bm25_after - global_bm25_before).abs() > 0.5,
        "noise fixture must materially shift whole-index bm25: before={global_bm25_before} after={global_bm25_after}"
    );

    // Every scoped query must be byte-identical to baseline.
    for (q, before) in &baseline_searches {
        reset_access_counters(&h);
        let after = h.call(&reader, "memory_search", json!({ "query": q, "limit": 20 })).await.unwrap();
        assert_eq!(after, *before, "hidden notes shifted scoped search result for query {q:?}");
        // Explicitly assert IEEE-754 bit equality on raw lexical scores.
        let before_bits: Vec<Option<u64>> = before["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["score"].as_f64().map(f64::to_bits))
            .collect();
        let after_bits: Vec<Option<u64>> = after["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["score"].as_f64().map(f64::to_bits))
            .collect();
        assert_eq!(after_bits, before_bits, "raw lexical score bits shifted for {q:?}");
    }

    // `session_packet` `memory` (related_memory) must also be bit-identical.
    let after_packet = h.call(&reader, "session_packet", json!({ "task_id": task_id })).await.unwrap();
    assert_eq!(after_packet["memory"], baseline_related, "hidden notes shifted session_packet memory");
}

/// Acceptance item 29 (bounded lexical leg):
/// 1. >`MAX_QUERY_TERMS` (32) distinct terms scores the first 32 in FTS5 order,
///    identically on repeat, and reports `lexical_truncated: true`.
/// 2. >`MAX_LEXICAL_MATCHES` (10,000) eligible matches scores a deterministic
///    10,000 and reports `lexical_truncated: true`, unaffected by hidden notes.
/// 3. Hidden notes matching a term never push an under-cap visible scope into
///    truncation or displace visible matches.
#[tokio::test]
async fn bounded_lexical_leg_caps_query_terms_and_eligible_matches_independently_of_hidden_notes() {
    let h = H::with_fixed_clock("2026-03-01T00:00:00+00:00");
    let reader = h.bound(AGENT, DEFAULT_ORG).await;
    let now = "2026-01-01T00:00:00+00:00";

    // Part 1: MAX_QUERY_TERMS = 32.
    let mut term_note_ids = Vec::new();
    for i in 1..=40 {
        let id = h
            .save(
                &reader,
                json!({
                    "title": format!("Term note {i:02}"),
                    "content": format!("Unique marker qbound{i:02} appears here."),
                    "visibility": "org"
                }),
            )
            .await;
        term_note_ids.push(id);
    }
    let query_40 = (1..=40).map(|i| format!("qbound{i:02}")).collect::<Vec<_>>().join(" ");
    let run1 = h.call(&reader, "memory_search", json!({ "query": query_40, "limit": 50 })).await.unwrap();
    let run2 = h.call(&reader, "memory_search", json!({ "query": query_40, "limit": 50 })).await.unwrap();
    assert_eq!(run1["retrieval"]["lexical_truncated"], json!(true), "{run1}");
    assert_eq!(run1["retrieval"]["lexical"]["matched_count"], json!(32), "{run1}");
    let got1 = ids(&run1, "results");
    let got2 = ids(&run2, "results");
    assert_eq!(got1, got2, "repeat 40-term query must be identical");
    assert_eq!(got1.len(), 32);
    for id in &term_note_ids[..32] {
        assert!(got1.contains(id), "expected first-32 FTS5 term note {id} in results");
    }
    for id in &term_note_ids[32..] {
        assert!(!got1.contains(id), "term past MAX_QUERY_TERMS must not be scored: {id}");
    }
    // Exactly 32 distinct terms is NOT truncated.
    let query_32 = (1..=32).map(|i| format!("qbound{i:02}")).collect::<Vec<_>>().join(" ");
    let run32 = h.call(&reader, "memory_search", json!({ "query": query_32, "limit": 50 })).await.unwrap();
    assert_eq!(run32["retrieval"]["lexical_truncated"], json!(false), "{run32}");

    // Part 2: hidden notes (> 10,000 in ORG_B) must NOT truncate an under-cap
    // visible scope (5 notes in DEFAULT_ORG).
    let mut visible_rare = Vec::new();
    for i in 0..5 {
        visible_rare.push(
            h.save(
                &reader,
                json!({
                    "title": format!("Visible rare {i}"),
                    "content": format!("Visible note carrying capshield marker {i}."),
                    "visibility": "org"
                }),
            )
            .await,
        );
    }
    let mut sql_hidden = String::new();
    for i in 0..10_050 {
        sql_hidden.push_str(&format!(
            "INSERT INTO memory (org_id, id, title, content, tags, visibility, owner_type, owner_id, \
             created_at, updated_at) VALUES \
             ('{ORG_B}', 'hcap{i:06}', 'Hidden cap', 'capshield capshield hidden {i}', '[]', \
              'org', 'org', '{ORG_B}', '{now}', '{now}');\n"
        ));
    }
    h.sql(&sql_hidden).unwrap();

    let under_cap =
        h.call(&reader, "memory_search", json!({ "query": "capshield", "limit": 20 })).await.unwrap();
    assert_eq!(under_cap["retrieval"]["lexical_truncated"], json!(false), "{under_cap}");
    assert_eq!(under_cap["retrieval"]["lexical"]["matched_count"], json!(5), "{under_cap}");
    for id in &visible_rare {
        assert!(ids(&under_cap, "results").contains(id));
    }

    // Part 3: > MAX_LEXICAL_MATCHES (10,050 eligible notes in ORG_B) scores a
    // deterministic 10,000, reports `lexical_truncated: true`, and excludes a
    // high-tf match inserted past the 10,000th eligible seq.
    h.sql(&format!(
        "INSERT INTO memory (org_id, id, title, content, tags, visibility, owner_type, owner_id, \
         created_at, updated_at) VALUES \
         ('{ORG_B}', 'pastcap999', 'capshield capshield capshield', \
          'capshield capshield capshield capshield capshield', '[\"capshield\"]', \
          'org', 'org', '{ORG_B}', '{now}', '{now}')"
    ))
    .unwrap();
    let org_b_reader = h.bound("builder-cap-b", ORG_B).await;
    reset_access_counters(&h);
    let over1 =
        h.call(&org_b_reader, "memory_search", json!({ "query": "capshield", "limit": 20 })).await.unwrap();
    assert_eq!(over1["retrieval"]["lexical_truncated"], json!(true), "{over1}");
    assert!(
        !ids(&over1, "results").contains(&"pastcap999".to_string()),
        "match past MAX_LEXICAL_MATCHES (10,000) must not enter scored set"
    );

    // Adding more hidden notes in DEFAULT_ORG leaves ORG_B's truncated results
    // and scores bit-for-bit identical.
    let mut more_hidden = String::new();
    for i in 0..50 {
        more_hidden.push_str(&format!(
            "INSERT INTO memory (org_id, id, title, content, tags, visibility, owner_type, owner_id, \
             created_at, updated_at) VALUES \
             ('default', 'extrahid{i:04}', 'capshield', 'capshield capshield extra {i}', '[]', \
              'org', 'org', 'default', '{now}', '{now}');\n"
        ));
    }
    h.sql(&more_hidden).unwrap();

    reset_access_counters(&h);
    let over2 =
        h.call(&org_b_reader, "memory_search", json!({ "query": "capshield", "limit": 20 })).await.unwrap();
    assert_eq!(over2, over1, "hidden notes shifted bounded MAX_LEXICAL_MATCHES result");
}
