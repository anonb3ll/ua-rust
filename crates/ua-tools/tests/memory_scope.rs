//! Scoped recall, write side (`memory.scope.v1`, task #2847,
//! `docs/memory.md`): a note's visibility, its owner (a key, never a label)
//! and whether the hub can prove that owner. The read side is a later
//! slice, so nothing here asserts who can read a note.
//!
//! Negative rows first: they fail on a tree without the slice. Every value
//! is fake.

#[path = "common/old_store.rs"]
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
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path());
        cfg.human_identities = vec![HUMAN.into()];
        cfg.embed_model = "scope-lexical-only-model".into();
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

/// An anonymous caller only claims its author: it writes org notes only.
#[tokio::test]
async fn an_anonymous_caller_cannot_write_a_private_note() {
    let h = H::new();
    let e = h
        .call(&anonymous(), "memory_save", json!({ "content": "anon fake", "visibility": "private" }))
        .await
        .unwrap_err();
    assert_eq!(reason(&e), "verified_identity_required", "{e}");
    let id = h.save(&anonymous(), json!({ "content": "anon fake", "author": "claimed-agent" })).await;
    assert_eq!(h.scope_of(&id), ("org".into(), Some("agent".into()), None, 0));
}

/// An organization whose default is private: a caller without an id the
/// hub can match later cannot own a private note, so it must say `org`.
#[tokio::test]
async fn a_private_default_needs_an_owner_with_an_id() {
    let h = H::new();
    let e = h.call(&agent(ORG_P), "memory_save", json!({ "content": "p fake" })).await.unwrap_err();
    assert_eq!(reason(&e), "owner_required", "{e}");
    let id = h.save(&agent(ORG_P), json!({ "content": "p fake", "visibility": "org" })).await;
    assert_eq!(h.scope_of(&id).0, "org");
    // A team default resolves to private (no team table to read).
    h.sql(&format!("UPDATE orgs SET memory_default_visibility = 'team' WHERE id = '{ORG_B}'")).unwrap();
    let e = h.call(&agent(ORG_B), "memory_save", json!({ "content": "t fake" })).await.unwrap_err();
    assert_eq!(reason(&e), "owner_required", "{e}");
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
    let mine = h.save(&human(), json!({ "content": "human fake", "visibility": "private" })).await;
    assert_eq!(h.scope_of(&mine), ("private".into(), Some("human".into()), Some(user), 1));

    h.reg.call(&h.hub, &agent(DEFAULT_ORG), "agent_heartbeat", json!({})).await.unwrap();
    let agent_id = h.text(&format!("SELECT agent_id FROM agents WHERE label = '{AGENT}'"));
    let bound = Caller {
        principal_kind: Some(PrincipalKind::Agent),
        principal_id: Some(agent_id.clone()),
        ..agent(DEFAULT_ORG)
    };
    let theirs = h.save(&bound, json!({ "content": "agent fake", "visibility": "private" })).await;
    assert_eq!(h.scope_of(&theirs), ("private".into(), Some("agent".into()), Some(agent_id), 0));

    // The organization's default (`org` for the default organization).
    let plain = h.save(&agent(DEFAULT_ORG), json!({ "content": "plain fake" })).await;
    assert_eq!(h.scope_of(&plain), ("org".into(), Some("agent".into()), None, 0));
}

/// Only the owner widens; the owner or a verified human narrows; a
/// replacement reaches at least as far as the note it supersedes.
#[tokio::test]
async fn visibility_changes_follow_ownership_and_supersession_never_hides_a_note() {
    let h = H::new();
    let shared = h.save(&agent(DEFAULT_ORG), json!({ "content": "shared fake" })).await;
    // A private replacement of an org note would hide it.
    let e = h
        .call(
            &agent(DEFAULT_ORG),
            "memory_save",
            json!({ "content": "hiding fake", "supersedes": shared, "visibility": "private" }),
        )
        .await
        .unwrap_err();
    assert_eq!(e.code(), UaError::invalid("").code(), "{e}");
    assert!(e.to_string().contains("at least as visible"), "{e}");

    let private = h.save(&human(), json!({ "content": "secret fake", "visibility": "private" })).await;
    // Someone else cannot widen it.
    let e = h
        .call(
            &agent(DEFAULT_ORG),
            "memory_save",
            json!({ "id": private, "content": "x", "append": true, "visibility": "org" }),
        )
        .await
        .unwrap_err();
    assert_eq!(reason(&e), "not_owner", "{e}");
    assert_eq!(h.scope_of(&private).0, "private");
    // Its owner can, and can narrow it back.
    h.save(&human(), json!({ "id": private, "content": "secret fake", "visibility": "org" })).await;
    assert_eq!(h.scope_of(&private).0, "org");
    h.save(&human(), json!({ "id": private, "content": "secret fake", "visibility": "private" })).await;
    assert_eq!(h.scope_of(&private).0, "private");

    // An org-owned note has no owner a private read could match.
    let anon = h.save(&anonymous(), json!({ "content": "unowned fake" })).await;
    let e = h
        .call(
            &human(),
            "memory_save",
            json!({ "id": anon, "content": "unowned fake", "overwrite": true, "visibility": "private" }),
        )
        .await
        .unwrap_err();
    assert_eq!(e.code(), UaError::invalid("").code(), "{e}");
}

/// A private note's ledger event carries ids only: no title, tags, author
/// or revision.
#[tokio::test]
async fn a_private_notes_events_carry_ids_only() {
    let h = H::new();
    let id = h
        .save(
            &human(),
            json!({ "content": "secret fake", "title": "Heron fake-title", "tags": ["heron-tag"], "visibility": "private" }),
        )
        .await;
    let p = h.event("agent.memory.saved", &id);
    assert_eq!(p["visibility"], "private");
    for field in ["title", "tags", "author", "revision"] {
        assert!(p[field].is_null(), "{field} leaked: {p}");
    }
    let shared = h.save(&human(), json!({ "content": "open fake", "title": "Open fake-title" })).await;
    assert_eq!(h.event("agent.memory.saved", &shared)["title"], "Open fake-title");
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
