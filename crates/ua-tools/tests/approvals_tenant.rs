//! The approval queue is tenant data (`docs/organization.md`, Scoping per
//! subsystem): `approvals` (`organization.v1.tools.approvals`,
//! `approvals.v3.org_indexes`). An approval belongs to its requester's
//! organization. No key needed a rebuild: the table's only key is an
//! AUTOINCREMENT id, and the gate's match on `(tool, payload,
//! requested_by)` is a query key that now filters on `org_id`, so there is
//! no rebuild to crash or roll back here.
//!
//! A second organization is created at the storage level, as no tool creates
//! one yet, and its callers are built by hand. Organization-B approvals are
//! parked through the gate with an organization-B caller. Since #3102 an
//! organization-B person session whose membership role is in
//! `orgs.approval_roles` can approve through the tools; the tests that need a
//! pass with a chosen `resolved_at` still seed it by SQL and say so.

#[path = "common/legacy_identity.rs"]
mod legacy_identity;
#[path = "common/reference_ids.rs"]
mod reference_ids;

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, UaError, identity::Transport};
use ua_tools::approvals::{self, GateOutcome, RequestState};
use ua_tools::{Hub, Registry, builtin_registry};

const ORG_B: &str = "org-b";
const UNKNOWN: &str = "missing-org";
const PARTS: [&str; 2] = ["organization.v1.tools.approvals", "approvals.v3.org_indexes"];
/// Both organizations' agents use this label (labels are one hub namespace
/// in production; the tests use one to show the label alone never matches).
const AGENT: &str = "builder-1";
/// A distinctive organization-B requester that must never reach the
/// default organization's ledger payloads.
const B_AGENT: &str = "kestrel-nightshift-7781";
const TOOL: &str = "task_add";

/// The parts a hub had before the approvals conversion: every part up to the
/// first of [`PARTS`]. Later parts (the relay's `relay_messages_org_approval`
/// trigger reads `approvals.org_id`) never ran on such a hub, and a later
/// table rebuild re-checks every trigger, so they are left out too.
fn old_parts() -> Vec<ua_store::Part> {
    ua_tools::schema_parts().into_iter().take_while(|p| !PARTS.contains(&p.name)).collect()
}

fn cfg(home: &std::path::Path) -> Config {
    let mut cfg = Config::for_home(home);
    cfg.human_identities = vec!["operator".into()];
    cfg.approval_tools = vec![TOOL.into()];
    cfg
}

fn add_org(hub: &Hub, id: &str) {
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at)
                 VALUES (?1, ?1, 'Org B', '[\"coordinator\"]', '2026-01-01T00:00:00+00:00')",
                [id],
            )?;
            Ok(())
        })
        .unwrap();
}

fn caller(label: &str, kind: ActorKind, org: &str) -> Caller {
    Caller {
        label: label.into(),
        kind,
        // A profile that sees the approval tools; it grants no authority.
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Mcp,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
    }
}

fn agent(org: &str) -> Caller {
    caller(AGENT, ActorKind::Agent, org)
}

fn human(org: &str) -> Caller {
    caller("operator", ActorKind::Human, org)
}

fn reason(e: &UaError) -> String {
    e.reason_code().map(str::to_string).unwrap_or_else(|| e.code().to_string())
}

/// The organization objects on `approvals`: its triggers or indexes, less
/// the reference-id ones `identity.v1.tools.work` adds (slice I5b, checked
/// by its own test below).
fn names(c: &rusqlite::Connection, kind: &str) -> Vec<String> {
    let all: Vec<String> = c
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = ?1 AND tbl_name = 'approvals' AND sql IS NOT NULL ORDER BY name",
        )
        .unwrap()
        .query_map([kind], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    all.into_iter().filter(|n| !n.contains("requested_by_id") && !n.contains("resolved_by_id")).collect()
}

struct H {
    hub: Hub,
    reg: Registry,
    _dir: tempfile::TempDir,
}

impl H {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let hub = Hub::in_memory(cfg(dir.path())).unwrap();
        add_org(&hub, ORG_B);
        Self { hub, reg: builtin_registry(), _dir: dir }
    }

    async fn call(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, who, tool, args).await
    }

    /// Run the gate for `who`'s `task_add {title}` in a write of its own.
    fn gate(&self, who: &Caller, title: &str) -> Result<GateOutcome, UaError> {
        let who = who.clone();
        let args = json!({ "title": title });
        self.hub.db().write(move |tx| approvals::gate(tx, self.hub.cfg(), &who, TOOL, &args))
    }

    fn pending(&self, who: &Caller, title: &str) -> i64 {
        match self.gate(who, title).unwrap() {
            GateOutcome::Pending { approval_id } => approval_id,
            other => panic!("expected a pending request, got {other:?}"),
        }
    }

    /// Seed an approved, unconsumed pass of `org` resolved at `resolved_at`
    /// (pinned timestamp; since #3102 an org approver can also approve
    /// through the tools, see approvals_tenant's organization_b test).
    fn seed_pass(&self, org: &str, requester: &str, title: &str, resolved_at: &str) -> i64 {
        let payload = approvals::canonical_payload(&json!({ "title": title }));
        let (org, requester, resolved_at) = (org.to_string(), requester.to_string(), resolved_at.to_string());
        self.hub
            .db()
            .write(move |tx| {
                tx.execute(
                    "INSERT INTO approvals (org_id, tool, payload, requested_by, status, resolved_by, created_at, \
                     updated_at, resolved_at) VALUES (?1, ?2, ?3, ?4, 'approved', 'operator', ?5, ?5, ?5)",
                    rusqlite::params![org, TOOL, payload, requester, resolved_at],
                )?;
                Ok(tx.last_insert_rowid())
            })
            .unwrap()
    }

    fn count(&self, sql: &str) -> i64 {
        let sql = sql.to_string();
        self.hub.db().read(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?)).unwrap()
    }

    fn status(&self, id: i64) -> String {
        self.hub
            .db()
            .read(move |c| Ok(c.query_row("SELECT status FROM approvals WHERE id = ?1", [id], |r| r.get(0))?))
            .unwrap()
    }

    fn org_of(&self, id: i64) -> String {
        self.hub
            .db()
            .read(move |c| Ok(c.query_row("SELECT org_id FROM approvals WHERE id = ?1", [id], |r| r.get(0))?))
            .unwrap()
    }

    /// Every approvals row, as text: a refused call leaves it identical.
    fn snapshot(&self) -> String {
        self.hub
            .db()
            .read(|c| {
                let mut stmt = c.prepare("SELECT * FROM approvals ORDER BY id")?;
                let n = stmt.column_count();
                let rows = stmt.query_map([], |r| {
                    let mut row = Vec::new();
                    for i in 0..n {
                        row.push(format!("{:?}", r.get_ref(i)?));
                    }
                    Ok(row.join("|"))
                })?;
                Ok(rows.collect::<Result<Vec<_>, _>>()?.join("\n"))
            })
            .unwrap()
    }

    fn events(&self) -> i64 {
        self.count("SELECT COUNT(*) FROM event_log")
    }

    /// Every ledger payload on `channel`, oldest first.
    fn payloads(&self, channel: &str) -> Vec<Value> {
        let channel = channel.to_string();
        self.hub
            .db()
            .read(move |c| {
                let rows: Vec<String> = c
                    .prepare("SELECT payload FROM event_log WHERE channel = ?1 ORDER BY seq")?
                    .query_map([&channel], |r| r.get(0))?
                    .collect::<Result<_, _>>()?;
                Ok(rows.iter().map(|p| serde_json::from_str(p).unwrap()).collect())
            })
            .unwrap()
    }

    /// The ids in each bucket of `approval_pending` as `who` reads it.
    async fn queue(&self, who: &Caller) -> (Vec<i64>, Vec<i64>, Vec<i64>) {
        let v = self.call(who, "approval_pending", json!({ "newest_expired": true })).await.unwrap();
        let ids = |k: &str| -> Vec<i64> {
            v[k].as_array().unwrap().iter().map(|r| r["id"].as_i64().unwrap()).collect()
        };
        (ids("pending"), ids("approved_unconsumed"), ids("expired_passes"))
    }
}

const LONG_AGO: &str = "2020-01-01T00:00:00+00:00";

fn now() -> String {
    ua_core::time::now()
}

// --- schema ------------------------------------------------------------------------------------

#[test]
fn an_untyped_approval_from_a_membership_name_interval_needs_a_new_request() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = cfg(dir.path());
    let old_parts: Vec<_> = ua_tools::schema_parts()
        .into_iter()
        .take_while(|p| p.name != approvals::LEGACY_REQUESTER_SCHEMA.name)
        .collect();
    {
        let db = ua_store::Db::open(&cfg.db_path(), &old_parts).unwrap();
        db.write(|tx| {
            let id = ua_store::people::insert_user(tx)?;
            let now = now();
            tx.execute(
                "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at)
                 VALUES ('default', ?1, ?2, 'member', 'operator', ?3)",
                rusqlite::params![id, AGENT, now],
            )?;
            let args = approvals::canonical_payload(&json!({ "title": "old person pass" }));
            tx.execute(
                "INSERT INTO approvals (org_id, tool, payload, requested_by, status, created_at, updated_at, resolved_at)
                 VALUES ('default', ?1, ?2, ?3, 'approved', ?4, ?4, ?4)",
                rusqlite::params![TOOL, args, AGENT, now],
            )?;
            tx.execute("UPDATE org_memberships SET name = 'member-2' WHERE user_id = ?1", [id])?;
            Ok(())
        }).unwrap();
    }
    let hub = Hub::open(cfg).unwrap();
    let h = H { hub, reg: builtin_registry(), _dir: dir };
    let request = h.pending(&agent(DEFAULT_ORG), "old person pass");
    assert_ne!(request, 1);
    assert_eq!(h.status(1), "approved");
}

#[tokio::test]
async fn a_legacy_database_upgrades_into_the_default_organization() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = cfg(dir.path());
    let fresh = now();
    {
        let db = ua_store::Db::open(&cfg.db_path(), &old_parts()).unwrap();
        let payload = approvals::canonical_payload(&json!({ "title": "legacy pass" }));
        let pending = approvals::canonical_payload(&json!({ "title": "legacy pending" }));
        db.write(move |tx| {
            tx.execute(
                "INSERT INTO approvals (tool, payload, requested_by, status, resolved_by, created_at, updated_at, \
                 resolved_at) VALUES ('task_add', ?1, 'builder-1', 'approved', 'operator', ?2, ?2, ?2)",
                rusqlite::params![payload, fresh],
            )?;
            tx.execute(
                "INSERT INTO approvals (tool, payload, requested_by, status, created_at, updated_at) \
                 VALUES ('task_add', ?1, 'builder-1', 'pending', ?2, ?2)",
                rusqlite::params![pending, fresh],
            )?;
            Ok(())
        })
        .unwrap();
    }

    // Open twice: the upgrade is idempotent across restarts.
    for _ in 0..2 {
        let hub = Hub::open(cfg.clone()).unwrap();
        hub.db()
            .read(|c| {
                let orgs: Vec<String> = c
                    .prepare("SELECT DISTINCT org_id FROM approvals")?
                    .query_map([], |r| r.get(0))?
                    .collect::<Result<_, _>>()?;
                assert_eq!(orgs, [DEFAULT_ORG]);
                let notnull: i64 = c.query_row(
                    "SELECT \"notnull\" FROM pragma_table_info('approvals') WHERE name = 'org_id'",
                    [],
                    |r| r.get(0),
                )?;
                assert_eq!(notnull, 1);
                assert_eq!(
                    names(c, "trigger"),
                    [
                        "approvals_org_exists",
                        "approvals_org_immutable",
                        "approvals_org_no_move",
                        "approvals_org_no_move_update"
                    ]
                );
                assert_eq!(
                    names(c, "index"),
                    [
                        "idx_approvals_lookup",
                        "idx_approvals_org_lookup",
                        "idx_approvals_org_resolver",
                        "idx_approvals_org_resolver_window",
                        "idx_approvals_org_status",
                    ]
                );
                let parts: i64 = c.query_row(
                    "SELECT COUNT(*) FROM schema_parts WHERE name IN (?1, ?2)",
                    [PARTS[0], PARTS[1]],
                    |r| r.get(0),
                )?;
                assert_eq!(parts, 2);
                Ok(())
            })
            .unwrap();
    }

    // The legacy rows keep working for the default organization, and only
    // for it.
    let hub = Hub::open(cfg).unwrap();
    add_org(&hub, ORG_B);
    let h = H { hub, reg: builtin_registry(), _dir: dir };
    let (pending, live, _) = h.queue(&human(DEFAULT_ORG)).await;
    assert_eq!((pending, live), (vec![2], vec![1]));
    assert_eq!(h.queue(&human(ORG_B)).await, (vec![], vec![], vec![]));
    // Organization B's identical call does not spend the legacy pass.
    assert!(matches!(h.gate(&agent(ORG_B), "legacy pass").unwrap(), GateOutcome::Pending { .. }));
    assert_eq!(h.status(1), "approved");
    assert_eq!(h.gate(&agent(DEFAULT_ORG), "legacy pass").unwrap(), GateOutcome::Pass { approval_id: 1 });
    // The legacy pending request is reused by the default organization only.
    assert_eq!(
        h.gate(&agent(DEFAULT_ORG), "legacy pending").unwrap(),
        GateOutcome::Pending { approval_id: 2 }
    );
    let b = h.pending(&agent(ORG_B), "legacy pending");
    assert_ne!(b, 2);
    assert_eq!(h.org_of(b), ORG_B);
    // `org_id` cannot be moved.
    let e = h
        .hub
        .db()
        .write(|tx| Ok(tx.execute("UPDATE approvals SET org_id = 'org-b' WHERE id = 2", [])?))
        .unwrap_err();
    assert!(e.to_string().contains("org_id cannot change"), "{e}");
}

// --- isolation ---------------------------------------------------------------------------------

#[tokio::test]
async fn pending_queues_are_isolated_in_both_directions() {
    let h = H::new();
    let a = h.pending(&agent(DEFAULT_ORG), "alpha");
    let b = h.pending(&agent(ORG_B), "beta");
    let a_pass = h.seed_pass(DEFAULT_ORG, AGENT, "alpha pass", &now());
    let b_pass = h.seed_pass(ORG_B, AGENT, "beta pass", &now());
    let a_old = h.seed_pass(DEFAULT_ORG, AGENT, "alpha old", LONG_AGO);
    let b_old = h.seed_pass(ORG_B, AGENT, "beta old", LONG_AGO);

    assert_eq!(h.queue(&human(DEFAULT_ORG)).await, (vec![a], vec![a_pass], vec![a_old]));
    assert_eq!(h.queue(&agent(DEFAULT_ORG)).await, (vec![a], vec![a_pass], vec![a_old]));
    assert_eq!(h.queue(&human(ORG_B)).await, (vec![b], vec![b_pass], vec![b_old]));
    assert_eq!(h.queue(&agent(ORG_B)).await, (vec![b], vec![b_pass], vec![b_old]));
    let total =
        h.call(&human(DEFAULT_ORG), "approval_pending", json!({ "newest_expired": true })).await.unwrap();
    assert_eq!(total["expired_passes_total"], 1, "{total}");

    // The tool filter keeps the organization filter.
    let v = h.call(&human(DEFAULT_ORG), "approval_pending", json!({ "tool": TOOL })).await.unwrap();
    assert_eq!(v["pending"].as_array().unwrap().len(), 1, "{v}");

    // Peek sees only its own organization's request.
    let args = json!({ "title": "beta" });
    let cfg = h.hub.cfg().clone();
    let (d, o) = h
        .hub
        .db()
        .read(move |c| {
            Ok((
                approvals::peek(c, &cfg, DEFAULT_ORG, (AGENT, Some("agent"), None), TOOL, &args)?,
                approvals::peek(c, &cfg, ORG_B, (AGENT, Some("agent"), None), TOOL, &args)?,
            ))
        })
        .unwrap();
    assert_eq!((d, o), (None, Some(RequestState::Pending { approval_id: b })));

    // The platform object reader answers another organization's approval as
    // a missing one.
    let get = |who: Caller, id: i64| {
        let h = &h;
        async move {
            h.call(&who, "platform_object_get", json!({ "kind": "approval", "id": id.to_string() })).await
        }
    };
    assert_eq!(get(human(DEFAULT_ORG), a).await.unwrap()["approval"]["id"], a);
    let cross = get(human(DEFAULT_ORG), b).await.unwrap_err();
    let missing = get(human(DEFAULT_ORG), 99_999).await.unwrap_err();
    assert_eq!(reason(&cross), reason(&missing));
    assert_eq!(cross.to_string().replace(&b.to_string(), "N"), missing.to_string().replace("99999", "N"));
}

#[tokio::test]
async fn resolving_another_organizations_approval_answers_as_a_missing_one() {
    let h = H::new();
    let a = h.pending(&agent(DEFAULT_ORG), "alpha");
    let b = h.pending(&agent(ORG_B), "beta");
    let b_pass = h.seed_pass(ORG_B, AGENT, "beta pass", &now());
    let a_pass = h.seed_pass(DEFAULT_ORG, AGENT, "alpha pass", &now());
    let before = h.snapshot();
    let events = h.events();

    let cases = [
        // A default-organization human, on organization B's rows.
        (human(DEFAULT_ORG), b, "approve"),
        (human(DEFAULT_ORG), b, "deny"),
        (human(DEFAULT_ORG), b_pass, "revoke"),
        // Organization B's requester and human, on the default organization's.
        (agent(ORG_B), a, "deny"),
        (agent(ORG_B), a_pass, "revoke"),
        (human(ORG_B), a, "approve"),
        (human(ORG_B), a, "deny"),
    ];
    for (who, id, decision) in cases {
        let e =
            h.call(&who, "approval_resolve", json!({ "id": id, "decision": decision })).await.unwrap_err();
        let expected = UaError::not_found(format!("approval {id}"));
        assert_eq!(e.to_string(), expected.to_string(), "{} {decision} {id}", who.org_id);
        assert_eq!(e.code(), expected.code());
        // Exactly what an id no organization holds answers.
        let missing = h
            .call(&who, "approval_resolve", json!({ "id": 99_999, "decision": decision }))
            .await
            .unwrap_err();
        assert_eq!(missing.to_string(), UaError::not_found("approval 99999").to_string());
    }
    assert_eq!(h.snapshot(), before, "nothing changed");
    assert_eq!(h.events(), events, "nothing was ledgered");
}

#[tokio::test]
async fn a_pass_never_crosses_organizations() {
    let h = H::new();
    // Granted in the default organization: organization B's identical call
    // (same tool, payload and requester label) parks a request of its own.
    let a = h.pending(&agent(DEFAULT_ORG), "same call");
    h.call(&human(DEFAULT_ORG), "approval_resolve", json!({ "id": a, "decision": "approve" })).await.unwrap();
    let b = h.pending(&agent(ORG_B), "same call");
    assert_ne!(a, b);
    assert_eq!(h.status(a), "approved", "organization B did not spend it");
    assert_eq!(h.org_of(b), ORG_B);
    // Through the registry too: B's call is held, not run.
    let e = h.call(&agent(ORG_B), TOOL, json!({ "title": "same call" })).await.unwrap_err();
    assert!(matches!(e, UaError::ApprovalRequired { approval_id, .. } if approval_id == b), "{e:?}");
    assert_eq!(h.status(a), "approved");
    assert_eq!(h.gate(&agent(DEFAULT_ORG), "same call").unwrap(), GateOutcome::Pass { approval_id: a });

    // And the reverse: organization B's pass never satisfies the default
    // organization's identical call, but does satisfy B's.
    let b_pass = h.seed_pass(ORG_B, AGENT, "other call", &now());
    let d = h.pending(&agent(DEFAULT_ORG), "other call");
    assert_ne!(d, b_pass);
    assert_eq!(h.status(b_pass), "approved");
    assert_eq!(h.gate(&agent(ORG_B), "other call").unwrap(), GateOutcome::Pass { approval_id: b_pass });
    assert_eq!(h.status(b_pass), "consumed");

    // A denial binds its own organization only.
    let denied = h.pending(&agent(DEFAULT_ORG), "denied call");
    h.call(&human(DEFAULT_ORG), "approval_resolve", json!({ "id": denied, "decision": "deny" }))
        .await
        .unwrap();
    assert!(matches!(h.gate(&agent(ORG_B), "denied call").unwrap(), GateOutcome::Pending { .. }));
    assert!(matches!(h.gate(&agent(DEFAULT_ORG), "denied call").unwrap(), GateOutcome::Denied { .. }));
}

#[tokio::test]
async fn expiry_stays_in_its_organization() {
    let h = H::new();
    let a_old = h.seed_pass(DEFAULT_ORG, AGENT, "old call", LONG_AGO);
    let b_old = h.seed_pass(ORG_B, AGENT, "old call", LONG_AGO);
    // The default organization's call expires its own lapsed pass only.
    let a_new = h.pending(&agent(DEFAULT_ORG), "old call");
    assert_eq!((h.status(a_old), h.status(b_old)), ("expired".into(), "approved".into()));
    assert_eq!(h.org_of(a_new), DEFAULT_ORG);
    let b_new = h.pending(&agent(ORG_B), "old call");
    assert_eq!(h.status(b_old), "expired");
    assert_eq!(h.org_of(b_new), ORG_B);
    let refused = h.payloads(approvals::REFUSED);
    let ids: Vec<i64> = refused.iter().map(|p| p["approval_id"].as_i64().unwrap()).collect();
    assert_eq!(ids, [a_old, b_old], "{refused:?}");
}

#[tokio::test]
async fn organization_b_writes_land_in_organization_b() {
    let h = H::new();
    let a = h.pending(&agent(DEFAULT_ORG), "alpha");
    let b_agent = caller(B_AGENT, ActorKind::Agent, ORG_B);
    let b = h.pending(&b_agent, "beta");
    assert_eq!((h.org_of(a), h.org_of(b)), (DEFAULT_ORG.to_string(), ORG_B.to_string()));
    // A retry reuses B's row.
    assert_eq!(h.gate(&b_agent, "beta").unwrap(), GateOutcome::Pending { approval_id: b });
    // `request` (the HTTP request route's write) parks in the caller's organization.
    let (hb, who) = (h.hub.clone(), b_agent.clone());
    let state = h
        .hub
        .db()
        .write(move |tx| approvals::request(tx, hb.cfg(), &who, TOOL, &json!({ "title": "gamma" })))
        .unwrap();
    assert_eq!(h.org_of(state.approval_id()), ORG_B);

    // `default`'s human cannot read org-b's approval; an organization-B
    // caller without a person session (an unbound human label) is refused
    // `not_human` (#3102: a non-default organization is decided by its own
    // people through their membership roles); the row stays pending.
    let before = h.snapshot();
    for decision in ["approve", "deny"] {
        let e = h
            .call(&human(ORG_B), "approval_resolve", json!({ "id": b, "decision": decision }))
            .await
            .unwrap_err();
        assert_eq!(reason(&e), "not_human", "{decision}: {e}");
    }
    let e = h
        .call(&human(DEFAULT_ORG), "approval_resolve", json!({ "id": b, "decision": "approve" }))
        .await
        .unwrap_err();
    assert_eq!(reason(&e), "not_found", "another organization's approval answers as missing");
    assert_eq!(h.snapshot(), before);
    // Every existing rule still holds before that: an agent cannot approve.
    let e = h
        .call(&agent(ORG_B), "approval_resolve", json!({ "id": b, "decision": "approve" }))
        .await
        .unwrap_err();
    assert_eq!(reason(&e), "not_human");
    // The requester may still withdraw its own request in its organization.
    let v = h.call(&b_agent, "approval_resolve", json!({ "id": b, "decision": "deny" })).await.unwrap();
    assert_eq!(v["approval"]["status"], "denied", "{v}");
    assert_eq!(h.org_of(b), ORG_B);
    assert_eq!(h.status(a), "pending", "the default organization's row is untouched");
}

#[tokio::test]
async fn the_default_organizations_rules_are_unchanged() {
    let h = H::new();
    ua_tools::people::bootstrap(&h.hub).unwrap();
    let a = h.pending(&agent(DEFAULT_ORG), "alpha");
    // Self-approval is still refused.
    let me = caller("operator", ActorKind::Human, DEFAULT_ORG);
    let mine = h.pending(&me, "mine");
    let e = h.call(&me, "approval_resolve", json!({ "id": mine, "decision": "approve" })).await.unwrap_err();
    assert_eq!(reason(&e), "self_approval");
    // A default human approves, then the requester's identical call passes.
    let v = h
        .call(&human(DEFAULT_ORG), "approval_resolve", json!({ "id": a, "decision": "approve" }))
        .await
        .unwrap();
    assert_eq!(v["approval"]["status"], "approved");
    assert!(v["approval"].get("org_id").is_none(), "the client shape is unchanged: {v}");
    h.call(&agent(DEFAULT_ORG), TOOL, json!({ "title": "alpha" })).await.unwrap();
    assert_eq!(h.status(a), "consumed");
    let r = h.payloads("agent.approval.resolved");
    assert_eq!(r[0]["resolved_by"], "operator");
    assert_eq!(h.payloads("agent.approval.requested")[0]["requested_by"], AGENT);
}

#[tokio::test]
async fn an_unknown_organization_is_refused_before_any_write() {
    let h = H::new();
    let a = h.pending(&agent(DEFAULT_ORG), "alpha");
    h.seed_pass(DEFAULT_ORG, AGENT, "alpha pass", &now());
    h.seed_pass(DEFAULT_ORG, AGENT, "alpha old", LONG_AGO);
    let before = h.snapshot();
    let events = h.events();
    let who = agent(UNKNOWN);
    let guard = format!("unknown organization {UNKNOWN:?}; no approval was changed");

    // A gate that would consume, expire or park.
    for title in ["alpha pass", "alpha old", "new call"] {
        let e = h.gate(&who, title).unwrap_err();
        assert_eq!(reason(&e), "unknown_organization", "{title}: {e}");
        assert!(e.to_string().contains(&guard), "{title}: {e}");
    }
    let (hb, w) = (h.hub.clone(), who.clone());
    let e = h
        .hub
        .db()
        .write(move |tx| approvals::request(tx, hb.cfg(), &w, TOOL, &json!({ "title": "x" })))
        .unwrap_err();
    assert_eq!(reason(&e), "unknown_organization");
    let e = h.call(&who, TOOL, json!({ "title": "new call" })).await.unwrap_err();
    assert_eq!(reason(&e), "unknown_organization", "{e:?}");
    assert_eq!(h.snapshot(), before);
    assert_eq!(h.events(), events);

    // Through the registry an unknown organization's reads and decisions
    // are refused before any tool runs.
    let op = caller("operator", ActorKind::Human, UNKNOWN);
    for (tool, args) in [
        ("approval_pending", json!({ "newest_expired": true })),
        ("approval_resolve", json!({ "id": a, "decision": "approve" })),
    ] {
        let e = h.call(&op, tool, args).await.unwrap_err();
        assert_eq!(reason(&e), "unknown_organization", "{tool}: {e:?}");
    }
    assert_eq!(h.snapshot(), before);
    assert_eq!(h.events(), events);
}

// --- the ledger --------------------------------------------------------------------------------

#[tokio::test]
async fn organization_b_labels_never_reach_the_default_ledger() {
    let h = H::new();
    let b_agent = caller(B_AGENT, ActorKind::Agent, ORG_B);
    // Requested, withdrawn by the requester (resolved), then refused as denied.
    let b = h.pending(&b_agent, "kestrel secret plan");
    h.call(&b_agent, "approval_resolve", json!({ "id": b, "decision": "deny", "reason": "kestrel reason" }))
        .await
        .unwrap();
    assert!(matches!(h.gate(&b_agent, "kestrel secret plan").unwrap(), GateOutcome::Denied { .. }));
    // Consumed, and refused as expired.
    h.seed_pass(ORG_B, B_AGENT, "kestrel pass", &now());
    assert!(matches!(h.gate(&b_agent, "kestrel pass").unwrap(), GateOutcome::Pass { .. }));
    h.seed_pass(ORG_B, B_AGENT, "kestrel lapsed", LONG_AGO);
    assert!(matches!(h.gate(&b_agent, "kestrel lapsed").unwrap(), GateOutcome::Pending { .. }));

    // None of organization B's approval events land on the default ledger.
    let default_approvals = h.count(&format!(
        "SELECT COUNT(*) FROM event_log WHERE channel LIKE 'agent.approval.%' AND org_id = '{DEFAULT_ORG}'"
    ));
    assert_eq!(default_approvals, 0, "organization B approval events must not land in DEFAULT_ORG");
    for needle in ["kestrel", "nightshift"] {
        let leaked = h.count(&format!(
            "SELECT COUNT(*) FROM event_log WHERE org_id = '{DEFAULT_ORG}' \
             AND (payload LIKE '%{needle}%' OR originator LIKE '%{needle}%')"
        ));
        assert_eq!(leaked, 0, "{needle:?} reached the default organization's ledger");
    }
    // Every one of organization B's approval events (requested twice,
    // resolved, refused twice, consumed) sits in organization B's own ledger
    // with its clear label and real originator.
    let requested = h.payloads("agent.approval.requested");
    assert_eq!(requested.len(), 2, "{requested:?}");
    assert!(
        requested.iter().all(|p| p["requested_by"] == B_AGENT && p["approval_id"].is_i64()),
        "{requested:?}"
    );
    let resolved = h.payloads("agent.approval.resolved");
    assert_eq!((resolved.len(), resolved[0]["resolved_by"].as_str()), (1, Some(B_AGENT)), "{resolved:?}");
    assert_eq!(resolved[0]["decision"], "deny");
    let refused = h.payloads(approvals::REFUSED);
    let reasons: Vec<&str> = refused.iter().map(|p| p["reason"].as_str().unwrap()).collect();
    assert_eq!(reasons, ["denied", "expired"], "{refused:?}");
    assert!(refused.iter().all(|p| p["requested_by"] == B_AGENT), "{refused:?}");
    assert_eq!(h.payloads("agent.approval.consumed").len(), 1);
    let b_events = format!(
        "SELECT COUNT(*) FROM event_log WHERE channel LIKE 'agent.approval.%' AND org_id = '{ORG_B}'"
    );
    assert_eq!(h.count(&b_events), 6, "organization B's approval events");
    let wrong_originators = h.count(&format!("{b_events} AND originator IS NOT '{B_AGENT}'"));
    assert_eq!(wrong_originators, 0, "organization B approval events must keep their real originator");
    // Organization B keeps its own text.
    let v = h.call(&b_agent, "approval_pending", json!({})).await.unwrap();
    assert_eq!(v["pending"][0]["requested_by"], B_AGENT, "{v}");
}

// --- other readers -----------------------------------------------------------------------------

#[tokio::test]
async fn the_anomaly_check_counts_only_the_readers_organization() {
    let h = H::new();
    let b = h.pending(&agent(ORG_B), "beta");
    h.hub
        .db()
        .write(move |tx| {
            tx.execute("UPDATE approvals SET created_at = ?2 WHERE id = ?1", rusqlite::params![b, LONG_AGO])?;
            Ok(())
        })
        .unwrap();
    let rules = |v: &Value| -> Vec<String> {
        v["anomalies"]
            .as_array()
            .map(|a| a.iter().filter_map(|x| x["rule"].as_str().map(str::to_string)).collect())
            .unwrap_or_default()
    };
    let d = h.call(&human(DEFAULT_ORG), "check_anomalies", json!({})).await.unwrap();
    assert!(!rules(&d).contains(&"approval_queue_age".to_string()), "{d}");
    let o = h.call(&human(ORG_B), "check_anomalies", json!({})).await.unwrap();
    assert!(rules(&o).contains(&"approval_queue_age".to_string()), "{o}");
}

/// Seed a task and one approved approval about it in each organization:
/// the default one resolved by `operator`, organization B's by `B_AGENT`.
/// Returns the task id and the two approval ids (default, B).
fn seed_task_approvals(h: &H) -> (i64, i64, i64) {
    let fresh = now();
    h.hub
        .db()
        .write(move |tx| {
            tx.execute(
                "INSERT INTO tasks (title, created_at, updated_at) VALUES ('shared task', ?1, ?1)",
                [&fresh],
            )?;
            let task = tx.last_insert_rowid();
            let payload = approvals::canonical_payload(&json!({ "task_id": task }));
            let mut ids = Vec::new();
            for (org, resolver) in [(DEFAULT_ORG, "operator"), (ORG_B, B_AGENT)] {
                tx.execute(
                    "INSERT INTO approvals (org_id, tool, payload, requested_by, status, resolved_by, created_at, \
                     updated_at, resolved_at) VALUES (?1, 'merge', ?2, ?3, 'approved', ?4, ?5, ?5, ?5)",
                    rusqlite::params![org, payload, AGENT, resolver, fresh],
                )?;
                ids.push(tx.last_insert_rowid());
            }
            Ok((task, ids[0], ids[1]))
        })
        .unwrap()
}

/// The session packet's approvals for a task are the reader's
/// organization's only, though both organizations' payloads name the task.
#[tokio::test]
async fn the_session_packet_shows_only_the_readers_approvals() {
    let h = H::new();
    let (task, a, _) = seed_task_approvals(&h);
    let ids = |p: &Value| -> Vec<i64> {
        p["approvals"]
            .as_array()
            .unwrap_or_else(|| panic!("{p}"))
            .iter()
            .map(|x| x["id"].as_i64().unwrap())
            .collect()
    };
    let p = h.call(&agent(DEFAULT_ORG), "session_packet", json!({ "task_id": task })).await.unwrap();
    assert_eq!(ids(&p), [a], "{p}");
    assert!(!p.to_string().contains(B_AGENT), "{p}");
}

/// The evidence report's approvals, and the human it attributes a task to
/// (an approval's resolver), come from the reader's organization only.
#[tokio::test]
async fn the_evidence_report_shows_only_the_readers_approvals() {
    let h = H::new();
    let (task, a, _) = seed_task_approvals(&h);
    let r = h.call(&agent(DEFAULT_ORG), "evidence_report", json!({ "task_id": task })).await.unwrap();
    let record = &r["records"][0];
    let ids: Vec<i64> = record["action"]["approvals"]
        .as_array()
        .unwrap_or_else(|| panic!("{r}"))
        .iter()
        .map(|x| x["id"].as_i64().unwrap())
        .collect();
    assert_eq!(ids, [a], "{r}");
    assert_eq!(record["human"], "operator", "{r}");
    assert!(!r.to_string().contains(B_AGENT), "{r}");
}

/// The stale-pass check (a live pass for the same subject bound to other
/// values, as a merge's) reads only the caller's organization.
#[test]
fn a_stale_pass_is_found_only_in_its_organization() {
    let h = H::new();
    let bound = approvals::canonical_payload(&json!({ "task_id": 7, "head": "aaa" }));
    let fresh = now();
    h.hub
        .db()
        .write(move |tx| {
            tx.execute(
                "INSERT INTO approvals (org_id, tool, payload, requested_by, status, resolved_by, created_at, \
                 updated_at, resolved_at) VALUES ('org-b', 'merge', ?1, ?2, 'approved', 'operator', ?3, ?3, ?3)",
                rusqlite::params![bound, AGENT, fresh],
            )?;
            Ok(())
        })
        .unwrap();
    let presented = json!({ "task_id": 7, "head": "bbb" });
    let cfg = h.hub.cfg().clone();
    let (d, o) = h
        .hub
        .db()
        .read(move |c| {
            Ok((
                approvals::stale_pass(
                    c,
                    &cfg,
                    DEFAULT_ORG,
                    (AGENT, Some("agent"), None),
                    "merge",
                    &presented,
                    &["task_id"],
                )?,
                approvals::stale_pass(
                    c,
                    &cfg,
                    ORG_B,
                    (AGENT, Some("agent"), None),
                    "merge",
                    &presented,
                    &["task_id"],
                )?,
            ))
        })
        .unwrap();
    assert_eq!(d, None);
    assert_eq!(o.map(|s| s.changed), Some(vec!["head".to_string()]));
}

/// `peek` (the HTTP request route's and the harness config's read) reports a
/// denial or a live pass only to its own organization.
#[tokio::test]
async fn peek_sees_only_its_organizations_denial_and_pass() {
    let h = H::new();
    let pass = h.seed_pass(DEFAULT_ORG, AGENT, "passed call", &now());
    let denied = h.pending(&agent(DEFAULT_ORG), "denied call");
    h.call(&human(DEFAULT_ORG), "approval_resolve", json!({ "id": denied, "decision": "deny" }))
        .await
        .unwrap();
    let cfg = h.hub.cfg().clone();
    let peek = |org: &'static str, title: &'static str| {
        let cfg = cfg.clone();
        h.hub
            .db()
            .read(move |c| {
                approvals::peek(c, &cfg, org, (AGENT, Some("agent"), None), TOOL, &json!({ "title": title }))
            })
            .unwrap()
    };
    assert_eq!(peek(DEFAULT_ORG, "passed call"), Some(RequestState::Approved { approval_id: pass }));
    assert!(
        matches!(peek(DEFAULT_ORG, "denied call"), Some(RequestState::Denied { approval_id, .. }) if approval_id == denied)
    );
    assert_eq!(peek(ORG_B, "passed call"), None);
    assert_eq!(peek(ORG_B, "denied call"), None);
}

// --- reference ids (slice I5b) ------------------------------------------------------------------

/// The tables of this family that carry an I5b reference id: an approval's requester and resolver and a release's requester and approver (writer-passed: never filled).
const REFERENCE_TABLES: &[&str] = &["approvals", "deliverable_releases"];

/// The legacy fixture through I4 and I5a takes I5b: the columns, indexes and
/// triggers exist and every legacy row keeps a `NULL` id.
#[test]
fn the_approval_reference_ids_upgrade_the_legacy_store_and_leave_its_rows_null() {
    reference_ids::upgrade(REFERENCE_TABLES);
}

/// Rows written afterwards name their principals' ids in both
/// organizations; another organization's label resolves to nothing; a set id
/// must agree with its label, and the refusal names nothing.
#[test]
fn new_approval_rows_carry_their_principals_ids_and_a_disagreeing_id_is_refused() {
    reference_ids::dual_write(REFERENCE_TABLES);
}

/// Adding the release pairs leaves `deliverable_releases_fixed` as it was.
#[test]
fn the_release_pairs_leave_the_pending_release_trigger_unchanged() {
    reference_ids::release_fixed_unchanged();
}

/// The verified `(kind, id)` pair of each side of an approval is recorded in
/// the ledger event, taken from the credential and never from a tool argument
/// (`docs/evidence-export.md`, S5).
/// The approvals guard checks a recorded pair against the agent row its label
/// names, so a test that records one seeds that row: a minted v7 id, and a
/// storage-form `created_at` so the row can open its name interval.
fn seed_agent(h: &H, org: &str, label: &str) -> String {
    let id = ua_store::principals::mint_agent_id().as_str().to_string();
    let (org_s, label_s, id_s) = (org.to_string(), label.to_string(), id.clone());
    h.hub
        .db()
        .write(move |tx| {
            tx.execute(
                "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) \
                 VALUES (?1, ?2, '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', ?3)",
                rusqlite::params![org_s, label_s, id_s],
            )?;
            Ok(())
        })
        .unwrap();
    id
}

#[tokio::test]
async fn the_approval_events_carry_the_credentials_verified_pair() {
    let h = H::new();
    let id = seed_agent(&h, DEFAULT_ORG, AGENT);
    let mut who = agent(DEFAULT_ORG);
    who.principal_kind = Some(ua_core::PrincipalKind::Agent);
    who.principal_id = Some(id.clone());
    let a = h.pending(&who, "alpha");

    let requested = h.payloads("agent.approval.requested");
    assert_eq!(requested[0]["requested_by"], AGENT);
    assert_eq!(requested[0]["requested_by_kind"], "agent", "{:?}", requested[0]);
    assert_eq!(requested[0]["requested_by_id"], id.as_str(), "{:?}", requested[0]);

    // The requester withdraws its own request: an agent resolution, so the
    // resolved event carries the resolver's pair as well.
    h.call(&who, "approval_resolve", json!({ "id": a, "decision": "deny" })).await.unwrap();
    let resolved = h.payloads("agent.approval.resolved");
    assert_eq!(resolved[0]["resolved_by"], AGENT);
    assert_eq!(resolved[0]["resolved_by_kind"], "agent", "{:?}", resolved[0]);
    assert_eq!(resolved[0]["resolved_by_id"], id.as_str(), "{:?}", resolved[0]);
}

/// A credential that names no principal writes neither key. Absent is "not
/// recorded", which the verifier must never read as a different principal -
/// and it is not the `null` a `hub` ledger writes for another organization.
#[tokio::test]
async fn a_caller_with_no_principal_omits_the_pair_instead_of_nulling_it() {
    let h = H::new();
    let a = h.pending(&agent(DEFAULT_ORG), "alpha");
    let requested = h.payloads("agent.approval.requested");
    assert!(requested[0].get("requested_by_kind").is_none(), "{:?}", requested[0]);
    assert!(requested[0].get("requested_by_id").is_none(), "{:?}", requested[0]);

    // A human approval. People have no principal id until memberships exist
    // (M1), so the resolved event records the label and the transport only.
    h.call(&human(DEFAULT_ORG), "approval_resolve", json!({ "id": a, "decision": "approve" })).await.unwrap();
    let resolved = h.payloads("agent.approval.resolved");
    assert_eq!(resolved[0]["resolved_by"], "operator");
    assert!(resolved[0].get("resolved_by_kind").is_none(), "{:?}", resolved[0]);
    assert!(resolved[0].get("resolved_by_id").is_none(), "{:?}", resolved[0]);
}

/// Since #3106, non-default organization approval events (`requested`,
/// `resolved`, `consumed`, `refused`) land on the row's own `org_id` with clear
/// labels, non-system originator, and verified `(kind, id)` pairs; zero rows
/// land on `DEFAULT_ORG`.
#[tokio::test]
async fn non_default_org_approval_events_land_on_row_org_with_labels_and_pairs() {
    let h = H::new();
    let agent_id = seed_agent(&h, ORG_B, "builder-b");
    let mut requester = caller("builder-b", ActorKind::Agent, ORG_B);
    requester.principal_kind = Some(ua_core::PrincipalKind::Agent);
    requester.principal_id = Some(agent_id.clone());

    let user_id = h
        .hub
        .db()
        .write(|tx| {
            let uid = ua_store::people::insert_user(tx)?;
            tx.execute(
                "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at)
                 VALUES (?1, ?2, 'approver-b', 'org_owner', 'operator', ?3)",
                rusqlite::params![ORG_B, uid, now()],
            )?;
            Ok(uid)
        })
        .unwrap();
    let mut approver = caller("approver-b", ActorKind::Person, ORG_B);
    approver.principal_kind = Some(ua_core::PrincipalKind::User);
    approver.principal_id = Some(user_id.clone());

    // 1. Requested -> Approved -> Consumed
    let approved_id = h.pending(&requester, "beta approved");
    h.call(&approver, "approval_resolve", json!({ "id": approved_id, "decision": "approve" })).await.unwrap();
    assert!(matches!(
        h.gate(&requester, "beta approved").unwrap(),
        GateOutcome::Pass { approval_id } if approval_id == approved_id
    ));

    // 2. Requested -> Denied -> Refused
    let denied_id = h.pending(&requester, "beta denied");
    h.call(&approver, "approval_resolve", json!({ "id": denied_id, "decision": "deny" })).await.unwrap();
    assert!(matches!(h.gate(&requester, "beta denied").unwrap(), GateOutcome::Denied { .. }));

    // Zero approval events land on DEFAULT_ORG.
    assert_eq!(
        h.count(&format!(
            "SELECT COUNT(*) FROM event_log WHERE channel LIKE 'agent.approval.%' AND org_id = '{DEFAULT_ORG}'"
        )),
        0
    );
    // All 6 events (`requested` x2, `resolved` x2, `consumed`, `refused`) land
    // on `ORG_B` with real originators (never `NEUTRAL_ORIGINATOR`).
    assert_eq!(
        h.count(&format!(
            "SELECT COUNT(*) FROM event_log WHERE channel LIKE 'agent.approval.%' AND org_id = '{ORG_B}'"
        )),
        6
    );
    assert_eq!(
        h.count(&format!(
            "SELECT COUNT(*) FROM event_log WHERE channel LIKE 'agent.approval.%' AND org_id = '{ORG_B}' \
             AND originator = '{}'",
            approvals::NEUTRAL_ORIGINATOR
        )),
        0
    );

    let requested = h.payloads("agent.approval.requested");
    assert_eq!(requested.len(), 2);
    for p in &requested {
        assert_eq!(p["requested_by"], "builder-b", "{p:?}");
        assert_eq!(p["requested_by_kind"], "agent", "{p:?}");
        assert_eq!(p["requested_by_id"], agent_id.as_str(), "{p:?}");
    }

    let resolved = h.payloads("agent.approval.resolved");
    assert_eq!(resolved.len(), 2);
    for p in &resolved {
        assert_eq!(p["resolved_by"], "approver-b", "{p:?}");
        assert_eq!(p["resolved_by_kind"], "user", "{p:?}");
        assert_eq!(p["resolved_by_id"], user_id.as_str(), "{p:?}");
    }

    let consumed = h.payloads("agent.approval.consumed");
    assert_eq!(consumed.len(), 1);
    assert_eq!(consumed[0]["approval_id"], approved_id);

    let refused = h.payloads(approvals::REFUSED);
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0]["requested_by"], "builder-b", "{refused:?}");
    assert_eq!(refused[0]["reason"], "denied", "{refused:?}");
}

/// Slice I7c (condition D1), rename by SQL: whether the resolver is the
/// requester is decided by the verified `(kind, id)` pairs when the approval
/// records one and the resolver has a principal. The requesting agent is
/// renamed directly in the database and a new agent, with its own id,
/// registers the old label. The new holder of the label is not the requester
/// (an agent that is not the requester cannot deny), though the label
/// matches: two principals sharing a label are not one. The renamed agent
/// withdraws its own request under its new name (#2889): the pair alone
/// makes it the requester, the resolved event records
/// `resolver_is_requester = true`, and the evidence receipt, which now
/// carries both pairs, exports it as the agent's own withdrawal and verifies.
#[tokio::test]
async fn the_requester_is_matched_by_its_principal_through_a_rename() {
    use ua_core::PrincipalKind;
    let h = H::new();
    let (old, renamed) = (AGENT, "builder-9");
    let id_of = |label: &str| -> String {
        let label = label.to_string();
        h.hub
            .db()
            .read(move |c| {
                Ok(c.query_row("SELECT agent_id FROM agents WHERE label = ?1", [label], |r| r.get(0))?)
            })
            .unwrap()
    };
    let verified = |label: &str, id: &str| Caller {
        principal_kind: Some(PrincipalKind::Agent),
        principal_id: Some(id.into()),
        ..caller(label, ActorKind::Agent, DEFAULT_ORG)
    };
    h.call(&agent(DEFAULT_ORG), "agent_heartbeat", json!({})).await.unwrap();
    let x = id_of(old);
    let request = h.pending(&verified(old, &x), "rename-safe request");
    assert_eq!(
        h.count(&format!(
            "SELECT COUNT(*) FROM approvals WHERE id = {request} AND requested_by = '{old}' \
             AND requested_by_kind = 'agent' AND requested_by_id = '{x}'"
        )),
        1
    );

    h.hub
        .db()
        .write(move |tx| {
            tx.execute("UPDATE agents SET label = ?1 WHERE agent_id = ?2", [renamed, x.as_str()])?;
            Ok(())
        })
        .unwrap();
    let x = id_of(renamed);
    let second = Caller { session_key: Some("second-s".into()), ..agent(DEFAULT_ORG) };
    h.call(&second, "agent_heartbeat", json!({})).await.unwrap();
    let y = id_of(old);
    assert_ne!(x, y);

    // The label's new holder is not the requester: an agent may deny only
    // its own request.
    let e = h
        .call(&verified(old, &y), "approval_resolve", json!({ "id": request, "decision": "deny" }))
        .await
        .unwrap_err();
    assert_eq!(reason(&e), "not_human", "{e:?}");
    assert_eq!(h.status(request), "pending");

    assert!(h.payloads("agent.approval.resolved").is_empty());

    // The renamed agent is the requester by its pair, under a label the
    // request did not record: it withdraws its own request.
    let out = h
        .call(&verified(renamed, &x), "approval_resolve", json!({ "id": request, "decision": "deny" }))
        .await
        .unwrap();
    assert_eq!(out["approval"]["status"], "denied", "{out}");
    let resolved = h.payloads("agent.approval.resolved");
    assert_eq!(resolved.len(), 1, "{resolved:?}");
    assert_eq!(resolved[0]["resolved_by"], renamed, "{:?}", resolved[0]);
    assert_eq!(resolved[0]["resolved_by_kind"], "agent", "{:?}", resolved[0]);
    assert_eq!(resolved[0]["resolved_by_id"], x.as_str(), "{:?}", resolved[0]);
    assert_eq!(resolved[0]["resolver_is_requester"], true, "{:?}", resolved[0]);

    // The evidence receipt decides it by the pairs too: the agent's own
    // withdrawal, not a human decision, and the bundle verifies.
    let (receipt, verdict) = export_hub_bundle(&h, request);
    assert!(verdict.ok, "{verdict:?}");
    assert_eq!(receipt["requester"]["label"], old, "{receipt}");
    assert_eq!(receipt["resolver"]["label"], renamed, "{receipt}");
    assert_eq!(receipt["requester_pair"], json!({ "kind": "agent", "id": x }), "{receipt}");
    assert_eq!(receipt["resolver_pair"], json!({ "kind": "agent", "id": x }), "{receipt}");
    assert_eq!(receipt["resolver_is_requester"], true, "{receipt}");
    assert_eq!(receipt["resolver"]["kind"], "agent", "{receipt}");
}

/// A pair-first decision is never an id alone, and a person who shares the
/// requesting agent's label is not matched by pair (people carry none until
/// memberships exist): its decision falls back to the labels, exactly as
/// before receipts carried pairs.
#[tokio::test]
async fn a_withdrawal_by_a_different_principal_is_not_self_resolution() {
    use ua_core::PrincipalKind;
    let h = H::new();
    let id = seed_agent(&h, DEFAULT_ORG, AGENT);
    let verified = Caller {
        principal_kind: Some(PrincipalKind::Agent),
        principal_id: Some(id.clone()),
        ..agent(DEFAULT_ORG)
    };
    // The operator (another label) denies: not self-resolution.
    let a = h.pending(&verified, "denied by the operator");
    h.call(&human(DEFAULT_ORG), "approval_resolve", json!({ "id": a, "decision": "deny" })).await.unwrap();
    let resolved = h.payloads("agent.approval.resolved");
    assert_eq!(resolved[0]["resolver_is_requester"], false, "{:?}", resolved[0]);
    let (receipt, verdict) = export_hub_bundle(&h, a);
    assert!(verdict.ok, "{verdict:?}");
    assert_eq!(receipt["resolver_is_requester"], false, "{receipt}");
    assert_eq!(receipt["resolver"]["kind"], "human", "{receipt}");
    assert!(receipt.get("resolver_pair").is_none(), "a person carries no pair yet: {receipt}");

    // The agent withdraws its own second request: self-resolution by pair.
    let b = h.pending(&verified, "withdrawn by the agent");
    h.call(&verified, "approval_resolve", json!({ "id": b, "decision": "deny" })).await.unwrap();
    let resolved = h.payloads("agent.approval.resolved");
    assert_eq!(resolved[1]["resolver_is_requester"], true, "{:?}", resolved[1]);
}

/// Sign a hub checkpoint at the ledger head of `h`, export the bundle, sign
/// it, verify it, and hand back approval `id`'s receipt (as JSON) and the
/// verdict.
fn export_hub_bundle(h: &H, id: i64) -> (Value, ua_store::evidence_bundle::BundleVerdict) {
    use ed25519_dalek::{Signer, SigningKey};
    use ua_store::evidence::{
        Checkpoint, CheckpointClass, TrustAnchor, checkpoint_attach, checkpoint_write, key_add,
    };
    use ua_store::evidence_bundle::{
        BundleManifest, BundleVerifyTrust, ExportBundleOptions, export_bundle, snapshot_checkpoint,
        verify_bundle_dir,
    };
    let sk = SigningKey::from_bytes(&[0x42; 32]);
    let pk = hex::encode(sk.verifying_key().to_bytes());
    let sign = |digest_hex: &str| -> String {
        let bytes: [u8; 32] = hex::decode(digest_hex).unwrap().try_into().unwrap();
        hex::encode(sk.sign(&bytes).to_bytes())
    };
    let cp = format!("cp-approvals-{id}");
    h.hub
        .db()
        .write(|tx| {
            let now = ua_core::time::now();
            key_add(tx, "k-approvals", &pk, &now, None)?;
            let (seq, hash): (i64, String) =
                tx.query_row("SELECT seq, entry_hash FROM event_log ORDER BY seq DESC LIMIT 1", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?;
            let checkpoint = Checkpoint {
                checkpoint_id: cp.clone(),
                class: CheckpointClass::Hub,
                org_id: None,
                seq: Some(seq),
                hash: Some(hash),
                window: None,
                global_from_hash: None,
                global_head_hash: None,
                org_row_count: None,
                org_chain_hash: None,
                key_id: "k-approvals".into(),
                signed_at: now.clone(),
            };
            let d = checkpoint_write(tx, &checkpoint, &now)?;
            checkpoint_attach(tx, &cp, &sign(&d))?;
            snapshot_checkpoint(tx, &cp, &now)?;
            Ok(())
        })
        .unwrap();
    let out = h._dir.path().join(format!("bundle-{id}"));
    let opts = ExportBundleOptions {
        checkpoint_id: cp,
        from_seq: None,
        from_org_seq: None,
        exported_at: ua_core::time::now(),
        host: "approvals-host.example.com".into(),
        tool_version: "approvals-test".into(),
        ..Default::default()
    };
    h.hub.db().read(|c| export_bundle(c, &out, &opts)).unwrap();
    let m: BundleManifest =
        serde_json::from_slice(&std::fs::read(out.join("manifest.json")).unwrap()).unwrap();
    std::fs::write(out.join("manifest.sig"), sign(&m.digest)).unwrap();
    let trust = BundleVerifyTrust::from_anchor(TrustAnchor { key_id: "k-approvals".into(), public_key: pk });
    let verdict = verify_bundle_dir(&out, &trust).unwrap();
    let receipt: Value =
        serde_json::from_slice(&std::fs::read(out.join(format!("approvals/{id}.json"))).unwrap()).unwrap();
    (receipt, verdict)
}

/// Slice I7c, ruling 2 of the I7c read: an approved pass is spent by the
/// principal that requested it. After `agent_forget` and a new registration
/// of the same label, the forgotten agent's unexpired pass for the identical
/// call is not the new holder's: its call parks a request of its own and
/// the pass stays unspent. A principal-less caller (CLI, MCP stdio) sharing
/// the label does not spend it either (hub #2888): a pass that records its
/// requester's pair is that principal's only.
#[tokio::test]
async fn an_approved_pass_is_never_spent_by_the_labels_next_holder_after_a_forget() {
    use ua_core::PrincipalKind;
    let h = H::new();
    let op = Caller { profile: Profile::Operator, enforce_profile: false, ..human(DEFAULT_ORG) };
    let id_of = |label: &str| -> String {
        let label = label.to_string();
        h.hub
            .db()
            .read(move |c| {
                Ok(c.query_row("SELECT agent_id FROM agents WHERE label = ?1", [label], |r| r.get(0))?)
            })
            .unwrap()
    };
    let verified = |id: &str| Caller {
        principal_kind: Some(PrincipalKind::Agent),
        principal_id: Some(id.into()),
        ..agent(DEFAULT_ORG)
    };
    let title = "forget-safe call";
    h.call(&agent(DEFAULT_ORG), "agent_heartbeat", json!({})).await.unwrap();
    let x = id_of(AGENT);
    let pass = h.pending(&verified(&x), title);
    h.call(&human(DEFAULT_ORG), "approval_resolve", json!({ "id": pass, "decision": "approve" }))
        .await
        .unwrap();
    assert_eq!(h.status(pass), "approved");

    let manage = |action: &str| json!({ "action": action, "params": { "agent": AGENT, "reason": "decommissioned in a test" } });
    h.call(&op, "coordination_manage", manage("agent_retire")).await.unwrap();
    let out = h.call(&op, "coordination_manage", manage("agent_forget")).await.unwrap();
    assert_eq!(out["forgotten"], true, "{out}");
    let second = Caller { session_key: Some("second-s".into()), ..agent(DEFAULT_ORG) };
    h.call(&second, "agent_heartbeat", json!({})).await.unwrap();
    let y = id_of(AGENT);
    assert_ne!(x, y);

    // The new holder's identical call is not covered by the old pass.
    let cfg = h.hub.cfg().clone();
    let (yy, args) = (y.clone(), json!({ "title": title }));
    let seen = h
        .hub
        .db()
        .read(move |c| approvals::peek(c, &cfg, DEFAULT_ORG, (AGENT, Some("agent"), Some(&yy)), TOOL, &args))
        .unwrap();
    assert_eq!(seen, None, "the old pass is not the new holder's");
    let own = match h.gate(&verified(&y), title).unwrap() {
        GateOutcome::Pending { approval_id } => approval_id,
        other => panic!("the new holder spent another principal's pass: {other:?}"),
    };
    assert_ne!(own, pass);
    assert_eq!(h.status(pass), "approved", "the old pass is unspent");
    assert_eq!(
        h.count(&format!("SELECT COUNT(*) FROM approvals WHERE id = {own} AND requested_by_id = '{y}'")),
        1
    );

    // A caller with no verified principal does not match a pair by label
    // (hub #2888): it parks a request of its own.
    match h.gate(&agent(DEFAULT_ORG), title).unwrap() {
        GateOutcome::Pending { approval_id } => assert_ne!(approval_id, pass),
        other => panic!("a principal-less caller spent a recorded principal's pass: {other:?}"),
    }
    assert_eq!(h.status(pass), "approved", "the old pass is unspent");
}

/// Hub #2888: the gate's match of a call to its requester's denial, pass,
/// pending request and stale pass compares the recorded `(kind, id)` pair
/// with the caller's, and falls back to the label only for a row that
/// records no pair. A person, an MCP stdio or a CLI caller holding the
/// agent's label carries no agent pair, so it never spends the agent's
/// approved pass, never inherits its denial or pending request, never sees
/// its stale pass, and never withdraws its request as the requester. The
/// agent itself, and a legacy row with no pair, are unchanged.
#[tokio::test]
async fn a_person_or_stdio_caller_sharing_an_agents_label_cannot_spend_its_pass() {
    use ua_core::PrincipalKind;
    let h = H::new();
    let id = seed_agent(&h, DEFAULT_ORG, AGENT);
    let verified = Caller {
        principal_kind: Some(PrincipalKind::Agent),
        principal_id: Some(id.clone()),
        ..agent(DEFAULT_ORG)
    };
    let sharers =
        [Caller::local(AGENT, Transport::Stdio), Caller::local(AGENT, Transport::Cli), agent(DEFAULT_ORG)];
    let op = human(DEFAULT_ORG);
    let approve = |id: i64| json!({ "id": id, "decision": "approve" });

    // The agent's approved pass, its denial and its pending request.
    let pass = h.pending(&verified, "the agent's pass");
    h.call(&op, "approval_resolve", approve(pass)).await.unwrap();
    let denied = h.pending(&verified, "the agent's denial");
    h.call(&op, "approval_resolve", json!({ "id": denied, "decision": "deny" })).await.unwrap();
    let pending = h.pending(&verified, "the agent's pending call");

    let cfg = h.hub.cfg().clone();
    for who in &sharers {
        let what = format!("{:?} {:?}", who.kind, who.transport);
        // Not the agent's pass: a request of its own, and the pass unspent.
        match h.gate(who, "the agent's pass").unwrap() {
            GateOutcome::Pending { approval_id } => assert_ne!(approval_id, pass, "{what}"),
            other => panic!("{what} spent the agent's pass: {other:?}"),
        }
        assert_eq!(h.status(pass), "approved", "{what}");
        // Not the agent's denial, and not its pending request.
        match h.gate(who, "the agent's denial").unwrap() {
            GateOutcome::Pending { approval_id } => assert_ne!(approval_id, denied, "{what}"),
            other => panic!("{what} matched the agent's denial: {other:?}"),
        }
        match h.gate(who, "the agent's pending call").unwrap() {
            GateOutcome::Pending { approval_id } => assert_ne!(approval_id, pending, "{what}"),
            other => panic!("{what} matched the agent's pending request: {other:?}"),
        }
    }
    // The read-only peek with no agent id sees none of the agent's rows.
    for title in ["the agent's denial", "the agent's pending call"] {
        let (cfg, args) = (cfg.clone(), json!({ "title": title }));
        let seen = h
            .hub
            .db()
            .read(move |c| approvals::peek(c, &cfg, DEFAULT_ORG, (AGENT, Some("agent"), None), TOOL, &args))
            .unwrap();
        assert!(
            !matches!(seen, Some(RequestState::Denied { approval_id, .. }) if approval_id == denied),
            "{title}: {seen:?}"
        );
        assert!(
            !matches!(seen, Some(RequestState::Pending { approval_id }) if approval_id == pending),
            "{title}"
        );
    }

    // A stale pass (same subject, other values) is the agent's only.
    let bound = approvals::canonical_payload(&json!({ "task_id": 7, "head": "aaa" }));
    let (fresh, pair_id) = (now(), id.clone());
    h.hub
        .db()
        .write(move |tx| {
            tx.execute(
                "INSERT INTO approvals (org_id, tool, payload, requested_by, status, resolved_by, created_at,                  updated_at, resolved_at, requested_by_kind, requested_by_id)                  VALUES ('default', 'merge', ?1, ?2, 'approved', 'operator', ?3, ?3, ?3, 'agent', ?4)",
                rusqlite::params![bound, AGENT, fresh, pair_id],
            )?;
            Ok(())
        })
        .unwrap();
    let presented = json!({ "task_id": 7, "head": "bbb" });
    let stale = |requester_id: Option<String>| {
        let (cfg, presented) = (cfg.clone(), presented.clone());
        h.hub
            .db()
            .read(move |c| {
                approvals::stale_pass(
                    c,
                    &cfg,
                    DEFAULT_ORG,
                    (AGENT, Some("agent"), requester_id.as_deref()),
                    "merge",
                    &presented,
                    &["task_id"],
                )
            })
            .unwrap()
    };
    assert_eq!(stale(None), None, "a caller with no pair sees no stale pass of the agent's");
    assert_eq!(stale(Some(id.clone())).map(|s| s.changed), Some(vec!["head".to_string()]));

    // A label-sharing agent caller with no pair is not the requester: it
    // cannot withdraw the agent's request.
    let e = h
        .call(&agent(DEFAULT_ORG), "approval_resolve", json!({ "id": pending, "decision": "deny" }))
        .await
        .unwrap_err();
    assert_eq!(reason(&e), "not_human", "{e:?}");
    assert_eq!(h.status(pending), "pending");
    // A person holding the agent's label still cannot approve the agent's
    // request: the self-approval refusal also compares the recorded label.
    let person = caller(AGENT, ActorKind::Human, DEFAULT_ORG);
    let e = h.call(&person, "approval_resolve", approve(pending)).await.unwrap_err();
    assert_eq!(reason(&e), "self_approval", "{e:?}");

    // The agent itself still spends its own pass.
    assert!(
        matches!(h.gate(&verified, "the agent's pass").unwrap(), GateOutcome::Pass { approval_id } if approval_id == pass)
    );
    // A legacy pass with no pair is still matched by label.
    let legacy = h.seed_pass(DEFAULT_ORG, AGENT, "a legacy pass", &now());
    assert!(
        matches!(h.gate(&Caller::local(AGENT, Transport::Stdio), "a legacy pass").unwrap(), GateOutcome::Pass { approval_id } if approval_id == legacy)
    );
}

#[tokio::test]
async fn legacy_approval_rows_and_user_approvals_stay_in_separate_namespaces() {
    let h = H::new();
    let agent = agent(DEFAULT_ORG);
    let id = h
        .hub
        .db()
        .write(|tx| {
            let id = ua_store::people::insert_user(tx)?;
            tx.execute(
                "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at)
             VALUES (?1, ?2, ?3, 'member', 'operator', ?4)",
                rusqlite::params![DEFAULT_ORG, id, AGENT, now()],
            )?;
            Ok(id)
        })
        .unwrap();
    let person = Caller {
        kind: ActorKind::Person,
        principal_kind: Some(ua_core::PrincipalKind::User),
        principal_id: Some(id),
        ..agent.clone()
    };
    let pass = h.seed_pass(DEFAULT_ORG, AGENT, "overlapping pass", &now());
    let pending = h.pending(&agent, "overlapping pending");
    let op = human(DEFAULT_ORG);
    let approve = |id| json!({ "id": id, "decision": "approve" });
    let denied = h.pending(&agent, "overlapping denial");
    h.call(&op, "approval_resolve", json!({ "id": denied, "decision": "deny" })).await.unwrap();
    let user_denied = h.pending(&person, "overlapping denial");
    assert_ne!(user_denied, denied);
    let unbound_human = Caller { kind: ActorKind::Human, ..agent.clone() };
    let human_pending = h.pending(&unbound_human, "overlapping pass");
    assert_ne!(human_pending, pass);
    assert_eq!(h.pending(&unbound_human, "overlapping pass"), human_pending);
    let user_pass = h.pending(&person, "overlapping pass");
    let user_pending = h.pending(&person, "overlapping pending");
    assert_ne!(user_pass, pass);
    assert_ne!(user_pass, human_pending);
    assert_ne!(user_pending, pending);
    assert_eq!(h.pending(&person, "overlapping pending"), user_pending);
    assert_eq!(h.pending(&agent, "overlapping pending"), pending);
    h.call(&op, "approval_resolve", approve(user_pass)).await.unwrap();
    assert_eq!(h.gate(&agent, "overlapping pass").unwrap(), GateOutcome::Pass { approval_id: pass });
    assert_eq!(h.gate(&person, "overlapping pass").unwrap(), GateOutcome::Pass { approval_id: user_pass });
}
