//! Membership administration (slice M3 of `docs/identity-migration.md`),
//! through the registry on a real store: who may add, remove, rename and
//! re-role a membership; two-person changes a hub owner makes alone and an
//! `org_admin` cannot; the last owner (an active user's), checked inside the
//! writing transaction, including two concurrent demotions; a hub owner's
//! membership; names; removal revoking that organization's sessions;
//! suspension by a hub owner; and `org_create` refused `enrollment_closed`
//! outside a rehearsal store. Every value is fake.

use serde_json::{Value, json};
use ua_core::names::PrincipalKind;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, identity::Transport};
use ua_tools::{Hub, builtin_registry};

const AT: &str = "2026-01-01T00:00:00+00:00";
const ORG_B: &str = "org-members-b";
const OUTSIDER: &str = "0190a5b2-0000-7000-8000-0000000d0001";

fn cfg(home: &std::path::Path) -> Config {
    Config { human_identities: vec!["operator".into()], ..Config::for_home(home) }
}

fn setup(hub: &Hub) {
    ua_tools::people::bootstrap(hub).unwrap();
    sql(
        hub,
        &format!(
            "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) \
             VALUES ('{ORG_B}', '{ORG_B}', 'B', '[\"reviewer\"]', '{AT}'); \
             INSERT INTO users (id, created_at) VALUES ('{OUTSIDER}', '{AT}'); \
             INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
             VALUES ('{ORG_B}', '{OUTSIDER}', 'outsider', 'org_admin', 'operator', '{AT}')"
        ),
    );
}

fn hub() -> (Hub, tempfile::TempDir) {
    let home = tempfile::tempdir().unwrap();
    let hub = Hub::in_memory(cfg(home.path())).unwrap();
    setup(&hub);
    (hub, home)
}

fn sql(hub: &Hub, text: &str) {
    let text = text.to_string();
    hub.db().write(move |tx| Ok(tx.execute_batch(&text)?)).unwrap();
}

fn one<T: rusqlite::types::FromSql + Send + 'static>(hub: &Hub, text: &str) -> T {
    let text = text.to_string();
    hub.db().read(move |c| Ok(c.query_row(&text, [], |r| r.get(0))?)).unwrap()
}

/// The configured hub owner, signed in by bearer token (no principal).
fn owner() -> Caller {
    Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Coordinator,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

/// A person's Control Center session for `user` named `label` in `org`.
fn person(org: &str, label: &str, user: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Person,
        org_id: org.into(),
        transport: Transport::Ui,
        principal_kind: Some(PrincipalKind::User),
        principal_id: Some(user.into()),
        ..owner()
    }
}

async fn call(hub: &Hub, caller: &Caller, tool: &str, args: Value) -> Result<Value, (String, String)> {
    builtin_registry()
        .call(hub, caller, tool, args)
        .await
        .map_err(|e| (e.reason_code().unwrap_or("other").to_string(), e.to_string()))
}

async fn refused(hub: &Hub, caller: &Caller, tool: &str, args: Value) -> String {
    match call(hub, caller, tool, args.clone()).await {
        Ok(v) => panic!("{tool} {args} was not refused: {v}"),
        Err((code, _)) => code,
    }
}

/// Add a new person as `role`, by the hub owner; returns the new user id.
async fn add(hub: &Hub, name: &str, role: &str) -> String {
    let v = call(hub, &owner(), "org_member_add", json!({ "name": name, "role": role })).await.unwrap();
    v["user_id"].as_str().unwrap().to_string()
}

fn operator_id(hub: &Hub) -> String {
    one(hub, "SELECT user_id FROM org_bootstrap WHERE label = 'operator'")
}

#[tokio::test]
async fn a_hub_owner_administers_and_every_change_is_on_the_ledger_with_its_exemption() {
    let (hub, _home) = hub();
    let p = add(&hub, "alice", "member").await;
    let listed = call(&hub, &owner(), "org_member_list", json!({})).await.unwrap();
    let names: Vec<&str> =
        listed["members"].as_array().unwrap().iter().map(|m| m["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["alice", "operator"]);

    let v =
        call(&hub, &owner(), "org_member_rename", json!({ "user_id": p, "name": "alice-b" })).await.unwrap();
    assert_eq!((v["old_name"].as_str(), v["name"].as_str()), (Some("alice"), Some("alice-b")));
    let v = call(&hub, &owner(), "org_member_set_role", json!({ "user_id": p, "role": "org_admin" }))
        .await
        .unwrap();
    assert_eq!(v["exempt"], "hub_owner", "a two-person grant by a hub owner records the exemption");
    let v = call(&hub, &owner(), "org_member_remove", json!({ "user_id": p })).await.unwrap();
    assert_eq!(v["action"], "remove");

    let events: Vec<String> = hub
        .db()
        .read(|c| {
            let mut s = c.prepare(
                "SELECT payload FROM event_log WHERE channel = 'agent.org.membership' ORDER BY seq",
            )?;
            Ok(s.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?)
        })
        .unwrap();
    assert_eq!(events.len(), 4);
    for e in &events {
        let e: Value = serde_json::from_str(e).unwrap();
        assert_eq!(
            (e["exempt"].as_str(), e["user_id"].as_str()),
            (Some("hub_owner"), Some(p.as_str())),
            "{e}"
        );
    }
}

#[tokio::test]
async fn an_org_admin_manages_members_alone_and_two_person_changes_name_their_authority() {
    let (hub, _home) = hub();
    let admin_id = add(&hub, "admin-1", "member").await;
    call(&hub, &owner(), "org_member_set_role", json!({ "user_id": admin_id, "role": "org_admin" }))
        .await
        .unwrap();
    let admin = person(DEFAULT_ORG, "admin-1", &admin_id);

    // Alone: a new member or auditor, a rename, a demotion, a removal.
    let v = call(&hub, &admin, "org_member_add", json!({ "name": "bob", "role": "member" })).await.unwrap();
    assert!(v["exempt"].is_null(), "{v}");
    let bob = v["user_id"].as_str().unwrap().to_string();
    call(&hub, &admin, "org_member_add", json!({ "name": "carol", "role": "auditor" })).await.unwrap();
    call(&hub, &admin, "org_member_rename", json!({ "user_id": bob, "name": "bobby" })).await.unwrap();

    // Two-person: a grant of an approving role, and an existing user from
    // another organization. The refusal names the operation and authority.
    for (args, authority) in [
        (json!({ "user_id": bob, "role": "team_lead" }), "org_admin"),
        (json!({ "user_id": bob, "role": "org_admin" }), "org_admin"),
        (json!({ "user_id": bob, "role": "org_owner" }), "org_owner"),
    ] {
        let (code, msg) = call(&hub, &admin, "org_member_set_role", args).await.unwrap_err();
        assert_eq!(code, "two_person_required", "{msg}");
        assert!(msg.contains(&format!("required authority {authority}")), "{msg}");
    }
    let (code, msg) =
        call(&hub, &admin, "org_member_add", json!({ "name": "x", "role": "org_admin" })).await.unwrap_err();
    assert_eq!(code, "two_person_required", "{msg}");
    let (code, msg) = call(
        &hub,
        &admin,
        "org_member_add",
        json!({ "name": "outsider", "role": "member", "user_id": OUTSIDER }),
    )
    .await
    .unwrap_err();
    assert_eq!(code, "two_person_required", "{msg}");
    assert!(msg.contains("required authority hub_owner"), "{msg}");
    // A hub owner makes the same addition alone.
    call(
        &hub,
        &owner(),
        "org_member_add",
        json!({ "name": "outsider", "role": "member", "user_id": OUTSIDER }),
    )
    .await
    .unwrap();

    // An owner's membership needs an owner; a hub owner's, a hub owner.
    let owner2 = add(&hub, "owner-2", "org_owner").await;
    assert_eq!(
        refused(&hub, &admin, "org_member_remove", json!({ "user_id": owner2 })).await,
        "role_required"
    );
    let op = operator_id(&hub);
    assert_eq!(
        refused(&hub, &admin, "org_member_rename", json!({ "user_id": op, "name": "x" })).await,
        "hub_owner_required"
    );
    let owner2_session = person(DEFAULT_ORG, "owner-2", &owner2);
    assert_eq!(
        refused(&hub, &owner2_session, "org_member_remove", json!({ "user_id": op })).await,
        "hub_owner_required",
        "a tenant owner cannot strip a hub owner's membership"
    );

    call(&hub, &admin, "org_member_remove", json!({ "user_id": bob })).await.unwrap();
}

#[tokio::test]
async fn agents_auditors_members_and_other_organizations_are_refused() {
    let (hub, _home) = hub();
    let agent = Caller { kind: ActorKind::Agent, label: "builder-1".into(), ..owner() };
    assert_eq!(
        refused(&hub, &agent, "org_member_add", json!({ "name": "z", "role": "member" })).await,
        "person_required"
    );
    assert_eq!(refused(&hub, &agent, "org_member_list", json!({})).await, "person_required");

    let aud = add(&hub, "aud-1", "auditor").await;
    let auditor = person(DEFAULT_ORG, "aud-1", &aud);
    assert!(call(&hub, &auditor, "org_member_list", json!({})).await.is_ok(), "an auditor reads the roster");
    assert_eq!(
        refused(&hub, &auditor, "org_member_add", json!({ "name": "z", "role": "member" })).await,
        "role_read_only"
    );

    let mem = add(&hub, "mem-1", "member").await;
    let member = person(DEFAULT_ORG, "mem-1", &mem);
    assert_eq!(
        refused(&hub, &member, "org_member_add", json!({ "name": "z", "role": "member" })).await,
        "role_required"
    );

    // An org_admin of B administers B's own memberships, leaves default untouched,
    // and cannot elevate roles without two-person approval.
    let admin_b = person(ORG_B, "outsider", OUTSIDER);
    let def_events_before = one::<i64>(&hub, "SELECT COUNT(*) FROM event_log WHERE org_id = 'default'");
    let added =
        call(&hub, &admin_b, "org_member_add", json!({ "name": "z", "role": "member" })).await.unwrap();
    let z_id = added["user_id"].as_str().unwrap().to_string();
    assert_eq!(added["org_id"], ORG_B);
    assert_eq!(
        one::<i64>(&hub, &format!("SELECT COUNT(*) FROM org_memberships WHERE org_id = '{ORG_B}'")),
        2
    );
    assert_eq!(
        one::<i64>(&hub, "SELECT COUNT(*) FROM event_log WHERE org_id = 'default'"),
        def_events_before,
        "B's membership write must not append to default's ledger"
    );
    let b_roster = call(&hub, &admin_b, "org_member_list", json!({})).await.unwrap();
    let b_names: Vec<&str> =
        b_roster["members"].as_array().unwrap().iter().map(|m| m["name"].as_str().unwrap()).collect();
    assert_eq!(b_names, ["outsider", "z"]);
    // A member of B still cannot administer B.
    let z_member = person(ORG_B, "z", &z_id);
    assert_eq!(
        refused(&hub, &z_member, "org_member_add", json!({ "name": "w", "role": "member" })).await,
        "role_required"
    );
}

/// Regression coverage for #3015 blocker (a): non-hub-owners passing optional
/// `user_id` to `org_member_add` receive one indistinguishable refusal for
/// missing, suspended, foreign-org, hub-owner and unattached users, while an
/// existing member of the caller's own organization returns `already_member`.
/// Non-default organizations also cannot probe default-org bootstrap names.
#[tokio::test]
async fn non_default_org_member_management_hides_cross_org_user_state_and_bootstrap_names() {
    let (hub, _home) = hub();
    let active_a = add(&hub, "alice-a", "member").await;
    let suspended_a = add(&hub, "sus-a", "member").await;
    call(&hub, &owner(), "user_suspend", json!({ "user_id": suspended_a })).await.unwrap();
    let orphan = add(&hub, "orphan-a", "member").await;
    call(&hub, &owner(), "org_member_remove", json!({ "user_id": orphan })).await.unwrap();
    let op_id = operator_id(&hub);
    let missing = "0190a5b2-0000-7000-8000-ffffffffffff";

    let b_owner_id = "0190a5b2-0000-7000-8000-0000000d00b1";
    sql(
        &hub,
        &format!(
            "INSERT INTO users (id, created_at) VALUES ('{b_owner_id}', '{AT}'); \
             INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
             VALUES ('{ORG_B}', '{b_owner_id}', 'b-owner', 'org_owner', 'operator', '{AT}')"
        ),
    );
    let b_owner = person(ORG_B, "b-owner", b_owner_id);
    let def_admin_id = add(&hub, "def-admin", "org_admin").await;
    let def_admin = person(DEFAULT_ORG, "def-admin", &def_admin_id);

    // Every non-member user_id class produces the exact same error code and message.
    for caller in [&b_owner, &def_admin] {
        let mut results = Vec::new();
        for probe_id in [missing, &suspended_a, &active_a, &op_id, &orphan] {
            if caller.org_id == DEFAULT_ORG
                && (probe_id == active_a || probe_id == suspended_a || probe_id == op_id)
            {
                // Those three already belong to default org; test them only from B.
                continue;
            }
            let err = call(
                &hub,
                caller,
                "org_member_add",
                json!({ "name": "probe-name", "role": "member", "user_id": probe_id }),
            )
            .await
            .unwrap_err();
            assert_eq!(err.0, "two_person_required", "probe {probe_id}: {err:?}");
            results.push(err);
        }
        assert!(results.len() >= 2);
        for r in &results[1..] {
            assert_eq!(r, &results[0], "user_id probes must be byte-for-byte indistinguishable");
        }
    }

    // Passing a user who is already a member of B answers `already_member`.
    assert_eq!(
        refused(
            &hub,
            &b_owner,
            "org_member_add",
            json!({ "name": "dup", "role": "member", "user_id": OUTSIDER })
        )
        .await,
        "already_member"
    );

    // B can add a person with the same name as default org's bootstrap label
    // ("operator") without probing `org_bootstrap`.
    let b_op = call(&hub, &b_owner, "org_member_add", json!({ "name": "operator", "role": "member" }))
        .await
        .unwrap();
    assert_eq!(b_op["org_id"], ORG_B);
    assert_eq!(b_op["name"], "operator");

    // A hub owner acting via a session in B holds no hub-owner exemption there:
    // as a `member` of B it is refused `role_required`, and as `org_owner` of B
    // it is still subject to the two-person rule.
    sql(
        &hub,
        &format!(
            "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
             VALUES ('{ORG_B}', '{op_id}', 'op-in-b', 'member', 'operator', '{AT}')"
        ),
    );
    let hub_owner_in_b = Caller {
        label: "op-in-b".into(),
        kind: ActorKind::Human,
        org_id: ORG_B.into(),
        transport: Transport::Ui,
        principal_kind: Some(PrincipalKind::User),
        principal_id: Some(op_id.clone()),
        ..owner()
    };
    assert_eq!(
        refused(&hub, &hub_owner_in_b, "org_member_add", json!({ "name": "nope", "role": "member" })).await,
        "role_required"
    );
    sql(
        &hub,
        &format!(
            "UPDATE org_memberships SET role = 'org_owner' WHERE org_id = '{ORG_B}' AND user_id = '{op_id}'"
        ),
    );
    assert_eq!(
        refused(&hub, &hub_owner_in_b, "org_member_add", json!({ "name": "elev", "role": "org_admin" }))
            .await,
        "two_person_required"
    );
}

#[tokio::test]
async fn the_last_active_owner_cannot_be_removed_or_demoted() {
    let (hub, _home) = hub();
    let op = operator_id(&hub);
    assert_eq!(
        refused(&hub, &owner(), "org_member_set_role", json!({ "user_id": op, "role": "member" })).await,
        "last_owner"
    );
    assert_eq!(refused(&hub, &owner(), "org_member_remove", json!({ "user_id": op })).await, "last_owner");

    let p = add(&hub, "p-owner", "org_owner").await;
    call(&hub, &owner(), "org_member_set_role", json!({ "user_id": op, "role": "member" })).await.unwrap();
    assert_eq!(refused(&hub, &owner(), "org_member_remove", json!({ "user_id": p })).await, "last_owner");

    // A suspended owner owns nothing: with Q suspended, P is the last.
    let q = add(&hub, "q-owner", "org_owner").await;
    call(&hub, &owner(), "user_suspend", json!({ "user_id": q })).await.unwrap();
    assert_eq!(refused(&hub, &owner(), "org_member_remove", json!({ "user_id": p })).await, "last_owner");
    call(&hub, &owner(), "user_reactivate", json!({ "user_id": q })).await.unwrap();
    call(&hub, &owner(), "org_member_remove", json!({ "user_id": p })).await.unwrap();
}

/// Two demotions of the last two owners, at once, on a file-backed store:
/// each transaction counts the owners after its own write, so exactly one
/// commits and the other is refused `last_owner`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_concurrent_demotions_leave_exactly_one_owner() {
    let home = tempfile::tempdir().unwrap();
    let hub = Hub::open(cfg(home.path())).unwrap();
    setup(&hub);
    let op = operator_id(&hub);
    let p = add(&hub, "p-owner", "org_owner").await;
    call(&hub, &owner(), "org_member_set_role", json!({ "user_id": op, "role": "member" })).await.unwrap();
    let q = add(&hub, "q-owner", "org_owner").await;

    let (h1, h2) = (hub.clone(), hub.clone());
    let a = tokio::spawn(async move {
        call(&h1, &owner(), "org_member_set_role", json!({ "user_id": p, "role": "member" })).await
    });
    let b = tokio::spawn(async move {
        call(&h2, &owner(), "org_member_set_role", json!({ "user_id": q, "role": "member" })).await
    });
    let outcomes = [a.await.unwrap(), b.await.unwrap()];
    let ok = outcomes.iter().filter(|o| o.is_ok()).count();
    let last: Vec<&str> = outcomes.iter().filter_map(|o| o.as_ref().err()).map(|(c, _)| c.as_str()).collect();
    assert_eq!((ok, last), (1, vec!["last_owner"]), "{outcomes:?}");
    assert_eq!(
        one::<i64>(
            &hub,
            "SELECT COUNT(*) FROM org_memberships WHERE org_id = 'default' AND role = 'org_owner'"
        ),
        1
    );
}

#[tokio::test]
async fn person_names_are_org_local_and_hub_owner_bootstrap_names_are_reserved() {
    let (hub, _home) = hub();
    add(&hub, "dana", "member").await;
    assert_eq!(
        refused(&hub, &owner(), "org_member_add", json!({ "name": "DANA", "role": "member" })).await,
        "name_taken"
    );
    assert_eq!(
        refused(&hub, &owner(), "org_member_add", json!({ "name": "1bad", "role": "member" })).await,
        "invalid_label"
    );

    hub.db()
        .write(|tx| {
            ua_store::identity::mark_rehearsal(tx).map_err(|e| ua_core::UaError::internal(e.to_string()))
        })
        .unwrap();
    let b = call(
        &hub,
        &owner(),
        "org_create",
        json!({ "slug": "org-name-test", "display_name": "B", "owner_user_id": OUTSIDER, "owner_name": "builder-1" }),
    ).await.unwrap();
    let agent = Caller { label: "builder-1".into(), kind: ActorKind::Agent, ..owner() };
    call(&hub, &agent, "agent_heartbeat", json!({})).await.unwrap();
    let a = add(&hub, "builder-1", "member").await;
    assert_ne!(a, OUTSIDER);
    assert_eq!(
        one::<String>(
            &hub,
            &format!(
                "SELECT name FROM org_memberships WHERE org_id = '{}' AND user_id = '{OUTSIDER}'",
                b["org_id"].as_str().unwrap()
            )
        ),
        "builder-1"
    );
    assert_eq!(
        refused(&hub, &owner(), "org_member_add", json!({ "name": "Builder-1", "role": "member" })).await,
        "name_taken"
    );

    // The hub owner renames its own membership; its bootstrap name stays
    // reserved for it, and it may take it back.
    let op = operator_id(&hub);
    call(&hub, &owner(), "org_member_rename", json!({ "user_id": op, "name": "chief" })).await.unwrap();
    assert_eq!(
        refused(&hub, &owner(), "org_member_add", json!({ "name": "Operator", "role": "member" })).await,
        "name_reserved"
    );
    call(&hub, &owner(), "org_member_rename", json!({ "user_id": op, "name": "operator" })).await.unwrap();
}

#[tokio::test]
async fn a_person_does_not_read_or_ack_the_same_named_agents_mailbox() {
    let (hub, _home) = hub();
    let name = "builder-1";
    let agent = Caller { label: name.into(), kind: ActorKind::Agent, ..owner() };
    call(&hub, &agent, "agent_heartbeat", json!({})).await.unwrap();
    let user = add(&hub, name, "member").await;
    let person = person(DEFAULT_ORG, name, &user);
    call(&hub, &owner(), "message_send", json!({ "to_agent": name, "act": "inform", "body": "agent mail" }))
        .await
        .unwrap();

    assert_eq!(refused(&hub, &person, "message_list", json!({})).await, "mailbox_identity_required");
    let args = json!({ "action": "message_inbox" });
    assert_eq!(
        refused(&hub, &person, "coordination_manage", args.clone()).await,
        "mailbox_identity_required"
    );
    let inbox = call(&hub, &agent, "coordination_manage", args).await.unwrap();
    assert_eq!(inbox["messages"].as_array().unwrap().len(), 1);
    assert_eq!(
        refused(
            &hub,
            &person,
            "coordination_manage",
            json!({ "action": "agent_pause", "params": { "agent": name, "reason": "identity check" } }),
        )
        .await,
        "agent_identity_required"
    );
}

#[tokio::test]
async fn ambiguous_legacy_mail_stays_in_audit_storage() {
    let home = tempfile::tempdir().unwrap();
    let cfg = cfg(home.path());
    let old_parts: Vec<_> = ua_tools::schema_parts()
        .into_iter()
        .take_while(|part| part.name != ua_tools::families::messaging::MAILBOX_ADDRESS_SCHEMA.name)
        .collect();
    {
        let db = ua_store::Db::open(&cfg.db_path(), &old_parts).unwrap();
        db.write(|tx| {
            let user = ua_store::people::insert_user(tx)?;
            let now = ua_core::time::now();
            tx.execute(
                "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at)
                 VALUES ('default', ?1, 'builder-1', 'member', 'operator', ?2)",
                rusqlite::params![user, now],
            )?;
            tx.execute(
                "INSERT INTO message_index (org_id, message_id, recipient, sender, act,
                 conversation_id, event_ulid, event_seq, created_at)
                 VALUES ('default', 'legacy-person-mail', 'builder-2', 'builder-1',
                 'inform', 'legacy-thread', 'legacy-event', 1, ?1)",
                [&now],
            )?;
            tx.execute("UPDATE org_memberships SET name = 'member-1' WHERE user_id = ?1", [&user])?;
            Ok(())
        })
        .unwrap();
    }
    let hub = Hub::open(cfg).unwrap();
    let agent = Caller { label: "builder-1".into(), kind: ActorKind::Agent, ..owner() };
    let list = call(&hub, &agent, "message_list", json!({})).await.unwrap();
    assert_eq!(list["messages"], json!([]));
    assert_eq!(
        one::<i64>(&hub, "SELECT COUNT(*) FROM message_index WHERE message_id = 'legacy-person-mail'"),
        1
    );
}

#[tokio::test]
async fn removal_revokes_that_organizations_sessions_and_suspension_every_credential() {
    let (hub, _home) = hub();
    call(
        &hub,
        &owner(),
        "org_member_add",
        json!({ "name": "outsider", "role": "member", "user_id": OUTSIDER }),
    )
    .await
    .unwrap();
    sql(
        &hub,
        &format!(
            "INSERT INTO ui_sessions (org_id, id_hash, label, csrf, method, created_at, expires_at, user_id) VALUES \
             ('default', 'sess-a', 'outsider', 'c', 'link', '{AT}', '2999-01-01T00:00:00+00:00', '{OUTSIDER}'), \
             ('{ORG_B}', 'sess-b', 'outsider', 'c', 'link', '{AT}', '2999-01-01T00:00:00+00:00', '{OUTSIDER}')"
        ),
    );
    let v = call(&hub, &owner(), "org_member_remove", json!({ "user_id": OUTSIDER })).await.unwrap();
    assert_eq!(v["sessions_revoked"], 1);
    let live = |id: &str| {
        one::<i64>(&hub, &format!("SELECT revoked_at IS NULL FROM ui_sessions WHERE id_hash = '{id}'"))
    };
    assert_eq!((live("sess-a"), live("sess-b")), (0, 1), "only this organization's session ends");

    // Suspension: a hub owner's, every credential, never the last hub owner.
    let b_admin = person(ORG_B, "outsider", OUTSIDER);
    assert_eq!(
        refused(&hub, &b_admin, "user_suspend", json!({ "user_id": OUTSIDER })).await,
        "hub_owner_required"
    );
    let v = call(&hub, &owner(), "user_suspend", json!({ "user_id": OUTSIDER })).await.unwrap();
    assert_eq!(v["sessions_revoked"], 1);
    assert_eq!(live("sess-b"), 0);
    assert_eq!(
        one::<String>(&hub, &format!("SELECT status FROM users WHERE id = '{OUTSIDER}'")),
        "suspended"
    );
    let op = operator_id(&hub);
    assert_eq!(refused(&hub, &owner(), "user_suspend", json!({ "user_id": op })).await, "last_hub_owner");
    call(&hub, &owner(), "user_reactivate", json!({ "user_id": OUTSIDER })).await.unwrap();
    assert_eq!(one::<i64>(&hub, "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.user.status'"), 2);
}

/// The owner repair: suspending B's only owner leaves B with no active owner,
/// and nobody inside B can grant one. Only a hub owner in the default
/// organization may grant `org_owner` there, only that role, and only to an
/// active user who already holds a membership in B; the event lands on B's
/// ledger marked as a repair and as the hub owner's exemption.
#[tokio::test]
async fn a_hub_owner_repairs_an_organization_left_without_an_owner() {
    let (hub, _home) = hub();
    let gone = "0190a5b2-0000-7000-8000-0000000d0002";
    sql(
        &hub,
        &format!(
            "INSERT INTO users (id, created_at) VALUES ('{gone}', '{AT}'); \
             INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
             VALUES ('{ORG_B}', '{gone}', 'b-owner', 'org_owner', 'operator', '{AT}')"
        ),
    );
    let v = call(&hub, &owner(), "user_suspend", json!({ "user_id": gone })).await.unwrap();
    assert_eq!(v["orgs_without_active_owner"], json!([ORG_B]));

    let repair = json!({ "user_id": OUTSIDER, "role": "org_owner", "org_id": ORG_B });
    let p = add(&hub, "p-admin", "org_admin").await;
    assert_eq!(
        refused(&hub, &person(DEFAULT_ORG, "p-admin", &p), "org_member_set_role", repair.clone()).await,
        "hub_owner_required",
        "an org_admin of the default organization reaches no other organization"
    );
    assert_eq!(
        refused(&hub, &person(ORG_B, "outsider", OUTSIDER), "org_member_set_role", repair.clone()).await,
        "two_person_required",
        "B's own admin cannot grant org_owner alone (two-person required)"
    );
    assert_eq!(
        refused(
            &hub,
            &person(ORG_B, "outsider", OUTSIDER),
            "org_member_set_role",
            json!({ "user_id": operator_id(&hub), "role": "org_owner", "org_id": DEFAULT_ORG })
        )
        .await,
        "hub_owner_required",
        "B's admin reaches no other organization"
    );
    assert_eq!(
        refused(
            &hub,
            &owner(),
            "org_member_set_role",
            json!({ "user_id": OUTSIDER, "role": "org_admin", "org_id": ORG_B })
        )
        .await,
        "owner_repair_only"
    );
    assert_eq!(
        refused(
            &hub,
            &owner(),
            "org_member_set_role",
            json!({ "user_id": gone, "role": "org_owner", "org_id": ORG_B })
        )
        .await,
        "user_suspended"
    );
    let op = operator_id(&hub);
    match call(
        &hub,
        &owner(),
        "org_member_set_role",
        json!({ "user_id": op, "role": "org_owner", "org_id": ORG_B }),
    )
    .await
    {
        Ok(v) => panic!("a user with no membership in B was made its owner: {v}"),
        Err((_, msg)) => assert!(msg.contains("no membership"), "{msg}"),
    }
    let b_events = || {
        one::<i64>(
            &hub,
            &format!(
                "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.org.membership' AND org_id = '{ORG_B}'"
            ),
        )
    };
    assert_eq!(b_events(), 0, "every refusal wrote nothing");

    let v = call(&hub, &owner(), "org_member_set_role", repair).await.unwrap();
    assert_eq!((v["org_id"].as_str(), v["role"].as_str()), (Some(ORG_B), Some("org_owner")));
    assert_eq!((v["repair"].as_bool(), v["exempt"].as_str()), (Some(true), Some("hub_owner")));
    assert_eq!(
        one::<String>(
            &hub,
            &format!("SELECT role FROM org_memberships WHERE org_id = '{ORG_B}' AND user_id = '{OUTSIDER}'")
        ),
        "org_owner"
    );
    assert_eq!(b_events(), 1, "the repair is on B's ledger");
}

#[tokio::test]
async fn org_create_is_closed_outside_a_rehearsal_store() {
    let (hub, _home) = hub();
    let op = operator_id(&hub);
    let args =
        json!({ "slug": "acme", "display_name": "Acme", "owner_user_id": op, "owner_name": "acme-owner" });
    assert_eq!(refused(&hub, &owner(), "org_create", args.clone()).await, "enrollment_closed");
    let p = add(&hub, "p-admin", "member").await;
    assert_eq!(
        refused(&hub, &person(DEFAULT_ORG, "p-admin", &p), "org_create", args.clone()).await,
        "hub_owner_required"
    );
    assert_eq!(one::<i64>(&hub, "SELECT COUNT(*) FROM orgs WHERE slug = 'acme'"), 0);

    // The same marker `ua serve` refuses to serve.
    hub.db()
        .write(|tx| {
            ua_store::identity::mark_rehearsal(tx).map_err(|e| ua_core::UaError::internal(e.to_string()))
        })
        .unwrap();
    let v = call(&hub, &owner(), "org_create", args).await.unwrap();
    let org = v["org_id"].as_str().unwrap().to_string();
    assert!(org.starts_with("org-"), "{org}");
    assert_eq!(
        one::<String>(
            &hub,
            &format!("SELECT role || ':' || name FROM org_memberships WHERE org_id = '{org}'")
        ),
        "org_owner:acme-owner",
        "the named user is the only member; the creator gets none"
    );
    // Task #3448: the default list lets the owner decide approvals.
    let owner_profile = {
        let (org, op) = (org.clone(), op.clone());
        hub.db().read(move |c| ua_tools::people::resolve_person_profile(c, &org, &op)).unwrap()
    };
    assert_eq!(owner_profile, ua_core::Profile::Approver);

    // Task #3096: `org_create` rejects non-org-assignable profiles (`operator`
    // and `acp-session`) in `allowed_profiles`.
    for (slug, reserved) in [("acme-op", "operator"), ("acme-acp", "acp-session")] {
        let err = call(
            &hub,
            &owner(),
            "org_create",
            json!({
                "slug": slug,
                "display_name": "Bad Org",
                "owner_user_id": op,
                "owner_name": "owner-x",
                "allowed_profiles": [reserved, "lead"],
            }),
        )
        .await
        .unwrap_err();
        assert!(
            err.1.contains("invalid argument: allowed_profiles:") && err.1.contains(reserved),
            "org_create must reject {reserved}: {err:?}"
        );
    }
    let ok = call(
        &hub,
        &owner(),
        "org_create",
        json!({
            "slug": "acme-ok",
            "display_name": "Good Org",
            "owner_user_id": op,
            "owner_name": "good-owner",
            "allowed_profiles": ["coordinator", "lead"],
        }),
    )
    .await
    .unwrap();
    assert!(ok["org_id"].as_str().unwrap().starts_with("org-"));
}

/// Regression coverage for #3016 CTO review findings #2, #4, #5, #6, #7, #9, #10:
/// a same-named org member and agent stay isolated across managed agent tokens,
/// memory ownership, delegations, task holds, work proposals, and session
/// profiles, while local anonymous callers keep claiming and releasing tasks.
#[tokio::test]
async fn same_named_member_and_agent_stay_isolated_across_tools() {
    let home = tempfile::tempdir().unwrap();
    let mut c = cfg(home.path());
    c.profiles.insert("builder-1".into(), "coordinator".into());
    let hub = Hub::in_memory(c).unwrap();
    setup(&hub);

    let name = "builder-1";
    let user = add(&hub, name, "member").await;
    // Finding #2: a same-named org member does not block managed agent token
    // issue or rotation; a retired hub-owner tombstone is still refused.
    call(
        &hub,
        &owner(),
        "agent_token_issue",
        json!({ "agent_label": name, "value": "uat_builder-token-initial-0000000001" }),
    )
    .await
    .unwrap();
    call(
        &hub,
        &owner(),
        "agent_token_rotate",
        json!({ "agent_label": name, "new_value": "uat_builder-token-rotated-0000000002" }),
    )
    .await
    .unwrap();
    sql(
        &hub,
        &format!(
            "INSERT INTO users (id, created_at, bootstrap) VALUES ('0190a5b2-0000-7000-8000-0000000d9999', '{AT}', 1); \
             INSERT INTO org_bootstrap (label, user_id, synced_at) \
             VALUES ('retired-boss', '0190a5b2-0000-7000-8000-0000000d9999', '{AT}')"
        ),
    );
    assert_eq!(
        refused(
            &hub,
            &owner(),
            "agent_token_issue",
            json!({ "agent_label": "retired-boss", "value": "uat_retired-boss-token-0000000000001" }),
        )
        .await,
        "human_label_refused"
    );

    let boot_agent = Caller { label: name.into(), kind: ActorKind::Agent, ..owner() };
    call(&hub, &boot_agent, "agent_heartbeat", json!({})).await.unwrap();
    let agent_id: String =
        one(&hub, "SELECT agent_id FROM agents WHERE org_id = 'default' AND label = 'builder-1'");
    let agent = Caller {
        label: name.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        session_key: Some("shared-session".into()),
        principal_kind: Some(PrincipalKind::Agent),
        principal_id: Some(agent_id),
        ..owner()
    };
    let member = Caller {
        profile: Profile::Reviewer,
        session_key: Some("shared-session".into()),
        ..person(DEFAULT_ORG, name, &user)
    };

    // Finding #4: memory save / supersede / delete / restore stay isolated by owner.
    let a_note = call(&hub, &agent, "memory_save", json!({ "content": "agent note", "visibility": "org" }))
        .await
        .unwrap();
    let a_note_id = a_note["id"].as_str().unwrap().to_string();
    assert_eq!(
        refused(&hub, &member, "memory_save", json!({ "id": a_note_id, "content": "clobber" })).await,
        "not_owner"
    );
    assert_eq!(
        refused(&hub, &member, "memory_save", json!({ "content": "supersede", "supersedes": a_note_id }))
            .await,
        "not_owner"
    );
    assert_eq!(refused(&hub, &member, "memory_delete", json!({ "id": a_note_id })).await, "not_owner");

    let p_note = call(&hub, &member, "memory_save", json!({ "content": "person note", "visibility": "org" }))
        .await
        .unwrap();
    let p_note_id = p_note["id"].as_str().unwrap().to_string();
    assert_eq!(
        refused(&hub, &agent, "memory_save", json!({ "id": p_note_id, "content": "clobber" })).await,
        "not_owner"
    );
    assert_eq!(
        refused(&hub, &agent, "memory_save", json!({ "content": "supersede", "supersedes": p_note_id }))
            .await,
        "not_owner"
    );
    assert_eq!(refused(&hub, &agent, "memory_delete", json!({ "id": p_note_id })).await, "not_owner");

    // Finding #5: same-named person cannot hijack an agent's delegation.
    let spec = "## Goal\nVerify principal isolation on delegation transitions.\n\n## Scope\ncrates/ua-tools/src/families/delegation.rs\n\n## Definition of Done\n- Calling delegate_claim as a same-named org member returns agent_identity_required and leaves the delegation status pending.\n\n## TDD\n- Write a failing test where a same-named org member calls delegate_claim, then make it return agent_identity_required.\n\n## Boundaries\n- Do not modify other crates or schema migrations.";
    let del = call(&hub, &owner(), "delegate", json!({ "to_agent": name, "task_spec": spec })).await.unwrap();
    let del_id = del["delegation_id"].as_i64().unwrap();
    assert_eq!(
        refused(&hub, &member, "delegate_claim", json!({ "id": del_id })).await,
        "agent_identity_required"
    );
    assert_eq!(
        refused(
            &hub,
            &member,
            "delegation_manage",
            json!({ "action": "complete", "params": { "id": del_id, "result": "spoof" } }),
        )
        .await,
        "agent_identity_required"
    );
    assert_eq!(
        refused(&hub, &member, "delegate_cancel", json!({ "id": del_id })).await,
        "agent_identity_required"
    );

    // Finding #6: same-named person cannot release an agent's task hold.
    let task = call(&hub, &agent, "task_add", json!({ "title": "hold target" })).await.unwrap();
    let tid = task["id"].as_i64().unwrap();
    call(
        &hub,
        &agent,
        "coordination_manage",
        json!({ "action": "task_hold", "params": { "root_task_id": tid, "mode": "pause", "reason": "agent pause" } }),
    )
    .await
    .unwrap();
    let member_dev = Caller { profile: Profile::Developer, ..member.clone() };
    assert_eq!(
        refused(
            &hub,
            &member_dev,
            "coordination_manage",
            json!({ "action": "task_hold", "params": { "root_task_id": tid, "mode": "resume", "reason": "spoof" } }),
        )
        .await,
        "not_hold_owner"
    );

    // Finding #7: work proposal withdrawal stays isolated between same-named principals.
    let item = json!([{ "title": "item 1", "notes": "n", "priority": "med" }]);
    let a_prop = call(
        &hub,
        &agent,
        "coordination_manage",
        json!({ "action": "work_proposal_file", "params": { "title": "agent prop", "items": item } }),
    )
    .await
    .unwrap();
    let a_pid = a_prop["proposal"]["id"].as_str().unwrap().to_string();
    assert_eq!(
        refused(
            &hub,
            &member,
            "coordination_manage",
            json!({ "action": "work_proposal_withdraw", "params": { "proposal_id": a_pid } }),
        )
        .await,
        "not_proposer"
    );
    let p_prop = call(
        &hub,
        &member,
        "coordination_manage",
        json!({ "action": "work_proposal_file", "params": { "title": "person prop", "items": item } }),
    )
    .await
    .unwrap();
    let p_pid = p_prop["proposal"]["id"].as_str().unwrap().to_string();
    assert_eq!(
        refused(
            &hub,
            &agent,
            "coordination_manage",
            json!({ "action": "work_proposal_withdraw", "params": { "proposal_id": p_pid } }),
        )
        .await,
        "not_proposer"
    );

    // Finding #9: same-named person cannot reset/overwrite agent session profiles
    // and does not see agent `[profiles]` as its default_profile.
    call(&hub, &agent, "profile_activate", json!({ "profile": "research" })).await.unwrap();
    assert_eq!(refused(&hub, &member, "profile_reset", json!({})).await, "profile_not_bindable");
    assert_eq!(
        refused(&hub, &member, "profile_activate", json!({ "profile": "research" })).await,
        "profile_not_bindable"
    );
    assert_eq!(
        ua_tools::sessions::resolve_profile_for(
            &hub,
            DEFAULT_ORG,
            name,
            agent.principal_id.as_deref(),
            Some("shared-session"),
        ),
        Profile::Research
    );
    let st = call(&hub, &member, "profile_status", json!({})).await.unwrap();
    assert_eq!(st["default_profile"], "reviewer", "must not leak agent [profiles] coordinator default");

    // Finding #10: single-org local anonymous caller can claim and release its own task.
    let single_home = tempfile::tempdir().unwrap();
    let single_hub = Hub::in_memory(cfg(single_home.path())).unwrap();
    let anon = Caller::local("local-stdio", Transport::Stdio);
    let t = call(&single_hub, &anon, "task_add", json!({ "title": "local claim" })).await.unwrap();
    let local_tid = t["id"].as_i64().unwrap();
    call(&single_hub, &anon, "task_claim", json!({ "id": local_tid })).await.unwrap();
    call(&single_hub, &anon, "task_update", json!({ "id": local_tid, "release_claim": true })).await.unwrap();
}
