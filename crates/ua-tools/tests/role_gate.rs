//! The membership gate (slice M2c of `docs/identity-migration.md`): every
//! call of a person's Control Center session re-reads its membership before
//! anything runs. An auditor makes only `read_only` calls; in a suspended
//! organization an owner or auditor makes only `read_only` calls and every
//! other role nothing; a membership that no longer holds the session
//! refuses. A caller that is no person session is not gated. Memberships are
//! inserted by SQL (membership administration is M3); every value is fake.

use serde_json::json;
use ua_core::names::PrincipalKind;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, identity::Transport};
use ua_tools::{Hub, builtin_registry};

const AT: &str = "2026-01-01T00:00:00+00:00";
const ORG_B: &str = "org-role-gate-b";
const PERSON: &str = "0190a5b2-0000-7000-8000-0000000f0001";

fn sql(hub: &Hub, text: &str) {
    let text = text.to_string();
    hub.db().write(move |tx| Ok(tx.execute_batch(&text)?)).unwrap();
}

fn person(org: &str, label: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Person,
        profile: Profile::Coordinator,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Ui,
        org_id: org.into(),
        principal_kind: Some(PrincipalKind::User),
        principal_id: Some(PERSON.into()),
        oauth: None,
    }
}

fn hub() -> (Hub, tempfile::TempDir) {
    let home = tempfile::tempdir().unwrap();
    let hub = Hub::in_memory(Config::for_home(home.path())).unwrap();
    sql(
        &hub,
        &format!(
            "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) \
             VALUES ('{ORG_B}', '{ORG_B}', 'B', '[\"reviewer\"]', '{AT}'); \
             INSERT INTO users (id, created_at) VALUES ('{PERSON}', '{AT}'); \
             INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
             VALUES ('{DEFAULT_ORG}', '{PERSON}', 'person-1', 'member', 'operator', '{AT}'), \
                    ('{ORG_B}', '{PERSON}', 'person-1', 'member', 'operator', '{AT}')"
        ),
    );
    (hub, home)
}

fn set_role(hub: &Hub, org: &str, role: &str) {
    sql(
        hub,
        &format!(
            "UPDATE org_memberships SET role = '{role}' WHERE org_id = '{org}' AND user_id = '{PERSON}'"
        ),
    );
}

async fn code(hub: &Hub, caller: &Caller, tool: &str, args: serde_json::Value) -> Option<String> {
    match builtin_registry().call(hub, caller, tool, args).await {
        Ok(_) => None,
        Err(e) => Some(e.reason_code().unwrap_or("other").to_string()),
    }
}

fn add() -> serde_json::Value {
    json!({ "title": "role gate probe" })
}

#[tokio::test]
async fn an_auditor_reads_only_and_every_other_role_reads_and_writes() {
    let (hub, _home) = hub();
    let me = person(DEFAULT_ORG, "person-1");
    for role in ["org_owner", "org_admin", "team_lead", "member"] {
        set_role(&hub, DEFAULT_ORG, role);
        assert_eq!(code(&hub, &me, "task_list", json!({})).await, None, "{role} reads");
        assert_eq!(code(&hub, &me, "task_add", add()).await, None, "{role} writes");
    }
    set_role(&hub, DEFAULT_ORG, "auditor");
    assert_eq!(code(&hub, &me, "task_list", json!({})).await, None, "an auditor reads");
    assert_eq!(code(&hub, &me, "task_add", add()).await.as_deref(), Some("role_read_only"));
}

#[tokio::test]
async fn a_suspended_organization_admits_its_owners_and_auditors_to_read_only() {
    let (hub, _home) = hub();
    let me = person(ORG_B, "person-1");
    sql(&hub, &format!("UPDATE orgs SET status = 'suspended' WHERE id = '{ORG_B}'"));
    for (role, reads) in [("org_owner", true), ("auditor", true), ("org_admin", false), ("member", false)] {
        set_role(&hub, ORG_B, role);
        let read = code(&hub, &me, "task_list", json!({})).await;
        assert_eq!(read.is_none(), reads, "{role} reads: {read:?}");
        if !reads {
            assert_eq!(read.as_deref(), Some("organization_suspended"), "{role}");
        }
        assert_eq!(
            code(&hub, &me, "task_add", add()).await.as_deref(),
            Some("organization_suspended"),
            "{role}"
        );
    }
    // An agent of the suspended organization is refused every tool, as before.
    let agent = Caller {
        kind: ActorKind::Agent,
        principal_kind: None,
        principal_id: None,
        ..person(ORG_B, "builder-1")
    };
    assert_eq!(code(&hub, &agent, "task_list", json!({})).await.as_deref(), Some("organization_suspended"));
}

#[tokio::test]
async fn a_membership_that_no_longer_holds_the_session_refuses() {
    let (hub, _home) = hub();
    // Another name than the membership's, then a removed membership.
    let renamed = person(DEFAULT_ORG, "someone-else");
    assert_eq!(code(&hub, &renamed, "task_list", json!({})).await.as_deref(), Some("membership_required"));
    sql(
        &hub,
        &format!("DELETE FROM org_memberships WHERE org_id = '{DEFAULT_ORG}' AND user_id = '{PERSON}'"),
    );
    let me = person(DEFAULT_ORG, "person-1");
    assert_eq!(code(&hub, &me, "task_list", json!({})).await.as_deref(), Some("membership_required"));
    // A suspended user's session holds nothing anywhere.
    sql(&hub, &format!("UPDATE users SET status = 'suspended' WHERE id = '{PERSON}'"));
    assert_eq!(
        code(&hub, &person(ORG_B, "person-1"), "task_list", json!({})).await.as_deref(),
        Some("membership_required")
    );
}

/// Filing an approval request is a write: an auditor is refused
/// `role_read_only` even when the requested tool only reads, and the refusal
/// does not depend on the requested tool's own classification. A member's
/// request for the same tool passes the gate (it is simply not gated).
#[tokio::test]
async fn an_auditor_files_no_approval_request_even_for_a_read() {
    let (hub, _home) = hub();
    let me = person(DEFAULT_ORG, "person-1");
    let request = |hub: &Hub, me: &Caller| {
        let (hub, me) = (hub.clone(), me.clone());
        async move { builtin_registry().approval_request(&hub, &me, "task_list", json!({})).await }
    };
    set_role(&hub, DEFAULT_ORG, "member");
    assert!(request(&hub, &me).await.is_ok(), "a member's request passes the gate");
    set_role(&hub, DEFAULT_ORG, "auditor");
    let Err(err) = request(&hub, &me).await else { panic!("an auditor's request is refused") };
    assert_eq!(err.reason_code(), Some("role_read_only"));
}
