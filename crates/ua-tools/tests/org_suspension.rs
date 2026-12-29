//! Organization suspension (slice M7 of `docs/identity-migration.md`; §4 row
//! 10), through the registry on a real store: a hub owner suspends and
//! reactivates another organization; while it is suspended its agents and
//! its admins and members are refused `organization_suspended`, its owners
//! and auditors make read calls only, and the default organization works on;
//! nobody else may suspend, and the default organization cannot be
//! suspended; a suspension keeps sessions and agent tokens (refused, not
//! revoked), so reactivation restores them; each change is one event on the
//! suspended organization's own ledger. The hub's scheduled work skipping a
//! suspended organization is tested where each job lives (for example
//! `routines_tenant::suspended_orgs_are_skipped_by_tick_and_release_queued`).
//! Every value is fake.

use serde_json::{Value, json};
use ua_core::names::PrincipalKind;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, identity::Transport};
use ua_tools::{Hub, builtin_registry};

const AT: &str = "2026-01-01T00:00:00+00:00";
const LATER: &str = "2999-01-01T00:00:00+00:00";
const ORG_B: &str = "org-suspend-b";
const B_OWNER: &str = "0190a5b2-0000-7000-8000-0000000e0001";
const B_ADMIN: &str = "0190a5b2-0000-7000-8000-0000000e0002";
const B_AUDITOR: &str = "0190a5b2-0000-7000-8000-0000000e0003";
const B_MEMBER: &str = "0190a5b2-0000-7000-8000-0000000e0004";

fn hub() -> (Hub, tempfile::TempDir) {
    hub_at(None)
}

/// A hub whose clock is fixed at `clock` (the wall clock when `None`).
fn hub_at(clock: Option<&str>) -> (Hub, tempfile::TempDir) {
    let home = tempfile::tempdir().unwrap();
    let mut cfg = Config { human_identities: vec!["operator".into()], ..Config::for_home(home.path()) };
    if let Some(at) = clock {
        cfg.clock = ua_core::time::Clock::fixed(at).unwrap();
    }
    let hub = Hub::in_memory(cfg).unwrap();
    ua_tools::people::bootstrap(&hub).unwrap();
    let mut seed = format!(
        "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) \
         VALUES ('{ORG_B}', '{ORG_B}', 'B', '[\"reviewer\"]', '{AT}');"
    );
    for (user, name, role) in [
        (B_OWNER, "b-owner", "org_owner"),
        (B_ADMIN, "b-admin", "org_admin"),
        (B_AUDITOR, "b-auditor", "auditor"),
        (B_MEMBER, "b-member", "member"),
    ] {
        seed.push_str(&format!(
            "INSERT INTO users (id, created_at) VALUES ('{user}', '{AT}'); \
             INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
             VALUES ('{ORG_B}', '{user}', '{name}', '{role}', 'operator', '{AT}');"
        ));
    }
    sql(&hub, &seed);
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

/// The configured hub owner, signed in by bearer token.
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

fn agent(label: &str, org: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        session_key: Some(format!("{label}-s")),
        transport: Transport::Mcp,
        org_id: org.into(),
        ..owner()
    }
}

/// A person's Control Center session in B.
fn person(label: &str, user: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Person,
        org_id: ORG_B.into(),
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

async fn refused(hub: &Hub, caller: &Caller, tool: &str, args: Value) -> (String, String) {
    match call(hub, caller, tool, args.clone()).await {
        Ok(v) => panic!("{} {tool} {args} was not refused: {v}", caller.label),
        Err(e) => e,
    }
}

fn status_events(hub: &Hub) -> Vec<(String, Value)> {
    hub.db()
        .read(|c| {
            let mut s = c.prepare(
                "SELECT org_id, payload FROM event_log WHERE channel = 'agent.org.status' ORDER BY seq",
            )?;
            let rows = s.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        })
        .unwrap()
        .into_iter()
        .map(|(org, p)| (org, serde_json::from_str(&p).unwrap()))
        .collect()
}

/// A read and a write each caller might make.
const READ: (&str, fn() -> Value) = ("task_list", || json!({}));
const WRITE: (&str, fn() -> Value) = ("task_add", || json!({ "title": "suspension probe" }));

#[tokio::test]
async fn a_suspended_organization_is_refused_except_its_owners_and_auditors_reads() {
    let (hub, _home) = hub();
    let b_agent = agent("builder", ORG_B);
    let a_agent = agent("builder", DEFAULT_ORG);
    let (b_owner, b_admin) = (person("b-owner", B_OWNER), person("b-admin", B_ADMIN));
    let (b_auditor, b_member) = (person("b-auditor", B_AUDITOR), person("b-member", B_MEMBER));
    for who in [&b_agent, &a_agent, &b_owner, &b_admin, &b_auditor, &b_member] {
        call(&hub, who, READ.0, READ.1())
            .await
            .unwrap_or_else(|e| panic!("{} reads while active: {e:?}", who.label));
    }

    let v = call(&hub, &owner(), "org_suspend", json!({ "org_id": ORG_B, "reason": "billing hold" }))
        .await
        .unwrap();
    assert_eq!(
        (v["action"].as_str(), v["old_status"].as_str(), v["status"].as_str(), v["reason"].as_str()),
        (Some("suspend"), Some("active"), Some("suspended"), Some("billing hold")),
        "{v}"
    );
    assert_eq!(one::<String>(&hub, &format!("SELECT status FROM orgs WHERE id = '{ORG_B}'")), "suspended");

    // Agents, admins and members of B: nothing, read or write.
    for who in [&b_agent, &b_admin, &b_member] {
        for (tool, args) in [READ, WRITE] {
            let (code, msg) = refused(&hub, who, tool, args()).await;
            assert_eq!(code, "organization_suspended", "{} {tool}: {msg}", who.label);
        }
    }
    // Owners and auditors of B: reads only.
    for who in [&b_owner, &b_auditor] {
        call(&hub, who, READ.0, READ.1()).await.unwrap_or_else(|e| panic!("{} reads: {e:?}", who.label));
        let (code, msg) = refused(&hub, who, WRITE.0, WRITE.1()).await;
        assert_eq!(code, "organization_suspended", "{}: {msg}", who.label);
    }
    // The identically named agent of the default organization works on.
    call(&hub, &a_agent, READ.0, READ.1()).await.unwrap();
    call(&hub, &a_agent, WRITE.0, WRITE.1()).await.unwrap();

    // Suspending again changes nothing and records nothing.
    let again = call(&hub, &owner(), "org_suspend", json!({ "org_id": ORG_B })).await.unwrap();
    assert_eq!(again["changed"], false, "{again}");

    let v = call(&hub, &owner(), "org_reactivate", json!({ "org_id": ORG_B })).await.unwrap();
    assert_eq!((v["old_status"].as_str(), v["status"].as_str()), (Some("suspended"), Some("active")), "{v}");
    for who in [&b_agent, &b_admin, &b_member] {
        call(&hub, who, WRITE.0, WRITE.1())
            .await
            .unwrap_or_else(|e| panic!("{} writes again: {e:?}", who.label));
    }
    let again = call(&hub, &owner(), "org_reactivate", json!({ "org_id": ORG_B })).await.unwrap();
    assert_eq!(again["changed"], false, "{again}");

    // One event per change, on B's own ledger, naming the ids and the actor.
    let events = status_events(&hub);
    let summary: Vec<(&str, &str, &str)> = events
        .iter()
        .map(|(org, e)| (org.as_str(), e["action"].as_str().unwrap(), e["by"].as_str().unwrap()))
        .collect();
    assert_eq!(summary, [(ORG_B, "suspend", "operator"), (ORG_B, "reactivate", "operator")]);
    assert!(events.iter().all(|(_, e)| e["org_id"] == ORG_B), "{events:?}");
}

#[tokio::test]
async fn only_a_hub_owner_suspends_and_never_the_default_organization() {
    let (hub, _home) = hub();
    for who in [
        person("b-owner", B_OWNER),
        person("b-admin", B_ADMIN),
        agent("builder", ORG_B),
        agent("fleet", DEFAULT_ORG),
    ] {
        for tool in ["org_suspend", "org_reactivate"] {
            let (code, msg) = refused(&hub, &who, tool, json!({ "org_id": ORG_B })).await;
            assert_eq!(code, "hub_owner_required", "{} {tool}: {msg}", who.label);
        }
    }
    for tool in ["org_suspend", "org_reactivate"] {
        let (code, msg) = refused(&hub, &owner(), tool, json!({ "org_id": DEFAULT_ORG })).await;
        assert_eq!(code, "default_organization", "{tool}: {msg}");
        let (code, msg) = refused(&hub, &owner(), tool, json!({ "org_id": " default " })).await;
        assert_eq!(code, "default_organization", "{tool}, padded: {msg}");
        let (_, msg) = refused(&hub, &owner(), tool, json!({ "org_id": "org-nowhere" })).await;
        assert!(msg.contains("no organization"), "{tool}: {msg}");
    }
    let (_, msg) =
        refused(&hub, &owner(), "org_suspend", json!({ "org_id": ORG_B, "reason": "x".repeat(501) })).await;
    assert!(msg.contains("at most 500"), "{msg}");

    assert!(status_events(&hub).is_empty(), "a refusal records nothing");
    assert_eq!(one::<String>(&hub, &format!("SELECT status FROM orgs WHERE id = '{ORG_B}'")), "active");
    assert_eq!(one::<String>(&hub, "SELECT status FROM orgs WHERE id = 'default'"), "active");
}

#[tokio::test]
async fn a_suspension_keeps_sessions_and_agent_tokens_for_reactivation() {
    let (hub, _home) = hub();
    sql(
        &hub,
        &format!(
            "INSERT INTO ui_sessions (org_id, id_hash, label, csrf, method, created_at, expires_at, user_id) VALUES \
             ('{ORG_B}', 'sess-b', 'b-member', 'c', 'link', '{AT}', '{LATER}', '{B_MEMBER}'), \
             ('{ORG_B}', 'sess-old', 'b-admin', 'c', 'link', '{AT}', '{AT}', '{B_ADMIN}'); \
             INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at) \
             VALUES ('{ORG_B}', 'builder', 'hash-b', '{AT}');"
        ),
    );
    let v = call(&hub, &owner(), "org_suspend", json!({ "org_id": ORG_B })).await.unwrap();
    assert_eq!(
        (v["sessions_kept"].as_i64(), v["agent_tokens_kept"].as_i64()),
        (Some(1), Some(1)),
        "the live session and the active token, not the expired session: {v}"
    );
    assert_eq!(one::<i64>(&hub, "SELECT revoked_at IS NULL FROM ui_sessions WHERE id_hash = 'sess-b'"), 1);
    assert_eq!(one::<String>(&hub, "SELECT status FROM agent_tokens WHERE token_hash = 'hash-b'"), "active");

    call(&hub, &owner(), "org_reactivate", json!({ "org_id": ORG_B })).await.unwrap();
    assert_eq!(one::<i64>(&hub, "SELECT revoked_at IS NULL FROM ui_sessions WHERE id_hash = 'sess-b'"), 1);
    call(&hub, &person("b-member", B_MEMBER), WRITE.0, WRITE.1()).await.unwrap();
}

/// The kept-session count is judged on the hub clock (`Config::clock`), not
/// the process's wall clock: on a clock fixed before `AT`, a session that
/// expires at `AT` is still live and counts.
#[tokio::test]
async fn the_kept_sessions_are_counted_on_the_hub_clock() {
    let (hub, _home) = hub_at(Some("2025-06-01T00:00:00+00:00"));
    sql(
        &hub,
        &format!(
            "INSERT INTO ui_sessions (org_id, id_hash, label, csrf, method, created_at, expires_at, user_id) VALUES \
             ('{ORG_B}', 'sess-b', 'b-member', 'c', 'link', '2025-01-01T00:00:00+00:00', '{LATER}', '{B_MEMBER}'), \
             ('{ORG_B}', 'sess-at', 'b-admin', 'c', 'link', '2025-01-01T00:00:00+00:00', '{AT}', '{B_ADMIN}');"
        ),
    );
    let v = call(&hub, &owner(), "org_suspend", json!({ "org_id": ORG_B })).await.unwrap();
    assert_eq!(v["sessions_kept"].as_i64(), Some(2), "both are live on the hub clock: {v}");
}

/// A run already executing ends when its organization is suspended: it is
/// cancelled at once with `organization_suspended`, terminal, and is not
/// retried or revived by reactivation; a finished run is untouched. The hub
/// owner reads the suspension on B's ledger from the default organization.
#[tokio::test]
async fn a_suspension_ends_the_organizations_live_runs_for_good() {
    let (hub, _home) = hub();
    sql(
        &hub,
        &format!(
            "INSERT INTO tasks (org_id, id, title, created_at, updated_at) VALUES ('{ORG_B}', 901, 'b work', '{AT}', '{AT}'); \
             INSERT INTO dispatch_runs (org_id, run_id, task_id, agent_label, state, actor, created_at, updated_at) VALUES \
             ('{ORG_B}', 'run-b-live-0001', 901, 'builder', 'running', 'lead', '{AT}', '{AT}'), \
             ('{ORG_B}', 'run-b-done-0001', 901, 'builder', 'finished', 'lead', '{AT}', '{AT}');"
        ),
    );
    let v = call(&hub, &owner(), "org_suspend", json!({ "org_id": ORG_B, "reason": "incident 7" }))
        .await
        .unwrap();
    let stopped = v["runs_stopped"].as_array().unwrap_or_else(|| panic!("no runs_stopped: {v}"));
    assert_eq!(stopped.len(), 1, "only the live run: {v}");
    assert_eq!(stopped[0]["run_id"], "run-b-live-0001");
    let run = |id: &str| {
        one::<String>(
            &hub,
            &format!(
                "SELECT state || '|' || COALESCE(failure_reason, '') FROM dispatch_runs WHERE run_id = '{id}'"
            ),
        )
    };
    assert_eq!(run("run-b-live-0001"), "cancelled|organization_suspended: incident 7");
    assert_eq!(run("run-b-done-0001"), "finished|");

    // A repeat suspension writes nothing and finds nothing left to stop.
    let again = call(&hub, &owner(), "org_suspend", json!({ "org_id": ORG_B })).await.unwrap();
    assert_eq!((again["changed"].as_bool(), again["runs_stopped"].clone()), (Some(false), json!([])));

    // A run that is live after the first stop (it went live in the window)
    // is ended by a repeat suspension: dispatch_cancel refuses inside a
    // suspended organization, so the repeat is the way to stop it.
    sql(
        &hub,
        &format!(
            "INSERT INTO dispatch_runs (org_id, run_id, task_id, agent_label, state, actor, created_at, updated_at) VALUES \
             ('{ORG_B}', 'run-b-late-0001', 901, 'builder', 'running', 'lead', '{AT}', '{AT}');"
        ),
    );
    let late = call(&hub, &owner(), "org_suspend", json!({ "org_id": ORG_B })).await.unwrap();
    assert_eq!(late["changed"].as_bool(), Some(false), "{late}");
    assert_eq!(late["runs_stopped"][0]["run_id"], "run-b-late-0001", "{late}");
    assert!(late.get("runs_stopped_error").is_none(), "{late}");
    assert_eq!(run("run-b-late-0001"), "cancelled|organization_suspended");

    // Reactivation revives nothing.
    call(&hub, &owner(), "org_reactivate", json!({ "org_id": ORG_B })).await.unwrap();
    assert_eq!(run("run-b-live-0001"), "cancelled|organization_suspended: incident 7", "not retried");

    // The hub owner, in the default organization, reads B's status events.
    let q =
        call(&hub, &owner(), "event_log_query", json!({ "channels": ["agent.org.status"] })).await.unwrap();
    let orgs: Vec<_> =
        q["events"].as_array().unwrap().iter().map(|e| e["payload"]["org_id"].clone()).collect();
    assert_eq!(orgs, vec![json!(ORG_B), json!(ORG_B)], "{q}");
}
