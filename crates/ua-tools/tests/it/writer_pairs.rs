//! Slice I7a of `docs/identity-migration.md`, condition D1: the writers of
//! the writer-passed `(kind, id)` pairs (open question 14) pass the caller's
//! verified principal, which only the HTTP resolver sets
//! (`Caller::principal_kind` / `principal_id`, from the credential row's own
//! type). A caller without one (anonymous, a person until memberships exist,
//! a legacy credential) writes a `NULL` pair, *not recorded*, and so does a
//! label the caller only claims. The kind never comes from a tool argument.
//!
//! The callers here are built by hand with the principal the resolver would
//! give them (the resolver itself is tested in `ua-server`'s `org_tokens.rs`,
//! `node_session.rs` and `oauth.rs`). Every value is fake.

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, PrincipalKind, Profile, UaError, identity::Transport};
use ua_tools::{Hub, Registry, builtin_registry};

const AGENT: &str = "builder-1";
const PEER: &str = "builder-2";
/// A tool the approval gate parks, so an agent can request an approval.
const GATED: &str = "task_add";

const SPEC: &str = "\
### Objective
Add a CSV export to the report page.

### Scope
- src/report.rs

### Definition of Done
- Calling export on a report with two rows returns a CSV with a header and two lines
- An empty report is refused with an error naming the report id
- Gates: the test suite, lint, format check and CI pass

### TDD Constraints
- Stub: none

### Boundaries
- Do not change the report schema
";

struct T {
    hub: Hub,
    reg: Registry,
    root: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

fn bare(label: &str, kind: ActorKind) -> Caller {
    Caller {
        label: label.into(),
        kind,
        profile: Profile::Coordinator,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Http,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

/// An agent caller as the resolver builds it for a credential bound to `id`.
fn bound(label: &str, id: &str) -> Caller {
    Caller {
        principal_kind: Some(PrincipalKind::Agent),
        principal_id: Some(id.into()),
        ..bare(label, ActorKind::Agent)
    }
}

impl T {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let mut cfg = Config::for_home(dir.path().join("home"));
        cfg.human_identities = vec!["operator".into(), "lead".into()];
        cfg.approval_tools = vec![GATED.into()];
        cfg.vault_path = Some(root.clone());
        Self { hub: Hub::in_memory(cfg).unwrap(), reg: builtin_registry(), root, _dir: dir }
    }

    async fn call(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, who, tool, args).await
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Value {
        match self.call(who, tool, args.clone()).await {
            Ok(v) => v,
            Err(e) => panic!("{}: {tool}({args}) failed: {e:?}", who.label),
        }
    }

    /// Register `label` (a heartbeat gives its row an id) and return the id.
    async fn born(&self, label: &str) -> String {
        self.ok(&bare(label, ActorKind::Agent), "agent_heartbeat", json!({})).await;
        self.text(&format!("SELECT agent_id FROM agents WHERE label = '{label}'")).unwrap()
    }

    fn text(&self, sql: &str) -> Option<String> {
        let sql = sql.to_string();
        self.hub.db().read(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?)).unwrap()
    }

    /// `(kind, id)` of the first row `sql` selects.
    fn pair(&self, sql: &str) -> (Option<String>, Option<String>) {
        let sql = sql.to_string();
        self.hub.db().read(move |c| Ok(c.query_row(&sql, [], |r| Ok((r.get(0)?, r.get(1)?)))?)).unwrap()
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
}

fn agent_pair(id: &str) -> (Option<String>, Option<String>) {
    (Some("agent".into()), Some(id.into()))
}

const NONE: (Option<String>, Option<String>) = (None, None);

#[tokio::test]
async fn each_writer_records_the_callers_verified_pair_and_never_a_claimed_one() {
    let t = T::new();
    let a = t.born(AGENT).await;
    t.born(PEER).await;
    let me = bound(AGENT, &a);
    let anon = Caller::local("someone-local", Transport::Stdio);

    // A note's author.
    t.ok(&me, "memory_save", json!({ "title": "t", "content": "verified note" })).await;
    t.ok(&anon, "memory_save", json!({ "title": "t", "content": "claimed note", "author": PEER })).await;
    assert_eq!(t.text("SELECT author_id FROM memory WHERE content = 'verified note'"), Some(a.clone()));
    assert_eq!(
        t.text("SELECT author_id FROM memory WHERE content = 'claimed note'"),
        None,
        "a claim gets no id"
    );

    // A message's sender.
    t.ok(&me, "message_send", json!({ "to_agent": PEER, "act": "inform", "body": "hello" })).await;
    assert_eq!(t.pair("SELECT sender_kind, sender_id FROM message_index"), agent_pair(&a));

    // A delegation's sender.
    t.ok(&me, "delegate", json!({ "task_spec": SPEC, "to_agent": PEER })).await;
    assert_eq!(t.text("SELECT from_agent_id FROM delegations"), Some(a.clone()));

    // A notification (no webhook: the row records the attempt) and a batch.
    t.ok(&me, "notify", json!({ "message": "ping" })).await;
    assert_eq!(t.pair("SELECT agent_kind, agent_id FROM notify_outbox"), agent_pair(&a));
    t.ok(&me, "batch_notify", json!({ "messages": ["one"], "category": "audit" })).await;
    t.ok(&anon, "batch_notify", json!({ "messages": ["two"], "category": "audit", "agent": PEER })).await;
    assert_eq!(
        t.pair("SELECT agent_kind, agent_id FROM pending_notifications WHERE message = 'one'"),
        agent_pair(&a)
    );
    assert_eq!(t.pair("SELECT agent_kind, agent_id FROM pending_notifications WHERE message = 'two'"), NONE);

    // An approval: the requester's pair, then the resolver's own (the
    // requester withdrawing it), never the other one's.
    let UaError::ApprovalRequired { approval_id, .. } =
        t.call(&me, GATED, json!({ "title": "gated" })).await.unwrap_err()
    else {
        panic!("{GATED} is gated");
    };
    let q = format!("FROM approvals WHERE id = {approval_id}");
    assert_eq!(t.pair(&format!("SELECT requested_by_kind, requested_by_id {q}")), agent_pair(&a));
    assert_eq!(t.pair(&format!("SELECT resolved_by_kind, resolved_by_id {q}")), NONE);
    t.ok(&me, "approval_resolve", json!({ "id": approval_id, "decision": "deny" })).await;
    assert_eq!(t.pair(&format!("SELECT resolved_by_kind, resolved_by_id {q}")), agent_pair(&a));
    // A person resolves with no pair until memberships exist (M1).
    let UaError::ApprovalRequired { approval_id, .. } =
        t.call(&me, GATED, json!({ "title": "gated again" })).await.unwrap_err()
    else {
        panic!("{GATED} is gated");
    };
    t.ok(
        &bare("operator", ActorKind::Human),
        "approval_resolve",
        json!({ "id": approval_id, "decision": "approve" }),
    )
    .await;
    let q = format!("FROM approvals WHERE id = {approval_id}");
    assert_eq!(t.text(&format!("SELECT resolved_by {q}")), Some("operator".into()));
    assert_eq!(t.pair(&format!("SELECT resolved_by_kind, resolved_by_id {q}")), NONE);
    assert_eq!(t.pair(&format!("SELECT requested_by_kind, requested_by_id {q}")), agent_pair(&a));

    // An unverified caller's request records no pair.
    let UaError::ApprovalRequired { approval_id, .. } =
        t.call(&anon, GATED, json!({ "title": "anonymous" })).await.unwrap_err()
    else {
        panic!("{GATED} is gated");
    };
    assert_eq!(
        t.pair(&format!("SELECT requested_by_kind, requested_by_id FROM approvals WHERE id = {approval_id}")),
        NONE
    );
}

/// Hub #2856 N2: a vault ingest re-mark by another principal records that
/// principal's pair instead of being refused, and an anonymous claim records
/// a `NULL` pair.
#[tokio::test]
async fn a_vault_re_mark_by_another_principal_updates_the_pair() {
    let t = T::new();
    let (a, b) = (t.born(AGENT).await, t.born(PEER).await);
    let note = t.root.join("Inbox/idea.md");
    std::fs::create_dir_all(note.parent().unwrap()).unwrap();
    std::fs::write(&note, "an idea\n").unwrap();
    let mark = json!({ "path": "Inbox/idea.md", "mark": true });
    let row = || t.pair("SELECT agent_kind, agent_id FROM vault_ingest_ledger");
    t.ok(&bound(AGENT, &a), "vault_ingest_status", mark.clone()).await;
    assert_eq!(row(), agent_pair(&a));
    t.ok(&bound(PEER, &b), "vault_ingest_status", mark.clone()).await;
    assert_eq!(row(), agent_pair(&b), "another principal's re-mark is recorded, not refused");
    assert_eq!(t.text("SELECT agent FROM vault_ingest_ledger"), Some(PEER.into()));
    let anon = Caller::local("someone-local", Transport::Stdio);
    t.ok(
        &anon,
        "vault_ingest_status",
        json!({ "path": "Inbox/idea.md", "mark": true, "agent": "curator-1" }),
    )
    .await;
    assert_eq!(row(), NONE, "an anonymous claim writes a NULL pair");
    assert_eq!(t.text("SELECT agent FROM vault_ingest_ledger"), Some("curator-1".into()));
}

/// The kind is never a tool argument: no writer takes one, and a request
/// naming one is refused as an unknown argument before anything is written.
#[tokio::test]
async fn a_principal_kind_or_id_in_the_arguments_is_refused() {
    let t = T::new();
    let a = t.born(AGENT).await;
    let anon = Caller::local("someone-local", Transport::Stdio);
    for extra in
        [json!({ "principal_kind": "agent" }), json!({ "principal_id": a }), json!({ "author_id": a })]
    {
        let mut args = json!({ "title": "t", "content": "forged" });
        args.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        let e = t.call(&anon, "memory_save", args.clone()).await.unwrap_err();
        assert_eq!(e.code(), "invalid_argument", "{args}: {e}");
    }
    assert_eq!(t.text("SELECT COUNT(*) || '' FROM memory"), Some("0".into()));
}

/// The registry's `update_role` rewrites `added_by`, so it rewrites the
/// pair in the same statement: a re-grant succeeds where the previous
/// actor's pair is set, including after that actor was renamed (a rename by
/// SQL strands a set pair, *As built for I5d*), and the new actor's pair
/// (here a person's: `NULL`) replaces it.
#[tokio::test]
async fn a_re_grant_rewrites_added_by_and_its_pair_together() {
    let t = T::new();
    let b = t.born(PEER).await;
    let operator = bare("operator", ActorKind::Human);
    let grant = |role: &str| json!({ "label": AGENT, "role": role });
    let register = |args: Value| {
        let (t, operator) = (&t, operator.clone());
        async move {
            let UaError::ApprovalRequired { approval_id, .. } =
                t.call(&operator, "org_role_register", args.clone()).await.unwrap_err()
            else {
                panic!("a role grant is always gated");
            };
            t.ok(
                &bare("lead", ActorKind::Human),
                "approval_resolve",
                json!({ "id": approval_id, "decision": "approve" }),
            )
            .await;
            t.ok(&operator, "org_role_register", args).await
        }
    };
    register(grant("member")).await;
    let row = || t.pair("SELECT added_by_kind, added_by_id FROM org_role_grants");
    assert_eq!(row(), NONE, "a person's grant records no pair before memberships exist");
    // An agent actor's pair, as an agent operator's re-grant would record it.
    t.sql(&format!(
        "UPDATE org_role_grants SET added_by = '{PEER}', added_by_kind = 'agent', added_by_id = '{b}'"
    ))
    .unwrap();
    // The actor is renamed by SQL: its pair is now stale beside the old label.
    t.sql(&format!("UPDATE agents SET label = 'builder-2-renamed' WHERE agent_id = '{b}'")).unwrap();
    let e = t.sql("UPDATE org_role_grants SET added_by = added_by").unwrap_err();
    assert!(e.contains("added_by_id"), "a write that keeps the stale pair is refused: {e}");
    register(grant("org_admin")).await;
    assert_eq!(t.text("SELECT added_by FROM org_role_grants"), Some("operator".into()));
    assert_eq!(row(), NONE, "the re-grant cleared the stale pair with the label");

    // Through the registry directly, an agent actor's pair is written.
    let c = t.born("builder-3").await;
    let pair = (Some("agent"), Some(c.as_str()));
    t.hub
        .db()
        .write(move |tx| {
            ua_org::register_role_by(
                tx,
                ua_core::DEFAULT_ORG,
                ua_org::RegisterRole { label: AGENT.into(), role: "member".into() },
                None,
                "builder-3",
                pair,
            )?;
            Ok(())
        })
        .unwrap();
    assert_eq!(row(), agent_pair(&c));
}

/// Architecture read on #213: a profile binding round-trips by principal id.
/// `bind` writes no pair; the dual-write fill trigger gives the row its
/// `('agent', id)` from `identity` (which is why
/// `session_profiles.identity>principal_id@principal` must not become
/// `:passed`). A resolver given that id reads the lower profile, through a
/// rename by SQL too, and a reset by the id clears it.
#[tokio::test]
async fn a_profile_binding_round_trips_by_principal_id() {
    use ua_core::Profile::{Developer, Research};
    use ua_tools::sessions::resolve_profile_for;
    let t = T::new();
    let a = t.born(AGENT).await;
    let me = Caller { session_key: Some("s1".into()), ..bound(AGENT, &a) };
    t.ok(&me, "profile_activate", json!({ "profile": "research" })).await;
    assert_eq!(t.pair("SELECT principal_kind, principal_id FROM session_profiles"), agent_pair(&a));
    let org = ua_core::DEFAULT_ORG;
    assert_eq!(resolve_profile_for(&t.hub, org, AGENT, Some(&a), Some("s1")), Research);
    assert_eq!(
        resolve_profile_for(&t.hub, org, AGENT, Some(&a), Some("other")),
        Developer,
        "another session"
    );

    // Renamed by SQL: the id still finds the binding; the new label alone does not.
    let renamed = "builder-1-renamed";
    t.sql(&format!("UPDATE agents SET label = '{renamed}' WHERE agent_id = '{a}'")).unwrap();
    assert_eq!(resolve_profile_for(&t.hub, org, renamed, Some(&a), Some("s1")), Research);
    assert_eq!(resolve_profile_for(&t.hub, org, renamed, None, Some("s1")), Developer);

    // A reset by the id clears the binding written under the old label.
    let me = Caller { label: renamed.into(), ..me };
    t.ok(&me, "profile_reset", json!({})).await;
    assert_eq!(t.text("SELECT COUNT(*) || '' FROM session_profiles"), Some("0".into()));
    assert_eq!(resolve_profile_for(&t.hub, org, renamed, Some(&a), Some("s1")), Developer);
}
