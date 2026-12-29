//! The two-organization negative matrix (`docs/identity-migration.md` §4,
//! the design's §10 checks): one test per row a slice has built. A and B are
//! organizations on a test home, never a serving store; A is the default
//! organization and B is created at the storage level, as no tool creates one
//! yet. Rows that are not built have no test here and are not claimed to
//! pass. Every value here is fake.
//!
//! - Rows 1, 3, 15 and 17 (slice I9): the same label in A and in B.
//! - Row 8 (slices I7b, I7c): forget `agent-1` in A, then register the label
//!   again.

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, PrincipalKind, Profile, UaError, identity::Transport};
use ua_tools::{Hub, Registry, builtin_registry};

const ORG_A: &str = DEFAULT_ORG;
const ORG_B: &str = "org-b";
/// The label forgotten and registered again in A.
const AGENT: &str = "agent-1";
/// The name the forgotten agent held before it was renamed to `AGENT`.
const EARLIER: &str = "agent-0";
/// Another agent of A, which delegates to `AGENT`.
const PEER: &str = "agent-2";
/// An agent of B, whose rows A's forget must never reach.
const B_AGENT: &str = "agent-b-1";
/// Fake managed token values (never real credentials).
const OLD_TOKEN: &str = "old-token-value-not-real-0123456789abcdef";
const B_TOKEN: &str = "b-token-value-not-real-0123456789abcdef";
/// The forgotten agent's node, retired before the forget.
const NODE: &str = "node-1";
/// The tool the approval gate holds in these tests.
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

fn caller(label: &str, kind: ActorKind, profile: Profile, org: &str) -> Caller {
    Caller {
        label: label.into(),
        kind,
        profile,
        enforce_profile: kind == ActorKind::Agent,
        session_key: Some(format!("{label}-s")),
        transport: Transport::Mcp,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn agent(label: &str, org: &str) -> Caller {
    caller(label, ActorKind::Agent, Profile::Coordinator, org)
}

/// `agent` with the verified principal an agent credential bound to `id`
/// gives it (slice I7a).
fn verified(label: &str, org: &str, id: &str) -> Caller {
    Caller { principal_kind: Some(PrincipalKind::Agent), principal_id: Some(id.into()), ..agent(label, org) }
}

fn operator() -> Caller {
    caller("operator", ActorKind::Human, Profile::Operator, ORG_A)
}

struct H {
    hub: Hub,
    reg: Registry,
    _dir: tempfile::TempDir,
}

impl H {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().join("home"));
        cfg.human_identities = vec!["operator".into(), "lead".into()];
        cfg.lifecycle_operators = Some(vec!["operator".into()]);
        cfg.approval_tools = vec![GATED.into()];
        let hub = Hub::in_memory(cfg).unwrap();
        hub.db()
            .write(|tx| {
                tx.execute(
                    "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at)
                     VALUES (?1, ?1, 'Org B', 'active', '[\"developer\",\"coordinator\"]',
                             '2026-01-01T00:00:00+00:00')",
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
            Err(e) => panic!("{}/{}: {tool}({args}) failed: {e:?}", who.org_id, who.label),
        }
    }

    async fn manage(&self, who: &Caller, action: &str, params: Value) -> Value {
        self.ok(who, "coordination_manage", json!({ "action": action, "params": params })).await
    }

    fn count(&self, sql: &str) -> i64 {
        let sql = sql.to_string();
        self.hub.db().read(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?)).unwrap()
    }

    fn text(&self, sql: &str) -> String {
        let sql = sql.to_string();
        self.hub.db().read(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?)).unwrap()
    }

    fn sql(&self, sql: &str) {
        let sql = sql.to_string();
        self.hub
            .db()
            .write(move |tx| {
                tx.execute_batch(&sql)?;
                Ok(())
            })
            .unwrap();
    }

    fn agent_id(&self, org: &str, label: &str) -> String {
        self.text(&format!("SELECT agent_id FROM agents WHERE org_id = '{org}' AND label = '{label}'"))
    }

    /// The agent a managed token value resolves to, if any.
    fn token_holder(&self, value: &str) -> Option<(String, Option<String>)> {
        use ua_tools::families::agents::Reserved;
        use ua_tools::families::tokens::resolve_managed_token;
        let reserved = Reserved::of(self.hub.cfg());
        let value = value.to_string();
        self.hub
            .db()
            .read(move |c| resolve_managed_token(c, &reserved, &value))
            .unwrap()
            .map(|s| (s.label, s.agent_id))
    }

    /// A session credential and an OAuth sign-in for `label` in `org`, by
    /// SQL (minting either through its own path needs a node work item or an
    /// OAuth client, which this row does not test). Both get their agent's id
    /// from the label as they are written (slice I5a's dual-write).
    fn credentials(&self, org: &str, label: &str, tag: &str) {
        self.sql(&format!(
            "INSERT INTO session_credentials (org_id, credential_id, token_sha256, agent_label, node, item_id,
                 attempt, tools_json, issued_by, issued_at, idle_expires_at, expires_at)
             VALUES ('{org}', 'cred-{tag}', 'cred-hash-{tag}', '{label}', 'node-{tag}', 'nd-{tag}', 1, '[]',
                     'operator', 't0', '2999-01-01T00:00:00+00:00', '2999-01-01T00:00:00+00:00');
             INSERT INTO oauth_grants (org_id, family_id, client_id, client_name, subject, approved_by,
                 grant_type, scope, resource, created_at)
             VALUES ('{org}', 'grant-{tag}', 'client-{tag}', 'Client', '{label}', 'operator',
                     'authorization_code', 'mcp', 'https://hub.example.com/mcp', 't0');"
        ));
    }
}

/// §10 rows 1, 3, 15 and 17 (slice I9): `agent-1` registers in A and in B, as
/// two principals. Each one's token resolves to its own agent; a pause,
/// retire and forget in A leave B's agent, its credentials and its work alone;
/// and hub recovery reaches B's agent by its id only.
#[tokio::test]
async fn rows_1_3_15_and_17_the_same_label_is_two_agents() {
    let h = H::new();
    let op = operator();
    let (a, b) = (agent(AGENT, ORG_A), agent(AGENT, ORG_B));
    for who in [&a, &b] {
        h.ok(who, "agent_heartbeat", json!({})).await;
        h.ok(who, "session_start", json!({ "kind": "interactive" })).await;
        h.ok(who, "profile_activate", json!({ "profile": "developer" })).await;
    }
    let (x, y) = (h.agent_id(ORG_A, AGENT), h.agent_id(ORG_B, AGENT));
    assert_ne!(x, y);
    h.ok(&op, "agent_token_issue", json!({ "agent_label": AGENT, "value": OLD_TOKEN })).await;
    h.ok(
        &caller("operator-b", ActorKind::Human, Profile::Operator, ORG_B),
        "agent_token_issue",
        json!({ "agent_label": AGENT, "value": B_TOKEN }),
    )
    .await;
    h.credentials(ORG_A, AGENT, "a");
    h.credentials(ORG_B, AGENT, "b");
    let holder = |id: &str| Some((AGENT.to_string(), Some(id.to_string())));
    assert_eq!((h.token_holder(OLD_TOKEN), h.token_holder(B_TOKEN)), (holder(&x), holder(&y)));
    h.sql(&format!(
        "INSERT INTO tasks (org_id, id, title, status, claimed_by, created_at, updated_at) VALUES
             ('{ORG_B}', 91, 'B work', 'doing', '{AGENT}', 't0', 't0'),
             ('{ORG_B}', 92, 'B next', 'open', NULL, 't0', 't0'),
             ('{ORG_A}', 93, 'A next', 'open', NULL, 't0', 't0');"
    ));
    // Everything the hub keeps of B's agent.
    let of_b = || {
        h.text(&format!(
            "SELECT (SELECT group_concat(agent_id || label || updated_at) FROM agents WHERE org_id = '{ORG_B}')
                 || (SELECT group_concat(agent_id || status) FROM agent_sessions WHERE org_id = '{ORG_B}')
                 || (SELECT group_concat(status) FROM agent_tokens WHERE org_id = '{ORG_B}')
                 || (SELECT COUNT(*) FROM session_profiles WHERE org_id = '{ORG_B}')
                 || (SELECT COUNT(*) FROM agent_lifecycle WHERE org_id = '{ORG_B}')
                 || (SELECT COUNT(*) FROM session_credentials WHERE org_id = '{ORG_B}' AND revoked_at IS NULL)
                 || (SELECT COUNT(*) FROM oauth_grants WHERE org_id = '{ORG_B}' AND revoked_at IS NULL)
                 || (SELECT status || claimed_by FROM tasks WHERE id = 91)"
        ))
    };
    let before = of_b();

    // B's doing claim neither holds up A's retire nor is released by it.
    for (action, state) in [("agent_pause", "paused"), ("agent_retire", "retired")] {
        h.manage(&op, action, json!({ "agent": AGENT, "reason": "x" })).await;
        assert_eq!(h.manage(&a, "agent_state", json!({ "agent": AGENT })).await["state"], state);
        assert_eq!(h.manage(&b, "agent_state", json!({ "agent": AGENT })).await["state"], "active");
        let e = h.call(&a, "task_claim", json!({ "id": 93 })).await.unwrap_err();
        assert_eq!(e.reason_code(), Some(format!("agent_{state}").as_str()), "{e:?}");
        assert_eq!(of_b(), before, "{action}");
    }
    assert_eq!((h.token_holder(OLD_TOKEN), h.token_holder(B_TOKEN)), (None, holder(&y)));
    h.manage(&op, "agent_forget", json!({ "agent": AGENT, "reason": "x" })).await;
    assert_eq!(of_b(), before, "forget");
    h.ok(&b, "task_claim", json!({ "id": 92 })).await;

    // A's next `agent-1` is a third principal; B's is reached by id only.
    h.ok(&a, "agent_heartbeat", json!({})).await;
    let z = h.agent_id(ORG_A, AGENT);
    assert!(z != x && z != y);
    h.sql("UPDATE tasks SET status = 'open', claimed_by = NULL WHERE id IN (91, 92);");
    let e = h
        .call(
            &op,
            "coordination_manage",
            json!({ "action": "agent_retire", "params": { "agent": AGENT, "reason": "x", "any_org": true } }),
        )
        .await
        .unwrap_err();
    assert_eq!(e.reason_code(), Some("ambiguous_target"), "{e:?}");
    let by_id = json!({ "org_id": ORG_B, "agent_id": y, "reason": "x", "any_org": true });
    let out = h.manage(&op, "agent_retire", by_id).await;
    assert_eq!(out["agent_id"], y.as_str(), "{out}");
    assert!(!out.to_string().contains(AGENT), "{out}");
    assert_eq!(h.token_holder(B_TOKEN), None);
    assert_eq!(h.manage(&a, "agent_state", json!({ "agent": AGENT })).await["state"], "active");
    h.ok(&a, "task_claim", json!({ "id": 93 })).await;
}

/// §10 row 8: forget `agent-1` in A, then register the label again.
///
/// Built by I7b, and asserted here: the forget acts on the agent's id. It
/// revokes every credential bound to the id (managed tokens, OAuth
/// sign-ins, session credentials), including one issued under a name the
/// agent held before a rename (by SQL here, slice I10 later), which a forget
/// by label never reached; it deletes the agent row holding the id
/// (which closes its `principal_names` interval), the lifecycle row and the
/// profile bindings bound to it. The label registered again gets a **new
/// id**, and nothing of the forgotten id comes with it: no token resolves to
/// the new agent, no grant, credential, binding or lifecycle row names its
/// id, and its state is `active`. B's agent, credentials and rows are not
/// touched.
///
/// Built by I7c, and asserted here: the work the forgotten agent held is
/// matched by its id, so none of it passes to the new `agent-1`. A
/// delegation made to it (`to_agent_id`, which still names the forgotten id)
/// is neither claimed nor finished by the new holder; an approval it
/// requested with its verified pair is not the new holder's to deny (the
/// requester-never-approves check compares pairs when both sides have one);
/// and its retired node, still recorded under the label, is refused to the
/// new holder as another agent's (`node_owned_elsewhere`, by the node's
/// owner id), not offered back as merely retired.
///
/// Not built, and owned elsewhere (pinned below so the slice that closes it
/// flips the assertion, not silently): rows that are still **read by
/// label** carry over to whoever holds the label next.
///
/// - Registry (I7d, built for rows the tools write; see
///   `row_8_a_forgotten_agents_grant_and_seat_are_not_its_labels_next_holders`):
///   a role grant written by SQL with no subject pair, as a legacy row is, has
///   no id to read, so it stays matched by its label and the new `agent-1`
///   holds it. No id is read from a label (open question 15); the label
///   branch goes when I8d makes the pairs `NOT NULL`.
#[tokio::test]
async fn row_8_forget_then_register_again_inherits_nothing_of_the_forgotten_id() {
    let h = H::new();
    let op = operator();
    let (old, peer, b) = (agent(AGENT, ORG_A), agent(PEER, ORG_A), agent(B_AGENT, ORG_B));
    for who in [&agent(EARLIER, ORG_A), &peer, &b] {
        h.ok(who, "agent_heartbeat", json!({})).await;
    }
    let x = h.agent_id(ORG_A, EARLIER);
    let b_id = h.agent_id(ORG_B, B_AGENT);

    // Everything the forgotten agent holds: a managed token issued under the
    // name it held before a rename, a profile binding, a session credential
    // and an OAuth sign-in under its current one.
    h.ok(&op, "agent_token_issue", json!({ "agent_label": EARLIER, "value": OLD_TOKEN })).await;
    h.sql(&format!("UPDATE agents SET label = '{AGENT}' WHERE agent_id = '{x}'"));
    h.ok(&old, "profile_activate", json!({ "profile": "developer" })).await;
    h.credentials(ORG_A, AGENT, "a");
    // B's agent holds the same kinds of rows, which A's forget never reaches.
    h.sql(&format!(
        "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at) VALUES ('{ORG_B}', '{B_AGENT}', '{}', 't0');",
        ua_tools::families::tokens::digest(B_TOKEN)
    ));
    h.credentials(ORG_B, B_AGENT, "b");
    for (table, column) in [
        ("agent_tokens", "agent_id"),
        ("session_profiles", "principal_id"),
        ("session_credentials", "agent_id"),
        ("oauth_grants", "subject_id"),
    ] {
        assert_eq!(h.count(&format!("SELECT COUNT(*) FROM {table} WHERE {column} = '{x}'")), 1, "{table}");
    }
    assert_eq!(h.token_holder(OLD_TOKEN), Some((AGENT.to_string(), Some(x.clone()))));

    // Work addressed to the agent by label, matched by id since I7c: a
    // delegation, a pending approval it requested with its verified pair, and
    // a node it registered (retired before the forget, which refuses an
    // agent with a node in service).
    let delegated = h.ok(&peer, "delegate", json!({ "task_spec": SPEC, "to_agent": AGENT })).await;
    let delegation = delegated["delegation_id"].as_i64().unwrap();
    let requested = {
        let who = verified(AGENT, ORG_A, &x);
        let args = json!({ "title": "gated work" });
        let cfg = h.hub.cfg().clone();
        match h.hub.db().write(move |tx| ua_tools::approvals::gate(tx, &cfg, &who, GATED, &args)).unwrap() {
            ua_tools::approvals::GateOutcome::Pending { approval_id } => approval_id,
            other => panic!("expected a pending request, got {other:?}"),
        }
    };
    assert_eq!(h.text(&format!("SELECT requested_by_id FROM approvals WHERE id = {requested}")), x);
    h.ok(&old, "node_register", json!({ "node": NODE })).await;
    assert_eq!(h.text(&format!("SELECT agent_id FROM nodes WHERE node = '{NODE}'")), x);
    h.manage(&op, "node_retire", json!({ "node": NODE, "reason": "decommissioned" })).await;
    // Work I7d still reads by label.
    h.sql(&format!(
        "INSERT INTO org_role_grants (org_id, label, role, added_by, added_at)
         VALUES ('{ORG_A}', '{AGENT}', 'member', 'operator', 't0');"
    ));

    // Retire, then forget, in A.
    h.manage(&op, "agent_retire", json!({ "agent": AGENT, "reason": "decommissioned" })).await;
    let out = h.manage(&op, "agent_forget", json!({ "agent": AGENT, "reason": "decommissioned" })).await;
    assert_eq!(out["forgotten"], true, "{out}");
    assert_eq!(out["revoked"]["agent_tokens"].as_array().map(Vec::len), Some(0), "the retire revoked it");

    // The forgotten id: its row is gone and its name interval is closed.
    assert_eq!(h.count(&format!("SELECT COUNT(*) FROM agents WHERE agent_id = '{x}'")), 0);
    assert_eq!(
        h.count(&format!(
            "SELECT COUNT(*) FROM principal_names WHERE kind = 'agent' AND id = '{x}' AND to_at IS NULL"
        )),
        0,
        "the forget closed the interval"
    );
    assert_eq!(
        h.count(&format!("SELECT COUNT(*) FROM principal_names WHERE kind = 'agent' AND id = '{x}'")),
        2,
        "its first name and the one it was renamed to"
    );

    // Register the label again: a new id, its own open interval.
    let new = agent(AGENT, ORG_A);
    h.ok(&new, "agent_heartbeat", json!({})).await;
    let y = h.agent_id(ORG_A, AGENT);
    assert_ne!(y, x, "a label registered again gets a new id");
    assert_eq!(
        h.text(&format!(
            "SELECT id FROM principal_names WHERE org_id = '{ORG_A}' AND kind = 'agent' \
             AND label = '{AGENT}' AND to_at IS NULL"
        )),
        y
    );

    // It inherits nothing of the forgotten id.
    assert_eq!(h.token_holder(OLD_TOKEN), None, "the old token never resolves to the new agent");
    for (table, column) in [
        ("agent_tokens", "agent_id"),
        ("session_profiles", "principal_id"),
        ("session_credentials", "agent_id"),
        ("oauth_grants", "subject_id"),
        ("agent_lifecycle", "agent_id"),
    ] {
        assert_eq!(h.count(&format!("SELECT COUNT(*) FROM {table} WHERE {column} = '{y}'")), 0, "{table}");
    }
    assert_eq!(
        h.count(&format!("SELECT COUNT(*) FROM agent_tokens WHERE agent_id = '{x}' AND status = 'active'")),
        0
    );
    assert_eq!(
        h.count(
            "SELECT COUNT(*) FROM session_credentials WHERE credential_id = 'cred-a' AND revoked_at IS NULL"
        ),
        0
    );
    assert_eq!(
        h.count("SELECT COUNT(*) FROM oauth_grants WHERE family_id = 'grant-a' AND revoked_at IS NULL"),
        0
    );
    assert_eq!(h.count(&format!("SELECT COUNT(*) FROM session_profiles WHERE identity = '{AGENT}'")), 0);
    let state = h.manage(&op, "agent_state", json!({ "agent": AGENT })).await;
    assert_eq!(state["state"], "active", "{state}");
    assert!(!h.hub.db().read(|c| ua_tools::families::governance::is_retired(c, DEFAULT_ORG, AGENT)).unwrap());

    // B is untouched.
    assert_eq!(h.agent_id(ORG_B, B_AGENT), b_id);
    assert_eq!(h.token_holder(B_TOKEN), Some((B_AGENT.to_string(), Some(b_id.clone()))));
    assert_eq!(
        h.count(
            "SELECT COUNT(*) FROM session_credentials WHERE credential_id = 'cred-b' AND revoked_at IS NULL"
        ),
        1
    );
    assert_eq!(
        h.count("SELECT COUNT(*) FROM oauth_grants WHERE family_id = 'grant-b' AND revoked_at IS NULL"),
        1
    );

    // Built (I7c): the work made to the forgotten agent is matched by its id
    // and never passes to the label's new holder. The delegation's id column
    // still names the forgotten agent: the new holder neither claims nor
    // finishes it.
    assert_eq!(h.text(&format!("SELECT to_agent_id FROM delegations WHERE id = {delegation}")), x);
    let claimed = h.ok(&new, "delegate_claim", json!({ "id": delegation })).await;
    assert_eq!(claimed["claimed"], false, "{claimed}");
    let completed = h
        .ok(&new, "delegation_manage", json!({ "action": "complete", "params": { "id": delegation } }))
        .await;
    assert_eq!(completed["completed"], false, "{completed}");
    assert_eq!(h.text(&format!("SELECT status FROM delegations WHERE id = {delegation}")), "pending");
    // The approval the forgotten agent requested is not the new holder's: an
    // agent may deny only its own request.
    let e = h
        .call(&verified(AGENT, ORG_A, &y), "approval_resolve", json!({ "id": requested, "decision": "deny" }))
        .await
        .unwrap_err();
    assert_eq!(e.reason_code(), Some("not_human"), "{e:?}");
    assert_eq!(h.text(&format!("SELECT status FROM approvals WHERE id = {requested}")), "pending");
    // The retired node is another agent's, not the new holder's to un-retire
    // into: it still records the label, and the forgotten id.
    assert_eq!(
        h.text(&format!("SELECT agent || ':' || agent_id FROM nodes WHERE node = '{NODE}'")),
        format!("{AGENT}:{x}")
    );
    for (tool, args) in
        [("node_register", json!({ "node": NODE })), ("node_heartbeat", json!({ "node": NODE }))]
    {
        let e = h.call(&new, tool, args).await.unwrap_err();
        assert_eq!(e.reason_code(), Some("node_owned_elsewhere"), "{tool}: {e:?}");
    }

    // By design (I7d, open question 15): a grant with no subject pair is a
    // legacy row with no id to read, so it stays matched by its label and the
    // new holder holds it. A grant the tools write is bound to its agent's id
    // and is not (`row_8_a_forgotten_agents_grant_and_seat_are_...`).
    assert_eq!(
        h.text(&format!(
            "SELECT role || ':' || COALESCE(principal_id, 'unbound') FROM org_role_grants \
             WHERE org_id = '{ORG_A}' AND label = '{AGENT}'"
        )),
        "member:unbound",
        "a legacy grant is matched by its label until I8d"
    );
}

/// §10 row 8 in a second organization: the forget of B's agent (by the
/// default organization's hub recovery, the only lifecycle operator path into
/// B until memberships exist) revokes the OAuth sign-in B's grant row holds
/// for it, selected by `oauth_grants.org_id` and the subject's id. A forget
/// by label revoked sign-ins in the default organization only, so B's grant
/// stayed live; it is the lifecycle part of the grant revocation slice I7a
/// left to I7b. The label registered again in B gets a new id, and no
/// credential names it.
#[tokio::test]
async fn row_8_in_a_second_organization_revokes_its_sign_ins_by_id() {
    let h = H::new();
    let op = operator();
    let b = agent(B_AGENT, ORG_B);
    h.ok(&b, "agent_heartbeat", json!({})).await;
    let x = h.agent_id(ORG_B, B_AGENT);
    h.credentials(ORG_B, B_AGENT, "b");
    // A default-organization grant whose subject text is the same label,
    // which the recovery of B's agent must never reach.
    h.sql(
        "INSERT INTO oauth_grants (org_id, family_id, client_id, client_name, subject, approved_by,
             grant_type, scope, resource, created_at)
         VALUES ('default', 'grant-a', 'client-a', 'Client', 'agent-b-1', 'operator',
                 'authorization_code', 'mcp', 'https://hub.example.com/mcp', 't0');",
    );
    assert_eq!(h.text("SELECT subject_id FROM oauth_grants WHERE family_id = 'grant-b'"), x);
    for action in ["agent_retire", "agent_forget"] {
        let out = h
            .manage(
                &op,
                action,
                json!({ "org_id": ORG_B, "agent_id": x, "reason": "decommissioned", "any_org": true }),
            )
            .await;
        assert_eq!((out["org_id"].as_str(), out["changed"].as_bool()), (Some(ORG_B), Some(true)), "{out}");
    }
    assert_eq!(
        h.count("SELECT COUNT(*) FROM oauth_grants WHERE family_id = 'grant-b' AND revoked_at IS NULL"),
        0
    );
    assert_eq!(
        h.count(
            "SELECT COUNT(*) FROM session_credentials WHERE credential_id = 'cred-b' AND revoked_at IS NULL"
        ),
        0
    );
    assert_eq!(
        h.count("SELECT COUNT(*) FROM oauth_grants WHERE family_id = 'grant-a' AND revoked_at IS NULL"),
        1,
        "another organization's grant is never reached"
    );
    assert_eq!(
        h.count(&format!(
            "SELECT COUNT(*) FROM principal_names WHERE kind = 'agent' AND id = '{x}' AND to_at IS NULL"
        )),
        0
    );
    h.ok(&b, "agent_heartbeat", json!({})).await;
    let y = h.agent_id(ORG_B, B_AGENT);
    assert_ne!(y, x);
    for (table, column) in [("session_credentials", "agent_id"), ("oauth_grants", "subject_id")] {
        assert_eq!(h.count(&format!("SELECT COUNT(*) FROM {table} WHERE {column} = '{y}'")), 0, "{table}");
    }
}

impl H {
    /// A gated registry write: the operator asks, a second person approves,
    /// the operator asks again.
    async fn approved(&self, tool: &str, args: Value) -> Value {
        let op = operator();
        let Err(UaError::ApprovalRequired { approval_id, .. }) = self.call(&op, tool, args.clone()).await
        else {
            panic!("{tool} is always gated");
        };
        let lead = caller("lead", ActorKind::Human, Profile::Operator, ORG_A);
        self.ok(&lead, "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;
        self.ok(&op, tool, args).await
    }

    fn subject(&self, table: &str, label: &str) -> String {
        self.text(&format!(
            "SELECT COALESCE(principal_kind || ':' || principal_id, 'unbound') FROM {table} \
             WHERE org_id = '{ORG_A}' AND label = '{label}'"
        ))
    }

    async fn findings(&self, label: &str) -> Vec<String> {
        let view = self.ok(&operator(), "org_registry_read", json!({})).await;
        view["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["identity"] == label)
            .map(|f| f["issue"].as_str().unwrap().to_string())
            .collect()
    }
}

/// §10 row 8, the registry (slice I7d): forget an agent that holds a role
/// grant and one that holds a seat, register both labels again, and neither
/// the grant nor the seat is the new holder's.
///
/// The registry tools bind each row to the agent that holds its label when it
/// is written (its `('agent', id)` subject pair), and the registry's reads
/// match a bound row by that id only (`ua_org::holds`; `<id> = ? OR (<id> IS
/// NULL AND <label> = ?)`). So after the forget the new `agent-3` is an
/// active identity without an office: forget deletes its ID-bound seat while
/// leaving peer seats, other organizations' seats and unbound legacy rows
/// (`principal_id IS NULL`) untouched. The grant still names the forgotten id.
#[tokio::test]
async fn row_8_a_forgotten_agents_grant_and_seat_are_not_its_labels_next_holders() {
    const SEATED: &str = "agent-3";
    const PEER: &str = "agent-4";
    const SEATED_B: &str = "agent-b";
    const LEGACY: &str = "agent-legacy";
    let h = H::new();
    let op = operator();
    for label in [AGENT, SEATED, PEER, LEGACY] {
        h.ok(&agent(label, ORG_A), "agent_heartbeat", json!({})).await;
    }
    h.ok(&agent(SEATED_B, ORG_B), "agent_heartbeat", json!({})).await;
    let (x, x3, x4, xb) = (
        h.agent_id(ORG_A, AGENT),
        h.agent_id(ORG_A, SEATED),
        h.agent_id(ORG_A, PEER),
        h.agent_id(ORG_B, SEATED_B),
    );
    h.ok(
        &op,
        "org_office_register",
        json!({ "slug": "platform", "name": "Platform", "profiles": ["developer"] }),
    )
    .await;
    let seat = json!({ "label": SEATED, "office": "platform", "profile": "developer" });
    let peer_seat = json!({ "label": PEER, "office": "platform", "profile": "developer" });
    let grant = json!({ "label": AGENT, "role": "member" });
    h.approved("org_role_register", grant.clone()).await;
    h.ok(&op, "org_seat_register", seat.clone()).await;
    h.ok(&op, "org_seat_register", peer_seat).await;
    assert_eq!(h.subject("org_role_grants", AGENT), format!("agent:{x}"));
    assert_eq!(h.subject("org_seats", SEATED), format!("agent:{x3}"));
    assert_eq!(h.subject("org_seats", PEER), format!("agent:{x4}"));
    assert_eq!(h.findings(SEATED).await, Vec::<String>::new(), "seated");

    // Seed an unbound legacy seat in ORG_A (must not be label-deleted on forget)
    // and an ID-bound seat in ORG_B (must stay isolated across orgs).
    h.sql(&format!(
        "INSERT INTO offices (id, org_id, slug, name, profiles, created_at)
         VALUES ('office-b', '{ORG_B}', 'platform', 'Platform', '[\"developer\"]', 't0');
         INSERT INTO org_seats (org_id, label, office_id, profile, agent_kind, created_at)
         SELECT org_id, upper('{LEGACY}'), office_id, profile, agent_kind, created_at
         FROM org_seats WHERE org_id = '{ORG_A}' AND label = '{SEATED}';
         INSERT INTO org_seats (org_id, label, office_id, profile, agent_kind, principal_kind, principal_id, created_at)
         VALUES ('{ORG_B}', '{SEATED_B}', 'office-b', 'developer', 'local', 'agent', '{xb}', 't0');"
    ));
    assert_eq!(h.subject("org_seats", LEGACY), "unbound");

    for label in [AGENT, SEATED, LEGACY] {
        for action in ["agent_retire", "agent_forget"] {
            h.manage(&op, action, json!({ "agent": label, "reason": "decommissioned" })).await;
        }
        h.ok(&agent(label, ORG_A), "agent_heartbeat", json!({})).await;
    }
    let (y, y3) = (h.agent_id(ORG_A, AGENT), h.agent_id(ORG_A, SEATED));
    assert!(y != x && y3 != x3, "new ids");

    assert_eq!(h.subject("org_role_grants", AGENT), format!("agent:{x}"));
    assert_eq!(
        h.count(&format!("SELECT COUNT(*) FROM org_seats WHERE org_id = '{ORG_A}' AND label = '{SEATED}'")),
        0,
        "ID-bound seat in ORG_A must be removed on forget"
    );
    assert_eq!(h.findings(SEATED).await, ["active_identity_without_office"]);
    assert_eq!(
        h.text(&format!(
            "SELECT CAST(json_extract(payload, '$.seats_removed') AS TEXT) FROM event_log
             WHERE org_id = '{ORG_A}'
               AND json_extract(payload, '$.kind') = 'lifecycle.forgotten'
               AND json_extract(payload, '$.agent') = '{SEATED}'
             ORDER BY seq DESC LIMIT 1"
        )),
        "1",
        "lifecycle.forgotten must record seats_removed = 1"
    );
    // Intra-org peer seat, cross-org bound seat, and legacy unbound seat stay intact.
    assert_eq!(h.subject("org_seats", PEER), format!("agent:{x4}"));
    assert_eq!(
        h.text(&format!(
            "SELECT principal_id FROM org_seats WHERE org_id = '{ORG_B}' AND label = '{SEATED_B}'"
        )),
        xb
    );
    assert_eq!(h.subject("org_seats", LEGACY), "unbound");

    let regranted = h.approved("org_role_register", grant).await;
    assert_eq!(regranted["changed"], true, "{regranted}");
    let reseated = h.ok(&op, "org_seat_register", seat).await;
    assert_eq!(reseated["changed"], true, "{reseated}");
    assert_eq!(h.subject("org_role_grants", AGENT), format!("agent:{y}"));
    assert_eq!(h.subject("org_seats", SEATED), format!("agent:{y3}"));
    assert_eq!(h.findings(SEATED).await, Vec::<String>::new());
}

/// §10 row 11 (slice I10): rename `agent-1` in A via `coordination_manage(action="agent_rename")`.
///
/// The agent's immutable `agent_id`, managed token, role grant, seat, owned
/// node, lifecycle row (moved off the old label), and prior ledger attribution
/// stay bound to the same principal; Org B is untouched. Non-admin callers,
/// reserved labels, cross-org targets, and taken names are refused.
#[tokio::test]
async fn row_11_agent_rename_keeps_id_grants_ownership_and_leaves_b_unchanged() {
    const SEATED: &str = "agent-3";
    const SEATED_RENAMED: &str = "agent-4";

    let h = H::new();
    let op = operator();
    let a1 = agent(AGENT, ORG_A);
    let a3 = agent(SEATED, ORG_A);
    let b1 = agent(B_AGENT, ORG_B);
    h.ok(&a1, "agent_heartbeat", json!({})).await;
    h.ok(&a3, "agent_heartbeat", json!({})).await;
    h.ok(&b1, "agent_heartbeat", json!({})).await;
    let x = h.agent_id(ORG_A, AGENT);
    let x3 = h.agent_id(ORG_A, SEATED);
    let b_id = h.agent_id(ORG_B, B_AGENT);

    // Give agent-1 a token, role grant, node, and paused lifecycle row; give
    // agent-3 an office seat (an identity holds a role or a seat, not both).
    h.ok(&op, "agent_token_issue", json!({ "agent_label": AGENT, "value": OLD_TOKEN })).await;
    h.ok(
        &op,
        "org_office_register",
        json!({ "slug": "platform", "name": "Platform", "profiles": ["developer"] }),
    )
    .await;
    h.approved("org_role_register", json!({ "label": AGENT, "role": "member" })).await;
    h.ok(&op, "org_seat_register", json!({ "label": SEATED, "office": "platform", "profile": "developer" }))
        .await;
    h.ok(&a1, "node_register", json!({ "node": NODE })).await;
    h.manage(&op, "agent_pause", json!({ "agent": AGENT, "reason": "maintenance" })).await;

    // An ordinary agent cannot rename itself or anyone else.
    let err = h
        .call(
            &a1,
            "coordination_manage",
            json!({ "action": "agent_rename", "params": { "agent": AGENT, "new_label": PEER } }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason_code(), Some("authority_required"), "{err:?}");

    // Renaming onto a reserved hub-config label (`operator`) is refused.
    let err = h
        .call(
            &op,
            "coordination_manage",
            json!({ "action": "agent_rename", "params": { "agent": AGENT, "new_label": "operator" } }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason_code(), Some("agent_label_configured"), "{err:?}");

    // Renaming another org's agent from A is `not_found`.
    let err = h
        .call(
            &op,
            "coordination_manage",
            json!({ "action": "agent_rename", "params": { "agent": B_AGENT, "new_label": "stolen" } }),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, UaError::NotFound(_)), "{err:?}");

    // Operator renames agent-1 -> agent-2 and agent-3 -> agent-4 in A.
    let renamed = h
        .manage(&op, "agent_rename", json!({ "agent": AGENT, "new_label": PEER, "reason": "role-shift" }))
        .await;
    assert_eq!(renamed["changed"], true, "{renamed}");
    assert_eq!(renamed["agent_id"], x);
    assert_eq!(renamed["old_label"], AGENT);
    assert_eq!(renamed["new_label"], PEER);
    assert!(renamed["event_ulid"].as_str().is_some(), "{renamed}");

    let seated_renamed =
        h.manage(&op, "agent_rename", json!({ "agent": SEATED, "new_label": SEATED_RENAMED })).await;
    assert_eq!(seated_renamed["changed"], true, "{seated_renamed}");
    assert_eq!(seated_renamed["agent_id"], x3);

    // Idempotent no-op when already at the requested spelling.
    let noop = h.manage(&op, "agent_rename", json!({ "agent": PEER, "new_label": PEER })).await;
    assert_eq!(noop["changed"], false, "{noop}");

    // Same id, token, grant, seat, node ownership, and paused lifecycle state follow the id.
    assert_eq!(h.agent_id(ORG_A, PEER), x);
    assert_eq!(h.agent_id(ORG_A, SEATED_RENAMED), x3);
    assert_eq!(
        h.count(&format!("SELECT COUNT(*) FROM agents WHERE org_id = '{ORG_A}' AND label = '{AGENT}'")),
        0
    );
    assert_eq!(h.token_holder(OLD_TOKEN), Some((PEER.to_string(), Some(x.clone()))));

    // Pre-rename managed token is visible via `agent_token_list` under the new
    // label and retired cleanly by `agent_token_rotate` under the new label.
    let listed = h.ok(&op, "agent_token_list", json!({ "agent_label": PEER, "status": "active" })).await;
    assert_eq!(listed["count"], 1, "agent_token_list by new label must find pre-rename token: {listed}");
    const ROTATED_TOKEN: &str = "rotated-token-value-not-real-0123456789abc";
    let rotated =
        h.ok(&op, "agent_token_rotate", json!({ "agent_label": PEER, "new_value": ROTATED_TOKEN })).await;
    assert!(
        rotated["previous_token_id"].as_i64().is_some(),
        "agent_token_rotate by new label must retire the pre-rename active token: {rotated}"
    );
    assert_eq!(h.token_holder(OLD_TOKEN), None, "pre-rename token must stop authenticating after rotate");
    assert_eq!(h.token_holder(ROTATED_TOKEN), Some((PEER.to_string(), Some(x.clone()))));

    // Verify `agent_rename` is reachable when `enforce_profile: true` under Profile::Coordinator.
    let op_enforced = Caller { profile: Profile::Coordinator, enforce_profile: true, ..op.clone() };
    let noop_enforced =
        h.manage(&op_enforced, "agent_rename", json!({ "agent": PEER, "new_label": PEER })).await;
    assert_eq!(noop_enforced["changed"], false, "{noop_enforced}");

    assert_eq!(h.subject("org_role_grants", AGENT), format!("agent:{x}"));
    assert_eq!(h.subject("org_seats", SEATED), format!("agent:{x3}"));
    assert_eq!(h.text(&format!("SELECT agent_id FROM nodes WHERE node = '{NODE}'")), x);
    let state = h.manage(&op, "agent_state", json!({ "agent": PEER })).await;
    assert_eq!(state["state"], "paused", "{state}");
    assert_eq!(
        h.text(&format!("SELECT agent FROM agent_lifecycle WHERE org_id = '{ORG_A}' AND agent_id = '{x}'")),
        PEER,
        "lifecycle row moved off the old label so the old label is free to reuse"
    );

    // Org B's agent is untouched; Org B's org_owner can rename B's own agent.
    assert_eq!(h.agent_id(ORG_B, B_AGENT), b_id);
    h.sql(&format!(
        "INSERT INTO users (id, status, bootstrap, created_at)
         VALUES ('u-b-owner', 'active', 0, '2026-01-01T00:00:00+00:00');
         INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at)
         VALUES ('{ORG_B}', 'u-b-owner', 'b-owner', 'org_owner', 'operator', '2026-01-01T00:00:00+00:00');"
    ));
    let b_owner = Caller {
        label: "b-owner".into(),
        kind: ActorKind::Person,
        profile: Profile::Operator,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Http,
        org_id: ORG_B.into(),
        principal_kind: Some(PrincipalKind::User),
        principal_id: Some("u-b-owner".into()),
        oauth: None,
    };
    let b_renamed =
        h.manage(&b_owner, "agent_rename", json!({ "agent": B_AGENT, "new_label": "agent-b-2" })).await;
    assert_eq!(b_renamed["changed"], true, "{b_renamed}");
    assert_eq!(b_renamed["agent_id"], b_id);
    assert_eq!(h.agent_id(ORG_B, "agent-b-2"), b_id);
}

/// §10 row 18 (slice I10): rename `agent-1` to `agent-2` in A, then reuse
/// `agent-1` for a new A principal; ledger rows before the rename resolve to
/// the old id and rows after the reuse resolve to the new id.
#[tokio::test]
async fn row_18_agent_rename_then_reuse_resolves_ledger_by_time_and_actor() {
    use ua_store::attribution::{Attribution, Via, attribute};

    let h = H::new();
    let op = operator();

    // Register agent-1 in A, issue a managed token, and record a stamped event.
    const PRE_RENAME_TOKEN: &str = "row18-old-token-not-real-0123456789abcdef";
    const REUSED_TOKEN: &str = "row18-new-token-not-real-0123456789abcdef";
    h.ok(&agent(AGENT, ORG_A), "agent_heartbeat", json!({})).await;
    let old_id = h.agent_id(ORG_A, AGENT);
    h.ok(&op, "agent_token_issue", json!({ "agent_label": AGENT, "value": PRE_RENAME_TOKEN })).await;
    let note_before = h
        .ok(
            &verified(AGENT, ORG_A, &old_id),
            "memory_save",
            json!({ "title": "before rename", "content": "recorded under old principal" }),
        )
        .await;
    let before_note_id = note_before["id"].as_str().unwrap();
    let seq_before: i64 = h
        .text(&format!(
            "SELECT CAST(seq AS TEXT) FROM event_log \
             WHERE json_extract(payload, '$.id') = '{before_note_id}' ORDER BY seq DESC LIMIT 1"
        ))
        .parse()
        .unwrap();

    // Rename agent-1 -> agent-2 via coordination_manage.
    let renamed = h.manage(&op, "agent_rename", json!({ "agent": AGENT, "new_label": PEER })).await;
    assert_eq!(renamed["changed"], true, "{renamed}");
    assert_eq!(renamed["agent_id"], old_id);

    // Before reuse, listing the old label must not leak agent-2's bound token.
    let before_reuse_list = h.ok(&op, "agent_token_list", json!({ "agent_label": AGENT })).await;
    assert_eq!(
        before_reuse_list["count"], 0,
        "agent_token_list on freed label must not return renamed principal's bound token: {before_reuse_list}"
    );

    // principal_names closed the old interval and opened the new one.
    assert_eq!(
        h.count(&format!(
            "SELECT COUNT(*) FROM principal_names WHERE org_id = '{ORG_A}' AND kind = 'agent' \
             AND id = '{old_id}' AND label = '{AGENT}' AND to_at IS NOT NULL"
        )),
        1
    );
    assert_eq!(
        h.count(&format!(
            "SELECT COUNT(*) FROM principal_names WHERE org_id = '{ORG_A}' AND kind = 'agent' \
             AND id = '{old_id}' AND label = '{PEER}' AND to_at IS NULL"
        )),
        1
    );

    // Reuse `agent-1` for a brand new principal in A and record a stamped event.
    h.ok(&agent(AGENT, ORG_A), "agent_heartbeat", json!({})).await;
    let new_id = h.agent_id(ORG_A, AGENT);
    assert_ne!(new_id, old_id, "reusing the freed label must mint a new agent_id");

    // Rename -> reuse -> rotate: rotating for the new `agent-1` must NOT retire
    // `agent-2`'s live token or link `rotated_from` across principals.
    let new_list_empty = h.ok(&op, "agent_token_list", json!({ "agent_label": AGENT })).await;
    assert_eq!(new_list_empty["count"], 0, "new principal inherits no tokens: {new_list_empty}");
    let rot_reused =
        h.ok(&op, "agent_token_rotate", json!({ "agent_label": AGENT, "new_value": REUSED_TOKEN })).await;
    assert!(
        rot_reused["previous_token_id"].is_null(),
        "rotating reused label must not retire renamed principal's token: {rot_reused}"
    );
    assert_eq!(
        h.token_holder(PRE_RENAME_TOKEN),
        Some((PEER.to_string(), Some(old_id.clone()))),
        "renamed principal's live token must remain active"
    );
    assert_eq!(
        h.token_holder(REUSED_TOKEN),
        Some((AGENT.to_string(), Some(new_id.clone()))),
        "new principal's rotated token must bind to the new principal"
    );
    let peer_tokens = h.ok(&op, "agent_token_list", json!({ "agent_label": PEER, "status": "active" })).await;
    assert_eq!(peer_tokens["count"], 1, "agent-2 keeps its own active token: {peer_tokens}");
    let reused_tokens =
        h.ok(&op, "agent_token_list", json!({ "agent_label": AGENT, "status": "active" })).await;
    assert_eq!(reused_tokens["count"], 1, "new agent-1 sees only its own token: {reused_tokens}");
    assert!(
        reused_tokens["tokens"][0]["rotated_from"].is_null(),
        "new agent-1 token must not link rotated_from to agent-2: {reused_tokens}"
    );

    // A legacy NULL-agent_id token recorded under `agent-1` is still visible to
    // `agent_token_list` alongside the new principal's bound token.
    h.sql(&format!(
        "INSERT INTO agent_tokens (org_id, agent_label, token_hash, status, issued_at, issued_by, agent_id) \
         VALUES ('{ORG_A}', '{AGENT}', 'legacy-null-id-hash-row18', 'revoked', '2026-01-01T00:00:00+00:00', \
                 'operator', NULL);"
    ));
    let with_legacy = h.ok(&op, "agent_token_list", json!({ "agent_label": AGENT })).await;
    assert_eq!(
        with_legacy["count"], 2,
        "agent_token_list must include legacy NULL-agent_id rows for the label: {with_legacy}"
    );
    let note_after = h
        .ok(
            &verified(AGENT, ORG_A, &new_id),
            "memory_save",
            json!({ "title": "after reuse", "content": "recorded under new principal" }),
        )
        .await;
    let after_note_id = note_after["id"].as_str().unwrap();
    let seq_after: i64 = h
        .text(&format!(
            "SELECT CAST(seq AS TEXT) FROM event_log \
             WHERE json_extract(payload, '$.id') = '{after_note_id}' ORDER BY seq DESC LIMIT 1"
        ))
        .parse()
        .unwrap();

    // Ledger attribution resolves the pre-rename event to `old_id` and the
    // post-reuse event to `new_id`, never to the wrong principal.
    let (attr_before, attr_after) =
        h.hub.db().read(move |c| Ok((attribute(c, seq_before)?, attribute(c, seq_after)?))).unwrap();
    assert_eq!(
        attr_before,
        Some(Attribution::Principal {
            org_id: ORG_A.into(),
            kind: "agent".into(),
            id: old_id,
            via: Via::Actor,
        })
    );
    assert_eq!(
        attr_after,
        Some(Attribution::Principal {
            org_id: ORG_A.into(),
            kind: "agent".into(),
            id: new_id,
            via: Via::Actor,
        })
    );
}
