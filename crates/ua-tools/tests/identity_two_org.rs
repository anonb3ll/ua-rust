//! The two-organization negative matrix (`docs/identity-migration.md` §4,
//! the design's §10 checks): one test per row a slice has built. A and B are
//! organizations on a test home, never a serving store; A is the default
//! organization and B is created at the storage level, as no tool creates one
//! yet. Rows that are not built have no test here and are not claimed to
//! pass. Every value here is fake.
//!
//! - Row 8 (slice I7b): forget `agent-1` in A, then register the label again.

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, UaError, identity::Transport};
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
    }
}

fn agent(label: &str, org: &str) -> Caller {
    caller(label, ActorKind::Agent, Profile::Coordinator, org)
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
/// Not built, and owned elsewhere (each pinned below so the slice that closes
/// it flips the assertion, not silently): rows that are still **read by
/// label** carry over to whoever holds the label next.
///
/// - I7c (work): a delegation to `agent-1` made before the forget is claimed
///   by the new `agent-1`, because delegation acceptance reads
///   `delegations.to_agent` by label (its `to_agent_id` still names the
///   forgotten id). Approvals the forgotten agent requested are matched by
///   label in the requester-never-approves check, and its retired nodes stay
///   owned by the label (`node_register` and `node_heartbeat` check the
///   owner by label).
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

    // Work keyed by the label that I7c and I7d still read by label.
    let delegated = h.ok(&peer, "delegate", json!({ "task_spec": SPEC, "to_agent": AGENT })).await;
    let delegation = delegated["delegation_id"].as_i64().unwrap();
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
    assert!(!h.hub.db().read(|c| ua_tools::families::governance::is_retired(c, AGENT)).unwrap());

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

    // Not built (I7c): the delegation made to the forgotten agent is still
    // addressed to the label, so the new holder claims it. Its id column
    // still names the forgotten agent. I7c flips this to a refusal.
    assert_eq!(h.text(&format!("SELECT to_agent_id FROM delegations WHERE id = {delegation}")), x);
    let claimed = h.ok(&new, "delegate_claim", json!({ "id": delegation })).await;
    assert_eq!(claimed["claimed"], true, "carry-over owned by I7c: {claimed}");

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
            .manage(&op, action, json!({ "agent": B_AGENT, "reason": "decommissioned", "any_org": true }))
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
/// active identity without an office (its label's seat is the forgotten
/// agent's), and the grant still names the forgotten id. Granting or seating
/// the label again rebinds the row to the new holder, and is a change even
/// with the same role, office and profile.
#[tokio::test]
async fn row_8_a_forgotten_agents_grant_and_seat_are_not_its_labels_next_holders() {
    const SEATED: &str = "agent-3";
    let h = H::new();
    let op = operator();
    for label in [AGENT, SEATED] {
        h.ok(&agent(label, ORG_A), "agent_heartbeat", json!({})).await;
    }
    let (x, x3) = (h.agent_id(ORG_A, AGENT), h.agent_id(ORG_A, SEATED));
    h.ok(
        &op,
        "org_office_register",
        json!({ "slug": "platform", "name": "Platform", "profiles": ["developer"] }),
    )
    .await;
    let seat = json!({ "label": SEATED, "office": "platform", "profile": "developer" });
    let grant = json!({ "label": AGENT, "role": "member" });
    h.approved("org_role_register", grant.clone()).await;
    h.ok(&op, "org_seat_register", seat.clone()).await;
    assert_eq!(h.subject("org_role_grants", AGENT), format!("agent:{x}"));
    assert_eq!(h.subject("org_seats", SEATED), format!("agent:{x3}"));
    assert_eq!(h.findings(SEATED).await, Vec::<String>::new(), "seated");

    for label in [AGENT, SEATED] {
        for action in ["agent_retire", "agent_forget"] {
            h.manage(&op, action, json!({ "agent": label, "reason": "decommissioned" })).await;
        }
        h.ok(&agent(label, ORG_A), "agent_heartbeat", json!({})).await;
    }
    let (y, y3) = (h.agent_id(ORG_A, AGENT), h.agent_id(ORG_A, SEATED));
    assert!(y != x && y3 != x3, "new ids");

    // Neither row is the new holder's: both still name the forgotten ids,
    // and the new agent-3 holds no office.
    assert_eq!(h.subject("org_role_grants", AGENT), format!("agent:{x}"));
    assert_eq!(h.subject("org_seats", SEATED), format!("agent:{x3}"));
    assert_eq!(
        h.findings(SEATED).await,
        ["active_identity_without_office"],
        "the seat is the forgotten agent's"
    );

    // An operator grants and seats the labels again: each row is rebound to
    // the new holder, and that is a change.
    let regranted = h.approved("org_role_register", grant).await;
    assert_eq!(regranted["changed"], true, "{regranted}");
    let reseated = h.ok(&op, "org_seat_register", seat).await;
    assert_eq!(reseated["changed"], true, "{reseated}");
    assert_eq!(h.subject("org_role_grants", AGENT), format!("agent:{y}"));
    assert_eq!(h.subject("org_seats", SEATED), format!("agent:{y3}"));
    assert_eq!(h.findings(SEATED).await, Vec::<String>::new());
}
