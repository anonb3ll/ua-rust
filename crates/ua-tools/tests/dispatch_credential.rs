//! The run credential of a local dispatch launch (`pass_agent_token`): the
//! child gets a run-scoped session credential, never the agent's static
//! bearer; only its digest is stored; it verifies while the run is live and
//! is refused once the run ends, is cancelled, changes fence, expires, loses
//! its lease, its task closes, its agent is retired, its label becomes
//! another organization's or the switch is off; it is never minted for a run
//! whose label another organization holds or names another agent id; it
//! has the node session credential's tool ceiling and task confinement, plus
//! `dispatch_report_self` on its own run at its own fence only; and a node
//! row and a dispatch row can never stand in for each other.
//!
//! Spawns real harnesses, so unix only. Every value here is fake.
#![cfg(unix)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use secrecy::SecretString;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ua_core::config::HarnessConfig;
use ua_core::{ActorKind, Caller, Config, Profile, UaError, identity::Transport};
use ua_tools::families::node_queue::credentials;
use ua_tools::grant::{self, GrantBinding};
use ua_tools::{Hub, Registry, builtin_registry};

/// The agent's static bearer the old code passed; it must never reach a child.
const STATIC_BEARER: &str = "agent-1:static-test-bearer-0001";
const STATIC_VALUE: &str = "static-test-bearer-0001";

/// Writes the bearer and the environment to files in its working directory,
/// then runs until a `go` file appears.
const SCRIPT: &str = "printf %s \"$UA_AGENT_BEARER_TOKEN\" > cred.txt; env > env.txt; \
                      while [ ! -f go ]; do sleep 0.1; done; exit 0";

struct H {
    hub: Hub,
    reg: Registry,
    dir: tempfile::TempDir,
}

fn harness(pass: bool) -> HarnessConfig {
    HarnessConfig {
        argv: vec!["/bin/sh".into(), "-c".into(), SCRIPT.into()],
        timeout_s: 60,
        pass_agent_token: pass,
        ..HarnessConfig::default()
    }
}

fn config(dir: &tempfile::TempDir, enabled: bool) -> Config {
    let mut cfg = Config::for_home(dir.path().join("home"));
    cfg.human_identities = vec!["operator".into()];
    cfg.lifecycle_operators = Some(vec!["operator".into()]);
    cfg.session_credentials_enabled = enabled;
    cfg.agent_tokens = Some(SecretString::from(STATIC_BEARER.to_string()));
    cfg.harnesses.insert("cred".into(), harness(true));
    cfg.harnesses.insert("plain".into(), harness(false));
    cfg
}

fn agent(label: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some("s1".into()),
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn human() -> Caller {
    Caller { kind: ActorKind::Human, profile: Profile::Operator, enforce_profile: false, ..agent("operator") }
}

/// One live run: its task, run id, working directory and the credential the
/// child was given (empty when it got none).
struct Live {
    task_id: i64,
    run_id: String,
    wt: PathBuf,
    value: String,
}

impl H {
    fn new(enabled: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(&dir, enabled);
        Self { hub: Hub::in_memory(cfg).unwrap(), reg: builtin_registry(), dir }
    }

    async fn call(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, who, tool, args).await
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Value {
        match self.call(who, tool, args.clone()).await {
            Ok(v) => v,
            Err(e) => panic!("{tool}({args}) failed: {e}"),
        }
    }

    fn sql(&self, stmt: &str) -> Result<(), UaError> {
        let stmt = stmt.to_string();
        self.hub.db().write(move |tx| {
            tx.execute_batch(&stmt)?;
            Ok(())
        })
    }

    fn text(&self, q: &str) -> Option<String> {
        let q = q.to_string();
        self.hub.db().read(move |c| Ok(c.query_row(&q, [], |r| r.get::<_, Option<String>>(0))?)).unwrap()
    }

    fn count(&self, q: &str, p: &str) -> i64 {
        let (q, p) = (q.to_string(), p.to_string());
        self.hub.db().read(move |c| Ok(c.query_row(&q, [p], |r| r.get(0))?)).unwrap()
    }

    /// Dispatch a task to `harness` as agent-1 (approved by the operator)
    /// and wait until the child has written its bearer.
    async fn launch(&self, harness: &str) -> Live {
        self.ok(&agent("agent-1"), "agent_heartbeat", json!({})).await;
        let task_id =
            self.ok(&agent("lead-1"), "task_add", json!({ "title": "Port the widget" })).await["id"]
                .as_i64()
                .unwrap();
        let wt = self.dir.path().join(format!("wt-{task_id}"));
        std::fs::create_dir_all(&wt).unwrap();
        self.sql(&format!("UPDATE tasks SET worktree_path = '{}' WHERE id = {task_id}", wt.display()))
            .unwrap();
        let args = json!({ "task_id": task_id, "agent": "agent-1", "harness": harness });
        let parked = self.call(&agent("agent-1"), "dispatch_task", args.clone()).await.unwrap_err();
        let UaError::ApprovalRequired { approval_id, .. } = parked else { panic!("{parked}") };
        self.ok(&human(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;
        let out = self.ok(&agent("agent-1"), "dispatch_task", args).await;
        assert_eq!(out["state"], "running", "{out}");
        let run_id = out["run_id"].as_str().unwrap().to_string();
        let env = wt.join("env.txt");
        for _ in 0..200 {
            if std::fs::metadata(&env).is_ok_and(|m| m.len() > 0) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let value = std::fs::read_to_string(wt.join("cred.txt")).unwrap();
        Live { task_id, run_id, wt, value }
    }

    /// End the run normally and wait for its outcome.
    async fn finish(&self, live: &Live) {
        std::fs::write(live.wt.join("go"), "").unwrap();
        for _ in 0..200 {
            let r = self.ok(&human(), "dispatch_delivery_receipt", json!({ "run_id": live.run_id })).await;
            if r["run_state"] == "finished" {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("run {} never finished", live.run_id);
    }

    fn verify(&self, value: &str) -> Result<credentials::Verified, &'static str> {
        credentials::verify(&self.hub, value).map_err(|r| r.check)
    }

    fn revoke_reason(&self, live: &Live) -> Option<String> {
        self.text(&format!(
            "SELECT revoke_reason FROM session_credentials WHERE kind = 'dispatch' AND run_id = '{}'",
            live.run_id
        ))
    }
}

/// The caller a verified credential's request runs as (what the HTTP
/// adapter builds).
fn session_caller(v: &credentials::Verified) -> Caller {
    Caller {
        label: v.subject.clone(),
        kind: ActorKind::Agent,
        profile: Profile::AcpSession,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: v.org.clone(),
        principal_kind: v.principal.as_ref().map(|p| p.0),
        principal_id: v.principal.as_ref().map(|p| p.1.clone()),
        oauth: None,
    }
}

impl H {
    /// Call `tool` as the holder of `g`, inside its grant.
    async fn as_grant(
        &self,
        v: &credentials::Verified,
        g: grant::SessionGrant,
        tool: &str,
        args: Value,
    ) -> Result<Value, UaError> {
        grant::scope(Some(Arc::new(g)), self.reg.call(&self.hub, &session_caller(v), tool, args)).await
    }
}

fn sha256_hex(v: &str) -> String {
    hex::encode(Sha256::digest(v.as_bytes()))
}

#[tokio::test]
async fn the_child_gets_a_run_credential_never_the_static_bearer() {
    let h = H::new(true);
    let live = h.launch("cred").await;
    let env = std::fs::read_to_string(live.wt.join("env.txt")).unwrap();
    assert!(!env.contains(STATIC_VALUE), "the static bearer reached the child");
    assert!(!env.contains("UA_AGENT_TOKENS"));

    // `uas_` + 43 base64url characters.
    let v = &live.value;
    assert!(v.starts_with("uas_") && v.len() == 47, "not a session credential shape");
    assert!(v[4..].bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));

    // Only its digest is stored, in one dispatch row bound to the run.
    let digest = sha256_hex(v);
    assert_eq!(
        h.count(
            "SELECT COUNT(*) FROM session_credentials WHERE token_sha256 = ?1 AND kind = 'dispatch'",
            &digest
        ),
        1
    );
    let row: Vec<Option<String>> = {
        let run_id = live.run_id.clone();
        h.hub
            .db()
            .read(move |c| {
                let mut stmt = c.prepare("SELECT * FROM session_credentials WHERE run_id = ?1")?;
                let n = stmt.column_count();
                Ok(stmt.query_row([run_id], |r| {
                    (0..n)
                        .map(|i| {
                            Ok(match r.get_ref(i)? {
                                rusqlite::types::ValueRef::Text(t) => {
                                    Some(String::from_utf8_lossy(t).into_owned())
                                }
                                rusqlite::types::ValueRef::Integer(n) => Some(n.to_string()),
                                _ => None,
                            })
                        })
                        .collect::<rusqlite::Result<Vec<_>>>()
                })?)
            })
            .unwrap()
    };
    assert!(row.iter().flatten().all(|c| !c.contains(v.as_str())), "a column holds the value");
    let (node, item, fence, task) = (
        h.text(&format!("SELECT node FROM session_credentials WHERE run_id = '{}'", live.run_id)),
        h.text(&format!("SELECT item_id FROM session_credentials WHERE run_id = '{}'", live.run_id)),
        h.text(&format!(
            "SELECT CAST(fence AS TEXT) FROM session_credentials WHERE run_id = '{}'",
            live.run_id
        )),
        h.text(&format!(
            "SELECT CAST(task_id AS TEXT) FROM session_credentials WHERE run_id = '{}'",
            live.run_id
        )),
    );
    assert_eq!((node.as_deref(), item.as_deref()), (Some(""), Some("")), "a dispatch row names no node item");
    assert_eq!(fence.as_deref(), Some("1"));
    assert_eq!(task, Some(live.task_id.to_string()));

    // The ledger and the run log never carry the value; the log names the id.
    assert_eq!(h.count("SELECT COUNT(*) FROM event_log WHERE instr(payload, ?1) > 0", v), 0);
    assert_eq!(h.count("SELECT COUNT(*) FROM event_log WHERE instr(payload, ?1) > 0", "uas_"), 0);
    let minted = h.count(
        "SELECT COUNT(*) FROM event_log WHERE channel = 'hub.session_credential.minted' \
         AND json_extract(payload, '$.kind') = 'dispatch' AND json_extract(payload, '$.run_id') = ?1",
        &live.run_id,
    );
    assert_eq!(minted, 1);
    let cid = h
        .text(&format!("SELECT credential_id FROM session_credentials WHERE run_id = '{}'", live.run_id))
        .unwrap();
    let log =
        std::fs::read_to_string(h.hub.cfg().home.join("runs").join(format!("{}.log", live.run_id))).unwrap();
    assert!(!log.contains(v.as_str()));
    assert!(log.contains(&format!("session credential {cid} issued")), "{log}");

    // It verifies while the run is live, as the run's agent, bound to the run.
    let ok = h.verify(v).expect("a live run's credential verifies");
    assert_eq!(ok.subject, "agent-1");
    assert_eq!(ok.org, ua_core::DEFAULT_ORG);
    assert_eq!(ok.grant.credential_id, cid);
    assert_eq!(ok.grant.task_id, Some(live.task_id));
    assert_eq!(ok.grant.binding, GrantBinding::DispatchRun { run_id: live.run_id.clone(), fence: 1 });

    // The run's end revokes it, with an event naming the id and the kind.
    h.finish(&live).await;
    assert_eq!(h.revoke_reason(&live).as_deref(), Some("run_finished"));
    assert_eq!(h.verify(v).unwrap_err(), "unknown_or_revoked");
    let revoked = h.count(
        "SELECT COUNT(*) FROM event_log WHERE channel = 'hub.session_credential.revoked' \
         AND json_extract(payload, '$.kind') = 'dispatch' AND json_extract(payload, '$.credential_id') = ?1",
        &cid,
    );
    assert_eq!(revoked, 1);
    assert_eq!(h.count("SELECT COUNT(*) FROM event_log WHERE instr(payload, ?1) > 0", v), 0);
}

#[tokio::test]
async fn a_harness_that_does_not_opt_in_gets_nothing() {
    let h = H::new(true);
    let live = h.launch("plain").await;
    assert_eq!(live.value, "", "no bearer without pass_agent_token");
    let env = std::fs::read_to_string(live.wt.join("env.txt")).unwrap();
    assert!(!env.contains(STATIC_VALUE) && !env.contains("uas_"));
    assert_eq!(h.count("SELECT COUNT(*) FROM session_credentials WHERE run_id = ?1", &live.run_id), 0);
    h.finish(&live).await;
}

#[tokio::test]
async fn with_the_switch_off_the_run_launches_without_a_credential() {
    let h = H::new(false);
    let live = h.launch("cred").await;
    assert_eq!(live.value, "", "never a fallback to the static bearer");
    let env = std::fs::read_to_string(live.wt.join("env.txt")).unwrap();
    assert!(!env.contains(STATIC_VALUE) && !env.contains("uas_"));
    assert_eq!(h.count("SELECT COUNT(*) FROM session_credentials WHERE run_id = ?1", &live.run_id), 0);
    // The ledger and the run log say why.
    let refused = h.count(
        "SELECT COUNT(*) FROM event_log WHERE channel = 'hub.session_credential.refused' \
         AND json_extract(payload, '$.check') = 'mint:disabled' AND json_extract(payload, '$.run_id') = ?1",
        &live.run_id,
    );
    assert_eq!(refused, 1);
    let launched = h.count(
        "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.dispatch.transition' \
         AND json_extract(payload, '$.state') = 'launched' \
         AND json_extract(payload, '$.session_credential.refused') = 'disabled' \
         AND json_extract(payload, '$.run_id') = ?1",
        &live.run_id,
    );
    assert_eq!(launched, 1);
    let log =
        std::fs::read_to_string(h.hub.cfg().home.join("runs").join(format!("{}.log", live.run_id))).unwrap();
    assert!(log.contains("session credential not issued (disabled)"), "{log}");
    h.finish(&live).await;
}

#[tokio::test]
async fn turning_the_switch_off_refuses_an_outstanding_credential() {
    let h = H::new(true);
    let live = h.launch("cred").await;
    assert!(h.verify(&live.value).is_ok());
    let mut off = h.hub.cfg().clone();
    off.session_credentials_enabled = false;
    let off_hub = Hub::new(off, h.hub.db().clone());
    assert_eq!(credentials::verify(&off_hub, &live.value).unwrap_err().check, "flag_off");
    h.finish(&live).await;
}

#[tokio::test]
async fn a_cancel_revokes_it_as_soon_as_it_is_requested() {
    let h = H::new(true);
    let live = h.launch("cred").await;
    assert!(h.verify(&live.value).is_ok());
    let out = h.ok(&agent("agent-1"), "dispatch_cancel", json!({ "run_id": live.run_id })).await;
    assert_eq!(out["state"], "cancelled", "{out}");
    assert_eq!(h.revoke_reason(&live).as_deref(), Some("cancelled"));
    assert_eq!(h.verify(&live.value).unwrap_err(), "unknown_or_revoked");
}

/// Each live check, provoked by changing the hub-owned row it reads: the
/// credential is refused and written as revoked with that check's reason.
#[tokio::test]
async fn each_run_check_refuses_and_revokes() {
    type Provoke = fn(&Live) -> String;
    let cases: [(&str, Provoke); 5] = [
        ("fence_changed", |l| {
            format!("UPDATE dispatch_runs SET fence = fence + 1 WHERE run_id = '{}'", l.run_id)
        }),
        ("run_lease_lapsed", |l| {
            format!(
                "UPDATE dispatch_runs SET lease_expires_at = '2000-01-01T00:00:00Z' WHERE run_id = '{}'",
                l.run_id
            )
        }),
        ("expired", |l| {
            format!(
                "UPDATE session_credentials SET expires_at = '2000-01-01T00:00:00Z' WHERE run_id = '{}'",
                l.run_id
            )
        }),
        ("task_closed", |l| format!("UPDATE tasks SET status = 'done' WHERE id = {}", l.task_id)),
        ("run_not_live", |l| {
            format!("UPDATE dispatch_runs SET state = 'failed' WHERE run_id = '{}'", l.run_id)
        }),
    ];
    // The supervisor check reads the process table (Linux and macOS): a
    // recorded supervisor start time that is not the hub's is a dead hub.
    let supervisor: (&str, Provoke) = ("supervisor_gone", |l| {
        format!(
            "UPDATE dispatch_runs SET supervisor_start_time = supervisor_start_time + 1 WHERE run_id = '{}'",
            l.run_id
        )
    });
    let inspects = cfg!(any(target_os = "linux", target_os = "macos"));
    for (check, provoke) in cases.into_iter().chain(inspects.then_some(supervisor)) {
        let h = H::new(true);
        let live = h.launch("cred").await;
        assert!(h.verify(&live.value).is_ok(), "{check}");
        h.sql(&provoke(&live)).unwrap();
        assert_eq!(h.verify(&live.value).unwrap_err(), check);
        assert_eq!(h.revoke_reason(&live).as_deref(), Some(check));
        assert_eq!(h.verify(&live.value).unwrap_err(), "unknown_or_revoked", "{check}: revoked for good");
        std::fs::write(live.wt.join("go"), "").unwrap();
    }
}

/// A retired agent's run credential is refused and revoked. (The retire
/// tool refuses an agent with a live run, so the retirement is written as a
/// lifecycle row here; the check reads the row, whichever path wrote it.)
#[tokio::test]
async fn a_retired_agent_is_refused() {
    let h = H::new(true);
    let live = h.launch("cred").await;
    assert!(h.verify(&live.value).is_ok());
    h.sql(
        "INSERT INTO agent_lifecycle (org_id, agent, state, action, reason, actor, since) \
         VALUES ('default', 'agent-1', 'retired', 'retire', 'decommissioned', 'operator', '2026-01-01T00:00:00Z')",
    )
    .unwrap();
    assert_eq!(h.verify(&live.value).unwrap_err(), "agent_retired");
    assert_eq!(h.revoke_reason(&live).as_deref(), Some("agent_retired"));
    assert_eq!(h.verify(&live.value).unwrap_err(), "unknown_or_revoked");
    std::fs::write(live.wt.join("go"), "").unwrap();
}

impl H {
    /// A hub with organization `org-b` (which may register developer
    /// agents) and no static token: a label a static token names is the
    /// default organization's by configuration, whichever row holds it, so
    /// only an unreserved label can be another organization's.
    fn with_org_b() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = config(&dir, true);
        cfg.agent_tokens = None;
        let h = Self { hub: Hub::in_memory(cfg).unwrap(), reg: builtin_registry(), dir };
        h.sql(
            "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) VALUES \
             ('org-b', 'org-b', 'Org B', '[\"developer\"]', '2026-01-01T00:00:00+00:00')",
        )
        .unwrap();
        h
    }

    /// Run `change` inside the launch's own transaction, right after the
    /// run's `claimed -> launched` write and before the mint reads the rows:
    /// the run already exists, bound to its agent's label and id, when the
    /// change lands.
    fn at_launch(&self, change: &str) {
        self.sql(&format!(
            "CREATE TRIGGER test_change_at_launch AFTER UPDATE OF state ON dispatch_runs \
             WHEN NEW.state = 'launched' BEGIN {change} END;"
        ))
        .unwrap();
    }

    /// The launch was refused a credential for `code`: the child got none,
    /// no credential row exists for the run, and the ledger, the `launched`
    /// transition and the run log say why.
    fn assert_mint_refused(&self, live: &Live, code: &str) {
        assert_eq!(live.value, "", "{code}: the child got a credential");
        let env = std::fs::read_to_string(live.wt.join("env.txt")).unwrap();
        assert!(!env.contains(STATIC_VALUE) && !env.contains("uas_"), "{code}: never a fallback");
        assert_eq!(
            self.count("SELECT COUNT(*) FROM session_credentials WHERE run_id = ?1", &live.run_id),
            0,
            "{code}: a credential row was written"
        );
        let refused = self.text(&format!(
            "SELECT group_concat(json_extract(payload, '$.check'), ',') FROM event_log \
             WHERE channel = 'hub.session_credential.refused' AND json_extract(payload, '$.run_id') = '{}'",
            live.run_id
        ));
        assert_eq!(refused, Some(format!("mint:{code}")), "the .refused event");
        let launched = self.count(
            &format!(
                "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.dispatch.transition' \
                 AND json_extract(payload, '$.state') = 'launched' \
                 AND json_extract(payload, '$.session_credential.refused') = '{code}' \
                 AND json_extract(payload, '$.run_id') = ?1"
            ),
            &live.run_id,
        );
        assert_eq!(launched, 1, "{code}: the launched transition");
        let minted = self.count(
            "SELECT COUNT(*) FROM event_log WHERE channel = 'hub.session_credential.minted' \
             AND json_extract(payload, '$.run_id') = ?1",
            &live.run_id,
        );
        assert_eq!(minted, 0, "{code}: a .minted event");
        let log =
            std::fs::read_to_string(self.hub.cfg().home.join("runs").join(format!("{}.log", live.run_id)))
                .unwrap();
        assert!(log.contains(&format!("session credential not issued ({code})")), "{log}");
    }
}

/// A run of the default organization whose agent's label another
/// organization holds by the time the run launches (the agent was renamed
/// away and org-b's agent took the label) is refused a credential
/// (`agent_rebound`): the label no longer names an agent of the run's
/// organization, and org-b's agent is never read (slice I9).
#[tokio::test]
async fn a_mint_for_a_label_only_another_organization_holds_is_refused() {
    let h = H::with_org_b();
    let b = Caller { org_id: "org-b".into(), ..agent("agent-b") };
    h.ok(&b, "agent_heartbeat", json!({})).await;
    h.at_launch(
        "UPDATE agents SET label = 'agent-9' WHERE label = 'agent-1'; \
         UPDATE agents SET label = 'agent-1' WHERE label = 'agent-b';",
    );
    let live = h.launch("cred").await;
    assert_eq!(
        h.text("SELECT org_id FROM agents WHERE label = 'agent-1'").as_deref(),
        Some("org-b"),
        "the label moved"
    );
    assert_eq!(
        h.text(&format!("SELECT org_id FROM dispatch_runs WHERE run_id = '{}'", live.run_id)).as_deref(),
        Some(ua_core::DEFAULT_ORG)
    );
    h.assert_mint_refused(&live, "agent_rebound");
    std::fs::write(live.wt.join("go"), "").unwrap();
}

/// A run whose recorded agent id is no longer the one its label names by
/// the time the run launches is refused a credential (`agent_rebound`):
/// the agent renamed away with no holder left (relabelled), or renamed away
/// and another agent of the same organization taking the label (rebound).
#[tokio::test]
async fn a_mint_for_a_relabelled_or_rebound_agent_is_refused() {
    let cases = [
        ("relabelled", "UPDATE agents SET label = 'agent-9' WHERE label = 'agent-1';"),
        (
            "rebound",
            "UPDATE agents SET label = 'agent-9' WHERE label = 'agent-1'; \
             UPDATE agents SET label = 'agent-1' WHERE label = 'agent-2';",
        ),
    ];
    for (case, change) in cases {
        let h = H::new(true);
        h.ok(&agent("agent-2"), "agent_heartbeat", json!({})).await;
        h.at_launch(change);
        let live = h.launch("cred").await;
        let recorded =
            h.text(&format!("SELECT agent_id FROM dispatch_runs WHERE run_id = '{}'", live.run_id)).unwrap();
        let now = h.text("SELECT (SELECT agent_id FROM agents WHERE label = 'agent-1')");
        assert_ne!(now.as_deref(), Some(recorded.as_str()), "{case}: the label names another id");
        assert_eq!(now.is_some(), case == "rebound", "{case}");
        h.assert_mint_refused(&live, "agent_rebound");
        std::fs::write(live.wt.join("go"), "").unwrap();
    }
}

/// A credential minted for a run of the default organization follows its
/// agent through a rename, whoever holds the label it was minted for in
/// another organization by then (slice I9): it is bound to the agent's id, and
/// never admits a caller as org-b's agent or into org-b.
#[tokio::test]
async fn a_credential_follows_its_agent_when_another_organization_takes_the_label() {
    let h = H::with_org_b();
    let b = Caller { org_id: "org-b".into(), ..agent("agent-b") };
    h.ok(&b, "agent_heartbeat", json!({})).await;
    let live = h.launch("cred").await;
    assert_eq!(h.verify(&live.value).expect("verifies before the move").org, ua_core::DEFAULT_ORG);
    h.sql(
        "UPDATE agents SET label = 'agent-9' WHERE label = 'agent-1'; \
         UPDATE agents SET label = 'agent-1' WHERE label = 'agent-b';",
    )
    .unwrap();
    assert_eq!(h.text("SELECT org_id FROM agents WHERE label = 'agent-1'").as_deref(), Some("org-b"));
    let v = h.verify(&live.value).expect("its own agent is still there");
    assert_eq!((v.org.as_str(), v.subject.as_str()), (ua_core::DEFAULT_ORG, "agent-9"));
    let own = h.text("SELECT agent_id FROM agents WHERE org_id = 'default' AND label = 'agent-9'");
    assert_eq!(v.principal.map(|(_, id)| id), own);
    std::fs::write(live.wt.join("go"), "").unwrap();
}

/// The grant is the node session credential's (the `acp-session` list
/// narrowed by the agent's own profile, `task_comment` confined to the run's
/// task), plus the run's own report when the agent's profile allows it, and
/// nothing else (no other dispatch tool, no task writes).
#[tokio::test]
async fn it_has_the_node_session_ceiling_and_task_confinement() {
    let h = H::new(true);
    let live = h.launch("cred").await;
    let other =
        h.ok(&agent("lead-1"), "task_add", json!({ "title": "Another task" })).await["id"].as_i64().unwrap();
    let v = h.verify(&live.value).unwrap();

    let own = ua_tools::sessions::default_profile(&h.hub, ua_core::DEFAULT_ORG, "agent-1");
    let expected: std::collections::BTreeSet<String> = h
        .reg
        .all()
        .map(|t| t.name)
        .filter(|t| {
            (Profile::AcpSession.allows_tool(t) || grant::DISPATCH_RUN_TOOLS.contains(t))
                && own.allows_tool(t)
        })
        .map(str::to_string)
        .collect();
    assert_eq!(v.grant.tools, expected);
    assert!(v.grant.tools.contains("task_comment"));
    assert!(own.allows_tool("dispatch_report_self"), "the test agent's profile allows the report");
    assert!(v.grant.tools.contains("dispatch_report_self") && !v.grant.tools.contains("task_add"));
    assert!(!Profile::AcpSession.allows_tool("dispatch_report_self"), "the profile itself is not widened");

    // The tool list a run credential sees is its grant, the report included.
    let caller = session_caller(&v);
    let seen: std::collections::BTreeSet<String> = grant::scope(Some(Arc::new(v.grant.clone())), async {
        h.reg.visible_to(&h.hub, &caller).into_iter().map(|t| t.name.to_string()).collect()
    })
    .await;
    assert_eq!(seen, v.grant.tools);
    let g = Some(Arc::new(v.grant.clone()));
    let call = |tool: &'static str, args: Value| {
        let (g, caller) = (g.clone(), caller.clone());
        let (reg, hub) = (&h.reg, &h.hub);
        async move { grant::scope(g, reg.call(hub, &caller, tool, args)).await }
    };
    let comment =
        |task: i64| json!({ "action": "append", "params": { "task_id": task, "body": "progress" } });
    call("task_comment", comment(live.task_id)).await.expect("its own task");
    let e = call("task_comment", comment(other)).await.unwrap_err();
    assert_eq!(e.reason_code(), Some("session_task_scope"), "{e}");
    for tool in ["task_add", "dispatch_task", "dispatch_cancel", "dispatch_resume"] {
        let e = call(tool, json!({})).await.unwrap_err();
        assert_eq!(e.reason_code(), Some("profile_denied"), "{tool}: {e}");
    }
    h.finish(&live).await;
}

/// A run credential reports its own run's outcome, and only that: never
/// another run, never at another fence, never once the run is terminal; and
/// a node grant cannot report at all.
#[tokio::test]
async fn the_run_credential_reports_only_on_its_own_run() {
    let h = H::new(true);
    let live = h.launch("cred").await;
    let other = h.launch("cred").await;
    let v = h.verify(&live.value).unwrap();
    let g = v.grant.clone();
    let report = |run: &str, fence: Option<i64>| {
        let mut a = json!({ "state": "blocked", "run_id": run, "failure_reason": "needs a decision" });
        if let Some(f) = fence {
            a["fence"] = json!(f);
        }
        a
    };
    let state = |run: &str| h.text(&format!("SELECT state FROM dispatch_runs WHERE run_id = '{run}'"));

    // Another run, even the same agent's: refused before it is read.
    let e = h.as_grant(&v, g.clone(), "dispatch_report_self", report(&other.run_id, None)).await.unwrap_err();
    assert_eq!(e.reason_code(), Some("session_run_scope"), "{e}");
    // Its own run at an older (or any other) fence.
    for fence in [0, 2] {
        let e = h.as_grant(&v, g.clone(), "dispatch_report_self", report(&live.run_id, Some(fence))).await;
        assert_eq!(e.unwrap_err().reason_code(), Some("session_run_scope"), "fence {fence}");
    }
    assert_eq!(state(&live.run_id).as_deref(), Some("running"));
    assert_eq!(state(&other.run_id).as_deref(), Some("running"));

    // A node grant holding the tool by name still cannot report.
    let node = grant::SessionGrant {
        binding: GrantBinding::NodeItem { item_id: "nd-0000000000000001".into() },
        ..g.clone()
    };
    let e = h.as_grant(&v, node, "dispatch_report_self", report(&live.run_id, None)).await.unwrap_err();
    assert_eq!(e.reason_code(), Some("session_tool_unscoped"), "{e}");

    // Its own run, at its own fence (filled in when omitted): recorded.
    let out = h.as_grant(&v, g.clone(), "dispatch_report_self", report(&live.run_id, None)).await.unwrap();
    assert_eq!(out["ok"], true, "{out}");
    assert_eq!(state(&live.run_id).as_deref(), Some("blocked"));
    assert_eq!(h.revoke_reason(&live).as_deref(), Some("run_blocked"), "the outcome revokes it");

    // After the run is terminal: the credential no longer verifies, and a
    // grant verified before the end is refused by the report itself.
    assert_eq!(h.verify(&live.value).unwrap_err(), "unknown_or_revoked");
    let late = h.as_grant(&v, g, "dispatch_report_self", report(&live.run_id, Some(1))).await.unwrap();
    assert_eq!(late["ok"], false, "{late}");
    assert_eq!(late["outcome"]["reason"], "already_terminal", "{late}");
    assert_eq!(state(&live.run_id).as_deref(), Some("blocked"));

    // A run whose fence moves on (a resume): the old credential is refused at
    // verify, and a grant verified before the move is refused by the report.
    let ov = h.verify(&other.value).unwrap();
    h.sql(&format!("UPDATE dispatch_runs SET fence = fence + 1 WHERE run_id = '{}'", other.run_id)).unwrap();
    let stale =
        h.as_grant(&ov, ov.grant.clone(), "dispatch_report_self", report(&other.run_id, None)).await.unwrap();
    assert_eq!(stale["ok"], false, "{stale}");
    assert_eq!(stale["outcome"]["reason"], "stale_fence", "{stale}");
    assert_eq!(state(&other.run_id).as_deref(), Some("running"));
    assert_eq!(h.verify(&other.value).unwrap_err(), "fence_changed");

    std::fs::write(live.wt.join("go"), "").unwrap();
    std::fs::write(other.wt.join("go"), "").unwrap();
}

/// A node row and a dispatch row can never stand in for each other: the
/// kind is fixed, each kind's binding is its own, and a dispatch row must
/// name a run of its own organization and task.
#[tokio::test]
async fn node_and_dispatch_credentials_are_not_interchangeable() {
    let h = H::new(true);
    let live = h.launch("cred").await;
    let rid = live.run_id.clone();
    let refused = |r: Result<(), UaError>, what: &str| assert!(r.is_err(), "{what} was accepted");

    // A dispatch row keeps its kind and binding.
    for set in
        ["kind = 'node'", "node = 'node-a'", "item_id = 'nd-0000000000000001'", "attempt = 1", "fence = 2"]
    {
        refused(h.sql(&format!("UPDATE session_credentials SET {set} WHERE run_id = '{rid}'")), set);
    }
    // A node row can never take a run binding or become a dispatch row.
    let node_row = "INSERT INTO session_credentials (org_id, credential_id, token_sha256, agent_label, node, \
                    item_id, attempt, tools_json, issued_by, issued_at, idle_expires_at, expires_at{cols}) \
                    VALUES ('default', 'aaaaaaaaaaaaaaaa', 'node-digest', 'agent-1', 'node-a', \
                    'nd-0000000000000001', 1, '[]', 'operator', 't0', '2999-01-01T00:00:00Z', \
                    '2999-01-01T00:00:00Z'{vals})";
    let insert = |cols: &str, vals: &str| node_row.replace("{cols}", cols).replace("{vals}", vals);
    refused(h.sql(&insert(", fence", ", 1")), "a node row with a fence");
    refused(
        h.sql(&insert(", kind, run_id, fence", &format!(", 'dispatch', '{rid}', 1"))),
        "a dispatch row naming a node",
    );
    h.sql(&insert("", "")).expect("a plain node row");
    refused(
        h.sql("UPDATE session_credentials SET kind = 'dispatch' WHERE credential_id = 'aaaaaaaaaaaaaaaa'"),
        "a node row turned dispatch",
    );
    refused(
        h.sql("UPDATE session_credentials SET node = '' WHERE credential_id = 'aaaaaaaaaaaaaaaa'"),
        "a node row losing its node",
    );
    // A dispatch row for a run that is not its task's.
    let dispatch_row = format!(
        "INSERT INTO session_credentials (org_id, kind, credential_id, token_sha256, agent_label, node, item_id, \
         attempt, task_id, run_id, fence, tools_json, issued_by, issued_at, idle_expires_at, expires_at) \
         VALUES ('default', 'dispatch', 'bbbbbbbbbbbbbbbb', 'run-digest', 'agent-1', '', '', 0, {task}, '{rid}', 1, \
         '[]', 'operator', 't0', '2999-01-01T00:00:00Z', '2999-01-01T00:00:00Z')",
        task = live.task_id + 1000
    );
    refused(h.sql(&dispatch_row), "a dispatch row naming another task's run");

    // An operator revoke of node items never reaches the run credential.
    h.ok(
        &human(),
        "coordination_manage",
        json!({ "action": "session_credential_revoke", "params": { "item_id": "nd-0000000000000001" } }),
    )
    .await;
    assert!(h.verify(&live.value).is_ok(), "the run credential survives a node item revoke");
    h.finish(&live).await;
}

/// A hub that crashed mid-run: its run's credential fails closed at the next
/// request (`supervisor_gone`, or `run_lease_lapsed` where processes cannot
/// be inspected), and the refusal leaves the run itself alone. Dispatch
/// never adopts a run across a restart; the startup sweep and the reaper
/// judge it by its lease, as they would without a credential. A real
/// restart cannot happen inside one test process, so the crash is written
/// the way a later hub sees it: the recorded supervisor is not this process.
#[tokio::test]
async fn a_crashed_hub_fails_the_credential_closed_and_leaves_the_run_alone() {
    let h = H::new(true);
    let live = h.launch("cred").await;
    assert!(h.verify(&live.value).is_ok());
    let row = |col: &str| {
        h.text(&format!("SELECT CAST({col} AS TEXT) FROM dispatch_runs WHERE run_id = '{}'", live.run_id))
    };
    let before =
        (row("state"), row("fence"), row("lease_expires_at"), row("termination_outcome"), row("pid"));

    let inspects = cfg!(any(target_os = "linux", target_os = "macos"));
    let (crash, check) = if inspects {
        ("supervisor_start_time = supervisor_start_time + 1", "supervisor_gone")
    } else {
        ("lease_expires_at = '2000-01-01T00:00:00Z'", "run_lease_lapsed")
    };
    h.sql(&format!("UPDATE dispatch_runs SET {crash} WHERE run_id = '{}'", live.run_id)).unwrap();
    assert_eq!(h.verify(&live.value).unwrap_err(), check);
    assert_eq!(h.revoke_reason(&live).as_deref(), Some(check));
    assert_eq!(h.verify(&live.value).unwrap_err(), "unknown_or_revoked");

    if inspects {
        // The run is untouched: same state, fence and lease, no outcome or
        // cancellation, and its child still running.
        let after =
            (row("state"), row("fence"), row("lease_expires_at"), row("termination_outcome"), row("pid"));
        assert_eq!(after, before);
        assert_eq!(before.0.as_deref(), Some("running"));
        let pid = before.4.as_deref().and_then(|p| p.parse::<i64>().ok());
        assert!(ua_tools::families::dispatch::executor::pid_is_alive(pid), "the child was not signalled");
        // A sweep with the lease still current leaves the run alone too.
        let sweep = ua_tools::families::dispatch::reaper::reap_expired_leases(&h.hub).unwrap();
        for k in ["reconciled", "renewed", "reclaimed", "failed"] {
            assert_eq!(sweep[k], json!([]), "{k}: {sweep}");
        }
        assert_eq!(row("state").as_deref(), Some("running"));
    }
    std::fs::write(live.wt.join("go"), "").unwrap();
}

/// A policy overlay that demotes the agent (`profile_defaults`) withholds
/// the report from its run credential too, whatever the overlay's rank
/// against `acp-session`: `research` ranks the same, `public` lower. A fresh
/// verify drops the tool from the grant and the tool list, and a grant
/// verified before the demotion is refused by the registry's own check.
#[tokio::test]
async fn a_policy_overlay_that_demotes_the_agent_withholds_the_report() {
    for overlay in ["research", "public"] {
        let dir = tempfile::tempdir().unwrap();
        let policy = dir.path().join("policy.yaml");
        std::fs::write(&policy, "rules:\n  - {name: allow_all, type: tool, tool: \"*\", action: allow}\n")
            .unwrap();
        let mut cfg = config(&dir, true);
        cfg.policy_file = Some(policy.clone());
        let h = H { hub: Hub::in_memory(cfg).unwrap(), reg: builtin_registry(), dir };
        let live = h.launch("cred").await;
        let report = json!({ "state": "blocked", "run_id": live.run_id, "failure_reason": "x" });
        let before = h.verify(&live.value).unwrap();
        assert!(before.grant.tools.contains("dispatch_report_self"), "{overlay}: held before the demotion");

        // The policy cache is keyed by the file's mtime: let it move.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        std::fs::write(
            &policy,
            format!(
                "profile_defaults:\n  agent-1: {overlay}\nrules:\n  - {{name: allow_all, type: tool, tool: \"*\", action: allow}}\n"
            ),
        )
        .unwrap();
        assert!(!overlay.parse::<Profile>().unwrap().allows_tool("dispatch_report_self"));

        // The agent's own bearer is refused...
        let e = h.call(&agent("agent-1"), "dispatch_report_self", report.clone()).await.unwrap_err();
        assert_eq!(e.reason_code(), Some("profile_denied"), "{overlay}: own bearer: {e}");
        // ...and so is its run credential: the grant no longer holds the
        // tool, the tool list hides it, and the call is refused.
        let v = h.verify(&live.value).unwrap();
        assert!(!v.grant.tools.contains("dispatch_report_self"), "{overlay}: {:?}", v.grant.tools);
        let caller = session_caller(&v);
        let listed: Vec<String> = grant::scope(Some(Arc::new(v.grant.clone())), async {
            h.reg.visible_to(&h.hub, &caller).into_iter().map(|t| t.name.to_string()).collect()
        })
        .await;
        assert!(!listed.iter().any(|t| t == "dispatch_report_self"), "{overlay}: listed {listed:?}");
        let e = h.as_grant(&v, v.grant.clone(), "dispatch_report_self", report.clone()).await.unwrap_err();
        assert_eq!(e.reason_code(), Some("profile_denied"), "{overlay}: fresh grant: {e}");
        // A grant verified before the demotion: the registry checks the
        // effective profile again (the equal-rank and the lowering branch).
        let e = h.as_grant(&before, before.grant.clone(), "dispatch_report_self", report).await.unwrap_err();
        assert_eq!(e.reason_code(), Some("profile_denied"), "{overlay}: stale grant: {e}");
        assert_eq!(
            h.text(&format!("SELECT state FROM dispatch_runs WHERE run_id = '{}'", live.run_id)).as_deref(),
            Some("running"),
            "{overlay}"
        );

        // Lifting the overlay gives the report back at the next request.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        std::fs::write(&policy, "rules:\n  - {name: allow_all, type: tool, tool: \"*\", action: allow}\n")
            .unwrap();
        assert!(h.verify(&live.value).unwrap().grant.tools.contains("dispatch_report_self"), "{overlay}");
        h.finish(&live).await;
    }
}

/// A policy file that cannot be loaded withholds the report (fails closed);
/// the rest of the grant is the configured ceiling as before.
#[tokio::test]
async fn an_unloadable_policy_withholds_the_report() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy.yaml");
    std::fs::write(&policy, "rules:\n  - {name: allow_all, type: tool, tool: \"*\", action: allow}\n")
        .unwrap();
    let mut cfg = config(&dir, true);
    cfg.policy_file = Some(policy.clone());
    let h = H { hub: Hub::in_memory(cfg).unwrap(), reg: builtin_registry(), dir };
    let live = h.launch("cred").await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    std::fs::write(&policy, "profile_defaults: [not, a, map\n").unwrap();
    let v = h.verify(&live.value).unwrap();
    assert!(!v.grant.tools.contains("dispatch_report_self"), "{:?}", v.grant.tools);
    assert!(v.grant.tools.contains("task_comment"));
    tokio::time::sleep(Duration::from_millis(1100)).await;
    std::fs::write(&policy, "rules:\n  - {name: allow_all, type: tool, tool: \"*\", action: allow}\n")
        .unwrap();
    h.finish(&live).await;
}
