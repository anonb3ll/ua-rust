//! Output handles (task #3071): `run_cmd` keeps a stream it cut short and
//! `tool_output_read` pages through it, through the governed registry path.
//!
//! A second organization is created at the storage level, as no tool creates
//! one yet; expiry is simulated by moving `expires_at` into the past.

use std::path::PathBuf;

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, UaError, identity::Transport};
use ua_tools::{Hub, Registry, builtin_registry};

struct Env {
    _home: tempfile::TempDir,
    _ws: tempfile::TempDir,
    ws: PathBuf,
    hub: Hub,
    reg: Registry,
}

fn setup_with(tweak: impl FnOnce(&mut Config)) -> Env {
    let home = tempfile::tempdir().unwrap();
    let ws_dir = tempfile::tempdir().unwrap();
    let ws = ws_dir.path().canonicalize().unwrap();
    let mut cfg = Config::for_home(home.path());
    cfg.workspace = Some(ws.clone());
    tweak(&mut cfg);
    let hub = Hub::in_memory(cfg).unwrap();
    Env { _home: home, _ws: ws_dir, ws, hub, reg: builtin_registry() }
}

fn setup() -> Env {
    setup_with(|_| {})
}

fn agent(label: &str, org: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some(format!("{label}-s")),
        transport: Transport::Mcp,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
    }
}

fn builder() -> Caller {
    agent("builder-1", DEFAULT_ORG)
}

impl Env {
    async fn call_as(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, who, tool, args).await
    }

    async fn ok(&self, tool: &str, args: Value) -> Value {
        self.call_as(&builder(), tool, args.clone()).await.unwrap_or_else(|e| panic!("{tool} {args}: {e}"))
    }

    /// `run_cmd cat <name>` over a file holding `body`.
    async fn cat(&self, name: &str, body: &str) -> Value {
        std::fs::write(self.ws.join(name), body).unwrap();
        self.ok("run_cmd", json!({ "command": format!("cat {name}") })).await
    }

    fn stored_content(&self) -> Vec<String> {
        self.hub
            .db()
            .read(|conn| {
                let mut st = conn.prepare("SELECT content FROM tool_outputs")?;
                let rows = st.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .unwrap()
    }
}

/// 5000 numbered lines, about 55 KB: over `run_cmd`'s 50 KB reply cap.
fn numbered(n: usize) -> String {
    (0..n).map(|i| format!("line-{i:05}\n")).collect()
}

#[tokio::test]
async fn a_truncated_run_returns_a_handle_that_reads_back_the_dropped_part() {
    let env = setup();
    let r = env.cat("big.txt", &numbered(5000)).await;
    assert_eq!(r["truncated"], true);
    assert_eq!(r["stdout"].as_str().unwrap().len(), 25 * 1024, "the reply cap is unchanged");
    let handle = r["output_handle"].as_str().expect("a handle for cut output").to_string();
    assert!(handle.starts_with("out_"));
    assert_eq!(r["output_streams"]["stdout"]["total_lines"], 5000);
    assert_eq!(r["output_streams"]["stdout"]["stored_truncated"], false);
    assert!(r["output_streams"].get("stderr").is_none(), "an empty stream is not stored");
    assert!(r["output_expires_at"].is_string());

    // A window from the part the reply dropped.
    let w = env.ok("tool_output_read", json!({ "handle": handle, "offset": 4000, "limit": 3 })).await;
    assert_eq!(w["total_lines"], 5000);
    assert_eq!(w["tool"], "run_cmd");
    assert_eq!(
        w["lines"],
        json!([
            { "n": 4000, "text": "line-04000" },
            { "n": 4001, "text": "line-04001" },
            { "n": 4002, "text": "line-04002" },
        ])
    );
    assert_eq!(w["next_offset"], 4003);

    // The end of the stream has no next window.
    let end = env.ok("tool_output_read", json!({ "handle": handle, "offset": 4998 })).await;
    assert_eq!(end["lines"].as_array().unwrap().len(), 2);
    assert_eq!(end["next_offset"], Value::Null);

    // Substring filter: matching lines only, with their numbers.
    let f =
        env.ok("tool_output_read", json!({ "handle": handle, "contains": "line-0499", "limit": 4 })).await;
    let ns: Vec<i64> = f["lines"].as_array().unwrap().iter().map(|l| l["n"].as_i64().unwrap()).collect();
    assert_eq!(ns, [4990, 4991, 4992, 4993]);
    assert_eq!(f["next_offset"], 4994, "more matches remain");
}

#[tokio::test]
async fn short_output_is_not_stored() {
    let env = setup();
    let r = env.cat("small.txt", "hello\n").await;
    assert_eq!(r["truncated"], false);
    assert!(r.get("output_handle").is_none());
    assert!(env.stored_content().is_empty());
}

#[tokio::test]
async fn retention_zero_stores_nothing() {
    let env = setup_with(|c| c.tool_output_retention_hours = 0);
    let r = env.cat("big.txt", &numbered(5000)).await;
    assert_eq!(r["truncated"], true);
    assert!(r.get("output_handle").is_none());
    assert!(env.stored_content().is_empty());
}

#[tokio::test]
async fn secrets_are_redacted_before_storage() {
    let env = setup();
    // An AWS-key-id-shaped value, built at runtime so no scanner sees one in
    // the source. Not an `...EXAMPLE` key: the redactor leaves placeholders.
    let key = format!("AKIA{}", "Q7RZ3MN8VB2KX5TD");
    let body = format!("{}aws_key={key}\n{}", numbered(3000), numbered(3000));
    let r = env.cat("leak.txt", &body).await;
    let handle = r["output_handle"].as_str().unwrap();
    assert!(r["output_streams"]["stdout"]["redactions"].as_i64().unwrap() >= 1);
    let f = env.ok("tool_output_read", json!({ "handle": handle, "contains": "aws_key=" })).await;
    let line = f["lines"][0]["text"].as_str().unwrap();
    assert!(!line.contains(&key), "{line}");
    assert!(f["redactions"].as_i64().unwrap() >= 1);
    for content in env.stored_content() {
        assert!(!content.contains(&key), "the key reached the database");
    }
}

#[tokio::test]
async fn only_the_owner_in_its_organization_can_read_a_handle() {
    let env = setup();
    env.hub
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at)
                 VALUES ('org-b', 'org-b', 'Org B', '[\"developer\"]', '2026-01-01T00:00:00+00:00')",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let r = env.cat("big.txt", &numbered(5000)).await;
    let handle = r["output_handle"].as_str().unwrap();
    let args = json!({ "handle": handle });

    let other_agent = agent("builder-2", DEFAULT_ORG);
    let same_label_other_org = agent("builder-1", "org-b");
    let other_principal =
        Caller { principal_kind: None, principal_id: Some("agent-other".into()), ..builder() };
    for who in [&other_agent, &same_label_other_org, &other_principal] {
        let e = env.call_as(who, "tool_output_read", args.clone()).await.unwrap_err();
        assert_eq!(e.code(), "not_found", "{} in {}: {e}", who.label, who.org_id);
    }
    // The owner still reads it.
    env.ok("tool_output_read", args).await;
}

#[tokio::test]
async fn expired_and_malformed_handles_are_not_found() {
    let env = setup();
    let r = env.cat("big.txt", &numbered(5000)).await;
    let handle = r["output_handle"].as_str().unwrap().to_string();
    env.hub
        .db()
        .write(|tx| {
            tx.execute("UPDATE tool_outputs SET expires_at = '2000-01-01T00:00:00+00:00'", [])?;
            Ok(())
        })
        .unwrap();
    let e = env.call_as(&builder(), "tool_output_read", json!({ "handle": handle })).await.unwrap_err();
    assert_eq!(e.code(), "not_found");

    // The next stored output purges the expired rows.
    env.cat("big2.txt", &numbered(5000)).await;
    assert_eq!(env.stored_content().len(), 1, "the expired row was purged on insert");

    for bad in ["", "out_", "out_ZZ", "../etc/passwd"] {
        let e = env.call_as(&builder(), "tool_output_read", json!({ "handle": bad })).await.unwrap_err();
        assert_eq!(e.code(), "not_found", "{bad:?}");
    }
}

#[tokio::test]
async fn bad_arguments_are_refused() {
    let env = setup();
    let r = env.cat("big.txt", &numbered(5000)).await;
    let handle = r["output_handle"].as_str().unwrap();
    for args in [
        json!({ "handle": handle, "limit": 0 }),
        json!({ "handle": handle, "limit": 2001 }),
        json!({ "handle": handle, "stream": "both" }),
        json!({ "handle": handle, "contains": "" }),
    ] {
        let e = env.call_as(&builder(), "tool_output_read", args.clone()).await.unwrap_err();
        assert_eq!(e.code(), "invalid_argument", "{args}: {e}");
    }
    // stderr exists only when the program wrote to it.
    let e = env
        .call_as(&builder(), "tool_output_read", json!({ "handle": handle, "stream": "stderr" }))
        .await
        .unwrap_err();
    assert_eq!(e.code(), "not_found");
}
