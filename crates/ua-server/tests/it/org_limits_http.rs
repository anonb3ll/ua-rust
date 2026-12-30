//! Organization limits at the transport edge
//! (`docs/organization-limits.md`): the shape of a refusal, what a request
//! of several calls costs, and that a refused request changes nothing.

#![cfg(feature = "mcp-server")]

use crate::common;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, Response, StatusCode, header};
use common::{get, json_body, post_json, text_body};
use secrecy::SecretString;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, UaError, identity::Transport};
use ua_server::{AppState, router};
use ua_store::mcp_tasks::{self, McpTaskBackingKind, NewMcpTask, TaskCapacityLimits};
use ua_tools::org_limits::{Clock, ORGANIZATION_LIMITED, ORGANIZATION_LIMITS_UNAVAILABLE, Permit, Work};
use ua_tools::{Hub, Spend, builtin_registry};

const BUILDER: &str = "limits-builder-token-not-real-0123456789";
const HUMAN: &str = "limits-operator-token-not-real-0123456789";
const REFUSED_TEXT: &str = "budget is used up";

/// Time moves only when a test says so.
#[derive(Default)]
struct FakeClock(AtomicU64);

impl Clock for FakeClock {
    fn now(&self) -> Duration {
        Duration::from_secs(self.0.load(Ordering::SeqCst))
    }
}

/// One request and one write accrue each second.
fn limits(in_flight: u32, writes_in_flight: u32) -> String {
    format!(
        "enabled: true\nceiling: {{requests_per_second: 1, request_burst: 50, writes_per_second: 1, \
         write_burst: 50, in_flight: {in_flight}, writes_in_flight: {writes_in_flight}}}\n"
    )
}

struct H {
    dir: tempfile::TempDir,
    clock: Arc<FakeClock>,
    hub: Hub,
    state: AppState,
    app: Router,
    _serving: Option<ua_store::ServeLock>,
}

fn limits_path(dir: &tempfile::TempDir) -> PathBuf {
    dir.path().join("limits.yaml")
}

/// `text` is the limits file; `None` leaves the key unset. With `on_disk`
/// the hub serves a file, whose readers do not wait for its writer.
fn setup_with(text: Option<&str>, on_disk: bool, tweak: impl FnOnce(&mut Config)) -> H {
    let dir = tempfile::tempdir().unwrap();
    let (work, flows) = (dir.path().join("work"), dir.path().join("workflows"));
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(&flows).unwrap();
    std::fs::write(
        flows.join("gated.yaml"),
        "description: saves a note after approval\nsteps:\n  - name: save\n    tool: memory_save\n    args:\n      content: demo\n",
    )
    .unwrap();
    let mut cfg = Config::for_home(dir.path());
    cfg.workspace = Some(work);
    cfg.workflow_dir = Some(flows);
    cfg.oauth_enabled = false;
    cfg.enforce_auth = true;
    cfg.public_url = Some(common::BASE.into());
    cfg.mcp_protocol_2026_enabled = true;
    cfg.mcp_tasks_extension_enabled = true;
    cfg.mcp_stateless_handles_enabled = true;
    cfg.shell_allowlist = vec!["echo".into(), "sleep".into()];
    cfg.approval_tools = vec!["task_delete".into(), "memory_save".into()];
    cfg.human_identities = vec!["operator".into()];
    cfg.profiles.insert("builder-1".into(), "developer".into());
    cfg.profiles.insert("operator".into(), "operator".into());
    cfg.agent_tokens = Some(SecretString::from(format!("builder-1:{BUILDER},operator:{HUMAN}")));
    if let Some(text) = text {
        std::fs::write(limits_path(&dir), text).unwrap();
        cfg.organization_limits_file = Some(limits_path(&dir));
    }
    tweak(&mut cfg);
    let (hub, serving) = if on_disk {
        let lock = ua_store::ServeLock::acquire(&cfg.db_path()).unwrap();
        (Hub::open_serving(cfg, &lock).unwrap(), Some(lock))
    } else {
        (Hub::in_memory(cfg).unwrap(), None)
    };
    ua_tools::people::bootstrap(&hub).unwrap();
    let clock = Arc::new(FakeClock::default());
    hub.set_org_limits_clock(clock.clone());
    // Load the file now, so budgets accrue from second 0.
    hub.org_limits_fault();
    let state = AppState::new(hub.clone(), Arc::new(builtin_registry()));
    let app = router(state.clone(), CancellationToken::new());
    H { dir, clock, hub, state, app, _serving: serving }
}

fn setup(text: &str) -> H {
    setup_with(Some(text), false, |_| {})
}

fn builder() -> Caller {
    Caller {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

impl H {
    fn advance(&self, seconds: u64) {
        self.clock.0.fetch_add(seconds, Ordering::SeqCst);
    }

    async fn send(&self, req: Request<Body>) -> Response<Body> {
        self.app.clone().oneshot(req).await.unwrap()
    }

    async fn get(&self, path: &str) -> Response<Body> {
        self.send(get(path, None, Some(BUILDER))).await
    }

    async fn post_as(&self, token: &str, path: &str, body: Value) -> Response<Body> {
        self.send(post_json(path, &body, &[("authorization", &format!("Bearer {token}"))])).await
    }

    async fn post(&self, path: &str, body: Value) -> Response<Body> {
        self.post_as(BUILDER, path, body).await
    }

    async fn take(&self, work: Work) -> Result<Option<Arc<Permit>>, UaError> {
        let spend = Spend::Work { operation: "held", work };
        self.state.registry.org_permit(&self.hub, &builder(), spend).await
    }

    /// Spend every request the organization has; how many there were.
    async fn drain(&self) -> u32 {
        let mut spent = 0;
        while self.take(Work::Read).await.map(|p| assert!(p.is_some(), "limits are off")).is_ok() {
            spent += 1;
        }
        spent
    }

    /// Calls and writes running in the organization.
    fn running(&self) -> (u32, u32) {
        let u = self.hub.org_limits_usage(&builder()).expect("limits are on");
        (u.in_flight, u.writes_in_flight)
    }

    async fn settles(&self, want: (u32, u32)) {
        for _ in 0..500 {
            if self.running() == want {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{:?} calls and writes are running, not {want:?}", self.running());
    }

    fn count(&self, table: &str) -> i64 {
        let sql = format!("SELECT COUNT(*) FROM {table}");
        self.hub.db().read(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?)).unwrap()
    }

    /// One MCP `2026-07-28` request; the JSON-RPC answer.
    async fn mcp(&self, method: &str, name: &str, params: Value) -> Value {
        self.mcp_with(method, name, params, None).await.0
    }

    /// The same with an `X-UA-Context-Handle` header, and the one answered.
    async fn mcp_with(
        &self,
        method: &str,
        name: &str,
        mut params: Value,
        handle: Option<&str>,
    ) -> (Value, Option<String>) {
        params["_meta"] = json!({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {
                "extensions": { "io.modelcontextprotocol/tasks": {} },
                "elicitation": { "url": {} },
            },
            "io.modelcontextprotocol/clientInfo": { "name": "limits-test", "version": "0.1" },
        });
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        let auth = format!("Bearer {BUILDER}");
        let mut headers = vec![
            ("authorization", &*auth),
            ("accept", "application/json, text/event-stream"),
            ("mcp-protocol-version", "2026-07-28"),
            ("mcp-method", method),
            ("mcp-name", name),
            ("host", "localhost"),
        ];
        headers.extend(handle.map(|h| ("x-ua-context-handle", h)));
        let resp = self.send(post_json("/mcp", &body, &headers)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let answered =
            resp.headers().get("x-ua-context-handle").map(|v| v.to_str().expect("ASCII").to_string());
        let text = text_body(resp).await;
        let json = text.lines().map(|l| l.trim_start_matches("data:").trim()).find(|l| l.starts_with('{'));
        let json = json.unwrap_or_else(|| panic!("no JSON-RPC answer: {text}"));
        (serde_json::from_str(json).unwrap(), answered)
    }

    async fn tool(&self, name: &str, args: Value) -> Value {
        self.mcp("tools/call", name, json!({ "name": name, "arguments": args })).await
    }

    async fn task(&self, method: &str, id: &str) -> Value {
        let mut params = json!({ "taskId": id });
        if method == "tasks/update" {
            params["inputResponses"] = json!({});
        }
        self.mcp(method, id, params).await
    }

    /// Poll a task, paying for each look, until its status is `want`.
    async fn reaches(&self, id: &str, want: &str) -> Value {
        let mut last = Value::Null;
        for _ in 0..300 {
            self.advance(1);
            last = self.task("tasks/get", id).await;
            if last["result"]["status"] == want {
                return last["result"].clone();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("task {id} never became {want}: {last}");
    }

    fn task_row(&self, id: &str) -> mcp_tasks::McpTaskRow {
        let id = id.to_string();
        self.hub.db().read(move |c| mcp_tasks::get_by_id(c, DEFAULT_ORG, &id)).unwrap().expect("the task row")
    }

    /// A `working` task of the caller with no worker behind it.
    fn seed_task(&self, id: &str, expires_at: &str) {
        let (id, expires_at) = (id.to_string(), expires_at.to_string());
        self.hub
            .db()
            .write(move |tx| {
                let task = NewMcpTask {
                    task_id: &id,
                    org_id: DEFAULT_ORG,
                    owner_key: &owner_key(),
                    principal_digest: None,
                    tool_name: "run_cmd",
                    backing_kind: McpTaskBackingKind::InProcess,
                    backing_id: None,
                    status_message: None,
                    now: "2026-12-01T00:00:00+00:00",
                    ttl_ms: 60_000,
                    expires_at: &expires_at,
                };
                // Room for the seeds whatever has expired: this insert must
                // not be the one that prunes.
                mcp_tasks::insert_checked(tx, &task, TaskCapacityLimits::default())
            })
            .unwrap();
    }
}

fn owner_key() -> String {
    let id = ua_server::auth::AuthIdentity {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        verified: true,
        grant: None,
        org_id: DEFAULT_ORG.into(),
        principal: None,
        hub_bearer: true,
        oauth_grant_id: None,
        oauth_client_id: None,
        transport: ua_server::uds::Transport::Tcp,
    };
    ua_server::mcp_sessions::CallerOwner::from_identity(&id).unwrap().owner_key
}

/// The one HTTP refusal: 429, `Retry-After`, and exactly these three fields.
async fn assert_limited(resp: Response<Body>, resource: &str) {
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let wait = resp.headers()[header::RETRY_AFTER].to_str().unwrap().parse::<u64>().unwrap();
    assert!(wait >= 1);
    let want = json!({ "error": ORGANIZATION_LIMITED, "resource": resource, "retry_after_seconds": wait });
    assert_eq!(json_body(resp).await, want);
}

/// The same three fields inside an MCP error envelope.
fn assert_limited_fields(envelope: &Value, resource: &str) {
    assert_eq!(envelope["error"], ORGANIZATION_LIMITED, "{envelope}");
    assert_eq!(envelope["resource"], resource, "{envelope}");
    assert!(envelope["retry_after_seconds"].as_u64().is_some_and(|s| s >= 1), "{envelope}");
    // What the envelope always had is still there.
    assert_eq!(envelope["reason_code"], ORGANIZATION_LIMITED, "{envelope}");
    assert!(envelope["message"].is_string(), "{envelope}");
}

// ---------------------------------------------------------------------------
// The shape of an answer.

/// Text without what differs between two hubs: tokens, times and how many
/// seconds old a card is.
fn settled(text: &str) -> String {
    let mut before = "";
    text.split(['"', '>', '<'])
        .filter(|w| std::mem::replace(&mut before, w) != "age_s" && w.len() < 40 && !w.contains("20"))
        .collect::<Vec<_>>()
        .join("|")
}

#[tokio::test]
async fn limits_that_are_off_change_no_answer() {
    async fn answers(h: &H) -> Vec<(StatusCode, String)> {
        let mut out = Vec::new();
        for resp in [
            h.post("/api/tools/task_add", json!({ "title": "x" })).await,
            h.post("/api/tools/no_such_tool", json!({})).await,
            h.post("/api/tools/run_list", json!({ "limit": "x" })).await,
            h.get("/api/board").await,
            h.get("/api/nodes").await,
            h.get("/ui/messages").await,
            h.get("/ui/runs/none").await,
        ] {
            out.push((resp.status(), settled(&text_body(resp).await)));
        }
        for path in ["/api/events/stream", "/ui/activity/stream", "/api/events/stream?org_id=org-z"] {
            let resp = h.get(path).await;
            let kind = resp.headers()[header::CONTENT_TYPE].to_str().unwrap().to_string();
            out.push((resp.status(), kind));
        }
        out.push((StatusCode::OK, h.tool("task_list", json!({})).await.to_string().len().to_string()));
        out
    }
    let unset = setup_with(None, false, |_| {});
    let want = answers(&unset).await;
    assert_eq!(want[0].0, StatusCode::OK);
    assert_eq!(want[6].0, StatusCode::NOT_FOUND);
    let off = setup("enabled: false\n");
    assert_eq!(answers(&off).await, want);
    assert!(off.hub.org_limits_usage(&builder()).is_none());
    // Nor does a budget nobody reaches.
    let roomy = setup(&limits(9, 9));
    roomy.advance(50);
    assert_eq!(answers(&roomy).await, want);
}

#[tokio::test]
async fn every_http_error_mapper_answers_a_refusal_alike() {
    let h = setup(&limits(9, 9));
    let calls = h.count("tool_calls");
    for resp in [
        h.post("/api/tools/task_list", json!({})).await,
        h.get("/api/tasks").await,
        h.get("/api/board").await,
        h.get("/api/sessions").await,
        h.get("/api/nodes").await,
        h.get("/api/nodes/acceptance").await,
        h.get("/api/node/config?node=node-a").await,
        h.post("/api/node/heartbeat", json!({ "node": "node-a" })).await,
        h.post("/api/node/session_credential", json!({ "node": "node-a", "item_id": "x" })).await,
        h.post("/api/inbox/session", json!({ "external_session_id": "claude_code:1" })).await,
        h.get("/api/inbox/summary").await,
        h.get("/api/runs").await,
        h.get("/api/work-proposals").await,
        h.get("/api/events/stream").await,
        h.get("/ui/activity/stream").await,
        h.post("/api/approvals/request", json!({ "tool": "task_delete", "payload": { "id": 1 } })).await,
    ] {
        assert_limited(resp, "requests").await;
    }
    for path in ["/ui/runs", "/ui/agents"] {
        let resp = h.get(path).await;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS, "{path}");
        assert!(resp.headers().contains_key(header::RETRY_AFTER), "{path}");
        assert!(text_body(resp).await.contains("Try again later"), "{path}");
    }
    assert_eq!(h.count("tool_calls"), calls, "a refusal wrote a row");

    // A caller who is not let in never reaches a budget.
    let before = h.hub.org_limits_usage(&builder()).unwrap();
    for path in ["/api/board", "/ui/runs", "/api/events/stream", "/api/nodes"] {
        let resp = h.send(get(path, None, None)).await;
        assert_ne!(resp.status(), StatusCode::TOO_MANY_REQUESTS, "{path}");
        assert_ne!(resp.status(), StatusCode::OK, "{path}");
    }
    assert_eq!(h.hub.org_limits_usage(&builder()).unwrap(), before);
}

/// What `examples/bench_mixed.rs` counts as throttled is what this server
/// answers, on each path the benchmark drives.
#[tokio::test]
async fn the_mixed_benchmark_counts_a_real_refusal_as_capacity() {
    use crate::bench_mixed::bench_mixed::{Outcome, classify_http_response, registry_outcome};
    let capacity = Outcome::Capacity(ORGANIZATION_LIMITED.into());
    let h = setup(&limits(1, 1));
    let refused = async |resource: &str| {
        for resp in [
            h.post("/api/tools/task_list", json!({})).await,
            h.post("/api/tools/task_add", json!({ "title": "x" })).await,
            h.get("/api/board").await,
            h.get("/api/events/stream").await,
        ] {
            let status = resp.status();
            assert!(resp.headers().contains_key(header::RETRY_AFTER));
            let body = json_body(resp).await;
            assert_eq!(body["resource"], resource);
            assert_eq!(classify_http_response(status, body.to_string().as_bytes()), capacity);
        }
        let direct = h.state.registry.call(&h.hub, &builder(), "task_list", json!({})).await;
        assert_eq!(registry_outcome(&direct), capacity);
        assert_eq!(direct.unwrap_err().details().unwrap()["resource"], resource);
    };
    refused("requests").await;
    h.advance(9);
    let _slot = h.take(Work::Write).await.unwrap();
    refused("in_flight").await;

    // Limits that cannot be enforced are a failure of the run, not a throttle.
    let broken = setup("enabled: true\n");
    let resp = broken.get("/api/board").await;
    let status = resp.status();
    let outcome = classify_http_response(status, text_body(resp).await.as_bytes());
    assert!(matches!(outcome, Outcome::Error(_)), "{outcome:?}");
}

#[tokio::test]
async fn limits_that_cannot_be_enforced_are_a_503() {
    let h = setup("enabled: true\n");
    for resp in [
        h.post("/api/tools/task_list", json!({})).await,
        h.get("/api/board").await,
        h.get("/api/events/stream").await,
    ] {
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(!resp.headers().contains_key(header::RETRY_AFTER));
        assert_eq!(text_body(resp).await, format!(r#"{{"error":"{ORGANIZATION_LIMITS_UNAVAILABLE}"}}"#));
    }
    assert_eq!(h.get("/ui/runs").await.status(), StatusCode::SERVICE_UNAVAILABLE);
    let refused = h.tool("task_list", json!({})).await;
    assert_eq!(refused["result"]["structuredContent"]["error"], ORGANIZATION_LIMITS_UNAVAILABLE, "{refused}");
    // The operator can still look and decide.
    for path in ["/healthz", "/readyz", "/api/approvals"] {
        assert_eq!(h.get(path).await.status(), StatusCode::OK, "{path}");
    }
}

// ---------------------------------------------------------------------------
// What a request costs.

/// With one slot and exactly one request (and write) to spend, a view that
/// asked for a second permit would be refused part of the way through.
#[tokio::test]
async fn a_request_of_many_calls_is_charged_once() {
    let h = setup(&limits(1, 1));
    h.advance(3);
    h.post("/api/tools/task_add", json!({ "title": "demo" })).await;
    h.drain().await;
    for path in [
        "/api/tasks?completed_after=2026-01-01",
        "/api/board?include_cancelled=1",
        "/api/nodes",
        "/ui/agents",
        "/ui/messages",
        "/ui/runs",
        "/ui/routines",
        "/ui/costs",
        "/ui/memory",
        "/ui/memory?q=cache",
        "/ui/memory?q=&tag=x",
        "/ui/kg",
        "/ui/kg?q=x",
        "/ui/kg/review",
        "/ui/kg/graph",
        "/ui/kg/graph?mode=kg_path&from=a&to=b",
        "/ui/computations",
        "/ui/activity",
        "/ui/activity?verify=1",
    ] {
        h.advance(1);
        let resp = h.get(path).await;
        assert_eq!(resp.status(), StatusCode::OK, "{path}");
        let body = text_body(resp).await;
        assert!(!body.contains(REFUSED_TEXT), "{path} was refused part of the way: {body}");
        assert_eq!(h.running(), (0, 0), "{path}");
        assert_eq!(h.drain().await, 0, "{path} cost nothing");
    }
    // Pages of one thing, which is not there.
    for path in ["/ui/runs/none", "/ui/memory/1", "/ui/kg/entities/none", "/ui/computations/none"] {
        h.advance(1);
        let resp = h.get(path).await;
        assert_ne!(resp.status(), StatusCode::TOO_MANY_REQUESTS, "{path}");
        assert!(!text_body(resp).await.contains(REFUSED_TEXT), "{path}");
        assert_eq!(h.drain().await, 0, "{path} cost nothing");
    }
    let sessions = h.count("agent_sessions");
    let register = json!({
        "external_session_id": "claude_code:1", "wake": true, "include_context_pack": true,
    });
    assert_limited(h.post("/api/inbox/session", register.clone()).await, "requests").await;
    assert_eq!(h.count("agent_sessions"), sessions, "a refused registration left a session");
    h.advance(1);
    let resp = h.post("/api/inbox/session", register).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = json_body(resp).await;
    assert_eq!(body["wake"], true, "{body}");
    assert!(body.get("context_pack_unavailable").is_none(), "{body}");
    assert_eq!(h.drain().await, 0);

    // Redirects, the application shell and static files are not work.
    for path in [
        "/ui",
        "/ui/work",
        "/ui/plans",
        "/ui/plans/none",
        "/ui/delegations/1",
        "/ui/app",
        "/ui/static/ui.css",
        "/healthz",
        "/readyz",
        "/login",
    ] {
        assert_ne!(h.get(path).await.status(), StatusCode::TOO_MANY_REQUESTS, "{path}");
    }
}

#[tokio::test]
async fn a_refused_page_leaves_no_row_and_an_admitted_one_leaves_its_one() {
    let h = setup(&limits(1, 1));
    for path in ["/api/tasks", "/api/board"] {
        let before = h.count("tool_calls");
        assert_limited(h.get(path).await, "requests").await;
        assert_eq!(h.count("tool_calls"), before, "{path}");
        h.advance(1);
        assert_eq!(h.get(path).await.status(), StatusCode::OK);
        assert_eq!(h.count("tool_calls"), before + 1, "{path}");
    }
}

/// Anyone a hub without enforced authentication lets in is the default
/// organization, and pays like it.
#[tokio::test]
async fn an_open_hub_charges_its_one_organization() {
    let h = setup_with(Some(&limits(1, 1)), false, |cfg| cfg.enforce_auth = false);
    h.advance(1);
    assert_eq!(h.send(get("/api/tasks", None, None)).await.status(), StatusCode::OK);
    assert_limited(h.send(get("/api/tasks", None, None)).await, "requests").await;
}

#[tokio::test]
async fn a_stream_pays_for_its_setup_and_holds_nothing_while_open() {
    let h = setup(&limits(1, 1));
    for path in ["/api/events/stream?after_seq=0", "/ui/activity/stream"] {
        assert_limited(h.get(path).await, "requests").await;
        h.advance(1);
        let open = h.get(path).await;
        assert_eq!(open.status(), StatusCode::OK);
        assert_eq!(h.running(), (0, 0), "{path} holds a slot while it delivers");
        assert_eq!(h.drain().await, 0, "{path}");
        // Another call has the only slot while the stream is still open.
        h.advance(1);
        assert_eq!(h.post("/api/tools/task_list", json!({})).await.status(), StatusCode::OK);
        drop(open);
    }
}

// ---------------------------------------------------------------------------
// Approvals.

#[tokio::test]
async fn filing_an_approval_holds_its_slot_until_the_row_is_written() {
    let h = setup_with(Some(&limits(2, 1)), true, |_| {});
    let file = || h.post("/api/approvals/request", json!({ "tool": "task_delete", "payload": { "id": 1 } }));
    assert_limited(file().await, "requests").await;
    assert_eq!(h.count("approvals"), 0);

    // Another writer keeps the database busy, so the insert has to wait.
    let ((held_tx, held_rx), (release_tx, release_rx)) = (mpsc::channel(), mpsc::channel::<()>());
    let db = h.hub.db().clone();
    let writer = std::thread::spawn(move || {
        db.write(|_| {
            held_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            Ok(())
        })
        .unwrap();
    });
    held_rx.recv().unwrap();
    h.advance(1);
    let (app, body) = (h.app.clone(), json!({ "tool": "task_delete", "payload": { "id": 1 } }));
    let auth = format!("Bearer {BUILDER}");
    let req = post_json("/api/approvals/request", &body, &[("authorization", &auth)]);
    let filing = tokio::spawn(async move { app.oneshot(req).await.unwrap() });
    h.settles((1, 1)).await;
    // Long enough for every check before the insert to have finished.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(h.running(), (1, 1), "the slot was given back before the approval was filed");
    assert!(!filing.is_finished());
    release_tx.send(()).unwrap();
    assert_eq!(filing.await.unwrap().status(), StatusCode::ACCEPTED);
    writer.join().unwrap();
    assert_eq!(h.count("approvals"), 1);
    h.settles((0, 0)).await;
}

/// An exempt control can be asked for with nothing left, and the caps on open
/// requests still bound that. A call that is charged cannot.
#[tokio::test]
async fn asking_for_a_gated_control_needs_no_budget() {
    let h = setup_with(Some(&limits(1, 1)), false, |cfg| {
        cfg.approval_tools = vec!["dispatch_cancel".into(), "task_delete".into()];
    });
    let file = |tool: &'static str, payload: Value| {
        h.post("/api/approvals/request", json!({ "tool": tool, "payload": payload }))
    };
    assert_limited(file("task_delete", json!({ "id": 1 })).await, "requests").await;
    assert_eq!(h.count("approvals"), 0);
    let used = h.hub.org_limits_usage(&builder());
    let mut filed = 0;
    let last = loop {
        let resp = file("dispatch_cancel", json!({ "run_id": format!("run-{filed}") })).await;
        if resp.status() != StatusCode::ACCEPTED {
            break resp;
        }
        filed += 1;
        assert_eq!(h.count("approvals"), filed);
        assert!(filed <= 20, "nothing bounds the requests");
    };
    assert_eq!(filed, 20);
    let body = text_body(last).await;
    assert!(!body.contains(ORGANIZATION_LIMITED), "{body}");
    assert_eq!(h.hub.org_limits_usage(&builder()), used, "a control was charged or refused");
}

// ---------------------------------------------------------------------------
// MCP.

#[tokio::test]
async fn an_mcp_call_is_charged_once_and_a_refusal_mints_nothing() {
    let h = setup(&limits(1, 1));
    let start = || h.tool("session_start", json!({ "kind": "agent" }));
    let calls = h.count("tool_calls");
    for (tool, args) in [
        ("task_list", json!({})),
        ("session_start", json!({ "kind": "agent" })),
        ("run_cmd", json!({ "command": "echo x" })),
        // Arguments the tool would not take are charged like any call.
        ("run_cmd", json!({ "command": 7 })),
    ] {
        let refused = h.tool(tool, args).await;
        assert_eq!(refused["result"]["isError"], true, "{refused}");
        assert_limited_fields(&refused["result"]["structuredContent"], "requests");
    }
    for (method, name, params) in [
        ("resources/read", "ua://tasks/open", json!({ "uri": "ua://tasks/open" })),
        ("prompts/list", "", json!({})),
    ] {
        let refused = h.mcp(method, name, params).await;
        assert_limited_fields(&refused["error"]["data"], "requests");
    }
    // A request that asks for a handle itself has it minted ahead of its
    // budget; a refusal takes it back, whatever the method.
    let call = |tool: &str, args: Value| json!({ "name": tool, "arguments": args });
    for (method, name, params) in [
        ("tools/call", "task_list", call("task_list", json!({}))),
        ("tools/call", "session_start", call("session_start", json!({ "kind": "agent" }))),
        ("tasks/get", "task-none", json!({ "taskId": "task-none" })),
        ("tasks/update", "task-none", json!({ "taskId": "task-none", "inputResponses": {} })),
        ("resources/read", "ua://tasks/open", json!({ "uri": "ua://tasks/open" })),
        ("prompts/list", "", json!({})),
        ("prompts/get", "skill:demo@1", json!({ "name": "skill:demo@1" })),
    ] {
        let (refused, handle) = h.mcp_with(method, name, params, Some("new")).await;
        assert!(refused.to_string().contains(ORGANIZATION_LIMITED), "{method}: {refused}");
        assert_eq!(handle, None, "{method} answered with a handle");
        assert_eq!(h.count("mcp_context_handles"), 0, "{method} left a handle");
    }
    assert_eq!(h.count("mcp_context_handles"), 0);
    assert_eq!(h.count("agent_sessions"), 0);
    assert_eq!(h.count("mcp_tasks"), 0);
    assert_eq!(h.count("tool_calls"), calls);

    // The handle, the session and the call itself are one write.
    h.advance(1);
    let started = start().await;
    assert_eq!(started["result"]["isError"], false, "{started}");
    assert_eq!((h.count("mcp_context_handles"), h.count("agent_sessions")), (1, 1));
    assert_eq!(h.running(), (0, 0));
    assert_eq!(h.drain().await, 0);
}

/// A refusal takes back only what its own request minted.
#[tokio::test]
async fn a_refusal_leaves_a_handle_the_caller_already_has() {
    let h = setup(&limits(1, 1));
    let list = |handle: String| {
        let params = json!({ "name": "task_list", "arguments": {} });
        let h = &h;
        async move { h.mcp_with("tools/call", "task_list", params, Some(&handle)).await }
    };
    h.advance(1);
    let (_, minted) = list("new".into()).await;
    let minted = minted.expect("an admitted request keeps its handle");
    for handle in ["new".to_string(), minted.clone()] {
        let (refused, answered) = list(handle).await;
        assert_limited_fields(&refused["result"]["structuredContent"], "requests");
        assert_eq!(answered.as_ref(), Some(&minted));
        assert_eq!(h.count("mcp_context_handles"), 1);
    }
    h.advance(1);
    let (admitted, _) = list(minted).await;
    assert_eq!(admitted["result"]["isError"], false, "{admitted}");
}

#[tokio::test]
async fn a_refused_task_create_reads_as_limited_and_touches_no_task() {
    let h = setup(&limits(2, 2));
    // The caller has no task slot left either, and one task to be expired.
    for i in 0..mcp_tasks::MAX_ACTIVE_PER_OWNER {
        h.seed_task(&format!("task-{i}"), "2099-01-01T00:00:00+00:00");
    }
    let run = || h.tool("run_cmd", json!({ "command": "echo x" }));
    let before = h.count("mcp_tasks");
    let refused = run().await;
    assert_limited_fields(&refused["result"]["structuredContent"], "requests");
    assert_eq!(h.count("mcp_tasks"), before);
    h.advance(1);
    let full = run().await;
    assert_eq!(full["error"]["data"]["error"], "resource_exhausted", "{full}");
}

#[tokio::test]
async fn an_expired_task_is_settled_by_an_admitted_get_only() {
    let h = setup(&limits(3, 1));
    h.seed_task("task-old", "2026-12-01T00:01:00+00:00");
    let before = h.task_row("task-old");
    let refused = h.task("tasks/get", "task-old").await;
    assert_limited_fields(&refused["error"]["data"], "requests");
    assert_eq!(h.task_row("task-old"), before, "a refused get did upkeep");

    // No write to spend, and reading still settles the task.
    h.advance(3);
    let _writes = h.take(Work::Write).await.unwrap();
    assert_eq!(h.take(Work::Write).await.unwrap_err().reason_code(), Some(ORGANIZATION_LIMITED));
    let got = h.task("tasks/get", "task-old").await;
    assert_eq!(got["result"]["status"], "failed", "{got}");
    assert_eq!(h.task_row("task-old").status, mcp_tasks::McpTaskStatus::Failed);
    assert_eq!(h.drain().await, 1);
}

#[tokio::test]
async fn a_refused_update_leaves_the_task_waiting_and_a_later_one_resumes_it() {
    let h = setup(&limits(2, 1));
    h.advance(2);
    let created = h.tool("workflow_run", json!({ "name": "gated" })).await;
    let id = created["result"]["taskId"].as_str().unwrap_or_else(|| panic!("{created}")).to_string();
    let waiting = h.reaches(&id, "input_required").await;
    let (key, _) = waiting["inputRequests"].as_object().unwrap().iter().next().unwrap();
    let approval: i64 = key.strip_prefix("ua_approval_").unwrap().parse().unwrap();
    h.settles((0, 0)).await;
    h.drain().await;
    let decided = json!({ "id": approval, "decision": "approve" });
    assert_eq!(h.post_as(HUMAN, "/api/action/approval", decided).await.status(), StatusCode::OK);

    let before = h.task_row(&id);
    let refused = h.task("tasks/update", &id).await;
    assert_limited_fields(&refused["error"]["data"], "requests");
    assert_eq!(h.task_row(&id), before);
    // Requests alone are not enough: the resume is a write.
    h.advance(2);
    let slot = h.take(Work::Write).await.unwrap();
    let refused = h.task("tasks/update", &id).await;
    assert_limited_fields(&refused["error"]["data"], "writes_in_flight");
    assert_eq!(h.task_row(&id), before);
    drop(slot);

    // The one permit of the update carries the whole resumed run.
    h.drain().await;
    h.advance(1);
    let resumed = h.task("tasks/update", &id).await;
    assert!(resumed.get("error").is_none(), "{resumed}");
    let done = h.reaches(&id, "completed").await;
    assert_eq!(done["result"]["structuredContent"]["status"], "done", "{done}");
    assert_eq!(h.count("memory"), 1);
}

#[tokio::test]
async fn a_long_task_holds_its_slot_and_the_controls_still_answer() {
    let h = setup(&limits(1, 1));
    h.advance(1);
    let ask = json!({ "tool": "task_delete", "payload": { "id": 1 } });
    let parked = json_body(h.post("/api/approvals/request", ask).await).await;
    let approval = parked["approval_id"].as_i64().unwrap_or_else(|| panic!("{parked}"));
    h.advance(1);
    let created = h.tool("run_cmd", json!({ "command": "sleep 60" })).await;
    let id = created["result"]["taskId"].as_str().unwrap_or_else(|| panic!("{created}")).to_string();
    assert_eq!(h.running(), (1, 1), "the task holds the slot after its create has answered");
    h.advance(1);
    assert_limited(h.get("/api/tasks").await, "in_flight").await;

    for path in ["/healthz", "/readyz", "/api/approvals", &format!("/api/approvals/{approval}")] {
        assert_eq!(h.get(path).await.status(), StatusCode::OK, "{path}");
    }
    for decision in ["approve", "revoke"] {
        let resp =
            h.post_as(HUMAN, "/api/action/approval", json!({ "id": approval, "decision": decision })).await;
        assert_eq!(resp.status(), StatusCode::OK, "{decision}: {}", text_body(resp).await);
    }
    let cancelled = h.task("tasks/cancel", &id).await;
    assert!(cancelled.get("error").is_none(), "{cancelled}");
    h.settles((0, 0)).await;
    assert_eq!(h.task_row(&id).status, mcp_tasks::McpTaskStatus::Cancelled);
    assert_eq!(h.drain().await, 1, "a control was charged");
    drop(h.dir);
}

// ---------------------------------------------------------------------------
// Organizations without a budget.

#[tokio::test]
async fn an_unknown_or_suspended_organization_gets_no_budget_from_an_adapter() {
    let h = setup(&limits(2, 1));
    h.hub
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                 VALUES ('org-b', 'org-b', 'Org B', 'suspended', '[\"developer\"]', '2026-01-01T00:00:00+00:00')",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    // No token has accrued: whoever reaches the budget is refused by it, and
    // the refusal is counted.
    let args = json!({});
    for (org, want) in [("org-none", "unknown_organization"), ("org-b", "organization_suspended")] {
        let who = Caller { org_id: org.into(), ..builder() };
        for spend in [
            Spend::Call { name: "task_list", args: &args },
            Spend::Call { name: "task_add", args: &args },
            Spend::Work { operation: "/ui/runs", work: Work::Read },
            Spend::Work { operation: "tasks/get", work: Work::Read },
            Spend::Work { operation: "workflow_run", work: Work::Write },
        ] {
            let e = h.state.registry.org_permit(&h.hub, &who, spend).await.unwrap_err();
            assert_eq!(e.reason_code(), Some(want));
        }
        assert!(h.hub.org_limits_usage(&who).unwrap().refused.is_empty(), "{org}");
    }
}
