//! Integration tests for `#3004` Slice S1: OpenTelemetry GenAI semantic
//! convention `execute_tool` `tracing` spans emitted by `Registry::call` and
//! `Registry::run_read`.
//!
//! Verifies:
//! 1. Standard `gen_ai.*` + `ua.*` governance attributes on `execute_tool`
//!    spans (`function` vs `extension` for `mcp_gateway`).
//! 2. Hard privacy & secret-redaction invariants: no arguments, no results,
//!    no raw error strings, no `session_key`, and no human/person labels in
//!    `gen_ai.agent.name`.
//! 3. Approval gate outcomes (`pending`, `denied`, `pass`) record opaque
//!    `ua.approval.id` + bounded `error.type` / `ua.error.reason_code` without
//!    leaking free-text denial reasons.
//! 4. `Registry::run_read` emits matching `execute_tool` spans and suppresses
//!    raw error strings.
//! 5. Parent-child tracing span linkage holds across policy-reserved
//!    `tokio::spawn` execution.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tracing::Instrument as _;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::registry::LookupSpan;
use ua_core::{ActorKind, Caller, Config, PrincipalKind, Profile, UaError, identity::Transport};
use ua_tools::{Hub, Registry, tool};

#[derive(Debug, Clone)]
struct RecordedSpan {
    id: u64,
    parent_id: Option<u64>,
    name: String,
    fields: BTreeMap<String, String>,
}

#[derive(Default, Clone)]
struct SpanRecorder {
    spans: Arc<Mutex<Vec<RecordedSpan>>>,
}

impl SpanRecorder {
    fn snapshot(&self) -> Vec<RecordedSpan> {
        self.spans.lock().unwrap().clone()
    }

    fn execute_tool_spans(&self) -> Vec<RecordedSpan> {
        self.snapshot().into_iter().filter(|s| s.name == "execute_tool").collect()
    }
}

struct FieldMap<'a>(&'a mut BTreeMap<String, String>);

impl Visit for FieldMap<'_> {
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.0.insert(field.name().to_string(), value.to_string());
    }
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.0.insert(field.name().to_string(), value.to_string());
    }
    fn record_bool(&mut self, field: &Field, value: bool) {
        self.0.insert(field.name().to_string(), value.to_string());
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name().to_string(), value.to_string());
    }
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0.insert(field.name().to_string(), format!("{value:?}"));
    }
}

impl<S> tracing_subscriber::Layer<S> for SpanRecorder
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let mut fields = BTreeMap::new();
        attrs.record(&mut FieldMap(&mut fields));
        let parent_id = if let Some(p) = attrs.parent() {
            Some(p.into_u64())
        } else if attrs.is_contextual() {
            ctx.current_span().id().map(Id::into_u64)
        } else {
            None
        };
        self.spans.lock().unwrap().push(RecordedSpan {
            id: id.into_u64(),
            parent_id,
            name: attrs.metadata().name().to_string(),
            fields,
        });
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, _ctx: Context<'_, S>) {
        let mut spans = self.spans.lock().unwrap();
        if let Some(span) = spans.iter_mut().find(|s| s.id == id.into_u64()) {
            values.record(&mut FieldMap(&mut span.fields));
        }
    }
}

fn agent_caller(label: &str, id: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: false,
        session_key: Some("SECRET_SESSION_KEY_777".into()),
        transport: Transport::Http,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: Some(PrincipalKind::Agent),
        principal_id: Some(id.into()),
    }
}

fn human_caller(label: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: false,
        session_key: Some("SECRET_HUMAN_SESSION_111".into()),
        transport: Transport::Ui,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
    }
}

#[tokio::test]
async fn execute_tool_span_records_genai_and_governance_attributes_without_args_or_results() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config::for_home(dir.path().join("home"));
    let hub = Hub::in_memory(cfg).unwrap();

    let mut reg = Registry::default();
    reg.add(
        tool("sample_secret_tool", "returns sensitive output", |_ctx, _args: Value| async move {
            Ok(json!({ "secret": "SECRET_RESULT_SENTINEL_888" }))
        })
        .family("secrets")
        .read_only(),
    );
    reg.add(
        tool(
            "mcp_gateway",
            "extension dispatch",
            |_ctx, _args: Value| async move { Ok(json!({ "ok": true })) },
        )
        .family("mcp"),
    );

    let recorder = SpanRecorder::default();
    let sub = tracing_subscriber::registry().with(recorder.clone());
    let _guard = tracing::subscriber::set_default(sub);

    let caller = agent_caller("builder-1", "ag_01TEST");
    let out = reg
        .call(&hub, &caller, "sample_secret_tool", json!({ "token": "SECRET_ARG_SENTINEL_999" }))
        .await
        .unwrap();
    assert_eq!(out["secret"], "SECRET_RESULT_SENTINEL_888");

    reg.call(&hub, &caller, "mcp_gateway", json!({ "server": "ext" })).await.unwrap();

    let spans = recorder.execute_tool_spans();
    assert_eq!(spans.len(), 2, "expected 2 execute_tool spans, got {spans:?}");

    let s1 = &spans[0];
    assert_eq!(s1.fields.get("otel.name").map(String::as_str), Some("execute_tool sample_secret_tool"));
    assert_eq!(s1.fields.get("otel.kind").map(String::as_str), Some("internal"));
    assert_eq!(s1.fields.get("gen_ai.operation.name").map(String::as_str), Some("execute_tool"));
    assert_eq!(s1.fields.get("gen_ai.tool.name").map(String::as_str), Some("sample_secret_tool"));
    assert_eq!(s1.fields.get("gen_ai.tool.type").map(String::as_str), Some("function"));
    assert_eq!(s1.fields.get("gen_ai.agent.id").map(String::as_str), Some("ag_01TEST"));
    assert_eq!(s1.fields.get("gen_ai.agent.name").map(String::as_str), Some("builder-1"));
    assert_eq!(s1.fields.get("ua.org.id").map(String::as_str), Some("default"));
    assert_eq!(s1.fields.get("ua.caller.kind").map(String::as_str), Some("agent"));
    assert_eq!(s1.fields.get("ua.caller.profile").map(String::as_str), Some("developer"));
    assert_eq!(s1.fields.get("ua.transport").map(String::as_str), Some("http"));
    assert_eq!(s1.fields.get("ua.tool.family").map(String::as_str), Some("secrets"));
    assert_eq!(s1.fields.get("ua.tool.read_only").map(String::as_str), Some("true"));
    assert_eq!(s1.fields.get("ua.tool.always_gated").map(String::as_str), Some("false"));
    assert_eq!(s1.fields.get("ua.outcome").map(String::as_str), Some("ok"));
    assert!(!s1.fields.contains_key("error.type"), "ok span must not set error.type: {:?}", s1.fields);
    assert!(!s1.fields.contains_key("gen_ai.tool.call.arguments"));
    assert!(!s1.fields.contains_key("gen_ai.tool.call.result"));

    for span in &spans {
        for (k, v) in &span.fields {
            assert!(!v.contains("SECRET_ARG_SENTINEL_999"), "arg leaked in {k}={v}");
            assert!(!v.contains("SECRET_RESULT_SENTINEL_888"), "result leaked in {k}={v}");
            assert!(!v.contains("SECRET_SESSION_KEY_777"), "session_key leaked in {k}={v}");
        }
    }

    let s2 = &spans[1];
    assert_eq!(s2.fields.get("gen_ai.tool.name").map(String::as_str), Some("mcp_gateway"));
    assert_eq!(s2.fields.get("gen_ai.tool.type").map(String::as_str), Some("extension"));
}

#[tokio::test]
async fn human_caller_label_is_omitted_from_genai_agent_name() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config::for_home(dir.path().join("home"));
    let hub = Hub::in_memory(cfg).unwrap();

    let mut reg = Registry::default();
    reg.add(tool("ping_tool", "ping", |_ctx, _: Value| async move { Ok(json!({ "ok": true })) }).read_only());

    let recorder = SpanRecorder::default();
    let sub = tracing_subscriber::registry().with(recorder.clone());
    let _guard = tracing::subscriber::set_default(sub);

    let op = human_caller("personal-operator-label");
    reg.call(&hub, &op, "ping_tool", json!({})).await.unwrap();

    let spans = recorder.execute_tool_spans();
    assert_eq!(spans.len(), 1, "{spans:?}");
    assert_eq!(spans[0].fields.get("ua.caller.kind").map(String::as_str), Some("human"));
    assert_eq!(spans[0].fields.get("ua.transport").map(String::as_str), Some("ui"));
    assert!(
        !spans[0].fields.contains_key("gen_ai.agent.name"),
        "human caller label must not be emitted in gen_ai.agent.name: {:?}",
        spans[0].fields
    );
    for (k, v) in &spans[0].fields {
        assert!(!v.contains("personal-operator-label"), "human label leaked in {k}={v}");
        assert!(!v.contains("SECRET_HUMAN_SESSION_111"), "session key leaked in {k}={v}");
    }
}

#[tokio::test]
async fn approval_pending_denied_and_pass_record_approval_ids_and_bounded_error_codes() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(dir.path().join("home"));
    cfg.human_identities = vec!["operator".into()];
    let hub = Hub::in_memory(cfg).unwrap();

    let mut reg = ua_tools::builtin_registry();
    reg.add(
        tool("gated_demo", "always gated demo", |_ctx, _: Value| async move { Ok(json!({ "ran": true })) })
            .family("ops")
            .always_gated(),
    );

    let recorder = SpanRecorder::default();
    let sub = tracing_subscriber::registry().with(recorder.clone());
    let _guard = tracing::subscriber::set_default(sub);

    let bare_agent = Caller {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: false,
        session_key: Some("SECRET_SESSION_KEY_777".into()),
        transport: Transport::Http,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
    };
    reg.call(&hub, &bare_agent, "agent_heartbeat", json!({})).await.unwrap();
    let agent_id: String = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT agent_id FROM agents WHERE org_id = 'default' AND label = 'builder-1'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    let agent = agent_caller("builder-1", &agent_id);
    let op = human_caller("operator");

    // 1. First call parks pending approval.
    let err = reg.call(&hub, &agent, "gated_demo", json!({ "x": 1 })).await.unwrap_err();
    let UaError::ApprovalRequired { approval_id: id1, .. } = err else {
        panic!("expected ApprovalRequired, got {err:?}");
    };

    // 2. Deny with a sensitive reason string, then retry -> denied span must NOT leak reason text.
    reg.call(
        &hub,
        &op,
        "approval_resolve",
        json!({ "id": id1, "decision": "deny", "reason": "SECRET_DENY_REASON_666" }),
    )
    .await
    .unwrap();
    let err2 = reg.call(&hub, &agent, "gated_demo", json!({ "x": 1 })).await.unwrap_err();
    assert_eq!(err2.code(), "denied");

    // 3. New args -> park & approve -> retry passes with approval_id recorded.
    let err3 = reg.call(&hub, &agent, "gated_demo", json!({ "x": 2 })).await.unwrap_err();
    let UaError::ApprovalRequired { approval_id: id2, .. } = err3 else {
        panic!("expected ApprovalRequired, got {err3:?}");
    };
    reg.call(&hub, &op, "approval_resolve", json!({ "id": id2, "decision": "approve" })).await.unwrap();
    let ok = reg.call(&hub, &agent, "gated_demo", json!({ "x": 2 })).await.unwrap();
    assert_eq!(ok["ran"], true);

    let demo_spans: Vec<RecordedSpan> = recorder
        .execute_tool_spans()
        .into_iter()
        .filter(|s| s.fields.get("gen_ai.tool.name").map(String::as_str) == Some("gated_demo"))
        .collect();
    assert_eq!(demo_spans.len(), 4, "{demo_spans:?}");

    // Pending
    assert_eq!(demo_spans[0].fields.get("ua.approval.gated").map(String::as_str), Some("true"));
    assert_eq!(demo_spans[0].fields.get("ua.approval.outcome").map(String::as_str), Some("pending"));
    assert_eq!(
        demo_spans[0].fields.get("ua.approval.id").map(String::as_str),
        Some(id1.to_string().as_str())
    );
    assert_eq!(demo_spans[0].fields.get("ua.outcome").map(String::as_str), Some("approval_required"));
    assert_eq!(demo_spans[0].fields.get("error.type").map(String::as_str), Some("approval_required"));

    // Denied
    assert_eq!(demo_spans[1].fields.get("ua.approval.outcome").map(String::as_str), Some("denied"));
    assert_eq!(
        demo_spans[1].fields.get("ua.approval.id").map(String::as_str),
        Some(id1.to_string().as_str())
    );
    assert_eq!(demo_spans[1].fields.get("ua.outcome").map(String::as_str), Some("denied"));
    assert_eq!(demo_spans[1].fields.get("ua.error.reason_code").map(String::as_str), Some("approval_denied"));
    assert_eq!(demo_spans[1].fields.get("error.type").map(String::as_str), Some("denied"));
    for (k, v) in &demo_spans[1].fields {
        assert!(!v.contains("SECRET_DENY_REASON_666"), "denial text leaked in {k}={v}");
    }

    // Pass
    assert_eq!(demo_spans[3].fields.get("ua.approval.gated").map(String::as_str), Some("true"));
    assert_eq!(demo_spans[3].fields.get("ua.approval.outcome").map(String::as_str), Some("pass"));
    assert_eq!(
        demo_spans[3].fields.get("ua.approval.id").map(String::as_str),
        Some(id2.to_string().as_str())
    );
    assert_eq!(demo_spans[3].fields.get("ua.outcome").map(String::as_str), Some("ok"));
    assert!(!demo_spans[3].fields.contains_key("error.type"));
}

#[tokio::test]
async fn run_read_emits_execute_tool_span_and_suppresses_raw_error_strings() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config::for_home(dir.path().join("home"));
    let hub = Hub::in_memory(cfg).unwrap();

    let mut reg = Registry::default();
    reg.add(
        tool("read_probe", "read probe", |_ctx, _: Value| async move { Ok(json!({})) })
            .family("observability")
            .read_only(),
    );

    let recorder = SpanRecorder::default();
    let sub = tracing_subscriber::registry().with(recorder.clone());
    let _guard = tracing::subscriber::set_default(sub);

    let caller = agent_caller("reader-1", "ag_01READ");
    let v = reg
        .run_read(&hub, &caller, "read_probe", json!({}), |_c, _a| async move { Ok::<_, UaError>(42) })
        .await
        .unwrap();
    assert_eq!(v, 42);

    let err = reg
        .run_read(&hub, &caller, "read_probe", json!({}), |_c, _a| async move {
            Err::<i32, _>(UaError::not_found("SECRET_ERR_DETAIL_555"))
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "not_found");

    let spans = recorder.execute_tool_spans();
    assert_eq!(spans.len(), 2, "{spans:?}");
    assert_eq!(spans[0].fields.get("gen_ai.tool.name").map(String::as_str), Some("read_probe"));
    assert_eq!(spans[0].fields.get("ua.outcome").map(String::as_str), Some("ok"));
    assert_eq!(spans[1].fields.get("ua.outcome").map(String::as_str), Some("not_found"));
    assert_eq!(spans[1].fields.get("error.type").map(String::as_str), Some("not_found"));
    for (k, v) in &spans[1].fields {
        assert!(!v.contains("SECRET_ERR_DETAIL_555"), "raw error string leaked in {k}={v}");
    }
}

#[tokio::test]
async fn execute_tool_span_links_to_parent_across_policy_reserved_spawn() {
    let dir = tempfile::tempdir().unwrap();
    let policy_path = dir.path().join("policy.yaml");
    std::fs::write(&policy_path, "version: 1\nrules: []\n").unwrap();
    let mut cfg = Config::for_home(dir.path().join("home"));
    cfg.policy_file = Some(policy_path);
    let hub = Hub::in_memory(cfg).unwrap();

    let seen_in_handler = Arc::new(Mutex::new(None::<u64>));
    let seen_clone = seen_in_handler.clone();
    let mut reg = Registry::default();
    reg.add(tool("policy_span_tool", "captures current span", move |_ctx, _: Value| {
        let seen_clone = seen_clone.clone();
        async move {
            *seen_clone.lock().unwrap() = tracing::Span::current().id().map(|id| id.into_u64());
            Ok(json!({ "ok": true }))
        }
    }));

    let recorder = SpanRecorder::default();
    let sub = tracing_subscriber::registry().with(recorder.clone());
    let _guard = tracing::subscriber::set_default(sub);

    let caller = agent_caller("builder-1", "ag_01LINK");
    let outer = tracing::info_span!("outer_request");
    let outer_id = outer.id().expect("outer span id").into_u64();

    reg.call(&hub, &caller, "policy_span_tool", json!({})).instrument(outer).await.unwrap();

    let spans = recorder.execute_tool_spans();
    assert_eq!(spans.len(), 1, "{spans:?}");
    assert_eq!(spans[0].parent_id, Some(outer_id), "execute_tool must inherit outer parent span: {spans:?}");
    assert_eq!(
        *seen_in_handler.lock().unwrap(),
        Some(spans[0].id),
        "spawned policy work task must execute inside execute_tool span"
    );
}
