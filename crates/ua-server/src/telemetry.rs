//! Operator-owned OTLP transport and subscriber lifecycle.

use std::future::{Future, poll_fn};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use axum::http::{HeaderMap, Request, Response};
use opentelemetry::Context;
use opentelemetry::propagation::{Extractor, TextMapPropagator};
use opentelemetry::trace::{SpanBuilder, TraceContextExt, Tracer, TracerProvider};
use opentelemetry_http::{Bytes, HeaderExtractor, HttpClient, HttpError};
use opentelemetry_otlp::{Protocol, RetryPolicy, WithExportConfig, WithHttpConfig};
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceResponse;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::runtime::{Runtime, RuntimeChannel, Tokio, TrySend, TrySendError};
use opentelemetry_sdk::trace::span_processor_with_async_runtime::BatchSpanProcessor;
use opentelemetry_sdk::trace::{
    BatchConfigBuilder, Sampler, SdkTracer, SdkTracerProvider, Span, SpanData, SpanExporter,
};
use prost::Message;
use secrecy::{ExposeSecret, SecretString};
use tokio_util::sync::CancellationToken;
use tracing_opentelemetry::OpenTelemetrySpanExt;
use tracing_subscriber::{Layer, Registry, filter::filter_fn, reload};
use ua_core::{TelemetryConfig, redact_url_origin};
use ua_ingress::{Outbound, policy};
use url::Url;

use crate::auth::AuthIdentity;

/// Pinned OpenTelemetry Semantic Conventions version for MCP and GenAI spans.
pub const OTEL_MCP_SEMCONV_VERSION: &str = "1.39.0";

/// Pinned OpenTelemetry Semantic Conventions schema URL recorded on exported
/// OpenTelemetry resources so downstream collectors know the exact revision.
pub const OTEL_SEMCONV_SCHEMA_URL: &str = "https://opentelemetry.io/schemas/1.39.0";

type ExportFilter = tracing_subscriber::filter::FilterFn<fn(&tracing::Metadata<'_>) -> bool>;

pub struct Telemetry {
    slot: reload::Handle<ExportFilter, Registry>,
    tracer: ReloadTracer,
    active: Option<Active>,
}

struct Active {
    provider: SdkTracerProvider,
    timeout: Duration,
    cancel: CancellationToken,
}

// Keep the propagation layer installed so OpenTelemetrySpanExt can downcast
// the subscriber. A reload wrapper around that layer hides its context hook.
#[derive(Clone)]
struct ReloadTracer {
    active: Arc<RwLock<Option<SdkTracer>>>,
    disabled: SdkTracer,
}

impl Tracer for ReloadTracer {
    type Span = Span;

    fn build_with_context(&self, builder: SpanBuilder, parent: &Context) -> Span {
        let tracer = self.active.read().unwrap_or_else(|e| e.into_inner()).clone();
        tracer.as_ref().unwrap_or(&self.disabled).build_with_context(builder, parent)
    }
}

fn allow_export(meta: &tracing::Metadata<'_>) -> bool {
    const TARGETS: &[&str] = &["ua_tools", "ua_server", "ua_store", "ua_ingress", "ua_core", "tower_http"];
    meta.is_span()
        && *meta.level() <= tracing::Level::INFO
        && TARGETS.iter().any(|target| {
            meta.target() == *target
                || meta.target().strip_prefix(target).is_some_and(|s| s.starts_with("::"))
        })
}

pub fn layer() -> (impl Layer<Registry>, Telemetry) {
    let (gate, slot) = reload::Layer::new(filter_fn((|_| false) as fn(&tracing::Metadata<'_>) -> bool));
    let disabled = SdkTracerProvider::builder()
        .with_sampler(Sampler::AlwaysOff)
        .with_resource(Resource::builder_empty().build())
        .build()
        .tracer("ua");
    let tracer = ReloadTracer { active: Arc::new(RwLock::new(None)), disabled };
    let layer = tracing_opentelemetry::layer()
        .with_tracer(tracer.clone())
        .with_location(false)
        .with_threads(false)
        .with_level(false)
        .with_target(false)
        .with_tracked_inactivity(false)
        .with_filter(gate);
    (layer, Telemetry { slot, tracer, active: None })
}

impl Telemetry {
    pub fn activate(&mut self, cfg: &TelemetryConfig) {
        if !cfg.enabled || self.active.is_some() {
            return;
        }
        match self.start(cfg) {
            Ok(active) => {
                self.active = Some(active);
                ua_tools::telemetry::set_active(true);
            }
            Err(error) => {
                let origin = cfg.otlp_endpoint.as_deref().map(redact_url_origin);
                tracing::warn!(?origin, error = %error, "trace export unavailable");
            }
        }
    }

    fn start(&self, cfg: &TelemetryConfig) -> anyhow::Result<Active> {
        let ua_tools::telemetry::CollectorSettings { endpoint, headers } =
            ua_tools::telemetry::collector(cfg)?;
        let timeout = Duration::from_millis(cfg.export_timeout_ms);
        let origin = redact_url_origin(endpoint.as_str());
        let outbound = Outbound::pinned(policy::OTLP_EXPORTER, &endpoint)
            .map_err(|_| anyhow::anyhow!("collector refused by outbound policy"))?;
        let client = Collector { outbound, endpoint, headers };
        // `opentelemetry-otlp` is built without its `tokio` feature, so retries
        // sleep synchronously on Tokio workers and replay partial-success batches.
        // Drop failed batches immediately instead of blocking hub threads.
        let exporter = opentelemetry_otlp::SpanExporter::builder()
            .with_http()
            .with_protocol(Protocol::HttpBinary)
            .with_endpoint(client.endpoint.as_str())
            .with_timeout(timeout)
            .with_retry_policy(RetryPolicy::disabled())
            .with_http_client(client)
            .build()
            .map_err(|_| anyhow::anyhow!("cannot construct OTLP exporter"))?;
        let health =
            Arc::new(ExportHealth { origin, started: Instant::now(), next_warning: AtomicU64::new(0) });
        let exporter = Exporter { exporter, health: health.clone(), timeout };
        let batch = BatchConfigBuilder::default()
            .with_max_queue_size(2048)
            .with_max_export_batch_size(256)
            .with_scheduled_delay(Duration::from_secs(1))
            .with_max_concurrent_exports(1)
            .with_max_export_timeout(timeout + Duration::from_millis(50))
            .build();
        let cancel = CancellationToken::new();
        let runtime = ExportRuntime { health, cancel: cancel.clone() };
        let processor = BatchSpanProcessor::builder(exporter, runtime).with_batch_config(batch).build();
        let provider = SdkTracerProvider::builder()
            .with_span_processor(processor)
            .with_sampler(Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(cfg.sample_ratio))))
            .with_resource(
                Resource::builder_empty()
                    .with_schema_url(
                        [
                            opentelemetry::KeyValue::new("service.name", cfg.service_name.clone()),
                            opentelemetry::KeyValue::new("service.version", env!("CARGO_PKG_VERSION")),
                        ],
                        OTEL_SEMCONV_SCHEMA_URL,
                    )
                    .build(),
            )
            .build();
        *self.tracer.active.write().unwrap_or_else(|e| e.into_inner()) = Some(provider.tracer("ua"));
        self.slot.modify(|gate| *gate = filter_fn(allow_export))?;
        Ok(Active { provider, timeout, cancel })
    }

    pub async fn shutdown(&mut self, budget: Duration) {
        let Some(active) = self.active.take() else { return };
        ua_tools::telemetry::set_active(false);
        let _ = self.slot.modify(|gate| *gate = filter_fn(|_| false));
        *self.tracer.active.write().unwrap_or_else(|e| e.into_inner()) = None;
        // Processor shutdown drains its queue. Its SDK call is synchronous.
        let timeout = budget.min(active.timeout);
        let work = tokio::task::spawn_blocking(move || active.provider.shutdown());
        if !matches!(tokio::time::timeout(timeout, work).await, Ok(Ok(Ok(())))) {
            active.cancel.cancel();
            tracing::warn!("trace exporter did not drain before shutdown");
        }
    }
}

/// Continue the caller's W3C trace (`traceparent`, `tracestate`) on `span`,
/// for an authenticated caller only. An anonymous or rejected request could
/// otherwise pick a sampled parent, or a trace id under the ratio threshold,
/// and force its spans past `sample_ratio` (#3041). Call it before `span` is
/// first entered: a started span keeps the parent it started with.
pub(crate) fn attach_parent(span: &tracing::Span, headers: &HeaderMap, caller: Option<&AuthIdentity>) {
    let authenticated = caller.is_some_and(|id| !ua_tools::people::anonymous_kind(id.kind));
    if authenticated && ua_tools::telemetry::active() {
        let parent = TraceContextPropagator::new().extract(&HeaderExtractor(headers));
        if parent.span().span_context().is_valid() {
            let _ = span.set_parent(parent);
        }
    }
}

/// W3C Trace Context extractor over JSON-RPC `params._meta` fields (SEP-414).
struct MetaTraceExtractor<'a> {
    traceparent: Option<&'a str>,
    tracestate: Option<&'a str>,
}

impl Extractor for MetaTraceExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        if key.eq_ignore_ascii_case("traceparent") {
            self.traceparent
        } else if key.eq_ignore_ascii_case("tracestate") {
            self.tracestate
        } else {
            None
        }
    }

    fn keys(&self) -> Vec<&str> {
        let mut keys = Vec::with_capacity(2);
        if self.traceparent.is_some() {
            keys.push("traceparent");
        }
        if self.tracestate.is_some() {
            keys.push("tracestate");
        }
        keys
    }
}

fn extract_mcp_parent_context(
    propagator: &TraceContextPropagator,
    meta_traceparent: Option<&str>,
    meta_tracestate: Option<&str>,
    headers: Option<&HeaderMap>,
) -> Option<Context> {
    if meta_traceparent.is_some() {
        let from_meta = propagator
            .extract(&MetaTraceExtractor { traceparent: meta_traceparent, tracestate: meta_tracestate });
        if from_meta.span().span_context().is_valid() {
            return Some(from_meta);
        }
    }
    if let Some(headers) = headers {
        let from_headers = propagator.extract(&HeaderExtractor(headers));
        if from_headers.span().span_context().is_valid() {
            return Some(from_headers);
        }
    }
    None
}

/// Continue the caller's W3C trace (`traceparent`, `tracestate`) on an MCP
/// server `span`, for an authenticated caller only (#3041).
///
/// Checks JSON-RPC `params._meta` (SEP-414) first; if `_meta` lacks a valid
/// `traceparent`, falls back to HTTP `headers` (preserving legacy `2025-06-18`
/// behavior). Call before `span` is first entered.
#[cfg_attr(not(feature = "mcp-server"), allow(dead_code))]
pub(crate) fn attach_mcp_parent(
    span: &tracing::Span,
    meta_traceparent: Option<&str>,
    meta_tracestate: Option<&str>,
    headers: Option<&HeaderMap>,
    caller: Option<&AuthIdentity>,
) {
    let authenticated = caller.is_some_and(|id| !ua_tools::people::anonymous_kind(id.kind));
    if !authenticated || !ua_tools::telemetry::active() {
        return;
    }
    let propagator = TraceContextPropagator::new();
    if let Some(parent) = extract_mcp_parent_context(&propagator, meta_traceparent, meta_tracestate, headers)
    {
        let _ = span.set_parent(parent);
    }
}

#[derive(Debug)]
struct ExportHealth {
    origin: String,
    started: Instant,
    next_warning: AtomicU64,
}

impl ExportHealth {
    fn warn(&self, class: &'static str) {
        let now = self.started.elapsed().as_secs();
        let next = self.next_warning.load(Ordering::Relaxed);
        if now >= next
            && self
                .next_warning
                .compare_exchange(next, now + 60, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            tracing::warn!(origin = %self.origin, class, "trace export dropped data");
        }
    }
}

// The SDK keeps its queue-overflow counter private. Observe failed channel
// sends here so the doctor also sees overload without blocking a span close.
#[derive(Clone)]
struct ExportRuntime {
    health: Arc<ExportHealth>,
    cancel: CancellationToken,
}

impl Runtime for ExportRuntime {
    fn spawn<F>(&self, work: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let cancel = self.cancel.clone();
        Tokio.spawn(async move {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {}
                _ = work => {}
            }
        });
    }

    fn delay(&self, duration: Duration) -> impl Future<Output = ()> + Send + 'static {
        Tokio.delay(duration)
    }
}

#[derive(Debug)]
struct ExportSender<S> {
    inner: S,
    health: Arc<ExportHealth>,
}

impl<S: TrySend> TrySend for ExportSender<S> {
    type Message = S::Message;

    fn try_send(&self, item: Self::Message) -> Result<(), TrySendError> {
        self.inner.try_send(item).inspect_err(|_| {
            ua_tools::telemetry::record_queue_drop();
            self.health.warn("queue_unavailable");
        })
    }
}

impl RuntimeChannel for ExportRuntime {
    type Receiver<T: std::fmt::Debug + Send> = <Tokio as RuntimeChannel>::Receiver<T>;
    type Sender<T: std::fmt::Debug + Send> = ExportSender<<Tokio as RuntimeChannel>::Sender<T>>;

    fn batch_message_channel<T: std::fmt::Debug + Send>(
        &self,
        capacity: usize,
    ) -> (Self::Sender<T>, Self::Receiver<T>) {
        let (inner, receiver) = Tokio.batch_message_channel(capacity);
        (ExportSender { inner, health: self.health.clone() }, receiver)
    }
}

#[derive(Debug)]
struct Exporter {
    exporter: opentelemetry_otlp::SpanExporter,
    health: Arc<ExportHealth>,
    timeout: Duration,
}

impl SpanExporter for Exporter {
    async fn export(&self, batch: Vec<SpanData>) -> opentelemetry_sdk::error::OTelSdkResult {
        let mut export = std::pin::pin!(self.exporter.export(batch));
        let result = tokio::time::timeout(
            self.timeout,
            poll_fn(|cx| {
                // Context guards are thread-local. Attach for each poll, never across an await.
                let _guard = Context::enter_telemetry_suppressed_scope();
                tracing::dispatcher::with_default(&tracing::Dispatch::none(), || export.as_mut().poll(cx))
            }),
        )
        .await;
        let class = match result {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(_)) => "collector_failure",
            Err(_) => "timeout",
        };
        ua_tools::telemetry::record_drop();
        self.health.warn(class);
        Err(opentelemetry_sdk::error::OTelSdkError::InternalFailure(class.into()))
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.exporter.set_resource(resource);
    }
}

struct Collector {
    outbound: Outbound,
    endpoint: Url,
    headers: Vec<(String, SecretString)>,
}

impl std::fmt::Debug for Collector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OTLP collector")
    }
}

#[async_trait::async_trait]
impl HttpClient for Collector {
    async fn send_bytes(&self, request: Request<Bytes>) -> Result<Response<Bytes>, HttpError> {
        // Keep the exact operator-selected URL and header set. The OTLP crate
        // also consults ambient environment variables when creating requests.
        let mut outbound = ua_ingress::Request::post(self.endpoint.clone())
            .body("application/x-protobuf", request.into_body().to_vec())?;
        for (name, value) in &self.headers {
            outbound = outbound.secret_header(name, value.expose_secret())?;
        }
        let response = self.outbound.send(outbound).await?;
        let status = response.status();
        if !status.is_success() {
            return Err("collector returned a non-success status".into());
        }
        let bytes = response.bytes().await?;
        let receipt = ExportTraceServiceResponse::decode(bytes.as_slice())
            .map_err(|_| "collector returned an invalid trace receipt")?;
        if receipt.partial_success.is_some_and(|partial| partial.rejected_spans > 0) {
            return Err("collector rejected spans".into());
        }
        Ok(Response::builder().status(status).body(Bytes::new())?)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use axum::http::StatusCode;
    use opentelemetry_proto::tonic::collector::trace::v1::{
        ExportTracePartialSuccess, ExportTraceServiceResponse,
    };
    use prost::Message;
    use tracing_subscriber::layer::SubscriberExt;

    use super::*;

    async fn exercise_failing_collector(status: StatusCode, body: Vec<u8>) {
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_route = attempts.clone();
        let collector = axum::Router::new().route(
            "/v1/traces",
            axum::routing::post(move || {
                let attempts = attempts_route.clone();
                let body = body.clone();
                async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    (status, body)
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let endpoint = format!("http://{}/v1/traces", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, collector).await.unwrap() });

        let (otel_layer, mut telemetry) = layer();
        let subscriber = tracing_subscriber::registry().with(otel_layer);
        let cfg = TelemetryConfig {
            enabled: true,
            otlp_endpoint: Some(endpoint),
            export_timeout_ms: 2000,
            sample_ratio: 1.0,
            ..Default::default()
        };
        let dropped_before = ua_tools::telemetry::dropped();
        telemetry.activate(&cfg);
        assert!(ua_tools::telemetry::active());

        {
            let _guard = tracing::subscriber::set_default(subscriber);
            let _span = tracing::info_span!(target: "ua_tools", "failing_export_probe").entered();
        }

        let started = Instant::now();
        telemetry.shutdown(Duration::from_secs(2)).await;
        let elapsed = started.elapsed();

        assert_eq!(attempts.load(Ordering::SeqCst), 1, "failed OTLP batch must not retry");
        assert!(
            ua_tools::telemetry::dropped() > dropped_before,
            "failed OTLP batch must increment dropped()"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "failing export shutdown must not sleep in retry backoff; took {elapsed:?}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn failing_collector_drops_once_without_retry_backoff() {
        exercise_failing_collector(StatusCode::INTERNAL_SERVER_ERROR, Vec::new()).await;

        let partial = ExportTraceServiceResponse {
            partial_success: Some(ExportTracePartialSuccess {
                rejected_spans: 1,
                error_message: String::new(),
            }),
        };
        exercise_failing_collector(StatusCode::OK, partial.encode_to_vec()).await;
    }

    #[test]
    fn semconv_constants_and_resource_schema_url_are_pinned() {
        assert_eq!(OTEL_MCP_SEMCONV_VERSION, "1.39.0");
        assert_eq!(OTEL_SEMCONV_SCHEMA_URL, "https://opentelemetry.io/schemas/1.39.0");
        let resource = Resource::builder_empty()
            .with_schema_url(
                [
                    opentelemetry::KeyValue::new("service.name", "ua-rust"),
                    opentelemetry::KeyValue::new("service.version", env!("CARGO_PKG_VERSION")),
                ],
                OTEL_SEMCONV_SCHEMA_URL,
            )
            .build();
        assert_eq!(resource.schema_url(), Some(OTEL_SEMCONV_SCHEMA_URL));
        assert_eq!(resource.len(), 2);
    }

    #[test]
    fn allow_export_admits_hub_targets_and_rejects_rmcp() {
        let _guard = tracing::subscriber::set_default(tracing_subscriber::registry());
        assert!(allow_export(tracing::info_span!(target: "ua_server", "mcp_probe").metadata().unwrap()));
        assert!(allow_export(tracing::info_span!(target: "ua_tools", "tool_probe").metadata().unwrap()));
        assert!(!allow_export(tracing::info_span!(target: "rmcp", "rmcp_probe").metadata().unwrap()));
        assert!(!allow_export(
            tracing::info_span!(target: "rmcp::service", "rmcp_nested").metadata().unwrap()
        ));
    }

    #[test]
    fn mcp_parent_extraction_prefers_meta_and_falls_back_to_http_headers() {
        let prop = TraceContextPropagator::new();
        let meta_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let http_tp = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";

        let mut headers = HeaderMap::new();
        headers.insert("traceparent", http_tp.parse().unwrap());
        headers.insert("tracestate", "http=1".parse().unwrap());

        // 1. Both present: _meta wins, and does not borrow unrelated HTTP tracestate.
        let ctx = extract_mcp_parent_context(&prop, Some(meta_tp), Some("meta=1"), Some(&headers)).unwrap();
        let span = ctx.span();
        let sc = span.span_context();
        assert_eq!(sc.trace_id().to_string(), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(sc.span_id().to_string(), "00f067aa0ba902b7");
        assert_eq!(sc.trace_state().header(), "meta=1");

        let ctx_no_state = extract_mcp_parent_context(&prop, Some(meta_tp), None, Some(&headers)).unwrap();
        let span_no_state = ctx_no_state.span();
        let sc_no_state = span_no_state.span_context();
        assert_eq!(sc_no_state.trace_id().to_string(), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(sc_no_state.trace_state().header(), "");

        // 2. Absent _meta: falls back to HTTP headers.
        let ctx_http = extract_mcp_parent_context(&prop, None, None, Some(&headers)).unwrap();
        let span_http = ctx_http.span();
        let sc_http = span_http.span_context();
        assert_eq!(sc_http.trace_id().to_string(), "0af7651916cd43dd8448eb211c80319c");
        assert_eq!(sc_http.span_id().to_string(), "b7ad6b7169203331");
        assert_eq!(sc_http.trace_state().header(), "http=1");

        // 3. Invalid _meta: falls back to HTTP headers.
        let ctx_fallback =
            extract_mcp_parent_context(&prop, Some("not-a-valid-traceparent"), Some("bad=1"), Some(&headers))
                .unwrap();
        assert_eq!(
            ctx_fallback.span().span_context().trace_id().to_string(),
            "0af7651916cd43dd8448eb211c80319c"
        );

        // 4. Both invalid/absent: None.
        assert!(extract_mcp_parent_context(&prop, Some("bad"), None, None).is_none());
        assert!(extract_mcp_parent_context(&prop, None, None, None).is_none());
    }
}
