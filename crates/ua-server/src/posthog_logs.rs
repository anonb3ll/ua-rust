//! PostHog Logs export over OTLP/HTTP.
//!
//! A dedicated OpenTelemetry logger provider that sends only the lines the hub
//! writes through [`PostHogLogs`]. It is deliberately not attached to the
//! `tracing` subscriber, so the hub's existing logs are not exported. To route
//! them too, add `opentelemetry-appender-tracing`'s `OpenTelemetryTracingBridge`
//! (built from [`PostHogLogs::provider`]) as one more `tracing_subscriber` layer
//! in the binary that installs the subscriber.
//!
//! Configuration reuses `POSTHOG_PROJECT_TOKEN` and `POSTHOG_HOST` (the same
//! variables as [`crate::init_posthog`]). Without a token nothing is built and
//! every call is a no-op.

use std::collections::HashMap;
use std::time::Duration;

use opentelemetry::logs::{AnyValue, LogRecord, Logger, LoggerProvider, Severity};
use opentelemetry_otlp::{LogExporter, Protocol, WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::logs::{SdkLogger, SdkLoggerProvider};

/// Log lines the hub exports to PostHog; share it by reference.
pub struct PostHogLogs {
    provider: SdkLoggerProvider,
    logger: SdkLogger,
}

impl PostHogLogs {
    /// Build the exporter from the environment, or `None` when
    /// `POSTHOG_PROJECT_TOKEN` is unset (the missing-token warning is already
    /// logged by [`crate::init_posthog`]) or the exporter cannot be built.
    /// Runs on a blocking thread because the OTLP HTTP client is blocking, and
    /// never waits on the network: batches are sent from a background thread.
    pub async fn init() -> Option<Self> {
        tokio::task::spawn_blocking(Self::build).await.ok().flatten()
    }

    fn build() -> Option<Self> {
        let env = |key: &str| {
            std::env::var(key).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
        };
        let token = env("POSTHOG_PROJECT_TOKEN")?;
        let host = env("POSTHOG_HOST").unwrap_or_else(|| "https://us.i.posthog.com".to_string());
        let endpoint = format!("{}/i/v1/logs", host.trim_end_matches('/'));
        let headers = HashMap::from([("Authorization".to_string(), format!("Bearer {token}"))]);
        let exporter = match LogExporter::builder()
            .with_http()
            .with_protocol(Protocol::HttpBinary)
            .with_endpoint(endpoint)
            .with_headers(headers)
            .build()
        {
            Ok(exporter) => exporter,
            Err(e) => {
                tracing::warn!("PostHog log export not enabled: {e}");
                return None;
            }
        };
        let provider = SdkLoggerProvider::builder()
            .with_resource(Resource::builder().with_service_name("ua-server").build())
            .with_batch_exporter(exporter)
            .build();
        // The logger comes from the provider built here, not the global API.
        let logger = provider.logger("ua-server.posthog");
        Some(Self { provider, logger })
    }

    /// The provider, for routing other log sources into the same exporter.
    pub fn provider(&self) -> &SdkLoggerProvider {
        &self.provider
    }

    /// Emit an INFO line with string attributes. Non-blocking.
    pub fn info(&self, body: &str, attrs: &[(&'static str, String)]) {
        self.emit(Severity::Info, "INFO", body, attrs);
    }

    /// Emit a WARN line with string attributes. Non-blocking.
    pub fn warn(&self, body: &str, attrs: &[(&'static str, String)]) {
        self.emit(Severity::Warn, "WARN", body, attrs);
    }

    fn emit(&self, severity: Severity, text: &'static str, body: &str, attrs: &[(&'static str, String)]) {
        let mut record = self.logger.create_log_record();
        record.set_severity_number(severity);
        record.set_severity_text(text);
        record.set_body(AnyValue::from(body.to_string()));
        for (key, value) in attrs {
            record.add_attribute(*key, AnyValue::from(value.clone()));
        }
        self.logger.emit(record);
    }

    /// Flush queued lines and stop the exporter, waiting at most a few seconds.
    /// Call once at shutdown.
    pub async fn shutdown(self) {
        let _ = tokio::task::spawn_blocking(move || {
            if let Err(e) = self.provider.shutdown_with_timeout(Duration::from_secs(5)) {
                tracing::warn!("PostHog log export shutdown: {e}");
            }
        })
        .await;
    }
}
