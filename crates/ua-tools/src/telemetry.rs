//! Process-local exporter health shared with the hub doctor.
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static ACTIVE: AtomicBool = AtomicBool::new(false);
static QUEUE_DROPS: AtomicU64 = AtomicU64::new(0);
static DROPPED: AtomicU64 = AtomicU64::new(0);

pub fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

pub fn set_active(active: bool) {
    ACTIVE.store(active, Ordering::Relaxed);
}

pub fn record_drop() {
    DROPPED.fetch_add(1, Ordering::Relaxed);
}

pub fn dropped() -> u64 {
    DROPPED.load(Ordering::Relaxed)
}

pub fn record_queue_drop() {
    QUEUE_DROPS.fetch_add(1, Ordering::Relaxed);
}

pub fn queue_drops() -> u64 {
    QUEUE_DROPS.load(Ordering::Relaxed)
}

/// Validate the operator settings without initiating DNS or network traffic.
pub fn collector(cfg: &ua_core::TelemetryConfig) -> anyhow::Result<CollectorSettings> {
    let endpoint = cfg.endpoint()?;
    let headers = cfg.headers()?;
    anyhow::ensure!(
        headers.is_empty() || endpoint.scheme() == "https" || ua_ingress::addr::is_loopback_url(&endpoint),
        "telemetry headers require HTTPS or a loopback collector"
    );
    Ok(CollectorSettings { endpoint, headers })
}

pub struct CollectorSettings {
    pub endpoint: url::Url,
    pub headers: Vec<(String, secrecy::SecretString)>,
}
