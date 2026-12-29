//! Off-box ledger anchor transport, periodic publisher, remote verifier, and
//! `system_doctor` health check.
//!
//! All outbound calls to the operator-configured sink (`ledger_anchor_url`)
//! pass strictly through [`ua_ingress::Outbound::pinned`] under
//! [`ua_ingress::policy::LEDGER_ANCHOR`]. This is the sole consumer file
//! outside `ua-ingress` allowed to name `LEDGER_ANCHOR`
//! (`crates/ua-ingress/tests/it/ingress_guard.rs`).
//!
//! # Guarantees
//! - **Hashes only leave the box**: `POST` serializes [`AnchorRecord`] alone
//!   (`version`, `from_seq`, `to_seq`, `count`, `first_prev_hash`,
//!   `first_hash`, `head_hash`, `anchored_at`). No event payloads, actor
//!   labels, org names, or channels are ever transmitted.
//! - **Non-blocking degradation**: delivery failures record sanitized status
//!   in `ledger_anchor_state` and never block or fail ledger writes.
//! - **Zero network calls in `system_doctor`**: [`doctor_check`] reads only
//!   configuration and `AnchorDoctorFacts` from SQLite, comparing unanchored
//!   event age against `ledger_anchor_max_stale_s`.

use std::net::IpAddr;
use std::time::Duration;

use base64::Engine;
use secrecy::ExposeSecret;
use serde::Serialize;
use serde_json::{Value, json};
use ua_core::{Config, UaError, UaResult};
use ua_ingress::addr::is_loopback;
use ua_ingress::{Outbound, OutboundError, Request, Url, header, policy};
use ua_store::ledger_anchor::{
    AnchorClaim, AnchorDoctorFacts, AnchorRecord, AnchorVerifyReport, claim_next_anchor, parse_anchors_page,
    record_anchor_failure, record_published_anchor, verify_anchors,
};

use crate::Hub;

const MAX_ATTEMPTS_CAP: u32 = 10;
const MAX_FETCH_PAGES: usize = 10_000;
const BACKOFF_BASE_MS: u64 = 200;
const ERROR_CHARS: usize = 300;
const RECEIPT_CHARS: usize = 200;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Gate string displayed by `system_doctor`.
pub const DOCTOR_GATE: &str = "UA_LEDGER_ANCHOR_URL, UA_LEDGER_ANCHOR_SECRET, UA_LEDGER_ANCHOR_MAX_STALE_S, UA_LEDGER_ANCHOR_INTERVAL_S";

/// Result of one [`publish_next`] run.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AnchorPublishOutcome {
    NotConfigured,
    UpToDate {
        last_anchored_seq: i64,
    },
    InProgress {
        claim_expires_at: String,
    },
    Published {
        anchor_id: i64,
        record: AnchorRecord,
        http_status: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        sink_receipt: Option<String>,
    },
    Failed {
        record: AnchorRecord,
        attempts: u32,
        #[serde(skip_serializing_if = "Option::is_none")]
        http_status: Option<u16>,
        error: String,
    },
}

struct AnchorSink {
    url: Url,
    secret_headers: Vec<(String, String)>,
    attempts: u32,
}

impl AnchorSink {
    fn build_request(&self, base: Request) -> UaResult<Request> {
        let mut req = base;
        for (name, value) in &self.secret_headers {
            req = req
                .secret_header(name, value)
                .map_err(|_| UaError::invalid("ledger anchor secret header is invalid"))?;
        }
        Ok(req)
    }

    fn client(&self) -> Result<Outbound, OutboundError> {
        Outbound::pinned(policy::LEDGER_ANCHOR, &self.url)
    }
}

fn percent_decode(s: &str) -> Option<String> {
    let (b, mut out, mut i) = (s.as_bytes(), Vec::new(), 0);
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        if b[i] == b'%'
            && let (Some(h), Some(l)) =
                (b.get(i + 1).and_then(|c| hex(*c)), b.get(i + 2).and_then(|c| hex(*c)))
        {
            out.push((h * 16 + l) as u8);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn take_basic_auth(url: &mut Url) -> UaResult<Option<String>> {
    if url.username().is_empty() && url.password().is_none() {
        return Ok(None);
    }
    let bad = || UaError::invalid("ledger_anchor_url carries credentials that are not valid UTF-8");
    let user = percent_decode(url.username()).ok_or_else(bad)?;
    let pass = url.password().map(|p| percent_decode(p).ok_or_else(bad)).transpose()?;
    let _ = url.set_username("");
    let _ = url.set_password(None);
    let pair = format!("{user}:{}", pass.unwrap_or_default());
    Ok(Some(format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(pair))))
}

/// Whether `url`'s host is syntactically loopback (`localhost` or a loopback
/// IP literal per `ua_ingress::addr::is_loopback`). Used only for early
/// validation; `ua_ingress::Outbound` enforces the real connect-time check.
fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(v4)) => is_loopback(IpAddr::V4(v4)),
        Some(url::Host::Ipv6(v6)) => is_loopback(IpAddr::V6(v6)),
        Some(url::Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

fn configured_sink(cfg: &Config) -> UaResult<Option<AnchorSink>> {
    let Some(raw) = cfg.ledger_anchor_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let mut url =
        Url::parse(raw).map_err(|_| UaError::invalid("ledger_anchor_url does not parse as a URL"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(UaError::invalid("ledger_anchor_url must be http or https"));
    }
    let basic = take_basic_auth(&mut url)?;
    let has_credentials = basic.is_some() || cfg.ledger_anchor_secret.is_some();
    if url.scheme() == "http" && has_credentials && !is_loopback_host(&url) {
        return Err(UaError::invalid(
            "refusing to send ledger anchor credentials over plain http to a non-loopback host; use https",
        ));
    }
    let mut secret_headers = Vec::new();
    if let Some(value) = basic {
        header::HeaderValue::from_str(&value).map_err(|_| {
            UaError::invalid("ledger_anchor_url carries credentials that are not a valid header")
        })?;
        secret_headers.push(("authorization".into(), value));
    }
    if let Some(secret) = &cfg.ledger_anchor_secret {
        let name = header::HeaderName::from_bytes(cfg.ledger_anchor_header.trim().as_bytes())
            .map_err(|_| UaError::invalid("ledger_anchor_header is not a valid header name"))?;
        let trimmed = secret.expose_secret().trim();
        header::HeaderValue::from_str(trimmed)
            .map_err(|_| UaError::invalid("ledger_anchor_secret is not a valid header value"))?;
        secret_headers.push((name.as_str().to_string(), trimmed.to_string()));
    }
    Ok(Some(AnchorSink {
        url,
        secret_headers,
        attempts: cfg.ledger_anchor_max_attempts.clamp(1, MAX_ATTEMPTS_CAP),
    }))
}

fn clip(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// Sanitized error message for a failed outbound call (never quotes URL or secret).
fn classify_error(e: &OutboundError) -> (String, bool) {
    match e {
        OutboundError::Timeout | OutboundError::NotSent { timed_out: true, .. } => {
            ("anchor sink timed out".into(), true)
        }
        OutboundError::NotSent { .. } | OutboundError::Lookup { .. } => {
            ("anchor sink connection failed".into(), true)
        }
        OutboundError::AddressRefused { reason, .. } | OutboundError::PeerRefused { reason, .. } => {
            (format!("anchor sink address refused ({reason})"), false)
        }
        OutboundError::UrlRefused { why, .. } => (format!("anchor sink URL refused ({why})"), false),
        OutboundError::CleartextSecret { .. } => (
            "anchor sink refused: credentials cannot be sent over plain http to a non-loopback address; use https"
                .into(),
            false,
        ),
        OutboundError::Unverified => ("anchor sink peer address could not be checked".into(), false),
        OutboundError::TooLarge { limit } => {
            (format!("anchor sink response exceeded {limit} bytes"), false)
        }
        _ => ("anchor sink request failed".into(), true),
    }
}

fn extract_receipt(body: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let raw = v.get("receipt").and_then(Value::as_str).or_else(|| v.get("id").and_then(Value::as_str))?;
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| clip(trimmed, RECEIPT_CHARS))
}

/// Build and publish the next unanchored ledger range to the configured
/// off-box sink.
///
/// Acquires an exclusive `BEGIN IMMEDIATE` claim on `ledger_anchor_state` and
/// persists the exact in-flight [`AnchorRecord`] before any HTTP `POST`, so a
/// lost sink reply or concurrent `ua evidence anchor` / `ua serve` tick never
/// produces overlapping published ranges. Failures are recorded in
/// `ledger_anchor_state` without clearing the pending record so `system_doctor`
/// degrades immediately without ever blocking or failing ledger writes.
pub async fn publish_next(hub: &Hub) -> UaResult<AnchorPublishOutcome> {
    publish_next_with_timeout(hub, REQUEST_TIMEOUT).await
}

/// Same as [`publish_next`] with an explicit per-attempt HTTP timeout (used by
/// integration tests to exercise timeout-after-store without sleeping 30 s).
#[doc(hidden)]
pub async fn publish_next_with_timeout(
    hub: &Hub,
    request_timeout: Duration,
) -> UaResult<AnchorPublishOutcome> {
    let now_ts = hub.cfg().clock.timestamp();
    let now = ua_core::time::format_ts(now_ts);
    let sink = match configured_sink(hub.cfg()) {
        Ok(Some(s)) => s,
        Ok(None) => return Ok(AnchorPublishOutcome::NotConfigured),
        Err(e) => {
            let msg = e.to_string();
            let now_copy = now.clone();
            let msg_copy = msg.clone();
            let _ = hub
                .db()
                .write_async(move |tx| record_anchor_failure(tx, None, &msg_copy, &now_copy, None))
                .await;
            return Err(e);
        }
    };

    let total_backoff_ms: u64 =
        (1..sink.attempts).map(|attempt| BACKOFF_BASE_MS << (attempt - 1).min(6)).sum();
    let backoff_secs = i64::try_from(total_backoff_ms.div_ceil(1000)).unwrap_or(0);
    let lease_secs = (i64::from(sink.attempts) * (request_timeout.as_secs().max(1) as i64))
        .saturating_add(backoff_secs)
        .saturating_add(30)
        .max(60);
    let claim_expires_at = ua_core::time::format_ts(now_ts + jiff::SignedDuration::from_secs(lease_secs));
    let claim_owner = ulid::Ulid::generate().to_string();

    let owner_for_claim = claim_owner.clone();
    let now_for_claim = now.clone();
    let exp_for_claim = claim_expires_at.clone();
    let next = match hub
        .db()
        .write_async(move |tx| claim_next_anchor(tx, &owner_for_claim, &now_for_claim, &exp_for_claim))
        .await
    {
        Ok(AnchorClaim::Claimed(rec)) => rec,
        Ok(AnchorClaim::UpToDate { last_anchored_seq }) => {
            return Ok(AnchorPublishOutcome::UpToDate { last_anchored_seq });
        }
        Ok(AnchorClaim::Busy { claim_expires_at, .. }) => {
            return Ok(AnchorPublishOutcome::InProgress { claim_expires_at });
        }
        Err(e) => {
            let msg = clip(&e.to_string(), ERROR_CHARS);
            let now_copy = now.clone();
            let _ =
                hub.db().write_async(move |tx| record_anchor_failure(tx, None, &msg, &now_copy, None)).await;
            return Err(e);
        }
    };

    let client = match sink.client() {
        Ok(c) => c,
        Err(e) => {
            let (err_msg, _) = classify_error(&e);
            let now_copy = now.clone();
            let msg_copy = err_msg.clone();
            let owner_copy = claim_owner.clone();
            let _ = hub
                .db()
                .write_async(move |tx| {
                    record_anchor_failure(tx, None, &msg_copy, &now_copy, Some(&owner_copy))
                })
                .await;
            return Ok(AnchorPublishOutcome::Failed {
                record: next,
                attempts: 0,
                http_status: None,
                error: err_msg,
            });
        }
    };

    let req = match sink.build_request(Request::post(sink.url.clone())).and_then(|r| {
        r.json(&next).map_err(|e| UaError::internal(format!("failed to serialize anchor record: {e}")))
    }) {
        Ok(r) => r,
        Err(e) => {
            let msg = clip(&e.to_string(), ERROR_CHARS);
            let now_copy = hub.cfg().clock.now();
            let owner_copy = claim_owner.clone();
            let _ = hub
                .db()
                .write_async(move |tx| record_anchor_failure(tx, None, &msg, &now_copy, Some(&owner_copy)))
                .await;
            return Err(e);
        }
    };

    let mut attempts_run: u32 = 0;
    let mut last_status: Option<u16> = None;
    let mut last_error = String::from("anchor sink request failed");

    for attempt in 1..=sink.attempts {
        attempts_run = attempt;
        let sent = tokio::time::timeout(request_timeout, client.send(req.clone()))
            .await
            .unwrap_or(Err(OutboundError::Timeout));
        let retry = match sent {
            Ok(resp) => {
                let status = resp.status();
                last_status = Some(status.as_u16());
                if status.is_success() {
                    let receipt = resp.bytes().await.ok().and_then(|b| extract_receipt(&b));
                    let rec_copy = next.clone();
                    let rcpt_copy = receipt.clone();
                    let now_copy = hub.cfg().clock.now();
                    let status_code = status.as_u16();
                    let owner_copy = claim_owner.clone();
                    match hub
                        .db()
                        .write_async(move |tx| {
                            record_published_anchor(
                                tx,
                                &rec_copy,
                                Some(status_code),
                                rcpt_copy.as_deref(),
                                &now_copy,
                                Some(&owner_copy),
                            )
                        })
                        .await
                    {
                        Ok(anchor_id) => {
                            return Ok(AnchorPublishOutcome::Published {
                                anchor_id,
                                record: next,
                                http_status: status_code,
                                sink_receipt: receipt,
                            });
                        }
                        Err(e) => {
                            let msg = clip(&e.to_string(), ERROR_CHARS);
                            let now_err = hub.cfg().clock.now();
                            let owner_err = claim_owner.clone();
                            let _ = hub
                                .db()
                                .write_async(move |tx| {
                                    record_anchor_failure(
                                        tx,
                                        Some(status_code),
                                        &msg,
                                        &now_err,
                                        Some(&owner_err),
                                    )
                                })
                                .await;
                            return Err(e);
                        }
                    }
                }
                last_error = format!("anchor sink answered HTTP {}", status.as_u16());
                status.is_server_error() || status.as_u16() == 429
            }
            Err(e) => {
                let (msg, retry) = classify_error(&e);
                last_error = clip(&msg, ERROR_CHARS);
                retry
            }
        };
        if !retry || attempt == sink.attempts {
            break;
        }
        tokio::time::sleep(Duration::from_millis(BACKOFF_BASE_MS << (attempt - 1).min(6))).await;
    }

    let now_copy = hub.cfg().clock.now();
    let err_copy = last_error.clone();
    let owner_copy = claim_owner.clone();
    let _ = hub
        .db()
        .write_async(move |tx| {
            record_anchor_failure(tx, last_status, &err_copy, &now_copy, Some(&owner_copy))
        })
        .await;
    Ok(AnchorPublishOutcome::Failed {
        record: next,
        attempts: attempts_run,
        http_status: last_status,
        error: last_error,
    })
}

/// Fetch anchored range records from the configured off-box sink via `GET`
/// through `ua_ingress::Outbound`.
///
/// Supports both unpaginated sinks (single `GET <url>`) and paginated sinks
/// returning `{"anchors": [...], "next_after_seq": <int|null>, "has_more": <bool>}`
/// by requesting subsequent pages with `?after_seq=<cursor>` until exhausted.
/// Fails closed if pagination does not strictly advance or exceeds
/// [`MAX_FETCH_PAGES`].
pub async fn fetch_from_sink(cfg: &Config) -> UaResult<Vec<AnchorRecord>> {
    let sink = configured_sink(cfg)?.ok_or_else(|| {
        UaError::invalid("no off-box ledger anchor URL is configured (UA_LEDGER_ANCHOR_URL)")
    })?;
    let client = sink.client().map_err(|e| UaError::internal(classify_error(&e).0))?;
    let mut all = Vec::new();
    let mut cursor: Option<i64> = None;

    for _ in 0..MAX_FETCH_PAGES {
        let mut page_url = sink.url.clone();
        if let Some(after) = cursor {
            page_url.query_pairs_mut().append_pair("after_seq", &after.to_string());
        }
        let req = sink.build_request(Request::get(page_url))?;
        let resp = tokio::time::timeout(REQUEST_TIMEOUT, client.send(req))
            .await
            .unwrap_or(Err(OutboundError::Timeout))
            .map_err(|e| UaError::internal(classify_error(&e).0))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(UaError::internal(format!(
                "anchor sink answered HTTP {} when fetching anchors",
                status.as_u16()
            )));
        }
        let bytes = resp.bytes().await.map_err(|e| UaError::internal(classify_error(&e).0))?;
        let body = std::str::from_utf8(&bytes)
            .map_err(|_| UaError::invalid("anchor sink response is not valid UTF-8"))?;
        let page = parse_anchors_page(body)?;
        let next_cursor = match (page.next_after_seq, page.has_more) {
            (Some(next), _) => Some(next),
            (None, true) => {
                let derived = page.anchors.iter().map(|a| a.to_seq).max().ok_or_else(|| {
                    UaError::internal("anchor sink pagination signaled has_more on an empty page")
                })?;
                Some(derived)
            }
            (None, false) => None,
        };
        all.extend(page.anchors);
        let Some(next) = next_cursor else {
            return Ok(all);
        };
        if next <= 0 || cursor.is_some_and(|prev| next <= prev) {
            return Err(UaError::internal(format!(
                "anchor sink pagination cursor did not advance (after_seq={next})"
            )));
        }
        cursor = Some(next);
    }

    Err(UaError::internal(format!("anchor sink pagination exceeded {MAX_FETCH_PAGES} pages")))
}

/// Fetch anchored records from the configured off-box sink and verify them
/// against the local ledger chain.
pub async fn verify_from_sink(hub: &Hub) -> UaResult<AnchorVerifyReport> {
    let anchors = fetch_from_sink(hub.cfg()).await?;
    hub.db().read_async(move |c| verify_anchors(c, &anchors)).await
}

/// Spawn the non-blocking periodic off-box ledger anchor loop for `ua serve`.
/// Returns `None` when `ledger_anchor_url` is unset or
/// `ledger_anchor_interval_s == 0`.
pub fn spawn_anchorer(
    hub: &Hub,
    ct: tokio_util::sync::CancellationToken,
) -> Option<tokio::task::JoinHandle<()>> {
    let configured = hub.cfg().ledger_anchor_url.as_deref().map(str::trim).is_some_and(|s| !s.is_empty());
    let every = hub.cfg().ledger_anchor_interval_s;
    if !configured || every == 0 {
        return None;
    }
    let hub = hub.clone();
    Some(tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(every));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = ct.cancelled() => return,
                _ = tick.tick() => {}
            }
            match publish_next(&hub).await {
                Ok(AnchorPublishOutcome::Published { record, http_status, .. }) => {
                    tracing::info!(
                        from_seq = record.from_seq,
                        to_seq = record.to_seq,
                        count = record.count,
                        http_status,
                        "published off-box ledger range anchor"
                    );
                }
                Ok(AnchorPublishOutcome::Failed { record, attempts, http_status, error }) => {
                    tracing::warn!(
                        from_seq = record.from_seq,
                        to_seq = record.to_seq,
                        attempts,
                        http_status,
                        error = %error,
                        "off-box ledger anchor push failed; ledger writes remain unblocked"
                    );
                }
                Ok(AnchorPublishOutcome::InProgress { claim_expires_at }) => {
                    tracing::debug!(
                        claim_expires_at = %claim_expires_at,
                        "skipping off-box ledger anchor tick: another publisher holds the claim"
                    );
                }
                Ok(AnchorPublishOutcome::UpToDate { .. } | AnchorPublishOutcome::NotConfigured) => {}
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "off-box ledger anchor tick failed; ledger writes remain unblocked"
                    );
                }
            }
        }
    }))
}

/// Evaluate `ledger_anchor` health when reading anchor facts from SQLite failed.
///
/// Unconfigured hubs remain `DORMANT`; configured hubs fail closed as `DEGRADED`
/// instead of silently falling back to `LIVE`.
pub fn doctor_read_error(cfg: &Config, detail: &str) -> Value {
    let finding = |status: &str, msg: String| {
        json!({
            "capability": "ledger_anchor",
            "status": status,
            "detail": msg,
            "gate": DOCTOR_GATE,
        })
    };
    let Some(raw) = cfg.ledger_anchor_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return finding(
            "DORMANT",
            "no off-box ledger anchor URL is configured; ledger chain is verified locally only".into(),
        );
    };
    let prefix = match Url::parse(raw) {
        Ok(url) if matches!(url.scheme(), "http" | "https") => {
            format!("{}://{}; ", url.scheme(), url.host_str().unwrap_or(""))
        }
        _ => String::new(),
    };
    finding(
        "DEGRADED",
        format!("{prefix}could not read ledger anchor state from database: {}", clip(detail, ERROR_CHARS)),
    )
}

/// Evaluate `ledger_anchor` health for `system_doctor` with ZERO network calls.
///
/// Never leaks URL paths, queries, or credentials — reports only `scheme://host`.
pub fn doctor_check(cfg: &Config, facts: &AnchorDoctorFacts) -> Value {
    let finding = |status: &str, detail: String| {
        json!({
            "capability": "ledger_anchor",
            "status": status,
            "detail": detail,
            "gate": DOCTOR_GATE,
        })
    };

    let Some(raw) = cfg.ledger_anchor_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return finding(
            "DORMANT",
            "no off-box ledger anchor URL is configured; ledger chain is verified locally only".into(),
        );
    };
    let Ok(url) = Url::parse(raw) else {
        return finding("MISCONFIGURED", "ledger_anchor_url does not parse as a URL".into());
    };
    if !matches!(url.scheme(), "http" | "https") {
        return finding("MISCONFIGURED", "ledger_anchor_url must be http or https".into());
    }
    if cfg.ledger_anchor_max_stale_s == 0 {
        return finding("MISCONFIGURED", "ledger_anchor_max_stale_s must be at least 1 second".into());
    }

    let host = url.host_str().unwrap_or("");
    let loopback = is_loopback_host(&url);
    let has_creds =
        cfg.ledger_anchor_secret.is_some() || !url.username().is_empty() || url.password().is_some();
    let max_stale = cfg.ledger_anchor_max_stale_s;
    let base = format!(
        "{}://{host}; secret configured: {}; staleness bound: {max_stale}s",
        url.scheme(),
        cfg.ledger_anchor_secret.is_some()
    );

    if url.scheme() == "http" && !loopback {
        let why = if has_creds {
            "plain http to a remote host with credentials (refused by outbound policy; use https)"
        } else {
            "plain http to a remote host"
        };
        return finding("DEGRADED", format!("{base}; {why}"));
    }

    let state = facts.state.as_ref();
    let last_anchored_seq = state.map_or(0, |s| s.last_anchored_seq);
    let unanchored = facts.unanchored_events;

    // 1. Any recent failure degrades immediately.
    if let Some(st) = state
        && (st.consecutive_failures > 0 || st.last_error.is_some())
    {
        let err = st.last_error.as_deref().unwrap_or("unknown failure");
        return finding(
            "DEGRADED",
            format!(
                "{base}; {} consecutive failure(s) (last error: {err}); last anchored seq {last_anchored_seq}; \
                 {unanchored} unanchored event(s)",
                st.consecutive_failures.max(1)
            ),
        );
    }

    // 2. Unanchored events exist: must have anchored at least once and stay within staleness bound.
    if unanchored > 0 {
        let now_ts = cfg.clock.timestamp();
        let oldest_age_s = facts
            .oldest_unanchored_at
            .as_deref()
            .and_then(ua_core::time::parse_ts)
            .map(|ts| now_ts.duration_since(ts).as_secs().max(0) as u64);

        if state.and_then(|s| s.last_success_at.as_deref()).is_none() {
            let age_note =
                oldest_age_s.map_or_else(String::new, |a| format!(" (oldest unanchored {a}s old)"));
            return finding(
                "DEGRADED",
                format!(
                    "{base}; no successful off-box anchor recorded yet; {unanchored} unanchored event(s){age_note}"
                ),
            );
        }
        match oldest_age_s {
            None => {
                return finding(
                    "DEGRADED",
                    format!(
                        "{base}; cannot compute staleness for {unanchored} unanchored event(s) \
                         (unparseable oldest timestamp); last anchored seq {last_anchored_seq}"
                    ),
                );
            }
            Some(age) if age > max_stale => {
                return finding(
                    "DEGRADED",
                    format!(
                        "{base}; stale: {unanchored} unanchored event(s), oldest is {age}s old (exceeds {max_stale}s \
                         bound); last anchored seq {last_anchored_seq}"
                    ),
                );
            }
            Some(_) => {}
        }
        let last_ok = state.and_then(|s| s.last_success_at.as_deref()).unwrap_or("unknown");
        return finding(
            "LIVE",
            format!(
                "{base}; last anchored seq {last_anchored_seq} at {last_ok}; {unanchored} unanchored event(s) \
                 within {max_stale}s staleness bound"
            ),
        );
    }

    // 3. Zero unanchored events and zero errors.
    match (facts.local_head_seq, state.and_then(|s| s.last_success_at.as_deref())) {
        (None, _) => finding("LIVE", format!("{base}; no hashed ledger events yet")),
        (Some(head), Some(last_ok)) => finding(
            "LIVE",
            format!("{base}; anchored through seq {last_anchored_seq} of {head} (last success {last_ok})"),
        ),
        (Some(head), None) => finding(
            "DEGRADED",
            format!("{base}; no successful off-box anchor recorded yet (local head seq {head})"),
        ),
    }
}
