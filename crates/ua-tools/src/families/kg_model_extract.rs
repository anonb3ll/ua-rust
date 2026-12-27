//! Optional model-backed knowledge-graph extraction, OpenAI-compatible HTTP
//! extractor, Tier 3/4 resolution wiring, and review-queue tool
//! (`docs/knowledge-graph.md`, slice K7, task #3149).
//!
//! Security and governance invariants:
//! - **Double-gated, off by default:** model extraction runs ONLY when both
//!   hub `[kg.extract]` configures an endpoint (`backend = "openai_compat"`,
//!   non-empty URL and model) AND the calling organization enables
//!   `orgs.kg_model_extraction = 1`.
//! - **Key isolation:** bearer tokens come exclusively from
//!   `UA_KG_EXTRACT_API_KEY` (`Config::kg_extract_api_key`), never from
//!   `config.toml` and never from any Google/other provider env var. Cleartext
//!   `http://` to a non-loopback host with a bearer key is refused.
//! - **Pinned egress:** the endpoint host is resolved once via
//!   `ua_ingress::resolve_endpoint` and pinned into `Outbound::pinned_to_addrs`
//!   with `KG_EXTRACTOR_LOCAL` / `KG_EXTRACTOR_REMOTE` (2 MiB cap, 0 redirects,
//!   `no_proxy()`).
//! - **Prompt-injection defense:** untrusted source text is scrubbed and wrapped
//!   in a fresh CSPRNG-nonce fence; every model entity and fact is strictly
//!   validated against the organization's published ontology and capped before
//!   any write.
//! - **Episode visibility inheritance:** entities resolved from a `private` or
//!   `team` episode inherit that episode's visibility partition so private text
//!   never creates `org`-visible entity labels.
//! - **No silent auto-accept:** model facts are written with `curator = false`
//!   and `model_accept_threshold = Some(effective_threshold)`, so they stay
//!   `proposed` unless the predicate has `auto_accept = true` AND confidence
//!   meets or exceeds `max(hub.accept_threshold, org.kg_accept_threshold)`.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use schemars::JsonSchema;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use ua_core::{Config, UaError, UaResult};
use ua_graph::entity::{EntityInput, EntityWriter, ResolveRequest};
use ua_graph::facts::{self, AssertFactRequest, FactWriter, SourceInput};
use ua_graph::ingest::episode_content_hash;
use ua_graph::model_extract::{
    BoxFuture, DroppedExtractionItem, Extractor, ModelExtractRequest, ModelExtractTruncation,
    OntologySnapshot, RawModelExtraction, build_extraction_prompt, parse_model_json,
    validate_model_extraction,
};
use ua_graph::resolution::{
    ProposedMergeEdge, ResolutionThresholds, Tier3Context, resolve_or_create_with_tier3,
};
use ua_graph::review_queue::{self, ReviewQueueRequest};
use ua_graph::{AssertedByKind, OwnerType, PrincipalId, SourceKind, Visibility};
use ua_ingress::addr::{is_cloud_metadata, is_loopback, is_private_network, is_public};
use ua_ingress::policy::{KG_EXTRACTOR_LOCAL, KG_EXTRACTOR_REMOTE};
use ua_ingress::{
    Lookup, Outbound, Request, ResolvedEndpoint, Url, resolve_endpoint, resolve_endpoint_with_lookup,
};
use ua_org::authz::{person, verified_label};
use ua_store::graph::{GraphNodeRow, VisibilityScope};
use ua_store::kg;
use url::Host;

use super::graph_store::{caller_scope, verified_writer};
use crate::registry::{Registry, ToolCtx, tool};

const FAMILY: &str = "kg";
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
const EXTRACT_TIMEOUT: Duration = Duration::from_secs(60);
const RATE_WINDOW: Duration = Duration::from_secs(3600);
const MAX_TRACKED_ORGS: usize = 1024;

// ---------------------------------------------------------------------------
// Per-organization hourly rate limiter (max_episodes_per_hour)
//
// Held in process memory (resets on hub restart). Charged before every
// outbound extractor call — including `dry_run = true`, because dry-run still
// invokes the configured LLM endpoint and incurs outbound cost.
// ---------------------------------------------------------------------------

fn hourly_tracker() -> &'static Mutex<HashMap<String, VecDeque<Instant>>> {
    static TRACKER: OnceLock<Mutex<HashMap<String, VecDeque<Instant>>>> = OnceLock::new();
    TRACKER.get_or_init(|| Mutex::new(HashMap::new()))
}

fn check_and_record_episode_quota(org_id: &str, max_per_hour: u32) -> UaResult<()> {
    if max_per_hour == 0 {
        return Err(UaError::denied(
            "kg_model_extract_rate_limited",
            "kg.extract.max_episodes_per_hour is 0; model extraction is paused",
        ));
    }
    let now = Instant::now();
    let mut map = hourly_tracker()
        .lock()
        .map_err(|_| UaError::internal("kg model extraction rate limiter lock poisoned"))?;
    if map.len() >= MAX_TRACKED_ORGS && !map.contains_key(org_id) {
        map.retain(|_, q| q.back().is_some_and(|t| now.saturating_duration_since(*t) < RATE_WINDOW));
    }
    let q = map.entry(org_id.to_string()).or_default();
    while q.front().is_some_and(|t| now.saturating_duration_since(*t) >= RATE_WINDOW) {
        q.pop_front();
    }
    if q.len() >= max_per_hour as usize {
        return Err(UaError::denied(
            "kg_model_extract_rate_limited",
            format!(
                "organization {org_id:?} reached kg.extract.max_episodes_per_hour ({max_per_hour}) in the last hour"
            ),
        ));
    }
    q.push_back(now);
    Ok(())
}

/// Reset the in-process hourly episode rate limiter for `org_id` (test helper).
#[doc(hidden)]
pub fn reset_rate_limit_for_org(org_id: &str) {
    if let Ok(mut map) = hourly_tracker().lock() {
        map.remove(org_id);
    }
}

// ---------------------------------------------------------------------------
// OpenAI-compatible Extractor implementation over ua-ingress
// ---------------------------------------------------------------------------

fn parse_valid_http_url(raw_url: &str) -> UaResult<Url> {
    let url = Url::parse(raw_url.trim()).map_err(|e| {
        UaError::invalid_code("kg_model_extractor_misconfigured", format!("invalid URL: {e}"))
    })?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(UaError::invalid_code(
            "kg_model_extractor_misconfigured",
            format!("kg.extract.openai_compat_url scheme {:?} must be http or https", url.scheme()),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(UaError::invalid_code(
            "kg_model_extractor_misconfigured",
            "kg.extract.openai_compat_url must not embed credentials",
        ));
    }
    if url.host().is_none() {
        return Err(UaError::invalid_code(
            "kg_model_extractor_misconfigured",
            "kg.extract.openai_compat_url must include a host",
        ));
    }
    Ok(url)
}

fn chat_completions_url(base: &Url) -> Url {
    let mut u = base.clone();
    let trimmed = u.path().trim_end_matches('/');
    if !trimmed.ends_with("/chat/completions") {
        u.set_path(&format!("{trimmed}/chat/completions"));
    }
    u
}

async fn build_extractor_client(
    raw_url: &str,
    has_api_key: bool,
    lookup: Option<Lookup>,
) -> UaResult<(Url, ResolvedEndpoint, Outbound)> {
    let url = parse_valid_http_url(raw_url)?;
    let resolved = match lookup {
        Some(l) => resolve_endpoint_with_lookup(&url, RESOLVE_TIMEOUT, l).await,
        None => resolve_endpoint(&url, RESOLVE_TIMEOUT).await,
    }
    .map_err(|e| UaError::denied("kg_model_extractor_egress_denied", e.to_string()))?;

    if resolved.is_remote && has_api_key && url.scheme() != "https" {
        return Err(UaError::denied(
            "kg_model_extractor_cleartext_key",
            "refusing to send UA_KG_EXTRACT_API_KEY over plain http to a non-loopback host; use https",
        ));
    }
    let policy = if resolved.is_remote { KG_EXTRACTOR_REMOTE } else { KG_EXTRACTOR_LOCAL };
    let client = Outbound::pinned_to_addrs(policy, &url, resolved.addrs.clone())
        .map_err(|e| UaError::denied("kg_model_extractor_egress_denied", e.to_string()))?;
    Ok((url, resolved, client))
}

#[derive(Deserialize)]
struct ChatCompletionResponse {
    #[serde(default)]
    choices: Vec<ChatCompletionChoice>,
}

#[derive(Deserialize)]
struct ChatCompletionChoice {
    message: ChatCompletionMessage,
}

#[derive(Deserialize)]
struct ChatCompletionMessage {
    #[serde(default)]
    content: Option<String>,
}

/// OpenAI-compatible HTTP [`Extractor`] backed by `ua_ingress::Outbound`.
pub struct OpenAiCompatExtractor {
    base_url: String,
    model: String,
    api_key: Option<SecretString>,
    lookup: Option<Lookup>,
}

impl OpenAiCompatExtractor {
    /// Construct from hub configuration. Fails with
    /// `kg_model_extractor_unconfigured` when `[kg.extract]` is off or missing
    /// URL/model.
    pub fn from_config(cfg: &Config) -> UaResult<Self> {
        if !cfg.kg.extract.is_endpoint_configured() {
            return Err(UaError::invalid_code(
                "kg_model_extractor_unconfigured",
                "hub [kg.extract] is not configured (set backend = \"openai_compat\", openai_compat_url, and openai_compat_model)",
            ));
        }
        let base_url = cfg.kg.extract.openai_compat_url.clone().unwrap_or_default().trim().to_string();
        let model = cfg.kg.extract.openai_compat_model.clone().unwrap_or_default().trim().to_string();
        let _ = parse_valid_http_url(&base_url)?;
        Ok(Self { base_url, model, api_key: cfg.kg_extract_api_key(), lookup: None })
    }

    /// Supply a deterministic DNS resolver for tests.
    pub fn with_lookup(mut self, lookup: Lookup) -> Self {
        self.lookup = Some(lookup);
        self
    }

    async fn call_endpoint(&self, req: &ModelExtractRequest) -> UaResult<RawModelExtraction> {
        let prompt = build_extraction_prompt(req);
        let (url, _resolved, client) =
            build_extractor_client(&self.base_url, self.api_key.is_some(), self.lookup.clone()).await?;
        let endpoint = chat_completions_url(&url);
        let body = json!({
            "model": self.model,
            "temperature": 0.0,
            "response_format": { "type": "json_object" },
            "messages": [
                { "role": "system", "content": prompt.system },
                { "role": "user", "content": prompt.user }
            ]
        });
        let mut http_req = Request::post(endpoint)
            .json(&body)
            .map_err(|e| UaError::internal(format!("failed to build extractor request: {e}")))?;
        if let Some(key) = &self.api_key {
            let bearer = format!("Bearer {}", key.expose_secret());
            http_req = http_req.secret_header("authorization", &bearer).map_err(|e| {
                UaError::internal(format!("failed to attach extractor authorization header: {e}"))
            })?;
        }
        let resp = tokio::time::timeout(EXTRACT_TIMEOUT, client.send(http_req))
            .await
            .map_err(|_| UaError::internal("kg model extractor timed out"))?
            .map_err(|e| UaError::internal(format!("kg model extractor request failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(UaError::internal(format!(
                "kg model extractor returned HTTP {}",
                resp.status().as_u16()
            )));
        }
        let parsed: ChatCompletionResponse = resp.json().await.map_err(|e| {
            UaError::invalid_code("invalid_model_json", format!("malformed completion payload: {e}"))
        })?;
        let content = parsed.choices.into_iter().next().and_then(|c| c.message.content).ok_or_else(|| {
            UaError::invalid_code("invalid_model_json", "completion response contained no message content")
        })?;
        parse_model_json(&content)
    }
}

impl Extractor for OpenAiCompatExtractor {
    fn name(&self) -> &str {
        "model"
    }

    fn version(&self) -> &str {
        &self.model
    }

    fn extract<'a>(&'a self, req: &'a ModelExtractRequest) -> BoxFuture<'a, UaResult<RawModelExtraction>> {
        Box::pin(self.call_endpoint(req))
    }
}

// ---------------------------------------------------------------------------
// Zero-network system_doctor diagnostic
// ---------------------------------------------------------------------------

/// Doctor check for `[kg.extract]` + per-organization `kg_model_extraction`.
/// Makes zero network calls and never logs any secret value.
pub fn doctor_check(
    cfg: &Config,
    org_enabled: bool,
    org_accept_threshold: Option<f64>,
) -> (&'static str, String) {
    let backend = cfg.kg.extract.backend.trim().to_ascii_lowercase();
    let effective_threshold = org_accept_threshold
        .map_or(cfg.kg.extract.accept_threshold, |t| t.max(cfg.kg.extract.accept_threshold));
    if backend == "off" || !cfg.kg.extract.is_endpoint_configured() {
        if org_enabled {
            return (
                "degraded",
                format!(
                    "unconfigured: organization enabled kg_model_extraction, but hub [kg.extract] has no \
                     endpoint configured (backend={backend:?}); ingest runs with the structural extractor alone"
                ),
            );
        }
        return (
            "dormant",
            "off (hub [kg.extract].backend = \"off\" and organization kg_model_extraction = false); \
             ingest uses the structural extractor only"
                .to_string(),
        );
    }

    let raw_url = cfg.kg.extract.openai_compat_url.as_deref().unwrap_or("");
    let model = cfg.kg.extract.openai_compat_model.as_deref().unwrap_or("").trim();
    let Ok(url) = parse_valid_http_url(raw_url) else {
        return (
            "misconfigured",
            "kg.extract.openai_compat_url is not a valid credential-free http/https URL".to_string(),
        );
    };
    let origin = ua_core::redact_url_origin(raw_url);
    let key_set = cfg.kg_extract_api_key().is_some();

    let is_loopback_host = match url.host() {
        Some(Host::Ipv4(v4)) => is_loopback(IpAddr::V4(v4)),
        Some(Host::Ipv6(v6)) => is_loopback(IpAddr::V6(v6)),
        Some(Host::Domain(h)) => h.eq_ignore_ascii_case("localhost"),
        None => false,
    };
    let is_refused_ip = match url.host() {
        Some(Host::Ipv4(v4)) => {
            let ip = IpAddr::V4(v4);
            is_cloud_metadata(ip) || (!is_loopback(ip) && !is_public(ip) && !is_private_network(ip))
        }
        Some(Host::Ipv6(v6)) => {
            let ip = IpAddr::V6(v6);
            is_cloud_metadata(ip) || (!is_loopback(ip) && !is_public(ip) && !is_private_network(ip))
        }
        _ => false,
    };
    if is_refused_ip {
        return (
            "misconfigured",
            format!("kg.extract.openai_compat_url {origin} targets a disallowed address range"),
        );
    }
    if !org_enabled {
        return (
            "dormant",
            format!(
                "hub [kg.extract] configured for openai_compat {origin} model={model:?} \
                 (UA_KG_EXTRACT_API_KEY set: {key_set}), but organization kg_model_extraction is off"
            ),
        );
    }
    if !is_loopback_host && key_set && url.scheme() != "https" {
        return (
            "misconfigured",
            format!(
                "openai_compat endpoint {origin} requires https when UA_KG_EXTRACT_API_KEY is set on a \
                 non-loopback host"
            ),
        );
    }
    (
        "live",
        format!(
            "configured for openai_compat {origin} model={model:?} (UA_KG_EXTRACT_API_KEY set: {key_set}); \
             effective_accept_threshold={effective_threshold:.2}; max_episodes_per_hour={}",
            cfg.kg.extract.max_episodes_per_hour
        ),
    )
}

// ---------------------------------------------------------------------------
// Extraction + Tier 3 resolution + fact assertion pipeline
// ---------------------------------------------------------------------------

/// Summary returned by [`run_model_extraction`].
#[derive(Debug, Clone, Serialize)]
pub struct ModelExtractRunOutcome {
    pub episode_id: String,
    pub extractor: String,
    pub extractor_version: String,
    pub effective_accept_threshold: f64,
    pub dry_run: bool,
    pub entities_extracted: usize,
    pub entities_created: usize,
    pub proposed_merges: Vec<ProposedMergeEdge>,
    pub facts_written: usize,
    pub facts_active: usize,
    pub facts_proposed: usize,
    pub facts_duplicate: usize,
    pub dropped: Vec<DroppedExtractionItem>,
    pub truncation: ModelExtractTruncation,
}

struct ResolvedVisibility {
    visibility: Visibility,
    team_id: Option<String>,
    owner_type: Option<OwnerType>,
    owner_id: Option<String>,
}

fn resolve_entity_visibility(
    episode: &GraphNodeRow,
    requested: Option<&str>,
    caller: Option<&ua_core::Caller>,
) -> UaResult<ResolvedVisibility> {
    let ep_vis = episode.visibility.as_str();
    match (ep_vis, requested.map(str::trim)) {
        ("private", Some("org")) | ("private", Some("team")) => Err(UaError::denied(
            "visibility_escalation_denied",
            "cannot create organization or team entities from a private episode",
        )),
        ("private", _) => {
            let owner_type = match episode.owner_type.as_deref() {
                Some("human") => Some(OwnerType::Human),
                Some("agent") => Some(OwnerType::Agent),
                Some("org") => Some(OwnerType::Org),
                _ => None,
            };
            Ok(ResolvedVisibility {
                visibility: Visibility::Private,
                team_id: None,
                owner_type,
                owner_id: episode.owner_id.clone(),
            })
        }
        ("team", Some("org")) => Err(UaError::denied(
            "visibility_escalation_denied",
            "cannot create organization-visible entities from a team-scoped episode",
        )),
        ("team", Some("private")) => {
            let c = caller.ok_or_else(|| {
                UaError::denied("unverified_identity", "private entities need a verified caller")
            })?;
            let label = verified_label(c).ok_or_else(|| {
                UaError::denied("unverified_identity", "private entities need a verified caller")
            })?;
            let owner = if person(c) { OwnerType::Human } else { OwnerType::Agent };
            Ok(ResolvedVisibility {
                visibility: Visibility::Private,
                team_id: None,
                owner_type: Some(owner),
                owner_id: Some(label.to_string()),
            })
        }
        ("team", _) => Ok(ResolvedVisibility {
            visibility: Visibility::Team,
            team_id: episode.team_id.clone(),
            owner_type: None,
            owner_id: None,
        }),
        (_, None | Some("org")) => Ok(ResolvedVisibility {
            visibility: Visibility::Org,
            team_id: None,
            owner_type: None,
            owner_id: None,
        }),
        (_, Some("private")) => {
            let c = caller.ok_or_else(|| {
                UaError::denied("unverified_identity", "private entities need a verified caller")
            })?;
            let label = verified_label(c).ok_or_else(|| {
                UaError::denied("unverified_identity", "private entities need a verified caller")
            })?;
            let owner = if person(c) { OwnerType::Human } else { OwnerType::Agent };
            Ok(ResolvedVisibility {
                visibility: Visibility::Private,
                team_id: None,
                owner_type: Some(owner),
                owner_id: Some(label.to_string()),
            })
        }
        (_, Some(other)) => {
            Err(UaError::invalid(format!("visibility must be org or private, not {other:?}")))
        }
    }
}

fn verify_episode_content_hash(episode: &GraphNodeRow, title: Option<&str>, content: &str) -> UaResult<()> {
    let meta: Value = serde_json::from_str(&episode.meta_json).unwrap_or(Value::Null);
    let recorded = meta
        .get("content_hash")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            UaError::denied(
                "episode_unverifiable_provenance",
                "episode has no recorded content_hash; model extraction requires an episode whose source content hash can be verified",
            )
        })?;
    let vis = match episode.visibility.as_str() {
        "private" => Visibility::Private,
        "team" => Visibility::Team,
        "org" => Visibility::Org,
        other => {
            return Err(UaError::invalid(format!("unsupported episode visibility {other:?}")));
        }
    };
    let expected = episode_content_hash(vis, title, content);
    if expected != recorded {
        return Err(UaError::denied(
            "episode_content_mismatch",
            "supplied title/content does not match the episode's recorded content_hash",
        ));
    }
    Ok(())
}

/// Execute model extraction for one visible episode using `extractor`,
/// enforcing the organization's double-gate, per-org hourly rate limit,
/// ontology validation, Tier 3/4 resolution, and model-fact acceptance rules.
#[allow(clippy::too_many_arguments)]
pub async fn run_model_extraction(
    ctx: &ToolCtx,
    extractor: &dyn Extractor,
    episode_id: String,
    title: Option<String>,
    content: String,
    requested_visibility: Option<String>,
    dry_run: bool,
    embedding_cosines: BTreeMap<String, BTreeMap<String, f64>>,
) -> UaResult<ModelExtractRunOutcome> {
    let (principal, writer_kind) = verified_writer(ctx)?;
    run_model_extraction_with_writer(
        &ctx.hub,
        &ctx.caller.org_id,
        principal,
        writer_kind,
        caller_scope(ctx),
        SourceKind::Tool,
        "kg_model_extract",
        Some(&ctx.caller),
        extractor,
        episode_id,
        title,
        content,
        requested_visibility,
        dry_run,
        embedding_cosines,
        None,
    )
    .await
}

/// Optional `kg_ingest_log` bookkeeping target passed by `kg_ingest` step 3 so
/// a completed model run records its own `extractor = "model"` log row
/// atomically with its entity/fact commit. When absent (manual
/// `kg_model_extract`), no `kg_ingest_log` row is written.
#[derive(Debug, Clone)]
pub(crate) struct ModelIngestLogTarget {
    pub source_kind: String,
    pub source_id: String,
    pub owner_scope: String,
    pub content_hash: String,
    pub forced: bool,
    pub now: String,
}

/// Shared execution path used by both `kg_model_extract` and `kg_ingest` step 3
/// (tool and scheduled job). Always verifies the episode's recorded
/// `content_hash`, checks the organization's `kg_model_extraction` gate before
/// and inside the write transaction, charges the in-process hourly episode
/// limiter (including on `dry_run = true`), and enforces `curator = false` so
/// model facts stay `proposed` unless the predicate opts into `auto_accept`
/// and meets the effective threshold.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_model_extraction_with_writer(
    hub: &crate::Hub,
    org_id: &str,
    principal: PrincipalId,
    writer_kind: AssertedByKind,
    scope: VisibilityScope,
    source_kind: SourceKind,
    source_ref: &str,
    caller: Option<&ua_core::Caller>,
    extractor: &dyn Extractor,
    episode_id: String,
    title: Option<String>,
    content: String,
    requested_visibility: Option<String>,
    dry_run: bool,
    embedding_cosines: BTreeMap<String, BTreeMap<String, f64>>,
    ingest_log: Option<ModelIngestLogTarget>,
) -> UaResult<ModelExtractRunOutcome> {
    let org_id = org_id.to_string();
    let hub_threshold = hub.cfg().kg.extract.accept_threshold;
    let max_per_hour = hub.cfg().kg.extract.max_episodes_per_hour;
    let resolution_thresholds = ResolutionThresholds {
        merge_review: hub.cfg().kg.resolution.merge_review,
        merge_auto: hub.cfg().kg.resolution.merge_auto,
    };
    let max_nodes_per_org = hub.cfg().graph_max_nodes_per_org;

    let org_id_r = org_id.clone();
    let ep_id_r = episode_id.clone();
    let scope_r = scope.clone();
    let (org_enabled, org_threshold, episode, ontology_snapshot) = hub
        .db()
        .read_async(move |conn| {
            let enabled = ua_store::org::kg_model_extraction_enabled(conn, &org_id_r);
            let threshold = ua_store::org::kg_accept_threshold_for(conn, &org_id_r);
            let ep = kg::get_visible_episode(conn, &org_id_r, ep_id_r.trim(), &scope_r)?;
            let ont = OntologySnapshot::load_published(conn, &org_id_r)?;
            Ok((enabled, threshold, ep, ont))
        })
        .await?;

    if !org_enabled {
        return Err(UaError::denied(
            "kg_model_extraction_disabled",
            "kg_model_extraction is off for this organization; an org_owner may enable it via org_settings_update",
        ));
    }
    let episode = episode.ok_or_else(|| UaError::not_found("episode not found"))?;
    let ResolvedVisibility { visibility, team_id, owner_type, owner_id } =
        resolve_entity_visibility(&episode, requested_visibility.as_deref(), caller)?;
    verify_episode_content_hash(&episode, title.as_deref(), &content)?;
    let effective_threshold = org_threshold.map_or(hub_threshold, |t| t.max(hub_threshold));

    check_and_record_episode_quota(&org_id, max_per_hour)?;

    let extract_req = ModelExtractRequest {
        episode_id: episode.id.clone(),
        title,
        source_text: content,
        ontology: ontology_snapshot,
    };
    let raw = extractor.extract(&extract_req).await?;
    let extractor_name = extractor.name().to_string();
    let extractor_version = extractor.version().to_string();

    let org_id_v = org_id.clone();
    let title_v = extract_req.title.clone();
    let source_text_v = extract_req.source_text.clone();
    let validated = hub
        .db()
        .read_async(move |conn| {
            validate_model_extraction(conn, &org_id_v, title_v.as_deref(), &source_text_v, raw)
        })
        .await?;

    if dry_run {
        return Ok(ModelExtractRunOutcome {
            episode_id: episode.id,
            extractor: extractor_name,
            extractor_version,
            effective_accept_threshold: effective_threshold,
            dry_run: true,
            entities_extracted: validated.entities.len(),
            entities_created: 0,
            proposed_merges: Vec::new(),
            facts_written: 0,
            facts_active: 0,
            facts_proposed: 0,
            facts_duplicate: 0,
            dropped: validated.dropped,
            truncation: validated.truncation,
        });
    }

    let entities_extracted = validated.entities.len();
    let validated_entities = validated.entities;
    let validated_facts = validated.facts;
    let dropped = validated.dropped;
    let truncation = validated.truncation;
    let truncation_json = serde_json::to_string(&truncation)?;
    let episode_id_w = episode.id.clone();
    let extractor_name_w = extractor_name.clone();
    let extractor_version_w = extractor_version.clone();
    let org_id_w = org_id.clone();
    let scope_w = scope.clone();
    let source_ref_w = source_ref.to_string();

    let (entities_created, proposed_merges, facts_written, facts_active, facts_proposed, facts_duplicate) =
        hub.db()
            .write_async(move |tx| {
                // Re-verify the active organization and org gate inside the write transaction.
                ua_store::org::require_active_org(tx, &org_id_w, "the graph was not changed")?;
                if !ua_store::org::kg_model_extraction_enabled(tx, &org_id_w) {
                    return Err(UaError::denied(
                        "kg_model_extraction_disabled",
                        "kg_model_extraction was disabled before commit",
                    ));
                }
                let entity_writer = EntityWriter {
                    principal: principal.clone(),
                    kind: writer_kind,
                    source_kind,
                    source_ref: source_ref_w.clone(),
                };
                let fact_writer = FactWriter {
                    principal: principal.clone(),
                    kind: writer_kind,
                    source_kind,
                    source_ref: source_ref_w,
                };

                let mut label_to_id: BTreeMap<String, String> = BTreeMap::new();
                let mut entities_created = 0usize;
                let mut all_proposed_merges = Vec::new();
                let mut resolved_ids_so_far: Vec<String> = Vec::new();

                for ent in &validated_entities {
                    let keys = if visibility == Visibility::Org { ent.keys.clone() } else { Vec::new() };
                    let label_norm = ua_graph::entity::normalize(&ent.label);
                    let cosines = embedding_cosines.get(&label_norm).cloned().unwrap_or_default();
                    let t3 = resolve_or_create_with_tier3(
                        tx,
                        ResolveRequest {
                            org_id: org_id_w.clone(),
                            input: EntityInput {
                                class: ent.class.clone(),
                                label: ent.label.clone(),
                                aliases: ent.aliases.clone(),
                                keys,
                                visibility,
                                team_id: team_id.clone(),
                                owner_type,
                                owner_id: owner_id.clone(),
                            },
                            writer: entity_writer.clone(),
                            scope: scope_w.clone(),
                            max_nodes_per_org,
                        },
                        resolution_thresholds,
                        &Tier3Context {
                            mention_neighbours: resolved_ids_so_far.clone(),
                            mention_episodes: vec![episode_id_w.clone()],
                            embedding_cosines: cosines,
                        },
                    )?;
                    if t3.resolution.created {
                        entities_created += 1;
                    }
                    let nid = t3.resolution.entity.id.clone();
                    label_to_id.insert(label_norm, nid.clone());
                    resolved_ids_so_far.push(nid);
                    all_proposed_merges.extend(t3.proposed_merges);
                }

                let mut facts_written = 0usize;
                let mut facts_active = 0usize;
                let mut facts_proposed = 0usize;
                let mut facts_duplicate = 0usize;

                for f in &validated_facts {
                    let Some(subj_id) = label_to_id.get(&ua_graph::entity::normalize(&f.subject_label))
                    else {
                        continue;
                    };
                    let obj_id = match &f.object_label {
                        Some(o) => match label_to_id.get(&ua_graph::entity::normalize(o)) {
                            Some(id) => Some(id.clone()),
                            None => continue,
                        },
                        None => None,
                    };
                    let res = facts::assert_fact_with_model_threshold(
                        tx,
                        AssertFactRequest {
                            org_id: org_id_w.clone(),
                            subject: subj_id.clone(),
                            predicate: f.predicate.clone(),
                            object: obj_id,
                            value: f.literal.clone(),
                            world_from: f.world_from.clone(),
                            world_to: f.world_to.clone(),
                            valid_from: None,
                            confidence: None,
                            sources: vec![SourceInput {
                                episode_id: episode_id_w.clone(),
                                span: Some(f.span.clone()),
                                extractor: extractor_name_w.clone(),
                                extractor_version: extractor_version_w.clone(),
                                confidence: f.confidence,
                            }],
                            writer: fact_writer.clone(),
                            scope: scope_w.clone(),
                            // Never bypass model-extraction review via caller curator role.
                            curator: false,
                        },
                        Some(effective_threshold),
                    );
                    match res {
                        Ok(outcome) => {
                            facts_written += 1;
                            if outcome.fact.state == "active" {
                                facts_active += 1;
                            } else {
                                facts_proposed += 1;
                            }
                        }
                        Err(err) if err.reason_code() == Some("duplicate_fact") => {
                            facts_duplicate += 1;
                        }
                        Err(err) => return Err(err),
                    }
                }

                if let Some(target) = ingest_log {
                    let mut superseded_ids = std::collections::BTreeSet::new();
                    for prev in kg::active_visible_ingest_logs(
                        tx,
                        &org_id_w,
                        &target.source_kind,
                        &target.source_id,
                        &extractor_name_w,
                        &scope_w,
                    )? {
                        kg::supersede_ingest_log(tx, &org_id_w, &prev.id, &target.now)?;
                        superseded_ids.insert(prev.id);
                    }
                    if let Some(prev) = kg::active_ingest_log(
                        tx,
                        &org_id_w,
                        &target.source_kind,
                        &target.source_id,
                        &target.owner_scope,
                        &extractor_name_w,
                    )? && !superseded_ids.contains(&prev.id)
                    {
                        kg::supersede_ingest_log(tx, &org_id_w, &prev.id, &target.now)?;
                    }
                    kg::insert_ingest_log(
                        tx,
                        &ua_store::kg::KgIngestLogRow {
                            id: ulid::Ulid::generate().to_string(),
                            org_id: org_id_w.clone(),
                            source_kind: target.source_kind,
                            source_id: target.source_id,
                            owner_scope: target.owner_scope,
                            content_hash: target.content_hash,
                            extractor: extractor_name_w.clone(),
                            extractor_version: extractor_version_w.clone(),
                            episode_id: episode_id_w.clone(),
                            status: "active".to_string(),
                            entities_count: i64::try_from(entities_extracted).unwrap_or(i64::MAX),
                            facts_count: i64::try_from(facts_written + facts_duplicate).unwrap_or(i64::MAX),
                            sources_closed: 0,
                            forced: target.forced,
                            truncated_json: truncation_json,
                            asserted_by: principal.as_str().to_string(),
                            asserted_by_kind: writer_kind.as_str().to_string(),
                            created_at: target.now,
                            superseded_at: None,
                        },
                    )?;
                }

                Ok((
                    entities_created,
                    all_proposed_merges,
                    facts_written,
                    facts_active,
                    facts_proposed,
                    facts_duplicate,
                ))
            })
            .await?;

    Ok(ModelExtractRunOutcome {
        episode_id: episode.id,
        extractor: extractor_name,
        extractor_version,
        effective_accept_threshold: effective_threshold,
        dry_run: false,
        entities_extracted,
        entities_created,
        proposed_merges,
        facts_written,
        facts_active,
        facts_proposed,
        facts_duplicate,
        dropped,
        truncation,
    })
}

// ---------------------------------------------------------------------------
// MCP tool schemas & handlers
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReviewQueueArgs {
    /// Include proposed entity and literal facts (default `true`).
    pub include_facts: Option<bool>,
    /// Include proposed `same_as` entity merge candidates (default `true`).
    pub include_merges: Option<bool>,
    /// Include proposed `contradicts` edges (default `true`).
    pub include_contradictions: Option<bool>,
    /// Maximum items per section, 1-200 (default 50).
    pub limit: Option<usize>,
}

async fn handle_review_queue(ctx: ToolCtx, a: ReviewQueueArgs) -> UaResult<Value> {
    let org_id = ctx.caller.org_id.clone();
    let scope = caller_scope(&ctx);
    ctx.hub
        .db()
        .read_async(move |conn| {
            let queue = review_queue::read_review_queue(
                conn,
                ReviewQueueRequest {
                    org_id,
                    include_facts: a.include_facts.unwrap_or(true),
                    include_merges: a.include_merges.unwrap_or(true),
                    include_contradictions: a.include_contradictions.unwrap_or(true),
                    scope,
                    limit: a.limit,
                },
            )?;
            Ok(json!(queue))
        })
        .await
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModelExtractArgs {
    /// Visible `episode` node id in the caller's organization that backs extracted facts.
    pub episode_id: String,
    /// Optional title of the source content (fenced as untrusted data).
    pub title: Option<String>,
    /// Untrusted source text to extract entities and facts from.
    pub content: String,
    /// Entity visibility (`org` or `private`). Cannot widen beyond the episode's visibility.
    pub visibility: Option<String>,
    /// Validate and report extraction output without writing entities or facts (default `false`).
    /// Still invokes the configured outbound model endpoint and therefore consumes the
    /// organization's in-process `kg.extract.max_episodes_per_hour` quota (which resets on hub restart).
    #[serde(default)]
    pub dry_run: bool,
}

async fn handle_model_extract(ctx: ToolCtx, a: ModelExtractArgs) -> UaResult<Value> {
    let extractor = OpenAiCompatExtractor::from_config(ctx.hub.cfg())?;
    let outcome = run_model_extraction(
        &ctx,
        &extractor,
        a.episode_id,
        a.title,
        a.content,
        a.visibility,
        a.dry_run,
        BTreeMap::new(),
    )
    .await?;
    Ok(json!(outcome))
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "kg_review_queue",
            "Read the caller's visibility-filtered knowledge-graph review queue: proposed facts, proposed `same_as` entity merges (resolution tier 3/4), and proposed `contradicts` edges. Enforces endpoint and source-episode visibility in SQL before LIMIT. Returns {proposed_facts, proposed_merges, proposed_contradictions}.",
            handle_review_queue,
        )
        .family(FAMILY)
        .read_only(),
    );
    // Deliberately omitted from `OPERATOR_ALLOWED_TOOLS` in `profiles.json`:
    // Operator is a fleet-ops profile that asserts verified facts via
    // `kg_fact_assert` and reviews proposals via `kg_review_queue`/`kg_fact_review`,
    // rather than invoking outbound LLM extraction on untrusted text.
    r.add(
        tool(
            "kg_model_extract",
            "Run the optional ontology-constrained model extractor on untrusted source text for a visible episode. Requires BOTH hub [kg.extract] configured and organization `kg_model_extraction = true`, verifies `(visibility, title, content)` against the episode's recorded `content_hash`, requires every extracted fact's `span.quote` to appear verbatim in the episode text, validates output against published classes and predicates, runs resolution tiers 1-3 (emitting proposed `same_as` edges in the review band), and writes proposed facts unless a predicate opts into `auto_accept` and meets the effective accept threshold. Charges the per-organization in-process hourly `max_episodes_per_hour` limiter on every call including `dry_run = true` (resets on hub restart).",
            handle_model_extract,
        )
        .family(FAMILY),
    );
}
