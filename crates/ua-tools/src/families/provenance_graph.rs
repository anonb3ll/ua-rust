//! Derived provenance graph (`GET /api/platform/provenance-graph`, `#3257` S2).
//!
//! Pure, read-only graph projection over [`crate::families::evidence::build_report`]
//! (schema version `"1.0"`). Zero new tables, zero writes, zero raw SQL in
//! `ua-tools`: every node and edge is derived on read from the caller's
//! organization's evidence report and `ua-store` approval lookup.
//!
//! - `canonical_hash` is the SHA-256 of the canonical compact sorted-key JSON of
//!   `{ "edges": ..., "nodes": ... }` (structural graph content only).
//! - `scope_hash` is the SHA-256 of the canonical compact sorted-key JSON of
//!   `scope` (query-identifying only, omitting `org`, matching Python hub parity).
//! - Reserved kinds `model` and `release` are declared in [`NODE_KINDS`] and
//!   never fabricated.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rusqlite::Connection;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use ua_core::{Caller, UaError, UaResult};
use ua_store::approvals::{HumanResolverClass, approved_task_ids_for_resolver, classify_human_resolver};

use crate::Hub;
use crate::families::events::EventReader;
use crate::families::evidence::{ReportArgs, ReportRequest, build_report_with_task_ids};
use crate::families::observability::{normalize_since, normalize_until};

/// Provenance graph payload schema version (matches Python hub `1.0`).
pub const GRAPH_SCHEMA_VERSION: &str = "1.0";

/// Default record limit for `task_scope` and `by_human` queries.
pub const DEFAULT_LIMIT: i64 = 50;

/// Maximum record limit for `task_scope` and `by_human` queries.
pub const MAX_LIMIT: i64 = 500;

/// Hard ceiling on accepted approval rows scanned for `query=by_human`.
pub const HUMAN_QUERY_TASK_CAP: usize = 2000;

/// Hard ceiling on distinct task IDs accepted by `query=by_release`.
pub const RELEASE_MAX_TASK_IDS: usize = 100;

/// Default wall-clock deadline for one `GET /api/platform/provenance-graph` read.
pub const PROVENANCE_GRAPH_DEADLINE: Duration = Duration::from_secs(30);

/// Reason code returned when a provenance graph read is interrupted at its
/// wall-clock deadline (canonical definition in `ua_store::graph`).
pub use ua_store::graph::DEADLINE_REASON_CODE;

fn deadline_error() -> UaError {
    UaError::invalid_code(DEADLINE_REASON_CODE, "provenance graph query exceeded wall-clock deadline")
}

/// Run `f` under a SQLite `progress_handler` wired to `deadline`, always
/// clearing the handler on return, error, or panic so pooled read connections
/// never retain a stale hook.
fn run_with_read_deadline<T>(
    conn: &mut Connection,
    deadline: Instant,
    f: impl FnOnce(&Connection, &AtomicBool) -> UaResult<T>,
) -> UaResult<T> {
    if Instant::now() >= deadline {
        return Err(deadline_error());
    }
    let tripped = Arc::new(AtomicBool::new(false));
    let tripped_cb = Arc::clone(&tripped);
    conn.progress_handler(
        2_000,
        Some(move || {
            if Instant::now() >= deadline {
                tripped_cb.store(true, Ordering::Release);
                true
            } else {
                false
            }
        }),
    )?;
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(conn, &tripped)));
    let _ = conn.progress_handler(0, None::<fn() -> bool>);
    match res {
        Ok(Ok(out)) => Ok(out),
        Ok(Err(e)) => {
            if tripped.load(Ordering::Acquire) {
                Err(deadline_error())
            } else {
                Err(e)
            }
        }
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

/// Declared node kinds (`model` and `release` are reserved and never emitted).
pub const NODE_KINDS: [&str; 9] =
    ["human", "device", "agent", "model", "task", "action", "approval", "work_product", "release"];

const UNATTRIBUTED: &str = "unattributed";

/// Validated query parameters for `GET /api/platform/provenance-graph`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProvenanceQuery {
    TaskScope {
        task_id: Option<i64>,
        project_id: Option<i64>,
        since: Option<String>,
        until: Option<String>,
        agent: Option<String>,
        pr: Option<String>,
        limit: Option<i64>,
    },
    ByHuman {
        human: String,
        since: Option<String>,
        until: Option<String>,
        limit: Option<i64>,
    },
    ByRelease {
        task_ids: Vec<i64>,
    },
}

fn is_identity_str(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty() && !matches!(trimmed, UNATTRIBUTED | "conflict" | "unknown")
}

fn is_accepted_approval_status(status: Option<&str>) -> bool {
    matches!(status, Some("approved" | "consumed"))
}

struct GraphBuilder {
    nodes: BTreeMap<String, Value>,
    edges: BTreeMap<(String, String, String), Value>,
}

impl GraphBuilder {
    fn new() -> Self {
        Self { nodes: BTreeMap::new(), edges: BTreeMap::new() }
    }

    fn add_node(&mut self, kind: &str, label: &str, attrs: Map<String, Value>) -> Option<String> {
        if !is_identity_str(label) {
            return None;
        }
        let node_id = format!("{kind}:{label}");
        let entry = self.nodes.entry(node_id.clone()).or_insert_with(|| {
            json!({
                "id": node_id,
                "kind": kind,
                "label": label,
                "attrs": {},
            })
        });
        if let Some(target_attrs) = entry.get_mut("attrs").and_then(Value::as_object_mut) {
            for (k, v) in attrs {
                if !v.is_null() {
                    target_attrs.insert(k, v);
                }
            }
        }
        Some(node_id)
    }

    fn merge_event_hashes(&mut self, node_id: Option<&str>, event_hashes: &[Value]) {
        let Some(nid) = node_id else { return };
        if event_hashes.is_empty() {
            return;
        }
        let Some(node) = self.nodes.get_mut(nid) else { return };
        let Some(attrs) = node.get_mut("attrs").and_then(Value::as_object_mut) else { return };
        let mut merged: BTreeMap<String, Value> = BTreeMap::new();
        if let Some(existing) = attrs.get("event_hashes").and_then(Value::as_array) {
            for item in existing {
                let ulid = item.get("ulid").and_then(Value::as_str).unwrap_or_default().to_string();
                merged.insert(ulid, item.clone());
            }
        }
        for item in event_hashes {
            let ulid = item.get("ulid").and_then(Value::as_str).unwrap_or_default().to_string();
            merged.insert(ulid, item.clone());
        }
        attrs.insert("event_hashes".into(), Value::Array(merged.into_values().collect()));
    }

    fn add_edge(
        &mut self,
        source: Option<&str>,
        target: Option<&str>,
        relation: &str,
        attrs: Map<String, Value>,
    ) {
        let (Some(src), Some(dst)) = (source, target) else { return };
        let key = (src.to_string(), dst.to_string(), relation.to_string());
        let entry = self.edges.entry(key).or_insert_with(|| {
            json!({
                "source": src,
                "target": dst,
                "relation": relation,
                "attrs": {},
            })
        });
        if let Some(target_attrs) = entry.get_mut("attrs").and_then(Value::as_object_mut) {
            for (k, v) in attrs {
                if !v.is_null() {
                    target_attrs.insert(k, v);
                }
            }
        }
    }

    fn build(self) -> (Vec<Value>, Vec<Value>) {
        let mut nodes: Vec<Value> = self.nodes.into_values().collect();
        nodes.sort_by(|a, b| node_sort_key(a).cmp(&node_sort_key(b)));
        let mut edges: Vec<Value> = self.edges.into_values().collect();
        edges.sort_by(|a, b| edge_sort_key(a).cmp(&edge_sort_key(b)));
        (nodes, edges)
    }
}

fn node_sort_key(n: &Value) -> (&str, &str) {
    (
        n.get("kind").and_then(Value::as_str).unwrap_or_default(),
        n.get("id").and_then(Value::as_str).unwrap_or_default(),
    )
}

fn edge_sort_key(e: &Value) -> (&str, &str, &str) {
    (
        e.get("relation").and_then(Value::as_str).unwrap_or_default(),
        e.get("source").and_then(Value::as_str).unwrap_or_default(),
        e.get("target").and_then(Value::as_str).unwrap_or_default(),
    )
}

fn sha256_hex(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

/// Canonical compact sorted-key serialization of `(nodes, edges)` hashed by
/// [`canonical_hash`]. Sorts copies defensively so caller iteration order never
/// affects the output.
pub fn canonical_serialization(nodes: &[Value], edges: &[Value]) -> String {
    let mut sorted_nodes = nodes.to_vec();
    sorted_nodes.sort_by(|a, b| node_sort_key(a).cmp(&node_sort_key(b)));
    let mut sorted_edges = edges.to_vec();
    sorted_edges.sort_by(|a, b| edge_sort_key(a).cmp(&edge_sort_key(b)));
    let payload = json!({
        "nodes": sorted_nodes,
        "edges": sorted_edges,
    });
    ua_core::canonical::to_string(&payload)
}

/// SHA-256 of the structural graph content (`nodes` and `edges` only).
pub fn canonical_hash(nodes: &[Value], edges: &[Value]) -> String {
    sha256_hex(&canonical_serialization(nodes, edges))
}

/// SHA-256 of the query `scope` object (query-identifying only, no org).
pub fn scope_hash(scope: &Value) -> String {
    sha256_hex(&ua_core::canonical::to_string(scope))
}

fn insert_opt(map: &mut Map<String, Value>, key: &str, value: Option<&Value>) {
    if let Some(v) = value
        && !v.is_null()
    {
        map.insert(key.into(), v.clone());
    }
}

/// Pure derivation from `evidence_report` records to a sorted `(nodes, edges)`
/// pair. `classify_human` decides whether an identity string may become a
/// `human` node and whether `verified` is `true` or `false`; any lookup error
/// fails closed and aborts the derivation.
pub fn nodes_and_edges_from_records<F>(
    records: &[Value],
    human_scope: Option<&str>,
    mut classify_human: F,
) -> UaResult<(Vec<Value>, Vec<Value>)>
where
    F: FnMut(&str) -> UaResult<HumanResolverClass>,
{
    let mut builder = GraphBuilder::new();

    for record in records {
        let Some(task_id) = record.get("task_id").and_then(Value::as_i64) else { continue };
        let task_id_str = task_id.to_string();
        let action = record.get("action").and_then(Value::as_object);
        let proof = record.get("proof").and_then(Value::as_object);
        let human_prov = record.get("human_provenance").and_then(Value::as_object);
        let primary_human = record.get("human").and_then(Value::as_str);

        let mut event_hashes: Vec<Value> = proof
            .and_then(|p| p.get("event_hashes"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .map(|e| {
                        json!({
                            "ulid": e.get("ulid").cloned().unwrap_or(Value::Null),
                            "channel": e.get("channel").cloned().unwrap_or(Value::Null),
                            "entry_hash": e.get("entry_hash").cloned().unwrap_or(Value::Null),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        event_hashes.sort_by(|a, b| {
            a.get("ulid")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .cmp(b.get("ulid").and_then(Value::as_str).unwrap_or_default())
        });

        let mut task_attrs = Map::new();
        insert_opt(&mut task_attrs, "title", action.and_then(|a| a.get("title")));
        insert_opt(&mut task_attrs, "status", action.and_then(|a| a.get("status")));
        insert_opt(&mut task_attrs, "priority", action.and_then(|a| a.get("priority")));
        insert_opt(&mut task_attrs, "project", record.get("project"));
        let task_nid = builder.add_node("task", &task_id_str, task_attrs);

        let action_label = format!("task:{task_id}");
        let mut action_attrs = Map::new();
        action_attrs.insert("task_id".into(), json!(task_id));
        insert_opt(&mut action_attrs, "type", action.and_then(|a| a.get("type")));
        insert_opt(&mut action_attrs, "title", action.and_then(|a| a.get("title")));
        insert_opt(&mut action_attrs, "status", action.and_then(|a| a.get("status")));
        insert_opt(&mut action_attrs, "lane", action.and_then(|a| a.get("lane")));
        let action_nid = builder.add_node("action", &action_label, action_attrs);
        builder.merge_event_hashes(action_nid.as_deref(), &event_hashes);
        builder.add_edge(task_nid.as_deref(), action_nid.as_deref(), "has_action", Map::new());

        let record_in_scope = human_scope.is_none_or(|hs| primary_human == Some(hs));

        let mut human_nid = None;
        if record_in_scope
            && let Some(h) = primary_human
            && is_identity_str(h)
        {
            match classify_human(h)? {
                HumanResolverClass::AgentOrNode => {}
                class => {
                    let verified = class == HumanResolverClass::VerifiedHuman;
                    let mut attrs = Map::new();
                    insert_opt(&mut attrs, "source", human_prov.and_then(|p| p.get("source")));
                    attrs.insert("verified".into(), json!(verified));
                    attrs.insert("actor_kind".into(), json!("human"));
                    human_nid = builder.add_node("human", h, attrs);
                }
            }
        }

        let mut device_nid = None;
        if record_in_scope
            && let Some(dev) = record.get("device").and_then(Value::as_str)
            && is_identity_str(dev)
        {
            let mut attrs = Map::new();
            attrs.insert("verified".into(), json!(false));
            device_nid = builder.add_node("device", dev, attrs);
        }

        let mut agent_nid = None;
        if record_in_scope
            && let Some(ag) = record.get("agent").and_then(Value::as_str)
            && is_identity_str(ag)
        {
            agent_nid = builder.add_node("agent", ag, Map::new());
        }

        if human_nid.is_some() && device_nid.is_some() {
            builder.add_edge(human_nid.as_deref(), device_nid.as_deref(), "used_device", Map::new());
        }
        if device_nid.is_some() && agent_nid.is_some() {
            builder.add_edge(device_nid.as_deref(), agent_nid.as_deref(), "ran_agent", Map::new());
        } else if human_nid.is_some() && agent_nid.is_some() && device_nid.is_none() {
            let mut attrs = Map::new();
            attrs.insert("device_verified".into(), json!(false));
            builder.add_edge(human_nid.as_deref(), agent_nid.as_deref(), "ran_agent", attrs);
        }
        if agent_nid.is_some() {
            builder.add_edge(agent_nid.as_deref(), action_nid.as_deref(), "performed", Map::new());
        }

        let work_product_value = proof.and_then(|p| {
            p.get("pr_url")
                .and_then(Value::as_str)
                .filter(|s| is_identity_str(s))
                .or_else(|| p.get("commit_sha").and_then(Value::as_str).filter(|s| is_identity_str(s)))
                .or_else(|| p.get("evidence_ref").and_then(Value::as_str).filter(|s| is_identity_str(s)))
        });
        if let Some(wp) = work_product_value {
            let mut wp_attrs = Map::new();
            for k in
                ["pr_url", "commit_sha", "evidence_ref", "merge_verified", "completed_at", "tamper_evident"]
            {
                insert_opt(&mut wp_attrs, k, proof.and_then(|p| p.get(k)));
            }
            let wp_nid = builder.add_node("work_product", wp, wp_attrs);
            builder.merge_event_hashes(wp_nid.as_deref(), &event_hashes);
            builder.add_edge(action_nid.as_deref(), wp_nid.as_deref(), "produced", Map::new());
        }

        if let Some(approvals) = action.and_then(|a| a.get("approvals")).and_then(Value::as_array) {
            for approval in approvals {
                let resolved_by = approval.get("resolved_by").and_then(Value::as_str);
                let status = approval.get("status").and_then(Value::as_str);
                if let Some(hs) = human_scope
                    && (resolved_by != Some(hs) || !is_accepted_approval_status(status))
                {
                    continue;
                }
                let approval_label = match approval.get("id") {
                    Some(Value::Number(n)) => n.to_string(),
                    Some(Value::String(s)) => s.clone(),
                    _ => continue,
                };
                let mut app_attrs = Map::new();
                insert_opt(&mut app_attrs, "tool", approval.get("tool"));
                insert_opt(&mut app_attrs, "status", approval.get("status"));
                insert_opt(&mut app_attrs, "reason", approval.get("reason"));
                let approval_nid = builder.add_node("approval", &approval_label, app_attrs);
                builder.add_edge(action_nid.as_deref(), approval_nid.as_deref(), "gated_by", Map::new());

                if let Some(who) = resolved_by
                    && is_identity_str(who)
                {
                    match classify_human(who)? {
                        HumanResolverClass::AgentOrNode => {}
                        class => {
                            let mut attrs = Map::new();
                            attrs
                                .insert("verified".into(), json!(class == HumanResolverClass::VerifiedHuman));
                            attrs.insert("actor_kind".into(), json!("human"));
                            let resolver_nid = builder.add_node("human", who, attrs);
                            builder.add_edge(
                                resolver_nid.as_deref(),
                                approval_nid.as_deref(),
                                "resolved",
                                Map::new(),
                            );
                        }
                    }
                }
            }
        }
    }

    Ok(builder.build())
}

/// Pure derivation: evidence records in, full provenance graph payload out.
pub fn build_graph_from_records<F>(
    records: &[Value],
    scope: Value,
    human_scope: Option<&str>,
    classify_human: F,
) -> UaResult<Value>
where
    F: FnMut(&str) -> UaResult<HumanResolverClass>,
{
    let (nodes, edges) = nodes_and_edges_from_records(records, human_scope, classify_human)?;
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for node in &nodes {
        if let Some(kind) = node.get("kind").and_then(Value::as_str) {
            *counts.entry(kind.to_string()).or_default() += 1;
        }
    }
    let s_hash = scope_hash(&scope);
    let c_hash = canonical_hash(&nodes, &edges);
    Ok(json!({
        "schema_version": GRAPH_SCHEMA_VERSION,
        "scope": scope,
        "scope_hash": s_hash,
        "node_count": nodes.len(),
        "edge_count": edges.len(),
        "node_counts_by_kind": counts,
        "nodes": nodes,
        "edges": edges,
        "canonical_hash": c_hash,
    }))
}

/// Execute a validated [`ProvenanceQuery`] over the caller's organization's
/// evidence report on one read-only SQLite connection under an explicit
/// wall-clock `timeout`, returning both the graph payload and the number of
/// ledger chain verifications performed (always 1).
#[doc(hidden)]
pub async fn query_provenance_graph_with_deadline(
    hub: &Hub,
    caller: &Caller,
    query: ProvenanceQuery,
    timeout: Duration,
) -> UaResult<(Value, usize)> {
    if timeout.is_zero() {
        return Err(deadline_error());
    }
    let deadline = Instant::now() + timeout;
    let org = caller.org_id.clone();
    let label = caller.label.clone();
    let verified_caller = ua_org::authz::agent(caller) || ua_org::authz::human(caller);
    let reader = EventReader::new(hub.cfg(), caller);
    let configured_humans: Vec<String> =
        ua_org::authz::person_labels(hub.cfg()).map(str::to_string).collect();

    hub.db()
        .read_mut_async(move |c| {
            run_with_read_deadline(c, deadline, |c, tripped| {
                let mut verify_count = 0usize;
                let mut class_cache: BTreeMap<String, HumanResolverClass> = BTreeMap::new();
                let classify = |who: &str| -> UaResult<HumanResolverClass> {
                    if Instant::now() >= deadline {
                        tripped.store(true, Ordering::Release);
                        return Err(deadline_error());
                    }
                    if let Some(&cached) = class_cache.get(who) {
                        return Ok(cached);
                    }
                    let class = classify_human_resolver(c, &org, who, &configured_humans)?;
                    class_cache.insert(who.to_string(), class);
                    Ok(class)
                };

                let graph = match query {
                    ProvenanceQuery::TaskScope { task_id, project_id, since, until, agent, pr, limit } => {
                        let applied_limit = limit
                            .unwrap_or(if project_id.is_some() { MAX_LIMIT } else { DEFAULT_LIMIT })
                            .clamp(1, MAX_LIMIT);
                        let args = ReportArgs {
                            task_id,
                            project_id,
                            since: since.clone(),
                            until: until.clone(),
                            agent: agent.clone(),
                            project: None,
                            pr: pr.clone(),
                            limit: Some(applied_limit),
                            item: None,
                        };
                        let report = build_report_with_task_ids(
                            c,
                            &ReportRequest {
                                args: &args,
                                task_ids: None,
                                org: &org,
                                caller_label: &label,
                                verified_caller,
                                reader: &reader,
                            },
                            Some(&mut verify_count),
                        )?;
                        let records =
                            report.get("records").and_then(Value::as_array).cloned().unwrap_or_default();
                        let truncated = report.get("truncated").and_then(Value::as_bool).unwrap_or(false);
                        let scope = json!({
                            "kind": "task_scope",
                            "task_id": task_id,
                            "project_id": project_id,
                            "since": since,
                            "until": until,
                            "agent": agent,
                            "pr": pr,
                            "limit": applied_limit,
                            "truncated": truncated,
                        });
                        build_graph_from_records(&records, scope, None, classify)?
                    }
                    ProvenanceQuery::ByHuman { human, since, until, limit } => {
                        let requested_limit = limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
                        let norm_since = since.as_deref().map(|s| normalize_since("since", s)).transpose()?;
                        let norm_until = until.as_deref().map(|u| normalize_until("until", u)).transpose()?;
                        let from_approvals = approved_task_ids_for_resolver(
                            c,
                            &org,
                            &human,
                            norm_since.as_deref(),
                            norm_until.as_deref(),
                            HUMAN_QUERY_TASK_CAP,
                        )?;
                        let args = ReportArgs { limit: Some(requested_limit), ..ReportArgs::default() };
                        let report = build_report_with_task_ids(
                            c,
                            &ReportRequest {
                                args: &args,
                                task_ids: Some(&from_approvals.task_ids),
                                org: &org,
                                caller_label: &label,
                                verified_caller,
                                reader: &reader,
                            },
                            Some(&mut verify_count),
                        )?;
                        let records =
                            report.get("records").and_then(Value::as_array).cloned().unwrap_or_default();
                        let report_truncated =
                            report.get("truncated").and_then(Value::as_bool).unwrap_or(false);
                        let truncated = from_approvals.truncated || report_truncated;
                        let scope = json!({
                            "kind": "by_human",
                            "human": human,
                            "since": since,
                            "until": until,
                            "limit": requested_limit,
                            "truncated": truncated,
                        });
                        build_graph_from_records(&records, scope, Some(&human), classify)?
                    }
                    ProvenanceQuery::ByRelease { task_ids } => {
                        let unique: Vec<i64> =
                            task_ids.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
                        let args =
                            ReportArgs { limit: Some(RELEASE_MAX_TASK_IDS as i64), ..ReportArgs::default() };
                        let report = build_report_with_task_ids(
                            c,
                            &ReportRequest {
                                args: &args,
                                task_ids: Some(&unique),
                                org: &org,
                                caller_label: &label,
                                verified_caller,
                                reader: &reader,
                            },
                            Some(&mut verify_count),
                        )?;
                        let records =
                            report.get("records").and_then(Value::as_array).cloned().unwrap_or_default();
                        let omitted_task_count = unique.len().saturating_sub(records.len());
                        let scope = json!({
                            "kind": "by_release",
                            "task_ids": unique,
                            "omitted_task_count": omitted_task_count,
                            "gap": "no release record in ledger",
                        });
                        build_graph_from_records(&records, scope, None, classify)?
                    }
                };
                Ok((graph, verify_count))
            })
        })
        .await
}

/// Execute a validated [`ProvenanceQuery`] over the caller's organization's
/// evidence report on one read-only SQLite connection under
/// [`PROVENANCE_GRAPH_DEADLINE`], returning both the graph payload and the
/// number of ledger chain verifications performed (always 1).
#[doc(hidden)]
pub async fn query_provenance_graph_with_verify_count(
    hub: &Hub,
    caller: &Caller,
    query: ProvenanceQuery,
) -> UaResult<(Value, usize)> {
    query_provenance_graph_with_deadline(hub, caller, query, PROVENANCE_GRAPH_DEADLINE).await
}

/// Execute a validated [`ProvenanceQuery`] over the caller's organization's
/// evidence report on one read-only SQLite connection under
/// [`PROVENANCE_GRAPH_DEADLINE`].
pub async fn query_provenance_graph(hub: &Hub, caller: &Caller, query: ProvenanceQuery) -> UaResult<Value> {
    Ok(query_provenance_graph_with_verify_count(hub, caller, query).await?.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record() -> Value {
        json!({
            "task_id": 42,
            "project": "ua-rust",
            "human": "operator",
            "human_provenance": {
                "value": "operator",
                "source": "approvals.resolved_by",
                "verified": true
            },
            "device": "workstation-1",
            "agent": "builder-1",
            "action": {
                "type": "task",
                "title": "Ship graph",
                "status": "done",
                "priority": "high",
                "lane": "default",
                "approvals": [
                    {
                        "id": 7,
                        "tool": "task_update",
                        "status": "approved",
                        "resolved_by": "operator",
                        "reason": "ok"
                    }
                ]
            },
            "proof": {
                "pr_url": "https://github.com/example/repo/pull/10",
                "commit_sha": "abcdef1",
                "evidence_ref": "https://github.com/example/repo/pull/10",
                "merge_verified": false,
                "completed_at": "2026-12-24T12:00:00+00:00",
                "tamper_evident": true,
                "event_hashes": [
                    {
                        "ulid": "01EV0001",
                        "channel": "agent.task.created",
                        "entry_hash": "hash-1"
                    }
                ]
            }
        })
    }

    #[test]
    fn pinned_canonical_and_scope_hash_vectors_stay_stable() {
        let scope = json!({
            "kind": "task_scope",
            "task_id": 42,
            "project_id": null,
            "since": null,
            "until": null,
            "agent": null,
            "pr": null,
            "truncated": false
        });
        let graph = build_graph_from_records(&[sample_record()], scope, None, |_| {
            Ok(HumanResolverClass::VerifiedHuman)
        })
        .unwrap();
        assert_eq!(graph["schema_version"], "1.0");
        assert_eq!(
            graph["canonical_hash"],
            "9820601a6c9411e03839f48979b45be3d8e1f925c399406e86aaadba6605b08c"
        );
        assert_eq!(graph["scope_hash"], "93ad51bf8ffc43a810b4d8f03968b20a9be96026c64c7b683a7539d93f27c9ca");
        assert_eq!(graph["node_count"], 7);
        assert_eq!(graph["edge_count"], 7);

        // Reordering nodes/edges yields the exact same canonical_hash.
        let mut nodes = graph["nodes"].as_array().unwrap().clone();
        let mut edges = graph["edges"].as_array().unwrap().clone();
        nodes.reverse();
        edges.reverse();
        assert_eq!(
            canonical_hash(&nodes, &edges),
            "9820601a6c9411e03839f48979b45be3d8e1f925c399406e86aaadba6605b08c"
        );

        // Different scope over the same graph keeps canonical_hash and changes scope_hash.
        let other = build_graph_from_records(
            &[sample_record()],
            json!({ "kind": "by_release", "task_ids": [42], "gap": "no release record in ledger" }),
            None,
            |_| Ok(HumanResolverClass::VerifiedHuman),
        )
        .unwrap();
        assert_eq!(other["canonical_hash"], graph["canonical_hash"]);
        assert_ne!(other["scope_hash"], graph["scope_hash"]);
    }

    #[test]
    fn reserved_kinds_and_non_identity_values_are_never_emitted() {
        let rec = json!({
            "task_id": 9,
            "project": "default",
            "human": "unattributed",
            "device": "unknown",
            "agent": "conflict",
            "action": {
                "type": "task",
                "title": "Artifactless",
                "status": "open",
                "approvals": []
            },
            "proof": {
                "event_hashes": [
                    { "ulid": "01EV0009", "channel": "agent.task.created", "entry_hash": "h9" }
                ]
            }
        });
        let g1 = build_graph_from_records(std::slice::from_ref(&rec), json!({}), None, |_| {
            Ok(HumanResolverClass::UnverifiedLabel)
        })
        .unwrap();
        let kinds: Vec<&str> =
            g1["nodes"].as_array().unwrap().iter().map(|n| n["kind"].as_str().unwrap()).collect();
        assert_eq!(kinds, vec!["action", "task"]);
        assert!(!kinds.contains(&"model"));
        assert!(!kinds.contains(&"release"));

        // Tampering with an event hash on an artifactless task still moves canonical_hash.
        let mut tampered = rec;
        tampered["proof"]["event_hashes"][0]["entry_hash"] = json!("h9-tampered");
        let g2 = build_graph_from_records(&[tampered], json!({}), None, |_| {
            Ok(HumanResolverClass::UnverifiedLabel)
        })
        .unwrap();
        assert_ne!(g1["canonical_hash"], g2["canonical_hash"]);
    }

    #[test]
    fn shared_work_product_unions_event_hashes_and_never_promotes_agents_to_human() {
        let r1 = json!({
            "task_id": 1,
            "human": "bot-resolver",
            "agent": "builder-1",
            "action": {
                "type": "task",
                "title": "First",
                "status": "done",
                "approvals": [
                    { "id": 10, "tool": "task_update", "status": "approved", "resolved_by": "bot-resolver" }
                ]
            },
            "proof": {
                "pr_url": "https://github.com/example/repo/pull/99",
                "event_hashes": [
                    { "ulid": "01A", "channel": "agent.task.created", "entry_hash": "ha" }
                ]
            }
        });
        let r2 = json!({
            "task_id": 2,
            "human": "legacy-reviewer",
            "agent": "builder-2",
            "action": { "type": "task", "title": "Second", "status": "done", "approvals": [] },
            "proof": {
                "pr_url": "https://github.com/example/repo/pull/99",
                "event_hashes": [
                    { "ulid": "01B", "channel": "agent.task.completed", "entry_hash": "hb" }
                ]
            }
        });
        let g = build_graph_from_records(&[r1, r2], json!({}), None, |who| {
            Ok(match who {
                "bot-resolver" => HumanResolverClass::AgentOrNode,
                _ => HumanResolverClass::UnverifiedLabel,
            })
        })
        .unwrap();
        let nodes = g["nodes"].as_array().unwrap();
        assert!(!nodes.iter().any(|n| n["id"] == "human:bot-resolver"), "{nodes:?}");
        let legacy = nodes.iter().find(|n| n["id"] == "human:legacy-reviewer").unwrap();
        assert_eq!(legacy["attrs"]["verified"], false);
        let wp =
            nodes.iter().find(|n| n["id"] == "work_product:https://github.com/example/repo/pull/99").unwrap();
        let ulids: Vec<&str> = wp["attrs"]["event_hashes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["ulid"].as_str().unwrap())
            .collect();
        assert_eq!(ulids, vec!["01A", "01B"]);
    }

    #[test]
    fn classify_human_errors_fail_closed_instead_of_emitting_unverified_human() {
        let err = build_graph_from_records(&[sample_record()], json!({}), None, |_| {
            Err(ua_core::UaError::internal("simulated db failure"))
        })
        .unwrap_err();
        assert!(err.to_string().contains("simulated db failure"), "{err}");
    }

    #[test]
    fn read_deadline_interrupts_long_sqlite_query_and_clears_progress_handler() {
        let mut conn = Connection::open_in_memory().unwrap();
        let soon = Instant::now() + Duration::from_millis(5);
        let err = run_with_read_deadline(&mut conn, soon, |c, _| {
            let n: i64 = c.query_row(
                "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 50000000) \
                 SELECT COUNT(*) FROM cnt",
                [],
                |r| r.get(0),
            )?;
            Ok(n)
        })
        .unwrap_err();
        assert_eq!(err.reason_code(), Some(DEADLINE_REASON_CODE), "{err:?}");

        // The progress_handler must be cleared so subsequent reads on the same
        // connection succeed even after the earlier deadline passed.
        let one: i64 = conn.query_row("SELECT 1", [], |r| r.get(0)).unwrap();
        assert_eq!(one, 1);
    }

    #[tokio::test]
    async fn query_provenance_graph_enforces_deadline_and_keeps_hub_healthy() {
        let dir = tempfile::tempdir().unwrap();
        let hub = Hub::open(ua_core::Config::for_home(dir.path())).unwrap();
        let caller = Caller {
            label: "builder-1".into(),
            kind: ua_core::ActorKind::Agent,
            profile: ua_core::Profile::Developer,
            enforce_profile: true,
            session_key: None,
            transport: ua_core::identity::Transport::Http,
            org_id: ua_core::DEFAULT_ORG.into(),
            principal_kind: None,
            principal_id: None,
            oauth: None,
        };
        let q = ProvenanceQuery::TaskScope {
            task_id: None,
            project_id: None,
            since: None,
            until: None,
            agent: None,
            pr: None,
            limit: None,
        };
        let err =
            query_provenance_graph_with_deadline(&hub, &caller, q.clone(), Duration::ZERO).await.unwrap_err();
        assert_eq!(err.reason_code(), Some(DEADLINE_REASON_CODE), "{err:?}");

        // Pooled reader stays clean and serves the next normal query.
        let (ok, verify_count) = query_provenance_graph_with_verify_count(&hub, &caller, q).await.unwrap();
        assert_eq!(ok["schema_version"], GRAPH_SCHEMA_VERSION);
        assert_eq!(verify_count, 1);
    }

    #[tokio::test]
    async fn by_human_window_cap_counts_only_in_window_approvals() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = ua_core::Config::for_home(dir.path());
        cfg.human_identities = vec!["operator".into()];
        let hub = Hub::open(cfg).unwrap();
        let caller = Caller {
            label: "builder-1".into(),
            kind: ua_core::ActorKind::Agent,
            profile: ua_core::Profile::Developer,
            enforce_profile: true,
            session_key: None,
            transport: ua_core::identity::Transport::Http,
            org_id: ua_core::DEFAULT_ORG.into(),
            principal_kind: None,
            principal_id: None,
            oauth: None,
        };

        let (tid_sep, tid_nov_resolved, tid_nov_fallback, tid_jan) = hub
            .db()
            .write(move |tx| {
                let insert_task = |title: &str| -> ua_core::UaResult<i64> {
                    tx.execute(
                        "INSERT INTO tasks (org_id, title, status, priority, lane, created_at, updated_at) \
                         VALUES ('default', ?1, 'done', 'med', 'default', \
                                 '2026-09-01T00:00:00+00:00', '2026-09-01T00:00:00+00:00')",
                        rusqlite::params![title],
                    )?;
                    Ok(tx.last_insert_rowid())
                };
                let tid_sep = insert_task("September task")?;
                let tid_a = insert_task("November resolved task")?;
                let tid_b = insert_task("November fallback task")?;
                let tid_jan = insert_task("January task")?;

                let mut ins = tx.prepare(
                    "INSERT INTO approvals (org_id, tool, payload, status, requested_by, resolved_by, \
                     created_at, updated_at, resolved_at) \
                     VALUES ('default', 'task_update', ?1, ?2, 'builder-1', 'operator', ?3, ?4, ?5)",
                )?;

                // 1 September approval (for `until`-only untruncated test).
                ins.execute(rusqlite::params![
                    format!(r#"{{"task_id":{tid_sep}}}"#),
                    "approved",
                    "2026-09-15T12:00:00+00:00",
                    "2026-09-15T12:00:00+00:00",
                    Some("2026-09-15T12:00:00+00:00"),
                ])?;

                // Seed > HUMAN_QUERY_TASK_CAP older October approvals (before `since`).
                for i in 0..(HUMAN_QUERY_TASK_CAP + 25) {
                    let pl = format!(r#"{{"task_id":{}}}"#, 100_000 + i);
                    ins.execute(rusqlite::params![
                        pl,
                        "approved",
                        "2026-10-10T00:00:00+00:00",
                        "2026-10-10T00:00:00+00:00",
                        Some("2026-10-10T00:00:00+00:00"),
                    ])?;
                }

                // Seed 2 in-window November approvals (one via `resolved_at`,
                // one via `updated_at` fallback when `resolved_at` is NULL).
                ins.execute(rusqlite::params![
                    format!(r#"{{"task_id":{tid_a}}}"#),
                    "approved",
                    "2026-10-01T00:00:00+00:00",
                    "2026-11-12T12:00:00+00:00",
                    Some("2026-11-12T12:00:00+00:00"),
                ])?;
                ins.execute(rusqlite::params![
                    format!(r#"{{"task_id":{tid_b}}}"#),
                    "consumed",
                    "2026-10-01T00:00:00+00:00",
                    "2026-11-18T12:00:00+00:00",
                    Option::<&str>::None,
                ])?;

                // Seed > HUMAN_QUERY_TASK_CAP newer December approvals (after `until`).
                for i in 0..(HUMAN_QUERY_TASK_CAP + 25) {
                    let pl = format!(r#"{{"task_id":{}}}"#, 200_000 + i);
                    ins.execute(rusqlite::params![
                        pl,
                        "approved",
                        "2026-12-10T00:00:00+00:00",
                        "2026-12-10T00:00:00+00:00",
                        Some("2026-12-10T00:00:00+00:00"),
                    ])?;
                }

                // 1 January 2027 approval (for `since`-only untruncated test).
                ins.execute(rusqlite::params![
                    format!(r#"{{"task_id":{tid_jan}}}"#),
                    "approved",
                    "2027-01-05T12:00:00+00:00",
                    "2027-01-05T12:00:00+00:00",
                    Some("2027-01-05T12:00:00+00:00"),
                ])?;
                drop(ins);
                Ok((tid_sep, tid_a, tid_b, tid_jan))
            })
            .unwrap();

        // Confirm `Hub::open` installed `idx_approvals_org_resolver_window`.
        let has_window_idx: bool = hub
            .db()
            .read(|c| {
                let n: i64 = c.query_row(
                    "SELECT COUNT(*) FROM sqlite_master \
                     WHERE type = 'index' AND tbl_name = 'approvals' \
                       AND name = 'idx_approvals_org_resolver_window'",
                    [],
                    |r| r.get(0),
                )?;
                Ok(n == 1)
            })
            .unwrap();
        assert!(has_window_idx, "Hub::open must register approvals.v9.resolver_window_index");

        // Bounded [since, until] window must find both November tasks untruncated
        // despite > HUMAN_QUERY_TASK_CAP approvals both before and after the window.
        let nov = query_provenance_graph(
            &hub,
            &caller,
            ProvenanceQuery::ByHuman {
                human: "operator".into(),
                since: Some("2026-11-01".into()),
                until: Some("2026-11-30".into()),
                limit: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(nov["scope"]["truncated"], false, "{nov}");
        let node_ids: Vec<&str> =
            nov["nodes"].as_array().unwrap().iter().filter_map(|n| n["id"].as_str()).collect();
        assert!(node_ids.contains(&format!("task:{tid_nov_resolved}").as_str()), "{node_ids:?}");
        assert!(node_ids.contains(&format!("task:{tid_nov_fallback}").as_str()), "{node_ids:?}");
        assert!(node_ids.contains(&"human:operator"), "{node_ids:?}");

        // Half-open `since`-only window ignores > 2*HUMAN_QUERY_TASK_CAP older rows
        // and returns the January task untruncated.
        let since_jan = query_provenance_graph(
            &hub,
            &caller,
            ProvenanceQuery::ByHuman {
                human: "operator".into(),
                since: Some("2027-01-01".into()),
                until: None,
                limit: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(since_jan["scope"]["truncated"], false, "{since_jan}");
        let jan_ids: Vec<&str> =
            since_jan["nodes"].as_array().unwrap().iter().filter_map(|n| n["id"].as_str()).collect();
        assert!(jan_ids.contains(&format!("task:{tid_jan}").as_str()), "{jan_ids:?}");

        // Half-open `until`-only window ignores > 2*HUMAN_QUERY_TASK_CAP newer rows
        // and returns the September task untruncated.
        let until_sep = query_provenance_graph(
            &hub,
            &caller,
            ProvenanceQuery::ByHuman {
                human: "operator".into(),
                since: None,
                until: Some("2026-09-30".into()),
                limit: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(until_sep["scope"]["truncated"], false, "{until_sep}");
        let sep_ids: Vec<&str> =
            until_sep["nodes"].as_array().unwrap().iter().filter_map(|n| n["id"].as_str()).collect();
        assert!(sep_ids.contains(&format!("task:{tid_sep}").as_str()), "{sep_ids:?}");
    }
}
