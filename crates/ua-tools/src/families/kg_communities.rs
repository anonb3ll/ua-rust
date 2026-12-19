//! Scheduled knowledge-graph community rebuilds (`docs/knowledge-graph.md`,
//! "Communities", slice K8, task #3150).
//!
//! One pass rebuilds communities for every active organization using the
//! deterministic seeded Leiden implementation in [`ua_graph::communities`].
//! A pass is a no-op for an organization whose org-visible fact graph has not
//! changed since the current live run (same fingerprint).

use ua_core::UaResult;
use ua_graph::communities::RebuildCommunitiesRequest;

use crate::Hub;

/// Summary returned by one pass of the scheduled community rebuild job.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct ScheduledCommunitiesSummary {
    pub orgs_scanned: usize,
    pub orgs_rebuilt: usize,
    pub communities: usize,
    pub members: usize,
    pub facts_considered: usize,
    pub edges_closed: usize,
    pub truncated_orgs: usize,
}

/// Run one bounded community rebuild pass across every active organization.
pub async fn communities_scheduled_pass(hub: &Hub) -> UaResult<ScheduledCommunitiesSummary> {
    let org_ids = hub.db().read_async(ua_store::kg_communities::list_active_org_ids).await?;
    let cfg = hub.cfg().clone();
    let now = cfg.clock.now();
    let mut summary = ScheduledCommunitiesSummary::default();

    for org_id in org_ids {
        summary.orgs_scanned += 1;
        let org = org_id.clone();
        let now_org = now.clone();
        let req = RebuildCommunitiesRequest {
            org_id: org,
            now: now_org,
            resolution: ua_graph::communities::DEFAULT_RESOLUTION,
            seed: ua_graph::communities::DEFAULT_SEED,
            max_facts: ua_graph::communities::MAX_COMMUNITY_FACTS,
            max_entities: ua_graph::communities::MAX_COMMUNITY_ENTITIES,
            max_nodes_per_org: cfg.graph_max_nodes_per_org,
            max_edges_per_org: cfg.graph_max_edges_per_org,
            max_live_edges_per_node: cfg.graph_max_live_edges_per_node,
        };
        match hub.db().write_async(move |tx| ua_graph::communities::rebuild_communities(tx, &req)).await {
            Ok(rep) => {
                if rep.rebuilt {
                    summary.orgs_rebuilt += 1;
                }
                summary.communities += rep.communities;
                summary.members += rep.members;
                summary.facts_considered += rep.facts_considered;
                summary.edges_closed += rep.edges_closed;
                if rep.facts_truncated || rep.entities_truncated {
                    summary.truncated_orgs += 1;
                }
            }
            Err(err) => {
                tracing::debug!(org = %org_id, error = %err, "scheduled kg communities rebuild skipped organization");
            }
        }
    }
    Ok(summary)
}

/// Spawn the scheduled background community rebuild loop when
/// `cfg.kg_communities_interval_s > 0`. Stops promptly when `ct` is cancelled.
pub fn spawn_communities(
    hub: &Hub,
    ct: tokio_util::sync::CancellationToken,
) -> Option<tokio::task::JoinHandle<()>> {
    let every = hub.cfg().kg_communities_interval_s;
    if every == 0 {
        return None;
    }
    let hub = hub.clone();
    Some(tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(every.max(10)));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = ct.cancelled() => return,
                _ = tick.tick() => {}
            }
            if ct.is_cancelled() {
                return;
            }
            match communities_scheduled_pass(&hub).await {
                Ok(s) if s.orgs_rebuilt > 0 => {
                    tracing::info!(
                        orgs = s.orgs_scanned,
                        rebuilt = s.orgs_rebuilt,
                        communities = s.communities,
                        members = s.members,
                        "scheduled kg communities pass completed"
                    );
                }
                Ok(_) => {}
                Err(err) => tracing::warn!(error = %err, "scheduled kg communities pass failed"),
            }
        }
    }))
}
