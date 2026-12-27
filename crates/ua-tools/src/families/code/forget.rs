//! `coordination_manage(action="code_index_forget")`: drop the index of a
//! workspace the hub is no longer configured to read.
//!
//! No read answers from such a workspace, and no background pass removes it: a
//! root missing from the configuration may be a mistake, or a disk that is not
//! mounted. So an operator names the workspace, and nothing is dropped while a
//! configured root cannot be resolved, since it may be the one named.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::{UaError, UaResult};
use ua_store::code_views::{drop_view, view_roots, views};
use ua_store::{EventInput, ledger};

use crate::families::workspace::{default_org_roots, workspace_org_unsupported};
use crate::registry::ToolCtx;

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ForgetArgs {
    /// The workspace to drop, exactly as a call without it lists it.
    pub workspace: Option<String>,
    /// Only say what would be dropped (default true).
    #[serde(default = "yes")]
    pub dry_run: bool,
}

fn yes() -> bool {
    true
}

pub(crate) async fn forget(ctx: ToolCtx, a: ForgetArgs) -> UaResult<Value> {
    crate::families::code_links::require_operator(&ctx, "drop an indexed workspace")?;
    // The index is the default organization's only.
    if ctx.caller.org_id != ua_core::DEFAULT_ORG {
        return Err(workspace_org_unsupported());
    }
    let org = ua_core::DEFAULT_ORG;
    let (configured, unresolved) = default_org_roots(ctx.hub.cfg());
    let mut idle: BTreeMap<String, usize> = BTreeMap::new();
    for (ws, _) in ctx.hub.db().read_async(move |c| view_roots(c, org)).await? {
        if !configured.iter().any(|r| r.to_string_lossy() == ws.as_str()) {
            *idle.entry(ws).or_default() += 1;
        }
    }
    let Some(ws) = a.workspace else {
        let listed: Vec<Value> =
            idle.iter().map(|(ws, views)| json!({ "workspace": ws, "views": views })).collect();
        return Ok(
            json!({ "not_configured": listed, "unresolved_roots": unresolved.len(), "dropped": false }),
        );
    };
    let Some(&found) = idle.get(&ws) else {
        return Err(if configured.iter().any(|r| r.to_string_lossy() == ws.as_str()) {
            UaError::conflict(format!("workspace {ws:?} is configured; its index was kept"))
        } else {
            UaError::not_found(format!("no index is stored for workspace {ws:?}"))
        });
    };
    if a.dry_run {
        return Ok(json!({ "workspace": ws, "views": found, "dropped": false }));
    }
    if !unresolved.is_empty() {
        return Err(UaError::conflict(format!(
            "{} configured workspace root(s) cannot be resolved on this host, and one of them may be this \
             workspace; mount or fix them first. Nothing was dropped",
            unresolved.len()
        )));
    }
    let seen = {
        let ws = ws.clone();
        ctx.hub.db().read_async(move |c| views(c, org, &ws)).await?
    };
    // One view for each transaction, so a large workspace never holds the
    // writer for long. One that is indexed again meanwhile is kept.
    let (mut dropped, mut files) = (0, 0);
    for view in seen {
        let (ws, actor) = (ws.clone(), ctx.caller.label.clone());
        let gone = ctx
            .hub
            .db()
            .write_async(move |tx| {
                let Some(files) = drop_view(tx, org, &ws, &view)? else { return Ok(None) };
                // ORG-EVENT-DEFAULT: the index is the default organization's only.
                ledger::append(
                    tx,
                    EventInput::new(
                        ua_core::DEFAULT_ORG,
                        "agent.code.view_dropped",
                        json!({ "workspace": ws, "root": view.root, "files": files }),
                    )
                    .by(actor),
                )?;
                Ok(Some(files))
            })
            .await?;
        if let Some(n) = gone {
            dropped += 1;
            files += n;
        }
    }
    Ok(
        json!({ "workspace": ws, "views": dropped, "files": files, "views_kept": found.saturating_sub(dropped), "dropped": true }),
    )
}
