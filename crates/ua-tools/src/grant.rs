//! The authority of one request made with a session credential (`uas_…`).
//!
//! A session credential is minted for one claimed ACP node item, or for one
//! local dispatch run whose harness opts in (see
//! `families::node_queue::credentials` and `families::dispatch::credential`).
//! Both kinds get the same grant rules. The HTTP adapter verifies it on
//! every request and runs the request's registry calls inside
//! [`scope`], so [`Registry::call`](crate::Registry::call) and
//! [`Registry::visible_to`](crate::Registry::visible_to) see the grant
//! through [`current`]. The caller's profile is `acp-session` as well, so
//! a call outside a scope is still held to that profile's tool list.
//!
//! The grant narrows, never widens: a tool must be in `tools` and have its
//! own rule in [`SessionGrant::narrow`]; `task_comment` may only `append` to
//! or `list` the credential's own task; `session_packet`, `evidence_report`
//! and `task_list` read that task only. A caller under the `acp-session` profile
//! with no grant bound is refused every tool.
//!
//! One exception to the profile list: a dispatch-run grant may also hold
//! [`DISPATCH_RUN_TOOLS`] (`dispatch_report_self`), confined to its own run
//! at its own fence. The registry admits that one tool past the
//! `acp-session` profile only through [`SessionGrant::admits_beyond_profile`];
//! a node grant never holds it.

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Arc;

use serde_json::Value;
use ua_core::{UaError, UaResult};

/// What a verified session credential may do on this request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionGrant {
    /// The effective tool set: the `acp-session` list, intersected with the
    /// subject's own profile and the credential's stored list.
    pub tools: BTreeSet<String>,
    /// The public handle of the credential (16 hex characters).
    pub credential_id: String,
    /// What the credential is bound to: a node work item or a dispatch run.
    pub binding: GrantBinding,
    /// The item's or the run's task, when it has one (a dispatch run always
    /// has one).
    pub task_id: Option<i64>,
}

/// What a session credential is bound to. Read from the credential row's
/// `kind`; a row of one kind is never verified as the other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantBinding {
    /// A claimed ACP node item (`kind = 'node'`).
    NodeItem { item_id: String },
    /// A local dispatch run at one fence (`kind = 'dispatch'`).
    DispatchRun { run_id: String, fence: i64 },
}

impl GrantBinding {
    /// The credential kind, as `session_credentials.kind` stores it.
    pub fn kind(&self) -> &'static str {
        match self {
            GrantBinding::NodeItem { .. } => "node",
            GrantBinding::DispatchRun { .. } => "dispatch",
        }
    }
}

tokio::task_local! {
    static GRANT: Arc<SessionGrant>;
}

/// Run `f` with `grant` bound (or unbound, for `None`).
pub async fn scope<F: Future>(grant: Option<Arc<SessionGrant>>, f: F) -> F::Output {
    match grant {
        Some(g) => GRANT.scope(g, f).await,
        None => f.await,
    }
}

/// The grant bound to the running request, if any.
pub fn current() -> Option<Arc<SessionGrant>> {
    GRANT.try_with(Arc::clone).ok()
}

/// Tools a dispatch-run grant may hold beyond the `acp-session` list: the
/// run's own outcome report. Held only while the agent's effective profile
/// (`sessions::effective_profile`: a policy overlay that names the agent,
/// else its configured profile) allows it, and only by a dispatch-run
/// credential; a node grant never admits it.
pub const DISPATCH_RUN_TOOLS: [&str; 1] = ["dispatch_report_self"];

impl SessionGrant {
    /// Whether the grant exposes `tool` at all.
    pub fn allows_tool(&self, tool: &str) -> bool {
        self.tools.contains(tool)
    }

    /// Whether the grant itself admits `tool` though the `acp-session`
    /// profile does not list it: only a dispatch-run grant, only one of
    /// [`DISPATCH_RUN_TOOLS`], and only when the grant holds it. The call is
    /// still confined by [`SessionGrant::narrow`] to the grant's own run.
    pub fn admits_beyond_profile(&self, tool: &str) -> bool {
        matches!(self.binding, GrantBinding::DispatchRun { .. })
            && DISPATCH_RUN_TOOLS.contains(&tool)
            && self.allows_tool(tool)
    }

    /// Refuse a call outside the grant and pin the task-reading tools to the
    /// credential's task. Runs before the profile check; returns the
    /// arguments the call proceeds with.
    ///
    /// - `task_comment`: only `append` or `list`, only on the grant's task.
    /// - `session_packet`: `task_id` is the grant's task (filled in when
    ///   omitted, refused when another); `session_id` is refused.
    /// - `evidence_report`: `task_id` as above; `project_id` (a subtree) is
    ///   refused.
    /// - `task_list` is confined to the grant's task by the tool itself
    ///   (see [`pinned_task`]).
    /// - `profile_status` passes unchanged.
    /// - `dispatch_report_self` (a dispatch-run grant only): `run_id` must be
    ///   the grant's run, and `fence` the grant's fence (filled in when
    ///   omitted). The report itself then refuses a run that is already
    ///   terminal, or whose fence moved on, in its own transaction.
    /// - Any other tool is refused (`session_tool_unscoped`), even when the
    ///   grant lists it: each tool needs its own rule here.
    ///
    /// A grant without a task refuses all three task-reading tools.
    pub fn narrow(&self, tool: &str, mut args: Value) -> UaResult<Value> {
        if !self.allows_tool(tool) {
            return Err(UaError::denied(
                "profile_denied",
                format!("tool {tool} is not available to a session credential"),
            ));
        }
        match tool {
            "task_comment" => {
                let action =
                    args.get("action").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
                let task = args.get("params").and_then(|p| p.get("task_id")).and_then(Value::as_i64);
                let scoped =
                    matches!(action.as_str(), "append" | "list") && task.is_some() && task == self.task_id;
                if !scoped {
                    return Err(scope_denied(
                        "a session credential may only append to or list the comments of its own task",
                    ));
                }
            }
            "session_packet" | "evidence_report" | "context_pack" => {
                let Some(own) = self.task_id else {
                    return Err(scope_denied(format!("{tool}: this session credential's item has no task")));
                };
                let Some(obj) = args.as_object_mut() else {
                    return Err(UaError::invalid(format!("{tool} arguments must be an object")));
                };
                let widening = match tool {
                    "session_packet" => "session_id",
                    "context_pack" => "query",
                    _ => "project_id",
                };
                if obj.get(widening).is_some_and(|v| !v.is_null()) {
                    return Err(scope_denied(format!(
                        "{tool}: a session credential may not pass {widening}; it reads its own task only"
                    )));
                }
                match obj.get("task_id") {
                    None | Some(Value::Null) => {
                        obj.insert("task_id".into(), Value::from(own));
                    }
                    Some(v) if v.as_i64() == Some(own) => {}
                    Some(_) => {
                        return Err(scope_denied(format!(
                            "{tool}: a session credential may only read its own task ({own})"
                        )));
                    }
                }
            }
            // Confined by the tool itself to the grant's task (see
            // [`pinned_task`]).
            "task_list" => {}
            // Reports only the caller's own identity and profile.
            "profile_status" => {}
            // The run's own outcome, at the fence the credential was minted
            // for. A node grant has no run to report on.
            "dispatch_report_self" => {
                let GrantBinding::DispatchRun { run_id, fence } = &self.binding else {
                    return Err(UaError::denied(
                        "session_tool_unscoped",
                        "dispatch_report_self is only available to a dispatch-run credential",
                    ));
                };
                let Some(obj) = args.as_object_mut() else {
                    return Err(UaError::invalid("dispatch_report_self arguments must be an object"));
                };
                if obj.get("run_id").and_then(Value::as_str).map(str::trim) != Some(run_id.as_str()) {
                    return Err(run_denied(format!(
                        "dispatch_report_self: a run credential may only report on its own run ({run_id})"
                    )));
                }
                match obj.get("fence") {
                    None | Some(Value::Null) => {
                        obj.insert("fence".into(), Value::from(*fence));
                    }
                    Some(v) if v.as_i64() == Some(*fence) => {}
                    Some(_) => {
                        return Err(run_denied(format!(
                            "dispatch_report_self: a run credential may only report at its own fence ({fence})"
                        )));
                    }
                }
            }
            // Every tool needs an arm here saying how the grant confines it.
            // A tool without one is refused, so adding a name to the
            // `acp-session` list cannot by itself widen a credential.
            _ => {
                return Err(UaError::denied(
                    "session_tool_unscoped",
                    format!("tool {tool} has no session-credential scope rule"),
                ));
            }
        }
        Ok(args)
    }
}

fn scope_denied(msg: impl Into<String>) -> UaError {
    UaError::denied("session_task_scope", msg)
}

fn run_denied(msg: impl Into<String>) -> UaError {
    UaError::denied("session_run_scope", msg)
}

/// The task a running session-credential request is confined to: `None`
/// outside a grant, `Some(None)` for a grant whose item has no task (it
/// reads no task at all).
pub fn pinned_task() -> Option<Option<i64>> {
    current().map(|g| g.task_id)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn grant(task_id: Option<i64>) -> SessionGrant {
        SessionGrant {
            tools: ["task_comment", "task_list", "session_packet", "evidence_report", "context_pack"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            credential_id: "0123456789abcdef".into(),
            binding: GrantBinding::NodeItem { item_id: "nd-0123456789abcdef".into() },
            task_id,
        }
    }

    #[test]
    fn a_grant_narrows_tools_and_comments() {
        let g = grant(Some(7));
        assert!(g.narrow("task_list", json!({})).is_ok());
        assert_eq!(g.narrow("task_add", json!({})).unwrap_err().reason_code(), Some("profile_denied"));
        let own = json!({ "action": "append", "params": { "task_id": 7, "body": "x" } });
        assert_eq!(g.narrow("task_comment", own.clone()).unwrap(), own);
        for bad in [
            json!({ "action": "append", "params": { "task_id": 8, "body": "x" } }),
            json!({ "action": "get", "params": { "comment_id": 1 } }),
            json!({ "action": "list" }),
        ] {
            assert_eq!(g.narrow("task_comment", bad).unwrap_err().reason_code(), Some("session_task_scope"));
        }
        // An item without a task comments nowhere.
        assert!(grant(None).narrow("task_comment", json!({ "action": "list", "params": {} })).is_err());
    }

    #[test]
    fn task_reads_are_pinned_to_the_grants_task() {
        let g = grant(Some(7));
        for tool in ["session_packet", "evidence_report", "context_pack"] {
            assert_eq!(g.narrow(tool, json!({})).unwrap(), json!({ "task_id": 7 }), "{tool}");
            assert_eq!(g.narrow(tool, json!({ "task_id": null })).unwrap(), json!({ "task_id": 7 }));
            assert_eq!(g.narrow(tool, json!({ "task_id": 7 })).unwrap(), json!({ "task_id": 7 }));
            let err = g.narrow(tool, json!({ "task_id": 8 })).unwrap_err();
            assert_eq!(err.reason_code(), Some("session_task_scope"), "{tool}");
            let err = grant(None).narrow(tool, json!({})).unwrap_err();
            assert_eq!(err.reason_code(), Some("session_task_scope"), "{tool}");
        }
        let err = g.narrow("session_packet", json!({ "session_id": "s-1" })).unwrap_err();
        assert_eq!(err.reason_code(), Some("session_task_scope"));
        let err = g.narrow("evidence_report", json!({ "project_id": 1 })).unwrap_err();
        assert_eq!(err.reason_code(), Some("session_task_scope"));
        let err = g.narrow("context_pack", json!({ "query": "secrets" })).unwrap_err();
        assert_eq!(err.reason_code(), Some("session_task_scope"));
        // Narrowing filters stay.
        assert_eq!(
            g.narrow("evidence_report", json!({ "since": "2026-01-01" })).unwrap(),
            json!({ "since": "2026-01-01", "task_id": 7 })
        );
    }

    /// Every tool the `acp-session` profile lists has its own arm in
    /// [`SessionGrant::narrow`]; a tool without one is refused there.
    #[test]
    fn every_acp_session_tool_has_a_narrowing_rule() {
        let (_, acp) = ua_core::Profile::tool_lists()
            .into_iter()
            .find(|(name, _)| *name == "ACP_SESSION_ALLOWED_TOOLS")
            .expect("the acp-session list");
        let g = SessionGrant { tools: acp.clone(), ..grant(Some(7)) };
        for tool in acp {
            let args = json!({ "action": "list", "params": { "task_id": 7 } });
            if let Err(e) = g.narrow(tool, args) {
                assert_ne!(e.reason_code(), Some("session_tool_unscoped"), "{tool} has no narrowing rule");
            }
        }
    }

    /// A dispatch-run grant is narrowed by the same rules as a node grant:
    /// the binding changes nothing about which tools or which task.
    #[test]
    fn a_dispatch_grant_narrows_like_a_node_grant() {
        let node = grant(Some(7));
        let run = SessionGrant {
            binding: GrantBinding::DispatchRun { run_id: "run-7-ab".into(), fence: 2 },
            ..grant(Some(7))
        };
        assert_eq!(run.binding.kind(), "dispatch");
        assert_eq!(node.binding.kind(), "node");
        for (tool, args) in [
            ("task_comment", json!({ "action": "append", "params": { "task_id": 7, "body": "x" } })),
            ("task_comment", json!({ "action": "append", "params": { "task_id": 8, "body": "x" } })),
            ("session_packet", json!({})),
            ("evidence_report", json!({ "task_id": 8 })),
            ("task_add", json!({})),
            ("dispatch_report_self", json!({})),
        ] {
            let a = node.narrow(tool, args.clone()).map_err(|e| e.reason_code().map(str::to_string));
            let b = run.narrow(tool, args).map_err(|e| e.reason_code().map(str::to_string));
            assert_eq!(a, b, "{tool}");
        }
    }

    fn run_grant() -> SessionGrant {
        let mut g = SessionGrant {
            binding: GrantBinding::DispatchRun { run_id: "run-7-ab".into(), fence: 2 },
            ..grant(Some(7))
        };
        g.tools.insert("dispatch_report_self".into());
        g
    }

    /// A run credential reports on its own run at its own fence, and on
    /// nothing else; a node grant cannot report at all, even holding the tool.
    #[test]
    fn a_run_grant_reports_only_on_its_own_run_and_fence() {
        let g = run_grant();
        assert!(g.admits_beyond_profile("dispatch_report_self"));
        assert!(!g.admits_beyond_profile("task_add"));
        let own = json!({ "state": "blocked", "run_id": "run-7-ab" });
        assert_eq!(
            g.narrow("dispatch_report_self", own).unwrap(),
            json!({ "state": "blocked", "run_id": "run-7-ab", "fence": 2 })
        );
        let at_fence = json!({ "state": "blocked", "run_id": " run-7-ab ", "fence": 2 });
        assert!(g.narrow("dispatch_report_self", at_fence).is_ok());
        for bad in [
            json!({ "state": "blocked", "run_id": "run-8-cd" }),
            json!({ "state": "blocked", "run_id": "run-7-ab", "fence": 1 }),
            json!({ "state": "blocked", "run_id": "run-7-ab", "fence": "2" }),
            json!({ "state": "blocked" }),
        ] {
            let e = g.narrow("dispatch_report_self", bad.clone()).unwrap_err();
            assert_eq!(e.reason_code(), Some("session_run_scope"), "{bad}");
        }
        // Without the tool in the grant (the agent's profile lacks it).
        let mut lacking = run_grant();
        lacking.tools.remove("dispatch_report_self");
        assert!(!lacking.admits_beyond_profile("dispatch_report_self"));
        let e = lacking.narrow("dispatch_report_self", json!({ "run_id": "run-7-ab" })).unwrap_err();
        assert_eq!(e.reason_code(), Some("profile_denied"));
        // A node grant never reports, even if its tool list named it.
        let mut node = grant(Some(7));
        node.tools.insert("dispatch_report_self".into());
        assert!(!node.admits_beyond_profile("dispatch_report_self"));
        let e = node.narrow("dispatch_report_self", json!({ "run_id": "run-7-ab" })).unwrap_err();
        assert_eq!(e.reason_code(), Some("session_tool_unscoped"));
    }

    #[test]
    fn a_granted_tool_without_a_narrowing_rule_is_refused() {
        let mut g = grant(Some(7));
        for tool in ["memory_get", "memory_save", "task_add"] {
            g.tools.insert(tool.to_string());
            let e = g.narrow(tool, json!({})).unwrap_err();
            assert_eq!(e.reason_code(), Some("session_tool_unscoped"), "{tool}");
        }
    }

    #[tokio::test]
    async fn the_grant_is_visible_only_inside_its_scope() {
        assert!(current().is_none());
        let seen =
            scope(Some(Arc::new(grant(None))), async { current().map(|g| g.credential_id.clone()) }).await;
        assert_eq!(seen.as_deref(), Some("0123456789abcdef"));
        assert!(current().is_none());
    }
}
