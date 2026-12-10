//! Tools this hub registers but has not built: their disposition in
//! `docs/parity.md` is Defer.
//!
//! Tools: the Horizon 2 connector registry (`horizon2_server_list`,
//! `horizon2_server_register`, `horizon2_server_revoke`,
//! `horizon2_connector_authorize`, `horizon2_package_list`,
//! `horizon2_package_register`) and `org_proposal`.
//!
//! A deferred tool keeps its Python name so a client that calls it learns why
//! it gets nothing, instead of reading "unknown tool". Every call answers
//! [`UaError::NotImplemented`] (code `not_implemented`, reason code
//! `tool_deferred`; `501` over HTTP) with a message naming what the tool waits
//! for and what to use meanwhile. The refusal is the tool's `pre_gate`, so it
//! comes after the profile and policy checks and before any approval is
//! parked: an operator who lists one of these tools in `approval_tools` gets
//! the same refusal, never an approval for a call that cannot run. Arguments
//! are not validated (any object is accepted), because there is no handler to
//! hold them to. Nothing is read or written and no ledger event is appended;
//! the call itself is recorded as a failed `tool_calls` row like any refusal.
//!
//! The tools are `read_only`, which is what they are: they change nothing. They
//! are in no profile list, so the deny-list profiles (developer, lead,
//! reviewer, coordinator) see them and the allow-list profiles do not.
//!
//! When a deferred tool is built, its row leaves [`DEFERRED`] and the tool
//! moves to the family (and, per `docs/parity.md`, the crate) that owns it.

use serde_json::{Map, Value};
use ua_core::{Caller, UaError, UaResult};

use crate::registry::{PreGate, Registry, ToolCtx, tool};

/// The reason code of every deferred tool's refusal.
pub const REASON_CODE: &str = "tool_deferred";

/// One tool that is registered but not built.
#[derive(Debug, Clone, Copy)]
pub struct Deferred {
    /// The tool name, as in the Python hub.
    pub tool: &'static str,
    /// The listing description: what the tool did in the Python hub, and that
    /// it is not built here.
    pub description: &'static str,
    /// What the tool waits for and what a caller uses meanwhile; the end of
    /// the refusal message.
    pub waits_for: &'static str,
}

impl Deferred {
    /// The refusal every call of this tool answers.
    pub fn error(&self) -> UaError {
        UaError::not_implemented(
            REASON_CODE,
            format!(
                "{} is not built in this hub (deferred, see docs/parity.md); {}",
                self.tool, self.waits_for
            ),
        )
    }
}

const HORIZON2_WAITS: &str = "the Horizon 2 connector registry waits for its family review and a crate of \
                              its own (the reviewed-server table, the connector catalog and the importer \
                              mapping). Nothing was registered, revoked or authorized.";

const ORG_PROPOSAL_WAITS: &str = "self-organization proposals wait for a maintainer decision between a port \
                                  and a merge into work proposals. Meanwhile file the change as a work \
                                  proposal (coordination_manage action work_proposal_file); a verified \
                                  human decides it with work_proposal_decide.";

/// Every deferred tool. `docs/parity.md` records each disposition.
pub const DEFERRED: &[Deferred] = &[
    Deferred {
        tool: "horizon2_server_list",
        description: "Not built in this hub (deferred; see docs/parity.md). In the Python hub: list reviewed \
                      Horizon 2 connector registrations and their revocations. Every call answers \
                      not_implemented (reason code tool_deferred, HTTP 501) and reads nothing.",
        waits_for: HORIZON2_WAITS,
    },
    Deferred {
        tool: "horizon2_server_register",
        description: "Not built in this hub (deferred; see docs/parity.md). In the Python hub: register one \
                      reviewed connector server (server_id, connector, provenance, scopes, review_ref) \
                      behind a one-time approval. Every call answers not_implemented (reason code \
                      tool_deferred, HTTP 501) and registers nothing.",
        waits_for: HORIZON2_WAITS,
    },
    Deferred {
        tool: "horizon2_server_revoke",
        description: "Not built in this hub (deferred; see docs/parity.md). In the Python hub: revoke a \
                      reviewed connector server behind a one-time approval. Every call answers \
                      not_implemented (reason code tool_deferred, HTTP 501) and revokes nothing.",
        waits_for: HORIZON2_WAITS,
    },
    Deferred {
        tool: "horizon2_connector_authorize",
        description: "Not built in this hub (deferred; see docs/parity.md). In the Python hub: consume an \
                      approval bound to a registered connector, scope, task and trace before the connector \
                      is used. Every call answers not_implemented (reason code tool_deferred, HTTP 501) and \
                      authorizes nothing.",
        waits_for: HORIZON2_WAITS,
    },
    Deferred {
        tool: "horizon2_package_list",
        description: "Not built in this hub (deferred; see docs/parity.md). In the Python hub: list the \
                      packaged connectors and their default scopes. Every call answers not_implemented \
                      (reason code tool_deferred, HTTP 501) and reads nothing.",
        waits_for: HORIZON2_WAITS,
    },
    Deferred {
        tool: "horizon2_package_register",
        description: "Not built in this hub (deferred; see docs/parity.md). In the Python hub: register one \
                      packaged connector as a reviewed server behind a one-time approval. Every call \
                      answers not_implemented (reason code tool_deferred, HTTP 501) and registers nothing.",
        waits_for: HORIZON2_WAITS,
    },
    Deferred {
        tool: "org_proposal",
        description: "Not built in this hub (deferred; see docs/parity.md). In the Python hub: propose, \
                      list, review, apply and reject self-organization proposals (roles, lanes, routing, \
                      delegation, routines). Every call answers not_implemented (reason code tool_deferred, \
                      HTTP 501) and records nothing; file the change as a work proposal \
                      (coordination_manage action work_proposal_file) instead.",
        waits_for: ORG_PROPOSAL_WAITS,
    },
];

/// The `pre_gate` of row `I` of [`DEFERRED`]. A `PreGate` is a plain function
/// pointer, so each row gets its own instance.
fn refuse<const I: usize>(_: &Caller, _: &Value) -> UaResult<()> {
    Err(DEFERRED[I].error())
}

/// One `pre_gate` per row of [`DEFERRED`], in order.
const PRE_GATES: [PreGate; 7] =
    [refuse::<0>, refuse::<1>, refuse::<2>, refuse::<3>, refuse::<4>, refuse::<5>, refuse::<6>];

const _: () = assert!(PRE_GATES.len() == DEFERRED.len(), "one pre_gate per deferred tool");

pub fn register(r: &mut Registry) {
    for (d, pre_gate) in DEFERRED.iter().zip(PRE_GATES) {
        let d = *d;
        r.add(
            tool(d.tool, d.description, move |_: ToolCtx, _: Map<String, Value>| async move {
                // Not reached through `Registry::call`: the pre_gate refuses first.
                Err(d.error())
            })
            .family("deferred")
            .read_only()
            .pre_gate(pre_gate),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_pre_gate_refuses_with_its_own_row() {
        let caller = Caller::system();
        for (i, (d, f)) in DEFERRED.iter().zip(PRE_GATES).enumerate() {
            let e = f(&caller, &Value::Null).unwrap_err();
            assert_eq!(e.code(), "not_implemented", "row {i}");
            assert_eq!(e.reason_code(), Some(REASON_CODE), "row {i}");
            assert!(e.to_string().contains(&format!("{} is not built", d.tool)), "row {i}: {e}");
        }
    }

    #[test]
    fn tool_names_are_unique() {
        let mut names: Vec<_> = DEFERRED.iter().map(|d| d.tool).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), DEFERRED.len());
    }
}
