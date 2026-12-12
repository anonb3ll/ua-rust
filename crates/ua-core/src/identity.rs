//! Who is calling.

use serde::{Deserialize, Serialize};

use crate::names::PrincipalKind;
use crate::org::DEFAULT_ORG;

use crate::profiles::Profile;

/// What kind of principal a verified identity is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    /// An AI agent or automated worker.
    Agent,
    /// A human operator. Only humans resolve approvals or issue tokens.
    Human,
    /// The hub itself (schedulers, reapers).
    System,
    /// No verified credential (stdio, or HTTP with auth not enforced).
    Anonymous,
    /// A verified person signed in to an organization membership whose user
    /// is not a hub owner (slices M2a and M2c of
    /// `docs/identity-migration.md`). It is verified as itself (a claim of
    /// another label is refused) and is never a human, an agent or
    /// anonymous, so no human (hub-owner), agent or local-trust check admits
    /// it. What it may do inside its organization is its membership's
    /// **role**, which `ua-org` reads from the membership row on every call
    /// (`ua_org::authz::membership_gate`, `ua_org::authz::holds_org_role`),
    /// never from this kind. Serialized as `person`; the M2a name `member`
    /// still reads back as this kind.
    #[serde(alias = "member")]
    Person,
}

/// Which adapter a call came through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Stdio,
    Http,
    Mcp,
    Cli,
    Ui,
    Internal,
    /// The signed Slack routes (`/api/slack/*`): a person typing in Slack,
    /// mapped to a human identity by `slack_identities`. Never treated as
    /// more trusted than `Http`; it is not a browser or passkey session.
    Slack,
}

/// The verified caller of one tool invocation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Caller {
    /// Identity label, e.g. `builder-1`. For anonymous callers this is the
    /// configured local default.
    pub label: String,
    pub kind: ActorKind,
    /// Active capability overlay.
    pub profile: Profile,
    /// Whether the profile filter is enforced. Stdio and unauthenticated HTTP
    /// keep the full surface so a local IDE process is not silently reduced.
    pub enforce_profile: bool,
    /// Client session key, when the client supplied one.
    pub session_key: Option<String>,
    pub transport: Transport,
    /// The organization the caller acts in. Always [`DEFAULT_ORG`] until
    /// memberships exist (`docs/organization.md`); nothing reads it for
    /// authority yet. Missing in serialized form means the default.
    #[serde(default = "default_org")]
    pub org_id: String,
    /// The verified kind of [`Self::principal_id`] (condition D1 of
    /// `docs/identity-migration.md`): set only where a credential becomes a
    /// caller (`ua-server`'s `caller_for`), from the credential row's own
    /// type, never from a tool argument. `None` for a caller whose
    /// credential names no principal id (anonymous, stdio, the CLI, a
    /// person until memberships exist, a legacy row the backfill could not
    /// resolve). Never deserialized: a serialized caller cannot carry one.
    #[serde(default, skip_deserializing)]
    pub principal_kind: Option<PrincipalKind>,
    /// The immutable id of the principal the credential is bound to
    /// (`agents.agent_id`, or `nodes.node_id` for a session credential that
    /// names no agent id). Set together with [`Self::principal_kind`], or
    /// neither: read it through [`Caller::principal`].
    #[serde(default, skip_deserializing)]
    pub principal_id: Option<String>,
}

fn default_org() -> String {
    DEFAULT_ORG.to_string()
}

/// The label of an unauthenticated local caller that configured none. It
/// names nobody: every such caller shares it.
pub const LOCAL_LABEL: &str = "local";

impl Caller {
    /// A local, unauthenticated caller with the full tool surface.
    pub fn local(label: impl Into<String>, transport: Transport) -> Self {
        Self {
            label: label.into(),
            kind: ActorKind::Anonymous,
            profile: Profile::Developer,
            enforce_profile: false,
            session_key: None,
            transport,
            org_id: DEFAULT_ORG.into(),
            principal_kind: None,
            principal_id: None,
        }
    }

    /// The hub acting on its own behalf, in the default organization (hub
    /// maintenance runs there). There is no organization-free caller.
    pub fn system() -> Self {
        Self::system_for(DEFAULT_ORG)
    }

    /// The hub acting for organization `org_id`: a system job working on
    /// that organization's rows (`docs/organization.md`, Decisions).
    pub fn system_for(org_id: impl Into<String>) -> Self {
        Self {
            label: "system".into(),
            kind: ActorKind::System,
            profile: Profile::Coordinator,
            enforce_profile: false,
            session_key: None,
            transport: Transport::Internal,
            org_id: org_id.into(),
            principal_kind: None,
            principal_id: None,
        }
    }

    /// The verified principal, both halves or neither: a caller with one
    /// half set reads as having none.
    pub fn principal(&self) -> Option<(PrincipalKind, &str)> {
        Some((self.principal_kind?, self.principal_id.as_deref()?))
    }

    /// The writer-passed `(kind, id)` pair to record beside `label` when a
    /// row names this caller as its actor (open question 14 and condition
    /// D1 of `docs/identity-migration.md`). Both halves are `Some` only when
    /// `label` is exactly this caller's label and the verified principal is
    /// an agent; otherwise both are `None`, a `NULL` pair that means *not
    /// recorded*. A node principal (a session credential naming no agent
    /// id) is never recorded beside the agent label the caller acts as:
    /// the pair would disagree with that label.
    pub fn actor_pair(&self, label: &str) -> (Option<&'static str>, Option<&str>) {
        match self.principal() {
            Some((PrincipalKind::Agent, id)) if label == self.label => {
                (Some(PrincipalKind::Agent.as_str()), Some(id))
            }
            _ => (None, None),
        }
    }

    /// [`Self::actor_pair`]'s id alone, for a writer-passed reference that
    /// records an agent id without a kind (`memory.author_id`,
    /// `delegations.from_agent_id`).
    pub fn actor_agent_id(&self, label: &str) -> Option<&str> {
        self.actor_pair(label).1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_caller_has_an_organization() {
        assert_eq!(Caller::system().org_id, DEFAULT_ORG);
        assert_eq!(Caller::local("builder-1", Transport::Stdio).org_id, DEFAULT_ORG);
        let job = Caller::system_for("org-b");
        assert_eq!(
            (job.org_id.as_str(), job.label.as_str(), job.kind),
            ("org-b", "system", ActorKind::System)
        );
    }

    #[test]
    fn the_actor_pair_is_both_halves_or_neither() {
        let mut c = Caller::local("builder-1", Transport::Http);
        assert_eq!(c.principal(), None);
        assert_eq!(c.actor_pair("builder-1"), (None, None));
        c.principal_id = Some("id-1".into());
        assert_eq!(c.principal(), None, "an id without a kind is no principal");
        assert_eq!(c.actor_pair("builder-1"), (None, None));
        c.principal_kind = Some(PrincipalKind::Agent);
        assert_eq!(c.actor_pair("builder-1"), (Some("agent"), Some("id-1")));
        assert_eq!(c.actor_agent_id("builder-1"), Some("id-1"));
        assert_eq!(c.actor_pair("builder-2"), (None, None), "another label is not the caller");
        assert_eq!(c.actor_pair("Builder-1"), (None, None), "only the caller's exact label");
        c.principal_kind = Some(PrincipalKind::Node);
        assert_eq!(c.actor_pair("builder-1"), (None, None), "a node is never recorded beside an agent label");
    }

    #[test]
    fn a_serialized_caller_never_carries_a_principal_back() {
        let mut c = Caller::local("builder-1", Transport::Http);
        c.principal_kind = Some(PrincipalKind::Agent);
        c.principal_id = Some("id-1".into());
        let v = serde_json::to_value(&c).unwrap();
        let back: Caller = serde_json::from_value(v).unwrap();
        assert_eq!(back.principal(), None);
        let forged = serde_json::json!({
            "label": "builder-1", "kind": "agent", "profile": "developer", "enforce_profile": true,
            "session_key": null, "transport": "http", "principal_kind": "agent", "principal_id": "id-1",
        });
        let back: Caller = serde_json::from_value(forged).unwrap();
        assert_eq!((back.principal_kind, back.principal_id), (None, None));
    }

    #[test]
    fn a_serialized_caller_without_org_id_reads_as_the_default() {
        let mut v = serde_json::to_value(Caller::local("builder-1", Transport::Http)).unwrap();
        assert_eq!(v["org_id"], DEFAULT_ORG);
        v.as_object_mut().unwrap().remove("org_id");
        let back: Caller = serde_json::from_value(v).unwrap();
        assert_eq!(back.org_id, DEFAULT_ORG);
    }
}
