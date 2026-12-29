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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Stdio,
    Http,
    /// HTTP API request authenticated with an OAuth access token (`#3425` Slice 2).
    /// Serializes identically to [`Self::Http`] (`"http"`), is never accepted
    /// by `Deserialize`, and preserves the OAuth authentication boundary on
    /// [`Caller`] across task spawns so any missing `OAuthCallContext` fails
    /// closed rather than falling back to non-OAuth `NULL` approval matching.
    HttpOAuth,
    Mcp,
    /// MCP request authenticated with an OAuth access token (`#3425` Slice 2).
    /// Serializes identically to [`Self::Mcp`] (`"mcp"`), is never accepted by
    /// `Deserialize`, and preserves the OAuth boundary across task spawns.
    McpOAuth,
    Cli,
    Ui,
    Internal,
    /// The signed Slack routes (`/api/slack/*`): a person typing in Slack,
    /// mapped to a human identity by `slack_identities`. Never treated as
    /// more trusted than `Http`; it is not a browser or passkey session.
    Slack,
}

impl Transport {
    /// Wire/audit transport name (`"http"`, `"mcp"`, etc.). OAuth variants map
    /// to their underlying adapter name so wire shapes and receipts stay unchanged.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stdio => "stdio",
            Self::Http | Self::HttpOAuth => "http",
            Self::Mcp | Self::McpOAuth => "mcp",
            Self::Cli => "cli",
            Self::Ui => "ui",
            Self::Internal => "internal",
            Self::Slack => "slack",
        }
    }

    /// True when this caller was authenticated via an OAuth access token.
    pub const fn is_oauth(self) -> bool {
        matches!(self, Self::HttpOAuth | Self::McpOAuth)
    }

    /// Mark an HTTP or MCP transport as OAuth-authenticated.
    pub const fn as_oauth(self) -> Self {
        match self {
            Self::Http | Self::HttpOAuth => Self::HttpOAuth,
            Self::Mcp | Self::McpOAuth => Self::McpOAuth,
            other => other,
        }
    }
}

impl Serialize for Transport {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Transport {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        match s.as_str() {
            "stdio" => Ok(Self::Stdio),
            "http" => Ok(Self::Http),
            "mcp" => Ok(Self::Mcp),
            "cli" => Ok(Self::Cli),
            "ui" => Ok(Self::Ui),
            "internal" => Ok(Self::Internal),
            "slack" => Ok(Self::Slack),
            other => Err(serde::de::Error::unknown_variant(
                other,
                &["stdio", "http", "mcp", "cli", "ui", "internal", "slack"],
            )),
        }
    }
}

/// How client-asserted caller provenance was observed (`docs/approvals.md` §3,
/// task `#3186` Slice 1). Strictly informational audit/display metadata: never
/// used for authorization, pass matching, or policy evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceSource {
    McpClientInfo,
    HttpHeader,
    HttpUserAgent,
    Cli,
    Ui,
    Slack,
    Internal,
}

impl ProvenanceSource {
    pub const ALL: &'static [&'static str] =
        &["mcp_client_info", "http_header", "http_user_agent", "cli", "ui", "slack", "internal"];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::McpClientInfo => "mcp_client_info",
            Self::HttpHeader => "http_header",
            Self::HttpUserAgent => "http_user_agent",
            Self::Cli => "cli",
            Self::Ui => "ui",
            Self::Slack => "slack",
            Self::Internal => "internal",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "mcp_client_info" => Some(Self::McpClientInfo),
            "http_header" => Some(Self::HttpHeader),
            "http_user_agent" => Some(Self::HttpUserAgent),
            "cli" => Some(Self::Cli),
            "ui" => Some(Self::Ui),
            "slack" => Some(Self::Slack),
            "internal" => Some(Self::Internal),
            _ => None,
        }
    }
}

/// Maximum byte length of any normalized provenance token (`FieldType::Label`).
pub const MAX_PROVENANCE_TOKEN_BYTES: usize = 64;

/// Normalize one client-asserted provenance string at ingress before any DB or
/// ledger write (`docs/approvals.md` §3.2):
/// 1. Run `redact_secrets`; if any secret pattern matches, drop completely
///    (never persist `[REDACTED_SECRET]`).
/// 2. Collapse runs of whitespace to `-`, keep only ASCII `[A-Za-z0-9._:@/+-]`
///    (matching `export_schema::is_safe_label`), trim leading/trailing `-`,
///    truncate to 64 bytes, and drop if empty.
pub fn normalize_provenance_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (_, redacted_count) = crate::redact::redact_secrets(trimmed);
    if redacted_count > 0 {
        return None;
    }
    let mut out = String::with_capacity(trimmed.len().min(MAX_PROVENANCE_TOKEN_BYTES));
    let mut prev_ws = false;
    for ch in trimmed.chars() {
        if ch.is_whitespace() {
            if !prev_ws && !out.is_empty() && !out.ends_with('-') {
                out.push('-');
            }
            prev_ws = true;
            continue;
        }
        prev_ws = false;
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | ':' | '@' | '/' | '+' | '-') {
            out.push(ch);
        }
    }
    let trimmed_dashes = out.trim_matches('-');
    if trimmed_dashes.is_empty() {
        return None;
    }
    let capped = &trimmed_dashes[..trimmed_dashes.len().min(MAX_PROVENANCE_TOKEN_BYTES)];
    let final_str = capped.trim_end_matches('-');
    if final_str.is_empty() {
        return None;
    }
    let (_, post_redacted) = crate::redact::redact_secrets(final_str);
    if post_redacted > 0 { None } else { Some(final_str.to_string()) }
}

/// Client-asserted caller provenance recorded on approvals and approval ledger
/// events (`docs/approvals.md` §3, task `#3186` Slice 1).
///
/// Strictly informational and non-authoritative: carried out-of-band via
/// `task_local!` / `WriteTx` rather than `Caller`, and never read by gate
/// decisions, pass matching, policy rules, or profile resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallerProvenance {
    pub source: ProvenanceSource,
    pub client_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
}

impl CallerProvenance {
    /// Construct a normalized [`CallerProvenance`] from raw transport inputs.
    /// Returns `None` if `client_name` is empty, disallowed, or secret-shaped;
    /// `client_version` and `harness` drop individually to `None` when invalid.
    pub fn new(
        source: ProvenanceSource,
        client_name: &str,
        client_version: Option<&str>,
        harness: Option<&str>,
    ) -> Option<Self> {
        let client_name = normalize_provenance_token(client_name)?;
        let client_version = client_version.and_then(normalize_provenance_token);
        let harness = harness.and_then(normalize_provenance_token);
        Some(Self { source, client_name, client_version, harness })
    }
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

    #[test]
    fn provenance_source_round_trips_and_normalization_drops_secrets_and_caps_length() {
        for &raw in ProvenanceSource::ALL {
            let parsed = ProvenanceSource::parse(raw).expect(raw);
            assert_eq!(parsed.as_str(), raw);
        }
        assert_eq!(ProvenanceSource::parse("unknown"), None);

        assert_eq!(normalize_provenance_token("  Claude   Code  ").as_deref(), Some("Claude-Code"));
        assert_eq!(normalize_provenance_token("foo ! bar (v1)").as_deref(), Some("foo-bar-v1"));
        assert_eq!(normalize_provenance_token("   ---!!!---  "), None);
        assert_eq!(
            normalize_provenance_token("client@1.2.3+build/x:y_z").as_deref(),
            Some("client@1.2.3+build/x:y_z")
        );

        let long = format!("{} {}!", "a".repeat(63), "b".repeat(20));
        let capped = normalize_provenance_token(&long).unwrap();
        assert!(capped.len() <= MAX_PROVENANCE_TOKEN_BYTES, "len={}", capped.len());
        assert!(!capped.ends_with('-'), "trailing dash must be trimmed: {capped}");

        // Secret-shaped values must be dropped completely (never persisted as [REDACTED_SECRET]),
        // including when stripping disallowed characters reconstructs a secret token.
        let session_tok = format!("uas_{}", "A".repeat(43));
        let gh_tok = format!("ghp_{}", "a1b2c3".repeat(7));
        let split_gh_tok = format!("ghp_!{}", "a1b2c3".repeat(6));
        assert_eq!(normalize_provenance_token(&session_tok), None);
        assert_eq!(normalize_provenance_token(&format!("client-{gh_tok}")), None);
        assert_eq!(normalize_provenance_token(&split_gh_tok), None);

        assert_eq!(
            CallerProvenance::new(ProvenanceSource::HttpHeader, &session_tok, Some("1.0"), Some("cursor")),
            None
        );
        let kept = CallerProvenance::new(
            ProvenanceSource::HttpHeader,
            "My Client",
            Some(&gh_tok),
            Some("  antigravity  "),
        )
        .unwrap();
        assert_eq!(kept.client_name, "My-Client");
        assert_eq!(kept.client_version, None);
        assert_eq!(kept.harness.as_deref(), Some("antigravity"));
    }
}
