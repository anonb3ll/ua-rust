//! Session profiles: capability ceilings that decide which tools and manager
//! actions a session may see and call (`docs/profiles.md`, task `#2743`).
//!
//! A profile is never an authority (hub owner, `org_owner`, approver, lifecycle
//! operator, or auditor): authority comes exclusively from verified identity,
//! organization memberships, and explicit grants in `ua-org`.
//!
//! Built-in profiles (`profiles.json`) remain compiled defaults that a
//! deployment can keep, override, or supplement via `[profile_definitions.<name>]`
//! in `config.toml` (Slice 1) and tenant-scoped SQLite rows in Slice 2.
//! Narrowing checks (`profile_activate`, policy `profile_defaults` overlays)
//! enforce exact capability subset containment (tools, actions, and constraints)
//! rather than a linear integer rank.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;
use std::sync::LazyLock;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Queue mutation actions on `coordination_manage` excluded from built-in
/// `operator` (retiring the hardcoded `QUEUE_WRITER_PROFILES` check in
/// `ua-tools/src/families/continuity/queue.rs` with zero `profiles.json` edits).
const OPERATOR_DENIED_COORD_ACTIONS: &[&str] = &["queue_park", "queue_fold", "queue_unpark"];

/// Session profile identifier: one of the 11 compiled built-in profiles or a
/// validated user-defined slug (`Profile::Custom(slug)`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Profile {
    Developer,
    /// The developer surface plus review and verification tools.
    Lead,
    /// The lead surface plus deciding approvals (task #3448). Which person may
    /// decide which approval stays `approval_resolve`'s own check.
    Approver,
    /// Reads and reviews; cannot write files, claim work or delegate.
    Reviewer,
    /// Every tool; the built-in unrestricted profile.
    Coordinator,
    Operator,
    Research,
    Public,
    /// A remote assistant: memory reads, messages and task listing.
    RemoteAssistant,
    /// The remote assistant surface plus vault access confined to `Wiki/`.
    RemoteVaultCurator,
    AcpSession,
    /// User-defined session profile loaded from configuration (`#2743`).
    Custom(String),
}

/// Alias naming a profile identifier (`docs/profiles.md` §8).
pub type ProfileId = Profile;

impl Serialize for Profile {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Profile {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Profile::parse_id(&raw).map_err(serde::de::Error::custom)
    }
}

impl Profile {
    pub const ALL: [Profile; 11] = [
        Profile::Developer,
        Profile::Lead,
        Profile::Approver,
        Profile::Reviewer,
        Profile::Coordinator,
        Profile::Operator,
        Profile::Research,
        Profile::Public,
        Profile::RemoteAssistant,
        Profile::RemoteVaultCurator,
        Profile::AcpSession,
    ];

    /// Names the original implementation used, accepted when parsing a
    /// profile name for compatibility with its configuration and data.
    pub const LEGACY_ALIASES: [(&'static str, Profile); 5] = [
        ("cto", Profile::Lead),
        ("steward", Profile::Reviewer),
        ("chief-of-staff", Profile::Coordinator),
        ("cloud-assistant", Profile::RemoteAssistant),
        ("cloud-vault-steward", Profile::RemoteVaultCurator),
    ];

    pub fn as_str(&self) -> &str {
        match self {
            Profile::Developer => "developer",
            Profile::Lead => "lead",
            Profile::Approver => "approver",
            Profile::Reviewer => "reviewer",
            Profile::Coordinator => "coordinator",
            Profile::Operator => "operator",
            Profile::Research => "research",
            Profile::Public => "public",
            Profile::RemoteAssistant => "remote-assistant",
            Profile::RemoteVaultCurator => "remote-vault-curator",
            Profile::AcpSession => "acp-session",
            Profile::Custom(name) => name.as_str(),
        }
    }

    /// True iff this is the hub-internal reserved `acp-session` profile.
    pub fn is_acp_session(&self) -> bool {
        matches!(self, Profile::AcpSession)
    }

    /// True iff this is one of the 11 compiled built-in profiles.
    pub fn is_builtin(&self) -> bool {
        !matches!(self, Profile::Custom(_))
    }

    /// True iff this built-in profile contributes to a non-default
    /// organization's custom-profile upper-bound ceiling (every built-in
    /// except `approver`, `coordinator`, `operator`, and `acp-session`).
    pub fn is_non_default_ceiling_builtin(&self) -> bool {
        !matches!(
            self,
            Profile::Approver
                | Profile::Coordinator
                | Profile::Operator
                | Profile::AcpSession
                | Profile::Custom(_)
        )
    }

    /// True iff `name` is one of the 5 reserved legacy compatibility aliases.
    pub fn is_legacy_alias_name(name: &str) -> bool {
        Self::LEGACY_ALIASES.iter().any(|(alias, _)| *alias == name)
    }

    /// Validate a user-defined profile slug (`docs/profiles.md` §5):
    /// `^[a-z][a-z0-9-]{1,47}$`, no trailing hyphen, no consecutive hyphens.
    pub fn validate_slug(name: &str) -> Result<(), String> {
        let bytes = name.as_bytes();
        if bytes.len() < 2 || bytes.len() > 48 {
            return Err(format!("profile name {name:?} must be 2..=48 characters"));
        }
        if !bytes[0].is_ascii_lowercase() {
            return Err(format!("profile name {name:?} must start with a lowercase ASCII letter"));
        }
        if bytes[bytes.len() - 1] == b'-' {
            return Err(format!("profile name {name:?} must not end with '-'"));
        }
        let mut prev_dash = false;
        for &b in bytes {
            if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
                return Err(format!(
                    "profile name {name:?} may contain only lowercase ASCII letters, digits, and '-'"
                ));
            }
            if b == b'-' && prev_dash {
                return Err(format!("profile name {name:?} must not contain consecutive '--'"));
            }
            prev_dash = b == b'-';
        }
        Ok(())
    }

    /// Parse any built-in name, legacy alias, or valid user-defined slug into a
    /// [`ProfileId`]. Does not verify whether a custom slug exists in a
    /// deployment's [`ProfileCatalog`].
    pub fn parse_id(name: &str) -> Result<ProfileId, String> {
        if let Ok(builtin) = name.parse::<Profile>() {
            return Ok(builtin);
        }
        Self::validate_slug(name)?;
        Ok(Profile::Custom(name.to_string()))
    }

    /// Parse any assignable built-in, legacy alias, or valid custom slug
    /// (refuses `acp-session`).
    pub fn parse_assignable_id(name: &str) -> Result<ProfileId, String> {
        let p = Self::parse_id(name)?;
        if !p.assignable() {
            return Err(format!(
                "profile {p} is reserved for session credentials and cannot be activated or configured"
            ));
        }
        Ok(p)
    }

    /// Whether the profile may be assigned to an identity: activated with
    /// `profile_activate`, named in `profiles`, `oauth_profile` or a policy
    /// `profile_defaults` / overlay entry. `acp-session` is not: only a
    /// verified session credential runs under it, and only with its grant.
    pub fn assignable(&self) -> bool {
        !self.is_acp_session()
    }

    /// Parse `name` as an assignable compiled built-in profile (built-ins +
    /// legacy aliases only).
    pub fn parse_assignable(name: &str) -> Result<Profile, String> {
        let p: Profile = name.parse()?;
        if !p.assignable() {
            return Err(format!(
                "profile {p} is reserved for session credentials and cannot be activated or configured"
            ));
        }
        Ok(p)
    }

    /// Whether the profile may be assigned to an organization, an organization
    /// membership, an office, or a seat (task #3096). Excludes both
    /// `acp-session` (session credentials only) and `operator` (hub-owner
    /// `[profiles]` config only, never assignable through `orgs.allowed_profiles`
    /// or `org_memberships.profile`).
    pub fn org_assignable(&self) -> bool {
        self.assignable() && *self != Profile::Operator
    }

    /// Parse `name` as a profile an organization, member, office, or seat may
    /// hold (built-in or legacy alias; see [`Profile::org_assignable`]).
    pub fn parse_org_assignable(name: &str) -> Result<Profile, String> {
        let p = Self::parse_assignable(name)?;
        if !p.org_assignable() {
            return Err(format!(
                "profile {p} is reserved for hub owners and cannot be assigned to an organization"
            ));
        }
        Ok(p)
    }

    /// Parse `name` as an organization-assignable built-in, legacy alias, or
    /// custom profile slug (refuses `acp-session` and hub-owner-only `operator`).
    pub fn parse_org_assignable_id(name: &str) -> Result<ProfileId, String> {
        let p = Self::parse_assignable_id(name)?;
        if !p.org_assignable() {
            return Err(format!(
                "profile {p} is reserved for hub owners and cannot be assigned to an organization"
            ));
        }
        Ok(p)
    }

    /// The legacy alias of this profile, if it had another name.
    pub fn legacy_alias(&self) -> Option<&'static str> {
        Self::LEGACY_ALIASES.iter().find(|(_, p)| p == self).map(|(n, _)| *n)
    }

    /// The current name for `name` when it is a built-in profile name or a
    /// legacy alias, else `None`.
    pub fn canonical_name(name: &str) -> Option<&'static str> {
        name.parse::<Profile>().ok().map(|p| match p {
            Profile::Developer => "developer",
            Profile::Lead => "lead",
            Profile::Approver => "approver",
            Profile::Reviewer => "reviewer",
            Profile::Coordinator => "coordinator",
            Profile::Operator => "operator",
            Profile::Research => "research",
            Profile::Public => "public",
            Profile::RemoteAssistant => "remote-assistant",
            Profile::RemoteVaultCurator => "remote-vault-curator",
            Profile::AcpSession => "acp-session",
            Profile::Custom(_) => unreachable!(),
        })
    }

    /// Declarative built-in constraints for the 11 compiled defaults
    /// (`docs/profiles.md` §3).
    pub fn builtin_constraints(&self) -> ProfileConstraints {
        match self {
            Profile::RemoteVaultCurator => ProfileConstraints {
                vault_write_scope: VaultWriteScope::CuratedOnly,
                ..ProfileConstraints::default()
            },
            Profile::Research => {
                ProfileConstraints { vault_ingest_mark: false, ..ProfileConstraints::default() }
            }
            Profile::Reviewer => {
                ProfileConstraints { task_edit_other_claims: false, ..ProfileConstraints::default() }
            }
            _ => ProfileConstraints::default(),
        }
    }

    /// Whether the compiled built-in profile exposes `tool`.
    /// Custom profiles fail closed here — resolve them through [`ProfileCatalog`].
    pub fn allows_tool(&self, tool: &str) -> bool {
        let s = &*SETS;
        match self {
            Profile::Coordinator => true,
            Profile::Developer => !s.developer_denied.contains(tool),
            Profile::Lead => s.lead_extra.contains(tool) || !s.developer_denied.contains(tool),
            Profile::Approver => s.approver_extra.contains(tool) || Profile::Lead.allows_tool(tool),
            Profile::Reviewer => tool != "crew_intervene" && !s.reviewer_denied.contains(tool),
            Profile::Operator => s.operator_allowed.contains(tool),
            Profile::Research => s.research_allowed.contains(tool),
            Profile::Public => s.public_allowed.contains(tool),
            Profile::RemoteAssistant => s.remote_assistant_allowed.contains(tool),
            Profile::RemoteVaultCurator => s.remote_vault_curator_allowed.contains(tool),
            // A session credential for one claimed ACP node item: a fixed
            // read/report set, narrowed further by the credential's grant.
            Profile::AcpSession => s.acp_session_allowed.contains(tool),
            Profile::Custom(_) => false,
        }
    }

    /// Whether the compiled built-in profile may run `action` of a consolidated
    /// `*_manage` tool. Custom profiles fail closed here — resolve them through
    /// [`ProfileCatalog`].
    pub fn allows_action(&self, tool: &str, action: &str) -> bool {
        if !self.allows_tool(tool) {
            return false;
        }
        let s = &*SETS;
        match self {
            Profile::Research => s.research_actions.contains(action),
            // No consolidated manager is in the set; `task_comment`'s
            // actions are scoped to the bound task by the session grant.
            Profile::AcpSession => true,
            Profile::RemoteAssistant | Profile::RemoteVaultCurator => {
                s.remote_assistant_actions.contains(action)
            }
            Profile::Public => false,
            Profile::Operator => {
                !(tool == "coordination_manage" && OPERATOR_DENIED_COORD_ACTIONS.contains(&action))
            }
            Profile::Custom(_) => false,
            _ => true,
        }
    }

    /// Whether the compiled built-in profile may run, through a consolidated
    /// `*_manage` tool it may call, an action whose handler is the standalone
    /// tool `tool`. Custom profiles fail closed here — resolve them through
    /// [`ProfileCatalog`].
    pub fn allows_routed(&self, tool: &str) -> bool {
        if self.allows_tool(tool) {
            return true;
        }
        let s = &*SETS;
        match self {
            Profile::Research => s.research_actions.contains(tool),
            Profile::RemoteAssistant | Profile::RemoteVaultCurator => {
                s.remote_assistant_actions.contains(tool)
            }
            _ => false,
        }
    }

    /// Legacy tool names superseded by a consolidated manager. Hidden from
    /// profile-filtered listings, still callable by unfiltered local clients.
    pub fn is_legacy_alias(tool: &str) -> bool {
        SETS.consolidated_legacy.contains(tool)
    }

    /// Every tool-name list in the profile table, keyed as in `profiles.json`.
    /// For consistency checks against the tool registry.
    pub fn tool_lists() -> Vec<(&'static str, &'static BTreeSet<String>)> {
        let s = &*SETS;
        vec![
            ("DEVELOPER_DENIED_TOOLS", &s.developer_denied),
            ("LEAD_EXTRA_TOOLS", &s.lead_extra),
            ("APPROVER_EXTRA_TOOLS", &s.approver_extra),
            ("REVIEWER_DENIED_TOOLS", &s.reviewer_denied),
            ("RESEARCH_ALLOWED_TOOLS", &s.research_allowed),
            ("OPERATOR_ALLOWED_TOOLS", &s.operator_allowed),
            ("PUBLIC_ALLOWED_TOOLS", &s.public_allowed),
            ("REMOTE_ASSISTANT_ALLOWED_TOOLS", &s.remote_assistant_allowed),
            ("REMOTE_VAULT_CURATOR_ALLOWED_TOOLS", &s.remote_vault_curator_allowed),
            ("ACP_SESSION_ALLOWED_TOOLS", &s.acp_session_allowed),
        ]
    }

    /// Every action-name list in the profile table, keyed as in `profiles.json`.
    pub fn action_lists() -> Vec<(&'static str, &'static BTreeSet<String>)> {
        let s = &*SETS;
        vec![
            ("RESEARCH_ALLOWED_ACTIONS", &s.research_actions),
            ("REMOTE_ASSISTANT_ALLOWED_ACTIONS", &s.remote_assistant_actions),
        ]
    }

    /// The `CONSOLIDATED_LEGACY_TOOLS` list.
    pub fn consolidated_legacy_tools() -> &'static BTreeSet<String> {
        &SETS.consolidated_legacy
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Profile {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Profile::ALL
            .into_iter()
            .find(|p| p.as_str() == s)
            .or_else(|| Profile::LEGACY_ALIASES.iter().find(|(n, _)| *n == s).map(|(_, p)| p.clone()))
            .ok_or_else(|| format!("unknown profile {s:?}"))
    }
}

// ---------------------------------------------------------------------------
// Declarative profile definitions & catalog (`docs/profiles.md`, #2743 Slice 1)

/// Base tool selection mode for a standalone `[profile_definitions.<name>]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileMode {
    AllowList,
    DenyList,
    AllowAll,
}

/// Declarative vault write confinement (`docs/profiles.md` §3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultWriteScope {
    CuratedOnly,
    #[default]
    Unrestricted,
}

/// Partial constraints patch accepted in TOML (`[profile_definitions.<name>.constraints]`);
/// omitted fields inherit from the parent under `extends` (or default when standalone).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileConstraintsPatch {
    #[serde(default)]
    pub vault_write_scope: Option<VaultWriteScope>,
    #[serde(default)]
    pub vault_ingest_mark: Option<bool>,
    #[serde(default)]
    pub task_edit_other_claims: Option<bool>,
    #[serde(default)]
    pub read_only_only: Option<bool>,
}

/// Resolved declarative behavioral constraints on a [`ResolvedProfile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileConstraints {
    pub vault_write_scope: VaultWriteScope,
    pub vault_ingest_mark: bool,
    pub task_edit_other_claims: bool,
    pub read_only_only: bool,
}

impl Default for ProfileConstraints {
    fn default() -> Self {
        Self {
            vault_write_scope: VaultWriteScope::Unrestricted,
            vault_ingest_mark: true,
            task_edit_other_claims: true,
            read_only_only: false,
        }
    }
}

impl ProfileConstraints {
    fn apply_patch(self, patch: &ProfileConstraintsPatch) -> Self {
        Self {
            vault_write_scope: patch.vault_write_scope.unwrap_or(self.vault_write_scope),
            vault_ingest_mark: patch.vault_ingest_mark.unwrap_or(self.vault_ingest_mark),
            task_edit_other_claims: patch.task_edit_other_claims.unwrap_or(self.task_edit_other_claims),
            read_only_only: patch.read_only_only.unwrap_or(self.read_only_only),
        }
    }

    fn stricter(a: Self, b: Self) -> Self {
        Self {
            vault_write_scope: if a.vault_write_scope == VaultWriteScope::CuratedOnly
                || b.vault_write_scope == VaultWriteScope::CuratedOnly
            {
                VaultWriteScope::CuratedOnly
            } else {
                VaultWriteScope::Unrestricted
            },
            vault_ingest_mark: a.vault_ingest_mark && b.vault_ingest_mark,
            task_edit_other_claims: a.task_edit_other_claims && b.task_edit_other_claims,
            read_only_only: a.read_only_only || b.read_only_only,
        }
    }

    fn looser(a: Self, b: Self) -> Self {
        Self {
            vault_write_scope: if a.vault_write_scope == VaultWriteScope::Unrestricted
                || b.vault_write_scope == VaultWriteScope::Unrestricted
            {
                VaultWriteScope::Unrestricted
            } else {
                VaultWriteScope::CuratedOnly
            },
            vault_ingest_mark: a.vault_ingest_mark || b.vault_ingest_mark,
            task_edit_other_claims: a.task_edit_other_claims || b.task_edit_other_claims,
            read_only_only: a.read_only_only && b.read_only_only,
        }
    }

    fn strictest_empty() -> Self {
        Self {
            vault_write_scope: VaultWriteScope::CuratedOnly,
            vault_ingest_mark: false,
            task_edit_other_claims: false,
            read_only_only: true,
        }
    }

    fn is_unrestricted(&self) -> bool {
        self.vault_write_scope == VaultWriteScope::Unrestricted
            && self.vault_ingest_mark
            && self.task_edit_other_claims
            && !self.read_only_only
    }
}

/// Declarative user-defined session profile (`[profile_definitions.<name>]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileDef {
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub extends: Option<String>,
    #[serde(default)]
    pub mode: Option<ProfileMode>,
    #[serde(default)]
    pub allow_tools: Vec<String>,
    #[serde(default)]
    pub deny_tools: Vec<String>,
    #[serde(default)]
    pub allow_actions: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub constraints: ProfileConstraintsPatch,
}

/// Pure-data specification of one consolidated `*_manage` tool, built from
/// `ua_tools::routes::MANAGERS` so `ua-core` stays independent of `ua-tools`.
#[derive(Debug, Clone, Default)]
pub struct ManagerSpec {
    /// All non-`Refused` canonical action names accepted by this manager.
    pub canonical_actions: BTreeSet<String>,
    /// Mapping from any accepted raw action spelling / alias (including legacy
    /// names like `plan_create` or `list`) to its canonical action name.
    pub spelling_to_canonical: BTreeMap<String, String>,
    /// Optional standalone tool routed to by each canonical action.
    pub canonical_to_standalone: BTreeMap<String, String>,
}

impl ManagerSpec {
    pub fn resolve_action(&self, raw: &str) -> Option<&str> {
        let trimmed = raw.trim();
        if let Some(c) = self.spelling_to_canonical.get(trimmed) {
            return Some(c.as_str());
        }
        let lower = trimmed.to_ascii_lowercase();
        if let Some(c) = self.spelling_to_canonical.get(&lower) {
            return Some(c.as_str());
        }
        if self.canonical_actions.contains(trimmed) {
            return Some(self.canonical_actions.get(trimmed).unwrap().as_str());
        }
        if self.canonical_actions.contains(&lower) {
            return Some(self.canonical_actions.get(&lower).unwrap().as_str());
        }
        None
    }
}

/// Compiled tool registry universe supplied to [`ProfileCatalog::compile`].
#[derive(Debug, Clone, Default)]
pub struct ToolUniverse {
    pub registered_tools: BTreeSet<String>,
    pub compiled_out_tools: BTreeSet<String>,
    pub read_only_tools: BTreeSet<String>,
    pub vault_tools: BTreeSet<String>,
    pub managers: BTreeMap<String, ManagerSpec>,
}

impl ToolUniverse {
    pub fn knows_tool(&self, name: &str) -> bool {
        self.registered_tools.contains(name) || self.compiled_out_tools.contains(name)
    }
}

/// Immutable compiled capability set for one session profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedProfile {
    pub id: ProfileId,
    pub description: Option<String>,
    pub builtin: bool,
    /// Exact set of registered tools exposed to this profile.
    pub effective_tools: BTreeSet<String>,
    /// For every consolidated manager tool in `effective_tools`, the exact set
    /// of allowed canonical action names.
    pub manager_actions: BTreeMap<String, BTreeSet<String>>,
    /// Standalone tools reachable via allowed `(manager, action)` routes.
    pub routed_standalone: BTreeSet<String>,
    /// Resolved declarative behavioral constraints.
    pub constraints: ProfileConstraints,
}

impl ResolvedProfile {
    pub fn allows_tool(&self, tool: &str) -> bool {
        self.effective_tools.contains(tool)
    }

    /// Return a cloned ephemeral profile with one extra standalone tool allowed
    /// (task `#3457`: narrow `approval_resolve`-only capability for non-owner
    /// approvers without widening to any other tool or manager action).
    pub fn with_extra_tool(&self, tool: &str) -> Self {
        let mut out = self.clone();
        out.effective_tools.insert(tool.to_string());
        out
    }

    pub fn allows_action(&self, tool: &str, action: &str, universe: &ToolUniverse) -> bool {
        if !self.allows_tool(tool) {
            return false;
        }
        let Some(spec) = universe.managers.get(tool) else {
            return true;
        };
        let Some(allowed) = self.manager_actions.get(tool) else {
            return false;
        };
        if let Some(canon) = spec.resolve_action(action) {
            return allowed.contains(canon);
        }
        // Unknown action name on a manager tool: if the profile grants every
        // canonical action on this manager, let the tool handler report
        // `invalid_argument` instead of turning bad input into `denied`.
        spec.canonical_actions.is_subset(allowed)
    }

    pub fn allows_routed(&self, standalone: &str) -> bool {
        self.allows_tool(standalone) || self.routed_standalone.contains(standalone)
    }

    /// True iff this profile exposes every registered tool with unrestricted
    /// manager actions and unrestricted constraints (replacing literal
    /// `profile == Profile::Coordinator` checks).
    pub fn is_unrestricted(&self, universe: &ToolUniverse) -> bool {
        if !self.constraints.is_unrestricted() {
            return false;
        }
        if !universe.registered_tools.is_subset(&self.effective_tools) {
            return false;
        }
        for (mgr, spec) in &universe.managers {
            // A manager this build compiled out is nobody's to grant.
            if !universe.registered_tools.contains(mgr) {
                continue;
            }
            let Some(allowed) = self.manager_actions.get(mgr) else {
                return false;
            };
            if !spec.canonical_actions.is_subset(allowed) {
                return false;
            }
        }
        true
    }

    /// Exact capability subset containment (`self ⊆ ceiling`, `docs/profiles.md` §2.2):
    /// tools, per-manager canonical actions, and tool-relevant constraints.
    pub fn is_subset_of(&self, ceiling: &ResolvedProfile, universe: &ToolUniverse) -> bool {
        if !self.effective_tools.is_subset(&ceiling.effective_tools) {
            return false;
        }
        for (mgr, self_actions) in &self.manager_actions {
            let Some(ceil_actions) = ceiling.manager_actions.get(mgr) else {
                return false;
            };
            if !self_actions.is_subset(ceil_actions) {
                return false;
            }
        }
        if !self.routed_standalone.iter().all(|s| ceiling.allows_routed(s)) {
            return false;
        }
        // Tool-relevance-aware constraint containment: a constraint on `ceiling`
        // restricts `self` whenever `self` can reach a tool governed by it.
        if ceiling.constraints.vault_write_scope == VaultWriteScope::CuratedOnly
            && self.effective_tools.iter().any(|t| universe.vault_tools.contains(t))
            && self.constraints.vault_write_scope != VaultWriteScope::CuratedOnly
        {
            return false;
        }
        if !ceiling.constraints.vault_ingest_mark
            && self.allows_tool("vault_ingest_status")
            && self.constraints.vault_ingest_mark
        {
            return false;
        }
        if !ceiling.constraints.task_edit_other_claims
            && self.allows_tool("task_update")
            && self.constraints.task_edit_other_claims
        {
            return false;
        }
        if ceiling.constraints.read_only_only
            && self.effective_tools.iter().any(|t| !universe.read_only_tools.contains(t))
        {
            return false;
        }
        true
    }

    /// Capability intersection (`self ∩ other`) used when an activated profile
    /// and a policy overlay are incomparable subsets of the caller's default:
    /// guarantees the resulting ceiling never widens past either profile.
    pub fn intersect(&self, other: &ResolvedProfile, universe: &ToolUniverse) -> ResolvedProfile {
        let effective_tools: BTreeSet<String> =
            self.effective_tools.intersection(&other.effective_tools).cloned().collect();
        let mut manager_actions = BTreeMap::new();
        for mgr in effective_tools.iter().filter(|t| universe.managers.contains_key(t.as_str())) {
            let a = self.manager_actions.get(mgr);
            let b = other.manager_actions.get(mgr);
            let inter = match (a, b) {
                (Some(sa), Some(sb)) => sa.intersection(sb).cloned().collect(),
                _ => BTreeSet::new(),
            };
            manager_actions.insert(mgr.clone(), inter);
        }
        let routed_standalone: BTreeSet<String> = self
            .effective_tools
            .iter()
            .chain(self.routed_standalone.iter())
            .filter(|s| other.allows_routed(s) && !effective_tools.contains(*s))
            .cloned()
            .collect();
        for (mgr, acts) in &mut manager_actions {
            if let Some(spec) = universe.managers.get(mgr) {
                acts.retain(|canon| {
                    spec.canonical_to_standalone
                        .get(canon)
                        .is_none_or(|s| effective_tools.contains(s) || routed_standalone.contains(s))
                });
            }
        }
        ResolvedProfile {
            id: self.id.clone(),
            description: self.description.clone(),
            builtin: false,
            effective_tools,
            manager_actions,
            routed_standalone,
            constraints: ProfileConstraints::stricter(self.constraints, other.constraints),
        }
    }

    /// Explicit capability union (`⋃ profiles`, loosest constraints) used to
    /// build a non-default organization's upper-bound ceiling from its allowed
    /// non-coordinator built-in profiles (`docs/profiles.md` §5, `#2743` S2).
    /// When `profiles` is empty, returns an empty, maximally strict ceiling.
    pub fn union(profiles: &[&ResolvedProfile], universe: &ToolUniverse) -> ResolvedProfile {
        let mut effective_tools = BTreeSet::new();
        let mut manager_actions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut routed_standalone = BTreeSet::new();
        let mut constraints = ProfileConstraints::strictest_empty();

        for p in profiles {
            effective_tools.extend(p.effective_tools.iter().cloned());
            for (mgr, acts) in &p.manager_actions {
                if universe.managers.contains_key(mgr.as_str()) {
                    manager_actions.entry(mgr.clone()).or_default().extend(acts.iter().cloned());
                }
            }
            routed_standalone.extend(p.routed_standalone.iter().cloned());
            constraints = ProfileConstraints::looser(constraints, p.constraints);
        }
        routed_standalone.retain(|s| !effective_tools.contains(s));
        manager_actions.retain(|mgr, _| effective_tools.contains(mgr));

        ResolvedProfile {
            id: Profile::Custom("org-ceiling".into()),
            description: None,
            builtin: false,
            effective_tools,
            manager_actions,
            routed_standalone,
            constraints,
        }
    }

    /// Semantic diff between `before` and `after` effective profiles for
    /// human approval review (`ApprovalRow::display`): exact tools added/removed,
    /// per-manager actions added/removed, and declarative constraint changes.
    pub fn diff(before: Option<&ResolvedProfile>, after: Option<&ResolvedProfile>) -> ProfileDiff {
        let empty_tools = BTreeSet::new();
        let empty_actions = BTreeMap::new();
        let b_tools = before.map(|p| &p.effective_tools).unwrap_or(&empty_tools);
        let a_tools = after.map(|p| &p.effective_tools).unwrap_or(&empty_tools);
        let tools_added: Vec<String> = a_tools.difference(b_tools).cloned().collect();
        let tools_removed: Vec<String> = b_tools.difference(a_tools).cloned().collect();

        let b_mgrs = before.map(|p| &p.manager_actions).unwrap_or(&empty_actions);
        let a_mgrs = after.map(|p| &p.manager_actions).unwrap_or(&empty_actions);
        let mut all_mgrs: BTreeSet<&String> = BTreeSet::new();
        all_mgrs.extend(b_mgrs.keys());
        all_mgrs.extend(a_mgrs.keys());
        let mut actions_added: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut actions_removed: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for mgr in all_mgrs {
            let b_acts = b_mgrs.get(mgr).unwrap_or(&empty_tools);
            let a_acts = a_mgrs.get(mgr).unwrap_or(&empty_tools);
            let add: Vec<String> = a_acts.difference(b_acts).cloned().collect();
            let rem: Vec<String> = b_acts.difference(a_acts).cloned().collect();
            if !add.is_empty() {
                actions_added.insert(mgr.clone(), add);
            }
            if !rem.is_empty() {
                actions_removed.insert(mgr.clone(), rem);
            }
        }

        let mut constraint_changes = Vec::new();
        match (before, after) {
            (Some(b), Some(a)) => {
                if b.constraints.vault_write_scope != a.constraints.vault_write_scope {
                    constraint_changes.push(ConstraintDiff {
                        field: "vault_write_scope".into(),
                        before: Some(format!("{:?}", b.constraints.vault_write_scope)),
                        after: Some(format!("{:?}", a.constraints.vault_write_scope)),
                    });
                }
                if b.constraints.vault_ingest_mark != a.constraints.vault_ingest_mark {
                    constraint_changes.push(ConstraintDiff {
                        field: "vault_ingest_mark".into(),
                        before: Some(b.constraints.vault_ingest_mark.to_string()),
                        after: Some(a.constraints.vault_ingest_mark.to_string()),
                    });
                }
                if b.constraints.task_edit_other_claims != a.constraints.task_edit_other_claims {
                    constraint_changes.push(ConstraintDiff {
                        field: "task_edit_other_claims".into(),
                        before: Some(b.constraints.task_edit_other_claims.to_string()),
                        after: Some(a.constraints.task_edit_other_claims.to_string()),
                    });
                }
                if b.constraints.read_only_only != a.constraints.read_only_only {
                    constraint_changes.push(ConstraintDiff {
                        field: "read_only_only".into(),
                        before: Some(b.constraints.read_only_only.to_string()),
                        after: Some(a.constraints.read_only_only.to_string()),
                    });
                }
            }
            (None, Some(a)) => {
                constraint_changes.push(ConstraintDiff {
                    field: "vault_write_scope".into(),
                    before: None,
                    after: Some(format!("{:?}", a.constraints.vault_write_scope)),
                });
                constraint_changes.push(ConstraintDiff {
                    field: "vault_ingest_mark".into(),
                    before: None,
                    after: Some(a.constraints.vault_ingest_mark.to_string()),
                });
                constraint_changes.push(ConstraintDiff {
                    field: "task_edit_other_claims".into(),
                    before: None,
                    after: Some(a.constraints.task_edit_other_claims.to_string()),
                });
                constraint_changes.push(ConstraintDiff {
                    field: "read_only_only".into(),
                    before: None,
                    after: Some(a.constraints.read_only_only.to_string()),
                });
            }
            (Some(b), None) => {
                constraint_changes.push(ConstraintDiff {
                    field: "vault_write_scope".into(),
                    before: Some(format!("{:?}", b.constraints.vault_write_scope)),
                    after: None,
                });
                constraint_changes.push(ConstraintDiff {
                    field: "vault_ingest_mark".into(),
                    before: Some(b.constraints.vault_ingest_mark.to_string()),
                    after: None,
                });
                constraint_changes.push(ConstraintDiff {
                    field: "task_edit_other_claims".into(),
                    before: Some(b.constraints.task_edit_other_claims.to_string()),
                    after: None,
                });
                constraint_changes.push(ConstraintDiff {
                    field: "read_only_only".into(),
                    before: Some(b.constraints.read_only_only.to_string()),
                    after: None,
                });
            }
            (None, None) => {}
        }

        ProfileDiff { tools_added, tools_removed, actions_added, actions_removed, constraint_changes }
    }
}

/// One changed behavioral constraint in [`ProfileDiff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConstraintDiff {
    pub field: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

/// Semantic capability diff between two [`ResolvedProfile`] snapshots.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileDiff {
    pub tools_added: Vec<String>,
    pub tools_removed: Vec<String>,
    pub actions_added: BTreeMap<String, Vec<String>>,
    pub actions_removed: BTreeMap<String, Vec<String>>,
    pub constraint_changes: Vec<ConstraintDiff>,
}

impl ProfileDiff {
    pub fn is_empty(&self) -> bool {
        self.tools_added.is_empty()
            && self.tools_removed.is_empty()
            && self.actions_added.is_empty()
            && self.actions_removed.is_empty()
            && self.constraint_changes.is_empty()
    }

    /// Append human-readable `+ ` / `- ` lines for the approval inbox UI.
    pub fn render_lines(&self, out: &mut Vec<String>) {
        for tool in &self.tools_added {
            out.push(format!("+ tool: {tool}"));
        }
        for tool in &self.tools_removed {
            out.push(format!("- tool: {tool}"));
        }
        for (mgr, acts) in &self.actions_added {
            for act in acts {
                out.push(format!("+ action: {mgr}.{act}"));
            }
        }
        for (mgr, acts) in &self.actions_removed {
            for act in acts {
                out.push(format!("- action: {mgr}.{act}"));
            }
        }
        for c in &self.constraint_changes {
            if let Some(before) = &c.before {
                out.push(format!("- constraint: {} = {before}", c.field));
            }
            if let Some(after) = &c.after {
                out.push(format!("+ constraint: {} = {after}", c.field));
            }
        }
    }
}

fn compile_builtin(p: &Profile, universe: &ToolUniverse) -> ResolvedProfile {
    let effective_tools: BTreeSet<String> =
        universe.registered_tools.iter().filter(|t| p.allows_tool(t)).cloned().collect();
    let mut manager_actions = BTreeMap::new();
    for (mgr, spec) in &universe.managers {
        if !effective_tools.contains(mgr) {
            continue;
        }
        let mut allowed = BTreeSet::new();
        for canon in &spec.canonical_actions {
            if p.allows_action(mgr, canon) {
                allowed.insert(canon.clone());
            }
        }
        // Built-in allow-list action tables (`profiles.json`) also name raw
        // spellings such as `plan_create` or `agent_list`; map them to canonical.
        for (spelling, canon) in &spec.spelling_to_canonical {
            if p.allows_action(mgr, spelling) {
                allowed.insert(canon.clone());
            }
        }
        // Drop any canonical action whose routed standalone target is refused
        // by `p.allows_routed` (e.g., `operator` on `coordination_manage`).
        allowed.retain(|canon| {
            spec.canonical_to_standalone.get(canon).is_none_or(|standalone| p.allows_routed(standalone))
        });
        manager_actions.insert(mgr.clone(), allowed);
    }
    // Preserve exact built-in `allows_routed` semantics: a standalone target
    // not already in `effective_tools` is routed-allowed ONLY when the built-in
    // profile explicitly grants it (e.g., `research` / `remote-*` action lists),
    // never merely because the manager tool is visible (e.g., `operator`).
    let mut routed_standalone = BTreeSet::new();
    for spec in universe.managers.values() {
        for standalone in spec.canonical_to_standalone.values() {
            if !effective_tools.contains(standalone) && p.allows_routed(standalone) {
                routed_standalone.insert(standalone.clone());
            }
        }
    }
    ResolvedProfile {
        id: p.clone(),
        description: None,
        builtin: true,
        effective_tools,
        manager_actions,
        routed_standalone,
        constraints: p.builtin_constraints(),
    }
}

const MAX_EXTENDS_DEPTH: usize = 4;

/// Compiled catalog of all built-in + deployment-defined (and optional
/// organization-scoped) session profiles.
///
/// `builtins` holds the 10 untouched compiled built-ins; `config_defs` holds
/// the default organization's `[profile_definitions]` from `config.toml`;
/// `profiles` holds the resolved view for `org_id` (or the default
/// organization when `org_id` is `None`). Any request for another
/// organization fails closed to `builtins` (`docs/profiles.md` §5, §8).
#[derive(Debug, Clone)]
pub struct ProfileCatalog {
    universe: ToolUniverse,
    builtins: BTreeMap<String, ResolvedProfile>,
    config_defs: BTreeMap<String, ProfileDef>,
    org_id: Option<String>,
    profiles: BTreeMap<String, ResolvedProfile>,
}

impl ProfileCatalog {
    /// Syntax, grammar, reservation, and inheritance-DAG validation that can
    /// run inside `Config::check_profiles` before the tool registry exists.
    pub fn check_definitions_syntax(defs: &BTreeMap<String, ProfileDef>) -> Result<(), String> {
        for (name, def) in defs {
            Profile::validate_slug(name)?;
            if name == "acp-session" {
                return Err(
                    "profile_definitions.acp-session: 'acp-session' is reserved for session credentials and cannot be defined or overridden".into()
                );
            }
            if Profile::is_legacy_alias_name(name) {
                return Err(format!(
                    "profile_definitions.{name}: {name:?} is a reserved legacy alias and cannot be defined as a custom profile"
                ));
            }
            match (&def.extends, def.mode) {
                (Some(_), Some(_)) => {
                    return Err(format!("profile_definitions.{name}: cannot set both 'extends' and 'mode'"));
                }
                (None, None) => {
                    return Err(format!("profile_definitions.{name}: must set either 'extends' or 'mode'"));
                }
                (None, Some(ProfileMode::AllowAll)) => {
                    if !def.allow_tools.is_empty() {
                        return Err(format!(
                            "profile_definitions.{name}: mode = 'allow_all' cannot set 'allow_tools'"
                        ));
                    }
                    if def.constraints.read_only_only == Some(true) {
                        return Err(format!(
                            "profile_definitions.{name}: mode = 'allow_all' conflicts with constraints.read_only_only = true"
                        ));
                    }
                }
                (None, Some(ProfileMode::DenyList)) if !def.allow_tools.is_empty() => {
                    return Err(format!(
                        "profile_definitions.{name}: mode = 'deny_list' cannot set 'allow_tools'"
                    ));
                }
                _ => {}
            }
            if let Some(parent) = &def.extends {
                if parent == "acp-session" {
                    return Err(format!(
                        "profile_definitions.{name}: cannot extend reserved profile 'acp-session'"
                    ));
                }
                if Profile::is_legacy_alias_name(parent) {
                    return Err(format!(
                        "profile_definitions.{name}: extends = {parent:?} uses a legacy alias; use the current profile name"
                    ));
                }
                let is_builtin = Profile::ALL.iter().any(|p| p.as_str() == parent);
                if !is_builtin && !defs.contains_key(parent) {
                    return Err(format!("profile_definitions.{name}: extends unknown profile {parent:?}"));
                }
            }
        }
        // Cycle & max-depth check across `extends` chains.
        for name in defs.keys() {
            let mut visited = BTreeSet::new();
            visited.insert(name.as_str());
            let mut cur = name.as_str();
            let mut depth = 0usize;
            while let Some(parent) = defs.get(cur).and_then(|d| d.extends.as_deref()) {
                depth += 1;
                if depth > MAX_EXTENDS_DEPTH {
                    return Err(format!(
                        "profile_definitions.{name}: inheritance depth exceeds maximum of {MAX_EXTENDS_DEPTH}"
                    ));
                }
                // A built-in override extending its own name inherits directly
                // from the compiled built-in default and terminates.
                let is_builtin = Profile::ALL.iter().any(|p| p.as_str() == parent);
                if parent == cur && is_builtin {
                    break;
                }
                if !visited.insert(parent) {
                    return Err(format!(
                        "profile_definitions.{name}: cyclic 'extends' chain involving {parent:?}"
                    ));
                }
                // Extending a built-in terminates unless that built-in is itself overridden.
                if !defs.contains_key(parent) {
                    break;
                }
                cur = parent;
            }
        }
        Ok(())
    }

    /// Compile all 11 built-in profiles plus `[profile_definitions.<name>]`
    /// validated strictly against `universe` (fail closed on unknown tools,
    /// unknown actions, `read_only_only` violations, cycles, or reserved names).
    pub fn compile(defs: &BTreeMap<String, ProfileDef>, universe: ToolUniverse) -> Result<Self, String> {
        Self::check_definitions_syntax(defs)?;

        let mut builtins: BTreeMap<String, ResolvedProfile> = BTreeMap::new();
        let mut builtin_compiled_out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for p in Profile::ALL {
            builtins.insert(p.as_str().to_string(), compile_builtin(&p, &universe));
            let co: BTreeSet<String> =
                universe.compiled_out_tools.iter().filter(|t| p.allows_tool(t)).cloned().collect();
            builtin_compiled_out.insert(p.as_str().to_string(), co);
        }

        // Validate tool names up front on every definition.
        for (name, def) in defs {
            let unknown_allow: Vec<&str> =
                def.allow_tools.iter().map(String::as_str).filter(|t| !universe.knows_tool(t)).collect();
            if !unknown_allow.is_empty() {
                return Err(format!(
                    "profile_definitions.{name}: unknown tool(s) in allow_tools: {}",
                    unknown_allow.join(", ")
                ));
            }
            let unknown_deny: Vec<&str> =
                def.deny_tools.iter().map(String::as_str).filter(|t| !universe.knows_tool(t)).collect();
            if !unknown_deny.is_empty() {
                return Err(format!(
                    "profile_definitions.{name}: unknown tool(s) in deny_tools: {}",
                    unknown_deny.join(", ")
                ));
            }
        }

        // Topological resolution of all custom / overridden definitions.
        let mut resolved_custom: BTreeMap<String, ResolvedProfile> = BTreeMap::new();
        let mut custom_compiled_out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut remaining: Vec<String> = defs.keys().cloned().collect();
        while !remaining.is_empty() {
            let before = remaining.len();
            let mut next_remaining = Vec::new();
            for name in remaining {
                let def = &defs[&name];
                let self_builtin =
                    def.extends.as_deref() == Some(name.as_str()) && builtins.contains_key(&name);
                if let Some(parent) = def.extends.as_deref()
                    && !self_builtin
                    && defs.contains_key(parent)
                    && !resolved_custom.contains_key(parent)
                {
                    next_remaining.push(name);
                    continue;
                }
                let base_opt = def.extends.as_deref().map(|parent| {
                    if self_builtin {
                        (
                            builtins.get(parent).expect("self built-in verified above"),
                            builtin_compiled_out.get(parent).expect("self built-in verified above"),
                        )
                    } else {
                        (
                            resolved_custom
                                .get(parent)
                                .or_else(|| builtins.get(parent))
                                .expect("parent verified in check_definitions_syntax"),
                            custom_compiled_out
                                .get(parent)
                                .or_else(|| builtin_compiled_out.get(parent))
                                .expect("parent verified in check_definitions_syntax"),
                        )
                    }
                });
                let (compiled, co) = compile_custom_def(
                    &name,
                    def,
                    base_opt.map(|(p, _)| p),
                    base_opt.map(|(_, c)| c),
                    &universe,
                )?;
                resolved_custom.insert(name.clone(), compiled);
                custom_compiled_out.insert(name, co);
            }
            if next_remaining.len() == before {
                return Err("profile_definitions: could not resolve cyclic 'extends' graph".into());
            }
            remaining = next_remaining;
        }

        let mut profiles = builtins.clone();
        for (name, prof) in resolved_custom {
            profiles.insert(name, prof);
        }
        Ok(Self { universe, builtins, config_defs: defs.clone(), org_id: None, profiles })
    }

    pub fn universe(&self) -> &ToolUniverse {
        &self.universe
    }

    /// The hub's `config.toml` `[profile_definitions]` map (applies to the
    /// default organization only).
    pub fn config_defs(&self) -> &BTreeMap<String, ProfileDef> {
        &self.config_defs
    }

    /// Whether `name` is defined in `config.toml` `[profile_definitions]` and
    /// visible to `org_id` (only the default organization inherits `config.toml`
    /// profile definitions).
    pub fn has_config_def_for_org(&self, org_id: &str, name: &str) -> bool {
        org_id == crate::DEFAULT_ORG && self.config_defs.contains_key(name)
    }

    /// Explicit upper-bound ceiling for custom profiles in a non-default
    /// organization: the capability union of the organization's allowed
    /// built-in profiles **excluding `coordinator`, `operator`, and
    /// `acp-session`** (never `allow_all`; never a subtract-list, so newly
    /// added hub-only tools fail closed automatically).
    pub fn non_default_org_ceiling(&self, allowed_profiles: &[String]) -> ResolvedProfile {
        let mut caps: Vec<&ResolvedProfile> = Vec::new();
        for raw in allowed_profiles {
            let Ok(p) = raw.trim().parse::<Profile>() else { continue };
            if !p.is_non_default_ceiling_builtin() {
                continue;
            }
            if let Some(res) = self.builtins.get(p.as_str()) {
                caps.push(res);
            }
        }
        ResolvedProfile::union(&caps, &self.universe)
    }

    /// Validate and compile organization-scoped `org_profiles` definitions for
    /// `org_id` (`#2743` Slice 2).
    ///
    /// - Reserves BOTH `acp-session` and `operator` against `org_profiles`
    ///   (neither may be defined or extended in `org_profiles`).
    /// - For `default`: overlays `org_defs` on top of `config.toml`
    ///   `[profile_definitions]` on top of compiled built-ins (`org_profiles`
    ///   > `config.toml` > `profiles.json`).
    /// - For any non-default organization: compiles strictly on top of the
    ///   compiled built-ins (zero `config.toml` leakage), refuses `mode =
    ///   "allow_all"` and `extends = "coordinator"`, and enforces exact
    ///   capability subset containment against [`Self::non_default_org_ceiling`]
    ///   for every defined profile.
    pub fn validate_org_definitions(
        &self,
        org_id: &str,
        org_defs: &BTreeMap<String, ProfileDef>,
        allowed_profiles: &[String],
    ) -> Result<BTreeMap<String, ResolvedProfile>, String> {
        let is_default = org_id == crate::DEFAULT_ORG;
        for (name, def) in org_defs {
            Profile::validate_slug(name)?;
            if name == "acp-session" || name == "operator" {
                return Err(format!(
                    "org_profiles.{name}: {name:?} is reserved and cannot be defined or overridden in org_profiles"
                ));
            }
            if !is_default && name == "coordinator" {
                return Err(format!(
                    "org_profiles.{name}: non-default organizations cannot override 'coordinator' so org owners always retain a repair path"
                ));
            }
            if Profile::is_legacy_alias_name(name) {
                return Err(format!(
                    "org_profiles.{name}: {name:?} is a reserved legacy alias and cannot be defined"
                ));
            }
            if let Some(parent) = def.extends.as_deref() {
                if parent == "acp-session" || parent == "operator" {
                    return Err(format!("org_profiles.{name}: cannot extend reserved profile {parent:?}"));
                }
                if !is_default && parent == "coordinator" {
                    return Err(format!(
                        "org_profiles.{name}: non-default organizations cannot extend 'coordinator'"
                    ));
                }
            }
            if !is_default && def.mode == Some(ProfileMode::AllowAll) {
                return Err(format!(
                    "org_profiles.{name}: non-default organizations cannot use mode = 'allow_all'"
                ));
            }
        }

        if is_default {
            let mut merged = self.config_defs.clone();
            for (k, v) in org_defs {
                merged.insert(k.clone(), v.clone());
            }
            let compiled = Self::compile(&merged, self.universe.clone())?;
            return Ok(compiled.profiles);
        }

        let compiled = Self::compile(org_defs, self.universe.clone())?;
        let ceiling = self.non_default_org_ceiling(allowed_profiles);
        for name in org_defs.keys() {
            let Some(prof) = compiled.profiles.get(name) else {
                return Err(format!("org_profiles.{name}: failed to compile"));
            };
            if !prof.is_subset_of(&ceiling, &self.universe) {
                return Err(format!(
                    "org_profiles.{name}: exceeds organization ceiling (union of allowed non-coordinator built-in profiles)"
                ));
            }
        }
        Ok(compiled.profiles)
    }

    /// Validate and resolve a single `org_profiles` entry together with its
    /// ancestor chain (ignoring unrelated broken/corrupt rows).
    fn resolve_single_org_def(
        &self,
        org_id: &str,
        name: &str,
        org_defs: &BTreeMap<String, ProfileDef>,
        corrupt_names: &BTreeSet<String>,
        allowed_profiles: &[String],
    ) -> Result<ResolvedProfile, String> {
        if corrupt_names.contains(name) {
            return Err(format!("org_profiles.{name}: stored definition is corrupt"));
        }
        let Some(first) = org_defs.get(name) else {
            return Err(format!("org_profiles.{name}: definition not found"));
        };
        let is_default = org_id == crate::DEFAULT_ORG;
        let mut subset = BTreeMap::new();
        let mut visited = BTreeSet::new();
        let mut cur = name;
        let mut cur_def = first;
        let mut cur_in_org = true;
        let mut depth = 0usize;
        loop {
            if !visited.insert(cur) {
                return Err(format!("org_profiles.{name}: cyclic 'extends' chain involving {cur:?}"));
            }
            if cur_in_org {
                subset.insert(cur.to_string(), cur_def.clone());
            }
            match cur_def.extends.as_deref() {
                Some(parent) if corrupt_names.contains(parent) => {
                    return Err(format!("org_profiles.{name}: extends corrupt profile {parent:?}"));
                }
                Some(parent) if parent == cur => {
                    // Self-extension of a built-in (or invalid self-cycle for a custom
                    // profile, which `validate_org_definitions` rejects cleanly).
                    break;
                }
                Some(parent) => {
                    depth += 1;
                    if depth > MAX_EXTENDS_DEPTH {
                        return Err(format!(
                            "org_profiles.{name}: inheritance depth exceeds maximum of {MAX_EXTENDS_DEPTH}"
                        ));
                    }
                    if let Some(pdef) = org_defs.get(parent) {
                        cur = parent;
                        cur_def = pdef;
                        cur_in_org = true;
                    } else if is_default && let Some(cdef) = self.config_defs.get(parent) {
                        cur = parent;
                        cur_def = cdef;
                        cur_in_org = false;
                    } else {
                        break;
                    }
                }
                None => break,
            }
        }
        let sub_profiles = self.validate_org_definitions(org_id, &subset, allowed_profiles)?;
        sub_profiles.get(name).cloned().ok_or_else(|| format!("org_profiles.{name}: failed to resolve"))
    }

    /// Whether `config.toml` profile `name` transitively extends any profile in `failed`.
    fn config_def_extends_any(
        &self,
        name: &str,
        org_defs: &BTreeMap<String, ProfileDef>,
        failed: &BTreeSet<String>,
    ) -> bool {
        let mut visited = BTreeSet::new();
        let mut cur = name;
        let mut depth = 0usize;
        while visited.insert(cur) && depth <= MAX_EXTENDS_DEPTH {
            let def = org_defs.get(cur).or_else(|| self.config_defs.get(cur));
            let Some(parent) = def.and_then(|d| d.extends.as_deref()) else {
                return false;
            };
            if failed.contains(parent) {
                return true;
            }
            if parent == cur {
                return false;
            }
            cur = parent;
            depth += 1;
        }
        false
    }

    /// Validate a single-profile mutation (`put`, `rollback`, or `delete` of an
    /// override) against `org_id`'s current stored definitions.
    ///
    /// - When `proposed` is `Some(def)` (`put` or `rollback`), validates `target`
    ///   and its ancestor chain strictly under the post-change definitions (and
    ///   under `allowed_profiles` ceiling for non-default organizations).
    /// - For every other stored `org_profiles` row (and `config.toml` profile in
    ///   `default`) that **currently resolves** before the change, verifies it
    ///   still resolves after the change. Already broken unrelated rows do not
    ///   block repairing or deleting `target`.
    pub fn validate_org_profile_change(
        &self,
        org_id: &str,
        target: &str,
        proposed: Option<&ProfileDef>,
        current_defs: &BTreeMap<String, ProfileDef>,
        current_corrupt: &BTreeSet<String>,
        allowed_profiles: &[String],
    ) -> Result<(), String> {
        let is_default = org_id == crate::DEFAULT_ORG;
        let currently_valid: Vec<String> = current_defs
            .keys()
            .filter(|k| k.as_str() != target)
            .filter(|k| {
                self.resolve_single_org_def(org_id, k, current_defs, current_corrupt, allowed_profiles)
                    .is_ok()
            })
            .cloned()
            .collect();
        let before_cat = is_default
            .then(|| self.with_org_overlay(org_id, current_defs, current_corrupt, allowed_profiles));
        let currently_valid_config: Vec<String> = if let Some(ref cat) = before_cat {
            self.config_defs
                .keys()
                .filter(|k| {
                    k.as_str() != target
                        && !current_defs.contains_key(k.as_str())
                        && !current_corrupt.contains(k.as_str())
                        && cat.resolve_name_for_org(org_id, k).is_some()
                })
                .cloned()
                .collect()
        } else {
            Vec::new()
        };

        let mut after_defs = current_defs.clone();
        let mut after_corrupt = current_corrupt.clone();
        after_corrupt.remove(target);
        match proposed {
            Some(def) => {
                after_defs.insert(target.to_string(), def.clone());
                self.resolve_single_org_def(org_id, target, &after_defs, &after_corrupt, allowed_profiles)?;
            }
            None => {
                after_defs.remove(target);
            }
        }

        for other in &currently_valid {
            if let Err(e) =
                self.resolve_single_org_def(org_id, other, &after_defs, &after_corrupt, allowed_profiles)
            {
                return Err(format!("change to {target:?} breaks currently active profile {other:?}: {e}"));
            }
        }
        if !currently_valid_config.is_empty() {
            let after_cat = self.with_org_overlay(org_id, &after_defs, &after_corrupt, allowed_profiles);
            for cfg_name in &currently_valid_config {
                if after_cat.resolve_name_for_org(org_id, cfg_name).is_none() {
                    return Err(format!(
                        "change to {target:?} breaks currently active config profile {cfg_name:?}"
                    ));
                }
            }
        }
        Ok(())
    }

    /// Validate an `allowed_profiles` change for `org_id`.
    ///
    /// Refuses newly admitting a broken or over-ceiling custom profile, and for
    /// non-default organizations refuses narrowing the ceiling if any **currently
    /// resolving** `org_profiles` row would break. Already broken unrelated rows
    /// do not block updating `allowed_profiles`.
    pub fn validate_org_allowed_profiles_change(
        &self,
        org_id: &str,
        current_defs: &BTreeMap<String, ProfileDef>,
        current_corrupt: &BTreeSet<String>,
        old_allowed: &[String],
        new_allowed: &[String],
    ) -> Result<(), String> {
        for name in new_allowed {
            let newly_added = !old_allowed.iter().any(|p| p == name);
            if !newly_added {
                continue;
            }
            let is_builtin = Profile::parse_id(name).is_ok_and(|p| p.is_builtin());
            if !is_builtin && (current_defs.contains_key(name) || current_corrupt.contains(name)) {
                self.resolve_single_org_def(org_id, name, current_defs, current_corrupt, new_allowed)?;
            }
        }
        if org_id == crate::DEFAULT_ORG {
            return Ok(());
        }
        for name in current_defs.keys() {
            if self.resolve_single_org_def(org_id, name, current_defs, current_corrupt, old_allowed).is_ok() {
                self.resolve_single_org_def(org_id, name, current_defs, current_corrupt, new_allowed)?;
            }
        }
        Ok(())
    }

    /// Build a live runtime [`ProfileCatalog`] scoped to `org_id` by
    /// overlaying `org_defs`.
    ///
    /// **Fail-closed on any broken or corrupt override:** if a stored
    /// `org_profiles` row is unparseable (`corrupt_names`), fails validation,
    /// exceeds [`Self::non_default_org_ceiling`] after a built-in narrows, or
    /// transitively `extends` such a profile, that profile name is **removed**
    /// from the runtime catalog (even when it shadows a built-in or
    /// `config.toml` profile!) so access can never silently widen back to the
    /// built-in default. Unrelated valid profiles remain usable.
    pub fn with_org_overlay(
        &self,
        org_id: &str,
        org_defs: &BTreeMap<String, ProfileDef>,
        corrupt_names: &BTreeSet<String>,
        allowed_profiles: &[String],
    ) -> ProfileCatalog {
        self.with_org_overlay_checked(org_id, org_defs, corrupt_names, allowed_profiles).0
    }

    /// Like [`Self::with_org_overlay`], also returning an error string if the
    /// defensive joint-validation fallback ever fired (so callers with a
    /// structured logger can emit `tracing::error!`).
    pub fn with_org_overlay_checked(
        &self,
        org_id: &str,
        org_defs: &BTreeMap<String, ProfileDef>,
        corrupt_names: &BTreeSet<String>,
        allowed_profiles: &[String],
    ) -> (ProfileCatalog, Option<String>) {
        if org_defs.is_empty() && corrupt_names.is_empty() {
            return (
                ProfileCatalog {
                    universe: self.universe.clone(),
                    builtins: self.builtins.clone(),
                    config_defs: self.config_defs.clone(),
                    org_id: Some(org_id.to_string()),
                    profiles: if org_id == crate::DEFAULT_ORG {
                        self.profiles.clone()
                    } else {
                        self.builtins.clone()
                    },
                },
                None,
            );
        }
        if corrupt_names.is_empty()
            && let Ok(profiles) = self.validate_org_definitions(org_id, org_defs, allowed_profiles)
        {
            return (
                ProfileCatalog {
                    universe: self.universe.clone(),
                    builtins: self.builtins.clone(),
                    config_defs: self.config_defs.clone(),
                    org_id: Some(org_id.to_string()),
                    profiles,
                },
                None,
            );
        }
        // Fail-closed per-profile fallback: any name with a corrupt or invalid
        // org_profiles row (and any profile extending it) is removed outright
        // from `profiles`, even when it shares a built-in or config.toml name.
        let is_default = org_id == crate::DEFAULT_ORG;
        let mut valid_org_defs = BTreeMap::new();
        let mut failed_names: BTreeSet<String> = corrupt_names.clone();
        for (name, def) in org_defs {
            if self.resolve_single_org_def(org_id, name, org_defs, corrupt_names, allowed_profiles).is_ok() {
                valid_org_defs.insert(name.clone(), def.clone());
            } else {
                failed_names.insert(name.clone());
            }
        }
        let mut joint_error: Option<String> = None;
        let mut profiles = if valid_org_defs.is_empty() {
            if is_default { self.profiles.clone() } else { self.builtins.clone() }
        } else {
            match self.validate_org_definitions(org_id, &valid_org_defs, allowed_profiles) {
                Ok(p) => p,
                Err(err) => {
                    // Fail closed: never let individually valid narrowing overrides
                    // silently revert to their wider base profiles.
                    joint_error = Some(err);
                    failed_names.extend(valid_org_defs.keys().cloned());
                    if is_default { self.profiles.clone() } else { self.builtins.clone() }
                }
            }
        };
        for bad in &failed_names {
            profiles.remove(bad);
        }
        if is_default {
            for cfg_name in self.config_defs.keys() {
                if !failed_names.contains(cfg_name)
                    && self.config_def_extends_any(cfg_name, org_defs, &failed_names)
                {
                    profiles.remove(cfg_name);
                }
            }
        }
        (
            ProfileCatalog {
                universe: self.universe.clone(),
                builtins: self.builtins.clone(),
                config_defs: self.config_defs.clone(),
                org_id: Some(org_id.to_string()),
                profiles,
            },
            joint_error,
        )
    }

    /// Resolve one profile in the default organization's catalog.
    pub fn resolve(&self, id: &ProfileId) -> Option<&ResolvedProfile> {
        self.profiles.get(id.as_str())
    }

    /// Resolve one of the 11 untouched compiled built-in profiles.
    pub fn resolve_builtin(&self, id: &ProfileId) -> Option<&ResolvedProfile> {
        self.builtins.get(id.as_str())
    }

    /// Resolve one profile for organization `org_id`.
    ///
    /// When this catalog was built via [`Self::with_org_overlay`] for `org_id`,
    /// resolves against that organization's overlaid profiles; when this is the
    /// hub base catalog, default organization sees `[profile_definitions]` and
    /// any non-default organization sees only the 11 compiled built-ins.
    pub fn resolve_for_org(&self, org_id: &str, id: &ProfileId) -> Option<&ResolvedProfile> {
        if self.org_id.as_deref() == Some(org_id) || (self.org_id.is_none() && org_id == crate::DEFAULT_ORG) {
            self.profiles.get(id.as_str())
        } else {
            self.builtins.get(id.as_str())
        }
    }

    pub fn resolve_name(&self, raw: &str) -> Option<&ResolvedProfile> {
        let id = Profile::parse_id(raw.trim()).ok()?;
        self.resolve(&id)
    }

    pub fn resolve_name_for_org(&self, org_id: &str, raw: &str) -> Option<&ResolvedProfile> {
        let id = Profile::parse_id(raw.trim()).ok()?;
        self.resolve_for_org(org_id, &id)
    }

    /// Resolve a name that an identity may be assigned (refuses `acp-session`
    /// and unknown names) in the default organization.
    pub fn resolve_assignable(&self, raw: &str) -> Result<&ResolvedProfile, String> {
        self.resolve_assignable_for_org(crate::DEFAULT_ORG, raw)
    }

    /// Resolve a name that an identity in organization `org_id` may be assigned
    /// (refuses `acp-session`, unknown names, and default-org custom profiles
    /// for non-default organizations).
    pub fn resolve_assignable_for_org(&self, org_id: &str, raw: &str) -> Result<&ResolvedProfile, String> {
        let id = Profile::parse_assignable_id(raw.trim())?;
        self.resolve_for_org(org_id, &id).ok_or_else(|| format!("unknown profile {:?}", raw.trim()))
    }

    /// Canonical profile name when `raw` names a built-in, legacy alias, or
    /// defined custom profile in this catalog.
    pub fn canonical_name<'a>(&'a self, raw: &str) -> Option<&'a str> {
        self.resolve_name(raw).map(|p| p.id.as_str())
    }

    /// Exact subset containment (`target ⊆ ceiling`) between two profiles in
    /// the default organization's catalog. Returns `false` (fail closed) if
    /// either profile is unknown.
    pub fn is_subset_of(&self, target: &ProfileId, ceiling: &ProfileId) -> bool {
        self.is_subset_of_for_org(crate::DEFAULT_ORG, target, ceiling)
    }

    /// Exact subset containment (`target ⊆ ceiling`) between two profiles in
    /// organization `org_id`. Returns `false` (fail closed) if either profile
    /// is unknown in `org_id`.
    pub fn is_subset_of_for_org(&self, org_id: &str, target: &ProfileId, ceiling: &ProfileId) -> bool {
        let (Some(t), Some(c)) =
            (self.resolve_for_org(org_id, target), self.resolve_for_org(org_id, ceiling))
        else {
            return false;
        };
        t.is_subset_of(c, &self.universe)
    }

    pub fn all(&self) -> impl Iterator<Item = &ResolvedProfile> {
        self.profiles.values()
    }
}

fn compile_custom_def(
    name: &str,
    def: &ProfileDef,
    base: Option<&ResolvedProfile>,
    base_compiled_out: Option<&BTreeSet<String>>,
    universe: &ToolUniverse,
) -> Result<(ResolvedProfile, BTreeSet<String>), String> {
    let id = Profile::parse_id(name)?;
    let (
        mut effective_tools,
        mut admitted_compiled_out,
        mut manager_actions,
        mut routed_standalone,
        mut constraints,
    ) = if let Some(parent) = base {
        let mut tools = parent.effective_tools.clone();
        let mut co = base_compiled_out.cloned().unwrap_or_default();
        for t in &def.allow_tools {
            if universe.registered_tools.contains(t) {
                tools.insert(t.clone());
            } else if universe.compiled_out_tools.contains(t) {
                co.insert(t.clone());
            }
        }
        let mut actions = parent.manager_actions.clone();
        // If `allow_tools` added a registered manager not on the parent,
        // initialize its action set to all canonical actions unless narrowed
        // by `allow_actions`. Compiled-out managers are never executable.
        for t in &def.allow_tools {
            if tools.contains(t)
                && let Some(spec) = universe.managers.get(t)
                && !actions.contains_key(t)
            {
                actions.insert(t.clone(), spec.canonical_actions.clone());
            }
        }
        (tools, co, actions, parent.routed_standalone.clone(), parent.constraints)
    } else {
        let (tools, co): (BTreeSet<String>, BTreeSet<String>) = match def.mode.expect("checked in syntax") {
            ProfileMode::AllowList => (
                def.allow_tools.iter().filter(|t| universe.registered_tools.contains(*t)).cloned().collect(),
                def.allow_tools
                    .iter()
                    .filter(|t| universe.compiled_out_tools.contains(*t))
                    .cloned()
                    .collect(),
            ),
            ProfileMode::DenyList | ProfileMode::AllowAll => {
                (universe.registered_tools.clone(), universe.compiled_out_tools.clone())
            }
        };
        let mut actions = BTreeMap::new();
        for (mgr, spec) in &universe.managers {
            if tools.contains(mgr) {
                actions.insert(mgr.clone(), spec.canonical_actions.clone());
            }
        }
        (tools, co, actions, BTreeSet::new(), ProfileConstraints::default())
    };

    // Subtraction (`deny_tools`) always wins on direct tools, compiled-out
    // admissions, and routed targets.
    for t in &def.deny_tools {
        effective_tools.remove(t);
        admitted_compiled_out.remove(t);
        manager_actions.remove(t);
        routed_standalone.remove(t);
    }

    constraints = constraints.apply_patch(&def.constraints);

    if constraints.read_only_only {
        let non_ro: Vec<&str> = effective_tools
            .iter()
            .map(String::as_str)
            .filter(|t| !universe.read_only_tools.contains(*t))
            .collect();
        if !non_ro.is_empty() {
            return Err(format!(
                "profile_definitions.{name}: constraints.read_only_only = true forbids non-read-only tool(s): {}",
                non_ro.join(", ")
            ));
        }
    }

    // Validate and apply `allow_actions`. Explicitly naming an action in
    // `allow_actions` grants its routed standalone target unless `deny_tools`
    // explicitly denied that standalone tool (`deny_tools` always wins).
    let denied_set: BTreeSet<&str> = def.deny_tools.iter().map(String::as_str).collect();
    for (mgr, raw_actions) in &def.allow_actions {
        let Some(spec) = universe.managers.get(mgr) else {
            return Err(format!(
                "profile_definitions.{name}: allow_actions.{mgr} names a tool that is not a consolidated manager"
            ));
        };
        let mut resolved = BTreeSet::new();
        for raw_act in raw_actions {
            let Some(canon) = spec.resolve_action(raw_act) else {
                return Err(format!(
                    "profile_definitions.{name}: unknown action {raw_act:?} for manager {mgr:?}"
                ));
            };
            resolved.insert(canon.to_string());
        }
        if !effective_tools.contains(mgr) {
            if admitted_compiled_out.contains(mgr) {
                // Manager is compiled out of this build (e.g. `mcp_gateway` in a
                // lean build) but admitted by this profile definition and every
                // action name validated above: accept and ignore without adding
                // it to `effective_tools`, `manager_actions`, or `routed_standalone`.
                continue;
            }
            return Err(format!(
                "profile_definitions.{name}: allow_actions.{mgr} names a manager not present in the profile's effective tools"
            ));
        }
        // Remove any prior inherited routed targets for this manager that are
        // no longer in `resolved`, then add explicitly granted routed targets
        // not blocked by `deny_tools`.
        for (canon, standalone) in &spec.canonical_to_standalone {
            if !resolved.contains(canon) {
                routed_standalone.remove(standalone);
            } else if !effective_tools.contains(standalone) && !denied_set.contains(standalone.as_str()) {
                routed_standalone.insert(standalone.clone());
            }
        }
        manager_actions.insert(mgr.clone(), resolved);
    }

    // Strip any routed_standalone whose manager is no longer in effective_tools
    // or whose standalone tool is already directly in effective_tools.
    routed_standalone.retain(|s| {
        !effective_tools.contains(s)
            && !denied_set.contains(s.as_str())
            && manager_actions.iter().any(|(mgr, acts)| {
                universe
                    .managers
                    .get(mgr)
                    .is_some_and(|spec| acts.iter().any(|a| spec.canonical_to_standalone.get(a) == Some(s)))
            })
    });

    // Drop any manager action whose routed standalone target is denied or
    // unreachable (`deny_tools` always wins, even over `allow_actions`).
    for (mgr, acts) in &mut manager_actions {
        if let Some(spec) = universe.managers.get(mgr) {
            acts.retain(|canon| {
                spec.canonical_to_standalone.get(canon).is_none_or(|standalone| {
                    !denied_set.contains(standalone.as_str())
                        && (effective_tools.contains(standalone) || routed_standalone.contains(standalone))
                })
            });
        }
    }

    Ok((
        ResolvedProfile {
            id,
            description: def.description.clone(),
            builtin: false,
            effective_tools,
            manager_actions,
            routed_standalone,
            constraints,
        },
        admitted_compiled_out,
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
struct RawSets {
    developer_denied_tools: BTreeSet<String>,
    lead_extra_tools: BTreeSet<String>,
    approver_extra_tools: BTreeSet<String>,
    reviewer_denied_tools: BTreeSet<String>,
    research_allowed_tools: BTreeSet<String>,
    operator_allowed_tools: BTreeSet<String>,
    public_allowed_tools: BTreeSet<String>,
    remote_assistant_allowed_tools: BTreeSet<String>,
    remote_vault_curator_allowed_tools: BTreeSet<String>,
    acp_session_allowed_tools: BTreeSet<String>,
    research_allowed_actions: BTreeSet<String>,
    remote_assistant_allowed_actions: BTreeSet<String>,
    consolidated_legacy_tools: BTreeSet<String>,
}

struct Sets {
    developer_denied: BTreeSet<String>,
    lead_extra: BTreeSet<String>,
    approver_extra: BTreeSet<String>,
    reviewer_denied: BTreeSet<String>,
    research_allowed: BTreeSet<String>,
    operator_allowed: BTreeSet<String>,
    public_allowed: BTreeSet<String>,
    remote_assistant_allowed: BTreeSet<String>,
    remote_vault_curator_allowed: BTreeSet<String>,
    acp_session_allowed: BTreeSet<String>,
    research_actions: BTreeSet<String>,
    remote_assistant_actions: BTreeSet<String>,
    consolidated_legacy: BTreeSet<String>,
}

static SETS: LazyLock<Sets> = LazyLock::new(|| {
    let raw: RawSets = serde_json::from_str(include_str!("profiles.json")).expect("profiles.json is valid");
    Sets {
        developer_denied: raw.developer_denied_tools,
        lead_extra: raw.lead_extra_tools,
        approver_extra: raw.approver_extra_tools,
        reviewer_denied: raw.reviewer_denied_tools,
        research_allowed: raw.research_allowed_tools,
        operator_allowed: raw.operator_allowed_tools,
        public_allowed: raw.public_allowed_tools,
        remote_assistant_allowed: raw.remote_assistant_allowed_tools,
        remote_vault_curator_allowed: raw.remote_vault_curator_allowed_tools,
        acp_session_allowed: raw.acp_session_allowed_tools,
        research_actions: raw.research_allowed_actions,
        remote_assistant_actions: raw.remote_assistant_allowed_actions,
        consolidated_legacy: raw.consolidated_legacy_tools,
    }
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_and_allow_lists() {
        assert!(Profile::Developer.allows_tool("task_add"));
        assert!(!Profile::Developer.allows_tool("approval_resolve"));
        assert!(Profile::Developer.allows_tool("some_tool_added_later"));
        assert!(Profile::Lead.allows_tool("event_log_verify"));
        assert!(!Profile::Developer.allows_tool("profile_activate"));
        for p in [
            Profile::Developer,
            Profile::Lead,
            Profile::Reviewer,
            Profile::Research,
            Profile::Public,
            Profile::RemoteAssistant,
            Profile::RemoteVaultCurator,
            Profile::AcpSession,
        ] {
            assert!(!p.allows_tool("profile_definition_list"), "{p} must deny profile_definition_list");
            assert!(!p.allows_tool("profile_definition_get"), "{p} must deny profile_definition_get");
            assert!(p.allows_tool("profile_status"), "{p} must keep profile_status");
        }
        for p in [Profile::Coordinator, Profile::Operator] {
            assert!(p.allows_tool("profile_definition_list"), "{p} must allow profile_definition_list");
            assert!(p.allows_tool("profile_definition_get"), "{p} must allow profile_definition_get");
            assert!(p.allows_tool("profile_status"), "{p} must keep profile_status");
        }
        assert!(Profile::Lead.allows_tool("some_tool_added_later"));
        assert!(!Profile::Lead.allows_tool("approval_resolve"));
        assert!(!Profile::Reviewer.allows_tool("fs_write"));
        assert!(!Profile::Reviewer.allows_tool("crew_intervene"));
        assert!(Profile::Reviewer.allows_tool("fs_read"));
        assert!(Profile::Operator.allows_tool("approval_resolve"));
        assert!(Profile::Operator.allows_tool("agent_token_issue"));
        assert!(Profile::Operator.allows_tool("agent_token_rotate"));
        assert!(Profile::Operator.allows_tool("agent_token_revoke"));
        assert!(Profile::Operator.allows_tool("agent_token_list"));
        assert!(Profile::Operator.allows_tool("coordination_manage"));
        assert!(!Profile::Operator.allows_action("coordination_manage", "queue_park"));
        assert!(!Profile::Operator.allows_action("coordination_manage", "queue_fold"));
        assert!(!Profile::Operator.allows_action("coordination_manage", "queue_unpark"));
        assert!(Profile::Operator.allows_action("coordination_manage", "queue_close_merged"));
        assert!(!Profile::Operator.allows_tool("fs_write"));
        assert!(!Profile::Operator.allows_tool("run_cmd"));
        assert!(!Profile::Operator.allows_tool("git_commit_staged"));
        assert!(!Profile::Operator.allows_tool("some_tool_added_later"));
        assert!(Profile::Public.allows_tool("task_add"));
        assert!(!Profile::Public.allows_tool("memory_search"));
        assert!(!Profile::Research.allows_tool("run_cmd"));
        assert!(Profile::Coordinator.allows_tool("anything"));
        assert!(Profile::AcpSession.allows_tool("task_comment"));
        assert!(!Profile::AcpSession.allows_tool("task_add"));
        assert!(!Profile::AcpSession.allows_tool("profile_activate"));
        // A node session credential is confined to its claimed item: it must
        // never read other agents' notes or write notes in its owner's name.
        for t in ["memory_get", "memory_list", "memory_save", "memory_search"] {
            assert!(!Profile::AcpSession.allows_tool(t), "{t}");
        }
    }

    #[test]
    fn operator_profile_remains_narrow_and_excludes_control_center_and_org_tools() {
        // Task #3483: `ua init` defaults the hub owner to `coordinator` rather than
        // widening `operator`. Pin that `Profile::Operator` stays a narrow allow-list
        // excluding task orchestration, messaging, dispatch launch, and org admin tools.
        for denied in [
            "dispatch_task",
            "task_add",
            "task_update",
            "message_send",
            "message_list",
            "org_create",
            "org_member_add",
            "org_member_remove",
            "org_member_set_role",
            "org_settings_update",
            "org_suspend",
            "org_reactivate",
        ] {
            assert!(!Profile::Operator.allows_tool(denied), "operator must stay denied {denied}");
        }
        for allowed in [
            "approval_resolve",
            "dispatch_cancel",
            "dispatch_confirm_cancellation",
            "dispatch_retry_cancellation",
            "dispatch_kill_switch",
            "agent_token_issue",
            "agent_token_rotate",
            "agent_token_revoke",
            "agent_token_list",
            "profile_definition_list",
            "profile_definition_get",
            "profile_definition_put",
            "profile_definition_delete",
            "profile_definition_rollback",
            "coordination_manage",
        ] {
            assert!(Profile::Operator.allows_tool(allowed), "operator must keep {allowed}");
        }
        for tool in [
            "dispatch_task",
            "dispatch_cancel",
            "task_add",
            "task_update",
            "message_send",
            "message_list",
            "coordination_manage",
        ] {
            assert!(Profile::Coordinator.allows_tool(tool), "coordinator must allow {tool}");
        }
        assert!(Profile::Coordinator.allows_action("coordination_manage", "task_review_accept"));
        assert!(Profile::Coordinator.allows_action("coordination_manage", "task_review_send_back"));
    }

    #[test]
    fn a_routed_action_needs_the_standalone_tool_or_an_action_grant() {
        // Deny-list profiles: the standalone tool's own entry decides.
        assert!(!Profile::Reviewer.allows_routed("plan_delete"));
        assert!(Profile::Developer.allows_routed("plan_delete"));
        assert!(!Profile::Developer.allows_routed("export_migration_manifest"));
        // Allow-list profiles reach manager actions by the standalone name in
        // their action lists, without seeing the standalone tool itself.
        assert!(!Profile::Research.allows_tool("plan_create"));
        assert!(Profile::Research.allows_routed("plan_create"));
        assert!(!Profile::Research.allows_routed("plan_delete"));
        assert!(Profile::RemoteAssistant.allows_routed("agent_list"));
        assert!(!Profile::RemoteAssistant.allows_routed("agent_activity"));
        assert!(!Profile::Public.allows_routed("plan_create"));
    }

    #[test]
    fn acp_session_is_not_assignable() {
        assert!(!Profile::AcpSession.assignable());
        assert!(Profile::parse_assignable("acp-session").is_err());
        assert!(Profile::parse_assignable_id("acp-session").is_err());
        for p in Profile::ALL.into_iter().filter(|p| !p.is_acp_session()) {
            assert_eq!(Profile::parse_assignable(p.as_str()), Ok(p));
        }
        assert_eq!(Profile::parse_assignable("cto"), Ok(Profile::Lead));
    }

    #[test]
    fn operator_and_acp_session_are_not_org_assignable() {
        assert!(!Profile::AcpSession.org_assignable());
        assert!(!Profile::Operator.org_assignable());
        assert!(Profile::parse_org_assignable("acp-session").is_err());
        assert!(Profile::parse_org_assignable("operator").is_err());
        for p in Profile::ALL.into_iter().filter(|p| !matches!(p, Profile::AcpSession | Profile::Operator)) {
            assert!(p.org_assignable(), "{p} must be org_assignable");
            assert_eq!(Profile::parse_org_assignable(p.as_str()), Ok(p));
        }
        assert_eq!(Profile::parse_org_assignable("cto"), Ok(Profile::Lead));
    }

    #[test]
    fn only_profiles_meant_to_speak_publicly_see_the_relay() {
        for p in [Profile::Developer, Profile::Lead, Profile::Reviewer, Profile::Research, Profile::Public] {
            assert!(!p.allows_tool("relay_manage"), "{p} must not see relay_manage");
        }
        assert!(Profile::Coordinator.allows_tool("relay_manage"));
    }

    #[test]
    fn an_approver_is_a_lead_who_decides_approvals_and_nothing_more() {
        let tools: BTreeSet<&String> = Profile::tool_lists().into_iter().flat_map(|(_, l)| l).collect();
        let differ: Vec<&str> = tools
            .iter()
            .filter(|t| Profile::Approver.allows_tool(t) != Profile::Lead.allows_tool(t))
            .map(|t| t.as_str())
            .collect();
        assert_eq!(differ, ["approval_resolve"]);
        assert!(Profile::Approver.allows_tool("approval_resolve"));
        assert!(Profile::Approver.org_assignable());
        assert!(
            !Profile::Approver.is_non_default_ceiling_builtin(),
            "an organization's own profiles must not reach approval_resolve through this one"
        );
    }

    #[test]
    fn migration_manifests_are_denied_to_developer_and_lead() {
        for tool in ["export_migration_manifest", "compare_migration_manifests"] {
            assert!(!Profile::Developer.allows_tool(tool), "developer must not see {tool}");
            // Lead inherits the developer deny list.
            assert!(!Profile::Lead.allows_tool(tool), "lead must not see {tool}");
            assert!(!Profile::Reviewer.allows_tool(tool), "reviewer must not see {tool}");
            assert!(Profile::Coordinator.allows_tool(tool), "coordinator must see {tool}");
        }
        // The plain exports stay available to developers.
        assert!(Profile::Developer.allows_tool("export_data"));
    }

    #[test]
    fn routines_are_readable_by_operators_and_developers_but_not_changeable() {
        // /ui/routines reads routine_list as the signed-in human, whose default
        // profile is developer (task #2936).
        for p in [Profile::Developer, Profile::Lead, Profile::Operator, Profile::Coordinator] {
            assert!(p.allows_tool("routine_list"), "{p} must see routine_list");
        }
        assert!(!Profile::Reviewer.allows_tool("routine_list"), "reviewer keeps routines denied");
        for tool in ["routine_add", "routine_fire", "routine_pause"] {
            for p in [Profile::Developer, Profile::Lead, Profile::Reviewer, Profile::Operator] {
                assert!(!p.allows_tool(tool), "{p} must not see {tool}");
            }
            assert!(Profile::Coordinator.allows_tool(tool));
        }
    }

    #[test]
    fn names_round_trip() {
        for p in Profile::ALL {
            assert_eq!(p.as_str().parse::<Profile>().unwrap(), p);
            assert_eq!(p.to_string(), p.as_str());
        }
        let custom = Profile::parse_id("triage-readonly").unwrap();
        assert_eq!(custom, Profile::Custom("triage-readonly".into()));
        let ser = serde_json::to_value(&custom).unwrap();
        assert_eq!(ser, serde_json::json!("triage-readonly"));
        let de: Profile = serde_json::from_value(ser).unwrap();
        assert_eq!(de, custom);
    }

    #[test]
    fn legacy_names_parse_to_the_current_profile() {
        for (old, p) in Profile::LEGACY_ALIASES {
            assert_eq!(old.parse::<Profile>().unwrap(), p);
            assert_eq!(Profile::canonical_name(old), Some(p.as_str()));
            assert_eq!(p.legacy_alias(), Some(old));
            assert_ne!(p.as_str(), old, "an alias is not the current name");
            let via_serde: Profile = serde_json::from_value(serde_json::json!(old)).unwrap();
            assert_eq!(via_serde, p);
            assert_eq!(serde_json::to_value(&p).unwrap(), serde_json::json!(p.as_str()));
        }
        assert_eq!(Profile::Developer.legacy_alias(), None);
        assert!("nobody".parse::<Profile>().is_err());
        assert_eq!(Profile::canonical_name("nobody"), None);
    }

    #[test]
    fn slug_grammar_and_syntax_validation() {
        for good in ["ab", "triage-readonly", "ops-v2", "a1-b2-c3"] {
            assert!(Profile::validate_slug(good).is_ok(), "{good}");
        }
        for bad in ["", "a", "BadName", "1abc", "-lead", "lead-", "a--b", &"a".repeat(49), "has space"] {
            assert!(Profile::validate_slug(bad).is_err(), "{bad}");
        }
        let mut defs = BTreeMap::new();
        let reserved_alias = Profile::LEGACY_ALIASES[0].0;
        defs.insert(
            reserved_alias.into(),
            ProfileDef { mode: Some(ProfileMode::AllowList), ..Default::default() },
        );
        assert!(ProfileCatalog::check_definitions_syntax(&defs).is_err());
    }

    #[test]
    fn profile_table_lists_every_profile() {
        let raw: serde_json::Value = serde_json::from_str(include_str!("profiles.json")).unwrap();
        let listed: BTreeSet<&str> =
            raw["VALID_PROFILES"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
        let known: BTreeSet<&str> = Profile::ALL.iter().map(|p| p.as_str()).collect();
        assert_eq!(listed, known);
    }

    #[test]
    fn lean_build_compiled_out_manager_allow_actions_parity() {
        let make_universe = |include_mcp_gateway: bool| {
            let mut registered_tools: BTreeSet<String> =
                ["task_list", "task_add", "plan_manage"].into_iter().map(String::from).collect();
            let mut compiled_out_tools = BTreeSet::new();
            if include_mcp_gateway {
                registered_tools.insert("mcp_gateway".into());
            } else {
                compiled_out_tools.insert("mcp_gateway".into());
            }
            let read_only_tools: BTreeSet<String> = ["task_list"].into_iter().map(String::from).collect();
            let mut managers = BTreeMap::new();
            managers.insert(
                "mcp_gateway".into(),
                ManagerSpec {
                    canonical_actions: ["call", "list"].into_iter().map(String::from).collect(),
                    ..Default::default()
                },
            );
            managers.insert(
                "plan_manage".into(),
                ManagerSpec {
                    canonical_actions: ["list", "get"].into_iter().map(String::from).collect(),
                    ..Default::default()
                },
            );
            ToolUniverse {
                registered_tools,
                compiled_out_tools,
                read_only_tools,
                vault_tools: BTreeSet::new(),
                managers,
            }
        };

        let mcp_list = BTreeMap::from([("mcp_gateway".into(), vec!["list".into()])]);
        let mut defs = BTreeMap::new();
        defs.insert(
            "allow-list-mcp".into(),
            ProfileDef {
                mode: Some(ProfileMode::AllowList),
                allow_tools: vec!["task_list".into(), "mcp_gateway".into()],
                allow_actions: mcp_list.clone(),
                ..Default::default()
            },
        );
        defs.insert(
            "deny-list-mcp".into(),
            ProfileDef {
                mode: Some(ProfileMode::DenyList),
                deny_tools: vec!["task_add".into()],
                allow_actions: mcp_list.clone(),
                ..Default::default()
            },
        );
        defs.insert(
            "allow-all-mcp".into(),
            ProfileDef {
                mode: Some(ProfileMode::AllowAll),
                allow_actions: mcp_list.clone(),
                ..Default::default()
            },
        );
        defs.insert(
            "extends-dev-mcp".into(),
            ProfileDef {
                extends: Some("developer".into()),
                allow_actions: mcp_list.clone(),
                ..Default::default()
            },
        );
        defs.insert(
            "extends-custom-mcp".into(),
            ProfileDef {
                extends: Some("allow-list-mcp".into()),
                allow_actions: BTreeMap::from([("mcp_gateway".into(), vec!["call".into()])]),
                ..Default::default()
            },
        );
        defs.insert(
            "extends-research-added".into(),
            ProfileDef {
                extends: Some("research".into()),
                allow_tools: vec!["mcp_gateway".into()],
                allow_actions: mcp_list.clone(),
                ..Default::default()
            },
        );
        defs.insert(
            "extends-research-no-actions".into(),
            ProfileDef {
                extends: Some("research".into()),
                allow_tools: vec!["mcp_gateway".into()],
                ..Default::default()
            },
        );

        let full_cat = ProfileCatalog::compile(&defs, make_universe(true)).expect("full universe compiles");
        let lean_cat = ProfileCatalog::compile(&defs, make_universe(false)).expect("lean universe compiles");

        for (slug, expect_list, expect_call) in [
            ("allow-list-mcp", true, false),
            ("deny-list-mcp", true, false),
            ("allow-all-mcp", true, false),
            ("extends-dev-mcp", true, false),
            ("extends-custom-mcp", false, true),
            ("extends-research-added", true, false),
            ("extends-research-no-actions", true, true),
        ] {
            let id = Profile::Custom(slug.into());
            let full = full_cat.resolve(&id).expect(slug);
            let lean = lean_cat.resolve(&id).expect(slug);
            assert!(full.allows_tool("mcp_gateway"), "full {slug}");
            assert_eq!(full.allows_action("mcp_gateway", "list", full_cat.universe()), expect_list);
            assert_eq!(full.allows_action("mcp_gateway", "call", full_cat.universe()), expect_call);

            assert!(!lean.allows_tool("mcp_gateway"), "lean {slug} must not expose compiled-out manager");
            assert!(
                !lean.manager_actions.contains_key("mcp_gateway"),
                "lean {slug} must not populate manager_actions for compiled-out manager"
            );
            assert!(!lean.allows_action("mcp_gateway", "list", lean_cat.universe()));
            assert!(!lean.allows_action("mcp_gateway", "call", lean_cat.universe()));
            assert!(lean.allows_tool("task_list"), "lean {slug} keeps registered tools");
        }

        // Fail-closed cases must be refused identically in full and lean universes.
        let bad_cases: Vec<(&str, ProfileDef, &str)> = vec![
            (
                "typo-action",
                ProfileDef {
                    mode: Some(ProfileMode::AllowList),
                    allow_tools: vec!["task_list".into(), "mcp_gateway".into()],
                    allow_actions: BTreeMap::from([("mcp_gateway".into(), vec!["bogus".into()])]),
                    ..Default::default()
                },
                "bogus",
            ),
            (
                "denied-manager",
                ProfileDef {
                    extends: Some("developer".into()),
                    deny_tools: vec!["mcp_gateway".into()],
                    allow_actions: mcp_list.clone(),
                    ..Default::default()
                },
                "mcp_gateway",
            ),
            (
                "absent-from-allow-list",
                ProfileDef {
                    mode: Some(ProfileMode::AllowList),
                    allow_tools: vec!["task_list".into()],
                    allow_actions: mcp_list.clone(),
                    ..Default::default()
                },
                "mcp_gateway",
            ),
            (
                "absent-from-research",
                ProfileDef {
                    extends: Some("research".into()),
                    allow_actions: mcp_list,
                    ..Default::default()
                },
                "mcp_gateway",
            ),
            (
                "non-manager",
                ProfileDef {
                    mode: Some(ProfileMode::AllowList),
                    allow_tools: vec!["task_list".into()],
                    allow_actions: BTreeMap::from([("task_list".into(), vec!["list".into()])]),
                    ..Default::default()
                },
                "task_list",
            ),
        ];

        for (label, def, needle) in bad_cases {
            for include_mcp_gateway in [true, false] {
                let mut bad = BTreeMap::new();
                bad.insert(label.into(), def.clone());
                let err = ProfileCatalog::compile(&bad, make_universe(include_mcp_gateway))
                    .expect_err(&format!("{label} (full={include_mcp_gateway}) must fail"));
                assert!(err.contains(needle), "{label} (full={include_mcp_gateway}): {err}");
            }
        }
    }

    #[test]
    fn has_config_def_for_org_scopes_config_toml_defs_to_default_org() {
        let universe = ToolUniverse {
            registered_tools: ["task_list"].into_iter().map(String::from).collect(),
            compiled_out_tools: BTreeSet::new(),
            read_only_tools: ["task_list"].into_iter().map(String::from).collect(),
            vault_tools: BTreeSet::new(),
            managers: BTreeMap::new(),
        };
        let mut defs = BTreeMap::new();
        defs.insert(
            "cfg-only".into(),
            ProfileDef {
                mode: Some(ProfileMode::AllowList),
                allow_tools: vec!["task_list".into()],
                ..Default::default()
            },
        );
        let cat = ProfileCatalog::compile(&defs, universe).expect("compile");
        assert!(cat.has_config_def_for_org(crate::DEFAULT_ORG, "cfg-only"));
        assert!(!cat.has_config_def_for_org(crate::DEFAULT_ORG, "missing"));
        assert!(!cat.has_config_def_for_org("org-b", "cfg-only"));
    }
}
