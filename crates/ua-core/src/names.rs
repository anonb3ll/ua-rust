//! Principal names and ids (`docs/organization.md` §2 and §3).
//!
//! One validator per resource type ([`NameKind`]):
//!
//! - [`clean_name`] is the rule for a **new** name. An agent label or a
//!   person name is ASCII: a letter, then up to 63 of `[A-Za-z0-9_-]`
//!   (§3). A node name keeps its own ASCII rule: 1-128 of `[A-Za-z0-9._-]`,
//!   starting with a letter or digit (§3, open question 2 of
//!   `docs/identity-migration.md`).
//! - [`legacy_name_ok`] is the rule for a name that **names an existing
//!   principal**: a lookup, an address, an act-as field. Before gate 1 the
//!   agent-label validators also accepted `.`, `:`, `@`, a leading digit and
//!   up to 128 characters, so a stored label may have that shape; it keeps
//!   resolving (open question 1). It is never the rule for a create.
//!
//! Both trim surrounding whitespace, keep the letter case as written (names
//! are compared case-insensitively by the store, never folded here), and
//! refuse non-ASCII rather than fold it. Every refusal is the same shape:
//! `invalid_argument` with reason code [`INVALID_LABEL`].
//!
//! The ids ([`AgentId`], [`NodeId`], [`UserId`]) are opaque: lowercase
//! hyphenated UUIDv7 text, 36 characters (§2). A newtype checks the shape
//! only; nothing here reads an organization, a type or a time out of one,
//! and there is no conversion from a name. They are not stored yet.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{UaError, UaResult};

/// The reason code of every name refusal.
pub const INVALID_LABEL: &str = "invalid_label";
/// The reason code of an id that is not a lowercase hyphenated UUIDv7.
pub const INVALID_ID: &str = "invalid_id";
/// The longest new agent label or person name, in bytes (ASCII only).
pub const NAME_MAX: usize = 64;
/// The longest stored legacy agent label that still resolves.
pub const LEGACY_NAME_MAX: usize = 128;
/// The longest node name.
pub const NODE_NAME_MAX: usize = 128;

/// The resource type a name belongs to. Names are unique per organization
/// and resource type (§3), so each has its own rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameKind {
    /// An agent label.
    Agent,
    /// A person's org-local name (`#2791`); the same charset as an agent label.
    Person,
    /// A node name.
    Node,
}

impl NameKind {
    fn noun(self) -> &'static str {
        match self {
            Self::Agent => "agent label",
            Self::Person => "person name",
            Self::Node => "node name",
        }
    }
}

// The rule each refusal states, built from the bounds the checks use, so the
// text and the check cannot drift apart.
fn new_rule() -> String {
    format!("a letter, then up to {} letters, digits, '_' or '-'", NAME_MAX - 1)
}

fn legacy_rule() -> String {
    format!("1-{LEGACY_NAME_MAX} letters, digits, '_', '-', '.', ':' or '@'")
}

fn node_rule() -> String {
    format!("1-{NODE_NAME_MAX} of [A-Za-z0-9._-], starting with a letter or digit")
}

fn refuse(kind: NameKind, field: &str, raw: &str, rule: &str) -> UaError {
    let name = raw.trim();
    let reason = if name.is_empty() {
        format!("{field} is required ({} must be {rule})", kind.noun())
    } else {
        format!("{field} {name:?} is not a valid {}: it must be {rule}", kind.noun())
    };
    UaError::invalid_code(INVALID_LABEL, reason)
}

fn new_label_ok(name: &str) -> bool {
    (1..=NAME_MAX).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

fn legacy_label_ok(name: &str) -> bool {
    (1..=LEGACY_NAME_MAX).contains(&name.len())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '@'))
}

fn node_ok(name: &str) -> bool {
    (1..=NODE_NAME_MAX).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// `raw`, trimmed, when it is a valid **new** name of `kind` (§3); else an
/// `invalid_label` refusal naming `field`. Every path that creates a name
/// calls this.
pub fn clean_name(kind: NameKind, field: &str, raw: &str) -> UaResult<String> {
    let name = raw.trim();
    let (ok, rule): (bool, fn() -> String) = match kind {
        NameKind::Agent | NameKind::Person => (new_label_ok(name), new_rule),
        NameKind::Node => (node_ok(name), node_rule),
    };
    if ok { Ok(name.to_string()) } else { Err(refuse(kind, field, raw, &rule())) }
}

/// `raw`, trimmed, when it may name an **existing** principal of `kind`:
/// every name [`clean_name`] accepts, and for an agent label also the
/// pre-gate-1 shape a stored label may have (`.`, `:`, `@`, a leading
/// digit, up to 128 characters). For lookup only: a create calls
/// [`clean_name`]. A node name has one rule, so it is [`clean_name`]'s.
pub fn legacy_name_ok(kind: NameKind, field: &str, raw: &str) -> UaResult<String> {
    let name = raw.trim();
    let (ok, rule): (bool, fn() -> String) = match kind {
        NameKind::Agent => (legacy_label_ok(name), legacy_rule),
        NameKind::Person => (new_label_ok(name), new_rule),
        NameKind::Node => (node_ok(name), node_rule),
    };
    if ok { Ok(name.to_string()) } else { Err(refuse(kind, field, raw, &rule())) }
}

// --- ids -------------------------------------------------------------------------------------

/// Whether `s` is lowercase hyphenated UUIDv7 text: 8-4-4-4-12 lowercase hex
/// digits, version nibble `7`, RFC 4122 variant (`8`, `9`, `a` or `b`).
fn uuid_v7_shape(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(c),
        })
        && b[14] == b'7'
        && matches!(b[19], b'8' | b'9' | b'a' | b'b')
}

macro_rules! principal_id {
    ($(#[$doc:meta])* $name:ident, $what:literal) => {
        $(#[$doc])*
        ///
        /// Built only by parsing ([`FromStr`], or deserializing), which checks
        /// the shape and nothing else. There is no conversion from a name.
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// The id as stored and sent.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = UaError;

            fn from_str(s: &str) -> UaResult<Self> {
                if uuid_v7_shape(s) {
                    Ok(Self(s.to_string()))
                } else {
                    Err(UaError::invalid_code(
                        INVALID_ID,
                        concat!($what, " must be a lowercase hyphenated UUIDv7 (36 characters)"),
                    ))
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let raw = String::deserialize(d)?;
                raw.parse().map_err(|e: UaError| serde::de::Error::custom(e.to_string()))
            }
        }
    };
}

principal_id!(
    /// An agent's immutable id (`agents.agent_id`, §2).
    AgentId,
    "agent_id"
);
principal_id!(
    /// A node's immutable id (`nodes.node_id`, §2).
    NodeId,
    "node_id"
);
principal_id!(
    /// A person's immutable, hub-level id (`users.id`, §2).
    UserId,
    "user_id"
);

/// What kind of principal an id belongs to. An unknown kind is refused, never
/// read as a label (fail closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrincipalKind {
    Agent,
    Node,
    User,
    System,
}

impl PrincipalKind {
    /// The stored spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Node => "node",
            Self::User => "user",
            Self::System => "system",
        }
    }
}

impl FromStr for PrincipalKind {
    type Err = UaError;

    fn from_str(s: &str) -> UaResult<Self> {
        match s {
            "agent" => Ok(Self::Agent),
            "node" => Ok(Self::Node),
            "user" => Ok(Self::User),
            "system" => Ok(Self::System),
            _ => Err(UaError::invalid("principal kind must be one of agent, node, user, system")),
        }
    }
}

impl fmt::Display for PrincipalKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for PrincipalKind {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for PrincipalKind {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        raw.parse().map_err(|e: UaError| serde::de::Error::custom(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(r: UaResult<String>) -> Option<String> {
        r.err().map(|e| format!("{}/{}", e.code(), e.reason_code().unwrap_or("-")))
    }

    const REFUSED: Option<&str> = Some("invalid_argument/invalid_label");

    #[test]
    fn a_new_label_is_a_letter_then_up_to_63_of_the_label_charset() {
        for kind in [NameKind::Agent, NameKind::Person] {
            for ok in ["a", "Z", "builder-1", "Builder_1", "a-b_c-9", &format!("a{}", "b".repeat(63))] {
                assert_eq!(clean_name(kind, "agent", ok).unwrap(), ok, "{kind:?} {ok:?}");
            }
            for bad in [
                "",
                "   ",
                "1builder",
                "-builder",
                "_builder",
                "builder.1",
                "builder:1",
                "builder@host",
                "builder 1",
                "builder/1",
                "builder\t1",
                &format!("a{}", "b".repeat(64)),
            ] {
                assert_eq!(code(clean_name(kind, "agent", bad)).as_deref(), REFUSED, "{kind:?} {bad:?}");
            }
        }
    }

    #[test]
    fn the_64_byte_bound_is_exact() {
        let at = format!("a{}", "b".repeat(NAME_MAX - 1));
        assert_eq!(at.len(), 64);
        assert!(clean_name(NameKind::Agent, "agent", &at).is_ok());
        assert!(clean_name(NameKind::Agent, "agent", &format!("{at}b")).is_err());
    }

    #[test]
    fn non_ascii_is_refused_not_folded() {
        // Letters SQLite's NOCASE would not fold, and look-alikes of ASCII.
        for bad in ["bücher", "ångström", "builder\u{2010}1", "\u{0430}gent", "agent\u{00a0}1", "ｂuilder"]
        {
            for kind in [NameKind::Agent, NameKind::Person, NameKind::Node] {
                assert_eq!(code(clean_name(kind, "name", bad)).as_deref(), REFUSED, "{kind:?} {bad:?}");
                assert_eq!(code(legacy_name_ok(kind, "name", bad)).as_deref(), REFUSED, "{kind:?} {bad:?}");
            }
        }
    }

    #[test]
    fn case_is_kept_as_written_and_never_folded() {
        // Names compare case-insensitively in the store (§3); the validator
        // neither folds nor refuses a letter case.
        assert_eq!(clean_name(NameKind::Agent, "agent", "Builder-ONE").unwrap(), "Builder-ONE");
        assert_eq!(legacy_name_ok(NameKind::Agent, "agent", "Agent.V1").unwrap(), "Agent.V1");
        assert_eq!(clean_name(NameKind::Node, "node", "Node-A.lan").unwrap(), "Node-A.lan");
    }

    #[test]
    fn surrounding_whitespace_is_trimmed() {
        assert_eq!(clean_name(NameKind::Agent, "agent", "  builder-1 ").unwrap(), "builder-1");
        assert_eq!(legacy_name_ok(NameKind::Agent, "agent", " agent.v1\n").unwrap(), "agent.v1");
    }

    #[test]
    fn a_legacy_label_resolves_but_is_never_a_new_name() {
        for legacy in ["agent.v1", "1builder", "builder:1", "builder@host", "_x", &"a".repeat(128)] {
            assert_eq!(legacy_name_ok(NameKind::Agent, "agent", legacy).unwrap(), legacy);
            assert_eq!(code(clean_name(NameKind::Agent, "agent", legacy)).as_deref(), REFUSED, "{legacy:?}");
        }
        for bad in ["", "agent one", "a/b", &"a".repeat(129)] {
            assert_eq!(code(legacy_name_ok(NameKind::Agent, "agent", bad)).as_deref(), REFUSED, "{bad:?}");
        }
        // A person name has no legacy shape: no person name was ever stored.
        assert!(legacy_name_ok(NameKind::Person, "name", "person.v1").is_err());
    }

    #[test]
    fn the_node_rule_is_unchanged_and_the_same_for_lookup() {
        for ok in ["node-a", "node-a.example_1", "1node", "N", &"n".repeat(128)] {
            assert_eq!(clean_name(NameKind::Node, "node", ok).unwrap(), ok);
            assert_eq!(legacy_name_ok(NameKind::Node, "node", ok).unwrap(), ok);
        }
        for bad in ["", ".node", "-node", "_node", "node a", "node:a", "node@a", "node/a", &"n".repeat(129)] {
            assert_eq!(code(clean_name(NameKind::Node, "node", bad)).as_deref(), REFUSED, "{bad:?}");
            assert_eq!(code(legacy_name_ok(NameKind::Node, "node", bad)).as_deref(), REFUSED, "{bad:?}");
        }
    }

    #[test]
    fn every_refusal_names_its_field_and_has_one_shape() {
        let e = clean_name(NameKind::Agent, "to_agent", "a.b").unwrap_err();
        assert_eq!((e.code(), e.reason_code()), ("invalid_argument", Some(INVALID_LABEL)));
        assert!(e.to_string().contains("to_agent \"a.b\" is not a valid agent label"), "{e}");
        let e = clean_name(NameKind::Agent, "agent", " ").unwrap_err();
        assert!(e.to_string().contains("agent is required"), "{e}");
        let e = legacy_name_ok(NameKind::Agent, "agent", "a b").unwrap_err();
        assert!(e.to_string().contains(&format!("1-{LEGACY_NAME_MAX} letters")), "{e}");
        let e = clean_name(NameKind::Node, "node", "-x").unwrap_err();
        assert_eq!(e.reason_code(), Some(INVALID_LABEL));
        assert!(e.to_string().contains("not a valid node name"), "{e}");
    }

    const ID: &str = "019a3f2e-7c41-7d2a-9b3e-5f1a2b3c4d5e";

    #[test]
    fn an_id_parses_and_displays_as_written() {
        let a: AgentId = ID.parse().unwrap();
        assert_eq!(a.to_string(), ID);
        assert_eq!(a.as_str(), ID);
        let n: NodeId = ID.parse().unwrap();
        let u: UserId = ID.parse().unwrap();
        assert_eq!((n.as_str(), u.as_str()), (ID, ID));
        let json = serde_json::to_string(&a).unwrap();
        assert_eq!(json, format!("\"{ID}\""));
        assert_eq!(serde_json::from_str::<AgentId>(&json).unwrap(), a);
    }

    #[test]
    fn an_id_is_never_a_label_or_another_shape() {
        for bad in [
            "",
            "builder-1",
            "agent.v1",
            "019A3F2E-7C41-7D2A-9B3E-5F1A2B3C4D5E", // uppercase
            "019a3f2e7c417d2a9b3e5f1a2b3c4d5e",     // no hyphens
            "019a3f2e-7c41-4d2a-9b3e-5f1a2b3c4d5e", // version 4
            "019a3f2e-7c41-7d2a-7b3e-5f1a2b3c4d5e", // wrong variant
            "019a3f2e-7c41-7d2a-9b3e-5f1a2b3c4d5",  // 35 characters
            " 019a3f2e-7c41-7d2a-9b3e-5f1a2b3c4d5e",
            "019a3f2e-7c41-7d2a-9b3e-5f1a2b3c4d5g",
        ] {
            let e = bad.parse::<AgentId>().unwrap_err();
            assert_eq!(e.reason_code(), Some(INVALID_ID), "{bad:?}");
            assert!(bad.parse::<NodeId>().is_err() && bad.parse::<UserId>().is_err(), "{bad:?}");
            assert!(serde_json::from_value::<AgentId>(serde_json::json!(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_principal_kind_round_trips_and_an_unknown_one_is_refused() {
        for k in [PrincipalKind::Agent, PrincipalKind::Node, PrincipalKind::User, PrincipalKind::System] {
            assert_eq!(k.as_str().parse::<PrincipalKind>().unwrap(), k);
            assert_eq!(serde_json::to_value(k).unwrap(), serde_json::json!(k.as_str()));
        }
        for bad in ["", "Agent", "human", "label", "service"] {
            assert!(bad.parse::<PrincipalKind>().is_err(), "{bad:?}");
        }
    }
}
