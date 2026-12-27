//! Who may open the till.

/// The person or agent a token stands for.
pub struct Principal {
    pub label: String,
}

pub struct AgentToken {
    label: String,
    expired: bool,
}

impl AgentToken {
    /// The principal behind this token, or none once it has expired.
    pub fn verify(&self) -> Option<Principal> {
        (!self.expired).then(|| agent_identity(&self.label))
    }
}

/// An agent is known by its label alone.
pub fn agent_identity(label: &str) -> Principal {
    Principal { label: label.to_string() }
}

pub fn issue_token(label: &str) -> AgentToken {
    AgentToken { label: label.to_string(), expired: false }
}

/// Counts the agents on shift.
pub fn agent_count(all: &[Principal]) -> usize {
    all.len()
}
