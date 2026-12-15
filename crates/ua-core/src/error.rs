//! The error type returned by every tool and domain operation.

use serde::Serialize;
use serde_json::{Value, json};

/// Result alias used across the workspace.
pub type UaResult<T> = Result<T, UaError>;

/// An error a tool call can end with. Each variant maps to a stable `code`
/// string that clients can branch on.
#[derive(Debug, thiserror::Error)]
pub enum UaError {
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    /// An invalid argument a client branches on by `reason_code` (for example
    /// `cycle_detected`, `cycle_check_bound_exceeded`, `invalid_endpoint_kind`).
    /// Its `code` is still `invalid_argument`.
    #[error("invalid argument: {reason}")]
    InvalidArgumentCode { reason: String, reason_code: String },
    #[error("not found: {0}")]
    NotFound(String),
    #[error("denied: {reason}")]
    Denied { reason: String, reason_code: String, details: Option<Box<Value>> },
    #[error("approval required for {tool} (approval id {approval_id})")]
    ApprovalRequired { tool: String, approval_id: i64 },
    #[error("conflict: {0}")]
    Conflict(String),
    /// A conflict a client branches on by `reason_code` (for example
    /// `stale_fence` or `node_retired`). Its `code` is still `conflict`.
    #[error("conflict: {reason}")]
    ConflictCode { reason: String, reason_code: String },
    #[error("unauthenticated: {0}")]
    Unauthenticated(String),
    /// A tool this hub registers but has not built: its disposition in
    /// `docs/parity.md` is Defer. It runs nothing and says so; over HTTP it
    /// is a `501`. Clients branch on `reason_code` (for example
    /// `tool_deferred`).
    #[error("not implemented: {reason}")]
    NotImplemented { reason: String, reason_code: String },
    #[error("internal error: {0}")]
    Internal(String),
}

impl UaError {
    pub fn invalid(msg: impl Into<String>) -> Self {
        Self::InvalidArgument(msg.into())
    }

    /// An invalid argument with a machine-readable reason code.
    pub fn invalid_code(reason_code: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::InvalidArgumentCode { reason: reason.into(), reason_code: reason_code.into() }
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::NotFound(msg.into())
    }

    pub fn denied(reason_code: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::Denied { reason: reason.into(), reason_code: reason_code.into(), details: None }
    }

    /// A denial carrying structured machine-readable `details` in JSON responses
    /// (for example `budget_exceeded` in `docs/cost-ledger.md` §7.2).
    pub fn denied_with_details(
        reason_code: impl Into<String>,
        reason: impl Into<String>,
        details: Value,
    ) -> Self {
        Self::Denied {
            reason: reason.into(),
            reason_code: reason_code.into(),
            details: Some(Box::new(details)),
        }
    }

    /// Structured machine-readable details attached to a denial, if any.
    pub fn details(&self) -> Option<&Value> {
        match self {
            Self::Denied { details, .. } => details.as_deref(),
            _ => None,
        }
    }

    pub fn conflict(msg: impl Into<String>) -> Self {
        Self::Conflict(msg.into())
    }

    /// A conflict with a machine-readable reason code.
    pub fn conflict_code(reason_code: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::ConflictCode { reason: reason.into(), reason_code: reason_code.into() }
    }

    /// A tool or capability this hub has not built (see
    /// [`UaError::NotImplemented`]).
    pub fn not_implemented(reason_code: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::NotImplemented { reason: reason.into(), reason_code: reason_code.into() }
    }

    /// The reason code of a denial, coded conflict, coded invalid argument or
    /// unbuilt tool, if any.
    pub fn reason_code(&self) -> Option<&str> {
        match self {
            Self::Denied { reason_code, .. }
            | Self::ConflictCode { reason_code, .. }
            | Self::InvalidArgumentCode { reason_code, .. }
            | Self::NotImplemented { reason_code, .. } => Some(reason_code),
            _ => None,
        }
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self::Internal(msg.into())
    }

    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidArgument(_) | Self::InvalidArgumentCode { .. } => "invalid_argument",
            Self::NotFound(_) => "not_found",
            Self::Denied { .. } => "denied",
            Self::ApprovalRequired { .. } => "approval_required",
            Self::Conflict(_) | Self::ConflictCode { .. } => "conflict",
            Self::Unauthenticated(_) => "unauthenticated",
            Self::NotImplemented { .. } => "not_implemented",
            Self::Internal(_) => "internal",
        }
    }

    /// The JSON body sent to clients. Internal details are not echoed.
    pub fn to_json(&self) -> Value {
        let mut body = json!({ "ok": false, "error": self.code(), "message": self.to_string() });
        match self {
            Self::Denied { reason_code, details, .. } => {
                body["reason_code"] = json!(reason_code);
                if let Some(d) = details {
                    body["details"] = d.as_ref().clone();
                }
            }
            Self::ConflictCode { reason_code, .. }
            | Self::InvalidArgumentCode { reason_code, .. }
            | Self::NotImplemented { reason_code, .. } => body["reason_code"] = json!(reason_code),
            Self::ApprovalRequired { approval_id, tool } => {
                body["approval_id"] = json!(approval_id);
                body["tool"] = json!(tool);
                body["status"] = json!("pending");
            }
            Self::Internal(_) => body["message"] = json!("internal error"),
            _ => {}
        }
        body
    }
}

impl From<serde_json::Error> for UaError {
    fn from(e: serde_json::Error) -> Self {
        Self::InvalidArgument(e.to_string())
    }
}

impl From<anyhow::Error> for UaError {
    fn from(e: anyhow::Error) -> Self {
        Self::Internal(format!("{e:#}"))
    }
}

#[cfg(feature = "rusqlite")]
impl From<rusqlite::Error> for UaError {
    fn from(e: rusqlite::Error) -> Self {
        use rusqlite::ErrorCode;
        match &e {
            rusqlite::Error::QueryReturnedNoRows => Self::NotFound("no such row".into()),
            rusqlite::Error::SqliteFailure(f, msg) if f.code == ErrorCode::ConstraintViolation => {
                Self::Conflict(msg.clone().unwrap_or_else(|| "constraint violation".into()))
            }
            _ => Self::Internal(e.to_string()),
        }
    }
}

/// Wire shape of an error, for documentation and schema generation.
#[derive(Debug, Serialize)]
pub struct ErrorBody {
    pub ok: bool,
    pub error: String,
    pub message: String,
}
