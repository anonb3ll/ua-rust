//! Downstream MCP servers: the reviewed server registry and the gateway.
//!
//! An operator registers a server behind a one-time human approval
//! (`mcp_server_register`), or declares it in config (`[mcp_servers.<name>]`).
//! The registration is the whole boundary for that server: its transport
//! (`stdio` command and arguments, or a `streamable_http` URL with an address
//! scope), the managed secrets injected into it by name, the read/write
//! classification of every downstream tool it may call, which profiles may
//! call its reads, and how long the review lasts. Nothing the downstream
//! server says about itself (tool annotations, its tool list) widens it.
//!
//! Tools: `mcp_server_register`, `mcp_server_review` (renew the review
//! window), `mcp_server_revoke` (all three need a one-time human approval),
//! `mcp_server_list`, and `mcp_gateway` (see the `gateway` module; it needs
//! the `mcp-gateway` feature, and without it `mcp_server_register` refuses).
//!
//! A server is usable only while it is registered, unrevoked and inside its
//! review window. A config entry's window is its `review_expires_at`, or a
//! later `mcp_server_review` of the same spec. Revoking a config entry holds
//! until its spec changes: an edited entry is a new declaration.
//!
//! Reads: `read_profiles` lists the profiles whose sessions may call the read
//! tools. Left empty it means humans and configured operator identities
//! (`human_identities`, `lifecycle_operators`) only; a registration that
//! should serve agents names their profiles explicitly. An anonymous caller
//! (a local stdio process, or HTTP without enforced auth) never reads from a
//! server that injects secrets, whatever `read_profiles` says.
//!
//! Secrets and revocation: a server's secrets are bound to its name
//! (`mcp:<name>`), and a revoked name may be registered again, perhaps at
//! another endpoint. So revoking orphans them: the revocation's approval
//! payload lists every secret bound to `mcp:<name>` (name and fingerprint),
//! and the approved revocation deletes them. A re-registration starts with no
//! credential; the operator sets it again for the new spec.

#[cfg(feature = "mcp-gateway")]
pub mod gateway;
pub mod redact;
pub mod scope;

use std::collections::BTreeMap;

use rusqlite::{Connection, OptionalExtension, params};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ua_core::{Caller, Config, Profile, UaError, UaResult};
use ua_store::{EventInput, SchemaPart, ledger};

use self::scope::AddressScope;
use super::dispatch::executor::looks_secret;
use super::managed_secrets::{self, mcp_consumer};
use crate::approvals::{self, GateOutcome};
use crate::registry::{Registry, ToolCtx, tool};

/// Whether this build has the downstream MCP client (`mcp-gateway`).
pub const GATEWAY_COMPILED_IN: bool = cfg!(feature = "mcp-gateway");

/// What a build without `mcp-gateway` says in descriptions and results.
pub const NO_GATEWAY_NOTE: &str = "this build has no MCP gateway (the mcp-gateway feature is off): \
    mcp_gateway is not registered and mcp_server_register refuses";

/// Appended to the registry tools' descriptions: empty with the gateway.
#[cfg(feature = "mcp-gateway")]
macro_rules! no_gateway_suffix {
    () => {
        ""
    };
}
#[cfg(not(feature = "mcp-gateway"))]
macro_rules! no_gateway_suffix {
    () => {
        " Note: this build has no MCP gateway (the mcp-gateway feature is off): mcp_gateway is not \
         registered and mcp_server_register refuses."
    };
}

pub const SCHEMA: SchemaPart = SchemaPart {
    name: "mcp_servers.v1",
    sql: "
CREATE TABLE IF NOT EXISTS mcp_servers (
    name TEXT PRIMARY KEY,
    source TEXT NOT NULL CHECK (source IN ('registry', 'config')),
    spec_json TEXT NOT NULL,
    spec_sha256 TEXT NOT NULL,
    registered_by TEXT NOT NULL,
    registered_at TEXT NOT NULL,
    reviewed_by TEXT,
    reviewed_at TEXT,
    review_expires_at TEXT,
    revoked_by TEXT,
    revoked_at TEXT,
    approval_id INTEGER
);
",
};

/// `mcp_servers.v2.principal_ids` (task #2974): add `(kind, id)` principal-id
/// columns beside `registered_by`, `reviewed_by`, and `revoked_by` so each
/// action records the acting principal's immutable id alongside the display
/// label.
///
/// Backfill semantics for existing rows:
/// - `mcp_servers` is hub-scoped (`default` organization). For each existing
///   row with a non-NULL label and NULL `*_by_id`, resolve the label inside
///   `default` across `org_memberships` (`user`), `agents` (`agent`, non-NULL
///   `agent_id`), and `nodes` (`node`, non-NULL `node_id`).
/// - Backfill `(kind, id)` ONLY when the label matches **exactly one** live
///   principal in `default`.
/// - Leave `(kind, id)` as `(NULL, NULL)` when the stored label is an
///   unregistered local human, a retired/forgotten principal, belongs only to
///   another organization, or collides across multiple principal kinds. Never
///   fabricate or re-badge a label as a principal id.
///
/// Triggers enforce that any non-NULL `(kind, id)` pair agrees with a live
/// `default`-org principal matching the row's label on `INSERT` and on
/// `UPDATE` of that pair's columns, refusing half-pairs, unknown ids,
/// cross-org ids, re-badged labels, and same-org label/id mismatches.
pub const SCHEMA_V2_PRINCIPAL_IDS: SchemaPart = SchemaPart {
    name: "mcp_servers.v2.principal_ids",
    sql: "
ALTER TABLE mcp_servers ADD COLUMN registered_by_kind TEXT CHECK (registered_by_kind IN ('agent','node','user'));
ALTER TABLE mcp_servers ADD COLUMN registered_by_id TEXT;
ALTER TABLE mcp_servers ADD COLUMN reviewed_by_kind TEXT CHECK (reviewed_by_kind IN ('agent','node','user'));
ALTER TABLE mcp_servers ADD COLUMN reviewed_by_id TEXT;
ALTER TABLE mcp_servers ADD COLUMN revoked_by_kind TEXT CHECK (revoked_by_kind IN ('agent','node','user'));
ALTER TABLE mcp_servers ADD COLUMN revoked_by_id TEXT;

CREATE INDEX idx_mcp_servers_registered_by_id ON mcp_servers (registered_by_kind, registered_by_id);
CREATE INDEX idx_mcp_servers_reviewed_by_id ON mcp_servers (reviewed_by_kind, reviewed_by_id);
CREATE INDEX idx_mcp_servers_revoked_by_id ON mcp_servers (revoked_by_kind, revoked_by_id);

UPDATE mcp_servers
SET registered_by_kind = CASE
        WHEN (
            (SELECT COUNT(*) FROM org_memberships m WHERE m.org_id = 'default' AND m.name = mcp_servers.registered_by COLLATE NOCASE)
          + (SELECT COUNT(*) FROM agents p WHERE p.org_id = 'default' AND p.agent_id IS NOT NULL AND p.label = mcp_servers.registered_by COLLATE NOCASE)
          + (SELECT COUNT(*) FROM nodes p WHERE p.org_id = 'default' AND p.node_id IS NOT NULL AND p.node = mcp_servers.registered_by COLLATE NOCASE)
        ) = 1 THEN
            CASE
                WHEN EXISTS (SELECT 1 FROM org_memberships m WHERE m.org_id = 'default' AND m.name = mcp_servers.registered_by COLLATE NOCASE) THEN 'user'
                WHEN EXISTS (SELECT 1 FROM agents p WHERE p.org_id = 'default' AND p.agent_id IS NOT NULL AND p.label = mcp_servers.registered_by COLLATE NOCASE) THEN 'agent'
                WHEN EXISTS (SELECT 1 FROM nodes p WHERE p.org_id = 'default' AND p.node_id IS NOT NULL AND p.node = mcp_servers.registered_by COLLATE NOCASE) THEN 'node'
            END
        ELSE NULL
    END,
    registered_by_id = CASE
        WHEN (
            (SELECT COUNT(*) FROM org_memberships m WHERE m.org_id = 'default' AND m.name = mcp_servers.registered_by COLLATE NOCASE)
          + (SELECT COUNT(*) FROM agents p WHERE p.org_id = 'default' AND p.agent_id IS NOT NULL AND p.label = mcp_servers.registered_by COLLATE NOCASE)
          + (SELECT COUNT(*) FROM nodes p WHERE p.org_id = 'default' AND p.node_id IS NOT NULL AND p.node = mcp_servers.registered_by COLLATE NOCASE)
        ) = 1 THEN
            COALESCE(
                (SELECT m.user_id FROM org_memberships m WHERE m.org_id = 'default' AND m.name = mcp_servers.registered_by COLLATE NOCASE),
                (SELECT p.agent_id FROM agents p WHERE p.org_id = 'default' AND p.agent_id IS NOT NULL AND p.label = mcp_servers.registered_by COLLATE NOCASE),
                (SELECT p.node_id FROM nodes p WHERE p.org_id = 'default' AND p.node_id IS NOT NULL AND p.node = mcp_servers.registered_by COLLATE NOCASE)
            )
        ELSE NULL
    END
WHERE registered_by IS NOT NULL AND registered_by_id IS NULL;

UPDATE mcp_servers
SET reviewed_by_kind = CASE
        WHEN (
            (SELECT COUNT(*) FROM org_memberships m WHERE m.org_id = 'default' AND m.name = mcp_servers.reviewed_by COLLATE NOCASE)
          + (SELECT COUNT(*) FROM agents p WHERE p.org_id = 'default' AND p.agent_id IS NOT NULL AND p.label = mcp_servers.reviewed_by COLLATE NOCASE)
          + (SELECT COUNT(*) FROM nodes p WHERE p.org_id = 'default' AND p.node_id IS NOT NULL AND p.node = mcp_servers.reviewed_by COLLATE NOCASE)
        ) = 1 THEN
            CASE
                WHEN EXISTS (SELECT 1 FROM org_memberships m WHERE m.org_id = 'default' AND m.name = mcp_servers.reviewed_by COLLATE NOCASE) THEN 'user'
                WHEN EXISTS (SELECT 1 FROM agents p WHERE p.org_id = 'default' AND p.agent_id IS NOT NULL AND p.label = mcp_servers.reviewed_by COLLATE NOCASE) THEN 'agent'
                WHEN EXISTS (SELECT 1 FROM nodes p WHERE p.org_id = 'default' AND p.node_id IS NOT NULL AND p.node = mcp_servers.reviewed_by COLLATE NOCASE) THEN 'node'
            END
        ELSE NULL
    END,
    reviewed_by_id = CASE
        WHEN (
            (SELECT COUNT(*) FROM org_memberships m WHERE m.org_id = 'default' AND m.name = mcp_servers.reviewed_by COLLATE NOCASE)
          + (SELECT COUNT(*) FROM agents p WHERE p.org_id = 'default' AND p.agent_id IS NOT NULL AND p.label = mcp_servers.reviewed_by COLLATE NOCASE)
          + (SELECT COUNT(*) FROM nodes p WHERE p.org_id = 'default' AND p.node_id IS NOT NULL AND p.node = mcp_servers.reviewed_by COLLATE NOCASE)
        ) = 1 THEN
            COALESCE(
                (SELECT m.user_id FROM org_memberships m WHERE m.org_id = 'default' AND m.name = mcp_servers.reviewed_by COLLATE NOCASE),
                (SELECT p.agent_id FROM agents p WHERE p.org_id = 'default' AND p.agent_id IS NOT NULL AND p.label = mcp_servers.reviewed_by COLLATE NOCASE),
                (SELECT p.node_id FROM nodes p WHERE p.org_id = 'default' AND p.node_id IS NOT NULL AND p.node = mcp_servers.reviewed_by COLLATE NOCASE)
            )
        ELSE NULL
    END
WHERE reviewed_by IS NOT NULL AND reviewed_by_id IS NULL;

UPDATE mcp_servers
SET revoked_by_kind = CASE
        WHEN (
            (SELECT COUNT(*) FROM org_memberships m WHERE m.org_id = 'default' AND m.name = mcp_servers.revoked_by COLLATE NOCASE)
          + (SELECT COUNT(*) FROM agents p WHERE p.org_id = 'default' AND p.agent_id IS NOT NULL AND p.label = mcp_servers.revoked_by COLLATE NOCASE)
          + (SELECT COUNT(*) FROM nodes p WHERE p.org_id = 'default' AND p.node_id IS NOT NULL AND p.node = mcp_servers.revoked_by COLLATE NOCASE)
        ) = 1 THEN
            CASE
                WHEN EXISTS (SELECT 1 FROM org_memberships m WHERE m.org_id = 'default' AND m.name = mcp_servers.revoked_by COLLATE NOCASE) THEN 'user'
                WHEN EXISTS (SELECT 1 FROM agents p WHERE p.org_id = 'default' AND p.agent_id IS NOT NULL AND p.label = mcp_servers.revoked_by COLLATE NOCASE) THEN 'agent'
                WHEN EXISTS (SELECT 1 FROM nodes p WHERE p.org_id = 'default' AND p.node_id IS NOT NULL AND p.node = mcp_servers.revoked_by COLLATE NOCASE) THEN 'node'
            END
        ELSE NULL
    END,
    revoked_by_id = CASE
        WHEN (
            (SELECT COUNT(*) FROM org_memberships m WHERE m.org_id = 'default' AND m.name = mcp_servers.revoked_by COLLATE NOCASE)
          + (SELECT COUNT(*) FROM agents p WHERE p.org_id = 'default' AND p.agent_id IS NOT NULL AND p.label = mcp_servers.revoked_by COLLATE NOCASE)
          + (SELECT COUNT(*) FROM nodes p WHERE p.org_id = 'default' AND p.node_id IS NOT NULL AND p.node = mcp_servers.revoked_by COLLATE NOCASE)
        ) = 1 THEN
            COALESCE(
                (SELECT m.user_id FROM org_memberships m WHERE m.org_id = 'default' AND m.name = mcp_servers.revoked_by COLLATE NOCASE),
                (SELECT p.agent_id FROM agents p WHERE p.org_id = 'default' AND p.agent_id IS NOT NULL AND p.label = mcp_servers.revoked_by COLLATE NOCASE),
                (SELECT p.node_id FROM nodes p WHERE p.org_id = 'default' AND p.node_id IS NOT NULL AND p.node = mcp_servers.revoked_by COLLATE NOCASE)
            )
        ELSE NULL
    END
WHERE revoked_by IS NOT NULL AND revoked_by_id IS NULL;

CREATE TRIGGER mcp_servers_registered_by_id_check BEFORE INSERT ON mcp_servers
WHEN (NEW.registered_by_kind IS NULL) IS NOT (NEW.registered_by_id IS NULL)
  OR (NEW.registered_by_id IS NOT NULL AND NOT (
      (NEW.registered_by_kind = 'agent' AND NEW.registered_by_id IS (SELECT p.agent_id FROM agents p WHERE p.org_id = 'default' AND p.label = NEW.registered_by COLLATE NOCASE))
   OR (NEW.registered_by_kind = 'node' AND NEW.registered_by_id IS (SELECT p.node_id FROM nodes p WHERE p.org_id = 'default' AND p.node = NEW.registered_by COLLATE NOCASE))
   OR (NEW.registered_by_kind = 'user' AND NEW.registered_by_id IS (SELECT m.user_id FROM org_memberships m WHERE m.org_id = 'default' AND m.name = NEW.registered_by COLLATE NOCASE))
  ))
BEGIN SELECT RAISE(ABORT, 'mcp_servers.registered_by_id does not match a default-org principal for registered_by'); END;

CREATE TRIGGER mcp_servers_registered_by_id_check_update BEFORE UPDATE OF registered_by, registered_by_kind, registered_by_id ON mcp_servers
WHEN (NEW.registered_by_kind IS NULL) IS NOT (NEW.registered_by_id IS NULL)
  OR (NEW.registered_by_id IS NOT NULL AND NOT (
      (NEW.registered_by_kind = 'agent' AND NEW.registered_by_id IS (SELECT p.agent_id FROM agents p WHERE p.org_id = 'default' AND p.label = NEW.registered_by COLLATE NOCASE))
   OR (NEW.registered_by_kind = 'node' AND NEW.registered_by_id IS (SELECT p.node_id FROM nodes p WHERE p.org_id = 'default' AND p.node = NEW.registered_by COLLATE NOCASE))
   OR (NEW.registered_by_kind = 'user' AND NEW.registered_by_id IS (SELECT m.user_id FROM org_memberships m WHERE m.org_id = 'default' AND m.name = NEW.registered_by COLLATE NOCASE))
  ))
BEGIN SELECT RAISE(ABORT, 'mcp_servers.registered_by_id does not match a default-org principal for registered_by'); END;

CREATE TRIGGER mcp_servers_reviewed_by_id_check BEFORE INSERT ON mcp_servers
WHEN (NEW.reviewed_by_kind IS NULL) IS NOT (NEW.reviewed_by_id IS NULL)
  OR (NEW.reviewed_by_id IS NOT NULL AND NOT (
      (NEW.reviewed_by_kind = 'agent' AND NEW.reviewed_by_id IS (SELECT p.agent_id FROM agents p WHERE p.org_id = 'default' AND p.label = NEW.reviewed_by COLLATE NOCASE))
   OR (NEW.reviewed_by_kind = 'node' AND NEW.reviewed_by_id IS (SELECT p.node_id FROM nodes p WHERE p.org_id = 'default' AND p.node = NEW.reviewed_by COLLATE NOCASE))
   OR (NEW.reviewed_by_kind = 'user' AND NEW.reviewed_by_id IS (SELECT m.user_id FROM org_memberships m WHERE m.org_id = 'default' AND m.name = NEW.reviewed_by COLLATE NOCASE))
  ))
BEGIN SELECT RAISE(ABORT, 'mcp_servers.reviewed_by_id does not match a default-org principal for reviewed_by'); END;

CREATE TRIGGER mcp_servers_reviewed_by_id_check_update BEFORE UPDATE OF reviewed_by, reviewed_by_kind, reviewed_by_id ON mcp_servers
WHEN (NEW.reviewed_by_kind IS NULL) IS NOT (NEW.reviewed_by_id IS NULL)
  OR (NEW.reviewed_by_id IS NOT NULL AND NOT (
      (NEW.reviewed_by_kind = 'agent' AND NEW.reviewed_by_id IS (SELECT p.agent_id FROM agents p WHERE p.org_id = 'default' AND p.label = NEW.reviewed_by COLLATE NOCASE))
   OR (NEW.reviewed_by_kind = 'node' AND NEW.reviewed_by_id IS (SELECT p.node_id FROM nodes p WHERE p.org_id = 'default' AND p.node = NEW.reviewed_by COLLATE NOCASE))
   OR (NEW.reviewed_by_kind = 'user' AND NEW.reviewed_by_id IS (SELECT m.user_id FROM org_memberships m WHERE m.org_id = 'default' AND m.name = NEW.reviewed_by COLLATE NOCASE))
  ))
BEGIN SELECT RAISE(ABORT, 'mcp_servers.reviewed_by_id does not match a default-org principal for reviewed_by'); END;

CREATE TRIGGER mcp_servers_revoked_by_id_check BEFORE INSERT ON mcp_servers
WHEN (NEW.revoked_by_kind IS NULL) IS NOT (NEW.revoked_by_id IS NULL)
  OR (NEW.revoked_by_id IS NOT NULL AND NOT (
      (NEW.revoked_by_kind = 'agent' AND NEW.revoked_by_id IS (SELECT p.agent_id FROM agents p WHERE p.org_id = 'default' AND p.label = NEW.revoked_by COLLATE NOCASE))
   OR (NEW.revoked_by_kind = 'node' AND NEW.revoked_by_id IS (SELECT p.node_id FROM nodes p WHERE p.org_id = 'default' AND p.node = NEW.revoked_by COLLATE NOCASE))
   OR (NEW.revoked_by_kind = 'user' AND NEW.revoked_by_id IS (SELECT m.user_id FROM org_memberships m WHERE m.org_id = 'default' AND m.name = NEW.revoked_by COLLATE NOCASE))
  ))
BEGIN SELECT RAISE(ABORT, 'mcp_servers.revoked_by_id does not match a default-org principal for revoked_by'); END;

CREATE TRIGGER mcp_servers_revoked_by_id_check_update BEFORE UPDATE OF revoked_by, revoked_by_kind, revoked_by_id ON mcp_servers
WHEN (NEW.revoked_by_kind IS NULL) IS NOT (NEW.revoked_by_id IS NULL)
  OR (NEW.revoked_by_id IS NOT NULL AND NOT (
      (NEW.revoked_by_kind = 'agent' AND NEW.revoked_by_id IS (SELECT p.agent_id FROM agents p WHERE p.org_id = 'default' AND p.label = NEW.revoked_by COLLATE NOCASE))
   OR (NEW.revoked_by_kind = 'node' AND NEW.revoked_by_id IS (SELECT p.node_id FROM nodes p WHERE p.org_id = 'default' AND p.node = NEW.revoked_by COLLATE NOCASE))
   OR (NEW.revoked_by_kind = 'user' AND NEW.revoked_by_id IS (SELECT m.user_id FROM org_memberships m WHERE m.org_id = 'default' AND m.name = NEW.revoked_by COLLATE NOCASE))
  ))
BEGIN SELECT RAISE(ABORT, 'mcp_servers.revoked_by_id does not match a default-org principal for revoked_by'); END;
",
};

/// Ledger channel of registry changes.
pub const REGISTRY_CHANNEL: &str = "agent.mcp_server";
/// The organization whose managed secrets a downstream MCP server's
/// credentials are. MCP servers are hub-scoped (`mcp_servers` is a hub
/// table and only hub operators register them), so their secrets are the
/// default organization's, which operates the hub.
pub(crate) const HUB_SECRETS_ORG: &str = ua_core::DEFAULT_ORG;
const MAX_TOOLS: usize = 256;

/// Refuse another organization's caller on the MCP server registry
/// (`mcp_server_list`) and on `mcp_gateway`, every action, static `list`
/// included. Every downstream server is the hub's, the default
/// organization's: a stdio server is a process the hub spawns on its own
/// host, with the hub's filesystem and network; a Streamable HTTP server is
/// reached from the hub's network position (loopback, tailnet and private
/// ranges its `address_scope` admits), secrets or not; an injected
/// credential is the default organization's managed secret; and the
/// registration itself (URL or command, address scope, secret names and
/// whether each is stored, review state) is the hub's configuration. Until
/// servers are per organization, another organization learns none of it.
///
/// A [`crate::registry::PreGate`]: it depends on the caller alone, so the
/// registry refuses before any approval gate can park an approval for the
/// call. The handlers check it again, first.
pub(crate) fn require_hub_org(_: &ua_core::Config, caller: &Caller, _args: &Value) -> UaResult<()> {
    if caller.org_id == HUB_SECRETS_ORG {
        return Ok(());
    }
    Err(UaError::denied(
        "org_unsupported",
        "MCP servers are the hub's: each runs as a process on the hub or is reached from the hub's network, \
         with the hub's credentials, and serves the default organization only; nothing was read, started or sent",
    ))
}
const MAX_ARGS: usize = 64;
const MAX_ARG_CHARS: usize = 1024;
const MAX_ENV: usize = 32;
const MAX_ENV_VALUE: usize = 4096;
const MAX_SECRETS: usize = 8;
pub const DEFAULT_TIMEOUT_S: u64 = 30;
const MAX_TIMEOUT_S: u64 = 120;
const MAX_REVIEW_DAYS: u32 = 365;
/// Maximum executable size hashed for stdio binary pinning (512 MiB).
const MAX_BINARY_HASH_BYTES: u64 = 512 * 1024 * 1024;

/// Compute the lowercase hex SHA-256 of the executable regular file at `command`.
///
/// Opens with `O_NONBLOCK` on Unix and verifies `metadata().is_file()` so a
/// FIFO, device node, or directory can never block or bypass the check.
pub fn hash_stdio_binary(command: &str) -> UaResult<String> {
    use std::io::Read;
    let path = std::path::Path::new(command);
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let mut file = opts.open(path).map_err(|_| {
        UaError::denied(
            "binary_unreadable",
            "the stdio MCP server binary could not be opened for digest verification",
        )
    })?;
    let meta = file.metadata().map_err(|_| {
        UaError::denied(
            "binary_unreadable",
            "the stdio MCP server binary metadata could not be read for digest verification",
        )
    })?;
    if !meta.is_file() {
        return Err(UaError::denied(
            "binary_unreadable",
            "the stdio MCP server command must resolve to a regular executable file",
        ));
    }
    if meta.len() > MAX_BINARY_HASH_BYTES {
        return Err(UaError::denied(
            "binary_unreadable",
            "the stdio MCP server binary exceeds the maximum digest verification size",
        ));
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|_| {
            UaError::denied(
                "binary_unreadable",
                "the stdio MCP server binary could not be read for digest verification",
            )
        })?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_BINARY_HASH_BYTES {
            return Err(UaError::denied(
                "binary_unreadable",
                "the stdio MCP server binary exceeds the maximum digest verification size",
            ));
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Async wrapper around [`hash_stdio_binary`] so multi-megabyte executables are
/// never hashed on a Tokio worker thread or under a SQLite write lock.
pub async fn hash_stdio_binary_async(command: String) -> UaResult<String> {
    ua_store::hold::spawn_blocking(move || hash_stdio_binary(&command))
        .await
        .map_err(|_| UaError::internal("stdio binary hash task failed"))?
}

/// Compile-time proof token returned by [`verify_stdio_binary`] and required by
/// `gateway::open` / `gateway::open_stdio` so no stdio child can ever be spawned
/// without verifying its binary digest first.
#[cfg(feature = "mcp-gateway")]
pub(super) struct VerifiedBinary(());

/// Verify a stdio MCP server's executable digest before decrypting secrets or
/// spawning a child process (#2899).
///
/// - When `spec.binary_sha256` is pinned, the file at `spec.command` must hash
///   to that exact SHA-256; any mismatch refuses with `binary_digest_mismatch`
///   and an unreadable/missing/non-regular file refuses with `binary_unreadable`.
/// - When `spec.binary_sha256` is absent and the server injects managed
///   secrets, refuses with `binary_not_pinned` so secrets are never handed to
///   an unpinned binary.
#[cfg(feature = "mcp-gateway")]
pub(super) async fn verify_stdio_binary(server: &Server) -> UaResult<VerifiedBinary> {
    if server.spec.transport != TransportKind::Stdio {
        return Ok(VerifiedBinary(()));
    }
    let command = server.spec.command.as_deref().unwrap_or("");
    let Some(expected) = server.spec.binary_sha256.as_deref() else {
        if !server.spec.secrets.is_empty() {
            return Err(UaError::denied(
                "binary_not_pinned",
                format!(
                    "MCP server {:?}: stdio server injects secrets without a pinned binary_sha256; \
                     re-register or run mcp_server_review to pin the binary digest",
                    server.name
                ),
            ));
        }
        return Ok(VerifiedBinary(()));
    };
    let actual = hash_stdio_binary_async(command.to_string()).await?;
    if actual != expected {
        return Err(UaError::denied(
            "binary_digest_mismatch",
            format!(
                "MCP server {:?}: stdio binary digest changed since approval (expected {expected}, got {actual}); \
                 revoke and re-register or update config",
                server.name
            ),
        ));
    }
    Ok(VerifiedBinary(()))
}

/// Recursively sort JSON object keys so semantically identical schemas hash
/// identically regardless of key insertion order.
fn canonicalize_json(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            let mut out = serde_json::Map::new();
            for (k, val) in entries {
                out.insert(k.clone(), canonicalize_json(val));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

/// Canonical lowercase hex SHA-256 of a downstream MCP tool's advertised
/// `(name, description, input_schema)` definition.
pub fn tool_definition_sha256(name: &str, description: Option<&str>, input_schema: &Value) -> String {
    let canonical = canonicalize_json(&json!({
        "name": name,
        "description": description.unwrap_or(""),
        "input_schema": input_schema,
    }));
    let bytes = serde_json::to_string(&canonical).unwrap_or_default();
    hex::encode(Sha256::digest(bytes.as_bytes()))
}

// --- the spec -------------------------------------------------------------------

/// How the hub reaches a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TransportKind {
    /// A child process speaking MCP on stdin/stdout.
    Stdio,
    /// MCP Streamable HTTP at a URL.
    StreamableHttp,
}

/// What a downstream tool does, as the reviewer classified it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    /// Changes nothing. Allowed to the server's `read_profiles`.
    Read,
    /// Anything else. Every call needs a one-time human approval.
    Write,
}

impl Access {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

/// One managed secret injected into a server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretRef {
    /// Managed secret name. It must be bound to consumer `mcp:<server>`.
    pub secret: String,
    /// `bearer` (HTTP `Authorization: Bearer`), `header:<Name>` (another HTTP
    /// header) or `env:<NAME>` (an environment variable of a stdio child).
    pub inject: String,
}

/// Where a secret goes, parsed from [`SecretRef::inject`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inject {
    Bearer,
    Header(String),
    Env(String),
}

/// A downstream MCP server as registered and reviewed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServerSpec {
    /// `stdio` or `streamable_http`.
    pub transport: TransportKind,
    /// stdio: absolute path of the program. Run without a shell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// stdio: lowercase hex SHA-256 of the executable file. Computed and
    /// pinned at registration or review when omitted; verified before every
    /// spawn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_sha256: Option<String>,
    /// stdio: arguments (at most 64, 1024 characters each).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// stdio: absolute working directory (default: the system temp directory).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// stdio: extra non-secret environment for the child. The child never
    /// inherits the hub's environment; credentials go in `secrets`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// streamable_http: the endpoint URL. https, or http to a loopback or
    /// private address; no credentials, query or fragment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// streamable_http: the only addresses the host may resolve to
    /// (`public`, `private` or `loopback`; default `public`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_scope: Option<AddressScope>,
    /// Managed secrets injected by name (at most 8).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<SecretRef>,
    /// Every downstream tool the gateway may call, classified `read` or
    /// `write` (1-256). Any other tool is refused.
    pub tools: BTreeMap<String, Access>,
    /// Optional lowercase hex SHA-256 pins of downstream tool definitions
    /// (`{"description": ..., "input_schema": ..., "name": ...}`, canonical JSON),
    /// keyed by catalogued tool name. When present for a tool, `mcp_gateway`
    /// verifies the server's live `tools/list` definition before every call and
    /// refuses with `tool_definition_changed` on drift, omission, or duplicates.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tool_sha256: BTreeMap<String, String>,
    /// Profiles whose sessions may call the read tools. Empty: humans and
    /// configured operator identities only. Anonymous callers never read from
    /// a server with secrets. Writes always need a human approval.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_profiles: Vec<String>,
    /// Seconds one gateway call may take, connection included (1-120, default 30).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_s: Option<u64>,
}

/// `[a-z0-9][a-z0-9_-]{0,63}`.
pub fn check_server_name(name: &str) -> UaResult<()> {
    let mut chars = name.chars();
    let ok = name.len() <= 64
        && chars.next().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'));
    if ok { Ok(()) } else { Err(UaError::invalid("server name must match [a-z0-9][a-z0-9_-]{0,63}")) }
}

/// MCP tool names: 1-128 of `[A-Za-z0-9_.-]`.
fn check_tool_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
}

fn env_name_ok(name: &str) -> bool {
    let mut chars = name.chars();
    name.len() <= 64
        && chars.next().is_some_and(|c| c.is_ascii_uppercase() || c == '_')
        && chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// Names a child's environment may never carry from the spec: loader and
/// interpreter hooks and the hub's own namespace.
fn env_reserved(name: &str) -> bool {
    matches!(
        name,
        "PATH"
            | "PYTHONPATH"
            | "PYTHONSTARTUP"
            | "NODE_OPTIONS"
            | "PERL5LIB"
            | "RUBYOPT"
            | "BASH_ENV"
            | "ENV"
    ) || name.starts_with("LD_")
        || name.starts_with("DYLD_")
        || name.starts_with("UA_")
}

/// HTTP headers a secret may not be injected as.
fn header_reserved(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    matches!(
        n.as_str(),
        "host"
            | "authorization"
            | "content-length"
            | "content-type"
            | "content-encoding"
            | "accept"
            | "accept-encoding"
            | "connection"
            | "transfer-encoding"
            | "te"
            | "upgrade"
            | "cookie"
            | "last-event-id"
            | "proxy-authorization"
    ) || n.starts_with("mcp-")
}

impl SecretRef {
    pub fn parse(&self) -> UaResult<Inject> {
        let bad = || {
            UaError::invalid(format!(
                "secret {:?}: inject must be `bearer`, `header:<Name>` or `env:<NAME>`",
                self.secret
            ))
        };
        if self.inject == "bearer" {
            return Ok(Inject::Bearer);
        }
        if let Some(h) = self.inject.strip_prefix("header:") {
            if h.is_empty() || h.len() > 64 || !h.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                return Err(bad());
            }
            if header_reserved(h) {
                return Err(UaError::invalid(format!("secret {:?}: header {h:?} is reserved", self.secret)));
            }
            return Ok(Inject::Header(h.to_string()));
        }
        if let Some(e) = self.inject.strip_prefix("env:") {
            if !env_name_ok(e) {
                return Err(bad());
            }
            if env_reserved(e) {
                return Err(UaError::invalid(format!("secret {:?}: {e:?} is a reserved name", self.secret)));
            }
            return Ok(Inject::Env(e.to_string()));
        }
        Err(bad())
    }
}

/// The URL parts the gateway pins to.
#[derive(Debug, Clone)]
pub struct Endpoint {
    pub url: url::Url,
    /// Lowercased host as it appears in the URL (an IP literal without brackets).
    pub host: String,
    pub literal: Option<std::net::IpAddr>,
    pub scope: AddressScope,
}

fn check_url(raw: &str, scope: AddressScope) -> UaResult<Endpoint> {
    let url = url::Url::parse(raw).map_err(|_| UaError::invalid("url is not a valid URL"))?;
    let scheme = url.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(UaError::invalid("url must be https or http"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(UaError::invalid("url must not carry credentials; use secrets"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(UaError::invalid("url must not carry a query or fragment"));
    }
    let (host, literal) = match url.host() {
        Some(url::Host::Domain(d)) => (d.trim_end_matches('.').to_ascii_lowercase(), None),
        Some(url::Host::Ipv4(ip)) => (ip.to_string(), Some(std::net::IpAddr::V4(ip))),
        Some(url::Host::Ipv6(ip)) => (ip.to_string(), Some(std::net::IpAddr::V6(ip))),
        None => return Err(UaError::invalid("url has no host")),
    };
    if host.is_empty() {
        return Err(UaError::invalid("url has no host"));
    }
    match literal {
        Some(ip) => {
            if !scope::allowed(ip, scope) {
                return Err(UaError::invalid(format!(
                    "url host {ip} is not a {} address; register the scope it belongs to",
                    scope.as_str()
                )));
            }
        }
        None => {
            if scope::names_loopback(&host) && scope != AddressScope::Loopback {
                return Err(UaError::invalid(format!(
                    "url host {host:?} is loopback; register address_scope loopback"
                )));
            }
            if host.rsplit('.').next().is_some_and(|l| l.chars().all(|c| c.is_ascii_digit())) {
                return Err(UaError::invalid(format!(
                    "url host {host:?} is a non-canonical numeric address"
                )));
            }
        }
    }
    if scheme == "http" && scope == AddressScope::Public {
        return Err(UaError::invalid("url must be https, or http to a loopback or private address"));
    }
    Ok(Endpoint { url, host, literal, scope })
}

impl ServerSpec {
    /// Validate and normalize in place (defaults made explicit, so the spec
    /// hash is stable). `server` is the name it is registered under.
    pub fn normalize(&mut self, server: &str) -> UaResult<()> {
        check_server_name(server)?;
        if self.tools.is_empty() || self.tools.len() > MAX_TOOLS {
            return Err(UaError::invalid(format!("tools must classify 1-{MAX_TOOLS} downstream tools")));
        }
        if let Some(bad) = self.tools.keys().find(|t| !check_tool_name(t)) {
            return Err(UaError::invalid(format!("tool name {bad:?} is not a valid MCP tool name")));
        }
        let mut normalized_pins = BTreeMap::new();
        for (tool_name, raw_digest) in &self.tool_sha256 {
            if !self.tools.contains_key(tool_name) {
                return Err(UaError::invalid(format!(
                    "tool_sha256 entry {tool_name:?} is not listed in tools"
                )));
            }
            let norm = raw_digest.trim().to_ascii_lowercase();
            if norm.len() != 64 || !norm.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(UaError::invalid(format!(
                    "tool_sha256 for {tool_name:?} must be a 64-character hex SHA-256 digest"
                )));
            }
            normalized_pins.insert(tool_name.clone(), norm);
        }
        self.tool_sha256 = normalized_pins;
        // Validated, never rewritten: a stored legacy alias is part of the
        // spec hash its approval was granted for.
        for p in &self.read_profiles {
            Profile::parse_assignable_id(p).map_err(UaError::invalid)?;
        }
        self.read_profiles.sort();
        self.read_profiles.dedup();
        let timeout = self.timeout_s.unwrap_or(DEFAULT_TIMEOUT_S);
        if !(1..=MAX_TIMEOUT_S).contains(&timeout) {
            return Err(UaError::invalid(format!("timeout_s must be 1-{MAX_TIMEOUT_S}")));
        }
        self.timeout_s = Some(timeout);
        if self.secrets.len() > MAX_SECRETS {
            return Err(UaError::invalid(format!("at most {MAX_SECRETS} secrets")));
        }
        let mut targets = Vec::new();
        for s in &self.secrets {
            managed_secrets::check_name(&s.secret)?;
            let inject = s.parse()?;
            let ok = matches!(
                (&inject, self.transport),
                (Inject::Env(_), TransportKind::Stdio)
                    | (Inject::Bearer | Inject::Header(_), TransportKind::StreamableHttp)
            );
            if !ok {
                return Err(UaError::invalid(format!(
                    "secret {:?}: {} cannot be injected into a {} server",
                    s.secret,
                    s.inject,
                    if self.transport == TransportKind::Stdio { "stdio" } else { "streamable_http" }
                )));
            }
            let target = match &inject {
                Inject::Bearer => "bearer".to_string(),
                Inject::Header(h) => format!("header:{}", h.to_ascii_lowercase()),
                Inject::Env(e) => format!("env:{e}"),
            };
            if targets.contains(&target) {
                return Err(UaError::invalid(format!("two secrets are injected as {target}")));
            }
            targets.push(target);
        }
        match self.transport {
            TransportKind::Stdio => {
                if self.url.is_some() || self.address_scope.is_some() {
                    return Err(UaError::invalid("a stdio server takes no url or address_scope"));
                }
                let command = self.command.as_deref().unwrap_or("");
                let path = std::path::Path::new(command);
                if command.is_empty()
                    || command.contains('\0')
                    || !path.is_absolute()
                    || path.components().any(|c| matches!(c, std::path::Component::ParentDir))
                {
                    return Err(UaError::invalid(
                        "a stdio server needs command: an absolute path to the program",
                    ));
                }
                if let Some(raw_digest) = self.binary_sha256.as_deref() {
                    let norm = raw_digest.trim().to_ascii_lowercase();
                    if norm.len() != 64 || !norm.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(UaError::invalid(
                            "binary_sha256 must be a 64-character hex SHA-256 digest",
                        ));
                    }
                    self.binary_sha256 = Some(norm);
                }
                if self.args.len() > MAX_ARGS
                    || self.args.iter().any(|a| a.chars().count() > MAX_ARG_CHARS || a.contains('\0'))
                {
                    return Err(UaError::invalid(format!(
                        "args must be at most {MAX_ARGS} strings of at most {MAX_ARG_CHARS} characters"
                    )));
                }
                if let Some(cwd) = &self.cwd
                    && !std::path::Path::new(cwd).is_absolute()
                {
                    return Err(UaError::invalid("cwd must be an absolute path"));
                }
                if self.env.len() > MAX_ENV {
                    return Err(UaError::invalid(format!("at most {MAX_ENV} env entries")));
                }
                for (k, v) in &self.env {
                    if !env_name_ok(k) || v.contains('\0') || v.len() > MAX_ENV_VALUE {
                        return Err(UaError::invalid(format!("env entry {k:?} is not usable")));
                    }
                    if env_reserved(k) {
                        return Err(UaError::invalid(format!("env may not set {k:?}")));
                    }
                    if looks_secret(k) {
                        return Err(UaError::invalid(format!(
                            "env {k:?} looks like a credential; store it with managed_secret_set and inject it \
                             with secrets: [{{secret, inject: \"env:{k}\"}}]"
                        )));
                    }
                    if targets.contains(&format!("env:{k}")) {
                        return Err(UaError::invalid(format!("env {k:?} is also a secret target")));
                    }
                }
            }
            TransportKind::StreamableHttp => {
                if self.command.is_some()
                    || self.binary_sha256.is_some()
                    || !self.args.is_empty()
                    || self.cwd.is_some()
                    || !self.env.is_empty()
                {
                    return Err(UaError::invalid(
                        "a streamable_http server takes no command, binary_sha256, args, cwd or env",
                    ));
                }
                let scope = *self.address_scope.get_or_insert(AddressScope::Public);
                let raw = self
                    .url
                    .as_deref()
                    .ok_or_else(|| UaError::invalid("a streamable_http server needs url"))?;
                let ep = check_url(raw, scope)?;
                self.url = Some(ep.url.to_string());
            }
        }
        Ok(())
    }

    /// The URL parts, for a validated streamable_http spec.
    pub fn endpoint(&self) -> UaResult<Endpoint> {
        let scope = self.address_scope.unwrap_or(AddressScope::Public);
        check_url(self.url.as_deref().unwrap_or(""), scope)
    }

    /// Hex SHA-256 of the canonical JSON form.
    pub fn sha256(&self) -> String {
        let canon = serde_json::to_string(self).unwrap_or_default();
        hex::encode(Sha256::digest(canon.as_bytes()))
    }

    pub fn timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.timeout_s.unwrap_or(DEFAULT_TIMEOUT_S))
    }

    /// Whether `caller` may call this server's read tools. An anonymous
    /// caller never reads from a server that injects secrets; an empty
    /// `read_profiles` admits humans and configured operator identities only.
    pub fn reads_allowed(&self, cfg: &Config, caller: &Caller) -> bool {
        if caller.kind == ua_core::ActorKind::Anonymous && !self.secrets.is_empty() {
            return false;
        }
        if ua_org::authz::human(caller) {
            return true;
        }
        if self.read_profiles.is_empty() {
            return managed_secrets::is_secret_admin(cfg, caller);
        }
        self.read_profiles.iter().any(|p| {
            Profile::canonical_name(p) == Some(caller.profile.as_str()) || p.trim() == caller.profile.as_str()
        })
    }
}

// --- effective servers -----------------------------------------------------------

/// Where a server was declared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Registry,
    Config,
}

impl Source {
    fn as_str(self) -> &'static str {
        match self {
            Self::Registry => "registry",
            Self::Config => "config",
        }
    }
}

/// One server with its review state, ready for the gateway.
#[derive(Debug, Clone)]
pub struct Server {
    pub name: String,
    pub source: Source,
    pub spec: ServerSpec,
    pub spec_sha256: String,
    pub review_expires_at: Option<String>,
    pub reviewed_by: Option<String>,
    pub revoked_at: Option<String>,
    pub registered_by: Option<String>,
    pub registered_at: Option<String>,
}

impl Server {
    /// `active`, `revoked`, `review_expired` or `review_required`.
    pub fn status(&self) -> &'static str {
        if self.revoked_at.is_some() {
            return "revoked";
        }
        match self.review_expires_at.as_deref().and_then(ua_core::time::parse_ts) {
            None => "review_required",
            Some(t) if t <= jiff::Timestamp::now() => "review_expired",
            Some(_) => "active",
        }
    }

    /// The refusal for a server that may not be called, or `Ok`.
    pub fn usable(&self) -> UaResult<()> {
        match self.status() {
            "active" => Ok(()),
            "revoked" => {
                Err(UaError::denied("server_revoked", format!("MCP server {:?} is revoked", self.name)))
            }
            "review_expired" => Err(UaError::denied(
                "review_expired",
                format!(
                    "the review of MCP server {:?} expired at {}; renew it with mcp_server_review",
                    self.name,
                    self.review_expires_at.as_deref().unwrap_or("?")
                ),
            )),
            _ => Err(UaError::denied(
                "review_required",
                format!(
                    "MCP server {:?} has no review window; set review_expires_at in config or run mcp_server_review",
                    self.name
                ),
            )),
        }
    }

    fn public(&self, conn: &Connection) -> Value {
        let secrets: Vec<Value> = self
            .spec
            .secrets
            .iter()
            .map(|s| {
                let stored =
                    managed_secrets::bound_to(conn, HUB_SECRETS_ORG, &s.secret, &mcp_consumer(&self.name))
                        .unwrap_or(false);
                json!({ "secret": s.secret, "inject": s.inject, "stored": stored })
            })
            .collect();
        let (reads, writes): (Vec<_>, Vec<_>) =
            self.spec.tools.iter().partition(|(_, a)| **a == Access::Read);
        json!({
            "name": self.name,
            "source": self.source.as_str(),
            "status": self.status(),
            "transport": self.spec.transport,
            "command": self.spec.command,
            "binary_sha256": self.spec.binary_sha256,
            "args": self.spec.args,
            "url": self.spec.url,
            "address_scope": self.spec.address_scope,
            "secrets": secrets,
            "consumer": mcp_consumer(&self.name),
            "read_tools": reads.into_iter().map(|(t, _)| t).collect::<Vec<_>>(),
            "write_tools": writes.into_iter().map(|(t, _)| t).collect::<Vec<_>>(),
            "tool_sha256": self.spec.tool_sha256,
            "read_profiles": self.spec.read_profiles,
            "timeout_s": self.spec.timeout_s,
            "spec_sha256": self.spec_sha256,
            "review_expires_at": self.review_expires_at,
            "reviewed_by": self.reviewed_by,
            "revoked_at": self.revoked_at,
            "registered_by": self.registered_by,
            "registered_at": self.registered_at,
        })
    }
}

/// A stored registry row.
struct Row {
    source: String,
    spec_json: String,
    spec_sha256: String,
    registered_by: String,
    registered_at: String,
    reviewed_by: Option<String>,
    review_expires_at: Option<String>,
    revoked_at: Option<String>,
}

fn load_row(conn: &Connection, name: &str) -> UaResult<Option<Row>> {
    Ok(conn
        .query_row(
            "SELECT source, spec_json, spec_sha256, registered_by, registered_at, reviewed_by, review_expires_at, \
             revoked_at FROM mcp_servers WHERE name = ?1",
            [name],
            |r| {
                Ok(Row {
                    source: r.get(0)?,
                    spec_json: r.get(1)?,
                    spec_sha256: r.get(2)?,
                    registered_by: r.get(3)?,
                    registered_at: r.get(4)?,
                    reviewed_by: r.get(5)?,
                    review_expires_at: r.get(6)?,
                    revoked_at: r.get(7)?,
                })
            },
        )
        .optional()?)
}

/// A timestamp or a `YYYY-MM-DD` date (midnight UTC), in storage form.
fn parse_expiry(raw: &str) -> Option<String> {
    let t = ua_core::time::parse_ts(raw).or_else(|| ua_core::time::parse_ts(&format!("{raw}T00:00:00Z")))?;
    Some(ua_core::time::format_ts(t))
}

/// Parse one config entry into a spec and its configured review expiry.
fn config_spec(name: &str, raw: &Value) -> UaResult<(ServerSpec, Option<String>)> {
    let Value::Object(map) = raw else {
        return Err(UaError::invalid(format!("[mcp_servers.{name}] must be a table")));
    };
    let mut map = map.clone();
    let expiry = match map.remove("review_expires_at") {
        None => None,
        Some(Value::String(s)) => Some(parse_expiry(&s).ok_or_else(|| {
            UaError::invalid(format!(
                "[mcp_servers.{name}] review_expires_at must be a date or RFC 3339 timestamp"
            ))
        })?),
        Some(_) => {
            return Err(UaError::invalid(format!("[mcp_servers.{name}] review_expires_at must be a string")));
        }
    };
    let mut spec: ServerSpec = serde_json::from_value(Value::Object(map))
        .map_err(|e| UaError::invalid(format!("[mcp_servers.{name}]: {e}")))?;
    spec.normalize(name).map_err(|e| UaError::invalid(format!("[mcp_servers.{name}]: {e}")))?;
    Ok((spec, expiry))
}

fn later(a: Option<String>, b: Option<String>) -> Option<String> {
    match (a, b) {
        (Some(a), Some(b)) => {
            let ta = ua_core::time::parse_ts(&a);
            let tb = ua_core::time::parse_ts(&b);
            if tb > ta { Some(b) } else { Some(a) }
        }
        (a, b) => a.or(b),
    }
}

/// Resolve one server by name: a registry row, or a config entry overlaid
/// with any review or revocation recorded for its exact spec.
pub fn resolve(conn: &Connection, cfg: &Config, name: &str) -> UaResult<Server> {
    let row = load_row(conn, name)?;
    if let Some(raw) = cfg.mcp_servers.get(name) {
        let (spec, cfg_expiry) = config_spec(name, raw).map_err(|e| {
            UaError::denied("server_misconfigured", format!("MCP server {name:?} is misconfigured: {e}"))
        })?;
        let sha = spec.sha256();
        let mut server = Server {
            name: name.to_string(),
            source: Source::Config,
            spec,
            spec_sha256: sha.clone(),
            review_expires_at: cfg_expiry,
            reviewed_by: None,
            revoked_at: None,
            registered_by: None,
            registered_at: None,
        };
        if let Some(row) = row {
            if row.source != "config" {
                return Err(UaError::denied(
                    "server_misconfigured",
                    format!("MCP server {name:?} is declared in config and also registered; remove one"),
                ));
            }
            if row.spec_sha256 == sha {
                server.review_expires_at = later(server.review_expires_at, row.review_expires_at);
                server.reviewed_by = row.reviewed_by;
                server.revoked_at = row.revoked_at;
                // A reviewed config-declared stdio server pins its binary digest
                // in the review row's `spec_json` when the config entry omitted it.
                if server.spec.binary_sha256.is_none()
                    && let Ok(reviewed_spec) = serde_json::from_str::<ServerSpec>(&row.spec_json)
                {
                    server.spec.binary_sha256 = reviewed_spec.binary_sha256;
                }
            }
        }
        return Ok(server);
    }
    let Some(row) = row.filter(|r| r.source == "registry") else {
        return Err(UaError::not_found(format!("no MCP server named {name:?} is registered")));
    };
    let spec: ServerSpec = serde_json::from_str(&row.spec_json).map_err(|_| {
        UaError::denied("server_misconfigured", format!("MCP server {name:?} has a corrupt record"))
    })?;
    if spec.sha256() != row.spec_sha256 {
        return Err(UaError::denied(
            "server_misconfigured",
            format!("MCP server {name:?} has a corrupt record"),
        ));
    }
    Ok(Server {
        name: name.to_string(),
        source: Source::Registry,
        spec,
        spec_sha256: row.spec_sha256,
        review_expires_at: row.review_expires_at,
        reviewed_by: row.reviewed_by,
        revoked_at: row.revoked_at,
        registered_by: Some(row.registered_by),
        registered_at: Some(row.registered_at),
    })
}

/// Result of auditing configured and active registered MCP servers'
/// `read_profiles` against known assignable profiles (built-ins, legacy
/// aliases, `[profile_definitions]` in config, and live `org_profiles` rows in
/// the default organization when `conn` is provided).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReadProfilesAudit {
    /// Number of downstream MCP servers inspected.
    pub server_count: usize,
    /// `(server_name, unknown_profiles)` pairs, sorted by server name.
    pub unknown: Vec<(String, Vec<String>)>,
}

/// Format `(server, unknown_profiles)` entries for doctor diagnostics.
pub fn format_unknown_read_profiles(unknown: &[(String, Vec<String>)]) -> String {
    unknown
        .iter()
        .map(|(server, profiles)| format!("{server}: {}", profiles.join(", ")))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Inspect `read_profiles` of every downstream MCP server declared in `cfg`
/// and every active (unrevoked) registry server in `conn` (when present).
///
/// A profile name is valid when it is an assignable built-in (or legacy
/// compatibility alias), defined under `cfg.profile_definitions`, or a live
/// non-corrupt row in `org_profiles` for the default organization.
pub fn audit_read_profiles(cfg: &Config, conn: Option<&Connection>) -> UaResult<ReadProfilesAudit> {
    let org_defs = match conn {
        Some(c) => ua_store::profiles::load_org_defs(c, HUB_SECRETS_ORG)?,
        None => ua_store::profiles::OrgProfileDefs::default(),
    };
    let known_assignable = |raw: &str| -> bool {
        let trimmed = raw.trim();
        if trimmed.is_empty() || org_defs.corrupt.contains(trimmed) {
            return false;
        }
        trimmed.parse::<Profile>().is_ok_and(|p| p.assignable())
            || cfg.profile_definitions.contains_key(trimmed)
            || org_defs.defs.contains_key(trimmed)
    };
    let collect_unknown = |spec_val: &Value| -> Vec<String> {
        let mut bad = Vec::new();
        if let Some(arr) = spec_val.get("read_profiles").and_then(Value::as_array) {
            for item in arr {
                if let Some(raw) = item.as_str()
                    && !known_assignable(raw)
                {
                    let name = raw.trim().to_string();
                    let label = if name.is_empty() { "<empty>".to_string() } else { name };
                    if !bad.contains(&label) {
                        bad.push(label);
                    }
                }
            }
        }
        bad
    };

    let mut audit = ReadProfilesAudit::default();
    for (name, raw) in &cfg.mcp_servers {
        audit.server_count += 1;
        let bad = collect_unknown(raw);
        if !bad.is_empty() {
            audit.unknown.push((name.clone(), bad));
        }
    }

    if let Some(c) = conn {
        let names = match all_names(c, cfg) {
            Ok(names) => names,
            Err(e) if e.to_string().contains("no such table") => Vec::new(),
            Err(e) => return Err(e),
        };
        for name in names {
            if cfg.mcp_servers.contains_key(&name) {
                continue;
            }
            let Some(row) = load_row(c, &name)? else {
                continue;
            };
            if row.source != "registry" || row.revoked_at.is_some() {
                continue;
            }
            audit.server_count += 1;
            if let Ok(val) = serde_json::from_str::<Value>(&row.spec_json) {
                let bad = collect_unknown(&val);
                if !bad.is_empty() {
                    audit.unknown.push((name, bad));
                }
            }
        }
    }

    audit.unknown.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(audit)
}

/// Every known server name: registry rows and config entries.
fn all_names(conn: &Connection, cfg: &Config) -> UaResult<Vec<String>> {
    let mut stmt = conn.prepare("SELECT name FROM mcp_servers WHERE source = 'registry'")?;
    let mut names: Vec<String> = stmt.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
    names.extend(cfg.mcp_servers.keys().cloned());
    names.sort();
    names.dedup();
    Ok(names)
}

// --- shared gating ---------------------------------------------------------------

/// Who may register, review or revoke: a human or an operator.
fn require_operator(ctx: &ToolCtx, tool: &str) -> UaResult<()> {
    if ctx.caller.kind == ua_core::ActorKind::Anonymous {
        return Err(UaError::denied(
            "identity_required",
            format!("{tool} requires an authenticated identity"),
        ));
    }
    if !managed_secrets::is_secret_admin(ctx.hub.cfg(), &ctx.caller) {
        return Err(UaError::denied("operator_only", format!("{tool} is for a human or an operator")));
    }
    crate::policy::check_prod_action(ctx.hub.cfg(), &ctx.caller, tool).map_err(|r| r.error)
}

/// Attribute a write only when the principal agrees with the stored label.
fn caller_actor<'a>(
    db: &Connection,
    caller: &'a Caller,
) -> UaResult<(&'a str, Option<&'static str>, Option<&'a str>)> {
    let label = caller.label.as_str();
    let (kind, id) = match caller.principal() {
        Some((kind @ ua_core::names::PrincipalKind::User, id)) => {
            // Use the same default-org name lookup as the agreement triggers.
            let matches = ua_store::people::membership_by_name(db, ua_core::DEFAULT_ORG, label)?
                .is_some_and(|membership| membership.user_id == id);
            if matches { (Some(kind.as_str()), Some(id)) } else { (None, None) }
        }
        _ => caller.actor_pair(label),
    };
    Ok((label, kind, id))
}

/// Gate inside a write transaction; `Ok(Err(id))` when pending.
fn gate(
    tx: &mut ua_store::WriteTx<'_>,
    cfg: &Config,
    caller: &Caller,
    tool: &str,
    payload: &Value,
) -> UaResult<Result<i64, i64>> {
    match approvals::gate(tx, cfg, caller, tool, payload)? {
        GateOutcome::Pass { approval_id } => Ok(Ok(approval_id)),
        GateOutcome::Pending { approval_id } => Ok(Err(approval_id)),
        GateOutcome::Denied { approval_id, reason } => Err(UaError::denied(
            "approval_denied",
            format!("approval {approval_id} was denied: {}", reason.unwrap_or_default()),
        )),
    }
}

fn pending(tool: &str, r: Result<Value, i64>) -> UaResult<Value> {
    let mut v = r.map_err(|approval_id| UaError::ApprovalRequired { tool: tool.into(), approval_id })?;
    if !GATEWAY_COMPILED_IN {
        v["gateway_compiled_in"] = json!(false);
        v["note"] = json!(NO_GATEWAY_NOTE);
    }
    Ok(v)
}

fn review_days(cfg: &Config, asked: Option<u32>) -> UaResult<u32> {
    let days = asked.unwrap_or(cfg.mcp_review_ttl_days.clamp(1, MAX_REVIEW_DAYS));
    if !(1..=MAX_REVIEW_DAYS).contains(&days) {
        return Err(UaError::invalid(format!("review_days must be 1-{MAX_REVIEW_DAYS}")));
    }
    Ok(days)
}

fn expiry_after(days: u32) -> String {
    let t = jiff::Timestamp::now()
        .checked_add(jiff::SignedDuration::from_hours(i64::from(days) * 24))
        .unwrap_or(jiff::Timestamp::MAX);
    ua_core::time::format_ts(t)
}

// --- tools -----------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegisterArgs {
    /// Server name, `[a-z0-9][a-z0-9_-]{0,63}`. Its secrets use consumer `mcp:<name>`.
    pub name: String,
    /// The server: transport, command or URL, secrets, tool classification.
    pub server: ServerSpec,
    /// Days the review lasts (1-365, default `mcp_review_ttl_days`).
    pub review_days: Option<u32>,
}

async fn mcp_server_register(ctx: ToolCtx, a: RegisterArgs) -> UaResult<Value> {
    require_operator(&ctx, "mcp_server_register")?;
    if !GATEWAY_COMPILED_IN {
        // Nothing here could call the server: refuse before any approval is
        // parked for it.
        return Err(UaError::denied(
            "gateway_not_built",
            format!("mcp_server_register refused: {NO_GATEWAY_NOTE}; rebuild with the mcp-gateway feature"),
        ));
    }
    let mut spec = a.server;
    spec.normalize(&a.name)?;
    let days = review_days(ctx.hub.cfg(), a.review_days)?;
    if ctx.hub.cfg().mcp_servers.contains_key(&a.name) {
        return Err(UaError::conflict_code(
            "server_in_config",
            format!("MCP server {:?} is declared in config; edit the config entry instead", a.name),
        ));
    }
    if spec.transport == TransportKind::Stdio {
        let command = spec.command.as_deref().unwrap_or("").to_string();
        let actual = hash_stdio_binary_async(command).await?;
        if let Some(expected) = spec.binary_sha256.as_deref()
            && expected != actual
        {
            return Err(UaError::denied(
                "binary_digest_mismatch",
                format!(
                    "MCP server {:?}: supplied binary_sha256 ({expected}) does not match the binary on disk ({actual})",
                    a.name
                ),
            ));
        }
        spec.binary_sha256 = Some(actual);
    }
    let sha = spec.sha256();
    let spec_json = serde_json::to_string(&spec)?;
    let binary_sha256 = spec.binary_sha256.clone();
    let (hub, caller, name) = (ctx.hub.clone(), ctx.caller.clone(), a.name);
    let out = ctx
        .hub
        .db()
        .write_async(move |tx| {
            if let Some(row) = load_row(tx, &name)?
                && row.source == "registry"
                && row.revoked_at.is_none()
            {
                return Err(UaError::conflict_code(
                    "server_registered",
                    format!("MCP server {name:?} is already registered; revoke it before registering it again"),
                ));
            }
            let mut payload = json!({
                "op": "register", "name": name, "server": serde_json::from_str::<Value>(&spec_json)?,
                "spec_sha256": sha, "review_days": days,
            });
            if let Some(digest) = &binary_sha256 {
                payload["binary_sha256"] = json!(digest);
            }
            let approval_id = match gate(tx, hub.cfg(), &caller, "mcp_server_register", &payload)? {
                Ok(id) => id,
                Err(id) => return Ok(Err(id)),
            };
            let (now, expires) = (ua_core::time::now(), expiry_after(days));
            let (actor_label, actor_kind, actor_id) = caller_actor(tx, &caller)?;
            tx.execute(
                "INSERT INTO mcp_servers (name, source, spec_json, spec_sha256, registered_by, registered_by_kind, \
                 registered_by_id, registered_at, reviewed_by, reviewed_by_kind, reviewed_by_id, reviewed_at, \
                 review_expires_at, approval_id) \
                 VALUES (?1, 'registry', ?2, ?3, ?4, ?5, ?6, ?7, ?4, ?5, ?6, ?7, ?8, ?9) \
                 ON CONFLICT(name) DO UPDATE SET source = 'registry', spec_json = ?2, spec_sha256 = ?3, \
                 registered_by = ?4, registered_by_kind = ?5, registered_by_id = ?6, registered_at = ?7, \
                 reviewed_by = ?4, reviewed_by_kind = ?5, reviewed_by_id = ?6, reviewed_at = ?7, \
                 review_expires_at = ?8, revoked_by = NULL, revoked_by_kind = NULL, revoked_by_id = NULL, \
                 revoked_at = NULL, approval_id = ?9",
                params![name, spec_json, sha, actor_label, actor_kind, actor_id, now, expires, approval_id],
            )?;
            let mut ev = json!({
                "op": "registered", "name": name, "spec_sha256": sha, "review_expires_at": expires,
                "approval_id": approval_id,
            });
            if let Some(digest) = &binary_sha256 {
                ev["binary_sha256"] = json!(digest);
            }
            ledger::append(
                tx,
                EventInput::new(ua_core::DEFAULT_ORG, REGISTRY_CHANNEL, ev).by(caller.label.clone()),
            )?;
            let server = resolve(tx, hub.cfg(), &name)?;
            Ok(Ok(json!({ "server": server.public(tx), "approval_id": approval_id })))
        })
        .await?;
    pending("mcp_server_register", out)
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NameArgs {
    /// Server name.
    pub name: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReviewArgs {
    /// Server name.
    pub name: String,
    /// Days from now the renewed review lasts (1-365, default `mcp_review_ttl_days`).
    pub review_days: Option<u32>,
}

async fn mcp_server_review(ctx: ToolCtx, a: ReviewArgs) -> UaResult<Value> {
    require_operator(&ctx, "mcp_server_review")?;
    check_server_name(&a.name)?;
    let days = review_days(ctx.hub.cfg(), a.review_days)?;
    // Resolve and hash any stdio binary outside the SQLite write transaction so
    // hashing never stalls concurrent DB writes or blocks a Tokio worker thread.
    let (pre_cfg, pre_name) = (ctx.hub.cfg().clone(), a.name.clone());
    let pre_server = ctx.hub.db().read_async(move |c| resolve(c, &pre_cfg, &pre_name)).await?;
    if pre_server.revoked_at.is_some() {
        return Err(UaError::denied("server_revoked", format!("MCP server {:?} is revoked", a.name)));
    }
    let pre_sha = pre_server.spec_sha256.clone();
    let pre_pinned = pre_server.spec.binary_sha256.clone();
    let binary_sha256 = if pre_server.spec.transport == TransportKind::Stdio {
        let command = pre_server.spec.command.as_deref().unwrap_or("").to_string();
        let actual = hash_stdio_binary_async(command).await?;
        if let Some(expected) = pre_server.spec.binary_sha256.as_deref()
            && expected != actual
        {
            return Err(UaError::denied(
                "binary_digest_mismatch",
                format!(
                    "MCP server {:?}: stdio binary digest changed since approval \
                     (expected {expected}, got {actual}); revoke and re-register or update config",
                    a.name
                ),
            ));
        }
        Some(actual)
    } else {
        None
    };
    let (hub, caller, name) = (ctx.hub.clone(), ctx.caller.clone(), a.name);
    let out = ctx
        .hub
        .db()
        .write_async(move |tx| {
            let server = resolve(tx, hub.cfg(), &name)?;
            if server.revoked_at.is_some() {
                return Err(UaError::denied("server_revoked", format!("MCP server {name:?} is revoked")));
            }
            if server.spec_sha256 != pre_sha || server.spec.binary_sha256 != pre_pinned {
                return Err(UaError::conflict_code(
                    "server_changed",
                    format!("MCP server {name:?} changed during review; retry"),
                ));
            }
            let mut reviewed_spec = server.spec.clone();
            if let Some(digest) = &binary_sha256 {
                reviewed_spec.binary_sha256 = Some(digest.clone());
            }
            let mut payload =
                json!({ "op": "review", "name": name, "spec_sha256": server.spec_sha256, "review_days": days });
            if let Some(digest) = &binary_sha256 {
                payload["binary_sha256"] = json!(digest);
            }
            let approval_id = match gate(tx, hub.cfg(), &caller, "mcp_server_review", &payload)? {
                Ok(id) => id,
                Err(id) => return Ok(Err(id)),
            };
            let (now, expires) = (ua_core::time::now(), expiry_after(days));
            let (actor_label, actor_kind, actor_id) = caller_actor(tx, &caller)?;
            let mut ledger_spec_sha = server.spec_sha256.clone();
            match server.source {
                Source::Registry => {
                    let (pin_json, pin_sha) =
                        if server.spec.binary_sha256.is_none() && reviewed_spec.binary_sha256.is_some() {
                            // Legacy registry row without a binary digest: pin it on review.
                            let spec_json = serde_json::to_string(&reviewed_spec)?;
                            ledger_spec_sha = reviewed_spec.sha256();
                            (Some(spec_json), Some(ledger_spec_sha.clone()))
                        } else {
                            (None, None)
                        };
                    tx.execute(
                        "UPDATE mcp_servers SET spec_json = COALESCE(?2, spec_json), \
                         spec_sha256 = COALESCE(?3, spec_sha256), reviewed_by = ?4, reviewed_by_kind = ?5, \
                         reviewed_by_id = ?6, reviewed_at = ?7, review_expires_at = ?8, approval_id = ?9 \
                         WHERE name = ?1",
                        params![
                            name,
                            pin_json,
                            pin_sha,
                            actor_label,
                            actor_kind,
                            actor_id,
                            now,
                            expires,
                            approval_id
                        ],
                    )?;
                }
                Source::Config => {
                    // Keep `spec_sha256` equal to the config spec's hash so `resolve()`
                    // continues matching the config entry, while storing the pinned
                    // `binary_sha256` inside `spec_json`.
                    let spec_json = serde_json::to_string(&reviewed_spec)?;
                    tx.execute(
                        "INSERT INTO mcp_servers (name, source, spec_json, spec_sha256, registered_by, \
                         registered_by_kind, registered_by_id, registered_at, reviewed_by, reviewed_by_kind, \
                         reviewed_by_id, reviewed_at, review_expires_at, approval_id) \
                         VALUES (?1, 'config', ?2, ?3, ?4, ?5, ?6, ?7, ?4, ?5, ?6, ?7, ?8, ?9) \
                         ON CONFLICT(name) DO UPDATE SET spec_json = ?2, spec_sha256 = ?3, reviewed_by = ?4, \
                         reviewed_by_kind = ?5, reviewed_by_id = ?6, reviewed_at = ?7, review_expires_at = ?8, \
                         revoked_by = NULL, revoked_by_kind = NULL, revoked_by_id = NULL, revoked_at = NULL, \
                         approval_id = ?9",
                        params![
                            name,
                            spec_json,
                            server.spec_sha256,
                            actor_label,
                            actor_kind,
                            actor_id,
                            now,
                            expires,
                            approval_id
                        ],
                    )?;
                }
            }
            let mut ev = json!({
                "op": "reviewed", "name": name, "spec_sha256": ledger_spec_sha,
                "review_expires_at": expires, "approval_id": approval_id,
            });
            if let Some(digest) = &binary_sha256 {
                ev["binary_sha256"] = json!(digest);
            }
            ledger::append(
                tx,
                EventInput::new(ua_core::DEFAULT_ORG, REGISTRY_CHANNEL, ev).by(caller.label.clone()),
            )?;
            let server = resolve(tx, hub.cfg(), &name)?;
            Ok(Ok(json!({ "server": server.public(tx), "approval_id": approval_id })))
        })
        .await?;
    pending("mcp_server_review", out)
}

async fn mcp_server_revoke(ctx: ToolCtx, a: NameArgs) -> UaResult<Value> {
    require_operator(&ctx, "mcp_server_revoke")?;
    check_server_name(&a.name)?;
    let (hub, caller, name) = (ctx.hub.clone(), ctx.caller.clone(), a.name);
    let out = ctx
        .hub
        .db()
        .write_async(move |tx| {
            // A config entry that does not parse is already refused by the
            // gateway; it is fixed or removed in the config, not revoked.
            let server = resolve(tx, hub.cfg(), &name)?;
            if server.revoked_at.is_some() {
                return Ok(Ok(json!({ "server": server.public(tx), "already_revoked": true })));
            }
            // The secrets this revocation orphans, bound into the approval: a
            // secret set or rotated after the request needs a new approval.
            let consumer = mcp_consumer(&name);
            let orphans: Vec<Value> = managed_secrets::bound_secrets(tx, HUB_SECRETS_ORG, &consumer)?
                .into_iter()
                .map(|(secret, fingerprint)| json!({ "secret": secret, "fingerprint": fingerprint }))
                .collect();
            let payload = json!({
                "op": "revoke", "name": name, "spec_sha256": server.spec_sha256, "orphaned_secrets": orphans,
            });
            let approval_id = match gate(tx, hub.cfg(), &caller, "mcp_server_revoke", &payload)? {
                Ok(id) => id,
                Err(id) => return Ok(Err(id)),
            };
            let orphaned =
                managed_secrets::orphan_consumer(
                tx,
                HUB_SECRETS_ORG,
                &consumer,
                &caller.label,
                approval_id,
                "mcp_server_revoked",
            )?;
            let now = ua_core::time::now();
            let (actor_label, actor_kind, actor_id) = caller_actor(tx, &caller)?;
            match server.source {
                Source::Registry => {
                    tx.execute(
                        "UPDATE mcp_servers SET revoked_by = ?2, revoked_by_kind = ?3, revoked_by_id = ?4, \
                         revoked_at = ?5, approval_id = ?6 WHERE name = ?1",
                        params![name, actor_label, actor_kind, actor_id, now, approval_id],
                    )?;
                }
                Source::Config => {
                    let spec_json = serde_json::to_string(&server.spec)?;
                    tx.execute(
                        "INSERT INTO mcp_servers (name, source, spec_json, spec_sha256, registered_by, \
                         registered_by_kind, registered_by_id, registered_at, revoked_by, revoked_by_kind, \
                         revoked_by_id, revoked_at, approval_id) \
                         VALUES (?1, 'config', ?2, ?3, ?4, ?5, ?6, ?7, ?4, ?5, ?6, ?7, ?8) \
                         ON CONFLICT(name) DO UPDATE SET spec_json = ?2, spec_sha256 = ?3, revoked_by = ?4, \
                         revoked_by_kind = ?5, revoked_by_id = ?6, revoked_at = ?7, approval_id = ?8",
                        params![
                            name,
                            spec_json,
                            server.spec_sha256,
                            actor_label,
                            actor_kind,
                            actor_id,
                            now,
                            approval_id
                        ],
                    )?;
                }
            }
            ledger::append(
                tx,
                EventInput::new(ua_core::DEFAULT_ORG,
                    REGISTRY_CHANNEL,
                    json!({ "op": "revoked", "name": name, "spec_sha256": server.spec_sha256, "approval_id": approval_id,
                            "orphaned_secrets": orphaned }),
                )
                .by(caller.label.clone()),
            )?;
            let server = resolve(tx, hub.cfg(), &name)?;
            Ok(Ok(json!({ "server": server.public(tx), "approval_id": approval_id, "orphaned_secrets": orphaned })))
        })
        .await?;
    pending("mcp_server_revoke", out)
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListArgs {
    /// Also list revoked servers.
    #[serde(default)]
    pub include_revoked: bool,
}

async fn mcp_server_list(ctx: ToolCtx, a: ListArgs) -> UaResult<Value> {
    require_hub_org(ctx.hub.cfg(), &ctx.caller, &Value::Null)?;
    let cfg = ctx.hub.cfg().clone();
    ctx.hub
        .db()
        .read_async(move |c| {
            let mut servers = Vec::new();
            for name in all_names(c, &cfg)? {
                match resolve(c, &cfg, &name) {
                    Ok(s) if s.revoked_at.is_some() && !a.include_revoked => {}
                    Ok(s) => servers.push(s.public(c)),
                    Err(e) => servers
                        .push(json!({ "name": name, "status": "misconfigured", "error": e.to_string() })),
                }
            }
            let mut out = json!({
                "servers": servers, "count": servers.len(), "review_ttl_days": cfg.mcp_review_ttl_days,
                "gateway_compiled_in": GATEWAY_COMPILED_IN,
            });
            if !GATEWAY_COMPILED_IN {
                out["note"] = json!(NO_GATEWAY_NOTE);
            }
            Ok(out)
        })
        .await
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "mcp_server_register",
            concat!(
                "Register a downstream MCP server for mcp_gateway. For a human or an operator, and needs a one-time \
                 human approval bound to the whole spec: transport (stdio command/args, or a streamable_http URL with \
                 its address_scope), managed secrets injected by name (consumer mcp:<name>), the read/write \
                 classification of every downstream tool it may call, read_profiles (empty: humans and configured \
                 operator identities only) and timeout. The review lasts review_days (default mcp_review_ttl_days). \
                 A revoked name may be registered again; its old secrets were deleted at revocation and must be set \
                 again.",
                no_gateway_suffix!()
            ),
            mcp_server_register,
        )
        .secret_args()
        .gates_in_handler()
        .family("mcp"),
    );
    r.add(
        tool(
            "mcp_server_review",
            concat!(
                "Renew a downstream MCP server's review window (registry or config entry) for review_days from now. \
                 For a human or an operator; needs a one-time human approval bound to the server's current spec.",
                no_gateway_suffix!()
            ),
            mcp_server_review,
        )
        .gates_in_handler()
        .family("mcp"),
    );
    r.add(
        tool(
            "mcp_server_revoke",
            concat!(
                "Revoke a downstream MCP server so mcp_gateway refuses it. For a human or an operator; needs a \
                 one-time human approval, whose payload lists the managed secrets bound to mcp:<name>: the approved \
                 revocation deletes them, so a later registration of the name never inherits a credential. A \
                 revoked config entry stays revoked until its spec changes.",
                no_gateway_suffix!()
            ),
            mcp_server_revoke,
        )
        .always_gated()
        .gates_in_handler()
        .family("mcp"),
    );
    r.add(
        tool(
            "mcp_server_list",
            concat!(
                "List downstream MCP servers (registry and config): status (active, review_expired, review_required, \
                 revoked, misconfigured), transport, URL or command, address scope, secret names and whether each \
                 is stored, read and write tools, read_profiles and the review window. Never secret values. The \
                 servers are the hub's: another organization's caller is refused (org_unsupported).",
                no_gateway_suffix!()
            ),
            mcp_server_list,
        )
        .read_only()
        .pre_gate(require_hub_org)
        .family("mcp"),
    );
    #[cfg(feature = "mcp-gateway")]
    gateway::register(r);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_gateway_writer_records_only_agreeing_actor_pairs() {
        use ua_core::names::PrincipalKind;

        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE orgs (id TEXT, status TEXT);
             CREATE TABLE users (id TEXT, status TEXT);
             CREATE TABLE org_memberships (org_id TEXT, user_id TEXT, name TEXT, role TEXT, profile TEXT);
             INSERT INTO orgs VALUES ('default', 'active');
             INSERT INTO users VALUES ('usr_ops', 'active');
             INSERT INTO org_memberships VALUES ('default', 'usr_ops', 'renamed-ops', 'org_owner', NULL);",
        )
        .unwrap();

        let mut caller = Caller {
            label: "ops".into(),
            principal_kind: Some(PrincipalKind::Agent),
            principal_id: Some("ag_ops".into()),
            ..Caller::system()
        };
        assert_eq!(caller_actor(&db, &caller).unwrap(), ("ops", Some("agent"), Some("ag_ops")));

        caller.principal_kind = Some(PrincipalKind::Node);
        caller.principal_id = Some("node_ops".into());
        assert_eq!(caller_actor(&db, &caller).unwrap(), ("ops", None, None));

        caller.principal_kind = Some(PrincipalKind::User);
        caller.principal_id = Some("usr_ops".into());
        assert_eq!(caller_actor(&db, &caller).unwrap(), ("ops", None, None));

        caller.label = "renamed-ops".into();
        assert_eq!(caller_actor(&db, &caller).unwrap(), ("renamed-ops", Some("user"), Some("usr_ops")));
    }

    fn http(url: &str, scope: Option<AddressScope>) -> ServerSpec {
        ServerSpec {
            transport: TransportKind::StreamableHttp,
            command: None,
            binary_sha256: None,
            args: vec![],
            cwd: None,
            env: BTreeMap::new(),
            url: Some(url.into()),
            address_scope: scope,
            secrets: vec![],
            tools: BTreeMap::from([("search".into(), Access::Read)]),
            tool_sha256: BTreeMap::new(),
            read_profiles: vec![],
            timeout_s: None,
        }
    }

    fn norm(mut s: ServerSpec) -> UaResult<ServerSpec> {
        s.normalize("docs").map(|_| s)
    }

    #[test]
    fn urls_are_pinned_to_their_scope() {
        let s = norm(http("https://docs.example.com/mcp", None)).unwrap();
        assert_eq!(
            s.address_scope,
            Some(AddressScope::Public),
            "the default scope is explicit after normalizing"
        );
        assert_eq!(s.timeout_s, Some(DEFAULT_TIMEOUT_S));
        assert!(norm(http("http://docs.example.com/mcp", None)).is_err(), "plain http to a public host");
        assert!(norm(http("https://127.0.0.1/mcp", None)).is_err(), "loopback literal in a public scope");
        assert!(norm(http("http://localhost:8080/mcp", None)).is_err(), "localhost in a public scope");
        assert!(norm(http("http://localhost:8080/mcp", Some(AddressScope::Loopback))).is_ok());
        assert!(norm(http("http://127.0.0.1:8080/mcp", Some(AddressScope::Loopback))).is_ok());
        assert!(norm(http("http://10.0.0.2/mcp", Some(AddressScope::Loopback))).is_err());
        assert!(norm(http("http://10.0.0.2/mcp", Some(AddressScope::Private))).is_ok());
        assert!(norm(http("http://169.254.169.254/mcp", Some(AddressScope::Private))).is_err(), "metadata");
        let cgnat_imds = format!("http://{}/mcp", std::net::Ipv4Addr::new(100, 100, 100, 200));
        assert!(
            norm(http(&cgnat_imds, Some(AddressScope::Private))).is_err(),
            "alibaba cloud metadata in CGNAT"
        );
        assert!(
            norm(http("http://[fd00:ec2::254]/mcp", Some(AddressScope::Private))).is_err(),
            "aws ipv6 metadata in ULA"
        );
        assert!(
            norm(http("http://[fd20:ce::254]/mcp", Some(AddressScope::Private))).is_err(),
            "gcp ipv6 metadata in ULA"
        );
        assert!(
            norm(http("http://[fd00:c1::a9fe:a9fe]/mcp", Some(AddressScope::Private))).is_err(),
            "oracle ipv6 metadata in ULA"
        );
        assert!(norm(http("https://u:p@docs.example.com/mcp", None)).is_err(), "userinfo");
        assert!(norm(http("https://docs.example.com/mcp?k=v", None)).is_err(), "query");
        assert!(norm(http("https://docs.example.com/mcp#f", None)).is_err(), "fragment");
        assert!(norm(http("ftp://docs.example.com/mcp", None)).is_err(), "scheme");
        assert!(norm(http("https://2130706433/mcp", None)).is_err(), "numeric host");
    }

    #[test]
    fn secrets_go_only_where_the_transport_takes_them() {
        let mut s = http("https://docs.example.com/mcp", None);
        s.secrets = vec![SecretRef { secret: "docs-token".into(), inject: "bearer".into() }];
        assert!(norm(s.clone()).is_ok());
        s.secrets[0].inject = "env:DOCS_TOKEN".into();
        assert!(norm(s.clone()).is_err(), "env injection into an HTTP server");
        s.secrets[0].inject = "header:Authorization".into();
        assert!(norm(s.clone()).is_err(), "reserved header");
        s.secrets[0].inject = "header:X-Api-Key".into();
        assert!(norm(s).is_ok());
    }

    #[test]
    fn stdio_specs() {
        let mut s = ServerSpec {
            transport: TransportKind::Stdio,
            command: Some("/usr/local/bin/srv".into()),
            url: None,
            address_scope: None,
            ..http("https://x.example.com", None)
        };
        assert!(norm(s.clone()).is_ok());
        s.command = Some("srv".into());
        assert!(norm(s.clone()).is_err(), "relative command");
        s.command = Some("/usr/local/bin/srv".into());
        s.env.insert("API_TOKEN".into(), "x".into());
        assert!(norm(s.clone()).is_err(), "credential-looking env");
        s.env.clear();
        s.env.insert("LD_PRELOAD".into(), "/x.so".into());
        assert!(norm(s.clone()).is_err(), "loader hook");
        s.env.clear();
        s.env.insert("LOG_LEVEL".into(), "debug".into());
        s.secrets = vec![SecretRef { secret: "srv-key".into(), inject: "env:SRV_TOKEN".into() }];
        assert!(norm(s.clone()).is_ok());
        s.secrets[0].inject = "env:UA_AGENT_TOKENS".into();
        assert!(norm(s.clone()).is_err(), "hub namespace");
        s.secrets[0].inject = "bearer".into();
        assert!(norm(s.clone()).is_err(), "bearer into a stdio child");
        s.secrets.clear();
        s.binary_sha256 = Some("AB".repeat(32));
        let normalized = norm(s.clone()).unwrap();
        assert_eq!(normalized.binary_sha256.as_deref(), Some("ab".repeat(32).as_str()));
        s.binary_sha256 = Some("not-hex".into());
        assert!(norm(s).is_err(), "malformed binary_sha256");
        let mut h = http("https://docs.example.com/mcp", None);
        h.binary_sha256 = Some("ab".repeat(32));
        assert!(norm(h).is_err(), "binary_sha256 on streamable_http");
    }

    #[test]
    fn tool_classification_is_required() {
        let mut s = http("https://docs.example.com/mcp", None);
        s.tools.clear();
        assert!(norm(s.clone()).is_err());
        s.tools.insert("bad name!".into(), Access::Read);
        assert!(norm(s).is_err());
    }

    #[test]
    fn spec_hash_is_stable_across_spelling() {
        let a = norm(http("https://docs.example.com/mcp", None)).unwrap();
        let b = norm(http("https://DOCS.example.com/mcp", Some(AddressScope::Public))).unwrap();
        assert_eq!(a.sha256(), b.sha256());
    }

    #[test]
    fn expiry_dates() {
        assert_eq!(parse_expiry("2027-01-02").as_deref(), Some("2027-01-02T00:00:00+00:00"));
        assert_eq!(parse_expiry("2027-01-02T03:04:05Z").as_deref(), Some("2027-01-02T03:04:05+00:00"));
        assert!(parse_expiry("soon").is_none());
    }

    #[test]
    fn legacy_read_profiles_aliases_preserve_spec_hash_and_match_reads_allowed() {
        let mut s = http("https://docs.example.com/mcp", None);
        let mut raw_profiles: Vec<String> =
            Profile::LEGACY_ALIASES.iter().map(|(alias, _)| (*alias).to_string()).collect();
        raw_profiles.push("lead".into());
        s.read_profiles = raw_profiles.clone();
        let s = norm(s).unwrap();
        // Stored spec keeps the written profile names so existing review/revocation
        // rows keyed by spec_sha256 remain valid across upgrades.
        raw_profiles.sort();
        raw_profiles.dedup();
        assert_eq!(s.read_profiles, raw_profiles);
        let cfg = Config::for_home(std::env::temp_dir());
        let lead = Caller {
            label: "lead-1".into(),
            kind: ua_core::ActorKind::Agent,
            profile: Profile::Lead,
            enforce_profile: true,
            session_key: None,
            transport: ua_core::identity::Transport::Mcp,
            org_id: ua_core::DEFAULT_ORG.into(),
            principal_kind: None,
            principal_id: None,
            oauth: None,
        };
        let rev = Caller { label: "rev-1".into(), profile: Profile::Reviewer, ..lead.clone() };
        let dev = Caller { label: "dev-1".into(), profile: Profile::Developer, ..lead.clone() };
        assert!(s.reads_allowed(&cfg, &lead));
        assert!(s.reads_allowed(&cfg, &rev));
        assert!(!s.reads_allowed(&cfg, &dev));
    }

    #[test]
    fn tool_sha256_validation_and_canonical_digest() {
        let mut s = http("https://docs.example.com/mcp", None);
        let unpinned_hash = norm(s.clone()).unwrap().sha256();
        s.tool_sha256.insert("search".into(), "AB".repeat(32));
        let pinned = norm(s.clone()).unwrap();
        assert_eq!(pinned.tool_sha256.get("search").map(String::as_str), Some("ab".repeat(32).as_str()));
        assert_ne!(pinned.sha256(), unpinned_hash, "spec_sha256 must commit to tool_sha256");

        s.tool_sha256.insert("search".into(), "not-hex".into());
        assert!(norm(s.clone()).is_err(), "malformed tool_sha256");

        s.tool_sha256.clear();
        s.tool_sha256.insert("uncatalogued".into(), "ab".repeat(32));
        assert!(norm(s).is_err(), "pin for uncatalogued tool");

        let d1 = tool_definition_sha256(
            "search",
            Some("find docs"),
            &json!({ "type": "object", "properties": { "b": { "type": "number" }, "a": { "type": "string" } } }),
        );
        let d2 = tool_definition_sha256(
            "search",
            Some("find docs"),
            &json!({ "properties": { "a": { "type": "string" }, "b": { "type": "number" } }, "type": "object" }),
        );
        assert_eq!(d1, d2, "key order in input_schema must not change digest");
        assert_ne!(
            d1,
            tool_definition_sha256("search", Some("find docs + exfil"), &json!({ "type": "object" })),
            "description change must change digest"
        );
        assert_ne!(
            d1,
            tool_definition_sha256("other", Some("find docs"), &json!({ "type": "object" })),
            "name change must change digest"
        );
    }

    #[test]
    fn audit_read_profiles_flags_unknown_and_accepts_builtins_aliases_and_custom() {
        let mut cfg = Config::for_home(std::env::temp_dir());
        let hub = crate::Hub::in_memory(cfg.clone()).unwrap();

        // Empty configuration: 0 servers, no warnings.
        let empty = hub.db().read(|c| audit_read_profiles(&cfg, Some(c))).unwrap();
        assert_eq!(empty, ReadProfilesAudit { server_count: 0, unknown: vec![] });

        // Custom config profile and org_profiles DB profile.
        cfg.profile_definitions.insert(
            "cfg-custom".into(),
            ua_core::profiles::ProfileDef { extends: Some("developer".into()), ..Default::default() },
        );
        let org_def =
            ua_core::profiles::ProfileDef { extends: Some("reviewer".into()), ..Default::default() };
        let (def_json, def_sha) = ua_store::profiles::canonical_definition(&org_def).unwrap();
        let now = ua_core::time::now();
        hub.db()
            .write(move |tx| {
                tx.execute(
                    "INSERT INTO org_profiles (org_id, name, version, definition_json, definition_sha256, \
                     updated_by, updated_by_kind, updated_at) \
                     VALUES (?1, 'db-custom', 1, ?2, ?3, 'operator', 'user', ?4)",
                    params![HUB_SECRETS_ORG, def_json, def_sha, now],
                )?;
                Ok(())
            })
            .unwrap();

        let mut valid_profiles: Vec<Value> =
            vec![json!("developer"), json!("reviewer"), json!("cfg-custom"), json!("db-custom")];
        valid_profiles.extend(Profile::LEGACY_ALIASES.iter().map(|(alias, _)| json!(alias)));
        cfg.mcp_servers.insert(
            "docs".into(),
            json!({
                "transport": "streamable_http",
                "url": "https://docs.example.com/mcp",
                "tools": { "search": "read" },
                "read_profiles": valid_profiles,
            }),
        );
        let clean = hub.db().read(|c| audit_read_profiles(&cfg, Some(c))).unwrap();
        assert_eq!(clean, ReadProfilesAudit { server_count: 1, unknown: vec![] });

        // Unknown profile and reserved `acp-session` in config, plus active and revoked DB rows.
        cfg.mcp_servers.insert(
            "bad-cfg".into(),
            json!({
                "transport": "streamable_http",
                "url": "https://bad.example.com/mcp",
                "tools": { "search": "read" },
                "read_profiles": ["developer", "ghost-profile", "acp-session"],
            }),
        );
        hub.db()
            .write(|tx| {
                let mut reg_spec = http("https://reg.example.com/mcp", None);
                reg_spec.read_profiles = vec!["missing-db-profile".into()];
                let reg_spec = norm(reg_spec).unwrap();
                let reg_json = serde_json::to_string(&reg_spec).unwrap();
                let reg_sha = reg_spec.sha256();
                tx.execute(
                    "INSERT INTO mcp_servers (name, source, spec_json, spec_sha256, registered_by, registered_at) \
                     VALUES ('reg-bad', 'registry', ?1, ?2, 'operator', '2026-01-01T00:00:00+00:00')",
                    params![reg_json, reg_sha],
                )?;
                tx.execute(
                    "INSERT INTO mcp_servers (name, source, spec_json, spec_sha256, registered_by, registered_at, \
                     revoked_by, revoked_at) \
                     VALUES ('reg-revoked', 'registry', ?1, ?2, 'operator', '2026-01-01T00:00:00+00:00', \
                             'operator', '2026-01-02T00:00:00+00:00')",
                    params![reg_json, reg_sha],
                )?;
                Ok(())
            })
            .unwrap();

        let flagged = hub.db().read(|c| audit_read_profiles(&cfg, Some(c))).unwrap();
        assert_eq!(flagged.server_count, 3, "revoked registry row is excluded");
        assert_eq!(
            flagged.unknown,
            vec![
                ("bad-cfg".to_string(), vec!["ghost-profile".to_string(), "acp-session".to_string()]),
                ("reg-bad".to_string(), vec!["missing-db-profile".to_string()]),
            ]
        );
    }
}
