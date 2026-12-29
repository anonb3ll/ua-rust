//! People: the SQL of the bootstrap, membership reads and the Control
//! Center credentials bound to a person (slice M2 of
//! `docs/identity-migration.md`; `docs/organization.md`, *People*).
//!
//! The tables are M1's (`organization.v2.people`, `organization.v2.tools.ui_auth`).
//! The rules over them (who signs in, who is a hub owner, when the bootstrap
//! runs) live in `ua_org::people`; this module only reads and writes rows.
//!
//! Nothing here resolves a person from a name across organizations: every
//! membership read names one organization, and a session or login link is
//! bound to a `users.id`. The one read by name, [`membership_by_name`], is
//! scoped to the organization the caller already names.

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::json;
use ua_core::{DEFAULT_ORG, UaResult, UserId};

use crate::{EventInput, WriteTx, ledger};

/// The role the bootstrap gives a configured hub owner in the default
/// organization.
pub const BOOTSTRAP_ROLE: &str = "org_owner";

/// `org_memberships.added_by` of a membership the bootstrap created.
pub const BOOTSTRAP_ADDED_BY: &str = "bootstrap";

/// The ledger channel of one bootstrap.
pub const BOOTSTRAP_CHANNEL: &str = "agent.org.bootstrap";

/// One membership with the status of its user and organization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Membership {
    pub org_id: String,
    pub user_id: String,
    /// The person's name in this organization (org-local, never global).
    pub name: String,
    pub role: String,
    /// Optional explicit session profile (`org_memberships.profile`), bounded
    /// by `orgs.allowed_profiles`.
    pub profile: Option<String>,
    /// `users.status = 'active'`.
    pub user_active: bool,
    /// `orgs.status = 'active'`.
    pub org_active: bool,
}

fn membership_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Membership> {
    Ok(Membership {
        org_id: r.get(0)?,
        user_id: r.get(1)?,
        name: r.get(2)?,
        role: r.get(3)?,
        profile: r.get(4)?,
        user_active: r.get(5)?,
        org_active: r.get(6)?,
    })
}

/// The membership named `name` (case-insensitively, as the unique index
/// compares) in organization `org_id`. Never reads another organization.
pub fn membership_by_name(c: &Connection, org_id: &str, name: &str) -> UaResult<Option<Membership>> {
    Ok(c.query_row(
        "SELECT m.org_id, m.user_id, m.name, m.role, m.profile, u.status = 'active', o.status = 'active' \
         FROM org_memberships m JOIN users u ON u.id = m.user_id JOIN orgs o ON o.id = m.org_id \
         WHERE m.org_id = ?1 AND m.name = ?2 COLLATE NOCASE",
        params![org_id, name],
        membership_row,
    )
    .optional()?)
}

/// User `user_id`'s membership in organization `org_id`.
pub fn membership_of(c: &Connection, org_id: &str, user_id: &str) -> UaResult<Option<Membership>> {
    Ok(c.query_row(
        "SELECT m.org_id, m.user_id, m.name, m.role, m.profile, u.status = 'active', o.status = 'active' \
         FROM org_memberships m JOIN users u ON u.id = m.user_id JOIN orgs o ON o.id = m.org_id \
         WHERE m.org_id = ?1 AND m.user_id = ?2",
        params![org_id, user_id],
        membership_row,
    )
    .optional()?)
}

/// Every membership of user `user_id`, by organization id. A person's own
/// list: it is shown only to that person's session.
pub fn memberships_of(c: &Connection, user_id: &str) -> UaResult<Vec<Membership>> {
    let mut stmt = c.prepare(
        "SELECT m.org_id, m.user_id, m.name, m.role, m.profile, u.status = 'active', o.status = 'active' \
         FROM org_memberships m JOIN users u ON u.id = m.user_id JOIN orgs o ON o.id = m.org_id \
         WHERE m.user_id = ?1 ORDER BY m.org_id",
    )?;
    let rows = stmt.query_map([user_id], membership_row)?.collect::<Result<_, _>>()?;
    Ok(rows)
}

/// The generation of user `user_id`'s membership of `org_id`: the `seq` of
/// its open `principal_names` interval, which the membership's insert and
/// rename triggers write in the same statement. `seq` is `AUTOINCREMENT`, so
/// it only grows and is never reused, even after a delete: every rename
/// (including a rename back to the same name) and every removal and re-add
/// opens an interval with a new, higher `seq`, however close together in
/// time. A session records the generation it opened under and resolves only
/// while it is still the membership's (`ua_org::people::session_member`).
/// `None` when the membership holds no open interval (it was removed).
pub fn member_generation(c: &Connection, org_id: &str, user_id: &str) -> UaResult<Option<i64>> {
    Ok(c.query_row(
        "SELECT seq FROM principal_names WHERE org_id = ?1 AND kind = 'user' AND id = ?2 AND to_at IS NULL",
        params![org_id, user_id],
        |r| r.get(0),
    )
    .optional()?)
}

/// One `org_bootstrap` row: the configured label the bootstrap synced and
/// the user it created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tombstone {
    pub label: String,
    pub user_id: String,
}

/// Every bootstrap tombstone, oldest first. The table holds one row per
/// configured hub-owner label ever synced, so it is read whole and compared
/// in Rust rather than keyed by its label.
pub fn tombstones(c: &Connection) -> UaResult<Vec<Tombstone>> {
    let mut stmt = c.prepare("SELECT label, user_id FROM org_bootstrap ORDER BY rowid")?;
    let rows = stmt
        .query_map([], |r| Ok(Tombstone { label: r.get(0)?, user_id: r.get(1)? }))?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

/// Whether `user_id` is an active user the bootstrap created
/// (`users.bootstrap = 1`). Only the bootstrap sets the flag.
pub fn is_active_bootstrap_user(c: &Connection, user_id: &str) -> UaResult<bool> {
    Ok(c.query_row(
        "SELECT EXISTS (SELECT 1 FROM users WHERE id = ?1 AND bootstrap = 1 AND status = 'active')",
        [user_id],
        |r| r.get(0),
    )?)
}

/// A fresh user id: UUIDv7, minted by the hub for the row it is about to
/// insert. Never derived from a name.
pub fn mint_user_id() -> UserId {
    uuid::Uuid::now_v7().to_string().parse().expect("a UUIDv7 has the UserId shape")
}

/// What [`bootstrap`] did for one label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bootstrapped {
    /// A user, its default-organization owner membership and the tombstone
    /// were created.
    Created { user_id: String },
    /// The label's tombstone already exists: the bootstrap ran once, and a
    /// later removal of the membership is respected. Nothing was written.
    Tombstoned,
    /// A default-organization membership already holds the name and the
    /// bootstrap did not create it: it is not adopted. Nothing was written.
    Conflict,
}

/// The once-only bootstrap of one configured hub-owner label, inside the
/// caller's write transaction: a `users` row with `bootstrap = 1`, an
/// `org_owner` membership in the default organization under that name, the
/// `org_bootstrap` tombstone and one ledger event, or nothing (see
/// [`Bootstrapped`]). The tombstone's own triggers refuse a second row for
/// the label, so this can never run twice for it.
pub fn bootstrap(tx: &mut WriteTx<'_>, label: &str) -> UaResult<Bootstrapped> {
    // `org_bootstrap.label` is `COLLATE NOCASE`, which folds ASCII only.
    if tombstones(tx)?.iter().any(|t| t.label.eq_ignore_ascii_case(label)) {
        return Ok(Bootstrapped::Tombstoned);
    }
    if membership_by_name(tx, DEFAULT_ORG, label)?.is_some() {
        return Ok(Bootstrapped::Conflict);
    }
    let user_id = mint_user_id().as_str().to_string();
    let now = ua_core::time::now();
    tx.execute(
        "INSERT INTO users (id, status, bootstrap, created_at) VALUES (?1, 'active', 1, ?2)",
        params![user_id, now],
    )?;
    tx.execute(
        "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![DEFAULT_ORG, user_id, label, BOOTSTRAP_ROLE, BOOTSTRAP_ADDED_BY, now],
    )?;
    tx.execute(
        "INSERT INTO org_bootstrap (label, user_id, synced_at) VALUES (?1, ?2, ?3)",
        params![label, user_id, now],
    )?;
    ledger::append(
        tx,
        EventInput::new(
            DEFAULT_ORG,
            BOOTSTRAP_CHANNEL,
            json!({ "identity": label, "user_id": user_id, "org_id": DEFAULT_ORG, "role": BOOTSTRAP_ROLE }),
        )
        .by("system"),
    )?;
    Ok(Bootstrapped::Created { user_id })
}

// ------------------------------------------------------------ Control Center

/// A live (unrevoked, unexpired) Control Center session row. `user_id` is
/// `None` for a session opened before M2; such a session names no person and
/// is refused by its reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiSessionRow {
    pub label: String,
    pub user_id: Option<String>,
    pub org_id: String,
    pub csrf: String,
    pub created_at: String,
    pub expires_at: String,
}

/// The live session whose id digest is `id_hash`. The caller must check that
/// the row's `user_id` is the member its label names in its organization
/// before reading the user any further (`ua_org::people::session_member`).
pub fn ui_session(c: &Connection, id_hash: &str) -> UaResult<Option<UiSessionRow>> {
    Ok(c.query_row(
        "SELECT label, user_id, org_id, csrf, created_at, expires_at FROM ui_sessions WHERE id_hash = ?1 \
         AND revoked_at IS NULL AND expires_at > ?2",
        params![id_hash, ua_core::time::now()],
        |r| {
            Ok(UiSessionRow {
                label: r.get(0)?,
                user_id: r.get(1)?,
                org_id: r.get(2)?,
                csrf: r.get(3)?,
                created_at: r.get(4)?,
                expires_at: r.get(5)?,
            })
        },
    )
    .optional()?)
}

/// A session to open for one membership.
#[derive(Debug, Clone)]
pub struct NewUiSession<'a> {
    pub id_hash: &'a str,
    pub org_id: &'a str,
    pub user_id: &'a str,
    /// The membership's name in `org_id`, as it is at login.
    pub label: &'a str,
    pub csrf: &'a str,
    pub method: &'a str,
    pub expires_at: &'a str,
    pub user_agent: Option<&'a str>,
}

/// Insert a session. `ui_sessions_user_id_member` refuses a user with no
/// membership in the session's organization.
pub fn open_ui_session(tx: &mut WriteTx<'_>, s: &NewUiSession<'_>) -> UaResult<()> {
    let now = ua_core::time::now();
    tx.execute(
        "INSERT INTO ui_sessions (org_id, id_hash, label, csrf, method, created_at, expires_at, last_seen_at, \
         user_agent, user_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?6, ?8, ?9)",
        params![s.org_id, s.id_hash, s.label, s.csrf, s.method, now, s.expires_at, s.user_agent, s.user_id],
    )?;
    Ok(())
}

/// Revoke the session `id_hash` (an organization switch replaces it).
/// Returns how many rows changed.
pub fn revoke_ui_session(tx: &mut WriteTx<'_>, id_hash: &str) -> UaResult<usize> {
    Ok(tx.execute(
        "UPDATE ui_sessions SET revoked_at = ?2 WHERE id_hash = ?1 AND revoked_at IS NULL",
        params![id_hash, ua_core::time::now()],
    )?)
}

/// What [`revoke_user_credentials`] (and optional OAuth grant revocation in
/// `ua login-revoke --oauth-grants`) ended, by kind.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RevokedCredentials {
    pub sessions: usize,
    pub login_links: usize,
    pub ceremonies: usize,
    pub passkeys: usize,
    pub oauth_grants: usize,
    pub oauth_tokens: usize,
    /// Legacy live OAuth grants (`approved_by_user_id IS NULL`) whose display
    /// name matches this user's name history ambiguously (e.g. a name hand-off
    /// at the same whole second or a pre-bootstrap grant with no covering
    /// `principal_names` interval). Left live and reported explicitly so
    /// another person's grant is never revoked.
    pub ambiguous_oauth_grants: Vec<String>,
}

/// Live OAuth grants classified for `ua login-revoke --oauth-grants`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ApproverOAuthGrants {
    /// Live grant family ids unambiguously attributed to this user.
    pub revocable: Vec<String>,
    /// Legacy live grant family ids (`approved_by_user_id IS NULL`) that
    /// cannot be unambiguously attributed to a single user at `created_at`
    /// (left live for explicit operator review).
    pub ambiguous: Vec<String>,
}

/// End every Control Center credential of user `user_id`, in every
/// organization, by the user's id: each live session is revoked (a revoked
/// session is never revived: nothing clears `revoked_at`), each unused login
/// link expires now, each pending passkey ceremony is deleted and, with
/// `passkeys`, each registered passkey is deleted too, so the person cannot
/// sign in again until a new login link (which only a hub owner can get).
/// The membership rows are untouched. The caller records the ledger event.
pub fn revoke_user_credentials(
    tx: &mut WriteTx<'_>,
    user_id: &str,
    passkeys: bool,
) -> UaResult<RevokedCredentials> {
    let now = ua_core::time::now();
    let sessions = tx.execute(
        "UPDATE ui_sessions SET revoked_at = ?2 WHERE user_id = ?1 AND revoked_at IS NULL",
        params![user_id, now],
    )?;
    let login_links = tx.execute(
        "UPDATE login_links SET expires_at = ?2 WHERE user_id = ?1 AND used_at IS NULL AND expires_at > ?2",
        params![user_id, now],
    )?;
    let ceremonies = tx.execute("DELETE FROM webauthn_states WHERE user_id = ?1", [user_id])?;
    let passkeys =
        if passkeys { tx.execute("DELETE FROM passkeys WHERE user_id = ?1", [user_id])? } else { 0 };
    Ok(RevokedCredentials {
        sessions,
        login_links,
        ceremonies,
        passkeys,
        oauth_grants: 0,
        oauth_tokens: 0,
        ambiguous_oauth_grants: Vec::new(),
    })
}

/// Classify live (unrevoked) OAuth grants for `ua login-revoke --oauth-grants`.
///
/// - Grants carrying an immutable `approved_by_user_id` match solely by that
///   id (`revocable` if equal to `user_id`, ignored otherwise), regardless of
///   subsequent renames or same-second name reuse.
/// - Legacy grants (`approved_by_user_id IS NULL`, excluding non-human
///   `client_credentials` grants) are resolved through `principal_names` at
///   whole-second resolution (`YYYY-MM-DDTHH:MM:SS`, matching `attribution.rs`):
///   - When exactly one `user` principal held `approved_by` in `org_id` at
///     `created_at` and it is `user_id`, the grant is `revocable`.
///   - When multiple `user` principals held `approved_by` at that boundary
///     second and `user_id` is one of them, the grant is `ambiguous` (left
///     live and reported so another person's grant is never revoked).
///   - When no `principal_names` interval covers `created_at` (e.g. a
///     pre-bootstrap grant) and `user_id` held `approved_by` in `org_id`, the
///     grant is `ambiguous` (left live and reported rather than guessed).
pub fn live_oauth_grant_families_approved_by(c: &Connection, user_id: &str) -> UaResult<ApproverOAuthGrants> {
    let mut stmt = c.prepare(
        "SELECT family_id, approved_by_user_id, grant_type \
         FROM oauth_grants \
         WHERE revoked_at IS NULL \
         ORDER BY created_at, family_id",
    )?;
    let rows: Vec<(String, Option<String>, String)> =
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<_, _>>()?;

    // Keyed by `g.family_id` (and `user_id` below); the name comparison is
    // strictly column-to-column against `g.approved_by` (matching
    // `attribution.rs`), so no caller-supplied label is ever a SQL key.
    let mut holders_at = c.prepare(
        "SELECT DISTINCT p.id FROM oauth_grants g \
         JOIN principal_names p \
           ON p.org_id = g.org_id \
          AND p.kind = 'user' \
          AND p.label = g.approved_by COLLATE NOCASE \
          AND (p.from_at IS NULL \
               OR substr(p.from_at, 1, 19) <= replace(substr(g.created_at, 1, 19), ' ', 'T')) \
          AND (p.to_at IS NULL \
               OR replace(substr(g.created_at, 1, 19), ' ', 'T') <= substr(p.to_at, 1, 19)) \
         WHERE g.family_id = ?1",
    )?;
    let mut ever_held = c.prepare(
        "SELECT 1 FROM oauth_grants g \
         WHERE g.family_id = ?1 \
           AND ( \
             EXISTS (SELECT 1 FROM principal_names p \
                     WHERE p.org_id = g.org_id AND p.kind = 'user' AND p.id = ?2 \
                       AND p.label = g.approved_by COLLATE NOCASE) \
             OR EXISTS (SELECT 1 FROM org_memberships m \
                        WHERE m.org_id = g.org_id AND m.user_id = ?2 \
                          AND m.name = g.approved_by COLLATE NOCASE) \
           )",
    )?;

    let mut out = ApproverOAuthGrants::default();
    for (family_id, approved_by_user_id, grant_type) in rows {
        if let Some(uid) = approved_by_user_id {
            if uid == user_id {
                out.revocable.push(family_id);
            }
            continue;
        }
        if grant_type == "client_credentials" {
            continue;
        }
        let hits: Vec<String> =
            holders_at.query_map([&family_id], |r| r.get(0))?.collect::<Result<_, _>>()?;
        match hits.as_slice() {
            [only] if only == user_id => out.revocable.push(family_id),
            [_] => {}
            [] => {
                let held = ever_held
                    .query_row(params![&family_id, user_id], |_| Ok(true))
                    .optional()?
                    .unwrap_or(false);
                if held {
                    out.ambiguous.push(family_id);
                }
            }
            _ => {
                if hits.iter().any(|id| id == user_id) {
                    out.ambiguous.push(family_id);
                }
            }
        }
    }
    Ok(out)
}

/// Insert a single-use login link for user `user_id`, recording the name it
/// was issued under and its issuer.
pub fn insert_login_link(
    tx: &mut WriteTx<'_>,
    token_hash: &str,
    user_id: &str,
    label: &str,
    created_by: &str,
    expires_at: &str,
) -> UaResult<()> {
    tx.execute(
        "INSERT INTO login_links (token_hash, label, created_by, created_at, expires_at, user_id) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![token_hash, label, created_by, ua_core::time::now(), expires_at, user_id],
    )?;
    Ok(())
}

/// The user of the live (unused, unexpired) login link stored under
/// `token_hash`, read without consuming it: `None` when there is no such
/// link, `Some(None)` for one minted before M2, which names no user.
pub fn login_link_user(c: &Connection, token_hash: &str) -> UaResult<Option<Option<String>>> {
    Ok(c.query_row(
        "SELECT user_id FROM login_links WHERE token_hash = ?1 AND used_at IS NULL AND expires_at > ?2",
        params![token_hash, ua_core::time::now()],
        |r| r.get(0),
    )
    .optional()?)
}

/// One registered passkey of a user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyRow {
    pub cred_id: String,
    pub name: Option<String>,
    /// The serialized `webauthn-rs` passkey.
    pub passkey: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

/// The passkeys bound to user `user_id`, oldest first. A passkey registered
/// before M2 carries no user and is never returned: it is not adopted by
/// name (`organization.v2.tools.ui_auth` has no backfill).
pub fn passkeys_of(c: &Connection, user_id: &str) -> UaResult<Vec<PasskeyRow>> {
    let mut stmt = c.prepare(
        "SELECT cred_id, name, passkey, created_at, last_used_at FROM passkeys WHERE user_id = ?1 \
         ORDER BY created_at",
    )?;
    let rows = stmt
        .query_map([user_id], |r| {
            Ok(PasskeyRow {
                cred_id: r.get(0)?,
                name: r.get(1)?,
                passkey: r.get(2)?,
                created_at: r.get(3)?,
                last_used_at: r.get(4)?,
            })
        })?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

/// A pending passkey sign-in ceremony: one with a user, started by no
/// session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginCeremonyRow {
    pub label: String,
    pub user_id: String,
    /// The serialized `webauthn-rs` authentication state.
    pub state: String,
}

/// Read the sign-in ceremony `id_hash`, unexpired at `now`, without
/// consuming it.
pub fn login_ceremony(c: &Connection, id_hash: &str, now: &str) -> UaResult<Option<LoginCeremonyRow>> {
    Ok(c.query_row(
        "SELECT label, user_id, state FROM webauthn_states WHERE id_hash = ?1 AND kind = 'login' \
         AND session_hash IS NULL AND user_id IS NOT NULL AND expires_at > ?2",
        params![id_hash, now],
        |r| Ok(LoginCeremonyRow { label: r.get(0)?, user_id: r.get(1)?, state: r.get(2)? }),
    )
    .optional()?)
}

/// Consume the sign-in ceremony `id_hash` of user `user_id`, unexpired at
/// `now`. False when no such ceremony is left (expired, used, or deleted by
/// a revocation).
pub fn consume_login_ceremony(
    tx: &mut WriteTx<'_>,
    id_hash: &str,
    user_id: &str,
    now: &str,
) -> UaResult<bool> {
    let n = tx.execute(
        "DELETE FROM webauthn_states WHERE id_hash = ?1 AND kind = 'login' AND user_id = ?2 \
         AND session_hash IS NULL AND expires_at > ?3",
        params![id_hash, user_id, now],
    )?;
    Ok(n == 1)
}

/// Delete the ceremony `id_hash`, whatever its kind or state.
pub fn delete_ceremony(tx: &mut WriteTx<'_>, id_hash: &str) -> UaResult<()> {
    tx.execute("DELETE FROM webauthn_states WHERE id_hash = ?1", [id_hash])?;
    Ok(())
}

/// Whether passkey `cred_id` is still registered to user `user_id`.
pub fn passkey_held(c: &Connection, cred_id: &str, user_id: &str) -> UaResult<bool> {
    Ok(c.query_row(
        "SELECT EXISTS (SELECT 1 FROM passkeys WHERE cred_id = ?1 AND user_id = ?2)",
        params![cred_id, user_id],
        |r| r.get(0),
    )?)
}

// ------------------------------------------------- membership administration

/// The ledger channel of one membership change (slice M3): an add, removal,
/// rename or role change.
pub const MEMBERSHIP_CHANNEL: &str = "agent.org.membership";

/// The ledger channel of one user status change (slice M3): a hub owner
/// suspending or reactivating a `users` row.
pub const USER_STATUS_CHANNEL: &str = "agent.user.status";

/// The ledger channel of one organization created (slice M3, `org_create`).
pub const ORG_CREATED_CHANNEL: &str = "agent.org.created";

/// The ledger channel of one organization status change (slice M7): a hub
/// owner suspending or reactivating an `orgs` row.
pub const ORG_STATUS_CHANNEL: &str = "agent.org.status";

/// One row of an organization's roster.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RosterRow {
    pub user_id: String,
    pub name: String,
    pub role: String,
    /// `users.status`.
    pub user_status: String,
    pub added_by: String,
    pub added_at: String,
}

/// Every membership of organization `org_id`, by name. Never reads another
/// organization.
pub fn roster(c: &Connection, org_id: &str) -> UaResult<Vec<RosterRow>> {
    let mut stmt = c.prepare(
        "SELECT m.user_id, m.name, m.role, u.status, m.added_by, m.added_at \
         FROM org_memberships m JOIN users u ON u.id = m.user_id \
         WHERE m.org_id = ?1 ORDER BY m.name COLLATE NOCASE",
    )?;
    let rows = stmt
        .query_map([org_id], |r| {
            Ok(RosterRow {
                user_id: r.get(0)?,
                name: r.get(1)?,
                role: r.get(2)?,
                user_status: r.get(3)?,
                added_by: r.get(4)?,
                added_at: r.get(5)?,
            })
        })?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

/// `users.status` of user `user_id`, or `None` when no such user exists.
pub fn user_status(c: &Connection, user_id: &str) -> UaResult<Option<String>> {
    Ok(c.query_row("SELECT status FROM users WHERE id = ?1", [user_id], |r| r.get(0)).optional()?)
}

/// How many `org_owner` memberships of `org_id` belong to an **active** user:
/// an owner whose user is suspended owns nothing (`docs/organization.md`,
/// *The last owner*).
pub fn active_owner_count(c: &Connection, org_id: &str) -> UaResult<i64> {
    Ok(c.query_row(
        "SELECT COUNT(*) FROM org_memberships m JOIN users u ON u.id = m.user_id \
         WHERE m.org_id = ?1 AND m.role = 'org_owner' AND u.status = 'active'",
        [org_id],
        |r| r.get(0),
    )?)
}

/// Every `(role, explicit_profile)` pair held by an **active** user in
/// `org_id` (task `#3458`): used by the active-holder decider check so a role
/// in `approval_roles` counts only when at least one active member holds it
/// and resolves to a profile carrying `approval_resolve`.
pub fn active_membership_roles(c: &Connection, org_id: &str) -> UaResult<Vec<(String, Option<String>)>> {
    let mut stmt = c.prepare(
        "SELECT m.role, m.profile \
         FROM org_memberships m JOIN users u ON u.id = m.user_id \
         WHERE m.org_id = ?1 AND u.status = 'active'",
    )?;
    let rows = stmt
        .query_map([org_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)))?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

/// Insert a new user (`bootstrap = 0`, active) with a hub-minted id and
/// return the id. A user is never created from a name.
pub fn insert_user(tx: &mut WriteTx<'_>) -> UaResult<String> {
    let user_id = mint_user_id().as_str().to_string();
    tx.execute(
        "INSERT INTO users (id, status, bootstrap, created_at) VALUES (?1, 'active', 0, ?2)",
        params![user_id, ua_core::time::now()],
    )?;
    Ok(user_id)
}

/// Insert a membership. The schema's triggers refuse a second membership of
/// the user, or a name the organization already holds, and open the name's
/// `principal_names` interval.
pub fn insert_membership(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    user_id: &str,
    name: &str,
    role: &str,
    added_by: &str,
) -> UaResult<()> {
    tx.execute(
        "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![org_id, user_id, name, role, added_by, ua_core::time::now()],
    )?;
    Ok(())
}

/// Delete user `user_id`'s membership of `org_id`. Returns rows deleted.
pub fn delete_membership(tx: &mut WriteTx<'_>, org_id: &str, user_id: &str) -> UaResult<usize> {
    Ok(tx.execute(
        "DELETE FROM org_memberships WHERE org_id = ?1 AND user_id = ?2",
        params![org_id, user_id],
    )?)
}

/// Rename user `user_id`'s membership of `org_id`. Returns rows changed.
pub fn rename_membership(tx: &mut WriteTx<'_>, org_id: &str, user_id: &str, name: &str) -> UaResult<usize> {
    Ok(tx.execute(
        "UPDATE org_memberships SET name = ?3 WHERE org_id = ?1 AND user_id = ?2",
        params![org_id, user_id, name],
    )?)
}

/// Set the role of user `user_id`'s membership of `org_id`. Returns rows
/// changed.
pub fn set_membership_role(tx: &mut WriteTx<'_>, org_id: &str, user_id: &str, role: &str) -> UaResult<usize> {
    Ok(tx.execute(
        "UPDATE org_memberships SET role = ?3 WHERE org_id = ?1 AND user_id = ?2",
        params![org_id, user_id, role],
    )?)
}

/// Set `users.status` (`active` or `suspended`). Returns rows changed.
pub fn set_user_status(tx: &mut WriteTx<'_>, user_id: &str, status: &str) -> UaResult<usize> {
    Ok(tx.execute(
        "UPDATE users SET status = ?2 WHERE id = ?1 AND status IS NOT ?2",
        params![user_id, status],
    )?)
}

/// Set `orgs.status` (`active` or `suspended`; slice M7). Returns rows
/// changed.
pub fn set_org_status(tx: &mut WriteTx<'_>, org_id: &str, status: &str) -> UaResult<usize> {
    Ok(tx
        .execute("UPDATE orgs SET status = ?2 WHERE id = ?1 AND status IS NOT ?2", params![org_id, status])?)
}

/// What a suspension leaves in place in organization `org_id` (slice M7):
/// live Control Center sessions and active agent tokens. Kept, not revoked,
/// so reactivation restores them; the registry refuses their calls while the
/// organization is suspended. `now` is the hub clock's (`Config::clock`), so a
/// session's expiry is judged on the same clock the hub uses everywhere else.
pub fn org_live_credentials(c: &Connection, org_id: &str, now: &str) -> UaResult<(i64, i64)> {
    Ok(c.query_row(
        "SELECT (SELECT COUNT(*) FROM ui_sessions WHERE org_id = ?1 AND revoked_at IS NULL AND expires_at > ?2), \
                (SELECT COUNT(*) FROM agent_tokens WHERE org_id = ?1 AND status = 'active')",
        params![org_id, now],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?)
}

/// Revoke every live Control Center session user `user_id` holds in
/// organization `org_id` (a removed membership; slice M3). Sessions in its
/// other organizations, its login links and its passkeys are untouched: a
/// login link signs in only to an organization the user still belongs to.
/// Returns sessions revoked.
pub fn revoke_membership_sessions(tx: &mut WriteTx<'_>, org_id: &str, user_id: &str) -> UaResult<usize> {
    Ok(tx.execute(
        "UPDATE ui_sessions SET revoked_at = ?3 WHERE org_id = ?1 AND user_id = ?2 AND revoked_at IS NULL",
        params![org_id, user_id, ua_core::time::now()],
    )?)
}

/// Insert an organization row (`org_create`, slice M3). `profiles_json`,
/// the `allowed_profiles` column, is a JSON array; `None` takes
/// [`crate::org::NEW_ORG_PROFILES`], not the column's default, which is the
/// list from before the `approver` profile and cannot be changed in place.
pub fn insert_org(
    tx: &mut WriteTx<'_>,
    id: &str,
    slug: &str,
    display_name: &str,
    profiles_json: Option<&str>,
) -> UaResult<()> {
    let now = ua_core::time::now();
    let new_org = serde_json::to_string(crate::org::NEW_ORG_PROFILES)?;
    tx.execute(
        "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![id, slug, display_name, profiles_json.unwrap_or(&new_org), now],
    )?;
    Ok(())
}

/// A fresh organization id (`org-` and a UUIDv7), minted by the hub for the
/// row it is about to insert. Never derived from the slug.
pub fn mint_org_id() -> String {
    format!("org-{}", uuid::Uuid::now_v7())
}

/// Whether an organization already holds `id` or `slug`.
pub fn org_taken(c: &Connection, id: &str, slug: &str) -> UaResult<bool> {
    Ok(c.query_row(
        "SELECT EXISTS (SELECT 1 FROM orgs WHERE id = ?1 OR slug = ?2)",
        params![id, slug],
        |r| r.get(0),
    )?)
}

/// Append one people-administration ledger event (slice M3) in `tx`.
pub fn record(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    channel: &str,
    payload: serde_json::Value,
    by: &str,
) -> UaResult<()> {
    ledger::append(tx, EventInput::new(org_id, channel, payload).by(by))?;
    Ok(())
}
