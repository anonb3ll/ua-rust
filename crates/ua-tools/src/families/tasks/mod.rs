//! The task queue: tasks, claims, dependencies, comments and goals.
//!
//! Tools: `task_add`, `task_update`, `task_list`, `task_delete`,
//! `task_claim`, `dependency_add`, `dependency_list`, `dependency_remove`,
//! `lineage`, `project_build`, `task_comment` and `goal_manage`.
//!
//! The `tasks` and `task_dependencies` tables are shared and live in
//! `core_schema.rs`. This family owns the full-text index over tasks, the
//! comment thread tables and the goal tables.

pub(crate) mod comments;
pub mod goal_links;
pub(crate) mod goals;
mod graph;
mod list;
pub(crate) mod review;
mod write;
pub use graph::{
    DEPENDS_ON_GRAPH_ALL_ORGS_PART, DEPENDS_ON_GRAPH_PART, depends_on_all_orgs_migration_summary,
    depends_on_migration_summary, import_task_dependency,
};
pub(crate) use write::{check_release_completion, complete_after_release};

pub(crate) use write::{NewTask, fit_title, insert_task};

pub use goal_links::{
    SERVES_GOAL_GRAPH, SERVES_GOAL_GRAPH_ALL_ORGS, import_legacy_link,
    serves_goal_all_orgs_migration_summary, serves_goal_migration_summary,
};

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Map, Value, json};
use ua_core::{ActorKind, Caller, UaError, UaResult};
use ua_store::{EventInput, Procedure, SchemaPart, WriteTx, ledger};

use crate::registry::Registry;

/// Ranked search index over task title and notes, kept in sync by triggers.
/// The final statement indexes rows that existed before this part applied.
pub const SEARCH_SCHEMA: SchemaPart = SchemaPart {
    name: "tasks.search.v1",
    sql: "
CREATE VIRTUAL TABLE IF NOT EXISTS task_fts USING fts5(
    title, notes, content='tasks', content_rowid='id'
);
CREATE TRIGGER IF NOT EXISTS task_fts_ai AFTER INSERT ON tasks BEGIN
    INSERT INTO task_fts(rowid, title, notes) VALUES (new.id, new.title, new.notes);
END;
CREATE TRIGGER IF NOT EXISTS task_fts_ad AFTER DELETE ON tasks BEGIN
    INSERT INTO task_fts(task_fts, rowid, title, notes) VALUES ('delete', old.id, old.title, old.notes);
END;
CREATE TRIGGER IF NOT EXISTS task_fts_au AFTER UPDATE OF title, notes ON tasks BEGIN
    INSERT INTO task_fts(task_fts, rowid, title, notes) VALUES ('delete', old.id, old.title, old.notes);
    INSERT INTO task_fts(rowid, title, notes) VALUES (new.id, new.title, new.notes);
END;
INSERT INTO task_fts(task_fts) VALUES ('rebuild');
",
};

/// Append-only comment threads on tasks.
pub const COMMENTS_SCHEMA: SchemaPart = SchemaPart {
    name: "tasks.comments.v1",
    sql: "
CREATE TABLE IF NOT EXISTS task_comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    parent_comment_id INTEGER REFERENCES task_comments(id) ON DELETE CASCADE,
    author TEXT NOT NULL,
    body TEXT NOT NULL,
    mentions TEXT NOT NULL DEFAULT '[]',
    refs TEXT NOT NULL DEFAULT '{}',
    idempotency_key TEXT,
    thread_revision INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_task_comments_task ON task_comments(task_id, id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_task_comments_idem
    ON task_comments(task_id, author, idempotency_key) WHERE idempotency_key IS NOT NULL;
CREATE TABLE IF NOT EXISTS task_comment_threads (
    task_id INTEGER PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    revision INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);
",
};

/// Goals (a why-chain) and the single goal each task serves.
pub const GOALS_SCHEMA: SchemaPart = SchemaPart {
    name: "tasks.goals.v1",
    sql: "
CREATE TABLE IF NOT EXISTS goals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    statement TEXT NOT NULL DEFAULT '',
    parent_goal_id INTEGER REFERENCES goals(id) ON DELETE SET NULL,
    project TEXT NOT NULL DEFAULT 'default',
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','achieved','abandoned')),
    created_by TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_goals_parent ON goals(parent_goal_id);
CREATE TABLE IF NOT EXISTS task_goal_links (
    task_id INTEGER PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    goal_id INTEGER NOT NULL REFERENCES goals(id) ON DELETE CASCADE,
    linked_by TEXT,
    linked_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_task_goal_links_goal ON task_goal_links(goal_id);
",
};

/// `organization.v1.tools.tasks`: `org_id` on `tasks`, `task_dependencies`,
/// `task_comments` and `task_comment_threads` (existing rows backfilled to the
/// default organization) and their generated `*_org_exists` /
/// `*_org_immutable` triggers. No key rebuild: a task id is a hub-global
/// AUTOINCREMENT id (Decision 3: task identity never moves between
/// organizations), and every child key is led by a task or comment id, so two
/// organizations can never collide. `task_fts` is an external-content index
/// over `tasks` and takes no column: every search filters through `tasks`.
/// Applied after the tasks parts and `organization.v1.store`.
pub const TENANT_PART: Procedure = ua_store::org::tenant_part(
    "organization.v1.tools.tasks",
    &["tasks", "task_dependencies", "task_comments", "task_comment_threads"],
);

/// `tasks.v2.org_scope`: indexes led by `org_id` for the hot task reads (the
/// status and project queues, a claimant's tasks), and triggers that keep
/// every task reference inside one organization: a task's `parent_id` and
/// `folded_into`, both ends of a dependency, and a comment's task and parent
/// comment (the foreign keys alone would accept a row in another
/// organization). A missing target is still the foreign key's error. Applied
/// after [`TENANT_PART`] and the continuity parking columns.
pub const ORG_SCOPE: SchemaPart = SchemaPart {
    name: "tasks.v2.org_scope",
    sql: "
CREATE INDEX IF NOT EXISTS idx_tasks_org_status ON tasks(org_id, status, priority);
CREATE INDEX IF NOT EXISTS idx_tasks_org_project ON tasks(org_id, project, status);
CREATE INDEX IF NOT EXISTS idx_tasks_org_claimed ON tasks(org_id, claimed_by);
CREATE INDEX IF NOT EXISTS idx_task_dependencies_org_task ON task_dependencies(org_id, task_id);

CREATE TRIGGER IF NOT EXISTS tasks_org_parent BEFORE INSERT ON tasks
WHEN EXISTS (SELECT 1 FROM tasks WHERE id IN (NEW.parent_id, NEW.folded_into) AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'task belongs to another organization'); END;
CREATE TRIGGER IF NOT EXISTS tasks_org_parent_update BEFORE UPDATE OF parent_id, folded_into ON tasks
WHEN EXISTS (SELECT 1 FROM tasks WHERE id IN (NEW.parent_id, NEW.folded_into) AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'task belongs to another organization'); END;

CREATE TRIGGER IF NOT EXISTS task_dependencies_org_parent BEFORE INSERT ON task_dependencies
WHEN EXISTS (SELECT 1 FROM tasks WHERE id IN (NEW.task_id, NEW.depends_on_task_id) AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'task belongs to another organization'); END;
CREATE TRIGGER IF NOT EXISTS task_dependencies_org_parent_update
BEFORE UPDATE OF task_id, depends_on_task_id ON task_dependencies
WHEN EXISTS (SELECT 1 FROM tasks WHERE id IN (NEW.task_id, NEW.depends_on_task_id) AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'task belongs to another organization'); END;

CREATE TRIGGER IF NOT EXISTS task_comments_org_parent BEFORE INSERT ON task_comments
WHEN EXISTS (SELECT 1 FROM tasks WHERE id = NEW.task_id AND org_id IS NOT NEW.org_id)
  OR EXISTS (SELECT 1 FROM task_comments WHERE id = NEW.parent_comment_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'task or comment belongs to another organization'); END;
CREATE TRIGGER IF NOT EXISTS task_comments_org_parent_update
BEFORE UPDATE OF task_id, parent_comment_id ON task_comments
WHEN EXISTS (SELECT 1 FROM tasks WHERE id = NEW.task_id AND org_id IS NOT NEW.org_id)
  OR EXISTS (SELECT 1 FROM task_comments WHERE id = NEW.parent_comment_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'task or comment belongs to another organization'); END;

CREATE TRIGGER IF NOT EXISTS task_comment_threads_org_parent BEFORE INSERT ON task_comment_threads
WHEN EXISTS (SELECT 1 FROM tasks WHERE id = NEW.task_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'task belongs to another organization'); END;
CREATE TRIGGER IF NOT EXISTS task_comment_threads_org_parent_update BEFORE UPDATE OF task_id ON task_comment_threads
WHEN EXISTS (SELECT 1 FROM tasks WHERE id = NEW.task_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'task belongs to another organization'); END;
",
};

/// `tasks.v4.queue_order`: one partial expression index in `task_list`'s
/// default order, so a live status queue (`org_id = ? AND status = ?`, neither
/// archived nor parked) reads its first page, and a cursor's next page, in
/// index order instead of sorting the whole status band in a temporary
/// B-tree. The third key is the listing's priority rank expression
/// (`PRIORITY_RANK_SQL` in `list.rs`) written out exactly: SQLite matches an
/// indexed expression by structure, so a different expression would leave
/// the index unused (`tests/it/tasks_queue_index.rs` pins the two together).
/// The predicates are the two the listing always adds for the live view.
///
/// `project`, `priority` and `parent_id` trail the order keys so that those
/// optional filters, when combined with a status, are checked from the index
/// entry without reading the row. Without statistics SQLite prefers this
/// index's order to a sort over the narrower `idx_tasks_org_project` or
/// `idx_tasks_parent` match, and without the trailing columns a selective
/// project or parent filter would read a table row for every entry in the
/// status band. Registered last: it reads no other part's object beyond
/// `tasks` and its `org_id` and `parked_at` columns.
pub const QUEUE_ORDER: SchemaPart = SchemaPart {
    name: "tasks.v4.queue_order",
    sql: "
CREATE INDEX IF NOT EXISTS idx_tasks_org_queue ON tasks(
    org_id,
    status,
    CASE priority WHEN 'high' THEN 0 WHEN 'med' THEN 1 ELSE 2 END,
    created_at,
    id,
    project,
    priority,
    parent_id
) WHERE archived_at IS NULL AND parked_at IS NULL;
",
};

/// `organization.v1.tools.goals`: `org_id` on `goals` and `task_goal_links`
/// (existing rows filled with the default organization) and their generated
/// `*_org_exists` / `*_org_immutable` triggers. No key rebuild: a goal id is a
/// hub-global AUTOINCREMENT id and a link's key is its hub-global task id.
/// [`GOALS_ORG_SCOPE`] then moves each link to its task's organization.
/// Applied after [`ORG_SCOPE`].
pub const GOALS_TENANT_PART: Procedure =
    ua_store::org::tenant_part("organization.v1.tools.goals", &["goals", "task_goal_links"]);

/// `goals.v2.org_scope`: every goal stays in the default organization (goals
/// were the default organization's until now), and each link moves to its
/// task's organization; a link that then names a goal in another
/// organization is deleted, since a task may serve only its own
/// organization's goal. Indexes led by `org_id` for the goal list and the
/// links of a goal, and triggers that keep a goal's parent, and a link's task
/// and goal, inside the row's organization (the foreign keys alone would
/// accept another organization's row). The backfill drops the generated
/// `task_goal_links_org_immutable` trigger for its one `UPDATE` and puts the
/// same trigger back, in this part's transaction.
pub const GOALS_ORG_SCOPE: SchemaPart = SchemaPart {
    name: "goals.v2.org_scope",
    sql: concat!(
        "
DROP TRIGGER task_goal_links_org_immutable;
UPDATE task_goal_links SET org_id = (SELECT t.org_id FROM tasks t WHERE t.id = task_goal_links.task_id)
WHERE EXISTS (SELECT 1 FROM tasks t WHERE t.id = task_goal_links.task_id AND t.org_id IS NOT task_goal_links.org_id);
",
        crate::families::continuity::org_immutable!("task_goal_links"),
        "
DELETE FROM task_goal_links
WHERE EXISTS (SELECT 1 FROM goals g WHERE g.id = task_goal_links.goal_id AND g.org_id IS NOT task_goal_links.org_id);

CREATE INDEX IF NOT EXISTS idx_goals_org_project ON goals(org_id, project, id);
CREATE INDEX IF NOT EXISTS idx_task_goal_links_org_goal ON task_goal_links(org_id, goal_id);

CREATE TRIGGER IF NOT EXISTS goals_org_parent BEFORE INSERT ON goals
WHEN EXISTS (SELECT 1 FROM goals WHERE id = NEW.parent_goal_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'goal belongs to another organization'); END;
CREATE TRIGGER IF NOT EXISTS goals_org_parent_update BEFORE UPDATE OF parent_goal_id ON goals
WHEN EXISTS (SELECT 1 FROM goals WHERE id = NEW.parent_goal_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'goal belongs to another organization'); END;

CREATE TRIGGER IF NOT EXISTS task_goal_links_org_parent BEFORE INSERT ON task_goal_links
WHEN EXISTS (SELECT 1 FROM tasks WHERE id = NEW.task_id AND org_id IS NOT NEW.org_id)
  OR EXISTS (SELECT 1 FROM goals WHERE id = NEW.goal_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'task or goal belongs to another organization'); END;
CREATE TRIGGER IF NOT EXISTS task_goal_links_org_parent_update BEFORE UPDATE OF task_id, goal_id ON task_goal_links
WHEN EXISTS (SELECT 1 FROM tasks WHERE id = NEW.task_id AND org_id IS NOT NEW.org_id)
  OR EXISTS (SELECT 1 FROM goals WHERE id = NEW.goal_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'task or goal belongs to another organization'); END;
"
    ),
};

pub fn schema_parts() -> Vec<SchemaPart> {
    vec![SEARCH_SCHEMA, COMMENTS_SCHEMA, GOALS_SCHEMA]
}

pub fn register(r: &mut Registry) {
    write::register(r);
    list::register(r);
    graph::register(r);
    comments::register(r);
    goals::register(r);
}

// ---------------------------------------------------------------------------
// Shared vocabulary
// ---------------------------------------------------------------------------

/// The ranked listing's row query: whole rows of the ranked hits. `?1` is the
/// organization, `?2` a JSON array of task ids. `+org_id` makes the plan one
/// rowid lookup per id instead of a walk of an `org_id`-prefixed index over the
/// whole organization (see `ua_store::task_reads::PARENT_LINKS_SQL`, task
/// #3040).
pub const TASK_ROWS_BY_IDS_SQL: &str =
    "SELECT * FROM tasks WHERE +org_id = ?1 AND id IN (SELECT value FROM json_each(?2))";

pub(crate) const STATUSES: [&str; 6] = ["open", "doing", "waiting_review", "blocked", "done", "cancelled"];
pub(crate) const TERMINAL: [&str; 2] = ["done", "cancelled"];
pub(crate) const PRIORITIES: [&str; 3] = ["high", "med", "low"];
/// Root depth is 0; a child of a depth-8 task is refused.
pub(crate) const MAX_DEPTH: usize = 8;
/// Lanes any agent may claim from without naming the lane.
pub(crate) const OPEN_POOL_LANES: [&str; 2] = ["default", "dispatch-ready"];
/// Umbrella lanes that are never claimable work.
pub(crate) const UNCLAIMABLE_LANES: [&str; 1] = ["tracking"];
pub(crate) const DEFAULT_LEASE_SECONDS: i64 = 3600;
pub(crate) const MAX_LEASE_SECONDS: i64 = 7 * 86400;
pub(crate) const PROJECT_SPEC_MARKER: &str = "[project-spec]";

/// Active statuses in rollup order: the first present wins `derived_status`.
const ROLLUP_ORDER: [&str; 4] = ["blocked", "doing", "waiting_review", "open"];

pub(crate) fn is_terminal(status: &str) -> bool {
    TERMINAL.contains(&status)
}

pub(crate) fn check_one_of(field: &str, value: &str, allowed: &[&str]) -> UaResult<()> {
    if allowed.contains(&value) {
        Ok(())
    } else {
        Err(UaError::invalid(format!("{field} must be one of {allowed:?}, not {value:?}")))
    }
}

/// A project, domain or lane value: 1-64 characters of letters, digits,
/// `.`, `_` or `-`, starting with a letter or digit.
pub fn check_slug(field: &str, value: &str) -> UaResult<String> {
    let v = value.trim();
    let ok = !v.is_empty()
        && v.len() <= 64
        && v.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && v.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if ok {
        Ok(v.to_string())
    } else {
        Err(UaError::invalid(format!(
            "{field} must be 1-64 letters, digits, '.', '_' or '-' starting with a letter or digit, not {value:?}"
        )))
    }
}

/// Whether `text` carries `marker` (case-insensitive) with no backtick
/// touching either side. A backticked marker is a quotation, not a marker.
pub(crate) fn has_marker(text: &str, marker: &str) -> bool {
    has_marker_in(&text.to_ascii_lowercase(), marker)
}

/// [`has_marker`] in text already in ASCII lowercase, for a reader that looks
/// for several markers in one body.
fn has_marker_in(hay: &str, marker: &str) -> bool {
    let needle = marker.to_ascii_lowercase();
    let bytes = hay.as_bytes();
    let mut from = 0;
    while let Some(pos) = hay[from..].find(&needle) {
        let start = from + pos;
        let end = start + needle.len();
        let before = start.checked_sub(1).map(|i| bytes[i]);
        let after = bytes.get(end).copied();
        if before != Some(b'`') && after != Some(b'`') {
            return true;
        }
        from = start + 1;
    }
    false
}

/// `[urgency: now|next|later]` from the notes; the most urgent wins.
/// `notes` is in ASCII lowercase.
fn urgency(notes: &str) -> Option<&'static str> {
    [("now", "[urgency: now]"), ("next", "[urgency: next]"), ("later", "[urgency: later]")]
        .into_iter()
        .find_map(|(level, marker)| has_marker_in(notes, marker).then_some(level))
}

pub(crate) fn urgency_rank(level: Option<&str>) -> i64 {
    match level {
        Some("now") => 0,
        Some("later") => 2,
        _ => 1,
    }
}

// ---------------------------------------------------------------------------
// Identity and time
// ---------------------------------------------------------------------------

/// Whether the caller carries a verified identity.
pub(crate) fn is_verified(caller: &Caller) -> bool {
    caller.kind != ActorKind::Anonymous
}

/// The identity a write acts as. A verified caller always acts as itself and
/// may not name someone else; an unverified local caller may name an agent,
/// else its configured local label is used.
pub(crate) fn acting_identity(caller: &Caller, claimed: Option<&str>) -> UaResult<String> {
    let claimed = claimed.map(str::trim).filter(|s| !s.is_empty());
    if is_verified(caller) {
        if let Some(name) = claimed
            && name != caller.label
        {
            return Err(UaError::denied(
                "identity_mismatch",
                format!("requested identity {name:?} but the caller is verified as {:?}", caller.label),
            ));
        }
        return Ok(caller.label.clone());
    }
    let label = claimed.unwrap_or(caller.label.as_str()).trim();
    if label.is_empty() {
        return Err(UaError::invalid("an agent label is required"));
    }
    Ok(label.to_string())
}

pub(crate) fn now() -> String {
    ua_core::time::now()
}

/// A task revision (`updated_at`) strictly newer than `previous`, at
/// microsecond precision, so two writes in one second stay ordered and an
/// `expected_updated_at` guard can tell them apart.
pub(crate) fn next_revision(previous: Option<&str>) -> String {
    let mut micros = jiff::Timestamp::now().as_microsecond();
    if let Some(prev) = previous.and_then(ua_core::time::parse_ts) {
        let p = prev.as_microsecond();
        if micros <= p {
            micros = p + 1;
        }
    }
    let ts = jiff::Timestamp::from_microsecond(micros).unwrap_or_else(|_| jiff::Timestamp::now());
    ts.strftime("%Y-%m-%dT%H:%M:%S%.6f+00:00").to_string()
}

/// `now + seconds` in the storage form.
pub(crate) fn after_seconds(seconds: i64) -> String {
    let ts = jiff::Timestamp::now();
    let later = ts.checked_add(jiff::SignedDuration::from_secs(seconds)).unwrap_or(ts);
    ua_core::time::format_ts(later)
}

/// Whether timestamp `a` is at or before `b`. Unparseable values compare as text.
pub(crate) fn ts_le(a: &str, b: &str) -> bool {
    match (ua_core::time::parse_ts(a), ua_core::time::parse_ts(b)) {
        (Some(x), Some(y)) => x <= y,
        _ => a <= b,
    }
}

// ---------------------------------------------------------------------------
// Rows
// ---------------------------------------------------------------------------

/// Remove the reference ids slice I5b added to `table`
/// (`ua_store::principal_refs::WORK_REFS`) from a whole-row reply: a reply
/// keeps the shape it had until a reader keys on the ids (slice I7), so a
/// `SELECT *` read does not widen silently.
pub(crate) fn drop_reference_ids(table: &str, row: &mut Map<String, Value>) {
    static COLUMNS: std::sync::LazyLock<Vec<(String, String)>> = std::sync::LazyLock::new(|| {
        ua_store::principal_refs::reference_columns(ua_store::principal_refs::WORK_REFS)
    });
    for (t, column) in COLUMNS.iter() {
        if t == table {
            row.remove(column);
        }
    }
}

/// Every column of a row as a JSON object.
pub(crate) fn row_object(row: &rusqlite::Row<'_>) -> rusqlite::Result<Map<String, Value>> {
    let stmt = row.as_ref();
    let mut out = Map::new();
    for i in 0..stmt.column_count() {
        let name = stmt.column_name(i)?.to_string();
        let v = match row.get_ref(i)? {
            ValueRef::Null => Value::Null,
            ValueRef::Integer(n) => json!(n),
            ValueRef::Real(f) => json!(f),
            ValueRef::Text(t) => Value::String(String::from_utf8_lossy(t).into_owned()),
            ValueRef::Blob(b) => Value::String(hex::encode(b)),
        };
        out.insert(name, v);
    }
    Ok(out)
}

/// A task row as a JSON object without its `org_id` or its reference ids
/// (slice I5b): a task reply keeps the shape it had before tasks carried an
/// organization (the caller's own).
pub(crate) fn task_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Map<String, Value>> {
    let mut m = row_object(row)?;
    m.remove("org_id");
    drop_reference_ids("tasks", &mut m);
    Ok(m)
}

/// Task `id` of organization `org` as a JSON object, or `None` when it does
/// not exist. Another organization's task answers exactly as a missing one.
pub(crate) fn task_object(conn: &Connection, org: &str, id: i64) -> UaResult<Option<Map<String, Value>>> {
    Ok(conn
        .query_row("SELECT * FROM tasks WHERE org_id = ?1 AND id = ?2", params![org, id], task_row)
        .optional()?)
}

pub(crate) fn require_task(conn: &Connection, org: &str, id: i64) -> UaResult<Map<String, Value>> {
    task_object(conn, org, id)?.ok_or_else(|| UaError::not_found(format!("no task with id {id}")))
}

/// The organization task `id` belongs to, for a job with no caller that acts
/// on the task's own organization. `None` when the task does not exist.
pub(crate) fn task_org(conn: &Connection, id: i64) -> UaResult<Option<String>> {
    Ok(conn.query_row("SELECT org_id FROM tasks WHERE id = ?1", [id], |r| r.get(0)).optional()?)
}

/// Refuse an organization `orgs` does not hold or holds as suspended, before anything is written.
/// The `org_exists` triggers fire only on insert, so a write with nothing to
/// insert (an update, a delete) would otherwise pass.
pub(crate) fn require_org(c: &Connection, org: &str) -> UaResult<()> {
    ua_store::org::require_active_org(c, org, "no task was changed")
}

pub(crate) fn str_field<'a>(row: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    row.get(key).and_then(Value::as_str)
}

pub(crate) fn int_field(row: &Map<String, Value>, key: &str) -> Option<i64> {
    row.get(key).and_then(Value::as_i64)
}

/// Add the derived fields every task reply carries: `urgency`,
/// `urgency_rank`, `lineage` (ancestor ids root-first) and, on a
/// `[project-spec]` root, `rollup`.
pub(crate) fn decorate(conn: &Connection, org: &str, row: &mut Map<String, Value>) -> UaResult<()> {
    let pending = decorate_notes(row);
    let mut page = vec![(pending, std::mem::take(row))];
    decorate_page(conn, org, &mut page)?;
    if let Some((_, decorated)) = page.pop() {
        *row = decorated;
    }
    Ok(())
}

/// What [`decorate_notes`] leaves for [`decorate_page`] to fill in.
pub(crate) struct Undecorated {
    id: i64,
    project_spec: bool,
}

/// The half of [`decorate`] that reads the notes body: `urgency` and
/// `urgency_rank`, plus placeholders for `lineage` and, on a
/// `[project-spec]` root, `rollup`. The placeholders put those keys where
/// [`decorate`] always put them, so a reader can drop the notes body before
/// the page's lineage is resolved and the reply keeps its key order.
pub(crate) fn decorate_notes(row: &mut Map<String, Value>) -> Undecorated {
    let id = int_field(row, "id").unwrap_or_default();
    let notes = str_field(row, "notes").unwrap_or_default().to_ascii_lowercase();
    let level = urgency(&notes);
    let project_spec = has_marker_in(&notes, PROJECT_SPEC_MARKER);
    row.insert("urgency".into(), json!(level));
    row.insert("urgency_rank".into(), json!(urgency_rank(level)));
    row.insert("lineage".into(), Value::Null);
    if project_spec {
        row.insert("rollup".into(), Value::Null);
    }
    Undecorated { id, project_spec }
}

/// The other half of [`decorate`], for a whole page at once: every row's
/// `lineage` from one ancestor query ([`page_ancestors`]), then each
/// `[project-spec]` root's `rollup`. Keys keep the place
/// [`decorate_notes`] gave them.
pub(crate) fn decorate_page(
    conn: &Connection,
    org: &str,
    page: &mut [(Undecorated, Map<String, Value>)],
) -> UaResult<()> {
    let ids: Vec<i64> = page.iter().map(|(p, _)| p.id).collect();
    let lineages = page_ancestors(conn, org, &ids)?;
    for ((pending, row), lineage) in page.iter_mut().zip(lineages) {
        row.insert("lineage".into(), json!(lineage));
        if pending.project_spec {
            row.insert("rollup".into(), rollup(conn, org, pending.id)?);
        }
    }
    Ok(())
}
/// The full task reply: row plus derived fields.
pub(crate) fn task_reply(conn: &Connection, org: &str, id: i64) -> UaResult<Value> {
    let mut row = require_task(conn, org, id)?;
    decorate(conn, org, &mut row)?;
    Ok(Value::Object(row))
}

/// Ancestor ids root-first, excluding `id`. A stored cycle fails closed.
pub(crate) fn ancestors(conn: &Connection, org: &str, id: i64) -> UaResult<Vec<i64>> {
    let mut chain = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut current = id;
    loop {
        if !seen.insert(current) {
            return Err(UaError::internal(format!("task {id} has a parent cycle")));
        }
        // The parent counts only when it is in `org` too: the
        // `tasks_org_parent` triggers keep it there, and this does not rely
        // on them.
        let parent: Option<i64> = conn
            .query_row(
                "SELECT p.id FROM tasks t JOIN tasks p ON p.id = t.parent_id AND p.org_id = ?1 \
                 WHERE t.org_id = ?1 AND t.id = ?2",
                params![org, current],
                |r| r.get(0),
            )
            .optional()?;
        match parent {
            Some(p) => {
                chain.push(p);
                current = p;
            }
            _ => break,
        }
    }
    chain.reverse();
    Ok(chain)
}

/// [`ancestors`] for many rows with one query
/// ([`ua_store::task_reads::task_parent_links`]): each row's ancestor ids
/// root-first, in the order of `ids`. A page whose rows share a parent reads
/// that parent once, not once per row. A parent outside `org` (or missing)
/// ends a chain, as in [`ancestors`]; a stored cycle fails closed on the
/// first row (in `ids` order) that reaches it.
pub(crate) fn page_ancestors(conn: &Connection, org: &str, ids: &[i64]) -> UaResult<Vec<Vec<i64>>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let parent_of = ua_store::task_reads::task_parent_links(conn, org, ids)?;
    ids.iter()
        .map(|&id| {
            let mut chain = Vec::new();
            let mut seen = std::collections::HashSet::from([id]);
            let mut current = id;
            // A parent counts only when the query found it in `org`.
            while let Some(p) =
                parent_of.get(&current).copied().flatten().filter(|p| parent_of.contains_key(p))
            {
                if !seen.insert(p) {
                    return Err(UaError::internal(format!("task {id} has a parent cycle")));
                }
                chain.push(p);
                current = p;
            }
            chain.reverse();
            Ok(chain)
        })
        .collect()
}

/// `id` plus every descendant, in organization `org` (empty when `id` is
/// another organization's task).
pub(crate) fn subtree_ids(conn: &Connection, org: &str, id: i64) -> UaResult<Vec<i64>> {
    let mut stmt = conn.prepare(
        "WITH RECURSIVE subtree(id) AS (
            SELECT id FROM tasks WHERE org_id = ?1 AND id = ?2
            UNION ALL
            SELECT t.id FROM tasks t JOIN subtree s ON t.parent_id = s.id WHERE t.org_id = ?1
        ) SELECT id FROM subtree",
    )?;
    let ids = stmt.query_map(params![org, id], |r| r.get(0))?.collect::<Result<_, _>>()?;
    Ok(ids)
}

/// Longest downward path from `id` to a leaf (0 for a leaf).
pub(crate) fn subtree_height(conn: &Connection, org: &str, id: i64) -> UaResult<usize> {
    let h: Option<i64> = conn.query_row(
        "WITH RECURSIVE subtree(id, depth) AS (
            SELECT id, 0 FROM tasks WHERE org_id = ?1 AND id = ?2
            UNION ALL
            SELECT t.id, s.depth + 1 FROM tasks t JOIN subtree s ON t.parent_id = s.id
            WHERE t.org_id = ?1 AND s.depth < 64
        ) SELECT MAX(depth) FROM subtree",
        params![org, id],
        |r| r.get(0),
    )?;
    Ok(h.unwrap_or(0).max(0) as usize)
}

/// Refuse a missing parent, a cycle, or a depth-cap breach. `moving` is the
/// task being reparented (`None` when creating a child).
pub(crate) fn check_nesting(
    conn: &Connection,
    org: &str,
    parent_id: i64,
    moving: Option<i64>,
) -> UaResult<()> {
    if moving == Some(parent_id) {
        return Err(UaError::invalid("a task cannot be its own parent"));
    }
    if task_object(conn, org, parent_id)?.is_none() {
        return Err(UaError::invalid(format!("no task with id {parent_id} to use as parent")));
    }
    let lineage = ancestors(conn, org, parent_id)?;
    if let Some(m) = moving
        && lineage.contains(&m)
    {
        return Err(UaError::invalid(format!("reparenting task {m} under {parent_id} would create a cycle")));
    }
    let extra = match moving {
        Some(m) => subtree_height(conn, org, m)?,
        None => 0,
    };
    if lineage.len() + 1 + extra > MAX_DEPTH {
        return Err(UaError::invalid(format!(
            "nesting depth cap is {MAX_DEPTH} (task {parent_id} is at depth {}{})",
            lineage.len(),
            if extra > 0 { format!(", subtree height {extra}") } else { String::new() }
        )));
    }
    Ok(())
}

/// Derived status of a `[project-spec]` root from its whole subtree.
pub(crate) fn rollup(conn: &Connection, org: &str, root: i64) -> UaResult<Value> {
    let mut stmt = conn.prepare(
        "WITH RECURSIVE subtree(id) AS (
            SELECT id FROM tasks WHERE org_id = ?1 AND parent_id = ?2
            UNION ALL
            SELECT t.id FROM tasks t JOIN subtree s ON t.parent_id = s.id WHERE t.org_id = ?1
        ) SELECT tasks.id, tasks.title, tasks.status FROM tasks JOIN subtree ON subtree.id = tasks.id
          WHERE tasks.org_id = ?1 ORDER BY tasks.id",
    )?;
    let rows: Vec<(i64, String, String)> = stmt
        .query_map(params![org, root], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<_, _>>()?;
    let mut counts = Map::new();
    for s in STATUSES {
        counts.insert(s.into(), json!(0));
    }
    let mut active = Vec::new();
    for (id, title, status) in &rows {
        let n = counts.get(status.as_str()).and_then(Value::as_i64).unwrap_or(0);
        counts.insert(status.clone(), json!(n + 1));
        if !is_terminal(status) {
            active.push(json!({ "id": id, "status": status, "title": title }));
        }
    }
    let derived = ROLLUP_ORDER
        .into_iter()
        .find(|s| counts.get(*s).and_then(Value::as_i64).unwrap_or(0) > 0)
        .unwrap_or("done");
    Ok(json!({
        "complete": active.is_empty(),
        "derived_status": derived,
        "active": active,
        "counts": counts,
    }))
}

// ---------------------------------------------------------------------------
// Ledger and idempotency
// ---------------------------------------------------------------------------

/// Append a task, comment, dependency, project, or goal event to the affected
/// row's organization `org`.
pub(crate) fn emit_for_org(
    tx: &mut WriteTx<'_>,
    org: &str,
    channel: &str,
    payload: Value,
    by: &str,
) -> UaResult<Option<ua_store::Event>> {
    ledger::append(tx, EventInput::new(org, channel, payload).by(by.to_string()))
}

/// Legacy `DEFAULT_ORG` emitter retained only for unconverted external callers
/// (`continuity/*`, `github/*`, `governance/lifecycle.rs`, `evidence.rs`) until
/// their families convert in `#2954`. New code in `tasks/*` uses [`emit_for_org`].
pub(crate) fn emit(tx: &mut WriteTx<'_>, org: &str, channel: &str, payload: Value, by: &str) -> UaResult<()> {
    let by = if org == ua_core::DEFAULT_ORG { by } else { "system" };
    ledger::append(tx, EventInput::new(ua_core::DEFAULT_ORG, channel, payload).by(by.to_string()))?;
    Ok(())
}

pub(crate) use crate::families::plans::ledger_text;

/// The stored key of a client idempotency key. `idempotency_keys` is keyed
/// by `(org_id, key)` (`idempotency.v2.tenant_keys`) and every read filters
/// on the caller's organization. Another organization's key text keeps its
/// interim organization prefix as defence in depth, with `%` and `/` in the
/// organization id percent-escaped (as `memory_save`'s and `message_send`'s
/// keys are), so the organization part always ends at the first `/` and no
/// organization id and key can spell another organization's key. A key whose
/// organization id holds neither character is byte for byte the interim
/// form, so a retry in flight across the upgrade still replays. The default
/// organization keeps the `<tool>:<key>` form other readers rely on. Callers
/// that scope a key to a label (`task_update`, `delegate`) escape the label
/// themselves before it reaches `key`.
pub(crate) fn idem_key(org: &str, tool: &str, key: &str) -> String {
    if org == ua_core::DEFAULT_ORG {
        format!("{tool}:{key}")
    } else {
        format!("org:{}/{tool}:{key}", org.replace('%', "%25").replace('/', "%2F"))
    }
}

/// The interim stored form of a key of another organization, with the
/// organization id unescaped, when it differs from [`idem_key`] (an id
/// holding `%` or `/`). Rows are keyed by `(org_id, key)` and read only in
/// `org`, where that prefix is the same for every key, so a receipt found
/// under it is this organization's and unambiguous: a retry that spans the
/// change still replays.
pub(crate) fn interim_idem_key(org: &str, tool: &str, key: &str) -> Option<String> {
    let interim = format!("org:{org}/{tool}:{key}");
    (org != ua_core::DEFAULT_ORG && interim != idem_key(org, tool, key)).then_some(interim)
}

/// A stored reply for (`tool`, `key`), if this key was already used: under
/// its current key, else under its interim form ([`interim_idem_key`]).
pub(crate) fn idempotent_replay(
    conn: &Connection,
    org: &str,
    tool: &str,
    key: &str,
) -> UaResult<Option<Value>> {
    for k in std::iter::once(idem_key(org, tool, key)).chain(interim_idem_key(org, tool, key)) {
        let stored: Option<String> = conn
            .query_row(
                "SELECT result_json FROM idempotency_keys WHERE org_id = ?1 AND key = ?2 AND tool = ?3",
                [org.to_string(), k, tool.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(s) = stored {
            return Ok(Some(serde_json::from_str(&s).unwrap_or(Value::String(s))));
        }
    }
    Ok(None)
}

pub(crate) fn idempotent_record(
    tx: &WriteTx<'_>,
    org: &str,
    tool: &str,
    key: &str,
    result: &Value,
) -> UaResult<()> {
    tx.execute(
        "INSERT INTO idempotency_keys (org_id, key, tool, result_json, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![org, idem_key(org, tool, key), tool, result.to_string(), now()],
    )?;
    Ok(())
}

pub(crate) fn check_idempotency_key(key: Option<&str>) -> UaResult<Option<String>> {
    match key.map(str::trim) {
        None | Some("") => Ok(None),
        Some(k) if k.len() > 200 => Err(UaError::invalid("idempotency_key must be at most 200 characters")),
        Some(k) => Ok(Some(k.to_string())),
    }
}

/// Parse an action's `params` object into its typed struct. Unknown keys
/// are refused like unknown top-level arguments.
pub(crate) fn parse_params<T: serde::de::DeserializeOwned>(
    action: &str,
    params: Option<Value>,
) -> UaResult<T> {
    let v = match params {
        None | Some(Value::Null) => json!({}),
        Some(v @ Value::Object(_)) => v,
        Some(_) => return Err(UaError::invalid("params must be an object")),
    };
    serde_json::from_value(v).map_err(|e| UaError::invalid(format!("{action}: {e}")))
}
