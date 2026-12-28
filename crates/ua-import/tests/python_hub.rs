//! Import a small Python-shaped hub database.
//!
//! The fixture's CREATE TABLE statements follow the original implementation's
//! schema in full: columns ua-rust does not store (such as `org_id`), CHECK
//! and DEFAULT clauses, AUTOINCREMENT keys (so the source has a
//! `sqlite_sequence` table) and the external-content FTS table. Only default
//! values that named a particular deployment are replaced with neutral ones.
//! The three-event ledger is hashed with the shared hash function, the first
//! entry against the reference value computed by the original implementation.

use std::path::{Path, PathBuf};

use rusqlite::{Connection, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ua_core::{ActorKind, Caller, Config, Profile, identity::Transport};
use ua_import::{Options, Report};
use ua_store::Db;
use ua_store::ledger::{self, EventInput};
use ua_tools::{Hub, builtin_registry};

const PY_SCHEMA: &str = "
CREATE TABLE agents (
  label TEXT PRIMARY KEY,
  kind TEXT NOT NULL DEFAULT 'unknown',
  host TEXT,
  known INTEGER NOT NULL DEFAULT 0,
  first_seen TEXT,
  last_seen TEXT,
  last_seen_via TEXT,
  pid INTEGER,
  version TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  meta TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE agent_tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  agent_label TEXT NOT NULL,
  token_hash TEXT NOT NULL,
  hash_algo TEXT NOT NULL DEFAULT 'sha256',
  status TEXT NOT NULL DEFAULT 'active'
    CHECK (status IN ('active', 'rotated', 'revoked', 'expired')),
  issued_at TEXT NOT NULL,
  expires_at TEXT,
  rotated_from INTEGER REFERENCES agent_tokens(id) ON DELETE SET NULL,
  rotated_at TEXT,
  revoked_at TEXT,
  issued_by TEXT,
  note TEXT,
  org_id TEXT,
  agent_kind TEXT
);
CREATE TABLE tasks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  notes TEXT,
  status TEXT NOT NULL DEFAULT 'open'
    CHECK (status IN ('open','doing','waiting_review','blocked','done','cancelled')),
  priority TEXT NOT NULL DEFAULT 'med' CHECK (priority IN ('high','med','low')),
  parent_id INTEGER REFERENCES tasks(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  completed_at TEXT,
  archived_at TEXT,
  source_host TEXT,
  claimed_by TEXT,
  claimed_at TEXT,
  lock_expires_at TEXT,
  untrusted INTEGER NOT NULL DEFAULT 0,
  worktree_path TEXT,
  branch TEXT,
  project TEXT NOT NULL DEFAULT 'default',
  domain TEXT NOT NULL DEFAULT 'general',
  due_at TEXT,
  evidence_ref TEXT,
  lane TEXT NOT NULL DEFAULT 'default' CHECK (length(lane) >= 1 AND length(lane) <= 64),
  org_id TEXT,
  current_run_id TEXT,
  current_run_agent TEXT,
  cancel_requested INTEGER NOT NULL DEFAULT 0,
  next_owner TEXT,
  waiting_on TEXT,
  terminal_predicate TEXT,
  ownership_generation INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE task_dependencies (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  depends_on_task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE(task_id, depends_on_task_id),
  CHECK(task_id != depends_on_task_id)
);
CREATE TABLE task_comments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  parent_comment_id INTEGER,
  author TEXT NOT NULL,
  body TEXT NOT NULL,
  mentions TEXT NOT NULL DEFAULT '[]',
  refs TEXT NOT NULL DEFAULT '{}',
  idempotency_key TEXT,
  thread_revision INTEGER NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE task_comment_threads (
  task_id INTEGER PRIMARY KEY,
  revision INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
CREATE TABLE goals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  statement TEXT NOT NULL DEFAULT '',
  parent_goal_id INTEGER,
  project TEXT NOT NULL DEFAULT 'default',
  status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','achieved','abandoned')),
  created_by TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  org_id TEXT,
  revision INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE task_goal_links (
  task_id INTEGER PRIMARY KEY,
  goal_id INTEGER NOT NULL,
  linked_by TEXT,
  linked_at TEXT NOT NULL
);
CREATE TABLE plans (
  id TEXT PRIMARY KEY,
  goal TEXT NOT NULL,
  scope TEXT NOT NULL DEFAULT 'default',
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','done','blocked','abandoned')),
  author TEXT,
  escalated INTEGER NOT NULL DEFAULT 0,
  escalation_note TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  org_id TEXT,
  revision INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE plan_steps (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  plan_id TEXT NOT NULL REFERENCES plans(id) ON DELETE CASCADE,
  step_idx INTEGER NOT NULL,
  description TEXT NOT NULL,
  owner TEXT,
  depends_on TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','doing','done','failed','blocked')),
  note TEXT,
  retries INTEGER NOT NULL DEFAULT 0,
  done_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  outputs TEXT NOT NULL DEFAULT '{}',
  UNIQUE (plan_id, step_idx)
);
CREATE TABLE plan_checkpoints (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  plan_id TEXT NOT NULL REFERENCES plans(id) ON DELETE CASCADE,
  seq INTEGER NOT NULL,
  context TEXT NOT NULL DEFAULT '{}',
  note TEXT,
  created_at TEXT NOT NULL,
  UNIQUE (plan_id, seq)
);
CREATE TABLE delegations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  from_agent TEXT NOT NULL,
  to_agent TEXT NOT NULL,
  task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  task_spec TEXT NOT NULL,
  deadline TEXT,
  callback TEXT NOT NULL DEFAULT 'notify' CHECK (callback IN ('notify','memory','none')),
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending','in_flight','completed','cancelled','failed')),
  memory_id TEXT,
  callback_result TEXT,
  attempts INTEGER NOT NULL DEFAULT 0,
  claim_generation INTEGER NOT NULL DEFAULT 0,
  last_attempt_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  completed_at TEXT,
  org_id TEXT
);
CREATE TABLE memory (
  id TEXT PRIMARY KEY,
  title TEXT,
  content TEXT NOT NULL,
  tags TEXT NOT NULL DEFAULT '[]',
  author TEXT,
  updated_by TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  salience REAL NOT NULL DEFAULT 0.5,
  confidence REAL,
  last_accessed TEXT,
  access_count INTEGER NOT NULL DEFAULT 0,
  source_host TEXT,
  superseded_by TEXT,
  expires_at TEXT,
  feedback_helpful INTEGER NOT NULL DEFAULT 0,
  feedback_not_helpful INTEGER NOT NULL DEFAULT 0,
  feedback_stale INTEGER NOT NULL DEFAULT 0,
  feedback_wrong INTEGER NOT NULL DEFAULT 0,
  org_id TEXT,
  epistemic TEXT,
  evidence TEXT,
  valid_from TEXT,
  contradicts TEXT,
  valid_to TEXT
);
CREATE VIRTUAL TABLE memory_fts USING fts5(
  title, content, content='memory', content_rowid='rowid'
);
CREATE TABLE memory_versions (
  note_id TEXT NOT NULL REFERENCES memory(id) ON DELETE CASCADE,
  version INTEGER NOT NULL CHECK (version >= 1),
  content TEXT NOT NULL,
  tags TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  actor TEXT,
  recorded_at TEXT NOT NULL,
  PRIMARY KEY (note_id, version)
);
CREATE TABLE memory_embeddings (
  note_id TEXT PRIMARY KEY NOT NULL REFERENCES memory(id) ON DELETE CASCADE,
  embedding BLOB NOT NULL,
  model TEXT
);
CREATE TABLE memory_chunks (
  note_id TEXT NOT NULL REFERENCES memory(id) ON DELETE CASCADE,
  chunk_index INTEGER NOT NULL CHECK (chunk_index >= 0),
  embedding BLOB NOT NULL,
  model TEXT,
  org_id TEXT,
  PRIMARY KEY (note_id, chunk_index)
);
CREATE TABLE approvals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tool TEXT NOT NULL,
  payload TEXT NOT NULL DEFAULT '{}',
  requested_by TEXT,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending','approved','denied','consumed','revoked','expired')),
  reason TEXT,
  resolved_by TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  resolved_at TEXT,
  org_id TEXT,
  run_id TEXT
);
CREATE TABLE event_log (
  ulid TEXT PRIMARY KEY,
  channel TEXT NOT NULL,
  payload TEXT NOT NULL DEFAULT '{}',
  originator TEXT,
  episode_id TEXT,
  causal_parent_id TEXT,
  created_at TEXT NOT NULL,
  dedupe_key TEXT,
  prev_hash TEXT,
  entry_hash TEXT,
  org_id TEXT
);
CREATE TABLE message_index (
  message_id TEXT NOT NULL,
  recipient TEXT NOT NULL,
  sender TEXT NOT NULL,
  act TEXT NOT NULL,
  conversation_id TEXT NOT NULL,
  reply_to TEXT,
  expects_reply INTEGER NOT NULL DEFAULT 0,
  task_id INTEGER,
  delegation_id INTEGER,
  event_ulid TEXT NOT NULL,
  created_at TEXT NOT NULL,
  read_at TEXT,
  acked_at TEXT,
  target_session TEXT,
  sender_session TEXT,
  event_seq INTEGER,
  org_id TEXT
);
CREATE TABLE message_reads (
  message_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  read_at TEXT NOT NULL,
  acked_at TEXT,
  PRIMARY KEY (message_id, session_id)
);
CREATE TABLE nodes (
  node TEXT PRIMARY KEY,
  agent TEXT NOT NULL,
  device_node TEXT,
  facts_json TEXT,
  version TEXT,
  registered_at TEXT NOT NULL,
  last_heartbeat TEXT,
  updated_at TEXT NOT NULL,
  retired_at TEXT,
  retired_by TEXT,
  retired_reason TEXT,
  heartbeat_floor TEXT
);
CREATE TABLE graph_canvas_scenes (
  board_id TEXT PRIMARY KEY,
  scene_json TEXT NOT NULL,
  updated_by TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE zulip_cursors (
  bot TEXT NOT NULL,
  last_message_id INTEGER NOT NULL
);
";

const T0: &str = "2026-01-01T00:00:00+00:00";

fn sha_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

/// One ledger row as the Python hub stores it.
struct PyEvent {
    rowid: i64,
    ulid: &'static str,
    channel: &'static str,
    payload: &'static str,
    originator: Option<&'static str>,
    episode_id: Option<&'static str>,
    created_at: &'static str,
    dedupe_key: Option<&'static str>,
}

const EVENTS: [PyEvent; 3] = [
    // Exactly the inputs of the reference hash in ua-store's fixture.
    PyEvent {
        rowid: 5,
        ulid: "01J0000000000000000000000",
        channel: "agent.task.updated",
        payload: "{\"id\": 1, \"t\": \"café\"}",
        originator: Some("builder-1"),
        episode_id: None,
        created_at: T0,
        dedupe_key: None,
    },
    PyEvent {
        rowid: 6,
        ulid: "01J0000000000000000000001",
        channel: "agent.message.inform",
        payload: "{\"message_id\": \"m1\", \"body\": \"hello\", \"hop\": 0}",
        originator: Some("agent-1"),
        episode_id: Some("ep-1"),
        created_at: "2026-01-01T00:00:01+00:00",
        dedupe_key: None,
    },
    PyEvent {
        rowid: 7,
        ulid: "01J0000000000000000000002",
        channel: "agent.task.created",
        payload: "{\"id\": 4}",
        originator: None,
        episode_id: None,
        created_at: "2026-01-01T00:00:02+00:00",
        dedupe_key: Some("task-4-created"),
    },
];

fn insert_event(c: &Connection, e: &PyEvent, prev: Option<&str>) -> String {
    let hash = ledger::compute_entry_hash(
        prev,
        e.ulid,
        e.channel,
        e.payload,
        e.originator,
        e.episode_id,
        None,
        e.created_at,
        e.dedupe_key,
    );
    c.execute(
        "INSERT INTO event_log (rowid, ulid, channel, payload, originator, episode_id, created_at, dedupe_key, \
         prev_hash, entry_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            e.rowid,
            e.ulid,
            e.channel,
            e.payload,
            e.originator,
            e.episode_id,
            e.created_at,
            e.dedupe_key,
            prev.unwrap_or(ledger::GENESIS_HASH),
            hash
        ],
    )
    .unwrap();
    hash
}

struct Fixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    hashes: Vec<String>,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("memory.db");
    let c = Connection::open(&path).unwrap();
    // Dangling references below stand in for rows an older hub left behind.
    c.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
    c.execute_batch(PY_SCHEMA).unwrap();
    c.execute_batch(&format!(
        "
INSERT INTO agents (label, kind, known, created_at, updated_at) VALUES
  ('agent-1', 'claude', 1, '{T0}', '{T0}'), ('agent-2', 'codex', 1, '{T0}', '{T0}');
INSERT INTO agent_tokens (id, agent_label, token_hash, hash_algo, status, issued_at, rotated_from) VALUES
  (1, 'agent-1', '{h1}', 'sha256', 'rotated', '{T0}', NULL),
  (2, 'agent-1', '{h2}', 'sha256', 'active', '{T0}', 1),
  (3, 'agent-2', 'pbkdf2$abc', 'pbkdf2', 'active', '{T0}', NULL);
INSERT INTO tasks (id, title, notes, status, parent_id, created_at, updated_at, org_id) VALUES
  (1, 'Root task', 'the quokka plan', 'doing', NULL, '{T0}', '{T0}', 'org-a'),
  (2, 'Child of a later task', NULL, 'open', 4, '{T0}', '{T0}', NULL),
  (3, 'Orphan', NULL, 'open', 99, '{T0}', '{T0}', NULL),
  (4, 'Later parent', NULL, 'open', NULL, '{T0}', '{T0}', NULL);
INSERT INTO task_dependencies (task_id, depends_on_task_id, created_by, created_at) VALUES
  (2, 1, 'agent-1', '{T0}'), (3, 77, 'agent-1', '{T0}');
INSERT INTO task_comment_threads (task_id, revision, updated_at) VALUES (1, 1, '{T0}');
INSERT INTO task_comments (task_id, author, body, thread_revision, created_at) VALUES
  (1, 'agent-1', 'first comment', 1, '{T0}');
INSERT INTO goals (id, title, created_at, updated_at, org_id) VALUES (1, 'Ship it', '{T0}', '{T0}', 'org-a');
INSERT INTO task_goal_links (task_id, goal_id, linked_at) VALUES (1, 1, '{T0}');
INSERT INTO plans (id, goal, created_at, updated_at) VALUES ('p1', 'Plan the work', '{T0}', '{T0}');
INSERT INTO plan_steps (plan_id, step_idx, description, created_at, updated_at) VALUES
  ('p1', 0, 'step zero', '{T0}', '{T0}'), ('p1', 1, 'step one', '{T0}', '{T0}');
INSERT INTO plan_checkpoints (plan_id, seq, created_at) VALUES ('p1', 1, '{T0}');
INSERT INTO delegations (from_agent, to_agent, task_id, task_spec, created_at, updated_at, org_id) VALUES
  ('agent-1', 'agent-2', 1, '{{}}', '{T0}', '{T0}', 'org-a');
INSERT INTO memory (id, title, content, tags, author, created_at, updated_at) VALUES
  ('note-a', 'Wombat facts', 'wombats have cube shaped droppings', '[\"zoo\"]', 'agent-1', '{T0}', '{T0}'),
  ('note-b', 'Other', 'nothing to see', '[]', 'agent-2', '{T0}', '{T0}');
INSERT INTO memory_versions (note_id, version, content, tags, updated_at, recorded_at) VALUES
  ('note-a', 1, 'old text', '[]', '{T0}', '{T0}');
INSERT INTO memory_embeddings (note_id, embedding, model) VALUES
  ('note-a', x'0000803f00000040', 'm'),
  ('note-b', x'0000803f', NULL);
INSERT INTO memory_chunks (note_id, chunk_index, embedding, model, org_id) VALUES
  ('note-a', 0, x'0000803f00000040', 'm', NULL),
  ('note-a', 1, x'000000000000803f', NULL, NULL);
INSERT INTO approvals (id, tool, requested_by, status, created_at, updated_at) VALUES
  (1, 'fs_write', 'agent-1', 'consumed', '{T0}', '{T0}'),
  (2, 'fs_write', 'agent-1', 'denied', '{T0}', '{T0}'),
  (3, 'fs_write', 'agent-1', 'pending', '{T0}', '{T0}'),
  (4, 'fs_write', 'agent-1', 'approved', '{T0}', '{T0}');
INSERT INTO message_index (message_id, recipient, sender, act, conversation_id, event_ulid, created_at, event_seq)
  VALUES ('m1', 'agent-2', 'agent-1', 'inform', 'c1', '{u2}', '{T0}', NULL);
INSERT INTO message_reads (message_id, session_id, read_at) VALUES ('m1', 's1', '{T0}');
INSERT INTO zulip_cursors (bot, last_message_id) VALUES ('bot', 1);
INSERT INTO graph_canvas_scenes (board_id, scene_json, updated_by, updated_at) VALUES
  ('default', '{{\"elements\": []}}', 'agent-1', '{T0}');
INSERT INTO nodes (node, agent, device_node, facts_json, version, registered_at, last_heartbeat, updated_at,
  retired_at, retired_by, retired_reason, heartbeat_floor) VALUES
  ('mac-1', 'agent-1', 'mac-1', '{{\"worktree_roots\":[\"/srv/work/repo\"]}}', '0.9.1', '{T0}', '{T0}', '{T0}',
   NULL, NULL, NULL, NULL),
  ('old-box', 'agent-2', NULL, NULL, NULL, '{T0}', '{T0}', '{T0}', '{T0}', 'operator', 'decommissioned', '{T0}');
",
        h1 = sha_hex("token-one"),
        h2 = sha_hex("token-two"),
        u2 = EVENTS[1].ulid,
    ))
    .unwrap();
    let mut hashes = Vec::new();
    let mut prev: Option<String> = None;
    for e in &EVENTS {
        let h = insert_event(&c, e, prev.as_deref());
        prev = Some(h.clone());
        hashes.push(h);
    }
    drop(c);
    Fixture { _dir: dir, path, hashes }
}

fn file_sha(p: &Path) -> String {
    hex::encode(Sha256::digest(std::fs::read(p).unwrap()))
}

fn target() -> Db {
    Db::open_in_memory(&ua_import::schema_parts()).unwrap()
}

fn opts() -> Options {
    Options { drop_org_scope: true, ..Options::default() }
}

fn n(db: &Db, sql: &str) -> i64 {
    db.read(|c| Ok(c.query_row(sql, [], |r| r.get(0))?)).unwrap()
}

fn table<'r>(r: &'r Report, name: &str) -> &'r ua_import::TableReport {
    r.tables.iter().find(|t| t.table == name).unwrap()
}

fn operator() -> Caller {
    Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: false,
        session_key: Some("s1".into()),
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
    }
}

#[test]
fn fixture_ledger_matches_the_python_reference_hash() {
    let f = fixture();
    assert_eq!(f.hashes[0], include_str!("../../ua-store/tests/fixtures/py_hash.txt").trim());
}

#[tokio::test]
async fn import_copies_mapped_tables_and_the_chain_verifies() {
    let f = fixture();
    let before = file_sha(&f.path);
    let db = target();
    let r = ua_import::import(&db, &f.path, &opts()).unwrap();
    assert_eq!(file_sha(&f.path), before, "the source is never written");

    // Counts.
    assert_eq!(n(&db, "SELECT COUNT(*) FROM agents"), 2);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM tasks"), 4);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM task_dependencies"), 0);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM graph_edges WHERE kind = 'depends_on' AND valid_to IS NULL"), 1);
    assert_eq!(table(&r, "task_dependencies").skipped.get("missing_depends_on_task_id"), Some(&1));
    // Source task_dependencies had 2 AUTOINCREMENT rows (row 2 was skipped); carrying
    // sqlite_sequence ensures post-import dependency_add never reuses id 2.
    assert_eq!(
        n(&db, "SELECT COALESCE(MAX(seq), 0) FROM sqlite_sequence WHERE name = 'task_dependencies'"),
        2
    );
    assert_eq!(n(&db, "SELECT COUNT(*) FROM task_comments"), 1);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM task_comment_threads"), 1);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM goals"), 1);
    // The link becomes the default organization's `serves_goal` graph edge
    // (an import, `valid_from` its `linked_at`), never a frozen
    // `task_goal_links` row.
    assert_eq!(n(&db, "SELECT COUNT(*) FROM task_goal_links"), 0);
    assert_eq!(
        n(
            &db,
            &format!(
                "SELECT COUNT(*) FROM graph_edges e \
                 JOIN graph_nodes t ON t.id = e.src_id AND t.kind = 'task' AND t.external_id = '1' \
                 JOIN graph_nodes g ON g.id = e.dst_id AND g.kind = 'goal' AND g.external_id = '1' \
                 WHERE e.org_id = 'default' AND e.kind = 'serves_goal' AND e.valid_to IS NULL \
                 AND e.source_kind = 'import' AND e.asserted_by = 'system' AND e.valid_from = '{T0}' \
                 AND e.source_ref LIKE 'import:%'"
            )
        ),
        1
    );
    assert_eq!(table(&r, "task_goal_links").copied, 1);
    // Goals and their links land in the default organization, with their
    // tasks: the source `org_id` is never copied.
    for t in ["goals", "task_goal_links", "graph_nodes", "graph_edges"] {
        assert_eq!(n(&db, &format!("SELECT COUNT(*) FROM {t} WHERE org_id <> 'default'")), 0, "{t}");
    }
    assert_eq!(n(&db, "SELECT COUNT(*) FROM plans"), 1);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM plan_steps"), 2);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM plan_checkpoints"), 1);
    // Plans, steps and checkpoints land in the default organization.
    for t in ["plans", "plan_steps", "plan_checkpoints"] {
        assert_eq!(n(&db, &format!("SELECT COUNT(*) FROM {t} WHERE org_id <> 'default'")), 0, "{t}");
    }
    assert_eq!(n(&db, "SELECT COUNT(*) FROM delegations"), 1);
    // Delegations land in the default organization, with their tasks: the
    // source `org_id` is never copied.
    assert_eq!(n(&db, "SELECT COUNT(*) FROM delegations WHERE org_id <> 'default'"), 0);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM memory"), 2);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM memory_versions"), 1);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM memory_embeddings"), 2);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM memory_chunks"), 2);
    // Imported vectors and chunks are stale by construction: `import:<model or unknown>`,
    // empty `content_sha`, `dim` computed from the blob, and default org.
    assert_eq!(
        n(
            &db,
            "SELECT COUNT(*) FROM memory_embeddings \
             WHERE note_id = 'note-a' AND model = 'import:m' AND dim = 2 AND content_sha = '' AND org_id = 'default'"
        ),
        1
    );
    assert_eq!(
        n(
            &db,
            "SELECT COUNT(*) FROM memory_embeddings \
             WHERE note_id = 'note-b' AND model = 'import:unknown' AND dim = 1 AND content_sha = '' AND org_id = 'default'"
        ),
        1
    );
    assert_eq!(
        n(
            &db,
            "SELECT COUNT(*) FROM memory_chunks \
             WHERE note_id = 'note-a' AND idx = 0 AND model = 'import:m' AND dim = 2 AND content_sha = '' AND org_id = 'default'"
        ),
        1
    );
    assert_eq!(
        n(
            &db,
            "SELECT COUNT(*) FROM memory_chunks \
             WHERE note_id = 'note-a' AND idx = 1 AND model = 'import:unknown' AND dim = 2 AND content_sha = '' AND org_id = 'default'"
        ),
        1
    );
    // Notes, versions, embeddings and chunks land in the default organization.
    for t in ["memory", "memory_versions", "memory_embeddings", "memory_chunks"] {
        assert_eq!(n(&db, &format!("SELECT COUNT(*) FROM {t} WHERE org_id <> 'default'")), 0, "{t}");
    }
    assert_eq!(n(&db, "SELECT COUNT(*) FROM message_index"), 1);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM message_reads"), 1);
    // Messages and their read receipts land in the default organization.
    for t in ["message_index", "message_reads"] {
        assert_eq!(n(&db, &format!("SELECT COUNT(*) FROM {t} WHERE org_id <> 'default'")), 0, "{t}");
    }
    assert_eq!(table(&r, "tasks").copied, 4);

    // Nodes: owner, version and retirement move across; host facts do not,
    // since ua-rust stores only facts it bounded itself.
    assert_eq!(n(&db, "SELECT COUNT(*) FROM nodes"), 2);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM nodes WHERE facts_json = '{}'"), 2);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM nodes WHERE node = 'old-box' AND retired_by = 'operator'"), 1);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM nodes WHERE node = 'mac-1' AND version = '0.9.1'"), 1);
    // Legacy nodes land in the default organization.
    assert_eq!(n(&db, "SELECT COUNT(*) FROM nodes WHERE org_id <> 'default'"), 0);
    // So do legacy agents, their tokens and their handoff notes.
    for t in ["agents", "agent_tokens", "session_handoff_notes"] {
        assert_eq!(n(&db, &format!("SELECT COUNT(*) FROM {t} WHERE org_id <> 'default'")), 0, "{t}");
    }
    assert!(n(&db, "SELECT COUNT(*) FROM agents") > 0);
    assert_eq!(r.unmapped_columns["nodes"]["device_node"], 1);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM graph_canvas_scenes WHERE org_id = 'default'"), 1);

    // Self references: a forward parent is restored, a dangling one is NULL.
    assert_eq!(n(&db, "SELECT parent_id FROM tasks WHERE id = 2"), 4);
    assert_eq!(n(&db, "SELECT parent_id IS NULL FROM tasks WHERE id = 3"), 1);
    assert_eq!(table(&r, "tasks").dangling_refs_nulled, 1);

    // Tokens: hashes in the verified scheme only.
    assert_eq!(n(&db, "SELECT COUNT(*) FROM agent_tokens"), 2);
    assert_eq!(n(&db, "SELECT rotated_from FROM agent_tokens WHERE id = 2"), 1);
    assert_eq!(table(&r, "agent_tokens").skipped.get("unsupported_token_hash"), Some(&1));
    let stored: String = db
        .read(|c| Ok(c.query_row("SELECT token_hash FROM agent_tokens WHERE id = 2", [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(stored, sha_hex("token-two"));

    // Approvals: settled history only, never a live request or pass.
    assert_eq!(n(&db, "SELECT COUNT(*) FROM approvals"), 2);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM approvals WHERE status IN ('pending','approved')"), 0);
    assert_eq!(table(&r, "approvals").skipped.get("live_approval"), Some(&2));
    // Approval history lands in the default organization.
    assert_eq!(n(&db, "SELECT COUNT(*) FROM approvals WHERE org_id <> 'default'"), 0);

    // Memory keeps ids, and the rebuilt index finds the note.
    let hit: String = db
        .read(|c| {
            Ok(c.query_row(
                "SELECT m.id FROM memory_fts f JOIN memory m ON m.seq = f.rowid WHERE memory_fts MATCH 'wombats'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(hit, "note-a");
    assert_eq!(n(&db, "SELECT COUNT(*) FROM task_fts WHERE task_fts MATCH 'quokka'"), 1);

    // Message index: the missing event_seq is filled from the imported ledger.
    assert_eq!(n(&db, "SELECT event_seq FROM message_index WHERE message_id = 'm1'"), 6);

    // Ledger: seq, ids and hashes preserved.
    let rows: Vec<(i64, String, String)> = db
        .read(|c| {
            let mut s = c.prepare("SELECT seq, ulid, entry_hash FROM event_log ORDER BY seq")?;
            let v = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<_, _>>()?;
            Ok(v)
        })
        .unwrap();
    let want: Vec<(i64, String, String)> =
        EVENTS.iter().zip(&f.hashes).map(|(e, h)| (e.rowid, e.ulid.to_string(), h.clone())).collect();
    assert_eq!(rows, want);
    let tl = r.target_ledger.as_ref().unwrap();
    assert!(tl.ok && tl.checked == 3, "{tl:?}");

    // Through the governed tool path as well.
    let hub = Hub::new(Config::for_home(std::env::temp_dir()), db.clone());
    let v: Value = builtin_registry().call(&hub, &operator(), "event_log_verify", json!({})).await.unwrap();
    assert_eq!(v["ok"], json!(true), "{v}");
    assert_eq!(v["checked"], json!(3));

    // New native events chain onto the imported head.
    db.write(|tx| {
        ledger::append(
            tx,
            EventInput::new(ua_core::DEFAULT_ORG, "agent.test.after_import", json!({})).by("tester"),
        )
    })
    .unwrap();
    let after = db.read(ledger::verify).unwrap();
    // The native event and the stamping-boundary marker it is followed by.
    assert!(after.ok && after.checked == 5, "{after:?}");

    // Unmapped columns are reported, with how many values they held.
    assert_eq!(r.unmapped_columns["tasks"]["org_id"], 1);
    assert_eq!(r.unmapped_columns["delegations"]["org_id"], 1);
    assert_eq!(r.unmapped_columns["goals"]["org_id"], 1);
    assert!(r.unmapped_tables.contains(&"zulip_cursors".to_string()));
    assert!(!r.unmapped_tables.contains(&"memory_embeddings".to_string()));
    assert!(!r.unmapped_tables.contains(&"memory_chunks".to_string()));
    assert!(r.derived_tables.contains(&"memory_fts".to_string()));
    // SQLite's own bookkeeping tables are neither unmapped nor derived.
    assert!(!r.unmapped_tables.iter().chain(&r.derived_tables).any(|t| t.starts_with("sqlite_")), "{r:?}");
    // The node's host facts stay behind.
    assert_eq!(n(&db, "SELECT COUNT(*) FROM nodes WHERE facts_json LIKE '%/srv/work/repo%'"), 0);
}

/// The fixture keeps the shapes the importer has to cope with: AUTOINCREMENT
/// keys leave a `sqlite_sequence` table behind, the FTS table is
/// external-content, and the child tables carry their own `id` columns.
#[test]
fn the_fixture_keeps_the_full_source_schema() {
    let f = fixture();
    let c = Connection::open(&f.path).unwrap();
    let has_table = |name: &str| -> bool {
        c.query_row("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1", [name], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap()
            == 1
    };
    assert!(has_table("sqlite_sequence"));
    let fts: String =
        c.query_row("SELECT sql FROM sqlite_master WHERE name = 'memory_fts'", [], |r| r.get(0)).unwrap();
    assert!(fts.contains("content='memory'"), "{fts}");
    let cols = |t: &str| -> Vec<String> {
        let mut s = c.prepare("SELECT name FROM pragma_table_info(?1)").unwrap();
        s.query_map([t], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
    };
    for t in ["task_comments", "delegations", "plan_steps", "plan_checkpoints", "task_dependencies"] {
        assert!(cols(t).iter().any(|c| c == "id"), "{t} lost its id column");
    }
    assert!(cols("task_comments").iter().any(|c| c == "parent_comment_id"));
    for col in ["payload", "reason", "resolved_by", "resolved_at"] {
        assert!(cols("approvals").iter().any(|c| c == col), "approvals.{col}");
    }
    for col in ["expires_at", "revoked_at", "rotated_at"] {
        assert!(cols("agent_tokens").iter().any(|c| c == col), "agent_tokens.{col}");
    }
    let schema: String = c
        .query_row("SELECT group_concat(sql, ' ') FROM sqlite_master WHERE sql IS NOT NULL", [], |r| r.get(0))
        .unwrap();
    assert!(!schema.contains("unified-agent") && !schema.contains("hobby"), "deployment-specific default");
}

#[test]
fn rerun_is_idempotent_and_resumes_from_the_last_key() {
    let f = fixture();
    let db = target();
    // Batches of one row exercise the per-batch progress records.
    let opts = Options { batch_size: 1, ..opts() };
    ua_import::import(&db, &f.path, &opts).unwrap();
    let snapshot = |db: &Db| {
        ["tasks", "memory", "event_log", "approvals", "agent_tokens", "message_index"]
            .map(|t| n(db, &format!("SELECT COUNT(*) FROM {t}")))
    };
    let first = snapshot(&db);

    let again = ua_import::import(&db, &f.path, &opts).unwrap();
    assert_eq!(snapshot(&db), first);
    assert!(again.tables.iter().all(|t| t.copied == 0), "{:?}", again.tables);
    let ev = table(&again, "event_log");
    assert_eq!((ev.already_imported, ev.total_copied, ev.last_key), (3, 3, 7));
    assert_eq!(table(&again, "approvals").total_skipped, 2);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM import_runs WHERE table_name = 'event_log' AND last_key = 7"), 1);

    // The source grows (the Python hub kept running): only new rows move.
    let c = Connection::open(&f.path).unwrap();
    c.execute(
        "INSERT INTO tasks (id, title, created_at, updated_at) VALUES (5, 'Added later', ?1, ?1)",
        [T0],
    )
    .unwrap();
    let e4 = PyEvent {
        rowid: 8,
        ulid: "01J0000000000000000000003",
        channel: "agent.task.created",
        payload: "{\"id\": 5}",
        originator: Some("agent-2"),
        episode_id: None,
        created_at: "2026-01-01T00:00:03+00:00",
        dedupe_key: None,
    };
    insert_event(&c, &e4, Some(&f.hashes[2]));
    drop(c);

    let third = ua_import::import(&db, &f.path, &opts).unwrap();
    assert_eq!(table(&third, "tasks").copied, 1);
    assert_eq!(table(&third, "event_log").copied, 1);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM tasks"), 5);
    let tl = third.target_ledger.unwrap();
    assert!(tl.ok && tl.checked == 4, "{tl:?}");
}

const DATA_TABLES: [&str; 6] = ["tasks", "memory", "event_log", "agents", "approvals", "import_runs"];

fn counts(db: &Db) -> Vec<i64> {
    DATA_TABLES.iter().map(|t| n(db, &format!("SELECT COUNT(*) FROM {t}"))).collect()
}

#[test]
fn a_target_with_its_own_events_refuses_before_any_write() {
    let f = fixture();
    let db = target();
    db.write(|tx| ledger::append(tx, EventInput::new(ua_core::DEFAULT_ORG, "agent.native.event", json!({}))))
        .unwrap();
    let before = counts(&db);
    let err = ua_import::import(&db, &f.path, &opts()).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("interleave") && msg.contains("Catch-up imports"), "{msg}");
    assert_eq!(counts(&db), before, "earlier tables must not be written");
}

#[test]
fn a_catch_up_after_the_target_wrote_its_own_events_is_refused_up_front() {
    let f = fixture();
    let db = target();
    ua_import::import(&db, &f.path, &opts()).unwrap();
    db.write(|tx| ledger::append(tx, EventInput::new(ua_core::DEFAULT_ORG, "agent.native.event", json!({}))))
        .unwrap();
    let c = Connection::open(&f.path).unwrap();
    c.execute("INSERT INTO tasks (id, title, created_at, updated_at) VALUES (5, 'Later', ?1, ?1)", [T0])
        .unwrap();
    drop(c);
    let before = counts(&db);
    let err = ua_import::import(&db, &f.path, &opts()).unwrap_err();
    assert!(format!("{err:#}").contains("Catch-up imports"), "{err:#}");
    assert_eq!(counts(&db), before);
}

/// Slice I4: agent labels and node names are case-insensitive within an
/// organization, so a source that spells one name two ways cannot be
/// imported. The refusal says why, names both source rows, and comes before
/// any write (#2848).
#[test]
fn a_source_case_variant_is_refused_with_its_cause() {
    for (table, sql) in [
        (
            "agents",
            format!(
                "INSERT INTO agents (label, kind, known, created_at, updated_at) \
                 VALUES ('AGENT-1', 'claude', 1, '{T0}', '{T0}')"
            ),
        ),
        (
            "nodes",
            format!(
                "INSERT INTO nodes (node, agent, registered_at, updated_at) \
                 VALUES ('MAC-1', 'agent-1', '{T0}', '{T0}')"
            ),
        ),
    ] {
        let f = fixture();
        Connection::open(&f.path).unwrap().execute(&sql, []).unwrap();
        let db = target();
        let before = counts(&db);
        let err = ua_import::import(&db, &f.path, &opts()).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("differs from it only in letter case") && msg.contains(table), "{table}: {msg}");
        assert!(msg.contains("ua org identity-preflight") && msg.contains("not the cause"), "{table}: {msg}");
        // Both rows are named, and the refusal comes before any write (#2848).
        assert!(msg.contains("source rowid 3") && msg.contains("holds source rowid 1 ("), "{table}: {msg}");
        assert_eq!(err.downcast_ref::<ua_core::UaError>().and_then(|e| e.reason_code()), Some("name_taken"));
        assert!(msg.contains("nothing was written"), "{table}: {msg}");
        assert_eq!(counts(&db), before, "{table}: nothing was written");
        // The command it points to lists the pair on the Python source.
        let report = ua_store::identity::identity_preflight_at(
            &f.path,
            &ua_store::identity::ConfiguredLabels::default(),
            true,
        )
        .unwrap();
        let resource = report.resources.iter().find(|r| r.table == table).unwrap();
        assert_eq!(resource.case_collisions.count, 1, "{table}: {resource:?}");
    }
}

/// #2848 F1: when a non-fresh target already holds a case variant of a source
/// name, the refusal comes before any write, blames the target (not the
/// source), and names the target row and the source row.
#[test]
fn a_target_case_variant_is_refused_before_any_write_and_blames_the_target() {
    for (table, sql, source_name) in [
        (
            "agents",
            format!("INSERT INTO agents (label, created_at, updated_at) VALUES ('AGENT-1', '{T0}', '{T0}')"),
            "agent-1",
        ),
        (
            "nodes",
            format!(
                "INSERT INTO nodes (node, agent, registered_at, updated_at) VALUES ('MAC-1', 'ops-1', '{T0}', '{T0}')"
            ),
            "mac-1",
        ),
    ] {
        let f = fixture();
        let db = target();
        db.write(|tx| Ok(tx.execute(&sql, [])?)).unwrap();
        let target_rowid = n(&db, &format!("SELECT rowid FROM {table}"));
        let source_rowid: i64 = Connection::open(&f.path)
            .unwrap()
            .query_row(
                &format!(
                    "SELECT rowid FROM {table} WHERE {} = ?1",
                    if table == "agents" { "label" } else { "node" }
                ),
                [source_name],
                |r| r.get(0),
            )
            .unwrap();
        let before = counts(&db);
        let err = ua_import::import(&db, &f.path, &opts()).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("the target holds the clash, not the source"), "{table}: {msg}");
        assert!(!msg.contains("the target is not the cause"), "{table}: {msg}");
        assert!(msg.contains("differs from it only in letter case"), "{table}: {msg}");
        assert!(msg.contains(&format!("source rowid {source_rowid} (\"{source_name}\")")), "{table}: {msg}");
        assert!(msg.contains(&format!("{table} rowid {target_rowid} named")), "{table}: {msg}");
        assert!(msg.contains("nothing was written"), "{table}: {msg}");
        assert_eq!(
            err.downcast_ref::<ua_core::UaError>().and_then(|e| e.reason_code()),
            Some("name_taken"),
            "{table}: {msg}"
        );
        assert_eq!(counts(&db), before, "{table}: nothing was written");
    }
}

/// Agent labels are one hub-wide namespace until slice I9 of
/// `docs/identity-migration.md`, and since slice I8a the `agents` key no longer
/// says so: a label another organization's agent holds in the target is refused
/// before any write, for a source agent, a source token and an identity-map
/// registration, without naming that organization.
#[test]
fn a_label_another_organization_holds_in_the_target_is_refused_before_any_write() {
    let registers = |retired: bool| {
        let mut map = ua_import::IdentityMap::default();
        let list = if retired { &mut map.register_retired } else { &mut map.register_agents };
        list.push("dormant-1".into());
        Options { identity_map: Some(map), ..opts() }
    };
    for (case, held, table, o) in [
        ("agent", "agent-1", "agents row", opts()),
        ("case variant", "AGENT-1", "agents row", opts()),
        ("token", "token-only-1", "agent_tokens row", opts()),
        ("retired registration", "dormant-1", "identity-map label", registers(true)),
        ("roster registration", "dormant-1", "identity-map label", registers(false)),
    ] {
        let f = fixture();
        Connection::open(&f.path)
            .unwrap()
            .execute(
                "INSERT INTO agent_tokens (agent_label, token_hash, hash_algo, issued_at) \
                 VALUES ('token-only-1', ?1, 'sha256', ?2)",
                [&"ab".repeat(32), T0],
            )
            .unwrap();
        let db = target();
        db.write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                 VALUES ('org-b', 'org-b', 'Org B', 'active', '[]', ?1)",
                [T0],
            )?;
            Ok(tx.execute(
                "INSERT INTO agents (org_id, label, created_at, updated_at) VALUES ('org-b', ?1, ?2, ?2)",
                [held, T0],
            )?)
        })
        .unwrap();
        let before = counts(&db);
        let err = ua_import::import(&db, &f.path, &o).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains(table), "{case}: {msg}");
        assert!(
            msg.contains("an agent of another organization in the target holds that label"),
            "{case}: {msg}"
        );
        assert!(msg.contains("nothing was written") && !msg.contains("org-b"), "{case}: {msg}");
        assert_eq!(
            err.downcast_ref::<ua_core::UaError>().and_then(|e| e.reason_code()),
            Some("name_taken"),
            "{case}: {msg}"
        );
        assert_eq!(counts(&db), before, "{case}: nothing was written");
    }
}

/// The same for node names, whose key slice I8b rebuilt: a name another
/// organization's node holds in the target is refused before any write.
#[test]
fn a_node_name_another_organization_holds_in_the_target_is_refused_before_any_write() {
    let f = fixture();
    let node: String = Connection::open(&f.path)
        .unwrap()
        .query_row("SELECT node FROM nodes ORDER BY rowid LIMIT 1", [], |r| r.get(0))
        .unwrap();
    let db = target();
    db.write(|tx| {
        tx.execute(
            "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
             VALUES ('org-b', 'org-b', 'Org B', 'active', '[]', ?1)",
            [T0],
        )?;
        Ok(tx.execute(
            "INSERT INTO nodes (org_id, node, agent, registered_at, updated_at) VALUES ('org-b', ?1, 'x', ?2, ?2)",
            [node.as_str(), T0],
        )?)
    })
    .unwrap();
    let before = counts(&db);
    let err = ua_import::import(&db, &f.path, &opts()).unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("nodes row")
            && msg.contains("a node of another organization in the target holds that name"),
        "{msg}"
    );
    assert!(msg.contains("nothing was written") && !msg.contains("org-b"), "{msg}");
    assert_eq!(
        err.downcast_ref::<ua_core::UaError>().and_then(|e| e.reason_code()),
        Some("name_taken"),
        "{msg}"
    );
    assert_eq!(counts(&db), before, "nothing was written");
}

/// #2848 F1: on a catch-up, a new source row whose name is a case variant of
/// one this importer already copied is the source's clash: the refusal names
/// both source rows and the target copy, and nothing is written.
#[test]
fn a_catch_up_case_variant_of_an_imported_name_blames_the_source() {
    let f = fixture();
    let db = target();
    ua_import::import(&db, &f.path, &opts()).unwrap();
    let c = Connection::open(&f.path).unwrap();
    c.execute(
        "INSERT INTO agents (label, kind, known, created_at, updated_at) VALUES ('AGENT-1', 'claude', 1, ?1, ?1)",
        [T0],
    )
    .unwrap();
    let new_rowid = c.last_insert_rowid();
    drop(c);
    let target_rowid = n(&db, "SELECT rowid FROM agents WHERE label = 'agent-1'");
    let before = counts(&db);
    let err = ua_import::import(&db, &f.path, &opts()).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains(&format!("source rowid {new_rowid} (\"AGENT-1\")")), "{msg}");
    assert!(msg.contains(&format!("target rowid {target_rowid} holds \"agent-1\"")), "{msg}");
    assert!(msg.contains("copied from source rowid 1,"), "{msg}");
    assert!(msg.contains("the target is not the cause") && msg.contains("nothing was written"), "{msg}");
    assert_eq!(counts(&db), before);
}

#[test]
fn an_id_collision_refuses_before_any_write() {
    let f = fixture();
    let db = target();
    // A row the target already owns, with the key of a source task.
    db.write(|tx| {
        tx.execute(
            "INSERT INTO tasks (id, title, status, created_at, updated_at) VALUES (3, 'Native', 'open', ?1, ?1)",
            [T0],
        )?;
        Ok(())
    })
    .unwrap();
    let before = counts(&db);
    let err = ua_import::import(&db, &f.path, &opts()).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("tasks already holds a row") && msg.contains("nothing was written"), "{msg}");
    assert_eq!(counts(&db), before, "agents (copied before tasks) must not be written");
}

#[test]
fn canvas_import_checks_for_collisions_in_the_default_organization() {
    let f = fixture();
    for org in [ua_core::DEFAULT_ORG, "other"] {
        let db = target();
        db.write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, created_at)
                 VALUES ('other', 'other', 'Other', ?1)",
                [T0],
            )?;
            tx.execute(
                "INSERT INTO graph_canvas_scenes (org_id, board_id, scene_json, updated_by, updated_at)
                 VALUES (?1, 'default', '{}', 'builder-1', ?2)",
                [org, T0],
            )?;
            Ok(())
        })
        .unwrap();
        let before = counts(&db);
        let result = ua_import::import(&db, &f.path, &opts());
        if org == ua_core::DEFAULT_ORG {
            let err = result.unwrap_err();
            let msg = format!("{err:#}");
            assert!(
                msg.contains("graph_canvas_scenes already holds a row")
                    && msg.contains("nothing was written"),
                "{msg}"
            );
            assert_eq!(counts(&db), before);
        } else {
            assert_eq!(table(&result.unwrap(), "graph_canvas_scenes").copied, 1);
            assert_eq!(n(&db, "SELECT COUNT(*) FROM graph_canvas_scenes WHERE board_id = 'default'"), 2);
        }
    }
}

/// Legacy skill versions and assignments land in the default organization,
/// keeping their ids. A source `org_id` is never copied by name, even when the
/// target holds an organization of that id, and another organization's row
/// with the same name and version does not collide.
#[test]
fn skill_rows_import_into_the_default_organization() {
    let f = fixture();
    let c = Connection::open(&f.path).unwrap();
    c.execute_batch(&format!(
        "
CREATE TABLE skill_versions (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, version INTEGER NOT NULL,
  content_hash TEXT NOT NULL, source TEXT NOT NULL, content TEXT NOT NULL, published_by TEXT,
  published_at TEXT NOT NULL, package_manifest TEXT, package_payload TEXT, org_id TEXT, UNIQUE(name, version));
CREATE TABLE skill_assignments (id INTEGER PRIMARY KEY AUTOINCREMENT, skill_name TEXT NOT NULL,
  target_type TEXT NOT NULL, target TEXT NOT NULL, pinned_version INTEGER, assigned_by TEXT,
  assigned_at TEXT NOT NULL, UNIQUE(skill_name, target_type, target));
INSERT INTO skill_versions (id, name, version, content_hash, source, content, published_at, org_id) VALUES
  (7, 'review-diff', 1, 'h1', 'skills/review-diff/SKILL.md', 'body', '{T0}', 'org-a');
INSERT INTO skill_assignments (id, skill_name, target_type, target, pinned_version, assigned_at) VALUES
  (3, 'review-diff', 'agent', 'agent-1', 1, '{T0}');
"
    ))
    .unwrap();
    drop(c);

    let db = target();
    db.write(|tx| {
        tx.execute(
            "INSERT INTO orgs (id, slug, display_name, created_at) VALUES ('org-a', 'org-a', 'Org A', ?1)",
            [T0],
        )?;
        tx.execute(
            "INSERT INTO skill_versions (id, org_id, name, version, content_hash, source, content, published_at)
             VALUES (100, 'org-a', 'review-diff', 1, 'other', 's', 'theirs', ?1)",
            [T0],
        )?;
        tx.execute(
            "INSERT INTO skill_assignments (id, org_id, skill_name, target_type, target, pinned_version, assigned_at)
             VALUES (100, 'org-a', 'review-diff', 'agent', 'agent-1', 1, ?1)",
            [T0],
        )?;
        Ok(())
    })
    .unwrap();

    let r = ua_import::import(&db, &f.path, &opts()).unwrap();
    assert_eq!(r.org_scoped_rows.get("skill_versions"), Some(&1), "{:?}", r.org_scoped_rows);
    assert_eq!(table(&r, "skill_versions").copied, 1);
    assert_eq!(table(&r, "skill_assignments").copied, 1);
    assert_eq!(
        n(
            &db,
            "SELECT COUNT(*) FROM skill_versions WHERE id = 7 AND org_id = 'default' AND content = 'body'"
        ),
        1
    );
    assert_eq!(n(&db, "SELECT COUNT(*) FROM skill_assignments WHERE id = 3 AND org_id = 'default'"), 1);
    // Organization A keeps exactly its own rows.
    assert_eq!(n(&db, "SELECT COUNT(*) FROM skill_versions WHERE org_id = 'org-a'"), 1);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM skill_assignments WHERE org_id = 'org-a'"), 1);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM skill_versions WHERE id = 100 AND content = 'theirs'"), 1);
}

#[test]
fn org_scoped_rows_refuse_unless_the_scope_is_dropped() {
    let f = fixture();
    let db = target();
    let err = ua_import::import(&db, &f.path, &Options::default()).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("tasks: 1") && msg.contains("--drop-org-scope"), "{msg}");
    assert_eq!(counts(&db), vec![0; DATA_TABLES.len()]);

    let r = ua_import::import(&db, &f.path, &opts()).unwrap();
    assert_eq!(r.org_scoped_rows.get("tasks"), Some(&1));
    assert_eq!(n(&db, "SELECT COUNT(*) FROM tasks"), 4);
}

/// The target `event_log` has an `org_id` column (`organization.v1.store`),
/// but a source ledger row's `org_id` is still refused, never copied by name.
#[test]
fn a_source_ledger_org_id_is_refused_and_never_copied() {
    let f = fixture();
    let c = Connection::open(&f.path).unwrap();
    c.execute("UPDATE event_log SET org_id = 'org-a' WHERE rowid = (SELECT MIN(rowid) FROM event_log)", [])
        .unwrap();
    drop(c);
    let r = ua_import::dry_run(&f.path).unwrap();
    assert_eq!(r.org_scoped_rows.get("event_log"), Some(&1), "{:?}", r.org_scoped_rows);

    let db = target();
    let err = ua_import::import(&db, &f.path, &Options::default()).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("event_log: 1") && msg.contains("nothing was written"), "{msg}");
    assert_eq!(n(&db, "SELECT COUNT(*) FROM event_log"), 0);

    ua_import::import(&db, &f.path, &opts()).unwrap();
    assert_eq!(n(&db, "SELECT COUNT(*) FROM event_log WHERE org_id <> 'default' OR hash_v <> 1"), 0);
    assert!(n(&db, "SELECT COUNT(*) FROM event_log") > 0);
}

/// An imported row's hash does not cover its `org_id`, so `verify()` itself
/// refuses a row moved to another organization after the import, whether the
/// row is hashed (`hash_v = 1`) or part of the unhashed legacy prefix.
#[test]
fn moving_an_imported_row_to_another_organization_breaks_verify() {
    let f = fixture();
    let db = target();
    ua_import::import(&db, &f.path, &opts()).unwrap();
    db.write(|tx| {
        ua_store::ledger::append(
            tx,
            ua_store::EventInput::new(ua_core::DEFAULT_ORG, "hub.after_import", json!({ "ok": true })),
        )
    })
    .unwrap();
    assert!(db.read(ua_store::ledger::verify).unwrap().ok);
    db.write(|tx| {
        tx.execute_batch("DROP TRIGGER event_log_no_update;")?;
        Ok(())
    })
    .unwrap();

    let seqs: Vec<i64> = db
        .read(|c| {
            let mut stmt = c.prepare("SELECT seq FROM event_log WHERE hash_v = 1 ORDER BY seq")?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
        .unwrap();
    assert!(!seqs.is_empty());
    let set_org = |seq: i64, org: &'static str| {
        db.write(move |tx| {
            Ok(tx.execute("UPDATE event_log SET org_id = ?1 WHERE seq = ?2", rusqlite::params![org, seq])?)
        })
        .unwrap();
    };
    for seq in seqs {
        set_org(seq, "org-b");
        let report = db.read(ua_store::ledger::verify).unwrap();
        assert!(!report.ok, "seq {seq}: {report:?}");
        assert_eq!(report.first_bad_seq, Some(seq));
        assert!(
            report.reason.as_deref().unwrap().ends_with("names an organization other than the default"),
            "{report:?}"
        );
        set_org(seq, ua_core::DEFAULT_ORG);
        assert!(db.read(ua_store::ledger::verify).unwrap().ok, "seq {seq} restored");
    }
}

/// Imported ledger rows stay `hash_v = 1`. Once the Rust hub appends a
/// `hash_v = 2` row, the mixed `v1 -> v2` chain verifies cleanly, and a
/// subsequent catch-up import is refused so `hash_v = 1` rows cannot be
/// appended after `hash_v = 2` rows.
#[test]
fn catch_up_import_refuses_target_with_hash_v_2_rows() {
    let f = fixture();
    let db = target();
    ua_import::import(&db, &f.path, &opts()).unwrap();
    let imported_count = n(&db, "SELECT COUNT(*) FROM event_log");
    assert!(imported_count > 0);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM event_log WHERE hash_v <> 1"), 0);

    // Rust hub appends a hash_v = 2 row after the imported hash_v = 1 chain.
    db.write(|tx| {
        ua_store::ledger::append(
            tx,
            ua_store::EventInput::new(ua_core::DEFAULT_ORG, "hub.after_import", json!({ "ok": true })),
        )
    })
    .unwrap();
    // The appended row and the stamping-boundary marker that follows the first
    // event a stamping build appends (slice I7e).
    assert_eq!(n(&db, "SELECT COUNT(*) FROM event_log WHERE hash_v = 2"), 2);
    let report = db.read(ua_store::ledger::verify).unwrap();
    assert!(report.ok, "mixed imported v1 + hub v2 chain must verify: {report:?}");

    // Add a new v1 row to the Python source DB and attempt a catch-up import.
    let c = Connection::open(&f.path).unwrap();
    let last_hash: String = c
        .query_row("SELECT entry_hash FROM event_log ORDER BY rowid DESC LIMIT 1", [], |r| r.get(0))
        .unwrap();
    let next_ulid = "01JZZZZZZZZZZZZZZZZZZZZZZ1";
    let next_ts = "2026-07-02T00:00:00+00:00";
    let next_hash = ua_store::ledger::compute_entry_hash(
        Some(&last_hash),
        next_ulid,
        "agent.task.updated",
        "{}",
        Some("builder-1"),
        None,
        None,
        next_ts,
        None,
    );
    c.execute(
        "INSERT INTO event_log (ulid, channel, payload, originator, created_at, prev_hash, entry_hash) \
         VALUES (?1, 'agent.task.updated', '{}', 'builder-1', ?2, ?3, ?4)",
        rusqlite::params![next_ulid, next_ts, last_hash, next_hash],
    )
    .unwrap();
    drop(c);

    let err = ua_import::import(&db, &f.path, &opts()).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("hash_v >= 2") && msg.contains("downgrade"), "{msg}");
    assert_eq!(n(&db, "SELECT COUNT(*) FROM event_log"), imported_count + 2);
    assert!(db.read(ua_store::ledger::verify).unwrap().ok);

    // Even when `import_runs.last_key` equals `MAX(seq)`, the `hash_v >= 2`
    // guard refuses independently of the `target_max > last` check.
    let max_seq: i64 =
        db.read(|c| Ok(c.query_row("SELECT MAX(seq) FROM event_log", [], |r| r.get(0))?)).unwrap();
    db.write(|tx| {
        tx.execute("UPDATE import_runs SET last_key = ?1 WHERE table_name = 'event_log'", [max_seq])?;
        Ok(())
    })
    .unwrap();
    let err2 = ua_import::import(&db, &f.path, &opts()).unwrap_err();
    let msg2 = format!("{err2:#}");
    assert!(msg2.contains("hash_v >= 2") && msg2.contains("downgrade"), "{msg2}");
    assert_eq!(n(&db, "SELECT COUNT(*) FROM event_log"), imported_count + 2);
    assert!(db.read(ua_store::ledger::verify).unwrap().ok);
}

#[test]
fn the_dry_run_reports_org_scope_either_way() {
    let f = fixture();
    let r = ua_import::dry_run(&f.path).unwrap();
    assert_eq!(r.org_scoped_rows.get("tasks"), Some(&1));
    assert_eq!(r.org_scoped_rows.get("delegations"), Some(&1));
    assert_eq!(r.org_scoped_rows.get("goals"), Some(&1));
    assert_eq!(r.org_scoped_rows.len(), 3, "{:?}", r.org_scoped_rows);
}

#[test]
fn dry_run_reports_without_writing() {
    let f = fixture();
    let before = file_sha(&f.path);
    let r = ua_import::dry_run(&f.path).unwrap();
    assert_eq!(file_sha(&f.path), before);
    assert!(r.dry_run && r.target_ledger.is_none());
    assert_eq!(table(&r, "tasks").source_rows, 4);
    assert_eq!(table(&r, "tasks").copied, 4);
    assert_eq!(table(&r, "approvals").copied, 2);
    assert_eq!(table(&r, "approvals").skipped.get("live_approval"), Some(&2));
    assert_eq!(table(&r, "agent_tokens").skipped.get("unsupported_token_hash"), Some(&1));
    assert_eq!(table(&r, "event_log").copied, 3);
    assert!(r.source_ledger.ok && r.source_ledger.checked == 3, "{:?}", r.source_ledger);
    assert_eq!(r.unmapped_tables, ["zulip_cursors"]);
    assert!(r.derived_tables.iter().all(|t| t.starts_with("memory_fts")), "{:?}", r.derived_tables);
    assert_eq!(r.unmapped_columns["agent_tokens"].keys().collect::<Vec<_>>(), ["agent_kind", "org_id"]);
    assert_eq!(r.unmapped_columns["tasks"]["org_id"], 1);
}

#[test]
fn a_tampered_ledger_row_stops_the_import_before_any_write() {
    let f = fixture();
    let c = Connection::open(&f.path).unwrap();
    c.execute(
        "UPDATE event_log SET payload = '{\"message_id\": \"m1\", \"body\": \"forged\"}' WHERE rowid = 6",
        [],
    )
    .unwrap();
    drop(c);

    let dry = ua_import::dry_run(&f.path).unwrap();
    assert!(!dry.source_ledger.ok);
    assert_eq!(dry.source_ledger.first_bad_seq, Some(6));

    let db = target();
    let err = ua_import::import(&db, &f.path, &opts()).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("seq 6") && msg.contains("entry_hash"), "{msg}");
    for t in ["tasks", "memory", "event_log", "import_runs"] {
        assert_eq!(n(&db, &format!("SELECT COUNT(*) FROM {t}")), 0, "{t} must stay empty");
    }
}

#[test]
fn an_imported_legacy_prefix_is_recorded_and_verified() {
    let f = fixture();
    let c = Connection::open(&f.path).unwrap();
    // Two rows the Python hub wrote before it hashed its ledger.
    for (rowid, ulid) in [(1, "01HZZZZZZZZZZZZZZZZZZZZZZ1"), (2, "01HZZZZZZZZZZZZZZZZZZZZZZ2")] {
        c.execute(
            "INSERT INTO event_log (rowid, ulid, channel, payload, created_at) \
             VALUES (?1, ?2, 'agent.legacy', '{}', '2025-12-31T00:00:00+00:00')",
            params![rowid, ulid],
        )
        .unwrap();
    }
    drop(c);
    let db = target();
    let r = ua_import::import(&db, &f.path, &opts()).unwrap();
    let tl = r.target_ledger.as_ref().unwrap();
    assert!(tl.ok && tl.checked == 3 && tl.unhashed_legacy_prefix == 2, "{tl:?}");
    assert_eq!(n(&db, "SELECT value FROM ledger_meta WHERE key = 'unhashed_legacy_prefix'"), 2);
    // A further unhashed row ahead of the chain is not explained by the record.
    db.write(|tx| {
        tx.execute(
            "INSERT INTO event_log (seq, ulid, channel, payload, created_at) \
             VALUES (0, '01HZZZZZZZZZZZZZZZZZZZZZZ0', 'forged', '{}', '2025-12-31T00:00:00+00:00')",
            [],
        )?;
        Ok(())
    })
    .unwrap();
    let v = db.read(ledger::verify).unwrap();
    assert!(!v.ok && v.first_bad_seq == Some(0), "{v:?}");
}

#[test]
fn a_hashed_value_that_is_not_text_is_refused() {
    let f = fixture();
    let c = Connection::open(&f.path).unwrap();
    // A BLOB keeps its storage class even in a TEXT column. Its hash input is
    // not defined by the text encoding, so the importer refuses to guess.
    c.execute("UPDATE event_log SET channel = CAST(channel AS BLOB) WHERE rowid = 7", []).unwrap();
    drop(c);
    let err = ua_import::import(&target(), &f.path, &opts()).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("seq 7") && msg.contains("byte-exactly"), "{msg}");
}

#[test]
fn a_missing_source_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let err = ua_import::dry_run(&dir.path().join("absent.db")).unwrap_err();
    assert!(err.to_string().contains("does not exist"), "{err}");
}

#[test]
fn python_parking_moves_to_its_own_columns_and_continuity_rows_copy() {
    let f = fixture();
    let c = Connection::open(&f.path).unwrap();
    // Python-hub shapes: parking was archived_at plus a notes line.
    c.execute_batch(&format!(
        "
CREATE TABLE task_workflow (task_id INTEGER PRIMARY KEY, org_id TEXT, stage TEXT, goal TEXT,
  done_json TEXT NOT NULL DEFAULT '[]', focus TEXT, head_sha TEXT, expected_json TEXT NOT NULL DEFAULT '[]',
  revision INTEGER NOT NULL DEFAULT 0, updated_by TEXT, updated_at TEXT);
CREATE TABLE task_checks (id INTEGER PRIMARY KEY AUTOINCREMENT, task_id INTEGER NOT NULL, org_id TEXT,
  name TEXT NOT NULL, head_sha TEXT NOT NULL, outcome TEXT NOT NULL, grade TEXT NOT NULL, ref_kind TEXT,
  ref TEXT, repo TEXT, ref_job TEXT, detail TEXT, verification_json TEXT, recorded_by TEXT NOT NULL,
  recorded_at TEXT NOT NULL, verified_at TEXT, UNIQUE (task_id, name, head_sha));
CREATE TABLE session_handoff_notes (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL,
  agent TEXT NOT NULL, task_id INTEGER, done TEXT NOT NULL, next_steps TEXT NOT NULL,
  open_questions TEXT NOT NULL DEFAULT '[]', state TEXT NOT NULL DEFAULT 'draft', epoch INTEGER NOT NULL DEFAULT 0,
  supersedes INTEGER, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, sealed_at TEXT, assigned_to TEXT,
  assigned_at TEXT, delivered_to TEXT, delivered_at TEXT, acknowledged_at TEXT, failover_reason TEXT,
  attempts INTEGER NOT NULL DEFAULT 0, org_id TEXT);
INSERT INTO tasks (id, title, notes, status, parent_id, created_at, updated_at, archived_at) VALUES
  (10, 'Parked epic', 'the spec\n[parked @ 2026-02-01T00:00:00Z by operator] no movement in a month',
   'open', NULL, '{T0}', '{T0}', '{T0}'),
  (11, 'Folded child', '[folded-into: #10 @ 2026-02-01T00:00:00Z by operator] parent #10 parked: no movement',
   'blocked', 10, '{T0}', '{T0}', '{T0}'),
  (12, 'Filed work', '[parked @ 2026-02-01T00:00:00Z by operator] old', 'done', NULL, '{T0}', '{T0}', '{T0}'),
  (13, 'Plain archive', 'archived by hand', 'open', NULL, '{T0}', '{T0}', '{T0}');
INSERT INTO task_workflow (task_id, stage, goal, done_json, revision, updated_by, updated_at) VALUES
  (1, 'implement', 'ship it', '[\"schema\"]', 2, 'agent-1', '{T0}');
INSERT INTO task_checks (task_id, name, head_sha, outcome, grade, recorded_by, recorded_at) VALUES
  (1, 'tests', 'abcdef1', 'pass', 'attested', 'agent-1', '{T0}'),
  (99, 'lint', 'abcdef1', 'pass', 'attested', 'agent-1', '{T0}');
INSERT INTO session_handoff_notes (session_id, agent, task_id, done, next_steps, state, created_at, updated_at,
  sealed_at) VALUES ('s-1', 'agent-1', 1, '[\"a\"]', '[\"b\"]', 'sealed', '{T0}', '{T0}', '{T0}');
"
    ))
    .unwrap();
    drop(c);

    let db = target();
    let r = ua_import::import(&db, &f.path, &opts()).unwrap();
    type Parking = (Option<String>, Option<String>, Option<String>, Option<i64>, Option<String>);
    let parked: Parking = db
        .read(|c| {
            Ok(c.query_row(
                "SELECT parked_at, parked_by, parked_reason, folded_into, archived_at FROM tasks WHERE id = 10",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )?)
        })
        .unwrap();
    assert_eq!(
        parked,
        (
            Some("2026-02-01T00:00:00Z".into()),
            Some("operator".into()),
            Some("no movement in a month".into()),
            None,
            None
        )
    );
    assert_eq!(n(&db, "SELECT folded_into FROM tasks WHERE id = 11"), 10);
    assert_eq!(n(&db, "SELECT archived_at IS NULL FROM tasks WHERE id = 11"), 1);
    // Finished archived work stays filed; a plain archive stays archived.
    assert_eq!(n(&db, "SELECT parked_at IS NULL AND archived_at IS NOT NULL FROM tasks WHERE id = 12"), 1);
    assert_eq!(n(&db, "SELECT parked_at IS NULL AND archived_at IS NOT NULL FROM tasks WHERE id = 13"), 1);
    assert!(r.notes.iter().any(|n| n.contains("2 parked task(s)")), "{:?}", r.notes);

    // Workflow records, checks and handoff notes copy by column name.
    assert_eq!(n(&db, "SELECT revision FROM task_workflow WHERE task_id = 1"), 2);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM task_checks"), 1);
    assert_eq!(table(&r, "task_checks").skipped.get("missing_task_id"), Some(&1));
    assert_eq!(n(&db, "SELECT COUNT(*) FROM session_handoff_notes WHERE state = 'sealed'"), 1);

    // A second run changes nothing.
    let again = ua_import::import(&db, &f.path, &opts()).unwrap();
    assert!(!again.notes.iter().any(|n| n.contains("parked task(s)")), "{:?}", again.notes);
}

#[tokio::test]
async fn imported_legacy_prefix_and_hashed_chain_export_manifest_chain_ok() {
    let f = fixture();
    let c = Connection::open(&f.path).unwrap();
    for (rowid, ulid) in [(1, "01HZZZZZZZZZZZZZZZZZZZZZZ1"), (2, "01HZZZZZZZZZZZZZZZZZZZZZZ2")] {
        c.execute(
            "INSERT INTO event_log (rowid, ulid, channel, payload, created_at) \
             VALUES (?1, ?2, 'agent.legacy', '{}', '2025-12-31T00:00:00+00:00')",
            params![rowid, ulid],
        )
        .unwrap();
    }
    drop(c);

    let db = target();
    let r = ua_import::import(&db, &f.path, &opts()).unwrap();
    let tl = r.target_ledger.as_ref().unwrap();
    assert!(tl.ok && tl.checked == 3 && tl.unhashed_legacy_prefix == 2, "{tl:?}");

    let hub = Hub::new(Config::for_home(std::env::temp_dir()), db);
    let caller = Caller {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: Some("builder-1-key".into()),
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
    };
    let reg = builtin_registry();
    let exported = reg.call(&hub, &caller, "export_migration_manifest", json!({})).await.unwrap();
    let log = &exported["manifest"]["event_log"];
    assert_eq!(log["chain_ok"], json!(true), "{log}");
    assert_eq!(log["entry_hash_mismatches"], json!(0), "{log}");
    assert_eq!(log["count"], json!(5), "{log}");
    assert_eq!(log["first_ulid"], json!("01HZZZZZZZZZZZZZZZZZZZZZZ1"));
    assert_eq!(log["last_ulid"], json!(EVENTS[2].ulid));
}

#[tokio::test]
async fn an_out_of_order_ulid_keeps_manifest_chain_ok() {
    // The Python hub minted ULIDs outside the write lock, so a later rowid can
    // carry a ULID that sorts between two earlier rows. The hash chain is in
    // rowid order and stays valid.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("memory.db");
    let c = Connection::open(&path).unwrap();
    c.execute_batch(PY_SCHEMA).unwrap();
    let events = [
        PyEvent {
            rowid: 5,
            ulid: "01J0000000000000000000000",
            channel: "agent.task.updated",
            payload: "{}",
            originator: None,
            episode_id: None,
            created_at: T0,
            dedupe_key: None,
        },
        PyEvent {
            rowid: 6,
            ulid: "01J0000000000000000000002",
            channel: "agent.task.updated",
            payload: "{}",
            originator: None,
            episode_id: None,
            created_at: "2026-01-01T00:00:01+00:00",
            dedupe_key: None,
        },
        PyEvent {
            rowid: 7,
            ulid: "01J0000000000000000000001",
            channel: "agent.task.updated",
            payload: "{}",
            originator: None,
            episode_id: None,
            created_at: "2026-01-01T00:00:02+00:00",
            dedupe_key: None,
        },
    ];
    let mut prev: Option<String> = None;
    for e in &events {
        prev = Some(insert_event(&c, e, prev.as_deref()));
    }
    // The last rowid's ULID really sorts between the first two.
    let by_ulid: Vec<String> = c
        .prepare("SELECT ulid FROM event_log ORDER BY ulid")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(by_ulid, [events[0].ulid, events[2].ulid, events[1].ulid]);
    drop(c);

    let db = target();
    let r = ua_import::import(&db, &path, &opts()).unwrap();
    let tl = r.target_ledger.as_ref().unwrap();
    assert!(tl.ok && tl.checked == 3, "{tl:?}");

    let hub = Hub::new(Config::for_home(std::env::temp_dir()), db);
    let caller = Caller {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: Some("builder-1-key".into()),
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
    };
    let reg = builtin_registry();
    let verified = reg.call(&hub, &operator(), "event_log_verify", json!({})).await.unwrap();
    assert_eq!(verified["ok"], json!(true), "{verified}");
    let exported = reg.call(&hub, &caller, "export_migration_manifest", json!({})).await.unwrap();
    let log = &exported["manifest"]["event_log"];
    assert_eq!(log["chain_ok"], json!(true), "{log}");
    assert_eq!(log["entry_hash_mismatches"], json!(0), "{log}");
}

/// Imported `memory_embeddings` and `memory_chunks` rows stay stale by
/// construction and contribute nothing to `memory_search` until the
/// maintenance backfill re-embeds them under the active vector identity.
#[tokio::test]
async fn imported_vectors_and_chunks_do_not_score_until_backfill_reembeds() {
    use std::sync::Arc;
    use ua_tools::families::memory::{EmbedError, Embedder, register_embedder, vector_identity};

    struct ImportTestEmbedder;
    impl Embedder for ImportTestEmbedder {
        fn model(&self) -> &str {
            "import-e2e-embedder"
        }
        fn backend(&self) -> &str {
            "local"
        }
        fn revision(&self) -> &str {
            "rev-import"
        }
        fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, EmbedError> {
            Ok(texts
                .iter()
                .map(|t| {
                    let low = t.to_lowercase();
                    if low.contains("wombat") || low.contains("marsupial") {
                        vec![1.0, 0.0]
                    } else {
                        vec![0.0, 1.0]
                    }
                })
                .collect())
        }
    }

    register_embedder(Arc::new(ImportTestEmbedder));
    let f = fixture();
    // Point `note-a`'s source single vector and chunk 0 directly at [1.0, 0.0]
    // (cosine = 1.0 >= SEMANTIC_MIN_SIMILARITY 0.65 against the "marsupial"
    // query vector [1.0, 0.0]), so the test fails immediately if imported rows
    // are ever scored before backfill.
    {
        let unit_x: Vec<u8> = [1.0f32, 0.0f32].iter().flat_map(|v| v.to_le_bytes()).collect();
        let src = Connection::open(&f.path).unwrap();
        src.execute("UPDATE memory_embeddings SET embedding = ?1 WHERE note_id = 'note-a'", [&unit_x])
            .unwrap();
        src.execute(
            "UPDATE memory_chunks SET embedding = ?1 WHERE note_id = 'note-a' AND chunk_index = 0",
            [&unit_x],
        )
        .unwrap();
    }
    let db = target();
    ua_import::import(&db, &f.path, &opts()).unwrap();

    let home = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(home.path());
    cfg.embed_model = "import-e2e-embedder".into();
    let hub = Hub::new(cfg, db.clone());
    let caller = Caller {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some("builder-1-key".into()),
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
    };
    let reg = builtin_registry();

    // Synonym query ("marsupial") has zero lexical overlap with "wombat";
    // imported vectors must contribute nothing before backfill.
    let before = reg.call(&hub, &caller, "memory_search", json!({ "query": "marsupial" })).await.unwrap();
    assert_eq!(before["retrieval"]["mode"], "hybrid", "{before}");
    assert_eq!(
        before["retrieval"]["semantic"]["matched_count"], 0,
        "imported vectors must not score before backfill: {before}"
    );
    assert_eq!(before["results"], json!([]), "{before}");

    // Run maintenance backfill: re-embeds both imported notes under the active
    // identity and removes stale imported chunks from short notes.
    let maint = reg.call(&hub, &caller, "recall_maintenance", json!({})).await.unwrap();
    assert_eq!(maint["embeddings"]["notes_embedded"], 2, "{maint}");
    let want_id = vector_identity("local", "import-e2e-embedder", "rev-import");
    assert_eq!(
        n(
            &db,
            &format!(
                "SELECT COUNT(*) FROM memory_embeddings WHERE model = '{want_id}' AND content_sha <> ''"
            )
        ),
        2
    );
    assert_eq!(n(&db, "SELECT COUNT(*) FROM memory_chunks"), 0);

    // After backfill, semantic search finds `note-a` via "marsupial".
    let after = reg.call(&hub, &caller, "memory_search", json!({ "query": "marsupial" })).await.unwrap();
    assert_eq!(after["retrieval"]["semantic"]["matched_count"], 1, "{after}");
    assert_eq!(after["results"][0]["id"], "note-a", "{after}");
}

/// Append a `lifecycle.forgotten` event for `agent` onto `f`'s Python-shaped
/// source DB so `identity::forget_reuse_candidates` flags that agent as a
/// pointable forget-and-reuse candidate.
fn add_forget_reuse_and_unknown_claim(f: &Fixture) {
    let src = Connection::open(&f.path).unwrap();
    let payload = r#"{"kind":"lifecycle.forgotten","agent":"agent-1"}"#;
    let ev = PyEvent {
        rowid: 8,
        ulid: "01J0000000000000000000003",
        channel: "agent.lifecycle",
        payload,
        originator: Some("operator"),
        episode_id: None,
        created_at: "2026-01-01T00:00:03+00:00",
        dedupe_key: None,
    };
    insert_event(&src, &ev, f.hashes.last().map(String::as_str));
    src.execute("UPDATE agents SET created_at = '2026-01-01T00:00:04+00:00' WHERE label = 'agent-1'", [])
        .unwrap();
    src.execute("UPDATE tasks SET claimed_by = 'agent-1' WHERE id = 1", []).unwrap();
    src.execute("UPDATE tasks SET claimed_by = 'ghost-agent' WHERE id = 2", []).unwrap();
}

/// Assert the full native-backfill invariants produced over a fixture enhanced
/// with `add_forget_reuse_and_unknown_claim` (#2941).
fn assert_native_backfill_invariants(db: &Db, report: &Report) {
    assert!(
        report.notes.iter().any(|note| note.contains("identity.v1.backfill applied")),
        "{:?}",
        report.notes
    );
    assert_eq!(n(db, "SELECT COUNT(*) FROM agents WHERE agent_id IS NULL"), 0);
    assert_eq!(n(db, "SELECT COUNT(*) FROM nodes WHERE node_id IS NULL"), 0);
    let agent_count = n(db, "SELECT COUNT(*) FROM agents");
    let node_count = n(db, "SELECT COUNT(*) FROM nodes");
    assert!(agent_count > 0 && node_count > 0);
    assert_eq!(
        n(db, "SELECT COUNT(*) FROM principal_names WHERE kind = 'agent' AND to_at IS NULL"),
        agent_count
    );
    assert_eq!(
        n(db, "SELECT COUNT(*) FROM principal_names WHERE kind = 'node' AND to_at IS NULL"),
        node_count
    );
    // Forget-reuse candidate `agent-1` got an unknown interval start (`from_at IS NULL`)
    // plus its marker row in `principal_names_start_unknown`.
    assert_eq!(n(db, "SELECT COUNT(*) FROM principal_names_start_unknown"), 1);
    assert_eq!(
        n(
            db,
            "SELECT COUNT(*) FROM principal_names WHERE kind = 'agent' AND label = 'agent-1' AND from_at IS NULL"
        ),
        1
    );
    // Non-reused `agent-2` got a known start.
    assert_eq!(
        n(
            db,
            "SELECT COUNT(*) FROM principal_names WHERE kind = 'agent' AND label = 'agent-2' AND from_at IS NOT NULL"
        ),
        1
    );
    // Unresolved counters recorded both `no_principal` (`ghost-agent` on tasks.claimed_by_id)
    // and `forget_reuse` (`agent-1` on tasks.claimed_by_id, since tasks has no claim time column).
    assert_eq!(
        n(
            db,
            "SELECT count FROM identity_backfill_unresolved \
             WHERE table_name = 'tasks' AND column_name = 'claimed_by_id' AND class = 'no_principal'"
        ),
        1
    );
    assert_eq!(
        n(
            db,
            "SELECT count FROM identity_backfill_unresolved \
             WHERE table_name = 'tasks' AND column_name = 'claimed_by_id' AND class = 'forget_reuse'"
        ),
        1
    );
    // Watermarks cover the imported rows (not 0 from an empty DB).
    assert_eq!(n(db, "SELECT max_rowid FROM identity_backfill_watermarks WHERE table_name = 'tasks'"), 4);
    assert_eq!(
        n(db, "SELECT max_rowid FROM identity_backfill_watermarks WHERE table_name = 'message_index'"),
        1
    );
    // Known non-reused recipient `agent-2` resolved cleanly.
    assert_eq!(
        n(db, "SELECT COUNT(*) FROM message_index WHERE recipient = 'agent-2' AND recipient_id IS NOT NULL"),
        1
    );
    assert_eq!(n(db, "SELECT COUNT(*) FROM schema_parts WHERE name = 'identity.v1.backfill'"), 1);
}

/// A fresh import opened with `import_schema_parts()` runs
/// `identity.v1.backfill` natively after copying every legacy table, so
/// imported agents and nodes get minted IDs, open `principal_names` intervals,
/// forget-reuse markers, unresolved counts, and real backfill watermarks (#2941).
#[test]
fn fresh_import_applies_identity_backfill_natively_over_imported_rows() {
    let f = fixture();
    add_forget_reuse_and_unknown_claim(&f);
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("fresh.db");
    let parts = ua_import::import_schema_parts(&db_path).unwrap();
    let db = Db::open(&db_path, &parts).unwrap();
    let report = ua_import::import(&db, &f.path, &opts()).unwrap();
    assert_native_backfill_invariants(&db, &report);

    // Re-opening with the full schema_parts (as `ua serve` and `ua doctor` do)
    // succeeds cleanly with zero unknown/newer parts.
    drop(db);
    let reopened = Db::open(&db_path, &ua_import::schema_parts()).unwrap();
    assert!(reopened.ignored_newer_parts().is_empty());
}

/// A refused import (such as org-scope refusal without `--drop-org-scope`)
/// leaves a schema-only DB file behind without `identity.v1.backfill` recorded.
/// Retrying with `import_schema_parts()` still selects `pre_backfill_schema_parts()`
/// and produces the exact same native backfill invariants as a fresh import (#2941).
#[test]
fn refused_then_retried_import_still_runs_native_backfill() {
    let f = fixture();
    add_forget_reuse_and_unknown_claim(&f);
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("retry.db");

    // Attempt 1: refused because fixture has org_id rows and drop_org_scope=false.
    {
        let parts = ua_import::import_schema_parts(&db_path).unwrap();
        let db = Db::open(&db_path, &parts).unwrap();
        let err = ua_import::import(&db, &f.path, &Options::default()).unwrap_err();
        assert!(err.to_string().contains("--drop-org-scope"), "{err}");
    }
    assert!(db_path.exists(), "refused run left a schema-only DB on disk");

    // Attempt 2: retry with --drop-org-scope; import_schema_parts still chooses
    // pre-backfill parts because identity.v1.backfill is not recorded yet.
    let parts = ua_import::import_schema_parts(&db_path).unwrap();
    assert!(!parts.iter().any(|p| p.name == ua_store::principal_backfill::BACKFILL_PART_NAME));
    let db = Db::open(&db_path, &parts).unwrap();
    let report = ua_import::import(&db, &f.path, &opts()).unwrap();
    assert_native_backfill_invariants(&db, &report);
}

/// An interrupted import that copied some rows before stopping (leaving
/// `identity.v1.backfill` unrecorded) resumes cleanly with `import_schema_parts()`
/// and applies `identity.v1.backfill` natively once the copy finishes (#2941).
#[test]
fn interrupted_then_resumed_import_still_runs_native_backfill() {
    let f = fixture();
    add_forget_reuse_and_unknown_claim(&f);
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("interrupted.db");

    // Simulate a crash mid-import: DB opened with pre-backfill parts and only
    // `agents` copied before dying (before `identity.v1.backfill` ran).
    {
        let parts = ua_import::import_schema_parts(&db_path).unwrap();
        let db = Db::open(&db_path, &parts).unwrap();
        let src_hash = ua_import::source_hash(&f.path).unwrap();
        db.write(|tx| {
            tx.execute(
                "INSERT INTO agents (label, kind, created_at, updated_at, meta) \
                 VALUES ('agent-1', 'worker', '2026-01-01T00:00:04+00:00', ?1, '{}')",
                [T0],
            )?;
            tx.execute(
                "INSERT INTO import_runs (source_hash, table_name, copied, skipped, last_key, started_at, updated_at) \
                 VALUES (?1, 'agents', 1, 0, 1, ?2, ?2)",
                params![src_hash, T0],
            )?;
            Ok(())
        })
        .unwrap();
    }

    // Resume: `identity.v1.backfill` is still unrecorded, so native backfill runs.
    let parts = ua_import::import_schema_parts(&db_path).unwrap();
    assert!(!parts.iter().any(|p| p.name == ua_store::principal_backfill::BACKFILL_PART_NAME));
    let db = Db::open(&db_path, &parts).unwrap();
    let report = ua_import::import(&db, &f.path, &opts()).unwrap();
    assert_native_backfill_invariants(&db, &report);
}

/// An import that stopped between the backfill's commit and its record, then a
/// catch-up from a source that has gained a node: the backfill's re-run finds
/// its work done and touches no row, so the new node is healed after it.
#[test]
fn a_catch_up_after_an_unrecorded_backfill_mints_the_new_rows_identity() {
    let f = fixture();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("unrecorded.db");
    // As `ua import` opens it: the backfill is known, though not among the parts.
    let import = || {
        let parts = ua_import::import_schema_parts(&path).unwrap();
        assert!(!parts.iter().any(|p| p.name == ua_store::principal_backfill::BACKFILL_PART_NAME));
        let known = [ua_store::principal_backfill::BACKFILL_PART_NAME];
        let fence = ua_store::Fence { also_known: &known, ..Default::default() };
        let db = Db::open_with(&path, &parts, fence).unwrap();
        let report = ua_import::import(&db, &f.path, &opts());
        (db, report)
    };
    drop(Db::open(&path, &ua_import::import_schema_parts(&path).unwrap()).unwrap());
    let sql = |path: &std::path::Path, sql: &str| Connection::open(path).unwrap().execute_batch(sql).unwrap();
    sql(
        &path,
        "CREATE TRIGGER stop BEFORE UPDATE ON schema_parts BEGIN SELECT RAISE(ABORT, 'stopped'); END;",
    );
    let (db, stopped) = import();
    assert!(format!("{:#}", stopped.unwrap_err()).contains("stopped"));
    assert_eq!(n(&db, "SELECT COUNT(*) FROM nodes WHERE node_id IS NULL"), 0, "the backfill committed");
    drop(db);
    sql(&path, "DROP TRIGGER stop;");
    sql(
        &f.path,
        &format!(
            "INSERT INTO nodes (node, agent, registered_at, updated_at) VALUES ('late-1', 'agent-1', '{T0}', '{T0}');"
        ),
    );

    let (db, report) = import();
    let report = report.unwrap();
    assert!(report.notes.iter().any(|note| note.contains("nodes_minted=1")), "{:?}", report.notes);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM nodes WHERE node = 'late-1' AND node_id IS NOT NULL"), 1);
    assert_eq!(
        n(
            &db,
            "SELECT COUNT(*) FROM nodes a JOIN principal_names p ON p.id = a.node_id AND p.label = a.node \
             AND p.to_at IS NULL WHERE a.node = 'late-1'"
        ),
        1
    );
}

/// `import_schema_parts` chooses by whether `identity.v1.backfill` is recorded
/// in `schema_parts`, not by whether the DB file exists (#2941).
#[test]
fn import_schema_parts_chooses_by_recorded_backfill_part() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("parts.db");

    // Missing file -> pre-backfill.
    let p_missing = ua_import::import_schema_parts(&db_path).unwrap();
    assert!(!p_missing.iter().any(|p| p.name == ua_store::principal_backfill::BACKFILL_PART_NAME));

    // Existing file with pre-backfill parts only -> still pre-backfill.
    let db = Db::open(&db_path, &p_missing).unwrap();
    drop(db);
    let p_pre = ua_import::import_schema_parts(&db_path).unwrap();
    assert!(!p_pre.iter().any(|p| p.name == ua_store::principal_backfill::BACKFILL_PART_NAME));

    // Existing file with identity.v1.backfill recorded -> full schema_parts.
    let db = Db::open(&db_path, &ua_import::schema_parts()).unwrap();
    drop(db);
    let p_full = ua_import::import_schema_parts(&db_path).unwrap();
    assert!(p_full.iter().any(|p| p.name == ua_store::principal_backfill::BACKFILL_PART_NAME));
}

/// Importing into a target database that already ran `identity.v1.backfill`
/// (without forget-reuse candidates) mints principal IDs, opens
/// `principal_names` intervals, fires propagation triggers, notes that a fresh
/// re-import is recommended for full accounting, and is idempotent (#2941).
#[test]
fn import_into_already_backfilled_db_mints_ids_and_propagates_refs() {
    let f = fixture();
    {
        let src = Connection::open(&f.path).unwrap();
        src.execute("UPDATE tasks SET claimed_by = 'agent-1' WHERE id = 1", []).unwrap();
    }
    let db = target();
    let report = ua_import::import(&db, &f.path, &opts()).unwrap();
    assert!(
        report.notes.iter().any(|note| note.contains("re-import into a fresh database")),
        "{:?}",
        report.notes
    );
    assert_eq!(n(&db, "SELECT COUNT(*) FROM agents WHERE agent_id IS NULL"), 0);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM nodes WHERE node_id IS NULL"), 0);
    let agent_count = n(&db, "SELECT COUNT(*) FROM agents");
    let node_count = n(&db, "SELECT COUNT(*) FROM nodes");
    assert_eq!(
        n(&db, "SELECT COUNT(*) FROM principal_names WHERE kind = 'agent' AND to_at IS NULL"),
        agent_count
    );
    assert_eq!(
        n(&db, "SELECT COUNT(*) FROM principal_names WHERE kind = 'node' AND to_at IS NULL"),
        node_count
    );
    assert_eq!(
        n(&db, "SELECT COUNT(*) FROM tasks WHERE claimed_by = 'agent-1' AND claimed_by_id IS NOT NULL"),
        1
    );
    assert_eq!(n(&db, "SELECT COUNT(*) FROM agent_tokens WHERE agent_id IS NULL"), 0);

    let minted_before: String = db
        .read(|c| Ok(c.query_row("SELECT agent_id FROM agents WHERE label = 'agent-1'", [], |r| r.get(0))?))
        .unwrap();
    // Re-running import leaves minted IDs and open intervals untouched.
    ua_import::import(&db, &f.path, &opts()).unwrap();
    let minted_after: String = db
        .read(|c| Ok(c.query_row("SELECT agent_id FROM agents WHERE label = 'agent-1'", [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(minted_before, minted_after);
}

/// Importing a source with forget-and-reuse candidates into an already-backfilled
/// target DB refuses loudly rather than fabricating a known interval start (#2941).
#[test]
fn import_into_already_backfilled_db_refuses_forget_reuse_candidates() {
    let f = fixture();
    add_forget_reuse_and_unknown_claim(&f);
    let db = target();
    let err = ua_import::import(&db, &f.path, &opts()).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("forget-and-reuse"), "{msg}");
    assert!(msg.contains("agent-1"), "{msg}");
    assert!(msg.contains("fresh database"), "{msg}");
    // Refusal rolled back the heal transaction: no fabricated interval was written.
    assert_eq!(n(&db, "SELECT COUNT(*) FROM principal_names WHERE label = 'agent-1'"), 0);
}

/// An older Python source database lacking optional self-referencing columns
/// (`agent_tokens.rotated_from`, `task_comments.parent_comment_id`,
/// `goals.parent_goal_id`) imports cleanly without failing in `fix_self_ref`
/// (#2941).
#[test]
fn import_skips_fix_self_ref_when_source_lacks_optional_self_ref_columns() {
    let dir = tempfile::tempdir().unwrap();
    let src_path = dir.path().join("older_py.db");
    {
        let c = Connection::open(&src_path).unwrap();
        c.execute_batch(
            "CREATE TABLE event_log (
                seq INTEGER PRIMARY KEY,
                ulid TEXT NOT NULL,
                channel TEXT NOT NULL,
                payload TEXT NOT NULL,
                originator TEXT,
                episode_id TEXT,
                causal_parent_id TEXT,
                created_at TEXT NOT NULL,
                dedupe_key TEXT,
                prev_hash TEXT,
                entry_hash TEXT
            );
            CREATE TABLE agents (
                label TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE agent_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_label TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                hash_algo TEXT NOT NULL DEFAULT 'sha256',
                status TEXT NOT NULL DEFAULT 'active',
                issued_at TEXT NOT NULL
            );
            CREATE TABLE tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                priority TEXT NOT NULL DEFAULT 'med',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE task_comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id INTEGER NOT NULL,
                author TEXT NOT NULL,
                body TEXT NOT NULL,
                thread_revision INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );
            CREATE TABLE goals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );",
        )
        .unwrap();
        c.execute("INSERT INTO agents (label, created_at, updated_at) VALUES ('legacy-1', ?1, ?1)", [T0])
            .unwrap();
        let hash = "a".repeat(64);
        c.execute(
            "INSERT INTO agent_tokens (id, agent_label, token_hash, status, issued_at) VALUES (1, 'legacy-1', ?1, 'active', ?2)",
            params![hash, T0],
        )
        .unwrap();
        c.execute(
            "INSERT INTO tasks (id, title, created_at, updated_at) VALUES (1, 'Legacy task', ?1, ?1)",
            [T0],
        )
        .unwrap();
        c.execute(
            "INSERT INTO task_comments (id, task_id, author, body, thread_revision, created_at) VALUES (1, 1, 'legacy-1', 'hi', 1, ?1)",
            [T0],
        )
        .unwrap();
        c.execute(
            "INSERT INTO goals (id, title, status, created_at, updated_at) VALUES (1, 'Legacy goal', 'open', ?1, ?1)",
            [T0],
        )
        .unwrap();
    }
    let db = Db::open_in_memory(&ua_import::pre_backfill_schema_parts()).unwrap();
    ua_import::import(&db, &src_path, &opts()).unwrap();
    assert_eq!(n(&db, "SELECT COUNT(*) FROM agent_tokens WHERE agent_id IS NOT NULL"), 1);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM task_comments"), 1);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM goals"), 1);
}

/// Forward references in `memory` (`superseded_by`, `contradicts`, and
/// `memory:<id>` entries in `evidence` pointing to rows inserted later in
/// source `rowid` order) are missed by the `AFTER INSERT` mirror triggers
/// during row-by-row copy and must be populated by the post-import rebuild.
/// Re-running the import is idempotent, and Python's `memory_entities` table
/// is ignored in favor of deriving rows from local note text (#3124).
#[test]
fn memory_links_rebuild_captures_forward_refs_and_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let src_path = dir.path().join("forward_links_py.db");
    {
        let c = Connection::open(&src_path).unwrap();
        c.execute_batch(PY_SCHEMA).unwrap();
        c.execute_batch(
            "CREATE TABLE memory_links (
                src_id TEXT NOT NULL,
                dst_id TEXT NOT NULL,
                rel TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE memory_entities (
                note_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                value TEXT NOT NULL
            );",
        )
        .unwrap();

        // Row 1 (inserted FIRST) references rows 2, 3, and 4 (inserted LATER),
        // plus missing targets, non-memory evidence, and a self-reference.
        c.execute(
            "INSERT INTO memory (id, title, content, tags, author, updated_by, created_at, updated_at, \
             superseded_by, contradicts, evidence) \
             VALUES ('n-early', 'Early note #199', 'early body', '[]', 'builder-1', 'builder-1', ?1, ?1, \
                     'n-later-sup', '[\"n-later-con\",\"n-missing\"]', \
                     '[\"memory:n-later-ev\",\"task:42\",\"memory:n-missing\",\"memory:n-early\"]')",
            [T0],
        )
        .unwrap();
        // Rows 2-4 (inserted LATER): targets of row 1's forward links.
        for (id, title) in [
            ("n-later-sup", "Superseding note"),
            ("n-later-con", "Contradicted note #177"),
            ("n-later-ev", "Evidence target note"),
        ] {
            c.execute(
                "INSERT INTO memory (id, title, content, tags, author, updated_by, created_at, updated_at) \
                 VALUES (?1, ?2, 'body', '[]', 'builder-1', 'builder-1', ?3, ?3)",
                params![id, title, T0],
            )
            .unwrap();
        }
        // Row 5 (inserted AFTER n-early): backward link already captured by the
        // INSERT trigger; rebuild must not duplicate it.
        c.execute(
            "INSERT INTO memory (id, title, content, tags, author, updated_by, created_at, updated_at, \
             contradicts) \
             VALUES ('n-back', 'Backward ref', 'back body', '[]', 'builder-1', 'builder-1', ?1, ?1, \
                     '[\"n-early\"]')",
            [T0],
        )
        .unwrap();
        c.execute(
            "INSERT INTO memory_entities (note_id, kind, value) VALUES ('n-early', 'project', 'alpha')",
            [],
        )
        .unwrap();
    }

    // Dry run notes memory_entities derivation and memory_links rebuild.
    let dry = ua_import::dry_run(&src_path).unwrap();
    assert!(dry.unmapped_tables.iter().any(|t| t == "memory_entities"), "{:?}", dry.unmapped_tables);
    assert!(dry.unmapped_tables.iter().any(|t| t == "memory_links"), "{:?}", dry.unmapped_tables);
    assert!(
        dry.notes.iter().any(|note| note.contains("memory_entities") && note.contains("derived locally")),
        "{:?}",
        dry.notes
    );
    assert!(
        dry.notes.iter().any(|note| note.contains("memory_links") && note.contains("rebuilt")),
        "{:?}",
        dry.notes
    );

    // Real import: all three forward links + the backward link are present,
    // with no dangling or self-referencing rows.
    let db = Db::open_in_memory(&ua_import::pre_backfill_schema_parts()).unwrap();
    let report = ua_import::import(&db, &src_path, &opts()).unwrap();
    assert!(
        report
            .notes
            .iter()
            .any(|note| {
                note.contains(
                    "rebuilt 3 memory_links row(s) from imported memory columns (supersedes=1, contradicts=1, evidence=1)",
                )
            }),
        "{:?}",
        report.notes
    );
    assert!(
        report.notes.iter().any(|note| note.contains("memory_entities") && note.contains("derived locally")),
        "{:?}",
        report.notes
    );

    let mut links: Vec<(String, String, String, String)> = db
        .read(|c| {
            let mut stmt = c.prepare(
                "SELECT src_id, dst_id, rel, asserted_by FROM memory_links ORDER BY rel, src_id, dst_id",
            )?;
            let rows = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .unwrap();
    links.sort();
    let mut expected = vec![
        ("n-back".to_string(), "n-early".to_string(), "contradicts".to_string(), "n-back".to_string()),
        ("n-early".to_string(), "n-later-con".to_string(), "contradicts".to_string(), "n-early".to_string()),
        ("n-early".to_string(), "n-later-ev".to_string(), "evidence".to_string(), "n-early".to_string()),
        (
            "n-later-sup".to_string(),
            "n-early".to_string(),
            "supersedes".to_string(),
            "n-later-sup".to_string(),
        ),
    ];
    expected.sort();
    assert_eq!(links, expected);
    assert_eq!(n(&db, "SELECT COUNT(*) FROM memory_entities"), 1);
    assert_eq!(
        n(
            &db,
            "SELECT COUNT(*) FROM memory_entities WHERE note_id = 'n-later-con' AND kind = 'task' AND value = '177'"
        ),
        1
    );

    // Idempotent re-run: zero new rows inserted and the link set is unchanged.
    let rerun = ua_import::import(&db, &src_path, &opts()).unwrap();
    assert!(
        !rerun.notes.iter().any(|note| note.starts_with("rebuilt ") && note.contains("memory_links")),
        "idempotent rerun should insert 0 memory_links rows: {:?}",
        rerun.notes
    );
    assert_eq!(n(&db, "SELECT COUNT(*) FROM memory_links"), 4);

    assert!(!rerun.notes.iter().any(|s| s.starts_with("derived ")));
    db.write(|tx| {
        tx.execute("DELETE FROM memory_entities", [])?;
        Ok(())
    })
    .unwrap();

    // Healing an already-imported DB (copied_any == false): deleting a link
    // and re-running import restores it idempotently.
    db.write(|tx| {
        tx.execute("DELETE FROM memory_links WHERE rel = 'evidence'", [])?;
        Ok(())
    })
    .unwrap();
    assert_eq!(n(&db, "SELECT COUNT(*) FROM memory_links"), 3);
    let healed = ua_import::import(&db, &src_path, &opts()).unwrap();
    assert_eq!(n(&db, "SELECT COUNT(*) FROM memory_entities"), 1);
    assert!(
        healed
            .notes
            .iter()
            .any(|note| {
                note.contains(
                    "rebuilt 1 memory_links row(s) from imported memory columns (supersedes=0, contradicts=0, evidence=1)",
                )
            }),
        "{:?}",
        healed.notes
    );
    assert_eq!(n(&db, "SELECT COUNT(*) FROM memory_links"), 4);
}

#[tokio::test]
#[ignore = "local comparison on an imported synthetic database"]
async fn measure_imported_entity_pack() {
    let f = fixture();
    Connection::open(&f.path)
        .unwrap()
        .execute_batch(
            "WITH RECURSIVE notes(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM notes WHERE i<10000)
         INSERT INTO memory(id, content, tags, author, created_at, updated_at)
         SELECT 'sample-' || i, 'task #' || i || ' project:sample-' || i, '[]', 'agent-1',
                '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z' FROM notes",
        )
        .unwrap();
    let db = target();
    ua_import::import(&db, &f.path, &opts()).unwrap();
    assert_eq!(n(&db, "SELECT COUNT(*) FROM memory_entities"), 20000);
    let home = tempfile::tempdir().unwrap();
    let hub = Hub::new(Config::for_home(home.path()), db.clone());
    let reg = builtin_registry();
    let mut reference = None;
    for indexed in [false, true] {
        db.write(|tx| {
            if indexed {
                tx.execute_batch("CREATE INDEX IF NOT EXISTS idx_memory_entities_kv ON memory_entities(org_id,kind,value,retired_at)")?;
            } else {
                tx.execute_batch("DROP INDEX IF EXISTS idx_memory_entities_kv")?;
            }
            Ok(())
        }).unwrap();
        let mut times = Vec::new();
        for _ in 0..21 {
            let start = std::time::Instant::now();
            let pack = reg
                .call(&hub, &operator(), "context_pack", json!({"task_id":1,"budget":10000}))
                .await
                .unwrap();
            times.push(start.elapsed().as_micros());
            assert!(pack.to_string().contains("sample-1\""));
            assert_eq!(reference.get_or_insert_with(|| pack.clone()), &pack);
        }
        times.sort_unstable();
        eprintln!("indexed={indexed} median={}us p95={}us", times[10], times[19]);
    }
}

/// `#3241`: `--identity-map` folds legacy nonconforming agent labels into
/// conforming targets across `agents` and non-ledger references (keeping
/// `event_log` byte-identical), seeds retired automation and dormant roster
/// labels before `identity.v1.backfill`, and works together with
/// `identity-preflight`'s exemption for hub-reserved system senders
/// (`hub-*`, `pr-watch`) on `message_index.sender` so preflight reaches
/// `ready: true` with 0 unresolved backfill rows.
#[test]
fn identity_map_resolves_nonconforming_and_dangling_references_cleanly() {
    let f = fixture();
    // Add synthetic nonconforming prose labels, retired-cron tasks, a dormant
    // roster recipient, and hub-reserved system message senders to the Python
    // fixture (strictly synthetic names, zero real names).
    {
        let c = Connection::open(&f.path).unwrap();
        // Legacy prose agent row whose target (`agent-1`) already exists, plus
        // another prose agent row whose target (`spike-bot`) does NOT yet exist.
        c.execute_batch(&format!(
            "INSERT INTO agents (label, kind, known, created_at, updated_at) VALUES
                ('Legacy Operator (chat drill)', 'unknown', 0, '{T0}', '{T0}'),
                ('Spike Runner (integration drill)', 'unknown', 0, '{T0}', '{T0}');
             INSERT INTO approvals (id, tool, payload, requested_by, status, resolved_by, created_at, updated_at, resolved_at) VALUES
                (901, 'run_cmd', '{{}}', 'agent-1', 'consumed', 'Legacy Operator (chat drill)', '{T0}', '{T0}', '{T0}'),
                (902, 'run_cmd', '{{}}', 'agent-1', 'consumed', 'Spike Runner (integration drill)', '{T0}', '{T0}', '{T0}');
             INSERT INTO tasks (id, title, status, claimed_by, created_at, updated_at) VALUES
                (901, 'Cron closed task', 'done', 'retired-cron', '{T0}', '{T0}');"
        ))
        .unwrap();
        // Append valid chained ledger events for system-sender and dormant-recipient messages.
        let mut prev: String = c
            .query_row("SELECT entry_hash FROM event_log ORDER BY rowid DESC LIMIT 1", [], |r| r.get(0))
            .unwrap();
        for (idx, (ulid, sender, recip)) in [
            ("01J0000000000000000000901A", "hub-approvals", "agent-1"),
            ("01J0000000000000000000902A", "pr-watch", "agent-1"),
            ("01J0000000000000000000903A", "agent-1", "bench-agent"),
        ]
        .into_iter()
        .enumerate()
        {
            let payload = json!({
                "message_id": format!("msg-3241-{idx}"),
                "from_agent": sender,
                "to_agent": recip,
                "act": "inform",
                "body": "synthetic"
            })
            .to_string();
            let entry_hash = ua_store::ledger::compute_entry_hash(
                Some(&prev),
                ulid,
                "agent.message.inform",
                &payload,
                Some(sender),
                None,
                None,
                T0,
                None,
            );
            c.execute(
                "INSERT INTO event_log (ulid, channel, payload, originator, created_at, prev_hash, entry_hash) \
                 VALUES (?1, 'agent.message.inform', ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![ulid, &payload, sender, T0, &prev, &entry_hash],
            )
            .unwrap();
            let seq = c.last_insert_rowid();
            c.execute(
                "INSERT INTO message_index (message_id, recipient, sender, act, conversation_id, event_ulid, event_seq, created_at) \
                 VALUES (?1, ?2, ?3, 'inform', ?1, ?4, ?5, ?6)",
                rusqlite::params![format!("msg-3241-{idx}"), recip, sender, ulid, seq, T0],
            )
            .unwrap();
            prev = entry_hash;
        }
    }

    // 1. Without an identity map: hub-reserved senders (`hub-approvals`, `pr-watch`)
    //    are ALREADY exempt on `message_index.sender`, while the 2 nonconforming
    //    agents and 2 dangling refs (`retired-cron`, `bench-agent`) still fail preflight.
    let dir_plain = tempfile::tempdir().unwrap();
    let plain_path = dir_plain.path().join("plain.db");
    let plain_db = ua_store::Db::open(&plain_path, &ua_import::pre_backfill_schema_parts()).unwrap();
    ua_import::import(&plain_db, &f.path, &opts()).unwrap();
    let plain_pre = ua_store::identity::identity_preflight_at(
        &plain_path,
        &ua_store::identity::ConfiguredLabels::default(),
        true,
    )
    .unwrap();
    assert!(!plain_pre.ready);
    assert_eq!(plain_pre.classes["nonconforming"].count, 2);
    assert_eq!(plain_pre.classes["dangling"].count, 2);

    // 2. With a valid IdentityMap: preflight is 100% `ready: true`, ledger verifies,
    //    nonconforming agents are folded/renamed, approvals are remapped, `retired-cron`
    //    is retired in `agent_lifecycle`, and `identity_backfill_unresolved` is 0!
    let mut label_map = std::collections::BTreeMap::new();
    label_map.insert("Legacy Operator (chat drill)".to_string(), "agent-1".to_string());
    label_map.insert("Spike Runner (integration drill)".to_string(), "spike-bot".to_string());
    label_map.insert("Typo Ghost (unused key)".to_string(), "agent-1".to_string());
    let imap = ua_import::IdentityMap {
        label_map,
        register_retired: vec!["retired-cron".to_string()],
        register_agents: vec!["bench-agent".to_string()],
    };

    // Dry-run validates the identity map and explicitly notes that it was not applied.
    let dry = ua_import::dry_run_with_options(
        &f.path,
        &ua_import::Options { identity_map: Some(imap.clone()), ..opts() },
    )
    .unwrap();
    assert!(
        dry.notes
            .iter()
            .any(|n| n.contains("identity-map validated") && n.contains("not applied during dry run")),
        "expected dry-run note for identity-map, got: {:?}",
        dry.notes
    );

    let dir_clean = tempfile::tempdir().unwrap();
    let clean_path = dir_clean.path().join("clean.db");
    let clean_db = ua_store::Db::open(&clean_path, &ua_import::pre_backfill_schema_parts()).unwrap();
    let rep =
        ua_import::import(&clean_db, &f.path, &ua_import::Options { identity_map: Some(imap), ..opts() })
            .unwrap();
    assert!(rep.target_ledger.as_ref().unwrap().ok);
    assert_eq!(table(&rep, "agents").skipped.get("mapped_to_existing_agent"), Some(&1));
    assert!(
        rep.notes.iter().any(|n| n.contains("1 label_map key(s) matched no copied source rows")
            && n.contains("Typo Ghost (unused key)")
            && !n.contains("Legacy Operator")),
        "expected unmatched-key note naming only the unused key, got: {:?}",
        rep.notes
    );

    let clean_pre = ua_store::identity::identity_preflight_at(
        &clean_path,
        &ua_store::identity::ConfiguredLabels::default(),
        true,
    )
    .unwrap();
    assert!(clean_pre.ready, "expected clean preflight, got: {clean_pre:#?}");
    assert_eq!(clean_pre.classes["nonconforming"].count, 0);
    assert_eq!(clean_pre.classes["dangling"].count, 0);

    // Canonical `agent-1` preserved its original `known = 1`; `approvals.resolved_by` remapped;
    // `retired-cron` is retired in `agent_lifecycle`; `identity_backfill_unresolved` is empty!
    assert_eq!(n(&clean_db, "SELECT known FROM agents WHERE label = 'agent-1'"), 1);
    assert_eq!(n(&clean_db, "SELECT COUNT(*) FROM agents WHERE label = 'spike-bot'"), 1);
    assert_eq!(n(&clean_db, "SELECT COUNT(*) FROM approvals WHERE id = 901 AND resolved_by = 'agent-1'"), 1);
    assert_eq!(
        n(&clean_db, "SELECT COUNT(*) FROM approvals WHERE id = 902 AND resolved_by = 'spike-bot'"),
        1
    );
    assert_eq!(
        n(
            &clean_db,
            "SELECT COUNT(*) FROM agent_lifecycle WHERE agent = 'retired-cron' AND state = 'retired'"
        ),
        1
    );
    assert_eq!(n(&clean_db, "SELECT COUNT(*) FROM agents WHERE label = 'bench-agent' AND known = 1"), 1);
    assert_eq!(n(&clean_db, "SELECT COUNT(*) FROM identity_backfill_unresolved"), 0);

    // 3. Invalid IdentityMap fails closed before touching the target database.
    for bad in [
        ua_import::IdentityMap {
            label_map: [("bad".into(), "has spaces".into())].into(),
            ..Default::default()
        },
        ua_import::IdentityMap {
            label_map: [("bad".into(), "hub-approvals".into())].into(),
            ..Default::default()
        },
        ua_import::IdentityMap {
            label_map: [("a".into(), "b".into()), ("b".into(), "c".into())].into(),
            ..Default::default()
        },
        ua_import::IdentityMap {
            register_retired: vec!["dup-agent".into()],
            register_agents: vec!["DUP-AGENT".into()],
            ..Default::default()
        },
    ] {
        assert!(bad.validate().is_err(), "expected invalid identity map to fail: {bad:?}");
    }
}
