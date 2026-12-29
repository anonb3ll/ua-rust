# Storage and repository boundaries

Status: **design, with `OrgRead`/`OrgWrite` and `GraphRead`/`GraphRepo` in the tree.**

`ua-store` owns the SQLite WAL database (`Db`: one serialized `BEGIN IMMEDIATE`
writer and a bounded pool of read-only connections), named schema parts,
backups, locks, and the hash-chained event ledger. Today, most tool families
and domain crates still call `rusqlite` directly with inline SQL. That scatters
tenant-scoping predicates, row decoding, and query invariants across hundreds of
call sites and makes it hard to audit or enforce organization boundaries in one
place (and, secondarily, keeps a future second storage backend behind a large
rewrite).

This note defines the per-aggregate repository boundary in `ua-store`, how it
fits with named schema parts and `tenant_part`, what stays raw SQL, how the
raw-SQL ratchet closes bypasses without a schema change or bulk rewrite, and
the concrete pilot migration (`task_comments`).

## Design goals and non-goals

- **One tenant-scoped choke point per aggregate.** Each aggregate's queries
  live in one module in `ua-store`, behind typed read and write traits, with
  explicit `org_id` binding on every tenant query.
- **Single-transaction atomicity.** Writes still commit inside the caller's
  `WriteTx<'_>` alongside `ledger::append` and any cross-aggregate write in the
  same tool call. Repositories never open their own connections or start
  nested transactions.
- **No schema change and no bulk rewrite.** Introducing repository traits and
  the raw-SQL ratchet does not alter any table, index, trigger, or schema-part
  checksum. Existing call sites migrate one aggregate at a time; the ratchet
  stops new raw SQL from accumulating outside `ua-store`.
- **No `ua-store` upward dependencies.** `ua-store` continues to depend only on
  `ua-core` and third-party crates, never on `ua-tools`, `ua-server`, or domain
  crates (`ua-org`, `ua-memory`, `ua-deliverables`, `ua-graph`, `ua-ingress`,
  `ua-cost`).

## Repository trait shape per aggregate

Follow the pattern already established in `ua-store` by
`ua_store::org::{OrgRead, OrgWrite, SqliteOrg}` (`crates/ua-store/src/org.rs`)
and `ua_store::graph::{GraphRead, GraphRepo, SqliteGraph, MigrationGraph}`
(`crates/ua-store/src/graph.rs`).

### Read and write trait pair

Each aggregate exposes a read trait and a write trait in its own `ua-store`
module (for example `ua_store::org`, `ua_store::graph`, or
`ua_store::task_comments`):

- **`<Aggregate>Read`** holds read-only queries. Every method takes `&mut self`
  so implementations that arm a SQLite `progress_handler` deadline or cache
  prepared statements on a connection can do so without changing the trait
  signature.
- **`<Aggregate>Write: <Aggregate>Read`** (or `<Aggregate>Repo: <Aggregate>Read`
  for existing `GraphRepo`) holds mutations and write-side lookups that run
  inside an active write transaction.
- **Aggregate-qualified method names.** Because `WriteTx<'_>` implements
  multiple `<Aggregate>Read` and `<Aggregate>Write` traits at once, method names
  must include the aggregate noun (for example `get_task_comment`,
  `list_task_comments`, `insert_task_comment` rather than bare `get`, `list`, or
  `insert`) so calls on `tx` never collide or force UFCS disambiguation.

### Connection, transaction, and migration binding

- **Read paths** run inside `Db::read` / `Db::read_async` (wrapping `&Connection`
  as in `SqliteOrg::new(conn)`, `org.rs:292`) or `Db::read_mut` /
  `Db::read_mut_async` (wrapping `&mut Connection` as in `SqliteGraph::new(conn)`,
  `graph.rs:563`, when a progress-handler deadline is needed). The zero-cost
  `Sqlite<Aggregate><'a>` adapter implements `<Aggregate>Read`.
- **Write paths** run inside `Db::write` / `Db::write_async` by implementing
  both `<Aggregate>Read` and `<Aggregate>Write` directly for `WriteTx<'_>`.
  Because `WriteTx<'_>` wraps a `BEGIN IMMEDIATE` `rusqlite::Transaction`, a
  handler can read current state, apply one or more repository writes, and call
  `ledger::append(tx, ...)` atomically in one transaction.
- **Migration and import adapters.** Where a schema `Procedure` or `ua-import`
  must insert rows through a repository inside an existing migration/import
  transaction **without** appending to the hash-chained `event_log`
  ([organization.md](organization.md)), follow `MigrationGraph<'a>`
  (`graph.rs:583`): a dedicated insert-only wrapper over `&Connection` whose
  usage is confined to explicitly allowlisted migration/import files by a guard
  test (as `crates/ua-graph/tests/it/update_guard.rs` does). Runtime handlers and
  `ua-server` always write through `&mut WriteTx<'_>`.
- **No `rusqlite` types in trait signatures.** Inputs are plain Rust values and
  parameter structs (`New<Row>`, `<Row>Patch`, `<Query>`). Outputs are
  `UaResult<T>` carrying typed row structs (`<Row>`, `Option<<Row>>`,
  `Vec<<Row>>`), never `rusqlite::Row`, raw SQL fragments, or untyped
  `serde_json::Value` blobs for structured columns.

```rust
/// Typed row returned by the repository; no `rusqlite` types leak out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskCommentRow {
    pub id: i64,
    pub org_id: String,
    pub task_id: i64,
    pub parent_comment_id: Option<i64>,
    pub author: String,
    pub body: String,
    pub mentions_json: String,
    pub refs_json: String,
    pub idempotency_key: Option<String>,
    pub thread_revision: i64,
    pub created_at: String,
}

pub trait TaskCommentsRead {
    fn get_task_comment(&mut self, org_id: &str, id: i64) -> UaResult<Option<TaskCommentRow>>;
    fn list_task_comments(&mut self, org_id: &str, task_id: i64) -> UaResult<Vec<TaskCommentRow>>;
}

pub trait TaskCommentsWrite: TaskCommentsRead {
    fn insert_task_comment(&mut self, row: &NewTaskComment) -> UaResult<i64>;
}

/// Thin read adapter over a pooled read-only connection (`&mut Connection`
/// when a SQLite progress-handler deadline is needed, as in `SqliteGraph`).
pub struct SqliteTaskComments<'a> {
    conn: &'a Connection,
}

impl<'a> SqliteTaskComments<'a> {
    pub fn new(conn: &'a Connection) -> Self {
        Self { conn }
    }
}

impl TaskCommentsRead for SqliteTaskComments<'_> { /* delegates to shared SQL helpers */ }
impl TaskCommentsRead for WriteTx<'_> { /* delegates to the same SQL helpers */ }
impl TaskCommentsWrite for WriteTx<'_> { /* writes on `self` inside BEGIN IMMEDIATE */ }
```

### Clocks and timestamps

Repositories take timestamps as explicit inputs (`created_at`, `updated_at`,
etc.) and do **not** read the system clock internally. Callers read
`Config.clock` (`clock.now()`) **inside the write closure** (`Db::write` /
`Db::write_async`), after `BEGIN IMMEDIATE` has serialized the transaction, so
stored timestamps match commit order under contention (matching
`crates/ua-memory/src/save.rs:478-480`).

Two existing deviations in the tree predate this rule and are called out here so
new repositories do not copy them:

- `crates/ua-tools/src/families/tasks/write.rs:288` (`insert_task`) and
  `crates/ua-tools/src/families/tasks/comments.rs:280` call
  `ua_core::time::now()` directly instead of `Config.clock`.
- `crates/ua-store/src/graph.rs` (`GraphRepo` temporal write checks) reads
  `ua_core::time::now()` inside `ua-store` to enforce `valid_to <= now`.

### Tenant scoping, ledger exception, and enforcement

1. **Verified provenance of `org_id`.** Every `org_id` passed into a repository
   method comes strictly from the verified `Caller.org_id` (or
   `Caller::system_for` on verified callerless paths such as GitHub
   webhook/poll), never from tool arguments ([organization.md](organization.md)).
2. **Explicit `org_id` in every tenant query.** Every read and write method on a
   tenant-scoped aggregate takes `org_id: &str` (or a struct with a mandatory
   `org_id: String` field), binds `org_id` in every `SELECT`, `JOIN`, `UPDATE`,
   `DELETE`, and `INSERT`, and never defaults to `DEFAULT_ORG` silently. Any
   visibility or scope predicate runs inside the SQL query before `COUNT` or
   `LIMIT` (never post-filtered in Rust).
3. **Neutral cross-tenant misses.** Point lookups by `(org_id, id)` return
   `Ok(None)` when a row belongs to another organization, so callers map both
   absent rows and foreign-org rows to the same `not_found` error.
4. **Ledger `DEFAULT_ORG` exception (`ORG-EVENT-DEFAULT`).** Where a domain
   crate has no direct `rusqlite` dependency and records ledger events through a
   narrow write-trait helper (`OrgWrite::record` at `org.rs:505`,
   `GraphRepo::record_event` at `graph.rs:2450`), those helpers deliberately
   append with `EventInput::new(DEFAULT_ORG, ...)` as required by
   `crates/ua-core/tests/it/org_guard.rs` until `event_log` writes `hash_v = 2`
   (which hashes `org_id`). Callers carry tenant attribution in the payload and
   neutralized originator per `ORG-EVENT-DEFAULT`. This exception applies
   **only** to `event_log` appends until `hash_v = 2`, never to tenant-table
   queries.
5. **Enforcement model (convention + ratchets + isolation tests).**
   - `WriteTx<'_>` implements `Deref` and `DerefMut` to `rusqlite::Transaction<'_>`
     (`crates/ua-store/src/db.rs:556-567`), so the type system alone does not
     block callers outside `ua-store` from running raw SQL on `tx`.
   - Enforcement therefore rests on three layers together:
     1. the **raw-SQL ratchet** below (keeps SQL out of non-`ua-store` files),
     2. the existing **tenant-insert guard** in
        `crates/ua-tools/tests/it/org_classification.rs` (verifies every `INSERT`
        into a keyed tenant table names `org_id`), and
     3. a mandatory **two-organization isolation test** for every migrated
        repository (in the style of `crates/ua-tools/tests/*_tenant.rs`),
        proving reads, point lookups, idempotent replays, parent checks, and
        writes in organization B neither observe nor mutate organization A /
        `'default'`.
6. **Domain rules stay out of `ua-store`.** Domain crates and tool families own
   authorization (`ua_org::authz`), profile/policy checks, input validation, and
   ledger event semantics. `ua-store` repositories own SQL, row decoding,
   explicit `org_id` binding, safe `LIMIT` clamping, and SQLite error mapping.

## How schema parts and `tenant_part` fit

The named schema-part system (`crates/ua-store/src/schema.rs`) does not change
when aggregates move behind repository traits:

- **Immutable released parts.** Static `SchemaPart`s (`name`, `sql`) and
  `Procedure`s (`name`, `version`, `standalone`, `run`, `args`) are recorded in
  `schema_parts` by checksum (and generated procedure SQL in
  `schema_procedures`). A released part is never edited in place; schema changes
  ship as new parts with new names. `Db::open_with` continues to enforce `Fence`
  (refusing unknown newer parts unless `allow_newer` is set) and `ServeLock`
  (refusing migrations while another `ua serve` holds the database).
- **Retired parts.** A part of a removed feature stays registered, in its
  original position and with its released SQL, as `Part::retired_with(base)`
  (`crates/ua-tools/src/retired.rs`): it applies only to a database that
  already records `base`. A new database never gets its tables; an existing one
  keeps them, and the schema check still verifies them.
- **Procedure checksum caveat.** A `Procedure` checksum covers only `(name,
  version, args)`, **not** the Rust code of `run` (`schema.rs:93-120`). If a
  released `Procedure` is ever relocated into `ua-store`, its `name`, `version`,
  `args`, and `run` behavior must remain byte-identical so existing databases
  keep matching checksums and fresh databases produce the exact same schema and
  backfill semantics.
- **Tenancy procedures (`tenant_part`).** Each tenant-scoped table family
  continues to apply
  `ua_store::org::tenant_part("organization.v1.<crate>.<family>", &[tables])`
  after `organization.v1.store`. That procedure adds
  `org_id TEXT NOT NULL DEFAULT 'default'` (or backfills `NULL`s on columns that
  predate it) and installs the `<table>_org_exists` and `<table>_org_immutable`
  triggers. Born-tenant tables (such as `inbound_deliveries` in
  `ingress.inbound.v1`) declare `org_id TEXT NOT NULL` in their initial
  `SchemaPart` and still pair it with `tenant_part` for the triggers.
- **Zero-migration trait extraction.** Moving an aggregate's queries into
  `ua-store` requires no DDL change. The aggregate's existing `SchemaPart` and
  `tenant_part` `Procedure` either stay registered from their current crate or
  are re-exported from `ua-store` with identical `name`, `sql`, `version`, and
  `args`, preserving checksums and registration order.
- **New aggregates.** Any new aggregate added after this note lands declares its
  `SchemaPart` (born with `org_id TEXT NOT NULL`) and `tenant_part` alongside
  its repository module, and reaches SQLite only through its `Read`/`Write`
  traits from day one.

## What stays raw

Not every SQL statement in the workspace belongs behind a domain repository
trait. The following remain direct `rusqlite` SQL:

1. **Migrations and schema machinery inside `ua-store`.**
   - `ua_store::schema` (`schema_parts`, `schema_procedures`, `apply`,
     `unknown_parts`, `unrecorded_parts`),
   - `ua_store::org` schema procedures (`STORE_PART`, `tenant_part`,
     `pragma_table_info` / `sqlite_master` introspection), and
   - static `SchemaPart` SQL strings across crates (`SchemaPart` strings are not
     SQL-method call sites and run uncounted at database open; note that
     `SchemaPart` SQL is not mechanically restricted to DDL, so one-time DML
     backfills inside a `SchemaPart` are a reviewed exception).
2. **Existing and domain-checked `Procedure`s outside `ua-store`.**
   - Today `ua-tools` holds 11 released `Procedure`s (`github/mod.rs:110`,
     `slack.rs:233`, `web.rs:76`, `idempotency.rs:73`, `skill_registry.rs:209`,
     `tasks/goal_links.rs:385`, `tasks/graph.rs:74`,
     `governance/tenant_keys.rs:28`, `harness_config/tenant_keys.rs:44`,
     `managed_secrets/tenant_keys.rs:37`, `node_queue/tenant_keys.rs:63`).
   - Their SQL calls remain **counted in each file's raw-SQL baseline**, and a
     companion **`procedure_def`** ratchet counts every `Procedure {` literal
     outside `ua-store` while forbidding local `Procedure`-returning
     constructor functions (`fn`/`const fn` returning `Procedure`) outside
     `ua-store` (calls to `ua_store::org::tenant_part(` remain permitted). A
     new `Procedure` outside `ua-store` therefore cannot be introduced silently
     even if it writes through `MigrationGraph` or a helper rather than raw
     SQL.
   - Pure-SQL new `Procedure`s live in `ua-store` (or reuse `tenant_part`). A
     domain-checked migration that must call a domain crate `ua-store` cannot
     depend on (such as `tasks/graph.rs:74` `DEPENDS_ON_GRAPH_PART`, which calls
     `ua_graph` through `MigrationGraph`) is permitted only in an explicitly
     allowlisted file (matching how `crates/ua-graph/tests/it/update_guard.rs`
     fences `MigrationGraph`) and is tracked by `procedure_def`.
3. **The hash-chained event ledger and evidence store.**
   - `ua_store::ledger` (`event_log`, `append`, `append_surviving`, `verify`,
     `check_hash_form`) and
   - `ua_store::evidence` (`evidence_key`, `evidence_checkpoint`, checkpoint
     signing/verification and immutability triggers).
   The ledger depends on `BEGIN IMMEDIATE` serialization, monotonic ULID and
   sequence minting, canonical hash chaining, rollback-surviving event commits,
   and SQLite append-only triggers; keeping it directly in `ua-store` preserves
   byte-exact chain compatibility and the `hash_v` rollback fence.
4. **Database lifecycle, locking, and backup/restore.**
   - `ua_store::db` (WAL/pragma setup, `wal_checkpoint(TRUNCATE)`, reader pool,
     progress-handler deadlines),
   - `ua_store::backup` (`VACUUM INTO`, `PRAGMA quick_check`, schema-part
     compatibility checks), and
   - `ua_store::lock`.
5. **One-off Python hub importer (`ua-import`).**
   - `crates/ua-import` performs bulk table/column copying from legacy Python
     hub SQLite databases (`import_runs`, dynamic table map in `map.rs`,
     byte-exact ledger preservation). Its files remain tracked in the per-file
     ratchet baseline so raw SQL there cannot grow unreviewed, without forcing
     bulk import through per-row domain repositories.

## Raw-SQL ratchet

A source-level ratchet test (in the style of
`crates/ua-core/tests/it/authz_guard.rs` and
`crates/ua-ingress/tests/it/ingress_guard.rs`) enforces the boundary across every
workspace crate outside `ua-store`.

### What is scanned and what is excluded

- **Scope:** walks `crates/*/src/**/*.rs` for every workspace crate **except
  `ua-store`**.
- **Parser:** every file is parsed with `syn` 2 (a `ua-store`
  dev-dependency, features `full` and `visit`), so comments, strings,
  generics, and a top-level `<` inside call arguments never confuse the count.
  Macro invocation bodies (`format!`, `vec!`, `json!`, `tokio::select!`, ...)
  are parsed as expressions and scanned too. The workspace is scanned once per
  test binary and shared by the workspace checks. A file `syn` cannot
  parse fails the test with the file's path (fail closed); fix the file or the
  parse, never skip it.
- **Floor (old lexer, verbatim):** `tests/sql_guard/floor.rs` holds the
  ratchet scanner as it was at `ed87a81` (lines 200-2017 of that
  `sql_guard.rs`: tokenizer, `cfg(test)` handling, file walk, direct calls,
  helper detection and call counting, `ua-store` public SQL fns, `Procedure`
  literals and constructors) unchanged. `floor_region_is_ed87a81_verbatim`
  pins that region by SHA-256. An adapter outside the region re-derives each
  counted site's line from the floor's own tokens, and asserts on every run
  that its per-file totals equal the verbatim counts. The guard reports the
  union of both scanners for all three checks:
  - sites: per file, line and callee, the larger of the two counts (a site
    both see counts once). The callee is `direct` for a direct SQL call, else
    the helper's bare name (`.m`, `m!`, `m (fn pointer)` and `t (via a)` count
    as `m`, `m`, `m` and `t`), so a floor-only site never hides behind a
    different `syn`-only site on the same line;
  - helpers, `ua-store` public SQL fns and `Procedure` constructors: union;
  - `Procedure` literals: per file, the larger count.

  So no check counts less than the old lexer did, and every old-lexer
  over-count is a real baseline entry. `new_scanner_covers_old_lexer_floor`
  fails when the floor finds anything the `syn` scanner misses, except in code
  the `syn` scanner knows is test-only (a file it excludes, or an inline
  module opening with `#![cfg(test)]`, which the old lexer still counts). So
  a `syn` miss is always visible and is fixed in the `syn` scanner.
  `SQL_GUARD_SITES=1` labels floor-only sites `floor-only:` or `floor-only
  (test-only code):`. Known old-lexer over-counts the union keeps:
  - SQL in a file-level `#![cfg(test)]` file or a `mod m { #![cfg(test)] .. }`;
  - a zero-argument call to a block-local `fn` that shadows a helper's name.

  A floor-only entry of that second kind fails the coverage check, even on a
  line where `syn` counts another site; rename the local fn. Both scanners put
  a UFCS or `Batch::new` call on its method (or `Batch`) token's line, so a
  path split across lines counts once. A method call split before its `.`
  (`c` / `.execute(..)`) also lands on the method's line in both.
- **Test exclusion (inline and out-of-line):**
  - Inline `#[cfg(test)]` (and `#[cfg(all(test, ...))]`) items, statements,
    and expressions are skipped. An inner `#![cfg(test)]` (anywhere among the
    inner attributes) excludes its inline module, or that file only. A
    `mod.rs` with it does not exclude its directory, since a `#[path]`
    attribute elsewhere may still reach files there. Files
    whose entire test body is an inner `#[cfg(test)]` module (such as
    `crates/ua-tools/src/families/github/org_automation_tests.rs`, declared as
    plain `mod org_automation_tests;` at `github/mod.rs:45`) therefore count
    nothing.
  - Out-of-line test modules declared as `#[cfg(test)] mod <name>;` — including
    `#[cfg(test)] #[path = "..."] mod <name>;` — (for example
    `crates/ua-ingress/src/inbound/tests.rs` from `inbound.rs:469` and
    `crates/ua-ingress/src/outbound/tests.rs` from `outbound.rs:938`) are
    resolved from their parent module declarations (`#[path = "..."]` relative
    to the parent directory, or `<dir>/<name>.rs`, `<dir>/<name>/mod.rs`, and
    `<dir>/<stem>/<name>.rs` for non-`lib.rs`/`mod.rs` parents) and excluded
    before scanning, so test files are never counted as production code and
    filename heuristics are not relied on.

### What is counted (closing dynamic and wrapper bypasses)

Counting only SQL string literals passed directly to `prepare`/`execute`/
`query_row` would miss roughly a quarter of existing sites (`format!` SQL, SQL
bound in `let`/`const`, wrapper helpers such as `platform.rs:613` `org_row`,
`execute_batch`, `prepare_cached`, `query_row_and_then`, and `include_str!`),
and would let a caller *lower* the baseline simply by hoisting a literal into a
`let`.

Likewise, restricting the scan to files that mention `rusqlite`/`Connection`/
`WriteTx`/`Transaction` would miss production SQL inside `read_async` closures
whose parameter type is inferred (today: `governance/worktrees.rs:310,320`,
`audit/triage.rs:150`, `ua-server/src/events.rs:625`, and
`ua-server/src/ui/activity.rs:155`). Every `.execute(`/`.prepare(`/
`.query_row(` call outside `ua-store` today is SQL; no non-SQL receiver exists
in the tree.

The ratchet therefore scans **every** non-test source file outside `ua-store`
(with no SQLite-import filter; an explicit per-site allowlist is added only if
a genuine non-SQL receiver ever enters the workspace) and enforces three checks:

1. **Every call to a SQL-taking `rusqlite` method regardless of argument
   shape** — `prepare`, `prepare_cached`, `prepare_with_flags`, `execute`,
   `execute_batch`, `query_row`, `query_row_and_then`, `query_one`, and
   `Batch::new` — in both method-call form (`.execute(...)`) and path-style
   UFCS form (`Connection::execute(&c, ...)`, `Transaction::execute(...)`,
   and the qualified-self forms `<Connection>::execute(&c, ...)` and
   `<Connection as Trait>::execute(&c, ...)`), whether passed a literal,
   `format!`, `let`, `const`, a helper parameter, or `include_str!`. Any `Type::sql_method` path used as a value is a fn
   pointer to one of these methods and counts too: each call through a local
   alias (`let f = Connection::execute; f(c, ..)`) counts once, and an
   uncalled alias or a bare reference (`apply(WriteTx::prepare)`) counts once.
   A called path whose arity does not match a SQL method
   (`engine::execute(a, b, c, d)`, prepared `Statement::execute(&mut s, p)`)
   is not counted.
2. **No new SQL-taking helpers anywhere in the workspace (defined by
   behaviour), and calls to frozen helpers count as SQL calls.** A wrapper
   function, trait method, or closure that forwards SQL text or SQL fragments
   into a SQL call would otherwise be counted only once in its own body while
   hiding every new caller. Matching only on parameter names such as `sql`
   would miss `stmt` parameters passed to `execute_batch`, `filter`/`table`
   fragments interpolated into `format!`, and SQL-taking closures. The guard
   therefore defines a SQL-taking helper **by behaviour**:
   - **Behaviour rule:** any function, trait method, or closure outside
     `ua-store` (and any `pub fn` or public trait method inside `ua-store`
     outside `schema.rs`) whose parameter, of **any type**, reaches the SQL
     argument of a counted SQL method, or of a local helper's SQL-taking
     parameter: directly, through `let`/assignment, through string building
     (`push_str`, `push`, `+=`, `extend`, `insert_str`, `clone_from`,
     `replace_range`, `write!`, or a `&mut String` that another fn fills, see
     below), through `format!`, through a field (`q.0` of a newtype, `filter.sql`,
     `map.source`), or through `impl Display` / generic `T: AsRef<str>`
     formatting. Struct-literal laundering is followed: `let w = Wrap { sql: q }`
     taints `w.sql`, and a whole use of `w` (`w.render()`, `format!("{w}")`) is
     tainted. Two kinds of parameter are not traced because they cannot carry
     caller-chosen SQL text, and both are matched by **resolved type**, not by
     name:
     - the real database and runtime handles: `rusqlite::{Connection,
       Transaction, Savepoint}`, `ua_store::{Db, WriteTx}`,
       `ua_tools::{Hub, ToolCtx, Registry}`, and `ua_server::AppState`, when
       the type is written with such a path, or is imported by a `use` that
       resolves to one (`crate::`, `self::`, `super::`, and module-relative
       paths are resolved from the file's module), or appears in the file
       that defines it;
     - `bool` and numeric primitives (a clamped `LIMIT {n}`).

     A generic parameter named like a handle (`Db: AsRef<str>`), a same-named
     local `struct`/`type`, a glob-imported name, and a look-alike from
     another path are all traced. So is a parameter of every other type, which
     makes "any type" literal apart from these two exclusions. Local type
     names are collected file-wide, so a same-named type anywhere in the file
     (even in a nested `mod`) disables the exclusion for the whole file, as
     does a path through a local module (`mod rusqlite { .. }`): conservative,
     an over-count and never a miss.

     **Return summaries.** For each local fn the scanner records which
     parameter reaches which returned value (tuple slot or struct field) or
     `&mut` parameter, and uses that instead of "any tainted argument taints
     the result". The keys are:
     - `Type::method` (and `Type::f` for an associated fn) for an inherent
       `impl T`, where `Type` is the type's last path segment. A method
       summary is used only when the receiver's type is known: a parameter's
       declared type, a local's annotated or inferred type, `self`, or a chain
       of known constructors and methods.
     - `<T as Trait>::method` for a trait-impl method and `<_ as Trait>::method`
       for a trait's default method. No receiver lookup produces either key,
       so neither ever vouches for a method call: an inherent `String::as_str`
       wins at runtime over `impl Lit for String { fn as_str }`, and an impl
       may override a default that another default calls as `self.m()`.
     - The bare name for a free fn. Each file's fns form a layer over the
       crate-wide pre-pass, and a key the file defines replaces the crate
       summary. A key that a fn nested in an inline `mod` or a block shares
       with any other definition (top level or crate-wide) is unknown in that
       file, since the call resolves by scope.
     - The crate-wide pre-pass holds only non-private callables; same-named
       ones in different modules share a key and are merged (a parameter that
       reaches the result in either counts).

     A local's type is unknown (so no summary applies and any tainted input
     taints the result) when it is rebound by a pattern (`if let`,
     `while let`, `let`-`else`, a destructuring `let`, a `match` arm, a `for`
     pattern, a closure parameter) or bound to conflicting types anywhere in
     the fn; bindings inside macro arguments are not seen. `clamp` and `min`
     never clear taint on a receiver whose type is known text (`str`,
     `String`, `Cow`) or generic. On any other receiver they clear it only
     with numeric bounds: a literal or cast, a local whose known type is
     numeric, a path whose first segment is spelled like a numeric primitive
     (`i64::MAX`), or a `const`/`static` whose declared type is spelled like
     one, in the file itself or at the module path a `use` names. A name the
     file declares as non-numeric is never numeric, and a glob import never
     makes one.

     **Known limits of these rules, covered by the floor** (the old lexer
     counts each, so the union does; each has a self-test):
     - F2: a private fn of a parent module, called from a child file, is not
       in the crate-wide pre-pass, so the call can take an unrelated
       crate-visible fn's summary (and likewise a private type's methods).
     - F3: primitive names are matched by spelling, so a local
       `mod i128 { const LIM: &str }` or `type usize = &str` can pass as
       numeric on a receiver of unknown type.
     - F4: a binding inside macro arguments (`vec![|lo| ..]`) keeps the outer
       type on a receiver of unknown type.

     F1 (a nested-scope call taking a top-level summary) and F5 (a trait
     default vouching for `self.m()`) are fixed as described above; the
     text-receiver rule closes F3 and F4 for every string-typed receiver.

     **`&mut` out-parameters.** A local callee's summary says which
     parameters it writes into which `&mut` parameter; an unknown callee is
     assumed to write any tainted input (including another `&mut` argument,
     as in `mem::swap`) into every `&mut` argument. A `&mut` parameter passed
     on by value, and a `let r = &mut s` alias, count as `&mut` arguments.
     The rule follows data, not control flow. A parameter that only selects
     between SQL literals, or is only bound as a parameter value, does not
     make a helper. Struct fields and tuple slots are tracked separately, so
     `for (col, v) in fields` that puts `col` in the text and binds `v` is a
     helper for its column slot only. A caller that passes a parameter only as
     a bound value (`fields.push(("name", v))`) is not one. SQL calls, helper
     calls, and returns are checked where they occur, so a call inside a
     `for` loop or an `if let` sees the bindings in scope at that point.
     Representative shapes in today's tree (illustrations only, not a
     hand-maintained list) include:
     - direct SQL wrappers (`platform.rs:613` `org_row`,
       `continuity/queue.rs:352` `task_rows`),
     - `stmt` parameters passed into `execute_batch` (`idempotency.rs:132`
       `run`, `skill_registry.rs:321` `step`),
     - `filter`/`table` fragments interpolated into SQL
       (`dispatch/mod.rs:228` `runs_where`, `export.rs:636` `for_each_row`),
     - struct parameters whose fields are SQL text or identifiers
       (`ua-memory` `note.rs` `fetch_many` with `filter.sql`, `ua-import`
       `copy_table` with `map.source`/`plan.cols`, `dispatch/mod.rs`
       `transition` with the column names in `edge.sets`), and
     - SQL-taking closures (`agents.rs:918` `count_by`).
   - **`macro_rules!` wrappers:** any `macro_rules!` whose body makes a
     counted SQL call (found by parsing each arm with `syn` after substituting
     its `$metavariables`) is a SQL-taking helper, and every invocation counts
     once in the invoking file. As in the old lexer, what a macro body
     contains also counts once at the definition: its SQL calls, its helper
     calls, and the fns and closures it defines, which are callables like any
     other (so a macro generating a SQL-taking `fn` makes that fn a helper, or
     in `ua-store` a public SQL fn whether or not the macro is exported). A
     crate-local macro is in scope for its whole crate. In `ua-store`, a
     `#[macro_export]` macro is a public SQL helper (see below) and its
     invocations anywhere outside `ua-store` count. A macro whose body calls an
     in-scope SQL-taking helper or helper macro (`task_rows($c, $s, [])`) is
     promoted to a helper as well, to a fixed point. A macro whose body builds a
     `Procedure { .. }` literal is a forbidden local constructor (check 3).
   - **Scanner-generated frozen inventory:** step (b)'s scanner **generates**
     the complete inventory of existing SQL-taking helpers outside `ua-store`
     keyed by `(crate, relative_path, name)` and commits it as the frozen
     baseline. Any helper not in that baseline fails the test (and removing a
     helper requires dropping it from the baseline). No public SQL-taking
     function, public trait method, or `#[macro_export]` macro is allowed in
     `ua-store` outside `schema.rs`, with one frozen exception
     (`FROZEN_UA_STORE_PUB_SQL_FNS`): `ua_store::ledger::query_filtered`, whose
     `predicate: &'static str` is a code-defined WHERE expression (its one
     caller outside `ua-store` is `ua-tools` `events.rs`, passing the
     `VISIBLE_EVENT` constant). Each call to it outside `ua-store` counts as a
     SQL call, and no second such function may be added.
   - **Caller counting:** every call site to a frozen helper counts as a SQL
     call in its caller's own per-file baseline (for example `merged.rs:185`
     calling `task_rows`, and each `org_row(...)` call in `platform.rs`), so
     adding a caller through an existing wrapper raises that file's count
     immediately. A free fn the calling file declares with the same name
     shadows an imported helper only in the scope that declares it: the
     file's top level, a block, or an inline `mod` (whose own fns shadow only
     calls inside it).
     A renamed import (`use .. task_rows as tr`) counts under its local name.
   - **Known limits** (neither the old lexer nor this scanner follows them):
     - Helper detection follows calls to helpers defined in the same file. A
       function that passes caller text to a helper in another file is not
       itself flagged as a helper; its call to that helper still counts in
       its own file.
     - String building through a closure that captures the buffer
       (`let mut f = |x| s.push_str(x); f(t)`), or through a user macro whose
       body mutates an argument (`app!(s, t)` expanding to `s.push_str(t)`).
     - A `macro_rules!` defined where a helper is not in scope but invoked
       where it is (macro bodies resolve at the call site); it is promoted
       only when the helper is visible from the defining file.
     - `ToolCtx` (and its `caller` identity) is a runtime handle and is not
       traced, though `caller` fields are caller-supplied identity text.
3. **Ratcheted `procedure_def` count outside `ua-store`.** Counts every
   `Procedure {` literal outside `ua-store` against a per-file
   allowlist/baseline, and forbids local `Procedure`-returning constructor
   functions (`fn` / `const fn` returning `Procedure`) outside `ua-store` so
   multiple procedures cannot hide behind one local constructor (calls to
   `ua_store::org::tenant_part(` remain allowed). Literals inside any macro's
   tokens (`vec![..]`, `thread_local!`, item macros, `macro_rules!` bodies)
   are counted by the old lexer's token rule, constructors are found in a
   macro's parsed pieces and in `macro_rules!` arm bodies, and the floor's
   verbatim counts are unioned in.

### Granularity and drift rule

- **Per-file baseline `(crate, relative_path, count)`.** Granularity is per
  file, not per crate. A per-crate sum over `ua-tools` (~950 sites) would allow
  a PR to remove 5 statements in one family while silently adding 5 raw
  statements in another. Per-file baselines catch any increase in any single
  file, and any file absent from `BASELINE` has an implicit baseline of `0`.
- **Exact match, ratchet down only.** A file above its baseline fails (route
  new queries through `ua-store` instead). A file below its baseline also fails
  with a message instructing the author to lower `BASELINE` in the same PR. The
  baseline only ever moves down.
- **File renames and splits.** A pure refactor that renames or splits an
  existing file may re-key its `(crate, relative_path, count)` entries (removing
  the old path) **only if the crate's total count does not increase**.
- **Self-test requirements.** Unit tests in the ratchet test verify:
  - drift reporting in **both directions** (above baseline and below baseline),
  - detection of every call form: literal, `format!`, `let`, `const`,
    `execute_batch`, `prepare_cached`, `prepare_with_flags`,
    `query_row_and_then`, `query_one`, `Batch::new`, path-style
    `Connection::execute(&c, ...)`, and calls inside an inferred-type closure
    that never mentions `rusqlite`/`Connection`/`WriteTx`,
  - behaviour-based detection of SQL-taking helpers across all shapes — direct
    `sql` wrapper, `stmt` into `execute_batch`, `filter` and `table` fragments
    interpolated via `format!`, a SQL-taking closure, a `Connection` trait
    method, and a `pub fn` in `ua-store` — plus counting of calls through a
    frozen helper wrapper,
  - detection of a new `Procedure {` literal, a local `const fn -> Procedure`
    constructor, and a `Procedure`-building `macro_rules!` outside `ua-store`
    (while allowing `tenant_part(` calls),
  - non-counting of comments, inline `#[cfg(test)]` items, inner
    `#![cfg(test)]` files and inline modules, and out-of-line
    `#[cfg(test)] mod ...;` / `#[cfg(test)] #[path = "..."] mod ...;` files,
  - `macro_rules!` wrappers inside and outside `ua-store` (every invocation
    counts, including a fixed-SQL body and callers of a `#[macro_export]`ed
    `ua-store` macro),
  - any-type parameters: newtype, `impl Display`, generic, struct field,
    struct-literal laundering (field and whole use), SQL text in a later
    tuple slot, and a SQL call inside a loop over a tuple parameter, with
    bound-only, numeric, and bound-slot callers as controls,
  - fn pointers to any `Type::sql_method` path (alias, uncalled alias, bare
    reference) and to a helper, but not a called path with a non-SQL arity,
  - qualified-self UFCS calls and a UFCS-form helper's SQL argument,
  - a nested `fn` that shadows an imported helper only in its own scope,
  - a `macro_rules!` wrapping a helper (and one wrapping that macro),
  - runtime-handle exclusion by resolved type (generic, local struct, `type`
    alias, and returned look-alike are traced; real handles are not),
  - method summaries that need the receiver type (`String::as_str` next to
    a local `as_str`, or next to `impl Trait for String { fn as_str }`), and
    `clamp`/`min` on text,
  - numeric consts resolved per file (a same-named numeric const elsewhere
    does not count), pattern-rebound locals losing their type, and a nested
    fn not shadowing an imported fn's return summary,
  - `&mut` out-parameters through an unknown callee, a forwarded `&mut`
    parameter, a `let r = &mut s` alias, `mem::swap`, and `clone_from`,
  - a local `mod rusqlite` and a nested same-named type not taken for the
    real handles, and a renamed helper import,
  - a nested-scope call never using an outer fn's or method's summary (F1),
    a trait default never vouching for `self.m()` (F5), `clamp`/`min` on a
    text or generic receiver staying tainted (F3, F4), and bounds rebound by
    a match arm, a closure parameter or a destructuring `let`,
  - the floor: the union counts an old-lexer-only site and helper once (F2),
    and the coverage check names them,
  - string building through `+=`, `extend`, `insert_str` and a `&mut`
    out-parameter, and an inline struct literal passed to a helper or into
    a SQL argument,
  - `cfg(any(test, ..))` and `cfg(not(test))` code counted, and
  - a top-level `<` inside call arguments.

  Each of these tests fails when its fix is reverted (mutation checked for
  #2833 and its review).
- **Reviewing a count.** `cargo test -p ua-store --test it
  sql_guard::print_generated_baselines -- --ignored --nocapture` regenerates every
  baseline, and with `SQL_GUARD_SITES=1` it also lists each counted site as
  `crate/path:line` with what was counted (direct call, helper call, fn
  pointer).

### Relationship to the `rusqlite` authorizer hook (`docs/memory.md`)

[memory.md](memory.md) (§3, "Enforcement is in the SQL, on every path")
observes that static scans cannot inspect dynamically constructed SQL strings
and proposes a runtime `rusqlite` authorizer hook denying reads of `memory`,
`memory_*`, and `memory_fts` outside `MemoryRepo` and an explicit allowlist
(migrations, `ua-import`, operator-only migration manifest).

The two controls operate at different layers and complement each other:

- The **raw-SQL ratchet** is a **build/test-time ceiling** across every crate
  outside `ua-store`: it prevents raw SQL call counts (whether static or
  dynamic) and SQL-taking helpers from increasing anywhere outside `ua-store`
  while individual aggregates are migrated behind `ua-store` traits in follow-up
  PRs. It does not by itself eliminate existing sites or inspect which table a
  dynamic SQL string touches.
- The **`rusqlite` authorizer hook** is a **runtime defense-in-depth gate** for
  high-sensitivity tables with row-level visibility (`memory*`), enforcing at
  execution time which tables a prepared statement may touch even if a dynamic
  query or missed call site exists.

## Label-key ratchet

Slice I2 of the identity migration ([identity-migration.md](identity-migration.md),
§3): SQL that keys on a principal's label may only go away, because gate 1
moves every such key to an immutable id. The raw-SQL ratchet above bounds where
SQL may appear; this one bounds what it keys on. It adds no schema.

`crates/ua-store/tests/it/label_key_guard.rs` reuses the raw-SQL ratchet's
scanning approach: every `crates/*/src/**/*.rs` file, `ua-store` included, is
parsed with `syn` (a parse failure fails the test), `#[cfg(test)]` code and
test-only files are skipped by the same rules, and attributes and comments
(so doc comments) are never read. Every string literal is read, including
literals inside macro invocations, and the SQL in it is tokenized. Per file it
counts three categories:

| Category | Counts |
|---|---|
| `label_predicate` | a predicate on a column of `LABEL_COLUMNS` |
| `attribution_predicate` | the same on a column of `ATTRIBUTION_COLUMNS` |
| `caller_label_bind` | `caller.label` written straight into a `params!` or `named_params!` list |

`LABEL_COLUMNS` holds the design's §1.4 column set: `label`, `agent`,
`agent_label`, `node`, `from_agent`, `to_agent`, `requested_by`,
`resolved_by`, `claimed_by`, `owner`, `recipient`, `sender`, `identity`,
`subject` and `target`. `ATTRIBUTION_COLUMNS` holds the names of the §1.3
attribution columns that are not in that set (`actor`, `author`, `caller`,
`originator`, `created_by` and the other `_by` columns). The design keeps
those columns as recorded names, so none may become a lookup key.

A predicate is the column, optionally qualified (`t.col`), quoted (`"col"`),
case-folded (`lower(col)`) or `COLLATE`d, compared with a bound value:
`= ?`, `== ?1`, `IS :name`, `= {fmt}`, `= lower(..)`. A predicate is also
`[NOT] IN (..)`, or the reversed form `? = col`. An assignment in an
`UPDATE .. SET` list (`SET resolved_by = ?5`) writes a label but does not key
on one, so it is not counted. A column compared with another column
(`ON n.agent = a.label`, a trigger's `label = NEW.agent`) is not counted
either. `{:?}` and `is {}` in a message are prose, not SQL.

The counts are checked in at `crates/ua-store/tests/label_key_guard/baseline.txt`
(`category crate/path count`; a missing line is 0). At `347f8e0` they are 183
label predicates in 40 files, 19 attribution predicates in 15 files, and 18
`caller.label` binds in 9 files. The design's §1.4 grep reports 194 label
predicates. That grep counts 12 `SET` assignments as predicates (5 in
`harness_config/mod.rs`, 2 in `plans.rs`, and 1 each in `approvals.rs`,
`dispatch/tools.rs`, `nodes.rs`, `relay/mod.rs` and `tasks/write.rs`). It
also leaves out the tree's one `IN (..)` predicate,
`node IN (SELECT ..)` at `harness_config/mod.rs:1350`. That gives
194 - 12 + 1 = 183.

- **Rise:** a file above its baseline, or a file missing from it with a
  nonzero count, fails. The failure lists the file's sites. Remove the new
  predicate: resolve the principal once and key by its id. Never raise the
  baseline or add a line to it.
- **Fall:** a count below the baseline passes and prints a notice (visible
  with `--nocapture`). Lower the count in `baseline.txt` in the same change.
  The Phase C slices of the identity migration lower it subsystem by
  subsystem.
- **Vacuity:** before comparing, the guard fails when the scan found no
  files, missed one of `HOT_FILES` (`harness_config/mod.rs`, `nodes.rs`,
  `governance/lifecycle.rs` under `ua-tools/src/families/`), or measured 0
  for a baseline entry. A wrong workspace root therefore fails instead of
  reading every count as "fell to 0". When a file's last predicate is really
  removed, delete its line in the same change. When a hot file moves, update
  `HOT_FILES`.
- **Reviewing:** `cargo test -p ua-store --test it label_key_guard::print_measured
  -- --ignored --nocapture` prints the measured counts in the baseline format.
  With `LABEL_KEY_GUARD_SITES=1` it also prints every site as
  `crate/path:line`. Copy only the lines that went down.

The guard's doc comment holds the counting rule in full: the token pattern
for a predicate and the explicit exclusion of `SET` assignments. Change the
rule and that comment together.

Known limits: the ratchet does not see a column name supplied by a `format!`
argument (`format!("{col} = ?")`), or SQL split between the column and its
operator across `concat!` pieces. `caller_label_bind` is a speed bump, not a
guarantee: `let me = &caller.label; params![me]` binds the same label and is
not counted. The predicate counts are the load-bearing ones.

## Pilot aggregate: `task_comments`

The first aggregate migrated behind a `ua-store` trait pair (step (c)) is
**`task_comments` and `task_comment_threads`**.

(`inbound_deliveries` was considered and set aside for the pilot:
`ua_ingress::inbound` is already an isolated, typed, org-scoped module inside
`ua-ingress`, and moving it into `ua-store` would pull ingress-domain types
such as `Claim`, `Sight`, `Settle`, and `Stale` downward into `ua-store`.)

### Call-site inventory and expected baseline drop

| File | Current SQL sites | Plan in pilot PR (c) | Baseline change |
|---|---:|---|---:|
| `crates/ua-tools/src/families/tasks/comments.rs` | 8 (`:143`, `:152`, `:156`, `:257`, `:270`, `:281`, `:287`, `:292`) | Move all 8 queries behind `ua_store::task_comments::{TaskCommentsRead, TaskCommentsWrite, SqliteTaskComments}` and drop `rusqlite` from `comments.rs` | `8 → 0` (`-8`) |
| `crates/ua-tools/src/families/platform.rs` | 1 `org_row` call at `:744` (`org_row` itself at `:613` serves 6 other kinds) | Route `"comment"` at `:744` through `SqliteTaskComments::new(c).get_task_comment(&caller.org_id, comment_id)` | `-1` (removes the counted `org_row` call at `:744`; `:613` stays until the other 6 kinds migrate) |
| `crates/ua-tools/src/families/continuity/queue.rs` | 1 cross-table join at `:371-375` (`tasks t LEFT JOIN task_comment_threads c`) | **Keep in place** in pilot PR (c): this is a `tasks` / continuity staleness read (`active_rows`) that joins `tasks` with `task_comment_threads.updated_at`. Keeping it avoids N+1 queries and respects the scope fence (no `tasks` rewrite in the pilot). When `tasks` moves to `ua-store`, `active_rows` either stays a single join inside `ua-store` or uses a batched `task_comment_thread_updated_at` read. | `0` |

Total ratchet baseline drop in step (c): **`-9`** (`-8` in `comments.rs`
dropping it to `0`, plus `-1` in `platform.rs` for the removed `org_row` call),
with zero schema changes and a two-organization isolation test pinning
`TaskCommentsRead` / `TaskCommentsWrite` directly in `ua-store`.

### Pinned JSON response shape (`SELECT *` compatibility)

Today both `comments.rs:125-137` (`public`) and `platform.rs:744-748` read
`task_comments` with `SELECT *` via `row_object` / `row_map`, remove `org_id`,
and decode `mentions` and `refs`. Moving to explicit typed columns in
`TaskCommentRow` (`id`, `org_id`, `task_id`, `parent_comment_id`, `author`,
`body`, `mentions_json`, `refs_json`, `idempotency_key`, `thread_revision`,
`created_at` — matching `tasks.comments.v1` at `tasks/mod.rs:58-69` plus
`organization.v1.tools.tasks`) must preserve both exact public JSON shapes —
including their current handling of malformed JSON in `mentions`/`refs` (neither
column has a `json_valid` `CHECK` constraint):

- **`task_comment` (`append`, `get`, `list`)** emits the 10 non-`org_id` fields
  (`id`, `task_id`, `parent_comment_id`, `author`, `body`, `mentions` as JSON
  array, `refs` as JSON object, `idempotency_key`, `thread_revision`,
  `created_at`) plus the derived `participants` array (`[author, ...mentions]`).
  If `mentions` or `refs` holds invalid JSON, `comments.rs:128-132` falls back
  to `[]` / `{}`.
- **`platform_object_get(kind = "comment")`** emits the same 10 non-`org_id`
  fields with `mentions` and `refs` decoded (and without `participants`). If
  `mentions` or `refs` holds invalid JSON, `platform.rs:601-608` (`decode`)
  leaves the raw string untouched.

Step (c) will add a test pinning every key and type of both JSON outputs — for
both valid JSON and invalid JSON in `mentions`/`refs` — against the
pre-migration `SELECT *` shape.

## Known multi-path aggregate tracked separately: `tasks`

`tasks` currently has multiple write paths and is explicitly **out of scope**
for steps (a)–(c) of this storage refactor; its kernel seams are tracked as
separate follow-up PRs after the raw-SQL ratchet lands:

- **Direct task inserts bypassing `tasks::insert_task`:** despite
  `crates/ua-tools/src/families/tasks/write.rs:272` stating "Every task
  creation goes through here" (which is used by `tasks/write.rs:212`,
  `continuity/conversation.rs:295`, `governance/proposals.rs:688`, and
  `audit/triage.rs:185`), `crates/ua-tools/src/families/routines.rs:338-359`
  and `crates/ua-tools/src/families/delegation.rs:703-738` still execute raw
  `INSERT INTO tasks` statements directly.
- **Missing `expected_ownership_generation` fence on `task_update`:**
  `UpdateArgs` (`crates/ua-tools/src/families/tasks/write.rs:46-93`) supports
  `expected_project` and `expected_updated_at` (`:520-527`), and `task_update`
  already increments `ownership_generation` on ownership changes (`:423`,
  `:727`, `:733`), but callers cannot yet guard an update with
  `expected_ownership_generation`.

Closing those two seams first ensures that when `tasks` later moves behind a
`ua-store` repository trait, every task creation and fenced update already
flows through one write path.

## Related documents

- [Technology stack](stack.md) — SQLite WAL pool, named schema parts, and
  storage decisions.
- [Organization](organization.md) — `organization.v1.store`, `tenant_part`,
  `Caller.org_id` provenance, and per-family tenancy rules.
- [Graph](graph.md) — `GraphRead` / `GraphRepo` / `MigrationGraph` storage
  invariants and deadline progress handlers.
- [Memory](memory.md) — `Config.clock` write timestamps and the planned
  `rusqlite` authorizer hook for row-level visibility.
- [Ingress](ingress.md) — `inbound_deliveries` lifecycle and `ingress_guard`.
- [Operations](operations.md) — backup/restore, `Fence`, and `ServeLock`.
