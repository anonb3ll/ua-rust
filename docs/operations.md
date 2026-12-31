# Operations guide

This guide covers bootstrapping, health checking, backing up, restoring, and
running `ua` in production, the release step that folds the changelog
fragments (section 10), and publishing a release (section 11). All deployment files under `deploy/` are
ready-to-adapt templates using placeholder paths and identities.

Run every hub administrative command (`ua init`, `ua doctor`, `ua backup`,
`ua restore`, `ua serve`, `ua evidence`, `ua org`) **as the dedicated hub OS user**
(never directly as root via bare `sudo`, which creates root-owned files in
`$UA_HOME`). Commands check that the effective UID matches the owner of
`$UA_HOME`.

## 1. Initialize a hub (`ua init`)

`ua init` creates an owner-only (`0700` on Unix) home directory, writes a
commented `config.toml` (`0600`) that validates cleanly with `Config::load_from`,
optionally writes and validates a starter `policy.yaml`, detects coding-agent
CLIs available on `PATH`, and prints ready-to-paste MCP snippets:

```sh
ua init --home /var/lib/ua-rust --with-policy --agent builder-1
```

Any command that creates the home first (`ua serve`, `ua call`, ...) creates
it `0700` too, with the database (and SQLite's `-wal` and `-shm` files)
`0600`. On a home that already exists, `ua init` and `ua serve` remove group
and other access from the home, a config file inside it and the database
files, and print or log each change; `ua doctor` reports what is still wider.

Options:

- `--home <PATH>`: target `$UA_HOME` directory (defaults to `$UA_HOME`, else
  `~/.ua-rust`).
- `--workspace <PATH>`: confined workspace root for `fs_*`, `run_cmd`, and
  `git_*` (defaults to `<home>-workspace`, a sibling of the home directory:
  `/var/lib/ua-rust` gives `/var/lib/ua-rust-workspace`). It is never placed
  inside `$UA_HOME`. **Changed:** it used to default to `<home>/workspace`.
  A hub whose `config.toml` still says so fails `ua doctor`'s
  `workspace_location` check: move the directory and update `workspace`.
- `--operator <LABEL>`: initial human identity recorded in `human_identities`
  and `[profiles]` (`operator` by default). The allow-list `operator` profile
  permits governed human-only agent token management (`agent_token_issue`,
  `agent_token_rotate`, `agent_token_revoke`, `agent_token_list`), approvals,
  and secrets without directly granting agent execution tools (`fs_*`, `run_cmd`, `git_*`). Note
  that minting a bearer token for an agent identity can still authenticate as
  that agent and reach its configured profile's tools; `agent_token_issue` and
  `agent_token_rotate` refuse configured human labels.
- `--agent <LABEL>`: issue an initial bearer token in the same setup step
  (minted and committed **before** writing `config.toml`/`policy.yaml` so a
  refused human TTY check or lock leaves existing config untouched; raw token
  is printed once).
- `--with-policy`: write and enable a starter `policy.yaml` alongside
  `config.toml`.
- `--force`: save timestamped `0600` `.bak` backups of any existing
  `config.toml`/`policy.yaml` before replacing them (symbolic links are always
  refused).
- `--json`: emit machine-readable setup output.

## 2. Preflight & diagnostics (`ua doctor`)

`ua doctor` runs read-only checks without creating a missing database, running
migrations, or taking a write lock on the SQLite writer:

```sh
ua doctor
ua doctor --json
ua doctor --strict                     # also fail on warnings (except exec_posture and sandbox_*)
ua doctor --strict --allow-non-loopback # allow 0.0.0.0 bind when enforce_auth=true (e.g. Docker)
```

Checks performed:

1. `owner`: confirms effective UID owns `$UA_HOME` on Unix (prevents mixed root/service-user state).
2. `config`: loads effective config layers (`$UA_CONFIG` / `$UA_HOME/config.toml` + `UA_*` env).
3. `permissions`: verifies `$UA_HOME`, active config file, and `ua.db` are owner-only (`mode & 0o077 == 0` on Unix; `0644` warns).
4. `auth_lockout`: ensures `enforce_auth = true` has at least one static or active database token, and fails when `enforce_auth = false` while `orgs` holds any organization other than `default` (active or suspended) or is unreadable.
5. `origin_security`: checks loopback bind (unless `--allow-non-loopback` with auth enforced), `insecure_origin_warning`, refuses non-loopback binds with `enforce_auth = false`, and fails even on loopback when `enforce_auth = false` and a second organization exists (active or suspended) or `orgs` is unreadable.
6. `trusted_proxies`: warns when `trusted_proxies` admits a loopback address (then any local process can set `X-Forwarded-*` and choose its forwarded identity; see [auth.md](auth.md#forwarded-headers)).
7. `hub_port_hold`: with a loopback `bind`, connects (no data sent) to the configured address and to the other loopback family of its port. Fails when nothing answers on the configured address (the hub is not running) but something answers on the other one: another process holds an address `localhost` resolves to (see [Holding the hub port](#holding-the-hub-port)). Also fails when `systemctl` reports `ua-hub.socket` installed or enabled but not active (skipped without `systemctl`). Warns when the hub answers on one family only, when `bind_all_loopback = false`, and when `ua-hub.service` is installed without `ua-hub.socket` (the port is then free across restarts). On Linux it looks for the units in the system and user unit directories; it cannot see a launchd job's `Sockets`.
8. `socket_dirs`: with `[sockets] dir` set, checks the shared root (traversable, not writable by group or others, owned by the hub or root) and each enabled listener's directory (`<dir>/<name>`): it must exist, be owned by the hub's uid, carry no other-user bits, and for `node`, `runs`, `operator` and `client` be mode `2750` with the listener's group and no group-write (a group-writable directory lets a member replace the socket). A symlinked root or directory is refused, not followed. Fails when a directory is missing or reachable by others, when a group listener's directory gives its group no access; warns when `dir` is set but no listener has a policy (startup opens none). Passes with no sockets configured; `mcp` is not checked because its listener stays closed until the peer cgroup check exists.
9. `cargo_config`: runs `cargo_config_warning` across configured workspace roots.
10. `policy_file`: validates the fail-closed YAML policy via `policy::load`.
11. `workspace_location`: fails when the workspace (or an `agent_workspaces` root) is inside `$UA_HOME` or contains it, comparing resolved paths where they exist and lexical paths otherwise; warns when a non-empty old default `<home>/workspace` remains while the workspace is elsewhere. `ua serve` logs the same finding at startup.
12. `tailscale_exposure`: when `tailscale` is on `PATH`, runs `tailscale serve status --json` and `tailscale debug prefs` (read-only, 3-second timeout, no stdin, only `PATH` and `HOME` in the environment). Fails when Funnel is on for a serve entry (web proxy or TCP forward) that targets the hub's bind port. When the Tailscale `OperatorUser` is the user doctor runs as, also reads `tailscale status --json` (`Self.CapMap`) to check whether the tailnet grants the `funnel` node attribute to this machine: warns when `funnel` is granted or when `status` cannot be read (fail closed), and passes with a note (while still reporting any tailnet-only serve entries for the hub's port) when the tailnet does not allow Funnel. Passes when tailscale is absent or not running; warns, never fails, when its state cannot be read.
13. `exec_posture`: always warns: children run as the hub's uid with the host's network and filesystem and no OS sandbox. Says whether `ua serve` and `ua mcp` make themselves non-dumpable on this platform (Linux: yes; macOS and others: no). This is a standing warning about the build, the same on every hub, so `--strict` does not count it.
14. `sandbox_codex`, `sandbox_claude_code`: one row per agent harness installed for the user doctor runs as, saying whether that harness's own sandbox is on, partly on, off or unknown, and which setting says so. Reads only user-level and machine-level settings files (`~/.codex/config.toml` or `$CODEX_HOME`, `/etc/codex`; `~/.claude/settings.json` or `$CLAUDE_CONFIG_DIR`, and Claude Code's managed settings), changes nothing and never prints their contents. A launch flag, a project's own settings or a cloud-managed policy can still change what one session runs with. Codex is on when nothing is set; Claude Code is off. A file that cannot be read, a value the check does not recognize, a Codex `requirements.toml`, or a sandbox whose programs (`bwrap`, `socat`) are missing is unknown, never on. An on row for Claude Code also says when a command can be retried outside the sandbox (`sandbox.allowUnsandboxedCommands` is not false). Anything but on warns; `--strict` does not count it, because it is another program's setting. `system_doctor` reports the same rows for the user the hub runs as (on `LIVE`, partly on `DEGRADED`, off or not installed `DORMANT`).
15. `database`: opens the DB strictly read-only (`query_only = ON`) and checks `PRAGMA quick_check`, `PRAGMA foreign_key_check`, `journal_mode=wal`, and WAL size (`> 64 MiB` warns; offline `ua doctor` notes `(peak is only known to the running hub)`). On a running hub, `ua-store` keeps the WAL under `64 MiB` with two reader-drain restart tiers after a `PASSIVE` preload: a soft tier at `36 MiB` (up to `50 ms` reader drain, `500 ms`–`2 s` backoff) and a hard tier at `48 MiB` (up to `350 ms` reader drain with fresh backoff reset on first crossing, `500 ms`–`10 s` backoff). `system_doctor` reports `wal_peak_bytes` (also exposed in default-organization `metrics_snapshot`) and reports `DEGRADED` (`the log has not restarted yet`) when unreset `log_frames * page_size > 64 MiB` (a large `-wal` file that has already restarted back to low `log_frames` stays `LIVE`). If `database` stays `DEGRADED`, look for a long-running reader (such as a large export, backup, or slow query) holding a snapshot open longer than the `350 ms` drain window; once it finishes, the next restart cycle bounds the WAL again.
16. `schema`: shares `check_schema_compatibility` with `system_doctor`—compares `schema_parts` checksums and all `sqlite_master` tables, views, indexes, and triggers against the running build (`drifted`, missing/altered objects, unexpected triggers on known tables, objects using the reserved `sqlite_` name prefix, unexpected tables with foreign keys into known tables, or unowned objects without an `extra` part fail; `extra` parts, which mean a newer build wrote the database and the serving and writing commands refuse it (see [Older builds and a newer database](#older-builds-and-a-newer-database)), fail and are reported first, before any object findings a newer part may explain; `missing` parts warn). **Exit-code change:** `extra` parts used to warn, so a plain `ua doctor` (without `--strict`) now exits non-zero on a database a newer build wrote. Only SQLite's own `sqlite_sequence`, `sqlite_stat1`, `sqlite_stat4`, and automatic indexes are exempt from the comparison.
17. `reserved_labels`: warns when an agent that is not retired, or an active token bound to no agent yet, holds a name the hub sends its own messages under (`system`, `pr-watch`, `hub-…`; [organization.md](organization.md)). New ones are refused; rename or retire the ones listed.
18. `ledger`: verifies the tamper-evident `event_log` hash chain cleanly (`ledger::verify`).
19. `pre_restore_backups`: warns when leftover `*.pre-restore-*.bak*` recovery files remain in `$UA_HOME` so they can be pruned once verified.
20. `restore_staging`: warns when leftover `.ua.db.restore.*.d` rollback directories remain (indicating a failed rollback requiring inspection).
21. `registry`: confirms built-in tool registration count.

For builds with `--features otel`, `ua doctor` checks the [trace export
settings](telemetry.md#5-configuration-lifecycle-reload-and-observability)
without contacting the collector. Export requires explicit operator opt-in.

## 3. Online backups (`ua backup`)

`ua backup` acquires a shared hub lock (the same lock `ua serve` holds, so
live online backups run safely alongside a serving hub while exclusive
`restore`/`import` operations block it) and takes a consistent SQLite
`VACUUM INTO` snapshot inside a private `0700` staging directory—capturing
committed WAL frames into a standalone, compacted database file (`0600` on Unix)
without touching raw `-wal` or `-shm` sidecars:

```sh
ua backup --to /var/backups/ua-rust/ua-20261120.db --manifest
```

> **Sensitivity & authenticity:** A backup database contains browser cookie keys,
> SHA-256 token hashes, OAuth grants, passkey credentials, and AES-GCM ciphertext
> for managed secrets (`UA_MANAGED_SECRET_KEY` is stored outside the DB and must
> be backed up separately in your secret store). Treat backup files as secrets.
> Note that `ledger::verify` proves internal hash-chain **integrity** of
> `event_log`, not cryptographic authenticity of non-ledger tables (`agent_tokens`,
> triggers) on an untrusted file—record and store `--expected-sha256` **separately
> from the backup directory**, because the sibling `<backup>.sha256.json` manifest
> is unsigned.

### Scheduled backups (`ua backup --dir`)

`--dir` is the mode a timer runs. One run:

1. refuses a backup directory that is a symbolic link, is not owned by the
   current user, or is writable by group or others (it creates a missing one
   `0700`), then takes an exclusive lock on `DIR/.ua-backup.lock` for the
   whole run. A second run on the same directory while one is in progress
   fails at once instead of overlapping it;
2. takes the snapshot as above, under the shared hub lock, to a hidden
   `DIR/.ua-<UTC YYYYMMDDTHHMMSSZ>.db.partial`;
3. re-reads that file as `ua restore --dry-run --expected-sha256` would
   (integrity, schema against this build, `AUTOINCREMENT` counters, the ledger
   chain, and the digest). A snapshot that fails is deleted and the run fails;
4. writes `DIR/ua-<timestamp>.db.sha256.json`, then renames the snapshot to
   `DIR/ua-<timestamp>.db`. A snapshot carries its final name only once it is
   verified and has its manifest: that pair is a completed generation;
5. applies retention over completed generations only: the newest of each of
   the last 7 distinct days (`--keep-daily`), then the newest of each of 4
   older ISO weeks (`--keep-weekly`). A generation counts only when its
   manifest's `bytes` and `sha256` match the snapshot. Whatever an
   interrupted run left behind never takes a slot and is removed: a
   `ua-<timestamp>.db` with no manifest, a manifest with no snapshot, a
   `.partial` file, stray `-wal`/`-shm` sidecars and leftover `.age` copies.
   A snapshot whose manifest does not match it (wrong size or digest, or an
   unreadable manifest) is something this tool never writes: it is neither
   counted nor removed, and is listed in `retention.mismatched` with a
   warning on stderr for an operator to inspect. Other files in `DIR` are
   left alone;
6. with `--gcs-uri gs://bucket/prefix` (or `UA_BACKUP_GCS_URI`), copies the
   snapshot, then its manifest, to `gs://bucket/prefix/<name>` with
   `gcloud storage cp` or else `gsutil cp` (found on `PATH` or in the usual
   Cloud SDK directories, run with the caller's environment so
   `CLOUDSDK_CONFIG` applies, each copy limited by `--offsite-timeout-secs`,
   default 600). With `--age-recipient` (or `UA_BACKUP_AGE_RECIPIENT`) set to
   an [age](https://age-encryption.org) public key, the snapshot is first
   encrypted with the `age` tool and uploaded as `<name>.age` instead; the
   temporary encrypted file is removed afterwards. The manifest stays
   plaintext: it carries the plaintext snapshot's digest and table counts, no
   row data.

It prints a JSON summary (`path`, `manifest`, `backup`, `verified`,
`retention`, `offsite`). A configured offsite copy that fails makes the run
exit non-zero after the summary, with the local snapshot kept, so the
scheduler records the failure. The Python hub's runner treated an upload
failure as success; this does not.

```sh
ua backup --dir /var/lib/ua-rust-backups --gcs-uri gs://replace-with-your-bucket/ua-rust
```

Templates: [`deploy/systemd/ua-backup.service`](../deploy/systemd/ua-backup.service)
with [`ua-backup.timer`](../deploy/systemd/ua-backup.timer) (daily, 03:15 plus up
to 15 minutes, `Persistent=true`), and
[`deploy/launchd/com.example.ua-backup.plist`](../deploy/launchd/com.example.ua-backup.plist)
(daily at 03:15). Both run as the hub user. For the offsite copy, give that
user its own gcloud configuration signed in as a service account that can
only create objects in the bucket (`roles/storage.objectCreator`; no read or
delete, so a compromised host cannot erase the offsite history):

```sh
sudo install -d -m 0700 -o ua-hub -g ua-hub /var/lib/ua-rust-gcloud
sudo -u ua-hub CLOUDSDK_CONFIG=/var/lib/ua-rust-gcloud \
  gcloud auth activate-service-account --key-file=/path/to/key.json
shred -u /path/to/key.json
```

A snapshot holds message bodies, memory, people records and token hashes.
Without `--age-recipient` it is uploaded in plaintext, readable by anyone
with storage read on the bucket's project, so set a recipient and keep the
matching identity offline. To restore from the offsite copy:

```sh
gcloud storage cp gs://bucket/ua-rust/ua-<ts>.db.age gs://bucket/ua-rust/ua-<ts>.db.sha256.json .
age -d -i /path/to/offline-identity.txt -o ua-<ts>.db ua-<ts>.db.age
ua restore --from ua-<ts>.db --dry-run --expected-sha256 <digest from the timer's log>
```

Retention applies to the local directory only, and the object-creator
account cannot delete, so the bucket grows by one snapshot a day until a
lifecycle rule removes old objects. Match it to local retention (7 daily
plus 4 weekly is about 35 days):

```sh
cat > lifecycle.json <<'JSON'
{"rule": [{"action": {"type": "Delete"}, "condition": {"age": 35, "matchesPrefix": ["ua-rust/"]}}]}
JSON
gcloud storage buckets update gs://replace-with-your-bucket --lifecycle-file=lifecycle.json
```

A bucket retention policy (`--retention-period`) blocks deletion for its
period, against a compromised host or a mistaken delete; keep it shorter
than the lifecycle age, or the lifecycle rule cannot remove anything. The
offsite manifest is a second copy of the digest, kept apart from the backup
directory, but it is still unsigned: for a restore, take `--expected-sha256` from a record you
trust (the summary in the timer's log, or the offsite manifest checked
against it). Litestream ([`deploy/litestream/litestream.yml`](../deploy/litestream/litestream.yml))
remains the option for continuous WAL replication to S3-compatible storage;
the scheduled snapshot is the verified point-in-time copy a restore drill uses.
Litestream adds two tables of its own (`_litestream_seq` and
`_litestream_lock`) to `ua.db`. The schema check accepts exactly those two;
v0.1.0 refused `ua backup` and `ua restore` for any database that had them.

## 4. Verified restore (`ua restore`)

Always stop both `ua serve` **and** any external replicator such as Litestream
before restoring: non-dry-run `ua restore` acquires an exclusive `HubLock`
(`ua.db.hub.lock`), which Litestream does not participate in. Expect a new
Litestream WAL generation after restarting replication on a restored database.

```sh
# Dry-run: stage via single O_NOFOLLOW open, verify integrity/schema/ledger/digest
ua restore --from /var/backups/ua-rust/ua-20261120.db --dry-run \
  --expected-sha256 <64-hex-sha256>

# Stop ua serve (and Litestream), then restore with pinned SHA-256
ua restore --from /var/backups/ua-rust/ua-20261120.db --force \
  --expected-sha256 <64-hex-sha256> --revoke-sessions
```

Key restore safeguards:

1. **Pinned digest required:** Non-dry-run restores require `--expected-sha256 <hex>`
   unless `--allow-unpinned` is explicitly passed.
2. **Single-open `O_NOFOLLOW | O_NONBLOCK` staging next to target + `immutable=1`:**
   Sources with sibling `-wal` or `-journal` sidecars are refused (`ua backup` creates
   self-contained snapshots) and FIFOs are rejected without blocking. The source is
   opened once, streamed into a private `0700` staging directory beside the
   destination (`0600` file, avoiding small `/tmp` mounts even for `--dry-run`), hashed,
   and checked (`PRAGMA integrity_check`, required tables, `schema_parts` + normalized
   table/view/index/trigger DDL compatibility, `sqlite_sequence` counters,
   `ledger::verify`) via SQLite `immutable=1`. Objects named with the reserved
   `sqlite_` prefix (which only `PRAGMA writable_schema` can create) are refused,
   apart from SQLite's own `sqlite_sequence`, `sqlite_stat1`, `sqlite_stat4`, and
   automatic indexes. Every AUTOINCREMENT table (including `event_log`) must have
   `MAX(rowid)` at or below 2^52, whether or not it has a `sqlite_sequence` row, which
   keeps later ids well inside the exact-JSON integer range. The `event_log` counter
   must equal `MAX(seq)`; every other counter must lie between `MAX(rowid)` and 2^52.
   `event_log` is not required to be gap-free, because `ua import` keeps the source
   hub's `seq` values as they are.
   `--allow-newer` allows snapshots containing `extra` schema parts and
   their new objects (new tables/indexes/triggers on new tables), while still refusing
   drifted parts, missing/altered known objects, broken schema dependency chains,
   triggers or indexes on known tables, new tables with foreign keys into known
   tables, objects colliding with known schema names, or unowned objects without an
   `extra` part. A new table with a foreign key into a known table is refused even
   under `--allow-newer`, including one added by a genuine newer build: the running
   build does not know that child table, so its writes to the known parent could fail
   or cascade. Restore such a backup with a build that knows that schema part.
   **Upgrade note (`organization.v1.store`):** that part adds columns to the
   existing `event_log` table. A backup taken after it applied cannot be
   restored by a build from before it, even with `--allow-newer`: the older
   build sees `event_log` as an altered known table and refuses. Restore it
   with the same or a newer build. A backup taken before the part applied
   restores into a newer build as before, and the part applies on the next
   start.
   **Rolling back a live database** (running an earlier binary on a database
   a later build already upgraded) is different from a restore, and is
   refused by any build that has the unknown-part fence: see
   [Older builds and a newer database](#older-builds-and-a-newer-database).
   An earlier build from before the fence (for example one from before
   `organization.v1.store`) still starts and serves: it ignores parts it
   does not know, and the new `event_log` columns have defaults, so its
   writes succeed, while `ua doctor` and `system_doctor` report the schema
   as degraded. If the database already holds `hash_v = 2` rows, an earlier
   build from before the fence appending `hash_v = 1` rows after them triggers
   the downgrade refusal and breaks `verify()` permanently. Do not do that;
   restore a backup taken before the upgrade instead (losing the writes made
   since). A build that has `organization.v1.store` also refuses to open, or
   to append to, a ledger whose newest row has a newer `hash_v` than it
   writes, with an error naming both forms; run the later build instead.
3. **Safety backup preserving WAL/SHM/journal:** Unless `--no-safety-backup` is
   passed, an existing DB is backed up to `<db>.pre-restore-<UTC>.bak` (falling
   back to raw `0600` copies of main + `-wal`/`-shm`/`-journal` sidecars when
   recovering a corrupt/tampered DB).
4. **Crash-safe replace with hard-linked rollback & credential scope:** The existing DB
   and sidecars are hard-linked (or copied on cross-filesystem mounts) into private
   rollback staging while leaving `ua.db` intact in place (after checkpointing any hot
   WAL into it; the restore is refused if another process blocks that checkpoint, and
   other checkpoint failures, such as a corrupt destination, appear in the report's
   `warnings`), then `ua.db` is replaced
   via `fs::rename`, stale sidecars are cleared, WAL mode + `ops.restored` +
   post-install checks run, and on failure the original DB + sidecars are restored in
   place (or rollback staging is preserved on disk and reported if rollback itself
   fails). Pass `--revoke-sessions` to invalidate UI sessions, login links,
   passkey challenges (`webauthn_states`), OAuth grants/tokens/codes/requests,
   node `session_credentials`, MCP `2026-07-28` context handles
   (`mcp_context_handles`), passkeys, active `agent_tokens`, approved
   `approvals` not yet used, and active `policy_authorizations` in the restore
   transaction. Agents then need new tokens and people must enrol passkeys again.
   **It does not touch static `UA_AGENT_TOKENS`, `ui_keys`, `mcp_handle_keys`,
   or `managed_secrets` ciphertext**: rotate those separately.

### Re-index code after an upgrade

An upgrade that applies the schema part `code.v4.views` empties the code index.
The index is derived from source, so nothing else is lost. After the first
start, run `fs_index_symbols` once per workspace and organization, and once on
each worktree that agents search. Until then `fs_index_status` and the code
tools answer `nothing_indexed` and name that call.

### Older builds and a newer database

A build refuses to open a database that records in `schema_parts` a part
this build does not know: one a newer build applied. "Knows" means the full
list of part names for this version (`ua_tools::known_schema_part_names`:
the parts every open applies plus the optional ones), so a lean build
(`--no-default-features`) opening a database a full build of the same
version made is not refused. A checked-in list of every part name ever
shipped (`crates/ua-tools/tests/fixtures/schema_part_names.txt`) and a test
that runs in both configurations keep it that way: a part name is never
retired or renamed, because the build that stopped knowing it would refuse
every database an earlier build made.

The check runs when the store opens, inside the first `BEGIN IMMEDIATE`
transaction of the migration, before the tracking table is created or any
part is applied: no other process can record a part between the check and
the apply, and a refused open applies nothing. (The connection setup before
it sets `journal_mode = WAL`, which converts a database file not yet in WAL
mode; every database `ua` creates already is.) A part that commits its own
work (a table rebuild) is recorded as started before it runs, with a
`checksum` of `started:<checksum>`, and as applied after it. If the upgrade
stops in between, an older build refuses the database, and starting the
newer build again finishes the part. A part that fails and changed nothing
takes its started row back, so an older build can still open the database. (A
build from before started rows existed that does know the part refuses too, but
says the part "changed after it was applied"; the way out is the same.)
The refusal names the unknown parts, says a newer build wrote the database and
what to do:

```text
Error: the database /path/to/ua.db was written by a newer build: it records schema parts this build does not know ([future.v9]). This build refuses to open it for serving or writing, ...
```

On a refused database:

| Command | Without the override | With the override |
|---|---|---|
| `ua serve` | refuses | **refuses** (see below) |
| `ua mcp`, `ua call`, `ua tools`, `ua token`, `ua login-link`, `ua init` (when it mints a token), `ua import`, `ua evidence` | refuse | run, with a warning at every open |
| `ua doctor` | runs (read-only; its `schema` check fails with `extra=[...]`) | the same |
| `ua backup` | runs (a read-only snapshot) | the same |
| `ua restore` | runs (see below) | the same |
| `ua config` | runs (does not open the database) | the same |

What to do: run the newer build (or a later one) again. If you must go
back, restore a backup taken before the upgrade with `ua restore` (losing
the writes made since); an older build then opens it.

**Override, for recovery only.** `--allow-newer-schema` (a global flag) or
`UA_ALLOW_NEWER_SCHEMA=1` in the process environment opens the database
anyway, ignoring the unknown parts, as builds before the fence did. A `.env`
file cannot switch it on: the variable is read before `ua` loads `.env`, and
a value that only a `.env` file sets is ignored. `UA_ALLOW_NEWER_SCHEMA`
takes `1`/`true`/`yes` or `0`/`false`/`no`; any other value is refused.
Every open under it logs a warning naming the parts (`OPENING A DATABASE
WRITTEN BY A NEWER BUILD`), and a warning when it is set with nothing to
ignore. The risk is whatever the newer parts changed. For the
inbound-delivery table (`docs/ingress.md`, Limits) it would be a replay
window: a build that reads only the old delivery tables accepts again
copies of GitHub deliveries handled since the upgrade (within 30 days),
and runs again a Slack retry of a command the newer build already ran
(within about a day). That is why **`ua serve` refuses a database written
by a newer build even with the override**, naming the unknown parts and
saying why; only `ua serve` takes GitHub and Slack deliveries. Use the
override to inspect, export or repair through `ua call`, `ua tools` or
`ua mcp`, and `ua backup` (which needs no override).

It is the same rule `ua restore` applies to a backup: a backup with parts
this build does not know is refused without `--allow-newer`. Restoring
with `--allow-newer` brings such a database in, and the fence then still
refuses it until the override is set: each step asks for its own consent.
The ledger's `hash_v` rollback fence (`docs/organization.md`) is separate
and not lifted by the override.

**Processes already running.** The fence checks a database when a
process opens it, and a running process is not re-checked. Two cases are
covered anyway:

- An *older* build's command started beside a newer `ua serve` (or after a
  newer build migrated) opens the database after the migration, so the
  fence refuses it if that build has the fence.
- A *newer* build's command beside an *older* running `ua serve`: before an
  open that would apply at least one part the database does not record yet
  (a real migration; an open with nothing to apply is unaffected, so
  everyday use beside a serve of the same build keeps working), every
  open of the database file except the serving process's own probes the
  serve lock and refuses if another process holds it, before applying
  anything:

  ```text
  Error: a running `ua serve` holds the database /path/to/ua.db: this command would migrate it (apply the schema parts [...]) underneath that serve, which may be from a build that does not know them. Stop the running `ua serve`, or upgrade it to this build, first; then retry
  ```

  The recovery override does not lift this. `ua serve` migrates at startup
  under its own lock, as before. The probe is a non-blocking shared lock on
  `<db>.serve.lock`, taken inside the migration transaction and released at
  once. A `ua serve` that starts in the same instant as the probe waits and
  retries its lock for a quarter of a second, so the probe does not make it
  fail. What remains: a serve that starts just after the probe is not seen by
  it; that serve opens the database after the migration's first transaction
  has committed (and, should a migration ever include a step that commits on
  its own, possibly between steps), so the fence decides whether it runs.
  The guard is part of the store's open (`ua_store::Db::open`, and so
  `Hub::open` and `Hub::open_with`), so a program that embeds the hub gets
  it by default. The only way to skip it is to show the held serve lock of
  that same database (`ua_store::Fence::serving`, or `Hub::open_serving`),
  which only the process that took that lock can do; `ua serve` does
  exactly that. An embedding program that serves inbound traffic must take
  `ua_store::ServeLock` itself before it opens the hub, and open it with
  `Hub::open_serving`. After the `ua` binary is replaced in place under a running
  older serve, commands that serve starts (and anything else that runs the
  new `ua`) are refused a migration until the serve is restarted on the new
  build: that is the guard working.

Not covered: a running process of an older build that is not `ua serve`
(an older `ua mcp` session, for example) keeps writing after a newer
build migrates; a running `ua serve` from a build before this guard is
still detected (it holds the serve lock), but one from before the serve
lock is not; and on a platform without `flock` (not Unix) no running serve
can be detected. Stop every hub process before upgrading.

**What the fence cannot stop.** It works only in builds that contain it,
and it refuses only parts added after it. Every build from before this
change opens an upgraded database and ignores the parts it does not know.
That includes every build from before the inbound-delivery table
(`ingress.inbound.v1`), the downgrade `docs/ingress.md` warns about: such a
build reads only the old delivery tables, and nothing refuses it. No
version has been released; on `main`, that is every build before this
change. Never run a build older than this change against a database a
newer build has opened; restore a backup taken before the upgrade instead.
Because any new part name refuses every build that has the fence, a later
change that must stop older builds without changing the schema can ship an
empty marker part; no separate minimum-reader record is needed.

## 5. Graceful shutdown & process managers

### One `ua serve` per database

`ua serve` takes a second lock beside the shared hub lock: `<db>.serve.lock`
(`ua.db.serve.lock` by default), next to the database file, held exclusively
for the life of the process. A second `ua serve` on that database exits at
once, before it opens the database, binds its port or touches any
inbound-delivery state, with:

```text
Error: another `ua serve` holds the database /path/to/ua.db: a second `ua serve` on the same database is refused (two would each take the other's in-flight inbound deliveries for stale ones). Stop the running `ua serve` first, or point this one at a different database
```

"The same database" is the file SQLite opens: the configured path made
absolute, with every symbolic link followed (a chain, a relative target, and
a link whose target does not exist yet, so a database not created yet behind
a link meets the same lock as the created one) and `.` and `..` resolved.
The longest part of that path that exists is then given its on-disk
spelling, so on a file system that ignores letter case (the macOS default)
an existing file or directory yields one spelling however it is typed.
Every spelling of one database file gives one lock file. Parts of the path
that do not exist yet keep the case they were typed in, but that is no gap:
the lock files live in the database's own directory, so on a file system
that ignores case two lock names that differ only in case are one file.
One limit: hard links are not resolved, so two hard links to one file are
two databases to the lock. Do not reach a database through two hard links at
all; SQLite's `-wal` and `-shm` files are per name, so that is unsafe
without any `ua` involved.

The shared hub lock (`<db>.hub.lock`) uses the same resolution, so a
`ua restore` or `ua import` that reaches the database by another spelling
still refuses while a serve (or any other hub process) runs. **Upgrade
note:** builds before this change put the hub lock beside the path as
written. For a database reached through a link or an unusual spelling, a
process from before the change and one from after it use different
hub-lock files during the transition, so stop every old process before
running an import or restore with the new build.

Both lock files are owner-only (`0600`), so another local account cannot
hold them: a new one is created so, and an existing one with a wider mode is
tightened when a lock is taken (best effort: a file another account owns
keeps its mode, and the lock is still taken). A lock file is opened without
following a symbolic link: one planted in its place refuses the lock
instead of having its target's mode changed. The operating system releases a lock when the process
exits, a crash or `SIGKILL` included, so there is nothing to clean up: the
file stays and is harmless. Only `ua serve` takes the serve lock. `ua mcp`,
`ua call`, `ua tools`, `ua token`, `ua backup` and `ua doctor` run beside a
serving hub as before. `ua restore` and `ua import` still refuse while it
runs, on the shared hub lock (they take it exclusively). A process manager
that starts a new `ua serve` before the old one has finished draining sees
the refusal until the old one exits; stop, then start (systemd and the
compose file already do), and do not run two containers or units on one
data volume.

[Organization limits](organization-limits.md) (`organization_limits_file`)
are enforced only by the process that holds the serve lock. `ua call` and
`ua mcp` beside it run outside every budget.

On a platform without `flock` (not Unix) nothing is locked: a second
`ua serve` is NOT refused there, and `ua` prints a warning saying so. The
lock is taken by the `ua` command. A program that embeds `ua-server` and
calls `serve_http` itself must take `ua_store::ServeLock` first (also
reachable as `ua_import::ServeLock`) and open the hub with
`Hub::open_serving`; its other opens get the migration guard by default.

### HTTP health probes

Use the unauthenticated `GET /healthz` endpoint for liveness and
`GET /readyz` for traffic readiness. Readiness returns HTTP 200 when the hub
is accepting work and a SQLite read succeeds. It returns HTTP 503 with reason
`draining` during shutdown or `store_unavailable` if the store probe fails,
exceeds 500 ms, or another probe already occupies the single probe slot.

If every SQLite reader remains busy for 500 ms, a live hub can report
temporarily unready. Overlapping checks can also receive an immediate 503
while the active probe finishes, even after that probe's HTTP request has
timed out. This limits the number of blocked workers to one per hub.

### A write that panics

A panic inside a database write is a defect, but it does not stop the hub
from writing. Any transaction still open is rolled back, the writer
connection is checked (no open transaction, foreign keys enforced, its
deadline handler installed, its database readable) and the next write
proceeds. The caller still gets the failure. A write that had already
committed when the panic happened stays committed. Each such panic is logged
once at error level with `marker=store_writer_recovered`, and
`system_doctor` counts them in its `store_writer` row.

If that check fails, or a panic happened while the writer was in use
outside those paths, the state of the connection is not known and the
writer is not used again: every write is refused with `writer_unusable: ..`
and a reason, `GET /readyz` returns 503 `store_unavailable`, and one error
is logged with `marker=store_writer_unusable`. `GET /healthz` stays 200.
Database reads go on, but a governed call that reserves its record before
it runs is refused too. Restart the hub.

`system_doctor` reports the refusing state in its `store_writer` row only
when it can run: with a policy file loaded every call reserves its record
first, so the doctor is refused as well. Rely on `/readyz` and the log.

### Log format

Set `UA_LOG_FORMAT=json` for newline-delimited JSON logs on stderr.
`UA_LOG_FORMAT=text` is the default. An unrecognized value fails startup.
`UA_LOG` controls filtering in both formats.

### Shutdown

`ua serve` handles `SIGINT` and `SIGTERM`:

- Open HTTP/SSE and MCP requests, tool calls in flight, active dispatches, and
  background loops share a 10-second drain grace period.
- Running child dispatches receive `SIGTERM` (then `SIGKILL`) 3 seconds before
  the deadline and record a `retryable` / `hub_shutdown` receipt.
- On exit, `ua serve` checkpoints and truncates the WAL into `ua.db`.
- Set service manager stop timeouts (`TimeoutStopSec`, `stop_grace_period`,
  `ExitTimeOut`) to at least `20s`.

Templates are provided in `deploy/`:

- Docker: [`deploy/docker/Dockerfile`](../deploy/docker/Dockerfile),
  [`deploy/docker/compose.yaml`](../deploy/docker/compose.yaml), and root
  [`.dockerignore`](../.dockerignore) (non-root user with `0700` home, `tini` PID 1
  reaping, `embeddings` build feature with cache under `$UA_HOME/models`,
  the workspace in its own volume at `/var/lib/ua-rust-workspace`,
  `read_only: true`, `cap_drop: [ALL]`, loopback port bind). **Control plane
  only:** the image has no git, no harnesses and no language toolchains, so
  dispatch, `run_cmd` of development tools, git worktrees and stdio MCP
  servers are not expected to work in the container. Run executors on other
  hosts, as nodes. The image binds `0.0.0.0:8765` inside the container, so
  publish the port on loopback only (`docker run -p 127.0.0.1:8765:8765`,
  as `compose.yaml` does); a plain `-p 8765:8765` exposes the hub on every
  host interface.
- Linux systemd: [`deploy/systemd/ua-hub.service`](../deploy/systemd/ua-hub.service)
  and [`deploy/systemd/ua-hub.socket`](../deploy/systemd/ua-hub.socket)
  (socket activation: the port stays held across restarts, see
  [Holding the hub port](#holding-the-hub-port); dedicated OS user `ua-hub`, `KillMode=mixed` so `#38` graceful drains run,
  `ProtectSystem=strict`, `ProtectHome=yes`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`,
  kernel/capability hardening, `UMask=0077`,
  `ReadWritePaths` for `/var/lib/ua-rust` and the workspace
  `/var/lib/ua-rust-workspace`, both created `0700` first (the workspace
  entry is `-`-prefixed, so a missing one does not stop the unit), and the secrets
  file `/etc/ua-rust/env` in a root-only `0700` directory: systemd reads it
  as root before dropping to `ua-hub`, so neither the hub user nor its
  children can read it). `RestrictNamespaces` is omitted so dispatched
  harness CLIs can build their own namespace sandboxes (bubblewrap, user
  namespaces), the only containment their children get today; the Phase 1
  executor will run harnesses in a separate unit and restore it.
- macOS launchd: [`deploy/launchd/com.example.ua-hub.plist`](../deploy/launchd/com.example.ua-hub.plist)
  (dedicated `_ua-hub` user/group, `Umask` `63` / `0077`, standard `/Library/`
  paths, `KeepAlive`, `ExitTimeOut` `20`, `Sockets` holding the port on both
  loopback families). Create the `_ua-hub` user/group (via `dscl`,
  documented in the plist header), `/Library/Application Support/ua-rust` (`0700`),
  `/Library/Application Support/ua-rust-workspace` (`0700`)
  and `/Library/Logs/ua-rust` (`0750`) first.
- Continuous WAL replication: [`deploy/litestream/litestream.yml`](../deploy/litestream/litestream.yml)
  (unencrypted replica warning; stop alongside `ua serve` before `ua restore`).

### Holding the hub port

`allowed_hosts` admits `localhost`, and on many hosts `localhost` resolves to
`::1` before `127.0.0.1`. A listening socket belongs to whoever binds it
first, and any local account can bind a loopback port above 1024. So a hub
that held only `127.0.0.1:8765` left `[::1]:8765` free: another local user
(an agent's OS account, say) could bind it, and a browser opening
`http://localhost:8765` would talk to that process instead of the hub. The
browser hands it the `ua_session` cookie (cookies are scoped by host name,
not by port or address) and the page's CSRF token, and an MCP client or node
configured with `localhost` its bearer token. The same squat works on
`127.0.0.1` itself while the hub is stopped or restarting.

`ua serve` therefore holds every loopback family of its port:

- With a loopback `bind` (`127.0.0.0/8` or `::1`), it binds the configured
  address and the same port on the other loopback family (`[::1]` with
  `IPV6_V6ONLY`, or `127.0.0.1`), and serves the same router on both, each
  with its own peer address. **It refuses to start when the other address is
  already in use**, naming it:

  ```text
  Error: refusing to start: [::1]:8765 is already in use by another process. ua serve binds 127.0.0.1:8765 and must hold [::1]:8765 too: ...
  ```

  Find the process with `ss -ltnp 'sport = :8765'` (or
  `lsof -nP -iTCP:8765 -sTCP:LISTEN`) and stop it. On a host without the
  other family (no IPv6 stack, or `::1` disabled) it logs a warning and
  serves the configured address alone: nobody can bind an address the host
  does not have.
- `bind_all_loopback = false` (`UA_BIND_ALL_LOOPBACK=false`) serves the
  configured address alone, as before this change; `ua doctor` warns. Other
  binds (`0.0.0.0`, `[::]`, a private address) are unchanged.

Binding at start-up still leaves the port free while the hub is down. Socket
activation closes that window: the service manager binds the port once and
keeps it across restarts, so connections made during a restart wait in the
listen queue instead of reaching another process.

- **systemd:** install [`deploy/systemd/ua-hub.socket`](../deploy/systemd/ua-hub.socket)
  beside `ua-hub.service` (which `Requires=` it) and enable both:
  `systemctl enable --now ua-hub.socket ua-hub.service`. The socket unit
  listens on `127.0.0.1:8765` and `[::1]:8765` (`BindIPv6Only=ipv6-only`,
  `NoDelay=true`, `Accept=no`). `ua serve` takes the sockets from
  `LISTEN_FDS` (only when `LISTEN_PID` is its own process id), removes
  `LISTEN_PID`, `LISTEN_FDS` and `LISTEN_FDNAMES` from its environment so no
  child process inherits them, makes each descriptor close-on-exec, and
  serves exactly those sockets without binding `bind`. A passed socket that
  is not a listening TCP socket (a Unix or UDP socket, or a per-connection
  socket from `Accept=yes`) refuses the start, as does a loopback socket
  passed without its other family (below). Keep `bind` on one of the
  socket unit's addresses (`public_url` defaults to `http://<bind>`);
  `ua serve` warns when it is not. On a host without IPv6, drop the `[::1]`
  line.
- **launchd (macOS):** the template
  [`deploy/launchd/com.example.ua-hub.plist`](../deploy/launchd/com.example.ua-hub.plist)
  has a `Sockets` entry named `Listeners` with both addresses; `ua serve`
  takes them with `launch_activate_socket("Listeners")`. Without the entry
  (or outside launchd) it binds as usual.
- **Docker:** the container binds `0.0.0.0` inside its own network
  namespace (not loopback, so `ua serve` adds nothing there); on the host,
  the port belongs to Docker's published listeners. The compose file
  publishes it on both `127.0.0.1:8765` and `[::1]:8765`; drop the `[::1]`
  entry on a host without IPv6. Those listeners exist only while the
  container runs.

**Stopping a socket-activated hub.** `systemctl stop ua-hub.service` alone
no longer keeps the hub stopped: the socket stays active, and the next local
connection to the port starts the hub again. Any local process can make that
connection, an agent's child included. The kill switch is to stop both units,
socket first:

```sh
sudo systemctl stop ua-hub.socket ua-hub.service
```

Stopping the socket frees the port: until it is started again
(`systemctl start ua-hub.socket ua-hub.service`), any local user can bind
`127.0.0.1:8765` or `[::1]:8765`, so do not leave a browser or client
pointed at the hub then. On launchd, `launchctl bootout` the job (it holds
the sockets only while it is loaded).

A socket unit that fails also frees the port. `ua-hub.service` sets
`StartLimitIntervalSec=0`, so a hub that keeps exiting is restarted forever
instead of reaching the start limit and failing its socket.

A socket-activated set must cover both families like a self-bind: `ua serve`
refuses to start when a loopback socket is passed without the other family
on the same port (unless the host has no such family, decided by the same
bind probe, which only warns), and with both passed it reports `port_held`
in the node registration's `hub_features` ([nodes.md](nodes.md)).

`ua doctor`'s `hub_port_hold` check reports a foreign listener on the other
family while the hub is down, a hub holding one family only, a systemd
service without the socket unit, and **fails** when `systemctl` reports
`ua-hub.socket` installed (system or user scope) but not active. It skips
the `systemctl` query when there is no `systemctl` on `PATH`.

## 6. OS-user isolation reminder

As documented in [SECURITY.md](../SECURITY.md), always run coding agents under
a different OS account than `ua serve`. Any process running as the hub's OS
user can read and modify `ua.db`, `config.toml`, and token files directly.
That includes everything the hub itself starts: there is no OS sandbox yet,
so `run_cmd`, dispatched harnesses and stdio MCP servers run as the hub user
(`ua doctor`'s `exec_posture` says so). On Linux `ua serve` and `ua mcp` are
non-dumpable, which keeps those children out of the hub's own environment
and memory, but not out of `$UA_HOME`.

## 7. Identity-migration rehearsal (`ua org`)

The identity migration (`docs/identity-migration.md`, gate 4) is rehearsed on
a copy of the serving store before any schema slice lands. Three hub-host
commands support it. They open database files directly and run no tool code;
`rehearsal-check` applies schema parts, through the same open as every
command.

**The copy is a backup, not a sandbox.** Give it the same handling and lifetime
as a backup. **Its agent tokens work against the real hub**: a token read from
the copy authenticates against the serving hub. **Destroy the copy after the
rehearsal** (`rm -r` the rehearsal home). Its UI sessions, login links, OAuth
grants, tokens, codes and requests, node session credentials, and MCP
`2026-07-28` context handles (`mcp_context_handles`) are revoked when it is
made. Kept as they are, so the rehearsal sees the store as it is:

- agent tokens (live against the real hub);
- `ui_keys`, which can decrypt a captured real-hub cookie but cannot forge a
  session, since session ids are stored hashed;
- `mcp_handle_keys`, which verifies HMAC tags on MCP `2026-07-28` context
  handles (live handles are revoked in the copy and stored hashed);
- `passkeys` (public keys) and `webauthn_states` (they expire);
- sealed `managed_secrets`.

```sh
# 1. Freeze: a verified backup of the serving store (safe while serving).
ua backup --to ~/backups/pre-identity.db --manifest

# 2. Copy: restore that backup into a fresh rehearsal home and mark it.
ua org rehearsal-create --from ~/backups/pre-identity.db --to ~/rehearsal \
  --expected-sha256 <sha256 from the manifest>

# 3. Preflight: what the migration would refuse or could not resolve.
ua org identity-preflight --db ~/rehearsal            # counts only
ua org identity-preflight --db ~/rehearsal --names    # terminal only

# 4. Migrate the copy with the candidate build and check it.
ua org rehearsal-check --db ~/rehearsal

# 5. With the old build: its fence must refuse the migrated copy.
ua org rehearsal-check --db ~/rehearsal --fence-only

# After the rehearsal.
rm -r ~/rehearsal
```

**The rehearsal marker.** `rehearsal-create` sets the `ledger_meta` key
`rehearsal` inside the copy's database file, so a file copy or a backup of it
carries the marker too. Every command that opens the hub refuses a marked
store, read-only and before it applies any schema part:

- `ua serve`, even with `--allow-newer-schema`;
- `ua mcp`, `ua call` and `ua tools`;
- `ua token issue`, `ua token revoke` and `ua token revoke-id`,
  `ua login-link` and `ua login-revoke`;
- `ua init` (with or without `--agent`), `ua evidence` and
  `ua import python-hub`.

Only these read a marked store:

- `ua org identity-preflight` (read-only);
- `ua org rehearsal-check` (it migrates the copy, under an exclusive lock: the
  only bypass, and its report says so with `opened_marked_store: true`);
- `ua doctor` (read-only; its `rehearsal_marker` check warns);
- `ua backup`.

`ua restore` of a backup taken from a copy warns that the restored database
will be refused. No command clears the marker. To serve real data, restore a
backup of the serving store.

**`rehearsal-create`** restores the backup through the same verified path as
`ua restore` (integrity, schema, ledger chain and, with `--expected-sha256`,
the digest), with `--revoke-sessions` behaviour. It stages the copy as
`.rehearsal-staging.db`, marks it, then installs it as `<dir>/ua.db` (`0600`)
with a hard link that never replaces an existing file. An unmarked copy never
sits where a hub would look. It refuses:

- the configured hub home or database;
- a database a running `ua serve` holds;
- a home that already has a `ua.db`, checked again under the lock;
- an existing directory that others can read or enter (run `chmod 700` on it).

A new directory is created `0700`. The report names the copy by its canonical
absolute path and lists the rows revoked per table.

**`identity-preflight`** is read-only (`SQLITE_OPEN_READ_ONLY` and
`PRAGMA query_only`). The database file keeps its digest. Beside a WAL
database, SQLite may create an empty `-wal` file and a `-shm` index. It runs on
the copy or on the serving store. It reads the configured authority labels
(`human_identities` and `lifecycle_operators`, through `ua_org::authz`) from
the configuration (`--config`, `UA_CONFIG` or `$UA_HOME/config.toml`), and
reports:

| Field | Meaning |
|---|---|
| `resources[].case_collisions` | `agents.label` or `nodes.node` values that differ only in letter case within one organization: groups, and the rows in them. The org-local unique index refuses each group. |
| `resources[].nonconforming` | Agent labels outside `[A-Za-z][A-Za-z0-9_-]{0,63}`, node names outside `[A-Za-z0-9][A-Za-z0-9._-]{0,127}`, and stored values that are not text. |
| `references[].no_membership_yet.person_identity` | References naming a configured human identity and no agent. They resolve once people have memberships (`#2791`). |
| `references[].no_membership_yet.operator_seat` | References naming a configured authority label that is not a human identity (a lifecycle operator) and no agent, where the org registry grants that label a role in the reference's organization. |
| `references[].dangling` | References that match no agent or node of their organization, even ignoring case, and resolve to no person. A configured lifecycle operator that is not a person and holds no role grant is dangling. |
| `references[].ambiguous` | References that match two or more case variants. |
| `forget_reuse` | Agent labels forgotten in the ledger and registered again later. Each candidate names its forget event by ledger id (`event_log.ulid`, in `forget_events`). A candidate whose earlier holder was never forgotten (an earlier registration, no forget) is in `forget_reuse.dangling` and counts as `dangling`. "Earlier" is in ledger order. The events carry no organization, so only a default-organization row can be pointable; another organization's candidate is `dangling`. |
| `classes` | Each class (`case_collisions`, `nonconforming`, `dangling`, `ambiguous`, `person_identity`, `operator_seat`, `forget_reuse`) with its own `count` and `rows`, whether it `blocks`, and the `reason`. Counts are never summed across classes. |
| `blocking` | The classes with a non-zero count that stop the run. |
| `allowed_remaining` | The count of each class allowed to remain: `person_identity` and `operator_seat` (the two `no_membership_yet` branches) and `forget_reuse`. |
| `ready` | `true` when `blocking` is empty. |

**Proceed or stop at I4.** A collision, a non-conforming name, a `dangling`
reference or an `ambiguous` reference stops the run. Fix it on the source
store, then restart from step 1. Nothing is repaired automatically.
`no_membership_yet` and `forget_reuse` may remain, under the design's
conditions (`docs/identity-migration.md`, I3):

- each class keeps its own counter (`person_identity`, `operator_seat`,
  `forget_reuse`), never one summed number;
- a `forget_reuse` row carries `from_at = NULL` (the `principal_names`
  column) with an explicit `unknown` marker, never a fabricated start;
- a `forget_reuse` row names its ledger forget event, or it counts as
  `dangling`; `forget_reuse.forget_events` lists each event id, and with
  `--names` each name shows its event;
- `no_membership_yet` reaches 0 once I5 and I7 land.

I4 adds the per-class `blocking` / `allowed_remaining` report shape.

Without `--names` the report holds counts only, so it can go into evidence.
With `--names` it lists the values behind each count, for the terminal only.

**Importing a legacy Python hub with `--identity-map`.** When migrating a
Python-hub database that contains non-conforming legacy agent labels or
retired/dormant roster entries that would block `identity-preflight`, pass
`--identity-map <json-path>` to `ua import python-hub`:

```json
{
  "label_map": {
    "legacy-agent-name": "canonical-agent"
  },
  "register_retired": [
    "retired-automation"
  ],
  "register_agents": [
    "dormant-roster-agent"
  ]
}
```

- `label_map`: exact stored legacy agent label → conforming target agent label.
  Folds legacy `agents` rows into existing canonical rows (keeping an existing
  canonical row) and rewrites matching non-ledger agent-reference columns during
  import. `event_log` is never modified.
- `register_retired`: conforming agent labels pre-registered in `agents` and
  `agent_lifecycle` (`state = 'retired'`) before `identity.v1.backfill` runs.
- `register_agents`: conforming dormant roster agent labels pre-registered in
  `agents` (`known = 1`, active) before `identity.v1.backfill` runs.
- **Default organization only:** `ua import python-hub --identity-map` seeds
  and rewrites the default organization only; it never populates non-default
  organizations.
- All target labels are validated before any write (reserved hub senders such
  as `system`, `pr-watch`, and `hub-*` are refused). Under `--dry-run`, the map
  is validated and a report note records that it was not applied; on a real
  import, any `label_map` key that matched no source value is reported in a
  note. Keep the map file outside version control if it contains private
  deployment labels.

**`rehearsal-check`** refuses a store without the marker, because it migrates
the store it checks, and refuses the configured hub database outright. Run
it, like every `ua org` command, with the hub's own configuration (`UA_HOME`
or `--config` of the serving hub), never with `UA_HOME` pointed at the copy. It holds the copy's lock exclusively, applies this build's
pending schema parts, then checks that:

- per-table row counts are unchanged (schema bookkeeping and the ledger
  excepted);
- per-table `org_id` distributions are unchanged (compared as digests);
- no table was dropped, except the older code index tables that `code.v4.views`
  replaces, which are listed as `replaced_derived_tables`;
- `quick_check` and `foreign_key_check` pass;
- the ledger verifies;
- the marker is still set;
- this build's unknown-part fence accepts the migrated store.

`--fence-only` migrates nothing. It reports, from a non-serve open, whether
this build's fence refuses the store, and passes only when it does. Run it with
the old build for gate-4 step 5: `ua serve` refuses a copy on its marker before
the fence is reached, so a serve refusal proves nothing about the fence.

Both modes print counts only (part names aside) and exit 1 if a check fails.
Later identity slices add their own assertions. A migration the build refuses
is a failed `migrate` check. For the identity parts (I4), the report gives the
number of same-organization case-variant pairs in agents and nodes, and stderr
carries the refusal itself, which names each pair by `org_id` and rowid. A
refused migration applies nothing.

## 8. Revoking and recovering a person's access

A person signs in to the Control Center with a **membership** (a name and a
role in one organization) bound to their **user id** (`docs/organization.md`,
*People*). Two things are separate, and are revoked separately:

- **Hub authority.** A person is a hub owner while `human_identities` lists
  their bootstrap label or their user id, read when `ua serve` starts. Only a
  hub owner's session acts as a human: resolves approvals, issues agent tokens,
  consents for OAuth clients, and passes every other human-only check. Any
  other signed-in person acts as a `member`: verified as their own name, under
  the `reviewer` profile, with no human authority. This is decided by the user
  id on every request, never by the name.
- **Credentials.** Browser sessions (in every organization the person belongs
  to), unused login links, pending passkey ceremonies and registered
  passkeys. `ua login-revoke` ends them by user id.

Removing a person from `human_identities` removes the authority, **not** the
membership: their sessions keep working as a member until they are revoked.
Membership administration (removing a membership) is slice M3 and has no
supported command yet. Do not edit `org_memberships` by hand: a removed
bootstrap membership is never recreated (its tombstone), so there is then no
supported way back short of a restore.

### Revoke a person

Run on the hub host, as the hub's OS user, with the hub's configuration.

```sh
# 1. Hub authority: delete the person's label (and their user id, if it is
#    listed) from human_identities in config.toml, then restart the hub.
#    From the next request their sessions act as a member.
systemctl restart ua-hub.service        # or stop and start `ua serve`

# 2. Credentials: end every session, unused login link and pending ceremony,
#    by user id. --passkeys also deletes their passkeys, so they cannot sign
#    in again (a new login link is for hub owners only). --oauth-grants also
#    revokes every live OAuth grant they approved (its tokens and codes).
ua login-revoke <name> --passkeys --oauth-grants   # or: ua login-revoke <user-id>
```

`ua login-revoke` prints the user id and what it ended, and records one
`agent.ui.credentials_revoked` ledger event naming the user id and the
counts. It works while `ua serve` runs; each revoked session ends on its next
request and never becomes valid again. Revocation is atomic with respect to
in-flight credential writes: a login link, passkey sign-in, organization
switch, passkey registration, OAuth consent, or cookie-authenticated agent
token issue/rotation/revocation (`agent_token_issue`, `agent_token_rotate`,
`agent_token_revoke`) re-checks its link, ceremony, passkey, or session inside
the transaction that writes the new credential or ends the old one, so one that was checked before the revocation and writes after it
is refused. Other non-credential tool calls a session already authorized can
still complete; when that matters, remove the person's hub authority and
restart first, as above. With `--oauth-grants`, `ua login-revoke` also revokes
every live OAuth grant unambiguously attributed to the person (by immutable
`approved_by_user_id` for grants created after `oauth.v3.grant_approver_user_id`,
or by single-holder `principal_names` interval for legacy grants) using
`revoke_family` in the same transaction; any legacy grant whose name-history
attribution is ambiguous (for example at a same-second name hand-off or
predating bootstrap) is left live and reported explicitly in CLI output and the
`agent.ui.credentials_revoked` event for manual review so another person's
grant is never revoked. Without `--oauth-grants`, approved OAuth
grants stay live until revoked. Agent tokens already issued before revocation
stay live until `ua token revoke <label>`, or `ua token revoke-id <token-id>`
for one of them, or until their expiry if they were issued with `--ttl-days`
(`ua token issue <label> --ttl-days <n>` prints the id and expiry on stderr).
Without
`--passkeys` a person who is no longer a hub owner can still sign in with a
passkey, as a member. Keep the
printed user id: it is how you restore the person later.

To check: the person's browser gets `401` from `GET /api/session` (or is sent
to `/login`); `ua login-link <name>` refuses a name that is no hub owner's.

### Recover

- **A hub owner removed by mistake.** Add their user id (printed by `ua
  login-revoke`, and in the `agent.org.bootstrap` event and the serve log line
  `bootstrapped a hub owner`) or their bootstrap label back to
  `human_identities` and restart. The bootstrap does not run again; the
  existing membership, and any session it still has, is a hub owner's again
  at once. If their credentials were revoked, continue with the next item.
- **A lost passkey, or revoked credentials** (the person is a hub owner):

  ```sh
  ua login-revoke <name> --passkeys     # optional: drop the lost key first
  ua login-link <name>                  # interactive terminal on the hub host
  ```

  Open the link in the browser the person will use, press Continue, and
  register a new passkey on the page that opens. `ua login-link` asks the
  operator to type the name to confirm, and refuses without a terminal or with
  `UA_AGENT_LABEL` set.
- **A membership that was deleted** cannot be recovered with a command until
  M3; restore the last backup taken before the deletion (section 4).
- Root recovery with a step-up (`ua admin recover-passkey`,
  `docs/executor.md` S14) is not built yet; `ua login-link` on the hub host is
  the recovery path.

A rename of the person's membership, or a removal and re-add, also ends their
sessions, even within the same second: a session carries its membership's
generation (a counter, never a timestamp) and resolves only while it is
current. `ua restore --revoke-sessions` revokes every session (section 4).

## 9. Off-box ledger anchoring (`ua evidence anchor`, `ua evidence verify-anchor`, `system_doctor`)

An attacker with local write access to `ua.db` can drop the append-only triggers
on `event_log`, rewrite rows, and recompute a locally valid hash chain from
genesis. Off-box ledger anchoring publishes contiguous, hashes-only range
anchors to an operator-configured HTTP(S) sink outside the hub host so full-chain
rewrites and range truncations are caught on verification.

### Configuration

Set the sink URL in `config.toml` or environment variables (keep credentials in
the environment, never committed to a repository):

| Setting | Environment variable | Default | Meaning |
|---|---|---|---|
| `ledger_anchor_url` | `UA_LEDGER_ANCHOR_URL` | unset | Operator-configured off-box sink endpoint (`https` required for non-loopback hosts when credentials are set). |
| `ledger_anchor_header` | `UA_LEDGER_ANCHOR_HEADER` | `Authorization` | Header name carrying `ledger_anchor_secret`. |
| `ledger_anchor_secret` | `UA_LEDGER_ANCHOR_SECRET` | unset | Secret header value (for example `Bearer <token>`). Never sent over plain `http` to non-loopback hosts. |
| `ledger_anchor_interval_s` | `UA_LEDGER_ANCHOR_INTERVAL_S` | `300` | Background anchor tick interval in `ua serve` (`0` disables the background loop while keeping `ua evidence anchor` enabled). |
| `ledger_anchor_max_stale_s` | `UA_LEDGER_ANCHOR_MAX_STALE_S` | `900` | Explicit staleness bound in seconds before `system_doctor` degrades `ledger_anchor` when unanchored hashed events exist. |
| `ledger_anchor_max_attempts` | `UA_LEDGER_ANCHOR_MAX_ATTEMPTS` | `3` | Retry attempts per push (1–10) on timeout, connection error, HTTP 429, or 5xx. |

All outbound requests route strictly through `ua_ingress::Outbound::pinned` under
the `ledger.anchor` policy (`Addresses::OperatorConfigured`, `max_redirects = 0`,
TLS verification on, cleartext credentials refused on non-loopback addresses).

### Wire format (hashes only)

`POST <ledger_anchor_url>` transmits one JSON `AnchorRecord`:

```json
{
  "version": 1,
  "from_seq": 1,
  "to_seq": 42,
  "count": 42,
  "first_prev_hash": "GENESIS",
  "first_hash": "<64-char sha256 hex>",
  "head_hash": "<64-char sha256 hex>",
  "anchored_at": "2026-12-12T00:00:00+00:00"
}
```

No event payloads, actor labels, organization ids, or channel names ever leave
the box. Each subsequent range begins immediately after the prior anchor's
`to_seq` and sets `first_prev_hash` to the prior anchor's `head_hash`, chaining
ranges together so rewriting an earlier range and re-anchoring is detected.
If the sink responds with JSON containing `"receipt"` or `"id"`, the hub records
it in `ledger_anchors.sink_receipt`. Before any `POST`, the publisher takes an
exclusive write-lock claim on `ledger_anchor_state` and persists the exact
in-flight record; on a lost reply or timeout, subsequent attempts resend that
exact range until acknowledged, and a concurrent `ua evidence anchor` / `ua serve`
tick sees `status: "in_progress"` instead of building an overlapping range.

### Manual anchoring and verification

```sh
ua evidence anchor                                                  # push the next unanchored range
ua evidence anchor --discard-pending --reason "<why>"               # clear a permanently rejected pending record and ledger the discard
ua evidence verify-anchor                                           # GET anchors from sink and verify local chain
ua evidence verify-anchor --anchor-file a.json                      # verify offline against JSON/NDJSON file
ua evidence verify-anchor --local                                   # verify against local ledger_anchors rows only
```

`ua evidence verify-anchor` sorts fetched anchors by `(from_seq, to_seq)`
(so newest-first or unsorted sinks verify without false order mismatches),
recomputes the canonical SHA-256 entry hash (`hash_v` 1 or 2) of every local
`event_log` row in each anchored `(from_seq, to_seq)` range, checks
inter-anchor linkage and gaps, and reports `status: "match"` (exit `0`),
`status: "diverged"` with exact `(from_seq, to_seq)` entries in `divergences`
(exit `1`), or `status: "no_anchors"` / operational error (exit `2`). For
`--from-sink`, `GET <ledger_anchor_url>` may return a JSON array of
`AnchorRecord`s, `{"anchors": [...]}`, a single `AnchorRecord`, or NDJSON.
Because each response is capped at 4 MiB under `ledger.anchor`, long-lived
sinks should paginate by honoring an optional `after_seq=<to_seq>` query
parameter and returning `{"anchors": [...], "next_after_seq": <int|null>,
"has_more": <bool>}`; the verifier follows strictly advancing cursors until
`next_after_seq` is `null`/omitted and `has_more` is `false`/omitted.

### Non-blocking degradation and `system_doctor` (`ledger_anchor`)

An unreachable or failing anchor sink **never** refuses or blocks ledger writes.
Instead, every attempt updates `ledger_anchor_state`, and `system_doctor`
evaluates the `ledger_anchor` capability with zero network calls:

- `DORMANT`: `ledger_anchor_url` is unset (or caller belongs to a non-default
  organization, which receives a neutral dormant line).
- `MISCONFIGURED`: `ledger_anchor_url` does not parse, is not `http`/`https`, or
  `ledger_anchor_max_stale_s` is `0`.
- `DEGRADED`:
  - plain `http` to a non-loopback host (especially with credentials, which
    `ua-ingress` refuses);
  - any failed delivery (`consecutive_failures > 0` or `last_error` set);
  - hashed events exist while no off-box anchor has ever succeeded; or
  - unanchored hashed events exist whose oldest event exceeds
    `ledger_anchor_max_stale_s`.
- `LIVE`: configured, zero consecutive failures, and either all hashed events
  are anchored or the oldest unanchored event is within
  `ledger_anchor_max_stale_s`.

**Recovery when `ledger_anchor` is `DEGRADED`:**

1. Inspect `system_doctor`'s `ledger_anchor` detail (it reports only
   `scheme://host`, failure count, sanitized error, `last_anchored_seq`, and
   unanchored count — never credentials or URL paths).
2. Restore connectivity or credentials to the off-box sink and run
   `ua evidence anchor` (or wait for the next `ua serve` interval). A successful
   push resets `consecutive_failures` and `last_error`, returning `ledger_anchor`
   to `LIVE`. If the sink permanently rejected the in-flight pending record
   (for example HTTP 4xx after a sink migration) and retrying that exact range
   can never succeed, run `ua evidence anchor --discard-pending --reason "<why>"`
   once no active claim lease is held: it atomically clears `pending_record_json`
   and appends `evidence.anchor.pending_discarded` to `event_log`, so the next
   `ua evidence anchor` rebuilds a single contiguous range from
   `last_anchored_seq + 1` through the new head (including the discard event).
3. Run `ua evidence verify-anchor` (or `--anchor-file` from the off-box store)
   to confirm `status: "match"` across every anchored `(from_seq, to_seq)` range.
   If `verify-anchor` reports `diverged`, treat the local database as tampered
   and restore from a verified backup (section 4).

## 10. Cutting a release: fold the changelog fragments

Pull requests do not edit `CHANGELOG.md`; each adds its entries as
`changelog.d/<task-id>.md` (format: `changelog.d/README.md`). When a release
is cut, fold them in by hand on a release branch, before the version heading
is written:

```sh
scripts/changelog-compile.sh --check   # every fragment valid; changes nothing
scripts/changelog-compile.sh           # fold, delete the fragments, list them
git diff CHANGELOG.md                  # review the folded entries
git add -A CHANGELOG.md changelog.d/
```

The compile takes the fragments in ascending task-id order and puts each
fragment's entries at the top of its section under `[Unreleased]`, so the
newest task reads first. It deletes every fragment it folded, so running it
again adds nothing. Then turn `[Unreleased]` into the version's section, as
Keep a Changelog describes, and write a new empty `[Unreleased]` above it with
the same section headings (`### Added`, `### Changed` and the rest): the
fragment check run on every pull request needs them. Open the release pull
request. Because it deletes every fragment and leaves none behind, the CI
changelog gate (`scripts/changelog-gate.sh`) accepts its `CHANGELOG.md` edit.

## 11. Releasing

`.github/workflows/release.yml` builds everything a release contains. It runs
on every `v*` tag push, on every push to a `release/**` branch (a rehearsal
before tagging) and by hand (`gh workflow run release.yml --ref <ref>`), and
it publishes nothing unless its `publish` input is true. A push cannot set an
input, so it is always a dry run.

Each run uploads these artifacts to the run:

| Artifact | Contents |
|---|---|
| `release-dist` | `ua-<target>.tar.gz` for `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` and `aarch64-apple-darwin` (built by `binaries.yml`; the Linux builds need glibc 2.39 or newer, as on Ubuntu 24.04 and Debian 13), `ua-verify-<target>.tar.gz` for the same targets (the standalone evidence verifier with its guide and samples, packed by `scripts/package-verifier.sh`; see [Check an evidence bundle](verify-evidence.md)), `ua.cdx.json` (CycloneDX SBOM of `ua`), `install.sh`, `SHA256SUMS` and `SHA256SUMS.sigstore.json` (keyless cosign signature). These are the release assets. |
| `attestations` | The SLSA build provenance and SBOM attestation bundles. GitHub also stores them: `gh attestation verify ua-<target>.tar.gz -R <owner>/ua-rust`. |
| `image-oci-linux-amd64`, `image-oci-linux-arm64` | The `deploy/docker` image per architecture, as OCI archives (dry runs only). |
| `npm-candidates` | The `sdk/typescript` package tarballs and `manifest.json`, after `npm publish --dry-run`. |
| `homebrew-formula` | `ua.rb`, rendered from `packaging/homebrew/ua.rb.template` with this run's sums. |

Even a dry run writes the signature and attestations to the public Sigstore
transparency log and the repository's attestation store. They hold hashes,
not files.

To publish a release:

1. Fold the changelog and set `[workspace.package] version` in `Cargo.toml`
   (section 10); land that release pull request.
2. Wait for main's `ci` run on the merge commit, then tag that commit
   `v<version>` and push the tag. The tag's dry run must pass. The `plan` job
   warns on a dry run, and refuses to publish, when the tag and the Cargo
   version differ, when the commit is not on `main`, or when any CI job named
   in the workflow's `RELEASE_REQUIRED_CHECKS` (today `vocab`, `check`,
   `check-shards` and `dispatch-macos`, the merge gate) is not `success` on
   that exact commit. Tags are outside the branch ruleset,
   so this is what keeps an unverified commit from being published. When the
   merge gate's required checks change, change that list with it.
3. Dispatch on the tag with publishing on:
   `gh workflow run release.yml --ref v<version> -f publish=true`.
   That run creates the GitHub release with the `release-dist` files, pushes
   `ghcr.io/<owner>/ua-rust:<version>` and `:<major>.<minor>` for
   linux/amd64 and linux/arm64, signs the image and attaches its provenance,
   and, only when npm publishing is turned on (below), publishes the npm
   packages.

Maintainer setup, once, before the first publish:

- **Release environment.** The publishing jobs run in the `release`
  environment. Add required reviewers to it (Settings, Environments) so a
  `publish=true` run waits for a person.
- **GHCR visibility.** The first push creates the `ua-rust` package as
  private. Make it public in the package settings and link it to the
  repository.
- **npm.** Off by default: the `publish-npm` job runs only when the
  repository variable `NPM_PUBLISH` is `true` (Settings, Secrets and
  variables, Actions, Variables); without it the job is skipped and a publish
  run is green with the SDK unpublished. To turn it on, create the npm
  organization that owns the `@unified-agent` scope, remove `"private": true`
  from both `sdk/typescript/packages/*/package.json` (and the matching
  assertion in `sdk/typescript/scripts/check-candidates.mjs`), set up the
  credential, then set `NPM_PUBLISH` to `true`. The intended credential is npm
  trusted publishing (OIDC, with provenance), which needs no stored token:
  register this repository's `release.yml` and the `release` environment as
  the trusted publisher of both packages, and give `publish-npm`
  `id-token: write` (today only `sign` holds it). Until that change lands, the
  job publishes with a token stored as the `NPM_TOKEN` secret of the
  `release` environment.
- **Homebrew tap.** Create a repository named `homebrew-tap` under the same
  owner and, for each release, copy the `homebrew-formula` artifact to
  `Formula/ua.rb` there. Users then run `brew install <owner>/tap/ua`.

`install.sh` (also a release asset) installs the latest release for the
current OS and CPU into `~/.local/bin`, verifies the archive against
`SHA256SUMS` and, when `cosign` is installed, the signature over
`SHA256SUMS`; `--require-signature` makes the signature mandatory and
`--sudo` allows a system directory:

```sh
curl -fsSL https://github.com/<owner>/ua-rust/releases/latest/download/install.sh | sh
```
