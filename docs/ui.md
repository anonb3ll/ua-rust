# Control Center (web UI)

`ua serve` serves the Control Center at `/ui` on the hub's bind address
(default `http://127.0.0.1:8765/ui`). It needs no Node toolchain at runtime and
loads nothing from a CDN: `/ui/app` serves the React Control Center, legacy
`/ui/*` routes redirect to their `/ui/app/*` equivalents, and the built bundle
under `crates/ua-server/static/app/` is embedded in release builds with
memory-serve (debug builds read `crates/ua-server/static/` from disk).

## Try a first task with two assistants

Start in **Inbox** when there are no pending decisions, or open
`/ui/app/work?example=welcome` (legacy `/ui/work?example=welcome` redirects
there). The example is an editable invitation for
volunteers. Previewing it creates nothing. Choose **Create task** to save
a real task in the workspace. A rejected form keeps your draft in the
response, with recognized secrets removed. A request held for approval
goes to the Inbox as usual.

1. Open **Draft and review with two AI assistants** on the new task.
   Copy the writer message into the first app. Without clipboard access,
   select and copy the text yourself.
2. Wait for the draft to appear in the task comments. Paste the reviewer
   message into the second app. It can read the brief and reply to the
   draft without seeing the first conversation.
3. Choose **Refresh and read the comments**. Check both authors and the
   facts in the draft before using it. You decide what to send.

Both apps need [connections to the same hub](connect.md) under distinct
identities in the same organization, with permission to read the task
through `session_packet` and list and append comments through `task_comment`.
If either app cannot find the task, check its workspace and access with
your administrator. Never paste credentials into the task or a chat.

The guide appears on open, unclaimed tasks with readable comments unless
the task is marked untrusted. Only the task number is filled into its
messages. The page does not launch an agent or grant access. The messages
are instructions for the assistants, not a policy enforcement mechanism.

## Screens

| Page | Path | What it shows and does |
|---|---|---|
| Needs you | `/ui/app/approvals`, `/ui/app/approvals/{id}` | The queue of approvals, questions and tasks that wait for the signed-in person (`coordination_manage` `needs_you`; questions are answered in place), then the React approvals inbox and detail view (legacy `/ui/inbox` and `/ui/approvals/{id}` answer `302 Found` to them): pending approvals with approve/deny (`POST /api/action/approval`), live one-shot passes, active reusable passes with CSRF-protected revoke (`POST /api/action/approval-pass` → `approval_pass_revoke`), expired passes, client-asserted caller provenance, what a pending `task_delete` would remove and what the requester says it is doing, separate attestation receipt strip, and live SSE updates. |
| Work & Task | `/ui/app/work`, `/ui/app/work?task={id}` | React task list and board grouped by status, filtered by project, priority and search, create-task form, and task detail drawer (update fields, append note, comments, add/remove dependencies, assistant handoff prompts). Legacy `/ui/work` and `/ui/tasks/{id}` answer `302 Found` to `/ui/app/work` and `/ui/app/work?task={id}` preserving query strings; classic `/ui/tasks*` POST form routes are retired. |
| Plans | `/ui/app/plans`, `/ui/app/plans/{id}` | Proposed plans (`work_proposal_list` / `work_proposal_get` / `work_proposal_decide`) with plain-text goals, per-item planned runs (agent, computer, backend, folder, time limit in minutes), approve/edit/reject controls (approving creates tasks only and starts nothing), opt-in **Approve and start** / **Preview start with edits** preview and confirmation (`work_proposal_start_preview` + `starts.expected_preview_sha256`, hidden unless `plan_start_approval_enabled` is on, with preview SHA-256, unchanged resolved folders, and review note in a closed **Technical details** disclosure) plus **Stop starts** (`work_proposal_starts_stop`, available even when the switch is off) with plain start states (`Ready to start`, `Started`, `Stopped`, `Expired`, `Cancelled: something changed`) and local-time dates, live SSE refresh for plan and start transitions on the detail view, and links from approved items to their tasks and pre-filled Start previews; plus legacy plans and delegations filtered by status. Legacy `/ui/plans` and `/ui/plans/{id}` answer `302 Found` to them preserving query strings. |
| Delegation | `/ui/app/delegations/{id}` | React view of one delegation's fields and spec. Legacy `/ui/delegations/{id}` answers `302 Found` to it preserving query strings. |
| Agents | `/ui/app/agents` | React unified per-agent roster with live sessions, claimed work, assigned unclaimed tasks waiting for a claim (with partial-read and truncation warnings), pending questions and approvals, last result, startability, and inline task assignment and messaging. Legacy `/ui/agents` answers `302 Found` to `/ui/app/agents` preserving query strings. |
| Messages | `/ui/app/messages` | React read-only mailbox view (`message_list`) filtered by recipient and unread, showing server-stamped `sender_kind`, expandable HTML-escaped bodies, trust levels, and task links. Legacy `/ui/messages` answers `302 Found` to `/ui/app/messages` preserving query strings. |
| Runs | `/ui/app/runs`, `/ui/app/runs/{id}` | React run list from every run store (`run_list`), newest first, filtered by agent and kind (the tool's filters) and by status (matched on the newest 200 runs, as `run_list` has no status filter); one run's fields (`run_get`) with links to its task, delegation and dispatch run. Legacy `/ui/runs` and `/ui/runs/{id}` answer `302 Found` to them preserving query strings. |
| Routines | `/ui/app/routines` | React routine list (`routine_list`) with each routine's trigger, schedule and paused state, and its five newest fire receipts: status, reason, the task the fire created and the workflow run. Legacy `/ui/routines` answers `302 Found` to it preserving query strings. |
| Costs | `/ui/app/costs` | React read-only cost ledger rollup (`cost_rollup`) grouped by org, agent, task, session, run, provider, model or billing, with time-range filters and incomplete/unknown-cost indicators. Legacy `/ui/costs` answers `302 Found` to it preserving query strings. |
| Memory | `/ui/app/memory`, `/ui/app/memory/{id}` | React memory note search and detail view. Legacy `/ui/memory` and `/ui/memory/{id}` answer `302 Found` to them preserving query strings. |
| Knowledge Graph | `/ui/app/kg`, `/ui/app/kg/entities/{id}`, `/ui/app/kg/review`, `/ui/app/kg/graph` | React local and global search (`kg_search`), entity detail and world-time timeline, governed review queue for proposed facts, `same_as` merges, contradictions and draft ontology publication (`kg_fact_review`, `kg_entity_merge`, `kg_ontology_publish`), and bounded inline-SVG `kg_path` / `graph_traverse` graph views. Legacy `/ui/kg`, `/ui/kg/entities/{id}`, `/ui/kg/review`, and `/ui/kg/graph` answer `302 Found` to them preserving query strings; classic `/ui/kg/review/*` POST form routes are retired. |
| Computations | `/ui/app/computations`, `/ui/app/computations/{id}` | React attested computation list and detail views (`computation_list`, `computation_get`) with explicit attestation gates (`Attested`, `Stale definition`, `Unattested`, and failure refusal banners that hide unverified headline figures), plus click-only `computation_verify` (`POST /api/tools/computation_verify`). Legacy `/ui/computations` and `/ui/computations/{id}` answer `302 Found` to them preserving query strings; classic `POST /ui/computations/{id}/verify` is retired. |
| Activity | `/ui/app/activity` | React live event ledger over `/api/events/stream`, filtered by channel prefix, prefixing foreign-organization originators as `org/name`, with on-demand `event_log_verify`. Legacy `/ui/activity` answers `302 Found` to `/ui/app/activity` (preserving `channel_prefix` and stripping `verify`); `/ui/activity/stream` is retired. |

Every read and write runs a registered tool through the same call wrapper as
MCP and the JSON API, as the request's caller with transport `ui`. Profiles,
policy, the approval gate and the ledger therefore apply to the UI unchanged.
`ua init` assigns the hub owner `[profiles] <owner> = "coordinator"` so Start,
Stop, Assign, Message, Accept and Send back work out of the box in an
authenticated browser session. Existing installs whose hub owner is still on
the narrower `operator` profile (or any session on a profile that omits one of
those tools) are not auto-rewritten: `GET /api/session` reports the active `profile`, `enforce_profile`,
`ui_capabilities` (including `approval_resolve` and `work_proposal_decide`),
and on cookie sessions `owner_dispatch_self_approve_enabled` and
`plan_start_approval_enabled`, so the Control Center hides opt-in controls when
switched off and tells the signed-in person before the click which setting to
change (`[profiles] <owner> = "coordinator"` in `config.toml`). A write that
the gate parks redirects back with a notice naming the pending approval. A tool the
caller's profile does not allow shows as an error in that section rather than
failing the page. Approve, deny and revoke run `approval_resolve`, which agent
profiles do not expose and which refuses self-approval, so an agent token
cannot clear its own gate through the UI. When
`approval_owner_dispatch_self_approve_enabled` is enabled (default `false`), a verified hub owner in `default` signed into
a live browser session (`UiSessionFence`) may approve their own one-shot
`dispatch_task` approval provided the live policy names no separation-of-duties
rule for `dispatch_task` (recorded as `self_approved: true`; decision-side
browser proof only; every other tool and credential keeps `self_approval`).

Composed API views (`GET /api/board` and `GET /api/tasks`) combine several
read-only tool calls (the Work board makes six `task_list` calls plus
dependency and delegation reads). For a **verified human's browser session**
(the session cookie) those reads run inside `page_reads`
(`ua_tools::registry`): every check applies as above, but a *skip-eligible*
call that succeeds leaves no `tool_calls` row, so viewing the board writes
nothing to the database. A call is skip-eligible when the tool is read-only,
no approval gate applies, it has no side effect for these arguments, and no
policy file is loaded.

Everything else records as usual:
- refusals reach the ledger;
- writes and gated calls record;
- reads with a side effect record: `session_list` reaps stale sessions,
  `memory_search` and `memory_get` (unless `count_access=false`) bump access
  counters, and `message_list` with a `session_id` is that session's
  heartbeat;
- with a policy file loaded, every call reserves its `tool_calls` row up
  front (rate limits and cooldowns must count it), so every page read is
  recorded.

A skip-eligible read that fails is recorded with `page = 1`. Error rates and
call statistics (`metrics_snapshot`, `perf_summary`, `check_anomalies`, the
call counts, `evidence_report`) leave those rows out, because their
successful siblings left none.

Any other caller is recorded. `GET /api/board` and `GET /api/tasks` for a
caller other than a human's browser session write **one** summary row per
view (tool `api_board` or `api_tasks`, outcome `ok` or the first inner
failure's code) instead of their inner reads, so agent activity, performance
and evidence reports still see the view. MCP and `/api/tools/{name}` calls
are never inside a page scope: each records one row.

The live feed (`/api/events/stream` for JSON clients and the React Activity
page) opens with one `event_log_query` call as the caller, so a profile or
policy that refuses that tool refuses the stream with the same status. Every
row, live or replayed, passes the same channel filter the tool applies. A
reconnect sends `Last-Event-ID` (the ledger seq) and gets the rows it missed
from the ledger; `/api/events/stream` also takes `?after_seq=`. A client too
slow for the live broadcast is caught up from the ledger the same way. When
a catch-up cannot be complete (more than 1000 matching rows, or a failed
read), the stream sends a `gap` event (`{"gap": true, "after_seq",
"until_seq", "reason"}`; the Activity page shows it as a row) instead of
skipping rows silently.

Values under secret-shaped keys (`token`, `secret`, `password`, `api_key`,
`authorization`, `cookie` and similar) are shown as `[redacted]` wherever the
UI prints JSON.

## The React app

`/ui/app` is the React Control Center. It serves:

- **Needs you** (`/ui/app/approvals`, detail at `/ui/app/approvals/{id}`): what
  waits for the signed-in person ([attention.md](attention.md), slice 3), then
  the approvals inbox replacing the classic server-rendered `/ui/inbox` and
  `/ui/approvals/{id}` pages (which return `302 Found` redirects so existing
  bookmarks and notification links keep working). It reads from
  `GET /api/approvals` and `GET /api/approvals/{id}`, resolves decisions via
  `POST /api/action/approval`, revokes reusable passes via
  `POST /api/action/approval-pass`, subscribes to live updates on
  `/api/events/stream?channels=…` (approval, question and task events; the
  detail page listens to `channel_prefix=agent.approval.`) with polling fallback
  when offline, keeps the pending heading as the live `approval_pending` row
  count with a separate attestation receipt strip, and labels
  `caller_provenance` as `Client-asserted (unverified)`.
- **Work** (`/ui/app/work`): a sortable list or a board, filters and the open
  task kept in the URL, task creation (`task_add`), the guided
  `?example=welcome` onboarding flow and two-assistant handoff prompts, full
  task detail (`platform_object_get`), diff-only inline editing (`task_update`),
  appending notes, threaded comments (`task_comment`), outgoing (`dependency_list`)
  and incoming (`graph_neighbors`) dependencies with add/remove, and live
  updates (`agent.task.`).
- **OAuth sign-ins** (`/ui/app/sign-ins`): active OAuth sessions and
  single-grant revocation.
- **Plans and Delegations** (`/ui/app/plans`, `/ui/app/plans/{id}`,
  `/ui/app/delegations/{id}`): proposed plans (`work_proposal_list`,
  `work_proposal_get`, `work_proposal_decide`) with plain-text goals,
  planned-run details (time limits shown in minutes in the form and preview
  while sent in seconds, dates in local time, default `reporting: final_only`
  hidden), single/batch approve, edit-and-approve, **Approve and start** /
  **Preview start with edits**, **Stop starts**, reject, plain
  `"approval did not finish"` display for interrupted `approving` items, plain
  start-state labels (`Ready to start`, `Started`, `Stopped`, `Expired`,
  `Cancelled: something changed`), plain one-sentence refusal notices with
  setting or tool names under closed **Technical details** disclosures, and
  links from approved items to their tasks and pre-filled `/ui/app/agents`
  Start previews (without starting runs automatically); plus read-only legacy
  plans and delegations from `plan_list`,
  `delegate_list`, `plan_get`, and `delegation_manage` with URL-synced status
  filters, independent panel refusal alerts, distinct 403 vs 404 error states,
  client-side positive-integer validation for delegation ids, and recursive
  secret-key redaction in delegation details (legacy `/ui/plans`,
  `/ui/plans/{id}`, and `/ui/delegations/{id}` answer `302 Found` to them
  preserving query strings).
- **Agents** (`/ui/app/agents`): unified per-agent view joining
  `agent_list`, open `session_list` (including multi-session agents, linked
  tasks, `"doing"` text/age, and activity), claimed `doing` tasks, open
  questions (`coordination_manage` `question_list`) and pending approvals
  (`approval_pending`) linked to `/ui/app/approvals`, newest finished run or
  7-day completed task (`run_list`, compact `task_list` in its own longer-lived
  query), and direct live-node startability (`node_list`: `ua can start this
  agent` only when the agent owns a live node advertising runnable backends,
  otherwise `started by hand / unknown`), with active or waiting agents first,
  `free` shown only for online or startable agents (`not running` otherwise),
  offline agents without work folded under one disclosure line, explicit
  partial-failure and truncation alerts that never mark an agent free or show a
  truncated task page as newest, inline click-only task assignment (`task_add`
  / `task_update` `next_owner`, never claiming, with per-draft idempotency keys,
  reassign/closed-task confirmation, and paired `message_send`), inline agent
  messaging and read-only reply threads (`message_list` and `message_send` with
  per-send `message_id`, direct person-to-agent conversation shown first behind
  a `Show all mail` toggle, replies restricted to messages the agent sent to the
  signed-in person, server-stamped `sender_kind` badges, and honest live-session
  vs mailbox-pull delivery notices, loaded lazily only when a panel is opened),
  inline Start and Stop controls for agents that own a live node with runnable
  backends (Start is shown only when the signed-in browser owner can
  self-approve one `dispatch_task` run; otherwise the card states plainly that
  another person must approve; Start parks first, displays the hub-stored
  approval payload via `DispatchPreview`, checks the parked working directory
  against the task's assigned `worktree_path`, confirms one-shot approval and
  replays the identical `dispatch_task`, revokes superseded passes on
  `approval_binding_changed` without auto-approving, offers Try again and
  Withdraw when approved-not-started, and reconciles lost responses before
  offering Start again; Stop appears only on live hub-dispatched runs via
  `dispatch_cancel`, never on manually opened sessions, and reports what was
  stopped and what was not confirmed), and SSE live refresh over
  `/api/events/stream` (legacy `/ui/agents` answers `302 Found` to
  `/ui/app/agents` preserving query strings).
- **Messages** (`/ui/app/messages`): read-only mailbox view from `message_list`
  with URL-synced recipient and unread filters, newest-first ordering,
  expandable HTML-escaped bodies, trust levels, and task links (legacy
  `/ui/messages` answers `302 Found` to `/ui/app/messages` preserving query
  strings).
- **Runs** (`/ui/app/runs`, detail at `/ui/app/runs/{id}`): read-only run
  receipts from `run_list` and `run_get` with URL-synced agent, kind, and
  client-side status filters (newest 200 runs), abandoned indicators, task /
  delegation / dispatch-run cross-links, a plain-text node run answer block
  (noting when an answer reached the 8,000-character limit), and recursive
  secret-key redaction in run details (legacy `/ui/runs` and `/ui/runs/{id}`
  answer `302 Found` to them preserving query strings).
- **Routines** (`/ui/app/routines`): read-only routine list from `routine_list`
  showing active and paused routines with their newest five fire receipts and
  links to created tasks and workflow runs (legacy `/ui/routines` answers
  `302 Found` to it preserving query strings).
- **Costs** (`/ui/app/costs`): read-only spend rollups from `cost_rollup` with
  URL-synced `group_by`, `since`, and `until` filters, exact micro-USD
  formatting, unknown-cost and incomplete-run indicators, and a direct
  `/api/costs` JSON link (legacy `/ui/costs` answers `302 Found` to it
  preserving query strings).
- **Memory** (`/ui/app/memory`, detail at `/ui/app/memory/{id}`): read-only
  note listing and search from `memory_list` and `memory_search` with
  URL-synced `?q=&tag=` filters, clickable tag chips, untrusted-data framing,
  `memory_get` with `count_access: false`, `superseded_by` cross-links, and
  `computation:` evidence links into `/ui/app/computations/{id}` (legacy
  `/ui/memory` and `/ui/memory/{id}` answer `302 Found` to them preserving
  query strings).
- **Computations** (`/ui/app/computations`, detail at
  `/ui/app/computations/{id}`): attested computation list and detail views
  from `computation_list` and `computation_get` preserving the fail-closed
  display gate (`Attested`, `Stale definition`, `Unattested` with withheld
  values, and failure refusal banners with `mismatch_code` and receipt/verdict
  IDs that never render values or rows), plus explicit click-only
  `computation_verify` with per-call CSRF and pending-approval banners linking
  to `/ui/app/approvals/{id}` (legacy `/ui/computations` and
  `/ui/computations/{id}` answer `302 Found` to them preserving query strings;
  classic `POST /ui/computations/{id}/verify` is retired).
- **Activity** (`/ui/app/activity`): newest-page ledger backfill from
  `event_log_query`, live updates over `/api/events/stream` via a `fetch()`
  `ReadableStream` SSE parser handling arbitrary dynamic channel names
  (including untrusted-data labels on `sdk.*` rows, `gap` banners, bounded
  `Last-Event-ID` reconnects, and terminal cache clearing on HTTP `401` or
  `auth_revoked`), channel-prefix presets, foreign-organization `org/name`
  originator prefixing, and explicit click-only hash-chain verification via
  `event_log_verify` (legacy `/ui/activity` answers `302 Found` preserving
  `channel_prefix` and stripping `verify`; `/ui/activity/stream` is retired).
- **Knowledge Graph** (`/ui/app/kg`, `/ui/app/kg/entities/{id}`,
  `/ui/app/kg/review`, `/ui/app/kg/graph`): local and global search
  (`kg_search`) with bounded episode evidence lookups, empty-query vocabulary
  and review overview (`kg_ontology_get`, `kg_review_queue`) with independent
  panel refusals, entity detail (`kg_entity_get`, `kg_entity_timeline`,
  `graph_neighbors`) with `resolved_from` survivor banners and React
  cross-links, governed review queue with explicit click-only
  `kg_fact_review`, `kg_entity_merge`, and `kg_ontology_publish` actions
  (per-call CSRF and `202` pending-approval banners linking to
  `/ui/app/approvals/{id}`), bounded pure-React inline-SVG `kg_path` and
  `k_hop` (`graph_traverse`) views capped at 36 nodes / 72 edges, verbatim
  untrusted-data framing across all four screens, and 401 cache clearing out of
  `Promise.allSettled` (legacy `/ui/kg`, `/ui/kg/entities/{id}`,
  `/ui/kg/review`, and `/ui/kg/graph` answer `302 Found` to them preserving
  query strings; classic `/ui/kg/review/*` POST routes are retired).

Every Control Center navigation screen is now served by the React app under
`/ui/app`; all legacy classic routes (`/ui/inbox`, `/ui/approvals/{id}`,
`/ui/work`, `/ui/tasks/{id}`, `/ui/plans`, `/ui/plans/{id}`,
`/ui/delegations/{id}`, `/ui/agents`, `/ui/messages`, `/ui/runs`,
`/ui/runs/{id}`, `/ui/routines`, `/ui/costs`, `/ui/memory`, `/ui/memory/{id}`,
`/ui/kg`, `/ui/kg/entities/{id}`, `/ui/kg/review`, `/ui/kg/graph`,
`/ui/computations`, `/ui/computations/{id}`, and `/ui/activity`) answer
`302 Found` to their `/ui/app` views (or `200 OK` with `HX-Redirect` and
`Vary: HX-Request` when requested with `HX-Request: true`).

The source is in [`web/`](../web): React, Vite, Tailwind, and TanStack Router,
Query and Table. The build is committed in `crates/ua-server/static/app`, so
building the hub needs no Node. After a change in `web/`:

```sh
cd web
npm ci --ignore-scripts
npm test
npm run build      # commit the changed files in crates/ua-server/static/app
```

CI fails when the committed build is not what `web/` builds. For development,
run a local hub with `enforce_auth = false` and then `npm run dev`, which
serves the app at `/ui/app/` and proxies `/api` to `http://127.0.0.1:8765`
(set `UA_HUB` for another address).

The app reads and writes through `/api/tools/{name}` and listens on
`/api/events/stream`, so profiles, policy, the approval gate and the ledger
apply as for any caller. Unlike the server-rendered pages, its reads are
ordinary API calls and each leaves a `tool_calls` row, also for a person's
browser session. Live updates refetch at most once every two seconds.

## Signing in

The header links to `/login`; signing out is a small form that posts to
`/logout` with the browser session's CSRF token (the route takes no GET, and
the page runs no inline script). The UI uses the same
authentication as the rest of the hub: with `enforce_auth` on (the default)
every `/ui` request needs a signed-in identity; with it off, a request without
credentials runs as the local anonymous caller, which suits a hub bound to
`127.0.0.1`. Do not turn `enforce_auth` off on a hub reachable from other
machines.

## Security

- **CSRF.** One check, `ui::csrf::protect`, guards every state-changing
  `/ui` request. For a signed-in browser session the token is the session's
  own CSRF token (the one `GET /api/session` returns). Without a session (a
  bearer token, or local anonymous use) it is a random token in the
  `ua_csrf` cookie (`SameSite=Strict`, `HttpOnly`, path `/ui`, `Secure` over
  HTTPS), issued on the first page. Pages render that token into
  `hx-headers`, so htmx sends it as `X-CSRF-Token`; plain forms carry it in
  a hidden `_csrf` field. A POST without a matching token, with a
  cross-site `Sec-Fetch-Site`, or with an `Origin` that matches neither the
  host the request names nor the origin of `public_url` is refused with
  `403`. `X-Forwarded-Host` and `X-Forwarded-Proto` count only from a peer
  in `trusted_proxies` (see [auth.md](auth.md#forwarded-headers)).
- **Headers.** UI responses carry a Content-Security-Policy with no inline
  script or style and no framing, plus `X-Content-Type-Options: nosniff`
  and `X-Frame-Options: DENY`. The sign-in, passkey and OAuth consent pages
  outside `/ui` have their own policy (`default-src 'none'`, script and
  style from the hub only, no `'unsafe-inline'`); their script and style are
  the files `/login/assets/login.js` and `/login/assets/page.css`.
- **Host check.** `/ui` and `/api` refuse a request naming a host outside
  `allowed_hosts` and the `public_url` host. The names checked are the
  `Host` header and, for HTTP/2 (which may send no `Host`), the
  `:authority`; every name present must be allowed.

## Compatibility API

For the TypeScript SDK, the hub also serves the Python Control Center's JSON
routes with the same request and response shapes:

| Route | Backed by |
|---|---|
| `GET /api/tasks`, `POST /api/tasks` | `task_list`, `task_add` |
| `POST /api/action/task` | `task_update` |
| `POST /api/action/approval` | `approval_resolve` (verified human only) |
| `POST /api/action/approval-pass` | `approval_pass_revoke` (verified human only) |
| `GET /api/approvals`, `GET /api/approvals/{id}` | `approval_pending` (including active `reusable_passes`), one approval row |
| `POST /api/approvals/request` | the approval gate, request only: the same grant, profile, policy and prod-action checks as a call, typed arguments, and the payload the tool's own gate binds (a secret is never stored); `409` for a tool nothing gates and for one that binds its approval when called (see [sdk.md](sdk.md)) |
| `GET /api/sessions` | `session_list` |
| `GET /api/capability-catalog` | the tool registry, grouped by family |
| `GET /api/board` | `task_list`, `dependency_list`, `delegate_list` (page reads: no rows for a browser session, one `api_board` row otherwise) |
| `GET /api/nodes` | `node_list` |
| `POST /api/node/register`, `POST /api/node/heartbeat` | `node_register`, `node_heartbeat` (agent token only) |
| `GET /api/runs`, `GET /api/runs/{run_id}` | `run_list`, `run_get` |
| `GET /api/platform/manifest`, `GET /api/platform/objects/{kind}[/{id}]` | `platform_manifest`, `platform_object_get` |
| `GET /api/evidence`, `POST /api/evidence` | `evidence_report`, `evidence_append` |

The runs, platform and evidence routes and what the SDK can rely on are in
[sdk.md](sdk.md). The node routes are served, including the node wake, config
and session-credential routes under `/api/node/` and
`GET /api/nodes/acceptance` (see [nodes.md](nodes.md)). Any other `/api/nodes/*`
path is retired rather than pending: native-session resume and adopt are
designed as a redesign on the node work queue and discovered native sessions
are deferred behind it ([parity.md](parity.md)), so those paths answer `501`
with `{"error": "not_implemented", "capability": "nodes"}` and a message naming
that. The provenance graph and other `/api/platform/*` paths outside the
manifest and objects, and the evidence export, answer `501` with
`{"error": "not_implemented", "capability": "..."}` until they are built.
`/api/work-products*` answers `501` too: work products are being redesigned as
generic deliverables ([parity.md](parity.md)).

## Third-party files

Third-party front-end bundle notices and licenses are listed in
[THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).
