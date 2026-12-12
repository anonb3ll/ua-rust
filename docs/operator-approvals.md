# Operator Approvals Across Slack, Microsoft Teams, and Mobile Push

Status: **S0 design document** (task `#3005`). Implementation slices S1–S4 are
sequenced below; S3 (direct interactive Approve/Deny buttons in chat) is gated
on explicit maintainer sign-off for **Decision D-1**, and S2 (mobile push) is
guided by **Decision D-2**.

## Purpose

An operator should be notified where they already work — Slack, Microsoft
Teams, or a mobile device — when an agent parks a gated action, and every
decision must remain cryptographically bound to the exact tool, arguments, and
target revision (head/digest) the agent presented.

This document reconciles the hub's existing approval, Slack, notification,
passkey, and offline-evidence seams with the notify-only notifier baseline
(`#2724`, `docs/sdk.md:6-8`) and the planned passkey-mandatory approval model
(`docs/executor.md:854-916`), records the upfront maintainer decisions needed
before chat-resolution code is written, and defines the security contract and
delivery slices (S0–S4).

---

## 1. Reconciling Existing Seams and the `#2724` Baseline

### 1.1 Verified current state in `ua-rust`

| Seam | Current behavior | Verified location |
|---|---|---|
| Approval queue & exact payload binding | `approvals::gate` / `gate_via` canonicalize arguments (`ua_core::canonical::to_string`), compute `payload_sha256(tool, args)`, match `(org_id, tool, payload, requester)` strictly per organization, reuse an identical pending row on retry, and enforce one-time pass TTLs. `stale_pass` detects a live pass whose target/head/arguments changed. | `crates/ua-tools/src/approvals.rs:164-190`, `:417-454`, `:486-651` |
| Resolution, authority & separation of duties | `approval_resolve` enforces `ua_org::authz::human(&caller)` (`ActorKind::Human` / `Authority::Operator`), refuses self-approval (`is_requester` + label check), enforces independent approver on deliverable releases (`deliverables::require_independent_approver`), enforces `ua_org::authz::require_same_org`, records `approvals.resolved_transport`, and appends `agent.approval.resolved` with `transport`, `payload_sha256`, `resolver_is_requester`, and `resolved_by_kind`/`resolved_by_id`. | `crates/ua-tools/src/approvals.rs:61-66`, `:967-1125`; `crates/ua-org/src/authz.rs:27-40`, `:362-390`; `crates/ua-tools/src/families/deliverables/files.rs:309-320` |
| High-risk (`always_gated`) & config gates | `ToolDef::always_gated` (`registry.rs:57`, `:615`) marks critical tools (deliverable release, harness config apply, managed secrets, MCP server registration, org settings, dispatch, GitHub credentials, lifecycle, git push/merge). `config_revision_manage` gates `commit` and `rollback` under `config_revision_commit` / `config_revision_rollback`, binding the live file hash. | `crates/ua-tools/src/registry.rs:57`, `:601-639`; `crates/ua-tools/src/config_revisions.rs:17-24`, `:70-73` |
| `Transport::Slack` trust level | Explicitly defined as untrusted relative to a browser/passkey session: *"Never treated as more trusted than `Http`; it is not a browser or passkey session."* | `crates/ua-core/src/identity.rs:46-49` |
| Slack ingress (HTTP + Socket Mode) | `POST /api/slack/commands` and `POST /api/slack/events` verify constant-time HMAC-SHA256 `X-Slack-Signature` over `v0:{timestamp}:{body}` with a 300-second replay window (`SIGNATURE_MAX_AGE_S`), dedupe via `ua_ingress::inbound` (`request_sha`, `trigger`, `event`), and map `(team_id, user_id)` via TOML-only `slack_identities` + `ua_org::people::hub_owner_label`. Socket Mode opens an outbound TLS WebSocket via `apps.connections.open` (`policy::SLACK_WEB_API` + `policy::SLACK_SOCKET`), reuses the same admission pipeline with `envelope_sha`, and currently acknowledges and ignores `interactive` envelopes. `/approve <id>` requires `can_approve = true` and is accepted only as a slash command (refused on Events API). Outbound `chat.postMessage` is not implemented; only ephemeral replies to `https://hooks.slack.com` (`policy::SLACK_RESPONSE_URL`) exist. | `crates/ua-tools/src/families/slack.rs:73`, `:127-156`, `:205-214`, `:265-280`, `:428-511`, `:882-891`, `:949-990`, `:1208-1253`; `crates/ua-server/src/slack_api.rs:55-57`, `:121-138`, `:175-320`, `:511-515`; `crates/ua-server/src/slack_socket.rs:449-478`; `docs/slack.md:103-107`, `:135-151`, `:386`, `:485-487` |
| Outbound notifications (`notify`) | `notify_outbox` and `pending_notifications` are tenant-scoped (`organization.v1.tools.notify`). Hub-level `notify_webhook_url` serves only `default` org (`webhook_for`). Delivery uses `ua_ingress::Outbound::pinned(policy::NOTIFY_WEBHOOK, ...)` (`no_proxy`, `max_redirects: 0`, cloud-metadata blocked, `Request::secret_header`, plain-HTTP credentials refused outside loopback). Hub-originated events already reuse `notify::send_event` (e.g., `review_ready`). | `crates/ua-tools/src/families/notify.rs:62-109`, `:174-225`, `:264-314`, `:469-489`; `crates/ua-ingress/src/policy.rs:323-336`; `crates/ua-ingress/src/outbound.rs:458`, `:517`; `crates/ua-tools/src/families/continuity/workflow.rs:1200` |
| Control Center & passkeys | Browser sessions authenticate via WebAuthn passkeys (`/login/passkey/start\|finish`, `/login/passkeys`) with CSRF protection and `Host` checks. Approvals are listed at `/ui/inbox` and resolved at `POST /ui/approvals/{id}/resolve` (transport `ui`), plus JSON routes `GET /api/approvals`, `GET /api/approvals/{id}`, and `POST /api/action/approval`. There is not yet a dedicated `GET /ui/approvals/{id}` deep-link view. | `crates/ua-server/src/login.rs:135-142`; `crates/ua-server/src/ui/mod.rs:46-47`; `crates/ua-server/src/ui/inbox.rs:78-126`; `crates/ua-server/src/compat_api.rs:60-64`; `docs/ui.md:14`, `:96-120` |
| Offline evidence verification | `export_schema.rs` allow-lists `agent.approval.requested`, `agent.approval.resolved` (with `transport: Label`, `payload_sha256: Hex`, `resolver_is_requester: Bool`, `resolved_by_kind`, `resolved_by_id`, `actor`), and `agent.approval.consumed`. Offline approval receipts bind `action_digest`, `tool`, `decision`, `resolver.transport`, `expires_at`, and `resolver_is_requester` directly to the hash-verified ledger event. | `crates/ua-store/src/evidence_bundle/export_schema.rs:143-181`; `docs/evidence-export.md:362-430` |

### 1.2 Reconciling `#2724` (notify-only baseline) and passkey step-up

Two prior design commitments must be reconciled cleanly:

1. **Notify-only notifier (`#2724` / `docs/sdk.md:6-8`):** When the TypeScript
   SDK moved into `ua-rust`, the legacy approval bot
   (`@unified-agent/approval-client`) was deliberately omitted because the
   hub's approval notifier is intended to be **notify-only**, linking to the
   hub's approval page where the human signs in to decide.
2. **Passkey step-up (`docs/executor.md:854-916`):** The executor security
   design specifies that once per-approval WebAuthn step-up is enforced, chat
   adapters such as Slack `/approve` cannot carry a WebAuthn assertion and
   reply with a Control Center link instead (`docs/executor.md:902-905`).

At the same time, operators need low-latency mobile and chat visibility when
agents park on an approval, without polling `/ui/inbox`.

**Baseline architecture:** **Notify-and-deep-link-to-passkey** is the safe
default across every channel — Slack, Microsoft Teams, and mobile push (Web
Push / ntfy / Pushover). It delivers immediate operator value with:

- **Zero trust downgrade:** No chat vendor, workspace admin, or push relay
  gains approval authority.
- **Zero conflict with `#2724` or passkey step-up:** The operator clicks the
  notification, lands on `/ui/approvals/{id}`, authenticates with their
  browser passkey/session (`Transport::Ui`), inspects the exact payload and
  diff, and decides.
- **Clean extension point:** If the maintainer opts into direct chat buttons
  for low-risk tools under Decision D-1, they layer on top of the same
  digest-bound card format and audit trail without weakening the default.

---

## 2. Maintainer Decisions Required Upfront

Before implementation crosses from notify-only (S1–S2) into direct chat
resolution (S3), two explicit decisions are required.

### Decision D-1: May Slack/Teams interactive buttons directly satisfy an approval?

| Option | Behavior | Security & audit posture |
|---|---|---|
| **Tier 1 (Default — ships first in S1–S2)** | **Notify-and-deep-link only.** Slack cards, Teams Adaptive Cards, and mobile push carry the opaque `approval_id`, `tool`, truncated safe summary (never secret args), `payload_sha256` prefix, and a deep link to `<public_url>/ui/approvals/<id>`. The operator approves or denies in the Control Center with a passkey/session (`transport = "ui"`). | Zero trust downgrade; zero chat-channel resolution authority; 100% aligned with `#2724` (`docs/sdk.md:6-8`) and passkey step-up (`docs/executor.md:854-909`). |
| **Tier 2 (Opt-in per policy / tool risk tier — gated on maintainer sign-off for S3)** | **Signed interactive Approve/Deny buttons for policy-allow-listed normal-tier tools only.** Buttons are rendered and accepted **only** when (a) the hub policy explicitly allow-lists the tool for chat resolution, (b) the operator's channel identity binding enables it, and (c) the tool is **not** high-risk. **Never permitted** without a browser passkey step-up for: `always_gated` tools (`registry.rs:57`), `config_revision_commit` / `config_revision_rollback` (`config_revisions.rs:71-73`), separation-of-duties release tools (`deliverables/files.rs:309-320`), or red-tier policy/secret/identity mutations. | Preserves passkey-only protection on high-risk actions while allowing one-tap approval on explicitly allow-listed routine gates. Records `transport = "slack"` or `"teams"` on `approvals.resolved_transport`, `agent.approval.resolved`, `tool_calls.transport`, and offline evidence receipts so auditors can distinguish passkey-verified `ui` approvals from chat-resolved approvals. |

**Additional D-1 sub-questions to record at sign-off:**

1. **Interactive Deny:** Because denying an approval fails safe (mirroring
   `docs/executor.md:889-890`, where deny needs no passkey assertion), should
   signed interactive **Deny** buttons be permitted under Tier 1/S3 even when
   **Approve** requires a passkey deep link, or should S1 remain strictly
   read-only notify + deep-link?
2. **Interaction with `docs/executor.md:902-905`:** When per-approval WebAuthn
   step-up lands, does Tier 2 remain available for explicitly allow-listed
   non-red tools, or does passkey step-up supersede all chat approvals
   (retiring both `/approve` and interactive Approve buttons)?

**Recommendation:** Adopt **Tier 1** as the unconditional default (ship S1–S2
immediately without blocking on D-1). Require explicit maintainer sign-off
before starting S3, and if Tier 2 is approved, keep the `always_gated` /
`config_revision_*` / release-tool denylist hardcoded (non-overridable by
policy) so a misconfigured policy file cannot weaken red-tier gates.

### Decision D-2: Mobile push transport priority

| Transport | Pros | Cons |
|---|---|---|
| **Web Push (VAPID, RFC 8030 / 8291 / 8292)** | Standards-based; built into desktop browsers, Android Chrome/Firefox, and iOS 16.4+ Home Screen PWAs; zero app-store review or native app binary; end-to-end payload encryption (`aes128gcm`) between hub and browser. | Requires HTTPS (`public_url`) and a minimal PWA manifest + service worker served from the hub; browser push relay (Apple/Google/Mozilla) still sees push metadata (timing, endpoint). |
| **ntfy / Pushover webhooks** | Immediately familiar to self-hosters; ntfy can be fully self-hosted on a private network; close to existing `notify.rs` (`NOTIFY_WEBHOOK`); Pushover covers operators who already run it on iOS/Android. | No browser-native encryption for Pushover/hosted ntfy (payload must remain strictly metadata-only); requires the operator to install a third-party client app. |
| **Native APNs / FCM** | Native mobile UX and rich OS notification actions. | Requires shipping, signing, and maintaining dedicated iOS/Android apps, vendor developer accounts, and app-store distribution. |

**Recommendation:** Prioritize **Web Push (VAPID) + ntfy/Pushover** in S2
(self-hostable, zero vendor lock-in, no native mobile app required). Defer
native APNs/FCM unless a dedicated native mobile app is later adopted.

---

## 3. Cryptographic Binding to Exact Head / Arguments and Anti-Spoofing

### 3.1 Exact `(org_id, approval_id, payload_sha256)` binding

The hub's approval gate already binds every parked call to the SHA-256 of its
canonical argument JSON (`approvals::payload_sha256`,
`crates/ua-tools/src/approvals.rs:164-190`), which commits to the exact tool
arguments — including repository commit head, deliverable revision SHA-256,
target file digest (`config_revisions.rs:20-22`), or harness diff base. If an
agent retries with a modified head or argument, `gate_via` parks a **new**
approval row with a new `approval_id` and `payload_sha256`, and `stale_pass`
(`approvals.rs:417-454`) flags the drift.

Every external notification and interactive callback must preserve this exact
binding end-to-end:

1. **Notification cards & deep links:**
   - Every Slack Block Kit card, Teams Adaptive Card, and ntfy/Pushover/Web Push
     alert carries `(approval_id, tool, payload_sha256_prefix)` and links to
     `<public_url>/ui/approvals/<approval_id>?sha256=<prefix>`.
   - `GET /ui/approvals/{id}` loads the row scoped to the signed-in caller's
     `org_id` (`approvals::get`, `approvals.rs:850-857`), recomputes
     `payload_sha256(&row.tool, &row.payload)`, displays the full hex digest
     and tool-specific diff (`row.display`), and highlights a mismatch banner
     if the query prefix does not match or if the row is no longer `pending`.
   - `POST /ui/approvals/{id}/resolve` carries the full `expected_payload_sha256`
     in a hidden form field so even a browser approval fails closed if the row
     was somehow replaced or resolved concurrently.
2. **Interactive callbacks (Tier 2 / S3):**
   - Each interactive Approve/Deny button encodes a structured action value
     containing `(org_id, approval_id, payload_sha256, decision)` (and never
     trusts client-supplied tool names, arguments, or requester labels).
   - `approval_resolve` (`ResolveArgs`, `approvals.rs:880-890`) gains an
     optional `expected_payload_sha256: Option<String>` field — **mandatory**
     when called from any chat interactive adapter.
   - Inside the single write transaction (`approvals.rs:1002`), the hub checks:
     - `row.org_id == caller.org_id` (foreign org answers `not_found`, never
       confirming existence);
     - `row.status == "pending"` — otherwise fails closed with
       `already_resolved` (`409 Conflict`);
     - `payload_sha256(&row.tool, &row.payload) == expected_payload_sha256` —
       otherwise fails closed with `approval_mismatch` and writes no state
       change.
   - Note that the existing slash command `/approve <id>` (`slack.rs:882-891`)
     accepts only a numeric ID without a digest; interactive cards improve on
     this by binding the exact `payload_sha256` in the card action payload.

### 3.2 Slack verification and anti-spoofing

- **Transport authentication:**
  - HTTP interactive route (`POST /api/slack/interactions`, S3): shares
    `slack_api.rs:98-138` verbatim — 64 KiB `DefaultBodyLimit`, constant-time
    HMAC-SHA256 `X-Slack-Signature` over `v0:{timestamp}:{raw_body}` before
    parsing, 5-minute replay window (`SIGNATURE_MAX_AGE_S = 300`,
    `slack.rs:73`), and 401 before opening any database transaction.
  - Socket Mode (`crates/ua-server/src/slack_socket.rs:449-478`): outbound TLS
    WebSocket authenticated via `apps.connections.open` (`policy::SLACK_WEB_API`
    + `policy::SLACK_SOCKET`), reusing `envelope_sha` (`slack.rs:265-280`) as
    the replay key. When S3 enables `interactive` envelopes (currently ignored
    at `slack_socket.rs:467-468`), both HTTP and Socket Mode feed the same
    `admit_claimed` transaction.
- **Replay & dedupe:** Record the signed request hash or `envelope_sha`
  (`kind = "request_sha"`, 10-minute retention) and the interaction's unique
  delivery key (`action_ts` / `trigger_id`, extending `DeliveryKind` in
  `slack.rs:297-302`) in `ua_ingress::inbound` (`source = "slack"`).
- **Identity & authority:**
  - Resolve `(team_id, user_id)` strictly through explicit hub-managed
    identity bindings (`slack_identities` in TOML today, backed by
    `users.id` + `org_memberships` once per-org channel bindings land).
    Never read Slack `user_name`, display name, or email (`docs/slack.md:97-98`,
    `slack_api.rs:353`).
  - Re-check live authority on every callback (`ua_org::people::hub_owner_label`
    and `ua_org::authz::human` today; `ua_org::authz::require_org_role` with
    active-org and active-user checks once org memberships govern approvals,
    `crates/ua-org/src/authz.rs:226-329`).
  - Enforce `approvals.rs:1031` (separation of duties: requester cannot
    approve) and `deliverables/files.rs:309-320` (independent approver).
  - Keep `Transport::Slack` (`crates/ua-core/src/identity.rs:46-49`) strictly
    below browser/passkey trust so high-risk gates always require `Transport::Ui`.

### 3.3 Microsoft Teams verification and anti-spoofing

- **Outbound-only notifications (S1):**
  - Supports either a Teams **Workflows / Incoming Webhook** (Power Automate
    workflow URL, operator-configured HTTPS) or a Teams **Bot** posting
    Adaptive Cards to a configured channel/conversation via Bot Framework REST.
  - Under Tier 1 (S1), Adaptive Cards contain an `Action.OpenUrl` button
    pointing to `<public_url>/ui/approvals/<id>?sha256=<prefix>` — zero
    inbound endpoint required.
- **Inbound interactive callbacks (Tier 2 / S3, e.g. `POST /api/teams/messages`):**
  - **JWT verification before any state:** Validate the Bot Framework /
    Microsoft Entra ID bearer JWT (`Authorization: Bearer <token>`):
    - Enforce `iss` against Microsoft's Bot Framework / Entra issuer set,
      `aud` equal to the configured Microsoft App ID, `exp`/`nbf` with tight
      clock skew (at most 300 seconds), and explicit algorithm allow-list
      (`RS256` only — refuse `none` and symmetric algorithms).
    - Fetch Microsoft OpenID configuration and JWKS keys strictly via
      `ua_ingress::Outbound` under a dedicated HTTPS public-only policy
      (`ENTRA_JWKS`), pinned to official Microsoft identity hosts
      (`login.botframework.com`, `login.microsoftonline.com`). Never honor
      untrusted `jku`/`x5u` headers or arbitrary issuer discovery URLs.
    - Cache JWKS in memory with bounded TTL and refresh on unknown `kid`
      (rate-limited to prevent key-miss DoS).
  - **SSRF defense on `serviceUrl`:** Bot Framework invokes include a
    `serviceUrl` field telling the bot where to send replies or card updates.
    **Never blindly POST to an unvalidated `serviceUrl`.** Validate that
    `serviceUrl` is `https://`, default port, no userinfo/fragment, and its
    host matches an explicit allow-list of official Teams / Bot Framework
    regional service domains (e.g., `smba.trafficmanager.net`,
    `*.botframework.com`), enforced again at connect time by `ua_ingress::Outbound`
    with `Addresses::Public` and `max_redirects: 0`.
  - **Replay & dedupe:** Record the Teams activity ID and invoke hash in
    `ua_ingress::inbound` (`source = "teams"`).
  - **Identity & authority:** Map `(channelData.tenant.id, from.aadObjectId)`
    explicitly to a verified `users.id` + `org_id` membership. Never trust
    `from.name`, display names, or email claims. Re-verify `Authority::Operator`
    / `OrgRole` and `org_active` on every callback.
  - **Transport recording:** Add `Transport::Teams` (`"teams"`) to
    `ua_core::identity::Transport` (`crates/ua-core/src/identity.rs:39-50`)
    with the same trust rule as `Transport::Slack` (never treated as a browser
    or passkey session). Because `export_schema.rs:166` types `transport` as
    `FieldType::Label` (`[A-Za-z0-9._:@/+-]`), `"teams"` exports cleanly in
    offline evidence bundles and approval receipts with no breaking schema
    change.

### 3.4 Mobile push and deep links (zero-secret payload rule)

Push notification intermediaries — Apple Push Notification service, Firebase /
Google Web Push, Mozilla Autopush, Pushover, and hosted ntfy servers — are
**untrusted third parties**. Even with RFC 8291 payload encryption on Web Push,
notification text is rendered on locked screens, paired watches, and OS
notification histories.

Therefore, **mobile push payloads MUST carry zero secret arguments, zero raw
tool payloads, and zero private file contents or diffs:**

```json
{
  "approval_id": 42,
  "org": "default",
  "tool": "git_push",
  "payload_sha256_prefix": "9f86d081884c",
  "url": "https://hub.example.com/ui/approvals/42?sha256=9f86d081884c"
}
```

Rules for mobile push and deep links:

1. **No raw payload fields:** Never include command lines, diffs, message
   bodies, file paths containing user data, or secret-shaped values in push
   payloads.
2. **No bearer or action tokens in URLs:** Deep links are plain Control Center
   paths (`/ui/approvals/{id}?sha256=<prefix>`). Clicking a link on a signed-out
   device redirects to `/login?next=/ui/approvals/{id}%3Fsha256%3D...`
   (`docs/auth.md:23-24`), requiring passkey authentication before any approval
   details are rendered or any action is taken.
3. **Open-redirect guard on `next`:** `/login` already restricts `next` to
   same-origin relative paths; deep-link validation must preserve that rule so
   crafted query strings cannot redirect outside the hub.
4. **Subscription authentication:** Registering or removing a Web Push
   subscription (`POST /api/push/subscriptions`, `DELETE /api/push/subscriptions/{id}`)
   requires a signed-in human browser session (`ua_session` + CSRF token) and
   binds the subscription to `(org_id, user_id)`. Subscriptions are deleted
   immediately when the user's credentials are revoked or membership ends
   (`crates/ua-server/src/login.rs:550-585`).

---

## 4. Egress, Secret Hygiene, and Multi-Org Isolation

### 4.1 Guarded egress via `ua_ingress::Outbound`

Per `AGENTS.md:27` and `tests/ingress_guard.rs`, all outbound HTTP calls must
route through `ua_ingress::Outbound` with named policies in
`crates/ua-ingress/src/policy.rs`. Every client inherits `no_proxy()`
(`crates/ua-ingress/src/outbound.rs:517`), DNS-connect-time address
verification (blocking unspecified, link-local, cloud-metadata, multicast, and
reserved ranges), and origin-bound `Request::secret_header`
(`outbound.rs:458`).

| Channel / call | `ua_ingress` policy | Scheme & hosts | Address class | Redirects |
|---|---|---|---|---|
| Slack Web API (`chat.postMessage`, `chat.update`) | Existing `SLACK_WEB_API` (`policy.rs:183-196`) | `HttpsOnly`, `Exactly(&["slack.com"])`, default port | `Public` | `0` |
| Slack `response_url` ephemeral/card reply | Existing `SLACK_RESPONSE_URL` (`policy.rs:165-178`) | `HttpsOnly`, `Exactly(&["hooks.slack.com"])`, default port | `Public` | `0` |
| Teams Bot Framework replies / card updates | New `TEAMS_BOT_API` | `HttpsOnly`, `DomainsAndSubdomains` pinned to official Teams/Bot Framework service hosts, default port | `Public` | `0` |
| Teams Workflows / Incoming Webhook | New `TEAMS_WEBHOOK` (pinned via `Outbound::pinned`) | `HttpsOnly`, pinned to operator-configured HTTPS webhook host | `Public` | `0` |
| Microsoft Entra / Bot Framework JWKS | New `ENTRA_JWKS` | `HttpsOnly`, `Exactly(&["login.botframework.com", "login.microsoftonline.com"])`, default port | `Public` | `0` |
| Web Push (VAPID) delivery | New `WEB_PUSH` | `HttpsOnly`, `Any` host (validated push service URL), default port | `Public` (strictly blocks loopback, RFC 1918, link-local, cloud metadata) | `0` |
| Pushover API | New `PUSHOVER_API` | `HttpsOnly`, `Exactly(&["api.pushover.net"])`, default port | `Public` | `0` |
| Self-hosted ntfy / generic webhook | Existing `NOTIFY_WEBHOOK` (`policy.rs:323-336`, `Outbound::pinned`) | `HttpOrHttps`, pinned origin; cleartext secrets refused off loopback | `OperatorConfigured` | `0` |

### 4.2 Secret hygiene and ledger classification

- **Credential storage:** Channel secrets (`UA_SLACK_BOT_TOKEN`, Teams app
  secret or webhook URL, VAPID private key, Pushover app/user keys, ntfy
  bearer token) are held as `secrecy::SecretString`, loaded from environment
  or encrypted hub secret storage, never written to `config.toml` examples or
  logs, and never echoed in tool outputs or error strings (matching
  `notify.rs:239-262`).
- **Safe card summaries:** Slack and Teams notification cards display only
  `approval_id`, `tool`, requester label, `payload_sha256` prefix, created
  timestamp, and a bounded safe summary produced through the same
  secret-redaction filter as the Control Center UI (`docs/ui.md:79-81`,
  `registry.rs:644-646` `gate_payload` projection). Full arguments and diffs
  are inspected in the Control Center after passkey sign-in.
- **Evidence egress allow-list:** Every new ledger channel introduced by S1–S4
  (e.g., `agent.approval.notify.*`, `agent.teams.*`, `agent.push.*`) must be
  explicitly classified in `CHANNEL_RULES`
  (`crates/ua-store/src/evidence_bundle/export_schema.rs:141-388`) so
  `every_hub_channel_is_classified_for_egress` passes and no free text or
  channel secrets leak into offline evidence bundles.

### 4.3 Multi-org isolation

Approval notification routing follows the strict tenant boundary already
enforced by `approvals.rs:8-14` and `notify.rs:22-30,174-179`:

1. **No cross-org credential or destination sharing:** Hub-level configuration
   (`UA_SLACK_BOT_TOKEN`, `slack_identities`, `notify_webhook_url`, hub-level
   Teams/ntfy/Pushover settings) belongs exclusively to `default` org
   (`ua_core::DEFAULT_ORG`). Approvals parked in another organization are never
   dispatched to default-org channels.
2. **Per-org routing tables (S4):** Non-default organizations configure their
   own notification destinations and channel identity bindings in tenant-scoped
   tables carrying `org_id` with `*_org_exists` and `*_org_immutable` triggers
   (matching `ua_store::org::tenant_part`).
3. **Scoped queries & callbacks:** Every outbound dispatch queries only the
   approval's own `org_id` destinations; every inbound interactive callback
   binds the mapped user's `org_id` and resolves through `approvals::get(tx, &caller.org_id, id)`,
   so another organization's approval answers `not_found`.
4. **ORG-EVENT-DEFAULT compliance:** Until per-org ledger partitioning lands,
   notification and channel ledger events for non-default organizations scrub
   labels and set `originator = "system"` (`approvals::ledger_originator`,
   `approvals.rs:115-117`, `notify.rs:368-381`).

### 4.4 Rate limiting, idempotency, and fail-open delivery

- **Idempotent dedupe keys:** When `approvals::park` (`approvals.rs:615-651`)
  creates a new pending approval row, it enqueues notification work keyed by
  `approval_notify:<org_id>:<approval_id>:<channel>` (with a unique constraint
  in the outbox). Because `gate_via` (`approvals.rs:589-601`) reuses an
  existing pending row on agent retries, repeated agent retries never produce
  duplicate notifications, and worker restarts never re-send already-delivered
  alerts.
- **Rate limiting and coalescing:** Outbound workers enforce per-(org, channel)
  token buckets (respecting Slack's 1 msg/sec per-channel ceiling, Teams
  `Retry-After`, and Pushover/ntfy limits), with bounded retries on network
  errors, `429`, and `5xx` (matching `notify.rs:285-313`). During bursts,
  excess alerts coalesce into a digest link pointing to `/ui/inbox`.
- **Fail-open delivery:** Notification dispatch runs asynchronously from the
  durable outbox **after** the approval row commits. A Slack, Teams, Web Push,
  ntfy, or Pushover outage — or an unconfigured channel — **never** blocks
  `approvals::gate`, `approvals::request`, or operator resolution via
  `/ui/inbox`, `/ui/approvals/{id}`, or `ua call`. Failed deliveries record
  status and reason class only and remain inspectable via
  `notify_delivery_status` / `system_doctor`.

---

## 5. Delivery Slices (S0–S4)

| Slice | Scope | Gate / Risk |
|---|---|---|
| **S0 (this PR)** | Design document (`docs/operator-approvals.md`) reconciling `#2724`, `docs/executor.md` §8, existing `approvals.rs` / `slack.rs` / `notify.rs` / `export_schema.rs` seams, and framing Decisions **D-1** and **D-2**. | Docs only. |
| **S1** | **Notify-and-deep-link baseline (Tier 1):** Add `GET /ui/approvals/{id}` (single-approval Control Center view showing exact `payload_sha256`, redacted payload, and `row.display` diff, plus `expected_payload_sha256` on `POST /ui/approvals/{id}/resolve`). Wire durable approval-parked notifications through the outbox for: (a) Slack Block Kit notify-only cards (`chat.postMessage` via `SLACK_WEB_API` + `UA_SLACK_BOT_TOKEN`, or fallback to existing `notify_webhook_url`), and (b) Microsoft Teams Adaptive Cards (notify-only with `Action.OpenUrl` via `TEAMS_WEBHOOK` / `TEAMS_BOT_API`). Zero chat-resolution authority added. | Normal (egress policy additions reviewed carefully); requires no D-1 sign-off. |
| **S2** | **Mobile push (guided by D-2):** Add Web Push (VAPID) with minimal hub-served PWA manifest + service worker, `push_subscriptions` table bound to `(org_id, user_id)` with revocation on credential/membership removal, `WEB_PUSH` `ua_ingress` policy, and ntfy/Pushover adapters. Strictly zero-PII/zero-secret push payloads carrying only `approval_id`, `org`, `tool`, `payload_sha256` prefix, and deep-link URL. | Normal (new `ua_ingress` policies + schema part). |
| **S3** | **Optional direct interactive Approve/Deny buttons (Tier 2 — gated on D-1 sign-off):** Add `POST /api/slack/interactions` + Socket Mode `interactive` envelope support (`slack_socket.rs:467-468`) and `POST /api/teams/messages` (Entra/Bot Framework JWT + `ENTRA_JWKS` + pinned `serviceUrl` + `Transport::Teams`). Require explicit policy allow-list per tool, hard-refuse `always_gated` / `config_revision_*` / deliverable-release tools without passkey step-up, enforce mandatory `expected_payload_sha256` binding (`approval_mismatch` / `already_resolved`), enforce `Authority::Operator` / `OrgRole` and separation of duties, and record `transport = "slack"` / `"teams"` in `approvals.resolved_transport`, `agent.approval.resolved`, and offline evidence receipts. | **Blocked on explicit D-1 maintainer sign-off** (auth boundary + `ua-core` / `ua-server` / `ua-ingress` changes). |
| **S4** | **Live card reconciliation, multi-org routing & step-up alignment:** Update posted Slack/Teams cards (`chat.update` / Teams activity update) when an approval is approved, denied, revoked, or expired from any transport so operators never act on stale cards; add per-org notification channel bindings for non-default organizations; align Tier 1/Tier 2 behavior with per-approval WebAuthn step-up (`docs/executor.md` §8) when that lands. | Normal / multi-org schema part. |

---

## 6. Verification Plan for Implementation Slices

Each implementation slice (S1–S4) must include focused tests covering:

1. **Exact digest binding:** Resolving with a mismatched `expected_payload_sha256`
   returns `approval_mismatch` and leaves the row `pending`; resolving an
   already-decided or expired row returns `already_resolved`.
2. **High-risk tool refusal (S3):** Attempting chat-button approval for any
   `always_gated` tool, `config_revision_commit`, `config_revision_rollback`,
   or `deliverables::RELEASE_TOOL` fails closed regardless of policy file
   entries.
3. **Anti-spoofing & SSRF:** Invalid/stale/replayed Slack signatures and
   forged/expired/wrong-audience Teams JWTs return `401` before DB writes;
   attacker-supplied `serviceUrl` or private/loopback/cloud-metadata Web Push
   endpoints are refused by `ua_ingress::Outbound` and verified by
   `tests/ingress_guard.rs`.
4. **Zero-secret push payloads:** Unit tests assert that mobile push payloads
   contain no tool argument values, diffs, or secret keys.
5. **Multi-org isolation:** Default-org webhook/Slack/Teams/push destinations
   never receive non-default-org approval alerts, and foreign-org callbacks
   answer `not_found`.
6. **Evidence bundle compatibility:** `tests/evidence_bundle.rs`
   (`every_hub_channel_is_classified_for_egress`) passes and offline
   `ua evidence verify --bundle` verifies `agent.approval.resolved` receipts
   carrying `transport = "ui"`, `"slack"`, and `"teams"`.
