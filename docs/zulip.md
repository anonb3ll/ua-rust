# Zulip (retired)

The Zulip bridge was removed in task #2776. Nothing in this hub talks to
Zulip any more: the tools `zulip_send_message`, `zulip_fetch_messages` and
`zulip_resolve_send`, their configuration, the `system_doctor` line and the
`zulip.api` outbound policy are gone. There is no replacement. For one release
a call to one of the three names answers `invalid_argument` with reason code
`tool_not_ported` ([parity](parity.md#dropped-tools-tasks-2926-and-3069)).

## If your hub used it

- **Your data stays.** A database that has the `zulip.v1` schema part keeps
  its two tables, `zulip_sends` (the outcome and content hash of each send,
  never its text) and `zulip_fetch_cursors`, with every row. It opens,
  upgrades, passes `ua doctor` and exports evidence bundles as before. The
  hub no longer reads or writes the tables. A new database never gets them.
- **The ledger stays.** `agent.zulip.*` events are part of the hash chain and
  are kept and verified. An evidence bundle carries their hashes and
  withholds their content, as it did before. Approvals of past
  sends stay in the approval history.
- **Unresolved sends.** A row left in `sending` or `uncertain` can no longer
  be resolved through the hub; check the topic in Zulip itself.
- **Old configuration is ignored.** The `zulip_*` keys, the
  `[zulip_channels]` table and the `UA_ZULIP_*` environment variables have no
  effect, and the hub starts with them present. Remove them, and remove
  `UA_ZULIP_API_KEY` from the hub's environment.
- **Revoke the bot's API key** in Zulip. The hub does not do it for you.
- **Python hub import.** `ua import python-hub` does not copy the Python hub's
  Zulip tables: they hold fetch positions, worker health and queue state of a
  bridge that no longer exists. The import report (and the dry run) names each
  one under `unmapped_tables`, and the source file is never changed. The
  Python hub's Zulip ledger events are copied with the rest of the ledger.

## What happens next

The tables stay, unused, for one release. A later change, approved on its own,
drops them with a migration that takes a backup first.

## For developers

`zulip.v1` and `organization.v1.tools.zulip` are *retired parts*
(`ua_store::Part::retired_with`, `crates/ua-tools/src/retired.rs`): still
registered in their original position with their released SQL, but applied only
to a database that already records `zulip.v1`. They cannot leave the build,
because a build refuses a database that records a part it does not know. The
released reference parts `identity.v1.tools.messaging` and the people part
name the two tables; they skip them on a database that never had `zulip.v1`,
and behave as released on one that did.
