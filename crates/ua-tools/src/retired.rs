//! Schema parts of features this build no longer has.
//!
//! A shipped part never leaves the build: a database that records it would
//! otherwise be refused as one from a newer build
//! (`tests/it/schema_part_names.rs`), and the schema check could no longer
//! verify its tables. So a retired feature's parts stay registered here, in
//! their original position, as retired parts
//! ([`ua_store::Part::retired_with`]): a new database never gets them, and a
//! database that has them keeps every table and row. No tool reads or writes
//! the tables. Dropping them is a later migration with its own approval and a
//! backup first.
//!
//! The Zulip bridge (`docs/zulip.md`) left two tables: `zulip_sends` (the
//! outcome and content hash of each send) and `zulip_fetch_cursors`.

use ua_store::{Part, Procedure, SchemaPart};

const ZULIP_SCHEMA: SchemaPart = SchemaPart {
    name: "zulip.v1",
    sql: "
CREATE TABLE IF NOT EXISTS zulip_fetch_cursors (
    agent_label TEXT NOT NULL,
    channel TEXT NOT NULL,
    topic TEXT NOT NULL DEFAULT '',
    next_anchor INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (agent_label, channel, topic)
);
CREATE TABLE IF NOT EXISTS zulip_sends (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_label TEXT NOT NULL,
    channel TEXT NOT NULL,
    stream TEXT NOT NULL,
    topic TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    chars INTEGER NOT NULL,
    bytes INTEGER NOT NULL,
    approval_id INTEGER,
    status TEXT NOT NULL CHECK (status IN ('sending','sent','failed','uncertain')),
    message_id INTEGER,
    http_status INTEGER,
    error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_zulip_sends_content ON zulip_sends(stream, topic, content_sha256);
",
};

/// `organization.v1.tools.zulip`: `zulip_sends.org_id` (existing rows
/// backfilled to the default organization) and its generated organization
/// triggers. Still applied to a database that has `zulip.v1` from before
/// organizations, so that its upgrade is the one it would always have had.
/// (`zulip_fetch_cursors` gets its `org_id` from `identity.v1.tools.messaging`.)
const ZULIP_TENANT_PART: Procedure =
    ua_store::org::tenant_part("organization.v1.tools.zulip", &["zulip_sends"]);

/// `zulip.v1`, retired.
pub fn zulip_schema() -> Part {
    Part::from(ZULIP_SCHEMA).retired_with(ZULIP_SCHEMA.name)
}

/// `organization.v1.tools.zulip`, retired. After `zulip.v1` and
/// `organization.v1.store`.
pub fn zulip_tenant_part() -> Part {
    Part::from(ZULIP_TENANT_PART).retired_with(ZULIP_SCHEMA.name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Existing databases record this checksum: another one is a start-up error.
    #[test]
    fn the_released_zulip_ddl_is_unchanged() {
        assert_eq!(
            zulip_schema().checksum(),
            "eecf1423f2de5aaeb84db602769b470889a9a6c9d6d8f0e776ef3e58e45fc7da"
        );
    }
}
