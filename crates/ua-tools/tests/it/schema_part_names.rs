//! Every schema part name ever shipped stays known to every build.
//!
//! A database records the parts it was given by name, and a build refuses a
//! database that records a name it does not know (the unknown-part fence,
//! `docs/operations.md`, "Older builds and a newer database"). So a name must
//! never leave a build's known list: not when its Cargo feature is compiled
//! out (a lean build would refuse a full build's database of the same
//! version), and not when a later change retires or renames the part (that
//! build would refuse every database an earlier build made).
//!
//! The list in `fixtures/schema_part_names.txt` is checked in. This test reads
//! the build's own lists, so running it with `--no-default-features` checks the
//! lean build too.

use std::collections::BTreeSet;

fn pinned() -> Vec<&'static str> {
    include_str!("../fixtures/schema_part_names.txt")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

#[test]
fn every_shipped_part_name_is_known_to_this_build() {
    let known: BTreeSet<&str> = ua_tools::known_schema_part_names().into_iter().collect();
    let missing: Vec<&str> = pinned().into_iter().filter(|n| !known.contains(n)).collect();
    assert!(
        missing.is_empty(),
        "this build no longer knows the shipped schema parts {missing:?}: a database that records them would be \
         refused. Keep every shipped part in ua_tools::schema_parts or ua_tools::optional_schema_parts (a part \
         whose feature is off goes in optional_schema_parts); never retire or rename one"
    );
}

#[test]
fn every_known_part_name_is_pinned() {
    let pinned: BTreeSet<&str> = pinned().into_iter().collect();
    let new: Vec<&str> =
        ua_tools::known_schema_part_names().into_iter().filter(|n| !pinned.contains(n)).collect();
    assert!(new.is_empty(), "add the new schema parts {new:?} to tests/fixtures/schema_part_names.txt");
}

#[test]
fn the_pinned_list_has_no_duplicates() {
    let all = pinned();
    let unique: BTreeSet<&str> = all.iter().copied().collect();
    assert_eq!(all.len(), unique.len());
}

/// Test files whose old-store part filters keep the identity parts
/// (`identity.v1.*`). They leave out parts whose tables no identity part
/// touches, and some count the parts left out. Frozen: it may only shrink.
/// Every other filter of `ua_tools::schema_parts()` in `tests/` leaves the
/// identity parts out (`common/old_store.rs`), because those parts follow
/// every family part and refuse a table its family part has not converted.
const KEEPS_IDENTITY_PARTS: &[&str] = &[
    "code_tenant.rs",
    "cycles_tenant.rs",
    "github.rs",
    "goals_tenant.rs",
    "graph_tenant.rs",
    "managed_secrets_tenant.rs",
    "policy_toolcalls_tenant.rs",
    "project_bindings_tenant.rs",
    "serves_goal_graph.rs",
    "slack_inbound.rs",
    "tasks_depends_on_graph.rs",
    "web_tenant.rs",
];

/// Each `schema_parts()` call followed by a `filter` or `retain`, by file:
/// whether the filter mentions the identity parts within the next few lines.
/// A `take_while` keeps a prefix of the registration order, which never
/// reaches the identity parts (registered last), so it is not counted.
fn part_filters() -> Vec<(String, bool)> {
    let tests_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let dirs = [tests_dir.clone(), tests_dir.join("it")];
    let mut out = Vec::new();
    for dir in &dirs {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if !path.is_file() || path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let name = path.file_name().unwrap().to_str().unwrap().to_string();
            if name == "schema_part_names.rs" || name == "main.rs" {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            for (at, _) in text.match_indices("schema_parts()") {
                let window: String = text[at..].chars().take(400).collect();
                let window = &window[..window.find(';').unwrap_or(window.len())];
                if [".filter(", ".retain("].iter().any(|f| window.contains(f))
                    && !window.contains(".take_while(")
                {
                    out.push((name.clone(), window.contains("identity")));
                }
            }
        }
    }
    out
}

#[test]
fn old_store_part_filters_leave_the_identity_parts_out() {
    let filters = part_filters();
    assert!(filters.len() > 10, "the scan finds the tests' part filters: {filters:?}");
    assert!(
        filters.iter().any(|(_, identity)| *identity),
        "the scan sees identity-excluding part filters as well as KEEPS_IDENTITY_PARTS: {filters:?}"
    );
    let mut offenders: Vec<&str> = filters
        .iter()
        .filter(|(file, identity)| !identity && !KEEPS_IDENTITY_PARTS.contains(&file.as_str()))
        .map(|(file, _)| file.as_str())
        .collect();
    offenders.dedup();
    assert!(
        offenders.is_empty(),
        "these tests build an old store with a part filter that keeps the identity parts; use \
         common/old_store.rs (`old_store::without`) or leave out every `identity.v1.` part: {offenders:?}"
    );
    // The frozen list only shrinks: each entry still filters without them.
    for file in KEEPS_IDENTITY_PARTS {
        assert!(
            filters.iter().any(|(f, identity)| f == file && !identity),
            "{file} no longer keeps the identity parts; remove it from KEEPS_IDENTITY_PARTS"
        );
    }
}
