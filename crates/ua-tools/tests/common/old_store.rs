//! The schema of an "old" store for a legacy-upgrade test: every registered
//! part except the ones the test leaves out.
//!
//! The identity parts (`identity.v1.*`: I4's principal ids, the I5
//! reference ids) are registered after every family part, and the I5 parts
//! refuse a table whose `org_id` is not yet immutable. So a store built
//! without some family part must be built without the identity parts too,
//! or opening it fails before the test starts (`… org_id is not
//! immutable`). [`without`] always leaves them out, and slice M1's parts
//! too, which follow them; the upgrade under test applies them with
//! everything else. `schema_part_names.rs` requires every
//! hand-written part filter in `tests/` to do the same.
#![allow(dead_code)]

use ua_store::Part;

/// Every registered part except those `leave_out` names, and except every
/// identity part.
pub fn without(leave_out: impl Fn(&str) -> bool) -> Vec<Part> {
    ua_tools::schema_parts().into_iter().filter(|p| !leave_out(p.name) && !is_identity(p.name)).collect()
}

/// An identity part (I4, I5 and later), registered after every family part,
/// or a part of slice M1 (people), registered after the identity parts and
/// the no-move guard sweep: `organization.v1.tools.ui_sessions` refuses a
/// store whose other tables do not yet carry their guards, and the rest need
/// it or the identity store.
pub fn is_identity(name: &str) -> bool {
    name.starts_with("identity.v1.") || M1.contains(&name)
}

/// The parts of slice M1 that do not carry the `identity.v1.` prefix.
const M1: [&str; 4] = [
    "organization.v2.people",
    "organization.v2.people.tenant",
    "organization.v1.tools.ui_sessions",
    "organization.v2.tools.ui_auth",
];
