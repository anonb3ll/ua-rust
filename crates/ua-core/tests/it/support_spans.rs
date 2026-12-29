//! Self-tests for `support::test_spans`, the `#[cfg(test)]` item remover
//! every source guard (`org_guard`, `authz_guard`, `principal_guard`,
//! `ingress_guard`, `update_guard`, `org_classification`) relies on.
//!
//! The failure that matters is a span that runs past its item: whatever
//! production code it swallows is invisible to every guard (task #2969).

use crate::support;

use support::{without_tests, without_tests_raw};

const LEAK: &str = "FROM event_log";

/// The planted production reader survives, and the test-only text does not.
fn assert_kept(src: &str, gone: &str) {
    let raw = without_tests_raw(src);
    assert!(raw.contains(LEAK), "production code after the cfg(test) item was hidden:\n{raw}");
    assert!(!raw.contains(gone), "the cfg(test) item `{gone}` was not removed:\n{raw}");
    // Masked text keeps the same offsets, and the production fn stays visible.
    let masked = without_tests(src);
    assert_eq!(masked.len(), src.len());
    assert!(masked.contains("pub fn leak"), "{masked}");
}

#[test]
fn a_cfg_test_variant_ends_at_its_comma() {
    let src = r#"
pub enum Gate {
    Always,
    #[cfg(test)]
    Bypass,
}

pub fn leak(c: &Connection) -> i64 {
    c.query_row("SELECT COUNT(*) FROM event_log", [], |r| r.get(0)).unwrap()
}
"#;
    assert_kept(src, "Bypass");
}

#[test]
fn a_last_cfg_test_variant_without_a_comma_ends_at_the_closing_brace() {
    let src = r#"
pub enum Gate {
    Always,
    #[cfg(test)]
    Bypass
}

pub fn leak(c: &Connection) -> i64 {
    c.query_row("SELECT COUNT(*) FROM event_log", [], |r| r.get(0)).unwrap()
}
"#;
    assert_kept(src, "Bypass");
    // The enum's own closing brace is still there.
    let raw = without_tests_raw(src);
    assert!(raw.contains("Always,\n"));
    assert_eq!(raw.matches('}').count(), src.matches('}').count());
}

#[test]
fn a_cfg_test_field_with_generic_commas_ends_at_its_own_comma() {
    let src = r#"
pub struct Store {
    #[cfg(test)]
    pub seen: HashMap<String, Vec<(u8, u8)>>,
    pub path: PathBuf,
}

pub fn leak(c: &Connection) -> i64 {
    c.query_row("SELECT COUNT(*) FROM event_log", [], |r| r.get(0)).unwrap()
}
"#;
    assert_kept(src, "seen");
    assert!(without_tests_raw(src).contains("pub path: PathBuf,"));
}

#[test]
fn a_cfg_test_match_arm_ends_at_its_comma_and_keeps_the_match_closed() {
    let src = r#"
pub fn gate(g: Gate) -> bool {
    let needs = match g {
        Gate::Always => true,
        #[cfg(test)]
        Gate::Bypass => false,
    };
    needs
}

pub fn leak(c: &Connection) -> i64 {
    c.query_row("SELECT COUNT(*) FROM event_log", [], |r| r.get(0)).unwrap()
}
"#;
    assert_kept(src, "Bypass");
    let raw = without_tests_raw(src);
    assert!(raw.contains("    };\n    needs"), "the match's closing `}};` was swallowed:\n{raw}");
}

#[test]
fn a_cfg_test_statement_ends_at_its_semicolon() {
    let src = r#"
pub fn trace(step: &'static str) {
    #[cfg(test)]
    work_trace::record(step);
}

pub fn leak(c: &Connection) -> i64 {
    c.query_row("SELECT COUNT(*) FROM event_log", [], |r| r.get(0)).unwrap()
}
"#;
    assert_kept(src, "work_trace");
}

#[test]
fn a_cfg_test_fn_with_generics_and_a_where_clause_is_removed_whole() {
    let src = r#"
#[cfg(test)]
pub(crate) fn seed<T, E>(rows: Vec<T>) -> Result<HashMap<String, T>, E>
where
    T: Into<String>,
    E: Default,
{
    let n = rows.len();
    if n < 2 && n > 0 {
        return Err(E::default());
    }
    Ok(HashMap::new())
}

pub fn leak(c: &Connection) -> i64 {
    c.query_row("SELECT COUNT(*) FROM event_log", [], |r| r.get(0)).unwrap()
}
"#;
    assert_kept(src, "rows.len()");
}

#[test]
fn a_cfg_test_module_and_an_out_of_line_module_are_removed() {
    let src = r#"
#[cfg(test)]
mod helpers;

#[cfg(test)]
mod tests {
    #[test]
    fn t() {
        let _ = "SELECT 1 FROM tests_only";
    }
}

pub fn leak(c: &Connection) -> i64 {
    c.query_row("SELECT COUNT(*) FROM event_log", [], |r| r.get(0)).unwrap()
}
"#;
    assert_kept(src, "tests_only");
    assert!(!without_tests_raw(src).contains("mod helpers"));
}

#[test]
fn a_cfg_test_item_in_a_comment_or_string_is_not_an_attribute() {
    let src = r##"
// #[cfg(test)]
pub fn leak(c: &Connection) -> i64 {
    let _doc = "#[cfg(test)] is how tests are marked";
    c.query_row("SELECT COUNT(*) FROM event_log", [], |r| r.get(0)).unwrap()
}
"##;
    assert_eq!(without_tests_raw(src), src);
}
