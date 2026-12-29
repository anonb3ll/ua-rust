//! The organization limits file (`organization_limits_file`,
//! `docs/organization-limits.md`): the settings of [`crate::org_limits`].
//!
//! It is a file of its own, not a section of the policy file: the policy
//! digest covers that whole document, so a changed limit would retire every
//! open approval and put the live policy into drift.
//!
//! ```yaml
//! enabled: true
//! ceiling:
//!   requests_per_second: 4
//!   request_burst: 8
//!   writes_per_second: 3
//!   write_burst: 4
//!   in_flight: 4
//!   writes_in_flight: 2
//! organizations:
//!   org-a: { in_flight: 2 }
//! ```

use std::collections::BTreeMap;
use std::path::Path;
use std::time::SystemTime;

use serde_json::{Map, Value};

use crate::org_limits::{Ceilings, Settings};

const TOP_KEYS: [&str; 3] = ["enabled", "ceiling", "organizations"];
const CEILING_KEYS: [&str; 6] = [
    "requests_per_second",
    "request_burst",
    "writes_per_second",
    "write_burst",
    "in_flight",
    "writes_in_flight",
];

/// What tells one version of the file from the next, as for the policy file:
/// its modification time and size.
pub(crate) type Stamp = (Option<SystemTime>, u64);

/// The current [`Stamp`] of the file at `path`.
pub(crate) fn stamp(path: &Path) -> Result<Stamp, String> {
    match std::fs::metadata(path) {
        Ok(m) => Ok((m.modified().ok(), m.len())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err("the organization limits file does not exist".into())
        }
        Err(e) => Err(format!("cannot read the organization limits file: {e}")),
    }
}

/// Read the file's text.
pub(crate) fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("cannot read the organization limits file: {e}"))
}

/// Parse the file, in the YAML dialect of the policy file. `Ok(None)` when it
/// does not say `enabled: true`. A file with nothing in it is an error: an
/// editor that truncates before it writes must not switch limits off. So is
/// an unknown key, so a misspelled `enabled` never reads as off.
pub(crate) fn parse(text: &str) -> Result<Option<Settings>, String> {
    parse_value(text).map_err(|e| format!("invalid organization limits file: {e}"))
}

fn parse_value(text: &str) -> Result<Option<Settings>, String> {
    let data = if text.trim().is_empty() { Value::Null } else { crate::policy::yaml_to_value(text)? };
    if data.is_null() {
        return Err("it is empty; `enabled: false` turns limits off".into());
    }
    let top = mapping(Some(&data), "the file")?;
    known_keys(top, "", &TOP_KEYS)?;
    match top.get("enabled") {
        None | Some(Value::Null | Value::Bool(false)) => return Ok(None),
        Some(Value::Bool(true)) => {}
        Some(other) => return Err(format!("enabled must be true or false, got {other}")),
    }
    let raw = mapping(top.get("ceiling"), "ceiling")?;
    known_keys(raw, "ceiling.", &CEILING_KEYS)?;
    let required = |key: &str| {
        field(raw, "ceiling", key)?
            .ok_or_else(|| format!("ceiling.{key} is required when limits are enabled"))
    };
    let ceiling = Ceilings {
        requests_per_second: required("requests_per_second")?,
        request_burst: required("request_burst")?,
        writes_per_second: required("writes_per_second")?,
        write_burst: required("write_burst")?,
        in_flight: required("in_flight")?,
        writes_in_flight: required("writes_in_flight")?,
    };
    ceiling.validate().map_err(|e| format!("ceiling: {e}"))?;
    let mut organizations = BTreeMap::new();
    if let Some(raw) = top.get("organizations").filter(|v| !v.is_null()) {
        for (org, own) in mapping(Some(raw), "organizations")? {
            let at = format!("organizations.{org}");
            if org.trim().is_empty() || org.trim() != org {
                return Err(format!("{at}: an organization id has no surrounding space and is not empty"));
            }
            organizations.insert(org.clone(), tighter(&at, mapping(Some(own), &at)?, &ceiling)?);
        }
    }
    Ok(Some(Settings { ceiling, organizations }))
}

/// One organization's entry. A missing field takes the ceiling's value; a
/// missing write field also follows the entry's own total down, so
/// `in_flight: 1` alone is a complete entry.
fn tighter(at: &str, raw: &Map<String, Value>, ceiling: &Ceilings) -> Result<Ceilings, String> {
    known_keys(raw, &format!("{at}."), &CEILING_KEYS)?;
    let total = |key: &str, inherited: u32| Ok::<_, String>(field(raw, at, key)?.unwrap_or(inherited));
    let part = |key: &str, inherited: u32, of: u32| {
        Ok::<_, String>(field(raw, at, key)?.unwrap_or(inherited.min(of)))
    };
    let requests_per_second = total("requests_per_second", ceiling.requests_per_second)?;
    let request_burst = total("request_burst", ceiling.request_burst)?;
    let in_flight = total("in_flight", ceiling.in_flight)?;
    let own = Ceilings {
        requests_per_second,
        request_burst,
        writes_per_second: part("writes_per_second", ceiling.writes_per_second, requests_per_second)?,
        write_burst: part("write_burst", ceiling.write_burst, request_burst)?,
        in_flight,
        writes_in_flight: part("writes_in_flight", ceiling.writes_in_flight, in_flight)?,
    };
    own.validate().map_err(|e| format!("{at}: {e}"))?;
    Ok(own)
}

fn mapping<'a>(v: Option<&'a Value>, what: &str) -> Result<&'a Map<String, Value>, String> {
    v.and_then(Value::as_object).ok_or_else(|| format!("{what} must be a mapping"))
}

fn known_keys(map: &Map<String, Value>, at: &str, known: &[&str]) -> Result<(), String> {
    match map.keys().find(|k| !known.contains(&k.as_str())) {
        Some(k) => Err(format!("unknown key {:?}; supported: {}", format!("{at}{k}"), known.join(", "))),
        None => Ok(()),
    }
}

fn field(map: &Map<String, Value>, at: &str, key: &str) -> Result<Option<u32>, String> {
    match map.get(key) {
        None => Ok(None),
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| format!("{at}.{key} must be a whole number, got {v}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CEILING: &str = "ceiling: {requests_per_second: 4, request_burst: 8, writes_per_second: 3, \
                           write_burst: 4, in_flight: 4, writes_in_flight: 2}\n";

    fn enabled(rest: &str) -> Result<Option<Settings>, String> {
        parse(&format!("enabled: true\n{CEILING}{rest}"))
    }

    #[test]
    fn limits_are_off_unless_the_file_enables_them() {
        for off in ["{}", "enabled: false\n", "enabled: null\n", CEILING] {
            assert_eq!(parse(off), Ok(None), "{off:?}");
        }
        // Turning limits off never depends on the rest being right.
        assert_eq!(parse("enabled: false\nceiling: {in_flight: 0}\n"), Ok(None));
    }

    #[test]
    fn an_entry_inherits_the_ceiling_and_its_write_share_follows_it_down() {
        let s = enabled("organizations:\n  org-a: {in_flight: 1}\n  org-b: {}\n").unwrap().unwrap();
        let a = s.organizations["org-a"];
        assert_eq!((a.in_flight, a.writes_in_flight, a.request_burst), (1, 1, 8));
        assert_eq!(s.organizations["org-b"], s.ceiling);
        assert_eq!(s.ceiling.requests_per_second, 4);
    }

    #[test]
    fn mistakes_are_refused_by_name() {
        for (bad, names) in [
            (parse(""), "empty"),
            (parse(" \n\n"), "empty"),
            (parse("# nothing\n"), "empty"),
            (enabled("organisations: {}\n"), "organisations"),
            (parse("enabld: true\n"), "enabld"),
            (parse("enabled: \"true\"\n"), "enabled"),
            (parse("enabled: true\n"), "ceiling"),
            (parse("enabled: true\nceiling: {in_flight: 4}\n"), "ceiling.requests_per_second"),
            (
                parse(&format!("enabled: true\n{}", CEILING.replace("in_flight: 4", "in_flight: 0"))),
                "in_flight",
            ),
            (
                parse(&format!("enabled: true\n{}", CEILING.replace("write_burst: 4", "write_burst: 1.5"))),
                "write_burst",
            ),
            (enabled("organizations: {org-a: {burst: 1}}\n"), "organizations.org-a.burst"),
            (enabled("organizations: {org-a: {in_flight: 1, writes_in_flight: 2}}\n"), "organizations.org-a"),
            (enabled("organizations: {org-a: null}\n"), "organizations.org-a"),
            (parse("- a\n"), "mapping"),
            (parse("enabled: [\n"), "YAML"),
        ] {
            let e = bad.expect_err(names);
            assert!(e.contains(names), "{names}: {e}");
        }
    }
}
