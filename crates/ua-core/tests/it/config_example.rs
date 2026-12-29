//! Guard that `config.example.toml` stays valid and covers every configurable
//! field of [`ua_core::Config`] (hub #2736, item 5).
//!
//! - The example file parses cleanly on top of [`Config::default()`].
//! - Every non-`#[serde(skip)]` field in `pub struct Config` is documented in
//!   `config.example.toml` (as an active/commented TOML setting, table header,
//!   or for `#[serde(skip_serializing)]` secret fields, by its `UA_*` env var).
//! - No `#[serde(skip)]` test-only hook and no unknown/stale top-level key
//!   appears in `config.example.toml`.
//! - Every commented example setting/table in `config.example.toml` parses into
//!   [`Config`] with the expected Rust types.

use std::collections::{BTreeMap, BTreeSet};

use figment::Figment;
use figment::providers::{Format, Serialized, Toml};
use ua_core::Config;

const EXAMPLE: &str = include_str!("../../../../config.example.toml");
const CONFIG_RS: &str = include_str!("../../src/config.rs");

#[derive(Debug)]
struct ConfigField {
    name: String,
    serde_skip: bool,
    skip_serializing: bool,
}

/// Extract every `pub <name>:` field of `pub struct Config` in `src/config.rs`
/// along with whether it carries `#[serde(skip)]` or `#[serde(skip_serializing)]`.
fn parse_config_fields() -> Vec<ConfigField> {
    let start = CONFIG_RS.find("pub struct Config {").expect("pub struct Config in src/config.rs");
    let rest = &CONFIG_RS[start..];
    let end = rest.find("\n}").expect("closing brace of pub struct Config");
    let body = &rest[..end];

    let mut fields = Vec::new();
    let mut serde_skip = false;
    let mut skip_serializing = false;
    for raw in body.lines() {
        let line = raw.trim();
        if line.starts_with("#[") {
            if line.contains("serde(skip)") {
                serde_skip = true;
            }
            if line.contains("skip_serializing") && !line.contains("skip_serializing_if") {
                skip_serializing = true;
            }
            continue;
        }
        if let Some(after_pub) = line.strip_prefix("pub ")
            && let Some((name, _)) = after_pub.split_once(':')
            && !name.contains(' ')
        {
            fields.push(ConfigField { name: name.to_string(), serde_skip, skip_serializing });
            serde_skip = false;
            skip_serializing = false;
        }
    }
    assert!(fields.len() > 50, "unexpectedly few Config fields parsed: {}", fields.len());
    fields
}

/// Top-level TOML key or table root on an active or single-`#`-commented line.
fn top_level_key_on_line(line: &str) -> Option<(String, bool)> {
    let trimmed = line.trim();
    let (commented, body) = match trimmed.strip_prefix('#') {
        Some(rest) => (true, rest.trim_start()),
        None => (false, trimmed),
    };
    if body.is_empty() {
        return None;
    }
    if let Some(rest) = body.strip_prefix("[[")
        && let Some(end) = rest.find("]]")
    {
        let root = rest[..end].trim().split('.').next()?.trim();
        if is_ident(root) {
            return Some((root.to_string(), commented));
        }
    }
    if let Some(rest) = body.strip_prefix('[')
        && !rest.starts_with('[')
        && let Some(end) = rest.find(']')
    {
        let root = rest[..end].trim().split('.').next()?.trim();
        if is_ident(root) {
            return Some((root.to_string(), commented));
        }
    }
    if let Some((lhs, _rhs)) = body.split_once('=') {
        let key = lhs.trim();
        if is_ident(key) {
            return Some((key.to_string(), commented));
        }
    }
    None
}

fn is_ident(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

#[test]
fn config_example_parses_into_config_with_no_unknown_active_keys() {
    let parsed: Config = Figment::from(Serialized::defaults(Config::default()))
        .merge(Toml::string(EXAMPLE))
        .extract()
        .expect("config.example.toml must parse into Config");
    assert_eq!(parsed.bind.port(), 8765);
    assert!(parsed.enforce_auth);

    let raw: BTreeMap<String, serde_json::Value> =
        Figment::from(Toml::string(EXAMPLE)).extract().expect("valid TOML");
    let valid: BTreeSet<String> =
        parse_config_fields().into_iter().filter(|f| !f.serde_skip).map(|f| f.name).collect();
    let unknown: Vec<&String> = raw.keys().filter(|k| !valid.contains(*k)).collect();
    assert!(unknown.is_empty(), "unknown active keys in config.example.toml: {unknown:?}");
}

#[test]
fn config_example_covers_every_configurable_field_and_no_skipped_hooks() {
    let fields = parse_config_fields();
    let mut keys_in_example = BTreeSet::new();
    // Track top-level keys only (before the first `[table]` header, plus `[table]` roots).
    let mut in_table = false;
    for raw in EXAMPLE.lines() {
        let trimmed = raw.trim();
        let body = trimmed.strip_prefix('#').map(str::trim_start).unwrap_or(trimmed);
        if (body.starts_with('[') && body.ends_with(']') && !body.contains('='))
            || (body.starts_with("[[") && body.ends_with("]]"))
        {
            if let Some((root, _)) = top_level_key_on_line(raw) {
                keys_in_example.insert(root);
                in_table = true;
            }
            continue;
        }
        if !in_table && let Some((k, _)) = top_level_key_on_line(raw) {
            keys_in_example.insert(k);
        }
    }

    let mut missing = Vec::new();
    let mut leaked_skips = Vec::new();
    let mut valid_configurable = BTreeSet::new();
    for f in &fields {
        if f.serde_skip {
            if keys_in_example.contains(&f.name) {
                leaked_skips.push(f.name.clone());
            }
            continue;
        }
        valid_configurable.insert(f.name.clone());
        let env_name = format!("UA_{}", f.name.to_ascii_uppercase());
        let documented =
            keys_in_example.contains(&f.name) || (f.skip_serializing && EXAMPLE.contains(&env_name));
        if !documented {
            missing.push(f.name.clone());
        }
    }
    let stale: Vec<String> =
        keys_in_example.into_iter().filter(|k| !valid_configurable.contains(k)).collect();

    assert!(
        leaked_skips.is_empty(),
        "#[serde(skip)] test hooks must not appear in config.example.toml: {leaked_skips:?}"
    );
    assert!(stale.is_empty(), "unknown/stale keys in config.example.toml: {stale:?}");
    assert!(missing.is_empty(), "Config fields missing from config.example.toml: {missing:?}");
}

#[test]
fn commented_config_example_entries_parse_with_exact_types() {
    // Strip the leading `# ` from commented TOML key/table lines and skip
    // alternative duplicate examples (e.g. the second `allowed_hosts = ...`)
    // and prose lines, then extract the combined document into `Config`.
    let mut active_top_keys = BTreeSet::new();
    let mut in_table = false;
    for raw in EXAMPLE.lines() {
        let t = raw.trim();
        if t.starts_with('[') {
            in_table = true;
        } else if !t.starts_with('#')
            && !in_table
            && let Some((k, false)) = top_level_key_on_line(raw)
        {
            active_top_keys.insert(k);
        }
    }

    let mut top_lines = Vec::new();
    let mut table_lines = Vec::new();
    let mut current_in_table = false;
    let mut in_multiline = false;
    let mut current_multiline_in_table = false;
    let mut seen_top = BTreeSet::new();

    for raw in EXAMPLE.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            in_multiline = false;
            continue;
        }
        if in_multiline {
            let body = trimmed.strip_prefix('#').map(str::trim_start).unwrap_or(trimmed);
            if current_multiline_in_table {
                table_lines.push(body.to_string());
            } else {
                top_lines.push(body.to_string());
            }
            if body.contains(']') {
                in_multiline = false;
            }
            continue;
        }

        let Some(body) = trimmed.strip_prefix('#').map(str::trim_start) else {
            if trimmed.starts_with('[') {
                current_in_table = true;
                table_lines.push(trimmed.to_string());
            } else if current_in_table {
                table_lines.push(trimmed.to_string());
            } else {
                top_lines.push(trimmed.to_string());
                if let Some((k, false)) = top_level_key_on_line(raw) {
                    seen_top.insert(k);
                }
            }
            continue;
        };

        // Commented table header (`# [table]` or `# [[table]]`).
        if (body.starts_with('[') && body.ends_with(']') && !body.contains('='))
            || (body.starts_with("[[") && body.ends_with("]]"))
        {
            if top_level_key_on_line(raw).is_some() {
                current_in_table = true;
                table_lines.push(body.to_string());
            }
            continue;
        }

        // Commented key = value assignment (skip prose containing `=` like `0 = off`).
        if let Some((lhs, rhs)) = body.split_once('=') {
            let key = lhs.trim();
            if is_ident(key)
                || (current_in_table
                    && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
            {
                if !current_in_table {
                    if active_top_keys.contains(key) || !seen_top.insert(key.to_string()) {
                        continue;
                    }
                    top_lines.push(body.to_string());
                    if rhs.contains('[') && !rhs.contains(']') {
                        in_multiline = true;
                        current_multiline_in_table = false;
                    }
                } else {
                    table_lines.push(body.to_string());
                    if rhs.contains('[') && !rhs.contains(']') {
                        in_multiline = true;
                        current_multiline_in_table = true;
                    }
                }
            }
        }
    }

    let mut combined = top_lines.join("\n");
    combined.push('\n');
    combined.push_str(&table_lines.join("\n"));

    let cfg: Config = Figment::from(Serialized::defaults(Config::default()))
        .merge(Toml::string(&combined))
        .extract()
        .unwrap_or_else(|e| {
            panic!(
                "uncommented config.example.toml failed to parse into Config: {e}\n--- TOML ---\n{combined}"
            )
        });

    assert_eq!(cfg.memory.embedder, "auto");
    assert_eq!(cfg.memory.ollama_model, "nomic-embed-text");
    assert!(cfg.harnesses.contains_key("coder"), "harnesses.coder parsed");
    assert!(cfg.harnesses.contains_key("pi"), "harnesses.pi parsed");
    assert!(cfg.mcp_servers.contains_key("docs"), "mcp_servers.docs parsed");
    assert_eq!(cfg.slack_identities.len(), 1);
    assert!(cfg.agent_scopes.contains_key("builder-1"));
    cfg.check_slack_identities().expect("example slack_identities must pass validation");
}
