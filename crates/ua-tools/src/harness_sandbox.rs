//! Whether the coding-agent harnesses installed for this OS user have their
//! own sandbox turned on, read from their settings files.
//!
//! The `sandbox_codex` and `sandbox_claude_code` rows of `ua doctor` and
//! `system_doctor` come from here. The check is read-only: it starts no
//! harness, changes no setting, and reports only a file, a key and a state,
//! never a file's contents. Anything it cannot read or does not recognize is
//! [`State::Unknown`], never [`State::On`].
//!
//! It sees user-level and machine-level files only. A launch flag, a
//! project's own settings or a cloud-managed policy can still change what one
//! session runs with, and every row says so.
//!
//! Setting names and defaults were checked on 2026-12-24 against Codex CLI
//! 0.180.0 (its documentation and its published config loader) and the Claude
//! Code sandboxing and settings documentation.

use std::ffi::{OsStr, OsString};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use serde_json::Value;

/// A settings file larger than this is reported as unknown, not parsed.
const MAX_SETTINGS_BYTES: u64 = 256 * 1024;

const SCOPE: &str = "Read from settings files only: a launch flag or a project's own settings can change it";

/// What the settings files say about a harness's sandbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    On,
    /// On, with a documented part of it switched off.
    Partial,
    Off,
    /// Unreadable, malformed, unrecognized, or on without what it needs.
    Unknown,
}

/// One harness's row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarnessSandbox {
    /// The doctor row's name, one of [`ROWS`].
    pub row: &'static str,
    /// `None` when the harness was not found for this OS user.
    pub state: Option<State>,
    pub detail: String,
}

pub const CODEX_ROW: &str = "sandbox_codex";
pub const CLAUDE_CODE_ROW: &str = "sandbox_claude_code";

/// Every row this module reports, with the settings it reads.
pub const ROWS: [(&str, &str); 2] =
    [(CODEX_ROW, "sandbox_mode, default_permissions"), (CLAUDE_CODE_ROW, "sandbox.enabled")];

/// Where to look. Built from the environment by [`Sources::for_this_user`];
/// tests point it at a temporary directory.
#[derive(Clone, Debug)]
pub struct Sources {
    /// `$CODEX_HOME`, or `~/.codex`.
    pub codex_home: Option<PathBuf>,
    /// `/etc/codex`.
    pub codex_system: PathBuf,
    /// `$CLAUDE_CONFIG_DIR`, or `~/.claude`.
    pub claude_home: Option<PathBuf>,
    /// The directory of `managed-settings.json`.
    pub claude_system: PathBuf,
    /// `PATH`, to find the harnesses and the programs their sandbox needs.
    pub path: OsString,
    /// Whether Claude Code's sandbox needs `bwrap` and `socat` here (Linux).
    pub needs_bwrap: bool,
}

impl Sources {
    pub fn for_this_user() -> Self {
        let set = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
        let home = set("HOME");
        let under_home = |dir: &str| home.as_ref().map(|h| h.join(dir));
        Self {
            codex_home: set("CODEX_HOME").or_else(|| under_home(".codex")),
            codex_system: PathBuf::from("/etc/codex"),
            claude_home: set("CLAUDE_CONFIG_DIR").or_else(|| under_home(".claude")),
            claude_system: PathBuf::from(if cfg!(target_os = "macos") {
                "/Library/Application Support/ClaudeCode"
            } else {
                "/etc/claude-code"
            }),
            path: std::env::var_os("PATH").unwrap_or_default(),
            needs_bwrap: cfg!(target_os = "linux"),
        }
    }
}

/// One row per known harness, in the order of [`ROWS`].
pub fn check(sources: &Sources) -> [HarnessSandbox; 2] {
    let row = |row, home: &Option<PathBuf>, bin: &str, verdict: &dyn Fn() -> (State, String)| {
        if !home.as_deref().is_some_and(may_exist) && !on_path(&sources.path, bin) {
            let detail = "not found for the user this runs as".to_string();
            return HarnessSandbox { row, state: None, detail };
        }
        let (state, detail) = verdict();
        HarnessSandbox { row, state: Some(state), detail: format!("{detail}. {SCOPE}") }
    };
    [
        row(CODEX_ROW, &sources.codex_home, "codex", &|| codex(sources)),
        row(CLAUDE_CODE_ROW, &sources.claude_home, "claude", &|| claude_code(sources)),
    ]
}

/// One parsed settings file: the name it is reported under, and its content.
struct Layer {
    label: String,
    settings: Value,
}

/// A missing file is `Ok(None)`. An error names the file and what is wrong
/// with it, and quotes nothing from it.
fn read_layer(
    label: &str,
    path: &Path,
    parse: impl Fn(&str) -> Option<Value>,
) -> Result<Option<Layer>, String> {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if missing(&e) => return Ok(None),
        Err(_) => return Err(format!("{label} cannot be read")),
    };
    // Also keeps a FIFO or a device in its place from blocking the doctor.
    if !meta.is_file() {
        return Err(format!("{label} is not a regular file"));
    }
    let mut text = String::new();
    let read = std::fs::File::open(path)
        .and_then(|f| f.take(MAX_SETTINGS_BYTES + 1).read_to_string(&mut text))
        .map_err(|_| format!("{label} cannot be read"))?;
    if read as u64 > MAX_SETTINGS_BYTES {
        return Err(format!("{label} is larger than {} KiB", MAX_SETTINGS_BYTES / 1024));
    }
    match parse(&text) {
        Some(settings) if settings.is_object() => Ok(Some(Layer { label: label.to_string(), settings })),
        _ => Err(format!("{label} cannot be parsed")),
    }
}

fn missing(e: &std::io::Error) -> bool {
    matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
}

/// False only when the path is known to be absent: a path this user may not
/// look at counts as present, so its harness is reported as unknown.
fn may_exist(path: &Path) -> bool {
    std::fs::metadata(path).map_or_else(|e| !missing(&e), |_| true)
}

fn on_path(path: &OsStr, bin: &str) -> bool {
    std::env::split_paths(path).any(|d| d.join(bin).is_file())
}

/// The value of a setting and the file it comes from; `layers` are highest
/// precedence first.
fn setting<'a>(layers: &'a [Layer], pointer: &str) -> Option<(&'a str, &'a Value)> {
    layers.iter().find_map(|l| l.settings.pointer(pointer).map(|v| (l.label.as_str(), v)))
}

// ---------------------------------------------------------------------------
// Codex

fn codex(sources: &Sources) -> (State, String) {
    let toml = |s: &str| toml::from_str::<Value>(s).ok();
    let files = [
        // Overrides the user's file; being phased out, still read.
        ("/etc/codex/managed_config.toml", Some(sources.codex_system.join("managed_config.toml"))),
        ("the user's Codex config.toml", sources.codex_home.as_ref().map(|h| h.join("config.toml"))),
        ("/etc/codex/config.toml", Some(sources.codex_system.join("config.toml"))),
    ];
    // Machine requirements can narrow the modes or pick another default. They
    // are not evaluated here, so with them present nothing below is certain.
    if may_exist(&sources.codex_system.join("requirements.toml")) {
        return (
            State::Unknown,
            "unknown: /etc/codex/requirements.toml sets machine requirements this check does not evaluate"
                .into(),
        );
    }
    let mut layers = Vec::new();
    for (label, path) in files.iter().filter_map(|(l, p)| p.as_ref().map(|p| (l, p))) {
        match read_layer(label, path, toml) {
            Ok(layer) => layers.extend(layer),
            Err(why) => return (State::Unknown, format!("unknown: {why}")),
        }
    }
    if let Some((file, _)) = setting(&layers, "/profile") {
        return (
            State::Unknown,
            format!("unknown: `profile` in {file} selects settings this check does not read"),
        );
    }
    // Any `sandbox_mode` makes Codex ignore `default_permissions`.
    if let Some((file, v)) = setting(&layers, "/sandbox_mode") {
        return match v.as_str() {
            Some(mode @ ("read-only" | "workspace-write")) => {
                (State::On, format!("on: `sandbox_mode` in {file} is {mode}"))
            }
            Some("danger-full-access") => {
                (State::Off, format!("off: `sandbox_mode` in {file} is danger-full-access"))
            }
            _ => (State::Unknown, format!("unknown: `sandbox_mode` in {file} has an unrecognized value")),
        };
    }
    if let Some((file, v)) = setting(&layers, "/default_permissions") {
        return match v.as_str() {
            Some(name @ (":read-only" | ":workspace")) => {
                (State::On, format!("on: `default_permissions` in {file} is {name}"))
            }
            Some(":danger-full-access") => {
                (State::Off, format!("off: `default_permissions` in {file} is :danger-full-access"))
            }
            _ => (
                State::Unknown,
                format!(
                    "unknown: `default_permissions` in {file} names a profile this check does not evaluate"
                ),
            ),
        };
    }
    (
        State::On,
        "on by default: `sandbox_mode` is not set, and Codex then uses read-only or workspace-write".into(),
    )
}

// ---------------------------------------------------------------------------
// Claude Code

/// The managed settings files, highest precedence first: the drop-ins in
/// reverse alphabetical order, then `managed-settings.json`.
fn claude_managed_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files = vec![dir.join("managed-settings.json")];
    match std::fs::read_dir(dir.join("managed-settings.d")) {
        Ok(entries) => {
            let mut drop_ins = Vec::new();
            for entry in entries {
                let path = entry.map_err(|_| "managed-settings.d cannot be read".to_string())?.path();
                let hidden = path.file_name().is_some_and(|n| n.as_encoded_bytes().starts_with(b"."));
                if !hidden && path.extension().is_some_and(|e| e == "json") {
                    drop_ins.push(path);
                }
            }
            drop_ins.sort();
            files.extend(drop_ins);
        }
        Err(e) if missing(&e) => {}
        Err(_) => return Err("managed-settings.d cannot be read".into()),
    }
    files.reverse();
    Ok(files)
}

fn claude_code(sources: &Sources) -> (State, String) {
    let unknown = |why: String| (State::Unknown, format!("unknown: {why}"));
    let json = |s: &str| serde_json::from_str::<Value>(s).ok();
    let mut files: Vec<(&str, PathBuf)> = match claude_managed_files(&sources.claude_system) {
        Ok(managed) => managed.into_iter().map(|p| ("Claude Code's managed settings", p)).collect(),
        Err(why) => return unknown(why),
    };
    files.extend(
        sources
            .claude_home
            .as_ref()
            .map(|h| ("the user's Claude Code settings.json", h.join("settings.json"))),
    );
    let mut layers = Vec::new();
    for (label, path) in &files {
        match read_layer(label, path, json) {
            Ok(layer) => layers.extend(layer),
            Err(why) => return unknown(why),
        }
    }

    let file = match setting(&layers, "/sandbox/enabled") {
        None => return (State::Off, "off by default: `sandbox.enabled` is not set".into()),
        Some((file, Value::Bool(false))) => {
            return (State::Off, format!("off: `sandbox.enabled` in {file} is false"));
        }
        Some((file, Value::Bool(true))) => file,
        Some((file, _)) => return unknown(format!("`sandbox.enabled` in {file} is not true or false")),
    };
    if sources.needs_bwrap {
        let lacking: Vec<&str> = [("bwrap", "/sandbox/bwrapPath"), ("socat", "/sandbox/socatPath")]
            .into_iter()
            .filter(|(bin, key)| match setting(&layers, key).and_then(|(_, v)| v.as_str()) {
                Some(path) => !Path::new(path).is_file(),
                None => !on_path(&sources.path, bin),
            })
            .map(|(bin, _)| bin)
            .collect();
        if !lacking.is_empty() {
            return unknown(format!(
                "`sandbox.enabled` in {file} is true, but {} was not found here, and without it Claude Code \
                 runs commands unsandboxed unless `sandbox.failIfUnavailable` is true",
                lacking.join(" and ")
            ));
        }
    }

    // Lists merge across files, so any file's entries count.
    let excludes_commands = layers.iter().any(|l| {
        l.settings
            .pointer("/sandbox/excludedCommands")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
    });
    let is_true = |key| setting(&layers, key).is_some_and(|(_, v)| v == &Value::Bool(true));
    let mut weakened = Vec::new();
    if is_true("/sandbox/filesystem/disabled") {
        weakened.push("`sandbox.filesystem.disabled` turns off filesystem isolation");
    }
    if is_true("/sandbox/enableWeakerNestedSandbox") {
        weakened.push("`sandbox.enableWeakerNestedSandbox` weakens it");
    }
    if excludes_commands {
        weakened.push("`sandbox.excludedCommands` runs some commands outside it");
    }
    let mut covers = "it covers shell commands, not file tools, hooks or MCP servers".to_string();
    // Allowed unless the setting is false: Claude Code can ask to run a
    // command again outside the sandbox, and some modes approve that unasked.
    if setting(&layers, "/sandbox/allowUnsandboxedCommands").map(|(_, v)| v) != Some(&Value::Bool(false)) {
        covers.push_str(
            ", and a command can be retried outside it because `sandbox.allowUnsandboxedCommands` is not false",
        );
    }
    if weakened.is_empty() {
        (State::On, format!("on: `sandbox.enabled` in {file} is true; {covers}"))
    } else {
        (
            State::Partial,
            format!("partly on: `sandbox.enabled` in {file} is true, but {}; {covers}", weakened.join(", ")),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Host {
        dir: tempfile::TempDir,
        sources: Sources,
    }

    impl Host {
        /// Both harnesses installed with no settings, and the sandbox programs present.
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let at = |p: &str| dir.path().join(p);
            for d in ["codex", "etc-codex", "claude", "etc-claude/managed-settings.d", "bin"] {
                std::fs::create_dir_all(at(d)).unwrap();
            }
            for b in ["bwrap", "socat"] {
                std::fs::write(at("bin").join(b), "").unwrap();
            }
            let sources = Sources {
                codex_home: Some(at("codex")),
                codex_system: at("etc-codex"),
                claude_home: Some(at("claude")),
                claude_system: at("etc-claude"),
                path: at("bin").into_os_string(),
                needs_bwrap: true,
            };
            Self { dir, sources }
        }

        fn write(&self, file: &str, text: &str) -> &Self {
            std::fs::write(self.dir.path().join(file), text).unwrap();
            self
        }

        #[track_caller]
        fn expect(&self, row: &str, state: State, says: &str) {
            let got = check(&self.sources).into_iter().find(|r| r.row == row).unwrap();
            assert_eq!(got.state, Some(state), "{}", got.detail);
            assert!(got.detail.contains(says), "{}", got.detail);
            assert!(got.detail.ends_with(SCOPE), "{}", got.detail);
        }
    }

    const CODEX: &str = "codex/config.toml";
    const CLAUDE: &str = "claude/settings.json";

    #[test]
    fn codex_states_follow_the_setting() {
        for (text, state, says) in [
            ("", State::On, "on by default"),
            ("model = \"m\"", State::On, "on by default"),
            ("sandbox_mode = \"read-only\"", State::On, "read-only"),
            ("sandbox_mode = \"workspace-write\"", State::On, "workspace-write"),
            ("sandbox_mode = \"danger-full-access\"", State::Off, "danger-full-access"),
            ("default_permissions = \":workspace\"", State::On, ":workspace"),
            ("default_permissions = \":danger-full-access\"", State::Off, "default_permissions"),
            // `sandbox_mode` wins over `default_permissions`.
            (
                "sandbox_mode = \"danger-full-access\"\ndefault_permissions = \":read-only\"",
                State::Off,
                "sandbox_mode",
            ),
        ] {
            Host::new().write(CODEX, text).expect(CODEX_ROW, state, says);
        }
        Host::new().expect(CODEX_ROW, State::On, "on by default");
    }

    #[test]
    fn what_codex_settings_do_not_settle_is_unknown_and_never_quoted() {
        for text in [
            "sandbox_mode = \"zz-secret\"",
            "sandbox_mode = true",
            "sandbox_mode = zz-secret",
            "default_permissions = \"zz-secret\"",
            "profile = \"zz-secret\"\nsandbox_mode = \"read-only\"",
        ] {
            let host = Host::new();
            host.write(CODEX, text).expect(CODEX_ROW, State::Unknown, "unknown");
            let rows = check(&host.sources);
            assert!(rows.iter().all(|r| !r.detail.contains("zz-secret")), "{rows:?}");
        }
        let big = format!("sandbox_mode = \"read-only\"\n#{}", "x".repeat(MAX_SETTINGS_BYTES as usize));
        Host::new().write(CODEX, &big).expect(CODEX_ROW, State::Unknown, "larger than");
    }

    #[test]
    fn codex_machine_files_rank_around_the_users() {
        let host = Host::new();
        host.write("etc-codex/config.toml", "sandbox_mode = \"danger-full-access\"");
        host.expect(CODEX_ROW, State::Off, "/etc/codex/config.toml");
        host.write(CODEX, "sandbox_mode = \"read-only\"").expect(CODEX_ROW, State::On, "the user's");
        host.write("etc-codex/managed_config.toml", "sandbox_mode = \"danger-full-access\"");
        host.expect(CODEX_ROW, State::Off, "managed_config.toml");
        host.write("etc-codex/requirements.toml", "allowed_sandbox_modes = [\"read-only\"]");
        host.expect(CODEX_ROW, State::Unknown, "requirements.toml");
    }

    #[test]
    fn claude_code_states_follow_the_setting() {
        for (text, state, says) in [
            ("{}", State::Off, "off by default"),
            (r#"{"sandbox":{}}"#, State::Off, "off by default"),
            (r#"{"sandbox":{"enabled":false}}"#, State::Off, "is false"),
            (r#"{"sandbox":{"enabled":true}}"#, State::On, "not file tools"),
            (r#"{"sandbox":{"enabled":true,"excludedCommands":[]}}"#, State::On, "is true"),
            (r#"{"sandbox":{"enabled":true,"excludedCommands":["docker *"]}}"#, State::Partial, "excluded"),
            (r#"{"sandbox":{"enabled":true,"filesystem":{"disabled":true}}}"#, State::Partial, "filesystem"),
            (r#"{"sandbox":{"enabled":true,"enableWeakerNestedSandbox":true}}"#, State::Partial, "weakens"),
            (r#"{"sandbox":{"enabled":"zz-secret"}}"#, State::Unknown, "not true or false"),
            (r#"{"sandbox":{"enabled":true}}"#, State::On, "retried outside it"),
            (
                r#"{"sandbox":{"enabled":true,"allowUnsandboxedCommands":true}}"#,
                State::On,
                "retried outside it",
            ),
            (
                r#"{"sandbox":{"enabled":true,"allowUnsandboxedCommands":false}}"#,
                State::On,
                "hooks or MCP servers. Read from",
            ),
            ("zz-secret", State::Unknown, "cannot be parsed"),
            ("[]", State::Unknown, "cannot be parsed"),
        ] {
            let host = Host::new();
            host.write(CLAUDE, text).expect(CLAUDE_CODE_ROW, state, says);
            assert!(check(&host.sources).iter().all(|r| !r.detail.contains("zz-secret")));
        }
        Host::new().expect(CLAUDE_CODE_ROW, State::Off, "off by default");
    }

    #[test]
    fn claude_code_without_its_sandbox_programs_is_unknown_not_on() {
        let mut host = Host::new();
        host.write(CLAUDE, r#"{"sandbox":{"enabled":true}}"#);
        std::fs::remove_file(host.dir.path().join("bin/socat")).unwrap();
        host.expect(CLAUDE_CODE_ROW, State::Unknown, "socat was not found");
        host.sources.needs_bwrap = false;
        host.expect(CLAUDE_CODE_ROW, State::On, "is true");
    }

    #[test]
    fn claude_code_managed_settings_override_the_users_key_by_key() {
        let host = Host::new();
        host.write(CLAUDE, r#"{"sandbox":{"enabled":false}}"#);
        host.write("etc-claude/managed-settings.json", r#"{"sandbox":{"enabled":true}}"#);
        host.expect(CLAUDE_CODE_ROW, State::On, "managed settings");
        // The last drop-in wins; hidden files and other extensions are ignored.
        host.write("etc-claude/managed-settings.d/10-on.json", r#"{"sandbox":{"enabled":true}}"#);
        host.write("etc-claude/managed-settings.d/20-off.json", r#"{"sandbox":{"enabled":false}}"#);
        host.write("etc-claude/managed-settings.d/.30.json", "not json");
        host.write("etc-claude/managed-settings.d/40.txt", "not json");
        host.expect(CLAUDE_CODE_ROW, State::Off, "managed settings");
        host.write("etc-claude/managed-settings.d/50-bad.json", "not json");
        host.expect(CLAUDE_CODE_ROW, State::Unknown, "cannot be parsed");
    }

    #[test]
    fn an_absent_harness_has_no_state_and_an_installed_one_does() {
        let mut host = Host::new();
        host.sources.codex_home = Some(host.dir.path().join("none"));
        host.sources.claude_home = None;
        assert!(check(&host.sources).iter().all(|r| r.state.is_none()));
        host.write("bin/codex", "").write("bin/claude", "");
        host.expect(CODEX_ROW, State::On, "on by default");
        host.expect(CLAUDE_CODE_ROW, State::Off, "off by default");
    }

    #[test]
    fn a_directory_or_an_unreadable_file_is_unknown() {
        let host = Host::new();
        std::fs::create_dir(host.dir.path().join(CODEX)).unwrap();
        host.expect(CODEX_ROW, State::Unknown, "not a regular file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            host.write(CLAUDE, "{}");
            let file = host.dir.path().join(CLAUDE);
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
            // Root reads it anyway.
            if std::fs::File::open(&file).is_err() {
                host.expect(CLAUDE_CODE_ROW, State::Unknown, "cannot be read");
            }
        }
    }

    #[test]
    fn the_rows_and_their_order_match_the_published_list() {
        let rows = check(&Host::new().sources).map(|r| r.row);
        assert_eq!(rows, ROWS.map(|(name, _)| name));
    }
}
