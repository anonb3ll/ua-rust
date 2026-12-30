//! `ua init`: initialize `$UA_HOME/config.toml`, optional starter `policy.yaml`,
//! local harness discovery + MCP client snippets, and optional initial token.

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use clap::Args;
use serde::Serialize;
use serde_json::{Value, json};
use ua_core::Config;
use ua_tools::Hub;

use super::{
    backup_existing_file, default_home, ensure_dir_private, expand_tilde, reject_if_symlink,
    set_owner_only_file, write_atomic_file,
};

const KNOWN_HARNESSES: [(&str, &str); 6] = [
    ("claude", "claude"),
    ("codex", "codex"),
    ("cursor", "cursor"),
    ("opencode", "opencode"),
    ("pi", "pi"),
    ("gemini", "gemini"),
];

#[derive(Debug, Clone, Args)]
pub struct InitArgs {
    /// Hub data directory (default: $UA_HOME or ~/.ua-rust).
    #[arg(long)]
    pub home: Option<PathBuf>,
    /// Workspace root confined for file/command tools (default: <home>-workspace,
    /// a sibling of the home directory; never inside it).
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// Initial human operator identity label.
    #[arg(long, default_value = "operator")]
    pub operator: String,
    /// Optional agent identity to mint a first bearer token for (token printed once).
    #[arg(long)]
    pub agent: Option<String>,
    /// Also write a starter `<home>/policy.yaml` and link it via `policy_file`.
    #[arg(long)]
    pub with_policy: bool,
    /// Overwrite an existing config.toml or policy.yaml (saves `.bak-*` copies first).
    #[arg(long)]
    pub force: bool,
    /// Skip downloading the pinned local embedding model (for air-gapped init).
    #[arg(long)]
    pub no_fetch_model: bool,
    /// Print structured JSON instead of a human summary.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DetectedHarness {
    pub name: String,
    pub binary: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct McpSnippets {
    pub http_url: String,
    pub stdio_command: String,
    pub mcp_servers_json: Value,
    pub claude_cli_http: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct IssuedToken {
    pub agent: String,
    pub token: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct InitReport {
    pub home: String,
    pub config_path: String,
    pub workspace: String,
    pub policy_path: Option<String>,
    pub operator: String,
    pub backed_up_files: Vec<String>,
    pub detected_harnesses: Vec<DetectedHarness>,
    pub mcp_snippets: McpSnippets,
    pub issued_token: Option<IssuedToken>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_fetch: Option<String>,
    /// Group and other access removed from an existing home, config or
    /// database (`path from -> to`), for a home an older build created.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tightened_permissions: Vec<String>,
}

fn render_config_toml(
    home: &Path,
    workspace: &Path,
    operator: &str,
    agent: Option<&str>,
    policy_path: Option<&Path>,
) -> String {
    ua_core::config::render_init_toml(home, workspace, operator, agent, policy_path)
}

/// Written with `concat!`, not `\` line continuations: a continuation strips the
/// next line's leading spaces, which are the YAML nesting.
fn starter_policy_yaml() -> &'static str {
    concat!(
        "# Starter policy for ua-rust (see docs/policy.md).\n",
        "version: 1\n",
        "enabled: true\n",
        "default_action: allow\n",
        "\n",
        "rules:\n",
        "  - name: approve-task-delete\n",
        "    type: tool\n",
        "    tool: \"task_delete\"\n",
        "    action: require_approval\n",
        "    description: Deleting tasks requires human approval.\n",
    )
}

fn is_executable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else { return false };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Detect known coding-agent CLIs on `PATH` without spawning subprocesses.
pub fn detect_harnesses() -> Vec<DetectedHarness> {
    let Some(path_var) = std::env::var_os("PATH") else {
        return Vec::new();
    };
    let dirs: Vec<PathBuf> = std::env::split_paths(&path_var).collect();
    let mut found = Vec::new();
    for (name, bin) in KNOWN_HARNESSES {
        for dir in &dirs {
            let candidate = dir.join(bin);
            if is_executable(&candidate) {
                found.push(DetectedHarness {
                    name: name.to_string(),
                    binary: bin.to_string(),
                    path: candidate.display().to_string(),
                });
                break;
            }
        }
    }
    found
}

fn build_snippets(bind: std::net::SocketAddr, agent_label: &str) -> McpSnippets {
    let http_url = format!("http://{bind}/mcp");
    let stdio_command = format!("ua mcp --label {agent_label}");
    let mcp_servers_json = json!({
        "mcpServers": {
            "ua-rust": {
                "type": "http",
                "url": http_url,
                "headers": {
                    "Authorization": "Bearer <UA_BEARER_TOKEN>"
                }
            }
        }
    });
    let claude_cli_http = format!(
        "claude mcp add --transport http ua-rust {http_url} --header \"Authorization: Bearer <UA_BEARER_TOKEN>\""
    );
    McpSnippets { http_url, stdio_command, mcp_servers_json, claude_cli_http }
}

struct TempConfigGuard {
    path: PathBuf,
}

impl TempConfigGuard {
    fn create(dir: &Path, toml_text: &str) -> anyhow::Result<Self> {
        let path = dir.join(format!(".config.{}.toml.tmp", std::process::id()));
        let _ = fs::remove_file(&path);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(&path)?;
        f.write_all(toml_text.as_bytes())?;
        f.sync_all()?;
        Ok(Self { path })
    }
}

impl Drop for TempConfigGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// `allow_newer_schema`: open a database written by a newer build anyway when
/// minting the initial token (`--allow-newer-schema`), as the other commands do.
pub async fn run(
    args: InitArgs,
    explicit_config: Option<&Path>,
    allow_newer_schema: bool,
) -> anyhow::Result<()> {
    let fetch_model = !args.no_fetch_model
        && ua_tools::BUILD_FEATURES.iter().any(|f| f.feature == "embeddings" && f.enabled);
    let report = run_inner(args, explicit_config, None, allow_newer_schema)?;
    if fetch_model {
        let cfg_home = PathBuf::from(&report.home);
        let default_model = Config::default().embed_model;
        match ua_tools::families::memory::models_fetch::fetch_local_model(&cfg_home, &default_model, false)
            .await
        {
            Ok(fetched) => {
                if !report.json_printed {
                    println!("  model:     {}@{} (verified)", fetched.model, fetched.revision);
                }
            }
            Err(err) => {
                eprintln!(
                    "warning: could not fetch local embedding model {default_model} ({err}); \
                     run `ua memory models fetch` when online"
                );
            }
        }
    }
    Ok(())
}

#[derive(Debug)]
struct InitOutcome {
    home: String,
    json_printed: bool,
}

fn run_inner(
    args: InitArgs,
    explicit_config: Option<&Path>,
    before_config_write: Option<&dyn Fn() -> anyhow::Result<()>>,
    allow_newer_schema: bool,
) -> anyhow::Result<InitOutcome> {
    let operator = args.operator.trim().to_string();
    if operator.is_empty() {
        bail!("--operator label must not be empty");
    }
    let agent = args.agent.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    if args.agent.is_some() && agent.is_none() {
        bail!("--agent label must not be empty");
    }

    let raw_home = args
        .home
        .clone()
        .or_else(|| std::env::var_os("UA_HOME").map(PathBuf::from))
        .unwrap_or_else(default_home);
    let home = expand_tilde(&raw_home);
    ua_store::backup::check_dir_owner(&home)?;
    // A rehearsal home is never initialized, with or without `--agent`.
    ua_store::identity::refuse_opening_rehearsal(&Config::for_home(&home).db_path())?;

    let config_path = match explicit_config {
        Some(p) if args.home.is_none() => expand_tilde(p),
        _ => home.join("config.toml"),
    };
    let workspace = args
        .workspace
        .as_deref()
        .map(expand_tilde)
        .unwrap_or_else(|| ua_core::config::default_workspace(&home));
    let policy_path = args.with_policy.then(|| home.join("policy.yaml"));

    reject_if_symlink(&config_path, "config")?;
    if !args.force && fs::symlink_metadata(&config_path).is_ok() {
        bail!("config {} already exists (pass --force to overwrite)", config_path.display());
    }
    if let Some(p) = &policy_path {
        reject_if_symlink(p, "policy")?;
        if !args.force && fs::symlink_metadata(p).is_ok() {
            bail!("policy {} already exists (pass --force to overwrite)", p.display());
        }
    }

    ensure_dir_private(&home)?;
    ensure_dir_private(&workspace)?;

    if policy_path.is_some()
        && let Err(e) = ua_tools::policy::parse_policy(starter_policy_yaml())
    {
        bail!("internal error validating starter policy: {e}");
    }

    let toml_text =
        render_config_toml(&home, &workspace, &operator, agent.as_deref(), policy_path.as_deref());
    let staged_cfg = TempConfigGuard::create(&home, &toml_text)?;
    let mut cfg = Config::load_from(&staged_cfg.path)?;
    if args.home.is_some() {
        cfg.home = home.clone();
        cfg.db_path = None;
    }
    if args.workspace.is_some() {
        cfg.workspace = Some(workspace.clone());
    }

    // Mint the initial token BEFORE installing `config.toml` / `policy.yaml` so a
    // refused interactive human TTY check or lock leaves existing config untouched.
    // If installing config/policy subsequently fails, roll back any `.bak-*` files
    // and revoke the newly minted token so no unshown active token is left behind.
    // Keep the shared `HubLock` inside `minted_context` so it outlives `hub`
    // across any rollback write (Rust drops tuple fields in declaration order,
    // so placing `Hub` before `HubLock` closes SQLite before releasing the lock).
    let mut minted_context: Option<(Hub, ua_import::HubLock, i64, String)> = None;
    let issued_token = if let Some(agent_label) = agent.as_deref() {
        let db_path = cfg.db_path();
        let lock = ua_import::HubLock::acquire_shared(&db_path, "init")?;
        let hub = Hub::open_with(cfg.clone(), allow_newer_schema)?;
        let prev_max_id: i64 = hub
            .db()
            .read(|c| Ok(c.query_row("SELECT COALESCE(MAX(id), 0) FROM agent_tokens", [], |r| r.get(0))?))
            .context("reading agent_tokens high-water mark before minting initial token")?;
        let token = crate::issue_agent_token(&cfg, &hub, agent_label, Some("ua init"), "cli")?;
        set_owner_only_file(&db_path)?;
        minted_context = Some((hub, lock, prev_max_id, agent_label.to_string()));
        Some(IssuedToken { agent: agent_label.to_string(), token })
    } else {
        None
    };

    drop(staged_cfg);

    let mut backed_up_files: Vec<String> = Vec::new();
    let mut restore_pairs: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut created_files: Vec<PathBuf> = Vec::new();
    let install_res = (|| -> anyhow::Result<()> {
        if args.force {
            if let Some(bak) = backup_existing_file(&config_path)? {
                backed_up_files.push(bak.display().to_string());
                restore_pairs.push((bak, config_path.clone()));
            }
            if let Some(p) = &policy_path
                && let Some(bak) = backup_existing_file(p)?
            {
                backed_up_files.push(bak.display().to_string());
                restore_pairs.push((bak, p.clone()));
            }
        }

        if let Some(p) = &policy_path {
            let had_backup = restore_pairs.iter().any(|(_, orig)| orig == p);
            write_atomic_file(p, starter_policy_yaml().as_bytes(), args.force)?;
            if !had_backup {
                created_files.push(p.clone());
            }
        }
        if let Some(hook) = before_config_write {
            hook()?;
        }
        write_atomic_file(&config_path, toml_text.as_bytes(), args.force)?;
        Ok(())
    })();

    if let Err(err) = install_res {
        for created in created_files.iter().rev() {
            let _ = fs::remove_file(created);
        }
        for (bak, orig) in restore_pairs.iter().rev() {
            let _ = fs::rename(bak, orig);
        }
        let mut revoke_note = String::new();
        if let Some((hub, lock, prev_max_id, label)) = minted_context {
            let now = ua_core::time::now();
            let rev = hub.db().write(|tx| {
                let changed = tx.execute(
                    "UPDATE agent_tokens SET status = 'revoked', revoked_at = ?1 \
                     WHERE id > ?2 AND agent_label = ?3 AND org_id = ?4 AND status = 'active'",
                    rusqlite::params![&now, prev_max_id, &label, ua_core::DEFAULT_ORG],
                )?;
                if changed > 0 {
                    ua_store::ledger::append(
                        tx,
                        ua_store::EventInput::new(
                            ua_core::DEFAULT_ORG,
                            "agent.token.revoked",
                            json!({ "agent": &label, "reason": "ua_init_failed", "revoked_at": &now }),
                        )
                        .by("cli"),
                    )?;
                }
                Ok(changed)
            });
            drop(hub);
            drop(lock);
            if matches!(rev, Ok(n) if n > 0) {
                revoke_note = format!(" (revoked unshown initial token for `{label}`)");
            } else {
                revoke_note = format!(
                    " (warning: initial token for `{label}` was committed before write failed; inspect with `ua token`)"
                );
            }
        }
        return Err(err.context(format!("installing hub configuration files{revoke_note}")));
    }

    // `ua serve` (or any command) run before `ua init` created the home and
    // database; an older build left them 0755 and 0644. Make them owner-only.
    let tightening = super::tighten_hub_permissions(&home, &config_path, &cfg.db_path());
    for f in &tightening.failed {
        eprintln!("warning: could not remove group and other access from {f}; see `ua doctor`");
    }
    let tightened_permissions: Vec<String> = tightening.changed.iter().map(ToString::to_string).collect();

    let detected_harnesses = detect_harnesses();
    let agent_label = agent.as_deref().unwrap_or(FIRST_AGENT);
    let mcp_snippets = build_snippets(cfg.bind, agent_label);
    let report = InitReport {
        home: home.display().to_string(),
        config_path: config_path.display().to_string(),
        workspace: workspace.display().to_string(),
        policy_path: policy_path.map(|p| p.display().to_string()),
        operator,
        backed_up_files,
        detected_harnesses,
        mcp_snippets,
        issued_token,
        model_fetch: None,
        tightened_permissions,
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("Initialized ua-rust hub in {}", report.home);
        println!("  config:    {}", report.config_path);
        println!("  workspace: {}", report.workspace);
        if let Some(p) = &report.policy_path {
            println!("  policy:    {p}");
        }
        for b in &report.backed_up_files {
            println!("  backup:    {b}");
        }
        for t in &report.tightened_permissions {
            println!("  made owner-only: {t}");
        }
        if let Some(tok) = &report.issued_token {
            println!("  token ({}, shown once): {}", tok.agent, tok.token);
        }
        if report.detected_harnesses.is_empty() {
            println!("  harnesses: none found on PATH");
        } else {
            let names: Vec<&str> = report.detected_harnesses.iter().map(|h| h.name.as_str()).collect();
            println!("  harnesses: {}", names.join(", "));
        }
        print!("{}", next_steps(&report, agent_label));
        println!("\nMCP Streamable HTTP: {}", report.mcp_snippets.http_url);
        println!("MCP stdio:           {}", report.mcp_snippets.stdio_command);
    }
    Ok(InitOutcome { home: report.home, json_printed: args.json })
}

/// The agent label the next steps and snippets use when `--agent` is not
/// given. The README's First run uses the same label.
const FIRST_AGENT: &str = "builder-1";

/// The next steps `ua init` prints: the README's First run, same commands,
/// same order, same agent label.
fn next_steps(report: &InitReport, agent: &str) -> String {
    let serve_note = if report.backed_up_files.is_empty() {
        "start the hub"
    } else {
        "start the hub, or restart one that is already running so it reads this config"
    };
    let mut rows: Vec<(String, &str)> = vec![("ua serve".into(), serve_note)];
    if report.issued_token.is_none() {
        rows.push((format!("ua token issue {agent}"), "in a second shell; prints the token once"));
    }
    rows.push(("export UA_TOKEN='<the token>'".into(), ""));
    rows.push(("ua connect claude".into(), "or codex, cursor, gemini, opencode, ...: docs/connect.md"));
    rows.push((
        "ua connect claude --check".into(),
        "lists tools, makes a governed call, finds it in the ledger",
    ));
    rows.push((format!("ua login-link {}", report.operator), "on the hub host, at an interactive terminal"));
    let mut out = String::from("\nNext steps (the README's First run):\n");
    for (cmd, note) in rows {
        if note.is_empty() {
            let _ = writeln!(out, "  {cmd}");
        } else {
            let _ = writeln!(out, "  {cmd:<30} # {note}");
        }
    }
    out.push_str("Check the setup at any time with `ua doctor`.\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::{Connection, OpenFlags};

    fn test_args(home: &Path, agent: Option<&str>, with_policy: bool, force: bool) -> InitArgs {
        InitArgs {
            home: Some(home.to_path_buf()),
            workspace: Some(ua_core::config::default_workspace(home)),
            operator: "operator".into(),
            agent: agent.map(str::to_string),
            with_policy,
            force,
            no_fetch_model: true,
            json: true,
        }
    }

    #[test]
    fn install_failure_revokes_only_newly_minted_token_and_cleans_created_policy() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("hub-home");
        ensure_dir_private(&home).unwrap();

        // Pre-seed an active token for the same label before `ua init` fails.
        let mut seed_cfg = Config::for_home(&home);
        seed_cfg.db_path = None;
        let hub = Hub::open(seed_cfg.clone()).unwrap();
        crate::issue_agent_token(&seed_cfg, &hub, "builder-1", Some("pre-existing"), "cli").unwrap();
        drop(hub);

        let err = run_inner(
            test_args(&home, Some("builder-1"), true, false),
            None,
            Some(&|| bail!("simulated config install failure")),
            false,
        )
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("revoked unshown initial token"), "{msg}");

        // Non-`--force` starter policy must not remain behind to block retry.
        assert!(!home.join("policy.yaml").exists(), "policy.yaml leaked after failed init");
        assert!(!home.join("config.toml").exists(), "config.toml should not exist");

        let conn = Connection::open_with_flags(
            seed_cfg.db_path(),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .unwrap();
        let statuses: Vec<(i64, String)> = {
            let mut stmt = conn
                .prepare("SELECT id, status FROM agent_tokens WHERE agent_label = 'builder-1' ORDER BY id")
                .unwrap();
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(Result::unwrap).collect()
        };
        assert_eq!(statuses.len(), 2, "expected pre-existing + revoked newly minted token: {statuses:?}");
        assert_eq!(statuses[0].1, "active", "pre-existing token was unexpectedly revoked: {statuses:?}");
        assert_eq!(statuses[1].1, "revoked", "newly minted token stayed active: {statuses:?}");

        let revoked_events: i64 = conn
            .query_row("SELECT COUNT(*) FROM event_log WHERE channel = 'agent.token.revoked'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(revoked_events, 1);
        assert!(ua_store::ledger::verify(&conn).unwrap().ok);
        drop(conn);

        // Retrying without `--force` must succeed because failed init left no stale files.
        run_inner(test_args(&home, None, true, false), None, None, false).unwrap();
        assert!(home.join("policy.yaml").is_file());
        assert!(home.join("config.toml").is_file());
    }

    #[cfg(unix)]
    #[test]
    fn init_makes_an_existing_wider_home_and_database_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("hub-home");
        // What `ua serve` of an older build left behind: a 0755 home with a
        // 0644 database.
        drop(Hub::open(Config::for_home(&home)).unwrap());
        let db = home.join("ua.db");
        fs::set_permissions(&home, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&db, fs::Permissions::from_mode(0o644)).unwrap();

        run_inner(test_args(&home, None, false, false), None, None, false).unwrap();

        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&home), 0o700, "home");
        assert_eq!(mode(&db), 0o600, "database");
        assert_eq!(mode(&home.join("config.toml")), 0o600, "config");
    }

    /// The README's Quick start and First run name the commands `ua init`
    /// prints as next steps, in the same order and with the same agent label.
    #[test]
    fn next_steps_match_the_readme_first_run() {
        let readme = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../README.md"));
        let start = readme.find("## Quick start").expect("README has a Quick start");
        let mut rest = &readme[start..];
        let report = InitReport {
            home: String::new(),
            config_path: String::new(),
            workspace: String::new(),
            policy_path: None,
            operator: "operator".into(),
            backed_up_files: Vec::new(),
            detected_harnesses: Vec::new(),
            mcp_snippets: build_snippets("127.0.0.1:8765".parse().unwrap(), FIRST_AGENT),
            issued_token: None,
            model_fetch: None,
            tightened_permissions: Vec::new(),
        };
        let steps = next_steps(&report, FIRST_AGENT);
        assert!(steps.contains("ua serve") && steps.contains("# start the hub\n"), "{steps}");
        assert!(!steps.contains("restart a hub that is already running"), "{steps}");
        for line in steps.lines().skip(2).filter(|l| l.starts_with("  ")) {
            let cmd = line.split(" # ").next().unwrap().trim();
            let at =
                rest.find(cmd).unwrap_or_else(|| panic!("README misses `{cmd}` after the previous step"));
            rest = &rest[at + cmd.len()..];
        }

        let mut reinit = report;
        reinit.backed_up_files.push("config.toml.bak-1".into());
        let reinit_steps = next_steps(&reinit, FIRST_AGENT);
        assert!(reinit_steps.contains("restart one that is already running"), "{reinit_steps}");
    }

    /// v0.1.0 wrote the starter rule without its indentation. It parsed as a
    /// rule with no type or tool and refused every tool call; such a file now
    /// fails the load, as its keys are not settings.
    #[test]
    fn starter_policy_gates_only_task_delete() {
        let policy = ua_tools::policy::parse_policy(starter_policy_yaml()).unwrap();
        assert_eq!(policy.rules.len(), 1);
        let rule = &policy.rules[0];
        assert_eq!(rule.name, "approve-task-delete");
        assert_eq!(rule.kind, ua_tools::policy::RuleKind::Tool);
        assert_eq!(rule.tool, "task_delete");
        assert_eq!(rule.action, ua_tools::policy::RuleAction::RequireApproval);
    }

    #[test]
    fn force_install_failure_restores_previous_config_and_revokes_token() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("hub-home");
        ensure_dir_private(&home).unwrap();
        let config_path = home.join("config.toml");
        fs::write(&config_path, "# sentinel original config\n").unwrap();

        let err = run_inner(
            test_args(&home, Some("builder-1"), false, true),
            None,
            Some(&|| bail!("simulated force write failure")),
            false,
        )
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("revoked unshown initial token"), "{msg}");
        assert_eq!(fs::read_to_string(&config_path).unwrap(), "# sentinel original config\n");

        let conn = Connection::open_with_flags(
            home.join("ua.db"),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .unwrap();
        let active: i64 = conn
            .query_row("SELECT COUNT(*) FROM agent_tokens WHERE status = 'active'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(active, 0);
        assert!(ua_store::ledger::verify(&conn).unwrap().ok);
    }

    #[tokio::test]
    async fn init_owner_uses_coordinator_profile_for_tokens_and_control_center_tools() {
        for (owner_label, agent_label) in [("operator", None), ("ops-owner", Some("builder-1"))] {
            let dir = tempfile::tempdir().unwrap();
            let home = dir.path().join("hub-home");
            let mut args = test_args(&home, agent_label, false, false);
            args.operator = owner_label.into();

            run_inner(args, None, None, false).unwrap();

            let mut cfg = Config::load_from(&home.join("config.toml")).unwrap();
            assert!(
                cfg.human_identities.iter().any(|h| h == owner_label),
                "{owner_label}: init owner must be recorded in human_identities"
            );
            assert_eq!(
                cfg.explicit_profile(owner_label),
                Some(ua_core::Profile::Coordinator),
                "{owner_label}: init owner must default to coordinator profile"
            );
            if let Some(agent) = agent_label {
                assert_eq!(
                    cfg.explicit_profile(agent),
                    Some(ua_core::Profile::Developer),
                    "{owner_label}: init agent must stay on developer profile"
                );
            }

            cfg.harnesses.insert(
                "echo".into(),
                ua_core::config::HarnessConfig {
                    argv: vec!["/bin/sh".into(), "-c".into(), "echo ok".into()],
                    timeout_s: 20,
                    ..ua_core::config::HarnessConfig::default()
                },
            );
            let wt = dir.path().join("wt");
            std::fs::create_dir_all(&wt).unwrap();

            let hub = Hub::open(cfg.clone()).unwrap();
            ua_tools::people::bootstrap(&hub).unwrap();
            let reg = ua_tools::builtin_registry();
            let caller = ua_core::Caller {
                label: owner_label.into(),
                kind: ua_core::ActorKind::Human,
                profile: cfg.explicit_profile(owner_label).unwrap(),
                enforce_profile: true,
                session_key: Some("init-rehearsal".into()),
                transport: ua_core::identity::Transport::Http,
                org_id: ua_core::DEFAULT_ORG.into(),
                principal_kind: None,
                principal_id: None,
                oauth: None,
            };

            let tok_a = "operator-issued-token-value-aaaaaaaaaaaaaaaaaaaa";
            let tok_b = "operator-rotated-token-value-bbbbbbbbbbbbbbbbbbb";
            let issued = reg
                .call(
                    &hub,
                    &caller,
                    "agent_token_issue",
                    serde_json::json!({ "agent_label": "token-agent", "value": tok_a }),
                )
                .await
                .unwrap();
            assert_eq!(issued["ok"], true, "{issued}");
            assert_eq!(issued["agent_label"], "token-agent");

            let rotated = reg
                .call(
                    &hub,
                    &caller,
                    "agent_token_rotate",
                    serde_json::json!({ "agent_label": "token-agent", "new_value": tok_b }),
                )
                .await
                .unwrap();
            assert_eq!(rotated["ok"], true, "{rotated}");

            let listed = reg
                .call(&hub, &caller, "agent_token_list", serde_json::json!({ "agent_label": "token-agent" }))
                .await
                .unwrap();
            assert_eq!(listed["count"], 2, "{listed}");

            // The audit trail attributes issuance and rotation to the named human owner.
            let (issued_by, ledger_originators): (Vec<String>, Vec<String>) = hub
                .db()
                .read(|c| {
                    let mut tstmt =
                        c.prepare("SELECT issued_by FROM agent_tokens WHERE agent_label = 'token-agent'")?;
                    let by = tstmt.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
                    let mut estmt = c.prepare(
                        "SELECT originator FROM event_log WHERE channel IN ('agent.token.issued', 'agent.token.rotated') ORDER BY seq",
                    )?;
                    let origs =
                        estmt.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
                    Ok((by, origs))
                })
                .unwrap();
            assert_eq!(issued_by, vec![owner_label, owner_label]);
            let expected_origs = if agent_label.is_some() {
                vec!["cli", owner_label, owner_label]
            } else {
                vec![owner_label, owner_label]
            };
            assert_eq!(ledger_originators, expected_origs);

            // Control Center actions pass profile enforcement under `enforce_profile: true`.
            let added = reg
                .call(&hub, &caller, "task_add", serde_json::json!({ "title": "Init owner task" }))
                .await
                .unwrap();
            let tid = added["id"].as_i64().unwrap();

            let updated = reg
                .call(
                    &hub,
                    &caller,
                    "task_update",
                    serde_json::json!({ "id": tid, "next_owner": "builder-1" }),
                )
                .await
                .unwrap();
            assert_eq!(updated["id"], tid, "{updated}");

            let sent = reg
                .call(
                    &hub,
                    &caller,
                    "message_send",
                    serde_json::json!({
                        "act": "request",
                        "to_agent": "builder-1",
                        "body": "Ready to start.",
                    }),
                )
                .await
                .unwrap();
            assert!(sent["message_id"].as_str().is_some(), "{sent}");

            hub.db()
                .write(|tx| {
                    tx.execute(
                        "UPDATE tasks SET worktree_path = ?1 WHERE id = ?2",
                        rusqlite::params![wt.display().to_string(), tid],
                    )?;
                    Ok(())
                })
                .unwrap();

            let dispatch_err = reg
                .call(
                    &hub,
                    &caller,
                    "dispatch_task",
                    serde_json::json!({ "task_id": tid, "agent": "builder-1", "harness": "echo" }),
                )
                .await
                .unwrap_err();
            assert!(
                matches!(dispatch_err, ua_core::UaError::ApprovalRequired { .. }),
                "{owner_label}: dispatch_task must reach approval gate, not profile_denied: {dispatch_err:?}"
            );

            for (review_action, params) in [
                (
                    "task_review_accept",
                    serde_json::json!({
                        "task_id": tid,
                        "run_id": "run-missing",
                        "review_generation": 1,
                    }),
                ),
                (
                    "task_review_send_back",
                    serde_json::json!({
                        "task_id": tid,
                        "run_id": "run-missing",
                        "review_generation": 1,
                        "note": "check",
                    }),
                ),
            ] {
                let err = reg
                    .call(
                        &hub,
                        &caller,
                        "coordination_manage",
                        serde_json::json!({
                            "action": review_action,
                            "params": params,
                        }),
                    )
                    .await
                    .unwrap_err();
                assert_ne!(
                    err.code(),
                    "denied",
                    "{owner_label}: {review_action} must not be denied by profile: {err:?}"
                );
            }
        }
    }
}
