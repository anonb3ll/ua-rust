//! `ua kg`: knowledge-graph CLI commands (`docs/knowledge-graph.md`, K10).
//!
//! - `ua kg ingest`: run structural episode ingestion (`kg_ingest`).
//! - `ua kg search`: hybrid knowledge-graph search (`kg_search`).
//! - `ua kg export`: export ontology, entities, facts, and OKF v0.3 bundles (`kg_export`).
//! - `ua kg import`: dry-run or apply JSON-LD, JSONL, or OKF v0.3 imports (`kg_import`).
//! - `ua kg bench`: run the deterministic quality and leak-check bench harness on
//!   a throwaway scratch hub (`docs/evals/kg-bench.md`).
//!
//! Every hub-backed subcommand goes exclusively through [`Registry::call`], so
//! profiles, policy, approvals, multi-org local auth, and visibility apply
//! identically to MCP and HTTP callers.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, bail};
use clap::{Args, Subcommand};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Map, Value, json};
use ua_core::identity::Transport;
use ua_server::AppState;
use ua_tools::{Hub, Registry};

use super::{reject_if_symlink, write_atomic_file};

#[path = "../../../ua-tools/bench/kg/harness.rs"]
mod kg_bench;

/// Maximum UTF-8 bytes read from `--from` (file, stdin, or OKF directory)
/// before handing the payload to `kg_import` (which enforces its own 2 MiB
/// contract). Keeps accidental multi-gigabyte inputs from exhausting memory.
const MAX_IMPORT_READ_BYTES: usize = 4 * 1024 * 1024;
/// Maximum files walked when importing an OKF bundle directory.
const MAX_OKF_DIR_FILES: usize = 2_000;

#[derive(Debug, Clone, Args)]
pub struct KgArgs {
    /// Identity label to act as when no bearer token is supplied (a configured
    /// human identity acts as human only with interactive terminal confirmation).
    #[arg(long, global = true, env = "UA_AGENT_LABEL")]
    pub label: Option<String>,
    /// File containing a hub bearer token for verified authentication (e.g.
    /// minted by `ua token issue`). Required for non-interactive writes
    /// (`ingest`, `import`) and multi-organization hubs.
    #[arg(long, global = true, conflicts_with = "token_env")]
    pub token_file: Option<PathBuf>,
    /// Environment variable holding a hub bearer token (defaults to `UA_TOKEN`
    /// when set in the environment).
    #[arg(long, global = true, conflicts_with = "token_file")]
    pub token_env: Option<String>,
    #[command(subcommand)]
    pub cmd: KgCmd,
}

#[derive(Debug, Clone, Subcommand)]
pub enum KgCmd {
    /// Run deterministic structural ingestion over memory and vault notes (`kg_ingest`).
    Ingest {
        /// Source kind: `memory`, `vault` (default organization only), or `all` (default).
        #[arg(long)]
        source: Option<String>,
        /// Specific memory note ids or vault-relative paths (repeatable, at most 16).
        #[arg(long = "source-id")]
        source_ids: Vec<String>,
        /// Maximum episodes to process in this call (1-16, default 16).
        #[arg(long)]
        limit: Option<usize>,
        /// Override the fail-safe guard and force re-ingest of unchanged content (operator/org_admin).
        #[arg(long)]
        force: bool,
    },
    /// Search the knowledge graph across lexical, semantic, graph, and community legs (`kg_search`).
    Search {
        /// Natural-language or keyword query (1-1000 bytes).
        query: String,
        /// Filter results to these published classes and their subclasses (repeatable).
        #[arg(long = "class")]
        classes: Vec<String>,
        /// Filter facts and traversal to these published predicates (repeatable).
        #[arg(long = "predicate")]
        predicates: Vec<String>,
        /// World-time view (RFC 3339): facts true at that instant.
        #[arg(long)]
        world_at: Option<String>,
        /// Record-time view (RFC 3339): facts believed at that instant.
        #[arg(long)]
        as_of: Option<String>,
        /// Retrieval mode: `local` (default) or `global` (adds community summaries).
        #[arg(long)]
        mode: Option<String>,
        /// Include proposed facts in addition to active facts.
        #[arg(long)]
        include_proposed: bool,
        /// Maximum results to return (1-50, default 10).
        #[arg(long)]
        max_results: Option<usize>,
        /// Include shortest visible path from a seed and fenced evidence per hop.
        #[arg(long)]
        explain: bool,
        /// Per-node fact-degree hub cutoff (default 500, max 100000).
        #[arg(long)]
        skip_hubs_over: Option<usize>,
    },
    /// Export published ontology, visible entities, facts, and optional OKF v0.3 bundles (`kg_export`).
    Export {
        /// Output format: `jsonld` (default), `ossie_json`, `ossie_yaml`, `turtle`, or `okf`.
        #[arg(long)]
        format: Option<String>,
        /// Scope export to this published class and its subclasses.
        #[arg(long)]
        class: Option<String>,
        /// Include proposed facts in addition to active facts.
        #[arg(long)]
        include_proposed: bool,
        /// Record-time view (RFC 3339).
        #[arg(long)]
        as_of: Option<String>,
        /// World-time view (RFC 3339).
        #[arg(long)]
        world_at: Option<String>,
        /// Maximum entities to export (1-5000, default 1000).
        #[arg(long)]
        max_entities: Option<usize>,
        /// Maximum facts to export (1-10000, default 2000).
        #[arg(long)]
        max_facts: Option<usize>,
        /// OKF only: maximum visible memory notes to export (1-199, default 199).
        #[arg(long)]
        max_notes: Option<usize>,
        /// OKF only: maximum visible indexed Wiki pages to export (1-200, default 200).
        #[arg(long)]
        max_wiki_pages: Option<usize>,
        /// OKF only: maximum visible KG ledger entries in `log.md` (1-200, default 200).
        #[arg(long)]
        max_log_entries: Option<usize>,
        /// Write the exported document (`text` or `document` JSON) atomically to this file.
        #[arg(long, conflicts_with = "out_dir")]
        out: Option<PathBuf>,
        /// OKF only: materialize the exported bundle's Markdown files into this directory.
        #[arg(long, conflicts_with = "out")]
        out_dir: Option<PathBuf>,
        /// Overwrite existing files when writing `--out` or `--out-dir`.
        #[arg(long)]
        force: bool,
    },
    /// Import JSON-LD, JSONL, or OKF v0.3 records into the knowledge graph (`kg_import`).
    /// Runs as a dry-run by default; pass `--apply` to commit.
    Import {
        /// Input format: `jsonld` (default), `jsonl`, or `okf`.
        #[arg(long)]
        format: Option<String>,
        /// Input file path, `-` for stdin, or an OKF bundle directory (with `--format okf`).
        #[arg(long = "from")]
        from: PathBuf,
        /// Commit the import (default is dry-run).
        #[arg(long, conflicts_with = "dry_run")]
        apply: bool,
        /// Explicitly run as a dry-run without writing anything (the default).
        #[arg(long, conflicts_with = "apply")]
        dry_run: bool,
        /// Publish custom ontology definitions carried by the import (operator authority).
        #[arg(long)]
        publish_ontology: bool,
        /// Optional batch reference recorded on `source_ref` (default `"kg_import"`).
        #[arg(long)]
        source_ref: Option<String>,
        /// Default visibility for imported entities without an explicit visibility (`org` or `private`).
        #[arg(long)]
        visibility: Option<String>,
    },
    /// Run the deterministic knowledge-graph quality and leak-check benchmark on a
    /// throwaway scratch hub (`docs/evals/kg-bench.md`). Exits 0 when every floor
    /// holds, 1 when a floor fails, and 2 on error. Never opens the configured hub.
    Bench {
        /// Path to a custom fixture JSON (defaults to the checked-in fixture).
        #[arg(long)]
        fixture: Option<PathBuf>,
        /// Write the JSON report atomically to this file in addition to stdout.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Overwrite an existing `--out` file.
        #[arg(long)]
        force: bool,
        /// Measure the `latency` section against a synthetic 100,000-fact hub.
        #[arg(long)]
        latency_100k: bool,
    },
}

/// Run `ua kg bench` without touching the configured hub database.
/// Exit codes: 0 = all floors hold, 1 = a floor failed, 2 = bench error.
pub async fn run_bench(
    fixture: Option<PathBuf>,
    out: Option<PathBuf>,
    force: bool,
    latency_100k: bool,
) -> ExitCode {
    match run_bench_inner(fixture, out, force, latency_100k).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("Error: {err:#}");
            ExitCode::from(2)
        }
    }
}

async fn run_bench_inner(
    fixture: Option<PathBuf>,
    out: Option<PathBuf>,
    force: bool,
    latency_100k: bool,
) -> anyhow::Result<ExitCode> {
    if let Some(ref path) = fixture {
        reject_if_symlink(path, "fixture")?;
    }
    let report = kg_bench::run(kg_bench::Options { fixture, latency_100k })
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    eprint!("{}", kg_bench::table(&report));
    let body = serde_json::to_string_pretty(&report)? + "\n";
    if let Some(ref path) = out {
        write_atomic_file(path, body.as_bytes(), force)?;
    }
    print!("{body}");
    Ok(if report["floor"]["ok"] == json!(true) { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

/// Read an explicit bearer token (`--token-file` or `--token-env`) or the
/// ambient `UA_TOKEN` environment variable when non-empty. Never echoes the
/// token value in error messages.
fn load_cli_bearer(
    token_file: Option<&Path>,
    token_env: Option<&str>,
) -> anyhow::Result<Option<SecretString>> {
    if let Some(path) = token_file {
        reject_if_symlink(path, "token")?;
        let raw = fs::read_to_string(path)
            .with_context(|| format!("reading bearer token file {}", path.display()))?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("bearer token file {} is empty", path.display());
        }
        return Ok(Some(SecretString::from(trimmed.to_string())));
    }
    if let Some(var) = token_env {
        let var = var.trim();
        if var.is_empty() {
            bail!("--token-env must name an environment variable");
        }
        let val = std::env::var(var).with_context(|| format!("environment variable {var:?} is not set"))?;
        let trimmed = val.trim();
        if trimmed.is_empty() {
            bail!("environment variable {var:?} is empty");
        }
        return Ok(Some(SecretString::from(trimmed.to_string())));
    }
    if let Ok(val) = std::env::var("UA_TOKEN") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Ok(Some(SecretString::from(trimmed.to_string())));
        }
    }
    Ok(None)
}

/// Run a hub-backed `ua kg` subcommand strictly through [`Registry::call`].
pub async fn run_with_hub(state: &AppState, args: KgArgs) -> anyhow::Result<ExitCode> {
    let hub = &state.hub;
    let registry = &state.registry;
    let caller = match load_cli_bearer(args.token_file.as_deref(), args.token_env.as_deref())? {
        Some(secret) => {
            if let Err(e) = ua_tools::people::bootstrap(hub) {
                tracing::warn!(code = e.code(), "hub-owner bootstrap failed before CLI token auth");
            }
            let Some(identity) =
                ua_server::auth::resolve_bearer(state, secret.expose_secret(), "/cli/kg").await
            else {
                let err = json!({
                    "ok": false,
                    "error": "unauthenticated",
                    "reason_code": "invalid_token",
                    "message": "bearer token was rejected by the hub",
                });
                eprintln!("{}", serde_json::to_string_pretty(&err)?);
                return Ok(ExitCode::from(1));
            };
            ua_server::auth::caller_for(state, &identity, None, Transport::Cli)
        }
        None => {
            let c = crate::local_caller(hub, args.label);
            if ua_tools::people::anonymous(&c)
                && let Err(e) = ua_server::auth::check_local_auth_policy(hub)
            {
                eprintln!("{}", serde_json::to_string_pretty(&e.to_json())?);
                return Ok(ExitCode::from(1));
            }
            c
        }
    };

    match args.cmd {
        KgCmd::Ingest { source, source_ids, limit, force } => {
            let mut payload = Map::new();
            if let Some(s) = source {
                payload.insert("source".into(), json!(s));
            }
            if !source_ids.is_empty() {
                payload.insert("source_ids".into(), json!(source_ids));
            }
            if let Some(l) = limit {
                payload.insert("limit".into(), json!(l));
            }
            if force {
                payload.insert("force".into(), json!(true));
            }
            call_and_print(hub, registry, &caller, "kg_ingest", Value::Object(payload)).await
        }
        KgCmd::Search {
            query,
            classes,
            predicates,
            world_at,
            as_of,
            mode,
            include_proposed,
            max_results,
            explain,
            skip_hubs_over,
        } => {
            let mut payload = Map::new();
            payload.insert("query".into(), json!(query));
            if !classes.is_empty() {
                payload.insert("classes".into(), json!(classes));
            }
            if !predicates.is_empty() {
                payload.insert("predicates".into(), json!(predicates));
            }
            if let Some(w) = world_at {
                payload.insert("world_at".into(), json!(w));
            }
            if let Some(a) = as_of {
                payload.insert("as_of".into(), json!(a));
            }
            if let Some(m) = mode {
                payload.insert("mode".into(), json!(m));
            }
            if include_proposed {
                payload.insert("include_proposed".into(), json!(true));
            }
            if let Some(n) = max_results {
                payload.insert("max_results".into(), json!(n));
            }
            if explain {
                payload.insert("explain".into(), json!(true));
            }
            if let Some(s) = skip_hubs_over {
                payload.insert("skip_hubs_over".into(), json!(s));
            }
            call_and_print(hub, registry, &caller, "kg_search", Value::Object(payload)).await
        }
        KgCmd::Export {
            format,
            class,
            include_proposed,
            as_of,
            world_at,
            max_entities,
            max_facts,
            max_notes,
            max_wiki_pages,
            max_log_entries,
            out,
            out_dir,
            force,
        } => {
            if let Some(ref fmt) = format
                && out_dir.is_some()
                && !matches!(fmt.trim().to_ascii_lowercase().as_str(), "okf" | "okf-0.3" | "okf_0_3")
            {
                bail!("--out-dir is only supported with --format okf (got {fmt:?})");
            }
            if out_dir.is_some() && format.is_none() {
                bail!("--out-dir requires --format okf");
            }
            let mut payload = Map::new();
            if let Some(f) = format {
                payload.insert("format".into(), json!(f));
            }
            if let Some(c) = class {
                payload.insert("class".into(), json!(c));
            }
            if include_proposed {
                payload.insert("include_proposed".into(), json!(true));
            }
            if let Some(a) = as_of {
                payload.insert("as_of".into(), json!(a));
            }
            if let Some(w) = world_at {
                payload.insert("world_at".into(), json!(w));
            }
            if let Some(n) = max_entities {
                payload.insert("max_entities".into(), json!(n));
            }
            if let Some(n) = max_facts {
                payload.insert("max_facts".into(), json!(n));
            }
            if let Some(n) = max_notes {
                payload.insert("max_notes".into(), json!(n));
            }
            if let Some(n) = max_wiki_pages {
                payload.insert("max_wiki_pages".into(), json!(n));
            }
            if let Some(n) = max_log_entries {
                payload.insert("max_log_entries".into(), json!(n));
            }
            let provenance = ua_core::CallerProvenance::new(
                ua_core::ProvenanceSource::Cli,
                "ua-cli",
                Some(env!("CARGO_PKG_VERSION")),
                None,
            );
            let value = match ua_tools::approvals::with_caller_provenance(
                provenance,
                registry.call(hub, &caller, "kg_export", Value::Object(payload)),
            )
            .await
            {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{}", serde_json::to_string_pretty(&e.to_json())?);
                    return Ok(ExitCode::from(1));
                }
            };
            if let Some(dir) = out_dir {
                let written = write_okf_bundle_dir(&dir, &value, force)?;
                let summary = json!({
                    "format": value["format"],
                    "content_type": value["content_type"],
                    "adapter_version": value.get("adapter_version"),
                    "counts": value["counts"],
                    "truncated": value["truncated"],
                    "out_dir": dir.display().to_string(),
                    "written_files": written,
                });
                println!("{}", serde_json::to_string_pretty(&summary)?);
                return Ok(ExitCode::SUCCESS);
            }
            if let Some(file) = out {
                let bytes = export_payload_bytes(&value)?;
                write_atomic_file(&file, &bytes, force)?;
                let summary = json!({
                    "format": value["format"],
                    "content_type": value["content_type"],
                    "adapter_version": value.get("adapter_version"),
                    "counts": value["counts"],
                    "truncated": value["truncated"],
                    "out": file.display().to_string(),
                });
                println!("{}", serde_json::to_string_pretty(&summary)?);
                return Ok(ExitCode::SUCCESS);
            }
            println!("{}", serde_json::to_string_pretty(&value)?);
            Ok(ExitCode::SUCCESS)
        }
        KgCmd::Import { format, from, apply, dry_run: _, publish_ontology, source_ref, visibility } => {
            let fmt_norm = format
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_else(|| "jsonld".to_string());
            let data = read_import_data(&fmt_norm, &from)?;
            let mut payload = Map::new();
            if let Some(f) = format {
                payload.insert("format".into(), json!(f));
            }
            payload.insert("data".into(), data);
            payload.insert("dry_run".into(), json!(!apply));
            if publish_ontology {
                payload.insert("publish_ontology".into(), json!(true));
            }
            if let Some(sr) = source_ref {
                payload.insert("source_ref".into(), json!(sr));
            }
            if let Some(v) = visibility {
                payload.insert("visibility".into(), json!(v));
            }
            call_and_print(hub, registry, &caller, "kg_import", Value::Object(payload)).await
        }
        KgCmd::Bench { .. } => unreachable!("ua kg bench does not open the configured hub"),
    }
}

async fn call_and_print(
    hub: &Hub,
    registry: &Registry,
    caller: &ua_core::Caller,
    tool: &str,
    args: Value,
) -> anyhow::Result<ExitCode> {
    let provenance = ua_core::CallerProvenance::new(
        ua_core::ProvenanceSource::Cli,
        "ua-cli",
        Some(env!("CARGO_PKG_VERSION")),
        None,
    );
    match ua_tools::approvals::with_caller_provenance(provenance, registry.call(hub, caller, tool, args))
        .await
    {
        Ok(v) => {
            println!("{}", serde_json::to_string_pretty(&v)?);
            Ok(ExitCode::SUCCESS)
        }
        Err(e) => {
            eprintln!("{}", serde_json::to_string_pretty(&e.to_json())?);
            Ok(ExitCode::from(1))
        }
    }
}

fn export_payload_bytes(result: &Value) -> anyhow::Result<Vec<u8>> {
    if let Some(text) = result.get("text").and_then(Value::as_str) {
        let mut out = text.as_bytes().to_vec();
        if !out.ends_with(b"\n") {
            out.push(b'\n');
        }
        return Ok(out);
    }
    if let Some(doc) = result.get("document") {
        let mut s = serde_json::to_string_pretty(doc)?;
        s.push('\n');
        return Ok(s.into_bytes());
    }
    bail!("kg_export returned neither `text` nor `document`");
}

fn validate_okf_relative_path(raw: &str) -> anyhow::Result<PathBuf> {
    if raw.is_empty() || raw.contains('\0') {
        bail!("invalid OKF bundle path {raw:?}");
    }
    let p = Path::new(raw);
    if p.is_absolute() {
        bail!("OKF bundle path {raw:?} must be relative");
    }
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("OKF bundle path {raw:?} escapes target directory");
            }
        }
    }
    if clean.as_os_str().is_empty() {
        bail!("OKF bundle path {raw:?} resolves to empty path");
    }
    Ok(clean)
}

fn reject_symlink_ancestors(base: &Path, rel: &Path) -> anyhow::Result<()> {
    let mut cur = base.to_path_buf();
    if let Ok(meta) = fs::symlink_metadata(&cur)
        && meta.file_type().is_symlink()
    {
        bail!("output directory {} is a symbolic link; refusing to follow it", cur.display());
    }
    for comp in rel.components() {
        if let Component::Normal(part) = comp {
            cur.push(part);
            if let Ok(meta) = fs::symlink_metadata(&cur)
                && meta.file_type().is_symlink()
            {
                bail!("path {} is a symbolic link; refusing to follow it", cur.display());
            }
        }
    }
    Ok(())
}

fn write_okf_bundle_dir(dir: &Path, export_result: &Value, force: bool) -> anyhow::Result<usize> {
    if export_result.get("format").and_then(Value::as_str) != Some("okf") {
        bail!("--out-dir expects an OKF export result");
    }
    let files = export_result
        .get("document")
        .and_then(|d| d.get("files"))
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow::anyhow!("OKF export result missing document.files map"))?;

    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            bail!("output directory {} is a symbolic link; refusing to follow it", dir.display());
        }
        if !meta.is_dir() {
            bail!("output path {} exists and is not a directory", dir.display());
        }
    } else {
        fs::create_dir_all(dir)
            .with_context(|| format!("creating OKF output directory {}", dir.display()))?;
    }

    // Validate all paths before writing anything so a bad entry never leaves a partial tree.
    let mut plan: Vec<(PathBuf, &str)> = Vec::with_capacity(files.len());
    for (rel_str, body_val) in files {
        let rel = validate_okf_relative_path(rel_str)?;
        reject_symlink_ancestors(dir, &rel)?;
        let body =
            body_val.as_str().ok_or_else(|| anyhow::anyhow!("OKF file entry {rel_str:?} is not a string"))?;
        let dest = dir.join(&rel);
        if !force && fs::symlink_metadata(&dest).is_ok() {
            bail!("file {} already exists (pass --force to overwrite)", dest.display());
        }
        plan.push((dest, body));
    }

    for (dest, body) in &plan {
        write_atomic_file(dest, body.as_bytes(), force)?;
    }
    Ok(plan.len())
}

fn read_bounded_utf8<R: Read>(reader: R, label: &str) -> anyhow::Result<String> {
    let mut buf = Vec::new();
    let mut limited = reader.take((MAX_IMPORT_READ_BYTES as u64) + 1);
    limited.read_to_end(&mut buf).with_context(|| format!("reading {label}"))?;
    if buf.len() > MAX_IMPORT_READ_BYTES {
        bail!("{label} exceeds maximum CLI import size of {MAX_IMPORT_READ_BYTES} bytes");
    }
    String::from_utf8(buf).with_context(|| format!("{label} is not valid UTF-8"))
}

fn read_okf_dir_bundle(dir: &Path) -> anyhow::Result<Value> {
    let meta =
        fs::symlink_metadata(dir).with_context(|| format!("inspecting OKF directory {}", dir.display()))?;
    if meta.file_type().is_symlink() {
        bail!("OKF directory {} is a symbolic link; refusing to follow it", dir.display());
    }
    if !meta.is_dir() {
        bail!("{} is not a directory", dir.display());
    }
    let mut files: BTreeMap<String, Value> = BTreeMap::new();
    let mut total_bytes = 0usize;
    let mut stack: Vec<(PathBuf, String)> = vec![(dir.to_path_buf(), String::new())];
    while let Some((cur_dir, prefix)) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&cur_dir)
            .with_context(|| format!("reading directory {}", cur_dir.display()))?
            .collect::<Result<Vec<_>, _>>()
            .with_context(|| format!("listing directory {}", cur_dir.display()))?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else { continue };
            if name.starts_with('.') {
                continue;
            }
            let path = entry.path();
            let emeta =
                fs::symlink_metadata(&path).with_context(|| format!("inspecting {}", path.display()))?;
            if emeta.file_type().is_symlink() {
                bail!("refusing to follow symlink {} inside OKF bundle directory", path.display());
            }
            let rel = if prefix.is_empty() { name.to_string() } else { format!("{prefix}/{name}") };
            if emeta.is_dir() {
                stack.push((path, rel));
            } else if emeta.is_file() && name.ends_with(".md") {
                if files.len() >= MAX_OKF_DIR_FILES {
                    bail!("OKF directory exceeds maximum of {MAX_OKF_DIR_FILES} files");
                }
                let f = fs::File::open(&path).with_context(|| format!("opening {}", path.display()))?;
                let content = read_bounded_utf8(f, &path.display().to_string())?;
                total_bytes = total_bytes.saturating_add(content.len());
                if total_bytes > MAX_IMPORT_READ_BYTES {
                    bail!(
                        "OKF directory total content exceeds maximum CLI import size of {MAX_IMPORT_READ_BYTES} bytes"
                    );
                }
                files.insert(rel, Value::String(content));
            }
        }
    }
    Ok(json!({ "files": files }))
}

fn read_import_data(fmt_norm: &str, from: &Path) -> anyhow::Result<Value> {
    let is_okf = matches!(fmt_norm, "okf" | "okf-0.3" | "okf_0_3");
    let is_jsonl = matches!(fmt_norm, "jsonl" | "ndjson");

    if from == Path::new("-") {
        let text = read_bounded_utf8(std::io::stdin().lock(), "stdin")?;
        return parse_import_text(is_jsonl, &text, "stdin");
    }

    let meta =
        fs::symlink_metadata(from).with_context(|| format!("inspecting import source {}", from.display()))?;
    if meta.file_type().is_symlink() {
        bail!("import source {} is a symbolic link; refusing to follow it", from.display());
    }
    if meta.is_dir() {
        if !is_okf {
            bail!(
                "import source {} is a directory, which is only supported with --format okf",
                from.display()
            );
        }
        return read_okf_dir_bundle(from);
    }
    let f = fs::File::open(from).with_context(|| format!("opening {}", from.display()))?;
    let text = read_bounded_utf8(f, &from.display().to_string())?;
    parse_import_text(is_jsonl, &text, &from.display().to_string())
}

fn parse_import_text(is_jsonl: bool, text: &str, label: &str) -> anyhow::Result<Value> {
    if is_jsonl {
        return Ok(Value::String(text.to_string()));
    }
    serde_json::from_str(text).with_context(|| format!("parsing JSON import payload from {label}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn okf_relative_path_rejects_traversal_and_absolute_paths() {
        assert!(validate_okf_relative_path("index.md").is_ok());
        assert!(validate_okf_relative_path("entities/service-billing.md").is_ok());
        assert!(validate_okf_relative_path("../escape.md").is_err());
        assert!(validate_okf_relative_path("entities/../../escape.md").is_err());
        assert!(validate_okf_relative_path("/etc/passwd").is_err());
        assert!(validate_okf_relative_path("").is_err());
        assert!(validate_okf_relative_path("a\0b.md").is_err());
    }

    #[test]
    fn okf_dir_roundtrip_collects_markdown_and_skips_hidden() {
        let tmp = tempfile::tempdir().unwrap();
        let export = json!({
            "format": "okf",
            "document": {
                "files": {
                    "index.md": "---\nokf_version: \"0.3\"\n---\n# Index\n",
                    "entities/svc.md": "---\ntype: concept\n---\n# Svc\n"
                }
            }
        });
        let n = write_okf_bundle_dir(tmp.path(), &export, false).unwrap();
        assert_eq!(n, 2);
        // Existing files refuse without --force.
        assert!(write_okf_bundle_dir(tmp.path(), &export, false).is_err());
        // Overwrite succeeds with --force.
        assert_eq!(write_okf_bundle_dir(tmp.path(), &export, true).unwrap(), 2);

        // Hidden files/dirs are ignored on read.
        fs::write(tmp.path().join(".hidden.md"), "ignored").unwrap();
        let bundle = read_okf_dir_bundle(tmp.path()).unwrap();
        let files = bundle["files"].as_object().unwrap();
        assert_eq!(files.len(), 2);
        assert!(files.contains_key("index.md"));
        assert!(files.contains_key("entities/svc.md"));
        assert!(!files.contains_key(".hidden.md"));
    }
}
