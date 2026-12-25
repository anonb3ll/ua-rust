//! `ua memory models fetch|status`: offline preparation and inspection for
//! local ONNX embedding models. `ua memory attest-owners`: the operator's
//! statement that a person wrote the notes under their membership name.

use clap::{Args, Subcommand};
use ua_core::Config;
use ua_tools::families::memory::models_fetch;

#[derive(Debug, Clone, Args)]
pub struct MemoryArgs {
    #[command(subcommand)]
    pub cmd: MemoryCmd,
}

#[derive(Debug, Clone, Subcommand)]
pub enum MemoryCmd {
    /// Index task, branch, project, wiki and code references on older notes in one organization.
    BackfillEntities {
        #[arg(long)]
        org: String,
    },
    /// Manage pinned local embedding model files under `$UA_HOME/models`.
    Models {
        #[command(subcommand)]
        cmd: ModelsCmd,
    },
    /// Mark the notes written under a membership name as that person's,
    /// verified (`owner_verified`). Run on the hub host: the only way an
    /// upgraded hub's existing notes become verified. Re-owns the agent
    /// notes written under the name first; idempotent; refused for a name
    /// that is not a membership in the organization.
    AttestOwners {
        /// Organization id.
        #[arg(long)]
        org: String,
        /// The membership name the notes were written under.
        #[arg(long)]
        author: String,
    },
}

impl MemoryArgs {
    /// Does this command open the hub database?
    pub fn needs_hub(&self) -> bool {
        !matches!(self.cmd, MemoryCmd::Models { .. })
    }
}

/// The commands that open the hub database (see [`MemoryArgs::needs_hub`]).
pub fn run_with_hub(hub: &ua_tools::Hub, args: MemoryArgs) -> anyhow::Result<()> {
    match args.cmd {
        MemoryCmd::BackfillEntities { org } => {
            let count = ua_tools::families::memory::backfill_entities(hub.db(), org.trim())?;
            println!("{}", serde_json::json!({"entities_added": count}));
            Ok(())
        }
        MemoryCmd::AttestOwners { org, author } => {
            let report = hub.db().write(|tx| {
                ua_tools::families::memory::scope::attest_owners(
                    tx,
                    org.trim(),
                    &author,
                    ua_core::identity::LOCAL_LABEL,
                )
            })?;
            println!("{}", serde_json::to_string_pretty(&report.to_json())?);
            Ok(())
        }
        MemoryCmd::Models { .. } => unreachable!("models commands do not open the hub"),
    }
}

#[derive(Debug, Clone, Subcommand)]
pub enum ModelsCmd {
    /// Download and SHA-256 verify the pinned local embedding model for offline use.
    Fetch {
        /// Model name (defaults to `embed_model` from config, e.g. `BAAI/bge-small-en-v1.5`).
        #[arg(long)]
        model: Option<String>,
        /// Re-download all files even if already present and verified.
        #[arg(long)]
        force: bool,
        /// Print structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Report whether the pinned local embedding model is present on disk (never downloads).
    Status {
        /// Model name (defaults to `embed_model` from config).
        #[arg(long)]
        model: Option<String>,
        /// Verify full SHA-256 digests of every file on disk.
        #[arg(long)]
        verify: bool,
        /// Print structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

pub async fn run(cfg: &Config, args: MemoryArgs) -> anyhow::Result<()> {
    match args.cmd {
        MemoryCmd::AttestOwners { .. } | MemoryCmd::BackfillEntities { .. } => {
            unreachable!("requires run_with_hub")
        }
        MemoryCmd::Models { cmd } => match cmd {
            ModelsCmd::Fetch { model, force, json } => {
                let name = model.as_deref().unwrap_or(&cfg.embed_model);
                let report = models_fetch::fetch_local_model(&cfg.home, name, force).await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!("Fetched and verified {}@{}", report.model, report.revision);
                    println!("  dir:              {}", report.dir);
                    println!("  downloaded:       {}", report.downloaded.len());
                    println!("  already present:  {}", report.already_present.len());
                }
                Ok(())
            }
            ModelsCmd::Status { model, verify, json } => {
                let name = model.as_deref().unwrap_or(&cfg.embed_model);
                let report = models_fetch::local_model_status(&cfg.home, name, verify);
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "Model {}: {} ({})",
                        report.canonical_id.as_deref().unwrap_or(&report.requested),
                        if report.present { "present" } else { "missing" },
                        report.detail
                    );
                    if let Some(dir) = &report.dir {
                        println!("  dir: {dir}");
                    }
                }
                Ok(())
            }
        },
    }
}
