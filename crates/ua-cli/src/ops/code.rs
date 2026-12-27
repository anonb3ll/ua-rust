//! `ua code`: code-intelligence commands (`docs/code-intelligence.md`).
//!
//! - `ua code bench`: score `fs_call_graph` and its siblings on labelled source
//!   trees, with a throwaway hub (`docs/evals/code-bench.md`).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Subcommand};

use super::write_atomic_file;

#[path = "../../../ua-tools/bench/code/harness.rs"]
mod code_bench;

#[derive(Debug, Clone, Args)]
pub struct CodeArgs {
    #[command(subcommand)]
    pub cmd: CodeCmd,
}

#[derive(Debug, Clone, Subcommand)]
pub enum CodeCmd {
    /// Measure how well `fs_call_graph` finds callers, and what the index and
    /// the answers cost. Exits 0 when every `--floor` holds, 1 when one does not,
    /// and 2 on an error. Never opens the configured hub.
    Bench {
        /// Source tree to measure. It is only read.
        #[arg(long)]
        workspace: PathBuf,
        /// JSON file listing the true callers of each query.
        #[arg(long)]
        labels: PathBuf,
        /// JSON file with the lowest score allowed per metric, checked in every language.
        #[arg(long)]
        floor: Option<PathBuf>,
        /// JSON file naming repositories and the true calls between them, to score
        /// `fs_contracts` too.
        #[arg(long)]
        contracts: Option<PathBuf>,
        /// Write the JSON report atomically to this file in addition to stdout.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Overwrite an existing `--out` file.
        #[arg(long, requires = "out")]
        force: bool,
    },
}

pub async fn run(args: CodeArgs) -> ExitCode {
    match bench(args).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("Error: {err:#}");
            ExitCode::from(2)
        }
    }
}

async fn bench(args: CodeArgs) -> anyhow::Result<ExitCode> {
    let CodeCmd::Bench { workspace, labels, floor, contracts, out, force } = args.cmd;
    let report = code_bench::run(code_bench::Options { workspace, labels, floor, contracts }).await?;
    eprint!("{}", code_bench::table(&report));
    let body = serde_json::to_string_pretty(&report)? + "\n";
    if let Some(path) = &out {
        write_atomic_file(path, body.as_bytes(), force)?;
    }
    print!("{body}");
    Ok(if report["floor"]["ok"] == false { ExitCode::from(1) } else { ExitCode::SUCCESS })
}
