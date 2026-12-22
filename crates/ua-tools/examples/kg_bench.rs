//! Invocable entry for the knowledge-graph bench (`docs/evals/kg-bench.md`).
//!
//! `ua kg bench` arrives with the `ua kg` CLI (slice K10); until then run:
//!
//! ```text
//! cargo run -p ua-tools --example kg_bench
//! cargo run -p ua-tools --example kg_bench -- --fixture my-fixture.json --out report.json
//! ```
//!
//! Prints the JSON report on stdout and a summary on stderr; exits 1 when a
//! floor in `bench/kg/floor.json` is not met.

use std::path::PathBuf;

#[path = "../bench/kg/harness.rs"]
mod kg_bench;

#[tokio::main]
async fn main() {
    let code = match entry().await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("{err}");
            2
        }
    };
    std::process::exit(code);
}

async fn entry() -> Result<i32, String> {
    let mut fixture = None;
    let mut out: Option<PathBuf> = None;
    let mut latency_100k = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--fixture" => fixture = Some(PathBuf::from(args.next().ok_or("--fixture needs a path")?)),
            "--out" => out = Some(PathBuf::from(args.next().ok_or("--out needs a path")?)),
            "--latency-100k" => latency_100k = true,
            "-h" | "--help" => {
                println!("usage: kg-bench [--fixture PATH] [--out PATH] [--latency-100k]");
                return Ok(0);
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    let report =
        kg_bench::run(kg_bench::Options { fixture, latency_100k }).await.map_err(|e| e.to_string())?;
    eprint!("{}", kg_bench::table(&report));
    let body = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())? + "\n";
    if let Some(path) = &out {
        std::fs::write(path, &body).map_err(|e| format!("write {}: {e}", path.display()))?;
    }
    print!("{body}");
    Ok(if report["floor"]["ok"] == serde_json::json!(true) { 0 } else { 1 })
}
