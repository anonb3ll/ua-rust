//! `ua-verify <bundle_dir> [options]`: verify an evidence bundle offline.
//!
//! Exit codes follow the spec: `0` verified, `1` refused, `2` cannot verify
//! (also used for a usage error or an unreadable trust file).

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ua_verify::handoff::{MAX_BYTES, verify_handoff};
use ua_verify::{PinnedMerkleHead, Trust, TrustFile, TrustKey, VerifyOptions, verify_bundle_with_options};

const USAGE: &str = "usage: ua-verify <bundle_dir> [--extended] [--require-proven-match] [--trust-file PATH] [--anchor-key-id ID --anchor-key HEX] \
[--revoked-key-id ID]... [--git-anchor-key 'ssh-ed25519 AAAA...']... \
[--pinned-merkle-size N --pinned-merkle-root HEX] [--json]\n\
       ua-verify [bundle_dir] --handoff-target PATH --handoff-receipt PATH [trust options] [--json]\n\
       ua-verify --version";

fn fail(msg: &str) -> ExitCode {
    eprintln!("ua-verify: {msg}\n{USAGE}");
    ExitCode::from(2)
}

fn read_detached(path: &Path) -> std::io::Result<Vec<u8>> {
    if !path.symlink_metadata()?.is_file() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)?.take(MAX_BYTES as u64 + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mut dir: Option<PathBuf> = None;
    let mut trust_file: Option<PathBuf> = None;
    let mut key_id: Option<String> = None;
    let mut key: Option<String> = None;
    let mut revoked = Vec::new();
    let mut git_keys = Vec::new();
    let mut pinned_merkle_size: Option<u64> = None;
    let mut pinned_merkle_root: Option<String> = None;
    let mut extended = false;
    let mut require_proven_match = false;
    let mut json = false;
    let mut target: Option<PathBuf> = None;
    let mut receipt: Option<PathBuf> = None;
    while let Some(a) = args.next() {
        let mut value = |name: &str| args.next().ok_or_else(|| format!("{name} needs a value"));
        let r = match a.as_str() {
            "--handoff-target" if target.is_none() => {
                value("--handoff-target").map(|v| target = Some(v.into()))
            }
            "--handoff-receipt" if receipt.is_none() => {
                value("--handoff-receipt").map(|v| receipt = Some(v.into()))
            }
            "--trust-file" => value("--trust-file").map(|v| trust_file = Some(v.into())),
            "--anchor-key-id" => value("--anchor-key-id").map(|v| key_id = Some(v)),
            "--anchor-key" => value("--anchor-key").map(|v| key = Some(v)),
            "--revoked-key-id" => value("--revoked-key-id").map(|v| revoked.push(v)),
            "--git-anchor-key" => value("--git-anchor-key").map(|v| git_keys.push(v)),
            "--pinned-merkle-size" => value("--pinned-merkle-size").and_then(|v| {
                v.parse::<u64>()
                    .map(|n| pinned_merkle_size = Some(n))
                    .map_err(|_| format!("invalid --pinned-merkle-size {v:?}"))
            }),
            "--pinned-merkle-root" => value("--pinned-merkle-root").map(|v| pinned_merkle_root = Some(v)),
            "--extended" => {
                extended = true;
                Ok(())
            }
            "--require-proven-match" => {
                require_proven_match = true;
                Ok(())
            }
            "--json" => {
                json = true;
                Ok(())
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "-V" | "--version" => {
                println!("ua-verify {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            s if s.starts_with('-') => Err(format!("unknown option {s}")),
            s if dir.is_none() => {
                dir = Some(s.into());
                Ok(())
            }
            s => Err(format!("unexpected argument {s}")),
        };
        if let Err(e) = r {
            return fail(&e);
        }
    }
    if require_proven_match && (target.is_some() || receipt.is_some()) {
        return fail(
            "--require-proven-match cannot be combined with --handoff-target or --handoff-receipt \
             (handoff verification uses org bundles, which cannot be proven-match)",
        );
    }
    let cli_merkle_pin = match (pinned_merkle_size, pinned_merkle_root) {
        (Some(tree_size), Some(root_hash)) => Some(PinnedMerkleHead { tree_size, root_hash }),
        (None, None) => None,
        _ => return fail("--pinned-merkle-size and --pinned-merkle-root go together"),
    };
    let mut tf = match &trust_file {
        Some(p) => {
            let parsed = std::fs::read(p).map_err(|e| format!("cannot read trust file: {e}")).and_then(|b| {
                ua_verify::canonical::parse_strict::<TrustFile>(&b)
                    .map_err(|e| format!("invalid trust file: {e}"))
            });
            match parsed {
                Ok(tf) => tf,
                Err(e) => return fail(&e),
            }
        }
        None => TrustFile::default(),
    };
    if let Some(pin) = cli_merkle_pin {
        tf.pinned_merkle_heads.push(pin);
    }
    let mut trust = match Trust::from_file(tf) {
        Ok(t) => t,
        Err(e) => return fail(&e),
    };
    match (key_id, key) {
        (Some(key_id), Some(public_key)) => trust.anchor = Some(TrustKey { key_id, public_key }),
        (None, None) => {}
        _ => return fail("--anchor-key-id and --anchor-key go together"),
    }
    trust.revoked_key_ids.extend(revoked);
    trust.git_anchor_keys.extend(git_keys);

    if target.is_some() || receipt.is_some() {
        let (Some(target), Some(receipt)) = (target, receipt) else {
            return fail("--handoff-target and --handoff-receipt go together");
        };
        let Ok(target) = read_detached(&target) else { return fail("cannot read handoff target") };
        let Ok(receipt) = read_detached(&receipt) else { return fail("cannot read handoff receipt") };
        let v = verify_handoff(&target, &receipt, dir.as_deref(), &trust);
        if json {
            println!("{}", serde_json::to_string_pretty(&v).expect("fixed handoff verdict"));
        } else {
            println!(
                "{} (exit {})\nhub_attestation: {:?}\nindependently_verified: {}\n{}",
                v.reason, v.exit_code, v.hub_attestation, v.independently_verified, v.trust_limit
            );
        }
        return ExitCode::from(v.exit_code);
    }
    let Some(dir) = dir else { return fail("missing <bundle_dir>") };
    let opts = if extended { VerifyOptions::extended(None) } else { VerifyOptions::core() }
        .with_require_proven_match(require_proven_match);
    let verdict = verify_bundle_with_options(&dir, &trust, &opts);
    if json {
        match serde_json::to_string_pretty(&verdict) {
            Ok(s) => println!("{s}"),
            Err(e) => return fail(&format!("cannot encode verdict: {e}")),
        }
    } else if verdict.ok {
        println!("verified (exit 0)");
        if let Some(pt) = &verdict.policy_trace {
            println!("policy_trace: {} ({})", pt.result.as_str(), pt.reason);
        }
        if let Some(at) = &verdict.attempt_trace {
            println!("attempt_trace: {} ({})", at.result.as_str(), at.reason);
        }
        for w in &verdict.warnings {
            println!("warning: {w}");
        }
        println!("not checked: {}", verdict.not_checked.join(", "));
    } else {
        println!(
            "{} (exit {}): {}: {}",
            if verdict.exit_code == 1 { "refused" } else { "cannot verify" },
            verdict.exit_code,
            verdict.reason.as_deref().unwrap_or(""),
            verdict.detail.as_deref().unwrap_or("")
        );
    }
    ExitCode::from(verdict.exit_code)
}
