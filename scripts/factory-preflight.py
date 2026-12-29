#!/usr/bin/env python3
"""Run the disposable factory regressions at one expected Git revision."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys


REQUIRED = {
    ("ua-server", "factory_effect_sink"): (
        "lost_reply_then_resume_returns_the_original_receipt",
        "changing_revision_refuses_but_changing_key_exposes_a_second_effect",
        "concurrent_calls_share_one_winner",
        "refuses_reinitialization_bad_inputs_and_incomplete_evidence",
        "missing_winning_call_invalidates_the_report",
    ),
    ("ua-server", "factory_scenario"): (
        "software_factory_scenario_scorecard",
        "two_org_software_factory_scorecard_parity",
        "interrupted_worker_replays_one_effect",
        "principals::factory_principals_and_visibility",
    ),
    ("ua-verify", "cli"): (
        "strict_policy_distinguishes_legacy_evidence_from_tampering",
        "require_proven_match_refuses_handoff_flags",
    ),
    ("ua-verify", "attempt_trace_v5"): (
        "t1_t9_two_attempt_hub_v5_proves_attempt_and_policy_offline_and_via_cli",
        "t2_t4_t5_and_fenced_out_attempt_refuse_with_exit_1_mismatch",
        "t8_org_v5_proves_attempt_trace_and_refuses_cross_org_splice",
        "t12_operator_cited_authorship_cap_v4_freeze_and_artifact_mismatch",
        "review_findings_forge_uncorroborated_shared_commit_windowed_and_ordering",
        "unbound_or_absent_revision_ordering_does_not_misreport_fence_mismatch",
    ),
    ("ua-verify", "policy_trace_v5"): (
        "v5_hub_proven_match_refuses_tampered_policy_doc_and_dropped_events",
        "v5_cross_org_authorization_splice_refuses_with_mismatch",
        "v5_one_time_approval_trace_hub_proven_match_and_org_hub_assertion",
        "v5_unverified_authorship_caps_policy_trace_at_hub_assertion_but_keeps_mismatch",
    ),
}
SCORECARD = Path("crates/ua-server/tests/fixtures/factory_scenario.txt")


def check_checkout(expected):
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    if head != expected:
        raise ValueError(f"expected {expected}, found {head}")
    if subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=normal"]):
        raise ValueError("use a clean checkout and write reports outside it")


def run_target(package, target, required):
    # Stable libtest reports success even for an empty selection. Check each
    # required name in its own target, with output capture left enabled.
    # Supports both standalone `tests/<target>.rs` and consolidated
    # `tests/it/<target>.rs` (`--test it -- <target>::`).
    merged = (Path("crates") / package / "tests" / "it" / f"{target}.rs").is_file()
    cmd = [
        "cargo",
        "test",
        "--locked",
        "-p",
        package,
        "--test",
        "it" if merged else target,
        "--",
    ]
    if merged:
        cmd.append(f"{target}::")
    cmd.extend(["--color", "never", "--format", "pretty", "--test-threads=1"])
    result = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        text=True,
        check=False,
    )
    sys.stderr.write(result.stdout)
    if result.returncode:
        raise ValueError(f"{target}: cargo exited {result.returncode}")
    lines = result.stdout.splitlines()
    module = f"{target}::" if merged else ""
    for name in required:
        prefix = f"test {module}{name} ... "
        if [line for line in lines if line.startswith(prefix)] != [prefix + "ok"]:
            raise ValueError(f"{target}: expected one passing result for {name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", help="full expected commit of the hub checkout")
    revision = parser.parse_args().revision
    if not re.fullmatch("[0-9a-f]{40}", revision):
        parser.error("supply the full lowercase commit ID")
    try:
        check_checkout(revision)
        passed = {}
        for (package, target), required in REQUIRED.items():
            run_target(package, target, required)
            check_checkout(revision)
            passed[target] = required
        outstanding = {}
        for line in SCORECARD.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                _, name, status = line.split()
                if status != "pass":
                    outstanding[name] = status
    except (OSError, subprocess.CalledProcessError, ValueError) as error:
        print(f"preflight incomplete: {error}", file=sys.stderr)
        return 1
    print(
        json.dumps(
            {
                "hub_revision": revision,
                "passed_required_tests": passed,
                "scorecard_outstanding": outstanding,
                "two_harness_acceptance": "not_evaluated",
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
