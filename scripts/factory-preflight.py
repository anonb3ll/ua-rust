#!/usr/bin/env python3
"""Run the disposable factory regressions at one expected Git revision."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys


REQUIRED = {
    "factory_effect_sink": (
        "lost_reply_then_resume_returns_the_original_receipt",
        "changing_revision_refuses_but_changing_key_exposes_a_second_effect",
        "concurrent_calls_share_one_winner",
        "refuses_reinitialization_bad_inputs_and_incomplete_evidence",
        "missing_winning_call_invalidates_the_report",
    ),
    "factory_scenario": (
        "software_factory_scenario_scorecard",
        "two_org_software_factory_scorecard_parity",
        "interrupted_worker_replays_one_effect",
        "principals::factory_principals_and_visibility",
    ),
}
SCORECARD = Path("crates/ua-server/tests/fixtures/factory_scenario.txt")


def check_checkout(expected):
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    if head != expected:
        raise ValueError(f"expected {expected}, found {head}")
    if subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=normal"]):
        raise ValueError("use a clean checkout and write reports outside it")


def run_target(target, required):
    # Stable libtest reports success even for an empty selection. Check each
    # required name in its own target, with output capture left enabled.
    result = subprocess.run(
        [
            "cargo",
            "test",
            "--locked",
            "-p",
            "ua-server",
            "--test",
            target,
            "--",
            "--color",
            "never",
            "--format",
            "pretty",
            "--test-threads=1",
        ],
        stdout=subprocess.PIPE,
        text=True,
        check=False,
    )
    sys.stderr.write(result.stdout)
    if result.returncode:
        raise ValueError(f"{target}: cargo exited {result.returncode}")
    lines = result.stdout.splitlines()
    for name in required:
        if lines.count(f"test {name} ... ok") != 1:
            raise ValueError(f"{target}: expected one passing result for {name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", help="full expected commit of the hub checkout")
    revision = parser.parse_args().revision
    if not re.fullmatch("[0-9a-f]{40}", revision):
        parser.error("supply the full lowercase commit ID")
    try:
        check_checkout(revision)
        for target, required in REQUIRED.items():
            run_target(target, required)
            check_checkout(revision)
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
                "passed_required_tests": REQUIRED,
                "scorecard_outstanding": outstanding,
                "two_harness_acceptance": "not_evaluated",
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
