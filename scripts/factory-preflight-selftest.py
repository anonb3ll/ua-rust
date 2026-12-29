#!/usr/bin/env python3
"""Offline checks for the preflight runner, using a temporary checkout."""

import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().with_name("factory-preflight.py")
RUNNER = runpy.run_path(str(SCRIPT))


class Preflight(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.checkout = self.root / "repo"
        self.checkout.mkdir()
        # A parent Git hook may set these to point outside the temporary repo.
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        scorecard = self.checkout / RUNNER["SCORECARD"]
        scorecard.parent.mkdir(parents=True)
        scorecard.write_text("  # fixture\n1 a pass\n2 b not-built\n3 c fail\n")
        self.git("init", "-q")
        self.git("add", ".")
        self.git(
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "fixture",
        )
        self.revision = self.git("rev-parse", "HEAD")
        cargo = self.root / "cargo"
        cargo.write_text("""#!/usr/bin/env python3
import os, sys
from pathlib import Path
target = sys.argv[sys.argv.index("--test") + 1]
package = sys.argv[sys.argv.index("-p") + 1]
if package != ("ua-verify" if target in ("cli", "policy_trace_v5", "attempt_trace_v5") else "ua-server"):
    sys.exit(2)
mode = os.environ["MODE"]
if mode == "dirty":
    Path("unexpected").touch()
print(Path("..", target).read_text(), end="")
sys.exit(1 if mode == "failed" else 0)
""")
        cargo.chmod(0o700)
        for (_, target), tests in RUNNER["REQUIRED"].items():
            (self.root / target).write_text("".join(f"test {name} ... ok\n" for name in tests))

    def git(self, *args):
        return subprocess.check_output(
            ["git", *args], cwd=self.checkout, env=self.env, text=True
        ).strip()

    def invoke(self, mode="", revision=None):
        env = dict(self.env, PATH=f"{self.root}{os.pathsep}{os.environ['PATH']}", MODE=mode)
        return subprocess.run(
            [sys.executable, SCRIPT, revision or self.revision],
            cwd=self.checkout,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def assert_incomplete(self, **kwargs):
        result = self.invoke(**kwargs)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_reports_open_rows_without_claiming_acceptance(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["hub_revision"], self.revision)
        self.assertEqual(
            set(report["passed_required_tests"]),
            {"factory_effect_sink", "factory_scenario", "cli", "policy_trace_v5", "attempt_trace_v5"},
        )
        self.assertEqual(report["scorecard_outstanding"], {"b": "not-built", "c": "fail"})
        self.assertEqual(report["two_harness_acceptance"], "not_evaluated")

    def test_missing_ignored_or_duplicate(self):
        target = self.root / "factory_scenario"
        lines = target.read_text().splitlines(keepends=True)
        for output in [
            "",
            "".join(lines[:-1]),
            "".join(lines).replace("ok", "ignored"),
            "".join(lines + lines[:1]),
        ]:
            with self.subTest(output=output):
                target.write_text(output)
                self.assert_incomplete()

    def test_verifier_controls_must_pass_once_in_their_own_target(self):
        for target in ("cli", "policy_trace_v5", "attempt_trace_v5"):
            path = self.root / target
            original = path.read_text()
            first, rest = original.split("\n", 1)
            ignored = first.removesuffix("ok") + "ignored\n"
            for output in (rest, ignored + rest, original + first + "\n", original + ignored):
                with self.subTest(target=target, output=output):
                    path.write_text(output)
                    self.assert_incomplete()
            path.write_text(original)

    def test_cargo_exit_overrides_passing_lines(self):
        self.assert_incomplete(mode="failed")

    def test_revision_and_worktree(self):
        self.assert_incomplete(revision="HEAD")
        self.assert_incomplete(revision="0" * 40)
        self.assert_incomplete(mode="dirty")
        self.assert_incomplete()


if __name__ == "__main__":
    unittest.main()
