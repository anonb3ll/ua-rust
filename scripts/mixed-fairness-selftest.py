#!/usr/bin/env python3
"""Synthetic report checks. Does not start the benchmark."""

import hashlib
from pathlib import Path
import runpy
import unittest

CHECK = runpy.run_path(str(Path(__file__).with_name("mixed-fairness.py")))
compare = CHECK["compare"]


def evidence(mode):
    document = CHECK["LIMITS_FILE"].read_bytes() if mode == "on" else b"enabled: false\n"
    return dict(intended=mode, effective=mode, document=document.decode(),
                sha256=hashlib.sha256(document).hexdigest())


def report(clients):
    orgs = CHECK["ORGS"]
    rows = {}
    for org in orgs:
        busy = clients and org == orgs[-1]
        streams = 8 if busy else 2
        rows[org] = dict(
            role="burster" if busy else "victim" if clients else "steady",
            calls=600, offered_calls=600, completed_in_window=600, dropped_schedule_ticks=0,
            fulfilled_in_window=500 if busy else 600,
            useful_in_window=500 if busy else 570, capacity_refused=100 if busy else 0,
            errors=0, denied=0 if busy else 30, expected_denials=0 if busy else 30,
            unexpected_successes=0, ok=500 if busy else 570,
            writes_in_window_by_bucket={str(i): 10 for i in range(10)},
            classes=dict(read=dict(calls=420, p95_ms=100), write=dict(calls=150, p95_ms=200)),
            sse=dict(subscribers=streams, opened=streams, capacity_refused=0, denied=0,
                     failed=0, gaps=0, revoked=0, disconnects=0, delay_p95_ms=50, events_delivered=10),
        )
    settings = dict(rate_per_org_rpm=120, warmup_s=180, duration_s=300, bucket_s=30,
                    burst_orgs=int(bool(clients)), burst_clients=clients, burst_sse=8 if clients else 0)
    work = dict(settings, orgs=[10], organizations=orgs, tasks_per_org=1000, notes_per_org=1000,
                seed=CHECK["SEED"], generator_seed=CHECK["SEED"], clients_per_org=4, sse_per_org=2,
                transport="in-process test", paced_org_mix={}, burster_mix={}, policy_yaml="same")
    phase = dict(settings, orgs=10, clients=36 + clients if clients else 40, mode="paced",
                 buckets=[dict(bucket_index=i, calls=600) for i in range(10)], by_org=rows,
                 wal=dict(before_bytes=0, after_bytes=0, peak_bytes=CHECK["LIMIT"]))
    phase.update(org_limits=evidence("on"), pre_warmup_idle_s=2,
                 cpu=dict(scope="hub plus generator (in-process)", user_s=1, sys_s=1,
                          utilization=0.5, cores_busy=2, steal_pct=0))
    meta = dict(revision="a"*40, worktree_dirty=False, build_profile="release", features=[],
                host=dict(cpu_model="fixture", cpu_count=4, os="linux", arch="x86_64"),
                sqlite_version="fixture")
    meta["runner"] = {"class": "test", "instance": str(clients), "image": "linux", "image_version": "1"}
    return dict(schema="ua-bench-mixed/1", meta=meta, seed=dict(errors={}), workload=work, phases=[phase])


class Fairness(unittest.TestCase):
    def setUp(self):
        self.runs = [report(n) for n in (0, 8, 16)]
        self.phase = self.runs[2]["phases"][0]
        self.peer = self.phase["by_org"]["org-b"]
        self.busy = self.phase["by_org"]["org-10"]

    def test_same_peers_and_exact_thresholds(self):
        self.peer["classes"]["read"]["p95_ms"] = 200
        self.peer["classes"]["write"]["p95_ms"] = 500
        self.peer["sse"]["delay_p95_ms"] = 1000
        output = compare(*self.runs)["captured_checks"]["A3b"]
        self.assertEqual(len(output["peer_useful_ratios"]), 9)
        self.assertEqual(output["aggregate_useful_ratio"], 1)

    def test_limits_must_match_requested_arm_and_each_other(self):
        self.phase["org_limits"] = evidence("off")
        with self.assertRaisesRegex(ValueError, "changed limits"):
            compare(*self.runs)
        for run in self.runs:
            run["phases"][0]["org_limits"] = evidence("off")
        self.assertEqual(compare(*self.runs, expected_mode="off")["org_limits"], "off")
        with self.assertRaisesRegex(ValueError, "unexpected limits arm"):
            compare(*self.runs, expected_mode="on")

    def test_missing_or_forged_limits_evidence(self):
        limits = self.phase.pop("org_limits")
        with self.assertRaises(KeyError):
            compare(*self.runs)
        for change in [dict(effective="off"), dict(sha256="a"*64), dict(document=""),
                       dict(document="x", sha256=hashlib.sha256(b"x").hexdigest())]:
            self.phase["org_limits"] = dict(limits, **change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                compare(*self.runs)

    def test_checkout_runner_and_cpu_evidence(self):
        meta = self.runs[2]["meta"]
        for row, key, value in [(meta, "worktree_dirty", None), (meta, "worktree_dirty", True),
                                (meta["runner"], "class", "other"), (meta["runner"], "instance", ""),
                                (self.phase["cpu"], "scope", "hub"), (self.phase["cpu"], "steal_pct", None)]:
            original = row[key]
            row[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                compare(*self.runs)
            row[key] = original

    def test_checkpoint_cannot_hide_peak(self):
        self.phase["wal"]["peak_bytes"] += 1
        with self.assertRaisesRegex(ValueError, "peak WAL"):
            compare(*self.runs)

    def test_missing_or_empty_bucket(self):
        self.busy["writes_in_window_by_bucket"].pop("4")
        with self.assertRaisesRegex(ValueError, "starvation"):
            compare(*self.runs)
        self.phase["buckets"].pop()
        with self.assertRaisesRegex(ValueError, "missing buckets"):
            compare(*self.runs)

    def test_one_starved_peer_cannot_hide_behind_average(self):
        self.peer.update(useful_in_window=0, fulfilled_in_window=30, ok=0, capacity_refused=570)
        with self.assertRaisesRegex(ValueError, "org-b.*refusal"):
            compare(*self.runs)

    def test_busy_throttles_cannot_be_counted_as_fulfilled(self):
        self.busy["fulfilled_in_window"] = self.busy["completed_in_window"]
        with self.assertRaisesRegex(ValueError, "inconsistent outcomes"):
            compare(*self.runs)

    def test_late_completions(self):
        self.peer.update(useful_in_window=480, fulfilled_in_window=510, completed_in_window=510)
        self.phase["buckets"][-1]["calls"] -= 90
        with self.assertRaisesRegex(ValueError, "throughput"):
            compare(*self.runs)

    def test_completion_metric_still_gates_when_useful_rate_passes(self):
        self.peer.update(useful_in_window=500, fulfilled_in_window=505, completed_in_window=505)
        self.phase["buckets"][-1]["calls"] -= 95
        with self.assertRaisesRegex(ValueError, "completion throughput"):
            compare(*self.runs)

    def test_relative_limits_also_apply_below_absolute_caps(self):
        self.runs[0]["phases"][0]["by_org"]["org-b"]["classes"]["read"]["p95_ms"] = 40
        with self.assertRaisesRegex(ValueError, "read scheduled"):
            compare(*self.runs)

    def test_stream_and_latency_failures(self):
        for row, key, value in [(self.peer["sse"], "gaps", 1),
                                (self.peer["sse"], "delay_p95_ms", 1001),
                                (self.peer["sse"], "capacity_refused", 1),
                                (self.peer["classes"]["write"], "p95_ms", 501),
                                (self.peer["classes"]["read"], "p95_ms", 201),
                                (self.peer, "dropped_schedule_ticks", 1),
                                (self.peer, "errors", 1)]:
            old = row[key]
            row[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                compare(*self.runs)
            row[key] = old

    def test_different_control(self):
        self.runs[1]["meta"]["revision"] = "b"*40
        with self.assertRaisesRegex(ValueError, "revision"):
            compare(*self.runs)


if __name__ == "__main__":
    unittest.main()
