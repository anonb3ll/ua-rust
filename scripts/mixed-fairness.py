#!/usr/bin/env python3
"""Compare one pinned, in-process quiet run with both burst sizes offline."""

import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import sys

SEED = "0x55414d4958454431"
BUCKETS = range(10)
ORGS = ["default", "org-b"] + [f"org-{i}" for i in range(3, 11)]
LIMIT = 64 * 1024 * 1024
LIMITS_FILE = Path(__file__).resolve().parents[1] / "docs/evals/mixed-org-limits.yaml"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def number(value):
    require(type(value) in (float, int) and math.isfinite(value) and value >= 0,
            f"invalid measurement {value!r}")
    return value


def count(value):
    require(type(value) is int and value >= 0, f"invalid count {value!r}")
    return value


def limits_evidence(phase):
    limits = phase["org_limits"]
    mode = limits["intended"]
    require(mode in ("off", "on") and limits["effective"] == mode,
            "missing or mismatched effective limits mode")
    document = limits["document"]
    require(isinstance(document, str) and
            hashlib.sha256(document.encode()).hexdigest() == limits["sha256"],
            "limits document SHA-256 mismatch")
    expected = LIMITS_FILE.read_bytes() if mode == "on" else b"enabled: false\n"
    require(document.encode() == expected, "unexpected limits document for requested mode")
    return mode, limits["sha256"]


def phase(report, clients):
    require(report["schema"] == "ua-bench-mixed/1", "wrong schema")
    require(report["seed"]["errors"] == {}, "seed errors")
    meta = report["meta"]
    require(re.fullmatch("[0-9a-f]{40}", meta["revision"]) and
            meta["worktree_dirty"] is False and meta["build_profile"] == "release",
            "need a clean pinned release")
    require(meta["host"]["cpu_model"] and count(meta["host"]["cpu_count"]) > 0 and
            meta["sqlite_version"], "missing runner metadata")
    runner = meta["runner"]
    require(all(runner[k] for k in ("class", "instance", "image", "image_version")),
            "missing runner evidence")
    work = report["workload"]
    require(work["transport"].startswith("in-process "), "need local WAL and stream delays")
    expected = dict(orgs=[10], organizations=ORGS, tasks_per_org=1000, notes_per_org=1000,
                    seed=SEED, generator_seed=SEED, clients_per_org=4, sse_per_org=2)
    for field, value in expected.items():
        require(work[field] == value, f"unexpected workload {field}")
    p, = report["phases"]
    require(p["pre_warmup_idle_s"] == 2, "unexpected pre-warmup idle")
    cpu = p["cpu"]
    require(cpu["scope"] == "hub plus generator (in-process)", "unexpected CPU scope")
    for field in ("user_s", "sys_s", "cores_busy", "utilization", "steal_pct"):
        number(cpu[field])
    for field, value in dict(rate_per_org_rpm=120, warmup_s=180, duration_s=300, bucket_s=30,
                             burst_orgs=int(bool(clients)), burst_clients=clients,
                             burst_sse=8 if clients else 0).items():
        require(p[field] == work[field] == value, f"unexpected phase {field}")
    require(p["mode"] == "paced" and p["orgs"] == 10 and
            p["clients"] == (36 + clients if clients else 40), "wrong phase size")
    require(set(p["by_org"]) == set(ORGS), "incomplete organization roster")
    require([b["bucket_index"] for b in p["buckets"]] == list(BUCKETS), "missing buckets")
    require(all(count(b["calls"]) > 0 for b in p["buckets"]), "empty completion bucket")
    require(sum(count(b["calls"]) for b in p["buckets"]) ==
            sum(count(row["completed_in_window"]) for row in p["by_org"].values()),
            "bucket totals disagree")
    wal = p["wal"]
    peak = count(wal["peak_bytes"])
    require(max(count(wal["before_bytes"]), count(wal["after_bytes"])) <= peak <= LIMIT,
            "invalid or excessive peak WAL")
    return p


def check_org(row, role):
    busy = role == "burster"
    require(row["role"] == role, "wrong role")
    calls = count(row["calls"])
    offered = count(row["offered_calls"])
    completed = count(row["completed_in_window"])
    useful = count(row["useful_in_window"])
    fulfilled = count(row["fulfilled_in_window"])
    refused = count(row["capacity_refused"])
    denied = count(row["denied"])
    require(calls == offered > 0 and count(row["dropped_schedule_ticks"]) == 0,
            "missing calls or dropped ticks")
    require(count(row["errors"]) == count(row["unexpected_successes"]) == 0 and
            denied == count(row["expected_denials"]), "failed or unexpected outcome")
    require(calls == count(row["ok"]) + refused + denied and
            useful <= fulfilled <= completed <= calls and useful <= row["ok"] and
            fulfilled - useful <= denied and completed - fulfilled <= refused,
            "inconsistent outcomes")
    sse = row["sse"]
    expected = 8 if busy else 2
    require(count(sse["subscribers"]) == expected and
            count(sse["opened"]) + count(sse["capacity_refused"]) == expected and
            count(sse["denied"]) == count(sse["failed"]) == 0, "stream setup failure")
    if busy:
        writes = row["writes_in_window_by_bucket"]
        require(set(writes) == {str(i) for i in BUCKETS} and
                all(count(n) > 0 for n in writes.values()) and
                sum(writes.values()) <= useful, "burster write starvation or missing bucket")
        return
    require(all(count(row["classes"][k]["calls"]) > 0 for k in ("read", "write")),
            "missing latency samples")
    require(offered == 600 and useful > 0 and refused == sse["capacity_refused"] == 0,
            "peer starvation, lost offers or capacity refusal")
    require(count(sse["events_delivered"]) > 0 and number(sse["delay_p95_ms"]) <= 1000 and
            all(count(sse[k]) == 0 for k in ("gaps", "disconnects", "revoked")), "stream delivery")


def compare(quiet, small, large, *, expected_mode=None):
    control = phase(quiet, 0)
    mode, digest = limits_evidence(control)
    require(expected_mode is None or mode == expected_mode, "unexpected limits arm")
    output = {}
    for label, clients, report in [("A3a", 8, small), ("A3b", 16, large)]:
        burst = phase(report, clients)
        require(limits_evidence(burst) == (mode, digest), f"{label} changed limits mode or SHA-256")
        for key in ("class", "image"):
            require(report["meta"]["runner"][key] == quiet["meta"]["runner"][key],
                    f"{label} changed runner {key}")
        for key in ("revision", "sqlite_version", "features"):
            require(report["meta"][key] == quiet["meta"][key], f"{label} changed {key}")
        for key in ("os", "arch", "cpu_model", "cpu_count"):
            require(report["meta"]["host"][key] == quiet["meta"]["host"][key],
                    f"{label} changed {key}")
        for key in ("transport", "paced_org_mix", "burster_mix", "policy_yaml"):
            require(report["workload"][key] == quiet["workload"][key], f"{label} changed {key}")
        peers = {}
        completions = {}
        for name in ORGS:
            base, row = control["by_org"][name], burst["by_org"][name]
            try:
                check_org(base, "steady")
                busy = name == ORGS[-1]
                check_org(row, "burster" if busy else "victim")
                if busy:
                    continue
                for key, factor, ceiling in (("read", 2, 200), ("write", 2.5, 500)):
                    ref = number(base["classes"][key]["p95_ms"])
                    actual = number(row["classes"][key]["p95_ms"])
                    require(actual <= min(ceiling, factor * ref), f"{key} scheduled p95")
                # Equal 300 s windows. Compare counts before any display rounding.
                ratio = row["useful_in_window"] / base["useful_in_window"]
                require(ratio >= 0.85, "useful throughput below 85%")
                # Legacy completed_in_window also counts throttle responses.
                completed = row["fulfilled_in_window"] / base["fulfilled_in_window"]
                require(completed >= 0.85, "completion throughput below 85%")
                peers[name] = round(ratio, 5)
                completions[name] = round(completed, 5)
            except ValueError as error:
                raise ValueError(f"{label} {name}: {error}") from error

        def aggregate(field):
            def total(p):
                return sum(p["by_org"][org][field] for org in peers)
            return round(total(burst) / total(control), 5)

        output[label] = {
            "peer_useful_ratios": peers,
            "peer_completion_ratios": completions,
            "aggregate_useful_ratio": aggregate("useful_in_window"),
            "aggregate_completion_ratio": aggregate("fulfilled_in_window"),
        }
    return {"revision": quiet["meta"]["revision"], "captured_checks": output,
            "org_limits": mode, "limits_sha256": digest,
            "runners": [r["meta"]["runner"] for r in (quiet, small, large)],
            "cpu_review": "Hold as inconclusive if near saturation or high steal. "
                          "Do not compare absolute CPU across runner instances.",
            "not_evaluated": ["internal busy retries", "free disk", "isolation",
                              "panic and ledger verification", "rollout"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expect-limits", choices=("off", "on"))
    for name in ("A2", "A3a", "A3b"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    try:
        reports = [json.loads(path.read_text()) for path in (args.A2, args.A3a, args.A3b)]
        print(json.dumps(compare(*reports, expected_mode=args.expect_limits), indent=2))
    except (ValueError, OSError, KeyError, TypeError, AttributeError, OverflowError) as error:
        sys.exit(f"fairness check incomplete or failed: {error}")
