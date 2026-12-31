#!/usr/bin/env bash
# The six fairness runs of docs/evals/mixed-workload-baseline.md, one after the
# other on this machine: limits off (A2, A3a, A3b), then limits on (the same).
#
# Usage: bench-mixed-matched.sh HARNESS CHECKOUT REVISION OUT
#   HARNESS   the release bench_mixed built from CHECKOUT
#   CHECKOUT  the pinned checkout; its limits file and checker are used
#   REVISION  the full commit id of CHECKOUT
#   OUT       a new or empty folder for reports, logs and summary.md
#
# The first harness error stops the set: no retry and no later run. A triple
# with a missing report is not checked and has no verdict. A run whose report
# names another runner, image or CPU than the first one also stops the set, and
# then neither triple has a verdict.
#
# Exit 0: six runs, and the limits-on triple passed the checker. A limits-off
# triple that fails the checker is shown in the summary and changes nothing
# here, because it is the control.
set -euo pipefail

[[ $# -eq 4 ]] || { echo "usage: $0 HARNESS CHECKOUT REVISION OUT" >&2; exit 2; }
harness=$(realpath "$1")
checkout=$2
revision=$3
out=$4

# Only the self-test changes these two.
pause_s=${BENCH_MATCHED_PAUSE_S:-60}
run_limit=${BENCH_MATCHED_RUN_LIMIT:-20m}
min_free_kb=$((4 * 1024 * 1024))

runs=(off/A2 off/A3a off/A3b on/A2 on/A3a on/A3b)
finished=" " # the runs that left a complete report
machine=""   # what the first report says it ran on
mixed=false  # a later report says something else

mkdir -p "$out/off" "$out/on"
[[ -z $(find "$out" -type f -print -quit) ]] || { echo "$out already has files" >&2; exit 2; }
# The harness keeps its databases in a temporary folder of its own in here.
scratch=$(mktemp -d)
stopped=""

row() { # one line of the summary table
  jq -r --arg run "$1" '.phases[0] as $p | [
    $run, $p.classes.read.p95_ms, $p.classes.write.p95_ms, $p.totals.calls_per_s,
    $p.cpu.utilization, $p.cpu.steal_pct, $p.wal.peak_bytes / 1048576,
    ([.meta.runner | .class, .image, .image_version] | map(. // "?") | join(" ")), .meta.host.cpu_model
  ] | map(if type == "number" then . * 1000 | round / 1000 else . // "n/a" end)
    | "| " + (map(tostring) | join(" | ")) + " |"' "$out/$1.json" 2>/dev/null ||
    echo "| $1 | no report | | | | | | | |"
}

check() { # run the checker on one triple; print its section, return its exit code
  local arm=$1 rc=0 name
  echo "### Limits $arm"
  echo
  if $mixed; then
    echo "No verdict: the six runs did not share one machine."
    echo
    return 3
  fi
  for name in A2 A3a A3b; do
    if [[ $finished != *" $arm/$name "* ]]; then
      echo "No verdict: the triple is incomplete."
      echo
      return 3
    fi
  done
  python3 "$checkout/scripts/mixed-fairness.py" --expect-limits "$arm" \
    "$out/$arm/A2.json" "$out/$arm/A3a.json" "$out/$arm/A3b.json" \
    >"$out/$arm/fairness.txt" 2>&1 || rc=$?
  echo "Checker exit code: $rc"
  echo
  echo '```'
  cat "$out/$arm/fairness.txt"
  echo '```'
  echo
  return "$rc"
}

finish() {
  local rc=$? off=0 on=0 run
  trap - EXIT
  set +e
  rm -rf "${scratch:?}"
  {
    echo "## Matched fairness set at \`$revision\`"
    echo
    [[ -z $stopped ]] || { echo "**Stopped: $stopped. No later run was started.**"; echo; }
    echo "| Run | Read p95 ms | Write p95 ms | Calls/s | CPU use | Steal | Peak WAL MiB | Runner | CPU |"
    echo "|---|---:|---:|---:|---:|---:|---:|---|---|"
    for run in "${runs[@]}"; do row "$run"; done
    echo
    echo "Compare off/A2 with on/A2 first: they are the same quiet workload in each half."
    echo "If they differ materially, the set has no verdict."
    echo
  } >"$out/summary.md"
  check off >>"$out/summary.md"
  off=$?
  check on >>"$out/summary.md"
  on=$?
  echo "limits off: $off, limits on: $on (0 pass, 3 no verdict)"
  [[ $rc -ne 0 ]] || rc=$on
  exit "$rc"
}
trap finish EXIT

stop() {
  stopped=$1
  echo "::error::$1"
  exit 1
}

# Nothing of an earlier run may touch the next one.
clean() {
  if pgrep -x "$(basename "$harness")" >/dev/null; then stop "$1: a harness process is still running"; fi
  [[ -z $(ls -A "$scratch") ]] || stop "$1: a temporary database is left"
}

# The checker compares the machine inside one triple only; this covers all six.
same_machine() {
  local here
  here=$(jq -ce '[.meta.runner | .class, .instance, .image, .image_version] +
    [.meta.host | .os, .arch, .cpu_model, .cpu_count]
    | if all(. != null and . != "") then . else empty end' "$out/$1.json") ||
    stop "$1: the report does not say which machine it ran on"
  [[ -n $machine ]] || machine=$here
  if [[ $here != "$machine" ]]; then
    mixed=true
    stop "$1: ran on another machine than the first run ($here, first $machine)"
  fi
}

settle() {
  local run=$1 disk memory load
  sync
  sleep "$pause_s"
  disk=$(df -Pk "$scratch" | awk 'NR == 2 { print $4 }')
  memory=$(awk '$1 == "MemAvailable:" { print $2 }' /proc/meminfo)
  load=$(cut -d' ' -f1-3 /proc/loadavg)
  printf '%s\t%s\t%s\t%s\t%s\n' "$run" "$(date -u +%FT%TZ)" "$disk" "$memory" "$load" >>"$out/machine.tsv"
  ((disk >= min_free_kb)) || stop "$run: only $disk KiB of disk are free, 4 GiB are needed"
}

printf 'run\tstarted\tdisk_free_kib\tmemory_available_kib\tload\n' >"$out/machine.tsv"
clean "before the first run"
for run in "${runs[@]}"; do
  arm=${run%/*}
  # The fixed set. mixed-fairness.py refuses a report with other settings.
  args=(--orgs 10 --tasks-per-org 1000 --notes-per-org 1000 --clients 4 --rate-per-org 120
    --warmup 180 --duration 300 --seed 0x55414d4958454431)
  case ${run#*/} in
    A2) args+=(--burst-orgs 0) ;;
    A3a) args+=(--burst-orgs 1 --burst-clients 8) ;;
    A3b) args+=(--burst-orgs 1 --burst-clients 16) ;;
  esac
  if [[ $arm == on ]]; then
    args+=(--org-limits "$checkout/docs/evals/mixed-org-limits.yaml")
  else
    args+=(--org-limits off)
  fi
  settle "$run"
  echo "::group::$run"
  rc=0
  TMPDIR=$scratch timeout --kill-after=30s "$run_limit" "$harness" "${args[@]}" \
    --label "$run" --checkout "$checkout" --revision "$revision" \
    --out "$out/$run.json" --summary-md "$out/$run.md" 2>&1 | tee "$out/$run.log" || rc=${PIPESTATUS[0]}
  echo "::endgroup::"
  [[ $rc -ne 124 && $rc -ne 137 ]] || stop "$run: over the $run_limit limit"
  [[ $rc -eq 0 ]] || stop "$run: the harness failed with exit code $rc"
  jq -e '.phases | length == 1' "$out/$run.json" >/dev/null 2>&1 || stop "$run: the harness left no complete report"
  same_machine "$run"
  finished+="$run "
  clean "$run"
done
