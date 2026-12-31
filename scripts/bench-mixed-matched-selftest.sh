#!/usr/bin/env bash
# Self-test of bench-mixed-matched.sh with a stub harness and a stub checker.
# Starts no benchmark and takes a few seconds.
set -euo pipefail
script=$(realpath "$(dirname "$0")/bench-mixed-matched.sh")
work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT
fail() {
  echo "FAIL: $1" >&2
  [[ ! -f $work/log ]] || cat "$work/log" >&2
  exit 1
}

mkdir -p "$work/checkout/scripts" "$work/checkout/docs/evals"
echo "enabled: true" >"$work/checkout/docs/evals/mixed-org-limits.yaml"
cat >"$work/checkout/scripts/mixed-fairness.py" <<'PY'
import os, sys
assert sys.argv[1] == "--expect-limits" and len(sys.argv) == 6
arm = sys.argv[2]
assert [p.split("/")[-2:] for p in sys.argv[3:]] == [[arm, f"{n}.json"] for n in ("A2", "A3a", "A3b")]
if arm in os.environ.get("STUB_UNFAIR", "").split():
    sys.exit(f"fairness check incomplete or failed: {arm}")
print(f"passed {arm}")
PY
# A name of its own, so a real harness on this machine is not in the way.
harness=$work/stub_bench
cat >"$harness" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
echo "$*" >>"$STUB_CALLS"
while (($#)); do
  case $1 in --label) label=$2 ;; --out) out=$2 ;; --summary-md) md=$2 ;; esac
  shift 2
done
[[ ${STUB_LEAVES:-} != "$label" ]] || mktemp -d >/dev/null
[[ ${STUB_HANGS:-} != "$label" ]] || sleep 30
[[ ${STUB_FAILS:-} != "$label" ]] || { echo "stub error" >&2; exit 7; }
[[ ${STUB_NO_REPORT:-} != "$label" ]] || exit 0
echo "# $label" >"$md"
cpu=stub image=test
[[ ${STUB_OTHER_CPU:-} != "$label" ]] || cpu=other
[[ ${STUB_OTHER_IMAGE:-} != "$label" ]] || image=other
[[ ${STUB_NO_CPU:-} != "$label" ]] || cpu=
cat >"$out" <<JSON
{"meta":{"host":{"os":"linux","arch":"x86_64","cpu_count":4,"cpu_model":"$cpu"},
"runner":{"class":"stub","instance":"1-1","image":"$image","image_version":"1"}},"phases":[{"classes":{"read":{"p95_ms":1.23456},"write":{"p95_ms":2}},
"totals":{"calls_per_s":3},"cpu":{"utilization":0.5,"steal_pct":0},"wal":{"peak_bytes":1048576}}]}
JSON
SH
chmod +x "$harness"
revision=$(printf 'a%.0s' {1..40})

run() { # run NAME WANT_RC WANT_CALLS [ENV...]
  local name=$1 want=$2 calls=$3 rc=0
  shift 3
  : >"$work/calls"
  env STUB_CALLS="$work/calls" BENCH_MATCHED_PAUSE_S=0 "$@" \
    "$script" "$harness" "$work/checkout" "$revision" "$work/$name" >"$work/log" 2>&1 || rc=$?
  [[ $rc -eq $want ]] || fail "$name: exit $rc, want $want"
  [[ $(wc -l <"$work/calls") -eq $calls ]] || fail "$name: $(wc -l <"$work/calls") runs, want $calls"
  summary=$(<"$work/$name/summary.md")
}
has() { [[ $summary == *"$1"* ]] || fail "the summary lacks: $1"; }

run pass 0 6
has "| off/A2 | 1.235 | 2 | 3 | 0.5 | 0 | 1 | stub test 1 | stub |"
has "passed off"
has "passed on"
[[ $summary != *Stopped* ]] || fail "a full set reads as stopped"
[[ $(wc -l <"$work/pass/machine.tsv") -eq 7 ]] || fail "machine state is not recorded before each run"
fixed="--orgs 10 --tasks-per-org 1000 --notes-per-org 1000 --clients 4 --rate-per-org 120"
fixed+=" --warmup 180 --duration 300 --seed 0x55414d4958454431"
want=""
for arm in off on; do
  limits=off
  [[ $arm == off ]] || limits=$work/checkout/docs/evals/mixed-org-limits.yaml
  for burst in "A2 0" "A3a 1 --burst-clients 8" "A3b 1 --burst-clients 16"; do
    r=$arm/${burst%% *}
    want+="$fixed --burst-orgs ${burst#* } --org-limits $limits --label $r --checkout $work/checkout"
    want+=" --revision $revision --out $work/pass/$r.json --summary-md $work/pass/$r.md"$'\n'
  done
done
diff <(printf %s "$want") "$work/calls" || fail "the six runs are not the fixed set in order"

# The control may miss a bound; the limited arm may not.
run off-unfair 0 6 STUB_UNFAIR=off
has "Checker exit code: 1"
run on-unfair 1 6 STUB_UNFAIR=on
has "passed off"

# The first error stops the set, and an incomplete triple has no verdict.
run fails 1 2 STUB_FAILS=off/A3a
has "off/A3a: the harness failed with exit code 7"
[[ $(grep -c "No verdict" "$work/fails/summary.md") -eq 2 ]] || fail "incomplete triples were judged"
grep -q "stub error" "$work/fails/off/A3a.log" || fail "the failed run has no log"
run on-fails 1 5 STUB_FAILS=on/A3a
has "passed off"
has "No verdict"
run no-report 1 1 STUB_NO_REPORT=off/A2
has "off/A2: the harness left no complete report"
run hangs 1 1 STUB_HANGS=off/A2 BENCH_MATCHED_RUN_LIMIT=1s
has "off/A2: over the 1s limit"
run leaves 1 3 STUB_LEAVES=off/A3b
has "off/A3b: a temporary database is left"
run leaves-last 1 6 STUB_LEAVES=on/A3b
has "on/A3b: a temporary database is left"

# One machine for all six, not only inside a triple. Otherwise nothing has a
# verdict, a finished limits-off triple included.
for other in STUB_OTHER_CPU STUB_OTHER_IMAGE; do
  run "$other" 1 4 "$other=on/A2"
  has "on/A2: ran on another machine than the first run"
  [[ $(grep -c "No verdict: the six runs did not share one machine" "$work/$other/summary.md") -eq 2 ]] ||
    fail "runs from two machines were judged"
  [[ $summary != *passed* ]] || fail "the checker ran on runs from two machines"
done
run no-cpu 1 1 STUB_NO_CPU=off/A2
has "off/A2: the report does not say which machine it ran on"

# A folder with old reports is refused, and they are not touched.
rc=0
"$script" "$harness" "$work/checkout" x "$work/pass" >"$work/log" 2>&1 || rc=$?
[[ $rc -eq 2 ]] || fail "a folder with old reports was accepted"
[[ $(wc -l <"$work/pass/machine.tsv") -eq 7 ]] || fail "old reports were changed"
echo "bench-mixed-matched self-test passed"
