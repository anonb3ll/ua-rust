#!/usr/bin/env bash
# Self-test for scripts/check-workflow-pins.sh (task #3346). Runs offline
# against temporary workflow directories and finishes by checking the real
# .github/workflows/ directory.
#
# Usage: scripts/check-workflow-pins-selftest.sh
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/.." && pwd)
checker="$here/check-workflow-pins.sh"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

pass=0
fail=0
sha="3d3c42e5aac5ba805825da76410c181273ba90b1"
digest="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

note_ok() { pass=$((pass + 1)); printf 'ok   %s\n' "$1"; }

case_run() { # name want_exit expected_substr yaml_content
  local name=$1 want=$2 substr=$3 content=$4 dir code out
  dir="$tmp/$name"
  mkdir -p "$dir"
  printf '%s\n' "$content" >"$dir/test.yml"
  set +e
  out=$("$checker" "$dir" 2>&1)
  code=$?
  set -e
  if [[ $code -ne $want ]]; then
    fail=$((fail + 1))
    printf 'FAIL %s: expected exit %s, got %s\n' "$name" "$want" "$code" >&2
    printf '%s\n' "$out" | sed 's/^/     /' >&2
    return
  fi
  if [[ -n $substr && "$out" != *"$substr"* ]]; then
    fail=$((fail + 1))
    printf 'FAIL %s: output missing %q\n' "$name" "$substr" >&2
    printf '%s\n' "$out" | sed 's/^/     /' >&2
    return
  fi
  note_ok "$name (exit $code)"
}

case_run valid-step-and-job-uses 0 "all GitHub Actions references are SHA-pinned" \
"name: ok
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@${sha} # v7.0.1
      - name: Quoted pinned
        uses: \"actions/setup-node@${sha}\"
      - name: Local action
        uses: ./local/action
      - name: Docker digest
        uses: docker://ghcr.io/example/tool:1.0@sha256:${digest}
  reusable-local:
    uses: ./.github/workflows/binaries.yml
  reusable-remote:
    uses: example/repo/.github/workflows/ci.yml@${sha}"

case_run unpinned-single-line-step 1 "unpinned GitHub Action reference: actions/checkout@v4" \
"jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4"

case_run unpinned-reusable-workflow 1 "unpinned GitHub Action reference: example/repo/.github/workflows/ci.yml@main" \
"jobs:
  call:
    uses: example/repo/.github/workflows/ci.yml@main"

case_run unpinned-next-line-scalar 1 "unpinned GitHub Action reference: actions/checkout@v4" \
"jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses:
          actions/checkout@v4"

case_run unpinned-folded-block-scalar 1 "unpinned GitHub Action reference: actions/checkout@v4" \
"jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: >
          actions/checkout@v4"

case_run unpinned-literal-block-scalar 1 "unpinned GitHub Action reference: actions/checkout@v4" \
"jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: |
          actions/checkout@v4"

case_run pinned-next-line-scalar 0 "all GitHub Actions references are SHA-pinned" \
"jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses:
          actions/checkout@${sha}
      - uses: >-
          actions/checkout@${sha}"

case_run uses-inside-run-blocks-and-strings 0 "all GitHub Actions references are SHA-pinned" \
"jobs:
  build:
    runs-on: ubuntu-latest
    env:
      EXAMPLE: \"uses: actions/checkout@v4\"
    steps:
      - name: Literal run block
        run: |
          cat <<'EOF'
          uses: actions/checkout@v4
          - uses: actions/setup-node@v4
          EOF
      - name: Folded run block
        run: >
          echo \"uses: actions/checkout@v4\"
      - name: Single-line quoted run
        run: \"echo uses: foo/bar@v1\"
      - name: With input named uses
        uses: actions/checkout@${sha}
        with:
          uses: not-an-action-ref"

case_run uses-in-comments-and-job-id 0 "all GitHub Actions references are SHA-pinned" \
"# uses: actions/checkout@v4
jobs:
  uses:
    runs-on: ubuntu-latest
    steps:
      # - uses: actions/checkout@v4
      - uses: actions/checkout@${sha} # uses: actions/checkout@v4"

case_run flow-mapping-unpinned 1 "unpinned GitHub Action reference: actions/checkout@v4" \
"jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - { name: checkout, uses: actions/checkout@v4 }"

case_run flow-mapping-quoted-key-unpinned 1 "unpinned GitHub Action reference: actions/checkout@v4" \
"jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - {\"uses\":\"actions/checkout@v4\"}"

case_run flow-mapping-pinned 0 "all GitHub Actions references are SHA-pinned" \
"jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - { name: checkout, uses: actions/checkout@${sha} }"

case_run quoted-values-unpinned 1 "unpinned GitHub Action reference: actions/checkout@v4" \
"jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: \"actions/checkout@v4\""

case_run single-quoted-value-unpinned 1 "unpinned GitHub Action reference: actions/checkout@v4" \
"jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: 'actions/checkout@v4'"

case_run docker-tag-unpinned 1 "unpinned GitHub Action reference: docker://alpine:3.19" \
"jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: docker://alpine:3.19"

case_run docker-short-digest-unpinned 1 "unpinned GitHub Action reference: docker://alpine@sha256:abcd" \
"jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: docker://alpine@sha256:abcd"

case_run empty-uses-fails 1 "unpinned GitHub Action reference: <empty>" \
"jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses:"

case_run duplicate-uses-key-fails 1 "unpinned GitHub Action reference: actions/checkout@v4" \
"jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        uses: actions/checkout@${sha}"

case_run sequence-same-indent-as-steps-key 1 "unpinned GitHub Action reference: actions/checkout@v4" \
"jobs:
  build:
    runs-on: ubuntu-latest
    steps:
    - uses: actions/checkout@v4"

case_run anchor-and-merge-key-unpinned 1 "unpinned GitHub Action reference: actions/checkout@v4" \
"x-step: &bad
  uses: actions/checkout@v4
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - <<: *bad"

case_run malformed-yaml-fails-closed 1 "failed to parse workflow YAML" \
"jobs:
  build:
    steps:
      - name: a
       uses: actions/checkout@v4"

# Finally verify the repository's real workflows directory passes.
set +e
real_out=$(cd "$root" && "$checker" 2>&1)
real_code=$?
set -e
if [[ $real_code -eq 0 && "$real_out" == *"all GitHub Actions references are SHA-pinned"* ]]; then
  note_ok "repo-.github/workflows (exit 0)"
else
  fail=$((fail + 1))
  printf 'FAIL repo-.github/workflows: exit %s\n' "$real_code" >&2
  printf '%s\n' "$real_out" | sed 's/^/     /' >&2
fi

if ((fail > 0)); then
  echo "workflow-pins selftest: $fail failed, $pass passed" >&2
  exit 1
fi
echo "workflow-pins selftest: $pass passed"
