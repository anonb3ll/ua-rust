#!/usr/bin/env bash
# Pull-request gate for changelog fragments (task #2953). A pull request adds
# changelog.d/<task-id>.md instead of editing CHANGELOG.md, so one landing no
# longer makes every other open pull request conflict.
#
# Usage: scripts/changelog-gate.sh [--root DIR] <pr-number> [changed-file...]
#
# The changed files come from the arguments or, with none, from stdin, one per
# line. A line is either a bare path (taken as modified) or a
# `git diff --name-status` line: a status letter, a tab, and the path (two
# paths for a rename or copy). The script does no network I/O.
#
# It fails when CHANGELOG.md is among the changed files, unless
#   - the pull request number is listed in scripts/changelog-grandfathered.txt
#     (opened before fragments existed), or
#   - the pull request deletes one or more changelog.d/<task-id>.md files and
#     leaves none behind, which is what a release compile
#     (scripts/changelog-compile.sh) does. Deleting one fragment while others
#     remain is not a release: it would drop another task's entry silently.
# It always runs `scripts/changelog-compile.sh --check` on the fragments.
set -euo pipefail

usage() {
  sed -n '6,11p' "$0" | sed 's/^# \{0,1\}//' >&2
  exit 2
}

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/.." && pwd)
if [[ ${1:-} == --root ]]; then
  [[ $# -ge 2 ]] || usage
  root=$2
  shift 2
fi
[[ $# -ge 1 ]] || usage
pr=$1
shift
if [[ ! $pr =~ ^[0-9]+$ ]]; then
  echo "changelog-gate: the pull request number must be digits, got '$pr'" >&2
  exit 2
fi

if [[ $# -gt 0 ]]; then
  changes=$(printf '%s\n' "$@")
else
  changes=$(cat)
fi

# Fragments must be valid whatever else the pull request does.
if ! "$here/changelog-compile.sh" --check --root "$root"; then
  echo "changelog-gate: fix the fragments above (format: changelog.d/README.md)" >&2
  exit 1
fi

edits_changelog=0
deletes_fragment=0
while IFS= read -r line; do
  [[ -z ${line//[[:space:]]/} ]] && continue
  if [[ $line == *$'\t'* ]]; then
    IFS=$'\t' read -r status first second <<<"$line"
  else
    status=M first=$line second=
  fi
  for path in "$first" ${second:+"$second"}; do
    [[ $path == CHANGELOG.md ]] && edits_changelog=1
  done
  if [[ $status == D && $first =~ ^changelog\.d/[0-9]+\.md$ ]]; then
    deletes_fragment=1
  fi
done <<<"$changes"

if [[ $edits_changelog -eq 0 ]]; then
  echo "changelog-gate: PR #$pr does not edit CHANGELOG.md"
  exit 0
fi

grandfathered="$root/scripts/changelog-grandfathered.txt"
listed=
[[ -f $grandfathered ]] && listed=$(sed 's/#.*//' "$grandfathered" | tr -s ' \t' '\n')
# A here-string, not a pipe: `grep -q` exits at the first match.
if grep -qxF "$pr" <<<"$listed"; then
  echo "changelog-gate: PR #$pr edits CHANGELOG.md and is grandfathered in scripts/changelog-grandfathered.txt"
  exit 0
fi

if [[ $deletes_fragment -eq 1 ]]; then
  left=$(find "$root/changelog.d" -maxdepth 1 -type f -name '*.md' ! -name README.md 2>/dev/null | sort)
  if [[ -z $left ]]; then
    echo "changelog-gate: PR #$pr edits CHANGELOG.md and deletes every fragment: a release compile"
    exit 0
  fi
  echo "changelog-gate: PR #$pr deletes fragments but leaves these, so it is not a release compile:" >&2
  printf '  %s\n' "${left//$root\//}" >&2
fi

cat >&2 <<EOF
changelog-gate: PR #$pr edits CHANGELOG.md directly.
Put the entry in changelog.d/<task-id>.md instead (format: changelog.d/README.md)
and leave CHANGELOG.md alone. The fragments are folded into CHANGELOG.md when a
release is cut (scripts/changelog-compile.sh).
EOF
exit 1
