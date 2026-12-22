#!/usr/bin/env bash
# Fold the changelog fragments in changelog.d/ into the Unreleased section of
# CHANGELOG.md and delete them (task #2953). Run by hand when a release is cut;
# see docs/operations.md, section 10, and changelog.d/README.md for the format.
#
# Usage: scripts/changelog-compile.sh [--check] [--root DIR]
#
#   --check     validate every fragment and change nothing
#   --root DIR  the repository to work on (default: this script's repository)
#
# Fragments are folded in ascending task-id order. Each one's entries go to
# the top of their section, so the newest task reads first, as the file does.
# A fragment's entries go under `### Added` unless a `### <Section>` line
# naming one of the Unreleased section's own headings comes first. A run with
# no fragments changes nothing, so a second run is a no-op.
set -euo pipefail

usage() {
  sed -n '6,9p' "$0" | sed 's/^# \{0,1\}//' >&2
  exit 2
}

check=0
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
while [[ $# -gt 0 ]]; do
  case $1 in
    --check) check=1 ;;
    --root)
      [[ $# -ge 2 ]] || usage
      root=$2
      shift
      ;;
    -h | --help) usage ;;
    *) usage ;;
  esac
  shift
done

changelog="$root/CHANGELOG.md"
fragdir="$root/changelog.d"
default_section="Added"

[[ -f $changelog ]] || {
  echo "changelog-compile: $changelog not found" >&2
  exit 1
}

# The `### ` headings of the Unreleased section, one per line.
sections=$(awk '
  /^## \[Unreleased\]/ { inside = 1; next }
  inside && /^## / { exit }
  inside && /^### / { sub(/^### /, ""); sub(/[ \t]+$/, ""); print }
' "$changelog")
if ! grep -qxF "$default_section" <<<"$sections"; then
  echo "changelog-compile: CHANGELOG.md has no '### $default_section' heading under [Unreleased]" >&2
  exit 1
fi

# Collect the fragments: every *.md file except README.md.
fragments=()
errors=0
if [[ -d $fragdir ]]; then
  shopt -s nullglob
  for path in "$fragdir"/*.md; do
    name=$(basename "$path")
    [[ $name == README.md ]] && continue
    if [[ ! $name =~ ^[0-9]+\.md$ ]]; then
      echo "changelog.d/$name: the file name must be a task id, e.g. changelog.d/2953.md" >&2
      errors=$((errors + 1))
      continue
    fi
    fragments+=("$name")
  done
  shopt -u nullglob
fi

# Validate one fragment; prints each problem and returns non-zero on any.
validate() { # path display-name
  awk -v name="$2" -v sections="$sections" '
    BEGIN {
      n = split(sections, list, "\n")
      for (i = 1; i <= n; i++) known[list[i]] = 1
    }
    function problem(msg) { printf "%s:%d: %s\n", name, FNR, msg; bad = 1 }
    /^[ \t]*$/ { next }
    {
      lines++
      if ($0 ~ /^#/) {
        if ($0 !~ /^### /) { problem("only `### <Section>` headings are allowed"); next }
        s = $0; sub(/^### /, "", s); sub(/[ \t]+$/, "", s)
        if (!(s in known)) problem("unknown section \"" s "\" (CHANGELOG.md [Unreleased] has none)")
        want_bullet = 1
        next
      }
      if (lines == 1 || want_bullet) {
        if ($0 !~ /^- /) problem("entries must start with a `- ` bullet")
        want_bullet = 0
      }
    }
    END {
      if (lines == 0) { printf "%s: empty fragment\n", name; exit 1 }
      if (want_bullet) problem("a section heading with no entries after it")
      exit bad
    }
  ' "$1"
}

if [[ ${#fragments[@]} -gt 0 ]]; then
  mapfile -t fragments < <(printf '%s\n' "${fragments[@]}" | sort -n)
fi
for name in "${fragments[@]}"; do
  validate "$fragdir/$name" "changelog.d/$name" >&2 || errors=$((errors + 1))
done

if [[ $errors -gt 0 ]]; then
  echo "changelog-compile: $errors fragment(s) failed validation; see changelog.d/README.md" >&2
  exit 1
fi

if [[ $check -eq 1 ]]; then
  echo "changelog-compile: ${#fragments[@]} fragment(s) valid"
  exit 0
fi

if [[ ${#fragments[@]} -eq 0 ]]; then
  echo "changelog-compile: no fragments to fold"
  exit 0
fi

paths=()
for name in "${fragments[@]}"; do paths+=("$fragdir/$name"); done

# One pass: read the fragments (ascending task id) into one block per
# section, each fragment's entries placed above those of the fragments before
# it, then copy CHANGELOG.md, writing each block right under its heading in
# [Unreleased].
tmp=$(mktemp "$root/.CHANGELOG.md.XXXXXX")
trap 'rm -f "$tmp"' EXIT
awk -v nfrag="${#paths[@]}" -v def="$default_section" '
  function flush(s) {
    for (s in mine) block[s] = mine[s] block[s]
    delete mine
  }
  FILENAME != current {
    if (file > 0 && file <= nfrag) flush()
    current = FILENAME; file++; section = def; gap = ""
  }
  file <= nfrag {
    if ($0 ~ /^### /) {
      section = $0; sub(/^### /, "", section); sub(/[ \t]+$/, "", section)
      gap = ""
      next
    }
    # Blank lines inside an entry survive; leading and trailing ones do not.
    if ($0 ~ /^[ \t]*$/) { if (mine[section] != "") gap = gap "\n"; next }
    mine[section] = mine[section] gap $0 "\n"
    gap = ""
    next
  }
  /^## / { inside = ($0 ~ /^## \[Unreleased\]/) }
  inside && /^### / {
    print
    s = $0; sub(/^### /, "", s); sub(/[ \t]+$/, "", s)
    if (s in block) { pending = block[s]; delete block[s] }
    next
  }
  pending != "" {
    if ($0 ~ /^[ \t]*$/) { print; printf "%s", pending; pending = ""; sep = 1; next }
    print ""; printf "%s", pending; pending = ""; sep = 1
  }
  sep {
    sep = 0
    if ($0 !~ /^- / && $0 !~ /^[ \t]*$/) print ""
  }
  { print }
  END {
    if (pending != "") printf "\n%s", pending
    for (s in block) {
      printf "changelog-compile: no ### %s heading under [Unreleased]\n", s > "/dev/stderr"
      exit 3
    }
  }
' "${paths[@]}" "$changelog" >"$tmp"

# Keep CHANGELOG.md's own mode: overwrite it in place rather than renaming.
cat "$tmp" >"$changelog"
for name in "${fragments[@]}"; do
  entries=$(grep -c '^- ' "$fragdir/$name" || true)
  heads=$(grep '^### ' "$fragdir/$name" | sed 's/^### //' | paste -sd, - || true)
  # One process, no pipe: with `| head -n1`, a writer still going when head
  # exits takes SIGPIPE, and pipefail stops the fold half done.
  first=$(awk '/[^[:space:]]/ { print; exit }' "$fragdir/$name")
  [[ $first == "### "* ]] || heads="$default_section${heads:+,$heads}"
  rm -f "$fragdir/$name"
  printf 'folded changelog.d/%s: %s entr%s (%s)\n' "$name" "$entries" \
    "$([[ $entries -eq 1 ]] && echo y || echo ies)" "${heads//,/, }"
done
echo "changelog-compile: folded ${#fragments[@]} fragment(s) into CHANGELOG.md"
