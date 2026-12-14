#!/usr/bin/env bash
# Self-test for scripts/changelog-gate.sh and scripts/changelog-compile.sh
# (task #2953). Runs offline against temporary copies; changes nothing in the
# repository.
#
# Usage: scripts/changelog-gate-selftest.sh
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

pass=0
fail=0
ok() { pass=$((pass + 1)); printf 'ok   %s\n' "$1"; }
bad() {
  fail=$((fail + 1))
  printf 'FAIL %s\n' "$1" >&2
  [[ -f $tmp/out.log ]] && sed 's/^/     /' "$tmp/out.log" >&2
  return 0
}

# A minimal repository copy: the scripts, the grandfather list, and a
# CHANGELOG.md with the real file's Unreleased section headings.
fixture() { # dir
  local dir=$1
  mkdir -p "$dir/scripts" "$dir/changelog.d"
  cp "$here/changelog-compile.sh" "$here/changelog-gate.sh" \
    "$here/changelog-grandfathered.txt" "$dir/scripts/"
  cat >"$dir/CHANGELOG.md" <<'EOF'
# Changelog

## [Unreleased]

### Added

- Existing added entry (task #1).

### Fixed

- Existing fixed entry (task #2).

### Security

- Existing security entry (task #3).

[Unreleased]: https://example.com/commits/main
EOF
  cp "$root/changelog.d/README.md" "$dir/changelog.d/"
}

gate() { # name want_exit pr [file...] (stdin: file list when no files given)
  local name=$1 want=$2 code
  shift 2
  set +e
  bash "$tmp/repo/scripts/changelog-gate.sh" --root "$tmp/repo" "$@" >"$tmp/out.log" 2>&1
  code=$?
  set -e
  if [[ $code -eq $want ]]; then ok "$name (exit $code)"; else bad "$name: expected exit $want, got $code"; fi
}

fixture "$tmp/repo"
printf -- '- A fragment entry (task #10).\n' >"$tmp/repo/changelog.d/10.md"

gate "direct CHANGELOG.md edit fails" 1 9999 CHANGELOG.md src/lib.rs
grep -q 'changelog.d/' "$tmp/out.log" || bad "the failure message points to changelog.d/"
# The stdin cases read `git diff --name-status` lines, as CI passes them.
# (Process substitution, not a pipe, so the counters stay in this shell.)
gate "direct edit on stdin (name-status) fails" 1 9999 < <(printf 'M\tCHANGELOG.md\n')
gate "grandfathered PR passes" 0 289 CHANGELOG.md
gate "grandfathered list ignores comments" 1 2953 CHANGELOG.md
gate "fragment-only PR passes" 0 9999 < <(printf 'A\tchangelog.d/10.md\nM\tsrc/lib.rs\n')
gate "deleting one fragment while others remain is not a release" 1 9999 \
  < <(printf 'D\tchangelog.d/11.md\nM\tCHANGELOG.md\n')
mv "$tmp/repo/changelog.d/10.md" "$tmp/10.md.keep"
gate "release PR (deletes every fragment, edits CHANGELOG.md) passes" 0 9999 \
  < <(printf 'D\tchangelog.d/10.md\nD\tchangelog.d/11.md\nM\tCHANGELOG.md\n')
mv "$tmp/10.md.keep" "$tmp/repo/changelog.d/10.md"
gate "deleting the README is not a release" 1 9999 \
  < <(printf 'D\tchangelog.d/README.md\nM\tCHANGELOG.md\n')
gate "renaming CHANGELOG.md fails" 1 9999 < <(printf 'R100\tCHANGELOG.md\tdocs/CHANGES.md\n')
gate "a non-numeric PR number is a usage error" 2 abc CHANGELOG.md

# --check rejects malformed fragments, and the gate runs it.
for case in "empty:" "notbullet:Just prose." "unknownsection:### Removed
- gone" "badname:- fine"; do
  label=${case%%:*}
  body=${case#*:}
  fixture "$tmp/bad-$label"
  file="$tmp/bad-$label/changelog.d/20.md"
  [[ $label == badname ]] && file="$tmp/bad-$label/changelog.d/entry.md"
  printf '%s' "$body" >"$file"
  set +e
  bash "$tmp/bad-$label/scripts/changelog-compile.sh" --check --root "$tmp/bad-$label" >"$tmp/out.log" 2>&1
  code=$?
  set -e
  if [[ $code -eq 1 ]]; then ok "--check rejects a fragment: $label"; else bad "--check $label: expected exit 1, got $code"; fi
  set +e
  bash "$tmp/bad-$label/scripts/changelog-gate.sh" --root "$tmp/bad-$label" 9999 src/lib.rs >"$tmp/out.log" 2>&1
  code=$?
  set -e
  if [[ $code -eq 1 ]]; then ok "gate fails on an invalid fragment: $label"; else bad "gate on $label: expected exit 1, got $code"; fi
done

# The repository's own fragments must pass --check.
if bash "$here/changelog-compile.sh" --check >"$tmp/out.log" 2>&1; then
  ok "the repository's fragments are valid"
else
  bad "the repository's fragments are valid"
fi

# Compile: folds in order, deletes the fragments, and a second run adds nothing.
fixture "$tmp/fold"
printf -- '- Fragment 7 (task #7).\n' >"$tmp/fold/changelog.d/7.md"
printf -- '- Fragment 30 added (task #30).\n\n### Fixed\n\n- Fragment 30 fixed,\n  wrapped (task #30).\n' \
  >"$tmp/fold/changelog.d/30.md"
printf -- '### Security\n\n- Fragment 100 (task #100).\n' >"$tmp/fold/changelog.d/100.md"
cp -R "$tmp/fold" "$tmp/fold-before"
if bash "$tmp/fold/scripts/changelog-compile.sh" --check --root "$tmp/fold" >"$tmp/out.log" 2>&1 &&
  diff -r "$tmp/fold-before" "$tmp/fold" >/dev/null; then
  ok "--check changes nothing"
else
  bad "--check changes nothing"
fi
bash "$tmp/fold/scripts/changelog-compile.sh" --root "$tmp/fold" >"$tmp/out.log" 2>&1 ||
  bad "compile runs"
if grep -q '^folded changelog.d/7.md' "$tmp/out.log" && grep -q '^folded changelog.d/100.md' "$tmp/out.log"; then
  ok "compile prints what it folded"
else
  bad "compile prints what it folded"
fi
cat >"$tmp/want.md" <<'EOF'
# Changelog

## [Unreleased]

### Added

- Fragment 30 added (task #30).
- Fragment 7 (task #7).
- Existing added entry (task #1).

### Fixed

- Fragment 30 fixed,
  wrapped (task #30).
- Existing fixed entry (task #2).

### Security

- Fragment 100 (task #100).
- Existing security entry (task #3).

[Unreleased]: https://example.com/commits/main
EOF
if diff -u "$tmp/want.md" "$tmp/fold/CHANGELOG.md" >"$tmp/out.log"; then
  ok "compile folds each fragment under its section, newest task first"
else
  bad "compile output"
fi
if [[ $(find "$tmp/fold/changelog.d" -name '*.md' ! -name README.md | wc -l) -eq 0 &&
  -f $tmp/fold/changelog.d/README.md ]]; then
  ok "compile deletes the fragments and keeps README.md"
else
  bad "compile deletes the fragments and keeps README.md"
fi
cp "$tmp/fold/CHANGELOG.md" "$tmp/first.md"
bash "$tmp/fold/scripts/changelog-compile.sh" --root "$tmp/fold" >"$tmp/out.log" 2>&1 || bad "second compile runs"
if cmp -s "$tmp/first.md" "$tmp/fold/CHANGELOG.md" && grep -q 'no fragments to fold' "$tmp/out.log"; then
  ok "compile is idempotent: a second run adds nothing"
else
  bad "compile is idempotent"
fi

# A fragment far larger than a pipe buffer must not stop the fold part way: an
# early-exit reader on it would kill its writer every time, not now and then.
fixture "$tmp/big"
awk 'BEGIN { for (i = 0; i < 2000; i++) printf "- Entry %04d, padded to fill the pipe %060d (task #50).\n", i, 0 }' \
  >"$tmp/big/changelog.d/50.md"
printf -- '- Fragment 51 (task #51).\n' >"$tmp/big/changelog.d/51.md"
if bash "$tmp/big/scripts/changelog-compile.sh" --root "$tmp/big" >"$tmp/out.log" 2>&1 &&
  [[ ! -e $tmp/big/changelog.d/50.md && ! -e $tmp/big/changelog.d/51.md ]]; then
  ok "compile folds past a fragment larger than a pipe buffer"
else
  bad "compile folds past a fragment larger than a pipe buffer"
fi

# Folding the repository's real fragments into a copy of the real CHANGELOG.md
# keeps every existing line and is idempotent too.
mkdir -p "$tmp/real/scripts"
cp -R "$root/changelog.d" "$tmp/real/"
cp "$root/CHANGELOG.md" "$tmp/real/"
cp "$here/changelog-compile.sh" "$tmp/real/scripts/"
bash "$tmp/real/scripts/changelog-compile.sh" --root "$tmp/real" >"$tmp/out.log" 2>&1 || bad "real compile runs"
cp "$tmp/real/CHANGELOG.md" "$tmp/real-first.md"
bash "$tmp/real/scripts/changelog-compile.sh" --root "$tmp/real" >"$tmp/out.log" 2>&1 || bad "real second compile runs"
if cmp -s "$tmp/real-first.md" "$tmp/real/CHANGELOG.md" &&
  [[ -z $(diff "$root/CHANGELOG.md" "$tmp/real/CHANGELOG.md" | grep '^<' || true) ]]; then
  ok "real CHANGELOG.md: nothing removed, second run adds nothing"
else
  bad "real CHANGELOG.md fold"
fi

printf '%d passed, %d failed\n' "$pass" "$fail"
[[ $fail -eq 0 ]]
