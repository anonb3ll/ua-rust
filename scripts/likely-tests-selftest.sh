#!/usr/bin/env bash
# Self-test for scripts/likely-tests.py (task #3270). Runs offline against a
# temporary git repository; changes nothing in this one.
#
# The first four cases are the shapes of real red pull requests from
# 2026-12-24: an edited test, a test that checks another file's source text,
# a snapshot test behind a shared helper, and a unit test in a changed module.
#
# Usage: scripts/likely-tests-selftest.sh
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
repo=$tmp/repo
fail=0

put() { # path, content
  mkdir -p "$repo/$(dirname "$1")"
  printf '%s\n' "$2" >"$repo/$1"
}
commit() {
  git -C "$repo" add -A
  git -C "$repo" -c user.name=t -c user.email=t@example.invalid commit -qm x
}

git init -q "$repo"
put crates/a/src/lib.rs 'mod families;'
put crates/a/src/families/mod.rs 'mod org; mod mcp;'
put crates/a/src/families/org.rs 'fn org() {}'
put crates/a/src/families/mcp/mod.rs 'mod tests;'
put crates/a/tests/edited.rs '#[test] fn t() {}'
put crates/a/tests/reads_org.rs 'read(root().join("src/families/org.rs"));'
put crates/a/tests/reads_include.rs 'const S: &str = include_str!("../src/families/org.rs");'
put crates/a/tests/snapshot.rs '#[path = "common/old_store.rs"] mod old_store;'
put crates/a/tests/common/old_store.rs 'fn old() {}'
put crates/a/tests/tree_guard.rs 'fn scan() {}'
put crates/a/tests/tree/case.rs 'fn part() {}'
put crates/a/tests/tree.rs 'mod case;'
put crates/a/tests/unrelated.rs 'let same_name_elsewhere = "src/lib.rs";'
put crates/b/src/lib.rs ''
put crates/b/tests/reads_a.rs 'read(crates().join("a/src/families/org.rs"));'
put crates/cli/src/main.rs 'mod run;'
put crates/cli/src/run.rs ''
put docs/guide.md 'x'
commit
base=$(git -C "$repo" rev-parse HEAD)

# name, wanted arguments (one line, spaces between), then the files to change.
check() {
  local name=$1 want=$2 got path
  shift 2
  git -C "$repo" checkout -q --detach "$base"
  for path in "$@"; do printf '// changed\n' >>"$repo/$path"; done
  commit
  got=$("$here/likely-tests.py" "$base" HEAD --root "$repo" 2>"$tmp/why" | paste -sd ' ')
  if [[ $got == "$want" ]]; then
    printf 'ok   %s\n' "$name"
  else
    fail=1
    printf 'FAIL %s\n     want %s\n     got  %s\n' "$name" "$want" "$got" >&2
    sed 's/^/     /' "$tmp/why" >&2
  fi
}

unit() { printf '(package(%s) & kind(%s) & test(/^%s::/))' "$1" "$2" "$3"; }

check 'an edited test runs' \
  '--test edited -E binary_id(a::edited)' \
  crates/a/tests/edited.rs
check 'tests that read a changed file run, with the guards and its unit tests' \
  "--test reads_a --test reads_include --test reads_org --test tree_guard --lib -E binary_id(a::reads_include) | binary_id(a::reads_org) | binary_id(b::reads_a) | binary_id(a::tree_guard) | $(unit a lib families::org)" \
  crates/a/src/families/org.rs
check 'a changed shared helper runs the tests that load it' \
  '--test snapshot -E binary_id(a::snapshot)' \
  crates/a/tests/common/old_store.rs
check 'a changed mod.rs runs the unit tests below it' \
  "--test tree_guard --lib -E binary_id(a::tree_guard) | $(unit a lib families::mcp)" \
  crates/a/src/families/mcp/mod.rs
check 'a file under tests/<name>/ runs its owner' \
  '--test tree -E binary_id(a::tree)' \
  crates/a/tests/tree/case.rs
check 'the same file name in another crate is not a match' \
  "--test tree_guard --lib -E binary_id(a::tree_guard) | $(unit b lib tests)" \
  crates/b/src/lib.rs
check 'a crate with only a binary uses its bin unit tests' \
  "--test tree_guard --bins -E binary_id(a::tree_guard) | $(unit cli bin run)" \
  crates/cli/src/run.rs
check 'a docs change picks nothing' '' docs/guide.md

# Merged tests/it/<mod>.rs layout (#3306): edits, shared helpers, owned subdirs,
# and guards inside tests/it/ narrow to `--test it` + module prefix filter.
git -C "$repo" checkout -q --detach "$base"
put crates/c/src/lib.rs 'pub fn f() {}'
put crates/c/tests/it/main.rs 'mod edited; mod helper_user; mod owned; mod c_guard;'
put crates/c/tests/it/edited.rs '#[test] fn t() {}'
put crates/c/tests/it/helper_user.rs '#[path = "../common/util.rs"] mod util;'
put crates/c/tests/common/util.rs 'pub fn u() {}'
put crates/c/tests/it/owned.rs 'mod part;'
put crates/c/tests/it/owned/part.rs 'pub fn p() {}'
put crates/c/tests/it/c_guard.rs 'fn scan() {}'
commit
base=$(git -C "$repo" rev-parse HEAD)

check 'merged tests/it/ edited module narrows to --test it and module prefix' \
  '--test it -E (binary_id(c::it) & test(/^edited::/))' \
  crates/c/tests/it/edited.rs
check 'merged tests/it/ shared helper picks its user module' \
  '--test it -E (binary_id(c::it) & test(/^helper_user::/))' \
  crates/c/tests/common/util.rs
check 'merged tests/it/<mod>/ subdir picks its owner module' \
  '--test it -E (binary_id(c::it) & test(/^owned::/))' \
  crates/c/tests/it/owned/part.rs
check 'merged tests/it/*_guard.rs runs on src/ edits alongside legacy guards' \
  "--test it --test tree_guard --lib -E binary_id(a::tree_guard) | (binary_id(c::it) & test(/^c_guard::/)) | $(unit c lib tests)" \
  crates/c/src/lib.rs

exit "$fail"
