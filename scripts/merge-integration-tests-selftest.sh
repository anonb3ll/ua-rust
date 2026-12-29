#!/usr/bin/env bash
# Self-test for scripts/merge-integration-tests.py (#3306). Runs offline against
# a temporary repo without compiling Rust or touching this working tree.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
repo=$tmp/repo
fail=0

put() {
  mkdir -p "$repo/$(dirname "$1")"
  printf '%s\n' "$2" >"$repo/$1"
}

pass() { printf 'ok   %s\n' "$1"; }
err() { printf 'FAIL %s\n' "$1" >&2; fail=1; }

# Synthetic workspace with:
# - crate `alpha`: 3 mergeable tests (one with mod common + #[path], one with
#   #![cfg(unix)], one with an owned submodule dir), plus standalone targets:
#   global_allocator (`board_cost`), env::set_var (`env_mut`), harness=false
#   (`custom_bin`), and ci.yml-named (`ci_named`).
# - crate `solo`: single test file (must remain untouched).
put .github/workflows/ci.yml 'jobs:
  extra:
    steps:
      - run: cargo test -p alpha --test ci_named'
put .config/nextest.toml '[[profile.default.overrides]]
filter = '\''package(alpha) & binary(exclusive_bin) & test(=t_excl)'\''
threads-required = "num-test-threads"'
put crates/alpha/Cargo.toml '[package]
name = "alpha"
[[test]]
name = "custom_bin"
harness = false'
put crates/alpha/tests/common/mod.rs 'pub fn helper() {}'
put crates/alpha/tests/common/extra.rs 'pub fn extra() {}'
put crates/alpha/tests/one.rs '/// Comment mentioning #[path = "fake.rs"] and include_str!("fake.sql") must not be touched.
mod common;
#[path = "common/extra.rs"]
mod extra;
#[test] fn t1() {
    let fixture = r#"
#[path = "zz/evil.rs"]
mod evil;
let s = include_str!("init.sql");
std::env::set_var("FAKE", "1");
"#;
    assert!(!fixture.is_empty());
    common::helper();
    extra::extra();
}'
put crates/alpha/tests/two.rs '#![cfg(unix)]
#[test] fn t2() {}'
put crates/alpha/tests/tree.rs 'mod part;
#[test] fn t3() { part::p(); }'
put crates/alpha/tests/tree/part.rs 'pub fn p() {}'
put crates/alpha/tests/board_cost.rs '#[global_allocator]
static ALLOC: std::alloc::System = std::alloc::System;
#[test] fn t_alloc() {}'
put crates/alpha/tests/env_mut.rs '#[test] fn t_env() { unsafe { std::env::set_var("X", "1"); } }'
put crates/alpha/tests/custom_bin.rs 'fn main() {}'
put crates/alpha/tests/ci_named.rs '#[test] fn t_ci() {}'
put crates/alpha/tests/exclusive_bin.rs '#[test] fn t_excl() {}'
put crates/alpha/tests/reexec_sub.rs '#[path = "reexec_sub/worker.rs"]
mod worker;
#[test] fn t_reexec() { worker::spawn(); }'
put crates/alpha/tests/reexec_sub/worker.rs 'pub fn spawn() { let _ = std::env::current_exe(); }'
put crates/solo/Cargo.toml '[package]
name = "solo"'
put crates/solo/tests/only.rs '#[test] fn t_only() {}'
put scripts/vocab-allowlist.txt 'crates/alpha/tests/one.rs  compat note'

# 1. --check fails before merge.
if python3 "$here/merge-integration-tests.py" --root "$repo" --check >/dev/null 2>&1; then
  err "--check should fail before merge"
else
  pass "--check fails on unmerged tree"
fi

# 2. Apply merge.
python3 "$here/merge-integration-tests.py" --root "$repo" >/dev/null

# 3. Verify merged vs standalone placement.
for f in \
  crates/alpha/tests/it/main.rs \
  crates/alpha/tests/it/one.rs \
  crates/alpha/tests/it/two.rs \
  crates/alpha/tests/it/tree.rs \
  crates/alpha/tests/it/tree/part.rs \
  crates/alpha/tests/board_cost.rs \
  crates/alpha/tests/env_mut.rs \
  crates/alpha/tests/custom_bin.rs \
  crates/alpha/tests/ci_named.rs \
  crates/alpha/tests/exclusive_bin.rs \
  crates/alpha/tests/reexec_sub.rs \
  crates/solo/tests/only.rs; do
  if [[ ! -f "$repo/$f" ]]; then
    err "expected file missing: $f"
  fi
done
for gone in crates/alpha/tests/one.rs crates/alpha/tests/two.rs crates/alpha/tests/tree.rs crates/solo/tests/it/main.rs; do
  if [[ -e "$repo/$gone" ]]; then
    err "unexpected file still exists: $gone"
  fi
done
grep -q 'use crate::common;' "$repo/crates/alpha/tests/it/one.rs" || err "mod common not rewritten"
grep -q '#\[path = "../common/extra.rs"\]' "$repo/crates/alpha/tests/it/one.rs" || err "#[path] not shifted"
grep -q 'Comment mentioning #\[path = "fake.rs"\] and include_str!("fake.sql")' "$repo/crates/alpha/tests/it/one.rs" || err "comment was erroneously rewritten"
grep -q '#\[path = "zz/evil.rs"\]' "$repo/crates/alpha/tests/it/one.rs" || err "raw string #[path] was erroneously rewritten"
grep -q 'include_str!("init.sql")' "$repo/crates/alpha/tests/it/one.rs" || err "raw string include_str! was erroneously rewritten"
grep -q 'crates/alpha/tests/it/one.rs' "$repo/scripts/vocab-allowlist.txt" || err "vocab-allowlist not updated"
pass "moves, rewrites, comment/string preservation, standalone exclusions, and vocab-allowlist updates"

# 4. --check passes after merge and re-run is idempotent.
if python3 "$here/merge-integration-tests.py" --root "$repo" --check >/dev/null; then
  pass "--check passes after merge"
else
  err "--check failed after merge"
fi
cp "$repo/crates/alpha/tests/it/main.rs" "$tmp/main.before"
python3 "$here/merge-integration-tests.py" --root "$repo" >/dev/null
if diff -q "$tmp/main.before" "$repo/crates/alpha/tests/it/main.rs" >/dev/null; then
  pass "re-run is idempotent"
else
  err "re-run changed main.rs"
fi

# 5. Adding a new top-level eligible test causes --check to fail, and re-running merges it.
put crates/alpha/tests/four.rs '#[test] fn t4() {}'
if python3 "$here/merge-integration-tests.py" --root "$repo" --check >/dev/null 2>&1; then
  err "--check missed newly added top-level test"
else
  pass "--check catches newly added top-level test"
fi
python3 "$here/merge-integration-tests.py" --root "$repo" >/dev/null
if [[ -f "$repo/crates/alpha/tests/it/four.rs" ]] && python3 "$here/merge-integration-tests.py" --root "$repo" --check >/dev/null; then
  pass "re-running folds newly added top-level test cleanly"
else
  err "re-running failed to fold newly added test"
fi

# 6. --verify-lists bijection check.
cat >"$tmp/before.txt" <<'EOF'
alpha::one t1
alpha::two t2
alpha::board_cost t_alloc
alpha unit_a
EOF
cat >"$tmp/after.txt" <<'EOF'
alpha::it one::t1
alpha::it two::t2
alpha::board_cost t_alloc
alpha unit_a
EOF
if python3 "$here/merge-integration-tests.py" --verify-lists "$tmp/before.txt" "$tmp/after.txt" >/dev/null; then
  pass "--verify-lists accepts matching before/after lists"
else
  err "--verify-lists rejected matching lists"
fi
cat >"$tmp/missing.txt" <<'EOF'
alpha::it one::t1
alpha::board_cost t_alloc
alpha unit_a
EOF
if python3 "$here/merge-integration-tests.py" --verify-lists "$tmp/before.txt" "$tmp/missing.txt" >/dev/null 2>&1; then
  err "--verify-lists missed dropped test"
else
  pass "--verify-lists rejects missing test"
fi

# 7. --check fails when .config/nextest.toml or workflow --test names a missing binary.
put .config/nextest.toml '[[profile.default.overrides]]
filter = '\''package(alpha) & binary(ghost_bin) & test(=t_excl)'\''
threads-required = "num-test-threads"'
if python3 "$here/merge-integration-tests.py" --root "$repo" --check >/dev/null 2>&1; then
  err "--check missed missing nextest.toml binary filter"
else
  pass "--check fails when .config/nextest.toml names a missing binary"
fi
put .config/nextest.toml '[[profile.default.overrides]]
filter = '\''package(alpha) & binary(exclusive_bin) & test(=t_excl)'\''
threads-required = "num-test-threads"'

put .github/workflows/ci.yml 'jobs:
  extra:
    steps:
      - run: cargo test -p alpha --test ci_named --test ghost_ci_bin'
if python3 "$here/merge-integration-tests.py" --root "$repo" --check >/dev/null 2>&1; then
  err "--check missed missing workflow --test binary"
else
  pass "--check fails when workflow --test names a missing binary"
fi

exit "$fail"
