#!/usr/bin/env bash
# Regression test for docs_only_head in scripts/cloud-ci.sh (task #2863): the
# include guard must read the tree of the head under test, not the operator's
# working tree, and must see an `include_str!` of a .md in any form.
#
# The function is extracted from cloud-ci.sh as written (the script itself
# needs gh and gcloud) and run against throwaway repositories.
#
# Usage: scripts/cloud-ci-selftest.sh
set -euo pipefail

here=$(git rev-parse --show-toplevel)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fn=$(sed -n '/^docs_only_head() {/,/^}/p' "$here/scripts/cloud-ci.sh")
[[ -n $fn ]] || { echo "docs_only_head not found in scripts/cloud-ci.sh" >&2; exit 1; }
eval "$fn"

pass=0
fail=0

commit() { # dir message
  git -C "$1" add -A
  git -C "$1" -c user.email=selftest@example.com -c user.name=selftest -c commit.gpgsign=false commit -qm "$2"
  git -C "$1" rev-parse HEAD
}

# A repo whose origin/main holds a crate with lib.rs reading `include`, and a
# head on top of it that changes only the root README.md. Prints the head.
fixture() { # dir lib.rs-line
  local dir=$1 base
  mkdir -p "$dir/crates/demo/src"
  git -C "$dir" init -q
  printf '# demo\n' >"$dir/README.md"
  printf '%s\npub fn f() {}\n' "$2" >"$dir/crates/demo/src/lib.rs"
  base=$(commit "$dir" base)
  git -C "$dir" update-ref refs/remotes/origin/main "$base"
  printf '# demo\n\nMore words.\n' >"$dir/README.md"
  commit "$dir" "readme only"
}

check() { # name want(code|docs) sha
  local got=code
  if docs_only_head "$3"; then got=docs; fi
  if [[ $got == "$2" ]]; then
    pass=$((pass + 1))
    printf 'ok   %s\n' "$1"
  else
    fail=$((fail + 1))
    printf 'FAIL %s: classified %s, want %s\n' "$1" "$got" "$2"
  fi
}

# 1. include_str! through concat!(env!(...)) is still a .md include.
root="$tmp/concat"
head=$(fixture "$root" '#![doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/README.md"))]')
check "include_str!(concat!(env!(..), \"/README.md\")) makes a README-only head code" code "$head"

# 2. The plain form, and include! of a .md.
root="$tmp/plain"
head=$(fixture "$root" '#![doc = include_str!("../../../README.md")]')
check "include_str!(\"../README.md\") makes a README-only head code" code "$head"
root="$tmp/include"
head=$(fixture "$root" 'include!("../../../README.md");')
check "include!(\"..md\") makes a README-only head code" code "$head"

# 3. The head's tree decides, not the working tree: the checkout is moved to a
# later commit that drops the include, and the head (which keeps it) is still
# code.
root="$tmp/worktree"
head=$(fixture "$root" '#![doc = include_str!("../../../README.md")]')
git -C "$root" checkout -q -b later "$head"
printf 'pub fn f() {}\n' >"$root/crates/demo/src/lib.rs"
commit "$root" "drop the include" >/dev/null
check "a working tree without the include does not downgrade a head that has it" code "$head"

# 4. Positive control: no .md include anywhere, README-only head is docs.
root="$tmp/none"
head=$(fixture "$root" '// no include here')
check "a README-only head with no .md include is documentation-only" docs "$head"

# 5. A list far larger than a pipe buffer whose first path is code: the early
# match must not be lost to the writer of the list being cut off.
root="$tmp/large"
fixture "$root" '// no include here' >/dev/null
mkdir "$root/docs"
pad=$(printf 'x%.0s' {1..200})
for i in {1..2000}; do : >"$root/docs/$pad-$i.txt"; done
: >"$root/a.sh"
head=$(commit "$root" "code first, then many docs")
check "a large change list with an early code path is code" code "$head"

if [[ $fail -ne 0 ]]; then
  echo "cloud-ci selftest: $fail failed, $pass passed" >&2
  exit 1
fi
echo "cloud-ci selftest: $pass passed"
