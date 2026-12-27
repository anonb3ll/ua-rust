#!/usr/bin/env bash
# Pack the standalone evidence verifier for one target, with its guide and two
# sample bundles, then check the packed copy against those samples.
#
# Usage: scripts/package-verifier.sh <target-triple> <ua-verify binary> <out dir>
# Writes <out dir>/ua-verify-<target>.tar.gz and its .sha256.
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: $0 <target-triple> <ua-verify binary> <out dir>" >&2
  exit 2
fi
target="$1"
binary="$2"
mkdir -p "$3"
out="$(cd "$3" && pwd)"
root="$(cd "$(dirname "$0")/.." && pwd)"
vectors="$root/spec/evidence/vectors"
name="ua-verify-$target"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
pkg="$work/$name"
mkdir -p "$pkg/samples"
cp "$binary" "$pkg/ua-verify"
chmod 0755 "$pkg/ua-verify"
cp "$root/LICENSE" "$root/NOTICE" "$pkg/"
cp "$root/docs/verify-evidence.md" "$pkg/README.md"
cp "$root/spec/evidence/SPEC.md" "$pkg/SPEC.md"
cp -R "$vectors/bundles/valid-hub" "$pkg/samples/valid"
cp -R "$vectors/bundles/row-hash" "$pkg/samples/altered"
cp "$vectors/trust/trust.json" "$pkg/samples/trust.json"
"$pkg/ua-verify" --version > "$pkg/VERSION"
git -C "$root" rev-parse HEAD > "$pkg/COMMIT"

tar -C "$work" -czf "$out/$name.tar.gz" "$name"
(
  cd "$out"
  if command -v sha256sum >/dev/null; then sha256sum "$name.tar.gz"; else shasum -a 256 "$name.tar.gz"; fi \
    > "$name.tar.gz.sha256"
)

# What a reader does with the download: unpack it, then run the guide's commands.
expect() {
  local want="$1" got=0
  shift
  "$@" || got=$?
  if [ "$got" -ne "$want" ]; then
    echo "error: expected exit $want, got $got: $*" >&2
    exit 1
  fi
}
mkdir "$work/unpacked"
tar -C "$work/unpacked" -xzf "$out/$name.tar.gz"
cd "$work/unpacked/$name"
expect 0 ./ua-verify samples/valid --trust-file samples/trust.json
expect 1 ./ua-verify samples/altered --trust-file samples/trust.json
expect 2 ./ua-verify samples/valid
echo "packed $out/$name.tar.gz"
