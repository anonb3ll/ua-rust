#!/bin/sh
# Install the `ua` binary from a GitHub release of ua-rust.
#
#   curl -fsSL https://github.com/anonb3ll/ua-rust/releases/latest/download/install.sh | sh
#   sh install.sh --version v0.2.0 --dir ~/bin
#
# It picks the build for this OS and CPU, downloads it with SHA256SUMS, checks
# the archive's SHA-256 against it and, when cosign is installed, first
# verifies the keyless signature over SHA256SUMS against this repository's
# release workflow. It installs into ~/.local/bin and uses sudo only when
# given --sudo. Run `sh install.sh --help` for the options.

set -eu

REPO="${UA_INSTALL_REPO:-anonb3ll/ua-rust}"
OIDC_ISSUER="https://token.actions.githubusercontent.com"
VERSION=""
DIR=""
USE_SUDO=0
REQUIRE_SIGNATURE=0

usage() {
  cat <<EOF
Usage: install.sh [options]

Options:
  --version TAG        install this release tag, e.g. v0.2.0 (default: latest)
  --dir DIR            install into DIR (default: ~/.local/bin)
  --sudo               write into DIR with sudo (for /usr/local/bin and the like)
  --require-signature  fail unless cosign is installed and the signature verifies
  -h, --help           show this help

Environment:
  UA_INSTALL_REPO           GitHub repository to install from (default: $REPO)
  UA_INSTALL_BASE_URL       download the files from this URL instead (testing)
  UA_INSTALL_CERT_IDENTITY  the exact signing identity to accept (testing)

Builds exist for Linux x86_64 and aarch64 (glibc 2.39 or newer) and macOS on
Apple silicon.
EOF
}

say() { printf 'install.sh: %s\n' "$*" >&2; }
die() {
  say "error: $*"
  exit 1
}

while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      [ $# -ge 2 ] || die "--version needs a value"
      VERSION=$2
      shift 2
      ;;
    --version=*)
      VERSION=${1#*=}
      shift
      ;;
    --dir)
      [ $# -ge 2 ] || die "--dir needs a value"
      DIR=$2
      shift 2
      ;;
    --dir=*)
      DIR=${1#*=}
      shift
      ;;
    --sudo)
      USE_SUDO=1
      shift
      ;;
    --require-signature)
      REQUIRE_SIGNATURE=1
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
done

if [ -z "$DIR" ]; then
  [ -n "${HOME:-}" ] || die "HOME is not set; pass --dir"
  DIR="$HOME/.local/bin"
fi
case "$DIR" in
  \~) DIR="$HOME" ;;
  \~/*) DIR="$HOME/${DIR#\~/}" ;;
esac
case "$VERSION" in
  "" | v*) ;;
  *) VERSION="v$VERSION" ;;
esac

# The release builds link a prebuilt ONNX Runtime that needs glibc 2.39.
MIN_GLIBC_MAJOR=2
MIN_GLIBC_MINOR=39

# This system's glibc version, such as 2.39; empty when unknown.
glibc_version() {
  getconf GNU_LIBC_VERSION 2>/dev/null | awk '{ print $2 }' || true
}

# True when glibc version $1 is known and older than the release builds need.
glibc_too_old() {
  major=${1%%.*}
  minor=${1#*.}
  minor=${minor%%.*}
  case "$major$minor" in
    "" | *[!0-9]*) return 1 ;;
  esac
  [ "$major" -lt "$MIN_GLIBC_MAJOR" ] ||
    { [ "$major" -eq "$MIN_GLIBC_MAJOR" ] && [ "$minor" -lt "$MIN_GLIBC_MINOR" ]; }
}

# Fails when this glibc is older than the release builds need. Unknown
# versions pass; the trial run before installing still catches them.
check_glibc() {
  glibc=$(glibc_version)
  if glibc_too_old "$glibc"; then
    die "this system has glibc $glibc; the release builds need $MIN_GLIBC_MAJOR.$MIN_GLIBC_MINOR or newer (Ubuntu 24.04, Debian 13). Build from source with cargo instead"
  fi
}

# The release target triple for this machine.
detect_target() {
  os=$(uname -s)
  arch=$(uname -m)
  case "$os" in
    Linux)
      if ldd --version 2>&1 | grep -qi musl; then
        die "this is a musl system; the release builds need glibc"
      fi
      check_glibc
      case "$arch" in
        x86_64 | amd64) echo x86_64-unknown-linux-gnu ;;
        aarch64 | arm64) echo aarch64-unknown-linux-gnu ;;
        *) die "no Linux build for $arch" ;;
      esac
      ;;
    Darwin)
      case "$arch" in
        arm64 | aarch64) echo aarch64-apple-darwin ;;
        x86_64)
          # A shell under Rosetta on Apple silicon reports x86_64.
          if [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = 1 ]; then
            echo aarch64-apple-darwin
          else
            die "no build for Intel Macs; build from source with cargo"
          fi
          ;;
        *) die "no macOS build for $arch" ;;
      esac
      ;;
    *) die "no build for $os; build from source with cargo" ;;
  esac
}

download() {
  url=$1
  dest=$2
  if command -v curl >/dev/null 2>&1; then
    if [ -n "${UA_INSTALL_BASE_URL:-}" ]; then
      curl -fsSL -o "$dest" "$url"
    else
      curl -fsSL --proto '=https' --tlsv1.2 -o "$dest" "$url"
    fi
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$dest" "$url"
  else
    die "neither curl nor wget is installed"
  fi
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{ print $1 }'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{ print $1 }'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 -r "$1" | awk '{ print $1 }'
  else
    die "no sha256sum, shasum or openssl to check the download with"
  fi
}

# Run a command, through sudo when --sudo was given.
as_installer() {
  if [ "$USE_SUDO" = 1 ]; then
    sudo "$@"
  else
    "$@"
  fi
}

target=$(detect_target)
archive="ua-$target.tar.gz"
if [ -n "${UA_INSTALL_BASE_URL:-}" ]; then
  base=${UA_INSTALL_BASE_URL%/}
elif [ -n "$VERSION" ]; then
  base="https://github.com/$REPO/releases/download/$VERSION"
else
  base="https://github.com/$REPO/releases/latest/download"
fi

tmp=$(mktemp -d 2>/dev/null || mktemp -d -t ua-install)
trap 'rm -rf "$tmp"' EXIT
trap 'rm -rf "$tmp"; exit 130' INT
trap 'rm -rf "$tmp"; exit 143' TERM

say "downloading $archive from $base"
download "$base/$archive" "$tmp/$archive"
download "$base/SHA256SUMS" "$tmp/SHA256SUMS"

# The signature covers SHA256SUMS, and SHA256SUMS covers the archive.
if command -v cosign >/dev/null 2>&1; then
  download "$base/SHA256SUMS.sigstore.json" "$tmp/SHA256SUMS.sigstore.json"
  set -- --bundle "$tmp/SHA256SUMS.sigstore.json" --certificate-oidc-issuer "$OIDC_ISSUER"
  workflow="https://github.com/$REPO/.github/workflows/release.yml"
  if [ -n "${UA_INSTALL_CERT_IDENTITY:-}" ]; then
    set -- "$@" --certificate-identity "$UA_INSTALL_CERT_IDENTITY"
  elif [ -n "$VERSION" ]; then
    set -- "$@" --certificate-identity "$workflow@refs/tags/$VERSION"
  else
    pattern=$(printf '%s' "$workflow" | sed 's/[.[\*^$+?(){}|]/\\&/g')
    set -- "$@" --certificate-identity-regexp "^$pattern@refs/tags/v"
  fi
  if ! cosign verify-blob "$@" "$tmp/SHA256SUMS" >"$tmp/cosign.log" 2>&1; then
    cat "$tmp/cosign.log" >&2
    die "the signature over SHA256SUMS did not verify"
  fi
  say "signature verified (signed by $REPO's release workflow)"
elif [ "$REQUIRE_SIGNATURE" = 1 ]; then
  die "--require-signature was given but cosign is not installed"
else
  say "cosign not found: checking the SHA-256 checksum only (install cosign to verify the signature too)"
fi

expected=$(awk -v f="$archive" '$2 == f || $2 == "*" f { print $1; exit }' "$tmp/SHA256SUMS")
[ -n "$expected" ] || die "SHA256SUMS has no entry for $archive"
actual=$(sha256_of "$tmp/$archive")
[ "$actual" = "$expected" ] || die "checksum mismatch for $archive: expected $expected, got $actual"
say "checksum verified"

tar -xzf "$tmp/$archive" -C "$tmp"
binary="$tmp/ua-$target/ua"
[ -f "$binary" ] || die "the archive has no ua-$target/ua"

if [ "$USE_SUDO" = 1 ]; then
  command -v sudo >/dev/null 2>&1 || die "--sudo was given but sudo is not installed"
fi
as_installer mkdir -p "$DIR" 2>/dev/null || die "cannot create $DIR; choose another --dir, or pass --sudo"
if [ "$USE_SUDO" = 0 ] && [ ! -w "$DIR" ]; then
  die "$DIR is not writable; choose another --dir, or pass --sudo"
fi
# Stage beside the target and run it there before replacing anything, so a
# binary that cannot run on this machine never lands on PATH and never
# replaces a working one.
staged="$DIR/ua.tmp.$$"
as_installer cp "$binary" "$staged"
as_installer chmod 0755 "$staged"
if ! version_text=$("$staged" --version 2>&1); then
  as_installer rm -f "$staged"
  printf '%s\n' "$version_text" >&2
  reason=""
  glibc=$(glibc_version)
  if glibc_too_old "$glibc"; then
    reason=" (this system has glibc $glibc; the release builds need $MIN_GLIBC_MAJOR.$MIN_GLIBC_MINOR or newer)"
  fi
  die "the downloaded ua does not run on this machine$reason; nothing was installed"
fi
as_installer mv -f "$staged" "$DIR/ua"

say "installed $version_text to $DIR/ua"
case ":${PATH:-}:" in
  *":$DIR:"*) ;;
  *) say "$DIR is not on your PATH; add it, e.g. export PATH=\"$DIR:\$PATH\"" ;;
esac
