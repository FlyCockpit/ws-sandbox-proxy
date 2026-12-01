#!/bin/sh
# Installs the pinned cargo-dist release binary for this Linux runner into
# ${1:-$HOME/.cargo/bin}/dist (.github/workflows/release.yml runs it wherever dist is
# installed; the "Cache dist" step uploads that path). It downloads the release archive
# itself, with retries, and refuses it unless its sha256 matches the pin below: no piped
# installer script.
#
# The pins are the gnu archive lines of sha256.sum from the official v0.34.0 release,
# https://github.com/axodotdev/cargo-dist/releases/download/v0.34.0/sha256.sum
# (checked 2026-12-01 against each archive's .sha256 file and GitHub's asset digests).
# Keep DIST_VERSION in step with cargo-dist-version in apps/cli/dist-workspace.toml
# (install-script.test.ts checks it), and update both pins with the version.
set -eu

DIST_VERSION=0.34.0
dest=${1:-"$HOME/.cargo/bin"}

fail() {
  printf '::error::%s\n' "$*" >&2
  exit 1
}

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)
    target=x86_64-unknown-linux-gnu
    sha256=7fee44ff3ff71ed0064b32d4ec62fee6b58bd37c5887b12a86aedddc5af0c7b5
    ;;
  Linux-aarch64 | Linux-arm64)
    target=aarch64-unknown-linux-gnu
    sha256=58efb33edf01342875bfd0c3ce2befa9d73075579ca1b3e5dd75b98c88f92e83
    ;;
  *) fail "No pinned cargo-dist $DIST_VERSION archive for $(uname -s) $(uname -m)." ;;
esac

archive="cargo-dist-$target.tar.xz"
url="https://github.com/axodotdev/cargo-dist/releases/download/v$DIST_VERSION/$archive"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location \
  --retry 5 --retry-all-errors --retry-delay 5 --connect-timeout 30 \
  --output "$tmp/$archive" "$url" || fail "Could not download $url."

actual=$(sha256sum "$tmp/$archive" | cut -d ' ' -f 1)
[ "$actual" = "$sha256" ] ||
  fail "$archive sha256 is $actual, expected the pinned $sha256; refusing to install it."

tar -xJf "$tmp/$archive" -C "$tmp" "cargo-dist-$target/dist"
mkdir -p "$dest"
install -m 0755 "$tmp/cargo-dist-$target/dist" "$dest/dist"
version=$("$dest/dist" --version)
case "$version" in
  *" $DIST_VERSION") printf 'Installed %s at %s/dist\n' "$version" "$dest" ;;
  *) fail "Installed dist reports '$version', expected $DIST_VERSION." ;;
esac
