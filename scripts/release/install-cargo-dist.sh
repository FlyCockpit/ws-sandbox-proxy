#!/bin/sh
# Installs the pinned cargo-dist release binary for this Linux, Apple Silicon macOS or x86_64
# Windows (Git Bash) runner into ${1:-$HOME/.cargo/bin}/dist (dist.exe on Windows) (.github/workflows/release.yml runs it wherever dist is
# installed; the "Cache dist" step uploads that path). It downloads the release archive
# itself, with retries, and refuses it unless its sha256 matches the pin below: no piped
# installer script.
#
# The pins are the gnu, aarch64-apple-darwin and x86_64-pc-windows-msvc archive lines of
# sha256.sum from the official v0.34.0 release,
# https://github.com/axodotdev/cargo-dist/releases/download/v0.34.0/sha256.sum
# (checked 2026-12-01 against each archive's .sha256 file and GitHub's asset digests; the
# aarch64-apple-darwin and x86_64-pc-windows-msvc pins, for the macOS and Windows release
# runners, on 2026-12-03 against their .sha256 files).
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
  Darwin-arm64)
    target=aarch64-apple-darwin
    sha256=d1eec30e63eed23e5a5bd48fe96eae314799811bffca254ec1d2264638ba1890
    ;;
  MINGW*-x86_64 | MSYS*-x86_64)
    target=x86_64-pc-windows-msvc
    sha256=7bb53fbc998321f77a3bbb044084a52747c8ed041cf6d6a604802aa57b9c80c6
    ;;
  *) fail "No pinned cargo-dist $DIST_VERSION archive for $(uname -s) $(uname -m)." ;;
esac

case "$target" in
  *-windows-*) archive="cargo-dist-$target.zip" exe=dist.exe ;;
  *) archive="cargo-dist-$target.tar.xz" exe=dist ;;
esac
url="https://github.com/axodotdev/cargo-dist/releases/download/v$DIST_VERSION/$archive"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location \
  --retry 5 --retry-all-errors --retry-delay 5 --connect-timeout 30 \
  --output "$tmp/$archive" "$url" || fail "Could not download $url."

if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$tmp/$archive" | cut -d ' ' -f 1)
else
  actual=$(shasum -a 256 "$tmp/$archive" | cut -d ' ' -f 1)
fi
[ "$actual" = "$sha256" ] ||
  fail "$archive sha256 is $actual, expected the pinned $sha256; refusing to install it."

mkdir -p "$dest"
case "$archive" in
  *.zip)
    # The Windows archive is flat: dist.exe at its root.
    if command -v unzip >/dev/null 2>&1; then
      unzip -q -o "$tmp/$archive" "$exe" -d "$tmp"
    else
      powershell.exe -NoProfile -NonInteractive -Command \
        "Expand-Archive -LiteralPath '$(cygpath -w "$tmp/$archive")' -DestinationPath '$(cygpath -w "$tmp")' -Force"
    fi
    install -m 0755 "$tmp/$exe" "$dest/$exe"
    ;;
  *)
    tar -xJf "$tmp/$archive" -C "$tmp" "cargo-dist-$target/dist"
    install -m 0755 "$tmp/cargo-dist-$target/dist" "$dest/dist"
    ;;
esac
version=$("$dest/$exe" --version)
case "$version" in
  *" $DIST_VERSION") printf 'Installed %s at %s/%s\n' "$version" "$dest" "$exe" ;;
  *) fail "Installed dist reports '$version', expected $DIST_VERSION." ;;
esac
