#!/bin/sh
# Refuses a CLI release that /install.sh would refuse, before anything is published
# (.github/workflows/release.yml runs it on the cargo-dist output and again on the files it
# uploads): every target's archive is present, sha256.sum names it on exactly one well-formed
# line, the archive holds only wssp-<target>/ with wssp-<target>/wssp once (the Windows zip,
# which cargo-dist packs flat, wssp.exe once at its root, which /install.ps1 expects), and every
# listed checksum matches.
# Keep the targets in step with apps/cli/dist-workspace.toml and CLI_RELEASE_TARGETS in
# apps/server/src/install-script.ts (install-script.test.ts checks both).
set -eu

dir=${1:?usage: check-cli-artifacts.sh <artifacts directory>}
cd "$dir"

fail() {
  printf '::error::%s\n' "$*" >&2
  exit 1
}

# cargo-dist's source tarball holds only apps/cli and cannot build (dist-workspace.toml).
if [ -e source.tar.gz ]; then fail "source.tar.gz must not be released: it is not the repository."; fi
[ -f sha256.sum ] || fail "sha256.sum is missing from the release artifacts."
# cargo-dist's PowerShell installer (installers in dist-workspace.toml).
[ -f wssp-installer.ps1 ] || fail "wssp-installer.ps1 is missing from the release artifacts."
# cargo-dist ends sha256.sum with a blank line, which `sha256sum --strict` refuses as improperly
# formatted. Drop blank lines so the published file passes a strict check.
sed '/^[[:space:]]*$/d' sha256.sum >sha256.sum.tmp && mv sha256.sum.tmp sha256.sum

# cargo-dist also ends each per-archive `.sha256` file with a trailing blank line, which triggers
# a format warning in macOS `shasum -a 256 -c`. Strip blank lines and verify every `.sha256` file.
check_archive_sha256() {
  archive=$1
  sumfile="$archive.sha256"
  [ -f "$sumfile" ] || fail "$sumfile is missing from the release artifacts."
  sed '/^[[:space:]]*$/d' "$sumfile" >"$sumfile.tmp" && mv "$sumfile.tmp" "$sumfile"
  awk -v f="$archive" '
    { sub(/\r$/, "") }
    { lines++ }
    NF == 2 && ($2 == f || $2 == "*" f) && $1 ~ /^[0-9a-f]+$/ && length($1) == 64 { ok++ }
    END { exit !(lines == 1 && ok == 1) }' "$sumfile" ||
    fail "$sumfile must name $archive on exactly one '<sha256>  <name>' line."
  sha256sum --check --strict "$sumfile"
}

for target in x86_64-unknown-linux-musl aarch64-unknown-linux-musl aarch64-apple-darwin x86_64-apple-darwin; do
  archive="wssp-$target.tar.xz"
  [ -f "$archive" ] || fail "$archive is missing from the release artifacts."
  check_archive_sha256 "$archive"
  awk -v f="$archive" '
    { sub(/\r$/, "") }
    index($0, f) { seen++ }
    NF == 2 && ($2 == f || $2 == "*" f) && $1 ~ /^[0-9a-f]+$/ && length($1) == 64 { ok++ }
    END { exit !(seen == 1 && ok == 1) }' sha256.sum ||
    fail "sha256.sum must name $archive on exactly one '<sha256>  <name>' line."
  # The layout /install.sh accepts: only wssp-<target>/ entries, no "..", one binary.
  tar -tJf "$archive" >members.tmp || fail "could not list $archive."
  awk -v d="wssp-$target" '
    $0 != d && $0 != d "/" && index($0, d "/") != 1 { bad = 1 }
    $0 ~ /(^|\/)[.][.](\/|$)/ { bad = 1 }
    $0 == d "/wssp" { binaries++ }
    END { exit !(binaries == 1 && !bad) }' members.tmp ||
    fail "$archive must hold only wssp-$target/ entries, with wssp-$target/wssp once."
  rm -f members.tmp
done

# Windows (user commands only): cargo-dist packs a flat zip. Same checksum rule; the layout
# /install.ps1 accepts: relative names without "..", wssp.exe once at the root.
for target in x86_64-pc-windows-msvc; do
  archive="wssp-$target.zip"
  [ -f "$archive" ] || fail "$archive is missing from the release artifacts."
  check_archive_sha256 "$archive"
  awk -v f="$archive" '
    { sub(/\r$/, "") }
    index($0, f) { seen++ }
    NF == 2 && ($2 == f || $2 == "*" f) && $1 ~ /^[0-9a-f]+$/ && length($1) == 64 { ok++ }
    END { exit !(seen == 1 && ok == 1) }' sha256.sum ||
    fail "sha256.sum must name $archive on exactly one '<sha256>  <name>' line."
  command -v unzip >/dev/null 2>&1 || fail "unzip is needed to check $archive."
  unzip -Z1 "$archive" >members.tmp || fail "could not list $archive."
  awk '
    { sub(/\r$/, "") }
    $0 ~ /^[\/\\]/ || $0 ~ /^[A-Za-z]:/ { bad = 1 }
    $0 ~ /(^|[\/\\])[.][.]([\/\\]|$)/ { bad = 1 }
    $0 == "wssp.exe" { binaries++ }
    END { exit !(binaries == 1 && !bad) }' members.tmp ||
    fail "$archive must hold wssp.exe once at its root and no absolute or '..' paths."
  rm -f members.tmp
done

sha256sum --check --strict sha256.sum
