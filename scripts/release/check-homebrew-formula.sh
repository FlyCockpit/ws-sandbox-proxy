#!/bin/sh
# Refuses a generated Homebrew formula that does not install exactly this release:
#   sh scripts/release/check-homebrew-formula.sh <wssp.rb> <sha256.sum> <version>
# The formula must be valid Ruby (checked when ruby is installed; the release workflow sets
# REQUIRE_RUBY=1), carry `version "<version>"`, and pin every release archive (four targets) by URL under
# this version's GitHub Release with the SHA-256 that sha256.sum lists for it; no other URL.
# .github/workflows/release.yml runs it where the formula is generated, and again before it is
# published to the tap.
set -eu

formula=${1:?usage: check-homebrew-formula.sh <wssp.rb> <sha256.sum> <version>}
sums=${2:?usage: check-homebrew-formula.sh <wssp.rb> <sha256.sum> <version>}
version=${3:?usage: check-homebrew-formula.sh <wssp.rb> <sha256.sum> <version>}

fail() {
  printf '::error::%s\n' "$*" >&2
  exit 1
}

[ -s "$formula" ] || fail "$formula is missing or empty."
# REQUIRE_RUBY=1 (the release workflow) makes the syntax check mandatory.
if command -v ruby >/dev/null 2>&1; then
  ruby -c "$formula" >/dev/null || fail "$formula is not valid Ruby."
elif [ "${REQUIRE_RUBY:-}" = 1 ]; then
  fail "ruby is needed to check $formula (REQUIRE_RUBY=1)."
fi
[ "$(grep -c '^class Wssp < Formula$' "$formula")" = 1 ] || fail "$formula must define class Wssp once."
[ "$(grep -c "^  version \"$version\"\$" "$formula")" = 1 ] ||
  fail "$formula must declare version \"$version\"."
grep -q '^    bin.install "wssp"$' "$formula" || fail "$formula must install the wssp binary."

base="https://github.com/FlyCockpit/ws-sandbox-proxy/releases/download/v$version"
[ "$(grep -c '^ *url "' "$formula")" = 4 ] || fail "$formula must name exactly four archive URLs."
for target in aarch64-apple-darwin x86_64-apple-darwin aarch64-unknown-linux-musl x86_64-unknown-linux-musl; do
  archive="wssp-$target.tar.xz"
  expected=$(awk -v f="$archive" '
    { sub(/\r$/, "") }
    index($0, f) { seen++ }
    NF == 2 && ($2 == f || $2 == "*" f) && $1 ~ /^[0-9a-fA-F]+$/ && length($1) == 64 { ok++; hash = tolower($1) }
    END { if (seen == 1 && ok == 1) print hash }' "$sums")
  [ -n "$expected" ] || fail "sha256.sum has no single checksum for $archive."
  # The sha256 line right after the archive's url line.
  pinned=$(awk -v u="url \"$base/$archive\"" '
    found == 1 { if ($1 == "sha256") { gsub(/"/, "", $2); print $2 }; found = 2 }
    { line = $0; sub(/^ +/, "", line) }
    line == u { n++; found = 1 }
    END { if (n != 1) exit 1 }' "$formula") || fail "$formula must name $base/$archive exactly once."
  [ "$pinned" = "$expected" ] ||
    fail "$formula pins $archive to '$pinned', but sha256.sum lists $expected."
done
echo "check-homebrew-formula.sh: $formula installs wssp $version from its four release archives."
