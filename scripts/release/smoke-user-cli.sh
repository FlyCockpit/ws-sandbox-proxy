#!/bin/sh
# Smoke-tests a macOS or Windows wssp release binary, which carries the user commands only:
#   sh scripts/release/smoke-user-cli.sh <path to wssp or wssp.exe>
# It must report the apps/cli/Cargo.toml version, list its commands, print completions, say in
# `wssp host --help` that `list` and `get` work here, and refuse every local `wssp host` command
# (exit 2, the one Linux-only message) before touching any file. .github/workflows/release.yml
# runs it on the macOS and Windows build runners.
set -eu

binary=${1:?usage: smoke-user-cli.sh <wssp binary>}
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)

fail() {
  printf '::error::%s\n' "$*" >&2
  exit 1
}

version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/apps/cli/Cargo.toml" | head -n 1)
[ -n "$version" ] || fail "could not read the version from apps/cli/Cargo.toml."

# Fresh config and data directories: nothing here may read or write the runner's own.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export WSSP_CONFIG_DIR="$tmp/config" WSSP_DATA_DIR="$tmp/data"
unset WSSP_LOG RUST_LOG

out=$("$binary" --version | tr -d '\r')
[ "$out" = "wssp $version" ] || fail "$binary --version printed '$out', expected 'wssp $version'."

"$binary" --help >"$tmp/help" || fail "$binary --help failed."
for word in "Usage: wssp" login sandbox ssh host completions; do
  grep -q "$word" "$tmp/help" || fail "$binary --help does not mention '$word'."
done

"$binary" completions bash >"$tmp/completions" || fail "$binary completions bash failed."
grep -q _wssp "$tmp/completions" || fail "$binary completions bash printed no completion function."

"$binary" host --help >"$tmp/host-help" || fail "$binary host --help failed."
for word in list get Linux; do
  grep -q "$word" "$tmp/host-help" || fail "$binary host --help does not mention '$word'."
done

for args in "host" "host enroll --slug smoke" "host run" "host guard status"; do
  status=0
  # Word splitting of $args is intended: each entry is a whole command line.
  # shellcheck disable=SC2086
  "$binary" $args >"$tmp/out" 2>"$tmp/err" </dev/null || status=$?
  [ "$status" = 2 ] || fail "'wssp $args' exited $status, expected 2 (hosts are Linux-only)."
  grep -q "Linux-only" "$tmp/err" || fail "'wssp $args' did not say hosts are Linux-only: $(cat "$tmp/err")"
done
[ ! -e "$tmp/config" ] && [ ! -e "$tmp/data" ] ||
  fail "a refused 'wssp host' command created config or data files."

echo "smoke-user-cli.sh: $binary is wssp $version (user commands; local wssp host commands refused)."
