#!/bin/sh
# Stages the exact file set a CLI GitHub Release publishes, from the one download of the build
# jobs' artifacts (.github/workflows/release.yml, draft-cli-release and stage-cli-dry-run).
#
#   stage-cli-release.sh <downloaded distrib dir> <empty output dir>
#
# Runs before dist host, so nothing dist writes into the distrib dir reaches the release; the
# job then adds its own dist-manifest.json from the local file (it never uploads an artifact and
# downloads it again: an artifact uploaded a second earlier may not be downloadable yet). Every
# file in the download must be a release asset or a build job's *-dist-manifest.json; anything
# else fails, so a new cargo-dist output is neither published unchecked nor dropped silently.
# check-cli-artifacts.sh and check-homebrew-formula.sh then check the staged directory itself.
set -eu

src=${1:?usage: stage-cli-release.sh <distrib dir> <output dir>}
out=${2:?usage: stage-cli-release.sh <distrib dir> <output dir>}

fail() {
  printf '::error::%s\n' "$*" >&2
  exit 1
}

[ -d "$src" ] || fail "$src is not a directory."
if [ -e "$out" ] && [ -n "$(ls -A "$out")" ]; then fail "$out must be empty."; fi
mkdir -p "$out"

staged=0
for path in "$src"/* "$src"/.[!.]*; do
  [ -e "$path" ] || continue
  name=${path##*/}
  [ -f "$path" ] || fail "$name in $src is not a regular file."
  case "$name" in
    # The build jobs' manifests; the release's own dist-manifest.json is the job's local one.
    *-dist-manifest.json) continue ;;
    dist-manifest.json) fail "$src must not hold a dist-manifest.json: the release job adds its own." ;;
    wssp-*.tar.xz | wssp-*.tar.xz.sha256 | wssp-*.zip | wssp-*.zip.sha256 | wssp-installer.ps1 | wssp.rb | sha256.sum) ;;
    *) fail "$name is not a known CLI release asset; add it to stage-cli-release.sh (and the release checks) or stop producing it." ;;
  esac
  cp "$path" "$out/$name"
  staged=$((staged + 1))
done
[ "$staged" -gt 0 ] || fail "$src holds no CLI release assets."
echo "Staged $staged CLI release assets in $out."
