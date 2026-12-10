#!/usr/bin/env bash
# A release's image tags (.github/workflows/release.yml):
#
#   publish-image-tags.sh check <image> <commit> <version tag>...
#     Before the commit point (stage-containers): the version tags that already exist must all
#     name one index, built from <commit> (its org.opencontainers.image.revision annotation): an
#     earlier attempt of this same release. Tags of another commit, tags that cannot be
#     identified, and tags that disagree fail the release while nothing is public yet, so
#     publish can always complete what check accepted.
#
#   publish-image-tags.sh publish <image> <commit> <staged index digest> <move latest: true|false> <version tag>...
#     After the GitHub Release is public (publish-containers). The same check first (one shared
#     resolver). A published version tag never moves: when one exists, its digest is the
#     release's image and the staged one is left alone. Missing version tags,
#     the commit tag sha-<commit> and, when asked, latest then point at that digest. One index
#     source without annotations, so buildx pushes the index bytes unchanged and each tag names
#     the attested digest; every tag is re-read afterwards and must resolve to it. Re-running
#     converges.
#
# A registry error never reads as "tag missing": only buildx's "<ref>: not found" does.
set -euo pipefail
# Command substitutions inherit errexit, so a failed read inside $(...) stops the script.
shopt -s inherit_errexit

fail() {
  printf '::error::%s\n' "$*" >&2
  exit 1
}

usage="usage: publish-image-tags.sh check <image> <commit> <version tag>... | publish <image> <commit> <staged digest> <true|false> <version tag>..."
[ "$#" -ge 4 ] || fail "$usage"
mode=$1
image=$2
commit=$3
shift 3
case "$mode" in
  check) ;;
  publish)
    [ "$#" -ge 3 ] || fail "$usage"
    staged=$1
    latest=$2
    shift 2
    [[ "$staged" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "Unexpected staged digest for $image: '$staged'"
    case "$latest" in true | false) ;; *) fail "move latest must be true or false." ;; esac
    ;;
  *) fail "$usage" ;;
esac
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || fail "Unexpected commit '$commit'."
versions=("$@")
attempts=${IMAGE_TAG_ATTEMPTS:-3}
delay=${IMAGE_TAG_RETRY_DELAY:-10}

# Runs `docker buildx imagetools inspect <ref> <args>`: prints its output, prints nothing when
# the reference does not exist, and retries then fails on any other error.
inspect() {
  local ref=$1 i out err
  shift
  err=$(mktemp)
  for ((i = 1; i <= attempts; i++)); do
    if out=$(docker buildx imagetools inspect "$ref" "$@" 2>"$err"); then
      rm -f "$err"
      printf '%s' "$out"
      return 0
    fi
    if grep -qF "$ref: not found" "$err"; then
      rm -f "$err"
      return 0
    fi
    cat "$err" >&2
    if [ "$i" -lt "$attempts" ]; then sleep "$delay"; fi
  done
  rm -f "$err"
  fail "Could not read $ref."
}

# The digest <image>:<tag> resolves to, or nothing when the tag does not exist.
resolve() {
  local out digest
  out=$(inspect "$image:$1" --format '{{json .Manifest}}')
  [ -n "$out" ] || return 0
  digest=$(jq -r .digest <<<"$out")
  [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "Unexpected digest for $image:$1: '$digest'"
  printf '%s' "$digest"
}

# The one digest the existing version tags name, or nothing when none exists. Fails unless every
# existing version tag names the same index and that index (read by digest, so tag and
# annotation are one observation) was built from <commit>.
published_digest() {
  local tag digest found="" raw revision
  for tag in "${versions[@]}"; do
    digest=$(resolve "$tag")
    [ -n "$digest" ] || continue
    if [ -n "$found" ] && [ "$digest" != "$found" ]; then
      fail "$image version tags disagree: $tag is $digest, another is $found. Fix the tags by hand; nothing of this release was published by this check."
    fi
    found=$digest
  done
  [ -n "$found" ] || return 0
  raw=$(inspect "$image@$found" --raw)
  [ -n "$raw" ] || fail "$image@$found is tagged but cannot be read."
  revision=$(jq -r '.annotations["org.opencontainers.image.revision"] // ""' <<<"$raw")
  if [ "$revision" != "$commit" ]; then
    fail "$image ${versions[*]} already exist as $found, built from '${revision:-an unknown commit}', not $commit. A published version tag never moves: release a new version (or remove those tags by hand if they were never used)."
  fi
  printf '%s' "$found"
}

existing=$(published_digest)
if [ "$mode" = check ]; then
  if [ -n "$existing" ]; then
    echo "$image: ${versions[*]} already name $existing from $commit (an earlier attempt); publish keeps it."
  else
    echo "$image: no version tag yet (${versions[*]})."
  fi
  exit 0
fi

target=$staged
if [ -n "$existing" ] && [ "$existing" != "$staged" ]; then
  target=$existing
  echo "::notice::$image ${versions[*]} already published as $target; it stays (the staged $staged is not tagged)."
fi

wanted=("${versions[@]}" "sha-$commit")
if [ "$latest" = "true" ]; then wanted+=(latest); fi
tag_args=()
for tag in "${wanted[@]}"; do
  current=$(resolve "$tag")
  if [ "$current" != "$target" ]; then tag_args+=(--tag "$image:$tag"); fi
done

if [ "${#tag_args[@]}" -gt 0 ]; then
  for ((i = 1; ; i++)); do
    if docker buildx imagetools create "${tag_args[@]}" "$image@$target"; then break; fi
    [ "$i" -lt "$attempts" ] || fail "Could not tag $image@$target; re-run this job."
    sleep "$delay"
  done
fi

for tag in "${wanted[@]}"; do
  got=$(resolve "$tag")
  [ "$got" = "$target" ] || fail "$image:$tag resolves to '$got', not $target."
done
echo "$image: ${wanted[*]} -> $target"
