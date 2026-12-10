#!/usr/bin/env bash
# The GitHub Release half of .github/workflows/release.yml, with one commit point:
#
#   github-release.sh check <tag> <commit>
#     Outputs state=published and release-id=<id> when <tag> is already a published release at
#     <commit> (a re-run after the commit point: reuse it, never re-attest or replace it), else
#     state=new. Fails when <tag> (git tag or published release) belongs to another commit.
#
#   github-release.sh draft <tag> <commit> <title> <notes file> <prerelease true|false> <assets dir>
#     Creates a HIDDEN draft release for <tag> with every file in <assets dir>, then checks the
#     draft holds exactly those files (names, sizes and, where GitHub reports one, sha256). A
#     draft makes no git tag and is not visible to users. Re-run safe: drafts for <tag> left by
#     an earlier attempt are deleted first (and checked gone); a release already published for
#     <tag> at <commit> is reused untouched. Outputs release-id=<id>, state=draft|published and
#     assets=<fingerprint of the draft's asset names and sizes>.
#
#   github-release.sh publish <release id> <tag> <commit> <assets fingerprint>
#     The commit point: one update (draft=false) of that draft, which makes GitHub create <tag>
#     at <commit>. Before it: the draft is for <tag> and <commit>, still holds the assets the
#     draft step verified, and <tag> does not exist elsewhere. An already published release is
#     only verified (an immutable release refuses any update). A published release is never
#     hidden again: a conflict found afterwards fails loudly for a person to resolve. A
#     prerelease is never made the Latest release.
#
#   github-release.sh latest <tag>
#     Outputs latest=true when <tag> is GitHub's Latest release, latest=false when it is a
#     prerelease or a release published after it is Latest (this run was superseded: shared
#     channels such as the GHCR latest tag and the Homebrew tap must not move back to it).
#     Fails when it cannot tell yet (GitHub has not caught up): re-run.
#
# Outputs go to $GITHUB_OUTPUT (stdout without it). Needs gh (GH_TOKEN), jq, sha256sum and
# GITHUB_REPOSITORY. Every read is retried and a read that keeps failing fails the script: it
# never reads as "absent". A write is never blindly retried except an asset upload, which first
# deletes a partial asset of the same name.
set -euo pipefail
# Command substitutions inherit errexit, so a failed read inside $(...) stops the script.
shopt -s inherit_errexit

repo=${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}
attempts=${GITHUB_RELEASE_ATTEMPTS:-6}
delay=${GITHUB_RELEASE_RETRY_DELAY:-5}

fail() {
  printf '::error::%s\n' "$*" >&2
  exit 1
}

output() {
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    printf '%s\n' "$@" >>"$GITHUB_OUTPUT"
  else
    printf '%s\n' "$@"
  fi
}

# A read through gh api, retried: the API is eventually consistent and sometimes 5xx.
read_api() {
  local i out
  for ((i = 1; i <= attempts; i++)); do
    if out=$(gh api "$@"); then
      printf '%s' "$out"
      return 0
    fi
    if [ "$i" -lt "$attempts" ]; then sleep "$delay"; fi
  done
  fail "Could not read $* from GitHub."
}

# A read of one object that may not exist: prints it, or nothing for a 404. Any other failure
# is retried and then fails (gh api prints the error body to stdout and exits non-zero).
read_maybe() {
  local i out
  for ((i = 1; i <= attempts; i++)); do
    if out=$(gh api "$1" 2>/dev/null); then
      printf '%s' "$out"
      return 0
    fi
    if [ "$(jq -r '.status // empty' <<<"$out" 2>/dev/null || true)" = "404" ] ||
      [ "$(jq -r '.message // empty' <<<"$out" 2>/dev/null || true)" = "Not Found" ]; then
      return 0
    fi
    if [ "$i" -lt "$attempts" ]; then sleep "$delay"; fi
  done
  fail "Could not read $1 from GitHub."
}

# The commit a git tag resolves to (annotated tags dereferenced), or nothing when it does not
# exist. matching-refs is a prefix match (v1.5.0 also matches v1.5.0-rc.1): keep the exact ref.
tag_commit() {
  local tag=$1 refs object type sha
  refs=$(read_api "repos/$repo/git/matching-refs/tags/$tag")
  object=$(jq -c --arg ref "refs/tags/$tag" '[.[] | select(.ref == $ref)][0].object // empty' <<<"$refs")
  [ -n "$object" ] || return 0
  type=$(jq -r .type <<<"$object")
  sha=$(jq -r .sha <<<"$object")
  while [ "$type" = "tag" ]; do
    object=$(read_api "repos/$repo/git/tags/$sha" | jq -c .object)
    type=$(jq -r .type <<<"$object")
    sha=$(jq -r .sha <<<"$object")
  done
  [ "$type" = "commit" ] || fail "Tag $tag points at a $type, not a commit."
  printf '%s' "$sha"
}

# Every release (drafts included) whose tag_name is <tag>, one compact JSON object per line.
releases_for_tag() {
  local tag=$1 pages
  pages=$(read_api --paginate "repos/$repo/releases?per_page=100")
  jq -c --arg tag "$tag" '.[] | select(.tag_name == $tag) | {id, draft}' <<<"$pages"
}

# "name size sha256" per local file, sorted.
local_assets() {
  local dir=$1 f size sum
  for f in "$dir"/*; do
    [ -f "$f" ] || continue
    size=$(wc -c <"$f" | tr -d ' ')
    sum=$(sha256sum "$f" | cut -d' ' -f1)
    printf '%s %s %s\n' "${f##*/}" "$size" "$sum"
  done | LC_ALL=C sort
}

# "name size sha256" per fully uploaded release asset (sha256 empty where GitHub reports none).
release_assets() {
  jq -r '.assets[] | select(.state == "uploaded")
    | "\(.name) \(.size) \((.digest // "") | sub("^sha256:"; ""))"' | LC_ALL=C sort
}

# A fingerprint of a release's assets: id, name, size, upload state and digest of each. A
# replaced asset gets a new id (and digest), even with the same name and size.
assets_fingerprint() {
  jq -r '.assets[] | "\(.id) \(.name) \(.size) \(.state) \(.digest // "")"' |
    LC_ALL=C sort | sha256sum | cut -d' ' -f1
}

# True when the release assets ($2) are exactly the local files ($1): the same names, each once,
# the same sizes, and the same sha256 wherever the release reports a digest.
assets_match() {
  awk 'NR == FNR { if ($0 != "") { size[$1] = $2; sum[$1] = $3; want++ } next }
    $0 == "" { next }
    { got++
      if (!($1 in size) || seen[$1]++ || size[$1] != $2 || ($3 != "" && $3 != sum[$1])) bad = 1 }
    END { exit !(!bad && got == want) }' <(printf '%s\n' "$1") <(printf '%s\n' "$2")
}

upload_asset() {
  local id=$1 file=$2 name i assets asset_id
  name=${file##*/}
  for ((i = 1; i <= 3; i++)); do
    if gh api --method POST \
      "https://uploads.github.com/repos/$repo/releases/$id/assets?name=$name" \
      -H "Content-Type: application/octet-stream" --input "$file" >/dev/null; then
      return 0
    fi
    echo "Upload of $name failed (attempt $i)."
    sleep "$delay"
    # A failed upload can leave a partial asset that blocks the name: delete it, then retry.
    assets=$(read_api "repos/$repo/releases/$id/assets?per_page=100")
    asset_id=$(jq -r --arg name "$name" '.[] | select(.name == $name) | .id' <<<"$assets")
    if [ -n "$asset_id" ]; then
      gh api --method DELETE "repos/$repo/releases/assets/$asset_id" >/dev/null || true
    fi
  done
  fail "Could not upload $name to draft release $id."
}

# The id of the release already published for <tag> at <commit>, or nothing when none is.
# Fails when <tag> or its published release belongs to another commit.
published_release() {
  local tag=$1 commit=$2 existing releases published
  existing=$(tag_commit "$tag")
  if [ -n "$existing" ] && [ "$existing" != "$commit" ]; then
    fail "Tag $tag already exists at $existing, not $commit. Nothing was written; release a new version."
  fi
  releases=$(releases_for_tag "$tag")
  published=$(jq -r 'select(.draft == false) | .id' <<<"$releases")
  if [ -n "$published" ]; then
    [ "$(wc -l <<<"$published")" -eq 1 ] || fail "More than one published release for $tag."
    if [ "$existing" != "$commit" ]; then
      fail "Release $tag is already published but its tag does not resolve to $commit yet; re-run once it does."
    fi
    printf '%s' "$published"
  fi
}

check() {
  local tag=$1 commit=$2 published
  published=$(published_release "$tag" "$commit")
  if [ -n "$published" ]; then
    echo "Release $tag is already published at $commit (release $published): reusing it untouched."
    output "state=published" "release-id=$published"
  else
    output "state=new"
  fi
}

draft() {
  local tag=$1 commit=$2 title=$3 notes=$4 prerelease=$5 dir=$6
  local want published releases drafts id body got i file left
  [ -f "$notes" ] || fail "Release notes file $notes is missing."
  case "$prerelease" in true | false) ;; *) fail "prerelease must be true or false." ;; esac
  want=$(local_assets "$dir")
  [ -n "$want" ] || fail "$dir holds no release assets."

  published=$(published_release "$tag" "$commit")
  if [ -n "$published" ]; then
    echo "Release $tag is already published at $commit (release $published): reusing it untouched."
    output "release-id=$published" "state=published" "assets="
    return 0
  fi

  # Drafts are hidden: one left by an earlier attempt of this release is replaced, not reused,
  # so the draft holds exactly this attempt's checked and attested files.
  releases=$(releases_for_tag "$tag")
  drafts=$(jq -r 'select(.draft == true) | .id' <<<"$releases")
  for id in $drafts; do
    echo "Deleting draft release $id for $tag left by an earlier attempt."
    gh api --method DELETE "repos/$repo/releases/$id" >/dev/null || echo "Deleting draft $id reported an error; checking."
  done
  for id in $drafts; do
    for ((i = 1; ; i++)); do
      left=$(read_maybe "repos/$repo/releases/$id")
      [ -n "$left" ] || break
      [ "$i" -lt "$attempts" ] || fail "Could not delete draft release $id for $tag."
      sleep "$delay"
    done
  done

  body=$(jq -n --arg tag "$tag" --arg commit "$commit" --arg name "$title" \
    --rawfile body "$notes" --argjson prerelease "$prerelease" \
    '{tag_name: $tag, target_commitish: $commit, name: $name, body: $body, draft: true, prerelease: $prerelease}')
  id=$(gh api --method POST "repos/$repo/releases" --input - --jq .id <<<"$body") ||
    fail "Could not create the draft release for $tag."
  [[ "$id" =~ ^[0-9]+$ ]] || fail "Unexpected release id '$id'."
  echo "Created draft release $id for $tag."

  for file in "$dir"/*; do
    [ -f "$file" ] || continue
    upload_asset "$id" "$file"
  done

  for ((i = 1; i <= attempts; i++)); do
    got=$(read_api "repos/$repo/releases/$id")
    [ "$(jq -r '.draft' <<<"$got")" = "true" ] || fail "Release $id for $tag is no longer a draft."
    if assets_match "$want" "$(release_assets <<<"$got")"; then
      echo "Draft release $id holds exactly the $(wc -l <<<"$want") staged assets."
      output "release-id=$id" "state=draft" "assets=$(assets_fingerprint <<<"$got")"
      return 0
    fi
    sleep "$delay"
  done
  printf 'staged:\n%s\ndraft:\n%s\n' "$want" "$(release_assets <<<"$got")" >&2
  fail "Draft release $id does not hold exactly the staged assets."
}

publish() {
  local id=$1 tag=$2 commit=$3 assets=$4 release draft target existing latest i
  [[ "$id" =~ ^[0-9]+$ ]] || fail "Unexpected release id '$id'."
  release=$(read_api "repos/$repo/releases/$id")
  [ "$(jq -r .tag_name <<<"$release")" = "$tag" ] || fail "Release $id is not for $tag."
  draft=$(jq -r .draft <<<"$release")

  existing=$(tag_commit "$tag")
  if [ -n "$existing" ] && [ "$existing" != "$commit" ]; then
    if [ "$draft" = "true" ]; then
      fail "Tag $tag exists at $existing, not $commit: release $id stays an unpublished draft."
    fi
    fail "Release $id for $tag is public but its tag resolves to $existing, not $commit. Resolve it by hand (see releasing.md)."
  fi

  if [ "$draft" = "true" ]; then
    target=$(jq -r .target_commitish <<<"$release")
    [ "$target" = "$commit" ] || fail "Draft release $id targets $target, not $commit."
    if [ "$(assets_fingerprint <<<"$release")" != "$assets" ]; then
      fail "Draft release $id no longer holds the assets the draft step verified; re-run the whole release."
    fi
    # The commit point of the whole release: GitHub creates the tag at target_commitish.
    latest=true
    if [ "$(jq -r .prerelease <<<"$release")" = "true" ]; then latest=false; fi
    gh api --method PATCH "repos/$repo/releases/$id" -F draft=false -f make_latest="$latest" >/dev/null ||
      fail "Publishing release $id failed or its answer was lost; re-run this job: it checks the release first."
    echo "Published release $id for $tag."
  else
    echo "Release $id for $tag is already published."
  fi

  for ((i = 1; i <= attempts; i++)); do
    release=$(read_maybe "repos/$repo/releases/tags/$tag")
    existing=$(tag_commit "$tag")
    if [ -n "$existing" ] && [ "$existing" != "$commit" ]; then
      # Never hide a published release automatically: people may already use it.
      fail "Release $id for $tag is public but its tag resolves to $existing, not $commit. Resolve it by hand (see releasing.md)."
    fi
    if [ -n "$release" ] && [ "$(jq -r '"\(.id) \(.draft)"' <<<"$release")" = "$id false" ] &&
      [ "$existing" = "$commit" ]; then
      echo "Release $tag is public and its tag resolves to $commit."
      return 0
    fi
    sleep "$delay"
  done
  fail "Release $id for $tag is not yet public under its tag at $commit; re-run this job to check again."
}

latest() {
  local tag=$1 ours current mine theirs i
  ours=$(read_api "repos/$repo/releases/tags/$tag")
  [ "$(jq -r .draft <<<"$ours")" = "false" ] || fail "Release $tag is not published."
  if [ "$(jq -r .prerelease <<<"$ours")" = "true" ]; then
    echo "$tag is a prerelease: shared channels stay where they are."
    output "latest=false"
    return 0
  fi
  mine=$(jq -r .published_at <<<"$ours")
  for ((i = 1; i <= attempts; i++)); do
    current=$(read_maybe "repos/$repo/releases/latest")
    if [ -n "$current" ]; then
      if [ "$(jq -r .tag_name <<<"$current")" = "$tag" ]; then
        output "latest=true"
        return 0
      fi
      # Published after ours (ISO 8601 UTC timestamps compare as strings): this run is superseded.
      theirs=$(jq -r .published_at <<<"$current")
      if [[ "$theirs" > "$mine" ]]; then
        echo "$(jq -r .tag_name <<<"$current") was published after $tag and is Latest: shared channels stay with it."
        output "latest=false"
        return 0
      fi
    fi
    sleep "$delay"
  done
  fail "GitHub does not show $tag as the Latest release yet; re-run this job."
}

command=${1:-}
shift || true
case "$command" in
  check)
    [ "$#" -eq 2 ] || fail "usage: github-release.sh check <tag> <commit>"
    check "$@"
    ;;
  draft)
    [ "$#" -eq 6 ] || fail "usage: github-release.sh draft <tag> <commit> <title> <notes file> <prerelease> <assets dir>"
    draft "$@"
    ;;
  publish)
    [ "$#" -eq 4 ] || fail "usage: github-release.sh publish <release id> <tag> <commit> <assets fingerprint>"
    publish "$@"
    ;;
  latest)
    [ "$#" -eq 1 ] || fail "usage: github-release.sh latest <tag>"
    latest "$@"
    ;;
  *) fail "usage: github-release.sh check|draft|publish|latest ..." ;;
esac
