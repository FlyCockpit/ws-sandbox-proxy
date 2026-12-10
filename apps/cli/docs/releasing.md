# Releasing

Releases are automated by the root `Release` GitHub Actions workflow
(`.github/workflows/release.yml`) and
[`dist`](https://opensource.axo.dev/cargo-dist/) (cargo-dist). You bump the CLI
version, merge it to the default branch, then manually run the workflow with
that version tag. The full CLI targets Linux x86_64
(`x86_64-unknown-linux-musl`) and ARM64 (`aarch64-unknown-linux-musl`). User
commands also target macOS Apple Silicon (`aarch64-apple-darwin`), macOS Intel
(`x86_64-apple-darwin`) and Windows x64 (`x86_64-pc-windows-msvc`); hosts
require Linux, and Mac nodes are planned for 1.1. Servers offer `/install.sh`
for Linux and macOS and `/install.ps1` for Windows, each installing the
server's version.

The release configuration (`apps/cli/dist-workspace.toml`) builds the Linux
and macOS `wssp-<target>.tar.xz` archives, the Windows
`wssp-x86_64-pc-windows-msvc.zip`, `sha256.sum` and cargo-dist's
`wssp-installer.ps1` PowerShell installer for the release. It publishes no
source tarball (`source-tarball = false`): cargo-dist
packs `apps/cli` alone, which does not build outside the workspace. The release
tag's "Source code" archives, made by GitHub, hold the whole repository.
GitHub Releases and GHCR are the supported release destinations.

The container images are published to GHCR as:

```text
ghcr.io/flycockpit/ws-sandbox-proxy:vX.Y.Z
ghcr.io/flycockpit/ws-sandbox-proxy:X.Y.Z
ghcr.io/flycockpit/ws-sandbox-proxy:sha-<commit-sha>
ghcr.io/flycockpit/ws-sandbox-proxy:latest   # only when publish_latest is true
```

`sha-<commit-sha>` is written first, while the release is still a hidden draft;
the version tags and `latest` only after the GitHub Release is public. A
published version tag never moves to another digest, and a release refuses,
before anything is public, image version tags built from another commit or
naming different images. `latest` and the Homebrew tap
follow GitHub's Latest release: a prerelease never moves them, and neither does
a retry of a release that a newer one has superseded.

The worker image uses the same tags on
`ghcr.io/flycockpit/ws-sandbox-proxy-worker`. Both app and worker carry the
Prisma Migrate runner and committed history; the app image runs one-shot
`migrate`, `backup` and `restore` commands.

## Host update contract

The Linux archive layout `wssp-<target>/wssp` and `sha256.sum` format (one
SHA-256 and filename per line, exactly one line per archive) are part of the
host update contract. Keep them compatible. Bump `RELEASE_GUARD_VERSION` and
the guard's `GUARD_VERSION` together with
`crates/sandbox-protocol/fixtures/release_guard_version.json`. A guard must
keep serving the previous release's daemons. Every relay protocol change must
retain [update channel v1](../../../docs/design/host-update-channel.md), including
tolerant channel parsing and recovery-compatible versioned `state.json` reads.

Hosts do not yet verify provenance during remote updates. They verify the
`sha256.sum` from their pinned origin against the server's digest and the
archive. `gh attestation verify` remains the manual provenance check below.

## Cutting a release

```sh
# 1. Bump the version in apps/cli/Cargo.toml (e.g. 1.0.0 -> 1.0.1) and
#    SERVER_VERSION in apps/server/src/version.ts to the same version.
# 2. Merge that change to the default branch.
# 3. In GitHub Actions, run the root "Release" workflow from the default
#    branch with: version = v1.0.1
# 4. In the first commit after the final release tag, bump the released-daemon
#    record and re-record its hello, and add the release to the released-server
#    list; see "Released server compatibility" and "Released daemon
#    compatibility" below. The current release must name the same tag and
#    commit in both records.
```

The workflow validates that it is running from the default branch, that the
requested `vX.Y.Z` tag (SemVer, prerelease allowed, no `+build` metadata) matches
`apps/cli/Cargo.toml` and `SERVER_VERSION`, and that no git tag of that name
points at another commit. It runs the release preflight gates and tests, builds
the CLI archives and checks them (`scripts/release/check-cli-artifacts.sh`:
every archive present, named on exactly one `sha256.sum` line, with the
expected binary layout and matching checksum), and builds, scans and pushes the
platform images by digest only (untagged). Each platform image gets an attested
SPDX SBOM.

Nothing of the new version becomes visible until one commit point:

1. `draft-cli-release` downloads the build artifacts once, stages the exact
   release files (`scripts/release/stage-cli-release.sh`), checks them again,
   signs SLSA build provenance for every one of them (archives and their
   `.sha256` files, `sha256.sum`, `wssp-installer.ps1`, `wssp.rb`,
   `dist-manifest.json`) with [`actions/attest`](https://github.com/actions/attest)
   (keyless: the job's OIDC token and Sigstore, no secret), and uploads them to
   a hidden **draft** GitHub Release, then checks the draft holds exactly those
   files (`scripts/release/github-release.sh draft`). A draft has no git tag and
   nobody else sees it.
2. `stage-containers` refuses image version tags built from another commit or
   naming different images, assembles each multi-arch index, pushes it under `sha-<commit-sha>` only and
   attests its build provenance.
3. `publish-cli-release` publishes the draft: the commit point. GitHub creates
   the git tag at the release commit; the job checks the tag resolves to it.
4. `publish-containers` points `vX.Y.Z`, `X.Y.Z` and (with `publish_latest`,
   while this is GitHub's Latest release) `latest` at the staged, attested index
   digests (`scripts/release/publish-image-tags.sh`), and
   `publish-homebrew-formula` updates the tap (also only while this is the
   Latest release). Both only roll forward.

So no image serves an `/install.sh` whose release is not public. Watch the run
in the repo's Actions tab; when it's green, the GitHub Release has all the
artifacts and the images their tags. No job downloads an artifact it uploaded
itself (an artifact can be listed a moment before it can be downloaded), and
each artifact download is by exact name or happens before the job uploads
anything.

`scripts/release/homebrew-formula.sh` generates `wssp.rb` from the release's
archives and `sha256.sum`; `scripts/release/check-homebrew-formula.sh` checks
Ruby syntax, version and every formula checksum against `sha256.sum`. The
formula is attested and attached to the GitHub Release. After a real release
that is GitHub's Latest release,
`publish-homebrew-formula` checks the published formula again and commits it as
`Formula/wssp.rb` to `FlyCockpit/homebrew-tap` only if it changed. The commit
is made by `github-actions[bot]` with message `wssp` followed by the release
tag, such as `vX.Y.Z`. It uses a fast-forward push with retries. A dry run (`dry_run: true`) generates and checks the formula and
uploads it with the CLI artifacts, but never publishes it.

Between a version bump and its release, a server built from that commit serves
an `/install.sh` whose download fails ("is wssp X published there yet?") and
names the source build (`cargo install --git … --rev <commit>` when the image
carries its commit in `BUILD_VERSION`). Point `WSSP_CLI_RELEASE_BASE_URL` at a
mirror to install before the release exists.

## Relay compatibility policy

1. **Guaranteed on every landing.** The server on main serves the newest
   released daemon. PR checks, the landing train, and release preflight run
   `pnpm test:released-daemon`.
2. **Supported one release ahead.** A daemon one release ahead of its server
   can connect. Release preflight, including dry runs, runs
   `pnpm test:released-server`.
3. **Other version combinations.** Follow the release notes and upgrade the
   server before its hosts.
   [Upgrade order](../../../docs/guide/hosts.md#upgrade-order)

### Released server compatibility

`pnpm test:released-server` verifies that the previous release's server accepts
the newer daemon's hello. For each release listed in
`packages/config/src/released-server.json`, it extracts the pinned commit,
installs from its lockfile, and asks the server's code which subprotocol it
selects for the daemon's offer and whether it accepts each full hello this tree's daemon
sends in that dialect (the most complete hellos, kept in
`crates/sandbox-protocol/fixtures/released_server_hello.json` and checked
against the daemon code by
`cargo test -p sandbox-protocol --test released_server_hello`).

After a release is published, add it to the list (`version`, `tag`,
`commit` = `git rev-parse vX.Y.Z^{commit}`) in a normal follow-up commit. Until
then the check keeps testing the earlier releases, which stays valid; nothing
turns red in between. Keep 1.5.0 in the list while the daemon still sends its
strict (1.5.0) hello: it is the only release that selects the plain token.

### Released daemon compatibility

The server on main must keep serving the newest released daemon
([released daemon compatibility](../../../docs/testing.md#released-daemon-compatibility)).
The release workflow's `node-released-daemon` job runs `pnpm test:released-daemon`
before anything is built, so a release whose server cannot serve the previous
release's daemons never ships. After the release is published:

```sh
# packages/config/src/released-daemon/released-daemon.json:
#   previous = the entire old current (including hostCapabilities)
#   current = { version, tag, commit, hostCapabilities of the new tag }
pnpm test:released-daemon --record   # records hello-<version>.json (not in CI)
pnpm test:released-daemon            # must pass with the new record
```

Commit the record and hello together. Keep `hello-1.4.1.json` as the permanent
negative vector. Review the expected capability verdict independently, and
reconcile the documented main-only hello-key tables as advertisements ship.
Re-record the tree hello with `pnpm test:released-daemon --role main --record`;
main's version and machine-derived update metadata are normalized.

Freshness requires `record.current.tag` to be the newest final `v*` tag
reachable from HEAD, where a release tagged at HEAD itself may be counted or
not. Prereleases and tags on other branches do not affect it. Release re-runs
and older-release retries keep the baseline of their original commit. Prepare
the bump from the tagged tree and include it in the first descendant commit.
There is no remote newest-tag lookup. GitHub Actions requires full history and
tags (`fetch-depth: 0`). A tag-free gate checkout uses the pinned commit when
it has the object. A checkout missing that object fetches the named tag from
the canonical GitHub repository and verifies it against the pin.
The compatibility jobs use stable Rust and cache by compiler version and record
hash. If stable stops compiling an old tag, pin this job's toolchain; never skip
its compatibility cases.

## Failed or partial releases

Re-running a failed release run is safe, with **Re-run failed jobs** or **Re-run
all jobs**. Real releases run one at a time (one concurrency group for all
versions). The daemon baseline check is per commit: a tag at the run's HEAD
and newer tags on other branches do not make the run's record stale.

- **Failed before `publish-cli-release`** (tests, builds, scans, the draft,
  staging): nothing users see changed. At most a hidden draft release, untagged
  image digests, the `sha-<commit-sha>` tag and attestations exist. Fix the
  cause (or wait out a GitHub outage) and re-run; a re-run deletes the earlier
  draft and creates a new one. To abandon the version instead, delete the draft
  on the Releases page; nothing else needs cleaning up.
- **Failed in `publish-cli-release`**: if the release is still a draft, re-run;
  if it is public but the job failed its checks, re-run: it only verifies a
  published release. A published release is never hidden again automatically.
  If the job reports that the public release's tag resolves to another commit
  (someone pushed that tag by hand meanwhile), resolve it by hand: decide which
  commit the version is, fix the tag or release a new version.
- **Failed after the commit point** (`publish-containers`,
  `publish-homebrew-formula`): the GitHub Release is public. Use **Re-run failed
  jobs**: it reuses the staged image digests and converges. **Re-run all jobs**
  also works: `draft-cli-release` reuses the published release untouched (it
  never re-attests or replaces it), and an image version tag that already
  exists keeps its digest; only missing tags are added.
- **Dispatching the workflow again** instead of re-running builds the default
  branch's current head. If the version's tag already exists at another commit,
  `validate` refuses before anything is built or pushed (a dry run only warns),
  and `stage-containers` refuses image version tags built from another commit:
  release a new version. A re-run uses the workflow file of the run it re-runs,
  so a run started before this ordering keeps the old order when re-run.
- **An older release retried after a newer one shipped**: its version tags and
  GitHub Release are completed; `latest` and the tap stay with the newer one.
- Only one release run waits at a time: dispatching another while one is queued
  replaces the queued one.
- `HOMEBREW_TAP_TOKEN` missing: see below; re-run `publish-homebrew-formula`
  once the secret exists.

## One-time setup

1. **Repos must be public** for `/install.sh` downloads, unauthenticated
   container pulls and build provenance attestations (on a private repository
   they need GitHub Enterprise) to work without GitHub tokens.
2. **GHCR package visibility:** after the first release, make the GHCR packages
   public if you want unauthenticated users to pull them.
3. Set `HOMEBREW_TAP_TOKEN` in the GitHub environment `release` to a token with
   `contents:write` on `FlyCockpit/homebrew-tap`. Without it,
   `publish-homebrew-formula` fails with a clear error after the GitHub Release
   exists. Set the secret and re-run that job in GitHub Actions.

## Installation after release

```sh
docker pull ghcr.io/flycockpit/ws-sandbox-proxy:latest
# then, on each host or device, from that server:
curl --proto '=https' --tlsv1.2 -fsSL --max-time 120 https://<your-server>/install.sh | sh
```

On macOS or Linux, Homebrew also installs the release:

```sh
brew install flycockpit/tap/wssp && wssp --version
```

On Windows, install your server's version in PowerShell:

```powershell
irm https://<your-server>/install.ps1 | iex
```

The archives come from the GitHub Release of
https://github.com/FlyCockpit/ws-sandbox-proxy. Check them as below.

## Verifying a release

The GitHub CLI checks the signed attestations. The image commands work for
releases after 1.0.0, which attests only the CLI archives and `sha256.sum`:

```sh
gh attestation verify wssp-x86_64-unknown-linux-musl.tar.xz --repo FlyCockpit/ws-sandbox-proxy
gh attestation verify wssp.rb --repo FlyCockpit/ws-sandbox-proxy
gh attestation verify oci://ghcr.io/flycockpit/ws-sandbox-proxy:vX.Y.Z --repo FlyCockpit/ws-sandbox-proxy
gh attestation verify oci://ghcr.io/flycockpit/ws-sandbox-proxy-worker:vX.Y.Z --repo FlyCockpit/ws-sandbox-proxy
```

The provenance subject is the multi-arch index. Each platform image has an SPDX
SBOM attestation on its own digest (an SBOM describes one filesystem). List the
platform digests, then verify one:

```sh
docker buildx imagetools inspect ghcr.io/flycockpit/ws-sandbox-proxy:vX.Y.Z
gh attestation verify oci://ghcr.io/flycockpit/ws-sandbox-proxy@sha256:<platform-digest> \
  --repo FlyCockpit/ws-sandbox-proxy --predicate-type https://spdx.dev/Document/v2.3
```

Add `--bundle-from-oci` to read the copy stored in GHCR instead of GitHub's
attestation API.

## Changing release behavior

The root `.github/workflows/release.yml` owns release orchestration and is
hand-maintained — do not overwrite it with `dist generate` output. Cargo-dist
artifact behavior (targets, installers) still comes from
`dist-workspace.toml` here. When you change artifact targets or installers,
edit `dist-workspace.toml`, install `cargo-dist` if needed, then inspect the
generated output before porting the relevant changes into the root workflow:

```sh
cargo install cargo-dist # if `dist` is not already installed
dist init      # interactive; or
dist generate  # emit a reference release.yml from the config
```

CI has no "release drift" check, so review cargo-dist workflow changes
deliberately whenever you change `dist-workspace.toml`.

## Release toolchain

Cargo-dist is pinned to 0.34.0 in both `dist-workspace.toml` and
`scripts/release/install-cargo-dist.sh`, which every release job that installs
dist runs: it downloads the release archive for the runner (with retries) and
refuses it unless it matches the sha256 pinned there, taken from that release's
`sha256.sum`. Review upstream notes and update the version and both checksums
together:

- [0.33.0](https://github.com/axodotdev/cargo-dist/releases/tag/v0.33.0) moves flat-install `env` helpers from the binary directory to the receipt directory (normally `~/.config/<app>`). Its Windows signing support does not affect Linux artifacts.
- [0.33.1](https://github.com/axodotdev/cargo-dist/releases/tag/v0.33.1) refreshes dependencies and certificate trust lists.
- [0.34.0](https://github.com/axodotdev/cargo-dist/releases/tag/v0.34.0) changes the Apple Silicon runner default.

Linux binaries use static musl with no glibc requirement. Native x86_64 builds
use ubuntu-latest; native ARM64 uses ubuntu-24.04-arm because GitHub has no
ubuntu-latest arm64 label. CI installs musl-tools, sets target-specific CC/linker
variables and `AWS_LC_SYS_USE_SYSTEM=0` (also pinned in `.cargo/config.toml` so
vendored non-FIPS AWS-LC compiles statically via `cc`, using prebuilt NASM
objects on Windows x64 without requiring CMake or NASM), rejects PT_INTERP/NEEDED
entries with readelf and smoke-tests --version.
The archives include `THIRD-PARTY-LICENSES.md`, `Apache-2.0.txt`, and
`AWS-LC-LICENSE.txt` with musl, russh, and AWS-LC copyright notices.
The macOS release build uses `macos-15`, checks architecture and system
linkage, and smoke-tests the arm64 binary. The Windows release build uses
`windows-latest`, runs the CLI tests and smoke-tests version, help, completions
and host refusal with `scripts/release/smoke-user-cli.sh`. CLI CI's
`test-user-cli` job runs clippy and `cargo test -p wssp` on `macos-15` and
`windows-latest`.
The [cargo-dist 0.34 configuration reference](https://github.com/axodotdev/cargo-dist/blob/v0.34.0/book/src/reference/config.md#github-custom-runners)
defines the target triple keys and global runner override. Workflow action upgrades use Node 24 internally and require
GitHub-hosted runners or a sufficiently recent self-hosted runner (at least
2.329.0 for authenticated Git inside container actions). The build toolchain
uses Node 26.13.1 and pnpm 12.18.0. Checkout credentials live under `RUNNER_TEMP`; CLI artifact
checkouts disable persistence. Checkout refuses unsafe fork code under
privileged workflow triggers. Labeler keeps the `changed-files` matcher format;
setup-node explicitly caches pnpm where needed and supplies no dummy
registry token. Cache restore/save inputs and artifact archive defaults remain
compatible; artifact downloads enforce digest verification.
