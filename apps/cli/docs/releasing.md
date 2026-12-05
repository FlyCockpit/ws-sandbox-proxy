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
```

The workflow validates that it is running from the default branch and that the
requested `vX.Y.Z` tag matches `apps/cli/Cargo.toml` and `SERVER_VERSION`,
runs the release preflight gates, builds the CLI archives and checks them
(`scripts/release/check-cli-artifacts.sh`: every archive present, named on
exactly one `sha256.sum` line, with the expected binary layout and matching
checksum), and only then publishes the containers to GHCR, so no image
serves an `/install.sh` whose release cannot be published. Each platform image
gets an attested SPDX SBOM and each multi-arch index attested build provenance,
pushed to GHCR next to the image. It then checks the
uploaded files again, signs SLSA build provenance for the archives,
`sha256.sum`, `wssp-installer.ps1` and `wssp.rb` with [`actions/attest`](https://github.com/actions/attest)
(keyless: the job's OIDC token and Sigstore, no secret), and creates the GitHub
Release. Watch it in the repo's Actions tab; when it's green, the GitHub
Release has all the artifacts.

`scripts/release/homebrew-formula.sh` generates `wssp.rb` from the release's
archives and `sha256.sum`; `scripts/release/check-homebrew-formula.sh` checks
Ruby syntax, version and every formula checksum against `sha256.sum`. The
formula is attested and attached to the GitHub Release. After a real release,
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
