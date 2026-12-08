/**
 * The installers this server serves, so a new host or device installs the `wssp` that matches it:
 *
 * - `GET /install.sh` (`installScript`): downloads this version's Linux or macOS release archive,
 *   checks it against the release's `sha256.sum` (fail closed), installs `wssp` into
 *   `~/.local/bin` (where the hosts guide's systemd unit runs it), and prints the next step for a
 *   device (`wssp login`) and, on Linux, for a host (`wssp host enroll`, the egress guard,
 *   `wssp host run`). Hosts are Linux-only: on macOS only the user commands work.
 * - `GET /install.ps1` (`windowsInstallScript`): the same for Windows (`irm <origin>/install.ps1 |
 *   iex`): this version's Windows zip, checked against `sha256.sum` (fail closed), installed as
 *   `wssp.exe` into cargo's bin directory (where cargo-dist's own installer puts it), then the
 *   `wssp login` step. Windows gets the user commands only (hosts are Linux-only).
 *
 * Both are static for the life of the process (their inputs are env), use the canonical
 * `BETTER_AUTH_URL` origin (never the request's Host or X-Forwarded-* headers), and touch no
 * database or Redis.
 */

import { env } from "@wssp/env/server";
import type { Env, Hono } from "hono";
import { SERVER_VERSION } from "./version.js";

/** Where the CLI's source and GitHub Releases live. */
export const CLI_REPOSITORY = "https://github.com/FlyCockpit/ws-sandbox-proxy";

/**
 * The release targets (`wssp-<target>.tar.xz`, listed in `sha256.sum`), as
 * `apps/cli/dist-workspace.toml` builds them: static musl builds run on any Linux libc; the
 * macOS builds carry the user commands only (hosts are Linux-only).
 */
export const CLI_RELEASE_TARGETS = [
  "x86_64-unknown-linux-musl",
  "aarch64-unknown-linux-musl",
  "aarch64-apple-darwin",
  "x86_64-apple-darwin",
] as const;

/**
 * The Windows release target `/install.ps1` installs (`wssp-<target>.zip`, listed in
 * `sha256.sum`; user commands only, also under x64 emulation on Windows on Arm).
 */
export const CLI_WINDOWS_TARGET = "x86_64-pc-windows-msvc";

/** The Rust version a source build needs (`apps/cli/Cargo.toml` `rust-version`). */
export const CLI_MIN_RUST = "1.99";

const INSTALL_SCRIPT_PATH = "/install.sh";
const WINDOWS_INSTALL_PATH = "/install.ps1";

/** The GitHub Release of this server's version. */
export function defaultCliReleaseBaseUrl(): string {
  return `${CLI_REPOSITORY}/releases/download/v${SERVER_VERSION}`;
}

/** `WSSP_CLI_RELEASE_BASE_URL` (a mirror) wins; else this version's GitHub Release. */
export function cliReleaseBaseUrl(configured: string | undefined): string {
  return (configured || defaultCliReleaseBaseUrl()).replace(/\/+$/, "");
}

/** The command that installs wssp from `origin` (docs, the dashboard's enrolment card). */
export function installCommand(origin: string): string {
  const url = `${origin.replace(/\/+$/, "")}${INSTALL_SCRIPT_PATH}`;
  return url.startsWith("https://")
    ? `curl --proto '=https' --tlsv1.2 -fsSL --max-time 120 ${url} | sh`
    : `curl -fsSL --max-time 120 ${url} | sh`;
}

/** The PowerShell command that installs wssp on Windows from `origin`. */
export function windowsInstallCommand(origin: string): string {
  return `irm ${origin.replace(/\/+$/, "")}${WINDOWS_INSTALL_PATH} | iex`;
}

// Values are embedded in single quotes; refuse anything that could leave them. `[` and `]` let
// an IPv6 origin through (inert inside single quotes).
function shellQuoted(value: string): string {
  if (!/^[A-Za-z0-9._~%+@:/=[\]-]*$/.test(value)) {
    throw new Error(`install.sh: refusing to embed ${JSON.stringify(value)}`);
  }
  return `'${value}'`;
}

/**
 * The POSIX installer (`curl --proto '=https' --tlsv1.2 -fsSL --max-time 120 <origin>/install.sh | sh`).
 *
 * The whole script is one `{ … }` group closed on the last line: the shell parses the group
 * before running any of it, so a download cut short anywhere is a syntax error and runs nothing.
 * The archive is installed only after its SHA-256 matches exactly one well-formed `sha256.sum`
 * entry, it holds the expected binary and nothing outside its directory, and the binary reports
 * this server's version. `commit` (the server's own 40-hex build commit, when known) names the
 * source build a machine without a release binary can run instead.
 */
export function installScript(
  origin: string,
  releaseBaseUrl: string,
  commit: string | null = null,
): string {
  const releaseUrl = releaseBaseUrl.replace(/\/+$/, "");
  const rev = commit && /^[0-9a-f]{40}$/.test(commit) ? commit : "";
  return `#!/bin/sh
# WS Sandbox Proxy CLI (wssp) installer for ${origin}
#
# Installs the wssp ${SERVER_VERSION} release binary for this Linux or macOS machine into ~/.local/bin,
# after checking its SHA-256 against the release's sha256.sum (it stops on any mismatch), then
# prints the next step. Run it as the user who will use wssp (not root):
#
#   curl --proto '=https' --tlsv1.2 -fsSL --max-time 120 ${origin}/install.sh | sh
#
# Options (curl … | sh -s -- <options>): --install-dir <absolute directory>.
{
set -eu
umask 077

WSSP_VERSION=${shellQuoted(SERVER_VERSION)}
WSSP_RELEASE_URL=${shellQuoted(releaseUrl)}
WSSP_ORIGIN=${shellQuoted(origin)}
WSSP_REPOSITORY=${shellQuoted(CLI_REPOSITORY)}
WSSP_SOURCE_REV=${shellQuoted(rev)}
WSSP_MIN_RUST=${shellQuoted(CLI_MIN_RUST)}

say() { printf 'wssp: %s\\n' "$*"; }
die() { printf 'wssp: %s\\n' "$*" >&2; exit 1; }

usage() {
  cat <<'USAGE'
Installs wssp, checksum-verified, into ~/.local/bin.

  curl --proto '=https' --tlsv1.2 -fsSL --max-time 120 <server>/install.sh | sh
  curl --proto '=https' --tlsv1.2 -fsSL --max-time 120 <server>/install.sh | sh -s -- --install-dir /usr/local/bin

  --install-dir <dir>  install into this absolute directory (needed to install as root)
USAGE
}

# The build a machine runs when no release binary fits it or the release is missing.
source_hint() {
  if [ -n "$WSSP_SOURCE_REV" ]; then
    printf 'build it with Rust %s or newer: cargo install --git %s --rev %s --locked wssp' \\
      "$WSSP_MIN_RUST" "$WSSP_REPOSITORY" "$WSSP_SOURCE_REV"
  else
    printf 'build it with Rust %s or newer from a checkout of %s: cargo install --path apps/cli --locked --bin wssp' \\
      "$WSSP_MIN_RUST" "$WSSP_REPOSITORY"
  fi
}

# A value printed inside single quotes in a command to copy; nothing here may leave them.
plain() {
  case "$1" in
    *"'"* | *[[:cntrl:]]*) return 1 ;;
  esac
}

parse_args() {
  install_dir=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --install-dir)
        [ $# -ge 2 ] || die "--install-dir needs a directory."
        install_dir=$2
        shift 2
        ;;
      --install-dir=*)
        install_dir=\${1#--install-dir=}
        shift
        ;;
      -h | --help)
        usage
        exit 0
        ;;
      *) die "unknown option $1 (see --help)." ;;
    esac
  done
}

# Linux gets the full CLI (hosts too); macOS the user commands (hosts are Linux-only).
detect_target() {
  os=$(uname -s)
  case "$os" in
    Linux) suffix=unknown-linux-musl ;;
    Darwin) suffix=apple-darwin ;;
    MINGW* | MSYS* | CYGWIN*) die "this installer is for Linux and macOS. On Windows, run in PowerShell: irm $WSSP_ORIGIN/install.ps1 | iex" ;;
    *) die "wssp runs on Linux, macOS and Windows; there is no release binary for $os: $(source_hint)." ;;
  esac
  machine=$(uname -m)
  case "$machine" in
    x86_64 | amd64) target=x86_64-$suffix ;;
    aarch64 | arm64) target=aarch64-$suffix ;;
    *) die "there is no wssp release binary for $machine; $(source_hint)." ;;
  esac
}

# The install directory: --install-dir, else ~/.local/bin (never root's: the daemon, wssp login
# and the sandbox commands run as a normal user; the egress guard is the only root step). It must
# be owned by this user and writable by nobody else, since the binary is staged and verified in it.
choose_dir() {
  if [ -n "$install_dir" ]; then
    case "$install_dir" in
      /*) dir=$install_dir ;;
      *) die "--install-dir must be an absolute path." ;;
    esac
  else
    [ "$(id -u)" != 0 ] ||
      die "run this as the user who will run wssp, not as root (wssp prints the one root step, the egress guard). To install for root anyway, pass --install-dir."
    [ -n "\${HOME:-}" ] || die "set HOME, or pass --install-dir."
    case "$HOME" in
      /*) dir="$HOME/.local/bin" ;;
      *) die "HOME is not an absolute path; pass --install-dir." ;;
    esac
  fi
  plain "$dir" || die "the install directory must not contain quotes or control characters."
  requested_dir=$dir
  mkdir -p "$dir" || die "could not create $dir."
  dir=$(CDPATH='' cd -- "$dir" && pwd -P) || die "could not open $requested_dir."
  plain "$dir" || die "the install directory must not contain quotes or control characters."
  owner=$(ls -ldn "$dir" | awk '{ print $3 }')
  [ "$owner" = "$(id -u)" ] ||
    die "'$dir' belongs to another user (owner $(ls -ld "$dir" | awk '{ print $3 }'), uid $owner); pass --install-dir with a directory you own."
  mode=$(ls -ld "$dir" | awk '{ print $1 }')
  case "$(printf '%s' "$mode" | cut -c6,9)" in
    *w*) die "'$dir' is writable by other users (mode $mode), so another user could swap the wssp binary while it is installed. Fix it with: chmod go-w '$dir'  (or pass --install-dir <a directory only you can write>)" ;;
  esac
  # Every directory above it, too: one another user can write to (unless sticky, like /tmp) or
  # owns would let them swap the install directory for theirs while the binary is checked.
  parent=$dir
  while [ "$parent" != / ]; do
    parent=\${parent%/*}
    [ -n "$parent" ] || parent=/
    owner=$(ls -ldn "$parent" | awk '{ print $3 }')
    [ "$owner" = 0 ] || [ "$owner" = "$(id -u)" ] ||
      die "$parent belongs to another user; pass --install-dir with a directory only you or root can change the parents of."
    case "$(ls -ld "$parent" | cut -c6,9,10)" in
      *t | *T) ;;
      *w*) die "other users can write to $parent; pass --install-dir with a directory only you or root can change the parents of." ;;
    esac
  done
}

# curl only: wget cannot refuse a redirect away from https for a single download. Bounded: a
# server that stalls (under 1 KiB/s for a minute) or takes over 15 minutes fails the download.
fetch() {
  curl --proto '=https' --tlsv1.2 -fsSL --connect-timeout 30 --speed-limit 1024 --speed-time 60 \\
    --max-time 900 --max-filesize 268435456 --retry 3 -o "$2" "$1"
}

# Hashes stdin, so no file name (escaped by sha256sum when it holds a backslash) reaches the output.
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum <"$1"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 <"$1"
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 -r <"$1"
  fi
}

check_tools() {
  command -v curl >/dev/null 2>&1 || die "curl is needed to download wssp; install curl."
  command -v tar >/dev/null 2>&1 || die "tar is needed to unpack wssp; install tar."
  # macOS's tar reads xz itself.
  [ "$os" = Darwin ] || command -v xz >/dev/null 2>&1 || command -v unxz >/dev/null 2>&1 ||
    die "xz is needed to unpack wssp; install xz-utils (Debian, Ubuntu) or xz."
  command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 ||
    command -v openssl >/dev/null 2>&1 ||
    die "no SHA-256 tool (sha256sum, shasum or openssl) found; not installing an unverified binary."
}

install_release() {
  archive="wssp-$target.tar.xz"
  # Staged inside the install directory, not /tmp: the binary is test-run before it is installed
  # (a noexec /tmp would refuse that), and the final rename stays on one filesystem.
  tmp=$(mktemp -d "$dir/.wssp-install.XXXXXX") || die "could not create a staging directory in $dir."
  trap 'rm -rf "$tmp"' EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  say "downloading wssp $WSSP_VERSION for $target from $WSSP_RELEASE_URL..."
  fetch "$WSSP_RELEASE_URL/sha256.sum" "$tmp/sha256.sum" ||
    die "could not download $WSSP_RELEASE_URL/sha256.sum: is wssp $WSSP_VERSION published there yet? Or $(source_hint)."
  # Exactly one well-formed line names the archive ("<hex>  <name>" or "<hex> *<name>"); a second
  # line, or a malformed one that mentions it, refuses the file.
  expected=$(awk -v f="$archive" '
    { sub(/\\r$/, "") }
    index($0, f) { seen++ }
    NF == 2 && ($2 == f || $2 == "*" f) { found++; hash = tolower($1) }
    END { if (seen == 1 && found == 1) print hash }' "$tmp/sha256.sum")
  case "$expected" in
    "" | *[!0-9a-f]*) die "sha256.sum has no single valid checksum for $archive; not installing it." ;;
  esac
  [ \${#expected} -eq 64 ] || die "sha256.sum has no single valid checksum for $archive; not installing it."
  fetch "$WSSP_RELEASE_URL/$archive" "$tmp/$archive" ||
    die "could not download $WSSP_RELEASE_URL/$archive."
  actual=$(sha256_of "$tmp/$archive" | awk '{ print tolower($1) }')
  [ -n "$actual" ] || die "could not compute the SHA-256 of $archive; not installing it."
  [ "$actual" = "$expected" ] ||
    die "checksum mismatch for $archive (expected $expected, got $actual); not installing it."
  say "checksum verified ($expected)."
  # Only wssp-<target>/ entries, no "..", one binary; then only the binary is unpacked. Listing
  # and unpacking are size-bounded (ulimit -f, 512-byte blocks): 1 MiB of names, a 512 MiB binary.
  (ulimit -f 2048 && exec tar -tJf "$tmp/$archive") >"$tmp/members" 2>/dev/null ||
    die "could not read $archive (tar needs xz)."
  awk -v d="wssp-$target" '
    $0 != d && $0 != d "/" && index($0, d "/") != 1 { bad = 1 }
    $0 ~ /(^|\\/)[.][.](\\/|$)/ { bad = 1 }
    $0 == d "/wssp" { binaries++ }
    END { exit !(binaries == 1 && !bad) }' "$tmp/members" ||
    die "$archive does not have the layout of a wssp release; not installing it."
  mkdir "$tmp/unpacked"
  (cd "$tmp/unpacked" && ulimit -f 1048576 && exec tar -xJf "../$archive" "wssp-$target/wssp") ||
    die "could not unpack $archive."
  unpacked="$tmp/unpacked/wssp-$target"
  [ -d "$unpacked" ] && [ ! -L "$unpacked" ] && [ -f "$unpacked/wssp" ] && [ ! -L "$unpacked/wssp" ] ||
    die "$archive does not contain the wssp binary; not installing it."
  # A new file of ours: owner, mode and type never come from the archive.
  cat "$unpacked/wssp" >"$tmp/wssp" && chmod 755 "$tmp/wssp" || die "could not stage wssp."
  # Bounded: at most 30 s (where timeout(1) exists) and 512 bytes of output (ulimit -f stops a
  # binary that keeps printing), so a broken build cannot hang or fill the install.
  # timeout -k also kills a binary that ignores TERM; an older timeout without -k still bounds it.
  probe=""
  if timeout -k 5 30 true >/dev/null 2>&1; then
    probe="timeout -k 5 30"
  elif command -v timeout >/dev/null 2>&1; then
    probe="timeout 30"
  fi
  (ulimit -f 1 && exec $probe "$tmp/wssp" --version) >"$tmp/version" 2>/dev/null </dev/null ||
    die "the downloaded wssp does not run on this machine; $(source_hint)."
  version=$(sed -n 1p "$tmp/version")
  [ "$version" = "wssp $WSSP_VERSION" ] ||
    die "the downloaded binary reports \\"$version\\", not wssp $WSSP_VERSION; not installing it."
  [ ! -d "$dir/wssp" ] || die "$dir/wssp is a directory; remove it, then run this again."
  # Rename over the old binary: a running daemon keeps its old file.
  mv -f "$tmp/wssp" "$dir/wssp" || die "could not install into $dir."
}

next_steps() {
  installed="$dir/wssp"
  say "installed wssp $WSSP_VERSION at $installed."
  wssp=wssp
  case ":\${PATH:-}:" in
    *":$requested_dir:"* | *":$dir:"*)
      found=$(command -v wssp 2>/dev/null || true)
      if [ -n "$found" ] && [ "$found" != "$installed" ] && [ "$found" != "$requested_dir/wssp" ]; then
        say "warning: $found comes first on your PATH; remove it, or run '$installed'."
        wssp="'$installed'"
      fi
      ;;
    *)
      say "$dir is not on your PATH. Add it (and to your shell profile):"
      say "  export PATH='$dir':\\"\\$PATH\\""
      wssp="'$installed'"
      ;;
  esac
  # The daemon never runs as root (the guard refuses --daemon-user root): as root, the host
  # steps name the normal user that will run it.
  user=$(id -un 2>/dev/null || true)
  if [ "$(id -u)" = 0 ] || [ -z "$user" ] || ! plain "$user"; then user='"$USER"'; else user="'$user'"; fi
  echo
  if [ "$os" = Darwin ]; then
    say "Next, sign this Mac in (sandboxes, shells, files):"
    say "  $wssp login --server '$WSSP_ORIGIN'"
    say "Hosts (machines that run sandboxes) need Linux in this version; Mac hosts are planned."
    return 0
  fi
  say "Next, on a computer you use wssp from (sandboxes, shells, files):"
  say "  $wssp login --server '$WSSP_ORIGIN'"
  echo
  say "Or, on a machine that will host sandboxes (replace my-host with a name for it):"
  [ "$(id -u)" != 0 ] ||
    say '  (as the normal user that will run the daemon, not root; the shell fills in $USER)'
  say "  $wssp host enroll --slug my-host --server '$WSSP_ORIGIN'"
  say "  sudo '$installed' host guard install --daemon-user $user"
  say "  $wssp host run"
  say "Then run the daemon as a systemd user service: $WSSP_REPOSITORY/blob/main/docs/guide/hosts.md#run-as-a-service"
}

main() {
  parse_args "$@"
  detect_target
  check_tools
  choose_dir
  install_release
  next_steps
}

main "$@"
}
`;
}

// A PowerShell single-quoted literal (a quote is written twice). Values are checked like
// shellQuoted's, so nothing unexpected reaches the script.
function psQuoted(value: string): string {
  if (!/^[A-Za-z0-9._~%+@:/=[\]-]*$/.test(value)) {
    throw new Error(`install.ps1: refusing to embed ${JSON.stringify(value)}`);
  }
  return `'${value}'`;
}

/**
 * The PowerShell installer (`irm <origin>/install.ps1 | iex`), for Windows PowerShell 5.1 and
 * PowerShell 7: the Windows counterpart of {@link installScript}. Everything runs in one script
 * block, so a download cut short does not parse and runs nothing. A failure throws (never `exit`,
 * which would close the PowerShell window `iex` runs in). The zip is used only after its SHA-256
 * matches exactly one well-formed `sha256.sum` entry, it holds `wssp.exe` once at its root and
 * nothing outside it, and the binary reports this server's version.
 */
export function windowsInstallScript(
  origin: string,
  releaseBaseUrl: string,
  commit: string | null = null,
): string {
  const releaseUrl = releaseBaseUrl.replace(/\/+$/, "");
  const rev = commit && /^[0-9a-f]{40}$/.test(commit) ? commit : "";
  return `# WS Sandbox Proxy CLI (wssp) installer for ${origin}
#
# Installs the wssp ${SERVER_VERSION} release binary for Windows (the user commands: login,
# sandboxes, shells, files, ssh) into cargo's bin directory (%USERPROFILE%\\.cargo\\bin, or
# $env:CARGO_HOME\\bin), after checking its SHA-256 against the release's sha256.sum (it stops
# on any mismatch), then prints the next step. Run it in PowerShell as yourself:
#
#   irm ${origin}/install.ps1 | iex
& {
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# Windows PowerShell 5.1 on an older .NET default may not offer TLS 1.2, which GitHub requires.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$WsspVersion = ${psQuoted(SERVER_VERSION)}
$WsspReleaseUrl = ${psQuoted(releaseUrl)}
$WsspOrigin = ${psQuoted(origin)}
$WsspRepository = ${psQuoted(CLI_REPOSITORY)}
$WsspSourceRev = ${psQuoted(rev)}
$WsspMinRust = ${psQuoted(CLI_MIN_RUST)}
$WsspTarget = ${psQuoted(CLI_WINDOWS_TARGET)}

function Say([string]$Text) { Write-Host "wssp: $Text" }

# The build a machine runs when the release binary does not fit it or is missing.
function Get-SourceHint {
  if ($WsspSourceRev) {
    return "build it with Rust $WsspMinRust or newer: cargo install --git $WsspRepository --rev $WsspSourceRev --locked wssp"
  }
  "build it with Rust $WsspMinRust or newer from a checkout of $($WsspRepository): cargo install --path apps/cli --locked --bin wssp"
}

# cargo's home: its bin directory is where cargo-dist's installer and a source build put wssp.
function Get-CargoHome {
  if ($env:CARGO_HOME) { return $env:CARGO_HOME }
  if (-not $env:USERPROFILE) { throw 'wssp: set USERPROFILE (or CARGO_HOME), then run this again.' }
  Join-Path $env:USERPROFILE '.cargo'
}

# Downloads follow redirects by hand so every hop stays on https: Windows PowerShell 5.1's
# Invoke-WebRequest would follow an https -> http redirect, letting a network attacker swap
# the archive and sha256.sum together. Bounded: 256 MiB and 15 minutes per file, redirects
# included (a stalled read gives up after a minute).
function Get-WsspFile([string]$Url, [string]$OutFile) {
  # .NET resolves a relative path against the process directory, not PowerShell's location.
  $OutFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile)
  $deadline = [DateTime]::UtcNow.AddMinutes(15)
  $late = "wssp: downloading $Url took longer than 15 minutes."
  for ($hop = 0; $hop -le 10; $hop++) {
    # Every request gets only what is left of the budget.
    $left = [Math]::Ceiling(($deadline - [DateTime]::UtcNow).TotalMilliseconds)
    if ($left -le 0) { throw $late }
    if (-not $Url.StartsWith('https://', [StringComparison]::OrdinalIgnoreCase)) {
      throw "wssp: refusing to download from $Url (https only)."
    }
    $request = [Net.WebRequest]::Create($Url)
    $request.AllowAutoRedirect = $false
    $request.UserAgent = 'wssp-install'
    $request.Timeout = [int]$left
    $request.ReadWriteTimeout = [int][Math]::Min(60000, $left)
    $response = $null
    try { $response = $request.GetResponse() } catch {
      $e = $_.Exception
      while ($e -and -not ($e -is [Net.WebException])) { $e = $e.InnerException }
      if ($e -and $e.Response) { $response = $e.Response } else { throw }
    }
    try {
      if ([DateTime]::UtcNow -gt $deadline) { throw $late }
      $status = [int]$response.StatusCode
      if ($status -ge 300 -and $status -lt 400) {
        $location = $response.Headers['Location']
        if (-not $location) { throw "wssp: $Url redirected without a location." }
        $Url = (New-Object Uri ([Uri]$Url), $location).AbsoluteUri
        continue
      }
      if ($status -ne 200) { throw "wssp: $Url answered HTTP $status." }
      $body = $response.GetResponseStream()
      $file = [IO.File]::Create($OutFile)
      try {
        $buffer = New-Object byte[] 65536
        $total = 0
        while ($true) {
          # No single read may wait past the deadline either.
          $left = [Math]::Ceiling(($deadline - [DateTime]::UtcNow).TotalMilliseconds)
          if ($left -le 0) { throw $late }
          if ($body.CanTimeout) { $body.ReadTimeout = [int][Math]::Min(60000, $left) }
          $read = $body.Read($buffer, 0, $buffer.Length)
          if ($read -le 0) { break }
          if ([DateTime]::UtcNow -gt $deadline) { throw $late }
          $total += $read
          if ($total -gt 268435456) { throw "wssp: $Url is larger than 256 MiB; not installing it." }
          $file.Write($buffer, 0, $read)
        }
        if ([DateTime]::UtcNow -gt $deadline) { throw $late }
      } finally { $file.Dispose(); $body.Dispose() }
      return
    } finally {
      $response.Dispose()
    }
  }
  throw "wssp: too many redirects downloading $Url."
}

function Install-Release {
  # Absolute, so a relative CARGO_HOME means the same directory to PowerShell and .NET.
  $dir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath((Join-Path (Get-CargoHome) 'bin'))
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  # One install at a time in this directory, so none removes another's copy of the previous
  # wssp.exe. The lock is released when this install ends, however it ends.
  $lockPath = Join-Path $dir '.wssp-install.lock'
  try {
    $lock = [IO.File]::Open($lockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
  } catch {
    throw "wssp: another wssp install is running in $dir; wait for it to finish, then run this again."
  }
  try {
    # Copies an earlier install renamed out of the way while it ran, now free to go; only while
    # a wssp.exe is in place (after a failed rollback such a copy is the only one).
    if (Test-Path -LiteralPath (Join-Path $dir 'wssp.exe') -PathType Leaf) {
      Get-ChildItem -LiteralPath $dir -Filter '.wssp-old.*' -ErrorAction SilentlyContinue |
        Remove-Item -Force -ErrorAction SilentlyContinue
    }
    # Staged next to the install, so the final move stays on one volume.
    $tmp = Join-Path $dir ('.wssp-install.' + [IO.Path]::GetRandomFileName())
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
      $archive = "wssp-$WsspTarget.zip"
      Say "downloading wssp $WsspVersion for $WsspTarget from $WsspReleaseUrl..."
      $sums = Join-Path $tmp 'sha256.sum'
      try { Get-WsspFile "$WsspReleaseUrl/sha256.sum" $sums } catch {
        throw "wssp: could not download $WsspReleaseUrl/sha256.sum (is wssp $WsspVersion published there yet?): $($_.Exception.Message) Or $(Get-SourceHint)."
      }
      # Exactly one well-formed line names the archive ("<hex>  <name>" or "<hex> *<name>"); a
      # second line, or a malformed one that mentions it, refuses the file.
      $expected = $null
      $seen = 0
      $found = 0
      foreach ($line in Get-Content -LiteralPath $sums) {
        if (-not $line.Contains($archive)) { continue }
        $seen++
        $fields = @($line.Trim() -split '\\s+')
        if ($fields.Count -eq 2 -and ($fields[1] -ceq $archive -or $fields[1] -ceq "*$archive") -and $fields[0] -match '^[0-9a-fA-F]{64}$') {
          $found++
          $expected = $fields[0].ToLowerInvariant()
        }
      }
      if ($seen -ne 1 -or $found -ne 1) {
        throw "wssp: sha256.sum has no single valid checksum for $archive; not installing it."
      }
      $zip = Join-Path $tmp $archive
      try { Get-WsspFile "$WsspReleaseUrl/$archive" $zip } catch {
        throw "wssp: could not download $WsspReleaseUrl/$($archive): $($_.Exception.Message)"
      }
      $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash.ToLowerInvariant()
      if ($actual -ne $expected) {
        throw "wssp: checksum mismatch for $archive (expected $expected, got $actual); not installing it."
      }
      Say "checksum verified ($expected)."
      # Only relative names without "..", wssp.exe once at the root; then only wssp.exe is used.
      Add-Type -AssemblyName System.IO.Compression.FileSystem
      $reader = [IO.Compression.ZipFile]::OpenRead($zip)
      try {
        $names = @($reader.Entries | ForEach-Object { $_.FullName })
      } finally { $reader.Dispose() }
      $bad = @($names | Where-Object { $_ -match '^[\\\\/]' -or $_ -match '^[A-Za-z]:' -or $_ -match '(^|[\\\\/])\\.\\.([\\\\/]|$)' })
      $binaries = @($names | Where-Object { $_ -ceq 'wssp.exe' })
      if ($bad.Count -ne 0 -or $binaries.Count -ne 1) {
        throw "wssp: $archive does not have the layout of a wssp release; not installing it."
      }
      $unpacked = Join-Path $tmp 'unpacked'
      Expand-Archive -LiteralPath $zip -DestinationPath $unpacked
      $binary = Join-Path $unpacked 'wssp.exe'
      if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) {
        throw "wssp: $archive does not contain wssp.exe; not installing it."
      }
      $version = $null
      try { $version = @(& $binary --version 2>$null)[0] } catch { $version = $null }
      if ($LASTEXITCODE -ne 0 -or -not $version) {
        throw "wssp: the downloaded wssp does not run on this machine; $(Get-SourceHint)."
      }
      if ($version -cne "wssp $WsspVersion") {
        throw "wssp: the downloaded binary reports \`"$version\`", not wssp $WsspVersion; not installing it."
      }
      $installed = Join-Path $dir 'wssp.exe'
      if (Test-Path -LiteralPath $installed -PathType Container) {
        throw "wssp: $installed is a directory; remove it, then run this again."
      }
      # A running wssp.exe (an open ssh session's ProxyCommand) cannot be replaced, but it can be
      # renamed out of the way. It stays until the new one is in place, and comes back if that
      # fails, so a failed install never leaves no wssp.exe behind.
      $old = $null
      if (Test-Path -LiteralPath $installed) {
        $old = Join-Path $dir ('.wssp-old.' + [IO.Path]::GetRandomFileName())
        Move-Item -LiteralPath $installed -Destination $old
      }
      try {
        Move-Item -LiteralPath $binary -Destination $installed
      } catch {
        $reason = $_.Exception.Message
        if ($old) {
          try {
            Move-Item -LiteralPath $old -Destination $installed
          } catch {
            throw "wssp: could not install $($installed): $reason Your previous wssp.exe is kept as $($old): rename it to wssp.exe."
          }
        }
        throw "wssp: could not install $($installed): $reason The previous wssp.exe was kept."
      }
      if ($old) { Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue }
      $installed
    } finally {
      Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
  } finally {
    $lock.Dispose()
  }
}

if ($env:PROCESSOR_ARCHITECTURE -notin @('AMD64', 'ARM64')) {
  throw "wssp: there is no wssp release binary for $env:PROCESSOR_ARCHITECTURE; $(Get-SourceHint)."
}
$installed = Install-Release
$dir = Split-Path -Parent $installed
Say "installed wssp $WsspVersion at $installed."
$wssp = 'wssp'
if (-not (@($env:Path -split ';') -contains $dir)) {
  Say "$dir is not on your PATH. Add it for new windows with:"
  Say "  [Environment]::SetEnvironmentVariable('Path', [Environment]::GetEnvironmentVariable('Path', 'User') + ';$dir', 'User')"
  $wssp = "& '$installed'"
} else {
  $first = Get-Command wssp -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($first -and $first.Source -ne $installed) {
    Say "warning: $($first.Source) comes first on your PATH; remove it, or run '$installed'."
    $wssp = "& '$installed'"
  }
}
Write-Host ''
Say 'Next, sign this computer in (sandboxes, shells, files, ssh):'
Say "  $wssp login --server '$WsspOrigin'"
Say 'Hosts (machines that run sandboxes) need Linux in this version.'
}
`;
}

export function registerInstallRoutes<E extends Env>(
  app: Hono<E>,
  options: { commit?: string | null; releaseBaseUrl?: string } = {},
): Hono<E> {
  const origin = new URL(env.BETTER_AUTH_URL).origin;
  // Rendered once: a bad value fails at startup, not on a node's first install.
  const script = installScript(
    origin,
    cliReleaseBaseUrl(options.releaseBaseUrl ?? env.WSSP_CLI_RELEASE_BASE_URL),
    options.commit ?? null,
  );
  const windows = windowsInstallScript(
    origin,
    cliReleaseBaseUrl(options.releaseBaseUrl ?? env.WSSP_CLI_RELEASE_BASE_URL),
    options.commit ?? null,
  );
  app.get(INSTALL_SCRIPT_PATH, (c) =>
    c.body(script, 200, {
      "Content-Type": "text/x-shellscript; charset=utf-8",
      "Cache-Control": "no-store",
    }),
  );
  app.get(WINDOWS_INSTALL_PATH, (c) =>
    c.body(windows, 200, {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
    }),
  );
  return app;
}
