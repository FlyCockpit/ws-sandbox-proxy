# The `wssp` CLI as a user

The `wssp` binary has two sides. **Host commands** (`wssp host …`) make a
Linux machine a wssp host; see the [hosts guide](./hosts.md). **User commands**
(`login`, `logout`, `whoami`, `sandbox`, `template`, `pool`, `host list|get`, `ssh`, `ssh-config`) let
you, a person or a script, work with your sandboxes from a shell through the
`/v1` API (and open [shells in them, forward ports to them and reach them with
plain ssh](./connect.md)), with the
same authority as an [SDK key](./auth-planes.md). The two sides keep separate
state and credentials; a user login never authorizes host commands, and a host
credential never authorizes user commands.

Every flag is listed in the generated
[command reference](../../apps/cli/docs/cli-reference.md).

## Install

The full CLI runs on x86_64 and ARM64 Linux. Its user commands also run on
macOS (Apple Silicon and Intel) and Windows x64 (also Windows 11 on Arm,
through its x64 emulation). Hosts require Linux; Mac nodes are planned for 1.1. On macOS
and Windows, `wssp host` refuses with exit 2.

Install your server's version on Linux or macOS as the user who will run
`wssp` (not root):

```sh
curl --proto '=https' --tlsv1.2 -fsSL --max-time 120 https://<your-server>/install.sh | sh
```

The script (read it first if you like: open the same URL in a browser):

- downloads `wssp-<target>.tar.xz` and `sha256.sum` of the server's version
  from its GitHub Release (or the mirror the operator set in
  `WSSP_CLI_RELEASE_BASE_URL`), over https only;
- installs only when the archive's SHA-256 matches exactly one `sha256.sum`
  entry, the archive holds only `wssp-<target>/` with the binary in it, and the
  binary reports the server's version; any failure stops it with nothing
  installed;
- writes `~/.local/bin/wssp` (replacing an older one in place), refuses to run
  as root unless you pass `--install-dir`, and prints the next step: `wssp
  login --server <server>` on a computer you work from, or the host enrolment
  steps on Linux. On macOS it prints only the login step.

Options go after `sh -s --`, for example
`… | sh -s -- --install-dir /usr/local/bin`. To keep a failed download from
running as an empty script, download first:
`curl --proto '=https' --tlsv1.2 -fsSL --max-time 120 https://<your-server>/install.sh -o install.sh && sh install.sh`.

On Windows, run the server's installer in Windows PowerShell 5.1 or PowerShell 7:

```powershell
irm https://<your-server>/install.ps1 | iex
```

It verifies the Windows archive against the release's `sha256.sum`, installs
`wssp.exe` in `%USERPROFILE%\.cargo\bin` (or `$env:CARGO_HOME\bin`), and
prints the login command for that server. Git Bash users should use PowerShell:
`/install.sh` refuses on Windows and points to `/install.ps1`.

Homebrew installs the release on macOS and Linux:

```sh
brew install flycockpit/tap/wssp
```

The formula includes the full CLI on Linux and user commands on macOS.

The checksum proves the archive is the one the release lists; the release's
build provenance proves GitHub Actions built it from this repository. Check it
with the GitHub CLI:
`gh attestation verify wssp-x86_64-unknown-linux-musl.tar.xz --repo FlyCockpit/ws-sandbox-proxy`.

From a checkout (Rust 1.99+ and a C compiler — `gcc`/`clang` on Linux, Xcode Command Line Tools on macOS, or MSVC Build Tools on Windows; `aws-lc-rs` uses prebuilt NASM objects on Windows x64, and `.cargo/config.toml` pins `AWS_LC_SYS_USE_SYSTEM=0` so AWS-LC builds statically): `cargo install --path apps/cli --locked --bin wssp`.

## Host updates

Run these commands on the host. See [host upgrades](./hosts.md#upgrades) for
the dashboard workflow and manual upgrades.

- `wssp host update status [--json]` shows update state and composes any pending guard command from structured action fields.
- `wssp host config set-remote-updates allowed|off` changes the host gate. Allowing updates requires a local TTY.
- `wssp host config set-update-release-base <url>|default` pins a release mirror or restores the default. Changing it requires a local TTY; use HTTPS except for loopback HTTP.

## Log the CLI in

Install the CLI and request a login from your server:

```sh
curl --proto '=https' --tlsv1.2 -fsSL --max-time 120 https://<your-server>/install.sh | sh
wssp login --server https://<your-server> --access write
```

Replace `<your-server>` with your server's hostname.

> **Where the login lives.** The saved login is one file, `login.json`, in the
> user login directory. The first of these that is set wins:
>
> 1. `WSSP_USER_DIR` (the directory itself);
> 2. `WSSP_DATA_DIR`, then `<it>/user`;
> 3. on Linux, `$XDG_DATA_HOME/wssp/user`, else `~/.local/share/wssp/user`;
>    on macOS `~/Library/Application Support/wssp/user`; on Windows
>    `%LOCALAPPDATA%\wssp\user`.
>
> `$XDG_CONFIG_HOME` does not move it: a login is a credential, not
> configuration. To try things out or test without touching your real login,
> give every command the same throwaway directory, for example
> `export WSSP_USER_DIR="$(mktemp -d)"`, and check `wssp whoami --offline`
> before `logout`. Nothing is ever moved between these locations; changing a
> variable only changes which login a command reads.

The CLI prints a user code
and a URL; open the URL in a browser signed in to your account. The approval
page pre-selects the request; the approver can narrow it freely and must
explicitly confirm anything wider. With no access request, read is pre-selected.
Request options are:

- `--access read|write`: request read or write access.
- `--templates`: with `--access write`, request template creation, builds and
  capture. The approval checkbox is
  unchecked unless you request this; enabling it adds `templates:write` and
  `templates:build` within your account.
- `--templates-retire`: with `--access write`, request archiving templates,
  retiring template revisions and permanently deleting archived templates
  (**Also archive, retire and permanently delete templates**). The approval
  checkbox is never preselected; enabling it adds `templates:retire`.
- `--credentials read,write` / `--credentials use:<login>[,<login>…]` /
  `--credentials use:all` (repeatable): with `--access write`, request
  `credentials:read`, `credentials:write`, and/or `credentials:use`
  independently. `credentials:use` chooses a live per-login allowlist on the
  approval page, or an explicit **All tool sign-ins** choice that is never
  preselected (even when `--credentials use:all` is passed) and carries a
  strong warning that a write login can read every attached login's value back
  from a sandbox. `wssp whoami` lists the granted allowlist or `all`.
- `--pools a,b`: request up to 50 distinct pool IDs or slugs.
- `--own-only`: request access only to sandboxes this login creates.
- `--limit N`: request a live sandbox limit from 1 to 1000.
- `--expires 1|7|30|90`: request an expiry in days.

The approval page chooses the key's final grant:

- a **name** (default `wssp login`);
- **access**: `read` (list and read sandboxes, command output and files) or
  `write` (also create, stop, start and destroy sandboxes, run commands, write
  files, cancel operations and manage preview tunnels). Read access still lets
  that machine read files and command output in your sandboxes;
- **pools**: every pool you may use, or selected pools;
- **only sandboxes this login creates** (off by default);
- an optional **live sandbox limit** (1 to 1000);
- an **expiry** of 1, 7, 30 (default) or 90 days.

If the CLI requests an access level, the page selects it for review. Choose
read-only or read-and-write access when the request omits it. The approval
button shows the access level, and the confirmation shows the grant.

`wssp login` creates a wssp CLI session and its key appears under **Settings →
SDK keys**. For third-party credentials used inside sandboxes, use **Settings
→ Sandbox tool sign-ins**. [Sandbox tool sign-ins guide](./cli-logins.md)

Approve only a request you started yourself. The exact scopes and limits are
in [authentication planes](./auth-planes.md). A login never holds host access
or webhooks; template authoring, template archiving/retirement/deletion and tool sign-in scopes
require write access and explicit opt-in on the approval page. Your account
holds at most 20 active wssp CLI sessions.

`--server` defaults to the origin of the current login, so `wssp login` alone
renews it. For a server behind a private CA, `--ca-file <path>` saves the CA
path with the login (`WSSP_CA_FILE` overrides it per invocation):

```sh
wssp login --server https://wssp.internal --ca-file /etc/ssl/internal-ca.pem
```

`wssp login --json` prints one JSON line when
the flow starts (`userCode`, `verificationUri`, …) and one with the grant at
the end, whose `warnings` array carries what human mode prints as
`warning: …` on stderr; the key itself is never printed.

If the server rate limits the request or returns HTTP 503 while waiting for
approval, leave the CLI running. It retries even when the HTTP response is
empty or comes from a reverse proxy. It honors `Retry-After` when present and
backs off when the server gives no delay. Text mode prints the reason and wait
on stderr. If another retry cannot fit before the code expires, start a new
login.

Logging in again replaces the saved login; the previous key stays valid until
it expires or you revoke it under **Settings → wssp CLI**. If the approved login cannot be saved,
`wssp login` revokes the new key again and says so. When `WSSP_API_KEY` or
`WSSP_SERVER` is set, `wssp login` warns that commands in that environment
use them instead of the saved login.

## Who am I

```sh
wssp whoami            # the saved login plus GET /v1/key: scopes, live sandboxes, limit, expiry
wssp whoami --offline  # only what is saved here; no network call
```

## Log out and revocation

```sh
wssp logout          # asks, then DELETE /v1/key (the key revokes itself) and removes the saved login
wssp logout --local  # remove the saved login only; the key stays valid
wssp logout --yes    # no question: required with --json or without a terminal (scripts, agents)
```

Before it acts, `logout` names the login, its key, its server and the
directory it is saved in, and asks for confirmation at a terminal. Without a
terminal, or with `--json` (which never asks), it changes nothing unless `--yes` is given (exit 2, naming what it
would revoke). With nothing saved it says so and exits 0 without a request
(`"serverRevocation":"not_logged_in"` with `--json`).

A key the server no longer accepts (401) counts as already revoked and the
login is removed. Any other failure keeps the login so you can retry. If
another `wssp login` saves a new login while the revocation is in flight, the
new login is kept. Only a
CLI-login key may revoke itself; you can also revoke it on the dashboard at any
time, after which every command exits 7.

## Commands that ask first

These commands ask before they act, by the same rule as `logout`: at a
terminal they ask `[y/N]`; `--yes` (`-y`) skips the question; with `--json` or
without a terminal (scripts, agents) they send nothing unless `--yes` is given
(exit 2, naming what they would do): `wssp template archive|retire|delete`,
`wssp credentials definitions archive`, `wssp sandbox destroy` and
`wssp logout`. `wssp sandbox destroy` asks ``destroy sandbox `<id>` and its
disk? [y/N]``; since wssp 1.6 it refuses without `--yes` under `--json` or
without a terminal (in 1.5 it still destroyed there and printed a deprecation
warning), so scripts and agents that destroy sandboxes pass `--yes`.

Not covered, because they are undone by another command or act only inside a
guest: `sandbox stop` (`start`), `sandbox ports close` (`ports expose`),
`sandbox credentials free` (`attach`), `template builds cancel`, and
`sandbox files rm` (guest files, the same authority as `sandbox exec rm`).
Host commands run by the node operator (`wssp host …`) keep their own flows.

## Sandboxes

```sh
wssp sandbox create --template ubuntu --pool my-pool --name build-1 --timeout 2h --wait
wssp sandbox create --template ubuntu:latest --host <host-id> --cpu 2 --memory 4096 --disk 20 --metadata team=ci
wssp sandbox list                       # non-deleted sandboxes, newest first, one page
wssp sandbox list --state STOPPED --state READY --limit 50
wssp sandbox list --cursor <next-cursor>
wssp sandbox get <sandbox-id>
wssp sandbox stop <sandbox-id> --wait
wssp sandbox start <sandbox-id> --wait  # cold reconnect with the remembered lease; waits until READY
wssp sandbox start <sandbox-id> --timeout 4h --wait  # same, with a new lease that later starts reuse
wssp sandbox destroy <sandbox-id> --wait  # asks first at a terminal; --yes in scripts
```

`create` needs a template selector (id, slug or name, `slug:tag`, `template/<id>` or
`revision/<id>`) and exactly one placement target: `--pool` or `--host`, each
an id, slug or name (see [Names and ids](#names-and-ids)).
With `--json`, both modes put the sandbox identifier in `id`. Without
`--wait`, the JSON also includes `sandboxId`, `operationId` and the operation's
`state` (usually `QUEUED`). With `--wait`, the CLI follows the operation and
returns the full sandbox record once its `state` is `READY`; in text mode it
first reports the accepted sandbox ID on stderr. If the wait fails after the
create was accepted (the operation failed, the sandbox reached `ERROR`, or the
server stopped answering), stdout still carries the answer `create` gives
without `--wait` (with `--json`: `id`, `sandboxId`, `operationId`, `state`) and
the error says how to go on: `wssp sandbox get <id>` to inspect it,
`wssp sandbox get <id> --wait` to wait again until it is `READY` (it starts
nothing: a `STOPPING`, `STOPPED` or `OFFLOADED` sandbox ends the wait with the
`wssp sandbox start <id> --wait` to run), or `wssp sandbox destroy <id> --yes`. If
even the accepted operation cannot be read, stdout carries its `operationId`
with a `null` `id`; look for the sandbox among the newest in `wssp sandbox list`
by its name and template. Reads that follow an accepted operation also
retry a failed DNS lookup (a resolver blip) until the wait's deadline; a
first request to a name that does not resolve still fails at once.
`--timeout` is the lease (`30m`, `2h`, `1d`; `0` only where policy
allows no lease). `start` re-arms the lease counted from when the start is
accepted (a create counts from READY where the host supports it): without
`--timeout` it reuses the sandbox's remembered lease (the latest one its
create, a start or a renewal named) and keeps its expiry action; `start --timeout`
sets a new lease, which later starts then reuse. A login with a live sandbox limit that is reached fails with
`sandbox.key_limit_reached` (exit 9). Lists are bounded pages; a further page
prints its `--cursor`. With no `--state`, discovery includes pending, stopped
and failed sandboxes as well as running ones. Use `--state DELETED` to list
retained records of destroyed sandboxes.

Sandbox states are `REQUESTED`, `SCHEDULED`, `PROVISIONING`, `READY`,
`STOPPING`, `STOPPED`, `RECLAIMING`, `DELETED`, `UNREACHABLE`, `RECOVERED`,
`HOST_LOST`, `ERROR`, `WAITING_FOR_CAPACITY` and `OFFLOADED`. The value
`QUEUED` belongs to the operation receipt. After a successful `destroy --wait`,
`sandbox get` reads `DELETED`.

Operation submissions (create, stop, start, destroy, exec, file changes) and
upload reservations and commits are sent with one idempotency key and re-sent
unchanged while the server answers 429, 502, 503 or 504, or the connection times
out, is refused or drops, so a retry never repeats an action. Read polls also
retry 502. Upload chunks retain their existing retries for 429, 503, 504 and
transient connection errors. Each chunk names its byte range, so a replay
rewrites the same bytes. Releasing a failed upload is a single best-effort
call. `sandbox ports expose|set|close|link` and `logout` carry no idempotency
key and are sent once; on 429, 502, 503 or 504 they fail with exit 11. When such an
answer leaves the outcome unknown, check before repeating: `sandbox ports get`
shows the tunnel (a repeated `close` of a tunnel that did close returns the
closed tunnel), and a repeated `link` mints a new link
while an earlier one may stay valid until it expires. TLS and certificate
failures, DNS failures and redirects fail at once. A wait the server asks for
(`retryAfterSeconds` or `Retry-After`) is honored exactly; when it does not fit
the two-minute retry window the answer is returned instead (exit 11). Only the
client's own backoff (1, 2, 4 … 16 s) is capped.

### Commands

```sh
wssp sandbox exec quiet-otter -- uname -a
wssp sandbox exec <sandbox-id> --cwd /home/user/app --env NODE_ENV=test --timeout 10m -- npm test
wssp sandbox exec --detach quiet-otter -- sleep 86400   # requires a lease of at least one day
wssp sandbox operation <operation-id>
wssp sandbox logs <operation-id> --follow
wssp sandbox ps --all quiet-otter
wssp sandbox stop-command <operation-id>
```

Commands that target a sandbox accept an ID or an exact sandbox name. Name
lookup uses the login's sandbox list access. If more than one visible sandbox
matches, the CLI lists the matches and asks for an ID. `sandbox logs` still
takes the operation ID printed by `sandbox exec --detach`. A detached
command defaults to no command timer. It runs until it exits, is stopped,
reaches an explicit `--timeout`, or the sandbox stops (including lease expiry)
or is destroyed. A host reload or update drains running commands up to its quiesce
limit, then stops the rest. An outage also ends the command if it lasts
longer than the host’s `max_carry`.

`sandbox stop-command` requests cancellation and returns the receipt state.
Use `logs --follow` to observe completion. Stopping an already-finished
command succeeds with its recorded state. `sandbox ps --all` pages through
accepted command history, including finished commands. Anyone with
`commands:read` on the sandbox can see the bounded literal argv prefix.
Script bodies, environment and stdin are omitted.
`sandbox ps --all` and `sandbox operation` display recorded `RUNNING`
states as `RUNNING`. With a host-confirmed start time, `DISPATCHED` and
`ACCEPTED` commands also display as `RUNNING`. JSON keeps the recorded
state and reports the host-confirmed start as `runningSince`.

If the server rejects command input and supplies validation details, the CLI
prints the affected field or argument index and the reason. For example,
`argv[2]` identifies the third argument sent to the server. With `--json`,
the validation details are also available in `error.data.issues`. Issue paths
contain schema-declared field names and indexes, with caller-chosen map keys
omitted; reasons never include submitted values. Each inline
argument is limited to 512 UTF-16 code units. For a longer shell script,
upload it with `wssp sandbox files write` and pass its guest path to the shell.

`exec` streams the command's stdout and stderr as they arrive and exits with
the command's own exit code once the operation SUCCEEDED. Ctrl-C requests the
operation's cancellation (waiting at most about 10 seconds) and exits 130,
even while the output is blocked on a pipe nobody reads; a second Ctrl-C exits
at once. While
the command is being started, Ctrl-C stops the retries: no further start is
sent, a receipt still in flight is cancelled, and when an earlier attempt may
have been accepted without an answer, the error names its idempotency key and
`wssp sandbox ps <sandbox-id>` to find it. When stdout closes early
(`wssp sandbox exec … | head -1`), `exec` requests the cancellation too and
exits 141. If wssp itself fails (including an unreadable login or a missing
or invalid CA file), the operation failed or was cancelled, the exit code is
outside 0–255, or the server cannot confirm what happened to the command,
`exec` exits **125** with a typed error. A command can also exit 125 itself
(`sh -c 'exit 125'`), and `exec` passes that through unchanged. The two are
told apart on stderr: a wssp-side 125 always ends with wssp's error message
(with `--json`, the single `{"error":…}` line), while a passed-through 125
adds nothing after the command's own output. The server keeps the first 256 KiB and the last 768 KiB
of a command's output; omitted ranges and truncation are noted on stderr. If
the command is dispatched again, its output restarts (noted on stderr).
The server keeps output until sandbox destruction or eviction at the sandbox's
64 MiB retention limit. A log read of evicted or previously purged output
returns `OUTPUT_EXPIRED`. Foreground exec can still report the exit status
when the output is no longer available.
`exec --json` prints `{operationId, exitCode, stdout, stderr, truncated, gaps,
gapsOmitted, restarts}` at the end instead of streaming, keeping the same first
256 KiB and last 768 KiB of each stream; omitted ranges (`gaps`, the first 256
listed) and restarts are fields there, never stderr notes (`logs --json`
likewise). `logs` reads the retained output of any command; `--follow`
keeps reading until it completes. `logs` and `files read` to stdout exit 141
when stdout closes early.

### Shells

```sh
wssp sandbox shell <sandbox>                  # an interactive login shell
wssp sandbox shell <sandbox> -- htop
wssp sandbox shell <sandbox> --no-tty -- make test
```

`shell` opens a shell, or runs a command, over the connect plane: with a
terminal on stdin and stdout the guest side gets a tty and your terminal is
raw for the session; otherwise stdout and stderr stay separate and stdin is
piped. It needs a login with write access (`sandboxes:connect`; a login saved
before that scope existed exits 8 and asks you to log in again). `<sandbox>` is
an id or a name. It exits with the remote status (128 + N for a death by
signal N) and with 125 when wssp ends the session. See
[shells from the CLI](./connect.md).

### Port forwards

```sh
wssp sandbox forward <sandbox> 5432           # local 127.0.0.1:5432 → the sandbox's port 5432
wssp sandbox forward <sandbox> 8080:0         # a free local port, printed
wssp sandbox forward <sandbox> 5432 --unix ./pg.sock
```

`forward` listens locally and relays every connection to a port on the
sandbox's own loopback over the same connect plane and scope as `shell` (no
host is ever named, and no network path to the sandbox is opened). A loopback
port is reachable by other users of your machine; `--unix` listens on a 0600
socket instead, and `--address` with a non-loopback address warns. Ctrl-C
closes every connection and exits 130; when wssp ends the session it exits
125. See [port forwards](./connect.md#port-forwards).

### ssh

```sh
wssp ssh-config --install     # once; `--yes` for scripts, `--json` for the details
ssh <sandbox>.wssp            # then plain ssh, scp, sftp, rsync, VS Code, Gateway
wssp ssh <sandbox> -- -t htop # or the system ssh without any config
```

`ssh-config` prints the `Host *.wssp` block (its ProxyCommand is the `wssp`
you ran, by its absolute path or the one `PATH` found; run `--install` again
after moving it), and `--install` writes it to `~/.ssh/config.d/wssp` and adds
`Include config.d/wssp` at the top of `~/.ssh/config` after asking, unless
`~/.ssh/config` already starts with that `Include`. `~` is your account's
home directory, which OpenSSH reads; a different `$HOME` is refused. An edit
made to either file while the question is open is never overwritten: wssp
checks both again and asks you to rerun. wssp keeps the previous file as
`~/.ssh/config.wssp-backup-<time>` (or `config.d-wssp.wssp-backup-<time>`)
and names it; delete it when you no longer need it.
No SSH key or password is involved: the ProxyCommand `wssp ssh --stdio` uses
your login, the same scope as `shell`, and serves SSH on its own stdin and
stdout (it never listens). The SSH session is not end-to-end to the guest; the
server and the node see the bytes, as for shells. `--rotate-host-key` replaces
the local host key. See [ssh](./connect.md#ssh), and the
[step-by-step guides](./ssh/README.md) for VS Code, rsync, scp and sftp.

### Pushing working trees and pulling artifacts

```sh
wssp sandbox push <sandbox>                                      # push working tree to ~/<dir-name>
wssp sandbox push <sandbox> ./my-app --to /home/user/app         # custom destination
wssp sandbox push <sandbox> --git exact --to '~/repo'            # full git checkout + git write-tree check
wssp sandbox push <sandbox> --git exact --base origin/main --to '~/repo'
wssp sandbox push <sandbox> ./plain --git none --to '~/plain'    # plain dir honoring .wsspignore
wssp sandbox pull <sandbox> /home/user/app/dist ./dist           # pull directory back safely
wssp sandbox pull <sandbox> /var/tmp/fc-out ./out --exclude check.log --max-size 256M
```

`push` and `pull` stream gzipped POSIX tar archives directly over the
`wssp.connect.v1` channel (the same authenticated channel and `sandboxes:connect`
scope as `shell` and `ssh`, already granted to every `wssp login --access write`,
with no new server authority and no external `ssh` binary required). Because
bytes stream straight into the guest without per-chunk HTTP spooling, pushing a
repository is roughly an order of magnitude faster than `sandbox files write`.

- **Default in a git repository (`--git worktree`):** ships the working tree as
  git sees it (tracked files plus untracked non-ignored files, uncommitted edits
  included, deleted files omitted).
- **`--git exact`:** computes the local working-tree `git write-tree` id using a
  private temporary index and object directory (never modifying your local
  `.git`), ships commit history (`HEAD` by default, or `--base <ref>`) plus the
  delta object pack, creates a real git checkout in a staging directory in the
  guest, verifies in-guest `git write-tree` matches the local tree id (printing
  it and refusing on any mismatch), and swaps it into place atomically.
- **Outside a git repository (or `--git none`):** streams a plain directory tar
  honoring `.wsspignore` files (gitignore-style patterns, negation `!`, directory
  rules `/`, and `**`).
- **Atomic, hardened unpack on `push`:** every push unpacks through a hardened
  extractor into a fresh sibling temporary directory as the guest user (enforcing
  the same safety checks as `pull` — no absolute paths, no `..`, no direct or
  chained symlink escapes, no hard links, devices or FIFOs, setuid/setgid bits
  stripped, and `--max-size`, default `1GiB`) before renaming into `--to`, so an
  interrupted transfer, rejected archive, or tree mismatch never leaves a
  half-written directory behind. Progress is printed on interactive stderr and
  suppressed under `--json` or `-q`.
- **Safe extract on `pull`:** streams into a private local staging directory and
  commits only after the remote command exits 0, the complete gzip stream
  verifies through transport EOF, and every entry passes safety checks (no
  absolute paths, no `..`, no backslashes or Windows drive prefixes, no direct
  or chained symlink escapes across the full destination namespace, no hard
  links, devices or FIFOs, and setuid/setgid bits stripped). Pulling into a new
  or empty directory publishes atomically via rename/exchange; pulling into an
  existing non-empty directory performs a preflighted, descriptor-bounded
  transactional merge (preserving backups if rollback ever fails). Archives
  exceeding `--max-size` (default `1GiB`) abort immediately with exit 9 and
  leave no partial files. A missing guest path exits 3. Read-only logins without
  `sandboxes:connect` exit 8 and point to `wssp sandbox files read` for single
  files.
- **Symlinks on Windows:** `pull` creates symlinks wherever the OS allows it
  (Linux, macOS, and Windows with Developer Mode on or from an elevated
  prompt). A Windows account that may not create symlinks no longer fails the
  pull: the pull's symlinks are left out (once the OS refuses one, none of
  them is created, so no created link points through one that was left out),
  everything else is written, and one warning on stderr lists them
  (`path -> target`, the first 10 and a count). Pass
  `--symlinks copy-target` to write instead the content of the file each link
  resolves to inside the pulled tree; links to directories, to missing files
  or to files only present in the local destination are still left out and
  listed, and the copies count toward `--max-size`. With `--json`, stdout
  carries `symlinks` (created), `copiedSymlinks`, `skippedSymlinkCount` and
  `skippedSymlinks` (the first 100 as `{path, target, reason}` with reason
  `not_permitted`, `target_is_directory` or `target_not_in_pulled_tree`);
  the warning still goes to stderr. Links that leave the pulled directory are
  refused on every OS and in every mode, as before. `push` from Windows with
  `--git worktree` or `--git none` sends NTFS symlinks as symlinks with `/`
  separators (never following them); an absolute link or directory junction
  fails the push as soon as archiving reaches it, and the sandbox keeps its
  previous contents (a push is only published once complete), so replace
  such links with relative ones or leave them out (`.wsspignore`, or
  `.gitignore` for untracked files). `--git exact`
  sends the git tree instead, and its links are checked in the guest as
  before. With git's `core.symlinks=false` (the
  Windows default without that privilege) git checks tracked links out as
  small text files holding the target: `--git worktree` pushes those files as
  they are on disk, while `--git exact` sends the git tree, so the guest
  checkout gets the symlinks git recorded.
- **Guest prerequisites:** `wssp sandbox push` requires `python3` in the guest
  (plus `git` in the guest for `--git exact`). `wssp sandbox pull` requires
  `tar` with gzip (`-z`) support in the guest.

### Files

```sh
wssp sandbox files ls <sandbox-id> /home/user --depth 2
wssp sandbox files stat <sandbox-id> /etc/os-release
wssp sandbox files read <sandbox-id> /var/log/app.log > app.log
wssp sandbox files read <sandbox-id> /home/user/out.tar --output out.tar
wssp sandbox files write <sandbox-id> /home/user/in.tar --from in.tar
wssp sandbox files write <sandbox-id> /home/user/config.json --from -
wssp sandbox files mkdir <sandbox-id> /home/user/data
wssp sandbox files mv <sandbox-id> /home/user/a.txt /home/user/b.txt
wssp sandbox files rm <sandbox-id> /home/user/data --recursive
```

Paths are absolute guest paths. If the response body breaks, `read` can resume
from the next byte of the same capture while its SHA-256 ETag matches. With
`--output`, it publishes the file after verifying the complete download.
`write` retries unacknowledged chunks in the same upload (at most 1 GiB) and
commits it by SHA-256. A source such as `--from -`, a FIFO,
`/dev/stdin` or `<(cmd)` is read into a private temporary file first so the
length is known. An upload reservation whose chunk size is not the contract's
1 MiB is refused before any byte is sent. `read --output` creates the file with the usual mode (0666
less the umask).

### Preview tunnels

Declare ports when you create a sandbox or add them once a workload is running.
See [preview tunnels](./tunnels.md) for node requirements.

```sh
wssp sandbox create --template <template> --pool <pool> --port 3000 --port 8080 --wait
wssp sandbox ports set <running-sandbox-id> --add 3000
wssp sandbox ports get <sandbox-id>
wssp sandbox ports expose <sandbox-id> 3000 8080
wssp sandbox ports set <sandbox-id> --add 5173 --remove 8080
wssp sandbox ports link <sandbox-id> 3000 --ttl 300
wssp sandbox ports close <sandbox-id>
```

`link` prints a short-lived access URL (single use unless `--multi-use`). Treat
it as a secret.

## Pools and hosts

```sh
wssp pool list                    # pools you own or that are shared with you
wssp pool get flycockpit          # one pool: owner, members, share limits
wssp host list                    # your hosts on the server: status, draining, egress guard
wssp host get halo-1              # one host: capacity, egress and guest-sudo policy, guard
```

These read the server through your user login (`pools:read`, `hosts:read`;
every login has them). `wssp host list` and `wssp host get` work on every platform and need no
enrollment. The other `wssp host` commands act on this machine as a host (see
the [hosts guide](./hosts.md)). A host whose guard column is not `ok` cannot
start sandboxes or template builds until its egress guard is healthy again.
`ok` requires a healthy guard and an active lease; an expired lease displays
`lease expired`.

## Names and ids

Every `--pool`, `--host` and `--template` flag, and the argument of `pool get`,
`host get` and `template get`, takes an id, a slug or a name. The CLI looks
the value up in your pools, hosts or templates through the list endpoints and
sends the id to the server:

1. an exact id wins;
2. otherwise an exact slug;
3. otherwise a name (label), ignoring case.

The first rule with any match decides. If it matches more than one, for
example your pool and a shared pool that both use the slug `flycockpit`, the
command lists the matches and exits 10; pass the id instead. If nothing
matches it exits 3 and names the list command to run. Archived templates match
only by id. `--template` values in the server's selector syntax (`slug:tag`,
`template/<id>`, `revision/<id>`) are sent as they are. The lookup reads at
most 100 pages of 100. If discovery returns HTTP 403, the CLI passes your
value through as an id (or leaves a bare sandbox `--template` selector unchanged
for the server to resolve). Other lookup failures still stop the command.

## Templates

```sh
wssp template list
wssp template list --archived --json
wssp template get ubuntu-26-04    # the template and its revisions (id, slug or name)
wssp template builds              # template builds, newest first
wssp template builds --template ubuntu-26-04 --state FAILED
wssp template builds get <build-id>          # state, phase, target, steps, failure
wssp template builds get <build-id> --wait   # follow it until it finishes
```

Use `wssp template list --archived` to see only archived templates. Keep
`--archived` when passing a returned cursor to the next page. The regular
list includes active and archived templates (deleted templates are hidden). To
archive a template or retire a revision from the CLI, log in with
`wssp login --access write --templates-retire` (or use an SDK key holding
`templates:retire`) and run `wssp template archive|retire`; or use **More
actions → Archive** on its dashboard page or MCP's `template_retire` with
`templates:write` and `setup:write`. Archiving releases every unreferenced
managed copy on connected hosts. To permanently delete an archived template once
nothing references any of its revisions, use `wssp template delete` (needs
`templates:retire`, the `--templates-retire` opt-in), **Delete** on its archived
card in the dashboard, `DELETE /v1/templates/{id}` (`client.templates.delete(id)`,
`templates:retire`), or
MCP's `template_delete` with `templates:write`, `setup:write`, and
`confirm: "DELETE"`.

`template builds` (also `template build`) needs `templates:read`, which
every login has, or `templates:build`. It shows each build's state and phase,
the pool or host the build was placed through, and, when it failed, its
`errorCode` and typed `errorDetail`. For example,
`build_placement_failed (guest_network_unavailable)` means the builder host's
egress guard could not give the build VM a network: check `wssp host get
<host>`. `--wait` long-polls until the build is SUCCEEDED, FAILED or CANCELLED,
printing each state change, and exits non-zero if it ends FAILED or CANCELLED. Build
step output (`/v1/template-builds/{id}/logs`) still needs `templates:build`.

### Creating, building and capturing templates

```sh
wssp template create --community ubuntu-26.04 --pool my-pool --wait
wssp template builds start --template my-base --dockerfile Dockerfile --pool my-pool --wait
wssp template builds start --template my-base --recipe recipe.json --host halo-1 --build-arg VERSION=2
wssp template builds logs <build-id>                    # the build's steps
wssp template builds logs <build-id> --step 1 --follow  # one step's output, live
wssp template builds cancel <build-id>
wssp sandbox capture <sandbox-id> --new-template my-tools --label "My tools" --cpu 4 --memory 8 --wait
wssp sandbox capture <sandbox-id> --template my-tools --wait   # a new revision of your template
```

These need `templates:write` and `templates:build` (capture: `templates:write`
and `sandboxes:manage`). Run `wssp login --access write --templates` and tick
**Also create, build and capture templates** on the approval page, or use an SDK
key with those scopes (see [CI and scripts](#ci-and-scripts)). Without them the
command fails with exit 8 and says so.

- `template create --community` creates your wssp-managed template for a
  tested community image and starts its first build on the pool or host you
  name. Running it again returns the same template and its active build.
- `builds start` takes a Dockerfile (the supported subset, at most 64 KiB) or
  a recipe JSON file. `--template` names an existing template (id, slug or
  name) or, when nothing matches, a new slug, which the server creates.
  Builds with `COPY` need a build context, which the CLI does not upload yet:
  the CLI cancels a build it just started that waits for one (never a joined
  build) and points to the SDK or the dashboard.
  An identical earlier build is reused (`cacheHit`) unless you pass
  `--no-cache`. A running identical build is joined.
  With `--wait`, text mode reports the accepted build ID before polling.
  Temporary connection failures and retryable HTTP responses are retried
  within a two-minute window for each read. To resume following an accepted
  build, use `wssp template builds get <build-id> --wait`.
- `builds logs` without `--step` lists the steps; with `--step` it prints that
  step's output and, with `--follow`, keeps reading until the step or the
  build ends.
- `sandbox capture` turns the sandbox into a revision of a template you own
  (`--template`) or into a new private template (`--new-template`, revision 1
  tagged `latest`). A sandbox started from a community template must use one
  of the two: community templates only take wssp-managed builds. `--cpu`
  sets the default vCPU count and `--memory` sets the default RAM in GiB.
  Omitted fields inherit from the source revision. See
  [Capture](../operations/templates.md#capture) for disk shrinking and scrubbing.

### Archiving templates and retiring revisions

```sh
wssp template archive my-tools --yes
wssp template retire my-tools 2 --yes
wssp template retire my-tools 2 --move-tag latest=3 --drop-tag old --yes
wssp template tag set my-tools latest 3
wssp template tag rm my-tools old --yes
wssp template delete <template-id> --yes
```

`archive` and `retire` need `templates:retire` (opt in via `wssp login --access
write --templates-retire` and tick **Also archive, retire and permanently
delete templates** on the approval page, or mint a Custom SDK key with
`templates:retire`); they resolve the template to its logical ID, require
confirmation (or `--yes` in scripts and `--json` mode), and send an idempotent
request. `wssp template delete` permanently deletes an archived template once
nothing references any of its revisions (`DELETE /v1/templates/{id}`). It needs
`templates:retire` too (`templates:write` alone never deletes), asks for
confirmation the same way, and refuses cleanly on a
server too old to delete templates.

A tag never stays on a retired revision. Move each tag with `--move-tag TAG=REV`
or remove it with `--drop-tag TAG`; both flags can be repeated. Moving a tag
requires `templates:write` as well as `templates:retire`. Use `template tag set`
to point a tag at a live revision, and `template tag rm` to remove it. Creates
using a removed tag fail until it is set again. These tag operations require a
server advertising `templates.tags`. For archived templates, retirement can only
remove tags. On community templates, tag destinations must be eligible build
revisions. Removing a tag that is absent or not visible to the login returns a
not-found error. A revision with more than 32 tags must first have some removed
with `wssp template tag rm <template> <tag>`. A destination can hold at most
32 tags, including tags moved to it during retirement.

### Tool sign-ins (credentials)

```sh
wssp credentials definitions list
wssp credentials definitions get <definition-id>
wssp credentials definitions add definition.json
wssp credentials definitions archive <definition-id>  # asks first; --yes in scripts
wssp credentials list
wssp credentials get <login>
wssp sandbox create --template ubuntu-26-04 --pool my-pool --credential <login> --wait
wssp sandbox credentials attach <sandbox-id> --credential <login> --wait
wssp sandbox credentials free <sandbox-id> --credential <login> --wait
```

Attach and free also accept the login as a positional argument after the sandbox ID.

Opt in separately with `wssp login --access write --credentials read,write --credentials use:<login>[,<login>…]` (or `--credentials use:all`, never preselected on the approval page):

- `credentials:read` lists and inspects login definitions and saved tool
  sign-ins (metadata only; values are never returned, printed or logged).
- `credentials:write` validates a login definition file locally before uploading
  (`wssp credentials definitions add`) and archives definition versions.
- `credentials:use` attaches logins at `wssp sandbox create --credential <login>`
  and attaches or frees them on existing sandboxes (`wssp sandbox credentials
  attach|free`). Values stay write-only; see
  [Sandbox tool sign-ins](./cli-logins.md).

## JSON output

Every user command takes `--json`: stdout carries one JSON document, the
server's typed DTO where one exists. On failure stdout stays empty (except
`sandbox create --wait` after the create was accepted, which still prints the
accepted sandbox; see [Sandboxes](#sandboxes)) and stderr carries exactly one
line:

```text
{"error":{"code":"sandbox.key_limit_reached","status":409,"message":"`sandbox.key_limit_reached`: This key's live sandbox limit is reached.","data":{"maxLiveSandboxes":3,"liveSandboxes":3}}}
```

`code` is the server's error code (or, for a local failure, a stable name such
as `not_logged_in`), `status` the HTTP status or `null`. A usage error
(`"code":"usage"`, exit 2) carries everything clap would print in text mode on
that one line: the message, each missing argument, any tip and the usage, for
example `the following required arguments were not provided: --pool <ID>;
usage: wssp sandbox create --template <SEL> <--pool <ID>|--host <ID>>`. The exit code is the
contract; human error messages also name the server code.

User commands write no logs to stderr by default, only errors; `-v` adds debug
logs (for example which CA file was loaded). `wssp host …` commands keep their
operator logs at info.

## Exit codes

| Code | Meaning                                                                                                                                                                   |
| ---- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0    | success                                                                                                                                                                   |
| 1    | other failure (transport, an operation that failed, a server error)                                                                                                       |
| 2    | usage error, or the server refused the request as invalid (400, 413, 415)                                                                                                 |
| 3    | not found (404); also a pool outside the login's pools: the server answers 404, so a login cannot learn which pools exist                                                 |
| 7    | not logged in, or the server refused the key (401)                                                                                                                        |
| 8    | forbidden: the login's scopes do not allow it (403)                                                                                                                       |
| 9    | a limit was reached: `sandbox.key_limit_reached`, a quota, `sandbox.capacity_queue_full`, or `sandbox pull --max-size`                                                    |
| 10   | any other conflict (409)                                                                                                                                                  |
| 11   | retryable: the server answered 429, 502, 503 or 504                                                                                                                       |
| 125  | `sandbox exec`/`shell`/`forward` and `ssh --stdio` only: wssp failed or ended the session, or the outcome is unknown (or the command exited 125)                          |
| 130  | `sandbox exec` interrupted with Ctrl-C (cancellation requested); `sandbox shell` without a tty: a second Ctrl-C closed the channel; `sandbox forward` stopped with Ctrl-C |
| 141  | stdout closed early: `sandbox exec` (cancellation requested), `logs`, `files read`                                                                                        |

Codes 4–6 belong to host commands; see the [CLI README](../../apps/cli/README.md#exit-codes).

## CI and scripts

Set both variables instead of logging in; together they win over a saved
login:

```sh
export WSSP_SERVER=https://wssp.example.com
export WSSP_API_KEY=wssp_sdk_...   # an SDK key from the dashboard, kept in your CI secret store
wssp sandbox list --json
```

Only one of the two is a usage error (exit 2). `wssp logout` acts on the saved
login only and never revokes an environment key; in a script it needs `--yes`.

## Platform notes

On macOS, config and state use `~/Library/Application Support/wssp`; the CLI
does not use Keychain. SSH uses the system OpenSSH client.

On Windows, credentials live under `%LOCALAPPDATA%\wssp` with your profile's
permissions, and config under `%APPDATA%\wssp`. SSH uses `ssh.exe`, the
built-in OpenSSH client; enable **OpenSSH Client** in Settings > System >
Optional features if it is missing. The SSH config installer writes
`%USERPROFILE%\.ssh\config.d\wssp` and adds `Include config.d/wssp` to
`%USERPROFILE%\.ssh\config`, backing up a replaced file.

Unix socket forwarding (`wssp sandbox forward --unix`) is unavailable on
Windows; use TCP ports. `wssp sandbox shell` runs without a terminal on
Windows, as with `--no-tty`, and says so; use `wssp ssh <sandbox>` for an
interactive terminal.

## State on disk

| What                   | Where (Linux)                                                |
| ---------------------- | ------------------------------------------------------------ |
| user login             | `~/.local/share/wssp/user/login.json` (0600, directory 0700) |
| host device credential | `~/.local/share/wssp/device-auth.json`                       |
| host configuration     | `~/.config/wssp/config.toml`                                 |
| ssh host key           | `~/.local/share/wssp/user/ssh/host_key` and `known_hosts`    |

The user login directory follows the order in
[Log the CLI in](#log-the-cli-in). `WSSP_USER_DIR` moves it; it may not be, contain or lie
inside the host data or config directory (exit 2). The default
`<data dir>/user` must be a real directory, not a symlink: one that resolves
anywhere else inside, onto or above the host directories is refused the same
way. A missing directory is
created owner-only; an existing one is used as it is, never chmodded, and
refused while group or other writable; saving a login into it keeps its mode. `WSSP_DATA_DIR` and
`WSSP_CONFIG_DIR` move the data and config directories. User commands never
read `config.toml` or the host credential, and host commands never read the
user login.

## Logins on host machines

On an enrolled host, `wssp login` warns before it starts (with `--json`, the
warning is in the `warnings` array of the success object instead, and a
failure prints only its JSON error line): host commands that
agents run on that machine (`hosts:execute`, `hosts:files`, once a person
enabled them at the node) run as the daemon user and could read a login saved
by that user. Prefer logging in on a machine that is not a host, or choose read
access and a short expiry. Host commands started for agents never inherit
`WSSP_API_KEY` or `WSSP_SERVER` from the daemon's environment.
