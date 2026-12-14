# `wssp` command reference

This reference is generated from the clap definitions in `apps/cli/src/cli.rs`
and `apps/cli/src/commands/`, the same definitions that render `wssp --help`.
`cargo test -p wssp --test cli_reference` fails when it drifts; regenerate it
with `WSSP_BLESS_CLI_REFERENCE=1 cargo test -p wssp --test cli_reference`.
The same test checks every `wssp …` invocation written in the repository docs
against these commands and flags.

For behavior (enrollment, state directory, signals, drain semantics), see the
[CLI README](../README.md) and the [host operations guide](../../../docs/guide/hosts.md).
For `wssp sandbox shell`, `forward`, `wssp ssh` and `wssp ssh-config`, see
[shells, port forwards and ssh](../../../docs/guide/connect.md) and the
[ssh, VS Code, rsync and sftp guides](../../../docs/guide/ssh/README.md).

Capacity is local to the host. Flags override TOML independently; automatic
vCPU capacity is detected threads × 2 and RAM includes each VM's host overhead.
No capacity flags are required by the systemd service example.

Storage lists are TOML-only; an explicit list replaces profile-root selection:

```toml
sandbox_vcpu_budget = 64
sandbox_memory_mib = 95232
max_sandbox_cpu_count = 32

[[storage_pools]]
name = "default"
capacity_gib = 96
draining = false
```

Without a list, `wssp host run` inspects the audited profile-root pool and creates the
project-owned `wssp-pool-marker` filesystem volume once. Restore the original
marker/backing storage after identity failure; the daemon never repairs or deletes
it automatically. Implicit caps use free space, measured charged-root usage,
headroom and a persisted ceiling that can only fall. Only explicit TOML can raise
a cap. Pool drain blocks new roots; retained roots keep their pool and size.
`wssp host config show --json` is read-only and reports partial inspection when Incus or
original journal evidence is unavailable. Restart/reconnect to apply changes.

The daemon journal is version 1. The daemon refuses a journal with any other
version, or journal state without a version marker: retire its allocations with
the daemon that wrote it, preserve that journal, then use a fresh private
directory. Never delete or convert a journal to make active or unknown roots
launchable.

<!-- BEGIN GENERATED: WSSP_BLESS_CLI_REFERENCE=1 cargo test -p wssp --test cli_reference -->

### Global options

Accepted by every command, before or after the subcommand.

| Argument | Description | Notes |
| --- | --- | --- |
| `--log-format <LOG_FORMAT>` | How to format log output. `text` is human-friendly; `json` is for machines (pipe into `jq`, ship to a log collector, etc.) | default `text`; one of `text`, `json` |
| `-v`, `--verbose` (repeatable) | Increase log verbosity (-v = debug, -vv = trace). Overridden by the `WSSP_LOG` / `RUST_LOG` env var if set |  |
| `-q`, `--quiet` | Silence all logs except errors |  |

### `wssp login`

Log in to a wssp server as yourself (device flow; the browser chooses what this login may do).

```text
wssp login [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--server <URL>` | Server origin, e.g. `https://wssp.example.com` (default: the origin of the current login) |  |
| `--ca-file <PATH>` | Add PEM CA certificates to webpki roots for this server (saved with the login; `WSSP_CA_FILE` overrides) |  |
| `--access <ACCESS>` | Request read or write access | one of `read`, `write` |
| `--templates` | Request template creation, builds and capture (requires --access write) |  |
| `--templates-retire` | Request archiving, retiring and permanently deleting templates (requires --access write) |  |
| `--credentials <SPEC>` | Request tool sign-in scopes: `read`, `write`, `use:<login>[,<login>…]`, or `use:all` (repeatable; requires --access write) |  |
| `--pools <REF>` | Request up to 50 distinct pool IDs or slugs, separated by commas |  |
| `--own-only` | Request access only to sandboxes created by this login |  |
| `--limit <N>` | Request a live sandbox limit (1 to 1000) |  |
| `--expires <DAYS>` | Request an expiry in days (1, 7, 30, or 90) |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp logout`

Revoke this machine's user login on the server and remove it here.

```text
wssp logout [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--local` | Only remove the saved login; do not revoke its key on the server |  |
| `-y`, `--yes` | Log out without asking; required with `--json` or when stdin is not a terminal |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp whoami`

Show the user login of this machine and what its key may do.

```text
wssp whoami [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--offline` | Show only the saved login; make no network call |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp sandbox`

Create, inspect, run commands in and manage sandboxes through the `/v1` API.

```text
wssp sandbox [OPTIONS] <COMMAND>
```

No command-specific options.

### `wssp sandbox create`

Create a sandbox from a template on a pool or one of your hosts.

```text
wssp sandbox create [OPTIONS] --template <SEL>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--template <SEL>` | Template id, slug or name, `slug:tag`, `template/<id>` or `revision/<id>` | required |
| `--pool <ID>` | Pool id, slug or name; place the sandbox through this pool |  |
| `--host <ID>` | Host id, slug or name; place the sandbox on this host (one of yours) |  |
| `--name <N>` | Sandbox name (default: a generated adjective-noun name) |  |
| `--timeout <DUR>` | Lease, e.g. `30m`, `2h`, `1d` (`0`: no lease timer where policy allows it; default 5m) |  |
| `--cpu <N>` | vCPUs (default: the template revision's) |  |
| `--memory <MiB>` | Guest memory in MiB (default: the template revision's) |  |
| `--disk <GiB>` | Root disk in GiB (default: the template revision's) |  |
| `--port <N>` | Declare a preview-tunnel port at create (repeatable, up to 8) |  |
| `--nested-virt <NESTED_VIRT>` | Expose nested KVM (requires an opted-in host); omitted uses the API default | one of `true`, `false` |
| `--no-nested-virt` | Explicitly disable nested virtualization |  |
| `--metadata <K=V>` | Metadata label `key=value` (repeatable) |  |
| `--credential <LOGIN>` | Saved tool sign-in id or name to attach on create (repeatable, up to 8; requires `credentials:use`) |  |
| `--wait` | Wait until the sandbox is READY (or fails) |  |
| `--json` | Emit JSON with the sandbox id in both modes; --wait includes the full sandbox |  |

### `wssp sandbox capture`

Capture a sandbox into an existing or new private template.

```text
wssp sandbox capture [OPTIONS] <--template <T>|--new-template <SLUG>> <ID>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<ID>` | Sandbox id or exact name | required |
| `--template <T>` | Existing template id, slug or name |  |
| `--new-template <SLUG>` | Create a private template with this slug; choose --template or --new-template |  |
| `--label <LABEL>` | New template label (default: the slug) |  |
| `--scrub <GUEST_PATH>` | Extra absolute guest path to scrub (repeatable) |  |
| `--default-disk <GiB>` | Revision default disk in GiB |  |
| `--cpu <VCPU>` | Revision default vCPU count (otherwise inherit from the source revision) |  |
| `--memory <GiB>` | Revision default RAM in GiB (0.5 to 64, in 0.25 GiB steps) |  |
| `--wait` | Wait for capture to finish and print the resulting revision |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp sandbox list`

List sandboxes (all non-deleted states by default, newest first).

```text
wssp sandbox list [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--state <S>` | Only sandboxes in this state (repeatable), e.g. `--state STOPPED` or `--state DELETED` |  |
| `--limit <N>` | Page size, 1–100 (default 20) |  |
| `--cursor <C>` | Continue after a previous page (`nextCursor`) |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp sandbox get`

Show one sandbox.

```text
wssp sandbox get [OPTIONS] <ID>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<ID>` | Sandbox id or exact name | required |
| `--wait` | Wait until the sandbox is READY (or will not become READY), e.g. to resume an interrupted `sandbox create --wait` |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp sandbox operation`

Inspect an accepted sandbox operation by its operation ID.

Commands show the host-confirmed runningSince time. With that time set, DISPATCHED and ACCEPTED commands display as RUNNING. --json preserves the recorded state. The time stays available after the command ends.

```text
wssp sandbox operation [OPTIONS] <ID>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<ID>` |  | required |
| `--json` |  |  |

### `wssp sandbox exec`

Waits for the command to finish, streams its output, and exits with its exit code. WSSP failures have their own exit codes.

With --detach, prints the command operation ID and returns. The command runs until it exits, is stopped, hits an explicit --timeout, or the sandbox stops (including lease expiry) or is destroyed. A host reload or update drains running commands up to its quiesce limit, then stops the rest. An outage also ends the command if it lasts longer than the host’s max_carry.

The day-long example requires an eligible sandbox lease long enough to cover the job.

Examples

    wssp sandbox exec my-sandbox -- echo ready
    wssp sandbox exec --detach my-sandbox -- sleep 86400
    wssp sandbox logs --follow OPERATION_ID
    wssp sandbox ps --all my-sandbox
    wssp sandbox stop-command OPERATION_ID

```text
wssp sandbox exec [OPTIONS] <ID> -- <ARGV>...
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<ID>` | Sandbox id or name | required |
| `--timeout <DUR>` | Command timeout, e.g. `90s` or `1d`. Defaults to 2m in the foreground and 0 when detached. Use 0 to disable the command timer |  |
| `--cwd <P>` | Working directory in the guest (absolute) |  |
| `--env <K=V>` | Environment variable `KEY=VALUE` for the command (repeatable) |  |
| `--detach` | Start the command and print its operation id without waiting |  |
| `--json` | Print the exit code and captured output as JSON (outputAvailable is false when output expired) |  |
| `<ARGV>` | The command and its arguments, after `--` | required |

### `wssp sandbox shell`

Open a shell in a sandbox, or run a command there interactively; exits with the remote status.

```text
wssp sandbox shell [OPTIONS] <SANDBOX> [-- <ARGV>...]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<SANDBOX>` | Sandbox id or name | required |
| `--cwd <PATH>` | Working directory in the guest (absolute; default: the guest user's home) |  |
| `--env <K=V>` | `TERM`, `COLORTERM`, `LANG` or `LC_*` for the remote side, `KEY=VALUE` (repeatable) |  |
| `-T`, `--no-tty` | Never allocate a tty: separate stdout and stderr, piped stdin (the default when stdin or stdout is not a terminal) |  |
| `--json` | Report a failure as one JSON line on stderr (the session itself is raw bytes) |  |
| `<ARGV>` | The command and its arguments, after `--` (default: a login shell) |  |

### `wssp sandbox forward`

Forward local ports (or a local Unix socket) to ports on a sandbox's loopback.

```text
wssp sandbox forward [OPTIONS] <SANDBOX> <PORTS>...
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<SANDBOX>` | Sandbox id or name | required |
| `<PORTS>` | `<guestPort>[:<localPort>]` (repeatable; the local port defaults to the guest port, `0` picks a free one) | required |
| `--address <ADDR>` | Local address to listen on (an IP address; default `127.0.0.1`; anything but loopback warns) |  |
| `--unix <PATH>` | Listen on a Unix socket at PATH (mode 0600) instead of a TCP port; one guest port only |  |
| `--json` | Print the listening addresses as JSON lines; report a failure as one JSON line on stderr |  |

### `wssp sandbox ps`

List running commands or page through command history with --all.

History includes literal command arguments. Anyone with commands:read on the sandbox can see them. STARTED shows the host-confirmed start time. With a start time, DISPATCHED and ACCEPTED commands display as RUNNING. ENDED shows when the outcome was first recorded. --json uses runningSince for the start time and preserves the recorded state.

```text
wssp sandbox ps [OPTIONS] <ID>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<ID>` | Sandbox id or exact name | required |
| `--all` | List accepted commands, including queued and finished commands, newest first |  |
| `--limit <N>` | Page size, 1–100 |  |
| `--cursor <C>` | Continue after a previous page (`nextCursor`) |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp sandbox logs`

Print a command's retained output by operation id.

Use --follow to keep reading until completion. If the output has expired, the command exits with an error. Inspect the operation for its status.

```text
wssp sandbox logs [OPTIONS] <OPERATION_ID>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<OPERATION_ID>` | Operation id of the command (`wssp sandbox exec --detach` prints it) | required |
| `--follow` | Keep reading until the command completes |  |
| `--json` | Print `{operationId, state, exitCode, complete, stdout, stderr, truncated, gaps, restarts}` instead of streaming |  |

### `wssp sandbox stop-command`

Request cancellation of a sandbox command by operation ID.

Returns when the request is accepted. Use logs --follow to observe completion and read retained output. A finished command is a successful no-op.

```text
wssp sandbox stop-command [OPTIONS] <OPERATION_ID>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<OPERATION_ID>` | Operation ID of the command (`wssp sandbox exec --detach` prints it) | required |
| `--json` | Emit the cancellation receipt as JSON |  |

### `wssp sandbox stop`

Stop a sandbox (its disk is kept).

```text
wssp sandbox stop [OPTIONS] <ID>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<ID>` | Sandbox id or exact name | required |
| `--wait` | Wait until the operation finishes (and, for `start`, the sandbox is READY) |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp sandbox start`

Start a stopped sandbox again (cold reconnect).

```text
wssp sandbox start [OPTIONS] <ID>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<ID>` | Sandbox id or exact name | required |
| `--wait` | Wait until the operation finishes (and, for `start`, the sandbox is READY) |  |
| `--json` | Emit JSON instead of human-readable text |  |
| `--timeout <DUR>` | New lease, counted from when the start is accepted: `30m`, `2h`, `1d` (`0`: no lease timer where policy allows it). Later starts reuse it. Default: the sandbox's remembered lease (the latest one its create, a start or a renewal set) |  |

### `wssp sandbox resize`

Resize a sandbox's vCPU or memory (stops if running, then cold-starts).

```text
wssp sandbox resize [OPTIONS] <ID>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<ID>` | Sandbox id or exact name | required |
| `--cpu <N>` | Target vCPU count (1–32) |  |
| `--memory <MiB>` | Target memory in MiB (512–65536 in 256 MiB steps) |  |
| `--timeout <DUR>` | New lease, counted from when the resize start is accepted: `30m`, `2h`, `1d` (`0`: no lease timer where policy allows it) |  |
| `--use-any-host` | Offload and restore onto any eligible host if the current host lacks capacity |  |
| `--wait` | Wait until the operation finishes and the sandbox is READY again |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp sandbox destroy`

Destroy a sandbox and its disk.

```text
wssp sandbox destroy [OPTIONS] <ID>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<ID>` | Sandbox id or exact name | required |
| `--wait` | Wait until the operation finishes (and, for `start`, the sandbox is READY) |  |
| `--json` | Emit JSON instead of human-readable text |  |
| `-y`, `--yes` | Destroy without asking. Required with `--json` or without a terminal (else exit 2, nothing sent); a terminal is asked first |  |

### `wssp sandbox files`

Guest files: list, stat, read, write, mkdir, move and remove.

```text
wssp sandbox files [OPTIONS] <COMMAND>
```

No command-specific options.

### `wssp sandbox files ls`

List a directory.

```text
wssp sandbox files ls [OPTIONS] <ID> <PATH>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<ID>` | Sandbox id or name | required |
| `<PATH>` | Absolute guest directory path | required |
| `--depth <N>` | Levels to list below the directory, 1–8 |  |
| `--limit <N>` | Page size, 1–100 (default 100) |  |
| `--cursor <C>` | Continue after a previous page (`nextCursor`) |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp sandbox files stat`

Show one entry's metadata.

```text
wssp sandbox files stat [OPTIONS] <ID> <PATH>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<ID>` | Sandbox id or name | required |
| `<PATH>` | Absolute guest path | required |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp sandbox files read`

Print a file's bytes (or save them with `--output`).

```text
wssp sandbox files read [OPTIONS] <ID> <PATH>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<ID>` | Sandbox id or name | required |
| `<PATH>` | Absolute guest file path | required |
| `-o`, `--output <FILE>` | Write the bytes to this local file instead of stdout |  |
| `--json` | With `--output`: print `{path, bytes, sha256}` as JSON |  |

### `wssp sandbox files write`

Replace a file with the bytes of a local file or stdin.

```text
wssp sandbox files write [OPTIONS] --from <FILE|-> <ID> <PATH>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<ID>` | Sandbox id or name | required |
| `<PATH>` | Absolute guest file path | required |
| `--from <FILE|->` | Local file to upload, or `-` for stdin | required |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp sandbox files mkdir`

Create a directory.

```text
wssp sandbox files mkdir [OPTIONS] <ID> <PATH>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<ID>` | Sandbox id or name | required |
| `<PATH>` | Absolute guest path | required |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp sandbox files mv`

Move or rename an entry.

```text
wssp sandbox files mv [OPTIONS] <ID> <PATH> <DEST>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<ID>` | Sandbox id or name | required |
| `<PATH>` | Absolute guest source path | required |
| `<DEST>` | Absolute guest destination path | required |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp sandbox files rm`

Remove an entry.

```text
wssp sandbox files rm [OPTIONS] <ID> <PATH>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<ID>` | Sandbox id or name | required |
| `<PATH>` | Absolute guest path | required |
| `-r`, `--recursive` | Remove a directory and everything in it |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp sandbox push`

Push a local working tree (or git checkout) into a sandbox.

```text
wssp sandbox push [OPTIONS] <SANDBOX> [LOCAL-DIR]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<SANDBOX>` | Sandbox id or exact name | required |
| `<LOCAL-DIR>` | Local directory to push (default: current directory) |  |
| `--to <GUEST-DIR>` | Destination directory in the guest (absolute `/…` or `~/…`; default: `~/<local-dir-name>`) |  |
| `--git <MODE>` | Git handling: `worktree` (default in a git repo), `exact` (full git checkout with `git write-tree` verification), or `none` (plain directory honoring `.wsspignore`, default outside git) | one of `exact`, `worktree`, `none` |
| `--base <REF>` | With `--git exact`: base ref whose history is bundled (e.g. `origin/main`; default: `HEAD`) |  |
| `--max-size <SIZE>` | Maximum uncompressed archive size accepted by the guest unpacker (e.g. `100M`, `2GiB`, or bytes; default `1GiB`) |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp sandbox pull`

Pull a guest file or directory back as a verified tar stream.

```text
wssp sandbox pull [OPTIONS] <SANDBOX> <GUEST-PATH> [LOCAL-DIR]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<SANDBOX>` | Sandbox id or exact name | required |
| `<GUEST-PATH>` | Guest file or directory path to pull (absolute `/…` or `~/…`) | required |
| `<LOCAL-DIR>` | Local destination directory (default: current directory) |  |
| `--max-size <SIZE>` | Maximum extracted byte size (e.g. `100M`, `2GiB`, or bytes; default `1GiB`) |  |
| `--exclude <PATTERN>` | Exclude paths matching PATTERN while archiving in the guest (repeatable) |  |
| `--symlinks <MODE>` | What to do with a symlink this OS account may not create (Windows without Developer Mode or admin rights): `skip` (default; listed in one warning) or `copy-target` (write the content of the file it points to inside the pulled tree). Symlinks are created wherever the OS allows; links leaving the pulled directory are always refused | default `skip`; one of `skip`, `copy-target` |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp sandbox ports`

Preview tunnel ports: show, expose, change, close and link.

```text
wssp sandbox ports [OPTIONS] <COMMAND>
```

No command-specific options.

### `wssp sandbox ports get`

Show the tunnel: exposed ports, state and preview URLs.

```text
wssp sandbox ports get [OPTIONS] <ID>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<ID>` | Sandbox id or exact name | required |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp sandbox ports expose`

Expose declared ports through the tunnel (default: every declared port).

```text
wssp sandbox ports expose [OPTIONS] <ID> [PORT]...
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<ID>` | Sandbox id or exact name | required |
| `<PORT>` | Declared ports to expose (default: all of them) |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp sandbox ports set`

Declare or remove preview ports. Adding the first port enables tunnels on a running sandbox.

```text
wssp sandbox ports set [OPTIONS] <--add <PORT>|--remove <PORT>> <ID>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<ID>` | Sandbox id or exact name | required |
| `--add <PORT>` | Port to declare (repeatable) |  |
| `--remove <PORT>` | Port to stop declaring (repeatable); removing an exposed port replaces the tunnel |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp sandbox ports close`

Close the tunnel; every link to it stops working.

```text
wssp sandbox ports close [OPTIONS] <ID>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<ID>` | Sandbox id or exact name | required |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp sandbox ports link`

Mint a short-lived access link to one exposed port and print it.

```text
wssp sandbox ports link [OPTIONS] <ID> <PORT>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<ID>` | Sandbox id or exact name | required |
| `<PORT>` | The exposed port the link opens | required |
| `--ttl <S>` | Seconds the link can be redeemed, 30–3600 (default 60) |  |
| `--multi-use` | Let the link be opened more than once |  |
| `--session-ttl <S>` | Seconds the browser session it grants lasts, 60–86400 (default 3600) |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp sandbox credentials`

Attach or free saved tool sign-ins on a sandbox.

```text
wssp sandbox credentials [OPTIONS] <COMMAND>
```

No command-specific options.

### `wssp sandbox credentials attach`

Attach a saved tool sign-in to a sandbox (requires `credentials:use` and `sandboxes:manage`).

```text
wssp sandbox credentials attach [OPTIONS] <ID> [LOGIN]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<ID>` | Sandbox id or exact name | required |
| `<LOGIN>` | Tool sign-in id or name |  |
| `--credential <LOGIN>` | Tool sign-in id or name (alternative to the positional login) |  |
| `--account <ACCOUNT_ID>` | Pin a specific provider account id for this attach only |  |
| `--instance <INSTANCE_ID>` | Pin a specific credential instance id for this attach only |  |
| `--wait` | Wait until the attach operation finishes |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp sandbox credentials free`

Free an attached tool sign-in from a sandbox (requires `credentials:use` and `sandboxes:manage`).

```text
wssp sandbox credentials free [OPTIONS] <ID> [LOGIN]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<ID>` | Sandbox id or exact name | required |
| `<LOGIN>` | Tool sign-in id or name |  |
| `--credential <LOGIN>` | Tool sign-in id or name (alternative to the positional login) |  |
| `--skip-capture` | Tear down without copying updated login files back to the vault |  |
| `--wait` | Wait until the free operation finishes |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp template`

List templates, revisions and builds.

```text
wssp template [OPTIONS] <COMMAND>
```

No command-specific options.

### `wssp template list`

List templates (newest first, one bounded page).

```text
wssp template list [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--limit <N>` | Page size, 1–100 (default 20) |  |
| `--cursor <C>` | Continue after a previous page (`nextCursor`) |  |
| `--json` | Emit JSON instead of human-readable text |  |
| `--archived` | List only archived templates |  |

### `wssp template get`

Show one template and its revisions.

```text
wssp template get [OPTIONS] <TEMPLATE>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<TEMPLATE>` | Template id, slug or name | required |
| `--cursor <C>` | Continue the revision list after a previous page (`revisionsNextCursor`) |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp template create`

Create a template from a tested community source.

```text
wssp template create [OPTIONS] --community <SOURCE>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--community <SOURCE>` | Tested community source, e.g. ubuntu-26.04 | required |
| `--pool <POOL>` | Pool id, slug or name |  |
| `--host <HOST>` | Host id, slug or name |  |
| `--label <LABEL>` | Template display label (default: the catalog label) |  |
| `--wait` | Follow the prep build until it finishes |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp template builds`

List template builds or inspect one build.

```text
wssp template builds [OPTIONS] [COMMAND]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--template <T>` | Template id, slug or name |  |
| `--state <STATE>` | Only builds in this state (case-insensitive) |  |
| `--limit <N>` | Page size, 1–100 (default 20) |  |
| `--cursor <C>` | Continue after a previous page (`nextCursor`) |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp template builds get`

Show one build, optionally following it until it finishes.

```text
wssp template builds get [OPTIONS] <ID>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<ID>` | Build id | required |
| `--json` | Emit the API JSON (with --wait, only the final build) |  |
| `--wait` | Follow state/phase changes until SUCCEEDED, FAILED or CANCELLED |  |

### `wssp template builds start`

Start a Dockerfile or JSON recipe build (COPY contexts need the SDK or dashboard).

```text
wssp template builds start [OPTIONS] --template <T>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--template <T>` | Existing template id, slug or name; a missing valid slug creates a template | required |
| `--dockerfile <FILE>` | Dockerfile subset, at most 65536 bytes |  |
| `--recipe <FILE>` | JSON recipe object, at most 65536 bytes |  |
| `--pool <POOL>` | Pool id, slug or name |  |
| `--host <HOST>` | Host id, slug or name |  |
| `--build-arg <K=V>` | Build argument KEY=VALUE (repeatable) |  |
| `--cpu <N>` | Build VM vCPUs |  |
| `--memory <MiB>` | Build VM memory in MiB |  |
| `--disk <GiB>` | Build VM disk in GiB |  |
| `--nested-virt <NESTED_VIRT>` | Require nested KVM for sandboxes from the resulting revision; the build VM stays masked | one of `true`, `false` |
| `--no-nested-virt` | Explicitly disable nested virtualization |  |
| `--default-disk <GiB>` | Revision default disk in GiB |  |
| `--timeout-minutes <N>` | Step time budget, 1–1440 minutes |  |
| `--no-cache` | Do not reuse or join an identical build |  |
| `--wait` | Follow the build until it finishes |  |
| `--json` | Emit JSON instead of human-readable text (with --wait, the final build) |  |

### `wssp template builds cancel`

Request cancellation of a build.

```text
wssp template builds cancel [OPTIONS] <ID>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<ID>` | Build id | required |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp template builds logs`

Read step output, or list the available steps.

```text
wssp template builds logs [OPTIONS] <ID>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<ID>` | Build id | required |
| `--step <N>` | Executed step number, 0–255; omit to list steps |  |
| `--follow` | Long-poll until the step finishes, draining its output |  |
| `--json` | Emit each API log page as a JSON line (or the steps when --step is omitted) |  |

### `wssp template archive`

Archive a template so it can no longer launch new sandboxes.

```text
wssp template archive [OPTIONS] <TEMPLATE>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<TEMPLATE>` | Template id, slug or name | required |
| `-y`, `--yes` | Confirm archiving without prompting |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp template retire`

Retire a revision; its tags must move or be removed.

```text
wssp template retire [OPTIONS] <TEMPLATE> <REVISION>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<TEMPLATE>` | Template id, slug or name | required |
| `<REVISION>` | Revision id or revision number (e.g. `2` or `#2`) | required |
| `--move-tag <TAG=REV>` | Move a tag to another revision (repeatable) |  |
| `--drop-tag <TAG>` | Remove a tag instead of moving it (repeatable) |  |
| `-y`, `--yes` | Confirm retiring without prompting |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp template tag`

Set or remove template tags.

```text
wssp template tag [OPTIONS] <COMMAND>
```

No command-specific options.

### `wssp template tag set`

Point a tag at a live revision.

```text
wssp template tag set [OPTIONS] <TEMPLATE> <TAG> <REVISION>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<TEMPLATE>` | Template id, slug or name | required |
| `<TAG>` | Tag name, e.g. `latest` or `stable` | required |
| `<REVISION>` | Revision id or revision number (e.g. `2` or `#2`); must be live | required |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp template tag rm`

Remove a tag; creates using that name fail until it is set again.

```text
wssp template tag rm [OPTIONS] <TEMPLATE> <TAG>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<TEMPLATE>` | Template id, slug or name | required |
| `<TAG>` | Tag name to remove | required |
| `-y`, `--yes` | Confirm removing without prompting |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp template delete`

Permanently delete an archived template nothing references (needs templates:retire).

```text
wssp template delete [OPTIONS] <TEMPLATE>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<TEMPLATE>` | Template id, slug or name; only an archived template can be deleted | required |
| `-y`, `--yes` | Confirm deleting without prompting |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp pool`

List and inspect pools visible through your user login.

```text
wssp pool [OPTIONS] <COMMAND>
```

No command-specific options.

### `wssp pool list`

List pools visible through your user login.

```text
wssp pool list [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--limit <N>` | Page size, 1–100 (default 20) |  |
| `--cursor <C>` | Continue after a previous page (`nextCursor`) |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp pool get`

Show one pool by id, slug or name.

```text
wssp pool get [OPTIONS] <POOL>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<POOL>` | Pool id, slug or name | required |
| `--json` | Emit the API JSON instead of human-readable text |  |

### `wssp credentials`

Manage login definitions and inspect saved tool sign-ins (values stay write-only).

```text
wssp credentials [OPTIONS] <COMMAND>
```

No command-specific options.

### `wssp credentials definitions`

List, inspect, add or archive login definitions.

```text
wssp credentials definitions [OPTIONS] <COMMAND>
```

No command-specific options.

### `wssp credentials definitions list`

List login definition versions (newest first, one bounded page).

```text
wssp credentials definitions list [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--limit <N>` | Page size, 1–100 (default 20) |  |
| `--cursor <C>` | Continue after a previous page (`nextCursor`) |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp credentials definitions get`

Show one login definition version and its document.

```text
wssp credentials definitions get [OPTIONS] <DEFINITION>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<DEFINITION>` | Login definition id or unique active slug | required |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp credentials definitions add`

Validate a login definition file locally and upload it as the next version.

```text
wssp credentials definitions add [OPTIONS] <FILE>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<FILE>` | Path to a JSON login definition v1 file (validated locally before upload) | required |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp credentials definitions archive`

Archive a login definition version so new logins cannot pin it.

```text
wssp credentials definitions archive [OPTIONS] <ID>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<ID>` | Login definition id | required |
| `-y`, `--yes` | Confirm archiving without prompting; required with `--json` or when stdin is not a terminal |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp credentials list`

List saved tool sign-ins visible to this login (metadata only).

```text
wssp credentials list [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--limit <N>` | Page size, 1–100 (default 20) |  |
| `--cursor <C>` | Continue after a previous page (`nextCursor`) |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp credentials get`

Show metadata for one saved tool sign-in (never prints a value).

```text
wssp credentials get [OPTIONS] <LOGIN>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<LOGIN>` | Tool sign-in id or name | required |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp ssh`

Open an ssh session to a sandbox with the system `ssh` (no keys); `--stdio` is the ProxyCommand endpoint.

```text
wssp ssh [OPTIONS] <SANDBOX> [-- <SSH-ARGS>...]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--stdio` | Speak SSH on stdin and stdout (the `ProxyCommand` of the generated config) |  |
| `<SANDBOX>` | Sandbox id or name (with `--stdio` also `<name-or-id>.wssp`) | required |
| `<SSH-ARGS>` | Arguments for `ssh` after `--` (options, then the remote command) |  |

### `wssp ssh-config`

Print or install the ssh config for `ssh <name>.wssp`, `scp` and `rsync`, and keep its local host key.

```text
wssp ssh-config [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--install` | Write `~/.ssh/config.d/wssp` and add `Include config.d/wssp` at the top of `~/.ssh/config` (asks first) |  |
| `--yes` | With `--install`: edit `~/.ssh/config` without asking |  |
| `--rotate-host-key` | Replace the local ssh host key and its known_hosts entry |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host`

Show your server hosts (list/get, user login), or manage this Linux machine as a host.

```text
wssp host [OPTIONS] <COMMAND>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--all` | With `--help`: list every host subcommand, also on a machine that is not enrolled |  |

### `wssp host list`

List your hosts on the server through your user login (no local enrollment needed).

```text
wssp host list [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--limit <N>` | Page size, 1–100 (default 20) |  |
| `--cursor <C>` | Continue after a previous page (`nextCursor`) |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host get`

Show a server host through your user login by id, slug or name (no local enrollment needed).

```text
wssp host get [OPTIONS] <HOST>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<HOST>` | Host id, slug or name on the server (uses your user login) | required |
| `--json` | Emit the API JSON instead of human-readable text |  |

### `wssp host enroll`

Enroll this machine as a host: device login for a host slug, or a dashboard host token's environment variable.

```text
wssp host enroll [OPTIONS] <--slug <SLUG>|--token-env <ENV>>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--ca-file <PATH>` | Add PEM CA certificates to webpki roots (default: WSSP_CA_FILE or saved ca_file) |  |
| `--slug <SLUG>` | Sandbox host slug to enroll with the device flow (`host-slug:<slug>` scope) |  |
| `--token-env <ENV>` | Record the environment variable that holds a dashboard-minted host token instead of running the device flow (the token itself is never written to config) |  |
| `--server <SERVER>` | Control plane origin override (defaults to configured `server_url`) |  |
| `--json` | Emit JSON instead of human-readable text |  |
| `--open-egress-for-others <on|off>` | Let sandboxes from other users' pools reach the open internet from this machine. Without it, an interactive device enrollment asks once | one of `on`, `off` |

### `wssp host run`

Run the node daemon: connect to the sandbox host relay and execute dispatched operations.

```text
wssp host run [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--host-terminal <HOST_TERMINAL>` | Initial host-terminal override; later local policy changes take precedence | one of `on`, `off` |
| `--ca-file <PATH>` | Add PEM CA certificates to webpki roots (default: WSSP_CA_FILE or saved ca_file) |  |
| `--server <SERVER>` | Control plane origin (defaults to configured `server_url`) |  |
| `--host-token-env <HOST_TOKEN_ENV>` | Environment variable holding a dashboard host token (overrides saved selection) |  |
| `--host-id <HOST_ID>` | Sandbox host id (required with a host token; assigned automatically for device login) |  |
| `--label <LABEL>` | Human-readable label reported to the control plane | default `wssp-host` |
| `--runtime <RUNTIME>` | Sandbox execution backend. Defaults to Incus on Linux, fake elsewhere (`WSSP_RUNTIME=fake` also forces fake on Linux) | default depends on the platform (see description); one of `fake`, `incus` |
| `--incus-project <INCUS_PROJECT>` | Incus project for sandbox VMs (default: `WSSP_INCUS_PROJECT` or `wssp`; dedicated projects share `default` profiles and images; use `default` to skip auto-provisioning) |  |
| `--sandbox-vcpu-budget <SANDBOX_VCPU_BUDGET>` | Total vCPU budget (1..8192); TOML sandbox_vcpu_budget, otherwise threads x 2 |  |
| `--sandbox-memory-mib <SANDBOX_MEMORY_MIB>` | Optional RAM budget including per-VM host overhead in MiB (512..16777216, steps of 256). Overrides TOML sandbox_memory_mib, otherwise detected from the runtime |  |
| `--max-sandbox-cpu-count <MAX_SANDBOX_CPU_COUNT>` | Optional per-VM CPU cap (1..32), independent of the number of VMs. Overrides TOML max_sandbox_cpu_count, otherwise detected from the runtime |  |
| `--max-concurrent-commands <MAX_CONCURRENT_COMMANDS>` | Maximum concurrent commands across this host (1 to 256; default 16) | default `16` |

### `wssp host logout`

Clear the stored host device credential and, best effort, any configured host token binding.

```text
wssp host logout [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host drain`

Refuse new guest work on this host; running guests keep running.

```text
wssp host drain [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--ca-file <PATH>` | Add PEM CA certificates to webpki roots (default: WSSP_CA_FILE or saved ca_file) |  |
| `--server <SERVER>` | Control plane origin (defaults to the saved selection) |  |
| `--host-token-env <HOST_TOKEN_ENV>` | Environment variable holding a dashboard host token |  |
| `--host-id <HOST_ID>` | Host id (required with a dashboard host token) |  |
| `--json` | Print the committed drain state and live sandbox count as JSON |  |
| `--offload` | Drain only: also offload this host's stopped sandboxes to the image store, whatever their offload policy, and free their host copies once another eligible host could restore them. Undrain clears it |  |

### `wssp host undrain`

Restore admission on this host.

```text
wssp host undrain [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--ca-file <PATH>` | Add PEM CA certificates to webpki roots (default: WSSP_CA_FILE or saved ca_file) |  |
| `--server <SERVER>` | Control plane origin (defaults to the saved selection) |  |
| `--host-token-env <HOST_TOKEN_ENV>` | Environment variable holding a dashboard host token |  |
| `--host-id <HOST_ID>` | Host id (required with a dashboard host token) |  |
| `--json` | Print the committed drain state and live sandbox count as JSON |  |
| `--offload` | Drain only: also offload this host's stopped sandboxes to the image store, whatever their offload policy, and free their host copies once another eligible host could restore them. Undrain clears it |  |

### `wssp host images`

Inspect or prune the managed template image cache.

```text
wssp host images [OPTIONS] <COMMAND>
```

No command-specific options.

### `wssp host images list`

List managed cached images (fetched, captured, replicas).

```text
wssp host images list [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--json` | Print JSON |  |

### `wssp host images prune`

Evict unpinned images nothing uses (asks the running daemon).

```text
wssp host images prune [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--dry-run` | Only list what would be evicted |  |
| `--json` | Print JSON |  |

### `wssp host config`

Inspect and change node settings, the configuration file and resolved paths.

```text
wssp host config [OPTIONS] <COMMAND>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host config set-remote-updates`

Permit dashboard-driven self updates (`allowed`, default) or refuse them (`off`). Raising to allowed requires local TTYs and verified process ancestry.

```text
wssp host config set-remote-updates [OPTIONS] <VALUE>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<VALUE>` |  | required; one of `allowed`, `off` |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host config set-update-release-base`

Pin the release origin used by host updates: HTTPS URL (loopback HTTP for tests), or `default`. Every change requires local TTYs and verified process ancestry.

```text
wssp host config set-update-release-base [OPTIONS] <URL>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<URL>` |  | required |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host config set-agent-host-commands`

Allow agents to run host commands and use host file tools. The daemon user is an Incus admin: these tools can reach every sandbox on this node, including other users' sandboxes in shared pools. A credential's "own sandboxes only" setting does not limit host commands. Enabling requires local stdin and stderr TTYs, verified process ancestry outside the daemon, and typed confirmation.

```text
wssp host config set-agent-host-commands [OPTIONS] <VALUE>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<VALUE>` |  | required; one of `on`, `off` |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host config set-host-command-max-time`

Cap each host command at 1..86400 seconds (default 600). Raising requires local confirmation.

```text
wssp host config set-host-command-max-time [OPTIONS] <SECONDS>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<SECONDS>` |  | required |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host config set-host-file-roots`

Set up to 32 absolute host file roots (never `/`). Adding roots requires local confirmation.

```text
wssp host config set-host-file-roots [OPTIONS] <PATHS>...
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<PATHS>` |  | required |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host config clear-host-file-roots`

Disable host file tools by clearing their roots. Never prompts.

```text
wssp host config clear-host-file-roots [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host config set-host-terminal`

Enable or disable host terminals locally.

```text
wssp host config set-host-terminal [OPTIONS] <VALUE>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<VALUE>` |  | required; one of `on`, `off` |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host config set-host-terminal-totp`

Require TOTP, or permit host terminals without a fresh code.

```text
wssp host config set-host-terminal-totp [OPTIONS] <VALUE>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<VALUE>` |  | required; one of `required`, `optional` |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host config set-max-lease`

Set this host's sandbox lease ceiling: `6h`, `90m`, `7d` (5m..24d) or `unlimited`. A running daemon reloads it and reports it to the server.

```text
wssp host config set-max-lease [OPTIONS] <VALUE>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<VALUE>` |  | required |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host config set-carry-intent-window`

How long work that never started is carried across a relay outage: `10m` (1m..24h), or `default` (10 minutes). Never past the sandbox lease or `max_carry`. A restart of `wssp host run` applies it.

```text
wssp host config set-carry-intent-window [OPTIONS] <VALUE>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<VALUE>` |  | required |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host config set-max-carry`

How long a running command is carried across a relay outage before the node stops it (`host_disconnect_expired`): `24h`, `7d` (10m..24d), or `default` (24 hours). A restart of `wssp host run` applies it.

```text
wssp host config set-max-carry [OPTIONS] <VALUE>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<VALUE>` |  | required |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host config set-builder`

Run template-build VMs on this host: `on`, `off`, or `default` (on whenever the image cache is enabled). Build steps may run as guest root inside build VMs. A restart of `wssp host run` applies it.

```text
wssp host config set-builder [OPTIONS] <VALUE>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<VALUE>` |  | required; one of `on`, `off`, `default` |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host config set-accept-foreign-builds`

Run template builds for other accounts in shared pools (default off; also needs `accept_foreign_images`). A restart applies it.

```text
wssp host config set-accept-foreign-builds [OPTIONS] <VALUE>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<VALUE>` |  | required; one of `on`, `off` |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host config path`

Print the path to the config file.

```text
wssp host config path [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host config show`

Print the effective configuration (defaults merged with the file).

```text
wssp host config show [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host config init`

Create a default config file if one does not already exist.

```text
wssp host config init [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host config set-server`

Set the control plane server URL.

```text
wssp host config set-server [OPTIONS] <URL>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<URL>` |  | required |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host config set-ca-file`

Save a PEM CA file for HTTPS/WSS (added to webpki roots).

```text
wssp host config set-ca-file [OPTIONS] <PATH>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<PATH>` |  | required |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host config clear-ca-file`

Clear the saved CA file (WSSP_CA_FILE can still override it).

```text
wssp host config clear-ca-file [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host config set-slug`

Store a host slug label (`wssp host enroll` still requires an explicit `--slug`).

```text
wssp host config set-slug [OPTIONS] <SLUG>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<SLUG>` |  | required |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host config set-open-egress-for-others`

Let sandboxes from other users' pools reach the open internet from this machine (your own sandboxes always can). A running daemon reloads it.

```text
wssp host config set-open-egress-for-others [OPTIONS] <VALUE>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<VALUE>` |  | required; one of `on`, `off` |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host config set-allow-guest-sudo-for-others`

Let sandboxes from other users' pools use `sudo` (root inside their own VM) on this machine. Default on; your own sandboxes always can. A running daemon reloads it for the next create or cold reconnect.

```text
wssp host config set-allow-guest-sudo-for-others [OPTIONS] <VALUE>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<VALUE>` |  | required; one of `on`, `off`, `default` |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host config set-allow-nested-virt`

Expose host KVM to opted-in workloads (default off). Enabling requires node-local TTY consent; a running daemon reloads it.

```text
wssp host config set-allow-nested-virt [OPTIONS] <VALUE>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<VALUE>` |  | required; one of `on`, `off` |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host config set-allow-nested-virt-for-others`

Also allow other owners' opted-in workloads (default off). Enabling requires node-local TTY consent and allow_nested_virt already on.

```text
wssp host config set-allow-nested-virt-for-others [OPTIONS] <VALUE>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<VALUE>` |  | required; one of `on`, `off` |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host config set-egress-block-smtp`

Reject outbound SMTP (tcp/25) from sandboxes created afterwards.

```text
wssp host config set-egress-block-smtp [OPTIONS] <VALUE>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<VALUE>` |  | required; one of `on`, `off` |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host config set-egress-block-external-dns`

Reject DNS to resolvers other than the sandbox gateway, for sandboxes created afterwards.

```text
wssp host config set-egress-block-external-dns [OPTIONS] <VALUE>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<VALUE>` |  | required; one of `on`, `off` |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host config set-egress-dns-upstreams`

Upstream resolvers for open-internet sandboxes created afterwards: up to 4 comma-separated IPv4 addresses, or `--clear` for the host resolvers.

```text
wssp host config set-egress-dns-upstreams [OPTIONS] [IP,...]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<IP,...>` |  |  |
| `--clear` | Use the host resolvers again |  |
| `--json` | Emit JSON instead of human-readable text |  |

### `wssp host daemon`

Manage the running node daemon (graceful restart for upgrades).

```text
wssp host daemon [OPTIONS] <COMMAND>
```

No command-specific options.

### `wssp host daemon quiesce`

Gracefully restart the running daemon: finish running commands (up to `quiesce_max`, default 10 minutes), then exit for the service manager to restart. Use as the service's `ExecReload`.

```text
wssp host daemon quiesce [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--pid <PID>` | The daemon's process id, when not run by systemd (`$MAINPID` unset). Only a daemon whose control file verifies this pid is signalled |  |

### `wssp host update`

Inspect dashboard-driven updates and pending owner actions.

```text
wssp host update [OPTIONS] <COMMAND>
```

No command-specific options.

### `wssp host update status`

Show local update state, the Incus version and any pending guard install.

```text
wssp host update status [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--json` |  |  |

### `wssp host update check-incus`

Check an Incus target version before upgrading the package.

```text
wssp host update check-incus [OPTIONS] <VERSION>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<VERSION>` | Upstream Incus version to install (for example, 7.7.1) | required |
| `--allow-untested-incus` | Approve a target outside this release's tested Incus series |  |

### `wssp host status`

Show the local update mode, Incus version and any pending owner action.

```text
wssp host status [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--json` |  |  |

### `wssp host guard`

Root-owned egress guard: install, uninstall and status.

```text
wssp host guard [OPTIONS] <COMMAND>
```

No command-specific options.

### `wssp host guard install`

Install or upgrade the egress guard system service (run with sudo).

```text
wssp host guard install [OPTIONS] --daemon-user <USER>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--daemon-user <USER>` | Unprivileged user that runs `wssp host run`; only it may push the deployment blocklist | required |
| `--configure-ufw` | Also add the minimal ufw rules sandbox bridges need (DHCP, DNS, login proxy in; routing in and out), printing each one |  |
| `--configure-firewalld` | Also add a minimal firewalld zone and policy for the sandbox bridges, printing each command |  |
| `--credential-proxy-port <PORT>` | The daemon's `credential_proxy_port`, opened by `--configure-ufw`/`--configure-firewalld` | default `48080` |

### `wssp host guard uninstall`

Remove the egress guard service (run with sudo); keeps /etc/wssp/egress-blocklist.

```text
wssp host guard uninstall [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--configure-ufw` | Also remove the ufw rules `install --configure-ufw` added (only those) |  |
| `--configure-firewalld` | Also remove the firewalld zone and policy `install --configure-firewalld` added |  |

### `wssp host guard status`

Show the egress guard's health lease, policy sources and bridges.

```text
wssp host guard status [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--json` | Print the status as JSON |  |

### `wssp host tunnel`

Preview tunnels: install, inspect or remove the pinned `tunnel` client.

```text
wssp host tunnel [OPTIONS] <COMMAND>
```

No command-specific options.

### `wssp host tunnel install`

Copy a `tunnel` client binary into wssp's data directory after checking its SHA-256, and enable preview tunnels (restart applies).

```text
wssp host tunnel install [OPTIONS] --file <FILE> --sha256 <SHA256>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--file <FILE>` | The client binary to install (a static `tunnel` build) | required |
| `--sha256 <SHA256>` | Its expected SHA-256 (64 lowercase hex characters) | required |
| `--max-tunnels <MAX_TUNNELS>` | Most tunnel clients at once (1..=256) | default `16` |
| `--allow-for-others` | Let sandboxes from other users' pools use tunnels here |  |

### `wssp host tunnel status`

Show the configured client and whether it still verifies.

```text
wssp host tunnel status [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--json` | Print JSON |  |

### `wssp host tunnel remove`

Disable preview tunnels on this node (restart applies).

```text
wssp host tunnel remove [OPTIONS]
```

No command-specific options.

### `wssp host service`

The node daemon as a systemd user service: install, status and uninstall.

```text
wssp host service [OPTIONS] <COMMAND>
```

No command-specific options.

### `wssp host service install`

Install or update the `wssp-host` systemd user service for the running binary, enable lingering and start it.

```text
wssp host service install [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--restart` | Restart the running daemon at once (running commands are stopped), also when nothing changed, instead of the graceful reload |  |

### `wssp host service status`

Check the service: unit, binary and version, active/enabled, lingering and the last exit; exits 1 when unhealthy.

```text
wssp host service status [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--json` | Print the status as JSON |  |

### `wssp host service uninstall`

Stop and disable the service, then remove the unit it installed (drop-ins are kept).

```text
wssp host service uninstall [OPTIONS]
```

| Argument | Description | Notes |
| --- | --- | --- |
| `--force` | Remove the unit even if the service could not be confirmed stopped and disabled |  |

### `wssp completions`

Generate shell completion scripts.

```text
wssp completions [OPTIONS] <SHELL>
```

| Argument | Description | Notes |
| --- | --- | --- |
| `<SHELL>` | Shell to generate completions for | required; one of `bash`, `elvish`, `fish`, `powershell`, `zsh` |

<!-- END GENERATED -->
