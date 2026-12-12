# Host update channel v1

Channel 1 is the frozen compatibility path for updating a host when its relay
protocol is older than the server. The conformance vector is
[`control_host_update.json`](../../crates/sandbox-protocol/fixtures/control_host_update.json);
its cases must stay green in both implementations.

## Evolution rules

Never remove, rename or tighten a channel 1 field or its accepted values.
Fields may only be added as optional. Channel parsers ignore unknown keys at
every level, and nullable fields may be omitted (equivalent to null). The
ordinary relay schemas remain strict. A new channel version is additive; servers must continue
to accept channel 1. Relay protocol changes must preserve this channel.

## Hello and classification

A daemon may add `update` to `hello`. Its fields are required except the
nullable fields and the optional disabled fields, which may be omitted:

| Field           | Value or limit                                                                                                                                                                                                                                                                                                                                                         |
| --------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `channel`       | Integer `1`.                                                                                                                                                                                                                                                                                                                                                           |
| `remote`        | `allowed` or `off`.                                                                                                                                                                                                                                                                                                                                                    |
| `method`        | `self-replace`, `homebrew`, `cargo` or `unknown`.                                                                                                                                                                                                                                                                                                                      |
| `underService`  | Boolean.                                                                                                                                                                                                                                                                                                                                                               |
| `target`        | 1–64 characters, lowercase ASCII letters, digits, `_`, `.` or `-`.                                                                                                                                                                                                                                                                                                     |
| `guardVersion`  | Integer 0–4294967295 or null.                                                                                                                                                                                                                                                                                                                                          |
| `pendingAction` | Null or `{kind, binary, daemonUser, version, sha256}`. `kind` is `guard_install`; `binary` is an absolute path of 2–1024 characters matching `^/[A-Za-z0-9._/+@-]{1,1023}$`, using ASCII letters, digits, `.`, `_`, `/`, `+`, `@` or `-`, ending in `wssp-<version>`; `daemonUser` matches `^[A-Za-z_][A-Za-z0-9_.-]{0,31}$`; `sha256` is 64 lowercase hex characters. |

`disabled` is an optional boolean (omitted means false). When true, the
update agent is unavailable and the server refuses new offers with blocked
reason `disabled`, independently of the local opt-out. `disabledReason` is an
optional nullable string of at most 200 UTF-16 code units. Both fields are
accepted in `hello.update` and `host.update.state.update`.

The frozen hello subset is `{type: "hello", id, protocolVersion, daemon:
{hostId, version?}, update}`. `id` is a string of 1–128 UTF-16 code units; `hostId` is a string of 1–128
UTF-16 code units; optional `daemon.version` is null or a string of at most 128 UTF-16 code units.
`protocolVersion` matches `^[0-9]+\.[0-9]+$` and is at most 16 ASCII characters. Unknown fields are ignored, including inside `daemon`, `update` and
`pendingAction`. The dashboard and CLI compose the sudo command from the
validated action; no free-text command is sent on the wire. Both leave a
path or user unquoted only when every character is in `[A-Za-z0-9_/.@+-]`;
otherwise they single-quote the argument and escape each embedded single quote
as `'\''`.

The server classifies before parsing the full hello:

- The current protocol version gets a full session after the full hello
  validates and the daemon reports at least the server's release version.
  An older daemon on the same protocol is told to update `wssp` manually.
- An older numeric major.minor protocol version at least `1.0` gets an
  update-only session with a valid frozen subset and channel 1. The server
  tells other hosts on that older protocol to update `wssp`.
- A newer protocol requires a server upgrade. Unknown protocol versions
  are refused.

The server replies to an update-only hello with `hello.update_only`:
`{type, protocolVersion, updateChannel, serverVersion, connectionEpoch}`.
`protocolVersion` is the host's version string with the same numeric major.minor pattern and 16-character bound, `updateChannel` is `1`,
`serverVersion` follows the version rule below, and `connectionEpoch` is an
integer from 1 through 2147483647.

Update-only sessions do not reconcile, admit, schedule or dispatch work.
Existing VMs are left alone, but update-only hosts keep no preview tunnels:
the server retires existing remote tunnels and places no new ones. Credentials
are suspended until normal relay operation resumes. The server accepts only `heartbeat`,
`host.update.progress` and `host.update.state` from the daemon; other daemon
frames, including binary frames, close the session with a protocol error. The
daemon accepts only update offers, acknowledgements and heartbeat replies in
this mode. Heartbeats and update state continue. The frozen heartbeat subset is
`{type: "heartbeat", id, sentAt?}` (a null or omitted `sentAt` is accepted);
the reply subset is `{type: "heartbeat.pong", id, receivedAt}`. IDs are
1–128 UTF-16 code units; `receivedAt` is non-empty and at most 64 UTF-16 code units. `sentAt` is an optional nullable string. Other fields are ignored.
Runtime initialization still precedes the hello in every mode.

## Update frames

Offers are sent only after the server has sent the welcome: `hello.ok` for a
full session or `hello.update_only` for an update-only session. Registration
or database work before that welcome does not make a host eligible for an offer.

All frames have the literal `type` shown below. The common `updateId` is
22 base64url characters matching `^[A-Za-z0-9_-]{21}[AQgw]$`. A version is
ASCII SemVer with a three-part numeric core and optional prerelease and build
metadata, at most 64 characters. Numeric core and numeric prerelease identifiers
have no leading zeroes; build identifiers may have them. Each identifier is
nonempty and uses only ASCII letters, digits and hyphens. The structured
pending action uses this same version rule.

| Frame and direction                      | Fields                                                                                                                                                                                                     |
| ---------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `host.update.offer`, server to daemon    | `updateId`, `version`, `sha256` (64 lowercase hex characters), `requiredGuardVersion` (integer 0–4294967295), `rollbackAfterSecs` (integer 60–900). Offers go only to channel 1 sessions.                  |
| `host.update.ack`, server to daemon      | `updateId`.                                                                                                                                                                                                |
| `host.update.progress`, daemon to server | `updateId`, `phase`, nullable optional `reason`, nullable optional `detail` (at most 2000 UTF-16 code units, so 1000 supplementary-plane characters fit; the server strips control and format characters). |
| `host.update.state`, daemon to server    | `update`, with the same fields and limits as `hello.update`; sent when state changes.                                                                                                                      |

Progress phases are `refused`, `downloading`, `verifying`, `quiescing`,
`armed`, `swapped`, `restarting`, `confirmed`, `rolled_back` and `failed`.
A non-null reason is required exactly for `refused` and `failed`, and must be null or omitted for
other phases. Reasons are `opted_out`, `unsupported_method`,
`not_under_service`, `busy`, `checksum_mismatch`, `download_failed`,
`version_mismatch`, `already_current`, `downgrade`, `in_progress`,
`guard_upgrade_required`, `update_only_unavailable` and `internal`.

The daemon resends terminal reports (`confirmed`, `rolled_back`, `failed`,
`refused`) after each hello until acknowledged. The server acknowledges after
storing the terminal phase. It also acknowledges and ignores an unknown update
ID so an orphaned report does not loop forever.

## Deadlines and recovery

The server sets a deadline on each phase: 120 seconds for requested; one shared 20-minute budget
for downloading and verifying (verification does not renew it); the reported quiesce limit (capped at one hour,
or one hour when unavailable) plus two minutes for quiescing; and the offered
rollback window plus two minutes for armed, swapped or restarting. A timeout
does not prove the host outcome. A later confirmed, rolled-back or failed
report can replace a timeout; a later confirmed report can replace a refused or
failed report for the same update, provided it was received no earlier than
the stored final report. Confirmed and rolled-back results cannot be replaced.

After drain begins, a refused or failed update cancels the drain without a
restart. Confirmation checks the deadline and installed binary hash. On-start
rollback restores even a missing live binary and exits through normal shutdown;
the service manager starts the restored binary. Only the dead-man unit directly
restarts the service after rollback.

The local `state.json` format must remain readable by older recovery copies:
readers ignore unknown fields, treat unknown active phases as unconfirmed for
recovery, and skip unknown reports. Preserve the fields needed for rollback
when evolving the versioned state.

## Update-all batch step state machine

Dashboard start confirmations (`start` and `startAll`) bind `expectedVersion` on
the server and reject a mismatch (`release_changed`) before creating a claim or
batch.

Each **Update all** batch stores one explicit `SandboxHostUpdateBatchStep` row
per `(batchId, position)` with `state` in `PENDING | AWAITING_UPDATE |
RETRYING_BUSY | DONE | STOPPED` and an explicit `updateId` link to the
`SandboxHostUpdate` row it is waiting on. Advancement never infers outcomes by
ordering or windowing update timestamps.

Single lock-order rule: every path that reads or writes a host-update batch or
step — `startAllHostUpdates`, `startHostUpdate`, `sendClaimedHostUpdate`
(including its failure and `UNAUTHORIZED` cleanup), `applyHostUpdateProgress`,
`advanceHostUpdateBatch` (including its post-send transaction),
`stopAllHostUpdates`, and the sweep (`expireHostUpdates` /
`advanceHostUpdateBatches`) — takes the owner batch advisory lock
(`lockOwnerUpdateBatches`) first inside its transaction, before any owner,
batch, host, session, or step lock (`advisory(batches:userId) -> owner -> batch
-> host -> session -> step`). Because `deleteHost` runs outside the batch
advisory lock and cascades `sandbox_host -> sandbox_host_update ->
sandbox_host_update_batch_step` (`ON DELETE SET NULL`), no batch/step path may
lock a step row before locking its `sandbox_host` row (`SELECT id FROM
sandbox_host ... FOR UPDATE`); when the host row is already deleted (0 rows),
advancement skips the step cleanly and expiry returns 0 so the sweep continues.
Unlinking and deleting an unsent update after a failed send or `UNAUTHORIZED`
session check always runs inside that locked transaction, and the post-send
transaction in `advanceHostUpdateBatch` rechecks `batch.position` and the step's
state/`updateId` before writing.

External-update linkage rule: when an owner starts a single-host update for a
host in a `RUNNING` batch (`position >= batch.position`, step `PENDING` or
`RETRYING_BUSY`), `claimHostUpdate` links that step directly to the new update
row under the same global lock order. When a previously `TIMED_OUT` update
settles (`CONFIRMED`, `ROLLED_BACK`, or `FAILED`) for the batch's
`targetVersion`, `applyHostUpdateProgress` links an unlinked, `REQUESTED`, or
busy-refused step to that row under the same lock order.

| Step state                               | `updateId`     | Trigger or observation                                                                    | Next state            | Next `updateId`          | Batch effect                                       |
| ---------------------------------------- | -------------- | ----------------------------------------------------------------------------------------- | --------------------- | ------------------------ | -------------------------------------------------- |
| `PENDING` / `RETRYING_BUSY`              | null           | Batch claims and sends offer `U`                                                          | `AWAITING_UPDATE`     | `U.id`                   | Clear `unavailableSince`; wait                     |
| `PENDING` / `RETRYING_BUSY`              | null           | External `startHostUpdate` creates `U` for host (`pos >= batch.position`)                 | `AWAITING_UPDATE`     | `U.id`                   | Clear `unavailableSince` if current; wait          |
| `PENDING` / `RETRYING_BUSY`              | null           | Active (`endedAt == null`) update `A` exists (`in_progress`)                              | `AWAITING_UPDATE`     | `A.id`                   | Wait if deadline future, else `STOP("timed_out")`  |
| `PENDING` / `RETRYING_BUSY`              | null           | Host deleted or tombstoned (`NOT_FOUND` / `host_deleted`)                                 | `DONE`                | null                     | Advance `position += 1` (or `DONE`)                |
| `PENDING` / `RETRYING_BUSY`              | null           | `already_current` with active row `A`                                                     | `AWAITING_UPDATE`     | `A.id`                   | Wait (or `STOP("timed_out")` if expired)           |
| `PENDING` / `RETRYING_BUSY`              | null           | `already_current` with unresolved `TIMED_OUT` row `T` for `targetVersion`                 | `STOPPED`             | `T.id`                   | `STOP("timed_out")` (never skip unconfirmed)       |
| `PENDING` / `RETRYING_BUSY`              | null           | `already_current` with no active or `TIMED_OUT` row for `targetVersion`                   | `DONE`                | null                     | Advance `position += 1` (or `DONE`)                |
| `PENDING` / `RETRYING_BUSY`              | null           | Transient `host_offline` / `release_unavailable` (or unsent claim)                        | unchanged             | null                     | Wait up to 10 min, else `STOP("<reason>_timeout")` |
| `PENDING` / `RETRYING_BUSY`              | null           | Non-transient refusal (`opted_out`, `disabled`, `downgrade`, etc.)                        | `STOPPED`             | null                     | `STOP("refused")`                                  |
| `PENDING` / `RETRYING_BUSY` / req / busy | null / `U`     | `applyHostUpdateProgress` commits `CONFIRMED`/`ROLLED_BACK`/`FAILED` for `targetVersion`  | `AWAITING_UPDATE`     | settled `U.id`           | Next tick evaluates `U` directly by PK             |
| `AWAITING_UPDATE`                        | `U.id`         | `U` active, `deadlineAt > now`                                                            | `AWAITING_UPDATE`     | `U.id`                   | Clear `unavailableSince` once accepted; wait       |
| `AWAITING_UPDATE`                        | `U.id`         | `U` active, `!deadlineAt` or `deadlineAt <= now`                                          | `STOPPED`             | `U.id`                   | `STOP("timed_out")`                                |
| `AWAITING_UPDATE`                        | `U.id`         | `U` is `CONFIRMED` for `targetVersion`                                                    | `DONE`                | `U.id`                   | Advance `position += 1` (or `DONE`)                |
| `AWAITING_UPDATE`                        | `U.id`         | `U` is `CONFIRMED` for an older version                                                   | `PENDING`             | null                     | Unlink and offer `targetVersion`                   |
| `AWAITING_UPDATE`                        | `U.id`         | `U` is `TIMED_OUT`, `FAILED`, or `ROLLED_BACK`                                            | `STOPPED`             | `U.id`                   | `STOP(U.phase.toLowerCase())`                      |
| `AWAITING_UPDATE`                        | `U.id`         | `U` is `REFUSED / in_progress` and active row `A` exists                                  | `AWAITING_UPDATE`     | `A.id`                   | Relink to `A`; clear `unavailableSince`; wait      |
| `AWAITING_UPDATE`                        | `U.id`         | `U` is `REFUSED / in_progress`, no active row, under 10 min                               | `RETRYING_BUSY`       | null                     | Unlink `U`, preserve `since`, retry claim          |
| `AWAITING_UPDATE`                        | `U.id`         | `U` is `REFUSED / in_progress`, no active row, at least 10 min                            | `STOPPED`             | `U.id`                   | `STOP("timed_out")`                                |
| `AWAITING_UPDATE`                        | `U.id`         | `U` is `REFUSED / already_current`                                                        | see `already_current` | `A.id` / `T.id` / `U.id` | Wait / `STOP("timed_out")` / Advance               |
| `AWAITING_UPDATE`                        | `U.id`         | `U` is `REFUSED` (other reason)                                                           | `STOPPED`             | `U.id`                   | `STOP("refused")`                                  |
| `AWAITING_UPDATE`                        | null / missing | Host deleted/tombstoned -> `DONE`; host still exists -> `STOPPED`                         | `DONE` / `STOPPED`    | null                     | Advance / `STOP("timed_out")`                      |
| Any non-terminal                         | any            | `session_ended` / `release_changed` / `stopAllHostUpdates` (incl. remaining future steps) | `STOPPED`             | preserved                | `STOP("<reason>")`                                 |
