# Built-in MCP server

WS Sandbox Proxy serves a stateless MCP endpoint at `https://HOST/mcp`.
It accepts POST requests only, caps JSON bodies at 1 MiB, rejects JSON-RPC
batch arrays, and supports MCP `2026-07-28` (primary, JSON responses) plus
stateless legacy `2025-06-18` (per-request SSE responses with 15-second
keep-alives). It has no sessions, SSE subscriptions, browser cookie
authentication, or CORS authentication path. `MCP_ENABLED=false` disables the
endpoint, OAuth provider, JWKS, and discovery routes; the default is `true`.

## Authentication and authority

Use either a person-minted `wssp_agent_` token or OAuth 2.1. SDK keys
(`wssp_sdk_`), host credentials, and device credentials cannot authenticate to
MCP. Conversely, agent tokens and OAuth grants cannot authenticate to `/v1`.
Agent tokens are shown once when created in settings. The default selection is the longest preset up to 90
days that the deployment permits; smaller limits use a custom date. Choose a 7-day,
30-day, 90-day or one-year preset, a custom local date (end of day), or **No
expiry** when permitted. Tokens without an expiry remain active until revoked,
or until the operator stops allowing them; store them securely. At most ten
active tokens are allowed, including tokens without an expiry and tokens
blocked by policy.

`WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY` defaults to `true`. Setting it to `false`
requires an expiry on new tokens **and blocks every existing no-expiry agent
token**: `/mcp` refuses it with HTTP 401, JSON-RPC error `-32000` and
`error.data.code` `agent_token.no_expiry_blocked` (also in the
`WWW-Authenticate` `error_description`), and work it authorized (queued
dispatch, builds, stored principals) loses authority at its next credential
check. The flag is read at startup, so changing it takes a restart; during a
rolling deploy, instances on the old and new setting can briefly disagree.
Blocked tokens are not revoked or deleted; **Settings → Agent tokens** marks them **Blocked by policy**, and
setting the flag back to `true` makes them work again. Dated agent tokens are
unaffected. `WSSP_AGENT_TOKEN_MAX_LIFETIME_DAYS` defaults to `90` and accepts
integers from `1` to `3650`. A dated token must expire in the future and within
that many 24-hour days of minting; changing it does not affect existing tokens.
Neither flag applies to OAuth grants or SDK keys.

OAuth supports PKCE S256, dynamic client registration (DCR), and client ID
metadata documents (CIMD). Access tokens last 600 seconds; rotating refresh
tokens have a 72-hour inactivity lifetime and a 30-second rotation retry window.
DPoP-bound tokens require a valid proof. Verification always rebuilds the request
against the configured `BETTER_AUTH_URL`, so forwarded host names cannot change
the resource audience or DPoP `htu`. A proxy must preserve the public Host header.

The OAuth issuer is `https://HOST/api/auth`; the protected resource is
`https://HOST/mcp`. Discovery is available at:

- `/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp`
- `/.well-known/oauth-authorization-server/api/auth` and `/api/auth/.well-known/oauth-authorization-server`

OAuth scopes are the [service scopes](mcp-tool-coverage.md) plus `offline_access`.
Registration config defaults are `sandboxes:read hosts:read offline_access`;
registered clients may request every supported service scope. Authorization
requests must explicitly name a nonempty scope and the MCP resource.

`setup:write` is MCP-only: agent tokens and OAuth grants may hold it, SDK keys
and CLI logins never can (minting one is refused as
`sdk_key.unusable_scopes`). It is in no access preset, is never in the
registration defaults, and is never preselected on the consent page, even when
the client requests it; a person ticks it deliberately. Tokens and grants that
existed before it was added do not hold it and gain no new write tools. See
[Setting up pools and templates](#setting-up-pools-and-templates).

The consent page is `/{lang}/mcp-consent`, with login handoff through
`/{lang}/mcp-login`. A person chooses a subset of the client's requested scopes,
resource and pool modes, host/template/pool/login allowlists, and
`ownSandboxesOnly` (default `true`). When the client requests `offline_access`,
access renewal starts checked and can be turned off. Host scopes and
`setup:write` start unchecked. The live summary above Allow and Deny shows the
selected permissions, resource limits, sandbox restriction and renewal choice.
An OAuth grant is backed by an `OAUTH_GRANT` credential with no secret.
Every MCP request reloads the grant and intersects stored scopes with token
scopes. Revocation invalidates access immediately and deletes that user's access
and refresh tokens for the client. A revoked consent generation requires signing
in again; it is never revived by a refresh or replayed authorization code.
Consent checks a durable, unexpired, non-impersonated session inside the grant
transaction, holding a session share lock against revocation before changing
a backing key or letting the provider remember approval.

A connection's grant is one generation per browser session and client. To add
permissions (for example `setup:write`), start a new authorization from the
agent (in Claude Code: `/mcp`, then re-authenticate) and tick them on the
consent page: approving a freshly started request may widen the grant.

Every consent page approves at most once. The provider's signed consent query
is not single-use by itself (it stays valid until it expires), so the server
records each approved query's signature with the approval, under the owner's
lock, and refuses a later submission of it, or one whose expiry has passed by
the database clock read after the lock waits: a replayed page can neither widen
the grant nor undo a later narrowing. A used-page mark is kept a day past its
page's expiry, so no reaper on another clock can drop it while the page could
still be accepted.

In plain words: approving again signs out other agents that used the same
browser sign-in for this client; they must connect again. Every approval of an
existing generation (wider, the same or narrower) rotates its identity: the grant gets a new id and reference on the same backing key,
and the earlier refresh tokens and remembered approval are deleted. Access
tokens carry the grant id, and authorization codes and refresh tokens carry the
reference their approval bound, so anything issued before the approval stops
resolving and never gains its authority; every service authorization of an
OAuth request re-checks the exact grant row its token was issued for, so a
request that authenticated just before the rotation is refused too. The provider binds the approval's own
code and remembered approval to exactly the reference that approval produced
(a per-request scope around every `/api/auth/*` request), so two approvals
racing in two tabs cannot cross: the earlier one's code no longer resolves.
The agent continues with the tokens from the new approval. Other browser
sessions, clients and users are unaffected.

Every refused approval is a 4xx OAuth error (`access_denied`, or
`invalid_request` for a selection problem) whose `reason` the consent page
turns into the next step; none is a server error:

| `reason`            | Status | What the page says to do                                        |
| ------------------- | ------ | --------------------------------------------------------------- |
| `consent_stale`     | 403    | Start again from the agent (this page was already used).        |
| `grant_revoked`     | 403    | Sign out and sign in again (button), then start from the agent. |
| `session_expired`   | 401    | Sign out and sign in again (button), then start from the agent. |
| `account_not_ready` | 403    | Finish account security setup (2FA, new password), then retry.  |
| `selection_invalid` | 400    | Review the selection, then **Allow access** again.              |
| `consent_busy`      | 409    | Something changed concurrently: **Allow access** again.         |

All tool calls use the native API's credential services. The credential's stored
scopes, resource allowlists, and creator restrictions remain authoritative. There
is no Read/Full permission level. Credentials cannot manage tokens, keys, grants,
node settings, terminals, or run/dismiss queued host commands.

Host tools require an owned, granted host and its node-local agent access opt-in;
files also need configured file roots. Host access is off until a person enables
it at the node. Once enabled, an agent with host access can do whatever the wssp
daemon user can do: host commands and host file tools (inside the configured
roots) run as the daemon user, including Incus administration if the daemon user
has it. They can reach every sandbox on that node, including other users'
sandboxes in shared pools, change that node's settings and read the daemon's own
credential. **Own sandboxes only does not limit host commands or host file
tools.** `host_list` filters out foreign hosts while preserving the native
bounded pagination cursor.

The node-local gate stops remote/dashboard/credential raises and accidents, not
an agent that already has host exec. The emergency stop is the dashboard
lower (a durable server-side veto the node cannot undo) plus revoking the
credential. The veto persists after off reports and reconnects; on reports
trigger another lower request. Only a live owner browser session can choose
**Allow again**, which lifts the block without enabling the node setting.
Processes started outside the daemon's process tree, such as cron jobs and
systemd user units, are not stopped by lowering.

Raise settings in a local login session on the node. Dashboard host terminals
are refused by the `WSSP_HOST_TERMINAL` marker and the raise gate's ancestry
check.

## Tools and results

The [generated coverage table](mcp-tool-coverage.md) lists all 49 tools, their
required scopes, their service actions, and every action without an MCP tool
with the reason it has none.
Groups cover sandbox list/get/wait/create/stop/start/destroy and lease
(`sandbox_set_timeout`), preview tunnels (ports, get, expose, close),
operation get, command run/start/output/stdin/cancel, processes
list/signal, guest file read/list/write/stat/mkdir/remove/move, owned host
list/get, host command run/get/cancel/queue, host file read/list/write/edit,
pool list/get/create/update/delete and pool host add/update/remove, and
template list/get/create/retire.
A tool is listed only when every required scope is present. Calling a hidden
tool has the same `Tool <name> not found` response as an unknown tool. The same
sandbox, command and file actions from a shell: [docs/guide/cli.md](guide/cli.md).

Every tool has a description that says what it does and what to call next,
and every parameter is described in the tool's input schema (a contract test
refuses a tool or parameter without one).

Input schemas stay inside the JSON Schema subset every model provider accepts,
because a client sends the whole tool list with every model request:
one `type` per node, string `enum`s instead of `const`, closed objects
(`additionalProperties: false`), no `$schema`, `oneOf`, `$ref`, `default` or
`x-*` keywords, and no open maps. `envs` and `metadata` are therefore
advertised as lists of `{name, value}` pairs; the map form `{"NAME": "value"}`
is still accepted. `offload` is one object (`mode`, plus `afterMs` only with
`mode: "after"`). Rules a schema cannot express (exactly one of `argv` or
`script`, of `poolId` or `sandboxHostId`) are in the descriptions, and the
server still validates every call against the full `/v1` contract
(`apps/server/src/mcp/portable-schema.test.ts` lints the advertised schemas).
A strict-mode client that sends `null` for an omitted optional field is read as
omitting it; where `null` means "clear" (`pool_update` limits), resend the
current value instead.

Success responses contain text plus `structuredContent.result`. Errors contain
`structuredContent.error` with `code`, a public `message`, and applicable
`reason`, `retryable`, `retryAfterSeconds`, `idempotencyKey`, and, for
`lease_exceeds_policy`, the allowed `maxTimeoutMs`. A refused argument is
`BAD_REQUEST` with one to eight sanitized `issues`, each a field `path` and a
validation `message`. Paths contain only schema-declared names and array/list
indexes (at most eight segments, each name 1–64 characters); caller-chosen map keys are omitted.
Messages are 1–160 characters. Unknown
arguments are reported on their parent object without naming the unknown key.
Reasons use schema bounds or fixed public hints, never submitted values. The
same issue shape appears in `/v1` `error.issues` and dashboard oRPC
`error.data.issues`. These bounds apply to typed request-input errors; untyped
BAD_REQUEST data is never rendered as argument issues. JSON-RPC transport and
OAuth protocol errors retain their protocol envelopes. Internal exception messages are never returned. Host file text/output is masked by the daemon.

Host tools (`host_get`, `host_command_*`, `host_file_*`) take a host `id` from
`host_list`. Another user's host, an owned host outside the credential's host
grant, a slug and an id that does not exist all answer the same
`sandbox.host_not_found`, like the pool setup tools below. The answers are
byte-identical except for the per-call values: an `idempotencyKey` the tool
generated because none was passed. A credential
without the tool's scope does not see the tool at all.

Command execution can wait at most 60 seconds. `command_run` starts once, returns
bounded output pages and a final command result (including exit code), or a
receipt and cursor when the wait or output bound is reached. Continue with
`command_output`; a timeout detaches without starting another command. Host
commands return status and bounded, base64-encoded stdout/stderr with absolute
masked-byte offsets; pass those offsets to `host_command_get`. A `timeoutMs`
above the node's command cap (default 600 s) is lowered to the cap: `endsBy`
in the answer is the real deadline, and the command ends `timed_out` there.
A finished command always reports its end state, never `host.node_offline`.
An `interrupted` command carries `reason`: `disconnected` (the node's
connection ended or its daemon stopped), `policy_changed`, `supervisor_failed`
(the host's journal says why) or `output_failed`. A finished command's output
stays readable from the node while it keeps the connection that ran it, for
its 64 most recently finished commands, and while agent access is on. Otherwise
the answer has the recorded state, exit code and reason with empty output.

Guest file read/list/stat/mkdir/remove/move and `process_list` first create
native operations. With `operations:read` (and the scopes the native result read
needs: `file_move` also needs `files:read`), the tool waits up to `waitMs` (at
most 60 seconds) and returns captured base64 file bytes or the operation result.
Otherwise, or while it is still pending, it returns the operation receipt. To
continue a pending read, list or stat, repeat the original arguments with its
`operationId`; this does not create a new operation. A pending mkdir, remove or
move is continued by repeating the call with the same `idempotencyKey`. `file_read` accepts byte `offset` and `maxBytes` (up to 256 KiB).
`file_write` accepts at most 256 KiB of UTF-8 text, uses the native resumable
upload store, and returns its commit receipt.

`process_list` items carry a `process` object; pass it unchanged to
`process_signal` (SIGTERM, SIGINT, SIGHUP or SIGKILL; SIGKILL cancels the
command like `command_cancel`). `sandbox_set_timeout` sets the lease counted from
now (`POST /v1/sandboxes/{id}/timeout`). `sandbox_start` is the CLI's
`wssp sandbox start`: a cold start of a `STOPPED` sandbox, optionally with a new
lease; follow its `operationId` with `operation_get`, then `sandbox_wait_ready`.

`process_list` with `all: true` returns the sandbox's command history instead
of the live process list: one bounded page (`limit`, `cursor`), newest first,
with operation ID, argv (script bodies, environment and stdin are never
included; literal argv is), `runningSince`, `endedAt`, state, exit code and whether it
was started detached. It needs `commands:read` and creates no operation.
To advance, pass the returned `nextCursor` as `cursor` on another call with
`all: true` for the same sandbox. `operationId` and `idempotencyKey` apply
only to live listings. `runningSince` is the host-confirmed start time, or
`null` before confirmation. It stays set after the command ends.
`command_start` starts a background command with no timer unless you supply a
positive `timeoutMs`. It runs until it exits, is stopped with `command_cancel`,
reaches its explicit timeout, or its sandbox stops (including lease expiry) or
is destroyed. A host reload or update drains running commands up to its quiesce
limit, then stops the rest. An outage also ends the command if it lasts longer
than the host’s `max_carry`. For a day-long command, arrange a lease that lasts
at least a day. `command_cancel` accepts only command operations.

`command_run` keeps the 120-second default. Command output stays readable until
sandbox destruction or quota eviction. The sandbox converges to 64 MiB plus
active command windows, evicting the oldest commands’ output first among
inactive commands. Evicted output reads as `OUTPUT_EXPIRED` (410).

Every mutating or operation-creating tool except the preview-tunnel ones accepts
an optional `idempotencyKey` with the same validation as `/v1`'s `Idempotency-Key`. When omitted, a key is
generated and returned on success or service failure. Retain the key and retry
the exact same arguments after a lost response; changing arguments under that
key can produce an idempotency conflict. Host read/list POST operations preserve
the native requirement for a key as well. Host file writes and edits replay from
the key like `/v1`: the same credential, key and arguments return the stored
result without touching the file again, and different arguments return
`sandbox.idempotency_conflict`. If the node was lost after the change was sent,
the key answers `host.file_outcome_unknown`; read the file before writing again
under a new key. Node access policy and resource
permission failures require a person or operator decision; they should not be
retried blindly. Retryable capacity failures include the deployment's
`CAPACITY_RETRY_AFTER_SECONDS`; nonretryable failures omit retry delays.

An authority change that commits while a tool call runs (any admin write, or a
change to this credential or its owner) re-reads the credential. If it was
revoked, expired, its grant rotated or its scopes or resource grants changed,
the call is ended at once. Otherwise the call finishes; if its result was
withheld it is the tool error `key.authority_changed` (`retryable: true`,
`retryAfterSeconds: 1`, the `idempotencyKey`): retry the same tool call with the
same key. No response bytes leave while that re-read runs, after a re-read
that does not answer within five seconds (the call is ended), or once the
credential or the presented OAuth access token has expired. A credential whose
authority is still moving when the request arrives gets HTTP 503 with
`Retry-After: 1` and the same code, never 401.

### Preview tunnels

`sandbox_tunnel_ports` changes the declared ports and can enable tunnels on a
running workload. You can also declare ports at create with `network.tunnelPorts`.
`sandbox_tunnel_expose` opens the tunnel (poll `sandbox_tunnel_get` until
`connected`) and `sandbox_tunnel_close` closes it. Access links
(`wssp sandbox ports link`) and their revocation have no tool: a link is a
bearer secret for a person's browser, and one an agent minted would land in its
transcript and its model provider's logs. As with the CLI's `wssp sandbox ports`
commands, the native tunnel calls take no idempotency key, so these tools accept
none and return none. A retry is harmless: exposing the same ports again returns
the tunnel unchanged (a tunnel in `error` is tried again, as a fresh expose
would) and closing a closed tunnel returns it as closed; after a
lost expose or close reply, `sandbox_tunnel_get` shows the current exposure.
After a lost port-change reply, `sandbox_get` shows the current declaration
with the `sandboxes:read` scope. Repeating the same add and remove applies
them to the current declaration.

### What MCP leaves out

MCP covers the CLI's sandbox surface except what needs a long-lived
bidirectional stream: `wssp sandbox shell`, `forward` and `ssh`
(`sandboxes.connect`) and process attach (`processes.connect`). MCP never holds
`sandboxes:connect` (decision 11-18); run commands with `command_run` /
`command_start` instead. Key self-management (`GET`/`DELETE /v1/key`) and
credential self-inspection stay with the person, and some service actions
(template builds and availability, sandbox rename and
probe, webhooks, the CLI-login vault, host storage pools, pool capacity) have no
tool, and neither do preview-tunnel access links (person-only, above). The coverage table lists each such action with its reason; a contract test
keeps that list exactly the actions no tool reaches.

### Following a sandbox create

`sandbox_create` returns at once with `sandboxId`, `name`, `operationId` and the
create operation's `state` (usually `QUEUED`); the VM is not ready yet. Call
`sandbox_wait_ready` with `id` = `sandboxId` (it waits up to 60 seconds; call it
again while the sandbox is still starting) until the sandbox is `READY`, then
`command_run`. Both `GET /v1/sandboxes` and `sandbox_list` list every visible
non-deleted sandbox by default, including ones still starting.

`operation_get` (scope `operations:read`) follows any operation another tool
returned, like `GET /v1/operations/{id}`: it waits up to `waitMs` (default and
maximum 60 seconds) while the operation is pending and returns its state,
outcome, `sandboxId` and, on failure, `errorCode`. A create queued for capacity
answers at once. Only the owner's operations are visible; another user's
operation and an id that does not exist give the same not-found error. As on
`/v1`, a credential limited to its own sandboxes or to an allowlist gets
`FORBIDDEN` for the owner's other operations.
Only `RUN_COMMAND` operations carry `runningSince`, with the same value as
in command history.

A mutating tool whose receipt is `FAILED` (for example `template_create` with an
image alias that is not on the host) also returns the receipt's public
`errorCode`, the same code `GET /v1/operations/{id}` shows under the same
redaction, plus `errorMessage` from the error catalog when the code is in it.
Only a receipt recorded under the calling credential is read this way.
Stored failure text is never returned. `operation_get` adds the same
`errorMessage`. For `template_create` with `hostId`, `imageRef` must be an Incus
image alias on that host (`ubuntu-dev`, `local:ubuntu-dev`), not a fingerprint;
with `poolId` and `memberId` it is the image's exact fingerprint.

## Setting up pools and templates

With `setup:write` an agent can set up pools and templates for its person, like
the dashboard **Pools** page:

| Tool               | Required scopes                           | Does                                                                                    |
| ------------------ | ----------------------------------------- | --------------------------------------------------------------------------------------- |
| `pool_list`        | `pools:read`                              | Pools the credential may use (the `/v1` pool shape)                                     |
| `pool_get`         | `pools:read`                              | One pool; with `hosts:read` also its first 100 members                                  |
| `pool_create`      | `pools:read`, `setup:write`               | Create a pool (slug, label, optional `maxLeaseMs`)                                      |
| `pool_update`      | `pools:read`, `setup:write`               | Change an owned pool's settings                                                         |
| `pool_delete`      | `pools:read`, `setup:write`               | Delete an owned pool; `confirm` must be `"DELETE"`                                      |
| `pool_host_add`    | `pools:read`, `hosts:read`, `setup:write` | Add one of your own hosts to an owned pool                                              |
| `pool_host_update` | `pools:read`, `hosts:read`, `setup:write` | Enable or disable your own host in an owned pool                                        |
| `pool_host_remove` | `pools:read`, `hosts:read`, `setup:write` | Remove your own host from an owned pool                                                 |
| `template_list`    | `templates:read`                          | Templates the credential may use                                                        |
| `template_get`     | `templates:read`                          | One template and its 50 newest revisions                                                |
| `template_create`  | `templates:write`, `setup:write`          | Register a template, like `POST /v1/templates`                                          |
| `template_retire`  | `templates:write`, `setup:write`          | Archive an owned template (no new creates from it); `confirm` must be `"RETIRE"`        |
| `template_delete`  | `templates:write`, `setup:write`          | Permanently delete an archived template when unreferenced; `confirm` must be `"DELETE"` |

`templates:write` alone gives an agent no template write tool: every template
write also needs `setup:write`.

What an agent can and cannot change:

- Only pools the person owns. A pool shared with the person, another user's
  pool and a pool that does not exist all answer the same
  `sandbox.pool_not_found`.
- Only hosts the person owns and the credential's host grant includes. Another
  user's host, a host contributed by someone else into an owned pool, a host
  outside the grant and a host that does not exist all answer the same
  `sandbox.host_not_found`. Disabling or removing a contributed host stays in the dashboard.
- Creating a pool needs a credential over all usable pools; a credential
  limited to selected pools is refused with `FORBIDDEN`.
- Lowering a pool's `maxLeaseMs` also shortens sandboxes already running in it.
- Sharing stays with a person: share grants and their lease policy
  (`unlimitedLeaseForShares`), invitations, contributions to other users' pools,
  host enrollment and host tokens have no tool.
- Deleting a pool works as on the dashboard: new placement in it stops, but
  live sandboxes in it are not stopped (destroy them first if they should go),
  its shares and invitations are cleared, and its slug stays reserved.

Pool writes, `template_retire`, and `template_delete` replay from their `idempotencyKey` per
credential and tool for 24 hours. The receipt is a database row written in the
same transaction as the change, so it exists exactly when the change committed:
a lost reply, a dropped connection or a server crash never lets the same key run
the change twice, and a call that changed nothing leaves no receipt, so the same
key can be retried. The receipt holds hashes of the key and the arguments and the
ids the change touched, nothing else.

The same key with the same arguments returns `replayed: true` and does not repeat
the change: pool create, update and host add/update return a fresh, fully
authorized read of the pool (an error if the pool is no longer visible), and
delete, host remove and retire return the ids they touched with `ok: true`. A
replay is authorized again, so a revoked or narrowed credential is refused. The
same key with different arguments returns `sandbox.idempotency_conflict`. A
second call with the same key that races the first waits for it and then
replays its result; if the first is still deciding, it returns a retryable
`CONFLICT` with `retryAfterSeconds`.

`template_create` uses the native template receipt, like `POST /v1/templates`,
and also needs `setup:write` when it is admitted, when it is replayed and when
the template is written; removing `setup:write` from a grant refuses a call
already in progress.

## Rate limits

All buckets use Valkey, are shared across replicas, and fail closed:

| Boundary                   | Budget per minute | Key           |
| -------------------------- | ----------------- | ------------- |
| MCP before authentication  | 300               | Client IP     |
| MCP after authentication   | 120               | Credential ID |
| Sandbox creates and starts | 30                | Credential ID |
| Host command starts        | 30                | Credential ID |
| Setup writes               | 30                | Credential ID |
| OAuth protocol requests    | 120               | Client IP     |
| OAuth consent/continue     | 30                | Client IP     |
| OAuth dynamic registration | 5                 | Client IP     |

Sandbox creates and starts are `sandbox_create` and `sandbox_start` (both boot
a VM). Setup writes are every tool that needs `setup:write`. Existing native service
owner/write budgets (including the owner's pool write budget) and browser auth
limits also apply.
A limit refusal includes `retryable: true` and `retryAfterSeconds`. HTTP admission
refusals also send `Retry-After`; tool-call refusals carry the delay in their MCP
structured error. Infrastructure failures refuse admission with 503.

## Claude Code

Local transport smoke tested with Claude Code 2.1.332 (MCP `2026-07-28`) using fixture data and mocked authentication. Live deployment and OAuth verification are pending. The installed CLI's `claude mcp add --help` confirms HTTP transport and headers:

```sh
claude mcp add --transport http wssp https://HOST/mcp
```

Authenticate through the client's OAuth flow, or configure an agent token:

```sh
claude mcp add --transport http wssp https://HOST/mcp --header "Authorization: Bearer wssp_agent_REPLACE_WITH_YOUR_TOKEN"
```

## Codex

Local transport smoke tested with Codex 0.172.0 (stateless MCP `2025-06-18`) using fixture data and mocked authentication. Live deployment and OAuth verification are pending. Add this to `~/.codex/config.toml`:

```toml
[mcp_servers.wssp]
url = "https://HOST/mcp"
bearer_token_env_var = "WSSP_AGENT_TOKEN"
```

Set `WSSP_AGENT_TOKEN` in the environment used to launch Codex. For OAuth, omit
`bearer_token_env_var` and run:

```sh
codex mcp login wssp
```

The installed CLI supports explicit comma-separated scopes, for example:

```sh
codex mcp login wssp --scopes sandboxes:read,hosts:read,offline_access
```

## Consent integration contract

The web consent page submits a cookie-authenticated JSON POST to
`/api/auth/oauth2/consent`, retaining Better Auth's Origin/CSRF checks:

```json
{
  "accept": true,
  "oauth_query": "SIGNED_QUERY_FROM_THE_CONSENT_URL",
  "scope": "sandboxes:read hosts:read offline_access",
  "resourceMode": "ALL_OWNED",
  "poolMode": "ALL_USABLE",
  "ownSandboxesOnly": true,
  "hostIds": [],
  "templateRevisionIds": [],
  "poolIds": [],
  "credentialIds": []
}
```

`scope` is an explicit space-separated subset of the signed request. Include
`offline_access` only if it was requested and refresh access was approved.
`ALLOWLIST` uses the same validity and ownership rules as SDK key creation;
host execute/file scopes require at least one directly selected owned host.
The resource mode is required; omitting `ownSandboxesOnly` means `true`.
A denial sends `accept: false` with the same `oauth_query`. On success follow
the returned `{redirect: true, url}`. Storage failures withhold the code and
forget the approval. The server binds consent recording through
`bindMcpGrantServices`, and binds grant revocation through
`bindMcpGrantTokenRevocation` when constructing the app.
