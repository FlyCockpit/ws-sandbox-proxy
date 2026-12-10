# WS Sandbox Proxy guide

WS Sandbox Proxy (`wssp`) is a self-hosted sandbox control plane. You run the
server (API, dashboard, Postgres, Valkey) and enroll your own Linux machines as
**hosts**. Each host runs the `wssp host run` daemon, which dials out to the
server over WSS and drives **Incus KVM virtual machines**. A **sandbox** is one
such VM, booted from a **template** you registered on that host. Your programs
reach sandboxes through the `/v1` HTTP API (or the `@wssp/sdk` TypeScript
client, or the [`wssp` CLI](./cli.md)), agents can use [MCP](./auth-planes.md#mcp-plane), and you reach them in the browser
through the dashboard, including a terminal.

Every resource has one user owner; there are no organizations or teams.
[Shared pools](./pools.md) can place your sandboxes on another owner's nodes
under explicit grants. Those node owners have full local access to your guests.
Pool use never grants host access to someone else's node. Administrators see
cross-owner **metadata** only; an admin role never grants command, file or terminal access to someone else's sandbox.

## Pages

| Page                                                               | What it covers                                                                                                                                                                                                                                                      |
| ------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [Authentication planes](./auth-planes.md)                          | Browser sessions, API keys, MCP tokens/OAuth grants, host credentials and scoped host access                                                                                                                                                                        |
| [Host pools](./pools.md)                                           | Pool/member management, placement, grants and capacity fallback                                                                                                                                                                                                     |
| [Hosts](./hosts.md)                                                | Host prerequisites, enrollment, the systemd service, signals, upgrades, drain, credential rotation                                                                                                                                                                  |
| [Templates and images](../operations/templates.md)                 | Preparing and registering an Incus VM image (guest agent, user and HOME, tools)                                                                                                                                                                                     |
| [Template builds](./template-builds.md)                            | Building a template revision from a recipe or Dockerfile subset in a build VM: steps, limits, egress, context, start/ready commands, rebuild on miss                                                                                                                |
| [Sandboxes and operations](./sandboxes.md)                         | Lifecycle, leases and expiry, operations, idempotency and unknown outcomes, commands, bounded files/tracked-process panels and controls, file transfers                                                                                                             |
| [agent-browser recipe](./recipes/agent-browser.md)                 | A tested Ubuntu 26.04 browser template, Chrome sandbox modes, egress and capacity                                                                                                                                                                                   |
| [Network egress](./network.md)                                     | Open-by-default egress, allowlist mode, what is always blocked, foreign-host consent, refusal reasons, what a domain grant really means                                                                                                                             |
| [Sandbox terminal](./terminal.md)                                  | The browser shell: attach model, security properties, limits                                                                                                                                                                                                        |
| [Shells, port forwards and ssh from the CLI](./connect.md)         | `wssp sandbox shell`, `wssp sandbox forward` and `ssh <name>.wssp` (`wssp ssh`, `wssp ssh-config`): tty and no-tty modes, forwarding to the sandbox's loopback, scp/sftp/rsync, VS Code and Gateway, access, exit status, why a session ends                        |
| [ssh, VS Code, rsync and sftp](./ssh/README.md)                    | Step-by-step guides for `ssh <name>.wssp`: setup, [plain ssh](./ssh/ssh.md), [copying files](./ssh/files.md), [VS Code Remote-SSH](./ssh/vscode.md), [JetBrains Gateway](./ssh/jetbrains.md), troubleshooting                                                       |
| [Webhooks](./webhooks.md)                                          | Signed event deliveries: events, payloads, verification, retries, destination rules, operator setup                                                                                                                                                                 |
| [Preview tunnels](./tunnels.md)                                    | Optional: share declared guest ports through a tunnel server; admin setup, node install, lifecycle, limits                                                                                                                                                          |
| [Sandbox tool sign-ins](./cli-logins.md)                           | Signed-in CLIs in sandboxes: logins, accounts and instances, pause, sharing, selection and resume pins, attach/free, login sandbox and upload, copy-back and recovery, webhooks, scopes, limits, security model, and the definition format with user-owned examples |
| [Using the CLI](./cli.md)                                          | `wssp login`, `whoami`, `logout`; sandbox, command, file, tunnel and template commands; exit codes, JSON output, CI variables and local state                                                                                                                       |
| [TypeScript SDK](../../packages/sdk/README.md)                     | `@wssp/sdk` with compiled examples                                                                                                                                                                                                                                  |
| [CLI reference](../../apps/cli/docs/cli-reference.md)              | Every `wssp` command and flag (generated)                                                                                                                                                                                                                           |
| [Deployment](../operations/deployment.md) and [infra](../infra.md) | Running the server: images, environment, schema, proxies                                                                                                                                                                                                            |

The wire-level contracts behind these pages live in [docs/design](../design/README.md).

Host commands and file tools require explicit scopes and node-local opt-in on
a node owned by the credential's user. The daemon is an Incus admin, so these
tools can reach every sandbox on that node; **Own sandboxes only** does not limit
them. See [node settings](./hosts.md#node-settings-for-agents-and-terminals) and
[ADR-006](../design/adr-006-agent-host-access.md).

## Names and labels

Every name, label or title you choose (your user name, host and pool labels,
template labels, login, account and instance names, SDK key, agent token,
host token and `wssp login` key names, webhook descriptions, a template's
guest version) is one line of visible text. Line breaks, tabs and other
control characters (C0, DEL, C1), the line and paragraph separators U+2028 and
U+2029, the text-direction embeddings, overrides and isolates
(U+202A–U+202E, U+2066–U+2069) and the invisible ZERO WIDTH SPACE, WORD
JOINER, invisible operators and BOM (U+200B, U+2060–U+2064, U+FEFF) are
refused with a message naming the character and the field, in the dashboard,
over `/v1` and MCP, in the SDK and in the CLI. Zero-width (non-)joiners
(U+200C, U+200D), the direction marks right-to-left keyboards type (U+061C,
U+200E, U+200F), emoji, right-to-left scripts and combining marks are fine.
Every such name can therefore be typed into a confirmation field and shows on
one line. Login definition display names follow the same rule when a
definition is added. MCP application names (registered by the application,
not by you) are cleaned the same way instead of refused.

The database enforces the same rule. Upgrading to the release with this rule
rewrites stored names that break it once, while it briefly holds writes to
the affected tables: each run of refused characters becomes one space and the
ends are trimmed; a name left empty falls back to the slug (hosts, pools,
templates), the address before `@` (users), the row id (logins, keys, tokens)
or no name (accounts, instances, MCP applications); a login, account or
instance name that would then clash with another one in the same place gets
` (<id>)` appended (shortened to stay within the 80-character limit). Each
rewritten row is listed, without its text, in the `display_text_repair` table
(`tableName`, `columnName`, `rowId`, `repairedAt`). Names without such
characters are never changed.

## What is not supported

These are deliberate, current limits, not hidden features:

- **Builds are VM builds, not OCI.** A [template build](./template-builds.md)
  runs a recipe (or a Dockerfile subset) inside a KVM build VM started from
  one of your templates. WS Sandbox Proxy does not pull OCI/Docker images, and a build
  has no layer cache and no multi-stage, `ADD`, `CMD` or `ENTRYPOINT`. The
  first base template is either the tested community image
  ([New template → From a community image](../operations/templates.md#community-bases))
  or an Incus `virtual-machine` image you prepare on a host yourself
  ([templates](../operations/templates.md)).
- **No snapshots, restore or fork.** Those entry points answer
  `UNSUPPORTED_CAPABILITY` until they are separately specified. Stop keeps the
  disk; that is the only persistence.
- **Immutable VM size.** Native API/SDK create selects CPU and guest RAM; stop
  and cold reconnect retain that size. Resize, disk sizing and CPU-sum quotas
  are unsupported. The dashboard offers optional size overrides at create.
- **No memory pause.** Stop shuts the VM down; a cold reconnect boots it again.
- **No guest port URLs, volumes, file watches or host-directory mounts.**
  Guest paths are the VM's own filesystem.
- **Linux-only hosts.** Run the outbound `wssp host run` daemon on a spare
  Linux machine with Incus and KVM. The CLI's user commands also run on macOS
  and Windows; Mac nodes are planned for 1.1.
- **One server replica.** Host relay sessions, in-process credential
  revocation and the transfer spool assume a single control-plane server process (a dedicated worker container is
  optional).
- **E2B is a reference, not a compatibility target.** The native `/v1` API is
  the product API; see [E2B parity notes](../design/e2b-parity.md).

Template discovery separates logical identities, exact revisions and per-host
availability. Create uses a template selector plus exactly one pool or explicit host.
The dashboard keeps template selection independent of placement. Follow the
[SDK resource-grant walkthrough](./auth-planes.md#minting-sdk-resource-grants)
and the [pool dashboard walkthrough](./pools.md#dashboard-walkthrough) after
enrolling hosts.
