# Changelog

All notable changes will be documented here, following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- `wssp template create --community`, `wssp template builds start|cancel|logs` and `wssp sandbox capture --template|--new-template` create, build and capture templates from the CLI. They need an SDK key with `templates:write` and `templates:build`; `COPY` build contexts are not uploaded by the CLI yet. See docs/guide/cli.md#creating-building-and-capturing-templates.
- `wssp pool list|get` and `wssp host list|get` show the pools and hosts your user login can see (human output or `--json`). `wssp host list|get` work on every platform and need no host enrollment. See docs/guide/cli.md#pools-and-hosts.
- Every `--pool`, `--host` and `--template` flag, and `pool get`, `host get` and `template get`, accept an id, a slug or a name. An ambiguous name lists its matches and exits 10. For example, `wssp sandbox create --pool flycockpit` no longer fails with `sandbox.pool_not_found`. See docs/guide/cli.md#names-and-ids.
- `wssp template builds [--template] [--state]` and `wssp template builds get <id> [--wait]` show template builds: state, phase, placement target and failure code and detail (for example `guest_network_unavailable`).
- `GET /v1/template-builds` and `GET /v1/template-builds/{id}` now also accept `templates:read`, so read-only keys and CLI logins can see build status. Build logs, create and cancel still need `templates:build`. Build DTOs carry the owner's placement target (`poolId`, `hostId`).
- Capture into a new private template: `POST /v1/sandboxes/{id}/capture` (and the SDK) accept `newTemplate: { slug, label }` instead of `templateId`. A capture from a community base that names no target now says to use it. See docs/operations/templates.md#capture.
- `wssp login` now requests the access it needs: `--access read|write`, `--pools <id-or-slug,…>`, `--own-only`, `--limit <n>` and `--expires <1|7|30|90>`. The approval page pre-selects the request and shows "This CLI asked for: …"; the approver can narrow it, and granting more than was asked needs an explicit confirmation that the server enforces. `wssp login` warns when the approved grant differs from the request, and falls back to the plain login on servers that do not accept requests yet. See docs/guide/cli.md#log-the-cli-in.
- Settings → wssp CLI: the exact install and `wssp login --server <origin> --access write` commands for this server, and your active CLI logins with revoke.
- Tested Incus versions: `packages/sandbox-contracts/src/incus-versions.json` lists the Incus release series this wssp release was tested on (7.5, 7.6, 7.7), mirrored in [docs/guide/hosts.md § Tested Incus versions](docs/guide/hosts.md#tested-incus-versions). The node daemon now reports its Incus server version in its relay hello (`daemon.incusVersion`; update the server before the hosts, as for every hello change). The dashboard's host card shows it and warns, with a link to the docs, when it is outside the tested series; `wssp host config show` prints it with a warning on stderr (`--json`: `incus`), and `wssp host run` logs the warning when it connects. An untested version is never refused. The docs now recommend holding the Incus package (`sudo apt-mark hold incus`) and upgrading one host first, after an unattended Incus 7.6 → 7.7 upgrade on 2026-12-05 stopped sandboxes on affected hosts.

### Changed

- The sandbox credential vault page "CLI logins" is now "Tool sign-ins for sandboxes" at `/settings/tool-sign-ins`, so it cannot be confused with logging the `wssp` CLI in; the old `/settings/logins` URLs redirect.

### Fixed

- Dashboard polling now pauses completely while browser tabs are hidden (`refetchIntervalInBackground: false` globally and on every polling query), backs off exponentially when consecutive responses report unchanged state (staying within heartbeat freshness windows for connected hosts while dropping idle/offline lists up to 120 s), and shares a single `sandboxHosts.update.overview` query between Hosts / Host Detail and their update cards instead of mounting duplicate observers.
- Authenticated `/rpc/*` requests now run behind a fail-closed coarse per-IP pre-session admission guard (`rl:rpc:pre`, default `1000 / 60 s`) before resolving the Better-Auth cookie session, then charge a dedicated fail-closed per-user Redis bucket (`rl:rpc:user`, default `300 / 60 s`, overridable independently via `RATE_LIMIT_RPC_USER_POINTS` over `RATE_LIMIT_RPC_WINDOW_SECONDS`), while anonymous `/rpc/*` calls (including `wssp login` / `wssp host enroll` device-code exchanges and invalid/expired cookies) keep their own fail-closed per-client-IP bucket (`rl:rpc:ip`, `RATE_LIMIT_RPC_POINTS`, default `100 / 60 s`). Signed-in dashboard polling behind a shared home/office NAT can no longer starve anonymous CLI device-code exchanges on the same IP, and cookie floods cannot drive unbounded session DB lookups.
- The `/rpc/*` HTTP rate limiter now returns the typed oRPC `TOO_MANY_REQUESTS` error envelope (with `data.retryAfterSeconds` alongside `Retry-After`), and the `wssp` CLI treats any HTTP 429 across device-code flows (`wssp login`, `wssp host enroll`) and native/host HTTP calls as rate-limited regardless of response body shape, honoring `Retry-After` within bounded retry windows.
- The `install.sh` installer now prints the exact fix (`chmod go-w '<dir>'`) and the reason when the install directory is writable by other users, and names the owner when another user owns it, instead of only refusing.
- The root egress guard (`wssp-guard`, bumped to `GUARD_VERSION = 2`) now owns per-sandbox L2/L3 anti-spoofing directly in `table netdev wssp_guard` paired with a `table bridge wssp_guard` L2 port gate (pinning each sandbox NIC's deterministic MAC and `<gateway>.2` IPv4, dropping frames from unadmitted/newly-created taps before attachment, and dropping spoofed MAC/ARP/DHCP `chaddr`/IPv4 sources and all IPv6 and non-ARP/IPv4 frames at tap ingress with `policy drop`), and `wssp` disables Incus's `security.mac_filtering`, `security.ipv4_filtering` and `security.ipv6_filtering` keys. This resolves sandbox quarantine on Incus 7.7+ (which moved per-NIC anti-spoofing to `netdev incus` `srcmac.*` chains), removes the `br_netfilter` host prerequisite, and keeps all non-guard `netdev`/`inet`-ingress and non-off-path `bridge` chains fail-closed. **Upgrade note:** drain or stop any running v1 sandboxes (`wssp host drain`), upgrade the `wssp` binary, and run `sudo wssp host guard install --daemon-user <user>` on each host so the root guard upgrades to v2 (`guard_outdated` refuses new sandboxes until upgraded; `install` refuses to upgrade over actively running legacy v1 sandboxes; stopped v1 sandboxes automatically migrate their NIC to v2 on next start).
- Fixed a ~0.7 s `guard table was missing or altered; re-applied` churn loop on hosts running NetBird (whose `externalChainMonitor` watches nftables `NEW_TABLE`/`NEW_CHAIN` events and injects `wt0` `accept` rules into foreign `inet` `input`/`forward` filter chains). `wssp-guard` now performs dead-man renewals and set updates in-place (`flush set` + `add element`), skips nftables writes on verified idle hosts, detects foreign rules in both `inet wssp_guard` and `inet incus` as distinct findings with PID-correlated `nft monitor` attribution, repairs `inet wssp_guard` in-place with verified bi-directional conntrack cleanup without emitting `NEW_TABLE`/`NEW_CHAIN`, and quarantines with `foreign_rules_in_guard_table:<process>` or `foreign_rules_in_incus_table:<chain>` on persistent or Incus-ACL interference. See docs/guide/hosts.md#foreign-rules-in-the-guard-table.
- The `wssp login` approval page could approve read-only access while the approver believed they chose write: pressing Enter in a text field submitted the form with the default access, and switching back to the browser tab could refetch the request and reset the form. Enter no longer submits, the request is not refetched on focus, the Approve button and a live summary say exactly what will be granted, and the approved page echoes the minted grant.
- Pool template builds now retry host-side VM startup failures on another host, up to three attempts, and show the actual starting host, failed attempts and per-host placement blockers.
- Two-factor authentication (`otpauth://`) QR codes now use the deployment's configured display name (`VITE_APP_NAME`, defaulting to `WS Sandbox Proxy`) as the TOTP issuer instead of `wssp` and include an `image` parameter pointing to the deployment's `/pwa-512x512.png` logo, so authenticator apps display the product or deployment name and icon rather than matching unrelated organizations. Existing authenticator entries keep working with their old label until re-added.

## 1.2.1 - 2026-12-07

### Security

- Update `serde_json` from `1.0.154` to `1.0.157` in the Rust workspace lockfile to address `RUSTSEC-2026-0649` (`wssp` was not exposed, as its `RawValue` journal envelopes deserialize directly from JSON bytes rather than a `serde_json::Map`).

### Fixed

- Production access logs now omit successful `GET`/`HEAD` requests to `/health`, `/ready`, and static assets so startup notices (such as the one-time `[bootstrap]` setup token) remain visible in short container log views; errors (`4xx`/`5xx`) and all other requests are still logged.
- Unclaimed first-admin `[bootstrap]` notices are now re-printed every 5 minutes while no active administrator exists and the token is unexpired, stopping immediately once an administrator is created, the token expires, or the server shuts down. See docs/operations/deployment.md#first-admin-without-email.

## 1.2.0 - 2026-12-07

### Added

- First-admin browser setup without SMTP (`/$lang/setup`): on a fresh database with no administrator, the server prints a single-use `[bootstrap]` token in its startup logs (valid for 30 minutes, stored as a SHA-256 digest only) so operators can create the first administrator and optionally enroll an authenticator app in the browser. Existing `SETUP_KEY` (`pnpm deploy:generate-admin`) and SMTP `ADMIN_EMAILS` flows continue to work. See docs/operations/deployment.md#first-admin-without-email.

### Fixed

- Slow hosts now pause storage health polls while a connected expiry observation is in flight and use the 15-second evidence-freshness limit instead of a 4-second timeout, allowing slow hosts to report fresh expiry evidence without backing off indefinitely while never reporting stale or partial evidence as fresh.
- Hosts and sandboxes now show a neutral checking status rather than unavailable while a connected expiry observation is in flight within the 15-second freshness limit.
- Long toast notifications now wrap cleanly into readable cards under localized status titles on narrow phones (`320 px`) without clipping or collapsing, and announce once to screen readers at the appropriate politeness level.

## 1.1.0 - 2026-12-06

### Security

- Update the Better Auth family (`better-auth`, `@better-auth/oauth-provider`, `@better-auth/mcp`, `@better-auth/cimd`) from `1.7.18` to `1.7.29` (with `better-call` `1.4.6`), bringing in upstream's cross-client refresh-family revocation fix plus OAuth, DPoP, CIMD, session, and two-factor hardening.
- Harden Better-Auth browser cookies with the RFC 6265bis `__Host-` prefix (`Secure`, `HttpOnly`, `Path=/`, no `Domain`) on HTTPS/production deployments (`plain-HTTP` dev keeps unprefixed cookies). **Upgrade note:** upgrading an existing deployment signs browser sessions out once as legacy `__Secure-` cookies are no longer read (CLI credentials, host tokens, SDK keys, agent tokens, and OAuth grants are unaffected).
- Prefer hybrid post-quantum key exchange (X25519MLKEM768) for TLS in the `wssp` CLI and node daemon (`rustls` non-FIPS `aws-lc-rs` provider with `prefer-post-quantum`, retaining classical fallback and TLS 1.2/1.3).

### Added

- Dashboard host updates with dead-man rollback. See docs/guide/hosts.md#dashboard-updates.
- Update all eligible hosts in sequence, bound to the starting browser session. See docs/guide/hosts.md#dashboard-updates.
- Host commands to control remote updates and pin a release mirror. See docs/guide/cli.md#host-updates.
- Update-only mode and a stable update channel for older relay protocols. See docs/design/host-update-channel.md#hello-and-classification.
- A guard-upgrade-needed path with a host-local install command. See docs/guide/hosts.md#dashboard-updates.

### Fixed

- Deleting a host while a remote update or update batch is in progress no longer triggers deadlocks or internal errors; batches cleanly skip deleted hosts and continue.
- Non-default locale pages now wait for their locale bundle past 3 seconds (up to a 15-second stall ceiling, with one online retry and immediate offline fallback) instead of hydrating prematurely with default-locale fallback strings on slow connections.
- In-flight MCP responses now enforce an unenrolled owner's forced-2FA enrollment grace deadline synchronously before each delivered chunk, even when no authority mutation occurs between admission and deadline expiry.
- Per-archive `.sha256` release checksum files no longer carry a trailing blank line that triggered format warnings in macOS `shasum -a 256 -c`.

## 1.0.1 - 2026-12-03

### Added

- macOS and Windows builds of the CLI's user commands, installed from the server's `/install.sh` or `/install.ps1`, or via Homebrew on macOS; `wssp host` refuses on both platforms, and Mac nodes are planned for 1.1. See docs/guide/cli.md#install.
- A Homebrew formula published by every release for macOS and Linux: `brew install flycockpit/tap/wssp`. See apps/cli/docs/releasing.md.
- A checksum-verified Windows installer at each server's `/install.ps1`. See docs/guide/cli.md#install.
- `docker-compose.selfhost.yml`: run the published images with Postgres, Valkey and automatic HTTPS. See docs/operations/self-hosting.md.
- `pnpm dokploy:config --environment production` takes a `vX.Y.Z` release tag and pins its commit. See docs/operations/deployment.md.
- `GET /ready` reports the server `version` next to its `commit`. See docs/infra.md#health.
- Signed build provenance for the app and worker images, and an SBOM for each platform image. See apps/cli/docs/releasing.md#verifying-a-release.
- A private security reporting address, security@flycockpit.app, next to the repository's private advisories. See SECURITY.md.

### Changed

- The server's `/install.sh` installs the CLI on macOS as well as Linux. See docs/guide/cli.md#install.
- The Dockerfiles no longer take the `TURBO_TOKEN` and `TURBO_TEAM` build arguments; nothing set them.
- GitHub Releases no longer carry cargo-dist's `source.tar.gz`, which held only `apps/cli` and did not build. Use the release tag's "Source code" archive, which is the full repository.

### Fixed

- The first administrator of a self-hosted server can be created without a checkout: the server image now carries `scripts/deploy-generate-admin.mjs`. See docs/operations/self-hosting.md.
- Once the setup link creates the administrator, the header and the sign-in page stop offering to set up the server without a reload.
- A signal that arrives while the node daemon's relay write is blocked no longer drops its connection.
- The MCP endpoint reports the server's own version in `initialize` instead of a fixed `1.0.0`.

## 1.0.0 - 2026-12-02

First release.

### Added

- Owner-scoped Incus KVM sandboxes on enrolled Linux hosts, with host pools and capacity-aware placement.
- Native HTTP API (`/v1`) and TypeScript SDK (`@wssp/sdk`) for commands, streamed output, files and resumable transfers, plus an MCP endpoint for agents.
- MCP tools for the CLI's sandbox file, process, lease and preview-tunnel actions, and `operation_get` to follow an operation to its result. See docs/mcp.md.
- MCP pool and template setup tools behind `setup:write`, an MCP-only scope a person ticks at consent. See docs/mcp.md#setting-up-pools-and-templates.
- MCP connections gain permissions by re-authorizing from the agent and approving again; the Connected apps list shows each application's name and when it was last used. See docs/mcp.md.
- A request whose result is withheld by a concurrent authority change, while its credential stays valid, answers the retryable `key.authority_changed` (retry with the same idempotency key where the call takes one). See docs/mcp.md.
- Agent host commands on your own nodes (off until enabled at the node), and commands an agent queues for you, typed into a host terminal without pressing Enter. See docs/guide/terminal.md.
- Host terminals start bash without startup files. See docs/guide/terminal.md#owner-host-terminal.
- Localized web dashboard with browser terminals and PWA support.
- VM template builds from JSON recipes or a supported Dockerfile subset, community base templates, template capture and image distribution. A build no host can run is refused up front (`template.build_no_builder`).
- Disk offload of stopped sandboxes to the image store.
- Open egress by default behind a node nftables guard, with optional destination allowlists.
- Write-only CLI-login credential vault and signed webhooks.
- Linux CLI (`wssp`) and outbound node daemon (`wssp host …`), installed from GitHub Releases with a shell installer; static musl binaries for x86_64 and ARM64.
- CLI user side: `wssp login` (browser-approved device flow), `wssp sandbox …`, `wssp template …`, all with `--json`. See docs/guide/cli.md.
- Connect plane (`wssp.connect.v1`): `wssp sandbox shell` (interactive or piped, remote signals and exit status) and `wssp sandbox forward` (local TCP ports or a Unix socket to the sandbox's own loopback). See docs/guide/connect.md.
- `ssh <name-or-id>.wssp` with plain OpenSSH (`ssh`, `scp`, `sftp`, `rsync`, `-L`/`-D` forwards, VS Code Remote-SSH, JetBrains Gateway) through `wssp ssh-config`, with no SSH keys or passwords. The CLI's `ssh` feature vendors russh 0.65.4 with a small flow-control patch (`third_party/`). See docs/guide/connect.md#ssh.
- `wssp host service install|status|uninstall`: the node daemon as a systemd user service, written for the running binary, with lingering checked and a unit that stops instead of spinning when its binary is missing (Linux; macOS is planned for 1.0.1). See docs/guide/hosts.md#run-as-a-service.
- Server and worker images on GHCR with a guarded Prisma Migrate runner (committed migrations, delayed removals) and backup/restore commands.
- Node 26.13.1 runtime and pnpm 12.18.0 tooling.

### Operator notes

- **Upgrades:** update the server before the node daemons, and run server, daemons and CLI from the same release. The relay accepts exactly protocol 1.0 and refuses any other version. See docs/guide/hosts.md.
- **Egress guard:** every node needs the root-owned guard (`sudo wssp host guard install --daemon-user <user>`); without a healthy guard a node takes no new sandboxes. See docs/guide/network.md.
- **Guests:** shells, forwards and SSH need systemd 254 or later in the guest image.
- **Backups** are off by default; `BACKUP_ENABLED=true` needs a usable destination or every migrating start fails. See docs/operations/backup-and-restore.md.
- **Forced 2FA:** the 24-hour enrollment grace counts from account creation, so turning on forced 2FA for non-admin users applies at once to accounts older than a day. See docs/operations/production-hardening.md#forced-two-factor-authentication.
