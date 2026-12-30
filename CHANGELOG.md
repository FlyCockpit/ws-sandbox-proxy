# Changelog

All notable changes will be documented here, following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Unreleased

## 1.8.3 - 2026-12-30

### Upgrade notes

- **Update every host daemon first, then the server.** A 1.8.2 server accepts 1.8.3 hosts, so the server can be upgraded later. A 1.8.3 server refuses workload registration from older daemons. Update a host with `curl ... /install.sh | sh`, then `wssp host service install` or `systemctl --user reload wssp-host`. No guard reinstall and no database migration.

### Changed

- Refreshed npm and Cargo dependencies within the release-age policy.

### Fixed

- A host stays connected when a replaced command still has unread output.
- A command that ended while its input was still being written reports its real result instead of an unknown outcome.
- The SDK reports a command that never started at once, with its real error, instead of waiting for the deadline and saying that it may continue.

## 1.8.2 - 2026-12-28

### Upgrade notes

- **Coordinated upgrade (host relay): upgrade the server and every host daemon together.** A 1.8.2 server refuses workload registration from older daemons until they are updated to `1.8.2`. Upgrade the server first, then update every enrolled host (`curl ... /install.sh | sh`, then `wssp host service install` or `systemctl --user reload wssp-host`), and then reinstall the guard on Incus hosts (next note).
- **Incus hosts: reinstall the guard (`sudo wssp host guard install --daemon-user <user>`) to pick up this fix.** The DNS-policy refresh now asks the guard to hold one sandbox bridge before it makes Incus rebuild that bridge's ACL rules; an older installed guard answers the new requests as malformed and the refresh continues without the hold, keeping the previous (quarantine-prone) behavior.
- The server applies one additive database migration (two indexes on the sign-in tables). A 1.8.1 server still starts on the migrated database.

### Security

- The egress guard no longer quarantines a whole Incus host while wssp publishes a changed DNS policy. When an allowed domain's addresses change, the `raw.dnsmasq` PATCH makes Incus rebuild the sandbox bridge's ACL rules one chain at a time; the guard used to read the half-built rules as foreign-rule tampering and cut every sandbox on the node. wssp now asks the guard to pause only that bridge (verified cut: not admitted, tap drop-all, bridge gate read back), publishes, and releases the bridge when the rules are complete. The hold also closes the window in which the sandbox could open a connection the restored ACL would then carry. A hold that is not released (the publication failed) expires by itself after 30 s, missing chains on a held bridge are never foreign but a genuinely foreign rule on it still quarantines at once, and a failed hold aborts the publication before the rebuild starts.
- Changing a password now deletes the account's unspent password-reset links that were sent before the change.
- Password-reset and verification emails are sent in the background, so response times no longer reveal whether an address has an account.

### Changed

- A host now allows 16 file transfers at once (was 4), 8 per creator. The byte limits did not change. A refusal names the limit that was reached.
- The guard records why it quarantined a sandbox and how long the cut lasted, and `wssp host guard status` reports it.
- Refreshed npm and Cargo dependencies within the release-age policy.

### Fixed

- The login proxy accepts a different login on a reused connection.
- The server waits for the database before its start-up work, so a slow database no longer breaks the first start.

## 1.8.1 - 2026-12-17

### Upgrade notes

- **Coordinated upgrade (host relay): upgrade the server and every host daemon together.** Raising `SERVER_VERSION` to `1.8.1` causes the relay gate to refuse workload registration from `1.8.0` daemons until they are updated to `1.8.1`. Upgrade the server first (no new database migrations), then update every enrolled host (`curl ... /install.sh | sh`, then `wssp host service install` or `systemctl --user reload wssp-host`). No guard reinstall is needed.

### Security

- Updated Node.js to 26.15.1 (CVE-2026-143945) across `.nvmrc`, `engines.node`, CI workflows, and the digest-pinned `node:26.15.1-trixie-slim` Docker images.
- Refreshed npm and Cargo dependencies within the release-age policy.

## 1.8.0 - 2026-12-14

### Upgrade notes

- **Breaking (Incus hosts):** upgrade the Incus daemon and CLI to 7.4 or later before updating the `wssp` daemon. Network policy updates now require streamed request bodies and conditional ACL writes.
- **Breaking (host relay): upgrade the server and every host daemon together.** A 1.8.0 server refuses workload registration from older daemons, including 1.7.1, and tells them to update `wssp` to 1.8.0 or newer. Upgrade hosts by hand in the same maintenance window (`curl ... /install.sh | sh`, then `wssp host service install` or `systemctl --user reload wssp-host`). No guard reinstall is needed.
- **Upgrade the server first.** This release adds no new database migrations.
- **Rollback:** a 1.7.1 server starts on this database. However, once a 1.8.0 host daemon records a sandbox create or cold resize (`coldPending` in the local host journal), a 1.7.1 daemon rejects that unknown field on startup; rolling a host back to 1.7.1 requires draining and resetting its local host journal first.

### Security

- An MCP tool result is withheld when part of the calling credential's grant is removed while the call runs, also when another account removes it. This covers a shared pool deleted by its owner (directly, or with the owner's account), a share removed, a selected host deleted, and a selected CLI login deleted. Retry the call.
- Upgraded `valkey/valkey` (`9.2.2-alpine`, patching 8 Valkey CVEs), `better-auth` (`1.7.30`), `glob` (`>=14.0.8`), and `minimatch` (`>=11.0.10`), clearing the reported `glob` and `minimatch` advisories.

### Added

- Cold sandbox VM resizing (`cpuCount` and `memoryMiB`, both grow and shrink within host limits) across the relay, `/v1/sandboxes/{id}/reconnect` and `/v1/sandboxes/{id}/resize`, `@wssp/sdk` (`sandboxes.resize()`), and CLI (`wssp sandbox resize`), including opt-in cross-host offload-and-restore fallback (`useAnyHost` / `--use-any-host`).

### Changed

- Sandbox details, host details, and pools use keyboard-accessible tabs. Detail tabs support direct links, and live terminals stay connected when you switch tabs.
- `@wssp/sdk` drops fields it does not know from server responses, error responses and webhook payloads, so a field a newer server adds no longer breaks an older SDK. Known fields are still checked: a wrong type or a missing required field still fails, and unknown enum values are handled as before. Where a response can take several shapes without a tag field (pool members, operation status), a field that another of those shapes declares is never dropped, so such a response still fails.
- Simplified relay framing, bounded request handling, and host capability gates (collapsing always-on capability flags behind the Incus 7.4 floor).
- Refreshed npm, Cargo (`nix 0.32.0`, `rustls 0.23.48`, `ureq 3.6.0`), Docker (`node 26.14.0`, `postgres 18.7`, `mailpit 1.34.1`, `caddy`), and GitHub Actions dependencies.

## 1.7.1 - 2026-12-12

### Upgrade notes

- **Breaking (host relay): upgrade the server and every host daemon together.** A 1.7.1 server refuses workload registration from older daemons, including 1.7.0, and tells them to update `wssp` to 1.7.1 or newer. A refused host has no relay session, so the dashboard cannot update it. Upgrade those hosts by hand in the same maintenance window.
- **Upgrade the server first.** This release adds no new migration to apply.
- **Then upgrade every enrolled host (CLI and daemon).** On each host run your server’s `/install.sh` as the daemon user, then `wssp host service install` or `systemctl --user reload wssp-host`. Check with `wssp --version` and `wssp host status`. No guard reinstall is needed.
- **Use `@wssp/sdk` from this release with a 1.7.1 server.** The 1.7.0 SDK rejects `RUN_COMMAND` operation status from a 1.7.1 server, because its strict schema does not know `runningSince`.
- **Breaking (MCP OAuth cleanup):** a stop, destroy or operation cancel accepted with an MCP OAuth grant on 1.7.0 and not yet sent to the host is refused after the upgrade, even if the grant is still active. Submit it again with a new idempotency key.
- **Rollback:** a 1.7.0 server starts on this database. It refuses pending stop, destroy and operation cancel requests that were accepted with an MCP OAuth grant. After upgrading again, submit a fresh request.

### Security

- **Breaking (browser sessions):** dashboard sandbox updates, stop, destroy, command controls, signals and cancels, and API key and agent token minting check the browser session again inside the write transaction, on the database clock. The session must still be live and meet the two-factor policy. A request whose session expires or is revoked, or whose two-factor grace ends, while it waits now fails with 401 or 403 and changes nothing.
- Sandbox updates and cleanup check current authority after waiting for locks. A key revoked or a grant withdrawn during the wait refuses the request.
- Revoking a credential or withdrawing a required pool grant stops the server from sending a pending stop, destroy or cancel accepted under it. This now includes MCP OAuth grants. A teardown the host already received while authorized can still finish.

### Added

- Command operation status includes `runningSince`, the host-confirmed start time, or `null` before the host confirms the start. Only `RUN_COMMAND` operations carry it.
- `wssp sandbox ps --all` and `wssp sandbox operation` show an accepted command as `RUNNING` once the host confirms its start. JSON output keeps the recorded state.

### Changed

- **Breaking (command history):** `runningSince` replaces `startedAt` in `/v1`, the SDK, MCP, and `wssp sandbox ps --all --json`. Update callers that read `startedAt`.

### Fixed

- Owners can retry a stop, destroy or live operation cancel with a new idempotency key after the server refuses an accepted request before sending it to the host.
- MCP pool deletion returns success when it removes the caller's own selected-pool grant.

## 1.7.0 - 2026-12-12

### Upgrade notes

- **Breaking (host relay): upgrade the server and every host daemon together.** A 1.7.0 server refuses workload registration from older daemons, including 1.6.x, and tells them to update `wssp` to 1.7.0 or newer. The server cannot send work to those hosts until you upgrade them by hand; the dashboard cannot update them. Plan one maintenance window.
- **Upgrade the server first and let its migrations finish.** This release adds four migrations: the template build disk default, the command output restart-loss marker, API service keys with webhook sandbox facts, and per-sandbox command output retention. The output retention migration backfills a counter from every stored command output header in one transaction (60 s statement timeout). Drain older relay writers and retention workers before it runs, so stop the previous server instances first.
- **Then upgrade every enrolled host (CLI and daemon).** On each host run your server’s `/install.sh` (`curl --proto '=https' --tlsv1.2 -fsSL --max-time 120 https://<your-server>/install.sh | sh`) as the daemon user. Then run `wssp host service install` or `systemctl --user reload wssp-host`, which lets running commands finish first (see "Upgrading a running host" in the host guide). Check with `wssp --version` and `wssp host status`. No guard reinstall is needed.
- **Upgrade an external webhook worker (`WORKER_MODE=external`) together with the server.** An older worker skips `sandbox.created` and renders sandbox events without transition snapshots.
- **Use `@wssp/sdk` from this release with a 1.7.0 server.** Older SDKs reject the new `pools.write` capability and `pools:write` scope.
- Command output is now kept until the sandbox is destroyed. The 24-hour expiry is removed. The server targets 64 MiB of command output per sandbox and evicts the oldest finished output first. Output of running commands is not evicted, so a sandbox can briefly exceed the target. Reading evicted output returns 410 `OUTPUT_EXPIRED`.
- Detached commands no longer have a 30-minute cap. They still end when the sandbox stops or its lease ends, on a host reload or update after the quiesce limit, and when the host stays offline longer than its `max_carry` (default 24 h).
- **Breaking (rollback): a 1.6.x server does not start on a database migrated to 1.7.0.** Two of the new migrations add CHECK constraints, so the migration runner refuses the older image. To roll back, restore a backup taken before the upgrade. The runner takes one automatically only with `BACKUP_ENABLED=true`.
- A `command_start` or SDK `commands.start` retried across the upgrade with the same idempotency key can get an idempotency conflict, because an omitted command timeout now normalizes differently. Check the first command before you start it again with a new key.

### Security

- An API key limited to selected pools could list, read and destroy the owner's other sandboxes (created by another key or the dashboard) in pools outside its selection. Now only the key that created a sandbox keeps access to its history and cleanup after losing custody. Other keys need current custody, including any host allowlist: a selected-pool key needs the sandbox's current pool in its selection, unless the sandbox is placed directly on an owned host.
- A sandbox waiting for capacity now counts its admission pool for custody. A key limited to other pools can no longer act on it.

### Added

- `wssp sandbox stop-command <OPERATION_ID>` requests cancellation of a background command. A running command gets TERM, then KILL if needed. `exec --help` explains waiting, `--detach` and its follow-ups.
- Command history: `GET /v1/sandboxes/{id}/commands`, SDK `commands.list(id, { all: true })`, MCP `process_list` with `all: true`, and `wssp sandbox ps --all`. Cancelling a finished command succeeds with its recorded state.
- Declare preview ports at create with `wssp sandbox create --port <N>` (up to 8). Add ports to a running sandbox with `wssp sandbox ports set <id> --add <N>` or `PUT /v1/sandboxes/{id}/tunnel/ports`. A host that cannot do this returns `tunnel_live_ports_unsupported`; update its daemon and Incus CLI.
- Replace or clear sandbox metadata with `PUT /v1/sandboxes/{id}` and the dashboard API.
- Set `maxLiveSandboxes` and `requestsPerMinute` when minting an API key. A key with `requestsPerMinute` is a service key with its own budgets, including a separate budget for output reads. Operators can set `RATE_LIMIT_SDK_KEY_MAX_POINTS` and `SDK_LONG_POLL_OWNER_MAX`.
- API keys with `pools:read`, `pools:write` and all usable pools can create, update and delete owned pools.
- Webhooks: new `sandbox.created` event. New sandbox events carry the size, template revision and metadata at the transition; events recorded before the upgrade keep their old content. `sandbox.offloaded` fires on every entry into OFFLOADED. See "Computing usage" in the webhooks guide.
- Template builds set the published disk minimum from the measured root where capture shrinking is available. `wssp template builds start` and `get` show the default disk size, and the minimum once the image is published.
- Admin invitations use a one-time, seven-day link. Invitees verify their email and choose their password when accepting. Admins can resend or revoke pending invitations and copy a masked link if email delivery fails. **Rollback:** revoke pending links before restoring a version without this feature.
- Settings shows a recovery-required badge on affected tool sign-in rows.

### Changed

- Detached commands default to no command timer. Foreground commands keep their two-minute default. Explicit command timers accept positive milliseconds up to 9007199254740991, and 0 means no timer where the host supports it.
- A confirmed command stop reports `CANCELLED` even when the command handles TERM and exits with its own status. The command's exit code stays in the result.
- The host daemon keeps up to 1 MiB of unacknowledged command output in memory and resumes from the server's committed cursor after a relay drop. A daemon restart reports the lost range as a gap, or as truncated output with `totalBytes: null` when the length is unknown.
- When a host's heartbeat is missing for 60 s, its preview tunnels are suspended instead of deleted. The same hostname and still-valid links work again when the host reconnects to the same running sandbox.
- The dashboard and CLI show relay reconciliation alongside recorded status. Sandbox detail and `wssp sandbox get` show the host-confirmed expiry and flag renewals still awaiting host confirmation.
- The relay reconnects a host to audit an unacknowledged dispatch. An operation retries only after the host proves the exact attempt was never delivered. `wssp sandbox operation` shows unconfirmed delivery.
- The CLI retries HTTP 502 on same-key submissions and read polls. A failed accepted-operation wait prints its ID and an inspection command. See the [Host outage runbook](docs/guide/hosts.md#host-outage).
- Container releases retry SBOM and provenance attestation up to twice after a signing service failure.

### Fixed

- `wssp sandbox files read` and SDK downloads resume a broken download from the next byte of the same capture, up to twice, while its SHA-256 ETag matches. `wssp sandbox files write` retries unacknowledged chunks within the same upload.
- The server retries an upload to a sandbox from byte zero when the host proves the earlier attempt never started writing and the upload is still available.
- Preview tunnels work again on hosts where the 1.6.0 daemon hardening kept the tunnel client from starting.
- Preview tunnel dispatch holds, heartbeat absence and sandbox lease expiry use the database clock instead of each server's clock.
- A stale host connection can no longer publish a download's transfer metadata.
- Initial tunnel server setup verifies the service credential before opening the admin write transaction.
- Added regression coverage for releasing every unreferenced host copy when a template is archived or its revision is retired.

## 1.6.0 - 2026-12-11

### Upgrade notes

- **Breaking for scripts: `wssp sandbox destroy` needs `--yes` when it cannot ask.** Under `--json` or without a terminal it now refuses (exit 2, nothing sent) unless you pass `--yes` (`-y`), as announced in 1.5.0. The CLI still asks `[y/N]` at a terminal when you run it without either flag. Add `--yes` to scripts and agents that destroy sandboxes before you upgrade the CLI they use.
- **Upgrade the server first, then the hosts.** A 1.6.0 host can also connect to a 1.5.x server and advertises only the capabilities that server understands. If your server follows main, wait for the 1.6.0 deployment and migration to finish before upgrading the hosts.
- **Plan for a short table lock during name normalization.** The migration acquires exclusive locks on 12 tables while it repairs stored names, labels and titles containing disallowed characters and installs database constraints. On large installations, schedule the migration for a quiet period. See Changed for the repair rules and how to identify affected rows.
- **Then upgrade every enrolled host (CLI and daemon).** Once the 1.6.0 artifacts are available, on each enrolled Linux host run your server’s `/install.sh` (`curl --proto '=https' --tlsv1.2 -fsSL --max-time 120 https://<your-server>/install.sh | sh`) as the daemon user, then `systemctl --user restart wssp-host`. Check with `wssp --version` and `wssp host status`.
- **Hosts need wssp 1.5.0 or later for templates captured or built from now on.** These revisions require `image.bootIdentity`. The final 1.5.0 release already qualifies. Placement skips hosts without that capability. A create with no eligible host fails with `sandbox.host_capability_missing`. Upgrade the host or select a revision that it can boot.
- **No guard reinstall for 1.6.0.** The root egress guard keeps the 1.5.0 enforcement behavior and version 2. A newly installed copy uses the CLI's sanitized text logging. A host that skipped the 1.5.0 reinstall should still run `sudo wssp host guard install --daemon-user <user>` once.
- **Windows: `wssp sandbox pull` skips symlinks it cannot create.** Without symlink privilege (no Developer Mode, not elevated) a pull writes everything else and lists the skipped links. Use `--symlinks copy-target` to copy the contents of regular-file targets inside the pulled tree. Directory links and targets missing from the pulled tree are still skipped.

### Security

- The `wssp` CLI no longer prints control or invisible formatting characters that come from the server, a guest, a template, a login definition or any other remote text. Escape sequences (C0/C1 controls, `ESC`, DEL), Unicode bidi controls (embeddings, overrides, isolates, LRM/RLM/ALM), other invisible format characters (zero-width space, BOM, tags; ZWJ and ZWNJ stay, for emoji and Persian/Indic text) and the line/paragraph separators are shown as visible `\uXXXX` escapes, so a sandbox name, label, error message or log field can no longer reorder what you read (trojan-source style), add a fake line or drive your terminal. This covers every human line, prompt, error, usage error and log event; text logs keep their colours. `--json` output is valid JSON that decodes to the server's raw values (such characters appear as JSON `\uXXXX` escapes, and error messages now carry the raw text instead of dropping control characters). Raw byte streams (`sandbox exec` output, shell sessions, `sandbox files get` to stdout, template build logs) are passed through unchanged, as before.
- `wssp sandbox pull` no longer accepts a guest symlink that escapes the destination on a case-insensitive or normalizing filesystem (macOS, Windows, Linux casefold directories): the escape check now also walks a directory whose name only resembles another link (for example `ü/sub` past an unrelated link `é`, then `ü/SUB -> ..`) and treats names that differ only by Unicode case folding to ASCII (`ß`/`ss`, ligatures like `ﬁ`, the Kelvin sign) as the same; the guest-side check on `push` compares names by canonical caseless matching. Both bound the symlink check by a fixed total of work instead of re-reading ever longer paths, so a hostile archive or repository with long chained link targets fails fast with a `work budget` error, and trees with more than about 5,000 symlinks (for example a pnpm `node_modules`) no longer fail the check. A global PAX header repeated across thousands of entries now counts against the archive metadata limit on `pull` and `push`.

### Added

- Preview tunnel setup accepts a Tunnel service connection string and fills the server URL. Admins can remove wssp's per-account tunnel cap with **Unlimited tunnels per account**. Tunnel service quotas and host limits still apply.
- Template tags without a browser session: `PUT /v1/templates/{id}/tags/{tag}` (`{revisionId}`) points a tag at a live revision and `DELETE /v1/templates/{id}/tags/{tag}` removes it (scope `templates:write`; a restricted key must hold the revision the tag leaves and the one it moves to; server feature `templates.tags`). CLI: `wssp template tag set <tpl> <tag> <rev>` and `wssp template tag rm <tpl> <tag>`. Revision listings (`GET /v1/templates/{id}/revisions`, `wssp template get`, the dashboard) now show each revision's `tags` (up to 32, with `tagsTruncated` when a revision holds more); tag moves put at most 32 tags on one revision.

### Changed

- Authenticator setup keys and backup codes start masked in Settings, required 2FA enrollment and first-admin Setup, with Show, Hide and Copy controls. The QR code is visible for scanning. Regenerated pool invite links also start masked when they replace a link you were viewing.
- Names, labels and titles never contain line breaks, control characters (C0, DEL, C1), U+2028/U+2029, text-direction embeddings, overrides and isolates (U+202A–U+202E, U+2066–U+2069) or invisible ZERO WIDTH SPACE, WORD JOINER, invisible operators and BOM (U+200B, U+2060–U+2064, U+FEFF): user names, host and pool labels, template labels (including community and captured templates), login, account and instance names, SDK key, agent token, host token and `wssp login` key names, webhook descriptions, template guest versions, and new login definition display names. One shared rule refuses them in the dashboard, over `/v1` (`BAD_REQUEST`, `issues[].path` names the field, nested fields included such as `newTemplate.label`, and the message names the character, for example `(found U+202E)`), MCP, sign-up and profile edits, the SDK (local checks and server refusals) and the CLI (`wssp credentials definitions add` checks the display name before sending). Zero-width (non-)joiners, the direction marks ALM/LRM/RLM, emoji and right-to-left text stay allowed. MCP application names are cleaned the same way on registration instead of refused. The community template label limit is now 160 characters, like other template labels; a user name is at most 100 characters everywhere. **Upgrade:** the release migration briefly holds writes to the twelve affected tables (users, MCP applications, hosts, host tokens, keys, pools, templates, template revisions, logins, accounts, instances, webhook endpoints) while it rewrites stored names that break the rule (each run of refused characters becomes one space; empty names fall back to the slug, the address before `@`, the row id, or no name; a login, account or instance name that would clash gets ` (<id>)` appended), lists each rewritten row (ids only) in the new `display_text_repair` table, and adds database CHECKs so no write path can store one again. See [Names and labels](docs/guide/README.md#names-and-labels).
- The host daemon now wakes on Incus's `instance-agent-started` lifecycle event instead of waiting for the next 2-second poll. An unresponsive agent probe times out after 5 seconds so the daemon can recheck enforcement promptly. In the realhost16 same-host A/B on Halo 1 (btrfs), median daemon create time with 1.6.0 was 15.70 s for new-format images and 29.22 s for older images that reboot during create. With 1.5.0, those medians were 15.81 s and 30.39 s respectively. For new-format images, the longest interval from agent ready to create complete fell from 3.18 s to 1.99 s in that run.
- Revisions captured or built from now on require the host capability `image.bootIdentity` (`requiredCapabilities` on the revision; set by the server, never by a request; a registered image inherits it by fingerprint). Daemons advertise it in their hello, and a daemon reporting a final release version of 1.5.0 or later (the first release with boot identity, which predates the advertisement) has it too; pre-release and development versions count only when they advertise it. Placement, the capacity queue, build acceptance and every create dispatch skip hosts whose current connection did not admit it, so a pre-1.5.0 daemon never boots such an image without a hostname of its own and SSH host keys. With no eligible host left a create fails with the new `sandbox.host_capability_missing` (409, `capability` field; operation code `host_capability_missing`); a build ends with detail `host_capability_missing`. Update the host to lift it. Existing capture/build revisions are marked too when the latest confirmed dashboard update on their host at or before capture installed 1.5.0 or later (hosts updated by hand are not recorded, so their 1.5.x captures stay unmarked); other existing revisions, starts and restores are unaffected. The dashboard shows **Template images** per host and **Needs an updated host** on such revisions; pool capacity lists such hosts as excluded (`host_capability`).
- **Breaking (API, CLI, dashboard):** retiring a template revision that a tag points at (`latest` or any other) is refused with `sandbox.template_revision_tagged` (409) unless the request names where each of its tags goes: `tagMoves: [{"tag": "latest", "revisionId": "<another live revision>"}]` on `POST /v1/templates/{id}/revisions/{revisionId}/retire`, or `"revisionId": null` to remove the tag; the move and the retire commit together. The CLI takes `wssp template retire <tpl> <rev> --move-tag latest=<rev>` / `--drop-tag latest` and, when refused, prints the exact retry command with the newest live revision; the dashboard's retire sheet shows a picker per tag (newest live revision by default, or remove). This applies to community templates too: a manual retire no longer moves a community `latest` by itself (refresh still repairs a legacy one). Moving a tag on retire needs `templates:write` as well as `templates:retire` (a restricted key must hold both revisions); removing it needs only `templates:retire`. Older CLIs and scripts that retire a tagged revision now get the 409 instead of a retire that left creates by that tag failing. The database enforces the same rule (a migration adds two deferred constraint triggers): no write can leave a tag on a retired, pending or upstream revision, at any isolation level, so a server instance still running the previous release during the rollout fails such a retire (or a capture whose retention would retire a revision its own capture tag points at) instead of stranding the tag.
- The 1.6 release tested its relay against the previously released daemon.
- The release workflow validates CLI artifacts in a hidden GitHub Release draft and stages app and worker images before the release goes public. The workflow then publishes the versioned image tags. The container `latest` tags and Homebrew formula follow GitHub's Latest release.
- The dashboard puts recovery actions next to failures, keeps optional form controls collapsed until needed, and makes credential reveals and confirmations easier to follow. The updates cover sandboxes, templates and builds, operations and terminals, hosts and pools, settings and credentials, webhooks, admin, and sign-in and consent.

### Fixed

- Sandbox commands and CLI shells use the guest account’s `USER`, `LOGNAME`, `HOME` and `SHELL`, and set `XDG_RUNTIME_DIR` when `/run/user/<uid>` exists in the guest.
- `/v1`: a request the public schema accepts but a stricter server rule refuses now answers `400 BAD_REQUEST` with `issues[]` naming the field, instead of `500 INTERNAL_SERVER_ERROR`. For example `POST /v1/templates` (and `POST /v1/templates/{id}/revisions`) with `hostId` and a `sha256:` fingerprint as `imageRef` reports `issues[].path` `["imageRef"]` with the hint "Use an owned host alias or a pool member exact fingerprint.", and `GET /v1/pools/{id}/capacity` with a size outside the create limits (more than 32 vCPUs, memory not a multiple of 256 MiB between 512 and 65536, disk above 2048 GiB) reports the field; the dashboard's capacity check refuses the same sizes. Every request-input `BAD_REQUEST` refusal on `/v1` (`error.issues`), the dashboard API (oRPC `error.data.issues`) and MCP (`structuredContent.error.issues`) now carries one sanitized `issues[]` shape with a declared field path and a reason, never the submitted value or caller-chosen map/property names (1–8 issues, paths of at most 8 segments, names of 1–64 characters, reasons of 1–160 characters). Protocol/decode errors and domain-coded refusals keep their existing envelopes. Stored grants, remembered leases and replayed build/placement inputs never acquire current-request issues. Refusals of the transfer routes (`/v1/transfers`, downloads) now carry `issues[]` too, and fixed-rule refusals such as "Choose one image verification target." or "Choose exactly one placement target." name the rule instead of "does not meet the field constraints".
- Retiring the revision a private template's `latest` (or another tag) pointed at no longer leaves the tag on the retired revision, which made every create by that tag (`<slug>`, `<slug>:<tag>`) fail with `sandbox.template_not_found` (see Changed). Capture retention also no longer retires a revision its own capture tag points at. A tag already left on a retired revision by an older server shows in the dashboard with a warning; move it with `wssp template tag set` or remove it with `wssp template tag rm`.
- The 1.6 daemon added the tolerant relay hello and negotiated a restricted hello with 1.5.x servers.
- `wssp sandbox pull` on Windows no longer fails when the pulled tree contains a symlink and the account may not create symlinks (no Developer Mode, not elevated). Those links are skipped with one warning on stderr listing them (with `--json`, also in `skippedSymlinks`/`skippedSymlinkCount`), and everything else is written. The new `--symlinks copy-target` writes the content of each link's target file instead when that file is inside the pulled tree. Where the OS allows symlinks they are created as before; once it refuses one, none of that pull's symlinks are created. Links leaving the pulled directory are refused as before on every OS. `wssp sandbox push --git worktree|none` from Windows now sends relative NTFS symlinks with `/` separators and fails with a message naming any absolute link or directory junction as soon as archiving reaches it; nothing is published in the sandbox (`--git exact` sends the git tree, checked in the guest as before).
- `wssp ssh`: a command's exit status reaches the ssh client also when the wssp connection drops right after the command ended while an SSH key exchange (rekey) is in progress. The endpoint now waits, at most 1.5 s, until russh has actually written the exit status, eof and close, not only queued them (a flush fence in the vendored russh).
- Sandbox readiness now ends at its budget: every check after the guest agent answers (enforcement checks, identity, repo, root growth, guest sudo, network, SSH) shares one deadline instead of each getting a fresh timeout, and running out is always reported as `agent_timeout`, never as a late `enforcement_inconclusive`. Expired DNS grant withdrawal and a confirmed-breach halt still run to completion with their own fixed bounds.
- Dashboard: names, labels, emails and other user- or guest-supplied text can no longer visually reorder the text around them with right-to-left letters or Unicode direction controls (RLO, LRI, …). Every value interpolated into a translation, and every such value shown inline, is now its own bidi isolate; copied values, confirm words and requests stay byte-exact. Commands queued by an agent for approval show their invisible and direction controls as visible tags, and a CLI-sent pool or login reference on the `wssp login` approval page renders as plain text.
- A retired or archived revision's host copy is now released once its last sandbox goes away, also when the revision was retired while that sandbox still used it. The host daemon used to stop tracking an image whose release arrived while an instance still had it as its base image (for example a VM still being torn down), or while Incus could not be read, so the copy stayed on the host and nothing could release it later. Such an image now stays managed: the server re-sends the release about once a minute and the daemon deletes the copy as soon as no instance uses it, also after a daemon restart (another account's copy is also swept after the foreign grace, even when the server no longer tracks it: a released or stored foreign copy now starts its idle clock when it is unpinned, and copies an older daemon unpinned get one when the daemon starts). The foreign grace sweep now runs off the daemon's connection loop, at most 16 images per run. The server also counts a deleted sandbox's VM that is still on its node as using the image, so it no longer releases the copy under it. Cache eviction (`image_cache_gib`) skips such an image instead of forgetting it, and it keeps counting against the budget while it is on disk: size the budget for the distinct images your running sandboxes use plus the largest fetch or capture, or fetches and captures can now fail with `image_cache_full` where they used to succeed. Copies an older daemon already stopped tracking are not released by this fix: after updating the host, find them with the procedure under "Copies an older daemon stopped tracking" in the host guide (with the daemons stopped: unaliased, not remote-cached images that no daemon's `wssp host images list` and no instance's base image accounts for), check each with `incus image info <fingerprint>`, and remove the ones you do not need with `incus image delete <fingerprint>`. The daemon never deletes images it does not manage: the store is shared with other daemons and the operator.
- Preview-tunnel clients now die with the node daemon by construction, also when the daemon is killed (`PR_SET_PDEATHSIG`, set before the client starts; the client runs with `no_new_privs`; it must be a native executable or a `#!` script with a native interpreter, and the executed program must have no file capabilities, else tunnels stay off with a warning). A client the daemon can tell will not start (not executable, not a native program) is refused at once instead of after five restarts. The startup sweep for clients of an older crashed daemon signals only through a pinned pidfd, never by pid number.

## 1.5.0 - 2026-12-10

### Upgrade notes

- **Upgrade the server first.** If your server follows main, wait for the automatic deployment to become healthy and apply the 1.5.0 migration (permanent template delete and per-login CLI key allowlists). Then upgrade `@wssp/sdk` with the server for `client.templates.delete` and `WsspError.missingScopes`.
- **Then upgrade every enrolled host (CLI and daemon).** Once the 1.5.0 artifacts are available, on each enrolled Linux host run your server’s `/install.sh` (`curl --proto '=https' --tlsv1.2 -fsSL --max-time 120 https://<your-server>/install.sh | sh`) as the daemon user, then `systemctl --user restart wssp-host`. Check with `wssp --version` and `wssp host status`.
- **Update every host before building or capturing templates you share across hosts.** Revisions built or captured by a 1.5.0 daemon carry no Incus templates and have cloud-init turned off; the 1.5.0 readiness helper sets the hostname, the `/etc/hosts` line and the SSH host keys instead. A 1.4 or older daemon that creates a sandbox from such a revision does not do this, so the sandbox boots without its own hostname or SSH host keys. A host-capability fence that keeps such revisions off older daemons comes in the next release. Revisions built before 1.5.0 keep working on every daemon.
- **Host operators: reinstall the root egress guard.** After upgrading `wssp` on each enrolled Linux host, run `sudo wssp host guard install --daemon-user <user>` once. The guard version stays 2, so the host does not report `guard_outdated` and keeps working until you reinstall, but the installed guard is a copy of the older binary and lacks this release's fix for its own helper processes (`nft`, `conntrack`) killed by a real-time signal. NetBird hosts must keep the [`NB_SKIP_NFTABLES_CHECK=true` systemd drop-in](docs/guide/hosts.md#foreign-rules-in-the-guard-table).
- **Scripts that destroy sandboxes: add `--yes`.** `wssp sandbox destroy` now asks at a terminal. Under `--json` or without a terminal it still destroys, but warns on stderr that it will require `--yes` from wssp 1.6. `wssp credentials definitions archive` already requires `--yes` there.

### Security

- Update `ecdsa` from `0.17.0` to `0.17.1` and `p521` from `0.14.0` to `0.14.1` in the Rust workspace lockfile (both versions were yanked; `RUSTSEC-2026-0662` for `p521`). The issue is a private-key leak when deterministically signing a 66-byte or longer prehash with a P-521 key. `wssp` was not exposed in any earlier release: these crates reach it only through the vendored `russh` behind `wssp ssh`, which signs only with an Ed25519 host key, does not offer P-521 key exchange, and only verifies client ECDSA signatures over SHA-2 digests of at most 64 bytes, which the advisory does not affect. No keys need rotating.

### Added

- Archived templates can now be permanently deleted from the dashboard (type-to-confirm dialog), `/v1` (`DELETE /v1/templates/{id}` / `client.templates.delete`, scope `templates:retire`; `templates:write` alone never deletes), and MCP (`template_delete`, `templates:write` + `setup:write`, the same authority MCP archives with). Deletion is refused while any sandbox, active operation, open transfer, unfinished capture, or unfinished build references the template; when allowed, it tombstones the template (keeping minimal revision metadata for foreign keys and audit history and keeping the slug reusable), drops tags, availability, and config payloads, deletes unreferenced S3 artifacts without waiting for `IMAGE_GC_GRACE_DAYS`, and releases host copies.
- `wssp sandbox push` and `wssp sandbox pull` stream compressed tar archives directly over the connect plane (`sandboxes:connect`) for fast local-working-tree sync (tracked plus untracked non-ignored files, `--git exact` history checkout with in-guest `git write-tree` verification, `.wsspignore` outside git, atomic staging/rename) and traversal-safe, size-capped artifact pulls with `--json` output. See `docs/guide/cli.md#pushing-working-trees-and-pulling-artifacts`.
- `wssp login` supports separate write-only opt-ins for template archiving, retirement and permanent deletion (`--templates-retire` → `templates:retire`, approval checkbox **Also archive, retire and permanently delete templates**) and tool sign-ins (`--credentials read,write`, `--credentials use:<login>[,<login>…]`, `--credentials use:all`), with a live per-login allowlist backed by `SdkKeyCredentialAllowlist`. On the approval page none of these opt-ins is preselected; the all-logins choice is separate from the picker and carries a strong value-disclosure warning, unrequested opt-ins need widening confirmation, and `GET /v1/key` and `wssp whoami` report the allowlist or all. During a rolling upgrade, servers and workers older than this release refuse (401) a CLI login limited to selected logins instead of serving it with every login visible. Until every instance runs this release, an older dashboard may list such a key with an extra internal `credentials:selected-fence` scope; it grants nothing.
- A `/v1` `403 FORBIDDEN` for a missing action scope now carries `data.missingScopes` (the exact scopes the key lacks; `WsspError.missingScopes` in the SDK, which drops a detail it cannot read instead of failing the refusal), and `wssp template archive|retire|delete` point to `--templates-retire` only when the server names `templates:retire` as missing.
- Native `/v1` template archiving (`POST /v1/templates/{id}/retire`) and revision retirement (`POST /v1/templates/{id}/revisions/{revisionId}/retire`) gated by the dedicated API-key-only `templates:retire` scope with atomic idempotent action receipts, plus CLI commands `wssp template archive|retire|delete`, `wssp credentials definitions list|get|add|archive`, `wssp credentials list|get`, `wssp sandbox create --credential`, and `wssp sandbox credentials attach|free [--credential <login>]`.
- `wssp sandbox get <id> --wait` waits until the sandbox is READY, or says why it will not become READY by itself (with the `sandbox start` to run).

### Changed

- Sandboxes created from revisions built or captured from now on boot once instead of twice (measured on a btrfs host: READY in 17.9 s instead of 29.2 s for the same base image): published images carry no Incus templates and have cloud-init turned off, and the create's readiness root helper sets the hostname, the `/etc/hosts` line and missing SSH host keys itself. The capture scrub also trims the root's free blocks before publishing. Existing revisions keep working unchanged.
- On those images (cloud-init turned off), SSH is now part of READY: a create waits until the three SSH host key pairs are complete and parseable and every sshd unit enabled at boot is active, finishing what the root helper's capped identity step left (missing or broken pairs are regenerated in the guest, a failed sshd is restarted). If that does not happen within the readiness budget, the create fails with `ssh_identity_incomplete` (`guest_unavailable` with that reason) and the VM is destroyed. Images with cloud-init enabled are not checked.
- Discarding a local sandbox copy whose VM is gone but whose root volume Incus still lists is now refused (`orphan_root`) without running a `storage volume delete`, which Incus always refuses for VM volumes; the copy stays unreleased until an operator repairs the Incus state (`docs/guide/hosts.md`).
- Archiving a template or retiring a revision now releases every recorded unreferenced managed host copy (`captured`, `fetched`, and `replica`) across all connected hosts (and offline hosts upon reconnect census) with `image.release` (`reason: "released"`), while keeping images that are in use, protected, or shared with another live revision.
- `wssp credentials definitions archive` now asks before it acts, like `wssp template archive|retire|delete` and `wssp logout`: `[y/N]` at a terminal, `--yes` (`-y`) to skip, and nothing is sent without `--yes` under `--json` or without a terminal (exit 2). Scripts that archive definitions need `--yes`. These commands now refuse before any request, discovery included.
- `wssp sandbox destroy` now asks `[y/N]` at a terminal; `--yes` (`-y`) skips the question. With `--json` or without a terminal it still destroys without `--yes`, then prints one deprecation warning on stderr (a `{"warning":{"code":"deprecated",…}}` line with `--json`); stdout and exit codes are unchanged.
- `wssp logout` names the login, its key, its server and the directory it is saved in before it acts, asks for confirmation at a terminal, and changes nothing without `--yes` when stdin is not a terminal or with `--json`. With nothing logged in it now exits 0 with a message (was exit 7). The docs list where the login lives (`WSSP_USER_DIR`, `WSSP_DATA_DIR`, `XDG_DATA_HOME`); `XDG_CONFIG_HOME` does not move it.

### Deprecated

- `wssp sandbox destroy` without `--yes` under `--json` or without a terminal. From wssp 1.6 it will refuse there (exit 2, nothing sent), like `wssp template delete`; scripts and agents should pass `--yes` now.

### Fixed

- A failed SSH, root-growth or guest-sudo readiness check now names which check failed: the node daemon log line carries it as `detail=<check>` (for example `sshd_inactive`), and the operation records it as `readinessCheck` next to `readinessReason` in `/v1`, the SDK, MCP, the CLI and the dashboard. Update the server before the daemons.
- A sandbox whose guest has no `python3` now says so on every surface: `wssp ssh`, `sandbox push`/`pull`, forwards, `sandbox exec`, the file API and browser terminals fail with `guest_python3_missing` (readiness reason `guest_tooling`, check `python3_missing`) instead of "channel setup failed", and a command that never started is reported as failed, not as an unknown outcome.
- A `--new-template` capture that fails (for example when storing the image is refused) no longer leaves an empty template behind, so running the same capture again works. A slug that is already taken is answered with `sandbox.template_slug_exists` ("use `--template <slug>`"), not `sandbox.template_revision_exists`.
- Retiring the revision that holds a community template's `latest` now moves `latest` to the newest remaining prepared revision (or removes it when none is left, so Refresh now rebuilds), and Refresh repairs a `latest` that already points at a retired revision. The `template.community_managed` refusal now says what changes a community template and where to capture, build or tag instead.
- The dashboard shows a failed operation's translated error first and keeps the server's raw message in a collapsed **Server message** section (also in Save as template); on a phone the Activity list shows each operation as a card, so its result is readable without scrolling sideways.
- `wssp sandbox create --wait` no longer loses an accepted sandbox when the wait fails: stdout still carries the sandbox (or, if even the operation could not be read, its operation id) and the error says how to inspect, wait again or destroy it. Reads that follow an accepted operation retry a DNS lookup blip.
- `wssp template delete|get|archive|retire` resolve a template's slug or name whatever its status: deleting an active template by slug now gets the same "archive it first" refusal (exit 10) as by id instead of "not found", and an archived template's slug works for `get`, `archive` and `retire`.
- The dashboard's type-to-confirm dialogs start empty every time they open, also after a refused attempt, and the typed text is cleared once submitted; a template delete refused because the template is still in use now says so inside the dialog.
- On the `wssp login` approval page, "Only selected tool sign-ins" (or "Only selected pools") with nothing checked now says that nothing can be approved yet and what to do, instead of a blank summary.
- `--json` usage errors carry the whole clap message on their one line (every missing argument, valid values, tips and the usage), with echoed values escaped and shortened; validator messages no longer repeat the value.
- Hardened three timing-dependent `ssh_stdio` tests (stderr read before EOF, kex refusal wording, a test fake that closed without the WebSocket closing handshake).
- Capturing a running (`READY`) sandbox works again: the capture copied its frozen snapshot with `incus copy <sandbox>/<snapshot> --instance-only`, which Incus refuses for snapshot sources, so every live capture failed with `capture_failed` within a second. Hosts on Incus before 7.3 also passed the x86 nesting mask (`-cpu host,-svm,-vmx`) without `--`, which the CLI parses as a flag. A new live contract (`incus-cli-contract`, see `docs/testing.md`) runs every image and capture CLI form against a real Incus.
- The node daemon could signal a recycled pid when stopping its own helpers (command, file, terminal, credential and Incus helpers, preview tunnel clients, host commands and update extraction): a helper already reaped could have its pid or process group reused by another process of the daemon user, which a later stop could kill. Each helper is now reaped and signalled through one owned handle, so a stop never signals a pid or group once its helper has been reaped; a helper killed by any signal, real-time signals included, is recognized as exited and reaped, and one the daemon stops waiting for is still killed and reaped in the background. The root egress guard uses the same exit check for its `nft` and `conntrack` runs.
- The server's capture sweep visits waiting captures in a total order and stamps visited rows past every row it did not reach, so a capture written during a sweep, or one with the same timestamp as a visited row, is no longer passed over for an extra sweep (which delayed upload, stall and store-deadline checks by about 15 s each time; with clock skew between server instances, longer).

## 1.4.1 - 2026-12-09

### Upgrade notes

- **Upgrade the server first.** If your server follows main, wait for the automatic deployment to become healthy and apply the 1.4.1 migration. Once the 1.4.1 artifacts are available, upgrade the CLI on each enrolled Linux host using your server’s `/install.sh`, then run `systemctl --user restart wssp-host` as the daemon user.
- **Host operators: reinstall the root egress guard.** After upgrading `wssp` on each enrolled Linux host, run `sudo wssp host guard install --daemon-user <user>` once. The guard version stays 2, so the host does not report `guard_outdated`; until you reinstall, the older guard keeps its 1.4.0 behavior where creating a sandbox during an Incus ACL rebuild can quarantine the host. NetBird hosts must keep the [`NB_SKIP_NFTABLES_CHECK=true` systemd drop-in](docs/guide/hosts.md#foreign-rules-in-the-guard-table).

### Fixed

- Allow the capture `shrinking` progress phase in the `sandbox_mutation_operation` database CHECK constraint, add a cross-layer wire-vs-PostgreSQL drift guard across host-frame CHECK constraints and enums, and contain non-integrity persistence failures on best-effort and periodic host frames (`operation.progress`, `process.started`, `egress.refused`, `host.egress-state`, `inventory.update`, `heartbeat`) so a single bad progress or telemetry update logs and drops without tearing down the host relay session for unrelated workloads (durable result, receipt, expiry, policy, census, and ledger-integrity failures remain fail-closed).
- Creating a sandbox no longer quarantines the host when Incus non-atomically rebuilds `inet incus` ACL chains for a new portless bridge (during `network create` and `raw.dnsmasq` publication): incomplete ACL chains on a portless canonical sandbox bridge now exclude only that bridge fail-closed until complete, while partially present or flushed ACL groups on bridges with attached ports and any genuinely foreign rules still quarantine the host.
- Readiness budget exhaustion during the guest sudo helper step is now reported as `agent_timeout` instead of a guest sudo or image check failure (`guest_sudo_unavailable` / `guest_check`), while a helper hanging past its own deadline with readiness budget left keeps its image-failure classification and non-strict revokes on reconnect or recovery still never fail the boot.
- Readiness budget exhaustion during the guest root-growth or nested-virtualization helper steps is now bounded by the live readiness budget across preparation and execution and reported as `agent_timeout` instead of `root_disk_not_grown`, while an own-deadline hang with readiness budget left keeps `root_disk_not_grown` / `guest_check` and allocation recovery keeps its existing semantics.
- Canonicalize scratch temporary directories in `sandbox-runtime` tests so macOS symlinked temp paths pass reliably.

## 1.4.0 - 2026-12-09

### Upgrade notes

- **Upgrade the server first.** If your server follows main, wait for the automatic deployment to become healthy. Once the 1.4.0 artifacts are available, upgrade the CLI on each enrolled Linux host using your server’s `/install.sh`, then run `systemctl --user restart wssp-host` as the daemon user. Update `@wssp/sdk` with the server for the new response fields.
- **The installed egress guard is unchanged from 1.3.1.** If you skipped the 1.3.1 guard reinstall, run `sudo wssp host guard install --daemon-user <user>`. NetBird hosts must keep the [`NB_SKIP_NFTABLES_CHECK=true` systemd drop-in](docs/guide/hosts.md#foreign-rules-in-the-guard-table).
- **Nested KVM remains off by default.** To allow opted-in sandboxes on a supported host, run `wssp host config set-allow-nested-virt on` at the daemon owner's local terminal. To allow other owners' sandboxes in shared pools, also run `wssp host config set-allow-nested-virt-for-others on`. Exposing KVM lets guest code reach more of the host's hypervisor attack surface. Keep updated daemons on hosts that have recorded nesting decisions because older daemons cannot read those journal entries. [Nested virtualization](docs/guide/hosts.md#nested-virtualization)
- **Incus upgrade check.** `wssp host status` reports the local Incus server version and warns outside the tested series while sandbox work continues. `wssp host update check-incus <version>` refuses an untested target unless you pass `--allow-untested-incus`. [Tested Incus versions](docs/guide/hosts.md#tested-incus-versions)

### Added

- Sandboxes can request nested KVM directly or inherit the request from a template revision on a host that allows it.
- Captures shrink supported ext4 images after checking the filesystem, with space for growth. If shrinking is unsafe, capture publishes the scrubbed image at its original size and reports a warning.
- Capture can set default vCPU and RAM for the resulting template revision. New sandboxes inherit those settings and can override them.
- Sandbox commands that take a sandbox ID also accept exact names and report ambiguous matches.
- `wssp template list --archived` shows retired templates and preserves the filter when paging.

### Fixed

- Device login approvals require an explicit access choice when the CLI omitted one, explain expired or used requests, and apply decisions to the request shown. Settings distinguish sandbox tool sign-ins from wssp CLI sessions.
- Archived template slugs become available for reuse once the scheduled migration cleanup runs. Existing template and revision IDs stay stable.
- Sandbox lists show pending launches, `sandbox create --json` always supplies the sandbox ID, and host capacity reflects reservations as they change. Guest file uploads are faster, and a capture already in progress reports when to retry.
- Pre-spawn exec refusals report that no command ran. Launch verification failures after a confirmed nesting change report an unknown outcome.
- The template guide documents default-open sandbox egress. The browser recipe explicitly requests an allowlist.
- macOS CI runs the Rust workspace tests, with Linux guard socket tests on Linux.
- CLI login honors retry delays and resumes polling after rate limits or brief service interruptions.
- The CLI shows the field and reason when the API rejects invalid input. Sandbox exec catches oversized arguments before sending them and shows the index and limit.
- `wssp template builds start --wait` prints the accepted build ID and resumes polling after brief connection interruptions.

## 1.3.1 - 2026-12-08

### Upgrade notes

- **Host operators: reinstall the root guard.** After upgrading `wssp` on a host, run `sudo wssp host guard install --daemon-user <user>` once. The guard version stays 2, so the host does not report `guard_outdated`; until you reinstall, the old guard keeps its 1.3.0 teardown behavior, where destroying one sandbox can quarantine the whole host.
- **Hosts running NetBird must keep the `NB_SKIP_NFTABLES_CHECK=true` [systemd drop-in](docs/guide/hosts.md#foreign-rules-in-the-guard-table)** for `netbird.service`. The guard now tolerates NetBird rules off the sandbox path, but rules on a live sandbox path still quarantine the host.
- **Nested virtualization is now off in guests** (workload sandboxes, template builds and capture helpers) on Incus 7.3 and later, which covers every tested Incus version, and on older x86 hosts. Running sandboxes keep their current CPU flags until their next cold start; stopped sandboxes get the mask when they next start. An opt-in for nested virtualization is planned for 1.4.
- **Template capture no longer deletes symlink targets.** The scrub removes the link itself; a credential stored at the link's target is removed only if a scrub path covers that real path, so add it to `scrubPaths` or the template's extra scrub paths.
- **SDK:** update your `@wssp/sdk` copy together with the server, as for every release. Capture operations can now include `symlinkedPaths`, which an older SDK's strict response schemas reject.

### Fixed

- Destroying a sandbox or template build no longer quarantines the host: the guard drops the sandbox's bridge and tap from its admission sets before Incus deletes the network, so a half-removed Incus ACL chain no longer looks like tampering.
- The guard logs and tolerates foreign verdict rules (such as NetBird's) that stay off the sandbox path in unrelated Incus bridge chains, and still quarantines on foreign rules in a live sandbox path.
- Guests no longer get nested virtualization by accident: wssp sets `security.nesting=false` on Incus 7.3 and later and masks the SVM/VMX CPU flags with a fixed QEMU CPU mask on older x86 hosts.
- Template capture unlinks symlinks instead of following them, fails if a scrub path goes through a symlinked parent directory, and lists the removed links in the capture operation (`symlinkedPaths`) and in `wssp sandbox capture --wait` output. See docs/operations/templates.md#capture.
- Guest commands and terminals get `USER`, `LOGNAME` and `HOME` from the guest account.
- `wssp sandbox exec` and `wssp sandbox files` accept an exact sandbox name as well as an ID, and list the matches when a name is ambiguous.
- MCP tool input schemas stay inside the JSON Schema subset every model provider accepts, so Gemini and strict-mode clients no longer reject a whole request because of one wssp tool. `envs` and `metadata` are advertised as `[{name, value}]` lists (the map form still works) and `offload` as one object with `mode` and `afterMs`. A refused tool argument returns `BAD_REQUEST` with `issues` (field paths and messages). See docs/mcp.md.
- Update `serde`, `serde_core` and `serde_derive` from `1.0.229`, which was yanked upstream, to `1.0.230` in the Rust workspace lockfile.

## 1.3.0 - 2026-12-08

### Upgrade notes

- **Host operators: upgrade the root egress guard.** This release needs guard v2 (`GUARD_VERSION = 2`). After upgrading `wssp` on a host, run `sudo wssp host guard install --daemon-user <user>` once. Until then the host reports `guard_outdated` and takes no new sandboxes. `install` refuses to upgrade while v1 sandboxes are running: drain the host (`wssp host drain`) and stop or wait out the sandboxes still running first; stopped ones move to v2 on their next start. See docs/guide/hosts.md#egress-guard.
- **Hosts running NetBird:** set `NB_SKIP_NFTABLES_CHECK=true` for `netbird.service` (a systemd drop-in, shown in docs/guide/hosts.md#foreign-rules-in-the-guard-table) so NetBird stops inserting rules into the guard's and Incus's nftables tables. Otherwise the guard repairs its table and, if the rules keep coming back, quarantines the host.
- **SDK:** update your `@wssp/sdk` copy together with the server, as for every release. Template build responses now include `poolId` and `hostId`, which an older SDK's strict response schemas reject.
- **Upgrade order:** update the server before the hosts (the 1.3.0 daemon's hello carries its Incus version). The docs now recommend holding the `incus` package (`sudo apt-mark hold incus`) and upgrading one host first, after an unattended Incus 7.6 → 7.7 upgrade stopped sandboxes on 2026-12-05.
- **Two-factor authentication:** new authenticator QR codes use the deployment's display name (`VITE_APP_NAME`, default `WS Sandbox Proxy`) as the issuer instead of `wssp`, plus its logo. Existing authenticator entries keep working and keep their old label until you re-add them.

### Added

- `wssp pool list|get`, `wssp host list|get` (any platform, no enrollment needed) and `wssp template builds [get <id> --wait]` show your pools, hosts and template builds, as text or `--json`. See docs/guide/cli.md#pools-and-hosts.
- `wssp template create --community`, `wssp template builds start|cancel|logs` and `wssp sandbox capture --template|--new-template` create, build and capture templates from the CLI (a key with `templates:write` and `templates:build`; capture needs `templates:write` and `sandboxes:manage`; the CLI does not upload `COPY` build contexts yet). See docs/guide/cli.md#creating-building-and-capturing-templates.
- Every `--pool`, `--host` and `--template` flag, and `pool get`, `host get` and `template get`, accept an id, a slug or a name; an ambiguous name lists its matches and exits 10. See docs/guide/cli.md#names-and-ids.
- `GET /v1/template-builds` and `GET /v1/template-builds/{id}` also accept `templates:read`; build logs, create and cancel still need `templates:build`. Build DTOs carry the placement target (`poolId`, `hostId`).
- Capture a sandbox into a new private template: `POST /v1/sandboxes/{id}/capture` (and the SDK) accept `newTemplate: { slug, label }` instead of `templateId`. See docs/operations/templates.md#capture.
- `wssp login` asks for the access it needs (`--access read|write`, `--pools`, `--own-only`, `--limit`, `--expires`). The approval page pre-selects the request; the approver can narrow it, and granting more than asked needs an explicit confirmation. `wssp login` warns when the grant differs from the request, and against an older server it falls back to a plain login where you choose the access on the approval page. Older CLIs keep logging in as before. See docs/guide/cli.md#log-the-cli-in.
- `wssp login --access write --templates` also asks for template authoring (`templates:write`, `templates:build`): the approval page offers it as a write-only opt-in, unchecked unless requested.
- Settings → wssp CLI shows the install and `wssp login` commands for this server and your active CLI logins, with revoke.
- Hosts report their Incus version: the dashboard host card shows it and warns (with a docs link) outside the tested series (Incus 7.5, 7.6, 7.7), `wssp host config show` prints it, and `wssp host run` logs the warning. An untested version is never refused. See docs/guide/hosts.md#tested-incus-versions.
- New optional env var `RATE_LIMIT_RPC_USER_POINTS`: the per-signed-in-user `/rpc/*` budget per `RATE_LIMIT_RPC_WINDOW_SECONDS` (default 3× `RATE_LIMIT_RPC_POINTS`, i.e. 300 / 60 s).

### Changed

- `/rpc/*` rate limits are split: signed-in requests are charged per user, anonymous ones (including `wssp login` and `wssp host enroll` device-code exchanges) per client IP (`RATE_LIMIT_RPC_POINTS`, default 100 / 60 s), behind a coarse per-IP guard (1000 / 60 s) that runs before the session lookup. All three fail closed. A busy dashboard behind a shared NAT no longer starves CLI logins on the same IP.
- The sandbox credential vault page "CLI logins" is now "Tool sign-ins for sandboxes" at `/settings/tool-sign-ins`, so it is not confused with logging the `wssp` CLI in; old `/settings/logins` URLs redirect.
- The dashboard stops polling while its tab is hidden, backs off while nothing changes, and shares one host-update query between the Hosts pages and their update cards.
- Pool template builds retry a host-side VM startup failure on another host (up to three attempts) and show the host they started on, failed attempts and per-host placement blockers.
- Two-factor QR codes include an `image` parameter pointing at the deployment's `/pwa-512x512.png`.
- Incus 7.7 is supported. The guard now owns per-sandbox anti-spoofing itself (MAC, IPv4 and ARP/DHCP pinning on each sandbox tap) and `wssp` turns off Incus's `security.*_filtering` NIC keys, so sandboxes no longer get quarantined on Incus 7.7 and `br_netfilter` is no longer required.

### Fixed

- Rate-limited `/rpc/*` responses are now typed oRPC `TOO_MANY_REQUESTS` errors with `Retry-After`, and the CLI treats every HTTP 429 as rate-limited and retries within bounded windows.
- The guard no longer re-applies its table every ~0.7 s on hosts where NetBird injects rules into foreign nftables tables; it renews and repairs in place and names the offending process in `wssp host guard status`.
- The `wssp login` approval page could approve read-only access when the approver meant write (Enter in a text field submitted the default; refocusing the tab reset the form). The Approve button and a live summary now state exactly what will be granted.
- `install.sh` explains how to fix an install directory writable by other users (`chmod go-w '<dir>'`) and names the owner when another user owns it.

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
