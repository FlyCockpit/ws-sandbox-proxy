# Self-hosting from the published images

One Linux machine with Docker, a domain name and ports 80 and 443 reachable from
the internet is enough to run the control plane: `docker-compose.selfhost.yml`
starts the released server and worker images, PostgreSQL 18, Valkey 9 and Caddy,
which obtains and renews the TLS certificate. Nothing is built. For Dokploy,
which builds from Git, see [deployment](./deployment.md).

Sandboxes run on the machines you enroll afterwards, not in this Compose project.

## Install

You need Docker with Compose 2.23.1 or newer, and a DNS record for the host name
pointing at the machine. The Compose file ships with releases after 1.0.0; take
it and the images from the same release.

1. Make a directory and download the file for the release you run:

   ```sh
   mkdir wssp && cd wssp
   curl -fsSLO https://raw.githubusercontent.com/FlyCockpit/ws-sandbox-proxy/vX.Y.Z/docker-compose.selfhost.yml
   ```

2. Write `.env` beside it, once. Set the first three lines, then keep the file
   private and backed up: changing `SANDBOX_REQUEST_HMAC_SECRET` or
   `DATA_ENCRYPTION_KEY` later makes existing sandbox settings or encrypted data
   unreadable.

   ```sh
   (umask 077; cat > .env <<EOF
   WSSP_VERSION=vX.Y.Z
   WSSP_DOMAIN=sandbox.example.com
   ADMIN_EMAILS=you@example.com
   POSTGRES_PASSWORD=$(openssl rand -hex 32)
   REDIS_PASSWORD=$(openssl rand -hex 32)
   BETTER_AUTH_SECRET=$(openssl rand -hex 32)
   SANDBOX_REQUEST_HMAC_SECRET=$(openssl rand -hex 32)
   DATA_ENCRYPTION_KEY=$(openssl rand -hex 32)
   EOF
   )
   ```

3. Choose how the first administrator signs in:
   - Browser setup without email (default, zero extra env vars): copy the
     one-time `[bootstrap]` token printed in `docker compose -f docker-compose.selfhost.yml logs server`
     after step 4 and complete `/en-US/setup` in your browser.
   - With email: add `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS` and
     `SMTP_FROM` to `.env`.
   - Scripted / without log access: add a setup key, which step 6 spends:

     ```sh
     echo "SETUP_KEY=$(openssl rand -hex 32)" >> .env
     ```

4. Start it. Compose stops and names the variable when one is missing.

   ```sh
   docker compose -f docker-compose.selfhost.yml up -d
   ```

5. Check the version, the commit and that every check is `true`:

   ```sh
   curl https://sandbox.example.com/ready
   ```

   The server applies its migrations before it listens, so the first start takes a
   moment. If the certificate is not there yet, look at
   `docker compose -f docker-compose.selfhost.yml logs caddy`.

6. Create the administrator. Without email (recommended), inspect the server
   logs (`docker compose -f docker-compose.selfhost.yml logs server | grep '\[bootstrap\]'`),
   open `https://sandbox.example.com/en-US/setup`, paste the one-time token,
   and create the account (with optional TOTP enrollment). With email, open
   `https://sandbox.example.com` and sign up with the `ADMIN_EMAILS` address.
   With `SETUP_KEY`, print a one-time link (valid for an hour; run it again for
   a new one), open it and choose the password:

   ```sh
   docker compose -f docker-compose.selfhost.yml exec -T server sh -c 'printf "%s\n" "$SETUP_KEY" |
     node scripts/deploy-generate-admin.mjs --url http://localhost:3000 --email you@example.com'
   ```

   Sign in and set up two-factor authentication. If you set `SETUP_KEY`, remove it from
   `.env` and run the command of step 4 again
   ([why](./deployment.md#first-admin-without-email)).

7. [Enroll your first host](../guide/hosts.md#quick-start-your-first-host).
   Before you invite anyone, read
   [production hardening](./production-hardening.md).

## Verify the images

Releases after 1.0.0 carry signed build provenance:

```sh
gh attestation verify oci://ghcr.io/flycockpit/ws-sandbox-proxy:vX.Y.Z --repo FlyCockpit/ws-sandbox-proxy
gh attestation verify oci://ghcr.io/flycockpit/ws-sandbox-proxy-worker:vX.Y.Z --repo FlyCockpit/ws-sandbox-proxy
```

See [verifying a release](../../apps/cli/docs/releasing.md#verifying-a-release)
for the SBOMs. To pin exactly what you verified, replace the two image references in
your copy with the printed digests (`…@sha256:…`).

## Upgrade

Update the server before the node daemons. Read the
[changelog](../../CHANGELOG.md), take a backup, set `WSSP_VERSION` in `.env`,
download that release's Compose file, then:

```sh
docker compose -f docker-compose.selfhost.yml pull
docker compose -f docker-compose.selfhost.yml up -d
```

The server migrates the database on start; a release that cannot run against the
database refuses to start. Never point `WSSP_VERSION` at `latest`: the server and
worker must be the same release, and an unplanned pull is an unplanned migration.

## Backups

Off by default, as in every deployment. To take a dump before each migration and
one a day, add this to `.env` and run `up -d` again:

```sh
BACKUP_ENABLED=true
COMPOSE_PROFILES=backup
```

Dumps go to the `backups` volume on the same machine. That does not survive the
loss of the machine, so copy them elsewhere. The
[server helper](./backup-and-restore.md#the-server-helper-app-dbsh) lists,
takes, restores and drills them, and the `backup` service turns unhealthy when the
last daily dump failed or is too old.

For off-site copies, add a Compose override:

- `server` and `backup`: the `BACKUP_S3_*` writer variables, with a
  `BACKUP_S3_PREFIX` of their own.
- `worker`, which checks every six hours that the bucket has a fresh dump:
  `BACKUP_ENABLED`, `BACKUP_S3_BUCKET`, `BACKUP_S3_PREFIX`, `BACKUP_S3_REGION`,
  `BACKUP_S3_ENDPOINT` and `BACKUP_S3_FORCE_PATH_STYLE` as set on the server, plus
  a separate ListBucket-only `BACKUP_MONITOR_S3_ACCESS_KEY_ID` and
  `BACKUP_MONITOR_S3_SECRET_ACCESS_KEY`.

Details: [backup and restore](./backup-and-restore.md#monitoring-backups).

Never delete the `postgres-data`, `server-data` or `backups` volumes
(`docker compose down -v` does).

## Change something

Put extra variables or ports in a `docker-compose.override.yml` and pass both
files with `-f`, so an upgrade can replace the original. Variables are listed in
[environment variables](./environment-variables.md). Never publish the server's port.

Caddy is the only proxy this file expects. It discards forwarded addresses from a
proxy in front of it, so raising `TRUST_PROXY_HOPS` alone would put every user in
one rate-limit bucket. To put a proxy in front, also set Caddy's `trusted_proxies`
to that proxy's addresses, and raise `TRUST_PROXY_HOPS` by one
([client IP](./environment-variables.md#client-ip-and-reverse-proxies)).
