# Device flow consumer contract (`hostCredentials.exchangeDeviceCode`)

Raw HTTP contract for CLI and other non-browser consumers polling device authorization through the production oRPC stack. Browser owners use cookies and the device approval UI; this document covers the **public exchange** path only.

## Transport

| Item         | Value                                                                     |
| ------------ | ------------------------------------------------------------------------- |
| Method       | `POST`                                                                    |
| Path         | `/rpc/hostCredentials/exchangeDeviceCode`                                 |
| Content-Type | `application/json`                                                        |
| Body shape   | oRPC envelope: `{ "json": { "deviceCode": string, "hostSlug": string } }` |

### Headers (split-origin / `CORS_ORIGIN` set)

| Header         | Required                             | Value                                                                               |
| -------------- | ------------------------------------ | ----------------------------------------------------------------------------------- |
| `Content-Type` | yes                                  | `application/json`                                                                  |
| `x-csrf-token` | yes when `CORS_ORIGIN` is configured | `orpc` (matches `SimpleCsrfProtectionHandlerPlugin` on the production `rpcHandler`) |

Missing `x-csrf-token` in split-origin mode returns **403** with oRPC JSON `code: "CSRF_TOKEN_MISMATCH"` (no `data.deviceFlowError`).

Same-origin deployments without `CORS_ORIGIN` do not install the CSRF plugin; the header is not required.

## Success

| HTTP | Body                                                                                                                 |
| ---- | -------------------------------------------------------------------------------------------------------------------- |
| 200  | `{ "json": { "credentialId", "userId", "hostId", "secret" } }` where `secret` is a `wssp_device_` product credential |

## Error responses

All errors use the oRPC envelope `{ "json": { "code", "message", "status?", "data?" } }`. Device-flow semantics live in `data.deviceFlowError` when present.

| HTTP | `json.code`           | `data.deviceFlowError`  | Retry?                                                                                                                         |
| ---- | --------------------- | ----------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| 400  | `BAD_REQUEST`         | `authorization_pending` | yes — poll again after `interval` from issuance (seconds)                                                                      |
| 400  | `BAD_REQUEST`         | `slow_down`             | yes — back off; honor `interval` before next poll                                                                              |
| 400  | `BAD_REQUEST`         | `expired_token`         | no — start a new device login                                                                                                  |
| 400  | `BAD_REQUEST`         | (absent)                | no — input validation, missing scope, or slug mismatch                                                                         |
| 403  | `FORBIDDEN`           | `access_denied`         | no — owner denied the request                                                                                                  |
| 403  | `FORBIDDEN`           | (absent)                | no — owner credential policy not satisfied at mint time                                                                        |
| 404  | `NOT_FOUND`           | (absent)                | no — unknown, consumed, or fully removed code                                                                                  |
| 409  | `CONFLICT`            | (absent)                | no — slug/host conflict, enrollment race, or the owner's host limit (`SANDBOX_MAX_HOSTS_PER_OWNER`); message is human-readable |
| 429  | `TOO_MANY_REQUESTS`   | (absent)                | yes after `data.retryAfterSeconds` (procedure budget)                                                                          |
| 503  | `SERVICE_UNAVAILABLE` | `authorization_pending` | yes — transient DB conflict, deadlock, or exchange budget store unavailable; treat like pending                                |

## Retry / backoff rules

1. **`authorization_pending` (400 or 503)** — sleep at least the issued `interval` (seconds) between attempts; 503 is not terminal.
2. **`slow_down` (400)** — increase spacing; do not tight-loop. The server records `lastPolledAt` under row lock.
3. **`TOO_MANY_REQUESTS` (429)** — wait `data.retryAfterSeconds` or the HTTP `Retry-After` header before the next exchange attempt. Both the procedure budget and the `/rpc/*` rate-limit middleware return this oRPC envelope alongside `Retry-After`. Clients must treat any HTTP 429 — regardless of body shape (for example a reverse-proxy or middleware error body) — as rate-limited, honoring `Retry-After` (or applying bounded backoff when absent) while within the device code's expiry.
4. **Terminal rows** (`access_denied`, `expired_token`, 404, 409 without pending signal, 400 without `deviceFlowError`) — stop polling; user must start a new device code flow.
5. **Any response not listed in the error table** (for example a 500, a 401, a non-JSON body, or a listed status whose `data.deviceFlowError` is not one of the documented values) — treat as **terminal**: stop polling, surface the message, and have the user start a new device login. Only the documented `authorization_pending` and `slow_down` tags and 429 are retryable; clients must never retry on an unrecognized response.

## Lost response / consumed code

Exchange is **consume-on-success**: a winning mint deletes the approved `device_code` row inside the transaction. If the client receives no response after the server committed, the code is gone and further polls return **404** `NOT_FOUND` (`Device code not found.`). The client must not treat that as pending; check for a credential issued out-of-band or restart login.

If two exchanges race, exactly one mints; the loser gets **409** `CONFLICT` or **404** when the row was consumed.

## Issuance (reference)

Device codes are created at `POST /api/auth/device/code` (Better Auth, snake_case: `device_code`, `user_code`, `verification_uri`, `expires_in`, `interval`). The `interval` field is **seconds** between polls (Better Auth also stores `pollingInterval` in milliseconds on the row).

The browser first claims the request with `POST /api/auth/device` and
`{ userCode }`. The response includes `deviceRequestId`. Browser decisions
to `/api/auth/device/approve` or `/api/auth/device/deny` include that ID and
the user code. Approval also carries the reviewed host intent or CLI grant.
The server checks the cookie session, request origin and claimed owner.
The browser sends `X-Expected-User` for the account that reviewed the form.
A terminal browser decision returns 409 with `data.deviceRequestState`.
The claimed owner can see `expired` or `used` while the row still exists.
Removed or otherwise unavailable requests return `unavailable`.

## User login exchange (`userLogins.exchangeDeviceCode`)

`wssp login` sends `user-login`, followed by optional space-separated tokens in
order: `access:read|write`, `pools:<ref>[,<ref>…]`, `own-only`, `limit:<n>`,
`expires:<days>`. Pool refs are distinct IDs or slugs matching
`[A-Za-z0-9][A-Za-z0-9_-]{0,190}`, at most 50; the limit is 1–1000 and
the expiry is 1, 7, 30, or 90 days. For example:
`user-login access:write pools:build,gpu own-only limit:3 expires:90`.
The approval page pre-selects these requests. Narrowing is allowed; widening
requires explicit confirmation in the approval request. An older server that
returns HTTP 400 `invalid_scope` for an extended scope can be retried once
with `user-login` alone, informing the user to choose access on the page.

The CLI redeems the code at
`POST /rpc/userLogins/exchangeDeviceCode` with `{ "json": { "deviceCode": string } }`
(same headers, same per-IP budget). Polling, `authorization_pending`,
`slow_down`, `expired_token`, `access_denied`, 404 consume-on-success and the
retry rules are exactly the table above. Each exchange refuses the other kind's
code with 400 and no `deviceFlowError` before polling or consuming it.

Success is `{ keyId, secret, name, userId, email, scopes, poolMode, poolIds,
ownSandboxesOnly, expiresAt, maxLiveSandboxes }`, where `secret` is a
`wssp_sdk_` key with the grant chosen on the approval page. Terminal refusals
specific to it: 409 `data.code: "user_login.limit"` (20 active CLI logins),
403 `data.code: "user_login.pool_unavailable"` (a selected pool is no longer
usable) and 409 without a code when the approved row carries no valid grant.
A refused mint leaves the approved code in place until it expires.

## Active relay revocation

A device credential is long-lived and revocation-only. The relay rechecks it and
the owner's ban/deletion policy at every active boundary. An inactive credential
closes an existing websocket with code `4003`, reason `credential_inactive`, when
revalidation definitively fails; dependency failures use `1011`/`internal_error`
(retryable — `wssp host run` exits **5**). Terminal credential failure (`4003`,
upgrade 401/403) exits **4**. Messages never include the secret.
The owner revokes one from the dashboard's Host credentials page
(`sandboxHosts.revokeDeviceCredential`). Unban restores access with the same still-valid credential. Device replacement
invalidates prior device connections for that host before committing revocation.
See [active authority and deletion](adr-003-host-enrollment.md#active-authority-and-deletion)
for retained cleanup records and the offline-expiry prerequisite.
