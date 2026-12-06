# Security Policy

## Reporting a vulnerability

Please report security vulnerabilities privately, not via public issues:

- Preferred: open a private advisory on the repository's
  [Security tab](https://github.com/FlyCockpit/ws-sandbox-proxy/security/advisories/new).
- Or email security@flycockpit.app.

We aim to acknowledge reports within 72 hours.

## Supported versions

Only the latest release on the default branch is supported.

## Controls shipped by default

- pnpm 12 supply-chain hardening — release-age gate, exotic-subdep blocking,
  build-script allowlist, sha512-pinned package manager.
- SHA-pinned GitHub Actions kept current by Dependabot.
- Trufflehog verified-secret scanning on every PR.
- Trivy HIGH/CRITICAL image scanning on every container build.
- `pnpm audit` on every PR with `--audit-level=high`.
- Non-root `USER node` in the production server and worker images.
- Hybrid post-quantum TLS key exchange (`X25519MLKEM768`, with classical
  fallback) preferred by default in the `wssp` CLI and node daemon (non-FIPS
  `aws-lc-rs` `rustls` provider) and in the Node 26 / OpenSSL 3.5 server
  runtime.
- Content-Security-Policy and `secureHeaders` middleware.
- Tiered rate limiting (signup stricter than generic auth).
- Production-boot guards in `packages/env`: a weak `BETTER_AUTH_SECRET` refuses
  to start in production.
- `__Host-`-prefixed Better-Auth session and auth cookies over HTTPS/production
  (`Secure`, `HttpOnly`, `Path=/`, no `Domain`; plain-HTTP dev falls back to
  unprefixed cookies; upgrading an existing deployment signs browser sessions
  out once — see [session cookies](docs/operations/production-hardening.md#session-cookies)).

See `AGENTS.md` for the guardrails coding agents must respect (auth, CSRF,
secrets, destructive database commands).

## Features that need a paid GitHub tier

The defaults above work on any repository. These are intentionally not shipped
because they require GitHub Advanced Security on private repos:

- CodeQL
- GitHub Dependency Review Action

Password hashes are sealed under a key derived from `BETTER_AUTH_SECRET`. See the [password pepper rotation and recovery runbook](docs/operations/production-hardening.md#password-pepper).
