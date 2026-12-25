// Load repo-root `.env` before validated config and the application graph.
import "@wssp/env/load-dotenv";

import { serve } from "@hono/node-server";
import {
  issueBootstrapTokenIfNeeded,
  stopBootstrapNoticeReminder,
} from "@wssp/api/lib/admin-bootstrap";
import { templateBuildsConfig } from "@wssp/api/template-builds/config";
import { loadWebhookConfig } from "@wssp/api/webhooks/config";
import { passwordPepper } from "@wssp/auth";
import { drainAuthEmails } from "@wssp/auth/email-dispatch";
import { PasswordPepperKeyError, syncPasswordPepper } from "@wssp/auth/password-pepper-store";
import prisma from "@wssp/db";
import { hasActiveAdministrator } from "@wssp/db/admin-governance";
import { ADMIN_EMAILS, env } from "@wssp/env/server";
import { WebSocketServer } from "ws";
import { logAdminSetupHint } from "./admin-setup-log.js";
import { createApp } from "./app.js";
import { createServerLifecycle } from "./lifecycle.js";
import { selectWebSocketSubprotocol } from "./sandbox-relay/browser-terminal-upgrade.js";
import { deploymentEgressBlocklist } from "./sandbox-relay/egress-blocklist.js";
import { SANDBOX_FRAME_MAX_BYTES } from "./sandbox-relay/protocol.js";

// Fail boot on an invalid webhook allowlist instead of at the first create.
loadWebhookConfig();
// Template builds never fail boot: this logs a lease clamp or the reason builds
// are unavailable once, at start (capabilities re-resolve per request).
templateBuildsConfig();
// Validate (and log) the deployment egress blocklist at boot; never fails boot.
deploymentEgressBlocklist();

const lifecycle = createServerLifecycle();
lifecycle.onShutdown(() => stopBootstrapNoticeReminder());
// Background auth emails (password resets, address verification) may still be
// enqueued by in-flight HTTP requests during the readiness grace period, so
// drain them after the HTTP server closes and before Prisma/Redis disconnect.
lifecycle.onAfterHttpDrain(() => drainAuthEmails());
export const app = await createApp(lifecycle);

const sandboxRelayWebsocket = {
  server: new WebSocketServer({
    maxPayload: SANDBOX_FRAME_MAX_BYTES,
    noServer: true,
    // Path-aware: the relay and the browser terminal (C53) each select
    // only their own subprotocol; the terminal ticket is never echoed.
    handleProtocols(protocols, request) {
      return selectWebSocketSubprotocol(protocols, request.url);
    },
  }),
};

// Pre-listen boot work runs inside lifecycle.start(), after the Postgres and
// Redis readiness pings succeed. A cold container may reach these lines while
// the database is still starting, and top-level awaits here would crash boot
// before the lifecycle ever retried a dependency. A step failure fails boot
// (step="before_listen") before anything listens.
let bootstrapTokenIssued = false;
lifecycle.beforeListen(async () => {
  try {
    await syncPasswordPepper(prisma, passwordPepper);
  } catch (error) {
    // The lifecycle's fatal handlers log only a sanitized error class. This
    // refusal carries key fingerprints and the recovery steps (never a secret),
    // so print it whole before exiting.
    if (error instanceof PasswordPepperKeyError) {
      console.error(`[server] ${error.message}`);
      process.exit(1);
    }
    throw error;
  }

  // First-admin bootstrap: when no active administrator exists, issue a
  // short-lived one-time token (stored as SHA-256 digest only), print it under
  // `[bootstrap]` for the browser `/setup` flow, and re-print that same notice
  // every 5 minutes while no admin exists and the token is unexpired.
  try {
    const bootstrapResult = await issueBootstrapTokenIfNeeded({
      signal: lifecycle.signal,
      warn: (message) => console.warn(message),
    });
    bootstrapTokenIssued = bootstrapResult.kind === "issued";
  } catch (err) {
    const errLabel = err instanceof Error ? err.name : typeof err;
    console.error(
      `[bootstrap] Could not initialize first-admin setup token (${errLabel}); restart once the database is reachable.`,
    );
  }
});

await lifecycle.start(
  () =>
    new Promise<ReturnType<typeof serve>>((resolve, reject) => {
      const onError = (error: Error) => reject(error);
      const server = serve(
        {
          fetch: app.fetch,
          port: env.SERVER_PORT ?? env.PORT ?? 3000,
          // Node's default keepAliveTimeout (5s) is shorter than the idle-reuse window of
          // fronting proxies (nginx keepalive_timeout defaults to 60-75s; Traefik similar),
          // so the app would drop sockets the proxy still considers open → sporadic 502s/
          // ECONNRESETs. The app timeout must exceed the proxy's (65s here), and Node
          // requires headersTimeout > keepAliveTimeout (66s).
          serverOptions: {
            keepAliveTimeout: 65_000,
            headersTimeout: 66_000,
          },
          websocket: sandboxRelayWebsocket,
        },
        (info) => {
          console.log(`Server is running on http://localhost:${info.port}`);
          server.off("error", onError);
          resolve(server);
        },
      );
      server.once("error", onError);
    }),
);

// Operator-only hint (M7-S14): the web UI shows no admin-setup banner.
void logAdminSetupHint({
  hasActiveAdministrator: () => hasActiveAdministrator(prisma),
  adminEmailsConfigured: ADMIN_EMAILS.size > 0,
  setupKeyConfigured: Boolean(env.SETUP_KEY),
  bootstrapTokenIssued,
});
