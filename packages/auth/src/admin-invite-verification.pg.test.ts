import { randomUUID } from "node:crypto";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import { afterAll, describe, expect, it, vi } from "vitest";

const BASE_URL = "http://localhost:3000";

vi.mock("../../api/src/sandbox/terminal-budgets", () => ({
  consumeTerminalMintBudget: async () => {},
  consumeHostProofBudget: async () => {},
}));
vi.mock("../../api/src/sandbox/budgets", () => ({ consumeSandboxWriteBudget: async () => {} }));
vi.mock("@wssp/db", async () => ({
  default: (await (await import("@wssp/db/testing/pg")).pgTestDatabase()).prisma,
}));
vi.mock("@wssp/env/shared", () => ({ env: { DATABASE_POOL_MAX: 10 } }));
vi.mock("@wssp/env/server", () => ({
  env: {
    BETTER_AUTH_URL: BASE_URL,
    SANDBOX_REQUEST_HMAC_SECRET: "0".repeat(64),
    BETTER_AUTH_SECRET: "admin-invite-pg-test-secret-at-least-32-chars",
    NODE_ENV: "test",
  },
  ADMIN_EMAILS: new Set<string>(),
  SIGNUP_ENABLED: true,
  resolveAppName: () => "WS Sandbox Proxy",
}));
vi.mock("@wssp/mailer", () => ({
  isEmailConfigured: () => false,
  renderResetPassword: () => ({ subject: "", html: "" }),
  renderTwoFactorOtp: () => ({ subject: "", html: "" }),
  renderVerifyEmail: () => ({ subject: "", html: "" }),
  sendEmail: vi.fn(async () => undefined),
}));

const db = await pgTestDatabase();
const { auth } = await import("./index");
const { handlePasswordAuthRequest } = await import("./password-auth-handler");
const { adminInviteAcceptUrl } = await import("./test/legacy-admin-invite");
const { issueAdminInvite } = await import("./admin-invite-verification");
const { sendEmail } = await import("@wssp/mailer");
const { drainAuthEmails } = await import("./email-dispatch");
/** Mails Better Auth sent to one address (verification resends, resets).
 * Reset/verification mail is dispatched in the background now (the response
 * must not leak account existence through SMTP latency), so drain the
 * dispatcher before counting or the mail may not have been composed yet. */
const mailsTo = async (email: string) => {
  await drainAuthEmails();
  return vi.mocked(sendEmail).mock.calls.filter(([message]) => message.to === email).length;
};
afterAll(() => db.close());

const SECRET = "admin-invite-pg-test-secret-at-least-32-chars";
const TEMPORARY = "temporary-password-from-the-admin";
const CHOSEN = "a-password-only-the-invitee-knows";

/** Cookie header carrying every cookie a response set. */
function cookiesFrom(response: Response, previous = ""): string {
  const jar = new Map(
    previous
      .split("; ")
      .filter(Boolean)
      .map((pair) => pair.split("=", 2) as [string, string]),
  );
  for (const header of response.headers.getSetCookie()) {
    const [pair] = header.split(";");
    const index = (pair ?? "").indexOf("=");
    const name = (pair ?? "").slice(0, index);
    const value = (pair ?? "").slice(index + 1);
    if (value === "") jar.delete(name);
    else jar.set(name, value);
  }
  return [...jar].map(([name, value]) => `${name}=${value}`).join("; ");
}

async function post(path: string, body: unknown, cookie = ""): Promise<Response> {
  return handlePasswordAuthRequest(
    auth,
    new Request(`${BASE_URL}/api/auth${path}`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: BASE_URL,
        ...(cookie ? { cookie } : {}),
      },
      body: JSON.stringify(body),
    }),
  );
}

async function invitedUser() {
  const email = `${randomUUID()}@example.test`;
  const user = await db.inspect.user.create({
    data: { email, name: "Invitee", mustChangePassword: true },
    select: { id: true },
  });
  await db.inspect.account.create({
    data: {
      userId: user.id,
      accountId: user.id,
      providerId: "credential",
      password: await (await auth.$context).password.hash(TEMPORARY),
    },
  });
  return { email, userId: user.id };
}

const flags = (userId: string) =>
  db.inspect.user.findUniqueOrThrow({
    where: { id: userId },
    select: { emailVerified: true, mustChangePassword: true },
  });

async function pendingInvite(role: "user" | "admin" = "user") {
  const email = `${randomUUID()}@example.test`;
  const issued = await db.inspect.$transaction((tx) =>
    issueAdminInvite(tx, { email, role, locale: "es-MX", name: "Invitee" }, BASE_URL),
  );
  return { ...issued, email, token: new URL(issued.acceptUrl).searchParams.get("token")! };
}

const redeem = (token: string, newPassword = CHOSEN) =>
  post("/accept-admin-invite", { token, newPassword });

describe("link-only admin invitation acceptance against Better Auth", () => {
  it("creates one verified account and credential, and neither opening the link nor ordinary recovery activates it", async () => {
    const invite = await pendingInvite();
    const get = await auth.handler(new Request(`${BASE_URL}/api/auth/accept-admin-invite`));
    expect([404, 405]).toContain(get.status);
    expect(
      await db.inspect.verification.findUnique({ where: { id: invite.inviteId } }),
    ).not.toBeNull();
    expect((await post("/request-password-reset", { email: invite.email })).status).toBe(200);
    expect(await db.inspect.user.count({ where: { email: invite.email } })).toBe(0);
    expect(await mailsTo(invite.email)).toBe(0);
    const [first, second] = await Promise.all([redeem(invite.token), redeem(invite.token)]);
    expect([first.status, second.status].sort()).toEqual([200, 400]);
    expect(first.headers.getSetCookie()).toEqual([]);
    expect(second.headers.getSetCookie()).toEqual([]);
    const user = await db.inspect.user.findUniqueOrThrow({
      where: { email: invite.email },
      include: { accounts: true },
    });
    expect(user).toMatchObject({ emailVerified: true, mustChangePassword: false, locale: "es-MX" });
    expect(user.accounts).toHaveLength(1);
    expect(await db.inspect.verification.findUnique({ where: { id: invite.inviteId } })).toBeNull();
    expect((await post("/sign-in/email", { email: invite.email, password: CHOSEN })).status).toBe(
      200,
    );
    expect(await mailsTo(invite.email)).toBe(0);
  });

  it("rejects an expired, replaced, revoked or altered link", async () => {
    const invite = await pendingInvite();
    await db.inspect.verification.update({
      where: { id: invite.inviteId },
      data: { expiresAt: new Date(0) },
    });
    expect((await redeem(invite.token)).status).toBe(400);
    const args = { email: invite.email, name: "Invitee", role: "user", locale: "es-MX" } as const;
    const second = await db.inspect.$transaction((tx) => issueAdminInvite(tx, args, BASE_URL));
    const token = new URL(second.acceptUrl).searchParams.get("token")!;
    const changed = token.slice(0, -2) + (token.at(-2) === "x" ? "y" : "x") + token.at(-1);
    expect((await redeem(changed)).status).toBe(400);
    expect((await redeem(token, "too short")).status).toBe(400);
    const third = await db.inspect.$transaction((tx) => issueAdminInvite(tx, args, BASE_URL));
    expect((await redeem(token)).status).toBe(400);
    await db.inspect.verification.delete({ where: { id: third.inviteId } });
    const revoked = new URL(third.acceptUrl).searchParams.get("token")!;
    expect((await redeem(revoked)).status).toBe(400);
    expect(await db.inspect.user.count({ where: { email: invite.email } })).toBe(0);
  });

  it("cannot change or promote an account that registered before redemption", async () => {
    const invite = await pendingInvite("admin");
    const existing = await db.inspect.user.create({
      data: { email: invite.email, name: "Registered separately" },
    });
    expect((await redeem(invite.token)).status).toBe(400);
    expect(await db.inspect.user.findUnique({ where: { id: existing.id } })).toEqual(existing);
    expect(
      await db.inspect.verification.findUnique({ where: { id: invite.inviteId } }),
    ).not.toBeNull();
    expect(await db.inspect.account.count({ where: { userId: existing.id } })).toBe(0);
  });

  it("deleting an independently registered account cannot resurrect an outstanding invitation", async () => {
    const invite = await pendingInvite("admin");
    const existing = await db.inspect.user.create({
      data: { email: invite.email, name: "Registered separately" },
    });
    const { requestAccountDeletion } = await import("@wssp/db/account-deletion");
    const failure = db.pauseAt("delete", { before: "user.deleteMany" });
    const failed = db.run("delete", () => requestAccountDeletion(existing.id));
    const refused = expect(failed).rejects.toThrow("injected deletion failure");
    await failure.waitReached();
    failure.fail(new Error("injected deletion failure"));
    await refused;
    expect(
      await db.inspect.verification.findUnique({ where: { id: invite.inviteId } }),
    ).not.toBeNull();

    const beforeGovernance = db.pauseAt("retry-invite", { before: /pg_advisory_xact_lock/ });
    const delayed = db.run("retry-invite", () => redeem(invite.token));
    await beforeGovernance.waitReached();
    try {
      await requestAccountDeletion(existing.id);
      expect(
        await db.inspect.verification.findUnique({ where: { id: invite.inviteId } }),
      ).toBeNull();
    } finally {
      beforeGovernance.release();
    }
    expect((await delayed).status).toBe(400);
    expect(await db.inspect.user.count({ where: { email: invite.email } })).toBe(0);
    const fresh = await db.inspect.$transaction((tx) =>
      issueAdminInvite(
        tx,
        { email: invite.email, role: "user", locale: "en-US", name: "Fresh" },
        BASE_URL,
      ),
    );
    const token = new URL(fresh.acceptUrl).searchParams.get("token")!;
    expect((await redeem(token)).status).toBe(200);
  });

  it("rolls back proof and token use on a credential write failure and invalidates setup when an admin accepts", async () => {
    const invite = await pendingInvite("admin");
    const bootstrap = ["bootstrap-admin:active", "setup-admin:invite-test"];
    for (const identifier of bootstrap) {
      await db.inspect.verification.create({
        data: { identifier, value: "test", expiresAt: new Date(Date.now() + 600_000) },
      });
    }
    const failure = db.pauseAt("accept-invite", { before: "account.create" });
    const first = db.run("accept-invite", () => redeem(invite.token));
    await failure.waitReached();
    failure.fail(new Error("injected credential write failure"));
    expect((await first).status).toBe(500);
    expect(await db.inspect.user.count({ where: { email: invite.email } })).toBe(0);
    expect(await db.inspect.verification.count({ where: { identifier: { in: bootstrap } } })).toBe(
      2,
    );
    expect((await redeem(invite.token)).status).toBe(200);
    expect(await db.inspect.verification.count({ where: { identifier: { in: bootstrap } } })).toBe(
      0,
    );
    expect(await db.inspect.user.findUnique({ where: { email: invite.email } })).toMatchObject({
      role: "admin",
      emailVerified: true,
    });
  });
});

describe("legacy admin invitation acceptance against the real Better Auth", () => {
  it.each(["change-password", "reset-password"] as const)(
    "a temporary-password sign-in paused at INSERT cannot survive the invitee's %s",
    async (replacement) => {
      const invitee = await invitedUser();
      await db.inspect.user.update({
        where: { id: invitee.userId },
        data: { emailVerified: true },
      });
      const signedIn = await post("/sign-in/email", { email: invitee.email, password: TEMPORARY });
      expect(signedIn.status).toBe(200);
      const cookie = cookiesFrom(signedIn);
      const context = await auth.$context;
      const reached = Promise.withResolvers<void>();
      const release = Promise.withResolvers<void>();
      const create = context.adapter.create;
      let pause = true;
      const insert = vi.spyOn(context.adapter, "create").mockImplementation(
        new Proxy(create, {
          apply: async (writer, owner, args) => {
            if (pause && args[0]?.model === "session") {
              pause = false;
              reached.resolve();
              await release.promise;
            }
            return Reflect.apply(writer, owner, args);
          },
        }),
      );
      const delayed = post("/sign-in/email", { email: invitee.email, password: TEMPORARY }).then(
        (response) => ({ response, error: undefined }),
        (error: unknown) => ({ response: undefined, error }),
      );
      try {
        await Promise.race([
          reached.promise,
          delayed.then((result) => {
            throw new Error(
              `Sign-in returned ${result.response?.status ?? "an error"} before the INSERT latch`,
            );
          }),
        ]);
        // The production adapter's create is paused after the session before-
        // hook, before its real PostgreSQL INSERT. The probe client's $extends
        // boundary is deliberately not used as an adapter pause point.
        let changed: Response;
        if (replacement === "change-password") {
          changed = await post(
            "/change-password",
            {
              currentPassword: TEMPORARY,
              newPassword: CHOSEN,
              revokeOtherSessions: false,
            },
            cookie,
          );
        } else {
          const token = randomUUID();
          await db.inspect.verification.create({
            data: {
              identifier: `reset-password:${token}`,
              value: invitee.userId,
              expiresAt: new Date(Date.now() + 60_000),
            },
          });
          changed = await post("/reset-password", { token, newPassword: CHOSEN });
        }
        expect(changed.status, await changed.clone().text()).toBe(200);
        expect(await flags(invitee.userId)).toEqual({
          emailVerified: true,
          mustChangePassword: false,
        });
        release.resolve();
        const result = await delayed;
        expect(result.error).toBeUndefined();
        expect(result.response?.status).toBe(401);
        expect(
          result.response?.headers
            .getSetCookie()
            .filter((header) => header.includes("session_token="))
            .every((header) => header.includes("session_token=;")),
        ).toBe(true);
        expect(await db.inspect.session.count({ where: { userId: invitee.userId } })).toBe(
          replacement === "change-password" ? 1 : 0,
        );
        expect(
          (await post("/sign-in/email", { email: invitee.email, password: CHOSEN })).status,
        ).toBe(200);
      } finally {
        release.resolve();
        await delayed;
        insert.mockRestore();
      }
    },
  );

  it("the accept link verifies the address, then the invitee replaces the temporary password", async () => {
    const invitee = await invitedUser();
    // The temporary password alone is not mailbox proof.
    const early = await post("/sign-in/email", { email: invitee.email, password: TEMPORARY });
    expect(early.status).toBe(403);
    expect(await flags(invitee.userId)).toEqual({ emailVerified: false, mustChangePassword: true });
    // That refusal re-sends one verification link (sendOnSignIn): the way in
    // when the invite link was lost or expired.
    expect(await mailsTo(invitee.email)).toBe(1);

    const accept = new URL(
      await adminInviteAcceptUrl({
        secret: SECRET,
        authBaseUrl: BASE_URL,
        userId: invitee.userId,
        email: invitee.email,
        locale: "en-US",
      }),
    );
    const verified = await auth.handler(new Request(accept, { method: "GET" }));
    expect(verified.status).toBe(302);
    expect(verified.headers.get("location")).toBe("/en-US/verify-email?ok=1");
    // Accepting proves the mailbox; it does not sign anyone in.
    expect(verified.headers.getSetCookie().join(";")).not.toContain("session_token");
    expect(await flags(invitee.userId)).toEqual({ emailVerified: true, mustChangePassword: true });

    const signIn = await post("/sign-in/email", { email: invitee.email, password: TEMPORARY });
    expect(signIn.status, await signIn.clone().text()).toBe(200);
    // Accepting and the sign-in after it mail nothing more.
    expect(await mailsTo(invitee.email)).toBe(1);
    const cookie = cookiesFrom(signIn);
    const wrong = await post(
      "/change-password",
      { currentPassword: "not-the-temporary-one", newPassword: CHOSEN, revokeOtherSessions: true },
      cookie,
    );
    expect(wrong.status).toBe(400);
    expect(await flags(invitee.userId)).toEqual({ emailVerified: true, mustChangePassword: true });
    const changed = await post(
      "/change-password",
      { currentPassword: TEMPORARY, newPassword: CHOSEN, revokeOtherSessions: true },
      cookie,
    );
    expect(changed.status, await changed.clone().text()).toBe(200);
    expect(await flags(invitee.userId)).toEqual({ emailVerified: true, mustChangePassword: false });
    // The old session is gone; the temporary password no longer works.
    expect(await db.inspect.session.count({ where: { userId: invitee.userId } })).toBe(1);
    const stale = await post("/sign-in/email", { email: invitee.email, password: TEMPORARY });
    expect(stale.status).toBe(401);
  });

  it("a link for another address, or a tampered one, verifies nothing", async () => {
    const invitee = await invitedUser();
    const other = new URL(
      await adminInviteAcceptUrl({
        secret: "a-different-secret-that-is-long-enough-too",
        authBaseUrl: BASE_URL,
        userId: invitee.userId,
        email: invitee.email,
        locale: "en-US",
      }),
    );
    const refused = await auth.handler(new Request(other, { method: "GET" }));
    expect(refused.headers.get("location")).toContain("error=INVALID_TOKEN");
    expect(await flags(invitee.userId)).toEqual({ emailVerified: false, mustChangePassword: true });
  });

  it("no Better Auth write changes the address or asserts its verification", async () => {
    const invitee = await invitedUser();
    const ctx = await auth.$context;
    const refusedWith = async (write: Promise<unknown>) => {
      const error = await write.then(
        () => null,
        (caught: unknown) => caught,
      );
      return (error as { body?: { code?: string } } | null)?.body?.code;
    };
    const renamed = `${randomUUID()}@example.test`;
    expect(
      await refusedWith(ctx.internalAdapter.updateUser(invitee.userId, { email: renamed })),
    ).toBe("EMAIL_CHANGE_UNSUPPORTED");
    // A server-side write is no mailbox proof either: only /verify-email sets it.
    expect(
      await refusedWith(ctx.internalAdapter.updateUser(invitee.userId, { emailVerified: true })),
    ).toBe("EMAIL_VERIFICATION_BY_MAIL_ONLY");
    const created = `${randomUUID()}@example.test`;
    expect(
      await refusedWith(
        ctx.internalAdapter.createUser({ email: created, name: "Created", emailVerified: true }),
      ),
    ).toBe("EMAIL_VERIFICATION_BY_MAIL_ONLY");
    expect(await db.inspect.user.count({ where: { email: created } })).toBe(0);
    expect(
      await db.inspect.user.findUniqueOrThrow({
        where: { id: invitee.userId },
        select: { email: true, emailVerified: true },
      }),
    ).toEqual({ email: invitee.email, emailVerified: false });
    // The mailed accept link still verifies (the first case signs in after it).
    const accept = new URL(
      await adminInviteAcceptUrl({
        secret: SECRET,
        authBaseUrl: BASE_URL,
        userId: invitee.userId,
        email: invitee.email,
        locale: "en-US",
      }),
    );
    expect((await auth.handler(new Request(accept, { method: "GET" }))).status).toBe(302);
    expect((await flags(invitee.userId)).emailVerified).toBe(true);
  });

  it("a flagged session can only replace the password, never with the temporary one, and every other session ends", async () => {
    const invitee = await invitedUser();
    await db.inspect.user.update({ where: { id: invitee.userId }, data: { emailVerified: true } });
    const signIn = async () => {
      const response = await post("/sign-in/email", { email: invitee.email, password: TEMPORARY });
      expect(response.status, await response.clone().text()).toBe(200);
      return cookiesFrom(response);
    };
    const other = await signIn();
    const cookie = await signIn();
    // Direct Better Auth requests other than the password change are refused.
    const profile = await post("/update-user", { name: "Renamed" }, cookie);
    expect(profile.status).toBe(403);
    expect(await profile.json()).toMatchObject({ code: "auth.password_change_required" });
    const enroll = await post("/two-factor/enable", { password: TEMPORARY }, cookie);
    expect(enroll.status).toBe(403);
    // The second-factor endpoints enroll with a session (email OTP); closed too.
    expect(
      (await post("/two-factor/verify-backup-code", { code: "aaaaa-bbbbb" }, cookie)).status,
    ).toBe(403);
    expect(
      await db.inspect.user.findUniqueOrThrow({
        where: { id: invitee.userId },
        select: { name: true, twoFactorEnabled: true },
      }),
    ).toEqual({ name: "Invitee", twoFactorEnabled: null });
    expect(await db.inspect.twoFactor.count({ where: { userId: invitee.userId } })).toBe(0);
    // A malformed change fails validation and changes nothing.
    for (const body of [{}, { currentPassword: TEMPORARY }, { newPassword: CHOSEN }]) {
      expect((await post("/change-password", body, cookie)).status).toBe(400);
      expect(await flags(invitee.userId)).toEqual({
        emailVerified: true,
        mustChangePassword: true,
      });
    }
    // The temporary password is not a new password (a fresh salt would hide it).
    const reuse = await post(
      "/change-password",
      { currentPassword: TEMPORARY, newPassword: TEMPORARY, revokeOtherSessions: true },
      cookie,
    );
    expect(reuse.status).toBe(400);
    expect(await flags(invitee.userId)).toEqual({ emailVerified: true, mustChangePassword: true });
    // Revocation is enforced whatever the client asks.
    const changed = await post(
      "/change-password",
      { currentPassword: TEMPORARY, newPassword: CHOSEN, revokeOtherSessions: false },
      cookie,
    );
    expect(changed.status, await changed.clone().text()).toBe(200);
    expect(await flags(invitee.userId)).toEqual({ emailVerified: true, mustChangePassword: false });
    expect(await db.inspect.session.count({ where: { userId: invitee.userId } })).toBe(1);
    const fresh = cookiesFrom(changed, cookie);
    expect((await post("/update-user", { name: "Renamed" }, fresh)).status).toBe(200);
    // The other (temporary-password) session's cookie no longer authorizes a
    // durable lookup.
    const stale = await auth.api.getSession({
      headers: new Headers({ cookie: other }),
      query: { disableCookieCache: true },
    });
    expect(stale).toBeNull();
  });

  it("a reset by email signs every session out and refuses the temporary password", async () => {
    const invitee = await invitedUser();
    await db.inspect.user.update({ where: { id: invitee.userId }, data: { emailVerified: true } });
    const signIn = await post("/sign-in/email", { email: invitee.email, password: TEMPORARY });
    expect(signIn.status).toBe(200);
    const reset = async (newPassword: string, inQuery = false) => {
      const token = randomUUID();
      await db.inspect.verification.create({
        data: {
          identifier: `reset-password:${token}`,
          value: invitee.userId,
          expiresAt: new Date(Date.now() + 600_000),
        },
      });
      // Better Auth takes a non-empty body token, else the query's.
      return inQuery
        ? post(`/reset-password?token=${token}`, { token: "", newPassword })
        : post("/reset-password", { token, newPassword });
    };
    expect((await reset(TEMPORARY)).status).toBe(400);
    expect((await reset(TEMPORARY, true)).status).toBe(400);
    // A valid mailbox token revokes access before password validation. Refusing
    // temporary-password reuse still leaves the password and restriction intact.
    expect(await db.inspect.session.count({ where: { userId: invitee.userId } })).toBe(0);
    const unchanged = await post("/sign-in/email", { email: invitee.email, password: TEMPORARY });
    expect(unchanged.status, await unchanged.clone().text()).toBe(200);
    expect(await db.inspect.session.count({ where: { userId: invitee.userId } })).toBe(1);
    // A malformed reset also revokes access, but keeps its link retryable.
    const token = randomUUID();
    await db.inspect.verification.create({
      data: {
        identifier: `reset-password:${token}`,
        value: invitee.userId,
        expiresAt: new Date(Date.now() + 600_000),
      },
    });
    expect((await post("/reset-password", { token })).status).toBe(400);
    expect(await flags(invitee.userId)).toEqual({ emailVerified: true, mustChangePassword: true });
    expect(await db.inspect.session.count({ where: { userId: invitee.userId } })).toBe(0);
    // The unchanged temporary password still signs in; a successful retry of
    // that SAME recovery link then replaces it and ends this fresh session too.
    const fresh = await post("/sign-in/email", { email: invitee.email, password: TEMPORARY });
    expect(fresh.status, await fresh.clone().text()).toBe(200);
    expect(await db.inspect.session.count({ where: { userId: invitee.userId } })).toBe(1);
    const done = await post("/reset-password", { token, newPassword: CHOSEN });
    expect(done.status, await done.clone().text()).toBe(200);
    expect(await flags(invitee.userId)).toEqual({ emailVerified: true, mustChangePassword: false });
    expect(await db.inspect.session.count({ where: { userId: invitee.userId } })).toBe(0);
    const stale = await post("/sign-in/email", { email: invitee.email, password: TEMPORARY });
    expect(stale.status).toBe(401);
  });
});
