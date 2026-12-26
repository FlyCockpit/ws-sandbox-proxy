import { beforeEach, describe, expect, it, vi } from "vitest";

const db = vi.hoisted(() => ({
  locks: new Set<string>(),
  verification: { findFirst: vi.fn() },
  sessionFindFirst: vi.fn(),
  $transaction: vi.fn(),
}));

const quarantine = vi.hoisted(() => vi.fn(async (_userId: string) => {}));
const snapshotResetLinkIds = vi.hoisted(() =>
  vi.fn(async (_userId: string): Promise<readonly string[]> => Object.freeze([])),
);

vi.mock("@wssp/db", () => ({ default: db }));
vi.mock("./credential-revocation.js", () => ({
  quarantineUntrustedPasswordWrite: quarantine,
  snapshotResetLinkIds,
}));
// Pool of 3 → two lock slots: exactly one password write (its lock plus the
// revocation it runs) at a time.
vi.mock("@wssp/env/shared", () => ({ env: { DATABASE_POOL_MAX: 3 } }));

const { withLockSlot } = await import("./lock-slots");
const { releaseSlots, tryAcquireSlots } = await import("./lock-slots");
const { passwordWriteLockHeld, passwordWriteLockKey, withPasswordWriteLock } = await import(
  "./password-write-lock"
);

const ok = () => new Response("ok");
const noSession = async () => null;
const post = (path: string, body: unknown, query = "") =>
  new Request(`https://app.example.test/api/auth${path}${query}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });

beforeEach(() => {
  vi.clearAllMocks();
  db.locks.clear();
  snapshotResetLinkIds.mockReset().mockResolvedValue(Object.freeze([]));
  db.verification.findFirst.mockImplementation(async ({ where }) => ({
    value: where.identifier.endsWith("tk2")
      ? "u2"
      : where.identifier.split(":").at(-1) === "u2"
        ? "u2"
        : "u1",
  }));
  db.$transaction.mockImplementation(async (work: (tx: unknown) => Promise<unknown>) => {
    const held: string[] = [];
    try {
      return await work({
        $queryRaw: async (_strings: TemplateStringsArray, key: string) => {
          if (held.includes(key)) return [{ locked: true }]; // re-entrant
          if (db.locks.has(key)) return [{ locked: false }];
          db.locks.add(key);
          held.push(key);
          return [{ locked: true }];
        },
        session: { findFirst: db.sessionFindFirst },
      });
    } finally {
      for (const key of held) db.locks.delete(key);
    }
  });
});

describe("guardPasswordAccountCreate", () => {
  it.each([
    undefined,
    null,
    {},
    { path: "/set-password" },
    { path: "/anything" },
    { path: "/admin/create-user" },
  ])("refuses an unlocked password-bearing create with context %j", async (context) => {
    const { guardPasswordAccountCreate } = await import("./password-write-lock");
    expect(() => guardPasswordAccountCreate({ password: "hash" }, context)).toThrow(
      /password-write lock/,
    );
  });

  it("allows only sign-up to create a first credential unlocked", async () => {
    const { guardPasswordAccountCreate } = await import("./password-write-lock");
    expect(() =>
      guardPasswordAccountCreate({ password: "hash" }, { path: "/sign-up/email" }),
    ).not.toThrow();
    // Admin invitations bypass Better Auth only inside a new-user governance transaction.
    expect(() =>
      guardPasswordAccountCreate({ password: "hash" }, { path: "/admin/create-user" }),
    ).toThrow(/password-write lock/);
  });

  it.each([undefined, null, {}, { path: "/callback/sso" }, { path: "/sign-in/social" }])(
    "allows a passwordless IdP account with context %j",
    async (context) => {
      const { guardPasswordAccountCreate } = await import("./password-write-lock");
      for (const account of [{}, { password: null }, { password: undefined }]) {
        expect(() => guardPasswordAccountCreate(account, context)).not.toThrow();
      }
    },
  );

  it("confirms a locked password-bearing create without endpoint context", async () => {
    const { guardPasswordAccountCreate, confirmPasswordWriteLocked } = await import(
      "./password-write-lock"
    );
    const response = await withPasswordWriteLock(
      "/reset-password",
      post("/reset-password", { token: "tk" }),
      async () => {
        guardPasswordAccountCreate({ password: "hash" }, undefined);
        await confirmPasswordWriteLocked();
        return ok();
      },
      { getSession: noSession },
    );
    expect(response.status).toBe(200);
    expect(quarantine).not.toHaveBeenCalled();
  });
});

describe("withPasswordWriteLock", () => {
  it("locks the user a reset token belongs to (body or query)", async () => {
    const seen: string[] = [];
    const run = async () => {
      seen.push(`${[...db.locks].join(",")}:${passwordWriteLockHeld()}`);
      return ok();
    };
    await withPasswordWriteLock("/reset-password", post("/reset-password", { token: "tk" }), run, {
      getSession: noSession,
    });
    await withPasswordWriteLock("/reset-password", post("/reset-password", {}, "?token=tq"), run, {
      getSession: noSession,
    });
    await withPasswordWriteLock(
      "/reset-password",
      post("/reset-password", { token: "tk2", newPassword: "x" }),
      run,
      { getSession: noSession },
    );
    expect(db.verification.findFirst.mock.calls.map(([q]) => q.where.identifier)).toEqual([
      "reset-password:tk",
      "reset-password:tq",
      "reset-password:tk2",
    ]);
    expect(seen).toEqual([
      `${passwordWriteLockKey("u1")}:true`,
      `${passwordWriteLockKey("u1")}:true`,
      `${passwordWriteLockKey("u2")}:true`,
    ]);
    expect(passwordWriteLockHeld()).toBe(false);
  });

  it("runs unlocked when there is no target (unknown token, no session)", async () => {
    db.verification.findFirst.mockResolvedValue(null);
    const run = vi.fn(async () => {
      expect(passwordWriteLockHeld()).toBe(false);
      return ok();
    });
    await withPasswordWriteLock("/reset-password", post("/reset-password", { token: "x" }), run, {
      getSession: noSession,
    });
    await withPasswordWriteLock("/change-password", post("/change-password", {}), run, {
      getSession: noSession,
    });
    expect(run).toHaveBeenCalledTimes(2);
    expect(db.$transaction).not.toHaveBeenCalled();
  });

  it("re-checks a change's session inside the lock after snapshotting reset links and answers 401 without running when it is gone", async () => {
    db.sessionFindFirst.mockResolvedValue(null);
    const run = vi.fn(async () => ok());
    const res = await withPasswordWriteLock("/change-password", post("/change-password", {}), run, {
      getSession: async () => ({ user: { id: "u1" }, session: { id: "s1" } }),
    });
    expect(res.status).toBe(401);
    expect(run).not.toHaveBeenCalled();
    expect(snapshotResetLinkIds).toHaveBeenCalledExactlyOnceWith("u1");
    expect(snapshotResetLinkIds.mock.invocationCallOrder[0]!).toBeLessThan(
      db.sessionFindFirst.mock.invocationCallOrder[0]!,
    );
    expect(db.sessionFindFirst).toHaveBeenCalledWith(
      expect.objectContaining({
        where: expect.objectContaining({
          id: "s1",
          userId: "u1",
          expiresAt: { gt: expect.any(Date) },
        }),
      }),
    );
  });

  it("two concurrent password writes that each run a revocation both finish (slots reserved up front)", async () => {
    let open!: () => void;
    const gate = new Promise<void>((resolve) => {
      open = resolve;
    });
    const write = (userId: string) =>
      withPasswordWriteLock(
        "/reset-password",
        post("/reset-password", { token: userId }),
        async () => {
          await gate;
          // The credential revocation the reset/change handler runs.
          await withLockSlot(async () => undefined);
          return ok();
        },
        { getSession: noSession },
      );
    const both = Promise.all([write("u1"), write("u2")]);
    open();
    const results = await Promise.race([
      both,
      new Promise<"deadlock">((resolve) => setTimeout(() => resolve("deadlock"), 2_000)),
    ]);
    expect(results).not.toBe("deadlock");
  });

  it("answers 503 when every lock slot stays taken past the wait, and leaves no waiter behind", async () => {
    expect(tryAcquireSlots(2)).toBe(true);
    const run = vi.fn(async () => ok());
    const res = await withPasswordWriteLock(
      "/reset-password",
      post("/reset-password", { token: "tk" }),
      run,
      { getSession: noSession, waitMs: 60 },
    );
    expect(res.status).toBe(503);
    expect(await res.json()).toMatchObject({ code: "PASSWORD_WRITE_BUSY" });
    expect(run).not.toHaveBeenCalled();
    expect(db.$transaction).not.toHaveBeenCalled();
    releaseSlots(2);
    // The expired waiter left the queue: the slots are free again.
    expect(tryAcquireSlots(2)).toBe(true);
    releaseSlots(2);
  });

  it("one deadline covers the slot wait and the lock wait", async () => {
    expect(tryAcquireSlots(2)).toBe(true);
    db.locks.add(passwordWriteLockKey("u1"));
    setTimeout(() => releaseSlots(2), 150);
    const started = performance.now();
    const res = await withPasswordWriteLock(
      "/reset-password",
      post("/reset-password", { token: "tk" }),
      async () => ok(),
      { getSession: noSession, waitMs: 250 },
    );
    const took = performance.now() - started;
    expect(res.status).toBe(503);
    expect(db.$transaction).toHaveBeenCalledTimes(1);
    // 250 ms in total, not 150 ms of slot wait plus a fresh 250 ms of polling.
    expect(took).toBeLessThan(380);
    expect(took).toBeGreaterThanOrEqual(240);
  });

  it("confirms a password write only while the lock transaction is open and the flag holds", async () => {
    const { confirmPasswordWriteLocked, guardPasswordAccountUpdate } = await import(
      "./password-write-lock"
    );
    // Outside any lock: nothing to confirm, and the guard refuses the write.
    await expect(confirmPasswordWriteLocked()).resolves.toBeUndefined();
    expect(() => guardPasswordAccountUpdate({ password: "h" })).toThrow(/password-write lock/);
    // A non-password update is not a password write.
    expect(() => guardPasswordAccountUpdate({ accessToken: "t" })).not.toThrow();
    const res = await withPasswordWriteLock(
      "/reset-password",
      post("/reset-password", { token: "tk" }),
      async () => {
        guardPasswordAccountUpdate({ password: "h" });
        await confirmPasswordWriteLocked();
        return ok();
      },
      { getSession: noSession },
    );
    expect(res.status).toBe(200);
  });

  describe("a lock transaction whose commit rejects", () => {
    /** Runs the callback like the real client, then rejects at commit once `closed`. */
    const expiringTransaction = () => {
      const state = { closed: false };
      db.$transaction.mockImplementationOnce(async (work: (tx: unknown) => Promise<unknown>) => {
        const result = await work({
          $queryRaw: async () => {
            if (state.closed) throw new Error("Transaction already closed");
            return [{ locked: true }];
          },
          session: { findFirst: db.sessionFindFirst },
        });
        if (state.closed) throw new Error("Transaction already closed");
        return result;
      });
      return state;
    };
    const target = () => post("/reset-password", { token: "tk" });

    it("keeps the quarantine's 409 answer when the expired transaction then fails", async () => {
      const { confirmPasswordWriteLocked, guardPasswordAccountUpdate } = await import(
        "./password-write-lock"
      );
      const state = expiringTransaction();
      const res = await withPasswordWriteLock(
        "/reset-password",
        target(),
        async () => {
          guardPasswordAccountUpdate({ password: "h" });
          state.closed = true;
          // Better-Auth turns the hook's APIError into the response.
          const error = await confirmPasswordWriteLocked().catch((e: unknown) => e);
          return new Response(
            JSON.stringify({ code: (error as { body?: { code?: string } }).body?.code }),
            {
              status: 409,
            },
          );
        },
        { getSession: noSession },
      );
      expect(quarantine.mock.calls[0]?.[0]).toBe("u1");
      expect(res.status).toBe(409);
      expect(await res.json()).toEqual({ code: "PASSWORD_WRITE_UNCONFIRMED" });
    });

    it("does not mask a commit failure when nothing was quarantined", async () => {
      const state = expiringTransaction();
      await expect(
        withPasswordWriteLock(
          "/reset-password",
          target(),
          async () => {
            state.closed = true;
            return ok();
          },
          { getSession: noSession },
        ),
      ).rejects.toThrow("Transaction already closed");
      expect(quarantine).not.toHaveBeenCalled();
    });

    it("does not mask a commit failure when the quarantine itself failed", async () => {
      const { confirmPasswordWriteLocked, guardPasswordAccountUpdate } = await import(
        "./password-write-lock"
      );
      quarantine.mockRejectedValueOnce(new Error("quarantine failed"));
      const state = expiringTransaction();
      await expect(
        withPasswordWriteLock(
          "/reset-password",
          target(),
          async () => {
            guardPasswordAccountUpdate({ password: "h" });
            state.closed = true;
            await confirmPasswordWriteLocked().catch(() => {});
            return new Response("error", { status: 500 });
          },
          { getSession: noSession },
        ),
      ).rejects.toThrow("Transaction already closed");
    });
  });
});

it("reset path marker survives lapse while live-lock and owner checks fail closed", async () => {
  const { assertPasswordWriteLocked, isResetPasswordWrite } = await import("./password-write-lock");
  expect(isResetPasswordWrite()).toBe(false);
  await withPasswordWriteLock(
    "/reset-password",
    post("/reset-password", { token: "tk1" }),
    async () => {
      expect(isResetPasswordWrite()).toBe(true);
      expect(() => assertPasswordWriteLocked("u1")).not.toThrow();
      expect(() => assertPasswordWriteLocked("u2")).toThrow(/password-write lock/);
      const clock = vi.spyOn(performance, "now").mockReturnValue(performance.now() + 26_000);
      try {
        expect(isResetPasswordWrite()).toBe(true);
        expect(passwordWriteLockHeld()).toBe(false);
        expect(() => assertPasswordWriteLocked("u1")).toThrow(/password-write lock/);
      } finally {
        clock.mockRestore();
      }
      return ok();
    },
    { getSession: noSession },
  );
  expect(isResetPasswordWrite()).toBe(false);
});

it("an empty body reset token follows BA's query-token choice under the lock", async () => {
  await withPasswordWriteLock(
    "/reset-password",
    post("/reset-password", { token: "" }, "?token=tk2"),
    async () => {
      expect(passwordWriteLockHeld()).toBe(true);
      expect(db.locks.has(passwordWriteLockKey("u2"))).toBe(true);
      return ok();
    },
    { getSession: noSession },
  );
});

describe("passwordChangePreExistingResetLinkIds (exact-ID snapshot)", () => {
  const userSession = async () => ({ user: { id: "u1" }, session: { id: "s1" } });

  it("is undefined outside any lock and during /reset-password (which does not snapshot)", async () => {
    const { passwordChangePreExistingResetLinkIds } = await import("./password-write-lock");
    expect(passwordChangePreExistingResetLinkIds()).toBeUndefined();
    await withPasswordWriteLock(
      "/reset-password",
      post("/reset-password", { token: "tk" }),
      async () => {
        expect(passwordChangePreExistingResetLinkIds()).toBeUndefined();
        return ok();
      },
      { getSession: noSession },
    );
    expect(snapshotResetLinkIds).not.toHaveBeenCalled();
    expect(passwordChangePreExistingResetLinkIds()).toBeUndefined();
  });

  it("snapshots on /change-password after acquiring password-write and before session.findFirst or exposing held", async () => {
    const { passwordChangePreExistingResetLinkIds } = await import("./password-write-lock");
    const order: string[] = [];
    const snap = Object.freeze(["link-1", "link-2"]);
    snapshotResetLinkIds.mockImplementationOnce(async (uid) => {
      expect(uid).toBe("u1");
      // Password-write advisory lock is already acquired, but the lock is NOT
      // exposed as held yet and session.findFirst has NOT run yet.
      expect(db.locks.has(passwordWriteLockKey("u1"))).toBe(true);
      expect(passwordWriteLockHeld()).toBe(false);
      expect(passwordChangePreExistingResetLinkIds()).toBeUndefined();
      order.push("snapshot");
      return snap;
    });
    db.sessionFindFirst.mockImplementationOnce(async () => {
      expect(passwordWriteLockHeld()).toBe(false);
      order.push("session.findFirst");
      return { id: "s1" };
    });
    await withPasswordWriteLock(
      "/change-password",
      post("/change-password", {}),
      async () => {
        expect(passwordWriteLockHeld()).toBe(true);
        const ids = passwordChangePreExistingResetLinkIds();
        expect(ids).toBe(snap);
        expect(Object.isFrozen(ids)).toBe(true);
        order.push("run");
        return ok();
      },
      { getSession: userSession },
    );
    expect(order).toEqual(["snapshot", "session.findFirst", "run"]);
    expect(passwordChangePreExistingResetLinkIds()).toBeUndefined();
  });

  it("takes a fresh snapshot per /change-password request", async () => {
    const { passwordChangePreExistingResetLinkIds } = await import("./password-write-lock");
    db.sessionFindFirst.mockResolvedValue({ id: "s1" });
    snapshotResetLinkIds
      .mockResolvedValueOnce(Object.freeze(["first"]))
      .mockResolvedValueOnce(Object.freeze(["second"]));
    const seen: (readonly string[] | undefined)[] = [];
    for (let i = 0; i < 2; i += 1)
      await withPasswordWriteLock(
        "/change-password",
        post("/change-password", {}),
        async () => {
          seen.push(passwordChangePreExistingResetLinkIds());
          return ok();
        },
        { getSession: userSession },
      );
    expect(seen).toEqual([["first"], ["second"]]);
  });

  it("is retained after the held flag lapses (26 s) while the transaction stays open", async () => {
    const { assertPasswordWriteLocked, passwordChangePreExistingResetLinkIds } = await import(
      "./password-write-lock"
    );
    db.sessionFindFirst.mockResolvedValueOnce({ id: "s1" });
    const snap = Object.freeze(["pre-lapse"]);
    snapshotResetLinkIds.mockResolvedValueOnce(snap);
    await withPasswordWriteLock(
      "/change-password",
      post("/change-password", {}),
      async () => {
        expect(passwordChangePreExistingResetLinkIds()).toBe(snap);
        expect(() => assertPasswordWriteLocked("u1")).not.toThrow();
        const clock = vi.spyOn(performance, "now").mockReturnValue(performance.now() + 26_000);
        try {
          // The lapse ends the held window and refuses further writes...
          expect(passwordWriteLockHeld()).toBe(false);
          expect(() => assertPasswordWriteLocked("u1")).toThrow(/password-write lock/);
          // ...but the snapshot survives, so pre-existing links still die.
          expect(passwordChangePreExistingResetLinkIds()).toBe(snap);
        } finally {
          clock.mockRestore();
        }
        return ok();
      },
      { getSession: userSession },
    );
    // The ALS store persists for the whole handler, then the request is done.
    expect(passwordChangePreExistingResetLinkIds()).toBeUndefined();
  });

  it("stays undefined when the lock transaction expires before granting", async () => {
    const { passwordChangePreExistingResetLinkIds } = await import("./password-write-lock");
    db.$transaction.mockImplementationOnce(async () => {
      throw new Error("Transaction already closed");
    });
    await expect(
      withPasswordWriteLock("/change-password", post("/change-password", {}), async () => ok(), {
        getSession: userSession,
      }),
    ).rejects.toThrow("Transaction already closed");
    expect(passwordChangePreExistingResetLinkIds()).toBeUndefined();
  });
});
