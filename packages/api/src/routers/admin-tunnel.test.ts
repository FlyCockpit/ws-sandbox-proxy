import { createHash } from "node:crypto";
import { createRouterClient } from "@orpc/server";
import { beforeEach, expect, it, vi } from "vitest";
import type { Context } from "../context";
import type { MockPrisma } from "../test/mock-prisma";

vi.mock("@wssp/db", async () => ({
  default: await (await import("../test/mock-prisma")).createMockPrisma(),
}));
vi.mock("@wssp/env/server", () => ({ env: {}, ADMIN_EMAILS: new Set<string>() }));
vi.mock("@wssp/queue", () => ({ redisConnection: { tag: "redis" } }));

const CREDENTIAL = `tnsvc_${"s".repeat(43)}`;
const t = vi.hoisted(() => ({
  keys: vi.fn(),
  check: vi.fn(),
  fence: vi.fn(),
  seal: vi.fn(() => ({ ciphertext: Buffer.alloc(8), nonce: Buffer.alloc(12), keyId: "k1" })),
}));
vi.mock("../sandbox/tunnels/config", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../sandbox/tunnels/config")>()),
  tunnelKeys: t.keys,
  sealCredential: t.seal,
}));
vi.mock("../sandbox/tunnels/tun-client", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../sandbox/tunnels/tun-client")>()),
  checkCredential: t.check,
}));
vi.mock("../crypto/data-key-epoch", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../crypto/data-key-epoch")>()),
  fenceWriteKey: t.fence,
}));

const { default: prisma } = await import("@wssp/db");
const db = prisma as MockPrisma;
const { adminTunnelRouter } = await import("./admin-tunnel");
const { TUNNEL_OWED } = await import("../sandbox/tunnels/rows");
const context = { session: { user: { id: "admin" }, session: { id: "session" } } } as Context;
const client = createRouterClient(adminTunnelRouter, { context });

const sha = (value: string) => createHash("sha256").update(value).digest("hex");
const OLD = { apiUrl: "https://tunnel.example.com", serverKey: "original-server" };

function governanceAcquisitions() {
  return db.$queryRaw.mock.calls.flatMap(([query], index) =>
    Array.isArray(query) && query.join("").includes("pg_advisory_xact_lock(490049")
      ? [db.$queryRaw.mock.invocationCallOrder[index]!]
      : [],
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  t.keys.mockReturnValue({ current: { rootKeyId: "k1" }, all: [] });
  t.fence.mockResolvedValue({ rootKeyId: "k1" });
  t.check.mockResolvedValue(undefined);
  db.tunnelServerConfig.findUnique.mockResolvedValue({ serverKey: OLD.serverKey } as never);
  db.$queryRaw.mockResolvedValue([
    { ...OLD, disabledAt: null, credentialSha256: sha(CREDENTIAL) },
  ] as never);
  db.sandboxTunnel.count.mockResolvedValue(0);
});

it("is hidden (404) for non-admins and never calls the tunnel server", async () => {
  db.tunnelServerConfig.findUnique.mockResolvedValue(null);
  for (const call of [
    () => client.get(),
    () => client.set({ apiUrl: "https://other.example.com", credential: CREDENTIAL }),
    () => client.clear({}),
  ]) {
    db.user.findUnique.mockResolvedValueOnce({ id: "admin", role: "user" } as never);
    await expect(call()).rejects.toMatchObject({ code: "NOT_FOUND" });
  }
  expect(t.check).not.toHaveBeenCalled();
});

it("get preserves an unlimited setting without returning the credential", async () => {
  db.tunnelServerConfig.findUnique.mockResolvedValue({
    apiUrl: OLD.apiUrl,
    maxTunnelsPerOwner: 10,
    unlimitedPerOwner: true,
    updatedAt: new Date(1000),
    disabledAt: null,
  } as never);
  db.sandboxTunnel.count.mockResolvedValueOnce(2).mockResolvedValueOnce(1);
  const read = await client.get();
  expect(read).toMatchObject({
    configured: true,
    turningOff: false,
    apiUrl: OLD.apiUrl,
    maxTunnelsPerOwner: null,
    tunnels: { total: 2, connected: 1 },
  });
  expect(JSON.stringify(read)).not.toContain("tnsvc_");
});

it("a configuration never changes its server or credential: turn tunnels off first", async () => {
  const other = `tnsvc_${"o".repeat(43)}`;
  for (const input of [
    { apiUrl: "https://other.example.com", credential: CREDENTIAL },
    { apiUrl: OLD.apiUrl, credential: other },
  ])
    await expect(client.set(input)).rejects.toMatchObject({
      code: "CONFLICT",
      data: { code: "admin.tunnel_config_refused", reason: "turn_off_first" },
    });
  // While turning off nothing changes, not even with the same credential
  // (no re-entry: a lost key is what remove-now is for).
  const locked = { ...OLD, credentialSha256: sha(CREDENTIAL) };
  db.$queryRaw.mockResolvedValue([{ ...locked, disabledAt: new Date() }] as never);
  await expect(client.set({ apiUrl: OLD.apiUrl, credential: CREDENTIAL })).rejects.toMatchObject({
    data: { reason: "turning_off" },
  });
  db.$queryRaw.mockResolvedValue([{ ...locked, disabledAt: null }] as never);
  expect(t.check).not.toHaveBeenCalled();
  expect(db.tunnelServerConfig.create).not.toHaveBeenCalled();
  expect(db.tunnelServerConfig.update).not.toHaveBeenCalled();
  // The same server (credential omitted or re-sent): only the limit changes.
  await expect(
    client.set({ apiUrl: OLD.apiUrl, credential: CREDENTIAL, maxTunnelsPerOwner: 20 }),
  ).resolves.toEqual({ configured: true, apiUrl: OLD.apiUrl, changed: false });
  expect(db.tunnelServerConfig.update).toHaveBeenCalledWith({
    where: { id: "default" },
    data: { maxTunnelsPerOwner: 20, unlimitedPerOwner: null, updatedById: "admin" },
  });
  await expect(client.set({ credential: `${CREDENTIAL}@Tunnel.Example.com:443` })).resolves.toEqual(
    { configured: true, apiUrl: OLD.apiUrl, changed: false },
  );
  expect(db.tunnelServerConfig.update).toHaveBeenCalledTimes(1);
  expect(db.tunnelServerConfig.create).not.toHaveBeenCalled();
  expect(t.check).not.toHaveBeenCalled();
});

it("updates the quota with explicit null and keeps it when omitted", async () => {
  await client.set({ apiUrl: OLD.apiUrl, maxTunnelsPerOwner: null });
  await client.set({ apiUrl: OLD.apiUrl });
  expect(db.tunnelServerConfig.update).toHaveBeenCalledExactlyOnceWith({
    where: { id: "default" },
    data: { unlimitedPerOwner: true, updatedById: "admin" },
  });
  await client.set({ apiUrl: OLD.apiUrl, maxTunnelsPerOwner: 10 });
  expect(db.tunnelServerConfig.update).toHaveBeenLastCalledWith({
    where: { id: "default" },
    data: { maxTunnelsPerOwner: 10, unlimitedPerOwner: null, updatedById: "admin" },
  });
  expect(t.check).not.toHaveBeenCalled();
});

it("lets a configured legacy origin change quotas without rechecking its credential", async () => {
  const apiUrl = "https://edge-.example.com";
  const locked = { apiUrl, disabledAt: null, credentialSha256: sha(CREDENTIAL) };
  db.$queryRaw.mockResolvedValue([locked] as never);
  for (const maxTunnelsPerOwner of [null, 7])
    await expect(client.set({ apiUrl, maxTunnelsPerOwner })).resolves.toEqual({
      configured: true,
      apiUrl,
      changed: false,
    });
  expect(db.tunnelServerConfig.update.mock.calls.map(([args]) => args.data)).toEqual([
    { unlimitedPerOwner: true, updatedById: "admin" },
    { maxTunnelsPerOwner: 7, unlimitedPerOwner: null, updatedById: "admin" },
  ]);
  await expect(
    client.set({ apiUrl: "https://other-.example.com", maxTunnelsPerOwner: null }),
  ).rejects.toMatchObject({ data: { reason: "url_invalid" } });
  await expect(client.set({ apiUrl, credential: CREDENTIAL })).rejects.toMatchObject({
    data: { reason: "url_invalid" },
  });
  db.$queryRaw.mockResolvedValue([{ ...locked, disabledAt: new Date() }] as never);
  await expect(client.set({ apiUrl, maxTunnelsPerOwner: null })).rejects.toMatchObject({
    data: { reason: "turning_off" },
  });
  db.$queryRaw.mockResolvedValue([] as never);
  await expect(client.set({ apiUrl, maxTunnelsPerOwner: null })).rejects.toMatchObject({
    data: { reason: "url_invalid" },
  });
  expect(t.check).not.toHaveBeenCalled();
  expect(t.seal).not.toHaveBeenCalled();
  expect(db.tunnelServerConfig.update).toHaveBeenCalledTimes(2);
  expect(db.tunnelServerConfig.create).not.toHaveBeenCalled();
});

it("checks a deferred URL refusal before reporting a missing key", async () => {
  const apiUrl = "https://edge-.example.com";
  t.keys.mockReturnValue(null);
  const locked = { disabledAt: null, credentialSha256: sha(CREDENTIAL) };
  for (const [rows, reason] of [
    [[], "url_invalid"],
    [[{ ...locked, apiUrl: OLD.apiUrl }], "url_invalid"],
    [[{ ...locked, apiUrl }], "key_missing"],
  ] as const) {
    db.$queryRaw.mockResolvedValue(rows as never);
    await expect(client.set({ apiUrl, maxTunnelsPerOwner: null })).rejects.toMatchObject({
      data: { reason },
    });
  }
  expect(t.check).not.toHaveBeenCalled();
  expect(db.tunnelServerConfig.update).not.toHaveBeenCalled();
  expect(db.tunnelServerConfig.create).not.toHaveBeenCalled();
  expect(db.sandboxTunnelEvent.create).not.toHaveBeenCalled();
});

it("a first configure checks the credential and mints a new identity each time", async () => {
  db.tunnelServerConfig.findUnique.mockResolvedValue(null);
  db.$queryRaw.mockResolvedValue([] as never);
  await expect(client.set({ apiUrl: OLD.apiUrl })).rejects.toMatchObject({
    data: { reason: "credential_required" },
  });
  await client.set({ apiUrl: OLD.apiUrl, credential: CREDENTIAL });
  const result = await client.set({
    credential: `${CREDENTIAL}@Tunnel.Example.com:443`,
    maxTunnelsPerOwner: null,
  });
  expect(t.check).toHaveBeenCalledTimes(2);
  for (const call of [1, 2]) {
    expect(t.check).toHaveBeenNthCalledWith(call, { apiUrl: OLD.apiUrl, credential: CREDENTIAL });
    expect(t.seal).toHaveBeenNthCalledWith(call, CREDENTIAL, OLD.apiUrl, { rootKeyId: "k1" });
  }
  expect(t.check.mock.invocationCallOrder[0]).toBeLessThan(governanceAcquisitions()[1]!);
  expect(JSON.stringify(result)).not.toContain("tnsvc_");
  expect(db.sandboxTunnelEvent.create).toHaveBeenCalledTimes(2);
  expect(db.sandboxTunnelEvent.create).toHaveBeenLastCalledWith({
    data: expect.objectContaining({ kind: "config.set", detail: OLD.apiUrl }),
  });
  expect(JSON.stringify(db.sandboxTunnelEvent.create.mock.calls)).not.toContain("tnsvc_");
  const writes = db.tunnelServerConfig.create.mock.calls.map(([args]) => args.data);
  expect(writes.map((data) => [data.maxTunnelsPerOwner, data.unlimitedPerOwner])).toEqual([
    [10, null],
    [10, true],
  ]);
  const keys = writes.map((data) => {
    expect(data.credentialSha256).toBe(sha(CREDENTIAL));
    expect(data.serverKey).toMatch(/^[0-9a-f]{64}$/);
    return data.serverKey;
  });
  expect(new Set(keys).size).toBe(2);
  expect(db.tunnelServerConfig.upsert).not.toHaveBeenCalled();
});

it("reauthorizes the admin after verification and before writing", async () => {
  db.tunnelServerConfig.findUnique.mockResolvedValue(null);
  db.$queryRaw.mockResolvedValue([] as never);
  t.check.mockImplementationOnce(async () => {
    expect(governanceAcquisitions()).toEqual([]);
    db.user.findUnique.mockResolvedValueOnce({ id: "admin", role: "user" } as never);
  });
  await expect(client.set({ apiUrl: OLD.apiUrl, credential: CREDENTIAL })).rejects.toMatchObject({
    code: "NOT_FOUND",
  });
  expect(t.check).toHaveBeenCalledOnce();
  expect(governanceAcquisitions()).toHaveLength(1);
  expect(db.tunnelServerConfig.create).not.toHaveBeenCalled();
});

it.each([
  { state: "gone", rows: [] },
  {
    state: "replaced",
    rows: [
      { ...OLD, serverKey: "new-server", disabledAt: null, credentialSha256: sha(CREDENTIAL) },
    ],
  },
])("rejects edits when the observed setting is $state", async ({ rows }) => {
  db.$queryRaw.mockResolvedValue(rows as never);
  await expect(client.set({ apiUrl: OLD.apiUrl, credential: CREDENTIAL })).rejects.toMatchObject({
    data: { reason: "configuration_changed" },
  });
  expect(t.check).not.toHaveBeenCalled();
  expect(db.tunnelServerConfig.create).not.toHaveBeenCalled();
  expect(db.tunnelServerConfig.update).not.toHaveBeenCalled();
});

it.each([
  ["https://other.example.com", "turn_off_first"],
  [OLD.apiUrl, "configuration_changed"],
])("preserves a competing config after verifying %s", async (apiUrl, reason) => {
  db.tunnelServerConfig.findUnique.mockResolvedValue(null);
  await expect(
    client.set({ apiUrl, credential: CREDENTIAL, maxTunnelsPerOwner: null }),
  ).rejects.toMatchObject({ data: { reason } });
  expect(t.check).toHaveBeenCalledOnce();
  expect(db.tunnelServerConfig.create).not.toHaveBeenCalled();
  expect(db.tunnelServerConfig.update).not.toHaveBeenCalled();
});

it("refuses wrong kinds and URL mismatches before dialing or writing", async () => {
  const existing = { ...OLD, disabledAt: null, credentialSha256: sha(CREDENTIAL) };
  for (const rows of [[], [existing]]) {
    db.$queryRaw.mockResolvedValue(rows as never);
    for (const [apiUrl, credential, reason] of [
      [OLD.apiUrl, `tnenr_${"s".repeat(43)}@tunnel.example.com`, "credential_is_machine_login"],
      [OLD.apiUrl, `tntun_${"s".repeat(43)}@tunnel.example.com`, "credential_is_tunnel_token"],
      [OLD.apiUrl, `${CREDENTIAL}@other.example.com`, "url_mismatch"],
      [OLD.apiUrl, `${CREDENTIAL}@tunnel..example.com`, "credential_host_invalid"],
      [OLD.apiUrl + "/folder/..", CREDENTIAL, "url_invalid"],
    ] as const) {
      const error = await client
        .set({ apiUrl, credential, maxTunnelsPerOwner: null })
        .catch((error: unknown) => error);
      expect(error).toMatchObject({ data: { reason } });
      expect(JSON.stringify(error)).not.toContain(credential.split("@")[0]);
    }
  }
  expect(t.check).not.toHaveBeenCalled();
  expect(t.seal).not.toHaveBeenCalled();
  expect(db.tunnelServerConfig.create).not.toHaveBeenCalled();
  expect(db.tunnelServerConfig.update).not.toHaveBeenCalled();
  expect(db.sandboxTunnelEvent.create).not.toHaveBeenCalled();
});

it("accepts a connection string longer than a bare credential", async () => {
  db.tunnelServerConfig.findUnique.mockResolvedValue(null);
  db.$queryRaw.mockResolvedValue([] as never);
  const host = ["a".repeat(60), "b".repeat(60), "c".repeat(60), "example.com"].join(".");
  const credential = `${CREDENTIAL}@${host}`;
  expect(credential.length).toBeGreaterThan(200);
  await expect(client.set({ credential })).resolves.toMatchObject({ apiUrl: `https://${host}` });
  expect(t.check).toHaveBeenCalledWith({ apiUrl: `https://${host}`, credential: CREDENTIAL });
});

it("refuses a failed credential check without echoing the credentials", async () => {
  db.tunnelServerConfig.findUnique.mockResolvedValue(null);
  db.$queryRaw.mockResolvedValue([] as never);
  const credential = `${CREDENTIAL}@tunnel.example.com`;
  t.check.mockRejectedValueOnce(new Error(credential));
  const error = await client.set({ credential }).catch((error: unknown) => error);
  expect(error).toMatchObject({ data: { reason: "server_unreachable" } });
  expect(String(error)).not.toContain(CREDENTIAL);
  expect(JSON.stringify(error)).not.toContain(CREDENTIAL);
  expect(t.seal).not.toHaveBeenCalled();
  expect(governanceAcquisitions()).toEqual([]);
  expect(db.tunnelServerConfig.create).not.toHaveBeenCalled();
});

it("refuses a host name the relay frame cannot carry", async () => {
  await expect(
    client.set({ apiUrl: "https://my_tunnel.example.com", credential: CREDENTIAL }),
  ).rejects.toMatchObject({ data: { reason: "url_invalid" } });
});

it("turning off only marks the setting; rows stay for the controller", async () => {
  db.tunnelServerConfig.updateMany.mockResolvedValue({ count: 1 });
  db.sandboxTunnel.count.mockResolvedValue(3);
  await expect(client.clear({})).resolves.toEqual({ turningOff: true, tunnelsLeft: 3 });
  expect(db.tunnelServerConfig.updateMany).toHaveBeenCalledWith(
    expect.objectContaining({ where: { id: "default", disabledAt: null } }),
  );
  expect(db.sandboxTunnel.count).toHaveBeenCalledWith({ where: TUNNEL_OWED });
  expect(db.sandboxTunnel.deleteMany).not.toHaveBeenCalled();
  expect(db.sandboxTunnel.updateMany).not.toHaveBeenCalled();
});

it("remove now closes every owed row (generation kept rising) instead of deleting it", async () => {
  db.$queryRaw.mockResolvedValue([{ serverKey: "key-1" }]);
  db.tunnelServerConfig.deleteMany.mockResolvedValue({ count: 1 });
  db.sandboxTunnel.count.mockResolvedValue(2);
  await expect(client.clear({ removeNow: true })).resolves.toEqual({
    turningOff: true,
    tunnelsLeft: 0,
  });
  expect(db.sandboxTunnel.deleteMany).not.toHaveBeenCalled();
  // Rows whose remote state is forgotten unconfirmed never report their
  // clean-up done, and are marked before their key goes.
  expect(db.sandboxTunnel.updateMany).toHaveBeenNthCalledWith(1, {
    where: { serverKey: { not: null } },
    data: { cleanupForgottenAt: expect.any(Date) },
  });
  expect(db.sandboxTunnel.updateMany).toHaveBeenNthCalledWith(2, {
    where: TUNNEL_OWED,
    data: expect.objectContaining({
      closedAt: expect.any(Date),
      tunTunnelId: null,
      sweepLabel: false,
      creatingUntil: null,
      serverKey: null,
      generation: { increment: 1 },
    }),
  });
  // Under the configuration's lock: no write gives a row its key meanwhile.
  const locks = db.$queryRaw.mock.calls.map(([query]) => (query as string[]).join("?"));
  expect(locks.some((query) => /tunnel_server_config[\s\S]*FOR UPDATE/.test(query))).toBe(true);
  expect(db.tunnelServerConfig.deleteMany).toHaveBeenCalledWith({ where: { id: "default" } });
  // Its links may outlive it on the tunnel server: no revocation confirms
  // them gone by a later configuration's 404 any more.
  expect(db.sandboxTunnelLink.updateMany).toHaveBeenCalledWith({
    where: { serverKey: "key-1", revokedAt: null, forgottenAt: null },
    data: { forgottenAt: expect.any(Date) },
  });
});
