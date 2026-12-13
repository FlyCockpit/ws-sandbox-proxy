import { describe, expect, it } from "vitest";
import {
  authoritySettleMark,
  authorityTicket,
  holdAuthorityChange,
  onAuthorityCommitted,
  trackedAuthorityKeyCount,
  withAuthorityChange,
  withAuthorityOrigin,
  withGlobalAuthorityChange,
} from "./authority";

describe("revocation linearization", () => {
  it("invalidates stale reads before IO, denies reads during IO, and recovers after commit", async () => {
    const stale = authorityTicket({ credentialId: "key" });
    const during = await withAuthorityChange({ credentialId: "key" }, async () => {
      expect(stale()).toBe(false);
      const ticket = authorityTicket({ credentialId: "key" });
      expect(ticket()).toBe(false);
      return ticket;
    });
    expect(during()).toBe(false);
    expect(stale()).toBe(false);
    expect(authorityTicket({ credentialId: "key" })()).toBe(true);
  });

  it("recovers on rollback without reviving old tickets", async () => {
    const stale = authorityTicket({ ownerId: "owner" });
    await expect(
      withAuthorityChange({ ownerId: "owner" }, async () => {
        throw new Error("rollback");
      }),
    ).rejects.toThrow("rollback");
    expect(stale()).toBe(false);
    expect(authorityTicket({ ownerId: "owner" })()).toBe(true);
  });
});

it("scopes revocation to matching identities while account changes invalidate all their credentials", async () => {
  const own = authorityTicket({ ownerId: "a", hostId: "h", credentialId: "key-a" });
  const other = authorityTicket({ ownerId: "b", hostId: "h2", credentialId: "key-b" });
  const foreign = authorityTicket({ ownerId: "b", hostId: "h", credentialId: "key-a" });
  await withAuthorityChange({ ownerId: "a", credentialId: "key-a" }, async () => {
    expect(own()).toBe(false);
    expect(other()).toBe(true);
    expect(foreign()).toBe(true);
  });
  const sibling = authorityTicket({ ownerId: "a", credentialId: "sibling" });
  await withAuthorityChange({ ownerId: "a" }, async () => {
    expect(sibling()).toBe(false);
    expect(other()).toBe(true);
  });
  await withAuthorityChange({ ownerId: "a", hostId: "h" }, async () => {
    expect(foreign()).toBe(true);
  });
  await withAuthorityChange({ credentialId: "key-a" }, async () => {
    expect(foreign()).toBe(false);
  });
});

describe("exempting the caller's own hold", () => {
  it("discounts only the exempt hold: other scoped holds and global changes still fence", async () => {
    const own = holdAuthorityChange({ ownerId: "exempt-owner" });
    const ticket = authorityTicket(
      { ownerId: "exempt-owner", credentialId: "exempt-key" },
      { exempt: [own] },
    );
    expect(ticket()).toBe(true);
    expect(authorityTicket({ ownerId: "exempt-owner" })()).toBe(false);

    // Another request's hold on the same owner key fences, during and after.
    const other = holdAuthorityChange({ ownerId: "exempt-owner" });
    expect(ticket()).toBe(false);
    other.settle();
    expect(ticket()).toBe(false);

    // A ticket sampled while another hold is open never grants.
    const second = holdAuthorityChange({ ownerId: "exempt-owner" });
    const sampledDuring = authorityTicket({ ownerId: "exempt-owner" }, { exempt: [own] });
    second.settle();
    expect(sampledDuring()).toBe(false);

    // A global change in progress fences a ticket sampled before or during it.
    const beforeGlobal = authorityTicket({ ownerId: "exempt-owner" }, { exempt: [own] });
    expect(beforeGlobal()).toBe(true);
    await withGlobalAuthorityChange(async () => {
      expect(beforeGlobal()).toBe(false);
      expect(authorityTicket({ ownerId: "exempt-owner" }, { exempt: [own] })()).toBe(false);
    });
    expect(beforeGlobal()).toBe(false);

    // A credential change fences too.
    const beforeRevoke = authorityTicket(
      { ownerId: "exempt-owner", credentialId: "exempt-key" },
      { exempt: [own] },
    );
    await withAuthorityChange({ credentialId: "exempt-key" }, async () => {
      expect(beforeRevoke()).toBe(false);
    });

    // The exempt hold settling (its own commit) does not fence it.
    const beforeSettle = authorityTicket({ ownerId: "exempt-owner" }, { exempt: [own] });
    own.settle();
    expect(beforeSettle()).toBe(true);
    expect(authorityTicket({ ownerId: "exempt-owner" })()).toBe(true);
  });
});

describe("committed listener semantics", () => {
  it("delivers committed scope after the change window closes and tickets sampled inside succeed", async () => {
    let listenerTicketValid = false;
    const stop = onAuthorityCommitted((scope) => {
      expect(scope).toEqual({ kind: "scoped", ownerId: "owner-a", credentialId: "key-a" });
      listenerTicketValid = authorityTicket({
        ownerId: "owner-a",
        credentialId: "key-a",
      })();
    });
    await withAuthorityChange({ ownerId: "owner-a", credentialId: "key-a" }, async () => undefined);
    await new Promise<void>((resolve) => queueMicrotask(resolve));
    expect(listenerTicketValid).toBe(true);
    stop();
  });

  it("invalidates scoped tickets when global policy changes", async () => {
    const ticket = authorityTicket({ ownerId: "owner-a", credentialId: "key-a" });
    await withGlobalAuthorityChange(async () => undefined);
    await new Promise<void>((resolve) => queueMicrotask(resolve));
    expect(ticket()).toBe(false);
    expect(authorityTicket({ ownerId: "owner-a", credentialId: "key-a" })()).toBe(true);
  });

  it("leaves another owner's initial-auth ticket valid after one owner's change", async () => {
    const otherInitial = authorityTicket({
      ownerId: "owner-b",
      hostId: "host-b",
      credentialId: "token-b",
    });
    await withAuthorityChange({ ownerId: "owner-a", credentialId: "key-a" }, async () => undefined);
    await new Promise<void>((resolve) => queueMicrotask(resolve));
    expect(otherInitial()).toBe(true);
  });
});

it("a change naming both a host and a credential invalidates tickets scoped to either", async () => {
  const hostTicket = authorityTicket({ ownerId: "o", hostId: "h" });
  const credentialTicket = authorityTicket({ ownerId: "o", credentialId: "c" });
  await withAuthorityChange({ ownerId: "o", hostId: "h", credentialId: "c" }, async () => {});
  expect(hostTicket()).toBe(false);
  expect(credentialTicket()).toBe(false);
});

it("tickets for ids no change ever named allocate nothing, yet still observe a later change", async () => {
  const before = trackedAuthorityKeyCount();
  for (let i = 0; i < 1_000; i += 1) {
    expect(authorityTicket({ ownerId: "probe-owner", hostId: `missing-${i}` })()).toBe(true);
  }
  expect(trackedAuthorityKeyCount()).toBe(before);

  const unseen = authorityTicket({ ownerId: "fresh-owner", hostId: "fresh-host" });
  const unseenCredential = authorityTicket({ credentialId: "fresh-key" });
  await withAuthorityChange({ ownerId: "fresh-owner", hostId: "fresh-host" }, async () => {
    expect(unseen()).toBe(false);
  });
  await withAuthorityChange({ credentialId: "fresh-key" }, async () => {
    expect(unseenCredential()).toBe(false);
  });
  expect(unseen()).toBe(false);
  expect(unseenCredential()).toBe(false);
  expect(authorityTicket({ ownerId: "fresh-owner", hostId: "fresh-host" })()).toBe(true);
});

it("rolled-back terminal host change releases its hold without a committed lifecycle hint", async () => {
  const { holdAuthorityChange } = await import("./authority");
  const seen: unknown[] = [],
    off = onAuthorityCommitted((scope) => seen.push(scope));
  const hold = holdAuthorityChange({ ownerId: "rollback-owner", hostId: "rollback-host" });
  expect(authorityTicket({ ownerId: "rollback-owner", hostId: "rollback-host" })()).toBe(false);
  hold.settle(false);
  await new Promise<void>((resolve) => queueMicrotask(resolve));
  expect(seen).toEqual([]);
  expect(authorityTicket({ ownerId: "rollback-owner", hostId: "rollback-host" })()).toBe(true);
  off();
});

it("a change started under withAuthorityOrigin reports its origin; other changes carry none", async () => {
  const seen: unknown[] = [];
  const off = onAuthorityCommitted((scope) => seen.push(scope));
  const origin = {};
  const stale = authorityTicket({ ownerId: "origin-owner" });
  await withAuthorityOrigin(origin, async () => {
    await Promise.resolve();
    await withAuthorityChange({ ownerId: "origin-owner" }, async () => undefined);
    await withGlobalAuthorityChange(async () => undefined);
  });
  await withAuthorityChange({ ownerId: "origin-owner" }, async () => undefined);
  await new Promise<void>((resolve) => queueMicrotask(resolve));
  expect(seen).toEqual([
    { kind: "scoped", ownerId: "origin-owner", origin },
    { kind: "global", origin },
    { kind: "scoped", ownerId: "origin-owner" },
  ]);
  expect((seen[0] as { origin: object }).origin).toBe(origin);
  expect(seen[2]).not.toHaveProperty("origin");
  // The origin never changes ticket semantics: the request's own change invalidates too.
  expect(stale()).toBe(false);
  off();
});

describe("authoritySettleMark", () => {
  it("counts settled changes of its scope or global policy, never ones in flight", async () => {
    const mark = authoritySettleMark({ ownerId: "mark-owner", credentialId: "mark-key" });
    // In flight: committed nothing yet.
    const hold = holdAuthorityChange({ ownerId: "mark-owner", credentialId: "mark-key" });
    expect(mark()).toBe(true);
    // A rollback settles too (and reports no commit): the mark moves.
    hold.settle(false);
    expect(mark()).toBe(false);

    const global = authoritySettleMark({ ownerId: "mark-owner" });
    let release!: () => void;
    const change = withGlobalAuthorityChange(
      () =>
        new Promise<void>((resolve) => {
          release = resolve;
        }),
    );
    expect(global()).toBe(true);
    release();
    await change;
    expect(global()).toBe(false);

    // Another owner's or credential's change never moves it.
    const scoped = authoritySettleMark({ ownerId: "mark-owner", credentialId: "mark-key" });
    await withAuthorityChange(
      { ownerId: "other-owner", credentialId: "other-key" },
      async () => {},
    );
    expect(scoped()).toBe(true);
    await withAuthorityChange({ ownerId: "mark-owner" }, async () => {});
    expect(scoped()).toBe(false);

    // A host change of the owner (host deletion cascades selected-host
    // grants) settles the owner too, as the MCP listener re-reads for it;
    // another owner's host change does not.
    const hosted = authoritySettleMark({ ownerId: "mark-owner", credentialId: "mark-key" });
    const hostTicket = authorityTicket({ ownerId: "mark-owner", credentialId: "mark-key" });
    await withAuthorityChange({ ownerId: "other-owner", hostId: "mark-host" }, async () => {});
    expect(hosted()).toBe(true);
    await withAuthorityChange({ ownerId: "mark-owner", hostId: "mark-host" }, async () => {});
    expect(hosted()).toBe(false);
    // Settles only: a ticket of the owner's credential is not fenced by it.
    expect(hostTicket()).toBe(true);
    // Nor is a ticket of an owner no change has named yet, held or settled.
    const fresh = authorityTicket({ ownerId: "fresh-owner", credentialId: "fresh-key" });
    const freshMark = authoritySettleMark({ ownerId: "fresh-owner", credentialId: "fresh-key" });
    const hostHold = holdAuthorityChange({ ownerId: "fresh-owner", hostId: "fresh-host" });
    expect(fresh()).toBe(true);
    hostHold.settle(false);
    expect(fresh()).toBe(true);
    expect(freshMark()).toBe(false);
    // A real owner change still fences it.
    await withAuthorityChange({ ownerId: "fresh-owner" }, async () => {});
    expect(fresh()).toBe(false);
  });
});
