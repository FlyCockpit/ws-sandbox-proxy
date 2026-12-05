// @vitest-environment jsdom
import { cleanup, screen } from "@testing-library/react";
import en from "@wssp/locales/src/en-US/hosts.json";
import { afterEach, expect, it } from "vitest";
import { mountHostUpdates, updateAttempt, updateHost } from "@/test/host-update";
import { HostUpdateBadges } from "./host-update-badges";

afterEach(cleanup);

it("shows availability on a host row", async () => {
  await mountHostUpdates(
    <HostUpdateBadges
      host={{
        updateOnly: false,
        update: { availableVersion: "1.1.0", badge: "available", activePhase: null },
      }}
    />,
  );
  expect(screen.getByText(en.update.badge.available)).toBeTruthy();
});

it("shows the update-only warning with its explanation", async () => {
  await mountHostUpdates(
    <HostUpdateBadges
      host={{
        updateOnly: true,
        update: { availableVersion: "1.1.0", badge: "available", activePhase: null },
      }}
    />,
  );
  expect(screen.getByText(en.update.badge.needsUpdate).getAttribute("title")).toBe(
    en.update.updateOnly,
  );
});

it("prioritizes in-flight progress over availability", async () => {
  await mountHostUpdates(
    <HostUpdateBadges
      host={{
        updateOnly: false,
        update: { availableVersion: "1.1.0", badge: "available", activePhase: "VERIFYING" },
      }}
    />,
  );
  expect(screen.getByText(en.update.badge.updating)).toBeTruthy();
  expect(screen.queryByText(en.update.badge.available)).toBeNull();
});

it("shows guard attention from the overview, without disguising it as an active update", async () => {
  await mountHostUpdates(
    <HostUpdateBadges
      host={{
        updateOnly: false,
        update: { availableVersion: "1.1.0", badge: "available", activePhase: null },
      }}
      view={updateHost({
        guardVersion: 0,
        badge: "guard",
        lastEnded: updateAttempt({ phase: "REFUSED", reason: "guard_upgrade_required" }),
      })}
    />,
  );
  expect(screen.getByText(en.update.badge.guard)).toBeTruthy();
  expect(screen.queryByText(en.update.badge.updating)).toBeNull();
});

it("shows no badge for a current host", async () => {
  const { container } = await mountHostUpdates(
    <HostUpdateBadges
      host={{
        updateOnly: false,
        update: { availableVersion: null, badge: null, activePhase: null },
      }}
    />,
  );
  expect(container.textContent).toBe("");
});

it("clears the guard badge after the current advertisement confirms installation", async () => {
  const host = {
    updateOnly: false,
    update: { availableVersion: "1.1.0", badge: "available" as const, activePhase: null },
  };
  const view = updateHost({
    guardVersion: 0,
    badge: "guard",
    pendingAction: {
      kind: "guard_install",
      binary: "/opt/wssp-1.1.0",
      daemonUser: "host.user",
      version: "1.1.0",
      sha256: "a".repeat(64),
    },
    lastEnded: updateAttempt({ phase: "REFUSED", reason: "guard_upgrade_required" }),
  });
  const mounted = await mountHostUpdates(<HostUpdateBadges host={host} view={view} />);
  expect(screen.getByText(en.update.badge.guard)).toBeTruthy();
  mounted.rerender(
    <HostUpdateBadges
      host={host}
      view={{ ...view, pendingAction: null, guardVersion: 1, badge: "available" }}
    />,
  );
  expect(screen.queryByText(en.update.badge.guard)).toBeNull();
});

it.each(["manual", "disabled", "opted_out", "guard"] as const)(
  "shows the specific %s badge instead of availability, without nesting a link inside host rows",
  async (badge) => {
    await mountHostUpdates(
      <HostUpdateBadges
        host={{ updateOnly: false, update: { availableVersion: null, activePhase: null, badge } }}
      />,
    );
    expect(screen.getByText(en.update.badge[badge])).toBeTruthy();
    expect(screen.queryByText(en.update.badge.available)).toBeNull();
    expect(screen.queryByRole("link")).toBeNull();
  },
);

it("shows overview-derived badges when the list/get release cache was cold", async () => {
  await mountHostUpdates(
    <HostUpdateBadges
      host={{
        updateOnly: false,
        update: { availableVersion: null, activePhase: null, badge: null },
      }}
      view={updateHost({ eligible: true, updateAvailable: true, badge: "available" })}
    />,
  );
  expect(screen.getByText(en.update.badge.available)).toBeTruthy();
});

it.each([
  ["manual", { manualUpdate: true, eligible: false, blockedReason: "unsupported_method" }],
  ["opted_out", { remote: "off" as const, eligible: false, blockedReason: "opted_out" }],
  ["disabled", { eligible: false, blockedReason: "disabled" }],
  ["offline old guard", { guardVersion: 0, eligible: false, blockedReason: "host_offline" }],
] as const)(
  "hides update badges when overview projects badge=null for already-current %s hosts",
  async (_kind, overrides) => {
    const { container } = await mountHostUpdates(
      <HostUpdateBadges
        host={{
          updateOnly: false,
          update: { availableVersion: null, activePhase: null, badge: null },
        }}
        view={updateHost({ updateAvailable: false, badge: null, ...overrides })}
      />,
    );
    expect(container.textContent).toBe("");
  },
);
