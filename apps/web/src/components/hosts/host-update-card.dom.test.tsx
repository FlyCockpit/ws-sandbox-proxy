// @vitest-environment jsdom
import { act, cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import en from "@wssp/locales/src/en-US/hosts.json";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import {
  mountHostUpdates,
  resetUpdateServer,
  updateAttempt,
  updateHost,
  updateOverview,
  updateServer,
} from "@/test/host-update";

vi.mock("@/utils/orpc", async () => ({
  orpc: (await import("@/test/host-update")).hostUpdateTestApi,
}));

import { HostUpdateCard } from "./host-update-card";

beforeEach(resetUpdateServer);
afterEach(cleanup);

it("shows a skeleton while loading without an editable fallback policy", async () => {
  updateServer.pending = true;
  const view = await mountHostUpdates(<HostUpdateCard hostId="host-1" />);
  expect(view.container.querySelector('[data-slot="skeleton"]')).toBeTruthy();
  expect(screen.queryByRole("switch")).toBeNull();
});

it("shows the current mode and next step without an Update button", async () => {
  updateServer.data = updateOverview({
    hosts: [updateHost({ version: "1.1.0", eligible: false, blockedReason: "already_current" })],
  });
  await mountHostUpdates(<HostUpdateCard hostId="host-1" />);
  expect(await screen.findByText(en.update.current)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Update to 1.1.0" })).toBeNull();
});

it("requires confirmation, explains interruption and rollback, and calls start for this host", async () => {
  const user = userEvent.setup();
  await mountHostUpdates(<HostUpdateCard hostId="host-1" />);
  await user.click(await screen.findByRole("button", { name: "Update to 1.1.0" }));
  const dialog = within(await screen.findByRole("alertdialog"));
  expect(dialog.getByText(/within 3 minutes/)).toBeTruthy();
  expect(dialog.getByText(/unfinished commands may be interrupted/)).toBeTruthy();
  expect(updateServer.calls.mock.calls.filter(([name]) => name === "start")).toHaveLength(0);
  await user.click(dialog.getByRole("button", { name: "Update to 1.1.0" }));
  await waitFor(() =>
    expect(updateServer.calls).toHaveBeenCalledWith("start", {
      hostId: "host-1",
      expectedVersion: "1.1.0",
    }),
  );
  await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
});

it("cancel never sends an update", async () => {
  const user = userEvent.setup();
  await mountHostUpdates(<HostUpdateCard hostId="host-1" />);
  await user.click(await screen.findByRole("button", { name: "Update to 1.1.0" }));
  await user.click(
    within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Cancel" }),
  );
  expect(updateServer.calls.mock.calls.some(([name]) => name === "start")).toBe(false);
});

it("highlights the current step in a polite live region and holds the action while running", async () => {
  updateServer.data = updateOverview({
    hosts: [
      updateHost({
        active: updateAttempt({ phase: "QUIESCING", endedAt: null }),
        eligible: false,
        blockedReason: "in_progress",
      }),
    ],
  });
  const view = await mountHostUpdates(<HostUpdateCard hostId="host-1" />);
  await screen.findByText(en.update.running);
  expect(view.container.querySelector('[aria-current="step"]')?.textContent).toBe(
    en.update.step.QUIESCING,
  );
  expect(view.container.querySelector('[aria-live="polite"] ol')).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Update to 1.1.0" })).toBeNull();
});

it.each([
  "opted_out",
  "unsupported_method",
  "not_under_service",
  "update_only_unavailable",
  "host_offline",
  "release_unavailable",
] as const)("gives the next step for %s", async (reason) => {
  updateServer.data = updateOverview({
    hosts: [updateHost({ eligible: false, blockedReason: reason })],
  });
  await mountHostUpdates(<HostUpdateCard hostId="host-1" />);
  expect(await screen.findByText(en.update.reason[reason])).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Update to 1.1.0" })).toBeNull();
});

it("copies the structured guard command, shows its version and checksum, and never executes it", async () => {
  const user = userEvent.setup();
  const writeText = vi.fn(async () => {});
  Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText } });
  const command = "sudo /opt/wssp/bin/wssp-1.1.0 host guard install --daemon-user host-user";
  updateServer.data = updateOverview({
    hosts: [
      updateHost({
        pendingAction: {
          kind: "guard_install",
          binary: "/opt/wssp/bin/wssp-1.1.0",
          daemonUser: "host-user",
          version: "1.1.0",
          sha256: "a".repeat(64),
        },
        lastEnded: updateAttempt({
          phase: "REFUSED",
          reason: "guard_upgrade_required",
          detail: "sudo arbitrary-display-text",
        }),
      }),
    ],
  });
  const view = await mountHostUpdates(<HostUpdateCard hostId="host-1" />);
  await screen.findByRole("button", { name: en.update.copyCommand });
  expect(view.container.querySelector('[data-host-update-mode="blocked"]')).toBeTruthy();
  expect(view.container.querySelector("code")?.textContent).toBe(command);
  expect(screen.getByText(/Guard binary 1.1.0/).textContent).toContain("a".repeat(64));
  expect(view.container.querySelector("code")?.textContent).not.toContain("arbitrary-display-text");
  expect(screen.getAllByText(en.update.reason.guard_upgrade_required).length).toBeGreaterThan(0);
  await user.click(screen.getByRole("button", { name: en.update.copyCommand }));
  expect(writeText).toHaveBeenCalledWith(command);
  expect(screen.getByRole("button", { name: "Update to 1.1.0" }).hasAttribute("disabled")).toBe(
    false,
  );
  expect(updateServer.calls.mock.calls.some(([name]) => name === "start")).toBe(false);
});

it("explains update-only while still offering the compatible update", async () => {
  updateServer.data = updateOverview({ hosts: [updateHost({ updateOnly: true })] });
  await mountHostUpdates(<HostUpdateCard hostId="host-1" />);
  expect(await screen.findByText(en.update.updateOnly)).toBeTruthy();
  expect(screen.getByRole("button", { name: "Update to 1.1.0" })).toBeTruthy();
});

it.each(["CONFIRMED", "ROLLED_BACK", "REFUSED", "TIMED_OUT", "FAILED"] as const)(
  "shows the %s result and host detail as text",
  async (phase) => {
    updateServer.data = updateOverview({
      hosts: [
        updateHost({ lastEnded: updateAttempt({ phase, detail: "<script>host detail</script>" }) }),
      ],
    });
    await mountHostUpdates(<HostUpdateCard hostId="host-1" />);
    expect(
      await screen.findByText(en.update.result[phase].replace("{{version}}", "1.1.0")),
    ).toBeTruthy();
    expect(
      screen.getByText("Host detail: <script>host detail</script>").querySelector("script"),
    ).toBeNull();
  },
);

it("writes the owner dashboard policy without pretending to change the host-local opt-out", async () => {
  const user = userEvent.setup();
  updateServer.data = updateOverview({
    hosts: [
      updateHost({ remote: "off", policy: "OFF", eligible: false, blockedReason: "opted_out" }),
    ],
  });
  await mountHostUpdates(<HostUpdateCard hostId="host-1" />);
  await user.click(await screen.findByRole("switch", { name: en.update.policy }));
  await waitFor(() =>
    expect(updateServer.calls).toHaveBeenCalledWith("setPolicy", {
      hostId: "host-1",
      policy: "ALLOWED",
    }),
  );
  expect(screen.getByText(en.update.reason.opted_out)).toBeTruthy();
});

it("reads beyond the first bounded page to find an older host", async () => {
  updateServer.data = updateOverview({ hosts: [], nextCursor: "page-2" });
  updateServer.pages.set("page-2", updateOverview());
  await mountHostUpdates(<HostUpdateCard hostId="host-1" />);
  await screen.findByRole("button", { name: "Update to 1.1.0" });
  expect(updateServer.calls).toHaveBeenCalledWith("overview", { limit: 100, cursor: "page-2" });
});

it("retains content on a transient refetch error, disables writes, and hides it on access loss", async () => {
  const { client } = await mountHostUpdates(<HostUpdateCard hostId="host-1" />);
  await screen.findByRole("switch");
  updateServer.readError = new Error("temporary failure");
  await act(async () => {
    await client.invalidateQueries({ queryKey: ["hostUpdates"] });
  });
  await waitFor(() => expect(screen.getByRole("switch").hasAttribute("data-disabled")).toBe(true));
  expect(screen.getByText(en.update.available)).toBeTruthy();
  updateServer.readError = { code: "FORBIDDEN" };
  await act(async () => {
    await client.invalidateQueries({ queryKey: ["hostUpdates"] });
  });
  await waitFor(() => expect(screen.queryByRole("switch")).toBeNull());
  expect(screen.queryByText(en.update.available)).toBeNull();
});

it("explains a start refusal in the open confirmation without exposing raw error text", async () => {
  const user = userEvent.setup();
  updateServer.writeError = { data: { code: "host_offline" }, message: "private details" };
  await mountHostUpdates(<HostUpdateCard hostId="host-1" />);
  await user.click(await screen.findByRole("button", { name: "Update to 1.1.0" }));
  const dialog = within(await screen.findByRole("alertdialog"));
  await user.click(dialog.getByRole("button", { name: "Update to 1.1.0" }));
  expect(await dialog.findByRole("alert")).toHaveProperty(
    "textContent",
    en.update.reason.host_offline,
  );
  expect(document.body.textContent).not.toContain("private details");
});

it("never treats progress detail as a guard command when the structured action is missing", async () => {
  updateServer.data = updateOverview({
    hosts: [
      updateHost({
        guardVersion: 0,
        lastEnded: updateAttempt({
          phase: "REFUSED",
          reason: "guard_upgrade_required",
          detail: "sudo arbitrary-display-text",
        }),
      }),
    ],
  });
  const view = await mountHostUpdates(<HostUpdateCard hostId="host-1" />);
  expect(await screen.findByText(en.update.guardCommandMissing)).toBeTruthy();
  expect(screen.getByText("Host detail: sudo arbitrary-display-text")).toBeTruthy();
  expect(view.container.querySelector("code")).toBeNull();
  expect(screen.queryByRole("button", { name: en.update.copyCommand })).toBeNull();
});

it("clears a historical guard refusal when the owner installs the guard", async () => {
  const host = updateHost({
    guardVersion: 0,
    pendingAction: {
      kind: "guard_install",
      binary: "/opt/wssp-1.1.0",
      daemonUser: "host.user",
      version: "1.1.0",
      sha256: "a".repeat(64),
    },
    lastEnded: updateAttempt({
      phase: "REFUSED",
      reason: "guard_upgrade_required",
      detail: "sudo /opt/wssp-1.1.0 host guard install --daemon-user host.user",
    }),
  });
  updateServer.data = updateOverview({ hosts: [host] });
  const { client, container } = await mountHostUpdates(<HostUpdateCard hostId="host-1" />);
  await screen.findByRole("button", { name: en.update.copyCommand });
  expect(
    screen.getByText(
      "Host detail: sudo /opt/wssp-1.1.0 host guard install --daemon-user host.user",
    ),
  ).toBeTruthy();
  await act(async () => {
    updateServer.data = updateOverview({
      hosts: [{ ...host, pendingAction: null, guardVersion: 1 }],
    });
    await client.invalidateQueries();
  });
  await waitFor(() =>
    expect(screen.queryByRole("button", { name: en.update.copyCommand })).toBeNull(),
  );
  expect(screen.queryByText(en.update.reason.guard_upgrade_required)).toBeNull();
  expect(
    screen.queryByText(
      "Host detail: sudo /opt/wssp-1.1.0 host guard install --daemon-user host.user",
    ),
  ).toBeNull();
  expect(screen.queryByText(en.update.guardCommandMissing)).toBeNull();
  expect(container.querySelector('[data-host-update-mode="available"]')).toBeTruthy();
  expect(screen.getByRole("button", { name: "Update to 1.1.0" }).hasAttribute("disabled")).toBe(
    false,
  );
});

it("offers staging for an old guard without promising a command after reconnect", async () => {
  updateServer.data = updateOverview({ hosts: [updateHost({ guardVersion: 0 })] });
  await mountHostUpdates(<HostUpdateCard hostId="host-1" />);
  expect(await screen.findByText(en.update.guardCommandMissing)).toBeTruthy();
  expect(screen.getByRole("button", { name: "Update to 1.1.0" })).toBeTruthy();
});

it("gives a disabled host its reported reason and local status remedy", async () => {
  updateServer.data = updateOverview({
    hosts: [
      updateHost({
        blockedReason: "disabled",
        disabledReason: "state directory unavailable",
        eligible: false,
      }),
    ],
  });
  await mountHostUpdates(<HostUpdateCard hostId="host-1" />);
  expect(
    await screen.findByText(
      en.update.reason.disabled.replace("{{reason}}", "state directory unavailable"),
    ),
  ).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Update to 1.1.0" })).toBeNull();
});
