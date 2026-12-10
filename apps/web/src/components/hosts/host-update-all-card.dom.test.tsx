// @vitest-environment jsdom
import { act, cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import en from "@wssp/locales/src/en-US/hosts.json";
import type { ReactNode } from "react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import {
  mountHostUpdates,
  resetUpdateServer,
  updateBatch,
  updateHost,
  updateOverview,
  updateServer,
} from "@/test/host-update";

vi.mock("@/utils/orpc", async () => ({
  orpc: (await import("@/test/host-update")).hostUpdateTestApi,
}));

vi.mock("@tanstack/react-router", () => ({
  Link: ({
    children,
    params,
  }: {
    children: ReactNode;
    params: { lang: string; hostId: string };
  }) => <a href={`/${params.lang}/settings/hosts/${params.hostId}`}>{children}</a>,
}));

import { HostUpdateAllCard } from "./host-update-all-card";

beforeEach(resetUpdateServer);
afterEach(cleanup);

it("counts eligibility across pages and starts only after the canary confirmation", async () => {
  const user = userEvent.setup();
  updateServer.data = updateOverview({ nextCursor: "page-2" });
  updateServer.pages.set(
    "page-2",
    updateOverview({
      hosts: [
        updateHost({ id: "host-2", hostId: "host-2" }),
        updateHost({ id: "host-3", hostId: "host-3", eligible: false }),
      ],
    }),
  );
  await mountHostUpdates(<HostUpdateAllCard lang="en-US" />);
  expect(await screen.findByText("2 hosts can update.")).toBeTruthy();
  expect(screen.getByText("Release 1.1.0")).toBeTruthy();
  await user.click(screen.getByRole("button", { name: en.update.startAll }));
  const dialog = within(await screen.findByRole("alertdialog"));
  expect(dialog.getByText(en.update.allConfirmDescription)).toBeTruthy();
  expect(updateServer.calls.mock.calls.some(([name]) => name === "startAll")).toBe(false);
  await user.click(dialog.getByRole("button", { name: en.update.startAll }));
  await waitFor(() =>
    expect(updateServer.calls).toHaveBeenCalledWith("startAll", { expectedVersion: "1.1.0" }),
  );
});

it("shows batch position and host, and stopping requires its own confirmation", async () => {
  const user = userEvent.setup();
  updateServer.data = updateOverview({ batch: updateBatch() });
  const { client } = await mountHostUpdates(<HostUpdateAllCard lang="en-US" />);
  expect(await screen.findByText("Release 1.1.0 · Host 1 / 2")).toBeTruthy();
  expect(screen.getByText(/Current host: Build host/)).toBeTruthy();
  await user.click(screen.getByRole("button", { name: en.update.stop }));
  let dialog = within(await screen.findByRole("alertdialog"));
  expect(dialog.getByText(en.update.stopDescription)).toBeTruthy();
  await user.click(dialog.getByRole("button", { name: "Cancel" }));
  expect(updateServer.calls.mock.calls.some(([name]) => name === "stopAll")).toBe(false);
  await user.click(screen.getByRole("button", { name: en.update.stop }));
  dialog = within(await screen.findByRole("alertdialog"));
  await user.click(dialog.getByRole("button", { name: en.update.stop }));
  await waitFor(() => expect(updateServer.calls).toHaveBeenCalledWith("stopAll", undefined));
  updateServer.data = updateOverview({
    batch: updateBatch({ state: "STOPPED", stopReason: "stopped" }),
  });
  await act(async () => {
    await client.invalidateQueries({ queryKey: ["hostUpdates"] });
  });
  expect(await screen.findByText(en.update.batchReason.stopped)).toBeTruthy();
});

it.each([
  "refused",
  "rolled_back",
  "timed_out",
  "failed",
  "release_changed",
  "session_ended",
  "host_offline_timeout",
  "release_unavailable_timeout",
] as const)("explains why a batch stopped: %s", async (reason) => {
  updateServer.data = updateOverview({
    batch: updateBatch({ state: "STOPPED", stopReason: reason }),
  });
  await mountHostUpdates(<HostUpdateAllCard lang="en-US" />);
  expect(await screen.findByText(en.update.batchReason[reason])).toBeTruthy();
});

it("does not offer a start when no hosts are eligible or the release is unavailable", async () => {
  updateServer.data = updateOverview({
    hosts: [],
    release: { version: "1.1.0", available: false },
  });
  await mountHostUpdates(<HostUpdateAllCard lang="en-US" />);
  expect(await screen.findByText(en.update.noneEligible)).toBeTruthy();
  expect(screen.getByRole("button", { name: en.update.startAll }).hasAttribute("disabled")).toBe(
    true,
  );
});

it("every host already on the release collapses to one line, with no disabled button", async () => {
  updateServer.data = updateOverview({
    hosts: [
      updateHost({ eligible: false, updateAvailable: false, blockedReason: "already_current" }),
    ],
  });
  await mountHostUpdates(<HostUpdateAllCard lang="en-US" />);
  const line = await screen.findByText("All hosts up to date · Release 1.1.0");
  expect(line.closest("[data-host-updates-compact]")).not.toBeNull();
  expect(screen.getByRole("region", { name: en.update.allTitle })).toBeTruthy();
  expect(screen.queryByRole("button")).toBeNull();
  expect(screen.queryByText(en.update.noneEligible)).toBeNull();
});

// The latest batch is returned for ever: only one that still tells the reader
// something (running, stopped, or for another release) keeps the full card.
it.each([
  ["no batch", null, true],
  ["DONE for this release", { state: "DONE", targetVersion: "1.1.0", position: 2 }, true],
  ["DONE for an older release", { state: "DONE", targetVersion: "1.0.0", position: 2 }, false],
  ["STOPPED", { state: "STOPPED", stopReason: "timed_out" }, false],
  ["STOPPED for this release", { state: "STOPPED", stopReason: "stopped" }, false],
  ["RUNNING", { state: "RUNNING" }, false],
] as const)("all hosts current with batch %s: compact line = %s", async (_name, batch, compact) => {
  updateServer.data = updateOverview({
    hosts: [
      updateHost({ eligible: false, updateAvailable: false, blockedReason: "already_current" }),
      updateHost({
        id: "host-2",
        hostId: "host-2",
        eligible: false,
        updateAvailable: false,
        blockedReason: "already_current",
      }),
    ],
    batch: batch ? updateBatch({ endedAt: new Date(), ...batch }) : null,
  });
  await mountHostUpdates(<HostUpdateAllCard lang="en-US" />);
  if (compact) {
    expect(await screen.findByText("All hosts up to date · Release 1.1.0")).toBeTruthy();
    expect(screen.queryByRole("button")).toBeNull();
  } else {
    // The full card: its title, and the batch's own line or reason.
    expect(await screen.findByRole("heading", { name: en.update.allTitle })).toBeTruthy();
    await screen.findByText(en.update.noneEligible).catch(() => null);
    await waitFor(() => expect(screen.queryAllByRole("button").length).toBeGreaterThan(0));
    expect(document.querySelector("[data-host-updates-compact]")).toBeNull();
    expect(screen.queryByText(/All hosts up to date/)).toBeNull();
    if (batch && "stopReason" in batch)
      expect(screen.getByText(en.update.batchReason[batch.stopReason])).toBeTruthy();
  }
});

it("a DONE batch for this release does not hide a host that later fell behind", async () => {
  updateServer.data = updateOverview({
    hosts: [updateHost({ eligible: true, blockedReason: null })],
    batch: updateBatch({ state: "DONE", targetVersion: "1.1.0", position: 2 }),
  });
  await mountHostUpdates(<HostUpdateAllCard lang="en-US" />);
  expect(await screen.findByRole("button", { name: en.update.startAll })).toBeTruthy();
  expect(document.querySelector("[data-host-updates-compact]")).toBeNull();
});

it("a host that is blocked for another reason keeps the full card and its explanation", async () => {
  updateServer.data = updateOverview({
    hosts: [
      updateHost({ eligible: false, updateAvailable: false, blockedReason: "already_current" }),
      updateHost({ id: "host-2", hostId: "host-2", eligible: false, blockedReason: "opted_out" }),
    ],
  });
  await mountHostUpdates(<HostUpdateAllCard lang="en-US" />);
  expect(await screen.findByText(en.update.noneEligible)).toBeTruthy();
  expect(document.querySelector("[data-host-updates-compact]")).toBeNull();
  expect(screen.queryByText(/All hosts up to date/)).toBeNull();
});

it("does not silently confirm a changed release while the dialog is open", async () => {
  const user = userEvent.setup();
  const { client } = await mountHostUpdates(<HostUpdateAllCard lang="en-US" />);
  await user.click(await screen.findByRole("button", { name: en.update.startAll }));
  updateServer.data = updateOverview({ release: { version: "1.2.0", available: true } });
  await act(async () => {
    await client.invalidateQueries({ queryKey: ["hostUpdates"] });
  });
  const dialog = within(screen.getByRole("alertdialog"));
  await waitFor(() =>
    expect(dialog.getByRole("button", { name: en.update.startAll }).hasAttribute("disabled")).toBe(
      true,
    ),
  );
  expect(dialog.getByText("Update eligible hosts to 1.1.0?")).toBeTruthy();
});
