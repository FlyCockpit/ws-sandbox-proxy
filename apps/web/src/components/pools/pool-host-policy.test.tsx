// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, render, screen } from "@testing-library/react";
import en from "@wssp/locales/src/en-US/hosts.json";
import es from "@wssp/locales/src/es-MX/hosts.json";
import { createInstance } from "i18next";
import type { ReactNode } from "react";
import { I18nextProvider } from "react-i18next";
import { afterEach, expect, it, vi } from "vitest";
import { distinctCopyButtonNames } from "@/test/host-update";

vi.mock("@tanstack/react-router", () => ({
  Link: ({ children, to }: { children: ReactNode; to: string }) => <a href={to}>{children}</a>,
}));
vi.mock("@wssp/env/web", () => ({ env: { VITE_DOCS_URL: undefined } }));
const policyRead = vi.hoisted(() => ({
  fail: false,
  calls: 0,
  answer: null as Record<string, unknown> | null,
}));
vi.mock("@/utils/orpc", () => ({
  orpc: {
    sandboxPools: {
      hostPolicy: {
        queryOptions: ({ input }: { input: { id: string } }) => ({
          queryKey: ["sandboxPools", "hostPolicy", input.id],
          queryFn: async () => {
            policyRead.calls += 1;
            if (policyRead.fail) throw new Error("network");
            return policyRead.answer ?? { ...base, images: "none", builds: "none" };
          },
        }),
      },
    },
  },
}));

import {
  POOL_HOST_POLICY_REFRESH_MS,
  type PoolHostPolicy,
  PoolHostPolicyNotice,
  PoolHostPolicyView,
} from "./pool-host-policy";

afterEach(cleanup);

const base: PoolHostPolicy = vi.hoisted(() => ({
  viewer: "member",
  hosts: 2,
  ownHosts: 0,
  images: "all",
  builds: "all",
  openEgress: "all",
  guestSudo: "all",
  allowForeignBuilds: true,
})) as PoolHostPolicy;

async function show(policy: Partial<PoolHostPolicy>, lng: "en-US" | "es-MX" = "en-US") {
  const i18n = createInstance();
  await i18n.init({
    lng,
    resources: { "en-US": { hosts: en }, "es-MX": { hosts: es } },
    interpolation: { escapeValue: false },
  });
  return render(
    <I18nextProvider i18n={i18n}>
      <PoolHostPolicyView policy={{ ...base, ...policy }} lang="en-US" ownerName="Ana" />
    </I18nextProvider>,
  );
}

it("an empty pool names its next step for the owner and for a member", async () => {
  await show({ viewer: "owner", hosts: 0, allowForeignBuilds: null });
  expect(screen.getByText(en.hostPolicy.noHostsOwner)).toBeTruthy();
  cleanup();
  await show({ hosts: 0 });
  expect(screen.getByText(en.hostPolicy.noHostsMember.replace("{{owner}}", "Ana"))).toBeTruthy();
});

it("an open pool tells a member to add a template of their own, with no host steps", async () => {
  const { container } = await show({});
  expect(screen.getByText(en.hostPolicy.member.images.all)).toBeTruthy();
  expect(screen.getByText(en.hostPolicy.readyMember)).toBeTruthy();
  expect(container.querySelector("[data-host-policy-steps]")).toBeNull();
  // The guide link is always there.
  expect(screen.getByRole("link", { name: en.hostPolicy.guide }).getAttribute("href")).toContain(
    "guide/pools.md#what-a-pools-hosts-allow-other-accounts",
  );
});

it("some hosts: a member can start, and is told how to get the rest", async () => {
  const { container } = await show({ images: "some", builds: "none", openEgress: "some" });
  expect(screen.getByText(en.hostPolicy.member.images.some)).toBeTruthy();
  expect(screen.getByText(en.hostPolicy.member.builds.none)).toBeTruthy();
  expect(screen.getByText(en.hostPolicy.member.openEgress.some)).toBeTruthy();
  expect(screen.getByText(en.hostPolicy.readyMember)).toBeTruthy();
  const steps = container.querySelectorAll("[data-host-policy-step]");
  expect([...steps].map((step) => step.getAttribute("data-host-policy-step"))).toEqual([
    "images",
    "builds",
  ]);
});

it("a member whose own builds stay home is sent to Settings › Images & builds", async () => {
  await show({ allowForeignBuilds: false });
  expect(screen.getByText(en.hostPolicy.foreignBuildsOff)).toBeTruthy();
  expect(
    screen.getByRole("link", { name: en.hostPolicy.openImageSettings }).getAttribute("href"),
  ).toBe("/$lang/settings/images");
});

it("a member's own hosts still run its work when the others refuse", async () => {
  await show({ ownHosts: 1, images: "none", builds: "none" });
  expect(screen.getByText(en.hostPolicy.ownHosts_one)).toBeTruthy();
  expect(screen.getByText(en.hostPolicy.readyMember)).toBeTruthy();
});

it("the owner sees every refused setting with its host command", async () => {
  const { container } = await show({
    viewer: "owner",
    images: "all",
    builds: "all",
    openEgress: "none",
    guestSudo: "none",
    allowForeignBuilds: null,
  });
  expect(screen.getByText(en.hostPolicy.readyOwner)).toBeTruthy();
  expect(screen.getByText(en.hostPolicy.owner.guestSudo.none)).toBeTruthy();
  expect(container.textContent).toContain("wssp host config set-open-egress-for-others on");
  expect(container.textContent).toContain("wssp host config set-allow-guest-sudo-for-others on");
  // Neither image nor build settings changed, so no restart is asked for.
  expect(screen.queryByText(en.hostPolicy.restartStep)).toBeNull();
});

// A notice that says work is refused keeps the reader's next step in the
// open; only the commands fold, under a label true for that viewer.
it.each(
  (["owner", "member"] as const).flatMap((viewer) =>
    (["blocked", "partly restricted"] as const).flatMap((state) =>
      (
        [
          ["en-US", en],
          ["es-MX", es],
        ] as const
      ).map(([lng, bundle]) => [viewer, state, lng, bundle] as const),
    ),
  ),
)("%s, %s (%s): next step on Layer 1, commands folded", async (viewer, state, lng, bundle) => {
  const { container } = await show(
    {
      viewer,
      allowForeignBuilds: viewer === "owner" ? null : true,
      ...(state === "blocked"
        ? { images: "none", builds: "none", openEgress: "none", guestSudo: "none" }
        : { images: "some", builds: "some", openEgress: "some", guestSudo: "some" }),
    },
    lng,
  );
  const next = container.querySelector<HTMLElement>("[data-host-policy-next]")!;
  expect(next.textContent).toBe(
    viewer === "owner"
      ? bundle.hostPolicy.nextOwner
      : bundle.hostPolicy.nextMember.replace("{{owner}}", "Ana"),
  );
  expect(next.closest("details")).toBeNull();
  // The refusals themselves stay visible too.
  for (const item of container.querySelectorAll("[data-host-policy]"))
    expect(item.closest("details")).toBeNull();
  const steps = container.querySelector<HTMLElement>("[data-host-policy-steps]")!;
  const details = steps.closest("details")!;
  expect(details.open).toBe(false);
  expect(steps.textContent).toContain("wssp host config set-accept-foreign-builds on");
  expect(steps.textContent).toContain(bundle.hostPolicy.restartStep);
  expect(steps.textContent).not.toContain(next.textContent);
  const summary = details.querySelector("summary")?.textContent ?? "";
  expect(summary).toBe(
    viewer === "owner" ? bundle.hostPolicy.howToEnable : bundle.hostPolicy.howToEnableMember,
  );
  // A member's summary never calls the owner's hosts "your hosts".
  if (viewer === "member") expect(summary).not.toMatch(/your hosts|tus hosts/i);
  // A member is told only what blocks its own work (one command); the owner all three.
  expect(distinctCopyButtonNames(steps, lng === "en-US" ? "Copy" : "Copiar")).toHaveLength(
    viewer === "owner" ? 3 : 1,
  );
});

it("a failed background refetch keeps the policy already shown, with a retry (Codex r2)", async () => {
  const i18n = createInstance();
  await i18n.init({ lng: "en-US", resources: { "en-US": { hosts: en } } });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <I18nextProvider i18n={i18n}>
        <PoolHostPolicyNotice poolId="pool-1" lang="en-US" ownerName="Ana" />
      </I18nextProvider>
    </QueryClientProvider>,
  );
  expect(await screen.findByText(en.hostPolicy.member.images.none)).toBeTruthy();
  policyRead.fail = true;
  await act(async () => {
    await client.refetchQueries({ queryKey: ["sandboxPools", "hostPolicy"] });
  });
  expect(policyRead.calls).toBe(2);
  expect(await screen.findByText(en.hostPolicy.failed, { exact: false })).toBeTruthy();
  expect(screen.getByText(en.hostPolicy.member.images.none)).toBeTruthy();
});

it("no pool chosen renders nothing and reads nothing", async () => {
  const i18n = createInstance();
  await i18n.init({ lng: "en-US", resources: { "en-US": { hosts: en } } });
  const client = new QueryClient();
  const before = policyRead.calls;
  const { container } = render(
    <QueryClientProvider client={client}>
      <I18nextProvider i18n={i18n}>
        <PoolHostPolicyNotice poolId="" lang="en-US" />
      </I18nextProvider>
    </QueryClientProvider>,
  );
  expect(container.textContent).toBe("");
  expect(policyRead.calls).toBe(before);
});

it("a host owner's fix at the node shows up without a reload (Codex r3)", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  try {
    policyRead.fail = false;
    policyRead.answer = null;
    const i18n = createInstance();
    await i18n.init({ lng: "en-US", resources: { "en-US": { hosts: en } } });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <I18nextProvider i18n={i18n}>
          <PoolHostPolicyNotice poolId="pool-2" lang="en-US" ownerName="Ana" />
        </I18nextProvider>
      </QueryClientProvider>,
    );
    expect(await screen.findByText(en.hostPolicy.member.builds.none)).toBeTruthy();
    // The owner allows builds and images at the host and restarts it.
    policyRead.answer = { ...base };
    await act(async () => {
      await vi.advanceTimersByTimeAsync(POOL_HOST_POLICY_REFRESH_MS + 1_000);
    });
    expect(await screen.findByText(en.hostPolicy.member.builds.all)).toBeTruthy();
    expect(screen.queryByText(en.hostPolicy.member.builds.none)).toBeNull();
  } finally {
    policyRead.answer = null;
    vi.useRealTimers();
  }
});

it("the owner's own refusing hosts never make the pool look ready for invitees (Codex r3)", async () => {
  await show({
    viewer: "owner",
    hosts: 2,
    ownHosts: 2,
    images: "none",
    builds: "none",
    allowForeignBuilds: null,
  });
  expect(screen.getByText(en.hostPolicy.owner.images.none)).toBeTruthy();
  expect(screen.queryByText(en.hostPolicy.readyOwner)).toBeNull();
});
