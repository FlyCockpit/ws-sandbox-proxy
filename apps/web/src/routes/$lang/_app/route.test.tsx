// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

/**
 * The `_app` shell renders TanStack devtools in development only, and — since
 * they moved off plain `import.meta.env.DEV` — only when the developer opted
 * in with VITE_DEVTOOLS=1 (apps/web/.env.local). The devtools packages must
 * stay out of the client module graph in every other build.
 *
 * This file is colocated with route.tsx WITHOUT the `-` ignore prefix, so it
 * also exercises `router.routeFileIgnorePattern` in vite.config.ts: the route
 * generator must keep treating `*.test.*` files as non-routes (a sibling
 * `route.tsx` already exists here, and a stray duplicate route id would break
 * the build).
 */
const fx = vi.hoisted(() => ({
  mobileKeyboardOpen: false,
}));

vi.mock("@tanstack/react-router", async (importOriginal) => ({
  // The TanStack vite transform rewrites route files to import this from the
  // router package, so the real one must stay available (see -reset-password.test.tsx).
  lazyRouteComponent: (await importOriginal<typeof import("@tanstack/react-router")>())
    .lazyRouteComponent,
  // Mirrors the plugin-injected shape closely enough for this component tree:
  // route.tsx only reads back `options` (the test renders the component from it).
  createFileRoute: () => (options: Record<string, unknown>) => ({ options }),
  Outlet: () => <div data-testid="outlet" />,
}));
vi.mock("@tanstack/react-router-devtools", () => ({
  TanStackRouterDevtools: () => <div data-testid="router-devtools" />,
}));
vi.mock("@tanstack/react-query-devtools", () => ({
  ReactQueryDevtools: () => <div data-testid="query-devtools" />,
}));
vi.mock("@/components/app-shell", () => ({
  AppShellFrame: ({ children }: { children?: React.ReactNode }) => (
    <div data-testid="app-frame">{children}</div>
  ),
  AppShellPending: () => <div data-testid="app-pending" />,
}));
vi.mock("@/components/bottom-nav", () => ({ default: () => <nav data-testid="bottom-nav" /> }));
vi.mock("@/components/header", () => ({ default: () => <header data-testid="header" /> }));
vi.mock("@/components/offline-banner", () => ({
  OfflineBanner: () => <div data-testid="offline" />,
}));
vi.mock("@/hooks/use-document-lang", () => ({ useDocumentLang: () => undefined }));
vi.mock("@/hooks/use-user-locale-sync", () => ({ useUserLocaleSync: () => undefined }));
vi.mock("@/hooks/use-mobile-keyboard", () => ({
  useMobileKeyboard: () => fx.mobileKeyboardOpen,
}));

const { Route } = await import("./route");
const Shell = Route.options.component as (() => ReactNode) & { preload?: () => Promise<void> };
await Shell.preload?.();

beforeEach(() => {
  fx.mobileKeyboardOpen = false;
});
afterEach(() => {
  cleanup();
  vi.unstubAllEnvs();
});

describe("_app shell devtools gating", () => {
  it("opted-in dev build renders the shell with both devtools panels", () => {
    vi.stubEnv("DEV", true);
    vi.stubEnv("VITE_DEVTOOLS", "1");

    render(<Shell />);

    expect(screen.getByTestId("app-frame")).toBeTruthy();
    expect(screen.getByTestId("router-devtools")).toBeTruthy();
    expect(screen.getByTestId("query-devtools")).toBeTruthy();
  });

  it("dev build without the opt-in env renders the shell without devtools", () => {
    vi.stubEnv("DEV", true);
    // VITE_DEVTOOLS deliberately unset — the default developer experience.

    render(<Shell />);

    expect(screen.getByTestId("app-frame")).toBeTruthy();
    expect(screen.queryByTestId("router-devtools")).toBeNull();
    expect(screen.queryByTestId("query-devtools")).toBeNull();
  });

  it("a VITE_DEVTOOLS opt-in never leaks devtools into a production build", () => {
    vi.stubEnv("DEV", false);
    vi.stubEnv("VITE_DEVTOOLS", "1");

    render(<Shell />);

    expect(screen.getByTestId("app-frame")).toBeTruthy();
    expect(screen.queryByTestId("router-devtools")).toBeNull();
    expect(screen.queryByTestId("query-devtools")).toBeNull();
  });
});
