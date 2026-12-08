import { describe, expect, it, vi } from "vitest";

vi.mock("@tanstack/react-router", () => ({
  createFileRoute: () => (options: unknown) => ({ options }),
  redirect: (options: unknown) => options,
}));

import { Route as detail } from "./logins/$loginId";
import { Route as index } from "./logins/index";
import { Route as session } from "./logins/sessions/$sessionId";

describe("old tool sign-in links", () => {
  it.each([
    [index, "/$lang/settings/tool-sign-ins", { lang: "es-MX" }],
    [detail, "/$lang/settings/tool-sign-ins/$loginId", { lang: "es-MX", loginId: "login1" }],
    [
      session,
      "/$lang/settings/tool-sign-ins/sessions/$sessionId",
      { lang: "es-MX", sessionId: "session1" },
    ],
  ])("redirects preserving the location", (route, to, params) => {
    const beforeLoad = route.options.beforeLoad;
    expect(beforeLoad).toBeDefined();
    try {
      beforeLoad?.({ params, location: { search: { page: 2 }, hash: "details" } } as never);
      throw new Error("Expected redirect");
    } catch (error) {
      expect(error).toEqual({ to, params, search: { page: 2 }, hash: "details", replace: true });
    }
  });
});
