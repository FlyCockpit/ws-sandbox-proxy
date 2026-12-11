// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import { OneTimeSecretPanel } from "./credential-parts";

vi.mock("react-i18next", async (importOriginal) => ({
  ...(await importOriginal<typeof import("react-i18next")>()),
  useTranslation: () => ({ t: (key: string) => key }),
}));

afterEach(cleanup);

it("masks an issued value, copies it verbatim, and lets the user show and hide it", async () => {
  const user = userEvent.setup();
  const secret = "TEST-CODE-1\nTEST-CODE-2";
  const { container } = render(<OneTimeSecretPanel label="Backup codes" secret={secret} />);
  const value = container.querySelector("[data-secret-value]");
  const masked = () => {
    expect(value?.textContent).toMatch(/^•+$/);
    expect(container.innerHTML).not.toContain("TEST-CODE-1");
    expect(container.innerHTML).not.toContain("TEST-CODE-2");
  };

  masked();
  await user.click(screen.getByRole("button", { name: "credentials:reveal.copy" }));
  expect(await navigator.clipboard.readText()).toBe(secret);
  masked();

  await user.click(screen.getByRole("button", { name: "credentials:reveal.show" }));
  expect(value?.textContent).toBe(secret);

  await user.click(screen.getByRole("button", { name: "credentials:reveal.hide" }));
  masked();
});
