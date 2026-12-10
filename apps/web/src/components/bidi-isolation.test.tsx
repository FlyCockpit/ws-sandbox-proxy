// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import enCommon from "@wssp/locales/src/en-US/common.json";
import enSandboxes from "@wssp/locales/src/en-US/sandboxes.json";
import esCommon from "@wssp/locales/src/es-MX/common.json";
import esSandboxes from "@wssp/locales/src/es-MX/sandboxes.json";
import { CopyField } from "@wssp/ui/components/copy-field";
import { balanceBidiControls } from "@wssp/ui/lib/bidi";
import { createInstance } from "i18next";
import { useState } from "react";
import { I18nextProvider, useTranslation } from "react-i18next";
import { afterEach, describe, expect, it, vi } from "vitest";
import { I18N_INTERPOLATION, isolateDisplayText } from "@/i18n/interpolation";
import { ConfirmDeleteDialog } from "./confirm-delete-dialog";
import { PageHeader } from "./page-shell";
import { ResourceIdentity } from "./resource-identity";

/**
 * Owner-entered names with direction controls render as their own isolates,
 * so they cannot reorder the UI text around them (invariants I1-I3 in the
 * bidiweb lane). Each case uses the app's real interpolation config.
 */

const RLO = "\u202e";
const LRI = "\u2066";
const PDI = "\u2069";
const FSI = "\u2068";

afterEach(cleanup);

async function appI18n(lng: "en-US" | "es-MX") {
  const i18n = createInstance();
  await i18n.init({
    lng,
    fallbackLng: "en-US",
    defaultNS: "common",
    resources: {
      "en-US": { common: enCommon, sandboxes: enSandboxes },
      "es-MX": { common: esCommon, sandboxes: esSandboxes },
    },
    interpolation: I18N_INTERPOLATION,
  });
  return i18n;
}

/** A delete dialog whose prompt names the token through t(), as the app's do. */
function PromptedDelete({
  token,
  onConfirm,
}: {
  token: string;
  onConfirm: (typed: string) => void;
}) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(true);
  return (
    <ConfirmDeleteDialog
      open={open}
      onOpenChange={setOpen}
      title="Delete"
      description="Gone."
      confirmToken={token}
      typePrompt={t("sandboxes:destroy.prompt", { name: token })}
      copyAriaLabel="Copy name"
      onConfirm={onConfirm}
    />
  );
}

const bdis = (root: ParentNode) =>
  Array.from(root.querySelectorAll<HTMLElement>("bdi")).map((el) => ({
    dir: el.getAttribute("dir"),
    text: el.textContent,
  }));

describe.each(["en-US", "es-MX"] as const)("bidi isolation in %s", (lng) => {
  it("ResourceIdentity isolates the label and the slug separately", async () => {
    const label = `${RLO}evil`;
    const slug = `${LRI}dev${PDI}${PDI}east`;
    const { container } = render(
      <I18nextProvider i18n={await appI18n(lng)}>
        <ResourceIdentity label={label} slug={slug} />
      </I18nextProvider>,
    );
    expect(bdis(container)).toEqual([
      { dir: "auto", text: label },
      // The stray second PDI is dropped: it could otherwise close the bdi.
      { dir: "auto", text: `${LRI}dev${PDI}east` },
    ]);
    // The parentheses stay outside both isolates.
    expect(container.textContent).toBe(`${label} (${LRI}dev${PDI}east)`);
  });

  it("PageHeader isolates a resource-name title", () => {
    render(<PageHeader title={`${RLO}gpj.exe`} />);
    const heading = screen.getByRole("heading", { level: 1 });
    expect(bdis(heading)).toEqual([{ dir: "auto", text: `${RLO}gpj.exe` }]);
  });

  it("CopyField shows the value in its own auto-direction block but copies the raw one", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    const value = `${PDI}${RLO}gpj.exe`;
    const { container } = render(<CopyField value={value} copyLabel="Copy name" />);
    const shown = container.querySelector('[data-slot="copy-field-value"]');
    expect(shown?.getAttribute("dir")).toBe("auto");
    expect(shown?.textContent).toBe(`${RLO}gpj.exe`);
    fireEvent.click(screen.getByRole("button", { name: "Copy name" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(value));
  });

  it.each([
    ["an RLO name", `${RLO}box`],
    ["an LRI name", `${LRI}box`],
    ["a Hebrew name", "\u05e9\u05dc\u05d5\u05dd-1"],
    ["an accented name", "producci\u00f3n"],
  ])(
    "ConfirmDeleteDialog with %s: the raw token confirms and is submitted",
    async (_case, token) => {
      const i18n = await appI18n(lng);
      const onConfirm = vi.fn();
      render(
        <I18nextProvider i18n={i18n}>
          <PromptedDelete token={token} onConfirm={onConfirm} />
        </I18nextProvider>,
      );
      const prompt = i18n.t("sandboxes:destroy.prompt", { name: token });
      // The prompt shows the token as one isolate inside the translated sentence
      // (unchanged when nothing in it is bidi-active).
      expect(prompt).toContain(isolateDisplayText(token));
      const input = screen.getByLabelText(prompt) as HTMLInputElement;
      expect(input.getAttribute("dir")).toBe("auto");
      const shown = screen.getByRole("alertdialog").querySelector('[data-slot="copy-field-value"]');
      expect(shown?.getAttribute("dir")).toBe("auto");
      expect(shown?.textContent).toBe(balanceBidiControls(token));
      const deleteLabel = (lng === "es-MX" ? esCommon : enCommon).actions.delete;
      const confirm = () => screen.getByRole("button", { name: deleteLabel }) as HTMLButtonElement;

      // userEvent.setup() installs its own clipboard: spy on that one, after it.
      const user = userEvent.setup();
      // The copy button puts the raw token on the clipboard.
      const writeText = vi.spyOn(navigator.clipboard, "writeText");
      await user.click(screen.getByRole("button", { name: "Copy name" }));
      await waitFor(() => expect(writeText).toHaveBeenCalledWith(token));
      // A near miss does not confirm.
      fireEvent.change(input, { target: { value: `${token}x` } });
      expect(confirm().disabled).toBe(true);
      // The exact raw token confirms.
      fireEvent.change(input, { target: { value: token } });
      expect(confirm().disabled).toBe(false);
      // So does a copy of the name from the prompt sentence, which carries the
      // display isolate marks (all of them, e.g. the closing PDI of an LRI).
      fireEvent.change(input, { target: { value: isolateDisplayText(token) } });
      expect(confirm().disabled).toBe(false);
      await user.click(confirm());
      // What is submitted is exactly the raw token.
      expect(onConfirm).toHaveBeenCalledWith(token);
    },
  );
});

it("a token that itself contains isolate marks must be typed with them", async () => {
  const i18n = await appI18n("en-US");
  const token = `${FSI}box${PDI}`;
  render(
    <I18nextProvider i18n={i18n}>
      <ConfirmDeleteDialog
        open
        onOpenChange={() => {}}
        title="Delete"
        description="Gone."
        confirmToken={token}
        typePrompt="Type the name"
        onConfirm={() => {}}
      />
    </I18nextProvider>,
  );
  const input = screen.getByLabelText("Type the name") as HTMLInputElement;
  const confirm = screen.getByRole("button", {
    name: enCommon.actions.delete,
  }) as HTMLButtonElement;
  fireEvent.change(input, { target: { value: "box" } });
  expect(confirm.disabled).toBe(true);
  fireEvent.change(input, { target: { value: token } });
  expect(confirm.disabled).toBe(false);
});
