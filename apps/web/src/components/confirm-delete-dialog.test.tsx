// @vitest-environment jsdom
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import common from "@wssp/locales/src/en-US/common.json";
import { createInstance } from "i18next";
import { useState } from "react";
import { I18nextProvider } from "react-i18next";
import { afterEach, expect, it, vi } from "vitest";
import { ConfirmDeleteDialog } from "./confirm-delete-dialog";

afterEach(cleanup);

/** A caller that closes the dialog itself (as a mutation's onError may). */
function Harness({
  onConfirm,
  error,
  pending = false,
}: {
  onConfirm: (typed: string) => void;
  error?: string;
  pending?: boolean;
}) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button type="button" onClick={() => setOpen(true)}>
        open it
      </button>
      {/* Outside the modal: closes it without onOpenChange or a submit. */}
      <button type="button" data-close-it="" onClick={() => setOpen(false)} hidden />
      <ConfirmDeleteDialog
        open={open}
        onOpenChange={setOpen}
        isPending={pending}
        title="Delete thing"
        description="Gone for good."
        confirmToken="my-thing"
        typePrompt="Type my-thing to confirm"
        error={error}
        onConfirm={(typed) => {
          onConfirm(typed);
          // The caller closes it programmatically, never through onOpenChange.
          if (!error) setOpen(false);
        }}
      />
    </>
  );
}

async function mount(props: { error?: string; pending?: boolean } = {}) {
  const i18n = createInstance();
  await i18n.init({ lng: "en-US", resources: { "en-US": { common } } });
  const onConfirm = vi.fn();
  const tree = (next: { error?: string; pending?: boolean }) => (
    <I18nextProvider i18n={i18n}>
      <Harness onConfirm={onConfirm} error={next.error} pending={next.pending} />
    </I18nextProvider>
  );
  const view = render(tree(props));
  return {
    onConfirm,
    user: userEvent.setup(),
    rerender: (next: { error?: string; pending?: boolean }) => view.rerender(tree(next)),
  };
}

const confirmButton = () =>
  screen.getByRole("button", { name: common.actions.delete }) as HTMLButtonElement;
const input = () => screen.getByLabelText("Type my-thing to confirm") as HTMLInputElement;

it("starts empty every time it opens, even after the caller closed it itself", async () => {
  const { onConfirm, user } = await mount();
  await user.click(screen.getByRole("button", { name: "open it" }));
  await user.type(input(), "my-thing");
  expect(confirmButton().disabled).toBe(false);
  await user.click(confirmButton());
  expect(onConfirm).toHaveBeenCalledWith("my-thing");
  await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
  await user.click(screen.getByRole("button", { name: "open it" }));
  expect(input().value).toBe("");
  expect(confirmButton().disabled).toBe(true);
});

it("shows a refusal inside the open dialog and needs the token typed again", async () => {
  const { onConfirm, user } = await mount({ error: "Still in use." });
  await user.click(screen.getByRole("button", { name: "open it" }));
  const dialog = screen.getByRole("alertdialog");
  expect(screen.getByRole("alert").textContent).toBe("Still in use.");
  expect(dialog.contains(screen.getByRole("alert"))).toBe(true);
  await user.type(input(), "my-thing");
  await user.click(confirmButton());
  expect(onConfirm).toHaveBeenCalledTimes(1);
  // Still open, cleared, confirm disabled: a second click cannot repeat it.
  expect(screen.getByRole("alertdialog")).toBe(dialog);
  expect(input().value).toBe("");
  expect(confirmButton().disabled).toBe(true);
  // Escape closes it; reopening starts empty.
  await user.keyboard("{Escape}");
  await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
  await user.click(screen.getByRole("button", { name: "open it" }));
  expect(input().value).toBe("");
});

it("clears a typed but unsubmitted token when the caller closes the dialog itself", async () => {
  const { onConfirm, user } = await mount();
  await user.click(screen.getByRole("button", { name: "open it" }));
  await user.type(input(), "my-thing");
  expect(confirmButton().disabled).toBe(false);
  // Programmatic close: neither a submit nor onOpenChange.
  document.querySelector<HTMLButtonElement>("[data-close-it]")?.click();
  await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
  await user.click(screen.getByRole("button", { name: "open it" }));
  expect(input().value).toBe("");
  expect(confirmButton().disabled).toBe(true);
  expect(onConfirm).not.toHaveBeenCalled();
});

it("locks the field while an attempt is pending, so a refusal never leaves it armed", async () => {
  const { onConfirm, user, rerender } = await mount({});
  await user.click(screen.getByRole("button", { name: "open it" }));
  await user.type(input(), "my-thing");
  rerender({ error: "Still in use.", pending: true });
  expect(input().disabled).toBe(true);
  await user.type(input(), "my-thing");
  expect(input().value).toBe("my-thing");
  // The caller's refusal arrives while still open: typed text from before the
  // request stays only because no submit happened; a submit clears it.
  rerender({ error: "Still in use.", pending: false });
  await user.click(confirmButton());
  expect(onConfirm).toHaveBeenCalledTimes(1);
  rerender({ error: "Still in use.", pending: true });
  expect(input().value).toBe("");
  expect(input().disabled).toBe(true);
  // Retyping while the request is in flight is refused...
  await user.type(input(), "my-thing");
  expect(input().value).toBe("");
  // Cancel and Escape cannot dismiss it while pending.
  expect(
    (screen.getByRole("button", { name: common.actions.cancel }) as HTMLButtonElement).disabled,
  ).toBe(true);
  await user.keyboard("{Escape}");
  expect(screen.queryByRole("alertdialog")).not.toBeNull();
  // ...so the refusal leaves the field empty and confirm disabled.
  rerender({ error: "Still in use.", pending: false });
  expect(input().value).toBe("");
  expect(confirmButton().disabled).toBe(true);
});
