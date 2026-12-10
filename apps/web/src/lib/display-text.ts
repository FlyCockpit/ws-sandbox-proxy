import { displayTextProblem } from "@wssp/config/display-text";
import type { TFunction } from "i18next";
import type { z } from "zod";

/**
 * The dashboard copy of the shared display-text rule (`@wssp/config/display-text`):
 * a name, label or title must not contain line breaks, control characters or
 * text-direction controls. Use it as `.superRefine(displayTextCheck(t))` before
 * any `.trim()` on every form field that writes a stored name, so the field
 * shows the same rule the server enforces, translated, naming the character.
 */
export function displayTextCheck(t: TFunction) {
  return (value: string, ctx: z.RefinementCtx) => {
    const message = displayTextError(t, value);
    if (message) ctx.addIssue({ code: "custom", message });
  };
}

/**
 * The same rule for forms that validate with draft-problem lists instead of a
 * zod field schema: the translated message naming the refused character, or
 * `null` when `value` is display text.
 */
export function displayTextError(t: TFunction, value: string): string | null {
  const codePoint = displayTextProblem(value);
  return codePoint ? t("validation:displayText", { codePoint }) : null;
}
