import { createInstance } from "i18next";
import { expect, it } from "vitest";
import { z } from "zod";
import { displayTextCheck, displayTextError } from "./display-text";

it("reports prohibited code points while allowing ordinary text and ZWJ", async () => {
  const i18n = createInstance();
  await i18n.init({
    lng: "en",
    resources: { en: { validation: { displayText: "{{codePoint}}" } } },
  });
  const schema = z.string().superRefine(displayTextCheck(i18n.t));
  expect(schema.safeParse("a\nb").error?.issues[0]?.message).toBe("U+000A");
  expect(schema.safeParse("a\u202eb").error?.issues[0]?.message).toBe("U+202E");
  expect(schema.safeParse("a\u200db").success).toBe(true);
  expect(schema.safeParse("plain text").success).toBe(true);
  expect(displayTextError(i18n.t, "a\u2028b")).toBe("U+2028");
  expect(displayTextError(i18n.t, "Team\u200cmate")).toBeNull();
});
