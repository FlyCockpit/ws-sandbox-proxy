// @vitest-environment jsdom

import { cleanup, render } from "@testing-library/react";
import enCommon from "@wssp/locales/src/en-US/common.json";
import { createInstance } from "i18next";
import { I18nextProvider } from "react-i18next";
import { afterEach, describe, expect, it } from "vitest";
import { AdvancedDetails } from "./advanced-details";

afterEach(() => cleanup());

async function renderNested() {
  const i18n = createInstance();
  await i18n.init({
    lng: "en-US",
    ns: ["common"],
    defaultNS: "common",
    resources: { "en-US": { common: enCommon } },
    interpolation: { escapeValue: false },
    react: { useSuspense: false },
  });
  return render(
    <I18nextProvider i18n={i18n}>
      <AdvancedDetails summary="Outer" preview="outer-preview">
        <AdvancedDetails summary="Inner" preview="abc">
          <p>Inner body</p>
        </AdvancedDetails>
      </AdvancedDetails>
    </I18nextProvider>,
  );
}

describe("AdvancedDetails", () => {
  it("scopes open-state chevron rotation and preview hiding to direct-child summary without group/details", async () => {
    const { container } = await renderNested();
    const details = [...container.querySelectorAll<HTMLDetailsElement>("[data-advanced-details]")];
    expect(details).toHaveLength(2);
    const [outer, inner] = details;
    outer!.open = true;
    expect(outer!.open).toBe(true);
    expect(inner!.open).toBe(false);

    for (const element of [outer!, inner!]) {
      expect(element.className).toContain(
        "[&[open]>summary>[data-advanced-details-chevron]]:rotate-90",
      );
      expect(element.className).toContain(
        "[&[open]>summary_[data-advanced-details-preview]]:hidden",
      );
      expect(element.className).not.toContain("group/details");
    }

    const chevrons = [...container.querySelectorAll<SVGElement>("[data-advanced-details-chevron]")];
    expect(chevrons).toHaveLength(2);
    for (const chevron of chevrons) {
      const cls = chevron.getAttribute("class") ?? "";
      expect(cls).toContain("motion-reduce:transition-none");
      expect(cls).not.toContain("group-open/details:");
    }

    const previews = [
      ...container.querySelectorAll<HTMLElement>("[data-advanced-details-preview]"),
    ];
    expect(previews).toHaveLength(2);
    expect(previews[1]?.textContent).toBe("abc");
    for (const preview of previews) {
      expect(preview.className).not.toContain("group-open/details:");
    }
    expect(container.innerHTML).not.toContain("group/details");
    expect(container.innerHTML).not.toContain("group-open/details:");
  });
});
