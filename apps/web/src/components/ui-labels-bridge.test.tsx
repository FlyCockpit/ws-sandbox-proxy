import enCommon from "@wssp/locales/src/en-US/common.json";
import esCommon from "@wssp/locales/src/es-MX/common.json";
import { DEFAULT_TOAST_LABELS, useUiLabels } from "@wssp/ui/components/ui-labels";
import { createInstance } from "i18next";
import { renderToStaticMarkup } from "react-dom/server";
import { I18nextProvider } from "react-i18next";
import { describe, expect, it } from "vitest";
import { UiLabelsBridge } from "./ui-labels-bridge";

function LabelsProbe({ sink }: { sink: { labels?: ReturnType<typeof useUiLabels> } }) {
  sink.labels = useUiLabels();
  return null;
}

describe("UiLabelsBridge", () => {
  it.each([
    ["en-US", enCommon.actions.close, enCommon.toast],
    ["es-MX", esCommon.actions.close, esCommon.toast],
  ] as const)(
    "supplies localized close and toast status titles for %s",
    async (language, expectedClose, expectedToast) => {
      const i18n = createInstance();
      await i18n.init({
        lng: language,
        resources: { "en-US": { common: enCommon }, "es-MX": { common: esCommon } },
        defaultNS: "common",
        interpolation: { escapeValue: false },
        react: { useSuspense: false },
      });
      const sink: { labels?: ReturnType<typeof useUiLabels> } = {};
      renderToStaticMarkup(
        <I18nextProvider i18n={i18n}>
          <UiLabelsBridge>
            <LabelsProbe sink={sink} />
          </UiLabelsBridge>
        </I18nextProvider>,
      );
      expect(sink.labels).toEqual({
        close: expectedClose,
        toast: expectedToast,
      });
    },
  );

  it("keeps English defaults for UI consumers without a translation provider", () => {
    const sink: { labels?: ReturnType<typeof useUiLabels> } = {};
    renderToStaticMarkup(<LabelsProbe sink={sink} />);
    expect(sink.labels).toEqual({
      close: "Close",
      toast: DEFAULT_TOAST_LABELS,
    });
  });
});
