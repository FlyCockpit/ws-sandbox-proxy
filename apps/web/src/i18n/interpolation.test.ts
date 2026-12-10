import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import enCommon from "@wssp/locales/src/en-US/common.json";
import enSandboxes from "@wssp/locales/src/en-US/sandboxes.json";
import esCommon from "@wssp/locales/src/es-MX/common.json";
import esSandboxes from "@wssp/locales/src/es-MX/sandboxes.json";
import { FSI, PDI } from "@wssp/ui/lib/bidi";
import { createInstance } from "i18next";
import { describe, expect, it } from "vitest";

import i18n, { createRequestI18n, ensureI18nInitialized } from "./index";
import {
  ALL_LOCALES_LTR,
  I18N_INTERPOLATION,
  isolateDisplayList,
  isolateDisplayText,
  isolateInterpolatedValue,
} from "./interpolation";
import { translateOrRaw, translateText } from "./translate-text";

const RLO = "\u202e";
const RLI = "\u2067";
const LRI = "\u2066";

/** Depth of open isolates after `text`, or -1 if a PDI closes more than was opened. */
function isolateDepth(text: string): number {
  let depth = 0;
  for (const char of text) {
    if (char === LRI || char === RLI || char === FSI) depth += 1;
    else if (char === PDI) {
      if (depth === 0) return -1;
      depth -= 1;
    }
  }
  return depth;
}

async function appI18n(lng: "en-US" | "es-MX") {
  const instance = createInstance();
  await instance.init({
    lng,
    fallbackLng: "en-US",
    defaultNS: "common",
    resources: {
      "en-US": { common: enCommon, sandboxes: enSandboxes },
      "es-MX": { common: esCommon, sandboxes: esSandboxes },
    },
    interpolation: I18N_INTERPOLATION,
  });
  return instance;
}

const HOSTILE = [
  `${RLO}txt.exe`,
  `${PDI}${RLO}evil`,
  `${RLI}unclosed`,
  `${LRI}a${PDI}${PDI}${RLO}b`,
  "שלום-1",
];

describe("every app i18next instance isolates interpolated values", () => {
  it("the browser singleton and the per-request SSR instance use the shared options", () => {
    for (const instance of [i18n, createRequestI18n()]) {
      expect(instance.options.interpolation?.escapeValue).toBe(true);
      expect(instance.options.interpolation?.useRawValueToEscape).toBe(true);
      expect(instance.options.interpolation?.escape).toBe(isolateInterpolatedValue);
    }
  });

  it("the browser singleton's and the SSR instance's t() wrap a hostile value", async () => {
    await ensureI18nInitialized();
    for (const instance of [i18n, createRequestI18n()]) {
      const out = instance.t("sandboxes:stop.title", { lng: "en-US", name: `${RLO}box` });
      expect(out).toBe(`Stop ${FSI}${RLO}box${PDI}?`);
    }
  });
});

describe.each(["en-US", "es-MX"] as const)("interpolation in %s", (lng) => {
  it.each(HOSTILE)("keeps %j inside one balanced isolate", async (name) => {
    const instance = await appI18n(lng);
    const out = instance.t("sandboxes:stop.title", { name });
    const plain = instance.t("sandboxes:stop.title", { name: "NAME" });
    const isolated = isolateDisplayText(name);
    expect(isolated.startsWith(FSI) && isolated.endsWith(PDI)).toBe(true);
    // The translated sentence around the value is unchanged.
    expect(out).toBe(plain.replace("NAME", isolated));
    // The whole sentence is balanced: nothing in the value leaks past it.
    expect(isolateDepth(out)).toBe(0);
  });

  it("leaves values with nothing bidi-active, and numbers, byte-identical", async () => {
    const instance = await appI18n(lng);
    for (const name of ["quiet-otter", "producci\u00f3n", "Jos\u00e9 \u00b7 dev"]) {
      const out = instance.t("sandboxes:stop.title", { name });
      expect(out).toBe(instance.t("sandboxes:stop.title", { name: "NAME" }).replace("NAME", name));
    }
    expect(isolateInterpolatedValue(42)).toBe("42");
    expect(isolateInterpolatedValue(undefined)).toBe("");
    // A number is never wrapped, so "Account 2"-style labels stay typeable.
    expect(instance.t("sandboxes:stop.title", { name: 7 })).not.toMatch(/[\u2066-\u2069]/);
  });

  it("isolateDisplayList isolates each item, so one item cannot reorder the next", () => {
    const out = isolateDisplayList(["a", `${RLO}b`, `${RLI}c`], ", ");
    expect(out).toBe(`a, ${FSI}${RLO}b${PDI}, ${FSI}${RLI}c${PDI}${PDI}`);
    // Every separator sits outside every isolate.
    for (const match of out.matchAll(/, /g)) {
      expect(isolateDepth(out.slice(0, match.index))).toBe(0);
    }
  });

  it("isolates each item of an array value", () => {
    expect(isolateInterpolatedValue(["a", `${RLO}b`])).toBe(`a,${FSI}${RLO}b${PDI}`);
  });

  it("translateOrRaw isolates an untranslated raw value instead of parsing it", async () => {
    const instance = await appI18n(lng);
    const t = instance.t.bind(instance);
    expect(translateOrRaw(t, "sandboxes:stop.confirm", "x")).toBe(t("sandboxes:stop.confirm"));
    expect(translateOrRaw(t, "sandboxes:no.such.key", `{{name}}${RLO}`)).toBe(
      `${FSI}{{name}}${RLO}${PDI}`,
    );
    expect(translateOrRaw(t, "sandboxes:no.such.key", "NEW_PHASE")).toBe("NEW_PHASE");
  });

  it("translateText isolates the values it substitutes after t()", async () => {
    const instance = await appI18n(lng);
    const t = instance.t.bind(instance);
    for (const name of HOSTILE) {
      const out = translateText(t, "sandboxes:stop.title", { name });
      const plain = translateText(t, "sandboxes:stop.title", { name: "NAME" });
      expect(out).toBe(plain.replace("NAME", isolateDisplayText(name)));
      expect(out).not.toMatch(/[\ue000\ue001]/);
      expect(isolateDepth(out)).toBe(0);
    }
    // ASCII stays clean, and no marker isolate is left behind.
    expect(translateText(t, "sandboxes:stop.title", { name: "box" })).not.toMatch(
      /[\u2066-\u2069]/,
    );
  });
});

describe("the chokepoint has no bypass", () => {
  it("only LTR locales are supported, so the ASCII exemption applies", () => {
    // Adding an RTL locale flips ALL_LOCALES_LTR and isolates every value.
    expect(ALL_LOCALES_LTR).toBe(true);
  });

  it("no app source turns escaping off (escapeValue: false) for a t() call or instance", () => {
    const root = fileURLToPath(new URL("../", import.meta.url));
    const offenders: string[] = [];
    const walk = (dir: string) => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const path = `${dir}${entry.name}`;
        if (entry.isDirectory()) {
          // src/test holds test harnesses with their own instances.
          if (path !== `${root}test`) walk(`${path}/`);
        } else if (
          /\.(ts|tsx)$/.test(entry.name) &&
          !/\.(test|browser)\.tsx?$/.test(entry.name) &&
          /escapeValue\s*:\s*false/.test(readFileSync(path, "utf8"))
        ) {
          offenders.push(path.slice(root.length));
        }
      }
    };
    walk(root);
    expect(offenders).toEqual([]);
  });

  it("no app source passes a raw value as a t() defaultValue (use translateOrRaw)", () => {
    const root = fileURLToPath(new URL("../", import.meta.url));
    const offenders: string[] = [];
    const walk = (dir: string) => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const path = `${dir}${entry.name}`;
        if (entry.isDirectory()) {
          if (path !== `${root}test`) walk(`${path}/`);
        } else if (/\.(ts|tsx)$/.test(entry.name) && !/\.(test|browser)\.tsx?$/.test(entry.name)) {
          // A defaultValue is a translation template: only another translation
          // (or translateOrRaw's own sentinel) may be one.
          // Also the shorthand `{ defaultValue }` (an object-literal key, no value).
          const source = readFileSync(path, "utf8");
          for (const match of source.matchAll(
            /\bdefaultValue\s*:\s*([^,}\n]+)|[{,]\s*defaultValue\s*[,}]/g,
          )) {
            const value = match[1];
            if (value === undefined || !/^(t\(|MISSING\b)/.test(value))
              offenders.push(`${path.slice(root.length)}: ${match[0]}`);
          }
        }
      }
    };
    walk(root);
    expect(offenders).toEqual([]);
  });

  it("no locale string uses the unescaped {{- value}} form", () => {
    const root = fileURLToPath(new URL("../../../../packages/locales/src/", import.meta.url));
    const offenders: string[] = [];
    const walk = (value: unknown, where: string) => {
      if (typeof value === "string") {
        if (/\{\{\s*-/.test(value)) offenders.push(where);
      } else if (value && typeof value === "object") {
        for (const [key, child] of Object.entries(value)) walk(child, `${where}.${key}`);
      }
    };
    let files = 0;
    for (const locale of readdirSync(root, { withFileTypes: true })) {
      if (!locale.isDirectory()) continue;
      for (const file of readdirSync(`${root}${locale.name}`)) {
        if (!file.endsWith(".json")) continue;
        files += 1;
        walk(
          JSON.parse(readFileSync(`${root}${locale.name}/${file}`, "utf8")),
          `${locale.name}/${file}`,
        );
      }
    }
    expect(files).toBeGreaterThan(10);
    expect(offenders).toEqual([]);
  });
});
