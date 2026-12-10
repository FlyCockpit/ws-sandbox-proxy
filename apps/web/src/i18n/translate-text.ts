import type { TFunction } from "i18next";

import { isolateDisplayText, isolateInterpolatedValue } from "./interpolation";

/** Keep display values opaque, including i18next syntax inside owner-entered labels.
 * i18next can replace an earlier inserted {{slug}} when resolving a later slot.
 * Translate marker values first, then substitute text in a single pass. Use only
 * for plain display strings; rich translations carry values as component children.
 */
const MISSING = "\u0000missing";

/**
 * The translation of a code-defined key (an enum value the server reports),
 * or the raw value when this build has no translation for it (a newer
 * server). Never pass the raw value as `defaultValue`: i18next would treat it
 * as a translation template, skip the escape and parse `{{…}}` in it.
 */
export function translateOrRaw(t: TFunction, key: string, raw: string): string {
  const out = t(key, { defaultValue: MISSING });
  return out === MISSING ? isolateDisplayText(raw) : out;
}

export function translateText(
  t: TFunction,
  key: string,
  values: Record<string, string | number>,
): string {
  const markers = Object.fromEntries(
    Object.keys(values).map((name) => [name, `\uE000${name}\uE001`]),
  );
  return t(key, markers).replace(
    /\u2068?\uE000([^\uE001]+)\uE001\u2069?/g,
    (marker, name: string) =>
      // Same rule as the i18next escape: strings isolated, numbers as they are.
      Object.hasOwn(values, name) ? isolateInterpolatedValue(values[name]) : marker,
  );
}
