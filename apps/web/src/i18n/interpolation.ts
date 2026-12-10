import { isolateText } from "@wssp/ui/lib/bidi";
import i18next, { type InterpolationOptions } from "i18next";

import { SUPPORTED_LOCALES } from "./config";

/**
 * In a left-to-right sentence only bidi-active text (RTL letters, direction
 * controls, line breaks) needs an isolate, so everything else stays
 * byte-identical while every supported locale is LTR. Adding an RTL locale
 * turns isolation on for every string value (computed here, so nobody has to
 * remember); that over-isolates LTR pages, which is safe because t() output
 * is display text only (invariant I3).
 */
export const ALL_LOCALES_LTR = SUPPORTED_LOCALES.every((locale) => i18next.dir(locale) === "ltr");

/**
 * The display form of an untrusted value inside a plain string (an i18n value,
 * a `${label} · ${slug}` join, a title/aria-label): one balanced FSI…PDI
 * isolate, so a name carrying RLO/LRI/PDI or RTL letters cannot reorder the
 * text around it. Display only; never put the result on the clipboard, in a
 * comparison or in a request.
 */
export function isolateDisplayText(value: string): string {
  return isolateText(value, { always: !ALL_LOCALES_LTR });
}

/**
 * A display list of untrusted values ("a, b", "x · y"): each item is its own
 * isolate, so one item's controls cannot reorder its neighbours or the
 * separators. Display only, like isolateDisplayText.
 */
export function isolateDisplayList(values: readonly string[], separator: string): string {
  return values.map(isolateDisplayText).join(separator);
}

/**
 * i18next `escape`: called with the raw value of every `{{value}}`.
 * Invariant: every string interpolated into a translation is one balanced
 * bidi isolate. Numbers and other non-strings are code-owned and carry no
 * direction controls, so they stay as they are (an "Account 2" label stays
 * typeable as a confirm word in every locale); an array is isolated item by
 * item. Locale bundles must not use the unescaped `{{- value}}` form, and
 * callers must not pass untrusted text as `defaultValue` (use translateOrRaw):
 * both bypass this (checked by interpolation.test.ts).
 */
export function isolateInterpolatedValue(value: unknown): string {
  if (typeof value === "string") return isolateDisplayText(value);
  if (Array.isArray(value)) return value.map(isolateInterpolatedValue).join(",");
  return value == null ? "" : String(value);
}

/**
 * The one interpolation config for every app i18next instance (the browser
 * singleton, the per-request SSR instance and the init fallback). There is no
 * HTML escaping to do: t() output is only ever rendered as React text.
 */
export const I18N_INTERPOLATION = {
  escapeValue: true,
  useRawValueToEscape: true,
  escape: isolateInterpolatedValue,
} as const satisfies InterpolationOptions;
