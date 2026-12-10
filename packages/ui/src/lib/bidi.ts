/**
 * Bidi isolation for untrusted display text (resource names, slugs, labels).
 *
 * Invariant: an untrusted value rendered next to other text is one balanced
 * bidi isolate, so its own direction controls (RLO, LRI, PDI, …) and
 * right-to-left letters can never reorder the text around it. The value is
 * changed for display only; data (clipboard, comparisons, requests) keeps the
 * raw value.
 */

/** FIRST STRONG ISOLATE: opens an isolate whose direction is its first strong character. */
export const FSI = "\u2068";
/** POP DIRECTIONAL ISOLATE: closes the innermost open isolate. */
export const PDI = "\u2069";

const LRI = "\u2066";
const RLI = "\u2067";

/** Paragraph separators (bidi class B): each one ends every open isolate (UBA P1). */
const PARAGRAPH_SEPARATORS = new Set(
  [0x0a, 0x0d, 0x1c, 0x1d, 0x1e, 0x85, 0x2029].map((code) => String.fromCharCode(code)),
);

/**
 * Make `value` safe to wrap in one isolate (only use it inside one: it leaves
 * embeddings and overrides open for the isolate's end to close), paragraph by
 * paragraph: drop every PDI that has no initiator earlier in its paragraph (it
 * would close the wrapper's isolate early) and close every isolate a
 * paragraph leaves open before its separator (the wrapper's PDI would
 * otherwise close the value's isolate instead of its own). Depth never
 * carries across a separator, because the separator itself ends every
 * isolate: a PDI after it would close the wrapper that CSS reopens there.
 *
 * Embeddings and overrides (LRE/RLE/LRO/RLO) need no balancing: the PDI that
 * closes an isolate also ends every embedding opened inside it (UBA X6a), and a
 * PDF cannot pop past an isolate (UBA X7).
 */
export function balanceBidiControls(value: string): string {
  if (!value.includes(PDI) && !value.includes(LRI) && !value.includes(RLI) && !value.includes(FSI))
    return value;
  let open = 0;
  let out = "";
  for (const char of value) {
    if (PARAGRAPH_SEPARATORS.has(char)) {
      out += PDI.repeat(open);
      open = 0;
    } else if (char === LRI || char === RLI || char === FSI) {
      open += 1;
    } else if (char === PDI) {
      if (open === 0) continue;
      open -= 1;
    }
    out += char;
  }
  return out + PDI.repeat(open);
}

/**
 * `typed` without the isolate marks that display text adds around untrusted
 * values, for comparing what a person pasted from a sentence such as
 * "Type [FSI]name[PDI] to confirm" with the raw `expected` value. Marks are kept when
 * `expected` itself contains them, so a value is never matched by a
 * different string.
 */
export function withoutDisplayIsolates(typed: string, expected: string): string {
  if (expected.includes(FSI) || expected.includes(PDI)) return typed;
  return typed.replaceAll(FSI, "").replaceAll(PDI, "");
}

/**
 * Characters that can change the order of left-to-right text: right-to-left
 * letters and Arabic digits (every Unicode block whose default bidi class is
 * R, AL or AN, a superset of the assigned ones), the explicit direction marks
 * and controls, and paragraph separators. Anything else (ASCII, accented
 * Latin, CJK, emoji, typographic punctuation, the narrow spaces in formatted
 * dates) resolves left-to-right in a left-to-right paragraph.
 */
const BIDI_ACTIVE =
  // biome-ignore lint/suspicious/noControlCharactersInRegex: U+001C-U+001E are paragraph separators (bidi class B) to detect
  /[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufeff\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\n\r\u001c-\u001e\u0085\u2029]|[\u{10800}-\u{10fff}\u{1e800}-\u{1efff}]/u;

/** Paragraph separators (bidi class B); `\r\n` is one break. */
// biome-ignore lint/suspicious/noControlCharactersInRegex: U+001C-U+001E are paragraph separators (bidi class B) to split at
const PARAGRAPH_BREAK = /(\r\n|[\n\r\u001c-\u001e\u0085\u2029])/;

export type IsolateOptions = {
  /**
   * Wrap every non-empty value. Required when the surrounding text can be
   * right-to-left, where even ASCII punctuation and digits at the edges of the
   * value would take the surrounding direction.
   */
  always?: boolean;
};

/**
 * The display form of an untrusted value inside a plain string: the balanced
 * value wrapped in FSI…PDI. A value with nothing bidi-active in it is returned
 * unchanged unless `always` is set, so ordinary names stay byte-identical when
 * copied.
 *
 * A paragraph separator ends every isolate (UBA P1), so a value with line
 * breaks becomes one balanced isolate per line, joined by the original breaks:
 * a control after a break cannot escape into the text that follows the value.
 */
export function isolateText(value: string, options: IsolateOptions = {}): string {
  if (value === "") return "";
  if (!options.always && !BIDI_ACTIVE.test(value)) return value;
  return value
    .split(PARAGRAPH_BREAK)
    .map((part, index) => (index % 2 === 1 ? part : `${FSI}${balanceBidiControls(part)}${PDI}`))
    .join("");
}
