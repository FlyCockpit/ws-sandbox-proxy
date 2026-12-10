import { z } from "zod";
import ranges from "./display-text-ranges.json";

/**
 * Display text: the one rule for user-chosen one-line names, labels and
 * titles (logins, accounts, instances, keys, host and pool labels, template
 * labels, user names).
 *
 * Invariant: a stored name never contains a character that breaks a line,
 * is invisible control data, or reorders the text around it. Such a name
 * cannot be typed into a type-to-confirm field, breaks single-line UI and
 * CLI output, and can make one name look like another. The forbidden set
 * (`display-text-ranges.json`, shared with the CLI) is C0 (U+0000-U+001F),
 * DEL and C1 (U+007F-U+009F), ZERO WIDTH SPACE U+200B, the line and paragraph
 * separators U+2028/U+2029, the bidi embeddings and overrides U+202A-U+202E,
 * WORD JOINER and the invisible operators U+2060-U+2064, the bidi isolates
 * U+2066-U+2069 and U+FEFF, plus lone UTF-16 surrogates. Zero-width
 * (non-)joiners (U+200C, U+200D), the bidi marks ALM/LRM/RLM (U+061C,
 * U+200E, U+200F; right-to-left keyboards insert them and they cannot
 * reorder text), emoji, right-to-left scripts and combining marks stay
 * allowed.
 *
 * The same code point table builds the JavaScript check and the PostgreSQL
 * class the database CHECK constraints use (`DISPLAY_TEXT_SQL_CLASS`), so the
 * API and the database can never disagree about a name.
 */
const FORBIDDEN_RANGES = ranges.forbidden.map((range): readonly [number, number] => {
  const [first, last] = range;
  if (range.length !== 2 || first === undefined || last === undefined || first > last)
    throw new Error("display-text-ranges.json: every forbidden range is [first, last]");
  return [first, last];
});

const hex4 = (codePoint: number) => codePoint.toString(16).padStart(4, "0");
const classBody = (from: number) =>
  FORBIDDEN_RANGES.map(([start, end]) => {
    const low = Math.max(start, from);
    return low === end ? `\\u${hex4(low)}` : `\\u${hex4(low)}-\\u${hex4(end)}`;
  }).join("");

const FORBIDDEN = new RegExp(`[${classBody(0)}]`, "u");

/**
 * The PostgreSQL ARE bracket class of forbidden characters (a PostgreSQL text
 * value can never hold U+0000, so the class starts at U+0001). Database CHECKs
 * are `"col" !~ '<class>'`; the migration that normalized existing rows uses
 * the same class. A parity test pins the migration and schema text to it.
 */
export const DISPLAY_TEXT_SQL_CLASS = `[${classBody(1)}]`;

/** Longest name per stored column. One column, one bound, on every surface. */
export const DISPLAY_NAME_MAX = {
  /** `user.name` (sign-up, profile, setup, admin invite). */
  userName: 100,
  /** `sandbox_host.label`. */
  hostLabel: 160,
  /** `host_token.name`. */
  hostTokenName: 120,
  /** `sdk_key.name`: SDK keys, agent tokens and `wssp login` keys. */
  keyName: 120,
  /** `sandbox_pool.label`. */
  poolLabel: 120,
  /** `sandbox_logical_template.label`, captured, built and community templates alike. */
  templateLabel: 160,
  /** `credential.name`, `credential_account.name`, `credential_instance.name`. */
  credentialName: 80,
  /** `webhook_endpoint.description` (may be empty). */
  webhookDescription: 200,
  /** `sandbox_template_revision.guestVersion`. */
  guestVersion: 64,
  /** Free one-line titles that are not stored (push notifications). */
  shortText: 200,
} as const;

/** The first forbidden character in `value` as `U+XXXX`, or `undefined` when `value` is display text. */
export function displayTextProblem(value: string): string | undefined {
  const match = FORBIDDEN.exec(value);
  if (match) return `U+${hex4(match[0].codePointAt(0) ?? 0).toUpperCase()}`;
  // A lone UTF-16 surrogate (PostgreSQL would store U+FFFD instead).
  if (/[\ud800-\udfff]/.test(value)) {
    for (let index = 0; index < value.length; index += 1) {
      const unit = value.charCodeAt(index);
      if (unit >= 0xd800 && unit <= 0xdbff) {
        const next = value.charCodeAt(index + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          index += 1;
          continue;
        }
      }
      if (unit >= 0xd800 && unit <= 0xdfff) return `U+${hex4(unit).toUpperCase()}`;
    }
  }
  return undefined;
}

const FORBIDDEN_RUNS = new RegExp(`[${classBody(0)}\\ud800-\\udfff]+`, "gu");

/**
 * The repair the release migration applied to stored names, for values wssp
 * does not refuse but cleans (third-party OAuth client names): each run of
 * forbidden characters (or lone surrogates) becomes one space, then outer
 * spaces are trimmed. Display text passes through unchanged. May return "".
 */
export function normalizeDisplayText(value: string): string {
  if (isDisplayText(value)) return value;
  return value.replace(FORBIDDEN_RUNS, " ").replace(/^ +| +$/g, "");
}

/** Whether `value` holds no forbidden character (see the module comment). */
export function isDisplayText(value: string): boolean {
  return displayTextProblem(value) === undefined;
}

/** The English validation message for a forbidden character; the dashboard translates its own copy. */
export function displayTextMessage(codePoint: string): string {
  return `Line breaks, control characters and text-direction controls are not allowed (found ${codePoint}).`;
}

/**
 * The zod issue param that carries the refused code point (`U+XXXX`). Public
 * error layers that never echo raw issue messages (the /v1 API) rebuild the
 * message from it: it names the character, never the value.
 */
export const DISPLAY_TEXT_ISSUE = "displayTextCodePoint";

/** The refused code point of a zod issue raised by this rule, if any. */
export function displayTextIssueCodePoint(issue: { params?: unknown }): string | undefined {
  const params = issue.params;
  if (!params || typeof params !== "object") return undefined;
  const value = (params as Record<string, unknown>)[DISPLAY_TEXT_ISSUE];
  return typeof value === "string" && /^U\+[0-9A-F]{4,6}$/.test(value) ? value : undefined;
}

/** zod check for display text, run before any trim so a leading or trailing control also fails. */
export function refineDisplayText(value: string, ctx: z.RefinementCtx): void {
  const codePoint = displayTextProblem(value);
  if (codePoint)
    ctx.addIssue({
      code: "custom",
      message: displayTextMessage(codePoint),
      params: { [DISPLAY_TEXT_ISSUE]: codePoint },
    });
}

/**
 * A required one-line name: display text (checked before trimming), trimmed,
 * 1 to `max` characters.
 */
export function displayText(max: number) {
  return z.string().superRefine(refineDisplayText).trim().min(1).max(max);
}

/** One-line text that may be empty (descriptions): display text, at most `max` characters, not trimmed. */
export function optionalDisplayText(max: number) {
  return z.string().superRefine(refineDisplayText).max(max);
}
