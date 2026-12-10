/**
 * Browser-safe re-export of the shared login-definition parser (pure zod, no
 * IO), so the dashboard validates pasted definitions live with the exact rules
 * the server applies on create. The server stays the authority: it re-parses
 * every create and stores only what it parsed.
 */
import { displayTextProblem } from "@wssp/config/display-text";

export {
  type DefinitionIssue,
  type LoginDefinition,
  parseLoginDefinition,
  parseLoginDefinitionText,
} from "@wssp/login-definition";

/**
 * A definition being added must have a display-text `displayName` (no line
 * breaks, control characters or text-direction controls; the shared name
 * rule): the refused code point (`U+XXXX`), or `undefined`. Checked before the
 * parser, so the name rule wins over the parser's own control-character
 * message, and only when a definition is added (server create and the
 * dashboard's live check). The parser itself keeps its accepted set: stored
 * definitions are digest-pinned and older daemons parse them too.
 */
export function definitionNameProblem(
  body: { text: string } | { document: unknown },
): string | undefined {
  let document: unknown;
  if ("text" in body) {
    try {
      document = JSON.parse(body.text);
    } catch {
      return undefined;
    }
  } else document = body.document;
  if (!document || typeof document !== "object" || Array.isArray(document)) return undefined;
  const name = (document as { displayName?: unknown }).displayName;
  return typeof name === "string" ? displayTextProblem(name) : undefined;
}
