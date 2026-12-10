import { withoutDisplayIsolates } from "@wssp/ui/lib/bidi";

/**
 * The raw `token` when `typed` confirms it, else null: the one rule every
 * type-to-confirm field uses (ConfirmDeleteDialog, the login re-pin erase).
 *
 * Invariant: a confirmation matches only its own token, exactly, and what is
 * submitted is exactly the raw token. The one thing ignored is the invisible
 * bidi isolate marks a translated prompt puts around the token ("Type
 * [FSI]name[PDI] to confirm"), which a copy from that sentence carries along;
 * they are kept when the token itself contains them, so no other string can
 * match. Nothing else is normalized: no case, trimming or line breaks.
 */
export function confirmedToken(typed: string, token: string): string | null {
  if (token === "") return null;
  return withoutDisplayIsolates(typed, token) === token ? token : null;
}
