const CONFIRM_WORD_MAX = 32;
const TYPEABLE = /^[A-Za-z0-9](?:[A-Za-z0-9 ._-]*[A-Za-z0-9])?$/;

function simplified(text: string): string {
  return text
    .normalize("NFKD")
    .replace(/\p{M}/gu, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .slice(0, CONFIRM_WORD_MAX)
    .replace(/^-+|-+$/g, "");
}

/**
 * What a person types to confirm revoking a connected app. The client chose
 * its own name, so a long one, or one with characters a keyboard may not
 * have, becomes a short lowercase ASCII form of itself; a name with nothing
 * typeable in it uses the fallback label's form.
 */
export function appConfirmWord(name: string, fallback: string): string {
  if (name.length <= CONFIRM_WORD_MAX && TYPEABLE.test(name)) return name;
  return simplified(name) || simplified(fallback);
}
