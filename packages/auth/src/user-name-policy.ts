import {
  DISPLAY_NAME_MAX,
  displayTextMessage,
  displayTextProblem,
} from "@wssp/config/display-text";
import { APIError } from "better-auth/api";

const invalidName = (message: string) =>
  new APIError("BAD_REQUEST", { message, code: "INVALID_NAME" });

/**
 * The display-name rule for every user row Better Auth writes
 * (`databaseHooks.user.create.before` and `update.before`): sign-up,
 * `/update-user`, invitations accepted through Better Auth and any future
 * server call. A name is display text (no line breaks, control characters or
 * text-direction controls; see `@wssp/sandbox-contracts` display-text) of at
 * most 100 characters after trimming (sign-up forms require their own
 * minimum). The name is checked, never rewritten.
 * Prisma writes from app code (setup, admin invite) validate the same rule in
 * their oRPC input, and the `user_name_text` CHECK refuses anything else.
 */
export function refuseInvalidUserName(data: { name?: unknown }): void {
  if (data.name === undefined) return;
  if (typeof data.name !== "string") throw invalidName("Name must be text.");
  const codePoint = displayTextProblem(data.name);
  if (codePoint) throw invalidName(displayTextMessage(codePoint));
  if (data.name.trim().length > DISPLAY_NAME_MAX.userName)
    throw invalidName(`Name must be at most ${DISPLAY_NAME_MAX.userName} characters.`);
}
