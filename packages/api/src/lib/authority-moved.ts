import { ORPCError } from "@orpc/server";
import { SDK_ERRORS } from "@wssp/sandbox-contracts";

/**
 * An authority ticket moved under an otherwise passing check: some authority
 * change (an admin write, another request's grant, host or sharing change) was
 * in flight or committed while the check read. That is never a verdict on the
 * credential, so it is the retryable 503 `key.authority_changed`. Refusals
 * (revoked, expired, banned, narrowed, out of scope, access withdrawn) come
 * from the durable rows and always win over it.
 */
export function authorityMoved(): ORPCError<
  "SERVICE_UNAVAILABLE",
  { code: "key.authority_changed" }
> {
  return new ORPCError("SERVICE_UNAVAILABLE", {
    message: SDK_ERRORS["key.authority_changed"][1],
    data: { code: "key.authority_changed" as const },
  });
}

export function isAuthorityMoved(error: unknown): boolean {
  return (
    error instanceof ORPCError &&
    error.code === "SERVICE_UNAVAILABLE" &&
    typeof error.data === "object" &&
    error.data !== null &&
    (error.data as { code?: unknown }).code === "key.authority_changed"
  );
}
