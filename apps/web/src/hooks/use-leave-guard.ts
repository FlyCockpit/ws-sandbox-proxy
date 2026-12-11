import { useBlocker } from "@tanstack/react-router";

/**
 * Asks before leaving the page while `active` (a one-time secret is on
 * screen): in-app navigation is held by the router's blocker until the person
 * chooses `proceed` or `reset`, and closing or reloading the tab gets the
 * browser's own "leave site?" prompt (`beforeunload`).
 */
export function useLeaveGuard(active: boolean | (() => boolean)) {
  // A live predicate reads pending requests and receipts when navigation starts.
  const shouldBlock = typeof active === "function" ? active : () => active;
  const blocker = useBlocker({
    shouldBlockFn: shouldBlock,
    enableBeforeUnload: shouldBlock,
    disabled: active === false,
    withResolver: true,
  });
  return blocker.status === "blocked"
    ? { blocked: true as const, stay: blocker.reset, leave: blocker.proceed }
    : { blocked: false as const, stay: () => {}, leave: () => {} };
}
