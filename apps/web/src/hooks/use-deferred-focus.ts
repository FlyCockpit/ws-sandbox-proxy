import { useCallback, useEffect, useRef } from "react";
import { focusFirstInvalidControl, hasInvalidControl } from "@/lib/focus-invalid-control";

const FALLBACK_PROBLEM_SELECTOR = "[data-create-problem-inline], [data-draft-problem]";

/**
 * Schedules focus onto the first invalid control inside a form root (or, if
 * none exists, opens any enclosing `<details>` and focuses the first inline
 * problem alert) after React commits the render. Cancels any pending timer and
 * animation frame before rescheduling or on unmount, and ignores detached roots.
 */
export function useDeferredFocus() {
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const rafRef = useRef<number | null>(null);

  const cancel = useCallback(() => {
    if (timerRef.current !== null) {
      clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    if (rafRef.current !== null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
  }, []);

  useEffect(() => cancel, [cancel]);

  return useCallback(
    (getRoot: () => HTMLElement | null) => {
      cancel();
      timerRef.current = setTimeout(() => {
        timerRef.current = null;
        const root = getRoot();
        if (!root?.isConnected) return;
        const scheduleFrame = (callback: () => void) => {
          rafRef.current = requestAnimationFrame(() => {
            rafRef.current = null;
            if (!root.isConnected) return;
            callback();
          });
          return rafRef.current;
        };
        if (hasInvalidControl(root)) {
          focusFirstInvalidControl(root, scheduleFrame);
          return;
        }
        scheduleFrame(() => {
          const message = root.querySelector<HTMLElement>(FALLBACK_PROBLEM_SELECTOR);
          if (!message) return;
          for (let node = message.parentElement; node && node !== root; node = node.parentElement) {
            if (node instanceof HTMLDetailsElement && !node.open) node.open = true;
          }
          message.focus();
          message.scrollIntoView?.({ block: "center" });
        });
      }, 0);
    },
    [cancel],
  );
}
