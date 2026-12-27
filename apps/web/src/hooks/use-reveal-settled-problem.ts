import { useEffect, useEffectEvent } from "react";

/** Reveal a request failure only after its form controls are enabled again. */
export function useRevealSettledProblem(problem: unknown, pending: boolean, reveal: () => void) {
  const onSettled = useEffectEvent(reveal);
  useEffect(() => {
    if (problem && !pending) onSettled();
  }, [problem, pending]);
}
