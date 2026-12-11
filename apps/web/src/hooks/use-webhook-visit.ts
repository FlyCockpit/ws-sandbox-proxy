import { useRouter } from "@tanstack/react-router";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { useTwoFactorRedirect } from "@/hooks/use-two-factor-redirect";

type Write = "secret" | "delete";

type Visit<Receipt> = {
  pathname: string;
  generation: number;
  requests: Map<Write, symbol>;
  receipt: Receipt | null;
  needsSaving: boolean;
};

export function useWebhookQueryRedirect(lang: string, error: unknown, ownsPage: () => boolean) {
  const redirect = useTwoFactorRedirect(lang);
  useEffect(() => {
    if (ownsPage()) redirect(error);
  }, [error, ownsPage, redirect]);
}

export function useWebhookVisit<Receipt>() {
  const { history } = useRouter();
  const current = useRef<Visit<Receipt> | null>(null);
  const [receipt, setReceipt] = useState<Receipt | null>(null);
  const [pending, setPending] = useState(false);
  const [generation, setGeneration] = useState(0);

  useLayoutEffect(() => {
    const pathname = history.location.pathname;
    let entry = 0;
    const enter = () => {
      current.current = {
        pathname,
        generation: entry,
        requests: new Map(),
        receipt: null,
        needsSaving: false,
      };
    };
    enter();
    const unsubscribe = history.subscribe(({ location }) => {
      if (location.pathname !== pathname) {
        current.current = null;
      } else if (current.current === null) {
        // History can return before React has replaced this page instance.
        entry += 1;
        enter();
        setGeneration(entry);
        setPending(false);
        setReceipt(null);
      }
    });
    return () => {
      current.current = null;
      unsubscribe();
    };
  }, [history]);

  const activeVisit = useCallback(() => {
    const visit = current.current;
    return visit?.pathname === history.location.pathname ? visit : null;
  }, [history]);
  const ownsPage = useCallback(
    () => activeVisit()?.generation === generation,
    [activeVisit, generation],
  );

  // Read at navigation time so a write and its receipt cover the same guard.
  const shouldBlock = useCallback(() => {
    const visit = activeVisit();
    return visit !== null && (visit.requests.has("secret") || visit.needsSaving);
  }, [activeVisit]);

  function start(kind: Write) {
    const visit = activeVisit();
    if (!visit || visit.generation !== generation || visit.requests.has(kind)) return null;
    const request = Symbol();
    visit.requests.set(kind, request);
    if (kind === "secret") setPending(true);

    return (apply: () => void) => {
      // Only the request that still owns this visit may settle page UI effects.
      if (activeVisit() !== visit || visit.requests.get(kind) !== request) return;
      visit.requests.delete(kind);
      if (kind === "secret") setPending(false);
      apply();
    };
  }

  function publish(next: Receipt) {
    const visit = activeVisit();
    if (!visit) return;
    visit.receipt = next;
    visit.needsSaving = true;
    setReceipt(next);
  }

  function acknowledge(saved: Receipt, { dismiss = false } = {}) {
    const visit = activeVisit();
    if (!visit || visit.receipt !== saved) return false;
    visit.needsSaving = false;
    if (dismiss) {
      visit.receipt = null;
      setReceipt(null);
    }
    return true;
  }

  return { receipt, pending, generation, ownsPage, shouldBlock, start, publish, acknowledge };
}
