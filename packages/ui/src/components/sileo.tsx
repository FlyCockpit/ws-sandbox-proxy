import {
  lazy,
  type ReactNode,
  Suspense,
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";
import type { SileoState, sileo } from "sileo";

import { createDeferredQueue } from "../lib/deferred-queue";
import { DEFAULT_TOAST_LABELS, type ToastLabels, useUiLabels } from "./ui-labels";

// sileo (and the second copy of `motion` it depends on) is ~40 kB gzip, so it
// lives in a lazy chunk (`./sileo-toaster`). This module is the eager facade:
// `toast.*` calls made before that chunk arrives are queued and replayed, in
// order, once the viewport mounts. The viewport is fixed-position, so its late
// arrival causes no layout shift.

export interface ToasterProps {
  position?:
    | "top-left"
    | "top-center"
    | "top-right"
    | "bottom-left"
    | "bottom-center"
    | "bottom-right";
}

/** @internal Shared with `./sileo-toaster`, which attaches the real backend. */
export const toastQueue = createDeferredQueue<typeof sileo>();

const toastActions = new Map<string, () => void>();
const useIsomorphicLayoutEffect = typeof window !== "undefined" ? useLayoutEffect : useEffect;

type ToastPoliteness = "polite" | "assertive";
type ToastAnnouncement = {
  id: number;
  toastId: string;
  politeness: ToastPoliteness;
  text: string;
};
type AnnouncementsSnapshot = {
  polite: readonly ToastAnnouncement[];
  assertive: readonly ToastAnnouncement[];
};

const MAX_ANNOUNCEMENTS = 50;
const EMPTY_ANNOUNCEMENTS: AnnouncementsSnapshot = { polite: [], assertive: [] };

let announcementSeq = 0;
let liveRegionOwnerSeq = 0;
let pendingAnnouncements: ToastAnnouncement[] = [];
let liveAnnouncements: AnnouncementsSnapshot = EMPTY_ANNOUNCEMENTS;
let flushScheduled = false;
const liveRegionOwners: number[] = [];
const announcementListeners = new Set<() => void>();
let currentToastLabels: ToastLabels = DEFAULT_TOAST_LABELS;

function activeLiveRegionOwner(): number | null {
  return liveRegionOwners[0] ?? null;
}

function emitAnnouncements(): void {
  for (const listener of announcementListeners) listener();
}

function appendToSnapshot(
  current: AnnouncementsSnapshot,
  entries: readonly ToastAnnouncement[],
): AnnouncementsSnapshot {
  let polite = current.polite;
  let assertive = current.assertive;
  for (const entry of entries) {
    if (entry.politeness === "assertive") {
      assertive = [...assertive, entry].slice(-MAX_ANNOUNCEMENTS);
    } else {
      polite = [...polite, entry].slice(-MAX_ANNOUNCEMENTS);
    }
  }
  return { polite, assertive };
}

function schedulePendingFlush(): void {
  if (flushScheduled || pendingAnnouncements.length === 0) return;
  flushScheduled = true;
  queueMicrotask(() => {
    flushScheduled = false;
    if (activeLiveRegionOwner() === null || pendingAnnouncements.length === 0) return;
    const batch = pendingAnnouncements;
    pendingAnnouncements = [];
    liveAnnouncements = appendToSnapshot(liveAnnouncements, batch);
    emitAnnouncements();
  });
}

function announceToast(toastId: string, politeness: ToastPoliteness, text: string): void {
  const trimmed = text.trim();
  if (!trimmed) return;
  const entry: ToastAnnouncement = { id: ++announcementSeq, toastId, politeness, text: trimmed };
  // Buffer while no live region is mounted OR while a pre-mount batch is still
  // waiting to flush so announcement order always matches toast creation order.
  if (activeLiveRegionOwner() === null || pendingAnnouncements.length > 0) {
    pendingAnnouncements = [...pendingAnnouncements, entry].slice(-MAX_ANNOUNCEMENTS);
    if (activeLiveRegionOwner() !== null) schedulePendingFlush();
    return;
  }
  liveAnnouncements = appendToSnapshot(liveAnnouncements, [entry]);
  emitAnnouncements();
}

function dismissToastAnnouncement(toastId: string): void {
  pendingAnnouncements = pendingAnnouncements.filter((entry) => entry.toastId !== toastId);
  const nextPolite = liveAnnouncements.polite.filter((entry) => entry.toastId !== toastId);
  const nextAssertive = liveAnnouncements.assertive.filter((entry) => entry.toastId !== toastId);
  if (
    nextPolite.length === liveAnnouncements.polite.length &&
    nextAssertive.length === liveAnnouncements.assertive.length
  ) {
    return;
  }
  liveAnnouncements =
    nextPolite.length === 0 && nextAssertive.length === 0
      ? EMPTY_ANNOUNCEMENTS
      : { polite: nextPolite, assertive: nextAssertive };
  emitAnnouncements();
}

function clearToastAnnouncements(): void {
  pendingAnnouncements = [];
  if (liveAnnouncements === EMPTY_ANNOUNCEMENTS) return;
  liveAnnouncements = EMPTY_ANNOUNCEMENTS;
  emitAnnouncements();
}

function subscribeAnnouncements(ownerId: number, listener: () => void): () => void {
  const wasEmpty = liveRegionOwners.length === 0;
  if (!liveRegionOwners.includes(ownerId)) liveRegionOwners.push(ownerId);
  announcementListeners.add(listener);
  // Flush pre-mount announcements in a microtask after the empty live regions
  // are already in the DOM, so screen readers observe a live addition and
  // announcements work even if the lazy visual chunk fails to load.
  if (wasEmpty && pendingAnnouncements.length > 0) schedulePendingFlush();
  return () => {
    announcementListeners.delete(listener);
    const wasOwner = activeLiveRegionOwner() === ownerId;
    const index = liveRegionOwners.indexOf(ownerId);
    if (index !== -1) liveRegionOwners.splice(index, 1);
    if (wasOwner) {
      // Drop already-delivered history when the active owner unmounts so a
      // remounted or promoted Toaster never re-announces historical alerts.
      liveAnnouncements = EMPTY_ANNOUNCEMENTS;
      if (liveRegionOwners.length > 0) {
        emitAnnouncements();
        if (pendingAnnouncements.length > 0) schedulePendingFlush();
      }
    }
  };
}

function getAnnouncementsSnapshotFor(ownerId: number): AnnouncementsSnapshot {
  return activeLiveRegionOwner() === ownerId ? liveAnnouncements : EMPTY_ANNOUNCEMENTS;
}

function getServerAnnouncementsSnapshot(): AnnouncementsSnapshot {
  return EMPTY_ANNOUNCEMENTS;
}

/** @internal Shared with `./sileo-toaster`, which invokes the action when the toast control is activated. */
export function invokeToastAction(id: string): void {
  toastActions.get(id)?.();
}

/**
 * Renders the toast action inside `description` as a non-interactive pill so
 * `sileo`'s root `<button data-sileo-toast>` stays a single control with no
 * nested `<a href>` inside it, while preserving the full accessible name on
 * that `<button>` (including the visible status title when promoted).
 */
function ToastAction({
  id,
  state,
  accessibleLabel,
  label,
  onClick,
}: {
  id: string;
  state: SileoState;
  accessibleLabel: string;
  label: string;
  onClick: () => void;
}) {
  const ref = useRef<HTMLSpanElement>(null);

  useEffect(() => {
    toastActions.set(id, onClick);
    return () => {
      if (toastActions.get(id) === onClick) toastActions.delete(id);
    };
  }, [id, onClick]);

  useIsomorphicLayoutEffect(() => {
    const toastEl = ref.current?.closest("[data-sileo-toast]");
    if (!toastEl) return;
    toastEl.setAttribute("aria-label", accessibleLabel);
    return () => {
      toastEl.removeAttribute("aria-label");
    };
  }, [accessibleLabel]);

  return (
    <span ref={ref} data-sileo-button="" data-state={state} data-toast-action-id={id}>
      {label}
    </span>
  );
}

/**
 * Always-mounted screen-reader live regions for toasts: `role="status"`
 * (`aria-live="polite"`) for success/info/warning/notice and `role="alert"`
 * (`aria-live="assertive"`) for errors. Kept mounted while empty and using
 * `aria-relevant="additions"` with keyed entries so bursts, pre-mount toasts,
 * and repeated identical messages are each announced once, while
 * `sileo-toaster.tsx` silences sileo's own dynamic `aria-live="polite"`
 * viewport.
 */
function ToastLiveRegions() {
  const [ownerId] = useState(() => ++liveRegionOwnerSeq);
  const subscribe = useCallback(
    (listener: () => void) => subscribeAnnouncements(ownerId, listener),
    [ownerId],
  );
  const getSnapshot = useCallback(() => getAnnouncementsSnapshotFor(ownerId), [ownerId]);

  const { polite, assertive } = useSyncExternalStore(
    subscribe,
    getSnapshot,
    getServerAnnouncementsSnapshot,
  );

  return (
    <>
      <div
        role="status"
        aria-live="polite"
        aria-atomic="false"
        aria-relevant="additions"
        className="sr-only"
        data-toast-live="polite"
      >
        {polite.map((entry) => (
          <p key={entry.id}>{entry.text}</p>
        ))}
      </div>
      <div
        role="alert"
        aria-live="assertive"
        aria-atomic="false"
        aria-relevant="additions"
        className="sr-only"
        data-toast-live="assertive"
      >
        {assertive.map((entry) => (
          <p key={entry.id}>{entry.text}</p>
        ))}
      </div>
    </>
  );
}

const NoToaster = (_props: ToasterProps): null => null;

// A failed chunk load (offline, deploy skew) must not take the app down with
// it: render nothing and leave toasts queued (bounded) instead of throwing.
const LazySileoToaster = lazy(
  (): Promise<{ default: (props: ToasterProps) => ReactNode }> =>
    import("./sileo-toaster").catch(() => ({ default: NoToaster })),
);

const Toaster = (props: ToasterProps) => {
  const { toast: toastLabels } = useUiLabels();

  useIsomorphicLayoutEffect(() => {
    currentToastLabels = toastLabels;
  }, [toastLabels]);

  return (
    <>
      <ToastLiveRegions />
      <Suspense fallback={null}>
        <LazySileoToaster {...props} />
      </Suspense>
    </>
  );
};

type ToastOptions = {
  duration?: number;
  /** Optional wrapped body text when the first argument is already a short title. */
  description?: string;
  action?: {
    label: string;
    onClick: () => void;
  };
};

function enqueue(call: (backend: typeof sileo) => void) {
  // Client feedback only. The SSR server has no viewport to drain the queue,
  // and a module-scoped queue there would leak one request's toast into the
  // long-lived process (and later users' renders). Drop it.
  if (typeof window === "undefined") return;
  toastQueue.run(call);
}

// sileo keys toasts by `id` and defaults every one to "sileo-default", so a
// second toast replaces (morphs into) the first: two messages merge into one
// blob and the first is lost. Each toast gets its own id, so they stack.
let toastCount = 0;
const nextToastId = () => `toast-${++toastCount}`;

// The pill is one line inside sileo's 350px max width (`--sileo-width`, shrunk
// on narrow phones to `calc(100vw - 1.5rem)`). A message that does not fit on
// one line is promoted to a wrapped `description` under a short localized
// status title (`Error`, `Success`, …), while short messages stay in the
// single-line pill unchanged. Whether a message fits depends on the glyphs,
// viewport width and root font size (the app scales up on large screens), not
// on a character count, so measure it at the title's font. Where nothing can
// be measured (SSR, tests without canvas) a length rule stands in.
const SILEO_WIDTH_PX = 350;
const PILL_MAX_CHARS = 40;

/** Room for the title: the pill width (clamped to narrow viewports) minus
 *  sileo's 10px padding, the 24px badge, the header's 0.5rem padding on each
 *  side and the 0.5rem gap (all at `rootPx`). */
export function pillTitleBudget(rootPx: number, viewportWidthPx?: number): number {
  const pillWidth =
    viewportWidthPx !== undefined && viewportWidthPx > 0
      ? Math.min(SILEO_WIDTH_PX, Math.max(0, viewportWidthPx - rootPx * 1.5))
      : SILEO_WIDTH_PX;
  return Math.max(0, pillWidth - 10 - 24 - rootPx * 1.5);
}

type TitleMeasure = (message: string) => { width: number; budget: number } | null;

let measureContext: CanvasRenderingContext2D | null | undefined;
const measureTitle: TitleMeasure = (message) => {
  if (typeof document === "undefined") return null;
  if (measureContext === undefined) {
    try {
      measureContext = document.createElement("canvas").getContext("2d");
    } catch {
      measureContext = null;
    }
  }
  if (!measureContext) return null;
  const rootPx = Number.parseFloat(getComputedStyle(document.documentElement).fontSize) || 16;
  const family = getComputedStyle(document.body).fontFamily || "sans-serif";
  const viewportWidthPx = document.documentElement.clientWidth || window.innerWidth || undefined;
  // sileo's title: 0.825rem, weight 500.
  measureContext.font = `500 ${0.825 * rootPx}px ${family}`;
  return {
    width: measureContext.measureText(message).width,
    budget: pillTitleBudget(rootPx, viewportWidthPx),
  };
};

/** True when the message would be cut off in the pill. A 5% margin covers
 *  sub-pixel and font-loading differences. Exported for the tests. */
export function titleOverflowsPill(message: string, measure: TitleMeasure = measureTitle): boolean {
  if (/[\r\n]/.test(message)) return true;
  const measured = measure(message);
  if (!measured) return message.length > PILL_MAX_CHARS;
  return measured.width > measured.budget * 0.95;
}

function createToastMethod(method: "success" | "error" | "info" | "warning" | "show") {
  const sileoState: SileoState = method === "show" ? "success" : method;
  const labelKey: keyof ToastLabels = method === "show" ? "message" : method;
  const politeness: ToastPoliteness = method === "error" ? "assertive" : "polite";

  return (message: string, options?: ToastOptions): string => {
    const id = nextToastId();
    const overflowing = titleOverflowsPill(message);
    const explicitDescription = options?.description?.trim() || undefined;
    const action = options?.action;
    if (action && typeof window !== "undefined") {
      toastActions.set(id, action.onClick);
    }

    const bodyText = explicitDescription
      ? overflowing
        ? `${message}\n${explicitDescription}`
        : explicitDescription
      : overflowing
        ? message
        : undefined;
    const accessibleMessage = explicitDescription ? `${message} — ${explicitDescription}` : message;
    const announcementText = action ? `${accessibleMessage} — ${action.label}` : accessibleMessage;

    if (typeof window !== "undefined") {
      announceToast(id, politeness, announcementText);
    }

    enqueue((backend) => {
      const title = overflowing ? currentToastLabels[labelKey] : message;
      // Include the visible status title in the action button's accessible name
      // (WCAG 2.5.3 Label in Name) when the message is promoted into description.
      const actionLabelPrefix = overflowing ? `${title}: ${accessibleMessage}` : accessibleMessage;
      const accessibleLabel = action
        ? actionLabelPrefix
          ? `${actionLabelPrefix} — ${action.label}`
          : action.label
        : "";

      const description = action ? (
        bodyText ? (
          <>
            <span data-toast-body="">{bodyText}</span>
            <ToastAction
              id={id}
              state={sileoState}
              accessibleLabel={accessibleLabel}
              label={action.label}
              onClick={action.onClick}
            />
          </>
        ) : (
          <ToastAction
            id={id}
            state={sileoState}
            accessibleLabel={accessibleLabel}
            label={action.label}
            onClick={action.onClick}
          />
        )
      ) : (
        bodyText
      );

      backend[method]({
        id,
        title,
        ...(description !== undefined
          ? { description, autopilot: { expand: 0, collapse: 0 } }
          : {}),
        ...(options?.duration != null ? { duration: options.duration } : {}),
      } as Parameters<typeof backend.show>[0]);
    });
    return id;
  };
}

const toast = {
  /** Neutral, polite notice — no success/error severity styling. */
  message: createToastMethod("show"),
  success: createToastMethod("success"),
  error: createToastMethod("error"),
  info: createToastMethod("info"),
  warning: createToastMethod("warning"),
  dismiss: (id: string) => {
    dismissToastAnnouncement(id);
    enqueue((backend) => backend.dismiss(id));
  },
  clear: () => {
    toastActions.clear();
    clearToastAnnouncements();
    enqueue((backend) => backend.clear());
  },
};

export { Toaster, toast };
