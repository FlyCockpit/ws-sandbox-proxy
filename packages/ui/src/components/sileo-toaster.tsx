import { useEffect, useRef } from "react";
import { Toaster as SileoToaster, sileo } from "sileo";
import "sileo/styles.css";

import { invokeToastAction, type ToasterProps, toastQueue } from "./sileo";

/**
 * The real sileo viewport. Loaded lazily by `Toaster` in `./sileo` so sileo and
 * its own copy of `motion` stay out of the eager bundle. Import `Toaster` /
 * `toast` from `@wssp/ui/components/sileo`, never this file.
 */
export default function LazySileoToaster({ position = "bottom-center" }: ToasterProps) {
  const rootRef = useRef<HTMLDivElement>(null);

  // Attach after SileoToaster's own effects (children's effects run first), so
  // replayed toasts pick up its `position` and land on a subscribed viewport.
  useEffect(() => {
    toastQueue.attach(sileo);
  }, []);

  // Sileo mounts `<section data-sileo-viewport aria-live="polite">` only while
  // a toast exists and embeds English SVG `<title>` nodes ("sileo notification",
  // "X", "Check"). Our eager `<Toaster>` owns always-mounted polite/assertive
  // live regions, so silence sileo's viewport live region and hide its
  // decorative SVG canvas and state badge from assistive technologies.
  useEffect(() => {
    const container = rootRef.current;
    if (!container) return;

    const sanitize = () => {
      for (const viewport of container.querySelectorAll("[data-sileo-viewport]")) {
        if (viewport.getAttribute("aria-live") !== "off") {
          viewport.setAttribute("aria-live", "off");
        }
      }
      for (const decorative of container.querySelectorAll(
        "[data-sileo-canvas], [data-sileo-badge]",
      )) {
        if (decorative.getAttribute("aria-hidden") !== "true") {
          decorative.setAttribute("aria-hidden", "true");
        }
      }
    };

    sanitize();
    const observer = new MutationObserver(sanitize);
    observer.observe(container, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ["aria-live", "aria-hidden"],
    });
    return () => observer.disconnect();
  }, []);

  // No `theme`: sileo's themes invert the page (a light pill on a dark app).
  // The toast takes the app's popover tokens from globals.css instead, so it
  // follows `.dark` like every other surface, with no JS theme state.
  return (
    <div
      ref={rootRef}
      style={{ display: "contents" }}
      onClick={(event) => {
        const toastEl = (event.target as Element | null)?.closest("[data-sileo-toast]");
        if (!toastEl || toastEl.getAttribute("data-exiting") === "true") return;
        const actionId = toastEl
          .querySelector("[data-toast-action-id]")
          ?.getAttribute("data-toast-action-id");
        if (!actionId) return;
        event.preventDefault();
        event.stopPropagation();
        invokeToastAction(actionId);
      }}
    >
      <SileoToaster position={position} />
    </div>
  );
}
