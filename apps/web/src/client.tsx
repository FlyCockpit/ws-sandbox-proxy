import { StartClient } from "@tanstack/react-start/client";
import { StrictMode, startTransition } from "react";
import { hydrateRoot } from "react-dom/client";

import { capturePoolInviteFragment } from "@/lib/pool-invite";

capturePoolInviteFragment();

import i18n, { ensureI18nInitialized, loadLocale } from "@/i18n";
import { prepareLocaleForHydration } from "@/i18n/hydrate-locale";

// Wait for i18n initialization and the active URL locale's chunk before
// hydrating, without a fixed 3 s cutoff that would race slow mobile networks
// into React #418 fallback-string mismatches. Falls back to hydrating with
// default-locale strings only when loading genuinely fails (offline, after
// one transient-error retry, or past the 15 s stall ceiling).
//
// `startTransition` keeps hydration interruptible. It measured as a coin flip
// on this app — don't remove it on that basis, and re-measure with an
// interleaved A/B/A before claiming otherwise. See
// Hydrate above-the-fold chrome first; defer the rest.
void prepareLocaleForHydration({
  getPathname: () => window.location.pathname,
  ensureInitialized: ensureI18nInitialized,
  loadLocale,
  getLanguage: () => i18n.language,
  changeLanguage: (locale) => i18n.changeLanguage(locale),
  onFailure: (locale, error) => {
    console.warn(`[i18n] hydrating "${locale}" with fallback strings after load failure`, error);
  },
}).then(() => {
  startTransition(() => {
    hydrateRoot(
      document,
      <StrictMode>
        <StartClient />
      </StrictMode>,
    );
  });
});
