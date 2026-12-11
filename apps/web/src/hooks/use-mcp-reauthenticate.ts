import { useRef, useState } from "react";
import { useSubmissionFence } from "@/hooks/use-submission-fence";
import { signOutAndLeave } from "@/lib/explicit-sign-out";

/** A revoked OAuth generation requires a new session, not another Continue. */
export function useMcpReauthenticate(lang: string) {
  const flight = useRef(false);
  const { begin } = useSubmissionFence();
  const [status, setStatus] = useState<"idle" | "pending" | "failed">("idle");
  async function reauthenticate() {
    if (flight.current) return;
    flight.current = true;
    const isCurrent = begin();
    const { pathname, search } = window.location;
    const ownsReturn = () =>
      isCurrent() && window.location.pathname === pathname && window.location.search === search;
    const login = `/${lang}/login`;
    setStatus("pending");
    try {
      // Successful sign-out always leaves the document. Only the current
      // signed transaction owns the OAuth return at that commit.
      const result = await signOutAndLeave(
        () =>
          ownsReturn()
            ? `${login}?redirectTo=${encodeURIComponent(`/${lang}/mcp-login${search}`)}`
            : login,
        { disableRedirect: true },
      );
      if (!result.ok && ownsReturn()) setStatus("failed");
    } finally {
      flight.current = false;
    }
  }
  return { status, reauthenticate };
}
