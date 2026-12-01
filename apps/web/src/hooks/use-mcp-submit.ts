import {
  isMcpConsentRefusalReason,
  type McpConsentRefusalReason,
} from "@wssp/auth/mcp-consent-reasons";
import { useEffect, useRef, useState } from "react";
import { authClient } from "@/lib/auth-client";
import type { sdkKeyMintInput } from "@/lib/credential-rules";
import { oauthRedirect } from "@/lib/mcp-oauth";

type ConsentInput = ReturnType<typeof sdkKeyMintInput>;
export function useMcpSubmit() {
  const live = useRef(false);
  const pending = useRef(false);
  const [phase, setPhase] = useState<"review" | "pending" | "failed" | "denied">("review");
  // Why the server refused the last Allow, when it said (OAuth error body `reason`).
  const [reason, setReason] = useState<McpConsentRefusalReason | null>(null);
  useEffect(() => {
    live.current = true;
    return () => {
      live.current = false;
    };
  }, []);
  async function submit(accept: boolean, input?: ConsentInput, offline = false) {
    if (pending.current) return;
    pending.current = true;
    setPhase("pending");
    setReason(null);
    try {
      // The client plugin adds the original signed oauth_query, including repeated ba_param keys.
      const body =
        accept && input
          ? {
              accept,
              ...input,
              scope: [...input.scopes, ...(offline ? ["offline_access"] : [])].join(" "),
            }
          : { accept };
      const result = await authClient.oauth2.consent(body);
      if (!live.current) return;
      const url = result.error ? null : oauthRedirect(result.data);
      if (url) {
        window.location.assign(url);
        return;
      }
      const refused = (result.error as { reason?: unknown } | null)?.reason;
      const known = isMcpConsentRefusalReason(refused) ? refused : null;
      setReason(known);
      // A selection or concurrency refusal is fixed on this page: review again.
      setPhase(
        !result.error && !accept
          ? "denied"
          : known === "selection_invalid" || known === "consent_busy"
            ? "review"
            : "failed",
      );
    } catch {
      if (live.current) setPhase("failed");
    } finally {
      pending.current = false;
    }
  }
  return { phase, reason, submit };
}
