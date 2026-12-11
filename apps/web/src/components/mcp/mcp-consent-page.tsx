import { useQuery } from "@tanstack/react-query";
import type { McpConsentRefusalReason } from "@wssp/auth/mcp-consent-reasons";
import { Button } from "@wssp/ui/components/button";
import { Checkbox } from "@wssp/ui/components/checkbox";
import { useId, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { CredentialGrantEditor } from "@/components/credentials/sdk-keys-page";
import { MCP_CARD_CLASS, McpStateCard } from "@/components/mcp/mcp-state-card";
import { useMcpReauthenticate } from "@/hooks/use-mcp-reauthenticate";
import { useMcpSubmit } from "@/hooks/use-mcp-submit";
import { authClient } from "@/lib/auth-client";
import { parseMcpRequest } from "@/lib/mcp-oauth";

export function McpConsentPage({
  lang,
  search,
}: {
  lang: string;
  search: Record<string, unknown>;
}) {
  // A new transaction discards selection and pending navigation authority.
  return <ConsentTransaction key={JSON.stringify(search)} lang={lang} search={search} />;
}
function ConsentTransaction({ lang, search }: { lang: string; search: Record<string, unknown> }) {
  const { t } = useTranslation("agents");
  const info = parseMcpRequest(search);
  const [offline, setOffline] = useState(info.scopes.includes("offline_access"));
  const offlineHintId = useId();
  const { phase, reason, submit } = useMcpSubmit();
  // Which button started the pending submit, so the status names it.
  const [decision, setDecision] = useState<"allow" | "deny" | null>(null);
  const decisionInFlight = useRef(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const client = useQuery({
    queryKey: ["mcp-client", JSON.stringify(search)],
    enabled: info.usable,
    retry: false,
    meta: { skipGlobalErrorToast: true },
    gcTime: 0,
    queryFn: async () => {
      const result = await authClient.oauth2.publicClient({ query: { client_id: info.clientId } });
      if (result.error) throw result.error;
      return result.data;
    },
  });
  if (!info.usable || client.isError)
    return (
      <McpStateCard lang={lang} title={t("consent.invalidTitle")}>
        <p role="alert" className="break-words">
          {t("consent.invalid")}
        </p>
      </McpStateCard>
    );
  if (phase === "failed") return <ConsentRefused lang={lang} reason={reason} />;
  if (client.isPending)
    return (
      <section className={MCP_CARD_CLASS}>
        <h1 className="text-xl font-semibold">{t("consent.title")}</h1>
        <p role="status">{t("consent.loadingClient")}</p>
      </section>
    );
  if (phase === "denied")
    return (
      <McpStateCard lang={lang} title={t("consent.deniedTitle")}>
        <p role="status" className="break-words">
          {t("consent.denied")}
        </p>
      </McpStateCard>
    );
  const name = client.data?.client_name || info.clientId;
  let destination = "";
  try {
    if (typeof search.redirect_uri === "string") destination = new URL(search.redirect_uri).host;
  } catch {
    /* Invalid transactions are refused by the server. */
  }
  // The editor stays mounted while Allow is pending (disabled, not replaced),
  // so a recoverable refusal returns to the exact selection the person made.
  const pending = phase === "pending";
  const decide = async (accept: boolean, input?: Parameters<typeof submit>[1], renew = false) => {
    if (pending || decisionInFlight.current) return;
    decisionInFlight.current = true;
    // Leave focus in the review while its controls are disabled and on retry.
    heading.current?.focus();
    setDecision(accept ? "allow" : "deny");
    try {
      await submit(accept, input, renew);
    } finally {
      decisionInFlight.current = false;
    }
  };
  return (
    <section className={MCP_CARD_CLASS}>
      <h1 ref={heading} tabIndex={-1} className="text-xl font-semibold">
        {t("consent.title")}
      </h1>
      <p className="break-words">{t("consent.description", { client: name })}</p>
      <dl className="m-0 min-w-0 text-sm" data-consent-client-id="">
        <dt className="text-muted-foreground">{t("consent.clientId")}</dt>
        <dd className="m-0 break-all font-mono">{info.clientId}</dd>
      </dl>
      {destination ? (
        <p className="break-all">{t("consent.destination", { host: destination })}</p>
      ) : null}
      <p>{t("consent.subset")}</p>
      {reason === "selection_invalid" || reason === "consent_busy" ? (
        <p role="alert" className="text-destructive">
          {t(`consent.refused.${reason}`)}
        </p>
      ) : null}
      {/* The host-access warning lives in the grant editor: Layer 1, shown exactly
          while hosts:execute or hosts:files is ticked (they start unticked). */}
      <fieldset
        disabled={pending}
        inert={pending}
        aria-busy={pending}
        className="m-0 flex min-w-0 flex-col gap-4 border-0 p-0"
      >
        {info.scopes.includes("offline_access") ? (
          <div className="flex min-w-0 flex-col" data-consent-offline="">
            <label className="flex min-h-11 items-center gap-3">
              <Checkbox
                checked={offline}
                aria-describedby={offlineHintId}
                onCheckedChange={(checked) => setOffline(checked === true)}
              />
              {t("consent.offline")}
            </label>
            <p id={offlineHintId} className="m-0 text-xs text-muted-foreground">
              {t("consent.offlineHint")}
            </p>
          </div>
        ) : null}
        <CredentialGrantEditor
          lang={lang}
          mode="consent"
          requestedScopes={info.serviceScopes}
          consentName={name.slice(0, 120)}
          consentOffline={offline}
          onClose={() => void decide(false)}
          onConsent={(input, renew) => decide(true, input, renew)}
        />
      </fieldset>
      {/* Says which decision is being sent while the form is disabled. */}
      <p
        role="status"
        aria-live="polite"
        data-consent-pending=""
        className="m-0 text-sm text-muted-foreground empty:-mt-4"
      >
        {pending && decision
          ? t(decision === "allow" ? "consent.allowing" : "consent.denying")
          : null}
      </p>
    </section>
  );
}

/** A refused Allow: say exactly what to do next (never a dead end). */
function ConsentRefused({
  lang,
  reason,
}: {
  lang: string;
  reason: McpConsentRefusalReason | null;
}) {
  const { t } = useTranslation("agents");
  const reauth = useMcpReauthenticate(lang);
  const signInAgain = reason === "grant_revoked" || reason === "session_expired";
  return (
    <McpStateCard lang={lang} title={t("consent.refused.title")}>
      <p role="alert" className="break-words">
        {reason && reason !== "selection_invalid" && reason !== "consent_busy"
          ? t(`consent.refused.${reason}`)
          : t("consent.invalid")}
      </p>
      {signInAgain ? (
        <>
          <Button
            size="touch"
            aria-disabled={reauth.status === "pending"}
            className="aria-disabled:opacity-50"
            onClick={() => {
              if (reauth.status !== "pending") void reauth.reauthenticate();
            }}
          >
            {t("login.reauthenticate")}
          </Button>
          <p role="status" className="m-0 text-sm text-muted-foreground empty:-mt-4">
            {reauth.status === "pending" ? t("login.signingOut") : null}
          </p>
          {reauth.status === "failed" ? <p role="alert">{t("login.reauthFailed")}</p> : null}
        </>
      ) : null}
    </McpStateCard>
  );
}
