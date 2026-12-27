import { Link } from "@tanstack/react-router";
import { Button, buttonVariants } from "@wssp/ui/components/button";
import { useRef } from "react";
import { useTranslation } from "react-i18next";
import { InlineRetry } from "@/components/inline-retry";
import { MCP_CARD_CLASS, McpStateCard } from "@/components/mcp/mcp-state-card";
import { useAuthSession } from "@/hooks/use-auth-session";
import { useMcpContinue } from "@/hooks/use-mcp-continue";
import { useMcpReauthenticate } from "@/hooks/use-mcp-reauthenticate";
import { useRawMcpSearch } from "@/hooks/use-raw-mcp-search";
import { parseMcpRequest } from "@/lib/mcp-oauth";

export function McpLoginPage({ lang, search }: { lang: string; search: Record<string, unknown> }) {
  return <LoginTransaction key={JSON.stringify(search)} lang={lang} search={search} />;
}
function LoginTransaction({ lang, search }: { lang: string; search: Record<string, unknown> }) {
  const { t } = useTranslation("agents");
  const { state, actions } = useAuthSession();
  const { status, proceed } = useMcpContinue();
  const reauth = useMcpReauthenticate(lang);
  const rawSearch = useRawMcpSearch();
  const actionInFlight = useRef(false);
  const info = parseMcpRequest(search);
  if (!info.usable)
    return (
      <McpStateCard lang={lang} title={t("consent.invalidTitle")}>
        <p role="alert" className="break-words">
          {t("consent.invalid")}
        </p>
      </McpStateCard>
    );
  const progress =
    reauth.status === "pending"
      ? t("login.signingOut")
      : status === "pending"
        ? t("login.continuing")
        : state.status === "pending"
          ? t("login.checkingSession")
          : null;
  const run = async (action: () => Promise<void>) => {
    // Keep the activated button focusable and make the two actions exclusive.
    if (progress || actionInFlight.current) return;
    actionInFlight.current = true;
    try {
      await action();
    } finally {
      actionInFlight.current = false;
    }
  };
  return (
    <section className={MCP_CARD_CLASS}>
      <h1 className="text-xl font-semibold">{t("login.title")}</h1>
      <p role="status" className="m-0 text-sm text-muted-foreground empty:-mt-4">
        {progress}
      </p>
      {state.status === "error" && !progress ? (
        <div role="alert">
          <InlineRetry
            variant="destructive"
            message={t("login.sessionCheckFailed")}
            onRetry={() => void actions.refetch()}
          />
        </div>
      ) : null}
      {status === "failed" && !progress && state.status !== "error" ? (
        <p role="alert" className="break-words text-sm text-destructive">
          {t("consent.invalid")}
        </p>
      ) : null}
      {state.status !== "error" ? (
        <p className="break-all">{t("login.description", { client: info.clientId })}</p>
      ) : null}
      {state.status === "authenticated" ? (
        <>
          <Button
            size="touch"
            aria-disabled={progress !== null}
            className="aria-disabled:opacity-50"
            onClick={() => void run(proceed)}
          >
            {t("login.continue")}
          </Button>
          <p>{t("login.reauthHint")}</p>
          <Button
            size="touch"
            variant="outline"
            aria-disabled={progress !== null}
            className="aria-disabled:opacity-50"
            onClick={() => void run(reauth.reauthenticate)}
          >
            {t("login.reauthenticate")}
          </Button>
          {reauth.status === "failed" && !progress ? (
            <p role="alert">{t("login.reauthFailed")}</p>
          ) : null}
        </>
      ) : state.status === "anonymous" && !progress ? (
        <Link
          className={buttonVariants({ size: "touch" })}
          to="/$lang/login"
          params={{ lang }}
          // Until the address bar's query resolves, an undefined
          // search.redirectTo leaves the login route's default in place —
          // the outcome a server render already produced for everyone.
          search={{ redirectTo: rawSearch && `/${lang}/mcp-login${rawSearch}` }}
        >
          {t("login.signIn")}
        </Link>
      ) : null}
    </section>
  );
}
