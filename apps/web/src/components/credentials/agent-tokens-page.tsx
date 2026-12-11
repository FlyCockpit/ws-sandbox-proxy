import { useInfiniteQuery, useQueryClient } from "@tanstack/react-query";
import { env } from "@wssp/env/web";
import { BidiText } from "@wssp/ui/components/bidi-text";
import { Button } from "@wssp/ui/components/button";
import { CodeSnippet } from "@wssp/ui/components/code-snippet";
import { CopyField } from "@wssp/ui/components/copy-field";
import { AdvancedSection } from "@wssp/ui/components/form-page";
import { useTranslation } from "react-i18next";
import { ConfirmDeleteDialog } from "@/components/confirm-delete-dialog";
import { CredentialDates, useRevoke } from "@/components/credentials/credential-parts";
import { EmptyState } from "@/components/empty-state";
import { LoadMore } from "@/components/load-more";
import { QueryBoundary } from "@/components/query-boundary";
import { SkeletonList } from "@/components/skeleton-list";
import { useTwoFactorRedirectOnError } from "@/hooks/use-two-factor-redirect";
import { translateOrRaw, translateText } from "@/i18n/translate-text";
import { appConfirmWord } from "@/lib/app-confirm-word";
import { orpc } from "@/utils/orpc";
import { SdkKeysPage } from "./sdk-keys-page";

export function AgentTokensPage({ lang }: { lang: string }) {
  return (
    <SdkKeysPage
      lang={lang}
      agent
      agentDetails={(showSetup) => (
        <>
          <ConnectedApps lang={lang} />
          <AgentSetup defaultOpen={showSetup} />
        </>
      )}
    />
  );
}

function AgentSetup({ defaultOpen }: { defaultOpen: boolean }) {
  const { t } = useTranslation("agents");
  const url = new URL("/mcp", env.VITE_SERVER_URL).href;
  return (
    <AdvancedSection
      data-connect-agent=""
      title={t("connect.title")}
      summary={t("connect.summary")}
      defaultOpen={defaultOpen}
      gridClassName="lg:grid-cols-1"
    >
      <div className="flex min-w-0 flex-col gap-3">
        <p className="text-sm font-medium">{t("connect.description")}</p>
        <CopyField value={url} copyLabel={t("connect.copyUrl")} />
        <p className="text-sm text-muted-foreground">{t("connect.protocol")}</p>
        <p className="text-sm">{t("connect.oauth")}</p>
        <p className="text-sm font-medium">{t("connect.claudeLabel")}</p>
        <CodeSnippet
          code={`claude mcp add --transport http wssp ${url}`}
          copyLabel={t("connect.copyCommand")}
          wrap
        />
        <p className="text-sm font-medium">{t("connect.codexLabel")}</p>
        <CodeSnippet
          code={`[mcp_servers.wssp]\nurl = "${url}"\nbearer_token_env_var = "WSSP_AGENT_TOKEN"`}
          copyLabel={t("connect.copyConfig")}
          wrap
        />
        <p className="text-sm text-muted-foreground">{t("connect.token")}</p>
      </div>
    </AdvancedSection>
  );
}
function ConnectedApps({ lang }: { lang: string }) {
  const { t, i18n } = useTranslation("agents");
  const grants = useInfiniteQuery({
    ...orpc.mcpGrants.list.infiniteOptions({
      input: (cursor: string | undefined) => ({ limit: 20, cursor }),
      initialPageParam: undefined as string | undefined,
      getNextPageParam: (page) => page.nextCursor ?? undefined,
    }),
    meta: { skipGlobalErrorToast: true },
  });
  useTwoFactorRedirectOnError(lang, [grants.error]);
  return (
    <section aria-labelledby="connected-apps-title" className="flex min-w-0 flex-col gap-3">
      <h2 id="connected-apps-title" className="font-heading text-lg font-semibold">
        {t("apps.title")}
      </h2>
      <QueryBoundary
        query={{ ...grants, data: grants.data?.pages.flatMap((page) => page.items) }}
        skeleton={<SkeletonList count={2} />}
      >
        {(items) => (
          <>
            {items.length === 0 ? (
              <EmptyState
                className="rounded-xl border px-4"
                title={t("apps.emptyTitle")}
                description={t("apps.emptyDescription")}
              />
            ) : (
              <ul aria-labelledby="connected-apps-title" className="flex min-w-0 flex-col gap-3">
                {items.map((grant) => (
                  <ConnectedApp
                    key={grant.id}
                    lang={lang}
                    locale={i18n.language ?? lang}
                    grant={grant}
                  />
                ))}
              </ul>
            )}
            <LoadMore
              hasNextPage={grants.hasNextPage}
              isFetchingNextPage={grants.isFetchingNextPage}
              onLoadMore={() => void grants.fetchNextPage()}
            />
          </>
        )}
      </QueryBoundary>
    </section>
  );
}
type Grant = Awaited<ReturnType<typeof orpc.mcpGrants.list.call>>["items"][number];
function ConnectedApp({ lang, locale, grant }: { lang: string; locale: string; grant: Grant }) {
  const { t } = useTranslation(["agents", "credentials", "sdkKeys"]);
  const client = useQueryClient();
  const revoke = useRevoke(
    lang,
    (id) => orpc.mcpGrants.revoke.call({ id }),
    t("agents:apps.revoked"),
    () => void client.invalidateQueries({ queryKey: orpc.mcpGrants.list.key() }),
  );
  const fallback = t("agents:apps.unnamed");
  const name = grant.clientName ?? fallback;
  const revokeAction = t("agents:apps.revokeAction");
  const confirmWord = appConfirmWord(name, fallback);
  return (
    <li className="flex min-w-0 flex-col gap-3 rounded-xl border bg-card p-4 text-card-foreground">
      <div className="flex min-w-0 flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 flex-1">
          <p className="font-medium [overflow-wrap:anywhere]">
            <BidiText>{name}</BidiText>
          </p>
          <p className="break-all font-mono text-xs text-muted-foreground">{grant.clientId}</p>
        </div>
        <Button
          type="button"
          size="touch"
          variant="destructive"
          aria-label={t("credentials:revoke.fullActionNamed", { action: revokeAction, name })}
          disabled={revoke.mutation.isPending}
          onClick={() => revoke.setConfirming(true)}
        >
          {revokeAction}
        </Button>
      </div>
      <ul aria-label={t("sdkKeys:list.scopes")} className="flex min-w-0 flex-wrap gap-1.5">
        {grant.SdkKey.scopes.map((scope) => (
          <li
            key={scope}
            data-scope={scope}
            title={scope}
            className="inline-flex items-center rounded-sm border px-2 py-0.5 text-xs"
          >
            {/* A scope this build has no title for (a newer server) shows as its id. */}
            {translateOrRaw(t, `sdkKeys:scopeTitle.${scope.replace(":", ".")}`, scope)}
          </li>
        ))}
      </ul>
      <dl className="grid min-w-0 gap-3 text-sm sm:grid-cols-3">
        <div className="min-w-0">
          <dt className="text-xs text-muted-foreground">{t("sdkKeys:form.resources")}</dt>
          <dd>{t(`sdkKeys:form.mode.${grant.SdkKey.resourceMode}`)}</dd>
        </div>
        <div className="min-w-0">
          <dt className="text-xs text-muted-foreground">{t("sdkKeys:form.pools")}</dt>
          <dd>{t(`sdkKeys:poolMode.${grant.SdkKey.poolMode}`)}</dd>
        </div>
        <div className="min-w-0">
          <dt className="text-xs text-muted-foreground">{t("sdkKeys:list.sandboxes")}</dt>
          <dd>
            {t(grant.SdkKey.ownSandboxesOnly ? "agents:apps.ownOnly" : "agents:apps.allSandboxes")}
          </dd>
        </div>
      </dl>
      <CredentialDates
        createdAt={grant.createdAt}
        lastUsedAt={grant.SdkKey.lastUsedAt}
        now={Date.now()}
        locale={locale}
      />
      {revoke.problem ? (
        <p role="alert" className="text-sm text-destructive">
          {t(`credentials:problem.${revoke.problem}`)}
        </p>
      ) : null}
      <ConfirmDeleteDialog
        open={revoke.confirming}
        onOpenChange={revoke.setConfirming}
        title={translateText(t, "agents:apps.revokeTitle", { name })}
        description={t("agents:apps.revokeDescription")}
        confirmToken={confirmWord}
        typePrompt={t(
          confirmWord === name ? "agents:apps.typePrompt" : "agents:apps.typePromptWord",
        )}
        copyAriaLabel={t("agents:apps.copyWord")}
        confirmLabel={t("agents:apps.revokeAction")}
        pendingLabel={t("credentials:revoke.pending")}
        isPending={revoke.mutation.isPending}
        onConfirm={() => revoke.mutation.mutate(grant.id)}
      />
    </li>
  );
}
