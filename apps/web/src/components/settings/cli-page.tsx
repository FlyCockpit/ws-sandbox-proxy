import { useInfiniteQuery } from "@tanstack/react-query";
import type { AppRouterClient } from "@wssp/api/routers/index";
import { env } from "@wssp/env/web";
import { BidiText } from "@wssp/ui/components/bidi-text";
import { Button } from "@wssp/ui/components/button";
import { useTranslation } from "react-i18next";
import { ConfirmDeleteDialog } from "@/components/confirm-delete-dialog";
import { CredentialDates, useRevoke } from "@/components/credentials/credential-parts";
import { DASHBOARD_PAGE_LIMIT } from "@/components/dashboard/resource-list";
import { EmptyState } from "@/components/empty-state";
import { Command } from "@/components/hosts/add-host-page";
import { InlineRetry } from "@/components/inline-retry";
import { LoadMore } from "@/components/load-more";
import { PageHeader } from "@/components/page-shell";
import { SettingsBackLink } from "@/components/settings/settings-back-link";
import { SkeletonList } from "@/components/skeleton-list";
import { WideContent } from "@/components/wide-content";
import { useTwoFactorRedirectOnError } from "@/hooks/use-two-factor-redirect";
import { isolateDisplayList } from "@/i18n/interpolation";
import { hostCommands, shellWord } from "@/lib/host-status";
import { isQueryAccessError } from "@/lib/query-access-error";
import { orpc } from "@/utils/orpc";

type Key = Awaited<ReturnType<AppRouterClient["sdkKeys"]["list"]>>["items"][number];

export function CliPage({ lang }: { lang: string }) {
  const { t, i18n } = useTranslation(["settings", "sdkKeys", "credentials"]);
  const keys = useInfiniteQuery({
    ...orpc.sdkKeys.list.infiniteOptions({
      input: (cursor: string | undefined) => ({
        limit: DASHBOARD_PAGE_LIMIT,
        cursor,
        origin: "CLI_LOGIN",
        activeOnly: true,
      }),
      initialPageParam: undefined as string | undefined,
      getNextPageParam: (page: { nextCursor: string | null }) => page.nextCursor ?? undefined,
    }),
    meta: { skipGlobalErrorToast: true },
  });
  useTwoFactorRedirectOnError(lang, [keys.error]);
  const now = Date.now();
  const rows = (isQueryAccessError(keys.error) ? undefined : keys.data)?.pages.flatMap(
    (page) => page.items,
  );
  return (
    <div className="flex min-w-0 flex-col gap-6">
      <PageHeader
        back={<SettingsBackLink lang={lang} />}
        title={t("settings:cli.title")}
        description={t("settings:cli.intro")}
      />
      <section className="flex min-w-0 flex-col gap-3">
        <h2 className="font-heading text-lg font-semibold">{t("settings:cli.install")}</h2>
        <WideContent>
          <Command
            value={hostCommands(env.VITE_SERVER_URL).install}
            copyLabel={t("settings:cli.copyInstall")}
          />
        </WideContent>
      </section>
      <section className="flex min-w-0 flex-col gap-3">
        <h2 className="font-heading text-lg font-semibold">{t("settings:cli.login")}</h2>
        <WideContent>
          <Command
            value={`wssp login --server ${shellWord(env.VITE_SERVER_URL)} --access write`}
            copyLabel={t("settings:cli.copyLogin")}
          />
        </WideContent>
        <p className="max-w-prose text-sm text-muted-foreground">{t("settings:cli.guidance")}</p>
      </section>
      <section className="flex min-w-0 flex-col gap-3">
        <h2 className="font-heading text-lg font-semibold">{t("settings:cli.sessions")}</h2>
        {keys.isPending ? (
          <SkeletonList layout="resource" count={2} className="rounded-xl border" />
        ) : null}
        {keys.isError ? <InlineRetry onRetry={() => void keys.refetch()} /> : null}
        {rows?.length === 0 && !keys.hasNextPage && !keys.isError ? (
          <EmptyState
            className="rounded-xl border px-4"
            title={t("settings:cli.emptyTitle")}
            description={t("settings:cli.emptyDescription")}
          />
        ) : null}
        <ul className="flex min-w-0 flex-col gap-3">
          {rows?.map((key) => (
            <CliKey
              key={key.id}
              item={key}
              lang={lang}
              locale={i18n.resolvedLanguage ?? lang}
              now={now}
            />
          ))}
        </ul>
        <LoadMore
          hasNextPage={!!keys.hasNextPage}
          isFetchingNextPage={keys.isFetchingNextPage}
          onLoadMore={() => void keys.fetchNextPage()}
        />
      </section>
    </div>
  );
}

function CliKey({
  item,
  lang,
  locale,
  now,
}: {
  item: Key;
  lang: string;
  locale: string;
  now: number;
}) {
  const { t } = useTranslation(["settings", "sdkKeys", "credentials"]);
  const revokeAction = t("settings:cli.revoke");
  const revoke = useRevoke(
    lang,
    (id) => orpc.sdkKeys.revoke.call({ id }),
    t("sdkKeys:revoke.done"),
    (client) => void client.invalidateQueries({ queryKey: orpc.sdkKeys.list.key() }),
  );
  return (
    <li
      data-cli-session={item.id}
      className="flex min-w-0 flex-col gap-3 rounded-xl border bg-card p-4 text-card-foreground"
    >
      <div className="flex min-w-0 flex-wrap items-start justify-between gap-2">
        <h3 className="min-w-0 flex-1 font-semibold [overflow-wrap:anywhere]">
          <BidiText>{item.name}</BidiText>
        </h3>
        <Button
          type="button"
          size="touch"
          variant="destructive"
          aria-label={t("credentials:revoke.fullActionNamed", {
            action: revokeAction,
            name: item.name,
          })}
          disabled={revoke.mutation.isPending}
          onClick={() => revoke.setConfirming(true)}
        >
          {revokeAction}
        </Button>
      </div>
      <dl className="grid min-w-0 gap-3 text-sm sm:grid-cols-2">
        <div className="min-w-0">
          <dt className="text-xs text-muted-foreground">{t("settings:cli.access")}</dt>
          <dd>
            {t(
              item.scopes.includes("sandboxes:create") ? "settings:cli.write" : "settings:cli.read",
            )}
          </dd>
        </div>
        <div className="min-w-0">
          <dt className="text-xs text-muted-foreground">{t("settings:cli.pools")}</dt>
          <dd className="break-words">
            {item.poolMode === "ALL_USABLE"
              ? t("settings:cli.allPools")
              : isolateDisplayList(
                  item.poolAllowlist.map((pool) => pool.label),
                  ", ",
                ) || t("sdkKeys:list.none")}
          </dd>
        </div>
      </dl>
      <CredentialDates
        createdAt={item.createdAt}
        expiresAt={item.expiresAt}
        lastUsedAt={item.lastUsedAt}
        now={now}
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
        title={t("sdkKeys:revoke.title", { name: item.name })}
        description={t("sdkKeys:revoke.description")}
        confirmToken={item.name}
        typePrompt={t("settings:cli.typePrompt")}
        copyAriaLabel={t("settings:cli.copyName")}
        confirmLabel={t("settings:cli.revoke")}
        pendingLabel={t("credentials:revoke.pending")}
        isPending={revoke.mutation.isPending}
        onConfirm={() => revoke.mutation.mutate(item.id)}
      />
    </li>
  );
}
