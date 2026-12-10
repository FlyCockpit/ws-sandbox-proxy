import { useForm, useStore } from "@tanstack/react-form";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@wssp/ui/components/alert-dialog";
import { Button } from "@wssp/ui/components/button";
import { CodeSnippet } from "@wssp/ui/components/code-snippet";
import { TextField } from "@wssp/ui/components/text-field";
import { useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import { z } from "zod";
import { InlineRetry } from "@/components/inline-retry";
import { LoadMore } from "@/components/load-more";
import { PageHeader } from "@/components/page-shell";
import { SkeletonList } from "@/components/skeleton-list";
import { TerminalPanel } from "@/components/terminal-panel";
import { useAuthSession } from "@/hooks/use-auth-session";
import { useHostUpdateOverview } from "@/hooks/use-host-update-overview";
import { useRerenderAt } from "@/hooks/use-rerender-at";
import { useSensitiveAccessUnavailable } from "@/hooks/use-sensitive-access-unavailable";
import { useStatusClock } from "@/hooks/use-status-clock";
import { useTwoFactorRedirect, useTwoFactorRedirectOnError } from "@/hooks/use-two-factor-redirect";
import { formatDateTime } from "@/lib/format-date-time";
import { nextHostStateChangeAt, nextHostsExpiryObservationChangeAt } from "@/lib/host-status";
import { formatLeaseDuration, isUnlimitedLeaseEnd } from "@/lib/lease-duration";
import { createIdleBackoff } from "@/lib/poll-backoff";
import { isQueryAccessError } from "@/lib/query-access-error";
import { orpc } from "@/utils/orpc";
import { HostAgentAccess, QueuedHostCommands } from "./host-agent-access";
import { HostAuditList } from "./host-audit-list";
import { HostImageCacheCard } from "./host-image-cache-card";
import { HostUpdateCard } from "./host-update-card";
import { HostsBackLink } from "./hosts-back-link";
import { HostCard } from "./hosts-page";

/** The detail page's sections, in page order; "On this page" links to each. */
const HOST_SECTIONS = ["overview", "capacity", "network", "update", "access", "images"] as const;
const HOST_DETAIL_BUSY_MS = 5_000;
/** Connected hosts with storage pools keep reports inside the 15 s freshness window. */
const HOST_DETAIL_STORAGE_CONNECTED_MAX_MS = 10_000;
const HOST_DETAIL_CONNECTED_MAX_MS = 20_000;
const HOST_DETAIL_IDLE_MAX_MS = 60_000;

type HostDetailData = Awaited<ReturnType<typeof orpc.sandboxHosts.getHost.call>>;

const hostDetailRefetchInterval = createIdleBackoff<HostDetailData>({
  baseMs: HOST_DETAIL_STORAGE_CONNECTED_MAX_MS,
  maxMs: HOST_DETAIL_IDLE_MAX_MS,
  busyMs: HOST_DETAIL_BUSY_MS,
  isBusy: (data) =>
    Boolean(
      data &&
        (data.deletionRequestedAt != null ||
          data.draining ||
          data.expiryObservation?.state === "checking"),
    ),
  maxMsFor: (data) => {
    if (data?.status !== "CONNECTED") return HOST_DETAIL_IDLE_MAX_MS;
    return data.storagePools.length > 0
      ? HOST_DETAIL_STORAGE_CONNECTED_MAX_MS
      : HOST_DETAIL_CONNECTED_MAX_MS;
  },
  fingerprint: (data) =>
    data
      ? JSON.stringify([
          data.id,
          data.label,
          data.status,
          data.draining,
          data.drainOffload,
          data.liveSandboxCount,
          data.deletionRequestedAt,
          data.quarantinedAt,
          data.expiryObservation?.state ?? null,
          data.storagePools.map((p) => [p.id, p.health, p.draining, p.diskReservedGiB, p.reason]),
          data.recentAudit.length,
        ])
      : "",
});

export function HostDetailPage({ hostId, lang }: { hostId: string; lang: string }) {
  const { t } = useTranslation(["hosts", "terminal"]);
  const host = useQuery({
    ...orpc.sandboxHosts.getHost.queryOptions({ input: { id: hostId } }),
    refetchIntervalInBackground: false,
    refetchInterval: hostDetailRefetchInterval,
    meta: { skipGlobalErrorToast: true },
  });
  useTwoFactorRedirectOnError(lang, [host.error]);
  const updates = useHostUpdateOverview();
  const now = useStatusClock(host.dataUpdatedAt, host.isFetching);
  const observationNow = Date.now();
  useRerenderAt(nextHostStateChangeAt(host.data ? [host.data] : [], now));
  useRerenderAt(nextHostsExpiryObservationChangeAt(host.data ? [host.data] : [], observationNow));
  if (host.isPending) return <SkeletonList count={3} />;
  if ((host.isError && isQueryAccessError(host.error)) || !host.data)
    return (
      <div className="flex min-w-0 flex-col gap-4">
        <HostsBackLink lang={lang} />
        <InlineRetry message={t("hosts:loadFailed")} onRetry={() => void host.refetch()} />
      </div>
    );
  const deleting = host.data.deletionRequestedAt != null;
  return (
    <div className="flex min-w-0 flex-col gap-6">
      {host.isError ? (
        <InlineRetry message={t("hosts:loadFailed")} onRetry={() => void host.refetch()} />
      ) : null}
      <PageHeader
        back={<HostsBackLink lang={lang} />}
        title={host.data.label}
        description={host.data.slug !== host.data.label ? host.data.slug : undefined}
      />
      <nav
        aria-label={t("hosts:sections.onThisPage")}
        data-host-toc=""
        className="flex min-w-0 flex-wrap items-center gap-x-1 gap-y-1 text-sm"
      >
        <span className="me-1 text-muted-foreground">{t("hosts:sections.onThisPage")}</span>
        {HOST_SECTIONS.filter((id) => !(deleting && id === "network")).map((id) => (
          <a
            key={id}
            href={`#host-${id}`}
            className="inline-flex min-h-11 items-center rounded-md px-2 font-medium underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            {t(`hosts:sections.${id}`)}
          </a>
        ))}
      </nav>
      <ul aria-label={t("hosts:title")} className="min-w-0">
        <HostCard
          host={host.data}
          updateView={
            updates.isError && isQueryAccessError(updates.error)
              ? undefined
              : updates.data?.hosts.find((view) => view.hostId === hostId)
          }
          lang={lang}
          now={now}
          observationNow={observationNow}
          locale={lang}
          overviewExtra={
            host.data.lease ? (
              <HostLease lease={host.data.lease} draining={host.data.draining} lang={lang} />
            ) : null
          }
        />
      </ul>
      <div id="host-update" className="min-w-0 scroll-mt-4">
        <HostUpdateCard hostId={hostId} overview={updates} />
      </div>
      <section
        id="host-access"
        aria-labelledby="host-access-title"
        className="flex min-w-0 scroll-mt-4 flex-col gap-6"
      >
        <h2 id="host-access-title" className="text-base font-semibold">
          {t("hosts:sections.access")}
        </h2>
        <HostAgentAccess host={host.data} lang={lang} />
        <QueuedHostCommands hostId={hostId} lang={lang} policy={host.data.terminalPolicy} />
        <HostAuditList
          entries={host.data.recentAudit}
          lang={lang}
          onRetry={() => void host.refetch()}
        />
        <HostGuests hostId={hostId} lang={lang} />
        <div className="flex min-w-0 flex-col gap-3">
          <HostTerminal
            key={`${hostId}:${host.data.terminalPolicy?.policyRevision ?? "offline"}`}
            hostId={hostId}
            name={host.data.label}
            lang={lang}
            policy={host.data.terminalPolicy}
          />
        </div>
      </section>
      <div id="host-images" className="min-w-0 scroll-mt-4">
        <HostImageCacheCard hostId={hostId} lang={lang} />
      </div>
    </div>
  );
}
/**
 * Read-only host lease ceiling (set on the machine with the CLI, never from
 * the dashboard) and, while draining, when the host will be empty.
 */
function HostLease({
  lease,
  draining,
  lang,
}: {
  lease: {
    ceilingMs: number | null;
    drain: { live: number; unlimited: number; emptyBy: Date | string | null };
  };
  draining: boolean;
  lang: string;
}) {
  const { t } = useTranslation(["hosts"]);
  return (
    <section aria-labelledby="host-lease" className="flex min-w-0 flex-col gap-2">
      <h3 id="host-lease" className="text-base font-semibold">
        {t("hosts:lease.title")}
      </h3>
      <p data-host-lease-ceiling="">
        <Trans
          t={t}
          i18nKey="hosts:lease.ceiling"
          values={{
            value:
              lease.ceilingMs === null
                ? t("hosts:lease.unlimited")
                : formatLeaseDuration(lease.ceilingMs, lang),
          }}
          components={{ code: <code className="whitespace-nowrap" /> }}
        />
      </p>
      <p className="text-sm text-muted-foreground">{t("hosts:lease.ceilingHint")}</p>
      {draining ? (
        <p data-host-drain="">
          {lease.drain.unlimited > 0
            ? t("hosts:lease.drainNever", { count: lease.drain.unlimited })
            : lease.drain.live === 0 || lease.drain.emptyBy === null
              ? t("hosts:lease.drainEmpty")
              : t("hosts:lease.drainBy", {
                  date: formatDateTime(lease.drain.emptyBy, lang),
                })}
        </p>
      ) : null}
    </section>
  );
}

/** Run in a local login on the host; the only way host terminals turn on. */
const HOST_TERMINAL_ON_COMMAND = "wssp host config set-host-terminal on";

type Policy = {
  hostTerminal: boolean;
  requireHostTerminalTotp: boolean;
  policyRevision: number;
} | null;
export function HostTerminal({
  hostId,
  lang,
  policy,
  typeCommand,
  pretypeOnAttach,
  name,
  maximizable,
}: {
  /** False inside a dialog (see TerminalPanel). */
  maximizable?: boolean;
  hostId: string;
  /** The picker's label on phones (the host's label). */
  name?: string;
  lang: string;
  policy: Policy;
  typeCommand?: string;
  pretypeOnAttach?: boolean;
}) {
  const { t } = useTranslation(["terminal", "hosts", "common"]);
  const unavailable = useSensitiveAccessUnavailable();
  const { state: auth } = useAuthSession();
  const client = useQueryClient();
  const redirect = useTwoFactorRedirect(lang);
  const [confirmingRaise, setConfirmingRaise] = useState(false);
  const raise = useMutation({
    ...orpc.hostTerminals.raiseHostTerminalTotp.mutationOptions(),
    meta: { skipGlobalErrorToast: true },
    onSuccess: () => void client.invalidateQueries({ queryKey: orpc.sandboxHosts.getHost.key() }),
    onError: (error) => {
      redirect(error);
    },
  });
  const form = useForm({
    defaultValues: { code: "" },
    validators: {
      onChange: z.object({ code: z.string().regex(/^\d{6}$/, t("terminal:host.invalidCode")) }),
    },
  });
  const code = useStore(form.store, (state) => state.values.code);
  const required = policy?.requireHostTerminalTotp !== false;
  const needsEnrollment =
    required && auth.status === "authenticated" && auth.session.user.twoFactorEnabled !== true;
  if (unavailable)
    return (
      <p role="status" data-sensitive-unavailable="" className="text-sm text-muted-foreground">
        {t("terminal:host.sensitiveAccessUnavailable")}
      </p>
    );
  // Turned off at the node: no code form or Attach that can only fail, just
  // how to turn it on (only at the node; the dashboard can never raise it).
  if (policy && !policy.hostTerminal)
    return (
      <section
        data-host-terminal-off=""
        aria-labelledby={`${hostId}-host-terminal-off`}
        className="flex min-w-0 flex-col gap-2 rounded-xl border p-4"
      >
        <h3 id={`${hostId}-host-terminal-off`} className="text-sm font-medium">
          {t("terminal:host.title")}
        </h3>
        <p className="text-sm text-muted-foreground">{t("terminal:host.offHint")}</p>
        <CodeSnippet code={HOST_TERMINAL_ON_COMMAND} copyLabel={t("terminal:host.copyOnCommand")} />
      </section>
    );
  return (
    <>
      {policy?.hostTerminal ? (
        <>
          <p className="text-sm text-muted-foreground">{t("terminal:host.enabled")}</p>
          <p className="text-sm text-muted-foreground">
            {t(required ? "terminal:host.required" : "terminal:host.optional")}
          </p>
          {!required ? (
            <div>
              <Button
                type="button"
                variant="outline"
                size="touch"
                disabled={raise.isPending}
                onClick={() => {
                  raise.reset();
                  setConfirmingRaise(true);
                }}
              >
                {t("terminal:host.raise")}
              </Button>
            </div>
          ) : null}
          {raise.isPending ? (
            <p role="status" className="text-sm text-muted-foreground">
              {t("terminal:host.unconfirmed")}
            </p>
          ) : null}
          {raise.isSuccess ? (
            <p role="status" className="text-sm text-muted-foreground">
              {t(raise.data.confirmed ? "terminal:host.confirmed" : "terminal:host.unconfirmed")}
            </p>
          ) : null}
          {raise.isError ? (
            <p role="alert" className="text-sm text-destructive">
              {t("terminal:host.raiseFailed")}
            </p>
          ) : null}
          <AlertDialog
            open={confirmingRaise && !required}
            onOpenChange={(open) => {
              if (!raise.isPending) setConfirmingRaise(open);
            }}
          >
            <AlertDialogContent className="max-w-[calc(100%-2rem)]! sm:max-w-md! data-[size=default]:max-w-[calc(100%-2rem)]! data-[size=default]:sm:max-w-md! data-[size=sm]:max-w-[calc(100%-2rem)]!">
              <AlertDialogHeader>
                <AlertDialogTitle>{t("terminal:host.raiseConfirmTitle")}</AlertDialogTitle>
                <AlertDialogDescription>
                  {t("terminal:host.raiseConfirmDescription")}
                </AlertDialogDescription>
              </AlertDialogHeader>
              <AlertDialogFooter className="sm:flex-wrap">
                <AlertDialogCancel className="min-h-11 w-full sm:w-auto">
                  {t("common:actions.cancel")}
                </AlertDialogCancel>
                <AlertDialogAction
                  className="min-h-11 w-full sm:w-auto"
                  disabled={raise.isPending}
                  onClick={() => {
                    if (raise.isPending) return;
                    setConfirmingRaise(false);
                    raise.mutate({ id: hostId });
                  }}
                >
                  {t("terminal:host.raiseConfirmAction")}
                </AlertDialogAction>
              </AlertDialogFooter>
            </AlertDialogContent>
          </AlertDialog>
        </>
      ) : null}
      <TerminalPanel
        name={name}
        maximizable={maximizable}
        typeCommand={typeCommand}
        pretypeOnAttach={pretypeOnAttach}
        hostId={hostId}
        lang={lang}
        available={
          policy?.hostTerminal === true && !needsEnrollment && (!required || /^\d{6}$/.test(code))
        }
        unavailableMessage={policy === null ? t("terminal:host.offline") : null}
        attachCode={() => {
          const value = required ? form.getFieldValue("code") : undefined;
          form.reset();
          return value;
        }}
        onAttempt={() => form.reset()}
        beforeAttach={
          policy?.hostTerminal && required ? (
            needsEnrollment ? (
              <div className="flex flex-col gap-2">
                <p className="text-sm text-muted-foreground">{t("terminal:host.enrollment")}</p>
                <Link
                  to="/$lang/settings/security"
                  params={{ lang }}
                  data-host-terminal-enroll=""
                  className="inline-flex min-h-11 items-center text-sm underline"
                >
                  {t("terminal:host.enroll")}
                </Link>
              </div>
            ) : (
              <div className="flex flex-col gap-3">
                <p className="text-sm text-muted-foreground">{t("terminal:host.fresh")}</p>
                <form.Field name="code">
                  {(field) => (
                    <TextField
                      field={field}
                      label={t("terminal:host.code")}
                      autoComplete="one-time-code"
                      inputMode="numeric"
                      type="password"
                      maxLength={6}
                      inputClassName="min-h-11"
                    />
                  )}
                </form.Field>
              </div>
            )
          ) : undefined
        }
      />
    </>
  );
}

function HostGuests({ hostId, lang }: { hostId: string; lang: string }) {
  const { t } = useTranslation("hosts");
  const guests = useInfiniteQuery({
    ...orpc.sandboxHosts.listHostGuests.infiniteOptions({
      input: (cursor: string | undefined) => ({ id: hostId, cursor, limit: 20 }),
      initialPageParam: undefined as string | undefined,
      getNextPageParam: (page) => page.nextCursor ?? undefined,
    }),
    meta: { skipGlobalErrorToast: true },
  });
  return (
    <section aria-labelledby="host-guests-title" className="flex min-w-0 flex-col gap-2">
      <h3 id="host-guests-title" className="font-semibold">
        {t("hosts:sharing.foreignGuests")}
      </h3>
      {guests.data?.pages[0]?.items.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t("hosts:sharing.noForeignGuests")}</p>
      ) : null}
      <ul className="flex min-w-0 flex-col gap-2">
        {guests.data?.pages
          .flatMap((p) => p.items)
          .map((guest) => (
            <li key={guest.id} className="break-all rounded-lg border p-3 text-sm">
              {guest.id} · {t(`hosts:sharing.purpose.${guest.purpose}`)} ·{" "}
              {t(`hosts:guestStates.${guest.state}`)} ·{" "}
              {t("hosts:sharing.guestAllocation", {
                memory: guest.memoryMiB,
                vcpu: guest.cpuCount,
                disk: guest.diskGiB,
              })}{" "}
              ·{" "}
              {t("hosts:sharing.expires", {
                date:
                  guest.leaseExpiresAt && !isUnlimitedLeaseEnd(guest.leaseExpiresAt)
                    ? formatDateTime(guest.leaseExpiresAt, lang)
                    : t("hosts:sharing.unlimited"),
              })}
            </li>
          ))}
      </ul>
      {guests.isError ? (
        <InlineRetry
          message={t("hosts:sharing.foreignGuestsLoadFailed")}
          onRetry={() => void guests.refetch()}
        />
      ) : null}
      <LoadMore
        hasNextPage={guests.hasNextPage}
        isFetchingNextPage={guests.isFetchingNextPage}
        onLoadMore={() => void guests.fetchNextPage()}
      />
    </section>
  );
}
