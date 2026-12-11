import { useForm } from "@tanstack/react-form";
import { useInfiniteQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { INCUS_TESTED_SERIES, VM_SIZE_LIMITS } from "@wssp/api/sandbox/contracts";
import { env } from "@wssp/env/web";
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
import { Badge } from "@wssp/ui/components/badge";
import { BidiText } from "@wssp/ui/components/bidi-text";
import { Button, buttonVariants } from "@wssp/ui/components/button";
import { CopyField } from "@wssp/ui/components/copy-field";
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@wssp/ui/components/sheet";
import { toast } from "@wssp/ui/components/sileo";
import { Switch } from "@wssp/ui/components/switch";
import { TextField } from "@wssp/ui/components/text-field";
import { cn } from "@wssp/ui/lib/utils";
import { Plus } from "lucide-react";
import { type ReactNode, useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import z from "zod";
import { AdvancedDetails } from "@/components/advanced-details";
import { ConfirmDeleteDialog } from "@/components/confirm-delete-dialog";
import { CopyableId } from "@/components/copyable-id";
import { DASHBOARD_PAGE_LIMIT } from "@/components/dashboard/resource-list";
import { EmptyState } from "@/components/empty-state";
import { EnrollHost } from "@/components/hosts/add-host-page";
import {
  formatGiB,
  type HostItem,
  HostRelayBadge,
  HostRow,
  Meter,
  Pill,
  STATE_TONE,
} from "@/components/hosts/host-row";
import { HostsTabs } from "@/components/hosts/hosts-tabs";
import { LoadMore } from "@/components/load-more";
import { PageActions } from "@/components/page-actions";
import { PageHeader } from "@/components/page-shell";
import { QueryBoundary } from "@/components/query-boundary";
import { SettingsBackLink } from "@/components/settings/settings-back-link";
import { SkeletonList } from "@/components/skeleton-list";
import { useHostUpdateOverview } from "@/hooks/use-host-update-overview";
import { useRerenderAt } from "@/hooks/use-rerender-at";
import { useStatusClock } from "@/hooks/use-status-clock";
import { displayTextCheck } from "@/lib/display-text";
import { docsUrl } from "@/lib/docs-links";
import { formatBytes } from "@/lib/format-bytes";
import { dateTimeTitle } from "@/lib/format-date-time";
import {
  formatAge,
  GUARD_FIREWALL_COMMAND,
  GUARD_INSTALL_COMMAND,
  GUEST_SUDO_FOR_OTHERS_COMMAND,
  HOST_STATUS_REFETCH_MS,
  type HostMutationProblem,
  hostCapacityState,
  hostCommands,
  hostConnectionState,
  hostDeleteBlocker,
  hostDrainBadge,
  hostEgressBlocker,
  hostExpiryObservationDisplayState,
  hostForgettable,
  hostForgetUnsafeSandboxes,
  hostGuardState,
  hostMutationProblem,
  nextHostStateChangeAt,
  nextHostsExpiryObservationChangeAt,
  OPEN_EGRESS_FOR_OTHERS_COMMAND,
  type StorageSummary,
  storageDisplayState,
  toMs,
} from "@/lib/host-status";
import type { HostUpdateView } from "@/lib/host-update";
import { createIdleBackoff } from "@/lib/poll-backoff";
import { isQueryAccessError } from "@/lib/query-access-error";
import { orpc } from "@/utils/orpc";
import { HostUpdateAllCard } from "./host-update-all-card";
import { HostUpdateBadges } from "./host-update-badges";

/**
 * Hosts dashboard (C44): the owner's hosts with connection freshness,
 * capacity, drain state and daemon metadata, plus label edit, drain
 * and delete. The browser never holds a host credential here and provides
 * owner-only host-detail links; every mutation is decided by the server, and any
 * refusal is explained and followed by a refetch.
 */

/** Refetch cadence; the stale transition itself is timer-driven (see useRerenderAt). */
const HOSTS_REFETCH_MS = HOST_STATUS_REFETCH_MS;
/** Backed-off ceiling while a live host needs heartbeats inside the 30 s window. */
const HOSTS_CONNECTED_MAX_REFETCH_MS = 20_000;
/** Backed-off ceiling when no host is connected, reconnecting, or deleting. */
const HOSTS_IDLE_MAX_REFETCH_MS = 120_000;

function hostMeaningfulFingerprint(host: HostItem): string {
  return JSON.stringify([
    host.id,
    host.label,
    host.status,
    host.draining,
    host.drainOffload,
    host.liveSandboxCount,
    host.deletionRequestedAt,
    host.quarantinedAt,
    host.expiryObservation?.state ?? null,
    host.storagePools.map((p) => [p.id, p.health, p.draining, p.diskReservedGiB, p.reason]),
  ]);
}

function hostHasPendingTransition(host: HostItem): boolean {
  return host.deletionRequestedAt != null || host.expiryObservation?.state === "checking";
}

const hostsListRefetchInterval = createIdleBackoff<{ pages: readonly { items: HostItem[] }[] }>({
  baseMs: HOSTS_REFETCH_MS,
  maxMs: HOSTS_IDLE_MAX_REFETCH_MS,
  busyMs: HOSTS_REFETCH_MS,
  isBusy: (data) => data?.pages.some((page) => page.items.some(hostHasPendingTransition)) ?? false,
  maxMsFor: (data) =>
    data?.pages.some((page) => page.items.some((host) => host.status === "CONNECTED"))
      ? HOSTS_CONNECTED_MAX_REFETCH_MS
      : HOSTS_IDLE_MAX_REFETCH_MS,
  fingerprint: (data) =>
    data ? data.pages.flatMap((page) => page.items.map(hostMeaningfulFingerprint)).join("|") : "",
});

const QUARANTINE_REASONS = [
  "released_instance_present",
  "unknown_sandbox",
  "foreign_sandbox",
  "deleted_instance_present",
  "generation_ahead",
  "lease_ahead",
  "lease_regressed",
  "lease_mismatch",
] as const;

/** Server reason codes are a closed set; anything else reads as generic. */
function quarantineReasonKey(reason: string | null): (typeof QUARANTINE_REASONS)[number] | "other" {
  return QUARANTINE_REASONS.find((known) => known === reason) ?? "other";
}

function useInvalidateHosts() {
  const queryClient = useQueryClient();
  return () => void queryClient.invalidateQueries({ queryKey: orpc.sandboxHosts.listHosts.key() });
}

export function HostsPage({ lang }: { lang: string }) {
  const { t, i18n } = useTranslation(["hosts", "dashboard", "common"]);
  const query = useInfiniteQuery({
    ...orpc.sandboxHosts.listHosts.infiniteOptions({
      input: (cursor: string | undefined) => ({ limit: DASHBOARD_PAGE_LIMIT, cursor }),
      initialPageParam: undefined as string | undefined,
      getNextPageParam: (lastPage: { nextCursor: string | null }) =>
        lastPage.nextCursor ?? undefined,
    }),
    refetchIntervalInBackground: false,
    refetchInterval: hostsListRefetchInterval,
    // Coming back from a host's page shows current counts, never the
    // five-minute cached page.
    staleTime: 0,
    refetchOnMount: "always",
  });
  const updates = useHostUpdateOverview();
  const hosts = query.data?.pages.flatMap((page) => page.items);
  const now = useStatusClock(query.dataUpdatedAt);
  const observationNow = Date.now();
  useRerenderAt(nextHostStateChangeAt(hosts ?? [], now));
  useRerenderAt(nextHostsExpiryObservationChangeAt(hosts ?? [], observationNow));

  return (
    <div className="flex min-w-0 flex-col gap-6">
      <PageHeader
        back={<SettingsBackLink lang={lang} />}
        title={t("hosts:title")}
        description={t("hosts:description")}
        actions={
          // Always rendered (as Create pool is): a header action that is
          // there while the list loads is never removed under the pointer.
          <Link
            to="/$lang/settings/hosts/add"
            params={{ lang }}
            data-host-add=""
            className={cn(buttonVariants({ size: "touch" }), "self-start")}
          >
            <Plus aria-hidden="true" className="size-4" />
            {t("hosts:enroll.action")}
          </Link>
        }
      />
      <HostsTabs lang={lang} />
      {hosts && hosts.length > 0 ? <HostUpdateAllCard lang={lang} overview={updates} /> : null}
      <QueryBoundary
        query={{
          data: hosts,
          isPending: query.isPending,
          isError: query.isError,
          fetchStatus: query.fetchStatus,
          error: query.error,
          refetch: query.refetch,
        }}
        skeleton={<SkeletonList layout="resource" count={3} className="rounded-xl border" />}
        errorMessage={t("dashboard:list.loadFailed")}
        isEmpty={(rows) => rows.length === 0}
        empty={
          <div className="flex min-w-0 flex-col gap-3">
            <EmptyState
              className="rounded-xl border px-4"
              title={t("hosts:empty.title")}
              description={t("hosts:empty.description")}
            />
            <section
              aria-labelledby="hosts-enroll-title"
              className="flex min-w-0 flex-col gap-3 rounded-xl border bg-card p-4 text-card-foreground"
            >
              <h2 id="hosts-enroll-title" className="text-sm font-medium">
                {t("hosts:enroll.pageTitle")}
              </h2>
              <EnrollHost lang={lang} headingLevel="h3" />
            </section>
          </div>
        }
      >
        {(rows) => (
          <>
            <ul aria-label={t("hosts:listRegion")} className="flex min-w-0 flex-col gap-3">
              {rows.map((host) => (
                <HostRow
                  key={host.id}
                  host={host}
                  updateView={
                    updates.isError && isQueryAccessError(updates.error)
                      ? undefined
                      : updates.data?.hosts.find((view) => view.hostId === host.id)
                  }
                  now={now}
                  observationNow={observationNow}
                  lang={lang}
                  locale={i18n.language}
                />
              ))}
            </ul>
            <LoadMore
              hasNextPage={query.hasNextPage}
              isFetchingNextPage={query.isFetchingNextPage}
              onLoadMore={() => void query.fetchNextPage()}
            />
          </>
        )}
      </QueryBoundary>
    </div>
  );
}

export function HostCard({
  host,
  now,
  observationNow = now,
  lang,
  locale,
  overviewExtra,
  updateView,
}: {
  host: HostItem;
  now: number;
  observationNow?: number;
  lang: string;
  locale: string;
  /** Rendered at the end of the Overview section (host detail: the lifetime ceiling). */
  overviewExtra?: ReactNode;
  updateView?: HostUpdateView;
}) {
  const { t } = useTranslation(["hosts", "common"]);
  const invalidate = useInvalidateHosts();
  const [problem, setProblem] = useState<HostMutationProblem | null>(null);
  const [editing, setEditing] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [forgetting, setForgetting] = useState(false);
  const [unsafeSandboxes, setUnsafeSandboxes] = useState<string[]>([]);
  const [confirmingDrain, setConfirmingDrain] = useState(false);
  const [drainOffload, setDrainOffload] = useState(false);
  const state = hostConnectionState(host, now);
  const drainBadge = hostDrainBadge(host);
  const egressBlocker = state === "deleting" ? null : hostEgressBlocker(host);
  const guard = hostGuardState(host);
  const deleteBlocker = hostDeleteBlocker(host);
  const beat = toMs(host.lastHeartbeatAt);
  const commands = hostCommands(env.VITE_SERVER_URL, host);
  const locked = state === "deleting";
  const capacityState = hostCapacityState(host, now);

  const onProblem = (error: unknown) => {
    setProblem(hostMutationProblem(error));
    setUnsafeSandboxes(hostForgetUnsafeSandboxes(error));
    invalidate();
  };
  const onMutate = () => {
    setProblem(null);
    setUnsafeSandboxes([]);
  };
  const drain = useMutation({
    ...orpc.sandboxHosts.setHostDraining.mutationOptions(),
    meta: { skipGlobalErrorToast: true },
    onMutate,
    onSuccess: (result) => {
      toast.success(t(result.draining ? "hosts:drain.drainDone" : "hosts:drain.undrainDone"));
      invalidate();
    },
    onError: onProblem,
  });
  const remove = useMutation({
    ...orpc.sandboxHosts.deleteHost.mutationOptions(),
    meta: { skipGlobalErrorToast: true },
    onMutate,
    onSuccess: (result) => {
      setDeleting(false);
      toast.success(t(result.pending ? "hosts:delete.pending" : "hosts:delete.done"));
      invalidate();
    },
    onError: (error) => {
      setDeleting(false);
      onProblem(error);
    },
  });
  // Stored disks detach to the image store only
  // when the server proves nothing may still run there.
  const forget = useMutation({
    ...orpc.sandboxHosts.forgetHost.mutationOptions(),
    meta: { skipGlobalErrorToast: true },
    onMutate,
    onSuccess: (result) => {
      setForgetting(false);
      toast.success(
        t(result.pending ? "hosts:forget.pending" : "hosts:forget.done", {
          count: result.detached,
        }),
      );
      invalidate();
    },
    onError: (error) => {
      setForgetting(false);
      onProblem(error);
    },
  });
  const forgettable = hostForgettable(state);
  const forgetAction = {
    id: "forget",
    label: t("hosts:forget.action"),
    disabled: forget.isPending,
    onSelect: () => setForgetting(true),
  };
  const sectionTitle = "text-base font-semibold";

  return (
    <li
      data-host-id={host.id}
      data-state={state}
      className="flex min-w-0 flex-col gap-8 text-card-foreground"
    >
      <section
        id="host-overview"
        aria-labelledby={`host-overview-title-${host.id}`}
        className="flex min-w-0 scroll-mt-4 flex-col gap-3 rounded-xl border bg-card p-4"
      >
        <div className="flex min-w-0 flex-wrap items-start justify-between gap-2">
          <div className="flex min-w-0 flex-col gap-2">
            <h2 id={`host-overview-title-${host.id}`} className={sectionTitle}>
              {t("hosts:sections.overview")}
            </h2>
            <div className="flex flex-wrap gap-1.5">
              <Pill tone={STATE_TONE[state]} data-host-status={state}>
                {t(`hosts:status.${state}`)}
              </Pill>
              <HostRelayBadge host={host} state={state} />
              <HostUpdateBadges host={host} view={updateView} />
              {host.quarantinedAt && state !== "quarantined" ? (
                <Pill tone={STATE_TONE.quarantined} data-host-quarantined="">
                  {t("hosts:status.quarantined")}
                </Pill>
              ) : null}
              {drainBadge ? (
                <Pill
                  tone="border-amber-600/40 bg-amber-600/10 text-amber-700 dark:text-amber-400"
                  data-host-drain={drainBadge}
                >
                  {t(`hosts:drain.${drainBadge}`)}
                </Pill>
              ) : null}
              {egressBlocker ? (
                <Pill
                  tone="border-destructive/40 bg-destructive/10 text-destructive"
                  data-host-egress=""
                >
                  {t("hosts:egress.badge")}
                </Pill>
              ) : null}
              {state === "ready" && !egressBlocker && guard !== "running" ? (
                <Pill
                  tone="border-destructive/40 bg-destructive/10 text-destructive"
                  data-host-guard-badge=""
                >
                  {t("hosts:egress.guard.badge")}
                </Pill>
              ) : null}
              {(() => {
                const expiryObservation = hostExpiryObservationDisplayState(
                  host.expiryObservation,
                  observationNow,
                );
                return expiryObservation ? (
                  <Pill
                    tone={
                      expiryObservation === "checking"
                        ? "border-border bg-muted text-muted-foreground"
                        : "border-destructive/40 bg-destructive/10 text-destructive"
                    }
                    data-host-expiry-observation={expiryObservation}
                  >
                    {t(`hosts:expiryObservation.${expiryObservation}`)}
                  </Pill>
                ) : null;
              })()}
            </div>
          </div>
          {locked ? (
            forgettable ? (
              <PageActions overflow={[forgetAction]} />
            ) : null
          ) : (
            <PageActions
              secondary={
                <Button
                  type="button"
                  variant="outline"
                  size="touch"
                  title={host.draining ? undefined : t("hosts:drain.hint")}
                  disabled={drain.isPending}
                  // Draining is undoable but blocks new work, so it is confirmed;
                  // undrain stays one click.
                  onClick={() =>
                    host.draining
                      ? drain.mutate({ id: host.id, draining: false })
                      : setConfirmingDrain(true)
                  }
                >
                  {t(host.draining ? "hosts:drain.undrain" : "hosts:drain.drain")}
                </Button>
              }
              overflow={[
                {
                  id: "rename",
                  label: t("hosts:edit.action"),
                  onSelect: () => setEditing(true),
                },
                ...(forgettable ? [forgetAction] : []),
                {
                  id: "delete",
                  label: t("hosts:delete.action"),
                  destructive: true,
                  disabled: deleteBlocker != null || remove.isPending,
                  onSelect: () => setDeleting(true),
                },
              ]}
            />
          )}
        </div>
        {state === "ready" ? null : (
          <p className="text-sm text-muted-foreground">{t(`hosts:statusHint.${state}`)}</p>
        )}
        {host.quarantinedAt ? (
          <p className="text-sm text-muted-foreground" data-host-quarantine-reason="">
            {t(`hosts:quarantineReason.${quarantineReasonKey(host.quarantineReason)}`)}
          </p>
        ) : null}
        <dl className="grid min-w-0 gap-3 text-sm sm:grid-cols-3">
          <div className="min-w-0">
            <dt className="text-xs text-muted-foreground">{t("hosts:heartbeat.label")}</dt>
            <dd title={dateTimeTitle(beat, locale)}>
              {beat == null ? t("hosts:heartbeat.never") : formatAge(beat, locale, now)}
            </dd>
          </div>
          <div className="min-w-0">
            <dt className="text-xs text-muted-foreground">{t("hosts:capacity.label")}</dt>
            <dd data-host-capacity="">
              {t("hosts:capacity.value", { count: host.liveSandboxCount })}
            </dd>
          </div>
          <div className="min-w-0">
            <dt className="text-xs text-muted-foreground">{t("hosts:daemon.label")}</dt>
            <dd className="truncate">
              {host.daemonRuntime
                ? t(`hosts:daemon.runtime.${host.daemonRuntime}`)
                : t("hosts:daemon.notReported")}
              {host.daemonVersion
                ? ` · ${t("hosts:daemon.version", { version: host.daemonVersion })}`
                : ""}
              {host.daemonIncusVersion
                ? ` · ${t("hosts:daemon.incusVersion", { version: host.daemonIncusVersion })}`
                : ""}
            </dd>
          </div>
        </dl>
        {host.daemonIncusVersion && host.incusVersionTested === false ? (
          <p
            className="rounded-lg border border-state-warning/50 bg-state-warning-bg p-3 text-sm"
            data-host-incus-untested=""
          >
            {t("hosts:daemon.incusUntested", {
              version: host.daemonIncusVersion,
              tested: INCUS_TESTED_SERIES.join(", "),
            })}{" "}
            <a
              className="inline-flex min-h-11 items-center underline"
              href={docsUrl(env.VITE_DOCS_URL, "hostsIncusVersions")}
            >
              {t("hosts:daemon.incusUntestedLink")}
            </a>
          </p>
        ) : null}
        {host.daemonRuntime === "UNSUPPORTED" ? (
          <p className="text-sm text-destructive">{t("hosts:daemon.unsupportedHint")}</p>
        ) : null}
        {egressBlocker ? (
          <p className="text-sm text-destructive" data-host-egress-hint={egressBlocker}>
            <Trans
              t={t}
              i18nKey={`hosts:egress.${egressBlocker}`}
              components={{ code: <code className="whitespace-nowrap" /> }}
            />
          </p>
        ) : null}
        {state === "ready" && !egressBlocker && guard !== "running" ? (
          <div
            className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 text-sm text-destructive"
            data-host-guard-overview-hint={guard}
          >
            <p>
              {t(`hosts:egress.guard.reason.${guard}`)}{" "}
              <span>{t("hosts:egress.guard.blocked")}</span>
            </p>
            <a
              href="#host-network"
              data-host-guard-fix-link=""
              className="inline-flex min-h-11 items-center font-medium underline underline-offset-4"
            >
              {t("hosts:egress.guard.viewFix")}
            </a>
          </div>
        ) : null}
        {drainBadge ? (
          <p className="text-sm text-muted-foreground">
            {drainBadge === "drained"
              ? t("hosts:drain.drainedHint")
              : t("hosts:drain.drainingHint", { count: host.liveSandboxCount })}
          </p>
        ) : null}
        {host.draining && host.drainOffload ? (
          <p data-host-drain-offload="" className="text-sm text-muted-foreground">
            {t("hosts:drain.offloadingHint")}
          </p>
        ) : null}
        {problem ? (
          <p role="alert" className="text-sm text-destructive">
            {t(`hosts:problem.${problem}`)}
          </p>
        ) : null}
        {unsafeSandboxes.length > 0 ? (
          <ul data-host-forget-unsafe="" className="flex min-w-0 flex-col gap-1 text-sm">
            {unsafeSandboxes.map((id) => (
              <li key={id} className="min-w-0 truncate font-mono text-xs">
                {id}
              </li>
            ))}
          </ul>
        ) : null}
        {deleteBlocker === "live" && !locked ? (
          <p data-host-delete-blocked="" className="text-xs text-muted-foreground">
            {t("hosts:delete.blockedLive")}
          </p>
        ) : null}
        {overviewExtra}
      </section>
      <section
        id="host-capacity"
        data-host-memory=""
        aria-labelledby={`host-capacity-title-${host.id}`}
        className="flex min-w-0 scroll-mt-4 flex-col gap-3"
      >
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <h2 id={`host-capacity-title-${host.id}`} className={sectionTitle}>
            {t("hosts:sections.capacity")}
          </h2>
          <Badge
            data-capacity-state={capacityState}
            variant="outline"
            className={cn(
              "whitespace-normal",
              capacityState === "stale" && "border-state-warning/50 bg-state-warning-bg",
            )}
          >
            {t(`hosts:vmCapacity.${capacityState}`)}
          </Badge>
          {(host.capacity.memoryOvercommittedMiB ?? 0) > 0 ||
          (host.capacity.vcpuOvercommitted ?? 0) > 0 ? (
            <Badge variant="destructive">{t("hosts:vmCapacity.overcommitted")}</Badge>
          ) : null}
        </div>
        <div className="grid min-w-0 gap-4 rounded-xl border bg-card p-4 sm:grid-cols-2">
          <Meter
            kind="memory"
            label={t("hosts:row.ram")}
            used={host.capacity.memoryReservedMiB}
            total={host.capacity.memoryBudgetMiB}
            valueText={(used, total, free) =>
              t("hosts:row.memoryUse", {
                used: formatGiB(used, locale),
                total: formatGiB(total, locale),
                free: formatGiB(free, locale),
              })
            }
          />
          <Meter
            kind="vcpu"
            label={t("hosts:row.vcpu")}
            used={host.capacity.vcpuReserved}
            total={host.capacity.vcpuBudget}
            valueText={(used, total, free) => t("hosts:row.vcpuUse", { used, total, free })}
          />
          {host.storagePools.map((pool) => (
            <Meter
              key={pool.id}
              kind="disk"
              label={t("hosts:storage.meter", { name: pool.name })}
              used={pool.diskReservedGiB}
              total={pool.capacityGiB}
              valueText={(used, total, free) =>
                t("hosts:storage.meterValue", { used, total, free })
              }
            />
          ))}
        </div>
        <AdvancedDetails
          summary={t("hosts:vmCapacity.details")}
          preview={
            host.capacity.memoryBudgetMiB != null && host.capacity.vcpuBudget != null
              ? host.storagePools.length > 0
                ? t("hosts:vmCapacity.detailsPreviewWithDisk", {
                    memory: formatGiB(host.capacity.memoryBudgetMiB, locale),
                    vcpu: host.capacity.vcpuBudget,
                    count: host.storagePools.length,
                  })
                : t("hosts:vmCapacity.detailsPreview", {
                    memory: formatGiB(host.capacity.memoryBudgetMiB, locale),
                    vcpu: host.capacity.vcpuBudget,
                  })
              : undefined
          }
        >
          <dl className="grid min-w-0 gap-3 text-sm tabular-nums sm:grid-cols-3">
            {(
              [
                "memoryBudgetMiB",
                "memoryReservedMiB",
                "memoryAvailableMiB",
                "memoryOvercommittedMiB",
                "vcpuBudget",
                "vcpuReserved",
                "vcpuAvailable",
                "vcpuOvercommitted",
                "maxCpuCount",
                "maxMemoryMiB",
              ] as const
            ).map((field) => {
              const value = host.capacity[field];
              return (
                <div key={field} className="min-w-0">
                  <dt className="text-xs text-muted-foreground">
                    {t(`hosts:vmCapacity.${field}`)}
                  </dt>
                  <dd
                    data-capacity-field={field}
                    className={cn(
                      field === "memoryOvercommittedMiB" &&
                        (host.capacity.memoryOvercommittedMiB ?? 0) > 0 &&
                        "font-medium text-destructive",
                    )}
                  >
                    {value == null
                      ? t("hosts:daemon.notReported")
                      : field === "maxCpuCount" || field.startsWith("vcpu")
                        ? t("hosts:vmCapacity.cpuValue", { value })
                        : t("hosts:vmCapacity.memoryValue", { value: formatGiB(value, locale) })}
                  </dd>
                </div>
              );
            })}
          </dl>
          <p className="text-xs text-muted-foreground">{t("hosts:vmCapacity.hint")}</p>
          <p data-vcpu-budget-hint="" className="text-xs text-muted-foreground">
            {t("hosts:vmCapacity.vcpuBudgetHint", {
              multiplier: VM_SIZE_LIMITS.hostVcpuBudgetDefaultThreadsMultiplier,
              max: VM_SIZE_LIMITS.hostVcpuBudgetMax,
            })}
          </p>
          {/* Storage internals (limit inputs, raw disk, identity) live here;
              the bars above and any storage problem below stay up front. */}
          <section aria-label={t("hosts:storage.title")} className="flex min-w-0 flex-col gap-3">
            <h3 className="text-sm font-medium">{t("hosts:storage.title")}</h3>
            {host.storagePools.map((pool) => (
              <StorageCard key={pool.id} pool={pool} now={now} locale={locale} />
            ))}
          </section>
        </AdvancedDetails>
        {host.storagePools.length === 0 ? (
          <p data-storage-empty="" className="text-sm text-muted-foreground">
            {t("hosts:storage.empty")}
          </p>
        ) : null}
        {host.storagePools.map((pool) => (
          <StorageProblem key={pool.id} pool={pool} now={now} />
        ))}
        <p data-retained-roots="" className="text-sm">
          {t("hosts:storage.roots", { count: host.retainedRootCount })}
        </p>
        <p className="text-xs text-muted-foreground">{t("hosts:storage.retainedHint")}</p>
      </section>
      {locked ? null : (
        <section
          id="host-network"
          aria-labelledby={`host-network-title-${host.id}`}
          className="flex min-w-0 scroll-mt-4 flex-col gap-3"
        >
          <h2 id={`host-network-title-${host.id}`} className={sectionTitle}>
            {t("hosts:egress.title")}
          </h2>
          <HostNetwork host={host} connected={state === "ready"} />
        </section>
      )}
      {locked ? null : (
        <AdvancedDetails
          data-host-connect=""
          defaultOpen={state === "offline" || state === "never" || state === "revoked"}
          summary={t(state === "ready" ? "hosts:connect.reconnectTitle" : "hosts:connect.title")}
          className="rounded-xl border px-4"
        >
          <p className="text-muted-foreground">{t("hosts:connect.device")}</p>
          {/* Each copy button on this card names its own command. */}
          <CopyField
            value={commands.deviceLogin}
            copyLabel={t("hosts:connect.copyCommands.deviceLogin")}
          />
          <CopyField value={commands.connect} copyLabel={t("hosts:connect.copyCommands.connect")} />
          <p className="text-muted-foreground">
            <Trans
              t={t}
              i18nKey="hosts:connect.caHint"
              shouldUnescape
              components={{ code: <code className="whitespace-nowrap" /> }}
            />
          </p>
          <p className="text-muted-foreground">
            <Trans
              t={t}
              i18nKey="hosts:connect.vmCapacityHint"
              components={{ code: <code className="whitespace-nowrap" /> }}
            />
          </p>
          {/* A long-lived token only works for a host that exists, so it is offered here. */}
          <p className="text-muted-foreground">
            {t("hosts:connect.token")}{" "}
            <Link
              to="/$lang/settings/host-credentials"
              params={{ lang }}
              className="inline-flex min-h-11 items-center font-medium underline underline-offset-4"
            >
              {t("hosts:enroll.tokenLink")}
            </Link>
          </p>
          {commands.tokenConnect ? (
            <CopyField
              value={commands.tokenConnect}
              copyLabel={t("hosts:connect.copyCommands.tokenConnect")}
            />
          ) : null}
        </AdvancedDetails>
      )}
      {editing ? <EditHostSheet host={host} onClose={() => setEditing(false)} /> : null}
      <AlertDialog open={confirmingDrain} onOpenChange={setConfirmingDrain}>
        <AlertDialogContent className="max-w-[calc(100%-2rem)]! sm:max-w-md! data-[size=default]:max-w-[calc(100%-2rem)]! data-[size=default]:sm:max-w-md! data-[size=sm]:max-w-[calc(100%-2rem)]!">
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("hosts:drain.confirmTitle", { name: host.label })}
            </AlertDialogTitle>
            <AlertDialogDescription>{t("hosts:drain.hint")}</AlertDialogDescription>
          </AlertDialogHeader>
          <div className="flex min-h-11 min-w-0 items-start justify-between gap-3 text-sm">
            <label htmlFor={`host-drain-offload-${host.id}`} className="min-w-0">
              <span className="block font-medium">{t("hosts:drain.offloadLabel")}</span>
              <span className="block text-muted-foreground">{t("hosts:drain.offloadHint")}</span>
            </label>
            <Switch
              id={`host-drain-offload-${host.id}`}
              data-host-drain-offload-toggle=""
              checked={drainOffload}
              onCheckedChange={setDrainOffload}
            />
          </div>
          <AlertDialogFooter className="sm:flex-wrap">
            <AlertDialogCancel className="min-h-[44px] w-full sm:w-auto">
              {t("common:actions.cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              className="min-h-[44px] w-full sm:w-auto"
              disabled={drain.isPending}
              onClick={() => {
                setConfirmingDrain(false);
                drain.mutate({ id: host.id, draining: true, offload: drainOffload });
              }}
            >
              {t("hosts:drain.drain")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      <ConfirmDeleteDialog
        open={deleting}
        onOpenChange={setDeleting}
        title={t("hosts:delete.title", { name: host.label })}
        description={t("hosts:delete.description")}
        confirmToken={host.slug}
        typePrompt={t("hosts:delete.typePrompt")}
        copyAriaLabel={t("hosts:delete.copySlug")}
        confirmLabel={t("hosts:delete.action")}
        inputMode="url"
        isPending={remove.isPending}
        onConfirm={() => remove.mutate({ id: host.id })}
      />
      <ConfirmDeleteDialog
        open={forgetting}
        onOpenChange={setForgetting}
        title={t("hosts:forget.title", { name: host.label })}
        description={t("hosts:forget.description")}
        confirmToken={host.slug}
        typePrompt={t("hosts:delete.typePrompt")}
        copyAriaLabel={t("hosts:delete.copySlug")}
        inputMode="url"
        confirmLabel={t("hosts:forget.confirm")}
        isPending={forget.isPending}
        onConfirm={() => forget.mutate({ id: host.id })}
      />
    </li>
  );
}

/**
 * Default-open egress on this node: the root-owned guard's health (no active
 * lease means no sandbox can start here, in either mode), whether the daemon
 * can serve open internet, and the owner's consent for other users'
 * sandboxes. Both are set on the host; the install command is shown for the
 * owner to run as root, never run for them.
 */
function HostNetwork({ host, connected }: { host: HostItem; connected: boolean }) {
  const { t } = useTranslation(["hosts"]);
  const guard = hostGuardState(host);
  const unhealthy = connected && guard !== "running";
  return (
    <div
      data-host-network=""
      className="flex min-w-0 flex-col gap-2 rounded-lg border bg-muted/30 p-3"
    >
      <dl className="grid min-w-0 gap-3 text-sm sm:grid-cols-2">
        <div className="min-w-0">
          <dt className="text-xs text-muted-foreground">{t("hosts:egress.guard.label")}</dt>
          <dd data-host-guard={connected ? guard : "offline"}>
            {t(`hosts:egress.guard.state.${connected ? guard : "offline"}`)}
          </dd>
        </div>
        <div className="min-w-0">
          <dt className="text-xs text-muted-foreground">{t("hosts:egress.openForOthers")}</dt>
          <dd data-host-open-for-others={host.openEgressForOthers ? "on" : "off"}>
            {t(host.openEgressForOthers ? "hosts:egress.on" : "hosts:egress.off")}
          </dd>
        </div>
        <div className="min-w-0">
          <dt className="text-xs text-muted-foreground">{t("hosts:egress.guestSudoForOthers")}</dt>
          <dd data-host-guest-sudo-for-others={host.guestSudoForOthers ? "on" : "off"}>
            {t(
              host.guestSudoForOthers
                ? "hosts:egress.guestSudoForOthersOn"
                : "hosts:egress.guestSudoForOthersOff",
            )}
          </dd>
        </div>
        <div className="min-w-0">
          <dt className="text-xs text-muted-foreground">{t("hosts:nestedVirt.label")}</dt>
          <dd data-host-nested-virt="">
            {!connected
              ? t("hosts:nestedVirt.offline")
              : host.nestedVirtForOthers
                ? t("hosts:nestedVirt.shared")
                : host.nestedVirt
                  ? t("hosts:nestedVirt.owner")
                  : t(`hosts:nestedVirt.reason.${host.nestedVirtReason ?? "node_policy"}`)}
          </dd>
        </div>
        <div className="min-w-0">
          <dt className="text-xs text-muted-foreground">{t("hosts:bootIdentity.label")}</dt>
          <dd
            data-host-boot-identity={
              !connected
                ? "offline"
                : (host.hostCapabilities ?? []).includes("image.bootIdentity")
                  ? "on"
                  : "off"
            }
          >
            {!connected
              ? t("hosts:bootIdentity.offline")
              : (host.hostCapabilities ?? []).includes("image.bootIdentity")
                ? t("hosts:bootIdentity.on")
                : t("hosts:bootIdentity.off")}
          </dd>
        </div>
      </dl>
      {unhealthy ? (
        <div data-host-guard-hint={guard} className="flex min-w-0 flex-col gap-2">
          <p className="text-sm text-destructive">
            {t(`hosts:egress.guard.reason.${guard}`)} <span>{t("hosts:egress.guard.blocked")}</span>
          </p>
          {guard === "incus_server_shared" ? null : guard === "host_firewall_blocks_sandboxes" ? (
            <>
              <p className="text-xs text-muted-foreground">{t("hosts:egress.guard.firewall")}</p>
              <CopyField
                value={GUARD_FIREWALL_COMMAND}
                copyLabel={t("hosts:connect.copyCommands.guardFirewall")}
              />
            </>
          ) : (
            <>
              <p className="text-xs text-muted-foreground">{t("hosts:egress.guard.install")}</p>
              <CopyField
                value={GUARD_INSTALL_COMMAND}
                copyLabel={t("hosts:connect.copyCommands.guardInstall")}
              />
            </>
          )}
        </div>
      ) : null}
      {connected && host.egressEnforcement && !host.egressOpen ? (
        <p data-host-open-unsupported="" className="text-sm text-muted-foreground">
          {t("hosts:egress.openUnsupported")}
        </p>
      ) : null}
      <p className="text-xs text-muted-foreground">
        {t("hosts:egress.openForOthersHint", { command: OPEN_EGRESS_FOR_OTHERS_COMMAND })}
      </p>
      {host.openEgressForOthers ? (
        <p data-host-open-warning="" className="text-xs text-muted-foreground">
          {t("hosts:egress.openForOthersWarning")}
        </p>
      ) : null}
      <p data-host-guest-sudo-hint="" className="text-xs text-muted-foreground">
        {t("hosts:egress.guestSudoForOthersHint", { command: GUEST_SUDO_FOR_OTHERS_COMMAND })}
      </p>
    </div>
  );
}

/**
 * A storage pool that needs attention, shown above the capacity details:
 * unavailable or stale, draining, over its limit, or held to a lower limit
 * than its disk size allows. Nothing for a healthy pool.
 */
function StorageProblem({ pool, now }: { pool: StorageSummary; now: number }) {
  const { t } = useTranslation("hosts");
  const state = storageDisplayState(pool, now);
  const over = Math.max(0, pool.diskReservedGiB - pool.capacityGiB);
  const limited =
    pool.capacitySource === "implicit" && pool.capacityGiB < (pool.totalBasedCapacityGiB ?? 0);
  if (state === "healthy" && !pool.draining && over === 0 && !pool.reason && !limited) return null;
  return (
    <div
      data-storage-problem={pool.id}
      className="flex min-w-0 flex-col gap-2 rounded-lg border border-state-warning/50 bg-state-warning-bg p-3 text-sm"
    >
      <div className="flex min-w-0 flex-wrap items-center gap-2">
        <span className="break-all font-medium">{t("storage.meter", { name: pool.name })}</span>
        {state === "healthy" ? null : <Badge variant="destructive">{t(`storage.${state}`)}</Badge>}
        {pool.draining ? <Badge variant="outline">{t("storage.draining")}</Badge> : null}
        {over > 0 ? (
          <Badge variant="destructive">{t("storage.overcommitted", { value: over })}</Badge>
        ) : null}
      </div>
      {pool.reason ? <p>{t(`storage.reason.${pool.reason}`)}</p> : null}
      {limited ? <p data-storage-limited="">{t("storage.limited")}</p> : null}
    </div>
  );
}

function StorageCard({ pool, now, locale }: { pool: StorageSummary; now: number; locale: string }) {
  const { t } = useTranslation("hosts");
  const state = storageDisplayState(pool, now);
  const over = Math.max(0, pool.diskReservedGiB - pool.capacityGiB);
  const report = toMs(pool.reportedAt);
  return (
    <div
      data-storage-id={pool.id}
      data-storage-state={state}
      className="flex min-w-0 flex-col gap-2 rounded-lg border p-3 text-sm"
    >
      <h4 className="break-all font-medium">
        <BidiText>{pool.name}</BidiText>
      </h4>
      <div className="flex flex-wrap gap-2">
        <Badge variant={state === "healthy" ? "outline" : "destructive"}>
          {t(`storage.${state}`)}
        </Badge>
        {pool.draining ? <Badge variant="outline">{t("storage.draining")}</Badge> : null}
        {over > 0 ? (
          <Badge variant="destructive">{t("storage.overcommitted", { value: over })}</Badge>
        ) : null}
      </div>
      {pool.reason ? <p>{t(`storage.reason.${pool.reason}`)}</p> : null}
      <p>
        {t("storage.commitments", {
          reserved: pool.diskReservedGiB,
          capacity: pool.capacityGiB,
          free: Math.max(0, pool.capacityGiB - pool.diskReservedGiB),
        })}
      </p>
      <p>{t(`storage.source.${pool.capacitySource}`)}</p>
      {pool.capacitySource === "implicit" ? (
        <>
          <p>
            {t("storage.derived", {
              total: pool.totalBasedCapacityGiB,
              effective: pool.capacityGiB,
              ceiling: pool.implicitCeilingGiB,
            })}
          </p>
          <div className="flex min-w-0 flex-col gap-2 border-t pt-2">
            <h5 className="font-medium">{t("storage.derivation")}</h5>
            <p className="text-xs text-muted-foreground">{t("storage.derivationHint")}</p>
            <dl className="grid gap-2 sm:grid-cols-2">
              {(
                [
                  "derivationTotalBytes",
                  "derivationFreeBytes",
                  "derivationCommittedBytes",
                  "derivationActualBytes",
                  "derivationHeadroomBytes",
                ] as const
              ).map((field) => (
                <div key={field}>
                  <dt className="text-xs text-muted-foreground">{t(`storage.${field}`)}</dt>
                  <dd>
                    {pool[field] === null
                      ? t("daemon.notReported")
                      : formatBytes(Number(pool[field]), locale)}
                  </dd>
                </div>
              ))}
            </dl>
          </div>
        </>
      ) : null}
      <p>
        {pool.totalBytes === null
          ? t("storage.usageUnknown")
          : t("storage.usage", {
              total: formatBytes(Number(pool.totalBytes), locale),
              used: formatBytes(Number(pool.usedBytes ?? 0), locale),
              free: formatBytes(Number(pool.freeBytes ?? 0), locale),
            })}
      </p>
      <p title={dateTimeTitle(report, locale)}>
        {t("storage.reported", {
          age: report === null ? t("heartbeat.never") : formatAge(report, locale, now),
        })}
      </p>
      <p className="text-xs text-muted-foreground">{t("storage.hint")}</p>
      <div className="flex min-w-0 flex-col gap-1">
        <span className="text-xs text-muted-foreground">{t("storage.identityLabel")}</span>
        <CopyableId value={pool.marker} label={t("storage.identityLabel")} />
      </div>
    </div>
  );
}

function editSchema(t: ReturnType<typeof useTranslation>["t"]) {
  return z.object({
    label: z
      .string()
      .superRefine(displayTextCheck(t))
      .trim()
      .min(1, t("hosts:edit.labelRequired"))
      .max(160),
  });
}

function EditHostSheet({ host, onClose }: { host: HostItem; onClose: () => void }) {
  const { t } = useTranslation(["hosts", "common"]);
  const invalidate = useInvalidateHosts();
  const [problem, setProblem] = useState<HostMutationProblem | null>(null);
  const update = useMutation({
    ...orpc.sandboxHosts.updateHost.mutationOptions(),
    meta: { skipGlobalErrorToast: true },
  });
  const form = useForm({
    defaultValues: { label: host.label },
    validators: { onSubmit: editSchema(t) },
    onSubmit: async ({ value }) => {
      setProblem(null);
      try {
        await update.mutateAsync({
          id: host.id,
          label: value.label.trim(),
        });
      } catch (error) {
        setProblem(hostMutationProblem(error));
        invalidate();
        return;
      }
      toast.success(t("hosts:edit.saved"));
      invalidate();
      onClose();
    },
  });

  return (
    <Sheet open onOpenChange={(open) => (open ? undefined : onClose())}>
      <SheetContent closeLabel={t("common:actions.close")}>
        <SheetHeader>
          <SheetTitle>{t("hosts:edit.title")}</SheetTitle>
          <SheetDescription>{t("hosts:edit.description")}</SheetDescription>
        </SheetHeader>
        <form
          className="flex min-h-0 min-w-0 flex-1 flex-col"
          onSubmit={(event) => {
            event.preventDefault();
            event.stopPropagation();
            void form.handleSubmit();
          }}
        >
          <SheetBody className="flex min-w-0 flex-col gap-4">
            <form.Field name="label">
              {(field) => (
                <TextField
                  field={field}
                  label={t("hosts:edit.label")}
                  inputMode="text"
                  autoComplete="off"
                  maxLength={160}
                />
              )}
            </form.Field>
            {problem ? (
              <p role="alert" className="text-sm text-destructive">
                {t(`hosts:problem.${problem}`)}
              </p>
            ) : null}
          </SheetBody>
          <SheetFooter>
            <Button type="button" variant="outline" size="touch" onClick={onClose}>
              {t("common:actions.cancel")}
            </Button>
            <form.Subscribe selector={(formState) => formState.isSubmitting}>
              {(submitting) => (
                <Button type="submit" size="touch" disabled={submitting}>
                  {submitting ? t("common:actions.saving") : t("common:actions.saveChanges")}
                </Button>
              )}
            </form.Subscribe>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}
