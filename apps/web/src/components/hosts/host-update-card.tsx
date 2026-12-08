import { useMutation } from "@tanstack/react-query";
import { Button } from "@wssp/ui/components/button";
import { CopyField } from "@wssp/ui/components/copy-field";
import { Switch } from "@wssp/ui/components/switch";
import { cn } from "@wssp/ui/lib/utils";
import { useId, useState } from "react";
import { useTranslation } from "react-i18next";
import { InlineRetry } from "@/components/inline-retry";
import { QueryBoundary } from "@/components/query-boundary";
import { SkeletonList } from "@/components/skeleton-list";
import { useHostUpdateOverview, useInvalidateHostUpdates } from "@/hooks/use-host-update-overview";
import { docsUrl } from "@/lib/docs-links";
import {
  type HostUpdateOverview,
  type HostUpdateView,
  hostGuardCommand,
  hostGuardUpgrade,
  hostUpdateErrorReason,
  hostUpdateMode,
  hostUpdateReason,
  hostUpdateSteps,
} from "@/lib/host-update";
import { orpc } from "@/utils/orpc";
import { HostUpdateConfirm } from "./host-update-confirm";

export function HostUpdateCard({
  hostId,
  overview: providedOverview,
}: {
  hostId: string;
  overview?: ReturnType<typeof useHostUpdateOverview>;
}) {
  const { t } = useTranslation("hosts");
  const ownOverview = useHostUpdateOverview({ enabled: providedOverview === undefined });
  const overview = providedOverview ?? ownOverview;
  return (
    <section
      aria-labelledby="host-update-title"
      className="flex min-w-0 flex-col gap-4 rounded-xl border bg-card p-4 text-card-foreground"
    >
      <h2 id="host-update-title" className="text-base font-semibold">
        {t("update.title")}
      </h2>
      <QueryBoundary
        query={overview}
        skeleton={<SkeletonList count={2} />}
        errorMessage={t("update.loadFailed")}
      >
        {(data) => {
          const view = data.hosts.find((host) => host.hostId === hostId);
          return view ? (
            <HostUpdatePanel
              key={hostId}
              view={view}
              release={data.release}
              stale={overview.isError}
            />
          ) : (
            <InlineRetry message={t("update.missing")} onRetry={() => void overview.refetch()} />
          );
        }}
      </QueryBoundary>
    </section>
  );
}

function HostUpdatePanel({
  view,
  release,
  stale,
}: {
  view: HostUpdateView;
  release: HostUpdateOverview["release"];
  stale: boolean;
}) {
  const { t } = useTranslation("hosts");
  const policyId = useId();
  const [confirmingVersion, setConfirmingVersion] = useState<string | null>(null);
  const invalidate = useInvalidateHostUpdates();
  const start = useMutation({
    ...orpc.sandboxHosts.update.start.mutationOptions(),
    meta: { skipGlobalErrorToast: true },
    onSuccess: () => {
      setConfirmingVersion(null);
    },
    onSettled: invalidate,
  });
  const policy = useMutation({
    ...orpc.sandboxHosts.update.setPolicy.mutationOptions(),
    meta: { skipGlobalErrorToast: true },
    onSettled: invalidate,
  });
  const mode = hostUpdateMode(view, release.version);
  const guard = hostGuardUpgrade(view, release.version);
  const command = hostGuardCommand(view, release.version);
  const reason = hostUpdateReason(view.blockedReason);
  const canStart =
    view.eligible && release.available && !stale && !start.isPending && !policy.isPending;
  return (
    <div data-host-update-mode={mode} className="flex min-w-0 flex-col gap-4 text-sm">
      <p>
        {t("update.versions", {
          current: view.version ?? t("daemon.notReported"),
          release: release.version,
        })}
      </p>
      {view.updateOnly ? (
        <p className="rounded-lg border border-state-warning/50 bg-state-warning-bg p-3">
          {t("update.updateOnly")}
        </p>
      ) : null}
      {mode === "current" ? <p>{t("update.current")}</p> : null}
      {mode === "available" ? <p>{t("update.available")}</p> : null}
      {mode === "blocked" && (!guard || view.blockedReason) ? (
        <p>
          {t(`update.reason.${reason}`, {
            reason: view.disabledReason ?? t("update.disabledUnknown"),
          })}
        </p>
      ) : null}
      {guard && view.blockedReason !== "guard_upgrade_required" ? (
        <p>{t("update.reason.guard_upgrade_required")}</p>
      ) : null}
      {command && view.pendingAction ? (
        <div className="flex min-w-0 flex-col gap-2">
          <CopyField value={command} copyLabel={t("update.copyCommand")} />
          <p className="break-all">
            {t("update.guardBinary", {
              version: view.pendingAction.version,
              sha256: view.pendingAction.sha256,
            })}
          </p>
        </div>
      ) : null}
      {guard && !command ? (
        <p>{t(view.eligible ? "update.guardCommandMissing" : "update.guardCommandUnavailable")}</p>
      ) : null}
      {view.manualUpdate ? (
        <a
          className="inline-flex min-h-11 items-center underline"
          href={docsUrl(import.meta.env.VITE_DOCS_URL, "hostsUpdates")}
        >
          {t("update.badge.manual")}
        </a>
      ) : null}
      {view.active ? (
        <div aria-live="polite" aria-atomic="true" className="flex min-w-0 flex-col gap-2">
          <p>{t(view.active.phase === "REQUESTED" ? "update.requested" : "update.running")}</p>
          <ol aria-label={t("update.progress")} className="grid min-w-0 gap-2 sm:grid-cols-2">
            {hostUpdateSteps(view.active.phase).map(({ step, current, complete }) => (
              <li
                key={step}
                aria-current={current ? "step" : undefined}
                className={cn(
                  "rounded-md border p-2 text-muted-foreground",
                  current && "border-primary bg-primary/10 font-semibold text-foreground",
                  complete && "text-foreground",
                )}
              >
                {t(`update.step.${step}`)}
              </li>
            ))}
          </ol>
        </div>
      ) : null}
      {view.lastEnded ? (
        <div role="status" className="flex min-w-0 flex-col gap-2 rounded-lg border p-3">
          <p>{t(`update.result.${view.lastEnded.phase}`, { version: view.lastEnded.toVersion })}</p>
          {view.lastEnded.reason &&
          (view.lastEnded.reason !== "guard_upgrade_required" || guard) ? (
            <p>{t(`update.reason.${hostUpdateReason(view.lastEnded.reason)}`)}</p>
          ) : null}
          {view.lastEnded.detail &&
          (view.lastEnded.reason !== "guard_upgrade_required" || guard) ? (
            <p className="whitespace-pre-wrap break-words">
              {t("update.detail", { detail: view.lastEnded.detail })}
            </p>
          ) : null}
        </div>
      ) : null}
      {!view.active && view.eligible ? (
        <Button
          size="touch"
          className="w-full sm:w-auto sm:self-start"
          disabled={!canStart}
          onClick={() => {
            start.reset();
            setConfirmingVersion(release.version);
          }}
        >
          {t("update.start", { version: release.version })}
        </Button>
      ) : null}
      <div className="flex min-w-0 flex-col gap-2 border-t pt-4">
        <div className="flex min-h-11 items-center justify-between gap-6">
          <label htmlFor={policyId} className="flex min-h-11 flex-1 cursor-pointer items-center">
            {t("update.policy")}
          </label>
          <Switch
            id={policyId}
            checked={view.policy === "ALLOWED"}
            disabled={stale || policy.isPending || start.isPending}
            aria-describedby={`${policyId}-hint`}
            onCheckedChange={(allowed) =>
              policy.mutate({ hostId: view.hostId, policy: allowed ? "ALLOWED" : "OFF" })
            }
          />
        </div>
        <p id={`${policyId}-hint`} className="text-xs text-muted-foreground">
          {t("update.policyHint")}
        </p>
        {policy.isPending ? <p role="status">{t("update.policySaving")}</p> : null}
        {policy.isError ? (
          <p role="alert" className="text-destructive">
            {t(`update.reason.${hostUpdateErrorReason(policy.error)}`)}
          </p>
        ) : null}
      </div>
      <HostUpdateConfirm
        open={confirmingVersion !== null}
        onOpenChange={(open) => !open && setConfirmingVersion(null)}
        title={t("update.confirmTitle", { host: view.label, version: confirmingVersion })}
        // The API currently offers rollbackAfterSecs=180; quiesce_max is host-local.
        description={t("update.confirmDescription", { minutes: 3 })}
        action={t("update.start", { version: confirmingVersion })}
        disabled={!canStart || confirmingVersion !== release.version}
        pending={start.isPending}
        onConfirm={() =>
          confirmingVersion &&
          start.mutate({ hostId: view.hostId, expectedVersion: confirmingVersion })
        }
      >
        {confirmingVersion && confirmingVersion !== release.version ? (
          <p className="text-sm">{t("update.confirmChanged")}</p>
        ) : null}
        {start.isError ? (
          <p role="alert" className="text-sm text-destructive">
            {t(`update.reason.${hostUpdateErrorReason(start.error)}`)}
          </p>
        ) : null}
      </HostUpdateConfirm>
    </div>
  );
}
