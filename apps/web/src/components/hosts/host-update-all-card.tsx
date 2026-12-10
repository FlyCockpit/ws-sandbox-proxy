import { useMutation } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { Button } from "@wssp/ui/components/button";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { QueryBoundary } from "@/components/query-boundary";
import { SkeletonList } from "@/components/skeleton-list";
import { useHostUpdateOverview, useInvalidateHostUpdates } from "@/hooks/use-host-update-overview";
import {
  type HostUpdateOverview,
  hostUpdateBatchReason,
  hostUpdateErrorReason,
} from "@/lib/host-update";
import { orpc } from "@/utils/orpc";
import { HostUpdateConfirm } from "./host-update-confirm";

export function HostUpdateAllCard({
  lang,
  overview: providedOverview,
}: {
  lang: string;
  overview?: ReturnType<typeof useHostUpdateOverview>;
}) {
  const { t } = useTranslation("hosts");
  const ownOverview = useHostUpdateOverview({ enabled: providedOverview === undefined });
  const overview = providedOverview ?? ownOverview;
  // Every host already runs this release: one line instead of a card with a
  // disabled button. A host that is merely blocked (offline, opted out, …) is
  // not "up to date", so anything else keeps the full card and its reasons.
  // The server returns the account's latest batch for ever, so "no batch" is
  // not the test: a batch that finished for this very release has nothing
  // left to say. A RUNNING or STOPPED batch (its stop reason is the
  // explanation) or one for an older release keeps the full card.
  const batch = overview.data?.batch;
  const batchSaysNothing =
    batch == null ||
    (batch.state === "DONE" && batch.targetVersion === overview.data?.release.version);
  const upToDate =
    overview.data != null &&
    !overview.isError &&
    overview.data.release.available &&
    batchSaysNothing &&
    overview.data.hosts.length > 0 &&
    overview.data.hosts.every(
      (host) => host.blockedReason === "already_current" && host.active == null,
    );
  if (upToDate && overview.data) {
    return (
      <section
        aria-label={t("update.allTitle")}
        data-host-updates-compact=""
        className="min-w-0 rounded-xl border bg-card px-4 py-3 text-sm text-card-foreground"
      >
        <p>{t("update.allUpToDate", { version: overview.data.release.version })}</p>
      </section>
    );
  }
  return (
    <section
      aria-labelledby="host-update-all-title"
      className="flex min-w-0 flex-col gap-4 rounded-xl border bg-card p-4 text-card-foreground"
    >
      <h2 id="host-update-all-title" className="text-base font-semibold">
        {t("update.allTitle")}
      </h2>
      <QueryBoundary
        query={overview}
        skeleton={<SkeletonList count={2} />}
        errorMessage={t("update.loadFailed")}
      >
        {(data) => <HostUpdateAllPanel data={data} stale={overview.isError} lang={lang} />}
      </QueryBoundary>
    </section>
  );
}

function HostUpdateAllPanel({
  data,
  stale,
  lang,
}: {
  data: HostUpdateOverview;
  stale: boolean;
  lang: string;
}) {
  const { t } = useTranslation("hosts");
  const [confirm, setConfirm] = useState<{
    kind: "start" | "stop";
    version: string;
    batchId: string | null;
  } | null>(null);
  const invalidate = useInvalidateHostUpdates();
  const options = {
    meta: { skipGlobalErrorToast: true },
    onSuccess: () => {
      setConfirm(null);
    },
    onSettled: invalidate,
  };
  const start = useMutation({ ...orpc.sandboxHosts.update.startAll.mutationOptions(), ...options });
  const stop = useMutation({ ...orpc.sandboxHosts.update.stopAll.mutationOptions(), ...options });
  const { batch, release, hosts } = data;
  const running = batch?.state === "RUNNING";
  const eligible = hosts.filter((host) => host.eligible).length;
  const currentId = batch?.hostIds[batch.position];
  const currentHost = hosts.find((host) => host.hostId === currentId);
  const pending = start.isPending || stop.isPending;
  const canStart = release.available && eligible > 0 && !running && !stale && !pending;
  const stopping = confirm?.kind === "stop";
  const mutation = stopping ? stop : start;
  const changed = stopping
    ? !running || confirm.batchId !== batch?.id
    : confirm?.version !== release.version;
  return (
    <div className="flex min-w-0 flex-col gap-3 text-sm">
      <p>{t("update.release", { version: release.version })}</p>
      <p>{t("update.eligible", { count: eligible })}</p>
      {!release.available ? <p>{t("update.reason.release_unavailable")}</p> : null}
      {eligible === 0 && !running ? <p>{t("update.noneEligible")}</p> : null}
      {batch ? (
        <div
          aria-live="polite"
          aria-atomic="true"
          className="flex min-w-0 flex-col gap-2 rounded-lg border p-3"
        >
          <p>
            {t("update.batchProgress", {
              position:
                batch.state !== "DONE"
                  ? Math.min(batch.position + 1, batch.hostIds.length)
                  : batch.position,
              total: batch.hostIds.length,
              version: batch.targetVersion,
            })}
          </p>
          {running ? (
            <p className="break-words">
              {t("update.batchCurrent", {
                host: currentHost?.label ?? currentId ?? t("update.batchWaiting"),
              })}
            </p>
          ) : null}
          {currentId && batch.state !== "DONE" ? (
            <Link
              to="/$lang/settings/hosts/$hostId"
              params={{ lang, hostId: currentId }}
              className="inline-flex min-h-11 items-center self-start break-words underline underline-offset-4"
            >
              {t("update.openBatchHost", { host: currentHost?.label ?? currentId })}
            </Link>
          ) : null}
          {batch.state === "DONE" ? <p>{t("update.batchDone")}</p> : null}
          {batch.state === "STOPPED" ? (
            <p>{t(`update.batchReason.${hostUpdateBatchReason(batch.stopReason)}`)}</p>
          ) : null}
        </div>
      ) : null}
      <Button
        size="touch"
        variant={running ? "outline" : "default"}
        className="w-full sm:w-auto sm:self-start"
        disabled={running ? stale || pending : !canStart}
        onClick={() => {
          start.reset();
          stop.reset();
          setConfirm({
            kind: running ? "stop" : "start",
            version: release.version,
            batchId: batch?.id ?? null,
          });
        }}
      >
        {t(running ? "update.stop" : "update.startAll")}
      </Button>
      <HostUpdateConfirm
        open={confirm !== null}
        onOpenChange={(open) => !open && setConfirm(null)}
        title={t(stopping ? "update.stopTitle" : "update.allConfirmTitle", {
          version: confirm?.version,
        })}
        description={t(stopping ? "update.stopDescription" : "update.allConfirmDescription")}
        action={t(stopping ? "update.stop" : "update.startAll")}
        disabled={changed || stale || (!stopping && !canStart)}
        pending={pending}
        onConfirm={() =>
          stopping
            ? stop.mutate(undefined)
            : confirm && start.mutate({ expectedVersion: confirm.version })
        }
      >
        {changed && confirm ? <p className="text-sm">{t("update.confirmChanged")}</p> : null}
        {mutation.isError ? (
          <p role="alert" className="text-sm text-destructive">
            {t(`update.reason.${hostUpdateErrorReason(mutation.error)}`)}
          </p>
        ) : null}
      </HostUpdateConfirm>
    </div>
  );
}
