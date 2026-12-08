import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { useRerenderAt } from "@/hooks/use-rerender-at";
import { HOST_STATUS_REFETCH_MS } from "@/lib/host-status";
import { orpc } from "@/utils/orpc";
import {
  type BuildTargetCheck,
  CheckLink,
  useHostBuildCheck,
  usePoolBuildCheck,
} from "./build-target-check";

/**
 * A build still waiting for a builder host (QUEUED or PLACING) after
 * `PLACING_HINT_AFTER_MS` says why, from what the pool and host APIs report
 * about the target the owner chose: a pool with no hosts (or only hosts
 * switched off for it) can never run it, an offline or draining host waits,
 * and otherwise it waits for room. Each reason names the next step.
 */
const PLACING_HINT_AFTER_MS = 30_000;
const WAITING = new Set(["QUEUED", "PLACING"]);

/** The build detail's `placement` (server diagnostics), as this hint reads it. */
type Placement = {
  maxAttempts: number;
  failures: readonly { attempt: number; hostLabel: string | null; errorCode: string }[];
  host: { label: string | null } | null;
  waiting: boolean;
  hosts: readonly { hostId: string; label: string; reason?: string }[] | null;
  otherHostReasons: readonly string[];
};

type Build = {
  state: string;
  createdAt: string;
  target: { poolId: string | null; hostId: string | null };
  placement?: Placement;
};

export function PlacingHint({ build, lang }: { build: Build; lang: string }) {
  const waiting = WAITING.has(build.state);
  const showAt = new Date(build.createdAt).getTime() + PLACING_HINT_AFTER_MS;
  useRerenderAt(waiting ? showAt : null);
  if (!waiting) return null;
  const placement = build.placement;
  const serverActionable =
    placement &&
    (placement.host ||
      placement.failures.length > 0 ||
      (!build.target.hostId &&
        (placement.waiting ||
          (placement.hosts?.length ?? 0) > 0 ||
          placement.otherHostReasons.length > 0)));
  if (placement && serverActionable) {
    if (
      !placement.host &&
      !placement.waiting &&
      placement.failures.length === 0 &&
      Date.now() < showAt
    )
      return null;
    return (
      <ServerPlacingReason
        placement={placement}
        poolId={build.target.poolId}
        hostId={build.target.hostId}
        lang={lang}
      />
    );
  }
  if (Date.now() < showAt) return null;
  return (
    <PlacingReason
      target={build.target.hostId ? { poolId: null, hostId: build.target.hostId } : build.target}
      lang={lang}
    />
  );
}

function ServerPlacingReason({
  placement,
  poolId,
  hostId,
  lang,
}: {
  placement: Placement;
  poolId: string | null;
  hostId: string | null;
  lang: string;
}) {
  const { t } = useTranslation(["templates", "operations"]);
  const pool = useQuery({
    ...orpc.sandboxPools.getUsable.queryOptions({ input: { id: poolId ?? "" } }),
    enabled: poolId !== null && !placement.host,
    meta: { skipGlobalErrorToast: true },
  });
  const shared = t("templates:placing.sharedHost");
  return (
    <div
      role="status"
      data-build-placing={placement.host ? "starting" : "waiting"}
      className="flex min-w-0 flex-col gap-1 rounded-md border border-amber-600/40 bg-amber-600/10 p-3 text-sm break-words text-amber-800 dark:text-amber-300"
    >
      {placement.failures.map((failure) => (
        <p key={failure.attempt}>
          {t("templates:placing.retry", {
            host: failure.hostLabel ?? shared,
            reason: t(`operations:error.${failure.errorCode}`, {
              defaultValue: t("templates:placing.startFailed"),
            }),
            n: Math.min(failure.attempt + 2, placement.maxAttempts),
            max: placement.maxAttempts,
          })}
        </p>
      ))}
      {placement.host ? (
        <p>{t("templates:placing.starting", { host: placement.host.label ?? shared })}</p>
      ) : hostId ? null : (
        <>
          <p>
            {t("templates:placing.waiting", {
              pool: pool.data?.label ?? t("templates:placing.selectedPool"),
            })}
          </p>
          {placement.hosts && placement.hosts.length > 0 ? (
            <ul className="min-w-0 space-y-1">
              {placement.hosts.map((host) => (
                <li key={host.hostId} className="min-w-0">
                  {t("templates:placing.hostReason", {
                    host: host.label ?? shared,
                    reason: t(`templates:placing.reasons.${host.reason ?? "eligible"}`),
                  })}
                  {host.reason && (
                    <CheckLink
                      kind={
                        host.reason === "foreign_builds_off"
                          ? "poolForeignBuildsOff"
                          : ["disabled", "failed_attempt", "member_memory", "member_vcpu"].includes(
                                host.reason,
                              )
                            ? "poolDisabled"
                            : "hostOffline"
                      }
                      lang={lang}
                    />
                  )}
                </li>
              ))}
            </ul>
          ) : placement.otherHostReasons.length === 0 ? (
            <p>{t("templates:placing.unknown")}</p>
          ) : null}
          {placement.otherHostReasons.length > 0 && (
            <p>
              {t("templates:placing.otherHostReasons", {
                reasons: placement.otherHostReasons
                  .map((reason) => t(`templates:placing.reasons.${reason}`))
                  .join(", "),
              })}
            </p>
          )}
        </>
      )}
    </div>
  );
}

function PlacingReason({ target, lang }: { target: Build["target"]; lang: string }) {
  const { t } = useTranslation(["templates"]);
  const pool = usePoolBuildCheck(target.poolId ?? "");
  const host = useQuery({
    ...orpc.sandboxHosts.getHost.queryOptions({ input: { id: target.hostId ?? "" } }),
    enabled: target.hostId !== null,
    refetchIntervalInBackground: false,
    refetchInterval: HOST_STATUS_REFETCH_MS,
    staleTime: 0,
    meta: { skipGlobalErrorToast: true },
  });
  const hostVerdict = useHostBuildCheck(host.data, host.dataUpdatedAt);
  let reason:
    | BuildTargetCheck
    | { kind: "waitPool"; label: string }
    | { kind: "waitHost"; label: string }
    | { kind: "unknown" };
  if (target.poolId !== null) {
    reason =
      pool.check.kind !== "ok"
        ? pool.check
        : pool.label
          ? { kind: "waitPool", label: pool.label }
          : { kind: "unknown" };
  } else if (target.hostId !== null && host.data) {
    reason = hostVerdict.kind !== "ok" ? hostVerdict : { kind: "waitHost", label: host.data.label };
  } else reason = { kind: "unknown" };
  return (
    <div
      role="status"
      data-build-placing={reason.kind}
      className="flex min-w-0 flex-col gap-1 rounded-md border border-amber-600/40 bg-amber-600/10 p-3 text-sm text-amber-800 dark:text-amber-300"
    >
      <p>
        {t(`templates:placing.${reason.kind}`, { label: "label" in reason ? reason.label : "" })}
      </p>
      <CheckLink kind={reason.kind} lang={lang} />
    </div>
  );
}
