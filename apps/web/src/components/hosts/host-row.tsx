import { Link } from "@tanstack/react-router";
import type { AppRouterClient } from "@wssp/api/routers/index";
import { VM_SIZE_LIMITS } from "@wssp/api/sandbox/contracts";
import { Badge } from "@wssp/ui/components/badge";
import { BidiText } from "@wssp/ui/components/bidi-text";
import { cn } from "@wssp/ui/lib/utils";
import { ChevronRight } from "lucide-react";
import { useTranslation } from "react-i18next";
import { dateTimeTitle } from "@/lib/format-date-time";
import {
  formatAge,
  type HostConnectionState,
  hostConnectionState,
  hostDrainBadge,
  hostEgressBlocker,
  hostExpiryObservationDisplayState,
  hostGuardState,
  toMs,
} from "@/lib/host-status";
import type { HostUpdateView } from "@/lib/host-update";
import { HostUpdateBadges } from "./host-update-badges";

type HostPage = Awaited<ReturnType<AppRouterClient["sandboxHosts"]["listHosts"]>>;
export type HostItem = HostPage["items"][number];

export const STATE_TONE: Record<HostConnectionState, string> = {
  ready: "border-emerald-600/40 bg-emerald-600/10 text-emerald-700 dark:text-emerald-400",
  stale: "border-amber-600/40 bg-amber-600/10 text-amber-700 dark:text-amber-400",
  quarantined: "border-destructive/40 bg-destructive/10 text-destructive",
  reconnecting: "border-amber-600/40 bg-amber-600/10 text-amber-700 dark:text-amber-400",
  offline: "border-border bg-muted text-muted-foreground",
  never: "border-border bg-muted text-muted-foreground",
  revoked: "border-destructive/40 bg-destructive/10 text-destructive",
  deleting: "border-destructive/40 bg-destructive/10 text-destructive",
};

export function HostRelayBadge({ host, state }: { host: HostItem; state: HostConnectionState }) {
  const { t } = useTranslation("hosts");
  const relay = host.relayStatus;
  if (
    state !== "ready" ||
    (relay !== "reconciling" && relay !== "update_only" && relay !== "ready")
  )
    return null;
  return (
    <Pill tone={STATE_TONE[relay === "ready" ? "ready" : "reconnecting"]} data-host-relay={relay}>
      {t("relayStatus.summary", { state: t(`relayStatus.${relay}`) })}
    </Pill>
  );
}

/** A MiB amount as a GiB number with at most one decimal (94208 → "92"); the caller adds the unit. */
export function formatGiB(mib: number, locale: string): string {
  return new Intl.NumberFormat(locale, { maximumFractionDigits: 1 }).format(mib / 1024);
}

export function Pill({
  tone,
  children,
  ...rest
}: { tone: string; children: string } & Record<`data-${string}`, string>) {
  return (
    <Badge
      {...rest}
      className={cn(
        "inline-flex items-center rounded-sm border px-2 py-0.5 text-xs font-medium",
        tone,
      )}
    >
      {children}
    </Badge>
  );
}

/**
 * One host in the Hosts list: label, status, heartbeat, live sandboxes and a
 * RAM/vCPU meter, as a single link to its detail page (where the full card,
 * storage, network and actions live).
 */
export function HostRow({
  host,
  now,
  observationNow = now,
  lang,
  locale,
  updateView,
}: {
  host: HostItem;
  now: number;
  observationNow?: number;
  lang: string;
  locale: string;
  updateView?: HostUpdateView;
}) {
  const { t } = useTranslation("hosts");
  const state = hostConnectionState(host, now);
  const drainBadge = hostDrainBadge(host);
  const egressBlocker = state === "deleting" ? null : hostEgressBlocker(host);
  const guard = hostGuardState(host);
  const expiryObservation = hostExpiryObservationDisplayState(
    host.expiryObservation,
    observationNow,
  );
  const beat = toMs(host.lastHeartbeatAt);
  return (
    <li data-host-id={host.id} data-state={state} className="min-w-0">
      <Link
        to="/$lang/settings/hosts/$hostId"
        params={{ lang, hostId: host.id }}
        aria-label={t("row.open", { label: host.label })}
        className="flex min-h-11 min-w-0 items-center gap-3 rounded-xl border bg-card p-4 text-card-foreground transition-colors hover:bg-muted/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
      >
        <div className="flex min-w-0 flex-1 flex-col gap-2">
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <span className="min-w-0 truncate font-medium">
              <BidiText>{host.label}</BidiText>
            </span>
            {host.slug !== host.label ? (
              <span className="min-w-0 truncate font-mono text-xs text-muted-foreground">
                <BidiText>{host.slug}</BidiText>
              </span>
            ) : null}
            <Pill tone={STATE_TONE[state]} data-host-status={state}>
              {t(`status.${state}`)}
            </Pill>
            <HostRelayBadge host={host} state={state} />
            <HostUpdateBadges host={host} view={updateView} />
            {drainBadge ? (
              <Pill
                tone="border-amber-600/40 bg-amber-600/10 text-amber-700 dark:text-amber-400"
                data-host-drain={drainBadge}
              >
                {t(`drain.${drainBadge}`)}
              </Pill>
            ) : null}
            {egressBlocker ? (
              <Pill
                tone="border-destructive/40 bg-destructive/10 text-destructive"
                data-host-egress=""
              >
                {t("egress.badge")}
              </Pill>
            ) : null}
            {state === "ready" && !egressBlocker && guard !== "running" ? (
              <Pill
                tone="border-destructive/40 bg-destructive/10 text-destructive"
                data-host-guard-badge=""
              >
                {t("egress.guard.badge")}
              </Pill>
            ) : null}
            {expiryObservation ? (
              <Pill
                tone={
                  expiryObservation === "checking"
                    ? "border-border bg-muted text-muted-foreground"
                    : "border-destructive/40 bg-destructive/10 text-destructive"
                }
                data-host-expiry-observation={expiryObservation}
              >
                {t(`expiryObservation.${expiryObservation}`)}
              </Pill>
            ) : null}
          </div>
          <p className="flex min-w-0 flex-wrap gap-x-3 gap-y-1 text-xs text-muted-foreground">
            <span title={dateTimeTitle(beat, locale)}>
              {beat == null
                ? t("row.heartbeatNever")
                : t("row.heartbeat", { age: formatAge(beat, locale, now) })}
            </span>
            <span data-host-capacity="">
              {t("capacity.value", { count: host.liveSandboxCount })}
            </span>
          </p>
          <div className="grid min-w-0 gap-2 sm:grid-cols-2">
            <Meter
              kind="memory"
              label={t("row.ram")}
              used={host.capacity.memoryReservedMiB}
              total={host.capacity.memoryBudgetMiB}
              valueText={(used, total, free) =>
                t("row.memoryUse", {
                  used: formatGiB(used, locale),
                  total: formatGiB(total, locale),
                  free: formatGiB(free, locale),
                })
              }
            />
            <Meter
              kind="vcpu"
              label={t("row.vcpu")}
              hint={t("vmCapacity.vcpuBudgetHint", {
                multiplier: VM_SIZE_LIMITS.hostVcpuBudgetDefaultThreadsMultiplier,
                max: VM_SIZE_LIMITS.hostVcpuBudgetMax,
              })}
              used={host.capacity.vcpuReserved}
              total={host.capacity.vcpuBudget}
              valueText={(used, total, free) => t("row.vcpuUse", { used, total, free })}
            />
          </div>
        </div>
        <ChevronRight aria-hidden="true" className="size-4 shrink-0 text-muted-foreground" />
      </Link>
    </li>
  );
}

export function Meter({
  kind,
  label,
  used,
  total,
  valueText,
  hint,
}: {
  kind: string;
  label: string;
  /** What the number means, on hover (the vCPU budget is not CPU threads). */
  hint?: string;
  used: number | null;
  total: number | null;
  /** Names used and free explicitly: a bare "3.9 of 4" reads as either. */
  valueText: (used: number, total: number, free: number) => string;
}) {
  const { t } = useTranslation("hosts");
  if (used == null || total == null || total <= 0)
    return (
      <p data-host-meter={kind} title={hint} className="text-xs text-muted-foreground">
        {label}: {t("daemon.notReported")}
      </p>
    );
  const percent = Math.min(100, Math.round((used / total) * 100));
  const text = valueText(used, total, Math.max(0, total - used));
  return (
    <div data-host-meter={kind} title={hint} className="flex min-w-0 flex-col gap-1">
      <div className="flex min-w-0 justify-between gap-2 text-xs">
        <span className="text-muted-foreground">{label}</span>
        <span className="tabular-nums">{text}</span>
      </div>
      <div
        role="meter"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={total}
        aria-valuenow={Math.min(used, total)}
        aria-valuetext={text}
        className="h-1.5 w-full overflow-hidden rounded-full bg-muted"
      >
        <div
          className={cn("h-full rounded-full", used > total ? "bg-destructive" : "bg-primary")}
          style={{ width: `${percent}%` }}
        />
      </div>
    </div>
  );
}
