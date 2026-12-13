import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { BidiText } from "@wssp/ui/components/bidi-text";
import { Button, buttonVariants } from "@wssp/ui/components/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@wssp/ui/components/tabs";
import type { TFunction } from "i18next";
import { ArrowLeft, SquareTerminal, Trash2 } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { AdvancedDetails } from "@/components/advanced-details";
import { EmptyState } from "@/components/empty-state";
import { InlineRetry } from "@/components/inline-retry";
import { type OverflowAction, PageActions } from "@/components/page-actions";
import { PageHeader } from "@/components/page-shell";
import { SandboxConnectHint, SandboxConnections } from "@/components/sandboxes/sandbox-connections";
import { SandboxCredentials } from "@/components/sandboxes/sandbox-credentials";
import {
  Card,
  EgressCard,
  Field,
  GuestRootCard,
  IdRow,
  LifetimeCard,
  TemplateCard,
  UsageCard,
} from "@/components/sandboxes/sandbox-detail-cards";
import { DiskCard } from "@/components/sandboxes/sandbox-disk";
import { SandboxFiles } from "@/components/sandboxes/sandbox-files";
import {
  destroyDescriptionKey,
  type SandboxLifecycle,
  SandboxLifecycleDialogs,
  useSandboxLifecycle,
} from "@/components/sandboxes/sandbox-lifecycle";
import {
  CapacityWaitLine,
  HostText,
  ReceiptLine,
  type SandboxView,
} from "@/components/sandboxes/sandbox-parts";
import { SandboxPorts } from "@/components/sandboxes/sandbox-ports";
import {
  SANDBOX_SECTIONS,
  type SandboxSection,
  SandboxSummary,
} from "@/components/sandboxes/sandbox-summary";
import { SandboxTerminal } from "@/components/sandboxes/sandbox-terminal";
import {
  isSandboxBusy,
  SANDBOX_BUSY_REFETCH_MS,
  SANDBOX_IDLE_REFETCH_MS,
} from "@/components/sandboxes/sandboxes-page";
import { SkeletonList } from "@/components/skeleton-list";
import type { TerminalPanelHandle } from "@/components/terminal-panel";
import { useRerenderAt } from "@/hooks/use-rerender-at";
import { useSharingRestoration } from "@/hooks/use-sharing-restoration";
import { useStatusClock } from "@/hooks/use-status-clock";
import { useTwoFactorRedirectOnError } from "@/hooks/use-two-factor-redirect";
import { isolateDisplayText } from "@/i18n/interpolation";
import { translateText } from "@/i18n/translate-text";
import { dateTimeTitle, formatDateTime } from "@/lib/format-date-time";
import { formatGraceDuration } from "@/lib/format-duration";
import {
  hostConnectionState,
  nextExpiryObservationChangeAt,
  nextHostStateChangeAt,
} from "@/lib/host-status";
import { createIdleBackoff } from "@/lib/poll-backoff";
import { isQueryAccessError } from "@/lib/query-access-error";
import {
  isNotFound,
  offersRestoreOverride,
  restoreLoginWait,
  sandboxActions,
  sandboxHostView,
  sandboxLabels,
  sandboxTitle,
} from "@/lib/sandbox-rules";
import { finiteDeadline, sandboxDisplayOverride } from "@/lib/sandbox-status";
import { revisionLabel } from "@/lib/template-rules";
import { orpc } from "@/utils/orpc";
import { formatRelativeTime } from "@/utils/relative-time";
import { RenameSandboxSheet } from "./rename-sandbox-sheet";
import { SandboxProcesses } from "./sandbox-processes";
import { SaveAsTemplateDialog } from "./save-as-template-dialog";

/**
 * One sandbox (C47, design review #7): a header summary (state, step
 * progress, lifetime with Renew) with one primary action (Open terminal, or
 * Start when stopped), the rest in "More actions"; then tabs for Overview,
 * Terminal, Ports & previews, Files, Configuration and
 * Activity. Every action is a request: the page shows the server's answer and
 * then whatever the next read reports, never an assumed READY, STOPPED or
 * DELETED. Another owner's sandbox is a plain "not found" (the server's
 * NOT_FOUND).
 */

const SANDBOX_DETAIL_CONNECTED_MAX_REFETCH_MS = 20_000;
const SANDBOX_DETAIL_IDLE_MAX_REFETCH_MS = 60_000;

const sandboxDetailRefetchInterval = createIdleBackoff<SandboxView>({
  baseMs: SANDBOX_IDLE_REFETCH_MS,
  maxMs: SANDBOX_DETAIL_IDLE_MAX_REFETCH_MS,
  busyMs: SANDBOX_BUSY_REFETCH_MS,
  isBusy: (data) => Boolean(data && isSandboxBusy(data)),
  maxMsFor: (data) => {
    if (data?.expiryObservation?.state === "checking" && data.hostExpiryConfirmedAt == null) {
      return SANDBOX_IDLE_REFETCH_MS;
    }
    return data?.host?.status === "CONNECTED"
      ? SANDBOX_DETAIL_CONNECTED_MAX_REFETCH_MS
      : SANDBOX_DETAIL_IDLE_MAX_REFETCH_MS;
  },
  fingerprint: (data) =>
    data
      ? JSON.stringify([
          data.id,
          data.name,
          data.state,
          data.leaseExpiresAt,
          data.disk?.location ?? null,
          data.disk?.offloadState ?? null,
          data.host?.id ?? null,
          data.host?.status ?? null,
          data.host?.relayStatus ?? null,
          data.renewalPending,
          data.host?.deletionRequestedAt ?? null,
          data.lastLifecycleOperation?.id ?? null,
          data.lastLifecycleOperation?.state ?? null,
          data.hostExpiryConfirmedAt ?? null,
          data.expiryObservation?.state ?? null,
        ])
      : "",
});

type SandboxTabs = {
  tab?: SandboxSection;
  onTabChange: (tab: SandboxSection) => void;
};

export function SandboxDetailPage({
  lang,
  sandboxId,
  tab,
  onTabChange,
}: SandboxTabs & { lang: string; sandboxId: string }) {
  const { t, i18n } = useTranslation(["sandboxes", "dashboard", "common", "hosts"]);
  const query = useQuery({
    ...orpc.sandboxes.getSandbox.queryOptions({ input: { id: sandboxId } }),
    refetchIntervalInBackground: false,
    refetchInterval: sandboxDetailRefetchInterval,
    // A 404 is an answer (missing, or not yours); anything else is retried once.
    retry: (count, error) => !isNotFound(error) && count < 1,
    meta: { skipGlobalErrorToast: true },
  });
  useTwoFactorRedirectOnError(lang, [query.error]);
  const now = useStatusClock(query.dataUpdatedAt);
  const observationNow = Date.now();
  const installedDeadline = finiteDeadline(query.data?.leaseExpiresAtEffective);
  useRerenderAt(
    installedDeadline !== null &&
      installedDeadline > observationNow &&
      query.data?.state !== "STOPPED"
      ? Math.min(installedDeadline, observationNow + 60_000 - (observationNow % 60_000))
      : null,
  );
  useRerenderAt(nextHostStateChangeAt(query.data?.host ? [query.data.host] : [], now));
  useRerenderAt(
    nextExpiryObservationChangeAt(
      query.data?.hostExpiryConfirmedAt == null ? query.data?.expiryObservation : null,
      observationNow,
    ),
  );

  const back = (
    <Link
      to="/$lang/dashboard/sandboxes"
      params={{ lang }}
      className="inline-flex min-h-11 items-center gap-2 text-sm text-muted-foreground hover:text-foreground"
    >
      <ArrowLeft aria-hidden="true" className="size-4" />
      {t("sandboxes:detail.back")}
    </Link>
  );

  if (query.isPending)
    return (
      <section className="flex min-w-0 flex-col gap-6">
        {back}
        <SkeletonList count={3} className="rounded-xl border" />
      </section>
    );
  if (query.data === undefined || (query.isError && isQueryAccessError(query.error))) {
    return (
      <section className="flex min-w-0 flex-col gap-6">
        {back}
        {isNotFound(query.error) ? (
          <div role="status" data-sandbox-missing="">
            <EmptyState
              className="rounded-xl border px-4"
              title={t("sandboxes:detail.notFoundTitle")}
              description={t("sandboxes:detail.notFoundDescription")}
            />
          </div>
        ) : (
          <InlineRetry
            message={t("sandboxes:detail.loadFailed")}
            onRetry={() => void query.refetch()}
          />
        )}
      </section>
    );
  }
  return (
    <section className="flex min-w-0 max-w-full flex-col gap-6">
      {back}
      {query.isError && !isNotFound(query.error) ? (
        <InlineRetry
          message={t("sandboxes:detail.loadFailed")}
          onRetry={() => void query.refetch()}
        />
      ) : null}
      <SandboxDetail
        sandbox={query.data}
        lang={lang}
        locale={i18n.language}
        now={now}
        observationNow={observationNow}
        tab={tab}
        onTabChange={onTabChange}
      />
    </section>
  );
}

function SandboxDetail({
  sandbox,
  lang,
  locale,
  now,
  observationNow,
  tab = "overview",
  onTabChange,
}: SandboxTabs & {
  sandbox: SandboxView;
  lang: string;
  locale: string;
  now: number;
  observationNow: number;
}) {
  const { t } = useTranslation(["sandboxes", "hosts", "common"]);
  const restored = useSharingRestoration(sandbox.id, sandbox.accessGraceUntil);
  const lifecycle = useSandboxLifecycle(sandbox, lang);
  const { setOpen, problem, pending } = lifecycle;
  const terminalRef = useRef<TerminalPanelHandle>(null);
  const terminalPanelRef = useRef<HTMLDivElement>(null);
  const [terminalRequest, setTerminalRequest] = useState<string | null>(null);
  const [filesOpenedFor, setFilesOpenedFor] = useState<string | null>(null);
  const [capturing, setCapturing] = useState(false);
  const [renaming, setRenaming] = useState(false);
  const imagePolicy = useQuery({
    ...orpc.settings.imagePolicy.queryOptions(),
    staleTime: 60_000,
    meta: { skipGlobalErrorToast: true },
  });
  const canCapture =
    imagePolicy.data !== undefined &&
    imagePolicy.data.mode !== "off" &&
    (sandbox.state === "READY" || sandbox.state === "STOPPED");
  const actions = sandboxActions(sandbox.state, sandbox.lastLifecycleOperation);
  const display = sandboxDisplayOverride(sandbox);
  // The template card's query (shared cache): the guest's home, where terminal photos go.
  const guestHome = useQuery({
    ...orpc.sandboxTemplates.getTemplateRevision.queryOptions({
      input: { id: sandbox.template.revisionId },
    }),
    meta: { skipGlobalErrorToast: true },
  }).data?.guestHome;
  const hostView = sandboxHostView(sandbox.host, now);
  const waiting = sandbox.state === "WAITING_FOR_CAPACITY";
  const deleted = sandbox.state === "DELETED";
  // A start of an OFFLOADED sandbox restores its stored disk.
  const offloaded = sandbox.state === "OFFLOADED";
  const override = offersRestoreOverride(sandbox.state, problem, sandbox.lastLifecycleOperation);
  const loginWait = restoreLoginWait(sandbox.state, sandbox.lastLifecycleOperation);
  // A start already in flight is "Starting": offering Start again would only replay it.
  const startOffered = actions.has("startCold") && display === null;
  const sections = SANDBOX_SECTIONS.filter(
    (section) =>
      !deleted || section === "overview" || section === "configuration" || section === "activity",
  );

  const activeTab = sections.includes(tab) ? tab : "overview";
  // Start reading files on first use and keep transfers alive between tab switches.
  if (activeTab === "files" && filesOpenedFor !== sandbox.id) setFilesOpenedFor(sandbox.id);

  // effect:audited — attach after the selected tab commits and its terminal can be measured.
  useEffect(() => {
    if (terminalRequest !== sandbox.id || activeTab !== "terminal" || sandbox.state !== "READY")
      return;
    const frame = requestAnimationFrame(() => {
      setTerminalRequest(null);
      terminalPanelRef.current?.scrollIntoView({ block: "start" });
      terminalPanelRef.current?.focus({ preventScroll: true });
      terminalRef.current?.attach();
    });
    return () => cancelAnimationFrame(frame);
  }, [activeTab, sandbox.id, sandbox.state, terminalRequest]);

  const primary = deleted ? null : startOffered ? (
    <Button
      type="button"
      size="touch"
      data-primary-action="start"
      disabled={pending}
      onClick={() => setOpen("startCold")}
    >
      {t(offloaded ? "sandboxes:start.restoreAction" : "sandboxes:start.action")}
    </Button>
  ) : sandbox.state === "READY" ? (
    <Button
      type="button"
      size="touch"
      data-primary-action="terminal"
      onClick={() => {
        setTerminalRequest(sandbox.id);
        if (activeTab !== "terminal") onTabChange("terminal");
      }}
    >
      <SquareTerminal aria-hidden="true" className="size-4" />
      {t("sandboxes:openTerminal")}
    </Button>
  ) : (sandbox.state === "ERROR" || sandbox.state === "HOST_LOST" || waiting) &&
    actions.has("destroy") &&
    display !== "DESTROYING" ? (
    <Button
      type="button"
      variant="destructive"
      size="touch"
      data-primary-action="destroy"
      disabled={pending}
      onClick={lifecycle.openDestroy}
    >
      <Trash2 aria-hidden="true" className="size-4" />
      {t(waiting ? "sandboxes:destroy.waitingAction" : "sandboxes:destroy.action")}
    </Button>
  ) : null;
  const stopButton = (
    <Button
      type="button"
      size="touch"
      variant="outline"
      disabled={pending}
      onClick={() => setOpen("stop")}
    >
      {t("sandboxes:stop.action")}
    </Button>
  );
  const secondary = override ? (
    <Button
      type="button"
      size="touch"
      variant="outline"
      data-restore-override=""
      disabled={pending}
      onClick={() => setOpen("restoreOverride")}
    >
      {t("sandboxes:restoreOverride.action")}
    </Button>
  ) : actions.has("stop") ? (
    stopButton
  ) : null;
  const overflow: OverflowAction[] = [
    ...(actions.has("renew")
      ? [
          {
            id: "renew",
            label: t("sandboxes:renew.action"),
            disabled: pending,
            onSelect: () => setOpen("renew"),
          },
        ]
      : []),
    ...(override && actions.has("stop")
      ? [
          {
            id: "stop",
            label: t("sandboxes:stop.action"),
            disabled: pending,
            onSelect: () => setOpen("stop"),
          },
        ]
      : []),
    ...(actions.has("reconnectWarm")
      ? [
          {
            id: "reconnect",
            label: t("sandboxes:reconnect.action"),
            disabled: pending,
            onSelect: () => setOpen("reconnectWarm"),
          },
        ]
      : []),
    ...(deleted
      ? []
      : [{ id: "rename", label: t("sandboxes:rename.action"), onSelect: () => setRenaming(true) }]),
    ...(canCapture
      ? [
          {
            id: "capture",
            label: t("sandboxes:capture.action"),
            disabled: pending,
            onSelect: () => setCapturing(true),
          },
        ]
      : []),
    ...(actions.has("destroy")
      ? [
          {
            id: "destroy",
            label: t(waiting ? "sandboxes:destroy.waitingAction" : "sandboxes:destroy.action"),
            icon: Trash2,
            destructive: true,
            disabled: pending,
            onSelect: lifecycle.openDestroy,
          },
        ]
      : []),
  ];

  return (
    <Tabs
      className="gap-6"
      value={activeTab}
      onValueChange={(value) => {
        const next = sections.find((section) => section === value);
        if (next) {
          setTerminalRequest(null);
          onTabChange(next);
        }
      }}
    >
      <PageHeader
        className="sm:flex-col lg:flex-row"
        title={sandboxTitle(sandbox)}
        actions={
          <PageActions
            primary={primary}
            secondary={secondary}
            overflow={overflow}
            overflowLabel={t("sandboxes:actionsLabel")}
          />
        }
      />
      {renaming ? (
        <RenameSandboxSheet lang={lang} sandbox={sandbox} onClose={() => setRenaming(false)} />
      ) : null}
      {capturing ? (
        <SaveAsTemplateDialog sandbox={sandbox} lang={lang} onClose={() => setCapturing(false)} />
      ) : null}
      <SandboxSummary
        sandbox={sandbox}
        locale={locale}
        now={now}
        canRenew={actions.has("renew") && !pending}
        onRenew={() => setOpen("renew")}
        hideErrorHint={sandbox.state === "ERROR"}
      />
      <SandboxNotices
        sandbox={sandbox}
        lang={lang}
        now={now}
        hostOffline={hostView === "offline"}
        override={override}
        loginWait={loginWait}
        restored={restored}
        problem={problem}
        canDestroy={actions.has("destroy") && display !== "DESTROYING"}
        pending={pending}
        onDestroy={lifecycle.openDestroy}
        onRetryCleanup={() => lifecycle.mutations.retryCleanup.mutate({ id: sandbox.id })}
      />
      <TabsList aria-label={t("sandboxes:title")}>
        {sections.map((section) => (
          <TabsTrigger key={section} value={section}>
            {t(`sandboxes:sections.${section}`)}
          </TabsTrigger>
        ))}
      </TabsList>

      <TabsContent value="overview" className="space-y-4">
        <StateCard sandbox={sandbox} lang={lang} locale={locale} now={now} lifecycle={lifecycle} />
        <UsageCard sandbox={sandbox} locale={locale} now={now} />
        <LifetimeCard sandbox={sandbox} locale={locale} now={now} observationNow={observationNow} />
      </TabsContent>

      {deleted ? null : (
        <TabsContent
          ref={terminalPanelRef}
          value="terminal"
          keepMounted
          className="scroll-mt-2 space-y-4"
        >
          {/* Keyed: this component survives navigation to another cached
              sandbox, and A's terminal must never stay attached on B's page. */}
          <SandboxTerminal
            key={sandbox.id}
            ref={terminalRef}
            sandboxId={sandbox.id}
            name={sandbox.name}
            lang={lang}
            available={sandbox.state === "READY"}
            photo={
              actions.has("files") && guestHome ? { sandboxId: sandbox.id, guestHome } : undefined
            }
          />
          <SandboxConnectHint target={sandbox.name} />
        </TabsContent>
      )}

      {deleted ? null : (
        <TabsContent value="previews">
          <SandboxPorts sandbox={sandbox} />
        </TabsContent>
      )}

      {deleted ? null : (
        <TabsContent
          key={sandbox.id}
          value="files"
          keepMounted={filesOpenedFor === sandbox.id}
          className="space-y-4"
        >
          {actions.has("files") ? (
            <>
              <SandboxFiles sandboxId={sandbox.id} lang={lang} />
              <SandboxProcesses
                key={`processes-${sandbox.id}`}
                sandboxId={sandbox.id}
                available={actions.has("files")}
              />
            </>
          ) : (
            <p className="text-sm text-muted-foreground">{t("sandboxes:files.unavailable")}</p>
          )}
        </TabsContent>
      )}

      <TabsContent value="configuration" className="space-y-4">
        <DiskCard
          sandboxId={sandbox.id}
          disk={sandbox.disk}
          lang={lang}
          locale={locale}
          editable={!deleted}
        />
        <TemplateCard template={sandbox.template} lang={lang} />
        <EgressCard sandbox={sandbox} waiting={waiting} />
        <GuestRootCard sandbox={sandbox} waiting={waiting} />
        {deleted ? null : (
          <SandboxCredentials
            key={`credentials-${sandbox.id}`}
            lang={lang}
            sandboxId={sandbox.id}
            sandboxState={sandbox.state}
          />
        )}
        {actions.has("destroy") ? (
          <section
            aria-labelledby="sandbox-danger-zone"
            data-sandbox-danger-zone=""
            className="flex min-w-0 flex-col gap-3 rounded-xl border border-destructive/40 bg-card p-4 text-card-foreground"
          >
            <h3
              id="sandbox-danger-zone"
              className="font-heading text-sm font-semibold text-destructive"
            >
              {t(waiting ? "sandboxes:destroy.waitingAction" : "sandboxes:destroy.action")}
            </h3>
            <p className="text-sm text-muted-foreground">
              {t(destroyDescriptionKey(sandbox.state, waiting))}
            </p>
            <div className="flex flex-wrap gap-2">
              <Button
                type="button"
                variant="destructive"
                size="touch"
                data-danger-zone-destroy=""
                disabled={pending}
                onClick={lifecycle.openDestroy}
              >
                <Trash2 aria-hidden="true" className="size-4" />
                {t(waiting ? "sandboxes:destroy.waitingAction" : "sandboxes:destroy.action")}
              </Button>
            </div>
          </section>
        ) : null}
      </TabsContent>

      <TabsContent value="activity" className="space-y-4">
        <Card title={t("sandboxes:receipt.title")} id="sandbox-receipt">
          <ReceiptLine receipt={sandbox.lastLifecycleOperation} locale={locale} now={now} />
          <p className="text-sm text-muted-foreground">{t("sandboxes:detail.activityHint")}</p>
          <Link
            to="/$lang/dashboard/operations"
            params={{ lang }}
            search={{ sandboxId: sandbox.id }}
            data-sandbox-operations={sandbox.id}
            className={buttonVariants({
              variant: "outline",
              size: "touch",
              className: "self-start",
            })}
          >
            {t("sandboxes:detail.operations")}
          </Link>
        </Card>
        {/* Kept after the sandbox is destroyed: the audit outlives it. */}
        <SandboxConnections key={`connections-${sandbox.id}`} lang={lang} sandboxId={sandbox.id} />
      </TabsContent>

      <SandboxLifecycleDialogs
        sandbox={sandbox}
        lang={lang}
        lifecycle={lifecycle}
        waiting={waiting}
      />
    </Tabs>
  );
}

/** Specific explanation for a known `lastErrorCode`, shared between the error banner and Overview. */
function sandboxErrorExplanation(
  t: TFunction,
  sandbox: SandboxView,
): { attr: string; text: string } | null {
  switch (sandbox.lastErrorCode) {
    case "host_effect_not_issued":
      if (sandbox.state === "ERROR")
        return {
          attr: "data-effect-not-issued",
          text: t("sandboxes:lifetime.hostEffectNotIssued"),
        };
      if (sandbox.state === "STOPPED")
        return { attr: "data-start-not-issued", text: t("sandboxes:lifetime.startNotIssued") };
      return null;
    case "host_disconnect_expired":
      return {
        attr: "data-host-disconnect-expired",
        text: t("sandboxes:lifetime.hostDisconnectExpired"),
      };
    case "open_egress_not_permitted":
      return { attr: "data-egress-revoked", text: t("sandboxes:egress.revoked") };
    case "guest_sudo_not_permitted":
      return { attr: "data-guest-sudo-revoked", text: t("sandboxes:guestRoot.revoked") };
    case "egress_guard_unavailable":
      return {
        attr: "data-egress-guard-unavailable",
        text: t("sandboxes:egress.guardUnavailable"),
      };
    case "instance_missing":
      return { attr: "data-instance-missing", text: t("sandboxes:lifetime.instanceMissing") };
    case "expiry_failed":
      return {
        attr: "data-expiry-failed",
        text: t("sandboxes:lifetime.expiryFailed", {
          reason: sandbox.expiryFailureReason ?? "",
        }),
      };
    default:
      return null;
  }
}

/** Host, access and request warnings between the summary and the sections. */
function SandboxNotices({
  sandbox,
  lang,
  now,
  hostOffline,
  override,
  loginWait,
  restored,
  problem,
  canDestroy,
  pending,
  onDestroy,
  onRetryCleanup,
}: {
  sandbox: SandboxView;
  lang: string;
  now: number;
  hostOffline: boolean;
  override: boolean;
  loginWait: ReturnType<typeof restoreLoginWait>;
  restored: boolean;
  problem: SandboxLifecycle["problem"];
  canDestroy: boolean;
  pending: boolean;
  onDestroy: () => void;
  onRetryCleanup: () => void;
}) {
  const { t, i18n } = useTranslation(["sandboxes", "hosts"]);
  const live = sandbox.state !== "DELETED";
  const cleanupPending =
    sandbox.state === "ERROR" && sandbox.lastErrorCode === "restore_cleanup_pending";
  const errorDetail = sandboxErrorExplanation(t, sandbox);
  return (
    <>
      {sandbox.state === "ERROR" ? (
        <div
          role="alert"
          data-sandbox-error-banner=""
          className="flex min-w-0 flex-col gap-3 rounded-md border border-destructive/40 bg-destructive/10 p-3 text-sm"
        >
          <p className="font-medium text-destructive">
            {errorDetail?.text ?? t("sandboxes:stateHint.problem")}
          </p>
          <div className="flex flex-wrap items-center gap-2">
            {cleanupPending ? (
              <Button
                type="button"
                size="touch"
                variant="secondary"
                data-error-banner-retry-cleanup=""
                disabled={pending}
                onClick={onRetryCleanup}
              >
                {t("sandboxes:retryCleanup.action")}
              </Button>
            ) : null}
            {canDestroy ? (
              <Button
                type="button"
                size="touch"
                variant="destructive"
                data-error-banner-destroy=""
                disabled={pending}
                onClick={onDestroy}
              >
                <Trash2 aria-hidden="true" className="size-4" />
                {t("sandboxes:destroy.action")}
              </Button>
            ) : null}
            <Link
              to="/$lang/dashboard/sandboxes/new"
              params={{ lang }}
              className={buttonVariants({ variant: "outline", size: "touch" })}
            >
              {t("sandboxes:create.action")}
            </Link>
          </div>
        </div>
      ) : null}
      {sandbox.capacityWait ? <CapacityWaitLine wait={sandbox.capacityWait} lang={lang} /> : null}
      {hostOffline && sandbox.host && live ? (
        <p
          role="status"
          data-host-offline=""
          className="rounded-md border border-amber-600/40 bg-amber-600/10 p-3 text-sm text-amber-800 dark:text-amber-300"
        >
          {translateText(t, "sandboxes:hostOffline", {
            host: sandbox.host.label,
            state: t(`hosts:status.${hostConnectionState(sandbox.host, now)}`),
          })}
        </p>
      ) : null}
      {sandbox.host?.quarantinedAt && live ? (
        <p
          role="status"
          data-host-quarantined=""
          className="rounded-md border border-destructive/40 bg-destructive/10 p-3 text-sm text-destructive"
        >
          {t("sandboxes:hostQuarantined", { host: sandbox.host.label })}
        </p>
      ) : null}
      {problem ? (
        <p role="alert" data-action-problem={problem} className="text-sm text-destructive">
          {t(`sandboxes:problem.${problem}`)}
        </p>
      ) : null}
      {override ? (
        <p data-restore-override-hint="" className="text-sm text-muted-foreground">
          {t("sandboxes:restoreOverride.hint")}
        </p>
      ) : null}
      {loginWait ? (
        <div
          role="status"
          data-restore-login-wait={loginWait}
          className="flex min-w-0 flex-wrap items-center gap-x-3 rounded-md border border-amber-600/40 bg-amber-600/10 px-3 py-1 text-sm text-amber-800 dark:text-amber-300"
        >
          <p className="min-w-0 py-2">{t(`sandboxes:restoreLoginWait.${loginWait}`)}</p>
          <Link
            to="/$lang/settings/tool-sign-ins"
            params={{ lang }}
            className="inline-flex min-h-11 items-center font-medium underline underline-offset-4"
          >
            {t("sandboxes:restoreLoginWait.logins")}
          </Link>
        </div>
      ) : null}
      {restored ? (
        <p role="status" data-access-restored="" className="text-sm">
          {t("sandboxes:sharing.restored")}
        </p>
      ) : null}
      {sandbox.accessGraceUntil ? (
        <p
          role="alert"
          data-access-grace=""
          className="rounded-md border border-destructive/40 bg-destructive/10 p-3 text-sm text-destructive"
        >
          {t("sandboxes:sharing.loss", {
            date: formatDateTime(sandbox.accessGraceUntil, i18n.language),
          })}
        </p>
      ) : null}
    </>
  );
}

/** Where and how the sandbox runs: host, storage, template, placement, labels, last error. */
function StateCard({
  sandbox,
  lang,
  locale,
  now,
  lifecycle,
}: {
  sandbox: SandboxView;
  lang: string;
  locale: string;
  now: number;
  lifecycle: SandboxLifecycle;
}) {
  const { t } = useTranslation(["sandboxes"]);
  const labels = sandboxLabels(sandbox.metadata);
  const waiting = sandbox.state === "WAITING_FOR_CAPACITY";
  const { pending } = lifecycle;
  const retryCleanup = lifecycle.mutations.retryCleanup;
  const cleanupPending =
    sandbox.state === "ERROR" && sandbox.lastErrorCode === "restore_cleanup_pending";
  const errorDetail = sandboxErrorExplanation(t, sandbox);
  return (
    <Card title={t("sandboxes:fields.state")} id="sandbox-overview">
      <dl className="grid min-w-0 gap-3 text-sm sm:grid-cols-2">
        <Field label={t("sandboxes:fields.host")}>
          <span data-sandbox-host="">
            <HostText host={sandbox.host} now={now} waiting={waiting} />
          </span>
        </Field>
        <Field label={t("sandboxes:fields.storage")}>
          <span data-sandbox-storage="">
            {sandbox.storagePoolName ? (
              <BidiText>{sandbox.storagePoolName}</BidiText>
            ) : (
              t("sandboxes:storageUnknown")
            )}
          </span>
        </Field>
        <Field label={t("sandboxes:detail.templateVersion")}>
          <span data-revision-label="">
            <Link
              to="/$lang/dashboard/templates"
              params={{ lang }}
              className="inline-flex min-h-11 items-center font-medium underline underline-offset-4"
            >
              {revisionLabel(sandbox.template)}
            </Link>
          </span>
        </Field>
        <Field label={t("sandboxes:detail.placement")}>
          <span data-placement="">
            {sandbox.originPoolId
              ? sandbox.placementPoolLabel
                ? t("sandboxes:detail.placementPool", { label: sandbox.placementPoolLabel })
                : t("sandboxes:detail.placementSharedPool")
              : sandbox.host
                ? t("sandboxes:detail.placementHost", { label: sandbox.host.label })
                : t("sandboxes:detail.placementHostUnknown")}
          </span>
        </Field>
        <Field label={t("sandboxes:fields.created")}>
          <span title={dateTimeTitle(sandbox.createdAt, locale)}>
            {formatRelativeTime(new Date(sandbox.createdAt).getTime(), locale, now)}
          </span>
        </Field>
        {sandbox.originPoolId ? (
          <Field label={t("sandboxes:fields.acceptedGrace")}>
            <span data-accepted-grace="">
              {formatGraceDuration(sandbox.acceptedGraceSeconds, locale)}
            </span>
            <span className="block text-xs text-muted-foreground">
              {t("sandboxes:fields.acceptedGraceHint")}
            </span>
          </Field>
        ) : null}
        <Field label={t("sandboxes:fields.labels")} wide>
          {labels.length === 0 ? (
            <span className="text-muted-foreground">{t("sandboxes:fields.noLabels")}</span>
          ) : (
            <ul className="flex flex-wrap gap-1">
              {labels.map(([key, value]) => (
                <li
                  key={key}
                  className="max-w-full truncate rounded border bg-muted/50 px-1.5 py-0.5 font-mono text-xs"
                >
                  {`${isolateDisplayText(key)}=${isolateDisplayText(value)}`}
                </li>
              ))}
            </ul>
          )}
        </Field>
        {sandbox.lastErrorCode ? (
          <Field label={t("sandboxes:fields.error")}>
            <span className="font-mono text-xs">{sandbox.lastErrorCode}</span>
            {errorDetail ? (
              <span {...{ [errorDetail.attr]: "" }} className="block text-xs text-muted-foreground">
                {errorDetail.text}
              </span>
            ) : null}
            {cleanupPending ? (
              <Button
                type="button"
                size="touch"
                variant="secondary"
                data-retry-cleanup=""
                className="mt-2"
                disabled={pending}
                onClick={() => retryCleanup.mutate({ id: sandbox.id })}
              >
                {t("sandboxes:retryCleanup.action")}
              </Button>
            ) : null}
          </Field>
        ) : null}
      </dl>
      <AdvancedDetails summary={t("sandboxes:detail.identifiersTitle")} preview={sandbox.id}>
        <IdRow label={t("sandboxes:detail.sandboxId")} value={sandbox.id} />
        <IdRow label={t("sandboxes:detail.revisionId")} value={sandbox.templateRevisionId} />
        {sandbox.originPoolId ? (
          <IdRow label={t("sandboxes:detail.poolId")} value={sandbox.originPoolId} />
        ) : null}
        {sandbox.storagePoolId ? (
          <IdRow label={t("sandboxes:detail.storageId")} value={sandbox.storagePoolId} />
        ) : null}
      </AdvancedDetails>
    </Card>
  );
}
