import { type QueryClient, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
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
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@wssp/ui/components/dialog";
import { toast } from "@wssp/ui/components/sileo";
import { type ReactNode, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { ConfirmDeleteDialog } from "@/components/confirm-delete-dialog";
import { InlineRetry } from "@/components/inline-retry";
import { OffloadPolicyText } from "@/components/sandboxes/sandbox-disk";
import { LifetimeFields, type SandboxView } from "@/components/sandboxes/sandbox-parts";
import { useTwoFactorRedirect, useTwoFactorRedirectOnError } from "@/hooks/use-two-factor-redirect";
import { translateText } from "@/i18n/translate-text";
import {
  hasStoredCopy,
  IntentKeys,
  KEEP_LIFETIME,
  keepLifetimeAllowed,
  type LifetimeLimit,
  lifetimeMs,
  longestLifetime,
  renewalInput,
  type SandboxProblem,
  sandboxProblem,
  startLeaseInput,
} from "@/lib/sandbox-rules";
import {
  finiteDeadline,
  formatClock,
  renewDefaultMinutes,
  renewPreview,
} from "@/lib/sandbox-status";
import { orpc } from "@/utils/orpc";

/**
 * Lifecycle requests of the sandbox detail page (C47) and their dialogs:
 * stop, start/restore (and the creator-key override), reconnect, renew and
 * destroy. Every action is a request: the page shows the server's answer and
 * then whatever the next read reports, never an assumed state.
 */

export type LifecycleDialog =
  | "stop"
  | "startCold"
  | "restoreOverride"
  | "reconnectWarm"
  | "destroy"
  | "renew";

/** Problems after which the same request cannot succeed: the next click gets a new key. */
const DEFINITE: ReadonlySet<SandboxProblem> = new Set([
  "notFound",
  "stateChanged",
  "keyReused",
  "hostCapacity",
  "sizeInvalid",
  "diskBelowImage",
  "sizeUnsupported",
  "sizeMismatch",
  "hostUnavailable",
  "hostDraining",
  "restoreNoAllowedHost",
  "diskUnavailable",
  "hostDeleting",
  "templateMissing",
  "hostNoEgress",
  "nestedVirtUnavailable",
  "egressGuardUnavailable",
  "openEgressNotPermitted",
  "labels",
  "invalid",
  "forbidden",
  "leaseExceedsPolicy",
]);

function invalidateSandboxes(queryClient: QueryClient) {
  void queryClient.invalidateQueries({ queryKey: orpc.sandboxes.key() });
}

/** The lifecycle mutations, the open dialog and the last problem, for one sandbox. */
export function useSandboxLifecycle(
  sandbox: SandboxView,
  lang: string,
  /** The dialog to open at once (the list's Start/Stop opens its confirmation). */
  initialOpen: LifecycleDialog | null = null,
) {
  const { t } = useTranslation(["sandboxes"]);
  const queryClient = useQueryClient();
  const redirect = useTwoFactorRedirect(lang);
  const intents = useRef(new IntentKeys());
  const [open, setOpen] = useState<LifecycleDialog | null>(initialOpen);
  const [problem, setProblem] = useState<SandboxProblem | null>(null);
  // The destroy confirmation types the name shown when the dialog opened (F8):
  // a rename refetched while it is open never changes the token under the user.
  const [destroyToken, setDestroyToken] = useState(sandbox.name);
  const offloaded = sandbox.state === "OFFLOADED";

  const handlers = (done: () => string) => ({
    meta: { skipGlobalErrorToast: true },
    onMutate: () => setProblem(null),
    onSuccess: () => {
      intents.current.settle();
      setOpen(null);
      toast.success(done());
    },
    onError: (error: unknown) => {
      setOpen(null);
      if (redirect(error)) return;
      const next = sandboxProblem(error);
      setProblem(next);
      if (DEFINITE.has(next)) intents.current.settle();
    },
    onSettled: () => invalidateSandboxes(queryClient),
  });
  const stop = useMutation({
    ...orpc.sandboxes.stopSandbox.mutationOptions(),
    ...handlers(() => t("sandboxes:stop.done")),
  });
  const reconnect = useMutation({
    ...orpc.sandboxes.reconnectSandbox.mutationOptions(),
    ...handlers(() => t("sandboxes:reconnect.done")),
  });
  const start = useMutation({
    ...orpc.sandboxes.reconnectSandbox.mutationOptions(),
    ...handlers(() => t(offloaded ? "sandboxes:start.restoreDone" : "sandboxes:start.done")),
  });
  const destroy = useMutation({
    ...orpc.sandboxes.killSandbox.mutationOptions(),
    ...handlers(() => t("sandboxes:destroy.done")),
  });
  // The last renewal sent. While its intent is still held (the outcome is
  // uncertain), reopening Renew starts from this choice, so a retry replays
  // that request instead of a recomputed default with a new key.
  const renewSent = useRef<{ sandboxId: string; minutes: string } | null>(null);
  // The last Start/Restore lifetime sent, for the same replay (and for the
  // restore override that follows a refused restore).
  const startSent = useRef<{ sandboxId: string; minutes: string } | null>(null);
  const renew = useMutation({
    ...orpc.sandboxes.setSandboxTimeout.mutationOptions(),
    ...handlers(() => t("sandboxes:renew.accepted")),
  });
  // Re-queue the cleanup of a failed restore.
  const retryCleanup = useMutation({
    ...orpc.sandboxes.retryCleanup.mutationOptions(),
    ...handlers(() => t("sandboxes:retryCleanup.done")),
  });
  const pending =
    stop.isPending ||
    reconnect.isPending ||
    start.isPending ||
    destroy.isPending ||
    renew.isPending ||
    retryCleanup.isPending;
  // An intent is kept only while its outcome is uncertain (success and every
  // definite refusal settle it), so a retry must replay it even though the
  // refetch after a lost response shows the generation or lease revision that
  // request itself produced. Binding the key to those would mint a second
  // request instead. The sandbox ID stays in it: this component survives
  // navigation to another cached sandbox, and A's intent must never replay on B.
  const signature = (body: unknown) => JSON.stringify({ sandboxId: sandbox.id, body });

  return {
    open,
    setOpen,
    problem,
    pending,
    intents,
    signature,
    destroyToken,
    openDestroy: () => {
      setDestroyToken(sandbox.name);
      setOpen("destroy");
    },
    mutations: { stop, reconnect, start, destroy, renew, retryCleanup },
    renewSent,
    startSent,
  };
}

export type SandboxLifecycle = ReturnType<typeof useSandboxLifecycle>;

/** Copy key for the Destroy description in both the Danger Zone card and the confirmation dialog. */
export function destroyDescriptionKey(state: SandboxView["state"], waiting: boolean) {
  return waiting
    ? "sandboxes:destroy.waitingDescription"
    : state === "STOPPING"
      ? "sandboxes:destroy.recoveryDescription"
      : "sandboxes:destroy.description";
}

const ALERT_WIDTH =
  "max-w-[calc(100%-2rem)]! sm:max-w-md! data-[size=default]:max-w-[calc(100%-2rem)]! data-[size=default]:sm:max-w-md! data-[size=sm]:max-w-[calc(100%-2rem)]!";
const DIALOG_CLASS = "sm:max-w-md";

export function SandboxLifecycleDialogs({
  sandbox,
  lang,
  lifecycle,
  waiting,
}: {
  sandbox: SandboxView;
  lang: string;
  lifecycle: SandboxLifecycle;
  waiting: boolean;
}) {
  const { t } = useTranslation(["sandboxes", "common"]);
  const { open, setOpen, intents, signature, mutations } = lifecycle;
  const { stop, reconnect, start, destroy } = mutations;
  const limits = useQuery({
    ...orpc.sandboxes.getLimits.queryOptions(),
    meta: { skipGlobalErrorToast: true },
  });
  useTwoFactorRedirectOnError(lang, [limits.error]);
  // This sandbox's own lease path (deployment, host, pool and membership),
  // read for display; the server re-checks it under its locks.
  const lifetimeLimit: LifetimeLimit = {
    maxTimeoutMs: sandbox.leaseLimit.finiteMaxMs,
    allowUnlimited: sandbox.leaseLimit.unlimited,
  };
  const onExpire = sandbox.leaseExpireAction === "DESTROY" ? "destroy" : "stop";
  const limitsRetry = limits.isError ? (
    <InlineRetry
      message={t("sandboxes:lifetime.limitsFailed")}
      onRetry={() => void limits.refetch()}
    />
  ) : null;

  return (
    <>
      <AlertDialog open={open === "stop"} onOpenChange={(next) => setOpen(next ? "stop" : null)}>
        <AlertDialogContent className={ALERT_WIDTH}>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {translateText(t, "sandboxes:stop.title", { name: sandbox.name })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t(
                ["REQUESTED", "SCHEDULED", "PROVISIONING"].includes(sandbox.state)
                  ? "sandboxes:stop.bootDescription"
                  : "sandboxes:stop.description",
              )}
            </AlertDialogDescription>
            {sandbox.disk && sandbox.disk.eligibility !== "never" ? (
              <p data-stop-offload-policy="" className="text-sm text-muted-foreground">
                {t("sandboxes:stop.offloadPolicy")}{" "}
                <OffloadPolicyText policy={sandbox.disk.offloadPolicy} />
              </p>
            ) : null}
          </AlertDialogHeader>
          <AlertDialogFooter className="sm:flex-wrap">
            <AlertDialogCancel className="min-h-[44px] w-full sm:w-auto">
              {t("common:actions.cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              className="min-h-[44px] w-full sm:w-auto"
              disabled={stop.isPending}
              onClick={() =>
                stop.mutate(
                  intents.current.for("stop", signature("stop"), (idempotencyKey) => ({
                    id: sandbox.id,
                    idempotencyKey,
                  })),
                )
              }
            >
              {stop.isPending ? t("sandboxes:stop.pending") : t("sandboxes:stop.confirm")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog
        open={open === "reconnectWarm"}
        onOpenChange={(next) => setOpen(next ? "reconnectWarm" : null)}
      >
        <AlertDialogContent className={ALERT_WIDTH}>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("sandboxes:reconnect.title")}</AlertDialogTitle>
            <AlertDialogDescription>{t("sandboxes:reconnect.description")}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter className="sm:flex-wrap">
            <AlertDialogCancel className="min-h-[44px] w-full sm:w-auto">
              {t("common:actions.cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              data-reconnect-confirm=""
              className="min-h-[44px] w-full sm:w-auto"
              disabled={reconnect.isPending}
              onClick={() =>
                reconnect.mutate(
                  intents.current.for("reconnect", signature("warm"), (idempotencyKey) => ({
                    id: sandbox.id,
                    mode: "warm" as const,
                    idempotencyKey,
                  })),
                )
              }
            >
              {reconnect.isPending
                ? t("sandboxes:reconnect.pending")
                : t("sandboxes:reconnect.confirm")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {open === "startCold" ? (
        <StartDialog
          // Its pick belongs to this sandbox: an open dialog never carries it
          // to another cached sandbox the page navigates to.
          key={sandbox.id}
          sandbox={sandbox}
          lifecycle={lifecycle}
          lifetimeLimit={lifetimeLimit}
          limitsRetry={limitsRetry}
        />
      ) : null}

      <AlertDialog
        open={open === "restoreOverride"}
        onOpenChange={(next) => setOpen(next ? "restoreOverride" : null)}
      >
        <AlertDialogContent className={ALERT_WIDTH}>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("sandboxes:restoreOverride.title")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("sandboxes:restoreOverride.description")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter className="sm:flex-wrap">
            <AlertDialogCancel className="min-h-[44px] w-full sm:w-auto">
              {t("common:actions.cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              data-restore-override-confirm=""
              className="min-h-[44px] w-full sm:w-auto"
              disabled={start.isPending}
              onClick={() => {
                // The override repeats the refused restore with its lifetime.
                const sent = lifecycle.startSent.current;
                const minutes = sent?.sandboxId === sandbox.id ? sent.minutes : KEEP_LIFETIME;
                start.mutate(
                  intents.current.for(
                    "restoreOverride",
                    signature({ minutes, onExpire, override: true }),
                    (idempotencyKey) => ({
                      id: sandbox.id,
                      mode: "cold" as const,
                      ...(startLeaseInput(minutes, lifetimeLimit) ?? {}),
                      overrideCreatorAllowlist: true,
                      idempotencyKey,
                    }),
                  ),
                );
              }}
            >
              {start.isPending
                ? t("sandboxes:restoreOverride.pending")
                : t("sandboxes:restoreOverride.confirm")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {open === "renew" ? (
        <RenewDialog
          sandbox={sandbox}
          lifecycle={lifecycle}
          lifetimeLimit={lifetimeLimit}
          limitsRetry={limitsRetry}
        />
      ) : null}

      <ConfirmDeleteDialog
        open={open === "destroy"}
        onOpenChange={(next) => setOpen(next ? "destroy" : null)}
        title={t(waiting ? "sandboxes:destroy.waitingTitle" : "sandboxes:destroy.title")}
        description={
          <>
            {t(destroyDescriptionKey(sandbox.state, waiting))}
            {hasStoredCopy(sandbox.disk) ? (
              <span data-destroy-stored-copy="" className="mt-2 block">
                {t("sandboxes:destroy.storedCopy")}
              </span>
            ) : null}
          </>
        }
        confirmToken={lifecycle.destroyToken}
        typePrompt={t("sandboxes:destroy.prompt", { name: lifecycle.destroyToken })}
        confirmLabel={t(waiting ? "sandboxes:destroy.waitingConfirm" : "sandboxes:destroy.confirm")}
        pendingLabel={t("sandboxes:destroy.pending")}
        isPending={destroy.isPending}
        onConfirm={() =>
          destroy.mutate(
            intents.current.for(
              "destroy",
              signature({
                action: "destroy",
                recoveryOperationId:
                  sandbox.state === "STOPPING" ? sandbox.lastLifecycleOperation?.id : null,
              }),
              (idempotencyKey) => ({ id: sandbox.id, idempotencyKey }),
            ),
          )
        }
      />
    </>
  );
}

/**
 * Start/Restore keeps the sandbox's remembered lease unless the user picks
 * one. Mounted only while open, so every opening starts at "keep" (a pick
 * never outlives its dialog, e.g. across a later renewal), except after a
 * start whose outcome is uncertain: then it starts from that start's choice,
 * and submitting replays it with the same key.
 */
function StartDialog({
  sandbox,
  lifecycle,
  lifetimeLimit,
  limitsRetry,
}: {
  sandbox: SandboxView;
  lifecycle: SandboxLifecycle;
  lifetimeLimit: LifetimeLimit;
  limitsRetry: ReactNode;
}) {
  const { t } = useTranslation(["sandboxes", "common"]);
  const { setOpen, problem, intents, signature, mutations, startSent } = lifecycle;
  const { start } = mutations;
  const onExpire = sandbox.leaseExpireAction === "DESTROY" ? "destroy" : "stop";
  const offloaded = sandbox.state === "OFFLOADED";
  const [pickedMinutes, setStartMinutes] = useState(() => {
    const sent = startSent.current;
    if (
      sent?.sandboxId === sandbox.id &&
      intents.current.holds("start", signature({ minutes: sent.minutes, onExpire }))
    )
      return sent.minutes;
    return KEEP_LIFETIME;
  });
  // A remembered lease above a since-lowered pool or host ceiling would be
  // refused: "keep" is then shown as over the limit and the longest allowed
  // choice is preselected instead (derived, so a limit read later applies too).
  const keepOverLimit = !keepLifetimeAllowed(sandbox.rememberedLeaseTimeoutMs, lifetimeLimit);
  const startMinutes =
    pickedMinutes === KEEP_LIFETIME && keepOverLimit
      ? (longestLifetime(lifetimeLimit) ?? pickedMinutes)
      : pickedMinutes;
  const startLease =
    startMinutes === KEEP_LIFETIME && keepOverLimit
      ? null
      : startLeaseInput(startMinutes, lifetimeLimit);
  return (
    <Dialog open onOpenChange={(next) => (next ? undefined : setOpen(null))}>
      <DialogContent closeLabel={t("common:actions.close")} className={DIALOG_CLASS}>
        <DialogHeader>
          <DialogTitle>
            {translateText(
              t,
              offloaded ? "sandboxes:start.restoreTitle" : "sandboxes:start.title",
              { name: sandbox.name },
            )}
          </DialogTitle>
          <DialogDescription>
            {t(offloaded ? "sandboxes:start.restoreDescription" : "sandboxes:start.description")}
          </DialogDescription>
        </DialogHeader>
        {limitsRetry}
        <LifetimeFields
          maxTimeoutMs={lifetimeLimit.maxTimeoutMs}
          allowUnlimited={lifetimeLimit.allowUnlimited}
          minutes={startMinutes}
          onMinutes={setStartMinutes}
          onExpire={onExpire}
          keepTimeoutMs={sandbox.rememberedLeaseTimeoutMs}
          keepOverLimit={keepOverLimit}
          disabled={start.isPending}
        />
        <div className="flex flex-wrap justify-end gap-2">
          <Button type="button" variant="outline" size="touch" onClick={() => setOpen(null)}>
            {t("common:actions.cancel")}
          </Button>
          <Button
            type="button"
            size="touch"
            disabled={start.isPending || (startLease === null && problem !== "generic")}
            onClick={() => {
              startSent.current = { sandboxId: sandbox.id, minutes: startMinutes };
              start.mutate(
                intents.current.for(
                  "start",
                  signature({ minutes: startMinutes, onExpire }),
                  (idempotencyKey) => ({
                    id: sandbox.id,
                    mode: "cold" as const,
                    ...(startLease ?? {}),
                    idempotencyKey,
                  }),
                ),
              );
            }}
          >
            {start.isPending
              ? t(offloaded ? "sandboxes:start.restorePending" : "sandboxes:start.pending")
              : t(offloaded ? "sandboxes:start.restoreConfirm" : "sandboxes:start.confirm")}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}

/**
 * Renew (design review #2): starts at the current lifetime or the next step
 * up (never shorter than what is left), shows "Now → New", and asks again
 * before a choice that ends the lifetime earlier. Mounted only while open,
 * so every opening starts from the sandbox's current lease, except after a
 * renewal whose outcome is uncertain: then it starts from that renewal's
 * choice, and submitting replays it with the same key.
 */
function RenewDialog({
  sandbox,
  lifecycle,
  lifetimeLimit,
  limitsRetry,
}: {
  sandbox: SandboxView;
  lifecycle: SandboxLifecycle;
  lifetimeLimit: LifetimeLimit;
  limitsRetry: ReactNode;
}) {
  const { t, i18n } = useTranslation(["sandboxes", "common"]);
  const locale = i18n.language;
  const { setOpen, problem, intents, signature, mutations, renewSent } = lifecycle;
  const { renew } = mutations;
  const onExpire = sandbox.leaseExpireAction === "DESTROY" ? "destroy" : "stop";
  const [opened] = useState(() => Date.now());
  const requested = finiteDeadline(sandbox.leaseExpiresAt);
  const installed = finiteDeadline(sandbox.leaseExpiresAtEffective);
  const installedAction = sandbox.leaseExpireActionEffective === "DESTROY" ? "destroy" : "stop";
  const hasInstalled = sandbox.leaseExpiresAtEffective != null;
  const [minutes, setMinutes] = useState(() => {
    const sent = renewSent.current;
    if (
      sent?.sandboxId === sandbox.id &&
      intents.current.holds("renew", signature({ minutes: sent.minutes, onExpire }))
    )
      return sent.minutes;
    return renewDefaultMinutes({
      ...lifetimeLimit,
      remainingMs: requested === null ? null : Math.max(0, requested - opened),
      rememberedMs: sandbox.rememberedLeaseTimeoutMs || null,
    });
  });
  const [confirming, setConfirming] = useState(false);
  const now = Date.now();
  const timeoutMs = lifetimeMs(minutes, lifetimeLimit);
  const installedPreview = hasInstalled ? renewPreview(minutes, installed, now) : null;
  const requestedPreview =
    !hasInstalled || sandbox.renewalPending ? renewPreview(minutes, requested, now) : null;
  const preview = installedPreview ?? requestedPreview;
  const shortensInstalled = installedPreview?.shortens === true;
  const shortens = shortensInstalled || requestedPreview?.shortens === true;
  const term = (deadline: number | null, action = onExpire) =>
    deadline === null
      ? t("sandboxes:renew.termUnlimited")
      : t(action === "destroy" ? "sandboxes:renew.termDestroy" : "sandboxes:renew.termStop", {
          time: formatClock(deadline, locale, now),
        });
  const submit = () => {
    renewSent.current = { sandboxId: sandbox.id, minutes };
    renew.mutate(
      intents.current.for("renew", signature({ minutes, onExpire }), (idempotencyKey) =>
        renewalInput(sandbox.id, minutes, idempotencyKey, lifetimeLimit),
      ),
    );
  };
  const disabled = renew.isPending || (timeoutMs === null && problem !== "generic");
  return (
    <Dialog open onOpenChange={(next) => (next ? undefined : setOpen(null))}>
      <DialogContent closeLabel={t("common:actions.close")} className={DIALOG_CLASS}>
        <DialogHeader>
          <DialogTitle>
            {t(confirming ? "sandboxes:renew.shortenTitle" : "sandboxes:renew.title")}
          </DialogTitle>
          <DialogDescription>
            {confirming && preview
              ? t(
                  !shortensInstalled
                    ? "sandboxes:renew.shortenRequested"
                    : onExpire === "destroy"
                      ? "sandboxes:renew.shortenDescriptionDestroy"
                      : "sandboxes:renew.shortenDescription",
                  {
                    from: shortensInstalled ? term(installed, installedAction) : term(requested),
                    to: term(preview.newDeadline),
                  },
                )
              : t("sandboxes:renew.description")}
          </DialogDescription>
        </DialogHeader>
        {confirming ? null : (
          <>
            {limitsRetry}
            <LifetimeFields
              maxTimeoutMs={lifetimeLimit.maxTimeoutMs}
              allowUnlimited={lifetimeLimit.allowUnlimited}
              minutes={minutes}
              onMinutes={setMinutes}
              onExpire={onExpire}
              disabled={renew.isPending}
            />
            <dl data-renew-preview="" className="grid min-w-0 gap-1 text-sm">
              <div className="flex min-w-0 flex-wrap gap-x-2">
                <dt className="text-muted-foreground">{t("sandboxes:renew.now")}</dt>
                <dd data-renew-now="">
                  {hasInstalled
                    ? term(installed, installedAction)
                    : t("sandboxes:lifetime.notAcknowledged")}
                </dd>
              </div>
              <div className="flex min-w-0 flex-wrap gap-x-2">
                <dt className="text-muted-foreground">{t("sandboxes:renew.next")}</dt>
                <dd
                  data-renew-next=""
                  className={shortens ? "font-medium text-destructive" : "font-medium"}
                >
                  {preview ? term(preview.newDeadline) : "—"}
                </dd>
              </div>
            </dl>
          </>
        )}
        <div className="flex flex-wrap justify-end gap-2">
          <Button
            type="button"
            variant="outline"
            size="touch"
            onClick={() => (confirming ? setConfirming(false) : setOpen(null))}
          >
            {confirming ? t("common:actions.back") : t("common:actions.cancel")}
          </Button>
          {confirming ? (
            <Button
              type="button"
              size="touch"
              variant="destructive"
              data-renew-shorten-confirm=""
              disabled={disabled}
              onClick={submit}
            >
              {renew.isPending ? t("sandboxes:renew.pending") : t("sandboxes:renew.shortenConfirm")}
            </Button>
          ) : (
            <Button
              type="button"
              size="touch"
              disabled={disabled}
              onClick={() => (shortens ? setConfirming(true) : submit())}
            >
              {renew.isPending ? t("sandboxes:renew.pending") : t("sandboxes:renew.submit")}
            </Button>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
