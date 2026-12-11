import { useForm, useStore } from "@tanstack/react-form";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import type { AppRouterClient } from "@wssp/api/routers/index";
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
import { Button } from "@wssp/ui/components/button";
import { AdvancedSection } from "@wssp/ui/components/form-page";
import { SelectItem } from "@wssp/ui/components/select";
import { toast } from "@wssp/ui/components/sileo";
import { FieldError, TextField } from "@wssp/ui/components/text-field";
import { focusFirstInvalidField } from "@wssp/ui/lib/focus-first-invalid";
import { cn } from "@wssp/ui/lib/utils";
import { type RefObject, useId, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { ConfirmDeleteDialog } from "@/components/confirm-delete-dialog";
import { OneTimeSecretPanel } from "@/components/credentials/credential-parts";
import { EmptyState } from "@/components/empty-state";
import { FormSelect } from "@/components/form-select";
import { PageHeader } from "@/components/page-shell";
import { QueryBoundary } from "@/components/query-boundary";
import { SkeletonList } from "@/components/skeleton-list";
import { DeliveryLog } from "@/components/webhooks/webhook-deliveries";
import {
  disabledTone,
  listFocusAfterDelete,
  showUrlRefusal,
  submitWebhookForm,
  urlProblemKey,
  useFocusHandoff,
  WebhookSecretLeaveGuard,
  WebhookStatusBadge,
  WebhooksBackLink,
} from "@/components/webhooks/webhook-parts";
import {
  EventCheckboxes,
  invalidateWebhooks,
  KindsChoice,
  kindsSummaryKey,
  webhookDraftSchema,
} from "@/components/webhooks/webhooks-page";
import { WideSheet } from "@/components/wide-sheet";
import { useTwoFactorRedirect } from "@/hooks/use-two-factor-redirect";
import { useWebhookQueryRedirect, useWebhookVisit } from "@/hooks/use-webhook-visit";
import { dateTimeTitle, formatDateTime } from "@/lib/format-date-time";
import { toMs } from "@/lib/host-status";
import {
  ROTATION_OVERLAPS,
  WEBHOOK_DEFAULT_OPERATION_KINDS,
  type WebhookDraft,
  type WebhookProblem,
  webhookHost,
  webhookProblem,
} from "@/lib/webhook-rules";
import { orpc } from "@/utils/orpc";
import { formatRelativeTime } from "@/utils/relative-time";

type Endpoint = Awaited<ReturnType<AppRouterClient["webhooks"]["get"]>>;
type RotationReceipt = { secret: string; rotation: number };
type DetailVisit = ReturnType<typeof useWebhookVisit<RotationReceipt>>;

export function WebhookDetailPage({ lang, endpointId }: { lang: string; endpointId: string }) {
  return <WebhookDetailVisit key={`${lang}/${endpointId}`} lang={lang} endpointId={endpointId} />;
}

function WebhookDetailVisit({ lang, endpointId }: { lang: string; endpointId: string }) {
  const { t, i18n } = useTranslation(["webhooks", "dashboard", "common"]);
  const endpoint = useQuery({
    ...orpc.webhooks.get.queryOptions({ input: { id: endpointId } }),
    meta: { skipGlobalErrorToast: true },
  });
  const visit = useWebhookVisit<RotationReceipt>();
  useWebhookQueryRedirect(lang, endpoint.error, visit.ownsPage);
  // Each successful rotation mounts its own masked panel and moves focus to it.
  const revealed = visit.receipt;
  const rotationCount = useRef(0);
  const root = useRef<HTMLDivElement>(null);
  const rotateButton = useRef<HTMLButtonElement>(null);
  const missing = endpoint.isError && webhookProblem(endpoint.error) === "notFound";

  return (
    <div key={visit.generation} ref={root} className="flex min-w-0 flex-col gap-6">
      {/* Leaving asks first exactly while a signing secret is on its way or on
        screen: a rotation still in flight would show its secret to nobody. */}
      <WebhookSecretLeaveGuard shouldBlock={visit.shouldBlock} />
      {revealed ? (
        <OneTimeSecretPanel
          key={revealed.rotation}
          secret={revealed.secret}
          label={t("webhooks:rotate.secretLabel")}
          warning={t("webhooks:secret.onceWarning")}
          // "Rotate secret" sits lower on the page: the new secret takes
          // focus, which also scrolls it into view.
          focusOnMount
          onDone={() => {
            if (!visit.acknowledge(revealed, { dismiss: true })) return;
            // The button that had focus goes with the panel: hand focus back
            // to where the rotation started (or the back link without it).
            (
              rotateButton.current ??
              root.current?.querySelector<HTMLElement>("[data-webhooks-back]")
            )?.focus();
          }}
        >
          <p className="text-sm text-muted-foreground">{t("webhooks:create.secretHint")}</p>
        </OneTimeSecretPanel>
      ) : null}
      <div className="flex min-w-0 flex-col gap-1.5">
        <WebhooksBackLink lang={lang} />
        {missing ? (
          <EmptyState className="rounded-xl border px-4" title={t("webhooks:detail.notFound")} />
        ) : (
          <QueryBoundary
            query={{
              data: endpoint.data,
              isPending: endpoint.isPending,
              isError: endpoint.isError,
              fetchStatus: endpoint.fetchStatus,
              error: endpoint.error,
              refetch: endpoint.refetch,
            }}
            skeleton={<SkeletonList layout="resource" count={2} className="rounded-xl border" />}
            errorMessage={t("dashboard:list.loadFailed")}
          >
            {(data) => (
              <EndpointSummary
                endpoint={data}
                lang={lang}
                locale={i18n.language}
                rotateButtonRef={rotateButton}
                visit={visit}
                onRotated={(secret) => {
                  rotationCount.current += 1;
                  visit.publish({ secret, rotation: rotationCount.current });
                }}
              />
            )}
          </QueryBoundary>
        )}
      </div>
      {/* One error at a time: no delivery log under an endpoint that did not load. */}
      {missing || (endpoint.isError && endpoint.data === undefined) ? null : (
        <DeliveryLog
          lang={lang}
          endpointId={endpointId}
          locale={i18n.language}
          ownsPage={visit.ownsPage}
        />
      )}
    </div>
  );
}

function EndpointSummary({
  endpoint,
  lang,
  locale,
  rotateButtonRef,
  visit,
  onRotated,
}: {
  endpoint: Endpoint;
  lang: string;
  locale: string;
  rotateButtonRef: RefObject<HTMLButtonElement | null>;
  visit: DetailVisit;
  onRotated: (secret: string) => void;
}) {
  const { t } = useTranslation(["webhooks", "common"]);
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const redirect = useTwoFactorRedirect(lang);
  const [editing, setEditing] = useState(false);
  const [rotating, setRotating] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [problem, setProblem] = useState<WebhookProblem | null>(null);
  const [deleteProblem, setDeleteProblem] = useState<WebhookProblem | null>(null);
  const host = webhookHost(endpoint.url);
  const failing = endpoint.health.consecutiveFailures > 0;
  const now = Date.now();
  // Enable and Disable replace each other: the one that appears takes the
  // focus the one that went away was holding.
  const toggled = useFocusHandoff();
  const tone = disabledTone(endpoint.disabledReason);
  const fail = (error: unknown) => {
    if (!redirect(error)) setProblem(webhookProblem(error));
  };
  const update = useMutation({
    ...orpc.webhooks.update.mutationOptions(),
    meta: { skipGlobalErrorToast: true },
    onSettled: () => invalidateWebhooks(queryClient),
  });
  const test = useMutation({
    ...orpc.webhooks.test.mutationOptions(),
    meta: { skipGlobalErrorToast: true },
    onSettled: () => invalidateWebhooks(queryClient),
  });
  const remove = useMutation({
    ...orpc.webhooks.delete.mutationOptions(),
    meta: { skipGlobalErrorToast: true },
  });
  const toggle = async () => {
    setProblem(null);
    try {
      await update.mutateAsync({
        id: endpoint.id,
        url: endpoint.url,
        description: endpoint.description,
        events: endpoint.events,
        operationKinds: endpoint.operationKinds,
        enabled: !endpoint.enabled,
      });
      toggled.arm();
      toast.success(
        endpoint.enabled ? t("webhooks:toggle.disabled") : t("webhooks:toggle.enabled"),
      );
    } catch (error) {
      fail(error);
    }
  };

  return (
    <section className="flex min-w-0 flex-col gap-4">
      <PageHeader
        // The actions sit under the host until there is room beside it, so
        // they never squeeze the host name into a mid-word wrap.
        className="sm:flex-col lg:flex-row"
        title={host}
        description={endpoint.description ?? undefined}
        actions={
          <div data-webhook-actions="" className="flex min-w-0 flex-wrap gap-2">
            <Button
              type="button"
              size="touch"
              variant={endpoint.enabled ? "default" : "outline"}
              disabled={!endpoint.enabled || test.isPending}
              onClick={async () => {
                setProblem(null);
                try {
                  await test.mutateAsync({ id: endpoint.id });
                  toast.success(t("webhooks:test.queued"));
                } catch (error) {
                  fail(error);
                }
              }}
            >
              {test.isPending ? t("webhooks:test.pending") : t("webhooks:test.action")}
            </Button>
            <Button type="button" size="touch" variant="outline" onClick={() => setEditing(true)}>
              {t("webhooks:edit.action")}
            </Button>
            {endpoint.enabled ? (
              <Button
                type="button"
                size="touch"
                variant="outline"
                ref={toggled.receive}
                disabled={update.isPending}
                onClick={() => void toggle()}
              >
                {update.isPending ? t("webhooks:toggle.disabling") : t("webhooks:toggle.disable")}
              </Button>
            ) : null}
            <Button
              type="button"
              size="touch"
              variant="destructive"
              onClick={() => {
                setDeleteProblem(null);
                setDeleting(true);
              }}
            >
              {t("webhooks:delete.action")}
            </Button>
          </div>
        }
      />
      {endpoint.enabled ? null : (
        // Why it is off, with the way back on right beside the reason.
        <div
          data-disabled-reason={endpoint.disabledReason ?? "owner"}
          data-tone={tone}
          className={cn(
            "flex min-w-0 flex-wrap items-center justify-between gap-3 rounded-md border p-3 text-sm",
            // Red only when the server switched it off for failing; the
            // person's own choice is a caution, not an error.
            tone === "destructive"
              ? "border-destructive/40 bg-destructive/10 text-destructive"
              : "border-state-warning/40 bg-state-warning-bg text-state-warning",
          )}
        >
          <p role="status" className="min-w-0 flex-1 basis-64">
            {endpoint.disabledReason === "sustained_failures"
              ? t("webhooks:status.disabledForFailures")
              : t("webhooks:status.disabledByOwner")}
          </p>
          <Button
            type="button"
            size="touch"
            ref={toggled.receive}
            disabled={update.isPending}
            onClick={() => void toggle()}
          >
            {update.isPending ? t("webhooks:toggle.enabling") : t("webhooks:toggle.enable")}
          </Button>
        </div>
      )}
      <div className="flex min-w-0 flex-col gap-3 rounded-xl border bg-card p-4 text-sm">
        <div className="flex min-w-0 flex-wrap items-start justify-between gap-2">
          <p className="min-w-0 font-mono text-xs [overflow-wrap:anywhere]">
            <BidiText>{endpoint.url}</BidiText>
          </p>
          <WebhookStatusBadge
            enabled={endpoint.enabled}
            failing={failing}
            disabledReason={endpoint.disabledReason}
          />
        </div>
        <ul aria-label={t("webhooks:list.events")} className="flex min-w-0 flex-wrap gap-1.5">
          {endpoint.events.map((event) => (
            <li key={event} className="min-w-0">
              <Badge>{t(`webhooks:event.${event}`)}</Badge>
            </li>
          ))}
        </ul>
        <dl data-webhook-facts="" className="grid min-w-0 gap-x-6 gap-y-3 sm:grid-cols-3">
          <div className="flex min-w-0 flex-col gap-1">
            <dt className="text-xs text-muted-foreground">{t("webhooks:detail.secret")}</dt>
            <dd className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
              <span>{t("webhooks:detail.secretVersion", { version: endpoint.secretVersion })}</span>
              {/* Rotation lives with the secret it replaces. */}
              <Button
                type="button"
                size="touch"
                variant="outline"
                ref={rotateButtonRef}
                onClick={() => setRotating(true)}
              >
                {t("webhooks:rotate.action")}
              </Button>
            </dd>
            {endpoint.previousSecretExpiresAt ? (
              <dd className="text-muted-foreground">
                {t("webhooks:detail.previousSecretUntil", {
                  date: formatDateTime(endpoint.previousSecretExpiresAt, locale),
                })}
              </dd>
            ) : null}
          </div>
          <div className="flex min-w-0 flex-col gap-1">
            <dt className="text-xs text-muted-foreground">{t("webhooks:detail.lastSuccess")}</dt>
            <dd
              data-last-success=""
              title={dateTimeTitle(endpoint.health.lastSuccessAt, locale)}
              className="flex min-h-11 items-center"
            >
              {endpoint.health.lastSuccessAt
                ? formatRelativeTime(toMs(endpoint.health.lastSuccessAt) ?? now, locale, now)
                : t("webhooks:detail.never")}
            </dd>
          </div>
          {endpoint.health.lastFailureAt ? (
            <div className="flex min-w-0 flex-col gap-1">
              <dt className="text-xs text-muted-foreground">{t("webhooks:detail.lastFailure")}</dt>
              <dd
                data-last-failure=""
                title={dateTimeTitle(endpoint.health.lastFailureAt, locale)}
                className="flex min-h-11 items-center"
              >
                {formatRelativeTime(toMs(endpoint.health.lastFailureAt) ?? now, locale, now)}
                {/* No class recorded: no empty brackets. */}
                {endpoint.health.lastFailureClass
                  ? ` · ${t(`webhooks:errorClass.${endpoint.health.lastFailureClass}`)}`
                  : ""}
              </dd>
            </div>
          ) : null}
        </dl>
      </div>
      {problem ? (
        <p role="alert" className="text-sm text-destructive">
          {t(`webhooks:problem.${problem}`)}
        </p>
      ) : null}
      {editing ? (
        <EditWebhookSheet lang={lang} endpoint={endpoint} onClose={() => setEditing(false)} />
      ) : null}
      {rotating ? (
        <RotateSecretDialog
          lang={lang}
          endpointId={endpoint.id}
          pending={visit.pending}
          start={visit.start}
          onClose={() => setRotating(false)}
          onRotated={(secret) => {
            setRotating(false);
            onRotated(secret);
          }}
        />
      ) : null}
      <ConfirmDeleteDialog
        open={deleting}
        onOpenChange={(open) => {
          setDeleting(open);
          if (!open) setDeleteProblem(null);
        }}
        title={t("webhooks:delete.title", { host })}
        description={t("webhooks:delete.description")}
        confirmToken={host}
        typePrompt={t("webhooks:delete.typePrompt")}
        copyAriaLabel={t("webhooks:delete.copyHost")}
        confirmLabel={t("webhooks:delete.action")}
        pendingLabel={t("webhooks:delete.pending")}
        isPending={remove.isPending}
        error={deleteProblem ? t(`webhooks:problem.${deleteProblem}`) : undefined}
        onConfirm={async () => {
          const settle = visit.start("delete");
          if (!settle) return;
          const confirmedReceipt = visit.receipt;
          setDeleteProblem(null);
          try {
            await remove.mutateAsync({ id: endpoint.id });
            invalidateWebhooks(queryClient);
            settle(() => {
              toast.success(t("webhooks:delete.done"));
              setDeleting(false);
              // The deletion acknowledges the receipt from its confirmation.
              if (confirmedReceipt) visit.acknowledge(confirmedReceipt);
              if (!visit.shouldBlock()) listFocusAfterDelete.arm();
              void navigate({ to: "/$lang/settings/webhooks", params: { lang } });
            });
          } catch (error) {
            settle(() => {
              // The refusal stays in the dialog that asked, which stays open.
              if (!redirect(error)) setDeleteProblem(webhookProblem(error));
            });
          }
        }}
      />
    </section>
  );
}

function EditWebhookSheet({
  lang,
  endpoint,
  onClose,
}: {
  lang: string;
  endpoint: Endpoint;
  onClose: () => void;
}) {
  const { t } = useTranslation(["webhooks", "common"]);
  const queryClient = useQueryClient();
  const redirect = useTwoFactorRedirect(lang);
  const [problem, setProblem] = useState<WebhookProblem | null>(null);
  const root = useRef<HTMLDivElement>(null);
  const eventsErrorId = useId();
  const update = useMutation({
    ...orpc.webhooks.update.mutationOptions(),
    meta: { skipGlobalErrorToast: true },
  });
  const initialKinds: WebhookDraft["kinds"] =
    endpoint.operationKinds === "all"
      ? "all"
      : endpoint.operationKinds.length === WEBHOOK_DEFAULT_OPERATION_KINDS.length &&
          WEBHOOK_DEFAULT_OPERATION_KINDS.every((kind) =>
            (endpoint.operationKinds as readonly string[]).includes(kind),
          )
        ? "default"
        : "custom";
  const form = useForm({
    defaultValues: {
      url: endpoint.url,
      description: endpoint.description ?? "",
      events: endpoint.events,
      kinds: initialKinds,
    } as WebhookDraft,
    validators: { onSubmit: webhookDraftSchema(t) },
    onSubmitInvalid: () => focusFirstInvalidField(root.current),
    onSubmit: async ({ value }) => {
      setProblem(null);
      try {
        await update.mutateAsync({
          id: endpoint.id,
          url: value.url.trim(),
          description: value.description.trim() || null,
          events: [...value.events],
          operationKinds:
            value.kinds === "all"
              ? "all"
              : value.kinds === "custom"
                ? endpoint.operationKinds
                : [...WEBHOOK_DEFAULT_OPERATION_KINDS],
          enabled: endpoint.enabled,
        });
      } catch (error) {
        if (!redirect(error)) {
          const next = webhookProblem(error);
          const urlKey = urlProblemKey(next);
          // A refusal of the URL shows under the URL field, which gets focus.
          if (urlKey) showUrlRefusal(form, t(urlKey), root.current);
          else setProblem(next);
        }
        return;
      } finally {
        invalidateWebhooks(queryClient);
      }
      toast.success(t("webhooks:edit.saved"));
      onClose();
    },
  });
  const values = useStore(form.store, (state) => state.values);
  const submitting = useStore(form.store, (state) => state.isSubmitting);

  // Same Essential/Advanced split as the create page.
  return (
    <WideSheet
      title={t("webhooks:edit.title")}
      description={t("webhooks:edit.description")}
      closeLabel={t("common:actions.close")}
      busy={submitting}
      onClose={onClose}
      onSubmit={() => submitWebhookForm(form)}
      actions={
        <>
          <Button
            type="button"
            variant="outline"
            size="touch"
            disabled={submitting}
            onClick={onClose}
          >
            {t("common:actions.cancel")}
          </Button>
          <Button type="submit" size="touch" disabled={submitting}>
            {submitting ? t("common:actions.saving") : t("common:actions.saveChanges")}
          </Button>
        </>
      }
    >
      <div ref={root} data-webhook-form="edit" className="min-w-0 space-y-8">
        <div className="flex min-w-0 flex-col gap-6">
          <form.Field name="url">
            {(field) => (
              <TextField
                field={field}
                type="url"
                label={t("webhooks:form.url")}
                description={t("webhooks:form.urlHint")}
                autoComplete="off"
                inputClassName="min-h-11"
                maxLength={2048}
              />
            )}
          </form.Field>
          <form.Field name="events">
            {(field) => (
              <div className="flex min-w-0 flex-col gap-2">
                <EventCheckboxes
                  value={field.state.value}
                  onChange={field.handleChange}
                  invalid={field.state.meta.errors.length > 0}
                  errorId={eventsErrorId}
                />
                <FieldError id={eventsErrorId} errors={field.state.meta.errors} />
              </div>
            )}
          </form.Field>
        </div>
        <AdvancedSection
          gridClassName="lg:grid-cols-1"
          title={t("webhooks:form.descriptionSection")}
          summary={
            values.description.trim() ? (
              <BidiText>{values.description.trim()}</BidiText>
            ) : (
              t("webhooks:form.noDescription")
            )
          }
        >
          <form.Field name="description">
            {(field) => (
              <TextField
                field={field}
                label={t("webhooks:form.description")}
                autoComplete="off"
                inputMode="text"
                inputClassName="min-h-11"
                maxLength={200}
              />
            )}
          </form.Field>
        </AdvancedSection>
        {/* Operation kinds only filter "Operation completed": hidden without it
          (the saved choice is kept as it is). */}
        {values.events.includes("operation.completed") ? (
          <AdvancedSection
            gridClassName="lg:grid-cols-1"
            title={t("webhooks:form.kindsSection")}
            summary={t(kindsSummaryKey(values.kinds))}
          >
            <form.Field name="kinds">
              {(field) => (
                <KindsChoice
                  value={field.state.value}
                  onChange={field.handleChange}
                  allowCustom={initialKinds === "custom"}
                />
              )}
            </form.Field>
          </AdvancedSection>
        ) : null}
        {problem ? (
          <p role="alert" className="text-sm text-destructive">
            {t(`webhooks:problem.${problem}`)}
          </p>
        ) : null}
      </div>
    </WideSheet>
  );
}

function RotateSecretDialog({
  lang,
  endpointId,
  pending,
  start,
  onClose,
  onRotated,
}: {
  lang: string;
  endpointId: string;
  /** Owned by the page, whose leave guard is active while it is true. */
  pending: boolean;
  start: DetailVisit["start"];
  onClose: () => void;
  onRotated: (secret: string) => void;
}) {
  const { t } = useTranslation(["webhooks", "common"]);
  const queryClient = useQueryClient();
  const redirect = useTwoFactorRedirect(lang);
  const overlapId = useId();
  const cautionId = useId();
  const [overlap, setOverlap] = useState<(typeof ROTATION_OVERLAPS)[number]["id"]>("day");
  const [problem, setProblem] = useState<WebhookProblem | null>(null);
  // Set once the new secret is handed over: focus then belongs to the secret
  // panel, so this dialog must not send it back to "Rotate secret".
  const rotated = useRef(false);
  const rotate = async () => {
    const settle = start("secret");
    if (!settle) return;
    setProblem(null);
    try {
      const seconds = ROTATION_OVERLAPS.find((choice) => choice.id === overlap)?.seconds ?? 86_400;
      const result = await orpc.webhooks.rotateSecret.call({
        id: endpointId,
        overlapSeconds: seconds,
      });
      settle(() => {
        rotated.current = true;
        onRotated(result.secret);
      });
    } catch (error) {
      settle(() => {
        if (!redirect(error)) setProblem(webhookProblem(error));
      });
    } finally {
      invalidateWebhooks(queryClient);
    }
  };
  return (
    <AlertDialog open onOpenChange={(open) => (open || pending ? undefined : onClose())}>
      <AlertDialogContent finalFocus={() => !rotated.current}>
        <AlertDialogHeader>
          <AlertDialogTitle>{t("webhooks:rotate.title")}</AlertDialogTitle>
          <AlertDialogDescription>{t("webhooks:rotate.description")}</AlertDialogDescription>
        </AlertDialogHeader>
        <div className="flex min-w-0 flex-col gap-2">
          <label htmlFor={overlapId} className="text-sm font-medium">
            {t("webhooks:rotate.overlap")}
          </label>
          <FormSelect
            id={overlapId}
            value={overlap}
            onValueChange={(next) => setOverlap(next as typeof overlap)}
            aria-describedby={overlap === "none" ? cautionId : undefined}
            className="min-h-11"
          >
            {ROTATION_OVERLAPS.map((choice) => (
              <SelectItem key={choice.id} value={choice.id}>
                {t(
                  choice.id === "none"
                    ? "webhooks:rotate.overlapNone"
                    : choice.id === "hour"
                      ? "webhooks:rotate.overlapHour"
                      : choice.id === "day"
                        ? "webhooks:rotate.overlapDay"
                        : "webhooks:rotate.overlapWeek",
                )}
              </SelectItem>
            ))}
          </FormSelect>
          {/* Always in the document, so the caution is announced when it appears. */}
          <div role="status">
            {overlap === "none" ? (
              <p
                id={cautionId}
                data-overlap-caution=""
                className="rounded-md border border-state-warning/40 bg-state-warning-bg p-3 text-sm text-state-warning"
              >
                {t("webhooks:rotate.overlapNoneCaution")}
              </p>
            ) : null}
          </div>
          {problem ? (
            <p role="alert" className="text-sm text-destructive">
              {t(`webhooks:problem.${problem}`)}
            </p>
          ) : null}
        </div>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={pending} className="min-h-11">
            {t("common:actions.cancel")}
          </AlertDialogCancel>
          <AlertDialogAction
            disabled={pending}
            className="min-h-11"
            onClick={(event) => {
              event.preventDefault();
              void rotate();
            }}
          >
            {pending ? t("webhooks:rotate.pending") : t("webhooks:rotate.confirm")}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
