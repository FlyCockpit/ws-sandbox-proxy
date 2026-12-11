import { useForm, useStore } from "@tanstack/react-form";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate } from "@tanstack/react-router";
import { BidiText } from "@wssp/ui/components/bidi-text";
import { Button, buttonVariants } from "@wssp/ui/components/button";
import { AdvancedSection, FormPage, FormSection } from "@wssp/ui/components/form-page";
import { FieldError, TextField } from "@wssp/ui/components/text-field";
import { focusFirstInvalidField } from "@wssp/ui/lib/focus-first-invalid";
import { cn } from "@wssp/ui/lib/utils";
import { useId, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { OneTimeSecretPanel } from "@/components/credentials/credential-parts";
import { EmptyState } from "@/components/empty-state";
import { FormPageStatus } from "@/components/form-page-status";
import { InlineRetry } from "@/components/inline-retry";
import { PageHeader } from "@/components/page-shell";
import { SkeletonList } from "@/components/skeleton-list";
import { useTwoFactorRedirect } from "@/hooks/use-two-factor-redirect";
import { useWebhookQueryRedirect, useWebhookVisit } from "@/hooks/use-webhook-visit";
import { type WebhookProblem, webhookProblem } from "@/lib/webhook-rules";
import { orpc } from "@/utils/orpc";
import {
  showUrlRefusal,
  submitWebhookForm,
  urlProblemKey,
  WebhookSecretLeaveGuard,
  WebhooksBackLink,
} from "./webhook-parts";
import {
  DEFAULT_WEBHOOK_DRAFT,
  EventCheckboxes,
  invalidateWebhooks,
  KindsChoice,
  kindsSummaryKey,
  webhookDraftSchema,
} from "./webhooks-page";

/**
 * Add a webhook endpoint: a page (the event list does not fit a dialog).
 * Essential: the URL and the events, grouped by resource. The description
 * and the operation kinds wait under Advanced. After it is created the
 * signing secret is shown once, then "Open endpoint" goes to its page.
 * While the request is pending and while the secret is shown, leaving asks
 * first: a create still in flight would reveal its secret to nobody.
 */
export function CreateWebhookPage({ lang }: { lang: string }) {
  return <CreateWebhookVisit key={lang} lang={lang} />;
}

type CreateVisit = ReturnType<typeof useWebhookVisit<{ id: string; secret: string }>>;

function CreateWebhookVisit({ lang }: { lang: string }) {
  const visit = useWebhookVisit<{ id: string; secret: string }>();
  return (
    <>
      <WebhookSecretLeaveGuard shouldBlock={visit.shouldBlock} />
      <CreateWebhookContent key={visit.generation} lang={lang} visit={visit} />
    </>
  );
}

function CreateWebhookContent({ lang, visit }: { lang: string; visit: CreateVisit }) {
  const { t } = useTranslation(["webhooks", "common"]);
  const status = useQuery({
    ...orpc.webhooks.status.queryOptions(),
    meta: { skipGlobalErrorToast: true },
  });
  useWebhookQueryRedirect(lang, status.error, visit.ownsPage);
  const navigate = useNavigate();
  const created = visit.receipt;
  if (created)
    return (
      <div data-webhook-created="" className="flex min-w-0 flex-col gap-6">
        <PageHeader
          back={<WebhooksBackLink lang={lang} />}
          title={t("webhooks:create.createdTitle")}
          description={t("webhooks:create.createdDescription")}
        />
        <OneTimeSecretPanel
          secret={created.secret}
          label={t("webhooks:create.secretLabel")}
          warning={t("webhooks:secret.onceWarning")}
          doneLabel={t("webhooks:create.secretDone")}
          // The form that held focus is gone: the secret takes it.
          focusOnMount
          onDone={() => {
            if (!visit.acknowledge(created)) return;
            void navigate({
              to: "/$lang/settings/webhooks/$endpointId",
              params: { lang, endpointId: created.id },
            });
          }}
        >
          <p className="text-sm text-muted-foreground">{t("webhooks:create.secretHint")}</p>
        </OneTimeSecretPanel>
      </div>
    );
  if (status.isPending) return <SkeletonList layout="resource" count={2} />;
  // A failed read is not "not configured": say so and offer a retry.
  if (status.data === undefined)
    return (
      <div className="flex min-w-0 flex-col gap-6">
        <PageHeader back={<WebhooksBackLink lang={lang} />} title={t("webhooks:create.title")} />
        <InlineRetry
          message={t("webhooks:create.statusFailed")}
          onRetry={() => void status.refetch()}
        />
      </div>
    );
  if (!status.data.configured)
    return (
      <div className="flex min-w-0 flex-col gap-6">
        <PageHeader back={<WebhooksBackLink lang={lang} />} title={t("webhooks:create.title")} />
        <EmptyState
          className="rounded-xl border px-4"
          title={t("webhooks:notConfigured.title")}
          description={t("webhooks:notConfigured.description")}
        />
      </div>
    );
  return <CreateWebhookForm lang={lang} visit={visit} />;
}

function CreateWebhookForm({ lang, visit }: { lang: string; visit: CreateVisit }) {
  const { t } = useTranslation(["webhooks", "common"]);
  const queryClient = useQueryClient();
  const redirect = useTwoFactorRedirect(lang);
  const { pending } = visit;
  const root = useRef<HTMLDivElement>(null);
  const eventsErrorId = useId();
  const [problem, setProblem] = useState<WebhookProblem | null>(null);
  const form = useForm({
    defaultValues: DEFAULT_WEBHOOK_DRAFT,
    validators: { onSubmit: webhookDraftSchema(t) },
    onSubmitInvalid: () => focusFirstInvalidField(root.current),
    onSubmit: async ({ value }) => {
      const settle = visit.start("secret");
      if (!settle) return;
      setProblem(null);
      try {
        const result = await orpc.webhooks.create.call({
          url: value.url.trim(),
          ...(value.description.trim() ? { description: value.description.trim() } : {}),
          events: [...value.events],
          ...(value.kinds === "all" ? { operationKinds: "all" as const } : {}),
        });
        settle(() => visit.publish({ id: result.endpoint.id, secret: result.secret }));
      } catch (error) {
        settle(() => {
          if (redirect(error)) return;
          const next = webhookProblem(error);
          const urlKey = urlProblemKey(next);
          // A refusal of the URL shows under the URL field, which gets focus.
          if (urlKey) showUrlRefusal(form, t(urlKey), root.current);
          else setProblem(next);
        });
      } finally {
        invalidateWebhooks(queryClient);
      }
    },
  });
  const values = useStore(form.store, (state) => state.values);
  const pageTitle = t("webhooks:create.title");
  return (
    <FormPage
      noValidate
      // Inside the dashboard frame, which already pads the content column.
      className="px-0 pt-0"
      title={pageTitle}
      aria-label={pageTitle}
      description={t("webhooks:create.description")}
      back={<WebhooksBackLink lang={lang} disabled={pending} />}
      onSubmit={(event) => {
        event.preventDefault();
        event.stopPropagation();
        submitWebhookForm(form);
      }}
      actions={
        <>
          <FormPageStatus>
            {t("webhooks:create.status", { count: values.events.length })}
          </FormPageStatus>
          <Link
            to="/$lang/settings/webhooks"
            params={{ lang }}
            disabled={pending}
            data-webhook-cancel=""
            className={cn(
              buttonVariants({ size: "touch", variant: "outline" }),
              "aria-disabled:pointer-events-none aria-disabled:opacity-50",
            )}
          >
            {t("common:actions.cancel")}
          </Link>
          <Button type="submit" size="touch" disabled={pending}>
            {pending ? t("webhooks:create.submitting") : t("webhooks:create.submit")}
          </Button>
        </>
      }
    >
      <div ref={root} data-webhook-form="create" className="min-w-0 space-y-8">
        <FormSection title={t("webhooks:form.destination")}>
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
        </FormSection>
        <FormSection
          title={t("webhooks:form.events")}
          description={t("webhooks:form.eventsHint")}
          gridClassName="lg:grid-cols-1"
        >
          <form.Field name="events">
            {(field) => (
              <>
                <EventCheckboxes
                  value={field.state.value}
                  onChange={field.handleChange}
                  invalid={field.state.meta.errors.length > 0}
                  errorId={eventsErrorId}
                  hideLegend
                />
                <FieldError id={eventsErrorId} errors={field.state.meta.errors} />
              </>
            )}
          </form.Field>
        </FormSection>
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
                  allowCustom={false}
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
    </FormPage>
  );
}
