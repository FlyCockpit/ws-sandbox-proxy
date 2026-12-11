import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { AppRouterClient } from "@wssp/api/routers/index";
import { Badge } from "@wssp/ui/components/badge";
import { Button } from "@wssp/ui/components/button";
import { CodeSnippet } from "@wssp/ui/components/code-snippet";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@wssp/ui/components/dialog";
import { SelectItem } from "@wssp/ui/components/select";
import { toast } from "@wssp/ui/components/sileo";
import { useId, useState } from "react";
import { useTranslation } from "react-i18next";
import { DASHBOARD_PAGE_LIMIT } from "@/components/dashboard/resource-list";
import { EmptyState } from "@/components/empty-state";
import { FormSelect } from "@/components/form-select";
import { LoadMore } from "@/components/load-more";
import { QueryBoundary } from "@/components/query-boundary";
import { SkeletonList } from "@/components/skeleton-list";
import { invalidateWebhooks } from "@/components/webhooks/webhooks-page";
import { useTwoFactorRedirect } from "@/hooks/use-two-factor-redirect";
import { useWebhookQueryRedirect } from "@/hooks/use-webhook-visit";
import { isolateDisplayText } from "@/i18n/interpolation";
import { translateOrRaw } from "@/i18n/translate-text";
import { dateTimeTitle, formatDateTime } from "@/lib/format-date-time";
import { toMs } from "@/lib/host-status";
import { type WebhookProblem, webhookProblem } from "@/lib/webhook-rules";
import { orpc } from "@/utils/orpc";
import { formatRelativeTime } from "@/utils/relative-time";

/** One endpoint's delivery log: the state filter, the rows, and one delivery's attempts. */

type DeliveryItem = Awaited<
  ReturnType<AppRouterClient["webhooks"]["listDeliveries"]>
>["items"][number];
const DELIVERY_STATES = ["PENDING", "IN_FLIGHT", "SUCCEEDED", "FAILED", "CANCELLED"] as const;
type DeliveryStateFilter = (typeof DELIVERY_STATES)[number] | "ALL";

export function DeliveryLog({
  lang,
  endpointId,
  locale,
  ownsPage,
}: {
  lang: string;
  endpointId: string;
  locale: string;
  ownsPage: () => boolean;
}) {
  const { t } = useTranslation(["webhooks", "dashboard"]);
  const filterId = useId();
  const [state, setState] = useState<DeliveryStateFilter>("ALL");
  const [open, setOpen] = useState<DeliveryItem | null>(null);
  const deliveries = useInfiniteQuery({
    ...orpc.webhooks.listDeliveries.infiniteOptions({
      input: (cursor: string | undefined) => ({
        id: endpointId,
        limit: DASHBOARD_PAGE_LIMIT,
        cursor,
        ...(state === "ALL" ? {} : { state }),
      }),
      initialPageParam: undefined as string | undefined,
      getNextPageParam: (lastPage: { nextCursor: string | null }) =>
        lastPage.nextCursor ?? undefined,
    }),
    meta: { skipGlobalErrorToast: true },
  });
  useWebhookQueryRedirect(lang, deliveries.error, ownsPage);
  const rows = deliveries.data?.pages.flatMap((page) => page.items);
  const now = Date.now();

  return (
    <section aria-labelledby={`${filterId}-title`} className="flex min-w-0 flex-col gap-3">
      <div className="flex min-w-0 flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h2 id={`${filterId}-title`} className="text-lg font-semibold">
            {t("webhooks:deliveries.title")}
          </h2>
          <p className="text-sm text-muted-foreground">{t("webhooks:deliveries.description")}</p>
        </div>
        <div className="flex min-w-0 flex-col gap-1">
          <label htmlFor={filterId} className="text-sm font-medium">
            {t("webhooks:deliveries.filter")}
          </label>
          <FormSelect
            id={filterId}
            value={state}
            onValueChange={(next) => setState(next as DeliveryStateFilter)}
            className="min-h-11 min-w-40"
          >
            <SelectItem value="ALL">{t("webhooks:deliveries.all")}</SelectItem>
            {DELIVERY_STATES.map((value) => (
              <SelectItem key={value} value={value}>
                {t(`webhooks:deliveries.state.${value}`)}
              </SelectItem>
            ))}
          </FormSelect>
        </div>
      </div>
      <QueryBoundary
        query={{
          data: rows,
          isPending: deliveries.isPending,
          isError: deliveries.isError,
          fetchStatus: deliveries.fetchStatus,
          error: deliveries.error,
          refetch: deliveries.refetch,
        }}
        skeleton={<SkeletonList layout="resource" count={3} className="rounded-xl border" />}
        errorMessage={t("dashboard:list.loadFailed")}
        isEmpty={(items) => items.length === 0}
        empty={
          state === "ALL" ? (
            <EmptyState
              className="rounded-xl border px-4"
              title={t("webhooks:deliveries.empty")}
              description={t("webhooks:deliveries.emptyDescription")}
            />
          ) : (
            // Nothing in this state is not "no deliveries": offer the way back.
            <EmptyState
              className="rounded-xl border px-4"
              title={t("webhooks:deliveries.emptyFiltered")}
              action={
                <Button
                  type="button"
                  size="touch"
                  variant="outline"
                  className="mt-2"
                  onClick={(event) => {
                    setState("ALL");
                    // This button goes away with the filter: focus moves to
                    // the State select it just reset.
                    event.currentTarget.ownerDocument.getElementById(filterId)?.focus();
                  }}
                >
                  {t("webhooks:deliveries.clearFilters")}
                </Button>
              }
            />
          )
        }
      >
        {(items) => (
          <>
            <ul className="flex min-w-0 flex-col gap-2">
              {items.map((delivery) => (
                <DeliveryRow
                  key={delivery.id}
                  delivery={delivery}
                  now={now}
                  locale={locale}
                  onOpen={() => setOpen(delivery)}
                />
              ))}
            </ul>
            <LoadMore
              hasNextPage={deliveries.hasNextPage}
              isFetchingNextPage={deliveries.isFetchingNextPage}
              onLoadMore={() => void deliveries.fetchNextPage()}
            />
          </>
        )}
      </QueryBoundary>
      {open ? (
        <DeliveryDialog
          lang={lang}
          deliveryId={open.id}
          eventType={open.eventType}
          onClose={() => setOpen(null)}
        />
      ) : null}
    </section>
  );
}

function DeliveryRow({
  delivery,
  now,
  locale,
  onOpen,
}: {
  delivery: DeliveryItem;
  now: number;
  locale: string;
  onOpen: () => void;
}) {
  const { t } = useTranslation(["webhooks"]);
  const next = toMs(delivery.nextAttemptAt);
  const event = translateOrRaw(t, `webhooks:event.${delivery.eventType}`, delivery.eventType);
  const when = formatRelativeTime(toMs(delivery.createdAt) ?? now, locale, now);
  const stateLabel = t(`webhooks:deliveries.state.${delivery.state}`);
  // Failed is red, delivered is calm, a delivery being retried is a warning;
  // one still waiting for its first attempt, or cancelled, stays neutral.
  const variant =
    delivery.state === "FAILED"
      ? "destructive"
      : delivery.state === "SUCCEEDED"
        ? "secondary"
        : delivery.state !== "CANCELLED" && delivery.attemptCount > 0
          ? "warning"
          : "outline";
  return (
    <li
      data-delivery-id={delivery.id}
      data-state={delivery.state}
      className="flex min-w-0 flex-wrap items-center justify-between gap-2 rounded-lg border p-3 text-sm"
    >
      <div className="flex min-w-0 flex-col gap-1">
        <p className="flex flex-wrap items-center gap-2">
          <Badge variant={variant}>{stateLabel}</Badge>
          <span>{event}</span>
          <span className="text-muted-foreground">
            {t(`webhooks:deliveries.kind.${delivery.kind}`)}
          </span>
        </p>
        <p className="text-muted-foreground">
          <span title={dateTimeTitle(delivery.createdAt, locale)}>{when}</span> ·{" "}
          {t("webhooks:deliveries.attempts", {
            count: delivery.attemptCount,
            max: delivery.maxAttempts,
          })}
          {delivery.lastErrorClass
            ? ` · ${t(`webhooks:errorClass.${delivery.lastErrorClass}`)}`
            : ""}
          {next ? (
            <span data-next-attempt="" title={dateTimeTitle(next, locale)}>
              {` · ${t("webhooks:deliveries.nextAttempt", { when: formatRelativeTime(next, locale, now) })}`}
            </span>
          ) : null}
        </p>
      </div>
      <Button
        type="button"
        size="touch"
        variant="outline"
        // Every row's button reads the same: its name says which delivery,
        // with the state and the exact time (to the second) so that two
        // deliveries of one event in the same minute still differ.
        aria-label={t("webhooks:deliveries.openLabel", {
          event,
          state: stateLabel,
          when: formatDateTime(delivery.createdAt, locale, { seconds: true }),
        })}
        onClick={onOpen}
      >
        {t("webhooks:deliveries.open")}
      </Button>
    </li>
  );
}

function DeliveryDialog({
  lang,
  deliveryId,
  eventType,
  onClose,
}: {
  lang: string;
  deliveryId: string;
  eventType: string;
  onClose: () => void;
}) {
  const { t } = useTranslation(["webhooks", "dashboard", "common"]);
  const queryClient = useQueryClient();
  const redirect = useTwoFactorRedirect(lang);
  const [problem, setProblem] = useState<WebhookProblem | null>(null);
  const detail = useQuery({
    ...orpc.webhooks.getDelivery.queryOptions({ input: { id: deliveryId } }),
    meta: { skipGlobalErrorToast: true },
  });
  const redeliver = useMutation({
    ...orpc.webhooks.redeliver.mutationOptions(),
    meta: { skipGlobalErrorToast: true },
    onSettled: () => invalidateWebhooks(queryClient),
  });
  return (
    <Dialog open onOpenChange={(open) => (open ? undefined : onClose())}>
      <DialogContent closeLabel={t("common:actions.close")} className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>
            {t("webhooks:delivery.title", {
              event: translateOrRaw(t, `webhooks:event.${eventType}`, eventType),
            })}
          </DialogTitle>
          <DialogDescription className="[overflow-wrap:anywhere]">
            {`${t("webhooks:delivery.id")}: ${isolateDisplayText(deliveryId)}`}
            {detail.data ? (
              <>
                <br />
                {`${t("webhooks:delivery.eventId")}: ${isolateDisplayText(detail.data.eventId)}`}
              </>
            ) : null}
          </DialogDescription>
        </DialogHeader>
        <QueryBoundary
          query={{
            data: detail.data,
            isPending: detail.isPending,
            isError: detail.isError,
            fetchStatus: detail.fetchStatus,
            error: detail.error,
            refetch: detail.refetch,
          }}
          skeleton={<SkeletonList count={2} />}
          errorMessage={t("dashboard:list.loadFailed")}
        >
          {(data) => (
            <div className="flex min-w-0 flex-col gap-3 text-sm">
              <h3 className="font-medium">{t("webhooks:delivery.attempts")}</h3>
              {data.attempts.length === 0 ? (
                <p className="text-muted-foreground">{t("webhooks:delivery.noAttempts")}</p>
              ) : (
                <ol className="flex min-w-0 flex-col gap-2">
                  {data.attempts.map((attempt) => (
                    <li key={attempt.attempt} className="min-w-0 rounded-md border p-2">
                      <p className="font-medium">
                        {t("webhooks:delivery.attempt", { n: attempt.attempt })} ·{" "}
                        {attempt.statusCode
                          ? t("webhooks:delivery.status", { status: attempt.statusCode })
                          : null}{" "}
                        {attempt.errorClass ? t(`webhooks:errorClass.${attempt.errorClass}`) : null}{" "}
                        · {t("webhooks:delivery.duration", { ms: attempt.durationMs })}
                      </p>
                      {attempt.resolvedAddress ? (
                        <p className="text-muted-foreground">
                          {t("webhooks:delivery.address", { address: attempt.resolvedAddress })}
                        </p>
                      ) : null}
                      {attempt.responseExcerpt ? (
                        <details>
                          <summary className="min-h-11 cursor-pointer content-center">
                            {t("webhooks:delivery.response")}
                          </summary>
                          <CodeSnippet
                            code={attempt.responseExcerpt}
                            copyLabel={t("webhooks:delivery.copyResponse")}
                            preClassName="max-h-40 text-xs"
                          />
                        </details>
                      ) : null}
                    </li>
                  ))}
                </ol>
              )}
              {problem ? (
                <p role="alert" className="text-destructive">
                  {t(`webhooks:problem.${problem}`)}
                </p>
              ) : null}
              <Button
                type="button"
                size="touch"
                disabled={redeliver.isPending}
                onClick={async () => {
                  setProblem(null);
                  try {
                    await redeliver.mutateAsync({ id: deliveryId });
                    toast.success(t("webhooks:delivery.redelivered"));
                    onClose();
                  } catch (error) {
                    if (!redirect(error)) setProblem(webhookProblem(error));
                  }
                }}
              >
                {redeliver.isPending
                  ? t("webhooks:delivery.redelivering")
                  : t("webhooks:delivery.redeliver")}
              </Button>
            </div>
          )}
        </QueryBoundary>
      </DialogContent>
    </Dialog>
  );
}
