import type { AnyFormApi } from "@tanstack/react-form";
import { Link } from "@tanstack/react-router";
import { Badge } from "@wssp/ui/components/badge";
import { focusFirstInvalidField } from "@wssp/ui/lib/focus-first-invalid";
import { ChevronLeft } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { LeaveGuardDialog } from "@/components/leave-guard-dialog";
import type { WebhookProblem } from "@/lib/webhook-rules";

/** Pieces shared by the Webhooks list, Add endpoint and endpoint pages. */

/** Back to the Webhooks list, above the title of the Add endpoint and endpoint pages. */
export function WebhooksBackLink({ lang, disabled = false }: { lang: string; disabled?: boolean }) {
  const { t } = useTranslation("webhooks");
  return (
    <Link
      to="/$lang/settings/webhooks"
      params={{ lang }}
      disabled={disabled}
      data-webhooks-back=""
      className="-ms-2 inline-flex min-h-11 items-center gap-1 rounded-md px-2 text-sm font-medium text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring aria-disabled:pointer-events-none aria-disabled:opacity-50"
    >
      <ChevronLeft aria-hidden="true" className="size-4" />
      {t("title")}
    </Link>
  );
}

/** Asks before leaving while a signing secret is in flight or on screen. */
export function WebhookSecretLeaveGuard({ shouldBlock }: { shouldBlock: () => boolean }) {
  const { t } = useTranslation("webhooks");
  return (
    <LeaveGuardDialog
      active={shouldBlock}
      title={t("leave.title")}
      description={t("leave.description")}
      stayLabel={t("leave.stay")}
      leaveLabel={t("leave.leave")}
    />
  );
}

/**
 * The tone of "disabled". Red is for an endpoint the server switched off
 * after sustained failures; one its owner switched off is a deliberate,
 * reversible choice and reads as a caution, never as an error.
 */
export function disabledTone(disabledReason: string | null | undefined) {
  return disabledReason === "sustained_failures" ? "destructive" : "warning";
}

/**
 * Enabled, Failing or Disabled. An enabled endpoint whose latest deliveries
 * fail is not healthy: the badge says so, not only the grey text below it.
 */
export function WebhookStatusBadge({
  enabled,
  failing,
  disabledReason,
}: {
  enabled: boolean;
  failing: boolean;
  disabledReason: string | null | undefined;
}) {
  const { t } = useTranslation("webhooks");
  return (
    <Badge
      data-webhook-status={!enabled ? "disabled" : failing ? "failing" : "enabled"}
      variant={!enabled ? disabledTone(disabledReason) : failing ? "warning" : "secondary"}
      className="shrink-0"
    >
      {!enabled ? t("status.disabled") : failing ? t("status.failing") : t("status.enabled")}
    </Badge>
  );
}

/**
 * The server refusals that are about the URL itself, as the key of the text
 * shown under the URL field; null for a problem that is not the URL's.
 */
export function urlProblemKey(problem: WebhookProblem) {
  return problem === "destinationInvalid"
    ? ("webhooks:problem.destinationUnreachable" as const)
    : problem === "destinationBlocked"
      ? ("webhooks:problem.destinationBlocked" as const)
      : null;
}

/**
 * Invariant: a server refusal shown under the URL field never stops the same
 * form from being sent again (the host may resolve now, or the operator may
 * have allowlisted the destination meanwhile).
 *
 * form-core alone does not give this. A submit first validates the fields
 * with form validation skipped; the URL field has no validator of its own to
 * replace the stale error, so the submit stops there and nothing is sent. A
 * click on the submit button escapes only by accident (the field's blur
 * clears the error); Enter in the still-focused field does not.
 *
 * So the refusal has one way in, `showUrlRefusal`, and both forms submit
 * through `submitWebhookForm`, which drops what the previous submit left
 * under the URL before validating again. A URL the browser-side rules refuse
 * gets its error back from that validation.
 */
type WebhookForm = Pick<AnyFormApi, "setFieldMeta" | "handleSubmit">;

/** Shows a server refusal of the URL under the URL field and focuses it. */
export function showUrlRefusal(
  form: WebhookForm,
  text: string,
  root: Pick<ParentNode, "querySelector"> | null,
) {
  form.setFieldMeta("url", (meta) => ({
    ...meta,
    errorMap: { ...meta.errorMap, onSubmit: text },
  }));
  focusFirstInvalidField(root);
}

/** The only way either webhook form is submitted (button or Enter). */
export function submitWebhookForm(form: WebhookForm) {
  form.setFieldMeta("url", (meta) =>
    meta.errorMap.onSubmit === undefined
      ? meta
      : {
          ...meta,
          errorMap: { ...meta.errorMap, onSubmit: undefined },
          errorSourceMap: { ...meta.errorSourceMap, onSubmit: undefined },
        },
  );
  void form.handleSubmit();
}

/** How long an armed handoff waits for its receiver before it lapses. */
const HANDOFF_TTL_MS = 10_000;

/**
 * Invariant: an action that removes the control that had focus hands focus to
 * a named neighbour, so it never falls to `<body>`.
 *
 * `arm()` when the action succeeds; `receive` is the neighbour's ref. It is a
 * stable function, so React calls it once, when the neighbour enters the
 * document. It takes focus only if nothing else holds it by then (the person
 * may have moved on), and only shortly after the action.
 */
function createFocusHandoff() {
  let armedAt: number | null = null;
  return {
    arm() {
      armedAt = Date.now();
    },
    receive(node: HTMLElement | null) {
      if (!node || armedAt === null) return;
      const fresh = Date.now() - armedAt <= HANDOFF_TTL_MS;
      armedAt = null;
      const active = node.ownerDocument.activeElement;
      if (fresh && (!active || active === node.ownerDocument.body)) node.focus();
    },
  };
}

/** A focus handoff that lives as long as the component that calls it. */
export function useFocusHandoff() {
  return useState(createFocusHandoff)[0];
}

/**
 * Deleting an endpoint leaves its page for the list: the list's
 * "Add endpoint" link receives the focus the deleted page held.
 */
export const listFocusAfterDelete = createFocusHandoff();
