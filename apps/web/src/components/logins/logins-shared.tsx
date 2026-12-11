import { type QueryClient, useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import type { AppRouterClient } from "@wssp/api/routers/index";
import { BidiText } from "@wssp/ui/components/bidi-text";
import type { TFunction } from "i18next";
import { ArrowLeft } from "lucide-react";
import { useTranslation } from "react-i18next";
import type { DefinitionIssue, LoginProblem } from "@/lib/login-rules";
import { orpc } from "@/utils/orpc";

export type LoginItem = Awaited<ReturnType<AppRouterClient["logins"]["getLogin"]>>;
export type DefinitionItem = Awaited<
  ReturnType<AppRouterClient["logins"]["listDefinitions"]>
>["items"][number];
export type AccountItem = Awaited<
  ReturnType<AppRouterClient["logins"]["listAccounts"]>
>["items"][number];
export type InstanceItem = Awaited<
  ReturnType<AppRouterClient["logins"]["listInstances"]>
>["items"][number];

/** Every logins query shares one key prefix; writes refresh them together. */
export function invalidateLogins(queryClient: QueryClient) {
  void queryClient.invalidateQueries({ queryKey: orpc.logins.key() });
}

export type LoginsAvailability = "pending" | "enabled" | "readOnly" | "unavailable";

/**
 * Feature availability: `enabled` allows writes; `readOnly` is drain mode
 * (switched off with the key still present: reads and deletes work, writes
 * refuse); `unavailable` means the server cannot serve logins at all.
 */
export function useLoginsAvailability(): LoginsAvailability {
  const status = useQuery({
    ...orpc.logins.status.queryOptions(),
    meta: { skipGlobalErrorToast: true },
  });
  if (status.isPending) return "pending";
  if (status.data?.enabled) return "enabled";
  if (status.data?.drain) return "readOnly";
  return "unavailable";
}

export function ProblemText({
  problem,
  entry,
  issues,
}: {
  problem: LoginProblem | null;
  entry?: string | null;
  issues?: readonly DefinitionIssue[];
}) {
  const { t } = useTranslation(["logins"]);
  if (!problem) return null;
  return (
    <div role="alert" className="flex min-w-0 flex-col gap-1 text-sm text-destructive">
      <p>
        {problem === "valueInvalid" && entry
          ? t("logins:problem.valueInvalidEntry", { entry })
          : t(`logins:problem.${problem}`)}
      </p>
      {issues && issues.length > 0 ? <DefinitionIssues issues={issues} /> : null}
    </div>
  );
}

/** Parser issues: a field path and the shared parser's technical message (the name rule's, translated). */
export function DefinitionIssues({ issues }: { issues: readonly DefinitionIssue[] }) {
  const { t } = useTranslation(["logins", "validation"]);
  return (
    <ul aria-label={t("logins:definitions.issues")} className="flex min-w-0 flex-col gap-1">
      {issues.map((issue, index) => (
        <li key={`${issue.path}-${index}`} className="break-words font-mono text-xs">
          {issue.path ? (
            <>
              <BidiText>{issue.path}</BidiText>:{" "}
            </>
          ) : null}
          {issue.codePoint ? (
            t("validation:displayText", { codePoint: issue.codePoint })
          ) : (
            <BidiText>{issue.message}</BidiText>
          )}
        </li>
      ))}
    </ul>
  );
}

/** "Account 2" when unnamed. */
export function accountLabel(t: TFunction, account: Pick<AccountItem, "name" | "ordinal">) {
  return account.name ?? t("logins:accounts.unnamed", { ordinal: account.ordinal });
}

/** "Instance 3" when unnamed. */
export function instanceLabel(t: TFunction, instance: Pick<InstanceItem, "name" | "ordinal">) {
  return instance.name ?? t("logins:instances.unnamed", { ordinal: instance.ordinal });
}

/** "‹ All tool sign-ins": the way back to the list, 44px tall. */
export function LoginsBackLink({ lang }: { lang: string }) {
  const { t } = useTranslation(["logins"]);
  return (
    <Link
      to="/$lang/settings/tool-sign-ins"
      params={{ lang }}
      data-logins-back=""
      className="inline-flex min-h-11 items-center gap-2 text-sm underline underline-offset-4"
    >
      <ArrowLeft aria-hidden="true" className="size-4" />
      {t("logins:detail.back")}
    </Link>
  );
}
