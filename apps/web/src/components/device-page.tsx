import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import type { UserLoginGrant } from "@wssp/config/user-device-login";
import { BidiText } from "@wssp/ui/components/bidi-text";
import { Button } from "@wssp/ui/components/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@wssp/ui/components/card";
import { toast } from "@wssp/ui/components/sileo";
import { ShieldCheck, ShieldX } from "lucide-react";
import { useRef, useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import {
  DeviceLoginRequestDetails,
  DeviceLoginRequestSkeleton,
  type DeviceLoginRequestSummary,
} from "@/components/device-login-request";
import { InlineRetry } from "@/components/inline-retry";
import { UserLoginApproval } from "@/components/user-login-approval";
import {
  DeviceCredentialNotFoundError,
  DeviceHostLimitError,
  DevicePoolNotFoundError,
  type DeviceRequestState,
  DeviceWideningError,
  deviceDecision,
  deviceRequestState,
  requestGoneError,
} from "@/lib/device-login";
import { parseUserLoginRequested } from "@/lib/user-login-grant";
import { friendly } from "@/utils/friendly-error";
import { orpc } from "@/utils/orpc";

type RequestKind = "host" | "user";

type Decision = {
  outcome: "approved" | "denied";
  kind: RequestKind;
  summary?: string;
};

export function DevicePage(props: { lang: string; userCode: string; ownerId: string }) {
  return <DevicePageRequest key={JSON.stringify([props.ownerId, props.userCode])} {...props} />;
}

function DevicePageRequest({
  lang,
  userCode,
  ownerId,
}: {
  lang: string;
  userCode: string;
  ownerId: string;
}) {
  const [decisionsByRequestId, setDecisionsByRequestId] = useState<Record<string, Decision>>({});
  const [refusal, setRefusal] = useState<{
    requestId: string | null;
    message: string;
    state: DeviceRequestState | null;
  } | null>(null);
  const submittingRequestId = useRef<string | null>(null);
  const queryClient = useQueryClient();
  const { t } = useTranslation("auth");

  const claimQuery = useQuery({
    queryKey: ["device-login-claim", ownerId, userCode],
    queryFn: async () => {
      const claim = await deviceDecision("claim", ownerId, userCode, t("device.request.loadError"));
      if (!claim) throw new Error(t("device.request.loadError"));
      return claim;
    },
    enabled: userCode.length > 0,
    retry: false,
    staleTime: 0,
    refetchOnMount: "always",
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
    meta: { skipGlobalErrorToast: true },
  });

  const boundRequestId = claimQuery.data?.deviceRequestId ?? null;
  const currentRefusal = refusal?.requestId === boundRequestId ? refusal : null;
  const refusalMessage = currentRefusal?.message ?? null;
  const decision = boundRequestId ? (decisionsByRequestId[boundRequestId] ?? null) : null;
  const setDecision = (value: Decision) => {
    if (!boundRequestId) return;
    setDecisionsByRequestId((current) => ({ ...current, [boundRequestId]: value }));
  };

  const requestQuery = useQuery({
    ...orpc.hostCredentials.deviceLoginRequest.queryOptions({ input: { userCode } }),
    queryKey: [
      "device-login-request",
      ownerId,
      boundRequestId ?? `pending:${userCode}`,
      { userCode },
    ],
    enabled: claimQuery.isSuccess && !!boundRequestId,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
    retry: false,
    meta: { skipGlobalErrorToast: true },
  });
  const requestError = claimQuery.error ?? requestQuery.error;

  const claimSettled = claimQuery.isSuccess && !claimQuery.isFetching && boundRequestId !== null;
  const requestSummary = requestQuery.data;
  const terminalState =
    currentRefusal?.state ??
    deviceRequestState(requestError) ??
    (requestQuery.isSuccess && requestSummary?.requestId !== boundRequestId
      ? "unavailable"
      : requestSummary?.status && requestSummary.status !== "pending"
        ? "used"
        : requestGoneError(requestError)
          ? "unavailable"
          : null);
  const summarySettled =
    claimSettled &&
    requestQuery.isSuccess &&
    !requestQuery.isFetching &&
    requestSummary?.requestId === boundRequestId;

  const approveMutation = useMutation({
    mutationFn: async (
      approval: { grant: UserLoginGrant; confirmWiden?: true } | undefined,
    ): Promise<RequestKind> => {
      const request = requestQuery.data;
      if (!summarySettled || !request || !boundRequestId) {
        throw new Error(t("device.request.loadError"));
      }
      // Each kind sends only its own field: the server refuses the other one.
      if (request.kind === "user") {
        if (!approval) throw new Error(t("device.approveError"));
        await deviceDecision(
          "approve",
          ownerId,
          userCode,
          t("device.approveError"),
          boundRequestId,
          approval,
        );
        return "user";
      }
      const host: DeviceLoginRequestSummary = request;
      await deviceDecision("approve", ownerId, userCode, t("device.approveError"), boundRequestId, {
        intent: host.existingHost
          ? { kind: "replace", hostId: host.existingHost.id }
          : { kind: "create" },
      });
      return "host";
    },
    onSuccess: async (kind) => {
      await Promise.all([
        queryClient.invalidateQueries({
          queryKey: kind === "user" ? orpc.sdkKeys.list.key() : orpc.sandboxHosts.key(),
        }),
        queryClient.invalidateQueries({
          queryKey: ["device-login-request", ownerId],
          refetchType: "none",
        }),
      ]);
    },
    meta: { skipGlobalErrorToast: true },
  });

  const denyMutation = useMutation({
    mutationFn: async () => {
      if (!summarySettled || !boundRequestId) throw new Error(t("device.request.loadError"));
      await deviceDecision("deny", ownerId, userCode, t("device.denyError"), boundRequestId);
    },
    onSuccess: () =>
      queryClient.invalidateQueries({
        queryKey: ["device-login-request", ownerId],
        refetchType: "none",
      }),
    meta: { skipGlobalErrorToast: true },
  });

  const actionsEnabled =
    summarySettled && !terminalState && !approveMutation.isPending && !denyMutation.isPending;
  const settledKind: RequestKind | null =
    summarySettled && requestSummary ? requestSummary.kind : null;

  const requested = parseUserLoginRequested(
    requestSummary && "requested" in requestSummary ? requestSummary.requested : undefined,
  );

  const approve = (grant?: UserLoginGrant, confirmWiden?: true, summary?: string) => {
    if (!actionsEnabled || submittingRequestId.current === boundRequestId) return;
    submittingRequestId.current = boundRequestId;
    setRefusal(null);
    approveMutation.mutate(
      grant ? { grant, ...(confirmWiden ? { confirmWiden } : {}) } : undefined,
      {
        onSuccess: (kind) => {
          setDecision({
            outcome: "approved",
            kind,
            summary,
          });
          toast.success(
            t(kind === "user" ? "device.user.approveSuccess" : "device.approveSuccess"),
          );
        },
        onError: (err: unknown) => {
          const state = deviceRequestState(err);
          if (!state) submittingRequestId.current = null;
          console.error("[device.approve]", err);
          if (err instanceof DevicePoolNotFoundError)
            void queryClient.invalidateQueries({ queryKey: orpc.sandboxPools.listUsable.key() });
          if (err instanceof DeviceCredentialNotFoundError)
            void queryClient.invalidateQueries({ queryKey: orpc.logins.listLogins.key() });
          setRefusal({
            requestId: boundRequestId,
            state,
            message:
              err instanceof DeviceHostLimitError
                ? t("device.hostLimit", { count: err.limit })
                : err instanceof DevicePoolNotFoundError
                  ? t("device.user.poolNotFound")
                  : err instanceof DeviceCredentialNotFoundError
                    ? t("device.user.credentialNotFound")
                    : err instanceof DeviceWideningError
                      ? t("device.user.widenRefused")
                      : friendly(err, t("device.approveError")),
          });
        },
      },
    );
  };

  const deny = () => {
    if (!actionsEnabled || submittingRequestId.current === boundRequestId) return;
    submittingRequestId.current = boundRequestId;
    setRefusal(null);
    const kind = settledKind ?? "host";
    denyMutation.mutate(undefined, {
      onSuccess: () => {
        setDecision({ outcome: "denied", kind });
        toast.success(t("device.denySuccess"));
      },
      onError: (err: unknown) => {
        const state = deviceRequestState(err);
        if (!state) submittingRequestId.current = null;
        console.error("[device.deny]", err);
        setRefusal({
          requestId: boundRequestId,
          message: friendly(err, t("device.denyError")),
          state,
        });
      },
    });
  };

  if (!userCode) {
    return (
      <DeviceShell>
        <CardHeader>
          <CardTitle>{t("device.enterCodeTitle")}</CardTitle>
          <CardDescription>
            <Trans i18nKey="device.enterCodeDescription" t={t} components={{ code: <code /> }} />
          </CardDescription>
        </CardHeader>
      </DeviceShell>
    );
  }

  if (decision?.outcome === "approved") {
    const user = decision.kind === "user";
    return (
      <DeviceShell>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <ShieldCheck className="size-5 text-emerald-600" />{" "}
            {t(user ? "device.user.approved.title" : "device.approved.title")}
          </CardTitle>
          <CardDescription>
            <Trans
              t={t}
              i18nKey={user ? "device.user.approved.description" : "device.approved.description"}
              components={{ code: <code className="whitespace-nowrap" /> }}
            />
          </CardDescription>
        </CardHeader>
        <CardContent>
          {user && decision.summary ? (
            <p role="status" data-approved-grant="" className="mb-4 break-words text-sm">
              {t("device.user.approved.summary", { summary: decision.summary })}
            </p>
          ) : null}
          <Link
            to={user ? "/$lang/settings/sdk-keys" : "/$lang/settings/hosts"}
            params={{ lang }}
            className="inline-flex min-h-[44px] items-center rounded-md border px-4 py-2 text-sm font-medium hover:bg-muted"
          >
            {t(user ? "device.user.approved.viewKeys" : "device.approved.viewHosts")}
          </Link>
        </CardContent>
      </DeviceShell>
    );
  }

  if (decision?.outcome === "denied") {
    return (
      <DeviceShell>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <ShieldX className="size-5 text-destructive" /> {t("device.denied.title")}
          </CardTitle>
          <CardDescription>
            {t(
              decision.kind === "user"
                ? "device.user.denied.description"
                : "device.denied.description",
            )}
          </CardDescription>
        </CardHeader>
      </DeviceShell>
    );
  }

  if (terminalState) {
    return (
      <DeviceShell>
        <CardHeader role="status">
          <CardTitle>{t(`device.request.${terminalState}`)}</CardTitle>
          <CardDescription>
            <Trans t={t} i18nKey="device.request.restart" components={{ code: <code /> }} />
          </CardDescription>
        </CardHeader>
      </DeviceShell>
    );
  }

  // An access or not-found error hides the retained form; a transient one
  // keeps it with an inline retry (approval stays disabled until it settles).
  const userLogin = requestSummary?.kind === "user" && requestSummary.requestId === boundRequestId;
  const reviewKind = userLogin ? "user" : settledKind;
  return (
    <DeviceShell>
      <CardHeader>
        <CardTitle>
          {t(
            reviewKind === "user"
              ? "device.user.approveTitle"
              : reviewKind === "host"
                ? "device.approveTitle"
                : "device.request.reviewTitle",
          )}
        </CardTitle>
        {reviewKind ? (
          <CardDescription>
            <Trans
              t={t}
              i18nKey={
                reviewKind === "user"
                  ? "device.user.approveDescription"
                  : "device.approveDescription"
              }
              components={{ code: <code className="whitespace-nowrap" /> }}
            />
          </CardDescription>
        ) : null}
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="rounded-md border bg-muted/40 px-3 py-2 font-mono text-sm">
          {t("device.userCodeLabel")}{" "}
          <strong>
            <BidiText>{userCode}</BidiText>
          </strong>
        </div>
        {/* Stays mounted through a background refetch of the same request, so
            the approver's choices survive it (approval waits for the refetch:
            `actionsEnabled` needs a settled summary); a new request id remounts. */}
        {userLogin ? (
          <UserLoginApproval
            key={boundRequestId}
            requested={requested}
            actionsEnabled={actionsEnabled}
            approving={approveMutation.isPending}
            denying={denyMutation.isPending}
            refusal={refusalMessage}
            onApprove={approve}
            onDeny={deny}
          />
        ) : null}
        {userLogin &&
        (claimQuery.isError || requestQuery.isError) &&
        !claimQuery.isFetching &&
        !requestQuery.isFetching ? (
          <InlineRetry
            variant="destructive"
            message={friendly(
              claimQuery.error ?? requestQuery.error,
              t("device.request.loadError"),
            )}
            onRetry={() =>
              void (claimQuery.isError ? claimQuery.refetch() : requestQuery.refetch())
            }
          />
        ) : null}
        {userLogin ? null : (
          <>
            {summarySettled && requestSummary?.kind === "host" ? (
              <DeviceLoginRequestDetails request={requestSummary} />
            ) : requestError ? (
              <InlineRetry
                variant="destructive"
                message={friendly(requestError, t("device.request.loadError"))}
                onRetry={() =>
                  void (claimQuery.isError ? claimQuery.refetch() : requestQuery.refetch())
                }
              />
            ) : (
              <DeviceLoginRequestSkeleton />
            )}
            {refusalMessage ? (
              <p role="alert" aria-live="assertive" className="text-sm text-destructive">
                {refusalMessage}
              </p>
            ) : null}
            <div className="flex gap-2">
              <Button
                type="button"
                className="min-h-[44px]"
                onClick={() => approve()}
                disabled={!actionsEnabled}
              >
                {approveMutation.isPending ? t("device.approving") : t("device.approve")}
              </Button>
              <Button
                type="button"
                variant="outline"
                className="min-h-[44px]"
                onClick={deny}
                disabled={!actionsEnabled}
              >
                {denyMutation.isPending ? t("device.denying") : t("device.deny")}
              </Button>
            </div>
          </>
        )}
      </CardContent>
    </DeviceShell>
  );
}

function DeviceShell({ children }: { children: React.ReactNode }) {
  return (
    <div className="container mx-auto flex min-h-[80vh] max-w-md items-center px-4 py-8">
      <Card className="w-full">{children}</Card>
    </div>
  );
}
