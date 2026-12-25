import { useForm } from "@tanstack/react-form";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute, Link, redirect, useNavigate } from "@tanstack/react-router";
import { Button, buttonVariants } from "@wssp/ui/components/button";
import { toast } from "@wssp/ui/components/sileo";
import { TextField } from "@wssp/ui/components/text-field";
import { focusFirstInvalidField } from "@wssp/ui/lib/focus-first-invalid";
import { cn } from "@wssp/ui/lib/utils";
import { TriangleAlert } from "lucide-react";
import { useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import z from "zod";
import { AuthConfigGate } from "@/components/auth/auth-config-gate";
import { AuthCard } from "@/components/auth/auth-screen";
import { FormAlert } from "@/components/auth/form-alert";
import { authClient } from "@/lib/auth-client";
import { markAnonymousOnlyRoute } from "@/lib/document-identity";
import { newPasswordSchema, PASSWORD_MIN_LENGTH } from "@/lib/password-policy";
import { resolveRouteSession } from "@/lib/route-session";
import { decideAnonymousOnlyRouteAccess } from "@/lib/route-session-access";
import { isSetupLinkInvalid } from "@/lib/setup-link";
import { friendly, isRateLimit } from "@/utils/friendly-error";
import { orpc } from "@/utils/orpc";

export const Route = createFileRoute("/$lang/_app/reset-password")({
  staticData: { pendingShape: "auth" },
  validateSearch: (search: Record<string, unknown>) => ({
    token: typeof search.token === "string" ? search.token : undefined,
    error: typeof search.error === "string" ? search.error : undefined,
    // Set by the SETUP_KEY first-admin link (packages/api/src/lib/admin-bootstrap.ts):
    // its token is spent by `setup.claimFirstAdmin`, not by Better-Auth. The
    // search parser may hand `1` back as a number.
    setup: search.setup === 1 || search.setup === "1" ? (1 as const) : undefined,
    invite: search.invite === 1 || search.invite === "1" ? (1 as const) : undefined,
  }),
  beforeLoad: async ({ params }) => {
    const decision = decideAnonymousOnlyRouteAccess(await resolveRouteSession());
    if (decision.kind === "error") throw new Error("Route session unavailable");
    if (decision.kind === "redirect-authenticated") {
      throw redirect({ to: "/$lang/settings/security", params: { lang: params.lang } });
    }
  },
  component: ResetPasswordPage,
});

/** `data.code` of an oRPC error, mirroring the helper in `./setup.tsx`. */
function errorCodeOf(error: unknown): string | undefined {
  if (typeof error !== "object" || error === null || !("code" in error)) return undefined;
  return typeof error.code === "string" ? error.code : undefined;
}

function ResetPasswordPage() {
  markAnonymousOnlyRoute();
  const { lang } = Route.useParams();
  const { token, error, setup, invite } = Route.useSearch();
  const mode = invite === 1 ? "invite" : setup === 1 ? "setup" : "reset";
  const {
    data: configData,
    isPending: configPending,
    isLoadingError: configError,
    refetch: refetchConfig,
  } = useQuery(orpc.appConfig.queryOptions());
  const { t } = useTranslation(["auth", "common"]);
  // A new link is requested by email: without a mail transport
  // /forgot-password only bounces back to sign-in, so do not offer it.
  const canRequestLink = configData?.emailEnabled === true;
  // Better-Auth redirects here with `?error=INVALID_TOKEN` for a bad token; a
  // token that validates on request but is rejected at reset/claim time flips
  // this (keyed to the token so navigating to a fresh link clears it).
  const [rejection, setRejection] = useState<{
    token: string;
    reason: "invalid" | "emailTaken";
  } | null>(null);

  const tokenRejection: "invalid" | "emailTaken" | null =
    rejection && rejection.token === token ? rejection.reason : null;

  return (
    <AuthConfigGate
      isPending={configPending}
      isError={configError}
      onRetry={() => refetchConfig()}
      fields={2}
    >
      {!token || error || tokenRejection === "invalid" ? (
        mode !== "reset" ? (
          <AuthCard
            title={t(`auth:resetPassword.${mode}.invalidTitle`)}
            description={t(`auth:resetPassword.${mode}.invalidDescription`)}
          >
            <Link
              to="/$lang/login"
              params={{ lang }}
              search={{ redirectTo: undefined }}
              className={cn(buttonVariants({ variant: "outline" }), "min-h-[44px] w-full")}
            >
              {t("auth:forgotPassword.backToLogin")}
            </Link>
          </AuthCard>
        ) : (
          <AuthCard
            title={t("auth:resetPassword.invalidTitle")}
            description={t(
              canRequestLink
                ? "auth:resetPassword.invalidDescription"
                : "auth:resetPassword.invalidDescriptionNoEmail",
            )}
          >
            {canRequestLink ? (
              <Link
                to="/$lang/forgot-password"
                params={{ lang }}
                search={{ redirectTo: undefined }}
                className={cn(buttonVariants(), "min-h-[44px] w-full")}
              >
                {t("auth:resetPassword.requestNewLink")}
              </Link>
            ) : null}
            <Link
              to="/$lang/login"
              params={{ lang }}
              search={{ redirectTo: undefined }}
              className={cn(
                buttonVariants({ variant: canRequestLink ? "outline" : "default" }),
                "min-h-[44px] w-full",
              )}
            >
              {t("auth:forgotPassword.backToLogin")}
            </Link>
          </AuthCard>
        )
      ) : tokenRejection === "emailTaken" ? (
        <AuthCard
          title={t("auth:resetPassword.setup.emailTakenTitle")}
          description={t("auth:resetPassword.setup.emailTakenDescription")}
        >
          <Link
            to="/$lang/login"
            params={{ lang }}
            search={{ redirectTo: undefined }}
            className={cn(buttonVariants({ variant: "outline" }), "min-h-[44px] w-full")}
          >
            {t("auth:forgotPassword.backToLogin")}
          </Link>
        </AuthCard>
      ) : (
        <AuthCard
          title={t(
            mode === "reset" ? "auth:resetPassword.title" : `auth:resetPassword.${mode}.title`,
          )}
          description={t(
            mode === "reset"
              ? "auth:resetPassword.description"
              : `auth:resetPassword.${mode}.description`,
          )}
        >
          {mode === "reset" ? (
            // What a reset costs, said where it cannot be missed: every
            // session ends and every host has to be reconnected.
            <div
              role="note"
              data-reset-warning=""
              className="flex gap-2 rounded-md border border-state-warning/40 bg-state-warning-bg px-3 py-2 text-sm text-foreground"
            >
              <TriangleAlert
                aria-hidden="true"
                className="mt-0.5 size-4 shrink-0 text-state-warning"
              />
              <p className="min-w-0">{t("auth:resetPassword.disconnectWarning")}</p>
            </div>
          ) : null}
          <ResetPasswordForm
            lang={lang}
            token={token}
            key={token}
            mode={mode}
            onTokenRejected={(reason) => setRejection({ token, reason })}
          />
        </AuthCard>
      )}
    </AuthConfigGate>
  );
}

function ResetPasswordForm({
  lang,
  token,
  mode,
  onTokenRejected,
}: {
  lang: string;
  token: string;
  mode: "reset" | "setup" | "invite";
  onTokenRejected: (reason: "invalid" | "emailTaken") => void;
}) {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { t } = useTranslation(["auth", "validation"]);
  const formRef = useRef<HTMLFormElement>(null);
  const [retryableError, setRetryableError] = useState<string | null>(null);
  // Errors are shown in the form below (a dead link swaps in the invalid-link
  // card), so the global mutation toast would only repeat them.
  const claimSetupLink = useMutation(
    orpc.setup.claimFirstAdmin.mutationOptions({ meta: { skipGlobalErrorToast: true } }),
  );

  /** The SETUP_KEY link: spent by our own procedure. True when the admin exists. */
  async function claimFirstAdmin(newPassword: string): Promise<boolean> {
    try {
      await claimSetupLink.mutateAsync({ token, newPassword });
      return true;
    } catch (err) {
      if (isSetupLinkInvalid(err)) {
        toast.error(t("auth:resetPassword.setup.invalidTitle"));
        onTokenRejected("invalid");
        return false;
      }
      // The email baked into this setup link already belongs to an account:
      // this password-only form cannot change the email, so replace it with
      // recovery instructions to mint a link for an unused address.
      if (errorCodeOf(err) === "SETUP_EMAIL_TAKEN") {
        onTokenRejected("emailTaken");
        return false;
      }
      setRetryableError(friendly(err));
      return false;
    }
  }

  const form = useForm({
    defaultValues: { newPassword: "", confirmPassword: "" },
    onSubmitInvalid: () => focusFirstInvalidField(formRef.current),
    onSubmit: async ({ value }) => {
      setRetryableError(null);
      if (mode === "setup") {
        if (!(await claimFirstAdmin(value.newPassword))) return;
        // Sign-up is closed from here on: the header and the sign-in page drop their setup links.
        void queryClient.invalidateQueries({ queryKey: orpc.appConfig.key() });
        toast.success(t("auth:resetPassword.setup.success"));
        navigate({ to: "/$lang/login", params: { lang }, search: { redirectTo: undefined } });
        return;
      }
      let result: Awaited<ReturnType<typeof authClient.resetPassword>>;
      try {
        const body = { newPassword: value.newPassword, token };
        result =
          mode === "invite"
            ? await authClient.$fetch<{ status: boolean }>("/accept-admin-invite", {
                method: "POST",
                body,
              })
            : await authClient.resetPassword(body);
      } catch (err) {
        // Without an answer, keep both values for another attempt.
        setRetryableError(friendly(err));
        return;
      }
      if (result.error) {
        if (isRateLimit(result.error)) {
          setRetryableError(friendly(result.error));
          return;
        }
        if (result.error.code === "INVALID_TOKEN") {
          onTokenRejected("invalid");
          return;
        }
        // A pre-sweep 503 leaves the password and link usable. Keep the
        // mounted form and both values so the same submission can be retried.
        setRetryableError(
          result.error.status === 503 ? t("auth:resetPassword.retryable") : friendly(result.error),
        );
        return;
      }
      toast.success(
        t(mode === "invite" ? "auth:resetPassword.invite.success" : "auth:resetPassword.success"),
      );
      navigate({ to: "/$lang/login", params: { lang }, search: { redirectTo: undefined } });
    },
    validators: {
      // Standard checks (min length, required) localize through the global Zod
      // error map; only the cross-field match needs an explicit message, which
      // lives in the `validation` namespace.
      onSubmit: z
        .object({
          // The same length rule Better-Auth enforces (lib/password-policy.ts).
          newPassword: newPasswordSchema(),
          // Only has to match; the rule is reported once, on the new password.
          confirmPassword: z.string().min(1, t("validation:required")),
        })
        .refine((v) => v.newPassword === v.confirmPassword, {
          message: t("validation:passwordsMustMatch"),
          path: ["confirmPassword"],
        }),
    },
  });

  return (
    <form
      ref={formRef}
      noValidate
      onSubmit={(e) => {
        e.preventDefault();
        e.stopPropagation();
        form.handleSubmit();
      }}
      className="space-y-4"
    >
      <form.Field name="newPassword">
        {(field) => (
          <TextField
            field={field}
            label={t("auth:resetPassword.newPasswordLabel")}
            description={t("auth:fields.passwordRule", { min: PASSWORD_MIN_LENGTH })}
            type="password"
            autoComplete="new-password"
          />
        )}
      </form.Field>

      <form.Field name="confirmPassword">
        {(field) => (
          <TextField
            field={field}
            label={t("auth:resetPassword.confirmPasswordLabel")}
            type="password"
            autoComplete="new-password"
          />
        )}
      </form.Field>

      <FormAlert message={retryableError} />

      <form.Subscribe
        selector={(state) => ({ canSubmit: state.canSubmit, isSubmitting: state.isSubmitting })}
      >
        {({ canSubmit, isSubmitting }) => (
          <Button
            type="submit"
            className="min-h-[44px] w-full"
            disabled={!canSubmit || isSubmitting}
          >
            {isSubmitting
              ? t("auth:resetPassword.resetting")
              : retryableError
                ? t("auth:resetPassword.retry")
                : mode === "reset"
                  ? t("auth:resetPassword.submit")
                  : t(`auth:resetPassword.${mode}.submit`)}
          </Button>
        )}
      </form.Subscribe>
    </form>
  );
}
