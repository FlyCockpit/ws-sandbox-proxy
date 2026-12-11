import { useForm } from "@tanstack/react-form";
import { useQuery } from "@tanstack/react-query";
import { createFileRoute, Link, redirect } from "@tanstack/react-router";
import { Button, buttonVariants } from "@wssp/ui/components/button";
import { TextField } from "@wssp/ui/components/text-field";
import { focusFirstInvalidField } from "@wssp/ui/lib/focus-first-invalid";
import { cn } from "@wssp/ui/lib/utils";
import { useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import z from "zod";
import { AuthConfigGate } from "@/components/auth/auth-config-gate";
import { AuthCard } from "@/components/auth/auth-screen";
import { FormAlert } from "@/components/auth/form-alert";
import { useAuthSessionSettled } from "@/hooks/use-auth-session-settled";
import { authClient } from "@/lib/auth-client";
import { markAnonymousOnlyRoute } from "@/lib/document-identity";
import { ensureRouteQuery } from "@/lib/route-query";
import { resolveRouteSession } from "@/lib/route-session";
import { decideAnonymousOnlyRouteAccess } from "@/lib/route-session-access";
import { friendly, isRateLimit } from "@/utils/friendly-error";
import { orpc } from "@/utils/orpc";
import { safeRedirectTo } from "@/utils/safe-redirect";

export const Route = createFileRoute("/$lang/_app/forgot-password")({
  staticData: { pendingShape: "auth" },
  validateSearch: (search: Record<string, unknown>) => ({
    redirectTo: typeof search.redirectTo === "string" ? search.redirectTo : undefined,
  }),
  beforeLoad: async ({ context, params, search }) => {
    const decision = decideAnonymousOnlyRouteAccess(await resolveRouteSession());
    if (decision.kind === "error") throw new Error("Route session unavailable");
    if (decision.kind === "redirect-authenticated") {
      throw redirect({ href: safeRedirectTo(search.redirectTo, params.lang) });
    }
    // Password reset relies on email delivery. When SMTP isn't configured,
    // there is no reset flow — deflect to login.
    const cfg = await ensureRouteQuery(context.queryClient, orpc.appConfig.queryKey(), () =>
      orpc.appConfig.call(),
    );
    if (!cfg.emailEnabled) {
      throw redirect({ to: "/$lang/login", params: { lang: params.lang }, search });
    }
  },
  component: ForgotPasswordPage,
});

function ForgotPasswordPage() {
  markAnonymousOnlyRoute();
  const { lang } = Route.useParams();
  const { redirectTo } = Route.useSearch();
  // Latched, as on login: a later masked or refetching `pending` (another
  // tab's identity change being checked) must not unmount the typed form.
  const sessionSettled = useAuthSessionSettled();
  const {
    isPending: configPending,
    isLoadingError: configError,
    refetch: refetchConfig,
  } = useQuery(orpc.appConfig.queryOptions());
  const { t } = useTranslation(["auth", "common"]);
  const [submitted, setSubmitted] = useState(false);
  const sessionPending = !sessionSettled;

  return (
    <AuthConfigGate
      isPending={sessionPending || configPending}
      isError={configError}
      onRetry={() => refetchConfig()}
      fields={2}
    >
      {submitted ? (
        <AuthCard
          title={t("auth:forgotPassword.successTitle")}
          description={t("auth:forgotPassword.successDescription")}
        >
          <Link
            to="/$lang/login"
            params={{ lang }}
            search={{ redirectTo }}
            className={cn(buttonVariants({ variant: "outline" }), "min-h-[44px] w-full")}
          >
            {t("auth:forgotPassword.backToLogin")}
          </Link>
        </AuthCard>
      ) : (
        <AuthCard
          title={t("auth:forgotPassword.title")}
          description={t("auth:forgotPassword.description")}
        >
          <ForgotPasswordForm lang={lang} onSubmitted={() => setSubmitted(true)} />
          <div className="text-center">
            <Link
              to="/$lang/login"
              params={{ lang }}
              search={{ redirectTo }}
              className={cn(buttonVariants({ variant: "link" }), "min-h-[44px]")}
            >
              {t("auth:forgotPassword.backToLogin")}
            </Link>
          </div>
        </AuthCard>
      )}
    </AuthConfigGate>
  );
}

function ForgotPasswordForm({ lang, onSubmitted }: { lang: string; onSubmitted: () => void }) {
  const { t } = useTranslation(["auth"]);
  const formRef = useRef<HTMLFormElement>(null);
  // Rate limiting, or a request that never got an answer: shown above the
  // button, and it never blocks the next attempt.
  const [formError, setFormError] = useState<string | null>(null);

  const form = useForm({
    defaultValues: { email: "" },
    onSubmitInvalid: () => focusFirstInvalidField(formRef.current),
    onSubmit: async ({ value }) => {
      setFormError(null);
      let result: Awaited<ReturnType<typeof authClient.requestPasswordReset>>;
      try {
        result = await authClient.requestPasswordReset({
          email: value.email,
          // Better-Auth resolves this against BETTER_AUTH_URL (the web origin)
          // and appends `?token=` (or `?error=INVALID_TOKEN`) after validating
          // the emailed link server-side.
          redirectTo: `/${lang}/reset-password`,
        });
      } catch (error) {
        // No answer at all (offline, server unreachable): the request did not
        // go through, whatever the address, so say so and keep the form.
        console.error("[forgot-password.request]", error);
        setFormError(friendly(error));
        return;
      }
      if (result.error) {
        // Surface rate-limiting so the user knows to wait; for any other error
        // fall through to the success state so we never reveal whether an
        // account exists for that email (no account enumeration).
        if (isRateLimit(result.error)) {
          setFormError(friendly(result.error));
          return;
        }
        console.error("[forgot-password.request]", result.error);
      }
      onSubmitted();
    },
    validators: {
      // Validation messages come from the locale-aware Zod error map installed
      // in `@/i18n/zod`. Don't pass inline strings here.
      onSubmit: z.object({
        email: z.email(),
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
      <form.Field name="email">
        {(field) => (
          <TextField
            field={field}
            label={t("auth:fields.email")}
            type="email"
            autoComplete="email"
            onChange={() => setFormError(null)}
          />
        )}
      </form.Field>

      <FormAlert message={formError} />

      <form.Subscribe
        selector={(state) => ({ canSubmit: state.canSubmit, isSubmitting: state.isSubmitting })}
      >
        {({ canSubmit, isSubmitting }) => (
          <Button
            type="submit"
            className="min-h-[44px] w-full"
            disabled={!canSubmit || isSubmitting}
          >
            {isSubmitting ? t("auth:forgotPassword.sending") : t("auth:forgotPassword.submit")}
          </Button>
        )}
      </form.Subscribe>
    </form>
  );
}
