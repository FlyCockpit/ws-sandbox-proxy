import { Button } from "@wssp/ui/components/button";
import { toast } from "@wssp/ui/components/sileo";
import { useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { AdvancedDetails } from "@/components/advanced-details";
import { AuthCard } from "@/components/auth/auth-screen";
import { FormAlert } from "@/components/auth/form-alert";
import { InlineInputField } from "@/components/auth/inline-input-field";
import { useSubmissionFence } from "@/hooks/use-submission-fence";
import { authClient } from "@/lib/auth-client";
import { friendly, isCodeRejection, isRateLimit } from "@/utils/friendly-error";
import { orpc } from "@/utils/orpc";

/**
 * How the second factor is proved: the authenticator app's 6-digit code, a
 * 6-digit code sent by email (only with a mail transport), or one of the
 * single-use backup codes handed out at enrolment (`xxxxx-xxxxx`).
 */
type ChallengeMode = "totp" | "email" | "backup";

const SIX_DIGITS = /^\d{6}$/;

/**
 * What the 6-digit field keeps of typed or pasted text: digits only, at most
 * six. The input carries no `maxLength`, which would cut a pasted "123 456"
 * to "123 45" before this runs and lose the last digit.
 */
export function sanitizeSixDigitCode(raw: string): string {
  return raw.replace(/\D/g, "").slice(0, 6);
}

/**
 * Better-Auth's backup codes are ten letters and digits shown as
 * `xxxxx-xxxxx` and compared exactly. Accept what people paste or type
 * (spaces, no dash) and send the stored form; anything else goes through
 * unchanged and fails verification like any wrong code.
 */
export function normalizeBackupCode(raw: string): string {
  const compact = raw.replace(/\s+/g, "");
  const plain = compact.replace(/-/g, "");
  return /^[A-Za-z0-9]{10}$/.test(plain) ? `${plain.slice(0, 5)}-${plain.slice(5)}` : compact;
}

/** Whether the typed code is complete enough to submit in this mode. */
export function codeIsComplete(mode: ChallengeMode, code: string): boolean {
  if (mode === "backup") return /^[A-Za-z0-9]{5}-[A-Za-z0-9]{5}$/.test(normalizeBackupCode(code));
  return SIX_DIGITS.test(code.trim());
}

type ChallengeState = {
  mode: ChallengeMode;
  code: string;
  /** The code was rejected: shown under the field, which takes focus. */
  error: string | null;
  /** Rate limit, network or server failure: shown above the submit button. */
  formError: string | null;
};

const initialState: ChallengeState = {
  mode: "totp",
  code: "",
  error: null,
  formError: null,
};

/**
 * The action owns the factor draft from dispatch through settlement. The ref
 * excludes a second event before React commits, and the fence retires late
 * continuations when the step unmounts.
 */
export function useFactorAction() {
  const { begin } = useSubmissionFence();
  const active = useRef(false);
  const [pending, setPending] = useState<"verify" | "send" | "enable" | null>(null);

  const run = async (
    action: NonNullable<typeof pending>,
    perform: (isCurrent: () => boolean) => Promise<void>,
  ) => {
    if (active.current) return;
    active.current = true;
    const isCurrent = begin();
    setPending(action);
    try {
      await perform(isCurrent);
    } finally {
      active.current = false;
      if (isCurrent()) setPending(null);
    }
  };
  return { pending, isBusy: () => active.current, run };
}

/**
 * The sign-in 2FA step. One state object so a mode switch (authenticator,
 * email code, backup code) clears the code and the error in one render.
 * Errors sit under the code field and focus returns to it.
 */
export function TwoFactorChallenge({
  emailEnabled,
  onVerified,
  onCancel,
}: {
  emailEnabled: boolean;
  onVerified: () => void;
  onCancel: () => void;
}) {
  const { t } = useTranslation(["auth", "common"]);
  const [state, setState] = useState<ChallengeState>(initialState);
  const action = useFactorAction();
  const busy = action.pending !== null;
  const codeRef = useRef<HTMLInputElement | null>(null);
  // Set by a mode switch: the backup field is a different element, so focus
  // moves when it mounts (the ref callback below), not at the click.
  const focusNext = useRef(false);
  const attachCode = (el: HTMLInputElement | null) => {
    codeRef.current = el;
    if (el && focusNext.current) {
      focusNext.current = false;
      el.focus();
    }
  };
  const complete = codeIsComplete(state.mode, state.code);

  const switchMode = (mode: ChallengeMode) => {
    setState((s) => ({ ...s, mode, code: "", error: null, formError: null }));
    focusNext.current = true;
    codeRef.current?.focus();
  };

  const fail = (message: string) => {
    setState((s) => ({ ...s, error: message }));
    codeRef.current?.focus();
  };

  const verifyCode = async (isCurrent: () => boolean) => {
    setState((s) => ({ ...s, error: null, formError: null }));
    try {
      const result =
        state.mode === "backup"
          ? await authClient.twoFactor.verifyBackupCode({ code: normalizeBackupCode(state.code) })
          : state.mode === "email"
            ? await authClient.twoFactor.verifyOtp({ code: state.code.trim() })
            : await authClient.twoFactor.verifyTotp({ code: state.code.trim() });
      if (!isCurrent()) return;
      if (result.error) {
        if (isCodeRejection(result.error)) {
          fail(
            state.mode === "backup"
              ? t("auth:errors.invalidBackupCode")
              : state.mode === "email"
                ? t("auth:errors.invalidEmailCode")
                : t("auth:errors.invalidTotp"),
          );
        } else {
          const message = friendly(result.error);
          setState((s) => ({ ...s, formError: message }));
        }
        return;
      }
      onVerified();
    } catch (error) {
      if (isCurrent()) setState((s) => ({ ...s, formError: friendly(error) }));
    }
  };

  const sendEmailOtp = async (isCurrent: () => boolean) => {
    setState((s) => ({ ...s, formError: null }));
    const failed = (error?: unknown) => {
      if (!isCurrent()) return;
      const formError = isRateLimit(error) ? friendly(error) : t("auth:twoFactor.couldNotSendCode");
      setState((s) => ({ ...s, formError }));
    };
    try {
      // Delivery-aware preflight: Better-Auth's send-otp endpoint reports
      // success even when SMTP delivery fails, so verify the transport is
      // actually reachable before telling the user a code is on the way.
      const preflight = await orpc.auth.verifyEmailTransport.call();
      if (!isCurrent()) return;
      if (!preflight.ok) {
        failed();
        return;
      }
      const result = await authClient.twoFactor.sendOtp();
      if (!isCurrent()) return;
      if (result.error) {
        failed(result.error);
        return;
      }
      switchMode("email");
      toast.success(t("auth:twoFactor.codeSent"));
    } catch (error) {
      failed(error);
    }
  };

  const backup = state.mode === "backup";
  const description =
    state.mode === "email"
      ? t("auth:twoFactor.emailCodeDescription")
      : backup
        ? t("auth:twoFactor.backupCodeDescription")
        : t("auth:twoFactor.description");

  return (
    <AuthCard title={t("auth:twoFactor.title")} description={description}>
      <form
        noValidate
        className="space-y-4"
        data-challenge-mode={state.mode}
        onSubmit={(event) => {
          event.preventDefault();
          if (complete) void action.run("verify", verifyCode);
        }}
      >
        {backup ? (
          <InlineInputField
            // A different key per mode: the browser must not offer one-time-code
            // autofill or a numeric keyboard to the backup field.
            key="backup"
            id="backup-code"
            label={t("auth:fields.backupCode")}
            description={t("auth:twoFactor.backupCodeHint")}
            error={state.error}
            inputRef={attachCode}
            placeholder="xxxxx-xxxxx"
            value={state.code}
            readOnly={busy}
            onChange={(e) => {
              if (action.isBusy()) return;
              const code = e.target.value;
              setState((s) => ({ ...s, code, error: null, formError: null }));
            }}
            inputMode="text"
            autoComplete="off"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            maxLength={24}
            className="text-center font-mono text-lg tracking-wider"
          />
        ) : (
          <InlineInputField
            key="code"
            id="totp-code"
            label={t("auth:fields.verificationCode")}
            description={t(
              state.mode === "email"
                ? "auth:twoFactor.emailCodeHint"
                : "auth:twoFactor.totpCodeHint",
            )}
            error={state.error}
            inputRef={attachCode}
            placeholder="000000"
            value={state.code}
            readOnly={busy}
            // Digits only, and no `maxLength`: see `sanitizeSixDigitCode`.
            onChange={(e) => {
              if (action.isBusy()) return;
              const code = sanitizeSixDigitCode(e.target.value);
              setState((s) => ({ ...s, code, error: null, formError: null }));
            }}
            inputMode="numeric"
            pattern="[0-9]*"
            autoComplete="one-time-code"
            className="text-center text-lg tracking-widest"
          />
        )}
        <FormAlert message={state.formError} />
        <Button type="submit" className="min-h-[44px] w-full" disabled={!complete || busy}>
          {action.pending === "verify" ? t("auth:twoFactor.verifying") : t("auth:twoFactor.verify")}
        </Button>
      </form>
      {/* The other ways to prove the second factor stay one click away and
          out of the way of the code being typed. Once opened it stays open
          across mode switches (the reader owns it), so "Resend email code"
          is in reach after "Email me a code". */}
      <AdvancedDetails summary={t("auth:twoFactor.otherOptions")} data-other-options="">
        {state.mode !== "totp" ? (
          <Button
            variant="outline"
            className="min-h-[44px] w-full"
            disabled={busy}
            onClick={() => {
              if (!action.isBusy()) switchMode("totp");
            }}
          >
            {t("auth:twoFactor.useAuthenticator")}
          </Button>
        ) : null}
        {emailEnabled ? (
          <Button
            variant="outline"
            className="min-h-[44px] w-full"
            onClick={() => void action.run("send", sendEmailOtp)}
            disabled={busy}
          >
            {action.pending === "send"
              ? t("auth:twoFactor.sendingCode")
              : state.mode === "email"
                ? t("auth:twoFactor.resendEmailCode")
                : t("auth:twoFactor.emailMeCode")}
          </Button>
        ) : null}
        {!backup ? (
          <Button
            variant="outline"
            className="min-h-[44px] w-full"
            disabled={busy}
            onClick={() => {
              if (!action.isBusy()) switchMode("backup");
            }}
          >
            {t("auth:twoFactor.useBackupCode")}
          </Button>
        ) : null}
      </AdvancedDetails>
      {/* Cancel: back to the sign-in form with nothing carried over (the
          page unmounts this step, so no code, mode or error survives). */}
      <Button
        variant="ghost"
        className="min-h-[44px] w-full"
        disabled={busy}
        onClick={() => {
          if (!action.isBusy()) onCancel();
        }}
      >
        {t("common:actions.cancel")}
      </Button>
    </AuthCard>
  );
}
