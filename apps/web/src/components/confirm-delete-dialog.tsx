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
import { CopyField } from "@wssp/ui/components/copy-field";
import { Input } from "@wssp/ui/components/input";
import { Label } from "@wssp/ui/components/label";
import type * as React from "react";
import { useId, useState } from "react";
import { useTranslation } from "react-i18next";
import { confirmedToken } from "@/lib/confirm-token";

type ConfirmDeleteDialogProps = {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description: React.ReactNode;
  /** Verbatim string the admin must type to enable the destructive action. */
  confirmToken: string;
  /** Label rendered above the typed input, e.g. "Type the user's email to confirm". */
  typePrompt: string;
  /**
   * aria-label for a copy-to-clipboard field showing the token (i18n owns
   * this string). Omit it to show no copy field: then `typePrompt` must name
   * the token itself ("Type quiet-otter to confirm"), since copying a name
   * the user is asked to type defeats the confirmation.
   */
  copyAriaLabel?: string;
  /**
   * No placeholder by default: the token as placeholder makes the empty
   * field look already filled in (design review #21).
   */
  placeholder?: string;
  inputMode?: React.HTMLAttributes<HTMLInputElement>["inputMode"];
  /** Defaults to t("common:actions.delete"). */
  confirmLabel?: string;
  /** Defaults to t("common:actions.deleting"). */
  pendingLabel?: string;
  isPending?: boolean;
  /** Extra disable signal OR'd with the built-in checks (e.g. count === 0 for bulk). */
  disabled?: boolean;
  /**
   * A refusal to show inside the dialog (translated), e.g. "still in use".
   * The caller keeps the dialog open and clears it on the next attempt.
   */
  error?: React.ReactNode;
  /**
   * Called with the operator's *typed* value (guaranteed === confirmToken,
   * since the action is disabled until they match). Pass it through to the
   * server so the confirmation reflects deliberate keystrokes rather than a
   * value the client copied back from its own fetched state.
   */
  onConfirm: (confirmValue: string) => void;
};

export function ConfirmDeleteDialog({
  open,
  onOpenChange,
  title,
  description,
  confirmToken,
  typePrompt,
  copyAriaLabel,
  placeholder,
  inputMode,
  confirmLabel,
  pendingLabel,
  isPending = false,
  disabled = false,
  error,
  onConfirm,
}: ConfirmDeleteDialogProps) {
  const [confirm, setConfirm] = useState("");
  // Invariant: the typed token only ever confirms ONE attempt. It is cleared
  // whenever the dialog opens or closes, however `open` changed (a caller
  // closing it after a refusal included), and as soon as it is submitted; the
  // field is locked while that attempt is pending. So a refused or reopened
  // dialog never starts with confirm already enabled.
  // A dialog reused for another target (a new token) starts over too.
  const [seen, setSeen] = useState({ open, confirmToken });
  if (seen.open !== open || seen.confirmToken !== confirmToken) {
    setSeen({ open, confirmToken });
    setConfirm("");
  }
  const inputId = useId();
  const errorId = useId();
  const { t } = useTranslation("common");

  // The shared type-to-confirm rule (lib/confirm-token.ts): exact, except for
  // the display isolate marks a copy from the prompt carries; what is
  // submitted is the raw token.
  const confirmed = confirmedToken(confirm, confirmToken);
  const matches = confirmed !== null;
  const actionDisabled = !matches || isPending || disabled;

  return (
    <AlertDialog
      open={open}
      // Not dismissible while the attempt is pending: its answer (success or
      // refusal) must land in the dialog that made it.
      onOpenChange={(next) => {
        if (next || !isPending) onOpenChange(next);
      }}
    >
      {/*
        Confirm-delete dialogs carry a typed token + two touch-sized actions.
        The default alert max-width (xs/sm) is too narrow for the footer on
        small screens, so override both base and data-[size=…] variants.
      */}
      <AlertDialogContent className="[&_input]:min-h-11 max-w-[calc(100%-2rem)]! sm:max-w-md! data-[size=default]:max-w-[calc(100%-2rem)]! data-[size=default]:sm:max-w-md! data-[size=sm]:max-w-[calc(100%-2rem)]!">
        <AlertDialogHeader>
          <AlertDialogTitle className="[overflow-wrap:anywhere]">{title}</AlertDialogTitle>
          <AlertDialogDescription>{description}</AlertDialogDescription>
        </AlertDialogHeader>
        <div className="min-w-0 space-y-2">
          <Label htmlFor={inputId}>{typePrompt}</Label>
          {/* Long names wrap instead of scrolling out of sight. */}
          {copyAriaLabel ? (
            <CopyField
              value={confirmToken}
              copyLabel={copyAriaLabel}
              data-confirm-token=""
              className="items-start [&_[data-slot=copy-field-value]]:whitespace-pre-wrap [&_[data-slot=copy-field-value]]:[overflow-wrap:anywhere]"
            />
          ) : null}
          <Input
            id={inputId}
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
            disabled={isPending}
            placeholder={placeholder}
            spellCheck={false}
            autoCapitalize="none"
            autoComplete="off"
            inputMode={inputMode}
            // Names may be right-to-left.
            dir="auto"
            aria-describedby={error ? errorId : undefined}
          />
        </div>
        {error ? (
          <p id={errorId} role="alert" className="min-w-0 text-sm text-destructive">
            {error}
          </p>
        ) : null}
        <AlertDialogFooter className="sm:flex-wrap">
          <AlertDialogCancel className="min-h-[44px] w-full sm:w-auto" disabled={isPending}>
            {t("actions.cancel")}
          </AlertDialogCancel>
          <AlertDialogAction
            variant="destructive"
            className="min-h-[44px] w-full sm:w-auto"
            disabled={actionDisabled}
            onClick={() => {
              if (confirmed === null) return;
              setConfirm("");
              onConfirm(confirmed);
            }}
          >
            {isPending
              ? (pendingLabel ?? t("actions.deleting"))
              : (confirmLabel ?? t("actions.delete"))}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
