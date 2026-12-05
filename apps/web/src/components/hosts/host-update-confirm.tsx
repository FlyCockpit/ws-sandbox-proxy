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
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";

export function HostUpdateConfirm({
  open,
  onOpenChange,
  title,
  description,
  action,
  disabled,
  pending,
  onConfirm,
  children,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description: string;
  action: string;
  disabled: boolean;
  pending: boolean;
  onConfirm: () => void;
  children?: ReactNode;
}) {
  const { t } = useTranslation("common");
  return (
    <AlertDialog open={open} onOpenChange={(next) => !pending && onOpenChange(next)}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle className="break-words">{title}</AlertDialogTitle>
          <AlertDialogDescription>{description}</AlertDialogDescription>
        </AlertDialogHeader>
        {children}
        <AlertDialogFooter>
          <AlertDialogCancel size="touch" disabled={pending}>
            {t("actions.cancel")}
          </AlertDialogCancel>
          <AlertDialogAction size="touch" disabled={disabled || pending} onClick={onConfirm}>
            {pending ? t("actions.saving") : action}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
