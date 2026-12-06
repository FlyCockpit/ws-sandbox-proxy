import { UiLabelsProvider } from "@wssp/ui/components/ui-labels";
import { type ReactNode, useMemo } from "react";
import { useTranslation } from "react-i18next";

/** Supplies translated UI labels (close button and toast status titles) to `@wssp/ui`. */
export function UiLabelsBridge({ children }: { children: ReactNode }) {
  const { t } = useTranslation("common");
  const close = t("actions.close");
  const toastError = t("toast.error");
  const toastSuccess = t("toast.success");
  const toastWarning = t("toast.warning");
  const toastInfo = t("toast.info");
  const toastMessage = t("toast.message");
  const labels = useMemo(
    () => ({
      close,
      toast: {
        error: toastError,
        success: toastSuccess,
        warning: toastWarning,
        info: toastInfo,
        message: toastMessage,
      },
    }),
    [close, toastError, toastSuccess, toastWarning, toastInfo, toastMessage],
  );
  return <UiLabelsProvider labels={labels}>{children}</UiLabelsProvider>;
}
