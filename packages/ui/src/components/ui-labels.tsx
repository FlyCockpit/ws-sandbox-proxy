"use client";

import { createContext, type ReactNode, useContext, useMemo } from "react";

export type ToastLabels = {
  error: string;
  success: string;
  warning: string;
  info: string;
  message: string;
};

export const DEFAULT_TOAST_LABELS: ToastLabels = {
  error: "Error",
  success: "Success",
  warning: "Warning",
  info: "Info",
  message: "Notice",
};

type UiLabels = {
  close: string;
  toast: ToastLabels;
};

const UiLabelsContext = createContext<UiLabels>({
  close: "Close",
  toast: DEFAULT_TOAST_LABELS,
});

/** The consuming app supplies translations; this package stays i18n-free. */
export function UiLabelsProvider({
  labels,
  children,
}: {
  labels: { close: string; toast?: Partial<ToastLabels> };
  children: ReactNode;
}) {
  const { close, toast } = labels;
  const error = toast?.error ?? DEFAULT_TOAST_LABELS.error;
  const success = toast?.success ?? DEFAULT_TOAST_LABELS.success;
  const warning = toast?.warning ?? DEFAULT_TOAST_LABELS.warning;
  const info = toast?.info ?? DEFAULT_TOAST_LABELS.info;
  const message = toast?.message ?? DEFAULT_TOAST_LABELS.message;
  const resolved = useMemo<UiLabels>(
    () => ({
      close,
      toast: { error, success, warning, info, message },
    }),
    [close, error, success, warning, info, message],
  );
  return <UiLabelsContext value={resolved}>{children}</UiLabelsContext>;
}

export function useUiLabels() {
  return useContext(UiLabelsContext);
}
