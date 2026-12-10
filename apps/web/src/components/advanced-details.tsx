import { cn } from "@wssp/ui/lib/utils";
import { ChevronRightIcon } from "lucide-react";
import { type ComponentProps, type ReactNode, useState } from "react";
import { useTranslation } from "react-i18next";

/**
 * A closed-by-default disclosure for IDs, digests and other operator detail
 * that should stay reachable but out of the way. Native `<details>`, with a
 * 44px summary and an optional closed value preview.
 */
export function AdvancedDetails({
  children,
  summary,
  preview,
  defaultOpen,
  className,
  onToggle,
  ...props
}: {
  children: ReactNode;
  /** Defaults to "Advanced". */
  summary?: string;
  /** Short value preview shown while closed. */
  preview?: ReactNode;
  /**
   * Start expanded (e.g. reconnect instructions for an offline host). Read
   * once, at mount: a later change of this prop never opens or closes it.
   */
  defaultOpen?: boolean;
  className?: string;
} & Omit<ComponentProps<"details">, "open" | "children">) {
  const { t } = useTranslation("common");
  // Invariant: once rendered, the open state belongs to the reader. It is
  // seeded from `defaultOpen` at mount and afterwards changes only through the
  // element's own toggle (a click, or code setting `details.open`), so a data
  // refresh that flips `defaultOpen` cannot move the page under the pointer.
  const [open, setOpen] = useState(defaultOpen ?? false);
  return (
    <details
      data-advanced-details=""
      {...props}
      open={open}
      onToggle={(event) => {
        setOpen(event.currentTarget.open);
        onToggle?.(event);
      }}
      className={cn(
        "min-w-0 text-sm [&[open]>summary>[data-advanced-details-chevron]]:rotate-90 [&[open]>summary_[data-advanced-details-preview]]:hidden",
        className,
      )}
    >
      <summary className="flex min-h-11 cursor-pointer list-none items-center gap-2 font-medium text-muted-foreground [&::-webkit-details-marker]:hidden">
        <ChevronRightIcon
          aria-hidden="true"
          data-advanced-details-chevron=""
          className="size-4 shrink-0 transition-transform duration-150 motion-reduce:transition-none"
        />
        <span className="flex min-w-0 flex-1 flex-wrap items-baseline gap-x-2">
          <span>{summary ?? t("advanced.summary")}</span>
          {preview ? (
            <span
              data-advanced-details-preview=""
              className="min-w-0 truncate font-mono text-xs font-normal text-muted-foreground"
            >
              {preview}
            </span>
          ) : null}
        </span>
      </summary>
      <div className="flex min-w-0 flex-col gap-3 pb-2">{children}</div>
    </details>
  );
}
