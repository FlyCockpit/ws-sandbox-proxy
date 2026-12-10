import { Button } from "@wssp/ui/components/button";
import { useCopyToClipboard } from "@wssp/ui/hooks/use-copy-to-clipboard";
import { edgeAttributes, useScrollEdges } from "@wssp/ui/hooks/use-scroll-edges";
import { cn } from "@wssp/ui/lib/utils";
import { Check, Copy } from "lucide-react";
import * as React from "react";

type CodeSnippetProps = Omit<React.ComponentProps<"div">, "children"> & {
  /** The snippet — rendered in the `<pre>` and placed on the clipboard. */
  code: string;
  /**
   * Rendered instead of `code` (e.g. with invisible and direction controls
   * shown as visible tags); the clipboard still gets `code` exactly.
   */
  displayCode?: string;
  /**
   * aria-label for the copy button. The default is accessibility text (the
   * allowed hardcoded-string exception) — pass a translated string where the
   * call site has one.
   */
  copyLabel?: string;
  /** Fired after a successful copy — wire toasts at the call site. */
  onCopied?: () => void;
  /** Fired when both the async clipboard API and the fallback fail. */
  onCopyError?: () => void;
  /** Extra classes for the inner `<pre>` (e.g. `max-h-72 overflow-y-auto`). */
  preClassName?: string;
  /**
   * Accessible name for a `<pre>` that scrolls (`preClassName` bounds its
   * height): it becomes a focusable region, so the keyboard can scroll it.
   */
  preLabel?: string;
  /**
   * Wrap long lines instead of scrolling them (logs, tool output, a command
   * shown on a phone). Leave off where a visual line break would mislead.
   */
  wrap?: boolean;
};

/**
 * Multi-line copyable block (JSON, config, env block) with a copy button in
 * its own top-right column. The layout contract is baked in: a
 * `min-w-0 max-w-full` box (border and fill; restyle it with `className`)
 * holding a `<pre>` that scrolls itself horizontally and ends where the
 * button's column begins, so scrolled text never sits under the button. A
 * long line fades out at the edge that has more to scroll (`edge-fade-x`).
 * Safe inside `DialogContent` by default; never turns the page into a
 * horizontal scroller. Code text is `font-mono text-xs leading-5`, the same as
 * `CopyField` (docs/design/shell-rules.md).
 */
function CodeSnippet({
  code,
  displayCode,
  copyLabel = "Copy code",
  onCopied,
  onCopyError,
  className,
  preClassName,
  preLabel,
  wrap = false,
  ...props
}: CodeSnippetProps) {
  const { copied, copy } = useCopyToClipboard();
  const preRef = React.useRef<HTMLPreElement>(null);
  const shown = displayCode ?? code;
  const edges = useScrollEdges(preRef, shown);

  return (
    <div
      data-slot="code-snippet"
      className={cn("flex min-w-0 max-w-full items-start rounded-lg border bg-muted/50", className)}
      {...props}
    >
      <pre
        ref={preRef}
        data-slot="code-snippet-pre"
        {...edgeAttributes(edges)}
        {...(preLabel ? { role: "region", "aria-label": preLabel, tabIndex: 0 } : {})}
        className={cn(
          "min-w-0 flex-1 overflow-x-auto overscroll-x-contain edge-fade-x py-3 pl-3 font-mono text-xs leading-5",
          wrap && "whitespace-pre-wrap [overflow-wrap:anywhere]",
          preClassName,
        )}
      >
        {shown}
      </pre>
      <Button
        type="button"
        variant="ghost"
        size="icon-sm"
        className="min-h-[44px] min-w-[44px] shrink-0"
        aria-label={copyLabel}
        disabled={!code}
        onClick={async () => {
          if (await copy(code)) onCopied?.();
          else onCopyError?.();
        }}
      >
        {copied ? (
          <Check aria-hidden="true" className="size-4" />
        ) : (
          <Copy aria-hidden="true" className="size-4" />
        )}
      </Button>
    </div>
  );
}

export { CodeSnippet };
