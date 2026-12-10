import { balanceBidiControls } from "@wssp/ui/lib/bidi";
import type * as React from "react";

type BidiTextProps = Omit<React.ComponentProps<"bdi">, "children" | "dir"> & {
  /** The untrusted text (a resource name, slug, label). Rendered as text only. */
  children: string | null | undefined;
};

/**
 * Renders an untrusted value (a sandbox, host or login name, a slug, an owner
 * label) as its own bidi isolate: `<bdi dir="auto">` takes its direction from
 * its first strong character and cannot reorder the text around it, and the
 * value's own direction controls are balanced so a stray PDI cannot close the
 * isolate early. Inline, so the parent keeps alignment, wrapping and
 * truncation. Display only: copy, compare and submit the raw value.
 */
function BidiText({ children, className, ...props }: BidiTextProps) {
  if (children == null || children === "") return null;
  return (
    <bdi data-slot="bidi-text" dir="auto" className={className} {...props}>
      {balanceBidiControls(children)}
    </bdi>
  );
}

export { BidiText };
