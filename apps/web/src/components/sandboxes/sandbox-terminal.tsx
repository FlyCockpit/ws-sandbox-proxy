import type { Ref } from "react";
import { useTranslation } from "react-i18next";
import { TerminalPanel, type TerminalPanelHandle } from "@/components/terminal-panel";
import type { PhotoTarget } from "@/components/terminal-utilities";
import { useSensitiveAccessUnavailable } from "@/hooks/use-sensitive-access-unavailable";

type SandboxTerminalProps = {
  ref?: Ref<TerminalPanelHandle>;
  sandboxId: string;
  /** The picker's label on phones (the sandbox's name). */
  name?: string;
  lang: string;
  available: boolean;
  /** The login page's "Type it for me" text. */
  typeCommand?: string;
  /** Where Utilities › Photo uploads (sandboxes whose files may be written). */
  photo?: PhotoTarget;
};
/** Thin creator-only guest wrapper. Loading xterm still requires explicit attach. */
export function SandboxTerminal(props: SandboxTerminalProps) {
  const unavailable = useSensitiveAccessUnavailable();
  const { t } = useTranslation("sandboxes");
  return unavailable ? (
    <p role="status" data-sensitive-unavailable="" className="text-sm text-muted-foreground">
      {t("sandboxes:sensitiveAccessUnavailable")}
    </p>
  ) : (
    <TerminalPanel {...props} />
  );
}
