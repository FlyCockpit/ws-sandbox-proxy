import { Link } from "@tanstack/react-router";
import { buttonVariants } from "@wssp/ui/components/button";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { APP_HOME } from "@/lib/app-home";

/** The frame every MCP sign-in and consent state shares. */
export const MCP_CARD_CLASS =
  "mx-auto my-6 flex w-[calc(100%-2rem)] min-w-0 max-w-xl flex-col gap-4 rounded-xl border p-4";

/**
 * A finished or unusable MCP authorization (invalid link, denied, refused):
 * a heading, what happened, and a way back into the app, in the same frame
 * as the live sign-in and consent steps.
 */
export function McpStateCard({
  lang,
  title,
  children,
}: {
  lang: string;
  title: string;
  /** The message, carrying its own `role` (alert or status). */
  children: ReactNode;
}) {
  const { t } = useTranslation("agents");
  return (
    <section className={MCP_CARD_CLASS} data-mcp-state="">
      <h1 className="text-xl font-semibold">{title}</h1>
      {children}
      <Link
        to={APP_HOME}
        params={{ lang }}
        className={buttonVariants({ variant: "outline", size: "touch" })}
      >
        {t("consent.backToApp")}
      </Link>
    </section>
  );
}
