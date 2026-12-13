import { createFileRoute } from "@tanstack/react-router";
import { z } from "zod";

import { SandboxDetailPage } from "@/components/sandboxes/sandbox-detail-page";
import { SANDBOX_SECTIONS, type SandboxSection } from "@/components/sandboxes/sandbox-summary";

export const Route = createFileRoute("/$lang/_app/_auth/dashboard/sandboxes/$sandboxId")({
  staticData: { pendingShape: "detail" },
  validateSearch: (search: Record<string, unknown>): { tab?: SandboxSection } => {
    const { data: tab } = z.enum(SANDBOX_SECTIONS).safeParse(search.tab);
    return tab && tab !== "overview" ? { tab } : {};
  },
  component: SandboxDetailRoute,
});

function SandboxDetailRoute() {
  const { lang, sandboxId } = Route.useParams();
  const { tab } = Route.useSearch();
  const navigate = Route.useNavigate();
  return (
    <SandboxDetailPage
      lang={lang}
      sandboxId={sandboxId}
      tab={tab}
      onTabChange={(next) =>
        void navigate({
          search: next === "overview" ? {} : { tab: next },
          replace: true,
          resetScroll: false,
        })
      }
    />
  );
}
