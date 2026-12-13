import { createFileRoute } from "@tanstack/react-router";
import { z } from "zod";
import {
  HOST_SECTIONS,
  HostDetailPage,
  type HostSection,
} from "@/components/hosts/host-detail-page";
export const Route = createFileRoute("/$lang/_app/_auth/settings/hosts/$hostId")({
  staticData: { pendingShape: "detail" },
  validateSearch: (search: Record<string, unknown>): { tab?: HostSection } => {
    const { data: tab } = z.enum(HOST_SECTIONS).safeParse(search.tab);
    return tab && tab !== "overview" ? { tab } : {};
  },
  component: HostRoute,
});
function HostRoute() {
  const { lang, hostId } = Route.useParams();
  const { tab } = Route.useSearch();
  const navigate = Route.useNavigate();
  return (
    <HostDetailPage
      hostId={hostId}
      lang={lang}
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
