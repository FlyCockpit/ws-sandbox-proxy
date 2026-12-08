import { createFileRoute } from "@tanstack/react-router";
import { CliPage } from "@/components/settings/cli-page";

export const Route = createFileRoute("/$lang/_app/_auth/settings/cli")({
  staticData: { pendingShape: "list" },
  component: CliRoute,
});
function CliRoute() {
  const { lang } = Route.useParams();
  return <CliPage lang={lang} />;
}
