import { Badge } from "@wssp/ui/components/badge";
import { useTranslation } from "react-i18next";
import type { HostUpdateView } from "@/lib/host-update";
import type { HostItem } from "./host-row";

export function HostUpdateBadges({
  host,
  view,
}: {
  host: Pick<HostItem, "update" | "updateOnly">;
  view?: HostUpdateView;
}) {
  const { t } = useTranslation("hosts");
  const updating = !!host.update?.activePhase || !!view?.active;
  const badge = view ? view.badge : host.update?.badge;

  return (
    <>
      {host.updateOnly ? (
        <Badge variant="outline" title={t("update.updateOnly")}>
          {t("update.badge.needsUpdate")}
        </Badge>
      ) : null}
      {updating ? (
        <Badge variant="outline">{t("update.badge.updating")}</Badge>
      ) : badge ? (
        <Badge variant="outline">{t(`update.badge.${badge}`)}</Badge>
      ) : null}
    </>
  );
}
