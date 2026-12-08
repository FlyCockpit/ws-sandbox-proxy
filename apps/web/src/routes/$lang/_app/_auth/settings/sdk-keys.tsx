import { createFileRoute, Link } from "@tanstack/react-router";

import { useTranslation } from "react-i18next";
import { SdkKeysPage } from "@/components/credentials/sdk-keys-page";

export const Route = createFileRoute("/$lang/_app/_auth/settings/sdk-keys")({
  staticData: { pendingShape: "list" },
  component: SdkKeysRoute,
});

function SdkKeysRoute() {
  const { lang } = Route.useParams();
  const { t } = useTranslation("sdkKeys");
  return (
    <div className="flex min-w-0 flex-col gap-4">
      <p className="text-sm text-muted-foreground">
        {t("cliHint")}{" "}
        <Link
          className="inline-flex min-h-11 items-center underline"
          to="/$lang/settings/cli"
          params={{ lang }}
        >
          {t("cliHintLink")}
        </Link>
        .
      </p>
      <SdkKeysPage lang={lang} />
    </div>
  );
}
