import { useTranslation } from "react-i18next";

import { OneTimeSecretPanel } from "@/components/credentials/credential-parts";
import { LazyQRCode } from "@/components/lazy-qr-code";

function secretFromTotpURI(totpURI: string) {
  if (!URL.canParse(totpURI)) return "";
  return new URL(totpURI).searchParams.get("secret") || "";
}

export function TwoFactorSetupDetails({
  totpURI,
  backupCodes,
  qrPrompt,
  manualPrompt,
  backupCodesLabel,
}: {
  totpURI: string;
  backupCodes: string[];
  qrPrompt: string;
  manualPrompt: string;
  backupCodesLabel: string;
}) {
  const { t } = useTranslation("auth");
  const secret = secretFromTotpURI(totpURI);

  return (
    <>
      {totpURI && URL.canParse(totpURI) ? (
        <div className="space-y-2">
          <p className="text-sm text-muted-foreground">{qrPrompt}</p>
          <div className="flex justify-center rounded bg-white p-4">
            <LazyQRCode value={totpURI} size={180} />
          </div>
        </div>
      ) : null}
      {secret ? (
        <OneTimeSecretPanel
          secret={secret}
          label={manualPrompt}
          copyLabel={t("twoFactor.copySecretAriaLabel")}
          showLabel={t("twoFactor.showSetupKey")}
          hideLabel={t("twoFactor.hideSetupKey")}
        />
      ) : null}

      {backupCodes.length > 0 ? (
        <OneTimeSecretPanel
          secret={backupCodes.join("\n")}
          label={backupCodesLabel}
          copyLabel={t("twoFactor.copyBackupCodesAriaLabel")}
          showLabel={t("twoFactor.showBackupCodes")}
          hideLabel={t("twoFactor.hideBackupCodes")}
        />
      ) : null}
    </>
  );
}
