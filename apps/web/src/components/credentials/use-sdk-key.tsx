import { env } from "@wssp/env/web";
import { CodeSnippet } from "@wssp/ui/components/code-snippet";
import { CopyField } from "@wssp/ui/components/copy-field";
import { AdvancedSection } from "@wssp/ui/components/form-page";
import { useTranslation } from "react-i18next";
import { docsUrl } from "@/lib/docs-links";
import { hostCommands } from "@/lib/host-status";

/** The `/v1` base URL of this server, derived the same way as the MCP URL. */
function sdkApiBaseUrl(serverUrl: string): string {
  return new URL("/v1", serverUrl).href;
}

/**
 * The snippets of the "How to use an SDK key" block. The key itself is never in them:
 * they read it from `WSSP_SDK_KEY` / `WSSP_API_KEY`, so copying a snippet
 * never copies the secret.
 */
function sdkKeySnippets(serverUrl: string) {
  const origin = new URL(serverUrl).origin;
  return {
    apiUrl: sdkApiBaseUrl(serverUrl),
    curl: `curl -fsS -H "Authorization: Bearer $WSSP_SDK_KEY" ${new URL("/v1/key", origin).href}`,
    // The SDK takes the server origin and adds /v1 itself (packages/sdk/README.md).
    sdk: [
      'import { createWsspClient } from "@wssp/sdk";',
      "",
      `const wssp = createWsspClient({ baseUrl: "${origin}", apiKey: process.env.WSSP_SDK_KEY ?? "" });`,
      "const key = await wssp.key.get();",
      "console.log(key.name, key.scopes);",
    ].join("\n"),
    cliInstall: hostCommands(origin).install,
    cliUse: [
      `export WSSP_SERVER=${origin}`,
      "export WSSP_API_KEY=$WSSP_SDK_KEY",
      "wssp sandbox list",
    ].join("\n"),
    cliLogin: `wssp login --server ${origin}`,
  };
}

/** A link into the guide. */
function GuideLink({ page, label }: { page: "sdkKeys" | "cli"; label: string }) {
  return (
    <a
      href={docsUrl(env.VITE_DOCS_URL, page)}
      target="_blank"
      rel="noreferrer"
      data-docs-link={page}
      className="inline-flex min-h-11 items-center font-medium underline underline-offset-4"
    >
      {label}
    </a>
  );
}

/**
 * "How to use an SDK key": the API base URL, a curl check, the TypeScript SDK
 * and the `wssp` CLI, with links into the guide. Reference material, so it is
 * a collapsed section with a one-line summary; it starts open under a newly
 * created key and while the account has no key yet.
 */
export function UseSdkKey({ defaultOpen = false }: { defaultOpen?: boolean }) {
  const { t } = useTranslation("sdkKeys");
  const snippets = sdkKeySnippets(env.VITE_SERVER_URL);
  return (
    <AdvancedSection
      data-use-sdk-key=""
      title={t("useKey.title")}
      summary={t("useKey.summary")}
      defaultOpen={defaultOpen}
      gridClassName="lg:grid-cols-1"
    >
      <div className="flex min-w-0 flex-col gap-3">
        <p className="text-sm text-muted-foreground">{t("useKey.description")}</p>
        <p className="text-sm font-medium">{t("useKey.apiUrl")}</p>
        <CopyField value={snippets.apiUrl} copyLabel={t("useKey.copyApiUrl")} />
        <p className="text-sm">{t("useKey.curl")}</p>
        <CodeSnippet code={snippets.curl} copyLabel={t("useKey.copyCurl")} wrap />
        <p className="text-sm">{t("useKey.sdk")}</p>
        <CodeSnippet code={snippets.sdk} copyLabel={t("useKey.copySdk")} wrap />
        <GuideLink page="sdkKeys" label={t("useKey.sdkDocs")} />
        <p className="text-sm">{t("useKey.cli")}</p>
        <CodeSnippet code={snippets.cliInstall} copyLabel={t("useKey.copyCliInstall")} wrap />
        <CodeSnippet code={snippets.cliUse} copyLabel={t("useKey.copyCliUse")} wrap />
        <p className="text-sm text-muted-foreground">{t("useKey.cliLogin")}</p>
        <CodeSnippet code={snippets.cliLogin} copyLabel={t("useKey.copyCliLogin")} wrap />
        <GuideLink page="cli" label={t("useKey.cliDocs")} />
      </div>
    </AdvancedSection>
  );
}
