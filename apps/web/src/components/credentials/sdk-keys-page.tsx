import { useForm, useStore } from "@tanstack/react-form";
import {
  type InfiniteData,
  type UseInfiniteQueryResult,
  useInfiniteQuery,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { isKnownServiceScope } from "@wssp/api/lib/service-scopes";
import type { AppRouterClient } from "@wssp/api/routers/index";
import type { AgentTokenExpiryPolicy } from "@wssp/config/agent-token-limits";
import { Badge } from "@wssp/ui/components/badge";
import { BidiText } from "@wssp/ui/components/bidi-text";
import { Button } from "@wssp/ui/components/button";
import { Checkbox } from "@wssp/ui/components/checkbox";
import { AdvancedSection, FormSection } from "@wssp/ui/components/form-page";
import { RadioGroup, RadioGroupItem } from "@wssp/ui/components/radio-group";
import { SelectItem } from "@wssp/ui/components/select";
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@wssp/ui/components/sheet";
import { TextField } from "@wssp/ui/components/text-field";
import { FIRST_INVALID_SELECTOR, focusFirstInvalidField } from "@wssp/ui/lib/focus-first-invalid";
import type { TFunction } from "i18next";
import { ChevronRight, Plus } from "lucide-react";
import { type ReactNode, useId, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { useTranslation } from "react-i18next";
import { z } from "zod";
import { ConfirmDeleteDialog } from "@/components/confirm-delete-dialog";
import {
  CredentialDates,
  ExpirySelect,
  OneTimeSecretPanel,
  OrphanedCredentialsAlert,
  SecretLeaveGuard,
  useRevoke,
} from "@/components/credentials/credential-parts";
import { DASHBOARD_PAGE_LIMIT } from "@/components/dashboard/resource-list";
import { EmptyState } from "@/components/empty-state";
import { FormSelect } from "@/components/form-select";
import { InlineRetry } from "@/components/inline-retry";
import { LoadMore } from "@/components/load-more";
import { PageHeader } from "@/components/page-shell";
import { QueryBoundary } from "@/components/query-boundary";
import { ResourceIdentity } from "@/components/resource-identity";
import { SegmentedControl } from "@/components/segmented-control";
import { SettingsBackLink } from "@/components/settings/settings-back-link";
import { SkeletonList } from "@/components/skeleton-list";
import { type OneTimeSecret, useOneTimeSecret } from "@/hooks/use-one-time-secret";
import { useTwoFactorRedirect, useTwoFactorRedirectOnError } from "@/hooks/use-two-factor-redirect";
import { isolateDisplayText } from "@/i18n/interpolation";
import { translateText } from "@/i18n/translate-text";
import { agentTokenExpiry, agentTokenExpiryPresets } from "@/lib/agent-token-expiry";
import {
  type AccessChoice,
  accessChoiceFor,
  CREDENTIAL_NAME_MAX,
  type CredentialProblem,
  credentialProblem,
  credentialsUseRevealsValues,
  DESCRIBED_SCOPE_GROUPS,
  draftProblemField,
  neverPreselected,
  offeredScopeGroups,
  presetScopes,
  type ResourceMode,
  SCOPE_PRESETS,
  type SdkKeyDraft,
  type ServiceScope,
  scopeKey,
  sdkKeyDraftProblems,
  sdkKeyMintInput,
  selectableHosts,
  selectableTemplates,
  unusableScopes,
} from "@/lib/credential-rules";
import { displayTextError } from "@/lib/display-text";
import { retryQueryAfterFailure } from "@/lib/document-identity";
import { toMs } from "@/lib/host-status";
import { isQueryAccessError } from "@/lib/query-access-error";
import { orpc } from "@/utils/orpc";
import { AgentTokenExpirySelect } from "./agent-token-expiry-select";
import { UseSdkKey } from "./use-sdk-key";

/**
 * SDK keys (C45): owner-scoped `wssp_sdk_` keys for the /v1 API, with scopes,
 * optional host/template allowlists and expiry. The raw key is shown once from
 * transient component state (useOneTimeSecret); the list carries metadata and
 * the lookup prefix only. The browser refuses scope sets where a scope grants
 * nothing and allowlists naming anything but the owner's selectable hosts and
 * their active templates; the server re-checks ownership and scopes.
 */

/**
 * The create form's allowlist pickers page hosts and templates with Load more,
 * the same cursor paging as the lists (the procedure maximum per page).
 */
const PICKER_LIMIT = 100;
const pickerPages = {
  initialPageParam: undefined as string | undefined,
  getNextPageParam: (lastPage: { nextCursor: string | null }) => lastPage.nextCursor ?? undefined,
};

type KeyPage = Awaited<ReturnType<AppRouterClient["sdkKeys"]["list"]>>;
type KeyItem = KeyPage["items"][number];
type LoginPage = Awaited<ReturnType<AppRouterClient["logins"]["listLogins"]>>;
type ListFilter = "active" | "all";

export function SdkKeysPage({
  lang,
  agent = false,
  agentDetails,
}: {
  lang: string;
  agent?: boolean;
  agentDetails?: (showSetup: boolean) => ReactNode;
}) {
  const api = agent ? orpc.agentTokens : orpc.sdkKeys;
  const ns = agent ? "agents" : "sdkKeys";
  const { t, i18n } = useTranslation(["sdkKeys", "agents", "credentials", "dashboard", "common"]);
  const [filter, setFilter] = useState<ListFilter>("active");
  const includeRevoked = filter === "all";
  const keys = useInfiniteQuery({
    ...api.list.infiniteOptions({
      input: (cursor: string | undefined) => ({
        limit: DASHBOARD_PAGE_LIMIT,
        cursor,
        includeRevoked,
      }),
      initialPageParam: undefined as string | undefined,
      getNextPageParam: (lastPage: { nextCursor: string | null }) =>
        lastPage.nextCursor ?? undefined,
    }),
    meta: { skipGlobalErrorToast: true },
  });
  const [minting, setMinting] = useState(false);
  // Page-level, not dialog-level: the minted key is shown inline and stays
  // until the owner dismisses it (M7-S4).
  const queryClient = useQueryClient();
  const oneTime = useOneTimeSecret<{ id: string }>({
    scope: agent ? "agentToken" : "sdkKey",
    revoke: (id) =>
      api.revoke
        .call({ id })
        .finally(() => void queryClient.invalidateQueries({ queryKey: api.list.key() })),
  });
  const now = Date.now();
  const rows = keys.data?.pages.flatMap((page) => page.items);
  // An empty active list may still hide revoked keys: one bounded probe tells
  // "nothing yet" from "nothing active".
  const revokedProbe = useQuery({
    ...api.list.queryOptions({ input: { limit: 1, includeRevoked: true } }),
    enabled: !includeRevoked && rows?.length === 0,
    meta: { skipGlobalErrorToast: true },
  });
  useTwoFactorRedirectOnError(lang, [keys.error, revokedProbe.error]);
  const revealed = oneTime.revealed;
  const firstUse =
    keys.isSuccess &&
    rows?.length === 0 &&
    (includeRevoked || (revokedProbe.isSuccess && revokedProbe.data.items.length === 0));
  const emptyState = (hasRevoked: boolean) => (
    <EmptyState
      className="rounded-xl border px-4"
      title={t(hasRevoked ? `${ns}:emptyActive.title` : `${ns}:empty.title`)}
      description={t(hasRevoked ? `${ns}:emptyActive.description` : `${ns}:empty.description`)}
      action={
        hasRevoked ? (
          <Button
            type="button"
            variant="outline"
            size="touch"
            className="mt-2"
            onClick={() => setFilter("all")}
          >
            {t("credentials:filter.showRevoked")}
          </Button>
        ) : (
          <Button
            type="button"
            size="touch"
            className="mt-2"
            disabled={revealed != null}
            onClick={() => setMinting(true)}
          >
            <Plus aria-hidden="true" />
            {t(`${ns}:mint.action`)}
          </Button>
        )
      }
    />
  );

  return (
    <div className="flex min-w-0 flex-col gap-6">
      <PageHeader
        back={<SettingsBackLink lang={lang} />}
        title={t(`${ns}:title`)}
        description={t(`${ns}:description`)}
        actions={
          <Button
            type="button"
            size="touch"
            disabled={revealed != null}
            onClick={() => setMinting(true)}
          >
            <Plus aria-hidden="true" />
            {t(`${ns}:mint.action`)}
          </Button>
        }
      />
      {agent ? null : (
        <p className="text-sm text-muted-foreground" data-cli-hint="">
          {t("sdkKeys:cliHint")}{" "}
          <Link
            className="inline-flex min-h-11 items-center underline"
            to="/$lang/settings/cli"
            params={{ lang }}
          >
            {t("sdkKeys:cliHintLink")}
          </Link>
          .
        </p>
      )}
      <SecretLeaveGuard active={revealed != null} />
      {revealed ? (
        <>
          <OneTimeSecretPanel
            secret={revealed.secret}
            label={t(`${ns}:mint.secretLabel`)}
            onDone={oneTime.clear}
          >
            <p className="text-sm text-muted-foreground">{t(`${ns}:mint.usageHint`)}</p>
          </OneTimeSecretPanel>
          {agent ? null : <UseSdkKey defaultOpen />}
        </>
      ) : null}
      <OrphanedCredentialsAlert orphans={oneTime.orphans} onRetry={oneTime.retryOrphan} />
      <SegmentedControl
        value={filter}
        onChange={setFilter}
        ariaLabel={t("credentials:filter.label")}
        items={[
          { value: "active", label: t("credentials:filter.active") },
          { value: "all", label: t("credentials:filter.all") },
        ]}
      />
      <QueryBoundary
        query={{
          data: rows,
          isPending: keys.isPending,
          isError: keys.isError,
          fetchStatus: keys.fetchStatus,
          error: keys.error,
          refetch: keys.refetch,
        }}
        skeleton={<SkeletonList layout="resource" count={3} className="rounded-xl border" />}
        errorMessage={t("dashboard:list.loadFailed")}
        isEmpty={(items) => items.length === 0}
        empty={
          includeRevoked ? (
            emptyState(false)
          ) : (
            <QueryBoundary
              query={revokedProbe}
              skeleton={<SkeletonList layout="resource" count={1} className="rounded-xl border" />}
              errorMessage={t("dashboard:list.loadFailed")}
            >
              {(result) => emptyState(result.items.length > 0)}
            </QueryBoundary>
          )
        }
      >
        {(items) => (
          <>
            <ul aria-label={t(`${ns}:title`)} className="flex min-w-0 flex-col gap-3">
              {items.map((key) => (
                <SdkKeyRow
                  agent={agent}
                  key={key.id}
                  sdkKey={key}
                  now={now}
                  lang={lang}
                  locale={i18n.language}
                />
              ))}
            </ul>
            <LoadMore
              hasNextPage={keys.hasNextPage}
              isFetchingNextPage={keys.isFetchingNextPage}
              onLoadMore={() => void keys.fetchNextPage()}
            />
          </>
        )}
      </QueryBoundary>
      {agent && agentDetails?.(revealed != null || firstUse)}
      {/* Reference material: open while there is no key yet, folded once there is one. */}
      {agent || revealed ? null : <UseSdkKey defaultOpen={firstUse} />}
      {minting ? (
        <CredentialGrantEditor
          mode={agent ? "agent" : "sdk"}
          lang={lang}
          oneTime={oneTime}
          onClose={() => setMinting(false)}
        />
      ) : null}
    </div>
  );
}

function SdkKeyRow({
  sdkKey,
  agent = false,
  now,
  lang,
  locale,
}: {
  sdkKey: KeyItem;
  agent?: boolean;
  now: number;
  lang: string;
  locale: string;
}) {
  const { t } = useTranslation(["sdkKeys", "agents", "credentials"]);
  const api = agent ? orpc.agentTokens : orpc.sdkKeys;
  const revoke = useRevoke(
    lang,
    (id) => api.revoke.call({ id }),
    t(agent ? "agents:revoke.done" : "sdkKeys:revoke.done"),
    (client) => void client.invalidateQueries({ queryKey: api.list.key() }),
  );
  const expires = toMs(sdkKey.expiresAt);
  const expired = expires != null && expires <= now;
  const revoked = sdkKey.revokedAt != null;
  const blockedByPolicy = agent && !revoked && sdkKey.blockedByPolicy === true;
  // A scope this page does not know never folds into a preset name.
  const knownScopes = sdkKey.scopes.filter(isKnownServiceScope);
  const access =
    knownScopes.length === sdkKey.scopes.length ? accessChoiceFor(knownScopes) : "custom";
  const revokeAction = t(agent ? "agents:revoke.action" : "sdkKeys:revoke.action");
  const scopeChips = (
    <ul aria-label={t("sdkKeys:list.scopes")} className="flex min-w-0 flex-wrap gap-1.5">
      {sdkKey.scopes.map((scope) => (
        <li
          key={scope}
          data-scope={scope}
          title={scope}
          className="inline-flex items-center rounded-sm border px-2 py-0.5 text-xs"
        >
          {t(`sdkKeys:scopeTitle.${scope.replace(":", ".")}`)}
        </li>
      ))}
    </ul>
  );
  return (
    <li
      data-credential-id={sdkKey.id}
      data-expired={expired ? "true" : undefined}
      data-revoked={revoked ? "true" : undefined}
      data-blocked-by-policy={blockedByPolicy ? "true" : undefined}
      className="flex min-w-0 flex-col gap-3 rounded-xl border bg-card p-4 text-card-foreground"
    >
      <div className="flex min-w-0 flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 flex-1">
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <p className="min-w-0 text-sm font-medium [overflow-wrap:anywhere]">
              <BidiText>{sdkKey.name}</BidiText>
            </p>
            {sdkKey.origin === "CLI_LOGIN" ? (
              <Badge data-origin={sdkKey.origin} className="shrink-0">
                {t("sdkKeys:list.cliLogin")}
              </Badge>
            ) : null}
            {revoked ? (
              <Badge variant="outline" data-revoked-badge="" className="shrink-0">
                {t(agent ? "agents:revoke.badge" : "sdkKeys:list.revoked")}
              </Badge>
            ) : null}
          </div>
          <p className="truncate font-mono text-xs text-muted-foreground">
            {t("credentials:prefix", { prefix: sdkKey.lookupPrefix })}
          </p>
        </div>
        {revoked ? null : (
          <Button
            type="button"
            variant="destructive"
            size="touch"
            aria-label={t("credentials:revoke.fullActionNamed", {
              action: revokeAction,
              name: sdkKey.name,
            })}
            disabled={revoke.mutation.isPending}
            onClick={() => revoke.setConfirming(true)}
          >
            {revokeAction}
          </Button>
        )}
      </div>
      {/* Design review #14: lead with what the key can do. A preset key folds
          its chips (the preset names exactly that set); a Custom key keeps
          every permission in view, so host access or CLI shells never hide. */}
      <div className="flex min-w-0 flex-col gap-1" data-scope-summary={access}>
        <p className="text-sm font-medium">
          {t(`sdkKeys:form.preset.${access}.title`)} ·{" "}
          {t("sdkKeys:form.scopeCount", { count: sdkKey.scopes.length })}
        </p>
        {access === "custom" ? null : (
          <p className="text-sm text-muted-foreground">
            {t(`sdkKeys:form.preset.${access}.description`)}
          </p>
        )}
      </div>
      {access === "custom" ? (
        scopeChips
      ) : (
        <details data-scope-details="" className="group/scopes min-w-0 text-sm">
          <summary className="flex min-h-11 cursor-pointer list-none items-center gap-2 font-medium text-muted-foreground [&::-webkit-details-marker]:hidden">
            <ChevronRight
              aria-hidden="true"
              className="size-4 shrink-0 transition-transform duration-150 group-open/scopes:rotate-90 motion-reduce:transition-none"
            />
            {t("sdkKeys:list.showScopes", { count: sdkKey.scopes.length })}
          </summary>
          {scopeChips}
        </details>
      )}
      <dl className="grid min-w-0 gap-3 text-sm sm:grid-cols-3">
        <div className="min-w-0" data-resource-mode={sdkKey.resourceMode}>
          <dt className="text-xs text-muted-foreground">{t("sdkKeys:form.resources")}</dt>
          {sdkKey.resourceMode === "ALL_OWNED" ? (
            <dd className="min-w-0">
              <span>{t("sdkKeys:list.allOwned")}</span>
              {(sdkKey.credentialAllowlist ?? []).length > 0 ? (
                <p data-allowlist="logins" className="break-words text-muted-foreground">
                  {translateText(t, "sdkKeys:list.allowlistLogins", {
                    names: listNames(
                      (sdkKey.credentialAllowlist ?? []).map((login) => login.name),
                      locale,
                    ),
                  })}
                </p>
              ) : null}
            </dd>
          ) : (
            <dd className="min-w-0">
              <p>{t("sdkKeys:list.allowlistTitle")}</p>
              <p data-allowlist="hosts" className="break-words text-muted-foreground">
                {t("sdkKeys:list.allowlistHosts", {
                  names:
                    listNames(
                      sdkKey.hostAllowlist.map((host) =>
                        translateText(t, "credentials:host.label", {
                          label: host.label,
                          slug: host.slug,
                        }),
                      ),
                      locale,
                    ) || t("sdkKeys:list.none"),
                })}
              </p>
              <p data-allowlist="templates" className="break-words text-muted-foreground">
                {t("sdkKeys:list.allowlistTemplates", {
                  names:
                    listNames(
                      sdkKey.revisionAllowlist.map((revision) =>
                        translateText(t, "sdkKeys:resourceIdentity", {
                          label: revision.label,
                          id: revision.id,
                        }),
                      ),
                      locale,
                    ) || t("sdkKeys:list.none"),
                })}
              </p>
              {(sdkKey.credentialAllowlist ?? []).length > 0 ? (
                <p data-allowlist="logins" className="break-words text-muted-foreground">
                  {translateText(t, "sdkKeys:list.allowlistLogins", {
                    names: listNames(
                      (sdkKey.credentialAllowlist ?? []).map((login) => login.name),
                      locale,
                    ),
                  })}
                </p>
              ) : null}
            </dd>
          )}
        </div>
        <div className="min-w-0" data-pool-mode={sdkKey.poolMode}>
          <dt className="text-xs text-muted-foreground">{t("sdkKeys:form.pools")}</dt>
          <dd>
            {t(
              sdkKey.poolMode === "ALL_USABLE"
                ? "sdkKeys:poolMode.ALL_USABLE"
                : "sdkKeys:poolMode.SELECTED",
            )}
            {sdkKey.poolMode === "SELECTED" ? (
              <span data-allowlist="pools" className="block break-words text-muted-foreground">
                {t("sdkKeys:list.allowlistPools", {
                  names:
                    listNames(
                      (sdkKey.poolAllowlist ?? []).map((pool) =>
                        translateText(t, "sdkKeys:resourceIdentity", {
                          label: pool.label,
                          id: pool.id,
                        }),
                      ),
                      locale,
                    ) || t("sdkKeys:list.none"),
                })}
              </span>
            ) : null}
          </dd>
        </div>
        <div className="min-w-0" data-own-sandboxes-only={sdkKey.ownSandboxesOnly ? "on" : "off"}>
          <dt className="text-xs text-muted-foreground">{t("sdkKeys:list.sandboxes")}</dt>
          <dd>
            {t(
              sdkKey.ownSandboxesOnly
                ? "sdkKeys:form.ownSandboxesOnly"
                : "sdkKeys:list.otherSandboxes",
            )}
          </dd>
        </div>
      </dl>
      {sdkKey.maxLiveSandboxes != null ? (
        <p className="text-sm" data-max-live-sandboxes={sdkKey.maxLiveSandboxes}>
          {t("sdkKeys:list.maxLiveSandboxes", { count: sdkKey.maxLiveSandboxes })}
        </p>
      ) : null}
      {sdkKey.requestsPerMinute != null ? (
        <p className="text-sm">
          {t("sdkKeys:list.requestsPerMinute", { count: sdkKey.requestsPerMinute })}
        </p>
      ) : null}
      <CredentialDates
        createdAt={sdkKey.createdAt}
        lastUsedAt={sdkKey.lastUsedAt}
        expiresAt={sdkKey.expiresAt}
        // CLI connections: dashboard/CLI-login API keys only, once it can or did connect.
        lastConnectAt={
          !agent && (sdkKey.lastConnectAt != null || sdkKey.scopes.includes("sandboxes:connect"))
            ? sdkKey.lastConnectAt
            : undefined
        }
        now={now}
        locale={locale}
      />
      {blockedByPolicy ? (
        <p data-policy-notice="" className="text-sm text-destructive">
          {t("agents:expiry.blockedByPolicy")}
        </p>
      ) : null}
      {revoke.problem ? (
        <p role="alert" className="text-sm text-destructive">
          {t(`credentials:problem.${revoke.problem}`)}
        </p>
      ) : null}
      {revoked ? null : (
        <ConfirmDeleteDialog
          open={revoke.confirming}
          onOpenChange={revoke.setConfirming}
          title={t("sdkKeys:revoke.title", { name: sdkKey.name })}
          description={t(agent ? "agents:revoke.description" : "sdkKeys:revoke.description")}
          confirmToken={sdkKey.name}
          typePrompt={t(agent ? "agents:revoke.typePrompt" : "sdkKeys:revoke.typePrompt")}
          copyAriaLabel={t(agent ? "agents:revoke.copyName" : "sdkKeys:revoke.copyName")}
          confirmLabel={t(agent ? "agents:revoke.action" : "sdkKeys:revoke.action")}
          pendingLabel={t("credentials:revoke.pending")}
          isPending={revoke.mutation.isPending}
          onConfirm={() => revoke.mutation.mutate(sdkKey.id)}
        />
      )}
    </li>
  );
}

/** "2 hosts · 1 revision · 1 tool sign-in": what the closed Resources section holds. */
function allowlistSummary(
  t: TFunction<["sdkKeys", "agents", "credentials", "common"]>,
  counts: { hosts: number; revisions: number; logins: number },
): string {
  const parts = (["hosts", "revisions", "logins"] as const).flatMap((kind) =>
    counts[kind] > 0 ? [t(`sdkKeys:form.summary.${kind}`, { count: counts[kind] })] : [],
  );
  return parts.length === 0 ? t("sdkKeys:form.summary.allowlistNone") : parts.join(" · ");
}

/** "A, B and C" in the UI locale; each name is its own bidi isolate. */
function listNames(names: string[], locale: string): string {
  return new Intl.ListFormat(locale, { style: "long", type: "conjunction" }).format(
    names.map(isolateDisplayText),
  );
}

function toggle<T>(list: readonly T[], value: T, on: boolean): T[] {
  return on
    ? [...list.filter((item) => item !== value), value]
    : list.filter((item) => item !== value);
}

/** The preset a new key starts from: enough to run sandboxes, no host access. */
const DEFAULT_ACCESS = "runSandboxes" as const;

const DEFAULT_DRAFT: SdkKeyDraft = {
  name: "",
  scopes: presetScopes(DEFAULT_ACCESS),
  resourceMode: "ALL_OWNED",
  hostIds: [],
  templateRevisionIds: [],
  poolIds: [],
  poolMode: "ALL_USABLE",
  credentialIds: [],
  expiry: "90d",
  ownSandboxesOnly: false,
};

const optionalLimit = (max: number) =>
  z
    .string()
    .regex(/^[0-9]*$/)
    .refine((value) => value === "" || (Number(value) >= 1 && Number(value) <= max))
    .transform((value) => (value === "" ? undefined : Number(value)));

const sdkKeyLimits = {
  maxLiveSandboxes: optionalLimit(1000),
  requestsPerMinute: optionalLimit(100_000),
};

type CredentialGrantEditorProps = {
  lang: string;
  mode?: "sdk" | "agent" | "consent";
  requestedScopes?: readonly ServiceScope[];
  consentName?: string;
  consentOffline?: boolean;
  onConsent?: (input: ReturnType<typeof sdkKeyMintInput>, offline: boolean) => Promise<void>;
  oneTime?: OneTimeSecret<{ id: string }>;
  onClose: () => void;
};

export function CredentialGrantEditor(props: CredentialGrantEditorProps) {
  return props.mode === "agent" ? <AgentTokenGrantEditor {...props} /> : <GrantEditor {...props} />;
}

function AgentTokenGrantEditor(props: CredentialGrantEditorProps) {
  const { t } = useTranslation(["agents", "common"]);
  const policy = useQuery({
    ...orpc.agentTokens.expiryPolicy.queryOptions(),
    meta: { skipGlobalErrorToast: true },
  });
  useTwoFactorRedirectOnError(props.lang, [policy.error]);
  if (policy.data && !isQueryAccessError(policy.error))
    return (
      <>
        {policy.isError ? <InlineRetry onRetry={() => void policy.refetch()} /> : null}
        <GrantEditor {...props} expiryPolicy={policy.data} />
      </>
    );
  return (
    <Sheet
      open
      onOpenChange={(open) => {
        if (!open) props.onClose();
      }}
    >
      <SheetContent
        side="right"
        size="wide"
        closeLabel={t("common:actions.close")}
        className="gap-0 overflow-hidden"
      >
        <SheetHeader className="border-b pt-[max(1rem,var(--safe-area-top))]">
          <SheetTitle className="text-base">{t("agents:mint.title")}</SheetTitle>
          <SheetDescription className="text-sm">{t("agents:mint.description")}</SheetDescription>
        </SheetHeader>
        <SheetBody className="pt-4">
          <QueryBoundary query={policy} skeleton={<SkeletonList />}>
            {() => null}
          </QueryBoundary>
        </SheetBody>
        <SheetFooter className="flex-row flex-wrap justify-end gap-2">
          <Button type="button" size="touch" variant="outline" onClick={props.onClose}>
            {t("agents:expiry.close")}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}

/** Inline field errors, shown after the first submit attempt. */
function FieldProblems({ id, messages }: { id: string; messages: readonly string[] }) {
  if (messages.length === 0) return null;
  return (
    <div id={id} role="alert" className="flex flex-col gap-1">
      {messages.map((message) => (
        <p key={message} className="text-sm text-destructive">
          {message}
        </p>
      ))}
    </div>
  );
}

/** Consent renders the same fields without the create sheet's section columns. */
function PlainSection({
  children,
}: {
  title: ReactNode;
  description?: ReactNode;
  gridClassName?: string;
  children: ReactNode;
}) {
  return <div className="flex min-w-0 flex-col gap-4">{children}</div>;
}

function GrantEditor({
  lang,
  oneTime,
  onClose,
  mode = "sdk",
  requestedScopes,
  consentName = "",
  consentOffline = false,
  onConsent,
  expiryPolicy,
}: CredentialGrantEditorProps & { expiryPolicy?: AgentTokenExpiryPolicy }) {
  const { t } = useTranslation(["sdkKeys", "agents", "credentials", "common"]);
  const queryClient = useQueryClient();
  const redirect = useTwoFactorRedirect(lang);
  const formRef = useRef<HTMLFormElement>(null);
  const expiryId = useId();
  const revisionPoolSelectId = useId();
  const errorIds = {
    scopes: useId(),
    resources: useId(),
    pools: useId(),
  };
  const ns = mode === "agent" ? "agents" : "sdkKeys";
  const api = mode === "agent" ? orpc.agentTokens : orpc.sdkKeys;
  const [agentExpiryChoice, setAgentExpiryChoice] = useState(() => {
    const presets = agentTokenExpiryPresets(Math.min(90, expiryPolicy?.maxLifetimeDays ?? 90));
    return presets.at(-1) ?? "custom";
  });
  const [agentCustomDate, setAgentCustomDate] = useState("");
  const [revisionPoolId, setRevisionPoolId] = useState("");
  const [problem, setProblem] = useState<CredentialProblem | null>(null);
  const [rejectedRate, setRejectedRate] = useState<{
    value: string;
    maximum: number | undefined;
  } | null>(null);
  const [attempted, setAttempted] = useState(false);
  // Consent picks from the requested scopes; the create forms start from a preset.
  const [access, setAccess] = useState<AccessChoice>(
    mode === "consent" ? "custom" : DEFAULT_ACCESS,
  );
  const hostsQuery = useInfiniteQuery({
    ...orpc.sandboxHosts.listHosts.infiniteOptions({
      ...pickerPages,
      input: (cursor: string | undefined) => ({ limit: PICKER_LIMIT, cursor }),
    }),
    meta: { skipGlobalErrorToast: true },
  });
  const hosts = selectableHosts(hostsQuery.data?.pages.flatMap((page) => page.items) ?? []);

  const initialDraft: SdkKeyDraft & Record<keyof typeof sdkKeyLimits, string> = {
    ...DEFAULT_DRAFT,
    name: consentName,
    ownSandboxesOnly: mode !== "sdk",
    maxLiveSandboxes: "",
    requestsPerMinute: "",
    // Never preselected: host, API-key-only and MCP-only (`setup:write`) scopes.
    scopes:
      mode === "consent"
        ? (requestedScopes?.filter((scope) => !neverPreselected(scope)) ?? [])
        : DEFAULT_DRAFT.scopes,
  };
  const agentExpiryInvalid = () =>
    mode === "agent" &&
    (!expiryPolicy ||
      agentTokenExpiry(agentExpiryChoice, agentCustomDate, Date.now(), expiryPolicy) === undefined);
  // No form-level validators: a pathless schema issue lands on a field named ""
  // that no field ever revalidates, so one failed submit blocked every later
  // one (design-review2 #1). The draft rules run here, at submit, instead.
  const form = useForm({
    defaultValues: initialDraft,
    onSubmit: async ({ value }) => {
      if (
        // Consent fills the hidden name from the third-party app (the
        // server names the grant itself), so only typed names are checked.
        (mode !== "consent" && displayTextError(t, value.name)) ||
        sdkKeyDraftProblems(value, options).length > 0 ||
        agentExpiryInvalid()
      )
        return;
      setProblem(null);
      try {
        if (mode === "consent" && onConsent) {
          await onConsent(sdkKeyMintInput(value, Date.now()), consentOffline);
          return;
        }
        if (!oneTime) return;
        const outcome = await oneTime.run(
          () => {
            const input = sdkKeyMintInput(value, Date.now());
            if (mode === "agent") {
              const expiresAt =
                expiryPolicy &&
                agentTokenExpiry(agentExpiryChoice, agentCustomDate, Date.now(), expiryPolicy);
              if (expiresAt === undefined) throw new Error("Invalid agent token expiry");
              return orpc.agentTokens.create.call({ ...input, expiresAt });
            }
            const live = sdkKeyLimits.maxLiveSandboxes.parse(value.maxLiveSandboxes);
            const rate = sdkKeyLimits.requestsPerMinute.parse(value.requestsPerMinute);
            return orpc.sdkKeys.create.call({
              ...input,
              ...(live === undefined ? {} : { maxLiveSandboxes: live }),
              ...(rate === undefined ? {} : { requestsPerMinute: rate }),
            });
          },
          (result) => ({ secret: result.secret, meta: { id: result.key.id } }),
          // Closed while creating: nobody saw this key, so revoke the orphan.
          (result) => ({ id: result.key.id, label: result.key.name }),
        );
        // The page now shows the key inline; the sheet's job is done.
        if (outcome === "revealed") onClose();
      } catch (error) {
        if (!redirect(error)) {
          const next = credentialProblem(error);
          if (mode === "sdk" && next === "rateLimitAboveMax") {
            const details = z.object({
              data: z.object({ maxRequestsPerMinute: z.int().positive() }),
            });
            const maximum = details.safeParse(error).data?.data.maxRequestsPerMinute;
            flushSync(() => setRejectedRate({ value: value.requestsPerMinute, maximum }));
            focusFirstInvalidField(formRef.current);
          } else {
            setProblem(next);
          }
          // The server saw a different host/template picture: reload the pickers.
          if (next === "templateOffHost" || next === "changed") {
            void hostsQuery.refetch();
            void templatesQuery.refetch();
          }
          // The deployment's expiry policy changed under the open sheet: reload it.
          if (next === "agentExpiryPolicy")
            void queryClient.invalidateQueries({
              queryKey: orpc.agentTokens.expiryPolicy.queryKey(),
            });
        }
      } finally {
        void queryClient.invalidateQueries({ queryKey: api.list.key() });
      }
    },
  });

  const values = useStore(form.store, (state) => state.values);
  // Only active templates can be allowlisted (the server refuses the rest).
  const templatesQuery = useInfiniteQuery({
    ...orpc.sandboxTemplates.listRevisionChoices.infiniteOptions({
      ...pickerPages,
      input: (cursor: string | undefined) => ({
        limit: PICKER_LIMIT,
        cursor,
        hostIds: [...values.hostIds],
        ...(values.hostIds.length === 0 && revisionPoolId ? { poolId: revisionPoolId } : {}),
      }),
    }),
    meta: { skipGlobalErrorToast: true },
  });
  const templates =
    !values.hostIds.length && !revisionPoolId
      ? []
      : (templatesQuery.data?.pages.flatMap((page) => page.items) ?? []);
  const poolsQuery = useInfiniteQuery({
    ...orpc.sandboxPools.listUsable.infiniteOptions({
      ...pickerPages,
      input: (cursor: string | undefined) => ({ limit: PICKER_LIMIT, cursor }),
    }),
    enabled: true,
    meta: { skipGlobalErrorToast: true },
  });
  const pools = poolsQuery.data?.pages.flatMap((page) => page.items) ?? [];
  const loginOptions = orpc.logins.listLogins.infiniteOptions({
    ...pickerPages,
    input: (cursor: string | undefined) => ({ limit: PICKER_LIMIT, cursor }),
  });
  // Other pickers share the list procedure. Keep their cached pages outside the grant review.
  const grantLoginQueryKey = [...loginOptions.queryKey, "grant-editor"];
  const retryLogins =
    queryClient.getQueryDefaults(grantLoginQueryKey).retry ??
    queryClient.getDefaultOptions().queries?.retry ??
    retryQueryAfterFailure;
  const loginsQuery = useInfiniteQuery({
    ...loginOptions,
    queryKey: grantLoginQueryKey,
    enabled: values.resourceMode === "ALLOWLIST",
    meta: { skipGlobalErrorToast: true },
    retry: (failures, error) => {
      if (isQueryAccessError(error)) {
        // A failed retry must not redisplay these pages after a refusal.
        queryClient.getQueryCache().find({ queryKey: grantLoginQueryKey, exact: true })?.setState({
          data: undefined,
          dataUpdatedAt: 0,
          status: "pending",
        });
        return false;
      }
      if (typeof retryLogins === "function") return retryLogins(failures, error);
      return retryLogins === true || (typeof retryLogins === "number" && failures < retryLogins);
    },
  });
  const logins = isQueryAccessError(loginsQuery.error)
    ? []
    : (loginsQuery.data?.pages.flatMap((page) => page.items) ?? []);
  const options = { hosts, templates, pools };
  useTwoFactorRedirectOnError(lang, [
    hostsQuery.error,
    templatesQuery.error,
    poolsQuery.error,
    values.resourceMode === "ALLOWLIST" ? loginsQuery.error : null,
  ]);

  const problems = attempted ? sdkKeyDraftProblems(values, options) : [];
  const messagesFor = (field: ReturnType<typeof draftProblemField>) =>
    problems
      .filter((item) => draftProblemField(item) === field)
      .map((item) =>
        item === "poolsWriteNeedsAllUsable"
          ? t("sdkKeys:form.poolsWriteNeedsAllUsable")
          : t(`credentials:draft.${item}`),
      );
  const nameDisplayError =
    attempted && mode !== "consent" ? displayTextError(t, values.name) : null;
  const errors = {
    name: [...(nameDisplayError ? [nameDisplayError] : []), ...messagesFor("name")],
    scopes: messagesFor("scopes"),
    resources: messagesFor("resources"),
    pools: messagesFor("pools"),
  };
  const expiryInvalid = attempted && agentExpiryInvalid();
  const limitErrors = {
    maxLiveSandboxes:
      attempted && !sdkKeyLimits.maxLiveSandboxes.safeParse(values.maxLiveSandboxes).success
        ? t("sdkKeys:form.keyLimits.maxLiveSandboxes.invalid")
        : null,
    requestsPerMinute:
      attempted && !sdkKeyLimits.requestsPerMinute.safeParse(values.requestsPerMinute).success
        ? t("sdkKeys:form.keyLimits.requestsPerMinute.invalid")
        : rejectedRate?.value === values.requestsPerMinute
          ? rejectedRate.maximum === undefined
            ? t("sdkKeys:form.keyLimits.requestsPerMinute.aboveMax")
            : t("sdkKeys:form.keyLimits.requestsPerMinute.aboveMaxWithLimit", {
                maximum: rejectedRate.maximum,
              })
          : null,
  };
  // Cancelling discards a create still in flight (it is revoked, never shown).
  const close = () => {
    oneTime?.discardPending();
    onClose();
  };
  const chooseAccess = (next: AccessChoice) => {
    setAccess(next);
    if (next !== "custom") form.setFieldValue("scopes", presetScopes(next));
  };
  const submit = () => {
    flushSync(() => setAttempted(true));
    // The first invalid field gets focus (its Advanced section opens); a
    // valid draft goes to the server.
    const root = formRef.current;
    if (root?.querySelector(FIRST_INVALID_SELECTOR)) focusFirstInvalidField(root);
    else void form.handleSubmit();
  };

  const Section = mode === "consent" ? PlainSection : FormSection;
  const resourceSummary =
    values.resourceMode === "ALL_OWNED"
      ? t("sdkKeys:form.mode.ALL_OWNED")
      : allowlistSummary(t, {
          hosts: values.hostIds.length,
          revisions: values.templateRevisionIds.length,
          logins: values.credentialIds?.length ?? 0,
        });
  const poolSummary =
    values.poolMode === "SELECTED"
      ? t("sdkKeys:form.summary.pools", { count: values.poolIds?.length ?? 0 })
      : t("sdkKeys:poolMode.ALL_USABLE");
  const sandboxSummary = values.ownSandboxesOnly
    ? t("sdkKeys:form.ownSandboxesOnly")
    : t("sdkKeys:form.summary.allSandboxes");
  const presetInvalid = errors.scopes.length > 0 && access !== "custom";

  const fields = (
    <>
      <Section
        title={t("sdkKeys:form.sections.key")}
        description={t("sdkKeys:form.sections.keyHint")}
        gridClassName="lg:grid-cols-1"
      >
        {mode !== "consent" ? (
          <form.Field name="name">
            {(field) => (
              <TextField
                inputClassName="min-h-11"
                field={{
                  name: field.name,
                  state: { value: field.state.value, meta: { errors: errors.name } },
                  handleBlur: field.handleBlur,
                  handleChange: field.handleChange,
                }}
                label={t("credentials:form.name")}
                description={t("credentials:form.nameHint", {
                  max: CREDENTIAL_NAME_MAX,
                  count: field.state.value.trim().length,
                })}
                autoComplete="off"
                inputMode="text"
              />
            )}
          </form.Field>
        ) : null}
        {mode !== "consent" ? (
          <fieldset className="flex min-w-0 flex-col gap-1" data-access={access}>
            <legend className="mb-1 text-sm font-medium">{t("sdkKeys:form.access")}</legend>
            <RadioGroup
              aria-label={t("sdkKeys:form.access")}
              name="access"
              value={access}
              onValueChange={(value: AccessChoice) => chooseAccess(value)}
            >
              {([...SCOPE_PRESETS, "custom"] as const).map((choice) => (
                <label key={choice} className="flex min-h-11 items-start gap-3 py-1 text-sm">
                  <RadioGroupItem
                    value={choice}
                    className="mt-1"
                    aria-invalid={(presetInvalid && choice === access) || undefined}
                    aria-describedby={
                      presetInvalid && choice === access ? errorIds.scopes : undefined
                    }
                  />
                  <span className="min-w-0">
                    <span className="block font-medium">
                      {t(`sdkKeys:form.preset.${choice}.title`)}
                    </span>
                    <span className="block text-xs text-muted-foreground">
                      {t(`sdkKeys:form.preset.${choice}.description`)}
                      {choice === "custom"
                        ? null
                        : ` ${t("sdkKeys:form.scopeCount", { count: presetScopes(choice).length })}`}
                    </span>
                  </span>
                </label>
              ))}
            </RadioGroup>
          </fieldset>
        ) : null}
        {access === "custom" ? (
          <form.Field name="scopes">
            {(field) => (
              <ScopePicker
                form={mode}
                offered={requestedScopes}
                value={field.state.value}
                onChange={field.handleChange}
                invalid={errors.scopes.length > 0}
                errorId={errors.scopes.length > 0 ? errorIds.scopes : undefined}
              />
            )}
          </form.Field>
        ) : null}
        <FieldProblems id={errorIds.scopes} messages={errors.scopes} />
        {credentialsUseRevealsValues(values.scopes) ? (
          <p
            role="note"
            data-credentials-use-disclosure=""
            className="rounded-lg border border-state-warning/50 bg-state-warning-bg p-3 text-sm text-foreground"
          >
            {t("sdkKeys:form.credentialsUseDisclosure")}
          </p>
        ) : null}
        {/* Layer 1 in every mode, consent included: shown whenever a host scope is selected. */}
        {values.scopes.some((scope) => scope === "hosts:execute" || scope === "hosts:files") ? (
          <p
            role="note"
            data-host-scope-warning=""
            className="rounded-lg border border-state-warning/50 bg-state-warning-bg p-3 text-sm text-foreground"
          >
            {t("sdkKeys:form.hostScopeWarning")}
          </p>
        ) : null}
        {mode === "agent" && expiryPolicy ? (
          <AgentTokenExpirySelect
            id={expiryId}
            policy={expiryPolicy}
            value={agentExpiryChoice}
            onChange={setAgentExpiryChoice}
            customDate={agentCustomDate}
            onCustomDateChange={setAgentCustomDate}
            invalid={expiryInvalid}
          />
        ) : mode !== "consent" ? (
          <form.Field name="expiry">
            {(field) => (
              <ExpirySelect id={expiryId} value={field.state.value} onChange={field.handleChange} />
            )}
          </form.Field>
        ) : null}
      </Section>
      <Section
        title={t("sdkKeys:form.sections.limits")}
        description={t("sdkKeys:form.sections.limitsHint")}
        gridClassName="lg:grid-cols-1"
      >
        {/* One cell: consecutive sections join into one ruled list. */}
        <div className="min-w-0 space-y-8">
          {mode === "sdk" ? (
            <div className="grid gap-4 sm:grid-cols-2">
              {(["maxLiveSandboxes", "requestsPerMinute"] as const).map((name) => (
                <form.Field key={name} name={name}>
                  {(field) => (
                    <TextField
                      inputClassName="min-h-11"
                      field={{
                        name: field.name,
                        state: {
                          value: field.state.value,
                          meta: { errors: limitErrors[name] ? [limitErrors[name]] : [] },
                        },
                        handleBlur: field.handleBlur,
                        handleChange: (value) => {
                          if (name === "requestsPerMinute") setRejectedRate(null);
                          field.handleChange(value);
                        },
                      }}
                      label={t(`sdkKeys:form.keyLimits.${name}.label`)}
                      description={t(`sdkKeys:form.keyLimits.${name}.hint`)}
                      autoComplete="off"
                      inputMode="numeric"
                    />
                  )}
                </form.Field>
              ))}
            </div>
          ) : null}
          <AdvancedSection
            title={t("sdkKeys:form.sections.resources")}
            summary={resourceSummary}
            data-section="resources"
          >
            <form.Field name="resourceMode">
              {(field) => (
                <div className="flex min-w-0 flex-col gap-1">
                  <p className="text-sm font-medium">{t("sdkKeys:form.resources")}</p>
                  <RadioGroup
                    aria-label={t("sdkKeys:form.resources")}
                    name="resourceMode"
                    value={field.state.value}
                    onValueChange={(value: ResourceMode) => field.handleChange(value)}
                  >
                    {(["ALL_OWNED", "ALLOWLIST"] as const satisfies readonly ResourceMode[]).map(
                      (resourceMode) => (
                        <label
                          key={resourceMode}
                          className="flex min-h-11 items-start gap-3 text-sm"
                        >
                          <RadioGroupItem
                            value={resourceMode}
                            className="mt-1"
                            aria-invalid={
                              (errors.resources.length > 0 && resourceMode === field.state.value) ||
                              undefined
                            }
                            aria-describedby={
                              errors.resources.length > 0 && resourceMode === field.state.value
                                ? errorIds.resources
                                : undefined
                            }
                          />
                          <span className="min-w-0">
                            <span className="block">{t(`sdkKeys:form.mode.${resourceMode}`)}</span>
                            <span className="block text-xs text-muted-foreground">
                              {t(`sdkKeys:form.modeHint.${resourceMode}`)}
                            </span>
                          </span>
                        </label>
                      ),
                    )}
                  </RadioGroup>
                </div>
              )}
            </form.Field>
            {values.resourceMode === "ALLOWLIST" && !values.hostIds.length ? (
              <div className="flex min-w-0 flex-col gap-2 text-sm">
                <label htmlFor={revisionPoolSelectId} className="font-medium">
                  {t("sdkKeys:poolMode.revisionContext")}
                </label>
                <FormSelect
                  id={revisionPoolSelectId}
                  value={revisionPoolId}
                  optionsSettled={!poolsQuery.isPending && !poolsQuery.hasNextPage}
                  onValueChange={setRevisionPoolId}
                >
                  <SelectItem value="">{t("sdkKeys:poolMode.choosePool")}</SelectItem>
                  {pools.map((pool) => (
                    <SelectItem key={pool.id} value={pool.id}>
                      {`${isolateDisplayText(pool.label)} · ${
                        "owner" in pool
                          ? isolateDisplayText(pool.owner?.name ?? "")
                          : t("sdkKeys:form.ownedPool")
                      } · ${pool.id}`}
                    </SelectItem>
                  ))}
                </FormSelect>
              </div>
            ) : null}
            {values.resourceMode === "ALLOWLIST" ? (
              <AllowlistPicker
                hosts={hosts}
                templates={templates}
                hostIds={values.hostIds}
                templateRevisionIds={values.templateRevisionIds}
                hostsFailed={hostsQuery.isError}
                templatesFailed={templatesQuery.isError}
                loading={hostsQuery.isPending || templatesQuery.isPending}
                onRetry={() => {
                  void hostsQuery.refetch();
                  void templatesQuery.refetch();
                }}
                moreHosts={{
                  hasNextPage: hostsQuery.hasNextPage,
                  isFetchingNextPage: hostsQuery.isFetchingNextPage,
                  onLoadMore: () => void hostsQuery.fetchNextPage(),
                }}
                moreTemplates={{
                  hasNextPage: templatesQuery.hasNextPage,
                  isFetchingNextPage: templatesQuery.isFetchingNextPage,
                  onLoadMore: () => void templatesQuery.fetchNextPage(),
                }}
                onHosts={(hostIds) => {
                  form.setFieldValue("hostIds", hostIds);
                  // A template runs only on its own host: drop templates
                  // whose host is no longer selected.
                  const allowed = new Set(
                    selectableTemplates(templates, hostIds).map((template) => template.id),
                  );
                  form.setFieldValue(
                    "templateRevisionIds",
                    values.templateRevisionIds.filter((id) => allowed.has(id)),
                  );
                }}
                onTemplates={(templateRevisionIds) =>
                  form.setFieldValue("templateRevisionIds", templateRevisionIds)
                }
              />
            ) : null}
            {values.resourceMode === "ALLOWLIST" ? (
              <form.Field name="credentialIds">
                {(field) => (
                  <LoginAllowlistPicker
                    query={loginsQuery}
                    rows={logins}
                    selected={field.state.value ?? []}
                    required={values.scopes.includes("credentials:use")}
                    onChange={field.handleChange}
                  />
                )}
              </form.Field>
            ) : null}
            <FieldProblems id={errorIds.resources} messages={errors.resources} />
          </AdvancedSection>
          <AdvancedSection
            title={t("sdkKeys:form.sections.pools")}
            summary={poolSummary}
            data-section="pools"
          >
            <form.Field name="poolMode">
              {(field) => (
                <fieldset className="flex min-w-0 flex-col gap-1">
                  <legend className="mb-1 text-sm font-medium">
                    {t("sdkKeys:poolMode.title")}
                  </legend>
                  <RadioGroup
                    aria-label={t("sdkKeys:poolMode.title")}
                    name="poolMode"
                    value={field.state.value ?? "ALL_USABLE"}
                    onValueChange={(value: "ALL_USABLE" | "SELECTED") => field.handleChange(value)}
                  >
                    {(["ALL_USABLE", "SELECTED"] as const).map((poolMode) => (
                      <label key={poolMode} className="flex min-h-11 items-center gap-3 text-sm">
                        <RadioGroupItem
                          value={poolMode}
                          aria-invalid={
                            (errors.pools.length > 0 && field.state.value === poolMode) || undefined
                          }
                          aria-describedby={
                            errors.pools.length > 0 && field.state.value === poolMode
                              ? errorIds.pools
                              : undefined
                          }
                        />
                        {t(`sdkKeys:poolMode.${poolMode}`)}
                      </label>
                    ))}
                  </RadioGroup>
                </fieldset>
              )}
            </form.Field>
            <p className="text-xs text-muted-foreground">{t("sdkKeys:poolMode.immutable")}</p>
            {values.poolMode === "SELECTED" ? (
              <form.Field name="poolIds">
                {(field) => (
                  <PoolGrantPicker
                    pools={pools}
                    query={poolsQuery}
                    selected={field.state.value ?? []}
                    onChange={field.handleChange}
                  />
                )}
              </form.Field>
            ) : null}
            <FieldProblems id={errorIds.pools} messages={errors.pools} />
          </AdvancedSection>
          <AdvancedSection
            title={t("sdkKeys:form.sections.sandboxes")}
            summary={sandboxSummary}
            data-section="sandboxes"
          >
            <form.Field name="ownSandboxesOnly">
              {(field) => (
                <label className="flex min-h-11 items-center gap-3 text-sm">
                  <Checkbox
                    checked={field.state.value ?? false}
                    onCheckedChange={(value) => field.handleChange(value === true)}
                  />
                  <span>{t("sdkKeys:form.ownSandboxesOnly")}</span>
                </label>
              )}
            </form.Field>
            <p className="text-xs text-muted-foreground">
              {t("sdkKeys:form.ownSandboxesOnlyHint")}
            </p>
          </AdvancedSection>
        </div>
      </Section>
      {problem ? (
        <p role="alert" className="text-sm text-destructive">
          {t(`credentials:problem.${problem}`)}
        </p>
      ) : null}
    </>
  );
  const actions = (
    <>
      <Button type="button" variant="outline" size="touch" onClick={close}>
        {t(mode === "consent" ? "agents:consent.deny" : "common:actions.cancel")}
      </Button>
      <form.Subscribe selector={(state) => state.isSubmitting}>
        {(submitting) => (
          <Button type="submit" size="touch" disabled={submitting}>
            {submitting
              ? t(mode === "consent" ? "agents:consent.allowing" : "credentials:form.minting")
              : t(mode === "consent" ? "agents:consent.allow" : `${ns}:mint.submit`)}
          </Button>
        )}
      </form.Subscribe>
    </>
  );
  const onSubmit = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    event.stopPropagation();
    submit();
  };
  if (mode === "consent") {
    // Use the submission serializer so inactive allowlists and duplicates
    // never appear in the review as effective limits.
    const grant = sdkKeyMintInput(values, Date.now());
    const loginIds = grant.credentialIds ?? [];
    const selectedPools = "poolMode" in grant && grant.poolMode === "SELECTED";
    const poolIds = selectedPools && "poolIds" in grant ? (grant.poolIds ?? []) : [];
    const members = [
      {
        kind: "hosts",
        ids: grant.hostIds,
        label: (id: string) => hosts.find((host) => host.id === id)?.label,
      },
      {
        kind: "revisions",
        ids: grant.templateRevisionIds,
        label: (id: string) => templates.find((template) => template.id === id)?.label,
      },
      {
        kind: "logins",
        ids: loginIds,
        label: (id: string) => logins.find((login) => login.id === id)?.name,
      },
      {
        kind: "pools",
        ids: poolIds,
        label: (id: string) => pools.find((pool) => pool.id === id)?.label,
      },
    ] as const;
    return (
      <form ref={formRef} noValidate className="flex min-w-0 flex-col gap-4" onSubmit={onSubmit}>
        {fields}
        <div
          aria-live="polite"
          aria-atomic="true"
          data-consent-summary=""
          className="min-w-0 space-y-1 break-words rounded-lg border p-3 text-sm"
        >
          <p className="font-semibold">{t("agents:consent.summary.title")}</p>
          <ul className="m-0 list-disc space-y-1 ps-5">
            <li>
              {t("agents:consent.summary.permissions", {
                scopes: grant.scopes.join(", ") || t("agents:consent.summary.noPermissions"),
              })}
            </li>
            {grant.resourceMode === "ALL_OWNED" ? (
              <li>{t("agents:consent.summary.allOwned")}</li>
            ) : !grant.hostIds.length && !grant.templateRevisionIds.length && !loginIds.length ? (
              <li>{t("sdkKeys:form.summary.allowlistNone")}</li>
            ) : null}
            {members.map(({ kind, ids, label }) =>
              ids.length ? (
                <li key={kind}>
                  {t(`sdkKeys:form.summary.${kind}`, { count: ids.length })}
                  <ul className="list-disc ps-5">
                    {ids.map((id) => (
                      <li key={id}>
                        <BidiText>{label(id)}</BidiText>{" "}
                        <span className="break-all font-mono text-xs">{id}</span>
                      </li>
                    ))}
                  </ul>
                </li>
              ) : null,
            )}
            {!selectedPools ? (
              <li>{t("sdkKeys:poolMode.ALL_USABLE")}</li>
            ) : poolIds.length === 0 ? (
              <li>{t("sdkKeys:form.summary.pools", { count: 0 })}</li>
            ) : null}
            <li>
              {grant.ownSandboxesOnly
                ? t("agents:apps.ownOnly")
                : t("sdkKeys:form.summary.allSandboxes")}
            </li>
            <li>
              {t(
                consentOffline ? "agents:consent.summary.renew" : "agents:consent.summary.noRenew",
              )}
            </li>
          </ul>
        </div>
        <div className="flex flex-wrap gap-2">{actions}</div>
      </form>
    );
  }
  const hasErrors =
    Object.values(errors).some((messages) => messages.length > 0) ||
    Object.values(limitErrors).some(Boolean) ||
    expiryInvalid;
  return (
    <Sheet
      open
      onOpenChange={(open) => {
        if (!open) close();
      }}
    >
      <SheetContent
        side="right"
        size="wide"
        closeLabel={t("common:actions.close")}
        className="gap-0 overflow-hidden"
      >
        <form ref={formRef} noValidate className="flex min-h-0 flex-1 flex-col" onSubmit={onSubmit}>
          <SheetHeader className="border-b pt-[max(1rem,var(--safe-area-top))]">
            <SheetTitle className="text-base">{t(`${ns}:mint.title`)}</SheetTitle>
            <SheetDescription className="text-sm">{t(`${ns}:mint.description`)}</SheetDescription>
          </SheetHeader>
          <SheetBody className="space-y-8 pt-4">{fields}</SheetBody>
          {/* Status first, then the actions with the primary last (shell rules). */}
          <SheetFooter className="min-w-0 flex-row flex-wrap items-center gap-x-4 gap-y-2">
            <p className="min-w-0 flex-1 text-sm text-muted-foreground" data-sheet-status="">
              {attempted && hasErrors
                ? t("common:form.fixErrors")
                : `${t(`sdkKeys:form.preset.${accessChoiceFor(values.scopes)}.title`)} · ${t(
                    "sdkKeys:form.scopeCount",
                    { count: values.scopes.length },
                  )}`}
            </p>
            <div className="flex flex-wrap gap-2">{actions}</div>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}

export function ScopePicker({
  value,
  onChange,
  offered,
  form = "consent",
  invalid = false,
  errorId,
}: {
  /** Which form: only `sdk` offers API-key-only scopes (`sandboxes:connect`). */
  form?: "sdk" | "agent" | "consent";
  offered?: readonly ServiceScope[];
  value: readonly ServiceScope[];
  onChange: (next: ServiceScope[]) => void;
  /** After a failed submit: the scope set is refused (marks the offending boxes). */
  invalid?: boolean;
  errorId?: string;
}) {
  const { t } = useTranslation(["sdkKeys"]);
  const unusable = new Set(unusableScopes(value));
  const groups = offeredScopeGroups(form, offered);
  // Which boxes carry the error: the unusable ones, webhooks:write when it is
  // the refused one, else the first box (nothing chosen).
  const flagged = new Set<ServiceScope>(unusable);
  if (invalid && value.includes("webhooks:write") && flagged.size === 0)
    flagged.add("webhooks:write");
  const first = groups[0]?.scopes[0];
  if (invalid && flagged.size === 0 && first) flagged.add(first);
  return (
    <fieldset className="flex min-w-0 flex-col gap-3" data-scope-picker="">
      <legend className="text-sm font-medium">{t("sdkKeys:form.scopes")}</legend>
      <p className="text-xs text-muted-foreground">{t("sdkKeys:form.scopesHint")}</p>
      {groups.map((group) => (
        <div key={group.id} data-scope-group={group.id} className="flex min-w-0 flex-col gap-1">
          <p className="text-xs font-medium text-muted-foreground">
            {t(`sdkKeys:scopeGroup.${group.id}`)}
          </p>
          {DESCRIBED_SCOPE_GROUPS.has(group.id) ? (
            <p data-scope-group-hint={group.id} className="text-xs text-muted-foreground">
              {t(`sdkKeys:scopeGroupHint.${group.id}`)}
            </p>
          ) : null}
          {group.scopes.map((scope) => {
            const key = scopeKey(scope);
            const base = `scope-${key.replace(".", "-")}`;
            const describedBy = [
              `${base}-text`,
              unusable.has(scope) ? `${base}-hint` : null,
              flagged.has(scope) && errorId ? errorId : null,
            ]
              .filter(Boolean)
              .join(" ");
            return (
              <div key={scope} className="flex min-w-0 flex-col">
                <label className="flex min-h-11 items-start gap-3 text-sm">
                  <Checkbox
                    name="scopes"
                    value={scope}
                    checked={value.includes(scope)}
                    aria-labelledby={`${base}-name ${base}-id`}
                    aria-describedby={describedBy}
                    aria-invalid={flagged.has(scope) || undefined}
                    onCheckedChange={(checked) => onChange(toggle(value, scope, checked))}
                    className="mt-1"
                  />
                  <span className="min-w-0">
                    <span className="flex min-w-0 flex-wrap items-baseline gap-x-2">
                      <span id={`${base}-name`} className="font-medium">
                        {t(`sdkKeys:scopeTitle.${key}`)}
                      </span>
                      <span id={`${base}-id`} className="font-mono text-xs text-muted-foreground">
                        {scope}
                      </span>
                    </span>
                    <span id={`${base}-text`} className="block text-xs text-muted-foreground">
                      {t(`sdkKeys:scope.${key}`)}
                    </span>
                  </span>
                </label>
                {unusable.has(scope) ? (
                  <p
                    id={`${base}-hint`}
                    data-scope-needs={scope}
                    className="text-xs text-destructive"
                  >
                    {t(`sdkKeys:scopeNeeds.${key}`)}
                  </p>
                ) : null}
              </div>
            );
          })}
        </div>
      ))}
    </fieldset>
  );
}

type PickerHost = { id: string; slug: string; label: string };
type PickerMore = { hasNextPage: boolean; isFetchingNextPage: boolean; onLoadMore: () => void };
type PickerTemplate = {
  id: string;
  slug: string;
  label: string;
  availability: readonly {
    hostId: string;
    status: "AVAILABLE" | "PENDING" | "MISSING" | "REJECTED";
  }[];
  retiredAt: Date | string | null;
};

function AllowlistPicker({
  hosts,
  templates,
  hostIds,
  templateRevisionIds,
  hostsFailed,
  templatesFailed,
  loading,
  onRetry,
  moreHosts,
  moreTemplates,
  onHosts,
  onTemplates,
}: {
  hosts: readonly PickerHost[];
  templates: readonly PickerTemplate[];
  hostIds: readonly string[];
  templateRevisionIds: readonly string[];
  hostsFailed: boolean;
  templatesFailed: boolean;
  loading: boolean;
  onRetry: () => void;
  moreHosts: PickerMore;
  moreTemplates: PickerMore;
  onHosts: (next: string[]) => void;
  onTemplates: (next: string[]) => void;
}) {
  const { t } = useTranslation(["sdkKeys", "credentials"]);
  if (hostsFailed || templatesFailed) {
    return (
      <InlineRetry
        variant="destructive"
        message={t("sdkKeys:form.resourcesFailed")}
        onRetry={onRetry}
      />
    );
  }
  if (loading) return <SkeletonList count={2} className="rounded-xl border" />;
  const offered = hostIds.length
    ? selectableTemplates(templates, hostIds)
    : templates.filter((item) => item.retiredAt == null);
  const selectedHosts = new Set(hostIds);
  const hostLabels = new Map(hosts.map((host) => [host.id, host.label]));
  return (
    <div className="flex min-w-0 flex-col gap-3">
      <fieldset className="flex min-w-0 flex-col gap-1">
        <legend className="text-sm font-medium">{t("sdkKeys:form.hosts")}</legend>
        {hosts.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("sdkKeys:form.noHosts")}</p>
        ) : (
          hosts.map((host) => (
            <label key={host.id} className="flex min-h-11 items-center gap-3 text-sm">
              <Checkbox
                name="hostIds"
                value={host.id}
                checked={hostIds.includes(host.id)}
                onCheckedChange={(checked) => onHosts(toggle(hostIds, host.id, checked))}
              />
              <span className="min-w-0 truncate">
                <ResourceIdentity label={host.label} slug={host.slug} />
              </span>
            </label>
          ))
        )}
        <LoadMore {...moreHosts} label={t("sdkKeys:form.moreHosts")} />
      </fieldset>
      <fieldset className="flex min-w-0 flex-col gap-1">
        <legend className="text-sm font-medium">{t("sdkKeys:form.templates")}</legend>
        {offered.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            {hostIds.length === 0 ? t("sdkKeys:form.pickHostFirst") : t("sdkKeys:form.noTemplates")}
          </p>
        ) : (
          offered.map((template) => (
            <label key={template.id} className="flex min-h-11 items-center gap-3 text-sm">
              <Checkbox
                name="templateRevisionIds"
                value={template.id}
                checked={templateRevisionIds.includes(template.id)}
                onCheckedChange={(checked) =>
                  onTemplates(toggle(templateRevisionIds, template.id, checked))
                }
              />
              <span className="min-w-0 break-words">
                <ResourceIdentity label={template.label} slug={template.slug} />
                <span className="block break-all font-mono text-xs">{template.id}</span>
                {template.availability.flatMap((entry) =>
                  selectedHosts.has(entry.hostId)
                    ? [
                        <span
                          key={entry.hostId}
                          className="block break-words text-xs text-muted-foreground"
                        >
                          {translateText(t, "sdkKeys:form.association", {
                            host: hostLabels.get(entry.hostId) ?? entry.hostId,
                            status: t(`sdkKeys:form.availability.${entry.status}`),
                          })}
                        </span>,
                      ]
                    : [],
                )}
              </span>
            </label>
          ))
        )}
        <LoadMore {...moreTemplates} label={t("sdkKeys:form.moreTemplates")} />
      </fieldset>
    </div>
  );
}

function PoolGrantPicker({
  pools,
  query,
  selected,
  onChange,
}: {
  pools: readonly {
    id: string;
    label: string;
    slug: string;
    owner?: { id: string; name: string };
  }[];
  query: {
    isPending: boolean;
    isError: boolean;
    refetch: () => unknown;
    hasNextPage: boolean;
    isFetchingNextPage: boolean;
    fetchNextPage: () => unknown;
  };
  selected: readonly string[];
  onChange: (value: readonly string[]) => void;
}) {
  const { t } = useTranslation(["sdkKeys", "common"]);
  return (
    <fieldset className="flex flex-col gap-2">
      <legend className="text-sm font-medium">{t("sdkKeys:form.pools")}</legend>
      <p className="text-xs text-muted-foreground">{t("sdkKeys:form.poolsHint")}</p>
      {query.isPending ? <SkeletonList count={1} /> : null}
      {query.isError ? (
        <InlineRetry
          message={t("sdkKeys:form.resourcesFailed")}
          onRetry={() => void query.refetch()}
        />
      ) : null}
      {pools.map((pool) => (
        <label key={pool.id} className="flex min-h-11 items-center gap-3">
          <Checkbox
            checked={selected.includes(pool.id)}
            onCheckedChange={(checked) => onChange(toggle(selected, pool.id, checked))}
          />
          <span className="min-w-0 break-words">
            <ResourceIdentity label={pool.label} slug={pool.slug} />
            <span className="block">
              <BidiText>{pool.owner?.name ?? t("sdkKeys:form.ownedPool")}</BidiText>
            </span>
            <span className="block break-all font-mono text-xs">{pool.id}</span>
          </span>
        </label>
      ))}
      <LoadMore
        hasNextPage={query.hasNextPage}
        isFetchingNextPage={query.isFetchingNextPage}
        onLoadMore={() => void query.fetchNextPage()}
        label={t("sdkKeys:form.morePools")}
      />
    </fieldset>
  );
}

/** The CLI logins an allowlist key reaches (paged; required with credentials:use). */
function LoginAllowlistPicker({
  query: logins,
  rows,
  selected,
  required,
  onChange,
}: {
  query: UseInfiniteQueryResult<InfiniteData<LoginPage>>;
  rows: LoginPage["items"];
  selected: readonly string[];
  required: boolean;
  onChange: (next: string[]) => void;
}) {
  const { t } = useTranslation(["sdkKeys"]);
  return (
    <fieldset className="flex min-w-0 flex-col gap-1" data-login-allowlist="">
      <legend className="text-sm font-medium">{t("sdkKeys:form.logins")}</legend>
      <p className="text-xs text-muted-foreground">
        {required ? t("sdkKeys:form.loginsRequired") : t("sdkKeys:form.loginsHint")}
      </p>
      {logins.isPending ? <SkeletonList count={1} className="rounded-xl border" /> : null}
      {logins.isError ? (
        <InlineRetry
          variant="destructive"
          message={t("sdkKeys:form.loginsFailed")}
          onRetry={() => void logins.refetch()}
        />
      ) : null}
      {!logins.isPending && !logins.isError && rows.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t("sdkKeys:form.noLogins")}</p>
      ) : null}
      {rows.map((login) => (
        <label key={login.id} className="flex min-h-11 items-center gap-3 text-sm">
          <Checkbox
            name="credentialIds"
            value={login.id}
            checked={selected.includes(login.id)}
            onCheckedChange={(checked) => onChange(toggle(selected, login.id, checked === true))}
          />
          <span className="min-w-0 break-words">
            <BidiText>{login.name}</BidiText>
          </span>
        </label>
      ))}
      <LoadMore
        hasNextPage={rows.length > 0 && logins.hasNextPage}
        isFetchingNextPage={logins.isFetchingNextPage}
        onLoadMore={() => void logins.fetchNextPage()}
        label={t("sdkKeys:form.moreLogins")}
      />
    </fieldset>
  );
}
