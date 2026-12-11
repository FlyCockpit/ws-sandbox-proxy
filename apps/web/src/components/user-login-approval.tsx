import { useForm, useStore } from "@tanstack/react-form";
import { useInfiniteQuery } from "@tanstack/react-query";
import {
  USER_LOGIN_CREDENTIAL_IDS_MAX,
  USER_LOGIN_EXPIRY_DAYS,
  USER_LOGIN_MAX_LIVE_SANDBOXES,
  USER_LOGIN_POOL_IDS_MAX,
  type UserLoginGrant,
  userLoginGrantWidening,
} from "@wssp/config/user-device-login";
import { BidiText } from "@wssp/ui/components/bidi-text";
import { Button } from "@wssp/ui/components/button";
import { Checkbox } from "@wssp/ui/components/checkbox";
import { Label } from "@wssp/ui/components/label";
import { RadioGroup, RadioGroupItem } from "@wssp/ui/components/radio-group";
import { SelectItem } from "@wssp/ui/components/select";
import { Skeleton } from "@wssp/ui/components/skeleton";
import { FieldError, TextField } from "@wssp/ui/components/text-field";
import { focusFirstInvalidField } from "@wssp/ui/lib/focus-first-invalid";
import type { TFunction } from "i18next";
import { TriangleAlert } from "lucide-react";
import { useId, useRef, useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import { z } from "zod";
import { FormSelect } from "@/components/form-select";
import { InlineRetry } from "@/components/inline-retry";
import { LoadMore } from "@/components/load-more";
import { ResourceIdentity } from "@/components/resource-identity";
import { isolateDisplayList, isolateDisplayText } from "@/i18n/interpolation";
import { displayTextCheck } from "@/lib/display-text";
import {
  draftFromRequest,
  draftMaxLiveSandboxes,
  requestAsUserLoginRequest,
  resolvedRequestedCredentialIds,
  resolvedRequestedPoolIds,
  type UserLoginDraft,
  type UserLoginRequested,
  userLoginDraftGap,
  userLoginGrantFromDraft,
  userLoginGrantSummary,
} from "@/lib/user-login-grant";
import { orpc } from "@/utils/orpc";

/** The pool picker pages usable pools with Load more (the procedure's page maximum). */
const POOL_PAGE_LIMIT = 100;

const ACCESS = ["read", "write"] as const satisfies readonly UserLoginGrant["access"][];
const POOL_MODES = [
  "ALL_USABLE",
  "SELECTED",
] as const satisfies readonly UserLoginGrant["poolMode"][];

function draftSchema(t: TFunction<"auth">) {
  return z
    .object({
      name: z
        .string()
        .superRefine(displayTextCheck(t))
        .trim()
        .min(1, t("device.user.nameRequired"))
        .max(120, t("device.user.nameTooLong")),
      access: z
        .enum(["", ...ACCESS])
        .refine((access) => access !== "", t("device.user.chooseAccess")),
      templates: z.boolean(),
      templatesRetire: z.boolean(),
      credentialsRead: z.boolean(),
      credentialsWrite: z.boolean(),
      credentialsUse: z.enum(["none", "selected", "all"]),
      credentialIds: z.array(z.string()),
      poolMode: z.enum(POOL_MODES),
      poolIds: z.array(z.string()),
      ownSandboxesOnly: z.boolean(),
      maxLiveSandboxes: z.string().refine(
        (text) => {
          const limit = draftMaxLiveSandboxes(text);
          return (
            limit === null ||
            (limit !== undefined && limit >= 1 && limit <= USER_LOGIN_MAX_LIVE_SANDBOXES)
          );
        },
        t("device.user.maxLiveInvalid", { max: USER_LOGIN_MAX_LIVE_SANDBOXES }),
      ),
      expiresInDays: z.string(),
    })
    .superRefine((draft, context) => {
      if (draft.credentialsUse === "selected") {
        if (draft.credentialIds.length === 0)
          context.addIssue({
            code: "custom",
            path: ["credentialIds"],
            message: t("device.user.credentialsRequired"),
          });
        else if (draft.credentialIds.length > USER_LOGIN_CREDENTIAL_IDS_MAX)
          context.addIssue({
            code: "custom",
            path: ["credentialIds"],
            message: t("device.user.credentialsTooMany", { count: USER_LOGIN_CREDENTIAL_IDS_MAX }),
          });
      }
      if (draft.poolMode !== "SELECTED") return;
      if (draft.poolIds.length === 0)
        context.addIssue({
          code: "custom",
          path: ["poolIds"],
          message: t("device.user.poolsRequired"),
        });
      else if (draft.poolIds.length > USER_LOGIN_POOL_IDS_MAX)
        context.addIssue({
          code: "custom",
          path: ["poolIds"],
          message: t("device.user.poolsTooMany", { count: USER_LOGIN_POOL_IDS_MAX }),
        });
    });
}

export type UserLoginApprovalProps = {
  /** False until the claim and request summary have settled for this request. */
  actionsEnabled: boolean;
  approving: boolean;
  denying: boolean;
  refusal?: string | null;
  /** Called with a grant that parses with `userLoginGrantSchema`. */
  onApprove: (grant: UserLoginGrant, confirmWiden: true | undefined, summary: string) => void;
  requested?: UserLoginRequested;
  onDeny: () => void;
};

/**
 * A ref the CLI sent, as typed (not a name we resolved). A component child,
 * never a Trans value: values are parsed as markup by Trans.
 */
function UnresolvedRef({ value }: { value: string }) {
  return (
    <code>
      <BidiText>{value}</BidiText>
    </code>
  );
}

/** "label (slug)" for display, each part its own bidi isolate. */
function poolDisplayName(pool: { label: string; slug: string }): string {
  return `${isolateDisplayText(pool.label)} (${isolateDisplayText(pool.slug)})`;
}

/**
 * `wssp login` (user login) approval: the approver alone chooses what the
 * minted `/v1` key may do, starting from the CLI request.
 */
export function UserLoginApproval({
  requested,
  actionsEnabled,
  approving,
  denying,
  refusal,
  onApprove,
  onDeny,
}: UserLoginApprovalProps) {
  const { t } = useTranslation("auth");
  const { t: tSdk } = useTranslation("sdkKeys");
  const expiryId = useId();
  const accessLabelId = useId();
  const credentialsUseLabelId = useId();
  const poolModeLabelId = useId();
  const [confirmedGrant, setConfirmedGrant] = useState<string | null>(null);
  const [confirmError, setConfirmError] = useState(false);
  const confirmRef = useRef<HTMLButtonElement>(null);
  const formRef = useRef<HTMLFormElement>(null);
  const confirmErrorId = useId();
  const requestedPoolIds = resolvedRequestedPoolIds(requested);
  const requestedCredentialIds = resolvedRequestedCredentialIds(requested);
  const request = requestAsUserLoginRequest(requested);
  const form = useForm({
    defaultValues: draftFromRequest(requested),
    validators: { onSubmit: draftSchema(t) },
    onSubmitInvalid: () => focusFirstInvalidField(formRef.current),
    onSubmit: ({ value }) => {
      const grant = userLoginGrantFromDraft(value);
      if (!grant) return;
      const wider = userLoginGrantWidening(
        request,
        grant,
        requestedPoolIds,
        requestedCredentialIds,
      );
      if (wider.length && confirmedGrant !== JSON.stringify(grant)) {
        setConfirmError(true);
        confirmRef.current?.focus();
        return;
      }
      setConfirmError(false);
      onApprove(
        grant,
        wider.length ? true : undefined,
        userLoginGrantSummary(t, grant, poolNames, credentialNames),
      );
    },
  });
  const draft = useStore(form.store, (state) => state.values);
  const { poolMode, credentialsUse } = draft;
  const pools = useUsablePools(poolMode === "SELECTED");
  const credentials = useOwnedCredentials(
    draft.access === "write" && credentialsUse === "selected",
  );
  const poolNames = new Map<string, string>();
  for (const { pool } of requested?.pools ?? []) {
    if (pool) poolNames.set(pool.id, poolDisplayName(pool));
  }
  for (const pool of pools.data?.pages.flatMap((page) => page.items) ?? []) {
    poolNames.set(pool.id, poolDisplayName(pool));
  }
  const credentialNames = new Map<string, string>();
  if (Array.isArray(requested?.credentialsUse)) {
    for (const { credential } of requested.credentialsUse) {
      if (credential) credentialNames.set(credential.id, credential.name);
    }
  }
  for (const login of credentials.data?.pages.flatMap((page) => page.items) ?? []) {
    credentialNames.set(login.id, login.name);
  }
  const grant = userLoginGrantFromDraft(draft);
  const draftGap = userLoginDraftGap(draft);
  const widened = grant
    ? userLoginGrantWidening(request, grant, requestedPoolIds, requestedCredentialIds)
    : [];
  const confirmed = grant !== null && confirmedGrant === JSON.stringify(grant);

  return (
    <form
      ref={formRef}
      noValidate
      className="flex min-w-0 flex-col gap-5"
      onKeyDown={(event) => {
        if (
          event.key === "Enter" &&
          event.target instanceof HTMLInputElement &&
          !["checkbox", "radio", "submit", "button"].includes(event.target.type)
        )
          event.preventDefault();
      }}
      onSubmit={(event) => {
        event.preventDefault();
        event.stopPropagation();
        if (actionsEnabled && draft.access) void form.handleSubmit();
      }}
    >
      <RequestedLoginNote requested={requested} />
      <div
        role="note"
        data-user-login-warning=""
        className="flex gap-2 rounded-lg border border-amber-500/50 p-3 text-sm text-amber-800 dark:text-amber-300"
      >
        <TriangleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
        <div className="min-w-0 space-y-1">
          <p className="font-medium">{t("device.user.warningTitle")}</p>
          <p>
            <Trans
              t={t}
              i18nKey="device.user.warning"
              components={{ code: <code className="whitespace-nowrap" /> }}
            />
          </p>
        </div>
      </div>

      <form.Field name="name">
        {(field) => (
          <TextField
            inputClassName="min-h-11"
            field={field}
            label={t("device.user.nameLabel")}
            description={t("device.user.nameHint")}
            autoComplete="off"
            inputMode="text"
            maxLength={120}
          />
        )}
      </form.Field>

      <form.Field name="access">
        {(field) => (
          <div className="flex min-w-0 flex-col gap-1">
            <p id={accessLabelId} className="text-sm font-medium">
              {t("device.user.accessLabel")}
            </p>
            <RadioGroup
              className="gap-2"
              aria-labelledby={accessLabelId}
              name="access"
              value={field.state.value}
              onValueChange={(value: UserLoginDraft["access"]) => {
                if (value === "read") {
                  form.setFieldValue("templates", false);
                  form.setFieldValue("templatesRetire", false);
                  form.setFieldValue("credentialsRead", false);
                  form.setFieldValue("credentialsWrite", false);
                  form.setFieldValue("credentialsUse", "none");
                  form.setFieldValue("credentialIds", []);
                }
                field.handleChange(value);
              }}
            >
              {ACCESS.map((option) => (
                <label
                  key={option}
                  data-access-option={option}
                  className="flex min-h-11 cursor-pointer items-start gap-3 rounded-md border p-3 text-sm has-[[data-checked]]:border-primary has-[[data-checked]]:bg-primary/10"
                >
                  <RadioGroupItem value={option} className="mt-1 after:hidden" />
                  <span className="min-w-0">
                    <span className="block">
                      {t(`device.user.access.${option}`)}{" "}
                      {requested?.access === option ? (
                        <span className="rounded border px-1 text-xs">
                          {t("device.user.requestedBadge")}
                        </span>
                      ) : null}
                    </span>
                    <span className="block text-xs text-muted-foreground">
                      <Trans
                        t={t}
                        i18nKey={`device.user.accessHint.${option}`}
                        components={{ code: <code className="whitespace-nowrap" /> }}
                      />
                    </span>
                  </span>
                </label>
              ))}
            </RadioGroup>
            <p className="text-xs text-muted-foreground">{t("device.user.accessNever")}</p>
          </div>
        )}
      </form.Field>

      {draft.access === "write" ? (
        <div className="flex min-w-0 flex-col gap-3">
          <form.Field name="templates">
            {(field) => (
              <div className="flex min-w-0 flex-col gap-1">
                <label className="flex min-h-11 cursor-pointer items-center gap-3 text-sm">
                  <Checkbox
                    checked={field.state.value}
                    onCheckedChange={(value) => field.handleChange(value === true)}
                  />
                  <span>{t("device.user.templates")}</span>
                </label>
                <p className="text-xs text-muted-foreground">{t("device.user.templatesHint")}</p>
              </div>
            )}
          </form.Field>
          <form.Field name="templatesRetire">
            {(field) => (
              <div className="flex min-w-0 flex-col gap-1">
                <label className="flex min-h-11 cursor-pointer items-center gap-3 text-sm">
                  <Checkbox
                    checked={field.state.value}
                    onCheckedChange={(value) => field.handleChange(value === true)}
                  />
                  <span>{t("device.user.templatesRetire")}</span>
                </label>
                <p className="text-xs text-muted-foreground">
                  {t("device.user.templatesRetireHint")}
                </p>
              </div>
            )}
          </form.Field>
          <form.Field name="credentialsRead">
            {(field) => (
              <div className="flex min-w-0 flex-col gap-1">
                <label className="flex min-h-11 cursor-pointer items-center gap-3 text-sm">
                  <Checkbox
                    checked={field.state.value}
                    onCheckedChange={(value) => field.handleChange(value === true)}
                  />
                  <span>{t("device.user.credentialsRead")}</span>
                </label>
                <p className="text-xs text-muted-foreground">
                  {t("device.user.credentialsReadHint")}
                </p>
              </div>
            )}
          </form.Field>
          <form.Field name="credentialsWrite">
            {(field) => (
              <div className="flex min-w-0 flex-col gap-1">
                <label className="flex min-h-11 cursor-pointer items-center gap-3 text-sm">
                  <Checkbox
                    checked={field.state.value}
                    onCheckedChange={(value) => field.handleChange(value === true)}
                  />
                  <span>{t("device.user.credentialsWrite")}</span>
                </label>
                <p className="text-xs text-muted-foreground">
                  {t("device.user.credentialsWriteHint")}
                </p>
              </div>
            )}
          </form.Field>
          <form.Field name="credentialsUse">
            {(field) => (
              <div className="flex min-w-0 flex-col gap-2">
                <p id={credentialsUseLabelId} className="text-sm font-medium">
                  {t("device.user.credentialsUse")}
                </p>
                <p className="text-xs text-muted-foreground">
                  {t("device.user.credentialsUseHint")}
                </p>
                <RadioGroup
                  className="gap-2"
                  aria-labelledby={credentialsUseLabelId}
                  name="credentialsUse"
                  value={field.state.value}
                  onValueChange={(value: UserLoginDraft["credentialsUse"]) =>
                    field.handleChange(value)
                  }
                >
                  {(["none", "selected"] as const).map((option) => (
                    <label
                      key={option}
                      data-credentials-use-option={option}
                      className="flex min-h-11 cursor-pointer items-center gap-3 rounded-md border p-3 text-sm has-[[data-checked]]:border-primary has-[[data-checked]]:bg-primary/10"
                    >
                      <RadioGroupItem value={option} />
                      <span className="min-w-0">
                        {t(`device.user.credentialsUseMode.${option}`)}{" "}
                        {option === "selected" && Array.isArray(requested?.credentialsUse) ? (
                          <span className="rounded border px-1 text-xs">
                            {t("device.user.requestedBadge")}
                          </span>
                        ) : null}
                      </span>
                    </label>
                  ))}
                  {field.state.value === "selected" ? (
                    <div className="flex min-w-0 flex-col gap-2 pl-2">
                      <form.Field name="credentialIds">
                        {(idsField) => (
                          <UserLoginCredentialPicker
                            credentials={credentials}
                            selected={idsField.state.value}
                            onChange={idsField.handleChange}
                            errors={idsField.state.meta.errors}
                          />
                        )}
                      </form.Field>
                      <p
                        role="note"
                        data-credentials-use-disclosure=""
                        className="rounded-lg border border-amber-500/50 p-3 text-sm text-amber-800 dark:text-amber-300"
                      >
                        {tSdk("form.credentialsUseDisclosure")}
                      </p>
                    </div>
                  ) : null}
                  <div
                    data-credentials-use-all-section=""
                    className="flex min-w-0 flex-col gap-2 rounded-lg border border-amber-500/50 p-3"
                  >
                    <p className="text-xs font-medium text-amber-800 dark:text-amber-300">
                      {t("device.user.credentialsUseAllTitle")}
                    </p>
                    <label
                      data-credentials-use-option="all"
                      className="flex min-h-11 cursor-pointer items-start gap-3 rounded-md border p-3 text-sm has-[[data-checked]]:border-amber-600 has-[[data-checked]]:bg-amber-500/10"
                    >
                      <RadioGroupItem value="all" className="mt-1 after:hidden" />
                      <span className="min-w-0">
                        <span className="block">
                          {t("device.user.credentialsUseMode.all")}{" "}
                          {requested?.credentialsUse === "all" ? (
                            <span className="rounded border px-1 text-xs">
                              {t("device.user.requestedBadge")}
                            </span>
                          ) : null}
                        </span>
                        <span className="block text-xs text-muted-foreground">
                          {t("device.user.credentialsUseAllHint")}
                        </span>
                      </span>
                    </label>
                    {field.state.value === "all" ? (
                      <div
                        role="note"
                        data-credentials-use-disclosure=""
                        data-credentials-use-all-warning=""
                        className="flex gap-2 rounded-md border border-amber-500/50 bg-amber-500/10 p-3 text-sm text-amber-800 dark:text-amber-300"
                      >
                        <TriangleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
                        <div className="min-w-0 space-y-1">
                          <p>{t("device.user.credentialsUseAllWarning")}</p>
                          <p>{tSdk("form.credentialsUseDisclosure")}</p>
                        </div>
                      </div>
                    ) : null}
                  </div>
                </RadioGroup>
              </div>
            )}
          </form.Field>
        </div>
      ) : null}

      <form.Field name="poolMode">
        {(field) => (
          <div className="flex min-w-0 flex-col gap-1">
            <p id={poolModeLabelId} className="text-sm font-medium">
              {t("device.user.poolsLabel")}
            </p>
            <RadioGroup
              className="gap-2"
              aria-labelledby={poolModeLabelId}
              name="poolMode"
              value={field.state.value}
              onValueChange={(value: UserLoginDraft["poolMode"]) => field.handleChange(value)}
            >
              {POOL_MODES.map((option) => (
                <label
                  key={option}
                  className="flex min-h-11 cursor-pointer items-center gap-3 rounded-md border p-3 text-sm has-[[data-checked]]:border-primary has-[[data-checked]]:bg-primary/10"
                >
                  <RadioGroupItem value={option} />
                  <span className="min-w-0">
                    {t(`device.user.poolMode.${option}`)}{" "}
                    {requested?.pools && option === "SELECTED" ? (
                      <span className="rounded border px-1 text-xs">
                        {t("device.user.requestedBadge")}
                      </span>
                    ) : null}
                  </span>
                </label>
              ))}
            </RadioGroup>
          </div>
        )}
      </form.Field>

      {poolMode === "SELECTED" ? (
        <form.Field name="poolIds">
          {(field) => (
            <UserLoginPoolPicker
              pools={pools}
              selected={field.state.value}
              onChange={field.handleChange}
              errors={field.state.meta.errors}
            />
          )}
        </form.Field>
      ) : null}

      <form.Field name="ownSandboxesOnly">
        {(field) => (
          <div className="flex min-w-0 flex-col gap-1">
            <label className="flex min-h-11 items-center gap-3 text-sm">
              <Checkbox
                checked={field.state.value}
                onCheckedChange={(value) => field.handleChange(value === true)}
              />
              <span>{t("device.user.ownSandboxesOnly")}</span>
            </label>
            <p className="text-xs text-muted-foreground">{t("device.user.ownSandboxesOnlyHint")}</p>
          </div>
        )}
      </form.Field>

      <form.Field name="maxLiveSandboxes">
        {(field) => (
          <TextField
            inputClassName="min-h-11"
            field={field}
            // Text, not number: a number input reports a half-typed value such
            // as `1e` as "", which would read as "no limit".
            type="text"
            inputMode="numeric"
            label={t("device.user.maxLiveLabel")}
            description={t("device.user.maxLiveHint")}
            autoComplete="off"
          />
        )}
      </form.Field>

      <form.Field name="expiresInDays">
        {(field) => (
          <div className="flex min-w-0 flex-col gap-2">
            <Label htmlFor={expiryId}>{t("device.user.expiryLabel")}</Label>
            <FormSelect
              id={expiryId}
              className="min-h-11"
              value={field.state.value}
              onValueChange={field.handleChange}
            >
              {USER_LOGIN_EXPIRY_DAYS.map((days) => (
                <SelectItem key={days} value={String(days)}>
                  {t("device.user.expiryDays", { count: days })}
                </SelectItem>
              ))}
            </FormSelect>
          </div>
        )}
      </form.Field>

      <p aria-live="polite" className="break-words text-sm" data-grant-summary="">
        {grant
          ? t("device.user.willApprove", {
              summary: userLoginGrantSummary(t, grant, poolNames, credentialNames),
            })
          : draftGap
            ? t(`device.user.summaryGap.${draftGap}`)
            : t("device.user.chooseAccess")}
      </p>
      {widened.length > 0 ? (
        <div className="space-y-2 rounded-md border border-destructive p-3 text-sm">
          <p>{t("device.user.widenWarning")}</p>
          <ul className="list-inside list-disc">
            {widened.map((item) => (
              <li key={item}>{t(`device.user.widening.${item}`)}</li>
            ))}
          </ul>
          <label className="flex min-h-11 cursor-pointer items-center gap-3">
            <Checkbox
              ref={confirmRef}
              checked={confirmed}
              aria-required="true"
              aria-invalid={confirmError && !confirmed}
              aria-describedby={confirmError && !confirmed ? confirmErrorId : undefined}
              onCheckedChange={(checked) => {
                setConfirmedGrant(checked && grant ? JSON.stringify(grant) : null);
                setConfirmError(false);
              }}
            />
            <span>{t("device.user.confirmWiden")}</span>
          </label>
          {confirmError && !confirmed ? (
            <p id={confirmErrorId} role="alert" className="text-destructive">
              {t("device.user.confirmWidenRequired")}
            </p>
          ) : null}
        </div>
      ) : null}
      {refusal ? (
        <p role="alert" aria-live="assertive" className="text-sm text-destructive">
          {refusal}
        </p>
      ) : null}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" className="min-h-[44px]" disabled={!actionsEnabled || !draft.access}>
          {approving
            ? t("device.approving")
            : draft.access
              ? t(`device.user.approveAccess.${draft.access}`)
              : t("device.user.approve")}
        </Button>
        <Button
          type="button"
          variant="outline"
          className="min-h-[44px]"
          disabled={!actionsEnabled}
          onClick={onDeny}
        >
          {denying ? t("device.denying") : t("device.deny")}
        </Button>
      </div>
    </form>
  );
}

function useUsablePools(enabled: boolean) {
  return useInfiniteQuery({
    ...orpc.sandboxPools.listUsable.infiniteOptions({
      input: (cursor: string | undefined) => ({ limit: POOL_PAGE_LIMIT, cursor }),
      initialPageParam: undefined as string | undefined,
      getNextPageParam: (page: { nextCursor: string | null }) => page.nextCursor ?? undefined,
    }),
    enabled,
    meta: { skipGlobalErrorToast: true },
  });
}

/** Usable pools, loaded only once "Only selected pools" is chosen. */
function UserLoginPoolPicker({
  pools,
  selected,
  onChange,
  errors,
}: {
  pools: ReturnType<typeof useUsablePools>;
  selected: readonly string[];
  onChange: (value: string[]) => void;
  errors: readonly unknown[];
}) {
  const { t } = useTranslation("auth");
  const errorId = useId();
  const items = pools.data?.pages.flatMap((page) => page.items) ?? [];
  const toggle = (id: string, on: boolean) =>
    onChange(
      on
        ? [...selected.filter((value) => value !== id), id]
        : selected.filter((value) => value !== id),
    );

  return (
    <fieldset
      className="flex min-w-0 flex-col gap-1"
      aria-describedby={errors.length > 0 ? errorId : undefined}
      // An empty selection is the group's error: submit focuses the group
      // itself, which works even while its list is loading or empty.
      aria-invalid={errors.length > 0 || undefined}
      tabIndex={-1}
    >
      <legend className="sr-only">{t("device.user.poolMode.SELECTED")}</legend>
      {selected.length > 0 ? (
        // Also clears a selected pool that disappeared from the list (lost
        // access): its checkbox is gone, the selection must not be stuck.
        <Button
          type="button"
          variant="ghost"
          className="min-h-11 self-start"
          onClick={() => onChange([])}
        >
          {t("device.user.poolsClear", { count: selected.length })}
        </Button>
      ) : null}
      {pools.isPending ? (
        <div className="flex flex-col gap-2" aria-hidden="true" data-pools-loading="">
          {[0, 1, 2].map((row) => (
            <div key={row} className="flex min-h-11 items-center gap-3">
              <Skeleton className="size-4 rounded-sm" />
              <Skeleton className="h-4 w-2/3" />
            </div>
          ))}
        </div>
      ) : pools.isError && !pools.data ? (
        <InlineRetry
          message={t("device.user.poolsLoadError")}
          onRetry={() => void pools.refetch()}
        />
      ) : items.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t("device.user.poolsEmpty")}</p>
      ) : (
        items.map((pool) => (
          <label
            key={pool.id}
            data-pool-id={pool.id}
            className="flex min-h-11 items-center gap-3 text-sm"
          >
            <Checkbox
              checked={selected.includes(pool.id)}
              onCheckedChange={(checked) => toggle(pool.id, checked === true)}
            />
            <span className="min-w-0 break-words">
              <ResourceIdentity label={pool.label} slug={pool.slug} />
              <span className="block text-xs text-muted-foreground">
                {"owner" in pool && pool.owner ? (
                  <BidiText>{pool.owner.name}</BidiText>
                ) : (
                  t("device.user.ownedPool")
                )}
              </span>
            </span>
          </label>
        ))
      )}
      {/* Loaded choices stay usable when a later page (or a refetch) fails. */}
      {pools.isError && pools.data ? (
        <InlineRetry
          message={t("device.user.poolsLoadError")}
          onRetry={() =>
            void (pools.isFetchNextPageError ? pools.fetchNextPage() : pools.refetch())
          }
        />
      ) : null}
      <LoadMore
        hasNextPage={pools.hasNextPage}
        isFetchingNextPage={pools.isFetchingNextPage}
        onLoadMore={() => void pools.fetchNextPage()}
      />
      <FieldError id={errorId} errors={errors} />
    </fieldset>
  );
}

function useOwnedCredentials(enabled: boolean) {
  return useInfiniteQuery({
    ...orpc.logins.listLogins.infiniteOptions({
      input: (cursor: string | undefined) => ({ limit: POOL_PAGE_LIMIT, cursor }),
      initialPageParam: undefined as string | undefined,
      getNextPageParam: (page: { nextCursor: string | null }) => page.nextCursor ?? undefined,
    }),
    enabled,
    meta: { skipGlobalErrorToast: true },
  });
}

function UserLoginCredentialPicker({
  credentials,
  selected,
  onChange,
  errors,
}: {
  credentials: ReturnType<typeof useOwnedCredentials>;
  selected: readonly string[];
  onChange: (value: string[]) => void;
  errors: readonly unknown[];
}) {
  const { t } = useTranslation("auth");
  const errorId = useId();
  const items = credentials.data?.pages.flatMap((page) => page.items) ?? [];
  const toggle = (id: string, on: boolean) =>
    onChange(
      on
        ? [...selected.filter((value) => value !== id), id]
        : selected.filter((value) => value !== id),
    );

  return (
    <fieldset
      data-credentials-use-picker=""
      className="flex min-w-0 flex-col gap-1"
      aria-describedby={errors.length > 0 ? errorId : undefined}
      // An empty selection is the group's error: submit focuses the group
      // itself, which works even while its list is loading or empty.
      aria-invalid={errors.length > 0 || undefined}
      tabIndex={-1}
    >
      <legend className="sr-only">{t("device.user.credentialsUseMode.selected")}</legend>
      {selected.length > 0 ? (
        <Button
          type="button"
          variant="ghost"
          className="min-h-11 self-start"
          onClick={() => onChange([])}
        >
          {t("device.user.credentialsClear", { count: selected.length })}
        </Button>
      ) : null}
      {credentials.isPending ? (
        <div className="flex flex-col gap-2" aria-hidden="true" data-credentials-loading="">
          {[0, 1].map((row) => (
            <div key={row} className="flex min-h-11 items-center gap-3">
              <Skeleton className="size-4 rounded-sm" />
              <Skeleton className="h-4 w-2/3" />
            </div>
          ))}
        </div>
      ) : credentials.isError && !credentials.data ? (
        <InlineRetry
          message={t("device.user.credentialsLoadError")}
          onRetry={() => void credentials.refetch()}
        />
      ) : items.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t("device.user.credentialsEmpty")}</p>
      ) : (
        items.map((login) => (
          <label
            key={login.id}
            data-credential-id={login.id}
            className="flex min-h-11 items-center gap-3 text-sm"
          >
            <Checkbox
              checked={selected.includes(login.id)}
              onCheckedChange={(checked) => toggle(login.id, checked === true)}
            />
            <span className="min-w-0 break-words">
              <BidiText>{login.name}</BidiText>
            </span>
          </label>
        ))
      )}
      {credentials.isError && credentials.data ? (
        <InlineRetry
          message={t("device.user.credentialsLoadError")}
          onRetry={() =>
            void (credentials.isFetchNextPageError
              ? credentials.fetchNextPage()
              : credentials.refetch())
          }
        />
      ) : null}
      <LoadMore
        hasNextPage={credentials.hasNextPage}
        isFetchingNextPage={credentials.isFetchingNextPage}
        onLoadMore={() => void credentials.fetchNextPage()}
      />
      <FieldError id={errorId} errors={errors} />
    </fieldset>
  );
}

function RequestedLoginNote({ requested }: { requested?: UserLoginRequested }) {
  const { t } = useTranslation("auth");
  const specific = requested && Object.values(requested).some((value) => value !== undefined);
  const items = requested
    ? [
        requested.access ? t(`device.user.requestAccess.${requested.access}`) : null,
        requested.templates ? t("device.user.templates") : null,
        requested.templatesRetire ? t("device.user.templatesRetire") : null,
        requested.credentials?.includes("read") ? t("device.user.credentialsRead") : null,
        requested.credentials?.includes("write") ? t("device.user.credentialsWrite") : null,
        requested.credentialsUse === "all"
          ? t("device.user.credentialsUseAllRequested")
          : Array.isArray(requested.credentialsUse)
            ? t("device.user.summaryCredentialsUseSelected", {
                logins: isolateDisplayList(
                  requested.credentialsUse.map(({ ref, credential }) =>
                    credential ? credential.name : ref,
                  ),
                  ", ",
                ),
              })
            : null,
        requested.pools
          ? t("device.user.summaryPools", {
              pools: isolateDisplayList(
                requested.pools.map(({ ref, pool }) => (pool ? poolDisplayName(pool) : ref)),
                ", ",
              ),
            })
          : null,
        requested.ownSandboxesOnly ? t("device.user.ownSandboxesOnly") : null,
        requested.maxLiveSandboxes !== undefined
          ? t("device.user.requestLimit", { count: requested.maxLiveSandboxes })
          : null,
        requested.expiresInDays !== undefined
          ? t("device.user.requestExpiry", { count: requested.expiresInDays })
          : null,
      ].filter((item) => item !== null)
    : [];
  return (
    <div role="note" className="space-y-2 rounded-md border bg-muted/40 p-3 text-sm">
      {specific ? (
        <>
          <p className="font-medium">{t("device.user.requestTitle")}</p>
          <ul className="list-inside list-disc">
            {items.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </>
      ) : (
        <p>{t("device.user.noRequest")}</p>
      )}
      {Array.isArray(requested?.credentialsUse)
        ? requested.credentialsUse
            .filter(({ credential }) => credential === null)
            .map(({ ref }) => (
              <p key={ref} className="text-destructive">
                <Trans
                  t={t}
                  i18nKey="device.user.unresolvedCredential"
                  components={{ ref: <UnresolvedRef value={ref} /> }}
                />
              </p>
            ))
        : null}
      {requested?.pools
        ?.filter(({ pool }) => pool === null)
        .map(({ ref }) => (
          <p key={ref} className="text-destructive">
            <Trans
              t={t}
              i18nKey="device.user.unresolvedPool"
              components={{ ref: <UnresolvedRef value={ref} /> }}
            />
          </p>
        ))}
    </div>
  );
}
