import { useForm } from "@tanstack/react-form";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ADMIN_ERROR_CODES, TUNNEL_CONFIG_REFUSALS } from "@wssp/api/lib/admin-error-codes";
import { parseTunnelServerInput } from "@wssp/api/lib/tunnel-config-input";
import { Button } from "@wssp/ui/components/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@wssp/ui/components/card";
import { Checkbox } from "@wssp/ui/components/checkbox";
import { Label } from "@wssp/ui/components/label";
import { toast } from "@wssp/ui/components/sileo";
import { Skeleton } from "@wssp/ui/components/skeleton";
import { TextField } from "@wssp/ui/components/text-field";
import { focusFirstInvalidField } from "@wssp/ui/lib/focus-first-invalid";
import { Cable } from "lucide-react";
import { useId, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { z } from "zod";
import { AdvancedDetails } from "@/components/advanced-details";
import { InlineRetry } from "@/components/inline-retry";
import { adminProblem, adminProblemKey } from "@/lib/admin-errors";
import { orpc } from "@/utils/orpc";

import { AdminConfirmDialog } from "./admin-confirm-dialog";

type Refusal = (typeof TUNNEL_CONFIG_REFUSALS)[number];

/** The translation key for a failed save or clear, from the typed error. */
function tunnelProblemKey(error: unknown): string {
  const data =
    error && typeof error === "object" && "data" in error
      ? (error as { data?: { code?: unknown; reason?: unknown } }).data
      : undefined;
  if (
    data?.code === ADMIN_ERROR_CODES.tunnelConfigRefused &&
    (TUNNEL_CONFIG_REFUSALS as readonly unknown[]).includes(data.reason)
  )
    return `settings.tunnel.refused.${data.reason as Refusal}`;
  return adminProblemKey(adminProblem(error));
}

/**
 * Preview tunnels (optional): the tunnel server sandboxes' preview tunnels
 * use. The service credential is write-only; the card shows only whether
 * one is stored. Clearing deletes every tunnel and turns tunnels off.
 */
export function TunnelServerCard() {
  const { t } = useTranslation("admin");
  const queryClient = useQueryClient();
  const config = useQuery({
    ...orpc.adminTunnel.get.queryOptions(),
    meta: { skipGlobalErrorToast: true },
    // Turning off finishes in the background: follow it until the setting goes.
    refetchIntervalInBackground: false,
    refetchInterval: (current) => (current.state.data?.turningOff ? 5_000 : false),
  });
  const [problem, setProblem] = useState<string | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);
  const [removeNow, setRemoveNow] = useState(false);

  const refresh = () => void queryClient.invalidateQueries({ queryKey: orpc.adminTunnel.key() });
  const save = useMutation({
    ...orpc.adminTunnel.set.mutationOptions(),
    meta: { skipGlobalErrorToast: true },
    onMutate: () => setProblem(null),
    onError: (error: Error) => setProblem(tunnelProblemKey(error)),
  });
  const clear = useMutation({
    ...orpc.adminTunnel.clear.mutationOptions(),
    meta: { skipGlobalErrorToast: true },
    onMutate: () => setProblem(null),
    onSuccess: () => {
      toast.success(t("settings.tunnel.turningOff"));
      setConfirmClear(false);
      setRemoveNow(false);
      refresh();
    },
    onError: (error: Error) => setProblem(tunnelProblemKey(error)),
  });
  const body = (
    <>
      {config.isPending ? (
        <Skeleton className="h-40 w-full" />
      ) : config.isError ? (
        <InlineRetry
          className="py-6"
          message={t("admin:settings.tunnel.loadFailed")}
          onRetry={() => void config.refetch()}
        />
      ) : (
        <>
          <p className="text-sm" data-testid="tunnel-status">
            {config.data.turningOff
              ? t("admin:settings.tunnel.statusTurningOff", { total: config.data.tunnels.total })
              : config.data.configured
                ? t("admin:settings.tunnel.statusOn", {
                    url: config.data.apiUrl,
                    total: config.data.tunnels.total,
                    connected: config.data.tunnels.connected,
                  })
                : t("admin:settings.tunnel.statusOff")}
          </p>
          {!config.data.keyAvailable ? (
            <p className="text-sm text-destructive">{t("admin:settings.tunnel.keyMissing")}</p>
          ) : null}
          {config.data.turningOff ? (
            <Button
              type="button"
              variant="outline"
              className="min-h-[44px]"
              onClick={() => {
                setProblem(null);
                setRemoveNow(true);
                setConfirmClear(true);
              }}
            >
              {t("admin:settings.tunnel.removeNow")}
            </Button>
          ) : null}
          {config.data.turningOff ? null : (
            <TunnelServerForm
              // A saved or removed server starts the form over.
              key={config.data.configured ? "configured" : "new"}
              data={config.data}
              pending={save.isPending}
              onSave={async (value) => {
                await save.mutateAsync(value);
                toast.success(t("admin:settings.tunnel.saved"));
                refresh();
              }}
              onClear={() => {
                setProblem(null);
                setConfirmClear(true);
              }}
            />
          )}
          {problem && !confirmClear ? (
            <p role="alert" className="text-sm text-destructive">
              {t(`admin:${problem}`)}
            </p>
          ) : null}
        </>
      )}
    </>
  );
  // Optional and off: one closed line. Once a server is configured (or is
  // being turned off) the card is in full view again.
  const collapsed = config.isSuccess && !config.data.configured && !config.data.turningOff;
  return (
    <Card>
      {collapsed ? (
        <CardContent>
          <AdvancedDetails
            data-admin-tunnel-setup=""
            summary={t("admin:settings.tunnel.title")}
            preview={<span className="font-sans">{t("admin:settings.tunnel.offPreview")}</span>}
          >
            <p className="text-sm text-muted-foreground">
              {t("admin:settings.tunnel.description")}
            </p>
            {body}
          </AdvancedDetails>
        </CardContent>
      ) : (
        <>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Cable aria-hidden className="size-5" />
              {t("admin:settings.tunnel.title")}
            </CardTitle>
            <CardDescription>{t("admin:settings.tunnel.description")}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">{body}</CardContent>
        </>
      )}
      {confirmClear ? (
        <AdminConfirmDialog
          open
          onOpenChange={(open) => {
            if (!open) {
              setConfirmClear(false);
              setRemoveNow(false);
              setProblem(null);
            }
          }}
          title={t(
            removeNow
              ? "admin:settings.tunnel.removeNowTitle"
              : "admin:settings.tunnel.confirmTitle",
          )}
          description={t(
            removeNow
              ? "admin:settings.tunnel.removeNowDescription"
              : "admin:settings.tunnel.confirmDescription",
          )}
          confirmLabel={t(
            removeNow ? "admin:settings.tunnel.removeNow" : "admin:settings.tunnel.clear",
          )}
          pendingLabel={t("admin:settings.updating")}
          destructive
          isPending={clear.isPending}
          problem={problem ? t(`admin:${problem}`) : null}
          onConfirm={() => clear.mutate(removeNow ? { removeNow: true } : undefined)}
        />
      ) : null}
    </Card>
  );
}

type TunnelConfigView = {
  configured: boolean;
  apiUrl: string | null;
  maxTunnelsPerOwner: number | null;
  keyAvailable: boolean;
};

function TunnelServerForm({
  data,
  pending,
  onSave,
  onClear,
}: {
  data: TunnelConfigView;
  pending: boolean;
  onSave: (value: {
    apiUrl?: string;
    credential?: string;
    maxTunnelsPerOwner: number | null;
  }) => Promise<void>;
  onClear: () => void;
}) {
  const { t } = useTranslation(["admin", "common"]);
  const formRef = useRef<HTMLFormElement>(null);
  const unlimitedId = useId();
  const form = useForm({
    defaultValues: {
      apiUrl: data.apiUrl ?? "",
      credential: "",
      unlimited: data.maxTunnelsPerOwner === null,
      maxTunnelsPerOwner: String(data.maxTunnelsPerOwner ?? 10),
    },
    validators: {
      onSubmit: z
        .object({
          apiUrl: z.string(),
          credential: z.string(),
          unlimited: z.boolean(),
          maxTunnelsPerOwner: z.string(),
        })
        .superRefine(({ apiUrl, credential, unlimited, maxTunnelsPerOwner }, ctx) => {
          if (!data.configured) {
            const parsed = parseTunnelServerInput(apiUrl, credential);
            if ("reason" in parsed) {
              ctx.addIssue({
                code: "custom",
                path: [parsed.field],
                message: t(`admin:settings.tunnel.refused.${parsed.reason}`),
              });
            } else if (parsed.credential === null) {
              ctx.addIssue({
                code: "custom",
                path: ["credential"],
                message: t("admin:settings.tunnel.refused.credential_required"),
              });
            }
          }
          if (
            !unlimited &&
            (!/^[1-9][0-9]{0,3}$/.test(maxTunnelsPerOwner.trim()) ||
              Number(maxTunnelsPerOwner) > 1000)
          ) {
            ctx.addIssue({
              code: "custom",
              path: ["maxTunnelsPerOwner"],
              message: t("admin:settings.tunnel.maxInvalid"),
            });
          }
        }),
    },
    onSubmitInvalid: () => {
      focusFirstInvalidField(formRef.current);
    },
    onSubmit: async ({ value }) => {
      try {
        await onSave({
          ...(value.apiUrl.trim() ? { apiUrl: value.apiUrl.trim() } : {}),
          ...(value.credential.trim() ? { credential: value.credential.trim() } : {}),
          maxTunnelsPerOwner: value.unlimited ? null : Number(value.maxTunnelsPerOwner),
        });
        form.setFieldValue("credential", "");
      } catch {
        // Explained inline from the typed error.
      }
    },
  });

  return (
    <form
      ref={formRef}
      noValidate
      className="flex min-w-0 flex-col gap-4"
      onSubmit={(event) => {
        event.preventDefault();
        void form.handleSubmit();
      }}
    >
      {data.configured ? (
        // The server and its credential cannot change while configured (the
        // server refuses it), so they are shown, not offered as fields.
        <div data-tunnel-fixed="" className="flex min-w-0 flex-col gap-2">
          <dl className="divide-y rounded-lg border text-sm">
            <div className="flex min-w-0 flex-col gap-1 px-4 py-2">
              <dt className="text-muted-foreground">{t("admin:settings.tunnel.urlLabel")}</dt>
              <dd className="font-medium [overflow-wrap:anywhere]">{data.apiUrl}</dd>
            </div>
            <div className="flex min-w-0 flex-col gap-1 px-4 py-2">
              <dt className="text-muted-foreground">
                {t("admin:settings.tunnel.credentialLabel")}
              </dt>
              <dd className="font-medium">{t("admin:settings.tunnel.credentialStored")}</dd>
            </div>
          </dl>
          <p className="text-xs text-muted-foreground">
            {t("admin:settings.tunnel.credentialKeep")}
          </p>
        </div>
      ) : (
        <>
          <form.Field name="credential">
            {(field) => (
              <TextField
                field={field}
                label={t("admin:settings.tunnel.credentialLabel")}
                description={t("admin:settings.tunnel.credentialHint")}
                type="password"
                autoComplete="off"
                inputClassName="min-h-11"
              />
            )}
          </form.Field>
          <form.Subscribe selector={(state) => state.values.credential}>
            {(credential) => {
              const parsed = parseTunnelServerInput("", credential);
              const inferredUrl = "apiUrl" in parsed ? parsed.apiUrl : "";
              return (
                <form.Field name="apiUrl">
                  {(field) => (
                    <TextField
                      field={{
                        name: field.name,
                        state: { ...field.state, value: field.state.value || inferredUrl },
                        handleBlur: field.handleBlur,
                        handleChange: field.handleChange,
                      }}
                      label={t("admin:settings.tunnel.urlLabel")}
                      description={t("admin:settings.tunnel.urlHint")}
                      type="url"
                      autoComplete="url"
                      inputClassName="min-h-11"
                    />
                  )}
                </form.Field>
              );
            }}
          </form.Subscribe>
        </>
      )}
      <form.Field name="unlimited">
        {(field) => (
          <div className="flex min-h-11 items-center gap-2">
            <Checkbox
              id={unlimitedId}
              checked={field.state.value}
              onCheckedChange={field.handleChange}
            />
            <Label htmlFor={unlimitedId}>{t("admin:settings.tunnel.maxUnlimited")}</Label>
          </div>
        )}
      </form.Field>
      <form.Subscribe selector={(state) => state.values.unlimited}>
        {(unlimited) =>
          unlimited ? null : (
            <form.Field name="maxTunnelsPerOwner">
              {(field) => (
                <TextField
                  field={field}
                  label={t("admin:settings.tunnel.maxLabel")}
                  description={t("admin:settings.tunnel.maxHint")}
                  type="number"
                  min={1}
                  max={1000}
                  inputMode="numeric"
                  autoComplete="off"
                  inputClassName="min-h-11"
                />
              )}
            </form.Field>
          )
        }
      </form.Subscribe>
      <div className="flex flex-wrap gap-2">
        <Button type="submit" className="min-h-[44px]" disabled={pending || !data.keyAvailable}>
          {pending
            ? t("admin:settings.updating")
            : data.configured
              ? t("common:actions.saveChanges")
              : t("admin:settings.tunnel.save")}
        </Button>
        {data.configured ? (
          <Button type="button" variant="outline" className="min-h-[44px]" onClick={onClear}>
            {t("admin:settings.tunnel.clear")}
          </Button>
        ) : null}
      </div>
    </form>
  );
}
