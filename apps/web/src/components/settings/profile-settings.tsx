import { useForm } from "@tanstack/react-form";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Button } from "@wssp/ui/components/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@wssp/ui/components/card";
import { Checkbox } from "@wssp/ui/components/checkbox";
import { Input } from "@wssp/ui/components/input";
import { Label } from "@wssp/ui/components/label";
import { toast } from "@wssp/ui/components/sileo";
import { Skeleton } from "@wssp/ui/components/skeleton";
import { TextField } from "@wssp/ui/components/text-field";
import { focusFirstInvalidField } from "@wssp/ui/lib/focus-first-invalid";
import { useId, useRef } from "react";
import { useTranslation } from "react-i18next";
import z from "zod";
import { QueryBoundary } from "@/components/query-boundary";
import { authClient } from "@/lib/auth-client";
import { displayTextCheck } from "@/lib/display-text";
import { friendly } from "@/utils/friendly-error";
import { orpc } from "@/utils/orpc";

type ProfileUser = { name?: string | null; email: string; role?: string | null };

const NAME_MIN = 2;
const NAME_MAX = 100;

function buildProfileSchema(t: ReturnType<typeof useTranslation>["t"]) {
  return z.object({
    name: z
      .string()
      .superRefine(displayTextCheck(t))
      .min(NAME_MIN, t("settings:profile.nameTooShort", { min: NAME_MIN }))
      .max(NAME_MAX, t("settings:profile.nameTooLong", { max: NAME_MAX })),
  });
}

function hasAdminRole(role: string | null | undefined): boolean {
  return (role ?? "")
    .split(",")
    .map((part) => part.trim())
    .includes("admin");
}

/**
 * Profile card: display name, read-only email and (admins only) the
 * operational-alerts email preference.
 */
export function ProfileSettings({ user }: { user: ProfileUser }) {
  const { t } = useTranslation(["settings", "auth", "common"]);
  const queryClient = useQueryClient();
  const isAdmin = hasAdminRole(user.role);
  const formRef = useRef<HTMLFormElement>(null);
  const emailId = useId();
  const emailHintId = useId();
  // Admin-only preference: everyone else never sees the checkbox, so never asks for it.
  const notificationPrefs = useQuery({
    ...orpc.settings.myNotificationPreferences.queryOptions(),
    enabled: isAdmin,
  });
  const updateNotificationPrefs = useMutation(
    orpc.settings.updateMyNotificationPreferences.mutationOptions({
      onSuccess: () => {
        queryClient.invalidateQueries({
          queryKey: orpc.settings.myNotificationPreferences.queryKey(),
        });
        toast.success(t("settings:profile.notificationsSaved"));
      },
      onError: () => {
        toast.error(t("settings:profile.notificationsSaveError"));
      },
    }),
  );

  const form = useForm({
    defaultValues: {
      name: user.name || "",
    },
    onSubmit: async ({ value }) => {
      const result = await authClient.updateUser({
        name: value.name,
      });
      if (result.error) {
        console.error("[settings.updateUser]", result.error);
        toast.error(friendly(result.error, t("settings:profile.saveError")));
        return;
      }
      toast.success(t("settings:profile.saved"));
    },
    validators: {
      onSubmit: buildProfileSchema(t),
    },
    onSubmitInvalid: () => focusFirstInvalidField(formRef.current),
  });

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("settings:profile.title")}</CardTitle>
        <CardDescription>{t("settings:profile.description")}</CardDescription>
      </CardHeader>
      <CardContent>
        <form
          ref={formRef}
          noValidate
          onSubmit={(e) => {
            e.preventDefault();
            e.stopPropagation();
            form.handleSubmit();
          }}
          className="space-y-4"
        >
          <div className="space-y-2">
            <Label htmlFor={emailId}>{t("auth:fields.email")}</Label>
            <Input
              id={emailId}
              type="email"
              autoComplete="email"
              aria-describedby={emailHintId}
              value={user.email}
              disabled
              className="min-h-11"
            />
            <p id={emailHintId} className="text-xs text-muted-foreground">
              {t("settings:profile.emailReadonly")}
            </p>
          </div>

          <form.Field name="name">
            {(field) => (
              <TextField
                field={field}
                label={t("auth:fields.name")}
                autoComplete="name"
                inputMode="text"
                inputClassName="min-h-11"
              />
            )}
          </form.Field>

          <form.Subscribe
            selector={(state) => ({
              canSubmit: state.canSubmit,
              isSubmitting: state.isSubmitting,
            })}
          >
            {({ canSubmit, isSubmitting }) => (
              <Button type="submit" size="touch" disabled={!canSubmit || isSubmitting}>
                {isSubmitting ? t("common:actions.saving") : t("common:actions.saveChanges")}
              </Button>
            )}
          </form.Subscribe>
        </form>

        {isAdmin ? (
          <div className="mt-6 border-t pt-6">
            <QueryBoundary
              query={notificationPrefs}
              skeleton={<Skeleton className="h-16 w-full" />}
            >
              {(preferences) => (
                <div className="flex min-h-11 items-start gap-3">
                  <Checkbox
                    id="operational-alerts"
                    checked={preferences.operationalAlerts}
                    disabled={updateNotificationPrefs.isPending}
                    onCheckedChange={(checked) => {
                      updateNotificationPrefs.mutate({ operationalAlerts: checked === true });
                    }}
                  />
                  <div className="space-y-1">
                    <Label htmlFor="operational-alerts">
                      {t("settings:profile.operationalAlerts")}
                    </Label>
                    <p className="text-sm text-muted-foreground">
                      {t("settings:profile.operationalAlertsDescription")}
                    </p>
                  </div>
                </div>
              )}
            </QueryBoundary>
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}
