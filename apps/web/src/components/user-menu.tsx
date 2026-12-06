import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";
import { Button, buttonVariants } from "@wssp/ui/components/button";
import { toast } from "@wssp/ui/components/sileo";
import { Skeleton } from "@wssp/ui/components/skeleton";
import { cn } from "@wssp/ui/lib/utils";
import { LogIn, LogOut, RefreshCw, User, UserPlus } from "lucide-react";
import { lazy, Suspense, useState } from "react";
import { useTranslation } from "react-i18next";

import { useAuthSession } from "@/hooks/use-auth-session";
import { useOrphanOwnerSync } from "@/hooks/use-orphan-owner-sync";
import { DEFAULT_LOCALE, isSupportedLocale } from "@/i18n/config";
import { signOutAndLeave, signOutFailureKey } from "@/lib/explicit-sign-out";
import { poolInviteToken } from "@/lib/pool-invite";
import { runSessionCheck } from "@/lib/session-retry";
import { signupMode, signupOffered } from "@/lib/signup-mode";
import { orpc } from "@/utils/orpc";

// Lazy so the shared Base UI overlay chunk (Menu/Dialog/focus-guards) leaves the
// eager first-paint bundle. Only the signed-in branch touches Base UI; the
// pending Skeleton and signed-out Buttons/Links stay fully eager. The shell
// below reproduces the trigger Button exactly, so the swap is zero-CLS.
const UserMenuContent = lazy(() => import("./user-menu-content"));

// Warm the chunk on hover/focus. The module cache dedupes repeat calls, so the
// click handler that follows resolves instantly from cache.
function prefetchMenu() {
  void import("./user-menu-content");
}

export default function UserMenu() {
  // `strict: false` so the menu renders under both prefixed and (briefly) the
  // top-level `/` redirect route without throwing.
  const params = useParams({ strict: false });
  const lang = isSupportedLocale(params.lang) ? params.lang : DEFAULT_LOCALE;
  const authSession = useAuthSession();
  // The header is always mounted: sign-out and owner changes reach the
  // orphaned-credential queue even with no credential page open.
  useOrphanOwnerSync();
  const { data: configData, isPending: configPending } = useQuery(orpc.appConfig.queryOptions());
  const { t } = useTranslation("nav");
  // The user the real menu was opened for. Keyed by user id (not a plain
  // boolean) so a different account in the same tab gets the closed shell
  // again instead of the lazy menu, which mounts `defaultOpen`.
  const [mountedForUser, setMountedForUser] = useState<string | null>(null);
  const [retryQueued, setRetryQueued] = useState(false);
  const state = authSession.state;
  if (state.status === "pending") {
    return <Skeleton className="h-11 w-11 md:w-24" />;
  }
  if (state.status === "error" || authSession.meta.isDegraded) {
    return (
      <div className="flex items-center gap-2" data-account-unavailable="">
        <Button
          variant="outline"
          size="touch"
          aria-label={t(retryQueued ? "userMenu.retryQueued" : "userMenu.accountUnavailable")}
          aria-busy={retryQueued || authSession.meta.isRefetching}
          className="w-11 px-0 sm:w-auto sm:px-3.5"
          disabled={retryQueued || authSession.meta.isRefetching}
          onClick={() => {
            setRetryQueued(true);
            void runSessionCheck(authSession.actions.retry)
              .catch(() => {})
              .finally(() => setRetryQueued(false));
          }}
        >
          <RefreshCw
            className={cn(
              "size-4",
              (retryQueued || authSession.meta.isRefetching) &&
                "animate-spin motion-reduce:animate-none",
            )}
            aria-hidden="true"
          />
          <span className="hidden sm:inline">
            {t(retryQueued ? "userMenu.retryQueued" : "userMenu.accountUnavailable")}
          </span>
        </Button>
        <Button
          variant="outline"
          size="icon-touch"
          aria-label={t("userMenu.signOut")}
          onClick={async () => {
            const result = await signOutAndLeave(`/${lang}/login`);
            if (!result.ok) toast.error(t(signOutFailureKey(result.error)));
          }}
        >
          <LogOut className="size-4" aria-hidden="true" />
        </Button>
      </div>
    );
  }

  if (state.status === "anonymous") {
    // Default to NOT showing Sign Up until the flag is known, so it never
    // flashes when sign-up is disabled. The mode is the one the landing page
    // and /signup read (lib/signup-mode.ts): a held pool invitation counts,
    // and so does the admin bootstrap, which is on only until an
    // administrator exists (appConfig) and then names the operator's way in,
    // "Set Up", as the landing page does.
    const mode =
      !configPending && configData
        ? signupMode(configData, poolInviteToken() !== undefined)
        : undefined;
    const showSignUp = mode !== undefined && signupOffered(mode);
    const isSetup = mode === "bootstrap" || mode === "setup";
    const signUpLabel = isSetup ? t("userMenu.setUpLabel") : t("userMenu.signUp");
    return (
      <div className="flex items-center gap-2">
        {/* Below `sm:` both are 44px icon buttons, named by `aria-label`, so
            the row never runs past its trailing line at 320px (es-MX labels
            are long); the text labels show from `sm:` up. */}
        {showSignUp && (
          <Link
            to={mode === "setup" ? "/$lang/setup" : "/$lang/signup"}
            params={{ lang }}
            search={{ redirectTo: undefined }}
            aria-label={signUpLabel}
            data-signup-mode={mode}
            className={cn(buttonVariants({ size: "touch" }), "w-11 px-0 sm:w-auto sm:px-3.5")}
          >
            <UserPlus className="size-4 sm:hidden" aria-hidden="true" />
            <span className="hidden sm:inline">
              {isSetup ? t("userMenu.setUp") : t("userMenu.signUp")}
            </span>
          </Link>
        )}
        <Link
          to="/$lang/login"
          params={{ lang }}
          search={{ redirectTo: undefined }}
          aria-label={t("userMenu.signIn")}
          className={cn(
            buttonVariants({ size: "touch", variant: "outline" }),
            "w-11 px-0 sm:w-auto sm:px-3.5",
          )}
        >
          <LogIn className="size-4 sm:hidden" aria-hidden="true" />
          <span className="hidden sm:inline">{t("userMenu.signIn")}</span>
        </Link>
      </div>
    );
  }

  const session = state.session;

  // The eager placeholder: visually identical to UserMenuContent's trigger so
  // there is no layout shift when the real control loads. `inert` while the
  // lazy chunk is in flight (Suspense fallback) so it can't take a second,
  // ignored click.
  const shell = (inert: boolean) => (
    <Button
      variant="outline"
      size="touch"
      // Same as UserMenuContent's trigger: a 44px icon below md:; from md: the
      // name, at most 192px, shrinking (to 44px) before the header controls
      // run past the trailing line. The full name is in the title.
      className="w-11 px-0! md:w-auto md:min-w-11 md:max-w-48 md:shrink md:px-3.5!"
      title={session.user.name}
      aria-label={t("userMenu.open", { name: session.user.name })}
      aria-haspopup="menu"
      inert={inert}
      onPointerEnter={prefetchMenu}
      onFocus={prefetchMenu}
      onClick={() => {
        prefetchMenu();
        setMountedForUser(session.user.id);
      }}
    >
      <User className="size-4 md:hidden" aria-hidden="true" />
      <span className="hidden truncate md:block">{session.user.name}</span>
    </Button>
  );

  if (mountedForUser !== session.user.id) return shell(false);

  return (
    <Suspense fallback={shell(true)}>
      <UserMenuContent key={session.user.id} />
    </Suspense>
  );
}
