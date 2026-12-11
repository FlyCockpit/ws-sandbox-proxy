import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@wssp/ui/components/card";
import type { ReactNode } from "react";

/**
 * From `sm` up the auth card is centred in the page. On phones it starts just
 * under the header instead: centring in `80svh` pushed it down by up to a
 * fifth of the screen, and at 320×568 the card's last line (the login page's
 * sign-up link) ended below the BottomNav.
 */
export function AuthScreen({ children }: { children: ReactNode }) {
  return (
    <div className="flex min-h-[80svh] min-w-0 items-center justify-center px-4 py-8 max-sm:min-h-0 max-sm:items-start max-sm:pt-3 max-sm:pb-4">
      {children}
    </div>
  );
}

export function AuthCard({
  title,
  description,
  eyebrow,
  children,
}: {
  title: string;
  description: ReactNode;
  /** A short line above the title, e.g. "Step 1 of 2" in a multi-step flow. */
  eyebrow?: string;
  children: ReactNode;
}) {
  return (
    <AuthScreen>
      {/* Flat on phones, like its loading skeleton: no surface, ring or inner
          padding, so the form sits on the page's 16px text line and the card's
          own 32px of vertical padding goes to the form. Overflow stays visible
          there so the inputs' focus rings are not clipped at the edge. */}
      <Card className="w-full min-w-0 max-w-md max-sm:overflow-visible max-sm:bg-transparent max-sm:py-0 max-sm:ring-0">
        <CardHeader className="text-center max-sm:px-0">
          {/* The card title is the page's heading (sign in, sign up, 2FA…);
              the h1 inherits the title's look. */}
          {eyebrow ? (
            <p data-auth-eyebrow="" className="text-xs font-medium text-muted-foreground">
              {eyebrow}
            </p>
          ) : null}
          <CardTitle className="font-heading text-2xl tracking-tight">
            <h1>{title}</h1>
          </CardTitle>
          <CardDescription>{description}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4 max-sm:px-0">{children}</CardContent>
      </Card>
    </AuthScreen>
  );
}

/**
 * Shown only to a visitor who arrived from a pool invitation link: the secret
 * is held in memory (lib/pool-invite.ts) and never becomes a DOM target, so
 * reopening the emailed link after signing in is the one thing they must know.
 */
export function PoolInviteNotice({ children }: { children: ReactNode }) {
  return (
    <div
      role="note"
      data-pool-invite-notice=""
      className="rounded-md border border-border bg-muted/50 px-3 py-2 text-sm text-foreground"
    >
      {children}
    </div>
  );
}
