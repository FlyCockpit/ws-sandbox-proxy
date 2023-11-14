import { useInfiniteQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import type { AppRouterClient } from "@wssp/api/routers/index";
import { isQueuedHostCommandWrapper } from "@wssp/api/sandbox/host-queued-wrapper";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@wssp/ui/components/alert-dialog";
import { BidiText } from "@wssp/ui/components/bidi-text";
import { Button } from "@wssp/ui/components/button";
import { CodeSnippet } from "@wssp/ui/components/code-snippet";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@wssp/ui/components/dialog";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { AdvancedDetails } from "@/components/advanced-details";
import { LoadMore } from "@/components/load-more";
import { QueryBoundary } from "@/components/query-boundary";
import { SkeletonList } from "@/components/skeleton-list";
import { useTwoFactorRedirect, useTwoFactorRedirectOnError } from "@/hooks/use-two-factor-redirect";
import { displayText } from "@/lib/command-output-buffer";
import { formatDateTime } from "@/lib/format-date-time";
import { createIdleBackoff } from "@/lib/poll-backoff";
import { pretypeRefusal } from "@/lib/terminal-client";
import { orpc } from "@/utils/orpc";
import { HostTerminal } from "./host-detail-page";

type Host = Awaited<ReturnType<AppRouterClient["sandboxHosts"]["getHost"]>>;
export function HostAgentAccess({
  host,
  lang,
}: {
  host: Pick<
    Host,
    | "id"
    | "status"
    | "agentPolicy"
    | "agentAccess"
    | "terminalPolicy"
    | "agentHostCommandsVetoedAt"
    | "hostTerminalVetoedAt"
  >;
  lang: string;
}) {
  const { t } = useTranslation("agents");
  const client = useQueryClient();
  const redirect = useTwoFactorRedirect(lang);
  const [target, setTarget] = useState<{
    setting: "commands" | "terminal";
    action: "lower" | "lift";
    /** Lowering a setting that is already off: a sticky block, not a turn-off. */
    keep: boolean;
  } | null>(null);
  const lower = useMutation({
    mutationFn: (value: NonNullable<typeof target>) =>
      value.action === "lift"
        ? value.setting === "commands"
          ? orpc.sandboxHosts.liftAgentHostCommandsVeto.call({ id: host.id })
          : orpc.sandboxHosts.liftHostTerminalVeto.call({ id: host.id })
        : value.setting === "commands"
          ? orpc.sandboxHosts.lowerAgentHostCommands.call({ id: host.id })
          : orpc.sandboxHosts.lowerHostTerminal.call({ id: host.id }),
    meta: { skipGlobalErrorToast: true },
    onSuccess: () => {
      setTarget(null);
      void client.invalidateQueries({ queryKey: orpc.sandboxHosts.getHost.key() });
    },
    onError: (error) => {
      redirect(error);
    },
  });
  const rows = [
    {
      id: "commands" as const,
      on: host.agentPolicy?.nodeHostCommands ?? host.agentPolicy?.hostCommands,
      vetoed: host.agentHostCommandsVetoedAt,
      canLift: host.status === "CONNECTED" && host.agentPolicy?.nodeHostCommands === false,
      offCommand: "wssp host config set-agent-host-commands off",
      command: "wssp host config set-agent-host-commands on",
    },
    {
      id: "terminal" as const,
      on: host.terminalPolicy?.nodeHostTerminal ?? host.terminalPolicy?.hostTerminal,
      vetoed: host.hostTerminalVetoedAt,
      canLift: host.status === "CONNECTED" && host.terminalPolicy?.nodeHostTerminal === false,
      offCommand: "wssp host config set-host-terminal off",
      command: "wssp host config set-host-terminal on",
    },
  ];
  const liftUnavailable =
    target?.action === "lift" && !rows.find((row) => row.id === target.setting)?.canLift;
  return (
    <section className="flex min-w-0 flex-col gap-4 rounded-xl border p-4">
      <h3 className="font-semibold">{t("host.title")}</h3>
      <p
        role="note"
        className="rounded-lg border border-amber-500/50 p-3 text-sm text-amber-800 dark:text-amber-300"
      >
        {t("consent.hostWarning")}
      </p>
      {rows.map((row) => {
        // The action names what it does from the current state: turning off
        // something that is on, or keeping off (a sticky dashboard block)
        // something that is already off.
        const verb = row.on ? "turnOff" : "keepOff";
        return (
          <div key={row.id} data-agent-setting={row.id} className="flex min-w-0 flex-col gap-2">
            <div className="flex min-w-0 flex-wrap items-center justify-between gap-2">
              <p className="min-w-0 text-sm">
                <span className="font-medium">{t(`host.${row.id}`)}</span>
                {": "}
                <span role="status" data-agent-state={row.on ? "on" : "off"}>
                  {t(row.on === undefined ? "host.unknown" : row.on ? "host.on" : "host.off")}
                </span>
              </p>
              {row.vetoed ? (
                <Button
                  size="touch"
                  variant="outline"
                  aria-label={t("host.allowAgainNamed", { setting: t(`host.${row.id}`) })}
                  disabled={!row.canLift}
                  aria-describedby={!row.canLift ? `${host.id}-${row.id}-lift-help` : undefined}
                  onClick={() => {
                    lower.reset();
                    setTarget({ setting: row.id, action: "lift", keep: false });
                  }}
                >
                  {t("host.allowAgain")}
                </Button>
              ) : (
                <Button
                  size="touch"
                  variant="outline"
                  aria-label={t(`host.${verb}Named`, { setting: t(`host.${row.id}`) })}
                  aria-describedby={
                    verb === "keepOff" ? `${host.id}-${row.id}-keep-help` : undefined
                  }
                  onClick={() => {
                    lower.reset();
                    setTarget({ setting: row.id, action: "lower", keep: !row.on });
                  }}
                >
                  {t(`host.${verb}`)}
                </Button>
              )}
            </div>
            {!row.vetoed && verb === "keepOff" ? (
              // Already off: say what the button adds (a dashboard block).
              <p id={`${host.id}-${row.id}-keep-help`} className="text-xs text-muted-foreground">
                {t("host.keepOffHint")}
              </p>
            ) : null}
            {row.vetoed ? (
              <>
                <p role="status" className="text-sm">
                  {t("host.vetoed")}
                </p>
                {row.on ? (
                  <p role="alert" className="text-sm text-destructive">
                    {t("host.tamperWarning", { command: row.offCommand })}
                  </p>
                ) : null}
                {!row.canLift ? (
                  <p id={`${host.id}-${row.id}-lift-help`} className="text-sm">
                    {t("host.liftUnavailable", { command: row.offCommand })}
                  </p>
                ) : null}
              </>
            ) : null}
          </div>
        );
      })}
      <p className="text-sm">
        {t("host.files", {
          state: t(
            host.agentPolicy == null
              ? "host.unknown"
              : host.agentPolicy.hostFiles
                ? "host.on"
                : "host.off",
          ),
        })}
      </p>
      {host.agentPolicy?.hostCommandMaxMs !== undefined ? (
        <p className="text-sm">
          {t("host.maxTime", { seconds: host.agentPolicy.hostCommandMaxMs / 1000 })}
        </p>
      ) : null}
      <AdvancedDetails
        data-host-access-cli=""
        summary={t("host.configureSummary")}
        className="rounded-lg border px-3"
      >
        <p className="text-sm text-muted-foreground">{t("host.enableAtNode")}</p>
        {rows.map((row) =>
          row.on ? null : (
            <div key={row.id} className="flex min-w-0 flex-col gap-1">
              <p className="text-xs text-muted-foreground">
                {t(row.id === "commands" ? "host.commandsEnableHint" : "host.terminalEnableHint")}
              </p>
              <CodeSnippet
                code={row.command}
                // Each sibling copy button is named for what its command does.
                copyLabel={t(`host.copyCommands.${row.id}`)}
                wrap
              />
            </div>
          ),
        )}
        <div className="flex min-w-0 flex-col gap-1">
          <p className="text-xs text-muted-foreground">{t("host.rootsHint")}</p>
          <CodeSnippet
            code={t("host.rootsCommand")}
            copyLabel={t("host.copyCommands.roots")}
            wrap
          />
        </div>
        <div className="flex min-w-0 flex-col gap-1">
          <p className="text-xs text-muted-foreground">{t("host.maxTimeHint")}</p>
          <CodeSnippet
            code="wssp host config set-host-command-max-time 600"
            copyLabel={t("host.copyCommands.maxTime")}
            wrap
          />
        </div>
      </AdvancedDetails>
      <AlertDialog
        open={target !== null}
        onOpenChange={(open) => {
          if (!open && !lower.isPending) setTarget(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t(
                target?.action === "lift"
                  ? "host.liftTitle"
                  : target?.keep
                    ? "host.keepTitle"
                    : "host.confirmTitle",
              )}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t(
                target?.action === "lift"
                  ? "host.liftDescription"
                  : target?.keep
                    ? "host.keepDescription"
                    : "host.confirmDescription",
              )}
            </AlertDialogDescription>
          </AlertDialogHeader>
          {lower.isError ? <p role="alert">{t("host.failed")}</p> : null}
          <AlertDialogFooter>
            <AlertDialogCancel className="min-h-11" disabled={lower.isPending}>
              {t("host.cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              className="min-h-11"
              disabled={lower.isPending || liftUnavailable}
              onClick={(event) => {
                event.preventDefault();
                if (target && !liftUnavailable) lower.mutate(target);
              }}
            >
              {t(
                target?.action === "lift"
                  ? "host.allowAgain"
                  : target?.keep
                    ? "host.keepOff"
                    : "host.turnOff",
              )}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </section>
  );
}

/**
 * Why a queued command's wrapper cannot be typed into the host terminal for
 * the person (null: it can, once the shell turns bracketed paste on). Only
 * the server's exact wrapper shape is typed, so every line break sits inside
 * its final single-quoted word: a shell that only claimed bracketed paste
 * (stale mode after a crash, injected output) would still wait for Enter.
 * The terminal itself still refuses unless bracketed paste is on when it types.
 */
export function queuedCommandCopyReason(
  command: string,
  terminalAvailable: boolean,
): "unsafe" | "tooLarge" | "terminal" | null {
  if (!terminalAvailable) return "terminal";
  const refusal = pretypeRefusal(command);
  if (refusal === "tooLarge") return refusal;
  return refusal === null && isQueuedHostCommandWrapper(command) ? null : "unsafe";
}
/**
 * A long or multi-line command scrolls inside its box: every line can be
 * reviewed. No vertical overscroll containment: the box is nested in the page
 * scroller, so reaching its end chains the scroll to the page
 * (docs/design/shell-rules.md § Shell rules).
 */
const COMMAND_PRE_CLASS = "max-h-[min(20rem,40svh)] overflow-y-auto";
const QUEUED_COMMANDS_BUSY_MS = 5_000;
const QUEUED_COMMANDS_IDLE_BASE_MS = 15_000;
const QUEUED_COMMANDS_IDLE_MAX_MS = 60_000;

const queuedCommandsRefetchInterval = createIdleBackoff<{
  pages: readonly { items: readonly unknown[] }[];
}>({
  baseMs: QUEUED_COMMANDS_IDLE_BASE_MS,
  maxMs: QUEUED_COMMANDS_IDLE_MAX_MS,
  busyMs: QUEUED_COMMANDS_BUSY_MS,
  isBusy: (data) => Boolean(data?.pages.some((page) => page.items.length > 0)),
});
export function QueuedHostCommands({
  hostId,
  lang,
  policy,
}: {
  hostId: string;
  lang: string;
  policy: Host["terminalPolicy"];
}) {
  const { t } = useTranslation("agents");
  const client = useQueryClient();
  const redirect = useTwoFactorRedirect(lang);
  const [handoff, setHandoff] = useState<{
    typedCommand: string;
    hostTerminalAvailable: boolean;
  } | null>(null);
  const [copied, setCopied] = useState(false);
  const [copyFailed, setCopyFailed] = useState(false);
  const queued = useInfiniteQuery({
    ...orpc.hostQueuedCommands.list.infiniteOptions({
      input: (cursor: string | undefined) => ({ hostId, limit: 20, cursor }),
      initialPageParam: undefined as string | undefined,
      getNextPageParam: (page) => page.nextCursor ?? undefined,
    }),
    refetchIntervalInBackground: false,
    refetchInterval: queuedCommandsRefetchInterval,
    meta: { skipGlobalErrorToast: true },
  });
  useTwoFactorRedirectOnError(lang, [queued.error]);
  const invalidate = () => {
    void client.invalidateQueries({ queryKey: orpc.hostQueuedCommands.list.key() });
  };
  const run = useMutation({
    ...orpc.hostQueuedCommands.run.mutationOptions(),
    meta: { skipGlobalErrorToast: true },
    onSuccess: (result) => {
      setHandoff(result);
      setCopied(false);
      setCopyFailed(false);
      invalidate();
    },
    onError: (error) => {
      redirect(error);
      invalidate();
    },
  });
  const dismiss = useMutation({
    ...orpc.hostQueuedCommands.dismiss.mutationOptions(),
    meta: { skipGlobalErrorToast: true },
    onSuccess: invalidate,
    onError: (error) => {
      redirect(error);
      invalidate();
    },
  });
  const copyReason = handoff
    ? queuedCommandCopyReason(
        handoff.typedCommand,
        handoff.hostTerminalAvailable && policy?.hostTerminal === true,
      )
    : null;
  const pretype = handoff !== null && copyReason === null;
  const lines = handoff ? handoff.typedCommand.split("\n").length : 0;
  return (
    <section className="flex min-w-0 flex-col gap-3">
      <h3 className="font-semibold">{t("queue.title")}</h3>
      <p className="text-sm text-muted-foreground">{t("queue.hint")}</p>
      <QueryBoundary
        query={{ ...queued, data: queued.data?.pages.flatMap((page) => page.items) }}
        skeleton={<SkeletonList count={2} />}
      >
        {(items) => (
          <>
            <ul className="flex min-w-0 flex-col gap-3">
              {items.map((row) => (
                <li key={row.id} className="flex min-w-0 flex-col gap-2 rounded-xl border p-4">
                  {/* A person approves this command: show its direction and
                      invisible controls as visible tags (no reordering
                      inside the command), copy it exactly. */}
                  <CodeSnippet
                    code={row.command}
                    displayCode={displayText(row.command)}
                    copyLabel={t("queue.copyCommand")}
                    wrap
                    preClassName={COMMAND_PRE_CLASS}
                    preLabel={t("queue.commandLabel")}
                  />
                  <p className="break-words">
                    <BidiText>{row.reason}</BidiText>
                  </p>
                  <p className="break-words">
                    {t("queue.credential", {
                      name: !row.credential
                        ? t("queue.deletedCredential")
                        : (row.credential.name ??
                          t(
                            row.credential.kind === "OAUTH_GRANT"
                              ? "queue.mcpApplication"
                              : "queue.unnamedCredential",
                          )),
                    })}
                  </p>
                  <p>{t("queue.expires", { date: formatDateTime(row.expiresAt, lang) })}</p>
                  <p>{t(`queue.states.${row.state}`)}</p>
                  {row.state === "QUEUED" ? (
                    <div className="flex flex-wrap gap-2">
                      <Button
                        size="touch"
                        disabled={
                          run.isPending ||
                          dismiss.isPending ||
                          new Date(row.expiresAt).getTime() <= Date.now()
                        }
                        onClick={() => run.mutate({ id: row.id })}
                      >
                        {t("queue.run")}
                      </Button>
                      <Button
                        size="touch"
                        variant="outline"
                        disabled={run.isPending || dismiss.isPending}
                        onClick={() => dismiss.mutate({ id: row.id })}
                      >
                        {t("queue.dismiss")}
                      </Button>
                    </div>
                  ) : null}
                </li>
              ))}
            </ul>
            {items.length === 0 ? (
              <p className="text-sm text-muted-foreground">{t("queue.empty")}</p>
            ) : null}
            <LoadMore
              hasNextPage={queued.hasNextPage}
              isFetchingNextPage={queued.isFetchingNextPage}
              onLoadMore={() => void queued.fetchNextPage()}
            />
          </>
        )}
      </QueryBoundary>
      {run.isError || dismiss.isError ? <p role="alert">{t("queue.failed")}</p> : null}
      <Dialog
        open={handoff !== null}
        onOpenChange={(open) => {
          if (!open) setHandoff(null);
        }}
      >
        <DialogContent closeLabel={t("queue.close")} className="sm:max-w-3xl">
          <DialogHeader>
            <DialogTitle>{t("queue.review")}</DialogTitle>
            <DialogDescription data-queue-copy-reason={copyReason ?? undefined}>
              {t(copyReason === null ? "queue.reviewHint" : `queue.copyReason.${copyReason}`)}
            </DialogDescription>
          </DialogHeader>
          {handoff ? (
            <>
              {lines > 1 ? (
                <p className="text-sm text-muted-foreground" data-queue-lines={lines}>
                  {t("queue.lines", { count: lines })}
                </p>
              ) : null}
              <CodeSnippet
                code={handoff.typedCommand}
                displayCode={displayText(handoff.typedCommand)}
                copyLabel={t("queue.copy")}
                wrap
                preClassName={COMMAND_PRE_CLASS}
                preLabel={t("queue.wrapperLabel")}
                onCopied={() => {
                  setCopied(true);
                  setCopyFailed(false);
                }}
                onCopyError={() => setCopyFailed(true)}
              />
              {pretype ? (
                <HostTerminal
                  hostId={hostId}
                  lang={lang}
                  policy={policy}
                  typeCommand={handoff.typedCommand}
                  pretypeOnAttach
                  maximizable={false}
                />
              ) : (
                <>
                  {copied ? <p role="status">{t("queue.copied")}</p> : null}
                  {copyFailed ? <p role="alert">{t("queue.copyFailed")}</p> : null}
                </>
              )}
            </>
          ) : null}
        </DialogContent>
      </Dialog>
    </section>
  );
}
