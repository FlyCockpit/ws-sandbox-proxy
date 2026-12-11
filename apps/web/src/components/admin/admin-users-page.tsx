import { useForm } from "@tanstack/react-form";
import { useInfiniteQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { hasRole } from "@wssp/auth/roles";
import { BidiText } from "@wssp/ui/components/bidi-text";
import { Button } from "@wssp/ui/components/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@wssp/ui/components/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@wssp/ui/components/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@wssp/ui/components/dropdown-menu";
import { Input } from "@wssp/ui/components/input";
import { Label } from "@wssp/ui/components/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@wssp/ui/components/select";
import { toast } from "@wssp/ui/components/sileo";
import { FieldError, TextField } from "@wssp/ui/components/text-field";
import { useDebounce } from "@wssp/ui/hooks/use-async-search";
import { focusFirstInvalidField } from "@wssp/ui/lib/focus-first-invalid";
import { cn } from "@wssp/ui/lib/utils";
import {
  Archive,
  ArchiveRestore,
  HardDrive,
  MoreVertical,
  Plus,
  Shield,
  Trash,
} from "lucide-react";
import { useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { z } from "zod";
import { AdvancedDetails } from "@/components/advanced-details";
import { ConfirmDeleteDialog } from "@/components/confirm-delete-dialog";
import { OneTimeSecretPanel } from "@/components/credentials/credential-parts";
import { EmptyState } from "@/components/empty-state";
import { LeaveGuardDialog } from "@/components/leave-guard-dialog";
import { LoadMore } from "@/components/load-more";
import { PageHeader, PageShell } from "@/components/page-shell";
import { QueryBoundary } from "@/components/query-boundary";
import { SegmentedControl } from "@/components/segmented-control";
import { SkeletonList } from "@/components/skeleton-list";
import { announceArchivedWithUndo } from "@/hooks/archive-undo";
import { isSupportedLocale, type Locale, SUPPORTED_LOCALES } from "@/i18n/config";
import { LOCALE_LABELS } from "@/i18n/labels";
import { type AdminProblem, adminProblem, adminProblemKey } from "@/lib/admin-errors";
import { displayTextCheck } from "@/lib/display-text";
import { orpc } from "@/utils/orpc";

import { AdminConfirmDialog } from "./admin-confirm-dialog";
import { AdminImageQuotaSheet } from "./admin-image-quota-sheet";

type StatusFilter = "all" | "active" | "archived";

const PAGE_LIMIT = 50;

type UserRow = {
  id: string;
  email: string;
  name: string;
  role: string;
  emailVerified: boolean;
  banned: boolean | null;
  banReason: string | null;
  createdAt: Date | string;
  /** Live CLI logins and their instances (counts only). */
  cliLogins: { logins: number; instances: number };
};

/** A change that waits for the admin's confirmation before it is sent. */
type PendingChange = { kind: "promote" | "demote" | "archive"; user: UserRow };

function buildInviteSchema(t: ReturnType<typeof useTranslation>["t"]) {
  return z.object({
    email: z.email(),
    name: z.string().superRefine(displayTextCheck(t)).trim().min(1).max(100),
    role: z.enum(["user", "admin"]),
    locale: z.enum(SUPPORTED_LOCALES),
  });
}

/**
 * Admin users: invite, change role, archive/restore, delete. Every change that
 * reaches beyond this page is confirmed first; every refusal is explained from
 * the server's typed error code (last admin, self-change, deletion blockers)
 * and the list is refetched so a stale row cannot linger.
 */
export function AdminUsersPage({ currentUserId }: { currentUserId: string }) {
  const queryClient = useQueryClient();
  const { t, i18n } = useTranslation(["admin", "common"]);
  // Dates follow the UI locale, not the browser default (M7-S16).
  const joinedDate = new Intl.DateTimeFormat(i18n.language, { dateStyle: "medium" });

  const [statusFilter, setStatusFilter] = useState<StatusFilter>("all");
  const [search, setSearch] = useState("");
  const [inviteOpen, setInviteOpen] = useState(false);
  const [reveal, setReveal] = useState<InviteReveal | null>(null);
  const [pendingChange, setPendingChange] = useState<PendingChange | null>(null);
  const [changeProblem, setChangeProblem] = useState<AdminProblem | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<UserRow | null>(null);
  const [quotaTarget, setQuotaTarget] = useState<UserRow | null>(null);
  const [deleteProblem, setDeleteProblem] = useState<AdminProblem | null>(null);
  // Invariant: the list on screen, its empty state and the request all read
  // one value, `querySearch`. Typing reaches it after a pause; an emptied box
  // (Clear filters, or deleting the text) reaches it at once, so the previous
  // search's empty result is never shown as "no users yet".
  const debouncedSearch = useDebounce(search.trim(), 300);
  const querySearch = search.trim() === "" ? "" : debouncedSearch;

  const listQuery = useInfiniteQuery(
    orpc.users.list.infiniteOptions({
      input: (cursor: string | undefined) => ({
        limit: PAGE_LIMIT,
        cursor,
        search: querySearch || undefined,
        status: statusFilter,
      }),
      initialPageParam: undefined as string | undefined,
      getNextPageParam: (lastPage) => lastPage.nextCursor ?? undefined,
    }),
  );
  const refreshUsers = () => void queryClient.invalidateQueries({ queryKey: orpc.users.key() });
  const onInviteDelivered = ({ email, inviteId, inviteUrl }: InviteDelivery) => {
    if (inviteUrl) setReveal({ email, inviteId, inviteUrl });
    else toast.success(t("admin:users.revealTitle"));
    refreshUsers();
  };

  const closeChange = () => {
    setPendingChange(null);
    setChangeProblem(null);
  };
  const changeHandlers = (successKey: string) => ({
    meta: { skipGlobalErrorToast: true },
    onMutate: () => setChangeProblem(null),
    onSuccess: () => {
      toast.success(t(successKey));
      closeChange();
      refreshUsers();
    },
    onError: (error: Error) => {
      setChangeProblem(adminProblem(error));
      refreshUsers();
    },
  });
  const setRole = useMutation({
    ...orpc.users.setRole.mutationOptions(),
    ...changeHandlers("admin:users.roleUpdated"),
  });
  const unarchive = useMutation({
    ...orpc.users.unarchive.mutationOptions(),
    meta: { skipGlobalErrorToast: true },
    onSuccess: () => {
      toast.success(t("admin:users.userRestored"));
      refreshUsers();
    },
    onError: (error: Error) => {
      toast.error(t(`admin:${adminProblemKey(adminProblem(error))}`));
      refreshUsers();
    },
  });
  // The archive's success toast offers Undo, which is the row's Restore
  // (users.unarchive): it lifts the ban; ended sessions stay ended.
  const archive = useMutation({
    ...orpc.users.archive.mutationOptions(),
    ...changeHandlers("admin:users.userArchived"),
    onSuccess: (_data, variables) => {
      announceArchivedWithUndo({
        message: t("admin:users.userArchived"),
        undoLabel: t("common:actions.undo"),
        onUndo: () => unarchive.mutate({ userId: variables.userId }),
      });
      closeChange();
      refreshUsers();
    },
  });
  const remove = useMutation({
    ...orpc.users.remove.mutationOptions(),
    meta: { skipGlobalErrorToast: true },
    onMutate: () => setDeleteProblem(null),
    onSuccess: () => {
      toast.success(t("admin:users.userDeleted"));
      setDeleteTarget(null);
      refreshUsers();
    },
    onError: (error: Error) => {
      // The dialog stays open: a blocked deletion names what still exists.
      setDeleteProblem(adminProblem(error));
      refreshUsers();
    },
  });
  const changePending = setRole.isPending || archive.isPending;
  const clearFilters = () => {
    setSearch("");
    setStatusFilter("all");
  };

  // Status is filtered server-side (see users.list), so every loaded row
  // already matches the active tab. Emptiness and pagination are decided on the
  // server result, never on a client-side slice of the pages we happen to hold.
  const allUsers = (listQuery.data?.pages.flatMap((page) => page.users) ?? []) as UserRow[];

  return (
    <PageShell inFrame width="wide">
      <PageHeader
        title={t("admin:users.title")}
        description={t("admin:users.description")}
        actions={
          <Button onClick={() => setInviteOpen(true)} className="min-h-[44px]">
            <Plus className="size-4" /> {t("admin:users.invite")}
          </Button>
        }
      />

      <PendingInvites onDelivered={onInviteDelivered} />

      {/* The tabs never shrink: when the row is too narrow for both, the search
          box wraps under them instead of clipping the last tab. */}
      <div className="flex min-w-0 flex-wrap items-center justify-between gap-3">
        <SegmentedControl
          className="shrink-0"
          value={statusFilter}
          onChange={setStatusFilter}
          ariaLabel={t("admin:users.statusFilterAriaLabel")}
          items={[
            { value: "all", label: t("admin:users.tabAll") },
            { value: "active", label: t("admin:users.tabActive") },
            { value: "archived", label: t("admin:users.tabArchived") },
          ]}
        />
        <Input
          type="search"
          inputMode="search"
          autoComplete="off"
          aria-label={t("admin:users.searchPlaceholder")}
          placeholder={t("admin:users.searchPlaceholder")}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          className="min-h-[44px] w-full min-w-[14rem] flex-1 sm:max-w-xs"
        />
      </div>

      <Card>
        <CardHeader>
          <CardTitle>
            {statusFilter === "archived"
              ? t("admin:users.archivedUsers")
              : statusFilter === "active"
                ? t("admin:users.activeUsers")
                : t("admin:users.allUsers")}
          </CardTitle>
          <CardDescription>
            {listQuery.isPending
              ? t("admin:users.loading")
              : listQuery.isError
                ? t("admin:users.loadFailedShort")
                : t("admin:users.shownCount", {
                    count: allUsers.length,
                    shown: allUsers.length,
                  })}
          </CardDescription>
        </CardHeader>
        <CardContent className="p-0">
          <QueryBoundary
            query={listQuery}
            skeleton={<SkeletonList count={6} />}
            errorMessage={t("admin:users.loadFailed")}
            errorClassName="py-12"
            isEmpty={(data) => data.pages.every((page) => page.users.length === 0)}
            empty={
              <UsersEmptyState
                searching={querySearch !== ""}
                statusFilter={statusFilter}
                onClearFilters={clearFilters}
                onInvite={() => setInviteOpen(true)}
              />
            }
          >
            {() => (
              <>
                <ul className="divide-y">
                  {allUsers.map((user) => {
                    const isSelf = user.id === currentUserId;
                    const isAdmin = hasRole(user.role, "admin");
                    const isArchived = !!user.banned;
                    return (
                      <li
                        key={user.id}
                        data-user-id={user.id}
                        className="flex min-w-0 flex-wrap items-start justify-between gap-3 px-4 py-3 sm:items-center"
                      >
                        {/* The actions stay beside the name; they drop below it only
                            when the name column would go under 12rem (a large
                            browser font size on a phone). */}
                        <div className="min-w-0 grow basis-48">
                          <p className="flex flex-wrap items-center gap-2 font-medium">
                            <span className="truncate">
                              <BidiText>{user.name || user.email}</BidiText>
                            </span>
                            {isSelf && (
                              <span className="min-w-0 rounded-full border bg-muted px-1.5 py-0.5 text-xs font-medium uppercase text-muted-foreground [overflow-wrap:anywhere]">
                                {t("admin:users.youBadge")}
                              </span>
                            )}
                            <RolePill isAdmin={isAdmin} />
                            {isArchived && <ArchivedPill />}
                            {!user.emailVerified && <UnverifiedPill />}
                          </p>
                          <p className="mt-0.5 text-xs text-muted-foreground [overflow-wrap:anywhere] sm:truncate">
                            <BidiText>{user.email}</BidiText> · {t("admin:users.joined")}{" "}
                            <time dateTime={new Date(user.createdAt).toISOString()}>
                              {joinedDate.format(new Date(user.createdAt))}
                            </time>
                            {user.banReason ? (
                              <>
                                {" · "}
                                <BidiText>{user.banReason}</BidiText>
                              </>
                            ) : null}
                          </p>
                          {user.cliLogins.logins > 0 ? (
                            <p data-cli-logins="" className="text-xs text-muted-foreground">
                              {t("admin:users.cliLogins", {
                                count: user.cliLogins.logins,
                                instances: user.cliLogins.instances,
                              })}
                            </p>
                          ) : null}
                          <p className="truncate font-mono text-xs text-muted-foreground">
                            {user.id}
                          </p>
                        </div>
                        <UserActions
                          user={user}
                          isSelf={isSelf}
                          isAdmin={isAdmin}
                          isArchived={isArchived}
                          restorePending={unarchive.isPending}
                          onPromote={() => setPendingChange({ kind: "promote", user })}
                          onDemote={() => setPendingChange({ kind: "demote", user })}
                          onArchive={() => setPendingChange({ kind: "archive", user })}
                          onUnarchive={() => unarchive.mutate({ userId: user.id })}
                          onDelete={() => {
                            setDeleteProblem(null);
                            setDeleteTarget(user);
                          }}
                          onImageQuota={() => setQuotaTarget(user)}
                        />
                      </li>
                    );
                  })}
                </ul>
                <LoadMore
                  hasNextPage={listQuery.hasNextPage}
                  isFetchingNextPage={listQuery.isFetchingNextPage}
                  onLoadMore={() => void listQuery.fetchNextPage()}
                />
              </>
            )}
          </QueryBoundary>
        </CardContent>
      </Card>

      {quotaTarget ? (
        <AdminImageQuotaSheet user={quotaTarget} onClose={() => setQuotaTarget(null)} />
      ) : null}

      <InviteUserDialog
        open={inviteOpen}
        onOpenChange={setInviteOpen}
        onDeliveryError={refreshUsers}
        onInvited={(payload) => {
          setInviteOpen(false);
          onInviteDelivered(payload);
        }}
      />

      <RevealInviteDialog reveal={reveal} onClose={() => setReveal(null)} />

      {pendingChange ? (
        <AdminConfirmDialog
          open
          onOpenChange={(open) => {
            if (!open) closeChange();
          }}
          title={t(`admin:users.confirm.${pendingChange.kind}Title`, {
            name: pendingChange.user.name || pendingChange.user.email,
          })}
          description={
            <>
              <span className="block">
                {t(`admin:users.confirm.${pendingChange.kind}Description`)}
              </span>
              <span className="block">
                <BidiText>{pendingChange.user.email}</BidiText>
              </span>
            </>
          }
          confirmLabel={t(`admin:users.confirm.${pendingChange.kind}Action`)}
          pendingLabel={t("admin:users.confirm.working")}
          destructive={pendingChange.kind !== "promote"}
          isPending={changePending}
          problem={changeProblem ? t(`admin:${adminProblemKey(changeProblem)}`) : null}
          onConfirm={() => {
            const userId = pendingChange.user.id;
            if (pendingChange.kind === "archive") archive.mutate({ userId });
            else
              setRole.mutate({ userId, role: pendingChange.kind === "promote" ? "admin" : "user" });
          }}
        />
      ) : null}

      <ConfirmDeleteDialog
        open={!!deleteTarget}
        onOpenChange={(open) => {
          if (!open && !remove.isPending) {
            setDeleteTarget(null);
            setDeleteProblem(null);
          }
        }}
        title={t("admin:users.deleteTitle")}
        description={t("admin:users.deleteDescription")}
        confirmToken={deleteTarget?.email ?? ""}
        typePrompt={t("admin:users.typeEmailToConfirm")}
        copyAriaLabel={t("admin:users.copyEmailAriaLabel")}
        inputMode="email"
        confirmLabel={t("admin:users.deleteConfirmAction")}
        pendingLabel={t("admin:users.deletingUser")}
        isPending={remove.isPending}
        // The refusal sits beside the typed field, which it describes.
        error={deleteProblem ? <DeleteProblem problem={deleteProblem} /> : undefined}
        onConfirm={() => {
          if (!deleteTarget) return;
          remove.mutate({ userId: deleteTarget.id });
        }}
      />
    </PageShell>
  );
}

/**
 * Which empty list this is: a search with no match, an empty status tab, or
 * a deployment with no users. Only the last one offers the invite; the others
 * lead back to the full list.
 */
function UsersEmptyState({
  searching,
  statusFilter,
  onClearFilters,
  onInvite,
}: {
  searching: boolean;
  statusFilter: StatusFilter;
  onClearFilters: () => void;
  onInvite: () => void;
}) {
  const { t } = useTranslation("admin");
  if (searching) {
    return (
      <EmptyState
        title={t("users.noMatch")}
        description={t("users.emptySearchDescription")}
        action={
          <Button variant="outline" className="mt-2 min-h-[44px]" onClick={onClearFilters}>
            {t("users.clearFilters")}
          </Button>
        }
      />
    );
  }
  if (statusFilter !== "all") {
    return (
      <EmptyState
        title={statusFilter === "archived" ? t("users.noArchived") : t("users.noActive")}
        description={
          statusFilter === "archived"
            ? t("users.emptyArchivedDescription")
            : t("users.emptyActiveDescription")
        }
        action={
          <Button variant="outline" className="mt-2 min-h-[44px]" onClick={onClearFilters}>
            {t("users.showAllUsers")}
          </Button>
        }
      />
    );
  }
  return (
    <EmptyState
      title={t("users.noUsersYet")}
      description={t("users.emptyAllDescription")}
      action={
        <Button className="mt-2 min-h-[44px]" onClick={onInvite}>
          <Plus className="size-4" /> {t("users.invite")}
        </Button>
      }
    />
  );
}

/**
 * A refused deletion, in the delete dialog's error slot (which announces it
 * and ties it to the typed field). Blockers are live state the owner still
 * has; nothing was deleted, and the account stays usable until they are gone.
 * Other refusals get their own one-line explanation.
 */
function DeleteProblem({ problem }: { problem: AdminProblem }) {
  const { t } = useTranslation("admin");
  if (problem.kind !== "deletionBlocked") {
    return (
      <span className="block rounded-md border border-destructive/30 bg-destructive/5 p-3">
        {t(adminProblemKey(problem))}
      </span>
    );
  }
  return (
    <span
      data-deletion-blockers={problem.blockers.join(",")}
      className="block rounded-md border border-destructive/30 bg-destructive/5 p-3"
    >
      <span className="block font-medium text-destructive">{t("problems.deletionBlocked")}</span>
      <span className="mt-2 block space-y-1">
        {problem.blockers.map((blocker) => (
          <span key={blocker} className="block text-foreground">
            · {t(`blockers.${blocker}`)}
          </span>
        ))}
      </span>
      <span className="mt-2 block text-muted-foreground">{t("users.deleteBlockedHint")}</span>
    </span>
  );
}

function UserActions({
  user,
  isSelf,
  isAdmin,
  isArchived,
  restorePending,
  onPromote,
  onDemote,
  onArchive,
  onUnarchive,
  onDelete,
  onImageQuota,
}: {
  user: UserRow;
  isSelf: boolean;
  isAdmin: boolean;
  isArchived: boolean;
  restorePending: boolean;
  onPromote: () => void;
  onDemote: () => void;
  onArchive: () => void;
  onUnarchive: () => void;
  onDelete: () => void;
  onImageQuota: () => void;
}) {
  const { t } = useTranslation("admin");
  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        render={
          <Button
            variant="outline"
            size="sm"
            className="min-h-[44px] min-w-[44px] shrink-0"
            aria-label={t("users.actionsAriaLabel", { name: user.name || user.email })}
          />
        }
      >
        <MoreVertical aria-hidden className="size-4" />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-56">
        {isAdmin ? (
          <DropdownMenuItem disabled={isSelf} onClick={onDemote}>
            <Shield className="size-4" />
            {t("users.demoteToUser")}
          </DropdownMenuItem>
        ) : (
          <DropdownMenuItem onClick={onPromote}>
            <Shield className="size-4" />
            {t("users.promoteToAdmin")}
          </DropdownMenuItem>
        )}
        {isArchived ? (
          <DropdownMenuItem disabled={restorePending} onClick={onUnarchive}>
            <ArchiveRestore className="size-4" />
            {t("users.restoreUser")}
          </DropdownMenuItem>
        ) : (
          <DropdownMenuItem disabled={isSelf} onClick={onArchive}>
            <Archive className="size-4" />
            {t("users.archiveUser")}
          </DropdownMenuItem>
        )}
        <DropdownMenuItem onClick={onImageQuota}>
          <HardDrive className="size-4" />
          {t("imageQuota.action")}
        </DropdownMenuItem>
        {/* The kit's menus render every item in one colour, whatever its
            variant: the divider and the object-naming label set Delete apart. */}
        <DropdownMenuSeparator />
        <DropdownMenuItem variant="destructive" disabled={isSelf} onClick={onDelete}>
          <Trash className="size-4" />
          {t("users.deleteAction")}
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

function RolePill({ isAdmin }: { isAdmin: boolean }) {
  const { t } = useTranslation("admin");
  return (
    <span
      className={cn(
        "inline-flex min-w-0 items-center rounded-md px-1.5 py-0.5 text-xs font-medium uppercase [overflow-wrap:anywhere]",
        isAdmin
          ? "bg-violet-500/10 text-violet-700 dark:text-violet-400"
          : "bg-muted text-muted-foreground",
      )}
    >
      {isAdmin ? t("users.adminBadge") : t("users.userBadge")}
    </span>
  );
}

function ArchivedPill() {
  const { t } = useTranslation("admin");
  return (
    <span className="inline-flex min-w-0 items-center rounded-md bg-amber-500/10 px-1.5 py-0.5 text-xs font-medium uppercase text-amber-700 dark:text-amber-400 [overflow-wrap:anywhere]">
      {t("users.archivedBadge")}
    </span>
  );
}

function UnverifiedPill() {
  const { t } = useTranslation("admin");
  return (
    <span className="inline-flex min-w-0 items-center rounded-md bg-muted px-1.5 py-0.5 text-xs font-medium uppercase text-muted-foreground [overflow-wrap:anywhere]">
      {t("users.unverifiedBadge")}
    </span>
  );
}

function InviteUserDialog({
  open,
  onOpenChange,
  onDeliveryError,
  onInvited,
}: {
  open: boolean;
  onOpenChange: (next: boolean) => void;
  onDeliveryError: () => void;
  onInvited: (result: InviteDelivery) => void;
}) {
  const { t, i18n } = useTranslation(["admin", "common"]);
  // The invitee's email language defaults to the admin's own; the admin
  // changes it when the invitee reads another one.
  const adminLocale: Locale = isSupportedLocale(i18n.language) ? i18n.language : "en-US";
  const [problem, setProblem] = useState<AdminProblem | null>(null);
  const formRef = useRef<HTMLFormElement>(null);
  const invite = useMutation({
    ...orpc.users.invite.mutationOptions(),
    gcTime: 0,
    meta: { skipGlobalErrorToast: true },
    onMutate: () => setProblem(null),
    onError: (error: Error) => {
      setProblem(adminProblem(error));
      onDeliveryError();
    },
  });

  const form = useForm({
    defaultValues: {
      email: "",
      name: "",
      role: "user" as "user" | "admin",
      locale: adminLocale,
    },
    validators: { onChange: buildInviteSchema(t) },
    onSubmitInvalid: () => {
      focusFirstInvalidField(formRef.current);
    },
    onSubmit: async ({ value }) => {
      try {
        const result = await invite.mutateAsync(value);
        onInvited({ email: value.email, ...result });
        invite.reset();
        form.reset();
      } catch {
        // Explained inline from the typed error (see `problem`).
      }
    },
  });

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!invite.isPending) {
          if (!next) {
            form.reset();
            setProblem(null);
          }
          onOpenChange(next);
        }
      }}
    >
      <DialogContent closeLabel={t("common:actions.close")}>
        <DialogHeader>
          <DialogTitle>{t("admin:users.inviteTitle")}</DialogTitle>
          <DialogDescription>{t("admin:users.inviteDescription")}</DialogDescription>
        </DialogHeader>

        <form
          ref={formRef}
          noValidate
          onSubmit={(e) => {
            e.preventDefault();
            e.stopPropagation();
            form.handleSubmit();
          }}
          className="space-y-3"
        >
          <form.Field name="name">
            {(field) => (
              <TextField
                field={field}
                label={t("admin:users.nameLabel")}
                inputMode="text"
                autoComplete="name"
                className="space-y-1.5"
              />
            )}
          </form.Field>

          <form.Field name="email">
            {(field) => (
              <TextField
                field={field}
                label={t("admin:users.emailLabel")}
                type="email"
                autoComplete="email"
                placeholder={t("admin:users.emailPlaceholder")}
                className="space-y-1.5"
              />
            )}
          </form.Field>

          <form.Field name="role">
            {(field) => (
              <div className="space-y-1.5">
                <Label htmlFor={field.name}>{t("admin:users.roleLabel")}</Label>
                <Select
                  value={field.state.value}
                  // Labels for the trigger, which otherwise shows the raw value (M7-S15).
                  items={[
                    { value: "user", label: t("admin:users.roleUser") },
                    { value: "admin", label: t("admin:users.roleAdmin") },
                  ]}
                  onValueChange={(v) => field.handleChange(v as "user" | "admin")}
                >
                  <SelectTrigger
                    id={field.name}
                    aria-describedby={
                      field.state.value === "admin" ? `${field.name}-admin-note` : undefined
                    }
                    className="w-full min-h-[44px]"
                  >
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="user">{t("admin:users.roleUser")}</SelectItem>
                    <SelectItem value="admin">{t("admin:users.roleAdmin")}</SelectItem>
                  </SelectContent>
                </Select>
                {field.state.value === "admin" ? (
                  <p id={`${field.name}-admin-note`} className="text-xs text-muted-foreground">
                    {t("admin:users.roleAdminNote")}
                  </p>
                ) : null}
                <FieldError errors={field.state.meta.errors} />
              </div>
            )}
          </form.Field>

          <form.Field name="locale">
            {(field) => (
              // Defaults to the admin's own language, so it stays out of the way.
              <AdvancedDetails
                summary={t("admin:users.localeLabel")}
                preview={<span className="font-sans">{LOCALE_LABELS[field.state.value]}</span>}
              >
                <div className="space-y-1.5">
                  <Label htmlFor={field.name} className="sr-only">
                    {t("admin:users.localeLabel")}
                  </Label>
                  <Select
                    value={field.state.value}
                    items={SUPPORTED_LOCALES.map((locale) => ({
                      value: locale,
                      label: LOCALE_LABELS[locale],
                    }))}
                    onValueChange={(v) => {
                      if (isSupportedLocale(v)) field.handleChange(v);
                    }}
                  >
                    <SelectTrigger
                      id={field.name}
                      aria-describedby={`${field.name}-description`}
                      className="w-full min-h-[44px]"
                    >
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {SUPPORTED_LOCALES.map((locale) => (
                        <SelectItem key={locale} value={locale} lang={locale}>
                          {LOCALE_LABELS[locale]}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <p id={`${field.name}-description`} className="text-xs text-muted-foreground">
                    {t("admin:users.localeDescription")}
                  </p>
                  <FieldError errors={field.state.meta.errors} />
                </div>
              </AdvancedDetails>
            )}
          </form.Field>

          {problem ? (
            <p role="alert" className="text-sm text-destructive">
              {t(`admin:${adminProblemKey(problem)}`)}
            </p>
          ) : null}

          <DialogFooter>
            <Button
              type="button"
              variant="ghost"
              className="min-h-[44px]"
              onClick={() => onOpenChange(false)}
              disabled={invite.isPending}
            >
              {t("common:actions.cancel")}
            </Button>
            <form.Subscribe selector={(s) => [s.canSubmit, s.isSubmitting] as const}>
              {([canSubmit, isSubmitting]) => (
                <Button
                  type="submit"
                  className="min-h-[44px]"
                  disabled={!canSubmit || isSubmitting || invite.isPending}
                >
                  {isSubmitting || invite.isPending
                    ? t("admin:users.inviting")
                    : t("admin:users.sendInvite")}
                </Button>
              )}
            </form.Subscribe>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

type InviteDelivery = { email: string; inviteId: string; inviteUrl: string | null };
type InviteReveal = InviteDelivery & { inviteUrl: string };

function PendingInvites({ onDelivered }: { onDelivered: (result: InviteDelivery) => void }) {
  const { t } = useTranslation("admin");
  const queryClient = useQueryClient();
  const [target, setTarget] = useState<{ id: string; email: string } | null>(null);
  const refresh = () => void queryClient.invalidateQueries({ queryKey: orpc.users.key() });
  const list = useInfiniteQuery(
    orpc.users.pendingInvites.infiniteOptions({
      input: (cursor: string | undefined) => ({ cursor }),
      initialPageParam: undefined as string | undefined,
      getNextPageParam: (lastPage) => lastPage.nextCursor ?? undefined,
    }),
  );
  const resend = useMutation({
    ...orpc.users.resendInvite.mutationOptions(),
    meta: { skipGlobalErrorToast: true },
    gcTime: 0,
    onError: (error: Error) => {
      toast.error(t(adminProblemKey(adminProblem(error))));
      refresh();
    },
  });
  const revoke = useMutation({
    ...orpc.users.revokeInvite.mutationOptions(),
    meta: { skipGlobalErrorToast: true },
    onSuccess: () => {
      setTarget(null);
      toast.success(t("users.inviteRevoked"));
      refresh();
    },
  });
  const close = () => {
    setTarget(null);
    revoke.reset();
  };

  return (
    <>
      <QueryBoundary
        query={list}
        skeleton={<SkeletonList count={1} />}
        errorMessage={t("users.loadInvitesFailed")}
        isEmpty={(data) => data.pages.every((page) => page.invites.length === 0)}
      >
        {(data) => (
          <Card>
            <CardHeader>
              <CardTitle>{t("users.pendingInvites")}</CardTitle>
              <CardDescription>{t("users.pendingInvitesDescription")}</CardDescription>
            </CardHeader>
            <CardContent>
              <ul className="divide-y divide-border">
                {data.pages
                  .flatMap((page) => page.invites)
                  .map((invite) => (
                    <li
                      key={invite.id}
                      className="flex min-w-0 flex-wrap items-center justify-between gap-2 py-2"
                    >
                      <div className="min-w-0 [overflow-wrap:anywhere]">
                        <BidiText>{invite.name}</BidiText>
                        <p className="text-sm text-muted-foreground">
                          <BidiText>{invite.email}</BidiText>
                        </p>
                      </div>
                      <div className="flex flex-wrap gap-1">
                        <Button
                          variant="outline"
                          className="min-h-[44px]"
                          disabled={resend.isPending || revoke.isPending}
                          onClick={async () => {
                            try {
                              const result = await resend.mutateAsync({ inviteId: invite.id });
                              onDelivered({ email: invite.email, ...result });
                              resend.reset();
                            } catch {
                              // The mutation shows the error and refreshes the pending list.
                            }
                          }}
                        >
                          {t("users.resendInvite")}
                        </Button>
                        <Button
                          variant="ghost"
                          className="min-h-[44px]"
                          disabled={resend.isPending || revoke.isPending}
                          onClick={() => setTarget(invite)}
                        >
                          {t("users.revokeInvite")}
                        </Button>
                      </div>
                    </li>
                  ))}
              </ul>
              <LoadMore
                hasNextPage={list.hasNextPage}
                isFetchingNextPage={list.isFetchingNextPage}
                onLoadMore={() => void list.fetchNextPage()}
              />
            </CardContent>
          </Card>
        )}
      </QueryBoundary>
      {target ? (
        <AdminConfirmDialog
          open
          onOpenChange={(open) => {
            if (!open) close();
          }}
          title={t("users.confirm.revokeInviteTitle")}
          description={
            <>
              {t("users.confirm.revokeInviteDescription")} <BidiText>{target.email}</BidiText>
            </>
          }
          confirmLabel={t("users.revokeInvite")}
          pendingLabel={t("users.confirm.working")}
          destructive
          isPending={revoke.isPending}
          problem={revoke.error ? t(adminProblemKey(adminProblem(revoke.error))) : null}
          onConfirm={() => revoke.mutate({ inviteId: target.id })}
        />
      ) : null}
    </>
  );
}

function RevealInviteDialog({
  reveal,
  onClose,
}: {
  reveal: InviteReveal | null;
  onClose: () => void;
}) {
  const { t } = useTranslation(["admin", "common", "errors"]);
  return (
    <>
      <LeaveGuardDialog
        active={!!reveal}
        title={t("admin:users.leaveReveal.title")}
        description={t("admin:users.leaveReveal.description")}
        stayLabel={t("admin:users.leaveReveal.stay")}
        leaveLabel={t("admin:users.leaveReveal.leave")}
      />
      <Dialog
        open={!!reveal}
        // Keep the handoff open until the administrator explicitly closes it.
        disablePointerDismissal
        onOpenChange={(next, details) => {
          if (!next && details.reason !== "escape-key") onClose();
        }}
      >
        <DialogContent closeLabel={t("common:actions.close")}>
          <DialogHeader>
            <DialogTitle>{t("admin:users.revealNotEmailedTitle")}</DialogTitle>
            <DialogDescription>
              {t("admin:users.revealNotEmailedDescription", { email: reveal?.email ?? "" })}
            </DialogDescription>
          </DialogHeader>

          {/* Masked by default with Show and Copy, like every other secret. */}
          <OneTimeSecretPanel
            key={reveal?.inviteId}
            secret={reveal?.inviteUrl ?? ""}
            label={t("admin:users.inviteLinkLabel")}
            warning={t("admin:users.inviteLinkHint")}
            doneLabel={t("admin:users.savedInviteLink")}
            copyLabel={t("admin:users.copyInviteLink")}
            onDone={onClose}
          />
        </DialogContent>
      </Dialog>
    </>
  );
}
