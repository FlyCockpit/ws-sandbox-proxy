import { useTranslation } from "react-i18next";
import { z } from "zod";
import { AdvancedDetails } from "@/components/advanced-details";
import { InlineRetry } from "@/components/inline-retry";
import { formatDateTime } from "@/lib/format-date-time";

// Explicit metadata projection: command text, paths and output are never rendered.
const auditEntry = z.object({
  id: z.string(),
  createdAt: z.union([z.string(), z.date()]),
  actor: z.enum(["AGENT", "PERSON"]),
  kind: z.enum([
    "COMMAND",
    "COMMAND_QUEUED",
    "QUEUED_RUN",
    "QUEUED_DISMISSED",
    "FILE_READ",
    "FILE_LIST",
    "FILE_WRITE",
    "FILE_EDIT",
    "POLICY_LOWER",
    "POLICY_VETO_LIFT",
    "HOST_UPDATE_START",
    "HOST_UPDATE_RESULT",
  ]),
  program: z.string().nullable().optional(),
  state: z.string().nullable().optional(),
  // Null for a person's action or a deleted credential; name null for an
  // OAuth client that registered no usable name.
  credential: z
    .object({
      kind: z.enum(["API", "AGENT_TOKEN", "OAUTH_GRANT"]),
      name: z.string().nullable(),
    })
    .nullable()
    .optional(),
});
const auditEntries = z
  .array(z.unknown())
  .max(50)
  .transform((entries) =>
    entries.flatMap((entry) => {
      const parsed = auditEntry.safeParse(entry);
      return parsed.success ? [parsed.data] : [];
    }),
  );
/** Rows shown without opening anything; older ones fold below them. */
const AUDIT_VISIBLE_ROWS = 5;
export function HostAuditList({
  entries,
  lang,
  onRetry,
}: {
  entries: unknown;
  lang: string;
  onRetry: () => void;
}) {
  const { t } = useTranslation("agents");
  const parsed = auditEntries.safeParse(entries);
  const renderList = (rows: z.infer<typeof auditEntries>) => (
    <ul className="flex min-w-0 flex-col gap-2">
      {rows.map((entry) => (
        <li key={entry.id} className="break-words rounded border p-3 text-sm">
          {[
            entry.program ?? null,
            entry.state
              ? t(`audit.states.${entry.state}`, { defaultValue: t("audit.unknownState") })
              : null,
          ]
            .filter((part): part is string => part !== null)
            .reduce(
              (entryText, detail) => t("audit.detail", { entry: entryText, detail }),
              t("audit.entry", {
                date: formatDateTime(entry.createdAt, lang),
                actor:
                  entry.kind === "HOST_UPDATE_RESULT"
                    ? t("audit.actor.HOST")
                    : entry.actor === "AGENT"
                      ? t("audit.agentNamed", {
                          name: !entry.credential
                            ? t("audit.deletedCredential")
                            : (entry.credential.name ??
                              t(
                                entry.credential.kind === "OAUTH_GRANT"
                                  ? "audit.mcpApplication"
                                  : "audit.unnamedCredential",
                              )),
                        })
                      : t(`audit.actor.${entry.actor}`),
                kind: t(`audit.kinds.${entry.kind}`),
              }),
            )}
        </li>
      ))}
    </ul>
  );
  return (
    <section className="flex min-w-0 flex-col gap-3">
      <h3 className="font-semibold">{t("audit.title")}</h3>
      {!parsed.success ? (
        <InlineRetry message={t("audit.unavailable")} onRetry={onRetry} />
      ) : parsed.data.length === 0 ? (
        <p>{t("audit.empty")}</p>
      ) : (
        // Invariant: the newest rows are always on the page. A refresh (or the
        // reader's own Turn off, which adds a row) may only grow the folded
        // tail; it never hides rows that were visible.
        <>
          {renderList(parsed.data.slice(0, AUDIT_VISIBLE_ROWS))}
          {parsed.data.length > AUDIT_VISIBLE_ROWS ? (
            <AdvancedDetails
              data-host-audit-disclosure=""
              summary={t("audit.olderSummary", {
                count: parsed.data.length - AUDIT_VISIBLE_ROWS,
              })}
              className="rounded-lg border px-3"
            >
              {renderList(parsed.data.slice(AUDIT_VISIBLE_ROWS))}
            </AdvancedDetails>
          ) : null}
        </>
      )}
    </section>
  );
}
