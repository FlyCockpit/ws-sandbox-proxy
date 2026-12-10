// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import en from "@wssp/locales/src/en-US/agents.json";
import es from "@wssp/locales/src/es-MX/agents.json";
import { createInstance } from "i18next";
import { I18nextProvider } from "react-i18next";
import { afterEach, expect, it } from "vitest";
import { HostAuditList } from "./host-audit-list";

afterEach(cleanup);
it("renders metadata and never command text, paths or output", async () => {
  const i18n = createInstance();
  await i18n.init({ lng: "en-US", resources: { "en-US": { agents: en } } });
  render(
    <I18nextProvider i18n={i18n}>
      <HostAuditList
        lang="en-US"
        onRetry={() => {}}
        entries={[
          { id: "lift", createdAt: new Date(), actor: "PERSON", kind: "POLICY_VETO_LIFT" },
          {
            id: "event",
            createdAt: new Date(),
            actor: "AGENT",
            kind: "COMMAND",
            program: "sh",
            state: "succeeded",
            command: "secret-command",
            output: "secret-output",
            path: "/secret/path",
          },
        ]}
      />
    </I18nextProvider>,
  );
  expect(screen.getByText(/Host command/)).toBeTruthy();
  expect(screen.getByText(/Dashboard block lifted/)).toBeTruthy();
  expect(document.body.textContent).not.toContain("secret-command");
  expect(document.body.textContent).not.toContain("secret-output");
  expect(document.body.textContent).not.toContain("/secret/path");
});

it.each([
  ["en-US", en],
  ["es-MX", es],
] as const)("names the credential behind each agent row (%s)", async (lng, bundle) => {
  const i18n = createInstance();
  await i18n.init({
    lng,
    resources: { [lng]: { agents: bundle } },
    interpolation: { escapeValue: false },
  });
  const markup = "<b>Claude Code</b>";
  const row = (id: string, actor: "AGENT" | "PERSON", credential: unknown) => ({
    id,
    createdAt: new Date(),
    actor,
    kind: "COMMAND",
    program: id,
    state: "succeeded",
    credential,
  });
  render(
    <I18nextProvider i18n={i18n}>
      <HostAuditList
        lang={lng}
        onRetry={() => {}}
        entries={[
          row("oauth", "AGENT", { kind: "OAUTH_GRANT", name: "Claude Code" }),
          row("unnamed", "AGENT", { kind: "OAUTH_GRANT", name: null }),
          row("token", "AGENT", { kind: "AGENT_TOKEN", name: "ci-bot" }),
          row("blank", "AGENT", { kind: "API", name: null }),
          row("deleted", "AGENT", null),
          row("markup", "AGENT", { kind: "OAUTH_GRANT", name: markup }),
          row("person", "PERSON", null),
        ]}
      />
    </I18nextProvider>,
  );
  const item = (id: string) =>
    screen.getAllByRole("listitem").find((li) => li.textContent?.includes(id))?.textContent ?? "";
  const agent = (name: string) => bundle.audit.agentNamed.replace("{{name}}", name);
  expect(item("oauth")).toContain(agent("Claude Code"));
  expect(item("unnamed")).toContain(agent(bundle.audit.mcpApplication));
  expect(item("token")).toContain(agent("ci-bot"));
  expect(item("blank")).toContain(agent(bundle.audit.unnamedCredential));
  expect(item("deleted")).toContain(agent(bundle.audit.deletedCredential));
  expect(item("markup")).toContain(agent(markup));
  expect(document.querySelector("b")).toBeNull();
  expect(item("person")).toContain(` · ${bundle.audit.actor.PERSON} · `);
});

it.each([
  ["en-US", en],
  ["es-MX", es],
] as const)(
  "keeps mixed history visible and attributes update actions to owner and host (%s)",
  async (lng, bundle) => {
    const i18n = createInstance();
    await i18n.init({ lng, resources: { [lng]: { agents: bundle } } });
    const row = (id: string, kind: string, actor: "PERSON" | "AGENT") => ({
      id,
      kind,
      actor,
      createdAt: new Date(),
    });
    render(
      <I18nextProvider i18n={i18n}>
        <HostAuditList
          lang={lng}
          onRetry={() => {}}
          entries={[
            row("old", "COMMAND", "AGENT"),
            row("start", "HOST_UPDATE_START", "PERSON"),
            row("unknown", "FUTURE_KIND", "AGENT"),
            row("result", "HOST_UPDATE_RESULT", "AGENT"),
          ]}
        />
      </I18nextProvider>,
    );
    expect(screen.getAllByRole("listitem")).toHaveLength(3);
    expect(
      screen.getByText((text) => text.includes(bundle.audit.kinds.HOST_UPDATE_START)).textContent,
    ).toContain(` · ${bundle.audit.actor.PERSON} · `);
    const result = screen.getByText((text) => text.includes(bundle.audit.kinds.HOST_UPDATE_RESULT));
    expect(result.textContent).toContain(` · ${bundle.audit.actor.HOST} · `);
    expect(result.textContent).not.toContain(bundle.audit.deletedCredential);
    expect(screen.getByText((text) => text.includes(bundle.audit.kinds.COMMAND))).toBeTruthy();
  },
);

it.each([
  ["en-US", en],
  ["es-MX", es],
] as const)(
  "keeps the newest five rows on the page and folds only older ones (%s)",
  async (lng, bundle) => {
    const i18n = createInstance();
    await i18n.init({
      lng,
      resources: { [lng]: { agents: bundle } },
      interpolation: { escapeValue: false },
    });
    const entry = (id: string) => ({
      id,
      createdAt: new Date("2026-03-04T05:06:07Z"),
      actor: "AGENT",
      kind: "COMMAND",
      program: `prog-${id}`,
    });
    const tree = (ids: string[]) => (
      <I18nextProvider i18n={i18n}>
        <HostAuditList lang={lng} onRetry={() => {}} entries={ids.map(entry)} />
      </I18nextProvider>
    );
    const visible = () =>
      [...document.querySelectorAll("li")]
        .filter((li) => li.closest("details") === null)
        .map((li) => /prog-(\w+)/.exec(li.textContent ?? "")?.[1]);
    const view = render(tree(["a", "b", "c", "d", "e"]));
    // Five or fewer stay in the open.
    expect(document.querySelector("details")).toBeNull();
    expect(visible()).toEqual(["a", "b", "c", "d", "e"]);
    // A sixth event arrives (newest first) while the reader is on the list:
    // five rows stay visible; only the oldest folds.
    view.rerender(tree(["f", "a", "b", "c", "d", "e"]));
    expect(visible()).toEqual(["f", "a", "b", "c", "d"]);
    const details = document.querySelector<HTMLDetailsElement>("[data-host-audit-disclosure]")!;
    expect(details.open).toBe(false);
    expect(details.querySelector("summary")?.textContent).toContain(
      bundle.audit.olderSummary_one.replace("{{count}}", "1"),
    );
    expect(details.querySelectorAll("li")).toHaveLength(1);
    // The reader opens it; later refreshes grow the tail without closing it.
    await act(async () => {
      details.open = true;
      fireEvent(details, new Event("toggle"));
    });
    view.rerender(tree(["h", "g", "f", "a", "b", "c", "d", "e"]));
    expect(visible()).toEqual(["h", "g", "f", "a", "b"]);
    const after = document.querySelector<HTMLDetailsElement>("[data-host-audit-disclosure]")!;
    expect(after).toBe(details);
    expect(after.open).toBe(true);
    expect(after.querySelector("summary")?.textContent).toContain(
      bundle.audit.olderSummary_other.replace("{{count}}", "3"),
    );
  },
);
