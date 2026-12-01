import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { isQueuedHostCommandWrapper, queuedHostCommandWrapper } from "./host-queued-wrapper";

it("quotes hostile shell input, clears startup variables and brackets the exact exit status with privilege-ticket invalidation", () => {
  const dir = mkdtempSync(join(tmpdir(), "wssp-queued-"));
  try {
    const log = join(dir, "calls");
    writeFileSync(
      join(dir, "sudo"),
      // biome-ignore lint/suspicious/noTemplateCurlyInString: Shell parameter expansion must remain literal.
      '#!/bin/sh\nprintf "%s:%s:%s:%s\\n" "$*" "${SUDO_ASKPASS-unset}" "${BASH_ENV-unset}" "${ENV-unset}" >> "$WSSP_TEST_LOG"\n',
      { mode: 0o755 },
    );
    const command = `printf "%s\\n" "quotes: ' ; $(printf injection) \`printf backtick\`"; printf "body:%s:%s:%s\\n" "\${SUDO_ASKPASS-unset}" "\${BASH_ENV-unset}" "\${ENV-unset}" >> "$WSSP_TEST_LOG"; exit 37`;
    const wrapper = queuedHostCommandWrapper(command);
    expect(wrapper.endsWith("\n")).toBe(false);
    execFileSync("/bin/sh", ["-n", "-c", wrapper]);
    const result = spawnSync("/bin/sh", ["-c", wrapper], {
      encoding: "utf8",
      env: {
        PATH: `${dir}:/usr/bin:/bin`,
        WSSP_TEST_LOG: log,
        SUDO_ASKPASS: "hostile",
        BASH_ENV: "hostile",
        ENV: "hostile",
      },
    });
    expect(result.status).toBe(37);
    expect(result.stdout).toBe("quotes: ' ; injection backtick\n");
    expect(readFileSync(log, "utf8")).toBe(
      "-k:unset:unset:unset\nbody:unset:unset:unset\n-k:unset:unset:unset\n",
    );
  } finally {
    rmSync(dir, { recursive: true });
  }
});

it("recognizes exactly its own wrappers, whose line breaks all sit in the final quoted word", () => {
  for (const command of ["printf a\n\tprintf b", "echo 'it''s'\nid", "'\n'", "x"]) {
    const wrapper = queuedHostCommandWrapper(command);
    expect(isQueuedHostCommandWrapper(wrapper)).toBe(true);
    // The shell reads it as one command whose last argument is the command, unchanged.
    const parsed = spawnSync(
      "/bin/sh",
      ["-c", `set -- ${wrapper.replace(/^env .* wssp-queued /, "")}; printf %s "$1"`],
      {
        encoding: "utf8",
      },
    );
    expect(parsed.stdout).toBe(command);
  }
  const wrapper = queuedHostCommandWrapper("echo a\necho b");
  for (const text of [
    "echo a\necho b",
    `${wrapper}\n`,
    `${wrapper} x`,
    // A comment would end the line before the quote opens.
    wrapper.replace("wssp-queued ", "wssp-queued #"),
    // An unescaped quote closes the word: the next line would be outside it.
    `${wrapper.slice(0, -1)}'\nid'`,
    wrapper.slice(0, -1),
    `x${wrapper}`,
  ])
    expect(isQueuedHostCommandWrapper(text)).toBe(false);
});
