import { expect, it } from "vitest";
import { appConfirmWord } from "./app-confirm-word";

it.each([
  ["Claude Code", "Claude Code"],
  ["codex_cli-2.1", "codex_cli-2.1"],
  ["x", "x"],
  ["a".repeat(32), "a".repeat(32)],
  ["a".repeat(33), "a".repeat(32)],
  ["Café Código", "cafe-codigo"],
  ["<img src=x onerror=alert(1)>", "img-src-x-onerror-alert-1"],
  ["Agent \u{1F916}", "agent"],
  // Cut on a separator: no dash is left hanging at the end.
  [`${"b".repeat(31)} tail of a long name`, "b".repeat(31)],
  // Nothing typeable: the fallback label's form, itself simplified.
  ["\u667a\u80fd\u52a9\u624b", "aplicacion-mcp"],
  ["Aplicación MCP", "aplicacion-mcp"],
])("%s is confirmed by typing %s", (name, word) => {
  expect(appConfirmWord(name, "Aplicación MCP")).toBe(word);
});
