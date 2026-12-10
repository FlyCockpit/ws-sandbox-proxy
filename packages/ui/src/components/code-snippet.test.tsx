import { renderToStaticMarkup } from "react-dom/server";
import { expect, it } from "vitest";
import { CodeSnippet } from "./code-snippet";

it("renders displayCode in the pre instead of code", () => {
  // The clipboard side (code copied exactly) is covered through the real
  // component in apps/web host-agent-access.test.tsx.
  const html = renderToStaticMarkup(
    <CodeSnippet code={"rm \u202ex"} displayCode="rm <U+202E>x" copyLabel="Copy" />,
  );
  expect(html).toContain("rm &lt;U+202E&gt;x</pre>");
  expect(html).not.toContain("\u202e");
});
