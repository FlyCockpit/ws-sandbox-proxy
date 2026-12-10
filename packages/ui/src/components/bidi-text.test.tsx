import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { BidiText } from "./bidi-text";

const RLO = "\u202e";
const PDI = "\u2069";
const RLI = "\u2067";

describe("BidiText", () => {
  it("renders the value as its own auto-direction isolate", () => {
    expect(renderToStaticMarkup(<BidiText>{`${RLO}txt.exe`}</BidiText>)).toBe(
      `<bdi data-slot="bidi-text" dir="auto">${RLO}txt.exe</bdi>`,
    );
  });

  it("balances the value's own isolates so it cannot close the bdi early", () => {
    expect(renderToStaticMarkup(<BidiText>{`${PDI}${RLO}x${RLI}y`}</BidiText>)).toBe(
      `<bdi data-slot="bidi-text" dir="auto">${RLO}x${RLI}y${PDI}</bdi>`,
    );
  });

  it("closes the value's isolates at a paragraph separator, so a PDI after it cannot close the bdi", () => {
    expect(renderToStaticMarkup(<BidiText>{`${RLI}a\u2029${PDI}${RLO}b`}</BidiText>)).toBe(
      `<bdi data-slot="bidi-text" dir="auto">${RLI}a${PDI}\u2029${RLO}b</bdi>`,
    );
  });

  it("keeps markup-looking text literal and renders nothing for an empty value", () => {
    expect(renderToStaticMarkup(<BidiText>{"<b>x</b>"}</BidiText>)).toContain(
      "&lt;b&gt;x&lt;/b&gt;",
    );
    expect(renderToStaticMarkup(<BidiText>{null}</BidiText>)).toBe("");
    expect(renderToStaticMarkup(<BidiText>{""}</BidiText>)).toBe("");
  });

  it("passes the class through without changing direction", () => {
    expect(renderToStaticMarkup(<BidiText className="font-mono">{"a"}</BidiText>)).toBe(
      '<bdi data-slot="bidi-text" dir="auto" class="font-mono">a</bdi>',
    );
  });
});
