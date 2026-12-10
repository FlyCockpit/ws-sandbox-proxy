import { describe, expect, it } from "vitest";
import { withCleanClientName } from "./oauth-client-name";

describe("withCleanClientName", () => {
  it("cleans a registered or refreshed client name the way the migration did", () => {
    expect(withCleanClientName({ name: "Agent\r\n\u202eX", clientId: "c" })).toEqual({
      name: "Agent X",
      clientId: "c",
    });
    expect(withCleanClientName({ name: "\n\ufeff" })).toEqual({ name: null });
    expect(withCleanClientName({ name: { set: "Tool\u2066" } })).toEqual({ name: { set: "Tool" } });
  });

  it("leaves display text, absent and null names alone", () => {
    for (const data of [
      { name: "  Helpful Agent  " },
      { name: "Team\u200dmate\u200f" },
      { name: null },
      { name: "" },
      { name: { set: "" } },
      { name: "\u{1f600} App\u200f" },
      { clientId: "c" },
    ])
      expect(withCleanClientName(data)).toEqual(data);
  });
});
