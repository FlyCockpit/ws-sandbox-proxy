import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import cases from "../../../crates/sandbox-protocol/fixtures/incus_version_cases.json";
import {
  INCUS_TESTED_SERIES,
  INCUS_TESTED_VERSIONS_DOC,
  INCUS_VERSION_MAX_LENGTH,
  INCUS_VERSION_PATTERN,
  isTestedIncusVersion,
} from "./incus-versions";

describe("tested Incus versions", () => {
  it.each(cases)("$version → tested=$tested (shared with the Rust daemon)", (row) => {
    expect(isTestedIncusVersion(row.version)).toBe(row.tested);
  });

  it("lists well-formed, unique major.minor series", () => {
    expect(INCUS_TESTED_SERIES.length).toBeGreaterThan(0);
    expect(new Set(INCUS_TESTED_SERIES).size).toBe(INCUS_TESTED_SERIES.length);
    for (const series of INCUS_TESTED_SERIES) {
      expect(series).toMatch(/^[1-9]\d{0,3}\.(0|[1-9]\d{0,3})$/);
      expect(isTestedIncusVersion(series)).toBe(true);
      expect(series.length).toBeLessThanOrEqual(INCUS_VERSION_MAX_LENGTH);
      expect(series).toMatch(INCUS_VERSION_PATTERN);
    }
  });

  it("is mirrored by the hosts guide's tested-versions table", () => {
    const [page, anchor] = INCUS_TESTED_VERSIONS_DOC.split("#");
    const guide = readFileSync(new URL(`../../../docs/${page}`, import.meta.url), "utf8");
    expect(guide).toContain("## Tested Incus versions");
    expect(anchor).toBe("tested-incus-versions");
    const section = guide.split("## Tested Incus versions")[1]?.split(/\n## /)[0] ?? "";
    const documented = [...section.matchAll(/^\| (\d+\.\d+) +\|/gm)].map((m) => m[1]);
    expect(documented).toEqual([...INCUS_TESTED_SERIES]);
  });
});
