import incusVersions from "./incus-versions.json";

/**
 * Incus release series (`major.minor`) this wssp release was tested on.
 * `incus-versions.json` is the one list: the Rust node daemon reads the same
 * file (`crates/sandbox-protocol/src/incus_version.rs`) and
 * `docs/guide/hosts.md#tested-incus-versions` mirrors it (a test pins all
 * three together). An untested version is a warning, never a refusal.
 */
export const INCUS_TESTED_SERIES: readonly string[] = incusVersions.testedSeries;

/** Docs page (relative to the repository's `docs/`) explaining the list. */
export const INCUS_TESTED_VERSIONS_DOC: string = incusVersions.docsPath;

/** Bounded wire form of a daemon-reported Incus server version. */
export const INCUS_VERSION_MAX_LENGTH = 32;
export const INCUS_VERSION_PATTERN = /^[0-9A-Za-z.+~-]+$/;

const RELEASE = /^(\d{1,4})\.(\d{1,4})(?:\.\d{1,4})?$/;

/**
 * Whether a reported Incus server version (`7.6`, `7.6.2`) belongs to a tested
 * series. Anything else (another series, a pre-release, unparseable text) is
 * untested.
 */
export function isTestedIncusVersion(version: string): boolean {
  const match = RELEASE.exec(version);
  if (!match) return false;
  const series = `${Number(match[1])}.${Number(match[2])}`;
  return INCUS_TESTED_SERIES.includes(series);
}
