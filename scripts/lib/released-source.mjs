import { spawnSync } from "node:child_process";
import releasedServer from "../../packages/config/src/released-server.json" with { type: "json" };

const releaseRepository = releasedServer.source;
if (
  typeof releaseRepository !== "string" ||
  !releaseRepository.startsWith("https://") ||
  !URL.canParse(releaseRepository)
) {
  throw new Error("released-server.json: source must be the public HTTPS repository URL");
}

export const finalReleaseVersion = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

export function ensureReleasedTagCommit(
  cwd,
  { version, tag, commit },
  { allowUntaggedCommit, source = releaseRepository },
) {
  if (
    !finalReleaseVersion.test(version) ||
    tag !== `v${version}` ||
    !/^[a-f0-9]{40}$/.test(commit)
  ) {
    throw new Error(`Invalid release pin: ${tag} (${commit})`);
  }

  function resolveCommit(ref) {
    const result = spawnSync("git", ["rev-parse", "--verify", "--quiet", `${ref}^{commit}`], {
      cwd,
      encoding: "utf8",
    });
    if (result.error) throw result.error;
    return result.status === 0 ? result.stdout.trim() : null;
  }

  const tagRef = `refs/tags/${tag}`;
  let tagged = resolveCommit(tagRef);
  if (tagged === null) {
    // Uploaded gate trees can have the commit but no tags. Keep those runs offline.
    if (allowUntaggedCommit && resolveCommit(commit) === commit) return;

    // Leave the checkout's tag inventory intact for the daemon freshness check.
    // A synthetic origin may not serve a published release by SHA.
    const fetchedRef = `refs/wssp-compat/${tag}`;
    const fetch = spawnSync(
      "git",
      ["fetch", "--quiet", "--no-tags", "--depth=1", source, `+${tagRef}:${fetchedRef}`],
      { cwd, stdio: "inherit", timeout: 5 * 60_000 },
    );
    if (fetch.error) throw fetch.error;
    if (fetch.status !== 0) throw new Error(`Could not fetch release tag ${tag} from ${source}`);
    tagged = resolveCommit(fetchedRef);
  }
  if (tagged !== commit) {
    throw new Error(`${tag} resolves to ${tagged}, expected ${commit}`);
  }
}
