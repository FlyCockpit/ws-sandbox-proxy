import { createHash } from "node:crypto";
import { env } from "@wssp/env/server";
import { cliReleaseBaseUrl } from "./install-script.js";
import { SERVER_VERSION } from "./version.js";

export type HostUpdateRelease = {
  version: string;
  available: boolean;
  artifacts: Record<string, string>;
  digest: string | null;
};

/** Every checksum line is validated, including artifacts this host cannot install. */
export function parseHostUpdateManifest(text: string): Record<string, string> {
  const artifacts: Record<string, string> = {};
  const seen = new Set<string>();
  for (const line of text.split(/\r?\n/)) {
    if (!line) continue;
    const match = /^([0-9a-f]{64}) [ *]([A-Za-z0-9_.-]+)$/.exec(line);
    if (!match?.[1] || !match[2] || seen.has(match[2]))
      throw new Error("Invalid release manifest.");
    const [, hash, name] = match;
    seen.add(name);
    const target = /^wssp-([a-z0-9_.-]+-unknown-linux-musl)\.tar\.xz$/.exec(name)?.[1];
    if (target) artifacts[target] = hash;
  }
  if (!Object.keys(artifacts).length) throw new Error("No Linux release artifacts.");
  return artifacts;
}

/** HTTPS only, never userinfo: the same rule `WSSP_CLI_RELEASE_BASE_URL` enforces at startup
 * (it also feeds `/install.sh`). Hosts may use a loopback HTTP mirror for their own base. */
export function releaseOriginAllowed(url: URL): boolean {
  return url.protocol === "https:" && !url.username && !url.password;
}

export function createHostUpdateReleaseFetcher(options: {
  base: string;
  version: string;
  fetch?: typeof fetch;
  now?: () => number;
}) {
  const fetcher = options.fetch ?? fetch;
  const now = options.now ?? Date.now;
  let cached: { until: number; value: HostUpdateRelease } | undefined;
  let pending: Promise<HostUpdateRelease> | undefined;
  async function load(): Promise<HostUpdateRelease> {
    try {
      let url = new URL(`${options.base.replace(/\/+$/, "")}/sha256.sum`);
      const signal = AbortSignal.timeout(10_000);
      let response: Response | undefined;
      for (let redirects = 0; redirects <= 5; redirects++) {
        if (!releaseOriginAllowed(url)) throw new Error("Invalid release origin.");
        response = await fetcher(url, { redirect: "manual", signal });
        if (![301, 302, 303, 307, 308].includes(response.status)) break;
        const location = response.headers.get("location");
        await response.body?.cancel();
        if (!location || redirects === 5) throw new Error("Invalid release redirect.");
        url = new URL(location, url);
      }
      if (!response?.ok || !response.body) {
        await response?.body?.cancel();
        throw new Error("Release unavailable.");
      }
      const length = response.headers.get("content-length");
      if (length && (!/^\d+$/.test(length) || Number(length) > 65536)) {
        await response.body.cancel();
        throw new Error("Release manifest exceeds bound.");
      }
      const reader = response.body.getReader();
      const chunks: Uint8Array[] = [];
      let bytes = 0;
      try {
        while (true) {
          const next = await reader.read();
          if (next.done) break;
          bytes += next.value.byteLength;
          if (bytes > 65536) throw new Error("Release manifest exceeds bound.");
          chunks.push(next.value);
        }
      } finally {
        await reader.cancel().catch(() => undefined);
      }
      const artifacts = parseHostUpdateManifest(
        new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks)),
      );
      const digest = createHash("sha256")
        .update(JSON.stringify(Object.entries(artifacts).sort(([a], [b]) => a.localeCompare(b))))
        .digest("hex");
      const value = { version: options.version, available: true, artifacts, digest };
      cached = { until: now() + 300_000, value };
      return value;
    } catch {
      const value = { version: options.version, available: false, artifacts: {}, digest: null };
      cached = { until: now() + 30_000, value };
      return value;
    }
  }
  const refresh = (): Promise<HostUpdateRelease> => {
    if (cached && cached.until > now()) return Promise.resolve(cached.value);
    pending ??= load().finally(() => {
      pending = undefined;
    });
    return pending;
  };
  return Object.assign(refresh, {
    cached(): HostUpdateRelease | null {
      const value = cached && cached.until > now() ? cached.value : null;
      void refresh();
      return value;
    },
  });
}

export const fetchHostUpdateRelease = createHostUpdateReleaseFetcher({
  base: cliReleaseBaseUrl(env.WSSP_CLI_RELEASE_BASE_URL),
  version: SERVER_VERSION,
});
