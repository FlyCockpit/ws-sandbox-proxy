import { beforeEach, expect, it, vi } from "vitest";

vi.mock("@wssp/env/server", () => ({ env: {} }));

import {
  createHostUpdateReleaseFetcher,
  parseHostUpdateManifest,
  releaseOriginAllowed,
} from "./host-update-release.js";

const hash = "a".repeat(64);
const manifest = `${hash}  wssp-x86_64-unknown-linux-musl.tar.xz\n`;
beforeEach(() => vi.restoreAllMocks());
it("selects Linux musl archives, validates every line, and rejects duplicates", () => {
  expect(parseHostUpdateManifest(manifest)).toEqual({ "x86_64-unknown-linux-musl": hash });
  for (const body of [
    manifest + manifest,
    manifest + "garbage\n",
    manifest.toUpperCase(),
    "",
    `${hash}  ../wssp-x86_64-unknown-linux-musl.tar.xz\n`,
  ])
    expect(() => parseHostUpdateManifest(body)).toThrow();
});
it("caches successes for five minutes and deduplicates concurrent fetches", async () => {
  let now = 0;
  const fetcher = vi.fn<typeof fetch>().mockImplementation(async () => new Response(manifest));
  const release = createHostUpdateReleaseFetcher({
    base: "https://releases.test/v1.1.0",
    version: "1.1.0",
    fetch: fetcher,
    now: () => now,
  });
  const [a, b] = await Promise.all([release(), release()]);
  expect(a).toEqual(b);
  expect(a.available).toBe(true);
  expect(fetcher).toHaveBeenCalledTimes(1);
  now = 299_999;
  await release();
  expect(fetcher).toHaveBeenCalledTimes(1);
  now = 300_000;
  await release();
  expect(fetcher).toHaveBeenCalledTimes(2);
});
it("caches a failure for thirty seconds, then retries", async () => {
  let now = 0;
  const fetcher = vi
    .fn<typeof fetch>()
    .mockRejectedValueOnce(new Error("offline"))
    .mockImplementation(async () => new Response(manifest));
  const release = createHostUpdateReleaseFetcher({
    base: "https://releases.test/v1",
    version: "1.1.0",
    fetch: fetcher,
    now: () => now,
  });
  expect((await release()).available).toBe(false);
  now = 29_999;
  expect((await release()).available).toBe(false);
  expect(fetcher).toHaveBeenCalledTimes(1);
  now = 30_000;
  expect((await release()).available).toBe(true);
});
it("refuses HTTP origins and HTTPS to HTTP redirects before fetching them", async () => {
  const fetcher = vi
    .fn<typeof fetch>()
    .mockImplementation(
      async () =>
        new Response(null, { status: 302, headers: { location: "http://unsafe.test/sha256.sum" } }),
    );
  const release = createHostUpdateReleaseFetcher({
    base: "https://releases.test/v1",
    version: "1.1.0",
    fetch: fetcher,
  });
  expect((await release()).available).toBe(false);
  expect(fetcher).toHaveBeenCalledTimes(1);
  fetcher.mockClear();
  expect(
    (
      await createHostUpdateReleaseFetcher({
        base: "http://unsafe.test",
        version: "1.1.0",
        fetch: fetcher,
      })()
    ).available,
  ).toBe(false);
  expect(fetcher).not.toHaveBeenCalled();
});
it("requires HTTPS without userinfo, like the startup env schema", () => {
  expect(releaseOriginAllowed(new URL("https://releases.test/v1"))).toBe(true);
  expect(releaseOriginAllowed(new URL("http://127.0.0.1:8099/v1"))).toBe(false);
  expect(releaseOriginAllowed(new URL("http://unsafe.test/v1"))).toBe(false);
  expect(releaseOriginAllowed(new URL("https://user:pw@releases.test/v1"))).toBe(false);
  expect(releaseOriginAllowed(new URL("ftp://releases.test/v1"))).toBe(false);
});
it.each(["header", "stream"])("enforces the 64 KiB %s bound", async (kind) => {
  const fetcher = vi
    .fn<typeof fetch>()
    .mockImplementation(
      async () =>
        new Response(
          "x".repeat(65537),
          kind === "header" ? { headers: { "content-length": "65537" } } : {},
        ),
    );
  expect(
    (
      await createHostUpdateReleaseFetcher({
        base: "https://releases.test",
        version: "1.1.0",
        fetch: fetcher,
      })()
    ).available,
  ).toBe(false);
});
it("uses a ten second abort signal and bounded manual redirects", async () => {
  vi.useFakeTimers();
  try {
    const timeout = vi.spyOn(AbortSignal, "timeout");
    const fetcher = vi
      .fn<typeof fetch>()
      .mockImplementation(
        async () => new Response(null, { status: 302, headers: { location: "/again" } }),
      );
    expect(
      (
        await createHostUpdateReleaseFetcher({
          base: "https://releases.test",
          version: "1.1.0",
          fetch: fetcher,
        })()
      ).available,
    ).toBe(false);
    expect(timeout).toHaveBeenCalledWith(10_000);
    expect(fetcher).toHaveBeenCalledTimes(6);
  } finally {
    vi.useRealTimers();
  }
});

it("cache-only reads return null while refreshing and after expiry without waiting", async () => {
  let now = 0;
  let resolveFetch: (response: Response) => void = () => {};
  const fetcher = vi.fn<typeof fetch>().mockImplementation(
    () =>
      new Promise<Response>((resolve) => {
        resolveFetch = resolve;
      }),
  );
  const release = createHostUpdateReleaseFetcher({
    base: "https://releases.test/v1.1.0",
    version: "1.1.0",
    fetch: fetcher,
    now: () => now,
  });
  expect(release.cached()).toBeNull();
  expect(release.cached()).toBeNull();
  expect(fetcher).toHaveBeenCalledTimes(1);
  resolveFetch(new Response(manifest));
  await release();
  expect(release.cached()?.available).toBe(true);
  now = 300_000;
  expect(release.cached()).toBeNull();
  expect(release.cached()).toBeNull();
  expect(fetcher).toHaveBeenCalledTimes(2);
});
