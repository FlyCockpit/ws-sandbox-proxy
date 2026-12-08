import { useQuery, useQueryClient } from "@tanstack/react-query";
import { type HostUpdateOverview, hostUpdatePollInterval } from "@/lib/host-update";
import { createIdleBackoff } from "@/lib/poll-backoff";
import { orpc } from "@/utils/orpc";

const HOST_UPDATE_IDLE_MAX_MS = 120_000;
const hostUpdateRefetchInterval = createIdleBackoff<HostUpdateOverview>({
  baseMs: 30_000,
  maxMs: HOST_UPDATE_IDLE_MAX_MS,
  busyMs: 3_000,
  isBusy: (data) => hostUpdatePollInterval(data) === 3000,
});

/** All reads stay bounded; include every page for accurate batch counts and old host details. */
export function useHostUpdateOverview(options?: { enabled?: boolean }) {
  return useQuery({
    ...orpc.sandboxHosts.update.overview.queryOptions({ input: { limit: 100 } }),
    queryKey: [...orpc.sandboxHosts.update.overview.key(), "all-hosts"],
    queryFn: async ({ signal }): Promise<HostUpdateOverview> => {
      const first = await orpc.sandboxHosts.update.overview.call({ limit: 100 }, { signal });
      const hosts = [...first.hosts];
      let cursor = first.nextCursor;
      while (cursor) {
        const page = await orpc.sandboxHosts.update.overview.call(
          { limit: 100, cursor },
          { signal },
        );
        hosts.push(...page.hosts);
        cursor = page.nextCursor;
      }
      return { ...first, hosts, nextCursor: null };
    },
    enabled: options?.enabled ?? true,
    staleTime: 10_000,
    refetchIntervalInBackground: false,
    refetchInterval: hostUpdateRefetchInterval,
    meta: { skipGlobalErrorToast: true },
  });
}

export function useInvalidateHostUpdates() {
  const client = useQueryClient();
  return async () => {
    await Promise.all([
      client.invalidateQueries({ queryKey: orpc.sandboxHosts.update.overview.key() }),
      client.invalidateQueries({ queryKey: orpc.sandboxHosts.listHosts.key() }),
      client.invalidateQueries({ queryKey: orpc.sandboxHosts.getHost.key() }),
    ]);
  };
}
