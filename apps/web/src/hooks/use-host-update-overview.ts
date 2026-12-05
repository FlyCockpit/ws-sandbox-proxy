import { useQuery, useQueryClient } from "@tanstack/react-query";
import { type HostUpdateOverview, hostUpdatePollInterval } from "@/lib/host-update";
import { orpc } from "@/utils/orpc";

/** All reads stay bounded; include every page for accurate batch counts and old host details. */
export function useHostUpdateOverview() {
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
    staleTime: 0,
    refetchInterval: (query) => hostUpdatePollInterval(query.state.data),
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
