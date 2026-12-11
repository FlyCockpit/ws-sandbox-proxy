import { type QueryKey, useQueryClient } from "@tanstack/react-query";
import { retryQueryAfterFailure } from "@/lib/document-identity";
import { isQueryAccessError } from "@/lib/query-access-error";

export function useAdminReadRetry(queryKey: QueryKey) {
  const client = useQueryClient();
  const retry =
    client.getQueryDefaults(queryKey).retry ??
    client.getDefaultOptions().queries?.retry ??
    retryQueryAfterFailure;
  return (failureCount: number, error: Error): boolean => {
    if (isQueryAccessError(error)) {
      // Evict at the failed attempt. A later transport failure or remount
      // must have no old payload to show while authorization is unknown.
      client.getQueryCache().find({ queryKey, exact: true })?.setState({
        data: undefined,
        dataUpdatedAt: 0,
        status: "pending",
      });
      return false;
    }
    if (typeof retry === "function") return retry(failureCount, error);
    return retry === true || (typeof retry === "number" && failureCount < retry);
  };
}
