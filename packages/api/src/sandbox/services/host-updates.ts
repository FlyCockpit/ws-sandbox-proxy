import { ORPCError } from "@orpc/server";
import { serviceProcedure } from "../../lib/sdk-key-access";
import type { Principal } from "../contracts";
import { startAllHostUpdates, stopAllHostUpdates } from "../host-update-batches";
import { hostUpdateOverview } from "../host-update-overview";
import { setHostUpdatePolicy, startHostUpdate } from "../host-updates";
import { sessionIdOf } from "../principal-kinds";

function browserSessionId(owner: Principal): string {
  const id = sessionIdOf(owner);
  if (!id) throw new ORPCError("UNAUTHORIZED");
  return id;
}

export const overview = serviceProcedure(
  { sessionOnly: true },
  (owner: Principal, input: { limit: number; cursor?: string }) =>
    hostUpdateOverview(owner.ownerId, input),
);
export const start = serviceProcedure(
  { sessionOnly: true },
  (owner: Principal, input: { hostId: string; expectedVersion: string }) =>
    startHostUpdate(owner.ownerId, input.hostId, browserSessionId(owner), input.expectedVersion),
);
export const startAll = serviceProcedure(
  { sessionOnly: true },
  (owner: Principal, input: { expectedVersion: string }) =>
    startAllHostUpdates(owner.ownerId, browserSessionId(owner), input.expectedVersion),
);
export const stopAll = serviceProcedure(
  { sessionOnly: true },
  (owner: Principal, _input: undefined) => stopAllHostUpdates(owner.ownerId),
);
export const setPolicy = serviceProcedure(
  { sessionOnly: true },
  (owner: Principal, input: { hostId: string; policy: "ALLOWED" | "OFF" }) =>
    setHostUpdatePolicy(owner.ownerId, input.hostId, input.policy),
);
