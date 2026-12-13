import { AsyncLocalStorage } from "node:async_hooks";

/** Single control-plane process: changes fence reads BEFORE starting database IO.
 * No database lock is held across socket IO. Tickets are checked synchronously
 * immediately before an effect; a ticket sampled during a change never grants.
 * Durable rows remain authoritative after restart and at every active boundary.
 */
/** At least one identity is required: an unscoped ticket or change is unrepresentable. */
export type AuthorityScope =
  | { ownerId: string; hostId?: string; credentialId?: string }
  | { ownerId?: string; hostId: string; credentialId?: string }
  | { ownerId?: string; hostId?: string; credentialId: string };

export type CommittedAuthorityScope = (
  | { kind: "global" }
  | ({ kind: "scoped" } & AuthorityScope)
) & {
  /**
   * The request that made the change, when it ran under
   * {@link withAuthorityOrigin}. Lets a request-lifetime listener tell its own
   * committed writes from everyone else's; it is never authority.
   */
  origin?: object;
};

const origins = new AsyncLocalStorage<object>();

/**
 * Runs `work` as `origin`: every authority change it starts (in its async
 * context) is reported committed with `origin`. Only a request-lifetime
 * listener that must outlive its own writes (the MCP plane) uses this; the
 * tickets themselves ignore it.
 */
export function withAuthorityOrigin<T>(origin: object, work: () => T): T {
  return origins.run(origin, work);
}

function withOrigin<S extends CommittedAuthorityScope>(scope: S, origin: object | undefined): S {
  return origin === undefined ? scope : { ...scope, origin };
}

let globalRevision = 0;
let globalChanging = 0;
let globalSettles = 0;
const committedListeners = new Set<(scope: CommittedAuthorityScope) => void>();
const versions = new Map<string, VersionState>();
/** Owner settles counted by settle marks only, never by tickets (see `holdAuthorityChange`). */
const ownerOnlySettles = new Map<string, number>();
const settlesOf = (key: string) =>
  (versions.get(key)?.settles ?? 0) + (ownerOnlySettles.get(key) ?? 0);

function version(key: string): VersionState {
  let state = versions.get(key);
  if (!state) {
    state = { revision: 0, changing: 0, settles: 0 };
    versions.set(key, state);
  }
  return state;
}

function resourceKey(kind: "host" | "credential", id: string, ownerId?: string): string {
  return JSON.stringify([kind, ownerId ?? null, id]);
}

function scopedVersionKeys(scope: AuthorityScope): string[] {
  const keys: string[] = [];
  if (scope.ownerId !== undefined) keys.push(`owner:${scope.ownerId}`);
  for (const [kind, id] of [
    ["host", scope.hostId],
    ["credential", scope.credentialId],
  ] as const) {
    if (id === undefined) continue;
    keys.push(resourceKey(kind, id));
    if (scope.ownerId !== undefined) keys.push(resourceKey(kind, id, scope.ownerId));
  }
  return keys;
}

function notifyCommitted(scope: CommittedAuthorityScope) {
  queueMicrotask(() => {
    for (const listener of committedListeners) {
      try {
        listener(scope);
      } catch {
        /* Isolate listener failures. */
      }
    }
  });
}

type VersionState = { revision: number; changing: number; settles: number };

/** Each live hold's own contribution to the version states it bumped. */
const holdStates = new WeakMap<AuthorityChangeHold, { states: VersionState[]; settled: boolean }>();

function ownContribution(state: VersionState, exempt: readonly AuthorityChangeHold[]) {
  let revision = 0;
  let changing = 0;
  for (const hold of exempt) {
    const own = holdStates.get(hold);
    if (!own) continue;
    for (const held of own.states) {
      if (held !== state) continue;
      // A hold bumps the revision once when taken and once when settled.
      revision += own.settled ? 2 : 1;
      if (!own.settled) changing += 1;
    }
  }
  return { revision, changing };
}

export type AuthorityTicketOptions = {
  /**
   * Scoped holds the caller itself took (a request's own write, held across
   * its transaction). Their marks are discounted, and only theirs: any other
   * scoped change and every global change still fence the ticket.
   */
  exempt?: readonly AuthorityChangeHold[];
};

/** Every ticket requires an explicit scope and includes the global policy generation. */
export function authorityTicket(
  scope: AuthorityScope,
  options: AuthorityTicketOptions = {},
): () => boolean {
  const keys = scopedVersionKeys(scope);
  if (keys.length === 0)
    throw new Error("Authority ticket requires an owner, host, or credential scope.");
  const exempt = options.exempt ?? [];
  const globalSampled = globalRevision;
  const globalAvailable = globalChanging === 0;
  // Sampling never allocates: tickets name caller-supplied ids, and an entry per
  // id ever asked about would grow without bound. Only changes create entries,
  // so a key absent at sampling is still current exactly while it stays absent.
  const snapshots = keys.map((key) => {
    const state = versions.get(key);
    if (!state) return { key, state: undefined, sampled: 0, available: true };
    const own = ownContribution(state, exempt);
    return {
      key,
      state,
      sampled: state.revision - own.revision,
      available: state.changing - own.changing === 0,
    };
  });
  return () => {
    if (!globalAvailable || globalChanging !== 0 || globalRevision !== globalSampled) return false;
    return snapshots.every(({ key, state, sampled, available }) => {
      if (!state) return !versions.has(key);
      const own = ownContribution(state, exempt);
      return (
        available &&
        state.changing - own.changing === 0 &&
        state.revision - own.revision === sampled
      );
    });
  };
}

/**
 * True while no change of the scope (or global policy) has SETTLED since
 * sampling; changes still in flight do not count (they have committed
 * nothing yet). A request-lifetime listener pairs it with a durable re-read:
 * sampled before the read, it proves the read saw every settled change,
 * including one whose commit notification has not been delivered yet.
 */
export function authoritySettleMark(scope: AuthorityScope): () => boolean {
  const keys = scopedVersionKeys(scope);
  if (keys.length === 0)
    throw new Error("Authority settle mark requires an owner, host, or credential scope.");
  const globalSampled = globalSettles;
  const snapshots = keys.map((key) => ({ key, settles: settlesOf(key) }));
  return () =>
    globalSettles === globalSampled &&
    snapshots.every(({ key, settles }) => settlesOf(key) === settles);
}

/** Number of tracked authority keys; exposed so tests can prove reads do not allocate. */
export function trackedAuthorityKeyCount(): number {
  return versions.size;
}

/** Number of registered commit listeners; exposed so tests can prove a
 * request detaches its listener on every path. */
export function authorityCommitListenerCount(): number {
  return committedListeners.size;
}

export function onAuthorityCommitted(
  listener: (scope: CommittedAuthorityScope) => void,
): () => void {
  committedListeners.add(listener);
  return () => committedListeners.delete(listener);
}

/** Invalidates every in-process authority ticket (global policy such as forced 2FA). */
export async function withGlobalAuthorityChange<T>(change: () => Promise<T>): Promise<T> {
  const origin = origins.getStore();
  globalRevision += 1;
  globalChanging += 1;
  try {
    return await change();
  } finally {
    globalChanging -= 1;
    globalRevision += 1;
    globalSettles += 1;
    notifyCommitted(withOrigin({ kind: "global" }, origin));
  }
}

/**
 * A scoped authority change whose in-flight mark is released by settle().
 * Callers wrapping a database transaction settle ONLY after that transaction
 * commits or rolls back: a ticket sampled between the change's statements and
 * the commit must never authorize against pre-commit state (e.g. a host
 * deletion whose allowlist cascade is still uncommitted).
 */
export type AuthorityChangeHold = {
  /** Idempotent: the in-flight mark is released exactly once. */
  settle(committed?: boolean): void;
};

export function holdAuthorityChange(scope: AuthorityScope): AuthorityChangeHold {
  // Bump the most specific key for EVERY id in the scope, so a ticket scoped to any
  // named host or credential observes the change (an owner-only change bumps the owner).
  const keys: string[] = [];
  if (scope.credentialId !== undefined)
    keys.push(resourceKey("credential", scope.credentialId, scope.ownerId));
  if (scope.hostId !== undefined) keys.push(resourceKey("host", scope.hostId, scope.ownerId));
  if (keys.length === 0 && scope.ownerId !== undefined) keys.push(`owner:${scope.ownerId}`);
  if (keys.length === 0) {
    throw new Error("Authority change requires an owner, host, or credential scope.");
  }
  const origin = origins.getStore();
  const states = keys.map(version);
  for (const state of states) {
    state.revision += 1;
    state.changing += 1;
  }
  // A settle mark covers what the MCP listener re-reads for: an owner's
  // change that names no credential. A host change (host deletion cascades
  // selected-host grants) therefore also settles its owner, in a separate
  // counter: owner tickets are neither fenced nor allocated by it.
  const ownerSettled =
    scope.ownerId !== undefined && scope.hostId !== undefined && scope.credentialId === undefined
      ? `owner:${scope.ownerId}`
      : undefined;
  const own = { states, settled: false };
  const hold: AuthorityChangeHold = {
    settle(committed = true) {
      if (own.settled) return;
      own.settled = true;
      for (const state of states) {
        state.changing -= 1;
        state.revision += 1;
        state.settles += 1;
      }
      if (ownerSettled)
        ownerOnlySettles.set(ownerSettled, (ownerOnlySettles.get(ownerSettled) ?? 0) + 1);
      if (committed) notifyCommitted(withOrigin({ kind: "scoped", ...scope }, origin));
    },
  };
  holdStates.set(hold, own);
  return hold;
}

export async function withAuthorityChange<T>(
  scope: AuthorityScope,
  change: () => Promise<T>,
): Promise<T> {
  const hold = holdAuthorityChange(scope);
  try {
    return await change();
  } finally {
    hold.settle();
  }
}
