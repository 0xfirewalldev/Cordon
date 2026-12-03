import type { ScopeGuardRuntime } from './runtime';

const MAX_CONCURRENT_PER_ENGAGEMENT = 3;
const MAX_CONCURRENT_GLOBAL = 10;
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX_RUNS = 20;

const globalForRunManager = globalThis as unknown as {
  __scopeGuardRunState?: {
    activeGlobal: number;
    activeByEngagement: Map<string, number>;
    recentTimestamps: Map<string, number[]>;
  };
};

function getState() {
  if (!globalForRunManager.__scopeGuardRunState) {
    globalForRunManager.__scopeGuardRunState = {
      activeGlobal: 0,
      activeByEngagement: new Map(),
      recentTimestamps: new Map(),
    };
  }
  return globalForRunManager.__scopeGuardRunState;
}

export type RunSlotResult =
  | { readonly ok: true; readonly release: () => void }
  | { readonly ok: false; readonly status: 429; readonly error: string };

export function acquireRunSlot(
  engagementId: string,
  rt?: Pick<ScopeGuardRuntime, 'runs'>
): RunSlotResult {
  const state = getState();
  const now = Date.now();

  const timestamps = (state.recentTimestamps.get(engagementId) ?? []).filter(
    (t) => now - t < RATE_LIMIT_WINDOW_MS
  );
  const dbRecent = rt
    ? rt.runs.countRecentByEngagement(engagementId, now - RATE_LIMIT_WINDOW_MS)
    : 0;
  if (Math.max(timestamps.length, dbRecent) >= RATE_LIMIT_MAX_RUNS) {
    state.recentTimestamps.set(engagementId, timestamps);
    return {
      ok: false,
      status: 429,
      error: 'Rate limit exceeded for engagement runs',
    };
  }

  const engActive = Math.max(
    state.activeByEngagement.get(engagementId) ?? 0,
    rt ? rt.runs.countActiveByEngagement(engagementId) : 0
  );
  if (engActive >= MAX_CONCURRENT_PER_ENGAGEMENT) {
    return {
      ok: false,
      status: 429,
      error: 'Concurrent run limit reached for engagement',
    };
  }

  const globalActive = Math.max(
    state.activeGlobal,
    rt ? rt.runs.countActiveGlobal() : 0
  );
  if (globalActive >= MAX_CONCURRENT_GLOBAL) {
    return {
      ok: false,
      status: 429,
      error: 'Global concurrent run limit reached',
    };
  }

  timestamps.push(now);
  state.recentTimestamps.set(engagementId, timestamps);
  state.activeGlobal++;
  state.activeByEngagement.set(
    engagementId,
    (state.activeByEngagement.get(engagementId) ?? 0) + 1
  );

  let released = false;
  return {
    ok: true,
    release: () => {
      if (released) return;
      released = true;
      state.activeGlobal = Math.max(0, state.activeGlobal - 1);
      const current = state.activeByEngagement.get(engagementId) ?? 0;
      if (current <= 1) {
        state.activeByEngagement.delete(engagementId);
      } else {
        state.activeByEngagement.set(engagementId, current - 1);
      }
    },
  };
}
