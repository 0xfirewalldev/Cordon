import dns from 'node:dns/promises';
import path from 'node:path';
import { createAuditLog, type AuditLog } from '@scope-guard/audit';
import {
  createEngagementRepo,
  createRunRepo,
  createScopeVersionRepo,
  createSqliteAuditStore,
  openDatabase,
} from '@scope-guard/db';
import {
  createAuditApprovals,
  createGate,
  type Gate,
  type Resolver,
} from '@scope-guard/gate';

export interface ScopeGuardRuntime {
  readonly audit: AuditLog;
  readonly gate: Gate;
  readonly engagements: ReturnType<typeof createEngagementRepo>;
  readonly scopes: ReturnType<typeof createScopeVersionRepo>;
  readonly runs: ReturnType<typeof createRunRepo>;
}

const globalForSg = globalThis as unknown as {
  __scopeGuardRuntime?: ScopeGuardRuntime;
};

const systemResolver: Resolver = {
  async resolve(host: string) {
    const [v4, v6] = await Promise.allSettled([
      dns.resolve4(host),
      dns.resolve6(host),
    ]);
    const ips: string[] = [];
    if (v4.status === 'fulfilled') ips.push(...v4.value);
    if (v6.status === 'fulfilled') ips.push(...v6.value);
    return ips;
  },
};

export function getRuntime(): ScopeGuardRuntime {
  if (globalForSg.__scopeGuardRuntime) {
    return globalForSg.__scopeGuardRuntime;
  }

  const dbPath =
    process.env.SCOPE_GUARD_DB_PATH ??
    path.join(process.cwd(), '.data', 'scope-guard.db');
  const db = openDatabase(dbPath);
  const auditStore = createSqliteAuditStore(db);
  const audit = createAuditLog({ store: auditStore });
  const approvals = createAuditApprovals(audit);
  const gate = createGate({
    audit,
    approvals,
    resolver: systemResolver,
  });

  const runtime: ScopeGuardRuntime = {
    audit,
    gate,
    engagements: createEngagementRepo(db),
    scopes: createScopeVersionRepo(db),
    runs: createRunRepo(db),
  };

  globalForSg.__scopeGuardRuntime = runtime;
  return runtime;
}
