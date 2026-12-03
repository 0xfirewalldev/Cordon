import crypto from 'node:crypto';
import dns from 'node:dns';
import fs from 'node:fs';
import path from 'node:path';
import {
  createAuditLog,
  createFileCheckpointAnchor,
  type AuditLog,
  type CheckpointAnchor,
} from '@scope-guard/audit';
import {
  createEngagementRepo,
  createMembershipRepo,
  createRunRepo,
  createScopeVersionRepo,
  createSessionRevocationRepo,
  createSqliteAuditStore,
  openDatabase,
} from '@scope-guard/db';
import {
  createAuditApprovals,
  createDnsResolver,
  createGate,
  type Gate,
  type ScopeApprovals,
} from '@scope-guard/gate';

export interface ScopeGuardRuntime {
  readonly audit: AuditLog;
  readonly approvals: ScopeApprovals;
  readonly gate: Gate;
  readonly engagements: ReturnType<typeof createEngagementRepo>;
  readonly memberships: ReturnType<typeof createMembershipRepo>;
  readonly scopes: ReturnType<typeof createScopeVersionRepo>;
  readonly runs: ReturnType<typeof createRunRepo>;
  readonly revokedSessions: ReturnType<typeof createSessionRevocationRepo>;
  readonly checkpointAnchor: CheckpointAnchor;
}

const globalForSg = globalThis as unknown as {
  __scopeGuardRuntime?: ScopeGuardRuntime;
};

function buildDnsResolver() {
  const envServers = process.env.SCOPE_GUARD_DNS_SERVERS
    ?.split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const systemServers = dns.getServers();
  const servers =
    envServers && envServers.length > 0
      ? envServers
      : systemServers.length > 0
        ? systemServers
        : undefined;
  return createDnsResolver({
    ...(servers ? { servers } : {}),
    timeoutMs: 1000,
  });
}

export function getRuntime(): ScopeGuardRuntime {
  if (globalForSg.__scopeGuardRuntime) {
    return globalForSg.__scopeGuardRuntime;
  }

  const dbPath =
    process.env.SCOPE_GUARD_DB_PATH ??
    path.join(process.cwd(), '.data', 'scope-guard.db');
  const db = openDatabase(dbPath);
  const auditStore = createSqliteAuditStore(db);
  const baseAudit = createAuditLog({ store: auditStore });

  const checkpointPath =
    process.env.SCOPE_GUARD_CHECKPOINT_PATH ??
    (dbPath === ':memory:'
      ? path.join(process.cwd(), '.data', 'memory.checkpoints.jsonl')
      : `${dbPath}.checkpoints.jsonl`);
  const resolveCheckpointSecret = (): Buffer => {
    const explicit = process.env.SCOPE_GUARD_CHECKPOINT_SECRET;
    if (explicit && explicit.length >= 16) {
      return Buffer.from(explicit, 'utf8');
    }
    if (process.env.NODE_ENV === 'production') {
      throw new Error(
        'SCOPE_GUARD_CHECKPOINT_SECRET (min 16 chars) must be set in production'
      );
    }
    const authSecret = process.env.SCOPE_GUARD_AUTH_SECRET;
    if (authSecret && authSecret.length >= 16) {
      return Buffer.from(
        crypto.hkdfSync(
          'sha256',
          Buffer.from(authSecret, 'utf8'),
          Buffer.from('cordon-checkpoint-v1', 'utf8'),
          Buffer.from('checkpoint-hmac', 'utf8'),
          32
        )
      );
    }
    const devKeyPath = path.join(path.dirname(checkpointPath), '.checkpoint-key');
    fs.mkdirSync(path.dirname(devKeyPath), { recursive: true, mode: 0o700 });
    if (fs.existsSync(devKeyPath)) {
      return Buffer.from(fs.readFileSync(devKeyPath, 'utf8').trim(), 'hex');
    }
    const generated = crypto.randomBytes(32);
    fs.writeFileSync(devKeyPath, generated.toString('hex'), {
      encoding: 'utf8',
      mode: 0o600,
    });
    return generated;
  };
  const checkpointSecret = resolveCheckpointSecret();
  const checkpointAnchor = createFileCheckpointAnchor({
    filePath: checkpointPath,
    secret: checkpointSecret,
  });

  const audit: AuditLog = {
    async append(event) {
      const res = await baseAudit.append(event);
      if (res.ok) {
        checkpointAnchor.record(res.record);
      }
      return res;
    },
    head: (id) => baseAudit.head(id),
    list: (id, opts) => baseAudit.list(id, opts),
    listAll: (id, pageSize) => baseAudit.listAll(id, pageSize),
    verify: (id, opts) =>
      baseAudit.verify(id, {
        ...opts,
        expectedHead:
          opts?.expectedHead ?? checkpointAnchor.getExpectedHead(id),
      }),
  };

  const engagements = createEngagementRepo(db);
  const approvals = createAuditApprovals(audit);
  const gate = createGate({
    audit,
    approvals,
    resolver: buildDnsResolver(),
    getEngagementStatus: (engagementId) =>
      engagements.get(engagementId)?.status ?? null,
  });

  const runs = createRunRepo(db);
  runs.reapStaleRuns(Date.now() - 5 * 60 * 1000);

  const runtime: ScopeGuardRuntime = {
    audit,
    approvals,
    gate,
    engagements,
    memberships: createMembershipRepo(db),
    scopes: createScopeVersionRepo(db),
    runs,
    revokedSessions: createSessionRevocationRepo(db),
    checkpointAnchor,
  };

  globalForSg.__scopeGuardRuntime = runtime;
  return runtime;
}
