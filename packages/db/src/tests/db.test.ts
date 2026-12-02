import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  createAuditLog,
  SequenceConflictError,
  type Actor,
} from '@scope-guard/audit';
import { compileScope, computeScopeHash } from '@scope-guard/scope';
import { afterEach, describe, expect, it } from 'vitest';
import {
  createEngagementRepo,
  createRunRepo,
  createScopeVersionRepo,
  createSqliteAuditStore,
  openDatabase,
} from '../index';

const ALICE: Actor = { kind: 'user', id: 'alice' };
const BOB: Actor = { kind: 'user', id: 'bob' };
const NOW = 1_700_000_000_000;

describe('@scope-guard/db', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    while (tempDirs.length > 0) {
      fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  it('persists hash-chained audit records across database reopen and rejects conflicts', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-db-'));
    tempDirs.push(dir);
    const dbPath = path.join(dir, 'audit.db');

    let tick = NOW;
    const db1 = openDatabase(dbPath);
    const store1 = createSqliteAuditStore(db1);
    const log1 = createAuditLog({ store: store1, now: () => tick++ });

    const draft = {
      id: 'sv-1',
      engagementId: 'eng-1',
      notBefore: NOW - 10_000,
      notAfter: NOW + 10_000,
      createdAt: NOW,
      rules: [
        {
          id: 'r1',
          effect: 'include' as const,
          targetType: 'domain' as const,
          pattern: 'example.com',
        },
      ],
    };
    const hash = computeScopeHash(draft);

    const r0 = await log1.append({
      engagementId: 'eng-1',
      actor: ALICE,
      type: 'scope_version_created',
      payload: {
        scopeVersionId: 'sv-1',
        versionHash: hash,
        ruleCount: 1,
        notBefore: draft.notBefore,
        notAfter: draft.notAfter,
      },
    });
    expect(r0.ok).toBe(true);

    const r1 = await log1.append({
      engagementId: 'eng-1',
      actor: BOB,
      type: 'scope_version_approved',
      payload: { scopeVersionId: 'sv-1', versionHash: hash },
    });
    expect(r1.ok).toBe(true);

    if (r0.ok) {
      await expect(store1.append(r0.record)).rejects.toBeInstanceOf(
        SequenceConflictError
      );
    }
    db1.close();

    // Reopen from disk and verify chain
    const db2 = openDatabase(dbPath);
    const store2 = createSqliteAuditStore(db2);
    const log2 = createAuditLog({ store: store2, now: () => tick++ });
    const verified = await log2.verify('eng-1');
    expect(verified).toMatchObject({ ok: true, count: 2 });
    db2.close();
  });

  it('persists engagements, scope versions, runs, and connection logs', () => {
    const db = openDatabase(':memory:');
    const engagements = createEngagementRepo(db);
    const scopes = createScopeVersionRepo(db);
    const runs = createRunRepo(db);

    engagements.create({
      id: 'eng-1',
      name: 'Acme External',
      description: 'Test engagement',
      status: 'draft',
      createdAt: NOW,
      updatedAt: NOW,
      createdBy: ALICE,
    });
    engagements.updateStatus('eng-1', 'active', NOW + 100);
    expect(engagements.get('eng-1')?.status).toBe('active');

    const draft = {
      id: 'sv-1',
      engagementId: 'eng-1',
      notBefore: NOW - 10_000,
      notAfter: NOW + 10_000,
      createdAt: NOW,
      rules: [
        {
          id: 'r1',
          effect: 'include' as const,
          targetType: 'domain' as const,
          pattern: 'example.com',
        },
      ],
    };
    const hash = computeScopeHash(draft);
    const compiled = compileScope({ ...draft, hash });
    expect(compiled.ok).toBe(true);

    scopes.save({
      id: 'sv-1',
      engagementId: 'eng-1',
      hash,
      version: { ...draft, hash },
      createdAt: NOW,
      createdBy: ALICE,
    });
    expect(scopes.listByEngagement('eng-1')).toHaveLength(1);

    runs.saveRun(
      {
        id: 'run-1',
        engagementId: 'eng-1',
        tool: 'http-probe',
        toolClass: 'active-light',
        target: 'https://example.com/',
        scopeVersionId: 'sv-1',
        scopeVersionHash: hash,
        status: 'succeeded',
        exitCode: 0,
        startedAt: NOW,
        finishedAt: NOW + 50,
        outputText: '{"statusCode":200}',
      },
      [
        {
          seq: 0,
          runId: 'run-1',
          timestamp: NOW + 10,
          protocol: 'connect',
          method: 'CONNECT',
          rawTarget: '93.184.216.34:443',
          ip: '93.184.216.34',
          port: 443,
          allowed: true,
          reason: 'ALLOWED',
          statusCode: 200,
        },
      ]
    );

    expect(runs.listByEngagement('eng-1')).toHaveLength(1);
    expect(runs.listConnectionsByRun('run-1')).toHaveLength(1);
    expect(runs.listConnectionsByEngagement('eng-1')).toHaveLength(1);
    db.close();
  });

  it('enforces append-only triggers on audit_records', async () => {
    const db = openDatabase(':memory:');
    const store = createSqliteAuditStore(db);
    const log = createAuditLog({ store, now: () => NOW });

    await log.append({
      engagementId: 'eng-trig',
      actor: ALICE,
      type: 'engagement_status_changed',
      payload: { from: 'draft', to: 'active' },
    });

    expect(() =>
      db.exec(`UPDATE audit_records SET hash = 'tampered' WHERE seq = 0`)
    ).toThrow(/append-only/);

    expect(() =>
      db.exec(`DELETE FROM audit_records WHERE seq = 0`)
    ).toThrow(/append-only/);

    db.close();
  });
});
