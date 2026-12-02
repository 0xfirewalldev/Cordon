import http from 'node:http';
import net from 'node:net';
import { createAuditLog, type Actor } from '@scope-guard/audit';
import { createMemoryStore } from '@scope-guard/audit/testing';
import { createAuditApprovals, createGate } from '@scope-guard/gate';
import { executeRun } from '@scope-guard/runner';
import {
  compileScope,
  computeScopeHash,
  type CompiledScope,
} from '@scope-guard/scope';
import { afterEach, describe, expect, it } from 'vitest';
import { getTool, listTools } from '../index';

const ENG_ID = 'eng-tools-1';
const ALICE: Actor = { kind: 'user', id: 'alice' };
const BOB: Actor = { kind: 'user', id: 'bob' };
const WORKER: Actor = { kind: 'service', id: 'tool-worker' };
const NOW = 1_700_000_000_000;

function makeScope(): CompiledScope {
  const draft = {
    id: 'sv-tools-1',
    engagementId: ENG_ID,
    notBefore: NOW - 60_000,
    notAfter: NOW + 60_000,
    createdAt: NOW - 60_000,
    rules: [
      {
        id: 'allow-app',
        effect: 'include' as const,
        targetType: 'domain' as const,
        pattern: 'app.example.test',
      },
      {
        id: 'allow-loopback',
        effect: 'include' as const,
        targetType: 'ip' as const,
        pattern: '127.0.0.1',
      },
    ],
  };
  const res = compileScope({ ...draft, hash: computeScopeHash(draft) });
  if (!res.ok) throw new Error(JSON.stringify(res.errors));
  return res.scope;
}

async function setup() {
  let tick = NOW;
  const audit = createAuditLog({
    store: createMemoryStore(),
    now: () => tick++,
  });
  const scope = makeScope();
  await audit.append({
    engagementId: ENG_ID,
    actor: ALICE,
    type: 'scope_version_created',
    payload: {
      scopeVersionId: scope.id,
      versionHash: scope.hash,
      ruleCount: 1,
      notBefore: scope.notBefore,
      notAfter: scope.notAfter,
    },
  });
  await audit.append({
    engagementId: ENG_ID,
    actor: BOB,
    type: 'scope_version_approved',
    payload: { scopeVersionId: scope.id, versionHash: scope.hash },
  });
  const gate = createGate({
    audit,
    approvals: createAuditApprovals(audit),
    now: () => NOW,
    resolver: {
      async resolve(host) {
        return host === 'app.example.test' ? ['127.0.0.1'] : [];
      },
    },
  });
  return { audit, gate, scope };
}

describe('@scope-guard/tools', () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()!();
    }
  });

  it('lists registered tools', () => {
    const ids = listTools().map(t => t.id);
    expect(ids).toEqual(['http-probe', 'http-head', 'port-check']);
    expect(getTool('unknown')).toBeNull();
  });

  it('executes http-probe and port-check through executeRun', async () => {
    const server = http.createServer((_req, res) => {
      res.writeHead(200, {
        'content-type': 'text/plain',
        'set-cookie': 'session=super-secret-cookie; HttpOnly',
        authorization: 'Bearer secret-token',
      });
      res.end('hello-from-target');
    });
    await new Promise<void>(resolve =>
      server.listen(0, '127.0.0.1', () => resolve())
    );
    cleanups.push(() => new Promise(r => server.close(() => r())));
    const port = (server.address() as net.AddressInfo).port;

    const { audit, gate, scope } = await setup();

    const probeTool = getTool('http-probe')!;
    const probeRun = await executeRun({
      engagementId: ENG_ID,
      actor: WORKER,
      tool: probeTool.id,
      toolClass: probeTool.toolClass,
      target: `http://app.example.test:${port}/status`,
      scope,
      gate,
      audit,
      allowDeniedRanges: true,
      task: {
        kind: 'callback',
        run: ctx =>
          probeTool.execute(ctx, `http://app.example.test:${port}/status`),
      },
    });
    expect(probeRun.status).toBe('succeeded');
    expect(probeRun.callbackResult?.ok).toBe(true);
    expect(probeRun.callbackResult?.data.bodyPreview).toBe('hello-from-target');
    const headers = probeRun.callbackResult?.data.headers as Record<string, unknown>;
    expect(headers['content-type']).toBe('text/plain');
    expect(headers['set-cookie']).toBe('[REDACTED]');
    expect(headers['authorization']).toBe('[REDACTED]');

    const portTool = getTool('port-check')!;
    const portRun = await executeRun({
      engagementId: ENG_ID,
      actor: WORKER,
      tool: portTool.id,
      toolClass: portTool.toolClass,
      target: `app.example.test:${port}`,
      scope,
      gate,
      audit,
      allowDeniedRanges: true,
      task: {
        kind: 'callback',
        run: ctx => portTool.execute(ctx, `app.example.test:${port}`),
      },
    });
    expect(portRun.status).toBe('succeeded');
    expect(portRun.callbackResult?.data.reachable).toBe(true);
  });
});
