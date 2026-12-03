import http from 'node:http';
import net from 'node:net';
import { createAuditLog, type Actor, type AuditLog } from '@scope-guard/audit';
import { createMemoryStore } from '@scope-guard/audit/testing';
import { startEgressProxy } from '@scope-guard/egress-proxy';
import { createAuditApprovals, createGate } from '@scope-guard/gate';
import {
  compileScope,
  computeScopeHash,
  type CompiledScope,
} from '@scope-guard/scope';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildSandboxEnv,
  ConnectionDeniedError,
  createBrokerClient,
  createConnectionBroker,
  createPinnedClient,
  executeRun,
  startBrokerServer,
} from '../index';

const ENG_ID = 'eng-runner-1';
const ALICE: Actor = { kind: 'user', id: 'alice' };
const BOB: Actor = { kind: 'user', id: 'bob' };
const RUNNER_ACTOR: Actor = { kind: 'service', id: 'runner-1' };
const NOW = 1_700_000_000_000;

function makeScope(): CompiledScope {
  const draft = {
    id: 'scope-v1',
    engagementId: ENG_ID,
    notBefore: NOW - 60_000,
    notAfter: NOW + 60_000,
    createdAt: NOW - 60_000,
    rules: [
      {
        id: 'allow-example',
        effect: 'include' as const,
        targetType: 'domain' as const,
        pattern: 'api.example.test',
      },
      {
        id: 'allow-loopback-ip',
        effect: 'include' as const,
        targetType: 'ip' as const,
        pattern: '127.0.0.1',
      },
    ],
  };
  const compiled = compileScope({ ...draft, hash: computeScopeHash(draft) });
  if (!compiled.ok) {
    throw new Error(`compileScope failed: ${JSON.stringify(compiled.errors)}`);
  }
  return compiled.scope;
}

async function setupGateAndAudit() {
  let tick = NOW;
  const store = createMemoryStore();
  const audit = createAuditLog({ store, now: () => tick++ });
  const scope = makeScope();

  await audit.append({
    engagementId: ENG_ID,
    actor: ALICE,
    type: 'scope_version_created',
    payload: {
      scopeVersionId: scope.id,
      versionHash: scope.hash,
      ruleCount: 2,
      notBefore: scope.notBefore,
      notAfter: scope.notAfter,
    },
  });
  await audit.append({
    engagementId: ENG_ID,
    actor: BOB,
    type: 'scope_version_approved',
    payload: {
      scopeVersionId: scope.id,
      versionHash: scope.hash,
    },
  });

  const gate = createGate({
    audit,
    approvals: createAuditApprovals(audit),
    now: () => NOW,
    resolver: {
      async resolve(host) {
        if (host === 'api.example.test') return ['127.0.0.1'];
        if (host === 'evil.example.test') return ['127.0.0.1'];
        return [];
      },
    },
  });

  return { audit, gate, scope };
}

async function startTargetServer(): Promise<{
  port: number;
  requests: Array<{ url: string; host: string | undefined }>;
  close: () => Promise<void>;
}> {
  const requests: Array<{ url: string; host: string | undefined }> = [];
  const server = http.createServer((req, res) => {
    requests.push({ url: req.url ?? '', host: req.headers.host });
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true, host: req.headers.host }));
  });
  await new Promise<void>(resolve => {
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = server.address() as net.AddressInfo;
  return {
    port: addr.port,
    requests,
    close: () => new Promise(resolve => server.close(() => resolve())),
  };
}

describe('runner & broker', () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()!();
    }
  });

  it('broker authorizes in-scope target, pins IP in egress proxy, and denies out-of-scope', async () => {
    const { gate, scope } = await setupGateAndAudit();
    const proxy = await startEgressProxy({ runId: 'run-broker' });
    cleanups.push(() => proxy.close());

    const broker = createConnectionBroker({
      gate,
      scope,
      engagementId: ENG_ID,
      actor: RUNNER_ACTOR,
      toolClass: 'active-light',
      proxy,
    });

    const denied = await broker.authorize('http://evil.example.test:8080/x');
    expect(denied.allowed).toBe(false);
    expect(proxy.getAllowlist()).toEqual([]);

    const noPort = await broker.authorize('api.example.test');
    expect(noPort).toEqual({
      allowed: false,
      reasons: ['NO_CONNECTABLE_ENDPOINT'],
      audited: true,
    });
    expect(proxy.getAllowlist()).toEqual([]);

    const allowed = await broker.authorize('https://api.example.test/v1');
    expect(allowed).toMatchObject({
      allowed: true,
      host: 'api.example.test',
      isIpTarget: false,
      port: 443,
      ips: ['127.0.0.1'],
    });
    expect(proxy.getAllowlist()).toEqual([{ ip: '127.0.0.1', port: 443 }]);
  });

  it('broker IPC server authenticates requests and serves decisions', async () => {
    const { gate, scope } = await setupGateAndAudit();
    const proxy = await startEgressProxy({ runId: 'run-ipc' });
    cleanups.push(() => proxy.close());

    const broker = createConnectionBroker({
      gate,
      scope,
      engagementId: ENG_ID,
      actor: RUNNER_ACTOR,
      toolClass: 'active-light',
      proxy,
    });
    const server = await startBrokerServer(broker);
    cleanups.push(() => server.close());

    // Wrong token -> 401
    const unauthRes = await fetch(`${server.url}/authorize`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer wrong-token',
        'content-type': 'application/json',
      },
      body: JSON.stringify({ target: 'http://api.example.test:80/a' }),
    });
    expect(unauthRes.status).toBe(401);

    const client = createBrokerClient({
      url: server.url,
      token: server.token,
    });
    const ok = await client.authorize('http://api.example.test:8080/ping');
    expect(ok.allowed).toBe(true);
    const bad = await client.authorize('http://evil.example.test:8080/ping');
    expect(bad.allowed).toBe(false);
  });

  it('pinnedClient asks broker, connects via proxy to pinned IP, and sends Host header', async () => {
    const target = await startTargetServer();
    cleanups.push(() => target.close());

    const { gate, scope } = await setupGateAndAudit();
    const proxy = await startEgressProxy({
      runId: 'run-pinned',
      allowDeniedRanges: true,
    });
    cleanups.push(() => proxy.close());

    const broker = createConnectionBroker({
      gate,
      scope,
      engagementId: ENG_ID,
      actor: RUNNER_ACTOR,
      toolClass: 'active-light',
      proxy,
    });

    const client = createPinnedClient({ broker, proxyUrl: proxy.url! });

    const res = await client.request(
      `http://api.example.test:${target.port}/hello?q=1`
    );
    expect(res.statusCode).toBe(200);
    expect(res.connectedIp).toBe('127.0.0.1');
    expect(res.port).toBe(target.port);
    expect(JSON.parse(res.body.toString('utf8'))).toEqual({
      ok: true,
      host: `api.example.test:${target.port}`,
    });
    expect(target.requests).toEqual([
      { url: '/hello?q=1', host: `api.example.test:${target.port}` },
    ]);

    // Out-of-scope target is rejected before touching proxy or target.
    await expect(
      client.request(`http://evil.example.test:${target.port}/nope`)
    ).rejects.toBeInstanceOf(ConnectionDeniedError);
    expect(target.requests).toHaveLength(1);
    expect(proxy.getLogs()).toHaveLength(1);
    expect(proxy.getLogs()[0]).toMatchObject({
      allowed: true,
      ip: '127.0.0.1',
      port: target.port,
      hostHeader: `api.example.test:${target.port}`,
    });
  });

  it('buildSandboxEnv scrubs host env and injects proxy + broker variables', () => {
    process.env.TEST_HOST_SECRET = 'super-secret';
    try {
      const env = buildSandboxEnv({
        proxyUrl: 'http://127.0.0.1:4000',
        brokerUrl: 'http://127.0.0.1:4001',
        brokerToken: 'tok-123',
        extraEnv: { TOOL_MODE: 'scan' },
      });
      expect(env.TEST_HOST_SECRET).toBeUndefined();
      expect(env.HTTP_PROXY).toBe('http://127.0.0.1:4000');
      expect(env.HTTPS_PROXY).toBe('http://127.0.0.1:4000');
      expect(env.SCOPE_GUARD_BROKER_URL).toBe('http://127.0.0.1:4001');
      expect(env.SCOPE_GUARD_BROKER_TOKEN).toBe('tok-123');
      expect(env.TOOL_MODE).toBe('scan');
    } finally {
      delete process.env.TEST_HOST_SECRET;
    }
  });

  it('executeRun runs a sandboxed child process end-to-end and audits run lifecycle', async () => {
    const target = await startTargetServer();
    cleanups.push(() => target.close());

    const { audit, gate, scope } = await setupGateAndAudit();

    // Child process asks the broker over HTTP, then connects through the proxy to the returned IP.
    const script = `
      const http = require('node:http');
      const targetUrl = process.env.TARGET_URL;
      const brokerUrl = process.env.SCOPE_GUARD_BROKER_URL;
      const token = process.env.SCOPE_GUARD_BROKER_TOKEN;
      const proxyUrl = new URL(process.env.SCOPE_GUARD_PROXY_URL);

      (async () => {
        const authRes = await fetch(brokerUrl + '/authorize', {
          method: 'POST',
          headers: {
            authorization: 'Bearer ' + token,
            'content-type': 'application/json',
          },
          body: JSON.stringify({ target: targetUrl }),
        });
        const auth = await authRes.json();
        if (!auth.allowed) process.exit(2);

        const u = new URL(targetUrl);
        const req = http.request({
          host: proxyUrl.hostname,
          port: Number(proxyUrl.port),
          method: 'GET',
          path: 'http://' + auth.ips[0] + ':' + auth.port + u.pathname,
          headers: {
            host: auth.host + ':' + auth.port,
            'proxy-authorization': 'Bearer ' + process.env.SCOPE_GUARD_PROXY_TOKEN,
          },
        }, (res) => {
          let body = '';
          res.on('data', (c) => body += c);
          res.on('end', () => {
            process.stdout.write(body);
            process.exit(res.statusCode === 200 ? 0 : 3);
          });
        });
        req.on('error', () => process.exit(4));
        req.end();
      })();
    `;

    const result = await executeRun({
      runId: 'run-e2e-1',
      engagementId: ENG_ID,
      actor: RUNNER_ACTOR,
      tool: 'probe-http',
      toolClass: 'active-light',
      target: `http://api.example.test:${target.port}/scan`,
      scope,
      gate,
      audit,
      allowDeniedRanges: true,
      task: {
        kind: 'process',
        command: process.execPath,
        args: ['-e', script],
        extraEnv: {
          TARGET_URL: `http://api.example.test:${target.port}/scan`,
        },
      },
    });

    expect(result.status).toBe('succeeded');
    expect(result.exitCode).toBe(0);
    expect(result.auditedStart).toBe(true);
    expect(result.auditedFinish).toBe(true);
    expect(JSON.parse(result.processResult!.stdout)).toEqual({
      ok: true,
      host: `api.example.test:${target.port}`,
    });
    expect(result.connectionLogs).toHaveLength(1);
    expect(result.connectionLogs[0]).toMatchObject({
      runId: 'run-e2e-1',
      allowed: true,
      ip: '127.0.0.1',
      port: target.port,
    });

    const verified = await audit.verify(ENG_ID);
    expect(verified.ok).toBe(true);
    const records = await audit.list(ENG_ID);
    expect(records.map(r => r.type)).toEqual([
      'scope_version_created',
      'scope_version_approved',
      'run_started',
      'decision',
      'run_finished',
    ]);
  });

  it('executeRun records timed_out status and tears down proxy on timeout', async () => {
    const { audit, gate, scope } = await setupGateAndAudit();

    const result = await executeRun({
      runId: 'run-timeout-1',
      engagementId: ENG_ID,
      actor: RUNNER_ACTOR,
      tool: 'slow-tool',
      toolClass: 'active-light',
      target: 'http://api.example.test:80/',
      scope,
      gate,
      audit,
      task: {
        kind: 'process',
        command: process.execPath,
        args: ['-e', 'setTimeout(() => {}, 10000)'],
        timeoutMs: 80,
      },
    });

    expect(result.status).toBe('timed_out');
    expect(result.auditedFinish).toBe(true);
    const records = await audit.list(ENG_ID);
    const last = records[records.length - 1]!;
    expect(last.type).toBe('run_finished');
    if (last.type === 'run_finished') {
      expect(last.payload.status).toBe('timed_out');
    }
  });

  it('executeRun fails closed when run_started cannot be audited', async () => {
    const { gate, scope } = await setupGateAndAudit();
    const failingAudit: Pick<AuditLog, 'append'> = {
      async append() {
        return { ok: false, code: 'STORE_ERROR', message: 'disk full' };
      },
    };

    await expect(
      executeRun({
        engagementId: ENG_ID,
        actor: RUNNER_ACTOR,
        tool: 'probe',
        toolClass: 'active-light',
        target: 'http://api.example.test:80/',
        scope,
        gate,
        audit: failingAudit,
        task: {
          kind: 'callback',
          async run() {
            throw new Error('should never execute');
          },
        },
      })
    ).rejects.toThrow('Failed to audit run_started');
  });

  it('broker returns 500 instead of crashing when authorize throws', async () => {
    const failingBroker = {
      async authorize() {
        throw new Error('unexpected internal failure');
      },
    };
    const brokerServer = await startBrokerServer(failingBroker);
    try {
      const res = await fetch(`${brokerServer.url}/authorize`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${brokerServer.token}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ target: 'https://example.com/' }),
      });
      expect(res.status).toBe(500);
      const json = (await res.json()) as { error: string };
      expect(json.error).toBe('Internal Server Error');
    } finally {
      await brokerServer.close();
    }
  });

  it('buildSandboxEnv rejects overrides to protected proxy, broker, and loader variables', () => {
    for (const key of [
      'PATH',
      'HTTP_PROXY',
      'HTTPS_PROXY',
      'SCOPE_GUARD_BROKER_TOKEN',
      'LD_PRELOAD',
      'NODE_OPTIONS',
    ]) {
      expect(() =>
        buildSandboxEnv({
          proxyUrl: 'http://127.0.0.1:8080',
          brokerUrl: 'http://127.0.0.1:8081',
          brokerToken: 'secret',
          extraEnv: { [key]: 'evil' },
        })
      ).toThrow(/protected sandbox environment variable/);
    }
  });

  it('broker enforces per-run maxAuthorizeCalls rate limit', async () => {
    const { gate, scope } = await setupGateAndAudit();
    const proxy = await startEgressProxy({
      runId: 'run-rl',
      allowDeniedRanges: true,
    });
    try {
      const broker = createConnectionBroker({
        gate,
        scope,
        engagementId: ENG_ID,
        actor: RUNNER_ACTOR,
        toolClass: 'active-light',
        proxy,
        maxAuthorizeCalls: 2,
      });

      const first = await broker.authorize('http://api.example.test:80/');
      const second = await broker.authorize('http://api.example.test:80/');
      const third = await broker.authorize('http://api.example.test:80/');
      expect(first.allowed).toBe(true);
      expect(second.allowed).toBe(true);
      expect(third).toEqual({
        allowed: false,
        reasons: ['BROKER_RATE_LIMIT'],
        audited: false,
      });
    } finally {
      await proxy.close();
    }
  });

  it('executeRun fails closed when requireIsolation is true without wrapCommand', async () => {
    const { audit, gate, scope } = await setupGateAndAudit();
    await expect(
      executeRun({
        engagementId: ENG_ID,
        actor: RUNNER_ACTOR,
        tool: 'probe',
        toolClass: 'active-light',
        target: 'http://api.example.test:80/',
        scope,
        gate,
        audit,
        requireIsolation: true,
        task: {
          kind: 'process',
          command: process.execPath,
          args: ['-e', 'process.exit(0)'],
        },
      })
    ).rejects.toThrow(/Process isolation wrapper/);
  });
});
