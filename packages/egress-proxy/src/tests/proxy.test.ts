import http from 'node:http';
import net from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import {
  startEgressProxy,
  type ConnectionLogEntry,
  type EgressProxy,
} from '../index';

function sendHttpViaProxy(
  proxyPort: number,
  options: {
    method?: string;
    targetUrl: string;
    headers?: Record<string, string>;
    body?: string;
  }
): Promise<{
  statusCode: number;
  headers: http.IncomingHttpHeaders;
  body: string;
}> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port: proxyPort,
        method: options.method ?? 'GET',
        path: options.targetUrl,
        headers: options.headers,
      },
      res => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          resolve({
            statusCode: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      }
    );
    req.on('error', reject);
    if (options.body !== undefined) {
      req.write(options.body);
    }
    req.end();
  });
}

function sendConnectViaProxy(
  proxyPort: number,
  authority: string
): Promise<{ statusCode: number; socket: net.Socket; head: Buffer }> {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port: proxyPort,
      method: 'CONNECT',
      path: authority,
    });
    req.on('connect', (res, socket, head) => {
      resolve({ statusCode: res.statusCode ?? 0, socket, head });
    });
    req.on('error', reject);
    req.end();
  });
}

async function startTestHttpServer(
  responseHeaders: http.OutgoingHttpHeaders = {}
): Promise<{
  port: number;
  received: Array<{
    method: string;
    url: string;
    headers: http.IncomingHttpHeaders;
  }>;
  close: () => Promise<void>;
}> {
  const received: Array<{
    method: string;
    url: string;
    headers: http.IncomingHttpHeaders;
  }> = [];
  const server = http.createServer((req, res) => {
    received.push({
      method: req.method ?? '',
      url: req.url ?? '',
      headers: req.headers,
    });
    res.writeHead(200, { 'content-type': 'application/json', ...responseHeaders });
    res.end(JSON.stringify({ ok: true, host: req.headers.host }));
  });
  await new Promise<void>(resolve => {
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = server.address() as net.AddressInfo;
  return {
    port: addr.port,
    received,
    close: () => new Promise(resolve => server.close(() => resolve())),
  };
}

async function startTcpEchoServer(): Promise<{
  port: number;
  close: () => Promise<void>;
}> {
  const sockets = new Set<net.Socket>();
  const server = net.createServer(socket => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    socket.pipe(socket);
  });
  await new Promise<void>(resolve => {
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = server.address() as net.AddressInfo;
  return {
    port: addr.port,
    close: () =>
      new Promise(resolve => {
        for (const s of sockets) s.destroy();
        server.close(() => resolve());
      }),
  };
}

describe('egress-proxy', () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop()!;
      await fn();
    }
  });

  function trackProxy(proxy: EgressProxy): EgressProxy {
    cleanups.push(() => proxy.close());
    return proxy;
  }

  it('refuses everything by default when allowlist is empty and logs attempts', async () => {
    const target = await startTestHttpServer();
    cleanups.push(() => target.close());

    const events: ConnectionLogEntry[] = [];
    let tick = 1000;
    const proxy = trackProxy(
      await startEgressProxy({
        runId: 'run-1',
        allowDeniedRanges: true,
        now: () => tick++,
        onConnection: e => events.push(e),
      })
    );

    const httpRes = await sendHttpViaProxy(proxy.address!.port, {
      targetUrl: `http://127.0.0.1:${target.port}/probe`,
      headers: { host: 'target.example' },
    });
    expect(httpRes.statusCode).toBe(403);
    expect(target.received).toHaveLength(0);

    const connectRes = await sendConnectViaProxy(
      proxy.address!.port,
      `127.0.0.1:${target.port}`
    );
    expect(connectRes.statusCode).toBe(403);
    connectRes.socket.destroy();

    expect(events).toHaveLength(2);
    expect(events[0]).toMatchObject({
      seq: 0,
      runId: 'run-1',
      timestamp: 1000,
      protocol: 'http',
      method: 'GET',
      ip: '127.0.0.1',
      port: target.port,
      hostHeader: 'target.example',
      allowed: false,
      reason: 'NOT_IN_ALLOWLIST',
      statusCode: 403,
    });
    expect(events[1]).toMatchObject({
      seq: 1,
      runId: 'run-1',
      timestamp: 1001,
      protocol: 'connect',
      method: 'CONNECT',
      ip: '127.0.0.1',
      port: target.port,
      allowed: false,
      reason: 'NOT_IN_ALLOWLIST',
      statusCode: 403,
    });
    expect(proxy.getLogs()).toEqual(events);
  });

  it('forwards plain HTTP to allowlisted ip:port while preserving Host header', async () => {
    const target = await startTestHttpServer();
    cleanups.push(() => target.close());

    const proxy = trackProxy(
      await startEgressProxy({
        allowDeniedRanges: true,
        allowlist: [`127.0.0.1:${target.port}`],
      })
    );

    const res = await sendHttpViaProxy(proxy.address!.port, {
      targetUrl: `http://127.0.0.1:${target.port}/items?a=1`,
      headers: {
        host: 'api.example.com',
        'proxy-authorization': 'secret-token',
      },
    });

    expect(res.statusCode).toBe(200);
    expect(JSON.parse(res.body)).toEqual({ ok: true, host: 'api.example.com' });
    expect(target.received).toHaveLength(1);
    expect(target.received[0]?.url).toBe('/items?a=1');
    expect(target.received[0]?.headers.host).toBe('api.example.com');
    expect(target.received[0]?.headers['proxy-authorization']).toBeUndefined();

    expect(proxy.getLogs()[0]).toMatchObject({
      protocol: 'http',
      allowed: true,
      reason: 'ALLOWED',
      ip: '127.0.0.1',
      port: target.port,
      hostHeader: 'api.example.com',
      statusCode: 200,
    });
  });

  it('strips hop-by-hop headers from the upstream response', async () => {
    const target = await startTestHttpServer({
      connection: 'x-nominated',
      'x-nominated': 'secret',
      'proxy-authenticate': 'Basic realm="upstream"',
      te: 'trailers',
      'x-keep': 'kept',
    });
    cleanups.push(() => target.close());

    const proxy = trackProxy(
      await startEgressProxy({
        allowDeniedRanges: true,
        allowlist: [`127.0.0.1:${target.port}`],
      })
    );

    const res = await sendHttpViaProxy(proxy.address!.port, {
      targetUrl: `http://127.0.0.1:${target.port}/items`,
      headers: { host: 'upstream.example' },
    });

    expect(res.statusCode).toBe(200);
    expect(res.headers['x-nominated']).toBeUndefined();
    expect(res.headers['proxy-authenticate']).toBeUndefined();
    expect(res.headers.te).toBeUndefined();
    // The proxy writes its own Connection header; it must not be the upstream's.
    expect(res.headers.connection ?? '').not.toContain('x-nominated');
    expect(res.headers['x-keep']).toBe('kept');
    expect(JSON.parse(res.body)).toEqual({ ok: true, host: 'upstream.example' });
  });

  it('tunnels TCP over HTTP CONNECT to allowlisted ip:port', async () => {
    const echo = await startTcpEchoServer();
    cleanups.push(() => echo.close());

    const proxy = trackProxy(
      await startEgressProxy({
        allowDeniedRanges: true,
        allowlist: [{ ip: '127.0.0.1', port: echo.port }],
      })
    );

    const { statusCode, socket } = await sendConnectViaProxy(
      proxy.address!.port,
      `127.0.0.1:${echo.port}`
    );
    expect(statusCode).toBe(200);

    const echoed = await new Promise<string>((resolve, reject) => {
      socket.once('error', reject);
      socket.once('data', chunk => resolve(chunk.toString('utf8')));
      socket.write('ping-through-tunnel');
    });
    socket.destroy();

    expect(echoed).toBe('ping-through-tunnel');
    expect(proxy.getLogs()[0]).toMatchObject({
      protocol: 'connect',
      method: 'CONNECT',
      allowed: true,
      reason: 'ALLOWED',
      ip: '127.0.0.1',
      port: echo.port,
      statusCode: 200,
    });
  });

  it('refuses hostname targets without DNS resolution even when resolved IP is allowlisted', async () => {
    const target = await startTestHttpServer();
    cleanups.push(() => target.close());

    const proxy = trackProxy(
      await startEgressProxy({
        allowDeniedRanges: true,
        allowlist: [`127.0.0.1:${target.port}`],
      })
    );

    const httpRes = await sendHttpViaProxy(proxy.address!.port, {
      targetUrl: `http://localhost:${target.port}/`,
    });
    expect(httpRes.statusCode).toBe(403);

    const connectRes = await sendConnectViaProxy(
      proxy.address!.port,
      `localhost:${target.port}`
    );
    expect(connectRes.statusCode).toBe(403);
    connectRes.socket.destroy();

    expect(target.received).toHaveLength(0);
    expect(proxy.getLogs().map(l => l.reason)).toEqual([
      'NON_IP_TARGET',
      'NON_IP_TARGET',
    ]);
  });

  it('enforces port-level granularity on allowlisted IPs', async () => {
    const targetA = await startTestHttpServer();
    const targetB = await startTestHttpServer();
    cleanups.push(
      () => targetA.close(),
      () => targetB.close()
    );

    const proxy = trackProxy(
      await startEgressProxy({
        allowDeniedRanges: true,
        allowlist: [`127.0.0.1:${targetA.port}`],
      })
    );

    const allowedRes = await sendHttpViaProxy(proxy.address!.port, {
      targetUrl: `http://127.0.0.1:${targetA.port}/ok`,
    });
    expect(allowedRes.statusCode).toBe(200);

    const deniedRes = await sendHttpViaProxy(proxy.address!.port, {
      targetUrl: `http://127.0.0.1:${targetB.port}/nope`,
    });
    expect(deniedRes.statusCode).toBe(403);
    expect(targetB.received).toHaveLength(0);
  });

  it('supports per-run dynamic allowlist updates', async () => {
    const target = await startTestHttpServer();
    cleanups.push(() => target.close());

    const proxy = trackProxy(await startEgressProxy({ allowDeniedRanges: true }));

    const first = await sendHttpViaProxy(proxy.address!.port, {
      targetUrl: `http://127.0.0.1:${target.port}/1`,
    });
    expect(first.statusCode).toBe(403);

    proxy.allow(`127.0.0.1:${target.port}`);
    const second = await sendHttpViaProxy(proxy.address!.port, {
      targetUrl: `http://127.0.0.1:${target.port}/2`,
    });
    expect(second.statusCode).toBe(200);

    proxy.setAllowlist([]);
    const third = await sendHttpViaProxy(proxy.address!.port, {
      targetUrl: `http://127.0.0.1:${target.port}/3`,
    });
    expect(third.statusCode).toBe(403);
  });

  it('returns 502 and logs UPSTREAM_ERROR when allowlisted upstream is unreachable', async () => {
    // Grab an ephemeral port and close it immediately so nothing is listening.
    const tmp = await startTcpEchoServer();
    const closedPort = tmp.port;
    await tmp.close();

    const proxy = trackProxy(
      await startEgressProxy({
        allowDeniedRanges: true,
        allowlist: [`127.0.0.1:${closedPort}`],
      })
    );

    const connectRes = await sendConnectViaProxy(
      proxy.address!.port,
      `127.0.0.1:${closedPort}`
    );
    expect(connectRes.statusCode).toBe(502);
    connectRes.socket.destroy();

    const httpRes = await sendHttpViaProxy(proxy.address!.port, {
      targetUrl: `http://127.0.0.1:${closedPort}/`,
    });
    expect(httpRes.statusCode).toBe(502);

    const logs = proxy.getLogs();
    expect(logs).toHaveLength(2);
    expect(logs[0]).toMatchObject({
      protocol: 'connect',
      allowed: true,
      reason: 'UPSTREAM_ERROR',
      statusCode: 502,
    });
    expect(logs[0]?.error).toBeTruthy();
    expect(logs[1]).toMatchObject({
      protocol: 'http',
      allowed: true,
      reason: 'UPSTREAM_ERROR',
      statusCode: 502,
    });
    expect(logs[1]?.error).toBeTruthy();
  });

  it('rejects relative HTTP paths and non-http schemes', async () => {
    const proxy = trackProxy(await startEgressProxy({ allowDeniedRanges: true }));

    const rel = await sendHttpViaProxy(proxy.address!.port, {
      targetUrl: '/healthz',
    });
    expect(rel.statusCode).toBe(400);

    const httpsReq = await sendHttpViaProxy(proxy.address!.port, {
      targetUrl: 'https://127.0.0.1:443/',
    });
    expect(httpsReq.statusCode).toBe(403);

    expect(proxy.getLogs().map(l => l.reason)).toEqual([
      'INVALID_TARGET',
      'UNSUPPORTED_PROTOCOL',
    ]);
  });

  it('enforces non-overridable default denylist for loopback, link-local, multicast, and NAT64', async () => {
    const proxy = trackProxy(
      await startEgressProxy({
        allowlist: [
          '127.0.0.1:80',
          '169.254.169.254:80',
          '224.0.0.1:80',
          '[::1]:80',
          '[fe80::1]:80',
          '[64:ff9b::102:304]:80',
        ],
      })
    );

    for (const target of [
      '127.0.0.1:80',
      '169.254.169.254:80',
      '224.0.0.1:80',
      '[::1]:80',
      '[fe80::1]:80',
      '[64:ff9b::102:304]:80',
    ]) {
      const res = await sendConnectViaProxy(proxy.address!.port, target);
      expect(res.statusCode).toBe(403);
      res.socket.destroy();
    }

    expect(proxy.getLogs().every(l => l.reason === 'DENIED_BY_POLICY')).toBe(
      true
    );
  });

  it('requires Proxy-Authorization when authToken is configured', async () => {
    const target = await startTestHttpServer();
    cleanups.push(() => target.close());

    const proxy = trackProxy(
      await startEgressProxy({
        authToken: 'secret-proxy-token',
        allowDeniedRanges: true,
        allowlist: [`127.0.0.1:${target.port}`],
      })
    );

    const unauthedConnect = await sendConnectViaProxy(
      proxy.address!.port,
      `127.0.0.1:${target.port}`
    );
    expect(unauthedConnect.statusCode).toBe(407);
    unauthedConnect.socket.destroy();

    const unauthedHttp = await sendHttpViaProxy(proxy.address!.port, {
      targetUrl: `http://127.0.0.1:${target.port}/test`,
    });
    expect(unauthedHttp.statusCode).toBe(407);

    const authedHttp = await sendHttpViaProxy(proxy.address!.port, {
      targetUrl: `http://127.0.0.1:${target.port}/test`,
      headers: {
        'proxy-authorization': 'Bearer secret-proxy-token',
      },
    });
    expect(authedHttp.statusCode).toBe(200);
  });

  it('blocks RFC 1918 private, CGNAT/Alibaba metadata, ULA/AWS IPv6 IMDS, 6to4, Teredo, reserved, IETF, and Azure wireserver ranges', async () => {
    const targets = [
      '10.0.0.5:80',
      '172.16.4.1:80',
      '192.168.1.1:80',
      '100.100.100.200:80',
      '[fd00:ec2::254]:80',
      '[2002::1]:80',
      '[2001::1]:80',
      '240.0.0.1:80',
      '192.0.0.1:80',
      '168.63.129.16:80',
    ];
    const proxy = trackProxy(
      await startEgressProxy({
        allowlist: targets,
      })
    );

    for (const target of targets) {
      const res = await sendConnectViaProxy(proxy.address!.port, target);
      expect(res.statusCode).toBe(403);
      res.socket.destroy();
    }
    expect(proxy.getLogs().every(l => l.reason === 'DENIED_BY_POLICY')).toBe(
      true
    );
  });
});
