import http from 'node:http';
import net from 'node:net';
import { afterEach, expect, test } from 'vitest';
import { startFrontDoor } from './front-door.mjs';

const closers = [];

async function listen(server) {
  await new Promise(done => server.listen(0, '127.0.0.1', done));
  closers.push(
    () =>
      new Promise(done => {
        server.closeAllConnections();
        server.close(() => done());
      })
  );
  return server.address().port;
}

async function startUpstream({ headers = {} } = {}) {
  const received = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', chunk => chunks.push(chunk));
    req.on('end', () => {
      received.push({ headers: req.headers, body: Buffer.concat(chunks).toString() });
      res.writeHead(200, { 'content-type': 'application/json', ...headers });
      res.end('{"ok":true}');
    });
  });
  return { port: await listen(server), received };
}

/** An upstream that accepts the request and never answers. */
async function startHangingUpstream() {
  return listen(http.createServer(() => {}));
}

async function startDoor(upstreamPort, options = {}) {
  const front = await startFrontDoor({
    upstreamHost: '127.0.0.1',
    upstreamPort,
    // An ephemeral port per door: a fixed one is shared between tests, and a
    // pooled client socket left over from the previous door would be reused
    // against this one.
    port: 0,
    ...options,
  });
  closers.push(front.close);
  return front.port;
}

/** One request with full control over the headers, so `Host` can be set. */
function send(port, { method = 'GET', path = '/', headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      // A fresh connection per request: the shared keep-alive agent is keyed by
      // host and port, so it would carry a dead socket across tests.
      { host: '127.0.0.1', port, method, path, headers, agent: false },
      res => {
        const chunks = [];
        res.on('data', chunk => chunks.push(chunk));
        res.on('end', () =>
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString(),
          })
        );
      }
    );
    req.on('error', reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

/** A body streamed in chunks with pauses between them, like a slow upload. */
function sendSlowBody(port, chunks, gapMs) {
  return new Promise((resolve, reject) => {
    const payload = chunks.join('');
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        method: 'POST',
        path: '/api/engagements',
        agent: false,
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(payload),
        },
      },
      res => {
        const received = [];
        res.on('data', chunk => received.push(chunk));
        res.on('end', () =>
          resolve({ status: res.statusCode, body: Buffer.concat(received).toString() })
        );
      }
    );
    req.on('error', reject);

    let index = 0;
    const writeNext = () => {
      if (index === chunks.length) return req.end();
      req.write(chunks[index++]);
      setTimeout(writeNext, gapMs);
    };
    writeNext();
  });
}

/** Raw bytes, so a request can be left deliberately unfinished. */
function sendRaw(port, text) {
  return new Promise(resolve => {
    const socket = net.connect(port, '127.0.0.1');
    let data = '';
    const timer = setTimeout(() => socket.destroy(), 2000);
    socket.setEncoding('utf8');
    socket.on('data', chunk => (data += chunk));
    socket.on('close', () => {
      clearTimeout(timer);
      resolve(data);
    });
    socket.on('error', () => {});
    socket.on('connect', () => socket.write(text));
  });
}

afterEach(async () => {
  for (const close of closers.reverse()) await close();
  closers.length = 0;
});

test('overwrites a client-supplied X-Forwarded-For with the connection address', async () => {
  const upstream = await startUpstream();
  const port = await startDoor(upstream.port);

  const res = await send(port, {
    method: 'POST',
    path: '/api/engagements',
    headers: {
      'x-forwarded-for': '203.0.113.9, 198.51.100.4',
      'content-type': 'application/json',
      host: 'localhost:3000',
    },
    body: '{"name":"smoke"}',
  });

  expect(res.status).toBe(200);
  expect(upstream.received).toHaveLength(1);
  const [seen] = upstream.received;
  // The forged chain is gone entirely: exactly one entry, written by the door.
  expect(seen.headers['x-forwarded-for']).toBe('127.0.0.1');
  // Everything else is passed through untouched.
  expect(seen.headers.host).toBe('localhost:3000');
  expect(seen.headers['content-type']).toBe('application/json');
  expect(seen.body).toBe('{"name":"smoke"}');
});

test('gives every request the same address, so a rotating header cannot split buckets', async () => {
  const upstream = await startUpstream();
  const port = await startDoor(upstream.port);

  for (const forged of ['1.1.1.1', '2.2.2.2', '3.3.3.3']) {
    await send(port, { headers: { 'x-forwarded-for': forged } });
  }

  expect(upstream.received.map(seen => seen.headers['x-forwarded-for'])).toEqual([
    '127.0.0.1',
    '127.0.0.1',
    '127.0.0.1',
  ]);
});

test('answers 502 when the upstream is unreachable', async () => {
  const port = await startDoor(1);
  const res = await send(port);
  expect(res.status).toBe(502);
});

test('drops hop-by-hop request headers, including those Connection nominates', async () => {
  const upstream = await startUpstream();
  const port = await startDoor(upstream.port);

  // Raw, because Node's client refuses to send Trailer without chunked encoding.
  const raw = await sendRaw(
    port,
    'GET /api/engagements HTTP/1.1\r\n' +
      'Host: localhost:3000\r\n' +
      'Connection: x-drop-me, close\r\n' +
      'X-Drop-Me: secret\r\n' +
      'Keep-Alive: timeout=5\r\n' +
      'Proxy-Authorization: Basic abc\r\n' +
      'TE: trailers\r\n' +
      'Trailer: x-checksum\r\n' +
      'Upgrade: h2c\r\n' +
      'X-Keep: kept\r\n' +
      '\r\n'
  );

  expect(raw).toMatch(/^HTTP\/1\.1 200 /);
  expect(raw).toContain('{"ok":true}');
  expect(upstream.received).toHaveLength(1);
  const [seen] = upstream.received;
  for (const name of [
    'x-drop-me',
    'keep-alive',
    'proxy-authorization',
    'te',
    'trailer',
    'upgrade',
  ]) {
    expect(seen.headers[name]).toBeUndefined();
  }
  expect(seen.headers.connection ?? '').not.toContain('x-drop-me');
  expect(seen.headers['x-keep']).toBe('kept');
  expect(seen.headers['x-forwarded-for']).toBe('127.0.0.1');
});

test('drops hop-by-hop response headers and keeps the body intact', async () => {
  const upstream = await startUpstream({
    headers: { upgrade: 'h2c', te: 'trailers', 'x-keep': 'kept' },
  });
  const port = await startDoor(upstream.port);

  const res = await send(port);

  expect(res.status).toBe(200);
  // `Keep-Alive` and `Connection` are left out on purpose: Node's server writes
  // its own for the client connection, so their presence proves nothing here.
  for (const name of ['upgrade', 'te']) {
    expect(res.headers[name]).toBeUndefined();
  }
  expect(res.headers['x-keep']).toBe('kept');
  expect(res.body).toBe('{"ok":true}');
});

test('answers 408 when the client stops sending and never finishes', async () => {
  const upstream = await startUpstream();
  const port = await startDoor(upstream.port, { requestIdleTimeoutMs: 150 });

  const response = await sendRaw(
    port,
    'POST /api/engagements HTTP/1.1\r\n' +
      'Host: localhost:3000\r\n' +
      'Content-Type: application/json\r\n' +
      'Content-Length: 64\r\n' +
      '\r\n' +
      '{"name":'
  );

  expect(response).toMatch(/^HTTP\/1\.1 408 /);
  expect(upstream.received).toHaveLength(0);
});

test('lets a slow upload through even when it outlasts the idle timeout', async () => {
  const upstream = await startUpstream();
  // Each gap is under the idle timeout; the whole request takes ~3x as long.
  const port = await startDoor(upstream.port, { requestIdleTimeoutMs: 150 });
  const chunks = ['{"name":"slow-', 'upload-', 'still-', 'arriving"}'];

  const res = await sendSlowBody(port, chunks, 100);

  expect(res.status).toBe(200);
  expect(upstream.received).toHaveLength(1);
  expect(upstream.received[0].body).toBe(chunks.join(''));
});

test('stops the upstream request when the client goes away', async () => {
  let upstreamClosed;
  const closedByDoor = new Promise(resolve => (upstreamClosed = resolve));
  const upstream = http.createServer((req, res) => {
    // A POST is never answered, so only the door can end it.
    if (req.method === 'GET') res.writeHead(200).end('ok');
    req.on('close', () => upstreamClosed());
  });
  const upstreamPort = await listen(upstream);
  const port = await startDoor(upstreamPort, { upstreamTimeoutMs: 60_000 });

  // Send part of an upload, then vanish.
  await new Promise(resolve => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      method: 'POST',
      path: '/api/engagements',
      agent: false,
      headers: { 'content-length': 10 },
    });
    req.on('error', () => resolve());
    req.write('abc');
    setTimeout(() => {
      req.destroy();
      resolve();
    }, 50);
  });

  const outcome = await Promise.race([
    closedByDoor.then(() => 'closed'),
    new Promise(resolve => setTimeout(() => resolve('still open'), 2000)),
  ]);
  expect(outcome).toBe('closed');

  // And the door itself is unharmed.
  const res = await send(port);
  expect(res.status).toBe(200);
});

test('answers 504 when the upstream does not answer in time', async () => {
  const upstreamPort = await startHangingUpstream();
  const port = await startDoor(upstreamPort, { upstreamTimeoutMs: 150 });

  const res = await send(port);

  expect(res.status).toBe(504);
  expect(res.body).toBe('Gateway Timeout');
});
