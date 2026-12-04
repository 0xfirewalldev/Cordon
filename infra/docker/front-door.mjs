import http from 'node:http';
import { fileURLToPath } from 'node:url';

/**
 * Front door for the docker-compose quickstart.
 *
 * The app's authentication rate limit is keyed on the client address, which it
 * can only read from X-Forwarded-For. `next start` fills that header from the
 * connection only when it is absent, so a client that sends its own value picks
 * its own bucket. This proxy is the only published way in and always overwrites
 * the header with the address it accepted the connection from.
 *
 * `SCOPE_GUARD_TRUSTED_PROXY_HOPS=1` on the app then means "the one entry this
 * proxy wrote".
 */

// RFC 9110 §7.6.1: these describe a single connection and are never forwarded.
const HOP_BY_HOP = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

/**
 * Drop hop-by-hop headers, including any that `Connection` nominates. Node
 * lowercases every received name, so no case folding is needed here.
 */
function endToEndHeaders(headers) {
  const strip = new Set(HOP_BY_HOP);
  for (const token of String(headers.connection ?? '').split(',')) {
    const name = token.trim().toLowerCase();
    if (name) strip.add(name);
  }
  return Object.fromEntries(
    Object.entries(headers).filter(([name]) => !strip.has(name))
  );
}

export function startFrontDoor({
  upstreamHost,
  upstreamPort,
  host = '0.0.0.0',
  port = 8080,
  requestIdleTimeoutMs = 30_000,
  upstreamTimeoutMs = 30_000,
}) {
  const server = http.createServer((req, res) => {
    let settled = false;
    let requestIdleTimer;

    const upstream = http.request(
      {
        host: upstreamHost,
        port: upstreamPort,
        method: req.method,
        path: req.url,
        headers: {
          ...endToEndHeaders(req.headers),
          // Overwrite, never append: whatever the client sent is discarded.
          'x-forwarded-for': req.socket.remoteAddress ?? '',
        },
      },
      upstreamRes => {
        res.writeHead(upstreamRes.statusCode ?? 502, endToEndHeaders(upstreamRes.headers));
        upstreamRes.pipe(res);
      }
    );

    const fail = (status, message) => {
      if (settled) return;
      settled = true;
      clearTimeout(requestIdleTimer);
      upstream.destroy();
      if (res.headersSent) res.destroy();
      else res.writeHead(status, { 'content-type': 'text/plain', connection: 'close' }).end(message);
    };

    // Idle, not total: a scope version can legitimately run to megabytes, so a
    // slow but steady upload must not be cut off. Only a client that stops
    // sending is dropped; Node's own server.requestTimeout still caps dribblers.
    const armRequestIdleTimer = () => {
      clearTimeout(requestIdleTimer);
      requestIdleTimer = setTimeout(() => fail(408, 'Request Timeout'), requestIdleTimeoutMs);
    };
    armRequestIdleTimer();
    req.on('data', armRequestIdleTimer);
    req.on('end', () => clearTimeout(requestIdleTimer));

    // And the app must answer within the upstream timeout.
    upstream.setTimeout(upstreamTimeoutMs, () => fail(504, 'Gateway Timeout'));
    upstream.on('error', () => fail(502, 'Bad Gateway'));

    // One path for a client that goes away, whether before or after it finished
    // sending: stop the upstream work it asked for instead of holding a socket.
    res.on('close', () => {
      clearTimeout(requestIdleTimer);
      if (!res.writableFinished) upstream.destroy();
    });

    req.pipe(upstream);
  });

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.off('error', reject);
      resolve({
        port: server.address().port,
        close: () =>
          new Promise(done => {
            server.closeAllConnections();
            server.close(() => done());
          }),
      });
    });
  });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const upstreamHost = process.env.UPSTREAM_HOST ?? '127.0.0.1';
  const upstreamPort = Number(process.env.UPSTREAM_PORT ?? 3000);
  startFrontDoor({
    upstreamHost,
    upstreamPort,
    port: Number(process.env.PORT ?? 8080),
  }).then(({ port }) =>
    console.log(`front door on :${port} -> ${upstreamHost}:${upstreamPort}`)
  );
}
