import crypto from 'node:crypto';
import http from 'node:http';
import net from 'node:net';
import type { Actor } from '@scope-guard/audit';
import type { EgressProxy } from '@scope-guard/egress-proxy';
import type { Gate } from '@scope-guard/gate';
import {
  hostToString,
  type CompiledScope,
  type ToolClassEnum,
} from '@scope-guard/scope';

export type BrokerAuthorizeResult =
  | {
      readonly allowed: true;
      readonly host: string;
      readonly isIpTarget: boolean;
      readonly port: number;
      readonly protocol?: string;
      readonly path?: string;
      readonly ips: readonly string[];
      readonly proxyUrl: string | null;
    }
  | {
      readonly allowed: false;
      readonly reasons: readonly string[];
      readonly audited: boolean;
    };

export interface ConnectionBroker {
  authorize(target: string): Promise<BrokerAuthorizeResult>;
}

export interface ConnectionBrokerOptions {
  readonly gate: Gate;
  readonly scope: CompiledScope;
  readonly engagementId: string;
  readonly actor: Actor;
  readonly toolClass: ToolClassEnum;
  readonly proxy: EgressProxy;
  /** Maximum `/authorize` calls permitted for this broker instance. Defaults to `100`. */
  readonly maxAuthorizeCalls?: number;
}

function resolveEffectivePort(
  port: number | undefined,
  protocol: string | undefined
): number | null {
  if (port !== undefined) return port;
  if (protocol === 'https') return 443;
  if (protocol === 'http') return 80;
  return null;
}

/**
 * Host-side connection broker.
 *
 * The sandboxed runner never talks to the gate directly and cannot mutate the
 * egress proxy allowlist. Before every connection, it asks the broker, which:
 *   1. checks `gate.check(scope, request)` (including DNS resolution & audit),
 *   2. derives the effective port and requires at least one pinned IP, and
 *   3. adds `(ip, port)` pairs to the run's `EgressProxy` allowlist.
 */
export function createConnectionBroker(
  options: ConnectionBrokerOptions
): ConnectionBroker {
  const { gate, scope, engagementId, actor, toolClass, proxy } = options;
  const maxCalls = options.maxAuthorizeCalls ?? 100;
  let callCount = 0;

  return {
    async authorize(target: string): Promise<BrokerAuthorizeResult> {
      if (callCount >= maxCalls) {
        return {
          allowed: false,
          reasons: ['BROKER_RATE_LIMIT'],
          audited: false,
        };
      }
      callCount++;

      const result = await gate.check(scope, {
        engagementId,
        actor,
        toolClass,
        target,
      });

      if (!result.allowed) {
        return {
          allowed: false,
          reasons: result.reasons,
          audited: result.audited,
        };
      }

      const port = resolveEffectivePort(
        result.target.port,
        result.target.protocol
      );
      if (port === null || result.ips.length === 0) {
        return {
          allowed: false,
          reasons: ['NO_CONNECTABLE_ENDPOINT'],
          audited: true,
        };
      }

      proxy.allowAll(result.ips.map(ip => ({ ip, port })));

      return {
        allowed: true,
        host: hostToString(result.target.host),
        isIpTarget: result.target.host.kind === 'ip',
        port,
        ...(result.target.protocol !== undefined
          ? { protocol: result.target.protocol }
          : {}),
        ...(result.target.url !== undefined
          ? { path: result.target.url.path }
          : {}),
        ips: result.ips,
        proxyUrl: proxy.url,
      };
    },
  };
}

export interface BrokerServerOptions {
  /** Bind host when using TCP. Defaults to `127.0.0.1`. */
  readonly host?: string;
  /** Bind port when using TCP. Defaults to `0` (ephemeral). */
  readonly port?: number;
  /** Optional Unix domain socket path instead of TCP. */
  readonly socketPath?: string;
  /** Optional pre-generated bearer token. Defaults to 32 random bytes (hex). */
  readonly token?: string;
}

export interface BrokerServer {
  readonly url: string;
  readonly socketPath?: string;
  readonly token: string;
  close(): Promise<void>;
}

const MAX_BROKER_BODY_BYTES = 16 * 1024;

function constantTimeTokenMatch(expected: string, actual: string): boolean {
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(actual, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function readJsonBody(req: http.IncomingMessage): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total > MAX_BROKER_BODY_BYTES) {
        req.destroy();
        reject(new Error('Request body too large'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve(JSON.parse(text));
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

/**
 * Exposes a `ConnectionBroker` over a local authenticated HTTP endpoint
 * (loopback TCP or Unix domain socket) for a sandboxed child process.
 */
export async function startBrokerServer(
  broker: ConnectionBroker,
  options: BrokerServerOptions = {}
): Promise<BrokerServer> {
  const token = options.token ?? crypto.randomBytes(32).toString('hex');
  const activeSockets = new Set<net.Socket>();

  const server = http.createServer(async (req, res) => {
    try {
      const authHeader = req.headers.authorization;
      const provided =
        typeof authHeader === 'string' && authHeader.startsWith('Bearer ')
          ? authHeader.slice('Bearer '.length)
          : '';

      if (!constantTimeTokenMatch(token, provided)) {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'Unauthorized' }));
        return;
      }

      if (req.url !== '/authorize') {
        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'Not Found' }));
        return;
      }

      if (req.method !== 'POST') {
        res.writeHead(405, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'Method Not Allowed' }));
        return;
      }

      let body: unknown;
      try {
        body = await readJsonBody(req);
      } catch {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'Bad Request' }));
        return;
      }

      if (
        typeof body !== 'object' ||
        body === null ||
        typeof (body as { target?: unknown }).target !== 'string'
      ) {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'Missing target string' }));
        return;
      }

      const decision = await broker.authorize(
        (body as { target: string }).target
      );
      res.writeHead(decision.allowed ? 200 : 403, {
        'content-type': 'application/json',
      });
      res.end(JSON.stringify(decision));
    } catch (err) {
      console.error('[broker] Unhandled request error:', err);
      if (!res.headersSent) {
        res.writeHead(500, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'Internal Server Error' }));
      } else {
        res.destroy();
      }
    }
  });

  server.on('connection', socket => {
    activeSockets.add(socket);
    socket.once('close', () => activeSockets.delete(socket));
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    if (options.socketPath !== undefined) {
      server.listen(options.socketPath, () => {
        server.off('error', reject);
        resolve();
      });
    } else {
      server.listen(options.port ?? 0, options.host ?? '127.0.0.1', () => {
        server.off('error', reject);
        resolve();
      });
    }
  });

  let url: string;
  if (options.socketPath !== undefined) {
    url = `http://localhost`;
  } else {
    const addr = server.address() as net.AddressInfo;
    const hostStr = addr.address.includes(':')
      ? `[${addr.address}]`
      : addr.address;
    url = `http://${hostStr}:${addr.port}`;
  }

  return {
    url,
    ...(options.socketPath !== undefined
      ? { socketPath: options.socketPath }
      : {}),
    token,
    close(): Promise<void> {
      return new Promise(resolve => {
        for (const s of activeSockets) s.destroy();
        activeSockets.clear();
        if (!server.listening) {
          resolve();
          return;
        }
        server.close(() => resolve());
      });
    },
  };
}

export interface BrokerClientOptions {
  readonly url: string;
  readonly token: string;
  readonly socketPath?: string;
}

/**
 * Client used inside the sandboxed process to ask the host broker before
 * opening any outbound connection.
 */
export function createBrokerClient(
  options: BrokerClientOptions
): ConnectionBroker {
  const parsedUrl = new URL(options.url);
  const host =
    parsedUrl.hostname.startsWith('[') && parsedUrl.hostname.endsWith(']')
      ? parsedUrl.hostname.slice(1, -1)
      : parsedUrl.hostname;
  const port = parsedUrl.port === '' ? 80 : Number(parsedUrl.port);

  return {
    authorize(target: string): Promise<BrokerAuthorizeResult> {
      const payload = JSON.stringify({ target });
      return new Promise((resolve, reject) => {
        const req = http.request(
          {
            ...(options.socketPath !== undefined
              ? { socketPath: options.socketPath }
              : { host, port }),
            method: 'POST',
            path: '/authorize',
            headers: {
              authorization: `Bearer ${options.token}`,
              'content-type': 'application/json',
              'content-length': Buffer.byteLength(payload),
            },
          },
          res => {
            const chunks: Buffer[] = [];
            res.on('data', (c: Buffer) => chunks.push(c));
            res.on('end', () => {
              const text = Buffer.concat(chunks).toString('utf8');
              try {
                const parsed = JSON.parse(text) as BrokerAuthorizeResult;
                if (
                  typeof parsed !== 'object' ||
                  parsed === null ||
                  typeof parsed.allowed !== 'boolean'
                ) {
                  reject(new Error('Malformed broker response'));
                  return;
                }
                resolve(parsed);
              } catch {
                reject(
                  new Error(`Invalid JSON from broker (${res.statusCode})`)
                );
              }
            });
          }
        );
        req.on('error', reject);
        req.write(payload);
        req.end();
      });
    },
  };
}
