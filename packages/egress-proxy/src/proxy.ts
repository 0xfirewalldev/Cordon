import http from 'node:http';
import net from 'node:net';
import {
  EgressAllowlist,
  parseConnectTarget,
  parseHttpProxyTarget,
  type IpPort,
  type IpPortInput,
  type TargetRejectionReason,
} from './allowlist';

export type ConnectionDecisionReason =
  'ALLOWED' | 'NOT_IN_ALLOWLIST' | 'UPSTREAM_ERROR' | TargetRejectionReason;

export interface ConnectionLogEntry {
  readonly seq: number;
  readonly runId?: string;
  readonly timestamp: number;
  readonly protocol: 'connect' | 'http';
  readonly method: string;
  readonly rawTarget: string;
  readonly ip: string | null;
  readonly port: number | null;
  readonly hostHeader?: string;
  readonly clientAddress?: string;
  readonly allowed: boolean;
  readonly reason: ConnectionDecisionReason;
  readonly statusCode: number;
  readonly error?: string;
}

export interface EgressProxyOptions {
  /** Per-run allowlist of `ip:port` pairs. Defaults to empty (deny all). */
  readonly allowlist?: readonly IpPortInput[];
  /** Optional run identifier attached to every connection log entry. */
  readonly runId?: string;
  /** Bind address. Defaults to `127.0.0.1`. */
  readonly host?: string;
  /** Bind port. Defaults to `0` (ephemeral). */
  readonly port?: number;
  /** Upstream TCP connect timeout in milliseconds. Defaults to `5000`. */
  readonly connectTimeoutMs?: number;
  /** Injected clock returning epoch milliseconds. Defaults to `Date.now`. */
  readonly now?: () => number;
  /** Called for every connection attempt (allowed, refused, or upstream error). */
  readonly onConnection?: (entry: ConnectionLogEntry) => void;
  /** Maximum log entries retained in memory for `getLogs()`. Defaults to `10_000`. */
  readonly maxLogEntries?: number;
}

export interface ProxyAddress {
  readonly host: string;
  readonly port: number;
}

export interface EgressProxy {
  readonly address: ProxyAddress | null;
  readonly url: string | null;
  start(): Promise<ProxyAddress>;
  close(): Promise<void>;
  allow(entry: IpPortInput): IpPort;
  allowAll(entries: readonly IpPortInput[]): void;
  setAllowlist(entries: readonly IpPortInput[]): void;
  getAllowlist(): readonly IpPort[];
  getLogs(): readonly ConnectionLogEntry[];
}

const DEFAULT_HOST = '127.0.0.1';
const DEFAULT_CONNECT_TIMEOUT_MS = 5000;
const DEFAULT_MAX_LOG_ENTRIES = 10_000;
const MAX_LOG_TARGET_LENGTH = 512;

const HOP_BY_HOP_PROXY_HEADERS = new Set([
  'proxy-connection',
  'proxy-authenticate',
  'proxy-authorization',
]);

/**
 * Defense-in-depth lookup function: the egress proxy only ever connects to
 * validated IP literals, so Node must never invoke DNS resolution.
 */
function noDnsLookup(
  _hostname: string,
  _options: unknown,
  callback: (
    err: NodeJS.ErrnoException | null,
    address: string,
    family: number
  ) => void
): void {
  const err = new Error(
    'DNS lookup is disabled in egress proxy'
  ) as NodeJS.ErrnoException;
  err.code = 'EDNS_DISABLED';
  callback(err, '', 4);
}

function truncateTarget(raw: string): string {
  return raw.length > MAX_LOG_TARGET_LENGTH
    ? raw.slice(0, MAX_LOG_TARGET_LENGTH)
    : raw;
}

function rejectionStatus(reason: TargetRejectionReason): number {
  return reason === 'INVALID_TARGET' ? 400 : 403;
}

function statusText(code: number): string {
  switch (code) {
    case 400:
      return 'Bad Request';
    case 403:
      return 'Forbidden';
    case 502:
      return 'Bad Gateway';
    default:
      return 'Error';
  }
}

function writeSocketHttpError(socket: net.Socket, code: number): void {
  if (socket.writable && !socket.destroyed) {
    socket.end(
      `HTTP/1.1 ${code} ${statusText(code)}\r\nConnection: close\r\n\r\n`
    );
  } else {
    socket.destroy();
  }
}

function sanitizeProxyHeaders(
  headers: http.IncomingHttpHeaders
): http.OutgoingHttpHeaders {
  const out: http.OutgoingHttpHeaders = {};
  for (const [key, value] of Object.entries(headers)) {
    if (value === undefined) continue;
    if (HOP_BY_HOP_PROXY_HEADERS.has(key.toLowerCase())) continue;
    out[key] = value;
  }
  return out;
}

export function createEgressProxy(
  options: EgressProxyOptions = {}
): EgressProxy {
  const allowlist = new EgressAllowlist(options.allowlist ?? []);
  const bindHost = options.host ?? DEFAULT_HOST;
  const bindPort = options.port ?? 0;
  const connectTimeoutMs =
    options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;
  const maxLogEntries = options.maxLogEntries ?? DEFAULT_MAX_LOG_ENTRIES;
  const now = options.now ?? Date.now;

  if (!Number.isInteger(connectTimeoutMs) || connectTimeoutMs <= 0) {
    throw new RangeError('connectTimeoutMs must be a positive integer');
  }
  if (!Number.isInteger(maxLogEntries) || maxLogEntries < 0) {
    throw new RangeError('maxLogEntries must be a non-negative integer');
  }

  let seq = 0;
  const logs: ConnectionLogEntry[] = [];
  const activeSockets = new Set<net.Socket>();
  let listeningAddress: ProxyAddress | null = null;

  function recordLog(
    entry: Omit<ConnectionLogEntry, 'seq' | 'timestamp' | 'runId'>
  ): void {
    const full: ConnectionLogEntry = {
      seq: seq++,
      ...(options.runId !== undefined ? { runId: options.runId } : {}),
      timestamp: now(),
      ...entry,
    };
    if (maxLogEntries > 0) {
      if (logs.length >= maxLogEntries) {
        logs.shift();
      }
      logs.push(full);
    }
    options.onConnection?.(full);
  }

  function trackSocket(socket: net.Socket): void {
    activeSockets.add(socket);
    socket.once('close', () => {
      activeSockets.delete(socket);
    });
  }

  const server = http.createServer((req, res) => {
    const rawTarget = req.url ?? '';
    const hostHeader =
      typeof req.headers.host === 'string' ? req.headers.host : undefined;
    const clientAddress = req.socket.remoteAddress;
    const method = req.method ?? 'GET';

    const parsed = parseHttpProxyTarget(rawTarget);
    if (!parsed.ok) {
      const code = rejectionStatus(parsed.reason);
      recordLog({
        protocol: 'http',
        method,
        rawTarget: truncateTarget(rawTarget),
        ip: null,
        port: null,
        ...(hostHeader !== undefined ? { hostHeader } : {}),
        ...(clientAddress !== undefined ? { clientAddress } : {}),
        allowed: false,
        reason: parsed.reason,
        statusCode: code,
      });
      res.writeHead(code, {
        'content-type': 'text/plain',
        connection: 'close',
      });
      res.end(statusText(code));
      return;
    }

    if (!allowlist.has(parsed.ip, parsed.port)) {
      recordLog({
        protocol: 'http',
        method,
        rawTarget: truncateTarget(rawTarget),
        ip: parsed.ip,
        port: parsed.port,
        ...(hostHeader !== undefined ? { hostHeader } : {}),
        ...(clientAddress !== undefined ? { clientAddress } : {}),
        allowed: false,
        reason: 'NOT_IN_ALLOWLIST',
        statusCode: 403,
      });
      res.writeHead(403, {
        'content-type': 'text/plain',
        connection: 'close',
      });
      res.end('Forbidden');
      return;
    }

    const upstreamReq = http.request({
      host: parsed.ip,
      port: parsed.port,
      family: parsed.family,
      lookup: noDnsLookup,
      method,
      path: parsed.path ?? '/',
      headers: sanitizeProxyHeaders(req.headers),
      timeout: connectTimeoutMs,
    });

    upstreamReq.on('response', upstreamRes => {
      const code = upstreamRes.statusCode ?? 200;
      recordLog({
        protocol: 'http',
        method,
        rawTarget: truncateTarget(rawTarget),
        ip: parsed.ip,
        port: parsed.port,
        ...(hostHeader !== undefined ? { hostHeader } : {}),
        ...(clientAddress !== undefined ? { clientAddress } : {}),
        allowed: true,
        reason: 'ALLOWED',
        statusCode: code,
      });
      res.writeHead(code, upstreamRes.headers);
      upstreamRes.pipe(res);
    });

    upstreamReq.on('timeout', () => {
      upstreamReq.destroy(new Error('Upstream connection timed out'));
    });

    upstreamReq.on('error', err => {
      if (!res.headersSent) {
        recordLog({
          protocol: 'http',
          method,
          rawTarget: truncateTarget(rawTarget),
          ip: parsed.ip,
          port: parsed.port,
          ...(hostHeader !== undefined ? { hostHeader } : {}),
          ...(clientAddress !== undefined ? { clientAddress } : {}),
          allowed: true,
          reason: 'UPSTREAM_ERROR',
          statusCode: 502,
          error: err.message,
        });
        res.writeHead(502, {
          'content-type': 'text/plain',
          connection: 'close',
        });
        res.end('Bad Gateway');
      } else {
        res.destroy();
      }
    });

    req.on('aborted', () => {
      upstreamReq.destroy();
    });

    req.pipe(upstreamReq);
  });

  server.on('connection', socket => {
    trackSocket(socket);
  });

  server.on('clientError', (err, socket) => {
    if (!socket.destroyed) {
      writeSocketHttpError(socket as net.Socket, 400);
    }
    void err;
  });

  server.on('connect', (req, clientSocket: net.Socket, head) => {
    trackSocket(clientSocket);
    const rawTarget = req.url ?? '';
    const clientAddress = clientSocket.remoteAddress;

    const parsed = parseConnectTarget(rawTarget);
    if (!parsed.ok) {
      const code = rejectionStatus(parsed.reason);
      recordLog({
        protocol: 'connect',
        method: 'CONNECT',
        rawTarget: truncateTarget(rawTarget),
        ip: null,
        port: null,
        ...(clientAddress !== undefined ? { clientAddress } : {}),
        allowed: false,
        reason: parsed.reason,
        statusCode: code,
      });
      writeSocketHttpError(clientSocket, code);
      return;
    }

    if (!allowlist.has(parsed.ip, parsed.port)) {
      recordLog({
        protocol: 'connect',
        method: 'CONNECT',
        rawTarget: truncateTarget(rawTarget),
        ip: parsed.ip,
        port: parsed.port,
        ...(clientAddress !== undefined ? { clientAddress } : {}),
        allowed: false,
        reason: 'NOT_IN_ALLOWLIST',
        statusCode: 403,
      });
      writeSocketHttpError(clientSocket, 403);
      return;
    }

    let connected = false;
    let settled = false;

    const upstream = net.connect({
      host: parsed.ip,
      port: parsed.port,
      family: parsed.family,
      lookup: noDnsLookup,
    });
    trackSocket(upstream);

    const timer = setTimeout(() => {
      if (!connected) {
        upstream.destroy(new Error('Upstream connection timed out'));
      }
    }, connectTimeoutMs);

    upstream.on('connect', () => {
      connected = true;
      settled = true;
      clearTimeout(timer);

      recordLog({
        protocol: 'connect',
        method: 'CONNECT',
        rawTarget: truncateTarget(rawTarget),
        ip: parsed.ip,
        port: parsed.port,
        ...(clientAddress !== undefined ? { clientAddress } : {}),
        allowed: true,
        reason: 'ALLOWED',
        statusCode: 200,
      });

      if (clientSocket.destroyed) {
        upstream.destroy();
        return;
      }

      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length > 0) {
        upstream.write(head);
      }
      upstream.pipe(clientSocket);
      clientSocket.pipe(upstream);
    });

    upstream.on('error', err => {
      clearTimeout(timer);
      if (!settled) {
        settled = true;
        recordLog({
          protocol: 'connect',
          method: 'CONNECT',
          rawTarget: truncateTarget(rawTarget),
          ip: parsed.ip,
          port: parsed.port,
          ...(clientAddress !== undefined ? { clientAddress } : {}),
          allowed: true,
          reason: 'UPSTREAM_ERROR',
          statusCode: 502,
          error: err.message,
        });
        writeSocketHttpError(clientSocket, 502);
      } else {
        clientSocket.destroy();
      }
    });

    clientSocket.on('error', () => {
      clearTimeout(timer);
      upstream.destroy();
    });

    clientSocket.on('close', () => {
      clearTimeout(timer);
      if (!connected) {
        upstream.destroy();
      }
    });
  });

  return {
    get address() {
      return listeningAddress;
    },
    get url() {
      if (listeningAddress === null) return null;
      const hostStr = listeningAddress.host.includes(':')
        ? `[${listeningAddress.host}]`
        : listeningAddress.host;
      return `http://${hostStr}:${listeningAddress.port}`;
    },
    start(): Promise<ProxyAddress> {
      if (listeningAddress !== null) {
        return Promise.resolve(listeningAddress);
      }
      return new Promise((resolve, reject) => {
        const onError = (err: Error) => {
          server.off('listening', onListening);
          reject(err);
        };
        const onListening = () => {
          server.off('error', onError);
          const addr = server.address();
          if (addr === null || typeof addr === 'string') {
            reject(new Error('Unexpected proxy server address'));
            return;
          }
          listeningAddress = { host: addr.address, port: addr.port };
          resolve(listeningAddress);
        };
        server.once('error', onError);
        server.once('listening', onListening);
        server.listen(bindPort, bindHost);
      });
    },
    close(): Promise<void> {
      return new Promise(resolve => {
        listeningAddress = null;
        for (const socket of activeSockets) {
          socket.destroy();
        }
        activeSockets.clear();
        if (!server.listening) {
          resolve();
          return;
        }
        server.close(() => resolve());
      });
    },
    allow: entry => allowlist.add(entry),
    allowAll: entries => allowlist.addAll(entries),
    setAllowlist: entries => allowlist.replace(entries),
    getAllowlist: () => allowlist.entries(),
    getLogs: () => [...logs],
  };
}

export async function startEgressProxy(
  options: EgressProxyOptions = {}
): Promise<EgressProxy> {
  const proxy = createEgressProxy(options);
  await proxy.start();
  return proxy;
}
