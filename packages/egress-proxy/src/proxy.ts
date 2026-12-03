import crypto from 'node:crypto';
import fs from 'node:fs';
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
import { checkDefaultIpDenylist } from './denylist';

export type ConnectionDecisionReason =
  | 'ALLOWED'
  | 'NOT_IN_ALLOWLIST'
  | 'DENIED_BY_POLICY'
  | 'PROXY_AUTH_REQUIRED'
  | 'CONNECTION_LIMIT'
  | 'RESPONSE_TOO_LARGE'
  | 'ABORTED'
  | 'UPSTREAM_ERROR'
  | TargetRejectionReason;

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
  /** Optional per-run proxy authentication token required via Proxy-Authorization. */
  readonly authToken?: string;
  /** Ports that are always denied regardless of allowlist (e.g. control plane, broker). */
  readonly deniedPorts?: readonly number[];
  /**
   * Explicit policy override for default-denied IP ranges (loopback, link-local, etc.).
   * Defaults to `false` (non-overridable fail-closed).
   */
  readonly allowDeniedRanges?: boolean;
  /** Audited callback invoked whenever `allowDeniedRanges` permits a denylisted IP. */
  readonly onDenylistOverride?: (info: {
    readonly ip: string;
    readonly port: number;
    readonly label: string;
  }) => void;
  /** Bind address. Defaults to `127.0.0.1`. */
  readonly host?: string;
  /** Bind port. Defaults to `0` (ephemeral). */
  readonly port?: number;
  /** Optional Unix domain socket path instead of TCP host:port. */
  readonly socketPath?: string;
  /** Upstream TCP connect timeout in milliseconds. Defaults to `5000`. */
  readonly connectTimeoutMs?: number;
  /** Socket idle timeout in milliseconds. Defaults to `30000`. */
  readonly idleTimeoutMs?: number;
  /** Maximum concurrent client connections for this proxy instance. Defaults to `64`. */
  readonly maxConnections?: number;
  /** Maximum concurrent client connections across all proxy instances. Defaults to `256`. */
  readonly maxGlobalConnections?: number;
  /** Maximum HTTP response body bytes forwarded by the proxy. Defaults to `1048576` (1 MiB). */
  readonly maxResponseBytes?: number;
  /** Optional AbortSignal to tear down the proxy and active connections on deadline. */
  readonly signal?: AbortSignal;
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
  readonly socketPath: string | null;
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
const DEFAULT_IDLE_TIMEOUT_MS = 30_000;
const DEFAULT_MAX_CONNECTIONS = 64;
const DEFAULT_MAX_GLOBAL_CONNECTIONS = 256;
const DEFAULT_MAX_RESPONSE_BYTES = 1_048_576;
const DEFAULT_MAX_LOG_ENTRIES = 10_000;
const MAX_LOG_TARGET_LENGTH = 512;

let globalActiveConnections = 0;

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
    case 407:
      return 'Proxy Authentication Required';
    case 429:
      return 'Too Many Requests';
    case 502:
      return 'Bad Gateway';
    case 504:
      return 'Gateway Timeout';
    default:
      return 'Error';
  }
}

function writeSocketHttpError(
  socket: net.Socket,
  code: number,
  extraHeaders = ''
): void {
  if (socket.writable && !socket.destroyed) {
    socket.end(
      `HTTP/1.1 ${code} ${statusText(code)}\r\n${extraHeaders}Connection: close\r\n\r\n`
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

function timingSafeEqualStr(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function verifyProxyAuth(
  headerValue: string | string[] | undefined,
  expectedToken: string
): boolean {
  const raw = Array.isArray(headerValue) ? headerValue[0] : headerValue;
  if (!raw) return false;
  const trimmed = raw.trim();
  const bearerMatch = /^Bearer\s+(.+)$/i.exec(trimmed);
  if (bearerMatch?.[1]) {
    return timingSafeEqualStr(bearerMatch[1].trim(), expectedToken);
  }
  const basicMatch = /^Basic\s+(.+)$/i.exec(trimmed);
  if (basicMatch?.[1]) {
    let decoded: string;
    try {
      decoded = Buffer.from(basicMatch[1].trim(), 'base64').toString('utf8');
    } catch {
      return false;
    }
    const colonIdx = decoded.indexOf(':');
    if (colonIdx === -1) return false;
    const password = decoded.slice(colonIdx + 1);
    return timingSafeEqualStr(password, expectedToken);
  }
  return false;
}

export function createEgressProxy(
  options: EgressProxyOptions = {}
): EgressProxy {
  const allowlist = new EgressAllowlist(options.allowlist ?? []);
  const bindHost = options.host ?? DEFAULT_HOST;
  const bindPort = options.port ?? 0;
  const connectTimeoutMs =
    options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;
  const idleTimeoutMs = options.idleTimeoutMs ?? DEFAULT_IDLE_TIMEOUT_MS;
  const maxConnections = options.maxConnections ?? DEFAULT_MAX_CONNECTIONS;
  const maxGlobalConnections =
    options.maxGlobalConnections ?? DEFAULT_MAX_GLOBAL_CONNECTIONS;
  const maxResponseBytes =
    options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  const maxLogEntries = options.maxLogEntries ?? DEFAULT_MAX_LOG_ENTRIES;
  const now = options.now ?? Date.now;
  const deniedPorts = new Set(options.deniedPorts ?? []);
  const allowDeniedRanges = options.allowDeniedRanges ?? false;

  if (!Number.isInteger(connectTimeoutMs) || connectTimeoutMs <= 0) {
    throw new RangeError('connectTimeoutMs must be a positive integer');
  }
  if (!Number.isInteger(idleTimeoutMs) || idleTimeoutMs <= 0) {
    throw new RangeError('idleTimeoutMs must be a positive integer');
  }
  if (!Number.isInteger(maxConnections) || maxConnections <= 0) {
    throw new RangeError('maxConnections must be a positive integer');
  }
  if (!Number.isInteger(maxGlobalConnections) || maxGlobalConnections <= 0) {
    throw new RangeError('maxGlobalConnections must be a positive integer');
  }
  if (!Number.isInteger(maxResponseBytes) || maxResponseBytes <= 0) {
    throw new RangeError('maxResponseBytes must be a positive integer');
  }
  if (!Number.isInteger(maxLogEntries) || maxLogEntries < 0) {
    throw new RangeError('maxLogEntries must be a non-negative integer');
  }

  let seq = 0;
  const logs: ConnectionLogEntry[] = [];
  const activeSockets = new Set<net.Socket>();
  let activeClientCount = 0;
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

  function trackSocket(socket: net.Socket, isClient = false): boolean {
    if (isClient) {
      if (
        activeClientCount >= maxConnections ||
        globalActiveConnections >= maxGlobalConnections
      ) {
        return false;
      }
      activeClientCount++;
      globalActiveConnections++;
    }
    activeSockets.add(socket);
    socket.setTimeout(idleTimeoutMs);
    socket.on('timeout', () => {
      socket.destroy(new Error('Connection idle timeout'));
    });
    socket.once('close', () => {
      activeSockets.delete(socket);
      if (isClient) {
        activeClientCount = Math.max(0, activeClientCount - 1);
        globalActiveConnections = Math.max(0, globalActiveConnections - 1);
      }
    });
    return true;
  }

  function checkPolicyDenylist(
    ip: string,
    port: number
  ): { allowed: true } | { allowed: false; reason: 'DENIED_BY_POLICY'; detail: string } {
    if (
      (listeningAddress !== null && port === listeningAddress.port) ||
      deniedPorts.has(port)
    ) {
      return {
        allowed: false,
        reason: 'DENIED_BY_POLICY',
        detail: `Port ${port} is denied by policy`,
      };
    }
    const denyLabel = checkDefaultIpDenylist(ip);
    if (denyLabel !== null) {
      if (allowDeniedRanges) {
        options.onDenylistOverride?.({ ip, port, label: denyLabel });
        return { allowed: true };
      }
      return {
        allowed: false,
        reason: 'DENIED_BY_POLICY',
        detail: `IP ${ip} denied by default policy (${denyLabel})`,
      };
    }
    return { allowed: true };
  }

  const server = http.createServer((req, res) => {
    const rawTarget = req.url ?? '';
    const hostHeader =
      typeof req.headers.host === 'string' ? req.headers.host : undefined;
    const clientAddress = req.socket.remoteAddress;
    const method = req.method ?? 'GET';

    if (options.signal?.aborted) {
      recordLog({
        protocol: 'http',
        method,
        rawTarget: truncateTarget(rawTarget),
        ip: null,
        port: null,
        ...(hostHeader !== undefined ? { hostHeader } : {}),
        ...(clientAddress !== undefined ? { clientAddress } : {}),
        allowed: false,
        reason: 'ABORTED',
        statusCode: 504,
      });
      res.writeHead(504, {
        'content-type': 'text/plain',
        connection: 'close',
      });
      res.end('Gateway Timeout');
      return;
    }

    if (
      options.authToken !== undefined &&
      !verifyProxyAuth(req.headers['proxy-authorization'], options.authToken)
    ) {
      recordLog({
        protocol: 'http',
        method,
        rawTarget: truncateTarget(rawTarget),
        ip: null,
        port: null,
        ...(hostHeader !== undefined ? { hostHeader } : {}),
        ...(clientAddress !== undefined ? { clientAddress } : {}),
        allowed: false,
        reason: 'PROXY_AUTH_REQUIRED',
        statusCode: 407,
      });
      res.writeHead(407, {
        'content-type': 'text/plain',
        'proxy-authenticate': 'Basic realm="Cordon"',
        connection: 'close',
      });
      res.end('Proxy Authentication Required');
      return;
    }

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

    const policyCheck = checkPolicyDenylist(parsed.ip, parsed.port);
    if (!policyCheck.allowed) {
      recordLog({
        protocol: 'http',
        method,
        rawTarget: truncateTarget(rawTarget),
        ip: parsed.ip,
        port: parsed.port,
        ...(hostHeader !== undefined ? { hostHeader } : {}),
        ...(clientAddress !== undefined ? { clientAddress } : {}),
        allowed: false,
        reason: policyCheck.reason,
        statusCode: 403,
        error: policyCheck.detail,
      });
      res.writeHead(403, {
        'content-type': 'text/plain',
        connection: 'close',
      });
      res.end('Forbidden');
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
      ...(options.signal !== undefined ? { signal: options.signal } : {}),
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
      let bytesRead = 0;
      upstreamRes.on('data', (chunk: Buffer) => {
        bytesRead += chunk.length;
        if (bytesRead > maxResponseBytes) {
          upstreamRes.destroy(
            new Error(`Response exceeded maxResponseBytes (${maxResponseBytes})`)
          );
          res.destroy();
          return;
        }
        res.write(chunk);
      });
      upstreamRes.on('end', () => {
        if (!res.writableEnded) {
          res.end();
        }
      });
      upstreamRes.on('error', () => {
        res.destroy();
      });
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
    if (!trackSocket(socket, true)) {
      recordLog({
        protocol: 'http',
        method: 'CONNECTION',
        rawTarget: '',
        ip: null,
        port: null,
        ...(socket.remoteAddress !== undefined
          ? { clientAddress: socket.remoteAddress }
          : {}),
        allowed: false,
        reason: 'CONNECTION_LIMIT',
        statusCode: 429,
      });
      writeSocketHttpError(socket, 429);
    }
  });

  server.on('clientError', (err, socket) => {
    if (!socket.destroyed) {
      writeSocketHttpError(socket as net.Socket, 400);
    }
    void err;
  });

  server.on('connect', (req, clientSocket: net.Socket, head) => {
    const rawTarget = req.url ?? '';
    const clientAddress = clientSocket.remoteAddress;

    if (!activeSockets.has(clientSocket)) {
      if (!trackSocket(clientSocket, true)) {
        recordLog({
          protocol: 'connect',
          method: 'CONNECT',
          rawTarget: truncateTarget(rawTarget),
          ip: null,
          port: null,
          ...(clientAddress !== undefined ? { clientAddress } : {}),
          allowed: false,
          reason: 'CONNECTION_LIMIT',
          statusCode: 429,
        });
        writeSocketHttpError(clientSocket, 429);
        return;
      }
    }

    if (options.signal?.aborted) {
      recordLog({
        protocol: 'connect',
        method: 'CONNECT',
        rawTarget: truncateTarget(rawTarget),
        ip: null,
        port: null,
        ...(clientAddress !== undefined ? { clientAddress } : {}),
        allowed: false,
        reason: 'ABORTED',
        statusCode: 504,
      });
      writeSocketHttpError(clientSocket, 504);
      return;
    }

    if (
      options.authToken !== undefined &&
      !verifyProxyAuth(req.headers['proxy-authorization'], options.authToken)
    ) {
      recordLog({
        protocol: 'connect',
        method: 'CONNECT',
        rawTarget: truncateTarget(rawTarget),
        ip: null,
        port: null,
        ...(clientAddress !== undefined ? { clientAddress } : {}),
        allowed: false,
        reason: 'PROXY_AUTH_REQUIRED',
        statusCode: 407,
      });
      writeSocketHttpError(
        clientSocket,
        407,
        'Proxy-Authenticate: Basic realm="Cordon"\r\n'
      );
      return;
    }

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

    const policyCheck = checkPolicyDenylist(parsed.ip, parsed.port);
    if (!policyCheck.allowed) {
      recordLog({
        protocol: 'connect',
        method: 'CONNECT',
        rawTarget: truncateTarget(rawTarget),
        ip: parsed.ip,
        port: parsed.port,
        ...(clientAddress !== undefined ? { clientAddress } : {}),
        allowed: false,
        reason: policyCheck.reason,
        statusCode: 403,
        error: policyCheck.detail,
      });
      writeSocketHttpError(clientSocket, 403);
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
    trackSocket(upstream, false);

    const onAbort = () => {
      upstream.destroy(new Error('Run aborted'));
      clientSocket.destroy();
    };
    options.signal?.addEventListener('abort', onAbort, { once: true });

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
      options.signal?.removeEventListener('abort', onAbort);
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
      options.signal?.removeEventListener('abort', onAbort);
      upstream.destroy();
    });

    clientSocket.on('close', () => {
      clearTimeout(timer);
      options.signal?.removeEventListener('abort', onAbort);
      if (!connected) {
        upstream.destroy();
      }
    });
  });

  const onProxyAbort = () => {
    for (const socket of activeSockets) {
      socket.destroy(new Error('Proxy aborted'));
    }
  };
  options.signal?.addEventListener('abort', onProxyAbort, { once: true });

  return {
    get address() {
      return listeningAddress;
    },
    get socketPath() {
      return listeningAddress !== null ? (options.socketPath ?? null) : null;
    },
    get url() {
      if (listeningAddress === null) return null;
      if (options.socketPath !== undefined) return 'http://localhost';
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
          if (options.socketPath !== undefined) {
            try {
              fs.chmodSync(options.socketPath, 0o600);
            } catch {
              // ignore
            }
            listeningAddress = { host: 'localhost', port: 0 };
            resolve(listeningAddress);
            return;
          }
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
        if (options.socketPath !== undefined) {
          server.listen(options.socketPath);
        } else {
          server.listen(bindPort, bindHost);
        }
      });
    },
    close(): Promise<void> {
      options.signal?.removeEventListener('abort', onProxyAbort);
      return new Promise(resolve => {
        listeningAddress = null;
        for (const socket of activeSockets) {
          socket.destroy();
        }
        activeSockets.clear();
        const cleanupSocket = () => {
          if (options.socketPath !== undefined) {
            try {
              fs.unlinkSync(options.socketPath);
            } catch {
              // ignore
            }
          }
          resolve();
        };
        if (!server.listening) {
          cleanupSocket();
          return;
        }
        server.close(() => cleanupSocket());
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
