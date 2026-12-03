import http from 'node:http';
import tls, { type ConnectionOptions as TlsConnectionOptions } from 'node:tls';
import type { ConnectionBroker } from './broker';

export class ConnectionDeniedError extends Error {
  readonly target: string;
  readonly reasons: readonly string[];
  readonly audited: boolean;

  constructor(target: string, reasons: readonly string[], audited: boolean) {
    super(`Connection to ${target} denied: ${reasons.join(', ')}`);
    this.name = 'ConnectionDeniedError';
    this.target = target;
    this.reasons = reasons;
    this.audited = audited;
  }
}

export interface PinnedRequestOptions {
  readonly method?: string;
  readonly headers?: Record<string, string>;
  readonly body?: string | Buffer;
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
  readonly signal?: AbortSignal;
}

export interface PinnedResponse {
  readonly statusCode: number;
  readonly headers: http.IncomingHttpHeaders;
  readonly body: Buffer;
  readonly connectedIp: string;
  readonly port: number;
  readonly host: string;
}

export interface PinnedClientOptions {
  readonly broker: ConnectionBroker;
  /** Proxy URL (e.g. `http://127.0.0.1:54321`). Falls back to `auth.proxyUrl`. */
  readonly proxyUrl?: string;
  /** Optional Unix domain socket path for the egress proxy. */
  readonly proxySocketPath?: string;
  /** Per-run proxy authentication token sent as Proxy-Authorization. */
  readonly proxyToken?: string;
  /** Default maximum response body bytes (defaults to 1 MiB). */
  readonly maxResponseBytes?: number;
  /** Optional TLS overrides (e.g. custom `ca` for test servers). */
  readonly tlsOptions?: Pick<
    TlsConnectionOptions,
    'ca' | 'cert' | 'key' | 'rejectUnauthorized'
  >;
}

export interface PinnedClient {
  request(url: string, options?: PinnedRequestOptions): Promise<PinnedResponse>;
}

function formatAuthorityHost(host: string): string {
  return host.includes(':') ? `[${host}]` : host;
}

function formatHostHeader(
  host: string,
  port: number,
  protocol: 'http:' | 'https:'
): string {
  const formatted = formatAuthorityHost(host);
  const isDefault =
    (protocol === 'http:' && port === 80) ||
    (protocol === 'https:' && port === 443);
  return isDefault ? formatted : `${formatted}:${port}`;
}

function parseProxyEndpoint(proxyUrl: string): { host: string; port: number } {
  const parsed = new URL(proxyUrl);
  const host =
    parsed.hostname.startsWith('[') && parsed.hostname.endsWith(']')
      ? parsed.hostname.slice(1, -1)
      : parsed.hostname;
  const port = parsed.port === '' ? 80 : Number(parsed.port);
  return { host, port };
}

const DEFAULT_MAX_RESPONSE_BYTES = 1_048_576;

function readHttpResponse(
  res: http.IncomingMessage,
  maxBytes: number
): Promise<{
  statusCode: number;
  headers: http.IncomingHttpHeaders;
  body: Buffer;
}> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;
    res.on('data', (c: Buffer) => {
      if (settled) return;
      totalBytes += c.length;
      if (totalBytes > maxBytes) {
        settled = true;
        res.destroy();
        reject(new Error(`Response body exceeded ${maxBytes} byte limit`));
        return;
      }
      chunks.push(c);
    });
    res.on('end', () => {
      if (settled) return;
      settled = true;
      resolve({
        statusCode: res.statusCode ?? 0,
        headers: res.headers,
        body: Buffer.concat(chunks),
      });
    });
    res.on('error', err => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

function openConnectTunnel(
  proxy: { host: string; port: number; socketPath?: string },
  authority: string,
  timeoutMs?: number,
  proxyToken?: string,
  signal?: AbortSignal
): Promise<import('node:net').Socket> {
  return new Promise((resolve, reject) => {
    const req = http.request({
      ...(proxy.socketPath !== undefined
        ? { socketPath: proxy.socketPath }
        : { host: proxy.host, port: proxy.port }),
      method: 'CONNECT',
      path: authority,
      ...(proxyToken !== undefined
        ? { headers: { 'proxy-authorization': `Bearer ${proxyToken}` } }
        : {}),
      ...(timeoutMs !== undefined ? { timeout: timeoutMs } : {}),
      ...(signal !== undefined ? { signal } : {}),
    });
    req.on('connect', (res, socket) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        reject(
          new Error(`Proxy CONNECT refused with status ${res.statusCode}`)
        );
        return;
      }
      resolve(socket);
    });
    req.on('timeout', () => {
      req.destroy(new Error('Proxy CONNECT timed out'));
    });
    req.on('error', reject);
    req.end();
  });
}

/**
 * Runner-side HTTP/HTTPS client that:
 *   1. asks the gate broker before every connection,
 *   2. connects only through the egress proxy to the gate-returned pinned IP, and
 *   3. uses the target hostname only for TLS SNI and the HTTP `Host` header.
 */
export function createPinnedClient(options: PinnedClientOptions): PinnedClient {
  const { broker, tlsOptions } = options;

  return {
    async request(
      rawUrl: string,
      reqOpts: PinnedRequestOptions = {}
    ): Promise<PinnedResponse> {
      const parsedUrl = new URL(rawUrl);
      if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
        throw new Error(`Unsupported protocol: ${parsedUrl.protocol}`);
      }

      // Gate's parseTarget validates URL prefixes (scheme, host, port, path)
      // without query strings or fragments.
      const gateTarget = `${parsedUrl.protocol}//${parsedUrl.host}${parsedUrl.pathname}`;
      const auth = await broker.authorize(gateTarget);
      if (!auth.allowed) {
        throw new ConnectionDeniedError(rawUrl, auth.reasons, auth.audited);
      }

      const resolvedProxyUrl = options.proxyUrl ?? auth.proxyUrl;
      if (resolvedProxyUrl === null) {
        throw new Error('Egress proxy URL is not available');
      }

      const pinnedIp = auth.ips[0]!;
      const port = auth.port;
      const proxy = {
        ...parseProxyEndpoint(resolvedProxyUrl),
        ...(options.proxySocketPath !== undefined
          ? { socketPath: options.proxySocketPath }
          : {}),
      };
      const ipAuthorityHost = formatAuthorityHost(pinnedIp);
      const hostHeader = formatHostHeader(auth.host, port, parsedUrl.protocol);
      const path = `${parsedUrl.pathname}${parsedUrl.search}`;
      const method = reqOpts.method ?? 'GET';
      const headers: Record<string, string> = {
        ...reqOpts.headers,
        host: hostHeader,
      };

      const maxBytes =
        reqOpts.maxResponseBytes ??
        options.maxResponseBytes ??
        DEFAULT_MAX_RESPONSE_BYTES;
      const proxyHeaders: Record<string, string> = {
        ...headers,
        ...(options.proxyToken !== undefined
          ? { 'proxy-authorization': `Bearer ${options.proxyToken}` }
          : {}),
      };

      if (parsedUrl.protocol === 'http:') {
        const res = await new Promise<http.IncomingMessage>(
          (resolve, reject) => {
            const req = http.request(
              {
                ...(proxy.socketPath !== undefined
                  ? { socketPath: proxy.socketPath }
                  : { host: proxy.host, port: proxy.port }),
                method,
                path: `http://${ipAuthorityHost}:${port}${path}`,
                headers: proxyHeaders,
                ...(reqOpts.timeoutMs !== undefined
                  ? { timeout: reqOpts.timeoutMs }
                  : {}),
                ...(reqOpts.signal !== undefined
                  ? { signal: reqOpts.signal }
                  : {}),
              },
              resolve
            );
            req.on('timeout', () =>
              req.destroy(new Error('Pinned HTTP request timed out'))
            );
            req.on('error', reject);
            if (reqOpts.body !== undefined) {
              req.write(reqOpts.body);
            }
            req.end();
          }
        );

        const full = await readHttpResponse(res, maxBytes);
        return {
          ...full,
          connectedIp: pinnedIp,
          port,
          host: auth.host,
        };
      }

      // HTTPS: CONNECT to pinned IP:port, then TLS with SNI = auth.host (when a name).
      const tunnelSocket = await openConnectTunnel(
        proxy,
        `${ipAuthorityHost}:${port}`,
        reqOpts.timeoutMs,
        options.proxyToken,
        reqOpts.signal
      );

      const tlsSocket = await new Promise<tls.TLSSocket>((resolve, reject) => {
        const sock = tls.connect(
          {
            socket: tunnelSocket,
            ...(auth.isIpTarget ? {} : { servername: auth.host }),
            ...tlsOptions,
          },
          () => resolve(sock)
        );
        sock.once('error', err => {
          tunnelSocket.destroy();
          reject(err);
        });
      });

      try {
        const res = await new Promise<http.IncomingMessage>(
          (resolve, reject) => {
            const req = http.request(
              {
                createConnection: () => tlsSocket,
                method,
                path,
                headers: {
                  ...headers,
                  connection: 'close',
                },
                ...(reqOpts.timeoutMs !== undefined
                  ? { timeout: reqOpts.timeoutMs }
                  : {}),
                ...(reqOpts.signal !== undefined
                  ? { signal: reqOpts.signal }
                  : {}),
              },
              resolve
            );
            req.on('timeout', () =>
              req.destroy(new Error('Pinned HTTPS request timed out'))
            );
            req.on('error', reject);
            if (reqOpts.body !== undefined) {
              req.write(reqOpts.body);
            }
            req.end();
          }
        );

        const full = await readHttpResponse(res, maxBytes);
        return {
          ...full,
          connectedIp: pinnedIp,
          port,
          host: auth.host,
        };
      } finally {
        tlsSocket.destroy();
      }
    },
  };
}
