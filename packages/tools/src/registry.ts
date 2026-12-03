import http from 'node:http';
import {
  ConnectionDeniedError,
  type RunCallbackContext,
} from '@scope-guard/runner';
import type { ToolClassEnum } from '@scope-guard/scope';

export interface ToolOutput {
  readonly ok: boolean;
  readonly summary: string;
  readonly data: Record<string, unknown>;
}

export interface ToolDefinition {
  readonly id: string;
  readonly name: string;
  readonly description: string;
  readonly toolClass: ToolClassEnum;
  execute(ctx: RunCallbackContext, target: string): Promise<ToolOutput>;
}

const MAX_PREVIEW_BYTES = 1024;
const SENSITIVE_RESPONSE_HEADERS = new Set([
  'set-cookie',
  'authorization',
  'proxy-authorization',
]);

export function redactResponseHeaders(
  headers: http.IncomingHttpHeaders
): Record<string, string | string[] | undefined> {
  const sanitized: Record<string, string | string[] | undefined> = {};
  for (const [key, value] of Object.entries(headers)) {
    if (SENSITIVE_RESPONSE_HEADERS.has(key.toLowerCase())) {
      sanitized[key] = '[REDACTED]';
    } else {
      sanitized[key] = value;
    }
  }
  return sanitized;
}

async function runHttpMethod(
  ctx: RunCallbackContext,
  target: string,
  method: 'GET' | 'HEAD'
): Promise<ToolOutput> {
  const started = Date.now();
  const res = await ctx.client.request(target, { method, timeoutMs: 5000 });
  const durationMs = Date.now() - started;
  const preview =
    method === 'HEAD'
      ? ''
      : res.body.subarray(0, MAX_PREVIEW_BYTES).toString('utf8');

  return {
    ok: res.statusCode >= 200 && res.statusCode < 400,
    summary: `${method} ${target} -> ${res.statusCode} via ${res.connectedIp}:${res.port} (${durationMs}ms)`,
    data: {
      statusCode: res.statusCode,
      connectedIp: res.connectedIp,
      host: res.host,
      port: res.port,
      durationMs,
      headers: redactResponseHeaders(res.headers),
      bodyPreview: preview,
    },
  };
}

export const httpProbeTool: ToolDefinition = {
  id: 'http-probe',
  name: 'HTTP Probe',
  description:
    'Fetches an HTTP/HTTPS target through the egress proxy using pinned IPs and reports status, headers, and a bounded body preview.',
  toolClass: 'active-light',
  execute: (ctx, target) => runHttpMethod(ctx, target, 'GET'),
};

export const httpHeadTool: ToolDefinition = {
  id: 'http-head',
  name: 'HTTP Head',
  description:
    'Sends a HEAD request through the egress proxy using pinned IPs to inspect response status and headers.',
  toolClass: 'active-light',
  execute: (ctx, target) => runHttpMethod(ctx, target, 'HEAD'),
};

export const portCheckTool: ToolDefinition = {
  id: 'port-check',
  name: 'TCP Port Check',
  description:
    'Verifies TCP reachability of an authorized ip:port or host:port through the egress proxy CONNECT tunnel.',
  toolClass: 'active-light',
  async execute(ctx, target): Promise<ToolOutput> {
    const auth = await ctx.broker.authorize(target);
    if (!auth.allowed) {
      throw new ConnectionDeniedError(target, auth.reasons, auth.audited);
    }

    const proxyUrl = new URL(ctx.proxyUrl);
    const pinnedIp = auth.ips[0]!;
    const authority = pinnedIp.includes(':')
      ? `[${pinnedIp}]:${auth.port}`
      : `${pinnedIp}:${auth.port}`;

    const started = Date.now();
    const reachable = await new Promise<boolean>((resolve, reject) => {
      const req = http.request({
        ...(ctx.proxySocketPath !== undefined
          ? { socketPath: ctx.proxySocketPath }
          : { host: proxyUrl.hostname, port: Number(proxyUrl.port) }),
        method: 'CONNECT',
        path: authority,
        headers: {
          'proxy-authorization': `Bearer ${ctx.proxyToken}`,
        },
        timeout: 5000,
        signal: ctx.signal,
      });
      req.on('connect', (res, socket) => {
        socket.destroy();
        resolve(res.statusCode === 200);
      });
      req.on('timeout', () => {
        req.destroy(new Error('CONNECT timed out'));
      });
      req.on('error', reject);
      req.end();
    });
    const durationMs = Date.now() - started;

    return {
      ok: reachable,
      summary: `TCP ${authority} (${auth.host}) ${reachable ? 'open' : 'unreachable'} (${durationMs}ms)`,
      data: {
        reachable,
        connectedIp: pinnedIp,
        host: auth.host,
        port: auth.port,
        durationMs,
      },
    };
  },
};

const TOOLS = new Map<string, ToolDefinition>([
  [httpProbeTool.id, httpProbeTool],
  [httpHeadTool.id, httpHeadTool],
  [portCheckTool.id, portCheckTool],
]);

export function getTool(id: string): ToolDefinition | null {
  return TOOLS.get(id) ?? null;
}

export function listTools(): readonly ToolDefinition[] {
  return Array.from(TOOLS.values());
}
