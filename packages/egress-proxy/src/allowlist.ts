import { normalizeIp, parseIp } from '@scope-guard/scope';

export interface IpPort {
  readonly ip: string;
  readonly port: number;
}

export type IpPortInput = string | IpPort;

export type TargetRejectionReason =
  'NON_IP_TARGET' | 'INVALID_TARGET' | 'UNSUPPORTED_PROTOCOL';

export type ParsedProxyTarget =
  | {
      readonly ok: true;
      readonly ip: string;
      readonly port: number;
      readonly family: 4 | 6;
      readonly path?: string;
    }
  | {
      readonly ok: false;
      readonly reason: TargetRejectionReason;
    };

const PORT_STRING = /^[1-9][0-9]{0,4}$/;
const MAX_TARGET_LENGTH = 2048;

/**
 * Parses a port strictly: integer in [1, 65535].
 * String inputs must be decimal digits with no leading zeros or signs.
 */
export function parsePort(raw: string | number): number | null {
  if (typeof raw === 'number') {
    return Number.isInteger(raw) && raw >= 1 && raw <= 65535 ? raw : null;
  }
  if (!PORT_STRING.test(raw)) return null;
  const n = Number(raw);
  return n >= 1 && n <= 65535 ? n : null;
}

/**
 * Formats a canonical IP and port into a unique map/set key.
 * Bracketed for IPv6, plain for IPv4.
 */
export function formatIpPortKey(ip: string, port: number): string {
  return ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`;
}

/**
 * Splits a `host:port` or `[ipv6]:port` authority string.
 * Rejects userinfo (`@`), paths (`/`), queries (`?`), fragments (`#`), and whitespace.
 */
function splitAuthority(raw: string): { host: string; portStr: string } | null {
  if (raw.length === 0 || raw.length > MAX_TARGET_LENGTH) return null;
  if (/[\s@/?#\\]/.test(raw)) return null;

  if (raw.startsWith('[')) {
    const closeIdx = raw.indexOf(']');
    if (closeIdx === -1) return null;
    if (raw[closeIdx + 1] !== ':') return null;
    const host = raw.slice(1, closeIdx);
    const portStr = raw.slice(closeIdx + 2);
    if (host.length === 0 || portStr.length === 0) return null;
    return { host, portStr };
  }

  const colonIdx = raw.indexOf(':');
  if (colonIdx === -1 || colonIdx !== raw.lastIndexOf(':')) return null;
  const host = raw.slice(0, colonIdx);
  const portStr = raw.slice(colonIdx + 1);
  if (host.length === 0 || portStr.length === 0) return null;
  return { host, portStr };
}

/**
 * Parses an allowlist entry (`"1.2.3.4:443"`, `"[2001:db8::1]:443"`, or `{ ip, port }`).
 * Returns canonical `{ ip, port }` or `null` if invalid or not an IP literal.
 */
export function parseIpPort(input: IpPortInput): IpPort | null {
  if (typeof input === 'string') {
    const parts = splitAuthority(input);
    if (parts === null) return null;
    const norm = normalizeIp(parts.host);
    if (!norm.ok) return null;
    const port = parsePort(parts.portStr);
    if (port === null) return null;
    return { ip: norm.value, port };
  }

  if (typeof input !== 'object' || input === null) return null;
  const norm = normalizeIp(input.ip);
  if (!norm.ok) return null;
  const port = parsePort(input.port);
  if (port === null) return null;
  return { ip: norm.value, port };
}

/**
 * Parses an HTTP `CONNECT` authority target.
 * Must be an IP literal with an explicit port (`ip:port` or `[ipv6]:port`).
 * Hostnames are rejected with `NON_IP_TARGET` — the proxy never resolves DNS.
 */
export function parseConnectTarget(rawTarget: string): ParsedProxyTarget {
  const parts = splitAuthority(rawTarget);
  if (parts === null) {
    return { ok: false, reason: 'INVALID_TARGET' };
  }

  const port = parsePort(parts.portStr);
  if (port === null) {
    return { ok: false, reason: 'INVALID_TARGET' };
  }

  const parsed = parseIp(parts.host);
  if (parsed === null) {
    // Valid-looking authority with a non-IP host (e.g. a domain name).
    return { ok: false, reason: 'NON_IP_TARGET' };
  }

  const norm = normalizeIp(parts.host);
  if (!norm.ok) {
    return { ok: false, reason: 'INVALID_TARGET' };
  }

  return {
    ok: true,
    ip: norm.value,
    port,
    family: parsed.version,
  };
}

/**
 * Parses an absolute-form HTTP proxy request URL (e.g. `http://1.2.3.4:8080/path`).
 * Rejects relative URLs, non-http schemes, userinfo, and hostnames.
 */
export function parseHttpProxyTarget(rawUrl: string): ParsedProxyTarget {
  if (rawUrl.length === 0 || rawUrl.length > MAX_TARGET_LENGTH) {
    return { ok: false, reason: 'INVALID_TARGET' };
  }
  if (/[\s\\]/.test(rawUrl)) {
    return { ok: false, reason: 'INVALID_TARGET' };
  }

  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    return { ok: false, reason: 'INVALID_TARGET' };
  }

  if (url.protocol !== 'http:') {
    return { ok: false, reason: 'UNSUPPORTED_PROTOCOL' };
  }

  if (url.username !== '' || url.password !== '') {
    return { ok: false, reason: 'INVALID_TARGET' };
  }

  const rawHost =
    url.hostname.startsWith('[') && url.hostname.endsWith(']')
      ? url.hostname.slice(1, -1)
      : url.hostname;

  if (rawHost.length === 0) {
    return { ok: false, reason: 'INVALID_TARGET' };
  }

  const port = url.port === '' ? 80 : parsePort(url.port);
  if (port === null) {
    return { ok: false, reason: 'INVALID_TARGET' };
  }

  const parsed = parseIp(rawHost);
  if (parsed === null) {
    return { ok: false, reason: 'NON_IP_TARGET' };
  }

  const norm = normalizeIp(rawHost);
  if (!norm.ok) {
    return { ok: false, reason: 'INVALID_TARGET' };
  }

  return {
    ok: true,
    ip: norm.value,
    port,
    family: parsed.version,
    path: `${url.pathname}${url.search}`,
  };
}

/**
 * Mutable per-run allowlist of canonical `ip:port` pairs.
 * Throws `RangeError` if any entry is invalid.
 */
export class EgressAllowlist {
  private readonly allowed = new Map<string, IpPort>();

  constructor(entries: readonly IpPortInput[] = []) {
    this.replace(entries);
  }

  has(ip: string, port: number): boolean {
    const norm = normalizeIp(ip);
    if (!norm.ok) return false;
    const validPort = parsePort(port);
    if (validPort === null) return false;
    return this.allowed.has(formatIpPortKey(norm.value, validPort));
  }

  add(entry: IpPortInput): IpPort {
    const parsed = parseIpPort(entry);
    if (parsed === null) {
      throw new RangeError(
        `Invalid allowlist entry: ${typeof entry === 'string' ? entry : JSON.stringify(entry)}`
      );
    }
    this.allowed.set(formatIpPortKey(parsed.ip, parsed.port), parsed);
    return parsed;
  }

  addAll(entries: readonly IpPortInput[]): void {
    for (const entry of entries) {
      this.add(entry);
    }
  }

  replace(entries: readonly IpPortInput[]): void {
    const next = new Map<string, IpPort>();
    for (const entry of entries) {
      const parsed = parseIpPort(entry);
      if (parsed === null) {
        throw new RangeError(
          `Invalid allowlist entry: ${typeof entry === 'string' ? entry : JSON.stringify(entry)}`
        );
      }
      next.set(formatIpPortKey(parsed.ip, parsed.port), parsed);
    }
    this.allowed.clear();
    for (const [k, v] of next) {
      this.allowed.set(k, v);
    }
  }

  entries(): readonly IpPort[] {
    return Array.from(this.allowed.values());
  }

  get size(): number {
    return this.allowed.size;
  }
}
